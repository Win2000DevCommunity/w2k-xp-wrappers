/*===========================================================================
  exversion_policy.c -- the module policy: which modules ExVersion answers
                        with another Windows version, and which version.

  THE ENTRY
  ---------
  HKLM\SOFTWARE\ExWrapper\AppCompat -- the store of ExCompat's per-program
  entries -- value "*" (no file can be named "*"), a REG_SZ of the same form:
      "<major>.<minor>.<build>.<servicepack> product=<N>"
  e.g. "5.1.2600.3 product=14": every module whose version resource gives
  product version 14.x -- the Office 2010 family's -- sees Windows XP SP3, in
  whichever program loads it. ExCompatCfg /preset office2010 writes it (the
  ExWrapper installer runs that preset) and /unpreset office2010 removes it.
  An entry that names no product is ignored: it would give every module of
  every program another version, the system-wide lie ExWrapper never tells.

  READING IT
  ----------
  Once per process, at the first version call that needs it, with ntdll's
  registry routines (ExVersion runs in winlogon and lsass and adds no
  dependency to them; ExCompat reads the same key the same way). The answer
  the registry gives -- the entry, its absence, or an entry that is not valid
  -- is kept for the life of the process, as ExCompat keeps a program's
  version, so a changed entry takes effect in programs started afterwards.
  A read that fails for another reason -- a thread impersonating a client
  that may not read the key -- is not kept: that call gets no policy, and the
  next call reads again.

  The kept answer is published with a claim: the thread that moves the state
  from UNREAD to STORING writes the kept copy and then moves the state to
  STORED; every other thread uses the answer it read itself until it sees
  STORED, so no thread reads a copy that is still being written.
===========================================================================*/
#include "exversion_private.h"

__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                             LONG comparand);

/* NT registry constants. */
#define EXV_OBJ_CASE_INSENSITIVE           0x00000040u
#define EXV_KEY_QUERY_VALUE                0x00000001u
#define EXV_KEY_VALUE_PARTIAL_INFORMATION_CLASS  2u   /* KeyValuePartialInformation */
#define EXV_REG_SZ                         1u
#define EXV_REG_EXPAND_SZ                  2u

#define EXV_STATUS_OBJECT_NAME_NOT_FOUND   ((NTSTATUS)0xC0000034L)  /* no such key or value   */
#define EXV_STATUS_OBJECT_PATH_NOT_FOUND   ((NTSTATUS)0xC000003AL)  /* a parent key is missing */
#define EXV_STATUS_BUFFER_OVERFLOW         ((NTSTATUS)0x80000005L)  /* the value is too long  */
#define EXV_STATUS_BUFFER_TOO_SMALL        ((NTSTATUS)0xC0000023L)

/* KEY_VALUE_PARTIAL_INFORMATION: a fixed header, then the value's bytes. */
typedef struct _EXV_KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} EXV_KEY_VALUE_PARTIAL_INFORMATION;

/* The longest entry read: ExCompatCfg writes at most 63 characters. */
#define EXV_POLICY_ENTRY_CHARS  128

/* The key and the value name. */
static const WCHAR kAppCompatKeyPath[] = {
    '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\',
    'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
    'A','p','p','C','o','m','p','a','t', 0 };
static const WCHAR kModulePolicyValueName[] = { '*', 0 };

/* What one reading of the registry found. */
typedef enum _EXV_POLICY_READING {
    ExvPolicyNotRead,       /* the registry could not be asked: keep nothing  */
    ExvPolicyAbsent,        /* no entry, or one that is not valid             */
    ExvPolicyFound          /* a valid entry                                  */
} EXV_POLICY_READING;

/* A counted string over a NUL-terminated constant (RtlInitUnicodeString's work). */
static void ExvCountedString(EXV_UNICODE_STRING *counted, const WCHAR *text)
{
    USHORT characters = 0;
    while (text[characters] != 0) characters++;
    counted->Length        = (USHORT)(characters * sizeof(WCHAR));
    counted->MaximumLength = (USHORT)((characters + 1) * sizeof(WCHAR));
    counted->Buffer        = (PWSTR)text;
}

/* Read and parse the entry. */
static EXV_POLICY_READING ExvReadPolicyEntry(ULONG *productMajor, EXC_VERSION *version)
{
    const EXV_NTDLL_ROUTINES *ntdll = ExvNtdll();
    EXV_UNICODE_STRING    keyName, valueName;
    EXV_OBJECT_ATTRIBUTES attributes;
    HANDLE                key = NULL;
    NTSTATUS              status;
    /* ULONG-aligned room for the header and the longest entry read */
    ULONG                 information[(sizeof(EXV_KEY_VALUE_PARTIAL_INFORMATION) +
                                       EXV_POLICY_ENTRY_CHARS * sizeof(WCHAR)) / sizeof(ULONG) + 1];
    const EXV_KEY_VALUE_PARTIAL_INFORMATION *value =
        (const EXV_KEY_VALUE_PARTIAL_INFORMATION *)information;
    WCHAR                 entry[EXV_POLICY_ENTRY_CHARS + 1];
    ULONG                 resultLength = 0, characters, i;

    if (ntdll->NtOpenKey == NULL || ntdll->NtQueryValueKey == NULL || ntdll->NtClose == NULL)
        return ExvPolicyNotRead;

    ExvCountedString(&keyName, kAppCompatKeyPath);
    ExvCountedString(&valueName, kModulePolicyValueName);
    attributes.Length                   = sizeof(attributes);
    attributes.RootDirectory            = NULL;
    attributes.ObjectName               = &keyName;
    attributes.Attributes               = EXV_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor       = NULL;
    attributes.SecurityQualityOfService = NULL;

    status = ntdll->NtOpenKey(&key, EXV_KEY_QUERY_VALUE, &attributes);
    if (status == EXV_STATUS_OBJECT_NAME_NOT_FOUND || status == EXV_STATUS_OBJECT_PATH_NOT_FOUND)
        return ExvPolicyAbsent;
    if (status != 0 || key == NULL) return ExvPolicyNotRead;

    status = ntdll->NtQueryValueKey(key, &valueName, EXV_KEY_VALUE_PARTIAL_INFORMATION_CLASS,
                                    information, sizeof(information), &resultLength);
    ntdll->NtClose(key);
    if (status == EXV_STATUS_OBJECT_NAME_NOT_FOUND) return ExvPolicyAbsent;
    /* longer than any entry ExCompatCfg writes: not a valid entry */
    if (status == EXV_STATUS_BUFFER_OVERFLOW || status == EXV_STATUS_BUFFER_TOO_SMALL) return ExvPolicyAbsent;
    if (status != 0) return ExvPolicyNotRead;
    if (value->Type != EXV_REG_SZ && value->Type != EXV_REG_EXPAND_SZ) return ExvPolicyAbsent;

    /* The text, bounded by the stored length and terminated. */
    characters = value->DataLength / sizeof(WCHAR);
    if (characters > EXV_POLICY_ENTRY_CHARS) characters = EXV_POLICY_ENTRY_CHARS;
    for (i = 0; i < characters; i++) {
        entry[i] = (WCHAR)(value->Data[i * 2] | (value->Data[i * 2 + 1] << 8));
        if (entry[i] == 0) break;
    }
    entry[i] = 0;

    if (!ExcEntryVersion(entry, version)) return ExvPolicyAbsent;
    *productMajor = ExcEntryRequiredProduct(entry);
    if (*productMajor == EXC_PRODUCT_ANY) return ExvPolicyAbsent;     /* a policy must name its product */
    return ExvPolicyFound;
}

#define POLICY_UNREAD   0
#define POLICY_STORING  1
#define POLICY_STORED   2

static LONG volatile g_policyState = POLICY_UNREAD;
static BOOL          g_policyPresent;
static ULONG         g_policyProduct;
static EXC_VERSION   g_policyVersion;

BOOL ExvModulePolicy(ULONG *productMajor, EXC_VERSION *version)
{
    EXV_POLICY_READING reading;
    ULONG              product = 0;
    EXC_VERSION        found;

    if (g_policyState == POLICY_STORED) {
        /* the kept copy was complete before the state became STORED; keep the
           compiler from reading it before the state */
        __asm__ __volatile__("" : : : "memory");
        if (!g_policyPresent) return FALSE;
        *productMajor = g_policyProduct;
        *version      = g_policyVersion;
        return TRUE;
    }

    found.major = found.minor = 0;
    found.build = found.servicePack = 0;
    reading = ExvReadPolicyEntry(&product, &found);
    if (reading != ExvPolicyNotRead &&
        InterlockedCompareExchange(&g_policyState, POLICY_STORING, POLICY_UNREAD) == POLICY_UNREAD) {
        g_policyPresent = (reading == ExvPolicyFound);
        g_policyProduct = product;
        g_policyVersion = found;
        InterlockedExchange(&g_policyState, POLICY_STORED);
    }
    if (reading != ExvPolicyFound) return FALSE;
    *productMajor = product;
    *version      = found;
    return TRUE;
}
