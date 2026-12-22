/*===========================================================================
  exversion_policy.c -- the module policy: which modules ExVersion answers
                        with another Windows version, and which version.

  THE ENTRY
  ---------
  HKLM\SOFTWARE\ExWrapper\AppCompat -- the store of ExCompat's per-program
  entries -- value "*" (no file can be named "*"), a REG_SZ of the same form:
      "<major>.<minor>.<build>.<servicepack> product=<P>[,<P>...]"
  where each product P is the leading numbers of a product version (N, or
  N.minor[.build]) -- e.g. "5.1.2600.3 product=14,49,6.0.5824": every module
  whose version resource gives product version 14.x -- the Office 2010
  family's --, 49.x -- Google Chrome 49's, the last Chrome for Windows XP --
  or 6.0.5824.x -- the XPS Essentials Pack's, which the .NET Framework 3.0
  installs -- sees Windows XP SP3, in whichever program loads it.
  ExCompatCfg /preset office2010, /preset chrome49 and /preset xpsep each add
  their product to it (the ExWrapper installer runs all three), and
  /unpreset takes it out again. An entry that names no product is ignored: it
  would give every module of every program another version, the system-wide
  lie ExWrapper never tells.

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

/* The longest entry read: ExCompatCfg writes the module entry into 128
   characters with its NUL, so at most 127 characters. */
#define EXV_POLICY_ENTRY_CHARS  128

/* The key and the value name. */
static const WCHAR kAppCompatKeyPath[] = {
    '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\',
    'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
    'A','p','p','C','o','m','p','a','t', 0 };
static const WCHAR kModulePolicyValueName[] = { '*', 0 };

/* Read and parse the entry. */
static EXV_REGISTRY_READING ExvReadPolicyEntry(EXC_PRODUCT_LIST *products, EXC_VERSION *version)
{
    /* ULONG-aligned room for the header and the longest entry read */
    ULONG information[(sizeof(EXV_KEY_VALUE_PARTIAL_INFORMATION) +
                       EXV_POLICY_ENTRY_CHARS * sizeof(WCHAR)) / sizeof(ULONG) + 1];
    EXV_KEY_VALUE_PARTIAL_INFORMATION *value = (EXV_KEY_VALUE_PARTIAL_INFORMATION *)information;
    WCHAR                entry[EXV_POLICY_ENTRY_CHARS + 1];
    ULONG                characters, i;
    EXV_REGISTRY_READING reading;

    reading = ExvReadRegistryValue(kAppCompatKeyPath, kModulePolicyValueName, value, sizeof(information));
    if (reading != ExvRegistryFound) return reading;
    if (value->Type != EXV_REG_SZ && value->Type != EXV_REG_EXPAND_SZ) return ExvRegistryAbsent;

    /* The text, bounded by the stored length and terminated. */
    characters = value->DataLength / sizeof(WCHAR);
    if (characters > EXV_POLICY_ENTRY_CHARS) characters = EXV_POLICY_ENTRY_CHARS;
    for (i = 0; i < characters; i++) {
        entry[i] = (WCHAR)(value->Data[i * 2] | (value->Data[i * 2 + 1] << 8));
        if (entry[i] == 0) break;
    }
    entry[i] = 0;

    if (!ExcEntryVersion(entry, version)) return ExvRegistryAbsent;
    ExcEntryProducts(entry, products);
    if (products->count == 0) return ExvRegistryAbsent;     /* a policy must name its products */
    return ExvRegistryFound;
}

#define POLICY_UNREAD   0
#define POLICY_STORING  1
#define POLICY_STORED   2

static LONG volatile    g_policyState = POLICY_UNREAD;
static BOOL             g_policyPresent;
static EXC_PRODUCT_LIST g_policyProducts;
static EXC_VERSION      g_policyVersion;

BOOL ExvModulePolicy(EXC_PRODUCT_LIST *products, EXC_VERSION *version)
{
    EXV_REGISTRY_READING reading;
    EXC_PRODUCT_LIST     named;
    EXC_VERSION          found;

    if (g_policyState == POLICY_STORED) {
        /* the kept copy was complete before the state became STORED; keep the
           compiler from reading it before the state */
        __asm__ __volatile__("" : : : "memory");
        if (!g_policyPresent) return FALSE;
        *products = g_policyProducts;
        *version  = g_policyVersion;
        return TRUE;
    }

    found.major = found.minor = 0;
    found.build = found.servicePack = 0;
    named.count = 0;
    reading = ExvReadPolicyEntry(&named, &found);
    if (reading != ExvRegistryNotRead &&
        InterlockedCompareExchange(&g_policyState, POLICY_STORING, POLICY_UNREAD) == POLICY_UNREAD) {
        g_policyPresent  = (reading == ExvRegistryFound);
        g_policyProducts = named;
        g_policyVersion  = found;
        InterlockedExchange(&g_policyState, POLICY_STORED);
    }
    if (reading != ExvRegistryFound) return FALSE;
    *products = named;
    *version  = found;
    return TRUE;
}
