/*============================================================================
 * exadvapi_sidstring.c -- ConvertStringSidToSidW / ConvertStringSidToSidA as
 * Windows XP's advapi32 gives them: a SID written in the numeric form
 * ("S-1-5-32-544") or as one of the two-letter SID strings of the Security
 * Descriptor Definition Language ("BA", "WD", "SY", ...).
 *
 * WHO NEEDS IT
 * ------------
 * Windows 2000's ConvertStringSidToSidW knows the numeric form only: every
 * two-letter SID string fails there with ERROR_INVALID_SID, although Windows
 * 2000's own security-descriptor parser reads the same strings. Chromium-based
 * browsers build SIDs from them -- Supermium 150 converts "WD" (Everyone) to
 * grant it access to a folder at start-up, and stopped on its check that the
 * conversion worked (an illegal-instruction trap, 22 seconds after start, on
 * every run). The augmented advapi32 repoints both names here
 * (tools/augment_sysrepl_office.py, ADVAPI32_SIDSTRING_REDIRECTS).
 *
 * WHAT WINDOWS XP DOES (advapi32 5.1.2600.5512 with its symbols)
 * --------------------------------------------------------------
 *   BOOL ConvertStringSidToSidW(StringSid, Sid)               @ 0x77df4437
 *     A NULL argument: ERROR_INVALID_PARAMETER. The numeric form first
 *     (LocalConvertStringSidToSid): when it parses, the whole string must have
 *     been read, else the SID is freed, *Sid set to NULL, ERROR_INVALID_SID.
 *     When it does not parse, its error is kept and the string is looked up in
 *     the SDDL SID table (38 entries, below), case-insensitively over each
 *     entry's two letters; an entry counts only once its SID is known. A match
 *     whose string is longer than the two letters is ERROR_INVALID_SID; a
 *     match gets a LocalAlloc'ed copy of the entry's SID. No match: the error
 *     of the numeric parse. The last error is set on every path, to 0 on
 *     success.
 *
 *   InitializeSidLookupTable(acquire / release)               @ 0x77de3e07
 *     The table's SIDs are built again by the first of any concurrent
 *     lookups: the well-known ones from their authority and relative IDs, the
 *     domain-relative ones (DA, DG, DU, DD, DC, CA, RS, PA) from the primary
 *     domain's SID (LsaQueryInformationPolicy, PolicyDnsDomainInformation)
 *     and the machine-relative ones (LA, LG) from the account domain's SID
 *     (PolicyAccountDomainInformation) -- a machine outside a domain has no
 *     domain-relative SIDs, a machine that joined or left one gets the new
 *     answer at the next lookup.
 *
 *   SddlpGetRootDomainSid()                                   @ 0x77e13a01
 *     The forest root domain's SID, for SA and EA only: the root DSE's
 *     rootDomainNamingContext read over LDAP (wldap32, loaded for the call)
 *     with the extended-DN control (1.2.840.113556.1.4.529), whose value
 *     carries "<SID=hex>". Found once, kept for the process.
 *
 *   ConvertStringSidToSidA(StringSid, Sid)                    @ 0x77e14c6c
 *     The string converted to Unicode (the ANSI code page), the W function,
 *     the last error set to 0 on success.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The numeric form is Windows 2000's own parser -- the same code as Windows
 * XP's LocalConvertStringSidToSid, with the same answers for every string
 * (checked on both systems by test/sidstringtest.c, quirks included) --
 * reached through the original export kept at an ordinal-only alias of the
 * augmented advapi32. The SDDL SID table, its LSA and LDAP lookups and the
 * W/A contract are Windows XP's, written out here. The table is rebuilt and
 * read under one lock, which also covers the copy of the matching SID (XP
 * releases the table before that copy, which another thread's rebuild could
 * overwrite meanwhile); the lock is held around the LSA queries as XP holds
 * its own. SID strings are invariant: the two letters compare without regard
 * to case over A-Z, as XP's _wcsnicmp does in the C locale, on every
 * language of Windows.
 *
 * Security descriptors written as text name their users and groups with the same
 * table: exadvapi_sddl.c reads it through exadvapi_sidstring.h (the last part of
 * this file).
 *============================================================================*/
#include "excore.h"
#include "exadvapi_sidstring.h"

/*---------------------------------------------------------------------------
  Win32 / NT values (SDK).
---------------------------------------------------------------------------*/
#define EXS_ERROR_SUCCESS               0UL
#define EXS_ERROR_NOT_ENOUGH_MEMORY     8UL
#define EXS_ERROR_INVALID_PARAMETER     87UL
#define EXS_ERROR_PROC_NOT_FOUND        127UL
#define EXS_ERROR_NONE_MAPPED           1332UL
#define EXS_ERROR_INVALID_SID           1337UL
#define EXS_LPTR                        0x0040U       /* LMEM_FIXED | LMEM_ZEROINIT */

#define EXS_POLICY_VIEW_LOCAL_INFORMATION   0x00000001UL
#define EXS_POLICY_ACCOUNT_DOMAIN_INFORMATION   5     /* POLICY_INFORMATION_CLASS */
#define EXS_POLICY_DNS_DOMAIN_INFORMATION       12

#define EXS_SID_REVISION                1
#define EXS_SID_HEADER_BYTES            8
#define EXS_SID_MAXIMUM_BYTES           68            /* 8 + 15 sub-authorities * 4 */
#define EXS_LDAP_PORT                   389
#define EXS_LDAP_SCOPE_BASE             0
#define EXS_LDAP_SIZE_LIMIT             10000

__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) PVOID  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID  WINAPI LocalFree(PVOID block);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);
__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) BOOL   WINAPI IsValidSid(PSID sid);
__declspec(dllimport) BOOL   WINAPI EqualSid(PSID first, PSID second);
__declspec(dllimport) DWORD  WINAPI GetLengthSid(PSID sid);

typedef struct _EXS_CRITICAL_SECTION {          /* RTL_CRITICAL_SECTION, 24 bytes */
    PVOID DebugInfo;
    LONG  LockCount;
    LONG  RecursionCount;
    PVOID OwningThread;
    PVOID LockSemaphore;
    ULONG SpinCount;
} EXS_CRITICAL_SECTION;
__declspec(dllimport) VOID WINAPI InitializeCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID WINAPI EnterCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID WINAPI LeaveCriticalSection(EXS_CRITICAL_SECTION *section);

/*---------------------------------------------------------------------------
  LSA policy structures (ntsecapi.h, x86).
---------------------------------------------------------------------------*/
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } EXS_LSA_UNICODE_STRING;
typedef struct {
    ULONG Length;
    PVOID RootDirectory;
    EXS_LSA_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} EXS_LSA_OBJECT_ATTRIBUTES;
typedef struct {                                 /* POLICY_ACCOUNT_DOMAIN_INFO */
    EXS_LSA_UNICODE_STRING DomainName;
    PSID DomainSid;
} EXS_POLICY_ACCOUNT_DOMAIN_INFO;
typedef struct {                                 /* POLICY_DNS_DOMAIN_INFO */
    EXS_LSA_UNICODE_STRING Name;
    EXS_LSA_UNICODE_STRING DnsDomainName;
    EXS_LSA_UNICODE_STRING DnsForestName;
    BYTE DomainGuid[16];
    PSID Sid;
} EXS_POLICY_DNS_DOMAIN_INFO;

typedef LONG (WINAPI *EXS_PFN_LsaOpenPolicy)(EXS_LSA_UNICODE_STRING *system, EXS_LSA_OBJECT_ATTRIBUTES *attributes,
                                             ULONG access, PVOID *policy);
typedef LONG (WINAPI *EXS_PFN_LsaQueryInformationPolicy)(PVOID policy, ULONG informationClass, PVOID *buffer);
typedef LONG (WINAPI *EXS_PFN_LsaFreeMemory)(PVOID buffer);
typedef LONG (WINAPI *EXS_PFN_LsaClose)(PVOID policy);
typedef BOOL (WINAPI *EXS_PFN_ConvertStringSidToSidW)(LPCWSTR stringSid, PSID *sid);

/*---------------------------------------------------------------------------
  wldap32 (winldap.h, x86), for the forest root domain's SID.
---------------------------------------------------------------------------*/
typedef struct { ULONG bv_len; char *bv_val; } EXS_LDAP_BERVAL;
typedef struct { char *ldctl_oid; EXS_LDAP_BERVAL ldctl_value; BOOLEAN ldctl_iscritical; } EXS_LDAP_CONTROL;
typedef PVOID (__cdecl *EXS_PFN_ldap_openA)(const char *host, ULONG port);
typedef ULONG (__cdecl *EXS_PFN_ldap_unbind)(PVOID connection);
typedef ULONG (__cdecl *EXS_PFN_ldap_search_ext_sA)(PVOID connection, const char *base, ULONG scope,
                                                     const char *filter, char **attributes, ULONG attributesOnly,
                                                     EXS_LDAP_CONTROL **serverControls,
                                                     EXS_LDAP_CONTROL **clientControls, PVOID timeout,
                                                     ULONG sizeLimit, PVOID *result);
typedef PVOID (__cdecl *EXS_PFN_ldap_first_entry)(PVOID connection, PVOID result);
typedef char **(__cdecl *EXS_PFN_ldap_get_valuesA)(PVOID connection, PVOID entry, const char *attribute);
typedef ULONG (__cdecl *EXS_PFN_ldap_msgfree)(PVOID result);
typedef ULONG (__cdecl *EXS_PFN_ldap_value_freeA)(char **values);
typedef ULONG (__cdecl *EXS_PFN_LdapMapErrorToWin32)(ULONG ldapError);
#define EXS_LDAP_CONNECTION_ERROR_OFFSET 100    /* LDAP.ld_errno */

/*===========================================================================
  The SDDL SID table: Windows XP's, entry for entry and in its order
  (advapi32 5.1.2600.5512 @ 0x77e467a0; Windows 2000's lacks LS, NS, RD, NO).
===========================================================================*/
typedef enum _EXS_SID_BASE {
    ExsPrimaryDomain = 0,       /* the primary domain's SID + relative ID     */
    ExsWorldAuthority = 1,      /* S-1-1-<rid>                                */
    ExsLocalAuthority = 2,      /* S-1-2-<rid> (no entry uses it in XP SP3)   */
    ExsAccountDomain = 3,       /* this machine's account domain + rid        */
    ExsCreatorAuthority = 4,    /* S-1-3-<rid>                                */
    ExsNtAuthority = 5,         /* S-1-5-<rid>                                */
    ExsBuiltinDomain = 6,       /* S-1-5-32-<rid>                             */
    ExsForestRootDomain = 7     /* the forest root domain's SID + rid         */
} EXS_SID_BASE;

typedef struct _EXS_SID_ALIAS {
    WCHAR        letters[3];
    ULONG        relativeId;
    EXS_SID_BASE base;
} EXS_SID_ALIAS;

static const EXS_SID_ALIAS kSidAliases[] = {
    { {'D','A',0}, 512, ExsPrimaryDomain },     /* Domain Admins                  */
    { {'D','G',0}, 514, ExsPrimaryDomain },     /* Domain Guests                  */
    { {'D','U',0}, 513, ExsPrimaryDomain },     /* Domain Users                   */
    { {'D','D',0}, 516, ExsPrimaryDomain },     /* Domain Controllers             */
    { {'D','C',0}, 515, ExsPrimaryDomain },     /* Domain Computers               */
    { {'S','A',0}, 518, ExsForestRootDomain },  /* Schema Admins                  */
    { {'E','A',0}, 519, ExsForestRootDomain },  /* Enterprise Admins              */
    { {'C','A',0}, 517, ExsPrimaryDomain },     /* Cert Publishers                */
    { {'A','O',0}, 548, ExsBuiltinDomain },     /* Account Operators              */
    { {'B','O',0}, 551, ExsBuiltinDomain },     /* Backup Operators               */
    { {'P','O',0}, 550, ExsBuiltinDomain },     /* Print Operators                */
    { {'S','O',0}, 549, ExsBuiltinDomain },     /* Server Operators               */
    { {'R','E',0}, 552, ExsBuiltinDomain },     /* Replicator                     */
    { {'R','S',0}, 553, ExsPrimaryDomain },     /* RAS and IAS Servers            */
    { {'A','U',0},  11, ExsNtAuthority },       /* Authenticated Users            */
    { {'P','S',0},  10, ExsNtAuthority },       /* Principal Self                 */
    { {'C','O',0},   0, ExsCreatorAuthority },  /* Creator Owner                  */
    { {'C','G',0},   1, ExsCreatorAuthority },  /* Creator Group                  */
    { {'S','Y',0},  18, ExsNtAuthority },       /* Local System                   */
    { {'I','U',0},   4, ExsNtAuthority },       /* Interactive                    */
    { {'N','U',0},   2, ExsNtAuthority },       /* Network                        */
    { {'S','U',0},   6, ExsNtAuthority },       /* Service                        */
    { {'E','D',0},   9, ExsNtAuthority },       /* Enterprise Domain Controllers  */
    { {'R','C',0},  12, ExsNtAuthority },       /* Restricted Code                */
    { {'A','N',0},   7, ExsNtAuthority },       /* Anonymous Logon                */
    { {'L','A',0}, 500, ExsAccountDomain },     /* the local Administrator        */
    { {'L','G',0}, 501, ExsAccountDomain },     /* the local Guest                */
    { {'B','A',0}, 544, ExsBuiltinDomain },     /* Administrators                 */
    { {'B','G',0}, 546, ExsBuiltinDomain },     /* Guests                         */
    { {'B','U',0}, 545, ExsBuiltinDomain },     /* Users                          */
    { {'P','U',0}, 547, ExsBuiltinDomain },     /* Power Users                    */
    { {'W','D',0},   0, ExsWorldAuthority },    /* Everyone                       */
    { {'P','A',0}, 520, ExsPrimaryDomain },     /* Group Policy Creator Owners    */
    { {'R','U',0}, 554, ExsBuiltinDomain },     /* Pre-Windows 2000 Compatible Access */
    { {'L','S',0},  19, ExsNtAuthority },       /* Local Service   (XP)           */
    { {'N','S',0},  20, ExsNtAuthority },       /* Network Service (XP)           */
    { {'R','D',0}, 555, ExsBuiltinDomain },     /* Remote Desktop Users (XP)      */
    { {'N','O',0}, 556, ExsBuiltinDomain },     /* Network Configuration Operators (XP) */
};
/* exadvapi_sidstring.h gives the number to its users: the same one. */
typedef char EXS_SID_ALIAS_COUNT_IS_THE_TABLES[
    EXS_SID_ALIAS_COUNT == sizeof(kSidAliases) / sizeof(kSidAliases[0]) ? 1 : -1];
#define EXS_ALIAS_LETTERS   2

/* Each entry's SID as last built; known == FALSE while its base is unknown
   (no domain, no forest root found yet). Guarded by g_tableLock. */
static struct {
    BOOL known;
    BYTE sid[EXS_ALIAS_SID_BYTES];
} g_aliasSids[EXS_SID_ALIAS_COUNT];

/* The forest root domain's SID, once found (SddlpGetRootDomainSid keeps it
   for the process). Guarded by g_tableLock. */
static BOOL g_rootDomainSidKnown;
static BYTE g_rootDomainSid[EXS_SID_MAXIMUM_BYTES];

static EXS_CRITICAL_SECTION g_tableLock;
static LONG volatile g_tableLockState;          /* 0 none, 1 initializing, 2 ready */

static void AcquireTableLock(void)
{
    if (InterlockedCompareExchange(&g_tableLockState, 0, 0) != 2) {
        if (InterlockedCompareExchange(&g_tableLockState, 1, 0) == 0) {
            InitializeCriticalSection(&g_tableLock);
            InterlockedExchange(&g_tableLockState, 2);      /* publishes the lock */
        } else {
            while (InterlockedCompareExchange(&g_tableLockState, 0, 0) != 2) Sleep(0);
        }
    }
    EnterCriticalSection(&g_tableLock);
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static ULONG WideLength(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

static WCHAR AsciiUpper(WCHAR character)
{
    return (character >= 'a' && character <= 'z') ? (WCHAR)(character - ('a' - 'A')) : character;
}

/* _wcsnicmp(text, letters, 2) == 0 in the C locale. */
static BOOL StartsWithLetters(LPCWSTR text, const WCHAR *letters)
{
    ULONG index;
    for (index = 0; index < EXS_ALIAS_LETTERS; index++)
        if (AsciiUpper(text[index]) != letters[index]) return FALSE;    /* also ends at text's terminator */
    return TRUE;
}

static void CopyBytes(BYTE *destination, const BYTE *source, ULONG count)
{
    while (count--) *destination++ = *source++;
}

/* A SID from an identifier authority (its last byte; the others are 0 for
   every authority the table uses) and up to two sub-authorities. */
static void BuildAuthoritySid(BYTE *sid, BYTE authority, ULONG subAuthorityCount, ULONG first, ULONG second)
{
    ULONG index;
    sid[0] = EXS_SID_REVISION;
    sid[1] = (BYTE)subAuthorityCount;
    for (index = 0; index < 5; index++) sid[2 + index] = 0;
    sid[7] = authority;
    ((ULONG *)(sid + EXS_SID_HEADER_BYTES))[0] = first;
    if (subAuthorityCount > 1) ((ULONG *)(sid + EXS_SID_HEADER_BYTES))[1] = second;
}

/* A domain's SID with one more sub-authority, the relative ID. FALSE (and
   nothing written) when the domain SID is missing, invalid or too long. */
static BOOL BuildRelativeSid(BYTE *sid, PSID domainSid, ULONG relativeId)
{
    ULONG domainBytes, subAuthorityCount;
    if (domainSid == NULL || !IsValidSid(domainSid)) return FALSE;
    domainBytes = GetLengthSid(domainSid);
    if (domainBytes + sizeof(ULONG) > EXS_ALIAS_SID_BYTES) return FALSE;
    CopyBytes(sid, (const BYTE *)domainSid, domainBytes);
    subAuthorityCount = sid[1];
    ((ULONG *)(sid + EXS_SID_HEADER_BYTES))[subAuthorityCount] = relativeId;
    sid[1] = (BYTE)(subAuthorityCount + 1);
    return TRUE;
}

static HMODULE Advapi32(void)
{
    static const WCHAR kAdvapiDll[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    return GetModuleHandleW(kAdvapiDll);         /* loaded: ExAdvapi imports it */
}

/* The SID of an entry that has the same one on every machine. FALSE for an
   entry that belongs to a domain or to this machine's accounts. */
static BOOL BuildWellKnownSid(const EXS_SID_ALIAS *alias, BYTE *sid)
{
    switch (alias->base) {
    case ExsWorldAuthority:   BuildAuthoritySid(sid, 1, 1, alias->relativeId, 0);  return TRUE;
    case ExsLocalAuthority:   BuildAuthoritySid(sid, 2, 1, alias->relativeId, 0);  return TRUE;
    case ExsCreatorAuthority: BuildAuthoritySid(sid, 3, 1, alias->relativeId, 0);  return TRUE;
    case ExsNtAuthority:      BuildAuthoritySid(sid, 5, 1, alias->relativeId, 0);  return TRUE;
    case ExsBuiltinDomain:    BuildAuthoritySid(sid, 5, 2, 32, alias->relativeId); return TRUE;
    default:                  return FALSE;
    }
}

/*===========================================================================
  InitializeSidLookupTable (Windows XP's acquire): every entry built again
  from its base, the domains' SIDs as LSA knows them now.
===========================================================================*/
static void RebuildAliasTable(void)
{
    HMODULE advapi = Advapi32();
    EXS_PFN_LsaOpenPolicy openPolicy = NULL;
    EXS_PFN_LsaQueryInformationPolicy queryPolicy = NULL;
    EXS_PFN_LsaFreeMemory freeMemory = NULL;
    EXS_PFN_LsaClose closePolicy = NULL;
    EXS_LSA_OBJECT_ATTRIBUTES attributes;
    EXS_POLICY_DNS_DOMAIN_INFO *primaryDomain = NULL;
    EXS_POLICY_ACCOUNT_DOMAIN_INFO *accountDomain = NULL;
    PVOID policy = NULL;
    BYTE *clear;
    ULONG index;

    if (advapi != NULL) {
        openPolicy = (EXS_PFN_LsaOpenPolicy)GetProcAddress(advapi, "LsaOpenPolicy");
        queryPolicy = (EXS_PFN_LsaQueryInformationPolicy)GetProcAddress(advapi, "LsaQueryInformationPolicy");
        freeMemory = (EXS_PFN_LsaFreeMemory)GetProcAddress(advapi, "LsaFreeMemory");
        closePolicy = (EXS_PFN_LsaClose)GetProcAddress(advapi, "LsaClose");
    }
    for (clear = (BYTE *)&attributes; clear < (BYTE *)&attributes + sizeof(attributes); clear++) *clear = 0;
    attributes.Length = sizeof(attributes);
    if (openPolicy != NULL && queryPolicy != NULL && freeMemory != NULL && closePolicy != NULL &&
        openPolicy(NULL, &attributes, EXS_POLICY_VIEW_LOCAL_INFORMATION, &policy) >= 0) {
        if (queryPolicy(policy, EXS_POLICY_DNS_DOMAIN_INFORMATION, (PVOID *)&primaryDomain) < 0)
            primaryDomain = NULL;
        if (queryPolicy(policy, EXS_POLICY_ACCOUNT_DOMAIN_INFORMATION, (PVOID *)&accountDomain) < 0)
            accountDomain = NULL;
        closePolicy(policy);
    }

    for (index = 0; index < EXS_SID_ALIAS_COUNT; index++) {
        const EXS_SID_ALIAS *alias = &kSidAliases[index];
        BYTE *sid = g_aliasSids[index].sid;
        BOOL known = TRUE;
        switch (alias->base) {
        case ExsPrimaryDomain:
            known = primaryDomain != NULL && BuildRelativeSid(sid, primaryDomain->Sid, alias->relativeId);
            break;
        case ExsAccountDomain:
            known = accountDomain != NULL && BuildRelativeSid(sid, accountDomain->DomainSid, alias->relativeId);
            break;
        case ExsForestRootDomain:
            known = g_rootDomainSidKnown && BuildRelativeSid(sid, g_rootDomainSid, alias->relativeId);
            break;
        default:
            known = BuildWellKnownSid(alias, sid);
            break;
        }
        g_aliasSids[index].known = known;
    }
    if (primaryDomain != NULL) freeMemory(primaryDomain);
    if (accountDomain != NULL) freeMemory(accountDomain);
}

/*===========================================================================
  SddlpGetRootDomainSid (Windows XP's): the forest root domain's SID from the
  root DSE over LDAP, stored for the process under the table lock (the query
  itself, network traffic, runs without it, as XP's does); the SA and EA
  entries are built from it.
===========================================================================*/
static int HexDigitValue(char digit)
{
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit >= 'A' && digit <= 'Z') digit = (char)(digit + ('a' - 'A'));
    return digit - 'a' + 10;                    /* as XP: tolower(c) - 0x57 */
}

static void FindForestRootDomainSid(void)
{
    static const WCHAR kWldapDll[] = { 'w','l','d','a','p','3','2','.','d','l','l', 0 };
    static char kExtendedDnControl[] = "1.2.840.113556.1.4.529";     /* LDAP_SERVER_EXTENDED_DN_OID */
    static char kRootDomainAttribute[] = "rootDomainNamingContext";
    HMODULE wldap = LoadLibraryW(kWldapDll);
    EXS_PFN_ldap_openA openConnection;
    EXS_PFN_ldap_unbind closeConnection;
    EXS_PFN_ldap_search_ext_sA search;
    EXS_PFN_ldap_first_entry firstEntry;
    EXS_PFN_ldap_get_valuesA getValues;
    EXS_PFN_ldap_msgfree freeMessage;
    EXS_PFN_ldap_value_freeA freeValues;
    EXS_PFN_LdapMapErrorToWin32 mapError;
    EXS_LDAP_CONTROL control;
    EXS_LDAP_CONTROL *serverControls[2];
    char *attributes[2];
    PVOID connection, result = NULL, entry;
    char **values;
    DWORD error = EXS_ERROR_PROC_NOT_FOUND;

    if (wldap == NULL) { SetLastError(error); return; }
    openConnection = (EXS_PFN_ldap_openA)GetProcAddress(wldap, "ldap_openA");
    closeConnection = (EXS_PFN_ldap_unbind)GetProcAddress(wldap, "ldap_unbind");
    search = (EXS_PFN_ldap_search_ext_sA)GetProcAddress(wldap, "ldap_search_ext_sA");
    firstEntry = (EXS_PFN_ldap_first_entry)GetProcAddress(wldap, "ldap_first_entry");
    getValues = (EXS_PFN_ldap_get_valuesA)GetProcAddress(wldap, "ldap_get_valuesA");
    freeMessage = (EXS_PFN_ldap_msgfree)GetProcAddress(wldap, "ldap_msgfree");
    freeValues = (EXS_PFN_ldap_value_freeA)GetProcAddress(wldap, "ldap_value_freeA");
    mapError = (EXS_PFN_LdapMapErrorToWin32)GetProcAddress(wldap, "LdapMapErrorToWin32");
    if (openConnection == NULL || closeConnection == NULL || search == NULL || firstEntry == NULL ||
        getValues == NULL || freeMessage == NULL || freeValues == NULL || mapError == NULL) {
        FreeLibrary(wldap);
        SetLastError(error);
        return;
    }

    connection = openConnection(NULL, EXS_LDAP_PORT);
    if (connection == NULL) {
        error = 2;                                  /* XP's answer: ERROR_FILE_NOT_FOUND */
    } else {
        control.ldctl_oid = kExtendedDnControl;
        control.ldctl_value.bv_len = 0;
        control.ldctl_value.bv_val = NULL;
        control.ldctl_iscritical = TRUE;
        serverControls[0] = &control;
        serverControls[1] = NULL;
        attributes[0] = kRootDomainAttribute;
        attributes[1] = NULL;
        error = search(connection, "", EXS_LDAP_SCOPE_BASE, "(objectClass=*)", attributes, 0, serverControls,
                       NULL, NULL, EXS_LDAP_SIZE_LIMIT, &result);
        if (error == 0 && result != NULL) {
            entry = firstEntry(connection, result);
            values = entry != NULL ? getValues(connection, entry, kRootDomainAttribute) : NULL;
            if (values == NULL) {
                error = mapError(*(ULONG *)((BYTE *)connection + EXS_LDAP_CONNECTION_ERROR_OFFSET));
            } else {
                /* "<GUID=...>;<SID=0104000000000005...>;DC=..." -- the SID in hex. */
                const char *text = values[0], *sidHex = NULL, *sidEnd = NULL;
                error = 0x10D8;                     /* ERROR_DS_..., XP's answer for a value without one */
                if (text != NULL && *text != 0) {
                    const char *scan;
                    for (scan = text; *scan != 0; scan++)
                        if (scan[0] == '<' && scan[1] == 'S' && scan[2] == 'I' && scan[3] == 'D' && scan[4] == '=') {
                            sidHex = scan + 5;
                            break;
                        }
                    if (sidHex != NULL)
                        for (sidEnd = sidHex; *sidEnd != 0 && *sidEnd != '>'; sidEnd++) {}
                    if (sidHex != NULL && *sidEnd == '>' && (ULONG)(sidEnd - sidHex) / 2 <= EXS_SID_MAXIMUM_BYTES) {
                        BYTE decoded[EXS_SID_MAXIMUM_BYTES];
                        ULONG decodedBytes = 0;
                        const char *digit;
                        for (digit = sidHex; digit + 1 < sidEnd; digit += 2)
                            decoded[decodedBytes++] = (BYTE)(HexDigitValue(digit[0]) * 16 + HexDigitValue(digit[1]));
                        if (decodedBytes >= EXS_SID_HEADER_BYTES && IsValidSid(decoded) &&
                            GetLengthSid(decoded) <= decodedBytes) {
                            AcquireTableLock();
                            CopyBytes(g_rootDomainSid, decoded, GetLengthSid(decoded));
                            g_rootDomainSidKnown = TRUE;
                            LeaveCriticalSection(&g_tableLock);
                            error = 0;
                        }
                    }
                }
                freeValues(values);
            }
            freeMessage(result);
        }
        closeConnection(connection);
    }
    FreeLibrary(wldap);
    SetLastError(error);
}

/*===========================================================================
  The original numeric parser: Windows 2000's ConvertStringSidToSidW, kept at
  an ordinal-only alias by the augmented advapi32 (ADVAPI32_SIDSTRING_FIRST_
  ALIAS + 0 in tools/augment_sysrepl_office.py).
===========================================================================*/
#define EXS_SIDSTRING_FIRST_ALIAS_ORDINAL 1150
BOOL WINAPI ExAdvapiConvertStringSidToSidW(LPCWSTR stringSid, PSID *sid);

static EXS_PFN_ConvertStringSidToSidW volatile g_numericParser;

static EXS_PFN_ConvertStringSidToSidW NumericParser(void)
{
    EXS_PFN_ConvertStringSidToSidW found = g_numericParser;
    HMODULE advapi;
    if (found != NULL) return found;
    advapi = Advapi32();
    if (advapi == NULL) return NULL;
    found = (EXS_PFN_ConvertStringSidToSidW)GetProcAddress(advapi,
                                                           (LPCSTR)(ULONG_PTR)EXS_SIDSTRING_FIRST_ALIAS_ORDINAL);
    if (found == NULL) {                        /* a plain advapi32: its name is the original */
        found = (EXS_PFN_ConvertStringSidToSidW)GetProcAddress(advapi, "ConvertStringSidToSidW");
        if (found == ExAdvapiConvertStringSidToSidW) found = NULL;
    }
    if (found != NULL) InterlockedExchange((LONG volatile *)&g_numericParser, (LONG)(ULONG_PTR)found);
    return found;
}

/*===========================================================================
  ConvertStringSidToSidW (Windows XP's, @ 0x77df4437).
===========================================================================*/
BOOL WINAPI ExAdvapiConvertStringSidToSidW(LPCWSTR stringSid, PSID *sid)
{
    EXS_PFN_ConvertStringSidToSidW numericParser;
    DWORD error;
    BOOL converted = FALSE, forestRootNeeded;
    ULONG index;

    if (stringSid == NULL || sid == NULL) {
        SetLastError(EXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    numericParser = NumericParser();
    if (numericParser == NULL) {
        SetLastError(EXS_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    /* The numeric form, with XP's rule that the whole string is the SID. */
    if (numericParser(stringSid, sid)) {
        SetLastError(EXS_ERROR_SUCCESS);
        return TRUE;
    }
    error = GetLastError();

    /* An SDDL SID string. SA and EA need the forest root domain's SID, which
       is looked for (once found, kept) before the table is built. */
    forestRootNeeded = StartsWithLetters(stringSid, kSidAliases[6].letters) ||      /* EA */
                       StartsWithLetters(stringSid, kSidAliases[5].letters);        /* SA */
    if (forestRootNeeded) {
        BOOL rootKnown;
        AcquireTableLock();
        rootKnown = g_rootDomainSidKnown && IsValidSid(g_rootDomainSid);
        LeaveCriticalSection(&g_tableLock);
        if (!rootKnown) FindForestRootDomainSid();
    }
    AcquireTableLock();
    RebuildAliasTable();
    for (index = 0; index < EXS_SID_ALIAS_COUNT; index++)
        if (g_aliasSids[index].known && StartsWithLetters(stringSid, kSidAliases[index].letters))
            break;
    if (index < EXS_SID_ALIAS_COUNT) {
        if (WideLength(stringSid) != EXS_ALIAS_LETTERS) {
            error = EXS_ERROR_INVALID_SID;          /* "WDX", "WD ": more than the two letters */
        } else {
            ULONG sidBytes = GetLengthSid(g_aliasSids[index].sid);
            PSID copy = LocalAlloc(EXS_LPTR, sidBytes);
            if (copy == NULL) {
                error = EXS_ERROR_NOT_ENOUGH_MEMORY;
            } else {
                CopyBytes((BYTE *)copy, g_aliasSids[index].sid, sidBytes);
                *sid = copy;
                error = EXS_ERROR_SUCCESS;
                converted = TRUE;
            }
        }
    }
    LeaveCriticalSection(&g_tableLock);
    SetLastError(error);
    return converted;
}

/*===========================================================================
  ConvertStringSidToSidA (Windows XP's, @ 0x77e14c6c).
===========================================================================*/
BOOL WINAPI ExAdvapiConvertStringSidToSidA(LPCSTR stringSid, PSID *sid)
{
    WCHAR *wideSid;
    int wideLength;
    BOOL converted;

    if (stringSid == NULL || sid == NULL) {
        SetLastError(EXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* The ANSI code page, as XP's RtlAnsiStringToUnicodeString. */
    wideLength = ExCoreAnsiToWide(stringSid, -1, NULL, 0);
    if (wideLength <= 0) {
        SetLastError(EXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    wideSid = (WCHAR *)LocalAlloc(EXS_LPTR, (SIZE_T)wideLength * sizeof(WCHAR));
    if (wideSid == NULL) {
        SetLastError(EXS_ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ExCoreAnsiToWide(stringSid, -1, wideSid, wideLength);
    converted = ExAdvapiConvertStringSidToSidW(wideSid, sid);
    LocalFree(wideSid);
    if (!converted) return FALSE;
    SetLastError(EXS_ERROR_SUCCESS);
    return converted;
}

/*===========================================================================
  The table for the text of security descriptors (exadvapi_sddl.c; the
  contract is in exadvapi_sidstring.h).

  Windows XP asks LSA for the domains before every such conversion
  (InitializeSidLookupTable). Here LSA is asked when a conversion first meets a
  user or group that depends on the answer: the texts Windows and its drivers
  use name well-known groups only, and they are also converted early in the
  start of Windows, before there is an LSA to ask.
===========================================================================*/
void ExsBeginAliasUse(EXS_ALIAS_SIDS *aliases)
{
    ULONG index;

    aliases->domainsLearned = aliases->forestRootSought = FALSE;
    for (index = 0; index < EXS_SID_ALIAS_COUNT; index++)
        aliases->known[index] = BuildWellKnownSid(&kSidAliases[index], aliases->sids[index]);
}

/* Every entry as LSA's answers give it now, once for a conversion. With
   `forestRoot` -- a user or group of the forest's root domain is asked for --
   that domain's SID is looked for first, unless it is known. */
static void LearnDomainSids(EXS_ALIAS_SIDS *aliases, BOOL forestRoot)
{
    ULONG index;

    if (aliases->domainsLearned && (!forestRoot || aliases->forestRootSought)) return;
    if (forestRoot) {
        BOOL rootKnown;
        aliases->forestRootSought = TRUE;
        AcquireTableLock();
        rootKnown = g_rootDomainSidKnown && IsValidSid(g_rootDomainSid);
        LeaveCriticalSection(&g_tableLock);
        if (!rootKnown) FindForestRootDomainSid();
    }
    AcquireTableLock();
    RebuildAliasTable();
    for (index = 0; index < EXS_SID_ALIAS_COUNT; index++) {
        aliases->known[index] = g_aliasSids[index].known;
        if (g_aliasSids[index].known) CopyBytes(aliases->sids[index], g_aliasSids[index].sid, EXS_ALIAS_SID_BYTES);
    }
    LeaveCriticalSection(&g_tableLock);
    aliases->domainsLearned = TRUE;
}

/* The table entry whose two letters `text` starts with; EXS_SID_ALIAS_COUNT
   when there is none. */
static ULONG AliasOfText(LPCWSTR text)
{
    ULONG index;
    for (index = 0; index < EXS_SID_ALIAS_COUNT; index++)
        if (StartsWithLetters(text, kSidAliases[index].letters)) break;
    return index;
}

/*
 * Where a numeric SID ("S-1-5-32-544") ends inside the text of a security
 * descriptor, by Windows XP's rule (LocalConvertStringSidToSid): at the end of
 * the text, a blank, a semicolon, a closing parenthesis, or where the next part
 * of the descriptor begins ("D:", "G:", "O:" or "S:"). Any other character that
 * is no part of a number belongs to the SID -- and makes it an invalid one.
 */
static LPCWSTR EndOfNumericSid(LPCWSTR text)
{
    for (; *text != 0 && *text != ' ' && *text != ';' && *text != ')'; text++)
        if (text[1] == ':' && (*text == 'D' || *text == 'G' || *text == 'O' || *text == 'S')) break;
    return text;
}

DWORD ExsSidFromText(EXS_ALIAS_SIDS *aliases, LPCWSTR text, PSID *sid, LPCWSTR *end)
{
    EXS_PFN_ConvertStringSidToSidW numericParser;
    WCHAR *numericText;
    ULONG  index, length;
    DWORD  error;

    *sid = NULL;
    if (text[0] == 0 || text[1] == 0) return EXS_ERROR_NONE_MAPPED;

    index = AliasOfText(text);
    if (index < EXS_SID_ALIAS_COUNT) {
        if (!aliases->known[index]) LearnDomainSids(aliases, kSidAliases[index].base == ExsForestRootDomain);
        if (aliases->known[index]) {
            length = GetLengthSid(aliases->sids[index]);
            *sid = LocalAlloc(EXS_LPTR, length);
            if (*sid == NULL) return EXS_ERROR_NOT_ENOUGH_MEMORY;
            CopyBytes((BYTE *)*sid, aliases->sids[index], length);
            *end = text + EXS_ALIAS_LETTERS;
            return EXS_ERROR_SUCCESS;
        }
        /* A group of a domain this machine is not in: read on as a number, and
           so refused, as Windows XP does. */
    }

    numericParser = NumericParser();
    if (numericParser == NULL) return EXS_ERROR_PROC_NOT_FOUND;
    *end = EndOfNumericSid(text);
    length = (ULONG)(*end - text);
    numericText = (WCHAR *)LocalAlloc(EXS_LPTR, (length + 1) * sizeof(WCHAR));
    if (numericText == NULL) return EXS_ERROR_NOT_ENOUGH_MEMORY;
    CopyBytes((BYTE *)numericText, (const BYTE *)text, length * sizeof(WCHAR));
    error = EXS_ERROR_SUCCESS;
    if (!numericParser(numericText, sid)) {
        error = GetLastError();
        if (error == EXS_ERROR_SUCCESS) error = EXS_ERROR_INVALID_SID;
        *sid = NULL;
    }
    LocalFree(numericText);
    return error;
}

/* The relative IDs of the forest root domain's groups: a SID that ends with one
   of them makes Windows XP look for that domain. */
static BOOL EndsLikeForestRootGroup(PSID sid)
{
    const BYTE *bytes = (const BYTE *)sid;
    ULONG       subAuthorityCount = bytes[1], relativeId;

    if (subAuthorityCount == 0) return FALSE;
    relativeId = ((const ULONG *)(bytes + EXS_SID_HEADER_BYTES))[subAuthorityCount - 1];
    return relativeId == kSidAliases[5].relativeId || relativeId == kSidAliases[6].relativeId;      /* SA, EA */
}

/* TRUE for S-1-5-21-...: a user or group of a domain or of a machine, the only
   SIDs whose letters depend on what LSA says. */
static BOOL IsAccountOfADomain(PSID sid)
{
    const BYTE *bytes = (const BYTE *)sid;
    return bytes[1] > 1 && bytes[2] == 0 && bytes[3] == 0 && bytes[4] == 0 && bytes[5] == 0 && bytes[6] == 0 &&
           bytes[7] == 5 && ((const ULONG *)(bytes + EXS_SID_HEADER_BYTES))[0] == 21;
}

BOOL ExsLettersOfSid(EXS_ALIAS_SIDS *aliases, PSID sid, WCHAR letters[EXS_ALIAS_LETTERS + 1])
{
    ULONG index, letter;

    if (IsAccountOfADomain(sid)) LearnDomainSids(aliases, EndsLikeForestRootGroup(sid));
    for (index = 0; index < EXS_SID_ALIAS_COUNT; index++) {
        if (!aliases->known[index] || !EqualSid(sid, aliases->sids[index])) continue;
        for (letter = 0; letter <= EXS_ALIAS_LETTERS; letter++) letters[letter] = kSidAliases[index].letters[letter];
        return TRUE;
    }
    return FALSE;
}
