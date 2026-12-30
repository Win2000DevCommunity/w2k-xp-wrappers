/*===========================================================================
  exadvapi_serviceaccounts.c -- services that run as Windows XP's LocalService
                                and NetworkService: their account as programs
                                name it, and as Windows 2000's service
                                controller needs it.

  TWO NAMES
  ---------
  A program registers such a service with "NT AUTHORITY\NetworkService", and on
  Windows XP that name stays in the service's ObjectName. Windows 2000's service
  controller (services.exe 5.0.2195.6700 and .7035) gives a service with any
  account a dependency on Net Logon, unless the account is "LocalSystem" or
  begins with ".\"; and Net Logon does not run on a machine without a domain.
  So the registry has ".\NetworkService" here, the same account, and the
  functions of advapi32 that take or give a service's account stand between the
  two names.

  It has to be there before the first start. RStartServiceW ->
  ScStartServiceAndDependencies -> ScSetServiceStartRequest marks the service
  and walks its start dependencies, then calls ScCheckNetLogonDepend, which
  reads ObjectName and creates a DEPEND_RECORD of type 0x80 on NetLogon's record
  in the service's list in memory. ScDependenciesStarted finds NetLogon stopped,
  and the start fails with ERROR_SERVICE_DEPENDENCY_FAIL. The record stays: a
  later start, with the ObjectName rewritten meanwhile, walks the same list and
  fails the same way until Windows is started again (only
  ScDeleteStartDependencies, run when the dependencies are changed, removes it).

  WHAT EACH FUNCTION DOES
  -----------------------
  CreateServiceW / A        the controller gets the name Windows XP documents,
                            whichever way it is spelled (below), and accepts it
                            because LsaLookupNames knows the accounts
                            (exadvapi_sid.c). Before the handle is returned,
                            the registry has the ".\" form.
  ChangeServiceConfigW / A  a program that installs a service again, or repairs
                            it, gives the account the service has already, and
                            no password. The controller compares the two names
                            (ScValidateAndChangeAccount): the same one needs no
                            password, a new one does, on both systems. So it is
                            asked with the name in the registry first, and with
                            the documented one when the service has another
                            account. Without that the repair of Office 2010
                            ended with Windows Installer's error 1923 ("Service
                            ... could not be installed") and 1603.
  QueryServiceConfigW / A   answer with the name Windows XP has. Programs pass
                            it on: to LookupAccountName, to give the service
                            access to a file, or to CreateService, when Windows
                            Installer makes a removed service again.
  StartServiceW / A         for services registered by any other means (a .reg
                            file, a setup that writes the key itself): one pass
                            over the service database before the start.
  ExWatchServiceAccountNames, in ExSvcHost, for services whose start never comes
                            through advapi32: an automatic one at the next start
                            of Windows.

  THE SPELLINGS
  -------------
  "NT AUTHORITY\NetworkService", "NT AUTHORITY\NETWORK SERVICE" -- the name
  LookupAccountSid gives, which installers made with WiX use --, and both with
  the authority as this Windows calls it ("NT-AUTORITAET\..."). Windows XP's
  controller takes them all. In any language, then: the names of the accounts
  themselves are the same everywhere, and the authority's comes from the system.

  Calls about every other account go to the originals untouched.
===========================================================================*/
#include "excore.h"
#include "exadvapi_serviceaccounts.h"

typedef HANDLE EXSC_HANDLE;

__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, const WCHAR *subKey, DWORD options, DWORD access, HANDLE *result);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HANDLE key, DWORD index, WCHAR *name, DWORD *nameLength, DWORD *reserved, WCHAR *className,
                                                   DWORD *classLength, void *lastWrite);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE key, const WCHAR *name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE key, const WCHAR *name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegNotifyChangeKeyValue(HANDLE key, BOOL watchSubtree, DWORD filter, HANDLE event, BOOL asynchronous);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(void *security, BOOL manualReset, BOOL initialState, const WCHAR *name);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, const char *source, int sourceLength, WCHAR *target,
                                                         int targetLength);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);

#define KEY_LOCAL_MACHINE               ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_READ_                       0x20019u        /* STANDARD_READ | QUERY_VALUE | ENUMERATE_SUB_KEYS | NOTIFY */
#define KEY_QUERY_AND_SET_VALUES        0x00003u
#define REG_SZ_                         1u
#define REG_NOTIFY_NAMES_AND_VALUES     0x00000005u     /* REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET */
#define WAIT_OBJECT_0_                  0u
#define WAIT_FOR_EVER                   0xFFFFFFFFu
#define ERROR_INSUFFICIENT_BUFFER_      122u
#define ERROR_PROC_NOT_FOUND_           127u
#define ERROR_INVALID_SERVICE_ACCOUNT_  1057u
#define ANSI_CODE_PAGE                  0u              /* CP_ACP */
#define SERVICE_NAME_CHARACTERS         257u            /* winsvc.h: at most 256 */
#define ACCOUNT_CHARACTERS              128u            /* none of the names is longer */

/*---------------------------------------------------------------------------
  The names.
---------------------------------------------------------------------------*/
typedef struct {
    ULONG        RelativeId;                            /* S-1-5-19, S-1-5-20                 */
    const WCHAR *InRegistry, *Documented;               /* for the controller; for programs   */
    const char  *InRegistryA, *DocumentedA;
} ACCOUNT_NAMES;

static const ACCOUNT_NAMES kAccounts[] = {
    { 19, L".\\LocalService",   L"NT AUTHORITY\\LocalService",   ".\\LocalService",   "NT AUTHORITY\\LocalService"   },
    { 20, L".\\NetworkService", L"NT AUTHORITY\\NetworkService", ".\\NetworkService", "NT AUTHORITY\\NetworkService" },
};
#define ACCOUNTS                        (sizeof(kAccounts) / sizeof(kAccounts[0]))

/* The names in the table are ASCII, so only A to Z have to be folded. */
static WCHAR LowerCase(WCHAR character) { return character >= 'A' && character <= 'Z' ? (WCHAR)(character + ('a' - 'A')) : character; }

static BOOL IsSameName(const WCHAR *left, const WCHAR *right)
{
    for (; LowerCase(*left) == LowerCase(*right); left++, right++) if (*left == 0) return TRUE;
    return FALSE;
}

/* The account a name means, in any spelling Windows XP takes and in the form in the registry. NULL: another one. */
static const ACCOUNT_NAMES *AccountOf(const WCHAR *name)
{
    ULONG relativeId, index;
    if (name == NULL) return NULL;
    relativeId = ExServiceAccountOfQualifiedName(name);
    for (index = 0; index < ACCOUNTS; index++)
        if (kAccounts[index].RelativeId == relativeId || IsSameName(name, kAccounts[index].InRegistry)) return &kAccounts[index];
    return NULL;
}

static const ACCOUNT_NAMES *AccountOfAnsi(const char *name)
{
    WCHAR wide[ACCOUNT_CHARACTERS];
    if (name == NULL || MultiByteToWideChar(ANSI_CODE_PAGE, 0, name, -1, wide, ACCOUNT_CHARACTERS) <= 0) return NULL;
    return AccountOf(wide);
}

/*---------------------------------------------------------------------------
  The service database: HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services.
---------------------------------------------------------------------------*/
static HANDLE OpenServices(void)
{
    HANDLE services = NULL;
    return RegOpenKeyExW(KEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ_, &services) == 0 ? services : NULL;
}

/* Writes the ".\" form over any other name of one of the two accounts. TRUE: it has. */
static BOOL PutNameForController(HANDLE services, const WCHAR *serviceName)
{
    WCHAR objectName[ACCOUNT_CHARACTERS];
    DWORD bytes = sizeof(objectName) - sizeof(WCHAR), type = 0;
    const ACCOUNT_NAMES *account = NULL;
    HANDLE service = NULL;
    BOOL isRewritten = FALSE;
    if (RegOpenKeyExW(services, serviceName, 0, KEY_QUERY_AND_SET_VALUES, &service) != 0) return FALSE;     /* no access, or no service */
    if (RegQueryValueExW(service, L"ObjectName", NULL, &type, (BYTE *)objectName, &bytes) == 0 && type == REG_SZ_) {
        objectName[bytes / sizeof(WCHAR)] = 0;
        account = AccountOf(objectName);
        if (account != NULL && !IsSameName(objectName, account->InRegistry)) {
            for (bytes = 0; account->InRegistry[bytes] != 0; bytes++) { }
            isRewritten = RegSetValueExW(service, L"ObjectName", 0, REG_SZ_, (const BYTE *)account->InRegistry,
                                         (bytes + 1) * sizeof(WCHAR)) == 0;
        }
    }
    RegCloseKey(service);
    return isRewritten;
}

/* One pass over all services; how many were rewritten. */
ULONG WINAPI ExRewriteAccountServicesToDotForm(void)
{
    HANDLE services = OpenServices();
    WCHAR serviceName[SERVICE_NAME_CHARACTERS];
    DWORD index, characters;
    ULONG rewritten = 0;
    if (services == NULL) return 0;
    for (index = 0; characters = SERVICE_NAME_CHARACTERS,
                    RegEnumKeyExW(services, index, serviceName, &characters, NULL, NULL, NULL, NULL) == 0; index++)
        if (PutNameForController(services, serviceName)) rewritten++;
    RegCloseKey(services);
    return rewritten;
}

/* The same for the service with this name, or for all of them. */
static void PutNamesForController(const WCHAR *serviceName)
{
    DWORD error = GetLastError();                       /* the program sees the original's */
    HANDLE services;
    if (serviceName == NULL) {
        ExRewriteAccountServicesToDotForm();
    } else if ((services = OpenServices()) != NULL) {
        PutNameForController(services, serviceName);
        RegCloseKey(services);
    }
    SetLastError(error);
}

/* Runs on a thread of ExSvcHost's for as long as the service database can be watched.

   The notification is armed before each pass and waited for after it. CreateService writes a new
   service's values one after the other, and a pass that runs on the first of them may come before
   ObjectName is written; a change made after the pass and before a wait that arms it would go
   unseen until the next change anywhere in the database. */
VOID WINAPI ExWatchServiceAccountNames(void)
{
    HANDLE services = OpenServices(), changed = services != NULL ? CreateEventW(NULL, FALSE, FALSE, NULL) : NULL;
    if (changed == NULL) {
        ExRewriteAccountServicesToDotForm();            /* at least what is there now */
    } else {
        while (RegNotifyChangeKeyValue(services, TRUE, REG_NOTIFY_NAMES_AND_VALUES, changed, TRUE) == 0) {
            ExRewriteAccountServicesToDotForm();
            if (WaitForSingleObject(changed, WAIT_FOR_EVER) != WAIT_OBJECT_0_) break;
        }
        CloseHandle(changed);
    }
    if (services != NULL) RegCloseKey(services);
}

/*---------------------------------------------------------------------------
  The originals: Windows 2000's routines, which the augmented advapi32 keeps
  under ordinals without a name. The order is a contract with
  tools/augment_sysrepl_office.py: ADVAPI32_SERVICE_REDIRECTS from its entry 3
  (the three before it are exadvapi_svcsession.c's), and
  ADVAPI32_SERVICE_QUERY_REDIRECTS.
---------------------------------------------------------------------------*/
typedef EXSC_HANDLE (WINAPI *CREATE_SERVICE_W)(EXSC_HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD, const WCHAR *,
                                               const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *);
typedef EXSC_HANDLE (WINAPI *CREATE_SERVICE_A)(EXSC_HANDLE, const char *, const char *, DWORD, DWORD, DWORD, DWORD, const char *,
                                               const char *, DWORD *, const char *, const char *, const char *);
typedef BOOL (WINAPI *CHANGE_CONFIG_W)(EXSC_HANDLE, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *,
                                       const WCHAR *, const WCHAR *);
typedef BOOL (WINAPI *CHANGE_CONFIG_A)(EXSC_HANDLE, DWORD, DWORD, DWORD, const char *, const char *, DWORD *, const char *, const char *,
                                       const char *, const char *);
typedef BOOL (WINAPI *START_SERVICE)(EXSC_HANDLE, DWORD, const void *);
typedef BOOL (WINAPI *QUERY_CONFIG)(EXSC_HANDLE, void *, DWORD, DWORD *);

enum { CREATE_W, CREATE_A, CHANGE_W, CHANGE_A, START_W, START_A, QUERY_W, QUERY_A, ORIGINALS };
static const struct { USHORT Ordinal; const char *Name; const void *Here; } kOriginals[ORIGINALS] = {
    { 1163, "CreateServiceW",       (const void *)ExAdvapiCreateServiceW       },
    { 1164, "CreateServiceA",       (const void *)ExAdvapiCreateServiceA       },
    { 1165, "ChangeServiceConfigW", (const void *)ExAdvapiChangeServiceConfigW },
    { 1166, "ChangeServiceConfigA", (const void *)ExAdvapiChangeServiceConfigA },
    { 1167, "StartServiceW",        (const void *)ExAdvapiStartServiceW        },
    { 1168, "StartServiceA",        (const void *)ExAdvapiStartServiceA        },
    { 1200, "QueryServiceConfigW",  (const void *)ExAdvapiQueryServiceConfigW  },
    { 1201, "QueryServiceConfigA",  (const void *)ExAdvapiQueryServiceConfigA  },
};
static void *volatile g_originals[ORIGINALS];

/* NULL, with the last error set: an advapi32 that sends the name here has not kept its own routine. */
static void *Original(ULONG which)
{
    void *found = g_originals[which];
    HANDLE advapi;
    if (found != NULL) return found;
    advapi = GetModuleHandleW(L"advapi32.dll");
    if (advapi != NULL) {
        found = (void *)GetProcAddress(advapi, (const char *)(ULONG_PTR)kOriginals[which].Ordinal);
        if (found == NULL) found = (void *)GetProcAddress(advapi, kOriginals[which].Name);          /* Windows 2000's advapi32 as it was */
        if (found == kOriginals[which].Here) found = NULL;
    }
    if (found != NULL) InterlockedExchange((LONG volatile *)&g_originals[which], (LONG)(ULONG_PTR)found);
    else SetLastError(ERROR_PROC_NOT_FOUND_);
    return found;
}

/*---------------------------------------------------------------------------
  CreateService.
---------------------------------------------------------------------------*/
EXSC_HANDLE WINAPI ExAdvapiCreateServiceW(EXSC_HANDLE manager, const WCHAR *serviceName, const WCHAR *displayName, DWORD access, DWORD type,
                                          DWORD startType, DWORD errorControl, const WCHAR *program, const WCHAR *group, DWORD *tag,
                                          const WCHAR *dependencies, const WCHAR *accountName, const WCHAR *password)
{
    CREATE_SERVICE_W original = (CREATE_SERVICE_W)Original(CREATE_W);
    const ACCOUNT_NAMES *account = AccountOf(accountName);
    EXSC_HANDLE service;
    if (original == NULL) return NULL;
    service = original(manager, serviceName, displayName, access, type, startType, errorControl, program, group, tag, dependencies,
                       account != NULL ? account->Documented : accountName, password);
    if (service != NULL && account != NULL) PutNamesForController(serviceName);
    return service;
}

EXSC_HANDLE WINAPI ExAdvapiCreateServiceA(EXSC_HANDLE manager, const char *serviceName, const char *displayName, DWORD access, DWORD type,
                                          DWORD startType, DWORD errorControl, const char *program, const char *group, DWORD *tag,
                                          const char *dependencies, const char *accountName, const char *password)
{
    CREATE_SERVICE_A original = (CREATE_SERVICE_A)Original(CREATE_A);
    const ACCOUNT_NAMES *account = AccountOfAnsi(accountName);
    WCHAR wideName[SERVICE_NAME_CHARACTERS];
    EXSC_HANDLE service;
    if (original == NULL) return NULL;
    service = original(manager, serviceName, displayName, access, type, startType, errorControl, program, group, tag, dependencies,
                       account != NULL ? account->DocumentedA : accountName, password);
    /* The controller makes the service's name from the ANSI one in the same way. */
    if (service != NULL && account != NULL)
        PutNamesForController(MultiByteToWideChar(ANSI_CODE_PAGE, 0, serviceName, -1, wideName, SERVICE_NAME_CHARACTERS) > 0 ? wideName : NULL);
    return service;
}

/*---------------------------------------------------------------------------
  ChangeServiceConfig. A handle does not say which service it is, so all are
  looked at: before, because the controller compares the names letter by letter,
  and after a change, which may be followed by a start.
---------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiChangeServiceConfigW(EXSC_HANDLE service, DWORD type, DWORD startType, DWORD errorControl, const WCHAR *program,
                                         const WCHAR *group, DWORD *tag, const WCHAR *dependencies, const WCHAR *accountName,
                                         const WCHAR *password, const WCHAR *displayName)
{
    CHANGE_CONFIG_W original = (CHANGE_CONFIG_W)Original(CHANGE_W);
    const ACCOUNT_NAMES *account = AccountOf(accountName);
    if (original == NULL) return FALSE;
    if (account == NULL)
        return original(service, type, startType, errorControl, program, group, tag, dependencies, accountName, password, displayName);
    PutNamesForController(NULL);
    if (original(service, type, startType, errorControl, program, group, tag, dependencies, account->InRegistry, password, displayName))
        return TRUE;                                    /* the account it has had */
    if (GetLastError() != ERROR_INVALID_SERVICE_ACCOUNT_ ||
        !original(service, type, startType, errorControl, program, group, tag, dependencies, account->Documented, password, displayName))
        return FALSE;
    PutNamesForController(NULL);
    return TRUE;
}

BOOL WINAPI ExAdvapiChangeServiceConfigA(EXSC_HANDLE service, DWORD type, DWORD startType, DWORD errorControl, const char *program,
                                         const char *group, DWORD *tag, const char *dependencies, const char *accountName,
                                         const char *password, const char *displayName)
{
    CHANGE_CONFIG_A original = (CHANGE_CONFIG_A)Original(CHANGE_A);
    const ACCOUNT_NAMES *account = AccountOfAnsi(accountName);
    if (original == NULL) return FALSE;
    if (account == NULL)
        return original(service, type, startType, errorControl, program, group, tag, dependencies, accountName, password, displayName);
    PutNamesForController(NULL);
    if (original(service, type, startType, errorControl, program, group, tag, dependencies, account->InRegistryA, password, displayName))
        return TRUE;
    if (GetLastError() != ERROR_INVALID_SERVICE_ACCOUNT_ ||
        !original(service, type, startType, errorControl, program, group, tag, dependencies, account->DocumentedA, password, displayName))
        return FALSE;
    PutNamesForController(NULL);
    return TRUE;
}

/*---------------------------------------------------------------------------
  QueryServiceConfig. The answer is one block, the structure with the texts
  behind it; the longer name goes behind them.
---------------------------------------------------------------------------*/
typedef struct {                                        /* QUERY_SERVICE_CONFIGW and ..A */
    DWORD ServiceType, StartType, ErrorControl;
    void *Program, *Group;
    DWORD Tag;
    void *Dependencies, *Account, *DisplayName;
} SERVICE_CONFIG;

static ULONG CharacterAt(const void *text, ULONG index, ULONG characterBytes)
{
    return characterBytes == sizeof(WCHAR) ? ((const WCHAR *)text)[index] : ((const BYTE *)text)[index];
}

/* The characters of a text with the NUL at its end, or of a list of texts with the empty one at its end. */
static ULONG CharactersOf(const void *text, BOOL isList, ULONG characterBytes)
{
    ULONG count = 0;
    do {
        while (CharacterAt(text, count++, characterBytes) != 0) { }
    } while (isList && count != 1 && CharacterAt(text, count, characterBytes) != 0);
    return isList ? count + 1 : count;
}

/* The bytes from the beginning of the block to the end of its last text. */
static DWORD UsedBytes(const SERVICE_CONFIG *config, ULONG characterBytes)
{
    const void *texts[5];
    DWORD used = sizeof(*config), end;
    ULONG which;
    texts[0] = config->Program;
    texts[1] = config->Group;
    texts[2] = config->Account;
    texts[3] = config->DisplayName;
    texts[4] = config->Dependencies;
    for (which = 0; which < sizeof(texts) / sizeof(texts[0]); which++) {
        if (texts[which] == NULL) continue;
        end = (DWORD)((const BYTE *)texts[which] - (const BYTE *)config) + CharactersOf(texts[which], which == 4, characterBytes) * characterBytes;
        if (end > used) used = end;
    }
    return used;
}

/* The documented name when the answer has the one for the controller, and its bytes; NULL: the answer stays as it is. */
static const void *DocumentedName(const SERVICE_CONFIG *config, ULONG characterBytes, DWORD *bytes)
{
    const void *name;
    ULONG which, at, character;
    for (which = 0; which < ACCOUNTS && config->Account != NULL; which++) {
        for (at = 0; character = CharacterAt(config->Account, at, characterBytes),
                     LowerCase((WCHAR)character) == LowerCase((WCHAR)(BYTE)kAccounts[which].InRegistryA[at]) && character != 0; at++) { }
        if (character != 0 || kAccounts[which].InRegistryA[at] != 0) continue;
        name = characterBytes == sizeof(WCHAR) ? (const void *)kAccounts[which].Documented : (const void *)kAccounts[which].DocumentedA;
        *bytes = CharactersOf(name, FALSE, characterBytes) * characterBytes;
        return name;
    }
    return NULL;
}

/* How many bytes the whole answer has, for a program that has given room for less. */
static DWORD BytesForAnswer(QUERY_CONFIG original, EXSC_HANDLE service, DWORD bytes, ULONG characterBytes)
{
    SERVICE_CONFIG *config = (SERVICE_CONFIG *)LocalAlloc(0, bytes);
    DWORD needed = bytes, nameBytes;
    if (config == NULL) return bytes;
    if (original(service, config, bytes, &needed)) {
        needed = bytes;
        if (DocumentedName(config, characterBytes, &nameBytes) != NULL) needed = UsedBytes(config, characterBytes) + nameBytes;
    }
    LocalFree(config);
    return needed > bytes ? needed : bytes;
}

static BOOL QueryConfig(ULONG which, EXSC_HANDLE service, SERVICE_CONFIG *config, DWORD bytes, DWORD *needed, ULONG characterBytes)
{
    QUERY_CONFIG original = (QUERY_CONFIG)Original(which);
    const BYTE *name;
    DWORD used, nameBytes, index;
    if (original == NULL) return FALSE;
    if (!original(service, config, bytes, needed)) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER_) return FALSE;
        *needed = BytesForAnswer(original, service, *needed, characterBytes);
        SetLastError(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    name = (const BYTE *)DocumentedName(config, characterBytes, &nameBytes);
    if (name == NULL) return TRUE;
    used = UsedBytes(config, characterBytes);
    *needed = used + nameBytes;
    if (used > bytes || nameBytes > bytes - used) {     /* as the controller leaves it, when there is not enough room */
        config->Program = config->Group = config->Dependencies = config->Account = config->DisplayName = NULL;
        SetLastError(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    config->Account = (BYTE *)config + used;
    for (index = 0; index < nameBytes; index++) ((BYTE *)config->Account)[index] = name[index];
    return TRUE;
}

BOOL WINAPI ExAdvapiQueryServiceConfigW(EXSC_HANDLE service, void *config, DWORD bytes, DWORD *needed)
{
    return QueryConfig(QUERY_W, service, (SERVICE_CONFIG *)config, bytes, needed, sizeof(WCHAR));
}

BOOL WINAPI ExAdvapiQueryServiceConfigA(EXSC_HANDLE service, void *config, DWORD bytes, DWORD *needed)
{
    return QueryConfig(QUERY_A, service, (SERVICE_CONFIG *)config, bytes, needed, sizeof(char));
}

/*---------------------------------------------------------------------------
  StartService.
---------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiStartServiceW(EXSC_HANDLE service, DWORD argumentCount, const WCHAR **arguments)
{
    START_SERVICE original = (START_SERVICE)Original(START_W);
    if (original == NULL) return FALSE;
    PutNamesForController(NULL);
    return original(service, argumentCount, arguments);
}

BOOL WINAPI ExAdvapiStartServiceA(EXSC_HANDLE service, DWORD argumentCount, const char **arguments)
{
    START_SERVICE original = (START_SERVICE)Original(START_A);
    if (original == NULL) return FALSE;
    PutNamesForController(NULL);
    return original(service, argumentCount, arguments);
}
