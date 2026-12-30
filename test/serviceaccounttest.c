/*===========================================================================
  serviceaccounttest.c -- SVCACCT.EXE: services that run as LocalService and
                          NetworkService, through advapi32's functions for
                          services, the same way on Windows XP SP3 and on
                          Windows 2000 with ExWrapper.

  WHY
  ---
  An installer registers such a service, changes it when the product is
  repaired, reads its settings to put them back, gives its account rights, and
  starts it. Windows 2000's service controller knows neither account, and what
  stands between it and programs (modules/exadvapi/exadvapi_serviceaccounts.c)
  has two names for each. The repair of Office 2010 failed over that: Windows
  Installer changed the service with the account it had already, and without a
  password.

  WHAT
  ----
  For both accounts, for each spelling of their names, for the W and the A
  functions:
    - the service is made, and QueryServiceConfig gives a name that
      LookupAccountName finds, the very one for "NT AUTHORITY\...", with the
      other texts whole and the right sizes;
    - it is changed with the same account, with no password and with an empty
      one;
    - it starts at once, and its process has the account's token;
    - it gets another account and its own again: refused without a password
      (ERROR_INVALID_SERVICE_ACCOUNT), done with an empty one.
  Two services of one account run at the same time, one ends and starts again,
  and the account can still log on when the last process it had is gone: all its
  processes share one logon session (modules/exsvcauth/exsvcauth.c).
  A service of the system logs both accounts on with LogonUser: the token is the
  account's, in that same session, and GetUserName gives its name.
  And for a while two threads change and start a service each, while two others
  read the settings with room for too little, for just enough and for more, and
  a service of the system logs both accounts on again and again.

  The service is this program with "/service"; it says in its exit code who it
  is. With "/stay" it runs until it is told to stop, with "/logon" it logs the
  accounts on. Every name comes from this Windows. Run it as an administrator.

  Output: "SVCACCT: PASS|FAIL|INFO ..." on the console and COM1, the last line
  "SVCACCT: RESULT pass=... fail=...". Exit code: the number of failed checks.
  /stress SECONDS: how long the threads work (30).
===========================================================================*/
#include "excore.h"

#define REPORT_PREFIX           "SVCACCT: "
#define TEXT_CHARACTERS         520u
#define LINE_BYTES              400u
#define CONFIG_BYTES            4096u
#define ENDS_WITHIN_MS          60000u
#define REMOVED_WITHIN_MS       20000u          /* a service that was just deleted: its process ends first */
#define ROUNDS_OF_TWO           4u
#define LOGON_THREADS           2u              /* in the service that logs the accounts on */
#define WORKERS                 2u              /* threads with a service of their own */
#define READERS                 2u

#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define ANSI_CODE_PAGE          0u
#define TOKEN_QUERY_            0x0008UL
#define TOKEN_USER_             1UL
#define SC_MANAGER_ALL_ACCESS_  0x000F003FUL
#define SERVICE_ALL_ACCESS_     0x000F01FFUL
#define SERVICE_OWN_PROCESS_    0x10UL
#define SERVICE_DEMAND_START_   3UL
#define SERVICE_ERROR_NORMAL_   1UL
#define SERVICE_NO_CHANGE_      0xFFFFFFFFUL
#define SERVICE_STOPPED_        1UL
#define SERVICE_RUNNING_        4UL
#define SERVICE_ACCEPT_STOP_    1UL
#define SERVICE_CONTROL_STOP_   1UL
#define ERROR_INSUFFICIENT_BUFFER_      122UL
#define ERROR_INVALID_SERVICE_ACCOUNT_  1057UL
#define ERROR_SERVICE_SPECIFIC_ERROR_   1066UL
#define ERROR_SERVICE_MARKED_FOR_DELETE_        1072UL
#define USER_NAME_IS_WRONG      1000UL          /* added to the service's exit code */
#define LOGON_IS_WRONG          5000UL          /* the exit code of the service that logs on: this, the number of
                                                   what was wrong (WRONG_...), and ten times the account's last digit */
enum { WRONG_LOGON = 1, WRONG_USER, WRONG_SESSION, WRONG_IMPERSONATION, WRONG_NAME };
#define LOGON_SERVICE_          5UL
#define TOKEN_STATISTICS_       10UL

typedef struct { DWORD Type, State, Accepted, Win32Exit, ServiceExit, CheckPoint, WaitHint; } SERVICE_STATUS_;
typedef struct { LPWSTR Name; VOID (WINAPI *Main)(DWORD, LPWSTR *); } SERVICE_ENTRY;
typedef struct { DWORD Type, StartType, ErrorControl; PVOID Program, Group; DWORD Tag; PVOID Dependencies, Account, DisplayName; } SERVICE_CONFIG;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, DWORD *);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE, DWORD, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI StartServiceCtrlDispatcherW(const SERVICE_ENTRY *);
__declspec(dllimport) HANDLE  WINAPI RegisterServiceCtrlHandlerW(LPCWSTR, VOID (WINAPI *)(DWORD));
__declspec(dllimport) BOOL    WINAPI SetServiceStatus(HANDLE, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE, DWORD, PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI GetUserNameW(LPWSTR, DWORD *);
__declspec(dllimport) BOOL    WINAPI LogonUserW(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI ImpersonateLoggedOnUser(HANDLE);
__declspec(dllimport) BOOL    WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL    WINAPI LookupAccountNameW(LPCWSTR, LPCWSTR, PVOID, DWORD *, LPWSTR, DWORD *, DWORD *);
__declspec(dllimport) BOOL    WINAPI LookupAccountSidW(LPCWSTR, PVOID, LPWSTR, DWORD *, LPWSTR, DWORD *, DWORD *);

/* The functions under test, by name from advapi32.dll. */
static HANDLE (WINAPI *g_createW)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, DWORD *, LPCWSTR, LPCWSTR, LPCWSTR);
static HANDLE (WINAPI *g_createA)(HANDLE, LPCSTR, LPCSTR, DWORD, DWORD, DWORD, DWORD, LPCSTR, LPCSTR, DWORD *, LPCSTR, LPCSTR, LPCSTR);
static BOOL (WINAPI *g_changeW)(HANDLE, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, DWORD *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
static BOOL (WINAPI *g_changeA)(HANDLE, DWORD, DWORD, DWORD, LPCSTR, LPCSTR, DWORD *, LPCSTR, LPCSTR, LPCSTR, LPCSTR);
static BOOL (WINAPI *g_queryW)(HANDLE, PVOID, DWORD, DWORD *);
static BOOL (WINAPI *g_queryA)(HANDLE, PVOID, DWORD, DWORD *);

static LONG volatile g_passed, g_failed;
static HANDLE g_manager;
static WCHAR  g_program[TEXT_CHARACTERS];       /* "...\SVCACCT.EXE" /service */

/*---------------------------------------------------------------------------
  The report.
---------------------------------------------------------------------------*/
static char *PutText(char *to, const char *text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

static char *PutWide(char *to, const WCHAR *text)
{
    for (; *text != 0; text++) *to++ = *text < 0x7F ? (char)*text : '?';
    *to = 0;
    return to;
}

static char *PutNumber(char *to, DWORD number)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

static void Say(const char *line)
{
    DWORD length = 0, written, attempt;
    HANDLE port = INVALID_HANDLE_VALUE;
    while (line[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), line, length, &written, NULL);
    for (attempt = 0; attempt < 50 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port == INVALID_HANDLE_VALUE) return;
    WriteFile(port, line, length, &written, NULL);
    CloseHandle(port);
}

/* What is checked now: "NT AUTHORITY\NetworkService, A". */
static char g_subject[LINE_BYTES / 2];

static BOOL Check(BOOL isRight, const char *check, DWORD number)
{
    char line[LINE_BYTES], *end = PutText(line, isRight ? REPORT_PREFIX "PASS " : REPORT_PREFIX "FAIL ");
    end = PutText(PutText(PutText(end, g_subject), ": "), check);
    PutText(PutNumber(PutText(end, " "), number), "\r\n");
    InterlockedIncrement(isRight ? &g_passed : &g_failed);
    Say(line);
    return isRight;
}

/*---------------------------------------------------------------------------
  The accounts.
---------------------------------------------------------------------------*/
enum { LOCAL_SYSTEM = 18, LOCAL_SERVICE = 19, NETWORK_SERVICE = 20 };   /* S-1-5-... */
typedef struct { BYTE Revision, Count, Authority[6]; DWORD Relative; } ONE_PART_SID;

static ULONG LengthOf(const WCHAR *text) { ULONG length = 0; while (text[length] != 0) length++; return length; }

static WCHAR *Append(WCHAR *text, const WCHAR *more)
{
    ULONG at = LengthOf(text), index;
    for (index = 0; more[index] != 0; index++) text[at + index] = more[index];
    text[at + index] = 0;
    return text;
}

/* The name of an account as this Windows says it, with its authority. */
static void NameFromSid(DWORD relative, WCHAR *name)
{
    ONE_PART_SID sid = { 1, 1, { 0, 0, 0, 0, 0, 5 }, 0 };
    WCHAR account[80], authority[80];
    DWORD accountCharacters = 80, authorityCharacters = 80, use;
    sid.Relative = relative;
    name[0] = 0;
    if (!LookupAccountSidW(NULL, &sid, account, &accountCharacters, authority, &authorityCharacters, &use)) return;
    Append(Append(Append(name, authority), L"\\"), account);
}

/* Which account a name is for LookupAccountName: 18, 19, 20, or 0. */
static DWORD AccountOf(const WCHAR *name)
{
    union { BYTE Bytes[80]; ONE_PART_SID Sid; } found;
    WCHAR authority[80];
    DWORD bytes = sizeof(found), characters = 80, use;
    if (lstrcmpiW(name, L"LocalSystem") == 0) return LOCAL_SYSTEM;
    if (!LookupAccountNameW(NULL, name, &found, &bytes, authority, &characters, &use)) return 0;
    return found.Sid.Count == 1 && found.Sid.Authority[5] == 5 ? found.Sid.Relative : 0;
}

/*---------------------------------------------------------------------------
  The functions, W or A. A text that is NULL stays NULL.
---------------------------------------------------------------------------*/
static LPCSTR Narrow(const WCHAR *wide, char *narrow)
{
    if (wide == NULL) return NULL;
    narrow[0] = 0;
    WideCharToMultiByte(ANSI_CODE_PAGE, 0, wide, -1, narrow, TEXT_CHARACTERS, NULL, NULL);
    return narrow;
}

static HANDLE CreateOnce(BOOL isAnsi, const WCHAR *service, const WCHAR *displayName, const WCHAR *account)
{
    char serviceA[TEXT_CHARACTERS], displayNameA[TEXT_CHARACTERS], programA[TEXT_CHARACTERS], accountA[TEXT_CHARACTERS];
    if (!isAnsi) return g_createW(g_manager, service, displayName, SERVICE_ALL_ACCESS_, SERVICE_OWN_PROCESS_, SERVICE_DEMAND_START_,
                                  SERVICE_ERROR_NORMAL_, g_program, NULL, NULL, L"RpcSs\0EventLog\0", account, NULL);
    return g_createA(g_manager, Narrow(service, serviceA), Narrow(displayName, displayNameA), SERVICE_ALL_ACCESS_, SERVICE_OWN_PROCESS_,
                     SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, Narrow(g_program, programA), NULL, NULL, "RpcSs\0EventLog\0",
                     Narrow(account, accountA), NULL);
}

/* A service that was just deleted under the same name is there until its process has ended. */
static HANDLE Create(BOOL isAnsi, const WCHAR *service, const WCHAR *displayName, const WCHAR *account)
{
    DWORD begin = GetTickCount(), error;
    for (;;) {
        HANDLE made = CreateOnce(isAnsi, service, displayName, account);
        if (made != NULL) return made;
        error = GetLastError();
        if (error != ERROR_SERVICE_MARKED_FOR_DELETE_ || GetTickCount() - begin >= REMOVED_WITHIN_MS) break;
        Sleep(50);
    }
    SetLastError(error);
    return NULL;
}

/* A service a run that did not finish has left behind. */
static void RemoveLeftover(const WCHAR *name)
{
    SERVICE_STATUS_ status;
    HANDLE service = OpenServiceW(g_manager, name, SERVICE_ALL_ACCESS_);
    if (service == NULL) return;
    ControlService(service, SERVICE_CONTROL_STOP_, &status);
    DeleteService(service);
    CloseServiceHandle(service);
}

/* The error, or 0. */
static DWORD Change(BOOL isAnsi, HANDLE service, const WCHAR *account, const WCHAR *password)
{
    char accountA[TEXT_CHARACTERS], passwordA[TEXT_CHARACTERS];
    BOOL isChanged = isAnsi ? g_changeA(service, SERVICE_NO_CHANGE_, SERVICE_NO_CHANGE_, SERVICE_NO_CHANGE_, NULL, NULL, NULL, NULL,
                                        Narrow(account, accountA), Narrow(password, passwordA), NULL)
                            : g_changeW(service, SERVICE_NO_CHANGE_, SERVICE_NO_CHANGE_, SERVICE_NO_CHANGE_, NULL, NULL, NULL, NULL,
                                        account, password, NULL);
    return isChanged ? 0 : GetLastError();
}

typedef struct {
    union { BYTE Bytes[CONFIG_BYTES + 16]; SERVICE_CONFIG Config; } Block;                      /* what the function has given */
    DWORD Error, Needed;
    WCHAR Program[TEXT_CHARACTERS], Account[TEXT_CHARACTERS], DisplayName[TEXT_CHARACTERS], Dependencies[TEXT_CHARACTERS];
} SETTINGS;

static void TakeText(BOOL isAnsi, const void *text, WCHAR *to)
{
    ULONG index;
    to[0] = 0;
    if (text == NULL) return;
    if (isAnsi) MultiByteToWideChar(ANSI_CODE_PAGE, 0, (LPCSTR)text, -1, to, TEXT_CHARACTERS);
    else for (index = 0; (to[index] = ((const WCHAR *)text)[index]) != 0 && index + 1 < TEXT_CHARACTERS; index++) { }
}

/* The settings, asked with this much room; behind it the block must stay as it is. The dependencies come as "RpcSs|EventLog|". */
static void Query(BOOL isAnsi, HANDLE service, DWORD bytes, SETTINGS *settings)
{
    BYTE *block = settings->Block.Bytes;
    const SERVICE_CONFIG *config = &settings->Block.Config;
    const BYTE *dependency;
    WCHAR name[TEXT_CHARACTERS];
    DWORD index;
    for (index = 0; index < sizeof(settings->Block); index++) block[index] = 0xA5;
    settings->Needed = 0;
    settings->Program[0] = settings->Account[0] = settings->DisplayName[0] = settings->Dependencies[0] = 0;
    settings->Error = (isAnsi ? g_queryA : g_queryW)(service, bytes != 0 ? block : NULL, bytes, &settings->Needed) ? 0 : GetLastError();
    for (index = bytes; index < sizeof(settings->Block) && block[index] == 0xA5; index++) { }
    if (index < sizeof(settings->Block)) settings->Error = 0xBADBAD;
    if (settings->Error != 0) return;
    TakeText(isAnsi, config->Program, settings->Program);
    TakeText(isAnsi, config->Account, settings->Account);
    TakeText(isAnsi, config->DisplayName, settings->DisplayName);
    for (dependency = (const BYTE *)config->Dependencies; dependency != NULL; ) {
        TakeText(isAnsi, dependency, name);
        if (name[0] == 0) break;
        Append(Append(settings->Dependencies, name), L"|");
        dependency += (LengthOf(name) + 1) * (isAnsi ? sizeof(char) : sizeof(WCHAR));
    }
}

/* Starts the service and waits for its end. Who it was: 18, 19, 20; else the error, above 1000. */
static DWORD WaitForEnd(HANDLE service)
{
    SERVICE_STATUS_ status;
    DWORD begin = GetTickCount();
    do {
        if (!QueryServiceStatus(service, &status)) return GetLastError();
        if (status.State == SERVICE_STOPPED_) return status.Win32Exit == ERROR_SERVICE_SPECIFIC_ERROR_ ? status.ServiceExit : 1000000 + status.Win32Exit;
        Sleep(10);
    } while (GetTickCount() - begin < ENDS_WITHIN_MS);
    return 2000000 + status.State;
}

static DWORD RunService(HANDLE service) { return StartServiceW(service, 0, NULL) ? WaitForEnd(service) : GetLastError(); }

/* A service with "/stay": started and seen running: 0, or the error. */
static DWORD StartToStay(HANDLE service)
{
    SERVICE_STATUS_ status;
    DWORD begin = GetTickCount();
    if (!StartServiceW(service, 0, NULL)) return GetLastError();
    do {
        if (!QueryServiceStatus(service, &status)) return GetLastError();
        if (status.State == SERVICE_RUNNING_) return 0;
        Sleep(10);
    } while (GetTickCount() - begin < ENDS_WITHIN_MS);
    return 2000000 + status.State;
}

/* ... told to stop: who it was, as RunService says it. */
static DWORD StopService(HANDLE service)
{
    SERVICE_STATUS_ status;
    return ControlService(service, SERVICE_CONTROL_STOP_, &status) ? WaitForEnd(service) : GetLastError();
}

/*---------------------------------------------------------------------------
  One account, one spelling, one kind of functions.
---------------------------------------------------------------------------*/
static void CheckSettings(BOOL isAnsi, HANDLE service, DWORD account, const WCHAR *exactName, const WCHAR *displayName)
{
    static SETTINGS settings, again;
    Query(isAnsi, service, CONFIG_BYTES, &settings);
    if (!Check(settings.Error == 0, "the settings can be read", settings.Error)) return;
    Check(AccountOf(settings.Account) == account, "LookupAccountName finds the account in them", AccountOf(settings.Account));
    if (exactName != NULL) Check(lstrcmpiW(settings.Account, exactName) == 0, "... under the name Windows XP has", LengthOf(settings.Account));
    Check(lstrcmpiW(settings.Program, g_program) == 0, "... the program is whole", LengthOf(settings.Program));
    Check(lstrcmpiW(settings.DisplayName, displayName) == 0, "... the display name", LengthOf(settings.DisplayName));
    Check(lstrcmpiW(settings.Dependencies, L"RpcSs|EventLog|") == 0, "... the dependencies", LengthOf(settings.Dependencies));
    Query(isAnsi, service, 0, &again);
    Check(again.Error == ERROR_INSUFFICIENT_BUFFER_ && again.Needed != 0 && again.Needed <= CONFIG_BYTES, "with no room: how much is needed", again.Needed);
    Query(isAnsi, service, again.Needed, &settings);
    Check(settings.Error == 0 && AccountOf(settings.Account) == account, "... and that is enough", settings.Error);
}

static void CheckAccount(BOOL isAnsi, DWORD account, const WCHAR *name, BOOL isDocumented)
{
    static const WCHAR kService[] = L"ExSvcAcctTest", kDisplayName[] = L"ExWrapper service account test";
    static const WCHAR *const kDocumented[] = { L"NT AUTHORITY\\LocalService", L"NT AUTHORITY\\NetworkService" };
    const WCHAR *other = kDocumented[account == LOCAL_SERVICE ? 1 : 0];
    HANDLE service;
    PutText(PutWide(g_subject, name), isAnsi ? ", A" : ", W");
    RemoveLeftover(kService);
    service = Create(isAnsi, kService, kDisplayName, name);
    if (!Check(service != NULL, "the service is made", service != NULL ? 0 : GetLastError())) return;
    CheckSettings(isAnsi, service, account, isDocumented ? name : NULL, kDisplayName);
    Check(Change(isAnsi, service, name, NULL) == 0, "changed with the account it has and no password", GetLastError());
    Check(Change(isAnsi, service, name, L"") == 0, "... and an empty one", GetLastError());
    Check(RunService(service) == account, "it starts, as the account", account);
    Check(Change(isAnsi, service, L"LocalSystem", NULL) == ERROR_INVALID_SERVICE_ACCOUNT_, "another account needs a password", GetLastError());
    Check(Change(isAnsi, service, L"LocalSystem", L"") == 0, "... LocalSystem's is empty", GetLastError());
    CheckSettings(isAnsi, service, LOCAL_SYSTEM, L"LocalSystem", kDisplayName);
    Check(RunService(service) == LOCAL_SYSTEM, "it starts as the system", LOCAL_SYSTEM);
    Check(Change(isAnsi, service, name, NULL) == ERROR_INVALID_SERVICE_ACCOUNT_, "the account again, without a password", GetLastError());
    Check(Change(isAnsi, service, name, L"") == 0, "... with an empty one", GetLastError());
    CheckSettings(isAnsi, service, account, isDocumented ? name : NULL, kDisplayName);
    Check(RunService(service) == account, "it starts as the account again", account);
    Check(Change(isAnsi, service, other, NULL) == ERROR_INVALID_SERVICE_ACCOUNT_, "the other account, without a password", GetLastError());
    Check(Change(isAnsi, service, other, L"") == 0, "... with an empty one", GetLastError());
    CheckSettings(isAnsi, service, AccountOf(other), other, kDisplayName);
    Check(RunService(service) == AccountOf(other), "it starts as the other one", AccountOf(other));
    Check(DeleteService(service), "removed", GetLastError());
    CloseServiceHandle(service);
}

/*---------------------------------------------------------------------------
  Programs that log the accounts on themselves: only the system's may.
---------------------------------------------------------------------------*/
static const WCHAR kLogonService[] = L"ExSvcAcctTestLogon";

/* The service "/logon": once through both accounts, or until it is told to stop. */
static HANDLE MakeLogonService(BOOL isToStay)
{
    ULONG programCharacters = LengthOf(g_program);
    HANDLE service;
    RemoveLeftover(kLogonService);
    Append(g_program, isToStay ? L" /logon /stay" : L" /logon");
    service = Create(FALSE, kLogonService, kLogonService, NULL);
    g_program[programCharacters] = 0;
    return service;
}

static void CheckLogons(void)
{
    HANDLE service = MakeLogonService(FALSE);
    DWORD result;
    PutText(g_subject, "LogonUser");
    if (!Check(service != NULL, "a service of the system", service != NULL ? 0 : GetLastError())) return;
    result = RunService(service);
    Check(result == LOCAL_SYSTEM, "logs both accounts on", result);
    DeleteService(service);
    CloseServiceHandle(service);
}

/*---------------------------------------------------------------------------
  Two services of one account at the same time.
---------------------------------------------------------------------------*/
static const WCHAR *const kPair[2] = { L"ExSvcAcctTest1", L"ExSvcAcctTest2" };

static void CheckTwoAtOnce(DWORD account, const WCHAR *name)
{
    ULONG programCharacters = LengthOf(g_program);
    HANDLE services[2];
    DWORD index, round, error;
    PutText(PutWide(g_subject, name), ", two services");
    Append(g_program, L" /stay");
    for (index = 0; index < 2; index++) {
        RemoveLeftover(kPair[index]);
        services[index] = Create(FALSE, kPair[index], kPair[index], name);
        Check(services[index] != NULL, "a service", index);
    }
    g_program[programCharacters] = 0;
    for (round = 0; round < ROUNDS_OF_TWO; round++) {
        HANDLE first = services[round & 1], second = services[!(round & 1)];
        error = StartToStay(first);
        Check(error == 0, round == 0 ? "one runs" : "nobody was left of the account: one runs again", error);
        error = StartToStay(second);
        Check(error == 0, "... and another one beside it", error);
        error = StopService(first);
        Check(error == account, "the first one stops, it was the account", error);
        error = StartToStay(first);
        Check(error == 0, "... and runs again beside the second", error);
        error = StopService(second);
        Check(error == account, "the second one stops", error);
        error = StopService(first);
        Check(error == account, "... and the first", error);
        Sleep(1000);                                    /* their processes end, and with them the last tokens */
    }
    for (index = 0; index < 2; index++) {
        DeleteService(services[index]);
        CloseServiceHandle(services[index]);
    }
}

/*---------------------------------------------------------------------------
  Many at once.
---------------------------------------------------------------------------*/
typedef struct { HANDLE Handle; DWORD Number, Until, Rounds, Wrong; SETTINGS Settings; } WORK;

static DWORD WINAPI ChangeAndStart(PVOID parameter)
{
    static const WCHAR *const kNames[] = { L"NT AUTHORITY\\LocalService", L"NT AUTHORITY\\NetworkService", L"LocalSystem" };
    WORK *work = (WORK *)parameter;
    while ((LONG)(work->Until - GetTickCount()) > 0) {
        const WCHAR *name = kNames[(work->Rounds + work->Number) % 3];
        DWORD error = Change(work->Rounds & 1, work->Handle, name, L""), account;
        if (error == 0) error = Change(!(work->Rounds & 1), work->Handle, name, NULL);           /* the same once more */
        account = error == 0 ? RunService(work->Handle) : error;
        if (account != AccountOf(name) && work->Wrong++ < 5) {
            char line[LINE_BYTES];
            PutText(PutNumber(PutText(PutWide(PutText(line, REPORT_PREFIX "INFO "), name), " gave "), account), "\r\n");
            Say(line);
        }
        work->Rounds++;
    }
    return 0;
}

static DWORD WINAPI ReadSettings(PVOID parameter)
{
    WORK *work = (WORK *)parameter;
    SETTINGS *settings = &work->Settings;
    DWORD bytes = CONFIG_BYTES;
    while ((LONG)(work->Until - GetTickCount()) > 0) {
        Query(work->Number & 1, work->Handle, bytes, settings);
        if (settings->Error == 0) {
            if (AccountOf(settings->Account) == 0 || settings->Dependencies[0] != 'R') work->Wrong++;
            bytes = settings->Needed;                    /* enough, as long as nobody gives it a longer name */
        } else if (settings->Error == ERROR_INSUFFICIENT_BUFFER_ && settings->Needed > bytes) {
            bytes = settings->Needed;
        } else {
            work->Wrong++;
        }
        if (work->Rounds++ % 16 == 0) bytes = (work->Rounds * 37) % 400;
        Sleep(5);                                       /* without a pause two readers never let a writer at the controller's list */
    }
    return 0;
}

static void CheckMany(DWORD seconds)
{
    static WORK work[WORKERS + READERS];
    HANDLE threads[WORKERS + READERS], logons = MakeLogonService(TRUE);
    DWORD index, until, result;
    PutText(g_subject, "many at once");
    result = logons != NULL ? StartToStay(logons) : GetLastError();
    Check(result == 0, "a service that logs the accounts on again and again", result);
    until = GetTickCount() + seconds * 1000;
    for (index = 0; index < WORKERS + READERS; index++) {
        const WCHAR *service = kPair[index % WORKERS];
        if (index < WORKERS) {
            RemoveLeftover(service);
            work[index].Handle = Create(FALSE, service, service, NULL);
        } else {
            work[index].Handle = OpenServiceW(g_manager, service, SERVICE_ALL_ACCESS_);
        }
        work[index].Number = index;
        work[index].Until = until;
        Check(work[index].Handle != NULL, "a service", index);
    }
    for (index = 0; index < WORKERS + READERS; index++)
        threads[index] = CreateThread(NULL, 0, index < WORKERS ? ChangeAndStart : ReadSettings, &work[index], 0, NULL);
    for (index = 0; index < WORKERS + READERS; index++) {
        WaitForSingleObject(threads[index], seconds * 1000 + 2 * ENDS_WITHIN_MS);
        CloseHandle(threads[index]);
    }
    for (index = 0; index < WORKERS + READERS; index++) {
        Check(work[index].Rounds > seconds / 10, index < WORKERS ? "changed and started, times" : "read, times", work[index].Rounds);
        Check(work[index].Wrong == 0, "... of them wrong", work[index].Wrong);
    }
    for (index = 0; index < WORKERS + READERS; index++) {
        if (index < WORKERS) DeleteService(work[index].Handle);
        CloseServiceHandle(work[index].Handle);
    }
    if (logons == NULL) return;
    result = StopService(logons);
    Check(result == LOCAL_SYSTEM, "every logon of that service was right", result);
    DeleteService(logons);
    CloseServiceHandle(logons);
}

static const WCHAR *SwitchOnCommandLine(const WCHAR *name)
{
    const WCHAR *text = GetCommandLineW();
    ULONG length = LengthOf(name), index;
    for (; *text != 0; text++) {
        for (index = 0; index < length && text[index] == name[index]; index++) { }
        if (index == length) return text + length;
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  The service: it says who it is, and ends, with "/stay" when it is told to.
---------------------------------------------------------------------------*/
static HANDLE g_toldToStop;
static VOID WINAPI HandleControl(DWORD control) { if (control == SERVICE_CONTROL_STOP_) SetEvent(g_toldToStop); }

/* The name of the logon session, which the LSA keeps, is the account's: this thread's. */
static BOOL HasUserNameOf(const ONE_PART_SID *sid)
{
    WCHAR account[80], authority[80], userName[80];
    DWORD accountCharacters = 80, authorityCharacters = 80, userCharacters = 80, use;
    return GetUserNameW(userName, &userCharacters) &&
           LookupAccountSidW(NULL, (PVOID)sid, account, &accountCharacters, authority, &authorityCharacters, &use) && lstrcmpiW(userName, account) == 0;
}

/* One logon of an account through LogonUser: 0, or what is wrong with it. */
static DWORD LogOnOnce(DWORD account)
{
    union { BYTE Bytes[256]; struct { const ONE_PART_SID *Sid; } User; struct { DWORD TokenId[2], SessionId[2]; } Statistics; } about;
    DWORD bytes, wrong = 0;
    HANDLE token;
    if (!LogonUserW(account == LOCAL_SERVICE ? L"LocalService" : L"NetworkService", L"NT AUTHORITY", L"", LOGON_SERVICE_, 0, &token)) return WRONG_LOGON;
    if (!GetTokenInformation(token, TOKEN_STATISTICS_, &about, sizeof(about), &bytes) ||
        about.Statistics.SessionId[0] != (account == LOCAL_SERVICE ? 0x3E5u : 0x3E4u) || about.Statistics.SessionId[1] != 0) wrong = WRONG_SESSION;
    if (!GetTokenInformation(token, TOKEN_USER_, &about, sizeof(about), &bytes) || about.User.Sid->Count != 1 || about.User.Sid->Relative != account) wrong = WRONG_USER;
    if (wrong == 0) {
        if (!ImpersonateLoggedOnUser(token)) {
            wrong = WRONG_IMPERSONATION;
        } else {
            if (!HasUserNameOf(about.User.Sid)) wrong = WRONG_NAME;
            RevertToSelf();
        }
    }
    CloseHandle(token);
    return wrong;
}

/* A thread of "/logon": the last thing that was wrong. */
static DWORD WINAPI LogOn(PVOID parameter)
{
    DWORD account = LOCAL_SERVICE + (DWORD)(ULONG_PTR)parameter % 2, wrong = 0;
    BOOL isToStay = SwitchOnCommandLine(L" /stay") != NULL;
    do {
        DWORD now = LogOnOnce(account);
        if (now != 0) wrong = LOGON_IS_WRONG + (account - LOCAL_SYSTEM) * 10 + now;
        account = account == LOCAL_SERVICE ? NETWORK_SERVICE : LOCAL_SERVICE;
    } while (isToStay && WaitForSingleObject(g_toldToStop, 20) != 0);
    return wrong;
}

static DWORD LogBothOn(void)
{
    HANDLE threads[LOGON_THREADS];
    DWORD index, wrong, result = LOCAL_SYSTEM;
    for (index = 0; index < LOGON_THREADS; index++) threads[index] = CreateThread(NULL, 0, LogOn, (PVOID)(ULONG_PTR)index, 0, NULL);
    for (index = 0; index < LOGON_THREADS; index++) {
        WaitForSingleObject(threads[index], 0xFFFFFFFFu);
        if (GetExitCodeThread(threads[index], &wrong) && wrong != 0) result = wrong;
        CloseHandle(threads[index]);
    }
    return result;
}

static VOID WINAPI ServiceMain(DWORD count, LPWSTR *arguments)
{
    static BYTE user[256];
    SERVICE_STATUS_ status = { SERVICE_OWN_PROCESS_, SERVICE_RUNNING_, SERVICE_ACCEPT_STOP_, 0, 0, 0, 0 };
    HANDLE service, token;
    DWORD bytes;
    (void)count; (void)arguments;
    g_toldToStop = CreateEventW(NULL, TRUE, FALSE, NULL);
    service = RegisterServiceCtrlHandlerW(L"", HandleControl);
    SetServiceStatus(service, &status);
    status.State = SERVICE_STOPPED_;
    status.Accepted = 0;
    status.Win32Exit = ERROR_SERVICE_SPECIFIC_ERROR_;
    if (SwitchOnCommandLine(L" /logon") != NULL) {
        status.ServiceExit = LogBothOn();
        SetServiceStatus(service, &status);
        return;
    }
    if (SwitchOnCommandLine(L" /stay") != NULL) WaitForSingleObject(g_toldToStop, 0xFFFFFFFFu);
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token) && GetTokenInformation(token, TOKEN_USER_, user, sizeof(user), &bytes)) {
        const ONE_PART_SID *sid = *(const ONE_PART_SID *const *)user;
        if (sid->Count == 1) status.ServiceExit = sid->Relative;
        if (sid->Count == 1 && sid->Relative != LOCAL_SYSTEM && !HasUserNameOf(sid)) status.ServiceExit += USER_NAME_IS_WRONG;
    }
    SetServiceStatus(service, &status);
}

void start(void)
{
    static const WCHAR *const kDocumented[] = { L"NT AUTHORITY\\LocalService", L"NT AUTHORITY\\NetworkService" };
    static WCHAR ownName[TEXT_CHARACTERS];
    HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
    const WCHAR *stress = SwitchOnCommandLine(L"/stress ");
    DWORD seconds = 0, account, isAnsi;
    char line[LINE_BYTES];
    if (SwitchOnCommandLine(L" /service") != NULL) {
        SERVICE_ENTRY entries[2] = { { ownName, ServiceMain }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(entries);
        ExitProcess(0);
    }
    if (stress == NULL) seconds = 30;
    else for (; *stress >= '0' && *stress <= '9'; stress++) seconds = seconds * 10 + (DWORD)(*stress - '0');
    *(FARPROC *)&g_createW = GetProcAddress(advapi, "CreateServiceW");
    *(FARPROC *)&g_createA = GetProcAddress(advapi, "CreateServiceA");
    *(FARPROC *)&g_changeW = GetProcAddress(advapi, "ChangeServiceConfigW");
    *(FARPROC *)&g_changeA = GetProcAddress(advapi, "ChangeServiceConfigA");
    *(FARPROC *)&g_queryW = GetProcAddress(advapi, "QueryServiceConfigW");
    *(FARPROC *)&g_queryA = GetProcAddress(advapi, "QueryServiceConfigA");
    g_program[0] = '"';
    GetModuleFileNameW(NULL, g_program + 1, TEXT_CHARACTERS - 20);
    Append(g_program, L"\" /service");
    g_manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    PutText(g_subject, "the service controller");
    if (Check(g_manager != NULL, "is there", GetLastError())) {
        for (account = LOCAL_SERVICE; account <= NETWORK_SERVICE; account++) {
            for (isAnsi = 0; isAnsi < 2; isAnsi++) {
                CheckAccount(isAnsi, account, kDocumented[account - LOCAL_SERVICE], TRUE);
                NameFromSid(account, ownName);
                CheckAccount(isAnsi, account, ownName, FALSE);
            }
        }
        CheckLogons();
        for (account = LOCAL_SERVICE; account <= NETWORK_SERVICE; account++) CheckTwoAtOnce(account, kDocumented[account - LOCAL_SERVICE]);
        if (seconds != 0) CheckMany(seconds);
        CloseServiceHandle(g_manager);
    }
    PutText(PutNumber(PutText(PutNumber(PutText(line, REPORT_PREFIX "RESULT pass="), (DWORD)g_passed), " fail="), (DWORD)g_failed), "\r\n");
    Say(line);
    ExitProcess((UINT)g_failed);
}
