/*===========================================================================
  logonuserextest.c -- LOGONEXT.EXE: on-target test of Windows XP's
                       LogonUserExW / LogonUserExA -- on Windows 2000 through
                       the augmented advapi32 (ExAdvapi,
                       modules/exadvapi/exadvapi_logon.c: Windows XP's
                       LogonUserCommonW and L32pLogonUser) and on Windows XP
                       SP3 (its own advapi32). Both must give Windows XP's
                       answers.

  Windows 2000's LSA serves LsaLogonUser to a caller holding the TCB
  privilege only (Windows XP's to anyone with valid credentials), so the
  checks run as LocalSystem: the program installs itself as a temporary
  service ("ExLogonExTest", LocalSystem, its own process), starts it, waits for
  it to stop and deletes it again. The service:
    1. creates a local account (NetUserAdd) with a password of 13 characters
       (so the network logon carries the upper-case OEM form too);
    2. logs it on interactively (domain ".", the default provider): a token,
       the logon SID -- S-1-5-5-x-y, the token's own SE_GROUP_LOGON_ID group --,
       the profile buffer (MSV1_0_INTERACTIVE_PROFILE) freed with
       LsaFreeReturnBuffer, the quota limits;
    3. a network logon (MSV1_0_LM20_LOGON_PROFILE), a logon without a token
       pointer, the ANSI function;
    4. Windows XP's answers for a wrong password, an unknown logon type and
       provider, an empty user name and a profile pointer without its length;
    5. deletes the account.
  The program itself, an administrator without the TCB privilege, tries the
  interactive logon too and reports the answer as INFO (Windows XP: success;
  Windows 2000's LSA: ERROR_ACCESS_DENIED).

  One "LOGONEXT: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1; the service's lines on COM1) and "LOGONEXT: RESULT pass=<n> fail=<m>"
  at the end; the exit code is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define ERROR_INVALID_PARAMETER_    87UL
#define ERROR_LOGON_FAILURE_        1326UL
#define ERROR_SERVICE_SPECIFIC_     1066UL

#define LOGON32_LOGON_INTERACTIVE_  2UL
#define LOGON32_LOGON_NETWORK_      3UL
#define LOGON32_LOGON_PROXY_        6UL
#define LOGON32_PROVIDER_DEFAULT_   0UL
#define LOGON32_PROVIDER_INVALID_   4UL
#define TOKEN_GROUPS_CLASS_         2UL
#define SE_GROUP_LOGON_ID_          0xC0000000UL
#define MSV1_0_INTERACTIVE_PROFILE_ 2UL      /* MsV1_0InteractiveProfile */
#define MSV1_0_LM20_LOGON_PROFILE_  3UL      /* MsV1_0Lm20LogonProfile   */

typedef struct TEST_QUOTA_LIMITS {
    SIZE_T PagedPoolLimit, NonPagedPoolLimit, MinimumWorkingSetSize, MaximumWorkingSetSize, PagefileLimit;
    long long TimeLimit;
} TEST_QUOTA_LIMITS;

typedef BOOL (WINAPI *PFN_LogonUserExW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, HANDLE *, PVOID *, PVOID *,
                                        DWORD *, TEST_QUOTA_LIMITS *);
typedef BOOL (WINAPI *PFN_LogonUserExA)(LPCSTR, LPCSTR, LPCSTR, DWORD, DWORD, HANDLE *, PVOID *, PVOID *,
                                        DWORD *, TEST_QUOTA_LIMITS *);
typedef BOOL (WINAPI *PFN_GetTokenInformation)(HANDLE, DWORD, PVOID, DWORD, DWORD *);
typedef BOOL (WINAPI *PFN_EqualSid)(PVOID, PVOID);
typedef BOOL (WINAPI *PFN_IsValidSid)(PVOID);
typedef NTSTATUS (WINAPI *PFN_LsaFreeReturnBuffer)(PVOID);
typedef DWORD (WINAPI *PFN_NetUserAdd)(LPCWSTR, DWORD, BYTE *, DWORD *);
typedef DWORD (WINAPI *PFN_NetUserDel)(LPCWSTR, LPCWSTR);

/* the service control manager */
typedef struct { DWORD Type, State, ControlsAccepted, Win32ExitCode, SpecificExitCode, CheckPoint, WaitHint; }
        TEST_SERVICE_STATUS;
typedef void (WINAPI *TEST_SERVICE_MAIN)(DWORD argc, LPWSTR *argv);
typedef struct { LPCWSTR Name; TEST_SERVICE_MAIN Main; } TEST_SERVICE_TABLE_ENTRY;
typedef DWORD (WINAPI *TEST_HANDLER_EX)(DWORD control, DWORD eventType, PVOID eventData, PVOID context);

typedef HANDLE (WINAPI *PFN_OpenSCManagerW)(LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *PFN_CreateServiceW)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR,
                                            DWORD *, LPCWSTR, LPCWSTR, LPCWSTR);
typedef HANDLE (WINAPI *PFN_OpenServiceW)(HANDLE, LPCWSTR, DWORD);
typedef BOOL   (WINAPI *PFN_StartServiceW)(HANDLE, DWORD, LPCWSTR *);
typedef BOOL   (WINAPI *PFN_QueryServiceStatus)(HANDLE, TEST_SERVICE_STATUS *);
typedef BOOL   (WINAPI *PFN_DeleteService)(HANDLE);
typedef BOOL   (WINAPI *PFN_CloseServiceHandle)(HANDLE);
typedef BOOL   (WINAPI *PFN_StartServiceCtrlDispatcherW)(const TEST_SERVICE_TABLE_ENTRY *);
typedef HANDLE (WINAPI *PFN_RegisterServiceCtrlHandlerExW)(LPCWSTR, TEST_HANDLER_EX, PVOID);
typedef BOOL   (WINAPI *PFN_SetServiceStatus)(HANDLE, TEST_SERVICE_STATUS *);

#define SC_MANAGER_ALL_ACCESS_      0x000F003FUL
#define SERVICE_ALL_ACCESS_         0x000F01FFUL
#define SERVICE_WIN32_OWN_PROCESS_  0x00000010UL
#define SERVICE_DEMAND_START_       3UL
#define SERVICE_ERROR_IGNORE_       0UL
#define SERVICE_STOPPED_            1UL
#define SERVICE_RUNNING_            4UL
#define DELETE_ACCESS_              0x00010000UL

static const WCHAR kServiceName[] = L"ExLogonExTest";
static const WCHAR kTestUser[]    = L"ExLogonTest";
static const WCHAR kTestPassword[] = L"ExLgn-Test-42";      /* 13 characters: the OEM form goes too */
static const char  kTestUserA[]   = "ExLogonTest";
static const char  kTestPasswordA[] = "ExLgn-Test-42";
static const WCHAR kLocalDomain[] = L".";

static PFN_LogonUserExW pLogonUserExW;
static PFN_LogonUserExA pLogonUserExA;
static PFN_GetTokenInformation pGetTokenInformation;
static PFN_EqualSid pEqualSid;
static PFN_IsValidSid pIsValidSid;
static PFN_LsaFreeReturnBuffer pLsaFreeReturnBuffer;
static PFN_NetUserAdd pNetUserAdd;
static PFN_NetUserDel pNetUserDel;
static PFN_OpenSCManagerW pOpenSCManagerW;
static PFN_CreateServiceW pCreateServiceW;
static PFN_OpenServiceW pOpenServiceW;
static PFN_StartServiceW pStartServiceW;
static PFN_QueryServiceStatus pQueryServiceStatus;
static PFN_DeleteService pDeleteService;
static PFN_CloseServiceHandle pCloseServiceHandle;
static PFN_StartServiceCtrlDispatcherW pStartServiceCtrlDispatcherW;
static PFN_RegisterServiceCtrlHandlerExW pRegisterServiceCtrlHandlerExW;
static PFN_SetServiceStatus pSetServiceStatus;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static const char *g_prefix = "LOGONEXT: ";

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = L"COM1";
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE_);
    while (text[length] != 0) length++;
    if (console != NULL && console != INVALID_HANDLE_VALUE_) WriteFile(console, text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Check(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(g_prefix);
    Emit(passed ? "PASS " : "FAIL ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

static void Info(const char *check, DWORD value)
{
    Emit(g_prefix);
    Emit("INFO ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  The functions, looked up so the program starts on a Windows 2000 whose
  advapi32 lacks Windows XP's names (and says so).
---------------------------------------------------------------------------*/
static BOOL ResolveFunctions(void)
{
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    HMODULE secur32  = LoadLibraryW(L"secur32.dll");
    HMODULE netapi32 = LoadLibraryW(L"netapi32.dll");
    if (advapi32 == NULL || secur32 == NULL || netapi32 == NULL) return FALSE;
    pLogonUserExW = (PFN_LogonUserExW)GetProcAddress(advapi32, "LogonUserExW");
    pLogonUserExA = (PFN_LogonUserExA)GetProcAddress(advapi32, "LogonUserExA");
    pGetTokenInformation = (PFN_GetTokenInformation)GetProcAddress(advapi32, "GetTokenInformation");
    pEqualSid = (PFN_EqualSid)GetProcAddress(advapi32, "EqualSid");
    pIsValidSid = (PFN_IsValidSid)GetProcAddress(advapi32, "IsValidSid");
    pOpenSCManagerW = (PFN_OpenSCManagerW)GetProcAddress(advapi32, "OpenSCManagerW");
    pCreateServiceW = (PFN_CreateServiceW)GetProcAddress(advapi32, "CreateServiceW");
    pOpenServiceW = (PFN_OpenServiceW)GetProcAddress(advapi32, "OpenServiceW");
    pStartServiceW = (PFN_StartServiceW)GetProcAddress(advapi32, "StartServiceW");
    pQueryServiceStatus = (PFN_QueryServiceStatus)GetProcAddress(advapi32, "QueryServiceStatus");
    pDeleteService = (PFN_DeleteService)GetProcAddress(advapi32, "DeleteService");
    pCloseServiceHandle = (PFN_CloseServiceHandle)GetProcAddress(advapi32, "CloseServiceHandle");
    pStartServiceCtrlDispatcherW =
        (PFN_StartServiceCtrlDispatcherW)GetProcAddress(advapi32, "StartServiceCtrlDispatcherW");
    pRegisterServiceCtrlHandlerExW =
        (PFN_RegisterServiceCtrlHandlerExW)GetProcAddress(advapi32, "RegisterServiceCtrlHandlerExW");
    pSetServiceStatus = (PFN_SetServiceStatus)GetProcAddress(advapi32, "SetServiceStatus");
    pLsaFreeReturnBuffer = (PFN_LsaFreeReturnBuffer)GetProcAddress(secur32, "LsaFreeReturnBuffer");
    pNetUserAdd = (PFN_NetUserAdd)GetProcAddress(netapi32, "NetUserAdd");
    pNetUserDel = (PFN_NetUserDel)GetProcAddress(netapi32, "NetUserDel");
    return pGetTokenInformation && pEqualSid && pIsValidSid && pOpenSCManagerW && pCreateServiceW &&
           pOpenServiceW && pStartServiceW && pQueryServiceStatus && pDeleteService && pCloseServiceHandle &&
           pStartServiceCtrlDispatcherW && pRegisterServiceCtrlHandlerExW && pSetServiceStatus &&
           pLsaFreeReturnBuffer && pNetUserAdd && pNetUserDel;
}

/*---------------------------------------------------------------------------
  The logon checks (run as LocalSystem).
---------------------------------------------------------------------------*/

/* The token's SE_GROUP_LOGON_ID SID equals the one LogonUserEx gave back. */
static BOOL TokenLogonSidIs(HANDLE token, PVOID logonSid)
{
    static __declspec(align(8)) BYTE groups[4096];
    DWORD returned = 0, index, count;
    if (!pGetTokenInformation(token, TOKEN_GROUPS_CLASS_, groups, sizeof(groups), &returned)) return FALSE;
    count = *(DWORD *)groups;
    for (index = 0; index < count; index++) {
        PVOID sid = *(PVOID *)(groups + 4 + index * 8);
        DWORD attributes = *(DWORD *)(groups + 8 + index * 8);
        if ((attributes & SE_GROUP_LOGON_ID_) != 0) return pEqualSid(sid, logonSid);
    }
    return FALSE;
}

/* S-1-5-5-x-y: revision 1, three sub-authorities, authority 5, the first 5. */
static BOOL IsLogonSessionSid(const BYTE *sid)
{
    return sid != NULL && sid[0] == 1 && sid[1] == 3 && sid[7] == 5 && *(const DWORD *)(sid + 8) == 5;
}

static void CreateTestAccount(void)
{
    struct { LPWSTR Name, Password; DWORD PasswordAge, Privilege; LPWSTR HomeDir, Comment; DWORD Flags;
             LPWSTR ScriptPath; } account;
    DWORD parameterError = 0, status;
    pNetUserDel(NULL, kTestUser);                        /* one an interrupted run left */
    account.Name = (LPWSTR)kTestUser;
    account.Password = (LPWSTR)kTestPassword;
    account.PasswordAge = 0;
    account.Privilege = 1;                                /* USER_PRIV_USER */
    account.HomeDir = NULL;
    account.Comment = NULL;
    account.Flags = 0x0001 | 0x10000;                     /* UF_SCRIPT | UF_DONT_EXPIRE_PASSWD */
    account.ScriptPath = NULL;
    status = pNetUserAdd(NULL, 1, (BYTE *)&account, &parameterError);
    Check(status == 0, "create-account", status);
}

static void RunLogonChecks(void)
{
    HANDLE token = NULL;
    PVOID logonSid = NULL, profile = NULL;
    DWORD profileLength = 0, error;
    TEST_QUOTA_LIMITS quotas;
    BOOL result;

    CreateTestAccount();

    /* interactive, domain ".", default provider: everything back */
    SetLastError(0);
    result = pLogonUserExW(kTestUser, kLocalDomain, kTestPassword, LOGON32_LOGON_INTERACTIVE_,
                           LOGON32_PROVIDER_DEFAULT_, &token, &logonSid, &profile, &profileLength, &quotas);
    error = GetLastError();
    Check(result && token != NULL, "interactive-logon", result ? 0 : error);
    if (result) {
        Check(logonSid != NULL && pIsValidSid(logonSid) && IsLogonSessionSid((const BYTE *)logonSid),
              "interactive-logon-sid-is-s-1-5-5", logonSid != NULL);
        Check(logonSid != NULL && TokenLogonSidIs(token, logonSid), "interactive-logon-sid-is-the-tokens", 0);
        Check(profile != NULL && profileLength >= 4 && *(DWORD *)profile == MSV1_0_INTERACTIVE_PROFILE_,
              "interactive-profile", profileLength);
        Check(quotas.PagedPoolLimit != 0 || quotas.NonPagedPoolLimit != 0 || quotas.MaximumWorkingSetSize != 0,
              "interactive-quota-limits", (DWORD)quotas.PagedPoolLimit);
        if (profile != NULL) {
            NTSTATUS freed = pLsaFreeReturnBuffer(profile);
            Check(freed == 0, "profile-freed-by-lsa", (DWORD)freed);
        }
        if (logonSid != NULL) LocalFree(logonSid);
        CloseHandle(token);
    }

    /* network: MSV1_0's LM 2.0 profile */
    token = NULL; profile = NULL; profileLength = 0;
    result = pLogonUserExW(kTestUser, kLocalDomain, kTestPassword, LOGON32_LOGON_NETWORK_,
                           LOGON32_PROVIDER_DEFAULT_, &token, NULL, &profile, &profileLength, NULL);
    error = GetLastError();
    Check(result && token != NULL && profile != NULL && *(DWORD *)profile == MSV1_0_LM20_LOGON_PROFILE_,
          "network-logon", result ? profileLength : error);
    if (profile != NULL) pLsaFreeReturnBuffer(profile);
    if (token != NULL) CloseHandle(token);

    /* no token pointer: the token is closed for the caller, the logon SID still given */
    logonSid = NULL;
    result = pLogonUserExW(kTestUser, kLocalDomain, kTestPassword, LOGON32_LOGON_INTERACTIVE_,
                           LOGON32_PROVIDER_DEFAULT_, NULL, &logonSid, NULL, NULL, NULL);
    error = GetLastError();
    Check(result && logonSid != NULL, "logon-without-token-pointer", result ? 0 : error);
    if (logonSid != NULL) LocalFree(logonSid);

    /* the ANSI function */
    token = NULL;
    result = pLogonUserExA != NULL &&
             pLogonUserExA(kTestUserA, ".", kTestPasswordA, LOGON32_LOGON_INTERACTIVE_, LOGON32_PROVIDER_DEFAULT_,
                           &token, NULL, NULL, NULL, NULL);
    error = GetLastError();
    Check(result && token != NULL, "ansi-logon", result ? 0 : error);
    if (token != NULL) CloseHandle(token);

    /* Windows XP's refusals */
    token = (HANDLE)1;
    result = pLogonUserExW(kTestUser, kLocalDomain, L"wrong-password", LOGON32_LOGON_INTERACTIVE_,
                           LOGON32_PROVIDER_DEFAULT_, &token, NULL, NULL, NULL, NULL);
    error = GetLastError();
    Check(!result && error == ERROR_LOGON_FAILURE_ && token == NULL, "wrong-password", error);
    result = pLogonUserExW(kTestUser, kLocalDomain, kTestPassword, LOGON32_LOGON_PROXY_,
                           LOGON32_PROVIDER_DEFAULT_, &token, NULL, NULL, NULL, NULL);
    error = GetLastError();
    Check(!result && error == ERROR_INVALID_PARAMETER_, "proxy-logon-type", error);
    result = pLogonUserExW(kTestUser, kLocalDomain, kTestPassword, LOGON32_LOGON_INTERACTIVE_,
                           LOGON32_PROVIDER_INVALID_, &token, NULL, NULL, NULL, NULL);
    error = GetLastError();
    Check(!result && error == ERROR_INVALID_PARAMETER_, "unknown-provider", error);
    result = pLogonUserExW(L"", kLocalDomain, kTestPassword, LOGON32_LOGON_INTERACTIVE_,
                           LOGON32_PROVIDER_DEFAULT_, &token, NULL, NULL, NULL, NULL);
    error = GetLastError();
    Check(!result && error == ERROR_INVALID_PARAMETER_, "empty-user", error);
    result = pLogonUserExW(kTestUser, kLocalDomain, kTestPassword, LOGON32_LOGON_INTERACTIVE_,
                           LOGON32_PROVIDER_DEFAULT_, &token, NULL, &profile, NULL, NULL);
    error = GetLastError();
    Check(!result && error == ERROR_INVALID_PARAMETER_, "profile-without-length", error);

    error = pNetUserDel(NULL, kTestUser);
    Check(error == 0, "delete-account", error);
}

/*---------------------------------------------------------------------------
  The service: the checks as LocalSystem, the failures in its exit code.
---------------------------------------------------------------------------*/
static HANDLE g_serviceStatusHandle;

static DWORD WINAPI ServiceControlHandler(DWORD control, DWORD eventType, PVOID eventData, PVOID context)
{
    (void)control; (void)eventType; (void)eventData; (void)context;
    return 0;
}

static void ReportServiceState(DWORD state, DWORD failures)
{
    TEST_SERVICE_STATUS status;
    status.Type = SERVICE_WIN32_OWN_PROCESS_;
    status.State = state;
    status.ControlsAccepted = 0;
    status.Win32ExitCode = failures != 0 ? ERROR_SERVICE_SPECIFIC_ : 0;
    status.SpecificExitCode = failures;
    status.CheckPoint = 0;
    status.WaitHint = 0;
    pSetServiceStatus(g_serviceStatusHandle, &status);
}

static void WINAPI ServiceMain(DWORD argc, LPWSTR *argv)
{
    (void)argc; (void)argv;
    g_serviceStatusHandle = pRegisterServiceCtrlHandlerExW(kServiceName, ServiceControlHandler, NULL);
    if (g_serviceStatusHandle == NULL) return;
    ReportServiceState(SERVICE_RUNNING_, 0);
    g_prefix = "LOGONEXT: ";
    if (pLogonUserExW == NULL) Check(FALSE, "function-present", 0);
    else RunLogonChecks();
    Emit("LOGONEXT: INFO service-checks pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ReportServiceState(SERVICE_STOPPED_, (DWORD)g_failed);
}

/*---------------------------------------------------------------------------
  The program: the administrator's own attempt, then the service run.
---------------------------------------------------------------------------*/
static BOOL CommandLineAsksForService(void)
{
    static const WCHAR kSwitch[] = L"/service";
    const WCHAR *line = GetCommandLineW();
    for (; *line != 0; line++) {
        int index = 0;
        while (kSwitch[index] != 0 && line[index] == kSwitch[index]) index++;
        if (kSwitch[index] == 0) return TRUE;
    }
    return FALSE;
}

/* Runs the checks in the temporary LocalSystem service; answers its failures,
   or -1 when the service could not run. */
static int RunChecksAsLocalSystem(void)
{
    static WCHAR commandLine[600];
    WCHAR path[520];
    HANDLE manager, service;
    TEST_SERVICE_STATUS status;
    DWORD length, index, waited;
    int failures = -1;

    length = GetModuleFileNameW(NULL, path, 520);
    if (length == 0 || length >= 520) return -1;
    index = 0;
    commandLine[index++] = L'"';
    for (length = 0; path[length] != 0; length++) commandLine[index++] = path[length];
    commandLine[index++] = L'"';
    for (length = 0; L" /service"[length] != 0; length++) commandLine[index++] = L" /service"[length];
    commandLine[index] = 0;

    manager = pOpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager == NULL) { Check(FALSE, "service-manager", GetLastError()); return -1; }
    service = pOpenServiceW(manager, kServiceName, SERVICE_ALL_ACCESS_);   /* one an interrupted run left */
    if (service != NULL) { pDeleteService(service); pCloseServiceHandle(service); Sleep(500); }
    service = pCreateServiceW(manager, kServiceName, kServiceName, SERVICE_ALL_ACCESS_, SERVICE_WIN32_OWN_PROCESS_,
                              SERVICE_DEMAND_START_, SERVICE_ERROR_IGNORE_, commandLine, NULL, NULL, NULL, NULL,
                              NULL);
    Check(service != NULL, "service-created", service != NULL ? 0 : GetLastError());
    if (service != NULL) {
        BOOL started = pStartServiceW(service, 0, NULL);
        Check(started, "service-started", started ? 0 : GetLastError());
        for (waited = 0; started && waited < 120; waited++) {
            if (pQueryServiceStatus(service, &status) && status.State == SERVICE_STOPPED_) {
                failures = status.Win32ExitCode == ERROR_SERVICE_SPECIFIC_ ? (int)status.SpecificExitCode : 0;
                break;
            }
            Sleep(500);
        }
        Check(failures >= 0, "service-stopped", (DWORD)waited);
        pDeleteService(service);
        pCloseServiceHandle(service);
    }
    pCloseServiceHandle(manager);
    return failures;
}

void __cdecl start(void)
{
    HANDLE token = NULL;
    BOOL result;
    int serviceFailures;

    if (!ResolveFunctions()) {
        Check(FALSE, "functions", 0);
        goto done;
    }
    if (CommandLineAsksForService()) {
        static const TEST_SERVICE_TABLE_ENTRY table[2] = { { kServiceName, ServiceMain }, { NULL, NULL } };
        pStartServiceCtrlDispatcherW(table);
        ExitProcess(0);
    }
    Check(pLogonUserExW != NULL && pLogonUserExA != NULL, "functions-present", 0);
    if (pLogonUserExW == NULL) goto done;

    /* The administrator's own attempt (no TCB privilege), the account present:
       Windows XP's LSA logs it on; Windows 2000's refuses (ERROR_ACCESS_DENIED). */
    CreateTestAccount();
    SetLastError(0);
    result = pLogonUserExW(kTestUser, kLocalDomain, kTestPassword, LOGON32_LOGON_INTERACTIVE_,
                           LOGON32_PROVIDER_DEFAULT_, &token, NULL, NULL, NULL, NULL);
    Info("administrator-logon", result ? 0 : GetLastError());
    if (result && token != NULL) CloseHandle(token);
    pNetUserDel(NULL, kTestUser);

    /* everything else as LocalSystem (the service creates and deletes the account again) */
    serviceFailures = RunChecksAsLocalSystem();
    if (serviceFailures > 0) g_failed += serviceFailures;

done:
    Emit("LOGONEXT: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
