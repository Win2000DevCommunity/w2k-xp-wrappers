/*===========================================================================
  servicehosttest.c -- SVCHTEST.EXE: does svchost.exe run services as Windows
                       XP's does (modules/exadvapi/exadvapi_servicehost.c)?

  The program registers a group of services for Windows' own svchost.exe, all
  LocalSystem, all in one process (servicehosttest.h):
    SvcHostTestPlain      SVCHTST2.DLL, a service as Windows 2000 has them
    SvcHostTestXp         SVCHTST1.DLL, which exports SvchostPushServiceGlobals
    SvcHostTestOtherMain  SVCHTST1.DLL, by the name its registration gives
                          (ServiceMain); it runs when the one before does not:
                          the DLL has the data of one service
    SvcHostTestNoDll      a DLL that is not there
    SvcHostTestNoMain     SVCHTST2.DLL, by a name it does not have
  and starts and stops them:
    * the plain one runs, and stays all the time, so that the process does;
    * Windows XP's gets the table of the process (its SIDs, its routines), an RPC
      server on a pipe, and the callback for its end, all looked at by the service
      itself (servicehosttest_service.c);
    * its DLL is unloaded when it has stopped, as its registration says
      (ServiceDllUnloadOnStop = 1): the next start finds fresh data, in the same
      process; with the value 0 the DLL stays;
    * the two that cannot run are reported stopped with the reason -- 126, the
      module is not there; 127, the routine is not there -- at once, not after the
      time the service controller gives a silent service.
  In the end everything the program made is removed.

  The answers are Windows XP's: run there, every check passes. On Windows 2000
  without ExWrapper the services for Windows XP's host fail.

  "SVCHTEST: PASS|FAIL <check>" per check, "SVCHTEST: RESULT pass=<n> fail=<m>"
  at the end (exit code: failures). Console and COM1, hand-formatted (no C
  runtime). Needs an administrator, and the two DLLs beside the program.
===========================================================================*/
#include "excore.h"
#include "servicehosttest.h"

typedef HANDLE SC_HANDLE_;
typedef struct { DWORD type, state, accepted, win32Exit, serviceExit, checkPoint, waitHint; } SERVICE_STATUS_;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) int     WINAPI lstrlenW(LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, LPCVOID, DWORD);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, PVOID, PDWORD);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HANDLE, DWORD, LPWSTR, PDWORD, PDWORD, PDWORD, PVOID, PDWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) SC_HANDLE_ WINAPI CreateServiceW(SC_HANDLE_, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
                                                       LPCWSTR, LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenServiceW(SC_HANDLE_, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(SC_HANDLE_, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(SC_HANDLE_, DWORD, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(SC_HANDLE_, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI DeleteService(SC_HANDLE_);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(SC_HANDLE_);

#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_ALL_ACCESS_                 0x000F003FUL
#define REG_SZ_                         1UL
#define REG_EXPAND_SZ_                  2UL
#define REG_DWORD_                      4UL
#define REG_MULTI_SZ_                   7UL
#define GENERIC_WRITE_                  0x40000000UL
#define OPEN_EXISTING_                  3UL
#define SC_MANAGER_ALL_ACCESS_          0x000F003FUL
#define SERVICE_ALL_ACCESS_             0x000F01FFUL
#define SERVICE_WIN32_SHARE_PROCESS_    0x00000020UL
#define SERVICE_DEMAND_START_           3UL
#define SERVICE_ERROR_NORMAL_           1UL
#define SERVICE_STOPPED_                1UL
#define SERVICE_RUNNING_                4UL
#define SERVICE_CONTROL_STOP_           1UL
#define ERROR_MOD_NOT_FOUND_            126UL
#define ERROR_PROC_NOT_FOUND_           127UL

#define STATE_CHANGE_AT_MOST_MS         60000
/* The service controller gives a service that says nothing 80 seconds and more;
   one that is reported is answered as fast as a process starts. */
#define REPORT_AT_MOST_MS               20000
/* A stopped service's DLL is unloaded after the service said that it has stopped. */
#define UNLOAD_TAKES_MS                 1500

/*---------------------------------------------------------------------------
  Lines of the report.
---------------------------------------------------------------------------*/
typedef struct { char text[256]; DWORD length; } LINE;
static DWORD g_passed, g_failed;

static void Put(LINE *line, const char *text)
{
    while (*text != 0 && line->length < sizeof(line->text) - 3) line->text[line->length++] = *text++;
}
static void PutWide(LINE *line, LPCWSTR text)           /* the test's own names: ASCII */
{
    while (*text != 0 && line->length < sizeof(line->text) - 3) line->text[line->length++] = (char)*text++;
}
static void PutNumber(LINE *line, DWORD value)
{
    char digits[12];
    int  position = 11;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(line, digits + position);
}
static void Write(LINE *line)
{
    DWORD  written, attempt;
    HANDLE port = INVALID_HANDLE_VALUE;
    line->text[line->length++] = '\r';
    line->text[line->length++] = '\n';
    WriteFile(GetStdHandle((DWORD)-11), line->text, line->length, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, line->text, line->length, &written, NULL);
        CloseHandle(port);
    }
}
static void Check(BOOL passed, const char *check, DWORD value)
{
    LINE line;
    line.length = 0;
    if (passed) g_passed++; else g_failed++;
    Put(&line, passed ? "SVCHTEST: PASS " : "SVCHTEST: FAIL ");
    Put(&line, check);
    Put(&line, " (");
    PutNumber(&line, value);
    Put(&line, ")");
    Write(&line);
}

/*---------------------------------------------------------------------------
  The services' registration.
---------------------------------------------------------------------------*/
typedef struct {
    LPCWSTR name;
    LPCWSTR dll;                                        /* a file beside this program        */
    LPCWSTR serviceMain;                                /* NULL: the usual name              */
    BOOL    unloadsOnStop;                              /* has ServiceDllUnloadOnStop = 1    */
} TEST_SERVICE;
enum { PLAIN, FOR_XP, OTHER_MAIN, NO_DLL, NO_MAIN, SERVICE_COUNT };
static const TEST_SERVICE kServices[SERVICE_COUNT] = {
    { PLAIN_SERVICE_NAME,      L"SVCHTST2.DLL", NULL,                        FALSE },
    { XP_SERVICE_NAME,         L"SVCHTST1.DLL", NULL,                        TRUE  },
    { OTHER_MAIN_SERVICE_NAME, L"SVCHTST1.DLL", L"ServiceMainByAnotherName", FALSE },
    { NO_DLL_SERVICE_NAME,     L"SVCHTST9.DLL", NULL,                        FALSE },
    { NO_MAIN_SERVICE_NAME,    L"SVCHTST2.DLL", L"NoSuchRoutine",            FALSE },
};
/* The value of a group is the list of its services. */
static const WCHAR kGroupMembers[] = PLAIN_SERVICE_NAME L"\0" XP_SERVICE_NAME L"\0" OTHER_MAIN_SERVICE_NAME L"\0"
                                     NO_DLL_SERVICE_NAME L"\0" NO_MAIN_SERVICE_NAME L"\0";
static const WCHAR kGroupsKey[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Svchost";

static SC_HANDLE_ g_manager, g_handles[SERVICE_COUNT];

/* A path in pieces; the buffers are large enough for every name of this test. */
static void Append(LPWSTR path, LPCWSTR more)
{
    path += lstrlenW(path);
    while ((*path++ = *more++) != 0) { }
}

static DWORD TextBytes(LPCWSTR text) { return (DWORD)(lstrlenW(text) + 1) * sizeof(WCHAR); }

/* Services\<name>\Parameters, or a key under it. */
static HANDLE OpenParameters(int service, LPCWSTR subKey)
{
    WCHAR  path[256];
    HANDLE key = NULL;
    DWORD  disposition;
    path[0] = 0;
    Append(path, L"System\\CurrentControlSet\\Services\\");
    Append(path, kServices[service].name);
    Append(path, L"\\Parameters");
    if (subKey != NULL) { Append(path, L"\\"); Append(path, subKey); }
    return RegCreateKeyExW(HKEY_LOCAL_MACHINE_, path, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, &disposition) == 0 ? key : NULL;
}

static void SetUnloadOnStop(int service, DWORD value)
{
    HANDLE parameters = OpenParameters(service, NULL);
    if (parameters == NULL) return;
    RegSetValueExW(parameters, L"ServiceDllUnloadOnStop", 0, REG_DWORD_, &value, sizeof(value));
    RegCloseKey(parameters);
}

static BOOL RegisterService(int service, LPCWSTR folder)
{
    const TEST_SERVICE *test = &kServices[service];
    WCHAR  path[MAX_PATH + 32];
    HANDLE parameters;

    g_handles[service] = CreateServiceW(g_manager, test->name, test->name, SERVICE_ALL_ACCESS_, SERVICE_WIN32_SHARE_PROCESS_,
                                        SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_,
                                        L"%SystemRoot%\\system32\\svchost.exe -k " TEST_GROUP_NAME, NULL, NULL, NULL, NULL, NULL);
    if (g_handles[service] == NULL) return FALSE;
    parameters = OpenParameters(service, NULL);
    if (parameters == NULL) return FALSE;
    path[0] = 0;
    Append(path, folder);
    Append(path, test->dll);
    RegSetValueExW(parameters, L"ServiceDll", 0, REG_EXPAND_SZ_, path, TextBytes(path));
    if (test->serviceMain != NULL)
        RegSetValueExW(parameters, L"ServiceMain", 0, REG_SZ_, test->serviceMain, TextBytes(test->serviceMain));
    RegCloseKey(parameters);
    if (test->unloadsOnStop) SetUnloadOnStop(service, 1);
    return TRUE;
}

static BOOL RegisterGroup(BOOL there)
{
    HANDLE groups;
    LONG   error;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kGroupsKey, 0, KEY_ALL_ACCESS_, &groups) != 0) return FALSE;
    error = there ? RegSetValueExW(groups, TEST_GROUP_NAME, 0, REG_MULTI_SZ_, kGroupMembers, sizeof(kGroupMembers))
                  : RegDeleteValueW(groups, TEST_GROUP_NAME);
    RegCloseKey(groups);
    return error == 0;
}

/* Everything this program registers; also what an earlier run left. */
static void RemoveEverything(void)
{
    int service;
    for (service = 0; service < SERVICE_COUNT; service++) {
        SC_HANDLE_ handle = g_handles[service] != NULL ? g_handles[service]
                                                       : OpenServiceW(g_manager, kServices[service].name, SERVICE_ALL_ACCESS_);
        SERVICE_STATUS_ status;
        g_handles[service] = NULL;
        if (handle == NULL) continue;
        ControlService(handle, SERVICE_CONTROL_STOP_, &status);
        DeleteService(handle);
        CloseServiceHandle(handle);
    }
    RegisterGroup(FALSE);
}

/*---------------------------------------------------------------------------
  Starting and stopping, and what the services wrote.
---------------------------------------------------------------------------*/
static BOOL ReachesState(int service, DWORD wanted, SERVICE_STATUS_ *status)
{
    DWORD began = GetTickCount();
    for (;;) {
        if (QueryServiceStatus(g_handles[service], status) && status->state == wanted) return TRUE;
        if (GetTickCount() - began > STATE_CHANGE_AT_MOST_MS) return FALSE;
        Sleep(50);
    }
}

static BOOL StartAndRun(int service)
{
    SERVICE_STATUS_ status;
    return StartServiceW(g_handles[service], 0, NULL) && ReachesState(service, SERVICE_RUNNING_, &status);
}

static BOOL StopService(int service)
{
    SERVICE_STATUS_ status;
    return ControlService(g_handles[service], SERVICE_CONTROL_STOP_, &status) && ReachesState(service, SERVICE_STOPPED_, &status) &&
           status.win32Exit == 0;
}

static DWORD NumberFrom(int service, LPCWSTR value)
{
    HANDLE results = OpenParameters(service, RESULTS_KEY_NAME);
    DWORD  number = 0, type, bytes = sizeof(number);
    if (results == NULL) return 0;
    if (RegQueryValueExW(results, value, NULL, &type, &number, &bytes) != 0) number = 0;
    RegCloseKey(results);
    return number;
}

/* The service's own checks: one line each. */
static DWORD TakeResults(int service)
{
    HANDLE results = OpenParameters(service, RESULTS_KEY_NAME);
    DWORD  index, count = 0;
    if (results == NULL) return 0;
    for (index = 0; ; index++) {
        WCHAR name[128];
        DWORD nameLength = sizeof(name) / sizeof(name[0]), type, value = 0, bytes = sizeof(value), letter;
        LINE  line;
        line.length = 0;
        if (RegEnumValueW(results, index, name, &nameLength, NULL, &type, &value, &bytes) != 0) break;
        for (letter = 0; NUMBER_PREFIX[letter] != 0 && name[letter] == NUMBER_PREFIX[letter]; letter++) { }
        if (NUMBER_PREFIX[letter] == 0) continue;
        PutWide(&line, name);
        line.text[line.length] = 0;
        Check(value != 0, line.text, value);
        count++;
    }
    RegCloseKey(results);
    return count;
}

/* A service that cannot run: reported stopped, with the reason, and soon. */
static void CheckReported(int service, DWORD expectedError, const char *check, const char *checkOfTime)
{
    SERVICE_STATUS_ status;
    DWORD began = GetTickCount(), took;
    status.state = status.win32Exit = 0;
    /* StartService itself may tell the service's end already. */
    StartServiceW(g_handles[service], 0, NULL);
    while (QueryServiceStatus(g_handles[service], &status) && status.state != SERVICE_STOPPED_ &&
           GetTickCount() - began < 2 * STATE_CHANGE_AT_MOST_MS) Sleep(50);
    took = GetTickCount() - began;
    Check(status.state == SERVICE_STOPPED_ && status.win32Exit == expectedError, check, status.win32Exit);
    Check(took < REPORT_AT_MOST_MS, checkOfTime, took);
}

static void TestTheServices(void)
{
    DWORD process, checks;

    Check(StartAndRun(PLAIN), "a service of Windows 2000's kind runs", 0);
    process = NumberFrom(PLAIN, VALUE_PROCESS_ID);

    Check(StartAndRun(FOR_XP), "a service for Windows XP's host runs", 0);
    Check(process != 0 && NumberFrom(FOR_XP, VALUE_PROCESS_ID) == process, "both are in one process", process);
    Check(NumberFrom(FOR_XP, VALUE_STARTS_OF_THIS_DLL) == 1, "its first start", NumberFrom(FOR_XP, VALUE_STARTS_OF_THIS_DLL));
    Check(StopService(FOR_XP), "it stops by its callback", 0);
    checks = TakeResults(FOR_XP);
    Check(checks == 14, "the service has made all its checks", checks);
    {
        LINE line;
        line.length = 0;
        Put(&line, "SVCHTEST: INFO the host's NetBIOS reset answers ");
        PutNumber(&line, NumberFrom(FOR_XP, VALUE_NETBIOS_RESET));
        Write(&line);
    }

    Sleep(UNLOAD_TAKES_MS);
    Check(StartAndRun(FOR_XP), "it starts again", 0);
    Check(NumberFrom(FOR_XP, VALUE_STARTS_OF_THIS_DLL) == 1, "its DLL was unloaded and is fresh",
          NumberFrom(FOR_XP, VALUE_STARTS_OF_THIS_DLL));
    Check(NumberFrom(FOR_XP, VALUE_PROCESS_ID) == process, "in the same process", NumberFrom(FOR_XP, VALUE_PROCESS_ID));
    SetUnloadOnStop(FOR_XP, 0);
    Check(StopService(FOR_XP), "it stops again", 0);
    Sleep(UNLOAD_TAKES_MS);
    Check(StartAndRun(FOR_XP), "it starts a third time", 0);
    Check(NumberFrom(FOR_XP, VALUE_STARTS_OF_THIS_DLL) == 2, "its DLL stayed when its registration said so",
          NumberFrom(FOR_XP, VALUE_STARTS_OF_THIS_DLL));
    Check(StopService(FOR_XP), "it stops a third time", 0);

    Check(StartAndRun(OTHER_MAIN), "a service with another name for its ServiceMain runs", 0);
    Check(StopService(OTHER_MAIN), "and stops", 0);

    CheckReported(NO_DLL, ERROR_MOD_NOT_FOUND_, "a service without its DLL is stopped with the reason", "and at once");
    CheckReported(NO_MAIN, ERROR_PROC_NOT_FOUND_, "a service without its ServiceMain is stopped with the reason", "and at once too");

    Check(StopService(PLAIN), "the service of Windows 2000's kind stops", 0);
}

void __cdecl start(void)
{
    WCHAR folder[MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(NULL, folder, MAX_PATH);
    LINE  line;
    BOOL  registered;
    int   service;

    line.length = 0;
    folder[length] = 0;
    while (length > 0 && folder[length - 1] != '\\') folder[--length] = 0;

    g_manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    Check(g_manager != NULL, "the service controller answers", g_manager != NULL ? 0 : GetLastError());
    if (g_manager != NULL) {
        RemoveEverything();
        registered = RegisterGroup(TRUE);
        for (service = 0; registered && service < SERVICE_COUNT; service++) registered = RegisterService(service, folder);
        Check(registered, "the services are registered", registered ? 0 : GetLastError());
        if (registered) TestTheServices();
        RemoveEverything();
        CloseServiceHandle(g_manager);
    }

    Put(&line, "SVCHTEST: RESULT pass=");
    PutNumber(&line, g_passed);
    Put(&line, " fail=");
    PutNumber(&line, g_failed);
    Write(&line);
    ExitProcess(g_failed);
}
