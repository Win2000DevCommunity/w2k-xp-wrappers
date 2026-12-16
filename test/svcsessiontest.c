/*===========================================================================
  svcsessiontest.c -- SVCSESS.EXE: Windows XP's session-change notifications
                      to a service (SERVICE_ACCEPT_SESSIONCHANGE) and to a
                      window (WTSRegisterSessionNotification), checked the
                      same way on Windows XP and on Windows 2000.

  Windows 2000's service controller refuses SERVICE_ACCEPT_SESSIONCHANGE in
  SetServiceStatus, so AnyDesk's service never left SERVICE_START_PENDING;
  ExWrapper passes the status on without the bit and delivers the control
  from the events its winlogon package records (include/exsession.h,
  modules/exadvapi/exadvapi_svcsession.c, modules/exwinlogon/,
  modules/exuser/exuser_session.c).

  What it does (run as an administrator in the logged-on session):
    1. creates the demand-start service "ExSvcSessTest" -- this program with
       "/service <log file>" -- and starts it; the service registers a
       HandlerEx, reports SERVICE_RUNNING accepting STOP and SESSIONCHANGE,
       and appends what happens to the log file:
         "SETSTATUS <result> <last error>"   SetServiceStatus's answer
         "SESSIONCHANGE <event> <session> <cbSize>"
         "OVERLAP"   its HandlerEx entered while another call of it ran
         "STOP"
    2. registers a window of its own with WTSRegisterSessionNotification;
    3. locks the workstation (LockWorkStation) and waits for WTS_SESSION_LOCK
       at the service and at the window, then prints
         "SVCSESS: LOCKED (unlock the workstation)"
       and waits up to three minutes for WTS_SESSION_UNLOCK at both (the
       acceptance harness unlocks it with Ctrl+Alt+Del and the password);
    4. stops the service and deletes it.
  "SVCSESS: PASS|FAIL <check>" per check, "SVCSESS: RESULT pass=<n> fail=<m>"
  at the end (exit code: failures). Console and COM1, hand-formatted (no C
  runtime). Windows XP SP3 gives the same results natively.
===========================================================================*/
#include "excore.h"

typedef HANDLE HWND;
typedef HANDLE SC_HANDLE_;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *);

typedef struct {
    UINT style; PVOID wndProc; INT classExtra, windowExtra; HMODULE instance; HANDLE icon, cursor, background;
    LPCWSTR menuName, className;
} WINDOW_CLASS_W;
typedef struct { HWND window; UINT message; ULONG_PTR wParam; LONG_PTR lParam; DWORD time; LONG x, y; } WINDOW_MESSAGE;

__declspec(dllimport) WORD    WINAPI RegisterClassW(const WINDOW_CLASS_W *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, INT, INT, INT, INT, HWND,
                                                     HANDLE, HMODULE, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LONG_PTR WINAPI DefWindowProcW(HWND, UINT, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(WINDOW_MESSAGE *, HWND, UINT, UINT, UINT);
__declspec(dllimport) LONG_PTR WINAPI DispatchMessageW(const WINDOW_MESSAGE *);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI LockWorkStation(void);

typedef struct { DWORD type, state, accepted, win32Exit, serviceExit, checkPoint, waitHint; } SERVICE_STATUS_;
typedef DWORD (WINAPI *HANDLER_EX)(DWORD, DWORD, PVOID, PVOID);
typedef struct { LPWSTR name; VOID (WINAPI *main)(DWORD, LPWSTR *); } SERVICE_TABLE_ENTRY_;

__declspec(dllimport) SC_HANDLE_ WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) SC_HANDLE_ WINAPI CreateServiceW(SC_HANDLE_, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
                                                       LPCWSTR, LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenServiceW(SC_HANDLE_, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(SC_HANDLE_, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(SC_HANDLE_, DWORD, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(SC_HANDLE_, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI DeleteService(SC_HANDLE_);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(SC_HANDLE_);
__declspec(dllimport) BOOL    WINAPI StartServiceCtrlDispatcherW(const SERVICE_TABLE_ENTRY_ *);
__declspec(dllimport) HANDLE  WINAPI RegisterServiceCtrlHandlerExW(LPCWSTR, HANDLER_EX, PVOID);
__declspec(dllimport) BOOL    WINAPI SetServiceStatus(HANDLE, SERVICE_STATUS_ *);

#define GENERIC_READ_             0x80000000UL
#define GENERIC_WRITE_            0x40000000UL
#define FILE_APPEND_DATA_         0x00000004UL
#define FILE_SHARE_READ_WRITE_    0x00000003UL
#define OPEN_EXISTING_            3UL
#define OPEN_ALWAYS_              4UL
#define FILE_END_                 2UL
#define INFINITE_                 0xFFFFFFFFUL
#define SC_MANAGER_ALL_ACCESS_    0x000F003FUL
#define SERVICE_ALL_ACCESS_       0x000F01FFUL
#define SERVICE_WIN32_OWN_PROCESS_ 0x00000010UL
#define SERVICE_DEMAND_START_     0x00000003UL
#define SERVICE_ERROR_NORMAL_     0x00000001UL
#define SERVICE_STOPPED_          1UL
#define SERVICE_STOP_PENDING_     3UL
#define SERVICE_RUNNING_          4UL
#define SERVICE_ACCEPT_STOP_      0x00000001UL
#define SERVICE_ACCEPT_SESSIONCHANGE_ 0x00000080UL
#define SERVICE_CONTROL_STOP_     1UL
#define SERVICE_CONTROL_INTERROGATE_ 4UL
#define SERVICE_CONTROL_SESSIONCHANGE_ 0x0000000EUL
#define NO_ERROR_                 0UL
#define ERROR_CALL_NOT_IMPLEMENTED_ 120UL
#define WM_WTSSESSION_CHANGE_     0x02B1
#define WTS_SESSION_LOCK_         7UL
#define WTS_SESSION_UNLOCK_       8UL
#define NOTIFY_FOR_THIS_SESSION_  0UL
#define PM_REMOVE_                1UL
#define QS_ALLINPUT_              0x04FFUL

static const WCHAR kServiceName[] = L"ExSvcSessTest";

/*---------------------------------------------------------------------------
  Output: console + COM1 (the driver), or the log file (the service).
---------------------------------------------------------------------------*/
static char  g_line[512];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void Put(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void PutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    int shift;
    Put("0x");
    for (shift = 28; shift >= 0; shift -= 4) { char one[2]; one[0] = digits[(value >> shift) & 15]; one[1] = 0; Put(one); }
}

static void EndConsoleLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    Put("\r\n");
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, g_line, g_lineLength, &written, NULL); CloseHandle(port); }
    g_lineLength = 0;
}

static void Report(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Put(passed ? "SVCSESS: PASS " : "SVCSESS: FAIL ");
    Put(check);
}

/*===========================================================================
  The service.
===========================================================================*/
static WCHAR   g_logPath[520];
static HANDLE  g_statusHandle;
static HANDLE  g_stopEvent;
static LONG volatile g_inHandler;

static void ServiceLog(const char *text, DWORD first, DWORD second, DWORD third, int numbers)
{
    HANDLE log;
    DWORD written;
    g_lineLength = 0;
    Put(text);
    if (numbers >= 1) { Put(" "); PutDecimal(first); }
    if (numbers >= 2) { Put(" "); PutDecimal(second); }
    if (numbers >= 3) { Put(" "); PutDecimal(third); }
    Put("\r\n");
    log = CreateFileW(g_logPath, FILE_APPEND_DATA_, FILE_SHARE_READ_WRITE_, NULL, OPEN_ALWAYS_, 0, NULL);
    if (log != INVALID_HANDLE_VALUE) {
        SetFilePointer(log, 0, NULL, FILE_END_);
        WriteFile(log, g_line, g_lineLength, &written, NULL);
        CloseHandle(log);
    }
    g_lineLength = 0;
}

static DWORD WINAPI ServiceHandler(DWORD control, DWORD eventType, PVOID eventData, PVOID context)
{
    DWORD result = NO_ERROR_;
    (void)context;
    if (InterlockedIncrement(&g_inHandler) != 1) ServiceLog("OVERLAP", 0, 0, 0, 0);
    switch (control) {
    case SERVICE_CONTROL_STOP_:
        ServiceLog("STOP", 0, 0, 0, 0);
        SetEvent(g_stopEvent);
        break;
    case SERVICE_CONTROL_INTERROGATE_:
        break;
    case SERVICE_CONTROL_SESSIONCHANGE_:
        Sleep(50);                         /* long enough for an overlapping call to show */
        ServiceLog("SESSIONCHANGE", eventType, eventData ? ((DWORD *)eventData)[1] : 0xFFFFFFFFUL,
                   eventData ? ((DWORD *)eventData)[0] : 0, 3);
        break;
    default:
        result = ERROR_CALL_NOT_IMPLEMENTED_;
    }
    InterlockedDecrement(&g_inHandler);
    return result;
}

static VOID WINAPI ServiceMain(DWORD argumentCount, LPWSTR *arguments)
{
    SERVICE_STATUS_ status;
    BOOL reported;
    (void)argumentCount; (void)arguments;
    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceHandler, (PVOID)(ULONG_PTR)0x1234);
    if (g_statusHandle == NULL) { ServiceLog("REGISTER-FAILED", GetLastError(), 0, 0, 1); return; }
    status.type = SERVICE_WIN32_OWN_PROCESS_;
    status.state = SERVICE_RUNNING_;
    status.accepted = SERVICE_ACCEPT_STOP_ | SERVICE_ACCEPT_SESSIONCHANGE_;
    status.win32Exit = 0; status.serviceExit = 0; status.checkPoint = 0; status.waitHint = 0;
    reported = SetServiceStatus(g_statusHandle, &status);
    ServiceLog("SETSTATUS", (DWORD)reported, reported ? 0 : GetLastError(), 0, 2);
    WaitForSingleObject(g_stopEvent, INFINITE_);
    status.state = SERVICE_STOPPED_;
    status.accepted = 0;
    SetServiceStatus(g_statusHandle, &status);
}

/*===========================================================================
  The driver.
===========================================================================*/
static int   g_windowEvents[32];
static LONG  g_windowEventCount;

static LONG_PTR WINAPI WindowProcedure(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam)
{
    if (message == WM_WTSSESSION_CHANGE_ && g_windowEventCount < 32) g_windowEvents[g_windowEventCount++] = (int)wParam;
    return DefWindowProcW(window, message, wParam, lParam);
}

/* Reads the service's log; TRUE when it holds `text`. */
static BOOL LogContains(const char *text)
{
    static char content[16384];
    DWORD read = 0, i, k;
    HANDLE log = CreateFileW(g_logPath, GENERIC_READ_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (log == INVALID_HANDLE_VALUE) return FALSE;
    if (!ReadFile(log, content, sizeof(content) - 1, &read, NULL)) read = 0;
    CloseHandle(log);
    content[read] = 0;
    for (i = 0; i < read; i++) {
        for (k = 0; text[k] != 0 && content[i + k] == text[k]; k++) {}
        if (text[k] == 0) return TRUE;
    }
    return FALSE;
}

static BOOL WindowGot(int event)
{
    LONG i;
    for (i = 0; i < g_windowEventCount; i++) if (g_windowEvents[i] == event) return TRUE;
    return FALSE;
}

/* Pumps messages until both the service's log holds `serviceLine` and the
   window got `event`, or `milliseconds` pass. */
static void WaitForEvent(const char *serviceLine, int event, DWORD milliseconds)
{
    DWORD start = GetTickCount();
    WINDOW_MESSAGE message;
    while (GetTickCount() - start < milliseconds) {
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) DispatchMessageW(&message);
        if (LogContains(serviceLine) && WindowGot(event)) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 250, QS_ALLINPUT_);
    }
}

static BOOL WaitForServiceState(SC_HANDLE_ service, DWORD wanted, DWORD milliseconds, SERVICE_STATUS_ *status)
{
    DWORD start = GetTickCount();
    do {
        if (QueryServiceStatus(service, status) && status->state == wanted) return TRUE;
        Sleep(200);
    } while (GetTickCount() - start < milliseconds);
    return FALSE;
}

typedef BOOL (WINAPI *PFN_WTSRegisterSessionNotification)(HWND, DWORD);
typedef BOOL (WINAPI *PFN_WTSUnRegisterSessionNotification)(HWND);

static void RunDriver(void)
{
    static WCHAR modulePath[520], binaryPath[1200];
    static const WCHAR wtsapiName[] = L"wtsapi32.dll";
    static const WCHAR className[] = L"ExSvcSessTestWindow";
    PFN_WTSRegisterSessionNotification registerWindow;
    PFN_WTSUnRegisterSessionNotification unregisterWindow;
    WINDOW_CLASS_W windowClass;
    SERVICE_STATUS_ status;
    SC_HANDLE_ manager, service;
    HWND window = NULL;
    DWORD length, i, k;
    BOOL started, registered = FALSE;

    /* The log file, in this user's temporary folder (the service, running as
       LocalSystem, may write there). */
    length = GetTempPathW(sizeof(g_logPath) / sizeof(WCHAR) - 32, g_logPath);
    if (length == 0) { Report(FALSE, "temp-folder"); EndConsoleLine(); return; }
    for (i = 0; L"svcsess.log"[i]; i++) g_logPath[length + i] = L"svcsess.log"[i];
    g_logPath[length + i] = 0;
    DeleteFileW(g_logPath);

    /* "<this program>" /service "<log>" */
    GetModuleFileNameW(NULL, modulePath, sizeof(modulePath) / sizeof(WCHAR));
    k = 0;
    binaryPath[k++] = L'"';
    for (i = 0; modulePath[i]; i++) binaryPath[k++] = modulePath[i];
    for (i = 0; L"\" /service \""[i]; i++) binaryPath[k++] = L"\" /service \""[i];
    for (i = 0; g_logPath[i]; i++) binaryPath[k++] = g_logPath[i];
    binaryPath[k++] = L'"';
    binaryPath[k] = 0;

    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager == NULL) { Report(FALSE, "open-service-manager"); Put(" error="); PutDecimal(GetLastError()); EndConsoleLine(); return; }
    service = OpenServiceW(manager, kServiceName, SERVICE_ALL_ACCESS_);       /* a run that did not finish */
    if (service != NULL) { ControlService(service, SERVICE_CONTROL_STOP_, &status); DeleteService(service);
                           CloseServiceHandle(service); Sleep(1000); }
    service = CreateServiceW(manager, kServiceName, kServiceName, SERVICE_ALL_ACCESS_, SERVICE_WIN32_OWN_PROCESS_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, binaryPath, NULL, NULL, NULL, NULL, NULL);
    Report(service != NULL, "create-service");
    if (service == NULL) { Put(" error="); PutDecimal(GetLastError()); }
    EndConsoleLine();
    if (service == NULL) { CloseServiceHandle(manager); return; }

    /* 1. Running, with SERVICE_ACCEPT_SESSIONCHANGE accepted. */
    started = StartServiceW(service, 0, NULL) && WaitForServiceState(service, SERVICE_RUNNING_, 30000, &status);
    Report(started, "service-running");
    Put(" state="); PutDecimal(status.state);
    EndConsoleLine();
    Report(LogContains("SETSTATUS 1 0"), "set-status-with-sessionchange");
    EndConsoleLine();
    Put("SVCSESS: note controls accepted as the controller reports them: "); PutHex(status.accepted);
    EndConsoleLine();

    /* 2. A window of ours, registered for the same events. */
    registerWindow = (PFN_WTSRegisterSessionNotification)GetProcAddress(LoadLibraryW(wtsapiName),
                                                                        "WTSRegisterSessionNotification");
    unregisterWindow = (PFN_WTSUnRegisterSessionNotification)GetProcAddress(LoadLibraryW(wtsapiName),
                                                                            "WTSUnRegisterSessionNotification");
    windowClass.style = 0; windowClass.wndProc = (PVOID)WindowProcedure; windowClass.classExtra = 0;
    windowClass.windowExtra = 0; windowClass.instance = NULL; windowClass.icon = NULL; windowClass.cursor = NULL;
    windowClass.background = NULL; windowClass.menuName = NULL; windowClass.className = className;
    if (RegisterClassW(&windowClass) != 0)
        window = CreateWindowExW(0, className, className, 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (window != NULL && registerWindow != NULL) registered = registerWindow(window, NOTIFY_FOR_THIS_SESSION_);
    Report(registered, "window-registered");
    EndConsoleLine();

    /* 3. Lock, then unlock (by the user, or the harness). */
    if (started) {
        LockWorkStation();
        WaitForEvent("SESSIONCHANGE 7 ", (int)WTS_SESSION_LOCK_, 30000);
        Report(LogContains("SESSIONCHANGE 7 "), "lock-reaches-service");
        EndConsoleLine();
        Report(WindowGot((int)WTS_SESSION_LOCK_), "lock-reaches-window");
        EndConsoleLine();
        Put("SVCSESS: LOCKED (unlock the workstation)");
        EndConsoleLine();
        WaitForEvent("SESSIONCHANGE 8 ", (int)WTS_SESSION_UNLOCK_, 180000);
        Report(LogContains("SESSIONCHANGE 8 "), "unlock-reaches-service");
        EndConsoleLine();
        Report(WindowGot((int)WTS_SESSION_UNLOCK_), "unlock-reaches-window");
        EndConsoleLine();
        Report(LogContains(" 8\r\n") || LogContains(" 8 8\r\n"), "notification-size");
        EndConsoleLine();
    }

    /* 4. Stopped through the service's HandlerEx, never two calls at a time. */
    if (started) {
        BOOL stopped = ControlService(service, SERVICE_CONTROL_STOP_, &status) &&
                       WaitForServiceState(service, SERVICE_STOPPED_, 30000, &status);
        Report(stopped && LogContains("STOP"), "service-stopped");
        EndConsoleLine();
        Report(!LogContains("OVERLAP"), "handler-calls-serialised");
        EndConsoleLine();
    }
    if (registered && unregisterWindow != NULL) unregisterWindow(window);
    if (window != NULL) DestroyWindow(window);
    Report(DeleteService(service), "delete-service");
    EndConsoleLine();
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
}

/*===========================================================================
  Entry: "/service <log>" runs the service; anything else the driver.
===========================================================================*/
void __stdcall start(void)
{
    static SERVICE_TABLE_ENTRY_ table[2];
    static WCHAR serviceNameCopy[32];
    LPWSTR commandLine = GetCommandLineW();
    LPWSTR marker = NULL;
    int i, k;

    for (i = 0; commandLine[i]; i++) {
        static const WCHAR flag[] = L"/service ";
        for (k = 0; flag[k] && commandLine[i + k] == flag[k]; k++) {}
        if (flag[k] == 0) { marker = commandLine + i + k; break; }
    }
    if (marker != NULL) {
        /* The log path, without its quotes. */
        if (*marker == L'"') marker++;
        for (i = 0; marker[i] && marker[i] != L'"' && i < 519; i++) g_logPath[i] = marker[i];
        g_logPath[i] = 0;
        for (i = 0; kServiceName[i]; i++) serviceNameCopy[i] = kServiceName[i];
        table[0].name = serviceNameCopy;
        table[0].main = ServiceMain;
        table[1].name = NULL;
        table[1].main = NULL;
        StartServiceCtrlDispatcherW(table);
        ExitProcess(0);
    }

    RunDriver();
    Put("SVCSESS: RESULT pass="); PutDecimal((DWORD)g_passed);
    Put(" fail="); PutDecimal((DWORD)g_failed);
    EndConsoleLine();
    ExitProcess((UINT)g_failed);
}
