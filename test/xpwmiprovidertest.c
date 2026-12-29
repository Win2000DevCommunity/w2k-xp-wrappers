/*===========================================================================
  xpwmiprovidertest.c -- XPWMIT.EXE: on-target test of Windows XP's WMI
                         callback contract for a driver built for Windows XP
                         (modules/exntos/exntos_wmiprovider.c), and, for the
                         reference answers, on Windows XP SP3 (whose kernel
                         has the contract itself).

  WHY
  ---
  Every driver built with Windows XP's software tracing registers its WMI
  provider block with IoWMIRegistrationControl(&block, REGISTER |
  TRACE_PROVIDER | CALLBACK). Windows XP calls the routine in the block's
  first field with six arguments; Windows 2000 runs the block itself as the
  routine -- Kaspersky Anti-Virus 2019's klhk.sys stopped Windows 2000 with
  PAGE_FAULT_IN_NONPAGED_AREA at its block's address.

  WHAT
  ----
  XPWMIP.SYS (test/xpwmiprovidertest_driver.c, next to this program; built
  for Windows XP: subsystem 5.01) is copied into the system's drivers folder,
  registered as the demand-start kernel driver service "XpWmiProbe" and
  started -- the WMI driver extensions service ("Wmi") started first, as it
  is Windows 2000's WMI service that asks a provider for its registration
  information (Windows XP's kernel asks while the provider registers). Then:
    wmi-register         its registration answered STATUS_SUCCESS;
    wmi-callback-called  WMI called its routine (within a minute);
    wmi-callback-context the routine's context argument was the block, as
                         Windows XP passes it;
    wmi-first-action     (INFO) the first call's action code -- 0x0B,
                         IRP_MN_REGINFO_EX, from Windows XP's kernel; 8,
                         IRP_MN_REGINFO, from Windows 2000's WMI service;
  and, as soon as the first call has begun, the driver is stopped -- that
  call takes three seconds, so on Windows 2000, where it comes from the WMI
  service after the registration, the unload overlaps it:
    wmi-call-at-unload   (INFO) a call was in the routine as the unload began;
    wmi-deregister       the driver's deregistration (WMIREG_ACTION_DEREGISTER
                         alone, as WPP deregisters) answered STATUS_SUCCESS;
    wmi-deregister-waits no call was left in the routine once the
                         deregistration returned;
    wmi-callback-count   (INFO) how many calls the routine had in all;
  then the service is deleted and the file removed.
  One "XPWMIT: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "XPWMIT: RESULT pass=<n> fail=<m>"; the exit code is the number
  of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR path, DWORD attributes);
#define FILE_ATTRIBUTE_NORMAL_  0x80u
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define SC_MANAGER_ALL_ACCESS_      0x000F003FUL
#define SERVICE_ALL_ACCESS_         0x000F01FFUL
#define SERVICE_KERNEL_DRIVER_      0x00000001UL
#define SERVICE_DEMAND_START_       0x00000003UL
#define SERVICE_ERROR_NORMAL_       0x00000001UL
#define SERVICE_CONTROL_STOP_       0x00000001UL
#define ERROR_SERVICE_EXISTS_       1073UL
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_            0x0001UL
#define REG_DWORD_                  4UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_ 0x00000004UL
#define ERROR_SERVICE_ALREADY_RUNNING_ 1056UL
#define CALLBACK_WAIT_STEPS         600         /* 600 x 100 ms: a minute */
#define CALLBACK_WAIT_STEP_MS       100
#define UNLOAD_WAIT_STEPS           100         /* 100 x 100 ms: ten seconds */
#define WMI_SERVICE_START_WAIT_MS   3000

static const WCHAR kServiceName[] = { 'X','p','W','m','i','P','r','o','b','e', 0 };
static const WCHAR kWmiServiceName[] = { 'W','m','i', 0 };
static const WCHAR kDriverFile[] = { 'X','P','W','M','I','P','.','S','Y','S', 0 };
/* ImagePath relative to the Windows folder, whatever its name and drive. */
static const WCHAR kImagePath[] = { 'S','y','s','t','e','m','3','2','\\','d','r','i','v','e','r','s','\\',
                                    'X','P','W','M','I','P','.','S','Y','S', 0 };
static const WCHAR kProbeKey[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r','o',
                                   'l','S','e','t','\\','S','e','r','v','i','c','e','s','\\',
                                   'X','p','W','m','i','P','r','o','b','e', 0 };

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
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
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789abcdef";
    char text[11];
    int i;
    text[0] = '0';
    text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 15];
    text[10] = 0;
    Emit(text);
}

static void Line(const char *verdict, const char *check, DWORD value)
{
    Emit("XPWMIT: ");
    Emit(verdict);
    Emit(" ");
    Emit(check);
    Emit(" ");
    EmitHex(value);
    Emit("\n");
}

static void Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Line(passed ? "PASS" : "FAIL", check, value);
}

/*---------------------------------------------------------------------------
  Paths and the probe's record.
---------------------------------------------------------------------------*/
static void AppendWide(WCHAR *buffer, DWORD capacity, const WCHAR *text)
{
    DWORD used = 0, index = 0;
    while (buffer[used] != 0) used++;
    while (text[index] != 0 && used + 1 < capacity) buffer[used++] = text[index++];
    buffer[used] = 0;
}

/* "<this program's folder>\XPWMIP.SYS" */
static void DriverSourcePath(WCHAR *path, DWORD capacity)
{
    DWORD length = GetModuleFileNameW(NULL, path, capacity), slash = 0, index;
    for (index = 0; index < length; index++) if (path[index] == '\\') slash = index + 1;
    path[slash] = 0;
    AppendWide(path, capacity, kDriverFile);
}

/* "<system directory>\drivers\XPWMIP.SYS" */
static void DriverTargetPath(WCHAR *path, DWORD capacity)
{
    static const WCHAR kDrivers[] = { '\\','d','r','i','v','e','r','s','\\', 0 };
    path[0] = 0;
    GetSystemDirectoryW(path, capacity);
    AppendWide(path, capacity, kDrivers);
    AppendWide(path, capacity, kDriverFile);
}

static BOOL ReadProbe(const WCHAR *valueName, DWORD *value)
{
    HANDLE key;
    DWORD type = 0, size = sizeof(*value);
    BOOL read;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kProbeKey, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    read = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)value, &size) == 0 && type == REG_DWORD_;
    RegCloseKey(key);
    return read;
}

/* The WMI driver extensions service running (INFO: whether it had to be
   started, or why it could not be). */
static void StartWmiService(HANDLE manager)
{
    HANDLE wmi = OpenServiceW(manager, kWmiServiceName, SERVICE_ALL_ACCESS_);
    DWORD outcome = 0;
    if (wmi == NULL) {
        outcome = GetLastError();
    } else {
        if (StartServiceW(wmi, 0, NULL)) Sleep(WMI_SERVICE_START_WAIT_MS);
        else outcome = GetLastError();
        CloseServiceHandle(wmi);
    }
    Line("INFO", "wmi-service-start", outcome == ERROR_SERVICE_ALREADY_RUNNING_ ? 0 : outcome);
}

/*---------------------------------------------------------------------------
  The test.
---------------------------------------------------------------------------*/
void __stdcall start(void)
{
    static WCHAR source[300], target[300];
    static const WCHAR kRegister[] = { 'P','r','o','b','e','R','e','g','i','s','t','e','r', 0 };
    static const WCHAR kCallbacks[] = { 'P','r','o','b','e','C','a','l','l','b','a','c','k','s', 0 };
    static const WCHAR kContext[] = { 'P','r','o','b','e','C','o','n','t','e','x','t','B','l','o','c','k', 0 };
    static const WCHAR kFirstAction[] = { 'P','r','o','b','e','F','i','r','s','t','A','c','t','i','o','n', 0 };
    static const WCHAR kDeregister[] = { 'P','r','o','b','e','D','e','r','e','g','i','s','t','e','r', 0 };
    static const WCHAR kActiveAtUnload[] = { 'P','r','o','b','e','C','a','l','l','A','c','t','i','v','e','A','t',
                                             'U','n','l','o','a','d', 0 };
    static const WCHAR kActiveAfterDeregister[] = { 'P','r','o','b','e','C','a','l','l','A','c','t','i','v','e',
                                                    'A','f','t','e','r','D','e','r','e','g','i','s','t','e','r', 0 };
    DWORD statusRegistered = 0xFFFFFFFFUL, callbacks = 0, contextIsBlock = 0, firstAction = 0;
    DWORD statusDeregistered = 0xFFFFFFFFUL, activeAtUnload = 0, activeAfterDeregister = 1, step;
    BYTE serviceStatus[28];
    HANDLE manager, service = NULL;
    BOOL copied, started = FALSE;

    DriverSourcePath(source, 300);
    DriverTargetPath(target, 300);
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);         /* the copy of an earlier run is as read-only as the CD it came from */
    copied = CopyFileW(source, target, FALSE);
    if (!copied) Verdict(FALSE, "driver-copied", GetLastError());
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager == NULL) {
        Verdict(FALSE, "service-manager", GetLastError());
    } else {
        StartWmiService(manager);
        service = CreateServiceW(manager, kServiceName, kServiceName, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                                 SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, kImagePath, NULL, NULL, NULL, NULL,
                                 NULL);
        if (service == NULL && GetLastError() == ERROR_SERVICE_EXISTS_)
            service = OpenServiceW(manager, kServiceName, SERVICE_ALL_ACCESS_);
        if (service == NULL) Verdict(FALSE, "service-created", GetLastError());
    }
    if (service != NULL && copied) {
        started = StartServiceW(service, 0, NULL);
        if (!started) Verdict(FALSE, "driver-started", GetLastError());
    }

    if (started) {
        BOOL registerRead, contextRead, activeAfterRead;
        /* Each value is read before its verdict line names it (the order in
           which a call's arguments are evaluated is the compiler's). */
        registerRead = ReadProbe(kRegister, &statusRegistered);
        Verdict(registerRead && statusRegistered == 0, "wmi-register", statusRegistered);
        for (step = 0; step < CALLBACK_WAIT_STEPS; step++) {
            if (ReadProbe(kCallbacks, &callbacks) && callbacks >= 1) break;
            Sleep(CALLBACK_WAIT_STEP_MS);
        }
        /* Stopped at once: on Windows 2000 the first call is still running. */
        ControlService(service, SERVICE_CONTROL_STOP_, serviceStatus);
        for (step = 0; step < UNLOAD_WAIT_STEPS; step++) {
            if (ReadProbe(kDeregister, &statusDeregistered)) break;
            Sleep(CALLBACK_WAIT_STEP_MS);
        }
        Verdict(callbacks >= 1, "wmi-callback-called", callbacks);
        contextRead = ReadProbe(kContext, &contextIsBlock);
        Verdict(contextRead && contextIsBlock == 1, "wmi-callback-context", contextIsBlock);
        ReadProbe(kFirstAction, &firstAction);
        Line("INFO", "wmi-first-action", firstAction);
        ReadProbe(kActiveAtUnload, &activeAtUnload);
        Line("INFO", "wmi-call-at-unload", activeAtUnload);
        Verdict(statusDeregistered == 0, "wmi-deregister", statusDeregistered);
        activeAfterRead = ReadProbe(kActiveAfterDeregister, &activeAfterDeregister);
        Verdict(activeAfterRead && activeAfterDeregister == 0, "wmi-deregister-waits", activeAfterDeregister);
        ReadProbe(kCallbacks, &callbacks);
        Line("INFO", "wmi-callback-count", callbacks);
    }

    if (service != NULL) {
        DeleteService(service);
        CloseServiceHandle(service);
    }
    if (manager != NULL) CloseServiceHandle(manager);
    if (!DeleteFileW(target)) MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);

    Emit("XPWMIT: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
