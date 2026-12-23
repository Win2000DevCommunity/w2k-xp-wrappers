/*===========================================================================
  xppnpdrivertest.c -- XPPNPT.EXE: on-target test of Windows XP's rule for a
                       Plug and Play driver started before any device uses it
                       (modules/exntos/exntos_driverload.c), and, for the
                       reference answers, on Windows XP SP3.

  WHY
  ---
  A driver with an AddDevice routine that the service control manager starts
  before a device node names it -- Kaspersky Anti-Virus 2019's klif, started
  by its installer -- stays loaded on Windows XP. Windows 2000's IopLoadDriver
  unloads it again after its DriverEntry succeeded (IopStartDriverDevices,
  STATUS_PLUGPLAY_NO_DEVICE; StartService answers ERROR_SERVICE_DISABLED).
  Asked to stop it, Windows XP refuses (NtUnloadDriver:
  STATUS_INVALID_DEVICE_REQUEST); Windows 2000 calls its unload routine.
  ExNtos.sys gives the drivers built for Windows XP both of Windows XP's
  rules.

  WHAT
  ----
  XPPNPP.SYS (test/xppnpdrivertest_driver.c built for Windows XP, subsystem
  5.01, next to this program) is copied into the system's drivers folder and
  started as the demand-start kernel driver service "XpPnpProbe":
    pnp-start            StartService succeeds;
    pnp-driver-entry     its DriverEntry ran;
    pnp-running          the service reports SERVICE_RUNNING;
    pnp-stop-refused     the stop is refused (ControlService fails, the
                         unload routine does not run): Windows XP's
                         NtUnloadDriver does not unload a Plug and Play
                         driver -- it goes with its last device or at the
                         restart --, and ExNtos.sys gives the drivers built
                         for Windows XP that rule on Windows 2000; the
                         driver stays loaded until the restart.
  XPPNP0.SYS, the same driver built for Windows 2000 (subsystem 5.00), as
  "XpPnpProbe0" -- each system's own rule: (INFO) pnp-w2k-built-start, the
  start's answer (Windows XP keeps it; Windows 2000 keeps its own rule for
  drivers built for it, ERROR_SERVICE_DISABLED).
  The services are deleted and the files removed. One "XPPNPT: PASS|FAIL|INFO
  <check> <value>" line per check (console and COM1) and "XPPNPT: RESULT
  pass=<n> fail=<m>"; the exit code is the number of failures.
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
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE, PVOID);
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
#define SERVICE_STOPPED_            0x00000001UL
#define SERVICE_RUNNING_            0x00000004UL
#define ERROR_SERVICE_EXISTS_       1073UL
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_            0x0001UL
#define REG_DWORD_                  4UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_ 0x00000004UL
#define STOP_WAIT_STEPS             50
#define STOP_WAIT_STEP_MS           100

/* SERVICE_STATUS: dwServiceType, dwCurrentState, ... (seven DWORDs). */
typedef struct { DWORD serviceType, currentState, controlsAccepted, win32ExitCode,
                 serviceSpecificExitCode, checkPoint, waitHint; } TEST_SERVICE_STATUS;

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

static void Line(const char *verdict, const char *check, DWORD value)
{
    Emit("XPPNPT: ");
    Emit(verdict);
    Emit(" ");
    Emit(check);
    Emit(" ");
    EmitDecimal(value);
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

/* "<this program's folder>\<file>" */
static void SourcePath(WCHAR *path, DWORD capacity, const WCHAR *file)
{
    DWORD length = GetModuleFileNameW(NULL, path, capacity), slash = 0, index;
    for (index = 0; index < length; index++) if (path[index] == '\\') slash = index + 1;
    path[slash] = 0;
    AppendWide(path, capacity, file);
}

/* "<system directory>\drivers\<file>" */
static void TargetPath(WCHAR *path, DWORD capacity, const WCHAR *file)
{
    static const WCHAR kDrivers[] = { '\\','d','r','i','v','e','r','s','\\', 0 };
    path[0] = 0;
    GetSystemDirectoryW(path, capacity);
    AppendWide(path, capacity, kDrivers);
    AppendWide(path, capacity, file);
}

static BOOL ReadProbe(const WCHAR *serviceName, const WCHAR *valueName, DWORD *value)
{
    static const WCHAR kServices[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r',
                                       'o','l','S','e','t','\\','S','e','r','v','i','c','e','s','\\', 0 };
    WCHAR keyPath[200];
    HANDLE key;
    DWORD type = 0, size = sizeof(*value);
    BOOL read;
    keyPath[0] = 0;
    AppendWide(keyPath, 200, kServices);
    AppendWide(keyPath, 200, serviceName);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyPath, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    read = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)value, &size) == 0 && type == REG_DWORD_;
    RegCloseKey(key);
    return read;
}

/*---------------------------------------------------------------------------
  One driver: copied in, registered, started; answers; removed.
---------------------------------------------------------------------------*/
typedef struct {
    BOOL  Started;
    DWORD StartError;
    BOOL  DriverEntryRan;
    BOOL  Running;
    BOOL  Stopped;
    DWORD StopError;
    BOOL  Unloaded;
} PROBE_OUTCOME;

static void RunProbe(HANDLE manager, const WCHAR *serviceName, const WCHAR *fileName, const WCHAR *imagePath,
                     PROBE_OUTCOME *outcome)
{
    static WCHAR source[300], target[300];
    static const WCHAR kDriverEntry[] = { 'P','r','o','b','e','D','r','i','v','e','r','E','n','t','r','y', 0 };
    static const WCHAR kUnloaded[] = { 'P','r','o','b','e','U','n','l','o','a','d','e','d', 0 };
    TEST_SERVICE_STATUS status;
    HANDLE service;
    DWORD value = 0, step;

    outcome->Started = outcome->DriverEntryRan = outcome->Running = outcome->Stopped = outcome->Unloaded = FALSE;
    outcome->StartError = outcome->StopError = 0;
    SourcePath(source, 300, fileName);
    TargetPath(target, 300, fileName);
    if (!CopyFileW(source, target, FALSE)) { outcome->StartError = GetLastError(); return; }
    service = CreateServiceW(manager, serviceName, serviceName, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, imagePath, NULL, NULL, NULL, NULL, NULL);
    if (service == NULL && GetLastError() == ERROR_SERVICE_EXISTS_)
        service = OpenServiceW(manager, serviceName, SERVICE_ALL_ACCESS_);
    if (service == NULL) {
        outcome->StartError = GetLastError();
    } else {
        outcome->Started = StartServiceW(service, 0, NULL);
        if (!outcome->Started) outcome->StartError = GetLastError();
        outcome->DriverEntryRan = ReadProbe(serviceName, kDriverEntry, &value) && value == 1;
        outcome->Running = QueryServiceStatus(service, &status) && status.currentState == SERVICE_RUNNING_;
        if (outcome->Running) {
            if (!ControlService(service, SERVICE_CONTROL_STOP_, &status)) outcome->StopError = GetLastError();
            for (step = 0; step < STOP_WAIT_STEPS && outcome->StopError == 0; step++) {
                if (QueryServiceStatus(service, &status) && status.currentState == SERVICE_STOPPED_) break;
                Sleep(STOP_WAIT_STEP_MS);
            }
            outcome->Stopped = outcome->StopError == 0 && status.currentState == SERVICE_STOPPED_;
            value = 0;
            outcome->Unloaded = ReadProbe(serviceName, kUnloaded, &value) && value == 1;
        }
        DeleteService(service);
        CloseServiceHandle(service);
    }
    if (!DeleteFileW(target)) MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);
}

void __stdcall start(void)
{
    static const WCHAR kXpService[] = { 'X','p','P','n','p','P','r','o','b','e', 0 };
    static const WCHAR kXpFile[] = { 'X','P','P','N','P','P','.','S','Y','S', 0 };
    static const WCHAR kXpImage[] = { 'S','y','s','t','e','m','3','2','\\','d','r','i','v','e','r','s','\\',
                                      'X','P','P','N','P','P','.','S','Y','S', 0 };
    static const WCHAR kW2kService[] = { 'X','p','P','n','p','P','r','o','b','e','0', 0 };
    static const WCHAR kW2kFile[] = { 'X','P','P','N','P','0','.','S','Y','S', 0 };
    static const WCHAR kW2kImage[] = { 'S','y','s','t','e','m','3','2','\\','d','r','i','v','e','r','s','\\',
                                       'X','P','P','N','P','0','.','S','Y','S', 0 };
    PROBE_OUTCOME outcome;
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);

    if (manager == NULL) {
        Verdict(FALSE, "service-manager", GetLastError());
    } else {
        RunProbe(manager, kXpService, kXpFile, kXpImage, &outcome);
        Verdict(outcome.Started, "pnp-start", outcome.StartError);
        Verdict(outcome.DriverEntryRan, "pnp-driver-entry", 0);
        Verdict(outcome.Running, "pnp-running", 0);
        Verdict(outcome.Running && !outcome.Stopped && outcome.StopError != 0 && !outcome.Unloaded,
                "pnp-stop-refused", outcome.StopError);

        RunProbe(manager, kW2kService, kW2kFile, kW2kImage, &outcome);
        Line("INFO", outcome.Started ? "pnp-w2k-built-start-kept" : "pnp-w2k-built-start-refused",
             outcome.StartError);
        CloseServiceHandle(manager);
    }
    Emit("XPPNPT: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
