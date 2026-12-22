/*===========================================================================
  xpkexportstest.c -- XPKTEST.EXE: on-target test of Windows XP's kernel
                      exports on Windows 2000 (modules/exntos/exntos_exports.c
                      and the routines it publishes: push locks, in-stack
                      queued spin locks, KeFlushQueuedDpcs, the WMI consumer
                      routines with ExSvcHost's WMI bridge, the IPv4 / IPv6
                      text routines, ...) and on Windows XP SP3 (its own
                      kernel). Both must give Windows XP's answers.

  The kernel half is XPKTEST.SYS (test/xpkexportstest_driver.c), next to this
  program: installed as the demand-start kernel driver service
  "XpKernelTest", started -- on Windows 2000 it loads only when the kernel
  exports every Windows XP name it imports --, asked to run its checks
  through \\.\XpKernelTest, stopped and removed again.

  Before the driver: Windows XP's memory-resource notifications (kernel32's
  CreateMemoryResourceNotification / QueryMemoryResourceNotification over the
  kernel's \KernelObjects\LowMemoryCondition / HighMemoryCondition, which
  ExNtos.sys keeps on Windows 2000).

  One "XPKTEST: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "XPKTEST: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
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
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_READ_               0x80000000UL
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
#define ERROR_SERVICE_ALREADY_RUNNING_ 1056UL
#define IOCTL_XPKTEST_RUN           0x00222000UL
#define REPORT_CAPACITY             65536

static const WCHAR kServiceName[] = { 'X','p','K','e','r','n','e','l','T','e','s','t', 0 };
static const WCHAR kDevicePath[] = { '\\','\\','.','\\','X','p','K','e','r','n','e','l','T','e','s','t', 0 };
static const WCHAR kDriverFile[] = { 'X','P','K','T','E','S','T','.','S','Y','S', 0 };

static char g_report[REPORT_CAPACITY];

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

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPKTEST: PASS " : "XPKTEST: FAIL ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

/* The driver's report: each line goes out with the prefix, its PASS / FAIL
   counted. */
static void EmitReport(const char *report)
{
    while (*report != 0) {
        char line[SERIAL_LINE_CAPACITY];
        DWORD length = 0;
        while (report[length] != 0 && report[length] != '\n' && length + 2 < sizeof(line)) {
            line[length] = report[length];
            length++;
        }
        line[length] = 0;
        if (length >= 4 && line[0] == 'P' && line[1] == 'A' && line[2] == 'S' && line[3] == 'S') g_passed++;
        if (length >= 4 && line[0] == 'F' && line[1] == 'A' && line[2] == 'I' && line[3] == 'L') g_failed++;
        Emit("XPKTEST: ");
        Emit(line);
        Emit("\n");
        report += length;
        while (*report == '\n') report++;
    }
}

/*---------------------------------------------------------------------------
  The driver service.
---------------------------------------------------------------------------*/
/* "<this program's folder>\XPKTEST.SYS" -- the service controller turns the
   full path of a kernel driver service's file into the NT path it records. */
static BOOL DriverImagePath(WCHAR *path, DWORD capacity)
{
    WCHAR program[260];
    DWORD length = GetModuleFileNameW(NULL, program, 260), slash = 0, index, out = 0;
    if (length == 0 || length >= 260) return FALSE;
    for (index = 0; index < length; index++) if (program[index] == '\\') slash = index + 1;
    if (slash + sizeof(kDriverFile) / sizeof(WCHAR) > capacity) return FALSE;
    for (index = 0; index < slash; index++) path[out++] = program[index];
    for (index = 0; kDriverFile[index] != 0; index++) path[out++] = kDriverFile[index];
    path[out] = 0;
    return TRUE;
}

static void RemoveService(HANDLE manager)
{
    HANDLE service = OpenServiceW(manager, kServiceName, SERVICE_ALL_ACCESS_);
    BYTE status[28];
    if (service == NULL) return;
    ControlService(service, SERVICE_CONTROL_STOP_, status);
    DeleteService(service);
    CloseServiceHandle(service);
}

/*---------------------------------------------------------------------------
  Windows XP's memory-resource notifications, as programs reach them: kernel32's
  CreateMemoryResourceNotification opens \KernelObjects\LowMemoryCondition or
  HighMemoryCondition, QueryMemoryResourceNotification reads it -- at most one
  of the two is signalled; a type that is neither is ERROR_INVALID_PARAMETER;
  everyone may wait on the events and read them, not set them (an administrator
  may: XP's DACL).
---------------------------------------------------------------------------*/
typedef HANDLE (WINAPI *PFN_CreateMemoryResourceNotification)(int type);
typedef BOOL   (WINAPI *PFN_QueryMemoryResourceNotification)(HANDLE notification, BOOL *state);

static void TestMemoryResourceNotifications(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HMODULE kernel32 = GetModuleHandleW(kernel32Name);
    PFN_CreateMemoryResourceNotification create = kernel32 == NULL ? NULL :
        (PFN_CreateMemoryResourceNotification)GetProcAddress(kernel32, "CreateMemoryResourceNotification");
    PFN_QueryMemoryResourceNotification query = kernel32 == NULL ? NULL :
        (PFN_QueryMemoryResourceNotification)GetProcAddress(kernel32, "QueryMemoryResourceNotification");
    HANDLE low, high, invalid;
    BOOL lowState = FALSE, highState = FALSE, queriedLow, queriedHigh;

    Verdict(create != NULL && query != NULL, "memcond-functions", 0);
    if (create == NULL || query == NULL) return;
    low = create(0);                                      /* LowMemoryResourceNotification  */
    Verdict(low != NULL, "memcond-create-low", low != NULL ? 0 : GetLastError());
    high = create(1);                                     /* HighMemoryResourceNotification */
    Verdict(high != NULL, "memcond-create-high", high != NULL ? 0 : GetLastError());
    SetLastError(0);
    invalid = create(2);
    Verdict(invalid == NULL && GetLastError() == 87, "memcond-create-invalid-type", GetLastError());
    if (low != NULL && high != NULL) {
        queriedLow = query(low, &lowState);
        queriedHigh = query(high, &highState);
        Verdict(queriedLow && queriedHigh, "memcond-query", (DWORD)queriedLow | ((DWORD)queriedHigh << 1));
        Verdict(!(lowState && highState), "memcond-at-most-one", (DWORD)lowState | ((DWORD)highState << 1));
        Emit("XPKTEST: INFO memcond-state ");
        EmitUnsigned((DWORD)lowState | ((DWORD)highState << 1));
        Emit("\n");
        Verdict(WaitForSingleObject(lowState ? low : high, 0) == (lowState || highState ? 0UL : 258UL),
                "memcond-wait-matches-state", 0);
    }
    if (low != NULL) CloseHandle(low);
    if (high != NULL) CloseHandle(high);
}

void __stdcall start(void)
{
    WCHAR imagePath[300];
    HANDLE manager, service, device;
    DWORD returned = 0;
    BOOL started;

    TestMemoryResourceNotifications();
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    Verdict(manager != NULL, "service-manager", manager != NULL ? 0 : GetLastError());
    if (manager == NULL || !DriverImagePath(imagePath, 300)) goto done;

    {   /* the image path, for the record */
        char narrow[300];
        DWORD index;
        for (index = 0; imagePath[index] != 0 && index + 1 < sizeof(narrow); index++)
            narrow[index] = imagePath[index] < 0x80 ? (char)imagePath[index] : '?';
        narrow[index] = 0;
        Emit("XPKTEST: INFO image-path "); Emit(narrow); Emit("\n");
    }
    RemoveService(manager);                       /* a left-over from an interrupted run */
    service = CreateServiceW(manager, kServiceName, kServiceName, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, imagePath, NULL, NULL, NULL, NULL, NULL);
    Verdict(service != NULL, "service-created", service != NULL ? 0 : GetLastError());
    if (service == NULL) goto closeManager;

    /* On Windows 2000 the loader binds every Windows XP name the driver
       imports through the export tables ExNtos.sys extended: a missing one
       is ERROR_PROC_NOT_FOUND (127). */
    started = StartServiceW(service, 0, NULL) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING_;
    Verdict(started, "driver-loaded", started ? 0 : GetLastError());
    if (started) {
        device = CreateFileW(kDevicePath, GENERIC_READ_ | GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        Verdict(device != INVALID_HANDLE_VALUE_, "device-opened", device != INVALID_HANDLE_VALUE_ ? 0 : GetLastError());
        if (device != INVALID_HANDLE_VALUE_) {
            BOOL ran = DeviceIoControl(device, IOCTL_XPKTEST_RUN, NULL, 0, g_report, REPORT_CAPACITY, &returned, NULL);
            Verdict(ran && returned != 0, "checks-ran", ran ? returned : GetLastError());
            if (ran && returned != 0) {
                g_report[REPORT_CAPACITY - 1] = 0;
                EmitReport(g_report);
            }
            CloseHandle(device);
        }
    }
    CloseServiceHandle(service);
    RemoveService(manager);
closeManager:
    CloseServiceHandle(manager);
done:
    Emit("XPKTEST: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
