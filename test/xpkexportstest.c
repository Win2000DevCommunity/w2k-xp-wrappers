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

  Then the second driver, XPKTST2.SYS (test/xpkexportstest2_driver.c), service
  "XpKernelTest2", device \\.\XpKernelTest2, the same way: the Windows XP
  names BlackWingCat's extended kernel adds to Windows 2000, from the kernel
  and the driver libraries NDIS.SYS, SCSIPORT.SYS and VIDEOPRT.SYS, as
  ExNtos.sys gives them with Windows XP's own code. And the third, XPKTST3.SYS
  (test/xpkexportstest3_driver.c), "XpKernelTest3": Windows XP's routines for
  partition tables and for the stacks of devices.

  XPKTEST.EXE [/disk N]
    /disk N   the third driver may write disk N, to test the routines that
              write partition tables. EVERYTHING ON THE DISK IS LOST. Never
              the first disk (0).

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
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE, PVOID, PVOID, PVOID, PVOID);
__declspec(dllimport) BOOL    WINAPI ProcessIdToSessionId(DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(PVOID);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *,
                                                     PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HANDLE, DWORD, LPWSTR, PDWORD, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegQueryInfoKeyW(HANDLE, LPWSTR, PDWORD, PDWORD, PDWORD, PDWORD, PDWORD, PDWORD,
                                                      PDWORD, PDWORD, PDWORD, PVOID);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
/* user32: a window-manager call makes this thread (and process) a win32k
   one, as the accessors of their win32k parts expect. */
__declspec(dllimport) HANDLE  WINAPI GetForegroundWindow(void);
/* The helper thread the driver reads and writes the context of. */
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, DWORD, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);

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
#define IOCTL_XPKTEST_REGISTRY_BEGIN 0x00222004UL   /* the driver's registry routine registered ...      */
#define IOCTL_XPKTEST_REGISTRY_END  0x00222008UL    /* ... and unregistered, with what it saw reported   */
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_ALL_ACCESS_             0x000F003FUL
#define REG_OPTION_VOLATILE_        0x00000001UL
#define REG_DWORD_                  4UL
#define ERROR_ACCESS_DENIED_        5L
#define FILE_ATTRIBUTE_NORMAL_      0x00000080UL
#define REPORT_CAPACITY             65536

static const WCHAR kServiceName[] = { 'X','p','K','e','r','n','e','l','T','e','s','t', 0 };
static const WCHAR kDevicePath[] = { '\\','\\','.','\\','X','p','K','e','r','n','e','l','T','e','s','t', 0 };
static const WCHAR kDriverFile[] = { 'X','P','K','T','E','S','T','.','S','Y','S', 0 };
/* The further drivers, run after it one after the other; the checks' names
   carry the driver's number. */
typedef struct _FURTHER_DRIVER {
    const WCHAR *ServiceName, *DevicePath, *DriverFile;
    const char  *CopiedCheck, *ServiceCheck, *LoadedCheck, *OpenedCheck, *RanCheck;
} FURTHER_DRIVER;
static const FURTHER_DRIVER kFurtherDrivers[] = {
    /* the names BlackWingCat's extended kernel adds, from the kernel and the
       driver libraries (test/xpkexportstest2_driver.c) */
    { L"XpKernelTest2", L"\\\\.\\XpKernelTest2", L"XPKTST2.SYS",
      "driver2-copied", "service2-created", "driver2-loaded", "device2-opened", "checks2-ran" },
    /* partition tables and device stacks (test/xpkexportstest3_driver.c) */
    { L"XpKernelTest3", L"\\\\.\\XpKernelTest3", L"XPKTST3.SYS",
      "driver3-copied", "service3-created", "driver3-loaded", "device3-opened", "checks3-ran" },
};
#define NO_DISK                     0xFFFFFFFFUL        /* no disk may be written */

static char g_report[REPORT_CAPACITY];

/* What this program tells the driver of itself, so that Windows XP's
   process and thread accessors are checked against the very process and
   thread they are asked about (test/xpkexportstest_driver.c reads the same
   layout). */
typedef struct _XPKTEST_CALLER {
    PVOID     Peb;
    PVOID     Teb;
    PVOID     ImageBase;
    DWORD     ProcessId;
    DWORD     ThreadId;
    DWORD     ParentProcessId;
    DWORD     SessionId;
    ULONGLONG CreateTime;
    DWORD     ServicePack;          /* (major << 8) | minor */
    DWORD     MajorVersion, MinorVersion, BuildNumber;
    DWORD     WaitingThreadId;      /* a thread of this program waiting in the kernel */
} XPKTEST_CALLER;

/* The waiting thread: tells it is about to wait, then waits until released
   -- the driver reads and writes its user-mode context meanwhile
   (PsGetContextThread / PsSetContextThread through a special kernel APC). */
static HANDLE g_helperReady, g_helperRelease;

static DWORD WINAPI WaitingThread(PVOID parameter)
{
    (void)parameter;
    SetEvent(g_helperReady);
    WaitForSingleObject(g_helperRelease, 0xFFFFFFFFUL);
    return 0;
}

/* Started before the run: its id goes to the driver once it waits. */
static HANDLE StartWaitingThread(DWORD *threadId)
{
    HANDLE thread;
    *threadId = 0;
    g_helperReady = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_helperRelease = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_helperReady == NULL || g_helperRelease == NULL) return NULL;
    thread = CreateThread(NULL, 0, WaitingThread, NULL, 0, threadId);
    if (thread == NULL) return NULL;
    WaitForSingleObject(g_helperReady, 5000);
    Sleep(100);                                     /* well inside its wait */
    return thread;
}

typedef LONG (WINAPI *NT_QUERY_INFORMATION_PROCESS)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void DescribeCaller(XPKTEST_CALLER *caller)
{
    struct { LONG ExitStatus; PVOID Peb; ULONG Affinity; LONG Priority; ULONG UniqueId, ParentId; } basic;
    struct { DWORD Size, Major, Minor, Build, Platform; WCHAR Csd[128];
             USHORT SpMajor, SpMinor, Suite; BYTE Type, Reserved; } version;
    ULONGLONG exitTime, kernelTime, userTime;
    NT_QUERY_INFORMATION_PROCESS query =
        (NT_QUERY_INFORMATION_PROCESS)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    DWORD index;

    for (index = 0; index < sizeof(*caller); index++) ((BYTE *)caller)[index] = 0;
    (void)GetForegroundWindow();
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(caller->Peb));
    __asm__ __volatile__("movl %%fs:0x18, %0" : "=r"(caller->Teb));
    caller->ImageBase = *(PVOID *)((BYTE *)caller->Peb + 8);       /* PEB.ImageBaseAddress */
    caller->ProcessId = GetCurrentProcessId();
    caller->ThreadId = GetCurrentThreadId();
    if (query != NULL && query(GetCurrentProcess(), 0, &basic, sizeof(basic), NULL) >= 0)
        caller->ParentProcessId = basic.ParentId;
    if (!ProcessIdToSessionId(caller->ProcessId, &caller->SessionId)) caller->SessionId = 0;
    GetProcessTimes(GetCurrentProcess(), &caller->CreateTime, &exitTime, &kernelTime, &userTime);
    for (index = 0; index < sizeof(version); index++) ((BYTE *)&version)[index] = 0;
    version.Size = sizeof(version);
    if (GetVersionExW(&version)) {
        caller->MajorVersion = version.Major;
        caller->MinorVersion = version.Minor;
        caller->BuildNumber = version.Build;
        caller->ServicePack = ((DWORD)version.SpMajor << 8) | version.SpMinor;
    }
}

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
  Registry callbacks seen from user mode: between REGISTRY_BEGIN and
  REGISTRY_END the driver's routine is registered, and this program works on
  its own volatile key with advapi32 -- every operation reaches the routine
  as a user-mode caller's, and the routine refuses the value "Blocked"
  (STATUS_ACCESS_DENIED, which advapi32 hands over as ERROR_ACCESS_DENIED).
---------------------------------------------------------------------------*/
static const WCHAR kUserTestKey[] = { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r',
                                      'X','p','k','U','s','e','r', 0 };
static const WCHAR kValue1[]  = { 'V','a','l','u','e','1', 0 };
static const WCHAR kBlocked[] = { 'B','l','o','c','k','e','d', 0 };

static void TestUserRegistryCallbacks(HANDLE device)
{
    DWORD returned = 0, disposition = 0, data = 0x12345678UL, type = 0, size, values = 0;
    HANDLE key = NULL;
    BYTE buffer[64];
    WCHAR name[32];
    LONG error;
    BOOL ran = DeviceIoControl(device, IOCTL_XPKTEST_REGISTRY_BEGIN, NULL, 0, NULL, 0, &returned, NULL);

    Verdict(ran, "cmuser-begin", ran ? 0 : GetLastError());
    if (!ran) return;
    error = RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kUserTestKey, 0, NULL, REG_OPTION_VOLATILE_, KEY_ALL_ACCESS_, NULL,
                            &key, &disposition);
    Verdict(error == 0, "cmuser-create-key", (DWORD)error);
    if (error == 0) {
        error = RegSetValueExW(key, kValue1, 0, REG_DWORD_, (const BYTE *)&data, sizeof(data));
        Verdict(error == 0, "cmuser-set-value", (DWORD)error);
        error = RegSetValueExW(key, kBlocked, 0, REG_DWORD_, (const BYTE *)&data, sizeof(data));
        Verdict(error == ERROR_ACCESS_DENIED_, "cmuser-set-value-refused", (DWORD)error);
        size = sizeof(buffer);
        error = RegQueryValueExW(key, kValue1, NULL, &type, buffer, &size);
        Verdict(error == 0 && type == REG_DWORD_ && size == sizeof(data), "cmuser-query-value", (DWORD)error);
        size = sizeof(name) / sizeof(name[0]);
        error = RegEnumValueW(key, 0, name, &size, NULL, NULL, NULL, NULL);
        Verdict(error == 0, "cmuser-enumerate-value", (DWORD)error);
        error = RegQueryInfoKeyW(key, NULL, NULL, NULL, NULL, NULL, NULL, &values, NULL, NULL, NULL, NULL);
        Verdict(error == 0 && values == 1, "cmuser-query-info-key", error == 0 ? values : (DWORD)error);
        error = RegDeleteValueW(key, kValue1);
        Verdict(error == 0, "cmuser-delete-value", (DWORD)error);
        RegCloseKey(key);
        error = RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kUserTestKey);
        Verdict(error == 0, "cmuser-delete-key", (DWORD)error);
    }
    returned = 0;
    ran = DeviceIoControl(device, IOCTL_XPKTEST_REGISTRY_END, NULL, 0, g_report, REPORT_CAPACITY, &returned, NULL);
    Verdict(ran && returned != 0, "cmuser-end", ran ? returned : GetLastError());
    if (ran && returned != 0) {
        g_report[REPORT_CAPACITY - 1] = 0;
        EmitReport(g_report);
    }
}

/*---------------------------------------------------------------------------
  The driver service.
---------------------------------------------------------------------------*/
/* "<this program's folder>\<driverFile>" -- the service controller turns the
   full path of a kernel driver service's file into the NT path it records. */
static BOOL DriverImagePath(WCHAR *path, DWORD capacity, const WCHAR *driverFile)
{
    WCHAR program[260];
    DWORD length = GetModuleFileNameW(NULL, program, 260), slash = 0, index, out = 0;
    if (length == 0 || length >= 260) return FALSE;
    for (index = 0; index < length; index++) if (program[index] == '\\') slash = index + 1;
    for (index = 0; driverFile[index] != 0; index++) {
    }
    if (slash + index + 1 > capacity) return FALSE;
    for (index = 0; index < slash; index++) path[out++] = program[index];
    for (index = 0; driverFile[index] != 0; index++) path[out++] = driverFile[index];
    path[out] = 0;
    return TRUE;
}

static void RemoveService(HANDLE manager, const WCHAR *serviceName)
{
    HANDLE service = OpenServiceW(manager, serviceName, SERVICE_ALL_ACCESS_);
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

/* The Windows XP names ExNtos.sys withheld on this kernel because a
   routine's own check failed (its service key's "WithheldExports"; absent
   when nothing was withheld, and on Windows XP itself). */
/* Where the kernel modules this test is about lie (psapi's
   EnumDeviceDrivers, loaded at run time): for the record. */
typedef BOOL  (WINAPI *ENUM_DEVICE_DRIVERS)(PVOID *, DWORD, PDWORD);
typedef DWORD (WINAPI *GET_DEVICE_DRIVER_BASE_NAME_A)(PVOID, char *, DWORD);

static BOOL SameAsciiNoCase(const char *left, const char *right)
{
    while (*left != 0 && *right != 0) {
        char a = *left++, b = *right++;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return FALSE;
    }
    return *left == *right;
}

static void ReportKernelModules(void)
{
    static const WCHAR kPsapi[] = { 'p','s','a','p','i','.','d','l','l', 0 };
    static const char *const kModules[] = { "ntoskrnl.exe", "hal.dll", "ks.sys", "ExNtos.sys" };
    HMODULE psapi = LoadLibraryW(kPsapi);
    ENUM_DEVICE_DRIVERS enumerate;
    GET_DEVICE_DRIVER_BASE_NAME_A baseName;
    static PVOID bases[512];
    DWORD needed = 0, count, index, wanted;
    if (psapi == NULL) return;
    enumerate = (ENUM_DEVICE_DRIVERS)GetProcAddress(psapi, "EnumDeviceDrivers");
    baseName = (GET_DEVICE_DRIVER_BASE_NAME_A)GetProcAddress(psapi, "GetDeviceDriverBaseNameA");
    if (enumerate == NULL || baseName == NULL || !enumerate(bases, sizeof(bases), &needed)) return;
    count = needed / sizeof(PVOID);
    if (count > sizeof(bases) / sizeof(bases[0])) count = sizeof(bases) / sizeof(bases[0]);
    for (wanted = 0; wanted < sizeof(kModules) / sizeof(kModules[0]); wanted++) {
        DWORD found = 0;
        for (index = 0; index < count; index++) {
            char name[64];
            if (baseName(bases[index], name, sizeof(name)) == 0) continue;
            if (index == 0 && wanted == 0) found = (DWORD)(ULONG_PTR)bases[index];   /* the kernel, whatever its file name */
            else if (SameAsciiNoCase(name, kModules[wanted])) found = (DWORD)(ULONG_PTR)bases[index];
            if (found != 0) break;
        }
        Emit("XPKTEST: INFO module-base ");
        Emit(kModules[wanted]);
        Emit(" ");
        EmitUnsigned(found);
        Emit("\n");
    }
}

static void ReportWithheldExports(void)
{
    static WCHAR names[1024];
    HANDLE key;
    DWORD type = 0, size = sizeof(names) - 2 * sizeof(WCHAR), index = 0;
    if (RegOpenKeyExW((HANDLE)(ULONG_PTR)0x80000002UL, L"SYSTEM\\CurrentControlSet\\Services\\ExNtos", 0,
                      0x20019, &key) != 0)
        return;
    if (RegQueryValueExW(key, L"WithheldExports", NULL, &type, (BYTE *)names, &size) == 0 && type == 7) {
        names[size / sizeof(WCHAR)] = 0;
        names[size / sizeof(WCHAR) + 1] = 0;
        while (names[index] != 0) {
            char narrow[128];
            DWORD out = 0;
            while (names[index] != 0 && out + 1 < sizeof(narrow)) narrow[out++] = (char)names[index++];
            while (names[index] != 0) index++;
            narrow[out] = 0;
            index++;
            Emit("XPKTEST: INFO exntos-withheld "); Emit(narrow); Emit("\n");
        }
    }
    RegCloseKey(key);
}

/* Deletes a driver's copy; one from a CD is read-only. */
static void DeleteDriverCopy(const WCHAR *path)
{
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL_);
    DeleteFileW(path);
}

/* A further driver: installed, started (on Windows 2000 it loads only when every
   name it imports from the kernel, NDIS.SYS, SCSIPORT.SYS and VIDEOPRT.SYS
   was published), run, stopped and removed, as XPKTEST.SYS -- from the
   system's drivers folder: the kernel loads a library a driver imports that
   is not loaded yet (SCSIPORT.SYS, on a machine without a SCSI adapter) from
   the folder of the driver itself, so the driver is copied next to the
   libraries first (the folder from GetSystemDirectory: the Windows folder's
   name and drive differ between installations) and deleted afterwards. */
static void RunFurtherDriver(HANDLE manager, const FURTHER_DRIVER *driver, DWORD writableDisk)
{
    static const WCHAR kDriversFolder[] = L"\\drivers\\";
    WCHAR imagePath[300], installedPath[300];
    HANDLE service, device;
    DWORD returned = 0, length, index;
    BOOL started, copied;

    if (!DriverImagePath(imagePath, 300, driver->DriverFile)) return;
    length = GetSystemDirectoryW(installedPath, 260);
    if (length == 0 || length + 24 >= 300) return;
    for (index = 0; kDriversFolder[index] != 0; index++) installedPath[length++] = kDriversFolder[index];
    for (index = 0; driver->DriverFile[index] != 0; index++) installedPath[length++] = driver->DriverFile[index];
    installedPath[length] = 0;
    RemoveService(manager, driver->ServiceName);        /* and what an interrupted run left behind */
    DeleteDriverCopy(installedPath);
    copied = CopyFileW(imagePath, installedPath, FALSE);
    Verdict(copied, driver->CopiedCheck, copied ? 0 : GetLastError());
    if (!copied) return;
    service = CreateServiceW(manager, driver->ServiceName, driver->ServiceName, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, installedPath, NULL, NULL, NULL, NULL,
                             NULL);
    Verdict(service != NULL, driver->ServiceCheck, service != NULL ? 0 : GetLastError());
    if (service == NULL) {
        DeleteDriverCopy(installedPath);
        return;
    }
    started = StartServiceW(service, 0, NULL) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING_;
    Verdict(started, driver->LoadedCheck, started ? 0 : GetLastError());
    if (started) {
        device = CreateFileW(driver->DevicePath, GENERIC_READ_ | GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        Verdict(device != INVALID_HANDLE_VALUE_, driver->OpenedCheck, device != INVALID_HANDLE_VALUE_ ? 0 : GetLastError());
        if (device != INVALID_HANDLE_VALUE_) {
            BOOL ran = DeviceIoControl(device, IOCTL_XPKTEST_RUN, &writableDisk, sizeof(writableDisk), g_report, REPORT_CAPACITY,
                                       &returned, NULL);
            Verdict(ran && returned != 0, driver->RanCheck, ran ? returned : GetLastError());
            if (ran && returned != 0) {
                g_report[REPORT_CAPACITY - 1] = 0;
                EmitReport(g_report);
            }
            CloseHandle(device);
        }
    }
    CloseServiceHandle(service);
    RemoveService(manager, driver->ServiceName);
    DeleteDriverCopy(installedPath);
}

/* The number behind "/disk" on the command line, NO_DISK without one. */
static DWORD WritableDisk(void)
{
    static const WCHAR option[] = L"/disk ";
    const WCHAR *cursor;
    DWORD index, number = 0;
    for (cursor = GetCommandLineW(); *cursor != 0; cursor++) {
        for (index = 0; option[index] != 0 && cursor[index] == option[index]; index++) {
        }
        if (option[index] != 0) continue;
        cursor += index;
        if (*cursor < '0' || *cursor > '9') return NO_DISK;
        for (; *cursor >= '0' && *cursor <= '9'; cursor++) number = number * 10 + (DWORD)(*cursor - '0');
        return number;
    }
    return NO_DISK;
}

void __stdcall start(void)
{
    WCHAR imagePath[300];
    HANDLE manager, service, device;
    DWORD returned = 0, index;
    BOOL started;

    TestMemoryResourceNotifications();
    ReportKernelModules();
    ReportWithheldExports();
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    Verdict(manager != NULL, "service-manager", manager != NULL ? 0 : GetLastError());
    if (manager == NULL || !DriverImagePath(imagePath, 300, kDriverFile)) goto done;

    {   /* the image path, for the record */
        char narrow[300];
        for (index = 0; imagePath[index] != 0 && index + 1 < sizeof(narrow); index++)
            narrow[index] = imagePath[index] < 0x80 ? (char)imagePath[index] : '?';
        narrow[index] = 0;
        Emit("XPKTEST: INFO image-path "); Emit(narrow); Emit("\n");
    }
    RemoveService(manager, kServiceName);         /* a left-over from an interrupted run */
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
            XPKTEST_CALLER caller;
            HANDLE waitingThread;
            BOOL ran;
            DescribeCaller(&caller);
            waitingThread = StartWaitingThread(&caller.WaitingThreadId);
            ran = DeviceIoControl(device, IOCTL_XPKTEST_RUN, &caller, sizeof(caller), g_report, REPORT_CAPACITY,
                                  &returned, NULL);
            if (waitingThread != NULL) {
                SetEvent(g_helperRelease);
                WaitForSingleObject(waitingThread, 5000);
                CloseHandle(waitingThread);
            }
            Verdict(ran && returned != 0, "checks-ran", ran ? returned : GetLastError());
            if (ran && returned != 0) {
                g_report[REPORT_CAPACITY - 1] = 0;
                EmitReport(g_report);
            }
            TestUserRegistryCallbacks(device);
            CloseHandle(device);
        }
    }
    CloseServiceHandle(service);
    RemoveService(manager, kServiceName);
    for (index = 0; index < sizeof(kFurtherDrivers) / sizeof(kFurtherDrivers[0]); index++)
        RunFurtherDriver(manager, &kFurtherDrivers[index], WritableDisk());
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
