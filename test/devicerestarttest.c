/*===========================================================================
  devicerestarttest.c -- DEVREST.EXE: on-target test of Windows XP's restart of
                    a device whose driver has reported a failure, on Windows
                    2000 (modules/exntos/exntos_devicerestart.c) and, for the
                    reference answers, on Windows XP.

  WHY
  ---
  A driver whose device no longer works reports PNP_DEVICE_FAILED, and Windows
  takes the device out of use. On Windows XP CM_Setup_DevNode starts it again;
  the User-Mode Driver Framework's service does so when a driver's process has
  ended. On Windows 2000 the call does nothing until ExNtos.sys gives it Windows
  XP's effect.

  WHAT
  ----
  DEVREST.SYS (test/devicerestarttest_driver.c, next to this program) becomes the
  driver of a root-enumerated device. The checks, in this order:

    running    a device that runs is left alone by CM_Setup_DevNode;
    failure    the driver reports the failure: the device goes, its interface
               with it, and its status says why (Windows XP: problem code 43;
               Windows 2000: the mark of a driver's own problem, no code);
    restart    CM_Setup_DevNode starts it again; its status is clean, its
               interface opens; the same twenty times over;
    open       a program has the device open when it fails: it cannot start
               before the program closes it; then it can;
    disabled   the device disabled and enabled, as the Device Manager does it.

  Usage: DEVREST.EXE. At the end the device, the service and the file are removed.
  One "DEVREST: PASS|FAIL|INFO <check> <value>" line per check (console and COM1)
  and "DEVREST: RESULT pass=<n> fail=<m>"; the exit code is the number of failures.
===========================================================================*/
#include "excore.h"
#include "devicerestarttest.h"

/*---------------------------------------------------------------------------
  Windows' declarations.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);

#define STD_OUTPUT_HANDLE_              ((DWORD)-11)
#define GENERIC_READ_WRITE_             0xC0000000UL
#define GENERIC_WRITE_                  0x40000000UL
#define FILE_SHARE_ALL_                 3UL
#define OPEN_EXISTING_                  3UL
#define FILE_ATTRIBUTE_NORMAL_          0x00000080UL
#define SC_MANAGER_ALL_ACCESS_          0x000F003FUL
#define SERVICE_ALL_ACCESS_             0x000F01FFUL
#define SERVICE_KERNEL_DRIVER_          0x00000001UL
#define SERVICE_DEMAND_START_           0x00000003UL
#define SERVICE_ERROR_NORMAL_           0x00000001UL
#define ERROR_SERVICE_EXISTS_           1073UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_    0x00000004UL

/* setupapi.h, cfgmgr32.h */
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
typedef struct { DWORD Size; TEST_GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } TEST_DEVINFO_DATA;
typedef struct { DWORD Size; TEST_GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } TEST_INTERFACE_DATA;
typedef struct { DWORD Size, InstallFunction; DWORD StateChange, Scope, HardwareProfile; } TEST_PROPERTY_CHANGE;
__declspec(dllimport) HANDLE  WINAPI SetupDiCreateDeviceInfoList(const TEST_GUID *, HANDLE);
__declspec(dllimport) BOOL    WINAPI SetupDiCreateDeviceInfoW(HANDLE, LPCWSTR, const TEST_GUID *, LPCWSTR, HANDLE, DWORD,
                                                              TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, const BYTE *,
                                                                       DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, PDWORD,
                                                                       BYTE *, DWORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiCallClassInstaller(DWORD, HANDLE, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetClassInstallParamsW(HANDLE, TEST_DEVINFO_DATA *, PVOID, DWORD);
__declspec(dllimport) HANDLE  WINAPI SetupDiGetClassDevsW(const TEST_GUID *, LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInfo(HANDLE, DWORD, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInterfaces(HANDLE, TEST_DEVINFO_DATA *, const TEST_GUID *, DWORD,
                                                                 TEST_INTERFACE_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceInterfaceDetailW(HANDLE, TEST_INTERFACE_DATA *, PVOID, DWORD,
                                                                      PDWORD, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiDestroyDeviceInfoList(HANDLE);
__declspec(dllimport) DWORD   WINAPI CM_Get_DevNode_Status(PDWORD, PDWORD, DWORD, DWORD);
__declspec(dllimport) DWORD   WINAPI CM_Setup_DevNode(DWORD, DWORD);

#define DICD_GENERATE_ID_               0x00000001UL
#define DIGCF_PRESENT_                  0x00000002UL
#define DIGCF_ALLCLASSES_               0x00000004UL
#define DIGCF_DEVICEINTERFACE_          0x00000010UL
#define SPDRP_HARDWAREID_               0x00000001UL
#define SPDRP_SERVICE_                  0x00000004UL
#define SPDRP_CONFIGFLAGS_              0x0000000AUL
#define DIF_REMOVE_                     0x00000005UL
#define DIF_PROPERTYCHANGE_             0x00000012UL
#define DIF_REGISTERDEVICE_             0x00000019UL
#define DICS_ENABLE_                    1UL
#define DICS_DISABLE_                   2UL
#define DICS_FLAG_GLOBAL_               1UL
#define CLASS_INSTALL_HEADER_BYTES      8UL
#define INTERFACE_DETAIL_HEADER_BYTES   6UL     /* SP_DEVICE_INTERFACE_DETAIL_DATA_W, 32 bits */
#define DN_DRIVER_LOADED_               0x00000002UL
#define DN_STARTED_                     0x00000008UL
#define DN_HAS_PROBLEM_                 0x00000400UL
#define DN_PRIVATE_PROBLEM_             0x00008000UL
#define CM_SETUP_DEVNODE_READY_         0UL
#define CR_SUCCESS_                     0UL
#define CM_PROB_DISABLED_               22UL
#define CM_PROB_FAILED_POST_START_      43UL

static const TEST_GUID kSystemClass = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const TEST_GUID kInterface = TEST_INTERFACE_GUID_INIT;

#define SERVICE_NAME            L"ExDeviceRestart"
#define DRIVER_FILE             L"DEVREST.SYS"
#define DRIVER_IMAGE            L"System32\\drivers\\DEVREST.SYS"
#define DEVICE_NAME             L"ExDeviceRestart"          /* ROOT\EXDEVICERESTART\0000 */
#define HARDWARE_ID             L"ROOT\\ExDeviceRestart"
#define PATH_CHARACTERS         300
#define SETTLE_TIMEOUT_MS       30000
#define SETTLE_STEP_MS          50
#define STAYS_AWAY_MS           1500        /* how long a device that must not start is watched */
#define RESTARTS                20

/* KUSER_SHARED_DATA.NtMinorVersion: 5.0 or 5.1, whatever a program is told. */
#define SYSTEM_MINOR_VERSION    (*(const volatile ULONG *)(ULONG_PTR)0x7FFE0270UL)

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
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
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
    Emit("DEVREST: ");
    Emit(verdict);
    Emit(" ");
    Emit(check);
    Emit(" ");
    EmitDecimal(value);
    Emit("\r\n");
}

static BOOL Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Line(passed ? "PASS" : "FAIL", check, value);
    return passed;
}
static BOOL Equal(const char *check, DWORD value, DWORD expected)
{
    if (value != expected) Line("INFO", "(expected:)", expected);
    return Verdict(value == expected, check, value);
}
/* A check whose condition is evaluated before the value that is printed with
   it (a call's arguments come in the compiler's order). */
#define Check(condition, check, value) ({ BOOL passed_ = (condition); Verdict(passed_, check, (value)); })

/*---------------------------------------------------------------------------
  Small helpers (no run-time library).
---------------------------------------------------------------------------*/
static BOOL SameText(const WCHAR *first, const WCHAR *second)       /* ASCII case ignored */
{
    for (;; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + 32);
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

static void AppendText(WCHAR *path, const WCHAR *text)
{
    DWORD at = 0;
    while (path[at] != 0) at++;
    while (at < PATH_CHARACTERS - 1 && *text != 0) path[at++] = *text++;
    path[at] = 0;
}

static void DriverTarget(WCHAR *path)
{
    path[GetSystemDirectoryW(path, PATH_CHARACTERS - 40)] = 0;
    AppendText(path, L"\\drivers\\");
    AppendText(path, DRIVER_FILE);
}

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
static HANDLE            g_deviceSet = INVALID_HANDLE_VALUE;
static TEST_DEVINFO_DATA g_device;

static DWORD DeviceStatus(DWORD *problem)
{
    DWORD status = 0;
    *problem = 0;
    return CM_Get_DevNode_Status(&status, problem, g_device.DevInst, 0) == CR_SUCCESS_ ? status : 0;
}

/* Until the device is started, or out of use with its driver gone. */
static BOOL WaitForDevice(BOOL isStarted, DWORD timeout)
{
    DWORD waited, problem;
    for (waited = 0; waited <= timeout; waited += SETTLE_STEP_MS) {
        DWORD state = DeviceStatus(&problem) & (DN_STARTED_ | DN_DRIVER_LOADED_);
        if (isStarted ? state == (DN_STARTED_ | DN_DRIVER_LOADED_) : state == 0) return TRUE;
        Sleep(SETTLE_STEP_MS);
    }
    return FALSE;
}

static BOOL ControlDriver(DWORD code, TEST_DRIVER_STATE *state)
{
    HANDLE driver = CreateFileW(TEST_CONTROL_WIN32_NAME, GENERIC_READ_WRITE_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD returned = 0;
    BOOL done;
    if (driver == INVALID_HANDLE_VALUE) return FALSE;
    done = DeviceIoControl(driver, code, NULL, 0, state, state != NULL ? sizeof(*state) : 0, &returned, NULL);
    CloseHandle(driver);
    return done;
}

/* The device as a program opens it, by its interface; INVALID_HANDLE_VALUE when it has none. */
static HANDLE OpenDevice(void)
{
    static struct { DWORD Size; WCHAR Path[PATH_CHARACTERS]; } detail;
    TEST_INTERFACE_DATA found;
    HANDLE device = INVALID_HANDLE_VALUE, set = SetupDiGetClassDevsW(&kInterface, NULL, NULL, DIGCF_PRESENT_ | DIGCF_DEVICEINTERFACE_);
    if (set == INVALID_HANDLE_VALUE) return device;
    found.Size = sizeof(found);
    detail.Size = INTERFACE_DETAIL_HEADER_BYTES;
    if (SetupDiEnumDeviceInterfaces(set, NULL, &kInterface, 0, &found) &&
        SetupDiGetDeviceInterfaceDetailW(set, &found, &detail, sizeof(detail), NULL, NULL))
        device = CreateFileW(detail.Path, GENERIC_READ_WRITE_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    SetupDiDestroyDeviceInfoList(set);
    return device;
}
static BOOL DeviceOpens(void)
{
    HANDLE device = OpenDevice();
    if (device == INVALID_HANDLE_VALUE) return FALSE;
    CloseHandle(device);
    return TRUE;
}

static BOOL ChangeState(DWORD stateChange)
{
    TEST_PROPERTY_CHANGE parameters;
    parameters.Size = CLASS_INSTALL_HEADER_BYTES;
    parameters.InstallFunction = DIF_PROPERTYCHANGE_;
    parameters.StateChange = stateChange;
    parameters.Scope = DICS_FLAG_GLOBAL_;
    parameters.HardwareProfile = 0;
    return SetupDiSetClassInstallParamsW(g_deviceSet, &g_device, &parameters, sizeof(parameters)) &&
           SetupDiCallClassInstaller(DIF_PROPERTYCHANGE_, g_deviceSet, &g_device);
}

static BOOL InstallDevice(void)
{
    static const WCHAR hardwareIds[] = HARDWARE_ID L"\0";       /* a REG_MULTI_SZ */
    static WCHAR source[PATH_CHARACTERS], target[PATH_CHARACTERS];
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service;
    DWORD length = GetModuleFileNameW(NULL, source, PATH_CHARACTERS - 20), configFlags = 0;

    while (length > 0 && source[length - 1] != '\\') length--;
    source[length] = 0;
    AppendText(source, DRIVER_FILE);
    DriverTarget(target);
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);     /* one left by an interrupted run */
    if (!Check(CopyFileW(source, target, FALSE), "copy-driver", GetLastError())) return FALSE;
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);     /* read-only when it came from a CD */
    service = CreateServiceW(manager, SERVICE_NAME, SERVICE_NAME, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, DRIVER_IMAGE, NULL, NULL, NULL, NULL, NULL);
    if (service == NULL && GetLastError() == ERROR_SERVICE_EXISTS_)
        service = OpenServiceW(manager, SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (!Check(service != NULL, "create-service", GetLastError())) return FALSE;
    CloseServiceHandle(service);
    CloseServiceHandle(manager);

    g_deviceSet = SetupDiCreateDeviceInfoList(&kSystemClass, NULL);
    g_device.Size = sizeof(g_device);
    return Check(SetupDiCreateDeviceInfoW(g_deviceSet, DEVICE_NAME, &kSystemClass, L"ExWrapper device restart test", NULL,
                                          DICD_GENERATE_ID_, &g_device) &&
                 SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_device, SPDRP_HARDWAREID_, (const BYTE *)hardwareIds,
                                                   sizeof(hardwareIds)) &&
                 SetupDiCallClassInstaller(DIF_REGISTERDEVICE_, g_deviceSet, &g_device) &&
                 SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_device, SPDRP_SERVICE_, (const BYTE *)SERVICE_NAME,
                                                   sizeof(SERVICE_NAME)) &&
                 SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_device, SPDRP_CONFIGFLAGS_, (const BYTE *)&configFlags,
                                                   sizeof(configFlags)) &&
                 CM_Setup_DevNode(g_device.DevInst, CM_SETUP_DEVNODE_READY_) == CR_SUCCESS_,
                 "create-device", GetLastError());
}

/* Every device of the test, also what an interrupted run has left. */
static void RemoveDevices(void)
{
    static WCHAR hardwareIds[PATH_CHARACTERS];
    TEST_DEVINFO_DATA node;
    DWORD index;
    HANDLE set = SetupDiGetClassDevsW(&kSystemClass, NULL, NULL, 0);
    if (set == INVALID_HANDLE_VALUE) return;
    for (index = 0; ; index++) {
        node.Size = sizeof(node);
        if (!SetupDiEnumDeviceInfo(set, index, &node)) break;
        hardwareIds[0] = 0;
        if (SetupDiGetDeviceRegistryPropertyW(set, &node, SPDRP_HARDWAREID_, NULL, (BYTE *)hardwareIds, sizeof(hardwareIds) - sizeof(WCHAR),
                                              NULL) && SameText(hardwareIds, HARDWARE_ID))
            SetupDiCallClassInstaller(DIF_REMOVE_, set, &node);
    }
    SetupDiDestroyDeviceInfoList(set);
}

static void Uninstall(void)
{
    static WCHAR target[PATH_CHARACTERS];
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service;
    RemoveDevices();
    if (g_deviceSet != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(g_deviceSet);
    service = OpenServiceW(manager, SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (service != NULL) { DeleteService(service); CloseServiceHandle(service); }
    CloseServiceHandle(manager);
    DriverTarget(target);
    if (!DeleteFileW(target)) MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
/* The driver reports the failure; the device goes. */
static BOOL FailDevice(void)
{
    return ControlDriver(TEST_IOCTL_REPORT_FAILURE, NULL) && WaitForDevice(FALSE, SETTLE_TIMEOUT_MS);
}

static BOOL StartAgain(void)
{
    return CM_Setup_DevNode(g_device.DevInst, CM_SETUP_DEVNODE_READY_) == CR_SUCCESS_ && WaitForDevice(TRUE, SETTLE_TIMEOUT_MS);
}

static void CheckFailureAndRestart(void)
{
    TEST_DRIVER_STATE before, after;
    DWORD status, problem, round, good;
    BOOL isWindowsXp = SYSTEM_MINOR_VERSION != 0;

    Check(ControlDriver(TEST_IOCTL_QUERY_STATE, &before) && before.Starts != 0, "driver-answers", GetLastError());
    Equal("running-setup", CM_Setup_DevNode(g_device.DevInst, CM_SETUP_DEVNODE_READY_), CR_SUCCESS_);
    ControlDriver(TEST_IOCTL_QUERY_STATE, &after);
    Equal("running-not-started-again", after.Starts, before.Starts);
    Check(DeviceOpens(), "running-opens", GetLastError());

    if (!Check(FailDevice(), "failure-device-goes", GetLastError())) return;
    status = DeviceStatus(&problem);
    Equal("failure-problem-code", problem, isWindowsXp ? CM_PROB_FAILED_POST_START_ : 0);
    Equal("failure-problem-mark", status & (DN_HAS_PROBLEM_ | DN_PRIVATE_PROBLEM_), isWindowsXp ? DN_HAS_PROBLEM_ : DN_PRIVATE_PROBLEM_);
    Check(!DeviceOpens(), "failure-no-interface", GetLastError());
    ControlDriver(TEST_IOCTL_QUERY_STATE, &after);
    Equal("failure-removals", after.Removals, before.Removals + 1);

    if (!Check(StartAgain(), "restart-device-comes", GetLastError())) return;
    status = DeviceStatus(&problem);
    Equal("restart-problem-code", problem, 0);
    Equal("restart-problem-mark", status & (DN_HAS_PROBLEM_ | DN_PRIVATE_PROBLEM_), 0);
    Check(DeviceOpens(), "restart-opens", GetLastError());
    ControlDriver(TEST_IOCTL_QUERY_STATE, &after);
    Equal("restart-starts", after.Starts, before.Starts + 1);

    for (round = good = 0; round < RESTARTS; round++)
        if (FailDevice() && StartAgain() && DeviceOpens()) good++;
    Equal("restart-many-times", good, RESTARTS);
}

/* A program has the device open when it fails. The device is removed, but its driver's device
   object stays until the program closes it, and the device cannot start before. */
static void CheckOpenHandle(void)
{
    TEST_DRIVER_STATE before, after;
    DWORD waited, problem;
    HANDLE device = OpenDevice();
    Check(device != INVALID_HANDLE_VALUE, "open-opens", GetLastError());
    ControlDriver(TEST_IOCTL_QUERY_STATE, &before);
    Check(ControlDriver(TEST_IOCTL_REPORT_FAILURE, NULL), "open-reports-failure", GetLastError());
    for (waited = 0; waited < SETTLE_TIMEOUT_MS; waited += SETTLE_STEP_MS) {
        if (ControlDriver(TEST_IOCTL_QUERY_STATE, &after) && after.SurpriseRemovals != before.SurpriseRemovals) break;
        Sleep(SETTLE_STEP_MS);
    }
    Equal("open-surprise-removals", after.SurpriseRemovals, before.SurpriseRemovals + 1);
    Check(!DeviceOpens(), "open-no-interface", GetLastError());
    Line("INFO", "open-status", DeviceStatus(&problem));
    Line("INFO", "open-problem-code", problem);
    Line("INFO", "open-setup-answers", CM_Setup_DevNode(g_device.DevInst, CM_SETUP_DEVNODE_READY_));
    Sleep(STAYS_AWAY_MS);
    ControlDriver(TEST_IOCTL_QUERY_STATE, &after);
    Equal("open-not-started", after.Starts, before.Starts);
    Equal("open-not-removed", after.Removals, before.Removals);
    CloseHandle(device);
    Check(WaitForDevice(FALSE, SETTLE_TIMEOUT_MS), "closed-device-goes", GetLastError());
    Check(StartAgain(), "closed-device-comes", GetLastError());
    Check(DeviceOpens(), "closed-opens", GetLastError());
    ControlDriver(TEST_IOCTL_QUERY_STATE, &after);
    Equal("closed-starts", after.Starts, before.Starts + 1);
    Equal("closed-removals", after.Removals, before.Removals + 1);
}

static void CheckDisabled(void)
{
    DWORD problem;
    Check(ChangeState(DICS_DISABLE_) && WaitForDevice(FALSE, SETTLE_TIMEOUT_MS), "disabled-device-goes", GetLastError());
    DeviceStatus(&problem);
    Equal("disabled-problem-code", problem, CM_PROB_DISABLED_);
    Check(ChangeState(DICS_ENABLE_) && WaitForDevice(TRUE, SETTLE_TIMEOUT_MS), "enabled-device-comes", GetLastError());
    Check(DeviceOpens(), "enabled-opens", GetLastError());
}

void __stdcall start(void)
{
    RemoveDevices();
    if (InstallDevice() && Check(WaitForDevice(TRUE, SETTLE_TIMEOUT_MS), "device-starts", GetLastError())) {
        CheckFailureAndRestart();
        CheckOpenHandle();
        CheckDisabled();
    }
    Uninstall();
    Emit("DEVREST: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
