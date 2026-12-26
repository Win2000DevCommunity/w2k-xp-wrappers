/*===========================================================================
  xpdualviewtest.c -- XPDVT.EXE: on-target test of Windows XP's DualView on
                      Windows 2000 (VideoPortCreateSecondaryDisplay,
                      modules/exntos/exntos_dualview.c) and, for the
                      reference answers, on Windows XP SP3.

  WHY
  ---
  A display miniport built for Windows XP may add displays to its adapter;
  the desktop then extends over them as over adapters of their own. Windows
  2000's video port has no such routine; ExNtos.sys gives it, and this
  program checks with a miniport of its own that both systems treat the
  displays alike.

  WHAT
  ----
  The machine needs QEMU's bochs-display, an adapter Windows has no driver
  for, and may have a second one, which becomes the test adapter's second
  output. XPDVP.SYS (test/xpdualviewtest_driver.c) is the adapter's miniport,
  XPDVD.DLL (test/xpdualviewtest_display.c) its display driver; both are next
  to this program.

    XPDVT.EXE install   copies and registers the drivers -- "install framebuf":
                        with Windows' own display driver framebuf.dll, which
                        draws nothing itself -- and starts the adapter; checks
                        what the miniport found at its start:
                        Windows XP's initialization data and configuration
                        information, the routines, the registry, the view and
                        what the system knows of it outside its device object
                        -- its key with the adapter's values, the link, the
                        device map --; on Windows 2000, before that, a start
                        that fails after the view was made. Windows may have
                        to be started again before it uses a new adapter.
    XPDVT.EXE [log]     the displays: listed with their own modes and
                        monitors; opened by a program; the desktop extended
                        over the adapter's own display, then over the view,
                        moved, given modes only one of them has, taken away;
                        the desktop on these displays alone, from one to the
                        other and to both; a display that refuses its mode;
                        one display added, or given a mode, by its name; a
                        device context for one that is not in the desktop.
                        What is drawn on one display is there and on no other;
                        the miniport is told of each change
                        (IOCTL_VIDEO_SWITCH_DUALVIEW) before the old modes go,
                        and all of them go before the first new one comes.
                        With "log", every request it got.
    XPDVT.EXE stress <seconds>
                        the desktop changed at random -- with the machine's
                        own display and without, with displays that refuse
                        their modes now and then -- while threads draw on all
                        of it; afterwards all is as before and no pool is left
                        over.
    XPDVT.EXE failing   changes that win32k.sys gives up after it has set the
                        new displays up: the former desktop must be back. No
                        program can bring that about, so this one needs a
                        kernel debugger: when "MAKE-CHANGES-FAIL" appears, let
                        win32k!bDynamicModeChange return 0 for the next 20
                        seconds, and work again from "CHANGES-WORK-AGAIN" on.
                        (Windows XP SP3 turns the former displays on again,
                        but nothing can be drawn on them, and the miniport
                        keeps the division of the change that failed: there
                        the results are only shown.)
    XPDVT.EXE show <seconds>
                        both displays in use, each with its name on it.
    XPDVT.EXE remove    the adapter's drivers, service and files removed.
    XPDVT.EXE present   nothing but whether the machine has the adapter: exit
                        code 0, else 1 (for a batch file).

  One "XPDVT: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "XPDVT: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures.
===========================================================================*/
#include "excore.h"
#include "xpdualviewtest.h"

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
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(PVOID versionInformation);
__declspec(dllimport) DWORD   WINAPI QueryDosDeviceW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, DWORD, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *,
                                                     PDWORD);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HANDLE, DWORD, LPWSTR, PDWORD, PDWORD, LPWSTR, PDWORD, PVOID);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

#define STD_OUTPUT_HANDLE_              ((DWORD)-11)
#define GENERIC_READ_                   0x80000000UL
#define GENERIC_WRITE_                  0x40000000UL
#define FILE_SHARE_ALL_                 3UL
#define OPEN_EXISTING_                  3UL
#define FILE_ATTRIBUTE_NORMAL_          0x00000080UL
#define WAIT_OBJECT_0_                  0UL
#define SC_MANAGER_ALL_ACCESS_          0x000F003FUL
#define SERVICE_ALL_ACCESS_             0x000F01FFUL
#define SERVICE_KERNEL_DRIVER_          0x00000001UL
#define SERVICE_DEMAND_START_           0x00000003UL
#define SERVICE_ERROR_IGNORE_           0x00000000UL
#define ERROR_ACCESS_DENIED_            5UL
#define ERROR_SERVICE_EXISTS_           1073UL
#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                       0x00020019UL
#define KEY_ALL_ACCESS_                 0x000F003FUL
#define REG_SZ_                         1UL
#define REG_BINARY_                     3UL
#define REG_DWORD_                      4UL
#define REG_MULTI_SZ_                   7UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_    0x00000004UL

/* OSVERSIONINFOEXW (winnt.h). */
typedef struct {
    DWORD Size, MajorVersion, MinorVersion, BuildNumber, PlatformId;
    WCHAR ServicePack[128];
    WORD  ServicePackMajor, ServicePackMinor, SuiteMask;
    BYTE  ProductType, Reserved;
} TEST_VERSION_INFORMATION;

/* wingdi.h, winuser.h */
typedef struct { LONG left, top, right, bottom; } TEST_RECT;
typedef struct { DWORD Size; TEST_RECT Monitor, Work; DWORD Flags; WCHAR Device[32]; } TEST_MONITOR_INFO;
typedef struct { DWORD Size; WCHAR DeviceName[32]; WCHAR DeviceString[128]; DWORD StateFlags; WCHAR DeviceId[128];
                 WCHAR DeviceKey[128]; } TEST_DISPLAY_DEVICE;
typedef struct {
    WCHAR DeviceName[32];
    WORD  SpecVersion, DriverVersion, Size, DriverExtra;
    DWORD Fields;
    LONG  PositionX, PositionY;
    DWORD Orientation, FixedOutput;
    WORD  Color, Duplex, YResolution, TrueTypeOption, Collate;
    WCHAR FormName[32];
    WORD  LogPixels;
    DWORD BitsPerPel, PelsWidth, PelsHeight, DisplayFlags, DisplayFrequency;
    DWORD Rest[8];
} TEST_DEVMODE;
_Static_assert(sizeof(TEST_DEVMODE) == 0xDC, "DEVMODEW");
typedef BOOL (WINAPI *MONITOR_ENUM)(HANDLE, HANDLE, TEST_RECT *, LPARAM);
__declspec(dllimport) BOOL    WINAPI EnumDisplayDevicesW(LPCWSTR, DWORD, TEST_DISPLAY_DEVICE *, DWORD);
__declspec(dllimport) BOOL    WINAPI EnumDisplaySettingsW(LPCWSTR, DWORD, TEST_DEVMODE *);
__declspec(dllimport) LONG    WINAPI ChangeDisplaySettingsExW(LPCWSTR, TEST_DEVMODE *, HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI EnumDisplayMonitors(HANDLE, const TEST_RECT *, MONITOR_ENUM, LPARAM);
__declspec(dllimport) BOOL    WINAPI GetMonitorInfoW(HANDLE, TEST_MONITOR_INFO *);
__declspec(dllimport) HANDLE  WINAPI GetDC(HANDLE);
__declspec(dllimport) int     WINAPI ReleaseDC(HANDLE, HANDLE);
__declspec(dllimport) int     WINAPI FillRect(HANDLE, const TEST_RECT *, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateDCW(LPCWSTR, LPCWSTR, LPCWSTR, const TEST_DEVMODE *);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateSolidBrush(DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HANDLE);
__declspec(dllimport) HANDLE  WINAPI SelectObject(HANDLE, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFontW(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                                                 DWORD, LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetPixel(HANDLE, int, int);
__declspec(dllimport) BOOL    WINAPI BitBlt(HANDLE, int, int, int, int, HANDLE, int, int, DWORD);
__declspec(dllimport) BOOL    WINAPI TextOutW(HANDLE, int, int, LPCWSTR, int);
#define SRCCOPY_                        0x00CC0020UL
#define ENUM_CURRENT_SETTINGS_          0xFFFFFFFFUL
#define ENUM_REGISTRY_SETTINGS_         0xFFFFFFFEUL
#define DM_POSITION_                    0x00000020UL
#define DM_BITSPERPEL_                  0x00040000UL
#define DM_PELSWIDTH_                   0x00080000UL
#define DM_PELSHEIGHT_                  0x00100000UL
#define DM_DISPLAYFREQUENCY_            0x00400000UL
#define CDS_UPDATEREGISTRY_             0x00000001UL
#define CDS_SET_PRIMARY_                0x00000010UL
#define CDS_NORESET_                    0x10000000UL
#define DISP_CHANGE_SUCCESSFUL_         0
#define DISP_CHANGE_RESTART_            1UL
#define DISP_CHANGE_FAILED_             ((DWORD)-1)
#define DISPLAY_ATTACHED                0x00000001UL    /* DISPLAY_DEVICE_ATTACHED_TO_DESKTOP */
#define DISPLAY_PRIMARY                 0x00000004UL    /* DISPLAY_DEVICE_PRIMARY_DEVICE      */
#define DISPLAY_PRIMARY                 0x00000004UL

/* ntddvdeo.h */
#define IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES_  0x00230404UL
#define IOCTL_VIDEO_SET_CURRENT_MODE_       0x0023040CUL
#define IOCTL_VIDEO_RESET_DEVICE_           0x00230410UL
#define IOCTL_VIDEO_SWITCH_DUALVIEW_        0x0023048CUL

/* setupapi.h, cfgmgr32.h */
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
typedef struct { DWORD Size; TEST_GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } TEST_DEVINFO_DATA;
typedef struct { DWORD Size, InstallFunction; DWORD StateChange, Scope, HardwareProfile; } TEST_PROPERTY_CHANGE;
__declspec(dllimport) HANDLE  WINAPI SetupDiGetClassDevsW(const TEST_GUID *, LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInfo(HANDLE, DWORD, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, const BYTE *,
                                                                       DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, PDWORD,
                                                                       BYTE *, DWORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiCallClassInstaller(DWORD, HANDLE, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetClassInstallParamsW(HANDLE, TEST_DEVINFO_DATA *, PVOID, DWORD);
__declspec(dllimport) HANDLE  WINAPI SetupDiCreateDevRegKeyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, DWORD, DWORD, HANDLE,
                                                             LPCWSTR);
__declspec(dllimport) DWORD   WINAPI CM_Get_DevNode_Status(PDWORD, PDWORD, DWORD, DWORD);
__declspec(dllimport) DWORD   WINAPI CM_Setup_DevNode(DWORD, DWORD);
#define DIGCF_PRESENT_                  0x00000002UL
#define DIGCF_ALLCLASSES_               0x00000004UL
#define SPDRP_DEVICEDESC_               0x00000000UL
#define SPDRP_HARDWAREID_               0x00000001UL
#define SPDRP_SERVICE_                  0x00000004UL
#define SPDRP_CLASSGUID_                0x00000008UL
#define SPDRP_DRIVER_                   0x00000009UL
#define SPDRP_CONFIGFLAGS_              0x0000000AUL
#define CONFIGFLAG_FAILEDINSTALL_       0x00000040UL    /* no driver was found: Windows asks no more */
#define DICS_FLAG_GLOBAL_               1UL
#define DIREG_DRV_                      2UL
#define DN_STARTED_                     0x00000008UL
#define CM_SETUP_DEVNODE_READY_         0UL
#define CM_PROB_FAILED_START_           10UL

typedef NTSTATUS (WINAPI *NT_QUERY_SYSTEM_INFORMATION)(DWORD, PVOID, DWORD, PDWORD);
#define SYSTEM_POOL_TAG_INFORMATION     22
typedef struct { DWORD Tag, PagedAllocations, PagedFrees, PagedBytes, NonpagedAllocations, NonpagedFrees,
                 NonpagedBytes; } TEST_POOL_TAG;

#define DISPLAY_CLASS_GUID      L"{4D36E968-E325-11CE-BFC1-08002BE10318}"
#define SERVICE_NAME            L"XpDualView"
#define SERVICE_KEY             L"SYSTEM\\CurrentControlSet\\Services\\XpDualView"
#define VIDEO_KEY               L"SYSTEM\\CurrentControlSet\\Control\\Video"
#define DEVICE_MAP              L"HARDWARE\\DEVICEMAP\\VIDEO"
#define DRIVER_FILE             L"XPDVP.SYS"
#define DRIVER_IMAGE            L"System32\\drivers\\XPDVP.SYS"
#define DISPLAY_DRIVER          L"XPDVD"
#define WINDOWS_DISPLAY_DRIVER  L"framebuf"
#define ADAPTER_NAME            L"ExWrapper DualView test adapter"
#define HARDWARE_ID_PART        L"ven_1234&dev_1111"
#define REGISTRY_MACHINE        L"\\Registry\\Machine\\"
#define PATH_CHARACTERS         300
#define SETTLE_TIMEOUT_MS       30000
#define SETTLE_STEP_MS          100
#define COPIED_VALUE            0x0C0B1EDUL

/* KUSER_SHARED_DATA.NtMinorVersion: 5.0 or 5.1, whatever a program is told. */
#define SYSTEM_MINOR_VERSION    ((const volatile ULONG *)(ULONG_PTR)0x7FFE0270UL)
static BOOL g_isWindowsXp;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static const char *g_section = "";          /* put in front of the check's name */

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
static void EmitWide(const WCHAR *text)
{
    char narrow[2] = { 0, 0 };
    for (; *text != 0; text++) { narrow[0] = *text < 128 ? (char)*text : '?'; Emit(narrow); }
}
static void EmitDecimal(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}
static void EmitHexadecimal(DWORD value)
{
    char text[9];
    int position;
    for (position = 7; position >= 0; position--, value >>= 4) text[position] = "0123456789abcdef"[value & 15];
    text[8] = 0;
    Emit(text);
}

static void Line(const char *verdict, const char *check, DWORD value)
{
    Emit("XPDVT: ");
    Emit(verdict);
    Emit(" ");
    Emit(g_section);
    Emit(check);
    Emit(" ");
    EmitDecimal(value);
    Emit("\n");
}
static void Info(const char *check, DWORD value) { Line("INFO", check, value); }
static void InfoText(const char *check, const WCHAR *text)
{
    Emit("XPDVT: INFO ");
    Emit(g_section);
    Emit(check);
    Emit(" ");
    EmitWide(text);
    Emit("\n");
}

static BOOL Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Line(passed ? "PASS" : "FAIL", check, value);
    return passed;
}
static BOOL Equal(const char *check, DWORD value, DWORD expected)
{
    if (value != expected) Info("(expected:)", expected);
    return Verdict(value == expected, check, value);
}
/* A check whose condition is evaluated before the value that is printed with
   it (a call's arguments come in the compiler's order). */
#define Check(condition, check, value) ({ BOOL passed_ = (condition); Verdict(passed_, check, (value)); })

/*---------------------------------------------------------------------------
  Small helpers (no run-time library).
---------------------------------------------------------------------------*/
void *memset(void *destination, int value, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    while (bytes-- != 0) *to++ = (BYTE)value;
    return destination;
}
void *memcpy(void *destination, const void *source, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
    return destination;
}
static DWORD WideLength(const WCHAR *text) { DWORD length = 0; while (text[length] != 0) length++; return length; }
static WCHAR LowerCase(WCHAR c) { return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; }

static BOOL StartsWith(const WCHAR *text, const WCHAR *prefix)
{
    for (; *prefix != 0; text++, prefix++) if (LowerCase(*text) != LowerCase(*prefix)) return FALSE;
    return TRUE;
}
static BOOL SameText(const WCHAR *first, const WCHAR *second)
{
    return StartsWith(first, second) && WideLength(first) == WideLength(second);
}
/* The place of `part` (lower case) in `text`, any case; -1 when it is not there. */
static int FindText(const WCHAR *text, const WCHAR *part)
{
    DWORD at;
    for (at = 0; text[at] != 0; at++) if (StartsWith(text + at, part)) return (int)at;
    return -1;
}
static void AppendWide(WCHAR *buffer, DWORD capacity, const WCHAR *text)
{
    DWORD used = WideLength(buffer), index = 0;
    while (text[index] != 0 && used + 1 < capacity) buffer[used++] = text[index++];
    buffer[used] = 0;
}
static void AppendNumber(WCHAR *buffer, DWORD capacity, DWORD number)
{
    WCHAR digits[11];
    int position = 10;
    digits[position] = 0;
    do { digits[--position] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    AppendWide(buffer, capacity, digits + position);
}
static BOOL IsNamed(const WCHAR *word)          /* on the command line */
{
    const WCHAR *line = GetCommandLineW();
    DWORD length = WideLength(word), at;
    for (at = 1; line[at] != 0; at++)
        if (line[at - 1] == ' ' && StartsWith(line + at, word) && (line[at + length] == ' ' || line[at + length] == 0))
            return TRUE;
    return FALSE;
}
/* The number the command line ends with; blanks may follow it, as when a batch
   file redirects the output. */
static DWORD SecondsAtEnd(DWORD otherwise)
{
    const WCHAR *line = GetCommandLineW();
    DWORD end = WideLength(line), start, value = 0;
    while (end != 0 && line[end - 1] == ' ') end--;
    for (start = end; start != 0 && line[start - 1] >= '0' && line[start - 1] <= '9'; start--) continue;
    if (start == end) return otherwise;
    for (; start < end; start++) value = value * 10 + (line[start] - '0');
    return value;
}
/* A pseudo-random number for the stress threads, each with its own seed. */
static DWORD Random(DWORD *seed, DWORD below)
{
    *seed = *seed * 1103515245UL + 12345UL;
    return ((*seed >> 16) & 0x7FFF) % below;
}

/*---------------------------------------------------------------------------
  The registry.
---------------------------------------------------------------------------*/
static BOOL ReadValue(const WCHAR *path, const WCHAR *name, PVOID data, DWORD bytes)
{
    DWORD type = 0, length = bytes;
    HANDLE key;
    BOOL read;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, path, 0, KEY_READ_, &key) != 0) return FALSE;
    memset(data, 0, bytes);
    read = RegQueryValueExW(key, name, NULL, &type, (BYTE *)data, &length) == 0;
    RegCloseKey(key);
    return read;
}
static void WriteValue(const WCHAR *path, const WCHAR *name, DWORD type, const void *data, DWORD bytes)
{
    HANDLE key;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, path, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) != 0) return;
    RegSetValueExW(key, name, 0, type, (const BYTE *)data, bytes);
    RegCloseKey(key);
}

/* The path below HKEY_LOCAL_MACHINE of a kernel path. */
static const WCHAR *BelowMachine(const WCHAR *kernelPath)
{
    return StartsWith(kernelPath, REGISTRY_MACHINE) ? kernelPath + WideLength(REGISTRY_MACHINE) : kernelPath;
}

/* A switch for the miniport, everywhere its next start may read it: the
   service's Device0 key (Windows 2000), the driver's Settings, from which
   Windows XP makes a new adapter's key, and that key when there is one. */
static WCHAR g_driverKey[PATH_CHARACTERS];      /* ...\Control\Class\{...}\000n */
static void SetSwitch(const WCHAR *name, DWORD value)
{
    static WCHAR path[PATH_CHARACTERS], guid[100], service[100];
    HANDLE videoKey;
    DWORD index, characters;

    WriteValue(SERVICE_KEY L"\\Device0", name, REG_DWORD_, &value, sizeof(value));
    path[0] = 0;
    AppendWide(path, PATH_CHARACTERS, g_driverKey);
    AppendWide(path, PATH_CHARACTERS, L"\\Settings");
    if (g_driverKey[0] != 0) WriteValue(path, name, REG_DWORD_, &value, sizeof(value));
    if (!g_isWindowsXp || RegOpenKeyExW(HKEY_LOCAL_MACHINE_, VIDEO_KEY, 0, KEY_READ_, &videoKey) != 0) return;
    for (index = 0; ; index++) {
        characters = sizeof(guid) / sizeof(WCHAR);
        if (RegEnumKeyExW(videoKey, index, guid, &characters, NULL, NULL, NULL, NULL) != 0) break;
        path[0] = 0;
        AppendWide(path, PATH_CHARACTERS, VIDEO_KEY L"\\");
        AppendWide(path, PATH_CHARACTERS, guid);
        characters = WideLength(path);
        AppendWide(path, PATH_CHARACTERS, L"\\Video");
        if (!ReadValue(path, L"Service", service, sizeof(service)) || !SameText(service, SERVICE_NAME)) continue;
        path[characters] = 0;
        AppendWide(path, PATH_CHARACTERS, L"\\0000");
        WriteValue(path, name, REG_DWORD_, &value, sizeof(value));
    }
    RegCloseKey(videoKey);
}

/*---------------------------------------------------------------------------
  The adapter: found, installed, started.
---------------------------------------------------------------------------*/
static HANDLE            g_deviceSet = INVALID_HANDLE_VALUE;
static TEST_DEVINFO_DATA g_adapter;

/* The machine's bochs-displays: the adapter is the first; Windows is told
   that the others have no driver and need none. */
static DWORD FindAdapter(void)
{
    WCHAR hardwareIds[400];
    TEST_DEVINFO_DATA device;
    DWORD index, found = 0, flags = CONFIGFLAG_FAILEDINSTALL_;

    g_deviceSet = SetupDiGetClassDevsW(NULL, L"PCI", NULL, DIGCF_PRESENT_ | DIGCF_ALLCLASSES_);
    if (g_deviceSet == INVALID_HANDLE_VALUE) return 0;
    for (index = 0; ; index++) {
        device.Size = sizeof(device);
        if (!SetupDiEnumDeviceInfo(g_deviceSet, index, &device)) break;
        memset(hardwareIds, 0, sizeof(hardwareIds));
        if (!SetupDiGetDeviceRegistryPropertyW(g_deviceSet, &device, SPDRP_HARDWAREID_, NULL, (BYTE *)hardwareIds,
                                               sizeof(hardwareIds) - sizeof(WCHAR), NULL)) continue;
        if (FindText(hardwareIds, HARDWARE_ID_PART) < 0) continue;
        if (found++ == 0) g_adapter = device;
        else SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &device, SPDRP_CONFIGFLAGS_, (const BYTE *)&flags, sizeof(flags));
    }
    return found;
}

static BOOL ReadDriverKey(void)
{
    WCHAR driver[100];
    memset(driver, 0, sizeof(driver));
    g_driverKey[0] = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_DRIVER_, NULL, (BYTE *)driver,
                                           sizeof(driver) - sizeof(WCHAR), NULL)) return FALSE;
    AppendWide(g_driverKey, PATH_CHARACTERS, L"SYSTEM\\CurrentControlSet\\Control\\Class\\");
    AppendWide(g_driverKey, PATH_CHARACTERS, driver);
    return TRUE;
}

static DWORD Problem(BOOL *isStarted)
{
    DWORD status = 0, problem = 0;
    if (CM_Get_DevNode_Status(&status, &problem, g_adapter.DevInst, 0) != 0) status = problem = 0;
    *isStarted = (status & DN_STARTED_) != 0;
    return problem;
}

static BOOL StartAdapter(BOOL expectStart)
{
    BOOL isStarted = FALSE;
    DWORD waited, problem = 0;
    CM_Setup_DevNode(g_adapter.DevInst, CM_SETUP_DEVNODE_READY_);
    for (waited = 0; waited < SETTLE_TIMEOUT_MS; waited += SETTLE_STEP_MS) {
        problem = Problem(&isStarted);
        if (isStarted || problem == CM_PROB_FAILED_START_) break;
        Sleep(SETTLE_STEP_MS);
    }
    if (expectStart) return Check(isStarted, "adapter-starts", problem);
    return Check(!isStarted && problem == CM_PROB_FAILED_START_, "adapter-does-not-start", problem);
}

/* The two drivers in the system directory: the miniport and the display driver. */
static const WCHAR kMiniportFile[] = L"\\drivers\\" DRIVER_FILE, kDisplayDriverFile[] = L"\\" DISPLAY_DRIVER L".DLL";
static void SystemFile(WCHAR *path, const WCHAR *file)
{
    path[0] = 0;
    GetSystemDirectoryW(path, PATH_CHARACTERS);
    AppendWide(path, PATH_CHARACTERS, file);
}

/* From this program's directory. */
static BOOL CopyDriver(const WCHAR *file)
{
    static WCHAR source[PATH_CHARACTERS], target[PATH_CHARACTERS];
    DWORD length = GetModuleFileNameW(NULL, source, PATH_CHARACTERS), slash = 0, index;
    const WCHAR *name = file;
    for (index = 0; index < length; index++) if (source[index] == '\\') slash = index + 1;
    for (index = 0; file[index] != 0; index++) if (file[index] == '\\') name = file + index + 1;
    source[slash] = 0;
    AppendWide(source, PATH_CHARACTERS, name);
    SystemFile(target, file);
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);
    if (!CopyFileW(source, target, FALSE)) return FALSE;
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);     /* read-only when it came from a CD */
    return TRUE;
}

static BOOL InstallDriver(void)
{
    /* a REG_MULTI_SZ */
    static const WCHAR testDisplayDriver[] = DISPLAY_DRIVER L"\0", windowsDisplayDriver[] = WINDOWS_DISPLAY_DRIVER L"\0";
    BOOL usesWindowsDriver = IsNamed(WINDOWS_DISPLAY_DRIVER);
    const WCHAR *displayDrivers = usesWindowsDriver ? windowsDisplayDriver : testDisplayDriver;
    DWORD displayDriversBytes = usesWindowsDriver ? sizeof(windowsDisplayDriver) : sizeof(testDisplayDriver);
    static const WCHAR adapterName[] = ADAPTER_NAME;
    static WCHAR settings[PATH_CHARACTERS];
    DWORD zero = 0, copied = COPIED_VALUE;
    HANDLE manager, service, driverKey;

    if (!Check(CopyDriver(kMiniportFile), "copy-miniport", GetLastError()) ||
        !Check(CopyDriver(kDisplayDriverFile), "copy-display-driver", GetLastError())) return FALSE;
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    service = CreateServiceW(manager, SERVICE_NAME, SERVICE_NAME, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_IGNORE_, DRIVER_IMAGE, L"Video", NULL, NULL, NULL, NULL);
    if (service == NULL && GetLastError() == ERROR_SERVICE_EXISTS_)
        service = OpenServiceW(manager, SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (!Check(service != NULL, "create-service", GetLastError())) return FALSE;
    CloseServiceHandle(service);
    CloseServiceHandle(manager);

    /* What a display driver's setup information writes. */
    WriteValue(SERVICE_KEY L"\\Device0", L"InstalledDisplayDrivers", REG_MULTI_SZ_, displayDrivers, displayDriversBytes);
    WriteValue(SERVICE_KEY L"\\Device0", L"VgaCompatible", REG_DWORD_, &zero, sizeof(zero));
    WriteValue(SERVICE_KEY L"\\Device0", L"Device Description", REG_SZ_, adapterName, sizeof(adapterName));
    WriteValue(SERVICE_KEY L"\\Device0", TEST_VALUE_COPIED, REG_DWORD_, &copied, sizeof(copied));
    WriteValue(SERVICE_KEY L"\\Device0", TEST_VALUE_NOT_COPIED, REG_DWORD_, &copied, sizeof(copied));
    if (!Check(SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_CLASSGUID_, (const BYTE *)DISPLAY_CLASS_GUID,
                                                 sizeof(DISPLAY_CLASS_GUID)) &&
               SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_DEVICEDESC_, (const BYTE *)adapterName,
                                                 sizeof(adapterName)), "set-class", GetLastError())) return FALSE;
    if (!ReadDriverKey()) {
        driverKey = SetupDiCreateDevRegKeyW(g_deviceSet, &g_adapter, DICS_FLAG_GLOBAL_, 0, DIREG_DRV_, NULL, NULL);
        if (!Check(driverKey != INVALID_HANDLE_VALUE, "create-driver-key", GetLastError())) return FALSE;
        RegCloseKey(driverKey);
        ReadDriverKey();
    }
    WriteValue(g_driverKey, L"DriverDesc", REG_SZ_, adapterName, sizeof(adapterName));
    settings[0] = 0;
    AppendWide(settings, PATH_CHARACTERS, g_driverKey);
    AppendWide(settings, PATH_CHARACTERS, L"\\Settings");
    WriteValue(settings, L"InstalledDisplayDrivers", REG_MULTI_SZ_, displayDrivers, displayDriversBytes);
    WriteValue(settings, L"VgaCompatible", REG_DWORD_, &zero, sizeof(zero));
    WriteValue(settings, L"MirrorDriver", REG_DWORD_, &zero, sizeof(zero));
    WriteValue(settings, L"Device Description", REG_SZ_, adapterName, sizeof(adapterName));
    WriteValue(settings, TEST_VALUE_COPIED, REG_DWORD_, &copied, sizeof(copied));
    return Check(SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_SERVICE_, (const BYTE *)SERVICE_NAME,
                                                   sizeof(SERVICE_NAME)) &&
                 SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_CONFIGFLAGS_, (const BYTE *)&zero,
                                                   sizeof(zero)), "set-service", GetLastError());
}

/*---------------------------------------------------------------------------
  The displays in the device map: \Device\Video<n> and each one's key.
---------------------------------------------------------------------------*/
typedef struct { DWORD Number; WCHAR Key[PATH_CHARACTERS]; } MAPPED_DISPLAY;

/* The test adapter's displays, found by the miniport's report in their keys:
   Displays[0] the adapter's own. Those of an earlier start that the device
   map still names have no device object any more. */
static DWORD FindMappedDisplays(MAPPED_DISPLAY *displays, DWORD capacity)
{
    static WCHAR name[40], key[PATH_CHARACTERS];
    TEST_DISPLAY_REPORT report;
    DWORD number, last = 0, found = 0;

    ReadValue(DEVICE_MAP, L"MaxObjectNumber", &last, sizeof(last));
    for (number = 0; number <= last && number < 100; number++) {
        name[0] = 0;
        AppendWide(name, 40, L"\\Device\\Video");
        AppendNumber(name, 40, number);
        if (!ReadValue(DEVICE_MAP, name, key, sizeof(key) - sizeof(WCHAR))) continue;
        if (!ReadValue(BelowMachine(key), TEST_REPORT_DISPLAY, &report, sizeof(report))) continue;
        if (report.Display >= capacity) continue;
        displays[report.Display].Number = number;
        displays[report.Display].Key[0] = 0;
        AppendWide(displays[report.Display].Key, PATH_CHARACTERS, BelowMachine(key));
        if (report.Display + 1 > found) found = report.Display + 1;
    }
    return found;
}

static MAPPED_DISPLAY g_mapped[TEST_DISPLAYS_MAXIMUM];

static BOOL ReadAdapterReport(TEST_ADAPTER_REPORT *report)
{
    return ReadValue(g_mapped[0].Key, TEST_REPORT_ADAPTER, report, sizeof(*report));
}
static BOOL ReadDisplayReport(DWORD display, TEST_DISPLAY_REPORT *report)
{
    return ReadValue(g_mapped[display].Key, TEST_REPORT_DISPLAY, report, sizeof(*report));
}

static BOOL LinkLeadsToDevice(DWORD number)
{
    WCHAR link[40], device[40], target[100];
    link[0] = device[0] = target[0] = 0;
    AppendWide(link, 40, L"DISPLAY");
    AppendNumber(link, 40, number + 1);
    AppendWide(device, 40, L"\\Device\\Video");
    AppendNumber(device, 40, number);
    return QueryDosDeviceW(link, target, 100) != 0 && SameText(target, device);
}

/* The version VideoPortGetVersion gave the miniport is this system's. */
static void CheckVersion(const TEST_ADAPTER_REPORT *report)
{
    TEST_VERSION_INFORMATION version;
    memset(&version, 0, sizeof(version));
    version.Size = sizeof(version);
    if (!Check(GetVersionExW(&version), "system-version", GetLastError())) return;
    Equal("version-major", report->Version[0], version.MajorVersion);
    Equal("version-minor", report->Version[1], version.MinorVersion);
    Equal("version-build", report->Version[2], version.BuildNumber & 0xFFFF);
    Equal("version-service-pack", report->Version[3], version.ServicePackMajor);
}

/* What the miniport found when it started. */
static void CheckStart(void)
{
    TEST_ADAPTER_REPORT report;
    DWORD value = 0, last = 0;

    Equal("displays-in-device-map", FindMappedDisplays(g_mapped, TEST_DISPLAYS_MAXIMUM), 2);
    if (!Check(ReadAdapterReport(&report), "adapter-report", 0)) return;
    InfoText("adapter-key", g_mapped[0].Key);
    InfoText("view-key", g_mapped[1].Key);
    Equal("initialization-accepted", report.InitializationStatus, 0);
    Equal("configuration-length", report.ConfigurationLength, 0x70);
    Equal("routines-by-name", report.RoutinesFound, TEST_ROUTINES_EXPECTED);
    Equal("view-created", report.CreateStatus[0], 0);
    Equal("views", report.Views, 1);
    Equal("value-of-view-is-its-own", report.ViewValueIsOwn, 1);
    Equal("value-in-subkey", report.SubkeyValueWorks, 1);
    Equal("device-existence", report.DeviceExists, 1);
    Equal("dma-adapter", report.DmaAdapterWorks, 1);
    Equal("transfer-started", report.TransferStatus, 0);
    Equal("transfer-lists-the-buffer", report.TransferWorks, 1);
    CheckVersion(&report);
    Info("second-output", report.HasSecondOutput);
    Equal("view-number-follows", g_mapped[1].Number, g_mapped[0].Number + 1);
    ReadValue(DEVICE_MAP, L"MaxObjectNumber", &last, sizeof(last));
    Check(last >= g_mapped[1].Number, "max-object-number", last);
    Check(LinkLeadsToDevice(g_mapped[0].Number), "adapter-link", g_mapped[0].Number + 1);
    Check(LinkLeadsToDevice(g_mapped[1].Number), "view-link", g_mapped[1].Number + 1);
    ReadValue(g_mapped[1].Key, TEST_VALUE_COPIED, &value, sizeof(value));
    Equal("view-key-has-adapters-values", value, COPIED_VALUE);
    value = 0;
    Check(!ReadValue(g_mapped[1].Key, TEST_VALUE_NOT_COPIED, &value, sizeof(value)), "view-key-has-no-settings-of-adapter",
          value);
}

/* Nothing outside the miniport knows the view of a start that failed. */
static void CheckFailedStart(DWORD number)
{
    WCHAR name[40], key[PATH_CHARACTERS];
    name[0] = 0;
    AppendWide(name, 40, L"\\Device\\Video");
    AppendNumber(name, 40, number);
    Check(!ReadValue(DEVICE_MAP, name, key, sizeof(key) - sizeof(WCHAR)), "view-not-mapped", number);
    Check(!LinkLeadsToDevice(number), "view-link-gone", number + 1);
}

static void Install(void)
{
    DWORD last = 0, bochsDisplays = FindAdapter();
    g_section = "install/";
    if (!Check(bochsDisplays != 0, "adapter-found", bochsDisplays)) return;
    if (!InstallDriver()) return;
    SetSwitch(TEST_VALUE_VIEWS, 1);
    SetSwitch(TEST_VALUE_LATE, 0);

    /* Windows XP keeps a view whose adapter did not start, and stops with a
       blue screen when the adapter is started again. */
    g_section = "failed-start/";
    if (!g_isWindowsXp) {
        SetSwitch(TEST_VALUE_FAIL, 1);
        if (StartAdapter(FALSE)) {
            ReadValue(DEVICE_MAP, L"MaxObjectNumber", &last, sizeof(last));
            CheckFailedStart(last);
        }
    }

    g_section = "start/";
    SetSwitch(TEST_VALUE_FAIL, 0);
    if (StartAdapter(TRUE)) CheckStart();
}

/*---------------------------------------------------------------------------
  The displays as programs see them.
---------------------------------------------------------------------------*/
static TEST_DISPLAY_DEVICE g_displays[TEST_DISPLAYS_MAXIMUM];
static DWORD               g_displayCount;

/* The test adapter's displays in the system's list, in its order. */
static DWORD FindDisplays(void)
{
    TEST_DISPLAY_DEVICE device;
    DWORD index;
    g_displayCount = 0;
    for (index = 0; ; index++) {
        device.Size = sizeof(device);
        if (!EnumDisplayDevicesW(NULL, index, &device, 0)) break;
        if (FindText(device.DeviceString, L"exwrapper dualview") < 0 || g_displayCount == TEST_DISPLAYS_MAXIMUM) continue;
        g_displays[g_displayCount++] = device;
    }
    return g_displayCount;
}

static BOOL HasMode(DWORD display, DWORD width, DWORD height, DWORD bitsPerPixel)
{
    TEST_DEVMODE mode;
    DWORD index;
    for (index = 0; ; index++) {
        memset(&mode, 0, sizeof(mode));
        mode.Size = sizeof(mode);
        if (!EnumDisplaySettingsW(g_displays[display].DeviceName, index, &mode)) return FALSE;
        if (mode.PelsWidth == width && mode.PelsHeight == height && mode.BitsPerPel == bitsPerPixel) return TRUE;
    }
}

static void ListMonitors(DWORD display, const char *check)
{
    TEST_DISPLAY_DEVICE monitor;
    DWORD index;
    for (index = 0; index < 8; index++) {
        monitor.Size = sizeof(monitor);
        if (!EnumDisplayDevicesW(g_displays[display].DeviceName, index, &monitor, 0)) break;
        Emit("XPDVT: INFO ");
        Emit(g_section);
        Emit(check);
        Emit(" ");
        EmitWide(monitor.DeviceString);
        Emit(" flags ");
        EmitHexadecimal(monitor.StateFlags);
        Emit(" id ");
        EmitWide(monitor.DeviceId);
        Emit("\n");
    }
    Info(check, index);
}

/* A program opens \\.\DISPLAY<n>: the error, or that of the request it
   makes then. */
static DWORD OpenDisplay(DWORD number)
{
    WCHAR name[40];
    DWORD bytes = 0, answer[4], error = 0;
    HANDLE device;
    name[0] = 0;
    AppendWide(name, 40, L"\\\\.\\DISPLAY");
    AppendNumber(name, 40, number + 1);
    device = CreateFileW(name, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    if (device == INVALID_HANDLE_VALUE) return GetLastError();
    if (!DeviceIoControl(device, IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES_, NULL, 0, answer, 8, &bytes, NULL)) error = GetLastError();
    CloseHandle(device);
    return error;
}

static BOOL CheckDisplays(void)
{
    g_section = "displays/";
    if (!Equal("listed", FindDisplays(), 2)) return FALSE;
    Equal("mapped", FindMappedDisplays(g_mapped, TEST_DISPLAYS_MAXIMUM), 2);
    InfoText("adapter-name", g_displays[0].DeviceName);
    InfoText("view-name", g_displays[1].DeviceName);
    InfoText("adapter-registry", g_displays[0].DeviceKey);
    InfoText("view-registry", g_displays[1].DeviceKey);
    Check(SameText(BelowMachine(g_displays[0].DeviceKey), g_mapped[0].Key), "adapter-has-its-key", 0);
    Check(SameText(BelowMachine(g_displays[1].DeviceKey), g_mapped[1].Key), "view-has-its-key", 0);
    Check(HasMode(0, 1024, 768, 32), "adapter-has-common-mode", 0);
    Check(HasMode(1, 1024, 768, 32), "view-has-common-mode", 0);
    Check(HasMode(0, 1280, 1024, 32) && !HasMode(1, 1280, 1024, 32), "mode-of-adapter-only", 0);
    Check(HasMode(1, 1152, 864, 32) && !HasMode(0, 1152, 864, 32), "mode-of-view-only", 0);
    ListMonitors(0, "monitors-of-adapter");
    ListMonitors(1, "monitors-of-view");
    /* win32k.sys has them open, and a display is opened by one only. */
    Equal("program-opens-adapter", OpenDisplay(g_mapped[0].Number), ERROR_ACCESS_DENIED_);
    Equal("program-opens-view", OpenDisplay(g_mapped[1].Number), ERROR_ACCESS_DENIED_);
    return TRUE;
}

/*---------------------------------------------------------------------------
  The desktop.
---------------------------------------------------------------------------*/
/* A display's part of the desktop: a mode at a place, or none (Width 0). */
typedef struct _TEST_PART { DWORD Width, Height, BitsPerPixel; LONG X, Y; } TEST_PART;

static void DescribePart(const TEST_PART *part, TEST_DEVMODE *mode)
{
    memset(mode, 0, sizeof(*mode));
    mode->Size = sizeof(*mode);
    mode->Fields = DM_POSITION_ | DM_PELSWIDTH_ | DM_PELSHEIGHT_;
    if (part->Width == 0) return;
    mode->Fields |= DM_BITSPERPEL_;
    mode->BitsPerPel = part->BitsPerPixel;
    mode->PelsWidth = part->Width;
    mode->PelsHeight = part->Height;
    mode->PositionX = part->X;
    mode->PositionY = part->Y;
}
/* Into the registry, for the next change of the whole desktop. */
static LONG PreparePart(const WCHAR *deviceName, const TEST_PART *part, DWORD flags)
{
    TEST_DEVMODE mode;
    LONG result;
    DescribePart(part, &mode);
    result = ChangeDisplaySettingsExW(deviceName, &mode, NULL, CDS_UPDATEREGISTRY_ | CDS_NORESET_ | flags, NULL);
    if (result != DISP_CHANGE_SUCCESSFUL_) {
        InfoText("not-prepared", deviceName);
        Info("not-prepared-width", part->Width);
        Info("not-prepared-result", (DWORD)result);
    }
    return result;
}
static LONG ApplyDisplays(void) { return ChangeDisplaySettingsExW(NULL, NULL, NULL, 0, NULL); }

/* The desktop: the machine's own display, unless it is left out, and the
   test adapter's two. */
typedef struct _TEST_DESKTOP { BOOL HasConsole; TEST_PART Parts[2]; } TEST_DESKTOP;
static WCHAR     g_consoleName[32];
static TEST_PART g_console;                         /* what it showed at the start, at 0, 0 */
static BOOL      g_consoleIsOut;

static BOOL FindConsole(void)
{
    TEST_DISPLAY_DEVICE device;
    TEST_DEVMODE mode;
    DWORD index;
    for (index = 0; ; index++) {
        device.Size = sizeof(device);
        if (!EnumDisplayDevicesW(NULL, index, &device, 0)) return FALSE;
        if (device.StateFlags & DISPLAY_PRIMARY) break;
    }
    memset(&mode, 0, sizeof(mode));
    mode.Size = sizeof(mode);
    if (!EnumDisplaySettingsW(device.DeviceName, ENUM_CURRENT_SETTINGS_, &mode)) return FALSE;
    g_consoleName[0] = 0;
    AppendWide(g_consoleName, 32, device.DeviceName);
    g_console.Width = mode.PelsWidth;
    g_console.Height = mode.PelsHeight;
    g_console.BitsPerPixel = mode.BitsPerPel;
    return TRUE;
}

/* The settings of a desktop into the registry. The display at 0, 0 is the
   primary one -- the console, or the first of the adapter's in use --; it
   comes first, because the former one cannot go before there is another. */
static LONG PrepareDesktop(const TEST_DESKTOP *desktop)
{
    static const TEST_PART nothing;
    DWORD primary = desktop->HasConsole ? 2 : desktop->Parts[0].Width != 0 ? 0 : 1, display;
    LONG result = 0;
    if (desktop->HasConsole && g_consoleIsOut) result |= PreparePart(g_consoleName, &g_console, CDS_SET_PRIMARY_);
    if (primary < 2) result |= PreparePart(g_displays[primary].DeviceName, &desktop->Parts[primary], CDS_SET_PRIMARY_);
    for (display = 0; display < 2; display++)
        if (display != primary) result |= PreparePart(g_displays[display].DeviceName, &desktop->Parts[display], 0);
    if (!desktop->HasConsole && !g_consoleIsOut) result |= PreparePart(g_consoleName, &nothing, 0);
    g_consoleIsOut = !desktop->HasConsole;
    return result;
}

typedef struct { const WCHAR *Name; TEST_RECT Rectangle; BOOL IsFound; } MONITOR_SEARCH;
static BOOL WINAPI SearchMonitor(HANDLE monitor, HANDLE dc, TEST_RECT *rectangle, LPARAM context)
{
    MONITOR_SEARCH *search = (MONITOR_SEARCH *)context;
    TEST_MONITOR_INFO info;
    (void)dc;
    (void)rectangle;
    memset(&info, 0, sizeof(info));
    info.Size = sizeof(info);
    if (GetMonitorInfoW(monitor, &info) && SameText(info.Device, search->Name)) {
        search->Rectangle = info.Monitor;
        search->IsFound = TRUE;
    }
    return TRUE;
}
/* The part of the desktop a display shows; FALSE when it shows none. */
static BOOL PartOf(DWORD display, TEST_RECT *rectangle)
{
    MONITOR_SEARCH search;
    memset(&search, 0, sizeof(search));
    search.Name = g_displays[display].DeviceName;
    EnumDisplayMonitors(NULL, NULL, SearchMonitor, (LPARAM)&search);
    *rectangle = search.Rectangle;
    return search.IsFound;
}
static BOOL ShowsPart(DWORD display, LONG x, LONG y, LONG width, LONG height)
{
    TEST_RECT part;
    return PartOf(display, &part) && part.left == x && part.top == y && part.right - part.left == width &&
           part.bottom - part.top == height;
}

/* A color painted over a display through its own device context. */
static BOOL PaintDisplay(DWORD display, DWORD color)
{
    HANDLE dc = CreateDCW(L"DISPLAY", g_displays[display].DeviceName, NULL, NULL), brush;
    TEST_RECT all = { 0, 0, 4000, 4000 };
    if (dc == NULL) return FALSE;
    brush = CreateSolidBrush(color);
    FillRect(dc, &all, brush);
    DeleteObject(brush);
    DeleteDC(dc);
    return TRUE;
}
/* The color in the middle of a display, through the desktop's. */
static DWORD ColorOf(DWORD display)
{
    TEST_RECT part;
    HANDLE dc;
    DWORD color;
    if (!PartOf(display, &part)) return 0xFFFFFFFF;
    dc = GetDC(NULL);
    color = GetPixel(dc, (part.left + part.right) / 2, (part.top + part.bottom) / 2);
    ReleaseDC(NULL, dc);
    return color;
}

/* The place of a request in the miniport's log, from entry `from` on; the
   log's count when it is not there. */
static DWORD FindInLog(const TEST_ADAPTER_REPORT *report, DWORD from, DWORD code, DWORD display)
{
    DWORD index;
    if (report->LogCount > TEST_LOG_ENTRIES && from < report->LogCount - TEST_LOG_ENTRIES)
        from = report->LogCount - TEST_LOG_ENTRIES;
    for (index = from; index < report->LogCount; index++) {
        const TEST_LOG_ENTRY *entry = &report->Log[index % TEST_LOG_ENTRIES];
        if (entry->IoControlCode == code && entry->Display == display) return index;
    }
    return report->LogCount;
}

/* The miniport's requests of one change, for a comparison by eye ("log" on
   the command line). */
static void PrintLog(const TEST_ADAPTER_REPORT *report, DWORD from)
{
    DWORD index;
    if (!IsNamed(L"log")) return;
    if (report->LogCount > TEST_LOG_ENTRIES && from < report->LogCount - TEST_LOG_ENTRIES)
        from = report->LogCount - TEST_LOG_ENTRIES;
    for (index = from; index < report->LogCount; index++) {
        const TEST_LOG_ENTRY *entry = &report->Log[index % TEST_LOG_ENTRIES];
        Emit("XPDVT: LOG ");
        Emit(g_section);
        EmitHexadecimal(entry->IoControlCode);
        Emit(" display ");
        EmitDecimal(entry->Display);
        Emit(" argument ");
        EmitDecimal(entry->Argument);
        Emit("\n");
    }
}

/* Whether a display shows its part, to programs and to the miniport, and
   what is drawn on it. */
static BOOL CheckPart(DWORD display, const TEST_PART *part)
{
    static const char *const kPart[2] = { "adapter-part", "view-part" }, *const kMode[2] = { "adapter-mode", "view-mode" },
                      *const kPicture[2] = { "adapter-picture", "view-picture" };
    static const DWORD kColors[2] = { 0x000000FF, 0x00FF0000 };
    TEST_DISPLAY_REPORT report;
    TEST_RECT rectangle;
    BOOL works = Check(part->Width != 0 ? ShowsPart(display, part->X, part->Y, (LONG)part->Width, (LONG)part->Height)
                                        : !PartOf(display, &rectangle), kPart[display], part->Width);
    if (!works && PartOf(display, &rectangle)) {
        Info("shown-left", (DWORD)rectangle.left);
        Info("shown-top", (DWORD)rectangle.top);
        Info("shown-right", (DWORD)rectangle.right);
        Info("shown-bottom", (DWORD)rectangle.bottom);
    }
    ReadDisplayReport(display, &report);
    works &= Equal(kMode[display], report.Width, part->Width);
    if (part->Width == 0) return works;
    PaintDisplay(display, kColors[display]);
    return works & Equal(kPicture[display], ColorOf(display), kColors[display]);
}

/* What the miniport and its display driver should never see (xpdualviewtest.h),
   since `before`. */
static void CheckWhatMustNotHappen(const TEST_ADAPTER_REPORT *before)
{
    TEST_ADAPTER_REPORT now;
    ReadAdapterReport(&now);
    Equal("modes-set-too-early", now.ModesSetTooEarly - before->ModesSetTooEarly, 0);
    Equal("modes-set-for-detached-displays", now.ModesSetForDetached - before->ModesSetForDetached, 0);
    Equal("displays-turned-off-twice", now.ResetsWhileOff - before->ResetsWhileOff, 0);
    /* Windows XP SP3 does draw on such a display now and then under stress. */
    if (g_isWindowsXp) Info("displays-drawn-on-while-off", now.DrawnWhileOff - before->DrawnWhileOff);
    else Equal("displays-drawn-on-while-off", now.DrawnWhileOff - before->DrawnWhileOff, 0);
    Info("calls-of-the-display-driver", now.DrawingCalls - before->DrawingCalls);
}

/* One change of the desktop: applied, seen by programs, painted. */
static BOOL ChangeTo(const TEST_DESKTOP *desktop)
{
    TEST_ADAPTER_REPORT before, after;
    TEST_DISPLAY_REPORT adapter, view, oldAdapter, oldView;
    BOOL works;

    ReadAdapterReport(&before);
    ReadDisplayReport(0, &oldAdapter);
    ReadDisplayReport(1, &oldView);
    if (!Equal("prepared", (DWORD)PrepareDesktop(desktop), DISP_CHANGE_SUCCESSFUL_)) return FALSE;
    works = Equal("applied", (DWORD)ApplyDisplays(), DISP_CHANGE_SUCCESSFUL_);
    ReadAdapterReport(&after);
    ReadDisplayReport(0, &adapter);
    ReadDisplayReport(1, &view);
    PrintLog(&after, before.LogCount);
    works &= CheckPart(0, &desktop->Parts[0]) & CheckPart(1, &desktop->Parts[1]);
    Equal("adapter-told", adapter.LastAttached, desktop->Parts[0].Width != 0);
    Equal("view-told", view.LastAttached, desktop->Parts[1].Width != 0);
    Info("adapter-times-told", adapter.SwitchCalls - oldAdapter.SwitchCalls);
    Info("view-times-told", view.SwitchCalls - oldView.SwitchCalls);
    if (desktop->Parts[0].Width != 0) Info("adapter-memory", adapter.FrameBufferLength);
    return works;
}
/* With the machine's own display ... */
static BOOL Change(LONG x0, LONG y0, DWORD w0, DWORD h0, DWORD bits0, LONG x1, LONG y1, DWORD w1, DWORD h1, DWORD bits1)
{
    TEST_DESKTOP desktop = { TRUE, { { w0, h0, bits0, x0, y0 }, { w1, h1, bits1, x1, y1 } } };
    return ChangeTo(&desktop);
}
/* ... and without: the view right of the adapter's display, if that shows
   anything. */
static BOOL ChangeAlone(DWORD w0, DWORD h0, DWORD w1, DWORD h1)
{
    TEST_DESKTOP desktop = { FALSE, { { w0, h0, 32, 0, 0 }, { w1, h1, 32, (LONG)w0, 0 } } };
    return ChangeTo(&desktop);
}
static void DetachAll(void) { Change(0, 0, 0, 0, 0, 0, 0, 0, 0, 0); }

/* One display changed by its name alone: Windows XP takes a new mode that
   way, but refuses to add a display with DualView, although it keeps the
   settings for the next change of the whole desktop. */
static void CheckByName(LONG width)
{
    static const TEST_PART added = { 800, 600, 32, 0, 0 };
    TEST_ADAPTER_REPORT log;
    TEST_DISPLAY_REPORT before, after, adapterBefore, adapterAfter;
    TEST_PART part = added;
    DWORD logStart;
    TEST_RECT rectangle;
    TEST_DEVMODE mode;
    LONG result;

    g_section = "by-name/";
    Change(width, 0, 1024, 768, 32, 0, 0, 0, 0, 0);
    ReadDisplayReport(1, &before);
    ReadAdapterReport(&log);
    logStart = log.LogCount;
    part.X = width + 1024;
    DescribePart(&part, &mode);
    result = ChangeDisplaySettingsExW(g_displays[1].DeviceName, &mode, NULL, CDS_UPDATEREGISTRY_, NULL);
    ReadAdapterReport(&log);
    PrintLog(&log, logStart);
    if (g_isWindowsXp) Equal("display-refused", (DWORD)result, DISP_CHANGE_FAILED_);
    else Info("display-refused", (DWORD)result);        /* Windows 2000 calls it no change: successful */
    Check(!PartOf(1, &rectangle), "display-not-added", 0);
    Check(ShowsPart(0, width, 0, 1024, 768), "other-display-stays", 0);
    ReadDisplayReport(1, &after);
    Equal("display-not-set", after.SetModeCalls, before.SetModeCalls);
    Equal("display-not-told", after.LastAttached, 0);
    /* It is prepared, and comes with the next change of the whole desktop. */
    Equal("whole-desktop-applied", (DWORD)ApplyDisplays(), DISP_CHANGE_SUCCESSFUL_);
    CheckPart(1, &part);
    ReadDisplayReport(1, &after);
    Equal("display-told", after.LastAttached, 1);
    Change(width, 0, 1024, 768, 32, 0, 0, 0, 0, 0);

    ReadDisplayReport(0, &adapterBefore);
    ReadDisplayReport(1, &before);
    part.X = width;
    DescribePart(&part, &mode);
    Equal("mode-changed", (DWORD)ChangeDisplaySettingsExW(g_displays[0].DeviceName, &mode, NULL, CDS_UPDATEREGISTRY_, NULL),
          DISP_CHANGE_SUCCESSFUL_);
    CheckPart(0, &part);
    ReadDisplayReport(0, &adapterAfter);
    Equal("nothing-told", adapterAfter.SwitchCalls, adapterBefore.SwitchCalls);

    /* A device context for a display that is not in the desktop, without a
       mode and with one. */
    g_section = "device-context/";
    Check(CreateDCW(L"DISPLAY", g_displays[1].DeviceName, NULL, NULL) == NULL, "none", 0);
    DescribePart(&added, &mode);
    Check(CreateDCW(L"DISPLAY", g_displays[1].DeviceName, NULL, &mode) == NULL, "none-with-a-mode", 0);
    ReadDisplayReport(1, &after);
    Equal("display-not-set", after.SetModeCalls, before.SetModeCalls);
    CheckPart(0, &part);
}

/* From now on a display takes no mode but the one it has now, or any again. */
static void RefuseNewModes(DWORD display, BOOL refuses)
{
    TEST_DISPLAY_REPORT report;
    ReadDisplayReport(display, &report);
    SetSwitch(display == 0 ? TEST_VALUE_REFUSE_ADAPTER : TEST_VALUE_REFUSE_VIEWS,
              !refuses ? 0 : report.Width != 0 ? ~(1UL << report.LastMode) : ~0UL);
}

/* A display that refuses its mode does not appear; the others do. (Windows XP
   SP3 stops with a blue screen in this case.) Each display touches the console
   itself, the adapter's own on the right and the view below: win32k.sys closes
   the gap that a missing display would leave between two others. */
static void CheckRefusal(void)
{
    TEST_DESKTOP both = { TRUE, { { 1024, 768, 32, 0, 0 }, { 800, 600, 32, 0, 0 } } };
    static const TEST_PART nothing;
    both.Parts[0].X = (LONG)g_console.Width;
    both.Parts[1].Y = (LONG)g_console.Height;
    g_section = "view-refuses/";
    RefuseNewModes(1, TRUE);
    Equal("prepared", (DWORD)PrepareDesktop(&both), DISP_CHANGE_SUCCESSFUL_);
    Info("applied", (DWORD)ApplyDisplays());
    CheckPart(0, &both.Parts[0]);
    CheckPart(1, &nothing);
    RefuseNewModes(1, FALSE);
    ChangeTo(&both);
    g_section = "adapter-refuses/";
    both.Parts[0].Width = 800;
    both.Parts[0].Height = 600;
    RefuseNewModes(0, TRUE);
    Equal("prepared", (DWORD)PrepareDesktop(&both), DISP_CHANGE_SUCCESSFUL_);
    Info("applied", (DWORD)ApplyDisplays());
    CheckPart(0, &nothing);
    CheckPart(1, &both.Parts[1]);
    RefuseNewModes(0, FALSE);
    ChangeTo(&both);
}

static void CheckDesktop(void)
{
    TEST_ADAPTER_REPORT atStart, report;
    DWORD logStart, toldAt, resetAt;
    LONG width = (LONG)g_console.Width;

    ReadAdapterReport(&atStart);
    g_section = "detached/";
    DetachAll();
    g_section = "adapter-only/";
    Change(width, 0, 1024, 768, 32, 0, 0, 0, 0, 0);
    ReadAdapterReport(&report);
    logStart = report.LogCount;
    g_section = "both/";
    if (Change(width, 0, 1024, 768, 32, width + 1024, 0, 800, 600, 32)) {
        ReadAdapterReport(&report);
        toldAt = FindInLog(&report, logStart, IOCTL_VIDEO_SWITCH_DUALVIEW_, 1);
        resetAt = FindInLog(&report, logStart, IOCTL_VIDEO_RESET_DEVICE_, 0);
        Check(toldAt < resetAt, "told-before-the-old-mode-goes", toldAt - logStart);
        Check(resetAt < FindInLog(&report, logStart, IOCTL_VIDEO_SET_CURRENT_MODE_, 1), "gone-before-the-new-mode-comes",
              resetAt - logStart);
        /* one monitor for each display; the two displays themselves have no identifier */
        Equal("monitors-identified", report.MonitorsIdentified, 3);
        Equal("displays-without-identifier", report.DevicesNotIdentified, 2);
    }
    g_section = "modes-of-one-display/";
    Change(width, 0, 1280, 1024, 32, width + 1280, 0, 1152, 864, 32);
    g_section = "other-depth/";
    Change(width, 0, 800, 600, 16, width, 600, 800, 600, 16);
    g_section = "left-of-the-console/";
    Change(-1024, 0, 1024, 768, 32, -1024 - 800, 0, 800, 600, 32);
    g_section = "view-only/";
    Change(0, 0, 0, 0, 0, width, 0, 1024, 768, 32);
    g_section = "both-again/";
    Change(width, 0, 640, 480, 32, width + 640, 0, 640, 480, 32);
    g_section = "one-to-the-other/";
    Change(width, 0, 1024, 768, 32, 0, 0, 0, 0, 0);
    Change(0, 0, 0, 0, 0, width, 0, 1024, 768, 32);
    Change(width, 0, 1024, 768, 32, 0, 0, 0, 0, 0);

    /* The desktop on the test adapter alone. */
    g_section = "adapter-alone/";
    ChangeAlone(1024, 768, 0, 0);
    g_section = "view-alone/";
    ChangeAlone(0, 0, 1024, 768);
    g_section = "view-then-both-alone/";
    ChangeAlone(1024, 768, 1024, 768);
    g_section = "both-then-view-alone/";
    ChangeAlone(0, 0, 800, 600);
    g_section = "view-then-adapter-alone/";
    ChangeAlone(800, 600, 0, 0);
    g_section = "adapter-then-both-alone/";
    ChangeAlone(800, 600, 1024, 768);
    g_section = "both-then-adapter-alone/";
    ChangeAlone(1024, 768, 0, 0);
    g_section = "console-again/";
    DetachAll();

    CheckByName(width);
    if (!g_isWindowsXp) CheckRefusal();
    g_section = "detached-again/";
    DetachAll();
    g_section = "all-the-time/";
    CheckWhatMustNotHappen(&atStart);
}

/*---------------------------------------------------------------------------
  Stress.
---------------------------------------------------------------------------*/
static LONG volatile g_stressStop, g_drawings, g_changes, g_failedChanges;

static DWORD PoolBlocks(const char *tag)
{
    static BYTE information[0x20000];
    NT_QUERY_SYSTEM_INFORMATION query =
        (NT_QUERY_SYSTEM_INFORMATION)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    const TEST_POOL_TAG *entry = (const TEST_POOL_TAG *)(information + sizeof(DWORD));
    DWORD index, count, length = 0, wanted;
    if (query(SYSTEM_POOL_TAG_INFORMATION, information, sizeof(information), &length) < 0) return 0xFFFFFFFF;
    memcpy(&wanted, tag, sizeof(wanted));
    count = *(const DWORD *)information;
    for (index = 0; index < count; index++)
        if (entry[index].Tag == wanted)
            return entry[index].PagedAllocations - entry[index].PagedFrees + entry[index].NonpagedAllocations -
                   entry[index].NonpagedFrees;
    return 0;
}

/* Draws anywhere on the desktop, and through the displays' own contexts. */
static DWORD WINAPI StressDrawing(PVOID parameter)
{
    static const WCHAR text[] = L"DualView";
    DWORD seed = (DWORD)(ULONG_PTR)parameter * 7919UL + GetTickCount();
    while (!g_stressStop) {
        BOOL usesDisplay = Random(&seed, 3) == 0;
        HANDLE dc = usesDisplay ? CreateDCW(L"DISPLAY", g_displays[Random(&seed, 2)].DeviceName, NULL, NULL) : GetDC(NULL);
        int count = (int)Random(&seed, 40), index;
        if (dc == NULL) { Sleep(5); continue; }
        for (index = 0; index < count && !g_stressStop; index++) {
            int x = (int)Random(&seed, 5000) - 2000, y = (int)Random(&seed, 1200);
            TEST_RECT rectangle = { x, y, x + (int)Random(&seed, 400), y + (int)Random(&seed, 300) };
            HANDLE brush;
            switch (Random(&seed, 4)) {
            case 0:
            case 1:
                brush = CreateSolidBrush(Random(&seed, 0x7FFF) * 512UL & 0xFFFFFF);
                FillRect(dc, &rectangle, brush);
                DeleteObject(brush);
                break;
            case 2:
                BitBlt(dc, x, y, 300, 200, dc, (int)Random(&seed, 5000) - 2000, (int)Random(&seed, 1000), SRCCOPY_);
                break;
            default:
                TextOutW(dc, x, y, text, (int)(sizeof(text) / sizeof(WCHAR) - 1));
                break;
            }
            InterlockedIncrement(&g_drawings);
        }
        if (usesDisplay) DeleteDC(dc); else ReleaseDC(NULL, dc);
        if (Random(&seed, 5) == 0) Sleep(Random(&seed, 20));
    }
    return 0;
}

/* Lists the displays and their modes over and over, as a control panel does. */
static DWORD WINAPI StressListing(PVOID parameter)
{
    DWORD seed = (DWORD)(ULONG_PTR)parameter * 104729UL + GetTickCount();
    while (!g_stressStop) {
        TEST_DISPLAY_DEVICE device;
        TEST_DEVMODE mode;
        DWORD index;
        device.Size = sizeof(device);
        for (index = 0; EnumDisplayDevicesW(NULL, index, &device, 0); index++) device.Size = sizeof(device);
        memset(&mode, 0, sizeof(mode));
        mode.Size = sizeof(mode);
        for (index = 0; EnumDisplaySettingsW(g_displays[Random(&seed, 2)].DeviceName, index, &mode); index++) {}
        Sleep(Random(&seed, 60));
    }
    return 0;
}

#define DRAWING_THREADS         4
/* A desktop at random, with the machine's own display in most. */
static void RandomDesktop(DWORD *seed, TEST_DESKTOP *desktop)
{
    static const struct { DWORD Width, Height, Bits; } kModes[] = { { 640, 480, 32 }, { 800, 600, 32 }, { 1024, 768, 32 },
                                                                    { 800, 600, 16 }, { 0, 0, 0 } };
    LONG x;
    DWORD display;
    do {
        desktop->HasConsole = Random(seed, 4) != 0;
        x = desktop->HasConsole ? (LONG)g_console.Width : 0;
        for (display = 0; display < 2; display++) {
            DWORD mode = Random(seed, 5);
            TEST_PART part = { kModes[mode].Width, kModes[mode].Height, kModes[mode].Bits, x, 0 };
            desktop->Parts[display] = part;
            x += (LONG)part.Width;
        }
    } while (x == 0);
}

static void Stress(DWORD seconds)
{
    HANDLE threads[DRAWING_THREADS + 1];
    TEST_ADAPTER_REPORT atStart;
    DWORD begun, index, seed = GetTickCount(), dualViewBlocks, changeBlocks, videoPortBlocks, refusals = 0;
    BOOL ended = TRUE;
    LONG width = (LONG)g_console.Width;

    ReadAdapterReport(&atStart);
    g_section = "stress-begin/";
    Change(width, 0, 800, 600, 32, width + 800, 0, 800, 600, 32);
    DetachAll();
    dualViewBlocks = PoolBlocks("ExDv");
    changeBlocks = PoolBlocks("ExDc");
    videoPortBlocks = PoolBlocks(g_isWindowsXp ? "vPrt" : "VPrt");
    g_section = "stress/";
    for (index = 0; index < DRAWING_THREADS + 1; index++)
        threads[index] = CreateThread(NULL, 0, index < DRAWING_THREADS ? StressDrawing : StressListing,
                                      (PVOID)(ULONG_PTR)(index + 1), 0, NULL);
    begun = GetTickCount();
    while (GetTickCount() - begun < seconds * 1000) {
        DWORD refusing = !g_isWindowsXp && Random(&seed, 8) == 0 ? 1 + Random(&seed, 3) : 0;
        TEST_DESKTOP desktop;
        LONG result;
        RandomDesktop(&seed, &desktop);
        for (index = 0; index < 2; index++)
            if (refusing >> index & 1) RefuseNewModes(index, TRUE);
        result = PrepareDesktop(&desktop);
        if (result == 0) result = ApplyDisplays();
        /* A display that refuses its mode may fail a change, no other. */
        if (refusing != 0) {
            RefuseNewModes(0, FALSE);
            RefuseNewModes(1, FALSE);
            refusals++;
        } else if (result != DISP_CHANGE_SUCCESSFUL_) {
            InterlockedIncrement(&g_failedChanges);
        }
        InterlockedIncrement(&g_changes);
        Sleep(Random(&seed, 4) == 0 ? Random(&seed, 1500) : Random(&seed, 100));
    }
    g_stressStop = 1;
    for (index = 0; index < DRAWING_THREADS + 1; index++) {
        if (WaitForSingleObject(threads[index], SETTLE_TIMEOUT_MS) != WAIT_OBJECT_0_) ended = FALSE;
        CloseHandle(threads[index]);
    }
    Check(ended, "threads-ended", seconds);
    Info("changes", (DWORD)g_changes);
    Info("changes-with-refusals", refusals);
    Info("drawings", (DWORD)g_drawings);
    Equal("failed-changes", (DWORD)g_failedChanges, 0);
    g_section = "stress-end/";
    Change(width, 0, 1024, 768, 32, width + 1024, 0, 800, 600, 32);
    DetachAll();
    CheckWhatMustNotHappen(&atStart);
    if (dualViewBlocks != 0xFFFFFFFF) {
        Equal("pool-of-dualview", PoolBlocks("ExDv"), dualViewBlocks);
        Equal("pool-of-changes", PoolBlocks("ExDc"), changeBlocks);
        Info("pool-of-videoprt-before", videoPortBlocks);
        Info("pool-of-videoprt-after", PoolBlocks(g_isWindowsXp ? "vPrt" : "VPrt"));
    }
}

/*---------------------------------------------------------------------------
  Changes that fail, with the help of a kernel debugger.
---------------------------------------------------------------------------*/
#define DEBUGGER_TIME_MS                20000

/* The desktop is to become `wanted`, which fails with "restart Windows": it is
   `former` as before. */
static void CheckFailingChange(const char *section, const TEST_DESKTOP *former, const TEST_DESKTOP *wanted)
{
    TEST_ADAPTER_REPORT before, after;
    TEST_DISPLAY_REPORT report;
    DWORD display;

    g_section = section;
    ReadAdapterReport(&before);
    Equal("prepared", (DWORD)PrepareDesktop(wanted), DISP_CHANGE_SUCCESSFUL_);
    Equal("change-fails", (DWORD)ApplyDisplays(), DISP_CHANGE_RESTART_);
    Sleep(1000);                                        /* the former desktop comes back when win32k.sys is done */
    ReadAdapterReport(&after);
    PrintLog(&after, before.LogCount);
    for (display = 0; display < 2; display++) {
        const char *told = display == 0 ? "adapter-told" : "view-told";
        ReadDisplayReport(display, &report);
        if (g_isWindowsXp) {
            Info(display == 0 ? "adapter-mode" : "view-mode", report.Width);
            Info(told, report.LastAttached);
            continue;
        }
        CheckPart(display, &former->Parts[display]);
        Equal(told, report.LastAttached, former->Parts[display].Width != 0);
    }
    if (g_isWindowsXp) return;
    CheckWhatMustNotHappen(&before);
}

static void Failing(void)
{
    LONG right = (LONG)g_console.Width, below = (LONG)g_console.Height;
    TEST_DESKTOP adapterOnly = { TRUE, { { 1024, 768, 32, right, 0 }, { 0, 0, 0, 0, 0 } } };
    TEST_DESKTOP viewOnly = { TRUE, { { 0, 0, 0, 0, 0 }, { 800, 600, 32, 0, below } } };
    TEST_DESKTOP both = { TRUE, { { 1024, 768, 32, right, 0 }, { 800, 600, 32, 0, below } } };
    TEST_DESKTOP otherModes = { TRUE, { { 800, 600, 32, right, 0 }, { 1024, 768, 32, 0, below } } };

    g_section = "failing-begin/";
    ChangeTo(&adapterOnly);
    Emit("XPDVT: MAKE-CHANGES-FAIL\n");
    Sleep(DEBUGGER_TIME_MS);
    CheckFailingChange("view-not-added/", &adapterOnly, &both);
    CheckFailingChange("not-one-to-the-other/", &adapterOnly, &viewOnly);
    Emit("XPDVT: CHANGES-WORK-AGAIN\n");
    Sleep(DEBUGGER_TIME_MS);
    g_section = "then-both/";
    ChangeTo(&both);
    Emit("XPDVT: MAKE-CHANGES-FAIL\n");
    Sleep(DEBUGGER_TIME_MS);
    CheckFailingChange("view-not-removed/", &both, &adapterOnly);
    CheckFailingChange("modes-not-changed/", &both, &otherModes);
    Emit("XPDVT: CHANGES-WORK-AGAIN\n");
    Sleep(DEBUGGER_TIME_MS);
    g_section = "failing-end/";
    ChangeTo(&otherModes);
    DetachAll();
}

/*---------------------------------------------------------------------------
  Both displays, to be looked at.
---------------------------------------------------------------------------*/
static void ShowName(DWORD display, DWORD color)
{
    HANDLE dc = CreateDCW(L"DISPLAY", g_displays[display].DeviceName, NULL, NULL), font, brush;
    TEST_RECT frame = { 60, 60, 580, 260 };
    if (dc == NULL) return;
    PaintDisplay(display, color);
    brush = CreateSolidBrush(0x00FFFFFF);
    FillRect(dc, &frame, brush);
    DeleteObject(brush);
    font = SelectObject(dc, CreateFontW(64, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 0, 0, L"Tahoma"));
    TextOutW(dc, 90, 80, g_displays[display].DeviceName, (int)WideLength(g_displays[display].DeviceName));
    TextOutW(dc, 90, 160, display == 0 ? L"the adapter" : L"its DualView", display == 0 ? 11 : 12);
    DeleteObject(SelectObject(dc, font));
    DeleteDC(dc);
}
static void Show(DWORD seconds)
{
    LONG width = (LONG)g_console.Width;
    g_section = "show/";
    if (!Change(width, 0, 800, 600, 32, width + 800, 0, 800, 600, 32)) return;
    ShowName(0, 0x00805020);
    ShowName(1, 0x00208050);
    Emit("XPDVT: SHOWN\n");
    Sleep(seconds * 1000);
    DetachAll();
}

/*---------------------------------------------------------------------------
  The end: the adapter without a driver again.
---------------------------------------------------------------------------*/
static void Remove(void)
{
    static WCHAR target[PATH_CHARACTERS];
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service;
    DWORD flags = CONFIGFLAG_FAILEDINSTALL_, index;
    g_section = "remove/";
    if (FindAdapter() != 0) {
        SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_SERVICE_, NULL, 0);
        SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_CONFIGFLAGS_, (const BYTE *)&flags, sizeof(flags));
    }
    service = OpenServiceW(manager, SERVICE_NAME, SERVICE_ALL_ACCESS_);
    Check(service != NULL && DeleteService(service), "delete-service", GetLastError());
    if (service != NULL) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    for (index = 0; index < 2; index++) {
        SystemFile(target, index == 0 ? kMiniportFile : kDisplayDriverFile);
        if (!DeleteFileW(target)) MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);
    }
}

void __stdcall start(void)
{
    g_isWindowsXp = *SYSTEM_MINOR_VERSION != 0;
    Info("system-is-windows-xp", (DWORD)g_isWindowsXp);
    if (IsNamed(L"present")) {
        DWORD adapters = FindAdapter();
        Info("adapters-present", adapters);
        ExitProcess(adapters == 0);
    }
    if (IsNamed(L"install")) {
        Install();
        g_section = "";
        Info("displays-listed-now", FindDisplays());
    } else if (IsNamed(L"remove")) {
        Remove();
    } else if (CheckDisplays() && Check(FindConsole(), "console-found", g_console.Width)) {
        if (IsNamed(L"stress")) Stress(SecondsAtEnd(60));
        else if (IsNamed(L"failing")) Failing();
        else if (IsNamed(L"show")) Show(SecondsAtEnd(20));
        else CheckDesktop();
    }
    Emit("XPDVT: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
