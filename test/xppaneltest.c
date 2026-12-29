/*===========================================================================
  xppaneltest.c -- XPPANEL.EXE: on-target test of the brightness of a
                   notebook's panel -- \\.\LCD and Windows XP's three control
                   codes (modules/exntos/exntos_brightness.c) -- on Windows
                   2000 and, for the reference answers, on Windows XP SP3.

  WHY
  ---
  Windows XP sets the panel to the level that belongs to the power the machine
  runs on, and lets programs choose the two levels. ExNtos.sys does the same on
  Windows 2000. This program checks both sides: what a program is told, and
  what arrives at the panel.

  WHAT
  ----
  The machine needs a panel: a virtual one with QEMU's bochs-display in PCI
  slot 5 and the ACPI table test/xppaneltest.asl, which describes a panel, a
  mains adapter and a battery. XPPNLD.SYS (test/xppaneltest_display.c) is that
  adapter's miniport, XPPNLK.SYS (test/xppaneltest_probe.c) asks the panel
  itself; both are next to this program.

    XPPANEL.EXE install     copies and registers the two drivers, starts them
    XPPANEL.EXE             the codes and their errors, the levels, the
                            registry, a change of the power and back, many such
                            changes one after the other, the panel turned off
                            and on, the adapter stopped and started
    XPPANEL.EXE restarted   after a restart, on either power (in the table:
                            MAIN): the level kept for it is in force before a
                            program has asked for anything
    XPPANEL.EXE forget      Windows' registry key with the levels removed; after
                            the next restart
    XPPANEL.EXE first       looks at a system on which no program has ever used
                            the codes: whose the panel is, a level set before
                            anybody has asked for the levels
    XPPANEL.EXE stress <seconds>
                            programs that ask and set, the power changing and
                            the panel turned off and on, all at once; then the
                            panel must be as the last one said
    XPPANEL.EXE none        on a machine without a panel
    XPPANEL.EXE remove      the two drivers removed

  What Windows XP does differently (see exntos_brightness.c, WHAT IS DIFFERENT)
  is told apart by the system the program runs on.

  One "XPPANEL: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "XPPANEL: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures.
===========================================================================*/
#include "excore.h"
#include "xppaneltest.h"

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
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, DWORD, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
typedef struct { BYTE ACLineStatus, BatteryFlag, BatteryLifePercent, Reserved; DWORD BatteryLifeTime, BatteryFullLifeTime; } TEST_POWER_STATUS;
__declspec(dllimport) BOOL    WINAPI GetSystemPowerStatus(TEST_POWER_STATUS *);
typedef struct { DWORD ServiceType, CurrentState, ControlsAccepted, ExitCode, SpecificCode, CheckPoint, WaitHint; } TEST_SERVICE_STATUS;
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE, DWORD, TEST_SERVICE_STATUS *);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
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
#define SERVICE_CONTROL_STOP_           1UL
#define ERROR_ACCESS_DENIED_            5UL
#define ERROR_INVALID_PARAMETER_        87UL
#define ERROR_INSUFFICIENT_BUFFER_      122UL
#define ERROR_SERVICE_EXISTS_           1073UL
#define ERROR_SERVICE_ALREADY_RUNNING_  1056UL
#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                       0x00020019UL
#define KEY_ALL_ACCESS_                 0x000F003FUL
#define REG_SZ_                         1UL
#define REG_DWORD_                      4UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_    0x00000004UL

/* setupapi.h, cfgmgr32.h */
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
typedef struct { DWORD Size; TEST_GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } TEST_DEVINFO_DATA;
typedef struct { DWORD Size, InstallFunction, StateChange, Scope, HardwareProfile; } TEST_PROPERTY_CHANGE;
typedef struct { DWORD Size, Flags, FlagsEx; HANDLE Parent; PVOID MessageHandler, Context, FileQueue; ULONG_PTR Reserved1;
                 DWORD Reserved; WCHAR DriverPath[260]; } TEST_INSTALL_PARAMETERS;
__declspec(dllimport) HANDLE  WINAPI SetupDiGetClassDevsW(const TEST_GUID *, LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInfo(HANDLE, DWORD, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, const BYTE *, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, PDWORD, BYTE *, DWORD, PDWORD);
__declspec(dllimport) HANDLE  WINAPI SetupDiCreateDevRegKeyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, DWORD, DWORD, HANDLE, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetupDiSetClassInstallParamsW(HANDLE, TEST_DEVINFO_DATA *, PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiCallClassInstaller(DWORD, HANDLE, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceInstallParamsW(HANDLE, TEST_DEVINFO_DATA *, TEST_INSTALL_PARAMETERS *);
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
#define DICS_ENABLE_                    1UL
#define DICS_DISABLE_                   2UL
#define DIF_PROPERTYCHANGE_             0x12UL
#define DI_NEEDREBOOT_                  0x00000100UL
#define DI_NEEDRESTART_                 0x00000080UL
#define DIREG_DRV_                      2UL
#define DN_STARTED_                     0x00000008UL
#define CM_SETUP_DEVNODE_READY_         0UL

#define DISPLAY_CLASS_GUID              L"{4D36E968-E325-11CE-BFC1-08002BE10318}"
#define DISPLAY_FILE                    L"XPPNLD.SYS"
#define PROBE_FILE                      L"XPPNLK.SYS"
#define ADAPTER_NAME                    L"ExWrapper panel test adapter"
#define HARDWARE_ID_PART                L"ven_1234&dev_1111"
#define BACKLIGHT_KEY                   L"SYSTEM\\CurrentControlSet\\Control\\Backlight"
#define PATH_CHARACTERS                 300
#define SETTLE_TIMEOUT_MS               30000
#define SETTLE_STEP_MS                  50

/* ntddvdeo.h */
#define IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS_     0x00230494UL
#define IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS_       0x00230498UL
#define IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS_         0x0023049CUL
#define UNKNOWN_CODE                                0x002304A0UL
#define POLICY_MAINS                                1
#define POLICY_BATTERY                              2
#define POLICY_BOTH                                 (POLICY_MAINS | POLICY_BATTERY)
typedef struct { BYTE Policy, OnMains, OnBattery; } BRIGHTNESS;
#define LEVELS_BYTES                                256

/* KUSER_SHARED_DATA.NtMinorVersion: 5.0 or 5.1, whatever a program is told. */
#define SYSTEM_MINOR_VERSION            ((const volatile ULONG *)(ULONG_PTR)0x7FFE0270UL)
static BOOL g_isWindowsXp;

/*---------------------------------------------------------------------------
  Output: console + COM1, one whole line at a time.
---------------------------------------------------------------------------*/
#define LINE_CAPACITY           200
#define SERIAL_OPEN_ATTEMPTS    25
#define SERIAL_RETRY_DELAY_MS   4

static int g_passed, g_failed;
static const char *g_section = "";          /* put in front of the check's name */

static void Append(char *line, DWORD *length, const char *text)
{
    while (*text != 0 && *length < LINE_CAPACITY) line[(*length)++] = *text++;
}
static void AppendNumber(char *line, DWORD *length, DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Append(line, length, text + position);
}
static void WriteLine(const char *line, DWORD length)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), line, length, &written, NULL);
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port == INVALID_HANDLE_VALUE) return;
    WriteFile(port, line, length, &written, NULL);
    CloseHandle(port);
}
static void Line(const char *verdict, const char *check, DWORD value)
{
    char line[LINE_CAPACITY];
    DWORD length = 0;
    Append(line, &length, "XPPANEL: ");
    Append(line, &length, verdict);
    Append(line, &length, " ");
    Append(line, &length, g_section);
    Append(line, &length, check);
    Append(line, &length, " ");
    AppendNumber(line, &length, value);
    Append(line, &length, "\r\n");
    WriteLine(line, length);
}
static void Info(const char *check, DWORD value) { Line("INFO", check, value); }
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
static BOOL Contains(const WCHAR *text, const WCHAR *part)
{
    for (; *text != 0; text++) if (StartsWith(text, part)) return TRUE;
    return FALSE;
}
static void AppendWide(WCHAR *buffer, const WCHAR *text)        /* PATH_CHARACTERS of room */
{
    DWORD used = WideLength(buffer), index = 0;
    while (text[index] != 0 && used + 1 < PATH_CHARACTERS) buffer[used++] = text[index++];
    buffer[used] = 0;
}
static BOOL IsNamed(const WCHAR *word)                          /* on the command line */
{
    const WCHAR *line = GetCommandLineW();
    DWORD length = WideLength(word), at;
    for (at = 1; line[at] != 0; at++)
        if (line[at - 1] == ' ' && StartsWith(line + at, word) && (line[at + length] == ' ' || line[at + length] == 0)) return TRUE;
    return FALSE;
}
static DWORD NumberAtEnd(DWORD otherwise)
{
    const WCHAR *line = GetCommandLineW();
    DWORD end = WideLength(line), start, value = 0;
    while (end != 0 && line[end - 1] == ' ') end--;
    for (start = end; start != 0 && line[start - 1] >= '0' && line[start - 1] <= '9'; start--) continue;
    if (start == end) return otherwise;
    for (; start < end; start++) value = value * 10 + (line[start] - '0');
    return value;
}
static DWORD Random(DWORD *seed, DWORD below)                   /* each thread has its own seed */
{
    *seed = *seed * 1103515245UL + 12345UL;
    return ((*seed >> 16) & 0x7FFF) % below;
}

/* A value of the key Windows keeps the levels in; `missing` when it is not there. */
static DWORD StoredValue(const WCHAR *name, DWORD missing)
{
    DWORD value = missing, type = 0, length = sizeof(value);
    HANDLE key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, BACKLIGHT_KEY, 0, KEY_READ_, &key) != 0) return missing;
    if (RegQueryValueExW(key, name, NULL, &type, (BYTE *)&value, &length) != 0 || type != REG_DWORD_) value = missing;
    RegCloseKey(key);
    return value;
}
#define NOT_STORED              0xFFFFFFFFUL
#define STORED_MAINS            L"ACBacklightLevel"
#define STORED_BATTERY          L"DCBacklightLevel"
#define STORED_USED             L"NewAPISupported"

/*---------------------------------------------------------------------------
  The device, and the panel through the probe.
---------------------------------------------------------------------------*/
static HANDLE g_lcd = INVALID_HANDLE_VALUE, g_probe = INVALID_HANDLE_VALUE;

static HANDLE OpenLcd(DWORD access) { return CreateFileW(L"\\\\.\\LCD", access, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL); }

static BOOL QueryLevels(HANDLE lcd, BYTE *levels, DWORD capacity, DWORD *count)
{
    *count = 0;
    SetLastError(0);
    return DeviceIoControl(lcd, IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS_, NULL, 0, levels, capacity, count, NULL);
}
static BOOL QueryBrightness(HANDLE lcd, BRIGHTNESS *brightness, DWORD capacity, DWORD *returned)
{
    memset(brightness, 0, sizeof(*brightness));
    *returned = 0;
    SetLastError(0);
    return DeviceIoControl(lcd, IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS_, NULL, 0, brightness, capacity, returned, NULL);
}
static BOOL SetBrightness(HANDLE lcd, BYTE policy, BYTE onMains, BYTE onBattery)
{
    BRIGHTNESS brightness = { policy, onMains, onBattery };
    DWORD returned = 0;
    SetLastError(0);
    return DeviceIoControl(lcd, IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS_, &brightness, sizeof(brightness), NULL, 0, &returned, NULL);
}

static BOOL CallPanel(DWORD method, BOOL hasArgument, DWORD argument, DWORD *value)
{
    PANEL_CALL call = { method, (DWORD)hasArgument, argument };
    DWORD returned = 0;
    *value = 0;
    return DeviceIoControl(g_probe, IOCTL_PANEL_CALL_METHOD, &call, sizeof(call), value, sizeof(*value), &returned, NULL);
}
static DWORD PanelLevel(void)  { DWORD value; return CallPanel(PANEL_METHOD_LEVEL, FALSE, 0, &value) ? value : 0xFFFF; }
static DWORD PanelCount(void)  { DWORD value; return CallPanel(PANEL_METHOD_COUNT, FALSE, 0, &value) ? value : 0xFFFF; }
static BOOL  SetPower(BOOL isOnMains) { DWORD value; return CallPanel(PANEL_METHOD_POWER, TRUE, isOnMains != FALSE, &value); }
/* The level set behind the system's back, as a key of the notebook does it. */
static BOOL  SetPanelLevel(DWORD level) { DWORD value; return CallPanel(PANEL_METHOD_SET_LEVEL, TRUE, level, &value); }
static BOOL  TurnPanel(DWORD powerState)
{
    DWORD returned;
    return DeviceIoControl(g_probe, IOCTL_PANEL_SET_POWER, &powerState, sizeof(powerState), NULL, 0, &returned, NULL);
}

/* The panel's level once it is `expected`, or what it is after ten seconds. */
static DWORD PanelLevelInTime(DWORD expected)
{
    DWORD start = GetTickCount(), level;
    while ((level = PanelLevel()) != expected && GetTickCount() - start < 10000) Sleep(SETTLE_STEP_MS);
    return level;
}
static BYTE PolicyInTime(BYTE expected)
{
    DWORD start = GetTickCount(), returned;
    BRIGHTNESS now;
    while ((!QueryBrightness(g_lcd, &now, sizeof(now), &returned) || now.Policy != expected) && GetTickCount() - start < 10000)
        Sleep(SETTLE_STEP_MS);
    return now.Policy;
}
static BYTE LineStatus(void) { TEST_POWER_STATUS status; return GetSystemPowerStatus(&status) ? status.ACLineStatus : 255; }

static void CheckBrightness(const char *policyCheck, const char *mainsCheck, const char *batteryCheck, BYTE policy, BYTE onMains,
                            BYTE onBattery)
{
    BRIGHTNESS now;
    DWORD returned;
    BOOL answered = QueryBrightness(g_lcd, &now, sizeof(now), &returned);
    Check(answered && returned == sizeof(now) && now.Policy == policy, policyCheck, now.Policy);
    Equal(mainsCheck, now.OnMains, onMains);
    Equal(batteryCheck, now.OnBattery, onBattery);
}

static BOOL OpenBoth(void)
{
    g_lcd = OpenLcd(GENERIC_READ_ | GENERIC_WRITE_);
    if (!Check(g_lcd != INVALID_HANDLE_VALUE, "lcd-opens", GetLastError())) return FALSE;
    g_probe = CreateFileW(L"\\\\.\\XpPanelProbe", GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    if (!Check(g_probe != INVALID_HANDLE_VALUE, "probe-opens", GetLastError())) return FALSE;
    return Check(PanelLevel() <= 100, "the-panel-is-there", PanelLevel());
}

/*---------------------------------------------------------------------------
  What must not work. Windows XP ends such a request as if it had succeeded,
  with nothing returned.
---------------------------------------------------------------------------*/
static void CheckRefused(const char *check, BOOL answered, DWORD returned, DWORD error)
{
    DWORD last = GetLastError();
    if (g_isWindowsXp) Check(returned == 0, check, last);
    else Check(!answered && last == error, check, last);
}

static void CheckRefusals(void)
{
    BYTE levels[LEVELS_BYTES];
    BRIGHTNESS brightness = { POLICY_BOTH, 90, 90 };
    DWORD returned, level = PanelLevel();
    HANDLE readOnly;
    BOOL answered;

    g_section = "refused/";
    answered = QueryLevels(g_lcd, levels, LEVELS_BYTES - 1, &returned);
    CheckRefused("levels-into-too-little", answered, returned, ERROR_INSUFFICIENT_BUFFER_);
    answered = QueryBrightness(g_lcd, &brightness, sizeof(brightness) - 1, &returned);
    CheckRefused("brightness-into-too-little", answered, returned, ERROR_INSUFFICIENT_BUFFER_);
    brightness.Policy = POLICY_BOTH;
    brightness.OnMains = brightness.OnBattery = 90;
    returned = 0;
    SetLastError(0);
    answered = DeviceIoControl(g_lcd, IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS_, &brightness, sizeof(brightness) - 1, NULL, 0, &returned, NULL);
    CheckRefused("set-with-too-little", answered, returned, ERROR_INSUFFICIENT_BUFFER_);
    Equal("nothing-was-set", PanelLevel(), level);
    answered = DeviceIoControl(g_lcd, UNKNOWN_CODE, NULL, 0, levels, sizeof(levels), &returned, NULL);
    Check(!answered && GetLastError() == ERROR_ACCESS_DENIED_, "unknown-code", GetLastError());
    readOnly = OpenLcd(GENERIC_READ_);
    Check(readOnly != INVALID_HANDLE_VALUE && QueryLevels(readOnly, levels, sizeof(levels), &returned) && returned == PANEL_LEVELS,
          "open-for-reading-is-enough", returned);
    if (readOnly != INVALID_HANDLE_VALUE) CloseHandle(readOnly);
}

/*---------------------------------------------------------------------------
  The first question, the levels, the registry.
---------------------------------------------------------------------------*/
static void CheckLevels(void)
{
    BYTE levels[LEVELS_BYTES];
    DWORD count, index, wrong = 0, used = StoredValue(STORED_USED, NOT_STORED), start = PanelLevel();
    BOOL isFirstQuestion = used == NOT_STORED;

    g_section = "levels/";
    Info("asked-for-in-an-earlier-run", !isFirstQuestion);
    memset(levels, 0xEE, sizeof(levels));
    if (!Check(QueryLevels(g_lcd, levels, sizeof(levels), &count), "asked-for", GetLastError())) return;
    Equal("count", count, PANEL_LEVELS);
    for (index = 0; index < PANEL_LEVELS; index++) if (levels[index] != PANEL_LEVEL(index)) wrong++;
    Equal("each-one", wrong, 0);
    Equal("registry-says-they-are-used", StoredValue(STORED_USED, NOT_STORED), 1);
    if (isFirstQuestion) {
        Equal("registry-has-recommendation-for-mains", StoredValue(STORED_MAINS, NOT_STORED), PANEL_LEVEL_ON_MAINS);
        Equal("registry-has-recommendation-for-battery", StoredValue(STORED_BATTERY, NOT_STORED), PANEL_LEVEL_ON_BATTERY);
        CheckBrightness("policy-is-mains", "recommendation-for-mains", "recommendation-for-battery", POLICY_MAINS, PANEL_LEVEL_ON_MAINS,
                        PANEL_LEVEL_ON_BATTERY);
        Equal("a-question-sets-nothing", PanelLevel(), start);
    }
}

static void CheckSetting(void)
{
    DWORD count;

    g_section = "set/";
    count = PanelCount();
    Check(SetBrightness(g_lcd, POLICY_BOTH, 60, 30), "both", GetLastError());
    Equal("panel-has-the-one-for-mains", PanelLevel(), 60);
    Equal("panel-was-set-once", PanelCount() - count, 1);
    CheckBrightness("both/policy", "both/mains", "both/battery", POLICY_MAINS, 60, 30);
    Equal("both/registry-mains", StoredValue(STORED_MAINS, NOT_STORED), 60);
    Equal("both/registry-battery", StoredValue(STORED_BATTERY, NOT_STORED), 30);

    Check(SetBrightness(g_lcd, POLICY_MAINS, 70, 99), "mains-only", GetLastError());
    Equal("mains-only/panel", PanelLevel(), 70);
    CheckBrightness("mains-only/policy", "mains-only/mains", "mains-only/battery", POLICY_MAINS, 70, 30);

    count = PanelCount();
    Check(SetBrightness(g_lcd, POLICY_BATTERY, 99, 20), "battery-only", GetLastError());
    Equal("battery-only/panel-stays", PanelLevel(), 70);
    Equal("battery-only/panel-not-set", PanelCount() - count, 0);
    CheckBrightness("battery-only/policy", "battery-only/mains", "battery-only/battery", POLICY_MAINS, 70, 20);
    Equal("battery-only/registry-mains", StoredValue(STORED_MAINS, NOT_STORED), 70);
    Equal("battery-only/registry-battery", StoredValue(STORED_BATTERY, NOT_STORED), 20);

    Check(SetBrightness(g_lcd, 0, 99, 99), "neither", GetLastError());
    CheckBrightness("neither/policy", "neither/mains", "neither/battery", POLICY_MAINS, 70, 20);
    Equal("neither/panel-stays", PanelLevel(), 70);
}

/*---------------------------------------------------------------------------
  The power.
---------------------------------------------------------------------------*/
static void CheckPower(void)
{
    DWORD change;

    g_section = "power/";
    Equal("on-mains-at-first", LineStatus(), 1);
    if (!Check(SetPower(FALSE), "to-battery", GetLastError())) return;
    Equal("battery/panel", PanelLevelInTime(20), 20);
    Equal("battery/policy", PolicyInTime(POLICY_BATTERY), POLICY_BATTERY);
    Equal("battery/system-knows", LineStatus(), 0);
    Check(SetBrightness(g_lcd, POLICY_MAINS, 90, 0), "battery/set-for-mains", GetLastError());
    Equal("battery/panel-stays", PanelLevel(), 20);
    Check(SetBrightness(g_lcd, POLICY_BATTERY, 0, 10), "battery/set-for-battery", GetLastError());
    Equal("battery/panel-follows", PanelLevel(), 10);

    Check(SetPower(TRUE), "to-mains", GetLastError());
    Equal("mains/panel", PanelLevelInTime(90), 90);
    Equal("mains/policy", PolicyInTime(POLICY_MAINS), POLICY_MAINS);
    CheckBrightness("mains/policy-again", "mains/mains", "mains/battery", POLICY_MAINS, 90, 10);

    for (change = 0; change < 20; change++) SetPower(change % 2 != 0);          /* the last one: to mains power */
    Equal("many-changes/panel", PanelLevelInTime(90), 90);
    Equal("many-changes/policy", PolicyInTime(POLICY_MAINS), POLICY_MAINS);
    Sleep(1500);
    Equal("many-changes/it-stays", PanelLevel(), 90);
}

/* The panel's device turned off and on, and its adapter stopped and started:
   each time the panel gets its level again. */
static void CheckTurnedOffAndOn(void)
{
    g_section = "off-and-on/";
    if (!Check(TurnPanel(PANEL_TURNED_OFF), "off", GetLastError())) return;
    SetPanelLevel(PANEL_LEVEL_OF_FIRMWARE);
    Check(TurnPanel(PANEL_TURNED_ON), "on", GetLastError());
    Equal("panel-has-its-level-again", PanelLevelInTime(90), 90);
}

/*---------------------------------------------------------------------------
  The adapter.
---------------------------------------------------------------------------*/
static HANDLE            g_deviceSet = INVALID_HANDLE_VALUE;
static TEST_DEVINFO_DATA g_adapter;

static BOOL FindAdapter(void)
{
    static WCHAR hardwareIds[400];
    DWORD index;

    g_deviceSet = SetupDiGetClassDevsW(NULL, L"PCI", NULL, DIGCF_PRESENT_ | DIGCF_ALLCLASSES_);
    if (g_deviceSet == INVALID_HANDLE_VALUE) return FALSE;
    for (index = 0; ; index++) {
        g_adapter.Size = sizeof(g_adapter);
        if (!SetupDiEnumDeviceInfo(g_deviceSet, index, &g_adapter)) return FALSE;
        memset(hardwareIds, 0, sizeof(hardwareIds));
        if (SetupDiGetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_HARDWAREID_, NULL, (BYTE *)hardwareIds,
                                              sizeof(hardwareIds) - sizeof(WCHAR), NULL) && Contains(hardwareIds, HARDWARE_ID_PART))
            return TRUE;
    }
}

static BOOL IsAdapterStarted(DWORD *problem)
{
    DWORD status = 0;
    *problem = 0;
    if (CM_Get_DevNode_Status(&status, problem, g_adapter.DevInst, 0) != 0) return FALSE;
    return (status & DN_STARTED_) != 0;
}

static BOOL AdapterBecomes(BOOL isStarted)
{
    DWORD start = GetTickCount(), problem;
    while (IsAdapterStarted(&problem) != isStarted) {
        if (GetTickCount() - start >= SETTLE_TIMEOUT_MS) return FALSE;
        Sleep(SETTLE_STEP_MS);
    }
    return TRUE;
}

/* The adapter disabled or enabled, as the Device Manager does it; FALSE also
   when the system wants to be restarted for it. */
static BOOL SwitchAdapter(BOOL enable, DWORD *needsRestart)
{
    TEST_PROPERTY_CHANGE change = { 2 * sizeof(DWORD), DIF_PROPERTYCHANGE_, enable ? DICS_ENABLE_ : DICS_DISABLE_, DICS_FLAG_GLOBAL_, 0 };
    static TEST_INSTALL_PARAMETERS parameters;
    *needsRestart = 0;
    if (!SetupDiSetClassInstallParamsW(g_deviceSet, &g_adapter, &change, sizeof(change)) ||
        !SetupDiCallClassInstaller(DIF_PROPERTYCHANGE_, g_deviceSet, &g_adapter)) return FALSE;
    memset(&parameters, 0, sizeof(parameters));
    parameters.Size = sizeof(parameters);
    if (SetupDiGetDeviceInstallParamsW(g_deviceSet, &g_adapter, &parameters)) *needsRestart = parameters.Flags & (DI_NEEDREBOOT_ | DI_NEEDRESTART_);
    return *needsRestart == 0;
}

static void CheckAdapterStoppedAndStarted(void)
{
    BYTE levels[LEVELS_BYTES];
    BRIGHTNESS brightness;
    DWORD needsRestart, returned, problem;
    HANDLE lcd;
    BOOL answered;

    g_section = "adapter/";
    if (!Check(FindAdapter() && IsAdapterStarted(&problem), "found", GetLastError())) return;
    SetPanelLevel(PANEL_LEVEL_OF_FIRMWARE);
    if (!SwitchAdapter(FALSE, &needsRestart)) {
        Info("cannot-be-stopped-while-windows-runs", needsRestart);
        if (needsRestart != 0) SwitchAdapter(TRUE, &needsRestart);
        return;
    }
    if (Check(AdapterBecomes(FALSE), "stopped", 0)) {
        lcd = g_isWindowsXp ? g_lcd : OpenLcd(GENERIC_READ_ | GENERIC_WRITE_);
        answered = QueryLevels(lcd, levels, sizeof(levels), &returned);
        Info("stopped/levels-asked-for", GetLastError());
        Check((answered || g_isWindowsXp) && returned == 0, "stopped/no-levels", returned);
        if (!g_isWindowsXp) {
            answered = QueryBrightness(lcd, &brightness, sizeof(brightness), &returned);
            CheckRefused("stopped/no-brightness", answered, returned, ERROR_INVALID_PARAMETER_);
            answered = SetBrightness(lcd, POLICY_BOTH, 50, 50);
            CheckRefused("stopped/nothing-to-set", answered, 0, ERROR_INVALID_PARAMETER_);
            CloseHandle(lcd);
        }
    }
    CloseHandle(g_lcd);                                     /* on Windows XP it is the panel's own device */
    Check(SwitchAdapter(TRUE, &needsRestart), "started-again", needsRestart);
    if (!Check(AdapterBecomes(TRUE), "is-started", 0)) return;
    Equal("started/panel-has-its-level-again", PanelLevelInTime(90), 90);
    g_lcd = OpenLcd(GENERIC_READ_ | GENERIC_WRITE_);
    CheckBrightness("started/policy", "started/mains", "started/battery", POLICY_MAINS, 90, 10);
}

/*---------------------------------------------------------------------------
  Everything at once.
---------------------------------------------------------------------------*/
#define PROGRAM_THREADS         6
static volatile LONG g_stopStress, g_questions, g_settings, g_powerChanges, g_turns, g_wrongAnswers;

static DWORD WINAPI UseThePanel(PVOID parameter)
{
    DWORD seed = (DWORD)(ULONG_PTR)parameter * 7919 + 17, count, returned, index;
    BYTE levels[LEVELS_BYTES];
    BRIGHTNESS now;
    HANDLE lcd = OpenLcd(GENERIC_READ_ | GENERIC_WRITE_);
    while (!g_stopStress) {
        switch (Random(&seed, 4)) {
        case 0:
            if (!QueryLevels(lcd, levels, sizeof(levels), &count) || count != PANEL_LEVELS) InterlockedIncrement(&g_wrongAnswers);
            else for (index = 0; index < count; index++) if (levels[index] != PANEL_LEVEL(index)) InterlockedIncrement(&g_wrongAnswers);
            InterlockedIncrement(&g_questions);
            break;
        case 1:
            if (!QueryBrightness(lcd, &now, sizeof(now), &returned) || returned != sizeof(now) || now.OnMains % 10 != 0 ||
                now.OnBattery % 10 != 0 || now.OnMains > 100 || now.OnBattery > 100 || (now.Policy != POLICY_MAINS && now.Policy != POLICY_BATTERY))
                InterlockedIncrement(&g_wrongAnswers);
            InterlockedIncrement(&g_questions);
            break;
        case 2:
            if (!SetBrightness(lcd, (BYTE)Random(&seed, 4), (BYTE)PANEL_LEVEL(Random(&seed, PANEL_LEVELS)),
                               (BYTE)PANEL_LEVEL(Random(&seed, PANEL_LEVELS)))) InterlockedIncrement(&g_wrongAnswers);
            InterlockedIncrement(&g_settings);
            break;
        default:
            CloseHandle(lcd);
            lcd = OpenLcd(GENERIC_READ_ | GENERIC_WRITE_);
            if (lcd == INVALID_HANDLE_VALUE) InterlockedIncrement(&g_wrongAnswers);
            break;
        }
    }
    CloseHandle(lcd);
    return 0;
}

static DWORD WINAPI ChangeThePower(PVOID parameter)
{
    DWORD seed = 4711;
    (void)parameter;
    while (!g_stopStress) {
        if (!SetPower((BOOL)Random(&seed, 2))) InterlockedIncrement(&g_wrongAnswers);
        InterlockedIncrement(&g_powerChanges);
        Sleep(Random(&seed, 40));
    }
    return 0;
}

static DWORD WINAPI TurnThePanel(PVOID parameter)
{
    DWORD seed = 815;
    (void)parameter;
    while (!g_stopStress) {
        if (!TurnPanel(PANEL_TURNED_OFF) || !TurnPanel(PANEL_TURNED_ON)) InterlockedIncrement(&g_wrongAnswers);
        InterlockedIncrement(&g_turns);
        Sleep(Random(&seed, 60));
    }
    return 0;
}

static void CheckStress(DWORD seconds)
{
    HANDLE threads[PROGRAM_THREADS + 2];
    DWORD index, count;
    BYTE levels[LEVELS_BYTES];

    g_section = "stress/";
    QueryLevels(g_lcd, levels, sizeof(levels), &count);         /* Windows XP wants to be asked first */
    for (index = 0; index < PROGRAM_THREADS; index++) threads[index] = CreateThread(NULL, 0, UseThePanel, (PVOID)(ULONG_PTR)(index + 1), 0, NULL);
    threads[index++] = CreateThread(NULL, 0, ChangeThePower, NULL, 0, NULL);
    threads[index++] = CreateThread(NULL, 0, TurnThePanel, NULL, 0, NULL);
    Sleep(seconds * 1000);
    g_stopStress = TRUE;
    for (index = 0; index < PROGRAM_THREADS + 2; index++) {
        if (WaitForSingleObject(threads[index], 60000) != WAIT_OBJECT_0_) Check(FALSE, "a-thread-ends", index);
        CloseHandle(threads[index]);
    }
    Info("questions", (DWORD)g_questions);
    Info("settings", (DWORD)g_settings);
    Info("power-changes", (DWORD)g_powerChanges);
    Info("panel-turned-off-and-on", (DWORD)g_turns);
    Equal("every-answer-was-right", (DWORD)g_wrongAnswers, 0);
    SetPower(TRUE);
    PolicyInTime(POLICY_MAINS);
    Check(SetBrightness(g_lcd, POLICY_BOTH, 80, 40), "afterwards/set", GetLastError());
    Sleep(1000);
    Equal("afterwards/panel", PanelLevel(), 80);
    SetPower(FALSE);
    Equal("afterwards/battery", PanelLevelInTime(40), 40);
    SetPower(TRUE);
    Equal("afterwards/mains", PanelLevelInTime(80), 80);
}

/*---------------------------------------------------------------------------
  Without a panel; after a restart.
---------------------------------------------------------------------------*/
static void CheckWithoutPanel(void)
{
    BYTE levels[LEVELS_BYTES];
    BRIGHTNESS brightness;
    DWORD returned, storedBefore = StoredValue(STORED_USED, NOT_STORED);
    BOOL answered;

    g_section = "no-panel/";
    g_lcd = OpenLcd(GENERIC_READ_ | GENERIC_WRITE_);
    if (!Check(g_lcd != INVALID_HANDLE_VALUE, "lcd-opens", GetLastError())) return;
    Check(QueryLevels(g_lcd, levels, sizeof(levels), &returned) && returned == 0, "no-levels", returned);
    answered = QueryBrightness(g_lcd, &brightness, sizeof(brightness), &returned);
    if (g_isWindowsXp) {                                    /* which has stored "0" for both levels just now */
        Info("brightness-asked-for", answered);
        return;
    }
    CheckRefused("no-brightness", answered, returned, ERROR_INVALID_PARAMETER_);
    answered = SetBrightness(g_lcd, POLICY_BOTH, 50, 50);
    CheckRefused("nothing-to-set", answered, 0, ERROR_INVALID_PARAMETER_);
    Equal("registry-untouched", StoredValue(STORED_USED, NOT_STORED), storedBefore);
}

static void CheckAfterRestart(void)
{
    BOOL isOnMains = LineStatus() != 0;
    DWORD stored = StoredValue(isOnMains ? STORED_MAINS : STORED_BATTERY, NOT_STORED);
    g_section = "restarted/";
    Info("on-mains", (DWORD)isOnMains);
    if (!OpenBoth()) return;
    Check(PanelCount() != 0, "panel-was-set-at-the-start", PanelCount());
    Equal("panel-has-the-level-kept", PanelLevelInTime(stored), stored);
    CheckBrightness("policy", "mains", "battery", isOnMains ? POLICY_MAINS : POLICY_BATTERY, (BYTE)StoredValue(STORED_MAINS, 0),
                    (BYTE)StoredValue(STORED_BATTERY, 0));
}

/* No program has used the codes yet. Windows XP sets the panel to the maker's
   recommendation when the power changes, and ends a request to set a level as
   if it had been done, because nobody has asked for the levels before. */
static void CheckFirstUse(void)
{
    BRIGHTNESS brightness;
    DWORD returned, count;
    BYTE levels[LEVELS_BYTES];

    g_section = "first/";
    if (!OpenBoth() || !Equal("nothing-is-stored", StoredValue(STORED_USED, NOT_STORED), NOT_STORED)) return;
    Equal("the-panel-is-the-firmwares", PanelLevel(), PANEL_LEVEL_OF_FIRMWARE);
    SetPower(FALSE);
    Sleep(3000);
    Equal("after-a-change-of-the-power", PanelLevel(), g_isWindowsXp ? PANEL_LEVEL_ON_BATTERY : PANEL_LEVEL_OF_FIRMWARE);
    SetPower(TRUE);
    Sleep(3000);
    Equal("and-back", PanelLevel(), g_isWindowsXp ? PANEL_LEVEL_ON_MAINS : PANEL_LEVEL_OF_FIRMWARE);

    QueryBrightness(g_lcd, &brightness, sizeof(brightness), &returned);
    Equal("brightness-before-the-levels", returned, g_isWindowsXp ? 0 : sizeof(brightness));
    if (!g_isWindowsXp)
        CheckBrightness("policy", "recommendation-for-mains", "recommendation-for-battery", POLICY_MAINS, PANEL_LEVEL_ON_MAINS,
                        PANEL_LEVEL_ON_BATTERY);
    count = PanelCount();
    Check(SetBrightness(g_lcd, POLICY_MAINS, 50, 99), "set-before-the-levels", GetLastError());
    Equal("set/panel", PanelLevel(), g_isWindowsXp ? PANEL_LEVEL_ON_MAINS : 50);
    Equal("set/how-often", PanelCount() - count, g_isWindowsXp ? 0 : 1);
    Equal("set/registry-mains", StoredValue(STORED_MAINS, NOT_STORED), g_isWindowsXp ? NOT_STORED : 50);
    Equal("set/registry-battery", StoredValue(STORED_BATTERY, NOT_STORED), NOT_STORED);
    Check(QueryLevels(g_lcd, levels, sizeof(levels), &count) && count == PANEL_LEVELS, "then-the-levels", count);
    Equal("levels/registry-mains", StoredValue(STORED_MAINS, NOT_STORED), g_isWindowsXp ? PANEL_LEVEL_ON_MAINS : 50);
    Equal("levels/registry-battery", StoredValue(STORED_BATTERY, NOT_STORED), PANEL_LEVEL_ON_BATTERY);
    CheckBrightness("levels/policy", "levels/mains", "levels/battery", POLICY_MAINS, g_isWindowsXp ? PANEL_LEVEL_ON_MAINS : 50,
                    PANEL_LEVEL_ON_BATTERY);
}

/*---------------------------------------------------------------------------
  Installing and removing the drivers.
---------------------------------------------------------------------------*/
static void SystemDriverPath(WCHAR *path, const WCHAR *file)
{
    path[0] = 0;
    GetSystemDirectoryW(path, PATH_CHARACTERS);
    AppendWide(path, L"\\drivers\\");
    AppendWide(path, file);
}

static BOOL InstallService(const WCHAR *name, const WCHAR *file, const WCHAR *group)
{
    static WCHAR source[PATH_CHARACTERS], target[PATH_CHARACTERS], image[PATH_CHARACTERS];
    DWORD length = GetModuleFileNameW(NULL, source, PATH_CHARACTERS);
    HANDLE manager, service;

    while (length != 0 && source[length - 1] != '\\') length--;     /* from this program's directory */
    source[length] = 0;
    AppendWide(source, file);
    SystemDriverPath(target, file);
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);
    if (!Check(CopyFileW(source, target, FALSE), "driver-copied", GetLastError())) return FALSE;
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);             /* read-only when it came from a CD */
    image[0] = 0;
    AppendWide(image, L"System32\\drivers\\");
    AppendWide(image, file);
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    service = CreateServiceW(manager, name, name, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_, SERVICE_DEMAND_START_,
                             SERVICE_ERROR_IGNORE_, image, group, NULL, NULL, NULL, NULL);
    if (service == NULL && GetLastError() == ERROR_SERVICE_EXISTS_) service = OpenServiceW(manager, name, SERVICE_ALL_ACCESS_);
    Check(service != NULL, "service-created", GetLastError());
    if (service != NULL) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return service != NULL;
}

static BOOL StartProbe(void)
{
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service = OpenServiceW(manager, PANEL_PROBE_SERVICE, SERVICE_ALL_ACCESS_);
    BOOL started = service != NULL && (StartServiceW(service, 0, NULL) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING_);
    DWORD error = GetLastError();
    if (service != NULL) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    SetLastError(error);
    return started;
}

static BOOL SetProperty(DWORD property, const void *data, DWORD bytes)
{
    return SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, property, (const BYTE *)data, bytes);
}

static void Install(void)
{
    static const WCHAR adapterName[] = ADAPTER_NAME, serviceName[] = PANEL_DISPLAY_SERVICE, classGuid[] = DISPLAY_CLASS_GUID;
    WCHAR driver[100];
    HANDLE driverKey;
    DWORD zero = 0, problem;

    g_section = "install/";
    if (!InstallService(PANEL_PROBE_SERVICE, PROBE_FILE, NULL) || !InstallService(PANEL_DISPLAY_SERVICE, DISPLAY_FILE, L"Video")) return;
    if (!Check(FindAdapter(), "adapter-found", GetLastError())) return;
    if (!Check(SetProperty(SPDRP_CLASSGUID_, classGuid, sizeof(classGuid)) && SetProperty(SPDRP_DEVICEDESC_, adapterName, sizeof(adapterName)),
               "adapter-is-a-display", GetLastError())) return;
    if (!SetupDiGetDeviceRegistryPropertyW(g_deviceSet, &g_adapter, SPDRP_DRIVER_, NULL, (BYTE *)driver, sizeof(driver), NULL)) {
        driverKey = SetupDiCreateDevRegKeyW(g_deviceSet, &g_adapter, DICS_FLAG_GLOBAL_, 0, DIREG_DRV_, NULL, NULL);
        if (!Check(driverKey != INVALID_HANDLE_VALUE, "driver-key", GetLastError())) return;
        RegSetValueExW(driverKey, L"DriverDesc", 0, REG_SZ_, (const BYTE *)adapterName, sizeof(adapterName));
        RegCloseKey(driverKey);
    }
    if (!Check(SetProperty(SPDRP_SERVICE_, serviceName, sizeof(serviceName)) && SetProperty(SPDRP_CONFIGFLAGS_, &zero, sizeof(zero)),
               "adapter-has-the-driver", GetLastError())) return;
    CM_Setup_DevNode(g_adapter.DevInst, CM_SETUP_DEVNODE_READY_);
    AdapterBecomes(TRUE);
    Check(IsAdapterStarted(&problem), "adapter-started", problem);
    Check(StartProbe(), "probe-started", GetLastError());
}

static void Remove(void)
{
    static const WCHAR *const services[] = { PANEL_PROBE_SERVICE, PANEL_DISPLAY_SERVICE }, *const files[] = { PROBE_FILE, DISPLAY_FILE };
    static WCHAR path[PATH_CHARACTERS];
    DWORD flags = CONFIGFLAG_FAILEDINSTALL_, index;
    TEST_SERVICE_STATUS status;
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service;

    g_section = "remove/";
    if (FindAdapter()) {
        SetProperty(SPDRP_SERVICE_, NULL, 0);
        SetProperty(SPDRP_CONFIGFLAGS_, &flags, sizeof(flags));
    }
    for (index = 0; index < 2; index++) {
        service = OpenServiceW(manager, services[index], SERVICE_ALL_ACCESS_);
        if (index == 0) ControlService(service, SERVICE_CONTROL_STOP_, &status);
        Check(service != NULL && DeleteService(service), "service-deleted", GetLastError());
        if (service != NULL) CloseServiceHandle(service);
        SystemDriverPath(path, files[index]);
        if (!DeleteFileW(path)) MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);
    }
    CloseServiceHandle(manager);
}

void __stdcall start(void)
{
    char line[LINE_CAPACITY];
    DWORD length = 0;

    g_isWindowsXp = *SYSTEM_MINOR_VERSION != 0;
    Info("system-is-windows-xp", (DWORD)g_isWindowsXp);
    if (IsNamed(L"install")) Install();
    else if (IsNamed(L"remove")) Remove();
    else if (IsNamed(L"none")) CheckWithoutPanel();
    else if (IsNamed(L"forget")) Check(RegDeleteKeyW(HKEY_LOCAL_MACHINE_, BACKLIGHT_KEY) == 0, "levels-forgotten", 0);
    else {
        Check(StartProbe(), "probe-runs", GetLastError());
        if (IsNamed(L"restarted")) CheckAfterRestart();
        else if (IsNamed(L"first")) CheckFirstUse();
        else if (OpenBoth()) {
            if (IsNamed(L"stress")) CheckStress(NumberAtEnd(60));
            else {
                CheckLevels();
                CheckRefusals();
                CheckSetting();
                CheckPower();
                CheckTurnedOffAndOn();
                CheckAdapterStoppedAndStarted();
            }
        }
    }
    Append(line, &length, "XPPANEL: RESULT pass=");
    AppendNumber(line, &length, (DWORD)g_passed);
    Append(line, &length, " fail=");
    AppendNumber(line, &length, (DWORD)g_failed);
    Append(line, &length, "\r\n");
    WriteLine(line, length);
    ExitProcess((UINT)g_failed);
}
