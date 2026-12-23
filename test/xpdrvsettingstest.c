/*===========================================================================
  xpdrvsettingstest.c -- XPDRVST.EXE: on-target test of the settings ExNtos.sys
                         writes for a vendor's driver built for Windows XP
                         before its DriverEntry runs
                         (modules/exntos/exntos_drivercompat.c).

  WHY
  ---
  Kaspersky Anti-Virus 2019's klif reads two switches of its own from its
  service's Parameters key: SkipOsVersionChecks (without it klif blocks
  itself on Windows 2000) and SysPatch (its installer writes 1; with it, klif
  refuses its system service interceptions on Windows 2000 and fails its
  start in a way that corrupts the nonpaged pool). ExNtos.sys writes the
  values Kaspersky's code accepts on Windows 2000 when the image is mapped,
  before DriverEntry reads them. This test proves that path with ExWrapper's
  own probe driver, which ExNtos.sys's table names the same way.

  WHAT
  ----
  XPDRVSP.SYS (test/xpdrvsettingstest_driver.c, next to this program; its
  version resource names it XpDrvSettingsProbe of Win2000DevCommunity) is
  copied into the system's drivers folder and registered as the demand-start
  kernel driver service "XpDrvSettingsProbe"; its Parameters key is given the
  values an installer meant for Windows XP would write -- ProbeSwitchOn 0,
  ProbeSwitchOff 1 -- and Unrelated 7. Then it is started:
    drvset-start             StartService succeeds;
    drvset-seen-on           DriverEntry found ProbeSwitchOn = 1 (SeenOn):
                             written before it ran;
    drvset-seen-off          DriverEntry found ProbeSwitchOff = 0 (SeenOff);
    drvset-param-on          the Parameters key holds ProbeSwitchOn = 1;
    drvset-param-off         ... and ProbeSwitchOff = 0;
    drvset-absent-unwritten  ProbeSwitchAbsent -- in the table, but a name
                             the image does not contain -- was not written;
    drvset-unrelated-kept    Unrelated is still 7;
    drvset-recorded          ExNtos's DriverSettings lists
                             "XpDrvSettingsProbe\ProbeSwitchOn=1" (the test
                             then takes its own strings out again).
  On a system without ExNtos.sys (Windows XP) nothing is written and nothing
  needs to be: one INFO line, no verdicts. The service is stopped and
  deleted, the file removed. One "XPDRVST: PASS|FAIL|INFO <check> <value>"
  line per check (console and COM1) and "XPDRVST: RESULT pass=<n> fail=<m>";
  the exit code is the number of failures.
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
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *,
                                                     PDWORD);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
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
#define ERROR_SERVICE_EXISTS_       1073UL
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_            0x0001UL
#define KEY_ALL_ACCESS_             0x000F003FUL
#define REG_DWORD_                  4UL
#define REG_MULTI_SZ_               7UL
#define REG_OPTION_NON_VOLATILE_    0UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_ 0x00000004UL
#define STOP_WAIT_STEPS             50
#define STOP_WAIT_STEP_MS           100
#define VALUE_NOT_FOUND             0xFFFFFFFFUL
#define RECORD_CHARACTERS           2048
#define PATH_CHARACTERS             300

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
    Emit("XPDRVST: ");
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
  Text, paths and registry values.
---------------------------------------------------------------------------*/
static DWORD WideLength(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static void AppendWide(WCHAR *buffer, DWORD capacity, const WCHAR *text)
{
    DWORD used = WideLength(buffer), index = 0;
    while (text[index] != 0 && used + 1 < capacity) buffer[used++] = text[index++];
    buffer[used] = 0;
}

static BOOL WideEqual(const WCHAR *first, const WCHAR *second)
{
    DWORD index = 0;
    while (first[index] != 0 && first[index] == second[index]) index++;
    return first[index] == second[index];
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

static const WCHAR kServicesPath[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r',
                                       'o','l','S','e','t','\\','S','e','r','v','i','c','e','s','\\', 0 };

/* HKLM\SYSTEM\CurrentControlSet\Services\<service>[\<subkey>] */
static void ServiceKeyPath(WCHAR *path, DWORD capacity, const WCHAR *serviceName, const WCHAR *subkey)
{
    static const WCHAR kBackslash[] = { '\\', 0 };
    path[0] = 0;
    AppendWide(path, capacity, kServicesPath);
    AppendWide(path, capacity, serviceName);
    if (subkey != NULL) {
        AppendWide(path, capacity, kBackslash);
        AppendWide(path, capacity, subkey);
    }
}

static DWORD ReadDword(const WCHAR *keyPath, const WCHAR *valueName)
{
    HANDLE key;
    DWORD type = 0, value = VALUE_NOT_FOUND, size = sizeof(value);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyPath, 0, KEY_QUERY_VALUE_, &key) != 0) return VALUE_NOT_FOUND;
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)&value, &size) != 0 || type != REG_DWORD_ ||
        size != sizeof(value))
        value = VALUE_NOT_FOUND;
    RegCloseKey(key);
    return value;
}

/*---------------------------------------------------------------------------
  ExNtos's record: whether it lists a string, and the test's own strings
  taken out again.
---------------------------------------------------------------------------*/
static BOOL RecordListsAndForget(const WCHAR *serviceName, const WCHAR *expected)
{
    static const WCHAR kExNtos[] = { 'E','x','N','t','o','s', 0 };
    static const WCHAR kRecordValue[] = { 'D','r','i','v','e','r','S','e','t','t','i','n','g','s', 0 };
    static WCHAR record[RECORD_CHARACTERS], kept[RECORD_CHARACTERS];
    WCHAR keyPath[PATH_CHARACTERS];
    HANDLE key;
    DWORD type = 0, size = sizeof(record) - 2 * sizeof(WCHAR), at, used = 0, prefixLength = WideLength(serviceName);
    BOOL listed = FALSE;

    ServiceKeyPath(keyPath, PATH_CHARACTERS, kExNtos, NULL);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyPath, 0, KEY_ALL_ACCESS_, &key) != 0) return FALSE;
    if (RegQueryValueExW(key, kRecordValue, NULL, &type, (BYTE *)record, &size) == 0 && type == REG_MULTI_SZ_) {
        DWORD characters = size / sizeof(WCHAR);
        record[characters] = record[characters + 1] = 0;
        for (at = 0; at < characters && record[at] != 0; at += WideLength(record + at) + 1) {
            const WCHAR *entry = record + at;
            DWORD index;
            BOOL ours = TRUE;
            if (WideEqual(entry, expected)) listed = TRUE;
            for (index = 0; index < prefixLength; index++) if (entry[index] != serviceName[index]) ours = FALSE;
            if (ours && entry[prefixLength] == '\\') continue;      /* the test's own string: dropped */
            for (index = 0; entry[index] != 0 && used + 2 < RECORD_CHARACTERS; index++) kept[used++] = entry[index];
            kept[used++] = 0;
        }
        kept[used] = 0;
        if (used == 0) RegDeleteValueW(key, kRecordValue);
        else RegSetValueExW(key, kRecordValue, 0, REG_MULTI_SZ_, (const BYTE *)kept, (used + 1) * sizeof(WCHAR));
    }
    RegCloseKey(key);
    return listed;
}

void __stdcall start(void)
{
    static const WCHAR kService[] = { 'X','p','D','r','v','S','e','t','t','i','n','g','s','P','r','o','b','e', 0 };
    static const WCHAR kFile[] = { 'X','P','D','R','V','S','P','.','S','Y','S', 0 };
    static const WCHAR kImage[] = { 'S','y','s','t','e','m','3','2','\\','d','r','i','v','e','r','s','\\',
                                    'X','P','D','R','V','S','P','.','S','Y','S', 0 };
    static const WCHAR kExNtos[] = { 'E','x','N','t','o','s', 0 };
    static const WCHAR kParameters[] = { 'P','a','r','a','m','e','t','e','r','s', 0 };
    static const WCHAR kSwitchOn[] = { 'P','r','o','b','e','S','w','i','t','c','h','O','n', 0 };
    static const WCHAR kSwitchOff[] = { 'P','r','o','b','e','S','w','i','t','c','h','O','f','f', 0 };
    static const WCHAR kSwitchAbsent[] = { 'P','r','o','b','e','S','w','i','t','c','h','A','b','s','e','n','t', 0 };
    static const WCHAR kUnrelated[] = { 'U','n','r','e','l','a','t','e','d', 0 };
    static const WCHAR kSeenOn[] = { 'S','e','e','n','O','n', 0 };
    static const WCHAR kSeenOff[] = { 'S','e','e','n','O','f','f', 0 };
    static const WCHAR kRecorded[] = { 'X','p','D','r','v','S','e','t','t','i','n','g','s','P','r','o','b','e','\\',
                                       'P','r','o','b','e','S','w','i','t','c','h','O','n','=','1', 0 };
    static WCHAR source[PATH_CHARACTERS], target[PATH_CHARACTERS];
    WCHAR serviceKey[PATH_CHARACTERS], parametersKey[PATH_CHARACTERS], exntosKey[PATH_CHARACTERS];
    TEST_SERVICE_STATUS status;
    HANDLE manager, service, key;
    DWORD installerOn = 0, installerOff = 1, unrelated = 7, disposition, step, startError = 0;
    BOOL started = FALSE;

    ServiceKeyPath(exntosKey, PATH_CHARACTERS, kExNtos, NULL);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, exntosKey, 0, KEY_QUERY_VALUE_, &key) != 0) {
        Line("INFO", "no-exntos-nothing-to-write", 0);
        goto report;
    }
    RegCloseKey(key);

    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager == NULL) {
        Verdict(FALSE, "service-manager", GetLastError());
        goto report;
    }
    SourcePath(source, PATH_CHARACTERS, kFile);
    TargetPath(target, PATH_CHARACTERS, kFile);
    if (!CopyFileW(source, target, FALSE)) {
        Verdict(FALSE, "drvset-copy", GetLastError());
        CloseServiceHandle(manager);
        goto report;
    }
    service = CreateServiceW(manager, kService, kService, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, kImage, NULL, NULL, NULL, NULL, NULL);
    if (service == NULL && GetLastError() == ERROR_SERVICE_EXISTS_)
        service = OpenServiceW(manager, kService, SERVICE_ALL_ACCESS_);
    if (service == NULL) {
        Verdict(FALSE, "drvset-register", GetLastError());
    } else {
        /* What an installer meant for Windows XP would leave there. */
        ServiceKeyPath(serviceKey, PATH_CHARACTERS, kService, NULL);
        ServiceKeyPath(parametersKey, PATH_CHARACTERS, kService, kParameters);
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, parametersKey, 0, NULL, REG_OPTION_NON_VOLATILE_, KEY_ALL_ACCESS_,
                            NULL, &key, &disposition) == 0) {
            RegSetValueExW(key, kSwitchOn, 0, REG_DWORD_, (const BYTE *)&installerOn, sizeof(DWORD));
            RegSetValueExW(key, kSwitchOff, 0, REG_DWORD_, (const BYTE *)&installerOff, sizeof(DWORD));
            RegSetValueExW(key, kUnrelated, 0, REG_DWORD_, (const BYTE *)&unrelated, sizeof(DWORD));
            RegDeleteValueW(key, kSwitchAbsent);
            RegCloseKey(key);
        }

        started = StartServiceW(service, 0, NULL);
        if (!started) startError = GetLastError();
        Verdict(started, "drvset-start", startError);
        Verdict(ReadDword(serviceKey, kSeenOn) == 1, "drvset-seen-on", ReadDword(serviceKey, kSeenOn));
        Verdict(ReadDword(serviceKey, kSeenOff) == 0, "drvset-seen-off", ReadDword(serviceKey, kSeenOff));
        Verdict(ReadDword(parametersKey, kSwitchOn) == 1, "drvset-param-on", ReadDword(parametersKey, kSwitchOn));
        Verdict(ReadDword(parametersKey, kSwitchOff) == 0, "drvset-param-off", ReadDword(parametersKey, kSwitchOff));
        Verdict(ReadDword(parametersKey, kSwitchAbsent) == VALUE_NOT_FOUND, "drvset-absent-unwritten",
                ReadDword(parametersKey, kSwitchAbsent));
        Verdict(ReadDword(parametersKey, kUnrelated) == 7, "drvset-unrelated-kept", ReadDword(parametersKey, kUnrelated));
        Verdict(RecordListsAndForget(kService, kRecorded), "drvset-recorded", 0);

        if (started && ControlService(service, SERVICE_CONTROL_STOP_, &status)) {
            for (step = 0; step < STOP_WAIT_STEPS; step++) {
                if (QueryServiceStatus(service, &status) && status.currentState == SERVICE_STOPPED_) break;
                Sleep(STOP_WAIT_STEP_MS);
            }
        }
        DeleteService(service);
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    if (!DeleteFileW(target)) MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);

report:
    Emit("XPDRVST: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
