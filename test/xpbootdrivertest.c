/*===========================================================================
  xpbootdrivertest.c -- XPBOOTT.EXE: on-target test of boot-start drivers
                        built for Windows XP on Windows 2000 (ExNtos.sys
                        starts them once Windows XP's kernel names are there:
                        modules/exntos/exntos_bootdrivers.c), and, for the
                        reference answers, on Windows XP SP3 (whose OS loader
                        starts them itself).

  Two steps, a restart between them:
    XPBOOTT install   copies XPBOOTP.SYS (test/xpbootdrivertest_driver.c,
                      next to this program) into the system's drivers folder
                      and registers it as the boot-start kernel driver
                      service "XpBootProbe" -- with an image path relative to
                      the Windows folder, as Windows writes its own;
    XPBOOTT check     after the restart: the driver ran at boot
                      (ProbeDriverEntry), RtlGetVersion answered it
                      (ProbeVersion, INFO), its boot-driver reinitialization
                      routine was called (ProbeBootReinit), and on Windows
                      2000 ExNtos.sys lists it among the drivers it started
                      (StartedBootDrivers, INFO); then the service is deleted
                      and the file removed (at the next restart: the driver
                      stays loaded, as boot drivers do).
  One "XPBOOTT: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "XPBOOTT: RESULT pass=<n> fail=<m>"; the exit code is the number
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
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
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
#define SERVICE_BOOT_START_         0x00000000UL
#define SERVICE_ERROR_NORMAL_       0x00000001UL
#define ERROR_SERVICE_EXISTS_       1073UL
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_            0x0001UL
#define REG_DWORD_                  4UL
#define REG_MULTI_SZ_               7UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_ 0x00000004UL

static const WCHAR kServiceName[] = { 'X','p','B','o','o','t','P','r','o','b','e', 0 };
static const WCHAR kDriverFile[] = { 'X','P','B','O','O','T','P','.','S','Y','S', 0 };
/* ImagePath as Windows writes it for its own boot drivers: relative to the
   Windows folder, whatever its name and drive. */
static const WCHAR kImagePath[] = { 'S','y','s','t','e','m','3','2','\\','d','r','i','v','e','r','s','\\',
                                    'X','P','B','O','O','T','P','.','S','Y','S', 0 };
static const WCHAR kProbeKey[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r','o',
                                   'l','S','e','t','\\','S','e','r','v','i','c','e','s','\\',
                                   'X','p','B','o','o','t','P','r','o','b','e', 0 };
static const WCHAR kExNtosKey[] = { 'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r','o',
                                    'l','S','e','t','\\','S','e','r','v','i','c','e','s','\\',
                                    'E','x','N','t','o','s', 0 };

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

static void Line(const char *verdict, const char *check, DWORD value)
{
    Emit("XPBOOTT: ");
    Emit(verdict);
    Emit(" ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

static void Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Line(passed ? "PASS" : "FAIL", check, value);
}

/*---------------------------------------------------------------------------
  Paths.
---------------------------------------------------------------------------*/
static void AppendWide(WCHAR *buffer, DWORD capacity, const WCHAR *text)
{
    DWORD used = 0, index = 0;
    while (buffer[used] != 0) used++;
    while (text[index] != 0 && used + 1 < capacity) buffer[used++] = text[index++];
    buffer[used] = 0;
}

/* "<this program's folder>\XPBOOTP.SYS" */
static void DriverSourcePath(WCHAR *path, DWORD capacity)
{
    DWORD length = GetModuleFileNameW(NULL, path, capacity), slash = 0, index;
    for (index = 0; index < length; index++) if (path[index] == '\\') slash = index + 1;
    path[slash] = 0;
    AppendWide(path, capacity, kDriverFile);
}

/* "<system directory>\drivers\XPBOOTP.SYS" */
static void DriverTargetPath(WCHAR *path, DWORD capacity)
{
    static const WCHAR kDrivers[] = { '\\','d','r','i','v','e','r','s','\\', 0 };
    path[0] = 0;
    GetSystemDirectoryW(path, capacity);
    AppendWide(path, capacity, kDrivers);
    AppendWide(path, capacity, kDriverFile);
}

/*---------------------------------------------------------------------------
  The two steps.
---------------------------------------------------------------------------*/
static void Install(void)
{
    static WCHAR source[300], target[300];
    HANDLE manager, service;
    BOOL copied;
    DriverSourcePath(source, 300);
    DriverTargetPath(target, 300);
    copied = CopyFileW(source, target, FALSE);
    Verdict(copied, "driver-copied", copied ? 0 : GetLastError());
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager == NULL) { Verdict(FALSE, "service-manager", GetLastError()); return; }
    service = CreateServiceW(manager, kServiceName, kServiceName, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_BOOT_START_, SERVICE_ERROR_NORMAL_, kImagePath, NULL, NULL, NULL, NULL, NULL);
    Verdict(service != NULL || GetLastError() == ERROR_SERVICE_EXISTS_, "boot-service-created",
            service != NULL ? 0 : GetLastError());
    if (service != NULL) CloseServiceHandle(service);
    CloseServiceHandle(manager);
}

static BOOL ReadDword(const WCHAR *keyPath, const WCHAR *valueName, DWORD *value)
{
    HANDLE key;
    DWORD type = 0, size = sizeof(*value);
    BOOL read;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyPath, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    read = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)value, &size) == 0 && type == REG_DWORD_;
    RegCloseKey(key);
    return read;
}

/* Whether ExNtos.sys lists the probe among the boot drivers it started
   (INFO: on Windows XP the OS loader starts it and ExNtos.sys is not there). */
static void ReportStartedByExNtos(void)
{
    static const WCHAR kValue[] = { 'S','t','a','r','t','e','d','B','o','o','t','D','r','i','v','e','r','s', 0 };
    static WCHAR names[1024];
    HANDLE key;
    DWORD type = 0, size = sizeof(names) - sizeof(WCHAR), listed = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kExNtosKey, 0, KEY_QUERY_VALUE_, &key) == 0) {
        names[0] = 0;
        if (RegQueryValueExW(key, kValue, NULL, &type, (BYTE *)names, &size) == 0 && type == REG_MULTI_SZ_) {
            const WCHAR *entry = names;
            names[size / sizeof(WCHAR)] = 0;
            while (*entry != 0) {
                DWORD index = 0;
                while (entry[index] != 0 && kServiceName[index] != 0 &&
                       (entry[index] | 0x20) == (kServiceName[index] | 0x20)) index++;
                if (entry[index] == 0 && kServiceName[index] == 0) listed = 1;
                while (*entry != 0) entry++;
                entry++;
            }
        }
        RegCloseKey(key);
    }
    Line("INFO", "started-by-exntos", listed);
}

static void Check(void)
{
    static WCHAR target[300];
    DWORD started = 0, version = 0, reinitialized = 0;
    HANDLE manager, service;
    static const WCHAR kDriverEntry[] = { 'P','r','o','b','e','D','r','i','v','e','r','E','n','t','r','y', 0 };
    static const WCHAR kVersion[] = { 'P','r','o','b','e','V','e','r','s','i','o','n', 0 };
    static const WCHAR kReinit[] = { 'P','r','o','b','e','B','o','o','t','R','e','i','n','i','t', 0 };

    Verdict(ReadDword(kProbeKey, kDriverEntry, &started) && started == 1, "boot-driver-started", started);
    ReadDword(kProbeKey, kVersion, &version);
    Line("INFO", "boot-driver-version", version);
    Verdict(ReadDword(kProbeKey, kReinit, &reinitialized) && reinitialized >= 1, "boot-driver-reinitialized",
            reinitialized);
    ReportStartedByExNtos();

    /* Clean up: the service goes, the file at the next restart. */
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    if (manager != NULL) {
        service = OpenServiceW(manager, kServiceName, SERVICE_ALL_ACCESS_);
        if (service != NULL) {
            Verdict(DeleteService(service), "boot-service-removed", GetLastError());
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
    }
    DriverTargetPath(target, 300);
    if (!DeleteFileW(target)) MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);
}

/* The first argument after the program's own name (quoted or not), as it
   was typed. */
static const WCHAR *FirstArgument(const WCHAR *commandLine)
{
    if (*commandLine == '"') {
        commandLine++;
        while (*commandLine != 0 && *commandLine != '"') commandLine++;
        if (*commandLine == '"') commandLine++;
    } else {
        while (*commandLine != 0 && *commandLine != ' ' && *commandLine != '\t') commandLine++;
    }
    while (*commandLine == ' ' || *commandLine == '\t') commandLine++;
    return commandLine;
}

static BOOL IsWordNoCase(const WCHAR *argument, const char *word)
{
    while (*word != 0) {
        WCHAR typed = *argument++;
        if (typed >= 'A' && typed <= 'Z') typed = (WCHAR)(typed - 'A' + 'a');
        if (typed != (WCHAR)*word++) return FALSE;
    }
    return *argument == 0 || *argument == ' ' || *argument == '\t';
}

void __stdcall start(void)
{
    const WCHAR *argument = FirstArgument(GetCommandLineW());
    if (IsWordNoCase(argument, "install")) Install();
    else Check();
    Emit("XPBOOTT: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
