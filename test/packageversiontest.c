/*===========================================================================
  packageversiontest.c -- PKGVER.EXE: a package is told the Windows version its
                          program sees, or one that it takes (modules/exmsi,
                          exmsi_private.h).

  WHY
  ---
  A setup program that was given Windows XP hands its packages to the Windows
  Installer service, another process, which sees Windows 2000 -- and a package
  made for Windows XP refused with error 1603, until msiexec.exe was given
  Windows XP, too, and with it every other package. Now the service tells each
  package what the program sees that asked for it; and a package that refuses
  Windows 2000 and takes Windows XP is told Windows XP without anybody asking.

  WHAT
  ----
  The packages (test/packageversion/build_packages.py): PKGXP.MSI wants Windows
  XP or later, also when it is repaired and removed; PKGANY.MSI takes every
  Windows; PKGNEW.MSI is a newer version of both; PKGNT7.MSI wants Windows 7.
  All write down what they are told, choose between two components by it, and run six custom actions that
  write down the version they see: a DLL and this program, each as an immediate,
  a deferred and a system action. With dialogs there are two more.

    - by a program that sees Windows 2000: PKGANY.MSI is told Windows 2000 in
      all of its ten places; PKGXP.MSI is installed, and told Windows XP SP3 --
      by the service; with dialogs, which run in msiexec.exe or in the program;
      also at its removal;
    - by a program that was given Windows XP SP3 (a compatibility layer, as
      ExSpoof gives it), PKGANY.MSI is told Windows XP SP3 in all ten places --
      by the program itself, by msiexec.exe the program starts, and by the
      program the user remembered under its name. Given Windows Vista SP2:
      600, 6002, 2;
    - right after it, by a program that sees Windows 2000, another one is told
      Windows 2000; and two at the same time get their own answers;
    - a product keeps its Windows. By programs that see Windows 2000, a
      PKGANY.MSI for Windows XP is repaired; repaired with the dialogs, which run
      in msiexec.exe or in the program itself, like Add/Remove Programs'
      "Change"; removed; and removed as the older version of PKGNEW.MSI, which
      itself is told Windows 2000. The other way round, a PKGNEW.MSI for
      Windows XP removes a PKGANY.MSI that was installed on Windows 2000;
    - the dialogs leave nothing behind in the program that showed them;
    - a program given Windows XP repairs a product of Windows 2000's: whoever
      chooses a Windows for a program means what it does;
    - removed, a product is a package like any other again;
    - ExSpoof.exe with a package instead of a program: it is installed for the
      Windows that was chosen; with /newer, for the one it needs;
    - PKGNT7.MSI refuses when nobody has asked for a newer Windows than Windows
      Vista, and when its program was given Windows XP. By a program that was run
      "as newer NT" (the word NEWERNT beside the layer) it is told Windows 7 --
      by the service, by msiexec.exe, and with dialogs in either --, while
      PKGANY.MSI is told what the program sees -- but Windows 7 when it was
      installed for that and is only repaired;
    - Windows 10: the program and the custom actions see 10.0.19045, the package
      is told 603 and 9600, as Windows 10's own Windows Installer does;
    - which Windows a package asks for, as ExSpoofGui finds out
      (exspoof_package.c): the packages above and three made for this;
    - ExMsi's evaluator of launch conditions (exmsi_condition.c) says what
      Windows Installer says, over twenty thousand conditions.

  Run it as an administrator, on Windows 2000 with ExWrapper, with the packages
  beside it. It leaves nothing behind. No name depends on the language of
  Windows.

      PKGVER.EXE /restart         PKGRST.MSI, for Windows XP, which restarts
                                  Windows in the middle -- this one does restart
                                  the machine. Windows goes on with the package
                                  when the same user is logged on again
      PKGVER.EXE /afterrestart    then: what the package was told after it
      PKGVER.EXE /conditions      the comparison of launch conditions alone

  Output: "PKGVER: PASS|FAIL|INFO ..." on the console and COM1, the last line
  "PKGVER: RESULT pass=... fail=...". Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"
#include "exverpresets.h"
#include "../modules/exspoof/exspoof_package.h"
#include "../modules/exmsi/exmsi_private.h"
#include "packageversion/packageversionreport.h"

#define REPORT_PREFIX            "PKGVER: "
#define LINE_BYTES               900u
#define PATH_CHARACTERS          600u
#define CHILD_LIMIT_MS           600000u
#define RETRY_LIMIT              120u             /* seconds to wait for another installation */

#define GENERIC_WRITE_           0x40000000UL
#define OPEN_EXISTING_           3UL
#define KEY_READ_                0x20019UL
#define KEY_ALL_ACCESS_          0xF003FUL
#define REG_SZ_                  1UL
#define HKEY_LOCAL_MACHINE_      ((HANDLE)(ULONG_PTR)0x80000002u)
#define WAIT_OBJECT_0_           0UL
#define INSTALLUILEVEL_NONE_     2
#define INSTALLUILEVEL_FULL_     5
#define INSTALLLOGMODE_ERRORS_   0x7UL            /* fatal exits, errors and warnings */
#define IDOK_                    1
#define INSTALLSTATE_ABSENT_     2
#define INSTALLSTATE_DEFAULT_    5
#define INSTALLSTATE_UNKNOWN_    (-1)
#define ERROR_INSTALL_FAILURE_   1603UL
#define ERROR_INSTALL_ALREADY_RUNNING_ 1618UL
#define CHILD_DID_NOT_RUN        0xFFFFFFFFUL

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEnvironmentVariableW(LPCWSTR, LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetEnvironmentVariableW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, PVOID, PVOID);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, PVOID, DWORD *);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
/* user32 is linked so that AppInit_DLLs loads ExCompat into this program, as
   into every setup program with a window. */
__declspec(dllimport) HANDLE  WINAPI GetDesktopWindow(void);

typedef int  (WINAPI *PFN_MsiSetInternalUI)(int level, HANDLE *window);
typedef UINT (WINAPI *PFN_MsiInstallProductW)(LPCWSTR package, LPCWSTR commandLine);
typedef UINT (WINAPI *PFN_MsiConfigureProductExW)(LPCWSTR product, int level, int state, LPCWSTR commandLine);
typedef int  (WINAPI *PFN_MsiQueryProductStateW)(LPCWSTR product);
typedef int  (WINAPI *MESSAGE_HANDLER)(void *context, UINT type, LPCWSTR message);
typedef MESSAGE_HANDLER (WINAPI *PFN_MsiSetExternalUIW)(MESSAGE_HANDLER handler, DWORD messageFilter, void *context);

static struct {
    HMODULE                    Engine;
    PFN_MsiSetInternalUI       SetInternalUI;
    PFN_MsiSetExternalUIW      SetExternalUI;
    PFN_MsiInstallProductW     InstallProduct;
    PFN_MsiConfigureProductExW ConfigureProductEx;
    PFN_MsiQueryProductStateW  QueryProductState;
} g_installer;

/* STARTUPINFOW and PROCESS_INFORMATION, as far as they are used. */
typedef struct { DWORD Bytes; DWORD Unused[16]; } STARTUP;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } PROCESS;

/* A package of the test. */
typedef struct {
    LPCWSTR Name;                /* the key it writes to */
    LPCWSTR File;
    LPCWSTR ProductCode;
} PACKAGE;
static const PACKAGE kXp  = { L"Xp",  L"PKGXP.MSI",  L"{5D0C3A7E-41B6-4F0B-9E57-6B2D1C9F8101}" };
static const PACKAGE kAny = { L"Any", L"PKGANY.MSI", L"{5D0C3A7E-41B6-4F0B-9E57-6B2D1C9F8201}" };
static const PACKAGE kNew = { L"New", L"PKGNEW.MSI", L"{5D0C3A7E-41B6-4F0B-9E57-6B2D1C9F8301}" };
static const PACKAGE kSeven = { L"Seven", L"PKGNT7.MSI", L"{5D0C3A7E-41B6-4F0B-9E57-6B2D1C9F8801}" };
static const PACKAGE kRestart = { L"Restart", L"PKGRST.MSI", L"{5D0C3A7E-41B6-4F0B-9E57-6B2D1C9F8401}" };

/* What a package and its actions are expected to see. */
typedef struct {
    LPCWSTR VersionNT, WindowsBuild, ServicePackLevel, Choice, Seen;
} EXPECTED;
static const EXPECTED kWindowsXp    = { L"501", L"2600", L"3", L"for Windows XP", L"5.1.2600.3" };
static const EXPECTED kWindowsVista = { L"600", L"6002", L"2", L"for Windows XP", L"6.0.6002.2" };
static const EXPECTED kWindows7     = { L"601", L"7601", L"1", L"for Windows XP", L"6.1.7601.1" };
static const EXPECTED kWindows10    = { L"603", L"9600", L"0", L"for Windows XP", L"10.0.19045.0" };
static EXPECTED g_running;       /* the Windows that runs, read from this program */
static WCHAR g_runningTexts[4][REPORT_VERSION_CHARS];

static DWORD g_passed, g_failed;
static WCHAR g_program[PATH_CHARACTERS], g_folder[PATH_CHARACTERS];

/*---------------------------------------------------------------------------
  The report.
---------------------------------------------------------------------------*/
static char *PutText(char *to, const char *text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

static char *PutWide(char *to, const WCHAR *text)
{
    for (; *text != 0; text++) *to++ = *text < 0x7F ? (char)*text : '?';
    *to = 0;
    return to;
}

static char *PutNumber(char *to, DWORD number)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

static void Say(const char *line)
{
    DWORD length = 0, written, attempt;
    HANDLE port = INVALID_HANDLE_VALUE;
    while (line[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), line, length, &written, NULL);
    for (attempt = 0; attempt < 50 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port == INVALID_HANDLE_VALUE) return;
    WriteFile(port, line, length, &written, NULL);
    CloseHandle(port);
}

/* One check: "<step>: <what>", and what was found when it fails. */
static void Check(BOOL holds, const char *step, const char *what, const WCHAR *found, DWORD number)
{
    char line[LINE_BYTES], *end = PutText(line, REPORT_PREFIX);
    if (holds) g_passed++; else g_failed++;
    end = PutText(end, holds ? "PASS " : "FAIL ");
    end = PutText(end, step);
    end = PutText(end, ": ");
    end = PutText(end, what);
    if (!holds && found != NULL) { end = PutText(end, " -- found \""); end = PutWide(end, found); end = PutText(end, "\""); }
    if (!holds && found == NULL) { end = PutText(end, " -- result "); end = PutNumber(end, number); }
    PutText(end, "\r\n");
    Say(line);
}

/*---------------------------------------------------------------------------
  Text and registry.
---------------------------------------------------------------------------*/
static BOOL SameText(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static WCHAR *Append(WCHAR *to, LPCWSTR text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

/* A value of the report; empty when it is missing. */
static void ReadReport(const PACKAGE *package, LPCWSTR name, WCHAR text[REPORT_TEXT_CHARS])
{
    WCHAR  key[128];
    HANDLE handle;
    DWORD  type = 0, bytes = (REPORT_TEXT_CHARS - 1) * sizeof(WCHAR);

    text[0] = 0;
    Append(Append(Append(key, REPORT_KEY), L"\\"), package->Name);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, key, 0, KEY_READ_, &handle) != 0) return;
    if (RegQueryValueExW(handle, name, NULL, &type, text, &bytes) == 0 && type == REG_SZ_) text[bytes / sizeof(WCHAR)] = 0;
    else text[0] = 0;
    RegCloseKey(handle);
}

static void ForgetReport(const PACKAGE *package)
{
    WCHAR key[128];
    Append(Append(Append(key, REPORT_KEY), L"\\"), package->Name);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, key);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, REPORT_KEY);           /* when it was the last */
}

/*---------------------------------------------------------------------------
  Installing: what the test's children do.
---------------------------------------------------------------------------*/
static BOOL LoadInstaller(void)
{
    HMODULE engine = LoadLibraryW(L"msi.dll");
    if (engine == NULL) return FALSE;
    g_installer.Engine             = engine;
    g_installer.SetInternalUI      = (PFN_MsiSetInternalUI)GetProcAddress(engine, "MsiSetInternalUI");
    g_installer.SetExternalUI      = (PFN_MsiSetExternalUIW)GetProcAddress(engine, "MsiSetExternalUIW");
    g_installer.InstallProduct     = (PFN_MsiInstallProductW)GetProcAddress(engine, "MsiInstallProductW");
    g_installer.ConfigureProductEx = (PFN_MsiConfigureProductExW)GetProcAddress(engine, "MsiConfigureProductExW");
    g_installer.QueryProductState  = (PFN_MsiQueryProductStateW)GetProcAddress(engine, "MsiQueryProductStateW");
    if (g_installer.SetInternalUI == NULL || g_installer.SetExternalUI == NULL || g_installer.InstallProduct == NULL ||
        g_installer.ConfigureProductEx == NULL || g_installer.QueryProductState == NULL)
        return FALSE;
    g_installer.SetInternalUI(INSTALLUILEVEL_NONE_, NULL);
    return TRUE;
}

/* The property that names the program among the custom actions. */
static WCHAR *AppendReporter(WCHAR *to)
{
    return Append(Append(Append(to, L"REPORTER=\""), g_program), L"\"");
}

/* Start a program and give its exit code; the layer goes into its environment. */
static DWORD Run(LPCWSTR program, LPCWSTR arguments, LPCWSTR layer, PROCESS *started)
{
    static WCHAR commandLine[4 * PATH_CHARACTERS];
    STARTUP startup;
    PROCESS process;
    DWORD   exitCode = CHILD_DID_NOT_RUN, i;
    BOOL    created;

    for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
    startup.Bytes = sizeof(startup);
    Append(Append(Append(Append(commandLine, L"\""), program), L"\" "), arguments);
    SetEnvironmentVariableW(L"__COMPAT_LAYER", layer);
    created = CreateProcessW(program, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process);
    SetEnvironmentVariableW(L"__COMPAT_LAYER", NULL);
    if (!created) return CHILD_DID_NOT_RUN;
    CloseHandle(process.Thread);
    if (started != NULL) { *started = process; return 0; }
    if (WaitForSingleObject(process.Process, CHILD_LIMIT_MS) == WAIT_OBJECT_0_) GetExitCodeProcess(process.Process, &exitCode);
    else TerminateProcess(process.Process, 1);
    CloseHandle(process.Process);
    return exitCode;
}

static DWORD ResultOf(PROCESS *process)
{
    DWORD exitCode = CHILD_DID_NOT_RUN;
    if (WaitForSingleObject(process->Process, CHILD_LIMIT_MS) == WAIT_OBJECT_0_) GetExitCodeProcess(process->Process, &exitCode);
    CloseHandle(process->Process);
    return exitCode;
}

static void SystemProgram(WCHAR path[PATH_CHARACTERS], LPCWSTR name)
{
    UINT length = GetSystemDirectoryW(path, MAX_PATH);
    Append(Append(path + length, L"\\"), name);
}

static int WINAPI AnswerOk(void *context, UINT type, LPCWSTR message)
{
    (void)context; (void)type; (void)message;
    return IDOK_;                                 /* no message box waits for somebody */
}

/* The package's own dialogs, in this program. */
static void ShowDialogs(void)
{
    g_installer.SetInternalUI(INSTALLUILEVEL_FULL_, NULL);
    g_installer.SetExternalUI(AnswerOk, INSTALLLOGMODE_ERRORS_, NULL);
}

/* "/install <package>" and "/installdialogs <package>": this program is the
   setup. Another installation that is going on is waited for, as a setup does. */
static DWORD InstallHere(LPCWSTR packagePath, BOOL withDialogs)
{
    static WCHAR commandLine[2 * PATH_CHARACTERS];
    DWORD result = ERROR_INSTALL_FAILURE_, attempt;

    if (!LoadInstaller()) return CHILD_DID_NOT_RUN;
    if (withDialogs) ShowDialogs();
    AppendReporter(commandLine);
    for (attempt = 0; attempt < RETRY_LIMIT; attempt++) {
        result = g_installer.InstallProduct(packagePath, commandLine);
        if (result != ERROR_INSTALL_ALREADY_RUNNING_) break;
        Sleep(1000);
    }
    return result;
}

/* "/repair <product code>" and "/dialogs <product code>": everything of a
   product anew, the second with the package's dialogs, which run in this
   program. */
#define LAYER_LEFT_BEHIND  77u                    /* an exit code no installation has */
static DWORD RepairHere(LPCWSTR productCode, BOOL withDialogs)
{
    static WCHAR commandLine[2 * PATH_CHARACTERS];
    WCHAR layer[16];
    DWORD result = ERROR_INSTALL_FAILURE_, attempt;
    BOOL  hadLayer = GetEnvironmentVariableW(L"__COMPAT_LAYER", layer, 16) != 0;

    /* Some programs let go of Windows Installer and load it again. */
    if (!LoadInstaller() || g_installer.QueryProductState(productCode) == INSTALLSTATE_UNKNOWN_) return CHILD_DID_NOT_RUN;
    FreeLibrary(g_installer.Engine);
    if (!LoadInstaller()) return CHILD_DID_NOT_RUN;
    if (withDialogs) ShowDialogs();
    AppendReporter(Append(commandLine, L"REINSTALL=ALL REINSTALLMODE=omus "));
    for (attempt = 0; attempt < RETRY_LIMIT; attempt++) {
        result = g_installer.ConfigureProductEx(productCode, 0, INSTALLSTATE_DEFAULT_, commandLine);
        if (result != ERROR_INSTALL_ALREADY_RUNNING_) break;
        Sleep(1000);
    }
    /* What this program starts next has nothing to do with the package. */
    if (result == 0 && !hadLayer && GetEnvironmentVariableW(L"__COMPAT_LAYER", layer, 16) != 0) result = LAYER_LEFT_BEHIND;
    return result;
}

/* msiexec.exe with an option before the package or product and more after it. */
static DWORD RunInstaller(LPCWSTR option, LPCWSTR what, LPCWSTR more, LPCWSTR layer)
{
    static WCHAR program[PATH_CHARACTERS], arguments[3 * PATH_CHARACTERS];
    WCHAR *end = Append(Append(Append(Append(arguments, option), L"\""), what), L"\" ");
    AppendReporter(Append(Append(end, more), L" "));
    SystemProgram(program, L"msiexec.exe");
    return Run(program, arguments, layer, NULL);
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckValue(const char *step, const PACKAGE *package, LPCWSTR name, LPCWSTR expected)
{
    WCHAR found[REPORT_TEXT_CHARS];
    char  what[2 * REPORT_TEXT_CHARS + 64];
    ReadReport(package, name, found);
    PutWide(PutText(PutWide(what, name), " is "), expected);
    Check(SameText(found, expected), step, what, found, 0);
}

/* All ten places of a package. */
static void CheckReport(const char *step, const PACKAGE *package, const EXPECTED *expected)
{
    static LPCWSTR const actions[] = { L"DllImmediate", L"DllDeferred", L"DllSystem",
                                       L"ExeImmediate", L"ExeDeferred", L"ExeSystem" };
    DWORD i;
    CheckValue(step, package, L"VersionNT", expected->VersionNT);
    CheckValue(step, package, L"WindowsBuild", expected->WindowsBuild);
    CheckValue(step, package, L"ServicePackLevel", expected->ServicePackLevel);
    CheckValue(step, package, L"Choice", expected->Choice);
    for (i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) CheckValue(step, package, actions[i], expected->Seen);
}

/* And the two among the dialogs. */
static void CheckReportWithDialogs(const char *step, const PACKAGE *package, const EXPECTED *expected)
{
    CheckValue(step, package, L"DialogsTold", expected->VersionNT);
    CheckValue(step, package, L"DialogsSeen", expected->Seen);
    CheckValue(step, package, L"ExeDialogs", expected->Seen);
    CheckReport(step, package, expected);
}

static void CheckResult(const char *step, const char *what, DWORD result, DWORD expected)
{
    Check(result == expected, step, what, NULL, result);
}

/* "/install <the package beside this program>" as a child with a layer. */
static LPCWSTR InstallArguments(WCHAR arguments[2 * PATH_CHARACTERS], LPCWSTR role, const PACKAGE *package)
{
    Append(Append(Append(Append(Append(arguments, role), L" \""), g_folder), package->File), L"\"");
    return arguments;
}

static DWORD InstallByRole(const PACKAGE *package, LPCWSTR role, LPCWSTR layer)
{
    static WCHAR arguments[2 * PATH_CHARACTERS];
    ForgetReport(package);
    return Run(g_program, InstallArguments(arguments, role, package), layer, NULL);
}

static DWORD InstallByChild(const PACKAGE *package, LPCWSTR layer)
{
    return InstallByRole(package, L"/install", layer);
}

/* "/repair" or "/dialogs" as a child with a layer. */
static DWORD RepairByChild(const PACKAGE *package, LPCWSTR role, LPCWSTR layer)
{
    WCHAR arguments[80];
    ForgetReport(package);
    Append(Append(Append(arguments, role), L" "), package->ProductCode);
    return Run(g_program, arguments, layer, NULL);
}

/* A product is gone, and at its removal it was told `expected`. */
static void CheckGone(const char *step, const PACKAGE *package, const EXPECTED *expected)
{
    Check(g_installer.QueryProductState(package->ProductCode) == INSTALLSTATE_UNKNOWN_, step, "and gone", NULL, 0);
    CheckValue(step, package, L"RemovalTold", expected->VersionNT);
}

static void Remove(const char *step, const PACKAGE *package, const EXPECTED *expected)
{
    CheckResult(step, "removed by msiexec.exe, which sees the running Windows",
                RunInstaller(L"/x", package->ProductCode, L"/qn", NULL), 0);
    CheckGone(step, package, expected);
    CheckValue(step, package, L"RemovalSeen", expected->Seen);
}

/* What this Windows says of itself, as a package reads it. */
static void LearnRunningWindows(void)
{
    SEEN_VERSION seen;
    seen.Size = sizeof(seen);
    GetVersionExW(&seen);
    PutVersionField(g_runningTexts[0], seen.Major * 100 + seen.Minor, 0);
    PutVersionField(g_runningTexts[1], seen.Build & 0xFFFF, 0);
    PutVersionField(g_runningTexts[2], seen.ServicePackMajor, 0);
    SeenVersionText(g_runningTexts[3]);
    g_running.VersionNT        = g_runningTexts[0];
    g_running.WindowsBuild     = g_runningTexts[1];
    g_running.ServicePackLevel = g_runningTexts[2];
    g_running.Choice           = seen.Major * 100 + seen.Minor >= 501 ? L"for Windows XP" : L"for older Windows";
    g_running.Seen             = g_runningTexts[3];
}

/* A program the user remembered under its name: ExCompat's entry, as ExSpoofGui
   makes it. The program is a copy of this one, so that the name is the test's
   alone. */
static void CheckRememberedProgram(void)
{
    static const char  step[] = "a remembered program";
    static const WCHAR kEntries[] = L"SOFTWARE\\ExWrapper\\AppCompat", kEntryName[] = L"PKGVERRM.EXE";
    static const WCHAR kEntry[] = L"5.1.2600.3";
    static WCHAR copy[PATH_CHARACTERS], child[PATH_CHARACTERS], arguments[2 * PATH_CHARACTERS];
    HANDLE key;
    WCHAR *name;

    GetTempPathW(MAX_PATH, copy);
    Append(Append(child, copy), L"PKGVERCH.EXE");
    for (name = copy; *name != 0; name++) { }
    Append(name, kEntryName);
    if (!CopyFileW(g_program, copy, FALSE) || !CopyFileW(g_program, child, FALSE)) {
        Check(FALSE, step, "two copies of this program", NULL, GetLastError());
        return;
    }
    SetFileAttributesW(copy, 0x80);                           /* a CD's files are read-only */
    SetFileAttributesW(child, 0x80);
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kEntries, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) == 0) {
        RegSetValueExW(key, kEntryName, 0, REG_SZ_, (const BYTE *)kEntry, sizeof(kEntry));
        /* It installs through msiexec.exe: two programs further down. */
        ForgetReport(&kAny);
        CheckResult(step, "installs PKGANY.MSI through msiexec.exe",
                    Run(copy, InstallArguments(arguments, L"/msiexec", &kAny), NULL, NULL), 0);
        CheckReport(step, &kAny, &kWindowsXp);
        /* And another program it starts sees what it sees. */
        Append(Append(Append(arguments, L"/start \""), child), L"\" /report Any Child");
        CheckResult(step, "starts another program", Run(copy, arguments, NULL, NULL), 0);
        CheckValue(step, &kAny, L"Child", kWindowsXp.Seen);
        ForgetReport(&kAny);
        RegDeleteValueW(key, kEntryName);
        RegCloseKey(key);
    }
    Remove(step, &kAny, &kWindowsXp);
    DeleteFileW(copy);
    DeleteFileW(child);
}

/* A package instead of a program: ExSpoof.exe starts Windows Installer with it. */
static void CheckExSpoof(const char *step, LPCWSTR options, const PACKAGE *package, const EXPECTED *expected)
{
    static WCHAR program[PATH_CHARACTERS], arguments[3 * PATH_CHARACTERS];
    HANDLE key;
    DWORD  type = 0, bytes = (PATH_CHARACTERS - 20) * sizeof(WCHAR);
    WCHAR *end;

    program[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper", 0, KEY_READ_, &key) == 0) {
        if (RegQueryValueExW(key, L"InstallDir", NULL, &type, program, &bytes) != 0) bytes = 0;
        program[bytes / sizeof(WCHAR)] = 0;
        RegCloseKey(key);
    }
    for (end = program; *end != 0; end++) { }
    Append(end, L"\\ExSpoof.exe");
    ForgetReport(package);
    end = Append(Append(Append(Append(Append(arguments, options), L" \""), g_folder), package->File), L"\" /qn ");
    AppendReporter(end);
    CheckResult(step, "the package is installed", Run(program, arguments, NULL, NULL), 0);
    CheckReport(step, package, expected);
    Remove(step, package, expected);
}

/* "Run as newer NT": the program sees the oldest Windows that is enough for
   itself, and a package that refuses that one is told what it takes. */
static void CheckNewerNt(void)
{
    static const WCHAR kNewer[] = L"WINXPSP3 NEWERNT";
    static WCHAR arguments[2 * PATH_CHARACTERS];
    const char *step;

    step = "a package for Windows 7";
    CheckResult(step, "refuses when nobody has asked for a newer Windows", InstallByChild(&kSeven, NULL), ERROR_INSTALL_FAILURE_);
    CheckResult(step, "refuses when its program was given Windows XP SP3", InstallByChild(&kSeven, L"WINXPSP3"),
                ERROR_INSTALL_FAILURE_);

    step = "a package for Windows 7, and its program was run as newer NT";
    CheckResult(step, "PKGNT7.MSI is installed", InstallByChild(&kSeven, kNewer), 0);
    CheckReport(step, &kSeven, &kWindows7);
    Remove(step, &kSeven, &kWindows7);

    step = "the same with dialogs in the program";
    CheckResult(step, "PKGNT7.MSI is installed", InstallByRole(&kSeven, L"/installdialogs", kNewer), 0);
    CheckReportWithDialogs(step, &kSeven, &kWindows7);
    Remove(step, &kSeven, &kWindows7);

    step = "the same by msiexec.exe, which the program starts";
    ForgetReport(&kSeven);
    CheckResult(step, "PKGNT7.MSI is installed", Run(g_program, InstallArguments(arguments, L"/msiexec", &kSeven), kNewer, NULL), 0);
    CheckReport(step, &kSeven, &kWindows7);
    Remove(step, &kSeven, &kWindows7);

    step = "the same with dialogs in msiexec.exe";
    ForgetReport(&kSeven);
    CheckResult(step, "PKGNT7.MSI is installed",
                Run(g_program, InstallArguments(arguments, L"/msiexecdialogs", &kSeven), kNewer, NULL), 0);
    CheckReportWithDialogs(step, &kSeven, &kWindows7);
    Remove(step, &kSeven, &kWindows7);

    step = "a package that takes any Windows, and its program was run as newer NT";
    CheckResult(step, "PKGANY.MSI is installed", InstallByChild(&kAny, kNewer), 0);
    CheckReport(step, &kAny, &kWindowsXp);
    Remove(step, &kAny, &kWindowsXp);

    step = "a product for Windows 7, and a program that was run as newer NT repairs it";
    CheckResult(step, "PKGANY.MSI is installed for Windows 7", InstallByChild(&kAny, L"WIN7SP1"), 0);
    CheckResult(step, "it is repaired", RepairByChild(&kAny, L"/repair", kNewer), 0);
    CheckReport(step, &kAny, &kWindows7);
    CheckResult(step, "and with dialogs", RepairByChild(&kAny, L"/dialogs", kNewer), 0);
    CheckReportWithDialogs(step, &kAny, &kWindows7);
    Remove(step, &kAny, &kWindows7);

    step = "a program given Windows 10";
    CheckResult(step, "PKGANY.MSI is installed with dialogs", InstallByRole(&kAny, L"/installdialogs", L"WIN10"), 0);
    CheckReportWithDialogs(step, &kAny, &kWindows10);
    Remove(step, &kAny, &kWindows10);
    ForgetReport(&kSeven);
}

/* What ExSpoofGui says about a package. */
static void CheckAnalysis(void)
{
    static const char step[] = "which Windows a package asks for";
    static const struct { LPCWSTR File; const char *What; EXS_PACKAGE_ANSWER Answer; const char *Preset; } packages[] = {
        { L"PKGXP.MSI",  "PKGXP.MSI: Windows XP",                          ExsPackageAsksForNewer,      "xpsp3" },
        { L"PKGANY.MSI", "PKGANY.MSI: takes Windows 2000",                 ExsPackageTakesWindows2000,  NULL },
        { L"PKGASK.MSI", "PKGASK.MSI: Windows Server 2003 or later, among other conditions",
                                                                           ExsPackageAsksForNewer,      "2003" },
        { L"PKGOLD.MSI", "PKGOLD.MSI: Windows XP before its Service Pack 2", ExsPackageAsksForNewer,    "xpsp1" },
        { L"PKGNT7.MSI", "PKGNT7.MSI: Windows 7",                          ExsPackageAsksForNewer,      "win7" },
        { L"PKGX64.MSI", "PKGX64.MSI: for another processor",              ExsPackageForOtherProcessor, NULL },
        { L"PKGVER.EXE", "PKGVER.EXE: no package",                         ExsPackageUnreadable,        NULL }
    };
    static WCHAR path[PATH_CHARACTERS];
    EXS_PACKAGE_ANSWER answer;
    DWORD i, k;
    int   presetIndex;
    BOOL  holds;

    for (i = 0; i < sizeof(packages) / sizeof(packages[0]); i++) {
        Append(Append(path, g_folder), packages[i].File);
        presetIndex = -1;
        answer = ExsAnalyzePackage(path, EX_VER_PRESET_DEFAULT, &presetIndex);
        holds = answer == packages[i].Answer;
        if (holds && packages[i].Preset != NULL) {
            const char *token = kExVerPresets[presetIndex].token;
            for (k = 0; token[k] != 0 && token[k] == packages[i].Preset[k]; k++) { }
            holds = token[k] == packages[i].Preset[k];
        }
        Check(holds, step, packages[i].What, NULL, (DWORD)answer * 100 + (DWORD)(presetIndex + 1));
    }
}

/*---------------------------------------------------------------------------
  Conditions: ExMsi's own evaluator (exmsi_condition.c) beside Windows
  Installer's, over every pair of values and every comparison, all orders of
  the logical operators, and texts that are no conditions.
---------------------------------------------------------------------------*/
#define CONDITION_TRUE_    1
#define CONDITION_NONE_    2                      /* an empty one */
#define CONDITION_ERROR_   3
#define DISAGREEMENTS_SHOWN 12u

static const struct { LPCWSTR Name, Value; } kConditionProperties[] = {
    { L"NUMBER", L"501" }, { L"TEXT", L"abc" }, { L"UPPER", L"ABC" }, { L"ZERO", L"0" }, { L"UNSET", L"" },
    { L"BIG", L"131077" }, { L"NEGATIVE", L"-1" }, { L"PADDED", L"0501" }, { L"MIXED", L"501abc" },
    { L"LONG", L"4294967797" }, { L"NONUMBER", L"2147483648" }, { L"SMALLEST", L"-2147483648" }, { L"MINUS", L"-" }, { L"SPACED", L" 501" }
};
static struct {
    DWORD Package;
    int  (WINAPI *EvaluateCondition)(DWORD package, LPCWSTR condition);
    DWORD Asked, Disagreements;
} g_conditions;

static BOOL LookUpConditionProperty(void *context, const WCHAR *name, WCHAR *value, ULONG capacity)
{
    DWORD i, k;
    (void)context;
    value[0] = 0;                                /* a name nobody has set */
    for (i = 0; i < sizeof(kConditionProperties) / sizeof(kConditionProperties[0]); i++)
        if (SameText(kConditionProperties[i].Name, name))
            for (k = 0; (value[k] = kConditionProperties[i].Value[k]) != 0 && k + 1 < capacity; k++) { }
    return TRUE;
}

static void CompareCondition(LPCWSTR condition)
{
    static const char *const kAnswers[] = { "false", "true", "none", "error" };
    int       windows = g_conditions.EvaluateCondition(g_conditions.Package, condition);
    EXM_TRUTH ours = ExmEvaluateCondition(condition, LookUpConditionProperty, NULL);
    char      line[LINE_BYTES];

    g_conditions.Asked++;
    /* No condition: Windows Installer says "error", or "none" for one that is
       empty, which "()" is, too; neither refuses a package. */
    if (windows == CONDITION_ERROR_ ? ours == ExmUnknown : windows == CONDITION_NONE_ ? ours != ExmFalse
                                    : ours == (windows == CONDITION_TRUE_ ? ExmTrue : ExmFalse)) return;
    if (g_conditions.Disagreements++ >= DISAGREEMENTS_SHOWN) return;
    PutText(PutText(PutText(PutText(PutWide(PutText(PutText(line, REPORT_PREFIX), "INFO "), condition), " -- Windows Installer: "),
                            kAnswers[windows & 3]), ", ExMsi: "),
            ours == ExmUnknown ? "unknown\r\n" : ours == ExmTrue ? "true\r\n" : "false\r\n");
    Say(line);
}

static void CheckConditions(void)
{
    static const char  step[] = "launch conditions";
    static LPCWSTR const values[] = {
        L"501", L"-1", L"0", L"5", L"2", L"131077", L"\"501\"", L"\"0501\"", L"\"abc\"", L"\"ABC\"", L"\"\"", L"\"-1\"", L"\"c\"",
        L"NUMBER", L"TEXT", L"UPPER", L"ZERO", L"UNSET", L"BIG", L"NEGATIVE", L"PADDED", L"MIXED",
        L"LONG", L"NONUMBER", L"SMALLEST", L"MINUS", L"SPACED", L"4294967797", L"2147483648", L"-2147483648", L"-2147483649", L"\"501abc\"" };
    static LPCWSTR const comparisons[] = { L"=", L"<>", L"<", L">", L"<=", L">=", L"><", L"<<", L">>",
                                           L"~=", L"~<>", L"~<", L"~>", L"~<=", L"~>=", L"~><", L"~<<", L"~>>" };
    static LPCWSTR const operators[] = { L" AND ", L" OR ", L" XOR ", L" EQV ", L" IMP " };
    static LPCWSTR const single[] = {
        L"", L"  ", L"NUMBER", L"UNSET", L"ZERO", L"TEXT", L"0", L"1", L"-1", L"\"\"", L"\"0\"", L"NOT UNSET", L"not NUMBER", L"Not Not NUMBER",
        L"NOT NUMBER=500", L"NOT (NUMBER=500)", L"(NUMBER)", L"((NUMBER = 501))", L"NUMBER  =\t501", L"NUMBER=501 aNd TEXT=\"abc\"",
        L"Installed OR (NUMBER >= 501)", L"(NUMBER = 501 AND ZERO >= 2) OR NUMBER >= 502", L"number", L"NUMBER=501 AND (UNSET OR ZERO)",
        /* No conditions. (Not here: numbers beyond 64 bits. Windows Installer
           computes on with what is left of them, ExMsi does not read them.) */
        L"(", L")", L"()", L"(NUMBER", L"NUMBER)", L"AND", L"NUMBER AND", L"AND NUMBER", L"NUMBER NUMBER", L"NUMBER >", L"> 5", L"= =",
        L"NUMBER = = 5", L"\"abc", L"~", L"~5", L"5 ~ 5", L"@", L"NUMBER # 5", L"-", L"-x", L"NOT", L"NOT NOT", L"1 OR (", L"(NUMBER) = 501",
        L"NUMBER = 501 = 1", L"NUMBER 501", L"\"a\"\"b\"", L"NUMBER\r\n= 501", L"()", L"(())", L"1 AND ()",
        L"NOT ()", L"2147483648", L"-2147483648", L"NUMBER=501 AND NOT NUMBER=500 OR @", L"0 AND (", L"1 OR )" };
    static WCHAR path[PATH_CHARACTERS], condition[200];
    UINT (WINAPI *openPackage)(LPCWSTR path, DWORD options, DWORD *package);
    UINT (WINAPI *setProperty)(DWORD package, LPCWSTR name, LPCWSTR value);
    UINT (WINAPI *closeHandle)(DWORD handle);
    char  what[80];
    DWORD i, k, m, bits;

    *(FARPROC *)&openPackage = GetProcAddress(g_installer.Engine, "MsiOpenPackageExW");
    *(FARPROC *)&setProperty = GetProcAddress(g_installer.Engine, "MsiSetPropertyW");
    *(FARPROC *)&closeHandle = GetProcAddress(g_installer.Engine, "MsiCloseHandle");
    *(FARPROC *)&g_conditions.EvaluateCondition = GetProcAddress(g_installer.Engine, "MsiEvaluateConditionW");
    Append(Append(path, g_folder), kAny.File);
    if (openPackage == NULL || setProperty == NULL || closeHandle == NULL || g_conditions.EvaluateCondition == NULL ||
        openPackage(path, 1 /* only look at it */, &g_conditions.Package) != 0) {
        Check(FALSE, step, "a package to ask", NULL, GetLastError());
        return;
    }
    for (i = 0; i < sizeof(kConditionProperties) / sizeof(kConditionProperties[0]); i++)
        setProperty(g_conditions.Package, kConditionProperties[i].Name, kConditionProperties[i].Value);

    for (i = 0; i < sizeof(single) / sizeof(single[0]); i++) CompareCondition(single[i]);
    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++)
        for (k = 0; k < sizeof(values) / sizeof(values[0]); k++)
            for (m = 0; m < sizeof(comparisons) / sizeof(comparisons[0]); m++) {
                Append(Append(Append(condition, values[i]), comparisons[m]), values[k]);
                CompareCondition(condition);
            }
    for (bits = 0; bits < 64; bits++)            /* three operands, each 0 or 1, each with or without NOT */
        for (i = 0; i < 5; i++)
            for (k = 0; k < 5; k++) {
                WCHAR *end = condition;
                for (m = 0; m < 3; m++) {
                    if (bits & (8u << m)) end = Append(end, L"NOT ");
                    end = Append(end, bits & (1u << m) ? L"1" : L"0");
                    if (m < 2) end = Append(end, operators[m == 0 ? i : k]);
                }
                CompareCondition(condition);
            }
    closeHandle(g_conditions.Package);
    PutText(PutNumber(what, g_conditions.Asked), ", evaluated as Windows Installer does");
    Check(g_conditions.Disagreements == 0, step, what, NULL, g_conditions.Disagreements);
}

/* Two installations at the same time. Windows Installer does one after the
   other; what it knows of one must not reach the other. */
static void CheckTwoAtOnce(void)
{
    static const char step[] = "two at once";
    static WCHAR arguments[2 * PATH_CHARACTERS];
    PROCESS givenVista, plain;
    BOOL    started;

    ForgetReport(&kXp);
    ForgetReport(&kAny);
    started = Run(g_program, InstallArguments(arguments, L"/install", &kXp), L"VISTASP2", &givenVista) == 0 &&
              Run(g_program, InstallArguments(arguments, L"/install", &kAny), NULL, &plain) == 0;
    Check(started, step, "both started", NULL, GetLastError());
    if (!started) return;
    CheckResult(step, "PKGXP.MSI, for Windows Vista", ResultOf(&givenVista), 0);
    CheckResult(step, "PKGANY.MSI, for the running Windows", ResultOf(&plain), 0);
    CheckReport("two at once, PKGXP.MSI", &kXp, &kWindowsVista);
    CheckReport("two at once, PKGANY.MSI", &kAny, &g_running);
    Remove("two at once, PKGXP.MSI", &kXp, &kWindowsVista);
    Remove("two at once, PKGANY.MSI", &kAny, &g_running);
}

/* A newer version removes the older one on its way: two packages in one
   installation, each told the Windows it was installed for. (What the older
   one's DLL sees is not asked: Windows Installer runs the DLLs of both in the
   same custom action server, which was started for the newer one. The other
   direction is in RunChecks.) */
static void CheckUpgrade(void)
{
    static const char step[] = "an upgrade for Windows XP";
    CheckResult(step, "PKGANY.MSI is installed for the running Windows", InstallByChild(&kAny, NULL), 0);
    CheckResult(step, "PKGNEW.MSI is installed for Windows XP", InstallByChild(&kNew, L"WINXPSP3"), 0);
    CheckReport(step, &kNew, &kWindowsXp);
    CheckGone("PKGANY.MSI, removed by the upgrade", &kAny, &g_running);
    Remove("PKGNEW.MSI for Windows XP", &kNew, &kWindowsXp);
}

/* A package that refuses the running Windows, and nobody has chosen another. */
static void CheckPackageForWindowsXp(void)
{
    static WCHAR path[PATH_CHARACTERS];
    const char *step = "a package for Windows XP, and nobody has chosen a Windows";

    CheckResult(step, "PKGXP.MSI is installed", InstallByChild(&kXp, NULL), 0);
    CheckReport(step, &kXp, &kWindowsXp);
    Remove(step, &kXp, &kWindowsXp);

    step = "the same with dialogs in the program itself";
    CheckResult(step, "PKGXP.MSI is installed", InstallByRole(&kXp, L"/installdialogs", NULL), 0);
    CheckReportWithDialogs(step, &kXp, &kWindowsXp);
    Remove(step, &kXp, &kWindowsXp);

    step = "the same with dialogs in msiexec.exe";
    ForgetReport(&kXp);
    Append(Append(path, g_folder), kXp.File);
    CheckResult(step, "PKGXP.MSI is installed", RunInstaller(L"/i ", path, L"/qr", NULL), 0);
    CheckReportWithDialogs(step, &kXp, &kWindowsXp);
    Remove(step, &kXp, &kWindowsXp);
}

static void RunChecks(void)
{
    static const PACKAGE *const packages[] = { &kXp, &kAny, &kNew, &kSeven };
    static WCHAR arguments[2 * PATH_CHARACTERS];
    const char *step;
    DWORD i;

    /* What an earlier run that was stopped may have left. */
    for (i = 0; i < sizeof(packages) / sizeof(packages[0]); i++) {
        g_installer.ConfigureProductEx(packages[i]->ProductCode, 0, INSTALLSTATE_ABSENT_, NULL);
        ForgetReport(packages[i]);
    }

    step = "a program that sees the running Windows";
    CheckResult(step, "PKGANY.MSI is installed", InstallByChild(&kAny, NULL), 0);
    CheckReport(step, &kAny, &g_running);
    step = "its product repaired with dialogs";
    CheckResult(step, "PKGANY.MSI", RepairByChild(&kAny, L"/dialogs", NULL), 0);
    CheckReportWithDialogs(step, &kAny, &g_running);
    step = "its product repaired by a program given Windows XP SP3";
    CheckResult(step, "PKGANY.MSI", RepairByChild(&kAny, L"/repair", L"WINXPSP3"), 0);
    CheckReport(step, &kAny, &kWindowsXp);
    Remove(step, &kAny, &kWindowsXp);

    CheckPackageForWindowsXp();

    step = "a program given Windows XP SP3";
    CheckResult(step, "PKGANY.MSI is installed", InstallByChild(&kAny, L"WINXPSP3"), 0);
    CheckReport(step, &kAny, &kWindowsXp);
    step = "right after it, a program that sees the running Windows";
    CheckResult(step, "PKGNEW.MSI, which removes it, is installed", InstallByChild(&kNew, NULL), 0);
    CheckReport(step, &kNew, &g_running);
    CheckGone("PKGANY.MSI for Windows XP, removed by the upgrade", &kAny, &kWindowsXp);
    Remove("PKGNEW.MSI", &kNew, &g_running);

    step = "a repair";
    CheckResult(step, "PKGANY.MSI is installed for Windows XP", InstallByChild(&kAny, L"WINXPSP3"), 0);
    CheckResult(step, "by a program that sees the running Windows", RepairByChild(&kAny, L"/repair", NULL), 0);
    CheckReport(step, &kAny, &kWindowsXp);
    step = "a repair with dialogs in msiexec.exe";
    ForgetReport(&kAny);
    /* (Not "/f": with it msiexec.exe ignores the properties behind it.) */
    CheckResult(step, "PKGANY.MSI", RunInstaller(L"/i ", kAny.ProductCode, L"REINSTALL=ALL REINSTALLMODE=omus /qr", NULL), 0);
    CheckReportWithDialogs(step, &kAny, &kWindowsXp);
    step = "a repair with dialogs in the program itself";
    CheckResult(step, "PKGANY.MSI", RepairByChild(&kAny, L"/dialogs", NULL), 0);
    CheckReportWithDialogs(step, &kAny, &kWindowsXp);
    Remove("PKGANY.MSI for Windows XP", &kAny, &kWindowsXp);

    step = "a product that is gone";
    CheckResult(step, "is a package like any other", InstallByChild(&kAny, NULL), 0);
    CheckReport(step, &kAny, &g_running);
    Remove(step, &kAny, &g_running);

    step = "msiexec.exe, started by a program given Windows XP SP3";
    ForgetReport(&kAny);
    CheckResult(step, "PKGANY.MSI is installed",
                Run(g_program, InstallArguments(arguments, L"/msiexec", &kAny), L"WINXPSP3", NULL), 0);
    CheckReport(step, &kAny, &kWindowsXp);
    Remove(step, &kAny, &kWindowsXp);
    step = "the same with dialogs in msiexec.exe, started by such a program";
    ForgetReport(&kAny);
    CheckResult(step, "PKGANY.MSI is installed",
                Run(g_program, InstallArguments(arguments, L"/msiexecdialogs", &kAny), L"WINXPSP3", NULL), 0);
    CheckReportWithDialogs(step, &kAny, &kWindowsXp);
    Remove(step, &kAny, &kWindowsXp);

    CheckRememberedProgram();
    CheckUpgrade();

    step = "a program given Windows Vista SP2";
    CheckResult(step, "PKGANY.MSI is installed", InstallByChild(&kAny, L"VISTASP2"), 0);
    CheckReport(step, &kAny, &kWindowsVista);
    Remove(step, &kAny, &kWindowsVista);

    CheckTwoAtOnce();
    CheckExSpoof("ExSpoof.exe with a package", L"/quiet /osver:5.1.2600 /sp:3", &kAny, &kWindowsXp);
    CheckExSpoof("ExSpoof.exe /newer with a package for Windows XP", L"/quiet /newer", &kXp, &kWindowsXp);
    CheckExSpoof("ExSpoof.exe /newer with a package for Windows 7", L"/quiet /newer", &kSeven, &kWindows7);
    CheckNewerNt();
    CheckAnalysis();
    CheckConditions();
    for (i = 0; i < sizeof(packages) / sizeof(packages[0]); i++) ForgetReport(packages[i]);
}

/* "/afterrestart": what PKGRST.MSI was told when Windows went on with it. */
static void CheckAfterRestart(void)
{
    static const char step[] = "after the restart";
    DWORD attempt;

    /* Windows starts it at the logon; give it time. */
    for (attempt = 0; attempt < RETRY_LIMIT && g_installer.QueryProductState(kRestart.ProductCode) != INSTALLSTATE_DEFAULT_; attempt++)
        Sleep(1000);
    Check(g_installer.QueryProductState(kRestart.ProductCode) == INSTALLSTATE_DEFAULT_, step, "PKGRST.MSI is installed", NULL, 0);
    CheckValue(step, &kRestart, L"AfterRestartTold", kWindowsXp.VersionNT);
    CheckValue(step, &kRestart, L"AfterRestartSeen", kWindowsXp.Seen);
    CheckValue(step, &kRestart, L"VersionNT", kWindowsXp.VersionNT);
    CheckValue(step, &kRestart, L"Choice", kWindowsXp.Choice);
    Remove("PKGRST.MSI", &kRestart, &kWindowsXp);
    ForgetReport(&kRestart);
}

/*---------------------------------------------------------------------------
  The command line.
---------------------------------------------------------------------------*/

/* The next argument, without its quotation marks; `rest` moves behind it. */
static BOOL NextArgument(LPCWSTR *rest, WCHAR *argument, DWORD capacity)
{
    LPCWSTR text = *rest;
    DWORD   length = 0;
    BOOL    isQuoted = FALSE;

    while (*text == ' ' || *text == '\t') text++;
    if (*text == 0) return FALSE;
    for (; *text != 0 && (isQuoted || (*text != ' ' && *text != '\t')); text++) {
        if (*text == '"') isQuoted = !isQuoted;
        else if (length + 1 < capacity) argument[length++] = *text;
    }
    argument[length] = 0;
    while (*text == ' ' || *text == '\t') text++;
    *rest = text;
    return TRUE;
}

void start(void)
{
    static WCHAR argument[PATH_CHARACTERS], package[PATH_CHARACTERS], action[64];
    LPCWSTR rest = GetCommandLineW();
    char    line[LINE_BYTES];
    DWORD   length;
    BOOL    withDialogs;
    void  (*checks)(void) = RunChecks;

    GetDesktopWindow();
    length = GetModuleFileNameW(NULL, g_program, MAX_PATH);
    Append(g_folder, g_program);
    while (length > 0 && g_folder[length - 1] != '\\') length--;
    g_folder[length] = 0;

    NextArgument(&rest, argument, PATH_CHARACTERS);           /* the program itself */
    if (NextArgument(&rest, argument, PATH_CHARACTERS)) {
        if (SameText(argument, L"/report") && NextArgument(&rest, package, PATH_CHARACTERS) && NextArgument(&rest, action, 64))
            ExitProcess(ReportSeenVersion(package, action));
        if (SameText(argument, L"/install") && NextArgument(&rest, package, PATH_CHARACTERS))
            ExitProcess(InstallHere(package, FALSE));
        if (SameText(argument, L"/installdialogs") && NextArgument(&rest, package, PATH_CHARACTERS))
            ExitProcess(InstallHere(package, TRUE));
        if (SameText(argument, L"/repair") && NextArgument(&rest, package, PATH_CHARACTERS))
            ExitProcess(RepairHere(package, FALSE));
        if (SameText(argument, L"/dialogs") && NextArgument(&rest, package, PATH_CHARACTERS))
            ExitProcess(RepairHere(package, TRUE));
        /* These three hand on what this program sees by themselves: the layer is
           in its environment, not named here. */
        withDialogs = SameText(argument, L"/msiexecdialogs");
        if ((withDialogs || SameText(argument, L"/msiexec")) && NextArgument(&rest, package, PATH_CHARACTERS)) {
            static WCHAR program[PATH_CHARACTERS], commandLine[4 * PATH_CHARACTERS];
            STARTUP startup;
            PROCESS process;
            DWORD   i;
            for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
            startup.Bytes = sizeof(startup);
            SystemProgram(program, L"msiexec.exe");
            AppendReporter(Append(Append(Append(commandLine, L"msiexec.exe /i \""), package),
                                  withDialogs ? L"\" /qr " : L"\" /qn "));
            if (!CreateProcessW(program, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process))
                ExitProcess(CHILD_DID_NOT_RUN);
            ExitProcess(ResultOf(&process));
        }
        if (SameText(argument, L"/start") && NextArgument(&rest, package, PATH_CHARACTERS)) {
            static WCHAR commandLine[4 * PATH_CHARACTERS];
            STARTUP startup;
            PROCESS process;
            DWORD   i;
            for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
            startup.Bytes = sizeof(startup);
            Append(Append(Append(Append(commandLine, L"\""), package), L"\" "), rest);
            if (!CreateProcessW(package, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process))
                ExitProcess(CHILD_DID_NOT_RUN);
            ExitProcess(ResultOf(&process));
        }
        if (SameText(argument, L"/restart"))
            ExitProcess(InstallByChild(&kRestart, L"WINXPSP3"));
        if (SameText(argument, L"/afterrestart"))    checks = CheckAfterRestart;
        else if (SameText(argument, L"/conditions")) checks = CheckConditions;
        else ExitProcess(CHILD_DID_NOT_RUN);
    }

    LearnRunningWindows();
    if (LoadInstaller()) checks();
    else Check(FALSE, "Windows Installer", "its functions", NULL, GetLastError());

    PutText(PutNumber(PutText(PutNumber(PutText(PutText(line, REPORT_PREFIX), "RESULT pass="), g_passed), " fail="), g_failed), "\r\n");
    Say(line);
    ExitProcess(g_failed);
}
