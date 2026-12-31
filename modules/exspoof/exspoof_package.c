/*===========================================================================
  exspoof_package.c -- which Windows a Windows Installer package asks for.

  A program's file header says for which Windows it was linked. A package says
  it in its launch conditions, the rows of its LaunchCondition table:
      Installed OR (VersionNT >= 501 AND ServicePackLevel >= 2)
  Windows Installer evaluates them before it does anything else; when one is
  false it shows the text beside it and stops (error 1603). The expressions
  have a syntax of their own, and can ask for much besides the Windows version:
  a program that has to be there, an administrator. So they are not read here
  but asked: Windows Installer opens the package -- without running any of it
  --, is told one Windows after another, and says which conditions hold.

  A condition that is false for Windows 2000 and true for one of the Windows
  ExSpoof can present is about the Windows version. One that is false for all
  of them is about something else, which another version cannot help, and does
  not count.
===========================================================================*/
#include "exspoof_package.h"
#include "exverpresets.h"

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

/* Windows Installer's functions, as far as they are used. An INSTALLER_HANDLE
   is a package, a database, a view of one or a record; 0 is none. */
typedef DWORD INSTALLER_HANDLE;
static struct {
    int  (WINAPI *SetInternalUI)(int level, HANDLE *window);
    UINT (WINAPI *OpenPackageEx)(LPCWSTR path, DWORD options, INSTALLER_HANDLE *package);
    INSTALLER_HANDLE (WINAPI *GetActiveDatabase)(INSTALLER_HANDLE package);
    UINT (WINAPI *DatabaseOpenView)(INSTALLER_HANDLE database, LPCWSTR query, INSTALLER_HANDLE *view);
    UINT (WINAPI *ViewExecute)(INSTALLER_HANDLE view, INSTALLER_HANDLE parameters);
    UINT (WINAPI *ViewFetch)(INSTALLER_HANDLE view, INSTALLER_HANDLE *record);
    UINT (WINAPI *RecordGetString)(INSTALLER_HANDLE record, UINT field, LPWSTR text, DWORD *characters);
    UINT (WINAPI *SetProperty)(INSTALLER_HANDLE package, LPCWSTR name, LPCWSTR value);
    int  (WINAPI *EvaluateCondition)(INSTALLER_HANDLE package, LPCWSTR condition);
    UINT (WINAPI *GetSummaryInformation)(INSTALLER_HANDLE database, LPCWSTR path, UINT changes, INSTALLER_HANDLE *summary);
    UINT (WINAPI *SummaryGetProperty)(INSTALLER_HANDLE summary, UINT property, UINT *type, int *number, void *time,
                                      LPWSTR text, DWORD *characters);
    UINT (WINAPI *CloseInstallerHandle)(INSTALLER_HANDLE handle);
} g_installer;

static const struct { LPCSTR Name; FARPROC *Function; } kInstallerFunctions[] = {
    { "MsiSetInternalUI",      (FARPROC *)&g_installer.SetInternalUI },
    { "MsiOpenPackageExW",     (FARPROC *)&g_installer.OpenPackageEx },
    { "MsiGetActiveDatabase",  (FARPROC *)&g_installer.GetActiveDatabase },
    { "MsiDatabaseOpenViewW",  (FARPROC *)&g_installer.DatabaseOpenView },
    { "MsiViewExecute",        (FARPROC *)&g_installer.ViewExecute },
    { "MsiViewFetch",          (FARPROC *)&g_installer.ViewFetch },
    { "MsiRecordGetStringW",   (FARPROC *)&g_installer.RecordGetString },
    { "MsiSetPropertyW",       (FARPROC *)&g_installer.SetProperty },
    { "MsiEvaluateConditionW", (FARPROC *)&g_installer.EvaluateCondition },
    { "MsiGetSummaryInformationW",  (FARPROC *)&g_installer.GetSummaryInformation },
    { "MsiSummaryInfoGetPropertyW", (FARPROC *)&g_installer.SummaryGetProperty },
    { "MsiCloseHandle",        (FARPROC *)&g_installer.CloseInstallerHandle }
};

#define INSTALLUILEVEL_NONE               2
#define OPENPACKAGE_IGNOREMACHINESTATE    1u      /* only look at it */
#define SUMMARY_TEMPLATE                  7u      /* "platform;languages" */
#define CONDITION_TRUE                    1
#define CONDITION_NONE                    2       /* an empty one, which holds */
#define CONDITION_CHARACTERS              2048u   /* a longer one is not asked */

BOOL ExsPathIsPackage(const WCHAR *path)
{
    static const char kExtension[] = ".msi";
    ULONG length = 0, i;
    while (path[length] != 0) length++;
    if (length <= sizeof(kExtension) - 1) return FALSE;
    for (i = 0; i < sizeof(kExtension) - 1; i++) {
        WCHAR character = path[length - (sizeof(kExtension) - 1) + i];
        if (character >= 'A' && character <= 'Z') character = (WCHAR)(character - 'A' + 'a');
        if (character != (WCHAR)kExtension[i]) return FALSE;
    }
    return TRUE;
}

/* Whether a package is for x86 machines: "Intel", or nothing, is the platform
   in its summary information. (Windows Installer asks that only when it
   installs, not for a package that is looked at.) */
static BOOL IsForX86(INSTALLER_HANDLE database)
{
    static const char kX86[] = "Intel;";
    WCHAR text[64];
    DWORD characters = sizeof(text) / sizeof(text[0]);
    INSTALLER_HANDLE summary = 0;
    UINT  type;
    int   number;
    ULONG i;
    BYTE  time[8];
    BOOL  isKnown;

    if (g_installer.GetSummaryInformation(database, NULL, 0, &summary) != 0) return TRUE;
    text[0] = 0;
    isKnown = g_installer.SummaryGetProperty(summary, SUMMARY_TEMPLATE, &type, &number, time, text, &characters) == 0;
    g_installer.CloseInstallerHandle(summary);
    if (!isKnown || text[0] == 0 || text[0] == ';') return TRUE;
    for (i = 0; kX86[i] != 0; i++) if (text[i] != (WCHAR)kX86[i]) return FALSE;
    return TRUE;
}

static void PutProperty(INSTALLER_HANDLE package, LPCWSTR name, unsigned number)
{
    WCHAR text[12];
    int   position = 11;
    text[position] = 0;
    do { text[--position] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    g_installer.SetProperty(package, name, &text[position]);
}

/* What Windows Installer tells a package on the Windows of a preset. */
static void PresentWindows(INSTALLER_HANDLE package, const EX_VER_PRESET *windows)
{
    PutProperty(package, L"VersionNT", ExVerInstallerVersionNT(windows->major, windows->minor));
    PutProperty(package, L"WindowsBuild", ExVerInstallerBuild(windows->major, windows->build));
    PutProperty(package, L"ServicePackLevel", windows->servicePack);
}

/* The presets a condition holds for, a bit for each. */
static unsigned AskCondition(INSTALLER_HANDLE package, LPCWSTR condition)
{
    unsigned holds = 0;
    int preset, answer;
    for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++) {
        PresentWindows(package, &kExVerPresets[preset]);
        answer = g_installer.EvaluateCondition(package, condition);
        if (answer == CONDITION_TRUE || answer == CONDITION_NONE) holds |= 1u << preset;
    }
    return holds;
}

/* The first preset of the table that is acceptable and not older than another
   one -- or acceptable at all, when there is no such. (The table's first suits
   most programs.) */
static int FirstPreset(unsigned acceptable, int atLeast)
{
    int preset;
    for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++)
        if ((acceptable & (1u << preset)) != 0 && !ExVerIsOlder(preset, atLeast)) return preset;
    for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++)
        if ((acceptable & (1u << preset)) != 0) return preset;
    return atLeast;
}

static EXS_PACKAGE_ANSWER AskLaunchConditions(INSTALLER_HANDLE package, INSTALLER_HANDLE database, int atLeast,
                                              int *presetIndex)
{
    static WCHAR condition[CONDITION_CHARACTERS];
    INSTALLER_HANDLE view = 0, record;
    unsigned windows2000 = 0, acceptable = ~0u, holds;
    BOOL     asksForNewer = FALSE;
    DWORD    characters;
    int      preset;

    for (preset = 0; preset < EX_VER_PRESET_COUNT; preset++)
        if (kExVerPresets[preset].major == 5 && kExVerPresets[preset].minor == 0) windows2000 = 1u << preset;

    /* (A package without launch conditions has no such table, and the query fails.) */
    if (g_installer.DatabaseOpenView(database, L"SELECT `Condition` FROM `LaunchCondition`", &view) == 0 &&
        g_installer.ViewExecute(view, 0) == 0) {
        while (g_installer.ViewFetch(view, &record) == 0) {
            characters = CONDITION_CHARACTERS;
            if (g_installer.RecordGetString(record, 1, condition, &characters) == 0) {
                holds = AskCondition(package, condition);
                if (holds != 0) {                          /* (0: no Windows would help) */
                    acceptable &= holds;
                    if ((holds & windows2000) == 0) asksForNewer = TRUE;
                }
            }
            g_installer.CloseInstallerHandle(record);
        }
    }
    if (view != 0) g_installer.CloseInstallerHandle(view);
    *presetIndex = FirstPreset(acceptable, atLeast);
    return asksForNewer ? ExsPackageAsksForNewer : ExsPackageTakesWindows2000;
}

EXS_PACKAGE_ANSWER ExsAnalyzePackage(const WCHAR *path, int atLeast, int *presetIndex)
{
    HMODULE engine = LoadLibraryW(L"msi.dll");
    EXS_PACKAGE_ANSWER answer = ExsPackageUnreadable;
    INSTALLER_HANDLE package = 0, database;
    BOOL  hasAll = engine != NULL;
    ULONG i;
    int   formerLevel;

    for (i = 0; hasAll && i < sizeof(kInstallerFunctions) / sizeof(kInstallerFunctions[0]); i++) {
        *kInstallerFunctions[i].Function = GetProcAddress(engine, kInstallerFunctions[i].Name);
        if (*kInstallerFunctions[i].Function == NULL) hasAll = FALSE;
    }
    if (hasAll) {
        formerLevel = g_installer.SetInternalUI(INSTALLUILEVEL_NONE, NULL);
        if (g_installer.OpenPackageEx(path, OPENPACKAGE_IGNOREMACHINESTATE, &package) == 0) {
            database = g_installer.GetActiveDatabase(package);
            answer = IsForX86(database) ? AskLaunchConditions(package, database, atLeast, presetIndex)
                                        : ExsPackageForOtherProcessor;
            if (database != 0) g_installer.CloseInstallerHandle(database);
            g_installer.CloseInstallerHandle(package);
        }
        g_installer.SetInternalUI(formerLevel, NULL);
    }
    if (engine != NULL) FreeLibrary(engine);
    return answer;
}
