/*===========================================================================
  exmsi_analysis.c -- a package that refuses the Windows that runs and takes
                      another one is told the other one.

  Somebody opens a package for Windows XP in Windows Explorer; a setup program
  that sees Windows 2000 installs one. Nobody has chosen a Windows for it, and
  the package's launch conditions say no: "only for Windows XP". Until 2026-12-31
  ExWrapper's Setup gave msiexec.exe Windows XP for good. Such packages were
  installed then -- but every other package was told Windows XP, too: one that
  knows Windows 2000 as well took its parts for Windows XP, and one for Windows
  2000 alone refused.

  Now each package is asked, before its installation begins, whether it would
  refuse what it is going to be told, and whether another Windows would do
  (the versions of exverpresets.h, in that order; Windows XP SP3 comes first).
  Up to Windows Vista that goes by itself. What a package for a still newer
  Windows needs is mostly not there: it is told that one when the user has said
  so -- for the package, or by "Run as newer NT" for the program that brings it.
  Its launch conditions say so (exmsi_condition.c), as far as they are about
  Windows: one that is false on every Windows is about something else, and one
  that depends on something not known yet refuses nothing. The answer is noted
  like the choice of a program (exmsi_following.c), so the product is repaired
  and removed for the same Windows.

  The package is the file the engine has opened a moment ago. It is read with
  Windows Installer's own functions for databases, and only if it has the
  product code the engine asks about.
===========================================================================*/
#include "exmsi_private.h"
#include "exverpresets.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

/* A database, a view of one, a record; 0 is none. */
typedef DWORD EXM_HANDLE;
typedef struct _EXM_DATABASE_FUNCTIONS {
    UINT (WINAPI *OpenDatabase)(LPCWSTR path, LPCWSTR persist, EXM_HANDLE *database);
    UINT (WINAPI *DatabaseOpenView)(EXM_HANDLE database, LPCWSTR query, EXM_HANDLE *view);
    UINT (WINAPI *ViewExecute)(EXM_HANDLE view, EXM_HANDLE parameters);
    UINT (WINAPI *ViewFetch)(EXM_HANDLE view, EXM_HANDLE *record);
    UINT (WINAPI *RecordGetString)(EXM_HANDLE record, UINT field, LPWSTR text, DWORD *characters);
    UINT (WINAPI *CloseInstallerHandle)(EXM_HANDLE handle);
} EXM_DATABASE_FUNCTIONS;

#define EXM_OPEN_READ_ONLY         ((LPCWSTR)0)
#define EXM_CONDITION_CHARACTERS   1024u          /* a longer one is not asked */

static BOOL ExmLearnDatabaseFunctions(EXM_DATABASE_FUNCTIONS *functions)
{
    HMODULE engine = GetModuleHandleW(L"msi.dll");
    if (engine == NULL) return FALSE;
    *(FARPROC *)&functions->OpenDatabase         = GetProcAddress(engine, "MsiOpenDatabaseW");
    *(FARPROC *)&functions->DatabaseOpenView     = GetProcAddress(engine, "MsiDatabaseOpenViewW");
    *(FARPROC *)&functions->ViewExecute          = GetProcAddress(engine, "MsiViewExecute");
    *(FARPROC *)&functions->ViewFetch            = GetProcAddress(engine, "MsiViewFetch");
    *(FARPROC *)&functions->RecordGetString      = GetProcAddress(engine, "MsiRecordGetStringW");
    *(FARPROC *)&functions->CloseInstallerHandle = GetProcAddress(engine, "MsiCloseHandle");
    return functions->OpenDatabase != NULL && functions->DatabaseOpenView != NULL && functions->ViewExecute != NULL &&
           functions->ViewFetch != NULL && functions->RecordGetString != NULL && functions->CloseInstallerHandle != NULL;
}

/*---------------------------------------------------------------------------
  What a package knows of a Windows.
---------------------------------------------------------------------------*/
typedef struct _EXM_KNOWN_PROPERTIES {
    EXM_VERSION Windows;
    BOOL        IsInstalled;
} EXM_KNOWN_PROPERTIES;

static void ExmPutNumber(WCHAR *text, ULONG number)
{
    WCHAR digits[10];
    ULONG count = 0;
    do { digits[count++] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    while (count != 0) *text++ = digits[--count];
    *text = 0;
}

static BOOL ExmIsProperty(const WCHAR *name, const char *known)
{
    while (*known != 0 && *name == (WCHAR)*known) { name++; known++; }
    return *known == 0 && *name == 0;
}

/* (`capacity` is that of a value in a condition, far more than these need.) */
static BOOL ExmLookUpProperty(void *context, const WCHAR *name, WCHAR *value, ULONG capacity)
{
    static const char *const kNeverSetHere[] = { "Version9X", "VersionNT64", "Intel64", "Msix64", "MsiAMD64" };
    const EXM_KNOWN_PROPERTIES *known = (const EXM_KNOWN_PROPERTIES *)context;
    ULONG i;

    (void)capacity;
    value[0] = 0;
    if (ExmIsProperty(name, "VersionNT"))             { ExmPutNumber(value, ExmVersionNT(known->Windows)); return TRUE; }
    if (ExmIsProperty(name, "WindowsBuild"))          { ExmPutNumber(value, ExmWindowsBuild(known->Windows)); return TRUE; }
    if (ExmIsProperty(name, "ServicePackLevel"))      { ExmPutNumber(value, ExmServicePack(known->Windows)); return TRUE; }
    if (ExmIsProperty(name, "ServicePackLevelMinor")) { ExmPutNumber(value, 0); return TRUE; }
    if (ExmIsProperty(name, "Installed")) {
        if (known->IsInstalled) { value[0] = '1'; value[1] = 0; }     /* some text; nobody compares it */
        return TRUE;
    }
    for (i = 0; i < sizeof(kNeverSetHere) / sizeof(kNeverSetHere[0]); i++)
        if (ExmIsProperty(name, kNeverSetHere[i])) return TRUE;       /* 32 bits, and no Windows 95 */
    return FALSE;
}

/*---------------------------------------------------------------------------
  The package's conditions.
---------------------------------------------------------------------------*/
typedef struct _EXM_ANALYSIS {
    EXM_KNOWN_PROPERTIES Told;                   /* what the package is told if nothing is done */
    BOOL                 Refuses;                /* one of its conditions refuses that          */
    ULONG                Acceptable;             /* the presets no condition refuses, by bits    */
} EXM_ANALYSIS;

static EXM_VERSION ExmPresetVersion(ULONG preset)
{
    const EX_VER_PRESET *windows = &kExVerPresets[preset];
    return ExmPackVersion(windows->major, windows->minor, windows->build, windows->servicePack);
}

static void ExmAskCondition(const WCHAR *condition, EXM_ANALYSIS *analysis)
{
    EXM_KNOWN_PROPERTIES other = analysis->Told;
    ULONG preset, holds = 0;

    for (preset = 0; preset < (ULONG)EX_VER_PRESET_COUNT; preset++) {
        other.Windows = ExmPresetVersion(preset);
        if (ExmEvaluateCondition(condition, ExmLookUpProperty, &other) != ExmFalse) holds |= 1u << preset;
    }
    if (holds == 0) return;                      /* no Windows would help */
    analysis->Acceptable &= holds;
    if (ExmEvaluateCondition(condition, ExmLookUpProperty, &analysis->Told) == ExmFalse) analysis->Refuses = TRUE;
}

/* A text the first row of a query answers with; empty when there is none. */
static void ExmQueryText(const EXM_DATABASE_FUNCTIONS *functions, EXM_HANDLE database, LPCWSTR query,
                         WCHAR *text, DWORD characters)
{
    EXM_HANDLE view = 0, record;

    text[0] = 0;
    if (functions->DatabaseOpenView(database, query, &view) != 0) return;
    if (functions->ViewExecute(view, 0) == 0 && functions->ViewFetch(view, &record) == 0) {
        if (functions->RecordGetString(record, 1, text, &characters) != 0) text[0] = 0;
        functions->CloseInstallerHandle(record);
    }
    functions->CloseInstallerHandle(view);
}

static void ExmAskConditions(const EXM_DATABASE_FUNCTIONS *functions, EXM_HANDLE database, WCHAR *condition,
                             EXM_ANALYSIS *analysis)
{
    EXM_HANDLE view = 0, record;
    DWORD characters;

    /* (A package without launch conditions has no such table: the query fails.) */
    if (functions->DatabaseOpenView(database, L"SELECT `Condition` FROM `LaunchCondition`", &view) != 0) return;
    if (functions->ViewExecute(view, 0) == 0) {
        while (functions->ViewFetch(view, &record) == 0) {
            characters = EXM_CONDITION_CHARACTERS;
            if (functions->RecordGetString(record, 1, condition, &characters) == 0) ExmAskCondition(condition, analysis);
            functions->CloseInstallerHandle(record);
        }
    }
    functions->CloseInstallerHandle(view);
}

/* Whether a preset is told to a package that nobody has asked for it. */
static BOOL ExmIsToldUnasked(ULONG preset)
{
    const EX_VER_PRESET *windows = &kExVerPresets[preset];
    return windows->major < EX_VER_NEWEST_UNASKED_MAJOR ||
           (windows->major == EX_VER_NEWEST_UNASKED_MAJOR && windows->minor <= EX_VER_NEWEST_UNASKED_MINOR);
}

EXM_VERSION ExmVersionPackageAsksFor(const WCHAR *path, const WCHAR *productCode, EXM_VERSION told, BOOL isInstalled,
                                     BOOL mayBeAnyWindows)
{
    EXM_DATABASE_FUNCTIONS functions;
    EXM_ANALYSIS analysis;
    EXM_HANDLE   database = 0;
    WCHAR        text[EXM_CONDITION_CHARACTERS];
    ULONG        i;

    analysis.Told.Windows     = told;
    analysis.Told.IsInstalled = isInstalled;
    analysis.Refuses          = FALSE;
    analysis.Acceptable       = ~0u;
    if (!ExmLearnDatabaseFunctions(&functions) || functions.OpenDatabase(path, EXM_OPEN_READ_ONLY, &database) != 0)
        return EXM_NO_VERSION;
    ExmQueryText(&functions, database, L"SELECT `Value` FROM `Property` WHERE `Property`='ProductCode'",
                 text, EXM_PRODUCT_CODE_CAPACITY);
    for (i = 0; text[i] != 0 && text[i] == productCode[i]; i++) { }
    if (i != 0 && text[i] == productCode[i]) ExmAskConditions(&functions, database, text, &analysis);
    functions.CloseInstallerHandle(database);

    if (analysis.Refuses)
        for (i = 0; i < (ULONG)EX_VER_PRESET_COUNT; i++)
            if ((analysis.Acceptable & (1u << i)) != 0 && (mayBeAnyWindows || ExmIsToldUnasked(i)))
                return ExmPresetVersion(i);
    return EXM_NO_VERSION;
}
