/*===========================================================================
  xpsetupapitest.c -- XPSETUPT.EXE: on-target test of the setupapi functions
                      Windows XP exports under its own names, which ExWrapper
                      gives Windows 2000: the functions Windows XP renamed
                      (second names of Windows 2000's own setupapi functions,
                      the recipe's "synonym") and the ones whose code Windows
                      XP changed (ExSetup.dll, modules/exsetup/).

  Every function is looked up by name in setupapi.dll, as Microsoft's Package
  Installer (update.exe) does once it reads Windows XP's version, and called
  through that name:

    resolve-*        each Windows XP name is exported by setupapi;
    strtab-*         the string table through the pSetupStringTable* names:
                     interning (a string added again, in another case, keeps
                     its id), case-insensitive and case-sensitive lookups,
                     the stored (lower-cased) text, the id-to-text copy with a
                     buffer too small, extra data (with the string, read back,
                     replaced), the enumeration, a duplicate table;
    file-title-*     pSetupGetFileTitle points into the caller's path;
    memory-*         pSetupMalloc / pSetupRealloc / pSetupFree, copies made by
                     pSetupDuplicateString and the code-page conversions freed
                     by pSetupFree; pSetupConcatenatePaths with one separator
                     and with too small a buffer; pSetupCaptureAndConvertAnsiArg;
                     pSetupFreeStringArray;
    mapped-file      pSetupOpenAndMapFileForRead / pSetupUnmapAndCloseFile on
                     this program's own file;
    oem-location-*   pSetupInfIsFromOemLocation for the system's INF folder
                     and for the temporary folder;
    service-config   pSetupRetrieveServiceConfig for the event log service;
    privilege-*      pSetupDoesUserHavePrivilege, pSetupEnablePrivilege on and
                     off, pSetupIsUserAdmin (an administrator runs the test);
    flags-*          pSetupModifyGlobalFlags changes only the bits it names;
                     SetupSetNonInteractiveMode answers the previous state and
                     shows in the global flags; the flags are put back;
    catalog-*        pSetupVerifyCatalogFile on a system catalog (signed) and
                     on this program (not a catalog) answers as setupapi's own
                     VerifyCatalogFile; with PSPGF_AUTOFAIL_VERIFIES
                     TRUST_E_FAIL, for pSetupInstallCatalog too (nothing is
                     installed); PSPGF_MINIMAL_EMBEDDED cannot be switched on
                     (pSetupSetGlobalFlags, pSetupModifyGlobalFlags: Windows
                     XP pins the embedded bits), so the checks go on and a
                     file that is no catalog is not installed;
    policy-*         pSetupGetRealSystemTime answers each signing policy as
                     the machine keeps it (HKLM\Software\Microsoft\{Driver
                     Signing,Non-Driver Signing}\Policy) and the current time;
                     with no policy seed (Windows 2000), a request keyed with
                     seed 0 is answered as a question and changes nothing.

  The same verdicts print on Windows XP SP3 and on Windows 2000 + ExWrapper.
  Nothing on the machine is changed (the global flags are this process's own
  and are put back; no catalog is installed). Results on the console and COM1,
  "XPSETUP: PASS|FAIL <check>", "XPSETUP: RESULT pass=<n> fail=<m>"; the exit
  code is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) VOID    WINAPI GetSystemTime(SYSTEMTIME *);
__declspec(dllimport) HANDLE  WINAPI FindFirstFileW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI FindClose(HANDLE);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);

#define STD_OUTPUT_HANDLE_      ((DWORD)-11)
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define INVALID_HANDLE_VALUE_   ((HANDLE)(LONG_PTR)-1)
#define HKLM_                   ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_               0x00020019UL
#define REG_BINARY_             3u
#define REG_DWORD_              4u
#define CP_ACP_                 0u
#define SC_MANAGER_CONNECT_     0x0001UL
#define SERVICE_QUERY_CONFIG_   0x0001UL
#define TRUST_E_FAIL_           0x800B010Bu

#define STRTAB_CASE_INSENSITIVE_ 0x00000000u
#define STRTAB_CASE_SENSITIVE_   0x00000001u
#define PSPGF_NO_BACKUP_         0x00000002u
#define PSPGF_NONINTERACTIVE_    0x00000004u
#define PSPGF_MINIMAL_EMBEDDED_  0x00000040u
#define PSPGF_AUTOFAIL_VERIFIES_ 0x00000100u

typedef struct XS_FIND_DATA {                 /* WIN32_FIND_DATAW */
    DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[260]; WCHAR cAlternateFileName[14];
} XS_FIND_DATA;

typedef struct XS_QUERY_SERVICE_CONFIG {      /* QUERY_SERVICE_CONFIGW */
    DWORD dwServiceType, dwStartType, dwErrorControl;
    LPWSTR lpBinaryPathName, lpLoadOrderGroup;
    DWORD dwTagId;
    LPWSTR lpDependencies, lpServiceStartName, lpDisplayName;
} XS_QUERY_SERVICE_CONFIG;

/* setupapi's functions, by Windows XP's names. */
typedef BOOL  (WINAPI *PFN_StrTabEnumCallback)(PVOID table, LONG id, PCWSTR text, PVOID extra, UINT extraSize,
                                               LPARAM context);
typedef PVOID (WINAPI *PFN_StrTabInitialize)(void);
typedef PVOID (WINAPI *PFN_StrTabInitializeEx)(UINT extraSize, UINT reserved);
typedef LONG  (WINAPI *PFN_StrTabAddString)(PVOID table, PWSTR text, DWORD flags);
typedef LONG  (WINAPI *PFN_StrTabAddStringEx)(PVOID table, PWSTR text, DWORD flags, PVOID extra, UINT extraSize);
typedef LONG  (WINAPI *PFN_StrTabLookUpString)(PVOID table, PWSTR text, DWORD flags);
typedef LONG  (WINAPI *PFN_StrTabLookUpStringEx)(PVOID table, PWSTR text, DWORD flags, PVOID extra, UINT size);
typedef PWSTR (WINAPI *PFN_StrTabStringFromId)(PVOID table, LONG id);
typedef BOOL  (WINAPI *PFN_StrTabStringFromIdEx)(PVOID table, LONG id, PWSTR buffer, ULONG *bufferSize);
typedef BOOL  (WINAPI *PFN_StrTabExtraData)(PVOID table, LONG id, PVOID extra, UINT size);
typedef BOOL  (WINAPI *PFN_StrTabEnum)(PVOID table, PVOID extra, UINT extraSize, PFN_StrTabEnumCallback callback,
                                       LPARAM context);
typedef PVOID (WINAPI *PFN_StrTabDuplicate)(PVOID table);
typedef VOID  (WINAPI *PFN_StrTabDestroy)(PVOID table);
typedef PWSTR (WINAPI *PFN_GetFileTitle)(PCWSTR path);
typedef PVOID (WINAPI *PFN_Malloc)(DWORD size);
typedef PVOID (WINAPI *PFN_Realloc)(PVOID block, DWORD size);
typedef VOID  (WINAPI *PFN_Free)(PVOID block);
typedef PWSTR (WINAPI *PFN_DuplicateString)(PCWSTR text);
typedef PWSTR (WINAPI *PFN_MultiByteToUnicode)(PCSTR text, UINT codePage);
typedef PSTR  (WINAPI *PFN_UnicodeToMultiByte)(PCWSTR text, UINT codePage);
typedef DWORD (WINAPI *PFN_CaptureAndConvertAnsiArg)(PCSTR text, PWSTR *converted);
typedef VOID  (WINAPI *PFN_FreeStringArray)(PWSTR *array, DWORD count);
typedef BOOL  (WINAPI *PFN_ConcatenatePaths)(PWSTR target, PCWSTR path, DWORD targetSize, DWORD *required);
typedef DWORD (WINAPI *PFN_OpenAndMapFileForRead)(PCWSTR name, DWORD *size, HANDLE *file, HANDLE *mapping,
                                                  PVOID *base);
typedef BOOL  (WINAPI *PFN_UnmapAndCloseFile)(HANDLE file, HANDLE mapping, PVOID base);
typedef BOOL  (WINAPI *PFN_InfIsFromOemLocation)(PCWSTR infName, BOOL directoryOnly);
typedef DWORD (WINAPI *PFN_RetrieveServiceConfig)(HANDLE service, XS_QUERY_SERVICE_CONFIG **config);
typedef BOOL  (WINAPI *PFN_DoesUserHavePrivilege)(PCWSTR privilege);
typedef BOOL  (WINAPI *PFN_EnablePrivilege)(PCWSTR privilege, BOOL enable);
typedef BOOL  (WINAPI *PFN_IsUserAdmin)(void);
typedef DWORD (WINAPI *PFN_GetGlobalFlags)(void);
typedef VOID  (WINAPI *PFN_SetGlobalFlags)(DWORD flags);
typedef VOID  (WINAPI *PFN_ModifyGlobalFlags)(DWORD flags, DWORD values);
typedef BOOL  (WINAPI *PFN_GetNonInteractiveMode)(void);
typedef BOOL  (WINAPI *PFN_SetNonInteractiveMode)(BOOL nonInteractive);
typedef DWORD (WINAPI *PFN_VerifyCatalogFile)(PCWSTR catalog);
typedef DWORD (WINAPI *PFN_InstallCatalog)(PCWSTR catalog, PCWSTR baseName, PWSTR installedPath);
typedef VOID  (WINAPI *PFN_GetRealSystemTime)(SYSTEMTIME *time);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as tracegtest.c).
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

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15u]; value >>= 4; }
    Emit(text);
}

static void Verdict(BOOL passed, const char *check, const char *name, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPSETUP: PASS " : "XPSETUP: FAIL ");
    Emit(check);
    Emit(" "); Emit(name); Emit("="); EmitHex(value); Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("XPSETUP: INFO "); Emit(what); Emit("="); EmitHex(value); Emit("\n");
}

/*---------------------------------------------------------------------------
  Small string helpers (no C runtime).
---------------------------------------------------------------------------*/
static DWORD WideLength(PCWSTR text) { DWORD n = 0; while (text[n]) n++; return n; }

static BOOL WideEqual(PCWSTR a, PCWSTR b)
{
    DWORD i = 0;
    while (a[i] && a[i] == b[i]) i++;
    return a[i] == b[i];
}

static BOOL NarrowEqual(PCSTR a, PCSTR b)
{
    DWORD i = 0;
    while (a[i] && a[i] == b[i]) i++;
    return a[i] == b[i];
}

static void WideCopy(PWSTR target, PCWSTR source) { DWORD i = 0; do { target[i] = source[i]; } while (source[i++]); }

static void WideAppend(PWSTR target, PCWSTR source) { WideCopy(target + WideLength(target), source); }

/*---------------------------------------------------------------------------
  The functions under test.
---------------------------------------------------------------------------*/
static HMODULE g_setupapi;

static FARPROC Resolve(const char *name)
{
    FARPROC routine = GetProcAddress(g_setupapi, name);
    Verdict(routine != NULL, "resolve", name, (DWORD)(ULONG_PTR)routine);
    return routine;
}

/* String-table enumeration: count the strings and add up their ids. */
typedef struct XS_ENUM_TOTALS { DWORD count; DWORD idSum; DWORD extraSum; } XS_ENUM_TOTALS;

static BOOL WINAPI CountStrings(PVOID table, LONG id, PCWSTR text, PVOID extra, UINT extraSize, LPARAM context)
{
    XS_ENUM_TOTALS *totals = (XS_ENUM_TOTALS *)context;
    (void)table; (void)text;
    totals->count++;
    totals->idSum += (DWORD)id;
    if (extra != NULL && extraSize >= sizeof(DWORD)) totals->extraSum += *(DWORD *)extra;
    return TRUE;
}

static void TestStringTable(void)
{
    PFN_StrTabInitialize initialize = (PFN_StrTabInitialize)Resolve("pSetupStringTableInitialize");
    PFN_StrTabInitializeEx initializeEx = (PFN_StrTabInitializeEx)Resolve("pSetupStringTableInitializeEx");
    PFN_StrTabAddString addString = (PFN_StrTabAddString)Resolve("pSetupStringTableAddString");
    PFN_StrTabAddStringEx addStringEx = (PFN_StrTabAddStringEx)Resolve("pSetupStringTableAddStringEx");
    PFN_StrTabLookUpString lookUp = (PFN_StrTabLookUpString)Resolve("pSetupStringTableLookUpString");
    PFN_StrTabLookUpStringEx lookUpEx = (PFN_StrTabLookUpStringEx)Resolve("pSetupStringTableLookUpStringEx");
    PFN_StrTabStringFromId fromId = (PFN_StrTabStringFromId)Resolve("pSetupStringTableStringFromId");
    PFN_StrTabStringFromIdEx fromIdEx = (PFN_StrTabStringFromIdEx)Resolve("pSetupStringTableStringFromIdEx");
    PFN_StrTabExtraData getExtra = (PFN_StrTabExtraData)Resolve("pSetupStringTableGetExtraData");
    PFN_StrTabExtraData setExtra = (PFN_StrTabExtraData)Resolve("pSetupStringTableSetExtraData");
    PFN_StrTabEnum enumerate = (PFN_StrTabEnum)Resolve("pSetupStringTableEnum");
    PFN_StrTabDuplicate duplicate = (PFN_StrTabDuplicate)Resolve("pSetupStringTableDuplicate");
    PFN_StrTabDestroy destroy = (PFN_StrTabDestroy)Resolve("pSetupStringTableDestroy");
    WCHAR alpha[] = { 'A','l','p','h','a',0 }, alphaUpper[] = { 'A','L','P','H','A',0 };
    WCHAR alphaLower[] = { 'a','l','p','h','a',0 }, beta[] = { 'B','e','t','a',0 };
    WCHAR gamma[] = { 'G','a','m','m','a',0 }, gammaLower[] = { 'g','a','m','m','a',0 };
    WCHAR missing[] = { 'D','e','l','t','a',0 };
    WCHAR copy[16];
    ULONG copySize;
    DWORD extra, readBack;
    LONG idAlpha, idAlphaAgain, idBeta, idGamma;
    PVOID table, extraTable, duplicateTable;
    XS_ENUM_TOTALS totals = { 0, 0, 0 };
    PWSTR text;
    BOOL passed;

    if (!initialize || !initializeEx || !addString || !addStringEx || !lookUp || !lookUpEx || !fromId ||
        !fromIdEx || !getExtra || !setExtra || !enumerate || !duplicate || !destroy)
        return;

    /* A plain table: interning and lookups. */
    table = initialize();
    Verdict(table != NULL, "strtab-initialize", "table", (DWORD)(ULONG_PTR)table);
    if (table == NULL) return;
    idAlpha = addString(table, alpha, STRTAB_CASE_INSENSITIVE_);
    idBeta = addString(table, beta, STRTAB_CASE_INSENSITIVE_);
    idAlphaAgain = addString(table, alphaUpper, STRTAB_CASE_INSENSITIVE_);
    Verdict(idAlpha != -1 && idBeta != -1 && idAlpha != idBeta, "strtab-add", "idBeta", (DWORD)idBeta);
    Verdict(idAlphaAgain == idAlpha, "strtab-intern", "idAlphaAgain", (DWORD)idAlphaAgain);
    Verdict(lookUp(table, alphaUpper, STRTAB_CASE_INSENSITIVE_) == idAlpha, "strtab-lookup-insensitive",
            "id", (DWORD)idAlpha);
    Verdict(lookUp(table, missing, STRTAB_CASE_INSENSITIVE_) == -1, "strtab-lookup-missing", "id", 0);
    text = fromId(table, idAlpha);
    Verdict(text != NULL && WideEqual(text, alphaLower), "strtab-stored-lowercase", "first",
            text ? text[0] : 0);
    /* Case-sensitive: the stored text is lower case. */
    Verdict(lookUp(table, alphaLower, STRTAB_CASE_SENSITIVE_) == idAlpha &&
            lookUp(table, alphaUpper, STRTAB_CASE_SENSITIVE_) == -1, "strtab-lookup-sensitive", "id",
            (DWORD)idAlpha);
    /* The id-to-text copy: too small a buffer tells the size it needs. */
    copySize = 3;
    passed = !fromIdEx(table, idAlpha, copy, &copySize) && copySize == 6;
    Verdict(passed, "strtab-fromidex-small", "size", copySize);
    copySize = 16;
    passed = fromIdEx(table, idAlpha, copy, &copySize) && WideEqual(copy, alphaLower);
    Verdict(passed, "strtab-fromidex", "size", copySize);
    destroy(table);

    /* A table with extra data. */
    extraTable = initializeEx(sizeof(DWORD), 0);
    Verdict(extraTable != NULL, "strtab-initializeex", "table", (DWORD)(ULONG_PTR)extraTable);
    if (extraTable == NULL) return;
    extra = 0x12345678;
    idGamma = addStringEx(extraTable, gamma, STRTAB_CASE_INSENSITIVE_, &extra, sizeof(extra));
    extra = 0x0BADF00D;
    idBeta = addStringEx(extraTable, beta, STRTAB_CASE_INSENSITIVE_, &extra, sizeof(extra));
    /* (Each check is evaluated before its verdict prints the value it read.) */
    readBack = 0;
    passed = lookUpEx(extraTable, gammaLower, STRTAB_CASE_SENSITIVE_, &readBack, sizeof(readBack)) == idGamma &&
             readBack == 0x12345678;
    Verdict(passed, "strtab-lookupex-extra", "extra", readBack);
    extra = 0xCAFEBABE;
    readBack = 0;
    passed = setExtra(extraTable, idGamma, &extra, sizeof(extra)) &&
             getExtra(extraTable, idGamma, &readBack, sizeof(readBack)) && readBack == 0xCAFEBABE;
    Verdict(passed, "strtab-extra-replaced", "extra", readBack);
    readBack = 0;
    passed = enumerate(extraTable, &readBack, sizeof(readBack), CountStrings, (LPARAM)&totals) &&
             totals.count == 2 && totals.idSum == (DWORD)idGamma + (DWORD)idBeta &&
             totals.extraSum == 0xCAFEBABE + 0x0BADF00D;
    Verdict(passed, "strtab-enum", "count", totals.count);
    duplicateTable = duplicate(extraTable);
    readBack = 0;
    passed = duplicateTable != NULL &&
             lookUpEx(duplicateTable, gamma, STRTAB_CASE_INSENSITIVE_, &readBack, sizeof(readBack)) == idGamma &&
             readBack == 0xCAFEBABE;
    Verdict(passed, "strtab-duplicate", "extra", readBack);
    if (duplicateTable != NULL) destroy(duplicateTable);
    destroy(extraTable);
}

static void TestHelpers(void)
{
    static const WCHAR pathWithFolders[] = { 'C',':','\\','d','i','r','\\','f','i','l','e','.','t','x','t',0 };
    static const WCHAR bareName[] = { 'f','i','l','e','.','t','x','t',0 };
    static const WCHAR hello[] = { 'H','e','l','l','o',0 };
    static const WCHAR abc[] = { 'a','b','c',0 };
    static const WCHAR folderA[] = { 'C',':','\\','a',0 }, folderASlash[] = { 'C',':','\\','a','\\',0 };
    static const WCHAR leafB[] = { 'b',0 }, slashLeafB[] = { '\\','b',0 };
    static const WCHAR joined[] = { 'C',':','\\','a','\\','b',0 };
    PFN_GetFileTitle fileTitle = (PFN_GetFileTitle)Resolve("pSetupGetFileTitle");
    PFN_Malloc allocate = (PFN_Malloc)Resolve("pSetupMalloc");
    PFN_Realloc reallocate = (PFN_Realloc)Resolve("pSetupRealloc");
    PFN_Free release = (PFN_Free)Resolve("pSetupFree");
    PFN_DuplicateString duplicateString = (PFN_DuplicateString)Resolve("pSetupDuplicateString");
    PFN_MultiByteToUnicode toUnicode = (PFN_MultiByteToUnicode)Resolve("pSetupMultiByteToUnicode");
    PFN_UnicodeToMultiByte toMultiByte = (PFN_UnicodeToMultiByte)Resolve("pSetupUnicodeToMultiByte");
    PFN_CaptureAndConvertAnsiArg capture = (PFN_CaptureAndConvertAnsiArg)Resolve("pSetupCaptureAndConvertAnsiArg");
    PFN_FreeStringArray freeArray = (PFN_FreeStringArray)Resolve("pSetupFreeStringArray");
    PFN_ConcatenatePaths concatenate = (PFN_ConcatenatePaths)Resolve("pSetupConcatenatePaths");
    WCHAR buffer[32];
    DWORD required;
    PWSTR wide;
    PSTR narrow;
    PVOID block;
    PWSTR *array;
    BOOL passed;

    if (fileTitle) {
        Verdict(fileTitle(pathWithFolders) == pathWithFolders + 7, "file-title-path", "offset",
                (DWORD)(fileTitle(pathWithFolders) - pathWithFolders));
        Verdict(fileTitle(bareName) == bareName, "file-title-bare", "offset", (DWORD)(fileTitle(bareName) - bareName));
    }
    if (allocate && reallocate && release) {
        block = allocate(16);
        if (block) { ((BYTE *)block)[15] = 0x5A; block = reallocate(block, 64); }
        Verdict(block != NULL && ((BYTE *)block)[15] == 0x5A, "memory-malloc-realloc", "block",
                (DWORD)(ULONG_PTR)block);
        if (block) release(block);
    }
    if (duplicateString && release) {
        wide = duplicateString(hello);
        Verdict(wide != NULL && wide != hello && WideEqual(wide, hello), "memory-duplicate-string", "copy",
                (DWORD)(ULONG_PTR)wide);
        if (wide) release(wide);
    }
    if (toUnicode && toMultiByte && release) {
        wide = toUnicode("abc", CP_ACP_);
        narrow = toMultiByte(abc, CP_ACP_);
        Verdict(wide != NULL && WideEqual(wide, abc) && narrow != NULL && NarrowEqual(narrow, "abc"),
                "memory-code-page-conversions", "wide", (DWORD)(ULONG_PTR)wide);
        if (wide) release(wide);
        if (narrow) release(narrow);
    }
    if (capture && release) {
        wide = NULL;
        passed = capture("text", &wide) == 0 && wide != NULL && wide[0] == 't' && wide[3] == 't' && wide[4] == 0;
        Verdict(passed, "memory-capture-ansi-argument", "converted", (DWORD)(ULONG_PTR)wide);
        if (wide) release(wide);
    }
    if (freeArray && allocate && duplicateString) {
        array = (PWSTR *)allocate(2 * sizeof(PWSTR));
        if (array) {
            array[0] = duplicateString(hello);
            array[1] = duplicateString(abc);
            freeArray(array, 2);
        }
        Verdict(array != NULL, "memory-free-string-array", "array", (DWORD)(ULONG_PTR)array);
    }
    if (concatenate) {
        WideCopy(buffer, folderA);
        required = 0;
        passed = concatenate(buffer, leafB, 32, &required) && WideEqual(buffer, joined) && required == 7;
        Verdict(passed, "memory-concatenate-paths", "required", required);
        WideCopy(buffer, folderASlash);
        required = 0;
        passed = concatenate(buffer, slashLeafB, 32, &required) && WideEqual(buffer, joined);
        Verdict(passed, "memory-concatenate-one-separator", "required", required);
        WideCopy(buffer, folderA);
        required = 0;
        passed = !concatenate(buffer, leafB, 5, &required) && required == 7;
        Verdict(passed, "memory-concatenate-small", "required", required);
    }
}

static void TestFilesAndServices(void)
{
    static const WCHAR infFolder[] = { '\\','i','n','f','\\','m','a','c','h','i','n','e','.','i','n','f',0 };
    static const WCHAR oemInf[] = { 'o','e','m','t','e','s','t','.','i','n','f',0 };
    static const WCHAR eventLog[] = { 'E','v','e','n','t','l','o','g',0 };
    PFN_OpenAndMapFileForRead openAndMap = (PFN_OpenAndMapFileForRead)Resolve("pSetupOpenAndMapFileForRead");
    PFN_UnmapAndCloseFile unmapAndClose = (PFN_UnmapAndCloseFile)Resolve("pSetupUnmapAndCloseFile");
    PFN_InfIsFromOemLocation fromOem = (PFN_InfIsFromOemLocation)Resolve("pSetupInfIsFromOemLocation");
    PFN_RetrieveServiceConfig serviceConfig = (PFN_RetrieveServiceConfig)Resolve("pSetupRetrieveServiceConfig");
    PFN_Free release = (PFN_Free)GetProcAddress(g_setupapi, "pSetupFree");
    WCHAR path[300];
    DWORD size = 0, status;
    HANDLE file = NULL, mapping = NULL, manager, service;
    PVOID base = NULL;
    XS_QUERY_SERVICE_CONFIG *config = NULL;

    if (openAndMap && unmapAndClose && GetModuleFileNameW(NULL, path, 300)) {
        status = openAndMap(path, &size, &file, &mapping, &base);
        Verdict(status == 0 && base != NULL && size > 2 && ((BYTE *)base)[0] == 'M' && ((BYTE *)base)[1] == 'Z' &&
                unmapAndClose(file, mapping, base), "mapped-file", "size", size);
    }
    if (fromOem) {
        GetWindowsDirectoryW(path, 300);
        WideAppend(path, infFolder);
        Verdict(!fromOem(path, FALSE), "oem-location-system-inf", "answer", 0);
        GetTempPathW(260, path);
        WideAppend(path, oemInf);
        Verdict(fromOem(path, FALSE), "oem-location-temp", "answer", 1);
    }
    if (serviceConfig && release) {
        manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_);
        service = manager ? OpenServiceW(manager, eventLog, SERVICE_QUERY_CONFIG_) : NULL;
        status = service ? serviceConfig(service, &config) : 0xFFFFFFFFu;
        Verdict(status == 0 && config != NULL && config->lpBinaryPathName != NULL &&
                config->lpBinaryPathName[0] != 0, "service-config", "status", status);
        if (status == 0 && config) release(config);
        if (service) CloseServiceHandle(service);
        if (manager) CloseServiceHandle(manager);
    }
}

static void TestPrivileges(void)
{
    static const WCHAR changeNotify[] = { 'S','e','C','h','a','n','g','e','N','o','t','i','f','y',
                                          'P','r','i','v','i','l','e','g','e',0 };
    static const WCHAR shutdown[] = { 'S','e','S','h','u','t','d','o','w','n','P','r','i','v','i','l','e','g','e',0 };
    PFN_DoesUserHavePrivilege hasPrivilege = (PFN_DoesUserHavePrivilege)Resolve("pSetupDoesUserHavePrivilege");
    PFN_EnablePrivilege enablePrivilege = (PFN_EnablePrivilege)Resolve("pSetupEnablePrivilege");
    PFN_IsUserAdmin isUserAdmin = (PFN_IsUserAdmin)Resolve("pSetupIsUserAdmin");
    PFN_IsUserAdmin oldIsUserAdmin = (PFN_IsUserAdmin)GetProcAddress(g_setupapi, "IsUserAdmin");

    if (hasPrivilege) Verdict(hasPrivilege(changeNotify), "privilege-has-change-notify", "answer", 1);
    if (enablePrivilege)
        Verdict(enablePrivilege(shutdown, TRUE) && enablePrivilege(shutdown, FALSE), "privilege-enable-disable",
                "answer", 1);
    if (isUserAdmin) {
        BOOL answer = isUserAdmin();
        Verdict(answer, "privilege-is-user-admin", "answer", (DWORD)answer);
        if (oldIsUserAdmin) Info("is-user-admin-older-name", (DWORD)oldIsUserAdmin());
    }
}

static void TestGlobalFlags(void)
{
    PFN_GetGlobalFlags getFlags = (PFN_GetGlobalFlags)Resolve("pSetupGetGlobalFlags");
    PFN_SetGlobalFlags setFlags = (PFN_SetGlobalFlags)Resolve("pSetupSetGlobalFlags");
    PFN_ModifyGlobalFlags modifyFlags = (PFN_ModifyGlobalFlags)Resolve("pSetupModifyGlobalFlags");
    PFN_GetNonInteractiveMode getNonInteractive = (PFN_GetNonInteractiveMode)Resolve("SetupGetNonInteractiveMode");
    PFN_SetNonInteractiveMode setNonInteractive = (PFN_SetNonInteractiveMode)Resolve("SetupSetNonInteractiveMode");
    DWORD saved, flags;
    BOOL previous;

    if (!getFlags || !setFlags || !modifyFlags || !getNonInteractive || !setNonInteractive) return;
    saved = getFlags();
    Info("global-flags-at-start", saved);

    modifyFlags(PSPGF_NO_BACKUP_, PSPGF_NO_BACKUP_);
    flags = getFlags();
    Verdict((flags & PSPGF_NO_BACKUP_) && (flags & ~PSPGF_NO_BACKUP_) == (saved & ~PSPGF_NO_BACKUP_),
            "flags-modify-set", "flags", flags);
    modifyFlags(PSPGF_NO_BACKUP_, 0);
    flags = getFlags();
    Verdict(!(flags & PSPGF_NO_BACKUP_) && (flags & ~PSPGF_NO_BACKUP_) == (saved & ~PSPGF_NO_BACKUP_),
            "flags-modify-clear", "flags", flags);

    setFlags(saved & ~PSPGF_NONINTERACTIVE_);
    previous = setNonInteractive(TRUE);
    flags = getFlags();
    Verdict(!previous && getNonInteractive() && (flags & PSPGF_NONINTERACTIVE_), "flags-noninteractive-on",
            "flags", flags);
    previous = setNonInteractive(FALSE);
    flags = getFlags();
    Verdict(previous && !getNonInteractive() && !(flags & PSPGF_NONINTERACTIVE_), "flags-noninteractive-off",
            "flags", flags);
    setFlags(saved);
    Verdict(getFlags() == saved, "flags-restored", "flags", getFlags());
}

static void TestCatalogs(void)
{
    static const WCHAR catalogFolder[] = { '\\','C','a','t','R','o','o','t','\\','{','F','7','5','0','E','6','C','3',
        '-','3','8','E','E','-','1','1','D','1','-','8','5','E','5','-','0','0','C','0','4','F','C','2','9','5','E','E',
        '}','\\',0 };
    static const WCHAR catalogPattern[] = { '*','.','c','a','t',0 };
    static const WCHAR testName[] = { 'x','p','s','e','t','u','p','t','.','c','a','t',0 };
    PFN_VerifyCatalogFile verify = (PFN_VerifyCatalogFile)Resolve("pSetupVerifyCatalogFile");
    PFN_InstallCatalog install = (PFN_InstallCatalog)Resolve("pSetupInstallCatalog");
    PFN_VerifyCatalogFile olderVerify = (PFN_VerifyCatalogFile)GetProcAddress(g_setupapi, "VerifyCatalogFile");
    PFN_GetGlobalFlags getFlags = (PFN_GetGlobalFlags)GetProcAddress(g_setupapi, "pSetupGetGlobalFlags");
    PFN_SetGlobalFlags setFlags = (PFN_SetGlobalFlags)GetProcAddress(g_setupapi, "pSetupSetGlobalFlags");
    PFN_ModifyGlobalFlags modifyFlags = (PFN_ModifyGlobalFlags)GetProcAddress(g_setupapi, "pSetupModifyGlobalFlags");
    WCHAR folder[300], catalog[300], self[300], installed[300];
    XS_FIND_DATA found;
    HANDLE search;
    DWORD saved, answer, olderAnswer, notCatalogAnswer, flags;

    if (!verify || !install || !getFlags || !setFlags) return;
    GetSystemDirectoryW(folder, 260);
    WideAppend(folder, catalogFolder);
    WideCopy(catalog, folder);
    WideAppend(catalog, catalogPattern);
    search = FindFirstFileW(catalog, &found);
    if (search != INVALID_HANDLE_VALUE_) {
        FindClose(search);
        WideCopy(catalog, folder);
        WideAppend(catalog, found.cFileName);
        answer = verify(catalog);
        Verdict(answer == 0, "catalog-verify-system-catalog", "answer", answer);
        if (olderVerify) {
            olderAnswer = olderVerify(catalog);
            Verdict(olderAnswer == answer, "catalog-verify-as-older-name", "older", olderAnswer);
        }
    } else {
        Verdict(FALSE, "catalog-system-catalog-found", "error", 0);
    }
    GetModuleFileNameW(NULL, self, 300);
    answer = verify(self);
    notCatalogAnswer = answer;
    Verdict(answer != 0, "catalog-verify-not-a-catalog", "answer", answer);
    if (olderVerify) {
        olderAnswer = olderVerify(self);
        Verdict(olderAnswer == answer, "catalog-verify-not-a-catalog-as-older-name", "older", olderAnswer);
    }

    saved = getFlags();
    setFlags(saved | PSPGF_AUTOFAIL_VERIFIES_);
    answer = verify(catalog);
    Verdict(answer == TRUST_E_FAIL_, "catalog-verify-autofail", "answer", answer);
    answer = install(self, testName, installed);
    Verdict(answer == TRUST_E_FAIL_, "catalog-install-autofail", "answer", answer);
    /* The embedded bits are pinned: Windows XP's setupapi keeps
       PSPGF_MINIMAL_EMBEDDED and PSPGF_NO_SCE_EMBEDDED as they were when it
       loaded, whatever a caller sets -- so "embedded" cannot be switched on to
       skip the checks, and the catalog functions go on checking. */
    setFlags((saved & ~PSPGF_AUTOFAIL_VERIFIES_) | PSPGF_MINIMAL_EMBEDDED_);
    flags = getFlags();
    Verdict(!(flags & PSPGF_MINIMAL_EMBEDDED_), "flags-embedded-pinned-set", "flags", flags);
    if (modifyFlags) {
        modifyFlags(PSPGF_MINIMAL_EMBEDDED_, PSPGF_MINIMAL_EMBEDDED_);
        flags = getFlags();
        Verdict(!(flags & PSPGF_MINIMAL_EMBEDDED_), "flags-embedded-pinned-modify", "flags", flags);
    }
    answer = verify(self);
    Verdict(answer == notCatalogAnswer, "catalog-verify-still-checks", "answer", answer);
    answer = install(self, testName, installed);
    Verdict(answer != 0, "catalog-install-not-a-catalog", "answer", answer);
    WideCopy(catalog, folder);
    WideAppend(catalog, testName);
    search = FindFirstFileW(catalog, &found);
    if (search != INVALID_HANDLE_VALUE_) FindClose(search);
    Verdict(search == INVALID_HANDLE_VALUE_, "catalog-nothing-installed", "found",
            search != INVALID_HANDLE_VALUE_);
    setFlags(saved);
}

/* The machine's signing policy as the registry keeps it (REG_BINARY byte or
   REG_DWORD; anything else, or none, ignore). */
static DWORD RegistryPolicy(BOOL driverSigning)
{
    static const WCHAR driverKey[] = { 'S','o','f','t','w','a','r','e','\\','M','i','c','r','o','s','o','f','t','\\',
                                       'D','r','i','v','e','r',' ','S','i','g','n','i','n','g',0 };
    static const WCHAR nonDriverKey[] = { 'S','o','f','t','w','a','r','e','\\','M','i','c','r','o','s','o','f','t','\\',
                                          'N','o','n','-','D','r','i','v','e','r',' ','S','i','g','n','i','n','g',0 };
    static const WCHAR policyValue[] = { 'P','o','l','i','c','y',0 };
    HANDLE key;
    DWORD type = 0, value = 0, size = sizeof(value);
    if (RegOpenKeyExW(HKLM_, driverSigning ? driverKey : nonDriverKey, 0, KEY_READ_, &key) != 0) return 0;
    if (RegQueryValueExW(key, policyValue, NULL, &type, (BYTE *)&value, &size) != 0) value = 0;
    else if (type == REG_BINARY_ && size >= 1) value &= 0xFF;
    else if (!(type == REG_DWORD_ && size == 4)) value = 0;
    RegCloseKey(key);
    return value <= 2 ? value : 0;
}

static DWORD PolicySeed(void)
{
    static const WCHAR seedKey[] = { 'S','y','s','t','e','m','\\','W','P','A','\\','P','n','P',0 };
    static const WCHAR seedValue[] = { 's','e','e','d',0 };
    HANDLE key;
    DWORD type = 0, value = 0, size = sizeof(value);
    if (RegOpenKeyExW(HKLM_, seedKey, 0, KEY_READ_, &key) != 0) return 0;
    if (RegQueryValueExW(key, seedValue, NULL, &type, (BYTE *)&value, &size) != 0 || type != REG_DWORD_) value = 0;
    RegCloseKey(key);
    return value;
}

/* Decode the policy pSetupGetRealSystemTime hides in wMilliseconds. */
static DWORD DecodePolicy(WORD milliseconds) { return ((((DWORD)milliseconds + 2) >> 2) ^ 0xFFFFFFFEu) & 3; }

static void TestPolicyChannel(void)
{
    PFN_GetRealSystemTime realTime = (PFN_GetRealSystemTime)Resolve("pSetupGetRealSystemTime");
    SYSTEMTIME answer, now;
    DWORD driverBefore, policy;
    BYTE *clear;
    DWORD i;

    if (!realTime) return;
    for (i = 0; i < 2; i++) {
        BOOL driverSigning = (i == 0);
        clear = (BYTE *)&answer;
        for (policy = 0; policy < sizeof(answer); policy++) clear[policy] = 0xCC;
        answer.wDayOfWeek = driverSigning ? 4 : 0;
        realTime(&answer);
        policy = DecodePolicy(answer.wMilliseconds);
        Verdict(policy == RegistryPolicy(driverSigning), driverSigning ? "policy-driver-signing"
                                                                        : "policy-non-driver-signing",
                "policy", policy);
    }
    GetSystemTime(&now);
    Verdict(answer.wYear == now.wYear && answer.wMonth == now.wMonth && answer.wDay == now.wDay,
            "policy-answer-is-the-time", "year", answer.wYear);
    Info("policy-seed-present", PolicySeed() != 0);
    if (PolicySeed() == 0) {
        /* No seed: a request keyed with 0 is a question, and changes nothing. */
        driverBefore = RegistryPolicy(TRUE);
        clear = (BYTE *)&answer;
        for (policy = 0; policy < sizeof(answer); policy++) clear[policy] = 0;
        answer.wDayOfWeek = 4;
        answer.wMilliseconds = (WORD)(((driverBefore + 1) % 3) << 10);
        realTime(&answer);
        policy = DecodePolicy(answer.wMilliseconds);
        Verdict(policy == driverBefore && RegistryPolicy(TRUE) == driverBefore, "policy-unkeyed-request",
                "policy", policy);
    }
}

void start(void)
{
    static const WCHAR setupapiName[] = { 's','e','t','u','p','a','p','i','.','d','l','l',0 };
    g_setupapi = LoadLibraryW(setupapiName);
    if (g_setupapi == NULL) {
        Emit("XPSETUP: FAIL load setupapi.dll\n");
        ExitProcess(1);
    }
    TestStringTable();
    TestHelpers();
    TestFilesAndServices();
    TestPrivileges();
    TestGlobalFlags();
    TestCatalogs();
    TestPolicyChannel();
    Resolve("pSetupGetInfSections");
    Resolve("pSetupCenterWindowRelativeToParent");
    Resolve("pSetupOutOfMemory");
    Resolve("pSetupAcquireSCMLock");
    Resolve("pSetupAppendStringToMultiSz");
    Emit("XPSETUP: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
