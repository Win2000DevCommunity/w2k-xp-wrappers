/*===========================================================================
  printdrivertest.c -- PRNDRV.EXE: on-target test of Windows XP SP2's
                       AddPrinterDriverEx flag APD_COPY_FROM_DIRECTORY
                       (modules/exspool/exspool_driver.c on Windows 2000;
                       Windows XP SP3's own spooler on XP).

  A printer driver whose files are named by their full paths, in a folder of
  their own, is installed with APD_COPY_FROM_DIRECTORY: the spooler takes the
  files from there, and the printer driver directory (the "scratch"
  directory) is left as it was.

  The files are a copy of an installed version-3 driver's (the batch installs
  Windows' own "Generic / Text Only" first; any installed one serves), in a
  folder under the temporary folder, plus a file of the test's own,
  EXSDRVT.INI, named twice in the dependent files. A file of that name is put
  into the scratch directory beforehand, as another installation might have
  left it.

    add-wide             AddPrinterDriverExW(NULL, 3, ..., APD_COPY_NEW_FILES |
                         APD_COPY_FROM_DIRECTORY) succeeds; the driver is
                         listed, and the version directory holds the test's
                         EXSDRVT.INI;
    scratch-kept         the scratch directory holds the same files as
                         before, and its EXSDRVT.INI its own content;
    delete-wide          DeletePrinterDriverEx with DPD_DELETE_UNUSED_FILES
                         removes the driver and EXSDRVT.INI;
    add-ansi             the same through AddPrinterDriverExA (the scratch
                         directory's EXSDRVT.INI put there again first: removing
                         a driver with DPD_DELETE_UNUSED_FILES takes a file of that
                         name out of the scratch directory too, on Windows XP SP3
                         as on Windows 2000);
    remote-file          a driver file on another machine's share with the flag:
                         ERROR_INVALID_PARAMETER (XP's IsLocalFile), no network
                         access;
    invalid-level        level 5 with the flag: ERROR_INVALID_LEVEL;
    no-flag-needs-scratch the same files without the flag (information: the
                         spooler reads the scratch directory, where the files
                         are not; its answer is reported).

  One "PRNDRV: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "PRNDRV: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures. Run as an administrator.
===========================================================================*/
#include "excore.h"

typedef BYTE *LPBYTE;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI FindFirstFileW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI FindNextFileW(HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI FindClose(HANDLE);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT, SIZE_T);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, PBOOL);

/* user32: linked so that AppInit_DLLs loads ExWrapper's resident module into
   this program, as into any program with a window. */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define FILE_SHARE_READ_            0x00000001UL
#define CREATE_ALWAYS_              2UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES_    0xFFFFFFFFUL
#define FILE_ATTRIBUTE_DIRECTORY_   0x00000010UL
#define LMEM_ZEROINIT_              0x0040

#define APD_COPY_NEW_FILES_         0x00000008UL
#define APD_COPY_FROM_DIRECTORY_    0x00000010UL
#define DPD_DELETE_UNUSED_FILES_    0x00000001UL
#define ERROR_INVALID_LEVEL_        124UL

/* The test's own driver name and file (names the spooler has never seen). */
static const WCHAR kTestDriverWide[] = L"ExWrapper APD Test Driver";
static const char  kTestDriverAnsi[] = "ExWrapper APD Test Driver A";
static const WCHAR kTestFile[]       = L"EXSDRVT.INI";
static const char  kTestFileContent[]     = "[ExWrapper]\r\ncopy=from directory\r\n";
static const char  kScratchFileContent[]  = "[ExWrapper]\r\ncopy=left by another installation\r\n";

/* DRIVER_INFO_3W / A (winspool.h). */
typedef struct {
    DWORD  cVersion;
    LPWSTR pName, pEnvironment, pDriverPath, pDataFile, pConfigFile, pHelpFile, pDependentFiles,
           pMonitorName, pDefaultDataType;
} DRIVER_INFO_3W_;
typedef struct {
    DWORD  cVersion;
    LPSTR  pName, pEnvironment, pDriverPath, pDataFile, pConfigFile, pHelpFile, pDependentFiles,
           pMonitorName, pDefaultDataType;
} DRIVER_INFO_3A_;

typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR    cFileName[MAX_PATH];
    WCHAR    cAlternateFileName[14];
} WIN32_FIND_DATAW_;

typedef BOOL (WINAPI *PFN_AddPrinterDriverExW)(LPWSTR, DWORD, LPBYTE, DWORD);
typedef BOOL (WINAPI *PFN_AddPrinterDriverExA)(LPSTR, DWORD, LPBYTE, DWORD);
typedef BOOL (WINAPI *PFN_EnumPrinterDriversW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *PFN_DeletePrinterDriverExW)(LPWSTR, LPWSTR, LPWSTR, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_GetPrinterDriverDirectoryW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);

static struct {
    PFN_AddPrinterDriverExW        AddPrinterDriverExW;
    PFN_AddPrinterDriverExA        AddPrinterDriverExA;
    PFN_EnumPrinterDriversW        EnumPrinterDriversW;
    PFN_DeletePrinterDriverExW     DeletePrinterDriverExW;
    PFN_GetPrinterDriverDirectoryW GetPrinterDriverDirectoryW;
} g_spool;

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
    static const WCHAR serialPort[] = L"COM1";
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

static void EmitWide(LPCWSTR text)
{
    char narrow[MAX_PATH];
    int length = WideCharToMultiByte(CP_ACP, 0, text, -1, narrow, sizeof(narrow) - 1, NULL, NULL);
    narrow[length > 0 ? length - 1 : 0] = 0;
    Emit(narrow);
}

static void Report(const char *check, BOOL passed, const char *label, DWORD value)
{
    Emit(passed ? "PRNDRV: PASS " : "PRNDRV: FAIL ");
    Emit(check); Emit(" "); Emit(label); EmitUnsigned(value); Emit("\n");
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Strings and files.
---------------------------------------------------------------------------*/
static DWORD Length(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static WCHAR Upper(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c; }

static BOOL SameName(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && Upper(*first) == Upper(*second)) { first++; second++; }
    return *first == 0 && *second == 0;
}

static LPCWSTR FileNameOf(LPCWSTR path)
{
    LPCWSTR name = path;
    for (; *path != 0; path++) if (*path == '\\') name = path + 1;
    return name;
}

/* target = folder + "\" + name. */
static void Join(WCHAR *target, LPCWSTR folder, LPCWSTR name)
{
    DWORD f = Length(folder), n = Length(name), i;
    for (i = 0; i < f; i++) target[i] = folder[i];
    target[f] = '\\';
    for (i = 0; i <= n; i++) target[f + 1 + i] = name[i];
}

static BOOL WriteTextFile(LPCWSTR path, const char *text)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
    DWORD length = 0, written = 0;
    BOOL ok;
    if (file == INVALID_HANDLE_VALUE_) return FALSE;
    while (text[length] != 0) length++;
    ok = WriteFile(file, text, length, &written, NULL) && written == length;
    CloseHandle(file);
    return ok;
}

static BOOL FileHasText(LPCWSTR path, const char *text)
{
    char buffer[128];
    HANDLE file = CreateFileW(path, GENERIC_READ_, FILE_SHARE_READ_, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD length = 0, read = 0, i;
    BOOL same;
    if (file == INVALID_HANDLE_VALUE_) return FALSE;
    while (text[length] != 0) length++;
    same = ReadFile(file, buffer, sizeof(buffer), &read, NULL) && read == length;
    for (i = 0; same && i < length; i++) same = (buffer[i] == text[i]);
    CloseHandle(file);
    return same;
}

static BOOL Exists(LPCWSTR path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES_;
}

/*---------------------------------------------------------------------------
  The scratch directory's contents: a fingerprint of every file's name, size
  and last write time, compared before and after.
---------------------------------------------------------------------------*/
static DWORD ScratchFingerprint(LPCWSTR scratch, DWORD *count)
{
    WIN32_FIND_DATAW_ found;
    WCHAR pattern[MAX_PATH];
    DWORD hash = 2166136261UL, i;
    HANDLE search;
    Join(pattern, scratch, L"*");
    *count = 0;
    search = FindFirstFileW(pattern, &found);
    if (search == INVALID_HANDLE_VALUE_) return 0;
    do {
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY_) continue;
        /* XOR of each file's own hash: the order the files are listed in does not matter. */
        {
            DWORD fileHash = 2166136261UL;
            for (i = 0; found.cFileName[i] != 0; i++) fileHash = (fileHash ^ Upper(found.cFileName[i])) * 16777619UL;
            fileHash = (fileHash ^ found.nFileSizeLow) * 16777619UL;
            fileHash = (fileHash ^ found.ftLastWriteTime.dwLowDateTime) * 16777619UL;
            hash ^= fileHash;
        }
        (*count)++;
    } while (FindNextFileW(search, &found));
    FindClose(search);
    return hash;
}

/*---------------------------------------------------------------------------
  The installed drivers.
---------------------------------------------------------------------------*/
static BYTE *g_drivers;          /* DRIVER_INFO_3W array from EnumPrinterDriversW */
static DWORD g_driverCount;

static BOOL ListDrivers(void)
{
    DWORD needed = 0;
    if (g_drivers != NULL) { LocalFree(g_drivers); g_drivers = NULL; }
    g_driverCount = 0;
    g_spool.EnumPrinterDriversW(NULL, NULL, 3, NULL, 0, &needed, &g_driverCount);
    if (needed == 0) return TRUE;
    g_drivers = (BYTE *)LocalAlloc(LMEM_ZEROINIT_, needed);
    return g_drivers != NULL &&
           g_spool.EnumPrinterDriversW(NULL, NULL, 3, g_drivers, needed, &needed, &g_driverCount);
}

static DRIVER_INFO_3W_ *FindDriver(LPCWSTR name)
{
    DWORD i;
    for (i = 0; i < g_driverCount; i++) {
        DRIVER_INFO_3W_ *driver = (DRIVER_INFO_3W_ *)g_drivers + i;
        if (driver->pName != NULL && SameName(driver->pName, name)) return driver;
    }
    return NULL;
}

/* An installed version-3 driver whose files are all there to copy. */
static DRIVER_INFO_3W_ *SourceDriver(void)
{
    DWORD i;
    for (i = 0; i < g_driverCount; i++) {
        DRIVER_INFO_3W_ *driver = (DRIVER_INFO_3W_ *)g_drivers + i;
        LPCWSTR dependent = driver->pDependentFiles;
        BOOL complete = driver->cVersion == 3 && driver->pDriverPath && Exists(driver->pDriverPath) &&
                        driver->pDataFile && Exists(driver->pDataFile) &&
                        driver->pConfigFile && Exists(driver->pConfigFile);
        if (complete && driver->pHelpFile != NULL && driver->pHelpFile[0] != 0)
            complete = Exists(driver->pHelpFile);
        while (complete && dependent != NULL && *dependent != 0) {
            complete = Exists(dependent);
            dependent += Length(dependent) + 1;
        }
        if (complete) return driver;
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  The test's driver: the source driver's files copied into a folder of their
  own, and a DRIVER_INFO_3 naming them there.
---------------------------------------------------------------------------*/
static WCHAR g_folder[MAX_PATH];                 /* the files' folder        */
static WCHAR g_driverPath[MAX_PATH], g_dataFile[MAX_PATH], g_configFile[MAX_PATH], g_helpFile[MAX_PATH];
static WCHAR g_dependents[8192];                 /* full paths, then a NUL   */
static WCHAR g_copiedNames[64][MAX_PATH];        /* what to remove at the end */
static WCHAR g_sourceName[256];                  /* the source driver's name  */
static DWORD g_copiedCount;

/* Copy one file into the folder; path receives the copy's full path. */
static BOOL CopyIntoFolder(LPCWSTR source, WCHAR *path)
{
    Join(path, g_folder, FileNameOf(source));
    if (g_copiedCount < 64) Join(g_copiedNames[g_copiedCount++], g_folder, FileNameOf(source));
    return CopyFileW(source, path, FALSE);
}

static BOOL PrepareFiles(const DRIVER_INFO_3W_ *source)
{
    LPCWSTR dependent = source->pDependentFiles;
    WCHAR copy[MAX_PATH];
    DWORD position = 0, length, i;

    if (!CopyIntoFolder(source->pDriverPath, g_driverPath)) return FALSE;
    if (!CopyIntoFolder(source->pDataFile, g_dataFile)) return FALSE;
    if (!CopyIntoFolder(source->pConfigFile, g_configFile)) return FALSE;
    g_helpFile[0] = 0;
    if (source->pHelpFile != NULL && source->pHelpFile[0] != 0 && !CopyIntoFolder(source->pHelpFile, g_helpFile))
        return FALSE;
    while (dependent != NULL && *dependent != 0) {
        if (!CopyIntoFolder(dependent, copy)) return FALSE;
        length = Length(copy);
        for (i = 0; i <= length; i++) g_dependents[position + i] = copy[i];
        position += length + 1;
        dependent += Length(dependent) + 1;
    }
    /* The test's own file, named twice (a list may repeat a name). */
    Join(copy, g_folder, kTestFile);
    if (g_copiedCount < 64) Join(g_copiedNames[g_copiedCount++], g_folder, kTestFile);
    if (!WriteTextFile(copy, kTestFileContent)) return FALSE;
    length = Length(copy);
    for (i = 0; i <= length; i++) g_dependents[position + i] = copy[i];
    position += length + 1;
    for (i = 0; i <= length; i++) g_dependents[position + i] = copy[i];
    position += length + 1;
    g_dependents[position] = 0;
    return TRUE;
}

static void FillDriverInfo(DRIVER_INFO_3W_ *info, LPCWSTR name)
{
    info->cVersion = 3;
    info->pName = (LPWSTR)name;
    info->pEnvironment = NULL;
    info->pDriverPath = g_driverPath;
    info->pDataFile = g_dataFile;
    info->pConfigFile = g_configFile;
    info->pHelpFile = g_helpFile[0] != 0 ? g_helpFile : NULL;
    info->pDependentFiles = g_dependents;
    info->pMonitorName = NULL;
    info->pDefaultDataType = NULL;
}

/* A narrow copy of a wide string (or a list of strings), for the ANSI call. */
static LPSTR Narrow(LPCWSTR text, BOOL isList)
{
    DWORD length;
    LPSTR narrow;
    if (text == NULL) return NULL;
    if (isList) {
        LPCWSTR scan = text;
        while (*scan != 0) scan += Length(scan) + 1;
        length = (DWORD)(scan - text) + 1;
    } else {
        length = Length(text) + 1;
    }
    narrow = (LPSTR)LocalAlloc(LMEM_ZEROINIT_, length * 2 + 2);
    if (narrow != NULL) WideCharToMultiByte(CP_ACP, 0, text, (int)length, narrow, (int)(length * 2), NULL, NULL);
    return narrow;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
void start(void)
{
    HMODULE winspool;
    DRIVER_INFO_3W_ *source, info;
    WCHAR scratch[MAX_PATH], scratchTestFile[MAX_PATH], versionTestFile[MAX_PATH];
    DWORD needed = 0, beforeCount, afterCount, beforeHash, afterHash, error, i;
    BOOL ok;

    GetSystemMetrics(0);
    winspool = LoadLibraryW(L"winspool.drv");
    g_spool.AddPrinterDriverExW = (PFN_AddPrinterDriverExW)GetProcAddress(winspool, "AddPrinterDriverExW");
    g_spool.AddPrinterDriverExA = (PFN_AddPrinterDriverExA)GetProcAddress(winspool, "AddPrinterDriverExA");
    g_spool.EnumPrinterDriversW = (PFN_EnumPrinterDriversW)GetProcAddress(winspool, "EnumPrinterDriversW");
    g_spool.DeletePrinterDriverExW = (PFN_DeletePrinterDriverExW)GetProcAddress(winspool, "DeletePrinterDriverExW");
    g_spool.GetPrinterDriverDirectoryW = (PFN_GetPrinterDriverDirectoryW)GetProcAddress(winspool,
                                                                                       "GetPrinterDriverDirectoryW");
    if (winspool == NULL || !g_spool.AddPrinterDriverExW || !g_spool.AddPrinterDriverExA ||
        !g_spool.EnumPrinterDriversW || !g_spool.DeletePrinterDriverExW || !g_spool.GetPrinterDriverDirectoryW) {
        Report("spooler-functions", FALSE, "found=", 0);
        goto finish;
    }

    /* The source driver, the scratch directory, and the files' folder. */
    if (!ListDrivers() || (source = SourceDriver()) == NULL) {
        Report("source-driver", FALSE, "drivers=", g_driverCount);
        goto finish;
    }
    Emit("PRNDRV: INFO source-driver "); EmitWide(source->pName); Emit("\n");
    for (i = 0; source->pName[i] != 0 && i < 255; i++) g_sourceName[i] = source->pName[i];
    g_sourceName[i] = 0;
    if (!g_spool.GetPrinterDriverDirectoryW(NULL, NULL, 1, (LPBYTE)scratch, sizeof(scratch), &needed)) {
        Report("scratch-directory", FALSE, "error=", GetLastError());
        goto finish;
    }
    GetTempPathW(MAX_PATH, g_folder);
    {
        DWORD length = Length(g_folder);
        if (length > 0 && g_folder[length - 1] == '\\') g_folder[length - 1] = 0;
    }
    Join(g_folder, g_folder, L"EXSDRVT");
    CreateDirectoryW(g_folder, NULL);
    if (!PrepareFiles(source)) {
        Report("prepare-files", FALSE, "error=", GetLastError());
        goto cleanup;
    }

    /* A file of the test file's name in the scratch directory, as another
       installation could have left one. */
    Join(scratchTestFile, scratch, kTestFile);
    WriteTextFile(scratchTestFile, kScratchFileContent);
    beforeHash = ScratchFingerprint(scratch, &beforeCount);

    /* add-wide */
    FillDriverInfo(&info, kTestDriverWide);
    ok = g_spool.AddPrinterDriverExW(NULL, 3, (LPBYTE)&info, APD_COPY_NEW_FILES_ | APD_COPY_FROM_DIRECTORY_);
    error = ok ? 0 : GetLastError();
    Report("add-wide", ok, "error=", error);
    if (ok) {
        DRIVER_INFO_3W_ *added;
        ListDrivers();
        added = FindDriver(kTestDriverWide);
        Report("add-wide-listed", added != NULL, "found=", added != NULL);
        versionTestFile[0] = 0;
        if (added != NULL) {
            /* The version directory: where the driver's own file now is. */
            WCHAR folder[MAX_PATH];
            DWORD length = Length(added->pDriverPath), slash = 0;
            for (i = 0; i < length; i++) { folder[i] = added->pDriverPath[i]; if (folder[i] == '\\') slash = i; }
            folder[slash] = 0;
            Join(versionTestFile, folder, kTestFile);
            Report("add-wide-file-installed", FileHasText(versionTestFile, kTestFileContent), "same=",
                   FileHasText(versionTestFile, kTestFileContent));
        }
    }

    /* scratch-kept */
    afterHash = ScratchFingerprint(scratch, &afterCount);
    Report("scratch-kept-files", beforeHash == afterHash && beforeCount == afterCount, "count=", afterCount);
    Report("scratch-kept-content", FileHasText(scratchTestFile, kScratchFileContent), "same=",
           FileHasText(scratchTestFile, kScratchFileContent));

    /* delete-wide */
    if (ok) {
        BOOL deleted = g_spool.DeletePrinterDriverExW(NULL, NULL, (LPWSTR)kTestDriverWide, DPD_DELETE_UNUSED_FILES_, 0);
        Report("delete-wide", deleted, "error=", deleted ? 0 : GetLastError());
        if (versionTestFile[0] != 0) Report("delete-wide-file-removed", !Exists(versionTestFile), "exists=",
                                            Exists(versionTestFile));
        ListDrivers();
        Report("delete-wide-source-kept", FindDriver(g_sourceName) != NULL, "kept=", FindDriver(g_sourceName) != NULL);
    }

    /* add-ansi. Removing a driver with DPD_DELETE_UNUSED_FILES takes a file
       of the same name out of the printer driver directory too (Windows XP
       SP3's spooler and Windows 2000's alike), so the file another
       installation left is put there again first. */
    WriteTextFile(scratchTestFile, kScratchFileContent);
    beforeHash = ScratchFingerprint(scratch, &beforeCount);
    {
        DRIVER_INFO_3A_ ansi;
        WCHAR wideName[64];
        DWORD n;
        ansi.cVersion = 3;
        ansi.pName = (LPSTR)kTestDriverAnsi;
        ansi.pEnvironment = NULL;
        ansi.pDriverPath = Narrow(g_driverPath, FALSE);
        ansi.pDataFile = Narrow(g_dataFile, FALSE);
        ansi.pConfigFile = Narrow(g_configFile, FALSE);
        ansi.pHelpFile = g_helpFile[0] != 0 ? Narrow(g_helpFile, FALSE) : NULL;
        ansi.pDependentFiles = Narrow(g_dependents, TRUE);
        ansi.pMonitorName = NULL;
        ansi.pDefaultDataType = NULL;
        ok = g_spool.AddPrinterDriverExA(NULL, 3, (LPBYTE)&ansi, APD_COPY_NEW_FILES_ | APD_COPY_FROM_DIRECTORY_);
        Report("add-ansi", ok, "error=", ok ? 0 : GetLastError());
        afterHash = ScratchFingerprint(scratch, &afterCount);
        Report("scratch-kept-after-ansi", beforeHash == afterHash && beforeCount == afterCount, "count=", afterCount);
        Report("scratch-kept-content-after-ansi", FileHasText(scratchTestFile, kScratchFileContent), "same=",
               FileHasText(scratchTestFile, kScratchFileContent));
        for (n = 0; kTestDriverAnsi[n] != 0; n++) wideName[n] = (WCHAR)kTestDriverAnsi[n];
        wideName[n] = 0;
        if (ok) {
            ListDrivers();
            Report("add-ansi-listed", FindDriver(wideName) != NULL, "found=", FindDriver(wideName) != NULL);
            Report("delete-ansi", g_spool.DeletePrinterDriverExW(NULL, NULL, wideName, DPD_DELETE_UNUSED_FILES_, 0),
                   "error=", GetLastError());
        }
        if (ansi.pDriverPath) LocalFree(ansi.pDriverPath);
        if (ansi.pDataFile) LocalFree(ansi.pDataFile);
        if (ansi.pConfigFile) LocalFree(ansi.pConfigFile);
        if (ansi.pHelpFile) LocalFree(ansi.pHelpFile);
        if (ansi.pDependentFiles) LocalFree(ansi.pDependentFiles);
    }

    /* remote-file: XP's IsLocalFile refuses a driver file on another machine. */
    {
        static WCHAR remoteDriver[] = L"\\\\EXSNOHOST7\\DRIVERS\\EXSNONE.DLL";
        FillDriverInfo(&info, kTestDriverWide);
        info.pDriverPath = remoteDriver;
        ok = g_spool.AddPrinterDriverExW(NULL, 3, (LPBYTE)&info, APD_COPY_NEW_FILES_ | APD_COPY_FROM_DIRECTORY_);
        error = ok ? 0 : GetLastError();
        Report("remote-file", !ok && error == ERROR_INVALID_PARAMETER, "error=", error);
    }

    /* invalid-level */
    FillDriverInfo(&info, kTestDriverWide);
    ok = g_spool.AddPrinterDriverExW(NULL, 5, (LPBYTE)&info, APD_COPY_NEW_FILES_ | APD_COPY_FROM_DIRECTORY_);
    error = ok ? 0 : GetLastError();
    Report("invalid-level", !ok && error == ERROR_INVALID_LEVEL_, "error=", error);

    /* no-flag-needs-scratch: without the flag the spooler reads the scratch
       directory, where none of the files is (the test file taken out first):
       the call's answer is reported for comparison with Windows XP. */
    DeleteFileW(scratchTestFile);
    FillDriverInfo(&info, kTestDriverWide);
    ok = g_spool.AddPrinterDriverExW(NULL, 3, (LPBYTE)&info, APD_COPY_NEW_FILES_);
    error = ok ? 0 : GetLastError();
    Emit("PRNDRV: INFO no-flag-needs-scratch result="); EmitUnsigned(ok);
    Emit(" error="); EmitUnsigned(error); Emit("\n");
    if (ok) g_spool.DeletePrinterDriverExW(NULL, NULL, (LPWSTR)kTestDriverWide, DPD_DELETE_UNUSED_FILES_, 0);

cleanup:
    DeleteFileW(scratchTestFile);
    for (i = 0; i < g_copiedCount; i++) DeleteFileW(g_copiedNames[i]);
    RemoveDirectoryW(g_folder);

finish:
    Emit("PRNDRV: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
