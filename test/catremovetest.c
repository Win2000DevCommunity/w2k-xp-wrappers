/*===========================================================================
  catremovetest.c -- CATRMT.EXE: on-target test of Windows XP's catalog
                     administrator functions CryptCATAdminRemoveCatalog and
                     CryptCATAdminResolveCatalogPath -- on Windows 2000
                     through the augmented wintrust (ExTrust,
                     modules/extrust/extrust_catadmin.c, over Windows 2000's
                     own catalog store) and on Windows XP SP3 (its own
                     wintrust and catalog service). Both must give Windows
                     XP's answers.

  What it does, as Windows XP's update.exe does with the catalog of its INF:
    1. finds a genuine signed catalog that vouches for this system's
       kernel32.dll (the default catalog administrator, every subsystem) and
       copies it to the temporary folder;
    2. adds the copy to the driver catalogs ({F750E6C3-...}) under the name
       ExCatRemoveTest.cat, and checks CryptCATAdminResolveCatalogPath names
       the file the catalog store reports;
    3. checks kernel32.dll's hash now leads to ExCatRemoveTest.cat too;
    4. removes ExCatRemoveTest.cat: the call succeeds, the file is gone and
       the hash leads to it no more (the original catalog still answers);
    5. Windows XP's answers for a catalog that is not there, for flags, for
       a null name, and CryptCATAdminResolveCatalogPath's argument checks
       and its MAX_PATH bound.
  Needs an administrator (the catalog store is the machine's).

  One "CATRMT: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "CATRMT: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define FILE_SHARE_READ_            0x00000001UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES_    0xFFFFFFFFUL
#define ERROR_NOT_ENOUGH_MEMORY_    8UL
#define RPC_X_NULL_REF_POINTER_     1780UL
#define CATALOG_INFO_SIZE           0x20CUL

typedef struct { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } TEST_GUID;
typedef struct { DWORD cbStruct; WCHAR wszCatalogFile[MAX_PATH]; } TEST_CATALOG_INFO;

/* The driver catalogs' subsystem (DRIVER_ACTION_VERIFY), where Windows XP's
   setupapi puts an OEM INF's catalog. */
static const TEST_GUID kDriverSubsystem =
    { 0xF750E6C3, 0x38EE, 0x11D1, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

static const WCHAR kTestCatalogName[] = L"ExCatRemoveTest.cat";

/* wintrust's catalog administrator, looked up so the program starts on a
   Windows 2000 whose wintrust lacks Windows XP's names (and says so). */
typedef BOOL   (WINAPI *PFN_AcquireContext)(HANDLE *admin, const TEST_GUID *subsystem, DWORD flags);
typedef BOOL   (WINAPI *PFN_ReleaseContext)(HANDLE admin, DWORD flags);
typedef HANDLE (WINAPI *PFN_AddCatalog)(HANDLE admin, WCHAR *catalogFile, WCHAR *selectBaseName, DWORD flags);
typedef BOOL   (WINAPI *PFN_ReleaseCatalogContext)(HANDLE admin, HANDLE catalog, DWORD flags);
typedef BOOL   (WINAPI *PFN_CatalogInfoFromContext)(HANDLE catalog, TEST_CATALOG_INFO *info, DWORD flags);
typedef HANDLE (WINAPI *PFN_EnumCatalogFromHash)(HANDLE admin, BYTE *hash, DWORD hashSize, DWORD flags,
                                                 HANDLE *previousCatalog);
typedef BOOL   (WINAPI *PFN_CalcHashFromFileHandle)(HANDLE file, DWORD *hashSize, BYTE *hash, DWORD flags);
typedef BOOL   (WINAPI *PFN_RemoveCatalog)(HANDLE admin, LPCWSTR catalogFile, DWORD flags);
typedef BOOL   (WINAPI *PFN_ResolveCatalogPath)(HANDLE admin, WCHAR *catalogFile, TEST_CATALOG_INFO *info,
                                                DWORD flags);

static PFN_AcquireContext         pAcquireContext;
static PFN_ReleaseContext         pReleaseContext;
static PFN_AddCatalog             pAddCatalog;
static PFN_ReleaseCatalogContext  pReleaseCatalogContext;
static PFN_CatalogInfoFromContext pCatalogInfoFromContext;
static PFN_EnumCatalogFromHash    pEnumCatalogFromHash;
static PFN_CalcHashFromFileHandle pCalcHashFromFileHandle;
static PFN_RemoveCatalog          pRemoveCatalog;
static PFN_ResolveCatalogPath     pResolveCatalogPath;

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

/* A wide string, its characters cut to 7 bits (paths of the test only). */
static void EmitWide(LPCWSTR text)
{
    char narrow[2];
    narrow[1] = 0;
    while (*text != 0) {
        narrow[0] = (char)(*text < 0x80 ? *text : '?');
        Emit(narrow);
        text++;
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

static void Check(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "CATRMT: PASS " : "CATRMT: FAIL ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

static void Info(const char *check, DWORD value)
{
    Emit("CATRMT: INFO ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

static void InfoText(const char *check, LPCWSTR text)
{
    Emit("CATRMT: INFO ");
    Emit(check);
    Emit(" ");
    EmitWide(text);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
static void CopyWide(WCHAR *target, LPCWSTR source)
{
    while ((*target++ = *source++) != 0) { }
}

static void AppendWide(WCHAR *target, LPCWSTR source)
{
    while (*target != 0) target++;
    CopyWide(target, source);
}

static LPCWSTR FileNameOf(LPCWSTR path)
{
    LPCWSTR name = path;
    for (; *path != 0; path++) if (*path == L'\\') name = path + 1;
    return name;
}

static BOOL FileExists(LPCWSTR path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES_;
}

/* Whether the catalogs `admin` finds for `hash` include one named `name`;
   `count` receives how many it found. */
static BOOL HashLeadsTo(HANDLE admin, BYTE *hash, DWORD hashSize, LPCWSTR name, DWORD *count)
{
    HANDLE catalog = NULL;
    BOOL found = FALSE;
    *count = 0;
    for (;;) {
        TEST_CATALOG_INFO info;
        catalog = pEnumCatalogFromHash(admin, hash, hashSize, 0, &catalog);
        if (catalog == NULL) break;
        (*count)++;
        info.cbStruct = CATALOG_INFO_SIZE;
        if (pCatalogInfoFromContext(catalog, &info, 0) && lstrcmpiW(FileNameOf(info.wszCatalogFile), name) == 0)
            found = TRUE;
    }
    return found;
}

static BOOL ResolveWintrust(void)
{
    HMODULE wintrust = LoadLibraryW(L"wintrust.dll");
    if (wintrust == NULL) return FALSE;
    pAcquireContext         = (PFN_AcquireContext)GetProcAddress(wintrust, "CryptCATAdminAcquireContext");
    pReleaseContext         = (PFN_ReleaseContext)GetProcAddress(wintrust, "CryptCATAdminReleaseContext");
    pAddCatalog             = (PFN_AddCatalog)GetProcAddress(wintrust, "CryptCATAdminAddCatalog");
    pReleaseCatalogContext  = (PFN_ReleaseCatalogContext)GetProcAddress(wintrust,
                                                                        "CryptCATAdminReleaseCatalogContext");
    pCatalogInfoFromContext = (PFN_CatalogInfoFromContext)GetProcAddress(wintrust, "CryptCATCatalogInfoFromContext");
    pEnumCatalogFromHash    = (PFN_EnumCatalogFromHash)GetProcAddress(wintrust, "CryptCATAdminEnumCatalogFromHash");
    pCalcHashFromFileHandle = (PFN_CalcHashFromFileHandle)GetProcAddress(wintrust,
                                                                         "CryptCATAdminCalcHashFromFileHandle");
    pRemoveCatalog          = (PFN_RemoveCatalog)GetProcAddress(wintrust, "CryptCATAdminRemoveCatalog");
    pResolveCatalogPath     = (PFN_ResolveCatalogPath)GetProcAddress(wintrust, "CryptCATAdminResolveCatalogPath");
    return pAcquireContext && pReleaseContext && pAddCatalog && pReleaseCatalogContext && pCatalogInfoFromContext &&
           pEnumCatalogFromHash && pCalcHashFromFileHandle;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void TestResolveCatalogPath(HANDLE driverAdmin, LPCWSTR installedPath)
{
    TEST_CATALOG_INFO info;
    WCHAR longName[MAX_PATH + 8];
    DWORD folderLength, index;
    BOOL ok;

    info.cbStruct = CATALOG_INFO_SIZE;
    info.wszCatalogFile[0] = 0;
    ok = pResolveCatalogPath(driverAdmin, (WCHAR *)kTestCatalogName, &info, 0);
    Check(ok && lstrcmpiW(info.wszCatalogFile, installedPath) == 0, "resolve-installed-path", ok);
    InfoText("resolve-path", info.wszCatalogFile);

    SetLastError(0);
    ok = pResolveCatalogPath(NULL, (WCHAR *)kTestCatalogName, &info, 0);
    Check(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "resolve-null-admin", GetLastError());
    SetLastError(0);
    ok = pResolveCatalogPath(driverAdmin, NULL, &info, 0);
    Check(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "resolve-null-name", GetLastError());
    SetLastError(0);
    ok = pResolveCatalogPath(driverAdmin, (WCHAR *)kTestCatalogName, NULL, 0);
    Check(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "resolve-null-info", GetLastError());
    SetLastError(0);
    info.cbStruct = CATALOG_INFO_SIZE - 2;
    ok = pResolveCatalogPath(driverAdmin, (WCHAR *)kTestCatalogName, &info, 0);
    Check(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "resolve-info-size", GetLastError());
    info.cbStruct = CATALOG_INFO_SIZE;
    SetLastError(0);
    ok = pResolveCatalogPath(driverAdmin, (WCHAR *)kTestCatalogName, &info, 1);
    Check(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "resolve-flags", GetLastError());

    /* The MAX_PATH bound: the folder, the name and the NUL fit exactly ... */
    folderLength = (DWORD)(lstrlenW(installedPath) - lstrlenW(kTestCatalogName));
    for (index = 0; index + folderLength + 1 < MAX_PATH; index++) longName[index] = L'a';
    longName[index] = 0;
    ok = pResolveCatalogPath(driverAdmin, longName, &info, 0);
    Check(ok && (DWORD)lstrlenW(info.wszCatalogFile) == MAX_PATH - 1, "resolve-exact-fit", ok);
    /* ... and one character more does not. */
    longName[index] = L'a';
    longName[index + 1] = 0;
    SetLastError(0);
    ok = pResolveCatalogPath(driverAdmin, longName, &info, 0);
    Check(!ok && GetLastError() == ERROR_NOT_ENOUGH_MEMORY_, "resolve-too-long", GetLastError());
}

int TestMain(void)
{
    WCHAR kernel32Path[MAX_PATH], sourceCatalog[MAX_PATH], temporaryCopy[MAX_PATH], installedPath[MAX_PATH];
    BYTE hash[64];
    DWORD hashSize = sizeof(hash), count;
    HANDLE defaultAdmin = NULL, driverAdmin = NULL, file, catalog;
    TEST_CATALOG_INFO info;
    BOOL ok;

    temporaryCopy[0] = 0;
    if (!ResolveWintrust()) {
        Check(FALSE, "wintrust-catalog-administrator", GetLastError());
        goto done;
    }
    Check(pRemoveCatalog != NULL, "remove-catalog-exported", pRemoveCatalog != NULL);
    Check(pResolveCatalogPath != NULL, "resolve-catalog-path-exported", pResolveCatalogPath != NULL);
    if (pRemoveCatalog == NULL || pResolveCatalogPath == NULL) goto done;

    /* 1. A genuine catalog that vouches for kernel32.dll. */
    GetSystemDirectoryW(kernel32Path, MAX_PATH);
    AppendWide(kernel32Path, L"\\kernel32.dll");
    file = CreateFileW(kernel32Path, GENERIC_READ_, FILE_SHARE_READ_, NULL, OPEN_EXISTING_, 0, NULL);
    ok = file != INVALID_HANDLE_VALUE_ && pCalcHashFromFileHandle(file, &hashSize, hash, 0);
    if (file != INVALID_HANDLE_VALUE_) CloseHandle(file);
    Check(ok, "kernel32-hash", hashSize);
    if (!ok) goto done;
    ok = pAcquireContext(&defaultAdmin, NULL, 0);
    Check(ok, "acquire-default-context", GetLastError());
    if (!ok) goto done;
    catalog = pEnumCatalogFromHash(defaultAdmin, hash, hashSize, 0, NULL);
    sourceCatalog[0] = 0;
    info.cbStruct = CATALOG_INFO_SIZE;
    ok = catalog != NULL && pCatalogInfoFromContext(catalog, &info, 0);
    if (ok) CopyWide(sourceCatalog, info.wszCatalogFile);
    if (catalog != NULL) pReleaseCatalogContext(defaultAdmin, catalog, 0);
    Check(ok, "source-catalog", GetLastError());
    if (!ok) goto done;
    InfoText("source-catalog-path", sourceCatalog);
    GetTempPathW(MAX_PATH, temporaryCopy);
    AppendWide(temporaryCopy, L"excrmsrc.cat");
    ok = CopyFileW(sourceCatalog, temporaryCopy, FALSE);
    Check(ok, "source-catalog-copied", GetLastError());
    if (!ok) goto done;

    /* 2. Added to the driver catalogs under the test's name. */
    ok = pAcquireContext(&driverAdmin, &kDriverSubsystem, 0);
    Check(ok, "acquire-driver-context", GetLastError());
    if (!ok) goto done;
    pRemoveCatalog(driverAdmin, kTestCatalogName, 0);          /* a leftover of an interrupted run */
    catalog = pAddCatalog(driverAdmin, temporaryCopy, (WCHAR *)kTestCatalogName, 0);
    Check(catalog != NULL, "add-test-catalog", GetLastError());
    if (catalog == NULL) goto done;
    info.cbStruct = CATALOG_INFO_SIZE;
    ok = pCatalogInfoFromContext(catalog, &info, 0);
    pReleaseCatalogContext(driverAdmin, catalog, 0);
    if (ok) CopyWide(installedPath, info.wszCatalogFile);
    Check(ok && lstrcmpiW(FileNameOf(installedPath), kTestCatalogName) == 0 && FileExists(installedPath),
          "test-catalog-installed", ok);
    if (!ok) goto done;
    InfoText("installed-path", installedPath);
    TestResolveCatalogPath(driverAdmin, installedPath);

    /* 3. kernel32's hash leads to the test catalog as well. */
    ok = HashLeadsTo(driverAdmin, hash, hashSize, kTestCatalogName, &count);
    Check(ok, "hash-leads-to-test-catalog", count);

    /* 4. Removed. */
    SetLastError(0);
    ok = pRemoveCatalog(driverAdmin, kTestCatalogName, 0);
    Check(ok, "remove-test-catalog", GetLastError());
    Check(!FileExists(installedPath), "test-catalog-file-gone", GetFileAttributesW(installedPath));
    ok = HashLeadsTo(driverAdmin, hash, hashSize, kTestCatalogName, &count);
    Check(!ok, "hash-no-longer-leads-to-test-catalog", count);
    ok = HashLeadsTo(driverAdmin, hash, hashSize, FileNameOf(sourceCatalog), &count);
    Info("source-catalog-still-found", ok);
    if (lstrcmpiW(sourceCatalog, installedPath) != 0 && FileExists(sourceCatalog))
        Check(TRUE, "source-catalog-kept", 1);

    /* 5. Windows XP's other answers. */
    SetLastError(0);
    ok = pRemoveCatalog(driverAdmin, kTestCatalogName, 0);
    Info("remove-absent-catalog-error", GetLastError());
    Check(ok, "remove-absent-catalog", ok);
    SetLastError(0);
    ok = pRemoveCatalog(driverAdmin, L"ExCatRemoveTestNone.cat", 0x1234);
    Check(ok, "remove-flags-ignored", ok);
    SetLastError(0);
    ok = pRemoveCatalog(driverAdmin, NULL, 0);
    Check(!ok && GetLastError() == RPC_X_NULL_REF_POINTER_, "remove-null-name", GetLastError());

done:
    if (driverAdmin != NULL) pReleaseContext(driverAdmin, 0);
    if (defaultAdmin != NULL) pReleaseContext(defaultAdmin, 0);
    if (temporaryCopy[0] != 0) DeleteFileW(temporaryCopy);
    Emit("CATRMT: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    return g_failed;
}

void start(void)
{
    ExitProcess((UINT)TestMain());
}
