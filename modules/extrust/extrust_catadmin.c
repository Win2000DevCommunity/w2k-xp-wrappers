/*===========================================================================
  extrust_catadmin.c -- Windows XP's catalog administrator functions that
                        Windows 2000's wintrust lacks, over Windows 2000's
                        own catalog store:
                          CryptCATAdminRemoveCatalog
                          CryptCATAdminResolveCatalogPath
                        and Windows XP's rule for the catalogs
                        CryptCATAdminEnumCatalogFromHash returns.

  WHO NEEDS THEM
  --------------
  Windows XP's package installer, update.exe (6.3.4.0 in the Windows Imaging
  Component the .NET Framework 3.0 installs, and in every Windows XP update
  of its generation), trusts its own INF by copying it as an OEM INF with
  its catalog (SetupCopyOEMInf: the catalog is added to the driver catalogs
  as oemN.cat) and removes that catalog again at the end. It looks for
  wintrust's CryptCATAdminRemoveCatalog first (update.exe IsEmptyCatNeeded,
  0x01071E77); only when it is missing does it fall back to Windows 2000's
  way -- replacing the catalog with an empty one, "empty.cat", which only
  Windows 2000 packages carry. Packages for Windows XP have none, so on
  Windows 2000 that fallback copied a file that does not exist, the
  catalog could not be removed and the Windows Imaging Component -- and with
  it the .NET Framework 3.0 -- failed with error 1603 ("Fatal error during
  installation"; dd_WIC.txt: "UpdSpDecompressOrCopyFile error:
  c:\winnt\oem0.cat, Error = 2", "InstallCatalogFile: VerifyCatalogFile
  failed for c:\winnt\oem0.cat; error=0x80092003").

  THE CATALOG STORE ON THE TWO SYSTEMS
  ------------------------------------
  A catalog (.cat) is a signed list of file hashes. The catalog administrator
  keeps, per SUBSYSTEM -- a GUID: the driver catalogs are
  {F750E6C3-38EE-11D1-85E5-00C04FC295EE}, the system catalogs
  {127D0A1D-4EF2-11D1-8608-00C04FC295EE} -- the installed catalog files in
  <system folder>\CatRoot\{subsystem}\ and an index from member hash to
  catalog, through which WinVerifyTrust finds the catalog that vouches for a
  file.

  Windows 2000 (wintrust 5.131.2195.6824, Update Rollup 1): wintrust keeps
  the index itself, in every process, in small databases of its own
  "CBFILE" format (a .cbk key file and a .cbd data file each), each guarded
  by a named mutex of the database's name:
      CatRoot\SYSMAST          the subsystems           (key: the GUID)
      CatRoot\{sub}\CATMAST    the catalogs added       (key: a number)
      CatRoot\{sub}\HASHMAST   member hash -> catalog   (key: the SHA-1 hash;
                                                         data: the name)
  CryptCATAdminAddCatalog (0x769497FB) copies the catalog file into the
  subsystem's folder, then has its exported CatalogCompactHashDatabase
  (0x76948E63) rewrite HASHMAST without the entries of the catalog of that
  name -- and without those of any catalog whose file is gone --, adds the
  new members and compacts again. CryptCATAdminEnumCatalogFromHash
  (0x76949593) answers from HASHMAST alone. CATMAST only numbers the
  catalogs ever added (a catalog added without a name is named "%08lX.CAT"
  after its number); no lookup reads it.

  Windows XP (wintrust 5.131.2600.5512, cryptsvc 5.1.2600.5512): the index
  moved into the Cryptographic Services service (CatRoot2, an ESE database);
  wintrust asks the service over RPC.
    CryptCATAdminRemoveCatalog (wintrust 0x76C4DABA) sends the subsystem and
    the name, ignoring its flags (a null name is refused by the RPC stub:
    RPC_X_NULL_REF_POINTER). The service (s_SSCatDBDeleteCatalog, cryptsvc
    0x76CEB969), impersonating the caller:
      1. joins the subsystem's folder and the name AS GIVEN -- the file it
         will delete (_CATDBConstructWSTRPath 0x76CE1ADD: a '\' between them
         unless the folder ends in one);
      2. removes from the index the catalog named by the name's FINAL
         component, after the last '\' or ':' (each member hash forgets it,
         the catalog-name tables drop it; when it cannot read the catalog
         file it drops the name only); a database failure ends the call with
         its error, the file untouched (no error at all: E_UNEXPECTED);
      3. deletes the file; one it cannot delete -- for any reason but its
         not being there -- it renames to a temporary name in the CatRoot
         folder (GetTempFileName "TMP", _CatDBMoveInUseFileToTempLocation
         0x76CE7033), recorded for the service to delete later; whether that
         works or not, and a file that is not there,
      4. the call succeeds.
    CryptCATAdminResolveCatalogPath (wintrust 0x76C4DC41): the administrator
    context, the name and the CATALOG_INFO (its cbStruct 0x20C) must be
    there and the flags 0, else ERROR_INVALID_PARAMETER; when the folder,
    the name and the terminating NUL fit in MAX_PATH characters the
    CATALOG_INFO receives the folder followed by the name and the call
    succeeds, otherwise it fails with ERROR_NOT_ENOUGH_MEMORY.

  HOW WINDOWS XP'S FUNCTIONS ARE GIVEN HERE
  -----------------------------------------
  Windows 2000's member-hash index can only be rewritten whole, and only
  when no process has it open: every process that looked a hash up keeps
  its HASHMAST open as long as its administrator context lives -- the .cbk
  and .cbd files open without delete sharing and mapped, the HASHMAST
  mutex created by the first of them with a DACL that grants everyone
  SYNCHRONIZE only (wintrust 0x7695006C, 0x76950E56). Its own compaction
  then fails (the mutex cannot be opened for all access, the files cannot
  be replaced), which Windows 2000's CryptCATAdminAddCatalog ignores. So a
  catalog is removed here in Windows 2000's terms, with Windows XP's answers:

    2. the index forgets the catalog when it can be rewritten now -- the
       exported CatalogCompactHashDatabase for the subsystem's HASHMAST,
       excluding the catalog's name, under HASHMAST's own mutex, as Windows
       2000's CryptCATAdminAddCatalog does for a catalog it replaces; when
       the index is in use elsewhere it is left for later: an entry whose
       catalog file is gone is dead by Windows 2000's own rule -- its
       compaction drops every such entry (CHashDbCompactor's
       CatalogFileExists) the next time it runs;
    3. the file goes, as on Windows XP (set aside under a temporary name
       when it cannot be deleted; with no service to delete such a file
       later, Windows 2000's session manager deletes it at the next restart,
       MoveFileEx MOVEFILE_DELAY_UNTIL_REBOOT);
    4. the call succeeds once the catalog is out of use either way -- the
       index rewritten without it, or its file gone; only when neither could
       be done (a caller who may not change the catalog store) it fails with
       the file system's error.

  And CryptCATAdminEnumCatalogFromHash -- Windows 2000's own, which answers
  from the index alone -- is given Windows XP's rule for the catalogs it
  returns: Windows XP opens every catalog its index names and skips one
  whose file is not there (_CatAdminAddCatalogsToCache /
  _CatAdminAddSingleCatalogToCache, wintrust 0x76C4ED75 / 0x76C4E101), so a
  removed catalog is never returned. The augmented wintrust repoints the
  name here (the genuine routine kept at its ordinal-only alias 1100); a
  catalog whose file is gone is passed over, the next one returned. CATMAST
  keeps its record, as Windows 2000 keeps one for every catalog ever added.
  A name whose final component is empty names no catalog and no file:
  nothing is removed and the call succeeds, as on Windows XP (whose service
  would otherwise try to delete and rename the subsystem folder itself).

  Like Windows 2000's store and unlike Windows XP's service, the work is done
  in the caller's process with the caller's rights: changing the catalog
  store needs an administrator, as Windows 2000's CryptCATAdminAddCatalog
  does; anyone else gets the file system's ERROR_ACCESS_DENIED.

  WHERE THE SUBSYSTEM FOLDER COMES FROM
  -------------------------------------
  From the administrator context itself. Windows 2000's CRYPT_CAT_ADMIN
  (CryptCATAdminAcquireContext 0x76949058: LocalAlloc of 0x34 bytes) starts
  with its size, 0x34 -- the check every Windows 2000 CryptCATAdmin function
  makes -- and holds at offset 0x24 the subsystem's folder,
  "<system folder>\CatRoot\{subsystem}\", which wintrust builds from
  GetSystemDirectory (0x76949BCD) -- right on every language edition and
  wherever Windows is installed. The folder is checked to be exactly that
  shape, inside this machine's CatRoot, before anything is done with it; a
  context that fails the checks is ERROR_INVALID_PARAMETER, the answer
  Windows 2000's own functions give a context that is not theirs.
===========================================================================*/
#include "extrust_private.h"

/*---------------------------------------------------------------------------
  Win32 declarations (kernel32 and wintrust).
---------------------------------------------------------------------------*/
#define ERROR_FILE_NOT_FOUND_         2UL
#define ERROR_NOT_ENOUGH_MEMORY_      8UL
#define RPC_X_NULL_REF_POINTER_       1780UL
#define E_UNEXPECTED_                 0x8000FFFFUL
#define MOVEFILE_DELAY_UNTIL_REBOOT_  0x00000004UL

__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) UINT   WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT bufferLength);
__declspec(dllimport) INT    WINAPI lstrlenW(LPCWSTR string);
__declspec(dllimport) INT    WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(LPCWSTR fileName);
__declspec(dllimport) BOOL   WINAPI MoveFileW(LPCWSTR existingFileName, LPCWSTR newFileName);
__declspec(dllimport) BOOL   WINAPI MoveFileExW(LPCWSTR existingFileName, LPCWSTR newFileName, DWORD flags);
__declspec(dllimport) UINT   WINAPI GetTempFileNameW(LPCWSTR pathName, LPCWSTR prefix, UINT unique,
                                                     LPWSTR tempFileName);

#define ERROR_PATH_NOT_FOUND_         3UL
#define ERROR_PROC_NOT_FOUND_         127UL
#define INVALID_FILE_ATTRIBUTES_      0xFFFFFFFFUL

__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR fileName);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);

/* wintrust: a catalog context's file (Windows 2000's own export). */
__declspec(dllimport) BOOL WINAPI CryptCATCatalogInfoFromContext(HANDLE catalogContext, CATALOG_INFO *catalogInfo,
                                                                 DWORD flags);

/* Windows 2000 wintrust's own hash-database compaction (export 12): rewrites
   <folder>\<database>.cbk/.cbd under the named mutex, keeping every entry
   whose catalog file exists except those of `excludedCatalog` (NULL: none).
   TRUE when the database was rewritten. */
__declspec(dllimport) BOOL WINAPI CatalogCompactHashDatabase(LPCWSTR mutexName, LPCWSTR catalogFolder,
                                                             LPCWSTR databaseName, LPCWSTR excludedCatalog);

/*---------------------------------------------------------------------------
  Windows 2000's catalog administrator context (wintrust 5.131.2195.6824,
  CryptCATAdminAcquireContext 0x76949058). Only the size and the subsystem
  folder are read here; the other members are wintrust's and named only to
  keep the offsets.
---------------------------------------------------------------------------*/
typedef struct _W2K_CRYPT_CAT_ADMIN {
    DWORD  StructureSize;          /* 0x00: W2K_CAT_ADMIN_SIZE, the context's tag */
    PVOID  SubsystemDatabases;     /* 0x04: SYSMAST and the subsystem's CATMAST */
    DWORD  HashDatabaseCount;      /* 0x08 */
    PVOID *HashDatabases;          /* 0x0C: HASHMAST of each subsystem searched */
    DWORD  Reserved10;             /* 0x10 */
    DWORD  Reserved14;             /* 0x14 */
    DWORD  AllSubsystems;          /* 0x18: acquired without a subsystem GUID */
    DWORD  SubsystemRecord;        /* 0x1C */
    DWORD  LastCatalogNumber;      /* 0x20 */
    WCHAR *SubsystemFolder;        /* 0x24: "<system folder>\CatRoot\{subsystem}\" */
    WCHAR *LastCatalogPath;        /* 0x28 */
    DWORD  Reserved2C;             /* 0x2C */
    DWORD  Reserved30;             /* 0x30 */
} W2K_CRYPT_CAT_ADMIN;

#define W2K_CAT_ADMIN_SIZE  0x34UL
typedef char W2kCatAdminLayoutCheck[(sizeof(W2K_CRYPT_CAT_ADMIN) == W2K_CAT_ADMIN_SIZE &&
                                     __builtin_offsetof(W2K_CRYPT_CAT_ADMIN, SubsystemFolder) == 0x24)
                                    ? 1 : -1];

/* sizeof(CATALOG_INFO) on every Windows: the size field and MAX_PATH WCHARs. */
#define CATALOG_INFO_SIZE  0x20CUL
typedef char CatalogInfoLayoutCheck[sizeof(CATALOG_INFO) == CATALOG_INFO_SIZE ? 1 : -1];

/* The catalog store's folder under the system folder, and the database and
   mutex name of a subsystem's member-hash index (wintrust 0x76949BCD, and
   the compaction CryptCATAdminAddCatalog runs: 0x769499A9). */
static const WCHAR CatalogRootFolderName[] = L"CatRoot";
static const WCHAR HashDatabaseName[]      = L"HASHMAST";

/* "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}\" -- a subsystem folder's last part. */
#define SUBSYSTEM_FOLDER_PART_LENGTH 39

/*---------------------------------------------------------------------------
  Small string helpers (no C runtime in ExWrapper's modules).
---------------------------------------------------------------------------*/
static BOOL IsHexDigit(WCHAR character)
{
    return (character >= L'0' && character <= L'9') || (character >= L'A' && character <= L'F') ||
           (character >= L'a' && character <= L'f');
}

static void CopyCharacters(WCHAR *target, const WCHAR *source, INT count)
{
    INT index;
    for (index = 0; index < count; index++) target[index] = source[index];
}

/* The catalog's name in `catalogFile`: what follows its last '\' or ':' (the
   rule of Windows XP's _CatDBDeleteCatalogEntriesFromDatabase, and of
   Windows 2000's CryptCATAdminAddCatalog for the file it is given). */
static LPCWSTR FinalComponentOf(LPCWSTR catalogFile)
{
    LPCWSTR finalComponent = catalogFile, scan;
    LPCWSTR lastBackslash = NULL, lastColon = NULL;

    for (scan = catalogFile; *scan != 0; scan++) {
        if (*scan == L'\\') lastBackslash = scan;
        else if (*scan == L':') lastColon = scan;
    }
    if (lastBackslash != NULL) finalComponent = lastBackslash + 1;
    else if (lastColon != NULL) finalComponent = lastColon + 1;
    return finalComponent;
}

/*---------------------------------------------------------------------------
  The catalog store's root, "<system folder>\CatRoot\", built as Windows
  2000's wintrust builds it (0x76949BCD: the system folder, a '\' unless it
  ends in one, "CatRoot", '\'). Returns its length in characters, 0 when the
  system folder cannot be had or the root does not fit `rootCapacity`.
---------------------------------------------------------------------------*/
static INT BuildCatalogRoot(WCHAR *root, INT rootCapacity)
{
    INT length = (INT)GetSystemDirectoryW(root, (UINT)rootCapacity);
    INT nameLength = (INT)(sizeof(CatalogRootFolderName) / sizeof(WCHAR)) - 1;

    if (length <= 0 || length >= rootCapacity) return 0;
    if (root[length - 1] != L'\\') root[length++] = L'\\';
    if (length + nameLength + 2 > rootCapacity) return 0;
    CopyCharacters(root + length, CatalogRootFolderName, nameLength);
    length += nameLength;
    root[length++] = L'\\';
    root[length] = 0;
    return length;
}

/*---------------------------------------------------------------------------
  The subsystem folder of a Windows 2000 catalog administrator context, or
  NULL when `catalogAdministrator` is not one: its size must be Windows
  2000's and its folder "<this machine's CatRoot>\{GUID}\" exactly.
---------------------------------------------------------------------------*/
static LPCWSTR SubsystemFolderOf(HCATADMIN catalogAdministrator)
{
    const W2K_CRYPT_CAT_ADMIN *context = (const W2K_CRYPT_CAT_ADMIN *)catalogAdministrator;
    WCHAR catalogRoot[MAX_PATH + 16];
    WCHAR folderRoot[MAX_PATH + 16];
    LPCWSTR folder, guidPart;
    INT rootLength, folderLength, index;

    if (context == NULL || context->StructureSize != W2K_CAT_ADMIN_SIZE) return NULL;
    folder = context->SubsystemFolder;
    if (folder == NULL) return NULL;

    rootLength = BuildCatalogRoot(catalogRoot, (INT)(sizeof(catalogRoot) / sizeof(WCHAR)));
    folderLength = lstrlenW(folder);
    if (rootLength == 0 || folderLength != rootLength + SUBSYSTEM_FOLDER_PART_LENGTH) return NULL;

    /* The folder starts with this machine's CatRoot (compared as the file
       system compares names: case-insensitively) ... */
    CopyCharacters(folderRoot, folder, rootLength);
    folderRoot[rootLength] = 0;
    if (lstrcmpiW(folderRoot, catalogRoot) != 0) return NULL;

    /* ... and goes on with a braced GUID and a '\'. */
    guidPart = folder + rootLength;
    if (guidPart[0] != L'{' || guidPart[37] != L'}' || guidPart[38] != L'\\') return NULL;
    for (index = 1; index < 37; index++) {
        BOOL dashPosition = (index == 9 || index == 14 || index == 19 || index == 24);
        if (dashPosition ? guidPart[index] != L'-' : !IsHexDigit(guidPart[index])) return NULL;
    }
    return folder;
}

/*---------------------------------------------------------------------------
  Windows XP's step 3 for a catalog file that would not be deleted
  (_CatDBMoveInUseFileToTempLocation, cryptsvc 0x76CE7033): renamed to a
  temporary name in the CatRoot folder, so its own name is free for a
  catalog added after this one. Windows XP's service deletes such files
  later; on Windows 2000 the session manager does, at the next restart.
  TRUE when the catalog's name is free (the file renamed).
---------------------------------------------------------------------------*/
static BOOL SetAsideUndeletableCatalog(LPCWSTR catalogPath)
{
    static const WCHAR TemporaryPrefix[] = L"TMP";
    WCHAR catalogRoot[MAX_PATH + 16];
    WCHAR temporaryPath[MAX_PATH + 16];
    DWORD callersError = GetLastError();
    BOOL renamed = FALSE;

    if (BuildCatalogRoot(catalogRoot, (INT)(sizeof(catalogRoot) / sizeof(WCHAR))) != 0 &&
        GetTempFileNameW(catalogRoot, TemporaryPrefix, 0, temporaryPath) != 0) {
        DeleteFileW(temporaryPath);                       /* GetTempFileName created it */
        renamed = MoveFileW(catalogPath, temporaryPath);
        if (renamed) MoveFileExW(temporaryPath, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);
    }
    SetLastError(callersError);
    return renamed;
}

/*===========================================================================
  CryptCATAdminRemoveCatalog -- remove the catalog `catalogFile` (a name in
  the subsystem of `catalogAdministrator`) from the catalog store. Same
  signature and contract as Windows XP's; see the file header.
===========================================================================*/
BOOL WINAPI ExTrustCryptCATAdminRemoveCatalog(HCATADMIN catalogAdministrator, LPCWSTR catalogFile,
                                              DWORD flags)
{
    DWORD callersError = GetLastError();           /* a success leaves it as it was */
    LPCWSTR subsystemFolder = SubsystemFolderOf(catalogAdministrator);
    LPCWSTR catalogName;
    HANDLE heap;
    WCHAR *catalogPath;
    INT folderLength, fileLength;
    BOOL folderEndsWithBackslash, indexRewritten, fileGone;

    (void)flags;                                   /* Windows XP passes no flags on */
    if (subsystemFolder == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (catalogFile == NULL) {                      /* refused by Windows XP's RPC stub */
        SetLastError(RPC_X_NULL_REF_POINTER_);
        return FALSE;
    }

    /* Step 1: the file -- the subsystem's folder and the name as given. */
    folderLength = lstrlenW(subsystemFolder);
    fileLength = lstrlenW(catalogFile);
    folderEndsWithBackslash = subsystemFolder[folderLength - 1] == L'\\';
    heap = GetProcessHeap();
    catalogPath = (WCHAR *)HeapAlloc(heap, 0, (SIZE_T)(folderLength + 1 + fileLength + 1) * sizeof(WCHAR));
    if (catalogPath == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    CopyCharacters(catalogPath, subsystemFolder, folderLength);
    if (!folderEndsWithBackslash) catalogPath[folderLength++] = L'\\';
    CopyCharacters(catalogPath + folderLength, catalogFile, fileLength + 1);

    /* Step 2: the index forgets the catalog -- now, when no process has it
       open; otherwise its entries die with the file (see the header). A
       name naming no catalog (an empty final component) leaves the store as
       it is. */
    catalogName = FinalComponentOf(catalogFile);
    if (*catalogName == 0) {
        HeapFree(heap, 0, catalogPath);
        SetLastError(callersError);
        return TRUE;
    }
    indexRewritten = CatalogCompactHashDatabase(HashDatabaseName, subsystemFolder, HashDatabaseName, catalogName);

    /* Step 3: the file goes; one that will not is set aside. */
    if (DeleteFileW(catalogPath)) {
        fileGone = TRUE;
    } else {
        DWORD deleteError = GetLastError();
        if (deleteError == ERROR_FILE_NOT_FOUND_ || deleteError == ERROR_PATH_NOT_FOUND_)
            fileGone = TRUE;                        /* nothing there: no error, as on Windows XP */
        else
            fileGone = SetAsideUndeletableCatalog(catalogPath);
        if (!fileGone && !indexRewritten) {
            /* Neither the index nor the file could be changed: the catalog
               is still in use, and the caller is told why. */
            HeapFree(heap, 0, catalogPath);
            SetLastError(deleteError);
            return FALSE;
        }
    }

    /* Step 4. */
    HeapFree(heap, 0, catalogPath);
    SetLastError(callersError);
    return TRUE;
}

/*===========================================================================
  CryptCATAdminResolveCatalogPath -- the full path the catalog `catalogFile`
  has (or would have) in the subsystem of `catalogAdministrator`. Same
  signature, checks and answers as Windows XP's (wintrust 0x76C4DC41).
===========================================================================*/
BOOL WINAPI ExTrustCryptCATAdminResolveCatalogPath(HCATADMIN catalogAdministrator, WCHAR *catalogFile,
                                                   CATALOG_INFO *catalogInfo, DWORD flags)
{
    LPCWSTR subsystemFolder = SubsystemFolderOf(catalogAdministrator);
    INT folderLength, fileLength;

    if (subsystemFolder == NULL || catalogFile == NULL || catalogInfo == NULL ||
        catalogInfo->cbStruct != CATALOG_INFO_SIZE || flags != 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    folderLength = lstrlenW(subsystemFolder);
    fileLength = lstrlenW(catalogFile);
    if (folderLength + fileLength + 1 > MAX_PATH) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY_);      /* Windows XP's answer for a path too long */
        return FALSE;
    }
    CopyCharacters(catalogInfo->wszCatalogFile, subsystemFolder, folderLength);
    CopyCharacters(catalogInfo->wszCatalogFile + folderLength, catalogFile, fileLength + 1);
    return TRUE;
}

/*===========================================================================
  CryptCATAdminEnumCatalogFromHash -- the next catalog of the administrator's
  subsystem(s) that holds the member `hash`. Windows 2000's own routine (kept
  at wintrust's ordinal-only alias WINTRUST_ALIAS_ENUM_CATALOG_FROM_HASH)
  answers from its index; like Windows XP's, this passes over a catalog whose
  file is not there -- one CryptCATAdminRemoveCatalog removed while the index
  was in use. Arguments, contexts, the previous context's release and the
  errors are the genuine routine's.
===========================================================================*/
#define WINTRUST_ALIAS_ENUM_CATALOG_FROM_HASH  1100

typedef HANDLE (WINAPI *PFN_ENUM_CATALOG_FROM_HASH)(HCATADMIN catalogAdministrator, BYTE *hash, DWORD hashSize,
                                                     DWORD flags, HANDLE *previousCatalog);

/* The genuine routine: the alias of an augmented wintrust; on a wintrust that
   does not repoint the name (a program that loaded ExTrust itself), the name,
   unless that leads back here. Resolved on first use -- wintrust is in the
   process then: its forwarders are how a call reaches this module. */
static PFN_ENUM_CATALOG_FROM_HASH GenuineEnumCatalogFromHash(void)
{
    static PFN_ENUM_CATALOG_FROM_HASH volatile genuine;
    PFN_ENUM_CATALOG_FROM_HASH found = genuine;
    HMODULE wintrust;

    if (found != NULL) return found;
    wintrust = GetModuleHandleW(L"wintrust.dll");
    if (wintrust == NULL) return NULL;
    found = (PFN_ENUM_CATALOG_FROM_HASH)GetProcAddress(
        wintrust, (LPCSTR)(ULONG_PTR)WINTRUST_ALIAS_ENUM_CATALOG_FROM_HASH);
    if (found == NULL) {
        found = (PFN_ENUM_CATALOG_FROM_HASH)GetProcAddress(wintrust, "CryptCATAdminEnumCatalogFromHash");
        if (found == (PFN_ENUM_CATALOG_FROM_HASH)ExTrustCryptCATAdminEnumCatalogFromHash) found = NULL;
    }
    genuine = found;                              /* the same address in every thread */
    return found;
}

/* Whether the catalog context's file is gone (not merely unreadable). */
static BOOL CatalogFileIsGone(HANDLE catalogContext)
{
    CATALOG_INFO catalogInfo;
    DWORD attributes, error;

    catalogInfo.cbStruct = CATALOG_INFO_SIZE;
    if (!CryptCATCatalogInfoFromContext(catalogContext, &catalogInfo, 0)) return FALSE;
    attributes = GetFileAttributesW(catalogInfo.wszCatalogFile);
    if (attributes != INVALID_FILE_ATTRIBUTES_) return FALSE;
    error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND_ || error == ERROR_PATH_NOT_FOUND_;
}

HANDLE WINAPI ExTrustCryptCATAdminEnumCatalogFromHash(HCATADMIN catalogAdministrator, BYTE *hash, DWORD hashSize,
                                                      DWORD flags, HANDLE *previousCatalog)
{
    PFN_ENUM_CATALOG_FROM_HASH genuine = GenuineEnumCatalogFromHash();
    HANDLE catalog;

    if (genuine == NULL) {
        SetLastError(ERROR_PROC_NOT_FOUND_);
        return NULL;
    }
    catalog = genuine(catalogAdministrator, hash, hashSize, flags, previousCatalog);
    while (catalog != NULL) {
        DWORD lastError = GetLastError();
        HANDLE passedOver;
        if (!CatalogFileIsGone(catalog)) {
            SetLastError(lastError);
            break;
        }
        passedOver = catalog;                     /* the genuine routine releases it, */
        catalog = genuine(catalogAdministrator, hash, hashSize, flags, &passedOver);   /* going on after it */
    }
    return catalog;
}
