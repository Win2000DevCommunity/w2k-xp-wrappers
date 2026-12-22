/*===========================================================================
  exspool_driver.c -- Windows XP SP2's AddPrinterDriverEx flag
                      APD_COPY_FROM_DIRECTORY for Windows 2000 (ExSpool.dll;
                      the augmented winspool.drv points AddPrinterDriverExW
                      and AddPrinterDriverExA here and keeps Windows 2000's
                      own at its ordinal-only aliases 1100 and 1101).

  WHAT THE FLAG MEANS
  -------------------
  AddPrinterDriverEx(pName, Level, pDriverInfo, dwFileCopyFlags) installs a
  printer driver whose files the caller names in a DRIVER_INFO_2, _3, _4 or
  _6. Before Windows XP SP2 the files had to be copied first into the printer
  driver directory (GetPrinterDriverDirectory: ...\spool\drivers\w32x86 on
  x86, the spooler's "scratch directory"); the spooler takes each file there
  by its name. Windows XP SP2 added APD_COPY_FROM_DIRECTORY (0x10): "add the
  printer driver using the fully qualified file names specified in the
  DRIVER_INFO structure" -- each file is taken from where the caller names
  it. Windows 2000's spooler does not know the flag: it looks for every file
  in the scratch directory and fails with ERROR_FILE_NOT_FOUND.

  The XML Paper Specification pack .NET Framework 3.0 installs adds the
  "Microsoft XPS Document Writer" driver this way (printfilterpipelinesvc.exe
  /RegServer: AddPrinterDriverExW(NULL, 3, ..., APD_COPY_NEW_FILES |
  APD_COPY_FROM_DIRECTORY), every file named in the package's folder), so on
  Windows 2000 the XPS Document Writer was never installed. Driver packages
  written for Windows XP SP2 and later install the same way.

  WINDOWS XP'S CODE (localspl.dll 5.1.2600.5512, read with its symbols)
  ---------------------------------------------------------------------
    LocalAddPrinterDriverEx(pName, Level, pDriverInfo, dwFileCopyFlags)
        level 7: ERROR_INVALID_LEVEL; APD_COPY_TO_ALL_SPOOLERS: every spooler;
        else SplAddPrinterDriverEx(pName, Level, pDriverInfo, dwFileCopyFlags,
                 pIniSpooler,
                 bUseScratchDir = !(dwFileCopyFlags & APD_COPY_FROM_DIRECTORY),
                 bImpersonateOnCreate = TRUE)
    ValidateDriverInfo: levels 2, 3, 4, 6 (else ERROR_INVALID_LEVEL); the
        driver name, driver file, data file and configuration file present
        and shorter than MAX_PATH; with APD_COPY_FROM_DIRECTORY the driver file
        and the configuration file local -- IsLocalFile: a path that is not
        "\\server\..." or whose server CheckMyName knows as this machine (its
        NetBIOS name, its DNS names, its IP addresses) -- else
        ERROR_INVALID_PARAMETER.
    CreateInternalDriverFileArray(..., bUseScratchDir, ...): with
        bUseScratchDir every file is GetFileNameInScratchDir(path) -- the
        environment's scratch directory, "\", and the FILE NAME of the path;
        without it, the path itself, opened as the caller (impersonated).
        Everything after that (versions, the version directory,
        CopyFilesToFinalDirectory) is the same either way.
  Windows 2000's LocalAddPrinterDriverEx always reads the scratch directory.

  WHAT THIS DOES ON WINDOWS 2000
  ------------------------------
  Windows 2000's spooler reads the files where XP's reads them when the flag
  is absent -- the scratch directory, by name -- so ExSpool puts them there
  first, as the caller (XP's spooler reads them impersonating the caller
  too). For the local spooler, with APD_COPY_FROM_DIRECTORY:
    1. XP's checks: a DRIVER_INFO of level 2, 3, 4 or 6, and the driver and
       configuration files local (ERROR_INVALID_LEVEL,
       ERROR_INVALID_PARAMETER);
    2. every file the DRIVER_INFO names with a folder -- driver, data,
       configuration, help, each dependent file -- copied as the caller into
       the scratch directory under its own name, unless it is the scratch
       directory's file already (a name met twice is copied once); a file of
       that name already in the scratch directory (another installation's)
       is first moved aside under a name of this process's, and put back
       afterwards;
    3. Windows 2000's own AddPrinterDriverEx called with the DRIVER_INFO
       pointing at the copies and the flag taken out; every other flag and
       member passes through as it is;
    4. the copies removed and the scratch directory left as it was;
       Windows 2000's answer -- its result and its last error -- returned.
  Without the flag, and for a remote spooler (whose flag it is to honour --
  the flag travels to it as XP's client sends it), the call goes to
  Windows 2000's own function unchanged.
===========================================================================*/
#include "exspool_private.h"

typedef BYTE *LPBYTE;

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procName);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR existingFile, LPCWSTR newFile, BOOL failIfExists);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR existingFile, LPCWSTR newFile, DWORD flags);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR fileName, DWORD attributes);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR fileName, DWORD access, DWORD shareMode, PVOID security,
                                                 DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI GetComputerNameW(LPWSTR buffer, LPDWORD size);
__declspec(dllimport) BOOL    WINAPI GetComputerNameExW(int nameFormat, LPWSTR buffer, LPDWORD size);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR multiByte,
                                                         int multiByteLength, LPWSTR wide, int wideLength);

/* The structure GetFileInformationByHandle fills: a file's identity is its
   volume serial number and its 64-bit file index. */
typedef struct _EXS_FILE_IDENTITY_INFORMATION {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    dwVolumeSerialNumber;
    DWORD    nFileSizeHigh, nFileSizeLow;
    DWORD    nNumberOfLinks;
    DWORD    nFileIndexHigh, nFileIndexLow;
} EXS_FILE_IDENTITY_INFORMATION;
__declspec(dllimport) BOOL WINAPI GetFileInformationByHandle(HANDLE file, EXS_FILE_IDENTITY_INFORMATION *information);

#define EXS_APD_COPY_FROM_DIRECTORY      0x00000010UL
#define EXS_INVALID_FILE_ATTRIBUTES      0xFFFFFFFFUL
#define EXS_FILE_ATTRIBUTE_NORMAL        0x00000080UL
#define EXS_MOVEFILE_REPLACE_EXISTING    0x00000001UL
#define EXS_LMEM_ZEROINIT                0x0040        /* LMEM_FIXED (0) | zero-filled   */
#define EXS_FILE_SHARE_ALL               0x00000007UL  /* read | write | delete          */
#define EXS_OPEN_EXISTING                3
#define EXS_FILE_FLAG_BACKUP_SEMANTICS   0x02000000UL  /* lets a folder open too         */
#define EXS_COMPUTER_NAME_DNS_HOSTNAME        1        /* COMPUTER_NAME_FORMAT values    */
#define EXS_COMPUTER_NAME_DNS_FULLY_QUALIFIED 3
#define EXS_DNS_NAME_CAPACITY            256

#define EXS_ERROR_NOT_ENOUGH_MEMORY      8UL
#define EXS_ERROR_INVALID_LEVEL          124UL
#define EXS_ERROR_FILENAME_EXCED_RANGE   206UL

/* winspool.drv's ordinal-only aliases of Windows 2000's own functions, in the
   order of tools/augment_sysrepl_office.py's WINSPOOL_REDIRECTS. */
#define EXS_ALIAS_ADD_PRINTER_DRIVER_EX_W  1100
#define EXS_ALIAS_ADD_PRINTER_DRIVER_EX_A  1101

/*---------------------------------------------------------------------------
  The DRIVER_INFO structures (winspool.h), as far as this file reads them:
  the members every level shares, then those of levels 3 and later. The
  levels differ only by what follows; a copy of the caller's structure is
  made with its level's size.
---------------------------------------------------------------------------*/
typedef struct _EXS_DRIVER_INFO_HEAD {
    DWORD  cVersion;
    PVOID  pName;
    PVOID  pEnvironment;
    PVOID  pDriverPath;
    PVOID  pDataFile;
    PVOID  pConfigFile;
    /* levels 3, 4 and 6: */
    PVOID  pHelpFile;
    PVOID  pDependentFiles;        /* names, each ended by a NUL, then a NUL */
} EXS_DRIVER_INFO_HEAD;

#define EXS_DRIVER_INFO_LARGEST  80   /* DRIVER_INFO_6 on x86 */

/* Bytes of each level's structure (x86): 2: 6 members; 3: 10; 4: 11 (the
   previous names); 6: 11, a FILETIME, a DWORDLONG (8-aligned, at 56) and
   four more strings. 0 for a level XP's ValidateDriverInfo refuses. */
static DWORD ExsDriverInfoSize(DWORD level)
{
    switch (level) {
    case 2: return 6 * sizeof(PVOID);
    case 3: return 10 * sizeof(PVOID);
    case 4: return 11 * sizeof(PVOID);
    case 6: return EXS_DRIVER_INFO_LARGEST;
    default: return 0;
    }
}

/*---------------------------------------------------------------------------
  Small string helpers (wide; ExSpool links no C runtime).
---------------------------------------------------------------------------*/
static ULONG ExsLength(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

static WCHAR ExsUpper(WCHAR c)
{
    return (c >= 'a' && c <= 'z') ? (WCHAR)(c - ('a' - 'A')) : c;
}

/* Case-insensitive equality of a counted string and a terminated one (the
   names compared -- computer names, file names in the scratch directory --
   differ by case only in their ASCII letters when they are the same name). */
static BOOL ExsSameCountedName(LPCWSTR counted, ULONG count, LPCWSTR terminated)
{
    ULONG i;
    for (i = 0; i < count; i++) {
        if (terminated[i] == 0 || ExsUpper(counted[i]) != ExsUpper(terminated[i])) return FALSE;
    }
    return terminated[count] == 0;
}

static BOOL ExsSameName(LPCWSTR first, LPCWSTR second)
{
    return ExsSameCountedName(first, ExsLength(first), second);
}

/* The file name of a path: after the last '\' or '/' (FindFileName). */
static LPCWSTR ExsFileName(LPCWSTR path)
{
    LPCWSTR name = path;
    for (; *path != 0; path++) {
        if (*path == '\\' || *path == '/') name = path + 1;
    }
    return name;
}

/* TRUE when path names a folder as well as a file (a file name alone is
   the scratch directory's already, as Windows 2000 reads it). */
static BOOL ExsHasFolder(LPCWSTR path)
{
    return ExsFileName(path) != path;
}

/* Length in characters of a list of names, its final NUL included. */
static ULONG ExsMultiLength(LPCWSTR list)
{
    LPCWSTR scan = list;
    while (*scan != 0) scan += ExsLength(scan) + 1;
    return (ULONG)(scan - list) + 1;
}

/*---------------------------------------------------------------------------
  This machine, as XP's CheckMyName knows it: its NetBIOS name, its DNS host
  name and fully qualified DNS name, and its IP addresses (spoolss's
  BuildOtherNamesFromMachineName gathers the same names for the spooler).
---------------------------------------------------------------------------*/

/* An IPv4 address in dotted form ("a.b.c.d", each part 0-255) as the network-
   order DWORD iphlpapi reports; FALSE for anything else. */
static BOOL ExsParseIpv4(LPCWSTR text, ULONG length, DWORD *address)
{
    DWORD value = 0, part = 0;
    ULONG parts = 0, digits = 0, i;
    for (i = 0; i <= length; i++) {
        WCHAR c = (i < length) ? text[i] : '.';
        if (c >= '0' && c <= '9') {
            part = part * 10 + (DWORD)(c - '0');
            if (++digits > 3 || part > 255) return FALSE;
        } else if (c == '.') {
            if (digits == 0 || parts == 4) return FALSE;
            value |= part << (8 * parts);          /* the first part in the lowest byte */
            parts++;
            part = 0;
            digits = 0;
        } else {
            return FALSE;
        }
    }
    if (parts != 4) return FALSE;
    *address = value;
    return TRUE;
}

/* iphlpapi's address table (iprtrmib.h), as far as it is read here. */
typedef struct _EXS_IP_ADDRESS_ROW {
    DWORD  dwAddr, dwIndex, dwMask, dwBCastAddr, dwReasmSize;
    USHORT unused1, wType;
} EXS_IP_ADDRESS_ROW;
typedef struct _EXS_IP_ADDRESS_TABLE {
    DWORD              dwNumEntries;
    EXS_IP_ADDRESS_ROW table[1];
} EXS_IP_ADDRESS_TABLE;
typedef DWORD (WINAPI *EXS_PFN_GetIpAddrTable)(EXS_IP_ADDRESS_TABLE *table, ULONG *size, BOOL sorted);

/* Whether address is one of this machine's interface addresses. iphlpapi is
   loaded only for this question (a UNC path naming a server by address). */
static BOOL ExsIsThisMachineAddress(DWORD address)
{
    EXS_PFN_GetIpAddrTable getIpAddrTable;
    EXS_IP_ADDRESS_TABLE *table = NULL;
    HMODULE iphlpapi = LoadLibraryW(L"iphlpapi.dll");
    ULONG size = 0, i;
    BOOL found = FALSE;

    if (iphlpapi == NULL) return FALSE;
    getIpAddrTable = (EXS_PFN_GetIpAddrTable)GetProcAddress(iphlpapi, "GetIpAddrTable");
    if (getIpAddrTable != NULL && getIpAddrTable(NULL, &size, FALSE) != 0 && size != 0)
        table = (EXS_IP_ADDRESS_TABLE *)LocalAlloc(EXS_LMEM_ZEROINIT, size);
    if (table != NULL && getIpAddrTable(table, &size, FALSE) == 0) {
        for (i = 0; i < table->dwNumEntries && !found; i++) found = (table->table[i].dwAddr == address);
    }
    if (table != NULL) LocalFree(table);
    FreeLibrary(iphlpapi);
    return found;
}

static BOOL ExsIsThisMachine(LPCWSTR server, ULONG serverLength)
{
    static const int kDnsFormats[] = { EXS_COMPUTER_NAME_DNS_HOSTNAME, EXS_COMPUTER_NAME_DNS_FULLY_QUALIFIED };
    WCHAR name[EXS_DNS_NAME_CAPACITY];
    DWORD size = EXS_DNS_NAME_CAPACITY, address;
    ULONG f;

    if (serverLength == 0) return FALSE;
    if (GetComputerNameW(name, &size) && ExsSameCountedName(server, serverLength, name)) return TRUE;
    for (f = 0; f < sizeof(kDnsFormats) / sizeof(kDnsFormats[0]); f++) {
        size = EXS_DNS_NAME_CAPACITY;
        if (GetComputerNameExW(kDnsFormats[f], name, &size) && size != 0 &&
            ExsSameCountedName(server, serverLength, name))
            return TRUE;
    }
    return ExsParseIpv4(server, serverLength, &address) && ExsIsThisMachineAddress(address);
}

/* XP's IsLocalFile: TRUE unless path is "\\server\..." and server is not
   this machine. */
static BOOL ExsIsLocalFile(LPCWSTR path)
{
    LPCWSTR server, end;
    if (path == NULL || path[0] != '\\' || path[1] != '\\') return TRUE;
    server = path + 2;
    for (end = server; *end != 0 && *end != '\\'; end++) { }
    return ExsIsThisMachine(server, (ULONG)(end - server));
}

/* TRUE for the local spooler: no server name, or "\\this machine". */
static BOOL ExsIsLocalSpooler(LPCWSTR serverName)
{
    if (serverName == NULL || serverName[0] == 0) return TRUE;
    if (serverName[0] != '\\' || serverName[1] != '\\') return FALSE;
    return ExsIsThisMachine(serverName + 2, ExsLength(serverName + 2));
}

/*---------------------------------------------------------------------------
  Windows 2000's own functions, at winspool.drv's aliases.
---------------------------------------------------------------------------*/
typedef BOOL (WINAPI *EXS_PFN_AddPrinterDriverExW)(LPWSTR name, DWORD level, LPBYTE driverInfo, DWORD flags);
typedef BOOL (WINAPI *EXS_PFN_AddPrinterDriverExA)(LPSTR name, DWORD level, LPBYTE driverInfo, DWORD flags);
typedef BOOL (WINAPI *EXS_PFN_GetPrinterDriverDirectoryW)(LPWSTR name, LPWSTR environment, DWORD level,
                                                           LPBYTE directory, DWORD bytes, LPDWORD needed);

BOOL WINAPI ExSpoolAddPrinterDriverExW(LPWSTR name, DWORD level, LPBYTE driverInfo, DWORD flags);
BOOL WINAPI ExSpoolAddPrinterDriverExA(LPSTR name, DWORD level, LPBYTE driverInfo, DWORD flags);

/* winspool.drv: in the process whenever a call reaches this module (its
   forwarders are how one does). */
static HMODULE ExsWinspool(void)
{
    return GetModuleHandleW(L"winspool.drv");
}

/* The genuine routine: the alias of an augmented winspool.drv; on a
   winspool.drv that does not repoint the name (a program that loaded ExSpool
   itself), the name, unless that leads back here. */
static FARPROC ExsGenuine(WORD alias, LPCSTR name, FARPROC self)
{
    HMODULE winspool = ExsWinspool();
    FARPROC found;
    if (winspool == NULL) return NULL;
    found = GetProcAddress(winspool, (LPCSTR)(ULONG_PTR)alias);
    if (found == NULL) {
        found = GetProcAddress(winspool, name);
        if (found == self) found = NULL;
    }
    return found;
}

static BOOL ExsGenuineAddPrinterDriverExW(LPWSTR name, DWORD level, LPBYTE driverInfo, DWORD flags)
{
    EXS_PFN_AddPrinterDriverExW genuine = (EXS_PFN_AddPrinterDriverExW)ExsGenuine(
        EXS_ALIAS_ADD_PRINTER_DRIVER_EX_W, "AddPrinterDriverExW", (FARPROC)ExSpoolAddPrinterDriverExW);
    if (genuine == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return genuine(name, level, driverInfo, flags);
}

static BOOL ExsGenuineAddPrinterDriverExA(LPSTR name, DWORD level, LPBYTE driverInfo, DWORD flags)
{
    EXS_PFN_AddPrinterDriverExA genuine = (EXS_PFN_AddPrinterDriverExA)ExsGenuine(
        EXS_ALIAS_ADD_PRINTER_DRIVER_EX_A, "AddPrinterDriverExA", (FARPROC)ExSpoolAddPrinterDriverExA);
    if (genuine == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return genuine(name, level, driverInfo, flags);
}

/*---------------------------------------------------------------------------
  Staging: the files, copied into the scratch directory and taken out again.
---------------------------------------------------------------------------*/

/* One file the call staged: its copy, and where a same-named file that was
   there before waits to be put back (empty: there was none). */
typedef struct _EXS_STAGED_FILE {
    WCHAR copy[MAX_PATH];
    WCHAR setAside[MAX_PATH];
} EXS_STAGED_FILE;

typedef struct _EXS_STAGING {
    WCHAR            scratch[MAX_PATH];  /* the scratch directory, no trailing '\'      */
    EXS_STAGED_FILE *files;
    ULONG            count;
    ULONG            capacity;           /* one for each file the DRIVER_INFO names */
} EXS_STAGING;

/* path = folder + "\" + file name; FALSE when it would pass MAX_PATH. */
static BOOL ExsJoin(WCHAR *path, LPCWSTR folder, LPCWSTR fileName)
{
    ULONG folderLength = ExsLength(folder), nameLength = ExsLength(fileName), i;
    if (folderLength + 1 + nameLength + 1 > MAX_PATH) return FALSE;
    for (i = 0; i < folderLength; i++) path[i] = folder[i];
    path[folderLength] = '\\';
    for (i = 0; i <= nameLength; i++) path[folderLength + 1 + i] = fileName[i];
    return TRUE;
}

/* Whether two paths name one file: the same volume and file index (a long
   name, a short name and a path through ".." all name the same file). */
static BOOL ExsSameFile(LPCWSTR first, LPCWSTR second)
{
    EXS_FILE_IDENTITY_INFORMATION firstInformation, secondInformation;
    HANDLE firstFile, secondFile;
    BOOL same = FALSE;

    firstFile = CreateFileW(first, 0, EXS_FILE_SHARE_ALL, NULL, EXS_OPEN_EXISTING,
                            EXS_FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (firstFile == INVALID_HANDLE_VALUE) return FALSE;
    secondFile = CreateFileW(second, 0, EXS_FILE_SHARE_ALL, NULL, EXS_OPEN_EXISTING,
                             EXS_FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (secondFile != INVALID_HANDLE_VALUE) {
        if (GetFileInformationByHandle(firstFile, &firstInformation) &&
            GetFileInformationByHandle(secondFile, &secondInformation))
            same = firstInformation.dwVolumeSerialNumber == secondInformation.dwVolumeSerialNumber &&
                   firstInformation.nFileIndexHigh == secondInformation.nFileIndexHigh &&
                   firstInformation.nFileIndexLow == secondInformation.nFileIndexLow;
        CloseHandle(secondFile);
    }
    CloseHandle(firstFile);
    return same;
}

/* A name in the scratch directory for a file set aside:
   "<name>.~exs<process id>-<serial>". Empty when it would pass MAX_PATH. */
static void ExsSetAsideName(WCHAR *path, LPCWSTR copy, ULONG serial)
{
    static const char kMark[] = ".~exs";
    WCHAR suffix[32];
    DWORD values[2];
    ULONG length = ExsLength(copy), position = 0, i, v;

    values[0] = GetCurrentProcessId();
    values[1] = serial;
    for (i = 0; kMark[i] != 0; i++) suffix[position++] = (WCHAR)kMark[i];
    for (v = 0; v < 2; v++) {
        WCHAR reversed[10];
        DWORD value = values[v];
        ULONG digits = 0;
        do { reversed[digits++] = (WCHAR)('0' + value % 10); value /= 10; } while (value != 0);
        while (digits > 0) suffix[position++] = reversed[--digits];
        if (v == 0) suffix[position++] = '-';
    }
    suffix[position] = 0;
    if (length + position + 1 > MAX_PATH) { path[0] = 0; return; }
    for (i = 0; i < length; i++) path[i] = copy[i];
    for (i = 0; i <= position; i++) path[length + i] = suffix[i];
}

/* Put the scratch directory back as it was: each copy removed, each file set
   aside returned to its name (latest first). */
static void ExsUnstage(EXS_STAGING *staging)
{
    ULONG i;
    for (i = staging->count; i > 0; i--) {
        EXS_STAGED_FILE *file = &staging->files[i - 1];
        /* A copy keeps its source's attributes (CopyFile), so one copied from
           read-only media is read-only: made deletable first. Already gone if
           the spooler moved it. */
        SetFileAttributesW(file->copy, EXS_FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(file->copy);
        if (file->setAside[0] != 0)
            MoveFileExW(file->setAside, file->copy, EXS_MOVEFILE_REPLACE_EXISTING);
    }
    staging->count = 0;
}

/*
 * Stage one file the DRIVER_INFO names. A path with a folder is copied, as
 * the caller, into the scratch directory under its file name and copyPath
 * receives the copy's path; it stays empty for a file name alone (the
 * scratch directory's already) and for the scratch directory's own file
 * named by its folder. A name this call staged already gives the same copy.
 * FALSE, with the last error, when the file cannot be read or written.
 */
static BOOL ExsStageFile(EXS_STAGING *staging, LPCWSTR source, WCHAR *copyPath)
{
    EXS_STAGED_FILE *file;
    ULONG i;

    copyPath[0] = 0;
    if (source == NULL || source[0] == 0 || !ExsHasFolder(source)) return TRUE;
    if (!ExsJoin(copyPath, staging->scratch, ExsFileName(source))) {
        SetLastError(EXS_ERROR_FILENAME_EXCED_RANGE);
        return FALSE;
    }
    /* A name met before -- the same file to the file system, so letters the
       file system takes as one in any case too -- gives the copy made then. */
    for (i = 0; i < staging->count; i++) {
        if (ExsSameName(staging->files[i].copy, copyPath) || ExsSameFile(staging->files[i].copy, copyPath)) {
            ExsJoin(copyPath, staging->scratch, ExsFileName(staging->files[i].copy));
            return TRUE;
        }
    }
    if (ExsSameFile(source, copyPath)) {                                    /* in place already */
        copyPath[0] = 0;
        return TRUE;
    }
    if (staging->count == staging->capacity) {                              /* one slot per name: never */
        SetLastError(EXS_ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    file = &staging->files[staging->count];
    ExsJoin(file->copy, staging->scratch, ExsFileName(source));
    file->setAside[0] = 0;
    if (GetFileAttributesW(file->copy) != EXS_INVALID_FILE_ATTRIBUTES) {
        ExsSetAsideName(file->setAside, file->copy, staging->count);
        if (file->setAside[0] == 0) {
            SetLastError(EXS_ERROR_FILENAME_EXCED_RANGE);
            return FALSE;
        }
        if (!MoveFileExW(file->copy, file->setAside, 0)) {
            file->setAside[0] = 0;
            return FALSE;
        }
    }
    staging->count++;                           /* recorded before the copy: undone either way */
    return CopyFileW(source, file->copy, FALSE);
}

/*---------------------------------------------------------------------------
  The call itself.
---------------------------------------------------------------------------*/

/* How many files the DRIVER_INFO names: driver, data, configuration, help and
   each dependent file. */
static ULONG ExsFileCount(DWORD level, const EXS_DRIVER_INFO_HEAD *info)
{
    ULONG count = 3;
    if (level >= 3) {
        LPCWSTR dependent = (LPCWSTR)info->pDependentFiles;
        count++;
        if (dependent != NULL) {
            while (*dependent != 0) { count++; dependent += ExsLength(dependent) + 1; }
        }
    }
    return count;
}

/*
 * AddPrinterDriverExW with APD_COPY_FROM_DIRECTORY for the local spooler:
 * XP's checks, the files staged, Windows 2000's own function, the files
 * taken out.
 */
static BOOL ExsAddFromDirectory(LPWSTR name, DWORD level, LPBYTE driverInfo, DWORD flags)
{
    EXS_PFN_GetPrinterDriverDirectoryW getDriverDirectory;
    const EXS_DRIVER_INFO_HEAD *callerInfo = (const EXS_DRIVER_INFO_HEAD *)driverInfo;
    BYTE        infoCopy[EXS_DRIVER_INFO_LARGEST];
    EXS_DRIVER_INFO_HEAD *info = (EXS_DRIVER_INFO_HEAD *)infoCopy;
    EXS_STAGING staging;
    WCHAR      *copyPaths = NULL;           /* driver, data, configuration, help copies */
    WCHAR      *dependents = NULL;          /* the dependent list, naming the copies    */
    DWORD       infoSize = ExsDriverInfoSize(level), needed = 0, error = 0, i;
    BOOL        result = FALSE;

    /* XP's ValidateDriverInfo, for what the flag adds to it (the rest --
       names present and shorter than MAX_PATH -- is Windows 2000's own
       check of the same structure, below). */
    if (infoSize == 0) { SetLastError(EXS_ERROR_INVALID_LEVEL); return FALSE; }
    if (driverInfo == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!ExsIsLocalFile((LPCWSTR)callerInfo->pDriverPath) || !ExsIsLocalFile((LPCWSTR)callerInfo->pConfigFile)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* The scratch directory of the DRIVER_INFO's environment (NULL: this
       machine's), as the spooler names it. */
    getDriverDirectory = (EXS_PFN_GetPrinterDriverDirectoryW)GetProcAddress(ExsWinspool(),
                                                                            "GetPrinterDriverDirectoryW");
    if (getDriverDirectory == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!getDriverDirectory(name, (LPWSTR)callerInfo->pEnvironment, 1, (LPBYTE)staging.scratch,
                            sizeof(staging.scratch), &needed))
        return FALSE;                           /* its own last error (an unknown environment, say) */

    staging.count = 0;
    staging.capacity = ExsFileCount(level, callerInfo);
    staging.files = (EXS_STAGED_FILE *)LocalAlloc(EXS_LMEM_ZEROINIT, staging.capacity * sizeof(EXS_STAGED_FILE));
    copyPaths = (WCHAR *)LocalAlloc(EXS_LMEM_ZEROINIT, 4 * MAX_PATH * sizeof(WCHAR));
    if (staging.files == NULL || copyPaths == NULL) { error = EXS_ERROR_NOT_ENOUGH_MEMORY; goto done; }

    for (i = 0; i < infoSize; i++) infoCopy[i] = driverInfo[i];

    /* Driver, data, configuration and help files. */
    {
        PVOID *members[4];
        ULONG memberCount = (level >= 3) ? 4 : 3, m;
        members[0] = &info->pDriverPath;
        members[1] = &info->pDataFile;
        members[2] = &info->pConfigFile;
        members[3] = &info->pHelpFile;
        for (m = 0; m < memberCount; m++) {
            WCHAR *copyPath = copyPaths + m * MAX_PATH;
            if (!ExsStageFile(&staging, (LPCWSTR)*members[m], copyPath)) { error = GetLastError(); goto done; }
            if (copyPath[0] != 0) *members[m] = copyPath;
        }
    }

    /* The dependent files: the same list, each name pointing at its copy. */
    if (level >= 3 && callerInfo->pDependentFiles != NULL) {
        LPCWSTR source = (LPCWSTR)callerInfo->pDependentFiles;
        ULONG   dependentCount = staging.capacity - 4, position = 0;
        WCHAR   copyPath[MAX_PATH];
        dependents = (WCHAR *)LocalAlloc(EXS_LMEM_ZEROINIT,
                                         (ExsMultiLength(source) + dependentCount * MAX_PATH) * sizeof(WCHAR));
        if (dependents == NULL) { error = EXS_ERROR_NOT_ENOUGH_MEMORY; goto done; }
        while (*source != 0) {
            LPCWSTR entry = source;
            ULONG   length;
            if (!ExsStageFile(&staging, source, copyPath)) { error = GetLastError(); goto done; }
            if (copyPath[0] != 0) entry = copyPath;
            length = ExsLength(entry);
            for (i = 0; i <= length; i++) dependents[position + i] = entry[i];
            position += length + 1;
            source += ExsLength(source) + 1;
        }
        dependents[position] = 0;
        info->pDependentFiles = dependents;
    }

    /* Windows 2000's own function, reading the copies from the scratch
       directory as it always does. */
    result = ExsGenuineAddPrinterDriverExW(name, level, infoCopy, flags & ~EXS_APD_COPY_FROM_DIRECTORY);
    error = result ? 0 : GetLastError();

done:
    if (staging.files != NULL) ExsUnstage(&staging);
    if (dependents != NULL) LocalFree(dependents);
    if (copyPaths != NULL) LocalFree(copyPaths);
    if (staging.files != NULL) LocalFree(staging.files);
    if (!result) SetLastError(error != 0 ? error : ERROR_INVALID_PARAMETER);
    return result;
}

/*===========================================================================
  AddPrinterDriverExW -- the augmented winspool.drv's export.
===========================================================================*/
BOOL WINAPI ExSpoolAddPrinterDriverExW(LPWSTR name, DWORD level, LPBYTE driverInfo, DWORD flags)
{
    if (!(flags & EXS_APD_COPY_FROM_DIRECTORY) || !ExsIsLocalSpooler(name))
        return ExsGenuineAddPrinterDriverExW(name, level, driverInfo, flags);
    return ExsAddFromDirectory(name, level, driverInfo, flags);
}

/*===========================================================================
  AddPrinterDriverExA -- with APD_COPY_FROM_DIRECTORY, the server name and
  the DRIVER_INFO's strings made wide in the system's ANSI code page (what
  winspool.drv's own ANSI function does before its call to the spooler), then
  the wide function above; without it, Windows 2000's own function.
===========================================================================*/

/* A wide copy of an ANSI string (or of a list of strings when isList), in
   memory the caller frees; NULL for NULL. *failed is set when the memory or
   the conversion fails. */
static LPWSTR ExsWiden(LPCSTR text, BOOL isList, BOOL *failed)
{
    int length, wideLength;
    LPWSTR wide;
    if (text == NULL) return NULL;
    if (isList) {
        LPCSTR scan = text;
        while (*scan != 0) { while (*scan != 0) scan++; scan++; }
        length = (int)(scan - text) + 1;        /* the final NUL included */
    } else {
        length = -1;                            /* through the terminating NUL */
    }
    wideLength = MultiByteToWideChar(CP_ACP, 0, text, length, NULL, 0);
    wide = (wideLength > 0) ? (LPWSTR)LocalAlloc(EXS_LMEM_ZEROINIT, (SIZE_T)(wideLength + 1) * sizeof(WCHAR)) : NULL;
    if (wide == NULL || MultiByteToWideChar(CP_ACP, 0, text, length, wide, wideLength) == 0) {
        if (wide != NULL) LocalFree(wide);
        *failed = TRUE;
        return NULL;
    }
    return wide;
}

BOOL WINAPI ExSpoolAddPrinterDriverExA(LPSTR name, DWORD level, LPBYTE driverInfo, DWORD flags)
{
    /* Where the DRIVER_INFO's strings are (byte offsets, x86), and which of
       them are lists: the dependent files and the previous names. */
    static const BYTE kStringOffsets[] = { 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 64, 68, 72, 76 };
    static const BYTE kListOffsets[]   = { 28, 40 };
    BYTE    wideInfo[EXS_DRIVER_INFO_LARGEST];
    LPWSTR  wideStrings[sizeof(kStringOffsets)];
    LPWSTR  wideName = NULL;
    DWORD   infoSize = ExsDriverInfoSize(level), error, i, k;
    BOOL    failed = FALSE, result;

    if (!(flags & EXS_APD_COPY_FROM_DIRECTORY) || driverInfo == NULL || infoSize == 0)
        return ExsGenuineAddPrinterDriverExA(name, level, driverInfo, flags);

    for (i = 0; i < sizeof(kStringOffsets); i++) wideStrings[i] = NULL;
    for (i = 0; i < infoSize; i++) wideInfo[i] = driverInfo[i];
    wideName = ExsWiden(name, FALSE, &failed);
    for (i = 0; i < sizeof(kStringOffsets) && !failed; i++) {
        BOOL isList = FALSE;
        if (kStringOffsets[i] + sizeof(PVOID) > infoSize) continue;   /* not in this level */
        for (k = 0; k < sizeof(kListOffsets); k++) isList |= (kStringOffsets[i] == kListOffsets[k]);
        wideStrings[i] = ExsWiden(*(LPCSTR *)(driverInfo + kStringOffsets[i]), isList, &failed);
        *(LPWSTR *)(wideInfo + kStringOffsets[i]) = wideStrings[i];
    }

    if (failed) {
        result = FALSE;
        error = EXS_ERROR_NOT_ENOUGH_MEMORY;
    } else {
        result = ExSpoolAddPrinterDriverExW(wideName, level, wideInfo, flags);
        error = result ? 0 : GetLastError();
    }
    for (i = 0; i < sizeof(kStringOffsets); i++) if (wideStrings[i] != NULL) LocalFree(wideStrings[i]);
    if (wideName != NULL) LocalFree(wideName);
    if (!result) SetLastError(error);
    return result;
}
