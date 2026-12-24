/*===========================================================================
  exversion_location.c -- where a module's image file lies: Windows' own
                          modules keep the running system's version in a
                          program that was given another.

  WHY
  ---
  Windows XP gives a program another Windows version through its
  compatibility layers (the version lie of the "Windows XP SP3" or "Windows
  2000" layer, ...). Its shim engine applies such a layer to the program's
  own modules only: by default it leaves out every module whose file lies in
  the system directory or in the side-by-side store (its debug log names
  such a module "excluded ... because it is in System32/WinSXS"; ReactOS'
  shim engine, written after Windows', has the same default). Windows' own
  DLLs in a program given another version therefore keep seeing the Windows
  they run on, and keep working the way they work on it.

  ExCompat gives a program its saved version through the PEB fields every
  version function reads, so without this test every module of the program
  -- Windows 2000's own DLLs included -- saw Windows XP. Some of them decide
  how to work by the version: Internet Explorer 6's shlwapi.dll
  (6.0.2800.1106, the one Windows 2000 has once Internet Explorer 6 is
  installed) asks IsOS(OS_WHISTLERORGREATER) in AssocCreate and, told Windows
  XP, hands every file-association query to shell32's CLSID_QueryAssociations
  -- a class only Windows XP's shell32 provides; Windows 2000's registry has
  no such class, and every query failed. In Notepad given Windows XP SP3, in
  Photoshop CS4, After Effects CS4 and every other program given it, the
  common file dialog showed "My Documents" without a name, in its places bar
  and in its "Look in" list (traced in the running guest: shlwapi's
  AssocCreate asking IsOS(18) for every query of the dialog).

  HOW
  ---
  The memory manager names the file an image is a view of
  (NtQueryVirtualMemory, information class MemorySectionName: the NT path,
  e.g. \Device\HarddiskVolume1\WINNT\system32\shlwapi.dll). No loader lock is
  taken, so the test is safe in any thread, in a DllMain included. The two
  folders are found once per process from ntdll.dll's own mapped file (the
  file NtQueryVirtualMemory itself lives in), which always lies in the
  system directory: its folder is the system directory, and the folder above
  it -- Windows' folder, of which the system directory is always "system32"
  -- with "WinSxS" is the side-by-side store (where ExKernel keeps Windows
  XP's assemblies, as Windows XP keeps them).
  No path is written in: the test holds whatever drive Windows is on,
  whatever its folder is called (WINNT, Windows, ...) and on every Windows
  2000 language. The comparison is the one Windows' shim engine makes -- a
  prefix, without case (ntdll's RtlPrefixUnicodeString) -- on whole folder
  names: each prefix ends with its backslash, so a folder whose name merely
  begins the same (system32x) is not taken for it.

  The folders are found in ExVersion's DllMain, before any version call can
  be answered; a process in which that failed finds them at the first call
  that needs them. A thread arriving while another one is finding them
  waits the few microseconds that takes, so no module is ever answered
  before the test can be made (shlwapi keeps the first answer IsOS gets).
  Finding them never waits for anything itself -- ntdll's routines are
  resolved before the claim, and only the memory manager is asked -- so the
  wait cannot deadlock with the loader lock a DllMain holds.
===========================================================================*/
#include "exversion_private.h"

__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);

#define EXV_MEMORY_SECTION_NAME   2u                       /* NtQueryVirtualMemory: MemorySectionName */
#define EXV_CURRENT_PROCESS       ((HANDLE)(LONG_PTR)-1)
/* Characters of a mapped file's NT path this unit reads: a MAX_PATH path and
   the device name in front of it (\Device\HarddiskVolume12\ is 25). A longer
   name is not in either folder's form ExKernel or Windows install files in. */
#define EXV_PATH_CHARACTERS       320u

/* NtQueryVirtualMemory's answer for MemorySectionName: a counted string, and
   the characters it points at right behind it. */
typedef struct _EXV_SECTION_NAME {
    EXV_UNICODE_STRING name;
    WCHAR              characters[EXV_PATH_CHARACTERS];
} EXV_SECTION_NAME;

static const WCHAR kSideBySideFolderName[] = { 'W','i','n','S','x','S','\\', 0 };
#define EXV_SIDE_BY_SIDE_NAME_CHARACTERS  7u                /* "WinSxS\" */

/* The two folders as NT paths, each ending with its backslash, and their
   counted strings; written once, then read only. */
#define FOLDERS_UNREAD   0
#define FOLDERS_FINDING  1
#define FOLDERS_FOUND    2

static LONG volatile      g_foldersState = FOLDERS_UNREAD;
static WCHAR              g_systemFolder[EXV_PATH_CHARACTERS + 1];
static WCHAR              g_sideBySideFolder[EXV_PATH_CHARACTERS + EXV_SIDE_BY_SIDE_NAME_CHARACTERS + 1];
static EXV_UNICODE_STRING g_systemFolderString;
static EXV_UNICODE_STRING g_sideBySideFolderString;

/* The NT path of the file the image mapped at `image` is a view of: TRUE with
   `file->name` pointing at it (inside `file`), FALSE when the memory manager
   cannot name it here. */
static BOOL ExvImageFileName(const BYTE *image, EXV_SECTION_NAME *file)
{
    const EXV_NTDLL_ROUTINES *ntdll = ExvNtdll();
    SIZE_T returned = 0;
    const BYTE *first, *end;

    if (ntdll->NtQueryVirtualMemory == NULL || image == NULL) return FALSE;
    /* the address may lie anywhere inside the image: its region's view names the file */
    if (ntdll->NtQueryVirtualMemory(EXV_CURRENT_PROCESS, (PVOID)image, EXV_MEMORY_SECTION_NAME,
                                    file, sizeof(*file), &returned) != EXV_STATUS_SUCCESS)
        return FALSE;
    /* the characters must be the ones written into our buffer */
    first = (const BYTE *)file->name.Buffer;
    end   = (const BYTE *)file + sizeof(*file);
    if (file->name.Length == 0 || (file->name.Length & 1) != 0 ||
        first < (const BYTE *)file->characters || first + file->name.Length > end)
        return FALSE;
    return TRUE;
}

/* The system directory and the side-by-side store, from ntdll.dll's own
   mapped file (the routine that names it lies in it); FALSE when it cannot
   be named. */
static BOOL ExvFindFoldersNow(const EXV_NTDLL_ROUTINES *ntdll)
{
    EXV_SECTION_NAME ntdllFile;
    const WCHAR     *path;
    ULONG            characters, systemFolderEnd, windowsFolderEnd, i, k;

    if (!ExvImageFileName((const BYTE *)(ULONG_PTR)ntdll->NtQueryVirtualMemory, &ntdllFile)) return FALSE;
    path       = ntdllFile.name.Buffer;
    characters = ntdllFile.name.Length / sizeof(WCHAR);

    /* The system directory: ntdll.dll's folder, up to and with its
       backslash (\Device\HarddiskVolume1\WINNT\system32\). */
    systemFolderEnd = characters;
    while (systemFolderEnd > 0 && path[systemFolderEnd - 1] != '\\') systemFolderEnd--;
    if (systemFolderEnd < 2) return FALSE;
    /* Windows' folder: the one above it (\Device\HarddiskVolume1\WINNT\). */
    windowsFolderEnd = systemFolderEnd - 1;
    while (windowsFolderEnd > 0 && path[windowsFolderEnd - 1] != '\\') windowsFolderEnd--;
    if (windowsFolderEnd == 0) return FALSE;

    for (i = 0; i < systemFolderEnd; i++) g_systemFolder[i] = path[i];
    g_systemFolder[systemFolderEnd] = 0;
    for (i = 0; i < windowsFolderEnd; i++) g_sideBySideFolder[i] = path[i];
    for (k = 0; kSideBySideFolderName[k] != 0; k++) g_sideBySideFolder[i + k] = kSideBySideFolderName[k];
    g_sideBySideFolder[i + k] = 0;

    g_systemFolderString.Length            = (USHORT)(systemFolderEnd * sizeof(WCHAR));
    g_systemFolderString.MaximumLength     = (USHORT)sizeof(g_systemFolder);
    g_systemFolderString.Buffer            = g_systemFolder;
    g_sideBySideFolderString.Length        = (USHORT)((i + k) * sizeof(WCHAR));
    g_sideBySideFolderString.MaximumLength = (USHORT)sizeof(g_sideBySideFolder);
    g_sideBySideFolderString.Buffer        = g_sideBySideFolder;
    return TRUE;
}

/* TRUE once the folders are known. The thread that moves the state from
   UNREAD to FINDING finds them; a thread that meets FINDING waits for it.
   A failure returns the state to UNREAD (the next call tries again). */
static BOOL ExvFoldersKnown(void)
{
    /* resolved before the claim: the finder then waits for nothing */
    const EXV_NTDLL_ROUTINES *ntdll = ExvNtdll();

    if (ntdll->NtQueryVirtualMemory == NULL || ntdll->RtlPrefixUnicodeString == NULL) return FALSE;
    for (;;) {
        LONG state = g_foldersState;
        if (state == FOLDERS_FOUND) {
            /* the folders were complete before the state became FOUND; keep the
               compiler from reading them before the state */
            __asm__ __volatile__("" : : : "memory");
            return TRUE;
        }
        if (state == FOLDERS_FINDING) {
            Sleep(0);                                   /* the finder runs a few microseconds */
            continue;
        }
        if (InterlockedCompareExchange(&g_foldersState, FOLDERS_FINDING, FOLDERS_UNREAD) != FOLDERS_UNREAD)
            continue;                                   /* another thread claimed it: look again */
        if (ExvFindFoldersNow(ntdll)) {
            InterlockedExchange(&g_foldersState, FOLDERS_FOUND);
            return TRUE;
        }
        InterlockedExchange(&g_foldersState, FOLDERS_UNREAD);
        return FALSE;
    }
}

void ExvFindWindowsFolders(void)
{
    (void)ExvFoldersKnown();
}

BOOL ExvImageIsWindowsComponent(const BYTE *image)
{
    const EXV_NTDLL_ROUTINES *ntdll = ExvNtdll();
    EXV_SECTION_NAME file;

    if (!ExvFoldersKnown()) return FALSE;
    if (!ExvImageFileName(image, &file)) return FALSE;
    return ntdll->RtlPrefixUnicodeString(&g_systemFolderString, &file.name, TRUE) ||
           ntdll->RtlPrefixUnicodeString(&g_sideBySideFolderString, &file.name, TRUE);
}
