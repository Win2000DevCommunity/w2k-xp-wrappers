/*============================================================================
 * exsvchost_systemdlls.c -- does Windows still use the system DLLs that
 *                           ExWrapper has augmented?
 *
 * Windows replaces system DLLs, too: a hotfix brings a newer kernel32.dll,
 * another type of computer in Device Manager Windows' multiprocessor builds. The
 * functions of Windows XP that ExWrapper has given to the file are gone then. For
 * the computer type a co-installer sees to it at once
 * (modules/exsetup/exsetup_computertype.c). This is for everything else, and for
 * a co-installer that has not been called.
 *
 * Setup keeps a copy of each file it has augmented in "sysaug" in its folder. In
 * every start of Windows, once the user has had time to begin, the thread of
 * exsvchost_installer.c compares the head of each with the file in system32: an
 * executable's head holds its checksum, its size and its sections, so another
 * build, another version or a file without the additions has another one. That
 * takes some thirty small reads. When one differs, "ExWrapperSetup.exe /follow
 * /tell" is started, which augments what Windows has put there and tells the user
 * that a restart is due (modules/exsetupgui/exwrapsetup.c, Section 10r).
 *============================================================================*/
#include "excore.h"

typedef HANDLE HKEY;
typedef struct { DWORD low, high; } FILE_TIME_;
typedef struct {                                 /* WIN32_FIND_DATAW */
    DWORD      attributes;
    FILE_TIME_ created, accessed, written;
    DWORD      sizeHigh, sizeLow, reserved[2];
    WCHAR      name[MAX_PATH], shortName[14];
} FOUND_FILE;
typedef struct {                                 /* STARTUPINFOW */
    DWORD  size;
    LPWSTR reserved, desktop, title;
    DWORD  x, y, width, height, characterColumns, characterRows, fillAttribute, flags;
    WORD   showWindow, reservedBytes;
    BYTE  *reservedData;
    HANDLE standardInput, standardOutput, standardError;
} STARTUP_INFORMATION;
typedef struct { HANDLE process, thread; DWORD processId, threadId; } PROCESS_STARTED;            /* PROCESS_INFORMATION */

__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR directory, UINT characters);
__declspec(dllimport) HANDLE  WINAPI FindFirstFileW(LPCWSTR pattern, FOUND_FILE *found);
__declspec(dllimport) BOOL    WINAPI FindNextFileW(HANDLE search, FOUND_FILE *found);
__declspec(dllimport) BOOL    WINAPI FindClose(HANDLE search);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR path, DWORD access, DWORD sharing, PVOID security, DWORD disposition,
                                                 DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, PVOID buffer, DWORD bytes, DWORD *read, PVOID overlapped);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE file, DWORD *high);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR program, LPWSTR commandLine, PVOID processSecurity,
                                                    PVOID threadSecurity, BOOL inheritHandles, DWORD flags, PVOID environment,
                                                    LPCWSTR directory, STARTUP_INFORMATION *startup, PROCESS_STARTED *started);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x0001UL
#define REG_SZ_                         1UL
#define GENERIC_READ_                   0x80000000UL
#define SHARE_EVERYTHING_               0x00000007UL
#define OPEN_EXISTING_                  3UL
#define FILE_ATTRIBUTE_DIRECTORY_       0x00000010UL
#define CREATE_NO_WINDOW_               0x08000000UL

#define PATH_CHARACTERS                 520
#define HEAD_BYTES                      4096     /* a system DLL's headers end well before that */

static BYTE  g_augmentedHead[HEAD_BYTES], g_systemHead[HEAD_BYTES];
static WCHAR g_folder[PATH_CHARACTERS], g_augmentedPath[PATH_CHARACTERS], g_systemPath[PATH_CHARACTERS];

/* `folder` \ `name`; empty when it does not fit. */
static void JoinPath(WCHAR *path, LPCWSTR folder, LPCWSTR name)
{
    DWORD length = 0;
    path[0] = 0;
    for (; *folder != 0 && length + 2 < PATH_CHARACTERS; folder++) path[length++] = *folder;
    path[length++] = '\\';
    for (; *name != 0 && length + 1 < PATH_CHARACTERS; name++) path[length++] = *name;
    path[length] = 0;
    if (*folder != 0 || *name != 0) path[0] = 0;
}

/* ExWrapper's own folder; FALSE when it is not installed. */
static BOOL FindSetupFolder(WCHAR *folder)
{
    HKEY  record;
    DWORD type = 0, bytes = (PATH_CHARACTERS - 1) * sizeof(WCHAR);
    LONG  result;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper", 0, KEY_QUERY_VALUE_, &record) != 0) return FALSE;
    result = RegQueryValueExW(record, L"InstallDir", NULL, &type, (BYTE *)folder, &bytes);
    RegCloseKey(record);
    if (result != 0 || type != REG_SZ_) return FALSE;
    folder[bytes / sizeof(WCHAR)] = 0;
    return folder[0] != 0;
}

/* The first bytes of a file, and its size; FALSE when it cannot be read. */
static BOOL ReadHead(LPCWSTR path, BYTE head[HEAD_BYTES], DWORD *size)
{
    DWORD  read = 0, sizeHigh = 0;
    HANDLE file = CreateFileW(path, GENERIC_READ_, SHARE_EVERYTHING_, NULL, OPEN_EXISTING_, 0, NULL);
    BOOL   isRead;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    *size = GetFileSize(file, &sizeHigh);
    isRead = ReadFile(file, head, HEAD_BYTES, &read, NULL) && read == HEAD_BYTES;
    CloseHandle(file);
    return isRead;
}

/* Whether system32 has something else than the augmented copy `name`. What
   cannot be read is no reason to do anything. */
static BOOL IsReplaced(LPCWSTR augmentedFolder, LPCWSTR systemFolder, LPCWSTR name)
{
    DWORD augmentedSize, systemSize, index;
    JoinPath(g_augmentedPath, augmentedFolder, name);
    JoinPath(g_systemPath, systemFolder, name);
    if (!ReadHead(g_augmentedPath, g_augmentedHead, &augmentedSize) || !ReadHead(g_systemPath, g_systemHead, &systemSize)) return FALSE;
    if (augmentedSize != systemSize) return TRUE;
    for (index = 0; index < HEAD_BYTES; index++) if (g_augmentedHead[index] != g_systemHead[index]) return TRUE;
    return FALSE;
}

static BOOL IsAnyReplaced(LPCWSTR setupFolder)
{
    static WCHAR augmentedFolder[PATH_CHARACTERS], systemFolder[MAX_PATH], pattern[PATH_CHARACTERS];
    static FOUND_FILE found;
    HANDLE search;
    UINT   length = GetSystemDirectoryW(systemFolder, MAX_PATH);
    BOOL   isReplaced = FALSE;

    if (length == 0 || length >= MAX_PATH) return FALSE;
    JoinPath(augmentedFolder, setupFolder, L"sysaug");
    JoinPath(pattern, augmentedFolder, L"*.*");
    search = FindFirstFileW(pattern, &found);
    if (search == INVALID_HANDLE_VALUE) return FALSE;
    do {
        if ((found.attributes & FILE_ATTRIBUTE_DIRECTORY_) != 0 || lstrcmpiW(found.name, L"sysdlls.recipe") == 0) continue;
        isReplaced = IsReplaced(augmentedFolder, systemFolder, found.name);
    } while (!isReplaced && FindNextFileW(search, &found));
    FindClose(search);
    return isReplaced;
}

/* One look, and Setup is started when there is something to do. It is not waited
   for: it may stand there with its message until the user comes back. */
void ExsFollowSystemDlls(void)
{
    static WCHAR program[PATH_CHARACTERS], commandLine[PATH_CHARACTERS + 32];
    static const WCHAR kOptions[] = L"\" /follow /tell";
    STARTUP_INFORMATION startup;
    PROCESS_STARTED started;
    DWORD index, length = 0;

    if (!FindSetupFolder(g_folder) || !IsAnyReplaced(g_folder)) return;
    JoinPath(program, g_folder, L"ExWrapperSetup.exe");
    commandLine[length++] = '"';
    for (index = 0; program[index] != 0; index++) commandLine[length++] = program[index];
    for (index = 0; kOptions[index] != 0; index++) commandLine[length++] = kOptions[index];
    commandLine[length] = 0;
    for (index = 0; index < sizeof(startup); index++) ((BYTE *)&startup)[index] = 0;
    startup.size = sizeof(startup);
    if (!CreateProcessW(program, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW_, NULL, NULL, &startup, &started)) return;
    CloseHandle(started.thread);
    CloseHandle(started.process);
}
