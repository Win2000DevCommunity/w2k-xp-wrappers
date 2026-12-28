/*============================================================================
 * exkernel_volume.c -- GetVolumePathNamesForVolumeNameW/A for Windows 2000.
 *
 * Windows XP added GetVolumePathNamesForVolumeName: given a volume GUID path
 * ("\\?\Volume{...}\") it lists every path at which that volume is reachable --
 * its drive letter and the folders it is mounted on -- as a multi-string.
 * Office 2010 imports it by name (OneNote's ONMAIN.DLL, ONFILTER.DLL and the
 * Office document cache CSI.DLL that MSO.DLL loads).
 *
 * XP's kernel32 (reverse-engineered, 5.1.2600.5512):
 *   * the name must end in '\' -- otherwise ERROR_INVALID_NAME (from
 *     STATUS_OBJECT_NAME_INVALID) -- and must have the exact shape
 *     \\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\ -- otherwise
 *     ERROR_INVALID_PARAMETER;
 *   * the paths come from the XP mount manager (IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_
 *     PATHS: the drive letter first, then the mount-point folders) and each is
 *     returned with a trailing '\', the list ending in an extra NUL;
 *   * success: TRUE, *lpcchReturnLength = characters written including the
 *     final NUL; a volume with no path yields just that final NUL;
 *   * buffer too small: FALSE, ERROR_MORE_DATA, *lpcchReturnLength = the size
 *     needed (what fits has been written).
 *
 * Windows 2000's mount manager predates that IOCTL; ExNtos.sys answers it in its
 * place (exntos_mountcodes.c), so the list comes from there, for every user, as
 * on Windows XP. Where ExNtos.sys does not run, the same list is built from the
 * volume-management calls Windows 2000 has always exported: each drive letter
 * whose volume (GetVolumeNameForVolumeMountPointW) is this volume, then every
 * mounted folder (FindFirst/NextVolumeMountPointW on each volume) that leads to
 * it -- including folders on volumes that are themselves only reachable through
 * a mounted folder. Drive letters are visited A..Z and critical-error dialogs
 * are suppressed while the volumes are queried (an empty floppy or CD drive must
 * not raise a message box). That way needs the right to read the volumes.
 *============================================================================*/
#include "excore.h"

#define EXV_ERROR_INVALID_FUNCTION   1u
#define EXV_ERROR_NOT_ENOUGH_MEMORY  8u
#define EXV_ERROR_INVALID_PARAMETER  87u
#define EXV_ERROR_INVALID_NAME       123u
#define EXV_ERROR_MORE_DATA          234u
#define EXV_SEM_FAILCRITICALERRORS   0x0001u
#define EXV_INVALID_HANDLE           ((HANDLE)(LONG_PTR)-1)
#define EXV_VOLUME_NAME_CHARS        50          /* "\\?\Volume{GUID}\" + NUL = 50 */
#define EXV_PATH_CHARS               520
#define EXV_MAX_PATHS                64          /* reachable paths of one volume       */
#define EXV_MAX_VOLUMES              64          /* volumes walked for mount points     */
#define EXV_SHARE_READ_WRITE         3u
#define EXV_OPEN_EXISTING            3u
#define EXV_IOCTL_QUERY_VOLUME_PATHS 0x006D0034u /* IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS */
#define EXV_FIRST_ANSWER_CHARS       260

__declspec(dllimport) BOOL   WINAPI GetVolumeNameForVolumeMountPointW(LPCWSTR mountPoint, LPWSTR volumeName,
                                                                      DWORD length);
__declspec(dllimport) HANDLE WINAPI FindFirstVolumeW(LPWSTR volumeName, DWORD length);
__declspec(dllimport) BOOL   WINAPI FindNextVolumeW(HANDLE find, LPWSTR volumeName, DWORD length);
__declspec(dllimport) BOOL   WINAPI FindVolumeClose(HANDLE find);
__declspec(dllimport) HANDLE WINAPI FindFirstVolumeMountPointW(LPCWSTR rootPath, LPWSTR mountPoint, DWORD length);
__declspec(dllimport) BOOL   WINAPI FindNextVolumeMountPointW(HANDLE find, LPWSTR mountPoint, DWORD length);
__declspec(dllimport) BOOL   WINAPI FindVolumeMountPointClose(HANDLE find);
__declspec(dllimport) DWORD  WINAPI GetLogicalDrives(void);
__declspec(dllimport) UINT   WINAPI SetErrorMode(UINT mode);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR fileName, DWORD access, DWORD share, PVOID security, DWORD disposition,
                                                DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI DeviceIoControl(HANDLE device, DWORD code, LPVOID input, DWORD inputBytes, LPVOID output,
                                                    DWORD outputBytes, PDWORD returned, PVOID overlapped);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);

/* One volume we know a path to (the root itself is a path: "X:\" or "X:\mnt\"). */
typedef struct {
    WCHAR volume[EXV_VOLUME_NAME_CHARS];
    WCHAR path[EXV_PATH_CHARS];
} EXV_KNOWN_PATH;

typedef struct {
    EXV_KNOWN_PATH known[EXV_MAX_PATHS * 2];     /* every (volume, path) pair discovered */
    ULONG          knownCount;
    WCHAR          mountPoint[EXV_PATH_CHARS];
    WCHAR          candidate[EXV_PATH_CHARS];
    WCHAR          volume[EXV_VOLUME_NAME_CHARS];
} EXV_SCRATCH;

static SIZE_T ExvLength(const WCHAR *text) { SIZE_T n = 0; while (text[n] != 0) n++; return n; }

static WCHAR ExvUpper(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c; }

static BOOL ExvSameName(const WCHAR *first, const WCHAR *second)
{
    for (; *first != 0 || *second != 0; first++, second++)
        if (ExvUpper(*first) != ExvUpper(*second)) return FALSE;
    return TRUE;
}

static BOOL ExvCopy(WCHAR *target, SIZE_T capacity, const WCHAR *source)
{
    SIZE_T length = ExvLength(source), i;
    if (length >= capacity) return FALSE;
    for (i = 0; i <= length; i++) target[i] = source[i];
    return TRUE;
}

/* \\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\ exactly (XP's own check:
   49 characters, the prefix, the braces and the four dashes). */
static BOOL ExvIsVolumeGuidPath(const WCHAR *name)
{
    static const char kPrefix[] = "\\\\?\\Volume{";
    SIZE_T i;
    if (ExvLength(name) != 49) return FALSE;
    for (i = 0; kPrefix[i] != 0; i++)
        if (name[i] != (WCHAR)kPrefix[i] && !(i == 1 && name[i] == '?')) return FALSE;
    return name[19] == '-' && name[24] == '-' && name[29] == '-' && name[34] == '-' &&
           name[47] == '}' && name[48] == '\\';
}

static void ExvRemember(EXV_SCRATCH *scratch, const WCHAR *volume, const WCHAR *path)
{
    ULONG i;
    if (scratch->knownCount >= EXV_MAX_PATHS * 2) return;
    for (i = 0; i < scratch->knownCount; i++)
        if (ExvSameName(scratch->known[i].path, path)) return;          /* already known */
    if (ExvCopy(scratch->known[scratch->knownCount].volume, EXV_VOLUME_NAME_CHARS, volume) &&
        ExvCopy(scratch->known[scratch->knownCount].path, EXV_PATH_CHARS, path))
        scratch->knownCount++;
}

/* Discover every reachable path of every volume: drive letters, then mounted
   folders hosted on any already-reachable path, until nothing new appears. */
static void ExvDiscoverPaths(EXV_SCRATCH *scratch)
{
    DWORD drives = GetLogicalDrives();
    ULONG examined = 0;
    int letter;

    for (letter = 0; letter < 26; letter++) {
        WCHAR root[4];
        if ((drives & (1u << letter)) == 0) continue;
        root[0] = (WCHAR)('A' + letter); root[1] = ':'; root[2] = '\\'; root[3] = 0;
        if (GetVolumeNameForVolumeMountPointW(root, scratch->volume, EXV_VOLUME_NAME_CHARS))
            ExvRemember(scratch, scratch->volume, root);
    }

    /* Each known path is the root of a volume: list the folders mounted on it. */
    while (examined < scratch->knownCount && examined < EXV_MAX_VOLUMES * 2) {
        const WCHAR *hostVolume = scratch->known[examined].volume;
        HANDLE find = FindFirstVolumeMountPointW(hostVolume, scratch->mountPoint, EXV_PATH_CHARS);
        if (find != EXV_INVALID_HANDLE) {
            do {
                /* the folder, reached through this particular host path */
                if (ExvCopy(scratch->candidate, EXV_PATH_CHARS, scratch->known[examined].path) &&
                    ExvLength(scratch->candidate) + ExvLength(scratch->mountPoint) < EXV_PATH_CHARS) {
                    SIZE_T used = ExvLength(scratch->candidate), i;
                    for (i = 0; scratch->mountPoint[i] != 0; i++) scratch->candidate[used + i] = scratch->mountPoint[i];
                    scratch->candidate[used + i] = 0;
                    if (GetVolumeNameForVolumeMountPointW(scratch->candidate, scratch->volume,
                                                          EXV_VOLUME_NAME_CHARS))
                        ExvRemember(scratch, scratch->volume, scratch->candidate);
                }
            } while (FindNextVolumeMountPointW(find, scratch->mountPoint, EXV_PATH_CHARS));
            FindVolumeMountPointClose(find);
        }
        examined++;
    }
}

/* The caller's multi-string: what fits is written, all of it is counted. */
typedef struct {
    WCHAR *text;                                 /* NULL: only count            */
    DWORD  capacity;                             /* characters                  */
    DWORD  needed;
} EXV_LIST;

static void ExvPutCharacters(EXV_LIST *list, const WCHAR *text, SIZE_T length)
{
    for (; length != 0; length--, text++, list->needed++)
        if (list->text != NULL && list->needed < list->capacity) list->text[list->needed] = *text;
}

/* IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS: the paths, each without the backslash
   at its end, as a multi-string from the process heap (the caller frees it).
   NULL with the last error when there is no answer. */
typedef struct {                                 /* MOUNTMGR_VOLUME_PATHS       */
    ULONG multiSzBytes;
    WCHAR multiSz[1];
} EXV_VOLUME_PATHS;

static EXV_VOLUME_PATHS *ExvAskMountManager(LPCWSTR volumeName)
{
    struct { USHORT nameBytes; WCHAR name[EXV_VOLUME_NAME_CHARS]; } target;      /* MOUNTMGR_TARGET_NAME */
    HANDLE mountManager = CreateFileW(L"\\\\.\\MountPointManager", 0, EXV_SHARE_READ_WRITE, NULL, EXV_OPEN_EXISTING, 0, NULL);
    EXV_VOLUME_PATHS *paths = NULL;
    DWORD bytes = sizeof(ULONG) + EXV_FIRST_ANSWER_CHARS * sizeof(WCHAR), returned, error;

    if (mountManager == EXV_INVALID_HANDLE) return NULL;
    ExvCopy(target.name, EXV_VOLUME_NAME_CHARS, volumeName);
    target.name[1] = '?';                        /* "\??\Volume{...}", without the last backslash */
    target.nameBytes = (USHORT)((ExvLength(volumeName) - 1) * sizeof(WCHAR));
    for (;;) {
        paths = (EXV_VOLUME_PATHS *)HeapAlloc(GetProcessHeap(), 0, bytes);
        if (paths == NULL) { error = EXV_ERROR_NOT_ENOUGH_MEMORY; break; }
        if (DeviceIoControl(mountManager, EXV_IOCTL_QUERY_VOLUME_PATHS, &target, sizeof(USHORT) + target.nameBytes, paths, bytes,
                            &returned, NULL)) {
            error = 0;
            break;
        }
        error = GetLastError();
        returned = paths->multiSzBytes;
        HeapFree(GetProcessHeap(), 0, paths);
        paths = NULL;
        if (error != EXV_ERROR_MORE_DATA) break;
        bytes = sizeof(ULONG) + returned;        /* the answer told how much it is */
    }
    CloseHandle(mountManager);
    if (error != 0) SetLastError(error);
    return paths;
}

BOOL WINAPI ExKernelGetVolumePathNamesForVolumeNameW(LPCWSTR lpszVolumeName, LPWSTR lpszVolumePathNames,
                                                     DWORD cchBufferLength, PDWORD lpcchReturnLength)
{
    static const WCHAR kBackslashAndEnd[2] = { '\\', 0 };
    EXV_VOLUME_PATHS *paths;
    EXV_SCRATCH *scratch;
    EXV_LIST list;
    UINT previousErrorMode;
    ULONG i;

    if (lpszVolumeName == NULL || lpszVolumeName[0] == 0 ||
        lpszVolumeName[ExvLength(lpszVolumeName) - 1] != '\\') {
        SetLastError(EXV_ERROR_INVALID_NAME);
        return FALSE;
    }
    if (!ExvIsVolumeGuidPath(lpszVolumeName)) {
        SetLastError(EXV_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    list.text = lpszVolumePathNames;
    list.capacity = cchBufferLength;
    list.needed = 0;

    paths = ExvAskMountManager(lpszVolumeName);
    if (paths != NULL) {
        const WCHAR *path = paths->multiSz;
        for (; *path != 0; path += ExvLength(path) + 1) {
            ExvPutCharacters(&list, path, ExvLength(path));
            ExvPutCharacters(&list, kBackslashAndEnd, 2);
        }
        HeapFree(GetProcessHeap(), 0, paths);
    } else {
        if (GetLastError() != EXV_ERROR_INVALID_FUNCTION) return FALSE;
        /* The mount manager is Windows 2000's own. */
        scratch = (EXV_SCRATCH *)HeapAlloc(GetProcessHeap(), 0, sizeof(EXV_SCRATCH));
        if (scratch == NULL) { SetLastError(EXV_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        scratch->knownCount = 0;
        previousErrorMode = SetErrorMode(EXV_SEM_FAILCRITICALERRORS);
        ExvDiscoverPaths(scratch);
        SetErrorMode(previousErrorMode);
        /* This volume's paths in the order in which they were found: the drive
           letter first. */
        for (i = 0; i < scratch->knownCount; i++)
            if (ExvSameName(scratch->known[i].volume, lpszVolumeName))
                ExvPutCharacters(&list, scratch->known[i].path, ExvLength(scratch->known[i].path) + 1);
        HeapFree(GetProcessHeap(), 0, scratch);
    }
    ExvPutCharacters(&list, kBackslashAndEnd + 1, 1);    /* the list's own NUL */

    if (lpcchReturnLength != NULL) *lpcchReturnLength = list.needed;
    if (lpszVolumePathNames != NULL && list.needed <= cchBufferLength) return TRUE;
    SetLastError(EXV_ERROR_MORE_DATA);
    return FALSE;
}

/* The ANSI form (XP exports both): the volume name widened, the list narrowed
   through the system code page, sizes in ANSI characters. */
BOOL WINAPI ExKernelGetVolumePathNamesForVolumeNameA(LPCSTR lpszVolumeName, LPSTR lpszVolumePathNames,
                                                     DWORD cchBufferLength, PDWORD lpcchReturnLength)
{
    WCHAR volume[EXV_VOLUME_NAME_CHARS + 8];
    WCHAR *list;
    DWORD wideNeeded = 0, ansiNeeded;
    BOOL ok;

    if (lpszVolumeName == NULL || ExCoreAnsiToWide(lpszVolumeName, -1, volume, EXV_VOLUME_NAME_CHARS + 8) <= 0) {
        SetLastError(EXV_ERROR_INVALID_NAME);
        return FALSE;
    }
    if (!ExKernelGetVolumePathNamesForVolumeNameW(volume, NULL, 0, &wideNeeded) &&
        (wideNeeded == 0 || wideNeeded > 0x10000))
        return FALSE;                                     /* the wide form's error stands */
    list = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, wideNeeded * sizeof(WCHAR));
    if (list == NULL) { SetLastError(EXV_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ok = ExKernelGetVolumePathNamesForVolumeNameW(volume, list, wideNeeded, &wideNeeded);
    if (ok) {
        ansiNeeded = (DWORD)ExCoreWideToAnsi(list, (INT)wideNeeded, NULL, 0);
        if (lpszVolumePathNames != NULL && ansiNeeded <= cchBufferLength) {
            ExCoreWideToAnsi(list, (INT)wideNeeded, lpszVolumePathNames, (INT)cchBufferLength);
        } else {
            SetLastError(EXV_ERROR_MORE_DATA);
            ok = FALSE;
        }
        if (lpcchReturnLength != NULL) *lpcchReturnLength = ansiNeeded;
    }
    HeapFree(GetProcessHeap(), 0, list);
    return ok;
}
