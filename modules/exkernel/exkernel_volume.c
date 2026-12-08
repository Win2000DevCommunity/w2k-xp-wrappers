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
 * Windows 2000's mount manager predates that IOCTL, so the same list is built
 * from the volume-management calls Windows 2000 has always exported: each drive
 * letter whose volume (GetVolumeNameForVolumeMountPointW) is this volume, then
 * every mounted folder (FindFirst/NextVolumeMountPointW on each volume) that
 * leads to it -- including folders on volumes that are themselves only reachable
 * through a mounted folder. Drive letters are visited A..Z and critical-error
 * dialogs are suppressed while the volumes are queried (an empty floppy or CD
 * drive must not raise a message box).
 *============================================================================*/
#include "excore.h"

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

BOOL WINAPI ExKernelGetVolumePathNamesForVolumeNameW(LPCWSTR lpszVolumeName, LPWSTR lpszVolumePathNames,
                                                     DWORD cchBufferLength, PDWORD lpcchReturnLength)
{
    EXV_SCRATCH *scratch;
    DWORD needed = 1, written = 0;                       /* the list's final NUL */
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
    scratch = (EXV_SCRATCH *)HeapAlloc(GetProcessHeap(), 0, sizeof(EXV_SCRATCH));
    if (scratch == NULL) { SetLastError(EXV_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    scratch->knownCount = 0;

    previousErrorMode = SetErrorMode(EXV_SEM_FAILCRITICALERRORS);
    ExvDiscoverPaths(scratch);
    SetErrorMode(previousErrorMode);

    /* The list: this volume's paths in discovery order (drive letter first), each
       NUL-terminated, then the final NUL. What fits is written, as on XP. */
    for (i = 0; i < scratch->knownCount; i++) {
        const WCHAR *path = scratch->known[i].path;
        SIZE_T length, c;
        if (!ExvSameName(scratch->known[i].volume, lpszVolumeName)) continue;
        length = ExvLength(path);
        needed += (DWORD)length + 1;
        for (c = 0; c <= length; c++) {
            if (lpszVolumePathNames == NULL || written >= cchBufferLength) break;
            lpszVolumePathNames[written++] = path[c];
        }
    }
    HeapFree(GetProcessHeap(), 0, scratch);

    if (lpszVolumePathNames != NULL && needed <= cchBufferLength) {
        lpszVolumePathNames[needed - 1] = 0;
        if (lpcchReturnLength != NULL) *lpcchReturnLength = needed;
        return TRUE;
    }
    if (lpcchReturnLength != NULL) *lpcchReturnLength = needed;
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
