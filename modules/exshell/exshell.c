/*===========================================================================
  exshell.c -- ExShell.dll, the shell32.dll extension module of ExWrapper.

  First batch: the ITEMIDLIST ("PIDL") manipulation helpers and the shell task
  allocator that shell32 exposed by name after Windows 2000. A PIDL is a packed
  list of variable-length SHITEMID items terminated by a two-byte zero; all of
  these operations are pure byte-level list manipulation, implemented in full.

  Memory uses the shell/OLE task allocator (CoTaskMemAlloc/Free), which is the
  documented owner of PIDL memory, so a PIDL produced here can be freed by the
  shell and vice versa.
===========================================================================*/
#include "exshell_internal.h"

/*---------------------------------------------------------------------------
  The OLE task allocator (ole32, present on Windows 2000). It is the allocator
  the shell namespace uses for PIDLs.
---------------------------------------------------------------------------*/
__declspec(dllimport) PVOID WINAPI CoTaskMemAlloc(SIZE_T cb);
__declspec(dllimport) VOID  WINAPI CoTaskMemFree(PVOID pv);

/* Freestanding block copy. */
static void CopyBytes(void *dst, const void *src, SIZE_T n)
{ BYTE *d=(BYTE*)dst; const BYTE *s=(const BYTE*)src; while(n--)*d++=*s++; }

/* The PIDL types (SHITEMID / ITEMIDLIST) are in exshell_internal.h. */

/*===========================================================================
  SHAlloc / SHFree -- the shell task allocator, exposed by name.
===========================================================================*/
PVOID WINAPI ExShellSHAlloc(SIZE_T cb)         { return CoTaskMemAlloc(cb); }
VOID  WINAPI ExShellSHFree(PVOID pv)           { if (pv) CoTaskMemFree(pv); }

/*===========================================================================
  Core list walking.
===========================================================================*/

/* Size in bytes of a whole PIDL, including its two-byte terminator. An empty
   or NULL PIDL has size 2 (just the terminator); NULL yields 0. */
UINT WINAPI ExShellILGetSize(LPCITEMIDLIST pidl)
{
    UINT size = 0;
    const SHITEMID *item;
    if (pidl == NULL)
        return 0;
    item = &pidl->mkid;
    while (item->cb != 0) {
        size += item->cb;
        item = (const SHITEMID *)((const BYTE *)item + item->cb);
    }
    return size + 2;                 /* add the terminating null item */
}

/* Pointer to the next item, or NULL at the terminator. */
LPITEMIDLIST WINAPI ExShellILGetNext(LPCITEMIDLIST pidl)
{
    if (pidl == NULL || pidl->mkid.cb == 0)
        return NULL;
    return (LPITEMIDLIST)((BYTE *)pidl + pidl->mkid.cb);
}

/* Pointer to the last non-terminator item (or NULL if empty). */
LPITEMIDLIST WINAPI ExShellILFindLastID(LPCITEMIDLIST pidl)
{
    const SHITEMID *item, *last = NULL;
    if (pidl == NULL)
        return NULL;
    item = &pidl->mkid;
    while (item->cb != 0) {
        last = item;
        item = (const SHITEMID *)((const BYTE *)item + item->cb);
    }
    return (LPITEMIDLIST)last;
}

/*===========================================================================
  Allocation-producing operations (caller frees with ILFree / the shell).
===========================================================================*/

/* Duplicate an entire PIDL. */
LPITEMIDLIST WINAPI ExShellILClone(LPCITEMIDLIST pidl)
{
    UINT size;
    LPITEMIDLIST copy;
    if (pidl == NULL)
        return NULL;
    size = ExShellILGetSize(pidl);
    copy = (LPITEMIDLIST)CoTaskMemAlloc(size);
    if (copy != NULL)
        CopyBytes(copy, pidl, size);
    return copy;
}

/* Duplicate only the first item (plus a fresh terminator). */
LPITEMIDLIST WINAPI ExShellILCloneFirst(LPCITEMIDLIST pidl)
{
    UINT firstLen;
    LPITEMIDLIST copy;
    if (pidl == NULL)
        return NULL;
    firstLen = pidl->mkid.cb;
    copy = (LPITEMIDLIST)CoTaskMemAlloc(firstLen + 2);
    if (copy != NULL) {
        CopyBytes(copy, pidl, firstLen);
        ((BYTE *)copy)[firstLen] = 0;       /* two-byte terminator */
        ((BYTE *)copy)[firstLen + 1] = 0;
    }
    return copy;
}

/* Concatenate two PIDLs into a newly allocated one. Either may be NULL. */
LPITEMIDLIST WINAPI ExShellILCombine(LPCITEMIDLIST pidl1, LPCITEMIDLIST pidl2)
{
    UINT len1, size2;
    LPITEMIDLIST result;
    if (pidl1 == NULL) return ExShellILClone(pidl2);
    if (pidl2 == NULL) return ExShellILClone(pidl1);
    len1  = ExShellILGetSize(pidl1) - 2;    /* first part without its terminator */
    size2 = ExShellILGetSize(pidl2);        /* second part with its terminator   */
    result = (LPITEMIDLIST)CoTaskMemAlloc(len1 + size2);
    if (result != NULL) {
        CopyBytes(result, pidl1, len1);
        CopyBytes((BYTE *)result + len1, pidl2, size2);
    }
    return result;
}

/* Append (or prepend) a single item to a PIDL, returning a new PIDL and
   freeing the original. A NULL item leaves a clone unchanged. */
LPITEMIDLIST WINAPI ExShellILAppendID(LPITEMIDLIST pidl, const SHITEMID *itemID, BOOL bEnd)
{
    UINT baseLen, itemLen;
    LPITEMIDLIST result;
    BYTE *cursor;

    itemLen = (itemID != NULL) ? itemID->cb : 0;
    baseLen = (pidl != NULL) ? (ExShellILGetSize(pidl) - 2) : 0;

    result = (LPITEMIDLIST)CoTaskMemAlloc(baseLen + itemLen + 2);
    if (result == NULL)
        return NULL;
    cursor = (BYTE *)result;

    if (bEnd) {                              /* existing items, then new item */
        if (pidl != NULL) { CopyBytes(cursor, pidl, baseLen); cursor += baseLen; }
        if (itemLen)      { CopyBytes(cursor, itemID, itemLen); cursor += itemLen; }
    } else {                                 /* new item, then existing items */
        if (itemLen)      { CopyBytes(cursor, itemID, itemLen); cursor += itemLen; }
        if (pidl != NULL) { CopyBytes(cursor, pidl, baseLen); cursor += baseLen; }
    }
    cursor[0] = 0; cursor[1] = 0;            /* terminator */

    if (pidl != NULL)
        CoTaskMemFree(pidl);
    return result;
}

/*===========================================================================
  In-place and comparison operations.
===========================================================================*/

/* Drop the last item, terminating the list where it began. TRUE if an item
   was removed. */
BOOL WINAPI ExShellILRemoveLastID(LPITEMIDLIST pidl)
{
    LPITEMIDLIST last;
    if (pidl == NULL || pidl->mkid.cb == 0)
        return FALSE;
    last = ExShellILFindLastID(pidl);
    if (last == NULL)
        return FALSE;
    last->mkid.cb = 0;                        /* new terminator at the last item */
    return TRUE;
}

/* Byte-exact equality of two PIDLs. */
BOOL WINAPI ExShellILIsEqual(LPCITEMIDLIST pidl1, LPCITEMIDLIST pidl2)
{
    UINT size1, size2, i;
    const BYTE *a = (const BYTE *)pidl1, *b = (const BYTE *)pidl2;
    if (pidl1 == pidl2) return TRUE;
    if (pidl1 == NULL || pidl2 == NULL) return FALSE;
    size1 = ExShellILGetSize(pidl1);
    size2 = ExShellILGetSize(pidl2);
    if (size1 != size2) return FALSE;
    for (i = 0; i < size1; i++)
        if (a[i] != b[i]) return FALSE;
    return TRUE;
}

/* Is pidlParent a leading prefix of pidlChild? With fImmediate, the child must
   be exactly one item deeper than the parent. */
BOOL WINAPI ExShellILIsParent(LPCITEMIDLIST pidlParent, LPCITEMIDLIST pidlChild, BOOL fImmediate)
{
    const SHITEMID *p, *c;
    if (pidlParent == NULL || pidlChild == NULL)
        return FALSE;
    p = &pidlParent->mkid;
    c = &pidlChild->mkid;
    while (p->cb != 0) {
        UINT i;
        if (c->cb != p->cb) return FALSE;
        for (i = 0; i < p->cb; i++)
            if (((const BYTE *)p)[i] != ((const BYTE *)c)[i]) return FALSE;
        p = (const SHITEMID *)((const BYTE *)p + p->cb);
        c = (const SHITEMID *)((const BYTE *)c + c->cb);
    }
    /* Parent exhausted. The child must have at least one more item. */
    if (c->cb == 0)
        return FALSE;
    if (fImmediate) {
        c = (const SHITEMID *)((const BYTE *)c + c->cb);
        return (c->cb == 0) ? TRUE : FALSE;  /* exactly one item remained */
    }
    return TRUE;
}

/* If pidlParent prefixes pidlChild, return the suffix of pidlChild that follows
   the parent; otherwise NULL. */
LPITEMIDLIST WINAPI ExShellILFindChild(LPCITEMIDLIST pidlParent, LPCITEMIDLIST pidlChild)
{
    const SHITEMID *p, *c;
    if (pidlParent == NULL) return (LPITEMIDLIST)pidlChild;
    if (pidlChild == NULL)  return NULL;
    p = &pidlParent->mkid;
    c = &pidlChild->mkid;
    while (p->cb != 0) {
        UINT i;
        if (c->cb != p->cb) return NULL;
        for (i = 0; i < p->cb; i++)
            if (((const BYTE *)p)[i] != ((const BYTE *)c)[i]) return NULL;
        p = (const SHITEMID *)((const BYTE *)p + p->cb);
        c = (const SHITEMID *)((const BYTE *)c + c->cb);
    }
    return (LPITEMIDLIST)c;
}

/* Free a PIDL with the shell allocator. */
VOID WINAPI ExShellILFree(LPITEMIDLIST pidl)
{
    if (pidl != NULL)
        CoTaskMemFree(pidl);
}

/*===========================================================================
  Self-contained shell helpers that shell32 gained by name after Windows 2000.
===========================================================================*/
__declspec(dllimport) BOOL  WINAPI AllocateAndInitializeSid(PVOID pAuthority, BYTE nSubAuth,
                               DWORD r0, DWORD r1, DWORD r2, DWORD r3,
                               DWORD r4, DWORD r5, DWORD r6, DWORD r7, PVOID *pSid);
__declspec(dllimport) PVOID WINAPI FreeSid(PVOID pSid);
__declspec(dllimport) BOOL  WINAPI CheckTokenMembership(HANDLE token, PVOID sid, PBOOL isMember);
__declspec(dllimport) BOOL  WINAPI DeleteFileW(LPCWSTR path);
__declspec(dllimport) BOOL  WINAPI CreateDirectoryW(LPCWSTR path, PVOID securityAttrs);
__declspec(dllimport) DWORD WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) UINT  WINAPI GetDriveTypeW(LPCWSTR rootPath);
__declspec(dllimport) HANDLE WINAPI CreateFileMappingW(HANDLE hFile, PVOID attrs, DWORD protect,
                               DWORD maxHigh, DWORD maxLow, LPCWSTR name);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE map, DWORD access, DWORD offHigh,
                               DWORD offLow, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(LPCVOID base);
__declspec(dllimport) BOOL   WINAPI DuplicateHandle(HANDLE srcProc, HANDLE srcH, HANDLE dstProc,
                               HANDLE *dstH, DWORD access, BOOL inherit, DWORD options);
__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD pid);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE h);

#define PAGE_READWRITE          0x04
#define FILE_MAP_WRITE          0x0002
#define FILE_MAP_ALL_ACCESS     0xF001F
#define PROCESS_DUP_HANDLE      0x0040
#define DUPLICATE_CLOSE_SOURCE  0x0001
#define DUPLICATE_SAME_ACCESS   0x0002
#define INVALID_FILE_HANDLE     ((HANDLE)(LONG_PTR)-1)
__declspec(dllimport) BOOL  WINAPI GetVolumeInformationW(LPCWSTR rootPath, LPWSTR volName,
                               DWORD volNameSize, PDWORD serial, PDWORD maxComponentLen,
                               PDWORD fsFlags, LPWSTR fsName, DWORD fsNameSize);

#define DRIVE_REMOTE  4
#define DRIVE_UNKNOWN 0   /* GetDriveType's result for an out-of-range root */

#define INVALID_FILE_ATTRIBUTES  0xFFFFFFFFu
#define FILE_ATTRIBUTE_DIRECTORY 0x00000010
#define ERROR_ALREADY_EXISTS     183u
#define SECURITY_BUILTIN_DOMAIN_RID 0x00000020
#define DOMAIN_ALIAS_RID_ADMINS     0x00000220

/* The 6-byte SID identifier authority. */
typedef struct _SID_IDENTIFIER_AUTHORITY { BYTE Value[6]; } SID_IDENTIFIER_AUTHORITY;

/*
 * IsUserAnAdmin: TRUE when the caller's token is a member of the local
 * Administrators group. Built from the documented primitives (a BUILTIN\
 * Administrators SID plus CheckTokenMembership), so it is correct on every
 * localized edition without depending on group names.
 */
BOOL WINAPI ExShellIsUserAnAdmin(void)
{
    SID_IDENTIFIER_AUTHORITY ntAuthority = { {0,0,0,0,0,5} };   /* SECURITY_NT_AUTHORITY */
    PVOID adminsGroup = NULL;
    BOOL  isMember = FALSE;

    if (AllocateAndInitializeSid(&ntAuthority, 2,
                                 SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &adminsGroup)) {
        if (!CheckTokenMembership(NULL, adminsGroup, &isMember))
            isMember = FALSE;
        FreeSid(adminsGroup);
    }
    return isMember;
}

/* Win32DeleteFile: delete a file by its wide path (a thin, documented alias of
   DeleteFile that the shell exposes by name). */
BOOL WINAPI ExShellWin32DeleteFile(LPCWSTR path)
{
    return DeleteFileW(path);
}

/*
 * SHCreateDirectory: create a directory and every missing parent along its
 * path. Returns ERROR_SUCCESS when the final directory exists afterwards, or a
 * Win32 error code otherwise. The HWND (for an error UI) is accepted and
 * ignored, as the shell permits.
 */
int WINAPI ExShellSHCreateDirectory(HANDLE hwnd, LPCWSTR path)
{
    WCHAR buffer[MAX_PATH];
    int length = 0, i;
    DWORD attrs, err;

    (void)hwnd;
    if (path == NULL) return 3 /*ERROR_PATH_NOT_FOUND*/;
    while (path[length] != 0 && length < MAX_PATH - 1) { buffer[length] = path[length]; length++; }
    buffer[length] = 0;
    if (length == 0) return 3;

    /* Create each intermediate prefix in turn (ignoring "already exists"). */
    for (i = 1; i < length; i++) {
        if ((buffer[i] == L'\\' || buffer[i] == L'/') && buffer[i - 1] != L':') {
            WCHAR saved = buffer[i];
            buffer[i] = 0;
            CreateDirectoryW(buffer, NULL);
            buffer[i] = saved;
        }
    }

    if (CreateDirectoryW(buffer, NULL))
        return 0 /*ERROR_SUCCESS*/;

    /* Report the real Win32 error, exactly as the native shell does: an already
       existing directory yields ERROR_ALREADY_EXISTS rather than success. The
       intermediate prefixes created above intentionally ignored that error so
       the whole tree is ensured; only the final component's status is returned. */
    err = GetLastError();
    (void)attrs;
    return (int)err;
}

/*
 * PathIsExe: TRUE when the path ends in an executable extension. The set
 * mirrors the shell's: programs, scripts and shortcuts the shell treats as
 * runnable. Extensions are ASCII, so a case-folded ASCII compare is exact.
 */
BOOL WINAPI ExShellPathIsExe(LPCWSTR path)
{
    static const char *const executableExtensions[] =
        { "exe", "com", "bat", "cmd", "pif", "scr", "lnk", 0 };
    LPCWSTR extension = NULL, p;
    int k;

    if (path == NULL) return FALSE;
    for (p = path; *p; p++) {
        if (*p == L'.')                         extension = p + 1;
        else if (*p == L'\\' || *p == L'/')     extension = NULL;
    }
    if (extension == NULL) return FALSE;

    for (k = 0; executableExtensions[k] != 0; k++) {
        const char *candidate = executableExtensions[k];
        int j; BOOL equal = TRUE;
        for (j = 0; candidate[j] != 0; j++) {
            WCHAR c = extension[j];
            if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);    /* ASCII fold */
            if (c != (WCHAR)candidate[j]) { equal = FALSE; break; }
        }
        if (equal && extension[j] == 0) return TRUE;
    }
    return FALSE;
}

/*
 * IsNetDrive: TRUE when the drive identified by 'driveIndex' (0 = A:, 1 = B:,
 * …) is a redirected network drive. Built on GetDriveType, so it is correct for
 * every drive letter without any hardcoded assumption.
 */
BOOL WINAPI ExShellIsNetDrive(int driveIndex)
{
    WCHAR root[4];
    if (driveIndex < 0 || driveIndex > 25)
        return FALSE;
    root[0] = (WCHAR)(L'A' + driveIndex);
    root[1] = L':';
    root[2] = L'\\';
    root[3] = 0;
    return GetDriveTypeW(root) == DRIVE_REMOTE;
}

/*
 * IsLFNDriveW: TRUE when the volume that holds 'path' supports long file names
 * (a maximum component length longer than the classic 8.3 limit of 12). The
 * volume is identified by the drive prefix of 'path'; a path without one uses
 * the current volume.
 */
BOOL WINAPI ExShellIsLFNDriveW(LPCWSTR path)
{
    WCHAR root[4];
    LPCWSTR rootArg = NULL;
    DWORD maxComponent = 0, fsFlags = 0;

    if (path != NULL && path[0] != 0 && path[1] == L':') {
        root[0] = path[0]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
        rootArg = root;
    }
    if (!GetVolumeInformationW(rootArg, NULL, 0, NULL, &maxComponent, &fsFlags, NULL, 0))
        return FALSE;
    return maxComponent > 12;
}

BOOL WINAPI ExShellIsLFNDriveA(LPCSTR path)
{
    WCHAR wide[MAX_PATH];
    if (path == NULL)
        return ExShellIsLFNDriveW(NULL);
    if (ExCoreAnsiToWide(path, -1, wide, MAX_PATH) == 0)
        return FALSE;
    return ExShellIsLFNDriveW(wide);
}

/*===========================================================================
  Cross-process shared memory (shell32's copies of the SHAllocShared family).

  shell32 exports these alongside shlwapi; a program that imports them from
  shell32 needs them here. The mechanism is identical to the shlwapi version: a
  page-file-backed section whose handle is duplicated into the owning process,
  mapped on demand, and released by duplicating with DUPLICATE_CLOSE_SOURCE.
===========================================================================*/
static HANDLE ShellDupFromProcess(HANDLE handle, DWORD ownerPid, BOOL closeSource)
{
    HANDLE ownerProc, duplicate = NULL;
    DWORD  options = DUPLICATE_SAME_ACCESS | (closeSource ? DUPLICATE_CLOSE_SOURCE : 0);
    ownerProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, ownerPid);
    if (ownerProc == NULL)
        return NULL;
    if (!DuplicateHandle(ownerProc, handle, GetCurrentProcess(), &duplicate, 0, FALSE, options))
        duplicate = NULL;
    CloseHandle(ownerProc);
    return duplicate;
}

HANDLE WINAPI ExShellSHAllocShared(LPCVOID data, DWORD size, DWORD procId)
{
    HANDLE mapping, targetProc, targetHandle = NULL;
    mapping = CreateFileMappingW(INVALID_FILE_HANDLE, NULL, PAGE_READWRITE, 0, size, NULL);
    if (mapping == NULL)
        return NULL;
    if (data != NULL) {
        BYTE *view = (BYTE *)MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
        if (view != NULL) {
            const BYTE *src = (const BYTE *)data; DWORD i;
            for (i = 0; i < size; i++) view[i] = src[i];
            UnmapViewOfFile(view);
        }
    }
    targetProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, procId);
    if (targetProc != NULL) {
        if (!DuplicateHandle(GetCurrentProcess(), mapping, targetProc,
                             &targetHandle, 0, FALSE, DUPLICATE_SAME_ACCESS))
            targetHandle = NULL;
        CloseHandle(targetProc);
    }
    CloseHandle(mapping);
    return targetHandle;
}

PVOID WINAPI ExShellSHLockShared(HANDLE hData, DWORD procId)
{
    HANDLE local = ShellDupFromProcess(hData, procId, FALSE);
    PVOID  view;
    if (local == NULL) return NULL;
    view = MapViewOfFile(local, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    CloseHandle(local);
    return view;
}

BOOL WINAPI ExShellSHUnlockShared(PVOID pvData)
{
    return UnmapViewOfFile(pvData);
}

BOOL WINAPI ExShellSHFreeShared(HANDLE hData, DWORD procId)
{
    HANDLE closed = ShellDupFromProcess(hData, procId, TRUE);
    if (closed != NULL)
        CloseHandle(closed);
    return TRUE;
}

/*
 * SHTestTokenMembership: TRUE when 'token' (or the caller's effective token when
 * NULL) is a member of the local BUILTIN group with relative id 'ulRID' -- e.g.
 * DOMAIN_ALIAS_RID_ADMINS (0x220) for Administrators, RID_USERS (0x221) for
 * Users. Built from the well-known BUILTIN SID, so it is language-independent.
 */
BOOL WINAPI ExShellSHTestTokenMembership(HANDLE token, ULONG ulRID)
{
    SID_IDENTIFIER_AUTHORITY ntAuthority = { {0,0,0,0,0,5} };
    PVOID group = NULL;
    BOOL  isMember = FALSE;
    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, ulRID,
                                 0, 0, 0, 0, 0, 0, &group)) {
        if (!CheckTokenMembership(token, group, &isMember))
            isMember = FALSE;
        FreeSid(group);
    }
    return isMember;
}

/*===========================================================================
  DriveType / RealDriveType -- the drive-classification helpers shell32 gained
  after Windows 2000. Both report the storage class (DRIVE_FIXED, DRIVE_REMOTE,
  DRIVE_CDROM, …) of a drive identified by its zero-based index (0 = A:, 2 = C:).

  DriveType returns the class the way the shell caches it; RealDriveType forces
  a fresh determination and takes a flag controlling whether querying the
  network is permitted. Windows 2000 already classifies every mounted volume
  correctly through GetDriveType, which is uncached and authoritative, so both
  entry points resolve to it here: the value callers observe is identical, and
  there is no shell-side cache for this module to grow out of sync with.
===========================================================================*/

/* Build the "X:\" root string for a zero-based drive index. */
static void DriveRootFromIndex(int driveIndex, WCHAR root[4])
{
    root[0] = (WCHAR)(L'A' + driveIndex);
    root[1] = L':';
    root[2] = L'\\';
    root[3] = 0;
}

int WINAPI ExShellRealDriveType(int driveIndex, BOOL okToHitNet)
{
    WCHAR root[4];
    /* GetDriveType already performs an authoritative, uncached lookup, so the
       "real" variant is exactly a root-path build plus GetDriveType -- the same
       shape as native shell32. The network-permission flag only governs whether
       an unconnected network mapping is contacted, which a local classification
       never needs. */
    (void)okToHitNet;
    if (driveIndex < 0 || driveIndex > 25)
        return DRIVE_UNKNOWN;
    DriveRootFromIndex(driveIndex, root);
    return (int)GetDriveTypeW(root);
}

int WINAPI ExShellDriveType(int driveIndex)
{
    /* Native shell32 defines DriveType as RealDriveType with network access
       permitted; this mirrors it exactly. */
    return ExShellRealDriveType(driveIndex, TRUE);
}

/*===========================================================================
  Path-to-PIDL, PIDL<->stream and registry-stream helpers.

  Windows XP added NAME exports for these shell32 functions, but Windows 2000
  already ships them and exports them BY ORDINAL (the names came later, so an
  XP-era program that imports them by name fails to load on W2K even though the
  code is present). Unlike the pure PIDL byte-operations above, these are NOT
  self-contained reimplementation candidates:

    * ILCreateFromPath parses a file-system path through the shell namespace,
    * ILLoadFromStream / ILSaveToStream use shell32's exact on-stream PIDL
      serialization format, and
    * OpenRegStream builds shell32's registry-backed IStream object.

  Reproducing any of them risks diverging from that internal format or
  behaviour, so each wrapper instead calls straight through to Windows 2000's
  own implementation at the stable shell32 ordinal -- the genuine code, not a
  second guess at it. The one exception is the ANSI ILCreateFromPathA, which
  Windows 2000 exports at no ordinal at all; it is reproduced the way Windows XP
  does, by widening the path through the system code page and calling the Wide
  entry point, so the resulting PIDL is identical and locale-correct.

  Ordinals (stable across the shell32 lineage; verified in both the Windows 2000
  and Windows XP reference binaries -- on XP, ordinal 157's address equals that
  of the named ILCreateFromPathW, confirming the un-suffixed name is the Wide
  variant):
      ILLoadFromStream   26        ILSaveToStream     27
      OpenRegStream      85        ILCreateFromPath  157  (== Wide variant)
===========================================================================*/
typedef HANDLE HKEY;                       /* registry key handle          */

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR lpModuleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);

/* Resolve a shell32 export by ordinal, caching the module handle. Windows 2000
   shell32 is already mapped in any process that reaches these functions, so a
   plain GetModuleHandleW (no extra reference) is sufficient. */
static FARPROC ExShellShell32ByOrdinal(WORD ordinal)
{
    static HMODULE s_shell32;               /* zero-initialised in BSS */
    static const WCHAR kShell32[] =
        { 's','h','e','l','l','3','2','.','d','l','l', 0 };
    if (s_shell32 == NULL)
        s_shell32 = GetModuleHandleW(kShell32);
    if (s_shell32 == NULL)
        return NULL;
    /* GetProcAddress takes an ordinal as a small integer in the low word of the
       name pointer (the MAKEINTRESOURCE convention). */
    return GetProcAddress(s_shell32, (LPCSTR)(ULONG_PTR)ordinal);
}

/* ILCreateFromPathW / ILCreateFromPath -- build a PIDL from a Unicode path.
   The un-suffixed ILCreateFromPath is the Wide variant on NT, so both names
   route to the same Windows 2000 entry point (ordinal 157). */
LPITEMIDLIST WINAPI ExShellILCreateFromPathW(LPCWSTR pszPath)
{
    typedef LPITEMIDLIST (WINAPI *PFN_ILCreateFromPathW)(LPCWSTR);
    PFN_ILCreateFromPathW fn = (PFN_ILCreateFromPathW)ExShellShell32ByOrdinal(157);
    return fn ? fn(pszPath) : NULL;
}

/* ILCreateFromPathA -- the ANSI variant Windows 2000 exports at no ordinal.
   Widen through the system code page (locale-correct) and call the Wide entry,
   exactly as Windows XP's own ILCreateFromPathA does. */
LPITEMIDLIST WINAPI ExShellILCreateFromPathA(LPCSTR pszPath)
{
    WCHAR wide[MAX_PATH * 2];               /* ample for any real path */
    if (pszPath == NULL)
        return NULL;
    if (ExCoreAnsiToWide(pszPath, -1, wide,
                         (INT)(sizeof(wide) / sizeof(wide[0]))) <= 0)
        return NULL;                        /* conversion failed/overflowed */
    return ExShellILCreateFromPathW(wide);
}

/* ILSaveToStream -- serialize a PIDL into an IStream in shell32's own format.
   The IStream is opaque to this wrapper and passes straight through. */
HRESULT WINAPI ExShellILSaveToStream(PVOID pStream, LPCITEMIDLIST pidl)
{
    typedef HRESULT (WINAPI *PFN_ILSaveToStream)(PVOID, LPCITEMIDLIST);
    PFN_ILSaveToStream fn = (PFN_ILSaveToStream)ExShellShell32ByOrdinal(27);
    return fn ? fn(pStream, pidl) : EX_E_NOTIMPL;
}

/* ILLoadFromStream -- reconstruct a PIDL previously written by ILSaveToStream. */
HRESULT WINAPI ExShellILLoadFromStream(PVOID pStream, LPITEMIDLIST *ppidl)
{
    typedef HRESULT (WINAPI *PFN_ILLoadFromStream)(PVOID, LPITEMIDLIST *);
    PFN_ILLoadFromStream fn = (PFN_ILLoadFromStream)ExShellShell32ByOrdinal(26);
    return fn ? fn(pStream, ppidl) : EX_E_NOTIMPL;
}

/* OpenRegStream -- an IStream over a registry value. All four arguments pass
   straight through; the subkey/value pointers are opaque to this wrapper. */
PVOID WINAPI ExShellOpenRegStream(HKEY hkey, PVOID pszSubkey, PVOID pszValue,
                                  DWORD grfMode)
{
    typedef PVOID (WINAPI *PFN_OpenRegStream)(HKEY, PVOID, PVOID, DWORD);
    PFN_OpenRegStream fn = (PFN_OpenRegStream)ExShellShell32ByOrdinal(85);
    return fn ? fn(hkey, pszSubkey, pszValue, grfMode) : NULL;
}

/*===========================================================================
  SHParseDisplayName / SHOpenFolderAndSelectItems

  Two shell-namespace helpers Windows XP added to shell32, both implemented on
  primitives Windows 2000's shell already provides.
===========================================================================*/

/* Minimal IShellFolder vtable prefix: only Release (slot 2) and ParseDisplayName
   (slot 3) are called; the two earlier slots are present solely to position
   them at the right COM vtable indices. */
typedef struct _EXSH_ISF_VTBL {
    PVOID   QueryInterface;                 /* slot 0 (unused here) */
    PVOID   AddRef;                         /* slot 1 (unused here) */
    HRESULT (WINAPI *Release)(PVOID This);  /* slot 2 */
    HRESULT (WINAPI *ParseDisplayName)(PVOID This, HANDLE hwnd, PVOID pbc,  /* slot 3 */
                LPWSTR pszDisplayName, ULONG *pchEaten,
                LPITEMIDLIST *ppidl, ULONG *pdwAttributes);
} EXSH_ISF_VTBL;
typedef struct _EXSH_ISF { EXSH_ISF_VTBL *lpVtbl; } EXSH_ISF;

/* These shell32 entry points exist on Windows 2000 but there is no shell32 import
   library in this module's link set, so (like the ordinal helper above) they are
   resolved from the already-mapped shell32 by name on demand. */
typedef HRESULT (WINAPI *PFN_SHGetDesktopFolder)(EXSH_ISF **ppshf);
typedef BOOL    (WINAPI *PFN_SHGetPathFromIDListW)(LPCITEMIDLIST pidl, LPWSTR pszPath);
typedef HANDLE  (WINAPI *PFN_ShellExecuteW)(HANDLE hwnd, LPCWSTR lpOp, LPCWSTR lpFile,
                                LPCWSTR lpParams, LPCWSTR lpDir, INT nShowCmd);

FARPROC ExShellShell32ByName(LPCSTR name)
{
    static HMODULE s_shell32ByName;
    static const WCHAR kShell32[] = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
    if (s_shell32ByName == NULL)
        s_shell32ByName = GetModuleHandleW(kShell32);
    return s_shell32ByName ? GetProcAddress(s_shell32ByName, name) : NULL;
}

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);

/* shlwapi is mapped wherever shell32 is (shell32 imports it); it is loaded here
   only if, unusually, it is not -- and then kept, like the shell's own use. */
FARPROC ExShellShlwapiByName(LPCSTR name)
{
    static HMODULE s_shlwapi;
    static const WCHAR kShlwapi[] = { 's','h','l','w','a','p','i','.','d','l','l', 0 };
    if (s_shlwapi == NULL) s_shlwapi = GetModuleHandleW(kShlwapi);
    if (s_shlwapi == NULL) s_shlwapi = LoadLibraryW(kShlwapi);
    return s_shlwapi ? GetProcAddress(s_shlwapi, name) : NULL;
}

#define EX_SW_SHOWNORMAL 1

/*
 * SHParseDisplayName: parse a path or display name into an absolute PIDL by
 * asking the desktop shell folder to do it -- exactly what the Windows XP export
 * does internally. The bind context and the attribute request/return value pass
 * straight through to Windows 2000's own IShellFolder::ParseDisplayName.
 */
HRESULT WINAPI ExShellSHParseDisplayName(LPCWSTR pszName, PVOID pbc, LPITEMIDLIST *ppidl,
                                         ULONG sfgaoIn, ULONG *psfgaoOut)
{
    EXSH_ISF *desktop = NULL;
    HRESULT   hr;
    ULONG     eaten = 0, attrs = sfgaoIn;
    PFN_SHGetDesktopFolder pSHGetDesktopFolder =
        (PFN_SHGetDesktopFolder)ExShellShell32ByName("SHGetDesktopFolder");

    if (ppidl == NULL || pszName == NULL)
        return EX_E_INVALIDARG;
    *ppidl = NULL;
    if (pSHGetDesktopFolder == NULL)
        return EX_E_FAIL;

    hr = pSHGetDesktopFolder(&desktop);
    if (hr < 0 || desktop == NULL)
        return (hr < 0) ? hr : EX_E_FAIL;

    hr = desktop->lpVtbl->ParseDisplayName(desktop, NULL, pbc, (LPWSTR)pszName,
                                           &eaten, ppidl, (psfgaoOut ? &attrs : NULL));
    desktop->lpVtbl->Release(desktop);

    if (hr >= 0 && psfgaoOut != NULL)
        *psfgaoOut = attrs;
    return hr;
}

/*
 * SHOpenFolderAndSelectItems: open an Explorer window on pidlFolder with a child
 * item highlighted. Windows 2000 has no single API for this, but its Explorer
 * honours the long-standing "/select,<path>" command line -- the documented way
 * to open a folder with one item preselected -- so we drive that. With no item
 * named we simply "explore" the folder. PIDLs are turned into file-system paths
 * with the Windows 2000 shell's own SHGetPathFromIDListW, so the result is
 * correct for whatever namespace location the caller passed.
 */
HRESULT WINAPI ExShellSHOpenFolderAndSelectItems(LPCITEMIDLIST pidlFolder, UINT cidl,
                                                 LPCITEMIDLIST *apidl, DWORD dwFlags)
{
    WCHAR  path[MAX_PATH];
    HANDLE rc;
    PFN_SHGetPathFromIDListW pSHGetPathFromIDListW =
        (PFN_SHGetPathFromIDListW)ExShellShell32ByName("SHGetPathFromIDListW");
    PFN_ShellExecuteW pShellExecuteW =
        (PFN_ShellExecuteW)ExShellShell32ByName("ShellExecuteW");
    (void)dwFlags;   /* OFASI_EDIT / OFASI_OPENDESKTOP are refinements W2K lacks */

    if (pidlFolder == NULL)
        return EX_E_INVALIDARG;
    if (pSHGetPathFromIDListW == NULL || pShellExecuteW == NULL)
        return EX_E_FAIL;

    if (cidl >= 1 && apidl != NULL && apidl[0] != NULL) {
        /* Absolute PIDL of the first item = folder PIDL + child PIDL; resolve to
           a path and launch Explorer selecting it. */
        static const WCHAR kExplorer[] = { 'e','x','p','l','o','r','e','r','.','e','x','e', 0 };
        static const WCHAR kOpen[]     = { 'o','p','e','n', 0 };
        static const WCHAR kSelPfx[]   = { '/','s','e','l','e','c','t',',','"', 0 };
        LPITEMIDLIST full = ExShellILCombine(pidlFolder, apidl[0]);
        WCHAR args[MAX_PATH + 16];
        INT   i, j = 0;

        if (full == NULL) return EX_E_FAIL;
        if (!pSHGetPathFromIDListW(full, path)) { ExShellILFree(full); return EX_E_FAIL; }
        ExShellILFree(full);

        for (i = 0; kSelPfx[i]; i++) args[j++] = kSelPfx[i];
        for (i = 0; path[i] && j < MAX_PATH + 12; i++) args[j++] = path[i];
        args[j++] = '"'; args[j] = 0;
        rc = pShellExecuteW(NULL, kOpen, kExplorer, args, NULL, EX_SW_SHOWNORMAL);
    } else {
        /* No item named -> open (explore) the folder itself. */
        static const WCHAR kExplore[] = { 'e','x','p','l','o','r','e', 0 };
        if (!pSHGetPathFromIDListW(pidlFolder, path)) return EX_E_FAIL;
        rc = pShellExecuteW(NULL, kExplore, path, NULL, NULL, EX_SW_SHOWNORMAL);
    }
    /* ShellExecute returns a value > 32 on success. */
    return ((ULONG_PTR)rc > 32) ? EX_S_OK : EX_E_FAIL;
}

/*===========================================================================
  SHGetFolderPathAndSubDirW / SHGetFolderPathAndSubDirA (Windows XP)

  A special folder's path with a subdirectory appended -- created, verified or
  taken as is, as the CSIDL flags ask. Office 2010 imports the wide form by name
  (OneNote's ONSYNCPC.DLL, the Business Connectivity client LOBICLI.DLL).

  XP's shell32 (reverse-engineered, 6.0.2900.5512), in order:
    1. the folder path: SHGetFolderPathW with the caller's csidl (so
       CSIDL_FLAG_CREATE creates the folder itself) -- its failure is returned;
    2. no subdirectory (NULL or ""): done;
    3. PathAppendW(path, subdirectory) -- on failure (too long)
       HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
    4. CSIDL_FLAG_CREATE: SHCreateDirectoryExW on the whole path, an existing
       directory being success, any other error HRESULT_FROM_WIN32(error);
       else CSIDL_FLAG_DONT_VERIFY: S_OK without looking;
       else the path must exist and be a directory -- otherwise
       HRESULT_FROM_WIN32(ERROR_FILE_EXISTS) for a file in the way, or
       HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
    5. on any failure after step 1 the returned path is emptied.
  Windows 2000's shell32 has SHGetFolderPathW and SHCreateDirectoryExW, and its
  shlwapi has PathAppendW, so every step runs on the system's own routines.
===========================================================================*/
#define EXSH_CSIDL_FLAG_DONT_VERIFY     0x4000
#define EXSH_CSIDL_FLAG_CREATE          0x8000
#define EXSH_ERROR_PATH_NOT_FOUND       3u
#define EXSH_ERROR_FILE_EXISTS          80u
#define EXSH_ERROR_ALREADY_EXISTS       183u
#define EXSH_ERROR_FILENAME_EXCED_RANGE 206u
#define EXSH_INVALID_FILE_ATTRIBUTES    0xFFFFFFFFu
#define EXSH_FILE_ATTRIBUTE_DIRECTORY   0x00000010u
#define EXSH_HRESULT_FROM_WIN32(error)  ((HRESULT)(((error) & 0xFFFFu) | 0x80070000u))

typedef HRESULT (WINAPI *PFN_SHGetFolderPathW)(HANDLE hwnd, int csidl, HANDLE token, DWORD flags, LPWSTR path);
typedef int     (WINAPI *PFN_SHCreateDirectoryExW)(HANDLE hwnd, LPCWSTR path, PVOID securityAttributes);
typedef BOOL    (WINAPI *PFN_PathAppendW)(LPWSTR path, LPCWSTR more);

/* shlwapi!PathAppendW. */
static PFN_PathAppendW ExShellPathAppendRoutine(void)
{
    return (PFN_PathAppendW)ExShellShlwapiByName("PathAppendW");
}

HRESULT WINAPI ExShellSHGetFolderPathAndSubDirW(HANDLE hwnd, int csidl, HANDLE hToken, DWORD dwFlags,
                                                LPCWSTR pszSubDir, LPWSTR pszPath)
{
    PFN_SHGetFolderPathW     getFolderPath = (PFN_SHGetFolderPathW)ExShellShell32ByName("SHGetFolderPathW");
    PFN_SHCreateDirectoryExW createDirectory;
    PFN_PathAppendW          pathAppend;
    HRESULT result;

    if (getFolderPath == NULL || pszPath == NULL) return EX_E_INVALIDARG;
    result = getFolderPath(hwnd, csidl, hToken, dwFlags, pszPath);
    if (result != EX_S_OK || pszSubDir == NULL || pszSubDir[0] == 0) return result;

    pathAppend = ExShellPathAppendRoutine();
    if (pathAppend == NULL || !pathAppend(pszPath, pszSubDir)) {
        result = EXSH_HRESULT_FROM_WIN32(EXSH_ERROR_FILENAME_EXCED_RANGE);
    } else if (csidl & EXSH_CSIDL_FLAG_CREATE) {
        int error;
        createDirectory = (PFN_SHCreateDirectoryExW)ExShellShell32ByName("SHCreateDirectoryExW");
        error = createDirectory ? createDirectory(NULL, pszPath, NULL) : (int)EXSH_ERROR_PATH_NOT_FOUND;
        if (error == (int)EXSH_ERROR_ALREADY_EXISTS) error = 0;
        result = (error > 0) ? EXSH_HRESULT_FROM_WIN32((DWORD)error) : (HRESULT)error;
    } else if ((csidl & EXSH_CSIDL_FLAG_DONT_VERIFY) == 0) {
        DWORD attributes = GetFileAttributesW(pszPath);
        if (attributes == EXSH_INVALID_FILE_ATTRIBUTES)
            result = EXSH_HRESULT_FROM_WIN32(EXSH_ERROR_PATH_NOT_FOUND);
        else if ((attributes & EXSH_FILE_ATTRIBUTE_DIRECTORY) == 0)
            result = EXSH_HRESULT_FROM_WIN32(EXSH_ERROR_FILE_EXISTS);
    }
    if (result != EX_S_OK) pszPath[0] = 0;
    return result;
}

/* The ANSI form, as XP's: the subdirectory widened and the path narrowed through
   the system code page (so every Windows 2000 language works). */
HRESULT WINAPI ExShellSHGetFolderPathAndSubDirA(HANDLE hwnd, int csidl, HANDLE hToken, DWORD dwFlags,
                                                LPCSTR pszSubDir, LPSTR pszPath)
{
    WCHAR subDirectory[MAX_PATH], path[MAX_PATH];
    HRESULT result;
    if (pszPath == NULL) return EX_E_INVALIDARG;
    if (pszSubDir != NULL && ExCoreAnsiToWide(pszSubDir, -1, subDirectory, MAX_PATH) <= 0) {
        pszPath[0] = 0;
        return EXSH_HRESULT_FROM_WIN32(EXSH_ERROR_FILENAME_EXCED_RANGE);
    }
    result = ExShellSHGetFolderPathAndSubDirW(hwnd, csidl, hToken, dwFlags,
                                              pszSubDir != NULL ? subDirectory : NULL, path);
    if (result == EX_S_OK) {
        if (ExCoreWideToAnsi(path, -1, pszPath, MAX_PATH) <= 0) {
            pszPath[0] = 0;
            result = EXSH_HRESULT_FROM_WIN32(EXSH_ERROR_FILENAME_EXCED_RANGE);
        }
    } else {
        pszPath[0] = 0;
    }
    return result;
}

/*===========================================================================
  DllEntry: remembers this module, for exshell_native.c (a shell32 name that
  leads into this image is ExShell's own function) and exshell_attributes.c
  (ExShell's own calls want Windows XP's answers).
===========================================================================*/
HINSTANCE g_exShellInstance;

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == 1 /* DLL_PROCESS_ATTACH */) g_exShellInstance = instance;
    return TRUE;
}
