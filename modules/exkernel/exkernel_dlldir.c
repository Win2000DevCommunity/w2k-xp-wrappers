/*============================================================================
 * exkernel_dlldir.c -- kernel32 SetDllDirectory / GetDllDirectory for W2K
 *
 * Windows XP added SetDllDirectoryW/A and GetDllDirectoryW/A to let a process
 * set and query an application-specific directory string. Windows 2000 exports
 * none of them. This module stores and returns the directory string with the
 * exact XP contract, reverse-engineered from XP kernel32:
 *   - SetDllDirectory rejects a path containing ';' with ERROR_INVALID_PARAMETER;
 *   - a NULL path clears the stored directory;
 *   - otherwise the string is stored (a process-global, lock-protected copy);
 *   - GetDllDirectory copies it out, returning the character count (excluding
 *     the terminator) when it fits, or the required size (including the
 *     terminator) when the caller's buffer is too small.
 *
 * The loader side effect XP attaches to it is implemented too: while a DLL
 * directory is set, LoadLibrary searches the application directory, then the
 * DLL directory, then the system directories and PATH, and no longer the
 * current directory. ExKernel's loader integration (exsxs_loader.c), which sits
 * in front of the Windows 2000 loader for every LoadLibrary, reads the stored
 * directory through ExKernelCopyDllDirectory below and composes that order.
 *==========================================================================*/

#include "excore.h"

#ifndef NULL
#define NULL ((void*)0)
#endif
#define DD_ERROR_INVALID_PARAMETER 87u
#define DD_MAX 512                                 /* stored directory capacity (chars) */

__declspec(dllimport) VOID WINAPI SetLastError(DWORD);
__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile*, LONG);

EXCORE_API INT WINAPI ExCoreAnsiToWide(LPCSTR, INT, LPWSTR, INT);
EXCORE_API INT WINAPI ExCoreWideToAnsi(LPCWSTR, INT, LPSTR, INT);

/* Process-global stored directory, guarded by a short spin-lock (the protected
   regions are just a string copy, never a blocking call). */
static WCHAR        g_dllDir[DD_MAX];
static DWORD        g_dllDirLen = 0;               /* characters, excluding NUL */
static LONG volatile g_dllDirLock = 0;

static void DdLock(void)   { ExSpinLockAcquire(&g_dllDirLock); }   /* excore.h: never starves the holder */
static void DdUnlock(void) { ExSpinLockRelease(&g_dllDirLock); }

static DWORD WideLen(LPCWSTR s) { DWORD n = 0; if (s) while (s[n]) n++; return n; }

/* BOOL SetDllDirectoryW(LPCWSTR lpPathName) */
BOOL WINAPI ExKernelSetDllDirectoryW(LPCWSTR path)
{
    DWORD i, n;
    if (path != NULL) {
        for (i = 0; path[i]; i++)                  /* a ';' is rejected outright */
            if (path[i] == L';') { SetLastError(DD_ERROR_INVALID_PARAMETER); return FALSE; }
    }
    DdLock();
    if (path == NULL) {
        g_dllDir[0] = 0; g_dllDirLen = 0;          /* NULL clears the directory */
    } else {
        n = WideLen(path);
        if (n > DD_MAX - 1) n = DD_MAX - 1;
        for (i = 0; i < n; i++) g_dllDir[i] = path[i];
        g_dllDir[n] = 0; g_dllDirLen = n;
    }
    DdUnlock();
    return TRUE;
}

/* DWORD GetDllDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer) */
DWORD WINAPI ExKernelGetDllDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer)
{
    DWORD len, i, ret;
    DdLock();
    len = g_dllDirLen;
    if (lpBuffer != NULL && nBufferLength > len) {
        for (i = 0; i < len; i++) lpBuffer[i] = g_dllDir[i];
        lpBuffer[len] = 0;
        ret = len;                                 /* chars copied, excl. NUL   */
    } else {
        ret = len + 1;                             /* required size, incl. NUL  */
    }
    DdUnlock();
    return ret;
}

/* BOOL SetDllDirectoryA(LPCSTR lpPathName) -- widen through CP_ACP, forward. */
BOOL WINAPI ExKernelSetDllDirectoryA(LPCSTR path)
{
    WCHAR wide[DD_MAX];
    if (path == NULL) return ExKernelSetDllDirectoryW(NULL);
    if (ExCoreAnsiToWide(path, -1, wide, DD_MAX) <= 0) { SetLastError(DD_ERROR_INVALID_PARAMETER); return FALSE; }
    return ExKernelSetDllDirectoryW(wide);
}

/* DWORD GetDllDirectoryA(DWORD nBufferLength, LPSTR lpBuffer) */
DWORD WINAPI ExKernelGetDllDirectoryA(DWORD nBufferLength, LPSTR lpBuffer)
{
    WCHAR snapshot[DD_MAX];
    DWORD len, i, need;

    DdLock();                                      /* take a stable wide snapshot */
    len = g_dllDirLen;
    for (i = 0; i < len; i++) snapshot[i] = g_dllDir[i];
    snapshot[len] = 0;
    DdUnlock();

    need = (DWORD)ExCoreWideToAnsi(snapshot, -1, NULL, 0);   /* ANSI bytes incl NUL */
    if (need == 0) need = 1;
    if (lpBuffer != NULL && nBufferLength >= need) {
        ExCoreWideToAnsi(snapshot, -1, lpBuffer, (INT)nBufferLength);
        return need - 1;                           /* chars copied, excl. NUL   */
    }
    return need;                                   /* required size, incl. NUL  */
}

/* ExKernelCopyDllDirectory -- the stored DLL directory, for ExKernel's loader
   integration (internal to ExKernel, not exported). Copies at most capacity-1
   characters plus the terminator and returns the length copied (0: none set). */
DWORD ExKernelCopyDllDirectory(WCHAR *buffer, DWORD capacity)
{
    DWORD length, i;
    if (buffer == NULL || capacity == 0) return 0;
    DdLock();
    length = g_dllDirLen;
    if (length >= capacity) length = capacity - 1;
    for (i = 0; i < length; i++) buffer[i] = g_dllDir[i];
    buffer[length] = 0;
    DdUnlock();
    return length;
}
