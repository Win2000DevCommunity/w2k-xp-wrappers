/*===========================================================================
  excore.c -- ExCore.dll, the shared runtime of the ExWrapper suite.

  ExCore provides the three services every ExWrapper module depends on:

      * run-time resolution of ntdll native routines   (ExCoreGetNtRoutine)
      * locale-correct ANSI <-> Unicode conversion      (ExCoreAnsiToWide /
                                                          ExCoreWideToAnsi)
      * NTSTATUS -> Win32 error translation             (ExCoreSetLastError-
                                                          FromNtStatus)

  Keeping these here means the suite's locale handling and native-call
  plumbing are written and tested exactly once, and every module inherits the
  same correct behaviour on every localized Windows 2000 edition.

  The code is freestanding (no C runtime on the target), so it imports only a
  handful of kernel32 primitives that Windows 2000 has always exported, and
  supplies its own memcpy/memset for the compiler's benefit.
===========================================================================*/
#define EXCORE_BUILD          /* mark the ExCore API as dllexport, not import */
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 primitives we import directly. Every one of these exists on the
  original Windows 2000 release, so ExCore itself loads on a bare W2K system.
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR lpModuleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) INT     WINAPI MultiByteToWideChar(UINT CodePage, DWORD dwFlags,
                                   LPCSTR lpMultiByteStr, INT cbMultiByte,
                                   LPWSTR lpWideCharStr, INT cchWideChar);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT CodePage, DWORD dwFlags,
                                   LPCWSTR lpWideCharStr, INT cchWideChar,
                                   LPSTR lpMultiByteStr, INT cbMultiByte,
                                   LPCSTR lpDefaultChar, PBOOL lpUsedDefaultChar);

/* ntdll!RtlNtStatusToDosError, resolved lazily (see error translation below). */
typedef DWORD (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS Status);

/*---------------------------------------------------------------------------
  Module-wide state.

  g_ntdll caches ntdll's base so repeated native-routine lookups are cheap.
  g_RtlNtStatusToDosError caches the single most frequently used ntdll routine.
  g_initialized guards the one-time setup.

  These globals start zeroed. On the Windows 2000 loader a zero-backed data
  section must be emitted as true uninitialized (.bss) data; the suite's build
  step (tools/fix_w2k_bss.py) guarantees that, so these globals occupy
  committed, zeroed memory at load time.
---------------------------------------------------------------------------*/
static HMODULE                    g_ntdll                 = NULL;
static PFN_RtlNtStatusToDosError  g_RtlNtStatusToDosError = NULL;
static BOOL                       g_initialized           = FALSE;

/*===========================================================================
  Freestanding memory primitives.

  The compiler may emit calls to memcpy / memset for structure or array
  initialisation even when we never reference them by name, so we provide
  minimal, correct versions. They are not exported.
===========================================================================*/
void *memcpy(void *dst, const void *src, unsigned int n)
{
    unsigned char       *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int value, unsigned int n)
{
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)value;
    return dst;
}

/*===========================================================================
  ExCoreInitialize -- one-time, idempotent setup.

  ntdll.dll is mapped into every Win32 process before any user code runs, so
  GetModuleHandleA always finds it; LoadLibraryA is only a defensive fallback.
  We do the work lazily (never from DllMain) to stay clear of the loader lock.
===========================================================================*/
EXCORE_API BOOL WINAPI ExCoreInitialize(void)
{
    if (g_initialized)
        return TRUE;

    g_ntdll = GetModuleHandleA("ntdll.dll");
    if (g_ntdll == NULL)
        g_ntdll = LoadLibraryA("ntdll.dll");
    if (g_ntdll == NULL)
        return FALSE;                 /* cannot happen on a real NT system */

    /* Pre-resolve the error translator; absence is tolerated (see below). */
    g_RtlNtStatusToDosError =
        (PFN_RtlNtStatusToDosError)GetProcAddress(g_ntdll, "RtlNtStatusToDosError");

    g_initialized = TRUE;
    return TRUE;
}

/*===========================================================================
  ExCoreGetNtRoutine -- resolve an ntdll export by name.
===========================================================================*/
EXCORE_API FARPROC WINAPI ExCoreGetNtRoutine(LPCSTR routineName)
{
    if (!ExCoreInitialize() || routineName == NULL)
        return NULL;
    return GetProcAddress(g_ntdll, routineName);
}

/*===========================================================================
  ExCoreAnsiToWide -- CP_ACP ANSI -> UTF-16, locale-correct on any W2K.

  sourceLength == -1 means "NUL-terminated; convert including the terminator".
  A NULL destination (destCapacity 0) returns the required unit count.
===========================================================================*/
EXCORE_API INT WINAPI ExCoreAnsiToWide(LPCSTR source, INT sourceLength,
                                       LPWSTR destination, INT destCapacity)
{
    if (source == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* MultiByteToWideChar already honours the system ANSI code page, so a
       Japanese, Russian or German W2K converts its native encoding here with
       no special-casing on our part. */
    return MultiByteToWideChar(CP_ACP, 0, source, sourceLength,
                               destination, destCapacity);
}

/*===========================================================================
  ExCoreWideToAnsi -- CP_ACP UTF-16 -> ANSI, locale-correct on any W2K.
===========================================================================*/
EXCORE_API INT WINAPI ExCoreWideToAnsi(LPCWSTR source, INT sourceLength,
                                       LPSTR destination, INT destCapacity)
{
    if (source == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* Default character and "used default" are left NULL: we want the OS's
       own best-fit behaviour for the active code page, matching what the
       native ANSI Win32 functions do. */
    return WideCharToMultiByte(CP_ACP, 0, source, sourceLength,
                               destination, destCapacity, NULL, NULL);
}

/*===========================================================================
  ExCoreSetLastErrorFromNtStatus -- NTSTATUS -> Win32 error, then SetLastError.

  RtlNtStatusToDosError is the exact routine the Win32 subsystem uses to map
  native status codes, so callers observe the same GetLastError value the real
  XP function would have produced. If (improbably) the routine cannot be
  resolved, we fall back to a sensible generic error rather than misreport.
===========================================================================*/
EXCORE_API DWORD WINAPI ExCoreSetLastErrorFromNtStatus(NTSTATUS status)
{
    DWORD win32Error;

    if (!g_initialized)
        ExCoreInitialize();

    if (g_RtlNtStatusToDosError != NULL)
        win32Error = g_RtlNtStatusToDosError(status);
    else
        win32Error = ERROR_INVALID_PARAMETER;   /* defensive fallback */

    SetLastError(win32Error);
    return win32Error;
}

/*===========================================================================
  DllEntry -- module entry point.

  All real setup is lazy (ExCoreInitialize), so the entry point does nothing
  but succeed. Doing work here would run under the loader lock and risk
  deadlocks; we deliberately avoid that.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
