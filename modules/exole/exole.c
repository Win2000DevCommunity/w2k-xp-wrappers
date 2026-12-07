/*===========================================================================
  exole.c -- ExOle.dll, the ole32.dll extension module of ExWrapper.

  First batch: CoFreeUnusedLibrariesEx, the timed variant of
  CoFreeUnusedLibraries that ole32 gained after Windows 2000.

  Windows 2000 has CoFreeUnusedLibraries, which unloads exactly those in-process
  COM servers whose objects are all released and whose DllCanUnloadNow returns
  S_OK -- so unloading is always safe. The "Ex" form adds an idle-delay hint
  (keep a server loaded until it has been unused for dwUnloadDelay ms). Honoring
  the hint is only an optimization; performing the safe unload immediately
  satisfies the contract, so this delegates to CoFreeUnusedLibraries.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) VOID WINAPI CoFreeUnusedLibraries(void);

VOID WINAPI ExOleCoFreeUnusedLibrariesEx(DWORD dwUnloadDelay, DWORD dwReserved)
{
    (void)dwUnloadDelay;      /* idle-delay hint: see the note above */
    (void)dwReserved;
    CoFreeUnusedLibraries();
}

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
