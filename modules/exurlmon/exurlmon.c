/*===========================================================================
  exurlmon.c -- ExUrlmon.dll, the urlmon.dll extension module of ExWrapper:
  the module entry point, and the genuine urlmon.dll routine the rest of the
  module builds on.

  What ExUrlmon provides, and why, is described in exurlmon_private.h. In
  short: Windows XP SP2's Internet Explorer feature control
  (CoInternetSetFeatureEnabled and its family, exurlmon_feature.c), which
  Office 2010's Outlook Social Connector and InfoPath import and no urlmon.dll
  for Windows 2000 has. The augmented system urlmon.dll forwards those names
  here.

  ExUrlmon reimplements no security zones: it asks the machine's own urlmon.dll
  for a security manager, the way Windows XP's urlmon.dll uses its own.
===========================================================================*/
#include "exurlmon_private.h"

static const WCHAR kUrlmonDll[] = { 'u','r','l','m','o','n','.','d','l','l', 0 };

/* The urlmon.dll module, found on first need. When one of ExUrlmon's exports
   runs, the caller reached it through urlmon's forwarder, so urlmon.dll is
   loaded and GetModuleHandle finds it; LoadLibrary is the fallback for a
   caller that bound ExUrlmon directly (it then holds urlmon loaded for the
   life of the process, as an import would). */
static HMODULE UrlmonModule(void)
{
    static HMODULE urlmon = NULL;
    if (urlmon == NULL) {
        HMODULE found = GetModuleHandleW(kUrlmonDll);
        if (found == NULL) found = LoadLibraryW(kUrlmonDll);
        urlmon = found;
    }
    return urlmon;
}

/* Resolve a urlmon.dll routine by name, caching the result in *slot. A
   benign race: two threads resolving at once store the same address. */
static FARPROC ResolveUrlmonRoutine(FARPROC *slot, const char *name)
{
    if (*slot == NULL) {
        HMODULE urlmon = UrlmonModule();
        if (urlmon != NULL) *slot = GetProcAddress(urlmon, name);
    }
    return *slot;
}

EXU_PFN_CoInternetCreateSecurityManager ExUrlmonGenuineCoInternetCreateSecurityManager(void)
{
    static FARPROC routine = NULL;
    return (EXU_PFN_CoInternetCreateSecurityManager)ResolveUrlmonRoutine(
        &routine, "CoInternetCreateSecurityManager");
}

/*===========================================================================
  DllEntry. Feature control keeps per-thread state in a thread-local slot,
  allocated when the module loads; a thread created afterwards starts with the
  process's feature settings, as on Windows XP (urlmon initialises each new
  thread's settings in its DLL_THREAD_ATTACH).
===========================================================================*/
#define EXU_DLL_PROCESS_DETACH 0
#define EXU_DLL_PROCESS_ATTACH 1
#define EXU_DLL_THREAD_ATTACH  2

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    switch (reason) {
    case EXU_DLL_PROCESS_ATTACH:
        return ExUrlmonFeatureProcessAttach();
    case EXU_DLL_THREAD_ATTACH:
        ExUrlmonFeatureThreadAttach();
        break;
    case EXU_DLL_PROCESS_DETACH:
        /* Only on FreeLibrary: at process exit (reserved != NULL) the slot
           goes with the process, and nothing may be touched any more. */
        if (reserved == NULL) ExUrlmonFeatureProcessDetach();
        break;
    }
    return TRUE;
}
