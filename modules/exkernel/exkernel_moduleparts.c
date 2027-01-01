/*===========================================================================
  exkernel_moduleparts.c -- ExWrapper's part of a Windows DLL, started in the
                            programs that load that DLL.

  Some of Windows XP's behaviour belongs into a DLL of Windows 2000 that not
  every program uses. The part of ExWrapper that supplies it is a DLL of its
  own, and is loaded together with the DLL it belongs to:

      msi.dll        ExMsi.dll      Windows Installer's engine: a package is told
                                    the Windows version its program sees
                                    (modules/exmsi/exmsi_private.h)
      comctl32.dll   ExComctl.dll   image lists of Windows 2000's common controls
                                    that Windows XP's can use, too
                                    (modules/excomctl/excomctl_imagelists.h)

  The part's start routine gets the DLL's module handle and redirects what it
  has to in memory. It is called when the program starts, for a DLL the program
  was linked with, and after every successful LoadLibrary: a program can let
  go of a DLL and load it again, without the redirections. So a start routine
  has to see by itself, and quickly, whether there is anything left to do.
===========================================================================*/
#include "exkernel_loader.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);

typedef void (WINAPI *EXKERNEL_PART_START_ROUTINE)(HMODULE windowsModule);

static const struct {
    LPCWSTR WindowsModule;
    LPCWSTR PartModule;
    LPCSTR  StartRoutine;
} kModuleParts[] = {
    { L"msi.dll",      L"ExMsi.dll",    "ExMsiEngineStartup" },
    { L"comctl32.dll", L"ExComctl.dll", "ExComctlStartup" }
};
#define EXKERNEL_PART_COUNT  (sizeof(kModuleParts) / sizeof(kModuleParts[0]))

/* A part's DLL is loaded once and stays; its loading comes by here, too. */
static struct {
    LONG volatile               IsClaimed;       /* somebody has begun to load it */
    EXKERNEL_PART_START_ROUTINE Start;           /* NULL until then, and when there is none */
} g_parts[EXKERNEL_PART_COUNT];

void ExKernelStartModuleParts(void)
{
    DWORD   savedError = GetLastError();          /* GetModuleHandleW sets it on a miss */
    HMODULE windowsModule, part;
    ULONG   i;

    for (i = 0; i < EXKERNEL_PART_COUNT; i++) {
        windowsModule = GetModuleHandleW(kModuleParts[i].WindowsModule);
        if (windowsModule == NULL) continue;
        if (InterlockedCompareExchange(&g_parts[i].IsClaimed, 1, 0) == 0) {
            part = LoadLibraryW(kModuleParts[i].PartModule);
            if (part != NULL)
                g_parts[i].Start = (EXKERNEL_PART_START_ROUTINE)GetProcAddress(part, kModuleParts[i].StartRoutine);
        }
        if (g_parts[i].Start != NULL) g_parts[i].Start(windowsModule);
    }
    SetLastError(savedError);
}
