/*===========================================================================
  versionprobe.c -- the probe DLLs of the on-target test of ExVersion:
                    VERPRB14.DLL (product version 14, the Office 2010
                    family's), VERPRB11.DLL (product version 11) and
                    VERPRBD3.DLL (product version 5, as XP's d3d9.dll).

  All three are built from this file; only their version resources differ
  (versionprobe.rc, VERSIONPROBE_PRODUCT_MAJOR), and VERPRBD3.DLL is linked
  under the name d3d9.dll -- the name its export directory then carries,
  which is how ExVersion recognises the Direct3D runtime -- and renamed
  afterwards, so no file of that name is ever left next to the test.
  Loaded by VERSIONT.EXE
  (versiontest.c), each measures the five version functions from its own
  code (ProbeVersion) -- ExVersion answers by the module the call comes from
  -- and keeps what GetVersionExW told its DllMain (ProbeDllMainVersion).

  VERPRB14.DLL also does what SharePoint Workspace's GROOVEEX.DLL does: its
  DllMain refuses to load below Windows XP SP3 (VERSIONPROBE_REQUIRES_XP_SP3),
  so its loading at all is the first verdict. MSO.DLL's own DllMain refuses
  below Windows XP the same way.
===========================================================================*/
#include "versionprobe.h"

#define DLL_PROCESS_ATTACH_REASON   1
#define VER_PLATFORM_WIN32_NT_      2u

static VP_OSVERSIONINFOEXW g_dllMainVersion;

/* Windows XP with Service Pack 3, or later (GROOVEEX.DLL's test). */
static BOOL SeesWindowsXpSp3OrLater(const VP_OSVERSIONINFOEXW *version)
{
    if (version->dwPlatformId != VER_PLATFORM_WIN32_NT_) return FALSE;
    if (version->dwMajorVersion != 5) return version->dwMajorVersion > 5;
    if (version->dwMinorVersion != 1) return version->dwMinorVersion > 1;
    return version->wServicePackMajor >= 3;
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH_REASON) {
        g_dllMainVersion.dwOSVersionInfoSize = VP_OSVERSIONINFOEXW_SIZE;
        if (!GetVersionExW(&g_dllMainVersion)) return FALSE;
#ifdef VERSIONPROBE_REQUIRES_XP_SP3
        if (!SeesWindowsXpSp3OrLater(&g_dllMainVersion)) return FALSE;
#else
        (void)SeesWindowsXpSp3OrLater;
#endif
    }
    return TRUE;
}

/* Measure the five functions, calling them from this DLL. */
void WINAPI ProbeVersion(VP_REPORT *report)
{
    VP_FUNCTIONS functions;
    functions.GetVersion         = GetVersion;
    functions.GetVersionExA      = GetVersionExA;
    functions.GetVersionExW      = GetVersionExW;
    functions.VerifyVersionInfoA = VerifyVersionInfoA;
    functions.VerifyVersionInfoW = VerifyVersionInfoW;
    VpMeasure(&functions, report);
}

/* What GetVersionExW answered this DLL's DllMain. */
const VP_OSVERSIONINFOEXW *WINAPI ProbeDllMainVersion(void)
{
    return &g_dllMainVersion;
}
