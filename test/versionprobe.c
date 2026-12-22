/*===========================================================================
  versionprobe.c -- the probe DLLs of the on-target test of ExVersion:
                    VERPRB14.DLL (product version 14, the Office 2010
                    family's), VERPRB11.DLL (product version 11),
                    VERPRBD3.DLL (product version 5, as XP's d3d9.dll),
                    VERPRBXS.DLL (product version 6.0.5824.16384, the XPS
                    Essentials Pack's) and VERPRBI6.DLL (product version
                    6.0.2800.1106, Internet Explorer 6 SP1's).

  All five are built from this file; only their version resources differ
  (versionprobe.rc, VERSIONPROBE_PRODUCT_*), and VERPRBD3.DLL is linked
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
  below Windows XP the same way. VERPRBXS.DLL does what the XPS Document
  Writer's driver, mxdwdrv.dll 6.0.5824.16384, does: its DllMain refuses to
  load unless VerifyVersionInfoW confirms Windows XP SP2 or later
  (VERSIONPROBE_REQUIRES_XP_SP2_VERIFIED: version 5.1 and service pack 2,
  VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, each
  VER_GREATER_EQUAL -- the request mxdwdrv.dll makes, measured from its
  code).
===========================================================================*/
#include "versionprobe.h"

#define DLL_PROCESS_ATTACH_REASON   1
#define VER_PLATFORM_WIN32_NT_      2u

/* VerifyVersionInfo's type bits and its "greater or equal" condition. */
#define VP_VER_MINORVERSION         0x00000001u
#define VP_VER_MAJORVERSION         0x00000002u
#define VP_VER_SERVICEPACKMAJOR     0x00000020u
#define VP_VER_GREATER_EQUAL        3u

#ifdef VERSIONPROBE_REQUIRES_XP_SP2_VERIFIED
/* The condition mask is built with VerSetConditionMask, as mxdwdrv.dll builds
   it: Windows XP's (ntdll's) also sets the mask's top bit, and Windows XP's
   RtlVerifyVersionInfo compares major, minor and service pack together (the
   major decides unless equal, then the minor, then the service pack) only for
   a mask carrying that bit -- the same request with the three conditions
   shifted into place by hand answers FALSE on Windows XP SP3 (measured). */
__declspec(dllimport) ULONGLONG WINAPI VerSetConditionMask(ULONGLONG conditionMask, DWORD typeBit, BYTE condition);

/* Windows XP SP2 or later, asked as mxdwdrv.dll asks it. */
static BOOL VerifiesWindowsXpSp2OrLater(void)
{
    VP_OSVERSIONINFOEXW requested;
    BYTE     *bytes = (BYTE *)&requested;
    ULONGLONG conditionMask = 0;
    ULONG     i;

    for (i = 0; i < sizeof(requested); i++) bytes[i] = 0;
    requested.dwOSVersionInfoSize = VP_OSVERSIONINFOEXW_SIZE;
    requested.dwMajorVersion      = 5;
    requested.dwMinorVersion      = 1;
    requested.wServicePackMajor   = 2;
    /* the driver's order: major, minor, service pack major */
    conditionMask = VerSetConditionMask(conditionMask, VP_VER_MAJORVERSION, VP_VER_GREATER_EQUAL);
    conditionMask = VerSetConditionMask(conditionMask, VP_VER_MINORVERSION, VP_VER_GREATER_EQUAL);
    conditionMask = VerSetConditionMask(conditionMask, VP_VER_SERVICEPACKMAJOR, VP_VER_GREATER_EQUAL);
    return VerifyVersionInfoW(&requested, VP_VER_MAJORVERSION | VP_VER_MINORVERSION | VP_VER_SERVICEPACKMAJOR,
                              conditionMask);
}
#endif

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
#ifdef VERSIONPROBE_REQUIRES_XP_SP2_VERIFIED
        if (!VerifiesWindowsXpSp2OrLater()) return FALSE;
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
