/*===========================================================================
  versionprobe.h -- what the on-target test of ExVersion measures, shared by
                    VERSIONT.EXE (test/versiontest.c) and its three probe
                    DLLs, VERPRB14.DLL, VERPRB11.DLL and VERPRBD3.DLL
                    (test/versionprobe.c).

  ExVersion decides how to answer a version call by the module the call
  comes from, so the same measurement (versionprobe_measure.c) is compiled
  into each of the four binaries and run there: from the test program
  (whose image carries no version resource), from a DLL whose version
  resource gives product version 14 (the Office 2010 family's), from one
  giving product version 11, and from one whose export directory names it
  d3d9.dll (the Direct3D runtime, to ExVersion). Each measurement calls the
  five version functions through a table, so the same routine also measures
  Windows 2000's own functions (the augmented kernel32's ordinal-only
  aliases).
===========================================================================*/
#ifndef VERSIONPROBE_H
#define VERSIONPROBE_H

#include "excore.h"

typedef struct _VP_OSVERSIONINFOEXW {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} VP_OSVERSIONINFOEXW;

typedef struct _VP_OSVERSIONINFOEXA {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    CHAR  szCSDVersion[128];
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} VP_OSVERSIONINFOEXA;

#define VP_OSVERSIONINFOW_SIZE     276u
#define VP_OSVERSIONINFOEXW_SIZE   284u
#define VP_OSVERSIONINFOA_SIZE     148u
#define VP_OSVERSIONINFOEXA_SIZE   156u

/* The five functions, imported from kernel32 -- which, augmented by ExWrapper
   on Windows 2000, forwards them to ExVersion.dll. */
__declspec(dllimport) DWORD WINAPI GetVersion(void);
__declspec(dllimport) BOOL  WINAPI GetVersionExA(VP_OSVERSIONINFOEXA *information);
__declspec(dllimport) BOOL  WINAPI GetVersionExW(VP_OSVERSIONINFOEXW *information);
__declspec(dllimport) BOOL  WINAPI VerifyVersionInfoA(VP_OSVERSIONINFOEXA *requested, DWORD typeMask,
                                                      ULONGLONG conditionMask);
__declspec(dllimport) BOOL  WINAPI VerifyVersionInfoW(VP_OSVERSIONINFOEXW *requested, DWORD typeMask,
                                                      ULONGLONG conditionMask);

/* The five functions, as a table. */
typedef struct _VP_FUNCTIONS {
    DWORD (WINAPI *GetVersion)(void);
    BOOL  (WINAPI *GetVersionExA)(VP_OSVERSIONINFOEXA *information);
    BOOL  (WINAPI *GetVersionExW)(VP_OSVERSIONINFOEXW *information);
    BOOL  (WINAPI *VerifyVersionInfoA)(VP_OSVERSIONINFOEXA *requested, DWORD typeMask, ULONGLONG conditionMask);
    BOOL  (WINAPI *VerifyVersionInfoW)(VP_OSVERSIONINFOEXW *requested, DWORD typeMask, ULONGLONG conditionMask);
} VP_FUNCTIONS;

/* The VerifyVersionInfo requests every measurement makes (versionprobe_measure.c
   has them, with Windows XP SP3's answers on a workstation). */
#define VP_REQUEST_COUNT   13

/* The value the last error is set to before each call: a call that sets no
   error leaves it. */
#define VP_UNTOUCHED_ERROR 0x1234ABCDu

/* One measurement: everything the five functions answered. */
typedef struct _VP_REPORT {
    DWORD               packedVersion;               /* GetVersion                      */
    BOOL                wideExResult, wideBaseResult, wideBadSizeResult;
    DWORD               wideExError, wideBaseError, wideBadSizeError;
    VP_OSVERSIONINFOEXW wideEx;                      /* GetVersionExW, OSVERSIONINFOEXW */
    VP_OSVERSIONINFOEXW wideBase;                    /* GetVersionExW, OSVERSIONINFOW (the rest left 0xCC) */
    BOOL                ansiExResult, ansiBaseResult, ansiBadSizeResult;
    DWORD               ansiExError, ansiBaseError, ansiBadSizeError;
    VP_OSVERSIONINFOEXA ansiEx;                      /* GetVersionExA, OSVERSIONINFOEXA */
    VP_OSVERSIONINFOEXA ansiBase;                    /* GetVersionExA, OSVERSIONINFOA   */
    BOOL                verifyWideResult[VP_REQUEST_COUNT];
    DWORD               verifyWideError[VP_REQUEST_COUNT];
    BOOL                verifyAnsiResult[VP_REQUEST_COUNT];
    DWORD               verifyAnsiError[VP_REQUEST_COUNT];
} VP_REPORT;

/* A request's name, for the report lines. */
const char *VpRequestName(int request);

/* Windows XP SP3's answer to a request (TRUE, or FALSE and the error) on a
   machine whose product type is `productType`. */
BOOL VpXpAnswer(int request, BYTE productType, DWORD *error);

/* Measure the five functions of `functions` from the calling module. */
void VpMeasure(const VP_FUNCTIONS *functions, VP_REPORT *report);

/* Request `request` exactly as the measurement makes it to VerifyVersionInfoW:
   the structure, its type mask and its condition mask. */
void VpRequest(int request, VP_OSVERSIONINFOEXW *requested, DWORD *typeMask, ULONGLONG *conditionMask);

/* The probe DLLs' exports (test/versionprobe.def). */
typedef void (WINAPI *VP_PROBE_VERSION)(VP_REPORT *report);
typedef const VP_OSVERSIONINFOEXW *(WINAPI *VP_PROBE_DLLMAIN_VERSION)(void);

#endif /* VERSIONPROBE_H */
