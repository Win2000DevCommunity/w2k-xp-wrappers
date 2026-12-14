/*===========================================================================
  versionprobe_measure.c -- the measurement the on-target test of ExVersion
  makes from each of its three binaries (see versionprobe.h), and the
  VerifyVersionInfo requests it makes, with Windows XP SP3's answers.

  Every call is made through the table the caller passes, from the code of
  the module this file is compiled into -- the module ExVersion sees asking.
  Each output structure starts filled with 0xCC and the last error with
  VP_UNTOUCHED_ERROR, so what a function writes, and whether it sets an
  error, is all recorded.
===========================================================================*/
#include "versionprobe.h"

__declspec(dllimport) void      WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) DWORD     WINAPI GetLastError(void);
__declspec(dllimport) ULONGLONG WINAPI VerSetConditionMask(ULONGLONG conditionMask, DWORD typeBit,
                                                           BYTE condition);

#define VER_MINORVERSION_       0x01u
#define VER_MAJORVERSION_       0x02u
#define VER_BUILDNUMBER_        0x04u
#define VER_PLATFORMID_         0x08u
#define VER_SERVICEPACKMINOR_   0x10u
#define VER_SERVICEPACKMAJOR_   0x20u
#define VER_SUITENAME_          0x40u
#define VER_PRODUCT_TYPE_       0x80u

#define VER_EQUAL_              1
#define VER_GREATER_EQUAL_      3
#define VER_AND_                6

#define VER_SUITE_TERMINAL_     0x0010u
#define VER_NT_WORKSTATION_     1u

#define ERROR_BAD_ARGUMENTS_    160u
#define ERROR_OLD_WIN_VERSION_  1150u

/* One request: the members it gives, the type mask it passes, the type bits
   it sets a condition for (with that condition), and Windows XP SP3's answer
   on a workstation (the two requests about the suite and the product type
   are answered from the machine's own values, VpXpAnswer). */
typedef struct _VP_REQUEST {
    const char *name;
    DWORD       major, minor, build, platform;
    WORD        servicePackMajor, servicePackMinor, suiteMask;
    BYTE        productType;
    DWORD       typeMask;
    DWORD       conditionBits;      /* the type bits given a condition        */
    BYTE        condition;          /* the condition each of them gets        */
    BOOL        xpResult;
    DWORD       xpError;
} VP_REQUEST;

#define REQUEST_TERMINAL_SUITE  8
#define REQUEST_WORKSTATION     11

static const VP_REQUEST kRequests[VP_REQUEST_COUNT] = {
    /* the test MSO.DLL and GROOVEEX.DLL make, in VerifyVersionInfo's words */
    { "xp-sp3-or-later",            5, 1, 0, 0,    3, 0, 0,      0,
      VER_MAJORVERSION_ | VER_MINORVERSION_ | VER_SERVICEPACKMAJOR_,
      VER_MAJORVERSION_ | VER_MINORVERSION_ | VER_SERVICEPACKMAJOR_, VER_GREATER_EQUAL_, TRUE, 0 },
    /* the same with a suite mask left uninitialised (the type mask does not ask
       about the suite): Windows XP ignores it, Windows 2000 refuses it */
    { "xp-sp3-uninitialised-suite", 5, 1, 0, 0,    3, 0, 0xCCCC, 0,
      VER_MAJORVERSION_ | VER_MINORVERSION_ | VER_SERVICEPACKMAJOR_,
      VER_MAJORVERSION_ | VER_MINORVERSION_ | VER_SERVICEPACKMAJOR_, VER_GREATER_EQUAL_, TRUE, 0 },
    { "2003-or-later",              5, 2, 0, 0,    0, 0, 0,      0,
      VER_MAJORVERSION_ | VER_MINORVERSION_, VER_MAJORVERSION_ | VER_MINORVERSION_, VER_GREATER_EQUAL_,
      FALSE, ERROR_OLD_WIN_VERSION_ },
    { "exactly-xp",                 5, 1, 0, 0,    0, 0, 0,      0,
      VER_MAJORVERSION_ | VER_MINORVERSION_, VER_MAJORVERSION_ | VER_MINORVERSION_, VER_EQUAL_, TRUE, 0 },
    /* major equal, minor above: the minor settles it, the service pack is not read */
    { "2000-sp4-or-later",          5, 0, 0, 0,    4, 0, 0,      0,
      VER_MAJORVERSION_ | VER_MINORVERSION_ | VER_SERVICEPACKMAJOR_,
      VER_MAJORVERSION_ | VER_MINORVERSION_ | VER_SERVICEPACKMAJOR_, VER_GREATER_EQUAL_, TRUE, 0 },
    { "nt-platform",                0, 0, 0, 2,    0, 0, 0,      0,
      VER_PLATFORMID_, VER_PLATFORMID_, VER_EQUAL_, TRUE, 0 },
    { "build-2600-or-later",        0, 0, 2600, 0, 0, 0, 0,      0,
      VER_BUILDNUMBER_, VER_BUILDNUMBER_, VER_GREATER_EQUAL_, TRUE, 0 },
    { "no-type",                    5, 1, 0, 0,    0, 0, 0,      0,
      0, VER_MAJORVERSION_, VER_GREATER_EQUAL_, FALSE, ERROR_BAD_ARGUMENTS_ },
    /* Terminal Server: a workstation never reports it on Windows XP */
    { "terminal-suite",             0, 0, 0, 0,    0, 0, VER_SUITE_TERMINAL_, 0,
      VER_SUITENAME_, VER_SUITENAME_, VER_AND_, FALSE, ERROR_OLD_WIN_VERSION_ },
    /* the minor version alone (compared as decimal text: "1" sorts before
       "10"; the host test covers the values where text and number disagree) */
    { "minor-10-or-later",          0, 10, 0, 0,   0, 0, 0,      0,
      VER_MINORVERSION_, VER_MINORVERSION_, VER_GREATER_EQUAL_, FALSE, ERROR_OLD_WIN_VERSION_ },
    { "service-pack-minor",         0, 0, 0, 0,    3, 0, 0,      0,
      VER_SERVICEPACKMAJOR_ | VER_SERVICEPACKMINOR_, VER_SERVICEPACKMAJOR_ | VER_SERVICEPACKMINOR_,
      VER_GREATER_EQUAL_, TRUE, 0 },
    { "workstation",                0, 0, 0, 0,    0, 0, 0,      VER_NT_WORKSTATION_,
      VER_PRODUCT_TYPE_, VER_PRODUCT_TYPE_, VER_EQUAL_, TRUE, 0 },
    { "vista-or-later",             6, 0, 0, 0,    0, 0, 0,      0,
      VER_MAJORVERSION_, VER_MAJORVERSION_, VER_GREATER_EQUAL_, FALSE, ERROR_OLD_WIN_VERSION_ },
};

const char *VpRequestName(int request)
{
    return kRequests[request].name;
}

BOOL VpXpAnswer(int request, BYTE productType, DWORD *error)
{
    BOOL result = kRequests[request].xpResult;
    *error = kRequests[request].xpError;
    if (request == REQUEST_WORKSTATION) {
        result = (productType == VER_NT_WORKSTATION_);
        *error = result ? 0 : ERROR_OLD_WIN_VERSION_;
    }
    /* REQUEST_TERMINAL_SUITE: on a workstation Windows XP hides the suite (the
       answer in the table); a server with Terminal Server installed says yes */
    (void)REQUEST_TERMINAL_SUITE;
    return result;
}

static void Fill(void *memory, ULONG size, BYTE value)
{
    volatile BYTE *bytes = (volatile BYTE *)memory;
    ULONG i;
    for (i = 0; i < size; i++) bytes[i] = value;
}

static ULONGLONG ConditionMaskOf(const VP_REQUEST *request)
{
    ULONGLONG mask = 0;
    DWORD bit;
    for (bit = 1; bit <= VER_PRODUCT_TYPE_; bit <<= 1)
        if (request->conditionBits & bit) mask = VerSetConditionMask(mask, bit, request->condition);
    return mask;
}

void VpRequest(int request, VP_OSVERSIONINFOEXW *requested, DWORD *typeMask, ULONGLONG *conditionMask)
{
    const VP_REQUEST *row = &kRequests[request];
    Fill(requested, sizeof(*requested), 0);
    requested->dwOSVersionInfoSize = VP_OSVERSIONINFOEXW_SIZE;
    requested->dwMajorVersion      = row->major;
    requested->dwMinorVersion      = row->minor;
    requested->dwBuildNumber       = row->build;
    requested->dwPlatformId        = row->platform;
    requested->wServicePackMajor   = row->servicePackMajor;
    requested->wServicePackMinor   = row->servicePackMinor;
    requested->wSuiteMask          = row->suiteMask;
    requested->wProductType        = row->productType;
    *typeMask      = row->typeMask;
    *conditionMask = ConditionMaskOf(row);
}

void VpMeasure(const VP_FUNCTIONS *functions, VP_REPORT *report)
{
    VP_OSVERSIONINFOEXW wideScratch;
    VP_OSVERSIONINFOEXA ansiScratch;
    int i;

    Fill(report, sizeof(*report), 0xCC);
    report->packedVersion = functions->GetVersion();

    /* GetVersionExW: OSVERSIONINFOEXW, OSVERSIONINFOW, and a size it refuses */
    report->wideEx.dwOSVersionInfoSize = VP_OSVERSIONINFOEXW_SIZE;
    SetLastError(VP_UNTOUCHED_ERROR);
    report->wideExResult = functions->GetVersionExW(&report->wideEx);
    report->wideExError  = GetLastError();
    report->wideBase.dwOSVersionInfoSize = VP_OSVERSIONINFOW_SIZE;
    SetLastError(VP_UNTOUCHED_ERROR);
    report->wideBaseResult = functions->GetVersionExW(&report->wideBase);
    report->wideBaseError  = GetLastError();
    Fill(&wideScratch, sizeof(wideScratch), 0xCC);
    wideScratch.dwOSVersionInfoSize = VP_OSVERSIONINFOEXA_SIZE;
    SetLastError(VP_UNTOUCHED_ERROR);
    report->wideBadSizeResult = functions->GetVersionExW(&wideScratch);
    report->wideBadSizeError  = GetLastError();

    /* GetVersionExA: OSVERSIONINFOEXA, OSVERSIONINFOA, and a size it refuses */
    report->ansiEx.dwOSVersionInfoSize = VP_OSVERSIONINFOEXA_SIZE;
    SetLastError(VP_UNTOUCHED_ERROR);
    report->ansiExResult = functions->GetVersionExA(&report->ansiEx);
    report->ansiExError  = GetLastError();
    report->ansiBase.dwOSVersionInfoSize = VP_OSVERSIONINFOA_SIZE;
    SetLastError(VP_UNTOUCHED_ERROR);
    report->ansiBaseResult = functions->GetVersionExA(&report->ansiBase);
    report->ansiBaseError  = GetLastError();
    Fill(&ansiScratch, sizeof(ansiScratch), 0xCC);
    ansiScratch.dwOSVersionInfoSize = VP_OSVERSIONINFOEXW_SIZE;
    SetLastError(VP_UNTOUCHED_ERROR);
    report->ansiBadSizeResult = functions->GetVersionExA(&ansiScratch);
    report->ansiBadSizeError  = GetLastError();

    /* VerifyVersionInfoW / A, every request */
    for (i = 0; i < VP_REQUEST_COUNT; i++) {
        const VP_REQUEST *request = &kRequests[i];
        ULONGLONG mask;
        DWORD     typeMask;

        VpRequest(i, &wideScratch, &typeMask, &mask);
        SetLastError(VP_UNTOUCHED_ERROR);
        report->verifyWideResult[i] = functions->VerifyVersionInfoW(&wideScratch, typeMask, mask);
        report->verifyWideError[i]  = GetLastError();

        Fill(&ansiScratch, sizeof(ansiScratch), 0);
        ansiScratch.dwOSVersionInfoSize = VP_OSVERSIONINFOEXA_SIZE;
        ansiScratch.dwMajorVersion      = request->major;
        ansiScratch.dwMinorVersion      = request->minor;
        ansiScratch.dwBuildNumber       = request->build;
        ansiScratch.dwPlatformId        = request->platform;
        ansiScratch.wServicePackMajor   = request->servicePackMajor;
        ansiScratch.wServicePackMinor   = request->servicePackMinor;
        ansiScratch.wSuiteMask          = request->suiteMask;
        ansiScratch.wProductType        = request->productType;
        SetLastError(VP_UNTOUCHED_ERROR);
        report->verifyAnsiResult[i] = functions->VerifyVersionInfoA(&ansiScratch, request->typeMask, mask);
        report->verifyAnsiError[i]  = GetLastError();
    }
}
