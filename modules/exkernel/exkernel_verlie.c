/*===========================================================================
  exkernel_verlie.c -- opt-in OS-version spoofing for the ExWrapper extended
                       kernel, driven by the _COMPAT_VER_NNN knob.

  Windows XP-era installers (Office 2010's setup.exe among them) refuse to run
  when the reported OS is older than Windows XP. They determine the OS version
  with GetVersion / GetVersionEx and, more strictly, VerifyVersionInfo, so on a
  genuine Windows 2000 (5.0) they stop with "requires a newer version of
  Windows". Running such an installer on Windows 2000 therefore needs the OS
  version those specific processes see to be raised to Windows XP -- while the
  real Windows 2000 continues to report 5.0 to everything else, so the system
  itself is untouched.

  This module provides that per-application version lie. It is controlled by a
  single environment variable, _COMPAT_VER_NNN, which is exactly the knob the
  community tool "NNN4NT5" writes (it stores the value under the registry key
  HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment, so every
  process launched afterwards inherits it). The value names the Windows version
  to impersonate -- e.g. "2600" or "Windows XP SP3" or "Windows NT 4 SP6".

  How it is wired in: the extended-kernel build adds forwarder exports to the
  system kernel32 under distinct names (e.g. NNNVersionExW) that point at the
  functions here, and the target binaries have just their *import name* for the
  version call rewritten to that forwarder (a same-length edit, no code change).
  So only the chosen installer binaries reach these spoofing variants; the real
  kernel32!GetVersionEx / VerifyVersionInfo keep serving the rest of the system.

  When _COMPAT_VER_NNN is unset these functions are faithful pass-throughs to the
  real Windows 2000 implementations, so wiring them in is harmless until the knob
  is deliberately set. When it is set, GetVersion(Ex) reports the impersonated
  version and VerifyVersionInfo re-runs the real comparison algorithm against it,
  so an installer's "is the OS at least XP?" test answers yes.

  No locale-specific text is hard-coded except the version-independent ASCII
  phrase "Service Pack", which Windows itself stores untranslated in
  szCSDVersion on every localized build, so the shim is correct on all Windows
  2000 languages.
===========================================================================*/
#include "excore.h"

/* ---- OS version structures (ANSI + wide, base + extended) ---------------- */
typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
} OSVERSIONINFOW;
typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
    WORD  wServicePackMajor, wServicePackMinor, wSuiteMask;
    BYTE  wProductType, wReserved;
} OSVERSIONINFOEXW;
typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    CHAR  szCSDVersion[128];
} OSVERSIONINFOA;
typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    CHAR  szCSDVersion[128];
    WORD  wServicePackMajor, wServicePackMinor, wSuiteMask;
    BYTE  wProductType, wReserved;
} OSVERSIONINFOEXA;

/* VerifyVersionInfo type-mask bits and their condition-field order. */
#define VER_MINORVERSION      0x0000001
#define VER_MAJORVERSION      0x0000002
#define VER_BUILDNUMBER       0x0000004
#define VER_PLATFORMID        0x0000008
#define VER_SERVICEPACKMINOR  0x0000010
#define VER_SERVICEPACKMAJOR  0x0000020
#define VER_SUITENAME         0x0000040
#define VER_PRODUCT_TYPE      0x0000080

/* Comparison operators packed into the 64-bit condition mask (3 bits per field). */
#define VER_EQUAL             1
#define VER_GREATER           2
#define VER_GREATER_EQUAL     3
#define VER_LESS              4
#define VER_LESS_EQUAL        5
#define VER_AND               6
#define VER_OR                7

#define ERROR_OLD_WIN_VERSION_ 1150

/* Windows 2000 kernel32 primitives this module builds on (the real ones -- our
   own imports are never redirected, only the target installer's are). */
__declspec(dllimport) BOOL  WINAPI GetVersionExW(void *lpVersionInformation);
__declspec(dllimport) BOOL  WINAPI GetVersionExA(void *lpVersionInformation);
__declspec(dllimport) DWORD WINAPI GetVersion(void);
__declspec(dllimport) BOOL  WINAPI VerifyVersionInfoW(void *lpVersionInformation, DWORD dwTypeMask, ULONGLONG dwlConditionMask);
__declspec(dllimport) DWORD WINAPI GetEnvironmentVariableA(const char *lpName, char *lpBuffer, DWORD nSize);
__declspec(dllimport) void  WINAPI SetLastError(DWORD dwErrCode);

/*--------------------------------------------------------------------------
  The impersonated version, decoded from _COMPAT_VER_NNN.
--------------------------------------------------------------------------*/
typedef struct { DWORD major, minor, build, spMajor; } EX_SPOOF_VERSION;

/* Case-insensitive "does haystack contain needle?" (ASCII). */
static BOOL ExStrContainsI(const char *haystack, const char *needle)
{
    int i, j;
    for (i = 0; haystack[i]; i++) {
        for (j = 0; needle[j]; j++) {
            char a = haystack[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
        }
        if (!needle[j]) return TRUE;
    }
    return FALSE;
}

/* Largest run of decimal digits in a string that forms a value >= 1000 (a build
   number such as 2600); 0 if there is none. Avoids mistaking the "3" in "SP3". */
static DWORD ExParseBuild(const char *s)
{
    int i;
    for (i = 0; s[i]; i++) {
        if (s[i] >= '0' && s[i] <= '9') {
            DWORD v = 0;
            while (s[i] >= '0' && s[i] <= '9') { v = v * 10 + (DWORD)(s[i] - '0'); i++; }
            if (v >= 1000) return v;
            if (!s[i]) break;
        }
    }
    return 0;
}

/* The service-pack major number named by "SP<n>" in the knob, else 0. */
static DWORD ExParseServicePack(const char *s)
{
    int i;
    for (i = 0; s[i]; i++)
        if ((s[i] == 'S' || s[i] == 's') && (s[i + 1] == 'P' || s[i + 1] == 'p')
            && s[i + 2] >= '0' && s[i + 2] <= '9')
            return (DWORD)(s[i + 2] - '0');
    return 0;
}

/*
 * Read _COMPAT_VER_NNN and decode the version to impersonate. Returns FALSE
 * (spoofing off) when the variable is absent or empty, so the surrounding
 * functions then behave exactly like stock Windows 2000.
 */
static BOOL ExGetSpoofVersion(EX_SPOOF_VERSION *out)
{
    char buf[80];
    DWORD n = GetEnvironmentVariableA("_COMPAT_VER_NNN", buf, (DWORD)sizeof(buf));
    DWORD build;
    if (n == 0 || n >= sizeof(buf) || buf[0] == 0)
        return FALSE;

    /* Map a recognised OS name, otherwise an explicit build number, otherwise
       default to Windows XP -- the version these installers want to see. */
    build = ExParseBuild(buf);
    if (ExStrContainsI(buf, "NT 4") || ExStrContainsI(buf, "NT4") || build == 1381) {
        out->major = 4; out->minor = 0; out->build = 1381;
    } else if (ExStrContainsI(buf, "2000") || build == 2195) {
        out->major = 5; out->minor = 0; out->build = 2195;
    } else if (ExStrContainsI(buf, "2003") || build == 3790) {
        out->major = 5; out->minor = 2; out->build = 3790;
    } else if (ExStrContainsI(buf, "Vista") || (build >= 6000 && build < 7000)) {
        out->major = 6; out->minor = 0; out->build = (build >= 6000) ? build : 6000;
    } else if (build >= 2600 && build < 3790) {         /* XP family build */
        out->major = 5; out->minor = 1; out->build = build;
    } else {                                            /* "XP", "2600", default */
        out->major = 5; out->minor = 1; out->build = 2600;
    }
    out->spMajor = ExParseServicePack(buf);
    return TRUE;
}

/* Write "Service Pack <n>" into a wide buffer (empty when n == 0). */
static void ExFormatCsdW(WCHAR *dst, DWORD sp)
{
    static const WCHAR kPrefix[] = L"Service Pack ";
    int i = 0;
    if (sp == 0) { dst[0] = 0; return; }
    while (kPrefix[i]) { dst[i] = kPrefix[i]; i++; }
    dst[i++] = (WCHAR)(L'0' + (sp % 10));
    dst[i]   = 0;
}
/* ANSI counterpart. */
static void ExFormatCsdA(CHAR *dst, DWORD sp)
{
    static const char kPrefix[] = "Service Pack ";
    int i = 0;
    if (sp == 0) { dst[0] = 0; return; }
    while (kPrefix[i]) { dst[i] = kPrefix[i]; i++; }
    dst[i++] = (char)('0' + (sp % 10));
    dst[i]   = 0;
}

/*===========================================================================
  GetVersionExW / GetVersionExA -- fill the caller's structure from the real
  Windows 2000 call, then, when spoofing is on, overwrite the version numbers
  (and service-pack text) with the impersonated version. Everything else the OS
  reported (platform id, suite mask, product type) is left genuine.
===========================================================================*/
BOOL WINAPI ExKernelGetVersionExW(void *lpvi)
{
    OSVERSIONINFOEXW *vi = (OSVERSIONINFOEXW *)lpvi;
    EX_SPOOF_VERSION sv;
    BOOL ok = GetVersionExW(lpvi);
    if (ok && ExGetSpoofVersion(&sv)) {
        vi->dwMajorVersion = sv.major;
        vi->dwMinorVersion = sv.minor;
        vi->dwBuildNumber  = sv.build;
        ExFormatCsdW(vi->szCSDVersion, sv.spMajor);
        if (vi->dwOSVersionInfoSize >= sizeof(OSVERSIONINFOEXW)) {
            vi->wServicePackMajor = (WORD)sv.spMajor;
            vi->wServicePackMinor = 0;
        }
    }
    return ok;
}
BOOL WINAPI ExKernelGetVersionExA(void *lpvi)
{
    OSVERSIONINFOEXA *vi = (OSVERSIONINFOEXA *)lpvi;
    EX_SPOOF_VERSION sv;
    BOOL ok = GetVersionExA(lpvi);
    if (ok && ExGetSpoofVersion(&sv)) {
        vi->dwMajorVersion = sv.major;
        vi->dwMinorVersion = sv.minor;
        vi->dwBuildNumber  = sv.build;
        ExFormatCsdA(vi->szCSDVersion, sv.spMajor);
        if (vi->dwOSVersionInfoSize >= sizeof(OSVERSIONINFOEXA)) {
            vi->wServicePackMajor = (WORD)sv.spMajor;
            vi->wServicePackMinor = 0;
        }
    }
    return ok;
}

/*===========================================================================
  GetVersion -- the legacy packed form: low byte major, next byte minor, high
  word build (top bit clear for NT). Spoofed when the knob is set.
===========================================================================*/
DWORD WINAPI ExKernelGetVersion(void)
{
    EX_SPOOF_VERSION sv;
    if (ExGetSpoofVersion(&sv))
        return ((sv.build & 0x7FFF) << 16) | ((sv.minor & 0xFF) << 8) | (sv.major & 0xFF);
    return GetVersion();
}

/*===========================================================================
  VerifyVersionInfoW -- when spoofing is off, a pass-through to the real call.
  When on, re-run the documented comparison (the RtlVerifyVersionInfo algorithm)
  with the impersonated version as the "actual" OS, so a test such as
  "major/minor >= 5.1" succeeds on Windows 2000.
===========================================================================*/

/* Extract the 3-bit comparison operator a condition mask holds for one field.
   Field condition i (minor=0, major=1, build=2, ...) sits at bit 3*i. */
static DWORD ExFieldCondition(ULONGLONG mask, DWORD fieldBit)
{
    DWORD index = 0, b = fieldBit;
    while (b > 1) { b >>= 1; index++; }          /* log2(fieldBit) */
    return (DWORD)((mask >> (index * 3)) & 7);
}

/*
 * Compare one version field. Returns the pass/fail result, and sets *keepGoing
 * when the fields are equal so the caller moves on to the next, finer field
 * (this hierarchy is what makes 6.0 satisfy a ">= 5.1" test even though its
 * minor number is lower).
 */
static BOOL ExCompareField(DWORD actual, DWORD required, DWORD op, BOOL *keepGoing)
{
    *keepGoing = FALSE;
    switch (op) {
        case VER_EQUAL:
            if (actual != required) return FALSE;
            *keepGoing = TRUE; return TRUE;
        case VER_GREATER:
        case VER_GREATER_EQUAL:
            if (actual > required) return TRUE;
            if (actual < required) return FALSE;
            *keepGoing = TRUE; return TRUE;        /* equal: decide on finer field */
        case VER_LESS:
        case VER_LESS_EQUAL:
            if (actual < required) return TRUE;
            if (actual > required) return FALSE;
            *keepGoing = TRUE; return TRUE;
        default:
            return FALSE;
    }
}

BOOL WINAPI ExKernelVerifyVersionInfoW(void *lpvi, DWORD dwTypeMask, ULONGLONG dwlConditionMask)
{
    OSVERSIONINFOEXW *req = (OSVERSIONINFOEXW *)lpvi;
    EX_SPOOF_VERSION sv;
    BOOL keepGoing = TRUE;

    if (!ExGetSpoofVersion(&sv))
        return VerifyVersionInfoW(lpvi, dwTypeMask, dwlConditionMask);   /* real OS */

    /* Product type and platform id are not changed by the spoof, so the real
       call's answer for those still holds; we only need to override the version
       numbers. Evaluate them in the OS's priority order: major, minor, service
       pack major, service pack minor, build. */
    if (dwTypeMask & VER_MAJORVERSION) {
        if (!ExCompareField(sv.major, req->dwMajorVersion,
                            ExFieldCondition(dwlConditionMask, VER_MAJORVERSION), &keepGoing))
            goto mismatch;
    }
    if (keepGoing && (dwTypeMask & VER_MINORVERSION)) {
        if (!ExCompareField(sv.minor, req->dwMinorVersion,
                            ExFieldCondition(dwlConditionMask, VER_MINORVERSION), &keepGoing))
            goto mismatch;
    }
    if (keepGoing && (dwTypeMask & VER_SERVICEPACKMAJOR)) {
        if (!ExCompareField(sv.spMajor, req->wServicePackMajor,
                            ExFieldCondition(dwlConditionMask, VER_SERVICEPACKMAJOR), &keepGoing))
            goto mismatch;
    }
    if (keepGoing && (dwTypeMask & VER_SERVICEPACKMINOR)) {
        if (!ExCompareField(0, req->wServicePackMinor,
                            ExFieldCondition(dwlConditionMask, VER_SERVICEPACKMINOR), &keepGoing))
            goto mismatch;
    }
    if (keepGoing && (dwTypeMask & VER_BUILDNUMBER)) {
        if (!ExCompareField(sv.build, req->dwBuildNumber,
                            ExFieldCondition(dwlConditionMask, VER_BUILDNUMBER), &keepGoing))
            goto mismatch;
    }

    /* The spoof does not alter product type / suite / platform, so defer those
       conditions to the genuine implementation. If the caller asked ONLY about
       version numbers, we already have the answer. */
    if (dwTypeMask & (VER_PRODUCT_TYPE | VER_SUITENAME | VER_PLATFORMID))
        return VerifyVersionInfoW(lpvi, dwTypeMask & (VER_PRODUCT_TYPE | VER_SUITENAME | VER_PLATFORMID),
                                  dwlConditionMask);
    return TRUE;

mismatch:
    SetLastError(ERROR_OLD_WIN_VERSION_);
    return FALSE;
}
