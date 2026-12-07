/*===========================================================================
  exoleaut.c -- ExOleaut.dll, the oleaut32.dll extension module of ExWrapper.

  Windows 2000 ships oleaut32.dll, but a handful of OLE Automation entry points
  were only added in Windows XP / Server 2003. Mypal 78 (and other XP-era Gecko
  builds) import one of them from xul.dll *by ordinal*:

      oleaut32 ordinal 327  ==  VarDateFromUdateEx

  On Windows 2000 ordinal 327 is an empty slot in oleaut32's export address
  table (the exports jump straight from GetVarConversionLocaleSetting at 326 to
  VarDateFromUdate at 330), so the Windows 2000 loader fails to bind xul.dll and
  the process dies at start-up with

      "The ordinal 327 could not be located in the dynamic link library
       OLEAUT32.dll".

  This module implements VarDateFromUdateEx genuinely. The augmented oleaut32
  carries an ordinal-only forwarder export at 327 -> ExOleaut.VarDateFromUdateEx
  (added by build/augment_oleaut32.sh via tools/extend_pe_exports.py), so the
  loader follows it here and binds our implementation. oleaut32's own code and
  every original export are left byte-for-byte intact.

  WHY DELEGATION TO THE NATIVE PRIMITIVE IS THE FAITHFUL IMPLEMENTATION
  ---------------------------------------------------------------------
  VarDateFromUdateEx is simply the locale-parameterized spelling of the
  VarDateFromUdate that Windows 2000 already exports (ordinal 330):

      HRESULT VarDateFromUdate  (UDATE *pudateIn,            ULONG dwFlags, DATE *pdateOut);
      HRESULT VarDateFromUdateEx(UDATE *pudateIn, LCID lcid, ULONG dwFlags, DATE *pdateOut);

  The conversion an unpacked date (UDATE: a broken-down SYSTEMTIME plus the
  day-of-year) into an OLE Automation DATE is fixed-epoch Gregorian arithmetic:
  the DATE is the number of days since 1899-12-30, which does not depend on any
  locale. The lcid argument does not change that number; calendar selection is
  driven entirely by the VAR_CALENDAR_* bits in dwFlags, which Windows 2000's
  VarDateFromUdate already understands (VAR_CALENDAR_HIJRI, the time/date-only
  masks, VAR_VALIDDATE, ...). We therefore forward the flags unchanged and let
  the battle-tested system primitive do the arithmetic -- which is both more
  correct than any hand reimplementation (it handles every leap-year and
  negative-DATE edge case) and automatically right on every localized Windows
  2000, because VarDateFromUdate reads the machine's own locale from the OS.

  This is the same delegation pattern the rest of the suite uses (e.g.
  GetAdaptersAddresses over GetAdaptersInfo): a real conversion performed by a
  genuine routine, never a stub or a faked success value.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  OLE Automation types, declared here because the freestanding cross-build has
  no Windows SDK. Sizes and field order mirror the public SDK exactly.
---------------------------------------------------------------------------*/
typedef LONG   HRESULT;          /* 32-bit COM status code                   */
typedef double DATE;             /* OLE Automation date: days since 1899-12-30 */
typedef DWORD  LCID;             /* locale identifier                        */

/* UDATE -- an "unpacked" date: a fully broken-down time plus the 1-based day
   of the year. This is exactly oleaut32's UDATE structure. */
typedef struct {
    SYSTEMTIME st;               /* year/month/day/hour/minute/second/ms      */
    USHORT     wDayOfYear;       /* 1..366, or 0 if the caller leaves it unset */
} UDATE;

/* COM status codes we return. */
#define EX_S_OK          ((HRESULT)0x00000000L)
#define EX_E_INVALIDARG  ((HRESULT)0x80070057L)   /* a required pointer was NULL */
#define EX_E_FAIL        ((HRESULT)0x80004005L)   /* system primitive unavailable */

/* VAR_CALENDAR_GREGORIAN is an XP-era dwFlags bit meaning "interpret the date
   in the Gregorian calendar" -- which is already the default when no calendar
   bit is set. Windows 2000's VarDateFromUdate predates this flag and rejects
   unknown flag bits with E_INVALIDARG, so we strip this single redundant bit
   before delegating. Doing so is semantically identical (Gregorian is the
   default) and keeps the common case from spuriously failing. Every other
   flag -- including VAR_CALENDAR_HIJRI, which W2K does understand -- is
   forwarded unchanged so the primitive honors it. */
#define EX_VAR_CALENDAR_GREGORIAN  0x00000040UL

/*---------------------------------------------------------------------------
  kernel32 primitives used to resolve the native oleaut32 routine at run time.
  Declared dllimport (resolved from the system kernel32 at link time).
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE mod, LPCSTR name);

/* The native Windows 2000 conversion primitive we delegate to. */
typedef HRESULT (WINAPI *PFN_VarDateFromUdate)(UDATE *pudateIn, ULONG dwFlags, DATE *pdateOut);

/* Cached resolution of oleaut32!VarDateFromUdate (NULL until first resolved). */
static PFN_VarDateFromUdate g_pfnVarDateFromUdate;

/*---------------------------------------------------------------------------
  ExOleautResolveVarDateFromUdate
    Resolve oleaut32!VarDateFromUdate once and cache it. We are reached only as
    a forwarder target of oleaut32 itself, so oleaut32 is already mapped into
    the process and GetModuleHandleW finds it without a load; the LoadLibraryExW
    fallback is for the (unexpected) case of being called before oleaut32 maps.
    We resolve by name, which is stable across every language and service pack.

    The cache uses a benign double-checked read/write: concurrent callers all
    resolve to the identical function address and store it idempotently, so the
    worst a race can do is resolve twice -- no lock is required.
---------------------------------------------------------------------------*/
static PFN_VarDateFromUdate ExOleautResolveVarDateFromUdate(void)
{
    PFN_VarDateFromUdate cached = g_pfnVarDateFromUdate;
    if (cached == NULL) {
        static const WCHAR kOleaut32Dll[] =
            { 'o','l','e','a','u','t','3','2','.','d','l','l', 0 };
        HMODULE oleaut = GetModuleHandleW(kOleaut32Dll);
        if (oleaut == NULL)
            oleaut = LoadLibraryExW(kOleaut32Dll, NULL, 0);
        cached = oleaut ? (PFN_VarDateFromUdate)GetProcAddress(oleaut, "VarDateFromUdate")
                        : NULL;
        g_pfnVarDateFromUdate = cached;
    }
    return cached;
}

/*===========================================================================
  VarDateFromUdateEx  (oleaut32 ordinal 327)
    Convert an unpacked date to an OLE Automation DATE, honoring the calendar
    flags in dwFlags. See the file header for why the lcid argument does not
    affect the resulting DATE and why delegating to Windows 2000's own
    VarDateFromUdate is the faithful implementation.

    Returns S_OK on success; E_INVALIDARG if a required pointer is NULL (or if
    the primitive rejects the date/flags); E_FAIL only if the system primitive
    cannot be resolved at all (never expected on a real Windows 2000).
===========================================================================*/
HRESULT WINAPI ExOleautVarDateFromUdateEx(UDATE *pudateIn, LCID lcid,
                                          ULONG dwFlags, DATE *pdateOut)
{
    PFN_VarDateFromUdate convert;

    (void)lcid;   /* accepted for signature compatibility; does not affect the
                     numeric UDATE->DATE conversion (see the file header). */

    if (pudateIn == NULL || pdateOut == NULL)
        return EX_E_INVALIDARG;

    convert = ExOleautResolveVarDateFromUdate();
    if (convert == NULL)
        return EX_E_FAIL;                 /* honest failure, never a faked date */

    /* Drop only the redundant XP-era "explicitly Gregorian" bit (the default),
       forwarding every other flag so the primitive applies it. */
    return convert(pudateIn, dwFlags & ~EX_VAR_CALENDAR_GREGORIAN, pdateOut);
}

/*===========================================================================
  DllEntry -- no per-process state to set up; the resolver caches lazily.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
