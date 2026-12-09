/*===========================================================================
  exnls_sorting.c -- CompareStringW/A, LCMapStringW/A, GetStringTypeExW/A and
                     GetStringTypeA for Windows XP's invariant locale.

  Windows XP sorts, case-maps and classifies the invariant locale with
  Windows' default tables: no language exceptions, no compressions, code
  page 1252 for the ANSI forms. Recorded on XP SP3 (test/nlsinvariant_xp.h,
  "sorting" and "string-types"): for every string pair and every flag tried,
  CompareString, LCMapString (sort keys included, byte for byte) and the
  character types answer for LOCALE_INVARIANT exactly what they answer for
  English (United States), 0x0409, the locale whose sorting is that default
  table. That holds for LCMAP_LINGUISTIC_CASING too: recorded for every BMP
  code unit, XP's linguistic casing of the invariant locale is English's
  (17 characters differ from the file system casing -- U+0130, U+0131, the
  title-case digraphs, the Greek symbol letters -- with no Turkic i).
  Windows 2000's LCMapString has the same two casings: its file system
  casing and its linguistic casing match XP's for every BMP code unit, in
  every locale recorded (English, French, Greek, Russian, Lithuanian,
  Japanese, Chinese, Turkish, both Azeris), flag rules included.

  So each function here hands an invariant-locale request to the genuine
  Windows 2000 routine as a 0x0409 request, with every other argument --
  flags included -- untouched, and passes every other locale through
  unchanged. The genuine routines still validate the flags, buffers and
  strings, so their error behaviour is unchanged.

  Office 2010 depends on this: its licence client compares the licence's
  "office-LicenseType" policy ("KMS", "MAK", "Retail", ...) with
  CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE, ...). On Windows 2000
  every such comparison failed, the type defaulted to "Trial", the trial
  policy it then requires was missing, and the licence state could not be
  read: no product ID and no activation status under File > Help.
===========================================================================*/
#include "exnls_private.h"

typedef int  (WINAPI *PFN_CompareStringW)(LCID, DWORD, LPCWSTR, int, LPCWSTR, int);
typedef int  (WINAPI *PFN_CompareStringA)(LCID, DWORD, LPCSTR, int, LPCSTR, int);
typedef int  (WINAPI *PFN_LCMapStringW)(LCID, DWORD, LPCWSTR, int, LPWSTR, int);
typedef int  (WINAPI *PFN_LCMapStringA)(LCID, DWORD, LPCSTR, int, LPSTR, int);
typedef BOOL (WINAPI *PFN_GetStringTypeExA)(LCID, DWORD, LPCSTR, int, LPWORD);
typedef BOOL (WINAPI *PFN_GetStringTypeA)(LCID, DWORD, LPCSTR, int, LPWORD);
typedef BOOL (WINAPI *PFN_GetStringTypeExW)(LCID, DWORD, LPCWSTR, int, LPWORD);

/* The locale the genuine routine is given for this request. */
static LCID SortingLocale(LCID locale)
{
    return locale == EXNLS_LOCALE_INVARIANT ? EXNLS_LOCALE_DEFAULT_SORT : locale;
}

int WINAPI ExNlsCompareStringW(LCID locale, DWORD flags, LPCWSTR first, int firstCount,
                               LPCWSTR second, int secondCount)
{
    PFN_CompareStringW native = (PFN_CompareStringW)ExNlsNative(ExNlsNativeCompareStringW);
    if (native == NULL) return 0;
    return native(SortingLocale(locale), flags, first, firstCount, second, secondCount);
}

int WINAPI ExNlsCompareStringA(LCID locale, DWORD flags, LPCSTR first, int firstCount,
                               LPCSTR second, int secondCount)
{
    PFN_CompareStringA native = (PFN_CompareStringA)ExNlsNative(ExNlsNativeCompareStringA);
    if (native == NULL) return 0;
    return native(SortingLocale(locale), flags, first, firstCount, second, secondCount);
}

int WINAPI ExNlsLCMapStringW(LCID locale, DWORD flags, LPCWSTR source, int sourceCount,
                             LPWSTR destination, int destinationCount)
{
    PFN_LCMapStringW native = (PFN_LCMapStringW)ExNlsNative(ExNlsNativeLCMapStringW);
    if (native == NULL) return 0;
    return native(SortingLocale(locale), flags, source, sourceCount, destination, destinationCount);
}

int WINAPI ExNlsLCMapStringA(LCID locale, DWORD flags, LPCSTR source, int sourceCount,
                             LPSTR destination, int destinationCount)
{
    PFN_LCMapStringA native = (PFN_LCMapStringA)ExNlsNative(ExNlsNativeLCMapStringA);
    if (native == NULL) return 0;
    return native(SortingLocale(locale), flags, source, sourceCount, destination, destinationCount);
}

BOOL WINAPI ExNlsGetStringTypeExA(LCID locale, DWORD infoType, LPCSTR source, int sourceCount, LPWORD types)
{
    PFN_GetStringTypeExA native = (PFN_GetStringTypeExA)ExNlsNative(ExNlsNativeGetStringTypeExA);
    if (native == NULL) return FALSE;
    return native(SortingLocale(locale), infoType, source, sourceCount, types);
}

BOOL WINAPI ExNlsGetStringTypeA(LCID locale, DWORD infoType, LPCSTR source, int sourceCount, LPWORD types)
{
    PFN_GetStringTypeA native = (PFN_GetStringTypeA)ExNlsNative(ExNlsNativeGetStringTypeA);
    if (native == NULL) return FALSE;
    return native(SortingLocale(locale), infoType, source, sourceCount, types);
}

/* The wide form classifies the characters themselves, but Windows 2000
   still validates its locale (and refuses 0x007F); Windows XP accepts the
   invariant locale. */
BOOL WINAPI ExNlsGetStringTypeExW(LCID locale, DWORD infoType, LPCWSTR source, int sourceCount, LPWORD types)
{
    PFN_GetStringTypeExW native = (PFN_GetStringTypeExW)ExNlsNative(ExNlsNativeGetStringTypeExW);
    if (native == NULL) return FALSE;
    return native(SortingLocale(locale), infoType, source, sourceCount, types);
}
