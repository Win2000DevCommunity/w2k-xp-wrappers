/*===========================================================================
  exnls_namedex.c -- Windows Vista's named-locale ("Ex") forms of the locale
                     functions: GetLocaleInfoEx, GetCalendarInfoEx,
                     CompareStringEx, LCMapStringEx, GetDateFormatEx,
                     GetTimeFormatEx, GetNumberFormatEx, GetCurrencyFormatEx,
                     GetNLSVersion and GetNLSVersionEx; and the calendar types
                     Windows Vista added (CAL_SSHORTESTDAYNAME1..7) for
                     GetCalendarInfoW / GetCalendarInfoA.

  Windows Vista SP2's kernel32 (6.0.6002.18005, read with Microsoft's
  symbols) implements each named function as: find the locale by name
  (GetNamedLocaleHashNode), check the arguments, run the worker its LCID twin
  runs. Each function below keeps Vista's checks in Vista's order and runs the
  same worker the way Windows 2000 has it -- its LCID function, with the LCID
  the name stands for (ExNlsLocaleFromName, exnls_names.c): ExNls's own entry
  point, which answers Windows XP's invariant locale (the name "") and passes
  every other locale to Windows 2000's routine.

    GetLocaleInfoEx      77E40650    GetCalendarInfoEx    77E3F172
    CompareStringEx      77E401D3    LCMapStringEx        77E9FA3E
    GetDateFormatEx      77EA2122    GetTimeFormatEx      77EA209C
    GetNumberFormatEx    77E40697    GetCurrencyFormatEx  77EA1648
    GetNLSVersion        77DF3ED6    GetNLSVersionEx      77E9D6A9
    GetNLSVersionHelper  77DF3F13    GetCalendarInfoWorker 77DFC456
===========================================================================*/
#include "exnls_private.h"

/* Flags and types (winnls.h). */
#define EXNLS_DATE_HIJRI_OVERRIDE_FLAG  0x40000000UL  /* the flag Vista requires beside lpCalendar */
#define EXNLS_CAL_HIJRI                 6UL
#define EXNLS_MAX_FORMAT_PICTURE        0xFF          /* Vista: a picture of at most 255 characters */
#define EXNLS_COMPARE_STRING            1UL           /* NLS_FUNCTION COMPARE_STRING              */
#define EXNLS_CAL_SSHORTESTDAYNAME1     0x31UL
#define EXNLS_CAL_SSHORTESTDAYNAME7     0x37UL
#define EXNLS_CAL_ICALINTVALUE_TYPE     0x01UL
#define EXNLS_LOCALE_ICALENDARTYPE      0x1009UL
#define EXNLS_LOCALE_IOPTIONALCALENDAR  0x100BUL
#define EXNLS_LOCALE_SSHORTESTDAYNAME1  0x0060UL

/* The LCMapString flags Vista's LCMapStringEx serves with the invariant
   locale when no name is given: case, kana, width and Chinese mappings, which
   do not depend on a locale (LCMapStringEx 77E9FA3E: flags & 0xF90FFCFF == 0). */
#define EXNLS_LOCALE_FREE_MAP_FLAGS     0x06F00300UL

/*---------------------------------------------------------------------------
  GetLocaleInfoEx / GetCalendarInfoEx
---------------------------------------------------------------------------*/
int WINAPI ExNlsGetLocaleInfoEx(LPCWSTR localeName, LCTYPE localeType, LPWSTR data, int size)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    if (locale == 0 || size < 0 || (data == NULL && size != 0)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return ExNlsGetLocaleInfoW(locale, localeType, data, size);
}

int WINAPI ExNlsGetCalendarInfoEx(LPCWSTR localeName, CALID calendar, LPCWSTR reserved, CALTYPE calendarType,
                                  LPWSTR data, int size, LPDWORD value)
{
    /* Vista's worker never reads lpReserved. */
    LCID locale = ExNlsLocaleFromName(localeName);
    (void)reserved;
    if (locale == 0 || size < 0 || (data == NULL && size != 0)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return ExNlsGetCalendarInfoW(locale, calendar, calendarType, data, size, value);
}

/*---------------------------------------------------------------------------
  CAL_SSHORTESTDAYNAME1..7 for GetCalendarInfoW / GetCalendarInfoA.
---------------------------------------------------------------------------*/
typedef int (WINAPI *PFN_GetCalendarInfoW)(LCID, CALID, CALTYPE, LPWSTR, int, LPDWORD);

/* TRUE when the calendar is one of the locale's calendars -- Windows 2000's
   own answer (its GetCalendarInfoW refuses a calendar the locale lacks). */
static BOOL LocaleHasCalendar(LCID resolvedLocale, CALID calendar)
{
    PFN_GetCalendarInfoW native;
    DWORD number = 0, savedError = GetLastError();
    BOOL known;
    if (resolvedLocale == EXNLS_LOCALE_INVARIANT) return calendar == EXNLS_CAL_GREGORIAN;
    native = (PFN_GetCalendarInfoW)ExNlsNative(ExNlsNativeGetCalendarInfoW);
    if (native == NULL) return FALSE;
    known = native(resolvedLocale, calendar, EXNLS_CAL_ICALINTVALUE_TYPE | EXNLS_CAL_RETURN_NUMBER,
                   NULL, 0, &number) != 0;
    SetLastError(savedError);
    return known;
}

/* The shortest day name (day 0 = Monday) of a calendar: the calendar's own,
   else the locale's LOCALE_SSHORTESTDAYNAME (Vista's GetCalendarInfoWorker;
   Vista keeps Divehi's Hijri names apart, in calendar record 24). */
static const WCHAR *ShortestDayName(const EXNLS_VISTA_LOCALE *entry, CALID calendar, int day)
{
    WORD offset = 0;
    CALID record = calendar;
    if (calendar == EXNLS_CAL_HIJRI && entry->lcid == 0x0465UL) record = 24;
    if (record >= 1 && (int)record <= g_exNlsVistaCalendarCount)
        offset = g_exNlsVistaCalendarShortestDayNames[record - 1][day];
    if (offset == 0 || g_exNlsVistaText[offset] == 0)
        offset = g_exNlsVistaRecords[entry->record].text[EXNLS_VISTA_SHORTESTDAYNAME1 + day];
    return ExNlsVistaString(offset);
}

/* Vista's GetCalendarInfoWorker for its new types: TRUE when calendarType is
   one of them (*result is then the answer, the error set as Vista sets it). */
static BOOL VistaCalendarInfo(LCID locale, CALID calendar, CALTYPE calendarType, void *data, int size,
                              LPDWORD value, BOOL ansi, int *result)
{
    DWORD baseType = calendarType & ~EXNLS_CAL_TYPE_FLAGS;
    const EXNLS_VISTA_LOCALE *entry;
    const WCHAR *name;
    LCID resolved;

    if (baseType < EXNLS_CAL_SSHORTESTDAYNAME1 || baseType > EXNLS_CAL_SSHORTESTDAYNAME7) return FALSE;
    *result = 0;
    resolved = ExNlsResolveLocale(locale);
    entry = resolved != 0 ? ExNlsVistaLocaleByLcid(resolved) : NULL;
    if (entry == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return TRUE; }
    /* The arguments: a number goes to lpValue (no buffer); a string to the
       buffer (no lpValue). */
    if (calendarType & EXNLS_CAL_RETURN_NUMBER) {
        if (data != NULL || size != 0 || value == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return TRUE; }
    } else if (value != NULL || size < 0 || (data == NULL && size != 0)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    if (!LocaleHasCalendar(resolved, calendar)) { SetLastError(ERROR_INVALID_PARAMETER); return TRUE; }
    /* A name is not a number. */
    if (calendarType & EXNLS_CAL_RETURN_NUMBER) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return TRUE; }
    name = ShortestDayName(entry, calendar, (int)(baseType - EXNLS_CAL_SSHORTESTDAYNAME1));
    if (!ansi) {
        *result = ExNlsReturnWideString(name, (LPWSTR)data, size);
    } else {
        UINT codePage = CP_ACP;
        if (!(calendarType & EXNLS_CAL_USE_CP_ACP)) {
            DWORD localeCodePage = 0;
            if (resolved == EXNLS_LOCALE_INVARIANT) localeCodePage = EXNLS_INVARIANT_ANSI_CODE_PAGE;
            else ExNlsGetLocaleInfoW(resolved, 0x1004UL /* LOCALE_IDEFAULTANSICODEPAGE */ | EXNLS_LOCALE_RETURN_NUMBER,
                                     (LPWSTR)&localeCodePage, (int)(sizeof(localeCodePage) / sizeof(WCHAR)));
            codePage = (UINT)localeCodePage;
        }
        *result = ExNlsReturnAnsiString(name, codePage, (LPSTR)data, size);
    }
    return TRUE;
}

BOOL ExNlsVistaCalendarInfoW(LCID locale, CALID calendar, CALTYPE calendarType, LPWSTR data, int size,
                             LPDWORD value, int *result)
{
    return VistaCalendarInfo(locale, calendar, calendarType, data, size, value, FALSE, result);
}

BOOL ExNlsVistaCalendarInfoA(LCID locale, CALID calendar, CALTYPE calendarType, LPSTR data, int size,
                             LPDWORD value, int *result)
{
    return VistaCalendarInfo(locale, calendar, calendarType, data, size, value, TRUE, result);
}

/*---------------------------------------------------------------------------
  CompareStringEx / LCMapStringEx
---------------------------------------------------------------------------*/
int WINAPI ExNlsCompareStringEx(LPCWSTR localeName, DWORD flags, LPCWSTR first, int firstCount,
                                LPCWSTR second, int secondCount, void *versionInformation,
                                LPVOID reserved, LPARAM sortHandle)
{
    /* Vista checks the locale and both strings; it never reads the version
       information, lpReserved or the sort handle. */
    LCID locale = ExNlsLocaleFromName(localeName);
    (void)versionInformation; (void)reserved; (void)sortHandle;
    if (locale == 0 || first == NULL || second == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* Vista's flags -- NORM_LINGUISTIC_CASING, LINGUISTIC_IGNORECASE,
       LINGUISTIC_IGNOREDIACRITIC -- and its checks (exnls_linguistic.c). */
    return ExNlsVistaCompareString(locale, flags, first, firstCount, second, secondCount);
}

int WINAPI ExNlsLCMapStringEx(LPCWSTR localeName, DWORD flags, LPCWSTR source, int sourceCount,
                              LPWSTR destination, int destinationCount, void *versionInformation,
                              LPVOID reserved, LPARAM sortHandle)
{
    LCID locale;
    (void)versionInformation; (void)reserved; (void)sortHandle;
    /* No name, and only mappings that need no locale: the invariant locale. */
    if (localeName == NULL && (flags & ~EXNLS_LOCALE_FREE_MAP_FLAGS) == 0) locale = EXNLS_LOCALE_INVARIANT;
    else locale = ExNlsLocaleFromName(localeName);
    if (locale == 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    /* LCMapStringWorker's checks and Vista's flags (exnls_linguistic.c). */
    return ExNlsVistaMapString(locale, flags, source, sourceCount, destination, destinationCount);
}

/*---------------------------------------------------------------------------
  GetDateFormatEx / GetTimeFormatEx / GetNumberFormatEx / GetCurrencyFormatEx
---------------------------------------------------------------------------*/
static BOOL PictureTooLong(LPCWSTR format)
{
    return format != NULL && ExNlsWideLength(format) > EXNLS_MAX_FORMAT_PICTURE;
}

/* A decimal calendar ID string, as Vista's NlsConvertStringToIntegerW(10). */
static BOOL ParseDecimal(LPCWSTR text, DWORD *value)
{
    int i;
    *value = 0;
    for (i = 0; text[i] != 0; i++) {
        if (text[i] < '0' || text[i] > '9') return FALSE;
        *value = *value * 10 + (DWORD)(text[i] - '0');
    }
    return i > 0;
}

/* The one calendar Vista's GetDateFormatEx accepts in lpCalendar (with its
   0x40000000 flag and without DATE_USE_ALT_CALENDAR) is the Hijri calendar,
   which it then formats the date in. Windows 2000 formats a locale's dates in
   the Hijri calendar when it is the locale's calendar, or -- through
   DATE_USE_ALT_CALENDAR -- its first optional calendar. Returns the flags to
   give Windows 2000, or 0xFFFFFFFF when this locale has no Hijri calendar on
   Windows 2000. */
static DWORD HijriDateFlags(LCID locale, DWORD flags)
{
    DWORD calendarType = 0, optionalCalendar = 0;
    ExNlsGetLocaleInfoW(locale, EXNLS_LOCALE_ICALENDARTYPE | EXNLS_LOCALE_RETURN_NUMBER,
                        (LPWSTR)&calendarType, (int)(sizeof(DWORD) / sizeof(WCHAR)));
    if (calendarType == EXNLS_CAL_HIJRI) return flags & ~EXNLS_DATE_HIJRI_OVERRIDE_FLAG;
    ExNlsGetLocaleInfoW(locale, EXNLS_LOCALE_IOPTIONALCALENDAR | EXNLS_LOCALE_RETURN_NUMBER,
                        (LPWSTR)&optionalCalendar, (int)(sizeof(DWORD) / sizeof(WCHAR)));
    if (optionalCalendar == EXNLS_CAL_HIJRI)
        return (flags & ~EXNLS_DATE_HIJRI_OVERRIDE_FLAG) | EXNLS_DATE_USE_ALT_CALENDAR;
    return 0xFFFFFFFFUL;
}

int WINAPI ExNlsGetDateFormatEx(LPCWSTR localeName, DWORD flags, const SYSTEMTIME *date, LPCWSTR format,
                                LPWSTR out, int size, LPCWSTR calendar)
{
    BOOL hijri = FALSE;
    LCID locale;

    if (calendar != NULL) {
        DWORD calendarId;
        if ((flags & EXNLS_DATE_USE_ALT_CALENDAR) || !(flags & EXNLS_DATE_HIJRI_OVERRIDE_FLAG) ||
            !ParseDecimal(calendar, &calendarId) || calendarId != EXNLS_CAL_HIJRI) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }
        hijri = TRUE;
    }
    locale = ExNlsLocaleFromName(localeName);
    if (locale == 0 || size < 0 || (out == NULL && size != 0) || PictureTooLong(format)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* Vista's flag rules: DATE_SHORTDATE .. DATE_RTLREADING (no
       DATE_AUTOLAYOUT: Windows 7's), one reading order, and no format kind or
       LOCALE_NOUSEROVERRIDE beside an explicit picture. */
    if ((flags & 0x3FFFFFC0UL) != 0 || ((flags & EXNLS_DATE_LTRREADING) && (flags & EXNLS_DATE_RTLREADING)) ||
        (format != NULL && (flags & 0x8000000BUL) != 0)) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return 0;
    }
    if (hijri) {
        flags = HijriDateFlags(locale, flags);
        if (flags == 0xFFFFFFFFUL) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    } else {
        flags &= ~EXNLS_DATE_HIJRI_OVERRIDE_FLAG;   /* the ANSI code page flag means nothing here */
    }
    return ExNlsGetDateFormatW(locale, flags, date, format, out, size);
}

int WINAPI ExNlsGetTimeFormatEx(LPCWSTR localeName, DWORD flags, const SYSTEMTIME *time, LPCWSTR format,
                                LPWSTR out, int size)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    if (locale == 0 || size < 0 || (out == NULL && size != 0) || PictureTooLong(format)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* TIME_NOMINUTESORSECONDS .. TIME_FORCE24HOURFORMAT and the LOCALE_*
       flags; no LOCALE_NOUSEROVERRIDE beside an explicit picture. */
    if ((flags & 0x3FFFFFF0UL) != 0 || (format != NULL && (flags & EXNLS_LOCALE_NOUSEROVERRIDE))) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return 0;
    }
    return ExNlsGetTimeFormatW(locale, flags & ~EXNLS_LOCALE_USE_CP_ACP, time, format, out, size);
}

int WINAPI ExNlsGetNumberFormatEx(LPCWSTR localeName, DWORD flags, LPCWSTR value, const NUMBERFMTW *format,
                                  LPWSTR out, int size)
{
    /* Vista also refuses a value that is the output buffer itself. */
    LCID locale = ExNlsLocaleFromName(localeName);
    if (locale == 0 || size < 0 || value == NULL || (out == NULL && size != 0) || value == out) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return ExNlsGetNumberFormatW(locale, flags, value, format, out, size);
}

int WINAPI ExNlsGetCurrencyFormatEx(LPCWSTR localeName, DWORD flags, LPCWSTR value, const CURRENCYFMTW *format,
                                    LPWSTR out, int size)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    if (locale == 0 || size < 0 || value == NULL || (out == NULL && size != 0) || value == out) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return ExNlsGetCurrencyFormatW(locale, flags, value, format, out, size);
}

/*---------------------------------------------------------------------------
  GetNLSVersion / GetNLSVersionEx
---------------------------------------------------------------------------*/
/* NLSVERSIONINFO (12 bytes: Vista's) and NLSVERSIONINFOEX (32 bytes). */
typedef struct _EXNLS_NLSVERSIONINFOEX {
    DWORD dwNLSVersionInfoSize;
    DWORD dwNLSVersion;
    DWORD dwDefinedVersion;
    DWORD dwEffectiveId;
    BYTE  guidCustomVersion[16];
} EXNLS_NLSVERSIONINFOEX;

#define EXNLS_NLSVERSIONINFO_SIZE    12
#define EXNLS_NLSVERSIONINFOEX_SIZE  32

/* The version of the sorting and of the defined code points behind
   CompareString on this system: Windows 2000's sort tables -- sortkey.nls and
   sorttbls.nls, the NT 5.0 tables, which no service pack changed -- carry no
   version of their own, so they are numbered as Windows numbers its sort
   versions (major.minor of the release whose tables they are: Vista's are
   0x0006xxxx): 0x00050000. A program that stored sort keys made on Windows
   2000 sees from it that Vista's sorting is a different one. */
#define EXNLS_WINDOWS2000_SORT_VERSION     0x00050000UL
#define EXNLS_WINDOWS2000_DEFINED_VERSION  0x00050000UL

static BOOL NlsVersion(DWORD function, LCID resolvedLocale, EXNLS_NLSVERSIONINFOEX *information)
{
    const EXNLS_VISTA_LOCALE *entry;
    DWORD size = information->dwNLSVersionInfoSize;
    int i;

    if (size != EXNLS_NLSVERSIONINFO_SIZE && size != EXNLS_NLSVERSIONINFOEX_SIZE) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (function != EXNLS_COMPARE_STRING) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return FALSE; }
    information->dwNLSVersion = EXNLS_WINDOWS2000_SORT_VERSION;
    information->dwDefinedVersion = EXNLS_WINDOWS2000_DEFINED_VERSION;
    if (size == EXNLS_NLSVERSIONINFOEX_SIZE) {
        /* The locale whose sort this locale uses: itself with an alternate
           sort, else the one its record names. */
        entry = ExNlsVistaLocaleByLcid(resolvedLocale);
        if (entry == NULL || ((resolvedLocale >> 16) & 0xFUL) != 0)
            information->dwEffectiveId = resolvedLocale;
        else
            information->dwEffectiveId = g_exNlsVistaRecords[entry->record].sortLocale;
        for (i = 0; i < 16; i++) information->guidCustomVersion[i] = 0;
    }
    return TRUE;
}

BOOL WINAPI ExNlsGetNLSVersion(DWORD function, LCID locale, void *versionInformation)
{
    LCID resolved = ExNlsResolveLocale(locale);
    if (versionInformation == NULL || resolved == 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return NlsVersion(function, resolved, (EXNLS_NLSVERSIONINFOEX *)versionInformation);
}

BOOL WINAPI ExNlsGetNLSVersionEx(DWORD function, LPCWSTR localeName, void *versionInformation)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    if (versionInformation == NULL || locale == 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return NlsVersion(function, locale, (EXNLS_NLSVERSIONINFOEX *)versionInformation);
}
