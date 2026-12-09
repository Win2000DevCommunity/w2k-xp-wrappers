/*===========================================================================
  exnls_enum.c -- EnumDateFormats(Ex), EnumTimeFormats and
                  EnumCalendarInfo(Ex), W and A, for Windows XP's invariant
                  locale.

  The invariant locale has one format of each kind and one calendar
  (Gregorian), so each enumeration calls the caller's procedure at most
  once. Windows XP's rules, as recorded on XP SP3 (test/nlsinvariant_xp.h):
    * a NULL procedure: ERROR_INVALID_PARAMETER;
    * EnumDateFormats: no flag (the short date), or exactly one of
      DATE_SHORTDATE, DATE_LONGDATE, DATE_YEARMONTH -- anything else,
      DATE_USE_ALT_CALENDAR included (the locale has no alternate calendar),
      is ERROR_INVALID_FLAGS; the ANSI form also takes LOCALE_USE_CP_ACP;
    * EnumTimeFormats: no flag (the ANSI form: LOCALE_USE_CP_ACP);
    * EnumCalendarInfo: ENUM_ALL_CALENDARS or CAL_GREGORIAN (any other
      calendar: ERROR_INVALID_PARAMETER), a calendar type 1..0x30 (else
      ERROR_INVALID_FLAGS), CAL_RETURN_NUMBER ignored; an empty value is not
      enumerated (the 13th month), nor are the era-based types
      CAL_IYEAROFFSETRANGE and CAL_SERASTRING -- the Gregorian calendar has
      no eras; CAL_ITWODIGITYEARMAX is the user's setting.
  The procedure's return value is honoured (FALSE stops), and the result is
  TRUE. Every other locale goes to the genuine Windows 2000 routine.
===========================================================================*/
#include "exnls_private.h"

typedef BOOL (WINAPI *PFN_EnumDateFormatsW)(DATEFMT_ENUMPROCW, LCID, DWORD);
typedef BOOL (WINAPI *PFN_EnumDateFormatsA)(DATEFMT_ENUMPROCA, LCID, DWORD);
typedef BOOL (WINAPI *PFN_EnumDateFormatsExW)(DATEFMT_ENUMPROCEXW, LCID, DWORD);
typedef BOOL (WINAPI *PFN_EnumDateFormatsExA)(DATEFMT_ENUMPROCEXA, LCID, DWORD);
typedef BOOL (WINAPI *PFN_EnumTimeFormatsW)(TIMEFMT_ENUMPROCW, LCID, DWORD);
typedef BOOL (WINAPI *PFN_EnumTimeFormatsA)(TIMEFMT_ENUMPROCA, LCID, DWORD);
typedef BOOL (WINAPI *PFN_EnumCalendarInfoW)(CALINFO_ENUMPROCW, LCID, CALID, CALTYPE);
typedef BOOL (WINAPI *PFN_EnumCalendarInfoA)(CALINFO_ENUMPROCA, LCID, CALID, CALTYPE);
typedef BOOL (WINAPI *PFN_EnumCalendarInfoExW)(CALINFO_ENUMPROCEXW, LCID, CALID, CALTYPE);
typedef BOOL (WINAPI *PFN_EnumCalendarInfoExA)(CALINFO_ENUMPROCEXA, LCID, CALID, CALTYPE);
typedef int  (WINAPI *PFN_GetCalendarInfoW)(LCID, CALID, CALTYPE, LPWSTR, int, LPDWORD);

#define ENUM_TEXT_UNITS 64   /* the longest invariant value is "dddd, dd MMMM yyyy" */

/* One value handed to the caller's procedure, wide or converted. */
typedef enum _ENUM_SHAPE { ShapeWide, ShapeAnsi, ShapeWideEx, ShapeAnsiEx } ENUM_SHAPE;

static BOOL Deliver(ENUM_SHAPE shape, void *procedure, const WCHAR *text, UINT codePage)
{
    WCHAR wide[ENUM_TEXT_UNITS];
    char ansi[ENUM_TEXT_UNITS * 2];
    int i;

    for (i = 0; text[i] != 0 && i < ENUM_TEXT_UNITS - 1; i++) wide[i] = text[i];
    wide[i] = 0;                                   /* the procedure gets its own writable copy */
    switch (shape) {
    case ShapeWide:   ((DATEFMT_ENUMPROCW)procedure)(wide);                       return TRUE;
    case ShapeWideEx: ((DATEFMT_ENUMPROCEXW)procedure)(wide, EXNLS_CAL_GREGORIAN); return TRUE;
    default:
        if (WideCharToMultiByte(codePage, 0, wide, -1, ansi, sizeof(ansi), NULL, NULL) == 0) return FALSE;
        if (shape == ShapeAnsi) ((DATEFMT_ENUMPROCA)procedure)(ansi);
        else                    ((DATEFMT_ENUMPROCEXA)procedure)(ansi, EXNLS_CAL_GREGORIAN);
        return TRUE;
    }
}

/*---------------------------------------------------------------------------
  Date and time formats.
---------------------------------------------------------------------------*/
static BOOL InvariantEnumDateFormats(ENUM_SHAPE shape, void *procedure, DWORD flags)
{
    DWORD choice;
    const WCHAR *format;
    BOOL ansi = (shape == ShapeAnsi || shape == ShapeAnsiEx);

    if (procedure == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    choice = flags & ~(ansi ? EXNLS_LOCALE_USE_CP_ACP : 0);
    if      (choice == 0 || choice == EXNLS_DATE_SHORTDATE) format = g_exNlsInvariantShortDate;
    else if (choice == EXNLS_DATE_LONGDATE)                 format = g_exNlsInvariantLongDate;
    else if (choice == EXNLS_DATE_YEARMONTH)                format = g_exNlsInvariantYearMonth;
    else { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return FALSE; }
    return Deliver(shape, procedure, format, ExNlsAnsiCodePage(flags));
}

static BOOL InvariantEnumTimeFormats(ENUM_SHAPE shape, void *procedure, DWORD flags)
{
    BOOL ansi = (shape == ShapeAnsi);
    if (procedure == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & ~(ansi ? EXNLS_LOCALE_USE_CP_ACP : 0)) != 0) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return FALSE; }
    return Deliver(shape, procedure, g_exNlsInvariantTimeFormat, ExNlsAnsiCodePage(flags));
}

BOOL WINAPI ExNlsEnumDateFormatsW(DATEFMT_ENUMPROCW procedure, LCID locale, DWORD flags)
{
    PFN_EnumDateFormatsW native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantEnumDateFormats(ShapeWide, (void *)procedure, flags);
    native = (PFN_EnumDateFormatsW)ExNlsNative(ExNlsNativeEnumDateFormatsW);
    return native ? native(procedure, locale, flags) : FALSE;
}

BOOL WINAPI ExNlsEnumDateFormatsA(DATEFMT_ENUMPROCA procedure, LCID locale, DWORD flags)
{
    PFN_EnumDateFormatsA native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantEnumDateFormats(ShapeAnsi, (void *)procedure, flags);
    native = (PFN_EnumDateFormatsA)ExNlsNative(ExNlsNativeEnumDateFormatsA);
    return native ? native(procedure, locale, flags) : FALSE;
}

BOOL WINAPI ExNlsEnumDateFormatsExW(DATEFMT_ENUMPROCEXW procedure, LCID locale, DWORD flags)
{
    PFN_EnumDateFormatsExW native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantEnumDateFormats(ShapeWideEx, (void *)procedure, flags);
    native = (PFN_EnumDateFormatsExW)ExNlsNative(ExNlsNativeEnumDateFormatsExW);
    return native ? native(procedure, locale, flags) : FALSE;
}

BOOL WINAPI ExNlsEnumDateFormatsExA(DATEFMT_ENUMPROCEXA procedure, LCID locale, DWORD flags)
{
    PFN_EnumDateFormatsExA native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantEnumDateFormats(ShapeAnsiEx, (void *)procedure, flags);
    native = (PFN_EnumDateFormatsExA)ExNlsNative(ExNlsNativeEnumDateFormatsExA);
    return native ? native(procedure, locale, flags) : FALSE;
}

BOOL WINAPI ExNlsEnumTimeFormatsW(TIMEFMT_ENUMPROCW procedure, LCID locale, DWORD flags)
{
    PFN_EnumTimeFormatsW native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantEnumTimeFormats(ShapeWide, (void *)procedure, flags);
    native = (PFN_EnumTimeFormatsW)ExNlsNative(ExNlsNativeEnumTimeFormatsW);
    return native ? native(procedure, locale, flags) : FALSE;
}

BOOL WINAPI ExNlsEnumTimeFormatsA(TIMEFMT_ENUMPROCA procedure, LCID locale, DWORD flags)
{
    PFN_EnumTimeFormatsA native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantEnumTimeFormats(ShapeAnsi, (void *)procedure, flags);
    native = (PFN_EnumTimeFormatsA)ExNlsNative(ExNlsNativeEnumTimeFormatsA);
    return native ? native(procedure, locale, flags) : FALSE;
}

/*---------------------------------------------------------------------------
  Calendar information.
---------------------------------------------------------------------------*/
static BOOL InvariantEnumCalendarInfo(ENUM_SHAPE shape, void *procedure, CALID calendar, CALTYPE calendarType)
{
    DWORD baseType = calendarType & ~EXNLS_CAL_TYPE_FLAGS;
    WCHAR setting[ENUM_TEXT_UNITS];
    const WCHAR *text;

    if (procedure == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (calendar != EXNLS_ENUM_ALL_CALENDARS && calendar != EXNLS_CAL_GREGORIAN) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (baseType == 0 || baseType > EXNLS_CAL_LAST_TYPE) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return FALSE; }

    if (baseType == EXNLS_CAL_IYEAROFFSETRANGE || baseType == EXNLS_CAL_SERASTRING) return TRUE;  /* no eras */
    if (baseType == EXNLS_CAL_ITWODIGITYEARMAX) {
        PFN_GetCalendarInfoW getCalendarInfo = (PFN_GetCalendarInfoW)ExNlsNative(ExNlsNativeGetCalendarInfoW);
        if (getCalendarInfo == NULL ||
            getCalendarInfo(EXNLS_LOCALE_DEFAULT_SORT, EXNLS_CAL_GREGORIAN,
                            EXNLS_CAL_ITWODIGITYEARMAX | (calendarType & EXNLS_CAL_NOUSEROVERRIDE),
                            setting, ENUM_TEXT_UNITS, NULL) == 0)
            return FALSE;
        text = setting;
    } else {
        const EXNLS_ITEM *item = ExNlsInvariantCalendarItem(baseType);
        if (item == NULL) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return FALSE; }
        text = item->text;
    }
    if (text[0] == 0) return TRUE;                     /* an empty value is not enumerated */
    return Deliver(shape, procedure, text, ExNlsAnsiCodePage(calendarType));
}

BOOL WINAPI ExNlsEnumCalendarInfoW(CALINFO_ENUMPROCW procedure, LCID locale, CALID calendar, CALTYPE calendarType)
{
    PFN_EnumCalendarInfoW native;
    if (locale == EXNLS_LOCALE_INVARIANT)
        return InvariantEnumCalendarInfo(ShapeWide, (void *)procedure, calendar, calendarType);
    native = (PFN_EnumCalendarInfoW)ExNlsNative(ExNlsNativeEnumCalendarInfoW);
    return native ? native(procedure, locale, calendar, calendarType) : FALSE;
}

BOOL WINAPI ExNlsEnumCalendarInfoA(CALINFO_ENUMPROCA procedure, LCID locale, CALID calendar, CALTYPE calendarType)
{
    PFN_EnumCalendarInfoA native;
    if (locale == EXNLS_LOCALE_INVARIANT)
        return InvariantEnumCalendarInfo(ShapeAnsi, (void *)procedure, calendar, calendarType);
    native = (PFN_EnumCalendarInfoA)ExNlsNative(ExNlsNativeEnumCalendarInfoA);
    return native ? native(procedure, locale, calendar, calendarType) : FALSE;
}

BOOL WINAPI ExNlsEnumCalendarInfoExW(CALINFO_ENUMPROCEXW procedure, LCID locale, CALID calendar,
                                     CALTYPE calendarType)
{
    PFN_EnumCalendarInfoExW native;
    if (locale == EXNLS_LOCALE_INVARIANT)
        return InvariantEnumCalendarInfo(ShapeWideEx, (void *)procedure, calendar, calendarType);
    native = (PFN_EnumCalendarInfoExW)ExNlsNative(ExNlsNativeEnumCalendarInfoExW);
    return native ? native(procedure, locale, calendar, calendarType) : FALSE;
}

BOOL WINAPI ExNlsEnumCalendarInfoExA(CALINFO_ENUMPROCEXA procedure, LCID locale, CALID calendar,
                                     CALTYPE calendarType)
{
    PFN_EnumCalendarInfoExA native;
    if (locale == EXNLS_LOCALE_INVARIANT)
        return InvariantEnumCalendarInfo(ShapeAnsiEx, (void *)procedure, calendar, calendarType);
    native = (PFN_EnumCalendarInfoExA)ExNlsNative(ExNlsNativeEnumCalendarInfoExA);
    return native ? native(procedure, locale, calendar, calendarType) : FALSE;
}
