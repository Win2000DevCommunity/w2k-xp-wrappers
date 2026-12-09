/*===========================================================================
  exnls_formats.c -- GetNumberFormat, GetCurrencyFormat, GetDateFormat and
                     GetTimeFormat (W and A) for Windows XP's invariant locale.

  For the invariant locale Windows XP formats with the locale's own formats
  (two decimals, groups of three, "." and ",", the generic currency sign
  U+00A4; dates "MM/dd/yyyy", "dddd, dd MMMM yyyy", "yyyy MMMM"; time
  "HH:mm:ss") and its English names (Monday, January, AM/PM; no era name).
  Those names and the meaning of every picture element are exactly English
  (United States)'s: recorded on XP SP3, any explicit format gives the same
  text for LOCALE_INVARIANT and for 0x0409 ("dddd, dd MMMM yyyy gg" is
  "Saturday, 07 March 2009 " for both).

  So an invariant-locale request is checked against Windows XP's rules for
  its flags, given the invariant locale's format when the caller gave none,
  and formatted by the genuine Windows 2000 routine as an English request
  with that explicit format. Windows XP's flag rules, as recorded:
    * numbers / currency: only LOCALE_NOUSEROVERRIDE and LOCALE_USE_CP_ACP,
      and LOCALE_NOUSEROVERRIDE not with an explicit format;
    * dates: LOCALE_NOUSEROVERRIDE, DATE_SHORTDATE, DATE_LONGDATE,
      DATE_YEARMONTH (at most one of the three), DATE_USE_ALT_CALENDAR,
      DATE_LTRREADING or DATE_RTLREADING (not both), LOCALE_USE_CP_ACP; with
      an explicit format none of the first four;
    * times: LOCALE_NOUSEROVERRIDE (not with an explicit format) and the
      four TIME_* flags, LOCALE_USE_CP_ACP;
  anything else is ERROR_INVALID_FLAGS. DATE_USE_ALT_CALENDAR selects the
  locale's alternate calendar, and the invariant locale has none
  (LOCALE_IOPTIONALCALENDAR 0): Windows XP formats with the Gregorian
  calendar, so the flag is dropped.

  The ANSI forms work as Windows XP's do: the value and format strings are
  converted with the locale's code page, 1252 (CP_ACP with
  LOCALE_USE_CP_ACP), the wide form formats, and the result is converted
  back into the caller's buffer (size 0 asks for the size in bytes).
===========================================================================*/
#include "exnls_private.h"

typedef int (WINAPI *PFN_GetNumberFormatW)(LCID, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int);
typedef int (WINAPI *PFN_GetNumberFormatA)(LCID, DWORD, LPCSTR, const NUMBERFMTA *, LPSTR, int);
typedef int (WINAPI *PFN_GetCurrencyFormatW)(LCID, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int);
typedef int (WINAPI *PFN_GetCurrencyFormatA)(LCID, DWORD, LPCSTR, const CURRENCYFMTA *, LPSTR, int);
typedef int (WINAPI *PFN_GetDateFormatW)(LCID, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
typedef int (WINAPI *PFN_GetDateFormatA)(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int);
typedef int (WINAPI *PFN_GetTimeFormatW)(LCID, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
typedef int (WINAPI *PFN_GetTimeFormatA)(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int);

#define NUMBER_FLAGS  (EXNLS_LOCALE_NOUSEROVERRIDE | EXNLS_LOCALE_USE_CP_ACP)
#define DATE_PICKS    (EXNLS_DATE_SHORTDATE | EXNLS_DATE_LONGDATE | EXNLS_DATE_YEARMONTH)
#define DATE_READING  (EXNLS_DATE_LTRREADING | EXNLS_DATE_RTLREADING)
#define DATE_FLAGS    (EXNLS_LOCALE_NOUSEROVERRIDE | DATE_PICKS | EXNLS_DATE_USE_ALT_CALENDAR | DATE_READING | \
                       EXNLS_LOCALE_USE_CP_ACP)
#define TIME_SHAPES   (EXNLS_TIME_NOMINUTESORSECONDS | EXNLS_TIME_NOSECONDS | EXNLS_TIME_NOTIMEMARKER | \
                       EXNLS_TIME_FORCE24HOURFORMAT)
#define TIME_FLAGS    (EXNLS_LOCALE_NOUSEROVERRIDE | TIME_SHAPES | EXNLS_LOCALE_USE_CP_ACP)

/* A wide result held for conversion to ANSI. */
#define WIDE_RESULT_STACK_UNITS 256

static int FailWith(DWORD error) { SetLastError(error); return 0; }

/*---------------------------------------------------------------------------
  The wide invariant formatters (flags checked, then the genuine routine).
---------------------------------------------------------------------------*/
static int InvariantNumberW(DWORD flags, LPCWSTR value, const NUMBERFMTW *format, LPWSTR out, int size)
{
    PFN_GetNumberFormatW native;
    if ((flags & ~NUMBER_FLAGS) != 0 || (format != NULL && (flags & EXNLS_LOCALE_NOUSEROVERRIDE)))
        return FailWith(EXNLS_ERROR_INVALID_FLAGS);
    native = (PFN_GetNumberFormatW)ExNlsNative(ExNlsNativeGetNumberFormatW);
    if (native == NULL) return 0;
    return native(EXNLS_LOCALE_DEFAULT_SORT, 0, value, format ? format : &g_exNlsInvariantNumberFormat, out, size);
}

static int InvariantCurrencyW(DWORD flags, LPCWSTR value, const CURRENCYFMTW *format, LPWSTR out, int size)
{
    PFN_GetCurrencyFormatW native;
    if ((flags & ~NUMBER_FLAGS) != 0 || (format != NULL && (flags & EXNLS_LOCALE_NOUSEROVERRIDE)))
        return FailWith(EXNLS_ERROR_INVALID_FLAGS);
    native = (PFN_GetCurrencyFormatW)ExNlsNative(ExNlsNativeGetCurrencyFormatW);
    if (native == NULL) return 0;
    return native(EXNLS_LOCALE_DEFAULT_SORT, 0, value, format ? format : &g_exNlsInvariantCurrencyFormat, out, size);
}

static int InvariantDateW(DWORD flags, const SYSTEMTIME *date, LPCWSTR format, LPWSTR out, int size)
{
    PFN_GetDateFormatW native;
    DWORD picks = flags & DATE_PICKS;
    if ((flags & ~DATE_FLAGS) != 0 ||
        (picks & (picks - 1)) != 0 ||                                   /* more than one format chosen */
        (flags & DATE_READING) == DATE_READING ||                       /* both reading orders         */
        (format != NULL && (flags & (DATE_PICKS | EXNLS_LOCALE_NOUSEROVERRIDE))))
        return FailWith(EXNLS_ERROR_INVALID_FLAGS);
    if (format == NULL)
        format = (flags & EXNLS_DATE_LONGDATE)  ? g_exNlsInvariantLongDate
               : (flags & EXNLS_DATE_YEARMONTH) ? g_exNlsInvariantYearMonth
               :                                  g_exNlsInvariantShortDate;
    native = (PFN_GetDateFormatW)ExNlsNative(ExNlsNativeGetDateFormatW);
    if (native == NULL) return 0;
    return native(EXNLS_LOCALE_DEFAULT_SORT, flags & DATE_READING, date, format, out, size);
}

static int InvariantTimeW(DWORD flags, const SYSTEMTIME *time, LPCWSTR format, LPWSTR out, int size)
{
    PFN_GetTimeFormatW native;
    if ((flags & ~TIME_FLAGS) != 0 || (format != NULL && (flags & EXNLS_LOCALE_NOUSEROVERRIDE)))
        return FailWith(EXNLS_ERROR_INVALID_FLAGS);
    native = (PFN_GetTimeFormatW)ExNlsNative(ExNlsNativeGetTimeFormatW);
    if (native == NULL) return 0;
    return native(EXNLS_LOCALE_DEFAULT_SORT, flags & TIME_SHAPES, time, format ? format : g_exNlsInvariantTimeFormat,
                  out, size);
}

/*---------------------------------------------------------------------------
  The ANSI forms: one request formatted wide, then converted.
---------------------------------------------------------------------------*/
typedef enum _WIDE_FORMATTER { FormatNumber, FormatCurrency, FormatDate, FormatTime } WIDE_FORMATTER;

typedef struct _WIDE_REQUEST {
    WIDE_FORMATTER      formatter;
    DWORD               flags;
    LPCWSTR             value;          /* number / currency          */
    const NUMBERFMTW   *numberFormat;
    const CURRENCYFMTW *currencyFormat;
    const SYSTEMTIME   *when;           /* date / time                */
    LPCWSTR             pictureFormat;
} WIDE_REQUEST;

static int RunWide(const WIDE_REQUEST *request, LPWSTR out, int size)
{
    switch (request->formatter) {
    case FormatNumber:   return InvariantNumberW(request->flags, request->value, request->numberFormat, out, size);
    case FormatCurrency: return InvariantCurrencyW(request->flags, request->value, request->currencyFormat, out, size);
    case FormatDate:     return InvariantDateW(request->flags, request->when, request->pictureFormat, out, size);
    default:             return InvariantTimeW(request->flags, request->when, request->pictureFormat, out, size);
    }
}

/* Format request wide and return it converted with codePage, with the
   locale functions' buffer contract (size 0 asks for the size in bytes). */
static int RunWideIntoAnsi(const WIDE_REQUEST *request, UINT codePage, LPSTR out, int size)
{
    WCHAR stackResult[WIDE_RESULT_STACK_UNITS];
    LPWSTR wide = stackResult;
    int units, result;

    if (size < 0 || (out == NULL && size != 0)) return FailWith(ERROR_INVALID_PARAMETER);
    units = RunWide(request, wide, WIDE_RESULT_STACK_UNITS);
    if (units == 0) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return 0;
        units = RunWide(request, NULL, 0);                     /* a long result: measure, then allocate */
        if (units == 0) return 0;
        wide = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)units * sizeof(WCHAR));
        if (wide == NULL) return FailWith(EXNLS_ERROR_NOT_ENOUGH_MEMORY);
        units = RunWide(request, wide, units);
        if (units == 0) { DWORD error = GetLastError(); ExNlsFree(wide); return FailWith(error); }
    }
    result = WideCharToMultiByte(codePage, 0, wide, units, out, size, NULL, NULL);
    if (wide != stackResult) { DWORD error = GetLastError(); ExNlsFree(wide); SetLastError(error); }
    return result;
}

/*---------------------------------------------------------------------------
  Exports.
---------------------------------------------------------------------------*/
int WINAPI ExNlsGetNumberFormatW(LCID locale, DWORD flags, LPCWSTR value, const NUMBERFMTW *format,
                                 LPWSTR out, int size)
{
    PFN_GetNumberFormatW native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantNumberW(flags, value, format, out, size);
    native = (PFN_GetNumberFormatW)ExNlsNative(ExNlsNativeGetNumberFormatW);
    return native ? native(locale, flags, value, format, out, size) : 0;
}

int WINAPI ExNlsGetCurrencyFormatW(LCID locale, DWORD flags, LPCWSTR value, const CURRENCYFMTW *format,
                                   LPWSTR out, int size)
{
    PFN_GetCurrencyFormatW native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantCurrencyW(flags, value, format, out, size);
    native = (PFN_GetCurrencyFormatW)ExNlsNative(ExNlsNativeGetCurrencyFormatW);
    return native ? native(locale, flags, value, format, out, size) : 0;
}

int WINAPI ExNlsGetDateFormatW(LCID locale, DWORD flags, const SYSTEMTIME *date, LPCWSTR format,
                               LPWSTR out, int size)
{
    PFN_GetDateFormatW native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantDateW(flags, date, format, out, size);
    native = (PFN_GetDateFormatW)ExNlsNative(ExNlsNativeGetDateFormatW);
    return native ? native(locale, flags, date, format, out, size) : 0;
}

int WINAPI ExNlsGetTimeFormatW(LCID locale, DWORD flags, const SYSTEMTIME *time, LPCWSTR format,
                               LPWSTR out, int size)
{
    PFN_GetTimeFormatW native;
    if (locale == EXNLS_LOCALE_INVARIANT) return InvariantTimeW(flags, time, format, out, size);
    native = (PFN_GetTimeFormatW)ExNlsNative(ExNlsNativeGetTimeFormatW);
    return native ? native(locale, flags, time, format, out, size) : 0;
}

int WINAPI ExNlsGetNumberFormatA(LCID locale, DWORD flags, LPCSTR value, const NUMBERFMTA *format,
                                 LPSTR out, int size)
{
    PFN_GetNumberFormatA native;
    WIDE_REQUEST request = { FormatNumber, 0, NULL, NULL, NULL, NULL, NULL };
    NUMBERFMTW wideFormat;
    LPWSTR wideValue, decimalSeparator = NULL, thousandSeparator = NULL;
    UINT codePage = ExNlsAnsiCodePage(flags);
    int result = 0;

    if (locale != EXNLS_LOCALE_INVARIANT) {
        native = (PFN_GetNumberFormatA)ExNlsNative(ExNlsNativeGetNumberFormatA);
        return native ? native(locale, flags, value, format, out, size) : 0;
    }
    wideValue = ExNlsAnsiToWide(value, codePage);
    if (wideValue == NULL) return 0;
    request.flags = flags;
    request.value = wideValue;
    if (format != NULL) {
        decimalSeparator  = ExNlsAnsiToWide(format->lpDecimalSep, codePage);
        thousandSeparator = ExNlsAnsiToWide(format->lpThousandSep, codePage);
        if (decimalSeparator == NULL || thousandSeparator == NULL) goto done;
        wideFormat.NumDigits     = format->NumDigits;
        wideFormat.LeadingZero   = format->LeadingZero;
        wideFormat.Grouping      = format->Grouping;
        wideFormat.lpDecimalSep  = decimalSeparator;
        wideFormat.lpThousandSep = thousandSeparator;
        wideFormat.NegativeOrder = format->NegativeOrder;
        request.numberFormat = &wideFormat;
    }
    result = RunWideIntoAnsi(&request, codePage, out, size);
done:
    { DWORD error = GetLastError();
      ExNlsFree(wideValue); ExNlsFree(decimalSeparator); ExNlsFree(thousandSeparator);
      SetLastError(error); }
    return result;
}

int WINAPI ExNlsGetCurrencyFormatA(LCID locale, DWORD flags, LPCSTR value, const CURRENCYFMTA *format,
                                   LPSTR out, int size)
{
    PFN_GetCurrencyFormatA native;
    WIDE_REQUEST request = { FormatCurrency, 0, NULL, NULL, NULL, NULL, NULL };
    CURRENCYFMTW wideFormat;
    LPWSTR wideValue, decimalSeparator = NULL, thousandSeparator = NULL, currencySymbol = NULL;
    UINT codePage = ExNlsAnsiCodePage(flags);
    int result = 0;

    if (locale != EXNLS_LOCALE_INVARIANT) {
        native = (PFN_GetCurrencyFormatA)ExNlsNative(ExNlsNativeGetCurrencyFormatA);
        return native ? native(locale, flags, value, format, out, size) : 0;
    }
    wideValue = ExNlsAnsiToWide(value, codePage);
    if (wideValue == NULL) return 0;
    request.flags = flags;
    request.value = wideValue;
    if (format != NULL) {
        decimalSeparator  = ExNlsAnsiToWide(format->lpDecimalSep, codePage);
        thousandSeparator = ExNlsAnsiToWide(format->lpThousandSep, codePage);
        currencySymbol    = ExNlsAnsiToWide(format->lpCurrencySymbol, codePage);
        if (decimalSeparator == NULL || thousandSeparator == NULL || currencySymbol == NULL) goto done;
        wideFormat.NumDigits        = format->NumDigits;
        wideFormat.LeadingZero      = format->LeadingZero;
        wideFormat.Grouping         = format->Grouping;
        wideFormat.lpDecimalSep     = decimalSeparator;
        wideFormat.lpThousandSep    = thousandSeparator;
        wideFormat.NegativeOrder    = format->NegativeOrder;
        wideFormat.PositiveOrder    = format->PositiveOrder;
        wideFormat.lpCurrencySymbol = currencySymbol;
        request.currencyFormat = &wideFormat;
    }
    result = RunWideIntoAnsi(&request, codePage, out, size);
done:
    { DWORD error = GetLastError();
      ExNlsFree(wideValue); ExNlsFree(decimalSeparator); ExNlsFree(thousandSeparator); ExNlsFree(currencySymbol);
      SetLastError(error); }
    return result;
}

/* The date and time ANSI forms share this: a NULL date/time means "now",
   taken once so that a measuring call and the formatting call agree. */
static int DateOrTimeA(WIDE_FORMATTER formatter, DWORD flags, const SYSTEMTIME *when, LPCSTR format,
                       LPSTR out, int size)
{
    WIDE_REQUEST request = { FormatDate, 0, NULL, NULL, NULL, NULL, NULL };
    SYSTEMTIME now;
    LPWSTR wideFormat = NULL;
    UINT codePage = ExNlsAnsiCodePage(flags);
    int result;

    if (format != NULL) {
        wideFormat = ExNlsAnsiToWide(format, codePage);
        if (wideFormat == NULL) return 0;
    }
    if (when == NULL) { GetLocalTime(&now); when = &now; }
    request.formatter = formatter;
    request.flags = flags;
    request.when = when;
    request.pictureFormat = wideFormat;
    result = RunWideIntoAnsi(&request, codePage, out, size);
    { DWORD error = GetLastError(); ExNlsFree(wideFormat); SetLastError(error); }
    return result;
}

int WINAPI ExNlsGetDateFormatA(LCID locale, DWORD flags, const SYSTEMTIME *date, LPCSTR format, LPSTR out, int size)
{
    PFN_GetDateFormatA native;
    if (locale == EXNLS_LOCALE_INVARIANT) return DateOrTimeA(FormatDate, flags, date, format, out, size);
    native = (PFN_GetDateFormatA)ExNlsNative(ExNlsNativeGetDateFormatA);
    return native ? native(locale, flags, date, format, out, size) : 0;
}

int WINAPI ExNlsGetTimeFormatA(LCID locale, DWORD flags, const SYSTEMTIME *time, LPCSTR format, LPSTR out, int size)
{
    PFN_GetTimeFormatA native;
    if (locale == EXNLS_LOCALE_INVARIANT) return DateOrTimeA(FormatTime, flags, time, format, out, size);
    native = (PFN_GetTimeFormatA)ExNlsNative(ExNlsNativeGetTimeFormatA);
    return native ? native(locale, flags, time, format, out, size) : 0;
}
