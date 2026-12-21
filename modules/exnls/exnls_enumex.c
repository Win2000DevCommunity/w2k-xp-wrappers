/*===========================================================================
  exnls_enumex.c -- Windows Vista's EnumDateFormatsExEx, EnumTimeFormatsEx
                    and EnumCalendarInfoExEx.

  Windows Vista added a form of each locale enumeration that takes a locale
  name and hands the caller's lParam to the procedure with every value --
  so a program can enumerate without global state:

    EnumDateFormatsExEx(DATEFMT_ENUMPROCEXEX, name, flags, lParam)
        procedure(format, calendar ID, lParam);
    EnumTimeFormatsEx(TIMEFMT_ENUMPROCEX, name, flags, lParam)
        procedure(format, lParam);
    EnumCalendarInfoExEx(CALINFO_ENUMPROCEXEX, name, calendar, lpReserved,
                         calendar type, lParam)
        procedure(value, calendar ID, NULL, lParam).

  Windows Vista SP2's kernel32 (6.0.6002.18005, read with Microsoft's
  symbols) turns the name into its locale (GetNamedLocaleHashNode) and runs
  the worker its LCID forms run -- Internal_EnumDateFormats (77E43808),
  Internal_EnumTimeFormats (77E434E3), Internal_EnumCalendarInfo (77E43351)
  -- with the lParam passed along. Windows 2000's kernel32 has the same
  workers over its own locale data (its EnumDateFormatsExW, EnumTimeFormatsW
  and EnumCalendarInfoExW: the same checks, the same order of values, the
  same rule that only a procedure returning exactly TRUE goes on), only
  without the lParam. So this module checks a request as Vista does, turns
  the name into the LCID Vista gives it (exnls_names.c), and runs Windows
  2000's enumeration -- ExNls's LCID entry points, which also serve Windows
  XP's invariant locale, the name "" -- with a procedure of its own that
  calls the caller's with the lParam.

  The lParam travels in a per-thread chain: each enumeration in progress on
  a thread is a context on its caller's stack, linked to the one it
  interrupted (a procedure may enumerate again), the innermost published in
  a TLS slot ExNls takes the first time a program enumerates this way. The
  last error the caller's procedure sees, and the one the enumeration
  leaves, are not touched by the slot.

  Vista's checks:
    * an unknown name or no procedure: ERROR_INVALID_PARAMETER;
      EnumCalendarInfoExEx: a non-NULL lpReserved too, then a calendar the
      locale does not have (ENUM_ALL_CALENDARS: all of them);
    * EnumDateFormatsExEx: no flag or DATE_SHORTDATE, DATE_LONGDATE,
      DATE_YEARMONTH (LOCALE_USE_CP_ACP ignored), anything else
      ERROR_INVALID_FLAGS; EnumTimeFormatsEx: no flag but
      LOCALE_USE_CP_ACP; EnumCalendarInfoExEx: a calendar type 1..0x37
      (CAL_NOUSEROVERRIDE, CAL_USE_CP_ACP and CAL_RETURN_NUMBER ignored).

  The calendar types Vista added, CAL_SSHORTESTDAYNAME1..7 (0x31..0x37), are
  not in Windows 2000's worker: for them the locale's calendars are walked
  with Windows 2000's own enumeration (CAL_ICALINTVALUE: the same calendars,
  in the same order, with the same checks), and each calendar's shortest
  day name is Vista's (GetCalendarInfoW, exnls_namedex.c).
===========================================================================*/
#include "exnls_private.h"

__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                               LONG comparand);
__declspec(dllimport) DWORD  WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL   WINAPI TlsFree(DWORD);
__declspec(dllimport) LPVOID WINAPI TlsGetValue(DWORD);
__declspec(dllimport) BOOL   WINAPI TlsSetValue(DWORD, LPVOID);

/* The procedures Vista's forms call. */
typedef BOOL (CALLBACK *DATEFMT_ENUMPROCEXEX)(LPWSTR format, CALID calendar, LPARAM parameter);
typedef BOOL (CALLBACK *TIMEFMT_ENUMPROCEX)(LPWSTR format, LPARAM parameter);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCEXEX)(LPWSTR value, CALID calendar, LPWSTR reserved, LPARAM parameter);

#define ENUMEX_TLS_OUT_OF_INDEXES     0xFFFFFFFFUL
#define ENUMEX_ERROR_NOT_ENOUGH_MEMORY 8UL

/* Vista's flag rules (Internal_EnumDateFormats 77E43808, Internal_EnumTime-
   Formats 77E434E3, Internal_EnumCalendarInfo 77E43351). */
#define ENUMEX_DATE_SHORTDATE          0x00000001UL
#define ENUMEX_DATE_LONGDATE           0x00000002UL
#define ENUMEX_DATE_YEARMONTH          0x00000008UL
#define ENUMEX_CALENDAR_TYPE_MASK      0x1FFFFFFFUL   /* the type without its three flags   */
#define ENUMEX_LAST_WINDOWS2000_TYPE   0x30UL         /* CAL_ITWODIGITYEARMAX                */
#define ENUMEX_CAL_SSHORTESTDAYNAME1   0x31UL
#define ENUMEX_CAL_SSHORTESTDAYNAME7   0x37UL
#define ENUMEX_SHORTEST_NAME_UNITS     80             /* far longer than any Vista day name  */

/* One enumeration in progress on this thread. */
typedef struct _ENUMEX_CONTEXT {
    void                   *procedure;       /* the caller's procedure                       */
    LPARAM                  parameter;       /* its lParam                                   */
    LCID                    locale;          /* CAL_SSHORTESTDAYNAMEn: the locale ...        */
    CALTYPE                 shortestDayType; /* ... and the type asked for (0: not that)     */
    struct _ENUMEX_CONTEXT *interrupted;     /* the enumeration a procedure of it started in */
} ENUMEX_CONTEXT;

static DWORD volatile g_enumerationSlot = ENUMEX_TLS_OUT_OF_INDEXES;

/* The TLS slot of the chain, taken on first use (two threads racing: the
   first to publish keeps its slot, the other gives its own back). */
static DWORD EnumerationSlot(void)
{
    DWORD slot = g_enumerationSlot, taken;
    if (slot != ENUMEX_TLS_OUT_OF_INDEXES) return slot;
    taken = TlsAlloc();
    if (taken == ENUMEX_TLS_OUT_OF_INDEXES) return taken;
    slot = (DWORD)InterlockedCompareExchange((LONG volatile *)&g_enumerationSlot, (LONG)taken,
                                             (LONG)ENUMEX_TLS_OUT_OF_INDEXES);
    if (slot == ENUMEX_TLS_OUT_OF_INDEXES) return taken;
    TlsFree(taken);
    return slot;
}

/* Unloaded by FreeLibrary: give the slot back (exnls.c). */
void ExNlsEnumExProcessDetach(void)
{
    if (g_enumerationSlot != ENUMEX_TLS_OUT_OF_INDEXES) TlsFree(g_enumerationSlot);
    g_enumerationSlot = ENUMEX_TLS_OUT_OF_INDEXES;
}

/* The innermost enumeration of this thread; TlsGetValue's clearing of the
   last error undone. */
static ENUMEX_CONTEXT *CurrentEnumeration(void)
{
    DWORD savedError = GetLastError();
    ENUMEX_CONTEXT *context = (ENUMEX_CONTEXT *)TlsGetValue(g_enumerationSlot);
    SetLastError(savedError);
    return context;
}

/* Publish `context` as this thread's innermost enumeration. FALSE (with
   ERROR_NOT_ENOUGH_MEMORY) when the process has no TLS slot left. */
static BOOL BeginEnumeration(ENUMEX_CONTEXT *context)
{
    DWORD slot = EnumerationSlot(), savedError = GetLastError();
    if (slot == ENUMEX_TLS_OUT_OF_INDEXES) {
        SetLastError(ENUMEX_ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    context->interrupted = (ENUMEX_CONTEXT *)TlsGetValue(slot);
    if (!TlsSetValue(slot, context)) {
        SetLastError(ENUMEX_ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    SetLastError(savedError);
    return TRUE;
}

/* Put back the enumeration `context` interrupted; the last error the
   enumeration left is kept. */
static void EndEnumeration(const ENUMEX_CONTEXT *context)
{
    DWORD savedError = GetLastError();
    TlsSetValue(g_enumerationSlot, context->interrupted);
    SetLastError(savedError);
}

/*---------------------------------------------------------------------------
  The procedures Windows 2000's enumerations call: each hands the value to
  the caller's procedure with the lParam, and gives back its answer.
---------------------------------------------------------------------------*/
static BOOL CALLBACK DateFormatWithParameter(LPWSTR format, CALID calendar)
{
    ENUMEX_CONTEXT *context = CurrentEnumeration();
    return ((DATEFMT_ENUMPROCEXEX)context->procedure)(format, calendar, context->parameter);
}

static BOOL CALLBACK TimeFormatWithParameter(LPWSTR format)
{
    ENUMEX_CONTEXT *context = CurrentEnumeration();
    return ((TIMEFMT_ENUMPROCEX)context->procedure)(format, context->parameter);
}

static BOOL CALLBACK CalendarInfoWithParameter(LPWSTR value, CALID calendar)
{
    ENUMEX_CONTEXT *context = CurrentEnumeration();
    return ((CALINFO_ENUMPROCEXEX)context->procedure)(value, calendar, NULL, context->parameter);
}

/* CAL_SSHORTESTDAYNAMEn: called with each of the locale's calendars (its
   CAL_ICALINTVALUE); the caller's procedure gets that calendar's name. */
static BOOL CALLBACK ShortestDayNameWithParameter(LPWSTR calendarNumber, CALID calendar)
{
    ENUMEX_CONTEXT *context = CurrentEnumeration();
    WCHAR name[ENUMEX_SHORTEST_NAME_UNITS];
    (void)calendarNumber;
    if (ExNlsGetCalendarInfoW(context->locale, calendar, context->shortestDayType, name,
                              ENUMEX_SHORTEST_NAME_UNITS, NULL) == 0)
        return FALSE;                                   /* ends the enumeration, its error kept */
    return ((CALINFO_ENUMPROCEXEX)context->procedure)(name, calendar, NULL, context->parameter);
}

/*---------------------------------------------------------------------------
  The three functions.
---------------------------------------------------------------------------*/
BOOL WINAPI ExNlsEnumDateFormatsExEx(void *procedure, LPCWSTR localeName, DWORD flags, LPARAM parameter)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    DWORD format = flags & ~EXNLS_LOCALE_USE_CP_ACP;
    ENUMEX_CONTEXT context;
    BOOL result;

    if (locale == 0 || procedure == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (format > ENUMEX_DATE_SHORTDATE && format != ENUMEX_DATE_LONGDATE && format != ENUMEX_DATE_YEARMONTH) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return FALSE;
    }
    context.procedure = procedure;
    context.parameter = parameter;
    context.locale = locale;
    context.shortestDayType = 0;
    if (!BeginEnumeration(&context)) return FALSE;
    result = ExNlsEnumDateFormatsExW(DateFormatWithParameter, locale, flags);
    EndEnumeration(&context);
    return result;
}

BOOL WINAPI ExNlsEnumTimeFormatsEx(void *procedure, LPCWSTR localeName, DWORD flags, LPARAM parameter)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    ENUMEX_CONTEXT context;
    BOOL result;

    if (locale == 0 || procedure == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & ~EXNLS_LOCALE_USE_CP_ACP) { SetLastError(EXNLS_ERROR_INVALID_FLAGS); return FALSE; }
    context.procedure = procedure;
    context.parameter = parameter;
    context.locale = locale;
    context.shortestDayType = 0;
    if (!BeginEnumeration(&context)) return FALSE;
    result = ExNlsEnumTimeFormatsW(TimeFormatWithParameter, locale, flags);
    EndEnumeration(&context);
    return result;
}

BOOL WINAPI ExNlsEnumCalendarInfoExEx(void *procedure, LPCWSTR localeName, CALID calendar, LPCWSTR reserved,
                                      CALTYPE calendarType, LPARAM parameter)
{
    LCID locale = ExNlsLocaleFromName(localeName);
    DWORD baseType = calendarType & ENUMEX_CALENDAR_TYPE_MASK;
    ENUMEX_CONTEXT context;
    BOOL result;

    /* EnumCalendarInfoExEx (77E3F23E) refuses lpReserved before its worker
       looks at anything; the worker then the locale and the procedure. */
    if (reserved != NULL || locale == 0 || procedure == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    context.procedure = procedure;
    context.parameter = parameter;
    context.locale = locale;
    context.shortestDayType = 0;
    if (baseType >= ENUMEX_CAL_SSHORTESTDAYNAME1 && baseType <= ENUMEX_CAL_SSHORTESTDAYNAME7) {
        /* Vista's types: the calendars as Windows 2000 walks them (its
           checks of the calendar included), Vista's names. */
        context.shortestDayType = baseType;
        if (!BeginEnumeration(&context)) return FALSE;
        result = ExNlsEnumCalendarInfoExW(ShortestDayNameWithParameter, locale, calendar,
                                          EXNLS_CAL_ICALINTVALUE | (calendarType & EXNLS_CAL_NOUSEROVERRIDE));
        EndEnumeration(&context);
        return result;
    }
    /* Windows 2000's types (1..0x30) and every refusal -- a calendar the
       locale lacks (ERROR_INVALID_PARAMETER), a type 0 or past Vista's last
       (ERROR_INVALID_FLAGS) -- are Windows 2000's worker's, with Vista's
       codes and Vista's order (the calendar before the type). */
    if (!BeginEnumeration(&context)) return FALSE;
    result = ExNlsEnumCalendarInfoExW(CalendarInfoWithParameter, locale, calendar, calendarType);
    EndEnumeration(&context);
    return result;
}
