/*===========================================================================
  exnls_invariant_data.c -- the data of Windows XP's invariant locale
                            (LOCALE_INVARIANT, LCID 0x007F).

  Every value below is what Windows XP Professional SP3 (kernel32
  5.1.2600.5512) returns for the invariant locale, recorded on Windows XP
  with test/nlsinvarianttest.c in its dump mode (the complete record is
  test/nlsinvariant_xp.h, which the same program checks this module
  against). The invariant locale is the same on every language edition of
  Windows XP: its data never depends on the user, the machine or the UI
  language, which is what programs use it for.

  The table holds, per locale type, the string GetLocaleInfoW returns and,
  for the types LOCALE_RETURN_NUMBER accepts, the number it returns (note
  LOCALE_ILANGUAGE and LOCALE_IDEFAULTLANGUAGE, whose strings are
  hexadecimal: "007f" is 127, "0409" is 1033).
===========================================================================*/
#include "exnls_private.h"

/* The locale types (winnls.h). */
#define LOCALE_ILANGUAGE              0x0001
#define LOCALE_SLANGUAGE              0x0002
#define LOCALE_SABBREVLANGNAME        0x0003
#define LOCALE_SNATIVELANGNAME        0x0004
#define LOCALE_ICOUNTRY               0x0005
#define LOCALE_SCOUNTRY               0x0006
#define LOCALE_SABBREVCTRYNAME        0x0007
#define LOCALE_SNATIVECTRYNAME        0x0008
#define LOCALE_IDEFAULTLANGUAGE       0x0009
#define LOCALE_IDEFAULTCOUNTRY        0x000A
#define LOCALE_IDEFAULTCODEPAGE       0x000B
#define LOCALE_SLIST                  0x000C
#define LOCALE_IMEASURE               0x000D
#define LOCALE_SDECIMAL               0x000E
#define LOCALE_STHOUSAND              0x000F
#define LOCALE_SGROUPING              0x0010
#define LOCALE_IDIGITS                0x0011
#define LOCALE_ILZERO                 0x0012
#define LOCALE_SNATIVEDIGITS          0x0013
#define LOCALE_SCURRENCY              0x0014
#define LOCALE_SINTLSYMBOL            0x0015
#define LOCALE_SMONDECIMALSEP         0x0016
#define LOCALE_SMONTHOUSANDSEP        0x0017
#define LOCALE_SMONGROUPING           0x0018
#define LOCALE_ICURRDIGITS            0x0019
#define LOCALE_IINTLCURRDIGITS        0x001A
#define LOCALE_ICURRENCY              0x001B
#define LOCALE_INEGCURR               0x001C
#define LOCALE_SDATE                  0x001D
#define LOCALE_STIME                  0x001E
#define LOCALE_SSHORTDATE             0x001F
#define LOCALE_SLONGDATE              0x0020
#define LOCALE_IDATE                  0x0021
#define LOCALE_ILDATE                 0x0022
#define LOCALE_ITIME                  0x0023
#define LOCALE_ICENTURY               0x0024
#define LOCALE_ITLZERO                0x0025
#define LOCALE_IDAYLZERO              0x0026
#define LOCALE_IMONLZERO              0x0027
#define LOCALE_S1159                  0x0028
#define LOCALE_S2359                  0x0029
#define LOCALE_SDAYNAME1              0x002A   /* ..LOCALE_SDAYNAME7        0x0030 */
#define LOCALE_SABBREVDAYNAME1        0x0031   /* ..LOCALE_SABBREVDAYNAME7  0x0037 */
#define LOCALE_SMONTHNAME1            0x0038   /* ..LOCALE_SMONTHNAME12     0x0043 */
#define LOCALE_SABBREVMONTHNAME1      0x0044   /* ..LOCALE_SABBREVMONTHNAME12 0x004F */
#define LOCALE_SPOSITIVESIGN          0x0050
#define LOCALE_SNEGATIVESIGN          0x0051
#define LOCALE_IPOSSIGNPOSN           0x0052
#define LOCALE_INEGSIGNPOSN           0x0053
#define LOCALE_IPOSSYMPRECEDES        0x0054
#define LOCALE_IPOSSEPBYSPACE         0x0055
#define LOCALE_INEGSYMPRECEDES        0x0056
#define LOCALE_INEGSEPBYSPACE         0x0057
#define LOCALE_SISO639LANGNAME        0x0059
#define LOCALE_SISO3166CTRYNAME       0x005A
#define LOCALE_IGEOID                 0x005B
#define LOCALE_SENGLANGUAGE           0x1001
#define LOCALE_SENGCOUNTRY            0x1002
#define LOCALE_STIMEFORMAT            0x1003
#define LOCALE_IDEFAULTANSICODEPAGE   0x1004
#define LOCALE_ITIMEMARKPOSN          0x1005
#define LOCALE_SYEARMONTH             0x1006
#define LOCALE_SENGCURRNAME           0x1007
#define LOCALE_SNATIVECURRNAME        0x1008
#define LOCALE_ICALENDARTYPE          0x1009
#define LOCALE_IPAPERSIZE             0x100A
#define LOCALE_IOPTIONALCALENDAR      0x100B
#define LOCALE_IFIRSTDAYOFWEEK        0x100C
#define LOCALE_IFIRSTWEEKOFYEAR       0x100D
#define LOCALE_SMONTHNAME13           0x100E
#define LOCALE_SABBREVMONTHNAME13     0x100F
#define LOCALE_INEGNUMBER             0x1010
#define LOCALE_IDEFAULTMACCODEPAGE    0x1011
#define LOCALE_IDEFAULTEBCDICCODEPAGE 0x1012
#define LOCALE_SSORTNAME              0x1013
#define LOCALE_IDIGITSUBSTITUTION     0x1014

#define TEXT_ONLY        FALSE, 0
#define NUMBER(value)    TRUE, (value)

/* The names the locale and its Gregorian calendar share. */
static const WCHAR kMonday[] = L"Monday",   kTuesday[] = L"Tuesday",   kWednesday[] = L"Wednesday";
static const WCHAR kThursday[] = L"Thursday", kFriday[] = L"Friday",   kSaturday[] = L"Saturday";
static const WCHAR kSunday[] = L"Sunday";
static const WCHAR kMon[] = L"Mon", kTue[] = L"Tue", kWed[] = L"Wed", kThu[] = L"Thu", kFri[] = L"Fri";
static const WCHAR kSat[] = L"Sat", kSun[] = L"Sun";
static const WCHAR kJanuary[] = L"January", kFebruary[] = L"February", kMarch[] = L"March";
static const WCHAR kApril[] = L"April",     kMay[] = L"May",           kJune[] = L"June";
static const WCHAR kJuly[] = L"July",       kAugust[] = L"August",     kSeptember[] = L"September";
static const WCHAR kOctober[] = L"October", kNovember[] = L"November", kDecember[] = L"December";
static const WCHAR kJan[] = L"Jan", kFeb[] = L"Feb", kMar[] = L"Mar", kApr[] = L"Apr", kMayShort[] = L"May";
static const WCHAR kJun[] = L"Jun", kJul[] = L"Jul", kAug[] = L"Aug", kSep[] = L"Sep", kOct[] = L"Oct";
static const WCHAR kNov[] = L"Nov", kDec[] = L"Dec";
static const WCHAR kEmpty[] = L"";

const WCHAR g_exNlsInvariantShortDate[]  = L"MM/dd/yyyy";
const WCHAR g_exNlsInvariantLongDate[]   = L"dddd, dd MMMM yyyy";
const WCHAR g_exNlsInvariantYearMonth[]  = L"yyyy MMMM";
const WCHAR g_exNlsInvariantTimeFormat[] = L"HH:mm:ss";

/* GetLocaleInfoW(LOCALE_INVARIANT, type) on Windows XP SP3, by type. */
static const EXNLS_ITEM g_localeItems[] = {
    { LOCALE_ILANGUAGE,              L"007f",                                   NUMBER(127) },
    { LOCALE_SLANGUAGE,              L"Invariant Language (Invariant Country)", TEXT_ONLY },
    { LOCALE_SABBREVLANGNAME,        L"IVL",                                    TEXT_ONLY },
    { LOCALE_SNATIVELANGNAME,        L"Invariant Language",                     TEXT_ONLY },
    { LOCALE_ICOUNTRY,               L"1",                                      NUMBER(1) },
    { LOCALE_SCOUNTRY,               L"Invariant Country",                      TEXT_ONLY },
    { LOCALE_SABBREVCTRYNAME,        L"IVC",                                    TEXT_ONLY },
    { LOCALE_SNATIVECTRYNAME,        L"Invariant Country",                      TEXT_ONLY },
    { LOCALE_IDEFAULTLANGUAGE,       L"0409",                                   NUMBER(1033) },
    { LOCALE_IDEFAULTCOUNTRY,        L"1",                                      NUMBER(1) },
    { LOCALE_IDEFAULTCODEPAGE,       L"437",                                    NUMBER(437) },
    { LOCALE_SLIST,                  L",",                                      TEXT_ONLY },
    { LOCALE_IMEASURE,               L"0",                                      NUMBER(0) },
    { LOCALE_SDECIMAL,               L".",                                      TEXT_ONLY },
    { LOCALE_STHOUSAND,              L",",                                      TEXT_ONLY },
    { LOCALE_SGROUPING,              L"3;0",                                    TEXT_ONLY },
    { LOCALE_IDIGITS,                L"2",                                      NUMBER(2) },
    { LOCALE_ILZERO,                 L"1",                                      NUMBER(1) },
    { LOCALE_SNATIVEDIGITS,          L"0123456789",                             TEXT_ONLY },
    { LOCALE_SCURRENCY,              L"\x00A4",   /* the generic sign, U+00A4 */ TEXT_ONLY },
    { LOCALE_SINTLSYMBOL,            L"XDR",                                    TEXT_ONLY },
    { LOCALE_SMONDECIMALSEP,         L".",                                      TEXT_ONLY },
    { LOCALE_SMONTHOUSANDSEP,        L",",                                      TEXT_ONLY },
    { LOCALE_SMONGROUPING,           L"3;0",                                    TEXT_ONLY },
    { LOCALE_ICURRDIGITS,            L"2",                                      NUMBER(2) },
    { LOCALE_IINTLCURRDIGITS,        L"2",                                      NUMBER(2) },
    { LOCALE_ICURRENCY,              L"0",                                      NUMBER(0) },
    { LOCALE_INEGCURR,               L"0",                                      NUMBER(0) },
    { LOCALE_SDATE,                  L"/",                                      TEXT_ONLY },
    { LOCALE_STIME,                  L":",                                      TEXT_ONLY },
    { LOCALE_SSHORTDATE,             g_exNlsInvariantShortDate,                 TEXT_ONLY },
    { LOCALE_SLONGDATE,              g_exNlsInvariantLongDate,                  TEXT_ONLY },
    { LOCALE_IDATE,                  L"0",                                      NUMBER(0) },
    { LOCALE_ILDATE,                 L"1",                                      NUMBER(1) },
    { LOCALE_ITIME,                  L"1",                                      NUMBER(1) },
    { LOCALE_ICENTURY,               L"1",                                      NUMBER(1) },
    { LOCALE_ITLZERO,                L"1",                                      NUMBER(1) },
    { LOCALE_IDAYLZERO,              L"1",                                      NUMBER(1) },
    { LOCALE_IMONLZERO,              L"1",                                      NUMBER(1) },
    { LOCALE_S1159,                  L"AM",                                     TEXT_ONLY },
    { LOCALE_S2359,                  L"PM",                                     TEXT_ONLY },
    { LOCALE_SDAYNAME1 + 0,          kMonday,                                   TEXT_ONLY },
    { LOCALE_SDAYNAME1 + 1,          kTuesday,                                  TEXT_ONLY },
    { LOCALE_SDAYNAME1 + 2,          kWednesday,                                TEXT_ONLY },
    { LOCALE_SDAYNAME1 + 3,          kThursday,                                 TEXT_ONLY },
    { LOCALE_SDAYNAME1 + 4,          kFriday,                                   TEXT_ONLY },
    { LOCALE_SDAYNAME1 + 5,          kSaturday,                                 TEXT_ONLY },
    { LOCALE_SDAYNAME1 + 6,          kSunday,                                   TEXT_ONLY },
    { LOCALE_SABBREVDAYNAME1 + 0,    kMon,                                      TEXT_ONLY },
    { LOCALE_SABBREVDAYNAME1 + 1,    kTue,                                      TEXT_ONLY },
    { LOCALE_SABBREVDAYNAME1 + 2,    kWed,                                      TEXT_ONLY },
    { LOCALE_SABBREVDAYNAME1 + 3,    kThu,                                      TEXT_ONLY },
    { LOCALE_SABBREVDAYNAME1 + 4,    kFri,                                      TEXT_ONLY },
    { LOCALE_SABBREVDAYNAME1 + 5,    kSat,                                      TEXT_ONLY },
    { LOCALE_SABBREVDAYNAME1 + 6,    kSun,                                      TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 0,        kJanuary,                                  TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 1,        kFebruary,                                 TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 2,        kMarch,                                    TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 3,        kApril,                                    TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 4,        kMay,                                      TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 5,        kJune,                                     TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 6,        kJuly,                                     TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 7,        kAugust,                                   TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 8,        kSeptember,                                TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 9,        kOctober,                                  TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 10,       kNovember,                                 TEXT_ONLY },
    { LOCALE_SMONTHNAME1 + 11,       kDecember,                                 TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 0,  kJan,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 1,  kFeb,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 2,  kMar,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 3,  kApr,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 4,  kMayShort,                                 TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 5,  kJun,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 6,  kJul,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 7,  kAug,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 8,  kSep,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 9,  kOct,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 10, kNov,                                      TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME1 + 11, kDec,                                      TEXT_ONLY },
    { LOCALE_SPOSITIVESIGN,          L"+",                                      TEXT_ONLY },
    { LOCALE_SNEGATIVESIGN,          L"-",                                      TEXT_ONLY },
    { LOCALE_IPOSSIGNPOSN,           L"3",                                      NUMBER(3) },
    { LOCALE_INEGSIGNPOSN,           L"0",                                      NUMBER(0) },
    { LOCALE_IPOSSYMPRECEDES,        L"1",                                      NUMBER(1) },
    { LOCALE_IPOSSEPBYSPACE,         L"0",                                      NUMBER(0) },
    { LOCALE_INEGSYMPRECEDES,        L"1",                                      NUMBER(1) },
    { LOCALE_INEGSEPBYSPACE,         L"0",                                      NUMBER(0) },
    { LOCALE_SISO639LANGNAME,        L"iv",                                     TEXT_ONLY },
    { LOCALE_SISO3166CTRYNAME,       L"IV",                                     TEXT_ONLY },
    { LOCALE_IGEOID,                 L"244",                                    NUMBER(244) },
    { LOCALE_SENGLANGUAGE,           L"Invariant Language",                     TEXT_ONLY },
    { LOCALE_SENGCOUNTRY,            L"Invariant Country",                      TEXT_ONLY },
    { LOCALE_STIMEFORMAT,            g_exNlsInvariantTimeFormat,                TEXT_ONLY },
    { LOCALE_IDEFAULTANSICODEPAGE,   L"1252",                                   NUMBER(1252) },
    { LOCALE_ITIMEMARKPOSN,          L"0",                                      NUMBER(0) },
    { LOCALE_SYEARMONTH,             g_exNlsInvariantYearMonth,                 TEXT_ONLY },
    { LOCALE_SENGCURRNAME,           L"International Monetary Fund",            TEXT_ONLY },
    { LOCALE_SNATIVECURRNAME,        L"International Monetary Fund",            TEXT_ONLY },
    { LOCALE_ICALENDARTYPE,          L"1",                                      NUMBER(1) },
    { LOCALE_IPAPERSIZE,             L"9",                                      NUMBER(9) },
    { LOCALE_IOPTIONALCALENDAR,      L"0",                                      NUMBER(0) },
    { LOCALE_IFIRSTDAYOFWEEK,        L"6",                                      NUMBER(6) },
    { LOCALE_IFIRSTWEEKOFYEAR,       L"0",                                      NUMBER(0) },
    { LOCALE_SMONTHNAME13,           kEmpty,                                    TEXT_ONLY },
    { LOCALE_SABBREVMONTHNAME13,     kEmpty,                                    TEXT_ONLY },
    { LOCALE_INEGNUMBER,             L"1",                                      NUMBER(1) },
    { LOCALE_IDEFAULTMACCODEPAGE,    L"10000",                                  NUMBER(10000) },
    { LOCALE_IDEFAULTEBCDICCODEPAGE, L"037",                                    NUMBER(37) },
    { LOCALE_SSORTNAME,              L"Default",                                TEXT_ONLY },
    { LOCALE_IDIGITSUBSTITUTION,     L"1",                                      NUMBER(1) },
};

/* LOCALE_FONTSIGNATURE: the LOCALESIGNATURE structure as 16 WCHARs --
   lsUsb {0x800000AF, 0x000038CB, 0, 0}, lsCsbDefault {0x00000001, 0x80000000},
   lsCsbSupported {0x003F01FF, 0xFFFF8000} (the same as English's). */
const WCHAR g_exNlsInvariantFontSignature[EXNLS_FONTSIGNATURE_UNITS] = {
    0x00AF, 0x8000, 0x38CB, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0001, 0x0000, 0x0000, 0x8000, 0x01FF, 0x003F, 0x8000, 0xFFFF,
};

/* GetCalendarInfoW(LOCALE_INVARIANT, CAL_GREGORIAN, type) on Windows XP SP3. */
static const EXNLS_ITEM g_calendarItems[] = {
    { 0x01, L"1",                      NUMBER(1) },   /* CAL_ICALINTVALUE      */
    { 0x02, L"Gregorian Calendar",     TEXT_ONLY },   /* CAL_SCALNAME          */
    { 0x03, L"0",                      NUMBER(0) },   /* CAL_IYEAROFFSETRANGE  */
    { 0x04, kEmpty,                    TEXT_ONLY },   /* CAL_SERASTRING        */
    { 0x05, g_exNlsInvariantShortDate, TEXT_ONLY },   /* CAL_SSHORTDATE        */
    { 0x06, g_exNlsInvariantLongDate,  TEXT_ONLY },   /* CAL_SLONGDATE         */
    { 0x07, kMonday,    TEXT_ONLY }, { 0x08, kTuesday,  TEXT_ONLY }, { 0x09, kWednesday, TEXT_ONLY },
    { 0x0A, kThursday,  TEXT_ONLY }, { 0x0B, kFriday,   TEXT_ONLY }, { 0x0C, kSaturday,  TEXT_ONLY },
    { 0x0D, kSunday,    TEXT_ONLY },                                         /* CAL_SDAYNAME1..7       */
    { 0x0E, kMon,       TEXT_ONLY }, { 0x0F, kTue,      TEXT_ONLY }, { 0x10, kWed,       TEXT_ONLY },
    { 0x11, kThu,       TEXT_ONLY }, { 0x12, kFri,      TEXT_ONLY }, { 0x13, kSat,       TEXT_ONLY },
    { 0x14, kSun,       TEXT_ONLY },                                         /* CAL_SABBREVDAYNAME1..7 */
    { 0x15, kJanuary,   TEXT_ONLY }, { 0x16, kFebruary, TEXT_ONLY }, { 0x17, kMarch,     TEXT_ONLY },
    { 0x18, kApril,     TEXT_ONLY }, { 0x19, kMay,      TEXT_ONLY }, { 0x1A, kJune,      TEXT_ONLY },
    { 0x1B, kJuly,      TEXT_ONLY }, { 0x1C, kAugust,   TEXT_ONLY }, { 0x1D, kSeptember, TEXT_ONLY },
    { 0x1E, kOctober,   TEXT_ONLY }, { 0x1F, kNovember, TEXT_ONLY }, { 0x20, kDecember,  TEXT_ONLY },
    { 0x21, kEmpty,     TEXT_ONLY },                                         /* CAL_SMONTHNAME1..13    */
    { 0x22, kJan,       TEXT_ONLY }, { 0x23, kFeb,      TEXT_ONLY }, { 0x24, kMar,       TEXT_ONLY },
    { 0x25, kApr,       TEXT_ONLY }, { 0x26, kMayShort, TEXT_ONLY }, { 0x27, kJun,       TEXT_ONLY },
    { 0x28, kJul,       TEXT_ONLY }, { 0x29, kAug,      TEXT_ONLY }, { 0x2A, kSep,       TEXT_ONLY },
    { 0x2B, kOct,       TEXT_ONLY }, { 0x2C, kNov,      TEXT_ONLY }, { 0x2D, kDec,       TEXT_ONLY },
    { 0x2E, kEmpty,     TEXT_ONLY },                                         /* CAL_SABBREVMONTHNAME1..13 */
    { 0x2F, g_exNlsInvariantYearMonth, TEXT_ONLY },   /* CAL_SYEARMONTH        */
    /* 0x30 CAL_ITWODIGITYEARMAX: the user's setting, read through kernel32. */
};

/* The invariant locale's own number and currency formats: two decimals, a
   leading zero, groups of three, "." and ",", negative numbers "-1.1",
   currency "\x00A41.1" and "(\x00A41.1)". */
static WCHAR g_decimalSeparator[]  = L".";
static WCHAR g_thousandSeparator[] = L",";
static WCHAR g_currencySymbol[]    = L"\x00A4";

const NUMBERFMTW g_exNlsInvariantNumberFormat = {
    2,                    /* LOCALE_IDIGITS      */
    1,                    /* LOCALE_ILZERO       */
    3,                    /* LOCALE_SGROUPING "3;0" */
    g_decimalSeparator,   /* LOCALE_SDECIMAL     */
    g_thousandSeparator,  /* LOCALE_STHOUSAND    */
    1,                    /* LOCALE_INEGNUMBER   */
};

const CURRENCYFMTW g_exNlsInvariantCurrencyFormat = {
    2,                    /* LOCALE_ICURRDIGITS  */
    1,                    /* LOCALE_ILZERO       */
    3,                    /* LOCALE_SMONGROUPING "3;0" */
    g_decimalSeparator,   /* LOCALE_SMONDECIMALSEP */
    g_thousandSeparator,  /* LOCALE_SMONTHOUSANDSEP */
    0,                    /* LOCALE_INEGCURR     */
    0,                    /* LOCALE_ICURRENCY    */
    g_currencySymbol,     /* LOCALE_SCURRENCY    */
};

const EXNLS_ITEM *ExNlsInvariantLocaleItem(DWORD localeType)
{
    DWORD i;
    for (i = 0; i < sizeof(g_localeItems) / sizeof(g_localeItems[0]); i++)
        if (g_localeItems[i].type == localeType) return &g_localeItems[i];
    return NULL;
}

const EXNLS_ITEM *ExNlsInvariantCalendarItem(DWORD calendarType)
{
    DWORD i;
    for (i = 0; i < sizeof(g_calendarItems) / sizeof(g_calendarItems[0]); i++)
        if (g_calendarItems[i].type == calendarType) return &g_calendarItems[i];
    return NULL;
}
