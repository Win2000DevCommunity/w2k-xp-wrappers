/*===========================================================================
  vistanlstest.c -- VISTANLS.EXE: on-target test of Windows Vista's locale
                    names and named-locale functions on Windows 2000 +
                    ExWrapper (the augmented kernel32's forwarders to ExNls:
                    modules/exnls/exnls_names.c, exnls_namedex.c, and the
                    data of exnls_vista_locales.c).

  It imports the functions from kernel32 by name, as a program built for
  Vista does (Windows 7's ResolveLocaleName included), so the loader's way
  through the augmented kernel32 is part of the test. The checks:
    names         LocaleNameToLCID / LCIDToLocaleName / IsValidLocaleName on
                  known names and LCIDs (sorts, the invariant "", the system
                  locale's special name), Vista's errors and buffer rules;
    every-locale  every locale Windows 2000 supports (EnumSystemLocalesW):
                  its name turns back into its LCID, and GetLocaleInfoEx by
                  name answers what GetLocaleInfoW answers by LCID, for a set
                  of types, the user's overrides included (a locale Windows
                  Vista has no name for is reported, not failed);
    vista-types   the types Windows Vista added, for en-US, fr-FR and ja-JP
                  (Vista SP2's values), LOCALE_RETURN_NUMBER, the gap 0x5F,
                  and the ANSI form in the locale's code page;
    defaults      GetUserDefaultLocaleName / GetSystemDefaultLocaleName name
                  GetUserDefaultLCID / GetSystemDefaultLCID, with Vista's
                  buffer errors;
    resolve       ResolveLocaleName (Windows 7): specific names, neutrals,
                  unknown subtags, nothing found, size queries;
    enum          EnumSystemLocalesEx: each flag, the callback's flags, an
                  early stop, Vista's flag and parameter errors;
    formats       Get{Date,Time,Number,Currency}FormatEx and
                  CompareStringEx / LCMapStringEx give what their LCID forms
                  give; Vista's argument checks;
    calendar      CAL_SSHORTESTDAYNAME1..7 through GetCalendarInfoEx and
                  GetCalendarInfoW (the Gregorian and the Japanese calendar);
    nlsversion    GetNLSVersion / GetNLSVersionEx: both structure sizes,
                  Vista's errors;
    uilanguages   Get{User,System,Thread}PreferredUILanguages and
                  SetThreadPreferredUILanguages: names and IDs, the merged
                  thread list with its neutral parents, a thread's own list
                  (and another thread not seeing it), the buffer rules and
                  Vista's errors.
    findnls       FindNLSString / FindNLSStringEx (exnls_findnls.c): the
                  cases of test/findnls_cases.h -- 600 searches in 20 locales,
                  every search direction and comparison flag, with the answers
                  Windows Vista SP2's own search code gives on Windows 2000's
                  sort tables (test/host/gen_findnls_target_cases.py) -- by
                  LCID and by name; Vista's argument, flag and locale errors.
                  A locale this machine does not serve (an alternate sort
                  whose language group is not installed, such as Hungarian
                  technical on an English system) has its searches refused
                  with ERROR_INVALID_PARAMETER, as Windows 2000 refuses it.
    linguistic    CompareStringEx / LCMapStringEx with the flags Windows
                  Vista added (exnls_linguistic.c, exnls_compare.c,
                  exnls_sortkey.c): the cases of test/linguistic_cases.h --
                  480 comparisons and 160 sort keys with LINGUISTIC_IGNORECASE
                  / LINGUISTIC_IGNOREDIACRITIC in 20 locales, with the answers
                  Windows Vista SP2's own code gives on Windows 2000's sort
                  tables (test/host/gen_linguistic_target_cases.py), keys
                  measured and written; NORM_LINGUISTIC_CASING accepted and
                  sorting as the locale's own sort; Vietnamese thorn sorted as
                  "th" with the rest of the string compared (where Vista reads
                  past its expansion buffer); Vista's flag and buffer errors.
                  A locale this machine does not serve has its requests
                  refused with ERROR_INVALID_PARAMETER.
    ordinal       CompareStringOrdinal (exnls_ordinal.c): every pair of a
                  set of strings (ASCII, Latin-1, Greek, Cyrillic, Armenian,
                  Georgian, the Turkish i's, full-width letters, no-case
                  letters), with and without case, by -1 and by count,
                  against Windows 2000's own RtlCompareUnicodeString -- the
                  operating system's upper case, as the file system compares
                  names; Vista's errors.
    enumex        EnumDateFormatsExEx, EnumTimeFormatsEx, EnumCalendarInfoExEx
                  (exnls_enumex.c): each enumeration by name gives what its
                  LCID form gives (the same values, calendars and order), the
                  caller's lParam with every value; Vista's calendar types
                  CAL_SSHORTESTDAYNAME1..7 for every calendar of the locale,
                  as GetCalendarInfoEx answers them; a procedure's FALSE
                  stops; an enumeration inside a procedure keeps both lParams
                  apart; Vista's errors.
    duration      GetDurationFormat / GetDurationFormatEx (exnls_duration.c):
                  pictures of every unit with the values Vista's code gives
                  (the largest unit unbounded, the smaller ones bounded, the
                  fraction cut or padded, quoted text), a SYSTEMTIME, the
                  locale's own picture (LOCALE_SDURATION) by name and by
                  LCID, the size needed, Vista's errors.
  One "VISTANLS: PASS|FAIL <check> ..." line per check (console and COM1),
  "VISTANLS: RESULT pass=<n> fail=<m>" at the end; the exit code is the
  number of failures.
===========================================================================*/
#include "excore.h"

typedef DWORD LCID_;
typedef BOOL (CALLBACK *LOCALE_ENUMPROCW_)(LPWSTR lcidString);
typedef BOOL (CALLBACK *LOCALE_ENUMPROCEX_)(LPWSTR name, DWORD flags, LPARAM parameter);

typedef struct _NUMBERFMTW_ {
    UINT NumDigits, LeadingZero, Grouping; LPWSTR lpDecimalSep, lpThousandSep; UINT NegativeOrder;
} NUMBERFMTW_;

typedef struct _NLSVERSIONINFOEX_ {
    DWORD dwNLSVersionInfoSize, dwNLSVersion, dwDefinedVersion, dwEffectiveId;
    BYTE  guidCustomVersion[16];
} NLSVERSIONINFOEX_;

/* Windows Vista's kernel32 functions, by name. */
__declspec(dllimport) LCID_ WINAPI LocaleNameToLCID(LPCWSTR name, DWORD flags);
__declspec(dllimport) int   WINAPI LCIDToLocaleName(LCID_ locale, LPWSTR name, int size, DWORD flags);
__declspec(dllimport) BOOL  WINAPI IsValidLocaleName(LPCWSTR name);
__declspec(dllimport) int   WINAPI GetUserDefaultLocaleName(LPWSTR name, int size);
__declspec(dllimport) int   WINAPI GetSystemDefaultLocaleName(LPWSTR name, int size);
__declspec(dllimport) int   WINAPI ResolveLocaleName(LPCWSTR nameToResolve, LPWSTR name, int size);
__declspec(dllimport) BOOL  WINAPI EnumSystemLocalesEx(LOCALE_ENUMPROCEX_ proc, DWORD flags, LPARAM parameter,
                                                       LPVOID reserved);
__declspec(dllimport) int   WINAPI GetLocaleInfoEx(LPCWSTR name, DWORD type, LPWSTR data, int size);
__declspec(dllimport) int   WINAPI GetCalendarInfoEx(LPCWSTR name, DWORD calendar, LPCWSTR reserved, DWORD type,
                                                     LPWSTR data, int size, LPDWORD value);
__declspec(dllimport) int   WINAPI CompareStringEx(LPCWSTR name, DWORD flags, LPCWSTR a, int aCount, LPCWSTR b,
                                                   int bCount, PVOID version, PVOID reserved, LPARAM handle);
__declspec(dllimport) int   WINAPI LCMapStringEx(LPCWSTR name, DWORD flags, LPCWSTR source, int sourceCount,
                                                 LPWSTR destination, int destinationCount, PVOID version,
                                                 PVOID reserved, LPARAM handle);
__declspec(dllimport) int   WINAPI GetDateFormatEx(LPCWSTR name, DWORD flags, const SYSTEMTIME *date,
                                                   LPCWSTR format, LPWSTR out, int size, LPCWSTR calendar);
__declspec(dllimport) int   WINAPI GetTimeFormatEx(LPCWSTR name, DWORD flags, const SYSTEMTIME *time,
                                                   LPCWSTR format, LPWSTR out, int size);
__declspec(dllimport) int   WINAPI GetNumberFormatEx(LPCWSTR name, DWORD flags, LPCWSTR value,
                                                     const NUMBERFMTW_ *format, LPWSTR out, int size);
__declspec(dllimport) int   WINAPI GetCurrencyFormatEx(LPCWSTR name, DWORD flags, LPCWSTR value, PVOID format,
                                                       LPWSTR out, int size);
__declspec(dllimport) BOOL  WINAPI GetNLSVersion(DWORD function, LCID_ locale, PVOID information);
__declspec(dllimport) BOOL  WINAPI GetNLSVersionEx(DWORD function, LPCWSTR name, PVOID information);
__declspec(dllimport) BOOL  WINAPI GetUserPreferredUILanguages(DWORD flags, PULONG count, LPWSTR buffer, PULONG size);
__declspec(dllimport) BOOL  WINAPI GetSystemPreferredUILanguages(DWORD flags, PULONG count, LPWSTR buffer, PULONG size);
__declspec(dllimport) BOOL  WINAPI GetThreadPreferredUILanguages(DWORD flags, PULONG count, LPWSTR buffer, PULONG size);
__declspec(dllimport) BOOL  WINAPI SetThreadPreferredUILanguages(DWORD flags, LPCWSTR buffer, PULONG count);
__declspec(dllimport) int   WINAPI FindNLSString(LCID_ locale, DWORD flags, LPCWSTR source, int sourceCount,
                                                 LPCWSTR value, int valueCount, int *found);
__declspec(dllimport) int   WINAPI FindNLSStringEx(LPCWSTR name, DWORD flags, LPCWSTR source, int sourceCount,
                                                   LPCWSTR value, int valueCount, int *found, PVOID version,
                                                   PVOID reserved, LPARAM handle);

/* Windows Vista's ordinal comparison and its enumerations with an lParam. */
typedef BOOL (CALLBACK *DATEFMT_ENUMPROCEXEX_)(LPWSTR format, DWORD calendar, LPARAM parameter);
typedef BOOL (CALLBACK *TIMEFMT_ENUMPROCEX_)(LPWSTR format, LPARAM parameter);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCEXEX_)(LPWSTR value, DWORD calendar, LPWSTR reserved, LPARAM parameter);
__declspec(dllimport) int   WINAPI CompareStringOrdinal(LPCWSTR a, int aCount, LPCWSTR b, int bCount, BOOL ignoreCase);
__declspec(dllimport) BOOL  WINAPI EnumDateFormatsExEx(DATEFMT_ENUMPROCEXEX_ proc, LPCWSTR name, DWORD flags,
                                                       LPARAM parameter);
__declspec(dllimport) BOOL  WINAPI EnumTimeFormatsEx(TIMEFMT_ENUMPROCEX_ proc, LPCWSTR name, DWORD flags,
                                                     LPARAM parameter);
__declspec(dllimport) BOOL  WINAPI EnumCalendarInfoExEx(CALINFO_ENUMPROCEXEX_ proc, LPCWSTR name, DWORD calendar,
                                                        LPCWSTR reserved, DWORD type, LPARAM parameter);
__declspec(dllimport) int   WINAPI GetDurationFormat(LCID_ locale, DWORD flags, const SYSTEMTIME *time,
                                                     ULONGLONG ticks, LPCWSTR picture, LPWSTR out, int size);
__declspec(dllimport) int   WINAPI GetDurationFormatEx(LPCWSTR name, DWORD flags, const SYSTEMTIME *time,
                                                       ULONGLONG ticks, LPCWSTR picture, LPWSTR out, int size);

/* Windows 2000's own. */
typedef BOOL (CALLBACK *DATEFMT_ENUMPROCEXW_)(LPWSTR format, DWORD calendar);
typedef BOOL (CALLBACK *TIMEFMT_ENUMPROCW_)(LPWSTR format);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCEXW_)(LPWSTR value, DWORD calendar);
typedef struct _UNICODE_STRING_ { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
__declspec(dllimport) BOOL  WINAPI EnumDateFormatsExW(DATEFMT_ENUMPROCEXW_ proc, LCID_ locale, DWORD flags);
__declspec(dllimport) BOOL  WINAPI EnumTimeFormatsW(TIMEFMT_ENUMPROCW_ proc, LCID_ locale, DWORD flags);
__declspec(dllimport) BOOL  WINAPI EnumCalendarInfoExW(CALINFO_ENUMPROCEXW_ proc, LCID_ locale, DWORD calendar,
                                                       DWORD type);
__declspec(dllimport) LONG  WINAPI RtlCompareUnicodeString(const UNICODE_STRING_ *a, const UNICODE_STRING_ *b,
                                                           BOOLEAN caseInsensitive);
__declspec(dllimport) int   WINAPI GetLocaleInfoW(LCID_, DWORD, LPWSTR, int);
__declspec(dllimport) int   WINAPI GetLocaleInfoA(LCID_, DWORD, LPSTR, int);
__declspec(dllimport) int   WINAPI GetCalendarInfoW(LCID_, DWORD, DWORD, LPWSTR, int, LPDWORD);
__declspec(dllimport) int   WINAPI CompareStringW(LCID_, DWORD, LPCWSTR, int, LPCWSTR, int);
__declspec(dllimport) int   WINAPI LCMapStringW(LCID_, DWORD, LPCWSTR, int, LPWSTR, int);
__declspec(dllimport) int   WINAPI GetDateFormatW(LCID_, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
__declspec(dllimport) int   WINAPI GetTimeFormatW(LCID_, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
__declspec(dllimport) int   WINAPI GetNumberFormatW(LCID_, DWORD, LPCWSTR, const NUMBERFMTW_ *, LPWSTR, int);
__declspec(dllimport) int   WINAPI GetCurrencyFormatW(LCID_, DWORD, LPCWSTR, PVOID, LPWSTR, int);
__declspec(dllimport) BOOL  WINAPI EnumSystemLocalesW(LOCALE_ENUMPROCW_ proc, DWORD flags);
__declspec(dllimport) LCID_ WINAPI GetUserDefaultLCID(void);
__declspec(dllimport) LCID_ WINAPI GetSystemDefaultLCID(void);
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD);
__declspec(dllimport) VOID  WINAPI Sleep(DWORD);
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL  WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL  WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID  WINAPI ExitProcess(UINT);
__declspec(dllimport) WORD  WINAPI GetUserDefaultUILanguage(void);
__declspec(dllimport) WORD  WINAPI GetSystemDefaultUILanguage(void);
__declspec(dllimport) HANDLE WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL  WINAPI GetExitCodeThread(HANDLE, PDWORD);

#define ERROR_INVALID_PARAMETER_    87UL
#define ERROR_INSUFFICIENT_BUFFER_  122UL
#define ERROR_INVALID_FLAGS_        1004UL
#define ERROR_CANNOT_COPY_          266UL
#define LOCALE_RETURN_NUMBER_       0x20000000UL
#define LOCALE_NOUSEROVERRIDE_      0x80000000UL
#define LCID_SUPPORTED_             2UL
#define LOCALE_ALL_                 0UL
#define LOCALE_WINDOWS_             1UL
#define LOCALE_ALTERNATE_SORTS_     4UL
#define NORM_IGNORECASE_            1UL
#define LCMAP_UPPERCASE_            0x200UL
#define LCMAP_SORTKEY_              0x400UL
#define COMPARE_STRING_             1UL
#define CAL_GREGORIAN_              1UL
#define CAL_JAPAN_                  3UL
#define CAL_SSHORTESTDAYNAME1_      0x31UL
#define CAL_SSHORTESTDAYNAME7_      0x37UL
#define CAL_RETURN_NUMBER_          0x20000000UL

#define LOCALE_ILANGUAGE_           0x0001UL
#define LOCALE_SENGLANGUAGE_        0x1001UL
#define LOCALE_SENGCOUNTRY_         0x1002UL
#define LOCALE_SDECIMAL_            0x000EUL
#define LOCALE_SSHORTDATE_          0x001FUL
#define LOCALE_SCURRENCY_           0x0014UL
#define LOCALE_IDEFAULTANSICODEPAGE_ 0x1004UL
#define LOCALE_SISO639LANGNAME_     0x0059UL
#define LOCALE_IGEOID_              0x005BUL
#define LOCALE_SNAME_               0x005CUL
#define LOCALE_SDURATION_           0x005DUL
#define LOCALE_SKEYBOARDSTOINSTALL_ 0x005EUL
#define LOCALE_SSHORTESTDAYNAME1_   0x0060UL
#define LOCALE_SSHORTESTDAYNAME7_   0x0066UL
#define LOCALE_SISO639LANGNAME2_    0x0067UL
#define LOCALE_SISO3166CTRYNAME2_   0x0068UL
#define LOCALE_SNAN_                0x0069UL
#define LOCALE_SPOSINFINITY_        0x006AUL
#define LOCALE_SNEGINFINITY_        0x006BUL
#define LOCALE_SSCRIPTS_            0x006CUL
#define LOCALE_SPARENT_             0x006DUL
#define LOCALE_SCONSOLEFALLBACKNAME_ 0x006EUL
#define LOCALE_SLANGDISPLAYNAME_    0x006FUL

#define FIND_STARTSWITH_            0x00100000UL
#define FIND_ENDSWITH_              0x00200000UL
#define FIND_FROMSTART_             0x00400000UL
#define FIND_FROMEND_               0x00800000UL
#define NORM_IGNORENONSPACE_        0x00000002UL
#define LINGUISTIC_IGNORECASE_      0x00000010UL
#define SORT_STRINGSORT_            0x00001000UL
#define LINGUISTIC_IGNOREDIACRITIC_ 0x00000020UL
#define NORM_LINGUISTIC_CASING_     0x08000000UL
#define LCMAP_LOWERCASE_            0x00000100UL

#include "findnls_cases.h"
#include "linguistic_cases.h"

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY 240
static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, 0x40000000UL /* GENERIC_WRITE */, 0, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL); CloseHandle(port); }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int i = 11;
    text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + i);
}

/* A wide string: ASCII as is, anything else as \uXXXX. */
static void EmitWide(const WCHAR *text)
{
    static const char digits[] = "0123456789ABCDEF";
    char unit[7];
    int i;
    for (i = 0; text[i] != 0 && i < 60; i++) {
        WCHAR c = text[i];
        if (c >= 0x20 && c < 0x7F) { unit[0] = (char)c; unit[1] = 0; }
        else {
            unit[0] = '\\'; unit[1] = 'u';
            unit[2] = digits[(c >> 12) & 0xF]; unit[3] = digits[(c >> 8) & 0xF];
            unit[4] = digits[(c >> 4) & 0xF];  unit[5] = digits[c & 0xF]; unit[6] = 0;
        }
        Emit(unit);
    }
}

static void Verdict(BOOL ok, const char *check, const char *detail)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "VISTANLS: PASS " : "VISTANLS: FAIL ");
    Emit(check);
    if (detail != NULL) { Emit(" "); Emit(detail); }
    Emit("\n");
}

/* Detail of the first failure inside a check: "what (got X)". */
static int  g_checkFailures;
static void Problem(const char *what, const WCHAR *got, DWORD number)
{
    g_checkFailures++;
    if (g_checkFailures > 12) return;
    Emit("VISTANLS: INFO   "); Emit(what);
    if (got != NULL) { Emit(" got \""); EmitWide(got); Emit("\""); }
    Emit(" "); EmitHex(number); Emit("\n");
}

static BOOL SameText(const WCHAR *a, const WCHAR *b)
{
    int i;
    for (i = 0; a[i] == b[i]; i++) if (a[i] == 0) return TRUE;
    return FALSE;
}

static int TextLength(const WCHAR *a)
{
    int i = 0;
    while (a[i] != 0) i++;
    return i;
}

/* GetLocaleInfoEx(name, type) == expected, with its length. */
static void ExpectInfo(const WCHAR *name, DWORD type, const WCHAR *expected)
{
    WCHAR buffer[400];
    int got = GetLocaleInfoEx(name, type, buffer, 400);
    if (got != TextLength(expected) + 1 || !SameText(buffer, expected)) Problem("GetLocaleInfoEx", got ? buffer : NULL, type);
}

/*---------------------------------------------------------------------------
  names
---------------------------------------------------------------------------*/
static void CheckNames(void)
{
    WCHAR buffer[100];
    int got;
    g_checkFailures = 0;

    if (LocaleNameToLCID(L"en-US", 0) != 0x0409) Problem("en-US", NULL, LocaleNameToLCID(L"en-US", 0));
    if (LocaleNameToLCID(L"EN-us", 0) != 0x0409) Problem("EN-us", NULL, 0);
    if (LocaleNameToLCID(L"de-DE_phoneb", 0) != 0x10407) Problem("de-DE_phoneb", NULL, LocaleNameToLCID(L"de-DE_phoneb", 0));
    if (LocaleNameToLCID(L"", 0) != 0x007F) Problem("\"\"", NULL, LocaleNameToLCID(L"", 0));
    if (LocaleNameToLCID(L"!x-sys-default-locale", 0) != GetSystemDefaultLCID()) Problem("sys-default", NULL, 0);
    SetLastError(0);
    if (LocaleNameToLCID(L"xx-YY", 0) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("xx-YY", NULL, GetLastError());
    SetLastError(0);
    if (LocaleNameToLCID(L"en-US", 1) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("flags", NULL, GetLastError());
    SetLastError(0);
    if (LocaleNameToLCID(NULL, 0) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("NULL", NULL, GetLastError());
    if (LocaleNameToLCID(L"en US", 0) != 0) Problem("en US", NULL, 0);

    got = LCIDToLocaleName(0x0409, buffer, 100, 0);
    if (got != 6 || !SameText(buffer, L"en-US")) Problem("LCIDToLocaleName 0409", buffer, (DWORD)got);
    got = LCIDToLocaleName(0x10407, buffer, 100, 0);
    if (got != 13 || !SameText(buffer, L"de-DE_phoneb")) Problem("LCIDToLocaleName 10407", buffer, (DWORD)got);
    got = LCIDToLocaleName(0x007F, buffer, 100, 0);
    if (got != 1 || buffer[0] != 0) Problem("LCIDToLocaleName 007F", buffer, (DWORD)got);
    got = LCIDToLocaleName(0x0C0A, buffer, 100, 0);
    if (got != 6 || !SameText(buffer, L"es-ES")) Problem("LCIDToLocaleName 0C0A", buffer, (DWORD)got);
    got = LCIDToLocaleName(0x040A, buffer, 100, 0);
    if (got != 13 || !SameText(buffer, L"es-ES_tradnl")) Problem("LCIDToLocaleName 040A", buffer, (DWORD)got);
    got = LCIDToLocaleName(0x0400 /* LOCALE_USER_DEFAULT */, buffer, 100, 0);
    { WCHAR user[100]; LCIDToLocaleName(GetUserDefaultLCID(), user, 100, 0);
      if (got == 0 || !SameText(buffer, user)) Problem("LCIDToLocaleName 0400", buffer, (DWORD)got); }
    if (LCIDToLocaleName(0x0409, NULL, 0, 0) != 6) Problem("size query", NULL, 0);
    SetLastError(0);
    if (LCIDToLocaleName(0x0409, buffer, 5, 0) != 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER_) Problem("short", NULL, GetLastError());
    SetLastError(0);
    if (LCIDToLocaleName(0x0409, buffer, 100, 1) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("flag", NULL, GetLastError());
    SetLastError(0);
    if (LCIDToLocaleName(0x1234, buffer, 100, 0) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("1234", NULL, GetLastError());

    if (!IsValidLocaleName(L"en-US") || !IsValidLocaleName(L"") || !IsValidLocaleName(L"ja-JP"))
        Problem("IsValidLocaleName valid", NULL, 0);
    if (IsValidLocaleName(L"!x-sys-default-locale") || IsValidLocaleName(NULL) || IsValidLocaleName(L"xx-YY") ||
        IsValidLocaleName(L"en_US") || IsValidLocaleName(L"en"))
        Problem("IsValidLocaleName invalid", NULL, 0);
    Verdict(g_checkFailures == 0, "names", "(LocaleNameToLCID, LCIDToLocaleName, IsValidLocaleName)");
}

/*---------------------------------------------------------------------------
  every-locale
---------------------------------------------------------------------------*/
#define MAXIMUM_LOCALES 600
static LCID_ g_locales[MAXIMUM_LOCALES];
static int   g_localeCount;

static BOOL CALLBACK CollectLocale(LPWSTR lcidString)
{
    DWORD value = 0;
    int i;
    for (i = 0; lcidString[i] != 0; i++) {
        WCHAR c = lcidString[i];
        value = (value << 4) | (DWORD)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
    }
    if (g_localeCount < MAXIMUM_LOCALES) g_locales[g_localeCount++] = value;
    return TRUE;
}

static void CheckEveryLocale(void)
{
    static const DWORD types[] = { LOCALE_ILANGUAGE_, LOCALE_SENGLANGUAGE_, LOCALE_SENGCOUNTRY_, LOCALE_SDECIMAL_,
                                   LOCALE_SSHORTDATE_, LOCALE_SCURRENCY_, LOCALE_SISO639LANGNAME_,
                                   LOCALE_SDECIMAL_ | LOCALE_NOUSEROVERRIDE_ };
    int index, t, named = 0, unnamed = 0;
    g_checkFailures = 0;
    g_localeCount = 0;
    EnumSystemLocalesW(CollectLocale, LCID_SUPPORTED_);
    for (index = 0; index < g_localeCount; index++) {
        WCHAR name[100], byName[200], byLcid[200];
        LCID_ locale = g_locales[index];
        if (LCIDToLocaleName(locale, name, 100, 0) == 0) {
            unnamed++;
            Emit("VISTANLS: INFO no Vista name for "); EmitHex(locale); Emit("\n");
            continue;
        }
        named++;
        if (LocaleNameToLCID(name, 0) != locale) Problem("round trip", name, locale);
        if (!IsValidLocaleName(name)) Problem("IsValidLocaleName", name, locale);
        for (t = 0; t < (int)(sizeof(types) / sizeof(types[0])); t++) {
            int a = GetLocaleInfoEx(name, types[t], byName, 200);
            int b = GetLocaleInfoW(locale, types[t], byLcid, 200);
            if (a != b || (a != 0 && !SameText(byName, byLcid))) Problem("GetLocaleInfoEx != GetLocaleInfoW", name, types[t]);
        }
    }
    Emit("VISTANLS: INFO "); EmitDecimal((DWORD)g_localeCount); Emit(" supported locales, ");
    EmitDecimal((DWORD)named); Emit(" named, "); EmitDecimal((DWORD)unnamed); Emit(" without a Vista name\n");
    Verdict(g_checkFailures == 0 && named > 50, "every-locale", "(round trip, GetLocaleInfoEx == GetLocaleInfoW)");
}

/*---------------------------------------------------------------------------
  vista-types
---------------------------------------------------------------------------*/
static void CheckVistaTypes(void)
{
    WCHAR buffer[100];
    char ansi[100];
    DWORD number = 0;
    int got;
    g_checkFailures = 0;

    ExpectInfo(L"en-US", LOCALE_SNAME_, L"en-US");
    ExpectInfo(L"en-US", LOCALE_SDURATION_, L"h:mm:ss");
    ExpectInfo(L"en-US", LOCALE_SKEYBOARDSTOINSTALL_, L"0409:00000409");
    ExpectInfo(L"en-US", LOCALE_SSHORTESTDAYNAME1_, L"Mo");
    ExpectInfo(L"en-US", LOCALE_SSHORTESTDAYNAME7_, L"Su");
    ExpectInfo(L"en-US", LOCALE_SISO639LANGNAME2_, L"eng");
    ExpectInfo(L"en-US", LOCALE_SISO3166CTRYNAME2_, L"USA");
    ExpectInfo(L"en-US", LOCALE_SNAN_, L"NaN");
    ExpectInfo(L"en-US", LOCALE_SPOSINFINITY_, L"Infinity");
    ExpectInfo(L"en-US", LOCALE_SNEGINFINITY_, L"-Infinity");
    ExpectInfo(L"en-US", LOCALE_SSCRIPTS_, L"Latn;");
    ExpectInfo(L"en-US", LOCALE_SPARENT_, L"en");
    ExpectInfo(L"en-US", LOCALE_SCONSOLEFALLBACKNAME_, L"en-US");
    ExpectInfo(L"en-US", LOCALE_IGEOID_, L"244");
    ExpectInfo(L"fr-FR", LOCALE_SNAN_, L"Non Num\x00e9rique");
    ExpectInfo(L"fr-FR", LOCALE_SSHORTESTDAYNAME1_, L"lu");
    ExpectInfo(L"de-DE_phoneb", LOCALE_SNAME_, L"de-DE_phoneb");
    ExpectInfo(L"", LOCALE_SNAME_, L"");
    ExpectInfo(L"", LOCALE_SISO639LANGNAME2_, L"ivl");
    ExpectInfo(L"ja-JP", LOCALE_SSCRIPTS_, L"Hani;Hira;Kana;");
    ExpectInfo(L"ja-JP", LOCALE_SSHORTESTDAYNAME7_, L"\x65e5");

    /* LOCALE_IGEOID as a number; LOCALE_RETURN_NUMBER on a string; 0x5F. */
    got = GetLocaleInfoW(0x0409, LOCALE_IGEOID_ | LOCALE_RETURN_NUMBER_, (LPWSTR)&number, 2);
    if (got != 2 || number != 244) Problem("IGEOID number", NULL, number);
    SetLastError(0);
    if (GetLocaleInfoW(0x0409, LOCALE_SNAME_ | LOCALE_RETURN_NUMBER_, buffer, 100) != 0 ||
        GetLastError() != ERROR_INVALID_FLAGS_) Problem("SNAME number", NULL, GetLastError());
    SetLastError(0);
    if (GetLocaleInfoW(0x0409, 0x5F, buffer, 100) != 0 || GetLastError() != ERROR_INVALID_FLAGS_) Problem("0x5F", NULL, GetLastError());
    if (GetLocaleInfoW(0x0409, LOCALE_SNAME_, NULL, 0) != 6) Problem("size query", NULL, 0);
    SetLastError(0);
    if (GetLocaleInfoW(0x0409, LOCALE_SNAME_, buffer, 3) != 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER_)
        Problem("short buffer", NULL, GetLastError());
    /* LOCALE_SLANGDISPLAYNAME: Vista's fallback, the English or the native name. */
    got = GetLocaleInfoW(0x0409, LOCALE_SLANGDISPLAYNAME_, buffer, 100);
    if (got != 8 || !SameText(buffer, L"English")) Problem("SLANGDISPLAYNAME", buffer, (DWORD)got);

    /* The ANSI form: fr-FR's code page 1252. */
    got = GetLocaleInfoA(0x040C, LOCALE_SNAN_, ansi, 100);
    if (got != 14 || (unsigned char)ansi[7] != 0xE9) Problem("GetLocaleInfoA SNAN", NULL, (DWORD)got);
    got = GetLocaleInfoA(0x0409, LOCALE_IGEOID_ | LOCALE_RETURN_NUMBER_, ansi, 100);
    if (got != 4 || *(DWORD *)ansi != 244) Problem("GetLocaleInfoA IGEOID", NULL, (DWORD)got);
    if (GetLocaleInfoA(0x0409, LOCALE_SNAME_, NULL, 0) != 6) Problem("GetLocaleInfoA size", NULL, 0);
    Verdict(g_checkFailures == 0, "vista-types", "(LOCALE_SNAME .. LOCALE_SLANGDISPLAYNAME, LOCALE_IGEOID; W and A)");
}

/*---------------------------------------------------------------------------
  defaults
---------------------------------------------------------------------------*/
static void CheckDefaults(void)
{
    WCHAR buffer[100], expected[100];
    int got, length;
    g_checkFailures = 0;

    length = LCIDToLocaleName(GetUserDefaultLCID(), expected, 100, 0);
    got = GetUserDefaultLocaleName(buffer, 100);
    if (length == 0 || got != length || !SameText(buffer, expected)) Problem("user", buffer, (DWORD)got);
    SetLastError(0);
    if (GetUserDefaultLocaleName(buffer, 0) != 0 || GetLastError() != ERROR_CANNOT_COPY_) Problem("user size 0", NULL, GetLastError());
    SetLastError(0);
    if (GetUserDefaultLocaleName(buffer, -1) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("user -1", NULL, GetLastError());

    length = LCIDToLocaleName(GetSystemDefaultLCID(), expected, 100, 0);
    got = GetSystemDefaultLocaleName(buffer, 100);
    if (length == 0 || got != length || !SameText(buffer, expected)) Problem("system", buffer, (DWORD)got);
    SetLastError(0);
    if (GetSystemDefaultLocaleName(buffer, 0) != 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER_) Problem("system size 0", NULL, GetLastError());
    SetLastError(0);
    if (GetSystemDefaultLocaleName(buffer, -1) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("system -1", NULL, GetLastError());
    Emit("VISTANLS: INFO user locale \""); EmitWide(buffer); Emit("\"\n");
    Verdict(g_checkFailures == 0, "defaults", "(GetUserDefaultLocaleName, GetSystemDefaultLocaleName)");
}

/*---------------------------------------------------------------------------
  resolve
---------------------------------------------------------------------------*/
static void ExpectResolve(const WCHAR *input, const WCHAR *expected)
{
    WCHAR buffer[100];
    int got = ResolveLocaleName(input, buffer, 100);
    if (got != TextLength(expected) + 1 || !SameText(buffer, expected)) Problem("ResolveLocaleName", got ? buffer : NULL, (DWORD)got);
}

static void CheckResolve(void)
{
    WCHAR buffer[100], user[100];
    g_checkFailures = 0;
    ExpectResolve(L"en-US", L"en-US");
    ExpectResolve(L"en", L"en-US");
    ExpectResolve(L"en-XX", L"en-US");
    ExpectResolve(L"en-Latn-RU", L"en-US");
    ExpectResolve(L"EN-ru-foo", L"en-US");
    ExpectResolve(L"de", L"de-DE");
    ExpectResolve(L"es", L"es-ES");
    ExpectResolve(L"es-ES_tradnl", L"es-ES_tradnl");
    ExpectResolve(L"fr-XX", L"fr-FR");
    ExpectResolve(L"zz", L"");
    ExpectResolve(L"", L"");
    LCIDToLocaleName(GetUserDefaultLCID(), user, 100, 0);
    ExpectResolve(NULL, user);
    if (ResolveLocaleName(L"en", NULL, 0) != 6) Problem("size query", NULL, 0);
    SetLastError(0);
    if (ResolveLocaleName(L"en", buffer, 3) != 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER_) Problem("short", NULL, GetLastError());
    SetLastError(0);
    if (ResolveLocaleName(L"en US", buffer, 100) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("bad name", NULL, GetLastError());
    Verdict(g_checkFailures == 0, "resolve", "(ResolveLocaleName)");
}

/*---------------------------------------------------------------------------
  enum
---------------------------------------------------------------------------*/
typedef struct _ENUM_STATE { int count, withWindowsFlag, withSortFlag, invalid, stopAfter; } ENUM_STATE;

static BOOL CALLBACK EnumLocaleNames(LPWSTR name, DWORD flags, LPARAM parameter)
{
    ENUM_STATE *state = (ENUM_STATE *)parameter;
    state->count++;
    if (flags == LOCALE_WINDOWS_) state->withWindowsFlag++;
    else if (flags == LOCALE_ALTERNATE_SORTS_) state->withSortFlag++;
    else state->invalid++;
    if (!IsValidLocaleName(name)) state->invalid++;
    return state->stopAfter == 0 || state->count < state->stopAfter;
}

static void CheckEnum(void)
{
    ENUM_STATE all = { 0 }, windows = { 0 }, sorts = { 0 }, stop = { 0 };
    g_checkFailures = 0;
    if (!EnumSystemLocalesEx(EnumLocaleNames, LOCALE_ALL_, (LPARAM)&all, NULL)) Problem("all", NULL, GetLastError());
    if (!EnumSystemLocalesEx(EnumLocaleNames, LOCALE_WINDOWS_, (LPARAM)&windows, NULL)) Problem("windows", NULL, GetLastError());
    if (!EnumSystemLocalesEx(EnumLocaleNames, LOCALE_ALTERNATE_SORTS_, (LPARAM)&sorts, NULL)) Problem("sorts", NULL, GetLastError());
    if (all.invalid || windows.invalid || sorts.invalid) Problem("callback flags or names", NULL, (DWORD)(all.invalid + windows.invalid));
    /* Windows Vista (Internal_EnumSystemLocales 77DF7039) applies
       LOCALE_WINDOWS's "language group installed" test to the alternate
       sorts as well when both flags are given, so LOCALE_ALL reports every
       Windows locale and only the alternate sorts of installed language
       groups, while LOCALE_ALTERNATE_SORTS alone reports them all. */
    if (windows.count < 20 || windows.withSortFlag != 0 || sorts.withWindowsFlag != 0 ||
        all.withWindowsFlag != windows.count || all.withSortFlag > sorts.count ||
        all.count != all.withWindowsFlag + all.withSortFlag)
        Problem("counts", NULL, (DWORD)all.count);
    stop.stopAfter = 3;
    if (!EnumSystemLocalesEx(EnumLocaleNames, LOCALE_ALL_, (LPARAM)&stop, NULL) || stop.count != 3) Problem("stop", NULL, (DWORD)stop.count);
    SetLastError(0);
    if (EnumSystemLocalesEx(EnumLocaleNames, 0x100, (LPARAM)&stop, NULL) || GetLastError() != ERROR_INVALID_FLAGS_) Problem("flag", NULL, GetLastError());
    SetLastError(0);
    if (EnumSystemLocalesEx(EnumLocaleNames, 0, (LPARAM)&stop, (LPVOID)1) || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("reserved", NULL, GetLastError());
    SetLastError(0);
    if (EnumSystemLocalesEx(NULL, 0, 0, NULL) || GetLastError() != ERROR_INVALID_PARAMETER_) Problem("NULL proc", NULL, GetLastError());
    Emit("VISTANLS: INFO EnumSystemLocalesEx: "); EmitDecimal((DWORD)windows.count); Emit(" Windows locales, ");
    EmitDecimal((DWORD)sorts.count); Emit(" alternate sorts\n");
    Verdict(g_checkFailures == 0, "enum", "(EnumSystemLocalesEx)");
}

/*---------------------------------------------------------------------------
  formats
---------------------------------------------------------------------------*/
static void CompareFormats(const WCHAR *name, LCID_ locale)
{
    static const SYSTEMTIME moment = { 2026, 12, 4, 17, 21, 5, 9, 0 };
    WCHAR a[200], b[200];
    int x, y;
    x = GetDateFormatEx(name, 2 /* DATE_LONGDATE */, &moment, NULL, a, 200, NULL);
    y = GetDateFormatW(locale, 2, &moment, NULL, b, 200);
    if (x != y || !SameText(a, b)) Problem("GetDateFormatEx", a, locale);
    x = GetDateFormatEx(name, 0, &moment, L"yyyy MMMM dddd", a, 200, NULL);
    y = GetDateFormatW(locale, 0, &moment, L"yyyy MMMM dddd", b, 200);
    if (x != y || !SameText(a, b)) Problem("GetDateFormatEx picture", a, locale);
    x = GetTimeFormatEx(name, 0, &moment, NULL, a, 200);
    y = GetTimeFormatW(locale, 0, &moment, NULL, b, 200);
    if (x != y || !SameText(a, b)) Problem("GetTimeFormatEx", a, locale);
    x = GetNumberFormatEx(name, 0, L"-1234567.891", NULL, a, 200);
    y = GetNumberFormatW(locale, 0, L"-1234567.891", NULL, b, 200);
    if (x != y || !SameText(a, b)) Problem("GetNumberFormatEx", a, locale);
    x = GetCurrencyFormatEx(name, 0, L"-1234567.891", NULL, a, 200);
    y = GetCurrencyFormatW(locale, 0, L"-1234567.891", NULL, b, 200);
    if (x != y || !SameText(a, b)) Problem("GetCurrencyFormatEx", a, locale);
    x = CompareStringEx(name, NORM_IGNORECASE_, L"Strasse", -1, L"STRASSE", -1, NULL, NULL, 0);
    y = CompareStringW(locale, NORM_IGNORECASE_, L"Strasse", -1, L"STRASSE", -1);
    if (x != y || x == 0) Problem("CompareStringEx", NULL, (DWORD)x);
    x = LCMapStringEx(name, LCMAP_SORTKEY_, L"Locale", -1, (LPWSTR)a, 400, NULL, NULL, 0);
    y = LCMapStringW(locale, LCMAP_SORTKEY_, L"Locale", -1, (LPWSTR)b, 400);
    if (x != y || x == 0) Problem("LCMapStringEx", NULL, (DWORD)x);
    else { int i; for (i = 0; i < x; i++) if (((BYTE *)a)[i] != ((BYTE *)b)[i]) { Problem("LCMapStringEx key", NULL, (DWORD)i); break; } }
}

static void CheckFormats(void)
{
    static const SYSTEMTIME moment = { 2026, 12, 4, 17, 21, 5, 9, 0 };
    WCHAR buffer[200];
    g_checkFailures = 0;
    CompareFormats(L"en-US", 0x0409);
    CompareFormats(L"de-DE", 0x0407);
    CompareFormats(L"fr-FR", 0x040C);
    CompareFormats(L"ja-JP", 0x0411);
    CompareFormats(L"", 0x007F);
    CompareFormats(NULL, GetUserDefaultLCID());
    /* Vista's checks. */
    SetLastError(0);
    if (GetDateFormatEx(L"en-US", 0, &moment, NULL, buffer, 200, L"1") != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("lpCalendar", NULL, GetLastError());
    SetLastError(0);
    if (GetDateFormatEx(L"en-US", 0x30, &moment, NULL, buffer, 200, NULL) != 0 || GetLastError() != ERROR_INVALID_FLAGS_)
        Problem("LTR+RTL", NULL, GetLastError());
    SetLastError(0);
    if (GetDateFormatEx(L"en-US", 1, &moment, L"yyyy", buffer, 200, NULL) != 0 || GetLastError() != ERROR_INVALID_FLAGS_)
        Problem("format + DATE_SHORTDATE", NULL, GetLastError());
    SetLastError(0);
    if (GetDateFormatEx(L"xx-YY", 0, &moment, NULL, buffer, 200, NULL) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("unknown name", NULL, GetLastError());
    buffer[0] = '1'; buffer[1] = 0;
    SetLastError(0);
    if (GetNumberFormatEx(L"en-US", 0, buffer, NULL, buffer, 200) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("value == out", NULL, GetLastError());
    SetLastError(0);
    if (CompareStringEx(L"en-US", 0, NULL, -1, L"a", -1, NULL, NULL, 0) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("CompareStringEx NULL", NULL, GetLastError());
    if (LCMapStringEx(NULL, LCMAP_UPPERCASE_, L"abc", -1, buffer, 200, NULL, NULL, 0) != 4 || !SameText(buffer, L"ABC"))
        Problem("LCMapStringEx NULL name", buffer, 0);
    Verdict(g_checkFailures == 0, "formats", "(the Ex forms give what the LCID forms give; Vista's checks)");
}

/*---------------------------------------------------------------------------
  calendar
---------------------------------------------------------------------------*/
static void CheckCalendar(void)
{
    WCHAR buffer[50];
    DWORD value = 0;
    int got;
    g_checkFailures = 0;
    got = GetCalendarInfoEx(L"en-US", CAL_GREGORIAN_, NULL, CAL_SSHORTESTDAYNAME1_, buffer, 50, NULL);
    if (got != 3 || !SameText(buffer, L"Mo")) Problem("en-US 1", buffer, (DWORD)got);
    got = GetCalendarInfoW(0x0409, CAL_GREGORIAN_, CAL_SSHORTESTDAYNAME7_, buffer, 50, NULL);
    if (got != 3 || !SameText(buffer, L"Su")) Problem("en-US 7", buffer, (DWORD)got);
    got = GetCalendarInfoEx(L"ja-JP", CAL_JAPAN_, NULL, CAL_SSHORTESTDAYNAME1_, buffer, 50, NULL);
    if (got != 2 || buffer[0] != 0x6708) Problem("ja-JP Japanese", buffer, (DWORD)got);
    SetLastError(0);
    if (GetCalendarInfoEx(L"en-US", CAL_JAPAN_, NULL, CAL_SSHORTESTDAYNAME1_, buffer, 50, NULL) != 0 ||
        GetLastError() != ERROR_INVALID_PARAMETER_) Problem("en-US has no Japanese calendar", NULL, GetLastError());
    SetLastError(0);
    if (GetCalendarInfoW(0x0409, CAL_GREGORIAN_, CAL_SSHORTESTDAYNAME1_ | CAL_RETURN_NUMBER_, NULL, 0, &value) != 0 ||
        GetLastError() != ERROR_INVALID_FLAGS_) Problem("number", NULL, GetLastError());
    /* A type Windows 2000 has still comes from Windows 2000: CAL_ICALINTVALUE. */
    if (GetCalendarInfoEx(L"ja-JP", CAL_JAPAN_, NULL, 1 | CAL_RETURN_NUMBER_, NULL, 0, &value) != 2 || value != 3)
        Problem("CAL_ICALINTVALUE", NULL, value);
    Verdict(g_checkFailures == 0, "calendar", "(CAL_SSHORTESTDAYNAME1..7, GetCalendarInfoEx)");
}

/*---------------------------------------------------------------------------
  nlsversion
---------------------------------------------------------------------------*/
static void CheckNlsVersion(void)
{
    NLSVERSIONINFOEX_ information;
    int i;
    g_checkFailures = 0;
    for (i = 0; i < (int)sizeof(information); i++) ((BYTE *)&information)[i] = 0xCC;
    information.dwNLSVersionInfoSize = 12;
    if (!GetNLSVersion(COMPARE_STRING_, 0x0409, &information) || information.dwNLSVersion != 0x00050000UL ||
        information.dwDefinedVersion != 0x00050000UL || information.dwEffectiveId != 0xCCCCCCCCUL)
        Problem("GetNLSVersion 12", NULL, information.dwNLSVersion);
    information.dwNLSVersionInfoSize = 32;
    if (!GetNLSVersionEx(COMPARE_STRING_, L"de-DE_phoneb", &information) || information.dwEffectiveId != 0x10407UL ||
        information.guidCustomVersion[0] != 0)
        Problem("GetNLSVersionEx 32", NULL, information.dwEffectiveId);
    if (!GetNLSVersionEx(COMPARE_STRING_, L"en-US", &information) || information.dwEffectiveId != 0x0409UL)
        Problem("GetNLSVersionEx en-US", NULL, information.dwEffectiveId);
    information.dwNLSVersionInfoSize = 16;
    SetLastError(0);
    if (GetNLSVersion(COMPARE_STRING_, 0x0409, &information) || GetLastError() != ERROR_INSUFFICIENT_BUFFER_)
        Problem("size 16", NULL, GetLastError());
    information.dwNLSVersionInfoSize = 12;
    SetLastError(0);
    if (GetNLSVersion(2, 0x0409, &information) || GetLastError() != ERROR_INVALID_FLAGS_) Problem("function 2", NULL, GetLastError());
    SetLastError(0);
    if (GetNLSVersionEx(COMPARE_STRING_, L"xx-YY", &information) || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("unknown name", NULL, GetLastError());
    Verdict(g_checkFailures == 0, "nlsversion", "(GetNLSVersion, GetNLSVersionEx)");
}

/*---------------------------------------------------------------------------
  uilanguages
---------------------------------------------------------------------------*/
#define MUI_LANGUAGE_ID_            0x04UL
#define MUI_LANGUAGE_NAME_          0x08UL
#define MUI_MERGE_SYSTEM_FALLBACK_  0x10UL
#define MUI_THREAD_LANGUAGES_       0x40UL
#define ERROR_GEN_FAILURE_          31UL

/* A multi-string equals the strings given (NULL-ended array). */
static BOOL SameList(const WCHAR *list, ULONG size, const WCHAR *const *expected)
{
    ULONG position = 0;
    int i;
    for (i = 0; expected[i] != NULL; i++) {
        if (!SameText(list + position, expected[i])) return FALSE;
        position += (ULONG)TextLength(expected[i]) + 1;
    }
    if (i == 0) return size == 2 && list[0] == 0 && list[1] == 0;
    return list[position] == 0 && size == position + 1;
}

static DWORD WINAPI ReadOtherThreadList(PVOID parameter)
{
    WCHAR buffer[64];
    ULONG count = 99, size = 64;
    (void)parameter;
    if (!GetThreadPreferredUILanguages(MUI_THREAD_LANGUAGES_, &count, buffer, &size)) return 2;
    return count == 0 ? 0 : 1;
}

static void CheckUiLanguages(void)
{
    WCHAR buffer[200], user[100], system[100], neutral[100], idText[8];
    const WCHAR *expected[8];
    ULONG count = 0, size = 0;
    HANDLE thread;
    DWORD exitCode = 3;
    static const char hexDigits[] = "0123456789ABCDEF";
    int i;
    g_checkFailures = 0;

    LCIDToLocaleName(GetUserDefaultUILanguage(), user, 100, 0);
    LCIDToLocaleName(GetSystemDefaultUILanguage(), system, 100, 0);
    if (GetLocaleInfoEx(system, LOCALE_SPARENT_, neutral, 100) == 0) neutral[0] = 0;
    Emit("VISTANLS: INFO user UI \""); EmitWide(user); Emit("\", system UI \""); EmitWide(system);
    Emit("\", its neutral \""); EmitWide(neutral); Emit("\"\n");

    /* The user's and the system's lists, by name and by ID; size queries. */
    if (!GetUserPreferredUILanguages(MUI_LANGUAGE_NAME_, &count, NULL, &size) || count != 1 ||
        size != (ULONG)TextLength(user) + 2) Problem("user size query", NULL, size);
    size = 200;
    expected[0] = user; expected[1] = NULL;
    if (!GetUserPreferredUILanguages(MUI_LANGUAGE_NAME_, &count, buffer, &size) || !SameList(buffer, size, expected))
        Problem("user list", buffer, size);
    size = 200;
    for (i = 0; i < 4; i++) idText[i] = (WCHAR)hexDigits[(GetUserDefaultUILanguage() >> (12 - 4 * i)) & 0xF];
    idText[4] = 0; expected[0] = idText;
    if (!GetUserPreferredUILanguages(MUI_LANGUAGE_ID_, &count, buffer, &size) || !SameList(buffer, size, expected))
        Problem("user list by ID", buffer, size);
    size = 200; expected[0] = system;
    if (!GetSystemPreferredUILanguages(0, &count, buffer, &size) || !SameList(buffer, size, expected))
        Problem("system list", buffer, size);

    /* The thread's merged list: no own languages yet. */
    size = 200;
    expected[0] = user; i = 1;
    if (!SameText(system, user)) expected[i++] = system;
    if (neutral[0] != 0) expected[i++] = neutral;
    expected[i] = NULL;
    if (!GetThreadPreferredUILanguages(0, &count, buffer, &size) || !SameList(buffer, size, expected))
        Problem("thread merged list", buffer, size);
    size = 200; expected[0] = NULL;
    if (!GetThreadPreferredUILanguages(MUI_THREAD_LANGUAGES_, &count, buffer, &size) || count != 0 ||
        !SameList(buffer, size, expected)) Problem("no thread languages", buffer, size);

    /* The thread's own languages. */
    count = 0;
    if (!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME_, L"fr-FR\0xx-YY\0de-DE\0", &count) || count != 2)
        Problem("SetThreadPreferredUILanguages", NULL, count);
    size = 200; expected[0] = L"fr-FR"; expected[1] = L"de-DE"; expected[2] = NULL;
    if (!GetThreadPreferredUILanguages(MUI_THREAD_LANGUAGES_, &count, buffer, &size) || count != 2 ||
        !SameList(buffer, size, expected)) Problem("thread languages", buffer, size);
    size = 200; expected[0] = L"fr-FR"; expected[1] = L"fr"; expected[2] = L"de-DE"; expected[3] = L"de";
    expected[4] = user; i = 5;
    if (!SameText(user, L"fr-FR") && !SameText(user, L"de-DE")) {
        if (neutral[0] != 0 && SameText(user, system)) expected[i++] = neutral;
    }
    expected[i] = NULL;
    if (!GetThreadPreferredUILanguages(MUI_MERGE_SYSTEM_FALLBACK_, &count, buffer, &size) || !SameList(buffer, size, expected))
        Problem("thread languages with every neutral", buffer, size);
    thread = CreateThread(NULL, 0, ReadOtherThreadList, NULL, 0, NULL);
    if (thread != NULL) { WaitForSingleObject(thread, 0xFFFFFFFFUL); GetExitCodeThread(thread, &exitCode); CloseHandle(thread); }
    if (exitCode != 0) Problem("another thread sees the list", NULL, exitCode);
    if (!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME_, NULL, &count)) Problem("clear", NULL, GetLastError());
    size = 200;
    if (!GetThreadPreferredUILanguages(MUI_THREAD_LANGUAGES_, &count, buffer, &size) || count != 0)
        Problem("cleared", buffer, count);

    /* Vista's errors. */
    SetLastError(0);
    if (SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME_, L"xx-YY\0", &count) || GetLastError() != ERROR_GEN_FAILURE_)
        Problem("no language", NULL, GetLastError());
    SetLastError(0); size = 200;
    if (GetUserPreferredUILanguages(MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_, &count, buffer, &size) ||
        GetLastError() != ERROR_INVALID_PARAMETER_) Problem("ID and name", NULL, GetLastError());
    SetLastError(0); size = 5;
    if (GetThreadPreferredUILanguages(0, &count, NULL, &size) || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("size without buffer", NULL, GetLastError());
    SetLastError(0); size = 3; buffer[0] = 'x';
    if (GetSystemPreferredUILanguages(0, &count, buffer, &size) || GetLastError() != ERROR_INSUFFICIENT_BUFFER_ ||
        size != (ULONG)TextLength(system) + 2 || buffer[0] != 0) Problem("short buffer", NULL, GetLastError());
    SetLastError(0); size = 200;
    if (GetThreadPreferredUILanguages(MUI_THREAD_LANGUAGES_ | MUI_MERGE_SYSTEM_FALLBACK_, &count, buffer, &size) ||
        GetLastError() != ERROR_INVALID_PARAMETER_) Problem("thread + merge", NULL, GetLastError());
    Verdict(g_checkFailures == 0, "uilanguages", "(Get/SetThreadPreferredUILanguages, user and system lists)");
}

/*---------------------------------------------------------------------------
  findnls
---------------------------------------------------------------------------*/
#define FOUND_UNTOUCHED 0x55555555

/* One search by LCID or by name against the expected answer. */
static void ExpectFind(const FINDNLS_CASE *expected, const WCHAR *name, int caseIndex)
{
    int found = FOUND_UNTOUCHED, result;
    DWORD error;
    SetLastError(FINDNLS_ERROR_LEFT_ALONE);
    if (name == NULL)
        result = FindNLSString(expected->locale, expected->flags, expected->source, expected->sourceCount,
                               expected->value, expected->valueCount, &found);
    else
        result = FindNLSStringEx(name, expected->flags, expected->source, expected->sourceCount,
                                 expected->value, expected->valueCount, &found, NULL, NULL, 0);
    error = GetLastError();
    if (result != expected->result ||
        (expected->found == -1 ? found != FOUND_UNTOUCHED : found != expected->found) ||
        error != expected->lastError) {
        Problem(name == NULL ? "case (by LCID)" : "case (by name)", expected->source, (DWORD)caseIndex);
        Problem("   value / result / found / error", expected->value, (DWORD)result);
        Problem("   found", NULL, (DWORD)found);
        Problem("   error", NULL, error);
    }
}

/* TRUE when Windows 2000 itself serves the locale on this machine: its own
   CompareStringW accepts it. A locale with a sort ID is served only while the
   registry's Nls\Locale\Alternate Sorts key lists it (Windows 2000's
   IsValidSortId, kernel32 5.0.2195.6688 7C536055), and the language group's
   setup is what adds it there: Hungarian technical (0x1040E) needs the
   Central Europe group, which an English Windows 2000 does not install. */
static BOOL WindowsServesLocale(LCID_ locale)
{
    static const WCHAR letter[] = { 'a', 0 };
    return CompareStringW(locale, 0, letter, 1, letter, 1) == 2 /* CSTR_EQUAL */;
}

/* A case whose locale this machine does not serve: ExNls refuses the search
   the way Windows 2000 refuses the locale (exnls_names.c: a locale is served
   only when Windows 2000 serves it), and the locale has no name here. */
static void ExpectRefusedLocale(const FINDNLS_CASE *expected, int caseIndex)
{
    int found = FOUND_UNTOUCHED, result;
    WCHAR name[100];
    SetLastError(FINDNLS_ERROR_LEFT_ALONE);
    result = FindNLSString(expected->locale, expected->flags, expected->source, expected->sourceCount,
                           expected->value, expected->valueCount, &found);
    if (result != -1 || found != FOUND_UNTOUCHED || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("unserved locale searched anyway, case", NULL, (DWORD)caseIndex);
    if (LCIDToLocaleName(expected->locale, name, 100, 0) != 0)
        Problem("unserved locale has a name", name, expected->locale);
}

static void CheckFindNls(void)
{
    static const WCHAR strasse[] = { 'S','t','r','a', 0x00DF, 'e', 0 };
    static const WCHAR ss[] = { 's','s', 0 };
    static const WCHAR abc[] = { 'a','b','c', 0 };
    static const WCHAR empty[] = { 0 };
    static const WCHAR unknownName[] = { 'x','x','-','X','X', 0 };
    WCHAR name[100];
    int i, found, result, cases = (int)(sizeof(g_findNlsCases) / sizeof(g_findNlsCases[0]));
    int unservedCases = 0;
    DWORD lastLocale = 0;
    BOOL localeServed = FALSE;

    g_checkFailures = 0;
    for (i = 0; i < cases; i++) {
        const FINDNLS_CASE *expected = &g_findNlsCases[i];
        if (expected->locale != lastLocale) {
            lastLocale = expected->locale;
            localeServed = WindowsServesLocale(expected->locale);
            if (!localeServed) {
                Emit("VISTANLS: INFO locale "); EmitHex(expected->locale);
                Emit(" is not served by this Windows 2000 (its own CompareStringW refuses it):"
                     " its searches must be refused too\n");
            } else if (LCIDToLocaleName(expected->locale, name, 100, 0) == 0) {
                Problem("no name for", NULL, expected->locale);
            }
        }
        if (!localeServed) {
            ExpectRefusedLocale(expected, i);
            unservedCases++;
            continue;
        }
        ExpectFind(expected, NULL, i);
        ExpectFind(expected, name, i);
    }

    /* Vista's errors: the locale, then the arguments (87), then the flags (1004). */
    SetLastError(0);
    if (FindNLSString(0x0009041FUL, FIND_FROMSTART_, abc, 3, abc, 1, &found) != -1 ||
        GetLastError() != ERROR_INVALID_PARAMETER_) Problem("sort ID 9", NULL, GetLastError());
    SetLastError(0);
    if (FindNLSStringEx(unknownName, 0, abc, 3, abc, 1, &found, NULL, NULL, 0) != -1 ||
        GetLastError() != ERROR_INVALID_PARAMETER_) Problem("unknown name", NULL, GetLastError());
    SetLastError(0);
    if (FindNLSString(0x0409, 0, NULL, 0, abc, 1, &found) != -1 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("NULL source", NULL, GetLastError());
    SetLastError(0);
    if (FindNLSString(0x0409, 0, abc, -2, abc, 1, &found) != -1 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("count -2", NULL, GetLastError());
    SetLastError(0);
    if (FindNLSString(0x0409, SORT_STRINGSORT_, abc, 3, abc, 1, &found) != -1 || GetLastError() != ERROR_INVALID_FLAGS_)
        Problem("SORT_STRINGSORT", NULL, GetLastError());
    SetLastError(0);
    if (FindNLSString(0x0409, FIND_FROMSTART_ | FIND_FROMEND_, abc, 3, abc, 1, &found) != -1 ||
        GetLastError() != ERROR_INVALID_FLAGS_) Problem("two directions", NULL, GetLastError());
    SetLastError(0);
    if (FindNLSString(0x0409, NORM_IGNORECASE_ | LINGUISTIC_IGNORECASE_, abc, 3, abc, 1, &found) != -1 ||
        GetLastError() != ERROR_INVALID_FLAGS_) Problem("both case flags", NULL, GetLastError());
    SetLastError(5); found = FOUND_UNTOUCHED;
    if (FindNLSString(0x0409, 0, empty, 0, empty, 0, &found) != 0 || found != 0 || GetLastError() != 0)
        Problem("both empty", NULL, GetLastError());
    found = FOUND_UNTOUCHED;
    if (FindNLSString(0x0409, FIND_ENDSWITH_, abc, 3, empty, 0, &found) != 3 || found != 0)
        Problem("ENDSWITH empty", NULL, (DWORD)found);
    /* By design (exnls_findnls.c): U+00DF expands to its own entry under
       NORM_IGNORENONSPACE, as Windows 2000's CompareStringW expands it. */
    found = FOUND_UNTOUCHED;
    result = FindNLSString(0x0409, FIND_FROMSTART_ | NORM_IGNORENONSPACE_, strasse, -1, ss, -1, &found);
    if (result != 4 || found != 1) Problem("U+00DF under NORM_IGNORENONSPACE", NULL, (DWORD)result);
    Emit("VISTANLS: INFO "); EmitDecimal((DWORD)(cases - unservedCases));
    Emit(" FindNLSString cases checked by LCID and by name, ");
    EmitDecimal((DWORD)unservedCases); Emit(" refused with their unserved locale\n");
    Verdict(g_checkFailures == 0, "findnls", "(FindNLSString, FindNLSStringEx: Vista's answers on Windows 2000's tables)");
}

/*---------------------------------------------------------------------------
  linguistic
---------------------------------------------------------------------------*/
static BOOL SameBytes(const BYTE *a, const BYTE *b, int count)
{
    int i;
    for (i = 0; i < count; i++) if (a[i] != b[i]) return FALSE;
    return TRUE;
}

/* One comparison against Vista's answer, or against the refusal of a locale
   this machine does not serve. */
static void ExpectComparison(const LINGUISTIC_COMPARE_CASE *expected, BOOL served, int caseIndex)
{
    int result;
    DWORD error;
    SetLastError(LINGUISTIC_ERROR_LEFT_ALONE);
    result = CompareStringEx(expected->name, expected->flags, expected->first, expected->firstCount,
                             expected->second, expected->secondCount, NULL, NULL, 0);
    error = GetLastError();
    if (served ? (result != expected->result || error != expected->lastError)
               : (result != 0 || error != ERROR_INVALID_PARAMETER_)) {
        Problem("comparison, case", expected->first, (DWORD)caseIndex);
        Problem("   second / result", expected->second, (DWORD)result);
        Problem("   error", NULL, error);
    }
}

/* One sort key against Vista's: measured, then written. */
static void ExpectSortKey(const LINGUISTIC_SORTKEY_CASE *expected, BOOL served, int caseIndex)
{
    static BYTE key[LINGUISTIC_SORT_KEY_ROOM];
    int measured, written;
    DWORD error;
    SetLastError(LINGUISTIC_ERROR_LEFT_ALONE);
    measured = LCMapStringEx(expected->name, expected->flags, expected->source, expected->sourceCount, NULL, 0,
                             NULL, NULL, 0);
    error = GetLastError();
    if (!served) {
        if (measured != 0 || error != ERROR_INVALID_PARAMETER_) Problem("unserved sort key, case", NULL, (DWORD)caseIndex);
        return;
    }
    written = LCMapStringEx(expected->name, expected->flags, expected->source, expected->sourceCount,
                            (LPWSTR)key, LINGUISTIC_SORT_KEY_ROOM, NULL, NULL, 0);
    if (measured != expected->keyLength || written != expected->keyLength ||
        error != LINGUISTIC_ERROR_LEFT_ALONE || !SameBytes(key, expected->key, expected->keyLength)) {
        Problem("sort key, case", expected->source, (DWORD)caseIndex);
        Problem("   measured", NULL, (DWORD)measured);
        Problem("   written", NULL, (DWORD)written);
    }
}

/* NORM_LINGUISTIC_CASING chooses Vista's variant sort for Turkish and Azeri
   only; Windows 2000 has none, so the request sorts as the locale's own
   sort does -- as Windows 2000's CompareStringW / LCMapStringW sort it. */
static void ExpectLinguisticCasingAccepted(const WCHAR *name, LCID_ locale)
{
    static const WCHAR first[] = { 'S','t','r','a','s','s','e', 0 };
    static const WCHAR second[] = { 'S','T','R','A', 0x00DF, 'E', 0 };
    static const WCHAR dotted[] = { 'i', 0 }, capital[] = { 'I', 0 };
    BYTE a[200], b[200];
    int x, y;
    x = CompareStringEx(name, NORM_LINGUISTIC_CASING_ | NORM_IGNORECASE_, first, -1, second, -1, NULL, NULL, 0);
    y = CompareStringW(locale, NORM_IGNORECASE_, first, -1, second, -1);
    if (x != y || x == 0) Problem("NORM_LINGUISTIC_CASING comparison", name, (DWORD)x);
    x = CompareStringEx(name, NORM_LINGUISTIC_CASING_ | NORM_IGNORECASE_, dotted, 1, capital, 1, NULL, NULL, 0);
    y = CompareStringW(locale, NORM_IGNORECASE_, dotted, 1, capital, 1);
    if (x != y || x == 0) Problem("NORM_LINGUISTIC_CASING i/I", name, (DWORD)x);
    x = LCMapStringEx(name, NORM_LINGUISTIC_CASING_ | LCMAP_SORTKEY_, first, -1, (LPWSTR)a, 200, NULL, NULL, 0);
    y = LCMapStringW(locale, LCMAP_SORTKEY_, first, -1, (LPWSTR)b, 200);
    if (x != y || x == 0 || !SameBytes(a, b, x)) Problem("NORM_LINGUISTIC_CASING sort key", name, (DWORD)x);
}

static void CheckLinguistic(void)
{
    /* Vietnamese: U+00FE "thorn" sorts as "th", a letter of its own there. */
    static const WCHAR thornA[] = { 0x00FE, 'a', 0 }, thornB[] = { 0x00FE, 'b', 0 };
    static const WCHAR tha[] = { 't', 'h', 'a', 0 };
    static const WCHAR abc[] = { 'a','b','c', 0 }, upperAbc[] = { 'A','B','C', 0 };
    static const WCHAR resume[] = { 'r','e','s','u','m','e', 0 };
    static const WCHAR accentedResume[] = { 'R', 0x00E9, 's','u','m', 0x00E9, 0 };
    int i, compareCases = (int)(sizeof(g_linguisticCompareCases) / sizeof(g_linguisticCompareCases[0]));
    int keyCases = (int)(sizeof(g_linguisticSortKeyCases) / sizeof(g_linguisticSortKeyCases[0]));
    int unserved = 0;
    BYTE a[200], b[200];
    DWORD lastLocale = 0;
    BOOL served = FALSE;
    int x, y;

    g_checkFailures = 0;
    for (i = 0; i < compareCases; i++) {
        const LINGUISTIC_COMPARE_CASE *expected = &g_linguisticCompareCases[i];
        if (expected->locale != lastLocale) {
            lastLocale = expected->locale;
            served = WindowsServesLocale(expected->locale);
            if (!served) {
                Emit("VISTANLS: INFO locale "); EmitHex(expected->locale);
                Emit(" is not served by this Windows 2000: its comparisons and keys must be refused\n");
            }
        }
        if (!served) unserved++;
        ExpectComparison(expected, served, i);
    }
    lastLocale = 0;
    for (i = 0; i < keyCases; i++) {
        const LINGUISTIC_SORTKEY_CASE *expected = &g_linguisticSortKeyCases[i];
        if (expected->locale != lastLocale) {
            lastLocale = expected->locale;
            served = WindowsServesLocale(expected->locale);
        }
        if (!served) unserved++;
        ExpectSortKey(expected, served, i);
    }

    /* The flags themselves, in English. */
    if (CompareStringEx(L"en-US", LINGUISTIC_IGNORECASE_, abc, -1, upperAbc, -1, NULL, NULL, 0) != 2)
        Problem("LINGUISTIC_IGNORECASE abc/ABC", NULL, 0);
    if (CompareStringEx(L"en-US", LINGUISTIC_IGNOREDIACRITIC_, accentedResume, -1, resume, -1, NULL, NULL, 0) != 3)
        Problem("LINGUISTIC_IGNOREDIACRITIC keeps case", NULL, 0);
    if (CompareStringEx(L"en-US", LINGUISTIC_IGNORECASE_ | LINGUISTIC_IGNOREDIACRITIC_, accentedResume, -1, resume, -1,
                        NULL, NULL, 0) != 2)
        Problem("both linguistic flags", NULL, 0);
    x = LCMapStringEx(L"en-US", LCMAP_SORTKEY_ | LINGUISTIC_IGNORECASE_ | LINGUISTIC_IGNOREDIACRITIC_, accentedResume,
                      -1, (LPWSTR)a, 200, NULL, NULL, 0);
    y = LCMapStringEx(L"en-US", LCMAP_SORTKEY_ | LINGUISTIC_IGNORECASE_ | LINGUISTIC_IGNOREDIACRITIC_, resume, -1,
                      (LPWSTR)b, 200, NULL, NULL, 0);
    if (x == 0 || x != y || !SameBytes(a, b, x)) Problem("linguistic sort keys", NULL, (DWORD)x);

    /* Vietnamese thorn (exnls_compare.c's header). */
    if (WindowsServesLocale(0x042A)) {
        if (CompareStringEx(L"vi-VN", LINGUISTIC_IGNORECASE_, thornA, -1, tha, -1, NULL, NULL, 0) != 2)
            Problem("vi-VN thorn-a / tha", NULL, 0);
        if (CompareStringEx(L"vi-VN", LINGUISTIC_IGNORECASE_, thornA, -1, thornA, -1, NULL, NULL, 0) != 2)
            Problem("vi-VN thorn-a / itself", NULL, 0);
        if (CompareStringEx(L"vi-VN", LINGUISTIC_IGNORECASE_, thornA, -1, thornB, -1, NULL, NULL, 0) != 1 ||
            CompareStringEx(L"vi-VN", LINGUISTIC_IGNORECASE_, thornB, -1, thornA, -1, NULL, NULL, 0) != 3)
            Problem("vi-VN thorn-a / thorn-b", NULL, 0);
    }

    /* NORM_LINGUISTIC_CASING, as .NET Framework 4 passes it everywhere. */
    ExpectLinguisticCasingAccepted(L"en-US", 0x0409);
    ExpectLinguisticCasingAccepted(L"de-DE", 0x0407);
    if (WindowsServesLocale(0x041F)) ExpectLinguisticCasingAccepted(L"tr-TR", 0x041F);

    /* Vista's errors: the flags (1004), then the room for a key (122). */
    SetLastError(0);
    if (CompareStringEx(L"en-US", NORM_IGNORECASE_ | LINGUISTIC_IGNORECASE_, abc, -1, abc, -1, NULL, NULL, 0) != 0 ||
        GetLastError() != ERROR_INVALID_FLAGS_) Problem("both case flags", NULL, GetLastError());
    SetLastError(0);
    if (CompareStringEx(L"en-US", NORM_IGNORENONSPACE_ | LINGUISTIC_IGNOREDIACRITIC_, abc, -1, abc, -1, NULL, NULL, 0)
        != 0 || GetLastError() != ERROR_INVALID_FLAGS_) Problem("both diacritic flags", NULL, GetLastError());
    SetLastError(0);
    if (LCMapStringEx(L"en-US", LCMAP_LOWERCASE_ | LINGUISTIC_IGNORECASE_, abc, -1, (LPWSTR)a, 100, NULL, NULL, 0) != 0 ||
        GetLastError() != ERROR_INVALID_FLAGS_) Problem("linguistic flag without a key", NULL, GetLastError());
    SetLastError(0);
    if (LCMapStringEx(L"en-US", LCMAP_SORTKEY_ | LINGUISTIC_IGNORECASE_, abc, -1, (LPWSTR)a, 3, NULL, NULL, 0) != 0 ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER_) Problem("key room", NULL, GetLastError());

    Emit("VISTANLS: INFO "); EmitDecimal((DWORD)(compareCases + keyCases - unserved));
    Emit(" linguistic comparisons and sort keys checked, "); EmitDecimal((DWORD)unserved);
    Emit(" refused with their unserved locale\n");
    Verdict(g_checkFailures == 0, "linguistic",
            "(CompareStringEx / LCMapStringEx with Vista's linguistic flags: Vista's answers on Windows 2000's tables)");
}

/*---------------------------------------------------------------------------
  ordinal
---------------------------------------------------------------------------*/
/* CompareStringOrdinal against Windows 2000's RtlCompareUnicodeString, which
   upper-cases every code unit with the same RtlUpcaseUnicodeChar: the same
   order, so the same sign. */
static void ExpectOrdinal(const WCHAR *a, int aCount, const WCHAR *b, int bCount, BOOL ignoreCase)
{
    UNICODE_STRING_ first, second;
    LONG reference;
    int expected, result;
    first.Buffer = (PWSTR)a;  first.Length = first.MaximumLength = (USHORT)(aCount * sizeof(WCHAR));
    second.Buffer = (PWSTR)b; second.Length = second.MaximumLength = (USHORT)(bCount * sizeof(WCHAR));
    reference = RtlCompareUnicodeString(&first, &second, (BOOLEAN)ignoreCase);
    expected = reference < 0 ? 1 : reference > 0 ? 3 : 2;
    result = CompareStringOrdinal(a, aCount, b, bCount, ignoreCase);
    if (result != expected) {
        Problem("CompareStringOrdinal", a, (DWORD)result);
        Problem("   against", b, (DWORD)expected);
    }
    if (aCount == TextLength(a) && bCount == TextLength(b) &&
        CompareStringOrdinal(a, -1, b, -1, ignoreCase) != expected)
        Problem("CompareStringOrdinal by -1", a, (DWORD)ignoreCase);
}

static void CheckOrdinal(void)
{
    static const WCHAR *const strings[] = {
        L"", L"a", L"A", L"abc", L"ABC", L"abd", L"ab", L"Abc", L"file.txt", L"FILE.TXT", L"file_1", L"File-1",
        L"\x00E9t\x00E9", L"\x00C9T\x00C9", L"\x00DF", L"SS", L"ss", L"\x00FF", L"\x0178",
        L"\x03C3\x03B1", L"\x03A3\x0391", L"\x03C2", L"\x0439\x0451", L"\x0419\x0401",
        L"\x0561", L"\x0531", L"\x10D0", L"\x10A0", L"\x0131", L"\x0130", L"i", L"I",
        L"\xFF41\xFF42", L"\xFF21\xFF22", L"\x3042", L"\x4E00", L"\xAC00", L"\x2170", L"\x2160",
        L"\x24D0", L"\x24B6", L"z{", L"Z[", L"`", L"@",
    };
    static const WCHAR abc[] = { 'a','b','c', 0 }, upperAbc[] = { 'A','B','C', 0 };
    int count = (int)(sizeof(strings) / sizeof(strings[0])), i, j, compared = 0;

    g_checkFailures = 0;
    for (i = 0; i < count; i++) {
        for (j = 0; j < count; j++) {
            int aLength = TextLength(strings[i]), bLength = TextLength(strings[j]);
            ExpectOrdinal(strings[i], aLength, strings[j], bLength, FALSE);
            ExpectOrdinal(strings[i], aLength, strings[j], bLength, TRUE);
            if (aLength > 1) ExpectOrdinal(strings[i], aLength - 1, strings[j], bLength, TRUE);
            compared += aLength > 1 ? 3 : 2;
        }
    }
    /* Vista's errors (ERROR_INVALID_PARAMETER). */
    SetLastError(0);
    if (CompareStringOrdinal(abc, -1, upperAbc, -1, 2) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("bIgnoreCase 2", NULL, GetLastError());
    SetLastError(0);
    if (CompareStringOrdinal(NULL, -1, abc, -1, TRUE) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("NULL string", NULL, GetLastError());
    SetLastError(0);
    if (CompareStringOrdinal(abc, -2, abc, 3, TRUE) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("count -2", NULL, GetLastError());
    if (CompareStringOrdinal(abc, 0, upperAbc, 0, FALSE) != 2) Problem("two empty counts", NULL, 0);
    Emit("VISTANLS: INFO "); EmitDecimal((DWORD)compared);
    Emit(" ordinal comparisons checked against Windows 2000's RtlCompareUnicodeString\n");
    Verdict(g_checkFailures == 0, "ordinal", "(CompareStringOrdinal: the operating system's upper case; Vista's errors)");
}

/*---------------------------------------------------------------------------
  enumex
---------------------------------------------------------------------------*/
#define ENUM_LIST_UNITS     6000
#define ENUM_LIST_VALUES    200
#define ENUM_ALL_CALENDARS_ 0xFFFFFFFFUL
#define CAL_ICALINTVALUE_   0x01UL
#define CAL_SCALNAME_       0x02UL
#define CAL_SERASTRING_     0x04UL
#define CAL_SSHORTDATE_     0x05UL
#define CAL_SLONGDATE_      0x06UL
#define CAL_SDAYNAME1_      0x07UL
#define CAL_SABBREVMONTHNAME3_ 0x24UL
#define CAL_SYEARMONTH_     0x2FUL
#define CAL_ITWODIGITYEARMAX_ 0x30UL
#define DATE_SHORTDATE_     0x01UL
#define DATE_LONGDATE_      0x02UL
#define DATE_YEARMONTH_     0x08UL

/* What an enumeration delivered: the values, each with its NUL, and their
   calendars; whether every call carried the list's own address as lParam. */
typedef struct _ENUM_LIST {
    WCHAR  text[ENUM_LIST_UNITS];
    int    used;
    DWORD  calendars[ENUM_LIST_VALUES];
    int    count;
    BOOL   wrongParameter;
    BOOL   overflow;
    int    stopAfter;              /* answer FALSE at this value (0: never) */
} ENUM_LIST;

static ENUM_LIST g_byName, g_byLcid, g_nested;
static ENUM_LIST *g_lcidList;      /* where the LCID forms' procedures write */

static void ResetList(ENUM_LIST *list, int stopAfter)
{
    list->used = 0;
    list->count = 0;
    list->wrongParameter = FALSE;
    list->overflow = FALSE;
    list->stopAfter = stopAfter;
}

static BOOL AddValue(ENUM_LIST *list, const WCHAR *value, DWORD calendar)
{
    int length = TextLength(value), i;
    if (list->count >= ENUM_LIST_VALUES || list->used + length + 1 > ENUM_LIST_UNITS) {
        list->overflow = TRUE;
        return FALSE;
    }
    for (i = 0; i <= length; i++) list->text[list->used + i] = value[i];
    list->used += length + 1;
    list->calendars[list->count++] = calendar;
    return list->stopAfter == 0 || list->count < list->stopAfter;
}

static BOOL SameLists(const ENUM_LIST *a, const ENUM_LIST *b)
{
    int i;
    if (a->count != b->count || a->used != b->used || a->overflow || b->overflow) return FALSE;
    for (i = 0; i < a->used; i++) if (a->text[i] != b->text[i]) return FALSE;
    for (i = 0; i < a->count; i++) if (a->calendars[i] != b->calendars[i]) return FALSE;
    return TRUE;
}

static BOOL CALLBACK DateByName(LPWSTR format, DWORD calendar, LPARAM parameter)
{
    ENUM_LIST *list = (ENUM_LIST *)parameter;
    if (list != &g_byName) { g_byName.wrongParameter = TRUE; return FALSE; }
    return AddValue(list, format, calendar);
}

static BOOL CALLBACK DateByLcid(LPWSTR format, DWORD calendar) { return AddValue(g_lcidList, format, calendar); }

static BOOL CALLBACK TimeByName(LPWSTR format, LPARAM parameter)
{
    ENUM_LIST *list = (ENUM_LIST *)parameter;
    if (list != &g_byName && list != &g_nested) { g_byName.wrongParameter = TRUE; return FALSE; }
    return AddValue(list, format, 0);
}

static BOOL CALLBACK TimeByLcid(LPWSTR format) { return AddValue(g_lcidList, format, 0); }

static BOOL CALLBACK CalendarByName(LPWSTR value, DWORD calendar, LPWSTR reserved, LPARAM parameter)
{
    ENUM_LIST *list = (ENUM_LIST *)parameter;
    if (list != &g_byName || reserved != NULL) { g_byName.wrongParameter = TRUE; return FALSE; }
    return AddValue(list, value, calendar);
}

static BOOL CALLBACK CalendarByLcid(LPWSTR value, DWORD calendar) { return AddValue(g_lcidList, value, calendar); }

/* A date-format procedure that enumerates the time formats by name inside
   itself, with another lParam: both lists must come out right. */
static BOOL CALLBACK DateWithNestedTimes(LPWSTR format, DWORD calendar, LPARAM parameter)
{
    ENUM_LIST *list = (ENUM_LIST *)parameter;
    if (list != &g_byName) { g_byName.wrongParameter = TRUE; return FALSE; }
    ResetList(&g_nested, 0);
    if (!EnumTimeFormatsEx(TimeByName, L"en-US", 0, (LPARAM)&g_nested) || g_nested.count == 0)
        g_byName.wrongParameter = TRUE;
    return AddValue(list, format, calendar);
}

static void CompareEnumerations(const WCHAR *what, const WCHAR *name, BOOL byName, BOOL byLcid)
{
    if (!byName || !byLcid || !SameLists(&g_byName, &g_byLcid) || g_byName.wrongParameter || g_byName.count == 0) {
        Problem("enumeration by name differs from the LCID form:", what, (DWORD)g_byName.count);
        Problem("   locale / values by LCID", name, (DWORD)g_byLcid.count);
    }
}

static void CheckEnumerationsOf(const WCHAR *name, LCID_ locale)
{
    static const DWORD dateFlags[] = { 0, DATE_SHORTDATE_, DATE_LONGDATE_, DATE_YEARMONTH_ };
    static const DWORD calendarTypes[] = { CAL_ICALINTVALUE_, CAL_SCALNAME_, CAL_SERASTRING_, CAL_SSHORTDATE_,
                                           CAL_SLONGDATE_, CAL_SDAYNAME1_, CAL_SABBREVMONTHNAME3_,
                                           CAL_SYEARMONTH_, CAL_ITWODIGITYEARMAX_ };
    static const DWORD calendars[] = { ENUM_ALL_CALENDARS_, 1 };
    WCHAR expected[80];
    int i, j, k, offset;
    BOOL x, y;

    g_lcidList = &g_byLcid;
    for (i = 0; i < (int)(sizeof(dateFlags) / sizeof(dateFlags[0])); i++) {
        ResetList(&g_byName, 0); ResetList(&g_byLcid, 0);
        x = EnumDateFormatsExEx(DateByName, name, dateFlags[i], (LPARAM)&g_byName);
        y = EnumDateFormatsExW(DateByLcid, locale, dateFlags[i]);
        CompareEnumerations(L"date formats", name, x, y);
    }
    ResetList(&g_byName, 0); ResetList(&g_byLcid, 0);
    x = EnumTimeFormatsEx(TimeByName, name, 0, (LPARAM)&g_byName);
    y = EnumTimeFormatsW(TimeByLcid, locale, 0);
    CompareEnumerations(L"time formats", name, x, y);
    for (j = 0; j < (int)(sizeof(calendars) / sizeof(calendars[0])); j++) {
        for (i = 0; i < (int)(sizeof(calendarTypes) / sizeof(calendarTypes[0])); i++) {
            ResetList(&g_byName, 0); ResetList(&g_byLcid, 0);
            x = EnumCalendarInfoExEx(CalendarByName, name, calendars[j], NULL, calendarTypes[i], (LPARAM)&g_byName);
            y = EnumCalendarInfoExW(CalendarByLcid, locale, calendars[j], calendarTypes[i]);
            /* An era string enumerates nothing in a calendar without eras. */
            if (calendarTypes[i] == CAL_SERASTRING_ && g_byLcid.count == 0 && x && y) continue;
            CompareEnumerations(L"calendar information", name, x, y);
        }
    }
    /* Vista's types: every calendar of the locale, the name GetCalendarInfoEx gives. */
    for (k = 0; k < 7; k++) {
        ResetList(&g_byName, 0); ResetList(&g_byLcid, 0);
        x = EnumCalendarInfoExEx(CalendarByName, name, ENUM_ALL_CALENDARS_, NULL, 0x31 + (DWORD)k, (LPARAM)&g_byName);
        y = EnumCalendarInfoExW(CalendarByLcid, locale, ENUM_ALL_CALENDARS_, CAL_ICALINTVALUE_);
        if (!x || !y || g_byName.count != g_byLcid.count || g_byName.count == 0 || g_byName.wrongParameter) {
            Problem("CAL_SSHORTESTDAYNAMEn: calendars", name, (DWORD)g_byName.count);
            continue;
        }
        for (i = 0, offset = 0; i < g_byName.count; i++) {
            if (g_byName.calendars[i] != g_byLcid.calendars[i] ||
                GetCalendarInfoEx(name, g_byName.calendars[i], NULL, 0x31 + (DWORD)k, expected, 80, NULL) == 0 ||
                !SameText(&g_byName.text[offset], expected))
                Problem("CAL_SSHORTESTDAYNAMEn: name", &g_byName.text[offset], g_byName.calendars[i]);
            offset += TextLength(&g_byName.text[offset]) + 1;
        }
    }
}

static void CheckEnumEx(void)
{
    static const struct { const WCHAR *name; LCID_ locale; } locales[] = {
        { L"en-US", 0x0409 }, { L"de-DE", 0x0407 }, { L"ja-JP", 0x0411 }, { L"ko-KR", 0x0412 },
        { L"zh-TW", 0x0404 }, { L"th-TH", 0x041E }, { L"ar-SA", 0x0401 }, { L"he-IL", 0x040D },
        { L"", 0x007F },
    };
    int i, checked = 0;

    g_checkFailures = 0;
    for (i = 0; i < (int)(sizeof(locales) / sizeof(locales[0])); i++) {
        if (locales[i].locale != 0x007F && !WindowsServesLocale(locales[i].locale)) {
            Emit("VISTANLS: INFO locale "); EmitHex(locales[i].locale);
            Emit(" is not served by this Windows 2000: its enumerations are not compared\n");
            continue;
        }
        CheckEnumerationsOf(locales[i].name, locales[i].locale);
        checked++;
    }
    CheckEnumerationsOf(NULL, GetUserDefaultLCID());

    /* A procedure's FALSE stops the enumeration. */
    ResetList(&g_byName, 1);
    if (!EnumCalendarInfoExEx(CalendarByName, L"en-US", ENUM_ALL_CALENDARS_, NULL, CAL_SDAYNAME1_ + 1,
                              (LPARAM)&g_byName) && GetLastError() != 0)
        Problem("stopped enumeration failed", NULL, GetLastError());
    if (g_byName.count != 1) Problem("FALSE did not stop", NULL, (DWORD)g_byName.count);
    /* An enumeration inside a procedure, with its own lParam. */
    ResetList(&g_byName, 0);
    if (!EnumDateFormatsExEx(DateWithNestedTimes, L"en-US", DATE_LONGDATE_, (LPARAM)&g_byName) ||
        g_byName.wrongParameter || g_byName.count == 0)
        Problem("nested enumeration", NULL, (DWORD)g_byName.count);

    /* Vista's errors. */
    SetLastError(0);
    if (EnumDateFormatsExEx(NULL, L"en-US", 0, 0) || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("date: NULL procedure", NULL, GetLastError());
    SetLastError(0);
    if (EnumDateFormatsExEx(DateByName, L"xx-YY", 0, 0) || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("date: unknown name", NULL, GetLastError());
    SetLastError(0);
    if (EnumDateFormatsExEx(DateByName, L"en-US", 4, 0) || GetLastError() != ERROR_INVALID_FLAGS_)
        Problem("date: DATE_USE_ALT_CALENDAR", NULL, GetLastError());
    SetLastError(0);
    if (EnumTimeFormatsEx(TimeByName, L"en-US", 2, 0) || GetLastError() != ERROR_INVALID_FLAGS_)
        Problem("time: a flag", NULL, GetLastError());
    SetLastError(0);
    if (EnumCalendarInfoExEx(CalendarByName, L"en-US", 1, L"x", CAL_SCALNAME_, 0) ||
        GetLastError() != ERROR_INVALID_PARAMETER_) Problem("calendar: lpReserved", NULL, GetLastError());
    SetLastError(0);
    if (EnumCalendarInfoExEx(CalendarByName, L"en-US", 3, NULL, CAL_SCALNAME_, 0) ||
        GetLastError() != ERROR_INVALID_PARAMETER_) Problem("calendar: Japanese in English", NULL, GetLastError());
    SetLastError(0);
    if (EnumCalendarInfoExEx(CalendarByName, L"en-US", 1, NULL, 0, 0) || GetLastError() != ERROR_INVALID_FLAGS_)
        Problem("calendar: type 0", NULL, GetLastError());
    SetLastError(0);
    if (EnumCalendarInfoExEx(CalendarByName, L"en-US", 1, NULL, 0x38, 0) || GetLastError() != ERROR_INVALID_FLAGS_)
        Problem("calendar: type 0x38", NULL, GetLastError());
    Emit("VISTANLS: INFO "); EmitDecimal((DWORD)checked);
    Emit(" locales and the user's enumerated by name and by LCID\n");
    Verdict(g_checkFailures == 0, "enumex",
            "(EnumDateFormatsExEx, EnumTimeFormatsEx, EnumCalendarInfoExEx: the LCID forms' values with the lParam)");
}

/*---------------------------------------------------------------------------
  duration
---------------------------------------------------------------------------*/
/* 1 day, 2 hours, 3 minutes, 4.5678 seconds, in 100-nanosecond ticks. */
#define SAMPLE_DURATION_TICKS 937845678000ULL

static void ExpectDuration(const WCHAR *picture, const WCHAR *expected)
{
    WCHAR out[100];
    int result = GetDurationFormatEx(L"en-US", 0, NULL, SAMPLE_DURATION_TICKS, picture, out, 100);
    if (result != TextLength(expected) + 1 || !SameText(out, expected)) Problem("GetDurationFormatEx", picture, (DWORD)result);
    if (GetDurationFormatEx(L"en-US", 0, NULL, SAMPLE_DURATION_TICKS, picture, NULL, 0) != result)
        Problem("GetDurationFormatEx size", picture, (DWORD)result);
}

static void CheckDuration(void)
{
    static const SYSTEMTIME sample = { 0, 0, 0, 1, 2, 3, 4, 567 };   /* wDay 1, 02:03:04.567 */
    WCHAR out[100], other[100], picture[100];
    int result;

    g_checkFailures = 0;
    ExpectDuration(L"d hh:mm:ss.fff", L"1 02:03:04.567");
    ExpectDuration(L"h:mm", L"26:03");
    ExpectDuration(L"HH:mm:ss", L"26:03:04");
    ExpectDuration(L"m", L"1563");
    ExpectDuration(L"s.ff", L"93784.56");
    ExpectDuration(L"ss.fffffffff", L"93784.567800000");    /* no minutes: the seconds are not bounded */
    ExpectDuration(L"fffffffff", L"93784567800000");
    ExpectDuration(L"'Time: 'hh'h'", L"Time: 26h");
    ExpectDuration(L"''h' o''clock'", L"26 o'clock");
    ExpectDuration(L"dd", L"01");
    ExpectDuration(L"", L"");
    /* A SYSTEMTIME, by LCID and by name. */
    result = GetDurationFormat(0x0409, 0, &sample, 0, L"d hh:mm:ss.fff", out, 100);
    if (result != 15 || !SameText(out, L"1 02:03:04.567")) Problem("GetDurationFormat SYSTEMTIME", out, (DWORD)result);
    /* The locale's own picture (LOCALE_SDURATION), for a few locales. */
    {
        static const struct { const WCHAR *name; LCID_ locale; } locales[] = {
            { L"en-US", 0x0409 }, { L"de-DE", 0x0407 }, { L"ja-JP", 0x0411 }, { L"", 0x007F },
        };
        int i;
        for (i = 0; i < (int)(sizeof(locales) / sizeof(locales[0])); i++) {
            if (GetLocaleInfoEx(locales[i].name, LOCALE_SDURATION_, picture, 100) == 0) {
                Problem("LOCALE_SDURATION", locales[i].name, GetLastError());
                continue;
            }
            result = GetDurationFormatEx(locales[i].name, 0, NULL, SAMPLE_DURATION_TICKS, NULL, out, 100);
            if (result == 0 || GetDurationFormatEx(locales[i].name, 0, NULL, SAMPLE_DURATION_TICKS, picture, other, 100)
                != result || !SameText(out, other))
                Problem("the locale's picture", locales[i].name, (DWORD)result);
            if (GetDurationFormat(locales[i].locale, 0, NULL, SAMPLE_DURATION_TICKS, NULL, other, 100) != result ||
                !SameText(out, other))
                Problem("GetDurationFormat by LCID", locales[i].name, (DWORD)result);
        }
    }
    /* Vista's errors. */
    SetLastError(0);
    if (GetDurationFormatEx(L"en-US", 0, &sample, 5, NULL, out, 100) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("both durations", NULL, GetLastError());
    SetLastError(0);
    if (GetDurationFormatEx(L"en-US", 0, NULL, 5, NULL, out, -1) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("negative size", NULL, GetLastError());
    SetLastError(0);
    if (GetDurationFormatEx(L"en-US", 0, NULL, 5, NULL, NULL, 10) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("no buffer", NULL, GetLastError());
    SetLastError(0);
    if (GetDurationFormatEx(L"xx-YY", 0, NULL, 5, NULL, out, 100) != 0 || GetLastError() != ERROR_INVALID_PARAMETER_)
        Problem("unknown name", NULL, GetLastError());
    SetLastError(0);
    if (GetDurationFormatEx(L"en-US", 0x80000000UL, NULL, 5, NULL, out, 100) != 0 ||
        GetLastError() != ERROR_INVALID_FLAGS_) Problem("LOCALE_NOUSEROVERRIDE", NULL, GetLastError());
    SetLastError(0);
    if (GetDurationFormatEx(L"en-US", 0, NULL, SAMPLE_DURATION_TICKS, L"hh:mm", out, 5) != 0 ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER_) Problem("short buffer", NULL, GetLastError());
    if (GetDurationFormatEx(L"en-US", 0x40000000UL, NULL, SAMPLE_DURATION_TICKS, L"hh:mm", out, 6) != 6 ||
        !SameText(out, L"26:03")) Problem("LOCALE_USE_CP_ACP, exact size", out, 0);
    Verdict(g_checkFailures == 0, "duration", "(GetDurationFormat, GetDurationFormatEx: Vista's pictures and errors)");
}

void start(void)
{
    Emit("VISTANLS: START\n");
    CheckNames();
    CheckEveryLocale();
    CheckVistaTypes();
    CheckDefaults();
    CheckResolve();
    CheckEnum();
    CheckFormats();
    CheckCalendar();
    CheckNlsVersion();
    CheckUiLanguages();
    CheckFindNls();
    CheckLinguistic();
    CheckOrdinal();
    CheckEnumEx();
    CheckDuration();
    Emit("VISTANLS: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
