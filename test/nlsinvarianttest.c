/*===========================================================================
  nlsinvarianttest.c -- on-target test of Windows XP's invariant locale
                        (LOCALE_INVARIANT, LCID 0x007F) on Windows 2000 +
                        ExWrapper.

  Windows XP introduced the invariant locale: a locale that belongs to no
  language or country, whose data never changes with user settings, and
  whose sorting is Windows' default table. Programs written for XP pass it to
  CompareString, LCMapString, GetLocaleInfo and the formatting functions
  whenever a result must not depend on the user's language -- Office 2010,
  for one, compares its licence policy values ("KMS", "MAK", ...) and COM
  server names ("mscoree.dll") with CompareString(LOCALE_INVARIANT, ...).
  Windows 2000 has no such locale: every one of those calls fails there with
  ERROR_INVALID_PARAMETER, so a comparison never matches.

  ExWrapper's kernel32 redirects the locale functions to ExNls, which
  implements the invariant locale the way Windows XP defines it
  (modules/exnls: exnls_localeinfo.c, exnls_sorting.c, exnls_formats.c,
  exnls_enum.c, with Windows XP's data in exnls_invariant_data.c). This
  program checks, on the installed system, that every locale function
  answers for LOCALE_INVARIANT exactly as Windows XP SP3 does:

    * locale-info:   GetLocaleInfoW/A for every locale type Windows XP knows
                     (strings, LOCALE_RETURN_NUMBER, LOCALE_USE_CP_ACP, the
                     size query and the too-small buffer);
    * validity:      IsValidLocale and ConvertDefaultLocale for the invariant
                     locale and for neighbours that are NOT valid locales;
    * sorting:       CompareStringW/A and LCMapStringW/A give, for the
                     invariant locale, the same answers as for the default
                     sort table (English, 0x0409), flag by flag -- a relative
                     check, so it holds on every language edition and with
                     Windows 2000's own sort tables;
    * string-types:  GetStringTypeExA/GetStringTypeA (the ANSI forms convert
                     with the invariant locale's code page, 1252);
    * formats:       GetNumberFormat, GetCurrencyFormat, GetDateFormat and
                     GetTimeFormat (W and A) with the locale's own formats and
                     with explicit ones;
    * calendar:      GetCalendarInfoW/A and the Enum*Formats / EnumCalendarInfo
                     enumerations.

  The expected values are Windows XP SP3's own answers, recorded by running
  this program in its "dump" mode on Windows XP (see test/nlsinvariant_xp.h
  and tools/nlsinvariant_reference.py, which turns such a dump into that
  header) -- but for the types Windows Vista added (LOCALE_SNAME ..
  LOCALE_SLANGDISPLAYNAME, CAL_SSHORTESTDAYNAME1), which Windows XP refuses
  with ERROR_INVALID_FLAGS and ExWrapper answers for every locale with
  Windows Vista SP2's data (DEFERRED_LOWLEVEL.md B20): for those the
  expected values are Vista's answers for the invariant locale
  (g_vistaInvariantAnswers, the same values test/host/exnls_hosttest.py
  holds ExNls to). Run with the argument "dump" it prints every observation
  as "NLSINV: <key>=<value>" instead of judging it.

  Results go to the console and to COM1: "NLSINV: PASS|FAIL <group> ..."
  lines, then "NLSINV: RESULT pass=<n> fail=<m>"; the exit code is the number
  of failed checks. Nothing here depends on the machine's language, paths or
  user settings (every locale-dependent call names its locale explicitly).
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  The Win32 locale API (winnls.h), declared here because the build has no
  SDK headers.
---------------------------------------------------------------------------*/
typedef DWORD LCID;
typedef DWORD LCTYPE;
typedef DWORD CALID;
typedef DWORD CALTYPE;

typedef struct _NUMBERFMTW {
    UINT   NumDigits;
    UINT   LeadingZero;
    UINT   Grouping;
    LPWSTR lpDecimalSep;
    LPWSTR lpThousandSep;
    UINT   NegativeOrder;
} NUMBERFMTW;

typedef struct _CURRENCYFMTW {
    UINT   NumDigits;
    UINT   LeadingZero;
    UINT   Grouping;
    LPWSTR lpDecimalSep;
    LPWSTR lpThousandSep;
    UINT   NegativeOrder;
    UINT   PositiveOrder;
    LPWSTR lpCurrencySymbol;
} CURRENCYFMTW;

typedef BOOL (CALLBACK *DATEFMT_ENUMPROCW)(LPWSTR format);
typedef BOOL (CALLBACK *DATEFMT_ENUMPROCEXW)(LPWSTR format, CALID calendar);
typedef BOOL (CALLBACK *TIMEFMT_ENUMPROCW)(LPWSTR format);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCW)(LPWSTR info);
typedef BOOL (CALLBACK *CALINFO_ENUMPROCEXW)(LPWSTR info, CALID calendar);

__declspec(dllimport) int  WINAPI GetLocaleInfoW(LCID, LCTYPE, LPWSTR, int);
__declspec(dllimport) int  WINAPI GetLocaleInfoA(LCID, LCTYPE, LPSTR, int);
__declspec(dllimport) BOOL WINAPI IsValidLocale(LCID, DWORD);
__declspec(dllimport) LCID WINAPI ConvertDefaultLocale(LCID);
__declspec(dllimport) int  WINAPI CompareStringW(LCID, DWORD, LPCWSTR, int, LPCWSTR, int);
__declspec(dllimport) int  WINAPI CompareStringA(LCID, DWORD, LPCSTR, int, LPCSTR, int);
__declspec(dllimport) int  WINAPI LCMapStringW(LCID, DWORD, LPCWSTR, int, LPWSTR, int);
__declspec(dllimport) int  WINAPI LCMapStringA(LCID, DWORD, LPCSTR, int, LPSTR, int);
__declspec(dllimport) BOOL WINAPI GetStringTypeExA(LCID, DWORD, LPCSTR, int, WORD *);
__declspec(dllimport) BOOL WINAPI GetStringTypeA(LCID, DWORD, LPCSTR, int, WORD *);
__declspec(dllimport) BOOL WINAPI GetStringTypeExW(LCID, DWORD, LPCWSTR, int, WORD *);
__declspec(dllimport) int  WINAPI GetNumberFormatW(LCID, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int);
__declspec(dllimport) int  WINAPI GetNumberFormatA(LCID, DWORD, LPCSTR, const void *, LPSTR, int);
__declspec(dllimport) int  WINAPI GetCurrencyFormatW(LCID, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int);
__declspec(dllimport) int  WINAPI GetCurrencyFormatA(LCID, DWORD, LPCSTR, const void *, LPSTR, int);
__declspec(dllimport) int  WINAPI GetDateFormatW(LCID, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
__declspec(dllimport) int  WINAPI GetDateFormatA(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int);
__declspec(dllimport) int  WINAPI GetTimeFormatW(LCID, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
__declspec(dllimport) int  WINAPI GetTimeFormatA(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int);
__declspec(dllimport) int  WINAPI GetCalendarInfoW(LCID, CALID, CALTYPE, LPWSTR, int, LPDWORD);
__declspec(dllimport) int  WINAPI GetCalendarInfoA(LCID, CALID, CALTYPE, LPSTR, int, LPDWORD);
__declspec(dllimport) BOOL WINAPI EnumDateFormatsW(DATEFMT_ENUMPROCW, LCID, DWORD);
__declspec(dllimport) BOOL WINAPI EnumDateFormatsExW(DATEFMT_ENUMPROCEXW, LCID, DWORD);
__declspec(dllimport) BOOL WINAPI EnumTimeFormatsW(TIMEFMT_ENUMPROCW, LCID, DWORD);
__declspec(dllimport) BOOL WINAPI EnumCalendarInfoW(CALINFO_ENUMPROCW, LCID, CALID, CALTYPE);
__declspec(dllimport) BOOL WINAPI EnumCalendarInfoExW(CALINFO_ENUMPROCEXW, LCID, CALID, CALTYPE);
typedef BOOL (CALLBACK *ENUMPROCA)(LPSTR text);
typedef BOOL (CALLBACK *ENUMPROCEXA)(LPSTR text, CALID calendar);
__declspec(dllimport) BOOL WINAPI EnumDateFormatsA(ENUMPROCA, LCID, DWORD);
__declspec(dllimport) BOOL WINAPI EnumDateFormatsExA(ENUMPROCEXA, LCID, DWORD);
__declspec(dllimport) BOOL WINAPI EnumTimeFormatsA(ENUMPROCA, LCID, DWORD);
__declspec(dllimport) BOOL WINAPI EnumCalendarInfoA(ENUMPROCA, LCID, CALID, CALTYPE);
__declspec(dllimport) BOOL WINAPI EnumCalendarInfoExA(ENUMPROCEXA, LCID, CALID, CALTYPE);

__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

/* Locales. */
#define LOCALE_INVARIANT_ID         0x007FUL  /* LANG_INVARIANT, SUBLANG_NEUTRAL, SORT_DEFAULT */
#define LOCALE_ENGLISH_US_ID        0x0409UL  /* the default sort table, no exceptions        */

/* GetLocaleInfo flags, and the one binary locale type. */
#define LOCALE_FONTSIGNATURE_TYPE   0x00000058UL
#define LOCALE_NOUSEROVERRIDE_FLAG  0x80000000UL
#define LOCALE_USE_CP_ACP_FLAG      0x40000000UL
#define LOCALE_RETURN_NUMBER_FLAG   0x20000000UL

/* IsValidLocale flags. */
#define LCID_INSTALLED_FLAG         0x00000001UL
#define LCID_SUPPORTED_FLAG         0x00000002UL

/* CompareString / LCMapString flags. */
#define NORM_IGNORECASE_FLAG        0x00000001UL
#define NORM_IGNORENONSPACE_FLAG    0x00000002UL
#define NORM_IGNORESYMBOLS_FLAG     0x00000004UL
#define NORM_IGNOREKANATYPE_FLAG    0x00010000UL
#define NORM_IGNOREWIDTH_FLAG       0x00020000UL
#define SORT_STRINGSORT_FLAG        0x00001000UL
#define LCMAP_LOWERCASE_FLAG        0x00000100UL
#define LCMAP_UPPERCASE_FLAG        0x00000200UL
#define LCMAP_SORTKEY_FLAG          0x00000400UL
#define LCMAP_BYTEREV_FLAG          0x00000800UL
#define LCMAP_HIRAGANA_FLAG         0x00100000UL
#define LCMAP_KATAKANA_FLAG         0x00200000UL
#define LCMAP_HALFWIDTH_FLAG        0x00400000UL
#define LCMAP_FULLWIDTH_FLAG        0x00800000UL
#define LCMAP_LINGUISTIC_CASING_FLAG 0x01000000UL

/* GetStringType info types. */
#define CT_CTYPE1_TYPE              1UL
#define CT_CTYPE2_TYPE              2UL
#define CT_CTYPE3_TYPE              4UL

/* Date/time format flags. */
#define DATE_SHORTDATE_FLAG         0x00000001UL
#define DATE_LONGDATE_FLAG          0x00000002UL
#define DATE_USE_ALT_CALENDAR_FLAG  0x00000004UL
#define DATE_YEARMONTH_FLAG         0x00000008UL
#define TIME_NOMINUTESORSECONDS_FLAG 0x00000001UL
#define TIME_NOSECONDS_FLAG         0x00000002UL
#define TIME_NOTIMEMARKER_FLAG      0x00000004UL
#define TIME_FORCE24HOURFORMAT_FLAG 0x00000008UL

/* Calendars. */
#define CAL_GREGORIAN_ID            1UL
#define ENUM_ALL_CALENDARS_ID       0xFFFFFFFFUL
#define CAL_RETURN_NUMBER_FLAG      0x20000000UL
#define CAL_ICALINTVALUE_TYPE       0x00000001UL
#define CAL_SCALNAME_TYPE           0x00000002UL
#define CAL_SSHORTDATE_TYPE         0x00000005UL
#define CAL_SLONGDATE_TYPE          0x00000006UL
#define CAL_SYEARMONTH_TYPE         0x0000002FUL

#define GENERIC_WRITE_ACCESS        0x40000000UL
#define CREATE_ALWAYS_DISPOSITION   2UL
#define OPEN_EXISTING_DISPOSITION   3UL
#define STD_OUTPUT_HANDLE_ID        ((DWORD)-11)

#define TEXT_CAPACITY               512   /* WCHARs/bytes asked of each call */
#define LINE_CAPACITY               2400  /* one observation line          */

#include "nlsinvariant_xp.h"   /* g_xpReference[]: Windows XP SP3's answers */

/*---------------------------------------------------------------------------
  Output: console, COM1 and (in dump mode) NLSINV.TXT beside the program.
  Hand-formatted: no C runtime. The serial port is opened per line and
  closed again, never held.
---------------------------------------------------------------------------*/
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static BOOL   g_dumpMode;
static HANDLE g_dumpFile = INVALID_HANDLE_VALUE;
static char   g_line[LINE_CAPACITY];
static DWORD  g_lineLength;
static int    g_passed, g_failed;

static void WriteToSerialPort(const char *text, DWORD length)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_ACCESS, 0, NULL, OPEN_EXISTING_DISPOSITION, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, text, length, &written, NULL);
        CloseHandle(port);
    }
}

/* Append text to the line being built (silently truncated at capacity). */
static void Put(const char *text)
{
    while (*text && g_lineLength < LINE_CAPACITY - 3) g_line[g_lineLength++] = *text++;
}

static void PutDecimal(long value)
{
    char text[12];
    int position = 11;
    unsigned long magnitude = value < 0 ? (unsigned long)(-value) : (unsigned long)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Put(text + position);
}

/* Finish the line: console + COM1 (+ the dump file). */
static void EndLine(void)
{
    DWORD written;
    g_line[g_lineLength++] = '\r';
    g_line[g_lineLength++] = '\n';
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_ID), g_line, g_lineLength, &written, NULL);
    WriteToSerialPort(g_line, g_lineLength);
    if (g_dumpFile != INVALID_HANDLE_VALUE) WriteFile(g_dumpFile, g_line, g_lineLength, &written, NULL);
    g_lineLength = 0;
}

/*---------------------------------------------------------------------------
  Canonical value text. Every observation becomes one string so that the
  dump (XP) and the check (here) compare exactly the same thing:
    ret=<return value>[ err=<last error when the call failed>][ val=<data>]
  Wide data is written as printable ASCII with \uXXXX escapes, ANSI data
  with \xXX escapes (backslash and '|' are always escaped).
---------------------------------------------------------------------------*/
static char  g_value[LINE_CAPACITY];
static DWORD g_valueLength;

static void ValueReset(void) { g_valueLength = 0; g_value[0] = 0; }

static void ValuePut(const char *text)
{
    while (*text && g_valueLength < LINE_CAPACITY - 1) g_value[g_valueLength++] = *text++;
    g_value[g_valueLength] = 0;
}

static void ValuePutDecimal(long value)
{
    char text[12];
    int position = 11;
    unsigned long magnitude = value < 0 ? (unsigned long)(-value) : (unsigned long)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    ValuePut(text + position);
}

static void ValuePutHex(DWORD value, int digits)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    char text[9];
    int position;
    text[digits] = 0;
    for (position = digits - 1; position >= 0; position--) { text[position] = hexDigits[value & 0xF]; value >>= 4; }
    ValuePut(text);
}

static void ValuePutWide(const WCHAR *text, int count)
{
    int i;
    char one[2] = { 0, 0 };
    for (i = 0; i < count; i++) {
        WCHAR unit = text[i];
        if (unit >= 0x20 && unit < 0x7F && unit != '\\' && unit != '|') { one[0] = (char)unit; ValuePut(one); }
        else { ValuePut("\\u"); ValuePutHex(unit, 4); }
    }
}

static void ValuePutAnsi(const char *text, int count)
{
    int i;
    char one[2] = { 0, 0 };
    for (i = 0; i < count; i++) {
        unsigned char byte = (unsigned char)text[i];
        if (byte >= 0x20 && byte < 0x7F && byte != '\\' && byte != '|') { one[0] = (char)byte; ValuePut(one); }
        else { ValuePut("\\x"); ValuePutHex(byte, 2); }
    }
}

static void ValuePutBytes(const BYTE *data, int count)
{
    int i;
    for (i = 0; i < count; i++) ValuePutHex(data[i], 2);
}

/* "ret=<n>" plus "err=<e>" when the call failed (result 0). */
static void ValueResult(long result, DWORD error)
{
    ValuePut("ret="); ValuePutDecimal(result);
    if (result == 0) { ValuePut(" err="); ValuePutDecimal((long)error); }
}

/*---------------------------------------------------------------------------
  Judging. Observations are grouped; each group reports one PASS line, or
  one FAIL line per mismatching key (expected and actual shown).
---------------------------------------------------------------------------*/
static const char *g_group;
static int g_groupChecked, g_groupFailed;

static BOOL TextEqual(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

/* Windows Vista SP2's answers for the invariant locale's types Vista added
   (see the file header): they replace Windows XP's ERROR_INVALID_FLAGS. */
static const struct { const char *key; const char *value; } g_vistaInvariantAnswers[] = {
    { "gliw:005C", "ret=1 val=" },
    { "gliw-nouser:005C", "ret=1 len=1" },
    { "gliw-size:005C", "ret=1" },
    { "gliw-num:005C", "ret=0 err=1004" },
    { "glia:005C", "ret=1 val=" },
    { "glia-acp:005C", "ret=1 len=1" },
    { "gliw:005D", "ret=9 val=HH:mm:ss" },
    { "gliw-nouser:005D", "ret=9 len=9" },
    { "gliw-size:005D", "ret=9" },
    { "gliw-num:005D", "ret=0 err=1004" },
    { "glia:005D", "ret=9 val=HH:mm:ss" },
    { "glia-acp:005D", "ret=9 len=9" },
    { "gliw:005E", "ret=14 val=0409:00000409" },
    { "gliw-nouser:005E", "ret=14 len=14" },
    { "gliw-size:005E", "ret=14" },
    { "gliw-num:005E", "ret=0 err=1004" },
    { "glia:005E", "ret=14 val=0409:00000409" },
    { "glia-acp:005E", "ret=14 len=14" },
    { "gliw:0060", "ret=3 val=Mo" },
    { "gliw-nouser:0060", "ret=3 len=3" },
    { "gliw-size:0060", "ret=3" },
    { "gliw-num:0060", "ret=0 err=1004" },
    { "glia:0060", "ret=3 val=Mo" },
    { "glia-acp:0060", "ret=3 len=3" },
    { "gliw:0061", "ret=3 val=Tu" },
    { "gliw-nouser:0061", "ret=3 len=3" },
    { "gliw-size:0061", "ret=3" },
    { "gliw-num:0061", "ret=0 err=1004" },
    { "glia:0061", "ret=3 val=Tu" },
    { "glia-acp:0061", "ret=3 len=3" },
    { "gliw:0062", "ret=3 val=We" },
    { "gliw-nouser:0062", "ret=3 len=3" },
    { "gliw-size:0062", "ret=3" },
    { "gliw-num:0062", "ret=0 err=1004" },
    { "glia:0062", "ret=3 val=We" },
    { "glia-acp:0062", "ret=3 len=3" },
    { "gliw:0063", "ret=3 val=Th" },
    { "gliw-nouser:0063", "ret=3 len=3" },
    { "gliw-size:0063", "ret=3" },
    { "gliw-num:0063", "ret=0 err=1004" },
    { "glia:0063", "ret=3 val=Th" },
    { "glia-acp:0063", "ret=3 len=3" },
    { "gliw:0064", "ret=3 val=Fr" },
    { "gliw-nouser:0064", "ret=3 len=3" },
    { "gliw-size:0064", "ret=3" },
    { "gliw-num:0064", "ret=0 err=1004" },
    { "glia:0064", "ret=3 val=Fr" },
    { "glia-acp:0064", "ret=3 len=3" },
    { "gliw:0065", "ret=3 val=Sa" },
    { "gliw-nouser:0065", "ret=3 len=3" },
    { "gliw-size:0065", "ret=3" },
    { "gliw-num:0065", "ret=0 err=1004" },
    { "glia:0065", "ret=3 val=Sa" },
    { "glia-acp:0065", "ret=3 len=3" },
    { "gliw:0066", "ret=3 val=Su" },
    { "gliw-nouser:0066", "ret=3 len=3" },
    { "gliw-size:0066", "ret=3" },
    { "gliw-num:0066", "ret=0 err=1004" },
    { "glia:0066", "ret=3 val=Su" },
    { "glia-acp:0066", "ret=3 len=3" },
    { "gliw:0067", "ret=4 val=ivl" },
    { "gliw-nouser:0067", "ret=4 len=4" },
    { "gliw-size:0067", "ret=4" },
    { "gliw-num:0067", "ret=0 err=1004" },
    { "glia:0067", "ret=4 val=ivl" },
    { "glia-acp:0067", "ret=4 len=4" },
    { "gliw:0068", "ret=1 val=" },
    { "gliw-nouser:0068", "ret=1 len=1" },
    { "gliw-size:0068", "ret=1" },
    { "gliw-num:0068", "ret=0 err=1004" },
    { "glia:0068", "ret=1 val=" },
    { "glia-acp:0068", "ret=1 len=1" },
    { "gliw:0069", "ret=4 val=NaN" },
    { "gliw-nouser:0069", "ret=4 len=4" },
    { "gliw-size:0069", "ret=4" },
    { "gliw-num:0069", "ret=0 err=1004" },
    { "glia:0069", "ret=4 val=NaN" },
    { "glia-acp:0069", "ret=4 len=4" },
    { "gliw:006A", "ret=9 val=Infinity" },
    { "gliw-nouser:006A", "ret=9 len=9" },
    { "gliw-size:006A", "ret=9" },
    { "gliw-num:006A", "ret=0 err=1004" },
    { "glia:006A", "ret=9 val=Infinity" },
    { "glia-acp:006A", "ret=9 len=9" },
    { "gliw:006B", "ret=10 val=-Infinity" },
    { "gliw-nouser:006B", "ret=10 len=10" },
    { "gliw-size:006B", "ret=10" },
    { "gliw-num:006B", "ret=0 err=1004" },
    { "glia:006B", "ret=10 val=-Infinity" },
    { "glia-acp:006B", "ret=10 len=10" },
    { "gliw:006C", "ret=6 val=Latn;" },
    { "gliw-nouser:006C", "ret=6 len=6" },
    { "gliw-size:006C", "ret=6" },
    { "gliw-num:006C", "ret=0 err=1004" },
    { "glia:006C", "ret=6 val=Latn;" },
    { "glia-acp:006C", "ret=6 len=6" },
    { "gliw:006D", "ret=1 val=" },
    { "gliw-nouser:006D", "ret=1 len=1" },
    { "gliw-size:006D", "ret=1" },
    { "gliw-num:006D", "ret=0 err=1004" },
    { "glia:006D", "ret=1 val=" },
    { "glia-acp:006D", "ret=1 len=1" },
    { "gliw:006E", "ret=1 val=" },
    { "gliw-nouser:006E", "ret=1 len=1" },
    { "gliw-size:006E", "ret=1" },
    { "gliw-num:006E", "ret=0 err=1004" },
    { "glia:006E", "ret=1 val=" },
    { "glia-acp:006E", "ret=1 len=1" },
    { "gliw:006F", "ret=19 val=Invariant Language" },
    { "gliw-nouser:006F", "ret=19 len=19" },
    { "gliw-size:006F", "ret=19" },
    { "gliw-num:006F", "ret=0 err=1004" },
    { "glia:006F", "ret=19 val=Invariant Language" },
    { "glia-acp:006F", "ret=19 len=19" },
    { "glia-badtype:005C", "ret=1" },          /* the result alone: this probe records no value */
    { "calw:31", "ret=3 val=Mo" },
    { "cala:31", "ret=3 val=Mo" },
};

static const char *ExpectedValue(const char *key)
{
    DWORD i;
    for (i = 0; i < sizeof(g_vistaInvariantAnswers) / sizeof(g_vistaInvariantAnswers[0]); i++)
        if (TextEqual(g_vistaInvariantAnswers[i].key, key)) return g_vistaInvariantAnswers[i].value;
    for (i = 0; i < sizeof(g_xpReference) / sizeof(g_xpReference[0]); i++)
        if (TextEqual(g_xpReference[i].key, key)) return g_xpReference[i].value;
    return NULL;
}

static void BeginGroup(const char *group)
{
    g_group = group;
    g_groupChecked = g_groupFailed = 0;
}

static void EndGroup(void)
{
    if (g_dumpMode) return;
    if (g_groupFailed == 0) {
        Put("NLSINV: PASS "); Put(g_group); Put(" ("); PutDecimal(g_groupChecked); Put(" checks)");
        EndLine();
        g_passed++;
    }
}

/* Record the current g_value under key (dump), or judge it against XP. */
static void Observe(const char *key)
{
    const char *expected;
    if (g_dumpMode) {
        Put("NLSINV: "); Put(key); Put("="); Put(g_value);
        EndLine();
        return;
    }
    g_groupChecked++;
    expected = ExpectedValue(key);
    if (expected != NULL && TextEqual(expected, g_value)) return;
    g_groupFailed++;
    g_failed++;
    Put("NLSINV: FAIL "); Put(g_group); Put(" "); Put(key);
    Put(" expected=["); Put(expected ? expected : "(no reference)"); Put("] got=["); Put(g_value); Put("]");
    EndLine();
}

/* Build "<prefix><hex>" keys. */
static char g_key[96];
static void KeyHex(const char *prefix, DWORD value, int digits)
{
    DWORD length = 0;
    static const char hexDigits[] = "0123456789ABCDEF";
    int position;
    while (prefix[length] && length < sizeof(g_key) - 12) { g_key[length] = prefix[length]; length++; }
    for (position = digits - 1; position >= 0; position--)
        g_key[length + position] = hexDigits[(value >> (4 * (digits - 1 - position))) & 0xF];
    g_key[length + digits] = 0;
}


/*---------------------------------------------------------------------------
  locale-info: GetLocaleInfoW/A for every type Windows XP knows.
---------------------------------------------------------------------------*/
/* The locale types to ask about: 1..0x7F and 0x1000..0x101F cover every
   type of Windows XP (LOCALE_ILANGUAGE .. LOCALE_IGEOID and
   LOCALE_SENGLANGUAGE .. LOCALE_IDIGITSUBSTITUTION) and the unknown types
   around them (whose answer, ERROR_INVALID_FLAGS, is part of the contract). */
static BOOL NextLocaleType(DWORD *type)
{
    if (*type == 0) { *type = 1; return TRUE; }
    if (*type == 0x7F) { *type = 0x1000; return TRUE; }
    if (*type == 0x101F) return FALSE;
    (*type)++;
    return TRUE;
}

static void CheckLocaleInfo(void)
{
    WCHAR wide[TEXT_CAPACITY];
    char  ansi[TEXT_CAPACITY];
    DWORD type = 0, number;
    int result;

    BeginGroup("locale-info");
    while (NextLocaleType(&type)) {
        /* the string */
        SetLastError(0);
        result = GetLocaleInfoW(LOCALE_INVARIANT_ID, type, wide, TEXT_CAPACITY);
        ValueReset(); ValueResult(result, GetLastError());
        if (result > 0) {
            ValuePut(" val=");
            if (type == LOCALE_FONTSIGNATURE_TYPE) ValuePutBytes((const BYTE *)wide, result * 2);  /* binary, no terminator */
            else ValuePutWide(wide, result - 1);
        }
        KeyHex("gliw:", type, 4); Observe(g_key);

        /* the same with LOCALE_NOUSEROVERRIDE (the invariant locale has no user data) */
        SetLastError(0);
        result = GetLocaleInfoW(LOCALE_INVARIANT_ID, type | LOCALE_NOUSEROVERRIDE_FLAG, wide, TEXT_CAPACITY);
        ValueReset(); ValueResult(result, GetLastError());
        if (result > 0) { ValuePut(" len="); ValuePutDecimal(result); }
        KeyHex("gliw-nouser:", type, 4); Observe(g_key);

        /* the size query */
        SetLastError(0);
        result = GetLocaleInfoW(LOCALE_INVARIANT_ID, type, NULL, 0);
        ValueReset(); ValueResult(result, GetLastError());
        KeyHex("gliw-size:", type, 4); Observe(g_key);

        /* LOCALE_RETURN_NUMBER */
        number = 0xDEADBEEF;
        SetLastError(0);
        result = GetLocaleInfoW(LOCALE_INVARIANT_ID, type | LOCALE_RETURN_NUMBER_FLAG, (LPWSTR)&number,
                                sizeof(number) / sizeof(WCHAR));
        ValueReset(); ValueResult(result, GetLastError());
        if (result > 0) { ValuePut(" num="); ValuePutDecimal((long)number); }
        KeyHex("gliw-num:", type, 4); Observe(g_key);

        /* the ANSI form, in the locale's code page and in CP_ACP */
        SetLastError(0);
        result = GetLocaleInfoA(LOCALE_INVARIANT_ID, type, ansi, TEXT_CAPACITY);
        ValueReset(); ValueResult(result, GetLastError());
        if (result > 0) {
            ValuePut(" val=");
            if (type == LOCALE_FONTSIGNATURE_TYPE) ValuePutBytes((const BYTE *)ansi, result);
            else ValuePutAnsi(ansi, result - 1);
        }
        KeyHex("glia:", type, 4); Observe(g_key);

        SetLastError(0);
        result = GetLocaleInfoA(LOCALE_INVARIANT_ID, type | LOCALE_USE_CP_ACP_FLAG, ansi, TEXT_CAPACITY);
        ValueReset(); ValueResult(result, GetLastError());
        if (result > 0) { ValuePut(" len="); ValuePutDecimal(result); }
        KeyHex("glia-acp:", type, 4); Observe(g_key);
    }

    /* LOCALE_USE_CP_ACP given to the wide form */
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x14 /* SCURRENCY */ | LOCALE_USE_CP_ACP_FLAG, wide, TEXT_CAPACITY);
    ValueReset(); ValueResult(result, GetLastError()); if (result > 0) { ValuePut(" val="); ValuePutWide(wide, result - 1); }
    Observe("gliw-acp:0014");

    /* buffer edges: exactly enough, one too few, a negative size */
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x02 /* SLANGUAGE */, wide, 1);
    ValueReset(); ValueResult(result, GetLastError()); Observe("gliw-short:0002");
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x0E /* SDECIMAL */, wide, 2);
    ValueReset(); ValueResult(result, GetLastError()); if (result > 0) { ValuePut(" val="); ValuePutWide(wide, result - 1); }
    Observe("gliw-exact:000E");
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x0E, wide, -1);
    ValueReset(); ValueResult(result, GetLastError()); Observe("gliw-negative:000E");
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x0E, NULL, 5);
    ValueReset(); ValueResult(result, GetLastError()); Observe("gliw-nullbuffer:000E");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x02, ansi, 1);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-short:0002");
    number = 0xDEADBEEF;
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x0B | LOCALE_RETURN_NUMBER_FLAG, (LPWSTR)&number, 1);
    ValueReset(); ValueResult(result, GetLastError()); Observe("gliw-num-short:000B");
    number = 0xDEADBEEF;
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x0B | LOCALE_RETURN_NUMBER_FLAG, (LPSTR)&number, sizeof(number));
    ValueReset(); ValueResult(result, GetLastError()); if (result > 0) { ValuePut(" num="); ValuePutDecimal((long)number); }
    Observe("glia-num:000B");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x0B | LOCALE_RETURN_NUMBER_FLAG, NULL, 0);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-num-size:000B");
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x0B | LOCALE_RETURN_NUMBER_FLAG, NULL, 0);
    ValueReset(); ValueResult(result, GetLastError()); Observe("gliw-num-size:000B");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x58, NULL, 0);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-size:0058");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x58, ansi, 31);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-short:0058");
    SetLastError(0);
    result = GetLocaleInfoW(LOCALE_INVARIANT_ID, 0x58, wide, 15);
    ValueReset(); ValueResult(result, GetLastError()); Observe("gliw-short:0058");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x02, ansi, 39);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-exact:0002");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x02, ansi, 38);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-short1:0002");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x02, NULL, 3);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-nullbuffer:0002");
    SetLastError(0);
    result = GetLocaleInfoA(LOCALE_INVARIANT_ID, 0x5C, ansi, TEXT_CAPACITY);
    ValueReset(); ValueResult(result, GetLastError()); Observe("glia-badtype:005C");
    EndGroup();
}

/*---------------------------------------------------------------------------
  validity: which LCIDs are the invariant locale, and what IsValidLocale and
  ConvertDefaultLocale say about them.
---------------------------------------------------------------------------*/
static void CheckValidity(void)
{
    static const DWORD locales[] = { 0x007F, 0x047F, 0x087F, 0x0007F | 0x10000, 0x0000, 0x0400, 0x0800, 0x0409 };
    static const DWORD flags[] = { 0, LCID_INSTALLED_FLAG, LCID_SUPPORTED_FLAG, 3, 4 };
    WCHAR wide[TEXT_CAPACITY];
    DWORD i, j;
    int result;

    BeginGroup("validity");
    for (i = 0; i < sizeof(locales) / sizeof(locales[0]); i++) {
        if (locales[i] == 0x0000 || locales[i] == 0x0400 || locales[i] == 0x0800) continue;  /* machine-dependent */
        for (j = 0; j < sizeof(flags) / sizeof(flags[0]); j++) {
            SetLastError(0);
            result = IsValidLocale(locales[i], flags[j]);
            ValueReset(); ValuePut("ret="); ValuePutDecimal(result);
            KeyHex("isvalid:", (locales[i] << 4) | flags[j], 8); Observe(g_key);
        }
        if (locales[i] != 0x0409) {
            SetLastError(0);
            result = GetLocaleInfoW(locales[i], 0x01 /* ILANGUAGE */, wide, TEXT_CAPACITY);
            ValueReset(); ValueResult(result, GetLastError());
            if (result > 0) { ValuePut(" val="); ValuePutWide(wide, result - 1); }
            KeyHex("gliw-lcid:", locales[i], 8); Observe(g_key);
            SetLastError(0);
            result = CompareStringW(locales[i], 0, L"a", 1, L"b", 1);
            ValueReset(); ValueResult(result, GetLastError());
            KeyHex("cmp-lcid:", locales[i], 8); Observe(g_key);
        }
    }
    ValueReset(); ValuePut("ret="); ValuePutHex(ConvertDefaultLocale(LOCALE_INVARIANT_ID), 8);
    Observe("convertdefault:007F");
    EndGroup();
}

/*---------------------------------------------------------------------------
  sorting: the invariant locale sorts like the default table (0x0409).
---------------------------------------------------------------------------*/
typedef struct _COMPARE_CASE {
    const WCHAR *first;  int firstCount;
    const WCHAR *second; int secondCount;
} COMPARE_CASE;

static const COMPARE_CASE g_compareCases[] = {
    { L"a", -1, L"A", -1 },          { L"abc", -1, L"ABD", -1 },      { L"co-op", -1, L"coop", -1 },
    { L"co-op", -1, L"cop", -1 },    { L"\x00E9", -1, L"e", -1 },     { L"r\x00E9sum\x00E9", -1, L"resume", -1 },
    { L"Stra\x00DF" L"e", -1, L"Strasse", -1 }, { L"\x00E6", -1, L"ae", -1 },  { L"\xFB01", -1, L"fi", -1 },
    { L"\x30AB", -1, L"\x304B", -1 }, { L"\xFF21", -1, L"A", -1 },    { L"I", -1, L"\x0131", -1 },
    { L"\x0130", -1, L"i", -1 },     { L"10", -1, L"9", -1 },        { L"", -1, L"", -1 },
    { L"a\0b", 3, L"a\0c", 3 },      { L"KMS", -1, L"kms", -1 },     { L"MAK", -1, L"KMS", -1 },
    { L"mscoree.dll", -1, L"MSCOREE.DLL", -1 }, { L"ch", -1, L"c", -1 }, { L"\x00F1", -1, L"n", -1 },
    { L"'a", -1, L"a", -1 },         { L"a b", -1, L"ab", -1 },      { L"\x0410", -1, L"\x0430", -1 },
};

static const DWORD g_compareFlags[] = {
    0, NORM_IGNORECASE_FLAG, NORM_IGNORENONSPACE_FLAG, NORM_IGNORESYMBOLS_FLAG, NORM_IGNOREKANATYPE_FLAG,
    NORM_IGNOREWIDTH_FLAG, SORT_STRINGSORT_FLAG,
    NORM_IGNORECASE_FLAG | NORM_IGNORENONSPACE_FLAG | NORM_IGNOREKANATYPE_FLAG | NORM_IGNOREWIDTH_FLAG,
    0x10000000UL /* not a CompareString flag */, LCMAP_LINGUISTIC_CASING_FLAG,
};

/* "same" when both locales give the same result and error, else both. */
static void ValueSame(long invariantResult, DWORD invariantError, long englishResult, DWORD englishError)
{
    if (invariantResult == englishResult && (invariantResult != 0 || invariantError == englishError)) {
        ValuePut("same ");
        ValueResult(invariantResult, invariantError);
    } else {
        ValuePut("differs invariant:"); ValueResult(invariantResult, invariantError);
        ValuePut(" english:"); ValueResult(englishResult, englishError);
    }
}

static void CheckSorting(void)
{
    static const DWORD mapFlags[] = {
        LCMAP_LOWERCASE_FLAG, LCMAP_UPPERCASE_FLAG, LCMAP_SORTKEY_FLAG,
        LCMAP_SORTKEY_FLAG | NORM_IGNORECASE_FLAG, LCMAP_SORTKEY_FLAG | SORT_STRINGSORT_FLAG,
        LCMAP_UPPERCASE_FLAG | LCMAP_LINGUISTIC_CASING_FLAG, LCMAP_LOWERCASE_FLAG | LCMAP_LINGUISTIC_CASING_FLAG,
        LCMAP_HIRAGANA_FLAG, LCMAP_KATAKANA_FLAG, LCMAP_HALFWIDTH_FLAG, LCMAP_FULLWIDTH_FLAG,
        LCMAP_BYTEREV_FLAG, LCMAP_UPPERCASE_FLAG | LCMAP_BYTEREV_FLAG, 0, 0x10000000UL,
    };
    static const char *ansiPairs[][2] = {
        { "\xE9", "e" }, { "\x9C", "oe" }, { "\xC6", "AE" }, { "\xDF", "ss" }, { "\x8A", "S" },
        { "abc", "ABC" }, { "\x80", "E" }, { "\xFF", "y" },
    };
    WCHAR invariantText[TEXT_CAPACITY], englishText[TEXT_CAPACITY];
    char invariantAnsi[TEXT_CAPACITY], englishAnsi[TEXT_CAPACITY];
    DWORD c, f, invariantError, englishError;
    int invariantResult, englishResult, i;

    BeginGroup("sorting");
    for (c = 0; c < sizeof(g_compareCases) / sizeof(g_compareCases[0]); c++) {
        const COMPARE_CASE *pair = &g_compareCases[c];
        for (f = 0; f < sizeof(g_compareFlags) / sizeof(g_compareFlags[0]); f++) {
            SetLastError(0);
            invariantResult = CompareStringW(LOCALE_INVARIANT_ID, g_compareFlags[f], pair->first, pair->firstCount,
                                             pair->second, pair->secondCount);
            invariantError = GetLastError();
            SetLastError(0);
            englishResult = CompareStringW(LOCALE_ENGLISH_US_ID, g_compareFlags[f], pair->first, pair->firstCount,
                                           pair->second, pair->secondCount);
            englishError = GetLastError();
            ValueReset(); ValueSame(invariantResult, invariantError, englishResult, englishError);
            KeyHex("cmpw:", (c << 8) | f, 4); Observe(g_key);
        }
        /* LCMapStringW of the first string, flag by flag */
        for (f = 0; f < sizeof(mapFlags) / sizeof(mapFlags[0]); f++) {
            SetLastError(0);
            invariantResult = LCMapStringW(LOCALE_INVARIANT_ID, mapFlags[f], pair->first, pair->firstCount,
                                           invariantText, TEXT_CAPACITY);
            invariantError = GetLastError();
            SetLastError(0);
            englishResult = LCMapStringW(LOCALE_ENGLISH_US_ID, mapFlags[f], pair->first, pair->firstCount,
                                         englishText, TEXT_CAPACITY);
            englishError = GetLastError();
            ValueReset();
            ValueSame(invariantResult, invariantError, englishResult, englishError);
            if (invariantResult > 0 && invariantResult == englishResult) {
                /* a sort key is invariantResult BYTES, any other mapping that many WCHARs */
                const BYTE *invariantBytes = (const BYTE *)invariantText, *englishBytes = (const BYTE *)englishText;
                int bytes = (mapFlags[f] & LCMAP_SORTKEY_FLAG) ? invariantResult : invariantResult * 2;
                for (i = 0; i < bytes; i++)
                    if (invariantBytes[i] != englishBytes[i]) { ValuePut(" data-differs"); break; }
            }
            KeyHex("mapw:", (c << 8) | f, 4); Observe(g_key);
        }
    }
    /* The ANSI forms: the invariant locale converts with code page 1252. */
    for (c = 0; c < sizeof(ansiPairs) / sizeof(ansiPairs[0]); c++) {
        for (f = 0; f < 3; f++) {
            DWORD flagsForCase = f == 0 ? 0 : f == 1 ? NORM_IGNORECASE_FLAG : NORM_IGNORENONSPACE_FLAG;
            SetLastError(0);
            invariantResult = CompareStringA(LOCALE_INVARIANT_ID, flagsForCase, ansiPairs[c][0], -1, ansiPairs[c][1], -1);
            invariantError = GetLastError();
            ValueReset(); ValueResult(invariantResult, invariantError);
            KeyHex("cmpa:", (c << 4) | f, 4); Observe(g_key);
        }
        SetLastError(0);
        invariantResult = LCMapStringA(LOCALE_INVARIANT_ID, LCMAP_UPPERCASE_FLAG, ansiPairs[c][0], -1,
                                       invariantAnsi, TEXT_CAPACITY);
        invariantError = GetLastError();
        ValueReset(); ValueResult(invariantResult, invariantError);
        if (invariantResult > 0) { ValuePut(" val="); ValuePutAnsi(invariantAnsi, invariantResult - 1); }
        KeyHex("mapa-upper:", c, 2); Observe(g_key);
        SetLastError(0);
        invariantResult = LCMapStringA(LOCALE_INVARIANT_ID, LCMAP_SORTKEY_FLAG, ansiPairs[c][0], -1,
                                       invariantAnsi, TEXT_CAPACITY);
        invariantError = GetLastError();
        SetLastError(0);
        englishResult = LCMapStringA(LOCALE_ENGLISH_US_ID, LCMAP_SORTKEY_FLAG,
                                     ansiPairs[c][0], -1, englishAnsi, TEXT_CAPACITY);
        englishError = GetLastError();
        ValueReset(); ValueSame(invariantResult, invariantError, englishResult, englishError);
        if (invariantResult > 0 && invariantResult == englishResult)
            for (i = 0; i < invariantResult; i++)
                if (invariantAnsi[i] != englishAnsi[i]) { ValuePut(" data-differs"); break; }
        KeyHex("mapa-sortkey:", c, 2); Observe(g_key);
    }
    EndGroup();
}

/*---------------------------------------------------------------------------
  string-types: the ANSI forms classify in code page 1252.
---------------------------------------------------------------------------*/
static void CheckStringTypes(void)
{
    static const DWORD infoTypes[] = { CT_CTYPE1_TYPE, CT_CTYPE2_TYPE, CT_CTYPE3_TYPE };
    /* the wide form, which classifies the characters themselves */
    static const WCHAR sample[] = { 'a', 0x00E9, '1', ' ', 0x20AC, 0x3042, 0x0131, 0x2028, 0 };
    char bytes[128];
    WORD invariantTypes[128], englishTypes[128];
    DWORD t, invariantError, englishError;
    int i, units;
    BOOL invariantResult, englishResult;

    /* Relative checks, like "sorting": the invariant locale classifies with
       the default table and code page 1252, i.e. exactly as English does on
       the same machine. (The tables themselves are each system's own --
       Windows 2000's character types are an older Unicode's than XP's and,
       for one, never set C1_DEFINED -- so absolute values are not compared.) */
    for (i = 0; i < 128; i++) bytes[i] = (char)(0x80 + i);
    BeginGroup("string-types");
    for (t = 0; t < 3; t++) {
        SetLastError(0);
        invariantResult = GetStringTypeExA(LOCALE_INVARIANT_ID, infoTypes[t], bytes, 128, invariantTypes);
        invariantError = GetLastError();
        SetLastError(0);
        englishResult = GetStringTypeExA(LOCALE_ENGLISH_US_ID, infoTypes[t], bytes, 128, englishTypes);
        englishError = GetLastError();
        ValueReset(); ValueSame(invariantResult, invariantError, englishResult, englishError);
        if (invariantResult && englishResult)
            for (i = 0; i < 128; i++) if (invariantTypes[i] != englishTypes[i]) { ValuePut(" data-differs"); break; }
        KeyHex("gstexa:", infoTypes[t], 1); Observe(g_key);

        SetLastError(0);
        invariantResult = GetStringTypeA(LOCALE_INVARIANT_ID, infoTypes[t], bytes, 128, invariantTypes);
        invariantError = GetLastError();
        SetLastError(0);
        englishResult = GetStringTypeA(LOCALE_ENGLISH_US_ID, infoTypes[t], bytes, 128, englishTypes);
        englishError = GetLastError();
        ValueReset(); ValueSame(invariantResult, invariantError, englishResult, englishError);
        if (invariantResult && englishResult)
            for (i = 0; i < 128; i++) if (invariantTypes[i] != englishTypes[i]) { ValuePut(" data-differs"); break; }
        KeyHex("gsta:", infoTypes[t], 1); Observe(g_key);

        units = (int)(sizeof(sample) / sizeof(sample[0])) - 1;
        SetLastError(0);
        invariantResult = GetStringTypeExW(LOCALE_INVARIANT_ID, infoTypes[t], sample, units, invariantTypes);
        invariantError = GetLastError();
        SetLastError(0);
        englishResult = GetStringTypeExW(LOCALE_ENGLISH_US_ID, infoTypes[t], sample, units, englishTypes);
        englishError = GetLastError();
        ValueReset(); ValueSame(invariantResult, invariantError, englishResult, englishError);
        if (invariantResult && englishResult)
            for (i = 0; i < units; i++) if (invariantTypes[i] != englishTypes[i]) { ValuePut(" data-differs"); break; }
        KeyHex("gstexw:", infoTypes[t], 1); Observe(g_key);
    }
    EndGroup();
}

/*---------------------------------------------------------------------------
  formats: numbers, currency, dates and times.
---------------------------------------------------------------------------*/
static void ObserveWideResult(const char *key, int result, const WCHAR *text)
{
    DWORD error = GetLastError();
    ValueReset(); ValueResult(result, error);
    if (result > 0) { ValuePut(" val="); ValuePutWide(text, result - 1); }
    Observe(key);
}

static void ObserveAnsiResult(const char *key, int result, const char *text)
{
    DWORD error = GetLastError();
    ValueReset(); ValueResult(result, error);
    if (result > 0) { ValuePut(" val="); ValuePutAnsi(text, result - 1); }
    Observe(key);
}

static void CheckFormats(void)
{
    static const WCHAR *numbers[] = { L"1234567.891", L"-1234567.891", L"0.5", L"-0.5", L"123", L"-0", L"1e5", L"" };
    static const char  *ansiNumbers[] = { "1234567.891", "-1234567.891" };
    static const DWORD dateFlags[] = { 0, DATE_SHORTDATE_FLAG, DATE_LONGDATE_FLAG, DATE_YEARMONTH_FLAG,
                                       DATE_USE_ALT_CALENDAR_FLAG, DATE_LONGDATE_FLAG | LOCALE_NOUSEROVERRIDE_FLAG,
                                       DATE_SHORTDATE_FLAG | DATE_LONGDATE_FLAG };
    static const WCHAR *dateFormats[] = { L"dddd, dd MMMM yyyy gg", L"ddd d MMM yy", L"M/d/y", L"'Day' d", L"MMMM" };
    static const DWORD timeFlags[] = { 0, TIME_NOSECONDS_FLAG, TIME_NOMINUTESORSECONDS_FLAG, TIME_NOTIMEMARKER_FLAG,
                                       TIME_FORCE24HOURFORMAT_FLAG, TIME_NOTIMEMARKER_FLAG | TIME_FORCE24HOURFORMAT_FLAG,
                                       LOCALE_NOUSEROVERRIDE_FLAG };
    static const WCHAR *timeFormats[] = { L"hh:mm:ss tt", L"h:m:s t", L"HH", L"tt" };
    SYSTEMTIME afternoon = { 2009, 3, 6, 7, 14, 5, 9, 0 };   /* Saturday 7 March 2009, 14:05:09 */
    SYSTEMTIME morning   = { 2010, 12, 5, 31, 9, 0, 0, 0 };  /* Friday 31 December 2010, 09:00:00 */
    WCHAR wide[TEXT_CAPACITY];
    char ansi[TEXT_CAPACITY];
    WCHAR decimalSeparator[] = { ',', 0 }, thousandSeparator[] = { '.', 0 }, currencySymbol[] = { '#', 0 };
    NUMBERFMTW numberFormat = { 1, 0, 3, decimalSeparator, thousandSeparator, 0 };
    CURRENCYFMTW currencyFormat = { 1, 0, 3, decimalSeparator, thousandSeparator, 1, 3, currencySymbol };
    DWORD i;
    int result;

    BeginGroup("formats");
    for (i = 0; i < sizeof(numbers) / sizeof(numbers[0]); i++) {
        SetLastError(0);
        result = GetNumberFormatW(LOCALE_INVARIANT_ID, 0, numbers[i], NULL, wide, TEXT_CAPACITY);
        KeyHex("numw:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetNumberFormatW(LOCALE_INVARIANT_ID, LOCALE_NOUSEROVERRIDE_FLAG, numbers[i], NULL, wide, TEXT_CAPACITY);
        KeyHex("numw-nouser:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetNumberFormatW(LOCALE_INVARIANT_ID, 0, numbers[i], &numberFormat, wide, TEXT_CAPACITY);
        KeyHex("numw-explicit:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetCurrencyFormatW(LOCALE_INVARIANT_ID, 0, numbers[i], NULL, wide, TEXT_CAPACITY);
        KeyHex("curw:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetCurrencyFormatW(LOCALE_INVARIANT_ID, 0, numbers[i], &currencyFormat, wide, TEXT_CAPACITY);
        KeyHex("curw-explicit:", i, 2); ObserveWideResult(g_key, result, wide);
    }
    SetLastError(0);
    result = GetNumberFormatW(LOCALE_INVARIANT_ID, LOCALE_NOUSEROVERRIDE_FLAG, L"1", &numberFormat, wide, TEXT_CAPACITY);
    ObserveWideResult("numw-flags-and-format", result, wide);
    SetLastError(0);
    result = GetNumberFormatW(LOCALE_INVARIANT_ID, 0, L"1234567.891", NULL, wide, 3);
    ObserveWideResult("numw-short", result, wide);
    SetLastError(0);
    result = GetNumberFormatW(LOCALE_INVARIANT_ID, 0, L"1234567.891", NULL, NULL, 0);
    ValueReset(); ValueResult(result, GetLastError()); Observe("numw-size");
    for (i = 0; i < sizeof(ansiNumbers) / sizeof(ansiNumbers[0]); i++) {
        SetLastError(0);
        result = GetNumberFormatA(LOCALE_INVARIANT_ID, 0, ansiNumbers[i], NULL, ansi, TEXT_CAPACITY);
        KeyHex("numa:", i, 2); ObserveAnsiResult(g_key, result, ansi);
        SetLastError(0);
        result = GetCurrencyFormatA(LOCALE_INVARIANT_ID, 0, ansiNumbers[i], NULL, ansi, TEXT_CAPACITY);
        KeyHex("cura:", i, 2); ObserveAnsiResult(g_key, result, ansi);
    }

    for (i = 0; i < sizeof(dateFlags) / sizeof(dateFlags[0]); i++) {
        SetLastError(0);
        result = GetDateFormatW(LOCALE_INVARIANT_ID, dateFlags[i], &afternoon, NULL, wide, TEXT_CAPACITY);
        KeyHex("datew:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetDateFormatW(LOCALE_INVARIANT_ID, dateFlags[i], &morning, NULL, wide, TEXT_CAPACITY);
        KeyHex("datew-dec:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetDateFormatA(LOCALE_INVARIANT_ID, dateFlags[i], &afternoon, NULL, ansi, TEXT_CAPACITY);
        KeyHex("datea:", i, 2); ObserveAnsiResult(g_key, result, ansi);
    }
    for (i = 0; i < sizeof(dateFormats) / sizeof(dateFormats[0]); i++) {
        SetLastError(0);
        result = GetDateFormatW(LOCALE_INVARIANT_ID, 0, &afternoon, dateFormats[i], wide, TEXT_CAPACITY);
        KeyHex("datew-explicit:", i, 2); ObserveWideResult(g_key, result, wide);
    }
    SetLastError(0);
    result = GetDateFormatW(LOCALE_INVARIANT_ID, DATE_LONGDATE_FLAG, &afternoon, L"d", wide, TEXT_CAPACITY);
    ObserveWideResult("datew-flags-and-format", result, wide);
    SetLastError(0);
    result = GetDateFormatW(LOCALE_INVARIANT_ID, 0, &afternoon, NULL, wide, 4);
    ObserveWideResult("datew-short", result, wide);
    SetLastError(0);
    result = GetDateFormatW(LOCALE_INVARIANT_ID, 0x10 /* DATE_LTRREADING */, &afternoon, NULL, wide, TEXT_CAPACITY);
    ObserveWideResult("datew-ltr", result, wide);
    SetLastError(0);
    result = GetDateFormatW(LOCALE_INVARIANT_ID, 0x20 /* DATE_RTLREADING */ | DATE_LONGDATE_FLAG, &afternoon, NULL,
                            wide, TEXT_CAPACITY);
    ObserveWideResult("datew-rtl", result, wide);
    SetLastError(0);
    result = GetDateFormatW(LOCALE_INVARIANT_ID, 0x30 /* both reading orders */, &afternoon, NULL, wide, TEXT_CAPACITY);
    ObserveWideResult("datew-ltr-rtl", result, wide);
    SetLastError(0);
    result = GetDateFormatW(LOCALE_INVARIANT_ID, 0x40 /* not a date flag */, &afternoon, NULL, wide, TEXT_CAPACITY);
    ObserveWideResult("datew-badflag", result, wide);
    {
        SYSTEMTIME badDate = { 2009, 13, 0, 7, 14, 5, 9, 0 };
        SetLastError(0);
        result = GetDateFormatW(LOCALE_INVARIANT_ID, 0, &badDate, NULL, wide, TEXT_CAPACITY);
        ObserveWideResult("datew-baddate", result, wide);
        SetLastError(0);
        result = GetTimeFormatW(LOCALE_INVARIANT_ID, 0x10 /* not a time flag */, &afternoon, NULL, wide, TEXT_CAPACITY);
        ObserveWideResult("timew-badflag", result, wide);
        SetLastError(0);
        result = GetTimeFormatW(LOCALE_INVARIANT_ID, LOCALE_NOUSEROVERRIDE_FLAG, &afternoon, L"HH", wide, TEXT_CAPACITY);
        ObserveWideResult("timew-flags-and-format", result, wide);
        SetLastError(0);
        result = GetCurrencyFormatW(LOCALE_INVARIANT_ID, 0x10, L"1", NULL, wide, TEXT_CAPACITY);
        ObserveWideResult("curw-badflag", result, wide);
        SetLastError(0);
        result = GetNumberFormatW(LOCALE_INVARIANT_ID, LOCALE_USE_CP_ACP_FLAG, L"1", NULL, wide, TEXT_CAPACITY);
        ObserveWideResult("numw-acpflag", result, wide);
        SetLastError(0);
        result = GetNumberFormatA(LOCALE_INVARIANT_ID, LOCALE_USE_CP_ACP_FLAG, "1", NULL, ansi, TEXT_CAPACITY);
        ObserveAnsiResult("numa-acpflag", result, ansi);
        SetLastError(0);
        result = GetCurrencyFormatA(LOCALE_INVARIANT_ID, LOCALE_USE_CP_ACP_FLAG, "-1", NULL, ansi, TEXT_CAPACITY);
        ObserveAnsiResult("cura-acpflag", result, ansi);
        SetLastError(0);
        result = GetDateFormatA(LOCALE_INVARIANT_ID, 0, &afternoon, "dddd MMMM", ansi, TEXT_CAPACITY);
        ObserveAnsiResult("datea-explicit", result, ansi);
        SetLastError(0);
        result = GetTimeFormatA(LOCALE_INVARIANT_ID, 0, &afternoon, "hh tt", ansi, TEXT_CAPACITY);
        ObserveAnsiResult("timea-explicit", result, ansi);
        SetLastError(0);
        result = GetNumberFormatA(LOCALE_INVARIANT_ID, 0, "1234567.891", NULL, NULL, 0);
        ValueReset(); ValueResult(result, GetLastError()); Observe("numa-size");
        SetLastError(0);
        result = GetNumberFormatA(LOCALE_INVARIANT_ID, 0, "1234567.891", NULL, ansi, 3);
        ValueReset(); ValueResult(result, GetLastError()); Observe("numa-short");
    }

    for (i = 0; i < sizeof(timeFlags) / sizeof(timeFlags[0]); i++) {
        SetLastError(0);
        result = GetTimeFormatW(LOCALE_INVARIANT_ID, timeFlags[i], &afternoon, NULL, wide, TEXT_CAPACITY);
        KeyHex("timew:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetTimeFormatW(LOCALE_INVARIANT_ID, timeFlags[i], &morning, NULL, wide, TEXT_CAPACITY);
        KeyHex("timew-am:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetTimeFormatA(LOCALE_INVARIANT_ID, timeFlags[i], &afternoon, NULL, ansi, TEXT_CAPACITY);
        KeyHex("timea:", i, 2); ObserveAnsiResult(g_key, result, ansi);
    }
    for (i = 0; i < sizeof(timeFormats) / sizeof(timeFormats[0]); i++) {
        SetLastError(0);
        result = GetTimeFormatW(LOCALE_INVARIANT_ID, 0, &afternoon, timeFormats[i], wide, TEXT_CAPACITY);
        KeyHex("timew-explicit:", i, 2); ObserveWideResult(g_key, result, wide);
        SetLastError(0);
        result = GetTimeFormatW(LOCALE_INVARIANT_ID, TIME_NOSECONDS_FLAG, &morning, timeFormats[i], wide, TEXT_CAPACITY);
        KeyHex("timew-explicit-noseconds:", i, 2); ObserveWideResult(g_key, result, wide);
    }
    EndGroup();
}

/*---------------------------------------------------------------------------
  calendar: GetCalendarInfo and the enumerations.
---------------------------------------------------------------------------*/
static char  g_enumerated[LINE_CAPACITY];
static DWORD g_enumeratedLength;
static int   g_enumeratedCount;

static void EnumeratedReset(void) { g_enumeratedLength = 0; g_enumerated[0] = 0; g_enumeratedCount = 0; }

static void EnumeratedAdd(const WCHAR *text, DWORD calendar, BOOL withCalendar)
{
    DWORD length = 0;
    ValueReset();
    while (text[length]) length++;
    ValuePutWide(text, (int)length);
    if (withCalendar) { ValuePut("@"); ValuePutDecimal((long)calendar); }
    if (g_enumeratedCount++) { if (g_enumeratedLength < LINE_CAPACITY - 2) g_enumerated[g_enumeratedLength++] = '|'; }
    for (length = 0; g_value[length] && g_enumeratedLength < LINE_CAPACITY - 1; length++)
        g_enumerated[g_enumeratedLength++] = g_value[length];
    g_enumerated[g_enumeratedLength] = 0;
}

static BOOL CALLBACK CollectFormat(LPWSTR format) { EnumeratedAdd(format, 0, FALSE); return TRUE; }
static BOOL CALLBACK CollectFormatEx(LPWSTR format, CALID calendar) { EnumeratedAdd(format, calendar, TRUE); return TRUE; }

/* The ANSI callbacks record their bytes as \xXX-escaped text. */
static void EnumeratedAddAnsi(const char *text, DWORD calendar, BOOL withCalendar)
{
    DWORD length = 0;
    ValueReset();
    while (text[length]) length++;
    ValuePutAnsi(text, (int)length);
    if (withCalendar) { ValuePut("@"); ValuePutDecimal((long)calendar); }
    if (g_enumeratedCount++) { if (g_enumeratedLength < LINE_CAPACITY - 2) g_enumerated[g_enumeratedLength++] = '|'; }
    for (length = 0; g_value[length] && g_enumeratedLength < LINE_CAPACITY - 1; length++)
        g_enumerated[g_enumeratedLength++] = g_value[length];
    g_enumerated[g_enumeratedLength] = 0;
}
static BOOL CALLBACK CollectFormatAnsi(LPSTR format) { EnumeratedAddAnsi(format, 0, FALSE); return TRUE; }
static BOOL CALLBACK CollectFormatExAnsi(LPSTR format, CALID calendar) { EnumeratedAddAnsi(format, calendar, TRUE); return TRUE; }

static void ObserveEnumeration(const char *key, BOOL result)
{
    DWORD error = GetLastError();
    ValueReset(); ValueResult(result, error);
    ValuePut(" count="); ValuePutDecimal(g_enumeratedCount);
    ValuePut(" items="); ValuePut(g_enumerated);
    Observe(key);
}

static void CheckCalendar(void)
{
    static const DWORD dateEnumFlags[] = { DATE_SHORTDATE_FLAG, DATE_LONGDATE_FLAG, DATE_YEARMONTH_FLAG, 0 };
    static const DWORD calendarEnumTypes[] = { CAL_ICALINTVALUE_TYPE, CAL_SCALNAME_TYPE, CAL_SSHORTDATE_TYPE,
                                               CAL_SLONGDATE_TYPE, CAL_SYEARMONTH_TYPE, 0x3 /* IYEAROFFSETRANGE */,
                                               0x4 /* SERASTRING */, 0x7 /* SDAYNAME1 */, 0x15 /* SMONTHNAME1 */,
                                               0x21 /* SMONTHNAME13 */, 0x30 /* ITWODIGITYEARMAX */,
                                               0x31 /* not a calendar type */,
                                               CAL_SCALNAME_TYPE | CAL_RETURN_NUMBER_FLAG,
                                               CAL_ICALINTVALUE_TYPE | CAL_RETURN_NUMBER_FLAG };
    WCHAR wide[TEXT_CAPACITY];
    char ansi[TEXT_CAPACITY];
    DWORD type, number, calendar, i;
    int result;

    BeginGroup("calendar");
    for (type = 1; type <= 0x31; type++) {
        SetLastError(0);
        result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, type, wide, TEXT_CAPACITY, NULL);
        KeyHex("calw:", type, 2); ObserveWideResult(g_key, result, wide);
        number = 0xDEADBEEF;
        SetLastError(0);
        result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, type | CAL_RETURN_NUMBER_FLAG, NULL, 0, &number);
        ValueReset(); ValueResult(result, GetLastError());
        if (result > 0) { ValuePut(" num="); ValuePutDecimal((long)number); }
        KeyHex("calw-num:", type, 2); Observe(g_key);
        SetLastError(0);
        result = GetCalendarInfoA(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, type, ansi, TEXT_CAPACITY, NULL);
        KeyHex("cala:", type, 2); ObserveAnsiResult(g_key, result, ansi);
    }
    for (calendar = 2; calendar <= 12; calendar++) {   /* calendars the invariant locale does not have */
        SetLastError(0);
        result = GetCalendarInfoW(LOCALE_INVARIANT_ID, calendar, CAL_SCALNAME_TYPE, wide, TEXT_CAPACITY, NULL);
        KeyHex("calw-calendar:", calendar, 2); ObserveWideResult(g_key, result, wide);
    }
    for (i = 0; i < sizeof(dateEnumFlags) / sizeof(dateEnumFlags[0]); i++) {
        EnumeratedReset(); SetLastError(0);
        result = EnumDateFormatsW(CollectFormat, LOCALE_INVARIANT_ID, dateEnumFlags[i]);
        KeyHex("enumdate:", dateEnumFlags[i], 2); ObserveEnumeration(g_key, result);
        EnumeratedReset(); SetLastError(0);
        result = EnumDateFormatsExW(CollectFormatEx, LOCALE_INVARIANT_ID, dateEnumFlags[i]);
        KeyHex("enumdateex:", dateEnumFlags[i], 2); ObserveEnumeration(g_key, result);
    }
    EnumeratedReset(); SetLastError(0);
    result = EnumTimeFormatsW(CollectFormat, LOCALE_INVARIANT_ID, 0);
    ObserveEnumeration("enumtime:00", result);
    EnumeratedReset(); SetLastError(0);
    result = EnumTimeFormatsW(CollectFormat, LOCALE_INVARIANT_ID, LOCALE_NOUSEROVERRIDE_FLAG);
    ObserveEnumeration("enumtime-nouser", result);
    for (i = 0; i < sizeof(calendarEnumTypes) / sizeof(calendarEnumTypes[0]); i++) {
        EnumeratedReset(); SetLastError(0);
        result = EnumCalendarInfoW(CollectFormat, LOCALE_INVARIANT_ID, ENUM_ALL_CALENDARS_ID, calendarEnumTypes[i]);
        KeyHex("enumcal:", calendarEnumTypes[i], 8); ObserveEnumeration(g_key, result);
        EnumeratedReset(); SetLastError(0);
        result = EnumCalendarInfoExW(CollectFormatEx, LOCALE_INVARIANT_ID, ENUM_ALL_CALENDARS_ID, calendarEnumTypes[i]);
        KeyHex("enumcalex:", calendarEnumTypes[i], 8); ObserveEnumeration(g_key, result);
        EnumeratedReset(); SetLastError(0);
        result = EnumCalendarInfoW(CollectFormat, LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, calendarEnumTypes[i]);
        KeyHex("enumcal-gregorian:", calendarEnumTypes[i], 8); ObserveEnumeration(g_key, result);
    }
    EnumeratedReset(); SetLastError(0);
    result = EnumCalendarInfoW(CollectFormat, LOCALE_INVARIANT_ID, 2 /* a calendar the locale lacks */, CAL_SCALNAME_TYPE);
    ObserveEnumeration("enumcal-calendar2", result);
    EnumeratedReset(); SetLastError(0);
    result = EnumCalendarInfoW(NULL, LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, CAL_SCALNAME_TYPE);
    ObserveEnumeration("enumcal-nullproc", result);
    for (i = 0; i < 7; i++) {   /* more EnumDateFormats flags */
        static const DWORD moreDateFlags[] = { DATE_USE_ALT_CALENDAR_FLAG, 0x10 /* LTRREADING */,
                                               DATE_SHORTDATE_FLAG | DATE_LONGDATE_FLAG, LOCALE_NOUSEROVERRIDE_FLAG,
                                               DATE_SHORTDATE_FLAG | DATE_USE_ALT_CALENDAR_FLAG,
                                               DATE_LONGDATE_FLAG | DATE_USE_ALT_CALENDAR_FLAG,
                                               DATE_YEARMONTH_FLAG | DATE_USE_ALT_CALENDAR_FLAG };
        EnumeratedReset(); SetLastError(0);
        result = EnumDateFormatsW(CollectFormat, LOCALE_INVARIANT_ID, moreDateFlags[i]);
        KeyHex("enumdate-flags:", moreDateFlags[i], 8); ObserveEnumeration(g_key, result);
    }
    EnumeratedReset(); SetLastError(0);
    result = EnumDateFormatsW(NULL, LOCALE_INVARIANT_ID, DATE_SHORTDATE_FLAG);
    ObserveEnumeration("enumdate-nullproc", result);
    EnumeratedReset(); SetLastError(0);
    result = EnumTimeFormatsW(CollectFormat, LOCALE_INVARIANT_ID, TIME_NOSECONDS_FLAG);
    ObserveEnumeration("enumtime-noseconds", result);
    /* the ANSI enumerations */
    EnumeratedReset(); SetLastError(0);
    result = EnumDateFormatsA(CollectFormatAnsi, LOCALE_INVARIANT_ID, DATE_LONGDATE_FLAG);
    ObserveEnumeration("enumdatea:02", result);
    EnumeratedReset(); SetLastError(0);
    result = EnumTimeFormatsA(CollectFormatAnsi, LOCALE_INVARIANT_ID, 0);
    ObserveEnumeration("enumtimea:00", result);
    EnumeratedReset(); SetLastError(0);
    result = EnumCalendarInfoA(CollectFormatAnsi, LOCALE_INVARIANT_ID, ENUM_ALL_CALENDARS_ID, CAL_SCALNAME_TYPE);
    ObserveEnumeration("enumcala:02", result);
    EnumeratedReset(); SetLastError(0);
    result = EnumCalendarInfoExA(CollectFormatExAnsi, LOCALE_INVARIANT_ID, ENUM_ALL_CALENDARS_ID, CAL_SLONGDATE_TYPE);
    ObserveEnumeration("enumcalexa:06", result);
    EnumeratedReset(); SetLastError(0);
    result = EnumDateFormatsExA(CollectFormatExAnsi, LOCALE_INVARIANT_ID, DATE_YEARMONTH_FLAG);
    ObserveEnumeration("enumdateexa:08", result);
    /* GetCalendarInfoA returning a number; buffer edges */
    number = 0xDEADBEEF;
    SetLastError(0);
    result = GetCalendarInfoA(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, CAL_ICALINTVALUE_TYPE | CAL_RETURN_NUMBER_FLAG,
                              NULL, 0, &number);
    ValueReset(); ValueResult(result, GetLastError()); if (result > 0) { ValuePut(" num="); ValuePutDecimal((long)number); }
    Observe("cala-num:01");
    SetLastError(0);
    result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, CAL_SCALNAME_TYPE, NULL, 0, NULL);
    ValueReset(); ValueResult(result, GetLastError()); Observe("calw-size:02");
    SetLastError(0);
    result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, CAL_SCALNAME_TYPE, wide, 3, NULL);
    ValueReset(); ValueResult(result, GetLastError()); Observe("calw-short:02");
    number = 0xDEADBEEF;
    SetLastError(0);
    result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, CAL_ICALINTVALUE_TYPE | CAL_RETURN_NUMBER_FLAG,
                              wide, TEXT_CAPACITY, &number);
    ValueReset(); ValueResult(result, GetLastError()); if (result > 0) { ValuePut(" num="); ValuePutDecimal((long)number); }
    Observe("calw-num-withbuffer:01");
    SetLastError(0);
    result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, CAL_ICALINTVALUE_TYPE | CAL_RETURN_NUMBER_FLAG,
                              NULL, 0, NULL);
    ValueReset(); ValueResult(result, GetLastError()); Observe("calw-num-novalue:01");
    SetLastError(0);
    result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, 0x30 | 0x80000000UL /* NOUSEROVERRIDE */,
                              wide, TEXT_CAPACITY, NULL);
    KeyHex("calw-nouser:", 0x30, 2); ObserveWideResult(g_key, result, wide);
    SetLastError(0);
    result = GetCalendarInfoW(LOCALE_INVARIANT_ID, CAL_GREGORIAN_ID, 0x15 | 0x40000000UL /* USE_CP_ACP */,
                              wide, TEXT_CAPACITY, NULL);
    KeyHex("calw-acp:", 0x15, 2); ObserveWideResult(g_key, result, wide);
    SetLastError(0);
    result = GetCalendarInfoW(LOCALE_INVARIANT_ID, 0 /* no calendar */, CAL_SCALNAME_TYPE, wide, TEXT_CAPACITY, NULL);
    ObserveWideResult("calw-calendar:00", result, wide);
    EndGroup();
}

/*---------------------------------------------------------------------------
  english-names (dump only): the English locale's names with
  LOCALE_NOUSEROVERRIDE, recorded beside the invariant ones so that their
  relation can be read from the XP dump. Never judged.
---------------------------------------------------------------------------*/
static void DumpEnglishNames(void)
{
    WCHAR wide[TEXT_CAPACITY];
    DWORD type = 0;
    int result;
    if (!g_dumpMode) return;
    while (NextLocaleType(&type)) {
        SetLastError(0);
        result = GetLocaleInfoW(LOCALE_ENGLISH_US_ID, type | LOCALE_NOUSEROVERRIDE_FLAG, wide, TEXT_CAPACITY);
        if (result == 0) continue;
        ValueReset(); ValueResult(result, GetLastError());
        ValuePut(" val=");
        if (type == LOCALE_FONTSIGNATURE_TYPE) ValuePutBytes((const BYTE *)wide, result * 2); else ValuePutWide(wide, result - 1);
        KeyHex("english-gliw:", type, 4); Observe(g_key);
    }
    for (type = 1; type <= 0x31; type++) {
        SetLastError(0);
        result = GetCalendarInfoW(LOCALE_ENGLISH_US_ID, CAL_GREGORIAN_ID, type | LOCALE_NOUSEROVERRIDE_FLAG,
                                  wide, TEXT_CAPACITY, NULL);
        if (result == 0) continue;
        KeyHex("english-calw:", type, 2); ObserveWideResult(g_key, result, wide);
    }
    {
        static const WCHAR *dateFormats[] = { L"dddd, dd MMMM yyyy gg", L"g", L"ddd d MMM yy", L"M/d/y" };
        static const WCHAR *timeFormats[] = { L"hh:mm:ss tt", L"h:m:s t" };
        SYSTEMTIME afternoon = { 2009, 3, 6, 7, 14, 5, 9, 0 };
        DWORD i;
        for (i = 0; i < sizeof(dateFormats) / sizeof(dateFormats[0]); i++) {
            SetLastError(0);
            result = GetDateFormatW(LOCALE_ENGLISH_US_ID, 0, &afternoon, dateFormats[i], wide, TEXT_CAPACITY);
            KeyHex("english-datew-explicit:", i, 2); ObserveWideResult(g_key, result, wide);
            SetLastError(0);
            result = GetDateFormatW(LOCALE_INVARIANT_ID, 0, &afternoon, dateFormats[i], wide, TEXT_CAPACITY);
            KeyHex("invariant-datew-explicit:", i, 2); ObserveWideResult(g_key, result, wide);
        }
        for (i = 0; i < sizeof(timeFormats) / sizeof(timeFormats[0]); i++) {
            SetLastError(0);
            result = GetTimeFormatW(LOCALE_ENGLISH_US_ID, 0, &afternoon, timeFormats[i], wide, TEXT_CAPACITY);
            KeyHex("english-timew-explicit:", i, 2); ObserveWideResult(g_key, result, wide);
        }
    }
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
/* TRUE when the command line's first argument is "dump" (any case). */
static BOOL CommandLineAsksForDump(void)
{
    const WCHAR *cursor = GetCommandLineW();
    static const char dump[] = "dump";
    int i;
    if (*cursor == '"') { cursor++; while (*cursor && *cursor != '"') cursor++; if (*cursor) cursor++; }
    else while (*cursor && *cursor != ' ' && *cursor != '\t') cursor++;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    for (i = 0; dump[i]; i++) {
        WCHAR c = cursor[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        if (c != (WCHAR)dump[i]) return FALSE;
    }
    return cursor[i] == 0 || cursor[i] == ' ' || cursor[i] == '\t';
}

/* NLSINV.TXT beside the program (dump mode). */
static void OpenDumpFile(void)
{
    static const WCHAR name[] = { 'N','L','S','I','N','V','.','T','X','T', 0 };
    WCHAR path[MAX_PATH + 16];
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH), i, slash = 0;
    if (length == 0 || length >= MAX_PATH) return;
    for (i = 0; i < length; i++) if (path[i] == '\\') slash = i + 1;
    for (i = 0; name[i]; i++) path[slash + i] = name[i];
    path[slash + i] = 0;
    g_dumpFile = CreateFileW(path, GENERIC_WRITE_ACCESS, 0, NULL, CREATE_ALWAYS_DISPOSITION, 0, NULL);
}

void __stdcall start(void)
{
    g_dumpMode = CommandLineAsksForDump();
    if (g_dumpMode) OpenDumpFile();
    Put("NLSINV: START"); Put(g_dumpMode ? " dump" : ""); EndLine();

    CheckLocaleInfo();
    CheckValidity();
    CheckSorting();
    CheckStringTypes();
    CheckFormats();
    CheckCalendar();
    DumpEnglishNames();

    if (g_dumpMode) {
        Put("NLSINV: DUMP-END"); EndLine();
        if (g_dumpFile != INVALID_HANDLE_VALUE) CloseHandle(g_dumpFile);
        ExitProcess(0);
    }
    Put("NLSINV: RESULT pass="); PutDecimal(g_passed); Put(" fail="); PutDecimal(g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
