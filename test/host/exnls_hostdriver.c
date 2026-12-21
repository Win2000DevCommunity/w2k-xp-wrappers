/*===========================================================================
  exnls_hostdriver.c -- runs ExNls.dll's sources (modules/exnls/) on the build
  host, standing in for the kernel32/ntdll services the module imports and
  for the genuine Windows 2000 locale routines behind kernel32's aliases.

  test/host/exnls_hosttest.py builds this 32-bit under AddressSanitizer +
  UndefinedBehaviorSanitizer and drives it. Every native locale routine is a
  recording fake: it remembers the arguments it was given (so the suite can
  check what ExNls asked Windows 2000 for), writes a recognisable result, and
  can be told to fail with a given error. The registry is a small table the
  suite fills; code page 1252 is converted exactly, and CP_ACP is a different
  stand-in code page (it cannot represent U+00A4) so that the suite can tell
  which code page a conversion used.

  Command line:   exnls_hostdriver <resolution-mode>
    aliases     kernel32 carries the ordinal-only aliases (the normal case)
    names       no aliases; kernel32's names are the genuine routines
    forwarding  no aliases; kernel32's names forward back into ExNls (must
                never be called: every call fails with ERROR_PROC_NOT_FOUND)
    lazy        like "aliases", but DllEntry is never called (the first locale
                call must resolve)
  Then one command per line on stdin, one reply line on stdout (see Dispatch).
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../modules/exnls/exnls_private.h"

/*---------------------------------------------------------------------------
  The module's image: ExNls reads its own PE header through __ImageBase to
  recognise a kernel32 forwarder that leads back into itself.
---------------------------------------------------------------------------*/
#define FAKE_IMAGE_SIZE 0x1000
/* "MZ", e_lfanew = 0x80 at 0x3C, SizeOfImage = 0x1000 at 0x80 + 0x50. */
__attribute__((aligned(16))) const BYTE __ImageBase[FAKE_IMAGE_SIZE] = {
    [0x00] = 'M', [0x01] = 'Z', [0x3C] = 0x80, [0xD0] = 0x00, [0xD1] = 0x10,
};

/*---------------------------------------------------------------------------
  kernel32 basics.
---------------------------------------------------------------------------*/
static DWORD g_lastError;
DWORD GetLastError(void) { return g_lastError; }
VOID SetLastError(DWORD error) { g_lastError = error; }
BOOL DisableThreadLibraryCalls(HMODULE module) { (void)module; return TRUE; }
LONG InterlockedExchange(LONG volatile *target, LONG value) { return __sync_lock_test_and_set(target, value); }
LONG InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand)
{
    return __sync_val_compare_and_swap(target, comparand, exchange);
}
HANDLE GetProcessHeap(void) { return (HANDLE)0x5EAB; }
static int g_allocations, g_failNextAllocation;
LPVOID HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes)
{
    (void)heap; (void)flags;
    if (g_failNextAllocation) { g_failNextAllocation = 0; return NULL; }
    g_allocations++;
    return malloc(bytes ? bytes : 1);
}
BOOL HeapFree(HANDLE heap, DWORD flags, LPVOID block) { (void)heap; (void)flags; g_allocations--; free(block); return TRUE; }
/* The user's / the system's locale and UI language (the suite sets them). */
static LCID g_userLocale = 0x0409, g_systemLocale = 0x0409;
static WORD g_userUiLanguage = 0x0409, g_systemUiLanguage = 0x0409;
LCID GetUserDefaultLCID(void) { return g_userLocale; }
LCID GetSystemDefaultLCID(void) { return g_systemLocale; }
WORD GetUserDefaultUILanguage(void) { return g_userUiLanguage; }
WORD GetSystemDefaultUILanguage(void) { return g_systemUiLanguage; }
/* TLS: one thread, a handful of slots. */
static LPVOID g_tlsValues[8];
static int g_tlsSlotsUsed;
DWORD TlsAlloc(void) { return g_tlsSlotsUsed < 8 ? (DWORD)g_tlsSlotsUsed++ : 0xFFFFFFFFUL; }
LPVOID TlsGetValue(DWORD slot) { return slot < 8 ? g_tlsValues[slot] : NULL; }
BOOL TlsSetValue(DWORD slot, LPVOID value) { if (slot >= 8) return FALSE; g_tlsValues[slot] = value; return TRUE; }
BOOL TlsFree(DWORD slot) { (void)slot; return TRUE; }
static int g_localTimeCalls;
VOID GetLocalTime(LPSYSTEMTIME time)
{
    static const SYSTEMTIME now = { 2011, 6, 3, 15, 23, 59, 58, 0 };
    g_localTimeCalls++;
    *time = now;
}

/*---------------------------------------------------------------------------
  Code pages: 1252 exactly; CP_ACP a stand-in that is Latin-1 without U+00A4.
---------------------------------------------------------------------------*/
static const WCHAR kCp1252High[32] = {   /* bytes 0x80..0x9F */
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D,
    0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
    0x0153, 0x009D, 0x017E, 0x0178 };
static int g_lastCodePage = -1;

static WCHAR ByteToWide(UINT codePage, unsigned char byte)
{
    if (codePage == 1252 && byte >= 0x80 && byte < 0xA0) return kCp1252High[byte - 0x80];
    return byte;
}
static int WideToByte(UINT codePage, WCHAR unit)
{
    int i;
    if (codePage == CP_ACP && unit == 0x00A4) return '?';
    if (unit < 0x80 || (unit >= 0xA0 && unit < 0x100)) return unit;
    if (codePage == 1252) for (i = 0; i < 32; i++) if (kCp1252High[i] == unit) return 0x80 + i;
    return '?';
}

int MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR text, int bytes, LPWSTR out, int units)
{
    int i;
    (void)flags;
    g_lastCodePage = (int)codePage;
    if (bytes < 0) bytes = (int)strlen(text) + 1;
    if (units == 0) return bytes;
    if (units < bytes) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (i = 0; i < bytes; i++) out[i] = ByteToWide(codePage, (unsigned char)text[i]);
    return bytes;
}

int WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR text, int units, LPSTR out, int bytes,
                        LPCSTR defaultChar, PBOOL usedDefault)
{
    int i;
    (void)flags; (void)defaultChar; (void)usedDefault;
    g_lastCodePage = (int)codePage;
    if (units < 0) { units = 0; while (text[units]) units++; units++; }
    if (bytes == 0) return units;
    if (bytes < units) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (i = 0; i < units; i++) out[i] = (char)WideToByte(codePage, text[i]);
    return units;
}

static int WideLen(const WCHAR *text);

/*---------------------------------------------------------------------------
  The genuine routines: recording fakes.
---------------------------------------------------------------------------*/
typedef struct _NATIVE_CALL {
    int    routine;          /* EXNLS_NATIVE_ROUTINE, -1 = none            */
    DWORD  locale, flags, calendar, calendarType;
    int    size1, size2;
    WCHAR  text1[300], text2[64];      /* first / second string argument (wide) */
    char   ansi1[300];
    const void *format;      /* the format pointer it was given           */
    NUMBERFMTW numberFormat; CURRENCYFMTW currencyFormat;
    WCHAR  decimal[8], thousand[8], symbol[8];
    const SYSTEMTIME *when;  SYSTEMTIME whenValue;
    void  *procedure;
    void  *buffer;           /* the output buffer pointer                 */
} NATIVE_CALL;

static NATIVE_CALL g_call;
static int   g_nativeCalls;
static int   g_failError;         /* nonzero: the next native call fails with it */
static int   g_longResult;        /* formatting fakes write this many 'x' units  */

static void Record(int routine, DWORD locale, DWORD flags)
{
    memset(&g_call, 0, sizeof(g_call));
    g_call.routine = routine; g_call.locale = locale; g_call.flags = flags;
    g_nativeCalls++;
}
static void CopyWide(WCHAR *target, int capacity, LPCWSTR text, int count)
{
    int i;
    if (text == NULL) { target[0] = 0; return; }
    if (count < 0) { count = 0; while (text[count]) count++; }
    for (i = 0; i < count && i < capacity - 1; i++) target[i] = text[i];
    target[i] = 0;
}
static void CopyAnsi(char *target, int capacity, LPCSTR text, int count)
{
    int i;
    if (text == NULL) { target[0] = 0; return; }
    if (count < 0) count = (int)strlen(text);
    for (i = 0; i < count && i < capacity - 1; i++) target[i] = text[i];
    target[i] = 0;
}
static BOOL FailIfAsked(void)
{
    if (!g_failError) return FALSE;
    SetLastError((DWORD)g_failError); g_failError = 0;
    return TRUE;
}

/* A wide formatting result: "<tag>:<format or value>", or g_longResult 'x's. */
#define FAKE_RESULT_CAPACITY 2048
static int WriteWideResult(const char *tag, LPCWSTR detail, LPWSTR out, int size)
{
    WCHAR result[FAKE_RESULT_CAPACITY];
    int length = 0, i;
    if (g_longResult) { for (i = 0; i < g_longResult && i < FAKE_RESULT_CAPACITY - 1; i++) result[length++] = 'x'; }
    else {
        for (i = 0; tag[i]; i++) result[length++] = (WCHAR)tag[i];
        result[length++] = ':';
        for (i = 0; detail && detail[i] && length < FAKE_RESULT_CAPACITY - 1; i++) result[length++] = detail[i];
    }
    result[length++] = 0;
    if (size == 0) return length;
    if (size < length) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(out, result, (size_t)length * sizeof(WCHAR));
    return length;
}

static int WINAPI FakeCompareStringW(LCID locale, DWORD flags, LPCWSTR a, int na, LPCWSTR b, int nb)
{ Record(ExNlsNativeCompareStringW, locale, flags); CopyWide(g_call.text1, 300, a, na); CopyWide(g_call.text2, 64, b, nb);
  g_call.size1 = na; g_call.size2 = nb; if (FailIfAsked()) return 0; return 2; }
static int WINAPI FakeCompareStringA(LCID locale, DWORD flags, LPCSTR a, int na, LPCSTR b, int nb)
{ Record(ExNlsNativeCompareStringA, locale, flags); CopyAnsi(g_call.ansi1, 300, a, na); (void)b;
  g_call.size1 = na; g_call.size2 = nb; if (FailIfAsked()) return 0; return 3; }
static int WINAPI FakeLCMapStringW(LCID locale, DWORD flags, LPCWSTR s, int n, LPWSTR out, int size)
{ Record(ExNlsNativeLCMapStringW, locale, flags); CopyWide(g_call.text1, 300, s, n); g_call.size1 = n;
  g_call.size2 = size; g_call.buffer = out; if (FailIfAsked()) return 0; return 7; }
static int WINAPI FakeLCMapStringA(LCID locale, DWORD flags, LPCSTR s, int n, LPSTR out, int size)
{ Record(ExNlsNativeLCMapStringA, locale, flags); CopyAnsi(g_call.ansi1, 300, s, n); g_call.size1 = n;
  g_call.size2 = size; g_call.buffer = out; if (FailIfAsked()) return 0; return 8; }
/* LCIDs the fake Windows 2000 does not serve (a Vista locale it lacks). */
static DWORD g_unservedLocales[16];
static int   g_unservedCount;
static BOOL IsUnserved(LCID locale)
{
    int i;
    for (i = 0; i < g_unservedCount; i++) if (g_unservedLocales[i] == locale) return TRUE;
    return FALSE;
}
static int WINAPI FakeGetLocaleInfoW(LCID locale, LCTYPE type, LPWSTR out, int size)
{
    Record(ExNlsNativeGetLocaleInfoW, locale, type); g_call.size1 = size; g_call.buffer = out;
    if (FailIfAsked()) return 0;
    if (IsUnserved(locale)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    /* The English and native language names ExNls reads for
       LOCALE_SLANGDISPLAYNAME, and the ANSI code page of a locale. */
    if (type == 0x1001 || type == 0x0004) {
        static const WCHAR english[] = { 'L','a','n','g',0 }, native[] = { 'N','a','t','i','v','e',0 };
        const WCHAR *text = type == 0x1001 ? english : native;
        int n = WideLen(text) + 1, i;
        if (size == 0) return n;
        for (i = 0; i < n; i++) out[i] = text[i];
        return n;
    }
    if (type == (0x1004 | 0x20000000)) { *(DWORD *)out = 1252; return 2; }
    return 11;
}
static int WINAPI FakeGetLocaleInfoA(LCID locale, LCTYPE type, LPSTR out, int size)
{
    Record(ExNlsNativeGetLocaleInfoA, locale, type); g_call.size1 = size; g_call.buffer = out;
    if (FailIfAsked()) return 0;
    return 12;
}
static BOOL WINAPI FakeIsValidLocale(LCID locale, DWORD flags)
{ Record(ExNlsNativeIsValidLocale, locale, flags); if (FailIfAsked()) return FALSE; return 13; }
static BOOL WINAPI FakeGetStringTypeExA(LCID locale, DWORD type, LPCSTR s, int n, LPWORD out)
{ Record(ExNlsNativeGetStringTypeExA, locale, type); CopyAnsi(g_call.ansi1, 300, s, n); g_call.size1 = n;
  g_call.buffer = out; if (FailIfAsked()) return FALSE; return 14; }
static BOOL WINAPI FakeGetStringTypeExW(LCID locale, DWORD type, LPCWSTR s, int n, LPWORD out)
{ Record(ExNlsNativeGetStringTypeExW, locale, type); CopyWide(g_call.text1, 300, s, n); g_call.size1 = n;
  g_call.buffer = out; if (FailIfAsked()) return FALSE; return 16; }
static BOOL WINAPI FakeGetStringTypeA(LCID locale, DWORD type, LPCSTR s, int n, LPWORD out)
{ Record(ExNlsNativeGetStringTypeA, locale, type); CopyAnsi(g_call.ansi1, 300, s, n); g_call.size1 = n;
  g_call.buffer = out; if (FailIfAsked()) return FALSE; return 15; }

static int WINAPI FakeGetNumberFormatW(LCID locale, DWORD flags, LPCWSTR value, const NUMBERFMTW *format,
                                       LPWSTR out, int size)
{
    Record(ExNlsNativeGetNumberFormatW, locale, flags); CopyWide(g_call.text1, 300, value, -1);
    g_call.format = format; g_call.size1 = size; g_call.buffer = out;
    if (format) { g_call.numberFormat = *format; CopyWide(g_call.decimal, 8, format->lpDecimalSep, -1);
                  CopyWide(g_call.thousand, 8, format->lpThousandSep, -1); }
    if (FailIfAsked()) return 0;
    return WriteWideResult("num", value, out, size);
}
static int WINAPI FakeGetNumberFormatA(LCID locale, DWORD flags, LPCSTR value, const NUMBERFMTA *format,
                                       LPSTR out, int size)
{ Record(ExNlsNativeGetNumberFormatA, locale, flags); CopyAnsi(g_call.ansi1, 300, value, -1);
  g_call.format = format; g_call.size1 = size; g_call.buffer = out; if (FailIfAsked()) return 0; return 21; }
static int WINAPI FakeGetCurrencyFormatW(LCID locale, DWORD flags, LPCWSTR value, const CURRENCYFMTW *format,
                                         LPWSTR out, int size)
{
    Record(ExNlsNativeGetCurrencyFormatW, locale, flags); CopyWide(g_call.text1, 300, value, -1);
    g_call.format = format; g_call.size1 = size; g_call.buffer = out;
    if (format) { g_call.currencyFormat = *format; CopyWide(g_call.decimal, 8, format->lpDecimalSep, -1);
                  CopyWide(g_call.thousand, 8, format->lpThousandSep, -1);
                  CopyWide(g_call.symbol, 8, format->lpCurrencySymbol, -1); }
    if (FailIfAsked()) return 0;
    return WriteWideResult("cur", value, out, size);
}
static int WINAPI FakeGetCurrencyFormatA(LCID locale, DWORD flags, LPCSTR value, const CURRENCYFMTA *format,
                                         LPSTR out, int size)
{ Record(ExNlsNativeGetCurrencyFormatA, locale, flags); CopyAnsi(g_call.ansi1, 300, value, -1);
  g_call.format = format; g_call.size1 = size; g_call.buffer = out; if (FailIfAsked()) return 0; return 22; }
static int WINAPI FakeGetDateFormatW(LCID locale, DWORD flags, const SYSTEMTIME *date, LPCWSTR format,
                                     LPWSTR out, int size)
{
    Record(ExNlsNativeGetDateFormatW, locale, flags); CopyWide(g_call.text1, 300, format, -1);
    g_call.format = format; g_call.when = date; if (date) g_call.whenValue = *date;
    g_call.size1 = size; g_call.buffer = out;
    if (FailIfAsked()) return 0;
    return WriteWideResult("date", format, out, size);
}
static int WINAPI FakeGetDateFormatA(LCID locale, DWORD flags, const SYSTEMTIME *date, LPCSTR format,
                                     LPSTR out, int size)
{ Record(ExNlsNativeGetDateFormatA, locale, flags); CopyAnsi(g_call.ansi1, 300, format, -1); g_call.when = date;
  g_call.size1 = size; g_call.buffer = out; if (FailIfAsked()) return 0; return 23; }
static int WINAPI FakeGetTimeFormatW(LCID locale, DWORD flags, const SYSTEMTIME *time, LPCWSTR format,
                                     LPWSTR out, int size)
{
    Record(ExNlsNativeGetTimeFormatW, locale, flags); CopyWide(g_call.text1, 300, format, -1);
    g_call.format = format; g_call.when = time; if (time) g_call.whenValue = *time;
    g_call.size1 = size; g_call.buffer = out;
    if (FailIfAsked()) return 0;
    return WriteWideResult("time", format, out, size);
}
static int WINAPI FakeGetTimeFormatA(LCID locale, DWORD flags, const SYSTEMTIME *time, LPCSTR format,
                                     LPSTR out, int size)
{ Record(ExNlsNativeGetTimeFormatA, locale, flags); CopyAnsi(g_call.ansi1, 300, format, -1); g_call.when = time;
  g_call.size1 = size; g_call.buffer = out; if (FailIfAsked()) return 0; return 24; }

/* GetCalendarInfoW: answers CAL_ITWODIGITYEARMAX for English's Gregorian
   calendar with the "user setting" 2049 (2029 with CAL_NOUSEROVERRIDE). */
static int WINAPI FakeGetCalendarInfoW(LCID locale, CALID calendar, CALTYPE type, LPWSTR out, int size,
                                       LPDWORD value)
{
    static const WCHAR user[] = { '2','0','4','9', 0 }, standard[] = { '2','0','2','9', 0 };
    Record(ExNlsNativeGetCalendarInfoW, locale, type); g_call.calendar = calendar; g_call.calendarType = type;
    g_call.size1 = size; g_call.buffer = out;
    if (FailIfAsked()) return 0;
    if ((type & 0xFFFF) == EXNLS_CAL_ITWODIGITYEARMAX) {
        BOOL noUser = (type & EXNLS_CAL_NOUSEROVERRIDE) != 0;
        if (type & EXNLS_CAL_RETURN_NUMBER) { *value = noUser ? 2029 : 2049; return 2; }
        return ExNlsReturnWideString(noUser ? standard : user, out, size);
    }
    return 31;
}
static int WINAPI FakeGetCalendarInfoA(LCID locale, CALID calendar, CALTYPE type, LPSTR out, int size,
                                       LPDWORD value)
{
    Record(ExNlsNativeGetCalendarInfoA, locale, type); g_call.calendar = calendar; g_call.calendarType = type;
    g_call.size1 = size; g_call.buffer = out;
    if (FailIfAsked()) return 0;
    if ((type & 0xFFFF) == EXNLS_CAL_ITWODIGITYEARMAX) {
        if (type & EXNLS_CAL_RETURN_NUMBER) { *value = 2049; return 4; }
        if (size == 0) return 5;
        if (size < 5) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        memcpy(out, "2049", 5); return 5;
    }
    return 32;
}
#define ENUM_FAKE(name, routine, proctype, result)                                         \
    static BOOL WINAPI name(proctype procedure, LCID locale, DWORD flags)                    \
    {                                                                                       \
        Record(routine, locale, flags); g_call.procedure = (void *)procedure;               \
        if (FailIfAsked()) return FALSE;                                                    \
        return result;                                                                      \
    }
ENUM_FAKE(FakeEnumDateFormatsW,   ExNlsNativeEnumDateFormatsW,   DATEFMT_ENUMPROCW,   41)
ENUM_FAKE(FakeEnumDateFormatsA,   ExNlsNativeEnumDateFormatsA,   DATEFMT_ENUMPROCA,   42)
ENUM_FAKE(FakeEnumDateFormatsExW, ExNlsNativeEnumDateFormatsExW, DATEFMT_ENUMPROCEXW, 43)
ENUM_FAKE(FakeEnumDateFormatsExA, ExNlsNativeEnumDateFormatsExA, DATEFMT_ENUMPROCEXA, 44)
ENUM_FAKE(FakeEnumTimeFormatsW,   ExNlsNativeEnumTimeFormatsW,   TIMEFMT_ENUMPROCW,   45)
ENUM_FAKE(FakeEnumTimeFormatsA,   ExNlsNativeEnumTimeFormatsA,   TIMEFMT_ENUMPROCA,   46)
#define CALENUM_FAKE(name, routine, proctype, result)                                      \
    static BOOL WINAPI name(proctype procedure, LCID locale, CALID calendar, CALTYPE type)  \
    {                                                                                       \
        Record(routine, locale, type); g_call.calendar = calendar; g_call.calendarType = type; \
        g_call.procedure = (void *)procedure;                                               \
        if (FailIfAsked()) return FALSE;                                                    \
        return result;                                                                      \
    }
CALENUM_FAKE(FakeEnumCalendarInfoW,   ExNlsNativeEnumCalendarInfoW,   CALINFO_ENUMPROCW,   47)
CALENUM_FAKE(FakeEnumCalendarInfoA,   ExNlsNativeEnumCalendarInfoA,   CALINFO_ENUMPROCA,   48)
CALENUM_FAKE(FakeEnumCalendarInfoExW, ExNlsNativeEnumCalendarInfoExW, CALINFO_ENUMPROCEXW, 49)
CALENUM_FAKE(FakeEnumCalendarInfoExA, ExNlsNativeEnumCalendarInfoExA, CALINFO_ENUMPROCEXA, 50)

static void *const g_fakeNatives[ExNlsNativeRoutineCount] = {
    (void *)FakeCompareStringW, (void *)FakeCompareStringA, (void *)FakeLCMapStringW, (void *)FakeLCMapStringA,
    (void *)FakeGetLocaleInfoW, (void *)FakeGetLocaleInfoA, (void *)FakeIsValidLocale, (void *)FakeGetStringTypeExA,
    (void *)FakeGetStringTypeA, (void *)FakeGetNumberFormatW, (void *)FakeGetNumberFormatA,
    (void *)FakeGetCurrencyFormatW, (void *)FakeGetCurrencyFormatA, (void *)FakeGetDateFormatW,
    (void *)FakeGetDateFormatA, (void *)FakeGetTimeFormatW, (void *)FakeGetTimeFormatA,
    (void *)FakeGetCalendarInfoW, (void *)FakeGetCalendarInfoA, (void *)FakeEnumDateFormatsW,
    (void *)FakeEnumDateFormatsA, (void *)FakeEnumDateFormatsExW, (void *)FakeEnumDateFormatsExA,
    (void *)FakeEnumTimeFormatsW, (void *)FakeEnumTimeFormatsA, (void *)FakeEnumCalendarInfoW,
    (void *)FakeEnumCalendarInfoA, (void *)FakeEnumCalendarInfoExW, (void *)FakeEnumCalendarInfoExA,
    (void *)FakeGetStringTypeExW,
};
static const char *const g_nativeNames[ExNlsNativeRoutineCount] = {
    "CompareStringW", "CompareStringA", "LCMapStringW", "LCMapStringA", "GetLocaleInfoW", "GetLocaleInfoA",
    "IsValidLocale", "GetStringTypeExA", "GetStringTypeA", "GetNumberFormatW", "GetNumberFormatA",
    "GetCurrencyFormatW", "GetCurrencyFormatA", "GetDateFormatW", "GetDateFormatA", "GetTimeFormatW",
    "GetTimeFormatA", "GetCalendarInfoW", "GetCalendarInfoA", "EnumDateFormatsW", "EnumDateFormatsA",
    "EnumDateFormatsExW", "EnumDateFormatsExA", "EnumTimeFormatsW", "EnumTimeFormatsA", "EnumCalendarInfoW",
    "EnumCalendarInfoA", "EnumCalendarInfoExW", "EnumCalendarInfoExA", "GetStringTypeExW",
};

/*---------------------------------------------------------------------------
  The registry ntdll reads for IsValidLocale(LCID_INSTALLED).
---------------------------------------------------------------------------*/
typedef struct _FAKE_VALUE { char key[200]; char name[40]; ULONG type; char data[40]; } FAKE_VALUE;
static FAKE_VALUE g_registry[16];
static int g_registryCount, g_openKeys, g_failOpen;

typedef struct _COUNTED { USHORT Length, MaximumLength; WCHAR *Buffer; } COUNTED;
typedef struct _ATTRIBUTES { ULONG Length; HANDLE Root; COUNTED *Name; ULONG Attributes; PVOID Sd, Qos; } ATTRIBUTES;

static void Narrow(const COUNTED *text, char *out, int capacity)
{
    int i, n = text->Length / 2;
    for (i = 0; i < n && i < capacity - 1; i++) out[i] = (char)text->Buffer[i];
    out[i] = 0;
}
static NTSTATUS WINAPI FakeNtOpenKey(HANDLE *key, DWORD access, void *attributesPointer)
{
    ATTRIBUTES *attributes = (ATTRIBUTES *)attributesPointer;
    char path[200];
    char *copy;
    (void)access;
    if (g_failOpen) return (NTSTATUS)0xC0000034;
    Narrow(attributes->Name, path, sizeof(path));
    copy = (char *)malloc(strlen(path) + 1); strcpy(copy, path);
    *key = copy; g_openKeys++;
    return 0;
}
static NTSTATUS WINAPI FakeNtQueryValueKey(HANDLE key, void *valueName, DWORD informationClass, void *information,
                                           ULONG length, ULONG *resultLength)
{
    char name[40];
    int i, j;
    ULONG *partial = (ULONG *)information;   /* TitleIndex, Type, DataLength, Data */
    if (informationClass != 2) return (NTSTATUS)0xC000000D;
    Narrow((const COUNTED *)valueName, name, sizeof(name));
    for (i = 0; i < g_registryCount; i++) {
        if (strcmp(g_registry[i].key, (const char *)key) || strcmp(g_registry[i].name, name)) continue;
        {
            int units = (int)strlen(g_registry[i].data) + 1;
            ULONG needed = 12 + (ULONG)units * 2;
            if (needed > length) return (NTSTATUS)0x80000005;
            partial[0] = 0; partial[1] = g_registry[i].type; partial[2] = (ULONG)units * 2;
            for (j = 0; j < units; j++) ((WCHAR *)(partial + 3))[j] = (WCHAR)(unsigned char)g_registry[i].data[j];
            *resultLength = needed;
            return 0;
        }
    }
    return (NTSTATUS)0xC0000034;
}
static NTSTATUS WINAPI FakeNtClose(HANDLE handle) { free(handle); g_openKeys--; return 0; }
/* KeyValueFullInformation over the same fake registry, in table order. */
static NTSTATUS WINAPI FakeNtEnumerateValueKey(HANDLE key, ULONG index, DWORD informationClass, void *information,
                                               ULONG length, ULONG *resultLength)
{
    ULONG *full = (ULONG *)information;   /* TitleIndex, Type, DataOffset, DataLength, NameLength, Name */
    int i, j, seen = 0;
    if (informationClass != 1) return (NTSTATUS)0xC000000D;
    for (i = 0; i < g_registryCount; i++) {
        int nameUnits, dataUnits;
        ULONG needed;
        if (strcmp(g_registry[i].key, (const char *)key)) continue;
        if (seen++ != (int)index) continue;
        nameUnits = (int)strlen(g_registry[i].name);
        dataUnits = (int)strlen(g_registry[i].data) + 1;
        needed = 20 + (ULONG)nameUnits * 2 + (ULONG)dataUnits * 2;
        if (needed > length) return (NTSTATUS)0x80000005;
        full[0] = 0; full[1] = g_registry[i].type; full[2] = 20 + (ULONG)nameUnits * 2;
        full[3] = (ULONG)dataUnits * 2; full[4] = (ULONG)nameUnits * 2;
        for (j = 0; j < nameUnits; j++) ((WCHAR *)(full + 5))[j] = (WCHAR)(unsigned char)g_registry[i].name[j];
        for (j = 0; j < dataUnits; j++)
            ((WCHAR *)((char *)information + full[2]))[j] = (WCHAR)(unsigned char)g_registry[i].data[j];
        *resultLength = needed;
        return 0;
    }
    return (NTSTATUS)0x8000001A;   /* STATUS_NO_MORE_ENTRIES */
}
static int g_impersonating;
static NTSTATUS WINAPI FakeNtOpenThreadToken(HANDLE thread, DWORD access, BOOLEAN openAsSelf, HANDLE *token)
{
    (void)thread; (void)access; (void)openAsSelf;
    if (!g_impersonating) return (NTSTATUS)0xC000007C;   /* STATUS_NO_TOKEN */
    *token = malloc(1); g_openKeys++;
    return 0;
}

/*---------------------------------------------------------------------------
  Module lookup.
---------------------------------------------------------------------------*/
#define FAKE_KERNEL32 ((HMODULE)0x7C570000)
#define FAKE_NTDLL    ((HMODULE)0x77F80000)
static enum { ModeAliases, ModeNames, ModeForwarding, ModeLazy } g_mode;
static int g_procLookups;

static BOOL WideEqualsNoCase(LPCWSTR wide, const char *ascii)
{
    for (; *ascii; wide++, ascii++) {
        WCHAR c = *wide; if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        if (c != (WCHAR)*ascii) return FALSE;
    }
    return *wide == 0;
}
HMODULE GetModuleHandleW(LPCWSTR name)
{
    if (WideEqualsNoCase(name, "kernel32.dll")) return FAKE_KERNEL32;
    if (WideEqualsNoCase(name, "ntdll.dll")) return FAKE_NTDLL;
    return NULL;
}
FARPROC GetProcAddress(HMODULE module, LPCSTR name)
{
    int i;
    g_procLookups++;
    if (module == FAKE_NTDLL) {
        if (!strcmp(name, "NtOpenKey")) return (FARPROC)FakeNtOpenKey;
        if (!strcmp(name, "NtQueryValueKey")) return (FARPROC)FakeNtQueryValueKey;
        if (!strcmp(name, "NtClose")) return (FARPROC)FakeNtClose;
        if (!strcmp(name, "NtEnumerateValueKey")) return (FARPROC)FakeNtEnumerateValueKey;
        if (!strcmp(name, "NtOpenThreadToken")) return (FARPROC)FakeNtOpenThreadToken;
        return NULL;
    }
    if (module != FAKE_KERNEL32) return NULL;
    if ((ULONG_PTR)name < 0x10000) {
        ULONG_PTR ordinal = (ULONG_PTR)name;
        if (g_mode != ModeAliases && g_mode != ModeLazy) return NULL;
        if (ordinal >= EXNLS_FIRST_ALIAS_ORDINAL && ordinal < EXNLS_FIRST_ALIAS_ORDINAL + ExNlsNativeRoutineCount)
            return (FARPROC)g_fakeNatives[ordinal - EXNLS_FIRST_ALIAS_ORDINAL];
        return NULL;
    }
    for (i = 0; i < ExNlsNativeRoutineCount; i++) {
        if (strcmp(name, g_nativeNames[i])) continue;
        if (g_mode == ModeForwarding) return (FARPROC)(ULONG_PTR)(__ImageBase + 0x100 + i);   /* "inside ExNls" */
        return (FARPROC)g_fakeNatives[i];
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  The exports under test.
---------------------------------------------------------------------------*/
BOOL WINAPI DllEntry(HINSTANCE, DWORD, LPVOID);
/* Windows Vista's named-locale functions and UI languages (exnls_names.c,
   exnls_namedex.c, exnls_uilang.c). */
LCID WINAPI ExNlsLocaleNameToLCID(LPCWSTR, DWORD);
int  WINAPI ExNlsLCIDToLocaleName(LCID, LPWSTR, int, DWORD);
BOOL WINAPI ExNlsIsValidLocaleName(LPCWSTR);
int  WINAPI ExNlsGetUserDefaultLocaleName(LPWSTR, int);
int  WINAPI ExNlsGetSystemDefaultLocaleName(LPWSTR, int);
int  WINAPI ExNlsResolveLocaleName(LPCWSTR, LPWSTR, int);
BOOL WINAPI ExNlsEnumSystemLocalesEx(BOOL (CALLBACK *)(LPWSTR, DWORD, LPARAM), DWORD, LPARAM, LPVOID);
int  WINAPI ExNlsGetLocaleInfoEx(LPCWSTR, LCTYPE, LPWSTR, int);
BOOL WINAPI ExNlsGetUserPreferredUILanguages(DWORD, PULONG, LPWSTR, PULONG);
BOOL WINAPI ExNlsGetSystemPreferredUILanguages(DWORD, PULONG, LPWSTR, PULONG);
BOOL WINAPI ExNlsGetThreadPreferredUILanguages(DWORD, PULONG, LPWSTR, PULONG);
BOOL WINAPI ExNlsSetThreadPreferredUILanguages(DWORD, LPCWSTR, PULONG);
int  WINAPI ExNlsCompareStringW(LCID, DWORD, LPCWSTR, int, LPCWSTR, int);
int  WINAPI ExNlsCompareStringA(LCID, DWORD, LPCSTR, int, LPCSTR, int);
int  WINAPI ExNlsLCMapStringW(LCID, DWORD, LPCWSTR, int, LPWSTR, int);
int  WINAPI ExNlsLCMapStringA(LCID, DWORD, LPCSTR, int, LPSTR, int);
int  WINAPI ExNlsGetLocaleInfoW(LCID, LCTYPE, LPWSTR, int);
int  WINAPI ExNlsGetLocaleInfoA(LCID, LCTYPE, LPSTR, int);
BOOL WINAPI ExNlsIsValidLocale(LCID, DWORD);
BOOL WINAPI ExNlsGetStringTypeExA(LCID, DWORD, LPCSTR, int, LPWORD);
BOOL WINAPI ExNlsGetStringTypeA(LCID, DWORD, LPCSTR, int, LPWORD);
BOOL WINAPI ExNlsGetStringTypeExW(LCID, DWORD, LPCWSTR, int, LPWORD);
int  WINAPI ExNlsGetNumberFormatW(LCID, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int);
int  WINAPI ExNlsGetNumberFormatA(LCID, DWORD, LPCSTR, const NUMBERFMTA *, LPSTR, int);
int  WINAPI ExNlsGetCurrencyFormatW(LCID, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int);
int  WINAPI ExNlsGetCurrencyFormatA(LCID, DWORD, LPCSTR, const CURRENCYFMTA *, LPSTR, int);
int  WINAPI ExNlsGetDateFormatW(LCID, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
int  WINAPI ExNlsGetDateFormatA(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int);
int  WINAPI ExNlsGetTimeFormatW(LCID, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
int  WINAPI ExNlsGetTimeFormatA(LCID, DWORD, const SYSTEMTIME *, LPCSTR, LPSTR, int);
int  WINAPI ExNlsGetCalendarInfoW(LCID, CALID, CALTYPE, LPWSTR, int, LPDWORD);
int  WINAPI ExNlsGetCalendarInfoA(LCID, CALID, CALTYPE, LPSTR, int, LPDWORD);
BOOL WINAPI ExNlsEnumDateFormatsW(DATEFMT_ENUMPROCW, LCID, DWORD);
BOOL WINAPI ExNlsEnumDateFormatsA(DATEFMT_ENUMPROCA, LCID, DWORD);
BOOL WINAPI ExNlsEnumDateFormatsExW(DATEFMT_ENUMPROCEXW, LCID, DWORD);
BOOL WINAPI ExNlsEnumDateFormatsExA(DATEFMT_ENUMPROCEXA, LCID, DWORD);
BOOL WINAPI ExNlsEnumTimeFormatsW(TIMEFMT_ENUMPROCW, LCID, DWORD);
BOOL WINAPI ExNlsEnumTimeFormatsA(TIMEFMT_ENUMPROCA, LCID, DWORD);
BOOL WINAPI ExNlsEnumCalendarInfoW(CALINFO_ENUMPROCW, LCID, CALID, CALTYPE);
BOOL WINAPI ExNlsEnumCalendarInfoA(CALINFO_ENUMPROCA, LCID, CALID, CALTYPE);
BOOL WINAPI ExNlsEnumCalendarInfoExW(CALINFO_ENUMPROCEXW, LCID, CALID, CALTYPE);
BOOL WINAPI ExNlsEnumCalendarInfoExA(CALINFO_ENUMPROCEXA, LCID, CALID, CALTYPE);

/*---------------------------------------------------------------------------
  Replies. Values are printed in the same canonical form as
  test/nlsinvarianttest.c so that the suite can compare them with
  test/nlsinvariant_xp.h directly.
---------------------------------------------------------------------------*/
static char g_reply[8192];
static size_t g_replyLength;
static void Out(const char *text) { size_t n = strlen(text); if (g_replyLength + n < sizeof(g_reply) - 1) { memcpy(g_reply + g_replyLength, text, n); g_replyLength += n; g_reply[g_replyLength] = 0; } }
static void OutF(const char *format, long value) { char text[64]; snprintf(text, sizeof(text), format, value); Out(text); }
static void OutWide(const WCHAR *text, int count)
{
    int i; char one[16];
    for (i = 0; i < count; i++) {
        if (text[i] >= 0x20 && text[i] < 0x7F && text[i] != '\\' && text[i] != '|') { one[0] = (char)text[i]; one[1] = 0; }
        else snprintf(one, sizeof(one), "\\u%04X", text[i]);
        Out(one);
    }
}
static void OutAnsi(const char *text, int count)
{
    int i; char one[16];
    for (i = 0; i < count; i++) {
        unsigned char byte = (unsigned char)text[i];
        if (byte >= 0x20 && byte < 0x7F && byte != '\\' && byte != '|') { one[0] = (char)byte; one[1] = 0; }
        else snprintf(one, sizeof(one), "\\x%02X", byte);
        Out(one);
    }
}
static int WideLen(const WCHAR *text) { int n = 0; while (text[n]) n++; return n; }
static void OutBytes(const void *data, int count)
{
    int i; char one[4];
    for (i = 0; i < count; i++) { snprintf(one, sizeof(one), "%02X", ((const unsigned char *)data)[i]); Out(one); }
}
static void OutResult(long result, DWORD error)
{
    OutF("ret=%ld", result);
    if (result == 0) OutF(" err=%ld", (long)error);
}
/* What the last native call was given: "native=<routine> locale=... flags=..." */
static void OutNativeCall(void)
{
    if (g_nativeCalls == 0) { Out(" native=none"); return; }
    OutF(" native=%ld", g_call.routine);
    OutF(" locale=%lx", (long)g_call.locale);
    OutF(" flags=%lx", (long)g_call.flags);
}

/*---------------------------------------------------------------------------
  Enumeration callbacks.
---------------------------------------------------------------------------*/
static char  g_enumerated[2048];
static int   g_enumeratedCount;
static int   g_stopAfterFirst;
/* Append one enumerated value (escaped as in the replies) to g_enumerated. */
static void EnumAppend(const char *escaped, long calendar)
{
    char suffix[24] = "";
    if (calendar >= 0) snprintf(suffix, sizeof(suffix), "@%ld", calendar);
    if (g_enumeratedCount++) strncat(g_enumerated, "|", sizeof(g_enumerated) - strlen(g_enumerated) - 1);
    strncat(g_enumerated, escaped, sizeof(g_enumerated) - strlen(g_enumerated) - 1);
    strncat(g_enumerated, suffix, sizeof(g_enumerated) - strlen(g_enumerated) - 1);
}
static void EnumAddWide(const WCHAR *text, long calendar)
{
    char escaped[512] = "", one[16];
    int i;
    for (i = 0; text[i] && strlen(escaped) < sizeof(escaped) - 8; i++) {
        if (text[i] >= 0x20 && text[i] < 0x7F && text[i] != '\\' && text[i] != '|') { one[0] = (char)text[i]; one[1] = 0; }
        else snprintf(one, sizeof(one), "\\u%04X", text[i]);
        strcat(escaped, one);
    }
    EnumAppend(escaped, calendar);
}
static void EnumAddAnsi(const char *text, long calendar)
{
    char escaped[512] = "", one[16];
    int i;
    for (i = 0; text[i] && strlen(escaped) < sizeof(escaped) - 8; i++) {
        unsigned char byte = (unsigned char)text[i];
        if (byte >= 0x20 && byte < 0x7F && byte != '\\' && byte != '|') { one[0] = (char)byte; one[1] = 0; }
        else snprintf(one, sizeof(one), "\\x%02X", byte);
        strcat(escaped, one);
    }
    EnumAppend(escaped, calendar);
}
static BOOL CALLBACK CollectW(LPWSTR text) { EnumAddWide(text, -1); text[0] = 'Z'; return !g_stopAfterFirst; }
/* EnumSystemLocalesEx: "name@flags"; a wrong lParam is marked. */
static BOOL CALLBACK CollectLocaleEx(LPWSTR name, DWORD flags, LPARAM parameter)
{
    EnumAddWide(name, parameter == 0x1234 ? (long)flags : 999);
    return !g_stopAfterFirst;
}
static BOOL CALLBACK CollectA(LPSTR text) { EnumAddAnsi(text, -1); text[0] = 'Z'; return !g_stopAfterFirst; }
static BOOL CALLBACK CollectExW(LPWSTR text, CALID calendar) { EnumAddWide(text, (long)calendar); return !g_stopAfterFirst; }
static BOOL CALLBACK CollectExA(LPSTR text, CALID calendar) { EnumAddAnsi(text, (long)calendar); return !g_stopAfterFirst; }

/*---------------------------------------------------------------------------
  Commands.
---------------------------------------------------------------------------*/
static unsigned long Hex(const char *text) { return strtoul(text, NULL, 16); }

/* Decode a hex string of UTF-16LE into a wide buffer ("-" = NULL). */
static WCHAR *WideArgument(const char *hex, WCHAR *buffer, int capacity)
{
    int i, n;
    if (!strcmp(hex, "-")) return NULL;
    if (!strcmp(hex, "=")) { buffer[0] = 0; return buffer; }
    n = (int)strlen(hex) / 4;
    for (i = 0; i < n && i < capacity - 1; i++) {
        char unit[5]; memcpy(unit, hex + 4 * i, 4); unit[4] = 0;
        buffer[i] = (WCHAR)strtoul(unit, NULL, 16);
        buffer[i] = (WCHAR)(((buffer[i] & 0xFF) << 8) | (buffer[i] >> 8));   /* the hex is little-endian */
    }
    buffer[i] = 0;
    return buffer;
}
static char *AnsiArgument(const char *hex, char *buffer, int capacity)
{
    int i, n;
    if (!strcmp(hex, "-")) return NULL;
    if (!strcmp(hex, "=")) { buffer[0] = 0; return buffer; }
    n = (int)strlen(hex) / 2;
    for (i = 0; i < n && i < capacity - 1; i++) { char byte[3] = { hex[2 * i], hex[2 * i + 1], 0 }; buffer[i] = (char)strtoul(byte, NULL, 16); }
    buffer[i] = 0;
    return buffer;
}

static void Dispatch(char *line)
{
    char *argv[16];
    int argc = 0, result, i;
    static WCHAR wide1[2048], wide2[256], out[2048];
    static char ansi1[2048], ansi2[256], aout[2048];
    char *cursor = strtok(line, " \t\r\n");
    while (cursor && argc < 16) { argv[argc++] = cursor; cursor = strtok(NULL, " \t\r\n"); }
    g_replyLength = 0; g_reply[0] = 0;
    if (argc == 0) { Out("?"); return; }
    g_nativeCalls = 0; g_lastError = 0xEEEE; memset(&g_call, 0, sizeof(g_call)); g_call.routine = -1;
    memset(out, 0xCC, sizeof(out)); memset(aout, 0xCC, sizeof(aout));

    if (!strcmp(argv[0], "fail") && argc == 2) { g_failError = (int)strtol(argv[1], NULL, 10); Out("ok"); return; }
    if (!strcmp(argv[0], "long") && argc == 2) { g_longResult = (int)strtol(argv[1], NULL, 10); Out("ok"); return; }
    if (!strcmp(argv[0], "failalloc")) { g_failNextAllocation = 1; Out("ok"); return; }
    if (!strcmp(argv[0], "stopfirst") && argc == 2) { g_stopAfterFirst = atoi(argv[1]); Out("ok"); return; }
    if (!strcmp(argv[0], "regclear")) { g_registryCount = 0; g_failOpen = 0; Out("ok"); return; }
    if (!strcmp(argv[0], "regfailopen")) { g_failOpen = 1; Out("ok"); return; }
    if (!strcmp(argv[0], "regset") && argc == 5) {   /* regset <key> <name> <type> <data|=> */
        FAKE_VALUE *value = &g_registry[g_registryCount++];
        snprintf(value->key, sizeof(value->key), "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\%s",
                 !strcmp(argv[1], "locale") ? "Locale" : !strcmp(argv[1], "alternate") ? "Locale\\Alternate Sorts"
                 : "Language Groups");
        snprintf(value->name, sizeof(value->name), "%s", argv[2]);
        value->type = (ULONG)atoi(argv[3]);
        snprintf(value->data, sizeof(value->data), "%s", strcmp(argv[4], "=") ? argv[4] : "");
        Out("ok"); return;
    }
    /* Windows Vista's names and UI languages. Names travel as hex UTF-16LE
       ("-" NULL, "=" empty), as the other wide arguments. */
    if (!strcmp(argv[0], "unserved") && argc == 2) { g_unservedLocales[g_unservedCount++] = Hex(argv[1]); Out("ok"); return; }
    if (!strcmp(argv[0], "defaults") && argc == 5) {   /* defaults <user lcid> <system lcid> <user ui> <system ui> */
        g_userLocale = Hex(argv[1]); g_systemLocale = Hex(argv[2]);
        g_userUiLanguage = (WORD)Hex(argv[3]); g_systemUiLanguage = (WORD)Hex(argv[4]);
        Out("ok"); return;
    }
    if (!strcmp(argv[0], "impersonate") && argc == 2) { g_impersonating = atoi(argv[1]); Out("ok"); return; }
    if (!strcmp(argv[0], "threadexit")) { DllEntry((HINSTANCE)__ImageBase, 3, NULL); Out("ok"); return; }
    if (!strcmp(argv[0], "ln2l") && argc == 3) {
        LCID locale = ExNlsLocaleNameToLCID(WideArgument(argv[1], wide1, 2048), Hex(argv[2]));
        OutF("ret=%lx", (long)locale); if (locale == 0) OutF(" err=%ld", (long)g_lastError);
        return;
    }
    if (!strcmp(argv[0], "l2ln") && argc >= 4) {   /* l2ln <lcid> <size> <flags> [null] */
        WCHAR *buffer = (argc == 5 && !strcmp(argv[4], "null")) ? NULL : out;
        result = ExNlsLCIDToLocaleName(Hex(argv[1]), buffer, atoi(argv[2]), Hex(argv[3]));
        OutResult(result, g_lastError);
        if (result && buffer) { Out(" val="); OutWide(out, WideLen(out)); }
        return;
    }
    if (!strcmp(argv[0], "ivln") && argc == 2) { OutF("ret=%ld", (long)ExNlsIsValidLocaleName(WideArgument(argv[1], wide1, 2048))); return; }
    if ((!strcmp(argv[0], "udln") || !strcmp(argv[0], "sdln")) && argc == 2) {
        result = argv[0][0] == 'u' ? ExNlsGetUserDefaultLocaleName(out, atoi(argv[1]))
                                   : ExNlsGetSystemDefaultLocaleName(out, atoi(argv[1]));
        OutResult(result, g_lastError);
        if (result) { Out(" val="); OutWide(out, WideLen(out)); }
        return;
    }
    if (!strcmp(argv[0], "rln") && argc == 3) {
        result = ExNlsResolveLocaleName(WideArgument(argv[1], wide1, 2048), out, atoi(argv[2]));
        OutResult(result, g_lastError);
        if (result && atoi(argv[2]) != 0) { Out(" val="); OutWide(out, WideLen(out)); }
        return;
    }
    if (!strcmp(argv[0], "glex") && argc == 4) {   /* glex <name> <type> <size> */
        result = ExNlsGetLocaleInfoEx(WideArgument(argv[1], wide1, 2048), Hex(argv[2]), out, atoi(argv[3]));
        OutResult(result, g_lastError);
        if (result && (Hex(argv[2]) & 0x20000000)) OutF(" num=%lu", (unsigned long)*(DWORD *)out);
        else if (result && atoi(argv[3]) != 0) { Out(" val="); OutWide(out, WideLen(out)); }
        return;
    }
    if (!strcmp(argv[0], "uil") && argc == 4) {   /* uil <user|system|thread> <flags> <size> */
        ULONG count = 0xEEEE, size = (ULONG)atoi(argv[3]);
        BOOL ok;
        WCHAR *buffer = size ? out : NULL;
        if (argv[1][0] == 'u') ok = ExNlsGetUserPreferredUILanguages(Hex(argv[2]), &count, buffer, &size);
        else if (argv[1][0] == 's') ok = ExNlsGetSystemPreferredUILanguages(Hex(argv[2]), &count, buffer, &size);
        else ok = ExNlsGetThreadPreferredUILanguages(Hex(argv[2]), &count, buffer, &size);
        OutF("ret=%ld", (long)ok);
        if (!ok) OutF(" err=%ld", (long)g_lastError);
        OutF(" count=%lu", (long)count); OutF(" size=%lu", (long)size);
        if (ok && buffer) {
            WCHAR *item = out;
            Out(" list=");
            while (*item) { OutWide(item, WideLen(item)); item += WideLen(item) + 1; if (*item) Out(","); }
        }
        return;
    }
    if (!strcmp(argv[0], "stl") && argc == 3) {   /* stl <flags> <name,name,...|-|=> */
        ULONG count = 0xEEEE;
        WCHAR *list = NULL;
        BOOL ok;
        if (strcmp(argv[2], "-")) {
            int n = 0;
            const char *c = strcmp(argv[2], "=") ? argv[2] : "";
            for (; *c; c++) wide1[n++] = (WCHAR)(*c == ',' ? 0 : *c);
            wide1[n++] = 0; wide1[n++] = 0;
            list = wide1;
        }
        ok = ExNlsSetThreadPreferredUILanguages(Hex(argv[1]), list, &count);
        OutF("ret=%ld", (long)ok);
        if (!ok) OutF(" err=%ld", (long)g_lastError); else OutF(" count=%lu", (unsigned long)count);
        return;
    }
    if (!strcmp(argv[0], "enumex") && argc == 2) {
        g_enumerated[0] = 0; g_enumeratedCount = 0;
        result = ExNlsEnumSystemLocalesEx(CollectLocaleEx, Hex(argv[1]), 0x1234, NULL);
        OutResult(result, g_lastError);
        Out(" values="); Out(g_enumerated);
        return;
    }
    if (!strcmp(argv[0], "state")) {   /* leaks / open keys / local time calls / lookups */
        OutF("allocations=%ld", g_allocations); OutF(" openkeys=%ld", g_openKeys);
        OutF(" localtime=%ld", g_localTimeCalls); OutF(" lookups=%ld", g_procLookups);
        OutF(" codepage=%ld", g_lastCodePage);
        return;
    }

    /* glw <locale> <type> <size> [null] : GetLocaleInfoW; prints result, data, native call */
    if (!strcmp(argv[0], "glw") && argc >= 4) {
        int size = (int)strtol(argv[3], NULL, 10);
        DWORD type = (DWORD)Hex(argv[2]);
        WCHAR *buffer = (argc > 4 && !strcmp(argv[4], "null")) ? NULL : out;
        result = ExNlsGetLocaleInfoW((LCID)Hex(argv[1]), type, buffer, size);
        OutResult(result, g_lastError);
        if (result > 0 && buffer && size > 0) {
            if (type & EXNLS_LOCALE_RETURN_NUMBER && (type & 0xFFFF) != 0x58) { DWORD n; memcpy(&n, out, 4); OutF(" num=%ld", (long)n); }
            else if ((type & 0xFFFF) == 0x58) { Out(" val="); OutBytes(out, result * 2); }
            else { Out(" val="); OutWide(out, result - 1); }
        }
        OutNativeCall(); return;
    }
    if (!strcmp(argv[0], "gla") && argc >= 4) {
        int size = (int)strtol(argv[3], NULL, 10);
        DWORD type = (DWORD)Hex(argv[2]);
        char *buffer = (argc > 4 && !strcmp(argv[4], "null")) ? NULL : aout;
        result = ExNlsGetLocaleInfoA((LCID)Hex(argv[1]), type, buffer, size);
        OutResult(result, g_lastError);
        if (result > 0 && buffer && size > 0) {
            if (type & EXNLS_LOCALE_RETURN_NUMBER && (type & 0xFFFF) != 0x58) { DWORD n; memcpy(&n, aout, 4); OutF(" num=%ld", (long)n); }
            else if ((type & 0xFFFF) == 0x58) { Out(" val="); OutBytes(aout, result); }
            else { Out(" val="); OutAnsi(aout, result - 1); }
        }
        OutNativeCall(); OutF(" codepage=%ld", g_lastCodePage); return;
    }
    /* gcw <locale> <calendar> <type> <size> <valueptr 0|1> [null] */
    if ((!strcmp(argv[0], "gcw") || !strcmp(argv[0], "gca")) && argc >= 6) {
        DWORD value = 0xDEADBEEF;
        int size = (int)strtol(argv[4], NULL, 10);
        BOOL wantValue = atoi(argv[5]) != 0, nullBuffer = argc > 6 && !strcmp(argv[6], "null");
        g_lastCodePage = -1;
        if (argv[0][2] == 'w') {
            result = ExNlsGetCalendarInfoW((LCID)Hex(argv[1]), (CALID)Hex(argv[2]), (CALTYPE)Hex(argv[3]),
                                           nullBuffer ? NULL : out, size, wantValue ? &value : NULL);
            OutResult(result, g_lastError);
            if (result > 0 && value != 0xDEADBEEF) OutF(" num=%ld", (long)value);
            else if (result > 0 && !nullBuffer && size > 0) { Out(" val="); OutWide(out, result - 1); }
        } else {
            result = ExNlsGetCalendarInfoA((LCID)Hex(argv[1]), (CALID)Hex(argv[2]), (CALTYPE)Hex(argv[3]),
                                           nullBuffer ? NULL : aout, size, wantValue ? &value : NULL);
            OutResult(result, g_lastError);
            if (result > 0 && value != 0xDEADBEEF) OutF(" num=%ld", (long)value);
            else if (result > 0 && !nullBuffer && size > 0) { Out(" val="); OutAnsi(aout, result - 1); }
        }
        OutNativeCall();
        if (g_nativeCalls) { OutF(" calendar=%ld", (long)g_call.calendar); OutF(" caltype=%lx", (long)g_call.calendarType); }
        OutF(" codepage=%ld", g_lastCodePage);
        return;
    }
    if (!strcmp(argv[0], "valid") && argc == 3) {
        result = ExNlsIsValidLocale((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]));
        OutF("ret=%ld", result);
        if (result == 0 && g_lastError != 0xEEEE) OutF(" err=%ld", (long)g_lastError);   /* only when one was set */
        OutNativeCall(); OutF(" openkeys=%ld", g_openKeys); return;
    }
    /* cmpw <locale> <flags> <hex1> <n1> <hex2> <n2> */
    if (!strcmp(argv[0], "cmpw") && argc == 7) {
        WCHAR *a = WideArgument(argv[3], wide1, 2048), *b = WideArgument(argv[5], wide2, 256);
        result = ExNlsCompareStringW((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), a, atoi(argv[4]), b, atoi(argv[6]));
        OutResult(result, g_lastError); OutNativeCall();
        if (g_nativeCalls) { Out(" s1="); OutWide(g_call.text1, WideLen(g_call.text1));
                             OutF(" n1=%ld", g_call.size1); OutF(" n2=%ld", g_call.size2); }
        return;
    }
    if (!strcmp(argv[0], "cmpa") && argc == 7) {
        char *a = AnsiArgument(argv[3], ansi1, 2048), *b = AnsiArgument(argv[5], ansi2, 256);
        result = ExNlsCompareStringA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), a, atoi(argv[4]), b, atoi(argv[6]));
        OutResult(result, g_lastError); OutNativeCall();
        if (g_nativeCalls) { Out(" s1="); OutAnsi(g_call.ansi1, (int)strlen(g_call.ansi1)); OutF(" n1=%ld", g_call.size1); OutF(" n2=%ld", g_call.size2); }
        return;
    }
    if ((!strcmp(argv[0], "mapw") || !strcmp(argv[0], "mapa")) && argc >= 5) {   /* map? <locale> <flags> <hex> <size> [count] */
        int count = argc > 5 ? atoi(argv[5]) : -1;
        int size = atoi(argv[4]);
        g_lastCodePage = -1;
        if (argv[0][3] == 'w') {
            WCHAR *source = WideArgument(argv[3], wide1, 2048);
            result = ExNlsLCMapStringW((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), source, count, size ? out : NULL, size);
        } else {
            char *source = AnsiArgument(argv[3], ansi1, 2048);
            result = ExNlsLCMapStringA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), source, count, size ? aout : NULL, size);
        }
        OutResult(result, g_lastError);
        if (result > 0 && atoi(argv[4]) > 0) {
            Out(" val=");
            if (argv[0][3] == 'w') OutWide(out, result); else OutAnsi(aout, result);
        }
        OutNativeCall();
        if (g_nativeCalls) {
            OutF(" size=%ld", g_call.size2);
            Out(g_call.buffer == (argv[0][3] == 'w' ? (void *)out : (void *)aout) ? " buffer=same" : " buffer=other");
            Out(" s1=");
            if (argv[0][3] == 'w') OutWide(g_call.text1, WideLen(g_call.text1));
            else                   OutAnsi(g_call.ansi1, (int)strlen(g_call.ansi1));
            OutF(" n1=%ld", g_call.size1);
        }
        OutF(" codepage=%ld", g_lastCodePage);
        return;
    }
    if (!strcmp(argv[0], "gstexw") && argc == 4) {   /* <locale> <type> <wide hex> */
        WORD types[64];
        WCHAR *source = WideArgument(argv[3], wide1, 2048);
        result = ExNlsGetStringTypeExW((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), source, -1, types);
        OutResult(result, g_lastError); OutNativeCall();
        if (g_nativeCalls) Out(g_call.buffer == types ? " buffer=same" : " buffer=other");
        return;
    }
    if ((!strcmp(argv[0], "gstexa") || !strcmp(argv[0], "gsta")) && argc == 4) {   /* <locale> <type> <hex> */
        WORD types[64];
        char *source = AnsiArgument(argv[3], ansi1, 2048);
        if (argv[0][3] == 'e') result = ExNlsGetStringTypeExA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), source, -1, types);
        else                   result = ExNlsGetStringTypeA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), source, -1, types);
        OutResult(result, g_lastError); OutNativeCall();
        if (g_nativeCalls) Out(g_call.buffer == types ? " buffer=same" : " buffer=other");
        return;
    }
    /* numw|curw <locale> <flags> <value-hex|-> <format: - | std | x> <size> */
    if ((!strcmp(argv[0], "numw") || !strcmp(argv[0], "curw")) && argc == 6) {
        static WCHAR comma[] = { ',', 0 }, dot[] = { '.', 0 }, hash[] = { '#', 0 };
        NUMBERFMTW numberFormat = { 1, 0, 3, comma, dot, 0 };
        CURRENCYFMTW currencyFormat = { 1, 0, 3, comma, dot, 1, 3, hash };
        WCHAR *value = WideArgument(argv[3], wide1, 2048);
        BOOL explicitFormat = !strcmp(argv[4], "x");
        int size = atoi(argv[5]);
        if (argv[0][0] == 'n')
            result = ExNlsGetNumberFormatW((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), value,
                                           explicitFormat ? &numberFormat : NULL, size ? out : NULL, size);
        else
            result = ExNlsGetCurrencyFormatW((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), value,
                                             explicitFormat ? &currencyFormat : NULL, size ? out : NULL, size);
        OutResult(result, g_lastError);
        if (result > 0 && size > 0) { Out(" val="); OutWide(out, result - 1); }
        OutNativeCall();
        if (g_nativeCalls && g_call.format) {
            if (argv[0][0] == 'n') {
                OutF(" fmt=%ld", (long)g_call.numberFormat.NumDigits); OutF(",%ld", (long)g_call.numberFormat.LeadingZero);
                OutF(",%ld", (long)g_call.numberFormat.Grouping); Out(","); OutWide(g_call.decimal, WideLen(g_call.decimal));
                Out(","); OutWide(g_call.thousand, WideLen(g_call.thousand)); OutF(",%ld", (long)g_call.numberFormat.NegativeOrder);
            } else {
                OutF(" fmt=%ld", (long)g_call.currencyFormat.NumDigits); OutF(",%ld", (long)g_call.currencyFormat.LeadingZero);
                OutF(",%ld", (long)g_call.currencyFormat.Grouping); Out(","); OutWide(g_call.decimal, WideLen(g_call.decimal));
                Out(","); OutWide(g_call.thousand, WideLen(g_call.thousand));
                OutF(",%ld", (long)g_call.currencyFormat.NegativeOrder); OutF(",%ld", (long)g_call.currencyFormat.PositiveOrder);
                Out(","); OutWide(g_call.symbol, WideLen(g_call.symbol));
            }
            Out(explicitFormat ? (g_call.format == (const void *)(argv[0][0] == 'n' ? (void *)&numberFormat : (void *)&currencyFormat) ? " callerformat" : " otherformat") : "");
        }
        return;
    }
    /* numa|cura <locale> <flags> <value-hex|-> <format: - | x | xnull> <size> */
    if ((!strcmp(argv[0], "numa") || !strcmp(argv[0], "cura")) && argc == 6) {
        static char comma[] = ",", dot[] = ".", symbol[] = "\xA4";
        NUMBERFMTA numberFormat = { 1, 0, 3, comma, dot, 0 };
        CURRENCYFMTA currencyFormat = { 1, 0, 3, comma, dot, 1, 3, symbol };
        char *value = AnsiArgument(argv[3], ansi1, 2048);
        int size = atoi(argv[5]);
        if (!strcmp(argv[4], "xnull")) { numberFormat.lpDecimalSep = NULL; currencyFormat.lpCurrencySymbol = NULL; }
        if (argv[0][0] == 'n')
            result = ExNlsGetNumberFormatA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), value,
                                           argv[4][0] == 'x' ? &numberFormat : NULL, size ? aout : NULL, size);
        else
            result = ExNlsGetCurrencyFormatA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), value,
                                             argv[4][0] == 'x' ? &currencyFormat : NULL, size ? aout : NULL, size);
        OutResult(result, g_lastError);
        if (result > 0 && size > 0) { Out(" val="); OutAnsi(aout, result - 1); }
        OutNativeCall();
        if (g_nativeCalls && g_call.routine == ExNlsNativeGetNumberFormatW) { Out(" decimal="); OutWide(g_call.decimal, WideLen(g_call.decimal)); }
        if (g_nativeCalls && g_call.routine == ExNlsNativeGetCurrencyFormatW) { Out(" symbol="); OutWide(g_call.symbol, WideLen(g_call.symbol)); }
        OutF(" codepage=%ld", g_lastCodePage);
        return;
    }
    /* datew|timew <locale> <flags> <format-hex|-> <size> [nowhen] */
    if ((!strcmp(argv[0], "datew") || !strcmp(argv[0], "timew")) && argc >= 5) {
        SYSTEMTIME when = { 2009, 3, 6, 7, 14, 5, 9, 0 };
        WCHAR *format = WideArgument(argv[3], wide1, 2048);
        int size = atoi(argv[4]);
        const SYSTEMTIME *whenArgument = (argc > 5 && !strcmp(argv[5], "nowhen")) ? NULL : &when;
        if (argv[0][0] == 'd') result = ExNlsGetDateFormatW((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), whenArgument, format, size ? out : NULL, size);
        else                   result = ExNlsGetTimeFormatW((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), whenArgument, format, size ? out : NULL, size);
        OutResult(result, g_lastError);
        if (result > 0 && size > 0) { Out(" val="); OutWide(out, result - 1); }
        OutNativeCall();
        if (g_nativeCalls) { Out(g_call.when == whenArgument ? " when=same" : " when=other");
                             Out(g_call.format == format ? " format=caller" : " format=own"); }
        return;
    }
    /* datea|timea <locale> <flags> <format-hex|-> <size> [nowhen] */
    if ((!strcmp(argv[0], "datea") || !strcmp(argv[0], "timea")) && argc >= 5) {
        SYSTEMTIME when = { 2009, 3, 6, 7, 14, 5, 9, 0 };
        char *format = AnsiArgument(argv[3], ansi1, 2048);
        int size = atoi(argv[4]);
        BOOL noWhen = argc > 5 && !strcmp(argv[5], "nowhen");
        if (argv[0][0] == 'd') result = ExNlsGetDateFormatA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), noWhen ? NULL : &when, format, size ? aout : NULL, size);
        else                   result = ExNlsGetTimeFormatA((LCID)Hex(argv[1]), (DWORD)Hex(argv[2]), noWhen ? NULL : &when, format, size ? aout : NULL, size);
        OutResult(result, g_lastError);
        if (result > 0 && size > 0) { Out(" val="); OutAnsi(aout, result - 1); }
        OutNativeCall();
        if (g_nativeCalls && g_call.routine >= ExNlsNativeGetDateFormatW && g_call.routine <= ExNlsNativeGetTimeFormatA && g_call.when) {
            OutF(" wyear=%ld", g_call.whenValue.wYear); }   /* a copy: ExNls's "now" lived on its stack */
        OutF(" codepage=%ld", g_lastCodePage);
        return;
    }
    /* enum <which> <locale> <flags> [calendar] [nullproc] */
    if (!strcmp(argv[0], "enum") && argc >= 4) {
        const char *which = argv[1];
        LCID locale = (LCID)Hex(argv[2]);
        DWORD flags = (DWORD)Hex(argv[3]);
        CALID calendar = argc > 4 ? (CALID)Hex(argv[4]) : 0;
        BOOL nullProc = argc > 5 && !strcmp(argv[5], "nullproc");
        g_enumerated[0] = 0; g_enumeratedCount = 0; g_lastCodePage = -1;
        if      (!strcmp(which, "datew"))   result = ExNlsEnumDateFormatsW(nullProc ? NULL : CollectW, locale, flags);
        else if (!strcmp(which, "datea"))   result = ExNlsEnumDateFormatsA(nullProc ? NULL : CollectA, locale, flags);
        else if (!strcmp(which, "dateexw")) result = ExNlsEnumDateFormatsExW(nullProc ? NULL : CollectExW, locale, flags);
        else if (!strcmp(which, "dateexa")) result = ExNlsEnumDateFormatsExA(nullProc ? NULL : CollectExA, locale, flags);
        else if (!strcmp(which, "timew"))   result = ExNlsEnumTimeFormatsW(nullProc ? NULL : CollectW, locale, flags);
        else if (!strcmp(which, "timea"))   result = ExNlsEnumTimeFormatsA(nullProc ? NULL : CollectA, locale, flags);
        else if (!strcmp(which, "calw"))    result = ExNlsEnumCalendarInfoW(nullProc ? NULL : CollectW, locale, calendar, flags);
        else if (!strcmp(which, "cala"))    result = ExNlsEnumCalendarInfoA(nullProc ? NULL : CollectA, locale, calendar, flags);
        else if (!strcmp(which, "calexw"))  result = ExNlsEnumCalendarInfoExW(nullProc ? NULL : CollectExW, locale, calendar, flags);
        else if (!strcmp(which, "calexa"))  result = ExNlsEnumCalendarInfoExA(nullProc ? NULL : CollectExA, locale, calendar, flags);
        else { Out("?"); return; }
        OutResult(result, g_lastError);
        OutF(" count=%ld", g_enumeratedCount); Out(" items="); Out(g_enumerated);
        OutNativeCall();
        if (g_nativeCalls) Out(g_call.procedure == (void *)CollectW || g_call.procedure == (void *)CollectA ||
                               g_call.procedure == (void *)CollectExW || g_call.procedure == (void *)CollectExA
                               ? " proc=caller" : " proc=other");
        OutF(" codepage=%ld", g_lastCodePage);
        return;
    }
    (void)i;
    Out("?");
}

int main(int argc, char **argv)
{
    char line[8192];
    if (argc < 2) return 2;
    if      (!strcmp(argv[1], "aliases"))    g_mode = ModeAliases;
    else if (!strcmp(argv[1], "names"))      g_mode = ModeNames;
    else if (!strcmp(argv[1], "forwarding")) g_mode = ModeForwarding;
    else if (!strcmp(argv[1], "lazy"))       g_mode = ModeLazy;
    else return 2;
    if (g_mode != ModeLazy) DllEntry((HINSTANCE)__ImageBase, 1, NULL);
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin)) {
        Dispatch(line);
        printf("%s\n", g_reply);
        fflush(stdout);
    }
    return 0;
}
