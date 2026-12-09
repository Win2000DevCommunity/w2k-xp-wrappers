/*===========================================================================
  xpexportstest.c -- on-target test of the Windows XP functions ExWrapper's
                     augmented msvcrt.dll and kernel32.dll export for every
                     program (tools/augment_sysrepl_office.py FORWARDERS).

  The program IMPORTS each of them by name, as a program written for Windows
  XP does: on a Windows 2000 without them it does not even start ("The
  procedure entry point ... could not be located"). Once started, every check
  gives Windows XP's own answer, so the program prints the same verdicts on
  Windows XP SP3 (where the functions are msvcrt's and kernel32's own) and on
  Windows 2000 + ExWrapper:

    * accessor-<name>: msvcrt's locale and stdio accessors (__iob_func,
      __pctype_func, ___mb_cur_max_func, ___lc_codepage_func,
      ___lc_handle_func, ___setlc_active_func,
      ___unguarded_readlc_active_add_func) return the very data msvcrt
      exports (_iob, _pctype, __mb_cur_max, ...): one C runtime. The locale
      handles are compared by value: Windows XP's msvcrt keeps the current
      ones in its locale information block, not at the __lc_handle export;
    * strtoi64-<n> / strtoui64-<n>: value, end position and errno for white
      space, signs, the bases 0/8/10/16/36, the prefixes, the limits, every
      overflow, an empty string and the bases XP refuses;
    * wcstoi64-<n> / wcstoui64-<n>: the same for the wide forms, with the
      decimal digits of other scripts XP reads (Arabic-Indic, Devanagari,
      Thai, fullwidth) and the ideographic space;
    * wtof-<n>: the wide atof, white space and all;
    * wcserror-<n>: _wcserror / __wcserror against strerror's text (the C
      runtime's message table, English in every Windows language), the prefix
      only when it is not empty, the newline;
    * resetstkoflw: _resetstkoflw in a new thread puts a guard page back;
    * aligned-<n>: _aligned_malloc / _offset_malloc / _realloc / _free --
      the alignment, data kept across a realloc, XP's block layout (the
      malloc'd block's address in the DWORD below the data, rounded down to
      4) and EINVAL for a bad alignment or offset;
    * count-<n>: _scprintf / _vscprintf / _scwprintf / _vscwprintf give the
      length sprintf / swprintf produce, short and long (a buffer that has to
      grow);
    * systemtimes / handlecount / remotedebugger: kernel32's GetSystemTimes,
      GetProcessHandleCount and CheckRemoteDebuggerPresent, with XP's
      ERROR_INVALID_PARAMETER for a NULL handle or result pointer.

  Results go to the console and to COM1, one "XPEXP: PASS|FAIL <check>" line
  each, then "XPEXP: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures. Everything is language-neutral (the C locale, numbers only).
===========================================================================*/
#include "excore.h"

/* The MSVC floating-point marker: passing a double to sprintf makes the
   compiler reference _fltused, which a program without a C runtime of its
   own defines itself. */
int _fltused = 0x9875;

/*---------------------------------------------------------------------------
  kernel32: the harness's own needs, and the three functions under test.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);

__declspec(dllimport) BOOL    WINAPI GetSystemTimes(FILETIME *, FILETIME *, FILETIME *);
__declspec(dllimport) BOOL    WINAPI GetProcessHandleCount(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI CheckRemoteDebuggerPresent(HANDLE, PBOOL);

/*---------------------------------------------------------------------------
  msvcrt: the C runtime functions the checks compare with, and those under
  test (Windows XP's msvcrt.dll 7.0 additions).
---------------------------------------------------------------------------*/
__declspec(dllimport) int    __cdecl sprintf(char *, const char *, ...);
__declspec(dllimport) int    __cdecl swprintf(WCHAR *, const WCHAR *, ...);
__declspec(dllimport) SIZE_T __cdecl strlen(const char *);
__declspec(dllimport) SIZE_T __cdecl wcslen(const WCHAR *);
__declspec(dllimport) int *  __cdecl _errno(void);
__declspec(dllimport) SIZE_T __cdecl _msize(void *);

__declspec(dllimport) void *          __cdecl __iob_func(void);
__declspec(dllimport) unsigned short *__cdecl __pctype_func(void);
__declspec(dllimport) int             __cdecl ___mb_cur_max_func(void);
__declspec(dllimport) UINT            __cdecl ___lc_codepage_func(void);
__declspec(dllimport) void *          __cdecl ___lc_handle_func(void);
__declspec(dllimport) int             __cdecl ___setlc_active_func(void);
__declspec(dllimport) int *           __cdecl ___unguarded_readlc_active_add_func(void);
__declspec(dllimport) LONGLONG        __cdecl _strtoi64(const char *, char **, int);
__declspec(dllimport) ULONGLONG       __cdecl _strtoui64(const char *, char **, int);
__declspec(dllimport) LONGLONG        __cdecl _wcstoi64(const WCHAR *, WCHAR **, int);
__declspec(dllimport) ULONGLONG       __cdecl _wcstoui64(const WCHAR *, WCHAR **, int);
__declspec(dllimport) double          __cdecl _wtof(const WCHAR *);
__declspec(dllimport) WCHAR *         __cdecl _wcserror(int);
__declspec(dllimport) WCHAR *         __cdecl __wcserror(const WCHAR *);
__declspec(dllimport) int             __cdecl _resetstkoflw(void);
__declspec(dllimport) char *          __cdecl strerror(int);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, PDWORD);
__declspec(dllimport) void *          __cdecl _aligned_malloc(SIZE_T, SIZE_T);
__declspec(dllimport) void *          __cdecl _aligned_offset_malloc(SIZE_T, SIZE_T, SIZE_T);
__declspec(dllimport) void *          __cdecl _aligned_realloc(void *, SIZE_T, SIZE_T);
__declspec(dllimport) void *          __cdecl _aligned_offset_realloc(void *, SIZE_T, SIZE_T, SIZE_T);
__declspec(dllimport) void            __cdecl _aligned_free(void *);
__declspec(dllimport) int             __cdecl _scprintf(const char *, ...);
__declspec(dllimport) int             __cdecl _vscprintf(const char *, char *);
__declspec(dllimport) int             __cdecl _scwprintf(const WCHAR *, ...);
__declspec(dllimport) int             __cdecl _vscwprintf(const WCHAR *, char *);

#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define ERROR_INVALID_PARAMETER_ 87UL
#define EINVAL_                 22
#define ERANGE_                 34
#define ERRNO_UNTOUCHED         0x5A5A

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no varargs of our own). The serial
  port is opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(LONG value)
{
    char text[13];
    int position = 12;
    DWORD magnitude = value < 0 ? (DWORD)(-value) : (DWORD)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Emit(text + position);
}

static void EmitHex64(ULONGLONG value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[19];
    int index;
    text[0] = '0'; text[1] = 'x'; text[18] = 0;
    for (index = 17; index >= 2; index--) { text[index] = digits[(unsigned)value & 15u]; value >>= 4; }
    Emit(text);
}

static void EmitValue(const char *name, LONG value)
{
    Emit(" "); Emit(name); Emit("="); EmitDecimal(value);
}

static void Verdict(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPEXP: PASS " : "XPEXP: FAIL ");
    Emit(check);
}

/*---------------------------------------------------------------------------
  accessor-<name>: each accessor against the data msvcrt exports.
---------------------------------------------------------------------------*/
static void CheckAccessors(void)
{
    static const WCHAR msvcrtName[] = { 'm','s','v','c','r','t','.','d','l','l', 0 };
    HMODULE msvcrt = GetModuleHandleW(msvcrtName);
    void *iob              = msvcrt ? (void *)GetProcAddress(msvcrt, "_iob") : NULL;
    unsigned short **pctype = msvcrt ? (unsigned short **)GetProcAddress(msvcrt, "_pctype") : NULL;
    int *mbCurMax          = msvcrt ? (int *)GetProcAddress(msvcrt, "__mb_cur_max") : NULL;
    UINT *lcCodepage       = msvcrt ? (UINT *)GetProcAddress(msvcrt, "__lc_codepage") : NULL;
    void *lcHandle         = msvcrt ? (void *)GetProcAddress(msvcrt, "__lc_handle") : NULL;
    int *setlcActive       = msvcrt ? (int *)GetProcAddress(msvcrt, "__setlc_active") : NULL;
    int *unguarded         = msvcrt ? (int *)GetProcAddress(msvcrt, "__unguarded_readlc_active") : NULL;

    Verdict(iob != NULL && __iob_func() == iob, "accessor-__iob_func"); Emit("\r\n");
    Verdict(pctype != NULL && __pctype_func() == *pctype, "accessor-__pctype_func"); Emit("\r\n");
    Verdict(mbCurMax != NULL && ___mb_cur_max_func() == *mbCurMax, "accessor-___mb_cur_max_func");
    EmitValue("value", ___mb_cur_max_func()); Emit("\r\n");
    Verdict(lcCodepage != NULL && ___lc_codepage_func() == *lcCodepage, "accessor-___lc_codepage_func");
    EmitValue("value", (LONG)___lc_codepage_func()); Emit("\r\n");
    {
        /* LC_ALL..LC_TIME: the six locale handles (LCIDs; 0 in the C locale). */
        const DWORD *current = (const DWORD *)___lc_handle_func();
        const DWORD *exported = (const DWORD *)lcHandle;
        BOOL same = current != NULL && exported != NULL;
        int category;
        for (category = 0; same && category < 6; category++)
            if (current[category] != exported[category]) same = FALSE;
        Verdict(same, "accessor-___lc_handle_func");
        EmitValue("LC_CTYPE", current != NULL ? (LONG)current[2] : -1); Emit("\r\n");
    }
    Verdict(setlcActive != NULL && ___setlc_active_func() == *setlcActive, "accessor-___setlc_active_func");
    Emit("\r\n");
    Verdict(unguarded != NULL && ___unguarded_readlc_active_add_func() == unguarded,
            "accessor-___unguarded_readlc_active_add_func");
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  strtoi64-<n> / strtoui64-<n>: Windows XP's _strtoxq, case by case.
---------------------------------------------------------------------------*/
typedef struct {
    const char *text;
    int         base;
    BOOL        isUnsigned;
    ULONGLONG   value;          /* the bits returned                        */
    int         endOffset;      /* where *end points, from the text's start */
    int         errnoAfter;     /* ERANGE, or ERRNO_UNTOUCHED                */
} STRTO_CASE;

static const STRTO_CASE kStrToCases[] = {
    { "  -123abc",                10, FALSE, (ULONGLONG)-123LL,           6, ERRNO_UNTOUCHED },
    { "\t\n+42",                  10, FALSE, 42,                          5, ERRNO_UNTOUCHED },
    { "0x1F",                      0, FALSE, 31,                          4, ERRNO_UNTOUCHED },
    { "0X1f",                     16, FALSE, 31,                          4, ERRNO_UNTOUCHED },
    { "0x",                       16, FALSE, 0,                           0, ERRNO_UNTOUCHED },
    { "077",                       0, FALSE, 63,                          3, ERRNO_UNTOUCHED },
    { "089",                       0, FALSE, 0,                           1, ERRNO_UNTOUCHED },
    { "zz",                       36, FALSE, 1295,                        2, ERRNO_UNTOUCHED },
    { "9223372036854775807",      10, FALSE, 0x7FFFFFFFFFFFFFFFULL,      19, ERRNO_UNTOUCHED },
    { "9223372036854775808",      10, FALSE, 0x7FFFFFFFFFFFFFFFULL,      19, ERANGE_ },
    { "-9223372036854775808",     10, FALSE, 0x8000000000000000ULL,      20, ERRNO_UNTOUCHED },
    { "-9223372036854775809",     10, FALSE, 0x8000000000000000ULL,      20, ERANGE_ },
    { "18446744073709551616",     10, FALSE, 0x7FFFFFFFFFFFFFFFULL,      20, ERANGE_ },
    { "12",                        1, FALSE, 0,                           0, ERRNO_UNTOUCHED },
    { "12",                       37, FALSE, 0,                           0, ERRNO_UNTOUCHED },
    { "",                         10, FALSE, 0,                           0, ERRNO_UNTOUCHED },
    { "+",                        10, FALSE, 0,                           0, ERRNO_UNTOUCHED },
    { "18446744073709551615",     10, TRUE,  0xFFFFFFFFFFFFFFFFULL,      20, ERRNO_UNTOUCHED },
    { "18446744073709551616",     10, TRUE,  0xFFFFFFFFFFFFFFFFULL,      20, ERANGE_ },
    { "-1",                       10, TRUE,  0xFFFFFFFFFFFFFFFFULL,       2, ERRNO_UNTOUCHED },
    { "0x",                        0, TRUE,  0,                           0, ERRNO_UNTOUCHED },
    { "-0x8000000000000001",       0, TRUE,  0x7FFFFFFFFFFFFFFFULL,      19, ERRNO_UNTOUCHED },
};

static void CheckStrTo(void)
{
    DWORD i;
    for (i = 0; i < sizeof(kStrToCases) / sizeof(kStrToCases[0]); i++) {
        const STRTO_CASE *entry = &kStrToCases[i];
        char *end = NULL;
        ULONGLONG value;
        int errnoAfter;
        *_errno() = ERRNO_UNTOUCHED;
        value = entry->isUnsigned ? _strtoui64(entry->text, &end, entry->base)
                                  : (ULONGLONG)_strtoi64(entry->text, &end, entry->base);
        errnoAfter = *_errno();
        Verdict(value == entry->value && end == entry->text + entry->endOffset &&
                errnoAfter == entry->errnoAfter,
                entry->isUnsigned ? "strtoui64-" : "strtoi64-");
        EmitDecimal((LONG)i);
        Emit(" value="); EmitHex64(value);
        EmitValue("end", end != NULL ? (LONG)(end - entry->text) : -1);
        EmitValue("errno", errnoAfter == ERRNO_UNTOUCHED ? 0 : errnoAfter);
        Emit("\r\n");
    }
}

/*---------------------------------------------------------------------------
  wcstoi64-<n> / wcstoui64-<n>: Windows XP's _wcstoxq; wtof-<n>: its _wtof.
---------------------------------------------------------------------------*/
typedef struct {
    WCHAR       text[24];
    int         base;
    BOOL        isUnsigned;
    ULONGLONG   value;
    int         endOffset;
    int         errnoAfter;
} WCSTO_CASE;

static const WCSTO_CASE kWcsToCases[] = {
    { { ' ',' ','-','1','2','3','a','b','c', 0 },      10, FALSE, (ULONGLONG)-123LL, 6, ERRNO_UNTOUCHED },
    { { 0x0661, 0x0662, 0 },                           10, FALSE, 12,                2, ERRNO_UNTOUCHED },
    { { 0xFF11, 0xFF10, 0 },                           10, FALSE, 10,                2, ERRNO_UNTOUCHED },
    { { 0x0966, 'x', '1', 'F', 0 },                     0, FALSE, 31,                4, ERRNO_UNTOUCHED },
    { { 0x0E52, 0x0E55, 0 },                            0, FALSE, 25,                2, ERRNO_UNTOUCHED },
    { { 0x3000, '4', '2', 0 },                         10, FALSE, 42,                3, ERRNO_UNTOUCHED },
    { { '9','2','2','3','3','7','2','0','3','6','8','5','4','7','7','5','8','0','8', 0 },
                                                       10, FALSE, 0x7FFFFFFFFFFFFFFFULL, 19, ERANGE_ },
    { { 'z','z', 0 },                                  36, FALSE, 1295,              2, ERRNO_UNTOUCHED },
    { { '1','2', 0 },                                  37, FALSE, 0,                 0, ERRNO_UNTOUCHED },
    { { '1','8','4','4','6','7','4','4','0','7','3','7','0','9','5','5','1','6','1','6', 0 },
                                                       10, TRUE,  0xFFFFFFFFFFFFFFFFULL, 20, ERANGE_ },
    { { '-','1', 0 },                                  10, TRUE,  0xFFFFFFFFFFFFFFFFULL, 2, ERRNO_UNTOUCHED },
};

static void CheckWcsTo(void)
{
    static const WCHAR exponent[] = { ' ',' ','3','.','5','e','2', 0 };
    static const WCHAR letters[]  = { 'a','b','c', 0 };
    static const WCHAR ideographicSpace[] = { 0x3000, '1','.','2','5', 0 };
    DWORD i;
    for (i = 0; i < sizeof(kWcsToCases) / sizeof(kWcsToCases[0]); i++) {
        const WCSTO_CASE *entry = &kWcsToCases[i];
        WCHAR *end = NULL;
        ULONGLONG value;
        int errnoAfter;
        *_errno() = ERRNO_UNTOUCHED;
        value = entry->isUnsigned ? _wcstoui64(entry->text, &end, entry->base)
                                  : (ULONGLONG)_wcstoi64(entry->text, &end, entry->base);
        errnoAfter = *_errno();
        Verdict(value == entry->value && end == entry->text + entry->endOffset &&
                errnoAfter == entry->errnoAfter,
                entry->isUnsigned ? "wcstoui64-" : "wcstoi64-");
        EmitDecimal((LONG)i);
        Emit(" value="); EmitHex64(value);
        EmitValue("end", end != NULL ? (LONG)(end - entry->text) : -1);
        EmitValue("errno", errnoAfter == ERRNO_UNTOUCHED ? 0 : errnoAfter);
        Emit("\r\n");
    }
    Verdict(_wtof(exponent) == 350.0, "wtof-exponent"); Emit("\r\n");
    Verdict(_wtof(letters) == 0.0, "wtof-letters"); Emit("\r\n");
    Verdict(_wtof(ideographicSpace) == 1.25, "wtof-ideographic-space"); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  wcserror-<n>: the wide strerror family against strerror's own text.
---------------------------------------------------------------------------*/
/* text == prefix (when not empty) + ": " + message (+ "\n"), the message being
   strerror(errnum) widened character by character (it is plain ASCII). */
static BOOL SameErrorText(const WCHAR *text, const WCHAR *prefix, int errnum, BOOL newline)
{
    const char *message = strerror(errnum);
    DWORD i = 0, j;
    if (text == NULL || message == NULL)
        return FALSE;
    if (prefix != NULL && prefix[0] != 0) {
        for (j = 0; prefix[j] != 0; j++)
            if (text[i++] != prefix[j]) return FALSE;
        if (text[i++] != ':' || text[i++] != ' ') return FALSE;
    }
    for (j = 0; message[j] != 0; j++)
        if (text[i++] != (WCHAR)(unsigned char)message[j]) return FALSE;
    if (newline && text[i++] != '\n')
        return FALSE;
    return text[i] == 0;
}

static void CheckWcsError(void)
{
    static const WCHAR prefix[] = { 'X','P','E','X','P', 0 };
    static const WCHAR empty[] = { 0 };
    Verdict(SameErrorText(_wcserror(2), NULL, 2, FALSE), "wcserror-enoent"); Emit("\r\n");
    Verdict(SameErrorText(_wcserror(-1), NULL, -1, FALSE), "wcserror-unknown"); Emit("\r\n");
    *_errno() = 2;
    Verdict(SameErrorText(__wcserror(prefix), prefix, 2, TRUE), "wcserror-prefixed"); Emit("\r\n");
    *_errno() = 2;
    Verdict(SameErrorText(__wcserror(empty), NULL, 2, TRUE), "wcserror-empty-prefix"); Emit("\r\n");
    *_errno() = 2;
    Verdict(SameErrorText(__wcserror(NULL), NULL, 2, TRUE), "wcserror-no-prefix"); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  resetstkoflw: on a new thread's stack, the page below the current one
  becomes a guard page again (it is far enough above the allocation base).
---------------------------------------------------------------------------*/
static DWORD WINAPI ResetStackThread(PVOID unused)
{
    (void)unused;
    return (DWORD)_resetstkoflw();
}

static void CheckResetStkOflw(void)
{
    DWORD answer = 0;
    HANDLE thread = CreateThread(NULL, 0, ResetStackThread, NULL, 0, NULL);
    if (thread != NULL) {
        WaitForSingleObject(thread, 10000);
        GetExitCodeThread(thread, &answer);
        CloseHandle(thread);
    }
    Verdict(thread != NULL && answer != 0, "resetstkoflw");
    EmitValue("answer", (LONG)answer); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  aligned-<n>: the aligned allocator, Windows XP's layout and answers.
---------------------------------------------------------------------------*/
/* The pointer malloc returned for an aligned block: XP keeps it in the DWORD
   below the data, at an address rounded down to 4. */
static void *BlockOf(void *data)
{
    return *(void **)(((ULONG_PTR)data & ~(ULONG_PTR)3) - 4);
}

static void CheckAligned(void)
{
    BYTE *data, *grown, *offsetData;
    void *refused;
    BOOL patternKept = TRUE, layout;
    int errnoAfter, i;

    data = (BYTE *)_aligned_malloc(100, 64);
    for (i = 0; data != NULL && i < 100; i++) data[i] = (BYTE)(i * 7);
    layout = data != NULL && _msize(BlockOf(data)) >= 100 + 63 + 4 &&
             (BYTE *)BlockOf(data) < data && data - (BYTE *)BlockOf(data) <= 63 + 4;
    Verdict(data != NULL && ((ULONG_PTR)data & 63) == 0 && layout, "aligned-malloc");
    EmitValue("xp-layout", (LONG)layout); Emit("\r\n");

    grown = data != NULL ? (BYTE *)_aligned_realloc(data, 4000, 64) : NULL;
    for (i = 0; grown != NULL && i < 100; i++) if (grown[i] != (BYTE)(i * 7)) patternKept = FALSE;
    Verdict(grown != NULL && ((ULONG_PTR)grown & 63) == 0 && patternKept &&
            _msize(BlockOf(grown)) >= 4000 + 63 + 4, "aligned-realloc");
    EmitValue("kept", (LONG)patternKept); Emit("\r\n");
    *_errno() = ERRNO_UNTOUCHED;
    refused = grown != NULL ? _aligned_realloc(grown, 0, 64) : (void *)1;
    Verdict(refused == NULL && *_errno() == ERRNO_UNTOUCHED, "aligned-realloc-to-zero-frees");
    Emit("\r\n");

    offsetData = (BYTE *)_aligned_offset_malloc(100, 32, 8);
    Verdict(offsetData != NULL && (((ULONG_PTR)offsetData + 8) & 31) == 0, "aligned-offset-malloc");
    Emit("\r\n");
    offsetData = offsetData != NULL ? (BYTE *)_aligned_offset_realloc(offsetData, 300, 32, 8) : NULL;
    Verdict(offsetData != NULL && (((ULONG_PTR)offsetData + 8) & 31) == 0, "aligned-offset-realloc");
    Emit("\r\n");
    _aligned_free(offsetData);
    _aligned_free(NULL);

    *_errno() = ERRNO_UNTOUCHED;
    refused = _aligned_malloc(10, 3);
    errnoAfter = *_errno();
    Verdict(refused == NULL && errnoAfter == EINVAL_, "aligned-bad-alignment");
    EmitValue("errno", errnoAfter); Emit("\r\n");

    *_errno() = ERRNO_UNTOUCHED;
    refused = _aligned_offset_malloc(10, 16, 10);
    errnoAfter = *_errno();
    Verdict(refused == NULL && errnoAfter == EINVAL_, "aligned-offset-not-below-size");
    EmitValue("errno", errnoAfter); Emit("\r\n");

    /* Alignment 0 counts as a power of two and becomes 4 (XP). */
    data = (BYTE *)_aligned_malloc(16, 0);
    Verdict(data != NULL && ((ULONG_PTR)data & 3) == 0, "aligned-zero-alignment");
    Emit("\r\n");
    _aligned_free(data);
}

/*---------------------------------------------------------------------------
  count-<n>: the formatted lengths, against what sprintf / swprintf write.
---------------------------------------------------------------------------*/
static int CountNarrow(const char *format, ...)
{
    __builtin_va_list arguments;
    int length;
    __builtin_va_start(arguments, format);
    length = _vscprintf(format, (char *)arguments);
    __builtin_va_end(arguments);
    return length;
}

static int CountWide(const WCHAR *format, ...)
{
    __builtin_va_list arguments;
    int length;
    __builtin_va_start(arguments, format);
    length = _vscwprintf(format, (char *)arguments);
    __builtin_va_end(arguments);
    return length;
}

static char  g_narrowText[4096];
static WCHAR g_wideText[4096];

static void CheckCounts(void)
{
    static const WCHAR wideFormat[] = { '%','s',' ','%','d', 0 };
    static const WCHAR wideWord[] = { 'w','i','d','e', 0 };
    static const WCHAR widePadded[] = { '%','2','0','0','0','s', 0 };
    static const WCHAR wideEmpty[] = { 0 };
    int expected, counted;

    expected = sprintf(g_narrowText, "%d|%5.2f|%s|%c|%x|%I64d", 42, 3.14159, "abc", 'Z', 255, (LONGLONG)-5);
    counted = _scprintf("%d|%5.2f|%s|%c|%x|%I64d", 42, 3.14159, "abc", 'Z', 255, (LONGLONG)-5);
    Verdict(counted == expected && counted == (int)strlen(g_narrowText), "count-scprintf");
    EmitValue("counted", counted); EmitValue("sprintf", expected); Emit("\r\n");

    expected = sprintf(g_narrowText, "%1500d", 7);
    counted = CountNarrow("%1500d", 7);
    Verdict(counted == expected && counted == 1500, "count-vscprintf-long");
    EmitValue("counted", counted); Emit("\r\n");

    expected = swprintf(g_wideText, wideFormat, wideWord, 7);
    counted = _scwprintf(wideFormat, wideWord, 7);
    Verdict(counted == expected && counted == (int)wcslen(g_wideText), "count-scwprintf");
    EmitValue("counted", counted); Emit("\r\n");

    expected = swprintf(g_wideText, widePadded, wideEmpty);
    counted = CountWide(widePadded, wideEmpty);
    Verdict(counted == expected && counted == 2000, "count-vscwprintf-long");
    EmitValue("counted", counted); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  systemtimes / handlecount / remotedebugger: kernel32's three functions.
---------------------------------------------------------------------------*/
static ULONGLONG FileTimeValue(const FILETIME *time)
{
    return ((ULONGLONG)time->dwHighDateTime << 32) | time->dwLowDateTime;
}

static void CheckKernel32(void)
{
    FILETIME idle, kernel, user;
    DWORD handles = 0, error;
    BOOL present = TRUE, result;

    result = GetSystemTimes(&idle, &kernel, &user);
    Verdict(result && FileTimeValue(&kernel) >= FileTimeValue(&idle) && FileTimeValue(&kernel) != 0 &&
            GetSystemTimes(NULL, NULL, NULL), "systemtimes");
    Emit("\r\n");

    result = GetProcessHandleCount(GetCurrentProcess(), &handles);
    Verdict(result && handles > 0, "handlecount");
    Emit("\r\n");

    result = CheckRemoteDebuggerPresent(GetCurrentProcess(), &present);
    Verdict(result && !present, "remotedebugger");
    Emit("\r\n");

    SetLastError(0);
    result = CheckRemoteDebuggerPresent(NULL, &present);
    error = GetLastError();
    Verdict(!result && error == ERROR_INVALID_PARAMETER_, "remotedebugger-null-process");
    EmitValue("error", (LONG)error); Emit("\r\n");

    SetLastError(0);
    result = CheckRemoteDebuggerPresent(GetCurrentProcess(), NULL);
    error = GetLastError();
    Verdict(!result && error == ERROR_INVALID_PARAMETER_, "remotedebugger-null-result");
    EmitValue("error", (LONG)error); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
void __stdcall start(void)
{
    Emit("XPEXP: START\r\n");
    CheckAccessors();
    CheckStrTo();
    CheckWcsTo();
    CheckWcsError();
    CheckResetStkOflw();
    CheckAligned();
    CheckCounts();
    CheckKernel32();
    Emit("XPEXP: RESULT pass="); EmitDecimal(g_passed);
    Emit(" fail="); EmitDecimal(g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
