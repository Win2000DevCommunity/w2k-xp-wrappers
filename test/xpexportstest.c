/*===========================================================================
  xpexportstest.c -- on-target test of the Windows XP functions ExWrapper's
                     augmented msvcrt.dll, kernel32.dll, ntdll.dll and
                     user32.dll export for every program
                     (tools/augment_sysrepl_office.py FORWARDERS).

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
      ERROR_INVALID_PARAMETER for a NULL handle or result pointer;
    * bsearch-<n>: ntdll's bsearch (Git for Windows' MinGW-w64 programs
      import it from ntdll): the element found AND the sequence of elements
      the comparison function was called with, for every key around two
      arrays with equal keys (an even and an odd count) -- Windows XP probes
      the element before the middle for an even count, so both differ from a
      textbook binary search -- plus an empty array (nothing compared), one
      element, and a NULL key, which XP passes on to the comparison function;
    * ntversion-<n>: ntdll's RtlGetNtVersionNumbers (Git for Windows' MSYS2
      runtime reads the real version with it) gives the running system's
      version -- the kernel's major and minor (KUSER_SHARED_DATA) and the
      build of this ntdll.dll's file version with 0xF in its top nibble --
      whatever this process's PEB says (the test writes another version into
      its PEB for one call, as ExCompat does for a program given another
      version), and each output only where its pointer is not NULL;
    * ghosting: user32's DisableProcessWindowsGhosting returns and leaves the
      thread's last error alone.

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

__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);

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

/*---------------------------------------------------------------------------
  ntdll and user32: the functions under test, and version.dll to read
  ntdll.dll's file version independently of the code under test.
---------------------------------------------------------------------------*/
__declspec(dllimport) void *  __cdecl bsearch(const void *, const void *, SIZE_T, SIZE_T,
                                              int (__cdecl *)(const void *, const void *));
__declspec(dllimport) VOID    WINAPI RtlGetNtVersionNumbers(PULONG, PULONG, PULONG);
__declspec(dllimport) VOID    WINAPI DisableProcessWindowsGhosting(void);
__declspec(dllimport) DWORD   WINAPI GetFileVersionInfoSizeW(LPCWSTR, PDWORD);
__declspec(dllimport) BOOL    WINAPI GetFileVersionInfoW(LPCWSTR, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI VerQueryValueW(const void *, LPCWSTR, PVOID *, PUINT);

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
  bsearch-<n>: ntdll's bsearch -- the element found and the elements the
  comparison function was shown, in order.
---------------------------------------------------------------------------*/
#define BSEARCH_MAX_PROBES   8
#define BSEARCH_NOT_FOUND    (-1)

static const int *g_probeBase;                         /* the array searched     */
static int        g_probes[BSEARCH_MAX_PROBES + 1];   /* indices compared       */
static int        g_probeCount;
static int        g_nullKeyTarget;                     /* for the NULL-key case  */
static BOOL       g_nullKeySeen;

static int __cdecl CompareRecordingProbe(const void *key, const void *element)
{
    int wanted = *(const int *)key, value = *(const int *)element;
    if (g_probeCount < BSEARCH_MAX_PROBES)
        g_probes[g_probeCount] = (int)((const int *)element - g_probeBase);
    g_probeCount++;
    return wanted < value ? -1 : (wanted > value ? 1 : 0);
}

/* The NULL-key case: the key is ignored; the value sought is a global. */
static int __cdecl CompareIgnoringKey(const void *key, const void *element)
{
    int value = *(const int *)element;
    if (key == NULL) g_nullKeySeen = TRUE;
    if (g_probeCount < BSEARCH_MAX_PROBES)
        g_probes[g_probeCount] = (int)((const int *)element - g_probeBase);
    g_probeCount++;
    return g_nullKeyTarget < value ? -1 : (g_nullKeyTarget > value ? 1 : 0);
}

typedef struct {
    int         key;
    int         found;                     /* index, or BSEARCH_NOT_FOUND     */
    int         probeCount;
    signed char probes[BSEARCH_MAX_PROBES];
} BSEARCH_CASE;

/* Windows XP SP3's answers (ntdll 5.1.2600.5512), for an even count ... */
static const int kEvenArray[10] = { 1, 2, 2, 2, 3, 4, 4, 5, 6, 7 };
static const BSEARCH_CASE kEvenCases[] = {
    { 0, BSEARCH_NOT_FOUND, 3, { 4, 1, 0 } },   { 1, 0, 3, { 4, 1, 0 } },
    { 2, 1, 2, { 4, 1 } },                      { 3, 4, 1, { 4 } },
    { 4, 5, 3, { 4, 7, 5 } },                   { 5, 7, 2, { 4, 7 } },
    { 6, 8, 3, { 4, 7, 8 } },                   { 7, 9, 4, { 4, 7, 8, 9 } },
    { 8, BSEARCH_NOT_FOUND, 4, { 4, 7, 8, 9 } },
};
/* ... and for an odd count. */
static const int kOddArray[7] = { 1, 3, 3, 3, 5, 7, 9 };
static const BSEARCH_CASE kOddCases[] = {
    { 0, BSEARCH_NOT_FOUND, 3, { 3, 1, 0 } },   { 1, 0, 3, { 3, 1, 0 } },
    { 2, BSEARCH_NOT_FOUND, 3, { 3, 1, 0 } },   { 3, 3, 1, { 3 } },
    { 4, BSEARCH_NOT_FOUND, 3, { 3, 5, 4 } },   { 5, 4, 3, { 3, 5, 4 } },
    { 7, 5, 2, { 3, 5 } },                      { 8, BSEARCH_NOT_FOUND, 3, { 3, 5, 6 } },
    { 9, 6, 3, { 3, 5, 6 } },
};

static BOOL SameSearch(const int *array, const void *result, const BSEARCH_CASE *expected)
{
    int i, foundIndex = result == NULL ? BSEARCH_NOT_FOUND : (int)((const int *)result - array);
    if (foundIndex != expected->found || g_probeCount != expected->probeCount) return FALSE;
    for (i = 0; i < expected->probeCount; i++)
        if (g_probes[i] != expected->probes[i]) return FALSE;
    return TRUE;
}

static void EmitProbes(const int *array, const void *result)
{
    int i;
    EmitValue("found", result == NULL ? BSEARCH_NOT_FOUND : (LONG)((const int *)result - array));
    Emit(" probes=");
    for (i = 0; i < g_probeCount && i < BSEARCH_MAX_PROBES; i++) {
        if (i != 0) Emit(",");
        EmitDecimal(g_probes[i]);
    }
}

static void RunSearchCases(const char *label, const int *array, SIZE_T count,
                           const BSEARCH_CASE *cases, int caseCount)
{
    int i;
    for (i = 0; i < caseCount; i++) {
        void *result;
        g_probeBase = array; g_probeCount = 0;
        result = bsearch(&cases[i].key, array, count, sizeof(int), CompareRecordingProbe);
        Verdict(SameSearch(array, result, &cases[i]), label);
        EmitValue("key", cases[i].key);
        EmitProbes(array, result);
        Emit("\r\n");
    }
}

static void CheckBsearch(void)
{
    static const BSEARCH_CASE emptyCase = { 5, BSEARCH_NOT_FOUND, 0, { 0 } };
    static const BSEARCH_CASE oneMatch  = { 7, 0, 1, { 0 } };
    static const BSEARCH_CASE oneMiss   = { 6, BSEARCH_NOT_FOUND, 1, { 0 } };
    static const BSEARCH_CASE nullKey   = { 0, 7, 2, { 4, 7 } };
    static const int single[1] = { 7 };
    int key;
    void *result;

    RunSearchCases("bsearch-even", kEvenArray, 10, kEvenCases, (int)(sizeof(kEvenCases) / sizeof(kEvenCases[0])));
    RunSearchCases("bsearch-odd", kOddArray, 7, kOddCases, (int)(sizeof(kOddCases) / sizeof(kOddCases[0])));

    /* No elements: nothing is compared, with a real array and with none. */
    key = 5; g_probeBase = kEvenArray; g_probeCount = 0;
    result = bsearch(&key, kEvenArray, 0, sizeof(int), CompareRecordingProbe);
    Verdict(SameSearch(kEvenArray, result, &emptyCase), "bsearch-empty");
    EmitProbes(kEvenArray, result); Emit("\r\n");
    g_probeBase = NULL; g_probeCount = 0;
    result = bsearch(&key, NULL, 0, sizeof(int), CompareRecordingProbe);
    Verdict(result == NULL && g_probeCount == 0, "bsearch-empty-null-base");
    EmitValue("compared", g_probeCount); Emit("\r\n");

    /* One element. */
    key = 7; g_probeBase = single; g_probeCount = 0;
    result = bsearch(&key, single, 1, sizeof(int), CompareRecordingProbe);
    Verdict(SameSearch(single, result, &oneMatch), "bsearch-one-match");
    EmitProbes(single, result); Emit("\r\n");
    key = 6; g_probeCount = 0;
    result = bsearch(&key, single, 1, sizeof(int), CompareRecordingProbe);
    Verdict(SameSearch(single, result, &oneMiss), "bsearch-one-miss");
    EmitProbes(single, result); Emit("\r\n");

    /* A NULL key reaches the comparison function. */
    g_nullKeyTarget = 5; g_nullKeySeen = FALSE; g_probeBase = kEvenArray; g_probeCount = 0;
    result = bsearch(NULL, kEvenArray, 10, sizeof(int), CompareIgnoringKey);
    Verdict(g_nullKeySeen && SameSearch(kEvenArray, result, &nullKey), "bsearch-null-key");
    EmitProbes(kEvenArray, result); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  ntversion-<n>: RtlGetNtVersionNumbers gives the running system's version.
---------------------------------------------------------------------------*/
#define SHARED_NT_MAJOR_VERSION  ((const volatile ULONG *)0x7FFE026Cu)
#define SHARED_NT_MINOR_VERSION  ((const volatile ULONG *)0x7FFE0270u)
#define PEB_OS_MAJOR_VERSION     0x0A4u
#define PEB_OS_MINOR_VERSION     0x0A8u
#define PEB_OS_BUILD_NUMBER      0x0ACu
#define BUILD_FREE_NIBBLE        0xF0000000u
#define UNTOUCHED                0xA5A5A5A5u

typedef struct {
    DWORD Signature, StructureVersion, FileVersionMS, FileVersionLS;
    DWORD ProductVersionMS, ProductVersionLS, FileFlagsMask, FileFlags;
    DWORD FileOS, FileType, FileSubtype, FileDateMS, FileDateLS;
} TEST_FIXED_FILE_INFO;

static BYTE g_versionBlock[8192];

/* The build of ntdll.dll's file version, read through version.dll. */
static ULONG NtdllFileBuild(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR rootBlock[] = { '\\', 0 };
    WCHAR path[260];
    DWORD handle = 0, size;
    TEST_FIXED_FILE_INFO *fixed = NULL;
    UINT fixedSize = 0;
    if (GetModuleFileNameW(GetModuleHandleW(ntdllName), path, 260) == 0) return 0;
    size = GetFileVersionInfoSizeW(path, &handle);
    if (size == 0 || size > sizeof(g_versionBlock)) return 0;
    if (!GetFileVersionInfoW(path, 0, size, g_versionBlock)) return 0;
    if (!VerQueryValueW(g_versionBlock, rootBlock, (PVOID *)&fixed, &fixedSize) || fixed == NULL) return 0;
    return fixed->FileVersionLS >> 16;
}

static BYTE *CurrentPeb(void)
{
    BYTE *peb;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

static void CheckNtVersion(void)
{
    ULONG major = UNTOUCHED, minor = UNTOUCHED, build = UNTOUCHED;
    ULONG givenMajor = UNTOUCHED, givenMinor = UNTOUCHED, givenBuild = UNTOUCHED;
    ULONG onlyMinor = UNTOUCHED;
    ULONG fileBuild = NtdllFileBuild();
    BYTE *peb = CurrentPeb();
    ULONG savedMajor, savedMinor;
    USHORT savedBuild;

    RtlGetNtVersionNumbers(&major, &minor, &build);
    Verdict(major == *SHARED_NT_MAJOR_VERSION && minor == *SHARED_NT_MINOR_VERSION &&
            fileBuild != 0 && build == (fileBuild | BUILD_FREE_NIBBLE), "ntversion-system");
    EmitValue("major", (LONG)major); EmitValue("minor", (LONG)minor);
    Emit(" build="); EmitHex64(build); EmitValue("ntdll-file-build", (LONG)fileBuild); Emit("\r\n");

    /* A program given another version: its PEB says so; the function does not. */
    savedMajor = *(ULONG *)(peb + PEB_OS_MAJOR_VERSION);
    savedMinor = *(ULONG *)(peb + PEB_OS_MINOR_VERSION);
    savedBuild = *(USHORT *)(peb + PEB_OS_BUILD_NUMBER);
    *(ULONG *)(peb + PEB_OS_MAJOR_VERSION) = 4;
    *(ULONG *)(peb + PEB_OS_MINOR_VERSION) = 10;
    *(USHORT *)(peb + PEB_OS_BUILD_NUMBER) = 1998;
    RtlGetNtVersionNumbers(&givenMajor, &givenMinor, &givenBuild);
    *(ULONG *)(peb + PEB_OS_MAJOR_VERSION) = savedMajor;
    *(ULONG *)(peb + PEB_OS_MINOR_VERSION) = savedMinor;
    *(USHORT *)(peb + PEB_OS_BUILD_NUMBER) = savedBuild;
    Verdict(givenMajor == major && givenMinor == minor && givenBuild == build, "ntversion-given-version");
    EmitValue("major", (LONG)givenMajor); EmitValue("minor", (LONG)givenMinor);
    Emit(" build="); EmitHex64(givenBuild); Emit("\r\n");

    /* Each output is optional. */
    RtlGetNtVersionNumbers(NULL, NULL, NULL);
    RtlGetNtVersionNumbers(NULL, &onlyMinor, NULL);
    Verdict(onlyMinor == minor, "ntversion-null-outputs");
    EmitValue("minor", (LONG)onlyMinor); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  ghosting: user32's DisableProcessWindowsGhosting.
---------------------------------------------------------------------------*/
#define LAST_ERROR_MARK  0x1234u

static void CheckGhosting(void)
{
    DWORD error;
    SetLastError(LAST_ERROR_MARK);
    DisableProcessWindowsGhosting();
    error = GetLastError();
    Verdict(error == LAST_ERROR_MARK, "ghosting");
    EmitValue("last-error", (LONG)error); Emit("\r\n");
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
    CheckBsearch();
    CheckNtVersion();
    CheckGhosting();
    Emit("XPEXP: RESULT pass="); EmitDecimal(g_passed);
    Emit(" fail="); EmitDecimal(g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
