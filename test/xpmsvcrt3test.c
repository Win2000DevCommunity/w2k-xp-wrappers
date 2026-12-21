/*===========================================================================
  xpmsvcrt3test.c -- XPMSV3T.EXE: on-target test of the Windows XP msvcrt
                     functions the augmented msvcrt.dll publishes from
                     ExMsvcrt in the third round of DEFERRED_LOWLEVEL.md E
                     (E3): _snscanf, _snwscanf, _cwscanf, _putwch, _cputws,
                     _getwch, _getwche, _ungetwch, _cgetws, _cwprintf,
                     __crtCompareStringW, __crtGetStringTypeW and
                     __crtLCMapStringW.

  Every function is IMPORTED by name from msvcrt.dll, as a program written for
  Windows XP imports it: on a Windows 2000 without them the program does not
  start. Each check gives Windows XP's own answer, so the same verdicts print
  on Windows XP SP3 (the functions are its own) and on Windows 2000 +
  ExWrapper:

    snscanf-N   _snscanf / _snwscanf: forty format/input/length cases -- every
                conversion, scansets, widths, the length cutting the input,
                NULs inside it, the end of the input, the wide quirks (an
                empty string scans to 0, NO-BREAK SPACE is white space). The
                expected values are Windows XP SP3's msvcrt run in the CPU
                emulator over the same cases: an FNV-1a checksum of the
                return value and of four receiving buffers;
    crt-*       __crtCompareStringW cutting a count at the first NUL and
                answering an empty side itself; __crtLCMapStringW cutting its
                count; __crtGetStringTypeW;
    console-*   the console functions on this program's own console: key
                presses written into its input (WriteConsoleInputW) and read
                back with _getwch -- a character, a function key and a cursor
                key as their two codes -- _ungetwch's low byte and refusals,
                a line read by _cgetws, a number and a word scanned by
                _cwscanf (each typed key echoed); and text written by _cputws,
                _putwch and _cwprintf read back from the screen buffer
                (ReadConsoleOutputCharacterW). Without a console (a detached
                start) these are reported INFO and skipped.

  Results go to the console and to COM1, one "XPMSV3: PASS|FAIL <check>" line
  each, "XPMSV3: INFO" lines, then "XPMSV3: RESULT pass=<n> fail=<m>"; the
  exit code is the number of failures. Everything is language-neutral: the
  program runs in the C locale (it never calls setlocale), and the console
  text it checks is ASCII.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32: the harness's own needs.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT);
__declspec(dllimport) BOOL   WINAPI WriteConsoleInputW(HANDLE, const VOID *, DWORD, PDWORD);
__declspec(dllimport) BOOL   WINAPI FlushConsoleInputBuffer(HANDLE);
__declspec(dllimport) BOOL   WINAPI GetConsoleScreenBufferInfo(HANDLE, PVOID);
__declspec(dllimport) BOOL   WINAPI ReadConsoleOutputCharacterW(HANDLE, LPWSTR, DWORD, DWORD, PDWORD);

/*---------------------------------------------------------------------------
  The functions under test, imported by name from msvcrt.dll.
---------------------------------------------------------------------------*/
__declspec(dllimport) int            __cdecl _snscanf(const char *, SIZE_T, const char *, ...);
__declspec(dllimport) int            __cdecl _snwscanf(const WCHAR *, SIZE_T, const WCHAR *, ...);
__declspec(dllimport) int            __cdecl _cwscanf(const WCHAR *, ...);
__declspec(dllimport) unsigned short __cdecl _putwch(WCHAR);
__declspec(dllimport) int            __cdecl _cputws(const WCHAR *);
__declspec(dllimport) unsigned short __cdecl _getwch(void);
__declspec(dllimport) unsigned short __cdecl _getwche(void);
__declspec(dllimport) unsigned short __cdecl _ungetwch(unsigned short);
__declspec(dllimport) WCHAR *        __cdecl _cgetws(WCHAR *);
__declspec(dllimport) int            __cdecl _cwprintf(const WCHAR *, ...);
__declspec(dllimport) int            __cdecl __crtCompareStringW(DWORD, DWORD, const WCHAR *, int,
                                                                  const WCHAR *, int, int);
__declspec(dllimport) BOOL           __cdecl __crtGetStringTypeW(DWORD, const WCHAR *, int, WORD *, int, int);
__declspec(dllimport) int            __cdecl __crtLCMapStringW(DWORD, DWORD, const WCHAR *, int, WCHAR *,
                                                                int, int);

/*---------------------------------------------------------------------------
  Constants (winbase.h, wincon.h, winnls.h)
---------------------------------------------------------------------------*/
#define STD_OUTPUT_HANDLE_      ((DWORD)-11)
#define GENERIC_READ_           0x80000000UL
#define GENERIC_WRITE_          0x40000000UL
#define FILE_SHARE_READ_WRITE_  3UL
#define OPEN_EXISTING_          3UL
#define INVALID_HANDLE_VALUE_   ((HANDLE)(LONG_PTR)-1)
#define KEY_EVENT_              0x0001
#define ENHANCED_KEY_           0x0100
#define LOCALE_ENGLISH_US       0x0409
#define LCMAP_UPPERCASE_        0x00000200
#define CT_CTYPE1_              0x00000001
#define CSTR_LESS_THAN_         1
#define CSTR_EQUAL_             2
#define WEOF_                   0xFFFF

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as xpexports2test.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15u]; value >>= 4; }
    Emit(text);
}

static void VerdictValue(BOOL passed, const char *check, const char *name, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPMSV3: PASS " : "XPMSV3: FAIL ");
    Emit(check);
    Emit(" "); Emit(name); Emit("="); EmitHex(value); Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("XPMSV3: INFO "); Emit(what); Emit("="); EmitHex(value); Emit("\n");
}

static DWORD Fnv1a(DWORD value, const BYTE *bytes, DWORD count)
{
    DWORD index;
    for (index = 0; index < count; index++) { value ^= bytes[index]; value *= 0x01000193UL; }
    return value;
}

/*---------------------------------------------------------------------------
  snscanf-N: the cases and Windows XP SP3's answers.
---------------------------------------------------------------------------*/
typedef struct SCAN_CASE {
    int         wide;               /* _snwscanf (1) or _snscanf (0)          */
    const void *input;
    SIZE_T      length;             /* characters the function may read       */
    const void *format;
    int         expectedResult;
    DWORD       expectedChecksum;   /* FNV-1a of the result and the buffers   */
} SCAN_CASE;

static const SCAN_CASE g_scanCases[] = {
    { 0, "123 456", 7, "%d %d", 2, 0x67D3DBC7UL },
    { 0, "123 456", 5, "%d %d", 2, 0xD6EF0218UL },
    { 0, "", 0, "%d", -1, 0xCD287F31UL },
    { 0, "abc", 0, "%s", -1, 0xCD287F31UL },
    { 0, "ab\x00" "cd", 5, "%s%c%s", 1, 0x028EA47CUL },
    { 0, "0x1F 077 -12", 12, "%i %i %i", 3, 0x16C7A1FDUL },
    { 0, "  -3.25e2xyz", 12, "%f%s", 2, 0x69BFA855UL },
    { 0, "1.5 2.5", 7, "%lf %Lf", 2, 0x340E3DFAUL },
    { 0, "12345", 5, "%2d%3d", 2, 0x8A99F535UL },
    { 0, "a-z]q", 5, "%[]a-z-]%c", 1, 0x89400080UL },
    { 0, "hello, world", 12, "%[^,], %5s", 2, 0x13477E27UL },
    { 0, "ff FFFF", 7, "%x %hX", 2, 0x70EBBBC4UL },
    { 0, "4294967297", 10, "%I64u", 1, 0xFB25EE9CUL },
    { 0, "42%", 3, "%d%%", 1, 0x8A2170E2UL },
    { 0, "7 8", 3, "%d%n %d", 2, 0x938C1A45UL },
    { 0, "9", 1, "%*d%n", 0, 0x0D67A2F8UL },
    { 0, "\xa0" "5", 2, "%d", 0, 0x970DC695UL },
    { 0, "x", 1, "%3c", 1, 0x6FE04659UL },
    { 0, "12abc", 5, "%2s%*s", 1, 0x8560CEE4UL },
    { 0, "3.", 2, "%e", 1, 0x47BD0668UL },
    { 0, ".5e-1", 5, "%g", 1, 0x87F15F36UL },
    { 0, "-", 1, "%d", -1, 0xCD287F31UL },
    { 0, "+", 1, "%u", -1, 0xCD287F31UL },
    { 0, "0x", 2, "%x", -1, 0xCD287F31UL },
    { 0, "1e400", 5, "%lf", 1, 0x404D9A51UL },
    { 1, L"123 456", 7, L"%d %d", 2, 0x67D3DBC7UL },
    { 1, L"123 456", 4, L"%d %d", 1, 0x702D0143UL },
    { 1, L"", 0, L"%d", 0, 0x970DC695UL },
    { 1, L"\x00a0\x3000" L"42", 4, L"%d", 1, 0x8A2170E2UL },
    { 1, L"ab\x0000" L"cd", 5, L"%s%c%s", 1, 0x241D8E84UL },
    { 1, L"\x0410\x0411 x", 4, L"%s %c", 2, 0x5841C526UL },
    { 1, L"\x0410\x0411", 2, L"%hs", 1, 0x62A9DF84UL },
    { 1, L"0x1F 077", 8, L"%i %i", 2, 0x4AA9F6E7UL },
    { 1, L"-2.5e1", 6, L"%f", 1, 0x37917AB3UL },
    { 1, L"a-z]q", 5, L"%[]a-z-]%c", 1, 0x7B850D5AUL },
    { 1, L"\xff11\xff12", 2, L"%d", 0, 0x970DC695UL },
    { 1, L"abc", 3, L"%2[a-c]%n", 1, 0x0D5AE4DFUL },
    { 1, L"4294967297", 10, L"%I64d", 1, 0xFB25EE9CUL },
    { 1, L"  ", 2, L"%d", 0, 0x970DC695UL },
    { 1, L"9 9", 3, L"%*d %d%n", 1, 0x8D6CAF36UL },
};

/* Four receiving buffers of 32 bytes, each with 16 bytes of room in front:
   a wide %hs field that wctomb cannot convert moves Windows XP's pointer back
   before its buffer (as in the emulator, where the buffers lie 16 bytes
   apart), and the checksum covers the 32 bytes only. */
#define SCAN_BUFFER_BYTES 32
#define SCAN_BUFFER_ROOM  16
static BYTE g_scanStorage[4][SCAN_BUFFER_ROOM + SCAN_BUFFER_BYTES];

static void CheckScanCases(void)
{
    DWORD caseIndex;
    for (caseIndex = 0; caseIndex < sizeof(g_scanCases) / sizeof(g_scanCases[0]); caseIndex++) {
        const SCAN_CASE *scan = &g_scanCases[caseIndex];
        BYTE *buffers[4];
        int result, index;
        DWORD checksum;
        char name[16] = "snscanf-";
        for (index = 0; index < 4; index++) {
            DWORD byteIndex;
            for (byteIndex = 0; byteIndex < sizeof(g_scanStorage[index]); byteIndex++) g_scanStorage[index][byteIndex] = 0xA5;
            buffers[index] = g_scanStorage[index] + SCAN_BUFFER_ROOM;
        }
        if (scan->wide)
            result = _snwscanf((const WCHAR *)scan->input, scan->length, (const WCHAR *)scan->format,
                               buffers[0], buffers[1], buffers[2], buffers[3]);
        else
            result = _snscanf((const char *)scan->input, scan->length, (const char *)scan->format,
                              buffers[0], buffers[1], buffers[2], buffers[3]);
        checksum = Fnv1a(0x811C9DC5UL, (const BYTE *)&result, sizeof(result));
        for (index = 0; index < 4; index++) checksum = Fnv1a(checksum, buffers[index], SCAN_BUFFER_BYTES);
        name[8] = (char)('0' + caseIndex / 10); name[9] = (char)('0' + caseIndex % 10); name[10] = 0;
        VerdictValue(result == scan->expectedResult && checksum == scan->expectedChecksum, name,
                     "checksum", checksum);
    }
}

/*---------------------------------------------------------------------------
  crt-*: the C runtime's NLS wrappers.
---------------------------------------------------------------------------*/
static void CheckNlsWrappers(void)
{
    static const WCHAR kWithNul[] = { 'a','b',0,'c','d',0 };
    static const WCHAR kShort[] = { 'a','b',0 };
    static const WCHAR kLetter[] = { 'a',0 };
    static const WCHAR kEmpty[] = { 0 };
    static const WCHAR kMixed[] = { 'x','Y',0,'z',0 };
    WCHAR mapped[8];
    WORD types[4];
    int result;
    BOOL ok;

    /* "ab\0cd" with count 5 is "ab": equal to "ab" (Windows' CompareStringW
       alone would compare five characters) */
    result = __crtCompareStringW(LOCALE_ENGLISH_US, 0, kWithNul, 5, kShort, 2, 0);
    VerdictValue(result == CSTR_EQUAL_, "crt-compare-cut-at-nul", "result", (DWORD)result);
    /* an empty side is answered by the counts, Windows is not asked */
    result = __crtCompareStringW(LOCALE_ENGLISH_US, 0, kEmpty, 0, kLetter, 1, 0);
    VerdictValue(result == CSTR_LESS_THAN_, "crt-compare-empty", "result", (DWORD)result);
    result = __crtCompareStringW(LOCALE_ENGLISH_US, 0, kWithNul, 2, kEmpty, 0, 0);
    VerdictValue(result == 3, "crt-compare-empty-right", "result", (DWORD)result);
    result = __crtCompareStringW(LOCALE_ENGLISH_US, 0, kShort, -1, kLetter, -1, 0);
    VerdictValue(result == 3, "crt-compare-terminated", "result", (DWORD)result);

    /* LCMapString: "xY\0z" with count 4 is "xY" */
    mapped[0] = mapped[1] = mapped[2] = mapped[3] = 0x7777;
    result = __crtLCMapStringW(LOCALE_ENGLISH_US, LCMAP_UPPERCASE_, kMixed, 4, mapped, 8, 0);
    VerdictValue(result == 2 && mapped[0] == 'X' && mapped[1] == 'Y' && mapped[2] == 0x7777,
                 "crt-lcmap-cut-at-nul", "result", (DWORD)result);
    result = __crtLCMapStringW(LOCALE_ENGLISH_US, LCMAP_UPPERCASE_, kMixed, -1, NULL, 0, 0);
    VerdictValue(result == 3, "crt-lcmap-size", "result", (DWORD)result);

    types[0] = types[1] = types[2] = 0x7777;
    ok = __crtGetStringTypeW(CT_CTYPE1_, kMixed, 2, types, 0, 0);
    VerdictValue(ok && (types[0] & 0x2) != 0 && (types[1] & 0x1) != 0 && types[2] == 0x7777,
                 "crt-stringtype", "types", ((DWORD)types[0] << 16) | types[1]);
}

/*---------------------------------------------------------------------------
  console-*: this program's console, typed into and read back.
---------------------------------------------------------------------------*/
typedef struct KEY_INPUT_RECORD {          /* INPUT_RECORD with a KEY_EVENT_RECORD */
    WORD  eventType;
    WORD  padding;
    BOOL  keyDown;
    WORD  repeatCount;
    WORD  virtualKeyCode;
    WORD  virtualScanCode;
    WCHAR character;
    DWORD controlKeyState;
} KEY_INPUT_RECORD;

typedef struct SCREEN_BUFFER_INFO {        /* CONSOLE_SCREEN_BUFFER_INFO */
    short sizeX, sizeY, cursorX, cursorY;
    WORD  attributes;
    short left, top, right, bottom, maxX, maxY;
} SCREEN_BUFFER_INFO;

static HANDLE g_consoleInput, g_consoleOutput;

/* Type one key: its press and its release. */
static void TypeKey(WORD virtualKey, WORD scanCode, WCHAR character, DWORD controlKeyState)
{
    KEY_INPUT_RECORD records[2];
    DWORD written, index;
    for (index = 0; index < 2; index++) {
        records[index].eventType = KEY_EVENT_;
        records[index].padding = 0;
        records[index].keyDown = index == 0;
        records[index].repeatCount = 1;
        records[index].virtualKeyCode = virtualKey;
        records[index].virtualScanCode = scanCode;
        records[index].character = character;
        records[index].controlKeyState = controlKeyState;
    }
    WriteConsoleInputW(g_consoleInput, records, 2, &written);
}

static void TypeText(const char *text)
{
    for (; *text != 0; text++) TypeKey(0, 0, (WCHAR)(unsigned char)*text, 0);
}

/* The characters on the screen from (x, y) on, as ASCII (others as '?'). */
static BOOL ScreenTextIs(short x, short y, const char *expected)
{
    WCHAR read[64];
    DWORD length = 0, readCount = 0, index;
    while (expected[length] != 0) length++;
    if (length > 64) return FALSE;
    if (!ReadConsoleOutputCharacterW(g_consoleOutput, read, length, (DWORD)(unsigned short)x | ((DWORD)(unsigned short)y << 16),
                                     &readCount) || readCount != length)
        return FALSE;
    for (index = 0; index < length; index++)
        if (read[index] != (WCHAR)(unsigned char)expected[index]) return FALSE;
    return TRUE;
}

static void CheckConsole(void)
{
    static const WCHAR kConsoleInput[] = { 'C','O','N','I','N','$', 0 };
    static const WCHAR kConsoleOutput[] = { 'C','O','N','O','U','T','$', 0 };
    static const WCHAR kMarker[] = { '<','<','X','P','M','S','V','3',':', 0 };
    static const WCHAR kPrintFormat[] = { '%','d','|','%','s','>','>', 0 };
    static const WCHAR kOk[] = { 'o','k', 0 };
    static const WCHAR kScanFormat[] = { '%','d',' ','%','3','s', 0 };
    SCREEN_BUFFER_INFO screen;
    WCHAR line[2 + 20 + 1];
    WCHAR word[8];
    unsigned short first, second;
    WCHAR *text;
    int result, number = 0;

    g_consoleInput = CreateFileW(kConsoleInput, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_READ_WRITE_, NULL,
                                 OPEN_EXISTING_, 0, NULL);
    g_consoleOutput = CreateFileW(kConsoleOutput, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_READ_WRITE_, NULL,
                                  OPEN_EXISTING_, 0, NULL);
    if (g_consoleInput == INVALID_HANDLE_VALUE_ || g_consoleOutput == INVALID_HANDLE_VALUE_) {
        Info("console-skipped-no-console", 0);
        return;
    }
    FlushConsoleInputBuffer(g_consoleInput);

    /* keys: a character, F1, the Up cursor key (an enhanced key) */
    TypeKey('A', 0x1E, 'A', 0);
    TypeKey(0x70, 0x3B, 0, 0);
    TypeKey(0x26, 0x48, 0, ENHANCED_KEY_);
    first = _getwch();
    VerdictValue(first == 'A', "console-getwch-character", "ch", first);
    first = _getwch(); second = _getwch();
    VerdictValue(first == 0 && second == 59, "console-getwch-function-key", "codes", ((DWORD)first << 16) | second);
    first = _getwch(); second = _getwch();
    VerdictValue(first == 0xE0 && second == 72, "console-getwch-cursor-key", "codes", ((DWORD)first << 16) | second);

    /* push-back: Windows XP keeps the low byte; WEOF and a second one refused */
    first = _ungetwch(0x0441);
    second = _ungetwch('q');
    VerdictValue(first == 0x41 && second == WEOF_, "console-ungetwch", "answers", ((DWORD)first << 16) | second);
    first = _getwch();
    VerdictValue(first == 0x41, "console-ungetwch-read", "ch", first);
    first = _ungetwch(WEOF_);
    VerdictValue(first == WEOF_, "console-ungetwch-weof", "answer", first);

    /* writing: the marker, one character, a formatted text -- read back */
    GetConsoleScreenBufferInfo(g_consoleOutput, &screen);
    {
        short startX = screen.cursorX, startY = screen.cursorY;
        int putsResult = _cputws(kMarker);
        unsigned short putResult = _putwch('!');
        int printResult = _cwprintf(kPrintFormat, 42, kOk);
        /* Read the screen back before any verdict line is printed: a verdict's line
           feed on the last row of a full screen buffer scrolls the text up a row. */
        BOOL screenHoldsText = ScreenTextIs(startX, startY, "<<XPMSV3:!42|ok>>");
        VerdictValue(putsResult == 0 && putResult == '!' && printResult == 7, "console-write-answers", "printf",
                     (DWORD)printResult);
        VerdictValue(screenHoldsText, "console-write-screen", "y", (DWORD)startY);
        _putwch('\r'); _putwch('\n');
    }

    /* a line: "hello" and Enter */
    TypeText("hello\r");
    line[0] = 20;
    text = _cgetws(line);
    VerdictValue(text == &line[2] && line[1] == 5 && line[2] == 'h' && line[6] == 'o' && line[7] == 0,
                 "console-cgetws", "count", line[1]);

    /* scanning typed keys: "42 abc" and Enter */
    TypeText("42 abc\r");
    word[0] = word[3] = 0x7777;
    result = _cwscanf(kScanFormat, &number, word);
    VerdictValue(result == 2 && number == 42 && word[0] == 'a' && word[2] == 'c' && word[3] == 0,
                 "console-cwscanf", "result", (DWORD)result);
    first = _getwche();                     /* the Enter left behind, echoed */
    Info("console-left-after-scan", first);
    FlushConsoleInputBuffer(g_consoleInput);
    _putwch('\r'); _putwch('\n');
    CloseHandle(g_consoleInput);
    CloseHandle(g_consoleOutput);
}

/* The entry point the build links every on-target test with (/entry:start). */
void __stdcall start(void)
{
    CheckScanCases();
    CheckNlsWrappers();
    CheckConsole();
    Emit("XPMSV3: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
