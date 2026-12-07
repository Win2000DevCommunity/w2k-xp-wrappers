/*============================================================================
 * exmsvcrt_conio.c -- wide console I/O (conio) for Windows 2000
 *
 * WHAT THIS IS
 * ------------
 * Windows XP added the wide-character console-I/O ("conio") functions to
 * msvcrt.dll; Windows 2000 ships only their narrow counterparts (_putch,
 * _getch, _cputs, _cgets, ...). This module supplies the eight wide ones that
 * W2K lacks, so an XP-era binary that imports them by name loads and runs:
 *
 *     _putwch   write one wide char to the console
 *     _cputws   write a wide string to the console
 *     _cwprintf formatted wide write to the console
 *     _getwch   read one wide char, no echo
 *     _getwche  read one wide char, with echo
 *     _ungetwch push one wide char back for the next _getwch
 *     _cgetws   read a line into a caller buffer (the _cgets contract)
 *     _cwscanf  formatted wide read from the console
 *
 * These complete ExWrapper's CRT formatted-I/O subsystem: _cwprintf is the
 * console sink on top of the shared ExCore printf engine (core/exformat.c,
 * ExCoreFormatW), and _cwscanf is the console source on top of the shared scan
 * engine (exmsvcrt.c, ExMsvcrtScanCore). Neither engine is re-implemented here.
 *
 * MECHANISM (reverse-engineered from XP msvcrt with Ghidra/REA)
 * ------------------------------------------------------------
 *   * Output: XP's internal write-one-wide-char does WriteConsoleW to a lazily
 *     opened CONOUT$ handle, and only if that fails with ERROR_INVALID_HANDLE
 *     (output redirected to a file/pipe) does it fall back to
 *     WideCharToMultiByte(GetConsoleOutputCP()) + a byte write. _putwch returns
 *     the char (WEOF on error); _cputws writes each char and returns 0, or EOF
 *     if any write failed. This module reproduces exactly that path.
 *   * _cgetws uses the documented _cgets buffer convention, confirmed in the
 *     decompile: buffer[0] is the caller's maximum count (input), buffer[1]
 *     receives the number of characters read (output), the text itself begins
 *     at buffer[2] and is NUL-terminated, and the function returns &buffer[2]
 *     (or NULL on failure). It reads with the console in mode 7
 *     (PROCESSED|LINE|ECHO) and strips the trailing CR/LF.
 *   * _ungetwch keeps a single pushback slot (empty == -1); it refuses WEOF and
 *     refuses to stack a second pushback, returning WEOF in those cases, exactly
 *     as XP's does. _getwch consumes the pushback before reading.
 *
 * Single-char reads (_getwch/_getwche) pull key events with ReadConsoleInputW
 * and return the first key-down character, which is the no-echo single-keystroke
 * behavior _getch has always had; _getwche then echoes the char through the
 * same write path. Everything is serialized by one CRITICAL_SECTION (created at
 * load), because conio calls block on console I/O and a spin-lock held across a
 * blocking read would waste a core.
 *==========================================================================*/

#include "excore.h"

#ifndef NULL
#define NULL ((void*)0)
#endif

#define CONIO_WEOF         0xFFFFu          /* wint_t end-of-file               */
#define CONIO_EOF          (-1)             /* int end-of-file (_cputws/_cwscanf) */
#define CONIO_PUSHBACK_NONE (-1)            /* empty one-char pushback sentinel   */

/* Console access / mode bits and the error that signals a redirected handle. */
#define GENERIC_READ_      0x80000000u
#define GENERIC_WRITE_     0x40000000u
#define FILE_SHARE_RW_     0x00000003u
#define OPEN_EXISTING_     3u
#define INVALID_HANDLE_    ((HANDLE)(ULONG_PTR)-1)
#define ERROR_INVALID_HANDLE_ 6u
#define ENABLE_PROCESSED_LINE_ECHO_ 0x7u    /* PROCESSED|LINE|ECHO input mode   */
#define KEY_EVENT_         0x0001u

/*----------------------------------------------------------------------------
 * Imports from Windows 2000 (console, conversion, lock, heap).
 *--------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR,DWORD,DWORD,PVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteConsoleW(HANDLE,const VOID*,DWORD,PDWORD,PVOID);
__declspec(dllimport) BOOL   WINAPI ReadConsoleW(HANDLE,PVOID,DWORD,PDWORD,PVOID);
__declspec(dllimport) BOOL   WINAPI ReadConsoleInputW(HANDLE,PVOID,DWORD,PDWORD);
__declspec(dllimport) BOOL   WINAPI GetConsoleMode(HANDLE,PDWORD);
__declspec(dllimport) BOOL   WINAPI SetConsoleMode(HANDLE,DWORD);
__declspec(dllimport) UINT   WINAPI GetConsoleOutputCP(void);
__declspec(dllimport) UINT   WINAPI GetConsoleCP(void);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE,const VOID*,DWORD,PDWORD,PVOID);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE,PVOID,DWORD,PDWORD,PVOID);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) INT    WINAPI MultiByteToWideChar(UINT,DWORD,LPCSTR,INT,LPWSTR,INT);
__declspec(dllimport) INT    WINAPI WideCharToMultiByte(UINT,DWORD,LPCWSTR,INT,LPSTR,INT,LPCSTR,PBOOL);
__declspec(dllimport) PVOID  WINAPI LocalAlloc(UINT,SIZE_T);
__declspec(dllimport) PVOID  WINAPI LocalFree(PVOID);

/* CRITICAL_SECTION is opaque to us; the SDK structure is 24 bytes on 32-bit,
   so a comfortably sized, pointer-aligned blob holds it without naming fields. */
typedef struct { PVOID opaque[8]; } CONIO_CRIT;
__declspec(dllimport) VOID WINAPI InitializeCriticalSection(CONIO_CRIT*);
__declspec(dllimport) VOID WINAPI DeleteCriticalSection(CONIO_CRIT*);
__declspec(dllimport) VOID WINAPI EnterCriticalSection(CONIO_CRIT*);
__declspec(dllimport) VOID WINAPI LeaveCriticalSection(CONIO_CRIT*);

/* The shared engines (printf in ExCore, scanf in exmsvcrt.c). */
EXCORE_API INT WINAPI ExCoreFormatW(WCHAR*, INT, LPCWSTR, CHAR*);
int ExMsvcrtScanCore(const void *input, int wide, SIZE_T inputLen,
                     const void *format, __builtin_va_list va);

/*============================================================================
 * SECTION 1 -- shared state
 *==========================================================================*/

static CONIO_CRIT g_conioLock;             /* serializes all conio calls        */
static LONG       g_conioLockReady = 0;    /* 1 once the CS is initialized       */
static HANDLE     g_conOut = INVALID_HANDLE_;   /* CONOUT$ (lazy)                */
static HANDLE     g_conIn  = INVALID_HANDLE_;   /* CONIN$  (lazy)                */
static int        g_pushback = CONIO_PUSHBACK_NONE;  /* one-char _ungetwch slot  */

/* Called from the module DllEntry (process attach/detach). */
void ExMsvcrtConioProcessAttach(void)
{
    InitializeCriticalSection(&g_conioLock);
    g_conioLockReady = 1;
}
void ExMsvcrtConioProcessDetach(void)
{
    if (g_conioLockReady) { DeleteCriticalSection(&g_conioLock); g_conioLockReady = 0; }
}

static void ConioLock(void)   { if (g_conioLockReady) EnterCriticalSection(&g_conioLock); }
static void ConioUnlock(void) { if (g_conioLockReady) LeaveCriticalSection(&g_conioLock); }

/* Lazily open CONOUT$ / CONIN$. The names are built element-by-element (no wide
   string-literal section). Returns the handle or INVALID_HANDLE_. */
static HANDLE ConsoleOut(void)
{
    static const WCHAR conout[] = { 'C','O','N','O','U','T','$', 0 };
    if (g_conOut == INVALID_HANDLE_)
        g_conOut = CreateFileW(conout, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_RW_,
                               NULL, OPEN_EXISTING_, 0, NULL);
    return g_conOut;
}
static HANDLE ConsoleIn(void)
{
    static const WCHAR conin[] = { 'C','O','N','I','N','$', 0 };
    if (g_conIn == INVALID_HANDLE_)
        g_conIn = CreateFileW(conin, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_RW_,
                              NULL, OPEN_EXISTING_, 0, NULL);
    return g_conIn;
}

/*============================================================================
 * SECTION 2 -- the character write primitive
 *==========================================================================*/

/*
 * WriteWideChar -- write one wide character to the console. Returns the
 * character on success, or CONIO_WEOF on failure. Mirrors XP: WriteConsoleW
 * first; only on ERROR_INVALID_HANDLE (output is a redirected file/pipe, not a
 * console) does it fall back to the active output code page and a byte write.
 */
static unsigned WriteWideChar(WCHAR wch)
{
    HANDLE out = ConsoleOut();
    DWORD  written = 0;
    if (out != INVALID_HANDLE_ &&
        WriteConsoleW(out, &wch, 1, &written, NULL))
        return (unsigned)wch;

    if (GetLastError() == ERROR_INVALID_HANDLE_ && out != INVALID_HANDLE_) {
        char  bytes[8];
        int   n = WideCharToMultiByte(GetConsoleOutputCP(), 0, &wch, 1, bytes,
                                      (int)sizeof(bytes), NULL, NULL);
        if (n > 0 && WriteFile(out, bytes, (DWORD)n, &written, NULL))
            return (unsigned)wch;
    }
    return CONIO_WEOF;
}

/* Write a counted wide string through the one-char primitive; returns 0 on
   success, CONIO_EOF if any character failed. */
static int WriteWideRun(const WCHAR *s, SIZE_T count)
{
    SIZE_T i;
    for (i = 0; i < count; i++)
        if (WriteWideChar(s[i]) == CONIO_WEOF) return CONIO_EOF;
    return 0;
}

/*============================================================================
 * SECTION 3 -- the character read primitive
 *==========================================================================*/

/*
 * ReadWideChar -- read one wide character with no echo and no line buffering.
 * Pulls input records with ReadConsoleInputW and returns the first key-down
 * character (the classic single-keystroke _getch behavior). Falls back to a
 * byte read for a redirected (non-console) input handle. Returns the character
 * or CONIO_WEOF at end of input / on error.
 */
static unsigned ReadWideChar(void)
{
    HANDLE in = ConsoleIn();
    DWORD  mode;
    if (in == INVALID_HANDLE_) return CONIO_WEOF;

    if (GetConsoleMode(in, &mode)) {
        /* Real console: read key events, keep the first key-down char. */
        for (;;) {
            /* INPUT_RECORD, KEY_EVENT variant (20 bytes on 32-bit). */
            struct {
                WORD  EventType, Pad;
                BOOL  bKeyDown;
                WORD  wRepeatCount, wVirtualKeyCode, wVirtualScanCode;
                WCHAR UnicodeChar;
                DWORD dwControlKeyState;
            } rec;
            DWORD got = 0;
            if (!ReadConsoleInputW(in, &rec, 1, &got) || got == 0)
                return CONIO_WEOF;
            if (rec.EventType == KEY_EVENT_ && rec.bKeyDown && rec.UnicodeChar != 0)
                return (unsigned)rec.UnicodeChar;
        }
    } else {
        /* Redirected input: read one byte and widen it through the input CP. */
        char  b;
        WCHAR w;
        DWORD got = 0;
        if (!ReadFile(in, &b, 1, &got, NULL) || got == 0) return CONIO_WEOF;
        if (MultiByteToWideChar(GetConsoleCP(), 0, &b, 1, &w, 1) != 1) return CONIO_WEOF;
        return (unsigned)w;
    }
}

/*============================================================================
 * SECTION 4 -- exported wide conio functions
 *==========================================================================*/

/* wint_t _putwch(wchar_t) */
unsigned __cdecl ExMsvcrt_putwch(WCHAR wch)
{
    unsigned r;
    ConioLock();
    r = WriteWideChar(wch);
    ConioUnlock();
    return r;
}

/* int _cputws(const wchar_t*) -- 0 on success, EOF on failure. */
int __cdecl ExMsvcrt_cputws(const WCHAR *s)
{
    SIZE_T n = 0;
    int    r;
    if (!s) return CONIO_EOF;
    while (s[n]) n++;
    ConioLock();
    r = WriteWideRun(s, n);
    ConioUnlock();
    return r;
}

/* wint_t _getwch(void) -- one wide char, no echo; honours a pending pushback. */
unsigned __cdecl ExMsvcrt_getwch(void)
{
    unsigned r;
    ConioLock();
    if (g_pushback != CONIO_PUSHBACK_NONE) {
        r = (unsigned)g_pushback;
        g_pushback = CONIO_PUSHBACK_NONE;
    } else {
        r = ReadWideChar();
    }
    ConioUnlock();
    return r;
}

/* wint_t _getwche(void) -- like _getwch but echoes the character read. */
unsigned __cdecl ExMsvcrt_getwche(void)
{
    unsigned r;
    ConioLock();
    if (g_pushback != CONIO_PUSHBACK_NONE) {
        r = (unsigned)g_pushback;
        g_pushback = CONIO_PUSHBACK_NONE;
    } else {
        r = ReadWideChar();
    }
    if (r != CONIO_WEOF) WriteWideChar((WCHAR)r);     /* echo */
    ConioUnlock();
    return r;
}

/*
 * wint_t _ungetwch(wint_t) -- push one character back so the next _getwch
 * returns it. Matches XP exactly: a WEOF argument, or a pushback slot that is
 * already occupied, is refused with WEOF; otherwise the low 8 bits are stored
 * and returned.
 */
unsigned __cdecl ExMsvcrt_ungetwch(unsigned wch)
{
    unsigned r;
    ConioLock();
    if (wch != CONIO_WEOF && g_pushback == CONIO_PUSHBACK_NONE) {
        g_pushback = (int)(wch & 0xFFu);
        r = wch & 0xFFu;
    } else {
        r = CONIO_WEOF;
    }
    ConioUnlock();
    return r;
}

/*
 * wchar_t *_cgetws(wchar_t *buffer) -- read a line using the _cgets buffer
 * convention: buffer[0] = maximum characters to read (input), buffer[1] =
 * characters actually read (output), the text starts at buffer[2] and is
 * NUL-terminated. Returns &buffer[2], or NULL on failure.
 */
WCHAR * __cdecl ExMsvcrt_cgetws(WCHAR *buffer)
{
    HANDLE in;
    WCHAR *text;
    DWORD  savedMode = 0, got = 0, maxChars;
    BOOL   haveMode, ok;
    WCHAR *result = NULL;

    if (!buffer) return NULL;
    maxChars = (DWORD)(unsigned short)buffer[0];
    buffer[1] = 0;
    text = buffer + 2;

    ConioLock();
    in = ConsoleIn();
    if (in != INVALID_HANDLE_ && maxChars != 0) {
        haveMode = GetConsoleMode(in, &savedMode);
        if (haveMode) SetConsoleMode(in, ENABLE_PROCESSED_LINE_ECHO_);
        ok = ReadConsoleW(in, text, maxChars, &got, NULL);
        if (haveMode) SetConsoleMode(in, savedMode);
        if (ok) {
            /* Strip the trailing CR/LF the line editor returns. */
            while (got > 0 && (text[got - 1] == L'\n' || text[got - 1] == L'\r')) got--;
            text[got] = 0;
            buffer[1] = (WCHAR)got;
            result = text;
        }
    }
    ConioUnlock();
    return result;
}

/*
 * int _cwprintf(const wchar_t *format, ...) -- format with the shared ExCore
 * engine and write the result to the console. Returns the number of characters
 * written. The length is measured first so an output of any size is handled.
 */
int __cdecl ExMsvcrt_cwprintf(const WCHAR *format, ...)
{
    __builtin_va_list va;
    int    length;
    WCHAR *buffer;

    __builtin_va_start(va, format);
    length = ExCoreFormatW(NULL, 0, format, (char *)va);     /* measure */
    __builtin_va_end(va);
    if (length < 0) return length;

    buffer = (WCHAR *)LocalAlloc(0, (SIZE_T)(length + 1) * sizeof(WCHAR));
    if (!buffer) return CONIO_EOF;

    __builtin_va_start(va, format);
    ExCoreFormatW(buffer, length + 1, format, (char *)va);   /* render */
    __builtin_va_end(va);

    ConioLock();
    WriteWideRun(buffer, (SIZE_T)length);
    ConioUnlock();
    LocalFree(buffer);
    return length;
}

/*
 * int _cwscanf(const wchar_t *format, ...) -- read a line from the console and
 * parse it with the shared ExWrapper scan engine. Returns the number of fields
 * assigned, or EOF if no input could be read. (The console is read a line at a
 * time, then parsed; a single call therefore consumes one line, which matches
 * the observable result of a formatted console read.)
 */
int __cdecl ExMsvcrt_cwscanf(const WCHAR *format, ...)
{
    HANDLE in;
    WCHAR  line[512];
    DWORD  savedMode = 0, got = 0;
    BOOL   haveMode, ok = FALSE;
    int    assigned;
    __builtin_va_list va;

    ConioLock();
    in = ConsoleIn();
    if (in != INVALID_HANDLE_) {
        haveMode = GetConsoleMode(in, &savedMode);
        if (haveMode) SetConsoleMode(in, ENABLE_PROCESSED_LINE_ECHO_);
        ok = ReadConsoleW(in, line, (DWORD)(sizeof(line) / sizeof(line[0]) - 1), &got, NULL);
        if (haveMode) SetConsoleMode(in, savedMode);
    }
    ConioUnlock();

    if (!ok || got == 0) return CONIO_EOF;
    while (got > 0 && (line[got - 1] == L'\n' || line[got - 1] == L'\r')) got--;
    line[got] = 0;

    __builtin_va_start(va, format);
    assigned = ExMsvcrtScanCore(line, 1 /*wide*/, (SIZE_T)got, format, va);
    __builtin_va_end(va);
    return assigned;
}
