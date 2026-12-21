/*============================================================================
 * exmsvcrt_conio.c -- ExMsvcrt.dll: Windows XP's wide console I/O ("conio")
 *
 * Windows XP added the wide-character console functions to msvcrt.dll;
 * Windows 2000 ships only their narrow counterparts (_putch, _getch, _cputs,
 * _cgets, _cprintf, _cscanf). This file is Windows XP's code for the wide ones,
 * ported from XP SP3's msvcrt.dll (7.0.2600.5512, read with its symbols):
 *
 *     _putwch   (77C2D3CA)  write one wide character
 *     _cputws   (77C2D35D)  write a wide string
 *     _getwch   (77C2ECF6)  read one wide character, without echo
 *     _getwche  (77C2ED1A)  read one wide character, echoed
 *     _ungetwch (77C2ED3E)  push one character back
 *     _cgetws   (77C2CB91)  read a line into the caller's counted buffer
 *     _cwprintf (77C3DB3B)  formatted wide write
 *   and the unlocked workers the console scanf (_cwscanf, exmsvcrt_input.c)
 *   reads with: _getwche_lk (77C2EC7F) and _ungetwch_lk (77C2ECC5).
 *
 * HOW WINDOWS XP DOES IT
 * ----------------------
 *   * The console is two handles, opened on first use: CONIN$ for reading
 *     (GENERIC_READ | GENERIC_WRITE) and CONOUT$ for writing (GENERIC_WRITE),
 *     both shared for reading and writing (__initconin 77C303B3, __initconout
 *     77C303D7). Until then they hold -2; a failed open leaves -1.
 *   * Each function remembers whether the console takes the wide calls: it
 *     starts "unknown" (2), becomes "wide" (1) after the first wide call that
 *     works, and "narrow" (0) when the wide call fails with
 *     ERROR_CALL_NOT_IMPLEMENTED -- the Windows 9x console, where the narrow
 *     calls and code-page conversion take over. Windows 2000's console always
 *     takes the wide calls, so the narrow paths are kept for fidelity only.
 *   * _getwch reads key events with the console in raw mode (mode 0, then the
 *     old mode back), skipping key releases; a key with no character -- a
 *     function or cursor key -- comes as two calls: 0 or 0xE0, then its code,
 *     from the C runtime's extended-key tables (_getextendedkeycode 77C2E78E).
 *   * One character can be pushed back. _ungetwch_lk keeps only its LOW BYTE
 *     (Windows XP's code masks with 0xFF), refuses WEOF and refuses a second
 *     push-back; _getwche returns a pushed-back character without echoing it.
 *   * _putwch, _cputws, _getwch, _getwche, _ungetwch and _cgetws hold the C
 *     runtime's console lock (_CONIO_LOCK) while they work; _cwprintf and
 *     _cwscanf call the unlocked workers without it, as Windows XP's do.
 *
 * ON WINDOWS 2000
 * ---------------
 *   * The lock is Windows 2000 msvcrt's own console lock -- _lock/_unlock
 *     index 8, the one its _putch, _getch and _cgets take (Windows XP numbers
 *     the same lock 3) -- so a program mixing narrow and wide console calls
 *     is serialized as on Windows XP.
 *   * _cwprintf formats with Windows 2000 msvcrt's own wide printf engine
 *     (_vsnwprintf, the C runtime's _woutput) into a buffer and writes it the
 *     way Windows XP's console printf writes each character: _putwch_lk, and
 *     at the first character that cannot be written it stops and answers -1.
 *   * The handles are this module's own (Windows 2000's msvcrt keeps its narrow
 *     functions' handles private); they are the same console.
 *   * CONIN$ / CONOUT$ are device names, the same in every language of Windows.
 *==========================================================================*/

#include "excore.h"

/*----------------------------------------------------------------------------
 * Windows 2000: the console, conversions, and its C runtime's lock and
 * narrow console output.
 *--------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileA(LPCSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteConsoleW(HANDLE, const VOID *, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI ReadConsoleW(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI ReadConsoleA(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI ReadConsoleInputW(HANDLE, PVOID, DWORD, PDWORD);
__declspec(dllimport) BOOL   WINAPI ReadConsoleInputA(HANDLE, PVOID, DWORD, PDWORD);
__declspec(dllimport) BOOL   WINAPI GetConsoleMode(HANDLE, PDWORD);
__declspec(dllimport) BOOL   WINAPI SetConsoleMode(HANDLE, DWORD);
__declspec(dllimport) UINT   WINAPI GetConsoleOutputCP(void);
__declspec(dllimport) UINT   WINAPI GetConsoleCP(void);
__declspec(dllimport) BOOL   WINAPI IsDBCSLeadByteEx(UINT, BYTE);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) INT    WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, INT, LPWSTR, INT);
__declspec(dllimport) INT    WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, PBOOL);

__declspec(dllimport) void   __cdecl _lock(int lockNumber);
__declspec(dllimport) void   __cdecl _unlock(int lockNumber);
__declspec(dllimport) int    __cdecl _putch(int character);
__declspec(dllimport) SIZE_T __cdecl wcslen(const WCHAR *string);
__declspec(dllimport) int    __cdecl _vsnwprintf(WCHAR *buffer, SIZE_T count, const WCHAR *format, char *arguments);
__declspec(dllimport) void * __cdecl malloc(SIZE_T size);
__declspec(dllimport) void   __cdecl free(void *memory);

/*----------------------------------------------------------------------------
 * Constants.
 *--------------------------------------------------------------------------*/
#define CONIO_WEOF                  0xFFFFu
#define CONIO_EOF                   (-1)
#define CONIO_LOCK_WINDOWS_2000     8          /* msvcrt 6.1's _CONIO_LOCK       */
#define CONIO_HANDLE_NOT_OPENED     ((HANDLE)(LONG_PTR)-2)
#define CONIO_HANDLE_INVALID        ((HANDLE)(LONG_PTR)-1)
#define CONIO_GENERIC_READ          0x80000000u
#define CONIO_GENERIC_WRITE         0x40000000u
#define CONIO_FILE_SHARE_READ_WRITE 0x00000003u
#define CONIO_OPEN_EXISTING         3u
#define CONIO_ERROR_CALL_NOT_IMPLEMENTED 120u
#define CONIO_MODE_LINE_ECHO_PROCESSED   0x7u  /* ENABLE_PROCESSED|LINE|ECHO_INPUT */
#define CONIO_KEY_EVENT             0x0001u
#define CONIO_ENHANCED_KEY          0x0100u
#define CONIO_ALT_PRESSED           0x0003u    /* LEFT_ALT | RIGHT_ALT           */
#define CONIO_CTRL_PRESSED          0x000Cu    /* LEFT_CTRL | RIGHT_CTRL         */
#define CONIO_SHIFT_PRESSED         0x0010u
#define CONIO_MB_PRECOMPOSED        0x0001u
#define CONIO_MB_USEGLYPHCHARS      0x0008u
#define CONIO_MBCS_CHARACTER_BYTES  5          /* WideCharToMultiByte's buffer    */
#define CONIO_NARROW_LINE_BYTES     64         /* the Windows 9x _cgetws buffer   */

/* Whether a function's console takes the wide calls (see the header). */
#define CONIO_USE_NARROW  0
#define CONIO_USE_WIDE    1
#define CONIO_USE_UNKNOWN 2

/* KEY_EVENT_RECORD and INPUT_RECORD (wincon.h, x86). */
typedef struct CONIO_KEY_EVENT_RECORD {
    BOOL  keyDown;
    WORD  repeatCount;
    WORD  virtualKeyCode;
    WORD  virtualScanCode;
    WCHAR character;                    /* uChar: UnicodeChar / AsciiChar      */
    DWORD controlKeyState;
} CONIO_KEY_EVENT_RECORD;
typedef struct CONIO_INPUT_RECORD {
    WORD eventType;
    WORD padding;
    CONIO_KEY_EVENT_RECORD keyEvent;    /* the union's first member            */
} CONIO_INPUT_RECORD;

/*============================================================================
 * The C runtime's extended-key tables (getch.c): for a key that carries no
 * character, the two codes _getwch returns -- 0 or 0xE0, then the key's code
 * -- by shift state. The same tables are in Windows XP's msvcrt (77C12188,
 * 77C12200) and in Windows 2000's, where its _getch uses them.
 *==========================================================================*/
typedef struct CONIO_CHAR_PAIR { unsigned char leadChar, secondChar; } CONIO_CHAR_PAIR;
typedef struct CONIO_ENHANCED_KEY_VALUES {
    unsigned short scanCode;
    CONIO_CHAR_PAIR regularChars, shiftChars, ctrlChars, altChars;
} CONIO_ENHANCED_KEY_VALUES;
typedef struct CONIO_NORMAL_KEY_VALUES {
    CONIO_CHAR_PAIR regularChars, shiftChars, ctrlChars, altChars;
} CONIO_NORMAL_KEY_VALUES;

/* The keys of the enhanced (101-key) keyboard that share a scan code with a
   numeric-keypad key: keypad Enter and '/', and the separate cursor block. */
static const CONIO_ENHANCED_KEY_VALUES kEnhancedKeys[] = {
    { 0x1C, { 13,  0 }, { 13,  0 }, {  10,   0 }, { 0, 166 } },   /* Enter (keypad)  */
    { 0x35, { 47,  0 }, { 63,  0 }, {   0, 149 }, { 0, 164 } },   /* '/'   (keypad)  */
    { 0x47, {224, 71 }, {224, 71 }, { 224, 119 }, { 0, 151 } },   /* Home            */
    { 0x48, {224, 72 }, {224, 72 }, { 224, 141 }, { 0, 152 } },   /* Up              */
    { 0x49, {224, 73 }, {224, 73 }, { 224, 134 }, { 0, 153 } },   /* Page Up         */
    { 0x4B, {224, 75 }, {224, 75 }, { 224, 115 }, { 0, 155 } },   /* Left            */
    { 0x4D, {224, 77 }, {224, 77 }, { 224, 116 }, { 0, 157 } },   /* Right           */
    { 0x4F, {224, 79 }, {224, 79 }, { 224, 117 }, { 0, 159 } },   /* End             */
    { 0x50, {224, 80 }, {224, 80 }, { 224, 145 }, { 0, 160 } },   /* Down            */
    { 0x51, {224, 81 }, {224, 81 }, { 224, 118 }, { 0, 161 } },   /* Page Down       */
    { 0x52, {224, 82 }, {224, 82 }, { 224, 146 }, { 0, 162 } },   /* Insert          */
    { 0x53, {224, 83 }, {224, 83 }, { 224, 147 }, { 0, 163 } },   /* Delete          */
};

/* Every other key, by its scan code (0x00 .. 0x58, F12). */
static const CONIO_NORMAL_KEY_VALUES kNormalKeys[] = {
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x00                 */
    { { 27,  0 }, { 27,  0 }, { 27,  0 }, { 0,  1 } },  /* 0x01 Esc             */
    { { 49,  0 }, { 33,  0 }, {  0,  0 }, { 0,120 } },  /* 0x02 1 !             */
    { { 50,  0 }, { 64,  0 }, {  0,  3 }, { 0,121 } },  /* 0x03 2 @             */
    { { 51,  0 }, { 35,  0 }, {  0,  0 }, { 0,122 } },  /* 0x04 3 #             */
    { { 52,  0 }, { 36,  0 }, {  0,  0 }, { 0,123 } },  /* 0x05 4 $             */
    { { 53,  0 }, { 37,  0 }, {  0,  0 }, { 0,124 } },  /* 0x06 5 %             */
    { { 54,  0 }, { 94,  0 }, { 30,  0 }, { 0,125 } },  /* 0x07 6 ^             */
    { { 55,  0 }, { 38,  0 }, {  0,  0 }, { 0,126 } },  /* 0x08 7 &             */
    { { 56,  0 }, { 42,  0 }, {  0,  0 }, { 0,127 } },  /* 0x09 8 *             */
    { { 57,  0 }, { 40,  0 }, {  0,  0 }, { 0,128 } },  /* 0x0A 9 (             */
    { { 48,  0 }, { 41,  0 }, {  0,  0 }, { 0,129 } },  /* 0x0B 0 )             */
    { { 45,  0 }, { 95,  0 }, { 31,  0 }, { 0,130 } },  /* 0x0C - _             */
    { { 61,  0 }, { 43,  0 }, {  0,  0 }, { 0,131 } },  /* 0x0D = +             */
    { {  8,  0 }, {  8,  0 }, {127,  0 }, { 0, 14 } },  /* 0x0E Backspace       */
    { {  9,  0 }, {  0, 15 }, {  0,148 }, { 0, 15 } },  /* 0x0F Tab             */
    { {113,  0 }, { 81,  0 }, { 17,  0 }, { 0, 16 } },  /* 0x10 q               */
    { {119,  0 }, { 87,  0 }, { 23,  0 }, { 0, 17 } },  /* 0x11 w               */
    { {101,  0 }, { 69,  0 }, {  5,  0 }, { 0, 18 } },  /* 0x12 e               */
    { {114,  0 }, { 82,  0 }, { 18,  0 }, { 0, 19 } },  /* 0x13 r               */
    { {116,  0 }, { 84,  0 }, { 20,  0 }, { 0, 20 } },  /* 0x14 t               */
    { {121,  0 }, { 89,  0 }, { 25,  0 }, { 0, 21 } },  /* 0x15 y               */
    { {117,  0 }, { 85,  0 }, { 21,  0 }, { 0, 22 } },  /* 0x16 u               */
    { {105,  0 }, { 73,  0 }, {  9,  0 }, { 0, 23 } },  /* 0x17 i               */
    { {111,  0 }, { 79,  0 }, { 15,  0 }, { 0, 24 } },  /* 0x18 o               */
    { {112,  0 }, { 80,  0 }, { 16,  0 }, { 0, 25 } },  /* 0x19 p               */
    { { 91,  0 }, {123,  0 }, { 27,  0 }, { 0, 26 } },  /* 0x1A [ {             */
    { { 93,  0 }, {125,  0 }, { 29,  0 }, { 0, 27 } },  /* 0x1B ] }             */
    { { 13,  0 }, { 13,  0 }, { 10,  0 }, { 0, 28 } },  /* 0x1C Enter           */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x1D Ctrl            */
    { { 97,  0 }, { 65,  0 }, {  1,  0 }, { 0, 30 } },  /* 0x1E a               */
    { {115,  0 }, { 83,  0 }, { 19,  0 }, { 0, 31 } },  /* 0x1F s               */
    { {100,  0 }, { 68,  0 }, {  4,  0 }, { 0, 32 } },  /* 0x20 d               */
    { {102,  0 }, { 70,  0 }, {  6,  0 }, { 0, 33 } },  /* 0x21 f               */
    { {103,  0 }, { 71,  0 }, {  7,  0 }, { 0, 34 } },  /* 0x22 g               */
    { {104,  0 }, { 72,  0 }, {  8,  0 }, { 0, 35 } },  /* 0x23 h               */
    { {106,  0 }, { 74,  0 }, { 10,  0 }, { 0, 36 } },  /* 0x24 j               */
    { {107,  0 }, { 75,  0 }, { 11,  0 }, { 0, 37 } },  /* 0x25 k               */
    { {108,  0 }, { 76,  0 }, { 12,  0 }, { 0, 38 } },  /* 0x26 l               */
    { { 59,  0 }, { 58,  0 }, {  0,  0 }, { 0, 39 } },  /* 0x27 ; :             */
    { { 39,  0 }, { 34,  0 }, {  0,  0 }, { 0, 40 } },  /* 0x28 ' "             */
    { { 96,  0 }, {126,  0 }, {  0,  0 }, { 0, 41 } },  /* 0x29 ` ~             */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x2A left Shift      */
    { { 92,  0 }, {124,  0 }, { 28,  0 }, { 0,  0 } },  /* 0x2B \ |             */
    { {122,  0 }, { 90,  0 }, { 26,  0 }, { 0, 44 } },  /* 0x2C z               */
    { {120,  0 }, { 88,  0 }, { 24,  0 }, { 0, 45 } },  /* 0x2D x               */
    { { 99,  0 }, { 67,  0 }, {  3,  0 }, { 0, 46 } },  /* 0x2E c               */
    { {118,  0 }, { 86,  0 }, { 22,  0 }, { 0, 47 } },  /* 0x2F v               */
    { { 98,  0 }, { 66,  0 }, {  2,  0 }, { 0, 48 } },  /* 0x30 b               */
    { {110,  0 }, { 78,  0 }, { 14,  0 }, { 0, 49 } },  /* 0x31 n               */
    { {109,  0 }, { 77,  0 }, { 13,  0 }, { 0, 50 } },  /* 0x32 m               */
    { { 44,  0 }, { 60,  0 }, {  0,  0 }, { 0, 51 } },  /* 0x33 , <             */
    { { 46,  0 }, { 62,  0 }, {  0,  0 }, { 0, 52 } },  /* 0x34 . >             */
    { { 47,  0 }, { 63,  0 }, {  0,  0 }, { 0, 53 } },  /* 0x35 / ?             */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x36 right Shift     */
    { { 42,  0 }, {  0,  0 }, {114,  0 }, { 0,  0 } },  /* 0x37 keypad *        */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x38 Alt             */
    { { 32,  0 }, { 32,  0 }, { 32,  0 }, {32,  0 } },  /* 0x39 Space           */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x3A Caps Lock       */
    { {  0, 59 }, {  0, 84 }, {  0, 94 }, { 0,104 } },  /* 0x3B F1              */
    { {  0, 60 }, {  0, 85 }, {  0, 95 }, { 0,105 } },  /* 0x3C F2              */
    { {  0, 61 }, {  0, 86 }, {  0, 96 }, { 0,106 } },  /* 0x3D F3              */
    { {  0, 62 }, {  0, 87 }, {  0, 97 }, { 0,107 } },  /* 0x3E F4              */
    { {  0, 63 }, {  0, 88 }, {  0, 98 }, { 0,108 } },  /* 0x3F F5              */
    { {  0, 64 }, {  0, 89 }, {  0, 99 }, { 0,109 } },  /* 0x40 F6              */
    { {  0, 65 }, {  0, 90 }, {  0,100 }, { 0,110 } },  /* 0x41 F7              */
    { {  0, 66 }, {  0, 91 }, {  0,101 }, { 0,111 } },  /* 0x42 F8              */
    { {  0, 67 }, {  0, 92 }, {  0,102 }, { 0,112 } },  /* 0x43 F9              */
    { {  0, 68 }, {  0, 93 }, {  0,103 }, { 0,113 } },  /* 0x44 F10             */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x45 Num Lock        */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x46 Scroll Lock     */
    { {  0, 71 }, { 55,  0 }, {  0,119 }, { 0,  0 } },  /* 0x47 keypad 7 Home   */
    { {  0, 72 }, { 56,  0 }, {  0,141 }, { 0,  0 } },  /* 0x48 keypad 8 Up     */
    { {  0, 73 }, { 57,  0 }, {  0,132 }, { 0,  0 } },  /* 0x49 keypad 9 PgUp   */
    { {  0,  0 }, { 45,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x4A keypad -        */
    { {  0, 75 }, { 52,  0 }, {  0,115 }, { 0,  0 } },  /* 0x4B keypad 4 Left   */
    { {  0,  0 }, { 53,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x4C keypad 5        */
    { {  0, 77 }, { 54,  0 }, {  0,116 }, { 0,  0 } },  /* 0x4D keypad 6 Right  */
    { {  0,  0 }, { 43,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x4E keypad +        */
    { {  0, 79 }, { 49,  0 }, {  0,117 }, { 0,  0 } },  /* 0x4F keypad 1 End    */
    { {  0, 80 }, { 50,  0 }, {  0,145 }, { 0,  0 } },  /* 0x50 keypad 2 Down   */
    { {  0, 81 }, { 51,  0 }, {  0,118 }, { 0,  0 } },  /* 0x51 keypad 3 PgDn   */
    { {  0, 82 }, { 48,  0 }, {  0,146 }, { 0,  0 } },  /* 0x52 keypad 0 Ins    */
    { {  0, 83 }, { 46,  0 }, {  0,147 }, { 0,  0 } },  /* 0x53 keypad . Del    */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x54                 */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x55                 */
    { {  0,  0 }, {  0,  0 }, {  0,  0 }, { 0,  0 } },  /* 0x56                 */
    { {224,133 }, {224,135 }, {224,137 }, {224,139 } }, /* 0x57 F11             */
    { {224,134 }, {224,136 }, {224,138 }, {224,140 } }, /* 0x58 F12             */
};

#define CONIO_ENHANCED_KEY_COUNT (sizeof(kEnhancedKeys) / sizeof(kEnhancedKeys[0]))
#define CONIO_NORMAL_KEY_COUNT   (sizeof(kNormalKeys) / sizeof(kNormalKeys[0]))

/*============================================================================
 * State, as Windows XP's msvcrt keeps it.
 *==========================================================================*/
static HANDLE g_consoleInput  = CONIO_HANDLE_NOT_OPENED;      /* _coninpfh  */
static HANDLE g_consoleOutput = CONIO_HANDLE_NOT_OPENED;      /* _confh     */
static unsigned short g_pushedBackCharacter = CONIO_WEOF;     /* wchbuf     */
static LONG g_putwchUse = CONIO_USE_UNKNOWN;                  /* 77C5F338   */
static LONG g_getwchUse = CONIO_USE_UNKNOWN;                  /* 77C5F344   */
static LONG g_cgetwsUse = CONIO_USE_UNKNOWN;                  /* 77C5F334   */
/* _cgetws on a narrow (Windows 9x) console: the line read by ReadConsoleA,
   and what is left of it for the next call (77C61810, 77C61854, 77C61858). */
static unsigned char g_narrowLine[CONIO_NARROW_LINE_BYTES + 4];  /* 0x44, as XP lays it out */
static LONG g_narrowLineHasLeftover = 0;
static LONG g_narrowLineWasFull = 0;

/* strlen of the narrow line buffer */
static DWORD ConioNarrowLineLength(void)
{
    DWORD length = 0;
    while (g_narrowLine[length] != 0) length++;
    return length;
}

static void ConioLock(void)   { _lock(CONIO_LOCK_WINDOWS_2000); }
static void ConioUnlock(void) { _unlock(CONIO_LOCK_WINDOWS_2000); }

/* __initconin / __initconout: open the console's input and output. */
static void ConioOpenInput(void)
{
    static const char kConsoleInputName[] = { 'C','O','N','I','N','$', 0 };
    g_consoleInput = CreateFileA(kConsoleInputName, CONIO_GENERIC_READ | CONIO_GENERIC_WRITE,
                                 CONIO_FILE_SHARE_READ_WRITE, NULL, CONIO_OPEN_EXISTING, 0, NULL);
}

static void ConioOpenOutput(void)
{
    static const char kConsoleOutputName[] = { 'C','O','N','O','U','T','$', 0 };
    g_consoleOutput = CreateFileA(kConsoleOutputName, CONIO_GENERIC_WRITE,
                                  CONIO_FILE_SHARE_READ_WRITE, NULL, CONIO_OPEN_EXISTING, 0, NULL);
}

/*============================================================================
 * Output.
 *==========================================================================*/

/* _putwch_lk (77C2D29D): WriteConsoleW; on a narrow console the character in
   the console's output code page, byte by byte through _putch. */
static unsigned short ConioPutwchUnlocked(unsigned short character)
{
    if (g_putwchUse != CONIO_USE_NARROW) {
        DWORD written;
        if (g_consoleOutput == CONIO_HANDLE_NOT_OPENED) ConioOpenOutput();
        if (g_consoleOutput == CONIO_HANDLE_INVALID) return CONIO_WEOF;
        if (WriteConsoleW(g_consoleOutput, &character, 1, &written, NULL)) {
            g_putwchUse = CONIO_USE_WIDE;
            return character;
        }
        if (g_putwchUse != CONIO_USE_UNKNOWN || GetLastError() != CONIO_ERROR_CALL_NOT_IMPLEMENTED)
            return CONIO_WEOF;
        g_putwchUse = CONIO_USE_NARROW;
    }
    {
        char multibyte[CONIO_MBCS_CHARACTER_BYTES];
        int length = WideCharToMultiByte(GetConsoleOutputCP(), 0, (LPCWSTR)&character, 1,
                                         multibyte, CONIO_MBCS_CHARACTER_BYTES, NULL, NULL);
        int index;
        for (index = 0; index < length; index++)
            if (_putch(multibyte[index]) == CONIO_EOF) return CONIO_WEOF;
    }
    return character;
}

/* _putwch (77C2D3CA). */
unsigned short __cdecl ExMsvcrt_putwch(unsigned short character)
{
    unsigned short result;
    ConioLock();
    result = ConioPutwchUnlocked(character);
    ConioUnlock();
    return result;
}

/* _cputws (77C2D35D): every character, 0; -1 at the first that fails. */
int __cdecl ExMsvcrt_cputws(const WCHAR *string)
{
    SIZE_T remaining = wcslen(string);
    int result = 0;
    ConioLock();
    while (remaining-- != 0) {
        if (ConioPutwchUnlocked(*string++) == CONIO_WEOF) { result = -1; break; }
    }
    ConioUnlock();
    return result;
}

/* _cwprintf (77C3DB3B): Windows XP formats with the C runtime's wide printf
   engine and writes each character with _putwch_lk, stopping at the first
   that cannot be written (the answer is then -1); no lock is taken. Here
   Windows 2000's own engine formats into a buffer that doubles until the
   text fits, and the text is written the same way. */
#define CWPRINTF_FIRST_CAPACITY 256u            /* characters                  */
#define CWPRINTF_LIMIT          0x3FFFFFFFu     /* the largest buffer tried    */

int __cdecl ExMsvcrt_cwprintf(const WCHAR *format, ...)
{
    char *arguments = (char *)&format + sizeof(format);   /* x86 va_start     */
    WCHAR firstBuffer[CWPRINTF_FIRST_CAPACITY];
    WCHAR *buffer = firstBuffer;
    SIZE_T capacity = CWPRINTF_FIRST_CAPACITY;
    int length, index, written;

    for (;;) {
        length = _vsnwprintf(buffer, capacity, format, arguments);
        if (length >= 0 && (SIZE_T)length < capacity) break;          /* it fit  */
        if (buffer != firstBuffer) free(buffer);
        if (capacity > CWPRINTF_LIMIT / 2) return -1;                 /* no room */
        capacity *= 2;
        buffer = (WCHAR *)malloc(capacity * sizeof(WCHAR));
        if (buffer == NULL) return -1;
    }
    for (index = 0, written = 0; index < length; index++, written++) {
        if (ConioPutwchUnlocked(buffer[index]) == CONIO_WEOF) { written = -1; break; }
    }
    if (buffer != firstBuffer) free(buffer);
    return written;
}

/*============================================================================
 * Input.
 *==========================================================================*/

/* _getextendedkeycode (77C2E78E): the code pair of a key without a character,
   or NULL for a key event that is not one (a shift key, say). Scan codes past
   the table's last key (F12) are not keys of the table: Windows XP reads past
   its table there; they are answered "not a key". */
static const CONIO_CHAR_PAIR *ConioExtendedKeyCode(const CONIO_KEY_EVENT_RECORD *keyEvent)
{
    DWORD controlKeyState = keyEvent->controlKeyState;
    const CONIO_CHAR_PAIR *pair = NULL;
    SIZE_T index;

    if (controlKeyState & CONIO_ENHANCED_KEY) {
        for (index = 0; index < CONIO_ENHANCED_KEY_COUNT; index++) {
            if (kEnhancedKeys[index].scanCode == keyEvent->virtualScanCode) {
                if (controlKeyState & CONIO_ALT_PRESSED)        pair = &kEnhancedKeys[index].altChars;
                else if (controlKeyState & CONIO_CTRL_PRESSED)  pair = &kEnhancedKeys[index].ctrlChars;
                else if (controlKeyState & CONIO_SHIFT_PRESSED) pair = &kEnhancedKeys[index].shiftChars;
                else                                            pair = &kEnhancedKeys[index].regularChars;
                break;
            }
        }
        return pair;
    }
    if (keyEvent->virtualScanCode >= CONIO_NORMAL_KEY_COUNT) return NULL;
    if (controlKeyState & CONIO_ALT_PRESSED)        pair = &kNormalKeys[keyEvent->virtualScanCode].altChars;
    else if (controlKeyState & CONIO_CTRL_PRESSED)  pair = &kNormalKeys[keyEvent->virtualScanCode].ctrlChars;
    else if (controlKeyState & CONIO_SHIFT_PRESSED) pair = &kNormalKeys[keyEvent->virtualScanCode].shiftChars;
    else                                            pair = &kNormalKeys[keyEvent->virtualScanCode].regularChars;
    if ((pair->leadChar != 0 && pair->leadChar != 224) || pair->secondChar == 0)
        pair = NULL;
    return pair;
}

/* _getwch_lk (77C2EB0A): the pushed-back character, else the next key press
   read in raw mode. */
static unsigned short ConioGetwchUnlocked(void)
{
    CONIO_INPUT_RECORD record;
    DWORD eventsRead, oldMode;
    unsigned short character = 0;

    if (g_pushedBackCharacter != CONIO_WEOF) {
        character = g_pushedBackCharacter;
        g_pushedBackCharacter = CONIO_WEOF;
        return character;
    }
    if (g_consoleInput == CONIO_HANDLE_INVALID) return CONIO_WEOF;
    if (g_consoleInput == CONIO_HANDLE_NOT_OPENED) ConioOpenInput();

    GetConsoleMode(g_consoleInput, &oldMode);
    SetConsoleMode(g_consoleInput, 0);                 /* raw: no echo, no lines */
    for (;;) {
        if (g_getwchUse != CONIO_USE_NARROW) {
            if (ReadConsoleInputW(g_consoleInput, &record, 1, &eventsRead)) {
                g_getwchUse = CONIO_USE_WIDE;
            } else if (g_getwchUse == CONIO_USE_UNKNOWN &&
                       GetLastError() == CONIO_ERROR_CALL_NOT_IMPLEMENTED) {
                g_getwchUse = CONIO_USE_NARROW;
            } else {
                character = CONIO_WEOF;
                break;
            }
            if (eventsRead == 0) { character = CONIO_WEOF; break; }
        }
        if (g_getwchUse == CONIO_USE_NARROW) {
            if (!ReadConsoleInputA(g_consoleInput, &record, 1, &eventsRead) || eventsRead == 0) {
                character = CONIO_WEOF;
                break;
            }
        }
        if (record.eventType != CONIO_KEY_EVENT || !record.keyEvent.keyDown) continue;

        if (g_getwchUse != CONIO_USE_NARROW) {
            character = record.keyEvent.character;
            if (character != 0) break;
        } else {
            char narrowCharacter = (char)(record.keyEvent.character & 0xFF);
            if (narrowCharacter != 0) {
                WCHAR converted = 0;
                MultiByteToWideChar(GetConsoleCP(), 0, &narrowCharacter, 1, &converted, 1);
                character = converted;
                break;
            }
        }
        {
            const CONIO_CHAR_PAIR *pair = ConioExtendedKeyCode(&record.keyEvent);
            if (pair == NULL) continue;
            character = pair->leadChar;
            g_pushedBackCharacter = pair->secondChar;
            break;
        }
    }
    SetConsoleMode(g_consoleInput, oldMode);
    return character;
}

/* _getwche_lk (77C2EC7F): a pushed-back character as it is (no echo), else a
   key press, echoed. Also the console scanf's reader (exmsvcrt_input.c). */
unsigned short ExMsvcrtGetwcheUnlocked(void)
{
    unsigned short character;
    if (g_pushedBackCharacter != CONIO_WEOF) {
        character = g_pushedBackCharacter;
        g_pushedBackCharacter = CONIO_WEOF;
        return character;
    }
    character = ConioGetwchUnlocked();
    if (character == CONIO_WEOF) return CONIO_WEOF;
    if (ConioPutwchUnlocked(character) == CONIO_WEOF) return CONIO_WEOF;
    return character;
}

/* _ungetwch_lk (77C2ECC5): one character back -- its low byte, as Windows
   XP's keeps it; WEOF or a second push-back are refused with WEOF. */
unsigned short ExMsvcrtUngetwchUnlocked(unsigned short character)
{
    if (character == CONIO_WEOF || g_pushedBackCharacter != CONIO_WEOF) return CONIO_WEOF;
    g_pushedBackCharacter = (unsigned short)(character & 0xFF);
    return g_pushedBackCharacter;
}

/* _getwch / _getwche / _ungetwch: the workers under the console lock. */
unsigned short __cdecl ExMsvcrt_getwch(void)
{
    unsigned short character;
    ConioLock();
    character = ConioGetwchUnlocked();
    ConioUnlock();
    return character;
}

unsigned short __cdecl ExMsvcrt_getwche(void)
{
    unsigned short character;
    ConioLock();
    character = ExMsvcrtGetwcheUnlocked();
    ConioUnlock();
    return character;
}

unsigned short __cdecl ExMsvcrt_ungetwch(unsigned short character)
{
    unsigned short result;
    ConioLock();
    result = ExMsvcrtUngetwchUnlocked(character);
    ConioUnlock();
    return result;
}

/*----------------------------------------------------------------------------
 * _cgetws (77C2CB91): read a line. buffer[0] is the most characters to read,
 * buffer[1] receives how many were read, the text starts at buffer[2] and is
 * NUL-terminated; the answer is &buffer[2], or NULL when the console cannot
 * be read. The console reads with ENABLE_PROCESSED | LINE | ECHO_INPUT; the
 * line's CR (and LF) are not part of the text.
 *--------------------------------------------------------------------------*/

/* The narrow (Windows 9x) console, Windows XP's code from 77C2CCA2: the line
   is read with ReadConsoleA into a 64-byte buffer and converted with the
   console's input code page a (DBCS) character at a time, until the caller's
   buffer is full; what is left of the line is kept for the next call (and
   a line that filled the buffer is followed by reading on). */
static WCHAR *ConioCgetwsNarrow(WCHAR *buffer, WCHAR *result)
{
    const UINT consoleCodePage = GetConsoleCP();
    DWORD charactersRead = 0, byteIndex;

    for (;;) {
        if (!g_narrowLineHasLeftover) {
            DWORD bytesRead = 0;
            if (!ReadConsoleA(g_consoleInput, g_narrowLine, CONIO_NARROW_LINE_BYTES, &bytesRead, NULL))
                result = NULL;
            if (result != NULL) {
                /* The line's end: "\r\n" (Windows XP looks two bytes back
                   without checking that two were read; fewer never end so). */
                if (bytesRead >= 2 && g_narrowLine[bytesRead - 2] == '\r') {
                    g_narrowLine[bytesRead - 2] = 0;
                } else if (bytesRead == CONIO_NARROW_LINE_BYTES + 1) {
                    if (g_narrowLine[CONIO_NARROW_LINE_BYTES] == '\r') g_narrowLine[CONIO_NARROW_LINE_BYTES] = 0;
                    else g_narrowLine[bytesRead] = 0;
                } else if (bytesRead == 1 && buffer[0] == '\n') {
                    /* Windows XP compares the caller's count word with LF here */
                    g_narrowLine[0] = 0;
                } else {
                    g_narrowLine[bytesRead] = 0;
                }
            }
        }
        for (byteIndex = 0;
             g_narrowLine[byteIndex] != 0 && byteIndex < CONIO_NARROW_LINE_BYTES && charactersRead < buffer[0]; ) {
            int characterBytes = IsDBCSLeadByteEx(GetConsoleCP(), g_narrowLine[byteIndex]) ? 2 : 1;
            int converted = MultiByteToWideChar(consoleCodePage, CONIO_MB_PRECOMPOSED | CONIO_MB_USEGLYPHCHARS,
                                                (LPCSTR)&g_narrowLine[byteIndex], characterBytes,
                                                &buffer[2 + charactersRead], (int)(buffer[0] - charactersRead));
            if (converted != 0) charactersRead += (DWORD)converted;
            byteIndex += (DWORD)characterBytes;
        }
        if (g_narrowLineHasLeftover && byteIndex == ConioNarrowLineLength()) {
            LONG wasFull = g_narrowLineWasFull;
            g_narrowLineHasLeftover = 0;
            if (!wasFull) break;
            g_narrowLineWasFull = 0;            /* the line went on: read more */
        } else if (byteIndex < CONIO_NARROW_LINE_BYTES) {
            break;
        }
        if (charactersRead >= buffer[0]) break;
    }
    if (byteIndex < ConioNarrowLineLength()) {
        g_narrowLineHasLeftover = 1;
        if (ConioNarrowLineLength() == CONIO_NARROW_LINE_BYTES) g_narrowLineWasFull = 1;
        __builtin_memmove(g_narrowLine, &g_narrowLine[byteIndex], CONIO_NARROW_LINE_BYTES + 1 - byteIndex);
    }
    buffer[2 + charactersRead] = 0;
    buffer[1] = (WCHAR)charactersRead;
    return result;
}

WCHAR * __cdecl ExMsvcrt_cgetws(WCHAR *buffer)
{
    WCHAR *result;
    DWORD oldMode, charactersRead;

    ConioLock();
    buffer[1] = 0;
    result = &buffer[2];
    if (g_consoleInput == CONIO_HANDLE_NOT_OPENED) ConioOpenInput();
    if (g_consoleInput == CONIO_HANDLE_INVALID) {
        ConioUnlock();
        return NULL;
    }
    GetConsoleMode(g_consoleInput, &oldMode);
    SetConsoleMode(g_consoleInput, CONIO_MODE_LINE_ECHO_PROCESSED);

    if (g_cgetwsUse != CONIO_USE_NARROW) {
        if (!ReadConsoleW(g_consoleInput, &buffer[2], buffer[0], &charactersRead, NULL)) {
            result = NULL;
            if (g_cgetwsUse == CONIO_USE_UNKNOWN && GetLastError() == CONIO_ERROR_CALL_NOT_IMPLEMENTED)
                g_cgetwsUse = CONIO_USE_NARROW;
        } else {
            g_cgetwsUse = CONIO_USE_WIDE;
            /* buffer[n] is the text's character n - 2 */
            if (buffer[charactersRead] == '\r') {                   /* "...\r\n"   */
                buffer[1] = (WCHAR)(charactersRead - 2);
                buffer[charactersRead] = 0;
            } else if (charactersRead == buffer[0] && buffer[charactersRead + 1] == '\r') {
                buffer[1] = (WCHAR)(charactersRead - 1);            /* full: "...\r" */
                buffer[charactersRead + 1] = 0;
            } else if (charactersRead == 1 && buffer[2] == '\n') {  /* a lone LF   */
                buffer[2] = 0;
                buffer[1] = 0;
            } else {
                buffer[1] = (WCHAR)charactersRead;
                buffer[2 + charactersRead] = 0;
            }
        }
    }
    if (g_cgetwsUse == CONIO_USE_NARROW)
        result = ConioCgetwsNarrow(buffer, result);

    SetConsoleMode(g_consoleInput, oldMode);
    ConioUnlock();
    return result;
}

/*============================================================================
 * Module lifetime (DllEntry, exmsvcrt.c): the console handles are closed when
 * the module is unloaded by FreeLibrary, as Windows XP's msvcrt closes its
 * own at its termination (_termcon).
 *==========================================================================*/
void ExMsvcrtConioProcessDetach(void)
{
    if (g_consoleInput != CONIO_HANDLE_NOT_OPENED && g_consoleInput != CONIO_HANDLE_INVALID)
        CloseHandle(g_consoleInput);
    if (g_consoleOutput != CONIO_HANDLE_NOT_OPENED && g_consoleOutput != CONIO_HANDLE_INVALID)
        CloseHandle(g_consoleOutput);
    g_consoleInput = g_consoleOutput = CONIO_HANDLE_NOT_OPENED;
}
