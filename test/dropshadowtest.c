/*===========================================================================
  dropshadowtest.c -- DROPSHAD.EXE: on-target test of Windows XP's window
                      class style CS_DROPSHADOW and the drop shadow Windows XP
                      draws for it, on Windows 2000 + ExWrapper (the augmented
                      user32.dll -> ExUser, modules/exuser/exuser_dropshadow.c)
                      and on Windows XP SP3 (its own user32 and win32k). Both
                      must give the same answers.

  Google Chrome 49 registers the class of its menus with the style; Windows
  2000's user32 refused it and Chrome stopped when its main menu opened. One
  "DROPSHADOW: PASS|FAIL <check> ..." line per check (console and COM1),
  "DROPSHADOW: INFO ..." lines that only record, and
  "DROPSHADOW: RESULT pass=<n> fail=<m>" at the end (the exit code is the
  number of failures).

  The class style:
    register-ex-w / register-ex-a / register-w / register-a
                          RegisterClassExW / ExA / W / A with CS_DROPSHADOW |
                          CS_DBLCLKS: a class, whose GetClassInfoExW / ExA /
                          W / A style has both bits;
    style-refused         a style with a bit outside Windows XP's set
                          (0x00040000): no class, ERROR_INVALID_PARAMETER;
    class-long            GetClassLongW / GetClassLongA (GCL_STYLE) of a window
                          of the class report the bit;
    set-class-long        SetClassLongW (GCL_STYLE) without the bit returns the
                          style with it and the class loses it;
                          SetClassLongA with it returns the style without it
                          and the class has it again;
    reregister            UnregisterClassW, then RegisterClassExW of the same
                          name without the bit: GetClassInfoExW has no bit.

  The shadow -- with the drop shadow and the UI effects turned on for the
  test (SPI_SETDROPSHADOW / SPI_SETUIEFFECTS, not saved, put back at the end),
  over a white window, on a display of more than 256 colours. The white
  window, the pop-up and the window that covers it in shadow-zorder are
  topmost windows: the test reads the screen, and a window the run that
  started it left on the screen (its console, say) must not lie over them.
  Windows XP gives a topmost pop-up's shadow the same band (shadow-topmost):
    shadow-show           a pop-up of the class shown: just below it in the Z
                          order, a visible "SysShadow" window of the same
                          thread, extended styles WS_EX_LAYERED |
                          WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW, the pop-up's
                          rectangle plus 5 pixels right and down;
    shadow-pixels         on the screen (BitBlt with CAPTUREBLT): the 5 columns
                          right of the pop-up and the 5 rows below it go from
                          Windows XP's darkest gray (0x8E) to the lightest
                          (0xFC) over the white window; white beyond, and above
                          the shadow's top corner;
    shadow-click-through  WindowFromPoint in the shadow finds the white window
                          (when not, the class of the window found is shown);
    shadow-move           SetWindowPos moving the pop-up moves the shadow;
    shadow-resize         ... and resizing it resizes the shadow;
    shadow-zorder         another window put on top, then the pop-up brought
                          back over it: the shadow is just below the pop-up;
    shadow-hide           ShowWindow(SW_HIDE): the shadow window is destroyed;
    shadow-destroy        shown again (a new shadow), then DestroyWindow: the
                          shadow window is destroyed;
    shadow-topmost        a topmost pop-up's shadow is topmost, just below it;
    shadow-rtl            a right-to-left pop-up (WS_EX_LAYOUTRTL): the shadow
                          is 5 pixels to its left and 5 below;
    shadow-small          an 8 x 8 pop-up: a 13 x 13 shadow;
    shadow-region         a pop-up with an elliptic window region: a shadow;
    shadow-child-none     a child window of the class: no visible shadow;
    shadow-plain-none     a pop-up of a class without the style: no shadow;
    shadow-off            the drop shadow turned off: no shadow.
  On a display that cannot blend (a palette display, 256 colours or fewer)
  Windows XP's win32k never adds the shadow (gbDisableAlpha), and neither
  does ExUser; there the shadow checks above are replaced by
    shadow-palette-none   a pop-up of the class shown: no shadow window.
===========================================================================*/
#include "excore.h"

typedef HANDLE HWND;
typedef HANDLE HMENU;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HBRUSH;
typedef HANDLE HDC;
typedef HANDLE HBITMAP;
typedef HANDLE HGDIOBJ;
typedef HANDLE HRGN;
typedef LONG   LRESULT;
typedef UINT   WPARAM;
typedef WORD   ATOM;
typedef LRESULT (CALLBACK *TEST_WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct _TEST_WNDCLASS {
    UINT         style;
    TEST_WNDPROC lpfnWndProc;
    int          cbClsExtra, cbWndExtra;
    HINSTANCE    hInstance;
    HICON        hIcon;
    HCURSOR      hCursor;
    HBRUSH       hbrBackground;
    LPCVOID      lpszMenuName, lpszClassName;
} TEST_WNDCLASS;

typedef struct _TEST_WNDCLASSEX {
    UINT         cbSize;
    UINT         style;
    TEST_WNDPROC lpfnWndProc;
    int          cbClsExtra, cbWndExtra;
    HINSTANCE    hInstance;
    HICON        hIcon;
    HCURSOR      hCursor;
    HBRUSH       hbrBackground;
    LPCVOID      lpszMenuName, lpszClassName;
    HICON        hIconSm;
} TEST_WNDCLASSEX;

typedef struct _TEST_RECT  { LONG left, top, right, bottom; } TEST_RECT;
typedef struct _TEST_POINT { LONG x, y; } TEST_POINT;
typedef struct _TEST_MSG {
    HWND       hwnd;
    UINT       message;
    WPARAM     wParam;
    LPARAM     lParam;
    DWORD      time;
    TEST_POINT pt;
} TEST_MSG;

typedef struct _TEST_BITMAPINFOHEADER {
    DWORD biSize;
    LONG  biWidth, biHeight;
    WORD  biPlanes, biBitCount;
    DWORD biCompression, biSizeImage;
    LONG  biXPelsPerMeter, biYPelsPerMeter;
    DWORD biClrUsed, biClrImportant;
} TEST_BITMAPINFOHEADER;

__declspec(dllimport) ATOM    WINAPI RegisterClassExW(const TEST_WNDCLASSEX *);
__declspec(dllimport) ATOM    WINAPI RegisterClassExA(const TEST_WNDCLASSEX *);
__declspec(dllimport) ATOM    WINAPI RegisterClassW(const TEST_WNDCLASS *);
__declspec(dllimport) ATOM    WINAPI RegisterClassA(const TEST_WNDCLASS *);
__declspec(dllimport) BOOL    WINAPI UnregisterClassW(LPCWSTR, HINSTANCE);
__declspec(dllimport) BOOL    WINAPI GetClassInfoExW(HINSTANCE, LPCWSTR, TEST_WNDCLASSEX *);
__declspec(dllimport) BOOL    WINAPI GetClassInfoExA(HINSTANCE, LPCSTR, TEST_WNDCLASSEX *);
__declspec(dllimport) BOOL    WINAPI GetClassInfoW(HINSTANCE, LPCWSTR, TEST_WNDCLASS *);
__declspec(dllimport) BOOL    WINAPI GetClassInfoA(HINSTANCE, LPCSTR, TEST_WNDCLASS *);
__declspec(dllimport) DWORD   WINAPI GetClassLongW(HWND, int);
__declspec(dllimport) DWORD   WINAPI GetClassLongA(HWND, int);
__declspec(dllimport) DWORD   WINAPI SetClassLongW(HWND, int, LONG);
__declspec(dllimport) DWORD   WINAPI SetClassLongA(HWND, int, LONG);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU,
                                                     HINSTANCE, LPVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) BOOL    WINAPI ShowWindow(HWND, int);
__declspec(dllimport) BOOL    WINAPI UpdateWindow(HWND);
__declspec(dllimport) BOOL    WINAPI SetWindowPos(HWND, HWND, int, int, int, int, UINT);
__declspec(dllimport) HWND    WINAPI GetWindow(HWND, UINT);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, LPWSTR, int);
__declspec(dllimport) BOOL    WINAPI GetWindowRect(HWND, TEST_RECT *);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND, int);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HWND);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND, LPDWORD);
__declspec(dllimport) HWND    WINAPI WindowFromPoint(TEST_POINT);
__declspec(dllimport) BOOL    WINAPI SystemParametersInfoW(UINT, UINT, PVOID, UINT);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(TEST_MSG *, HWND, UINT, UINT, UINT);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const TEST_MSG *);
__declspec(dllimport) HDC     WINAPI GetDC(HWND);
__declspec(dllimport) int     WINAPI ReleaseDC(HWND, HDC);
__declspec(dllimport) int     WINAPI SetWindowRgn(HWND, HRGN, BOOL);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) HBRUSH  WINAPI CreateSolidBrush(DWORD);
__declspec(dllimport) HDC     WINAPI CreateCompatibleDC(HDC);
__declspec(dllimport) HBITMAP WINAPI CreateDIBSection(HDC, const TEST_BITMAPINFOHEADER *, UINT, PVOID *, HANDLE, DWORD);
__declspec(dllimport) HGDIOBJ WINAPI SelectObject(HDC, HGDIOBJ);
__declspec(dllimport) BOOL    WINAPI BitBlt(HDC, int, int, int, int, HDC, int, int, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HDC);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HGDIOBJ);
__declspec(dllimport) HRGN    WINAPI CreateEllipticRgn(int, int, int, int);
__declspec(dllimport) int     WINAPI GetDeviceCaps(HDC, int);
__declspec(dllimport) BOOL    WINAPI GdiFlush(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);

#define CS_DBLCLKS_             0x00000008UL
#define CS_DROPSHADOW_          0x00020000UL
#define CS_OUTSIDE_XP_SET       0x00040000UL      /* a class style neither system accepts */
#define GCL_STYLE_              (-26)
#define GWL_EXSTYLE_            (-20)
#define WS_POPUP_               0x80000000UL
#define WS_CHILD_               0x40000000UL
#define WS_VISIBLE_             0x10000000UL
#define WS_EX_TOPMOST_          0x00000008UL
#define WS_EX_TRANSPARENT_      0x00000020UL
#define WS_EX_TOOLWINDOW_       0x00000080UL
#define WS_EX_LAYERED_          0x00080000UL
#define WS_EX_LAYOUTRTL_        0x00400000UL
#define SW_HIDE_                0
#define SW_SHOWNA_              8
#define SWP_NOSIZE_             0x0001
#define SWP_NOMOVE_             0x0002
#define SWP_NOZORDER_           0x0004
#define SWP_NOACTIVATE_         0x0010
#define SWP_SHOWWINDOW_         0x0040
#define HWND_TOP_               ((HWND)0)
#define GW_HWNDNEXT_            2
#define PM_REMOVE_              0x0001
#define SPI_GETDROPSHADOW_      0x1024
#define SPI_SETDROPSHADOW_      0x1025
#define SPI_GETUIEFFECTS_       0x103E
#define SPI_SETUIEFFECTS_       0x103F
#define BITSPIXEL_              12
#define RASTERCAPS_             38
#define NUMCOLORS_              24
#define RC_PALETTE_             0x0100
#define SRCCOPY_                0x00CC0020UL
#define CAPTUREBLT_             0x40000000UL
#define ERROR_INVALID_PARAMETER_ 87UL

/* The test's layout on the screen: the white window behind everything, the
   pop-up at a known place inside it. */
#define BACKGROUND_LEFT         40
#define BACKGROUND_TOP          40
#define BACKGROUND_WIDTH        560
#define BACKGROUND_HEIGHT       440
#define POPUP_LEFT              100
#define POPUP_TOP               100
#define POPUP_WIDTH             200
#define POPUP_HEIGHT            120
#define SHADOW_DEPTH            5

/* Windows XP's gray levels over white, darkest (next to the window) first,
   and how far a pixel may be from one: a 16-bit display rounds each channel
   to 5 or 6 bits. */
static const BYTE kShadowOverWhite[SHADOW_DEPTH] = { 0x8E, 0xAB, 0xD4, 0xF1, 0xFC };
#define PIXEL_TOLERANCE         10

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held.
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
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

static void EmitDecimal(LONG value)
{
    char text[13];
    int position = 12;
    DWORD magnitude = value < 0 ? (DWORD)-value : (DWORD)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Emit(text + position);
}

static void EmitNamed(const char *name, LONG value)     { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

static void EmitRect(const char *name, const TEST_RECT *rect)
{
    Emit(" "); Emit(name); Emit("=(");
    EmitDecimal(rect->left); Emit(","); EmitDecimal(rect->top); Emit(")-(");
    EmitDecimal(rect->right); Emit(","); EmitDecimal(rect->bottom); Emit(")");
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "DROPSHADOW: PASS " : "DROPSHADOW: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void ZeroBytes(void *memory, DWORD size)
{
    BYTE *bytes = (BYTE *)memory;
    while (size-- != 0) *bytes++ = 0;
}

/*---------------------------------------------------------------------------
  Windows, classes, messages.
---------------------------------------------------------------------------*/
static LRESULT CALLBACK TestWindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    return DefWindowProcW(window, message, wParam, lParam);
}

static HINSTANCE ThisModule(void) { return (HINSTANCE)GetModuleHandleW(NULL); }

static void FillClassEx(TEST_WNDCLASSEX *windowClass, LPCVOID name, UINT style, HBRUSH background)
{
    ZeroBytes(windowClass, sizeof(*windowClass));
    windowClass->cbSize = sizeof(*windowClass);
    windowClass->style = style;
    windowClass->lpfnWndProc = TestWindowProcedure;
    windowClass->hInstance = ThisModule();
    windowClass->hbrBackground = background;
    windowClass->lpszClassName = name;
}

static void FillClass(TEST_WNDCLASS *windowClass, LPCVOID name, UINT style)
{
    ZeroBytes(windowClass, sizeof(*windowClass));
    windowClass->style = style;
    windowClass->lpfnWndProc = TestWindowProcedure;
    windowClass->hInstance = ThisModule();
    windowClass->lpszClassName = name;
}

/* Let the windows of this thread paint and the screen settle. */
static void PumpMessages(DWORD milliseconds)
{
    DWORD start = GetTickCount();
    TEST_MSG message;
    do {
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) DispatchMessageW(&message);
        Sleep(10);
    } while (GetTickCount() - start < milliseconds);
}

static BOOL IsShadowWindow(HWND window)
{
    static const WCHAR shadowClass[] = { 'S','y','s','S','h','a','d','o','w', 0 };
    WCHAR name[32];
    int length = GetClassNameW(window, name, 32), i;
    if (length != 9) return FALSE;
    for (i = 0; i <= 9; i++) if (name[i] != shadowClass[i]) return FALSE;
    return TRUE;
}

/* " class=<name>" of a window, for a verdict that found another window than
   the one it expected. */
static void EmitWindowClass(HWND window)
{
    WCHAR name[64];
    char text[64];
    int length = window != NULL ? GetClassNameW(window, name, 64) : 0, i;
    for (i = 0; i < length && i < 63; i++) text[i] = name[i] < 0x80 ? (char)name[i] : '?';
    text[i] = 0;
    Emit(" class=");
    Emit(length > 0 ? text : "(none)");
}

/* The window just below `window` in the Z order, when it is a shadow window. */
static HWND ShadowBelow(HWND window)
{
    HWND next = GetWindow(window, GW_HWNDNEXT_);
    return next != NULL && IsShadowWindow(next) ? next : NULL;
}

static BOOL RectEquals(const TEST_RECT *rect, LONG left, LONG top, LONG right, LONG bottom)
{
    return rect->left == left && rect->top == top && rect->right == right && rect->bottom == bottom;
}

/*---------------------------------------------------------------------------
  The class style.
---------------------------------------------------------------------------*/
static const WCHAR kShadowClassW[]  = { 'D','r','o','p','S','h','a','d','o','w','W', 0 };
static const char  kShadowClassA[]  = "DropShadowA";
static const WCHAR kShadowClass2W[] = { 'D','r','o','p','S','h','a','d','o','w','2','W', 0 };
static const char  kShadowClass2A[] = "DropShadow2A";
static const WCHAR kRefusedClass[]  = { 'D','r','o','p','R','e','f','u','s','e','d', 0 };
static const WCHAR kPlainClass[]    = { 'D','r','o','p','P','l','a','i','n', 0 };
static const WCHAR kWhiteClass[]    = { 'D','r','o','p','W','h','i','t','e', 0 };
static const WCHAR kReregClass[]    = { 'D','r','o','p','R','e','r','e','g', 0 };

static void CheckRegistration(HBRUSH popupBrush)
{
    TEST_WNDCLASSEX classEx, information;
    TEST_WNDCLASS windowClass, informationPlain;
    ATOM atom;
    DWORD error;

    FillClassEx(&classEx, kShadowClassW, CS_DROPSHADOW_ | CS_DBLCLKS_, popupBrush);
    atom = RegisterClassExW(&classEx);
    ZeroBytes(&information, sizeof(information));
    information.cbSize = sizeof(information);
    Verdict(atom != 0 && GetClassInfoExW(ThisModule(), kShadowClassW, &information) &&
            (information.style & (CS_DROPSHADOW_ | CS_DBLCLKS_)) == (CS_DROPSHADOW_ | CS_DBLCLKS_), "register-ex-w");
    EmitNamedHex("atom", atom); EmitNamedHex("style", information.style); Emit("\r\n");

    FillClassEx(&classEx, kShadowClassA, CS_DROPSHADOW_ | CS_DBLCLKS_, popupBrush);
    atom = RegisterClassExA(&classEx);
    ZeroBytes(&information, sizeof(information));
    information.cbSize = sizeof(information);
    Verdict(atom != 0 && GetClassInfoExA(ThisModule(), kShadowClassA, &information) &&
            (information.style & (CS_DROPSHADOW_ | CS_DBLCLKS_)) == (CS_DROPSHADOW_ | CS_DBLCLKS_), "register-ex-a");
    EmitNamedHex("atom", atom); EmitNamedHex("style", information.style); Emit("\r\n");

    FillClass(&windowClass, kShadowClass2W, CS_DROPSHADOW_ | CS_DBLCLKS_);
    atom = RegisterClassW(&windowClass);
    ZeroBytes(&informationPlain, sizeof(informationPlain));
    Verdict(atom != 0 && GetClassInfoW(ThisModule(), kShadowClass2W, &informationPlain) &&
            (informationPlain.style & (CS_DROPSHADOW_ | CS_DBLCLKS_)) == (CS_DROPSHADOW_ | CS_DBLCLKS_), "register-w");
    EmitNamedHex("atom", atom); EmitNamedHex("style", informationPlain.style); Emit("\r\n");

    FillClass(&windowClass, kShadowClass2A, CS_DROPSHADOW_ | CS_DBLCLKS_);
    atom = RegisterClassA(&windowClass);
    ZeroBytes(&informationPlain, sizeof(informationPlain));
    Verdict(atom != 0 && GetClassInfoA(ThisModule(), kShadowClass2A, &informationPlain) &&
            (informationPlain.style & (CS_DROPSHADOW_ | CS_DBLCLKS_)) == (CS_DROPSHADOW_ | CS_DBLCLKS_), "register-a");
    EmitNamedHex("atom", atom); EmitNamedHex("style", informationPlain.style); Emit("\r\n");

    FillClassEx(&classEx, kRefusedClass, CS_OUTSIDE_XP_SET, NULL);
    SetLastError(0);
    atom = RegisterClassExW(&classEx);
    error = GetLastError();
    Verdict(atom == 0 && error == ERROR_INVALID_PARAMETER_, "style-refused");
    EmitNamedHex("atom", atom); EmitNamed("error", (LONG)error); Emit("\r\n");
}

static void CheckClassLong(void)
{
    HWND window = CreateWindowExW(0, kShadowClassW, NULL, WS_POPUP_, 0, 0, 50, 50, NULL, NULL, ThisModule(), NULL);
    TEST_WNDCLASSEX information;
    DWORD styleW, styleA, previousOff, afterOff, previousOn, afterOn;
    BOOL infoAfterOff;

    styleW = GetClassLongW(window, GCL_STYLE_);
    styleA = GetClassLongA(window, GCL_STYLE_);
    Verdict(window != NULL && (styleW & CS_DROPSHADOW_) && (styleA & CS_DROPSHADOW_), "class-long");
    EmitNamedHex("styleW", styleW); EmitNamedHex("styleA", styleA); Emit("\r\n");

    previousOff = SetClassLongW(window, GCL_STYLE_, (LONG)(styleW & ~CS_DROPSHADOW_));
    afterOff = GetClassLongW(window, GCL_STYLE_);
    ZeroBytes(&information, sizeof(information));
    information.cbSize = sizeof(information);
    infoAfterOff = GetClassInfoExW(ThisModule(), kShadowClassW, &information) && !(information.style & CS_DROPSHADOW_);
    previousOn = SetClassLongA(window, GCL_STYLE_, (LONG)(styleW | CS_DROPSHADOW_));
    afterOn = GetClassLongW(window, GCL_STYLE_);
    Verdict(previousOff == styleW && !(afterOff & CS_DROPSHADOW_) && infoAfterOff &&
            previousOn == (styleW & ~CS_DROPSHADOW_) && afterOn == styleW, "set-class-long");
    EmitNamedHex("previousOff", previousOff); EmitNamedHex("afterOff", afterOff);
    EmitNamedHex("previousOn", previousOn); EmitNamedHex("afterOn", afterOn); Emit("\r\n");
    DestroyWindow(window);
}

static void CheckReregistration(void)
{
    TEST_WNDCLASSEX classEx, information;
    BOOL first, unregistered, second, plain;
    FillClassEx(&classEx, kReregClass, CS_DROPSHADOW_, NULL);
    first = RegisterClassExW(&classEx) != 0;
    unregistered = UnregisterClassW(kReregClass, ThisModule());
    FillClassEx(&classEx, kReregClass, 0, NULL);
    second = RegisterClassExW(&classEx) != 0;
    ZeroBytes(&information, sizeof(information));
    information.cbSize = sizeof(information);
    plain = GetClassInfoExW(ThisModule(), kReregClass, &information) && !(information.style & CS_DROPSHADOW_);
    Verdict(first && unregistered && second && plain, "reregister");
    EmitNamed("first", first); EmitNamed("unregistered", unregistered); EmitNamed("second", second);
    EmitNamedHex("style", information.style); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  The shadow.
---------------------------------------------------------------------------*/

/* A screen capture (layered windows included: CAPTUREBLT) of one rectangle,
   kept as 32-bit pixels, top-down. */
typedef struct _SCREEN_CAPTURE {
    HDC     dc;
    HBITMAP bitmap;
    HGDIOBJ previous;
    DWORD  *bits;
    int     left, top, width, height;
} SCREEN_CAPTURE;

static BOOL CaptureScreen(SCREEN_CAPTURE *capture, int left, int top, int width, int height)
{
    TEST_BITMAPINFOHEADER header;
    HDC screen = GetDC(NULL);
    BOOL copied = FALSE;
    ZeroBytes(capture, sizeof(*capture));
    ZeroBytes(&header, sizeof(header));
    header.biSize = sizeof(header);
    header.biWidth = width;
    header.biHeight = -height;                     /* top-down */
    header.biPlanes = 1;
    header.biBitCount = 32;
    capture->dc = CreateCompatibleDC(screen);
    if (capture->dc != NULL)
        capture->bitmap = CreateDIBSection(capture->dc, &header, 0, (PVOID *)&capture->bits, NULL, 0);
    if (capture->bitmap != NULL) {
        capture->previous = SelectObject(capture->dc, capture->bitmap);
        copied = BitBlt(capture->dc, 0, 0, width, height, screen, left, top, SRCCOPY_ | CAPTUREBLT_);
        GdiFlush();
    }
    capture->left = left;
    capture->top = top;
    capture->width = width;
    capture->height = height;
    ReleaseDC(NULL, screen);
    return copied;
}

static void ReleaseCapture_(SCREEN_CAPTURE *capture)
{
    if (capture->dc != NULL && capture->previous != NULL) SelectObject(capture->dc, capture->previous);
    if (capture->bitmap != NULL) DeleteObject(capture->bitmap);
    if (capture->dc != NULL) DeleteDC(capture->dc);
}

/* The gray level at screen point (x, y), or -1 when the pixel is not gray. */
static int GrayAt(const SCREEN_CAPTURE *capture, int x, int y)
{
    DWORD pixel = capture->bits[(y - capture->top) * capture->width + (x - capture->left)];
    int blue = (int)(pixel & 0xFF), green = (int)((pixel >> 8) & 0xFF), red = (int)((pixel >> 16) & 0xFF);
    int spread = red > green ? red - green : green - red;
    if ((blue > red ? blue - red : red - blue) > spread) spread = blue > red ? blue - red : red - blue;
    return spread <= PIXEL_TOLERANCE ? green : -1;
}

static BOOL Near(int value, int expected)
{
    return value >= 0 && (value > expected ? value - expected : expected - value) <= PIXEL_TOLERANCE;
}

static HWND CreatePopup(LPCWSTR className, DWORD exStyle, int left, int top, int width, int height, HWND parent,
                        DWORD style)
{
    return CreateWindowExW(exStyle, className, NULL, style, left, top, width, height, parent, NULL, ThisModule(),
                           NULL);
}

static BOOL ShowAndSettle(HWND window)
{
    ShowWindow(window, SW_SHOWNA_);
    UpdateWindow(window);
    PumpMessages(300);
    return IsWindowVisible(window);
}

static void CheckShadowPixels(HWND popup, HWND white)
{
    SCREEN_CAPTURE capture;
    TEST_RECT rect;
    int x, y, column, sideRow, bottomColumn, failures = 0;
    BOOL captured;
    GetWindowRect(popup, &rect);
    captured = CaptureScreen(&capture, rect.left, rect.top, rect.right - rect.left + 2 * SHADOW_DEPTH,
                             rect.bottom - rect.top + 2 * SHADOW_DEPTH);
    sideRow = rect.top + (rect.bottom - rect.top) / 2;            /* a row along the side */
    bottomColumn = rect.left + (rect.right - rect.left) / 2;      /* a column along the bottom */
    if (captured) {
        for (column = 0; column < SHADOW_DEPTH; column++) {
            x = rect.right + column;
            if (!Near(GrayAt(&capture, x, sideRow), kShadowOverWhite[column])) failures++;
            y = rect.bottom + column;
            if (!Near(GrayAt(&capture, bottomColumn, y), kShadowOverWhite[column])) failures++;
        }
        if (!Near(GrayAt(&capture, rect.right + SHADOW_DEPTH, sideRow), 0xFF)) failures++;     /* beyond */
        if (!Near(GrayAt(&capture, rect.right + 2, rect.top + 2), 0xFF)) failures++;         /* above the corner */
    }
    Verdict(captured && failures == 0, "shadow-pixels");
    EmitNamed("failures", failures);
    Emit(" side=");
    for (column = 0; captured && column <= SHADOW_DEPTH; column++) {
        EmitDecimal(GrayAt(&capture, rect.right + column, sideRow)); Emit(column < SHADOW_DEPTH ? "," : "");
    }
    Emit(" bottom=");
    for (column = 0; captured && column <= SHADOW_DEPTH; column++) {
        EmitDecimal(GrayAt(&capture, bottomColumn, rect.bottom + column)); Emit(column < SHADOW_DEPTH ? "," : "");
    }
    if (failures != 0) {
        /* what lies on the screen there, when it is not the white window */
        TEST_POINT point;
        HWND found;
        point.x = rect.right + 2;
        point.y = sideRow;
        found = WindowFromPoint(point);
        if (found != white) { EmitNamedHex("covered", (DWORD)(ULONG_PTR)found); EmitWindowClass(found); }
    }
    Emit("\r\n");
    ReleaseCapture_(&capture);
}

/* Windows XP's win32k adds no shadow when the display cannot blend: a
   palette display, or one whose driver reports a colour count (NUMCOLORS
   other than -1, which only displays of 256 colours or fewer do). */
static BOOL DisplayCanBlend(void)
{
    HDC screen = GetDC(NULL);
    BOOL canBlend = !(GetDeviceCaps(screen, RASTERCAPS_) & RC_PALETTE_) && GetDeviceCaps(screen, NUMCOLORS_) == -1;
    ReleaseDC(NULL, screen);
    return canBlend;
}

static void CheckNoShadowOnPaletteDisplay(void)
{
    HWND popup = CreatePopup(kShadowClassW, WS_EX_TOOLWINDOW_, POPUP_LEFT, POPUP_TOP, POPUP_WIDTH, POPUP_HEIGHT,
                             NULL, WS_POPUP_);
    BOOL shown = ShowAndSettle(popup);
    Verdict(shown && ShadowBelow(popup) == NULL, "shadow-palette-none");
    Emit("\r\n");
    DestroyWindow(popup);
    PumpMessages(100);
}

static void CheckShadow(HBRUSH popupBrush)
{
    TEST_RECT rect;
    TEST_POINT point;
    HWND white, popup, shadow, cover, other, child;
    DWORD exStyle;
    BOOL ok;

    /* topmost, so that no other window lies over what the screen checks read */
    white = CreatePopup(kWhiteClass, WS_EX_TOOLWINDOW_ | WS_EX_TOPMOST_, BACKGROUND_LEFT, BACKGROUND_TOP,
                        BACKGROUND_WIDTH, BACKGROUND_HEIGHT, NULL, WS_POPUP_);
    ShowAndSettle(white);

    /* shown */
    popup = CreatePopup(kShadowClassW, WS_EX_TOOLWINDOW_ | WS_EX_TOPMOST_, POPUP_LEFT, POPUP_TOP, POPUP_WIDTH,
                        POPUP_HEIGHT, NULL, WS_POPUP_);
    ShowAndSettle(popup);
    shadow = ShadowBelow(popup);
    ZeroBytes(&rect, sizeof(rect));
    exStyle = 0;
    if (shadow != NULL) { GetWindowRect(shadow, &rect); exStyle = (DWORD)GetWindowLongW(shadow, GWL_EXSTYLE_); }
    ok = shadow != NULL && IsWindowVisible(shadow) &&
         GetWindowThreadProcessId(shadow, NULL) == GetCurrentThreadId() &&
         (exStyle & (WS_EX_LAYERED_ | WS_EX_TRANSPARENT_ | WS_EX_TOOLWINDOW_)) ==
             (WS_EX_LAYERED_ | WS_EX_TRANSPARENT_ | WS_EX_TOOLWINDOW_) &&
         RectEquals(&rect, POPUP_LEFT, POPUP_TOP, POPUP_LEFT + POPUP_WIDTH + SHADOW_DEPTH,
                    POPUP_TOP + POPUP_HEIGHT + SHADOW_DEPTH);
    Verdict(ok, "shadow-show");
    EmitNamedHex("shadow", (DWORD)(ULONG_PTR)shadow); EmitNamedHex("exstyle", exStyle); EmitRect("rect", &rect);
    Emit("\r\n");

    CheckShadowPixels(popup, white);

    point.x = POPUP_LEFT + POPUP_WIDTH + 2;
    point.y = POPUP_TOP + POPUP_HEIGHT / 2;
    other = WindowFromPoint(point);
    Verdict(shadow != NULL && other == white, "shadow-click-through");
    EmitNamedHex("found", (DWORD)(ULONG_PTR)other); EmitNamedHex("white", (DWORD)(ULONG_PTR)white);
    if (other != white) EmitWindowClass(other);
    Emit("\r\n");

    /* moved */
    SetWindowPos(popup, NULL, POPUP_LEFT + 30, POPUP_TOP + 20, 0, 0, SWP_NOSIZE_ | SWP_NOZORDER_ | SWP_NOACTIVATE_);
    PumpMessages(150);
    ZeroBytes(&rect, sizeof(rect));
    if (IsWindow(shadow)) GetWindowRect(shadow, &rect);
    Verdict(ShadowBelow(popup) == shadow && RectEquals(&rect, POPUP_LEFT + 30, POPUP_TOP + 20,
            POPUP_LEFT + 30 + POPUP_WIDTH + SHADOW_DEPTH, POPUP_TOP + 20 + POPUP_HEIGHT + SHADOW_DEPTH), "shadow-move");
    EmitRect("rect", &rect); Emit("\r\n");

    /* resized */
    SetWindowPos(popup, NULL, 0, 0, POPUP_WIDTH + 50, POPUP_HEIGHT + 30, SWP_NOMOVE_ | SWP_NOZORDER_ | SWP_NOACTIVATE_);
    PumpMessages(150);
    ZeroBytes(&rect, sizeof(rect));
    if (IsWindow(shadow)) GetWindowRect(shadow, &rect);
    Verdict(ShadowBelow(popup) == shadow && RectEquals(&rect, POPUP_LEFT + 30, POPUP_TOP + 20,
            POPUP_LEFT + 30 + POPUP_WIDTH + 50 + SHADOW_DEPTH, POPUP_TOP + 20 + POPUP_HEIGHT + 30 + SHADOW_DEPTH),
            "shadow-resize");
    EmitRect("rect", &rect); Emit("\r\n");

    /* another window on top, then the pop-up brought back over it */
    cover = CreatePopup(kPlainClass, WS_EX_TOOLWINDOW_ | WS_EX_TOPMOST_, POPUP_LEFT + 60, POPUP_TOP + 60, 80, 80,
                        NULL, WS_POPUP_);
    ShowAndSettle(cover);
    SetWindowPos(popup, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_);
    PumpMessages(150);
    Verdict(ShadowBelow(popup) == shadow && GetWindow(shadow, GW_HWNDNEXT_) != NULL, "shadow-zorder");
    EmitNamedHex("below", (DWORD)(ULONG_PTR)GetWindow(popup, GW_HWNDNEXT_)); Emit("\r\n");
    DestroyWindow(cover);

    /* hidden */
    ShowWindow(popup, SW_HIDE_);
    PumpMessages(150);
    Verdict(shadow != NULL && !IsWindow(shadow), "shadow-hide");
    EmitNamed("shadowExists", IsWindow(shadow)); Emit("\r\n");

    /* shown again, then destroyed */
    ShowAndSettle(popup);
    shadow = ShadowBelow(popup);
    DestroyWindow(popup);
    PumpMessages(150);
    Verdict(shadow != NULL && !IsWindow(shadow), "shadow-destroy");
    EmitNamedHex("shadow", (DWORD)(ULONG_PTR)shadow); EmitNamed("shadowExists", IsWindow(shadow)); Emit("\r\n");

    /* topmost */
    popup = CreatePopup(kShadowClassW, WS_EX_TOOLWINDOW_ | WS_EX_TOPMOST_, POPUP_LEFT, POPUP_TOP, POPUP_WIDTH,
                        POPUP_HEIGHT, NULL, WS_POPUP_);
    ShowAndSettle(popup);
    shadow = ShadowBelow(popup);
    exStyle = shadow != NULL ? (DWORD)GetWindowLongW(shadow, GWL_EXSTYLE_) : 0;
    Verdict(shadow != NULL && (exStyle & WS_EX_TOPMOST_), "shadow-topmost");
    EmitNamedHex("exstyle", exStyle); Emit("\r\n");
    DestroyWindow(popup);

    /* right to left */
    popup = CreatePopup(kShadowClassW, WS_EX_TOOLWINDOW_ | WS_EX_LAYOUTRTL_, POPUP_LEFT, POPUP_TOP, POPUP_WIDTH,
                        POPUP_HEIGHT, NULL, WS_POPUP_);
    ShowAndSettle(popup);
    shadow = ShadowBelow(popup);
    ZeroBytes(&rect, sizeof(rect));
    if (shadow != NULL) GetWindowRect(shadow, &rect);
    Verdict(shadow != NULL && RectEquals(&rect, POPUP_LEFT - SHADOW_DEPTH, POPUP_TOP, POPUP_LEFT + POPUP_WIDTH,
                                         POPUP_TOP + POPUP_HEIGHT + SHADOW_DEPTH), "shadow-rtl");
    EmitRect("rect", &rect); Emit("\r\n");
    DestroyWindow(popup);

    /* small */
    popup = CreatePopup(kShadowClassW, WS_EX_TOOLWINDOW_, POPUP_LEFT, POPUP_TOP, 8, 8, NULL, WS_POPUP_);
    ShowAndSettle(popup);
    shadow = ShadowBelow(popup);
    ZeroBytes(&rect, sizeof(rect));
    if (shadow != NULL) GetWindowRect(shadow, &rect);
    Verdict(shadow != NULL && RectEquals(&rect, POPUP_LEFT, POPUP_TOP, POPUP_LEFT + 8 + SHADOW_DEPTH,
                                         POPUP_TOP + 8 + SHADOW_DEPTH), "shadow-small");
    EmitRect("rect", &rect); Emit("\r\n");
    DestroyWindow(popup);

    /* a window region */
    popup = CreatePopup(kShadowClassW, WS_EX_TOOLWINDOW_, POPUP_LEFT, POPUP_TOP, POPUP_WIDTH, POPUP_HEIGHT, NULL,
                        WS_POPUP_);
    SetWindowRgn(popup, CreateEllipticRgn(0, 0, POPUP_WIDTH, POPUP_HEIGHT), FALSE);
    ShowAndSettle(popup);
    shadow = ShadowBelow(popup);
    ZeroBytes(&rect, sizeof(rect));
    if (shadow != NULL) GetWindowRect(shadow, &rect);
    Verdict(shadow != NULL && IsWindowVisible(shadow) &&
            RectEquals(&rect, POPUP_LEFT, POPUP_TOP, POPUP_LEFT + POPUP_WIDTH + SHADOW_DEPTH,
                       POPUP_TOP + POPUP_HEIGHT + SHADOW_DEPTH), "shadow-region");
    EmitRect("rect", &rect); Emit("\r\n");
    DestroyWindow(popup);

    /* a child window: no visible shadow */
    child = CreatePopup(kShadowClassW, 0, 20, 20, 100, 60, white, WS_CHILD_);
    ShowAndSettle(child);
    shadow = ShadowBelow(child);
    Verdict(child != NULL && (shadow == NULL || !IsWindowVisible(shadow)), "shadow-child-none");
    EmitNamedHex("shadow", (DWORD)(ULONG_PTR)shadow); Emit("\r\n");
    DestroyWindow(child);

    /* a class without the style: none */
    popup = CreatePopup(kPlainClass, WS_EX_TOOLWINDOW_, POPUP_LEFT, POPUP_TOP, POPUP_WIDTH, POPUP_HEIGHT, NULL,
                        WS_POPUP_);
    ShowAndSettle(popup);
    Verdict(popup != NULL && ShadowBelow(popup) == NULL, "shadow-plain-none");
    Emit("\r\n");
    DestroyWindow(popup);

    /* the drop shadow turned off: none */
    SystemParametersInfoW(SPI_SETDROPSHADOW_, 0, (PVOID)FALSE, 0);
    popup = CreatePopup(kShadowClassW, WS_EX_TOOLWINDOW_, POPUP_LEFT, POPUP_TOP, POPUP_WIDTH, POPUP_HEIGHT, NULL,
                        WS_POPUP_);
    ShowAndSettle(popup);
    Verdict(popup != NULL && ShadowBelow(popup) == NULL, "shadow-off");
    Emit("\r\n");
    DestroyWindow(popup);

    DestroyWindow(white);
    (void)popupBrush;
}

void start(void)
{
    TEST_WNDCLASSEX classEx;
    HBRUSH popupBrush = CreateSolidBrush(0x00C08000UL);       /* teal: neither white nor gray */
    HBRUSH whiteBrush = CreateSolidBrush(0x00FFFFFFUL);
    BOOL dropShadowBefore = FALSE, uiEffectsBefore = FALSE, dropShadowNow = FALSE;
    HDC screen;
    int bitsPerPixel;

    Emit("DROPSHADOW: START\r\n");
    SystemParametersInfoW(SPI_GETDROPSHADOW_, 0, &dropShadowBefore, 0);
    SystemParametersInfoW(SPI_GETUIEFFECTS_, 0, &uiEffectsBefore, 0);
    screen = GetDC(NULL);
    bitsPerPixel = GetDeviceCaps(screen, BITSPIXEL_);
    ReleaseDC(NULL, screen);
    Emit("DROPSHADOW: INFO"); EmitNamed("dropShadow", dropShadowBefore); EmitNamed("uiEffects", uiEffectsBefore);
    EmitNamed("bitsPerPixel", bitsPerPixel); Emit("\r\n");

    FillClassEx(&classEx, kPlainClass, 0, popupBrush);
    RegisterClassExW(&classEx);
    FillClassEx(&classEx, kWhiteClass, 0, whiteBrush);
    RegisterClassExW(&classEx);

    CheckRegistration(popupBrush);
    CheckClassLong();
    CheckReregistration();

    SystemParametersInfoW(SPI_SETUIEFFECTS_, 0, (PVOID)TRUE, 0);
    SystemParametersInfoW(SPI_SETDROPSHADOW_, 0, (PVOID)TRUE, 0);
    SystemParametersInfoW(SPI_GETDROPSHADOW_, 0, &dropShadowNow, 0);
    Emit("DROPSHADOW: INFO"); EmitNamed("dropShadowForTest", dropShadowNow);
    EmitNamed("displayCanBlend", DisplayCanBlend()); Emit("\r\n");
    if (DisplayCanBlend()) CheckShadow(popupBrush);
    else CheckNoShadowOnPaletteDisplay();
    SystemParametersInfoW(SPI_SETDROPSHADOW_, 0, (PVOID)(ULONG_PTR)dropShadowBefore, 0);
    SystemParametersInfoW(SPI_SETUIEFFECTS_, 0, (PVOID)(ULONG_PTR)uiEffectsBefore, 0);

    Emit("DROPSHADOW: RESULT");
    EmitNamed("pass", g_passed);
    EmitNamed("fail", g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
