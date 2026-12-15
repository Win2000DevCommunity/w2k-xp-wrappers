/*===========================================================================
  compositedtest.c -- COMPOSIT.EXE: on-target test of Windows XP's extended
                      window style WS_EX_COMPOSITED, on Windows 2000 +
                      ExWrapper (the augmented user32.dll -> ExUser,
                      modules/exuser/exuser_composited.c) and on Windows XP
                      SP3 (its own user32 and win32k). Both must give the
                      same answers.

  Google Chrome 49 creates its translucent pop-ups with the style and reads
  it back to decide how to draw them; Windows 2000's user32 refused it. One
  "COMPOSITED: PASS|FAIL <check> ..." line per check (console and COM1),
  "COMPOSITED: INFO ..." lines that only record, and
  "COMPOSITED: RESULT pass=<n> fail=<m>" at the end (the exit code is the
  number of failures). Every window is created hidden.

    create-popup          CreateWindowExW with the style: a window, which
                          GetWindowLongW / GetWindowLongA (GWL_EXSTYLE) and
                          GetWindowInfo report composited -- already in
                          WM_NCCREATE;
    create-ansi           the same through CreateWindowExA;
    create-overlapped     an overlapped window (caption, frame) as well;
    nested-dropped        a composited child under a composited window: the
                          window is created, without the style;
    child-of-normal       a composited child under a plain window: composited;
    class-dc-refused      a class with CS_CLASSDC: no window, its window
                          procedure never saw WM_NCCREATE, and the thread's
                          last error is what it was before the call;
    parent-dc-refused     a child of a CS_PARENTDC class: the same;
    own-dc-accepted       a class with CS_OWNDC: composited;
    undefined-bit         the style with an undefined bit (0x04000000): no
                          window (a program for Windows 4.0 or later);
    set-on                SetWindowLongW adds the style to a plain window: it
                          returns the style before, and the window is
                          composited;
    set-on-descendants    ... and a composited child of that window lost the
                          style;
    set-on-nested-refused SetWindowLongW adding the style to a child of a
                          composited window returns 0 and changes nothing;
    set-off               SetWindowLongW taking the style away returns the
                          style before (with the bit); the window is no longer
                          composited;
    set-ansi              SetWindowLongA adds it as well;
    setparent             a composited child of a plain window, moved under a
                          composited window (SetParent): SetParent returns the
                          plain window and the child has lost the style;
    other-process         another process reads the style of a composited
                          window (GetWindowLongW) and finds the bit.

  The test starts a copy of itself, "/read <window>", which exits with 1 when
  GetWindowLongW(window, GWL_EXSTYLE) has the bit, 0 otherwise.
===========================================================================*/
#include "excore.h"

typedef HANDLE HWND;
typedef HANDLE HMENU;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HBRUSH;
typedef LONG   LRESULT;
typedef UINT   WPARAM;
typedef LONG   LPARAM;
typedef WORD   ATOM;
typedef LRESULT (CALLBACK *TEST_WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct _TEST_WNDCLASSEXW {
    UINT         cbSize;
    UINT         style;
    TEST_WNDPROC lpfnWndProc;
    int          cbClsExtra, cbWndExtra;
    HINSTANCE    hInstance;
    HICON        hIcon;
    HCURSOR      hCursor;
    HBRUSH       hbrBackground;
    LPCWSTR      lpszMenuName, lpszClassName;
    HICON        hIconSm;
} TEST_WNDCLASSEXW;

typedef struct _TEST_RECT { LONG left, top, right, bottom; } TEST_RECT;
typedef struct _TEST_WINDOWINFO {
    DWORD     cbSize;
    TEST_RECT rcWindow, rcClient;
    DWORD     dwStyle, dwExStyle, dwWindowStatus;
    UINT      cxWindowBorders, cyWindowBorders;
    ATOM      atomWindowType;
    WORD      wCreatorVersion;
} TEST_WINDOWINFO;

typedef struct _TEST_STARTUPINFOW {
    DWORD  cb;
    WCHAR *lpReserved, *lpDesktop, *lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    USHORT wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} TEST_STARTUPINFOW;

typedef struct _TEST_PROCESS_INFORMATION {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} TEST_PROCESS_INFORMATION;

__declspec(dllimport) ATOM    WINAPI RegisterClassExW(const TEST_WNDCLASSEXW *windowClass);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU,
                                                     HINSTANCE, LPVOID);
__declspec(dllimport) HWND    WINAPI CreateWindowExA(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU,
                                                     HINSTANCE, LPVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND, int);
__declspec(dllimport) LONG    WINAPI GetWindowLongA(HWND, int);
__declspec(dllimport) LONG    WINAPI SetWindowLongW(HWND, int, LONG);
__declspec(dllimport) LONG    WINAPI SetWindowLongA(HWND, int, LONG);
__declspec(dllimport) BOOL    WINAPI GetWindowInfo(HWND, TEST_WINDOWINFO *);
__declspec(dllimport) HWND    WINAPI SetParent(HWND, HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    TEST_STARTUPINFOW *, TEST_PROCESS_INFORMATION *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);

#define GWL_EXSTYLE_          (-20)
#define WS_POPUP_             0x80000000UL
#define WS_CHILD_             0x40000000UL
#define WS_OVERLAPPEDWINDOW_  0x00CF0000UL
#define WS_EX_COMPOSITED_     0x02000000UL
#define WS_EX_UNDEFINED_BIT   0x04000000UL      /* no extended style on either system */
#define CS_OWNDC_             0x0020
#define CS_CLASSDC_           0x0040
#define CS_PARENTDC_          0x0080
#define WM_NCCREATE_          0x0081
#define ERROR_SENTINEL        0x00001234UL      /* set before a call, to see whether it sets an error */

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

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitNamed(const char *name, DWORD value)    { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "COMPOSITED: PASS " : "COMPOSITED: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  The test window classes: one per class style, one window procedure that
  records what the window saw in WM_NCCREATE.
---------------------------------------------------------------------------*/
static DWORD g_nonclientCreates;              /* WM_NCCREATE messages received */
static BOOL  g_compositedAtNonclientCreate;   /* the last one saw the style */

static LRESULT CALLBACK TestWindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_NCCREATE_) {
        g_nonclientCreates++;
        g_compositedAtNonclientCreate = (GetWindowLongW(window, GWL_EXSTYLE_) & WS_EX_COMPOSITED_) != 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static const WCHAR kPlainClass[]     = { 'C','o','m','p','P','l','a','i','n', 0 };
static const WCHAR kClassDcClass[]   = { 'C','o','m','p','C','l','a','s','s','D','c', 0 };
static const WCHAR kParentDcClass[]  = { 'C','o','m','p','P','a','r','e','n','t','D','c', 0 };
static const WCHAR kOwnDcClass[]     = { 'C','o','m','p','O','w','n','D','c', 0 };
static const char  kPlainClassAnsi[] = "CompPlain";

static BOOL RegisterTestClass(const WCHAR *name, UINT classStyle)
{
    TEST_WNDCLASSEXW windowClass;
    BYTE *bytes = (BYTE *)&windowClass;
    DWORD i;
    for (i = 0; i < sizeof(windowClass); i++) bytes[i] = 0;
    windowClass.cbSize = sizeof(windowClass);
    windowClass.style = classStyle;
    windowClass.lpfnWndProc = TestWindowProcedure;
    windowClass.hInstance = (HINSTANCE)GetModuleHandleW(NULL);
    windowClass.lpszClassName = name;
    return RegisterClassExW(&windowClass) != 0;
}

static HWND CreateTestWindow(const WCHAR *className, DWORD exStyle, DWORD style, HWND parent)
{
    return CreateWindowExW(exStyle, className, NULL, style, 0, 0, 100, 80, parent, NULL,
                           (HINSTANCE)GetModuleHandleW(NULL), NULL);
}

static BOOL IsComposited(HWND window)
{
    return (GetWindowLongW(window, GWL_EXSTYLE_) & WS_EX_COMPOSITED_) != 0;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckCreatePopup(void)
{
    TEST_WINDOWINFO information;
    HWND window;
    BOOL wide, ansi, info, atCreate;
    information.cbSize = sizeof(information);
    window = CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_POPUP_, NULL);
    atCreate = g_compositedAtNonclientCreate;
    wide = window != NULL && (GetWindowLongW(window, GWL_EXSTYLE_) & WS_EX_COMPOSITED_) != 0;
    ansi = window != NULL && (GetWindowLongA(window, GWL_EXSTYLE_) & WS_EX_COMPOSITED_) != 0;
    info = window != NULL && GetWindowInfo(window, &information) && (information.dwExStyle & WS_EX_COMPOSITED_) != 0;
    Verdict(window != NULL && wide && ansi && info && atCreate, "create-popup");
    EmitNamed("created", window != NULL); EmitNamedHex("exstyle", window ? (DWORD)GetWindowLongW(window, GWL_EXSTYLE_) : 0);
    EmitNamed("ansi", ansi); EmitNamed("window-info", info); EmitNamed("at-nccreate", atCreate); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);
}

static void CheckCreateAnsi(void)
{
    HWND window = CreateWindowExA(WS_EX_COMPOSITED_, kPlainClassAnsi, NULL, WS_POPUP_, 0, 0, 100, 80, NULL, NULL,
                                  (HINSTANCE)GetModuleHandleW(NULL), NULL);
    BOOL composited = window != NULL && IsComposited(window);
    Verdict(composited, "create-ansi");
    EmitNamed("created", window != NULL); EmitNamed("composited", composited); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);
}

static void CheckCreateOverlapped(void)
{
    HWND window = CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_OVERLAPPEDWINDOW_, NULL);
    BOOL composited = window != NULL && IsComposited(window);
    Verdict(composited, "create-overlapped");
    EmitNamed("created", window != NULL); EmitNamed("composited", composited); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);
}

static void CheckNesting(void)
{
    HWND composited = CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_POPUP_, NULL);
    HWND plain = CreateTestWindow(kPlainClass, 0, WS_POPUP_, NULL);
    HWND nested = composited ? CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_CHILD_, composited) : NULL;
    HWND child = plain ? CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_CHILD_, plain) : NULL;
    BOOL nestedDropped = nested != NULL && !IsComposited(nested);
    BOOL childComposited = child != NULL && IsComposited(child);
    Verdict(nestedDropped, "nested-dropped");
    EmitNamed("created", nested != NULL); EmitNamedHex("exstyle", nested ? (DWORD)GetWindowLongW(nested, GWL_EXSTYLE_) : 0);
    Emit("\r\n");
    Verdict(childComposited, "child-of-normal");
    EmitNamed("created", child != NULL); EmitNamed("composited", childComposited); Emit("\r\n");
    if (composited != NULL) DestroyWindow(composited);
    if (plain != NULL) DestroyWindow(plain);
}

static void CheckClassDeviceContexts(void)
{
    DWORD messagesBefore, errorAfter;
    HWND plain = CreateTestWindow(kPlainClass, 0, WS_POPUP_, NULL);
    HWND window;

    messagesBefore = g_nonclientCreates;
    SetLastError(ERROR_SENTINEL);
    window = CreateTestWindow(kClassDcClass, WS_EX_COMPOSITED_, WS_POPUP_, NULL);
    errorAfter = GetLastError();
    Verdict(window == NULL && g_nonclientCreates == messagesBefore && errorAfter == ERROR_SENTINEL,
            "class-dc-refused");
    EmitNamed("created", window != NULL); EmitNamed("nccreate", g_nonclientCreates - messagesBefore);
    EmitNamedHex("last-error", errorAfter); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);

    messagesBefore = g_nonclientCreates;
    SetLastError(ERROR_SENTINEL);
    window = plain ? CreateTestWindow(kParentDcClass, WS_EX_COMPOSITED_, WS_CHILD_, plain) : NULL;
    errorAfter = GetLastError();
    Verdict(plain != NULL && window == NULL && g_nonclientCreates == messagesBefore && errorAfter == ERROR_SENTINEL,
            "parent-dc-refused");
    EmitNamed("created", window != NULL); EmitNamed("nccreate", g_nonclientCreates - messagesBefore);
    EmitNamedHex("last-error", errorAfter); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);

    window = CreateTestWindow(kOwnDcClass, WS_EX_COMPOSITED_, WS_POPUP_, NULL);
    Verdict(window != NULL && IsComposited(window), "own-dc-accepted");
    EmitNamed("created", window != NULL); EmitNamed("composited", window != NULL && IsComposited(window)); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);
    if (plain != NULL) DestroyWindow(plain);
}

static void CheckUndefinedBit(void)
{
    DWORD errorAfter;
    HWND window;
    SetLastError(ERROR_SENTINEL);
    window = CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_ | WS_EX_UNDEFINED_BIT, WS_POPUP_, NULL);
    errorAfter = GetLastError();
    Verdict(window == NULL, "undefined-bit");
    EmitNamed("created", window != NULL); EmitNamedHex("last-error", errorAfter); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);
}

static void CheckSetWindowLong(void)
{
    HWND parent = CreateTestWindow(kPlainClass, 0, WS_POPUP_, NULL);
    HWND child = parent ? CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_CHILD_, parent) : NULL;
    HWND plainChild = parent ? CreateTestWindow(kPlainClass, 0, WS_CHILD_, parent) : NULL;
    HWND other = CreateTestWindow(kPlainClass, 0, WS_POPUP_, NULL);
    LONG before, returned, unchanged;
    BOOL childBefore;

    if (parent == NULL || child == NULL || plainChild == NULL || other == NULL) {
        Verdict(FALSE, "set-windows"); Emit(" could not create the windows\r\n");
    } else {
        childBefore = IsComposited(child);
        before = GetWindowLongW(parent, GWL_EXSTYLE_);
        returned = SetWindowLongW(parent, GWL_EXSTYLE_, (LONG)((DWORD)before | WS_EX_COMPOSITED_));
        Verdict(returned == before && IsComposited(parent), "set-on");
        EmitNamedHex("before", (DWORD)before); EmitNamedHex("returned", (DWORD)returned);
        EmitNamedHex("now", (DWORD)GetWindowLongW(parent, GWL_EXSTYLE_)); Emit("\r\n");

        Verdict(childBefore && !IsComposited(child), "set-on-descendants");
        EmitNamed("child-before", childBefore); EmitNamedHex("child-now", (DWORD)GetWindowLongW(child, GWL_EXSTYLE_));
        Emit("\r\n");

        unchanged = GetWindowLongW(plainChild, GWL_EXSTYLE_);
        returned = SetWindowLongW(plainChild, GWL_EXSTYLE_, (LONG)((DWORD)unchanged | WS_EX_COMPOSITED_));
        Verdict(returned == 0 && GetWindowLongW(plainChild, GWL_EXSTYLE_) == unchanged, "set-on-nested-refused");
        EmitNamedHex("returned", (DWORD)returned); EmitNamedHex("now", (DWORD)GetWindowLongW(plainChild, GWL_EXSTYLE_));
        Emit("\r\n");

        before = GetWindowLongW(parent, GWL_EXSTYLE_);
        returned = SetWindowLongW(parent, GWL_EXSTYLE_, (LONG)((DWORD)before & ~WS_EX_COMPOSITED_));
        Verdict(returned == before && ((DWORD)returned & WS_EX_COMPOSITED_) && !IsComposited(parent), "set-off");
        EmitNamedHex("before", (DWORD)before); EmitNamedHex("returned", (DWORD)returned);
        EmitNamedHex("now", (DWORD)GetWindowLongW(parent, GWL_EXSTYLE_)); Emit("\r\n");

        before = GetWindowLongA(other, GWL_EXSTYLE_);
        returned = SetWindowLongA(other, GWL_EXSTYLE_, (LONG)((DWORD)before | WS_EX_COMPOSITED_));
        Verdict(returned == before && (GetWindowLongA(other, GWL_EXSTYLE_) & WS_EX_COMPOSITED_), "set-ansi");
        EmitNamedHex("returned", (DWORD)returned); EmitNamedHex("now", (DWORD)GetWindowLongA(other, GWL_EXSTYLE_));
        Emit("\r\n");
    }
    if (parent != NULL) DestroyWindow(parent);
    if (other != NULL) DestroyWindow(other);
}

static void CheckSetParent(void)
{
    HWND compositedHost = CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_POPUP_, NULL);
    HWND plainHost = CreateTestWindow(kPlainClass, 0, WS_POPUP_, NULL);
    HWND moved = plainHost ? CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_CHILD_, plainHost) : NULL;
    BOOL before = moved != NULL && IsComposited(moved);
    HWND previous = (moved && compositedHost) ? SetParent(moved, compositedHost) : NULL;
    Verdict(before && previous == plainHost && !IsComposited(moved), "setparent");
    EmitNamed("before", before); EmitNamed("moved", previous == plainHost);
    EmitNamedHex("now", moved ? (DWORD)GetWindowLongW(moved, GWL_EXSTYLE_) : 0); Emit("\r\n");
    if (compositedHost != NULL) DestroyWindow(compositedHost);
    if (plainHost != NULL) DestroyWindow(plainHost);
}

/* "/read <window>": exit with 1 when the window is composited. */
static DWORD ParseDecimal(const WCHAR *text)
{
    DWORD value = 0;
    while (*text >= '0' && *text <= '9') value = value * 10 + (DWORD)(*text++ - '0');
    return value;
}

static const WCHAR *FindArgument(const WCHAR *commandLine, const WCHAR *switchText)
{
    const WCHAR *at;
    for (at = commandLine; *at != 0; at++) {
        const WCHAR *a = at, *b = switchText;
        while (*b != 0 && *a == *b) { a++; b++; }
        if (*b == 0) return a;
    }
    return NULL;
}

static void CheckOtherProcess(void)
{
    static const WCHAR readSwitch[] = { ' ', '/', 'r', 'e', 'a', 'd', ' ', 0 };
    WCHAR commandLine[600];
    TEST_STARTUPINFOW startup;
    TEST_PROCESS_INFORMATION process;
    HWND window = CreateTestWindow(kPlainClass, WS_EX_COMPOSITED_, WS_POPUP_, NULL);
    DWORD length, i, exitCode = 0xFFFFFFFF, value;
    char digits[12];
    int position;
    BYTE *bytes = (BYTE *)&startup;

    length = GetModuleFileNameW(NULL, commandLine + 1, 500);
    commandLine[0] = '"';
    commandLine[length + 1] = '"';
    length += 2;
    for (i = 0; readSwitch[i] != 0; i++) commandLine[length++] = readSwitch[i];
    value = (DWORD)(ULONG_PTR)window;
    position = 11; digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (digits[position] != 0) commandLine[length++] = (WCHAR)digits[position++];
    commandLine[length] = 0;
    for (i = 0; i < sizeof(startup); i++) bytes[i] = 0;
    startup.cb = sizeof(startup);
    if (window != NULL && CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) {
        WaitForSingleObject(process.hProcess, 60000);
        GetExitCodeProcess(process.hProcess, &exitCode);
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
    }
    Verdict(exitCode == 1, "other-process");
    EmitNamedHex("reader-exit", exitCode); Emit("\r\n");
    if (window != NULL) DestroyWindow(window);
}

void start(void)
{
    static const WCHAR readSwitch[] = { '/', 'r', 'e', 'a', 'd', ' ', 0 };
    const WCHAR *window = FindArgument(GetCommandLineW(), readSwitch);
    if (window != NULL) {
        HWND reading = (HWND)(ULONG_PTR)ParseDecimal(window);
        ExitProcess((GetWindowLongW(reading, GWL_EXSTYLE_) & WS_EX_COMPOSITED_) ? 1 : 0);
    }
    if (!RegisterTestClass(kPlainClass, 0) || !RegisterTestClass(kClassDcClass, CS_CLASSDC_) ||
        !RegisterTestClass(kParentDcClass, CS_PARENTDC_) || !RegisterTestClass(kOwnDcClass, CS_OWNDC_)) {
        Verdict(FALSE, "register-classes"); Emit("\r\n");
    } else {
        CheckCreatePopup();
        CheckCreateAnsi();
        CheckCreateOverlapped();
        CheckNesting();
        CheckClassDeviceContexts();
        CheckUndefinedBit();
        CheckSetWindowLong();
        CheckSetParent();
        CheckOtherProcess();
    }
    Emit("COMPOSITED: RESULT"); EmitNamed("pass", (DWORD)g_passed); EmitNamed("fail", (DWORD)g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
