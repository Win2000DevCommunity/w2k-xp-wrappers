/*===========================================================================
  inktest.c -- INKTEST.EXE: InkBall from Windows XP Tablet PC Edition 2005
               and the Tablet PC ink platform it runs on, as the ExWrapper
               installer sets them up on Windows 2000 from the user's own
               Tablet PC Edition 2005 media (tools/tabletpc_payload.py,
               Section 10l of modules/exsetupgui/exwrapsetup.c).

  WHY
  ---
  InkBall, the Tablet PC Edition's pen game, draws the ink of the pen -- or
  of the mouse -- with the Tablet PC ink objects (InkObj.dll's InkCollector),
  which get the pen's and the mouse's packets from the pen input server
  (wisptis.exe, an out-of-process COM server reached through TpcPs.dll's
  proxies; it follows the mouse with a low-level mouse hook). On Windows 2000
  + ExWrapper the game and its platform run as they are (DEFERRED_LOWLEVEL.md
  B41); this test checks the installed whole the way InkBall uses it.

  WHAT IS TESTED
  --------------
  One report line per check, "INKTEST: ...":
    inkball            system32\inkball.exe is there, InkBall 1.7.x (its
                       version resource);
    shortcut           the InkBall shortcut the ExWrapper install record names
                       is there (INFO on a machine without the record --
                       Windows XP, where the game was set up by hand);
    ink-objects        CoCreateInstance of InkObj.dll's ink collector
                       (CLSID_InkCollector), in process;
    collector-window   the collector takes the test's window (hWnd);
    collector-enabled  the collector is enabled -- it has asked the pen input
                       server for the tablets, so COM has started wisptis.exe
                       and InkObj talks to it through TpcPs.dll;
    pen-server         wisptis.exe is running;
    mouse-ink          a stroke drawn with the mouse over the window (SendInput:
                       the left button down, a line of moves, the button up)
                       becomes ink: the collector's Ink.Strokes.Count is 1 or
                       more.
  The ink objects are reached through their automation interface (IDispatch,
  by member name -- hWnd, Enabled, Ink, Strokes, Count), as a script would.
  Output: console + COM1 (the acceptance run reads the serial log).
  Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

#define REPORT_PREFIX               "INKTEST: "
#define SERIAL_LINE_CAPACITY        240
#define SERIAL_OPEN_ATTEMPTS        25
#define SERIAL_RETRY_DELAY_MS       4
#define GENERIC_WRITE_ACCESS        0x40000000UL
#define OPEN_EXISTING_DISPOSITION   3UL

/* The test window: where the stroke is drawn (screen coordinates). */
#define WINDOW_LEFT                 120
#define WINDOW_TOP                  120
#define WINDOW_WIDTH                360
#define WINDOW_HEIGHT               240
#define STROKE_MOVES                24          /* moves between button down and up      */
#define STROKE_MOVE_DELAY_MS        15          /* between two moves                     */
#define SETTLE_MS                   1500        /* messages pumped after the stroke      */
#define PEN_SERVER_WAIT_MS          5000        /* for wisptis.exe to appear             */

/* InkBall 1.7.x: the Tablet PC Edition 2005's. */
#define INKBALL_MAJOR               1
#define INKBALL_MINOR               7

typedef LONG      HRESULT;
typedef HANDLE    HWND;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR  LRESULT;
typedef LONG      DISPID;
typedef DWORD     LCID;
typedef SHORT     VARIANT_BOOL;
typedef LRESULT (CALLBACK *WINDOW_PROCEDURE)(HWND, UINT, WPARAM, LPARAM);

#define VT_EMPTY_                   0
#define VT_I4_                      3
#define VT_DISPATCH_                9
#define VT_BOOL_                    11
#define VARIANT_TRUE_               ((VARIANT_BOOL)-1)
#define VARIANT_FALSE_              ((VARIANT_BOOL)0)
#define DISPID_PROPERTYPUT_         (-3)
#define DISPATCH_PROPERTYGET_       2
#define DISPATCH_PROPERTYPUT_       4
#define LOCALE_USER_DEFAULT_        0x0400
#define CLSCTX_INPROC_SERVER_       1
#define WS_POPUP_                   0x80000000UL
#define WS_VISIBLE_                 0x10000000UL
#define WS_BORDER_                  0x00800000UL
#define WS_EX_TOPMOST_              0x00000008UL
#define WS_EX_TOOLWINDOW_           0x00000080UL
#define PM_REMOVE_                  1
#define SM_CXSCREEN_                0
#define SM_CYSCREEN_                1
#define INPUT_MOUSE_                0
#define MOUSEEVENTF_MOVE_           0x0001
#define MOUSEEVENTF_LEFTDOWN_       0x0002
#define MOUSEEVENTF_LEFTUP_         0x0004
#define MOUSEEVENTF_ABSOLUTE_       0x8000
#define TH32CS_SNAPPROCESS_         0x00000002
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002)
#define KEY_READ_                   0x00020019
#define REG_SZ_                     1

typedef struct TEST_GUID { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;

/* {43FB1553-AD74-4EE8-88E4-3E6DAAC915DB} InkObj.dll's InkCollector (msinkaut.h). */
static const TEST_GUID kInkCollectorClass =
    { 0x43FB1553, 0xAD74, 0x4EE8, { 0x88, 0xE4, 0x3E, 0x6D, 0xAA, 0xC9, 0x15, 0xDB } };
static const TEST_GUID kDispatchInterface =
    { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const TEST_GUID kNullInterface = { 0 };

/* VARIANT (16 bytes) and DISPPARAMS, as oleauto.h lays them out. */
typedef struct TEST_VARIANT {
    WORD vt, reserved1, reserved2, reserved3;
    union { LONG longValue; VARIANT_BOOL boolValue; void *dispatchValue; ULONGLONG padding; } value;
} TEST_VARIANT;
typedef struct TEST_DISPPARAMS { TEST_VARIANT *arguments; DISPID *namedArguments; UINT argumentCount, namedCount; }
    TEST_DISPPARAMS;

typedef struct TEST_DISPATCH TEST_DISPATCH;
typedef struct TEST_DISPATCH_VTABLE {
    HRESULT (WINAPI *QueryInterface)(TEST_DISPATCH *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_DISPATCH *);
    ULONG   (WINAPI *Release)(TEST_DISPATCH *);
    HRESULT (WINAPI *GetTypeInfoCount)(TEST_DISPATCH *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(TEST_DISPATCH *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(TEST_DISPATCH *, const TEST_GUID *, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(TEST_DISPATCH *, DISPID, const TEST_GUID *, LCID, WORD, TEST_DISPPARAMS *,
                             TEST_VARIANT *, void *, UINT *);
} TEST_DISPATCH_VTABLE;
struct TEST_DISPATCH { const TEST_DISPATCH_VTABLE *Vtbl; };

typedef struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; LONG x, y; } TEST_MSG;
typedef struct {
    UINT style; WINDOW_PROCEDURE procedure; int classExtra, windowExtra; HANDLE instance, icon, cursor, background;
    const WCHAR *menuName, *className;
} TEST_WNDCLASSW;
/* SendInput's INPUT, Windows 2000's layout (28 bytes). */
typedef struct { DWORD type; LONG dx, dy; DWORD mouseData, flags, time; ULONG_PTR extraInfo; } TEST_MOUSE_INPUT;
typedef struct {
    DWORD size, usage, processId; ULONG_PTR defaultHeapId; DWORD moduleId, threads, parentProcessId;
    LONG priorityClassBase; DWORD flags; WCHAR exeFile[260];
} TEST_PROCESS_ENTRY;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI Process32FirstW(HANDLE, TEST_PROCESS_ENTRY *);
__declspec(dllimport) BOOL    WINAPI Process32NextW(HANDLE, TEST_PROCESS_ENTRY *);
__declspec(dllimport) DWORD   WINAPI GetFileVersionInfoSizeW(LPCWSTR, PDWORD);
__declspec(dllimport) BOOL    WINAPI GetFileVersionInfoW(LPCWSTR, DWORD, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI VerQueryValueW(PVOID, LPCWSTR, PVOID *, PUINT);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) HRESULT WINAPI CoInitialize(PVOID);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const TEST_GUID *, PVOID, DWORD, const TEST_GUID *, void **);
__declspec(dllimport) HRESULT WINAPI VariantClear(TEST_VARIANT *);
__declspec(dllimport) USHORT  WINAPI RegisterClassW(const TEST_WNDCLASSW *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE,
                                                     HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(TEST_MSG *, HWND, UINT, UINT, UINT);
__declspec(dllimport) BOOL    WINAPI TranslateMessage(const TEST_MSG *);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const TEST_MSG *);
__declspec(dllimport) BOOL    WINAPI SetForegroundWindow(HWND);
__declspec(dllimport) BOOL    WINAPI UpdateWindow(HWND);
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);
__declspec(dllimport) UINT    WINAPI SendInput(UINT, TEST_MOUSE_INPUT *, int);

static int  g_passed, g_failed;
static char g_serialLine[SERIAL_LINE_CAPACITY + 2];
static ULONG g_serialLineLength;

/*---------------------------------------------------------------------------
  Output: the console and COM1, without the C runtime.
---------------------------------------------------------------------------*/
static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_ACCESS, 0, NULL, OPEN_EXISTING_DISPOSITION, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Print(const char *text)
{
    DWORD length = 0, written, index;
    while (text[length]) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (index = 0; index < length; index++) {
        g_serialLine[g_serialLineLength++] = text[index];
        if (text[index] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static char *AppendText(char *to, const char *text)
{
    while (*text) *to++ = *text++;
    *to = 0;
    return to;
}

static char *AppendHex(char *to, ULONG value)
{
    static const char kHexDigits[] = "0123456789ABCDEF";
    int shift;
    to = AppendText(to, "0x");
    for (shift = 28; shift >= 0; shift -= 4) *to++ = kHexDigits[(value >> shift) & 0xF];
    *to = 0;
    return to;
}

static char *AppendDecimal(char *to, ULONG value)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

/* A path for the report: characters outside ASCII become '?'. */
static char *AppendPath(char *to, const WCHAR *path, ULONG capacity)
{
    ULONG index;
    for (index = 0; path[index] && index + 1 < capacity; index++)
        *to++ = path[index] < 0x80 ? (char)path[index] : '?';
    *to = 0;
    return to;
}

/* One report line: "INKTEST: PASS|FAIL|INFO <check> <detail>". */
static void Report(const char *verdict, const char *check, const char *detail)
{
    char line[SERIAL_LINE_CAPACITY], *end = line;
    end = AppendText(end, REPORT_PREFIX);
    end = AppendText(end, verdict);
    end = AppendText(end, " ");
    end = AppendText(end, check);
    if (detail != NULL && detail[0]) {
        end = AppendText(end, " ");
        end = AppendText(end, detail);
    }
    AppendText(end, "\r\n");
    Print(line);
}

static BOOL Check(BOOL passed, const char *check, const char *detail)
{
    if (passed) g_passed++; else g_failed++;
    Report(passed ? "PASS" : "FAIL", check, detail);
    return passed;
}

/* "hr=0x........" for a check's detail. */
static const char *ResultDetail(char *buffer, HRESULT result)
{
    AppendHex(AppendText(buffer, "hr="), (ULONG)result);
    return buffer;
}

static void PrintResult(void)
{
    char line[64], *end = line;
    end = AppendText(end, REPORT_PREFIX "RESULT pass=");
    end = AppendDecimal(end, (ULONG)g_passed);
    end = AppendText(end, " fail=");
    end = AppendDecimal(end, (ULONG)g_failed);
    AppendText(end, "\r\n");
    Print(line);
}

/*---------------------------------------------------------------------------
  The installed files.
---------------------------------------------------------------------------*/
static BOOL FileIsThere(const WCHAR *path)
{
    DWORD attributes = GetFileAttributesW(path);
    return attributes != 0xFFFFFFFFUL && !(attributes & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */);
}

static void CheckInkBall(void)
{
    static const WCHAR kGame[] = { '\\','i','n','k','b','a','l','l','.','e','x','e', 0 };
    static const WCHAR kRoot[] = { '\\', 0 };
    static WCHAR path[300];
    static BYTE versionBlock[8192];
    char detail[SERIAL_LINE_CAPACITY], *end;
    UINT length = GetSystemDirectoryW(path, 280), index, fixedLength = 0;
    DWORD unused, blockSize;
    DWORD *fixed = NULL;
    for (index = 0; kGame[index]; index++) path[length + index] = kGame[index];
    path[length + index] = 0;
    end = AppendPath(detail, path, 160);
    blockSize = GetFileVersionInfoSizeW(path, &unused);
    if (!FileIsThere(path) || blockSize == 0 || blockSize > sizeof(versionBlock) ||
        !GetFileVersionInfoW(path, 0, blockSize, versionBlock) ||
        !VerQueryValueW(versionBlock, kRoot, (PVOID *)&fixed, &fixedLength) || fixed == NULL || fixedLength < 16) {
        AppendText(end, FileIsThere(path) ? " (no version)" : " (missing)");
        Check(FALSE, "inkball", detail);
        return;
    }
    /* VS_FIXEDFILEINFO: signature, structure version, FileVersionMS, FileVersionLS. */
    end = AppendText(end, " ");
    end = AppendDecimal(end, fixed[2] >> 16); end = AppendText(end, ".");
    end = AppendDecimal(end, fixed[2] & 0xFFFF); end = AppendText(end, ".");
    end = AppendDecimal(end, fixed[3] >> 16); end = AppendText(end, ".");
    AppendDecimal(end, fixed[3] & 0xFFFF);
    Check((fixed[2] >> 16) == INKBALL_MAJOR && (fixed[2] & 0xFFFF) == INKBALL_MINOR, "inkball", detail);
}

/* The shortcut the ExWrapper install record names (TabletPcShortcut). */
static void CheckShortcut(void)
{
    static const WCHAR kRecordKey[] = { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r', 0 };
    static const WCHAR kShortcutValue[] = { 'T','a','b','l','e','t','P','c','S','h','o','r','t','c','u','t', 0 };
    static WCHAR shortcut[300];
    char detail[SERIAL_LINE_CAPACITY];
    DWORD type = 0, size = sizeof(shortcut) - sizeof(WCHAR);
    HANDLE key;
    LONG status = RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kRecordKey, 0, KEY_READ_, &key);
    shortcut[0] = 0;
    if (status == 0) {
        status = RegQueryValueExW(key, kShortcutValue, NULL, &type, (BYTE *)shortcut, &size);
        RegCloseKey(key);
        shortcut[size / sizeof(WCHAR)] = 0;
    }
    if (status != 0 || type != REG_SZ_ || !shortcut[0]) {
        Report("INFO", "shortcut", "no ExWrapper install record names one (Windows XP: the game set up by hand)");
        return;
    }
    AppendPath(detail, shortcut, 200);
    Check(FileIsThere(shortcut), "shortcut", detail);
}

/* TRUE when a process of the given image name runs. */
static BOOL ProcessRuns(const WCHAR *imageName)
{
    TEST_PROCESS_ENTRY entry;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS_, 0);
    BOOL found = FALSE, more;
    if (snapshot == INVALID_HANDLE_VALUE) return FALSE;
    entry.size = sizeof(entry);
    for (more = Process32FirstW(snapshot, &entry); more && !found; more = Process32NextW(snapshot, &entry)) {
        const WCHAR *a = entry.exeFile, *b = imageName;
        for (;; a++, b++) {
            WCHAR x = *a, y = *b;
            if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
            if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
            if (x != y) break;
            if (x == 0) { found = TRUE; break; }
        }
    }
    CloseHandle(snapshot);
    return found;
}

/*---------------------------------------------------------------------------
  The ink objects through IDispatch, by member name.
---------------------------------------------------------------------------*/
static HRESULT MemberId(TEST_DISPATCH *object, const WCHAR *name, DISPID *member)
{
    WCHAR *names[1];
    names[0] = (WCHAR *)name;
    return object->Vtbl->GetIDsOfNames(object, &kNullInterface, names, 1, LOCALE_USER_DEFAULT_, member);
}

static HRESULT PutProperty(TEST_DISPATCH *object, const WCHAR *name, TEST_VARIANT *value)
{
    DISPID member, namedPut = DISPID_PROPERTYPUT_;
    TEST_DISPPARAMS parameters;
    HRESULT result = MemberId(object, name, &member);
    if (result < 0) return result;
    parameters.arguments = value;
    parameters.namedArguments = &namedPut;
    parameters.argumentCount = 1;
    parameters.namedCount = 1;
    return object->Vtbl->Invoke(object, member, &kNullInterface, LOCALE_USER_DEFAULT_, DISPATCH_PROPERTYPUT_,
                                &parameters, NULL, NULL, NULL);
}

static HRESULT GetProperty(TEST_DISPATCH *object, const WCHAR *name, TEST_VARIANT *value)
{
    DISPID member;
    TEST_DISPPARAMS parameters = { NULL, NULL, 0, 0 };
    HRESULT result = MemberId(object, name, &member);
    value->vt = VT_EMPTY_;
    if (result < 0) return result;
    return object->Vtbl->Invoke(object, member, &kNullInterface, LOCALE_USER_DEFAULT_, DISPATCH_PROPERTYGET_,
                                &parameters, value, NULL, NULL);
}

/* The number of strokes in the collector's ink (Ink.Strokes.Count), or -1. */
static LONG StrokeCount(TEST_DISPATCH *collector)
{
    static const WCHAR kInk[] = { 'I','n','k', 0 };
    static const WCHAR kStrokes[] = { 'S','t','r','o','k','e','s', 0 };
    static const WCHAR kCount[] = { 'C','o','u','n','t', 0 };
    TEST_VARIANT ink, strokes, count;
    LONG strokeCount = -1;
    if (GetProperty(collector, kInk, &ink) >= 0 && ink.vt == VT_DISPATCH_ && ink.value.dispatchValue) {
        if (GetProperty((TEST_DISPATCH *)ink.value.dispatchValue, kStrokes, &strokes) >= 0 &&
            strokes.vt == VT_DISPATCH_ && strokes.value.dispatchValue) {
            if (GetProperty((TEST_DISPATCH *)strokes.value.dispatchValue, kCount, &count) >= 0 && count.vt == VT_I4_)
                strokeCount = count.value.longValue;
            VariantClear(&strokes);
        }
        VariantClear(&ink);
    }
    return strokeCount;
}

/*---------------------------------------------------------------------------
  The window, its messages, and the stroke.
---------------------------------------------------------------------------*/
static LRESULT WINAPI TestWindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    return DefWindowProcW(window, message, wParam, lParam);
}

static void PumpMessages(DWORD milliseconds)
{
    DWORD start = GetTickCount();
    TEST_MSG message;
    do {
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(10);
    } while (GetTickCount() - start < milliseconds);
}

/* One mouse event at screen point (x, y), in SendInput's absolute units. */
static void SendMouse(LONG x, LONG y, DWORD flags)
{
    TEST_MOUSE_INPUT input;
    LONG width = GetSystemMetrics(SM_CXSCREEN_), height = GetSystemMetrics(SM_CYSCREEN_);
    input.type = INPUT_MOUSE_;
    input.dx = (LONG)((x * 65535L) / (width > 1 ? width - 1 : 1));
    input.dy = (LONG)((y * 65535L) / (height > 1 ? height - 1 : 1));
    input.mouseData = 0;
    input.flags = flags | MOUSEEVENTF_MOVE_ | MOUSEEVENTF_ABSOLUTE_;
    input.time = 0;
    input.extraInfo = 0;
    SendInput(1, &input, sizeof(input));
}

/* A stroke across the window: from its left third, rising to its right. */
static void DrawStroke(void)
{
    LONG fromX = WINDOW_LEFT + WINDOW_WIDTH / 6, fromY = WINDOW_TOP + (WINDOW_HEIGHT * 3) / 4;
    LONG toX = WINDOW_LEFT + (WINDOW_WIDTH * 5) / 6, toY = WINDOW_TOP + WINDOW_HEIGHT / 4;
    int step;
    SendMouse(fromX, fromY, 0);
    PumpMessages(100);
    SendMouse(fromX, fromY, MOUSEEVENTF_LEFTDOWN_);
    for (step = 1; step <= STROKE_MOVES; step++) {
        PumpMessages(STROKE_MOVE_DELAY_MS);
        SendMouse(fromX + ((toX - fromX) * step) / STROKE_MOVES, fromY + ((toY - fromY) * step) / STROKE_MOVES, 0);
    }
    PumpMessages(STROKE_MOVE_DELAY_MS);
    SendMouse(toX, toY, MOUSEEVENTF_LEFTUP_);
}

static void CheckInkPlatform(void)
{
    static const WCHAR kClassName[] = { 'I','n','k','T','e','s','t','W','i','n','d','o','w', 0 };
    static const WCHAR kTitle[] = { 'I','N','K','T','E','S','T', 0 };
    static const WCHAR kInkObjects[] = { 'I','n','k','O','b','j','.','d','l','l', 0 };
    static const WCHAR kPenServer[] = { 'w','i','s','p','t','i','s','.','e','x','e', 0 };
    static const WCHAR kWindowProperty[] = { 'h','W','n','d', 0 };
    static const WCHAR kEnabled[] = { 'E','n','a','b','l','e','d', 0 };
    static WCHAR modulePath[300];
    char detail[SERIAL_LINE_CAPACITY];
    TEST_WNDCLASSW windowClass;
    TEST_DISPATCH *collector = NULL;
    TEST_VARIANT value;
    HWND window;
    HRESULT result;
    HMODULE inkObjects;
    DWORD waited;
    LONG strokes;
    ULONG byte;

    for (byte = 0; byte < sizeof(windowClass); byte++) ((BYTE *)&windowClass)[byte] = 0;
    windowClass.procedure = TestWindowProcedure;
    windowClass.instance = GetModuleHandleW(NULL);
    windowClass.className = kClassName;
    RegisterClassW(&windowClass);
    window = CreateWindowExW(WS_EX_TOPMOST_ | WS_EX_TOOLWINDOW_, kClassName, kTitle,
                             WS_POPUP_ | WS_VISIBLE_ | WS_BORDER_, WINDOW_LEFT, WINDOW_TOP, WINDOW_WIDTH, WINDOW_HEIGHT,
                             NULL, NULL, windowClass.instance, NULL);
    if (window == NULL) { Check(FALSE, "ink-objects", "the test window could not be made"); return; }
    UpdateWindow(window);
    SetForegroundWindow(window);
    PumpMessages(300);

    result = CoCreateInstance(&kInkCollectorClass, NULL, CLSCTX_INPROC_SERVER_, &kDispatchInterface,
                              (void **)&collector);
    inkObjects = GetModuleHandleW(kInkObjects);
    {
        char *end = (char *)ResultDetail(detail, result);
        while (*end) end++;
        if (inkObjects != NULL) {
            modulePath[0] = 0;
            GetModuleFileNameW(inkObjects, modulePath, 299);
            end = AppendText(end, " ");
            AppendPath(end, modulePath, 160);
        }
    }
    if (!Check(result >= 0 && collector != NULL, "ink-objects", detail)) { DestroyWindow(window); return; }

    value.vt = VT_I4_;
    value.value.padding = 0;
    value.value.longValue = (LONG)(ULONG_PTR)window;
    result = PutProperty(collector, kWindowProperty, &value);
    Check(result >= 0, "collector-window", ResultDetail(detail, result));

    value.vt = VT_BOOL_;
    value.value.padding = 0;
    value.value.boolValue = VARIANT_TRUE_;
    result = PutProperty(collector, kEnabled, &value);
    if (Check(result >= 0, "collector-enabled", ResultDetail(detail, result))) {
        for (waited = 0; waited < PEN_SERVER_WAIT_MS && !ProcessRuns(kPenServer); waited += 250) PumpMessages(250);
        Check(ProcessRuns(kPenServer), "pen-server", "wisptis.exe");

        PumpMessages(500);
        DrawStroke();
        PumpMessages(SETTLE_MS);
        strokes = StrokeCount(collector);
        {
            char *end = AppendText(detail, "strokes=");
            if (strokes < 0) AppendText(end, "(unreadable)");
            else             AppendDecimal(end, (ULONG)strokes);
        }
        Check(strokes >= 1, "mouse-ink", detail);

        value.vt = VT_BOOL_;
        value.value.padding = 0;
        value.value.boolValue = VARIANT_FALSE_;
        PutProperty(collector, kEnabled, &value);
    }
    collector->Vtbl->Release(collector);
    DestroyWindow(window);
    PumpMessages(100);
}

void start(void)
{
    CheckInkBall();
    CheckShortcut();
    CoInitialize(NULL);
    CheckInkPlatform();
    CoUninitialize();
    PrintResult();
    ExitProcess((UINT)g_failed);
}
