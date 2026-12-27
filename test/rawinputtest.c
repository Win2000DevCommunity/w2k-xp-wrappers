/*===========================================================================
  rawinputtest.c -- on-target test of Windows XP's raw input API in user32
                    (Windows 2000 + ExWrapper: ExUser; Windows XP SP3:
                    user32 + win32k's own)

  The raw input functions -- GetRawInputDeviceList, GetRawInputDeviceInfoA/W,
  RegisterRawInputDevices, GetRegisteredRawInputDevices, GetRawInputData,
  GetRawInputBuffer, DefRawInputProc -- are statically imported by SDL2.dll,
  which Steam's SteamUI.dll, friendsui.dll, serverbrowser.dll, panorama.dll
  and the overlay load; Chromium Embedded delay-imports them for gamepads.

  The checks (one "RAWINPUT: PASS|FAIL <check> ..." line each on the console
  and COM1, "RAWINPUT: INFO ..." lines that only record, and "RAWINPUT:
  RESULT pass=<n> fail=<m>" at the end; the exit code is the number of
  failures):

    device-list-*      the device list: the size query, a wrong cbSize, a
                       buffer too small, the full list; every keyboard and
                       mouse of the machine with its type and a handle;
    device-name-*      RIDI_DEVICENAME (W and A): the size query, a buffer too
                       small, the name ("\??\..." with the class GUID, or
                       "\Device\..." of a mouse or keyboard whose driver is
                       from before Plug and Play);
    device-info-*      RIDI_DEVICEINFO: type, and for keyboards and mice the
                       values their class drivers report;
    device-errors      an invalid handle, an invalid command;
    register-*         RegisterRawInputDevices: Windows XP's acceptance and
                       refusal of each flag combination (and of the Windows
                       Vista flags), GetRegisteredRawInputDevices;
    input-keyboard     a key pressed and released through SendInput reaches the
                       registered window as WM_INPUT (RIM_INPUTSINK): make code,
                       break flag, virtual key, message, no device (injected);
    input-mouse        relative moves, the wheel: lLastX/lLastY as sent (no
                       acceleration), button flags, wheel delta -- also while
                       the cursor is clipped to a tiny rectangle;
    input-kept-mouse   a low-level hook of the program that keeps every mouse
                       event: Windows XP delivers the raw input all the same,
                       the cursor stays;
    input-own-key-hook a low-level hook of the program that would keep every
                       key: Windows XP does not call it while the program is in
                       the foreground and has the raw keyboard registered;
    input-data-*       GetRawInputData's size query, too-small buffer, header
                       only, wrong header size, invalid handle;
    input-buffer       GetRawInputBuffer, including Windows XP's refusal of a
                       buffer exactly one record long (after taking it);
    nolegacy-*         RIDEV_NOLEGACY: the keyboard's and the mouse's raw
                       input arrives, their legacy messages do not (not even
                       Tab's: Windows XP lets Tab and Alt reach its Alt+Tab
                       handling, but posts no message), and do again without
                       the flag (a sample another program's window disturbed
                       is taken again, the window named);
    queue-*            Windows XP's queue status QS_RAWINPUT: GetQueueStatus
                       with XP's QS_ALLINPUT and with a bit XP refuses; raw
                       input reported as new once and as waiting until it is
                       taken; PeekMessage with XP's PM_QS_INPUT (raw input,
                       then the key's own message, a posted message left where
                       it is) and with one kind of input alone, which stands
                       for all of them on Windows XP;
                       MsgWaitForMultipleObjects waking for raw input alone;
    defrawinputproc    DefRawInputProc's return values;
    hotkey-*           a key that fires a hot key (RegisterHotKey) gives no
                       raw input, the hot key fires; with RIDEV_NOHOTKEYS the
                       hot key does not fire and the key gives raw input;
    layered-*          GetLayeredWindowAttributes, the other user32 addition
                       Steam's modules need (Chromium Embedded): a window
                       that is not layered, an invalid handle, a layered
                       window before and after SetLayeredWindowAttributes,
                       NULL pointers, a second call.

  With "listen SPEED" on the command line (SPEED: the pointer speed of the
  Mouse control panel, 1 to 20; 10 is the middle) the program instead records
  for LISTEN_SECONDS what a real mouse sends -- every WM_INPUT as one
  "RAWINPUT: MOUSE ..." line, in order, and their sum -- with that speed set,
  and puts the user's own speed back. The same movements of the same mouse must
  give the same lines on both systems, whatever the speed.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);

#ifndef _HWND_DEFINED_RAWTEST
typedef HANDLE    HWND;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR  LRESULT;
#endif
typedef LRESULT (CALLBACK *TEST_WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef struct {
    UINT cbSize, style; TEST_WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra; HINSTANCE hInstance;
    HANDLE hIcon, hCursor, hbrBackground; LPCWSTR lpszMenuName, lpszClassName; HANDLE hIconSm;
} TEST_WNDCLASSEXW;
typedef struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; LONG x, y; } TEST_MSG;
typedef struct { LONG left, top, right, bottom; } TEST_RECT;
typedef struct { LONG x, y; } TEST_POINT;

__declspec(dllimport) WORD    WINAPI RegisterClassExW(const TEST_WNDCLASSEXW *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE,
                                                     HINSTANCE, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(TEST_MSG *, HWND, UINT, UINT, UINT);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const TEST_MSG *);
__declspec(dllimport) DWORD   WINAPI GetQueueStatus(UINT);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
__declspec(dllimport) HWND    WINAPI GetDesktopWindow(void);
__declspec(dllimport) BOOL    WINAPI SystemParametersInfoW(UINT, UINT, PVOID, UINT);
__declspec(dllimport) BOOL    WINAPI ClipCursor(const TEST_RECT *);
__declspec(dllimport) BOOL    WINAPI GetCursorPos(TEST_POINT *);
__declspec(dllimport) BOOL    WINAPI SetCursorPos(int, int);
__declspec(dllimport) BOOL    WINAPI ClientToScreen(HWND, TEST_POINT *);
__declspec(dllimport) HWND    WINAPI WindowFromPoint(TEST_POINT);
__declspec(dllimport) UINT    WINAPI MapVirtualKeyW(UINT, UINT);
__declspec(dllimport) BOOL    WINAPI ShowWindow(HWND, int);
__declspec(dllimport) BOOL    WINAPI SetForegroundWindow(HWND);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI RegisterHotKey(HWND, int, UINT, UINT);
__declspec(dllimport) HWND    WINAPI GetForegroundWindow(void);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, WCHAR *, int);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND, PDWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL    WINAPI UnregisterHotKey(HWND, int);
__declspec(dllimport) BOOL    WINAPI SetWindowPos(HWND, HWND, int, int, int, int, UINT);
typedef LRESULT (CALLBACK *TEST_HOOKPROC)(int, WPARAM, LPARAM);
__declspec(dllimport) HANDLE  WINAPI SetWindowsHookExW(int, TEST_HOOKPROC, HINSTANCE, DWORD);
__declspec(dllimport) BOOL    WINAPI UnhookWindowsHookEx(HANDLE);
__declspec(dllimport) LRESULT WINAPI CallNextHookEx(HANDLE, int, WPARAM, LPARAM);

/*---------------------------------------------------------------------------
  The raw input API's structures (winuser.h, Windows XP), with explicit
  sizes so this compiles without the SDK.
---------------------------------------------------------------------------*/
typedef struct { HANDLE hDevice; DWORD dwType; } TEST_RAWINPUTDEVICELIST;           /* 8 */
typedef struct { USHORT usUsagePage, usUsage; DWORD dwFlags; HWND hwndTarget; } TEST_RAWINPUTDEVICE; /* 12 */
typedef struct { DWORD dwType, dwSize; HANDLE hDevice; WPARAM wParam; } TEST_RAWINPUTHEADER;          /* 16 */
typedef struct {
    USHORT usFlags; USHORT usButtonFlags; USHORT usButtonData; ULONG ulRawButtons;
    LONG lLastX, lLastY; ULONG ulExtraInformation;
} TEST_RAWMOUSE;   /* usFlags, (pad), union{ulButtons; {usButtonFlags, usButtonData}} ... = 24 */
typedef struct { USHORT MakeCode, Flags, Reserved, VKey; UINT Message; ULONG ExtraInformation; } TEST_RAWKEYBOARD;
typedef struct {
    TEST_RAWINPUTHEADER header;
    union { BYTE raw[24]; TEST_RAWKEYBOARD keyboard; } data;
} TEST_RAWINPUT;
typedef struct { DWORD cbSize; DWORD dwType; DWORD values[6]; } TEST_RID_DEVICE_INFO;    /* 32 */

typedef UINT (WINAPI *PFN_GetRawInputDeviceList)(TEST_RAWINPUTDEVICELIST *, PUINT, UINT);
typedef UINT (WINAPI *PFN_GetRawInputDeviceInfo)(HANDLE, UINT, PVOID, PUINT);
typedef BOOL (WINAPI *PFN_RegisterRawInputDevices)(const TEST_RAWINPUTDEVICE *, UINT, UINT);
typedef UINT (WINAPI *PFN_GetRegisteredRawInputDevices)(TEST_RAWINPUTDEVICE *, PUINT, UINT);
typedef UINT (WINAPI *PFN_GetRawInputData)(HANDLE, UINT, PVOID, PUINT, UINT);
typedef UINT (WINAPI *PFN_GetRawInputBuffer)(PVOID, PUINT, UINT);
typedef LRESULT (WINAPI *PFN_DefRawInputProc)(PVOID, INT, UINT);

static PFN_GetRawInputDeviceList        g_GetRawInputDeviceList;
static PFN_GetRawInputDeviceInfo        g_GetRawInputDeviceInfoW, g_GetRawInputDeviceInfoA;
static PFN_RegisterRawInputDevices      g_RegisterRawInputDevices;
static PFN_GetRegisteredRawInputDevices g_GetRegisteredRawInputDevices;
static PFN_GetRawInputData              g_GetRawInputData;
static PFN_GetRawInputBuffer            g_GetRawInputBuffer;
static PFN_DefRawInputProc              g_DefRawInputProc;

typedef BOOL (WINAPI *PFN_GetLayeredWindowAttributes)(HWND, DWORD *, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_SetLayeredWindowAttributes)(HWND, DWORD, BYTE, DWORD);
static PFN_GetLayeredWindowAttributes   g_GetLayeredWindowAttributes;
static PFN_SetLayeredWindowAttributes   g_SetLayeredWindowAttributes;

/* SendInput, with Windows 2000's INPUT layout (28 bytes). */
typedef struct { DWORD type; union { struct { LONG dx, dy; DWORD mouseData, dwFlags, time; ULONG_PTR extra; } mi;
                 struct { WORD wVk, wScan; DWORD dwFlags, time; ULONG_PTR extra; } ki; } u; } TEST_INPUT;
__declspec(dllimport) UINT WINAPI SendInput(UINT, TEST_INPUT *, int);

#define RIM_TYPEMOUSE        0
#define RIM_TYPEKEYBOARD     1
#define RIM_TYPEHID          2
#define RIM_INPUT            0
#define RIM_INPUTSINK        1
#define RIDI_PREPARSEDDATA   0x20000005
#define RIDI_DEVICENAME      0x20000007
#define RIDI_DEVICEINFO      0x2000000B
#define RID_INPUT            0x10000003
#define RID_HEADER           0x10000005
#define RIDEV_REMOVE         0x00000001
#define RIDEV_EXCLUDE        0x00000010
#define RIDEV_PAGEONLY       0x00000020
#define RIDEV_NOLEGACY       0x00000030
#define RIDEV_INPUTSINK      0x00000100
#define RIDEV_CAPTUREMOUSE   0x00000200
#define RIDEV_NOHOTKEYS      0x00000200
#define RIDEV_APPKEYS        0x00000400
#define RIDEV_EXINPUTSINK    0x00001000     /* Windows Vista */
#define RIDEV_DEVNOTIFY      0x00002000     /* Windows Vista */
#define WM_INPUT_            0x00FF
#define INPUT_MOUSE_         0
#define INPUT_KEYBOARD_      1
#define MOUSEEVENTF_MOVE_    0x0001
#define MOUSEEVENTF_WHEEL_   0x0800
#define KEYEVENTF_KEYUP_     0x0002
#define VK_F24_              0x87
#define PM_REMOVE_           0x0001
#define WM_KEYDOWN_          0x0100
#define WM_KEYUP_            0x0101
#define WM_MOUSEMOVE_        0x0200
#define WM_LBUTTONDOWN_      0x0201
#define WM_LBUTTONUP_        0x0202
#define WM_USER_             0x0400
#define QS_MOUSE_            0x0006
#define QS_RAWINPUT_         0x0400
#define QS_INPUT_XP          0x0407     /* QS_MOUSE | QS_KEY | QS_RAWINPUT, as Windows XP's winuser.h has it */
#define QS_ALLINPUT_XP       0x04FF
#define QS_REFUSED_BY_XP     0x0200     /* no kind of input on Windows XP */
#define WAIT_TIMEOUT_        258
#define MOUSEEVENTF_LEFTDOWN_ 0x0002
#define MOUSEEVENTF_LEFTUP_  0x0004
#define VK_TAB_              0x09
#define HWND_TOPMOST_        ((HWND)(LONG_PTR)-1)
#define SWP_NOSIZE_          0x0001
#define SWP_NOMOVE_          0x0002
#define SWP_NOACTIVATE_      0x0010
#define SWP_SHOWWINDOW_      0x0040
#define SAMPLE_ATTEMPTS      3          /* a disturbed RIDEV_NOLEGACY sample is taken again */
#define WH_KEYBOARD_LL_      13
#define WH_MOUSE_LL_         14

/*---------------------------------------------------------------------------
  Output: console + COM1 (see connectextest.c).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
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
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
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

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789abcdef";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitNamed(const char *name, LONG value) { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

static void EmitWide(const WCHAR *text, int maximum)
{
    char narrow[2];
    narrow[1] = 0;
    for (; maximum-- > 0 && *text != 0; text++) {
        narrow[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(narrow);
    }
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "RAWINPUT: PASS " : "RAWINPUT: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void Zero(void *memory, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = 0;
}

/*---------------------------------------------------------------------------
  The device list and the device information.
---------------------------------------------------------------------------*/
#define MAX_DEVICES 64
static TEST_RAWINPUTDEVICELIST g_devices[MAX_DEVICES];
static UINT g_deviceCount;

static void CheckDeviceList(void)
{
    UINT count = 0, small = 0, full, result, nullCountError, badSize, badSizeError;
    UINT i, keyboards = 0, mice = 0, hids = 0;
    BOOL handlesOk = TRUE;

    result = g_GetRawInputDeviceList(NULL, &count, sizeof(TEST_RAWINPUTDEVICELIST));
    Verdict(result == 0 && count > 0, "device-list-size");
    EmitNamed("result", (LONG)result); EmitNamed("count", (LONG)count); Emit("\r\n");

    SetLastError(0);
    badSize = g_GetRawInputDeviceList(NULL, &count, sizeof(TEST_RAWINPUTDEVICELIST) - 1);
    badSizeError = GetLastError();
    Verdict(badSize == (UINT)-1 && badSizeError == 87, "device-list-bad-size");
    EmitNamed("result", (LONG)badSize); EmitNamed("error", (LONG)badSizeError); Emit("\r\n");

    SetLastError(0);
    result = g_GetRawInputDeviceList(g_devices, &small, sizeof(TEST_RAWINPUTDEVICELIST));
    nullCountError = GetLastError();
    Verdict(result == (UINT)-1 && nullCountError == 122 && small == count, "device-list-too-small");
    EmitNamed("result", (LONG)result); EmitNamed("error", (LONG)nullCountError); EmitNamed("count", (LONG)small);
    Emit("\r\n");

    full = MAX_DEVICES;
    result = g_GetRawInputDeviceList(g_devices, &full, sizeof(TEST_RAWINPUTDEVICELIST));
    g_deviceCount = result == (UINT)-1 ? 0 : result;
    for (i = 0; i < g_deviceCount; i++) {
        if (g_devices[i].dwType == RIM_TYPEKEYBOARD) keyboards++;
        else if (g_devices[i].dwType == RIM_TYPEMOUSE) mice++;
        else if (g_devices[i].dwType == RIM_TYPEHID) hids++;
        if (g_devices[i].hDevice == NULL) handlesOk = FALSE;
    }
    Verdict(result == count && full == MAX_DEVICES && keyboards >= 1 && mice >= 1 && handlesOk, "device-list");
    EmitNamed("result", (LONG)result); EmitNamed("keyboards", (LONG)keyboards); EmitNamed("mice", (LONG)mice);
    EmitNamed("hid", (LONG)hids); Emit("\r\n");
}

static BOOL StartsWith(const WCHAR *text, const WCHAR *beginning)
{
    while (*beginning != 0 && *text == *beginning) { text++; beginning++; }
    return *beginning == 0;
}

static void CheckDeviceInfo(void)
{
    UINT i;
    BOOL namesOk = TRUE, infoOk = TRUE, ansiOk = TRUE;
    for (i = 0; i < g_deviceCount; i++) {
        WCHAR name[300];
        char ansi[300];
        TEST_RID_DEVICE_INFO info;
        UINT size = 0, result, ansiSize = 0, ansiResult, tooSmall = 4, tooSmallResult, tooSmallError, infoSize;

        result = g_GetRawInputDeviceInfoW(g_devices[i].hDevice, RIDI_DEVICENAME, NULL, &size);
        if (result != 0 || size < 8) namesOk = FALSE;
        SetLastError(0);
        tooSmallResult = g_GetRawInputDeviceInfoW(g_devices[i].hDevice, RIDI_DEVICENAME, name, &tooSmall);
        tooSmallError = GetLastError();
        if (tooSmallResult != (UINT)-1 || tooSmallError != 122 || tooSmall != size) namesOk = FALSE;
        Zero(name, sizeof(name));
        size = 300;
        result = g_GetRawInputDeviceInfoW(g_devices[i].hDevice, RIDI_DEVICENAME, name, &size);
        ansiResult = g_GetRawInputDeviceInfoA(g_devices[i].hDevice, RIDI_DEVICENAME, NULL, &ansiSize);
        if (ansiResult != 0 || ansiSize != 2 * tooSmall) ansiOk = FALSE;
        Zero(ansi, sizeof(ansi));
        ansiSize = 300;
        ansiResult = g_GetRawInputDeviceInfoA(g_devices[i].hDevice, RIDI_DEVICENAME, ansi, &ansiSize);
        if (ansiResult != tooSmall || ansi[0] != '\\') ansiOk = FALSE;
        /* an interface's link, or the name of a class device that has no interface */
        if (!StartsWith(name, L"\\??\\") && !StartsWith(name, L"\\Device\\")) namesOk = FALSE;

        Zero(&info, sizeof(info));
        info.cbSize = sizeof(info);
        infoSize = sizeof(info);
        if (g_GetRawInputDeviceInfoW(g_devices[i].hDevice, RIDI_DEVICEINFO, &info, &infoSize) != sizeof(info) ||
            info.dwType != g_devices[i].dwType)
            infoOk = FALSE;

        Emit("RAWINPUT: INFO device"); EmitNamed("index", (LONG)i); EmitNamed("type", (LONG)g_devices[i].dwType);
        EmitNamed("name-result", (LONG)result); EmitNamed("name-chars", (LONG)tooSmall);
        EmitNamed("ansi-result", (LONG)ansiResult);
        EmitNamed("v0", (LONG)info.values[0]); EmitNamed("v1", (LONG)info.values[1]);
        EmitNamed("v2", (LONG)info.values[2]); EmitNamed("v3", (LONG)info.values[3]);
        EmitNamed("v4", (LONG)info.values[4]); EmitNamed("v5", (LONG)info.values[5]);
        Emit("\r\n");
        Emit("RAWINPUT: INFO device-name "); EmitWide(name, 200); Emit("\r\n");
    }
    Verdict(g_deviceCount > 0 && namesOk, "device-name-w");
    Emit("\r\n");
    Verdict(g_deviceCount > 0 && ansiOk, "device-name-a");
    Emit("\r\n");
    Verdict(g_deviceCount > 0 && infoOk, "device-info");
    Emit("\r\n");
}

static void CheckDeviceErrors(void)
{
    TEST_RID_DEVICE_INFO info;
    UINT size = sizeof(info), badHandle, badHandleError, badCommand, badCommandError, zeroCb, zeroCbError;
    UINT preparsedSize = 0, preparsed, smallInfo = 4, smallInfoResult, smallInfoError;
    Zero(&info, sizeof(info));
    info.cbSize = sizeof(info);
    SetLastError(0);
    badHandle = g_GetRawInputDeviceInfoW((HANDLE)0x12345678, RIDI_DEVICEINFO, &info, &size);
    badHandleError = GetLastError();
    size = sizeof(info);
    SetLastError(0);
    badCommand = g_deviceCount ? g_GetRawInputDeviceInfoW(g_devices[0].hDevice, 0x12345, &info, &size) : 0;
    badCommandError = GetLastError();
    Zero(&info, sizeof(info));
    size = sizeof(info);
    SetLastError(0);
    zeroCb = g_deviceCount ? g_GetRawInputDeviceInfoW(g_devices[0].hDevice, RIDI_DEVICEINFO, &info, &size) : 0;
    zeroCbError = GetLastError();
    SetLastError(0);
    smallInfoResult = g_deviceCount ? g_GetRawInputDeviceInfoW(g_devices[0].hDevice, RIDI_DEVICEINFO, &info,
                                                               &smallInfo) : 0;
    smallInfoError = GetLastError();
    preparsed = g_deviceCount ? g_GetRawInputDeviceInfoW(g_devices[0].hDevice, RIDI_PREPARSEDDATA, NULL,
                                                         &preparsedSize) : 0;
    Verdict(badHandle == (UINT)-1, "device-errors");
    EmitNamed("bad-handle", (LONG)badHandle); EmitNamed("bad-handle-error", (LONG)badHandleError);
    EmitNamed("bad-command", (LONG)badCommand); EmitNamed("bad-command-error", (LONG)badCommandError);
    EmitNamed("zero-cbsize", (LONG)zeroCb); EmitNamed("zero-cbsize-error", (LONG)zeroCbError);
    EmitNamed("small-info", (LONG)smallInfoResult); EmitNamed("small-info-error", (LONG)smallInfoError);
    EmitNamed("small-info-size", (LONG)smallInfo);
    EmitNamed("preparsed-first", (LONG)preparsed); EmitNamed("preparsed-size", (LONG)preparsedSize);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Registration: Windows XP's verdict for each combination.
---------------------------------------------------------------------------*/
static HWND g_window, g_otherWindow;

static void TryRegister(const char *label, USHORT page, USHORT usage, DWORD flags, HWND target)
{
    TEST_RAWINPUTDEVICE device;
    BOOL result;
    DWORD error;
    device.usUsagePage = page;
    device.usUsage = usage;
    device.dwFlags = flags;
    device.hwndTarget = target;
    SetLastError(0);
    result = g_RegisterRawInputDevices(&device, 1, sizeof(device));
    error = GetLastError();
    Emit("RAWINPUT: INFO register "); Emit(label); EmitNamed("result", result); EmitNamed("error", (LONG)error);
    Emit("\r\n");
}

static UINT RegisteredCount(void)
{
    UINT count = 0;
    g_GetRegisteredRawInputDevices(NULL, &count, sizeof(TEST_RAWINPUTDEVICE));
    return count;
}

static void CheckRegistration(void)
{
    TEST_RAWINPUTDEVICE devices[8], one;
    UINT count, result, error;
    BOOL ok;

    TryRegister("mouse-0-null", 1, 2, 0, NULL);
    TryRegister("mouse-remove-null", 1, 2, RIDEV_REMOVE, NULL);
    TryRegister("mouse-remove-hwnd", 1, 2, RIDEV_REMOVE, g_window);
    TryRegister("mouse-inputsink-null", 1, 2, RIDEV_INPUTSINK, NULL);
    TryRegister("mouse-inputsink-hwnd", 1, 2, RIDEV_INPUTSINK, g_window);
    TryRegister("mouse-inputsink-desktop", 1, 2, RIDEV_INPUTSINK, GetDesktopWindow());
    TryRegister("mouse-0-other-thread-window", 1, 2, 0, g_otherWindow);
    TryRegister("mouse-nolegacy", 1, 2, RIDEV_NOLEGACY, g_window);
    TryRegister("mouse-capture-alone", 1, 2, RIDEV_CAPTUREMOUSE, g_window);
    TryRegister("mouse-capture-nolegacy", 1, 2, RIDEV_CAPTUREMOUSE | RIDEV_NOLEGACY, g_window);
    TryRegister("mouse-capture-nolegacy-null", 1, 2, RIDEV_CAPTUREMOUSE | RIDEV_NOLEGACY, NULL);
    TryRegister("keyboard-nohotkeys", 1, 6, RIDEV_NOHOTKEYS, g_window);
    TryRegister("keyboard-appkeys", 1, 6, RIDEV_APPKEYS, g_window);
    TryRegister("keyboard-appkeys-nolegacy", 1, 6, RIDEV_APPKEYS | RIDEV_NOLEGACY, g_window);
    TryRegister("keyboard-nolegacy", 1, 6, RIDEV_NOLEGACY, g_window);
    TryRegister("joystick-nolegacy", 1, 4, RIDEV_NOLEGACY, g_window);
    TryRegister("joystick-0", 1, 4, 0, g_window);
    TryRegister("page-only-usage-0", 1, 0, RIDEV_PAGEONLY, g_window);
    TryRegister("page-only-usage-2", 1, 2, RIDEV_PAGEONLY, g_window);
    TryRegister("exclude-usage-5", 1, 5, RIDEV_EXCLUDE, g_window);
    TryRegister("exclude-usage-0", 1, 0, RIDEV_EXCLUDE, g_window);
    TryRegister("page-0", 0, 2, 0, g_window);
    TryRegister("devnotify-vista", 1, 5, RIDEV_DEVNOTIFY, g_window);
    TryRegister("exinputsink-vista", 1, 5, RIDEV_EXINPUTSINK, g_window);
    TryRegister("flag-0x8", 1, 5, 0x8, g_window);
    TryRegister("flag-0x800", 1, 5, 0x800, g_window);
    TryRegister("remove-unregistered", 1, 8, RIDEV_REMOVE, NULL);

    count = 8;
    result = g_GetRegisteredRawInputDevices(devices, &count, sizeof(TEST_RAWINPUTDEVICE));
    Emit("RAWINPUT: INFO registered"); EmitNamed("result", (LONG)result); EmitNamed("count", (LONG)count);
    {
        UINT i;
        for (i = 0; result != (UINT)-1 && i < result; i++) {
            EmitNamed("page", devices[i].usUsagePage); EmitNamed("usage", devices[i].usUsage);
            EmitNamedHex("flags", devices[i].dwFlags); EmitNamed("own-window", devices[i].hwndTarget == g_window);
        }
    }
    Emit("\r\n");

    /* the registered set's size query and refusals */
    count = 0;
    SetLastError(0);
    result = g_GetRegisteredRawInputDevices(NULL, &count, sizeof(TEST_RAWINPUTDEVICE));
    error = GetLastError();
    Emit("RAWINPUT: INFO registered-size"); EmitNamed("result", (LONG)result); EmitNamed("count", (LONG)count);
    EmitNamed("error", (LONG)error);
    count = 0;
    SetLastError(0);
    result = g_GetRegisteredRawInputDevices(devices, &count, sizeof(TEST_RAWINPUTDEVICE));
    EmitNamed("too-small-result", (LONG)result); EmitNamed("too-small-error", (LONG)GetLastError());
    EmitNamed("too-small-count", (LONG)count);
    count = 8;
    SetLastError(0);
    result = g_GetRegisteredRawInputDevices(devices, &count, sizeof(TEST_RAWINPUTDEVICE) + 1);
    EmitNamed("bad-size-result", (LONG)result); EmitNamed("bad-size-error", (LONG)GetLastError());
    Emit("\r\n");

    /* cbSize and count refusals of RegisterRawInputDevices */
    one.usUsagePage = 1; one.usUsage = 2; one.dwFlags = 0; one.hwndTarget = NULL;
    SetLastError(0);
    result = g_RegisterRawInputDevices(&one, 1, sizeof(one) - 1);
    Emit("RAWINPUT: INFO register-bad-cbsize"); EmitNamed("result", (LONG)result);
    EmitNamed("error", (LONG)GetLastError());
    SetLastError(0);
    result = g_RegisterRawInputDevices(&one, 0, sizeof(one));
    EmitNamed("zero-count-result", (LONG)result); EmitNamed("zero-count-error", (LONG)GetLastError());
    SetLastError(0);
    result = g_RegisterRawInputDevices(NULL, 1, sizeof(one));
    EmitNamed("null-result", (LONG)result); EmitNamed("null-error", (LONG)GetLastError());
    Emit("\r\n");

    /* clean up everything: remove each page/usage registered above */
    {
        static const USHORT usages[][2] = { {1, 2}, {1, 6}, {1, 4}, {1, 0}, {1, 5}, {1, 8} };
        UINT i;
        for (i = 0; i < sizeof(usages) / sizeof(usages[0]); i++) {
            one.usUsagePage = usages[i][0];
            one.usUsage = usages[i][1];
            one.dwFlags = RIDEV_REMOVE | (usages[i][1] == 0 ? RIDEV_PAGEONLY : 0);
            one.hwndTarget = NULL;
            g_RegisterRawInputDevices(&one, 1, sizeof(one));
        }
    }
    ok = RegisteredCount() == 0;
    Verdict(ok, "register-cleanup");
    EmitNamed("remaining", (LONG)RegisteredCount()); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Live input through SendInput.
---------------------------------------------------------------------------*/
#define MAX_EVENTS 512
typedef struct {
    WPARAM wParam;
    TEST_RAWINPUTHEADER header;
    BYTE data[24];
    UINT sizeQuery, sizeQueryResult;
} TEST_EVENT;
static TEST_EVENT g_events[MAX_EVENTS];
static UINT g_eventCount;
static HANDLE g_lastRawInput;

/* the legacy messages the window received, for the RIDEV_NOLEGACY checks */
static UINT g_legacyF24Downs, g_legacyF24Ups, g_legacyTabDowns, g_legacyMoves, g_legacyButtons;

static VOID ResetLegacyCounts(void)
{
    g_legacyF24Downs = g_legacyF24Ups = g_legacyTabDowns = g_legacyMoves = g_legacyButtons = 0;
}

static UINT g_hotKeysFired;           /* WM_HOTKEY messages */
static UINT g_deactivations;          /* WM_ACTIVATEAPP (FALSE): another program's window was activated */

static LRESULT CALLBACK WindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == 0x0312 /* WM_HOTKEY */) g_hotKeysFired++;
    if (message == 0x001C /* WM_ACTIVATEAPP */ && wParam == FALSE) g_deactivations++;
    if (message == WM_KEYDOWN_ && wParam == VK_F24_) g_legacyF24Downs++;
    if (message == WM_KEYUP_ && wParam == VK_F24_) g_legacyF24Ups++;
    if (message == WM_KEYDOWN_ && wParam == VK_TAB_) g_legacyTabDowns++;
    if (message == WM_MOUSEMOVE_) g_legacyMoves++;
    if (message == WM_LBUTTONDOWN_ || message == WM_LBUTTONUP_) g_legacyButtons++;
    if (message == WM_INPUT_ && g_eventCount < MAX_EVENTS) {
        TEST_EVENT *event = &g_events[g_eventCount++];
        TEST_RAWINPUT input;
        UINT size = 0;
        event->wParam = wParam;
        event->sizeQueryResult = g_GetRawInputData((HANDLE)lParam, RID_INPUT, NULL, &size, sizeof(TEST_RAWINPUTHEADER));
        event->sizeQuery = size;
        Zero(&input, sizeof(input));
        size = sizeof(input);
        g_GetRawInputData((HANDLE)lParam, RID_INPUT, &input, &size, sizeof(TEST_RAWINPUTHEADER));
        event->header = input.header;
        {
            UINT i;
            for (i = 0; i < 24; i++) event->data[i] = input.data.raw[i];
        }
        g_lastRawInput = (HANDLE)lParam;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static void Pump(DWORD milliseconds)
{
    DWORD start = GetTickCount();
    TEST_MSG message;
    do {
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) {
            if (message.message == 0x0312 /* WM_HOTKEY */ && message.hwnd == NULL) g_hotKeysFired++;
            DispatchMessageW(&message);
        }
        Sleep(10);
    } while (GetTickCount() - start < milliseconds);
}

static void EnsureForeground(const char *phase);

static void SendKey(WORD virtualKey, BOOL up)
{
    TEST_INPUT input;
    Zero(&input, sizeof(input));
    input.type = INPUT_KEYBOARD_;
    input.u.ki.wVk = virtualKey;
    input.u.ki.wScan = (WORD)MapVirtualKeyW(virtualKey, 0);
    input.u.ki.dwFlags = up ? KEYEVENTF_KEYUP_ : 0;
    input.u.ki.extra = 0x5A5A;
    SendInput(1, &input, sizeof(input));
}

static void SendMouse(LONG dx, LONG dy, DWORD flags, DWORD data)
{
    TEST_INPUT input;
    Zero(&input, sizeof(input));
    input.type = INPUT_MOUSE_;
    input.u.mi.dx = dx;
    input.u.mi.dy = dy;
    input.u.mi.mouseData = data;
    input.u.mi.dwFlags = flags;
    input.u.mi.extra = 0x6B6B;
    SendInput(1, &input, sizeof(input));
}

static USHORT UshortAt(const BYTE *at) { return (USHORT)(at[0] | (at[1] << 8)); }
static LONG LongAt(const BYTE *at) { return (LONG)(at[0] | (at[1] << 8) | (at[2] << 16) | ((DWORD)at[3] << 24)); }

static void EmitEvent(const char *label, const TEST_EVENT *event)
{
    Emit("RAWINPUT: INFO "); Emit(label);
    EmitNamed("wparam", (LONG)event->wParam); EmitNamed("type", (LONG)event->header.dwType);
    EmitNamed("size", (LONG)event->header.dwSize); EmitNamed("device-null", event->header.hDevice == NULL);
    EmitNamed("header-wparam", (LONG)event->header.wParam);
    EmitNamed("size-query", (LONG)event->sizeQuery); EmitNamed("size-query-result", (LONG)event->sizeQueryResult);
    if (event->header.dwType == RIM_TYPEKEYBOARD) {
        EmitNamed("make", UshortAt(event->data)); EmitNamed("flags", UshortAt(event->data + 2));
        EmitNamedHex("vkey", UshortAt(event->data + 6)); EmitNamedHex("message", (DWORD)LongAt(event->data + 8));
        EmitNamedHex("extra", (DWORD)LongAt(event->data + 12));
    } else if (event->header.dwType == RIM_TYPEMOUSE) {
        EmitNamed("usflags", UshortAt(event->data)); EmitNamedHex("buttonflags", UshortAt(event->data + 4));
        EmitNamed("buttondata", (SHORT)UshortAt(event->data + 6)); EmitNamed("x", LongAt(event->data + 12));
        EmitNamed("y", LongAt(event->data + 16)); EmitNamedHex("extra", (DWORD)LongAt(event->data + 20));
    }
    Emit("\r\n");
}

static const TEST_EVENT *FindEvent(UINT from, DWORD type)
{
    UINT i;
    for (i = from; i < g_eventCount; i++)
        if (g_events[i].header.dwType == type) return &g_events[i];
    return NULL;
}

/*---------------------------------------------------------------------------
  Windows XP's queue status for raw input. The keyboard is registered
  (CheckLiveInput, which calls this) and the test window has the focus.
---------------------------------------------------------------------------*/
/* The messages PeekMessage takes when it is asked for these kinds of input. */
typedef struct { UINT rawInput, keys, other, firstMessage; } TEST_TAKEN;

static TEST_TAKEN TakeMessages(UINT kindsOfInput)
{
    TEST_TAKEN taken = { 0, 0, 0, 0 };
    TEST_MSG message;
    while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_ | (kindsOfInput << 16))) {
        if (taken.firstMessage == 0) taken.firstMessage = message.message;
        if (message.message == WM_INPUT_) taken.rawInput++;
        else if (message.message == WM_KEYDOWN_ || message.message == WM_KEYUP_) taken.keys++;
        else taken.other++;
        DispatchMessageW(&message);
    }
    return taken;
}

static void EmitTaken(const TEST_TAKEN *taken)
{
    EmitNamed("raw", (LONG)taken->rawInput); EmitNamed("keys", (LONG)taken->keys);
    EmitNamed("other", (LONG)taken->other); EmitNamedHex("first", taken->firstMessage);
}

static void CheckQueueStatus(void)
{
    DWORD status, again, afterwards, refusedStatus, refusedError, acceptedError, waitIdle, waitRaw;
    TEST_TAKEN taken, mouseOnly;
    TEST_MSG message;
    UINT posted = 0;

    EnsureForeground("queue");
    Pump(200);
    SetLastError(0);
    GetQueueStatus(QS_ALLINPUT_XP);
    acceptedError = GetLastError();
    SetLastError(0);
    refusedStatus = GetQueueStatus(QS_ALLINPUT_XP | QS_REFUSED_BY_XP);
    refusedError = GetLastError();
    Verdict(acceptedError == 0 && refusedStatus == 0 && refusedError == 1004, "queue-status-flags");
    EmitNamed("all-input-error", (LONG)acceptedError); EmitNamed("refused-error", (LONG)refusedError); Emit("\r\n");

    /* new once, waiting until it is taken */
    SendKey(VK_F24_, FALSE);
    Sleep(300);
    status = GetQueueStatus(QS_RAWINPUT_);
    again = GetQueueStatus(QS_RAWINPUT_);
    PostMessageW(g_window, WM_USER_, 0, 0);
    taken = TakeMessages(QS_INPUT_XP);
    afterwards = GetQueueStatus(QS_RAWINPUT_);
    Verdict(status == (QS_RAWINPUT_ | QS_RAWINPUT_ << 16) && again == QS_RAWINPUT_ << 16 && afterwards == 0,
            "queue-status-raw");
    EmitNamedHex("first", status); EmitNamedHex("second", again); EmitNamedHex("taken", afterwards); Emit("\r\n");

    /* the raw input, then the key; the posted message stays */
    while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) if (message.message == WM_USER_) posted++;
    Verdict(taken.rawInput == 1 && taken.keys == 1 && taken.other == 0 && taken.firstMessage == WM_INPUT_ && posted == 1,
            "queue-peek-input");
    EmitTaken(&taken); EmitNamed("posted-left", (LONG)posted); Emit("\r\n");

    /* asked for raw input alone, or for the mouse alone: all input */
    SendKey(VK_F24_, TRUE);
    Sleep(300);
    taken = TakeMessages(QS_RAWINPUT_);
    SendKey(VK_F24_, FALSE);
    Sleep(300);
    mouseOnly = TakeMessages(QS_MOUSE_);
    SendKey(VK_F24_, TRUE);
    Pump(200);
    Verdict(taken.rawInput == 1 && taken.keys == 1 && taken.other == 0 && taken.firstMessage == WM_INPUT_ &&
            mouseOnly.rawInput == 1 && mouseOnly.keys == 1 && mouseOnly.other == 0, "queue-peek-one-kind");
    EmitTaken(&taken); EmitTaken(&mouseOnly); Emit("\r\n");

    /* the wait: nothing, then a key */
    Pump(200);
    waitIdle = MsgWaitForMultipleObjects(0, NULL, FALSE, 200, QS_RAWINPUT_);
    SendKey(VK_F24_, FALSE);
    waitRaw = MsgWaitForMultipleObjects(0, NULL, FALSE, 2000, QS_RAWINPUT_);
    SendKey(VK_F24_, TRUE);
    Pump(300);
    Verdict(waitIdle == WAIT_TIMEOUT_ && waitRaw == 0, "queue-wait-raw");
    EmitNamed("idle", (LONG)waitIdle); EmitNamed("raw", (LONG)waitRaw); Emit("\r\n");
}

static void CheckLiveInput(void)
{
    TEST_RAWINPUTDEVICE devices[2];
    const TEST_EVENT *down, *up, *move, *wheel;
    TEST_POINT start;
    TEST_RECT clip;
    UINT first, keyboardScan = MapVirtualKeyW(VK_F24_, 0), i;
    BOOL ok;

    devices[0].usUsagePage = 1; devices[0].usUsage = 6; devices[0].dwFlags = RIDEV_INPUTSINK;
    devices[0].hwndTarget = g_window;
    devices[1].usUsagePage = 1; devices[1].usUsage = 2; devices[1].dwFlags = RIDEV_INPUTSINK;
    devices[1].hwndTarget = g_window;
    ok = g_RegisterRawInputDevices(devices, 2, sizeof(TEST_RAWINPUTDEVICE));
    Verdict(ok, "register-live"); Emit("\r\n");
    Pump(200);

    /* keyboard: F24 down and up */
    g_eventCount = 0;
    SendKey(VK_F24_, FALSE);
    SendKey(VK_F24_, TRUE);
    Pump(500);
    down = FindEvent(0, RIM_TYPEKEYBOARD);
    up = down ? FindEvent((UINT)(down - g_events) + 1, RIM_TYPEKEYBOARD) : NULL;
    for (i = 0; i < g_eventCount; i++) EmitEvent("key-event", &g_events[i]);
    ok = down != NULL && up != NULL && UshortAt(down->data + 6) == VK_F24_ && UshortAt(down->data + 2) == 0 &&
         UshortAt(up->data + 2) == 1 && LongAt(down->data + 8) == WM_KEYDOWN_ && LongAt(up->data + 8) == WM_KEYUP_ &&
         UshortAt(down->data) == keyboardScan && down->header.dwSize == 32;
    Verdict(ok, "input-keyboard"); EmitNamed("events", (LONG)g_eventCount); Emit("\r\n");
    CheckQueueStatus();

    /* mouse: two relative moves, one past the acceleration threshold, and the
       wheel, from a point in the test window's client area */
    start.x = 100;
    start.y = 80;
    ClientToScreen(g_window, &start);
    SetCursorPos(start.x, start.y);
    Pump(200);
    EnsureForeground("mouse");
    GetCursorPos(&start);
    g_eventCount = 0;
    SendMouse(3, -2, MOUSEEVENTF_MOVE_, 0);
    SendMouse(25, 0, MOUSEEVENTF_MOVE_, 0);
    SendMouse(0, 0, MOUSEEVENTF_WHEEL_, 120);
    Pump(500);
    first = 0;
    move = FindEvent(first, RIM_TYPEMOUSE);
    for (i = 0; i < g_eventCount; i++) EmitEvent("mouse-event", &g_events[i]);
    ok = move != NULL && LongAt(move->data + 12) == 3 && LongAt(move->data + 16) == -2 && UshortAt(move->data) == 0;
    if (ok) {
        const TEST_EVENT *second = FindEvent((UINT)(move - g_events) + 1, RIM_TYPEMOUSE);
        ok = second != NULL && LongAt(second->data + 12) == 25 && LongAt(second->data + 16) == 0;
        wheel = second ? FindEvent((UINT)(second - g_events) + 1, RIM_TYPEMOUSE) : NULL;
        ok = ok && wheel != NULL && UshortAt(wheel->data + 4) == 0x400 && (SHORT)UshortAt(wheel->data + 6) == 120;
    }
    Verdict(ok, "input-mouse"); EmitNamed("events", (LONG)g_eventCount); Emit("\r\n");

    /* the same moves with the cursor clipped to a 2x2 rectangle */
    clip.left = start.x - 1; clip.right = start.x + 1; clip.top = start.y - 1; clip.bottom = start.y + 1;
    ClipCursor(&clip);
    g_eventCount = 0;
    SendMouse(30, 20, MOUSEEVENTF_MOVE_, 0);
    SendMouse(-40, 5, MOUSEEVENTF_MOVE_, 0);
    Pump(500);
    ClipCursor(NULL);
    move = FindEvent(0, RIM_TYPEMOUSE);
    for (i = 0; i < g_eventCount; i++) EmitEvent("clipped-event", &g_events[i]);
    ok = move != NULL && LongAt(move->data + 12) == 30 && LongAt(move->data + 16) == 20;
    if (ok) {
        const TEST_EVENT *second = FindEvent((UINT)(move - g_events) + 1, RIM_TYPEMOUSE);
        ok = second != NULL && LongAt(second->data + 12) == -40 && LongAt(second->data + 16) == 5;
    }
    Verdict(ok, "input-mouse-clipped"); EmitNamed("events", (LONG)g_eventCount); Emit("\r\n");

    /* GetRawInputData on a handle whose message was handled: it stays valid
       until the thread removes its next message, and not after */
    {
        TEST_RAWINPUT input;
        UINT size = 8, result, error, headerSize = sizeof(TEST_RAWINPUTHEADER), stillValid;
        UINT sizeQuery = 0;
        stillValid = g_GetRawInputData(g_lastRawInput, RID_INPUT, NULL, &sizeQuery, sizeof(TEST_RAWINPUTHEADER));
        PostMessageW(g_window, WM_USER_, 0, 0);
        Pump(100);
        SetLastError(0);
        result = g_GetRawInputData(g_lastRawInput, RID_INPUT, &input, &size, sizeof(TEST_RAWINPUTHEADER));
        error = GetLastError();
        Verdict(result == (UINT)-1 && error == 6, "input-data-stale");
        EmitNamed("before-next-message", (LONG)stillValid); EmitNamed("before-size", (LONG)sizeQuery);
        EmitNamed("result", (LONG)result); EmitNamed("error", (LONG)error); EmitNamed("size", (LONG)size);
        SetLastError(0);
        result = g_GetRawInputData((HANDLE)0x12345678, RID_INPUT, &input, &headerSize, sizeof(TEST_RAWINPUTHEADER));
        EmitNamed("bad-handle-result", (LONG)result); EmitNamed("bad-handle-error", (LONG)GetLastError());
        Emit("\r\n");
    }

    /* GetRawInputBuffer: events waiting in the queue, read without dispatching */
    {
        static BYTE buffer[4096];
        UINT size = 0, result, error, count;
        g_eventCount = 0;
        SendMouse(4, 4, MOUSEEVENTF_MOVE_, 0);
        SendKey(VK_F24_, FALSE);
        SendKey(VK_F24_, TRUE);
        Sleep(300);
        SetLastError(0);
        result = g_GetRawInputBuffer(NULL, &size, sizeof(TEST_RAWINPUTHEADER));
        error = GetLastError();
        Emit("RAWINPUT: INFO input-buffer-size"); EmitNamed("result", (LONG)result); EmitNamed("size", (LONG)size);
        EmitNamed("error", (LONG)error); Emit("\r\n");
        size = sizeof(buffer);
        count = g_GetRawInputBuffer(buffer, &size, sizeof(TEST_RAWINPUTHEADER));
        Emit("RAWINPUT: INFO input-buffer"); EmitNamed("count", (LONG)count); EmitNamed("size", (LONG)size);
        if (count != (UINT)-1 && count > 0) {
            EmitNamed("first-type", (LONG)((TEST_RAWINPUTHEADER *)buffer)->dwType);
            EmitNamed("first-size", (LONG)((TEST_RAWINPUTHEADER *)buffer)->dwSize);
        }
        Emit("\r\n");
        Pump(300);
        Emit("RAWINPUT: INFO input-buffer-after-dispatch"); EmitNamed("wm-input", (LONG)g_eventCount); Emit("\r\n");
        /* a buffer exactly one mouse record (40 bytes) long */
        g_eventCount = 0;
        SendMouse(2, 2, MOUSEEVENTF_MOVE_, 0);
        Sleep(300);
        size = 40;
        SetLastError(0);
        result = g_GetRawInputBuffer(buffer, &size, sizeof(TEST_RAWINPUTHEADER));
        error = GetLastError();
        Emit("RAWINPUT: INFO input-buffer-exact"); EmitNamed("result", (LONG)result); EmitNamed("error", (LONG)error);
        EmitNamed("size", (LONG)size);
        size = sizeof(buffer);
        result = g_GetRawInputBuffer(buffer, &size, sizeof(TEST_RAWINPUTHEADER));
        EmitNamed("next-count", (LONG)result); EmitNamed("next-size", (LONG)size);
        Pump(300);
        EmitNamed("wm-input", (LONG)g_eventCount);
        Emit("\r\n");
        SetLastError(0);
        result = g_GetRawInputBuffer(buffer, NULL, sizeof(TEST_RAWINPUTHEADER));
        Emit("RAWINPUT: INFO input-buffer-errors"); EmitNamed("null-size", (LONG)result);
        EmitNamed("null-size-error", (LONG)GetLastError());
        size = sizeof(buffer);
        SetLastError(0);
        result = g_GetRawInputBuffer(buffer, &size, 15);
        EmitNamed("bad-header", (LONG)result); EmitNamed("bad-header-error", (LONG)GetLastError());
        Emit("\r\n");
    }

    devices[0].dwFlags = RIDEV_REMOVE; devices[0].hwndTarget = NULL;
    devices[1].dwFlags = RIDEV_REMOVE; devices[1].hwndTarget = NULL;
    g_RegisterRawInputDevices(devices, 2, sizeof(TEST_RAWINPUTDEVICE));
}

/*---------------------------------------------------------------------------
  The test window on top and in the foreground: the checks below need the
  keyboard's and the mouse's legacy messages to come to it, and the mouse's
  to the window under the cursor. Other programs' windows can come up while
  the test runs -- Windows 2000's "Getting Started" screen appears at every
  logon, over other windows -- so before each phase the test window is put
  back at the top of the topmost band (SetWindowPos does not need the
  foreground) and, when another window has taken the foreground, that
  window is named and the test window brought back -- allowed, this process
  having sent the last input.
---------------------------------------------------------------------------*/
static void EmitWindowClass(const char *label, HWND window)
{
    WCHAR className[64];
    DWORD processId = 0;
    className[0] = 0;
    if (window != NULL) {
        GetClassNameW(window, className, 64);
        GetWindowThreadProcessId(window, &processId);
    }
    Emit(" "); Emit(label); Emit("="); EmitWide(className, 64);
    Emit(" "); Emit(label); Emit("-own-process="); EmitDecimal(processId == GetCurrentProcessId());
}

static void RaiseTestWindow(void)
{
    SetWindowPos(g_window, HWND_TOPMOST_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_ | SWP_SHOWWINDOW_);
}

static void EnsureForeground(const char *phase)
{
    HWND foreground;
    RaiseTestWindow();
    foreground = GetForegroundWindow();
    if (foreground != g_window) {
        Emit("RAWINPUT: INFO foreground-taken phase="); Emit(phase);
        EmitWindowClass("class", foreground); Emit("\r\n");
        SetForegroundWindow(g_window);
        Pump(200);
    }
}

/*---------------------------------------------------------------------------
  RIDEV_NOLEGACY: raw input without the legacy messages.
---------------------------------------------------------------------------*/
static UINT CountEvents(DWORD type)
{
    UINT i, count = 0;
    for (i = 0; i < g_eventCount; i++)
        if (g_events[i].header.dwType == type) count++;
    return count;
}

/* TRUE when the test window is in the foreground and under the cursor at
   point, and no other program's window was activated since the sample
   began; otherwise the windows that are there instead are named. */
static BOOL SampleConditionsHold(TEST_POINT point, const char *when, int attempt)
{
    HWND foreground = GetForegroundWindow(), underCursor = WindowFromPoint(point);
    if (foreground == g_window && underCursor == g_window && g_deactivations == 0) return TRUE;
    Emit("RAWINPUT: INFO sample-disturbed when="); Emit(when); EmitNamed("attempt", attempt);
    EmitNamed("deactivated", (LONG)g_deactivations);
    EmitWindowClass("foreground", foreground); EmitWindowClass("under-cursor", underCursor); Emit("\r\n");
    return FALSE;
}

/*---------------------------------------------------------------------------
  Low-level hooks that keep every event from the rest of the system.
---------------------------------------------------------------------------*/
static UINT g_mouseEventsKept, g_keysKept;

static LRESULT CALLBACK KeepMouseEvent(int code, WPARAM wParam, LPARAM lParam)
{
    if (code != 0) return CallNextHookEx(NULL, code, wParam, lParam);
    g_mouseEventsKept++;
    return 1;
}

static LRESULT CALLBACK KeepKey(int code, WPARAM wParam, LPARAM lParam)
{
    if (code != 0) return CallNextHookEx(NULL, code, wParam, lParam);
    g_keysKept++;
    return 1;
}

static void CheckKeptEvents(void)
{
    HINSTANCE module = (HINSTANCE)GetModuleHandleW(NULL);
    HANDLE mouseHook = SetWindowsHookExW(WH_MOUSE_LL_, KeepMouseEvent, module, 0);
    HANDLE keyboardHook = SetWindowsHookExW(WH_KEYBOARD_LL_, KeepKey, module, 0);
    TEST_RAWINPUTDEVICE devices[2];
    const TEST_EVENT *move, *wheel;
    TEST_POINT before, after;
    BOOL unhooked, unhookedTwice;
    UINT i, keysKept;
    DWORD error;

    devices[0].usUsagePage = 1; devices[0].usUsage = 6; devices[0].dwFlags = RIDEV_INPUTSINK;
    devices[0].hwndTarget = g_window;
    devices[1].usUsagePage = 1; devices[1].usUsage = 2; devices[1].dwFlags = RIDEV_INPUTSINK;
    devices[1].hwndTarget = g_window;
    g_RegisterRawInputDevices(devices, 2, sizeof(TEST_RAWINPUTDEVICE));
    Pump(200);
    GetCursorPos(&before);
    g_eventCount = g_mouseEventsKept = g_keysKept = 0;
    SendMouse(6, -3, MOUSEEVENTF_MOVE_, 0);
    SendMouse(0, 0, MOUSEEVENTF_WHEEL_, 120);
    Pump(400);
    GetCursorPos(&after);
    for (i = 0; i < g_eventCount; i++) EmitEvent("kept-event", &g_events[i]);
    move = FindEvent(0, RIM_TYPEMOUSE);
    wheel = move != NULL ? FindEvent((UINT)(move - g_events) + 1, RIM_TYPEMOUSE) : NULL;
    Verdict(g_mouseEventsKept == 2 && g_eventCount == 2 && before.x == after.x && before.y == after.y &&
            move != NULL && LongAt(move->data + 12) == 6 && LongAt(move->data + 16) == -3 &&
            wheel != NULL && UshortAt(wheel->data + 4) == 0x400 && (SHORT)UshortAt(wheel->data + 6) == 120,
            "input-kept-mouse");
    EmitNamed("kept", (LONG)g_mouseEventsKept); EmitNamed("events", (LONG)g_eventCount);
    EmitNamed("cursor-moved", before.x != after.x || before.y != after.y); Emit("\r\n");

    /* the exception is for the program in the foreground */
    EnsureForeground("own-key-hook");
    g_eventCount = g_keysKept = 0;
    SendKey(VK_F24_, FALSE);
    SendKey(VK_F24_, TRUE);
    Pump(400);
    Verdict(g_keysKept == 0 && g_eventCount == 2, "input-own-key-hook");
    EmitNamed("kept", (LONG)g_keysKept); EmitNamed("events", (LONG)g_eventCount); Emit("\r\n");

    /* without the registration the same hook is called again; then it goes, once */
    devices[0].dwFlags = RIDEV_REMOVE; devices[0].hwndTarget = NULL;
    devices[1].dwFlags = RIDEV_REMOVE; devices[1].hwndTarget = NULL;
    g_RegisterRawInputDevices(devices, 2, sizeof(TEST_RAWINPUTDEVICE));
    Pump(200);
    g_eventCount = g_keysKept = 0;
    SendKey(VK_F24_, FALSE);
    SendKey(VK_F24_, TRUE);
    Pump(400);
    keysKept = g_keysKept;
    unhooked = UnhookWindowsHookEx(keyboardHook) && UnhookWindowsHookEx(mouseHook);
    SetLastError(0);
    unhookedTwice = UnhookWindowsHookEx(keyboardHook);
    error = GetLastError();
    SendKey(VK_F24_, FALSE);
    SendKey(VK_F24_, TRUE);
    Pump(200);
    Verdict(keysKept == 2 && g_eventCount == 0 && unhooked && !unhookedTwice && error == 1404 && g_keysKept == 2,
            "input-own-key-hook-later");
    EmitNamed("kept", (LONG)keysKept); EmitNamed("events", (LONG)g_eventCount); EmitNamed("unhooked", unhooked);
    EmitNamed("again", unhookedTwice); EmitNamed("error", (LONG)error); EmitNamed("kept-afterwards", (LONG)(g_keysKept - keysKept));
    Emit("\r\n");
}

/* F24 and Tab pressed and released, a move inside the window from the
   client point (x, y), a click -- each step's messages retrieved before the
   next step, so that the move's mouse-move message is not merged into the
   click; the raw and legacy input that arrived. (win32k compares a
   movement's end with the previous movement's, not with where SetCursorPos
   put the cursor: each call starts at its own point, so that every move
   really is one.) The legacy mouse messages go to the window under the
   cursor, and raw input to the foreground process: the sample is only
   meaningful while the test window is both. When another program's window
   took either place before or during the sample -- on the test machine,
   Windows 2000's "Getting Started" screen came up over the test window, and
   the sample's click, landing on its "Register Now", opened the
   Registration Wizard -- the sample is taken again, up to SAMPLE_ATTEMPTS
   times, each time the windows are named. Whether a sample was disturbed
   is judged by the foreground window, the window under the cursor and the
   test window's WM_ACTIVATEAPP alone, never by the input counted. */
static VOID SendSampleInput(int x, int y, UINT *rawKeys, UINT *rawMouse)
{
    TEST_POINT point;
    int attempt;
    point.x = x;
    point.y = y;
    ClientToScreen(g_window, &point);
    for (attempt = 1; attempt <= SAMPLE_ATTEMPTS; attempt++) {
        /* on top and in the foreground first, then the cursor: the messages
           either of them causes are retrieved before the counting starts */
        EnsureForeground("sample-input");
        SetCursorPos(point.x, point.y);
        Pump(200);
        g_deactivations = 0;
        if (!SampleConditionsHold(point, "before", attempt) && attempt < SAMPLE_ATTEMPTS) {
            Pump(1000);
            continue;
        }
        g_eventCount = 0;
        ResetLegacyCounts();
        SendKey(VK_F24_, FALSE);
        SendKey(VK_F24_, TRUE);
        SendKey(VK_TAB_, FALSE);
        SendKey(VK_TAB_, TRUE);
        Pump(300);
        SendMouse(5, 5, MOUSEEVENTF_MOVE_, 0);
        Pump(300);
        SendMouse(0, 0, MOUSEEVENTF_LEFTDOWN_, 0);
        SendMouse(0, 0, MOUSEEVENTF_LEFTUP_, 0);
        Pump(400);
        *rawKeys = CountEvents(RIM_TYPEKEYBOARD);
        *rawMouse = CountEvents(RIM_TYPEMOUSE);
        /* the move took the cursor 5 counts further: that is where it is now */
        {
            TEST_POINT now;
            GetCursorPos(&now);
            if (SampleConditionsHold(now, "after", attempt)) return;
        }
        Pump(1000);
    }
}

static void CheckNoLegacy(void)
{
    TEST_RAWINPUTDEVICE devices[2];
    UINT rawKeys, rawMouse;
    BOOL ok;

    devices[0].usUsagePage = 1; devices[0].usUsage = 6; devices[0].dwFlags = RIDEV_NOLEGACY;
    devices[0].hwndTarget = g_window;
    devices[1].usUsagePage = 1; devices[1].usUsage = 2; devices[1].dwFlags = RIDEV_NOLEGACY;
    devices[1].hwndTarget = g_window;
    ok = g_RegisterRawInputDevices(devices, 2, sizeof(TEST_RAWINPUTDEVICE));
    SendSampleInput(150, 100, &rawKeys, &rawMouse);
    ok = ok && rawKeys == 4 && rawMouse == 3 && g_legacyF24Downs == 0 && g_legacyF24Ups == 0 &&
         g_legacyTabDowns == 0 && g_legacyMoves == 0 && g_legacyButtons == 0;
    Verdict(ok, "nolegacy");
    EmitNamed("raw-keys", (LONG)rawKeys); EmitNamed("raw-mouse", (LONG)rawMouse);
    EmitNamed("f24-down", (LONG)g_legacyF24Downs); EmitNamed("f24-up", (LONG)g_legacyF24Ups);
    EmitNamed("tab-down", (LONG)g_legacyTabDowns); EmitNamed("moves", (LONG)g_legacyMoves);
    EmitNamed("buttons", (LONG)g_legacyButtons); Emit("\r\n");

    /* the same registrations without RIDEV_NOLEGACY: legacy messages again */
    devices[0].dwFlags = 0;
    devices[1].dwFlags = 0;
    ok = g_RegisterRawInputDevices(devices, 2, sizeof(TEST_RAWINPUTDEVICE));
    SendSampleInput(120, 80, &rawKeys, &rawMouse);
    ok = ok && rawKeys == 4 && rawMouse == 3 && g_legacyF24Downs == 1 && g_legacyF24Ups == 1 &&
         g_legacyTabDowns == 1 && g_legacyMoves >= 1 && g_legacyButtons == 2;
    Verdict(ok, "nolegacy-off");
    EmitNamed("raw-keys", (LONG)rawKeys); EmitNamed("raw-mouse", (LONG)rawMouse);
    EmitNamed("f24-down", (LONG)g_legacyF24Downs); EmitNamed("f24-up", (LONG)g_legacyF24Ups);
    EmitNamed("tab-down", (LONG)g_legacyTabDowns); EmitNamed("moves", (LONG)g_legacyMoves);
    EmitNamed("buttons", (LONG)g_legacyButtons); Emit("\r\n");

    devices[0].dwFlags = RIDEV_REMOVE; devices[0].hwndTarget = NULL;
    devices[1].dwFlags = RIDEV_REMOVE; devices[1].hwndTarget = NULL;
    g_RegisterRawInputDevices(devices, 2, sizeof(TEST_RAWINPUTDEVICE));
}

/*---------------------------------------------------------------------------
  Hot keys: Ctrl+Alt+F23, registered for the test window (as hot keys
  usually are: win32k counts a combination as taken by another thread only
  when a window owns it, so a window-less thread hot key of another thread
  is not one Windows 2000 lets ExUser see).
---------------------------------------------------------------------------*/
#define VK_CONTROL_      0x11
#define VK_MENU_         0x12
#define VK_F23_          0x86
#define MOD_ALT_         0x0001
#define MOD_CONTROL_     0x0002

/* Ctrl+Alt+F23 pressed and released; the keyboard records and how many of
   them were F23's (down, up). */
static VOID SendHotKeyCombination(UINT *records, UINT *f23Downs, UINT *f23Ups)
{
    UINT i;
    g_eventCount = 0;
    g_hotKeysFired = 0;
    EnsureForeground("hotkey");
    SendKey(VK_CONTROL_, FALSE);
    SendKey(VK_MENU_, FALSE);
    SendKey(VK_F23_, FALSE);
    SendKey(VK_F23_, TRUE);
    SendKey(VK_MENU_, TRUE);
    SendKey(VK_CONTROL_, TRUE);
    Pump(500);
    *records = *f23Downs = *f23Ups = 0;
    for (i = 0; i < g_eventCount; i++) {
        if (g_events[i].header.dwType != RIM_TYPEKEYBOARD) continue;
        (*records)++;
        if (UshortAt(g_events[i].data + 6) == VK_F23_) {
            if (UshortAt(g_events[i].data + 2) & 1) (*f23Ups)++; else (*f23Downs)++;
        }
    }
}

static void CheckHotKeys(void)
{
    TEST_RAWINPUTDEVICE keyboard;
    UINT records, f23Downs, f23Ups;
    BOOL registered = RegisterHotKey(g_window, 0x51, MOD_CONTROL_ | MOD_ALT_, VK_F23_);

    keyboard.usUsagePage = 1; keyboard.usUsage = 6; keyboard.dwFlags = 0; keyboard.hwndTarget = g_window;
    g_RegisterRawInputDevices(&keyboard, 1, sizeof(keyboard));
    SendHotKeyCombination(&records, &f23Downs, &f23Ups);
    Verdict(registered && g_hotKeysFired == 1 && records == 5 && f23Downs == 0 && f23Ups == 1, "hotkey-consumed");
    EmitNamed("registered", registered); EmitNamed("fired", (LONG)g_hotKeysFired); EmitNamed("records", (LONG)records);
    EmitNamed("f23-down", (LONG)f23Downs); EmitNamed("f23-up", (LONG)f23Ups); Emit("\r\n");

    keyboard.dwFlags = RIDEV_NOHOTKEYS;
    g_RegisterRawInputDevices(&keyboard, 1, sizeof(keyboard));
    SendHotKeyCombination(&records, &f23Downs, &f23Ups);
    Verdict(registered && g_hotKeysFired == 0 && records == 6 && f23Downs == 1 && f23Ups == 1, "hotkey-nohotkeys");
    EmitNamed("fired", (LONG)g_hotKeysFired); EmitNamed("records", (LONG)records);
    EmitNamed("f23-down", (LONG)f23Downs); EmitNamed("f23-up", (LONG)f23Ups); Emit("\r\n");

    keyboard.dwFlags = RIDEV_REMOVE; keyboard.hwndTarget = NULL;
    g_RegisterRawInputDevices(&keyboard, 1, sizeof(keyboard));
    if (registered) UnregisterHotKey(g_window, 0x51);
}

/*---------------------------------------------------------------------------
  GetLayeredWindowAttributes.
---------------------------------------------------------------------------*/
#define WS_EX_LAYERED_     0x00080000
#define WS_POPUP_          0x80000000
#define LWA_COLORKEY_      0x00000001
#define LWA_ALPHA_         0x00000002
#define GWL_EXSTYLE_       (-20)
__declspec(dllimport) LONG WINAPI SetWindowLongW(HWND, int, LONG);

static void CheckLayeredAttributes(const WCHAR *className)
{
    DWORD key = 0xEEEEEEEE, flags = 0xEEEEEEEE, error;
    BYTE alpha = 0xEE;
    BOOL result, setResult;
    HWND layered = CreateWindowExW(WS_EX_LAYERED_, className, className, WS_POPUP_, 10, 10, 50, 50, NULL, NULL,
                                   GetModuleHandleW(NULL), NULL);

    SetLastError(0);
    result = g_GetLayeredWindowAttributes(g_window, &key, &alpha, &flags);
    error = GetLastError();
    Verdict(!result && error == 87, "layered-not-layered");
    EmitNamed("result", result); EmitNamed("error", (LONG)error); Emit("\r\n");

    SetLastError(0);
    result = g_GetLayeredWindowAttributes((HWND)0x12345678, &key, &alpha, &flags);
    error = GetLastError();
    Verdict(!result && error == 1400, "layered-invalid-window");
    EmitNamed("result", result); EmitNamed("error", (LONG)error); Emit("\r\n");

    SetLastError(0x5A5A);
    result = g_GetLayeredWindowAttributes(layered, &key, &alpha, &flags);
    error = GetLastError();
    Verdict(layered != NULL && !result && error == 0x5A5A, "layered-before-set");   /* no error of its own */
    EmitNamed("result", result); EmitNamed("error", (LONG)error); Emit("\r\n");

    setResult = g_SetLayeredWindowAttributes(layered, 0x00030201, 128, LWA_COLORKEY_ | LWA_ALPHA_);
    key = flags = 0xEEEEEEEE; alpha = 0xEE;
    result = g_GetLayeredWindowAttributes(layered, &key, &alpha, &flags);
    Verdict(setResult && result && key == 0x00030201 && alpha == 128 && flags == (LWA_COLORKEY_ | LWA_ALPHA_),
            "layered-after-set");
    EmitNamed("set", setResult); EmitNamed("result", result); EmitNamedHex("key", key); EmitNamed("alpha", alpha);
    EmitNamedHex("flags", flags); Emit("\r\n");

    setResult = g_SetLayeredWindowAttributes(layered, 0x00112233, 200, LWA_ALPHA_);
    key = flags = 0xEEEEEEEE; alpha = 0xEE;
    result = g_GetLayeredWindowAttributes(layered, NULL, &alpha, NULL);
    Verdict(setResult && result && alpha == 200, "layered-null-pointers");
    EmitNamed("set", setResult); EmitNamed("result", result); EmitNamed("alpha", alpha);
    result = g_GetLayeredWindowAttributes(layered, &key, NULL, &flags);
    EmitNamed("result2", result); EmitNamedHex("key", key); EmitNamedHex("flags", flags); Emit("\r\n");

    /* the style taken away: not layered any more */
    SetWindowLongW(layered, GWL_EXSTYLE_, 0);
    SetLastError(0);
    result = g_GetLayeredWindowAttributes(layered, &key, &alpha, &flags);
    error = GetLastError();
    Verdict(!result && error == 87, "layered-style-removed");
    EmitNamed("result", result); EmitNamed("error", (LONG)error); Emit("\r\n");
    DestroyWindow(layered);
}

/*---------------------------------------------------------------------------
  Setup and run.
---------------------------------------------------------------------------*/
/* The functions are looked up in user32, as applications find them. A
   development build made with -DRAWINPUT_TEST_MODULE=L"ExUser.dll" looks
   them up in that module instead -- a newly built ExUser.dll beside the test,
   on a machine whose installed USER32.DLL does not forward to it yet. */
static BOOL ResolveFunctions(void)
{
#ifdef RAWINPUT_TEST_MODULE
    static const WCHAR user32Name[] = RAWINPUT_TEST_MODULE;
#else
    static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
#endif
    HMODULE user32 = LoadLibraryW(user32Name);
#define RESOLVE(variable, type, name) \
    variable = (type)GetProcAddress(user32, name); \
    if (variable == NULL) { Emit("RAWINPUT: FAIL resolve "); Emit(name); Emit("\r\n"); g_failed++; }
    RESOLVE(g_GetRawInputDeviceList, PFN_GetRawInputDeviceList, "GetRawInputDeviceList");
    RESOLVE(g_GetRawInputDeviceInfoW, PFN_GetRawInputDeviceInfo, "GetRawInputDeviceInfoW");
    RESOLVE(g_GetRawInputDeviceInfoA, PFN_GetRawInputDeviceInfo, "GetRawInputDeviceInfoA");
    RESOLVE(g_RegisterRawInputDevices, PFN_RegisterRawInputDevices, "RegisterRawInputDevices");
    RESOLVE(g_GetRegisteredRawInputDevices, PFN_GetRegisteredRawInputDevices, "GetRegisteredRawInputDevices");
    RESOLVE(g_GetRawInputData, PFN_GetRawInputData, "GetRawInputData");
    RESOLVE(g_GetRawInputBuffer, PFN_GetRawInputBuffer, "GetRawInputBuffer");
    RESOLVE(g_DefRawInputProc, PFN_DefRawInputProc, "DefRawInputProc");
    RESOLVE(g_GetLayeredWindowAttributes, PFN_GetLayeredWindowAttributes, "GetLayeredWindowAttributes");
    RESOLVE(g_SetLayeredWindowAttributes, PFN_SetLayeredWindowAttributes, "SetLayeredWindowAttributes");
#undef RESOLVE
    return g_failed == 0;
}

/*---------------------------------------------------------------------------
  "listen SPEED": what a real mouse sends.
---------------------------------------------------------------------------*/
#define LISTEN_SECONDS       25
#define SPI_GETMOUSESPEED_   0x0070
#define SPI_SETMOUSESPEED_   0x0071

/* The number behind " listen " on the command line; 0 without one. */
static int ListeningSpeed(void)
{
    static const WCHAR word[] = { ' ','l','i','s','t','e','n',' ', 0 };
    const WCHAR *at;
    for (at = GetCommandLineW(); *at != 0; at++) {
        int matched = 0, speed = 0;
        while (word[matched] != 0 && at[matched] == word[matched]) matched++;
        if (word[matched] != 0) continue;
        for (at += matched; *at >= '0' && *at <= '9'; at++) speed = speed * 10 + (*at - '0');
        return speed;
    }
    return 0;
}

static void ListenToMouse(int speed)
{
    TEST_RAWINPUTDEVICE device;
    int usersSpeed = 10, speedSet = 0;
    LONG sumX = 0, sumY = 0;
    UINT i;

    SystemParametersInfoW(SPI_GETMOUSESPEED_, 0, &usersSpeed, 0);
    SystemParametersInfoW(SPI_SETMOUSESPEED_, 0, (PVOID)(ULONG_PTR)speed, 0);
    SystemParametersInfoW(SPI_GETMOUSESPEED_, 0, &speedSet, 0);
    device.usUsagePage = 1; device.usUsage = 2; device.dwFlags = RIDEV_INPUTSINK; device.hwndTarget = g_window;
    g_RegisterRawInputDevices(&device, 1, sizeof(device));
    EnsureForeground("listen");
    Pump(300);
    g_eventCount = 0;
    Emit("RAWINPUT: LISTENING"); EmitNamed("speed", speedSet); Emit("\r\n");
    Pump(LISTEN_SECONDS * 1000);
    SystemParametersInfoW(SPI_SETMOUSESPEED_, 0, (PVOID)(ULONG_PTR)usersSpeed, 0);
    for (i = 0; i < g_eventCount; i++) {
        const TEST_EVENT *event = &g_events[i];
        if (event->header.dwType != RIM_TYPEMOUSE) continue;
        Emit("RAWINPUT: MOUSE"); EmitNamed("x", LongAt(event->data + 12)); EmitNamed("y", LongAt(event->data + 16));
        EmitNamed("absolute", UshortAt(event->data)); EmitNamedHex("buttons", UshortAt(event->data + 4));
        EmitNamed("wheel", (SHORT)UshortAt(event->data + 6)); EmitNamed("device-null", event->header.hDevice == NULL);
        Emit("\r\n");
        sumX += LongAt(event->data + 12);
        sumY += LongAt(event->data + 16);
    }
    Emit("RAWINPUT: LISTENED"); EmitNamed("events", (LONG)g_eventCount); EmitNamed("sum-x", sumX);
    EmitNamed("sum-y", sumY); Emit("\r\n");
}

static int RunChecks(void)
{
    static const WCHAR className[] = { 'R','a','w','I','n','p','u','t','T','e','s','t', 0 };
    TEST_WNDCLASSEXW windowClass;

    if (!ResolveFunctions()) {
        Emit("RAWINPUT: RESULT pass=0 fail="); EmitDecimal(g_failed); Emit("\r\n");
        return g_failed;
    }
    Zero(&windowClass, sizeof(windowClass));
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = WindowProcedure;
    windowClass.hInstance = GetModuleHandleW(NULL);
    windowClass.lpszClassName = className;
    RegisterClassExW(&windowClass);
    /* Topmost, so that no other program's window (Windows 2000's "Getting
       Started" screen, for one) lies over it where the mouse is moved. */
    g_window = CreateWindowExW(0x00000008 /* WS_EX_TOPMOST */, className, className,
                               0x00CF0000 /* WS_OVERLAPPEDWINDOW */, 100, 100, 300, 200,
                               NULL, NULL, windowClass.hInstance, NULL);
    /* a window of the console host's thread: owned by another process */
    {
        typedef HWND (WINAPI *PFN_GetConsoleWindow)(void);
        static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
        PFN_GetConsoleWindow getConsoleWindow =
            (PFN_GetConsoleWindow)GetProcAddress(GetModuleHandleW(kernel32Name), "GetConsoleWindow");
        g_otherWindow = getConsoleWindow ? getConsoleWindow() : NULL;
        if (g_otherWindow == NULL) g_otherWindow = GetDesktopWindow();
    }
    ShowWindow(g_window, 5 /* SW_SHOW */);
    SetForegroundWindow(g_window);
    Pump(300);

    if (ListeningSpeed() != 0) {
        ListenToMouse(ListeningSpeed());
        DestroyWindow(g_window);
        return 0;
    }
    CheckDeviceList();
    CheckDeviceInfo();
    CheckDeviceErrors();
    CheckRegistration();
    CheckLiveInput();
    CheckKeptEvents();
    CheckNoLegacy();
    CheckHotKeys();
    CheckLayeredAttributes(className);
    {
        LRESULT good = g_DefRawInputProc(NULL, 0, sizeof(TEST_RAWINPUTHEADER));
        LRESULT bad = g_DefRawInputProc(NULL, 0, sizeof(TEST_RAWINPUTHEADER) - 1);
        Verdict(good == 0 && bad == -1, "defrawinputproc");
        EmitNamed("good", (LONG)good); EmitNamed("bad", (LONG)bad); Emit("\r\n");
    }

    DestroyWindow(g_window);
    Emit("RAWINPUT: RESULT pass="); EmitDecimal(g_passed); Emit(" fail="); EmitDecimal(g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void) { ExitProcess((UINT)RunChecks()); }
