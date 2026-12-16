/*===========================================================================
  powerbuttontest.c -- PWRBTN.EXE: the power button asks the programs before
                       Windows shuts down, as on Windows XP.

  Windows 2000 powered the machine off at once when the ACPI power button was
  pressed (its winlogon called NtSetSystemPowerState for the power policy's
  "Power off"): no program was told, unsaved work was lost. Windows XP ends
  the session first, as Start > Turn Off Computer does, and a program may
  refuse. ExWinlogon (modules/exwinlogon/exwinlogon_power.c) gives Windows
  2000 XP's behaviour.

  What it does: creates a top-level window, prints "PWRBTN: READY" and waits
  (up to four minutes) for the session's end to be asked. The acceptance
  harness then presses the power button (QMP system_powerdown). The window
  answers WM_QUERYENDSESSION with FALSE -- a program with unsaved work -- so
  Windows must stay up:
    "PWRBTN: PASS asked before shutdown (WM_QUERYENDSESSION lParam=...)"
    "PWRBTN: PASS shutdown cancelled when refused (WM_ENDSESSION FALSE)"
  or, after the wait, "PWRBTN: FAIL never asked". "PWRBTN: RESULT pass=<n>
  fail=<m>" ends the output (exit code: failures). COM1 and the console,
  hand-formatted (no C runtime). On Windows 2000 without ExWinlogon the
  machine is off three seconds after the press, so no RESULT line comes.
===========================================================================*/
#include "excore.h"

typedef HANDLE HWND;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);

typedef struct {
    UINT style; PVOID wndProc; INT classExtra, windowExtra; HMODULE instance; HANDLE icon, cursor, background;
    LPCWSTR menuName, className;
} WINDOW_CLASS_W;
typedef struct { HWND window; UINT message; ULONG_PTR wParam; LONG_PTR lParam; DWORD time; LONG x, y; } WINDOW_MESSAGE;

__declspec(dllimport) WORD     WINAPI RegisterClassW(const WINDOW_CLASS_W *);
__declspec(dllimport) HWND     WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, INT, INT, INT, INT, HWND,
                                                      HANDLE, HMODULE, PVOID);
__declspec(dllimport) LONG_PTR WINAPI DefWindowProcW(HWND, UINT, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL     WINAPI PeekMessageW(WINDOW_MESSAGE *, HWND, UINT, UINT, UINT);
__declspec(dllimport) LONG_PTR WINAPI DispatchMessageW(const WINDOW_MESSAGE *);
__declspec(dllimport) DWORD    WINAPI MsgWaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD, DWORD);

#define OPEN_EXISTING_        3UL
#define GENERIC_WRITE_        0x40000000UL
#define WM_QUERYENDSESSION_   0x0011
#define WM_ENDSESSION_        0x0016
#define PM_REMOVE_            1UL
#define QS_ALLINPUT_          0x04FFUL
#define WAIT_MILLISECONDS     240000UL

static char  g_line[256];
static DWORD g_lineLength;
static int   g_passed, g_failed;
static BOOL  g_asked, g_endedRefused;

static void Put(const char *text) { while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++; }

static void PutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    int shift;
    Put("0x");
    for (shift = 28; shift >= 0; shift -= 4) { char one[2]; one[0] = digits[(value >> shift) & 15]; one[1] = 0; Put(one); }
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void EndLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    Put("\r\n");
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, g_line, g_lineLength, &written, NULL); CloseHandle(port); }
    g_lineLength = 0;
}

static LONG_PTR WINAPI WindowProcedure(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam)
{
    if (message == WM_QUERYENDSESSION_) {
        if (!g_asked) {
            g_asked = TRUE;
            g_passed++;
            Put("PWRBTN: PASS asked before shutdown (WM_QUERYENDSESSION lParam="); PutHex((DWORD)lParam); Put(")");
            EndLine();
        }
        return FALSE;                      /* a program with unsaved work: not now */
    }
    if (message == WM_ENDSESSION_) {
        if (wParam == FALSE) g_endedRefused = TRUE;
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

void __stdcall start(void)
{
    static const WCHAR className[] = L"ExPowerButtonTestWindow";
    WINDOW_CLASS_W windowClass;
    WINDOW_MESSAGE message;
    HWND window = NULL;
    DWORD started;

    windowClass.style = 0; windowClass.wndProc = (PVOID)WindowProcedure; windowClass.classExtra = 0;
    windowClass.windowExtra = 0; windowClass.instance = NULL; windowClass.icon = NULL; windowClass.cursor = NULL;
    windowClass.background = NULL; windowClass.menuName = NULL; windowClass.className = className;
    if (RegisterClassW(&windowClass) != 0)
        window = CreateWindowExW(0, className, className, 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (window == NULL) {
        g_failed++;
        Put("PWRBTN: FAIL no window"); EndLine();
    } else {
        Put("PWRBTN: READY"); EndLine();
        started = GetTickCount();
        while (GetTickCount() - started < WAIT_MILLISECONDS && !(g_asked && g_endedRefused)) {
            while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) DispatchMessageW(&message);
            MsgWaitForMultipleObjects(0, NULL, FALSE, 500, QS_ALLINPUT_);
        }
        if (!g_asked) { g_failed++; Put("PWRBTN: FAIL never asked"); EndLine(); }
        else if (g_endedRefused) { g_passed++; Put("PWRBTN: PASS shutdown cancelled when refused (WM_ENDSESSION FALSE)"); EndLine(); }
        else { g_failed++; Put("PWRBTN: FAIL no WM_ENDSESSION after the refusal"); EndLine(); }
    }
    Put("PWRBTN: RESULT pass="); PutDecimal((DWORD)g_passed);
    Put(" fail="); PutDecimal((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
