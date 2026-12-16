/*===========================================================================
  exwinlogon_power.c -- the power button shuts Windows 2000 down as Windows
                        XP does: the programs are asked first, so a document
                        with unsaved changes gets its "Save changes?" and the
                        user can still cancel.

  WHAT WINDOWS 2000 DOES (seen live with breakpoints in its kernel and win32k)
  ---------------------------------------------------------------------------
  The power button's action in Power Options ("Power off") is the kernel's
  policy PowerActionShutdownOff. On a press the kernel hands the action to
  win32k, win32k to winlogon's SAS window as WM_LOGONNOTIFY(4, &request)
  (request: action, minimum system state, flags -- here 6, 1, 0x20000003:
  POWER_ACTION_QUERY_ALLOWED | UI_ALLOWED | LOCK_CONSOLE), and winlogon
  (5.0.2195.6997, its WM_LOGONNOTIFY case 4, @ 0x01016395) shows "shutting
  down" and calls NtSetSystemPowerState(6, 1, 0x20000003) at once. The
  kernel powers the machine off: no program is told, unsaved work is lost
  (the lab VM was off three seconds after the press, Notepad's text gone).

  WHAT WINDOWS XP DOES
  --------------------
  The same press on Windows XP SP3 ends the session the way Start > Turn Off
  Computer > Turn Off does: every program gets WM_QUERYENDSESSION, Notepad
  asks whether to save, and Cancel keeps Windows running; no
  NtSetSystemPowerState / NtShutdownSystem call is made before that (seen
  live: nothing for 60 seconds while Notepad waited). XP's power options give
  the button a user-mode event (POWER_USER_NOTIFY_SHUTDOWN), which winlogon
  turns into that orderly shutdown (SasPowerEvent -> ShellACPIPowerButton-
  Pressed); XP's winlogon calls NtSetSystemPowerState directly only for the
  sleep states and for what the kernel decides alone.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's winlogon has the orderly shutdown too: Start > Shut Down
  reaches it as WM_LOGONNOTIFY(LOGON_LOGOFF = 0, EWX_SHUTDOWN | EWX_POWEROFF)
  from csrss (seen live: wParam 0, lParam 9), and winlogon then ends the
  user's session -- asking every program -- and powers off. ExWinlogon puts
  a window procedure in front of winlogon's SAS window (class "SAS window
  class", which winlogon names the same in every language) and, while a user
  is logged on, turns a shutdown request of the power policy that allows
  queries and is not critical into that same request:
      PowerActionShutdown       -> EWX_SHUTDOWN
      PowerActionShutdownReset  -> EWX_SHUTDOWN | EWX_REBOOT
      PowerActionShutdownOff    -> EWX_SHUTDOWN | EWX_POWEROFF
  Every other request -- standby, hibernation, a critical action (a battery
  that is running out), a request with no one logged on (there is no program
  to ask) -- goes to winlogon's own handler as before.
===========================================================================*/
#include "excore.h"
#include "exwinlogon.h"

typedef HANDLE HWND;
typedef LONG_PTR (WINAPI *WINDOW_PROCEDURE)(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam);

typedef struct {                       /* THREADENTRY32 */
    DWORD dwSize;
    DWORD cntUsage;
    DWORD th32ThreadID;
    DWORD th32OwnerProcessID;
    LONG  tpBasePri;
    LONG  tpDeltaPri;
    DWORD dwFlags;
} THREAD_ENTRY;

__declspec(dllimport) HANDLE   WINAPI CreateToolhelp32Snapshot(DWORD flags, DWORD processId);
__declspec(dllimport) BOOL     WINAPI Thread32First(HANDLE snapshot, THREAD_ENTRY *entry);
__declspec(dllimport) BOOL     WINAPI Thread32Next(HANDLE snapshot, THREAD_ENTRY *entry);
__declspec(dllimport) BOOL     WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD    WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL     WINAPI IsBadReadPtr(const void *pointer, ULONG_PTR bytes);
__declspec(dllimport) LONG     WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                 LONG comparand);
__declspec(dllimport) LONG     WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) BOOL     WINAPI EnumThreadWindows(DWORD threadId, BOOL (WINAPI *callback)(HWND, LONG_PTR),
                                                        LONG_PTR parameter);
__declspec(dllimport) INT      WINAPI GetClassNameW(HWND window, LPWSTR name, INT capacity);
__declspec(dllimport) LONG     WINAPI SetWindowLongW(HWND window, INT index, LONG value);
__declspec(dllimport) LONG     WINAPI GetWindowLongW(HWND window, INT index);
__declspec(dllimport) LONG_PTR WINAPI CallWindowProcW(WINDOW_PROCEDURE procedure, HWND window, UINT message,
                                                      ULONG_PTR wParam, LONG_PTR lParam);
__declspec(dllimport) BOOL     WINAPI PostMessageW(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam);

#define TH32CS_SNAPTHREAD_             0x00000004UL
#define GWL_WNDPROC_                   (-4)

/* winlogon's private message and the two notifications used here (the codes
   Windows 2000's winlogon dispatches on: LOGON_LOGOFF is what csrss posts for
   ExitWindowsEx, 4 the power policy's system-power-state request). */
#define WM_LOGONNOTIFY_                0x004C
#define LOGON_LOGOFF_                  0
#define LOGON_POWER_STATE_REQUEST      4

/* POWER_ACTION (ntpoapi.h) and the POWER_ACTION_* flags. */
#define POWER_ACTION_SHUTDOWN          4
#define POWER_ACTION_SHUTDOWN_RESET    5
#define POWER_ACTION_SHUTDOWN_OFF      6
#define POWER_ACTION_QUERY_ALLOWED     0x00000001UL
#define POWER_ACTION_CRITICAL          0x80000000UL

/* ExitWindowsEx's flags (winuser.h). */
#define EWX_SHUTDOWN_                  0x00000001UL
#define EWX_REBOOT_                    0x00000002UL
#define EWX_POWEROFF_                  0x00000008UL

/* What the power policy asks winlogon for (lParam of request 4). */
typedef struct {
    DWORD Action;                      /* POWER_ACTION         */
    DWORD MinimumSystemState;          /* SYSTEM_POWER_STATE   */
    DWORD Flags;                       /* POWER_ACTION_* flags */
} POWER_STATE_REQUEST;

static WINDOW_PROCEDURE volatile g_winlogonSasProcedure;   /* winlogon's own */
static HWND volatile             g_sasWindow;
static LONG volatile             g_userLoggedOn;

/* The ExitWindowsEx request of Start > Shut Down that matches the power
   policy's request, or FALSE when the request is not one to turn into it. */
static BOOL OrderlyShutdownFor(const POWER_STATE_REQUEST *request, DWORD *exitFlags)
{
    if ((request->Flags & POWER_ACTION_CRITICAL) != 0) return FALSE;       /* no time to ask */
    if ((request->Flags & POWER_ACTION_QUERY_ALLOWED) == 0) return FALSE;  /* asking not allowed */
    switch (request->Action) {
    case POWER_ACTION_SHUTDOWN:       *exitFlags = EWX_SHUTDOWN_;                  return TRUE;
    case POWER_ACTION_SHUTDOWN_RESET: *exitFlags = EWX_SHUTDOWN_ | EWX_REBOOT_;    return TRUE;
    case POWER_ACTION_SHUTDOWN_OFF:   *exitFlags = EWX_SHUTDOWN_ | EWX_POWEROFF_;  return TRUE;
    default:                          return FALSE;                                /* sleep states */
    }
}

static LONG_PTR WINAPI SasWindowProcedure(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam)
{
    if (message == WM_LOGONNOTIFY_ && wParam == LOGON_POWER_STATE_REQUEST && lParam != 0 &&
        InterlockedCompareExchange(&g_userLoggedOn, 0, 0) != 0 &&
        !IsBadReadPtr((const void *)lParam, sizeof(POWER_STATE_REQUEST))) {
        DWORD exitFlags;
        if (OrderlyShutdownFor((const POWER_STATE_REQUEST *)lParam, &exitFlags)) {
            /* Windows XP: end the session as Start > Shut Down does, asking
               every program; winlogon powers off once it has ended. */
            PostMessageW(window, WM_LOGONNOTIFY_, LOGON_LOGOFF_, (LONG_PTR)exitFlags);
            return 0;
        }
    }
    return CallWindowProcW(g_winlogonSasProcedure, window, message, wParam, lParam);
}

/* EnumThreadWindows: winlogon's SAS window, by its class name. */
static BOOL WINAPI FindSasWindow(HWND window, LONG_PTR found)
{
    static const WCHAR sasClass[] = L"SAS window class";
    WCHAR className[32];
    int length = GetClassNameW(window, className, sizeof(className) / sizeof(className[0]));
    int i;
    if (length != (int)(sizeof(sasClass) / sizeof(WCHAR)) - 1) return TRUE;
    for (i = 0; i < length; i++) if (className[i] != sasClass[i]) return TRUE;
    *(HWND *)found = window;
    return FALSE;                                     /* stop: found */
}

/* Puts SasWindowProcedure in front of winlogon's SAS window, once. */
static void SubclassSasWindow(void)
{
    THREAD_ENTRY entry;
    HANDLE snapshot;
    HWND sasWindow = NULL;
    DWORD process = GetCurrentProcessId();
    LONG previous;

    if (g_sasWindow != NULL) return;
    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD_, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return;
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32OwnerProcessID == process)
                EnumThreadWindows(entry.th32ThreadID, FindSasWindow, (LONG_PTR)&sasWindow);
            entry.dwSize = sizeof(entry);
        } while (sasWindow == NULL && Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    if (sasWindow == NULL) return;
    if (InterlockedCompareExchange((LONG volatile *)&g_sasWindow, (LONG)(ULONG_PTR)sasWindow, 0) != 0) return;

    /* The window's procedure stays winlogon's until the new one is set; the
       original is recorded before any message can reach the new one. */
    InterlockedExchange((LONG volatile *)&g_winlogonSasProcedure, GetWindowLongW(sasWindow, GWL_WNDPROC_));
    if (g_winlogonSasProcedure == NULL) { InterlockedExchange((LONG volatile *)&g_sasWindow, 0); return; }
    previous = SetWindowLongW(sasWindow, GWL_WNDPROC_, (LONG)(ULONG_PTR)SasWindowProcedure);
    if (previous == 0) InterlockedExchange((LONG volatile *)&g_sasWindow, 0);   /* refused: try again later */
    else if ((WINDOW_PROCEDURE)(ULONG_PTR)previous != g_winlogonSasProcedure)
        InterlockedExchange((LONG volatile *)&g_winlogonSasProcedure, previous);
}

void ExWinlogonPowerUserLoggedOn(void)
{
    InterlockedExchange(&g_userLoggedOn, 1);
    SubclassSasWindow();
}

void ExWinlogonPowerUserLoggedOff(void)
{
    InterlockedExchange(&g_userLoggedOn, 0);
}
