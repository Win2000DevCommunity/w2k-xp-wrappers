/*===========================================================================
  exuser_session.c -- WTSRegisterSessionNotification / WTSUnRegisterSession-
                      Notification: WM_WTSSESSION_CHANGE to a window when a
                      user logs on, logs off, locks or unlocks the
                      workstation, as on Windows XP.

  WHAT WINDOWS XP DOES (wtsapi32 5.1.2600.5512)
  ---------------------------------------------
    WTSRegisterSessionNotification(hWnd, dwFlags)            @ 0x76f51e6e
      not a window: ERROR_INVALID_PARAMETER; a window of another process:
      ERROR_WINDOW_OF_OTHER_THREAD; dwFlags neither NOTIFY_FOR_THIS_SESSION
      (0) nor NOTIFY_FOR_ALL_SESSIONS (1): ERROR_INVALID_PARAMETER; else the
      window is registered with termsrv (WinStationRegisterConsole-
      Notification).
    WTSUnRegisterSessionNotification(hWnd)                   @ 0x76f51ece
      the same two window checks, then the registration is dropped.
  termsrv then posts WM_WTSSESSION_CHANGE (wParam: WTS_SESSION_LOGON, ...;
  lParam: the session) to each registered window -- for the events of its
  own session, or of every session with NOTIFY_FOR_ALL_SESSIONS.

  HOW IT IS DONE HERE
  -------------------
  The checks are XP's. The registrations are kept in this process; the
  events come from ExWinlogon (ExWrapper's winlogon notification package)
  through ExCore's record (include/exsession.h), which calls back here on its
  watcher thread, and each registered window that still exists gets the
  message posted. A window that no longer exists is dropped, as termsrv drops
  the windows of a process that has gone.
===========================================================================*/
#include "excore.h"
#include "exsession.h"

typedef HANDLE HWND;

__declspec(dllimport) BOOL   WINAPI IsWindow(HWND window);
__declspec(dllimport) DWORD  WINAPI GetWindowThreadProcessId(HWND window, DWORD *processId);
__declspec(dllimport) BOOL   WINAPI PostMessageW(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL   WINAPI ProcessIdToSessionId(DWORD processId, DWORD *sessionId);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                               LONG comparand);
__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD milliseconds);

#define NOTIFY_FOR_THIS_SESSION_          0
#define NOTIFY_FOR_ALL_SESSIONS_          1
#define ERROR_INVALID_PARAMETER_          87UL
#define ERROR_WINDOW_OF_OTHER_THREAD_     1408UL   /* 0x580 */
#define ERROR_NOT_ENOUGH_MEMORY_          8UL
#define MAXIMUM_REGISTERED_WINDOWS        256

typedef struct {
    HWND  window;
    DWORD flags;
} REGISTERED_WINDOW;

static REGISTERED_WINDOW g_registered[MAXIMUM_REGISTERED_WINDOWS];
static LONG volatile     g_registeredCount;
static LONG volatile     g_registrationLock;      /* 0 free, 1 taken (short sections only) */
static LONG volatile     g_watching;

static void LockRegistrations(void)
{
    ExSpinLockAcquire(&g_registrationLock);             /* excore.h: never starves the holder */
}

static void UnlockRegistrations(void)
{
    InterlockedExchange(&g_registrationLock, 0);
}

/* XP's two window checks; FALSE with the last error set when one fails. */
static BOOL IsOwnWindow(HWND window)
{
    DWORD owner = 0;
    if (!IsWindow(window)) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    GetWindowThreadProcessId(window, &owner);
    if (owner != GetCurrentProcessId()) { SetLastError(ERROR_WINDOW_OF_OTHER_THREAD_); return FALSE; }
    return TRUE;
}

/* ExCore's watcher thread: the event to every registered window that wants it. */
static VOID WINAPI PostSessionChange(DWORD eventType, DWORD sessionId, PVOID unused)
{
    REGISTERED_WINDOW recipients[MAXIMUM_REGISTERED_WINDOWS];
    DWORD ownSession = 0;
    LONG count, i, kept;

    (void)unused;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &ownSession)) ownSession = 0;

    /* Drop the windows that are gone; take a copy of the others. */
    LockRegistrations();
    for (i = 0, kept = 0; i < g_registeredCount; i++)
        if (IsWindow(g_registered[i].window)) g_registered[kept++] = g_registered[i];
    g_registeredCount = kept;
    count = kept;
    for (i = 0; i < count; i++) recipients[i] = g_registered[i];
    UnlockRegistrations();

    for (i = 0; i < count; i++)
        if (recipients[i].flags == NOTIFY_FOR_ALL_SESSIONS_ || sessionId == ownSession)
            PostMessageW(recipients[i].window, WM_WTSSESSION_CHANGE_, eventType, (LONG_PTR)sessionId);
}

BOOL WINAPI ExUserWTSRegisterSessionNotification(HWND window, DWORD flags)
{
    LONG i;
    BOOL registered = FALSE;

    if (!IsOwnWindow(window)) return FALSE;
    if (flags != NOTIFY_FOR_THIS_SESSION_ && flags != NOTIFY_FOR_ALL_SESSIONS_) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    LockRegistrations();
    for (i = 0; i < g_registeredCount; i++)
        if (g_registered[i].window == window) { g_registered[i].flags = flags; registered = TRUE; break; }
    if (!registered && g_registeredCount < MAXIMUM_REGISTERED_WINDOWS) {
        g_registered[g_registeredCount].window = window;
        g_registered[g_registeredCount].flags = flags;
        g_registeredCount++;
        registered = TRUE;
    }
    UnlockRegistrations();
    if (!registered) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }

    if (InterlockedCompareExchange(&g_watching, 1, 0) == 0 && !ExCoreWatchSessionChanges(PostSessionChange, NULL))
        InterlockedExchange(&g_watching, 0);
    return TRUE;
}

BOOL WINAPI ExUserWTSUnRegisterSessionNotification(HWND window)
{
    LONG i;

    if (!IsOwnWindow(window)) return FALSE;
    LockRegistrations();
    for (i = 0; i < g_registeredCount; i++) {
        if (g_registered[i].window == window) {
            g_registered[i] = g_registered[g_registeredCount - 1];
            g_registeredCount--;
            break;
        }
    }
    UnlockRegistrations();
    return TRUE;
}
