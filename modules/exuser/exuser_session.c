/*===========================================================================
  exuser_session.c -- the windows that are told when a user logs on, logs off,
                      locks or unlocks the workstation, as on Windows XP:
                        wtsapi32  WTSRegisterSessionNotification,
                                  WTSUnRegisterSessionNotification
                        winsta    WinStationRegisterConsoleNotification,
                                  WinStationUnRegisterConsoleNotification

  WHAT WINDOWS XP DOES
  --------------------
  wtsapi32 (5.1.2600.5512):
    WTSRegisterSessionNotification(hWnd, dwFlags)            @ 0x76f51e6e
      not a window: ERROR_INVALID_PARAMETER; a window of another process:
      ERROR_WINDOW_OF_OTHER_THREAD; dwFlags neither NOTIFY_FOR_THIS_SESSION
      (0) nor NOTIFY_FOR_ALL_SESSIONS (1): ERROR_INVALID_PARAMETER; else
      winsta's function.
    WTSUnRegisterSessionNotification(hWnd)                   @ 0x76f51ece
      the same two window checks, then winsta's function.
  winsta (5.1.2600.5512) takes the computer's number, 0 for this one, and the
  window as it is, and asks termsrv. Windows XP's own programs use it: the
  logon window (msgina, shgina), the themes (shsvcs) and winlogon.
    WinStationRegisterConsoleNotification(hServer, hWnd, dwFlags)
      other flags: ERROR_INVALID_PARAMETER. A window that is registered again
      is only counted: it keeps the flags of the first time, and gets each
      message once.
    WinStationUnRegisterConsoleNotification(hServer, hWnd)
      takes the count back; with the last one the window is off the list. One
      that is not on it: ERROR_NOT_FOUND.
  termsrv then posts WM_WTSSESSION_CHANGE (wParam: WTS_SESSION_LOGON, ...;
  lParam: the session) to each registered window -- for the events of its
  own session, or of every session with NOTIFY_FOR_ALL_SESSIONS --, and takes a
  window off the list that is gone.

  HOW IT IS DONE HERE
  -------------------
  The checks and the counting are XP's. Each process keeps the list of the
  windows it has registered; the events come from ExWinlogon (ExWrapper's
  winlogon notification package) through ExCore's record (include/exsession.h),
  which calls back here on its watcher thread, and the process posts the
  messages itself: it has the desktop its windows are on open, whichever window
  station that is in, a service's as well as the user's. So one thing differs
  from Windows XP's common list in termsrv, for the winsta functions only, which
  take the window of another process: such a registration ends with the process
  that has made it, and only that one can take it back.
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
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                               LONG comparand);
__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);

#define NOTIFY_FOR_THIS_SESSION_          0
#define NOTIFY_FOR_ALL_SESSIONS_          1
#define ERROR_INVALID_PARAMETER_          87UL
#define ERROR_ACCESS_DENIED_              5UL
#define ERROR_APP_WRONG_OS_               1151UL   /* 0x47F */
#define ERROR_WINDOW_OF_OTHER_THREAD_     1408UL   /* 0x580 */
#define STATUS_SUCCESS_                   ((NTSTATUS)0x00000000L)
#define STATUS_NO_MEMORY_                 ((NTSTATUS)0xC0000017L)
#define STATUS_INVALID_PARAMETER_3_       ((NTSTATUS)0xC00000F1L)
#define STATUS_NOT_FOUND_                 ((NTSTATUS)0xC0000225L)

/* What WinStationOpenServer gives for a computer without a terminal server. */
#define NOT_A_TERMINAL_SERVER_            ((HANDLE)(LONG_PTR)-3)

typedef struct _REGISTERED_WINDOW {
    struct _REGISTERED_WINDOW *Next;
    HWND  Window;
    DWORD Flags;                          /* of its first registration                          */
    DWORD Count;
    DWORD LastEvent;                      /* the last event this window was looked at for       */
} REGISTERED_WINDOW;

static REGISTERED_WINDOW *g_firstWindow;
static DWORD              g_eventNumber;          /* of the event that is being told            */
static LONG volatile      g_registrationLock;     /* 0 free, 1 taken (short sections only)      */
static LONG volatile      g_watching;

static void LockRegistrations(void)
{
    ExSpinLockAcquire(&g_registrationLock);             /* excore.h: never starves the holder */
}

static void UnlockRegistrations(void)
{
    InterlockedExchange(&g_registrationLock, 0);
}

/* The link that leads to a window's entry, or to the end of the list. With the lock. */
static REGISTERED_WINDOW **FindLink(HWND window)
{
    REGISTERED_WINDOW **link = &g_firstWindow;
    while (*link != NULL && (*link)->Window != window) link = &(*link)->Next;
    return link;
}

/* Takes a window off the list, when it is on it. */
static void DropWindow(HWND window)
{
    REGISTERED_WINDOW **link, *entry;

    LockRegistrations();
    link = FindLink(window);
    entry = *link;
    if (entry != NULL) *link = entry->Next;
    UnlockRegistrations();
    if (entry != NULL) HeapFree(GetProcessHeap(), 0, entry);
}

/* The next window the event is for, or NULL. Nothing is posted with the lock held, and the list
   may change between two calls: each entry knows whether it has had its turn. */
static HWND NextWindowForEvent(DWORD eventNumber, BOOL isOwnSession)
{
    REGISTERED_WINDOW *entry;
    HWND window = NULL;

    LockRegistrations();
    for (entry = g_firstWindow; entry != NULL && window == NULL; entry = entry->Next) {
        if (entry->LastEvent == eventNumber) continue;
        entry->LastEvent = eventNumber;
        if (isOwnSession || entry->Flags == NOTIFY_FOR_ALL_SESSIONS_) window = entry->Window;
    }
    UnlockRegistrations();
    return window;
}

/* ExCore's watcher thread: the event to every registered window that wants it. */
static VOID WINAPI PostSessionChange(DWORD eventType, DWORD sessionId, PVOID unused)
{
    DWORD ownSession = 0, eventNumber;
    HWND window;

    (void)unused;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &ownSession)) ownSession = 0;
    LockRegistrations();
    eventNumber = ++g_eventNumber;
    UnlockRegistrations();
    while ((window = NextWindowForEvent(eventNumber, sessionId == ownSession)) != NULL) {
        if (IsWindow(window)) PostMessageW(window, WM_WTSSESSION_CHANGE_, eventType, (LONG_PTR)sessionId);
        else                  DropWindow(window);
    }
}

static NTSTATUS RegisterWindow(HWND window, DWORD flags)
{
    REGISTERED_WINDOW *entry, **link;

    if (flags != NOTIFY_FOR_THIS_SESSION_ && flags != NOTIFY_FOR_ALL_SESSIONS_) return STATUS_INVALID_PARAMETER_3_;
    entry = (REGISTERED_WINDOW *)HeapAlloc(GetProcessHeap(), 0, sizeof(*entry));
    if (entry == NULL) return STATUS_NO_MEMORY_;
    entry->Next = NULL;
    entry->Window = window;
    entry->Flags = flags;
    entry->Count = 1;
    LockRegistrations();
    entry->LastEvent = g_eventNumber;                   /* it is told from the next event on */
    link = FindLink(window);
    if (*link != NULL) {
        (*link)->Count++;
    } else {
        *link = entry;
        entry = NULL;
    }
    UnlockRegistrations();
    if (entry != NULL) HeapFree(GetProcessHeap(), 0, entry);

    if (InterlockedCompareExchange(&g_watching, 1, 0) == 0 && !ExCoreWatchSessionChanges(PostSessionChange, NULL))
        InterlockedExchange(&g_watching, 0);
    return STATUS_SUCCESS_;
}

static NTSTATUS UnregisterWindow(HWND window)
{
    REGISTERED_WINDOW **link, *entry, *last = NULL;

    LockRegistrations();
    link = FindLink(window);
    entry = *link;
    if (entry != NULL && --entry->Count == 0) {
        last = entry;
        *link = entry->Next;
    }
    UnlockRegistrations();
    if (last != NULL) HeapFree(GetProcessHeap(), 0, last);
    return entry != NULL ? STATUS_SUCCESS_ : STATUS_NOT_FOUND_;
}

static BOOL Answer(NTSTATUS status)
{
    if (status != STATUS_SUCCESS_) ExCoreSetLastErrorFromNtStatus(status);
    return status == STATUS_SUCCESS_;
}

/*---------------------------------------------------------------------------
  winsta.dll's two.
---------------------------------------------------------------------------*/

/* Only this computer's own list can be changed: Windows XP's terminal server refuses everybody
   who asks over the network. */
static BOOL IsThisComputer(HANDLE server)
{
    if (server == NULL) return TRUE;
    SetLastError(server == NOT_A_TERMINAL_SERVER_ ? ERROR_APP_WRONG_OS_ : ERROR_ACCESS_DENIED_);
    return FALSE;
}

BOOL WINAPI ExUserWinStationRegisterConsoleNotification(HANDLE server, HWND window, DWORD flags)
{
    return IsThisComputer(server) && Answer(RegisterWindow(window, flags));
}

BOOL WINAPI ExUserWinStationUnRegisterConsoleNotification(HANDLE server, HWND window)
{
    return IsThisComputer(server) && Answer(UnregisterWindow(window));
}

/*---------------------------------------------------------------------------
  wtsapi32.dll's two.
---------------------------------------------------------------------------*/

/* XP's two window checks; FALSE with the last error set when one fails. */
static BOOL IsOwnWindow(HWND window)
{
    DWORD owner = 0;
    if (!IsWindow(window)) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    GetWindowThreadProcessId(window, &owner);
    if (owner != GetCurrentProcessId()) { SetLastError(ERROR_WINDOW_OF_OTHER_THREAD_); return FALSE; }
    return TRUE;
}

BOOL WINAPI ExUserWTSRegisterSessionNotification(HWND window, DWORD flags)
{
    return IsOwnWindow(window) && Answer(RegisterWindow(window, flags));
}

BOOL WINAPI ExUserWTSUnRegisterSessionNotification(HWND window)
{
    return IsOwnWindow(window) && Answer(UnregisterWindow(window));
}
