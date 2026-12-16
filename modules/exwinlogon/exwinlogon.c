/*===========================================================================
  exwinlogon.c -- ExWinlogon.dll, ExWrapper's winlogon notification package:
                  the source of Windows XP's session-change notifications
                  on Windows 2000.

  WHY
  ---
  Windows XP tells services (SERVICE_CONTROL_SESSIONCHANGE) and windows
  (WM_WTSSESSION_CHANGE) when a user logs on, logs off, locks or unlocks the
  workstation: XP's winlogon calls advapi32!I_ScSendTSMessage for the logon
  and logoff of session 0 from the place it tells its notification packages
  (WlWalkNotifyList -> WlNotifyServices), XP's termsrv for the other events.
  Windows 2000's winlogon and service controller do neither; AnyDesk's service
  depends on them (include/exsession.h has the whole story).

  It also makes the power button shut down as Windows XP's does -- asking the
  programs first -- in exwinlogon_power.c.

  WHAT
  ----
  Windows 2000's winlogon tells every package registered under
    HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify
  about these same events. The installer registers this DLL there (key
  "ExWrapper": DllName ExWinlogon.dll, Asynchronous 1, Impersonate 0, and the
  handlers below by event name), and each handler records its event with the
  session of this winlogon (ExCoreReportSessionChange, core/exsession.c);
  ExAdvapi and ExUser deliver it to services and windows as Windows XP does.

      Logon   -> WTS_SESSION_LOGON    (XP: winlogon, WlNotifyServices(5))
      Logoff  -> WTS_SESSION_LOGOFF   (XP: winlogon, WlNotifyServices(6))
      Lock    -> WTS_SESSION_LOCK     (XP: termsrv)
      Unlock  -> WTS_SESSION_UNLOCK   (XP: termsrv)

  The package runs inside winlogon, where a fault ends the system: each
  handler only records a few registry values, through ExCore, and takes no
  lock other than the record's writer mutex (with a time limit); the logon
  handler also puts the power button's window procedure in front of
  winlogon's SAS window, once (exwinlogon_power.c). Winlogon calls
  asynchronous handlers on a thread of their own, so a slow registry write
  never holds up a logon.
===========================================================================*/
#include "excore.h"
#include "exsession.h"
#include "exwinlogon.h"

__declspec(dllimport) DWORD WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL  WINAPI ProcessIdToSessionId(DWORD processId, DWORD *sessionId);

/* What winlogon passes every notification handler (winwlx.h). Only the
   structure's size is used here; the event itself is the handler called. */
typedef struct _WLX_NOTIFICATION_INFO_ {
    ULONG  Size;
    ULONG  Flags;
    PWSTR  UserName;
    PWSTR  Domain;
    PWSTR  WindowStation;
    HANDLE hToken;
    HANDLE hDesktop;
    PVOID  pStatusCallback;
} WLX_NOTIFICATION_INFO_;

/* The session this winlogon serves (0 on Windows 2000 Professional; each
   Terminal Services session of a server has a winlogon of its own). */
static DWORD ThisWinlogonSession(void)
{
    DWORD sessionId = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sessionId)) sessionId = 0;
    return sessionId;
}

static void Report(DWORD eventType)
{
    ExCoreReportSessionChange(eventType, ThisWinlogonSession());
}

VOID WINAPI ExWinlogonLogon(WLX_NOTIFICATION_INFO_ *information)
{
    (void)information;
    ExWinlogonPowerUserLoggedOn();          /* exwinlogon_power.c */
    Report(WTS_SESSION_LOGON_);
}

VOID WINAPI ExWinlogonLogoff(WLX_NOTIFICATION_INFO_ *information)
{
    (void)information;
    ExWinlogonPowerUserLoggedOff();
    Report(WTS_SESSION_LOGOFF_);
}

VOID WINAPI ExWinlogonLock(WLX_NOTIFICATION_INFO_ *information)
{
    (void)information;
    Report(WTS_SESSION_LOCK_);
}

VOID WINAPI ExWinlogonUnlock(WLX_NOTIFICATION_INFO_ *information)
{
    (void)information;
    Report(WTS_SESSION_UNLOCK_);
}

/*===========================================================================
  DllEntry -- nothing to set up: every handler is self-contained.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
