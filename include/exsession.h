/*============================================================================
 * exsession.h -- Windows XP's session-change notifications, as ExWrapper
 *                provides them on Windows 2000.
 *
 * WHAT WINDOWS XP DOES
 * --------------------
 * When a user logs on, logs off, locks or unlocks the workstation, Windows XP
 * tells two kinds of listeners:
 *   * services that accept SERVICE_ACCEPT_SESSIONCHANGE (0x80) in their
 *     SetServiceStatus get the control SERVICE_CONTROL_SESSIONCHANGE (0x0E) in
 *     their HandlerEx, with the event as dwEventType and a
 *     WTSSESSION_NOTIFICATION { cbSize = 8, dwSessionId } as lpEventData. XP's
 *     winlogon sends WTS_SESSION_LOGON / WTS_SESSION_LOGOFF for session 0
 *     (WlWalkNotifyList -> WlNotifyServices -> advapi32!I_ScSendTSMessage),
 *     XP's termsrv the other events; services.exe's RI_ScSendTSMessage passes
 *     each to every Win32 service that accepts the control and is neither
 *     stopped nor stopping;
 *   * windows registered with WTSRegisterSessionNotification get
 *     WM_WTSSESSION_CHANGE (wParam = the event, lParam = the session id).
 * AnyDesk's service reports SERVICE_ACCEPT_SESSIONCHANGE with SERVICE_RUNNING;
 * Windows 2000's service controller refuses that bit (services.exe 5.0.2195.
 * 7035, RSetServiceStatus: dwControlsAccepted & 0xFFFFFF80 -> ERROR_INVALID_
 * DATA), so the service never left SERVICE_START_PENDING.
 *
 * HOW EXWRAPPER DOES IT
 * ---------------------
 * Windows 2000's winlogon knows every one of these events and tells its
 * notification packages (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\
 * Winlogon\Notify): ExWrapper's package, ExWinlogon.dll, records each event
 * here, with the session of the winlogon that saw it -- the place of XP's
 * winlogon / termsrv calls. The listeners follow the record:
 *   * ExAdvapi (exadvapi_svcsession.c), in every service process: the
 *     augmented advapi32 repoints SetServiceStatus and RegisterServiceCtrl-
 *     HandlerExW/A there; a service that accepts SERVICE_ACCEPT_SESSIONCHANGE
 *     has the bit taken off what Windows 2000's controller is told, and gets
 *     SERVICE_CONTROL_SESSIONCHANGE in its HandlerEx as on XP -- never at the
 *     same time as another control (its HandlerEx calls are serialised, as
 *     XP's single dispatcher thread serialises them), and only while it is
 *     neither stopped nor stopping;
 *   * ExUser (exuser.c): WM_WTSSESSION_CHANGE to the registered windows.
 * ExCore carries the record (ExCoreReportSessionChange, ExCoreWatchSession-
 * Changes; core/exsession.c), so every module reads it the same way.
 *
 * THE RECORD
 * ----------
 * HKLM\SOFTWARE\ExWrapper\SessionChange (the installer creates it; the
 * reporter creates it too when it is missing):
 *   Sequence      REG_DWORD   number of the last event recorded (0: none yet)
 *   Event00..15   REG_BINARY  EXSESSION_EVENT_RECORD of event n in
 *                             Event<n % EXSESSION_EVENT_SLOTS>
 * A reporter takes the writer mutex, writes the event's slot, then Sequence.
 * A listener reads Sequence and the slots after the last event it delivered;
 * a slot whose sequence is not the one expected has been overwritten (the
 * listener lagged by more than EXSESSION_EVENT_SLOTS events) and is skipped.
 * Listeners start at the Sequence they find when they start: as on XP, an
 * event is delivered to the listeners there are when it happens.
 *
 * THE USER OF EACH SESSION
 * ------------------------
 * Windows XP's winlogon also tells its terminal server who logged on to a
 * session (winsta!WinStationNotifyLogon: the user name and domain as the user
 * logged on, which termsrv keeps in the session's WINSTATIONINFORMATION) and
 * when that user logs off; wtsapi32's WTSEnumerateSessions and
 * WTSQuerySessionInformation answer from it (the session's state, WTSUserName,
 * WTSDomainName). Windows 2000 Professional has no terminal server, so
 * ExWinlogon keeps that knowledge the same way, from the same winlogon events:
 *   HKLM\SOFTWARE\ExWrapper\SessionChange\Session<id>   (a VOLATILE key: gone
 *                                                        at the next restart,
 *                                                        as a terminal
 *                                                        server's memory is)
 *     ConnectState  REG_DWORD  WTSActive after a logon, WTSConnected after the
 *                              logoff (the logon prompt)
 *     UserName      REG_SZ     the user, as winlogon names them; "" after the
 *                              logoff
 *     DomainName    REG_SZ     the user's domain (the machine for a local
 *                              account); "" after the logoff
 * No key: nobody has logged on to the session since the machine started --
 * it waits at the logon prompt (WTSConnected, no user), as on Windows XP.
 * Written with ExCoreRecordSessionUser, read with ExCoreReadSessionUser
 * (core/exsession.c); ExAdvapi's WTS functions answer from it
 * (modules/exadvapi/exadvapi_wtssession.c).
 *============================================================================*/
#ifndef EXSESSION_H
#define EXSESSION_H

/* The record, as an NT registry path (ExCore uses the native registry API, so
   it adds no import to the processes that load it). */
#define EXSESSION_KEY_NT_PATH        L"\\Registry\\Machine\\SOFTWARE\\ExWrapper\\SessionChange"
/* ... and under HKEY_LOCAL_MACHINE, for the installer. */
#define EXSESSION_KEY_PATH           L"SOFTWARE\\ExWrapper\\SessionChange"
#define EXSESSION_SEQUENCE_VALUE     L"Sequence"
#define EXSESSION_EVENT_VALUE_PREFIX L"Event"   /* followed by two decimal digits */
#define EXSESSION_EVENT_SLOTS        16

/* Taken by a reporter while it records an event (one winlogon per session on
   a Windows 2000 server with Terminal Services). "Global\" puts it in the
   namespace every session shares; without Terminal Services Windows 2000
   ignores the prefix. */
#define EXSESSION_WRITER_MUTEX_NAME  L"Global\\ExWrapperSessionChangeWriter"

/* One event. */
typedef struct _EXSESSION_EVENT_RECORD {
    DWORD Sequence;     /* the event's number (Sequence when it was recorded) */
    DWORD EventType;    /* WTS_SESSION_LOGON, ... (below)                     */
    DWORD SessionId;    /* the session of the winlogon that saw it            */
    DWORD Reserved;     /* 0                                                  */
} EXSESSION_EVENT_RECORD;

/* Windows XP's event codes (wtsapi32.h), used as XP uses them. */
#define WTS_CONSOLE_CONNECT_         0x1
#define WTS_CONSOLE_DISCONNECT_      0x2
#define WTS_REMOTE_CONNECT_          0x3
#define WTS_REMOTE_DISCONNECT_       0x4
#define WTS_SESSION_LOGON_           0x5
#define WTS_SESSION_LOGOFF_          0x6
#define WTS_SESSION_LOCK_            0x7
#define WTS_SESSION_UNLOCK_          0x8

/* The service control and its accept bit (winsvc.h, Windows XP). */
#define SERVICE_CONTROL_SESSIONCHANGE_   0x0000000E
#define SERVICE_ACCEPT_SESSIONCHANGE_    0x00000080

/* The window message (winuser.h, Windows XP). */
#define WM_WTSSESSION_CHANGE_        0x02B1

/* lpEventData of SERVICE_CONTROL_SESSIONCHANGE (wtsapi32.h). */
typedef struct _WTSSESSION_NOTIFICATION_ {
    DWORD cbSize;
    DWORD dwSessionId;
} WTSSESSION_NOTIFICATION_;

/* The user of each session (see "THE USER OF EACH SESSION" above). */
#define EXSESSION_USER_KEY_PREFIX     L"Session"          /* followed by the session id in decimal */
#define EXSESSION_CONNECT_STATE_VALUE L"ConnectState"
#define EXSESSION_USER_NAME_VALUE     L"UserName"
#define EXSESSION_DOMAIN_NAME_VALUE   L"DomainName"

/* WTS_CONNECTSTATE_CLASS (wtsapi32.h): the two states a session of a machine
   without a terminal server has -- someone logged on, or the logon prompt. */
#define WTSActive_                    0
#define WTSConnected_                 1

/* What a session's record holds. The lengths are Windows' own limits: an
   account name has at most 256 characters (UNLEN, lmcons.h), a domain name
   at most 255 (DNLEN is 15 for a NetBIOS name; a DNS domain name is longer). */
#define EXSESSION_MAXIMUM_USER_NAME   256
#define EXSESSION_MAXIMUM_DOMAIN_NAME 255

typedef struct _EXSESSION_USER {
    DWORD ConnectState;                                /* WTSActive_ or WTSConnected_ */
    WCHAR UserName[EXSESSION_MAXIMUM_USER_NAME + 1];   /* "" at the logon prompt      */
    WCHAR DomainName[EXSESSION_MAXIMUM_DOMAIN_NAME + 1];
} EXSESSION_USER;

#endif /* EXSESSION_H */
