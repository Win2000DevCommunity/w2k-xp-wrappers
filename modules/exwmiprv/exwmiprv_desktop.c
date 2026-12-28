/*===========================================================================
  exwmiprv_desktop.c -- where the provider host runs: on the user's desktop, as
                        Windows XP's does.

  WHY
  ---
  A program started from a service runs where the service does, on a window
  station and a desktop. Windows XP's WMI service is one of many in a svchost.exe
  on the user's desktop (WinSta0\Default), and so is its provider host. Providers
  count on it:
    - What a provider starts for the program that asks -- chkntfs.exe for
      ExcludeFromAutochk and ScheduleAutoChk of Win32_LogicalDisk -- runs with
      that program's identity, on the host's desktop.
    - The windows of a provider hear what Windows tells every window on the
      desktop: a drive letter that comes or goes, a user who logs off, the
      system's shutdown (Win32_VolumeChangeEvent, Win32_ComputerShutdownEvent).
  Windows 2000's WMI service has a process of its own on a window station of the
  services without a window, "Service-0x0-3e7$", which nobody but the system may
  use. COM starts a server where the program is that asks for it, so the host
  would be there, too: chkntfs.exe ended before its first instruction (exit
  status 128), and no window was told anything.

  HOW
  ---
  A process keeps the desktop it was started on; every thread it makes begins
  there, and so does every program it starts. So the process that COM starts is
  only the starter: it starts the host on the user's desktop ("/serve"), waits
  until its classes are offered, and ends. COM waits for the class, not for the
  process it has started (rpcss.dll 5.0.2195.7021, 7C841C29).

  COM gives a program a server only from the program's own window station and
  desktop (7C83D355). It knows them by name, and the name is the one of the
  window station and the desktop on which a server's first call to COM's service
  manager is made (ole32.dll, 7CE53DE8). So the host's first thread makes that
  call from the WMI service's desktop, and is back on its own before the first
  provider is loaded.
===========================================================================*/
#include "exwmiprv.h"

#define MAXIMUM_ALLOWED_                0x02000000UL
#define UOI_NAME_                       2
#define WAIT_OBJECT_0_                  0u

#define USERS_WINDOW_STATION            L"WinSta0"
#define USERS_DESKTOP                   USERS_WINDOW_STATION L"\\Default"
#define PATH_CHARACTERS                 520
#define NAME_CHARACTERS                 128     /* a window station's name, or a desktop's */
#define HOST_START_MS                   60000u  /* COM itself waits twice as long          */

typedef HANDLE HWINSTA, HDESK;
typedef struct { DWORD Size; PVOID Descriptor; BOOL IsInherited; } SECURITY_ATTRIBUTES_;
typedef struct {
    DWORD  Size;
    LPWSTR Reserved, Desktop, Title;
    DWORD  Position[2], Extent[2], Characters[2], Fill, Flags;
    WORD   Show, ReservedBytes;
    BYTE  *ReservedData;
    HANDLE Input, Output, Error;
} STARTUP_INFORMATION;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } PROCESS_INFORMATION_;

__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD characters);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR program, LPWSTR commandLine, PVOID processSecurity, PVOID threadSecurity,
                                                    BOOL inheritHandles, DWORD flags, PVOID environment, LPCWSTR folder,
                                                    STARTUP_INFORMATION *startup, PROCESS_INFORMATION_ *started);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(SECURITY_ATTRIBUTES_ *security, BOOL manualReset, BOOL isSet, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL all, DWORD milliseconds);
__declspec(dllimport) HWINSTA WINAPI GetProcessWindowStation(void);
__declspec(dllimport) BOOL    WINAPI SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) HWINSTA WINAPI OpenWindowStationW(LPCWSTR name, BOOL inherit, DWORD access);
__declspec(dllimport) BOOL    WINAPI CloseWindowStation(HWINSTA station);
__declspec(dllimport) HDESK   WINAPI GetThreadDesktop(DWORD threadId);
__declspec(dllimport) BOOL    WINAPI SetThreadDesktop(HDESK desktop);
__declspec(dllimport) HDESK   WINAPI OpenDesktopW(LPCWSTR name, DWORD flags, BOOL inherit, DWORD access);
__declspec(dllimport) BOOL    WINAPI CloseDesktop(HDESK desktop);
__declspec(dllimport) BOOL    WINAPI GetUserObjectInformationW(HANDLE object, INT index, PVOID information, DWORD bytes, PDWORD needed);

/*---------------------------------------------------------------------------
  The starter.
---------------------------------------------------------------------------*/
static LPWSTR AppendText(LPWSTR at, LPCWSTR text)
{
    while (*text != 0) *at++ = *text++;
    *at = 0;
    return at;
}

static LPWSTR AppendNumber(LPWSTR at, ULONG_PTR number)
{
    WCHAR digits[11];
    DWORD first = 10;
    digits[first] = 0;
    do {
        digits[--first] = (WCHAR)('0' + number % 10);
        number /= 10;
    } while (number != 0);
    return AppendText(at, digits + first);
}

static BOOL NameOf(HANDLE stationOrDesktop, WCHAR *name)
{
    DWORD needed;
    return stationOrDesktop != NULL &&
           GetUserObjectInformationW(stationOrDesktop, UOI_NAME_, name, NAME_CHARACTERS * sizeof(WCHAR), &needed);
}

/* Starts the host and returns when it offers its classes. FALSE: this process
   has to be the host itself -- it is on the user's desktop already (a program
   there has asked), or there is none for it. */
BOOL StartHost(void)
{
    static STARTUP_INFORMATION startup;
    static WCHAR commandLine[PATH_CHARACTERS + 2 * NAME_CHARACTERS + 32], usersDesktop[] = USERS_DESKTOP;
    WCHAR station[NAME_CHARACTERS], desktop[NAME_CHARACTERS];
    SECURITY_ATTRIBUTES_ forTheHost = { sizeof(forTheHost), NULL, TRUE };
    PROCESS_INFORMATION_ host;
    HANDLE readyOrGone[2];
    LPWSTR end;
    BOOL isReady = FALSE;

    if (!NameOf(GetProcessWindowStation(), station) || !NameOf(GetThreadDesktop(GetCurrentThreadId()), desktop) ||
        lstrcmpiW(station, USERS_WINDOW_STATION) == 0) return FALSE;
    readyOrGone[0] = CreateEventW(&forTheHost, TRUE, FALSE, NULL);
    if (readyOrGone[0] == NULL) return FALSE;

    commandLine[0] = '"';
    end = commandLine + 1 + GetModuleFileNameW(NULL, commandLine + 1, PATH_CHARACTERS);
    end = AppendText(end, L"\" " SERVE_SWITCH L" ");
    end = AppendNumber(end, (ULONG_PTR)readyOrGone[0]);
    end = AppendText(AppendText(end, L" "), station);
    AppendText(AppendText(end, L"\\"), desktop);

    startup.Size = sizeof(startup);
    startup.Desktop = usersDesktop;
    if (CreateProcessW(NULL, commandLine, NULL, NULL, TRUE, 0, NULL, NULL, &startup, &host)) {
        readyOrGone[1] = host.Process;
        isReady = WaitForMultipleObjects(2, readyOrGone, FALSE, HOST_START_MS) == WAIT_OBJECT_0_;
        CloseHandle(host.Thread);
        CloseHandle(host.Process);
    }
    CloseHandle(readyOrGone[0]);
    return isReady;
}

/*---------------------------------------------------------------------------
  The host.
---------------------------------------------------------------------------*/
static HANDLE  g_ready;                         /* the starter waits for it                    */
static HWINSTA g_ownStation, g_servicesStation;
static HDESK   g_ownDesktop, g_servicesDesktop;

/* The first thread goes to the WMI service's desktop. `arguments` is what
   follows "/serve": "EVENT WINDOWSTATION\DESKTOP". */
void MeetTheService(LPCWSTR arguments)
{
    WCHAR station[NAME_CHARACTERS];
    ULONG_PTR ready = 0;
    DWORD length = 0;

    while (*arguments >= '0' && *arguments <= '9') ready = ready * 10 + (*arguments++ - '0');
    g_ready = (HANDLE)ready;
    while (*arguments == ' ') arguments++;
    while (*arguments != 0 && *arguments != '\\' && length < NAME_CHARACTERS - 1) station[length++] = *arguments++;
    station[length] = 0;
    if (*arguments != '\\') return;

    g_ownStation = GetProcessWindowStation();
    g_ownDesktop = GetThreadDesktop(GetCurrentThreadId());
    g_servicesStation = OpenWindowStationW(station, FALSE, MAXIMUM_ALLOWED_);
    if (g_servicesStation == NULL || !SetProcessWindowStation(g_servicesStation)) return;
    g_servicesDesktop = OpenDesktopW(arguments + 1, 0, FALSE, MAXIMUM_ALLOWED_);
    if (g_servicesDesktop != NULL) SetThreadDesktop(g_servicesDesktop);
}

/* COM's service manager knows the host: back to the user's desktop. */
void LeaveTheService(void)
{
    if (g_servicesStation == NULL) return;
    SetProcessWindowStation(g_ownStation);
    SetThreadDesktop(g_ownDesktop);
    if (g_servicesDesktop != NULL) CloseDesktop(g_servicesDesktop);
    CloseWindowStation(g_servicesStation);
    g_servicesStation = NULL;
}

/* The host's classes can be asked for: the starter may end. */
void TellTheStarter(void)
{
    if (g_ready == NULL) return;
    SetEvent(g_ready);
    CloseHandle(g_ready);
    g_ready = NULL;
}
