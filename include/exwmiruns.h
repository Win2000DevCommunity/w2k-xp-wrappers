/*===========================================================================
  exwmiruns.h -- whether the WMI service of Windows 2000 runs.

  winmgmt.exe makes an event at the end of its start, and the event goes when the process
  ends. Its descriptor lets other processes read the event's state but not wait for it
  (SYNCHRONIZE is refused even to the system), and some may not even read it. An event that
  one may not open is there as well.
      exncobjapi_wmi.c       a program's events are kept until WMI runs
      exsvchost_wmihost.c    a provider host is only followed by another one while WMI runs
===========================================================================*/
#ifndef EXWMIRUNS_H
#define EXWMIRUNS_H

#include "excore.h"

__declspec(dllimport) HANDLE WINAPI OpenEventW(DWORD access, BOOL inherit, LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);

#define EXWMI_RUNS_EVENT                L"Global\\WINMGMT_LOADED"
#define EXWMI_EVENT_QUERY_STATE         0x0001UL        /* EVENT_QUERY_STATE */
#define EXWMI_ERROR_ACCESS_DENIED       5UL             /* ERROR_ACCESS_DENIED */

static __inline BOOL ExIsWmiRunning(void)
{
    HANDLE runs = OpenEventW(EXWMI_EVENT_QUERY_STATE, FALSE, EXWMI_RUNS_EVENT);
    if (runs == NULL) return GetLastError() == EXWMI_ERROR_ACCESS_DENIED;
    CloseHandle(runs);
    return TRUE;
}

#endif /* EXWMIRUNS_H */
