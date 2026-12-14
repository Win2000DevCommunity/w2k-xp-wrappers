/*===========================================================================
  exwsock_notify.c -- Windows XP's CancelIPChangeNotify (iphlpapi) for
                      Windows 2000.

  NotifyAddrChange and NotifyRouteChange, which Windows 2000's iphlpapi has,
  leave a request pending at the IP driver that completes at the next change
  of the address or routing table. Windows XP added CancelIPChangeNotify to
  withdraw such a request; Windows 2000's iphlpapi does not have it. Steam's
  client and Chromium Embedded (Steam's web helper) look it up at run time.
  The augmented iphlpapi.dll forwards the name here.

  Windows XP's function (iphlpapi 5.1.2600.5512, reverse engineered): one
  request to the IP driver, IOCTL_IP_CANCEL_CHANGE_NOTIFY (0x001200A4), on the
  change-notification handle iphlpapi opens when it loads (CreateFileA
  "\\.\Ip", GENERIC_EXECUTE, shared for reading and writing, overlapped),
  with the caller's OVERLAPPED pointer as the input; TRUE when the driver
  accepts it -- the pending request then completes with
  ERROR_OPERATION_ABORTED -- else FALSE with DeviceIoControl's last error.

  The same request goes to Windows 2000's IP driver here, on a handle opened
  the same way (Windows 2000's iphlpapi keeps its own handle to itself). The
  driver of Windows 2000 does not know this request: it answers
  ERROR_INVALID_FUNCTION, as it does on iphlpapi's own handle, and the
  notification stays pending until the next change or until the process
  ends. Windows 2000 offers no other way to withdraw one particular request
  (CancelIo withdraws every request the calling thread has on the handle,
  CancelIoEx came with Windows Vista), so this is Windows XP's function with
  Windows 2000's driver answering it.
===========================================================================*/
#include "excore.h"

#define IOCTL_IP_CANCEL_CHANGE_NOTIFY_  0x001200A4u
#define GENERIC_EXECUTE_                0x20000000u
#define FILE_SHARE_READ_WRITE_          0x00000003u
#define OPEN_EXISTING_                  3u
#define FILE_FLAG_OVERLAPPED_NORMAL_    0x40000080u   /* FILE_FLAG_OVERLAPPED | FILE_ATTRIBUTE_NORMAL */

__declspec(dllimport) HANDLE WINAPI CreateFileA(LPCSTR name, DWORD access, DWORD share, PVOID security,
                                                DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL   WINAPI DeviceIoControl(HANDLE device, DWORD code, PVOID input, DWORD inputBytes,
                                                    PVOID output, DWORD outputBytes, PDWORD returnedBytes,
                                                    PVOID overlapped);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) PVOID  WINAPI InterlockedCompareExchange(PVOID *destination, PVOID exchange, PVOID comparand);

/* The change-notification handle, opened at first use and kept for the
   process's life, as Windows XP's iphlpapi keeps its own. Two threads that
   both open one keep the first and close the other. */
static HANDLE g_changeNotificationHandle;

static HANDLE ChangeNotificationHandle(void)
{
    HANDLE handle = g_changeNotificationHandle, opened;
    if (handle != NULL) return handle;
    opened = CreateFileA("\\\\.\\Ip", GENERIC_EXECUTE_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_,
                         FILE_FLAG_OVERLAPPED_NORMAL_, NULL);
    if (opened == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;   /* the request then fails on it */
    handle = (HANDLE)InterlockedCompareExchange((PVOID *)&g_changeNotificationHandle, opened, NULL);
    if (handle == NULL) return opened;
    CloseHandle(opened);
    return handle;
}

/* DLL_PROCESS_DETACH: the handle goes with the module, as Windows XP's
   iphlpapi closes its own. */
void ExWsockNotifyDetach(void)
{
    if (g_changeNotificationHandle != NULL) CloseHandle(g_changeNotificationHandle);
    g_changeNotificationHandle = NULL;
}

BOOL WINAPI ExWsockCancelIPChangeNotify(PVOID notifyOverlapped)
{
    DWORD returnedBytes, error = 0;
    if (!DeviceIoControl(ChangeNotificationHandle(), IOCTL_IP_CANCEL_CHANGE_NOTIFY_, &notifyOverlapped,
                         sizeof(notifyOverlapped), NULL, 0, &returnedBytes, NULL))
        error = GetLastError();
    return error == 0;
}
