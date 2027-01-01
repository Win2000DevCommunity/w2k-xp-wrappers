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

  Windows 2000's IP driver does not know the request; ExNtos.sys answers it
  (modules/exntos/exntos_ipcodes.c) and, as Windows XP's driver, ends only a
  notification made through the same open file. For a program's notifications
  that is the handle Windows 2000's iphlpapi keeps in a variable of its own --
  but NotifyAddrChange gives it to every caller. So the first call here asks
  for one notification itself, takes the handle and withdraws the
  notification again.

  Without ExNtos.sys (in Safe Mode) nobody knows the request: the function
  returns FALSE with the IP driver's ERROR_INVALID_FUNCTION, and a
  notification stays pending until the next change or until the process ends.
===========================================================================*/
#include "excore.h"

#define IOCTL_IP_CANCEL_CHANGE_NOTIFY_  0x001200A4u
#define GENERIC_EXECUTE_                0x20000000u
#define FILE_SHARE_READ_WRITE_          0x00000003u
#define OPEN_EXISTING_                  3u
#define FILE_FLAG_OVERLAPPED_NORMAL_    0x40000080u   /* FILE_FLAG_OVERLAPPED | FILE_ATTRIBUTE_NORMAL */
#define HEAP_ZERO_MEMORY_               0x00000008u
#define ERROR_INVALID_FUNCTION_         1u
#define ERROR_NOT_ENOUGH_MEMORY_        8u
#define ERROR_PROC_NOT_FOUND_           127u
#define ERROR_IO_PENDING_               997u

typedef struct _NOTIFICATION {          /* OVERLAPPED */
    ULONG_PTR Internal, InternalHigh;
    DWORD     Offset, OffsetHigh;
    HANDLE    Event;
} NOTIFICATION;
typedef DWORD (WINAPI *PFN_NotifyAddrChange)(HANDLE *handle, NOTIFICATION *notification);

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR name, DWORD access, DWORD share, PVOID security,
                                                 DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE device, DWORD code, PVOID input, DWORD inputBytes,
                                                     PVOID output, DWORD outputBytes, PDWORD returnedBytes,
                                                     PVOID overlapped);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE file, NOTIFICATION *notification, PDWORD returnedBytes,
                                                         BOOL wait);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

/* iphlpapi's change-notification handle, once it is known. The library's own:
   never closed here. */
static HANDLE volatile g_changeNotificationHandle;

/* The request to the driver: withdraws the notification that was made through
   `handle` with this OVERLAPPED structure. 0 or the error. */
static DWORD Withdraw(HANDLE handle, PVOID notification)
{
    DWORD returnedBytes;
    if (DeviceIoControl(handle, IOCTL_IP_CANCEL_CHANGE_NOTIFY_, &notification, sizeof(notification), NULL, 0, &returnedBytes, NULL))
        return 0;
    return GetLastError();
}

/* Whether the IP driver, or ExNtos.sys in front of it, knows the request: asked
   on a file of its own, which has no notification to withdraw. 0 or the error. */
static DWORD AskWhetherWithdrawingIsKnown(void)
{
    HANDLE handle = CreateFileA("\\\\.\\Ip", GENERIC_EXECUTE_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_,
                                FILE_FLAG_OVERLAPPED_NORMAL_, NULL);
    DWORD error;
    if (handle == INVALID_HANDLE_VALUE) return GetLastError();
    error = Withdraw(handle, NULL);
    CloseHandle(handle);
    return error == ERROR_INVALID_FUNCTION_ ? error : 0;
}

/* Finds iphlpapi's handle with a notification of this file's own. Two threads
   that come here at once find the same. 0 or the error. */
static DWORD LearnChangeNotificationHandle(void)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    PFN_NotifyAddrChange notifyAddrChange = (PFN_NotifyAddrChange)GetProcAddress(GetModuleHandleW(iphlpapiName), "NotifyAddrChange");
    NOTIFICATION *notification;
    HANDLE handle = NULL;
    DWORD error, returnedBytes;

    if (notifyAddrChange == NULL) return ERROR_PROC_NOT_FOUND_;
    error = AskWhetherWithdrawingIsKnown();
    if (error != 0) return error;
    notification = (NOTIFICATION *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*notification));
    if (notification == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    notification->Event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (notification->Event == NULL) {
        error = GetLastError();
    } else {
        error = notifyAddrChange(&handle, notification);
        if (error == ERROR_IO_PENDING_) {
            error = Withdraw(handle, notification);
            /* Not withdrawn, and still there: the structure stays the
               driver's until the next change. */
            if (error != 0 && !GetOverlappedResult(handle, notification, &returnedBytes, FALSE)) return error;
            GetOverlappedResult(handle, notification, &returnedBytes, TRUE);
            g_changeNotificationHandle = handle;
            error = 0;
        }
        CloseHandle(notification->Event);
    }
    HeapFree(GetProcessHeap(), 0, notification);
    return error;
}

BOOL WINAPI ExWsockCancelIPChangeNotify(PVOID notifyOverlapped)
{
    DWORD callersError = GetLastError(), error = 0;
    if (g_changeNotificationHandle == NULL) error = LearnChangeNotificationHandle();
    if (error == 0) error = Withdraw(g_changeNotificationHandle, notifyOverlapped);
    /* A success leaves the last error alone, as Windows XP's; finding the handle
       has changed it. */
    SetLastError(error != 0 ? error : callersError);
    return error == 0;
}
