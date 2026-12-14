/*===========================================================================
  exwsock.c -- ExWsock.dll, the ws2_32 / iphlpapi / msafd extension module of
  ExWrapper: WSANSPIoctl and the module's entry point.

  The module's other parts each have their own file:
    exwsock_addrinfo.c    getaddrinfo, GetAddrInfoW, freeaddrinfo, FreeAddrInfoW,
                          getnameinfo, GetNameInfoW -- Windows XP's ws2_32
                          algorithm over Windows 2000's name space providers
    exwsock_adapters.c    GetAdaptersAddresses, NhGetInterfaceNameFromDeviceGuid
    exwsock_bestinterface.c  GetBestInterfaceEx
    exwsock_icmp.c        the ICMP echo functions Windows XP moved into iphlpapi
    exwsock_notify.c      CancelIPChangeNotify
    exwsock_extensions.c  ConnectEx, DisconnectEx, SO_UPDATE_CONNECT_CONTEXT
                          (msafd.dll's WSPStartup, forwarded here)
    exwsock_tcptables.c, exwsock_tcpstack.c, exwsock_tcpowner.c
                          the TCP/UDP owner tables and the statistics with a
                          family
===========================================================================*/
#include "excore.h"

/*===========================================================================
  WSANSPIoctl -- namespace-provider I/O control (Windows XP).

  XP's ws2_32 (reverse-engineered) validates in this order: Winsock must be
  started (WSANOTINITIALISED); lpCompletion, when given, must be readable and
  lpcbBytesReturned must be writable (else WSAEINVAL); hLookup must be a lookup
  handle (else WSA_INVALID_HANDLE); the request then goes to the namespace
  providers serving that lookup, and a provider that does not implement
  NSPIoctl answers WSAEOPNOTSUPP. Windows 2000's namespace providers predate the
  NSPIoctl entry point (their NSP_ROUTINE table has no such member), so for
  every valid request the providers' answer on Windows 2000 is WSAEOPNOTSUPP --
  which is what XP itself returns over the same providers. Office 2010's
  document cache (CSI.DLL) uses it to ask for namespace change notification and
  handles WSAEOPNOTSUPP by polling instead.
===========================================================================*/
#define EXWS_SOCKET_ERROR        (-1)
#define EXWS_WSA_INVALID_HANDLE  6
#define EXWS_WSAEINVAL           10022
#define EXWS_WSAEOPNOTSUPP       10045
#define EXWS_WSANOTINITIALISED   10093

__declspec(dllimport) int  WINAPI gethostname(char *name, int length);
__declspec(dllimport) int  WINAPI WSAGetLastError(void);
__declspec(dllimport) void WINAPI WSASetLastError(int error);
__declspec(dllimport) BOOL WINAPI IsBadReadPtr(const void *pointer, ULONG_PTR bytes);
__declspec(dllimport) BOOL WINAPI IsBadWritePtr(void *pointer, ULONG_PTR bytes);

INT WINAPI ExWsockWSANSPIoctl(HANDLE hLookup, DWORD dwControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer,
                              LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned,
                              LPVOID lpCompletion)
{
    char probe;
    int error;
    (void)dwControlCode; (void)lpvInBuffer; (void)cbInBuffer; (void)lpvOutBuffer; (void)cbOutBuffer;

    /* Started? gethostname into a zero-length buffer fails with WSAEFAULT when
       Winsock is up and with WSANOTINITIALISED when it is not. */
    if (gethostname(&probe, 0) == EXWS_SOCKET_ERROR && WSAGetLastError() == EXWS_WSANOTINITIALISED)
        error = EXWS_WSANOTINITIALISED;
    else if ((lpCompletion != NULL && IsBadReadPtr(lpCompletion, 16)) ||
             lpcbBytesReturned == NULL || IsBadWritePtr(lpcbBytesReturned, sizeof(DWORD)))
        error = EXWS_WSAEINVAL;
    else if (hLookup == NULL)
        error = EXWS_WSA_INVALID_HANDLE;
    else
        error = EXWS_WSAEOPNOTSUPP;          /* no Windows 2000 provider implements NSPIoctl */
    WSASetLastError(error);
    return EXWS_SOCKET_ERROR;
}

/* The ICMP functions' queue of do_echo_req results has a lock, set up and
   removed with the module as Windows XP's iphlpapi does with its own
   (exwsock_icmp.c). */
void ExWsockIcmpAttach(void);
void ExWsockIcmpDetach(void);
void ExWsockNotifyDetach(void);

/*===========================================================================
  DllEntry.
===========================================================================*/
#define EXWS_DLL_PROCESS_DETACH  0
#define EXWS_DLL_PROCESS_ATTACH  1

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reserved;
    if (reason == EXWS_DLL_PROCESS_ATTACH)
        ExWsockIcmpAttach();
    else if (reason == EXWS_DLL_PROCESS_DETACH) {
        ExWsockIcmpDetach();
        ExWsockNotifyDetach();
    }
    return TRUE;
}
