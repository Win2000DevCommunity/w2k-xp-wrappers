/*===========================================================================
  exwsock.c -- ExWsock.dll, the ws2_32 / iphlpapi / msafd extension module of
  ExWrapper: the module's entry point.

  The module's parts each have their own file:
    exwsock_addrinfo.c    getaddrinfo, GetAddrInfoW, freeaddrinfo, FreeAddrInfoW,
                          getnameinfo, GetNameInfoW -- Windows XP's ws2_32
                          algorithm over Windows 2000's name space providers
    exwsock_adapters.c    GetAdaptersAddresses, NhGetInterfaceNameFromDeviceGuid
    exwsock_bestinterface.c  GetBestInterfaceEx
    exwsock_icmp.c        the ICMP echo functions Windows XP moved into iphlpapi
    exwsock_notify.c      CancelIPChangeNotify
    exwsock_nla.c         Windows XP's Network Location Awareness name space
                          provider (NS_NLA): NSPStartup and its routines
    exwsock_nsquery.c     WSANSPIoctl, and WSALookupServiceNextW/A keeping a
                          lookup on its provider after a change notification
                          (Windows XP's ws2_32 over Windows 2000's lookups)
    exwsock_extensions.c  ConnectEx, DisconnectEx, SO_UPDATE_CONNECT_CONTEXT
                          (msafd.dll's WSPStartup, forwarded here)
    exwsock_tcptables.c, exwsock_tcpstack.c, exwsock_tcpowner.c
                          the TCP/UDP owner tables and the statistics with a
                          family
===========================================================================*/
#include "excore.h"

/* The ICMP functions' queue of do_echo_req results has a lock, set up and
   removed with the module as Windows XP's iphlpapi does with its own
   (exwsock_icmp.c). */
void ExWsockIcmpAttach(void);
void ExWsockIcmpDetach(void);
void ExWsockNotifyDetach(void);

/* The module's own handle, for the NS_NLA provider, which keeps the module
   loaded once it has started (exwsock_nla.c). */
HMODULE g_exwsockModule;

/*===========================================================================
  DllEntry.
===========================================================================*/
#define EXWS_DLL_PROCESS_DETACH  0
#define EXWS_DLL_PROCESS_ATTACH  1

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == EXWS_DLL_PROCESS_ATTACH) {
        g_exwsockModule = (HMODULE)instance;
        ExWsockIcmpAttach();
    } else if (reason == EXWS_DLL_PROCESS_DETACH) {
        ExWsockIcmpDetach();
        ExWsockNotifyDetach();
    }
    return TRUE;
}
