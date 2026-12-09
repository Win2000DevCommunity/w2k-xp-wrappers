/*============================================================================
 * exwsock_bestinterface.c -- GetBestInterfaceEx for Windows 2000
 *
 * Windows XP added iphlpapi!GetBestInterfaceEx, the protocol-independent form
 * of GetBestInterface: given a destination as a SOCKADDR (IPv4 or IPv6), the
 * index of the interface the route to it leaves by. Windows 2000's iphlpapi
 * has only GetBestInterface, which takes an IPv4 address. Outlook's MAPI
 * layer (OLMAPI32.DLL) delay-imports GetBestInterfaceEx together with the
 * connection functions Windows 2000 does have (GetIfTable, GetTcpTable, ...),
 * so on Windows 2000 its first call failed the delay load.
 *
 * Reverse engineered from Windows XP SP3's iphlpapi.dll 5.1.2600.5512
 * (GetBestInterfaceEx at 0x76d6a35b), and answering as it does:
 *
 *   - the address must be readable for 16 bytes (a SOCKADDR_IN), else
 *     ERROR_INVALID_PARAMETER;
 *   - AF_INET: GetBestInterface with sin_addr -- which checks the index
 *     pointer itself and answers for the IPv4 stack;
 *   - AF_INET6 (the address readable for 28 bytes, a SOCKADDR_IN6): an
 *     IPv4-mapped address (::ffff:a.b.c.d, XP's FUN_76d69509) goes to
 *     GetBestInterface with its IPv4 part; any other needs the IPv6 stack:
 *     with a writable index pointer XP answers ERROR_NOT_SUPPORTED when no
 *     IPv6 stack is installed -- the case on XP SP3 until "netsh interface
 *     ipv6 install", and always on Windows 2000, which ships none -- and a
 *     missing or unwritable index pointer is ERROR_INVALID_PARAMETER;
 *   - any other family (or an IPv6 address shorter than a SOCKADDR_IN6):
 *     ERROR_INVALID_PARAMETER.
 *
 * GetBestInterface is Windows 2000's own, resolved by name from the loaded
 * iphlpapi.dll (this module links no import library for it). The augmented
 * iphlpapi forwards only GetBestInterfaceEx here, so the name GetBestInterface
 * leads to the genuine routine, never back into ExWsock.
 *============================================================================*/
#include "excore.h"

#define ERROR_NOT_SUPPORTED_      50
/* ERROR_INVALID_PARAMETER (87) comes from excore.h. */

#define AF_INET_                  2
#define AF_INET6_                 23
#define SOCKADDR_IN_BYTES         16     /* family, port, IPv4 address, zero */
#define SOCKADDR_IN6_BYTES        28     /* family, port, flow, IPv6 address, scope */
#define SOCKADDR_IN_ADDRESS_AT    4      /* sin_addr */
#define SOCKADDR_IN6_ADDRESS_AT   8      /* sin6_addr */
#define IN6_MAPPED_IPV4_AT        12     /* the IPv4 part of ::ffff:a.b.c.d */

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
__declspec(dllimport) BOOL    WINAPI IsBadReadPtr(const VOID *lp, ULONG_PTR ucb);
__declspec(dllimport) BOOL    WINAPI IsBadWritePtr(LPVOID lp, ULONG_PTR ucb);

typedef DWORD (WINAPI *PFN_GetBestInterface)(ULONG dwDestAddr, PDWORD pdwBestIfIndex);

/* Windows 2000's GetBestInterface, looked up once. Two threads racing here
   store the same address. NULL only if iphlpapi cannot be loaded. */
static PFN_GetBestInterface GenuineGetBestInterface(void)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    static PFN_GetBestInterface genuine;
    if (genuine == NULL) {
        HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
        if (iphlpapi != NULL)
            genuine = (PFN_GetBestInterface)GetProcAddress(iphlpapi, "GetBestInterface");
    }
    return genuine;
}

/* The IPv4 answer, as XP's GetBestInterfaceEx hands every IPv4 destination
   to GetBestInterface. Without the routine there is no IPv4 stack to ask:
   XP's GetBestInterface answers ERROR_NOT_SUPPORTED then. */
static DWORD BestInterfaceForIpv4(ULONG destination, PDWORD bestInterfaceIndex)
{
    PFN_GetBestInterface getBestInterface = GenuineGetBestInterface();
    if (getBestInterface == NULL) return ERROR_NOT_SUPPORTED_;
    return getBestInterface(destination, bestInterfaceIndex);
}

static ULONG UlongAt(const BYTE *at)
{
    return (ULONG)at[0] | ((ULONG)at[1] << 8) | ((ULONG)at[2] << 16) | ((ULONG)at[3] << 24);
}

/* IN6_IS_ADDR_V4MAPPED: ten zero bytes, then 0xFF 0xFF. */
static BOOL IsIpv4MappedAddress(const BYTE *ipv6Address)
{
    int index;
    for (index = 0; index < 10; index++)
        if (ipv6Address[index] != 0) return FALSE;
    return ipv6Address[10] == 0xFF && ipv6Address[11] == 0xFF;
}

/*
 * GetBestInterfaceEx(pDestAddr, pdwBestIfIndex)
 */
DWORD WINAPI ExWsockGetBestInterfaceEx(PVOID pDestAddr, PDWORD pdwBestIfIndex)
{
    const BYTE *address = (const BYTE *)pDestAddr;
    USHORT family;

    if (IsBadReadPtr(address, SOCKADDR_IN_BYTES)) return ERROR_INVALID_PARAMETER;
    family = (USHORT)(address[0] | (address[1] << 8));
    if (family == AF_INET_)
        return BestInterfaceForIpv4(UlongAt(address + SOCKADDR_IN_ADDRESS_AT), pdwBestIfIndex);
    if (family == AF_INET6_ && !IsBadReadPtr(address, SOCKADDR_IN6_BYTES)) {
        const BYTE *ipv6Address = address + SOCKADDR_IN6_ADDRESS_AT;
        if (IsIpv4MappedAddress(ipv6Address))
            return BestInterfaceForIpv4(UlongAt(ipv6Address + IN6_MAPPED_IPV4_AT), pdwBestIfIndex);
        if (pdwBestIfIndex != NULL && !IsBadWritePtr(pdwBestIfIndex, sizeof(DWORD)))
            return ERROR_NOT_SUPPORTED_;            /* no IPv6 stack on Windows 2000 */
    }
    return ERROR_INVALID_PARAMETER;
}
