/*============================================================================
 * exwsock_adapters.c -- GetAdaptersAddresses and NhGetInterfaceNameFromDeviceGuid
 *                       for Windows 2000, built the way Windows XP's iphlpapi
 *                       builds them
 *
 * Windows XP added iphlpapi!GetAdaptersAddresses, the protocol-independent
 * adapter enumeration that superseded the IPv4-only GetAdaptersInfo, and
 * iphlpapi!NhGetInterfaceNameFromDeviceGuid, the interface-name lookup it
 * falls back on. Windows 2000 has neither. Steam asks GetAdaptersAddresses
 * for the machine's own addresses at start-up (and asserts when it fails);
 * browsers, chat programs and Office ask it too.
 *
 * Reverse engineered from Windows XP SP3's iphlpapi.dll 5.1.2600.5512:
 * GetAdaptersAddresses (0x76d63e54) -> GetAdapterAddressesEx (0x76d63ebd) ->
 * GetAdapterAddresses (0x76d64071) -> ForEachIPv4Interface (0x76d63e26) ->
 * AddIPv4InterfaceInfo (0x76d68545) -> FindOrCreateIpAdapter / NewIpAdapter
 * (0x76d6495b / 0x76d6458b) -> GetAdapterDnsInfo / GetAdapterDnsServers
 * (0x76d64748 / 0x76d71556), ForEachIPv4Address -> AddIPv4UnicastAddressInfo
 * (0x76d6424f) -> AddIPv4MulticastAddressInfo (0x76d71b99), ForEachIPv4Prefix
 * -> AddIPv4Prefix (0x76d71c67), FixPrimaryOrder (0x76d643ec),
 * GetSizeofAdapterAddresses (0x76d64454), MapAdapterNameToFriendlyName
 * (0x76d669f4) and NhGetInterfaceNameFromDeviceGuid (0x76d66a73).
 *
 * What Windows XP does, and this file with it:
 *
 *  1. SizePointer must be readable and writable (4 bytes), Reserved NULL and
 *     a buffer, when one is given, writable for one adapter record (144
 *     bytes); otherwise ERROR_INVALID_PARAMETER.
 *  2. With Family AF_UNSPEC or AF_INET, one record per IPv4 interface: every
 *     adapter of the adapter list (the one GetAdaptersInfo reports) that has
 *     a name, then a fixed record for the loopback interface -- "MS TCP
 *     Loopback interface", index 1, type 24 (software loopback) -- so even a
 *     machine without a network card has an adapter, 127.0.0.1. For each:
 *       - Description: the adapter's description (ANSI, system code page);
 *       - Mtu and OperStatus: the interface's MIB_IFROW (GetIfEntryFromStack),
 *         the operational state mapped to IF_OPER_STATUS;
 *       - FriendlyName (unless GAA_FLAG_SKIP_FRIENDLY_NAME): the Network
 *         Connections name of a LAN adapter (netman's
 *         HrLanConnectionNameFromGuidOrPath), else the interface name mappers
 *         (NhGetInterfaceNameFromDeviceGuid), else the adapter name itself;
 *       - DnsSuffix, the dynamic-DNS flags and the DNS servers (unless
 *         GAA_FLAG_SKIP_DNS_SERVER): the adapter's key under
 *         SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces;
 *       - the unicast addresses (unless GAA_FLAG_SKIP_UNICAST): the rows of the
 *         IPv4 address table that belong to the adapter, with their origin,
 *         DAD state, flags and lifetimes; an address 0.x.x.x marks the adapter
 *         receive-only instead;
 *       - the multicast groups (unless GAA_FLAG_SKIP_MULTICAST): GetIgmpList of
 *         each of those addresses;
 *       - the prefixes (with GAA_FLAG_INCLUDE_PREFIX): the on-link prefix of
 *         each configured address.
 *     The primary addresses then move to the front of each unicast list.
 *  3. With AF_UNSPEC or AF_INET6, the IPv6 interfaces -- which need the IPv6
 *     stack. Windows 2000 has none, and Windows XP without "netsh interface
 *     ipv6 install" adds nothing here either, so this file adds nothing.
 *  4. No record at all (AF_INET6, an unknown family): ERROR_NO_DATA.
 *  5. The packed size: every record, then its strings (friendly name,
 *     description and DNS suffix in UTF-16, the adapter name in ANSI), then
 *     its address records, each followed by its socket address, everything
 *     rounded to 4 bytes. A missing or smaller buffer gets
 *     ERROR_BUFFER_OVERFLOW and that size in *SizePointer; a big enough one is
 *     cleared, filled, and *SizePointer is left as the caller set it.
 *
 * The data come from Windows 2000's own services, the same ones Windows XP
 * reads: iphlpapi's GetAdaptersInfo, GetIpAddrTable, GetIfEntryFromStack,
 * GetIgmpList, NhpAllocateAndGetInterfaceInfoFromStack and
 * NhGetInterfaceNameFromGuid, netman's HrLanConnectionNameFromGuidOrPath,
 * ntdll's RtlGUIDFromString and the TCP/IP registry keys. The augmented
 * iphlpapi forwards only GetAdaptersAddresses and
 * NhGetInterfaceNameFromDeviceGuid here, so every other name looked up in
 * iphlpapi leads to Windows 2000's genuine routine. Nothing is invented: a
 * value Windows 2000 cannot supply is reported as absent, never made up.
 *============================================================================*/
#include "excore.h"

/*--- status codes ----------------------------------------------------------*/
#define ERROR_FILE_NOT_FOUND_      2UL
#define ERROR_NOT_ENOUGH_MEMORY_   8UL
#define ERROR_INVALID_DATA_        13UL
#define ERROR_BUFFER_OVERFLOW_     111UL
#define ERROR_NO_DATA_             232UL
#define ERROR_MORE_DATA_           234UL
#define ERROR_CANTOPEN_            1011UL
#define ERROR_NOT_FOUND_           1168UL
/* ERROR_SUCCESS, ERROR_INVALID_PARAMETER and ERROR_INSUFFICIENT_BUFFER come
   from excore.h. */

/*--- address families and GAA_FLAG_* ----------------------------------------*/
#define AF_UNSPEC_                 0
#define AF_INET_                   2
#define AF_INET6_                  23

#define GAA_FLAG_SKIP_UNICAST        0x0001
#define GAA_FLAG_SKIP_ANYCAST        0x0002
#define GAA_FLAG_SKIP_MULTICAST      0x0004
#define GAA_FLAG_SKIP_DNS_SERVER     0x0008
#define GAA_FLAG_INCLUDE_PREFIX      0x0010
#define GAA_FLAG_SKIP_FRIENDLY_NAME  0x0020

/* IP_ADAPTER_ADDRESSES.Flags */
#define IP_ADAPTER_DDNS_ENABLED               0x01
#define IP_ADAPTER_REGISTER_ADAPTER_SUFFIX    0x02
#define IP_ADAPTER_DHCP_ENABLED               0x04
#define IP_ADAPTER_RECEIVE_ONLY               0x08

/* IP_ADAPTER_UNICAST_ADDRESS.Flags. Windows XP marks a primary address with
   0x04 while building the list (FixPrimaryOrder reads the mark) and leaves
   the mark in the result. */
#define IP_ADAPTER_ADDRESS_DNS_ELIGIBLE       0x01
#define IP_ADAPTER_ADDRESS_TRANSIENT          0x02
#define IP_ADAPTER_ADDRESS_PRIMARY_MARK       0x04

/* IP_PREFIX_ORIGIN / IP_SUFFIX_ORIGIN / IP_DAD_STATE / IF_OPER_STATUS */
#define IP_PREFIX_ORIGIN_MANUAL       1
#define IP_PREFIX_ORIGIN_WELL_KNOWN   2
#define IP_PREFIX_ORIGIN_DHCP         3
#define IP_SUFFIX_ORIGIN_MANUAL       1
#define IP_SUFFIX_ORIGIN_DHCP         3
#define IP_SUFFIX_ORIGIN_RANDOM       5
#define IP_DAD_STATE_PREFERRED        4
#define IF_OPER_STATUS_UP             1
#define IF_OPER_STATUS_UNKNOWN        4

/* MIB_IPADDRROW.wType */
#define MIB_IPADDR_PRIMARY            0x0001
#define MIB_IPADDR_TRANSIENT          0x0080

/* 169.254.0.0/16 (IPv4 link-local, "APIPA"), compared on the first two octets
   of a network-order address as Windows XP does. */
#define LINK_LOCAL_FIRST_OCTETS       0xFEA9

/* Windows XP compares a network-order address with this host-order value of
   127.0.0.1, so the comparison never matches 127.0.0.1 itself (it would
   match 1.0.0.127); kept as Windows XP has it, since its result -- 127.0.0.1
   reported as DNS-eligible -- is what Windows XP returns. */
#define LOOPBACK_AS_XP_COMPARES       0x7F000001UL

/* The loopback interface's record, as Windows XP's static
   IPv4LoopbackInterfaceInfo holds it. */
#define LOOPBACK_INTERFACE_INDEX      1
#define LOOPBACK_INTERFACE_TYPE       24          /* MIB_IF_TYPE_LOOPBACK */

/* Buffers Windows XP uses: friendly names up to 257 characters, descriptions
   up to 128, DNS suffixes up to 129 (0x102 bytes), DNS server lists up to
   800 bytes. */
#define FRIENDLY_NAME_CAPACITY        0x101
#define DESCRIPTION_CAPACITY          0x80
#define DNS_SUFFIX_BYTES              0x102
#define DNS_SERVER_LIST_BYTES         800
#define GUID_STRING_CAPACITY          0x28

/*--- imports ----------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
__declspec(dllimport) BOOL    WINAPI IsBadReadPtr(const VOID *lp, ULONG_PTR ucb);
__declspec(dllimport) BOOL    WINAPI IsBadWritePtr(LPVOID lp, ULONG_PTR ucb);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

typedef PVOID HKEY_;
#define HKEY_LOCAL_MACHINE_   ((HKEY_)(ULONG_PTR)0x80000002UL)
#define KEY_READ_             0x20019UL
#define REG_SZ_               1UL
#define REG_DWORD_            4UL
__declspec(dllimport) LONG WINAPI RegOpenKeyExA(HKEY_ key, LPCSTR subKey, DWORD options, DWORD access,
                                                HKEY_ *result);
__declspec(dllimport) LONG WINAPI RegQueryValueExA(HKEY_ key, LPCSTR name, DWORD *reserved, DWORD *type,
                                                   BYTE *data, DWORD *dataBytes);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HKEY_ key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                   BYTE *data, DWORD *dataBytes);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY_ key);

typedef struct { WORD wVersion, wHighVersion; char szDescription[257]; char szSystemStatus[129];
                 unsigned short iMaxSockets, iMaxUdpDg; char *lpVendorInfo; } EXW_WSADATA;
__declspec(dllimport) int   WINAPI WSAStartup(WORD versionRequested, EXW_WSADATA *data);
__declspec(dllimport) ULONG WINAPI inet_addr(const char *text);

/* The C runtime's clock; Windows XP measures address lifetimes against it. */
__declspec(dllimport) long __cdecl time(long *timer);

/*--- the result structures (iptypes.h, Windows XP SP1 and later) -------------*/
typedef struct _GUID_ { ULONG Data1; USHORT Data2, Data3; BYTE Data4[8]; } GUID_;

typedef struct _SOCKADDR_IN_ {           /* 16 bytes */
    SHORT  sin_family;
    USHORT sin_port;
    ULONG  sin_addr;                     /* network byte order */
    BYTE   sin_zero[8];
} SOCKADDR_IN_;

typedef struct _SOCKET_ADDRESS_ {
    PVOID lpSockaddr;
    INT   iSockaddrLength;
} SOCKET_ADDRESS_;

typedef struct _ADAPTER_UNICAST {        /* IP_ADAPTER_UNICAST_ADDRESS, 48 bytes */
    ULONG  Length;
    DWORD  Flags;
    struct _ADAPTER_UNICAST *Next;
    SOCKET_ADDRESS_ Address;
    INT    PrefixOrigin;
    INT    SuffixOrigin;
    INT    DadState;
    ULONG  ValidLifetime;
    ULONG  PreferredLifetime;
    ULONG  LeaseLifetime;
    ULONG  Reserved;                     /* pads to the structure's 8-byte alignment */
} ADAPTER_UNICAST;

typedef struct _ADAPTER_ADDRESS_ENTRY {  /* IP_ADAPTER_ANYCAST/MULTICAST/DNS_SERVER_ADDRESS, 24 bytes */
    ULONG  Length;
    DWORD  Flags;
    struct _ADAPTER_ADDRESS_ENTRY *Next;
    SOCKET_ADDRESS_ Address;
    ULONG  Reserved;
} ADAPTER_ADDRESS_ENTRY;

typedef struct _ADAPTER_PREFIX {         /* IP_ADAPTER_PREFIX, 24 bytes */
    ULONG  Length;
    DWORD  Flags;
    struct _ADAPTER_PREFIX *Next;
    SOCKET_ADDRESS_ Address;
    ULONG  PrefixLength;
} ADAPTER_PREFIX;

typedef struct _ADAPTER_ADDRESSES {      /* IP_ADAPTER_ADDRESSES, 144 bytes */
    ULONG  Length;
    DWORD  IfIndex;
    struct _ADAPTER_ADDRESSES *Next;
    char  *AdapterName;
    ADAPTER_UNICAST       *FirstUnicastAddress;
    ADAPTER_ADDRESS_ENTRY *FirstAnycastAddress;
    ADAPTER_ADDRESS_ENTRY *FirstMulticastAddress;
    ADAPTER_ADDRESS_ENTRY *FirstDnsServerAddress;
    WCHAR *DnsSuffix;
    WCHAR *Description;
    WCHAR *FriendlyName;
    BYTE   PhysicalAddress[8];
    ULONG  PhysicalAddressLength;
    ULONG  Flags;
    ULONG  Mtu;
    DWORD  IfType;
    INT    OperStatus;
    DWORD  Ipv6IfIndex;
    DWORD  ZoneIndices[16];
    ADAPTER_PREFIX *FirstPrefix;
} ADAPTER_ADDRESSES;

typedef char ExwAssertUnicastSize[sizeof(ADAPTER_UNICAST) == 48 ? 1 : -1];
typedef char ExwAssertEntrySize[sizeof(ADAPTER_ADDRESS_ENTRY) == 24 ? 1 : -1];
typedef char ExwAssertPrefixSize[sizeof(ADAPTER_PREFIX) == 24 ? 1 : -1];
typedef char ExwAssertAdapterSize[sizeof(ADAPTER_ADDRESSES) == 144 ? 1 : -1];

/*--- Windows 2000's adapter and interface data (iptypes.h, iprtrmib.h) -------*/
typedef struct _IP_ADDR_STRING_ {
    struct _IP_ADDR_STRING_ *Next;
    char  IpAddress[16];
    char  IpMask[16];
    DWORD Context;
} IP_ADDR_STRING_;

typedef struct _IP_ADAPTER_INFO_ {       /* 640 bytes */
    struct _IP_ADAPTER_INFO_ *Next;
    DWORD ComboIndex;
    char  AdapterName[260];
    char  Description[132];
    UINT  AddressLength;
    BYTE  Address[8];
    DWORD Index;
    UINT  Type;
    UINT  DhcpEnabled;
    IP_ADDR_STRING_ *CurrentIpAddress;
    IP_ADDR_STRING_  IpAddressList;
    IP_ADDR_STRING_  GatewayList;
    IP_ADDR_STRING_  DhcpServer;
    BOOL  HaveWins;
    IP_ADDR_STRING_  PrimaryWinsServer;
    IP_ADDR_STRING_  SecondaryWinsServer;
    LONG  LeaseObtained;
    LONG  LeaseExpires;
} IP_ADAPTER_INFO_;

typedef struct _MIB_IPADDRROW_ {
    DWORD  dwAddr, dwIndex, dwMask, dwBCastAddr, dwReasmSize;
    USHORT unused1, wType;
} MIB_IPADDRROW_;
typedef struct _MIB_IPADDRTABLE_ { DWORD dwNumEntries; MIB_IPADDRROW_ table[1]; } MIB_IPADDRTABLE_;

typedef struct _MIB_IFROW_ {             /* 860 bytes */
    WCHAR wszName[256];
    DWORD dwIndex, dwType, dwMtu, dwSpeed, dwPhysAddrLen;
    BYTE  bPhysAddr[8];
    DWORD dwAdminStatus, dwOperStatus, dwLastChange;
    DWORD dwInOctets, dwInUcastPkts, dwInNUcastPkts, dwInDiscards, dwInErrors, dwInUnknownProtos;
    DWORD dwOutOctets, dwOutUcastPkts, dwOutNUcastPkts, dwOutDiscards, dwOutErrors, dwOutQLen;
    DWORD dwDescrLen;
    BYTE  bDescr[256];
} MIB_IFROW_;

typedef struct _IP_INTERFACE_NAME_INFO_ {  /* one row of the stack's interface list, 44 bytes */
    ULONG Index;
    ULONG MediaType;
    UCHAR ConnectionType;
    UCHAR AccessType;
    GUID_ DeviceGuid;
    GUID_ InterfaceGuid;
} IP_INTERFACE_NAME_INFO_;

typedef char ExwAssertInterfaceInfoSize[sizeof(IP_INTERFACE_NAME_INFO_) == 44 ? 1 : -1];

typedef struct _UNICODE_STRING_ { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;

/*--- Windows 2000 routines, looked up by name once ---------------------------*/
typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(IP_ADAPTER_INFO_ *info, ULONG *size);
typedef DWORD (WINAPI *PFN_GetIpAddrTable)(MIB_IPADDRTABLE_ *table, ULONG *size, BOOL order);
typedef DWORD (WINAPI *PFN_GetIfEntryFromStack)(MIB_IFROW_ *row, DWORD index, BOOL forceUpdate);
typedef DWORD (WINAPI *PFN_GetIgmpList)(ULONG address, ULONG *groups, ULONG *size);
typedef DWORD (WINAPI *PFN_NhpAllocateAndGetInterfaceInfoFromStack)(IP_INTERFACE_NAME_INFO_ **table,
                                                                    DWORD *count, BOOL sort,
                                                                    HANDLE heap, DWORD heapFlags);
typedef DWORD (WINAPI *PFN_NhGetInterfaceNameFromGuid)(GUID_ *guid, PWSTR name, PULONG size,
                                                       BOOL cache, BOOL refresh);
typedef LONG  (WINAPI *PFN_HrLanConnectionNameFromGuidOrPath)(const GUID_ *guid, PCWSTR path,
                                                              PWSTR name, LPDWORD characters);
typedef VOID     (WINAPI *PFN_RtlInitUnicodeString)(UNICODE_STRING_ *target, PCWSTR source);
typedef NTSTATUS (WINAPI *PFN_RtlGUIDFromString)(UNICODE_STRING_ *text, GUID_ *guid);

typedef struct {
    PFN_GetAdaptersInfo                         GetAdaptersInfo;
    PFN_GetIpAddrTable                          GetIpAddrTable;
    PFN_GetIfEntryFromStack                     GetIfEntryFromStack;
    PFN_GetIgmpList                             GetIgmpList;
    PFN_NhpAllocateAndGetInterfaceInfoFromStack NhpAllocateAndGetInterfaceInfoFromStack;
    PFN_NhGetInterfaceNameFromGuid              NhGetInterfaceNameFromGuid;
    BOOL                                        resolved;
} IPHLPAPI_ROUTINES;

static IPHLPAPI_ROUTINES g_iphlpapi;

/* Windows 2000's iphlpapi routines. Two threads racing here store the same
   addresses. FALSE only if iphlpapi cannot be loaded at all. */
static BOOL ResolveIphlpapi(void)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    HMODULE iphlpapi;
    if (g_iphlpapi.resolved) return TRUE;
    iphlpapi = LoadLibraryW(iphlpapiName);
    if (iphlpapi == NULL) return FALSE;
    g_iphlpapi.GetAdaptersInfo = (PFN_GetAdaptersInfo)GetProcAddress(iphlpapi, "GetAdaptersInfo");
    g_iphlpapi.GetIpAddrTable = (PFN_GetIpAddrTable)GetProcAddress(iphlpapi, "GetIpAddrTable");
    g_iphlpapi.GetIfEntryFromStack = (PFN_GetIfEntryFromStack)GetProcAddress(iphlpapi, "GetIfEntryFromStack");
    g_iphlpapi.GetIgmpList = (PFN_GetIgmpList)GetProcAddress(iphlpapi, "GetIgmpList");
    g_iphlpapi.NhpAllocateAndGetInterfaceInfoFromStack = (PFN_NhpAllocateAndGetInterfaceInfoFromStack)
        GetProcAddress(iphlpapi, "NhpAllocateAndGetInterfaceInfoFromStack");
    g_iphlpapi.NhGetInterfaceNameFromGuid = (PFN_NhGetInterfaceNameFromGuid)
        GetProcAddress(iphlpapi, "NhGetInterfaceNameFromGuid");
    g_iphlpapi.resolved = TRUE;
    return TRUE;
}

/* netman's HrLanConnectionNameFromGuidOrPath, which Windows XP's iphlpapi
   delay-loads on first use and keeps; Windows 2000's netman exports the same
   routine (it reads the connection's "Name" under
   ...\Control\Network\{4D36E972-...}\<GUID>\Connection). NULL if netman
   cannot be loaded. */
static PFN_HrLanConnectionNameFromGuidOrPath LanConnectionNameRoutine(void)
{
    static const WCHAR netmanName[] = { 'n','e','t','m','a','n','.','d','l','l', 0 };
    static PFN_HrLanConnectionNameFromGuidOrPath routine;
    static BOOL attempted;
    if (!attempted) {
        HMODULE netman = LoadLibraryW(netmanName);
        if (netman != NULL)
            routine = (PFN_HrLanConnectionNameFromGuidOrPath)GetProcAddress(netman,
                                                                           "HrLanConnectionNameFromGuidOrPath");
        attempted = TRUE;
    }
    return routine;
}

/*--- small helpers -----------------------------------------------------------*/
static PVOID HeapAllocate(SIZE_T bytes)
{
    return HeapAlloc(GetProcessHeap(), 0, bytes);
}

static void HeapRelease(PVOID memory)
{
    if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory);
}

static void ZeroBytes(void *memory, SIZE_T bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = 0;
}

static void CopyBytes(void *target, const void *source, SIZE_T bytes)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
}

static SIZE_T AnsiLength(const char *text)
{
    SIZE_T length = 0;
    while (text[length] != 0) length++;
    return length;
}

static SIZE_T WideLength(const WCHAR *text)
{
    SIZE_T length = 0;
    while (text[length] != 0) length++;
    return length;
}

static BOOL AnsiEqual(const char *a, const char *b)
{
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static BOOL GuidIsNull(const GUID_ *guid)
{
    const BYTE *at = (const BYTE *)guid;
    SIZE_T i;
    for (i = 0; i < sizeof(GUID_); i++) if (at[i] != 0) return FALSE;
    return TRUE;
}

static BOOL GuidEqual(const GUID_ *a, const GUID_ *b)
{
    const BYTE *x = (const BYTE *)a, *y = (const BYTE *)b;
    SIZE_T i;
    for (i = 0; i < sizeof(GUID_); i++) if (x[i] != y[i]) return FALSE;
    return TRUE;
}

static ULONG_PTR AlignUp4(ULONG_PTR value) { return (value + 3) & ~(ULONG_PTR)3; }

/* ntohl, without a ws2_32 import. */
static ULONG HostOrder(ULONG networkOrder)
{
    return ((networkOrder & 0xFF) << 24) | ((networkOrder & 0xFF00) << 8) |
           ((networkOrder >> 8) & 0xFF00) | (networkOrder >> 24);
}

/* Windows XP's MaskToMaskLen: 32 minus the trailing zero bits of a
   host-order mask (a contiguous mask's prefix length). */
static ULONG MaskToPrefixLength(ULONG hostOrderMask)
{
    ULONG trailingZeros = 0;
    while (trailingZeros < 32 && (hostOrderMask & (1UL << trailingZeros)) == 0) trailingZeros++;
    return 32 - trailingZeros;
}

/* "{xxxxxxxx-...}" -> GUID, as Windows XP's ConvertStringToGuidA does it:
   the name must end within 40 characters, is widened with the system code
   page and parsed by ntdll's RtlGUIDFromString. FALSE for anything else
   (the loopback interface's name, for one). */
static BOOL AdapterNameToGuid(const char *adapterName, GUID_ *guid)
{
    static PFN_RtlInitUnicodeString initUnicodeString;
    static PFN_RtlGUIDFromString guidFromString;
    WCHAR wideName[GUID_STRING_CAPACITY];
    UNICODE_STRING_ text;
    SIZE_T length = 0;
    if (initUnicodeString == NULL)
        initUnicodeString = (PFN_RtlInitUnicodeString)ExCoreGetNtRoutine("RtlInitUnicodeString");
    if (guidFromString == NULL)
        guidFromString = (PFN_RtlGUIDFromString)ExCoreGetNtRoutine("RtlGUIDFromString");
    while (length < GUID_STRING_CAPACITY && adapterName[length] != 0) length++;
    if (length == GUID_STRING_CAPACITY || initUnicodeString == NULL || guidFromString == NULL) return FALSE;
    if (ExCoreAnsiToWide(adapterName, -1, wideName, GUID_STRING_CAPACITY) == 0) return FALSE;
    initUnicodeString(&text, wideName);
    return guidFromString(&text, guid) >= 0;
}

/*===========================================================================
  NhGetInterfaceNameFromDeviceGuid(DeviceGuid, Name, Size, Cache, Refresh)

  Windows XP's lookup of an interface's name by its device GUID: the TCP/IP
  stack's interface list (NhpAllocateAndGetInterfaceInfoFromStack, sorted)
  gives the interface GUID that belongs to the device -- the device GUID
  itself when the interface has none -- and NhGetInterfaceNameFromGuid asks
  the name mappers (LAN connections, dial-up phone-book entries) for it.
  ERROR_NOT_FOUND when no interface has that device; the stack's or the
  mappers' error otherwise.
===========================================================================*/
DWORD WINAPI ExWsockNhGetInterfaceNameFromDeviceGuid(GUID_ *deviceGuid, PWSTR name, PULONG size,
                                                     BOOL cache, BOOL refresh)
{
    IP_INTERFACE_NAME_INFO_ *interfaces = NULL;
    DWORD count = 0, status, i;
    if (!ResolveIphlpapi() || g_iphlpapi.NhpAllocateAndGetInterfaceInfoFromStack == NULL ||
        g_iphlpapi.NhGetInterfaceNameFromGuid == NULL)
        return ERROR_NOT_FOUND_;
    status = g_iphlpapi.NhpAllocateAndGetInterfaceInfoFromStack(&interfaces, &count, TRUE,
                                                                GetProcessHeap(), 0);
    if (status != ERROR_SUCCESS) return status;
    status = ERROR_NOT_FOUND_;
    for (i = 0; i < count; i++) {
        if (GuidEqual(&interfaces[i].DeviceGuid, deviceGuid)) {
            GUID_ *interfaceGuid = GuidIsNull(&interfaces[i].InterfaceGuid) ? &interfaces[i].DeviceGuid
                                                                            : &interfaces[i].InterfaceGuid;
            status = g_iphlpapi.NhGetInterfaceNameFromGuid(interfaceGuid, name, size, cache, refresh);
            break;
        }
    }
    HeapFree(GetProcessHeap(), 0, interfaces);
    return status;
}

/* Windows XP's MapAdapterNameToFriendlyName: the LAN connection's name, else
   the interface name mappers, else the adapter name. */
static void FriendlyNameOf(const GUID_ *adapterGuid, const char *adapterName,
                           WCHAR *friendlyName, DWORD capacity)
{
    PFN_HrLanConnectionNameFromGuidOrPath lanConnectionName = LanConnectionNameRoutine();
    DWORD characters = capacity;
    ULONG bytes;
    GUID_ guid = *adapterGuid;
    if (lanConnectionName != NULL && lanConnectionName(&guid, NULL, friendlyName, &characters) == 0)
        return;
    bytes = capacity * sizeof(WCHAR);
    if (ExWsockNhGetInterfaceNameFromDeviceGuid(&guid, friendlyName, &bytes, TRUE, FALSE) == ERROR_SUCCESS)
        return;
    if (ExCoreAnsiToWide(adapterName, -1, friendlyName, (INT)capacity) == 0)
        friendlyName[0] = 0;
}

/* Windows XP's MIB_IF_OPER_STATUS -> IF_OPER_STATUS map (0x76d7426c):
   non-operational and unreachable are down, disconnected and connecting
   dormant, connected and operational up, anything else unknown. */
static INT OperStatusFromMib(DWORD mibOperStatus)
{
    static const INT map[6] = { 2, 2, 5, 5, 1, 1 };
    return mibOperStatus < 6 ? map[mibOperStatus] : IF_OPER_STATUS_UNKNOWN;
}

/*--- the list being built ----------------------------------------------------*/
static ADAPTER_ADDRESSES *NewAdapterRecord(void)
{
    ADAPTER_ADDRESSES *record = (ADAPTER_ADDRESSES *)HeapAllocate(sizeof(ADAPTER_ADDRESSES));
    if (record != NULL) ZeroBytes(record, sizeof(*record));
    return record;
}

/* Windows XP's KillAdapterAddresses: every record, string and address. */
static void FreeAdapterList(ADAPTER_ADDRESSES *adapter)
{
    while (adapter != NULL) {
        ADAPTER_ADDRESSES *nextAdapter = adapter->Next;
        ADAPTER_UNICAST *unicast = adapter->FirstUnicastAddress;
        ADAPTER_ADDRESS_ENTRY *lists[3];
        ADAPTER_PREFIX *prefix = adapter->FirstPrefix;
        int list;
        HeapRelease(adapter->Description);
        HeapRelease(adapter->FriendlyName);
        HeapRelease(adapter->DnsSuffix);
        HeapRelease(adapter->AdapterName);
        while (unicast != NULL) {
            ADAPTER_UNICAST *next = unicast->Next;
            HeapRelease(unicast->Address.lpSockaddr);
            HeapRelease(unicast);
            unicast = next;
        }
        lists[0] = adapter->FirstAnycastAddress;
        lists[1] = adapter->FirstMulticastAddress;
        lists[2] = adapter->FirstDnsServerAddress;
        for (list = 0; list < 3; list++) {
            ADAPTER_ADDRESS_ENTRY *entry = lists[list];
            while (entry != NULL) {
                ADAPTER_ADDRESS_ENTRY *next = entry->Next;
                HeapRelease(entry->Address.lpSockaddr);
                HeapRelease(entry);
                entry = next;
            }
        }
        while (prefix != NULL) {
            ADAPTER_PREFIX *next = prefix->Next;
            HeapRelease(prefix->Address.lpSockaddr);
            HeapRelease(prefix);
            prefix = next;
        }
        HeapRelease(adapter);
        adapter = nextAdapter;
    }
}

/* An IPv4 socket address on the heap (port 0). */
static SOCKADDR_IN_ *NewIpv4SocketAddress(ULONG networkOrderAddress)
{
    SOCKADDR_IN_ *address = (SOCKADDR_IN_ *)HeapAllocate(sizeof(SOCKADDR_IN_));
    if (address != NULL) {
        ZeroBytes(address, sizeof(*address));
        address->sin_family = AF_INET_;
        address->sin_addr = networkOrderAddress;
    }
    return address;
}

/* Appends an address record (multicast or DNS server) holding a copy of a
   socket address; *tail is the link to fill. Windows XP's
   AddDnsServerAddressInfo / AddIPv4MulticastAddressInfo. */
static DWORD AppendAddressEntry(ADAPTER_ADDRESS_ENTRY ***tail, const void *socketAddress,
                                INT socketAddressLength)
{
    ADAPTER_ADDRESS_ENTRY *entry = (ADAPTER_ADDRESS_ENTRY *)HeapAllocate(sizeof(ADAPTER_ADDRESS_ENTRY));
    PVOID copy;
    if (entry == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    copy = HeapAllocate((SIZE_T)socketAddressLength);
    if (copy == NULL) { HeapRelease(entry); return ERROR_NOT_ENOUGH_MEMORY_; }
    CopyBytes(copy, socketAddress, (SIZE_T)socketAddressLength);
    ZeroBytes(entry, sizeof(*entry));
    entry->Length = sizeof(ADAPTER_ADDRESS_ENTRY);
    entry->Address.lpSockaddr = copy;
    entry->Address.iSockaddrLength = socketAddressLength;
    **tail = entry;
    *tail = &entry->Next;
    return ERROR_SUCCESS;
}

/*--- DNS (Windows XP's GetAdapterDnsInfo and GetAdapterDnsServers) -----------*/
static HKEY_ OpenTcpipInterfaceKey(const char *adapterName)
{
    static const char prefix[] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    char path[sizeof(prefix) + 260];
    HKEY_ key = NULL;
    SIZE_T length = 0, i;
    for (i = 0; prefix[i] != 0; i++) path[length++] = prefix[i];
    for (i = 0; adapterName[i] != 0 && length + 1 < sizeof(path); i++) path[length++] = adapterName[i];
    path[length] = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE_, path, 0, KEY_READ_, &key) != ERROR_SUCCESS) return NULL;
    return key;
}

static BOOL ReadRegistryDword(HKEY_ key, LPCSTR name, DWORD *value)
{
    DWORD type, bytes = sizeof(DWORD);
    return RegQueryValueExA(key, name, NULL, &type, (BYTE *)value, &bytes) == ERROR_SUCCESS &&
           type == REG_DWORD_ && bytes == sizeof(DWORD);
}

/* The DNS servers: NameServer (set by hand), or DhcpNameServer when that is
   missing or empty; the list is split at spaces, commas and semicolons and an
   empty field ends it, as in Windows XP. Each field is taken as a numeric
   IPv4 address (Windows XP asks getaddrinfo with AI_NUMERICHOST; an IPv6
   literal needs the IPv6 stack, which Windows 2000 lacks). Windows XP
   initialises Winsock once for this (and never releases it); so does this. */
static DWORD AddDnsServers(HKEY_ key, ADAPTER_ADDRESSES *adapter)
{
    static LONG winsockStarted;
    char list[DNS_SERVER_LIST_BYTES + 1];
    DWORD type, bytes, i, status = ERROR_SUCCESS;
    LONG result;
    const char *field;
    ADAPTER_ADDRESS_ENTRY **tail;

    if (InterlockedExchange(&winsockStarted, 1) == 0) {
        EXW_WSADATA data;
        if (WSAStartup(2, &data) != 0) return ERROR_SUCCESS;
    }
    ZeroBytes(list, sizeof(list));
    bytes = DNS_SERVER_LIST_BYTES;
    result = RegQueryValueExA(key, "NameServer", NULL, &type, (BYTE *)list, &bytes);
    if (result == (LONG)ERROR_FILE_NOT_FOUND_) { bytes = 0; type = REG_SZ_; }
    else if (result != ERROR_SUCCESS) return ERROR_SUCCESS;
    if (type != REG_SZ_) return ERROR_SUCCESS;
    if (bytes == 0 || list[0] == 0) {
        bytes = DNS_SERVER_LIST_BYTES;
        result = RegQueryValueExA(key, "DhcpNameServer", NULL, &type, (BYTE *)list, &bytes);
        if (result == (LONG)ERROR_FILE_NOT_FOUND_) bytes = 0;
        else if (result != ERROR_SUCCESS) return ERROR_SUCCESS;
    }
    for (tail = &adapter->FirstDnsServerAddress; *tail != NULL; tail = &(*tail)->Next) {}
    if (bytes == 0 || list[0] == 0) return ERROR_SUCCESS;
    if (bytes > DNS_SERVER_LIST_BYTES) bytes = DNS_SERVER_LIST_BYTES;
    for (i = 0; i < bytes; i++)
        if (list[i] == ' ' || list[i] == ',' || list[i] == ';') list[i] = 0;
    list[bytes] = 0;
    for (field = list; *field != 0 && status == ERROR_SUCCESS; field += AnsiLength(field) + 1) {
        ULONG address = inet_addr(field);
        SOCKADDR_IN_ socketAddress;
        if (address == 0xFFFFFFFFUL) continue;          /* not an IPv4 literal */
        ZeroBytes(&socketAddress, sizeof(socketAddress));
        socketAddress.sin_family = AF_INET_;
        socketAddress.sin_addr = address;
        status = AppendAddressEntry(&tail, &socketAddress, (INT)sizeof(socketAddress));
    }
    return status;
}

/* DnsSuffix, Flags (dynamic DNS) and the DNS servers of a new record: the
   "Domain" set by hand, or the "DhcpDomain" the DHCP server gave; dynamic DNS
   registration is on unless "RegistrationEnabled" is 0, and the adapter's
   suffix is registered too when "RegisterAdapterName" is set. An adapter
   without a TCP/IP key (the loopback interface) has an empty suffix and no
   servers. */
static DWORD FillDnsInfo(ADAPTER_ADDRESSES *adapter, const char *adapterName, ULONG flags, ULONG family)
{
    static const WCHAR domainName[] = { 'D','o','m','a','i','n', 0 };
    static const WCHAR dhcpDomainName[] = { 'D','h','c','p','D','o','m','a','i','n', 0 };
    WCHAR suffix[DNS_SUFFIX_BYTES / sizeof(WCHAR) + 1];
    HKEY_ key = OpenTcpipInterfaceKey(adapterName);
    DWORD type, bytes, value, status = ERROR_SUCCESS;
    LONG result;

    ZeroBytes(suffix, sizeof(suffix));
    adapter->DnsSuffix = NULL;
    adapter->Flags = IP_ADAPTER_DDNS_ENABLED;
    if (key != NULL) {
        bytes = DNS_SUFFIX_BYTES;
        result = RegQueryValueExW(key, domainName, NULL, &type, (BYTE *)suffix, &bytes);
        if (result == (LONG)ERROR_FILE_NOT_FOUND_) { bytes = 0; type = REG_SZ_; }
        if ((result == ERROR_SUCCESS || result == (LONG)ERROR_FILE_NOT_FOUND_) && type == REG_SZ_) {
            if (bytes == 0 || suffix[0] == 0) {
                bytes = DNS_SUFFIX_BYTES;
                result = RegQueryValueExW(key, dhcpDomainName, NULL, &type, (BYTE *)suffix, &bytes);
                if (result == (LONG)ERROR_FILE_NOT_FOUND_) { result = ERROR_SUCCESS; suffix[0] = 0; }
            }
            if (result == ERROR_SUCCESS) {
                if (ReadRegistryDword(key, "RegistrationEnabled", &value) && value == 0)
                    adapter->Flags &= ~(ULONG)IP_ADAPTER_DDNS_ENABLED;
                if (ReadRegistryDword(key, "RegisterAdapterName", &value) && value != 0)
                    adapter->Flags |= IP_ADAPTER_REGISTER_ADAPTER_SUFFIX;
                if (!(flags & GAA_FLAG_SKIP_DNS_SERVER) && family != AF_INET6_)
                    status = AddDnsServers(key, adapter);
            }
        }
        RegCloseKey(key);
    }
    suffix[DNS_SUFFIX_BYTES / sizeof(WCHAR)] = 0;
    adapter->DnsSuffix = (WCHAR *)HeapAllocate((WideLength(suffix) + 1) * sizeof(WCHAR));
    if (adapter->DnsSuffix == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    CopyBytes(adapter->DnsSuffix, suffix, (WideLength(suffix) + 1) * sizeof(WCHAR));
    return status;
}

/*--- adapters ----------------------------------------------------------------*/
/* What a new adapter record starts from (Windows XP's NewIpAdapter
   arguments). */
typedef struct {
    const char  *adapterName;
    DWORD        ifIndex;
    ULONG        ifType;
    ULONG        mtu;
    const BYTE  *physicalAddress;
    ULONG        physicalAddressLength;
    const WCHAR *description;
    const WCHAR *friendlyName;
    const DWORD *zoneIndices;            /* 14 values; the last two zones stay 0 */
} NEW_ADAPTER;

/* The record of an adapter: an existing one with the same name (Windows XP
   merges IPv4 and IPv6 interfaces of one adapter that way), else a new one
   appended to the list. */
static DWORD FindOrCreateAdapter(ADAPTER_ADDRESSES *head, ADAPTER_ADDRESSES ***tail,
                                 const NEW_ADAPTER *source, ULONG flags, ULONG family,
                                 ADAPTER_ADDRESSES **record)
{
    ADAPTER_ADDRESSES *adapter;
    SIZE_T length;
    DWORD status, i;

    for (adapter = head; adapter != NULL; adapter = adapter->Next) {
        if (AnsiEqual(adapter->AdapterName, source->adapterName)) {
            if (source->ifIndex != 0) adapter->IfIndex = source->ifIndex;
            *record = adapter;
            return ERROR_SUCCESS;
        }
    }
    adapter = NewAdapterRecord();
    if (adapter == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    length = AnsiLength(source->adapterName) + 1;
    adapter->AdapterName = (char *)HeapAllocate(length);
    adapter->Description = (WCHAR *)HeapAllocate((WideLength(source->description) + 1) * sizeof(WCHAR));
    adapter->FriendlyName = (WCHAR *)HeapAllocate((WideLength(source->friendlyName) + 1) * sizeof(WCHAR));
    if (adapter->AdapterName == NULL || adapter->Description == NULL || adapter->FriendlyName == NULL) {
        FreeAdapterList(adapter);
        return ERROR_NOT_ENOUGH_MEMORY_;
    }
    CopyBytes(adapter->AdapterName, source->adapterName, length);
    CopyBytes(adapter->Description, source->description, (WideLength(source->description) + 1) * sizeof(WCHAR));
    CopyBytes(adapter->FriendlyName, source->friendlyName, (WideLength(source->friendlyName) + 1) * sizeof(WCHAR));
    adapter->Length = sizeof(ADAPTER_ADDRESSES);
    adapter->IfIndex = source->ifIndex;
    adapter->Ipv6IfIndex = 0;
    adapter->OperStatus = IF_OPER_STATUS_UP;
    for (i = 0; i < 14; i++) adapter->ZoneIndices[i] = source->zoneIndices[i];
    adapter->Mtu = source->mtu;
    adapter->IfType = source->ifType;
    adapter->PhysicalAddressLength = source->physicalAddressLength;
    CopyBytes(adapter->PhysicalAddress, source->physicalAddress, source->physicalAddressLength);

    status = FillDnsInfo(adapter, source->adapterName, flags, family);
    if (adapter->DnsSuffix == NULL) {
        FreeAdapterList(adapter);
        return ERROR_NOT_ENOUGH_MEMORY_;
    }
    **tail = adapter;
    *tail = &adapter->Next;
    *record = adapter;
    return status;
}

/* The multicast groups joined on an address: Windows 2000's GetIgmpList,
   asked with a buffer that grows until the list fits. A stack that cannot
   answer for the address leaves the list empty. */
static DWORD AddMulticastGroups(ULONG address, ADAPTER_ADDRESSES *adapter, ADAPTER_ADDRESS_ENTRY ***tail)
{
    ULONG capacity = 16 * sizeof(ULONG), size, count, i;
    ULONG *groups = NULL;
    DWORD status = ERROR_SUCCESS;
    int attempt;

    if (g_iphlpapi.GetIgmpList == NULL) return ERROR_SUCCESS;
    for (attempt = 0; attempt < 8; attempt++) {
        groups = (ULONG *)HeapAllocate(capacity);
        if (groups == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
        size = capacity;
        status = g_iphlpapi.GetIgmpList(address, groups, &size);
        if (status == ERROR_SUCCESS) break;
        HeapRelease(groups);
        groups = NULL;
        if (status != ERROR_INSUFFICIENT_BUFFER && status != ERROR_MORE_DATA_ &&
            status != ERROR_BUFFER_OVERFLOW_)
            return ERROR_SUCCESS;
        capacity = (size > capacity) ? size : capacity * 4;
    }
    if (groups == NULL) return ERROR_SUCCESS;
    count = size / sizeof(ULONG);
    for (i = 0; i < count && status == ERROR_SUCCESS; i++) {
        /* A group already listed for the adapter (joined on another of its
           addresses) is not repeated. */
        const ADAPTER_ADDRESS_ENTRY *existing;
        BOOL known = FALSE;
        SOCKADDR_IN_ group;
        for (existing = adapter->FirstMulticastAddress; existing != NULL; existing = existing->Next) {
            const SOCKADDR_IN_ *listed = (const SOCKADDR_IN_ *)existing->Address.lpSockaddr;
            if (listed->sin_family == AF_INET_ && listed->sin_addr == groups[i]) { known = TRUE; break; }
        }
        if (known) continue;
        ZeroBytes(&group, sizeof(group));
        group.sin_family = AF_INET_;
        group.sin_addr = groups[i];
        status = AppendAddressEntry(tail, &group, (INT)sizeof(group));
    }
    HeapRelease(groups);
    return status;
}

/* Windows XP's AddIPv4UnicastAddressInfo for one row of the address table. */
static DWORD AddIpv4Address(const IP_ADAPTER_INFO_ *source, const MIB_IPADDRROW_ *row,
                            ADAPTER_ADDRESSES *adapter, ADAPTER_UNICAST ***unicastTail,
                            ADAPTER_ADDRESS_ENTRY ***multicastTail, ULONG flags)
{
    ULONG address = row->dwAddr;
    if (address == 0) return ERROR_SUCCESS;
    if ((address & 0xFF) == 0) {                    /* 0.x.x.x: a receive-only adapter */
        adapter->Flags |= IP_ADAPTER_RECEIVE_ONLY;
        return ERROR_SUCCESS;
    }
    if (!(flags & GAA_FLAG_SKIP_UNICAST)) {
        ADAPTER_UNICAST *unicast = (ADAPTER_UNICAST *)HeapAllocate(sizeof(ADAPTER_UNICAST));
        SOCKADDR_IN_ *socketAddress;
        ULONG lifetime;
        if (unicast == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
        socketAddress = NewIpv4SocketAddress(address);
        if (socketAddress == NULL) { HeapRelease(unicast); return ERROR_NOT_ENOUGH_MEMORY_; }
        ZeroBytes(unicast, sizeof(*unicast));
        **unicastTail = unicast;
        *unicastTail = &unicast->Next;
        unicast->Length = sizeof(ADAPTER_UNICAST);
        unicast->Address.lpSockaddr = socketAddress;
        unicast->Address.iSockaddrLength = sizeof(SOCKADDR_IN_);
        /* All three lifetimes: the DHCP lease's end minus now (Windows XP
           reports the same arithmetic for every address, a static one
           included). */
        lifetime = (ULONG)(source->LeaseExpires - time(NULL));
        unicast->ValidLifetime = lifetime;
        unicast->PreferredLifetime = lifetime;
        unicast->LeaseLifetime = lifetime;
        unicast->PrefixOrigin = IP_PREFIX_ORIGIN_MANUAL;
        unicast->SuffixOrigin = IP_SUFFIX_ORIGIN_MANUAL;
        if (source->DhcpEnabled) {
            if ((address & 0xFFFF) == LINK_LOCAL_FIRST_OCTETS) {
                unicast->PrefixOrigin = IP_PREFIX_ORIGIN_WELL_KNOWN;
                unicast->SuffixOrigin = IP_SUFFIX_ORIGIN_RANDOM;
            } else {
                unicast->PrefixOrigin = IP_PREFIX_ORIGIN_DHCP;
                unicast->SuffixOrigin = IP_SUFFIX_ORIGIN_DHCP;
            }
        }
        unicast->DadState = IP_DAD_STATE_PREFERRED;
        unicast->Flags = 0;
        if (unicast->SuffixOrigin != IP_SUFFIX_ORIGIN_RANDOM && address != LOOPBACK_AS_XP_COMPARES &&
            (address & 0xFFFF) != LINK_LOCAL_FIRST_OCTETS)
            unicast->Flags = IP_ADAPTER_ADDRESS_DNS_ELIGIBLE;
        if (row->wType & MIB_IPADDR_TRANSIENT) unicast->Flags |= IP_ADAPTER_ADDRESS_TRANSIENT;
        if (row->wType & MIB_IPADDR_PRIMARY)   unicast->Flags |= IP_ADAPTER_ADDRESS_PRIMARY_MARK;
    }
    if (flags & GAA_FLAG_SKIP_MULTICAST) return ERROR_SUCCESS;
    return AddMulticastGroups(address, adapter, multicastTail);
}

/* Windows XP's AddIPv4Prefix for each configured address of the adapter:
   address AND mask, with the mask's length; a prefix already listed is not
   repeated. */
static DWORD AddIpv4Prefixes(const IP_ADAPTER_INFO_ *source, ADAPTER_ADDRESSES *adapter)
{
    const IP_ADDR_STRING_ *entry;
    ADAPTER_PREFIX **tail = &adapter->FirstPrefix;
    while (*tail != NULL) tail = &(*tail)->Next;
    for (entry = &source->IpAddressList; entry != NULL; entry = entry->Next) {
        ULONG mask, prefixAddress, prefixLength;
        const ADAPTER_PREFIX *existing;
        ADAPTER_PREFIX *prefix;
        SOCKADDR_IN_ *socketAddress;
        BOOL known = FALSE;
        if (entry->IpAddress[0] == 0) continue;
        mask = inet_addr(entry->IpMask);
        prefixAddress = inet_addr(entry->IpAddress) & mask;
        prefixLength = MaskToPrefixLength(HostOrder(mask));
        for (existing = adapter->FirstPrefix; existing != NULL; existing = existing->Next) {
            const SOCKADDR_IN_ *listed = (const SOCKADDR_IN_ *)existing->Address.lpSockaddr;
            if (existing->PrefixLength == prefixLength && listed->sin_family == AF_INET_ &&
                listed->sin_addr == prefixAddress) { known = TRUE; break; }
        }
        if (known) continue;
        prefix = (ADAPTER_PREFIX *)HeapAllocate(sizeof(ADAPTER_PREFIX));
        if (prefix == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
        socketAddress = NewIpv4SocketAddress(prefixAddress);
        if (socketAddress == NULL) { HeapRelease(prefix); return ERROR_NOT_ENOUGH_MEMORY_; }
        ZeroBytes(prefix, sizeof(*prefix));
        *tail = prefix;
        tail = &prefix->Next;
        prefix->Length = sizeof(ADAPTER_PREFIX);
        prefix->Address.lpSockaddr = socketAddress;
        prefix->Address.iSockaddrLength = sizeof(SOCKADDR_IN_);
        prefix->PrefixLength = prefixLength;
    }
    return ERROR_SUCCESS;
}

/* Windows XP's AddIPv4InterfaceInfo: the record of one IPv4 interface. */
static DWORD AddIpv4Interface(const IP_ADAPTER_INFO_ *source, ADAPTER_ADDRESSES **head,
                              ADAPTER_ADDRESSES ***tail, ULONG flags, ULONG family,
                              const MIB_IPADDRTABLE_ *addressTable)
{
    WCHAR description[DESCRIPTION_CAPACITY];
    WCHAR friendlyName[FRIENDLY_NAME_CAPACITY];
    DWORD zoneIndices[16];
    MIB_IFROW_ interfaceRow;
    GUID_ adapterGuid;
    NEW_ADAPTER newAdapter;
    ADAPTER_ADDRESSES *adapter;
    ADAPTER_UNICAST **unicastTail;
    ADAPTER_ADDRESS_ENTRY **multicastTail;
    DWORD status, i;

    /* The description, widened with the system code page; one that does not
       end within 128 characters is cut there. */
    if (ExCoreAnsiToWide(source->Description, -1, description, DESCRIPTION_CAPACITY) == 0) {
        INT converted = ExCoreAnsiToWide(source->Description, DESCRIPTION_CAPACITY - 1, description,
                                         DESCRIPTION_CAPACITY - 1);
        description[converted > 0 ? converted : 0] = 0;
    }

    ZeroBytes(&interfaceRow, sizeof(interfaceRow));
    if (g_iphlpapi.GetIfEntryFromStack == NULL) return ERROR_NOT_FOUND_;
    status = g_iphlpapi.GetIfEntryFromStack(&interfaceRow, source->Index, FALSE);
    if (status != ERROR_SUCCESS) return status;

    if (!AdapterNameToGuid(source->AdapterName, &adapterGuid)) ZeroBytes(&adapterGuid, sizeof(adapterGuid));
    /* Zone indices: the interface for the first four scopes, 1 for the rest. */
    for (i = 0; i < 4; i++) zoneIndices[i] = source->Index;
    for (i = 4; i < 16; i++) zoneIndices[i] = 1;
    if (flags & GAA_FLAG_SKIP_FRIENDLY_NAME) friendlyName[0] = 0;
    else FriendlyNameOf(&adapterGuid, source->AdapterName, friendlyName, FRIENDLY_NAME_CAPACITY);
    friendlyName[FRIENDLY_NAME_CAPACITY - 1] = 0;

    newAdapter.adapterName = source->AdapterName;
    newAdapter.ifIndex = source->Index;
    newAdapter.ifType = source->Type;
    newAdapter.mtu = interfaceRow.dwMtu;
    newAdapter.physicalAddress = source->Address;
    newAdapter.physicalAddressLength = source->AddressLength <= 8 ? source->AddressLength : 8;
    newAdapter.description = description;
    newAdapter.friendlyName = friendlyName;
    newAdapter.zoneIndices = zoneIndices;
    status = FindOrCreateAdapter(*head, tail, &newAdapter, flags, family, &adapter);
    if (adapter == NULL || (status != ERROR_SUCCESS && adapter->DnsSuffix == NULL)) return status;
    if (*head == NULL) *head = adapter;
    if (status != ERROR_SUCCESS) return status;

    adapter->OperStatus = OperStatusFromMib(interfaceRow.dwOperStatus);
    if (source->DhcpEnabled) adapter->Flags |= IP_ADAPTER_DHCP_ENABLED;

    unicastTail = &adapter->FirstUnicastAddress;
    while (*unicastTail != NULL) unicastTail = &(*unicastTail)->Next;
    multicastTail = &adapter->FirstMulticastAddress;
    while (*multicastTail != NULL) multicastTail = &(*multicastTail)->Next;
    for (i = 0; addressTable != NULL && i < addressTable->dwNumEntries; i++) {
        if (addressTable->table[i].dwIndex != source->Index) continue;
        status = AddIpv4Address(source, &addressTable->table[i], adapter, &unicastTail, &multicastTail, flags);
        if (status != ERROR_SUCCESS) return status;
    }
    if (flags & GAA_FLAG_INCLUDE_PREFIX) return AddIpv4Prefixes(source, adapter);
    return ERROR_SUCCESS;
}

/* Windows XP's FixPrimaryOrder: in each unicast list, the addresses marked
   primary move to the front -- the last of them first -- and the others
   follow in their order. */
static void MovePrimaryAddressesFirst(ADAPTER_ADDRESSES *adapter)
{
    for (; adapter != NULL; adapter = adapter->Next) {
        ADAPTER_UNICAST *primaries = NULL, *lastPrimary = NULL;
        ADAPTER_UNICAST **link = &adapter->FirstUnicastAddress;
        while (*link != NULL) {
            ADAPTER_UNICAST *unicast = *link;
            if (unicast->Flags & IP_ADAPTER_ADDRESS_PRIMARY_MARK) {
                *link = unicast->Next;
                unicast->Next = primaries;
                if (primaries == NULL) lastPrimary = unicast;
                primaries = unicast;
            } else {
                link = &unicast->Next;
            }
        }
        if (primaries != NULL) {
            lastPrimary->Next = adapter->FirstUnicastAddress;
            adapter->FirstUnicastAddress = primaries;
        }
    }
}

/* The loopback interface record Windows XP appends after the adapters. */
static const IP_ADAPTER_INFO_ *LoopbackInterface(void)
{
    static IP_ADAPTER_INFO_ loopback;
    static const char name[] = "MS TCP Loopback interface";
    if (loopback.Index == 0) {
        SIZE_T i;
        for (i = 0; i < sizeof(name); i++) {
            loopback.AdapterName[i] = name[i];
            loopback.Description[i] = name[i];
        }
        loopback.Type = LOOPBACK_INTERFACE_TYPE;
        loopback.Index = LOOPBACK_INTERFACE_INDEX;
    }
    return &loopback;
}

/* Windows XP's GetAdapterAddresses for the IPv4 part: the adapter list,
   then the loopback interface. */
static DWORD BuildIpv4Adapters(ULONG family, ULONG flags, ADAPTER_ADDRESSES **head,
                               ADAPTER_ADDRESSES ***tail)
{
    IP_ADAPTER_INFO_ *adapters = NULL;
    const IP_ADAPTER_INFO_ *adapter;
    MIB_IPADDRTABLE_ *addressTable = NULL;
    ULONG size = 0;
    DWORD status;

    /* The adapter list (none when GetAdaptersInfo has nothing to report). */
    if (g_iphlpapi.GetAdaptersInfo != NULL && g_iphlpapi.GetAdaptersInfo(NULL, &size) == ERROR_BUFFER_OVERFLOW_ &&
        size != 0) {
        adapters = (IP_ADAPTER_INFO_ *)HeapAllocate(size);
        if (adapters != NULL && g_iphlpapi.GetAdaptersInfo(adapters, &size) != ERROR_SUCCESS) {
            HeapRelease(adapters);
            adapters = NULL;
        }
    }

    /* The IPv4 address table, unordered, as Windows XP reads it. */
    size = 0;
    if (g_iphlpapi.GetIpAddrTable == NULL) status = ERROR_NOT_FOUND_;
    else status = g_iphlpapi.GetIpAddrTable(NULL, &size, FALSE);
    if (status == ERROR_INSUFFICIENT_BUFFER) {
        addressTable = (MIB_IPADDRTABLE_ *)HeapAllocate(size);
        status = addressTable == NULL ? ERROR_NOT_ENOUGH_MEMORY_
                                      : g_iphlpapi.GetIpAddrTable(addressTable, &size, FALSE);
    }

    if (status == ERROR_SUCCESS) {
        for (adapter = adapters; adapter != NULL && status == ERROR_SUCCESS; adapter = adapter->Next)
            if (adapter->AdapterName[0] != 0)
                status = AddIpv4Interface(adapter, head, tail, flags, family, addressTable);
        if (status == ERROR_SUCCESS)
            status = AddIpv4Interface(LoopbackInterface(), head, tail, flags, family, addressTable);
        if (status == ERROR_SUCCESS)
            MovePrimaryAddressesFirst(*head);
    }
    HeapRelease(addressTable);
    HeapRelease(adapters);
    return status;
}

/*--- packing (Windows XP's GetSizeofAdapterAddresses and the copy in
      GetAdapterAddressesEx) ----------------------------------------------------*/
static ULONG PackedSize(const ADAPTER_ADDRESSES *adapter)
{
    ULONG_PTR size = 0;
    for (; adapter != NULL; adapter = adapter->Next) {
        const ADAPTER_UNICAST *unicast;
        const ADAPTER_ADDRESS_ENTRY *entry;
        const ADAPTER_PREFIX *prefix;
        size = AlignUp4(size + sizeof(ADAPTER_ADDRESSES) +
                        (WideLength(adapter->FriendlyName) + 1) * sizeof(WCHAR) +
                        (WideLength(adapter->Description) + 1) * sizeof(WCHAR) +
                        (WideLength(adapter->DnsSuffix) + 1) * sizeof(WCHAR) +
                        AnsiLength(adapter->AdapterName) + 1);
        for (unicast = adapter->FirstUnicastAddress; unicast != NULL; unicast = unicast->Next)
            size += sizeof(ADAPTER_UNICAST) + AlignUp4((ULONG_PTR)unicast->Address.iSockaddrLength);
        for (entry = adapter->FirstAnycastAddress; entry != NULL; entry = entry->Next)
            size += sizeof(ADAPTER_ADDRESS_ENTRY) + AlignUp4((ULONG_PTR)entry->Address.iSockaddrLength);
        for (entry = adapter->FirstMulticastAddress; entry != NULL; entry = entry->Next)
            size += sizeof(ADAPTER_ADDRESS_ENTRY) + AlignUp4((ULONG_PTR)entry->Address.iSockaddrLength);
        for (entry = adapter->FirstDnsServerAddress; entry != NULL; entry = entry->Next)
            size += sizeof(ADAPTER_ADDRESS_ENTRY) + AlignUp4((ULONG_PTR)entry->Address.iSockaddrLength);
        for (prefix = adapter->FirstPrefix; prefix != NULL; prefix = prefix->Next)
            size += sizeof(ADAPTER_PREFIX) + AlignUp4((ULONG_PTR)prefix->Address.iSockaddrLength);
    }
    return (ULONG)size;
}

/* Copies one address list (records of recordSize bytes whose Next and
   Address fields sit where the 24-byte records have them) into the output at
   *cursor; *link is the pointer to fill with the first copy. */
static void PackAddressList(const void *first, SIZE_T recordSize, BYTE **cursor, void **link)
{
    const ADAPTER_ADDRESS_ENTRY *source = (const ADAPTER_ADDRESS_ENTRY *)first;
    while (source != NULL) {
        ADAPTER_ADDRESS_ENTRY *copy = (ADAPTER_ADDRESS_ENTRY *)*cursor;
        *link = copy;
        CopyBytes(copy, source, recordSize);
        *cursor += recordSize;
        copy->Address.lpSockaddr = *cursor;
        CopyBytes(*cursor, source->Address.lpSockaddr, (SIZE_T)source->Address.iSockaddrLength);
        *cursor = (BYTE *)AlignUp4((ULONG_PTR)*cursor + (ULONG_PTR)source->Address.iSockaddrLength);
        link = (void **)&copy->Next;
        source = source->Next;
    }
}

static void PackAdapters(const ADAPTER_ADDRESSES *adapter, ULONG flags, BYTE *output)
{
    BYTE *cursor = output;
    ADAPTER_ADDRESSES *copy = NULL;
    for (; adapter != NULL; adapter = adapter->Next) {
        SIZE_T bytes;
        copy = (ADAPTER_ADDRESSES *)cursor;
        CopyBytes(copy, adapter, sizeof(ADAPTER_ADDRESSES));
        cursor += sizeof(ADAPTER_ADDRESSES);
        /* the strings: friendly name, description, DNS suffix, adapter name */
        bytes = (WideLength(adapter->FriendlyName) + 1) * sizeof(WCHAR);
        copy->FriendlyName = (WCHAR *)cursor;
        CopyBytes(cursor, adapter->FriendlyName, bytes);
        cursor += bytes;
        bytes = (WideLength(adapter->Description) + 1) * sizeof(WCHAR);
        copy->Description = (WCHAR *)cursor;
        CopyBytes(cursor, adapter->Description, bytes);
        cursor += bytes;
        bytes = (WideLength(adapter->DnsSuffix) + 1) * sizeof(WCHAR);
        copy->DnsSuffix = (WCHAR *)cursor;
        CopyBytes(cursor, adapter->DnsSuffix, bytes);
        cursor += bytes;
        bytes = AnsiLength(adapter->AdapterName) + 1;
        copy->AdapterName = (char *)cursor;
        CopyBytes(cursor, adapter->AdapterName, bytes);
        cursor = (BYTE *)AlignUp4((ULONG_PTR)cursor + bytes);
        /* the address lists, in Windows XP's order; a list the flags asked
           away is not copied */
        copy->FirstUnicastAddress = NULL;
        copy->FirstAnycastAddress = NULL;
        copy->FirstMulticastAddress = NULL;
        copy->FirstDnsServerAddress = NULL;
        copy->FirstPrefix = NULL;
        if (!(flags & GAA_FLAG_SKIP_UNICAST))
            PackAddressList(adapter->FirstUnicastAddress, sizeof(ADAPTER_UNICAST), &cursor,
                            (void **)&copy->FirstUnicastAddress);
        if (!(flags & GAA_FLAG_SKIP_ANYCAST))
            PackAddressList(adapter->FirstAnycastAddress, sizeof(ADAPTER_ADDRESS_ENTRY), &cursor,
                            (void **)&copy->FirstAnycastAddress);
        if (!(flags & GAA_FLAG_SKIP_MULTICAST))
            PackAddressList(adapter->FirstMulticastAddress, sizeof(ADAPTER_ADDRESS_ENTRY), &cursor,
                            (void **)&copy->FirstMulticastAddress);
        if (!(flags & GAA_FLAG_SKIP_DNS_SERVER))
            PackAddressList(adapter->FirstDnsServerAddress, sizeof(ADAPTER_ADDRESS_ENTRY), &cursor,
                            (void **)&copy->FirstDnsServerAddress);
        if (flags & GAA_FLAG_INCLUDE_PREFIX)
            PackAddressList(adapter->FirstPrefix, sizeof(ADAPTER_PREFIX), &cursor,
                            (void **)&copy->FirstPrefix);
        copy->Next = (ADAPTER_ADDRESSES *)cursor;
    }
    if (copy != NULL) copy->Next = NULL;
}

/*===========================================================================
  GetAdaptersAddresses(Family, Flags, Reserved, AdapterAddresses, SizePointer)
===========================================================================*/
ULONG WINAPI ExWsockGetAdaptersAddresses(ULONG Family, ULONG Flags, PVOID Reserved,
                                         ADAPTER_ADDRESSES *AdapterAddresses, ULONG *SizePointer)
{
    ADAPTER_ADDRESSES *head = NULL, **tail = &head;
    DWORD status = ERROR_SUCCESS;
    ULONG needed;

    if (IsBadReadPtr(SizePointer, sizeof(ULONG)) || IsBadWritePtr(SizePointer, sizeof(ULONG)) ||
        Reserved != NULL ||
        (AdapterAddresses != NULL && IsBadWritePtr(AdapterAddresses, sizeof(ADAPTER_ADDRESSES))))
        return ERROR_INVALID_PARAMETER;
    if (!ResolveIphlpapi()) return ERROR_NO_DATA_;

    if (Family == AF_UNSPEC_ || Family == AF_INET_)
        status = BuildIpv4Adapters(Family, Flags, &head, &tail);
    /* AF_UNSPEC / AF_INET6: the IPv6 interfaces need the IPv6 stack, which
       Windows 2000 does not have -- nothing to add, as on Windows XP without
       IPv6 installed. */
    if (status != ERROR_SUCCESS) {
        FreeAdapterList(head);
        return status;
    }
    if (head == NULL) return ERROR_NO_DATA_;

    needed = PackedSize(head);
    if (AdapterAddresses == NULL || *SizePointer < needed) {
        *SizePointer = needed;
        FreeAdapterList(head);
        return ERROR_BUFFER_OVERFLOW_;
    }
    ZeroBytes(AdapterAddresses, *SizePointer);
    PackAdapters(head, Flags, (BYTE *)AdapterAddresses);
    FreeAdapterList(head);
    return ERROR_SUCCESS;
}
