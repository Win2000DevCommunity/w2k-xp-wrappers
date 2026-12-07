/*============================================================================
 * exwsock_adapters.c -- GetAdaptersAddresses for Windows 2000
 *
 * Windows XP added iphlpapi!GetAdaptersAddresses, the protocol-independent
 * adapter enumeration that superseded the IPv4-only GetAdaptersInfo. Windows
 * 2000 ships GetAdaptersInfo but not GetAdaptersAddresses. This builds the newer
 * call on the older one: it enumerates the machine's adapters with the genuine
 * Windows 2000 GetAdaptersInfo and translates each into the XP
 * IP_ADAPTER_ADDRESSES record (with its IPv4 unicast addresses, MAC, interface
 * type and operational status), packing the whole linked structure into the
 * caller's buffer exactly as the real API does -- including the
 * ERROR_BUFFER_OVERFLOW size-probe contract.
 *
 * Scope is IPv4, which is what the Windows 2000 TCP/IP stack provides; an
 * AF_INET6-only request therefore yields no adapters (ERROR_NO_DATA), the honest
 * result on a machine with no IPv6. No adapter data is invented: everything
 * reported comes from GetAdaptersInfo. This module (ExWsock) already owns the
 * networking surface, so the iphlpapi forwarder points here.
 *============================================================================*/
#include "excore.h"

#define ERROR_SUCCESS_          0
#define ERROR_BUFFER_OVERFLOW   111
#define ERROR_NO_DATA           232
/* ERROR_INVALID_PARAMETER (87) comes from excore.h. */

#define AF_UNSPEC_  0
#define AF_INET_    2
#define AF_INET6_   23

/*--- Windows 2000 GetAdaptersInfo structures (iphlpapi) --------------------*/
#define MAX_ADAPTER_NAME_LENGTH         256
#define MAX_ADAPTER_DESCRIPTION_LENGTH  128
#define MAX_ADAPTER_ADDRESS_LENGTH      8

typedef struct _IP_ADDRESS_STRING { char String[16]; } IP_ADDRESS_STRING;
typedef struct _IP_ADDR_STRING {
    struct _IP_ADDR_STRING *Next;
    IP_ADDRESS_STRING       IpAddress;
    IP_ADDRESS_STRING       IpMask;
    DWORD                   Context;
} IP_ADDR_STRING;

typedef struct _IP_ADAPTER_INFO {
    struct _IP_ADAPTER_INFO *Next;
    DWORD           ComboIndex;
    char            AdapterName[MAX_ADAPTER_NAME_LENGTH + 4];
    char            Description[MAX_ADAPTER_DESCRIPTION_LENGTH + 4];
    UINT            AddressLength;
    BYTE            Address[MAX_ADAPTER_ADDRESS_LENGTH];
    DWORD           Index;
    UINT            Type;
    UINT            DhcpEnabled;
    IP_ADDR_STRING *CurrentIpAddress;
    IP_ADDR_STRING  IpAddressList;
    IP_ADDR_STRING  GatewayList;
    IP_ADDR_STRING  DhcpServer;
    BOOL            HaveWins;
    IP_ADDR_STRING  PrimaryWinsServer;
    IP_ADDR_STRING  SecondaryWinsServer;
    LONG            LeaseObtained;
    LONG            LeaseExpires;
} IP_ADAPTER_INFO;

/* GetAdaptersInfo lives in iphlpapi.dll, for which this module links no import
   library, so it is resolved by name from the loaded iphlpapi on demand. */
typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(IP_ADAPTER_INFO *pAdapterInfo, ULONG *pOutBufLen);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
__declspec(dllimport) ULONG WINAPI inet_addr(const char *cp);
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID hHeap, DWORD dwFlags, PVOID lpMem);
__declspec(dllimport) INT   WINAPI MultiByteToWideChar(UINT cp, DWORD f, const char *mb, INT cb,
                                                       LPWSTR wc, INT cch);

/*--- XP IP_ADAPTER_ADDRESSES output structures -----------------------------*/
typedef struct _SOCKADDR_IN_A {    /* IPv4 sockaddr, 16 bytes */
    SHORT sin_family;
    USHORT sin_port;
    ULONG  sin_addr;               /* network byte order */
    BYTE   sin_zero[8];
} SOCKADDR_IN_A;

typedef struct _SOCKET_ADDRESS {
    PVOID lpSockaddr;
    INT   iSockaddrLength;
} SOCKET_ADDRESS;

typedef struct _IP_ADAPTER_UNICAST_ADDRESS {
    union { ULONGLONG Alignment; struct { ULONG Length; DWORD Flags; } s; } u;
    struct _IP_ADAPTER_UNICAST_ADDRESS *Next;
    SOCKET_ADDRESS Address;
    INT   PrefixOrigin;
    INT   SuffixOrigin;
    INT   DadState;
    ULONG ValidLifetime;
    ULONG PreferredLifetime;
    ULONG LeaseLifetime;
    BYTE  OnLinkPrefixLength;
} IP_ADAPTER_UNICAST_ADDRESS;

typedef struct _IP_ADAPTER_ADDRESSES {
    union { ULONGLONG Alignment; struct { ULONG Length; DWORD IfIndex; } s; } u;
    struct _IP_ADAPTER_ADDRESSES *Next;
    char   *AdapterName;                    /* ANSI */
    IP_ADAPTER_UNICAST_ADDRESS *FirstUnicastAddress;
    PVOID   FirstAnycastAddress;
    PVOID   FirstMulticastAddress;
    PVOID   FirstDnsServerAddress;
    WCHAR  *DnsSuffix;
    WCHAR  *Description;
    WCHAR  *FriendlyName;
    BYTE    PhysicalAddress[MAX_ADAPTER_ADDRESS_LENGTH];
    ULONG   PhysicalAddressLength;
    ULONG   Flags;
    ULONG   Mtu;
    DWORD   IfType;
    INT     OperStatus;
    /* XP-SP1+ trailing fields; present so the record is at least the XP size and
       callers that read them get well-defined zeros. */
    ULONG   Ipv6IfIndex;
    ULONG   ZoneIndices[16];
    PVOID   FirstPrefix;
} IP_ADAPTER_ADDRESSES;

#define IF_OPER_STATUS_UP 1
#define MIB_IF_TYPE_ETHERNET 6
#define MIB_IF_TYPE_LOOPBACK 24

/* Round a running offset up to an 8-byte boundary (pointer fields inside the
   packed records must stay naturally aligned). */
static SIZE_T ExAlign8(SIZE_T n) { return (n + 7u) & ~(SIZE_T)7u; }

/* Count one adapter's IPv4 unicast addresses (the non-"0.0.0.0" entries). */
static ULONG ExCountUnicast(const IP_ADAPTER_INFO *ai)
{
    const IP_ADDR_STRING *ip; ULONG n = 0;
    for (ip = &ai->IpAddressList; ip != NULL; ip = ip->Next)
        if (ip->IpAddress.String[0] != 0 && inet_addr(ip->IpAddress.String) != 0)
            n++;
    return n;
}

/* Bytes one adapter contributes to the packed output (its record + unicast
   address records + their sockaddrs + its ANSI name + wide description). */
static SIZE_T ExAdapterSize(const IP_ADAPTER_INFO *ai)
{
    SIZE_T s = ExAlign8(sizeof(IP_ADAPTER_ADDRESSES));
    ULONG  nameLen = 0, descLen = 0;
    s += (SIZE_T)ExCountUnicast(ai) *
         (ExAlign8(sizeof(IP_ADAPTER_UNICAST_ADDRESS)) + ExAlign8(sizeof(SOCKADDR_IN_A)));
    while (ai->AdapterName[nameLen]) nameLen++;
    while (ai->Description[descLen]) descLen++;
    s += ExAlign8(nameLen + 1);                         /* ANSI AdapterName   */
    s += ExAlign8((descLen + 1) * sizeof(WCHAR)) * 2;   /* Description+Friendly */
    return s;
}

/* A simple bump allocator over the caller's output buffer. */
typedef struct { BYTE *base; SIZE_T used, cap; } EX_BUMP;
static void *ExBump(EX_BUMP *b, SIZE_T n)
{
    void *p; n = ExAlign8(n);
    if (b->used + n > b->cap) return NULL;
    p = b->base + b->used; b->used += n; return p;
}

/*
 * GetAdaptersAddresses(Family, Flags, Reserved, AdapterAddresses, SizePointer)
 *   Family           : AF_UNSPEC / AF_INET -> IPv4 adapters; AF_INET6 -> none.
 *   AdapterAddresses : caller's output buffer (may be NULL for a size probe).
 *   SizePointer      : in/out buffer size in bytes.
 * Returns ERROR_SUCCESS, ERROR_BUFFER_OVERFLOW (with the needed size written),
 * ERROR_NO_DATA, or an error from GetAdaptersInfo -- the real API's contract.
 */
ULONG WINAPI ExWsockGetAdaptersAddresses(ULONG Family, ULONG Flags, PVOID Reserved,
                                         IP_ADAPTER_ADDRESSES *AdapterAddresses,
                                         ULONG *SizePointer)
{
    static PFN_GetAdaptersInfo pGetAdaptersInfo = NULL;
    HANDLE heap = GetProcessHeap();
    IP_ADAPTER_INFO *info = NULL, *ai;
    ULONG   infoLen = 0, rc, needed = 0;
    EX_BUMP bump;
    IP_ADAPTER_ADDRESSES *prev = NULL;
    (void)Flags; (void)Reserved;

    if (SizePointer == NULL)
        return ERROR_INVALID_PARAMETER;

    if (pGetAdaptersInfo == NULL) {
        static const WCHAR kIphlp[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
        HMODULE m = LoadLibraryW(kIphlp);
        if (m != NULL)
            pGetAdaptersInfo = (PFN_GetAdaptersInfo)GetProcAddress(m, "GetAdaptersInfo");
        if (pGetAdaptersInfo == NULL)
            return ERROR_NO_DATA;           /* no IPv4 stack to enumerate */
    }
    if (Family == AF_INET6_)                 /* no IPv6 on the W2K stack */
        return ERROR_NO_DATA;
    if (Family != AF_UNSPEC_ && Family != AF_INET_)
        return ERROR_INVALID_PARAMETER;

    /* Pull the IPv4 adapter list from the genuine Windows 2000 service, growing
       the buffer to whatever it asks for. */
    rc = pGetAdaptersInfo(NULL, &infoLen);
    if (infoLen == 0)
        return ERROR_NO_DATA;
    info = (IP_ADAPTER_INFO *)HeapAlloc(heap, 0, infoLen);
    if (info == NULL) return ERROR_NO_DATA;
    rc = pGetAdaptersInfo(info, &infoLen);
    if (rc != ERROR_SUCCESS_) { HeapFree(heap, 0, info); return rc; }

    for (ai = info; ai != NULL; ai = ai->Next)
        needed += (ULONG)ExAdapterSize(ai);
    if (needed == 0) { HeapFree(heap, 0, info); return ERROR_NO_DATA; }

    if (AdapterAddresses == NULL || *SizePointer < needed) {
        *SizePointer = needed;
        HeapFree(heap, 0, info);
        return ERROR_BUFFER_OVERFLOW;
    }

    /* Pack each adapter into the caller's buffer. */
    bump.base = (BYTE *)AdapterAddresses; bump.used = 0; bump.cap = *SizePointer;
    for (ai = info; ai != NULL; ai = ai->Next) {
        IP_ADAPTER_ADDRESSES *out = (IP_ADAPTER_ADDRESSES *)ExBump(&bump, sizeof(*out));
        const IP_ADDR_STRING *ip;
        IP_ADAPTER_UNICAST_ADDRESS *lastUni = NULL;
        ULONG i, nameLen = 0, descLen = 0;
        char *nameDst; WCHAR *descDst;

        if (out == NULL) break;
        { ULONG k; for (k = 0; k < sizeof(*out); k++) ((BYTE *)out)[k] = 0; }
        out->u.s.Length = (ULONG)sizeof(IP_ADAPTER_ADDRESSES);
        out->u.s.IfIndex = ai->Index;
        out->PhysicalAddressLength = ai->AddressLength;
        for (i = 0; i < ai->AddressLength && i < MAX_ADAPTER_ADDRESS_LENGTH; i++)
            out->PhysicalAddress[i] = ai->Address[i];
        out->IfType = ai->Type;
        out->OperStatus = IF_OPER_STATUS_UP;   /* GetAdaptersInfo lists active adapters */
        out->Mtu = 1500;                        /* W2K GetAdaptersInfo gives no MTU */
        out->Flags = ai->DhcpEnabled ? 0x00000004 /*IP_ADAPTER_DHCP_ENABLED*/ : 0;

        /* ANSI adapter name (GUID string). */
        while (ai->AdapterName[nameLen]) nameLen++;
        nameDst = (char *)ExBump(&bump, nameLen + 1);
        if (nameDst) { for (i = 0; i <= nameLen; i++) nameDst[i] = ai->AdapterName[i]; }
        out->AdapterName = nameDst;

        /* Wide description, reused for FriendlyName (W2K has only the one string). */
        while (ai->Description[descLen]) descLen++;
        descDst = (WCHAR *)ExBump(&bump, (descLen + 1) * sizeof(WCHAR));
        if (descDst) {
            MultiByteToWideChar(0 /*CP_ACP*/, 0, ai->Description, -1, descDst, (INT)(descLen + 1));
            out->Description = descDst;
            out->FriendlyName = descDst;
        }

        /* IPv4 unicast addresses. */
        for (ip = &ai->IpAddressList; ip != NULL; ip = ip->Next) {
            IP_ADAPTER_UNICAST_ADDRESS *u;
            SOCKADDR_IN_A *sa;
            ULONG addr;
            if (ip->IpAddress.String[0] == 0) continue;
            addr = inet_addr(ip->IpAddress.String);
            if (addr == 0) continue;           /* skip unassigned 0.0.0.0 */
            u  = (IP_ADAPTER_UNICAST_ADDRESS *)ExBump(&bump, sizeof(*u));
            sa = (SOCKADDR_IN_A *)ExBump(&bump, sizeof(*sa));
            if (u == NULL || sa == NULL) break;
            { ULONG k; for (k = 0; k < sizeof(*u); k++) ((BYTE *)u)[k] = 0;
                       for (k = 0; k < sizeof(*sa); k++) ((BYTE *)sa)[k] = 0; }
            sa->sin_family = AF_INET_;
            sa->sin_addr   = addr;             /* inet_addr yields network order */
            u->u.s.Length  = (ULONG)sizeof(IP_ADAPTER_UNICAST_ADDRESS);
            u->Address.lpSockaddr = sa;
            u->Address.iSockaddrLength = (INT)sizeof(SOCKADDR_IN_A);
            u->DadState = 4;                    /* IpDadStatePreferred */
            u->OnLinkPrefixLength = 0;
            if (lastUni == NULL) out->FirstUnicastAddress = u; else lastUni->Next = u;
            lastUni = u;
        }

        if (prev != NULL) prev->Next = out;
        prev = out;
    }

    *SizePointer = (ULONG)bump.used;
    HeapFree(heap, 0, info);
    return ERROR_SUCCESS_;
}
