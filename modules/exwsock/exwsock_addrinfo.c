/*============================================================================
 * exwsock_addrinfo.c -- getaddrinfo / GetAddrInfoW, freeaddrinfo /
 *                       FreeAddrInfoW and getnameinfo / GetNameInfoW for
 *                       Windows 2000, built the way Windows XP's ws2_32
 *                       builds them
 *
 * Windows XP added the protocol-independent name functions to ws2_32;
 * Windows 2000's has gethostbyname and friends only. Steam's client resolves
 * its servers with getaddrinfo; Firefox-era browsers, chat programs and
 * Office do too. The augmented ws2_32 forwards the six functions here.
 *
 * Reverse engineered from Windows XP SP3's ws2_32.dll 5.1.2600.5512 with its
 * public symbols: GetAddrInfoW (0x71ab2899), getaddrinfo (0x71ab2a6f),
 * FreeAddrInfoW = freeaddrinfo (0x71ab2b0b), NewAddrInfo, AppendAddrInfo,
 * ServiceNameLookup (0x71abc0f1), GetIp4Address (0x71ab2798),
 * Dns_Ip6LiteralNameToAddressW (0x71ab27c9), LookupAddressForName
 * (0x71ab5df0), QueryDns (0x71ab5f41), QueryDnsForFamily (0x71ab5fc0),
 * SortIPAddrs (0x71ab63e0), IsIp6Running (0x71ab5d82), GetNameInfoW
 * (0x71abc504), getnameinfo (0x71abc689), LookupNodeByAddr (0x71abc25c),
 * GetServiceNameForPort (0x71abc45b), ConvertAddrinfoFromUnicodeToAnsi.
 *
 * GetAddrInfoW, as Windows XP does it:
 *   - Winsock must be started (else WSANOTINITIALISED, returned as is);
 *   - no node and no service: EAI_NONAME (WSAHOST_NOT_FOUND);
 *   - hints with ai_addrlen, ai_canonname, ai_addr or ai_next set: EAI_FAIL
 *     (WSANO_RECOVERY); AI_CANONNAME without a node: EAI_BADFLAGS
 *     (WSAEINVAL); a family other than AF_UNSPEC / AF_INET / AF_INET6:
 *     EAI_FAMILY (WSAEAFNOSUPPORT); a socket type other than 0, stream,
 *     datagram or raw: EAI_SOCKTYPE (WSAESOCKTNOSUPPORT). Other flag bits are
 *     not looked at;
 *   - the service: a number (strtoul, base 10, the whole string), else the
 *     services database for TCP unless datagrams were asked for and for UDP
 *     unless streams were -- a name only one of them knows picks that socket
 *     type; unknown: EAI_SERVICE (WSATYPE_NOT_FOUND), or EAI_FAIL when the
 *     database failed otherwise;
 *   - a node: an IPv6 literal (WSAStringToAddressW for AF_INET6, then the
 *     "-s.ipv6-literal.net" form for link- and site-local addresses), else
 *     an IPv4 literal (RtlIpv4StringToAddressW, non-strict, the whole string,
 *     and -- unless AI_NUMERICHOST -- three dots), else, unless
 *     AI_NUMERICHOST (EAI_NONAME then), the DNS name space provider
 *     (WSALookupServiceBeginW with SVCID_INET_HOSTADDRBYNAME / the AAAA
 *     class, NS_DNS) -- following aliases up to 8 times, the addresses
 *     sorted (SIO_ADDRESS_LIST_SORT on an IPv6 socket, when there is one),
 *     the canonical name with AI_CANONNAME. A literal's node carries
 *     AI_NUMERICHOST in ai_flags and, with AI_CANONNAME, its numeric text;
 *   - no node: the unspecified (AI_PASSIVE) or loopback address, IPv6 first
 *     when the IPv6 stack is up or AF_INET6 was asked for, then IPv4;
 *   - each result node has the hints' socket type and protocol (0 when not
 *     given), the port in its address, ai_flags 0 (or AI_NUMERICHOST).
 * getaddrinfo widens its strings with the system code page, calls the wide
 * function and narrows the canonical names; both set the Winsock error to
 * their result. GetNameInfoW: a numeric host (WSAAddressToStringW, port
 * cleared) unless NI_NUMERICHOST is absent and the reverse lookup
 * (SVCID_DNS(T_PTR), "d.c.b.a.in-addr.arpa.") finds a name -- NI_NOFQDN cuts
 * it at the first dot, NI_NAMEREQD makes a failed lookup the result -- and a
 * service name (getservbyport, UDP with NI_DGRAM) or number
 * (NI_NUMERICSERV). Without NI_NAMEREQD a failed lookup still leaves the
 * numeric text in the host buffer, but the lookup's error stays the result
 * unless a service was asked for as well: the service step's result replaces
 * it (Windows XP's GetNameInfoW keeps a single status). getnameinfo converts
 * only after a result of 0.
 *
 * On Windows 2000 every step calls the same Winsock services as Windows XP
 * (Windows 2000's ws2_32 and its name space providers do the lookups); the
 * IPv4 parser is Windows XP's RtlIpv4StringToAddressW (ExNtdll). Windows 2000
 * has no IPv6 stack, so AF_INET6 sockets cannot be made and the IPv6 steps
 * find nothing -- exactly what Windows XP does when IPv6 is not installed.
 *============================================================================*/
#include "excore.h"

/*--- Winsock error codes (and the EAI_* names Windows gives them) -----------*/
#define WSA_NOT_ENOUGH_MEMORY_   8         /* EAI_MEMORY   */
#define WSAEFAULT_               10014
#define WSAEINVAL_               10022     /* EAI_BADFLAGS */
#define WSAESOCKTNOSUPPORT_      10044     /* EAI_SOCKTYPE */
#define WSAEAFNOSUPPORT_         10047     /* EAI_FAMILY   */
#define WSANOTINITIALISED_       10093
#define WSASERVICE_NOT_FOUND_    10108
#define WSATYPE_NOT_FOUND_       10109     /* EAI_SERVICE  */
#define WSAHOST_NOT_FOUND_       11001     /* EAI_NONAME   */
#define WSANO_RECOVERY_          11003     /* EAI_FAIL     */
#define WSANO_DATA_              11004     /* EAI_NODATA   */

#define AF_UNSPEC_               0
#define AF_INET_                 2
#define AF_INET6_                23
#define SOCK_STREAM_             1
#define SOCK_DGRAM_              2
#define SOCK_RAW_                3

#define AI_PASSIVE_              0x01
#define AI_CANONNAME_            0x02
#define AI_NUMERICHOST_          0x04

#define NI_NOFQDN_               0x01
#define NI_NUMERICHOST_          0x02
#define NI_NAMEREQD_             0x04
#define NI_NUMERICSERV_          0x08
#define NI_DGRAM_                0x10

#define NS_DNS_                  12
#define LUP_RETURN_NAME_         0x0010
#define LUP_RETURN_ADDR_         0x0100
#define SIO_ADDRESS_LIST_SORT_   0xC8000019UL

#define SOCKADDR_IN_BYTES        16
#define SOCKADDR_IN6_BYTES       28
#define QUERY_BUFFER_BYTES       0x83C     /* Windows XP's first lookup buffer */
#define MAX_ALIAS_HOPS           8
#define NUMERIC_HOST_CHARS       0x41      /* the canonical name of a literal */
#define ANSI_HOST_CHARS          0x100     /* getnameinfo's wide host buffer   */
#define ANSI_SERVICE_CHARS       0x21      /* getnameinfo's wide service buffer */

typedef ULONG_PTR EXW_SOCKET;
#define EXW_INVALID_SOCKET ((EXW_SOCKET)~(ULONG_PTR)0)
#define EXW_SOCKET_ERROR   (-1)

/*--- structures (ws2def.h / ws2tcpip.h) -------------------------------------*/
typedef struct {
    SHORT  sin_family;
    USHORT sin_port;                     /* network order */
    ULONG  sin_addr;                     /* network order */
    BYTE   sin_zero[8];
} EXW_SOCKADDR_IN;

typedef struct {
    SHORT  sin6_family;
    USHORT sin6_port;
    ULONG  sin6_flowinfo;
    BYTE   sin6_addr[16];
    ULONG  sin6_scope_id;
} EXW_SOCKADDR_IN6;

/* ADDRINFOA and ADDRINFOW have one layout; only ai_canonname's character
   type differs. */
typedef struct _EXW_ADDRINFO {
    INT     ai_flags;
    INT     ai_family;
    INT     ai_socktype;
    INT     ai_protocol;
    SIZE_T  ai_addrlen;
    PVOID   ai_canonname;
    PVOID   ai_addr;
    struct _EXW_ADDRINFO *ai_next;
} EXW_ADDRINFO;

typedef struct { ULONG Data1; USHORT Data2, Data3; BYTE Data4[8]; } EXW_GUID;
typedef struct { PVOID lpSockaddr; INT iSockaddrLength; } EXW_SOCKET_ADDRESS;
typedef struct { EXW_SOCKET_ADDRESS LocalAddr, RemoteAddr; INT iSocketType, iProtocol; } EXW_CSADDR_INFO;

typedef struct {                          /* WSAQUERYSETW, 60 bytes */
    DWORD      dwSize;
    PWSTR      lpszServiceInstanceName;
    EXW_GUID  *lpServiceClassId;
    PVOID      lpVersion;
    PWSTR      lpszComment;
    DWORD      dwNameSpace;
    EXW_GUID  *lpNSProviderId;
    PWSTR      lpszContext;
    DWORD      dwNumberOfProtocols;
    PVOID      lpafpProtocols;
    PWSTR      lpszQueryString;
    DWORD      dwNumberOfCsAddrs;
    EXW_CSADDR_INFO *lpcsaBuffer;
    DWORD      dwOutputFlags;
    PVOID      lpBlob;
} EXW_WSAQUERYSETW;

typedef struct { INT iAddressCount; EXW_SOCKET_ADDRESS Address[1]; } EXW_SOCKET_ADDRESS_LIST;

typedef struct { char *s_name; char **s_aliases; SHORT s_port; char *s_proto; } EXW_SERVENT;

/* SVCID_INET_HOSTADDRBYNAME, SVCID_DNS(T_AAAA) and SVCID_DNS(T_PTR) (svcguid.h). */
static EXW_GUID g_hostAddressByName = { 0x0002A803, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static EXW_GUID g_dnsTypeAaaa       = { 0x00090035, 0, 0x001C, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static EXW_GUID g_dnsTypePtr        = { 0x00090035, 0, 0x000C, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static const BYTE g_in6AddrAny[16]      = { 0 };
static const BYTE g_in6AddrLoopback[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };

/*--- imports ------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

__declspec(dllimport) INT    WINAPI WSALookupServiceBeginW(EXW_WSAQUERYSETW *restrictions, DWORD controlFlags,
                                                           HANDLE *lookup);
__declspec(dllimport) INT    WINAPI WSALookupServiceNextW(HANDLE lookup, DWORD controlFlags, DWORD *bufferLength,
                                                          EXW_WSAQUERYSETW *results);
__declspec(dllimport) INT    WINAPI WSALookupServiceEnd(HANDLE lookup);
__declspec(dllimport) INT    WINAPI WSAStringToAddressW(PWSTR text, INT family, PVOID protocolInfo, PVOID address,
                                                        INT *addressLength);
__declspec(dllimport) INT    WINAPI WSAAddressToStringW(PVOID address, DWORD addressLength, PVOID protocolInfo,
                                                        PWSTR text, DWORD *textLength);
__declspec(dllimport) INT    WINAPI WSAGetLastError(void);
__declspec(dllimport) void   WINAPI WSASetLastError(INT error);
__declspec(dllimport) EXW_SOCKET WINAPI socket(INT family, INT type, INT protocol);
__declspec(dllimport) INT    WINAPI closesocket(EXW_SOCKET s);
__declspec(dllimport) INT    WINAPI WSAIoctl(EXW_SOCKET s, DWORD code, PVOID inBuffer, DWORD inLength, PVOID outBuffer,
                                             DWORD outLength, DWORD *bytesReturned, PVOID overlapped,
                                             PVOID completion);
__declspec(dllimport) EXW_SERVENT * WINAPI getservbyname(const char *name, const char *protocol);
__declspec(dllimport) EXW_SERVENT * WINAPI getservbyport(INT port, const char *protocol);
__declspec(dllimport) INT    WINAPI gethostname(char *name, INT length);
__declspec(dllimport) USHORT WINAPI htons(USHORT value);
__declspec(dllimport) ULONG  WINAPI htonl(ULONG value);
__declspec(dllimport) unsigned long __cdecl strtoul(const char *text, char **end, int base);

/*--- Windows XP's text-to-address routines (ExNtdll) ---------------------------*/
typedef NTSTATUS (WINAPI *PFN_RtlIpv4StringToAddressW)(PCWSTR text, BOOLEAN strict, PCWSTR *terminator,
                                                       ULONG *address);
typedef NTSTATUS (WINAPI *PFN_RtlIpv6StringToAddressExW)(PCWSTR text, BYTE *address, ULONG *scopeId,
                                                         USHORT *port);

static PFN_RtlIpv4StringToAddressW   g_ipv4StringToAddress;
static PFN_RtlIpv6StringToAddressExW g_ipv6StringToAddressEx;

/* ExNtdll holds Windows XP's RtlIpv4StringToAddressW and
   RtlIpv6StringToAddressExW, which Windows 2000's ntdll lacks. Two threads
   racing here store the same addresses. */
static void ResolveTextRoutines(void)
{
    static const WCHAR exNtdllName[] = { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
    HMODULE exNtdll;
    if (g_ipv4StringToAddress != NULL) return;
    exNtdll = LoadLibraryW(exNtdllName);
    if (exNtdll == NULL) return;
    g_ipv6StringToAddressEx = (PFN_RtlIpv6StringToAddressExW)GetProcAddress(exNtdll, "RtlIpv6StringToAddressExW");
    g_ipv4StringToAddress = (PFN_RtlIpv4StringToAddressW)GetProcAddress(exNtdll, "RtlIpv4StringToAddressW");
}

/*--- small helpers -----------------------------------------------------------*/
static PVOID AllocateBytes(SIZE_T bytes)
{
    return HeapAlloc(GetProcessHeap(), 0, bytes != 0 ? bytes : 1);
}

static void ReleaseBytes(PVOID memory)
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

static SIZE_T WideLength(const WCHAR *text)
{
    SIZE_T length = 0;
    while (text[length] != 0) length++;
    return length;
}

static BOOL WideEqual(const WCHAR *a, const WCHAR *b)
{
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static WCHAR *CopyWide(const WCHAR *text)
{
    SIZE_T bytes = (WideLength(text) + 1) * sizeof(WCHAR);
    WCHAR *copy = (WCHAR *)AllocateBytes(bytes);
    if (copy != NULL) CopyBytes(copy, text, bytes);
    return copy;
}

/* Windows XP's CreateStringCopy_AnsiToUnicode: the system code page. On
   failure NULL with the reason in the thread's last error. */
static WCHAR *WidenAnsi(const char *text)
{
    INT characters = ExCoreAnsiToWide(text, -1, NULL, 0);
    WCHAR *wide;
    if (characters == 0) return NULL;
    wide = (WCHAR *)AllocateBytes((SIZE_T)(characters + 1) * sizeof(WCHAR));
    if (wide == NULL) { SetLastError(WSA_NOT_ENOUGH_MEMORY_); return NULL; }
    if (ExCoreAnsiToWide(text, -1, wide, characters + 1) == 0) { ReleaseBytes(wide); return NULL; }
    return wide;
}

/* Windows XP's CreateStringCopy_UnicodeToAnsi. */
static char *NarrowWide(const WCHAR *text)
{
    INT bytes = ExCoreWideToAnsi(text, -1, NULL, 0);
    char *narrow;
    if (bytes == 0) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    narrow = (char *)AllocateBytes((SIZE_T)bytes + 1);
    if (narrow == NULL) { SetLastError(WSA_NOT_ENOUGH_MEMORY_); return NULL; }
    if (ExCoreWideToAnsi(text, -1, narrow, bytes + 1) == 0) { ReleaseBytes(narrow); return NULL; }
    return narrow;
}

/* Has the process started Winsock? gethostname into a zero-length buffer
   fails with WSAEFAULT when it has and with WSANOTINITIALISED when it has
   not -- Windows XP's functions check the same thing first (Prolog). */
static BOOL WinsockStarted(void)
{
    char probe;
    return !(gethostname(&probe, 0) == EXW_SOCKET_ERROR && WSAGetLastError() == WSANOTINITIALISED_);
}

/* Windows XP's IsIp6Running: can an IPv6 datagram socket be made? */
static BOOL Ipv6Running(void)
{
    EXW_SOCKET probe = socket(AF_INET6_, SOCK_DGRAM_, 0);
    if (probe == EXW_INVALID_SOCKET) return FALSE;
    closesocket(probe);
    return TRUE;
}

/*===========================================================================
  The result list.
===========================================================================*/
/* Windows XP's FreeAddrInfoW, which is also its freeaddrinfo. */
static void FreeAddrInfoList(EXW_ADDRINFO *node)
{
    while (node != NULL) {
        EXW_ADDRINFO *next = node->ai_next;
        ReleaseBytes(node->ai_canonname);
        ReleaseBytes(node->ai_addr);
        ReleaseBytes(node);
        node = next;
    }
}

/* Windows XP's NewAddrInfo: a node for an AF_INET or AF_INET6 address,
   appended at *tail; its address is left for the caller to fill. */
static EXW_ADDRINFO *NewAddrInfo(INT family, INT socketType, INT protocol, EXW_ADDRINFO ***tail)
{
    SIZE_T addressBytes;
    EXW_ADDRINFO *node;
    if (family == AF_INET6_) addressBytes = SOCKADDR_IN6_BYTES;
    else if (family == AF_INET_) addressBytes = SOCKADDR_IN_BYTES;
    else return NULL;
    node = (EXW_ADDRINFO *)AllocateBytes(sizeof(EXW_ADDRINFO));
    if (node == NULL) return NULL;
    node->ai_flags = 0;
    node->ai_family = family;
    node->ai_socktype = socketType;
    node->ai_protocol = protocol;
    node->ai_addrlen = addressBytes;
    node->ai_canonname = NULL;
    node->ai_next = NULL;
    node->ai_addr = AllocateBytes(addressBytes);
    if (node->ai_addr == NULL) { ReleaseBytes(node); return NULL; }
    ZeroBytes(node->ai_addr, addressBytes);
    **tail = node;
    *tail = &node->ai_next;
    return node;
}

/* Windows XP's AppendAddrInfo: a node holding a copy of an address. */
static INT AppendAddrInfo(const EXW_SOCKADDR_IN6 *address, INT socketType, INT protocol, EXW_ADDRINFO ***tail)
{
    EXW_ADDRINFO *node = NewAddrInfo(address->sin6_family, socketType, protocol, tail);
    if (node == NULL) return WSA_NOT_ENOUGH_MEMORY_;
    CopyBytes(node->ai_addr, address, node->ai_addrlen);
    return 0;
}

/*===========================================================================
  The service: Windows XP's ServiceNameLookup.
===========================================================================*/
static INT LookUpService(const WCHAR *service, INT *socketType, USHORT *networkPort)
{
    char name[256];
    char *end;
    USHORT port = 0, tcpPort = 0, udpPort = 0;
    INT type = *socketType, result = 0;
    unsigned long number;

    if (ExCoreWideToAnsi(service, -1, name, sizeof(name)) == 0) {
        *networkPort = 0;
        return WSATYPE_NOT_FOUND_;
    }
    number = strtoul(name, &end, 10);
    port = htons((USHORT)number);
    if (*end != 0) {
        /* A name: the services database for TCP and for UDP. A failed lookup
           is "no such service" when the database had no entry (WSANO_DATA)
           and a failure of the database otherwise. */
        if (type != SOCK_DGRAM_) {
            EXW_SERVENT *entry = getservbyname(name, "tcp");
            if (entry != NULL) tcpPort = (USHORT)entry->s_port;
            else result = (WSAGetLastError() == WSANO_DATA_) ? WSATYPE_NOT_FOUND_ : WSANO_RECOVERY_;
        }
        if (type != SOCK_STREAM_) {
            EXW_SERVENT *entry = getservbyname(name, "udp");
            if (entry != NULL) udpPort = (USHORT)entry->s_port;
            else result = (WSAGetLastError() == WSANO_DATA_) ? WSATYPE_NOT_FOUND_ : WSANO_RECOVERY_;
        }
        port = tcpPort;
        if (tcpPort != udpPort) {
            if (tcpPort != 0) type = SOCK_STREAM_;
            else { type = SOCK_DGRAM_; port = udpPort; }
        }
        if (port != 0) result = 0;
    }
    *networkPort = port;
    *socketType = type;
    return result;
}

/*===========================================================================
  Literals.
===========================================================================*/
/* Windows XP's GetIp4Address: an IPv4 literal filling the whole text; when
   threeDots, written with at least three dots (so "1.2.3" is a name to look
   up, not 1.2.0.3, unless the caller said AI_NUMERICHOST). */
static BOOL ParseIpv4Literal(const WCHAR *text, BOOL threeDots, ULONG *address)
{
    const WCHAR *terminator = NULL;
    ResolveTextRoutines();
    if (g_ipv4StringToAddress == NULL) return FALSE;
    if (g_ipv4StringToAddress(text, FALSE, &terminator, address) < 0 ||
        (terminator != NULL && *terminator != 0))
        return FALSE;
    if (threeDots) {
        int dots;
        const WCHAR *at = text;
        for (dots = 0; dots < 3; dots++) {
            while (*at != 0 && *at != L'.') at++;
            if (*at == 0) return FALSE;
            at++;
        }
    }
    return TRUE;
}

/* Windows XP's Dns_Ip6LiteralNameToAddressW: "fe80--1s4.ipv6-literal.net"
   (an IPv6 address with '-' for ':' and 's' for '%' under the
   ipv6-literal.net domain, a final dot allowed) -- for link- and site-local
   addresses only. */
static BOOL ParseIpv6LiteralName(const WCHAR *name, EXW_SOCKADDR_IN6 *address)
{
    static const WCHAR domain[] = { '.','i','p','v','6','-','l','i','t','e','r','a','l','.','n','e','t', 0 };
    const SIZE_T domainLength = sizeof(domain) / sizeof(WCHAR) - 1;
    WCHAR converted[256];
    SIZE_T length = WideLength(name), prefixLength, i;
    BOOL matches = FALSE;

    if (length > domainLength) {
        const WCHAR *tail = name + length - domainLength;
        matches = TRUE;
        for (i = 0; i < domainLength; i++) if (tail[i] != domain[i]) { matches = FALSE; break; }
        prefixLength = length - domainLength;
        if (!matches && name[length - 1] == L'.' && length > domainLength + 1) {
            tail--;
            matches = TRUE;
            for (i = 0; i < domainLength; i++) if (tail[i] != domain[i]) { matches = FALSE; break; }
            prefixLength = length - domainLength - 1;
        }
        if (matches && length < 0xFF) {
            ULONG scopeId = 0;
            USHORT port = 0;
            for (i = 0; i < prefixLength; i++) {
                WCHAR c = name[i];
                converted[i] = (c == L'-') ? L':' : (c == L's') ? L'%' : c;
            }
            converted[prefixLength] = 0;
            ResolveTextRoutines();
            if (g_ipv6StringToAddressEx == NULL ||
                g_ipv6StringToAddressEx(converted, address->sin6_addr, &scopeId, &port) != 0)
                return FALSE;
            address->sin6_scope_id = scopeId;
            address->sin6_port = port;
            /* link-local fe80::/10 or site-local fec0::/10 */
            if (address->sin6_addr[0] == 0xFE && ((address->sin6_addr[1] & 0xC0) == 0x80 ||
                                                  (address->sin6_addr[1] & 0xC0) == 0xC0)) {
                address->sin6_flowinfo = 0;
                address->sin6_family = AF_INET6_;
                return TRUE;
            }
        }
    }
    return FALSE;
}

/*===========================================================================
  Name lookups through the DNS name space provider.
===========================================================================*/
/* Windows XP's QueryDnsForFamily: the addresses of one family the provider
   gives for a name (each with the port set), and the name it answers under. */
static INT QueryNameForFamily(const WCHAR *name, INT family, BYTE **addresses, ULONG *count, WCHAR **canonical,
                              USHORT networkPort)
{
    BYTE initialBuffer[QUERY_BUFFER_BYTES];
    EXW_WSAQUERYSETW query;
    EXW_WSAQUERYSETW *results = (EXW_WSAQUERYSETW *)initialBuffer;
    BYTE *heapBuffer = NULL;
    DWORD bufferBytes = QUERY_BUFFER_BYTES;
    HANDLE lookup = NULL;
    ULONG addressBytes;
    INT status = 0;

    if (family == AF_INET_) addressBytes = SOCKADDR_IN_BYTES;
    else if (family == AF_INET6_) addressBytes = SOCKADDR_IN6_BYTES;
    else return WSAEAFNOSUPPORT_;

    ZeroBytes(&query, sizeof(query));
    query.dwSize = sizeof(query);
    query.lpszServiceInstanceName = (PWSTR)name;
    query.lpServiceClassId = (family == AF_INET_) ? &g_hostAddressByName : &g_dnsTypeAaaa;
    query.dwNameSpace = NS_DNS_;
    if (WSALookupServiceBeginW(&query, LUP_RETURN_NAME_ | LUP_RETURN_ADDR_, &lookup) != 0) {
        INT error = WSAGetLastError();
        return (error == 0 || error == WSASERVICE_NOT_FOUND_) ? WSAHOST_NOT_FOUND_ : error;
    }
    for (;;) {
        DWORD needed = bufferBytes;
        if (WSALookupServiceNextW(lookup, 0, &needed, results) != 0) {
            /* A buffer too small is grown once; anything else (the end of
               the results above all) ends the lookup. */
            if (WSAGetLastError() == WSAEFAULT_ && heapBuffer == NULL) {
                heapBuffer = (BYTE *)AllocateBytes(needed);
                if (heapBuffer == NULL) { status = WSA_NOT_ENOUGH_MEMORY_; break; }
                bufferBytes = needed;
                results = (EXW_WSAQUERYSETW *)heapBuffer;
                continue;
            }
            break;
        }
        if (results->dwNumberOfCsAddrs != 0) {
            BYTE *collected = (BYTE *)AllocateBytes(results->dwNumberOfCsAddrs * addressBytes);
            ULONG found = 0, i;
            if (collected == NULL) { status = WSA_NOT_ENOUGH_MEMORY_; break; }
            for (i = 0; i < results->dwNumberOfCsAddrs; i++) {
                const EXW_SOCKET_ADDRESS *remote = &results->lpcsaBuffer[i].RemoteAddr;
                if ((ULONG)remote->iSockaddrLength == addressBytes && remote->lpSockaddr != NULL &&
                    *(const USHORT *)remote->lpSockaddr == (USHORT)family) {
                    BYTE *copy = collected + found * addressBytes;
                    CopyBytes(copy, remote->lpSockaddr, addressBytes);
                    ((EXW_SOCKADDR_IN *)copy)->sin_port = networkPort;
                    found++;
                }
            }
            ReleaseBytes(*addresses);
            if (found == 0) { ReleaseBytes(collected); collected = NULL; }
            *count = found;
            *addresses = collected;
        }
        if (results->lpszServiceInstanceName != NULL) {
            WCHAR *copy = CopyWide(results->lpszServiceInstanceName);
            if (copy == NULL) { status = WSA_NOT_ENOUGH_MEMORY_; break; }
            ReleaseBytes(*canonical);
            *canonical = copy;
        }
    }
    WSALookupServiceEnd(lookup);
    ReleaseBytes(heapBuffer);
    return status;
}

/* Windows XP's QueryDns: the families asked for (bit 1 IPv4, bit 2 IPv6),
   following the name the provider answers under while it gives no address
   (up to eight times). */
static INT QueryName(const WCHAR *name, ULONG families, BYTE **ipv4, ULONG *ipv4Count, BYTE **ipv6,
                     ULONG *ipv6Count, WCHAR **canonical, USHORT networkPort)
{
    const WCHAR *current = name;
    WCHAR *followed = NULL;
    ULONG hops = 0;
    INT status;
    *ipv4 = NULL; *ipv4Count = 0; *ipv6 = NULL; *ipv6Count = 0; *canonical = NULL;
    for (;;) {
        if ((families & 2) &&
            (status = QueryNameForFamily(current, AF_INET6_, ipv6, ipv6Count, canonical, networkPort)) != 0)
            break;
        if ((families & 1) &&
            (status = QueryNameForFamily(current, AF_INET_, ipv4, ipv4Count, canonical, networkPort)) != 0)
            break;
        if (*ipv4Count != 0 || *ipv6Count != 0) { status = 0; break; }
        if (*canonical == NULL || WideEqual(current, *canonical)) {
            families >>= 2;
            if (families == 0) { status = WSAHOST_NOT_FOUND_; break; }
        } else {
            WCHAR *next;
            if (++hops > MAX_ALIAS_HOPS) { status = WSANO_RECOVERY_; break; }
            next = CopyWide(*canonical);
            if (next == NULL) { status = WSA_NOT_ENOUGH_MEMORY_; break; }
            ReleaseBytes(followed);
            followed = next;
            current = followed;
        }
    }
    ReleaseBytes(followed);
    return status;
}

/* Windows XP's SortIPAddrs: every address as an IPv6 socket address (IPv4
   ones mapped, ::ffff:a.b.c.d), IPv6 first, in a SOCKET_ADDRESS_LIST that
   the IPv6 stack sorts (SIO_ADDRESS_LIST_SORT) when there is more than one
   and an IPv6 socket can be made -- never on Windows 2000. */
static INT SortAddresses(const BYTE *ipv4, ULONG ipv4Count, const BYTE *ipv6, ULONG ipv6Count,
                         EXW_SOCKET_ADDRESS_LIST **sorted)
{
    ULONG total = ipv4Count + ipv6Count, i;
    ULONG listBytes = total * sizeof(EXW_SOCKET_ADDRESS) + sizeof(INT);
    EXW_SOCKET_ADDRESS_LIST *list = (EXW_SOCKET_ADDRESS_LIST *)AllocateBytes(listBytes +
                                                                            ipv4Count * SOCKADDR_IN6_BYTES);
    EXW_SOCKADDR_IN6 *mapped;
    if (list == NULL) return WSA_NOT_ENOUGH_MEMORY_;
    for (i = 0; i < ipv6Count; i++) {
        list->Address[i].lpSockaddr = (PVOID)(ipv6 + i * SOCKADDR_IN6_BYTES);
        list->Address[i].iSockaddrLength = SOCKADDR_IN6_BYTES;
    }
    mapped = (EXW_SOCKADDR_IN6 *)((BYTE *)list + listBytes);
    for (i = 0; i < ipv4Count; i++) {
        const EXW_SOCKADDR_IN *source = (const EXW_SOCKADDR_IN *)(ipv4 + i * SOCKADDR_IN_BYTES);
        EXW_SOCKADDR_IN6 *target = &mapped[i];
        ZeroBytes(target, sizeof(*target));
        target->sin6_family = AF_INET6_;
        target->sin6_port = source->sin_port;
        target->sin6_addr[10] = 0xFF;
        target->sin6_addr[11] = 0xFF;
        CopyBytes(&target->sin6_addr[12], &source->sin_addr, 4);
        list->Address[ipv6Count + i].lpSockaddr = target;
        list->Address[ipv6Count + i].iSockaddrLength = SOCKADDR_IN6_BYTES;
    }
    list->iAddressCount = (INT)total;
    if (total > 1) {
        EXW_SOCKET ipv6Socket = socket(AF_INET6_, SOCK_DGRAM_, 0);
        if (ipv6Socket != EXW_INVALID_SOCKET) {
            DWORD bytes;
            INT result = WSAIoctl(ipv6Socket, SIO_ADDRESS_LIST_SORT_, list, listBytes, list, listBytes, &bytes,
                                  NULL, NULL);
            closesocket(ipv6Socket);
            if (result != 0) {
                ReleaseBytes(list);
                return WSAGetLastError();
            }
        }
    }
    *sorted = list;
    return 0;
}

static BOOL IsV4Mapped(const BYTE *address)
{
    ULONG i;
    for (i = 0; i < 10; i++) if (address[i] != 0) return FALSE;
    return address[10] == 0xFF && address[11] == 0xFF;
}

/* Windows XP's LookupAddressForName. */
static INT LookUpName(const WCHAR *name, INT family, INT socketType, INT protocol, USHORT networkPort, INT flags,
                      EXW_ADDRINFO **head, EXW_ADDRINFO ***tail)
{
    BYTE *ipv4 = NULL, *ipv6 = NULL;
    ULONG ipv4Count, ipv6Count, families;
    WCHAR *canonical = NULL;
    EXW_SOCKET_ADDRESS_LIST *sorted = NULL;
    INT status, result = 0;

    if (family == AF_UNSPEC_) families = Ipv6Running() ? 3 : 1;
    else if (family == AF_INET_) families = 1;
    else families = 2;

    status = QueryName(name, families, &ipv4, &ipv4Count, &ipv6, &ipv6Count, &canonical, networkPort);
    if (status == 0) {
        if (SortAddresses(ipv4, ipv4Count, ipv6, ipv6Count, &sorted) == 0) {
            INT i;
            for (i = 0; i < sorted->iAddressCount && result == 0; i++) {
                const EXW_SOCKADDR_IN6 *address = (const EXW_SOCKADDR_IN6 *)sorted->Address[i].lpSockaddr;
                if (IsV4Mapped(address->sin6_addr)) {
                    EXW_SOCKADDR_IN unmapped;
                    if (family == AF_INET6_) continue;
                    ZeroBytes(&unmapped, sizeof(unmapped));
                    unmapped.sin_family = AF_INET_;
                    unmapped.sin_port = address->sin6_port;
                    CopyBytes(&unmapped.sin_addr, &address->sin6_addr[12], 4);
                    result = AppendAddrInfo((const EXW_SOCKADDR_IN6 *)&unmapped, socketType, protocol, tail);
                } else {
                    result = AppendAddrInfo(address, socketType, protocol, tail);
                }
            }
            /* AI_CANONNAME: the name the provider answered under, else the
               name asked. */
            if (result == 0 && *head != NULL && (flags & AI_CANONNAME_)) {
                if (canonical != NULL) {
                    (*head)->ai_canonname = canonical;
                    canonical = NULL;
                } else {
                    (*head)->ai_canonname = CopyWide(name);
                    if ((*head)->ai_canonname == NULL) result = WSA_NOT_ENOUGH_MEMORY_;
                }
            }
            ReleaseBytes(sorted);
        } else {
            result = WSANO_RECOVERY_;
        }
    } else if (status == WSANO_DATA_) {
        result = WSAHOST_NOT_FOUND_;
    } else {
        result = (status == WSAHOST_NOT_FOUND_) ? WSAHOST_NOT_FOUND_ : WSANO_RECOVERY_;
    }
    ReleaseBytes(ipv4);
    ReleaseBytes(ipv6);
    ReleaseBytes(canonical);
    return result;
}

/*===========================================================================
  GetAddrInfoW / getaddrinfo
===========================================================================*/
INT WINAPI ExWsockGetNameInfoW(const VOID *address, INT addressLength, WCHAR * host, DWORD hostCharacters,
                               WCHAR * service, DWORD serviceCharacters, INT flags);

/* Windows XP's GetAddrInfoW after its argument checks; the list is built at
   *head (cleared by the caller on failure). */
static INT BuildAddrInfo(const WCHAR *node, const WCHAR *service, INT flags, INT family, INT socketType,
                         INT protocol, EXW_ADDRINFO **head)
{
    EXW_ADDRINFO **tail = head;
    USHORT port = 0;
    INT status;

    if (service != NULL && (status = LookUpService(service, &socketType, &port)) != 0)
        return status;

    if (node != NULL) {
        EXW_ADDRINFO *literal = NULL;
        EXW_SOCKADDR_IN6 ipv6;
        INT ipv6Length = SOCKADDR_IN6_BYTES;
        ULONG ipv4 = 0;
        if (family == AF_UNSPEC_ || family == AF_INET6_) {
            ZeroBytes(&ipv6, sizeof(ipv6));
            ipv6.sin6_family = AF_INET6_;
            if (WSAStringToAddressW((PWSTR)node, AF_INET6_, NULL, &ipv6, &ipv6Length) != EXW_SOCKET_ERROR ||
                ParseIpv6LiteralName(node, &ipv6)) {
                literal = NewAddrInfo(AF_INET6_, socketType, protocol, &tail);
                if (literal == NULL) return WSA_NOT_ENOUGH_MEMORY_;
                CopyBytes(literal->ai_addr, &ipv6, (SIZE_T)ipv6Length);
                ((EXW_SOCKADDR_IN6 *)literal->ai_addr)->sin6_port = port;
            }
        }
        if (literal == NULL) {
            if ((family == AF_UNSPEC_ || family == AF_INET_) &&
                ParseIpv4Literal(node, (flags & AI_NUMERICHOST_) == 0, &ipv4)) {
                EXW_SOCKADDR_IN *address;
                literal = NewAddrInfo(AF_INET_, socketType, protocol, &tail);
                if (literal == NULL) return WSA_NOT_ENOUGH_MEMORY_;
                address = (EXW_SOCKADDR_IN *)literal->ai_addr;
                address->sin_family = AF_INET_;
                address->sin_port = port;
                address->sin_addr = ipv4;
            } else if (flags & AI_NUMERICHOST_) {
                return WSAHOST_NOT_FOUND_;
            } else {
                return LookUpName(node, family, socketType, protocol, port, flags, head, &tail);
            }
        }
        literal->ai_flags |= AI_NUMERICHOST_;
        /* AI_CANONNAME for a literal: its numeric text. */
        if (flags & AI_CANONNAME_) {
            WCHAR text[NUMERIC_HOST_CHARS];
            status = ExWsockGetNameInfoW((*head)->ai_addr, (INT)(*head)->ai_addrlen, text, NUMERIC_HOST_CHARS,
                                         NULL, 0, NI_NUMERICHOST_);
            if (status != 0) return status;
            (*head)->ai_canonname = CopyWide(text);
            if ((*head)->ai_canonname == NULL) return WSA_NOT_ENOUGH_MEMORY_;
        }
        return 0;
    }

    /* No node: the unspecified (AI_PASSIVE) or loopback address. */
    if (family == AF_INET6_ || (family == AF_UNSPEC_ && Ipv6Running())) {
        EXW_ADDRINFO *wildcard = NewAddrInfo(AF_INET6_, socketType, protocol, &tail);
        EXW_SOCKADDR_IN6 *address;
        if (wildcard == NULL) return WSA_NOT_ENOUGH_MEMORY_;
        address = (EXW_SOCKADDR_IN6 *)wildcard->ai_addr;
        address->sin6_family = AF_INET6_;
        address->sin6_port = port;
        CopyBytes(address->sin6_addr, (flags & AI_PASSIVE_) ? g_in6AddrAny : g_in6AddrLoopback, 16);
    }
    if (family == AF_INET_ || family == AF_UNSPEC_) {
        EXW_ADDRINFO *wildcard = NewAddrInfo(AF_INET_, socketType, protocol, &tail);
        EXW_SOCKADDR_IN *address;
        if (wildcard == NULL) return WSA_NOT_ENOUGH_MEMORY_;
        address = (EXW_SOCKADDR_IN *)wildcard->ai_addr;
        address->sin_family = AF_INET_;
        address->sin_port = port;
        address->sin_addr = htonl((flags & AI_PASSIVE_) ? 0 : 0x7F000001UL);
    }
    return 0;
}

INT WINAPI ExWsockGetAddrInfoW(PCWSTR node, PCWSTR service, const EXW_ADDRINFO *hints, EXW_ADDRINFO **result)
{
    INT flags = 0, family = AF_UNSPEC_, socketType = 0, protocol = 0, status;

    if (!WinsockStarted()) return WSANOTINITIALISED_;
    *result = NULL;
    if (node == NULL && service == NULL) {
        status = WSAHOST_NOT_FOUND_;
    } else if (hints != NULL && (hints->ai_addrlen != 0 || hints->ai_canonname != NULL ||
                                 hints->ai_addr != NULL || hints->ai_next != NULL)) {
        status = WSANO_RECOVERY_;
    } else if (hints != NULL && (hints->ai_flags & AI_CANONNAME_) && node == NULL) {
        status = WSAEINVAL_;
    } else if (hints != NULL && (USHORT)hints->ai_family != AF_UNSPEC_ && (USHORT)hints->ai_family != AF_INET_ &&
               (USHORT)hints->ai_family != AF_INET6_) {
        status = WSAEAFNOSUPPORT_;
    } else if (hints != NULL && (hints->ai_socktype < 0 || hints->ai_socktype > SOCK_RAW_)) {
        status = WSAESOCKTNOSUPPORT_;
    } else {
        if (hints != NULL) {
            flags = hints->ai_flags;
            family = (USHORT)hints->ai_family;
            socketType = hints->ai_socktype;
            protocol = hints->ai_protocol;
        }
        status = BuildAddrInfo(node, service, flags, family, socketType, protocol, result);
        if (status != 0) {
            FreeAddrInfoList(*result);
            *result = NULL;
        }
    }
    WSASetLastError(status);
    return status;
}

INT WINAPI ExWsockgetaddrinfo(const char *node, const char *service, const EXW_ADDRINFO *hints,
                              EXW_ADDRINFO **result)
{
    WCHAR *wideNode = NULL, *wideService = NULL;
    INT status;
    EXW_ADDRINFO *entry;

    if (!WinsockStarted()) return WSANOTINITIALISED_;
    *result = NULL;
    if ((node != NULL && (wideNode = WidenAnsi(node)) == NULL) ||
        (service != NULL && (wideService = WidenAnsi(service)) == NULL)) {
        status = (INT)GetLastError();
    } else {
        status = ExWsockGetAddrInfoW(wideNode, wideService, hints, result);
        /* the canonical names back to the system code page, in place */
        for (entry = *result; status == 0 && entry != NULL; entry = entry->ai_next) {
            if (entry->ai_canonname != NULL) {
                char *narrow = NarrowWide((const WCHAR *)entry->ai_canonname);
                if (narrow == NULL) { status = (INT)GetLastError(); break; }
                ReleaseBytes(entry->ai_canonname);
                entry->ai_canonname = narrow;
            }
        }
    }
    ReleaseBytes(wideNode);
    ReleaseBytes(wideService);
    if (status != 0) {
        FreeAddrInfoList(*result);
        *result = NULL;
    }
    WSASetLastError(status);
    return status;
}

VOID WINAPI ExWsockFreeAddrInfoW(EXW_ADDRINFO *list)
{
    FreeAddrInfoList(list);
}

VOID WINAPI ExWsockfreeaddrinfo(EXW_ADDRINFO *list)
{
    FreeAddrInfoList(list);
}

/*===========================================================================
  GetNameInfoW / getnameinfo
===========================================================================*/
/* "d.c.b.a.in-addr.arpa." for an IPv4 address (Windows XP's
   Dns_Ip4AddressToReverseName_W). */
static void Ipv4ReverseName(const BYTE *address, WCHAR *name)
{
    static const WCHAR suffix[] = { 'i','n','-','a','d','d','r','.','a','r','p','a','.', 0 };
    SIZE_T length = 0, i;
    int octet;
    for (octet = 3; octet >= 0; octet--) {
        WCHAR digits[3];
        int count = 0;
        BYTE value = address[octet];
        do { digits[count++] = (WCHAR)(L'0' + value % 10); value /= 10; } while (value != 0);
        while (count > 0) name[length++] = digits[--count];
        name[length++] = L'.';
    }
    for (i = 0; suffix[i] != 0; i++) name[length++] = suffix[i];
    name[length] = 0;
}

/* "x.x. ... .ip6.arpa." nibble by nibble, last first (Windows XP's
   Dns_Ip6AddressToReverseName_W). */
static void Ipv6ReverseName(const BYTE *address, WCHAR *name)
{
    static const WCHAR digits[] = { '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f' };
    static const WCHAR suffix[] = { 'i','p','6','.','a','r','p','a','.', 0 };
    SIZE_T length = 0, i;
    int byteIndex;
    for (byteIndex = 15; byteIndex >= 0; byteIndex--) {
        name[length++] = digits[address[byteIndex] & 0x0F];
        name[length++] = L'.';
        name[length++] = digits[address[byteIndex] >> 4];
        name[length++] = L'.';
    }
    for (i = 0; suffix[i] != 0; i++) name[length++] = suffix[i];
    name[length] = 0;
}

/* Windows XP's LookupNodeByAddr: the name of an address through the DNS name
   space provider's reverse (PTR) lookup. */
static INT LookUpAddress(WCHAR *host, DWORD hostCharacters, BOOL hostOnly, const BYTE *address,
                         INT addressBytes, INT family)
{
    BYTE buffer[QUERY_BUFFER_BYTES];
    EXW_WSAQUERYSETW *query = (EXW_WSAQUERYSETW *)buffer;
    WCHAR reverseName[76];
    HANDLE lookup = NULL;
    DWORD bufferBytes = QUERY_BUFFER_BYTES;
    INT status = 0;

    if (address == NULL) return WSAEFAULT_;
    if (family == AF_INET6_) {
        if (addressBytes != 16) return WSAEFAULT_;
        if (IsV4Mapped(address) || (address[0] == 0 && address[1] == 0 && address[2] == 0 && address[3] == 0 &&
                                    address[4] == 0 && address[5] == 0 && address[6] == 0 && address[7] == 0 &&
                                    address[8] == 0 && address[9] == 0 && address[10] == 0 && address[11] == 0 &&
                                    !(address[12] == 0 && address[13] == 0 && address[14] == 0 &&
                                      (address[15] == 0 || address[15] == 1))))
            Ipv4ReverseName(address + 12, reverseName);
        else
            Ipv6ReverseName(address, reverseName);
    } else if (family == AF_INET_) {
        if (addressBytes != 4) return WSAEFAULT_;
        Ipv4ReverseName(address, reverseName);
    } else {
        return WSAEAFNOSUPPORT_;
    }

    ZeroBytes(query, sizeof(*query));
    query->dwSize = sizeof(*query);
    query->lpszServiceInstanceName = reverseName;
    query->lpServiceClassId = &g_dnsTypePtr;
    query->dwNameSpace = NS_DNS_;
    if (WSALookupServiceBeginW(query, LUP_RETURN_NAME_, &lookup) != 0 ||
        WSALookupServiceNextW(lookup, 0, &bufferBytes, query) != 0) {
        status = WSAGetLastError();
        if (status == WSASERVICE_NOT_FOUND_ || status == 0) status = WSAHOST_NOT_FOUND_;
    } else if (query->lpszServiceInstanceName == NULL) {
        status = WSAHOST_NOT_FOUND_;
    } else {
        WCHAR *name = query->lpszServiceInstanceName;
        if (hostOnly) {
            /* NI_NOFQDN: the host part, up to the first dot (Windows XP's
               Dns_SplitHostFromDomainNameW). */
            WCHAR *dot = name;
            while (*dot != 0 && *dot != L'.') dot++;
            if (*dot == L'.' && dot[1] != 0 && dot > name) *dot = 0;
        }
        if (WideLength(name) + 1 > hostCharacters) status = WSAEFAULT_;
        else CopyBytes(host, name, (WideLength(name) + 1) * sizeof(WCHAR));
    }
    if (lookup != NULL) WSALookupServiceEnd(lookup);
    return status;
}

/* Windows XP's GetServiceNameForPort. */
static INT ServiceNameOfPort(WCHAR *service, DWORD serviceCharacters, USHORT networkPort, INT flags)
{
    char number[8];
    const char *text;
    if (flags & NI_NUMERICSERV_) {
        USHORT value = htons(networkPort);
        int length = 0, i;
        char reversed[6];
        do { reversed[length++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
        for (i = 0; i < length; i++) number[i] = reversed[length - 1 - i];
        number[length] = 0;
        text = number;
    } else {
        EXW_SERVENT *entry = getservbyport(networkPort, (flags & NI_DGRAM_) ? "udp" : "tcp");
        if (entry == NULL) return WSAGetLastError();
        text = entry->s_name;
    }
    if (ExCoreAnsiToWide(text, -1, service, (INT)serviceCharacters) == 0) {
        INT error = (INT)GetLastError();
        return error != 0 ? error : WSAEFAULT_;
    }
    return 0;
}

INT WINAPI ExWsockGetNameInfoW(const VOID *address, INT addressLength, WCHAR * host, DWORD hostCharacters,
                               WCHAR * service, DWORD serviceCharacters, INT flags)
{
    const EXW_SOCKADDR_IN *ipv4 = (const EXW_SOCKADDR_IN *)address;
    INT status = 0, family, needed, addressBytes;
    const BYTE *rawAddress;
    USHORT port;

    if (!WinsockStarted()) {
        WSASetLastError(WSANOTINITIALISED_);
        return WSANOTINITIALISED_;
    }
    if (address == NULL) {
        status = WSAEFAULT_;
    } else {
        family = (USHORT)ipv4->sin_family;
        if (family == AF_INET_) {
            needed = SOCKADDR_IN_BYTES; rawAddress = (const BYTE *)address + 4; addressBytes = 4;
        } else if (family == AF_INET6_) {
            needed = SOCKADDR_IN6_BYTES; rawAddress = (const BYTE *)address + 8; addressBytes = 16;
        } else {
            WSASetLastError(WSAEAFNOSUPPORT_);
            return WSAEAFNOSUPPORT_;
        }
        port = ipv4->sin_port;
        if (addressLength < needed) {
            status = WSAEFAULT_;
        } else {
            if (host != NULL) {
                BOOL numeric = (flags & NI_NUMERICHOST_) != 0;
                if (!numeric) {
                    status = LookUpAddress(host, hostCharacters, (flags & NI_NOFQDN_) != 0, rawAddress,
                                           addressBytes, family);
                    if (status != 0 && (flags & NI_NAMEREQD_)) {
                        WSASetLastError(status);
                        return status;
                    }
                    numeric = status != 0;
                }
                if (numeric) {
                    /* The numeric text. A failed reverse lookup's error is
                       kept: Windows XP returns it (WSANO_DATA, say) although
                       the buffer now holds the address -- so its getnameinfo
                       reports the error and leaves the caller's buffer alone. */
                    BYTE copy[SOCKADDR_IN6_BYTES];
                    DWORD characters = hostCharacters;
                    CopyBytes(copy, address, (SIZE_T)needed);
                    ((EXW_SOCKADDR_IN *)copy)->sin_port = 0;
                    if (WSAAddressToStringW(copy, (DWORD)needed, NULL, host, &characters) == EXW_SOCKET_ERROR)
                        return WSAGetLastError();
                }
            }
            if (service != NULL) status = ServiceNameOfPort(service, serviceCharacters, port, flags);
        }
    }
    WSASetLastError(status);
    return status;
}

INT WINAPI ExWsockgetnameinfo(const VOID *address, INT addressLength, char * host, DWORD hostBytes,
                              char * service, DWORD serviceBytes, INT flags)
{
    WCHAR wideHost[ANSI_HOST_CHARS], wideService[ANSI_SERVICE_CHARS];
    INT status;

    if (!WinsockStarted()) {
        WSASetLastError(WSANOTINITIALISED_);
        return WSANOTINITIALISED_;
    }
    status = ExWsockGetNameInfoW(address, addressLength, host != NULL ? wideHost : NULL,
                                 host != NULL ? ANSI_HOST_CHARS : 0, service != NULL ? wideService : NULL,
                                 service != NULL ? ANSI_SERVICE_CHARS : 0, flags);
    if (status == 0) {
        if ((host == NULL || ExCoreWideToAnsi(wideHost, -1, host, (INT)hostBytes) != 0) &&
            (service == NULL || ExCoreWideToAnsi(wideService, -1, service, (INT)serviceBytes) != 0))
            return 0;
        status = (INT)GetLastError();
        if (status == 0) status = WSAEFAULT_;
    }
    WSASetLastError(status);
    return status;
}
