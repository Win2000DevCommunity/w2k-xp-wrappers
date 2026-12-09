/*===========================================================================
  exwsock.c -- ExWsock.dll, the ws2_32.dll extension module of ExWrapper.

  Implements the protocol-independent name/address resolution functions that
  ws2_32 gained after Windows 2000 -- getaddrinfo, freeaddrinfo, getnameinfo
  and their wide-character forms -- on top of the classic resolver Windows 2000
  does provide (gethostbyname, getservbyname, inet_addr, inet_ntoa). The scope
  is IPv4, which is what a Windows 2000 machine supports.

  Memory for the returned lists comes from the Win32 process heap; freeaddrinfo
  releases exactly what getaddrinfo allocated. The wide forms convert their
  text arguments through ExCore's CP_ACP helpers, so host and service names in
  any system language are handled correctly.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Heap + the Windows 2000 resolver primitives.
---------------------------------------------------------------------------*/
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID hHeap, DWORD dwFlags, PVOID lpMem);

/* Winsock resolver (ws2_32). inet_addr/htons return network-order values. */
typedef struct hostent {
    char  *h_name;
    char **h_aliases;
    short  h_addrtype;
    short  h_length;
    char **h_addr_list;
} HOSTENT;
typedef struct servent {
    char  *s_name;
    char **s_aliases;
    short  s_port;
    char  *s_proto;
} SERVENT;

__declspec(dllimport) HOSTENT * WINAPI gethostbyname(const char *name);
__declspec(dllimport) SERVENT * WINAPI getservbyname(const char *name, const char *proto);
__declspec(dllimport) ULONG     WINAPI inet_addr(const char *cp);
__declspec(dllimport) char *    WINAPI inet_ntoa(ULONG in);  /* takes in_addr by value (4 bytes) */
__declspec(dllimport) USHORT    WINAPI htons(USHORT hostshort);
__declspec(dllimport) USHORT    WINAPI ntohs(USHORT netshort);

#define AF_INET        2
#define SOCK_STREAM    1
#define SOCK_DGRAM     2
#define IPPROTO_TCP    6
#define IPPROTO_UDP    17
#define INADDR_NONE    0xFFFFFFFFu
#define INADDR_LOOPBACK 0x7F000001u
#define AI_PASSIVE     0x0001
#define AI_CANONNAME   0x0002
#define NI_NUMERICHOST 0x0002
#define NI_NUMERICSERV 0x0008

#define EAI_MEMORY     8
#define EAI_FAIL       4
#define EAI_NONAME     11

/* IPv4 socket address and the protocol-independent addrinfo list node. */
typedef struct sockaddr_in {
    SHORT  sin_family;
    USHORT sin_port;        /* network order */
    ULONG  sin_addr;        /* network order */
    char   sin_zero[8];
} SOCKADDR_IN;

typedef struct addrinfo {
    INT              ai_flags;
    INT              ai_family;
    INT              ai_socktype;
    INT              ai_protocol;
    SIZE_T           ai_addrlen;
    char            *ai_canonname;
    SOCKADDR_IN     *ai_addr;
    struct addrinfo *ai_next;
} ADDRINFOA;

/* Wide variant: same shape, wide canonical name. */
typedef struct addrinfoW {
    INT               ai_flags;
    INT               ai_family;
    INT               ai_socktype;
    INT               ai_protocol;
    SIZE_T            ai_addrlen;
    WCHAR            *ai_canonname;
    SOCKADDR_IN      *ai_addr;
    struct addrinfoW *ai_next;
} ADDRINFOW;

/* Forward declarations (the resolvers reference their own free routines). */
VOID WINAPI ExWsockfreeaddrinfo(ADDRINFOA *ai);
VOID WINAPI ExWsockFreeAddrInfoW(ADDRINFOW *ai);

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static void *HeapZero(SIZE_T size)
{
    void *p = HeapAlloc(GetProcessHeap(), 0x08 /*HEAP_ZERO_MEMORY*/, size);
    return p;
}
static int IsAllDigits(const char *s)
{
    if (s == NULL || *s == 0) return 0;
    while (*s) { if (*s < '0' || *s > '9') return 0; s++; }
    return 1;
}
static int ParseUInt(const char *s)
{
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}

/* Allocate one addrinfo node carrying one IPv4 address, in network order. */
static ADDRINFOA *MakeNode(INT socktype, INT protocol, ULONG netAddr, USHORT netPort)
{
    ADDRINFOA *node = (ADDRINFOA *)HeapZero(sizeof(ADDRINFOA));
    SOCKADDR_IN *sa;
    if (node == NULL)
        return NULL;
    sa = (SOCKADDR_IN *)HeapZero(sizeof(SOCKADDR_IN));
    if (sa == NULL) { HeapFree(GetProcessHeap(), 0, node); return NULL; }
    sa->sin_family = AF_INET;
    sa->sin_port   = netPort;
    sa->sin_addr   = netAddr;
    node->ai_family   = AF_INET;
    node->ai_socktype = socktype;
    node->ai_protocol = protocol;
    node->ai_addrlen  = sizeof(SOCKADDR_IN);
    node->ai_addr     = sa;
    return node;
}

/*===========================================================================
  getaddrinfo / freeaddrinfo (ANSI).
===========================================================================*/
INT WINAPI ExWsockgetaddrinfo(const char *nodeName, const char *serviceName,
                              const ADDRINFOA *hints, ADDRINFOA **result)
{
    INT   socktype = 0, protocol = 0, flags = 0;
    USHORT netPort = 0;
    ADDRINFOA *head = NULL, *tail = NULL;

    if (result == NULL)
        return EAI_FAIL;
    *result = NULL;

    if (hints != NULL) {
        socktype = hints->ai_socktype;
        protocol = hints->ai_protocol;
        flags    = hints->ai_flags;
    }
    if (protocol == 0)
        protocol = (socktype == SOCK_DGRAM) ? IPPROTO_UDP : IPPROTO_TCP;

    /* --- service -> port --- */
    if (serviceName != NULL) {
        if (IsAllDigits(serviceName)) {
            netPort = htons((USHORT)ParseUInt(serviceName));
        } else {
            SERVENT *se = getservbyname(serviceName,
                                        (protocol == IPPROTO_UDP) ? "udp" : "tcp");
            if (se == NULL)
                return EAI_NONAME;
            netPort = (USHORT)se->s_port;   /* already network order */
        }
    }

    /* --- node -> address(es) --- */
    if (nodeName == NULL) {
        /* Passive (for bind) -> INADDR_ANY (0); otherwise loopback. 127.0.0.1
           in network byte order is 0x0100007F on this little-endian target. */
        ULONG addr = (flags & AI_PASSIVE) ? 0u : 0x0100007Fu;
        head = MakeNode(socktype ? socktype : SOCK_STREAM, protocol, addr, netPort);
        if (head == NULL) return EAI_MEMORY;
    } else {
        ULONG numeric = inet_addr(nodeName);
        if (numeric != INADDR_NONE) {
            head = MakeNode(socktype ? socktype : SOCK_STREAM, protocol, numeric, netPort);
            if (head == NULL) return EAI_MEMORY;
        } else {
            HOSTENT *he = gethostbyname(nodeName);
            int i;
            if (he == NULL || he->h_addr_list == NULL)
                return EAI_NONAME;
            for (i = 0; he->h_addr_list[i] != NULL; i++) {
                ULONG a = *(ULONG *)he->h_addr_list[i];   /* network order */
                ADDRINFOA *node = MakeNode(socktype ? socktype : SOCK_STREAM,
                                           protocol, a, netPort);
                if (node == NULL) { ExWsockfreeaddrinfo(head); return EAI_MEMORY; }
                if (head == NULL) head = node; else tail->ai_next = node;
                tail = node;
            }
            /* Optionally attach the canonical name to the first node. */
            if ((flags & AI_CANONNAME) && head != NULL && he->h_name != NULL) {
                int len = 0; while (he->h_name[len]) len++;
                head->ai_canonname = (char *)HeapZero((SIZE_T)len + 1);
                if (head->ai_canonname != NULL) {
                    int k; for (k = 0; k <= len; k++) head->ai_canonname[k] = he->h_name[k];
                }
            }
        }
    }

    *result = head;
    return 0;
}

VOID WINAPI ExWsockfreeaddrinfo(ADDRINFOA *ai)
{
    while (ai != NULL) {
        ADDRINFOA *next = ai->ai_next;
        if (ai->ai_addr != NULL)      HeapFree(GetProcessHeap(), 0, ai->ai_addr);
        if (ai->ai_canonname != NULL) HeapFree(GetProcessHeap(), 0, ai->ai_canonname);
        HeapFree(GetProcessHeap(), 0, ai);
        ai = next;
    }
}

/*===========================================================================
  getnameinfo -- address -> host/service strings (numeric form).
===========================================================================*/
INT WINAPI ExWsockgetnameinfo(const SOCKADDR_IN *sa, INT salen,
                              char *host, DWORD hostlen,
                              char *serv, DWORD servlen, INT flags)
{
    (void)flags;
    if (sa == NULL || (SIZE_T)salen < sizeof(SOCKADDR_IN))
        return EAI_FAIL;

    if (host != NULL && hostlen > 0) {
        char *dotted = inet_ntoa(sa->sin_addr);   /* numeric host */
        DWORD i = 0;
        if (dotted != NULL)
            while (dotted[i] != 0 && i + 1 < hostlen) { host[i] = dotted[i]; i++; }
        host[i] = 0;
    }
    if (serv != NULL && servlen > 0) {
        /* Decimal port number. */
        USHORT port = ntohs(sa->sin_port);
        char tmp[8]; int n = 0, j;
        if (port == 0) tmp[n++] = '0';
        while (port) { tmp[n++] = (char)('0' + (port % 10)); port /= 10; }
        for (j = 0; j < n && (DWORD)j + 1 < servlen; j++) serv[j] = tmp[n - 1 - j];
        serv[(DWORD)j < servlen ? j : servlen - 1] = 0;
    }
    return 0;
}

/*===========================================================================
  Wide variants: convert text arguments through CP_ACP, reuse the ANSI core,
  then re-shape the result.
===========================================================================*/
INT WINAPI ExWsockGetAddrInfoW(const WCHAR *nodeName, const WCHAR *serviceName,
                               const ADDRINFOW *hints, ADDRINFOW **result)
{
    char nodeA[256], serviceA[64];
    const char *nodePtr = NULL, *servicePtr = NULL;
    ADDRINFOA hintsA, *resultA = NULL;
    ADDRINFOW *headW = NULL, *tailW = NULL;
    ADDRINFOA *cur;
    INT rc;

    if (result == NULL)
        return EAI_FAIL;
    *result = NULL;

    if (nodeName != NULL) {
        if (ExCoreWideToAnsi(nodeName, -1, nodeA, sizeof(nodeA)) == 0) return EAI_NONAME;
        nodePtr = nodeA;
    }
    if (serviceName != NULL) {
        if (ExCoreWideToAnsi(serviceName, -1, serviceA, sizeof(serviceA)) == 0) return EAI_NONAME;
        servicePtr = serviceA;
    }

    if (hints != NULL) {
        hintsA.ai_flags = hints->ai_flags; hintsA.ai_family = hints->ai_family;
        hintsA.ai_socktype = hints->ai_socktype; hintsA.ai_protocol = hints->ai_protocol;
        hintsA.ai_addrlen = 0; hintsA.ai_canonname = NULL; hintsA.ai_addr = NULL; hintsA.ai_next = NULL;
    }
    rc = ExWsockgetaddrinfo(nodePtr, servicePtr, hints ? &hintsA : NULL, &resultA);
    if (rc != 0)
        return rc;

    /* Clone the ANSI list into wide nodes (the address is binary, so it is
       copied as-is; only the canonical name is widened). */
    for (cur = resultA; cur != NULL; cur = cur->ai_next) {
        ADDRINFOW *node = (ADDRINFOW *)HeapZero(sizeof(ADDRINFOW));
        if (node == NULL) { ExWsockFreeAddrInfoW(headW); ExWsockfreeaddrinfo(resultA); return EAI_MEMORY; }
        node->ai_flags = cur->ai_flags; node->ai_family = cur->ai_family;
        node->ai_socktype = cur->ai_socktype; node->ai_protocol = cur->ai_protocol;
        node->ai_addrlen = cur->ai_addrlen;
        node->ai_addr = (SOCKADDR_IN *)HeapZero(sizeof(SOCKADDR_IN));
        if (node->ai_addr != NULL && cur->ai_addr != NULL)
            *node->ai_addr = *cur->ai_addr;
        if (cur->ai_canonname != NULL) {
            int need = ExCoreAnsiToWide(cur->ai_canonname, -1, NULL, 0);
            if (need > 0) {
                node->ai_canonname = (WCHAR *)HeapZero((SIZE_T)need * sizeof(WCHAR));
                if (node->ai_canonname != NULL)
                    ExCoreAnsiToWide(cur->ai_canonname, -1, node->ai_canonname, need);
            }
        }
        if (headW == NULL) headW = node; else tailW->ai_next = node;
        tailW = node;
    }
    ExWsockfreeaddrinfo(resultA);
    *result = headW;
    return 0;
}

VOID WINAPI ExWsockFreeAddrInfoW(ADDRINFOW *ai)
{
    while (ai != NULL) {
        ADDRINFOW *next = ai->ai_next;
        if (ai->ai_addr != NULL)      HeapFree(GetProcessHeap(), 0, ai->ai_addr);
        if (ai->ai_canonname != NULL) HeapFree(GetProcessHeap(), 0, ai->ai_canonname);
        HeapFree(GetProcessHeap(), 0, ai);
        ai = next;
    }
}

INT WINAPI ExWsockGetNameInfoW(const SOCKADDR_IN *sa, INT salen,
                               WCHAR *host, DWORD hostlen,
                               WCHAR *serv, DWORD servlen, INT flags)
{
    char hostA[64], servA[16];
    INT rc = ExWsockgetnameinfo(sa, salen,
                                host ? hostA : NULL, host ? sizeof(hostA) : 0,
                                serv ? servA : NULL, serv ? sizeof(servA) : 0, flags);
    if (rc != 0)
        return rc;
    if (host != NULL && hostlen > 0)
        ExCoreAnsiToWide(hostA, -1, host, (INT)hostlen);
    if (serv != NULL && servlen > 0)
        ExCoreAnsiToWide(servA, -1, serv, (INT)servlen);
    return 0;
}

/*===========================================================================
  DllEntry.
===========================================================================*/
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

#define EXWS_DLL_PROCESS_DETACH  0
#define EXWS_DLL_PROCESS_ATTACH  1

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reserved;
    if (reason == EXWS_DLL_PROCESS_ATTACH)
        ExWsockIcmpAttach();
    else if (reason == EXWS_DLL_PROCESS_DETACH)
        ExWsockIcmpDetach();
    return TRUE;
}
