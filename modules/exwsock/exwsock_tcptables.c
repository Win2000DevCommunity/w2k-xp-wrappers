/*============================================================================
 * exwsock_tcptables.c -- Windows XP's TCP/UDP owner tables and the
 *                        statistics functions that take an address family
 *                        (iphlpapi)
 *
 * Windows XP added to iphlpapi:
 *
 *   XP RTM   AllocateAndGetTcpExTableFromStack, AllocateAndGetUdpExTableFromStack
 *            (the connection tables with the owning process -- netstat -o,
 *            TCPView)
 *   XP SP2   GetExtendedTcpTable, GetExtendedUdpTable (the documented form:
 *            listeners / connections / all, basic / owner pid / owner
 *            module), GetOwnerModuleFromTcpEntry, GetOwnerModuleFromUdpEntry
 *            (+ the Tcp6/Udp6 forms), GetTcpExTable2FromStack,
 *            GetUdpExTable2FromStack, AllocateAndGet{Tcp,Udp}ExTable2FromStack
 *            (netstat -b), and the statistics functions with an address
 *            family: Get{Tcp,Udp,Ip,Icmp}StatisticsEx and
 *            Get{Tcp,Udp,Ip,Icmp}StatsFromStackEx
 *
 * Steam's steamclient.dll imports GetExtendedTcpTable (static import): it
 * looks up which process is at the other end of a local TCP connection
 * (TCP_TABLE_OWNER_PID_CONNECTIONS, then the row with the peer's address,
 * port and ESTABLISHED). Without the export the DLL does not load on Windows
 * 2000 and Steam cannot start.
 *
 * Each function below is Windows XP SP3's own (iphlpapi.dll 5.1.2600.5512,
 * addresses given per function), step for step: the same checks in the same
 * order, the same size estimates for a call without a buffer (the stack's
 * count plus room for ten rows), the same errors, the same sorting (msvcrt's
 * qsort with XP's comparison routines -- including XP's sort of the
 * owner-module records from 4 bytes before the first record, which orders
 * them by other fields than the plain tables; see GetTcpExTable2FromStack).
 * Where XP's iphlpapi reads its tcpip.sys, these read exwsock_tcpstack.c,
 * which answers XP's query ids over Windows 2000's stack, with the owning
 * processes Windows 2000 does not report (exwsock_tcpowner.c).
 *
 * Windows 2000 has no IPv6 stack: for AF_INET6 every function answers as
 * Windows XP does without one (ERROR_NOT_SUPPORTED from its statistics).
 *
 * Owner modules: Windows XP's GetOwnerModuleFrom*Entry names the process's
 * file -- and for svchost.exe resolves the call stack tcpip.sys recorded when
 * the socket was created to the service DLL that created it. Windows 2000's
 * stack records no call stack (the rows carry zeros); XP's code then names
 * svchost.exe itself, and so does this one.
 *============================================================================*/
#include "excore.h"
#include "exwsock_tcpstack.h"

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) BOOL    WINAPI IsBadReadPtr(const VOID *pointer, ULONG_PTR bytes);
__declspec(dllimport) BOOL    WINAPI IsBadWritePtr(LPVOID pointer, ULONG_PTR bytes);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD desiredAccess, BOOL inheritHandle, DWORD processId);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR a, LPCWSTR b);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI LookupPrivilegeValueA(LPCSTR systemName, LPCSTR name, PVOID luid);
__declspec(dllimport) BOOL    WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disableAll, PVOID newState,
                                                           DWORD bufferLength, PVOID previousState,
                                                           DWORD *returnLength);
__declspec(dllimport) void __cdecl qsort(void *base, SIZE_T count, SIZE_T size,
                                         int (__cdecl *compare)(const void *, const void *));

#define AF_INET_                       2
#define AF_INET6_                      23
#define ERROR_INVALID_DATA_            13
#define ERROR_NOT_ENOUGH_MEMORY_       8
#define ERROR_NOT_SUPPORTED_           50
#define ERROR_INSUFFICIENT_BUFFER_     122
#define ERROR_NO_DATA_                 232
#define ERROR_PARTIAL_COPY_            299
#define ERROR_NOT_FOUND_               1168
/* ERROR_INVALID_PARAMETER (87) comes from excore.h. */

/* MIB statistics sizes and the count fields the table functions size by. */
#define MIB_TCPSTATS_BYTES             0x3C
#define MIB_TCPSTATS_NUM_CONNS         14         /* dwNumConns, in DWORDs */
#define MIB_UDPSTATS_BYTES             0x14
#define MIB_UDPSTATS_NUM_ADDRS         4          /* dwNumAddrs */
#define MIB_IPSTATS_BYTES              0x5C
#define MIB_ICMP_BYTES                 0x68
#define MIB_ICMP_EX_BYTES              0x810
#define MIBICMPSTATS_DWORDS            13         /* the Windows 2000 / XP RTM form */
#define MIBICMPSTATS_EX_DWORDS         0x102      /* dwMsgs, dwErrors, rgdwTypeCount[256] */

/* Public row sizes (IPv4). */
#define TCPROW_OWNER_MODULE_BYTES      0xA0       /* MIB_TCPROW_OWNER_MODULE */
#define UDPROW_OWNER_MODULE_BYTES      0xA0       /* MIB_UDPROW_OWNER_MODULE */
#define OWNING_MODULE_INFO_DWORDS      32         /* TCPIP_OWNERMODULE_SIZE ULONGLONGs */

/* Table classes. */
#define TCP_TABLE_BASIC_ALL_           2
#define TCP_TABLE_OWNER_PID_ALL_       5
#define TCP_TABLE_OWNER_MODULE_ALL_    8
#define UDP_TABLE_BASIC_               0
#define UDP_TABLE_OWNER_PID_           1
#define UDP_TABLE_OWNER_MODULE_        2
#define TCPIP_OWNER_MODULE_INFO_BASIC_ 0

/* memcpy without the C runtime. */
static void CopyBytes(void *target, const void *source, ULONG count)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

/*===========================================================================
  The statistics from the stack (XP: Get*StatsFromStackEx, 0x76d6e045 ...)
===========================================================================*/
/* XP's CheckTcpipState + g_bIpConfigured / g_bIp6Configured. */
static BOOL FamilyConfigured(DWORD family)
{
    BOOL ipConfigured = ExWsockIpConfigured();
    if (family == AF_INET_) return ipConfigured;
    return ExWsockIp6Configured();
}

static DWORD StatsFromStack(PVOID statistics, DWORD family, ULONG entity, ULONG bytes)
{
    ULONG length = bytes;
    if (family != AF_INET_ && family != AF_INET6_) return ERROR_INVALID_PARAMETER;
    if (!FamilyConfigured(family)) return ERROR_NOT_SUPPORTED_;
    return ExWsockStackQuery(entity, EXWS_ID_STATISTICS, statistics, &length);
}

DWORD WINAPI ExWsockGetTcpStatsFromStackEx(PVOID statistics, DWORD family)
{
    return StatsFromStack(statistics, family, EXWS_ENTITY_TCP, MIB_TCPSTATS_BYTES);
}

DWORD WINAPI ExWsockGetUdpStatsFromStackEx(PVOID statistics, DWORD family)
{
    return StatsFromStack(statistics, family, EXWS_ENTITY_UDP, MIB_UDPSTATS_BYTES);
}

DWORD WINAPI ExWsockGetIpStatsFromStackEx(PVOID statistics, DWORD family)
{
    return StatsFromStack(statistics, family, EXWS_ENTITY_IP, MIB_IPSTATS_BYTES);
}

/* XP (0x76d6e16b): the IPv4 ICMP entity's MIB_ICMP; the IPv6 form would be
   the IP entity's id 4 (MIB_ICMP_EX), which needs an IPv6 stack. */
DWORD WINAPI ExWsockGetIcmpStatsFromStackEx(PVOID statistics, DWORD family)
{
    if (family == AF_INET_) return StatsFromStack(statistics, family, EXWS_ENTITY_ICMP, MIB_ICMP_BYTES);
    return StatsFromStack(statistics, family, EXWS_ENTITY_IP, MIB_ICMP_EX_BYTES);
}

/*===========================================================================
  The statistics functions with a family (XP 0x76d69acd ... 0x76d69e00).
===========================================================================*/
/* GetTcpStatisticsEx: the family first, then whether that stack runs, then
   the pointer -- so AF_INET6 without IPv6 is ERROR_NOT_SUPPORTED even for a
   NULL pointer. */
DWORD WINAPI ExWsockGetTcpStatisticsEx(PVOID statistics, DWORD family)
{
    if (family != AF_INET_ && family != AF_INET6_) return ERROR_INVALID_PARAMETER;
    if (!FamilyConfigured(family)) return ERROR_NOT_SUPPORTED_;
    if (statistics == NULL || IsBadWritePtr(statistics, MIB_TCPSTATS_BYTES)) return ERROR_INVALID_PARAMETER;
    return ExWsockGetTcpStatsFromStackEx(statistics, family);
}

DWORD WINAPI ExWsockGetUdpStatisticsEx(PVOID statistics, DWORD family)
{
    if (family != AF_INET_ && family != AF_INET6_) return ERROR_INVALID_PARAMETER;
    if (!FamilyConfigured(family)) return ERROR_NOT_SUPPORTED_;
    if (statistics == NULL || IsBadWritePtr(statistics, MIB_UDPSTATS_BYTES)) return ERROR_INVALID_PARAMETER;
    return ExWsockGetUdpStatsFromStackEx(statistics, family);
}

/* GetIpStatistics, Windows 2000's own (it asks the router manager when
   Routing and Remote Access runs, the stack otherwise -- what XP's
   GetIpStatisticsEx does for IPv4 itself). */
typedef DWORD (WINAPI *PFN_GetStatistics)(PVOID statistics);

static FARPROC Windows2000Iphlpapi(const char *name)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
    return iphlpapi != NULL ? GetProcAddress(iphlpapi, name) : NULL;
}

/* GetIpStatisticsEx: the pointer first, then family and writability, then
   whether the stack runs. */
DWORD WINAPI ExWsockGetIpStatisticsEx(PVOID statistics, DWORD family)
{
    PFN_GetStatistics getIpStatistics;
    if (statistics == NULL) return ERROR_INVALID_PARAMETER;
    if ((family != AF_INET_ && family != AF_INET6_) || IsBadWritePtr(statistics, MIB_IPSTATS_BYTES))
        return ERROR_INVALID_PARAMETER;
    if (!FamilyConfigured(family)) return ERROR_NOT_SUPPORTED_;
    if (family == AF_INET_) {
        getIpStatistics = (PFN_GetStatistics)Windows2000Iphlpapi("GetIpStatistics");
        if (getIpStatistics != NULL) return getIpStatistics(statistics);
    }
    return ExWsockGetIpStatsFromStackEx(statistics, family);
}

/* XP's MakeIcmpStatsEx (0x76d695d9): the Windows 2000 MIBICMPSTATS counters
   into the per-ICMP-type array of MIBICMPSTATS_EX. */
static void MakeIcmpStatsEx(ULONG *extended, const ULONG *counters)
{
    ULONG i;
    extended[0] = counters[0];                  /* dwMsgs */
    extended[1] = counters[1];                  /* dwErrors */
    for (i = 0; i < 256; i++) extended[2 + i] = 0;
    extended[2 + 3]  = counters[2];             /* destination unreachable */
    extended[2 + 11] = counters[3];             /* time exceeded */
    extended[2 + 12] = counters[4];             /* parameter problem */
    extended[2 + 4]  = counters[5];             /* source quench */
    extended[2 + 5]  = counters[6];             /* redirect */
    extended[2 + 8]  = counters[7];             /* echo request */
    extended[2 + 0]  = counters[8];             /* echo reply */
    extended[2 + 13] = counters[9];             /* timestamp request */
    extended[2 + 14] = counters[10];            /* timestamp reply */
    extended[2 + 17] = counters[11];            /* address mask request */
    extended[2 + 18] = counters[12];            /* address mask reply */
}

DWORD WINAPI ExWsockGetIcmpStatisticsEx(PVOID statistics, DWORD family)
{
    ULONG icmp[MIB_ICMP_BYTES / sizeof(ULONG)];
    ULONG length = MIB_ICMP_BYTES, i;
    for (i = 0; i < MIB_ICMP_BYTES / sizeof(ULONG); i++) icmp[i] = 0;
    if (statistics == NULL) return ERROR_INVALID_PARAMETER;
    if ((family != AF_INET_ && family != AF_INET6_) || IsBadWritePtr(statistics, MIB_ICMP_EX_BYTES))
        return ERROR_INVALID_PARAMETER;
    if (!FamilyConfigured(family)) return ERROR_NOT_SUPPORTED_;
    if (family != AF_INET_) return ExWsockGetIcmpStatsFromStackEx(statistics, family);
    /* XP's GetIcmpStatistics: the stack's MIB_ICMP (its error is not passed on) */
    ExWsockStackQuery(EXWS_ENTITY_ICMP, EXWS_ID_STATISTICS, icmp, &length);
    MakeIcmpStatsEx((ULONG *)statistics, icmp);
    MakeIcmpStatsEx((ULONG *)statistics + MIBICMPSTATS_EX_DWORDS, icmp + MIBICMPSTATS_DWORDS);
    return 0;
}

/*===========================================================================
  Sorting: Windows XP's comparison routines (0x76d68ea9 ...), for msvcrt's
  qsort as XP's iphlpapi calls it. An address compares byte by byte in
  network order, a port in host order.
===========================================================================*/
static int CompareAddresses(ULONG a, ULONG b)
{
    int difference = (int)(a & 0xFF) - (int)(b & 0xFF);
    if (difference == 0) difference = (int)(a & 0xFF00) - (int)(b & 0xFF00);
    if (difference == 0) difference = (int)(a & 0xFF0000) - (int)(b & 0xFF0000);
    if (difference == 0) difference = (int)((a >> 8) & 0xFF0000) - (int)((b >> 8) & 0xFF0000);
    return difference;
}

static int ComparePorts(ULONG a, ULONG b)
{
    USHORT x = (USHORT)((a & 0xFF) << 8 | ((a >> 8) & 0xFF)), y = (USHORT)((b & 0xFF) << 8 | ((b >> 8) & 0xFF));
    return (int)x - (int)y;
}

/* Local address, local port, remote address, remote port, with the local
   address at `at` within each element. */
static int CompareTcpAt(const BYTE *a, const BYTE *b, ULONG at)
{
    const ULONG *x = (const ULONG *)(a + at), *y = (const ULONG *)(b + at);
    int difference = CompareAddresses(x[0], y[0]);
    if (difference == 0) difference = ComparePorts(x[1], y[1]);
    if (difference == 0) difference = CompareAddresses(x[2], y[2]);
    if (difference == 0) difference = ComparePorts(x[3], y[3]);
    return difference;
}

static int CompareUdpAt(const BYTE *a, const BYTE *b, ULONG at)
{
    const ULONG *x = (const ULONG *)(a + at), *y = (const ULONG *)(b + at);
    int difference = CompareAddresses(x[0], y[0]);
    if (difference == 0) difference = ComparePorts(x[1], y[1]);
    return difference;
}

/* CompareTcpRow: MIB_TCPROW and MIB_TCPROW_OWNER_PID (dwState first). */
static int __cdecl CompareTcpRow(const void *a, const void *b)
{
    return CompareTcpAt((const BYTE *)a, (const BYTE *)b, 4);
}

/* CompareTcpEx2Row: the stack's owner-module records (record size first). */
static int __cdecl CompareTcpEx2Row(const void *a, const void *b)
{
    return CompareTcpAt((const BYTE *)a, (const BYTE *)b, 8);
}

/* CompareUdpRow: MIB_UDPROW and MIB_UDPROW_OWNER_PID. */
static int __cdecl CompareUdpRow(const void *a, const void *b)
{
    return CompareUdpAt((const BYTE *)a, (const BYTE *)b, 0);
}

/* CompareUdpEx2Row: the stack's UDP owner-module records. */
static int __cdecl CompareUdpEx2Row(const void *a, const void *b)
{
    return CompareUdpAt((const BYTE *)a, (const BYTE *)b, 4);
}

/*===========================================================================
  The tables from the stack (XP: GetTcpExTable2FromStack 0x76d6ebd7,
  GetUdpExTable2FromStack 0x76d6f08d, GetTcpExTableFromStack 0x76d6eeb6,
  GetUdpExTableFromStack 0x76d6f20d).

  Layout of a table: the count, then the rows from offset 4 -- or, for the
  owner-module records, from offset 8. Windows XP sorts every table from
  offset 4 (the "add esi, 4" before its qsort call), the owner-module tables
  too: their 0xA8 / 0xA0-byte elements are then taken 4 bytes early, so the
  comparison reads each record's fields one slot off and the moved blocks
  carry the previous slot's last 4 bytes. It is done the same way here, so a
  sorted owner-module table comes out in Windows XP's order.
===========================================================================*/
DWORD WINAPI ExWsockGetTcpExTable2FromStack(PVOID table, DWORD size, BOOL order, DWORD family, int tableClass)
{
    ULONG *header = (ULONG *)table;
    ULONG elementBytes, id, length, rowsAt = 4;
    int (__cdecl *compare)(const void *, const void *) = CompareTcpRow;
    DWORD error;

    ExWsockIpConfigured();
    if (family == AF_INET_) {
        if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
        switch (tableClass) {
        case 0: elementBytes = EXWS_TCPROW_BYTES;     id = EXWS_ID_TCP_LISTENERS;       break;
        case 1: elementBytes = EXWS_TCPROW_BYTES;     id = EXWS_ID_TCP_CONNECTIONS;     break;
        case 2: elementBytes = EXWS_TCPROW_BYTES;     id = EXWS_ID_TABLE;               break;
        case 3: elementBytes = EXWS_TCPROW_PID_BYTES; id = EXWS_ID_TCP_PID_LISTENERS;   break;
        case 4: elementBytes = EXWS_TCPROW_PID_BYTES; id = EXWS_ID_TCP_PID_CONNECTIONS; break;
        case 5: elementBytes = EXWS_TCPROW_PID_BYTES; id = EXWS_ID_TABLE_OWNER_PID;     break;
        case 6: case 7: case 8:
            elementBytes = EXWS_TCP_MODULE_RECORD_BYTES;
            id = tableClass == 6 ? EXWS_ID_TCP_MODULE_LISTENERS
               : tableClass == 7 ? EXWS_ID_TCP_MODULE_CONNECTIONS : EXWS_ID_TABLE_OWNER_MODULE;
            compare = CompareTcpEx2Row;
            rowsAt = 8;
            break;
        default:
            return ERROR_NOT_SUPPORTED_;
        }
    } else if (family == AF_INET6_) {
        return ERROR_NOT_SUPPORTED_;               /* no IPv6 stack (g_bIp6Configured) */
    } else {
        return ERROR_INVALID_PARAMETER;
    }
    length = size - rowsAt;
    error = ExWsockStackQuery(EXWS_ENTITY_TCP, id, (BYTE *)table + rowsAt, &length);
    if (error != 0) return error;
    if (elementBytes == EXWS_TCP_MODULE_RECORD_BYTES) {
        if (length < EXWS_TCP_MODULE_RECORD_BYTES) {
            header[0] = 0;
            return 0;
        }
        elementBytes = header[2];                  /* the first record's own size */
    }
    header[0] = length / elementBytes;
    if (header[0] != 0 && order) qsort(header + 1, header[0], elementBytes, compare);
    return 0;
}

DWORD WINAPI ExWsockGetUdpExTable2FromStack(PVOID table, DWORD size, BOOL order, DWORD family, int tableClass)
{
    ULONG *header = (ULONG *)table;
    ULONG elementBytes, id, length;
    BYTE *rows = (BYTE *)table + 4;
    int (__cdecl *compare)(const void *, const void *) = CompareUdpRow;
    DWORD error;

    ExWsockIpConfigured();
    if (family == AF_INET_) {
        if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
        if (tableClass == UDP_TABLE_BASIC_) {
            elementBytes = EXWS_UDPROW_BYTES;
            id = EXWS_ID_TABLE;
        } else if (tableClass == UDP_TABLE_OWNER_PID_) {
            elementBytes = EXWS_UDPROW_PID_BYTES;
            id = EXWS_ID_TABLE_OWNER_PID;
        } else if (tableClass == UDP_TABLE_OWNER_MODULE_) {
            elementBytes = EXWS_UDP_MODULE_RECORD_BYTES;
            id = EXWS_ID_TABLE_OWNER_MODULE;
            compare = CompareUdpEx2Row;
            rows = (BYTE *)table + 8;
        } else {
            return ERROR_NOT_SUPPORTED_;
        }
    } else if (family == AF_INET6_) {
        return ERROR_NOT_SUPPORTED_;
    } else {
        return ERROR_INVALID_PARAMETER;
    }
    /* XP gives the stack size - 4 for every class here (the module records
       start at 8); the stack writes whole records only, so the last 4 bytes
       of the buffer are never written past. */
    length = size - 4;
    error = ExWsockStackQuery(EXWS_ENTITY_UDP, id, rows, &length);
    if (error != 0) return error;
    if (elementBytes == EXWS_UDP_MODULE_RECORD_BYTES) {
        if (length < EXWS_UDP_MODULE_RECORD_BYTES) {
            header[0] = 0;
            return 0;
        }
        elementBytes = header[2];
    }
    header[0] = length / elementBytes;
    if (header[0] != 0 && order) qsort(header + 1, header[0], elementBytes, compare);
    return 0;
}

/* The XP RTM forms: owner-pid rows, all of them. */
static DWORD TcpExTableFromStack(PVOID table, DWORD size, BOOL order, DWORD family)
{
    ULONG *header = (ULONG *)table;
    ULONG length;
    DWORD error;
    ExWsockIpConfigured();
    if (family == AF_INET_) {
        if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
    } else if (family == AF_INET6_) {
        return ERROR_NOT_SUPPORTED_;
    } else {
        return ERROR_INVALID_PARAMETER;
    }
    length = size - 4;
    error = ExWsockStackQuery(EXWS_ENTITY_TCP, EXWS_ID_TABLE_OWNER_PID, header + 1, &length);
    if (error != 0) return error;
    header[0] = length / EXWS_TCPROW_PID_BYTES;
    if (header[0] != 0 && order) qsort(header + 1, header[0], EXWS_TCPROW_PID_BYTES, CompareTcpRow);
    return 0;
}

static DWORD UdpExTableFromStack(PVOID table, DWORD size, BOOL order, DWORD family)
{
    ULONG *header = (ULONG *)table;
    ULONG length;
    DWORD error;
    ExWsockIpConfigured();
    if (family == AF_INET_) {
        if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
    } else if (family == AF_INET6_) {
        return ERROR_NOT_SUPPORTED_;
    } else {
        return ERROR_INVALID_PARAMETER;
    }
    length = size - 4;
    error = ExWsockStackQuery(EXWS_ENTITY_UDP, EXWS_ID_TABLE_OWNER_PID, header + 1, &length);
    if (error != 0) return error;
    header[0] = length / EXWS_UDPROW_PID_BYTES;
    if (header[0] != 0 && order) qsort(header + 1, header[0], EXWS_UDPROW_PID_BYTES, CompareUdpRow);
    return 0;
}

/*===========================================================================
  AllocateAndGet*FromStack (XP 0x76d6f010, 0x76d6f36a, 0x76d6ef91,
  0x76d6f2e8): the table in a block of the caller's heap, sized for the
  stack's count plus ten rows.
===========================================================================*/
DWORD WINAPI ExWsockAllocateAndGetTcpExTableFromStack(PVOID *table, BOOL order, HANDLE heap, DWORD flags,
                                                       DWORD family)
{
    ULONG statistics[MIB_TCPSTATS_BYTES / sizeof(ULONG)];
    ULONG count, bytes;
    DWORD error;
    *table = NULL;
    error = ExWsockGetTcpStatsFromStackEx(statistics, family);
    if (error != 0) return error;
    count = statistics[MIB_TCPSTATS_NUM_CONNS];
    bytes = (count + 10) * (family == AF_INET_ ? EXWS_TCPROW_PID_BYTES : 0x38) + 0xC;
    *table = HeapAlloc(heap, flags, bytes);
    if (*table == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    if (count == 0) {
        *(ULONG *)*table = 0;
        return 0;
    }
    return TcpExTableFromStack(*table, bytes, order, family);
}

DWORD WINAPI ExWsockAllocateAndGetUdpExTableFromStack(PVOID *table, BOOL order, HANDLE heap, DWORD flags,
                                                       DWORD family)
{
    ULONG statistics[MIB_UDPSTATS_BYTES / sizeof(ULONG)];
    ULONG count, bytes;
    DWORD error;
    *table = NULL;
    error = ExWsockGetUdpStatsFromStackEx(statistics, family);
    if (error != 0) return error;
    count = statistics[MIB_UDPSTATS_NUM_ADDRS];
    bytes = family == AF_INET_ ? (count + 0xD + (count + 10) * 2) * 4 : (count + 10) * 0x1C + 0xC;
    *table = HeapAlloc(heap, flags, bytes);
    if (*table == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    if (count == 0) {
        *(ULONG *)*table = 0;
        return 0;
    }
    return UdpExTableFromStack(*table, bytes, order, family);
}

DWORD WINAPI ExWsockAllocateAndGetTcpExTable2FromStack(PVOID *table, BOOL order, HANDLE heap, DWORD flags,
                                                        DWORD family, int tableClass)
{
    ULONG statistics[MIB_TCPSTATS_BYTES / sizeof(ULONG)];
    ULONG count, bytes;
    DWORD error;
    *table = NULL;
    error = ExWsockGetTcpStatsFromStackEx(statistics, family);
    if (error != 0) return error;
    count = statistics[MIB_TCPSTATS_NUM_CONNS];
    bytes = (count + 10) * (family == AF_INET_ ? EXWS_TCP_MODULE_RECORD_BYTES : 200) + 0x10;
    *table = HeapAlloc(heap, flags, bytes);
    if (*table == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    if (count == 0) {
        *(ULONG *)*table = 0;
        return 0;
    }
    return ExWsockGetTcpExTable2FromStack(*table, bytes, order, family, tableClass);
}

DWORD WINAPI ExWsockAllocateAndGetUdpExTable2FromStack(PVOID *table, BOOL order, HANDLE heap, DWORD flags,
                                                        DWORD family, int tableClass)
{
    ULONG statistics[MIB_UDPSTATS_BYTES / sizeof(ULONG)];
    ULONG count, bytes;
    DWORD error;
    *table = NULL;
    error = ExWsockGetUdpStatsFromStackEx(statistics, family);
    if (error != 0) return error;
    count = statistics[MIB_UDPSTATS_NUM_ADDRS];
    bytes = (count + 10) * (family == AF_INET_ ? EXWS_UDP_MODULE_RECORD_BYTES : 0xB0) + 0x10;
    *table = HeapAlloc(heap, flags, bytes);
    if (*table == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    if (count == 0) {
        *(ULONG *)*table = 0;
        return 0;
    }
    return ExWsockGetUdpExTable2FromStack(*table, bytes, order, family, tableClass);
}

/*===========================================================================
  GetExtendedTcpTable (XP 0x76d6acb7) and GetExtendedUdpTable (0x76d6b12b).
===========================================================================*/
/* The stack's owner-module records -> the public rows: size, then the
   record's fields in the public order (XP's copy loops, field for field). */
static void TcpModuleRecordsToRows(ULONG *table, const ULONG *records)
{
    ULONG count = records[0], i, j;
    const ULONG *record = records + 2;
    ULONG *row = table + 2;
    table[0] = count;
    for (i = 0; i < count; i++) {
        for (j = 0; j < 6; j++) row[j] = record[1 + j];     /* state ... owning process */
        row[6] = record[8];                                 /* creation time */
        row[7] = record[9];
        for (j = 0; j < OWNING_MODULE_INFO_DWORDS; j++) row[8 + j] = record[10 + j];
        record = (const ULONG *)((const BYTE *)record + record[0]);
        row += TCPROW_OWNER_MODULE_BYTES / sizeof(ULONG);
    }
}

static void UdpModuleRecordsToRows(ULONG *table, const ULONG *records)
{
    ULONG count = records[0], i, j;
    const ULONG *record = records + 2;
    ULONG *row = table + 2;
    table[0] = count;
    for (i = 0; i < count; i++) {
        row[0] = record[1];                                 /* address */
        row[1] = record[2];                                 /* port */
        row[2] = record[3];                                 /* owning process */
        row[4] = record[4];                                 /* creation time */
        row[5] = record[5];
        row[6] = record[6];                                 /* flags */
        for (j = 0; j < OWNING_MODULE_INFO_DWORDS; j++) row[8 + j] = record[8 + j];
        record = (const ULONG *)((const BYTE *)record + record[0]);
        row += UDPROW_OWNER_MODULE_BYTES / sizeof(ULONG);
    }
}

/* XP's GetTcpStatistics / GetUdpStatistics as these two call them. */
static DWORD TcpStatistics(ULONG *statistics, ULONG family)
{
    if (family == AF_INET_) {
        if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
        return ExWsockGetTcpStatsFromStackEx(statistics, AF_INET_);
    }
    return ERROR_NOT_SUPPORTED_;                  /* GetTcp6Statistics without IPv6 */
}

static DWORD UdpStatistics(ULONG *statistics, ULONG family)
{
    if (family == AF_INET_) {
        if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
        return ExWsockGetUdpStatsFromStackEx(statistics, AF_INET_);
    }
    return ERROR_NOT_SUPPORTED_;
}

DWORD WINAPI ExWsockGetExtendedTcpTable(PVOID tcpTable, PDWORD size, BOOL order, ULONG family, int tableClass,
                                        ULONG reserved)
{
    ULONG statistics[MIB_TCPSTATS_BYTES / sizeof(ULONG)];
    HANDLE heap = GetProcessHeap();
    ULONG count, bytes;
    ULONG *records;
    DWORD error;
    (void)reserved;

    if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
    if (family != AF_INET_ && family != AF_INET6_) return ERROR_INVALID_PARAMETER;
    if (size == NULL || IsBadWritePtr(size, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (IsBadWritePtr(tcpTable, *size)) return ERROR_INVALID_PARAMETER;
    error = TcpStatistics(statistics, family);
    if (error != 0) return error;
    count = statistics[MIB_TCPSTATS_NUM_CONNS];
    if (count == 0) return ERROR_NO_DATA_;
    if (tableClass < 0) return ERROR_INVALID_PARAMETER;

    if (tableClass <= TCP_TABLE_BASIC_ALL_) {
        if (*size < count * EXWS_TCPROW_BYTES + 0xC || tcpTable == NULL) {
            *size = count * EXWS_TCPROW_BYTES + 0xD4;
            return ERROR_INSUFFICIENT_BUFFER_;
        }
        return ExWsockGetTcpExTable2FromStack(tcpTable, *size, order, AF_INET_, tableClass);
    }
    if (tableClass <= TCP_TABLE_OWNER_PID_ALL_) {
        if (*size < count * EXWS_TCPROW_PID_BYTES + 0xC || tcpTable == NULL) {
            *size = count * EXWS_TCPROW_PID_BYTES + 0xFC;
            return ERROR_INSUFFICIENT_BUFFER_;
        }
        return ExWsockGetTcpExTable2FromStack(tcpTable, *size, order, AF_INET_, tableClass);
    }
    if (tableClass > TCP_TABLE_OWNER_MODULE_ALL_) return ERROR_INVALID_PARAMETER;
    if (*size < count * TCPROW_OWNER_MODULE_BYTES + 0x10 || tcpTable == NULL) {
        *size = count * TCPROW_OWNER_MODULE_BYTES + 0x650;
        return ERROR_INSUFFICIENT_BUFFER_;
    }
    /* the stack's records in a scratch block (zeroed: XP's is not, and its
       sort moves the unused second header slot into a record) */
    bytes = count * EXWS_TCP_MODULE_RECORD_BYTES + 8;
    records = (ULONG *)HeapAlloc(heap, 0x00000008 /* HEAP_ZERO_MEMORY */, bytes);
    if (records == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    error = ExWsockGetTcpExTable2FromStack(records, bytes, order, AF_INET_, tableClass);
    if (error == 0) TcpModuleRecordsToRows((ULONG *)tcpTable, records);
    HeapFree(heap, 0, records);
    return error;
}

DWORD WINAPI ExWsockGetExtendedUdpTable(PVOID udpTable, PDWORD size, BOOL order, ULONG family, int tableClass,
                                        ULONG reserved)
{
    ULONG statistics[MIB_UDPSTATS_BYTES / sizeof(ULONG)];
    HANDLE heap = GetProcessHeap();
    ULONG count, bytes;
    ULONG *records;
    DWORD error;
    (void)reserved;

    if (!ExWsockIpConfigured()) return ERROR_NOT_SUPPORTED_;
    if (family != AF_INET_ && family != AF_INET6_) return ERROR_INVALID_PARAMETER;
    if (size == NULL || IsBadWritePtr(size, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (IsBadWritePtr(udpTable, *size)) return ERROR_INVALID_PARAMETER;
    error = UdpStatistics(statistics, family);
    if (error != 0) return error;
    count = statistics[MIB_UDPSTATS_NUM_ADDRS];
    if (count == 0) return ERROR_NO_DATA_;

    if (tableClass == UDP_TABLE_BASIC_) {
        if (*size < count * EXWS_UDPROW_BYTES + 0xC || udpTable == NULL) {
            *size = count * EXWS_UDPROW_BYTES + 0x5C;
            return ERROR_INSUFFICIENT_BUFFER_;
        }
        return ExWsockGetUdpExTable2FromStack(udpTable, *size, order, AF_INET_, tableClass);
    }
    if (tableClass == UDP_TABLE_OWNER_PID_) {
        if (*size < (count * 3 + 3) * 4 || udpTable == NULL) {
            *size = (count * 3 + 0x21) * 4;
            return ERROR_INSUFFICIENT_BUFFER_;
        }
        return ExWsockGetUdpExTable2FromStack(udpTable, *size, order, AF_INET_, tableClass);
    }
    if (tableClass != UDP_TABLE_OWNER_MODULE_) return ERROR_INVALID_PARAMETER;
    if (*size < count * UDPROW_OWNER_MODULE_BYTES + 0x10 || udpTable == NULL) {
        *size = count * UDPROW_OWNER_MODULE_BYTES + 0x650;
        return ERROR_INSUFFICIENT_BUFFER_;
    }
    bytes = count * EXWS_UDP_MODULE_RECORD_BYTES + 8;
    records = (ULONG *)HeapAlloc(heap, 0x00000008 /* HEAP_ZERO_MEMORY */, bytes);
    if (records == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    error = ExWsockGetUdpExTable2FromStack(records, bytes, order, AF_INET_, tableClass);
    if (error == 0) UdpModuleRecordsToRows((ULONG *)udpTable, records);
    HeapFree(heap, 0, records);
    return error;
}

/*===========================================================================
  GetOwnerModuleFrom*Entry (XP 0x76d6b000, 0x76d6b433, 0x76d6b04b,
  0x76d6b47e) and their common part, GetOwnerModuleFromPidAndTrace
  (0x76d6a774).
===========================================================================*/
typedef DWORD (WINAPI *PFN_GetModuleBaseNameW)(HANDLE process, HMODULE module, LPWSTR name, DWORD size);
typedef DWORD (WINAPI *PFN_GetModuleFileNameExW)(HANDLE process, HMODULE module, LPWSTR name, DWORD size);

#define MODULE_NAME_CHARS          0x104                 /* MAX_PATH */
#define MODULE_NAME_BYTES          0x208
#define PROCESS_QUERY_AND_READ     0x0410                /* PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */
#define TOKEN_ADJUST_AND_QUERY     0x0028

/* XP's EnableDebugPriv / DisableDebugPriv: SeDebugPrivilege in the PROCESS
   token. (XP's "disable" passes a privilege count of 0 and so leaves the
   privilege enabled; it is the same here.) */
static void AdjustDebugPrivilege(BOOL enable)
{
    struct { DWORD count; DWORD luidLow; LONG luidHigh; DWORD attributes; } privileges;
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_AND_QUERY, &token)) return;
    if (LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &privileges.luidLow)) {
        privileges.count = enable ? 1 : 0;
        privileges.attributes = 0x00000002;                /* SE_PRIVILEGE_ENABLED */
        AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), NULL, NULL);
    }
    CloseHandle(token);
}

static ULONG StringBytes(const WCHAR *text)
{
    ULONG count = 0;
    while (text[count] != 0) count++;
    return count * sizeof(WCHAR);
}

/* XP's CopyOwningModuleNames (0x76d6a6e3): TCPIP_OWNER_MODULE_BASIC_INFO --
   two pointers, then the name and the path, each with its terminator. */
static DWORD CopyOwningModuleNames(BYTE *buffer, PDWORD size, const WCHAR *name, const WCHAR *path)
{
    ULONG nameBytes = StringBytes(name), pathBytes = StringBytes(path), needed;
    BYTE *nameCopy, *pathCopy;
    if (nameBytes >= MODULE_NAME_BYTES || pathBytes >= MODULE_NAME_BYTES) return ERROR_INVALID_DATA_;
    needed = pathBytes + 0xC + nameBytes;
    if (*size < needed) {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER_;
    }
    nameCopy = buffer + 2 * sizeof(PVOID);
    pathCopy = buffer + nameBytes + 10;
    ((BYTE **)buffer)[0] = nameCopy;
    ((BYTE **)buffer)[1] = pathCopy;
    CopyBytes(nameCopy, name, nameBytes);
    nameCopy[nameBytes] = 0;
    nameCopy[nameBytes + 1] = 0;
    CopyBytes(pathCopy, path, pathBytes);
    pathCopy[pathBytes] = 0;
    pathCopy[pathBytes + 1] = 0;
    return 0;
}

static DWORD OwnerModuleFromPidAndTrace(DWORD processId, const ULONG *moduleInfo, PVOID buffer, PDWORD size)
{
    static const WCHAR svchost[] = { 's','v','c','h','o','s','t','.','e','x','e', 0 };
    static const WCHAR systemName[] = { 'S','y','s','t','e','m', 0 };
    static const WCHAR psapiName[] = { 'p','s','a','p','i','.','d','l','l', 0 };
    HANDLE heap = GetProcessHeap(), process;
    PFN_GetModuleBaseNameW getModuleBaseName;
    PFN_GetModuleFileNameExW getModuleFileNameEx;
    HMODULE psapi;
    WCHAR *name, *path;
    DWORD error;
    (void)moduleInfo;                 /* Windows 2000's stack records no call stack (zeros) */

    if (IsBadWritePtr(size, sizeof(DWORD)) || IsBadWritePtr(buffer, *size)) return ERROR_INVALID_PARAMETER;
    if (processId == 0) return ERROR_NOT_FOUND_;
    name = (WCHAR *)HeapAlloc(heap, 0, MODULE_NAME_BYTES);
    if (name == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    path = (WCHAR *)HeapAlloc(heap, 0, MODULE_NAME_BYTES);
    if (path == NULL) {
        HeapFree(heap, 0, name);
        return ERROR_NOT_ENOUGH_MEMORY_;
    }
    psapi = LoadLibraryW(psapiName);                       /* XP delay-loads psapi */
    getModuleBaseName = psapi ? (PFN_GetModuleBaseNameW)GetProcAddress(psapi, "GetModuleBaseNameW") : NULL;
    getModuleFileNameEx = psapi ? (PFN_GetModuleFileNameExW)GetProcAddress(psapi, "GetModuleFileNameExW") : NULL;
    AdjustDebugPrivilege(TRUE);
    process = OpenProcess(PROCESS_QUERY_AND_READ, FALSE, processId);
    if (process == NULL || getModuleBaseName == NULL || getModuleFileNameEx == NULL) {
        error = process == NULL ? GetLastError() : ERROR_NOT_SUPPORTED_;
        if (process != NULL) CloseHandle(process);
        HeapFree(heap, 0, name);
        HeapFree(heap, 0, path);
        AdjustDebugPrivilege(FALSE);
        return error;
    }
    if (getModuleBaseName(process, NULL, name, MODULE_NAME_CHARS) == 0) {
        /* the System process has no modules: XP names it "System" */
        error = GetLastError();
        if (error == ERROR_PARTIAL_COPY_) error = CopyOwningModuleNames((BYTE *)buffer, size, systemName, systemName);
    } else if (lstrcmpiW(name, svchost) == 0) {
        /* XP resolves the recorded call stack to the service DLL; with no
           address of it inside a module XP names svchost.exe, twice */
        error = CopyOwningModuleNames((BYTE *)buffer, size, name, name);
    } else if (getModuleFileNameEx(process, NULL, path, MODULE_NAME_CHARS) == 0) {
        error = GetLastError();
    } else {
        error = CopyOwningModuleNames((BYTE *)buffer, size, name, path);
    }
    CloseHandle(process);
    HeapFree(heap, 0, name);
    HeapFree(heap, 0, path);
    AdjustDebugPrivilege(FALSE);
    return error;
}

/* row: MIB_TCPROW_OWNER_MODULE (0xA0 bytes): owning process at 0x14,
   OwningModuleInfo at 0x20. Only TCPIP_OWNER_MODULE_INFO_BASIC is defined. */
DWORD WINAPI ExWsockGetOwnerModuleFromTcpEntry(PVOID row, int infoClass, PVOID buffer, PDWORD size)
{
    if (row == NULL || infoClass != TCPIP_OWNER_MODULE_INFO_BASIC_ || size == NULL ||
        IsBadReadPtr(row, TCPROW_OWNER_MODULE_BYTES))
        return ERROR_INVALID_PARAMETER;
    return OwnerModuleFromPidAndTrace(*(ULONG *)((BYTE *)row + 0x14), (ULONG *)((BYTE *)row + 0x20), buffer, size);
}

/* MIB_UDPROW_OWNER_MODULE (0xA0): owning process at 8, module info at 0x20. */
DWORD WINAPI ExWsockGetOwnerModuleFromUdpEntry(PVOID row, int infoClass, PVOID buffer, PDWORD size)
{
    if (row == NULL || infoClass != TCPIP_OWNER_MODULE_INFO_BASIC_ || size == NULL ||
        IsBadReadPtr(row, UDPROW_OWNER_MODULE_BYTES))
        return ERROR_INVALID_PARAMETER;
    return OwnerModuleFromPidAndTrace(*(ULONG *)((BYTE *)row + 8), (ULONG *)((BYTE *)row + 0x20), buffer, size);
}

/* MIB_TCP6ROW_OWNER_MODULE (0xC0): owning process at 0x34, module info at 0x40. */
DWORD WINAPI ExWsockGetOwnerModuleFromTcp6Entry(PVOID row, int infoClass, PVOID buffer, PDWORD size)
{
    if (row == NULL || infoClass != TCPIP_OWNER_MODULE_INFO_BASIC_ || size == NULL || IsBadReadPtr(row, 0xC0))
        return ERROR_INVALID_PARAMETER;
    return OwnerModuleFromPidAndTrace(*(ULONG *)((BYTE *)row + 0x34), (ULONG *)((BYTE *)row + 0x40), buffer, size);
}

/* MIB_UDP6ROW_OWNER_MODULE (0xB0): owning process at 0x18, module info at 0x30. */
DWORD WINAPI ExWsockGetOwnerModuleFromUdp6Entry(PVOID row, int infoClass, PVOID buffer, PDWORD size)
{
    if (row == NULL || infoClass != TCPIP_OWNER_MODULE_INFO_BASIC_ || size == NULL || IsBadReadPtr(row, 0xB0))
        return ERROR_INVALID_PARAMETER;
    return OwnerModuleFromPidAndTrace(*(ULONG *)((BYTE *)row + 0x18), (ULONG *)((BYTE *)row + 0x30), buffer, size);
}
