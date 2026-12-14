/*============================================================================
 * exwsock_tcpstack.h -- shared declarations of ExWsock's TCP/IP table support
 *
 *   exwsock_tcpowner.c   which process owns each TCP/UDP endpoint (Windows
 *                        2000's handle tables; see that file's header)
 *   exwsock_tcpstack.c   Windows XP's TCP/IP query interface over Windows
 *                        2000's stack, including the owner tables
 *   exwsock_tcptables.c  Windows XP's iphlpapi functions built on it
 *============================================================================*/
#ifndef EXWSOCK_TCPSTACK_H
#define EXWSOCK_TCPSTACK_H

#define EXWS_PROTOCOL_TCP      6
#define EXWS_PROTOCOL_UDP      17
#define EXWS_OWNER_UNKNOWN     0xFFFFFFFFUL

/* One transport address a user-mode process holds. Address and port are in
   the form the MIB rows use: the IPv4 address in network byte order, the port
   in network byte order in the low 16 bits. */
typedef struct {
    ULONG protocol;
    ULONG address;
    ULONG port;
    ULONG processId;
} EXWS_ENDPOINT_OWNER;

typedef struct {
    EXWS_ENDPOINT_OWNER *owners;       /* sorted: protocol, port, address */
    ULONG ownerCount;
    ULONG systemProcessId;             /* the System process (kernel-mode clients) */
    BOOL  complete;                    /* every user-mode holder could be examined */
} EXWS_OWNER_MAP;

BOOL  ExWsockBuildOwnerMap(HANDLE referenceFileHandle, EXWS_OWNER_MAP *map);
void  ExWsockFreeOwnerMap(EXWS_OWNER_MAP *map);
ULONG ExWsockEndpointOwner(const EXWS_OWNER_MAP *map, ULONG protocol, ULONG address, ULONG port);

/* TDIObjectID values of the queries (tdiinfo.h / tcpinfo.h). */
#define EXWS_ENTITY_IP         0x301          /* CL_NL_ENTITY */
#define EXWS_ENTITY_ICMP       0x380          /* ER_ENTITY */
#define EXWS_ENTITY_TCP        0x400          /* CO_TL_ENTITY */
#define EXWS_ENTITY_UDP        0x401          /* CL_TL_ENTITY */

#define EXWS_ID_STATISTICS             0x001  /* IP/ICMP/TCP/UDP_MIB_STATS_ID */
#define EXWS_ID_TABLE                  0x101  /* MIB_TCPROW / MIB_UDPROW: Windows 2000 and XP */
#define EXWS_ID_TABLE_OWNER_PID        0x102  /* Windows XP: + owning process */
#define EXWS_ID_TCP_LISTENERS          0x103  /* Windows XP: MIB_TCPROW, listeners only */
#define EXWS_ID_TCP_CONNECTIONS        0x104  /* Windows XP: MIB_TCPROW, connections only */
#define EXWS_ID_TCP_PID_LISTENERS      0x105  /* Windows XP: owner-pid rows, listeners only */
#define EXWS_ID_TCP_PID_CONNECTIONS    0x106  /* Windows XP: owner-pid rows, connections only */
#define EXWS_ID_TCP_MODULE_LISTENERS   0x108  /* Windows XP SP2: owner-module records */
#define EXWS_ID_TCP_MODULE_CONNECTIONS 0x109
#define EXWS_ID_TABLE_OWNER_MODULE     0x110  /* TCP: all; UDP: the module records */

/* Record sizes of the stack's answers (IPv4). The owner-module records start
   with their own size; see exwsock_tcpstack.c. */
#define EXWS_TCPROW_BYTES              0x14
#define EXWS_TCPROW_PID_BYTES          0x18
#define EXWS_TCP_MODULE_RECORD_BYTES   0xA8
#define EXWS_UDPROW_BYTES              0x08
#define EXWS_UDPROW_PID_BYTES          0x0C
#define EXWS_UDP_MODULE_RECORD_BYTES   0xA0

BOOL   ExWsockIpConfigured(void);
BOOL   ExWsockIp6Configured(void);
DWORD  ExWsockStackQuery(ULONG entity, ULONG id, PVOID buffer, ULONG *length);

#endif
