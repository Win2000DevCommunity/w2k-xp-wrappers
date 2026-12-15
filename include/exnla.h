/*============================================================================
 * exnla.h -- Windows XP's Network Location Awareness (NLA), as ExWrapper
 *            provides it on Windows 2000.
 *
 * WHAT WINDOWS XP DOES
 * --------------------
 * Windows XP added a Winsock name space, NS_NLA (15), that answers "which
 * networks is this machine connected to?". A program asks it with the
 * ordinary name space functions:
 *     WSALookupServiceBegin(dwNameSpace = NS_NLA, LUP_RETURN_ALL, &lookup)
 *     WSALookupServiceNext(lookup, ...)      one network per call, until
 *                                            WSA_E_NO_MORE
 *     WSANSPIoctl(lookup, SIO_NSP_NOTIFY_CHANGE, ...)
 *                                            tell me when the list changes
 *     WSALookupServiceEnd(lookup)
 * Each network has a name (the interface's DNS suffix, or its IPv4 subnet
 * such as "10.0.2.0"), an optional friendly name (lpszComment) and a blob
 * chain: NLA_INTERFACE (adapter type, speed and name), with LUP_DEEP also
 * NLA_CONNECTIVITY (ad hoc / managed / unmanaged, and whether the Internet is
 * reachable), NLA_802_1X_LOCATION and NLA_ICS when known. WSASetService
 * gives a network a friendly name, for one user or for all users.
 *
 * Reverse-engineered from Windows XP SP3's mswsock.dll 5.1.2600.5512 (with
 * its public symbols), which holds both halves:
 *   * the name space provider ("Network Location Awareness (NLA) Namespace",
 *     provider {6642243A-3BA8-4AA6-BAA5-2E0BD71FDD83}): the WSM_NSP* routines
 *     a program's ws2_32 calls. They keep no network data of their own: they
 *     connect over LPC to the NLA service and map the sections it publishes;
 *   * the NLA service ("Nla", svchost -k netsvcs, LocalSystem): it creates
 *     the waitable LPC ports \NLAPublicPort and \NLAPrivatePort, builds the
 *     network list from the adapters (UpdateAddrsFast) and, on demand, the
 *     slow LUP_DEEP data (UpdateAddrsSlow: DNS checks for a managed network
 *     and for the Internet), and completes the programs' change
 *     notifications itself: it writes the status into the program's
 *     WSAOVERLAPPED and sets its event, posts its window message, queues its
 *     APC or posts to its completion port.
 * Windows XP's ws2_32 adds WSANSPIoctl and keeps a lookup on its name space
 * provider after SIO_NSP_NOTIFY_CHANGE succeeded, so that the program's next
 * WSALookupServiceNext reports what changed.
 *
 * WHAT WINDOWS 2000 LACKS
 * -----------------------
 * All of it: no NS_NLA provider (WSALookupServiceBegin fails with
 * WSASERVICE_NOT_FOUND, 10108), no service, no WSANSPIoctl. Chromium --
 * Steam's web browser -- asks NS_NLA whether any network is connected; on
 * Windows 2000 it takes the failure as "connection type unknown" (online):
 * an offline page says -105 where Windows XP says -106 and pages see
 * navigator.onLine as true.
 *
 * HOW EXWRAPPER PROVIDES IT
 * -------------------------
 * The same two halves, speaking Windows XP's own protocol, which this header
 * writes down once for both:
 *   * the service half runs in the ExSvcHost service, the ExWrapper
 *     component that runs for the life of the system
 *     (modules/exsvchost/exsvchost_nla.c): XP's ports, sections, update and
 *     notification code. Windows 2000's DHCP client does not tell NLA about
 *     address changes as XP's does (a datagram to \NLAPrivatePort), so the
 *     service asks the IP driver itself (NotifyAddrChange) and treats each
 *     change as XP treats that datagram;
 *   * the provider half is ExWsock's NSPStartup (modules/exwsock/
 *     exwsock_nla.c), registered in the Winsock name space catalog by the
 *     installer with XP's display string, name space, provider identifier
 *     and version;
 *   * WSANSPIoctl and the lookup that stays on its provider after a change
 *     notification are Windows XP's ws2_32 code over Windows 2000's own
 *     lookup objects (modules/exwsock/exwsock_nsquery.c, behind the augmented
 *     ws2_32.dll).
 *============================================================================*/
#ifndef EXNLA_H
#define EXNLA_H

/*----------------------------------------------------------------------------
  Identity.
----------------------------------------------------------------------------*/

/* The Winsock name space (winsock2.h NS_NLA) and Windows XP's provider for it:
   catalog display string, provider identifier and version. */
#define EXNLA_NAME_SPACE                 15u
#define EXNLA_PROVIDER_DISPLAY_NAME      L"Network Location Awareness (NLA) Namespace"
#define EXNLA_PROVIDER_VERSION           0u
#define EXNLA_PROVIDER_GUID_INITIALIZER  \
    { 0x6642243Au, 0x3BA8u, 0x4AA6u, { 0xBAu, 0xA5u, 0x2Eu, 0x0Bu, 0xD7u, 0x1Fu, 0xDDu, 0x83u } }

/* NLA_SERVICE_CLASS_GUID (nspapi.h): the only service class the name space
   knows. */
#define EXNLA_SERVICE_CLASS_GUID_INITIALIZER \
    { 0x0037E515u, 0xB5C9u, 0x4A43u, { 0xBAu, 0xDAu, 0x8Bu, 0x48u, 0xA8u, 0x7Au, 0xD2u, 0x39u } }

/* Where the friendly names live, under HKEY_LOCAL_MACHINE (all users, the
   service reads it) and under each user's HKEY_CURRENT_USER (the provider
   reads it): value name = the network's name, REG_SZ data = its friendly
   name. WSASetService writes them. */
#define EXNLA_FRIENDLY_NAMES_KEY \
    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Network\\Location Awareness"

/* Windows XP's optional setting: the host name whose resolution tells the
   service that the Internet is reachable (REG_SZ InternetDNSLookup under this
   key, "time.windows.com" when absent). Kept under XP's own path so a value
   set for XP means the same here. */
#define EXNLA_PARAMETERS_KEY             "System\\CurrentControlSet\\Services\\Nla\\Parameters"
#define EXNLA_INTERNET_LOOKUP_VALUE      "InternetDNSLookup"
#define EXNLA_DEFAULT_INTERNET_HOST      "time.windows.com"

/*----------------------------------------------------------------------------
  The LPC ports.
----------------------------------------------------------------------------*/
#define EXNLA_PUBLIC_PORT_NAME           L"\\NLAPublicPort"    /* every program (Everyone)   */
#define EXNLA_PRIVATE_PORT_NAME          L"\\NLAPrivatePort"   /* system components only     */
#define EXNLA_MAX_CONNECTION_INFO_LENGTH 0x30u
#define EXNLA_MAX_MESSAGE_LENGTH         0x48u                 /* sizeof(EXNLA_MESSAGE)      */
#define EXNLA_MESSAGE_DATA_LENGTH        0x30u                 /* message minus the header   */

/* Every message and every connection request starts its data with this
   ("WsMb" read as a little-endian DWORD); the service drops anything else. */
#define EXNLA_MESSAGE_SIGNATURE          0x624D7357u

/* The protocol version a client offers when it connects. The service accepts
   version 0 and version 1.0 (major 1, minor 0). */
#define EXNLA_PROTOCOL_MAJOR_VERSION     1u
#define EXNLA_PROTOCOL_MINOR_VERSION     0u

/* LPC message types (PORT_MESSAGE.u2.s2.Type) on Windows 2000 and XP. */
#define EXNLA_LPC_REQUEST                1
#define EXNLA_LPC_REPLY                  2
#define EXNLA_LPC_DATAGRAM               3
#define EXNLA_LPC_LOST_REPLY             4
#define EXNLA_LPC_PORT_CLOSED            5
#define EXNLA_LPC_CLIENT_DIED            6
#define EXNLA_LPC_EXCEPTION              7
#define EXNLA_LPC_CONNECTION_REQUEST     10

/* PORT_MESSAGE on 32-bit Windows (0x18 bytes). */
typedef struct _EXNLA_PORT_MESSAGE_HEADER {
    USHORT DataLength;          /* bytes after the header (0x30)              */
    USHORT TotalLength;         /* header + data (0x48)                       */
    SHORT  Type;                /* EXNLA_LPC_xxx, filled in by the kernel     */
    USHORT DataInfoOffset;
    ULONG  ClientProcessId;     /* CLIENT_ID of the sender, set by the kernel */
    ULONG  ClientThreadId;
    ULONG  MessageId;
    ULONG  ClientViewSize;
} EXNLA_PORT_MESSAGE_HEADER;

/* Requests on the public port (EXNLA_MESSAGE.Request). */
#define EXNLA_REQUEST_NETWORKS_SECTION          1u  /* the networks data section            */
#define EXNLA_REQUEST_LENGTHY_NETWORKS_SECTION  2u  /* the LUP_DEEP data, updated if stale  */
#define EXNLA_REQUEST_LENGTHY_NETWORKS_REFRESH  3u  /* the LUP_DEEP data, worked out anew   */
#define EXNLA_REQUEST_NOTIFY_CHANGE             4u  /* complete my notification on a change */
#define EXNLA_REQUEST_NOTIFY_LENGTHY_CHANGE     5u  /* the same for a LUP_DEEP lookup       */
#define EXNLA_REQUEST_CANCEL_NOTIFY             6u  /* my lookup ended: cancel it           */

/* Datagrams and requests on the private port: Windows XP's DHCP client and
   Wireless Zero Configuration tell the service about address changes and
   802.1X locations through it. */
#define EXNLA_DATAGRAM_ADDRESS_CHANGE           0x10u
#define EXNLA_REQUEST_SET_8021X_LOCATION        0x20u
#define EXNLA_REQUEST_DELETE_8021X_LOCATION     0x21u

/* How a change notification is delivered (winsock2.h WSACOMPLETIONTYPE). */
#define EXNLA_NOTIFY_IMMEDIATELY         0u
#define EXNLA_NOTIFY_HWND                1u
#define EXNLA_NOTIFY_EVENT               2u
#define EXNLA_NOTIFY_PORT                3u
#define EXNLA_NOTIFY_APC                 4u

/* The one message format of both ports: a PORT_MESSAGE header and 0x30 bytes
   of data. Several fields carry one thing in a request and another in the
   reply, as in Windows XP. */
typedef struct _EXNLA_MESSAGE {
    EXNLA_PORT_MESSAGE_HEADER Header;        /* 0x00                                       */
    ULONG Signature;                         /* 0x18 EXNLA_MESSAGE_SIGNATURE                */
    union {
        ULONG Request;                       /* 0x1C request: EXNLA_REQUEST_xxx             */
        ULONG ReturnedHandle;                /*      reply: a section handle, valid in the
                                                     client's process                       */
    };
    union {
        ULONG SerialNumber;                  /* 0x20 notify request: the networks serial
                                                     number the client's data comes from    */
        LONG  Status;                        /*      reply: NTSTATUS (STATUS_PENDING: the
                                                     notification is registered)            */
    };
    ULONG CompletionType;                    /* 0x24 EXNLA_NOTIFY_xxx                       */
    ULONG CompletionHandle;                  /* 0x28 the client's window, event or thread   */
    ULONG CompletionArgument1;               /* 0x2C window message / port key / APC routine*/
    ULONG CompletionArgument2;               /* 0x30 message WPARAM / completion port /
                                                     the client's APC dispatcher            */
    ULONG ClientOverlapped;                  /* 0x34 address of the client's WSAOVERLAPPED  */
    ULONG UserKeyHandle;                     /* 0x38 the client's HKCU friendly-names key   */
    ULONG UserKeyWriteTimeLow;               /* 0x3C that key's last-write time, as the     */
    ULONG UserKeyWriteTimeHigh;              /* 0x40 client last read it                    */
    ULONG QueryIdentifier;                   /* 0x44 the lookup the notification belongs to */
} EXNLA_MESSAGE;

/* The connection information a client sends with NtConnectPort; the service
   returns the networks header section (duplicated into the client) in place
   of the version. */
typedef struct _EXNLA_CONNECT_INFORMATION {
    ULONG Signature;                         /* 0x00 EXNLA_MESSAGE_SIGNATURE                */
    union {
        struct {
            USHORT MajorVersion;             /* 0x04 request                                */
            USHORT MinorVersion;             /* 0x06                                        */
        };
        ULONG HeaderSectionHandle;           /* 0x04 reply                                  */
    };
    LONG  Status;                            /* 0x08 reply: why the connection was refused  */
    ULONG Reserved[9];
} EXNLA_CONNECT_INFORMATION;

/* What a client's 802.1X request (EXNLA_REQUEST_SET/DELETE_8021X_LOCATION)
   passes in the section it shares with the private port. */
#define EXNLA_ADAPTER_NAME_LENGTH        260u    /* MAX_ADAPTER_NAME_LENGTH + 4 */
#define EXNLA_8021X_INFORMATION_LENGTH   2048u   /* WCHARs */
typedef struct _EXNLA_8021X_LOCATION {
    CHAR  AdapterName[EXNLA_ADAPTER_NAME_LENGTH];
    WCHAR Information[EXNLA_8021X_INFORMATION_LENGTH];
} EXNLA_8021X_LOCATION;

/*----------------------------------------------------------------------------
  The sections the service publishes (read-only in the clients).
----------------------------------------------------------------------------*/

/* The header section: one ULONG, the serial number of the current networks
   data. The service bumps it (never to 0) on every change; a lookup that
   read older data knows the networks changed. */
typedef struct _EXNLA_NETWORKS_HEADER {
    volatile ULONG SerialNumber;
} EXNLA_NETWORKS_HEADER;

/* The networks data sections (the plain one and the LUP_DEEP one): a count, a
   byte total and the network records one after the other. */
typedef struct _EXNLA_NETWORKS_DATA {
    ULONG NetworkCount;
    ULONG RecordBytes;                       /* bytes of all records together */
    /* EXNLA_NETWORK_RECORD records follow */
} EXNLA_NETWORKS_DATA;

/* One network: the header, then its name, its friendly name (the comment) and
   its NLA_BLOB chain, at the offsets given (from the record's start). */
typedef struct _EXNLA_NETWORK_RECORD {
    ULONG RecordBytes;                       /* 0x00 to the next record (4-byte aligned)  */
    ULONG NameOffset;                        /* 0x04                                      */
    ULONG NameBytes;                         /* 0x08 including the terminating zero       */
    ULONG CommentOffset;                     /* 0x0C                                      */
    ULONG CommentBytes;                      /* 0x10 0: no friendly name                  */
    ULONG BlobOffset;                        /* 0x14                                      */
    ULONG BlobBytes;                         /* 0x18 0: no blob                           */
    ULONG Skip;                              /* 0x1C the provider's mark on its own copy:
                                                     already reported or a duplicate      */
    ULONG Changed;                           /* 0x20 the provider's mark: changed since
                                                     the lookup's last enumeration        */
} EXNLA_NETWORK_RECORD;

/*----------------------------------------------------------------------------
  The blobs (winsock2.h NLA_BLOB): a 12-byte header and the data.
----------------------------------------------------------------------------*/
#define EXNLA_BLOB_RAW_DATA              0u
#define EXNLA_BLOB_INTERFACE             1u
#define EXNLA_BLOB_8021X_LOCATION        2u
#define EXNLA_BLOB_CONNECTIVITY          3u
#define EXNLA_BLOB_ICS                   4u

typedef struct _EXNLA_BLOB_HEADER {
    ULONG Type;                              /* EXNLA_BLOB_xxx                              */
    ULONG Size;                              /* header + data                               */
    ULONG NextOffset;                        /* from this blob to the next one, 0: the last */
} EXNLA_BLOB_HEADER;

/* NLA_INTERFACE: the adapter's IfEntry type and speed and its name. */
typedef struct _EXNLA_INTERFACE_BLOB {
    EXNLA_BLOB_HEADER Header;
    ULONG InterfaceType;                     /* MIB_IFROW dwType                            */
    ULONG InterfaceSpeed;                    /* MIB_IFROW dwSpeed                           */
    CHAR  AdapterName[EXNLA_ADAPTER_NAME_LENGTH];
} EXNLA_INTERFACE_BLOB;

/* NLA_802_1X_LOCATION. */
typedef struct _EXNLA_8021X_LOCATION_BLOB {
    EXNLA_BLOB_HEADER Header;
    WCHAR Information[EXNLA_8021X_INFORMATION_LENGTH];
} EXNLA_8021X_LOCATION_BLOB;

/* NLA_CONNECTIVITY (LUP_DEEP). */
#define EXNLA_NETWORK_AD_HOC             0u
#define EXNLA_NETWORK_MANAGED            1u
#define EXNLA_NETWORK_UNMANAGED          2u
#define EXNLA_NETWORK_UNKNOWN            3u
#define EXNLA_INTERNET_UNKNOWN           0u
#define EXNLA_INTERNET_NO                1u
#define EXNLA_INTERNET_YES               2u
typedef struct _EXNLA_CONNECTIVITY_BLOB {
    EXNLA_BLOB_HEADER Header;
    ULONG ConnectivityType;                  /* EXNLA_NETWORK_xxx                           */
    ULONG Internet;                          /* EXNLA_INTERNET_xxx                          */
} EXNLA_CONNECTIVITY_BLOB;

/* NLA_ICS (LUP_DEEP, the network an Internet Connection Sharing host
   announces). */
#define EXNLA_ICS_NAME_LENGTH            256u
typedef struct _EXNLA_ICS_BLOB {
    EXNLA_BLOB_HEADER Header;
    ULONG Speed;
    ULONG Type;
    ULONG State;
    WCHAR MachineName[EXNLA_ICS_NAME_LENGTH];
    WCHAR SharedAdapterName[EXNLA_ICS_NAME_LENGTH];
} EXNLA_ICS_BLOB;

/* Layouts fixed by Windows XP's binaries: both halves and the programs that
   read the blobs depend on them. */
_Static_assert(sizeof(EXNLA_PORT_MESSAGE_HEADER) == 0x18, "PORT_MESSAGE is 0x18 bytes");
_Static_assert(sizeof(EXNLA_MESSAGE) == EXNLA_MAX_MESSAGE_LENGTH, "NLA message is 0x48 bytes");
_Static_assert(sizeof(EXNLA_CONNECT_INFORMATION) == EXNLA_MAX_CONNECTION_INFO_LENGTH,
               "NLA connection information is 0x30 bytes");
_Static_assert(sizeof(EXNLA_8021X_LOCATION) == 0x1104, "802.1X request data is 0x1104 bytes");
_Static_assert(sizeof(EXNLA_NETWORK_RECORD) == 0x24, "network record header is 0x24 bytes");
_Static_assert(sizeof(EXNLA_INTERFACE_BLOB) == 0x118, "NLA_INTERFACE blob is 0x118 bytes");
_Static_assert(sizeof(EXNLA_8021X_LOCATION_BLOB) == 0x100C, "NLA_802_1X_LOCATION blob is 0x100C bytes");
_Static_assert(sizeof(EXNLA_CONNECTIVITY_BLOB) == 0x14, "NLA_CONNECTIVITY blob is 0x14 bytes");
_Static_assert(sizeof(EXNLA_ICS_BLOB) == 0x418, "NLA_ICS blob is 0x418 bytes");

/*----------------------------------------------------------------------------
  The service that hosts the service half. The provider starts it when the
  public port cannot be reached, as Windows XP's provider starts "Nla".
----------------------------------------------------------------------------*/
#define EXNLA_HOST_SERVICE_NAME          "ExW2kServiceAccountHost"

#endif /* EXNLA_H */
