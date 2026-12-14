/*============================================================================
 * exwsock_tcpstack.c -- Windows XP's TCP/IP query interface over Windows
 *                       2000's stack
 *
 * Windows XP's iphlpapi reads the TCP/IP stack through one request:
 * IOCTL_TCP_QUERY_INFORMATION_EX (0x120003) on \Device\Tcp with a TDIObjectID
 * {entity, instance, class INFO_CLASS_PROTOCOL, type INFO_TYPE_PROVIDER, id}
 * (XP SP3 iphlpapi.dll 5.1.2600.5512: TCPQueryInformationEx at 0x76d6257a,
 * OpenTCPDriver at 0x76d62601). Windows 2000's tcpip.sys answers the same
 * request, but of the TCP and UDP table ids only 0x101 (the plain MIB rows);
 * Windows XP's tcpip.sys added
 *
 *   TCP  0x102  all rows + owning process  (MIB_TCPROW_OWNER_PID)
 *        0x103  listeners only             (MIB_TCPROW)
 *        0x104  connections only           (MIB_TCPROW)
 *        0x105  listeners + owning process
 *        0x106  connections + owning process
 *        0x108  listeners, owner-module records (XP SP2)
 *        0x109  connections, owner-module records
 *        0x110  all, owner-module records
 *   UDP  0x102  rows + owning process      (MIB_UDPROW_OWNER_PID)
 *        0x110  owner-module records
 *
 * ExWsockStackQuery is XP's TCPQueryInformationEx for the IPv4 stack: the
 * ids Windows 2000 has go to its tcpip.sys unchanged; the ids above are
 * answered from Windows 2000's 0x101 table -- the same rows, in the stack's
 * order -- with the owning process from exwsock_tcpowner.c. They behave as
 * Windows XP's stack does towards iphlpapi: whole records are written while
 * they fit; if not all fit the answer is ERROR_MORE_DATA (XP's stack returns
 * STATUS_BUFFER_OVERFLOW, which TCPQueryInformationEx maps so) and the
 * length reported is 0.
 *
 * "Listener" rows are the rows in the LISTEN state (Windows 2000 and XP list
 * every TCP address object without a connection in that state -- the classic
 * NT netstat view), "connections" all others.
 *
 * Owning processes. A row whose address object a user-mode process holds is
 * that process's. Otherwise -- and only when every user-mode holder could be
 * examined (exwsock_tcpowner.c) -- a listener or a UDP endpoint belongs to a
 * kernel-mode client (NetBT, the SMB server): the System process, as Windows
 * XP reports them; a connection on the port of such a listener the same; a
 * connection in TIME_WAIT has no owner (0), as on Windows XP; any other row
 * no process holds an address for (a closed socket's lingering connection),
 * 0.
 *
 * Owner-module records (Windows XP SP2's tcpip.sys) carry the time the
 * endpoint was created and the creating thread's call stack (16 return
 * addresses, which XP's GetOwnerModuleFromTcpEntry resolves to a module of
 * svchost.exe). Windows 2000's stack records neither: both are zero here, and
 * the owner-module functions (exwsock_tcptables.c) answer as XP's code does
 * for a call stack it cannot resolve -- the process's own file.
 *
 * IPv6: Windows 2000 has no IPv6 stack (XP opens \Device\Tcp6 to find out;
 * XP SP3 without "netsh interface ipv6 install" has none either):
 * ExWsockIp6Configured is FALSE, as XP's g_bIp6Configured is then.
 *============================================================================*/
#include "excore.h"
#include "exwsock_tcpstack.h"

__declspec(dllimport) HANDLE WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState,
                                                 LPCWSTR name);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *destination, LONG exchange,
                                                               LONG comparand);

#define ERROR_NOT_SUPPORTED_       50
#define ERROR_MORE_DATA_           234
#define ERROR_NOT_ENOUGH_MEMORY_   8
#define INFINITE_                  0xFFFFFFFFUL

#define MIB_TCP_STATE_LISTEN_      2
#define MIB_TCP_STATE_TIME_WAIT_   11

/*---------------------------------------------------------------------------
  ntdll, resolved through ExCore.
---------------------------------------------------------------------------*/
#define STATUS_PENDING_            ((NTSTATUS)0x00000103L)
#define IOCTL_TCP_QUERY_INFORMATION_EX_  0x00120003UL
#define INFO_CLASS_PROTOCOL_       0x200
#define INFO_TYPE_PROVIDER_        0x100
#define TCP_REQUEST_BYTES          0x24     /* TDIObjectID (20 bytes) + Context[16] */
#define FILE_ATTRIBUTE_NORMAL_     0x80
#define FILE_SHARE_READ_WRITE_     3
#define FILE_OPEN_IF_              3
#define GENERIC_EXECUTE_           0x20000000UL
#define OBJ_CASE_INSENSITIVE_      0x40

typedef struct { ULONG_PTR Status; ULONG_PTR Information; } EXWS_IOSB;
typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } EXWS_UNICODE_STRING;
typedef struct {
    ULONG Length; HANDLE RootDirectory; EXWS_UNICODE_STRING *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} EXWS_OBJECT_ATTRIBUTES;

typedef NTSTATUS (WINAPI *PFN_NtCreateFile)(HANDLE *file, ULONG access, EXWS_OBJECT_ATTRIBUTES *attributes,
                                            EXWS_IOSB *ioStatus, PVOID allocationSize, ULONG fileAttributes,
                                            ULONG share, ULONG disposition, ULONG options, PVOID eaBuffer,
                                            ULONG eaLength);
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine,
                                                     PVOID apcContext, EXWS_IOSB *ioStatus, ULONG code,
                                                     PVOID inBuffer, ULONG inLength, PVOID outBuffer,
                                                     ULONG outLength);
typedef ULONG    (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS status);

static PFN_NtDeviceIoControlFile g_NtDeviceIoControlFile;
static PFN_RtlNtStatusToDosError g_RtlNtStatusToDosError;

/* \Device\Tcp, opened once for the process like Windows XP's
   g_hTCPDriverGetHandle (and with the same access and options). */
static HANDLE volatile g_tcpDriver;

BOOL ExWsockIpConfigured(void)
{
    static const WCHAR deviceName[] = { '\\','D','e','v','i','c','e','\\','T','c','p', 0 };
    PFN_NtCreateFile ntCreateFile;
    EXWS_UNICODE_STRING name;
    EXWS_OBJECT_ATTRIBUTES attributes;
    EXWS_IOSB ioStatus;
    HANDLE driver = NULL;

    if (g_tcpDriver != NULL) return TRUE;
    ntCreateFile = (PFN_NtCreateFile)ExCoreGetNtRoutine("NtCreateFile");
    g_NtDeviceIoControlFile = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    g_RtlNtStatusToDosError = (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    if (ntCreateFile == NULL || g_NtDeviceIoControlFile == NULL || g_RtlNtStatusToDosError == NULL)
        return FALSE;
    name.Length = (USHORT)(sizeof(deviceName) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(deviceName);
    name.Buffer = deviceName;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = OBJ_CASE_INSENSITIVE_;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (ntCreateFile(&driver, GENERIC_EXECUTE_, &attributes, &ioStatus, NULL, FILE_ATTRIBUTE_NORMAL_,
                     FILE_SHARE_READ_WRITE_, FILE_OPEN_IF_, 0, NULL, 0) != 0)
        return FALSE;
    if (InterlockedCompareExchange((LONG volatile *)&g_tcpDriver, (LONG)(ULONG_PTR)driver, 0) != 0)
        CloseHandle(driver);                     /* another thread opened it first */
    return TRUE;
}

/* Windows 2000 ships no IPv6 stack. */
BOOL ExWsockIp6Configured(void)
{
    return FALSE;
}

/* Windows XP's TCPQueryInformationEx, for the IPv4 stack, as is. */
static DWORD QueryWindows2000Stack(ULONG entity, ULONG id, PVOID buffer, ULONG *length)
{
    ULONG request[TCP_REQUEST_BYTES / sizeof(ULONG)];
    EXWS_IOSB ioStatus;
    NTSTATUS status;
    HANDLE event;
    ULONG i;
    for (i = 0; i < TCP_REQUEST_BYTES / sizeof(ULONG); i++) request[i] = 0;
    request[0] = entity;                         /* toi_entity.tei_entity; tei_instance 0 */
    request[2] = INFO_CLASS_PROTOCOL_;
    request[3] = INFO_TYPE_PROVIDER_;
    request[4] = id;
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (event == NULL) return GetLastError();
    ioStatus.Status = 0;
    ioStatus.Information = 0;
    status = g_NtDeviceIoControlFile(g_tcpDriver, event, NULL, NULL, &ioStatus, IOCTL_TCP_QUERY_INFORMATION_EX_,
                                     request, TCP_REQUEST_BYTES, buffer, *length);
    if (status == STATUS_PENDING_) {
        WaitForSingleObject(event, INFINITE_);
        status = (NTSTATUS)ioStatus.Status;
    }
    CloseHandle(event);
    if (status < 0) {
        *length = 0;
        return g_RtlNtStatusToDosError(status);
    }
    *length = (ULONG)ioStatus.Information;
    return 0;
}

/* The whole id-0x101 table of an entity, read into a heap buffer that grows
   until the stack has no more rows to give. */
static DWORD ReadWindows2000Table(ULONG entity, BYTE **rows, ULONG *bytes)
{
    HANDLE heap = GetProcessHeap();
    ULONG capacity = 0x4000;
    for (;;) {
        ULONG length = capacity;
        DWORD error;
        *rows = (BYTE *)HeapAlloc(heap, 0, capacity);
        if (*rows == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
        error = QueryWindows2000Stack(entity, EXWS_ID_TABLE, *rows, &length);
        if (error == 0) {
            *bytes = length;
            return 0;
        }
        HeapFree(heap, 0, *rows);
        *rows = NULL;
        if (error != ERROR_MORE_DATA_ || capacity >= 0x1000000) return error;
        capacity *= 2;
    }
}

/* memcpy without the C runtime. */
static void CopyBytes(void *target, const void *source, ULONG count)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

static ULONG UlongAt(const BYTE *at)
{
    return (ULONG)at[0] | ((ULONG)at[1] << 8) | ((ULONG)at[2] << 16) | ((ULONG)at[3] << 24);
}

static void PutUlong(BYTE *at, ULONG value)
{
    at[0] = (BYTE)value; at[1] = (BYTE)(value >> 8); at[2] = (BYTE)(value >> 16); at[3] = (BYTE)(value >> 24);
}

static void ZeroBytes(BYTE *at, ULONG count)
{
    while (count-- != 0) *at++ = 0;
}

/*---------------------------------------------------------------------------
  Owning processes of the rows (see the header).
---------------------------------------------------------------------------*/
static ULONG TcpRowOwner(const EXWS_OWNER_MAP *map, const BYTE *rows, ULONG rowCount, const BYTE *row)
{
    ULONG state = UlongAt(row), address = UlongAt(row + 4), port = UlongAt(row + 8) & 0xFFFF, i;
    ULONG owner = ExWsockEndpointOwner(map, EXWS_PROTOCOL_TCP, address, port);
    if (owner != EXWS_OWNER_UNKNOWN) return owner;
    if (!map->complete || state == MIB_TCP_STATE_TIME_WAIT_) return 0;
    if (state == MIB_TCP_STATE_LISTEN_) return map->systemProcessId;
    for (i = 0; i < rowCount; i++) {
        const BYTE *listener = rows + i * EXWS_TCPROW_BYTES;
        if (UlongAt(listener) == MIB_TCP_STATE_LISTEN_ && (UlongAt(listener + 8) & 0xFFFF) == port &&
            (UlongAt(listener + 4) == address || UlongAt(listener + 4) == 0))
            return map->systemProcessId;
    }
    return 0;
}

static ULONG UdpRowOwner(const EXWS_OWNER_MAP *map, const BYTE *row)
{
    ULONG owner = ExWsockEndpointOwner(map, EXWS_PROTOCOL_UDP, UlongAt(row), UlongAt(row + 4) & 0xFFFF);
    if (owner != EXWS_OWNER_UNKNOWN) return owner;
    return map->complete ? map->systemProcessId : 0;
}

/*---------------------------------------------------------------------------
  The ids Windows XP's stack added.
---------------------------------------------------------------------------*/
typedef enum { ROWS_ALL, ROWS_LISTENERS, ROWS_CONNECTIONS } EXWS_ROW_SELECTION;
typedef enum { FORMAT_BASIC, FORMAT_OWNER_PID, FORMAT_OWNER_MODULE } EXWS_ROW_FORMAT;

static DWORD AnswerTcpTable(EXWS_ROW_SELECTION selection, EXWS_ROW_FORMAT format, BYTE *buffer, ULONG *length)
{
    static const ULONG recordBytes[3] = { EXWS_TCPROW_BYTES, EXWS_TCPROW_PID_BYTES, EXWS_TCP_MODULE_RECORD_BYTES };
    EXWS_OWNER_MAP map;
    BYTE *rows;
    ULONG rowBytes, rowCount, written = 0, i, size = recordBytes[format];
    DWORD error = ReadWindows2000Table(EXWS_ENTITY_TCP, &rows, &rowBytes);
    if (error != 0) {
        *length = 0;
        return error;
    }
    rowCount = rowBytes / EXWS_TCPROW_BYTES;
    map.owners = NULL;
    map.ownerCount = 0;
    map.complete = FALSE;
    map.systemProcessId = 0;
    if (format != FORMAT_BASIC) ExWsockBuildOwnerMap(g_tcpDriver, &map);

    for (i = 0; i < rowCount; i++) {
        const BYTE *row = rows + i * EXWS_TCPROW_BYTES;
        BOOL listener = UlongAt(row) == MIB_TCP_STATE_LISTEN_;
        BYTE *record = buffer + written;
        if ((selection == ROWS_LISTENERS && !listener) || (selection == ROWS_CONNECTIONS && listener)) continue;
        if (*length - written < size) {
            error = ERROR_MORE_DATA_;
            break;
        }
        if (format == FORMAT_OWNER_MODULE) {
            /* size, the MIB_TCPROW fields, owning process, alignment, creation
               time (8 bytes), OwningModuleInfo (16 x 8 bytes) */
            ZeroBytes(record, size);
            PutUlong(record, size);
            CopyBytes(record + 4, row, EXWS_TCPROW_BYTES);
            PutUlong(record + 4 + EXWS_TCPROW_BYTES, TcpRowOwner(&map, rows, rowCount, row));
        } else {
            CopyBytes(record, row, EXWS_TCPROW_BYTES);
            if (format == FORMAT_OWNER_PID)
                PutUlong(record + EXWS_TCPROW_BYTES, TcpRowOwner(&map, rows, rowCount, row));
        }
        written += size;
    }
    ExWsockFreeOwnerMap(&map);
    HeapFree(GetProcessHeap(), 0, rows);
    *length = error == 0 ? written : 0;
    return error;
}

static DWORD AnswerUdpTable(EXWS_ROW_FORMAT format, BYTE *buffer, ULONG *length)
{
    static const ULONG recordBytes[3] = { EXWS_UDPROW_BYTES, EXWS_UDPROW_PID_BYTES, EXWS_UDP_MODULE_RECORD_BYTES };
    EXWS_OWNER_MAP map;
    BYTE *rows;
    ULONG rowBytes, rowCount, written = 0, i, size = recordBytes[format];
    DWORD error = ReadWindows2000Table(EXWS_ENTITY_UDP, &rows, &rowBytes);
    if (error != 0) {
        *length = 0;
        return error;
    }
    rowCount = rowBytes / EXWS_UDPROW_BYTES;
    map.owners = NULL;
    map.ownerCount = 0;
    map.complete = FALSE;
    map.systemProcessId = 0;
    ExWsockBuildOwnerMap(g_tcpDriver, &map);

    for (i = 0; i < rowCount; i++) {
        const BYTE *row = rows + i * EXWS_UDPROW_BYTES;
        BYTE *record = buffer + written;
        if (*length - written < size) {
            error = ERROR_MORE_DATA_;
            break;
        }
        if (format == FORMAT_OWNER_MODULE) {
            /* size, address, port, owning process, creation time (8 bytes),
               flags (SpecificPortBind), alignment, OwningModuleInfo */
            ZeroBytes(record, size);
            PutUlong(record, size);
            CopyBytes(record + 4, row, EXWS_UDPROW_BYTES);
            PutUlong(record + 4 + EXWS_UDPROW_BYTES, UdpRowOwner(&map, row));
        } else {
            CopyBytes(record, row, EXWS_UDPROW_BYTES);
            PutUlong(record + EXWS_UDPROW_BYTES, UdpRowOwner(&map, row));
        }
        written += size;
    }
    ExWsockFreeOwnerMap(&map);
    HeapFree(GetProcessHeap(), 0, rows);
    *length = error == 0 ? written : 0;
    return error;
}

DWORD ExWsockStackQuery(ULONG entity, ULONG id, PVOID buffer, ULONG *length)
{
    if (!ExWsockIpConfigured()) {
        *length = 0;
        return ERROR_NOT_SUPPORTED_;
    }
    if (entity == EXWS_ENTITY_TCP) {
        switch (id) {
        case EXWS_ID_TCP_LISTENERS:          return AnswerTcpTable(ROWS_LISTENERS, FORMAT_BASIC, buffer, length);
        case EXWS_ID_TCP_CONNECTIONS:        return AnswerTcpTable(ROWS_CONNECTIONS, FORMAT_BASIC, buffer, length);
        case EXWS_ID_TABLE_OWNER_PID:        return AnswerTcpTable(ROWS_ALL, FORMAT_OWNER_PID, buffer, length);
        case EXWS_ID_TCP_PID_LISTENERS:      return AnswerTcpTable(ROWS_LISTENERS, FORMAT_OWNER_PID, buffer, length);
        case EXWS_ID_TCP_PID_CONNECTIONS:    return AnswerTcpTable(ROWS_CONNECTIONS, FORMAT_OWNER_PID, buffer, length);
        case EXWS_ID_TCP_MODULE_LISTENERS:   return AnswerTcpTable(ROWS_LISTENERS, FORMAT_OWNER_MODULE, buffer, length);
        case EXWS_ID_TCP_MODULE_CONNECTIONS: return AnswerTcpTable(ROWS_CONNECTIONS, FORMAT_OWNER_MODULE, buffer, length);
        case EXWS_ID_TABLE_OWNER_MODULE:     return AnswerTcpTable(ROWS_ALL, FORMAT_OWNER_MODULE, buffer, length);
        }
    } else if (entity == EXWS_ENTITY_UDP) {
        if (id == EXWS_ID_TABLE_OWNER_PID)    return AnswerUdpTable(FORMAT_OWNER_PID, buffer, length);
        if (id == EXWS_ID_TABLE_OWNER_MODULE) return AnswerUdpTable(FORMAT_OWNER_MODULE, buffer, length);
    }
    return QueryWindows2000Stack(entity, id, buffer, length);
}
