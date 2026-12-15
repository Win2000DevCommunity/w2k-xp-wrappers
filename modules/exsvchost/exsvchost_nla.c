/*============================================================================
 * exsvchost_nla.c -- the service half of Windows XP's Network Location
 *                    Awareness (NLA), in the ExSvcHost service: the LPC
 *                    ports \NLAPublicPort and \NLAPrivatePort, the list of
 *                    the networks the machine is connected to, the slower
 *                    LUP_DEEP checks (managed network? Internet?) and the
 *                    programs' change notifications.
 *
 * include/exnla.h describes NLA as a whole, the protocol and the sections
 * this service publishes; modules/exwsock/exwsock_nla.c is the name space
 * provider every program loads, the other half.
 *
 * WHERE THIS COMES FROM
 * ---------------------
 * Windows XP SP3 runs this as the "Nla" service (svchost -k netsvcs) from
 * mswsock.dll 5.1.2600.5512. Its code was reverse-engineered with the DLL's
 * public symbols, routine by routine; each routine here keeps XP's order of
 * steps, error statuses and data layout. XP's names, for whoever compares:
 *
 *   ExsStartNetworkLocationAwareness   ServiceMain
 *   ExsStopNetworkLocationAwareness    ServiceHandler, ShutdownService and
 *                                      CleanupService
 *   NlaOnServiceEvent                  HandleServiceEvent (wait callbacks)
 *   NlaReceivePublicMessage            LpcHandlePublicPort
 *   NlaHandlePublicMessage             LpcHandlePublicMessage
 *   NlaAcceptPublicConnection          LpcHandlePublicConnectionRequest
 *   NlaHandlePublicRequest             LpcHandlePublicRequest
 *   NlaHandleLengthySectionRequest     LpcHandleSlowDataMappingHandleRequest
 *   NlaReceivePrivateMessage           LpcHandlePrivatePort
 *   NlaHandlePrivateMessage            LpcHandlePrivateMessage
 *   NlaAcceptPrivateConnection         LpcHandlePrivateConnectionRequest
 *   NlaHandlePrivateRequest            LpcHandlePrivateRequest
 *   NlaHandlePrivateDatagram           LpcHandlePrivateDatagram
 *   NlaHandleReceiveFailure            LpcHandleTaskAllocationFailure
 *   NlaFreeConnection                  LpcFreeConnection
 *   NlaUpdateNetworks                  UpdateAddrsFast
 *   NlaUpdateLengthyNetworks           UpdateAddrsSlow
 *   NlaRepairErrorConditions           LpcRepairErrorConditions
 *   NlaCompleteNotification            LpcCompleteChangeNotification
 *   NlaCompleteAllNotifications        LpcNotifyAddrChange
 *   NlaCompleteUserNotifications       LpcNotifyUserAddrChange
 *   NlaConnectivityType                NLAInterfaceType, NLACheckAdhoc,
 *                                      NLACheckManaged
 *   NlaQueryThroughAdapterDns          NLACheckDNS
 *   NlaCheckInternet                   NLACheckInternet
 *   NlaQueryIcsNetwork                 GetICSBlob
 *
 * THREADS
 * -------
 * As in XP, nothing runs on a thread of its own: the two ports are waitable
 * ports, and each port, each registry watch and the address watch has a
 * registered wait (RegisterWaitForSingleObject, run in the wait thread). The
 * wait callback takes one message off the port and queues the work: requests
 * of the public port to the thread pool's persistent thread, the slow
 * LUP_DEEP work as a long function, everything else to the pool. Every
 * queued item is counted, so that stopping can wait for the last one.
 *
 * One deliberate difference: XP handles public requests on ordinary pool
 * threads, and one such request arms a registry notification
 * (RegNotifyChangeKeyValue on the program's HKCU key). Windows 2000 and XP
 * cancel such a notification when the thread that armed it ends, and pool
 * threads end when idle -- the notification then fires once for nothing
 * and is gone. Running public requests on the persistent thread keeps every
 * notification for as long as XP means it to last.
 *
 * WINDOWS 2000
 * ------------
 * The one input Windows 2000 does not give: XP's DHCP client and Wireless
 * Zero Configuration send this service a datagram
 * (EXNLA_DATAGRAM_ADDRESS_CHANGE) on \NLAPrivatePort whenever they change an
 * address; Windows 2000's know nothing of NLA. The service therefore asks
 * the IP driver for every address change itself (iphlpapi's NotifyAddrChange,
 * which Windows 2000 has) and handles each one exactly as XP handles that
 * datagram (NlaWatchAddressChanges, NlaHandleAddressChange).
 *
 * Where XP's code has a defect that can only hurt, this file does the
 * correct thing and says so at the place: records a non-REG_SZ value as no
 * network, never leaves a lock held, closes every handle it duplicated, and
 * queries every DNS server of an adapter rather than only the last one.
 *============================================================================*/
#include "excore.h"
#include "exnla.h"

/*---------------------------------------------------------------------------
  Windows definitions (winnt.h, winbase.h, winreg.h, ntddk.h, iphlpapi.h,
  windns.h, winsock2.h). The build is freestanding: no SDK headers.
---------------------------------------------------------------------------*/
typedef struct _EXS_LIST_ENTRY {
    struct _EXS_LIST_ENTRY *Flink;
    struct _EXS_LIST_ENTRY *Blink;
} EXS_LIST_ENTRY;

/* CRITICAL_SECTION is 24 bytes on 32-bit Windows; only kernel32 looks inside. */
typedef struct _EXS_CRITICAL_SECTION { DWORD opaque[6]; } EXS_CRITICAL_SECTION;

typedef struct _EXS_OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;
} EXS_OVERLAPPED;

typedef struct _EXS_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXS_UNICODE_STRING;

typedef struct _EXS_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXS_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXS_OBJECT_ATTRIBUTES;

/* REMOTE_PORT_VIEW: where a client's shared section appears in the server. */
typedef struct _EXS_REMOTE_PORT_VIEW {
    ULONG Length;
    ULONG ViewSize;
    PVOID ViewBase;
} EXS_REMOTE_PORT_VIEW;

typedef struct _EXS_SID_IDENTIFIER_AUTHORITY { BYTE Value[6]; } EXS_SID_IDENTIFIER_AUTHORITY;

typedef struct _EXS_GUID {
    ULONG  Data1;
    USHORT Data2;
    USHORT Data3;
    BYTE   Data4[8];
} EXS_GUID;

typedef PVOID EXS_HKEY;
#define EXS_HKEY_LOCAL_MACHINE         ((EXS_HKEY)(ULONG_PTR)0x80000002u)

/* iphlpapi.h, as Windows 2000's iphlpapi fills them (32-bit time_t). */
typedef struct _EXS_IP_ADDR_STRING {
    struct _EXS_IP_ADDR_STRING *Next;
    CHAR  IpAddress[16];
    CHAR  IpMask[16];
    DWORD Context;
} EXS_IP_ADDR_STRING;

typedef struct _EXS_IP_ADAPTER_INFO {
    struct _EXS_IP_ADAPTER_INFO *Next;
    DWORD              ComboIndex;
    CHAR               AdapterName[EXNLA_ADAPTER_NAME_LENGTH];
    CHAR               Description[132];
    UINT               AddressLength;
    BYTE               Address[8];
    DWORD              Index;
    UINT               Type;
    UINT               DhcpEnabled;
    EXS_IP_ADDR_STRING *CurrentIpAddress;
    EXS_IP_ADDR_STRING IpAddressList;
    EXS_IP_ADDR_STRING GatewayList;
    EXS_IP_ADDR_STRING DhcpServer;
    BOOL               HaveWins;
    EXS_IP_ADDR_STRING PrimaryWinsServer;
    EXS_IP_ADDR_STRING SecondaryWinsServer;
    LONG               LeaseObtained;
    LONG               LeaseExpires;
} EXS_IP_ADAPTER_INFO;

typedef struct _EXS_IP_PER_ADAPTER_INFO {
    UINT               AutoconfigEnabled;
    UINT               AutoconfigActive;
    EXS_IP_ADDR_STRING *CurrentDnsServer;
    EXS_IP_ADDR_STRING DnsServerList;
} EXS_IP_PER_ADAPTER_INFO;

typedef struct _EXS_MIB_IFROW {
    WCHAR wszName[256];
    DWORD dwIndex;
    DWORD dwType;
    DWORD dwMtu;
    DWORD dwSpeed;
    DWORD dwPhysAddrLen;
    BYTE  bPhysAddr[8];
    DWORD dwAdminStatus;
    DWORD dwOperStatus;
    DWORD dwLastChange;
    DWORD dwInOctets;
    DWORD dwInUcastPkts;
    DWORD dwInNUcastPkts;
    DWORD dwInDiscards;
    DWORD dwInErrors;
    DWORD dwInUnknownProtos;
    DWORD dwOutOctets;
    DWORD dwOutUcastPkts;
    DWORD dwOutNUcastPkts;
    DWORD dwOutDiscards;
    DWORD dwOutErrors;
    DWORD dwOutQLen;
    DWORD dwDescrLen;
    BYTE  bDescr[256];
} EXS_MIB_IFROW;

_Static_assert(sizeof(EXS_IP_ADAPTER_INFO) == 0x280, "IP_ADAPTER_INFO is 0x280 bytes");
_Static_assert(sizeof(EXS_MIB_IFROW) == 0x35C, "MIB_IFROW is 0x35C bytes");

/* windns.h: the part of DNS_RECORD read here (an A record). */
typedef struct _EXS_DNS_RECORD {
    struct _EXS_DNS_RECORD *pNext;
    CHAR  *pName;
    USHORT wType;
    USHORT wDataLength;
    DWORD  Flags;                      /* bits 0-1: the section */
    DWORD  dwTtl;
    DWORD  dwReserved;
    DWORD  IpAddress;                  /* Data.A.IpAddress */
} EXS_DNS_RECORD;

typedef struct _EXS_IP4_ARRAY {
    DWORD AddrCount;
    DWORD AddrArray[1];
} EXS_IP4_ARRAY;

#define EXS_DNS_TYPE_A                 0x0001u
#define EXS_DNS_TYPE_SRV               0x0021u
#define EXS_DNS_QUERY_BYPASS_CACHE     0x00000008u
#define EXS_DNS_SECTION_MASK           0x3u
#define EXS_DNS_SECTION_ANSWER         1u
#define EXS_DNS_FREE_RECORD_LIST       1

#define EXS_INFINITE                   0xFFFFFFFFu
#define EXS_INVALID_HANDLE_VALUE       ((HANDLE)(LONG_PTR)-1)
#define EXS_HEAP_ZERO_MEMORY           0x00000008u
#define EXS_PAGE_READWRITE             0x04u
#define EXS_SEC_COMMIT                 0x08000000u
#define EXS_FILE_MAP_WRITE             0x0002u
#define EXS_FILE_MAP_READ              0x0004u
#define EXS_SECTION_MAP_READ           0x0004u
#define EXS_GENERIC_WRITE              0x40000000u
#define EXS_MAXIMUM_ALLOWED            0x02000000u
#define EXS_KEY_READ                   0x00020019u
#define EXS_KEY_QUERY_VALUE            0x0001u
#define EXS_KEY_ALL_ACCESS             0x000F003Fu
#define EXS_REG_SZ                     1u
#define EXS_REG_NOTIFY_CHANGE_NAME     0x00000001u
#define EXS_REG_NOTIFY_CHANGE_LAST_SET 0x00000004u
#define EXS_PROCESS_VM_OPERATION       0x0008u
#define EXS_PROCESS_VM_WRITE           0x0020u
#define EXS_PROCESS_DUP_HANDLE         0x0040u
#define EXS_PORT_ALL_ACCESS            0x001F0001u
#define EXS_ACL_REVISION               2u
#define EXS_SECURITY_DESCRIPTOR_REVISION 1u
#define EXS_WT_EXECUTEDEFAULT          0x00000000u
#define EXS_WT_EXECUTEINWAITTHREAD     0x00000004u
#define EXS_WT_EXECUTELONGFUNCTION     0x00000010u
#define EXS_WT_EXECUTEINPERSISTENTTHREAD 0x00000080u
#define EXS_CP_ACP                     0u
#define EXS_COMPUTER_NAME_DNS_DOMAIN   2       /* ComputerNameDnsDomain */
#define EXS_ERROR_SUCCESS              0u
#define EXS_ERROR_BUFFER_OVERFLOW      111u
#define EXS_ERROR_IO_PENDING           997u
#define EXS_COINIT_MULTITHREADED       0u
#define EXS_CLSCTX_LOCAL_SERVER        4u

/* NTSTATUS values XP's protocol uses. */
#define EXS_STATUS_SUCCESS                   ((NTSTATUS)0x00000000L)
#define EXS_STATUS_PENDING                   ((NTSTATUS)0x00000103L)
#define EXS_STATUS_UNSUCCESSFUL              ((NTSTATUS)0xC0000001L)
#define EXS_STATUS_INVALID_DEVICE_REQUEST    ((NTSTATUS)0xC0000010L)
#define EXS_STATUS_NO_MEMORY                 ((NTSTATUS)0xC0000017L)
#define EXS_STATUS_ACCESS_DENIED             ((NTSTATUS)0xC0000022L)
#define EXS_STATUS_DEVICE_NOT_READY          ((NTSTATUS)0xC00000A3L)
#define EXS_STATUS_CANCELLED                 ((NTSTATUS)0xC0000120L)
#define EXS_STATUS_ADDRESS_ALREADY_EXISTS    ((NTSTATUS)0xC000020AL)
#define EXS_NT_SUCCESS(status)               ((NTSTATUS)(status) >= 0)

/* The Win32 errors a completed notification reports (to a window message
   or an APC), as XP's LpcCompleteChangeNotification maps the status. */
#define EXS_ERROR_OPERATION_ABORTED    995u
#define EXS_WSASYSNOTREADY             10091u
#define EXS_WSASYSCALLFAILURE          10107u

typedef VOID  (WINAPI *EXS_WAIT_CALLBACK)(PVOID context, BOOLEAN timedOut);
typedef DWORD (WINAPI *EXS_WORK_ROUTINE)(PVOID context);

/* kernel32 */
__declspec(dllimport) HANDLE  WINAPI CreateEventW(void *sa, BOOL manualReset, BOOL initial, const WCHAR *name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE file, void *sa, DWORD protect, DWORD sizeHigh,
                                                        DWORD sizeLow, const WCHAR *name);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE section, DWORD access, DWORD offsetHigh,
                                                   DWORD offsetLow, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI UnmapViewOfFile(const void *view);
__declspec(dllimport) HANDLE  WINAPI HeapCreate(DWORD options, SIZE_T initialSize, SIZE_T maximumSize);
__declspec(dllimport) BOOL    WINAPI HeapDestroy(HANDLE heap);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI DeleteCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL    WINAPI WriteProcessMemory(HANDLE process, PVOID address, const void *buffer,
                                                        SIZE_T bytes, SIZE_T *written);
__declspec(dllimport) BOOL    WINAPI RegisterWaitForSingleObject(HANDLE *waitHandle, HANDLE object,
                                                                 EXS_WAIT_CALLBACK callback, PVOID context,
                                                                 ULONG milliseconds, ULONG flags);
__declspec(dllimport) BOOL    WINAPI UnregisterWaitEx(HANDLE waitHandle, HANDLE completionEvent);
__declspec(dllimport) BOOL    WINAPI QueueUserWorkItem(EXS_WORK_ROUTINE routine, PVOID context, ULONG flags);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, const CHAR *text, int bytes,
                                                         WCHAR *wide, int characters);
__declspec(dllimport) BOOL    WINAPI GetComputerNameExA(int format, CHAR *buffer, DWORD *size);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, const char *name);

/* advapi32 */
__declspec(dllimport) LONG WINAPI RegCreateKeyExA(EXS_HKEY key, const CHAR *subKey, DWORD reserved, CHAR *keyClass,
                                                  DWORD options, DWORD access, void *sa, EXS_HKEY *result,
                                                  DWORD *disposition);
__declspec(dllimport) LONG WINAPI RegOpenKeyExA(EXS_HKEY key, const CHAR *subKey, DWORD options, DWORD access,
                                                EXS_HKEY *result);
__declspec(dllimport) LONG WINAPI RegCloseKey(EXS_HKEY key);
__declspec(dllimport) LONG WINAPI RegNotifyChangeKeyValue(EXS_HKEY key, BOOL watchSubtree, DWORD filter,
                                                          HANDLE event, BOOL asynchronous);
__declspec(dllimport) LONG WINAPI RegQueryInfoKeyA(EXS_HKEY key, CHAR *keyClass, DWORD *classLength,
                                                   DWORD *reserved, DWORD *subKeys, DWORD *maxSubKeyLength,
                                                   DWORD *maxClassLength, DWORD *values, DWORD *maxValueNameLength,
                                                   DWORD *maxValueLength, DWORD *securityDescriptorLength,
                                                   FILETIME *lastWriteTime);
__declspec(dllimport) LONG WINAPI RegEnumValueW(EXS_HKEY key, DWORD index, WCHAR *name, DWORD *nameLength,
                                                DWORD *reserved, DWORD *type, BYTE *data, DWORD *dataLength);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(EXS_HKEY key, const WCHAR *name, DWORD *reserved, DWORD *type,
                                                   BYTE *data, DWORD *dataLength);
__declspec(dllimport) LONG WINAPI RegQueryValueExA(EXS_HKEY key, const CHAR *name, DWORD *reserved, DWORD *type,
                                                   BYTE *data, DWORD *dataLength);
__declspec(dllimport) BOOL WINAPI InitializeSecurityDescriptor(PVOID descriptor, DWORD revision);
__declspec(dllimport) BOOL WINAPI SetSecurityDescriptorDacl(PVOID descriptor, BOOL present, PVOID dacl,
                                                            BOOL defaulted);
__declspec(dllimport) BOOL WINAPI InitializeAcl(PVOID acl, DWORD length, DWORD revision);
__declspec(dllimport) BOOL WINAPI AddAccessAllowedAce(PVOID acl, DWORD revision, DWORD mask, PVOID sid);
__declspec(dllimport) BOOL WINAPI AllocateAndInitializeSid(EXS_SID_IDENTIFIER_AUTHORITY *authority,
                                                           BYTE subAuthorityCount, DWORD sub0, DWORD sub1,
                                                           DWORD sub2, DWORD sub3, DWORD sub4, DWORD sub5,
                                                           DWORD sub6, DWORD sub7, PVOID *sid);
__declspec(dllimport) PVOID WINAPI FreeSid(PVOID sid);
__declspec(dllimport) DWORD WINAPI GetLengthSid(PVOID sid);

/*---------------------------------------------------------------------------
  The routines of the other system DLLs, found at start-up (ntdll is always
  loaded; ExSvcHost imports only kernel32 and advapi32, so the networking
  DLLs are loaded when NLA starts and user32 / ole32 the first time they are
  needed).
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *PFN_NtCreateWaitablePort)(HANDLE *port, EXS_OBJECT_ATTRIBUTES *attributes,
                                                     ULONG maxConnectionInfoLength, ULONG maxMessageLength,
                                                     ULONG maxPoolUsage);
typedef NTSTATUS (WINAPI *PFN_NtReplyWaitReceivePortEx)(HANDLE port, PVOID *portContext,
                                                         EXNLA_PORT_MESSAGE_HEADER *reply,
                                                         EXNLA_PORT_MESSAGE_HEADER *receive,
                                                         LARGE_INTEGER *timeout);
typedef NTSTATUS (WINAPI *PFN_NtAcceptConnectPort)(HANDLE *port, PVOID portContext,
                                                    EXNLA_PORT_MESSAGE_HEADER *connectionRequest,
                                                    BOOLEAN accept, PVOID serverView,
                                                    EXS_REMOTE_PORT_VIEW *clientView);
typedef NTSTATUS (WINAPI *PFN_NtCompleteConnectPort)(HANDLE port);
typedef NTSTATUS (WINAPI *PFN_NtReplyPort)(HANDLE port, EXNLA_PORT_MESSAGE_HEADER *reply);
typedef NTSTATUS (WINAPI *PFN_NtDuplicateObject)(HANDLE sourceProcess, HANDLE sourceHandle, HANDLE targetProcess,
                                                  HANDLE *targetHandle, ULONG desiredAccess, ULONG attributes,
                                                  ULONG options);
typedef NTSTATUS (WINAPI *PFN_NtResetEvent)(HANDLE event, LONG *previousState);
typedef NTSTATUS (WINAPI *PFN_NtSetIoCompletion)(HANDLE port, ULONG_PTR keyContext, PVOID apcContext,
                                                  NTSTATUS ioStatus, ULONG_PTR ioStatusInformation);
typedef NTSTATUS (WINAPI *PFN_NtQueueApcThread)(HANDLE thread, PVOID apcRoutine, PVOID argument1,
                                                 PVOID argument2, PVOID argument3);

typedef int      (WINAPI *PFN_WSAStartup)(WORD version, PVOID data);
typedef int      (WINAPI *PFN_WSACleanup)(void);
typedef ULONG    (WINAPI *PFN_inet_addr)(const CHAR *text);
typedef CHAR *   (WINAPI *PFN_inet_ntoa)(ULONG address);

typedef DWORD    (WINAPI *PFN_GetAdaptersInfo)(EXS_IP_ADAPTER_INFO *adapters, ULONG *bytes);
typedef DWORD    (WINAPI *PFN_GetIfEntry)(EXS_MIB_IFROW *row);
typedef DWORD    (WINAPI *PFN_GetPerAdapterInfo)(ULONG interfaceIndex, EXS_IP_PER_ADAPTER_INFO *info,
                                                 ULONG *bytes);
typedef DWORD    (WINAPI *PFN_GetBestInterface)(ULONG destination, DWORD *interfaceIndex);
typedef DWORD    (WINAPI *PFN_NotifyAddrChange)(HANDLE *handle, EXS_OVERLAPPED *overlapped);

typedef LONG     (WINAPI *PFN_DnsQuery_A)(const CHAR *name, USHORT type, DWORD options, PVOID servers,
                                          EXS_DNS_RECORD **results, PVOID *reserved);
typedef VOID     (WINAPI *PFN_DnsRecordListFree)(EXS_DNS_RECORD *records, int freeType);

typedef PVOID    (WINAPI *PFN_GetProcessWindowStation)(void);
typedef PVOID    (WINAPI *PFN_GetThreadDesktop)(DWORD threadId);
typedef PVOID    (WINAPI *PFN_OpenWindowStationA)(const CHAR *name, BOOL inherit, DWORD access);
typedef BOOL     (WINAPI *PFN_SetProcessWindowStation)(PVOID windowStation);
typedef PVOID    (WINAPI *PFN_OpenDesktopA)(const CHAR *name, DWORD flags, BOOL inherit, DWORD access);
typedef BOOL     (WINAPI *PFN_SetThreadDesktop)(PVOID desktop);
typedef BOOL     (WINAPI *PFN_CloseDesktop)(PVOID desktop);
typedef BOOL     (WINAPI *PFN_CloseWindowStation)(PVOID windowStation);
typedef BOOL     (WINAPI *PFN_PostMessageA)(PVOID window, UINT message, ULONG_PTR wParam, LONG_PTR lParam);

typedef LONG     (WINAPI *PFN_CoInitializeEx)(PVOID reserved, DWORD model);
typedef VOID     (WINAPI *PFN_CoUninitialize)(void);
typedef LONG     (WINAPI *PFN_CoCreateInstance)(const EXS_GUID *classId, PVOID outer, DWORD context,
                                                const EXS_GUID *interfaceId, PVOID *object);
typedef VOID     (WINAPI *PFN_CoTaskMemFree)(PVOID memory);

static struct {
    PFN_NtCreateWaitablePort     NtCreateWaitablePort;
    PFN_NtReplyWaitReceivePortEx NtReplyWaitReceivePortEx;
    PFN_NtAcceptConnectPort      NtAcceptConnectPort;
    PFN_NtCompleteConnectPort    NtCompleteConnectPort;
    PFN_NtReplyPort              NtReplyPort;
    PFN_NtDuplicateObject        NtDuplicateObject;
    PFN_NtResetEvent             NtResetEvent;
    PFN_NtSetIoCompletion        NtSetIoCompletion;
    PFN_NtQueueApcThread         NtQueueApcThread;
    PFN_WSAStartup               WSAStartup;
    PFN_WSACleanup               WSACleanup;
    PFN_inet_addr                inet_addr;
    PFN_inet_ntoa                inet_ntoa;
    PFN_GetAdaptersInfo          GetAdaptersInfo;
    PFN_GetIfEntry               GetIfEntry;
    PFN_GetPerAdapterInfo        GetPerAdapterInfo;
    PFN_GetBestInterface         GetBestInterface;
    PFN_NotifyAddrChange         NotifyAddrChange;
    PFN_DnsQuery_A               DnsQuery_A;
    PFN_DnsRecordListFree        DnsRecordListFree;
} g_api;

/* user32, for a notification posted as a window message. */
static struct {
    BOOL                        resolved;
    PFN_GetProcessWindowStation GetProcessWindowStation;
    PFN_GetThreadDesktop        GetThreadDesktop;
    PFN_OpenWindowStationA      OpenWindowStationA;
    PFN_SetProcessWindowStation SetProcessWindowStation;
    PFN_OpenDesktopA            OpenDesktopA;
    PFN_SetThreadDesktop        SetThreadDesktop;
    PFN_CloseDesktop            CloseDesktop;
    PFN_CloseWindowStation      CloseWindowStation;
    PFN_PostMessageA            PostMessageA;
} g_user32;

/* ole32, for the Internet Connection Sharing beacon (LUP_DEEP). */
static struct {
    BOOL                 resolved;
    PFN_CoInitializeEx   CoInitializeEx;
    PFN_CoUninitialize   CoUninitialize;
    PFN_CoCreateInstance CoCreateInstance;
    PFN_CoTaskMemFree    CoTaskMemFree;
} g_ole32;

/*---------------------------------------------------------------------------
  The service's state.
---------------------------------------------------------------------------*/

/* A program's connection to one of the ports (XP: 0x1C bytes). */
typedef struct _NLA_CONNECTION {
    EXS_LIST_ENTRY       Links;               /* g_nla.connections                      */
    HANDLE               ClientProcess;       /* public port: the program, opened for
                                                 handle duplication and the
                                                 WSAOVERLAPPED status write             */
    HANDLE               CommunicationPort;   /* our end of the connection              */
    EXS_REMOTE_PORT_VIEW ClientView;          /* private port: the section the client
                                                 shares (the 802.1X data)               */
} NLA_CONNECTION;

/* A change notification a lookup registered (XP: _WSM_REGISTERED_NOTIFY).
   The client's handles are duplicated into this process; nothing else of
   the client's is used here. */
typedef struct _NLA_REGISTRATION {
    EXS_LIST_ENTRY  Links;                    /* g_nla.registrations                    */
    NLA_CONNECTION *Connection;
    ULONG           SerialNumber;             /* the data the lookup's last read came from */
    ULONG           CompletionType;           /* EXNLA_NOTIFY_xxx                       */
    HANDLE          Event;                    /* EVENT, PORT: the WSAOVERLAPPED's event */
    HANDLE          Thread;                   /* APC: the thread to run the routine on  */
    HANDLE          Port;                     /* PORT: the completion port              */
    ULONG           Window;                   /* HWND: the window, its message and the  */
    ULONG           WindowMessage;            /*       WPARAM the program asked for     */
    ULONG           WindowParameter;
    ULONG           PortKey;                  /* PORT: the completion key               */
    ULONG           ApcRoutine;               /* APC: the program's completion routine  */
    ULONG           ApcDispatcher;            /* APC: the provider's dispatcher in the
                                                 program (calls ApcRoutine)             */
    ULONG           ClientOverlapped;         /* the program's WSAOVERLAPPED            */
    EXS_HKEY        UserKey;                  /* the program's HKCU friendly names      */
    ULONG           UserKeyWriteTimeLow;
    ULONG           UserKeyWriteTimeHigh;
    ULONG           QueryIdentifier;          /* the lookup, for cancellation           */
    BOOL            Lengthy;                  /* a LUP_DEEP lookup                      */
} NLA_REGISTRATION;

/* An 802.1X location the private port was told about (XP: 0x1110 bytes). */
typedef struct _NLA_8021X_ENTRY {
    EXS_LIST_ENTRY       Links;               /* g_nla.locations8021x                   */
    EXNLA_8021X_LOCATION Location;
    BOOL                 InUse;               /* an adapter of the current data has it  */
} NLA_8021X_ENTRY;

/* One message taken off a port, with what the port gave along
   (XP: _NLA_WORK_ITEM, 0x50 bytes). */
typedef struct _NLA_WORK_ITEM {
    EXNLA_MESSAGE    Message;
    NLA_CONNECTION  *Connection;              /* the PortContext NtReplyWaitReceivePortEx
                                                 returned (NULL for a connection request) */
    NLA_8021X_ENTRY *PrivateData;             /* private port: the copied 802.1X data   */
} NLA_WORK_ITEM;

/* A network name with its friendly name: the all-users names read from
   HKLM, and the name worked out for each adapter (XP: 0x418 bytes). */
#define NLA_NAME_CHARACTERS 256u
typedef struct _NLA_NAMED_NETWORK {
    BOOL  Present;                            /* a REG_SZ value / an adapter with a network */
    BOOL  MatchedAdapter;                     /* HKLM name: an adapter's network has it */
    WCHAR Name[NLA_NAME_CHARACTERS];
    ULONG NameBytes;                          /* with the terminating zero              */
    WCHAR FriendlyName[NLA_NAME_CHARACTERS];
    ULONG FriendlyNameBytes;
    ULONG Reserved[2];
} NLA_NAMED_NETWORK;
_Static_assert(sizeof(NLA_NAMED_NETWORK) == 0x418, "network name entry is 0x418 bytes as in XP");

/* What a wait callback was registered for. */
#define NLA_EVENT_PUBLIC_PORT     1u
#define NLA_EVENT_PRIVATE_PORT    2u
#define NLA_EVENT_MACHINE_NAMES   3u      /* HKLM friendly names changed            */
#define NLA_EVENT_USER_NAMES      4u      /* a program's HKCU friendly names changed */
#define NLA_EVENT_ADDRESS_CHANGE  5u      /* Windows 2000: NotifyAddrChange          */
#define NLA_EVENT_COUNT           5u

static struct {
    BOOL                  started;
    BOOL                  stopping;              /* XP: no more slow work is queued         */
    HANDLE                heap;
    HANDLE                publicPort;
    HANDLE                privatePort;
    HANDLE                machineNamesChangedEvent;
    HANDLE                userNamesChangedEvent;
    HANDLE                addressChangedEvent;
    HANDLE                workDrainedEvent;
    HANDLE                waits[NLA_EVENT_COUNT + 1];
    EXS_HKEY              machineNamesKey;       /* HKLM ...\Location Awareness             */
    BOOL                  machineNamesWatchFailed;
    BOOL                  networksUpdateFailed;
    BOOL                  socketsStarted;
    EXS_CRITICAL_SECTION  repairLock;            /* the two flags above; one update at once */
    EXS_CRITICAL_SECTION  networksLock;          /* the networks data and what it came from */
    EXS_CRITICAL_SECTION  lengthyNetworksLock;   /* the LUP_DEEP data                       */
    EXS_CRITICAL_SECTION  registrationsLock;     /* connections, notifications, 802.1X      */
    EXS_CRITICAL_SECTION  desktopLock;           /* one window-station switch at a time     */
    HANDLE                headerSection;
    EXNLA_NETWORKS_HEADER *header;
    HANDLE                networksSection;
    EXNLA_NETWORKS_DATA  *networks;
    ULONG                 networksSerial;
    HANDLE                lengthySection;
    EXNLA_NETWORKS_DATA  *lengthyNetworks;
    ULONG                 lengthySerial;
    /* What the current networks data was built from, for the LUP_DEEP update. */
    EXS_IP_ADAPTER_INFO  *adapters;
    ULONG                 adaptersBytes;
    NLA_NAMED_NETWORK    *adapterNetworks;       /* one per adapter of the list above       */
    ULONG                 adapterNetworksBytes;
    ULONG                 adapterNetworkCount;   /* adapters that have a network            */
    EXS_LIST_ENTRY        connections;
    EXS_LIST_ENTRY        registrations;
    EXS_LIST_ENTRY        locations8021x;
    LONG volatile         outstandingWork;       /* queued items not yet done; -1: drained   */
    HANDLE                addressChangeHandle;   /* iphlpapi's, for the pending request     */
    EXS_OVERLAPPED        addressChangeOverlapped;
} g_nla;

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static PVOID NlaAllocate(SIZE_T bytes)
{
    return HeapAlloc(g_nla.heap, EXS_HEAP_ZERO_MEMORY, bytes);
}

static void NlaFree(PVOID memory)
{
    if (memory != 0)
        HeapFree(g_nla.heap, 0, memory);
}

static void NlaCopyMemory(void *destination, const void *source, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0)
        *to++ = *from++;
}

static void NlaZeroMemory(void *destination, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    while (bytes-- != 0)
        *to++ = 0;
}

static int NlaCompareWide(const WCHAR *left, const WCHAR *right)
{
    while (*left != 0 && *left == *right) {
        left++;
        right++;
    }
    return (int)*left - (int)*right;
}

/* wcsncmp */
static int NlaCompareWideCount(const WCHAR *left, const WCHAR *right, SIZE_T characters)
{
    for (; characters != 0; characters--, left++, right++) {
        if (*left != *right)
            return (int)*left - (int)*right;
        if (*left == 0)
            break;
    }
    return 0;
}

/* strncmp */
static int NlaCompareAnsiCount(const CHAR *left, const CHAR *right, SIZE_T bytes)
{
    for (; bytes != 0; bytes--, left++, right++) {
        if (*left != *right)
            return (int)(BYTE)*left - (int)(BYTE)*right;
        if (*left == 0)
            break;
    }
    return 0;
}

static SIZE_T NlaWideLength(const WCHAR *text)
{
    SIZE_T length = 0;
    while (text[length] != 0)
        length++;
    return length;
}

/* Bytes that bring a size up to the next multiple of four. */
static ULONG NlaPadding(ULONG bytes)
{
    return (0u - bytes) & 3u;
}

static void NlaInitializeList(EXS_LIST_ENTRY *head)
{
    head->Flink = head;
    head->Blink = head;
}

static void NlaInsertHead(EXS_LIST_ENTRY *head, EXS_LIST_ENTRY *entry)
{
    entry->Flink = head->Flink;
    entry->Blink = head;
    head->Flink->Blink = entry;
    head->Flink = entry;
}

static void NlaRemoveEntry(EXS_LIST_ENTRY *entry)
{
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
}

/* Resolve one routine; a missing one makes the whole set unusable. */
static BOOL NlaResolve(HMODULE module, const char *name, FARPROC *routine)
{
    *routine = (module != 0) ? GetProcAddress(module, name) : (FARPROC)0;
    return *routine != (FARPROC)0;
}

#define NLA_RESOLVE(module, table, name) NlaResolve((module), #name, (FARPROC *)&(table).name)

/* The routines NLA cannot work without. */
static BOOL NlaResolveRoutines(void)
{
    static const WCHAR ntdllName[]    = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR ws2Name[]      = { 'w','s','2','_','3','2','.','d','l','l', 0 };
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    static const WCHAR dnsapiName[]   = { 'd','n','s','a','p','i','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(ntdllName);
    HMODULE ws2 = LoadLibraryW(ws2Name);
    HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
    HMODULE dnsapi = LoadLibraryW(dnsapiName);

    return NLA_RESOLVE(ntdll, g_api, NtCreateWaitablePort) &&
           NLA_RESOLVE(ntdll, g_api, NtReplyWaitReceivePortEx) &&
           NLA_RESOLVE(ntdll, g_api, NtAcceptConnectPort) &&
           NLA_RESOLVE(ntdll, g_api, NtCompleteConnectPort) &&
           NLA_RESOLVE(ntdll, g_api, NtReplyPort) &&
           NLA_RESOLVE(ntdll, g_api, NtDuplicateObject) &&
           NLA_RESOLVE(ntdll, g_api, NtResetEvent) &&
           NLA_RESOLVE(ntdll, g_api, NtSetIoCompletion) &&
           NLA_RESOLVE(ntdll, g_api, NtQueueApcThread) &&
           NLA_RESOLVE(ws2, g_api, WSAStartup) &&
           NLA_RESOLVE(ws2, g_api, WSACleanup) &&
           NLA_RESOLVE(ws2, g_api, inet_addr) &&
           NLA_RESOLVE(ws2, g_api, inet_ntoa) &&
           NLA_RESOLVE(iphlpapi, g_api, GetAdaptersInfo) &&
           NLA_RESOLVE(iphlpapi, g_api, GetIfEntry) &&
           NLA_RESOLVE(iphlpapi, g_api, GetPerAdapterInfo) &&
           NLA_RESOLVE(iphlpapi, g_api, GetBestInterface) &&
           NLA_RESOLVE(iphlpapi, g_api, NotifyAddrChange) &&
           NLA_RESOLVE(dnsapi, g_api, DnsQuery_A) &&
           NLA_RESOLVE(dnsapi, g_api, DnsRecordListFree);
}

/* user32, the first time a notification is posted as a window message. */
static BOOL NlaResolveUser32(void)
{
    static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
    HMODULE user32;
    if (g_user32.resolved)
        return TRUE;
    user32 = LoadLibraryW(user32Name);
    if (NLA_RESOLVE(user32, g_user32, GetProcessWindowStation) &&
        NLA_RESOLVE(user32, g_user32, GetThreadDesktop) &&
        NLA_RESOLVE(user32, g_user32, OpenWindowStationA) &&
        NLA_RESOLVE(user32, g_user32, SetProcessWindowStation) &&
        NLA_RESOLVE(user32, g_user32, OpenDesktopA) &&
        NLA_RESOLVE(user32, g_user32, SetThreadDesktop) &&
        NLA_RESOLVE(user32, g_user32, CloseDesktop) &&
        NLA_RESOLVE(user32, g_user32, CloseWindowStation) &&
        NLA_RESOLVE(user32, g_user32, PostMessageA))
        g_user32.resolved = TRUE;
    return g_user32.resolved;
}

/* ole32, the first time the LUP_DEEP data asks for the ICS beacon. */
static BOOL NlaResolveOle32(void)
{
    static const WCHAR ole32Name[] = { 'o','l','e','3','2','.','d','l','l', 0 };
    HMODULE ole32;
    if (g_ole32.resolved)
        return TRUE;
    ole32 = LoadLibraryW(ole32Name);
    if (NLA_RESOLVE(ole32, g_ole32, CoInitializeEx) &&
        NLA_RESOLVE(ole32, g_ole32, CoUninitialize) &&
        NLA_RESOLVE(ole32, g_ole32, CoCreateInstance) &&
        NLA_RESOLVE(ole32, g_ole32, CoTaskMemFree))
        g_ole32.resolved = TRUE;
    return g_ole32.resolved;
}

/*---------------------------------------------------------------------------
  Work items: every queued routine is counted, so that stopping can wait for
  the last one (XP: the counter DAT_71a873fc and LpcCompleteWorkItem).
---------------------------------------------------------------------------*/
static void NlaCompleteWorkItem(void)
{
    if (InterlockedDecrement(&g_nla.outstandingWork) == -1)
        SetEvent(g_nla.workDrainedEvent);
}

static BOOL NlaQueueWork(EXS_WORK_ROUTINE routine, PVOID context, ULONG flags)
{
    InterlockedIncrement(&g_nla.outstandingWork);
    if (QueueUserWorkItem(routine, context, flags))
        return TRUE;
    NlaCompleteWorkItem();
    return FALSE;
}

/*===========================================================================
  The networks data (XP: UpdateAddrsFast).

  One record per adapter that has an IPv4 address, named after the
  adapter's DNS suffix (Tcpip\Parameters\Interfaces\{adapter}\Domain, else
  DhcpDomain) or, without one, after its subnet ("10.0.2.0"); its friendly
  name is the HKLM friendly name registered for that name; its blob is
  NLA_INTERFACE, followed by NLA_802_1X_LOCATION when the private port was
  told one for the adapter. Every HKLM friendly name no adapter's network
  has is a network of its own (name and friendly name, no blob).
===========================================================================*/

/* An adapter's subnet as a network name: inet_ntoa(address & mask), in the
   machine's ANSI code page as XP converts it. */
static void NlaSubnetName(const EXS_IP_ADAPTER_INFO *adapter, NLA_NAMED_NETWORK *network)
{
    ULONG mask = g_api.inet_addr(adapter->IpAddressList.IpMask);
    ULONG address = g_api.inet_addr(adapter->IpAddressList.IpAddress);
    const CHAR *text = g_api.inet_ntoa(mask & address);
    network->Name[0] = 0;
    if (text != 0)
        MultiByteToWideChar(EXS_CP_ACP, 0, text, -1, network->Name, NLA_NAME_CHARACTERS);
    network->Name[NLA_NAME_CHARACTERS - 1] = 0;
    network->NameBytes = (ULONG)(NlaWideLength(network->Name) * sizeof(WCHAR) + sizeof(WCHAR));
}

/* The HKLM friendly names: one entry per value of the key. FALSE only when
   the memory for them cannot be had (the update then fails, as in XP). */
static BOOL NlaReadMachineNames(NLA_NAMED_NETWORK **namesOut, ULONG *count)
{
    NLA_NAMED_NETWORK *names;
    DWORD values = 0;
    ULONG index;

    *namesOut = 0;
    *count = 0;
    RegQueryInfoKeyA(g_nla.machineNamesKey, 0, 0, 0, 0, 0, 0, &values, 0, 0, 0, 0);
    if (values == 0)
        return TRUE;
    names = (NLA_NAMED_NETWORK *)NlaAllocate(values * sizeof(NLA_NAMED_NETWORK));
    if (names == 0)
        return FALSE;
    for (index = 0; index < values; index++) {
        NLA_NAMED_NETWORK *entry = &names[index];
        DWORD type = 0;
        entry->NameBytes = 0xFF;                     /* characters, as XP asks */
        if (RegEnumValueW(g_nla.machineNamesKey, index, entry->Name, &entry->NameBytes, 0, &type, 0, 0) ==
                EXS_ERROR_SUCCESS && type == EXS_REG_SZ) {
            entry->NameBytes = entry->NameBytes * sizeof(WCHAR) + sizeof(WCHAR);
            entry->Present = TRUE;
            entry->FriendlyNameBytes = sizeof(entry->FriendlyName);
            if (RegQueryValueExW(g_nla.machineNamesKey, entry->Name, 0, 0, (BYTE *)entry->FriendlyName,
                                 &entry->FriendlyNameBytes) != EXS_ERROR_SUCCESS) {
                /* XP records an unreadable friendly name as a one-byte empty one. */
                entry->FriendlyName[0] = 0;
                entry->FriendlyNameBytes = 1;
            }
        } else {
            entry->NameBytes = 0;
        }
    }
    *namesOut = names;
    *count = values;
    return TRUE;
}

/* Work out the network of one adapter that has an address: its DNS suffix,
   else its subnet. FALSE when it has no network (subnet 0.0.0.0). */
static BOOL NlaAdapterNetworkName(EXS_HKEY interfacesKey, const EXS_IP_ADAPTER_INFO *adapter,
                                  NLA_NAMED_NETWORK *network)
{
    static const WCHAR domainValue[]     = { 'D','o','m','a','i','n', 0 };
    static const WCHAR dhcpDomainValue[] = { 'D','h','c','p','D','o','m','a','i','n', 0 };
    static const WCHAR noNetwork[]       = { '0','.','0','.','0','.','0', 0 };
    EXS_HKEY interfaceKey = 0;

    RegOpenKeyExA(interfacesKey, adapter->AdapterName, 0, EXS_KEY_READ, &interfaceKey);
    if (interfaceKey == 0) {
        NlaSubnetName(adapter, network);
        if (NlaCompareWide(network->Name, noNetwork) == 0)
            return FALSE;
        network->Present = TRUE;
        return TRUE;
    }
    network->Present = TRUE;
    network->NameBytes = sizeof(network->Name);
    if (RegQueryValueExW(interfaceKey, domainValue, 0, 0, (BYTE *)network->Name, &network->NameBytes) !=
            EXS_ERROR_SUCCESS || network->NameBytes < 3) {
        network->NameBytes = sizeof(network->Name);
        if (RegQueryValueExW(interfaceKey, dhcpDomainValue, 0, 0, (BYTE *)network->Name, &network->NameBytes) !=
                EXS_ERROR_SUCCESS || network->NameBytes < 3) {
            network->NameBytes = 0;
            NlaSubnetName(adapter, network);
            if (NlaCompareWide(network->Name, noNetwork) == 0)
                network->Present = FALSE;
        }
    }
    network->Name[NLA_NAME_CHARACTERS - 1] = 0;
    RegCloseKey(interfaceKey);
    return network->Present;
}

static BOOL NlaUpdateNetworks(void)
{
    static const CHAR interfacesPath[] = "System\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
    BOOL updated = FALSE;
    BOOL registrationsLocked = FALSE;
    EXS_IP_ADAPTER_INFO *adapters = 0;
    ULONG adaptersBytes = 0;
    NLA_NAMED_NETWORK *machineNames = 0;
    ULONG machineNameCount = 0;
    NLA_NAMED_NETWORK *adapterNetworks = 0;
    ULONG adapterNetworksBytes = 0;
    ULONG adapterCount = 0;
    ULONG recordCount = 0;
    ULONG sectionBytes = sizeof(EXNLA_NETWORKS_DATA);
    HANDLE section = 0;
    BYTE *view = 0;
    EXS_IP_ADAPTER_INFO *adapter;
    NLA_NAMED_NETWORK *network;
    EXS_LIST_ENTRY *link;
    DWORD result;
    ULONG index;

    EnterCriticalSection(&g_nla.networksLock);

    /* The adapters (none: ERROR_NO_DATA). */
    result = g_api.GetAdaptersInfo(0, &adaptersBytes);
    while (result == EXS_ERROR_BUFFER_OVERFLOW) {
        NlaFree(adapters);
        adapters = (EXS_IP_ADAPTER_INFO *)NlaAllocate(adaptersBytes);
        if (adapters == 0)
            goto replace;
        result = g_api.GetAdaptersInfo(adapters, &adaptersBytes);
    }
    if (result != EXS_ERROR_SUCCESS && adapters != 0) {
        NlaFree(adapters);
        adapters = 0;
    }
    for (adapter = adapters; adapter != 0; adapter = adapter->Next)
        adapterCount++;

    /* The all-users friendly names. */
    if (!NlaReadMachineNames(&machineNames, &machineNameCount))
        goto replace;
    for (index = 0; index < machineNameCount; index++)
        if (machineNames[index].Present)          /* XP counts every value here; only REG_SZ */
            recordCount++;                        /* values become records, so count those  */
    recordCount += adapterCount;

    /* Each adapter's network name, and the friendly name it borrows. */
    if (adapterCount != 0) {
        EXS_HKEY interfacesKey = 0;
        adapterNetworksBytes = adapterCount * sizeof(NLA_NAMED_NETWORK);
        adapterNetworks = (NLA_NAMED_NETWORK *)NlaAllocate(adapterNetworksBytes);
        if (adapterNetworks == 0)
            goto replace;
        RegOpenKeyExA(EXS_HKEY_LOCAL_MACHINE, interfacesPath, 0, EXS_KEY_READ, &interfacesKey);
        if (interfacesKey == 0) {
            recordCount -= adapterCount;
            adapterCount = 0;
        } else {
            for (adapter = adapters, network = adapterNetworks; adapter != 0;
                 adapter = adapter->Next, network++) {
                if (NlaCompareAnsiCount(adapter->IpAddressList.IpAddress, "0.0.0.0", 8) == 0 ||
                    !NlaAdapterNetworkName(interfacesKey, adapter, network)) {
                    recordCount--;                        /* no address, or no network */
                    adapterCount--;
                    continue;
                }
                sectionBytes += network->NameBytes;
                for (index = 0; index < machineNameCount; index++) {
                    NLA_NAMED_NETWORK *named = &machineNames[index];
                    if (named->Present && NlaCompareWide(named->Name, network->Name) == 0) {
                        named->MatchedAdapter = TRUE;
                        NlaCopyMemory(network->FriendlyName, named->FriendlyName, sizeof(network->FriendlyName));
                        sectionBytes += named->FriendlyNameBytes;
                        network->FriendlyNameBytes = named->FriendlyNameBytes;
                        break;
                    }
                }
            }
            RegCloseKey(interfacesKey);
        }
    }

    /* An HKLM name an adapter's network has only lends its friendly name;
       the others are networks of their own. */
    for (index = 0; index < machineNameCount; index++) {
        NLA_NAMED_NETWORK *named = &machineNames[index];
        if (!named->Present)
            continue;
        if (named->MatchedAdapter)
            recordCount--;
        else
            sectionBytes += named->NameBytes + named->FriendlyNameBytes;
    }
    sectionBytes += recordCount * sizeof(EXNLA_NETWORK_RECORD);

    if (adapterCount != 0) {
        for (adapter = adapters, network = adapterNetworks; adapter != 0; adapter = adapter->Next, network++)
            if (network->Present)
                sectionBytes += NlaPadding(network->NameBytes + network->FriendlyNameBytes);
        sectionBytes += adapterCount * sizeof(EXNLA_INTERFACE_BLOB);

        /* The 802.1X locations of the adapters (each location goes to the
           first adapter of its name). */
        EnterCriticalSection(&g_nla.registrationsLock);
        registrationsLocked = TRUE;
        for (link = g_nla.locations8021x.Flink; link != &g_nla.locations8021x; link = link->Flink)
            ((NLA_8021X_ENTRY *)link)->InUse = FALSE;
        for (adapter = adapters, network = adapterNetworks; adapter != 0; adapter = adapter->Next, network++) {
            if (!network->Present)
                continue;
            for (link = g_nla.locations8021x.Flink; link != &g_nla.locations8021x; link = link->Flink) {
                NLA_8021X_ENTRY *location = (NLA_8021X_ENTRY *)link;
                if (!location->InUse &&
                    NlaCompareAnsiCount(location->Location.AdapterName, adapter->AdapterName,
                                        EXNLA_ADAPTER_NAME_LENGTH) == 0) {
                    sectionBytes += sizeof(EXNLA_8021X_LOCATION_BLOB);
                    location->InUse = TRUE;
                    break;
                }
            }
        }
    }
    for (index = 0; index < machineNameCount; index++) {
        NLA_NAMED_NETWORK *named = &machineNames[index];
        if (named->Present && !named->MatchedAdapter)
            sectionBytes += NlaPadding(named->NameBytes + named->FriendlyNameBytes);
    }

    /* Write the new section. */
    section = CreateFileMappingW(EXS_INVALID_HANDLE_VALUE, 0, EXS_PAGE_READWRITE | EXS_SEC_COMMIT, 0,
                                 sectionBytes, 0);
    if (section != 0) {
        view = (BYTE *)MapViewOfFile(section, EXS_FILE_MAP_READ | EXS_FILE_MAP_WRITE, 0, 0, sectionBytes);
        if (view == 0) {
            CloseHandle(section);
            section = 0;
        }
    }
    if (view != 0) {
        EXNLA_NETWORKS_DATA *data = (EXNLA_NETWORKS_DATA *)view;
        EXNLA_NETWORK_RECORD *record = (EXNLA_NETWORK_RECORD *)(view + sizeof(EXNLA_NETWORKS_DATA));
        NlaZeroMemory(view, sectionBytes);
        data->NetworkCount = recordCount;
        data->RecordBytes = sectionBytes - sizeof(EXNLA_NETWORKS_DATA);

        if (recordCount != 0 && adapterCount != 0) {
            for (adapter = adapters, network = adapterNetworks; adapter != 0;
                 adapter = adapter->Next, network++) {
                EXNLA_INTERFACE_BLOB *interfaceBlob;
                EXS_MIB_IFROW interfaceRow;
                ULONG strings;
                if (!network->Present)
                    continue;
                strings = sizeof(EXNLA_NETWORK_RECORD) + network->NameBytes + network->FriendlyNameBytes;
                record->RecordBytes = strings + NlaPadding(strings);
                record->NameOffset = sizeof(EXNLA_NETWORK_RECORD);
                record->NameBytes = network->NameBytes;
                NlaCopyMemory((BYTE *)record + record->NameOffset, network->Name, network->NameBytes);
                if (network->FriendlyNameBytes != 0) {
                    record->CommentOffset = sizeof(EXNLA_NETWORK_RECORD) + network->NameBytes;
                    record->CommentBytes = network->FriendlyNameBytes;
                    NlaCopyMemory((BYTE *)record + record->CommentOffset, network->FriendlyName,
                                  network->FriendlyNameBytes);
                }

                /* NLA_INTERFACE: the IfEntry type and speed and the adapter's name. */
                record->BlobOffset = record->RecordBytes;
                interfaceBlob = (EXNLA_INTERFACE_BLOB *)((BYTE *)record + record->BlobOffset);
                record->RecordBytes += sizeof(EXNLA_INTERFACE_BLOB);
                record->BlobBytes = sizeof(EXNLA_INTERFACE_BLOB);
                interfaceBlob->Header.Type = EXNLA_BLOB_INTERFACE;
                interfaceBlob->Header.Size = sizeof(EXNLA_INTERFACE_BLOB);
                NlaZeroMemory(&interfaceRow, sizeof(interfaceRow));
                interfaceRow.dwIndex = adapter->Index;
                g_api.GetIfEntry(&interfaceRow);
                interfaceBlob->InterfaceType = interfaceRow.dwType;
                interfaceBlob->InterfaceSpeed = interfaceRow.dwSpeed;
                NlaCopyMemory(interfaceBlob->AdapterName, adapter->AdapterName, EXNLA_ADAPTER_NAME_LENGTH);

                /* NLA_802_1X_LOCATION, when one was given for the adapter. */
                for (link = g_nla.locations8021x.Flink; link != &g_nla.locations8021x; link = link->Flink) {
                    NLA_8021X_ENTRY *location = (NLA_8021X_ENTRY *)link;
                    EXNLA_8021X_LOCATION_BLOB *locationBlob;
                    if (!location->InUse ||
                        NlaCompareAnsiCount(location->Location.AdapterName, adapter->AdapterName,
                                            EXNLA_ADAPTER_NAME_LENGTH) != 0)
                        continue;
                    interfaceBlob->Header.NextOffset = interfaceBlob->Header.Size;
                    locationBlob = (EXNLA_8021X_LOCATION_BLOB *)((BYTE *)interfaceBlob +
                                                                 interfaceBlob->Header.Size);
                    record->BlobBytes += sizeof(EXNLA_8021X_LOCATION_BLOB);
                    record->RecordBytes += sizeof(EXNLA_8021X_LOCATION_BLOB);
                    locationBlob->Header.Size = sizeof(EXNLA_8021X_LOCATION_BLOB);
                    locationBlob->Header.Type = EXNLA_BLOB_8021X_LOCATION;
                    NlaCopyMemory(locationBlob->Information, location->Location.Information,
                                  sizeof(locationBlob->Information));
                    break;
                }
                record = (EXNLA_NETWORK_RECORD *)((BYTE *)record + record->RecordBytes);
            }
        }
        if (registrationsLocked) {
            LeaveCriticalSection(&g_nla.registrationsLock);
            registrationsLocked = FALSE;
        }
        if (recordCount != 0) {
            for (index = 0; index < machineNameCount; index++) {
                NLA_NAMED_NETWORK *named = &machineNames[index];
                if (!named->Present || named->MatchedAdapter)
                    continue;
                record->NameOffset = sizeof(EXNLA_NETWORK_RECORD);
                record->NameBytes = named->NameBytes;
                record->RecordBytes = sizeof(EXNLA_NETWORK_RECORD) + named->NameBytes;
                NlaCopyMemory((BYTE *)record + record->NameOffset, named->Name, named->NameBytes);
                if (named->FriendlyNameBytes != 0) {
                    record->CommentOffset = sizeof(EXNLA_NETWORK_RECORD) + named->NameBytes;
                    record->RecordBytes += named->FriendlyNameBytes;
                    record->CommentBytes = named->FriendlyNameBytes;
                    NlaCopyMemory((BYTE *)record + record->CommentOffset, named->FriendlyName,
                                  named->FriendlyNameBytes);
                }
                record->RecordBytes += NlaPadding(record->RecordBytes);
                record = (EXNLA_NETWORK_RECORD *)((BYTE *)record + record->RecordBytes);
            }
        }

        /* A new serial number tells every lookup its data is old (never 0). */
        g_nla.networksSerial++;
        if (g_nla.networksSerial == 0)
            g_nla.networksSerial = 1;
        g_nla.header->SerialNumber = g_nla.networksSerial;
        updated = TRUE;
    }
    if (registrationsLocked)
        LeaveCriticalSection(&g_nla.registrationsLock);

replace:
    /* The new data replaces the old; an update that failed leaves none (the
       next request repairs it), as in XP. */
    NlaFree(g_nla.adapters);
    NlaFree(g_nla.adapterNetworks);
    if (g_nla.networks != 0)
        UnmapViewOfFile(g_nla.networks);
    if (g_nla.networksSection != 0)
        CloseHandle(g_nla.networksSection);
    if (view == 0) {
        NlaFree(adapters);
        NlaFree(adapterNetworks);
        g_nla.adapters = 0;
        g_nla.adaptersBytes = 0;
        g_nla.adapterNetworks = 0;
        g_nla.adapterNetworksBytes = 0;
        g_nla.adapterNetworkCount = 0;
        g_nla.networksSection = 0;
        g_nla.networks = 0;
    } else {
        g_nla.adapters = adapters;
        g_nla.adaptersBytes = adaptersBytes;
        g_nla.adapterNetworks = adapterNetworks;
        g_nla.adapterNetworksBytes = adapterNetworksBytes;
        g_nla.adapterNetworkCount = adapterCount;
        g_nla.networksSection = section;
        g_nla.networks = (EXNLA_NETWORKS_DATA *)view;
    }
    NlaFree(machineNames);
    LeaveCriticalSection(&g_nla.networksLock);
    return updated;
}

/*===========================================================================
  The LUP_DEEP data (XP: UpdateAddrsSlow): the networks data with an
  NLA_CONNECTIVITY blob added to each adapter's network -- ad hoc, managed,
  unmanaged or unknown, and whether the Internet is reachable through it --
  and NLA_ICS for the network an Internet Connection Sharing host
  announces. It takes DNS queries, which is why programs ask for it
  separately and it is worked out only when asked for.
===========================================================================*/

/* NLACheckDNS: does the name resolve through the adapter's own DNS servers?
   XP builds the server list with every server written to the same slot,
   which leaves only the last one usable; every server is passed here. */
static BOOL NlaQueryThroughAdapterDns(const EXS_IP_ADAPTER_INFO *adapter, const CHAR *name, USHORT type)
{
    EXS_IP_PER_ADAPTER_INFO *perAdapter = 0;
    EXS_IP4_ARRAY *servers = 0;
    EXS_DNS_RECORD *records = 0;
    ULONG bytes = 0;
    LONG status = 0x2550;                              /* XP's initial value: not resolved */
    DWORD result = g_api.GetPerAdapterInfo(adapter->Index, 0, &bytes);

    while (result == EXS_ERROR_BUFFER_OVERFLOW) {
        NlaFree(perAdapter);
        perAdapter = (EXS_IP_PER_ADAPTER_INFO *)NlaAllocate(bytes);
        if (perAdapter == 0)
            return FALSE;
        result = g_api.GetPerAdapterInfo(adapter->Index, perAdapter, &bytes);
    }
    if (result == EXS_ERROR_SUCCESS && perAdapter != 0) {
        const EXS_IP_ADDR_STRING *server;
        ULONG count = 0;
        for (server = &perAdapter->DnsServerList; server != 0; server = server->Next)
            if (g_api.inet_addr(server->IpAddress) != 0x0100007Fu)     /* not 127.0.0.1 */
                count++;
        if (count != 0) {
            servers = (EXS_IP4_ARRAY *)NlaAllocate(sizeof(DWORD) + count * sizeof(DWORD));
            if (servers != 0) {
                for (server = &perAdapter->DnsServerList; server != 0; server = server->Next) {
                    ULONG address = g_api.inet_addr(server->IpAddress);
                    if (address != 0x0100007Fu)
                        servers->AddrArray[servers->AddrCount++] = address;
                }
                status = g_api.DnsQuery_A(name, type, EXS_DNS_QUERY_BYPASS_CACHE, servers, &records, 0);
            }
        }
    }
    if (records != 0)
        g_api.DnsRecordListFree(records, EXS_DNS_FREE_RECORD_LIST);
    NlaFree(perAdapter);
    NlaFree(servers);
    return status == 0;
}

/* NLACheckAdhoc: no gateway, an automatic private address (169.254/16) or
   no usable DNS server (0.0.0.0 or 127.0.0.1). */
static BOOL NlaIsAdHoc(const EXS_IP_ADAPTER_INFO *adapter)
{
    const EXS_IP_ADDR_STRING *address;
    EXS_IP_PER_ADAPTER_INFO *perAdapter = 0;
    ULONG bytes = 0;
    BOOL adHoc = FALSE;
    DWORD result;

    if (adapter->GatewayList.IpAddress[0] == 0)
        return TRUE;
    for (address = &adapter->IpAddressList; address != 0; address = address->Next) {
        ULONG value = g_api.inet_addr(address->IpAddress);
        ULONG hostOrder;
        if (value == 0 || value == 0xFFFFFFFFu)
            return FALSE;
        hostOrder = ((value & 0xFFu) << 24) | ((value & 0xFF00u) << 8) | ((value >> 8) & 0xFF00u) | (value >> 24);
        if (hostOrder >= 0xA9FE0000u && hostOrder <= 0xA9FEFFFFu)
            return TRUE;
    }
    result = g_api.GetPerAdapterInfo(adapter->Index, 0, &bytes);
    while (result == EXS_ERROR_BUFFER_OVERFLOW) {
        NlaFree(perAdapter);
        perAdapter = (EXS_IP_PER_ADAPTER_INFO *)NlaAllocate(bytes);
        if (perAdapter == 0)
            return FALSE;
        result = g_api.GetPerAdapterInfo(adapter->Index, perAdapter, &bytes);
    }
    if (result == EXS_ERROR_SUCCESS && perAdapter != 0) {
        const EXS_IP_ADDR_STRING *server;
        for (server = &perAdapter->DnsServerList; server != 0; server = server->Next) {
            ULONG value = g_api.inet_addr(server->IpAddress);
            if (value == 0 || value == 0x0100007Fu) {
                adHoc = TRUE;
                break;
            }
        }
    }
    NlaFree(perAdapter);
    return adHoc;
}

/* NLACheckManaged: WINS configured, or the domain's LDAP service is found
   (_LDAP._TCP.<DNS domain> SRV) through the adapter's DNS servers. */
static BOOL NlaIsManaged(const EXS_IP_ADAPTER_INFO *adapter)
{
    static const CHAR ldapPrefix[] = "_LDAP._TCP.";
    CHAR query[sizeof(ldapPrefix) - 1 + 0xF5 + 1];
    DWORD domainLength = 0xF5;
    const EXS_IP_ADDR_STRING *address;

    for (address = &adapter->IpAddressList; address != 0; address = address->Next) {
        ULONG value = g_api.inet_addr(address->IpAddress);
        if (value == 0 || value == 0xFFFFFFFFu)
            return FALSE;
    }
    if (adapter->HaveWins)
        return TRUE;
    NlaCopyMemory(query, ldapPrefix, sizeof(ldapPrefix) - 1);
    if (!GetComputerNameExA(EXS_COMPUTER_NAME_DNS_DOMAIN, query + sizeof(ldapPrefix) - 1, &domainLength))
        return FALSE;
    query[sizeof(query) - 1] = 0;
    return NlaQueryThroughAdapterDns(adapter, query, EXS_DNS_TYPE_SRV);
}

/* NLAInterfaceType. */
static ULONG NlaConnectivityType(const EXS_IP_ADAPTER_INFO *adapter)
{
    if (NlaIsAdHoc(adapter))
        return EXNLA_NETWORK_AD_HOC;
    return NlaIsManaged(adapter) ? EXNLA_NETWORK_MANAGED : EXNLA_NETWORK_UNKNOWN;
}

/* NLACheckInternet: the Internet is reachable when time.windows.com (or the
   InternetDNSLookup name) resolves; the interface Windows would route to
   that address is the network the Internet is reached through. */
static ULONG NlaCheckInternet(DWORD *bestInterfaceIndex)
{
    CHAR host[0x100 + 1];
    EXS_DNS_RECORD *records = 0;
    EXS_HKEY parametersKey;
    ULONG internet = EXNLA_INTERNET_NO;
    BOOL configured = FALSE;

    if (RegOpenKeyExA(EXS_HKEY_LOCAL_MACHINE, EXNLA_PARAMETERS_KEY, 0, EXS_KEY_QUERY_VALUE, &parametersKey) ==
            EXS_ERROR_SUCCESS) {
        DWORD bytes = 0x100, type = 0;
        LONG result = RegQueryValueExA(parametersKey, EXNLA_INTERNET_LOOKUP_VALUE, 0, &type, (BYTE *)host, &bytes);
        RegCloseKey(parametersKey);
        configured = (result == EXS_ERROR_SUCCESS && type == EXS_REG_SZ);
    }
    if (!configured)
        NlaCopyMemory(host, EXNLA_DEFAULT_INTERNET_HOST, sizeof(EXNLA_DEFAULT_INTERNET_HOST));
    host[0x100] = 0;

    if (g_api.DnsQuery_A(host, EXS_DNS_TYPE_A, EXS_DNS_QUERY_BYPASS_CACHE, 0, &records, 0) == 0 && records != 0) {
        const EXS_DNS_RECORD *record;
        for (record = records; record != 0; record = record->pNext)
            if ((record->Flags & EXS_DNS_SECTION_MASK) == EXS_DNS_SECTION_ANSWER && record->wType == EXS_DNS_TYPE_A)
                break;
        if (record != 0 && g_api.GetBestInterface(record->IpAddress, bestInterfaceIndex) == EXS_ERROR_SUCCESS)
            internet = EXNLA_INTERNET_YES;
        g_api.DnsRecordListFree(records, EXS_DNS_FREE_RECORD_LIST);
    }
    return internet;
}

/*---------------------------------------------------------------------------
  GetICSBlob: ask the Internet Connection Sharing beacon of Windows XP which
  network an ICS host shares. The COM class is XP's; no component of Windows
  2000 registers it, so CoCreateInstance fails there and no network gets an
  NLA_ICS blob -- what XP does when its beacon is not available. The method
  names below describe what XP reads from each call (the interfaces are not
  in any public header).
---------------------------------------------------------------------------*/
static const EXS_GUID kClsidInternetConnectionBeaconService =
    { 0x04DF613Au, 0x5610u, 0x11D4u, { 0x9Eu, 0xC8u, 0x00u, 0xB0u, 0xD0u, 0x22u, 0xDDu, 0x1Fu } };
static const EXS_GUID kIidInternetConnectionDevice =
    { 0x04DF6137u, 0x5610u, 0x11D4u, { 0x9Eu, 0xC8u, 0x00u, 0xB0u, 0xD0u, 0x22u, 0xDDu, 0x1Fu } };
static const EXS_GUID kIidInternetConnectionDeviceSharedConnection =
    { 0x04DF6138u, 0x5610u, 0x11D4u, { 0x9Eu, 0xC8u, 0x00u, 0xB0u, 0xD0u, 0x22u, 0xDDu, 0x1Fu } };

typedef struct _NLA_ICS_DEVICE NLA_ICS_DEVICE;
typedef struct _NLA_ICS_DEVICE_VTABLE {
    LONG  (WINAPI *QueryInterface)(NLA_ICS_DEVICE *self, const EXS_GUID *interfaceId, PVOID *object);
    ULONG (WINAPI *AddRef)(NLA_ICS_DEVICE *self);
    ULONG (WINAPI *Release)(NLA_ICS_DEVICE *self);
    LONG  (WINAPI *CheckSharedConnection)(NLA_ICS_DEVICE *self, ULONG flags);
    LONG  (WINAPI *GetSharedConnectionNames)(NLA_ICS_DEVICE *self, WCHAR **machineName, WCHAR **networkName,
                                             WCHAR **sharedAdapterName, ULONG flags);
} NLA_ICS_DEVICE_VTABLE;
struct _NLA_ICS_DEVICE { const NLA_ICS_DEVICE_VTABLE *Vtable; };

typedef struct _NLA_ICS_CONNECTION NLA_ICS_CONNECTION;
typedef struct _NLA_ICS_CONNECTION_VTABLE {
    LONG  (WINAPI *QueryInterface)(NLA_ICS_CONNECTION *self, const EXS_GUID *interfaceId, PVOID *object);
    ULONG (WINAPI *AddRef)(NLA_ICS_CONNECTION *self);
    ULONG (WINAPI *Release)(NLA_ICS_CONNECTION *self);
    PVOID Unused3;
    PVOID Unused4;
    LONG  (WINAPI *GetState)(NLA_ICS_CONNECTION *self, ULONG *state, ULONG flags);
    PVOID Unused6;
    LONG  (WINAPI *GetSpeed)(NLA_ICS_CONNECTION *self, ULONG *speed, ULONG flags);
    LONG  (WINAPI *GetType)(NLA_ICS_CONNECTION *self, ULONG *type, ULONG flags);
} NLA_ICS_CONNECTION_VTABLE;
struct _NLA_ICS_CONNECTION { const NLA_ICS_CONNECTION_VTABLE *Vtable; };

/* Copy a string into a fixed buffer, cut to fit (XP copies unbounded). */
static void NlaCopyWideString(WCHAR *target, SIZE_T targetCharacters, const WCHAR *source)
{
    SIZE_T index = 0;
    if (source != 0)
        for (; index + 1 < targetCharacters && source[index] != 0; index++)
            target[index] = source[index];
    target[index] = 0;
}

static EXNLA_ICS_BLOB *NlaQueryIcsNetwork(WCHAR **networkName)
{
    NLA_ICS_DEVICE *device = 0;
    EXNLA_ICS_BLOB *blob = 0;

    *networkName = 0;
    if (!NlaResolveOle32() || g_ole32.CoInitializeEx(0, EXS_COINIT_MULTITHREADED) < 0)
        return 0;
    if (g_ole32.CoCreateInstance(&kClsidInternetConnectionBeaconService, 0, EXS_CLSCTX_LOCAL_SERVER,
                                 &kIidInternetConnectionDevice, (PVOID *)&device) >= 0) {
        if (device->Vtable->CheckSharedConnection(device, 1) == 0 &&
            (blob = (EXNLA_ICS_BLOB *)NlaAllocate(sizeof(EXNLA_ICS_BLOB))) != 0) {
            WCHAR *machineName = 0, *sharedAdapterName = 0;
            NLA_ICS_CONNECTION *connection = 0;
            BOOL filled = FALSE;
            if (device->Vtable->GetSharedConnectionNames(device, &machineName, networkName,
                                                         &sharedAdapterName, 1) >= 0) {
                NlaCopyWideString(blob->MachineName, EXNLA_ICS_NAME_LENGTH, machineName);
                NlaCopyWideString(blob->SharedAdapterName, EXNLA_ICS_NAME_LENGTH, sharedAdapterName);
                g_ole32.CoTaskMemFree(machineName);
                g_ole32.CoTaskMemFree(sharedAdapterName);
                if (device->Vtable->QueryInterface(device, &kIidInternetConnectionDeviceSharedConnection,
                                                   (PVOID *)&connection) >= 0) {
                    ULONG state = 8, type = 0;
                    connection->Vtable->GetState(connection, &state, 1);
                    blob->State = state;
                    connection->Vtable->GetSpeed(connection, &blob->Speed, 1);
                    connection->Vtable->GetType(connection, &type, 1);
                    blob->Type = type;
                    connection->Vtable->Release(connection);
                    filled = TRUE;
                }
            }
            if (!filled) {
                if (*networkName != 0) {
                    g_ole32.CoTaskMemFree(*networkName);
                    *networkName = 0;
                }
                NlaFree(blob);
                blob = 0;
            } else {
                blob->Header.Type = EXNLA_BLOB_ICS;
                blob->Header.Size = sizeof(EXNLA_ICS_BLOB);
            }
        }
        device->Vtable->Release(device);
    }
    g_ole32.CoUninitialize();
    if (blob == 0 && *networkName != 0) {
        g_ole32.CoTaskMemFree(*networkName);
        *networkName = 0;
    }
    return blob;
}

/* The name of a record of a networks data section. */
static const WCHAR *NlaRecordName(const EXNLA_NETWORK_RECORD *record)
{
    return (const WCHAR *)((const BYTE *)record + record->NameOffset);
}

static BOOL NlaUpdateLengthyNetworks(void)
{
    BOOL updated = FALSE;
    BYTE *networksCopy = 0;
    ULONG networksCopyBytes = 0;
    EXS_IP_ADAPTER_INFO *adaptersCopy = 0;
    NLA_NAMED_NETWORK *adapterNetworksCopy = 0;
    ULONG adapterCount = 0;
    ULONG networksSerial;
    ULONG lengthyBytes;
    ULONG internet = EXNLA_INTERNET_UNKNOWN;
    DWORD bestInterface = 0;
    const WCHAR *internetNetwork = 0;
    EXNLA_ICS_BLOB *icsBlob = 0;
    WCHAR *icsNetworkName = 0;
    HANDLE section;
    ULONG index;

    EnterCriticalSection(&g_nla.lengthyNetworksLock);

    /* A private copy of the current networks data and of what it was built
       from, so the slow checks below run without holding up the fast data. */
    EnterCriticalSection(&g_nla.networksLock);
    if (g_nla.networks == 0) {
        LeaveCriticalSection(&g_nla.networksLock);
        goto done;
    }
    networksCopyBytes = g_nla.networks->RecordBytes + sizeof(EXNLA_NETWORKS_DATA);
    networksCopy = (BYTE *)NlaAllocate(networksCopyBytes);
    if (networksCopy == 0) {
        LeaveCriticalSection(&g_nla.networksLock);
        goto done;
    }
    NlaCopyMemory(networksCopy, g_nla.networks, networksCopyBytes);
    if (g_nla.adapters != 0) {
        EXS_IP_ADAPTER_INFO *original, *copy;
        adaptersCopy = (EXS_IP_ADAPTER_INFO *)NlaAllocate(g_nla.adaptersBytes);
        if (adaptersCopy == 0) {
            LeaveCriticalSection(&g_nla.networksLock);
            goto done;
        }
        NlaCopyMemory(adaptersCopy, g_nla.adapters, g_nla.adaptersBytes);
        /* The adapter list links its entries by address: point the copy's
           links into the copy. */
        for (original = g_nla.adapters, copy = adaptersCopy; copy->Next != 0; original = original->Next) {
            copy->Next = (EXS_IP_ADAPTER_INFO *)((BYTE *)adaptersCopy +
                                                 ((BYTE *)original->Next - (BYTE *)g_nla.adapters));
            copy = copy->Next;
        }
    }
    if (g_nla.adapterNetworks != 0) {
        adapterNetworksCopy = (NLA_NAMED_NETWORK *)NlaAllocate(g_nla.adapterNetworksBytes);
        if (adapterNetworksCopy == 0) {
            LeaveCriticalSection(&g_nla.networksLock);
            goto done;
        }
        NlaCopyMemory(adapterNetworksCopy, g_nla.adapterNetworks, g_nla.adapterNetworksBytes);
    }
    adapterCount = g_nla.adapterNetworkCount;
    networksSerial = g_nla.networksSerial;
    LeaveCriticalSection(&g_nla.networksLock);

    lengthyBytes = networksCopyBytes;
    if (adaptersCopy != 0 && adapterNetworksCopy != 0) {
        lengthyBytes += adapterCount * sizeof(EXNLA_CONNECTIVITY_BLOB);
        internet = NlaCheckInternet(&bestInterface);
        if (internet == EXNLA_INTERNET_YES) {
            /* Which network is the interface Windows routes the Internet through? */
            const EXNLA_NETWORK_RECORD *record =
                (const EXNLA_NETWORK_RECORD *)(networksCopy + sizeof(EXNLA_NETWORKS_DATA));
            EXS_IP_ADAPTER_INFO *adapter = adaptersCopy;
            ULONG adapterIndex = 0;
            for (index = 0; index < adapterCount; index++) {
                while (!adapterNetworksCopy[adapterIndex].Present) {
                    adapterIndex++;
                    adapter = adapter->Next;
                }
                if (adapter->Index == bestInterface) {
                    internetNetwork = NlaRecordName(record);
                    break;
                }
                adapterIndex++;
                adapter = adapter->Next;
                record = (const EXNLA_NETWORK_RECORD *)((const BYTE *)record + record->RecordBytes);
            }
            if (internetNetwork == 0)
                internet = EXNLA_INTERNET_UNKNOWN;
        }
        icsBlob = NlaQueryIcsNetwork(&icsNetworkName);
        if (icsBlob != 0) {
            const EXNLA_NETWORK_RECORD *record =
                (const EXNLA_NETWORK_RECORD *)(networksCopy + sizeof(EXNLA_NETWORKS_DATA));
            ULONG icsNetworks = 0;
            for (index = 0; index < adapterCount; index++) {
                if (icsNetworkName != 0 && NlaCompareWide(icsNetworkName, NlaRecordName(record)) == 0)
                    icsNetworks++;
                record = (const EXNLA_NETWORK_RECORD *)((const BYTE *)record + record->RecordBytes);
            }
            lengthyBytes += icsNetworks * sizeof(EXNLA_ICS_BLOB);
        }
    }

    section = CreateFileMappingW(EXS_INVALID_HANDLE_VALUE, 0, EXS_PAGE_READWRITE | EXS_SEC_COMMIT, 0,
                                 lengthyBytes, 0);
    if (section != 0) {
        BYTE *view = (BYTE *)MapViewOfFile(section, EXS_FILE_MAP_WRITE, 0, 0, lengthyBytes);
        if (view == 0) {
            CloseHandle(section);
        } else {
            const BYTE *source = networksCopy;
            BYTE *target = view;
            ULONG remaining = networksCopyBytes;
            NlaZeroMemory(view, lengthyBytes);
            ((EXNLA_NETWORKS_DATA *)view)->RecordBytes = lengthyBytes - sizeof(EXNLA_NETWORKS_DATA);
            ((EXNLA_NETWORKS_DATA *)view)->NetworkCount = ((EXNLA_NETWORKS_DATA *)networksCopy)->NetworkCount;
            if (adaptersCopy != 0 && adapterNetworksCopy != 0) {
                EXS_IP_ADAPTER_INFO *adapter = adaptersCopy;
                ULONG adapterIndex = 0;
                ULONG copiedBytes = 0;
                source = networksCopy + sizeof(EXNLA_NETWORKS_DATA);
                target = view + sizeof(EXNLA_NETWORKS_DATA);
                for (index = 0; index < adapterCount; index++) {
                    const EXNLA_NETWORK_RECORD *sourceRecord = (const EXNLA_NETWORK_RECORD *)source;
                    EXNLA_NETWORK_RECORD *targetRecord = (EXNLA_NETWORK_RECORD *)target;
                    EXNLA_BLOB_HEADER *lastBlob;
                    EXNLA_CONNECTIVITY_BLOB *connectivity;
                    const WCHAR *name;
                    BOOL icsNetwork;

                    NlaCopyMemory(target, source, sourceRecord->RecordBytes);
                    copiedBytes += sourceRecord->RecordBytes;

                    /* NLA_CONNECTIVITY after the record's last blob. */
                    lastBlob = (EXNLA_BLOB_HEADER *)(target + targetRecord->BlobOffset);
                    while (lastBlob->NextOffset != 0)
                        lastBlob = (EXNLA_BLOB_HEADER *)((BYTE *)lastBlob + lastBlob->NextOffset);
                    lastBlob->NextOffset = lastBlob->Size;
                    connectivity = (EXNLA_CONNECTIVITY_BLOB *)((BYTE *)lastBlob + lastBlob->Size);
                    targetRecord->BlobBytes += sizeof(EXNLA_CONNECTIVITY_BLOB);
                    targetRecord->RecordBytes += sizeof(EXNLA_CONNECTIVITY_BLOB);
                    connectivity->Header.Size = sizeof(EXNLA_CONNECTIVITY_BLOB);
                    connectivity->Header.Type = EXNLA_BLOB_CONNECTIVITY;

                    while (!adapterNetworksCopy[adapterIndex].Present) {
                        adapter = adapter->Next;
                        adapterIndex++;
                    }
                    name = NlaRecordName(sourceRecord);
                    icsNetwork = (icsBlob != 0 && icsNetworkName != 0 && NlaCompareWide(icsNetworkName, name) == 0);
                    connectivity->ConnectivityType = icsNetwork ? EXNLA_NETWORK_UNMANAGED
                                                                : NlaConnectivityType(adapter);
                    if (internet == EXNLA_INTERNET_NO)
                        connectivity->Internet = EXNLA_INTERNET_NO;
                    else if (internet == EXNLA_INTERNET_YES && NlaCompareWide(internetNetwork, name) == 0)
                        connectivity->Internet = EXNLA_INTERNET_YES;

                    if (icsNetwork) {
                        EXNLA_ICS_BLOB *ics;
                        connectivity->Header.NextOffset = connectivity->Header.Size;
                        ics = (EXNLA_ICS_BLOB *)((BYTE *)connectivity + connectivity->Header.Size);
                        targetRecord->BlobBytes += sizeof(EXNLA_ICS_BLOB);
                        targetRecord->RecordBytes += sizeof(EXNLA_ICS_BLOB);
                        NlaCopyMemory(ics, icsBlob, sizeof(EXNLA_ICS_BLOB));
                        ics->Header.Type = EXNLA_BLOB_ICS;
                        ics->Header.Size = sizeof(EXNLA_ICS_BLOB);
                        ics->Header.NextOffset = 0;
                    }
                    adapter = adapter->Next;
                    adapterIndex++;
                    target += targetRecord->RecordBytes;
                    source += sourceRecord->RecordBytes;
                }
                remaining = networksCopyBytes - sizeof(EXNLA_NETWORKS_DATA) - copiedBytes;
            }
            /* The records that are not adapters' (HKLM names) as they are. */
            NlaCopyMemory(target, source, remaining);

            if (g_nla.lengthyNetworks != 0) {
                UnmapViewOfFile(g_nla.lengthyNetworks);
                CloseHandle(g_nla.lengthySection);
            }
            g_nla.lengthySerial = networksSerial;
            g_nla.lengthySection = section;
            g_nla.lengthyNetworks = (EXNLA_NETWORKS_DATA *)view;
            updated = TRUE;
        }
    }
    if (icsBlob != 0) {
        if (icsNetworkName != 0)
            g_ole32.CoTaskMemFree(icsNetworkName);
        NlaFree(icsBlob);
    }

done:
    NlaFree(networksCopy);
    NlaFree(adaptersCopy);
    NlaFree(adapterNetworksCopy);
    LeaveCriticalSection(&g_nla.lengthyNetworksLock);
    return updated;
}

/*===========================================================================
  Change notifications.
===========================================================================*/

/* A notification posted as a window message reaches the interactive desktop
   only from it: the service switches to WinSta0\Default for the post and
   back, as XP does. */
static void NlaPostToClientWindow(const NLA_REGISTRATION *registration, DWORD error)
{
    PVOID savedStation, savedDesktop, station, desktop;

    if (!NlaResolveUser32())
        return;
    EnterCriticalSection(&g_nla.desktopLock);
    savedStation = g_user32.GetProcessWindowStation();
    savedDesktop = g_user32.GetThreadDesktop(GetCurrentThreadId());
    station = g_user32.OpenWindowStationA("WinSta0", FALSE, EXS_MAXIMUM_ALLOWED);
    if (station != 0) {
        if (g_user32.SetProcessWindowStation(station)) {
            desktop = g_user32.OpenDesktopA("Default", 0, FALSE, EXS_MAXIMUM_ALLOWED);
            if (desktop != 0) {
                if (g_user32.SetThreadDesktop(desktop))
                    g_user32.PostMessageA((PVOID)(ULONG_PTR)registration->Window, registration->WindowMessage,
                                          registration->WindowParameter, (LONG_PTR)error);
                g_user32.SetThreadDesktop(savedDesktop);
                g_user32.CloseDesktop(desktop);
            }
            g_user32.SetProcessWindowStation(savedStation);
        }
        g_user32.CloseWindowStation(station);
    }
    LeaveCriticalSection(&g_nla.desktopLock);
}

/* Close what a registration holds (a registration that was never completed
   because its program went away, or after it was completed). */
static void NlaReleaseRegistration(NLA_REGISTRATION *registration)
{
    if (registration->Event != 0)
        CloseHandle(registration->Event);
    if (registration->Thread != 0)
        CloseHandle(registration->Thread);
    if (registration->Port != 0)
        CloseHandle(registration->Port);
    if (registration->UserKey != 0)
        RegCloseKey(registration->UserKey);
    registration->Event = 0;
    registration->Thread = 0;
    registration->Port = 0;
    registration->UserKey = 0;
}

/* LpcCompleteChangeNotification: deliver one notification the way the
   program asked for it. The WSAOVERLAPPED's Internal field gets the status;
   a window message and an APC get it as a Win32 error. */
static void NlaCompleteNotification(NLA_REGISTRATION *registration, NTSTATUS status)
{
    HANDLE client = registration->Connection->ClientProcess;
    DWORD error;

    if (status == EXS_STATUS_DEVICE_NOT_READY)
        error = EXS_WSASYSNOTREADY;
    else if (status == EXS_STATUS_CANCELLED)
        error = EXS_ERROR_OPERATION_ABORTED;
    else
        error = (status != EXS_STATUS_SUCCESS) ? EXS_WSASYSCALLFAILURE : 0;

    switch (registration->CompletionType) {
    case EXNLA_NOTIFY_HWND:
        NlaPostToClientWindow(registration, error);
        break;
    case EXNLA_NOTIFY_EVENT:
        WriteProcessMemory(client, (PVOID)(ULONG_PTR)registration->ClientOverlapped, &status, sizeof(status), 0);
        SetEvent(registration->Event);
        break;
    case EXNLA_NOTIFY_PORT:
        WriteProcessMemory(client, (PVOID)(ULONG_PTR)registration->ClientOverlapped, &status, sizeof(status), 0);
        if (registration->Event != 0)
            SetEvent(registration->Event);
        g_api.NtSetIoCompletion(registration->Port, registration->PortKey,
                                (PVOID)(ULONG_PTR)registration->ClientOverlapped, status, 0);
        break;
    case EXNLA_NOTIFY_APC:
        WriteProcessMemory(client, (PVOID)(ULONG_PTR)registration->ClientOverlapped, &status, sizeof(status), 0);
        g_api.NtQueueApcThread(registration->Thread, (PVOID)(ULONG_PTR)registration->ApcDispatcher,
                               (PVOID)(ULONG_PTR)registration->ApcRoutine,
                               (PVOID)(ULONG_PTR)registration->ClientOverlapped, (PVOID)(ULONG_PTR)error);
        break;
    default:
        break;
    }
    NlaReleaseRegistration(registration);
}

/* LpcNotifyAddrChange: the networks changed -- complete every registered
   notification (or, when the service stops, report it not ready). */
static void NlaCompleteAllNotifications(NTSTATUS status)
{
    EXS_LIST_ENTRY *link;
    EnterCriticalSection(&g_nla.registrationsLock);
    link = g_nla.registrations.Flink;
    while (link != &g_nla.registrations) {
        NLA_REGISTRATION *registration = (NLA_REGISTRATION *)link;
        link = link->Flink;
        NlaCompleteNotification(registration, status);
        NlaFree(registration);
    }
    NlaInitializeList(&g_nla.registrations);
    ResetEvent(g_nla.userNamesChangedEvent);
    LeaveCriticalSection(&g_nla.registrationsLock);
}

/* LpcNotifyUserAddrChange: some program's HKCU friendly names changed --
   complete the notifications whose key was written since the program read
   it. */
static void NlaCompleteUserNotifications(void)
{
    EXS_LIST_ENTRY *link;
    EnterCriticalSection(&g_nla.registrationsLock);
    link = g_nla.registrations.Flink;
    while (link != &g_nla.registrations) {
        NLA_REGISTRATION *registration = (NLA_REGISTRATION *)link;
        FILETIME written;
        link = link->Flink;
        if (registration->UserKey == 0)
            continue;
        written.dwLowDateTime = 0;
        written.dwHighDateTime = 0;
        if (RegQueryInfoKeyA(registration->UserKey, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &written) == EXS_ERROR_SUCCESS &&
            (registration->UserKeyWriteTimeLow != written.dwLowDateTime ||
             registration->UserKeyWriteTimeHigh != written.dwHighDateTime)) {
            NlaCompleteNotification(registration, EXS_STATUS_SUCCESS);
            NlaRemoveEntry(&registration->Links);
            NlaFree(registration);
        }
    }
    ResetEvent(g_nla.userNamesChangedEvent);
    LeaveCriticalSection(&g_nla.registrationsLock);
}

/* LpcRepairErrorConditions: re-arm the HKLM watch if arming it failed, and
   build the networks data again if the last update failed. */
static BOOL NlaRepairErrorConditions(void)
{
    BOOL repaired = TRUE;
    EnterCriticalSection(&g_nla.repairLock);
    if (g_nla.machineNamesWatchFailed) {
        if (RegNotifyChangeKeyValue(g_nla.machineNamesKey, TRUE,
                                    EXS_REG_NOTIFY_CHANGE_NAME | EXS_REG_NOTIFY_CHANGE_LAST_SET,
                                    g_nla.machineNamesChangedEvent, TRUE) != EXS_ERROR_SUCCESS) {
            repaired = FALSE;
        } else {
            g_nla.machineNamesWatchFailed = FALSE;
            g_nla.networksUpdateFailed = TRUE;        /* names may have changed unwatched */
        }
    }
    if (g_nla.networksUpdateFailed) {
        if (NlaUpdateNetworks())
            g_nla.networksUpdateFailed = FALSE;
        else
            repaired = FALSE;
    }
    LeaveCriticalSection(&g_nla.repairLock);
    return repaired;
}

/* The networks may have changed: update and tell every lookup (XP's handling
   of the address-change datagram, of an HKLM friendly-name change and,
   on Windows 2000, of the IP driver's address-change notification). */
static void NlaNetworksMayHaveChanged(void)
{
    EnterCriticalSection(&g_nla.repairLock);
    if (!NlaUpdateNetworks())
        g_nla.networksUpdateFailed = TRUE;
    LeaveCriticalSection(&g_nla.repairLock);
    NlaCompleteAllNotifications(EXS_STATUS_SUCCESS);
}

/*===========================================================================
  Connections.
===========================================================================*/

/* LpcFreeConnection: a program closed its connection or ended. Its pending
   notifications go with it (nobody is left to deliver them to). Called with
   registrationsLock held. */
static void NlaFreeConnection(NLA_CONNECTION *connection)
{
    EXS_LIST_ENTRY *link;
    if (connection == 0)
        return;
    NlaRemoveEntry(&connection->Links);
    link = g_nla.registrations.Flink;
    while (link != &g_nla.registrations) {
        NLA_REGISTRATION *registration = (NLA_REGISTRATION *)link;
        link = link->Flink;
        if (registration->Connection != connection)
            continue;
        NlaReleaseRegistration(registration);
        NlaRemoveEntry(&registration->Links);
        NlaFree(registration);
    }
    if (connection->ClientProcess != 0)
        CloseHandle(connection->ClientProcess);
    CloseHandle(connection->CommunicationPort);
    NlaFree(connection);
}

/* Refuse a connection request. */
static void NlaRejectConnection(EXNLA_PORT_MESSAGE_HEADER *request)
{
    HANDLE unused = 0;
    g_api.NtAcceptConnectPort(&unused, 0, request, FALSE, 0, 0);
}

/* The port a request is answered through. XP replies through the port it
   received the request on -- \NLAPublicPort or \NLAPrivatePort, both made
   by NtCreateWaitablePort. Windows 2000's NtReplyPort takes only an ordinary
   port and answers a waitable one with STATUS_OBJECT_TYPE_MISMATCH, so the
   program would wait for its answer for ever (test/lpcwaitprobe.c); the
   connection's own communication port -- the server's end of that very
   connection, an ordinary port -- carries the same reply on every Windows
   version. */
static HANDLE NlaReplyPort(NLA_CONNECTION *connection, HANDLE receivedOn)
{
    return (connection != 0 && connection->CommunicationPort != 0) ? connection->CommunicationPort : receivedOn;
}

/* Reply to a request of the public port and let the message go. */
static void NlaReply(NLA_WORK_ITEM *item)
{
    item->Message.Header.DataLength = EXNLA_MESSAGE_DATA_LENGTH;
    item->Message.Header.TotalLength = EXNLA_MAX_MESSAGE_LENGTH;
    g_api.NtReplyPort(NlaReplyPort(item->Connection, g_nla.publicPort), &item->Message.Header);
    NlaFree(item);
}

/* Reply with a status and no handle. */
static void NlaReplyStatus(NLA_WORK_ITEM *item, NTSTATUS status)
{
    item->Message.ReturnedHandle = 0;
    item->Message.Status = status;
    NlaReply(item);
}

/* LpcHandleTaskAllocationFailure: the message could not be queued (or not
   even taken off the port into memory of its own): answer it from the
   stack -- refuse a connection, drop a closed one, fail a request with
   STATUS_NO_MEMORY. */
static void NlaHandleReceiveFailure(HANDLE port, NLA_WORK_ITEM *item)
{
    EXNLA_MESSAGE message;
    NLA_CONNECTION *connection = 0;

    NlaZeroMemory(&message, sizeof(message));
    message.Header.DataLength = EXNLA_MESSAGE_DATA_LENGTH;
    message.Header.TotalLength = EXNLA_MAX_MESSAGE_LENGTH;
    if (item == 0) {
        LARGE_INTEGER noWait;
        noWait.QuadPart = 0;
        if (g_api.NtReplyWaitReceivePortEx(port, (PVOID *)&connection, 0, &message.Header, &noWait) !=
                EXS_STATUS_SUCCESS)
            return;
    } else {
        message = item->Message;
        connection = item->Connection;
    }
    switch (message.Header.Type) {
    case EXNLA_LPC_CONNECTION_REQUEST:
        NlaRejectConnection(&message.Header);
        break;
    case EXNLA_LPC_PORT_CLOSED:
    case EXNLA_LPC_CLIENT_DIED:
        EnterCriticalSection(&g_nla.registrationsLock);
        NlaFreeConnection(connection);
        LeaveCriticalSection(&g_nla.registrationsLock);
        break;
    case EXNLA_LPC_REQUEST:
        if (message.Header.TotalLength == EXNLA_MAX_MESSAGE_LENGTH &&
            message.Header.DataLength == EXNLA_MESSAGE_DATA_LENGTH)
            message.Status = EXS_STATUS_NO_MEMORY;
        g_api.NtReplyPort(NlaReplyPort(connection, port), &message.Header);
        break;
    default:
        break;
    }
}

/*===========================================================================
  The public port.
===========================================================================*/

/* LpcHandlePublicConnectionRequest: accept a program that speaks version 0
   or 1.0 of the protocol; hand it the networks header section with the
   acceptance. The program's process is opened for what notifications need
   (duplicating its handles, writing its WSAOVERLAPPED). */
static void NlaAcceptPublicConnection(NLA_WORK_ITEM *item)
{
    EXNLA_CONNECT_INFORMATION *information = (EXNLA_CONNECT_INFORMATION *)&item->Message.Signature;
    USHORT majorVersion = information->MajorVersion;
    USHORT minorVersion = information->MinorVersion;
    BOOL supported = (majorVersion == 0) ||
                     (majorVersion == EXNLA_PROTOCOL_MAJOR_VERSION && minorVersion == EXNLA_PROTOCOL_MINOR_VERSION);
    NTSTATUS status = EXS_STATUS_INVALID_DEVICE_REQUEST;
    NLA_CONNECTION *connection = 0;
    HANDLE client = 0;

    information->HeaderSectionHandle = 0;
    information->Status = 0;
    if (supported) {
        client = OpenProcess(EXS_PROCESS_DUP_HANDLE | EXS_PROCESS_VM_OPERATION | EXS_PROCESS_VM_WRITE, FALSE,
                             item->Message.Header.ClientProcessId);
        if (client == 0) {
            status = EXS_STATUS_ACCESS_DENIED;
        } else if ((connection = (NLA_CONNECTION *)NlaAllocate(sizeof(NLA_CONNECTION))) == 0) {
            status = EXS_STATUS_NO_MEMORY;
        } else if (g_nla.headerSection == 0) {
            status = EXS_STATUS_DEVICE_NOT_READY;
        } else {
            HANDLE headerInClient = 0;
            status = g_api.NtDuplicateObject(GetCurrentProcess(), g_nla.headerSection, client, &headerInClient,
                                             EXS_SECTION_MAP_READ, 0, 0);
            if (EXS_NT_SUCCESS(status)) {
                information->HeaderSectionHandle = (ULONG)(ULONG_PTR)headerInClient;
                connection->ClientProcess = client;
                status = g_api.NtAcceptConnectPort(&connection->CommunicationPort, connection,
                                                   &item->Message.Header, TRUE, 0, 0);
                if (EXS_NT_SUCCESS(status)) {
                    EnterCriticalSection(&g_nla.registrationsLock);
                    NlaInsertHead(&g_nla.connections, &connection->Links);
                    LeaveCriticalSection(&g_nla.registrationsLock);
                    g_api.NtCompleteConnectPort(connection->CommunicationPort);
                    return;
                }
                CloseHandle(client);
                NlaFree(connection);
                return;
            }
        }
    }
    information->Status = status;
    if (client != 0)
        CloseHandle(client);
    NlaFree(connection);
    NlaRejectConnection(&item->Message.Header);
}

/* Duplicate a handle of the program's into this process. */
static NTSTATUS NlaDuplicateFromClient(NLA_CONNECTION *connection, ULONG clientHandle, ULONG access,
                                       HANDLE *ourHandle)
{
    return g_api.NtDuplicateObject(connection->ClientProcess, (HANDLE)(ULONG_PTR)clientHandle,
                                   GetCurrentProcess(), ourHandle, access, 0, 0);
}

/* Requests EXNLA_REQUEST_NOTIFY_CHANGE and _NOTIFY_LENGTHY_CHANGE: register
   the lookup's notification, or complete it at once if the networks (or its
   HKCU friendly names) changed since the lookup read them. */
static NTSTATUS NlaRegisterNotification(NLA_WORK_ITEM *item)
{
    const EXNLA_MESSAGE *request = &item->Message;
    NLA_CONNECTION *connection = item->Connection;
    NLA_REGISTRATION *registration;
    EXS_LIST_ENTRY *link;
    NTSTATUS status = EXS_STATUS_SUCCESS;
    BOOL lengthy;
    ULONG currentSerial;

    if (request->CompletionType == EXNLA_NOTIFY_IMMEDIATELY || connection == 0)
        return EXS_STATUS_INVALID_DEVICE_REQUEST;

    EnterCriticalSection(&g_nla.registrationsLock);
    for (link = g_nla.registrations.Flink; link != &g_nla.registrations; link = link->Flink) {
        NLA_REGISTRATION *existing = (NLA_REGISTRATION *)link;
        if (existing->QueryIdentifier == request->QueryIdentifier && existing->Connection == connection) {
            LeaveCriticalSection(&g_nla.registrationsLock);
            return EXS_STATUS_ADDRESS_ALREADY_EXISTS;   /* the lookup already waits */
        }
    }
    registration = (NLA_REGISTRATION *)NlaAllocate(sizeof(NLA_REGISTRATION));
    if (registration == 0) {
        LeaveCriticalSection(&g_nla.registrationsLock);
        return EXS_STATUS_NO_MEMORY;
    }
    registration->Connection = connection;
    registration->SerialNumber = request->SerialNumber;
    registration->CompletionType = request->CompletionType;
    registration->ClientOverlapped = request->ClientOverlapped;
    registration->UserKeyWriteTimeLow = request->UserKeyWriteTimeLow;
    registration->UserKeyWriteTimeHigh = request->UserKeyWriteTimeHigh;
    registration->QueryIdentifier = request->QueryIdentifier;

    switch (request->CompletionType) {
    case EXNLA_NOTIFY_HWND:
        registration->Window = request->CompletionHandle;
        registration->WindowMessage = request->CompletionArgument1;
        registration->WindowParameter = request->CompletionArgument2;
        break;
    case EXNLA_NOTIFY_EVENT:
        status = NlaDuplicateFromClient(connection, request->CompletionHandle, EXS_GENERIC_WRITE,
                                        &registration->Event);
        if (EXS_NT_SUCCESS(status))
            status = g_api.NtResetEvent(registration->Event, 0);
        break;
    case EXNLA_NOTIFY_PORT:
        registration->PortKey = request->CompletionArgument1;
        status = NlaDuplicateFromClient(connection, request->CompletionArgument2, EXS_GENERIC_WRITE,
                                        &registration->Port);
        if (EXS_NT_SUCCESS(status) && request->CompletionHandle != 0 && request->CompletionHandle != 0xFFFFFFFFu) {
            status = NlaDuplicateFromClient(connection, request->CompletionHandle, EXS_GENERIC_WRITE,
                                            &registration->Event);
            if (EXS_NT_SUCCESS(status))
                status = g_api.NtResetEvent(registration->Event, 0);
        }
        break;
    case EXNLA_NOTIFY_APC:
        registration->ApcRoutine = request->CompletionArgument1;
        registration->ApcDispatcher = request->CompletionArgument2;
        status = NlaDuplicateFromClient(connection, request->CompletionHandle, EXS_GENERIC_WRITE,
                                        &registration->Thread);
        break;
    default:
        status = EXS_STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    if (EXS_NT_SUCCESS(status) && request->UserKeyHandle != 0)
        status = NlaDuplicateFromClient(connection, request->UserKeyHandle, EXS_KEY_READ,
                                        (HANDLE *)&registration->UserKey);
    if (!EXS_NT_SUCCESS(status)) {
        NlaReleaseRegistration(registration);
        LeaveCriticalSection(&g_nla.registrationsLock);
        NlaFree(registration);
        return status;
    }

    lengthy = (request->Request == EXNLA_REQUEST_NOTIFY_LENGTHY_CHANGE);
    currentSerial = lengthy ? g_nla.lengthySerial : g_nla.networksSerial;
    if (request->SerialNumber != currentSerial) {
        /* The lookup's data is already old: complete now. */
        LeaveCriticalSection(&g_nla.registrationsLock);
        NlaCompleteNotification(registration, EXS_STATUS_SUCCESS);
        NlaFree(registration);
        return EXS_STATUS_SUCCESS;
    }
    if (registration->UserKey != 0) {
        FILETIME written;
        if (RegNotifyChangeKeyValue(registration->UserKey, TRUE,
                                    EXS_REG_NOTIFY_CHANGE_NAME | EXS_REG_NOTIFY_CHANGE_LAST_SET,
                                    g_nla.userNamesChangedEvent, TRUE) != EXS_ERROR_SUCCESS) {
            /* XP answers with the request unchanged, which the program reads
               as a failure (WSAEINVAL); the same answer, without leaking the
               duplicated handles. */
            NlaReleaseRegistration(registration);
            LeaveCriticalSection(&g_nla.registrationsLock);
            NlaFree(registration);
            return EXS_STATUS_UNSUCCESSFUL;
        }
        written.dwLowDateTime = 0;
        written.dwHighDateTime = 0;
        if (RegQueryInfoKeyA(registration->UserKey, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &written) == EXS_ERROR_SUCCESS &&
            registration->UserKeyWriteTimeLow != written.dwLowDateTime) {
            /* The program's friendly names changed since it read them. */
            NlaCompleteNotification(registration, EXS_STATUS_SUCCESS);
            LeaveCriticalSection(&g_nla.registrationsLock);
            NlaFree(registration);
            return EXS_STATUS_SUCCESS;
        }
    }
    registration->Lengthy = lengthy;
    NlaInsertHead(&g_nla.registrations, &registration->Links);
    LeaveCriticalSection(&g_nla.registrationsLock);
    return EXS_STATUS_PENDING;
}

/* Request EXNLA_REQUEST_CANCEL_NOTIFY: the lookup ended -- complete its
   notification as cancelled. */
static void NlaCancelNotification(NLA_WORK_ITEM *item)
{
    EXS_LIST_ENTRY *link;
    EnterCriticalSection(&g_nla.registrationsLock);
    for (link = g_nla.registrations.Flink; link != &g_nla.registrations; link = link->Flink) {
        NLA_REGISTRATION *registration = (NLA_REGISTRATION *)link;
        if (registration->QueryIdentifier == item->Message.QueryIdentifier &&
            registration->Connection == item->Connection) {
            NlaCompleteNotification(registration, EXS_STATUS_CANCELLED);
            NlaRemoveEntry(&registration->Links);
            NlaFree(registration);
            break;
        }
    }
    LeaveCriticalSection(&g_nla.registrationsLock);
}

/* LpcHandleSlowDataMappingHandleRequest (a long-running work item): bring
   the LUP_DEEP data up to date when it is older than the networks data or
   the lookup asks for it anew, and hand the program its section. */
static DWORD WINAPI NlaHandleLengthySectionRequest(PVOID context)
{
    NLA_WORK_ITEM *item = (NLA_WORK_ITEM *)context;
    NTSTATUS status = EXS_STATUS_DEVICE_NOT_READY;
    HANDLE sectionInClient = 0;

    EnterCriticalSection(&g_nla.lengthyNetworksLock);
    if (item->Message.Request != EXNLA_REQUEST_LENGTHY_NETWORKS_REFRESH &&
        g_nla.lengthySerial == g_nla.networksSerial) {
        status = EXS_STATUS_SUCCESS;
    } else if (NlaRepairErrorConditions() && NlaUpdateLengthyNetworks()) {
        status = EXS_STATUS_SUCCESS;
    }
    if (EXS_NT_SUCCESS(status)) {
        if (g_nla.lengthySection == 0)                 /* (XP keeps the lock held here) */
            status = EXS_STATUS_DEVICE_NOT_READY;
        else
            status = g_api.NtDuplicateObject(GetCurrentProcess(), g_nla.lengthySection,
                                             item->Connection->ClientProcess, &sectionInClient,
                                             EXS_SECTION_MAP_READ, 0, 0);
    }
    LeaveCriticalSection(&g_nla.lengthyNetworksLock);

    if (EXS_NT_SUCCESS(status)) {
        item->Message.ReturnedHandle = (ULONG)(ULONG_PTR)sectionInClient;
        item->Message.Status = EXS_STATUS_SUCCESS;
        NlaReply(item);
    } else {
        NlaReplyStatus(item, status);
    }
    NlaCompleteWorkItem();
    return 0;
}

/* LpcHandlePublicRequest. */
static void NlaHandlePublicRequest(NLA_WORK_ITEM *item)
{
    NTSTATUS status;

    switch (item->Message.Request) {
    case EXNLA_REQUEST_NETWORKS_SECTION: {
        HANDLE sectionInClient = 0;
        if (!NlaRepairErrorConditions() || g_nla.networksSection == 0 || item->Connection == 0) {
            NlaReplyStatus(item, EXS_STATUS_DEVICE_NOT_READY);
            return;
        }
        EnterCriticalSection(&g_nla.networksLock);
        status = (g_nla.networksSection == 0)
                     ? EXS_STATUS_DEVICE_NOT_READY
                     : g_api.NtDuplicateObject(GetCurrentProcess(), g_nla.networksSection,
                                               item->Connection->ClientProcess, &sectionInClient,
                                               EXS_SECTION_MAP_READ, 0, 0);
        LeaveCriticalSection(&g_nla.networksLock);
        if (EXS_NT_SUCCESS(status)) {
            item->Message.ReturnedHandle = (ULONG)(ULONG_PTR)sectionInClient;
            item->Message.Status = EXS_STATUS_SUCCESS;
            NlaReply(item);
        } else {
            NlaReplyStatus(item, status);
        }
        return;
    }
    case EXNLA_REQUEST_LENGTHY_NETWORKS_SECTION:
    case EXNLA_REQUEST_LENGTHY_NETWORKS_REFRESH:
        /* DNS queries can take seconds: a long function of its own, which
           replies itself. */
        if (!g_nla.stopping && item->Connection != 0 &&
            NlaQueueWork(NlaHandleLengthySectionRequest, item, EXS_WT_EXECUTELONGFUNCTION))
            return;
        NlaReplyStatus(item, EXS_STATUS_DEVICE_NOT_READY);
        return;
    case EXNLA_REQUEST_NOTIFY_CHANGE:
    case EXNLA_REQUEST_NOTIFY_LENGTHY_CHANGE:
        status = NlaRegisterNotification(item);
        NlaReplyStatus(item, status);
        return;
    case EXNLA_REQUEST_CANCEL_NOTIFY:
        NlaCancelNotification(item);
        NlaReplyStatus(item, EXS_STATUS_SUCCESS);
        return;
    default:
        NlaReplyStatus(item, EXS_STATUS_INVALID_DEVICE_REQUEST);
        return;
    }
}

/* LpcHandlePublicMessage (on the pool's persistent thread, see THREADS). */
static DWORD WINAPI NlaHandlePublicMessage(PVOID context)
{
    NLA_WORK_ITEM *item = (NLA_WORK_ITEM *)context;
    BOOL wellFormed = item->Message.Header.DataLength >= EXNLA_MESSAGE_DATA_LENGTH &&
                      item->Message.Signature == EXNLA_MESSAGE_SIGNATURE;

    switch (item->Message.Header.Type) {
    case EXNLA_LPC_REQUEST:
        if (wellFormed)
            NlaHandlePublicRequest(item);              /* replies and frees */
        else
            NlaReplyStatus(item, EXS_STATUS_INVALID_DEVICE_REQUEST);
        break;
    case EXNLA_LPC_PORT_CLOSED:
    case EXNLA_LPC_CLIENT_DIED:
        EnterCriticalSection(&g_nla.registrationsLock);
        NlaFreeConnection(item->Connection);
        LeaveCriticalSection(&g_nla.registrationsLock);
        NlaFree(item);
        break;
    case EXNLA_LPC_CONNECTION_REQUEST:
        if (wellFormed)
            NlaAcceptPublicConnection(item);
        else
            NlaRejectConnection(&item->Message.Header);
        NlaFree(item);
        break;
    default:
        NlaReplyStatus(item, EXS_STATUS_INVALID_DEVICE_REQUEST);
        break;
    }
    NlaCompleteWorkItem();
    return 0;
}

/* LpcHandlePublicPort (in the wait thread): take one message off the port. */
static void NlaReceivePublicMessage(void)
{
    NLA_WORK_ITEM *item = (NLA_WORK_ITEM *)NlaAllocate(sizeof(NLA_WORK_ITEM));
    LARGE_INTEGER noWait;

    if (item == 0) {
        NlaHandleReceiveFailure(g_nla.publicPort, 0);
        return;
    }
    noWait.QuadPart = 0;
    if (g_api.NtReplyWaitReceivePortEx(g_nla.publicPort, (PVOID *)&item->Connection, 0, &item->Message.Header,
                                       &noWait) != EXS_STATUS_SUCCESS) {
        NlaFree(item);
        return;
    }
    if (!NlaQueueWork(NlaHandlePublicMessage, item, EXS_WT_EXECUTEINPERSISTENTTHREAD)) {
        NlaHandleReceiveFailure(g_nla.publicPort, item);
        NlaFree(item);
    }
}

/*===========================================================================
  The private port: system components tell the service about address
  changes and 802.1X locations.
===========================================================================*/

/* LpcHandlePrivateConnectionRequest. XP reads the offered version after
   clearing it, so every version is accepted; so here. The client shares a
   section (its view) through which it passes 802.1X data. */
static void NlaAcceptPrivateConnection(NLA_WORK_ITEM *item)
{
    NLA_CONNECTION *connection;
    item->Message.ReturnedHandle = 0;
    item->Message.Status = 0;
    connection = (NLA_CONNECTION *)NlaAllocate(sizeof(NLA_CONNECTION));
    if (connection == 0) {
        item->Message.Status = EXS_STATUS_NO_MEMORY;
        NlaRejectConnection(&item->Message.Header);
        return;
    }
    connection->ClientView.Length = sizeof(EXS_REMOTE_PORT_VIEW);
    if (!EXS_NT_SUCCESS(g_api.NtAcceptConnectPort(&connection->CommunicationPort, connection,
                                                  &item->Message.Header, TRUE, 0, &connection->ClientView))) {
        NlaFree(connection);
        return;
    }
    EnterCriticalSection(&g_nla.registrationsLock);
    NlaInsertHead(&g_nla.connections, &connection->Links);
    LeaveCriticalSection(&g_nla.registrationsLock);
    g_api.NtCompleteConnectPort(connection->CommunicationPort);
}

/* LpcHandlePrivateRequest: record or forget an adapter's 802.1X location;
   when the networks data changes because of it, tell every lookup. */
static void NlaHandlePrivateRequest(NLA_WORK_ITEM *item)
{
    NLA_8021X_ENTRY *received = item->PrivateData;
    EXS_LIST_ENTRY *link;

    if (received == 0)
        return;
    if (item->Message.Request == EXNLA_REQUEST_SET_8021X_LOCATION) {
        NLA_8021X_ENTRY *known = 0;
        BOOL changed = FALSE, updated, inUse;
        CHAR adapterName[EXNLA_ADAPTER_NAME_LENGTH];
        NlaCopyMemory(adapterName, received->Location.AdapterName, sizeof(adapterName));
        EnterCriticalSection(&g_nla.registrationsLock);
        for (link = g_nla.locations8021x.Flink; link != &g_nla.locations8021x; link = link->Flink) {
            NLA_8021X_ENTRY *location = (NLA_8021X_ENTRY *)link;
            if (NlaCompareAnsiCount(location->Location.AdapterName, received->Location.AdapterName,
                                    EXNLA_ADAPTER_NAME_LENGTH) == 0) {
                known = location;
                break;
            }
        }
        if (known != 0) {
            if (NlaCompareWideCount(known->Location.Information, received->Location.Information,
                                    EXNLA_8021X_INFORMATION_LENGTH) != 0) {
                NlaCopyMemory(known->Location.Information, received->Location.Information,
                              sizeof(known->Location.Information));
                changed = TRUE;
            }
        } else {
            NlaInsertHead(&g_nla.locations8021x, &received->Links);
            known = received;
            item->PrivateData = 0;                     /* the list owns it now */
        }
        LeaveCriticalSection(&g_nla.registrationsLock);
        if (known == received || changed) {
            EnterCriticalSection(&g_nla.repairLock);
            updated = NlaUpdateNetworks();
            if (!updated)
                g_nla.networksUpdateFailed = TRUE;
            LeaveCriticalSection(&g_nla.repairLock);
            /* Is the location part of the networks now? Looked up again by
               name: another request may have removed the entry meanwhile. */
            inUse = FALSE;
            EnterCriticalSection(&g_nla.registrationsLock);
            for (link = g_nla.locations8021x.Flink; link != &g_nla.locations8021x; link = link->Flink) {
                NLA_8021X_ENTRY *location = (NLA_8021X_ENTRY *)link;
                if (NlaCompareAnsiCount(location->Location.AdapterName, adapterName,
                                        EXNLA_ADAPTER_NAME_LENGTH) == 0) {
                    inUse = location->InUse;
                    break;
                }
            }
            LeaveCriticalSection(&g_nla.registrationsLock);
            if (!updated || inUse)
                NlaCompleteAllNotifications(EXS_STATUS_SUCCESS);
        }
    } else if (item->Message.Request == EXNLA_REQUEST_DELETE_8021X_LOCATION) {
        BOOL wasInUse = FALSE;
        EnterCriticalSection(&g_nla.registrationsLock);
        link = g_nla.locations8021x.Flink;
        while (link != &g_nla.locations8021x) {
            NLA_8021X_ENTRY *location = (NLA_8021X_ENTRY *)link;
            link = link->Flink;
            if (NlaCompareAnsiCount(location->Location.AdapterName, received->Location.AdapterName,
                                    EXNLA_ADAPTER_NAME_LENGTH) == 0) {
                NlaRemoveEntry(&location->Links);
                if (location->InUse)
                    wasInUse = TRUE;
                NlaFree(location);
            }
        }
        LeaveCriticalSection(&g_nla.registrationsLock);
        if (wasInUse)
            NlaNetworksMayHaveChanged();
    }
    NlaFree(item->PrivateData);
    item->PrivateData = 0;
}

/* LpcHandlePrivateDatagram: Windows XP's DHCP client changed an address. */
static void NlaHandlePrivateDatagram(NLA_WORK_ITEM *item)
{
    if (item->Message.Request == EXNLA_DATAGRAM_ADDRESS_CHANGE)
        NlaNetworksMayHaveChanged();
}

/* LpcHandlePrivateMessage. */
static DWORD WINAPI NlaHandlePrivateMessage(PVOID context)
{
    NLA_WORK_ITEM *item = (NLA_WORK_ITEM *)context;
    SHORT type = item->Message.Header.Type;
    BOOL closing = (type == EXNLA_LPC_PORT_CLOSED || type == EXNLA_LPC_CLIENT_DIED);
    BOOL wellFormed = item->Message.Header.DataLength >= EXNLA_MESSAGE_DATA_LENGTH &&
                      item->Message.Signature == EXNLA_MESSAGE_SIGNATURE;

    if (closing) {
        EnterCriticalSection(&g_nla.registrationsLock);
        NlaFreeConnection(item->Connection);
        LeaveCriticalSection(&g_nla.registrationsLock);
    } else if (wellFormed && type == EXNLA_LPC_REQUEST) {
        NlaHandlePrivateRequest(item);
    } else if (wellFormed && type == EXNLA_LPC_DATAGRAM) {
        NlaHandlePrivateDatagram(item);
    } else if (type == EXNLA_LPC_CONNECTION_REQUEST) {
        if (wellFormed)
            NlaAcceptPrivateConnection(item);
        else
            NlaRejectConnection(&item->Message.Header);
    }
    NlaFree(item->PrivateData);
    NlaFree(item);
    NlaCompleteWorkItem();
    return 0;
}

/* LpcHandlePrivatePort (in the wait thread). A request is answered at once
   -- after copying the 802.1X data out of the client's view -- and handled
   afterwards. */
static void NlaReceivePrivateMessage(void)
{
    NLA_WORK_ITEM *item = (NLA_WORK_ITEM *)NlaAllocate(sizeof(NLA_WORK_ITEM));
    LARGE_INTEGER noWait;

    if (item == 0) {
        NlaHandleReceiveFailure(g_nla.privatePort, 0);
        return;
    }
    noWait.QuadPart = 0;
    if (g_api.NtReplyWaitReceivePortEx(g_nla.privatePort, (PVOID *)&item->Connection, 0, &item->Message.Header,
                                       &noWait) != EXS_STATUS_SUCCESS) {
        NlaFree(item);
        return;
    }
    if (item->Message.Header.Type == EXNLA_LPC_REQUEST) {
        BOOL handleLater = FALSE;
        ULONG request = item->Message.Request;
        if ((request == EXNLA_REQUEST_SET_8021X_LOCATION || request == EXNLA_REQUEST_DELETE_8021X_LOCATION) &&
            item->Connection != 0 && item->Connection->ClientView.ViewBase != 0 &&
            item->Connection->ClientView.ViewSize >= sizeof(EXNLA_8021X_LOCATION)) {
            item->PrivateData = (NLA_8021X_ENTRY *)NlaAllocate(sizeof(NLA_8021X_ENTRY));
            if (item->PrivateData != 0) {
                NlaCopyMemory(&item->PrivateData->Location, item->Connection->ClientView.ViewBase,
                              sizeof(EXNLA_8021X_LOCATION));
                handleLater = TRUE;
            }
        }
        if (!EXS_NT_SUCCESS(g_api.NtReplyPort(NlaReplyPort(item->Connection, g_nla.privatePort),
                                              &item->Message.Header)) || !handleLater) {
            NlaFree(item->PrivateData);
            NlaFree(item);
            return;
        }
    }
    if (!NlaQueueWork(NlaHandlePrivateMessage, item, EXS_WT_EXECUTEDEFAULT)) {
        NlaFree(item->PrivateData);
        NlaFree(item);
    }
}

/*===========================================================================
  Registry and address watches.
===========================================================================*/

/* LpcHandleMachineNetworkNotify: the all-users friendly names changed. */
static DWORD WINAPI NlaMachineNamesChanged(PVOID context)
{
    (void)context;
    NlaNetworksMayHaveChanged();
    NlaCompleteWorkItem();
    return 0;
}

/* LpcHandleNotifyUserAddrChange: some program's own friendly names changed. */
static DWORD WINAPI NlaUserNamesChanged(PVOID context)
{
    (void)context;
    NlaCompleteUserNotifications();
    NlaCompleteWorkItem();
    return 0;
}

/* Windows 2000: the IP driver reported an address change -- handled as XP
   handles its DHCP client's datagram. */
static DWORD WINAPI NlaHandleAddressChange(PVOID context)
{
    (void)context;
    NlaNetworksMayHaveChanged();
    NlaCompleteWorkItem();
    return 0;
}

/* Ask the IP driver for the next address change (one request at a time;
   its completion signals addressChangedEvent). */
static BOOL NlaWatchAddressChanges(void)
{
    DWORD result;
    g_nla.addressChangeOverlapped.Internal = 0;
    g_nla.addressChangeOverlapped.InternalHigh = 0;
    g_nla.addressChangeOverlapped.Offset = 0;
    g_nla.addressChangeOverlapped.OffsetHigh = 0;
    g_nla.addressChangeOverlapped.hEvent = g_nla.addressChangedEvent;
    result = g_api.NotifyAddrChange(&g_nla.addressChangeHandle, &g_nla.addressChangeOverlapped);
    return result == EXS_ERROR_IO_PENDING || result == EXS_ERROR_SUCCESS;
}

/* HandleServiceEvent: the wait callback of the ports and watches. */
static VOID WINAPI NlaOnServiceEvent(PVOID context, BOOLEAN timedOut)
{
    (void)timedOut;
    switch ((ULONG)(ULONG_PTR)context) {
    case NLA_EVENT_PUBLIC_PORT:
        NlaReceivePublicMessage();
        break;
    case NLA_EVENT_PRIVATE_PORT:
        NlaReceivePrivateMessage();
        break;
    case NLA_EVENT_MACHINE_NAMES:
        if (RegNotifyChangeKeyValue(g_nla.machineNamesKey, TRUE,
                                    EXS_REG_NOTIFY_CHANGE_NAME | EXS_REG_NOTIFY_CHANGE_LAST_SET,
                                    g_nla.machineNamesChangedEvent, TRUE) != EXS_ERROR_SUCCESS) {
            EnterCriticalSection(&g_nla.repairLock);
            g_nla.machineNamesWatchFailed = TRUE;
            LeaveCriticalSection(&g_nla.repairLock);
        }
        NlaQueueWork(NlaMachineNamesChanged, 0, EXS_WT_EXECUTEDEFAULT);
        break;
    case NLA_EVENT_USER_NAMES:
        NlaQueueWork(NlaUserNamesChanged, 0, EXS_WT_EXECUTEDEFAULT);
        break;
    case NLA_EVENT_ADDRESS_CHANGE:
        /* Ask for the next change first, so that none is missed while this
           one is handled. */
        NlaWatchAddressChanges();
        NlaQueueWork(NlaHandleAddressChange, 0, EXS_WT_EXECUTEDEFAULT);
        break;
    default:
        break;
    }
}

/*===========================================================================
  Start and stop.
===========================================================================*/

/* A port whose DACL grants PORT_ALL_ACCESS to the SIDs given. */
static NTSTATUS NlaCreatePort(const WCHAR *name, PVOID *sids, ULONG sidCount, HANDLE *port)
{
    BYTE descriptor[64];                       /* SECURITY_DESCRIPTOR: 20 bytes on 32-bit */
    EXS_UNICODE_STRING portName;
    EXS_OBJECT_ATTRIBUTES attributes;
    PVOID dacl;
    DWORD daclBytes = 8;                       /* ACL header */
    NTSTATUS status = EXS_STATUS_NO_MEMORY;
    ULONG index;

    for (index = 0; index < sidCount; index++)
        daclBytes += 8 + GetLengthSid(sids[index]);    /* ACCESS_ALLOWED_ACE header + SID */
    dacl = NlaAllocate(daclBytes);
    if (dacl == 0)
        return status;
    if (InitializeAcl(dacl, daclBytes, EXS_ACL_REVISION)) {
        for (index = 0; index < sidCount; index++)
            if (!AddAccessAllowedAce(dacl, EXS_ACL_REVISION, EXS_PORT_ALL_ACCESS, sids[index]))
                break;
        if (index == sidCount && InitializeSecurityDescriptor(descriptor, EXS_SECURITY_DESCRIPTOR_REVISION) &&
            SetSecurityDescriptorDacl(descriptor, TRUE, dacl, TRUE)) {
            portName.Buffer = (PWSTR)name;
            portName.Length = (USHORT)(NlaWideLength(name) * sizeof(WCHAR));
            portName.MaximumLength = (USHORT)(portName.Length + sizeof(WCHAR));
            attributes.Length = sizeof(attributes);
            attributes.RootDirectory = 0;
            attributes.ObjectName = &portName;
            attributes.Attributes = 0;
            attributes.SecurityDescriptor = descriptor;
            attributes.SecurityQualityOfService = 0;
            status = g_api.NtCreateWaitablePort(port, &attributes, EXNLA_MAX_CONNECTION_INFO_LENGTH,
                                                EXNLA_MAX_MESSAGE_LENGTH, 0);
        } else {
            status = EXS_STATUS_UNSUCCESSFUL;
        }
    }
    NlaFree(dacl);
    return status;
}

/* The two ports: \NLAPublicPort for every program (Everyone), and
   \NLAPrivatePort for system components (Administrators, LocalSystem,
   LocalService, NetworkService), as XP creates them. */
static BOOL NlaCreatePorts(void)
{
    static EXS_SID_IDENTIFIER_AUTHORITY worldAuthority = { { 0, 0, 0, 0, 0, 1 } };
    static EXS_SID_IDENTIFIER_AUTHORITY ntAuthority = { { 0, 0, 0, 0, 0, 5 } };
    PVOID everyone = 0, administrators = 0, localSystem = 0, localService = 0, networkService = 0;
    BOOL created = FALSE;

    if (AllocateAndInitializeSid(&worldAuthority, 1, 0, 0, 0, 0, 0, 0, 0, 0, &everyone) &&
        AllocateAndInitializeSid(&ntAuthority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &administrators) &&
        AllocateAndInitializeSid(&ntAuthority, 1, 18, 0, 0, 0, 0, 0, 0, 0, &localSystem) &&
        AllocateAndInitializeSid(&ntAuthority, 1, 19, 0, 0, 0, 0, 0, 0, 0, &localService) &&
        AllocateAndInitializeSid(&ntAuthority, 1, 20, 0, 0, 0, 0, 0, 0, 0, &networkService)) {
        PVOID publicSids[1];
        PVOID privateSids[4];
        publicSids[0] = everyone;
        privateSids[0] = administrators;
        privateSids[1] = localSystem;
        privateSids[2] = localService;
        privateSids[3] = networkService;
        created = EXS_NT_SUCCESS(NlaCreatePort(EXNLA_PUBLIC_PORT_NAME, publicSids, 1, &g_nla.publicPort)) &&
                  EXS_NT_SUCCESS(NlaCreatePort(EXNLA_PRIVATE_PORT_NAME, privateSids, 4, &g_nla.privatePort));
    }
    if (everyone != 0) FreeSid(everyone);
    if (administrators != 0) FreeSid(administrators);
    if (localSystem != 0) FreeSid(localSystem);
    if (localService != 0) FreeSid(localService);
    if (networkService != 0) FreeSid(networkService);
    return created;
}

/* CleanupService: whatever the start got to, released. The registered waits
   and all work items must be gone already. */
static void NlaCleanup(void)
{
    EXS_LIST_ENTRY *link;

    if (g_nla.registrations.Flink != 0)
        NlaCompleteAllNotifications(EXS_STATUS_DEVICE_NOT_READY);
    if (g_nla.publicPort != 0)
        CloseHandle(g_nla.publicPort);
    if (g_nla.privatePort != 0)
        CloseHandle(g_nla.privatePort);
    if (g_nla.machineNamesKey != 0)
        RegCloseKey(g_nla.machineNamesKey);
    if (g_nla.connections.Flink != 0) {
        EnterCriticalSection(&g_nla.registrationsLock);
        link = g_nla.connections.Flink;
        while (link != &g_nla.connections) {
            NLA_CONNECTION *connection = (NLA_CONNECTION *)link;
            link = link->Flink;
            NlaFreeConnection(connection);
        }
        link = g_nla.locations8021x.Flink;
        while (link != &g_nla.locations8021x) {
            NLA_8021X_ENTRY *location = (NLA_8021X_ENTRY *)link;
            link = link->Flink;
            NlaFree(location);
        }
        LeaveCriticalSection(&g_nla.registrationsLock);
    }
    if (g_nla.socketsStarted)
        g_api.WSACleanup();
    if (g_nla.header != 0)
        UnmapViewOfFile(g_nla.header);
    if (g_nla.headerSection != 0)
        CloseHandle(g_nla.headerSection);
    if (g_nla.networks != 0)
        UnmapViewOfFile(g_nla.networks);
    if (g_nla.networksSection != 0)
        CloseHandle(g_nla.networksSection);
    if (g_nla.lengthyNetworks != 0)
        UnmapViewOfFile(g_nla.lengthyNetworks);
    if (g_nla.lengthySection != 0)
        CloseHandle(g_nla.lengthySection);
    /* The events of the registry watches can be signalled by a pending
       notification of the key just closed; they are kept until the process
       ends, as is the address-change event of the IP driver's request, which
       cannot be withdrawn on Windows 2000. The heap holds nothing else. */
    if (g_nla.heap != 0 && g_nla.heap != GetProcessHeap())
        HeapDestroy(g_nla.heap);
    DeleteCriticalSection(&g_nla.repairLock);
    DeleteCriticalSection(&g_nla.networksLock);
    DeleteCriticalSection(&g_nla.lengthyNetworksLock);
    DeleteCriticalSection(&g_nla.registrationsLock);
    DeleteCriticalSection(&g_nla.desktopLock);
    g_nla.started = FALSE;
}

void ExsStopNetworkLocationAwareness(void);

/* ServiceMain of XP's "Nla" service. ExSvcHost calls it while starting;
   NLA failing to start does not stop the service's other duties. */
BOOL ExsStartNetworkLocationAwareness(void)
{
    static const ULONG events[NLA_EVENT_COUNT] = {
        NLA_EVENT_PUBLIC_PORT, NLA_EVENT_PRIVATE_PORT, NLA_EVENT_MACHINE_NAMES, NLA_EVENT_USER_NAMES,
        NLA_EVENT_ADDRESS_CHANGE
    };
    BYTE socketsData[400];                     /* WSADATA */
    ULONG index;

    if (g_nla.started || !NlaResolveRoutines())
        return FALSE;

    g_nla.heap = HeapCreate(0, 0, 0);
    if (g_nla.heap == 0)
        g_nla.heap = GetProcessHeap();
    InitializeCriticalSection(&g_nla.repairLock);
    InitializeCriticalSection(&g_nla.networksLock);
    InitializeCriticalSection(&g_nla.lengthyNetworksLock);
    InitializeCriticalSection(&g_nla.registrationsLock);
    InitializeCriticalSection(&g_nla.desktopLock);
    NlaInitializeList(&g_nla.connections);
    NlaInitializeList(&g_nla.registrations);
    NlaInitializeList(&g_nla.locations8021x);
    g_nla.outstandingWork = 0;
    g_nla.started = TRUE;

    if (!NlaCreatePorts())
        goto failed;
    g_nla.machineNamesChangedEvent = CreateEventW(0, FALSE, FALSE, 0);
    g_nla.userNamesChangedEvent = CreateEventW(0, FALSE, FALSE, 0);
    g_nla.addressChangedEvent = CreateEventW(0, FALSE, FALSE, 0);
    g_nla.workDrainedEvent = CreateEventW(0, TRUE, FALSE, 0);
    if (g_nla.machineNamesChangedEvent == 0 || g_nla.userNamesChangedEvent == 0 ||
        g_nla.addressChangedEvent == 0 || g_nla.workDrainedEvent == 0)
        goto failed;

    /* The all-users friendly names: created if absent (XP gives the key the
       class "REG_SZ"), watched for changes. */
    if (RegCreateKeyExA(EXS_HKEY_LOCAL_MACHINE, EXNLA_FRIENDLY_NAMES_KEY, 0, (CHAR *)"REG_SZ", 0, EXS_KEY_ALL_ACCESS, 0,
                        &g_nla.machineNamesKey, 0) != EXS_ERROR_SUCCESS)
        goto failed;
    if (g_api.WSAStartup(0x0002, socketsData) != 0)
        goto failed;
    g_nla.socketsStarted = TRUE;
    if (RegNotifyChangeKeyValue(g_nla.machineNamesKey, TRUE,
                                EXS_REG_NOTIFY_CHANGE_NAME | EXS_REG_NOTIFY_CHANGE_LAST_SET,
                                g_nla.machineNamesChangedEvent, TRUE) != EXS_ERROR_SUCCESS)
        g_nla.machineNamesWatchFailed = TRUE;

    /* The header section: the serial number of the networks data. */
    g_nla.headerSection = CreateFileMappingW(EXS_INVALID_HANDLE_VALUE, 0, EXS_PAGE_READWRITE | EXS_SEC_COMMIT, 0,
                                             sizeof(EXNLA_NETWORKS_HEADER), 0);
    if (g_nla.headerSection == 0)
        goto failed;
    g_nla.header = (EXNLA_NETWORKS_HEADER *)MapViewOfFile(g_nla.headerSection, EXS_FILE_MAP_WRITE, 0, 0,
                                                           sizeof(EXNLA_NETWORKS_HEADER));
    if (g_nla.header == 0)
        goto failed;
    g_nla.networksSerial = 1;
    g_nla.lengthySerial = 1;
    g_nla.header->SerialNumber = 1;

    if (!NlaUpdateNetworks())
        g_nla.networksUpdateFailed = TRUE;
    NlaWatchAddressChanges();

    /* The waits: the two ports, the two registry watches, the address
       watch, each handled in the wait thread. */
    for (index = 0; index < NLA_EVENT_COUNT; index++) {
        HANDLE object = 0;
        switch (events[index]) {
        case NLA_EVENT_PUBLIC_PORT:    object = g_nla.publicPort; break;
        case NLA_EVENT_PRIVATE_PORT:   object = g_nla.privatePort; break;
        case NLA_EVENT_MACHINE_NAMES:  object = g_nla.machineNamesChangedEvent; break;
        case NLA_EVENT_USER_NAMES:     object = g_nla.userNamesChangedEvent; break;
        case NLA_EVENT_ADDRESS_CHANGE: object = g_nla.addressChangedEvent; break;
        default: break;
        }
        if (!RegisterWaitForSingleObject(&g_nla.waits[index], object, NlaOnServiceEvent,
                                         (PVOID)(ULONG_PTR)events[index], EXS_INFINITE,
                                         EXS_WT_EXECUTEINWAITTHREAD))
            goto failed;
    }
    return TRUE;

failed:
    ExsStopNetworkLocationAwareness();
    return FALSE;
}

/* ShutdownService + CleanupService: no new message is taken, the work in
   progress finishes, every pending notification is completed with
   STATUS_DEVICE_NOT_READY (the programs see WSASYSNOTREADY), and everything
   is released. */
void ExsStopNetworkLocationAwareness(void)
{
    ULONG index;

    if (!g_nla.started)
        return;
    g_nla.stopping = TRUE;
    for (index = 0; index < NLA_EVENT_COUNT; index++) {
        if (g_nla.waits[index] != 0) {
            UnregisterWaitEx(g_nla.waits[index], EXS_INVALID_HANDLE_VALUE);
            g_nla.waits[index] = 0;
        }
    }
    if (g_nla.workDrainedEvent != 0 && InterlockedDecrement(&g_nla.outstandingWork) != -1)
        WaitForSingleObject(g_nla.workDrainedEvent, EXS_INFINITE);
    NlaCleanup();
}
