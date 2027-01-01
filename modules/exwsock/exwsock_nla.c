/*===========================================================================
  exwsock_nla.c -- the name space provider of Windows XP's Network Location
                   Awareness (NS_NLA) for Windows 2000: ExWsock's NSPStartup
                   and the routines it gives ws2_32.

  include/exnla.h describes NLA as a whole; modules/exsvchost/exsvchost_nla.c
  is the service this provider talks to.

  WHAT A PROGRAM SEES
  -------------------
      WSAQUERYSETW query = { sizeof(query) };
      query.dwNameSpace = NS_NLA;
      WSALookupServiceBeginW(&query, LUP_RETURN_ALL, &lookup);
      while (WSALookupServiceNextW(lookup, 0, &length, results) == 0)
          ... one network: lpszServiceInstanceName (its name),
              lpszComment (its friendly name), lpBlob (NLA_INTERFACE,
              with LUP_DEEP also NLA_CONNECTIVITY), dwOutputFlags
              RESULT_IS_ADDED / _CHANGED / _DELETED ...
      WSANSPIoctl(lookup, SIO_NSP_NOTIFY_CHANGE, ...)   until it changes
      WSALookupServiceNextW(lookup, ...)                 what changed
      WSALookupServiceEnd(lookup);
  WSASetService(NS_NLA) names a network for the user (HKCU) or for all users
  (HKLM, NLA_ALLUSERS_NETWORK).

  WHERE THIS COMES FROM
  ---------------------
  Windows XP SP3's mswsock.dll 5.1.2600.5512 (with its public symbols),
  routine by routine; XP's names, for whoever compares:
    ExWsockNSPStartup              NSPStartup -> WSM_NSPStartup
    NlaCleanup                     WSM_NSPCleanup
    NlaLookupServiceBegin          WSM_NSPLookupServiceBegin
    ExWsockNlaLookupServiceNext    WSM_NSPLookupServiceNext
    NlaLookupServiceEnd            WSM_NSPLookupServiceEnd(Internal)
    NlaSetService                  WSM_NSPSetService
    NlaInstallServiceClass,        WSM_NSPInstallServiceClass,
    NlaRemoveServiceClass,         WSM_NSPRemoveServiceClass,
    NlaGetServiceClassInfo         WSM_NSPGetServiceClassInfo
    ExWsockNlaIoctl                WSM_NSPIoctl
    NlaRequestChangeNotification   RequestChangeNotification
    NlaApcDispatcher               NspApcCallback
    NlaAcquireLookup               AcquireLookupHandle
    NlaChangeDiscernable           ChangeDiscernable
    NlaGetMachineNetworks          GetMachineNetworks
    NlaGetUserNetworks             GetUserNetworks
    NlaFilterDuplicateNames        FilterDuplicateNames
    NlaSkipNetworks                FilterAndFlushPreviousSkip
    NlaFriendlyNameChanged         CheckFriendlyNameChange
    NlaTagReported                 TagNetworkAlreadyReturned
    NlaStartService                AttemptStartNLAService
    NlaReleaseService              CleanupLPCConnection
  The provider keeps no network data of its own: it connects to the
  service's \NLAPublicPort once per process, maps the header section the
  service hands over with the connection (the serial number of the current
  data) and, when a lookup needs them, the networks data sections; each
  lookup keeps a private copy of the records it is enumerating, and the
  copy it reported before, to tell a program what changed.

  ON WINDOWS 2000
  ---------------
  * Windows 2000's ws2_32 gives a provider a routine table of 0x2C bytes,
    without the NSPIoctl member Windows XP added (and overwrites the bytes
    after it with the provider identifier afterwards): NSPStartup fills only
    what the caller's table holds, as XP's providers do. WSANSPIoctl
    (exwsock_nsquery.c) reaches NSPIoctl directly.
  * Windows XP's ws2_32 marks its lookup object when a change notification
    was asked for and goes back to this provider when the lookup reported
    everything; Windows 2000's has no such mark and its WSALookupServiceNext
    may not be replaced. The provider's lookup keeps the mark and its link to
    the Windows 2000 lookup (exwsock_nsquery.h), and whenever its Next fails
    it keeps the Windows 2000 lookup on itself (NlaFailNext,
    exwsock_nsquery.c).
  * The service is ExSvcHost's (EXNLA_HOST_SERVICE_NAME): when the port
    cannot be reached, that service is started, as XP starts "Nla".
  * The module is pinned in memory the first time the provider starts: the
    service completes an APC notification by queuing NlaApcDispatcher, an
    address in this module, to the program's thread -- it must still be
    there when the thread runs it, also after the program's WSACleanup.

  Where XP's code has a defect that can only hurt -- an infinite loop when
  the user's key is written during a read, an unterminated copy of the
  lookup's service instance name, a two-byte write past the result buffer,
  a call counter left raised -- this file does the correct thing and says so
  at the place.
===========================================================================*/
#include "excore.h"
#include "exnla.h"
#include "exwsock_nsquery.h"

/*---------------------------------------------------------------------------
  Windows definitions (winsock2.h, ws2spi.h, nspapi.h, winbase.h, winreg.h,
  winsvc.h, ntddk.h). The build is freestanding: no SDK headers.
---------------------------------------------------------------------------*/
typedef struct _EXWS_GUID {
    ULONG  Data1;
    USHORT Data2;
    USHORT Data3;
    BYTE   Data4[8];
} EXWS_GUID;

typedef struct _EXWS_LIST_ENTRY {
    struct _EXWS_LIST_ENTRY *Flink;
    struct _EXWS_LIST_ENTRY *Blink;
} EXWS_LIST_ENTRY;

/* CRITICAL_SECTION is 24 bytes on 32-bit Windows; only kernel32 looks inside. */
typedef struct _EXWS_CRITICAL_SECTION { DWORD opaque[6]; } EXWS_CRITICAL_SECTION;

typedef struct _EXWS_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXWS_UNICODE_STRING;

/* SECURITY_QUALITY_OF_SERVICE: as XP's provider connects (anonymous). */
typedef struct _EXWS_SECURITY_QOS {
    ULONG   Length;
    ULONG   ImpersonationLevel;
    BOOLEAN ContextTrackingMode;
    BOOLEAN EffectiveOnly;
} EXWS_SECURITY_QOS;

/* WSAOVERLAPPED. */
typedef struct _EXWS_OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;
} EXWS_OVERLAPPED;

typedef VOID (WINAPI *EXWS_COMPLETION_ROUTINE)(DWORD error, DWORD transferred, EXWS_OVERLAPPED *overlapped,
                                               DWORD flags);

/* WSACOMPLETION (winsock2.h). */
typedef struct _EXWS_COMPLETION {
    DWORD Type;                              /* EXNLA_NOTIFY_xxx */
    union {
        struct { PVOID hWnd; UINT uMsg; ULONG_PTR context; } WindowMessage;
        struct { EXWS_OVERLAPPED *lpOverlapped; } Event;
        struct { EXWS_OVERLAPPED *lpOverlapped; EXWS_COMPLETION_ROUTINE lpfnCompletionProc; } Apc;
        struct { EXWS_OVERLAPPED *lpOverlapped; HANDLE hPort; ULONG_PTR Key; } Port;
    } Parameters;
} EXWS_COMPLETION;

/* WSATHREADID (ws2spi.h). */
typedef struct _EXWS_THREAD_ID {
    HANDLE    ThreadHandle;
    ULONG_PTR Reserved;
} EXWS_THREAD_ID;

/* WSAQUERYSETW (winsock2.h), 0x3C bytes. */
typedef struct _EXWS_AFPROTOCOLS { INT iAddressFamily; INT iProtocol; } EXWS_AFPROTOCOLS;
typedef struct _EXWS_BLOB { ULONG cbSize; BYTE *pBlobData; } EXWS_BLOB;
typedef struct _EXWS_QUERYSET {
    DWORD             dwSize;
    WCHAR            *lpszServiceInstanceName;
    EXWS_GUID        *lpServiceClassId;
    PVOID             lpVersion;
    WCHAR            *lpszComment;
    DWORD             dwNameSpace;
    EXWS_GUID        *lpNSProviderId;
    WCHAR            *lpszContext;
    DWORD             dwNumberOfProtocols;
    EXWS_AFPROTOCOLS *lpafpProtocols;
    WCHAR            *lpszQueryString;
    DWORD             dwNumberOfCsAddrs;
    PVOID             lpcsaBuffer;
    DWORD             dwOutputFlags;
    EXWS_BLOB        *lpBlob;
} EXWS_QUERYSET;
_Static_assert(sizeof(EXWS_QUERYSET) == 0x3C, "WSAQUERYSETW is 0x3C bytes");

/* NSP_ROUTINE (ws2spi.h): Windows XP's 0x30 bytes; Windows 2000's ws2_32
   passes 0x2C (no NSPIoctl). */
typedef struct _EXWS_NSP_ROUTINE {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    PVOID NSPCleanup;
    PVOID NSPLookupServiceBegin;
    PVOID NSPLookupServiceNext;
    PVOID NSPLookupServiceEnd;
    PVOID NSPSetService;
    PVOID NSPInstallServiceClass;
    PVOID NSPRemoveServiceClass;
    PVOID NSPGetServiceClassInfo;
    PVOID NSPIoctl;
} EXWS_NSP_ROUTINE;
#define EXWS_NSP_ROUTINE_WITHOUT_IOCTL  0x2Cu

/* WSASERVICECLASSINFOW: only passed through. */
typedef struct _EXWS_SERVICE_CLASS_INFO EXWS_SERVICE_CLASS_INFO;

typedef PVOID EXWS_HKEY;
#define EXWS_HKEY_LOCAL_MACHINE         ((EXWS_HKEY)(ULONG_PTR)0x80000002u)

/* SERVICE_STATUS. */
typedef struct _EXWS_SERVICE_STATUS {
    DWORD dwServiceType;
    DWORD dwCurrentState;
    DWORD dwControlsAccepted;
    DWORD dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode;
    DWORD dwCheckPoint;
    DWORD dwWaitHint;
} EXWS_SERVICE_STATUS;

/* Control flags (winsock2.h LUP_xxx). */
#define EXWS_LUP_DEEP                   0x0001u
#define EXWS_LUP_CONTAINERS             0x0002u
#define EXWS_LUP_NOCONTAINERS           0x0004u
#define EXWS_LUP_NEAREST                0x0008u
#define EXWS_LUP_RETURN_NAME            0x0010u
#define EXWS_LUP_RETURN_TYPE            0x0020u
#define EXWS_LUP_RETURN_VERSION         0x0040u
#define EXWS_LUP_RETURN_COMMENT         0x0080u
#define EXWS_LUP_RETURN_ADDR            0x0100u
#define EXWS_LUP_RETURN_BLOB            0x0200u
#define EXWS_LUP_RETURN_ALIASES         0x0400u
#define EXWS_LUP_RETURN_QUERY_STRING    0x0800u
#define EXWS_LUP_RETURN_ALL             0x0FF0u
#define EXWS_LUP_FLUSHCACHE             0x1000u
#define EXWS_LUP_FLUSHPREVIOUS          0x2000u
#define EXWS_LUP_RES_SERVICE            0x8000u

/* What NLA reports (EXWS_LUP_RETURN_NAME | _COMMENT | _BLOB), and the flags
   a lookup may not ask for (XP's mask 0xAD60). */
#define EXWS_NLA_RETURN_PARTS           (EXWS_LUP_RETURN_NAME | EXWS_LUP_RETURN_COMMENT | EXWS_LUP_RETURN_BLOB)
#define EXWS_NLA_REFUSED_FLAGS          (EXWS_LUP_RETURN_TYPE | EXWS_LUP_RETURN_VERSION | EXWS_LUP_RETURN_ADDR | \
                                         EXWS_LUP_RETURN_ALIASES | EXWS_LUP_RETURN_QUERY_STRING | \
                                         EXWS_LUP_FLUSHPREVIOUS | EXWS_LUP_RES_SERVICE)
/* The flags Begin drops before keeping the lookup's flags. */
#define EXWS_NLA_IGNORED_FLAGS          (EXWS_LUP_NOCONTAINERS | EXWS_LUP_NEAREST | EXWS_LUP_FLUSHCACHE)

/* dwOutputFlags (winsock2.h RESULT_IS_xxx). */
#define EXWS_RESULT_IS_ADDED            0x0010u
#define EXWS_RESULT_IS_CHANGED          0x0020u
#define EXWS_RESULT_IS_DELETED          0x0040u

/* WSASetService (winsock2.h RNRSERVICE_xxx, nspapi.h NLA_xxx). */
#define EXWS_RNRSERVICE_REGISTER        0
#define EXWS_RNRSERVICE_DEREGISTER      1
#define EXWS_RNRSERVICE_DELETE          2
#define EXWS_NLA_ALLUSERS_NETWORK       0x00000001u
#define EXWS_NLA_FRIENDLY_NAME          0x00000002u

#define EXWS_SIO_NSP_NOTIFY_CHANGE      0x88000019u

/* Protocols a lookup may restrict itself to. */
#define EXWS_AF_UNSPEC                  0
#define EXWS_AF_INET                    2
#define EXWS_AF_ATM                     22
#define EXWS_IPPROTO_TCP                6
#define EXWS_IPPROTO_UDP                17

/* Errors. */
#define EXWS_ERROR_SUCCESS              0u
#define EXWS_ERROR_ACCESS_DENIED        5u
#define EXWS_WSA_INVALID_HANDLE         6u
#define EXWS_ERROR_NOT_ENOUGH_MEMORY    8u
#define EXWS_ERROR_OPERATION_ABORTED    995u
#define EXWS_ERROR_IO_PENDING           997u
#define EXWS_ERROR_SERVICE_ALREADY_RUNNING 1056u
#define EXWS_WSAEACCES                  10013u
#define EXWS_WSAEFAULT                  10014u
#define EXWS_WSAEINVAL                  10022u
#define EXWS_WSAEWOULDBLOCK             10035u
#define EXWS_WSAEALREADY                10037u
#define EXWS_WSAEOPNOTSUPP              10045u
#define EXWS_WSASYSNOTREADY             10091u
#define EXWS_WSANOTINITIALISED          10093u
#define EXWS_WSASYSCALLFAILURE          10107u
#define EXWS_WSASERVICE_NOT_FOUND       10108u
#define EXWS_WSA_E_NO_MORE              10110u
#define EXWS_WSANO_DATA                 11004u

#define EXWS_STATUS_SUCCESS             ((NTSTATUS)0x00000000L)
#define EXWS_STATUS_PENDING             ((NTSTATUS)0x00000103L)
#define EXWS_STATUS_NO_MEMORY           ((NTSTATUS)0xC0000017L)
#define EXWS_STATUS_DEVICE_NOT_READY    ((NTSTATUS)0xC00000A3L)
#define EXWS_STATUS_ADDRESS_ALREADY_EXISTS ((NTSTATUS)0xC000020AL)

#define EXWS_INFINITE                   0xFFFFFFFFu
#define EXWS_HEAP_ZERO_MEMORY           0x00000008u
#define EXWS_FILE_MAP_READ              0x0004u
#define EXWS_KEY_QUERY_VALUE            0x0001u
#define EXWS_KEY_SET_VALUE              0x0002u
#define EXWS_KEY_READ                   0x00020019u
#define EXWS_KEY_WRITE_NAMES            (0x00020000u | EXWS_KEY_QUERY_VALUE | EXWS_KEY_SET_VALUE)  /* 0x20006 */
#define EXWS_REG_SZ                     1u
#define EXWS_SC_MANAGER_CONNECT_ENUMERATE 0x0005u
#define EXWS_SERVICE_QUERY_STATUS_START 0x0014u
#define EXWS_SERVICE_START_PENDING      2u
#define EXWS_SERVICE_RUNNING            4u
#define EXWS_SECURITY_ANONYMOUS         0u
#define EXWS_SECURITY_DYNAMIC_TRACKING  1
#define EXWS_DUPLICATE_SAME_ACCESS      0x00000002u

/* kernel32 */
__declspec(dllimport) HANDLE WINAPI HeapCreate(DWORD options, SIZE_T initialSize, SIZE_T maximumSize);
__declspec(dllimport) BOOL   WINAPI HeapDestroy(HANDLE heap);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID   WINAPI InitializeCriticalSection(EXWS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI DeleteCriticalSection(EXWS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(EXWS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(EXWS_CRITICAL_SECTION *section);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG   WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) BOOL   WINAPI SwitchToThread(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) HANDLE WINAPI CreateEventW(PVOID sa, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL   WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE section, DWORD access, DWORD offsetHigh, DWORD offsetLow,
                                                  SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(LPCVOID view);
__declspec(dllimport) BOOL   WINAPI IsBadReadPtr(const void *address, ULONG_PTR bytes);
__declspec(dllimport) BOOL   WINAPI IsBadWritePtr(PVOID address, ULONG_PTR bytes);
__declspec(dllimport) BOOL   WINAPI IsBadCodePtr(FARPROC address);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) DWORD  WINAPI GetModuleFileNameW(HMODULE module, LPWSTR buffer, DWORD characters);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

/* user32 */
__declspec(dllimport) BOOL WINAPI IsWindow(PVOID window);
__declspec(dllimport) BOOL WINAPI PostMessageA(PVOID window, UINT message, ULONG_PTR wParam, LONG_PTR lParam);

/* advapi32 */
__declspec(dllimport) LONG WINAPI RegOpenCurrentUser(DWORD access, EXWS_HKEY *result);
__declspec(dllimport) LONG WINAPI RegCreateKeyExA(EXWS_HKEY key, LPCSTR subKey, DWORD reserved, LPSTR keyClass,
                                                  DWORD options, DWORD access, PVOID sa, EXWS_HKEY *result,
                                                  DWORD *disposition);
__declspec(dllimport) LONG WINAPI RegCloseKey(EXWS_HKEY key);
__declspec(dllimport) LONG WINAPI RegQueryInfoKeyA(EXWS_HKEY key, LPSTR keyClass, DWORD *classLength,
                                                   DWORD *reserved, DWORD *subKeys, DWORD *maxSubKeyLength,
                                                   DWORD *maxClassLength, DWORD *values, DWORD *maxValueNameLength,
                                                   DWORD *maxValueLength, DWORD *securityDescriptorLength,
                                                   FILETIME *lastWriteTime);
__declspec(dllimport) LONG WINAPI RegEnumValueW(EXWS_HKEY key, DWORD index, LPWSTR name, DWORD *nameLength,
                                                DWORD *reserved, DWORD *type, BYTE *data, DWORD *dataLength);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(EXWS_HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                   BYTE *data, DWORD *dataLength);
__declspec(dllimport) LONG WINAPI RegSetValueExW(EXWS_HKEY key, LPCWSTR name, DWORD reserved, DWORD type,
                                                 const BYTE *data, DWORD dataLength);
__declspec(dllimport) LONG WINAPI RegDeleteValueW(EXWS_HKEY key, LPCWSTR name);
__declspec(dllimport) PVOID WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) PVOID WINAPI OpenServiceW(PVOID manager, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL  WINAPI StartServiceW(PVOID service, DWORD argumentCount, LPCWSTR *arguments);
__declspec(dllimport) BOOL  WINAPI QueryServiceStatus(PVOID service, EXWS_SERVICE_STATUS *status);
__declspec(dllimport) BOOL  WINAPI CloseServiceHandle(PVOID handle);

/* ntdll: the LPC client calls (always loaded; found at first use). */
typedef NTSTATUS (WINAPI *PFN_NtConnectPort)(HANDLE *port, EXWS_UNICODE_STRING *name, EXWS_SECURITY_QOS *qos,
                                              PVOID clientView, PVOID serverView, ULONG *maxMessageLength,
                                              PVOID connectionInformation, ULONG *connectionInformationLength);
typedef NTSTATUS (WINAPI *PFN_NtRequestWaitReplyPort)(HANDLE port, EXNLA_PORT_MESSAGE_HEADER *request,
                                                       EXNLA_PORT_MESSAGE_HEADER *reply);
typedef NTSTATUS (WINAPI *PFN_NtSetIoCompletion)(HANDLE port, ULONG_PTR keyContext, PVOID apcContext,
                                                  NTSTATUS ioStatus, ULONG_PTR ioStatusInformation);
typedef NTSTATUS (WINAPI *PFN_NtQueueApcThread)(HANDLE thread, PVOID apcRoutine, PVOID argument1,
                                                 PVOID argument2, PVOID argument3);
static struct {
    PFN_NtConnectPort          NtConnectPort;
    PFN_NtRequestWaitReplyPort NtRequestWaitReplyPort;
    PFN_NtSetIoCompletion      NtSetIoCompletion;
    PFN_NtQueueApcThread       NtQueueApcThread;
} g_ntdll;

/*---------------------------------------------------------------------------
  The provider's state (one per process).
---------------------------------------------------------------------------*/

/* A friendly name of the user's (HKCU), XP's 0x418-byte entry. */
#define NLA_NAME_CHARACTERS 256u
typedef struct _NLA_USER_NETWORK {
    BOOL  Present;                     /* 0x000 a REG_SZ value                        */
    BOOL  Reported;                    /* 0x004 its network was reported or tagged     */
    WCHAR Name[NLA_NAME_CHARACTERS];   /* 0x008 the network's name (the value's name)  */
    ULONG NameLength;                  /* 0x208 characters with the terminating zero   */
    WCHAR FriendlyName[NLA_NAME_CHARACTERS]; /* 0x20C                                  */
    ULONG FriendlyNameBytes;           /* 0x40C as RegQueryValueExW returned it        */
    BOOL  Duplicate;                   /* 0x410                                        */
    BOOL  Changed;                     /* 0x414                                        */
} NLA_USER_NETWORK;
_Static_assert(sizeof(NLA_USER_NETWORK) == 0x418, "user network entry is 0x418 bytes as in XP");

/* The networks a lookup enumerates (XP: _WSM_QUERY_NETWORK_SET): the
   machine's records and the user's friendly names, each with a position. */
typedef struct _NLA_NETWORK_SET {
    NLA_USER_NETWORK     *UserNetworks;
    ULONG                 UserNetworkCount;
    ULONG                 UserNetworkIndex;       /* the next one to consider       */
    BYTE                 *MachineNetworks;        /* the lookup's copy of the records */
    EXNLA_NETWORK_RECORD *CurrentMachineNetwork;  /* the next one, NULL: no more    */
    ULONG                 MachineNetworkCount;
    ULONG                 MachineNetworkIndex;
} NLA_NETWORK_SET;

/* A lookup (XP: _WSM_QUERY_HANDLE, 0x78 bytes). */
typedef struct _NLA_LOOKUP {
    EXWS_LIST_ENTRY       Links;                  /* g_lookups                       */
    ULONG                 Signature;              /* EXNLA_MESSAGE_SIGNATURE         */
    EXWS_CRITICAL_SECTION Lock;
    ULONG                 SerialNumber;           /* the data the lookup read        */
    ULONG                 ControlFlags;
    WCHAR                *ServiceInstanceName;    /* report only this network        */
    BOOL                  EnumerationEnded;       /* Next said WSA_E_NO_MORE         */
    EXWS_HKEY             UserKey;                /* HKCU friendly names             */
    FILETIME              UserKeyWriteTime;
    NLA_NETWORK_SET       Previous;               /* what was reported before the change */
    NLA_NETWORK_SET       Current;
    BOOL                  ChangeNotificationRequested;  /* XP's mark on its own lookup
                                                           object: set by WSANSPIoctl */
    EXWS_NSQUERY_BINDING  OwnerQuery;             /* the Windows 2000 lookup that owns
                                                     this one, once marked
                                                     (exwsock_nsquery.h)            */
} NLA_LOOKUP;

static LONG volatile         g_startupCount = -1;  /* -1: not started, 0: starting */
static LONG volatile         g_callsInProgress;
static HANDLE                g_heap;
static EXWS_CRITICAL_SECTION g_serviceLock;        /* the connection and sections   */
static HANDLE                g_servicePort;
static ULONG                 g_servicePortUsers;   /* lookups using the connection  */
static HANDLE                g_headerSection;
static const EXNLA_NETWORKS_HEADER *g_header;
static HANDLE                g_networksSection;
static const EXNLA_NETWORKS_DATA   *g_networks;
static ULONG                 g_networksSerial;
static HANDLE                g_lengthySection;
static const EXNLA_NETWORKS_DATA   *g_lengthyNetworks;
static ULONG                 g_lengthySerial;
static EXWS_CRITICAL_SECTION g_lookupsLock;
static EXWS_LIST_ENTRY       g_lookups;
static BOOL                  g_modulePinned;

static const EXWS_GUID kNlaProviderId = EXNLA_PROVIDER_GUID_INITIALIZER;
static const EXWS_GUID kNlaServiceClassId = EXNLA_SERVICE_CLASS_GUID_INITIALIZER;

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static BOOL NlaGuidEqual(const EXWS_GUID *left, const EXWS_GUID *right)
{
    const BYTE *a = (const BYTE *)left, *b = (const BYTE *)right;
    ULONG index;
    for (index = 0; index < sizeof(EXWS_GUID); index++)
        if (a[index] != b[index])
            return FALSE;
    return TRUE;
}

static PVOID NlaAllocate(SIZE_T bytes)
{
    return HeapAlloc(g_heap, EXWS_HEAP_ZERO_MEMORY, bytes);
}

static void NlaFree(PVOID memory)
{
    if (memory != NULL)
        HeapFree(g_heap, 0, memory);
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

static SIZE_T NlaWideLength(const WCHAR *text)
{
    SIZE_T length = 0;
    while (text[length] != 0)
        length++;
    return length;
}

static void NlaCopyWide(WCHAR *target, const WCHAR *source)
{
    while ((*target++ = *source++) != 0)
        ;
}

static void NlaInitializeList(EXWS_LIST_ENTRY *head)
{
    head->Flink = head;
    head->Blink = head;
}

/* The fields of a network record. */
static const WCHAR *NlaRecordName(const EXNLA_NETWORK_RECORD *record)
{
    return (const WCHAR *)((const BYTE *)record + record->NameOffset);
}

static const WCHAR *NlaRecordComment(const EXNLA_NETWORK_RECORD *record)
{
    return (const WCHAR *)((const BYTE *)record + record->CommentOffset);
}

static EXNLA_NETWORK_RECORD *NlaNextRecord(const EXNLA_NETWORK_RECORD *record)
{
    return (EXNLA_NETWORK_RECORD *)((const BYTE *)record + record->RecordBytes);
}

/* Step a set past its current machine network. */
static void NlaAdvanceMachineNetwork(NLA_NETWORK_SET *set)
{
    set->MachineNetworkIndex++;
    if (set->MachineNetworkIndex < set->MachineNetworkCount)
        set->CurrentMachineNetwork = NlaNextRecord(set->CurrentMachineNetwork);
    else
        set->CurrentMachineNetwork = NULL;
}

/* The NLA_INTERFACE adapter name in a record's blob chain, or NULL. */
static const CHAR *NlaRecordAdapterName(const EXNLA_NETWORK_RECORD *record)
{
    const EXNLA_BLOB_HEADER *blob;
    if (record->BlobBytes == 0)
        return NULL;
    blob = (const EXNLA_BLOB_HEADER *)((const BYTE *)record + record->BlobOffset);
    for (;;) {
        if (blob->Type == EXNLA_BLOB_INTERFACE)
            return ((const EXNLA_INTERFACE_BLOB *)blob)->AdapterName;
        if (blob->NextOffset == 0)
            return NULL;
        blob = (const EXNLA_BLOB_HEADER *)((const BYTE *)blob + blob->NextOffset);
    }
}

static BOOL NlaResolveNtdll(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll;
    if (g_ntdll.NtQueueApcThread != NULL)
        return TRUE;
    ntdll = GetModuleHandleW(ntdllName);
    if (ntdll == NULL)
        return FALSE;
    g_ntdll.NtConnectPort = (PFN_NtConnectPort)GetProcAddress(ntdll, "NtConnectPort");
    g_ntdll.NtRequestWaitReplyPort = (PFN_NtRequestWaitReplyPort)GetProcAddress(ntdll, "NtRequestWaitReplyPort");
    g_ntdll.NtSetIoCompletion = (PFN_NtSetIoCompletion)GetProcAddress(ntdll, "NtSetIoCompletion");
    g_ntdll.NtQueueApcThread = (PFN_NtQueueApcThread)GetProcAddress(ntdll, "NtQueueApcThread");
    return g_ntdll.NtConnectPort != NULL && g_ntdll.NtRequestWaitReplyPort != NULL &&
           g_ntdll.NtSetIoCompletion != NULL && g_ntdll.NtQueueApcThread != NULL;
}

/* Keep this module loaded for the life of the process (see ON WINDOWS 2000):
   one more reference, never released. */
extern HMODULE g_exwsockModule;                    /* exwsock.c */

static void NlaPinModule(void)
{
    WCHAR path[260];
    if (g_modulePinned || g_exwsockModule == NULL)
        return;
    if (GetModuleFileNameW(g_exwsockModule, path, sizeof(path) / sizeof(path[0])) != 0 && LoadLibraryW(path) != NULL)
        g_modulePinned = TRUE;
}

/*===========================================================================
  The connection to the service (XP: ghLPCPort and the mapped sections).
===========================================================================*/

/* AttemptStartNLAService: start the service that runs NLA and wait while it
   starts. 0, or the Winsock error the lookup fails with. */
static DWORD NlaStartService(void)
{
    static const WCHAR serviceName[] = { 'E','x','W','2','k','S','e','r','v','i','c','e','A','c','c','o','u','n','t',
                                         'H','o','s','t', 0 };
    PVOID manager, service;
    DWORD result = 0;
    int quickRetries = 5;

    manager = OpenSCManagerW(NULL, NULL, EXWS_SC_MANAGER_CONNECT_ENUMERATE);
    if (manager == NULL)
        return (GetLastError() == EXWS_ERROR_ACCESS_DENIED) ? EXWS_WSAEACCES : EXWS_WSASYSNOTREADY;
    service = OpenServiceW(manager, serviceName, EXWS_SERVICE_QUERY_STATUS_START);
    if (service == NULL) {
        result = (GetLastError() == EXWS_ERROR_ACCESS_DENIED) ? EXWS_WSAEACCES : EXWS_WSASYSNOTREADY;
        CloseServiceHandle(manager);
        return result;
    }
    if (!StartServiceW(service, 0, NULL)) {
        if (GetLastError() != EXWS_ERROR_SERVICE_ALREADY_RUNNING)
            result = EXWS_WSASYSNOTREADY;
    } else {
        EXWS_SERVICE_STATUS status;
        result = EXWS_WSASYSNOTREADY;
        while (QueryServiceStatus(service, &status)) {
            if (status.dwCurrentState != EXWS_SERVICE_START_PENDING) {
                if (status.dwCurrentState == EXWS_SERVICE_RUNNING)
                    result = 0;
                break;
            }
            if (quickRetries > 0 && SwitchToThread()) {
                quickRetries--;
            } else {
                quickRetries = 0;
                Sleep(500);
            }
        }
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return result;
}

/* Connect to \NLAPublicPort, offering version 1.0; the service answers with
   the header section, duplicated into this process. */
static NTSTATUS NlaConnectToService(HANDLE *headerSection)
{
    static const WCHAR portName[] = EXNLA_PUBLIC_PORT_NAME;
    EXWS_UNICODE_STRING name;
    EXWS_SECURITY_QOS qos;
    EXNLA_CONNECT_INFORMATION information;
    ULONG informationLength = sizeof(information);
    NTSTATUS status;

    name.Buffer = (PWSTR)portName;
    name.Length = (USHORT)(sizeof(portName) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(portName);
    qos.Length = sizeof(qos);
    qos.ImpersonationLevel = EXWS_SECURITY_ANONYMOUS;
    qos.ContextTrackingMode = EXWS_SECURITY_DYNAMIC_TRACKING;
    qos.EffectiveOnly = FALSE;
    NlaZeroMemory(&information, sizeof(information));
    information.Signature = EXNLA_MESSAGE_SIGNATURE;
    information.MajorVersion = EXNLA_PROTOCOL_MAJOR_VERSION;
    information.MinorVersion = EXNLA_PROTOCOL_MINOR_VERSION;
    status = g_ntdll.NtConnectPort(&g_servicePort, &name, &qos, NULL, NULL, NULL, &information, &informationLength);
    *headerSection = (HANDLE)(ULONG_PTR)information.HeaderSectionHandle;
    return status;
}

/* CleanupLPCConnection: a lookup no longer needs the connection; the last
   one closes it and lets the sections go. */
static void NlaReleaseService(void)
{
    EnterCriticalSection(&g_serviceLock);
    g_servicePortUsers--;
    if (g_servicePortUsers == 0 && g_servicePort != NULL) {
        if (g_header != NULL)
            UnmapViewOfFile(g_header);
        if (g_headerSection != NULL)
            CloseHandle(g_headerSection);
        if (g_networks != NULL)
            UnmapViewOfFile(g_networks);
        if (g_networksSection != NULL)
            CloseHandle(g_networksSection);
        if (g_lengthyNetworks != NULL)
            UnmapViewOfFile(g_lengthyNetworks);
        if (g_lengthySection != NULL)
            CloseHandle(g_lengthySection);
        g_header = NULL;
        g_headerSection = NULL;
        g_networks = NULL;
        g_networksSection = NULL;
        g_lengthyNetworks = NULL;
        g_lengthySection = NULL;
        g_lengthySerial = 0;
        g_networksSerial = 0;
        CloseHandle(g_servicePort);
        g_servicePort = NULL;
    }
    LeaveCriticalSection(&g_serviceLock);
}

/* A request on the connection, the message prepared as XP's are. */
static void NlaPrepareMessage(EXNLA_MESSAGE *message, ULONG request)
{
    NlaZeroMemory(message, sizeof(*message));
    message->Header.DataLength = EXNLA_MESSAGE_DATA_LENGTH;
    message->Header.TotalLength = EXNLA_MAX_MESSAGE_LENGTH;
    message->Signature = EXNLA_MESSAGE_SIGNATURE;
    message->Request = request;
}

/* GetMachineNetworks: give the lookup a fresh copy of the networks the
   service publishes (the LUP_DEEP data for a LUP_DEEP lookup). A section is
   mapped anew only when the service's serial number moved on -- or, for a
   LUP_DEEP lookup's begin, always, so that its checks are made now. */
static INT NlaGetMachineNetworks(NLA_LOOKUP *lookup, BOOL beginning)
{
    BOOL lengthy = (lookup->ControlFlags & EXWS_LUP_DEEP) != 0;
    ULONG serial;

    lookup->Current.MachineNetworks = NULL;
    lookup->Current.CurrentMachineNetwork = NULL;
    lookup->Current.MachineNetworkCount = 0;
    lookup->Current.MachineNetworkIndex = 0;

    EnterCriticalSection(&g_serviceLock);
    if (g_header == NULL) {
        LeaveCriticalSection(&g_serviceLock);
        SetLastError(EXWS_WSASYSNOTREADY);
        return -1;
    }
    do {
        const EXNLA_NETWORKS_DATA *data;
        ULONG mappedSerial;
        serial = g_header->SerialNumber;
        if (lookup->Current.MachineNetworks != NULL) {
            NlaFree(lookup->Current.MachineNetworks);
            lookup->Current.MachineNetworks = NULL;
            lookup->Current.CurrentMachineNetwork = NULL;
            lookup->Current.MachineNetworkCount = 0;
        }
        mappedSerial = lengthy ? g_lengthySerial : g_networksSerial;
        if ((lengthy && beginning) || mappedSerial != serial) {
            EXNLA_MESSAGE message;
            HANDLE section;
            const EXNLA_NETWORKS_DATA *view;
            NlaPrepareMessage(&message, !lengthy ? EXNLA_REQUEST_NETWORKS_SECTION
                                                 : (beginning ? EXNLA_REQUEST_LENGTHY_NETWORKS_REFRESH
                                                              : EXNLA_REQUEST_LENGTHY_NETWORKS_SECTION));
            if (g_ntdll.NtRequestWaitReplyPort(g_servicePort, &message.Header, &message.Header) != 0 ||
                message.Status != EXWS_STATUS_SUCCESS) {
                LeaveCriticalSection(&g_serviceLock);
                SetLastError(EXWS_WSASYSNOTREADY);
                return -1;
            }
            section = (HANDLE)(ULONG_PTR)message.ReturnedHandle;
            view = (const EXNLA_NETWORKS_DATA *)MapViewOfFile(section, EXWS_FILE_MAP_READ, 0, 0, 0);
            if (view == NULL) {
                CloseHandle(section);
                LeaveCriticalSection(&g_serviceLock);
                SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
                return -1;
            }
            if (!lengthy) {
                if (g_networks != NULL) {
                    UnmapViewOfFile(g_networks);
                    CloseHandle(g_networksSection);
                }
                g_networksSection = section;
                g_networksSerial = serial;
                g_networks = view;
            } else {
                if (g_lengthyNetworks != NULL) {
                    UnmapViewOfFile(g_lengthyNetworks);
                    CloseHandle(g_lengthySection);
                }
                g_lengthySection = section;
                g_lengthyNetworks = view;
                g_lengthySerial = serial;
            }
        }
        data = lengthy ? g_lengthyNetworks : g_networks;
        lookup->Current.MachineNetworkCount = data->NetworkCount;
        if (data->NetworkCount != 0) {
            lookup->Current.MachineNetworks = (BYTE *)NlaAllocate(data->RecordBytes);
            if (lookup->Current.MachineNetworks == NULL) {
                LeaveCriticalSection(&g_serviceLock);
                SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
                return -1;
            }
            NlaCopyMemory(lookup->Current.MachineNetworks, (const BYTE *)data + sizeof(EXNLA_NETWORKS_DATA),
                          data->RecordBytes);
            lookup->Current.CurrentMachineNetwork = (EXNLA_NETWORK_RECORD *)lookup->Current.MachineNetworks;
        }
        lookup->SerialNumber = serial;
    } while (serial != g_header->SerialNumber);         /* changed meanwhile: again */
    LeaveCriticalSection(&g_serviceLock);
    SetLastError(0);
    return 0;
}

/* GetUserNetworks: the user's own friendly names (HKCU), read until the key
   holds still. XP compares with the time it read first and so loops
   forever once the key is written during a read; the time is taken anew
   for each pass here. */
static INT NlaGetUserNetworks(NLA_LOOKUP *lookup)
{
    FILETIME before;

    lookup->Current.UserNetworks = NULL;
    lookup->Current.UserNetworkCount = 0;
    lookup->Current.UserNetworkIndex = 0;
    if (lookup->UserKey == NULL) {
        EXWS_HKEY currentUser = NULL;
        if (RegOpenCurrentUser(EXWS_KEY_READ, &currentUser) != EXWS_ERROR_SUCCESS) {
            SetLastError(EXWS_WSAEACCES);
            return -1;
        }
        if (RegCreateKeyExA(currentUser, EXNLA_FRIENDLY_NAMES_KEY, 0, (LPSTR)"REG_SZ", 0, EXWS_KEY_READ, NULL,
                            &lookup->UserKey, NULL) != EXWS_ERROR_SUCCESS) {
            RegCloseKey(currentUser);
            lookup->UserKey = NULL;
            return 0;                       /* no key, no friendly names (XP) */
        }
        RegCloseKey(currentUser);
    }
    before.dwLowDateTime = 0;
    before.dwHighDateTime = 0;
    if (RegQueryInfoKeyA(lookup->UserKey, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                         &lookup->UserKeyWriteTime) == EXWS_ERROR_SUCCESS)
        before = lookup->UserKeyWriteTime;

    for (;;) {
        DWORD values = 0;
        if (lookup->Current.UserNetworks != NULL) {
            NlaFree(lookup->Current.UserNetworks);
            lookup->Current.UserNetworks = NULL;
            lookup->Current.UserNetworkCount = 0;
        }
        if (RegQueryInfoKeyA(lookup->UserKey, NULL, NULL, NULL, NULL, NULL, NULL, &values, NULL, NULL, NULL,
                             NULL) == EXWS_ERROR_SUCCESS && values != 0) {
            ULONG index;
            lookup->Current.UserNetworks = (NLA_USER_NETWORK *)NlaAllocate(values * sizeof(NLA_USER_NETWORK));
            if (lookup->Current.UserNetworks == NULL) {
                RegCloseKey(lookup->UserKey);
                lookup->UserKey = NULL;
                SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
                return -1;
            }
            lookup->Current.UserNetworkCount = values;
            for (index = 0; index < values; index++) {
                NLA_USER_NETWORK *entry = &lookup->Current.UserNetworks[index];
                DWORD type = 0;
                entry->NameLength = 0xFF;                       /* characters, as XP asks */
                if (RegEnumValueW(lookup->UserKey, index, entry->Name, &entry->NameLength, NULL, &type, NULL,
                                  NULL) == EXWS_ERROR_SUCCESS && type == EXWS_REG_SZ) {
                    entry->Present = TRUE;
                    entry->NameLength++;                        /* with the terminating zero */
                    entry->FriendlyNameBytes = 0xFF;            /* bytes, as XP asks */
                    if (RegQueryValueExW(lookup->UserKey, entry->Name, NULL, NULL, (BYTE *)entry->FriendlyName,
                                         &entry->FriendlyNameBytes) != EXWS_ERROR_SUCCESS)
                        entry->FriendlyNameBytes = 0;
                } else {
                    entry->NameLength = 0;
                }
            }
        }
        if (RegQueryInfoKeyA(lookup->UserKey, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                             &lookup->UserKeyWriteTime) != EXWS_ERROR_SUCCESS ||
            (before.dwLowDateTime == lookup->UserKeyWriteTime.dwLowDateTime &&
             before.dwHighDateTime == lookup->UserKeyWriteTime.dwHighDateTime))
            return 0;
        before = lookup->UserKeyWriteTime;            /* written meanwhile: read again */
    }
}

/*===========================================================================
  Lookups.
===========================================================================*/

/* NSP routines are counted while they run, so that the last NSPCleanup can
   wait for them (XP: gWSM_NSPCallRef). */
static BOOL NlaEnterCall(void)
{
    InterlockedIncrement(&g_callsInProgress);
    if (g_startupCount >= 1)
        return TRUE;
    InterlockedDecrement(&g_callsInProgress);
    SetLastError(EXWS_WSANOTINITIALISED);
    return FALSE;
}

static void NlaLeaveCall(void)
{
    InterlockedDecrement(&g_callsInProgress);
}

/* AcquireLookupHandle: a lookup of this provider, locked; WSA_INVALID_HANDLE
   otherwise. */
static BOOL NlaAcquireLookup(NLA_LOOKUP *lookup)
{
    if (lookup != NULL && lookup->Signature == EXNLA_MESSAGE_SIGNATURE) {
        EnterCriticalSection(&lookup->Lock);
        return TRUE;
    }
    SetLastError(EXWS_WSA_INVALID_HANDLE);
    return FALSE;
}

/* ChangeDiscernable: bit 0 -- the networks changed since the lookup read
   them; bit 1 -- the user's friendly names did. */
static ULONG NlaChangeDiscernable(NLA_LOOKUP *lookup)
{
    ULONG changes = (lookup->SerialNumber != g_header->SerialNumber) ? 1u : 0u;
    FILETIME written;
    if (lookup->UserKey != NULL &&
        RegQueryInfoKeyA(lookup->UserKey, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &written) ==
            EXWS_ERROR_SUCCESS &&
        (lookup->UserKeyWriteTime.dwHighDateTime != written.dwHighDateTime ||
         lookup->UserKeyWriteTime.dwLowDateTime != written.dwLowDateTime))
        changes |= 2u;
    return changes;
}

/* WSM_NSPLookupServiceEndInternal: cancel the lookup's notification at the
   service, release the connection and everything the lookup holds. */
static void NlaEndLookup(NLA_LOOKUP *lookup)
{
    EXNLA_MESSAGE message;
    ExWsockNsQueryRelease(&lookup->OwnerQuery);   /* nothing of this lookup stays current */
    NlaPrepareMessage(&message, EXNLA_REQUEST_CANCEL_NOTIFY);
    message.QueryIdentifier = (ULONG)(ULONG_PTR)lookup;
    g_ntdll.NtRequestWaitReplyPort(g_servicePort, &message.Header, &message.Header);
    NlaReleaseService();
    if (lookup->UserKey != NULL)
        RegCloseKey(lookup->UserKey);
    NlaFree(lookup->Previous.UserNetworks);
    NlaFree(lookup->Current.UserNetworks);
    NlaFree(lookup->Previous.MachineNetworks);
    NlaFree(lookup->Current.MachineNetworks);
    NlaFree(lookup->ServiceInstanceName);
    EnterCriticalSection(&g_lookupsLock);
    lookup->Links.Blink->Flink = lookup->Links.Flink;
    lookup->Links.Flink->Blink = lookup->Links.Blink;
    LeaveCriticalSection(&g_lookupsLock);
    lookup->Signature = 0;
    LeaveCriticalSection(&lookup->Lock);
    DeleteCriticalSection(&lookup->Lock);
    NlaFree(lookup);
}

/* NSPLookupServiceBegin. */
static INT WINAPI NlaLookupServiceBegin(EXWS_GUID *providerId, EXWS_QUERYSET *restrictions,
                                        EXWS_SERVICE_CLASS_INFO *classInfo, DWORD controlFlags, HANDLE *lookupOut)
{
    NLA_LOOKUP *lookup;
    DWORD error;
    ULONG index;
    (void)classInfo;

    if (!NlaEnterCall())
        return -1;
    if (providerId == NULL || !NlaGuidEqual(providerId, &kNlaProviderId)) {
        NlaLeaveCall();
        SetLastError(EXWS_WSASERVICE_NOT_FOUND);
        return -1;
    }
    if (restrictions == NULL || restrictions->dwSize < sizeof(EXWS_QUERYSET) || lookupOut == NULL)
        goto invalid;
    if (restrictions->lpServiceClassId != NULL && !NlaGuidEqual(restrictions->lpServiceClassId, &kNlaServiceClassId)) {
        NlaLeaveCall();
        SetLastError(EXWS_WSASERVICE_NOT_FOUND);
        return -1;
    }
    /* No part, or every part (LUP_RETURN_ALL), means NLA's three parts. */
    if ((controlFlags & EXWS_LUP_RETURN_ALL) == EXWS_LUP_RETURN_ALL || (controlFlags & EXWS_LUP_RETURN_ALL) == 0)
        controlFlags = (controlFlags & ~EXWS_LUP_RETURN_ALL) | EXWS_NLA_RETURN_PARTS;
    if (controlFlags & EXWS_NLA_REFUSED_FLAGS)
        goto invalid;
    if (controlFlags & EXWS_LUP_CONTAINERS) {
        NlaLeaveCall();
        SetLastError(EXWS_WSANO_DATA);
        return -1;
    }
    if ((controlFlags & EXWS_NLA_RETURN_PARTS) == 0)
        goto invalid;
    if (restrictions->lpszServiceInstanceName != NULL && (controlFlags & EXWS_LUP_RETURN_NAME) == 0)
        goto invalid;                       /* a name to match, but names not asked for */
    controlFlags &= ~EXWS_NLA_IGNORED_FLAGS;
    *lookupOut = NULL;
    if (restrictions->lpafpProtocols != NULL) {
        if (restrictions->dwNumberOfProtocols == 0)
            goto invalid;
        for (index = 0; index < restrictions->dwNumberOfProtocols; index++) {
            const EXWS_AFPROTOCOLS *protocol = &restrictions->lpafpProtocols[index];
            if ((protocol->iAddressFamily != EXWS_AF_INET && protocol->iAddressFamily != EXWS_AF_UNSPEC &&
                 protocol->iAddressFamily != EXWS_AF_ATM) ||
                (protocol->iProtocol != EXWS_IPPROTO_TCP && protocol->iProtocol != EXWS_IPPROTO_UDP))
                goto invalid;
        }
    }

    lookup = (NLA_LOOKUP *)NlaAllocate(sizeof(NLA_LOOKUP));
    if (lookup == NULL) {
        NlaLeaveCall();
        SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
        return -1;
    }
    NlaInitializeList(&lookup->Links);
    lookup->Signature = EXNLA_MESSAGE_SIGNATURE;
    lookup->ControlFlags = controlFlags;

    /* The connection to the service, once per process. */
    EnterCriticalSection(&g_serviceLock);
    if (g_servicePort == NULL) {
        HANDLE headerSection = NULL;
        if (NlaConnectToService(&headerSection) != 0) {
            DWORD startError = NlaStartService();
            if (startError != 0) {
                LeaveCriticalSection(&g_serviceLock);
                NlaFree(lookup);
                NlaLeaveCall();
                SetLastError(startError);
                return -1;
            }
            if (NlaConnectToService(&headerSection) != 0) {
                LeaveCriticalSection(&g_serviceLock);
                NlaFree(lookup);
                NlaLeaveCall();
                SetLastError(EXWS_WSASYSNOTREADY);
                return -1;
            }
        }
        if (g_header != NULL) {
            UnmapViewOfFile(g_header);
            g_header = NULL;
        }
        if (g_headerSection != NULL)
            CloseHandle(g_headerSection);
        g_headerSection = headerSection;
        g_header = (const EXNLA_NETWORKS_HEADER *)MapViewOfFile(headerSection, EXWS_FILE_MAP_READ, 0, 0, 0);
        if (g_header == NULL) {
            CloseHandle(g_servicePort);
            g_servicePort = NULL;
            if (g_headerSection != NULL) {
                CloseHandle(g_headerSection);
                g_headerSection = NULL;
            }
            LeaveCriticalSection(&g_serviceLock);
            NlaFree(lookup);
            NlaLeaveCall();
            SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
            return -1;
        }
    }
    g_servicePortUsers++;
    LeaveCriticalSection(&g_serviceLock);

    if (NlaGetMachineNetworks(lookup, TRUE) == -1 || NlaGetUserNetworks(lookup) == -1) {
        error = GetLastError();
        goto failed;
    }
    if (restrictions->lpszServiceInstanceName != NULL) {
        /* XP copies at most 0xFE characters and may leave the copy
           unterminated; the copy is always terminated here. */
        SIZE_T characters = NlaWideLength(restrictions->lpszServiceInstanceName) + 1;
        if (characters > 0xFE)
            characters = 0xFE;
        lookup->ServiceInstanceName = (WCHAR *)NlaAllocate(characters * sizeof(WCHAR));
        if (lookup->ServiceInstanceName == NULL) {
            error = EXWS_ERROR_NOT_ENOUGH_MEMORY;
            goto failed;
        }
        NlaCopyMemory(lookup->ServiceInstanceName, restrictions->lpszServiceInstanceName,
                      (characters - 1) * sizeof(WCHAR));
        lookup->ServiceInstanceName[characters - 1] = 0;
    }
    InitializeCriticalSection(&lookup->Lock);
    *lookupOut = (HANDLE)lookup;
    EnterCriticalSection(&g_lookupsLock);
    lookup->Links.Flink = g_lookups.Flink;
    lookup->Links.Blink = &g_lookups;
    g_lookups.Flink->Blink = &lookup->Links;
    g_lookups.Flink = &lookup->Links;
    LeaveCriticalSection(&g_lookupsLock);
    NlaLeaveCall();
    SetLastError(0);
    return 0;

failed:
    if (lookup->UserKey != NULL) {
        RegCloseKey(lookup->UserKey);
        NlaFree(lookup->Current.UserNetworks);
    }
    NlaFree(lookup->Current.MachineNetworks);
    NlaFree(lookup->ServiceInstanceName);
    NlaFree(lookup);
    NlaReleaseService();
    NlaLeaveCall();
    SetLastError(error);
    return -1;

invalid:
    NlaLeaveCall();
    SetLastError(EXWS_WSAEINVAL);
    return -1;
}

/*---------------------------------------------------------------------------
  The enumeration's filters.
---------------------------------------------------------------------------*/

/* FilterDuplicateNames: a lookup that asks only for names (or only for
   comments) gets each name (comment) once. The machine networks after the
   current one with the current one's name are skipped, and so are the
   second and later user names that match. Kept as XP has it: the user list
   is compared up to the current enumeration's count of user names, and once
   one match is found every later match counts as a duplicate. XP reads past
   the end of the previous enumeration's (shorter) list that way; the bound
   here is also that list's own length. */
static void NlaFilterDuplicateNames(NLA_LOOKUP *lookup, NLA_NETWORK_SET *set)
{
    ULONG parts = lookup->ControlFlags & EXWS_NLA_RETURN_PARTS;
    BOOL byName = (parts == EXWS_LUP_RETURN_NAME);
    BOOL byComment = (parts == EXWS_LUP_RETURN_COMMENT);
    EXNLA_NETWORK_RECORD *current = set->CurrentMachineNetwork;
    ULONG comparedUserNames = lookup->Current.UserNetworkCount;
    BOOL matched;
    ULONG index, later;

    if (!byName && !byComment)
        return;
    if (comparedUserNames > set->UserNetworkCount)
        comparedUserNames = set->UserNetworkCount;

    if (set->MachineNetworkIndex < set->MachineNetworkCount) {
        const WCHAR *key = byName ? NlaRecordName(current) : NlaRecordComment(current);
        EXNLA_NETWORK_RECORD *record = current;
        for (later = set->MachineNetworkIndex + 1; later < set->MachineNetworkCount; later++) {
            record = NlaNextRecord(record);
            if (record->Skip == 0 &&
                NlaCompareWide(key, byName ? NlaRecordName(record) : NlaRecordComment(record)) == 0)
                record->Skip = 1;
        }
        matched = FALSE;
        for (index = set->UserNetworkIndex; index < set->UserNetworkCount; index++) {
            NLA_USER_NETWORK *entry = &set->UserNetworks[index];
            if (NlaCompareWide(key, byName ? entry->Name : entry->FriendlyName) == 0 && !entry->Reported &&
                !entry->Duplicate) {
                if (matched)
                    entry->Duplicate = TRUE;
                else
                    matched = TRUE;
            }
        }
    }
    matched = FALSE;
    for (index = set->UserNetworkIndex; index < set->UserNetworkCount; index++) {
        const WCHAR *key = byName ? set->UserNetworks[index].Name : set->UserNetworks[index].FriendlyName;
        for (later = index + 1; later < comparedUserNames; later++) {
            NLA_USER_NETWORK *entry = &set->UserNetworks[later];
            if (NlaCompareWide(key, byName ? entry->Name : entry->FriendlyName) == 0 && !entry->Reported &&
                !entry->Duplicate) {
                if (matched)
                    entry->Duplicate = TRUE;
                else
                    matched = TRUE;
            }
        }
    }
}

/* FilterAndFlushPreviousSkip: bring a set to the next network to report --
   past machine networks that have none of the parts asked for or are
   marked to skip, past user names already reported or duplicated, past
   whatever is not the lookup's service instance name -- and, once per call
   with LUP_FLUSHPREVIOUS, past the network the program could not take.
   -1 with WSAEINVAL when LUP_FLUSHPREVIOUS finds nothing to skip. */
static INT NlaSkipNetworks(NLA_LOOKUP *lookup, NLA_NETWORK_SET *set, ULONG *flags)
{
    for (;;) {
        EXNLA_NETWORK_RECORD *record;
        while ((record = set->CurrentMachineNetwork) != NULL) {
            ULONG parts = 0;
            if (record->NameOffset != 0)
                parts = EXWS_LUP_RETURN_NAME;
            if (record->CommentOffset != 0)
                parts |= EXWS_LUP_RETURN_COMMENT;
            if (record->BlobOffset != 0)
                parts |= EXWS_LUP_RETURN_BLOB;
            if ((lookup->ControlFlags & parts) == 0 || record->Skip != 0) {
                NlaAdvanceMachineNetwork(set);
                continue;
            }
            break;
        }
        if (set->UserNetworks != NULL) {
            while (set->UserNetworkIndex < set->UserNetworkCount) {
                const NLA_USER_NETWORK *entry = &set->UserNetworks[set->UserNetworkIndex];
                if (entry->Present && !entry->Reported && !entry->Duplicate)
                    break;
                set->UserNetworkIndex++;
            }
        }
        if ((*flags & EXWS_LUP_RETURN_NAME) && lookup->ServiceInstanceName != NULL) {
            if (record != NULL && NlaCompareWide(lookup->ServiceInstanceName, NlaRecordName(record)) != 0) {
                NlaAdvanceMachineNetwork(set);
                continue;
            }
            if (set->UserNetworks != NULL && set->UserNetworkIndex < set->UserNetworkCount &&
                NlaCompareWide(lookup->ServiceInstanceName,
                               set->UserNetworks[set->UserNetworkIndex].Name) != 0) {
                set->UserNetworkIndex++;
                continue;
            }
        }
        if ((*flags & EXWS_LUP_FLUSHPREVIOUS) == 0)
            return 0;
        if (set->CurrentMachineNetwork == NULL) {
            if (set->UserNetworkIndex >= set->UserNetworkCount) {
                SetLastError(EXWS_WSAEINVAL);
                return -1;
            }
            set->UserNetworkIndex++;
        } else {
            NlaAdvanceMachineNetwork(set);
        }
        *flags &= ~EXWS_LUP_FLUSHPREVIOUS;
    }
}

/* CheckFriendlyNameChange: did a network's friendly name change between the
   previous enumeration (oldRecord) and now (newRecord, NULL when the network
   is gone)? A record without a comment takes the user's friendly name for
   its name, if any. A change marks the new record changed. */
static BOOL NlaFriendlyNameChanged(NLA_LOOKUP *lookup, const EXNLA_NETWORK_RECORD *oldRecord,
                                   EXNLA_NETWORK_RECORD *newRecord)
{
    const WCHAR *oldName = NULL, *newName = NULL;
    ULONG oldLength, newLength = 0;
    ULONG index;

    if ((lookup->ControlFlags & EXWS_LUP_RETURN_COMMENT) == 0)
        return FALSE;
    oldLength = oldRecord->CommentBytes / sizeof(WCHAR);
    if (oldLength != 0)
        oldName = NlaRecordComment(oldRecord);
    if (newRecord != NULL) {
        newLength = newRecord->CommentBytes / sizeof(WCHAR);
        if (newLength != 0)
            newName = NlaRecordComment(newRecord);
    }
    if (oldName == NULL || newName == NULL) {
        const WCHAR *networkName = NlaRecordName(oldRecord);
        if (oldName == NULL) {
            for (index = 0; index < lookup->Previous.UserNetworkCount; index++)
                if (NlaCompareWide(lookup->Previous.UserNetworks[index].Name, networkName) == 0)
                    break;
            if (index < lookup->Previous.UserNetworkCount) {
                oldName = lookup->Previous.UserNetworks[index].FriendlyName;
                oldLength = lookup->Previous.UserNetworks[index].FriendlyNameBytes;
            }
        }
        if (newName == NULL) {
            for (index = 0; index < lookup->Current.UserNetworkCount; index++) {
                if (NlaCompareWide(lookup->Current.UserNetworks[index].Name, networkName) == 0) {
                    if (newRecord == NULL) {
                        /* The network is gone, the user's name for it stays:
                           that name is reported as changed. */
                        lookup->Current.UserNetworks[index].Changed = TRUE;
                        return TRUE;
                    }
                    break;
                }
            }
            if (index < lookup->Current.UserNetworkCount) {
                newName = lookup->Current.UserNetworks[index].FriendlyName;
                newLength = lookup->Current.UserNetworks[index].FriendlyNameBytes;
            }
        }
    }
    if (oldName != NULL) {
        if (newName != NULL && oldLength == newLength && NlaCompareWideCount(oldName, newName, oldLength) == 0)
            return FALSE;
    } else if (newName == NULL) {
        return FALSE;                                     /* no friendly name either time */
    }
    if (newRecord == NULL)
        return FALSE;
    newRecord->Changed = 1;
    return TRUE;
}

/* TagNetworkAlreadyReturned: a network that is the same as before is not
   reported again; the user names that are its name count as reported. */
static void NlaTagReported(EXNLA_NETWORK_RECORD *record, NLA_USER_NETWORK *userNetworks, ULONG count)
{
    const WCHAR *name = NlaRecordName(record);
    ULONG index;
    record->Skip = 1;
    for (index = 0; index < count; index++)
        if (NlaCompareWide(userNetworks[index].Name, name) == 0)
            userNetworks[index].Reported = TRUE;
}

/* memcmp() == 0 */
static BOOL NlaSameBytes(const BYTE *left, const BYTE *right, ULONG bytes)
{
    for (; bytes != 0; bytes--)
        if (*left++ != *right++)
            return FALSE;
    return TRUE;
}

/* strcmp() == 0 */
static BOOL NlaSameAnsi(const CHAR *left, const CHAR *right)
{
    while (*left != 0 && *left == *right) {
        left++;
        right++;
    }
    return *left == *right;
}

/* Compare one network of the previous enumeration (oldRecord) with the
   current networks, from the current set's position on, as XP does (the
   part of WSM_NSPLookupServiceNext that reports changes):
     * the same network unchanged  -- the current one is tagged, not to be
                                      reported again;
     * the same network changed    -- the current one is marked changed, to
                                      be reported with RESULT_IS_CHANGED;
     * no current network is it    -- RESULT_IS_DELETED is returned, unless
                                      the user still names it (that name is
                                      then reported as changed).
   With blobs asked for, networks are the same when they are on the same
   adapter (NLA_INTERFACE) -- without one, when they have the same name;
   with names only, when they have the same name. With comments only, XP
   compares the friendly name with every current network and reports the
   old one as deleted. */
static ULONG NlaCompareWithCurrent(NLA_LOOKUP *lookup, EXNLA_NETWORK_RECORD *oldRecord)
{
    ULONG flags = lookup->ControlFlags;
    ULONG count = lookup->Current.MachineNetworkCount;
    EXNLA_NETWORK_RECORD *record = lookup->Current.CurrentMachineNetwork;
    const WCHAR *oldName = NlaRecordName(oldRecord);
    ULONG oldNameLength = oldRecord->NameBytes / sizeof(WCHAR);
    ULONG index;

    if (record == NULL)
        return EXWS_RESULT_IS_DELETED;

    if (flags & EXWS_LUP_RETURN_BLOB) {
        const CHAR *oldAdapter = NlaRecordAdapterName(oldRecord);
        for (index = 0;;) {
            if (record->Skip == 0) {
                BOOL sameName = (oldNameLength == record->NameBytes / sizeof(WCHAR) &&
                                 NlaCompareWideCount(oldName, NlaRecordName(record), oldNameLength) == 0);
                const CHAR *adapter = NlaRecordAdapterName(record);
                if (oldAdapter == NULL) {
                    if (sameName) {
                        if (adapter != NULL)
                            record->Changed = 1;                     /* now on an adapter */
                        else if (!NlaFriendlyNameChanged(lookup, oldRecord, record))
                            NlaTagReported(record, lookup->Current.UserNetworks,
                                           lookup->Current.UserNetworkCount);
                        return 0;
                    }
                } else if (adapter == NULL) {
                    if (sameName) {
                        record->Changed = 1;                         /* no longer on an adapter */
                        return 0;
                    }
                } else if (NlaSameAnsi(oldAdapter, adapter)) {
                    if ((flags & EXWS_LUP_RETURN_NAME) && !sameName)
                        record->Changed = 1;                         /* renamed */
                    else if (!NlaFriendlyNameChanged(lookup, oldRecord, record)) {
                        if (oldRecord->BlobBytes == record->BlobBytes &&
                            NlaSameBytes((const BYTE *)oldRecord + oldRecord->BlobOffset,
                                         (const BYTE *)record + record->BlobOffset, record->BlobBytes))
                            NlaTagReported(record, lookup->Current.UserNetworks,
                                           lookup->Current.UserNetworkCount);
                        else
                            record->Changed = 1;                     /* its blobs changed */
                    }
                    return 0;
                }
            }
            if (++index >= count)
                break;
            record = NlaNextRecord(record);
        }
    } else if (flags & EXWS_LUP_RETURN_NAME) {
        for (index = 0;;) {
            if (record->Skip == 0 && oldNameLength == record->NameBytes / sizeof(WCHAR) &&
                NlaCompareWideCount(oldName, NlaRecordName(record), oldNameLength) == 0) {
                if (!NlaFriendlyNameChanged(lookup, oldRecord, record))
                    NlaTagReported(record, lookup->Current.UserNetworks, lookup->Current.UserNetworkCount);
                return 0;
            }
            if (++index >= count)
                break;
            record = NlaNextRecord(record);
        }
    } else if (flags & EXWS_LUP_RETURN_COMMENT) {
        for (index = 0;;) {
            if (record->Skip == 0 && !NlaFriendlyNameChanged(lookup, oldRecord, record))
                NlaTagReported(record, lookup->Current.UserNetworks, lookup->Current.UserNetworkCount);
            if (++index >= count)
                break;
            record = NlaNextRecord(record);
        }
    } else {
        return 0;
    }
    return NlaFriendlyNameChanged(lookup, oldRecord, NULL) ? 0 : EXWS_RESULT_IS_DELETED;
}

/*---------------------------------------------------------------------------
  The results.
---------------------------------------------------------------------------*/

/* Report the set's current machine network to the program: name, comment
   (the record's friendly name, else the user's for that name) and blob as
   asked for, at the sizes XP computes -- including XP's room for a user's
   friendly name, twice its byte count. WSAEFAULT with the size needed when
   the buffer is too small; the network then stays the next one. */
static INT NlaReportMachineNetwork(NLA_LOOKUP *lookup, NLA_NETWORK_SET *set, ULONG flags, ULONG resultFlags,
                                   DWORD *bufferLength, EXWS_QUERYSET *results)
{
    EXNLA_NETWORK_RECORD *record = set->CurrentMachineNetwork;
    const WCHAR *name = NlaRecordName(record);
    const WCHAR *userFriendlyName = NULL;
    ULONG userFriendlyNameBytes = 0;
    BOOL namedByUser = FALSE;
    ULONG nameBytes, commentBytes, blobBytes, total, index;
    BYTE *next;

    for (index = 0; index < lookup->Current.UserNetworkCount; index++) {
        NLA_USER_NETWORK *entry = &lookup->Current.UserNetworks[index];
        if (NlaCompareWide(entry->Name, name) == 0) {
            namedByUser = TRUE;
            entry->Reported = TRUE;
            if ((flags & EXWS_LUP_RETURN_COMMENT) && record->CommentBytes == 0) {
                userFriendlyName = entry->FriendlyName;
                userFriendlyNameBytes = entry->FriendlyNameBytes;
            }
        }
    }
    /* A network new to this enumeration that the user named before under a
       name not yet matched counts as changed. */
    if (namedByUser && resultFlags == EXWS_RESULT_IS_ADDED && record->BlobOffset != 0) {
        for (index = 0; index < lookup->Previous.UserNetworkCount; index++) {
            const NLA_USER_NETWORK *entry = &lookup->Previous.UserNetworks[index];
            if (NlaCompareWide(entry->Name, name) == 0 && !entry->Reported) {
                resultFlags = EXWS_RESULT_IS_CHANGED;
                break;
            }
        }
    }

    nameBytes = (flags & EXWS_LUP_RETURN_NAME) ? record->NameBytes : 0;
    commentBytes = (flags & EXWS_LUP_RETURN_COMMENT) ? record->CommentBytes + userFriendlyNameBytes * 2 : 0;
    blobBytes = (flags & EXWS_LUP_RETURN_BLOB) ? record->BlobBytes + sizeof(EXWS_BLOB) + 3 : 0;
    total = sizeof(EXWS_QUERYSET) + nameBytes + commentBytes + blobBytes;
    if (*bufferLength < total) {
        *bufferLength = total;
        LeaveCriticalSection(&lookup->Lock);
        NlaLeaveCall();
        SetLastError(EXWS_WSAEFAULT);
        return -1;
    }
    *bufferLength = total;
    NlaZeroMemory(results, total);
    results->dwSize = total;
    next = (BYTE *)results + sizeof(EXWS_QUERYSET);
    if (flags & EXWS_LUP_RETURN_NAME) {
        results->lpszServiceInstanceName = (WCHAR *)next;
        NlaCopyMemory(next, name, record->NameBytes);
        next += record->NameBytes;
    }
    if (flags & EXWS_LUP_RETURN_COMMENT) {
        if (record->CommentBytes != 0) {
            results->lpszComment = (WCHAR *)next;
            NlaCopyMemory(next, NlaRecordComment(record), record->CommentBytes);
            next += record->CommentBytes;
        } else if (userFriendlyName != NULL) {
            results->lpszComment = (WCHAR *)next;
            NlaCopyMemory(next, userFriendlyName, userFriendlyNameBytes * 2);
            next += userFriendlyNameBytes * 2;
        }
    }
    if ((flags & EXWS_LUP_RETURN_BLOB) && record->BlobBytes != 0) {
        EXWS_BLOB *blob = (EXWS_BLOB *)(((ULONG_PTR)next + 3) & ~(ULONG_PTR)3);
        results->lpBlob = blob;
        blob->cbSize = record->BlobBytes;
        blob->pBlobData = (BYTE *)(blob + 1);
        NlaCopyMemory(blob->pBlobData, (const BYTE *)record + record->BlobOffset, record->BlobBytes);
    }
    results->dwOutputFlags = resultFlags;
    NlaAdvanceMachineNetwork(set);
    LeaveCriticalSection(&lookup->Lock);
    NlaLeaveCall();
    return 0;
}

/* Report the set's current user network (a friendly name the user gave a
   network that is not among the machine's networks now). XP points
   lpszComment at an empty string even when it has no room for one; the
   comment stays NULL then. */
static INT NlaReportUserNetwork(NLA_LOOKUP *lookup, NLA_NETWORK_SET *set, ULONG flags, ULONG resultFlags,
                                DWORD *bufferLength, EXWS_QUERYSET *results)
{
    const NLA_USER_NETWORK *entry = &set->UserNetworks[set->UserNetworkIndex];
    ULONG nameBytes = (flags & EXWS_LUP_RETURN_NAME) ? entry->NameLength * sizeof(WCHAR) : 0;
    ULONG commentBytes = (flags & EXWS_LUP_RETURN_COMMENT) ? entry->FriendlyNameBytes * 2 : 0;
    ULONG total = nameBytes + sizeof(EXWS_QUERYSET) + commentBytes;
    WCHAR *next;

    if (total > *bufferLength) {
        *bufferLength = total;
        LeaveCriticalSection(&lookup->Lock);
        NlaLeaveCall();
        SetLastError(EXWS_WSAEFAULT);
        return -1;
    }
    *bufferLength = total;
    NlaZeroMemory(results, total);
    results->dwSize = total;
    next = (WCHAR *)((BYTE *)results + sizeof(EXWS_QUERYSET));
    if (flags & EXWS_LUP_RETURN_NAME) {
        results->lpszServiceInstanceName = next;
        NlaCopyWide(next, entry->Name);
        next += entry->NameLength;
    }
    if ((flags & EXWS_LUP_RETURN_COMMENT) && entry->FriendlyNameBytes != 0) {
        results->lpszComment = next;
        NlaCopyWide(next, entry->FriendlyName);
    }
    results->dwOutputFlags = resultFlags;
    set->UserNetworkIndex++;
    LeaveCriticalSection(&lookup->Lock);
    NlaLeaveCall();
    return 0;
}

/* The lookup reported everything and the networks (or the user's names)
   changed since: what it reported becomes the previous enumeration, and it
   reads the networks anew. On failure everything is put back as it was --
   the enumeration stays ended -- and the error is returned. */
static DWORD NlaRefreshLookup(NLA_LOOKUP *lookup)
{
    EXNLA_NETWORK_RECORD *record;
    DWORD error;
    ULONG index;

    lookup->Previous.MachineNetworks = lookup->Current.MachineNetworks;
    lookup->Previous.CurrentMachineNetwork = (EXNLA_NETWORK_RECORD *)lookup->Current.MachineNetworks;
    lookup->Previous.MachineNetworkCount = lookup->Current.MachineNetworkCount;
    lookup->Previous.MachineNetworkIndex = 0;
    for (record = lookup->Previous.CurrentMachineNetwork, index = 0; record != NULL; record = NlaNextRecord(record)) {
        record->Skip = 0;
        record->Changed = 0;
        if (++index >= lookup->Previous.MachineNetworkCount)
            break;
    }
    if (NlaGetMachineNetworks(lookup, FALSE) == -1) {
        error = GetLastError();
        NlaFree(lookup->Current.MachineNetworks);
        lookup->Current.MachineNetworks = lookup->Previous.MachineNetworks;
        lookup->Current.CurrentMachineNetwork = NULL;
        lookup->Current.MachineNetworkCount = lookup->Previous.MachineNetworkCount;
        lookup->Current.MachineNetworkIndex = lookup->Previous.MachineNetworkCount;
        lookup->Previous.MachineNetworks = NULL;
        lookup->Previous.CurrentMachineNetwork = NULL;
        lookup->Previous.MachineNetworkCount = 0;
        return error;
    }
    lookup->Previous.UserNetworks = lookup->Current.UserNetworks;
    lookup->Previous.UserNetworkCount = lookup->Current.UserNetworkCount;
    lookup->Previous.UserNetworkIndex = 0;
    for (index = 0; lookup->Previous.UserNetworks != NULL && index < lookup->Previous.UserNetworkCount; index++) {
        lookup->Previous.UserNetworks[index].Duplicate = FALSE;
        lookup->Previous.UserNetworks[index].Changed = FALSE;
    }
    if (NlaGetUserNetworks(lookup) == -1) {
        error = GetLastError();
        if (lookup->Previous.MachineNetworks != NULL) {
            NlaFree(lookup->Current.MachineNetworks);
            lookup->Current.MachineNetworks = lookup->Previous.MachineNetworks;
            lookup->Current.CurrentMachineNetwork = NULL;
            lookup->Current.MachineNetworkCount = lookup->Previous.MachineNetworkCount;
            lookup->Previous.MachineNetworks = NULL;
            lookup->Previous.CurrentMachineNetwork = NULL;
            lookup->Previous.MachineNetworkCount = 0;
            lookup->SerialNumber--;                /* the change stays to be seen */
        }
        lookup->Current.UserNetworks = lookup->Previous.UserNetworks;
        lookup->Current.UserNetworkCount = lookup->Previous.UserNetworkCount;
        lookup->Current.UserNetworkIndex = lookup->Previous.UserNetworkCount;
        lookup->Previous.UserNetworks = NULL;
        lookup->Previous.UserNetworkCount = 0;
        return error;
    }
    return 0;
}

/* Next fails (WSA_E_NO_MORE or an error; never WSAEFAULT, after which
   Winsock stays on the provider anyway). Windows XP's ws2_32 comes back to
   this provider at the lookup's next call once a change notification was
   asked for; on Windows 2000 the provider keeps the lookup on itself now
   (exwsock_nsquery.c). Unlocks the lookup and ends the call. */
static INT NlaFailNext(NLA_LOOKUP *lookup, DWORD error)
{
    if (lookup->ChangeNotificationRequested)
        ExWsockNsQueryKeepProvider(&lookup->OwnerQuery);
    LeaveCriticalSection(&lookup->Lock);
    NlaLeaveCall();
    SetLastError(error);
    return -1;
}

/* NSPLookupServiceNext: one network per call. After the enumeration ended,
   a later call reports what changed since -- the networks gone
   (RESULT_IS_DELETED), changed (RESULT_IS_CHANGED) and new
   (RESULT_IS_ADDED) -- or WSA_E_NO_MORE when nothing did. Exported to the
   module so that WSANSPIoctl can tell this provider's lookups by it
   (exwsock_nsquery.c). */
INT WINAPI ExWsockNlaLookupServiceNext(HANDLE lookupHandle, DWORD controlFlags, DWORD *bufferLength,
                                       EXWS_QUERYSET *results)
{
    NLA_LOOKUP *lookup = (NLA_LOOKUP *)lookupHandle;
    NLA_NETWORK_SET *chosen = NULL;
    ULONG flags = 0;                                /* parts to report, and LUP_FLUSHPREVIOUS */
    ULONG resultFlags = 0;
    ULONG effective;
    DWORD error;

    if (!NlaEnterCall())
        return -1;
    if (bufferLength == NULL) {
        NlaLeaveCall();
        SetLastError(EXWS_WSAEINVAL);
        return -1;
    }
    if (!NlaAcquireLookup(lookup)) {
        NlaLeaveCall();
        return -1;
    }
    if (controlFlags & EXWS_LUP_FLUSHPREVIOUS) {
        flags = EXWS_LUP_FLUSHPREVIOUS;
        controlFlags &= ~EXWS_LUP_FLUSHPREVIOUS;
    }
    if ((controlFlags & EXWS_LUP_RETURN_ALL) == EXWS_LUP_RETURN_ALL)
        controlFlags = (controlFlags & ~EXWS_LUP_RETURN_ALL) | EXWS_NLA_RETURN_PARTS;
    if (controlFlags & ~EXWS_NLA_RETURN_PARTS)
        return NlaFailNext(lookup, EXWS_WSAEINVAL);
    effective = lookup->ControlFlags;
    if (controlFlags != 0)
        effective &= controlFlags;
    flags |= effective;

    if (lookup->Current.CurrentMachineNetwork == NULL &&
        lookup->Current.UserNetworkIndex >= lookup->Current.UserNetworkCount &&
        lookup->Previous.CurrentMachineNetwork == NULL &&
        lookup->Previous.UserNetworkIndex >= lookup->Previous.UserNetworkCount) {
        /* Everything reported: the previous enumeration is done with. */
        NlaFree(lookup->Previous.MachineNetworks);
        lookup->Previous.MachineNetworks = NULL;
        lookup->Previous.CurrentMachineNetwork = NULL;
        lookup->Previous.MachineNetworkCount = 0;
        lookup->Previous.MachineNetworkIndex = 0;
        NlaFree(lookup->Previous.UserNetworks);
        lookup->Previous.UserNetworks = NULL;
        lookup->Previous.UserNetworkCount = 0;
        lookup->Previous.UserNetworkIndex = 0;
        if (!lookup->EnumerationEnded || NlaChangeDiscernable(lookup) == 0) {
            lookup->EnumerationEnded = TRUE;
            return NlaFailNext(lookup, EXWS_WSA_E_NO_MORE);
        }
        error = NlaRefreshLookup(lookup);
        if (error != 0)
            return NlaFailNext(lookup, error);
        lookup->EnumerationEnded = FALSE;
    }

    /* The previous enumeration's networks first: those gone are reported
       as deleted; comparing marks the current ones changed or reported. */
    NlaFilterDuplicateNames(lookup, &lookup->Current);
    if (lookup->Previous.CurrentMachineNetwork != NULL) {
        NlaFilterDuplicateNames(lookup, &lookup->Previous);
        for (;;) {
            EXNLA_NETWORK_RECORD *oldRecord;
            if (NlaSkipNetworks(lookup, &lookup->Previous, &flags) == -1)
                goto failed;
            oldRecord = lookup->Previous.CurrentMachineNetwork;
            if (oldRecord == NULL)
                break;
            resultFlags = NlaCompareWithCurrent(lookup, oldRecord);
            if (resultFlags != 0) {
                chosen = &lookup->Previous;
                break;
            }
            NlaAdvanceMachineNetwork(&lookup->Previous);
            if (lookup->Previous.CurrentMachineNetwork == NULL)
                break;
        }
    }
    /* Then the current networks not reported yet. */
    if (chosen == NULL && lookup->Current.CurrentMachineNetwork != NULL) {
        if (NlaSkipNetworks(lookup, &lookup->Current, &flags) == -1)
            goto failed;
        if (lookup->Current.CurrentMachineNetwork != NULL) {
            resultFlags = lookup->Current.CurrentMachineNetwork->Changed ? EXWS_RESULT_IS_CHANGED
                                                                         : EXWS_RESULT_IS_ADDED;
            chosen = &lookup->Current;
        }
    }
    if (chosen != NULL)
        return NlaReportMachineNetwork(lookup, chosen, flags, resultFlags, bufferLength, results);

    /* Then the user's names: those of the previous enumeration no longer
       there are deleted (as XP: once the current names are all looked at,
       the enumeration simply ends) ... */
    if (lookup->Previous.UserNetworks != NULL) {
        do {
            const NLA_USER_NETWORK *oldEntry;
            ULONG position;
            if (NlaSkipNetworks(lookup, &lookup->Previous, &flags) == -1)
                goto failed;
            if (lookup->Previous.UserNetworkIndex >= lookup->Previous.UserNetworkCount)
                break;
            position = lookup->Current.UserNetworkIndex;
            if (position >= lookup->Current.UserNetworkCount)
                break;
            oldEntry = &lookup->Previous.UserNetworks[lookup->Previous.UserNetworkIndex];
            if ((flags & EXWS_LUP_RETURN_NAME) == 0) {
                if (lookup->ControlFlags & EXWS_LUP_RETURN_COMMENT) {
                    for (; position < lookup->Current.UserNetworkCount; position++) {
                        NLA_USER_NETWORK *entry = &lookup->Current.UserNetworks[position];
                        if (!entry->Duplicate && NlaCompareWide(oldEntry->FriendlyName, entry->FriendlyName) == 0) {
                            entry->Duplicate = TRUE;
                            break;
                        }
                    }
                    if (position >= lookup->Current.UserNetworkCount)
                        resultFlags = EXWS_RESULT_IS_DELETED;
                }
            } else {
                for (; position < lookup->Current.UserNetworkCount; position++) {
                    NLA_USER_NETWORK *entry = &lookup->Current.UserNetworks[position];
                    if (!entry->Duplicate && entry->Present && NlaCompareWide(oldEntry->Name, entry->Name) == 0) {
                        if (NlaCompareWide(oldEntry->FriendlyName, entry->FriendlyName) == 0)
                            entry->Duplicate = TRUE;           /* unchanged: not reported again */
                        else
                            entry->Changed = TRUE;
                        break;
                    }
                }
                if (position >= lookup->Current.UserNetworkCount)
                    resultFlags = EXWS_RESULT_IS_DELETED;
            }
            if (resultFlags != 0) {
                chosen = &lookup->Previous;
                break;
            }
            lookup->Previous.UserNetworkIndex++;
        } while (lookup->Previous.UserNetworkIndex < lookup->Previous.UserNetworkCount);
    }
    /* ... and the current ones not reported yet: new or changed. */
    if (chosen == NULL && lookup->Current.UserNetworks != NULL) {
        if (NlaSkipNetworks(lookup, &lookup->Current, &flags) == -1)
            goto failed;
        if (lookup->Current.UserNetworkIndex < lookup->Current.UserNetworkCount) {
            resultFlags = lookup->Current.UserNetworks[lookup->Current.UserNetworkIndex].Changed
                              ? EXWS_RESULT_IS_CHANGED
                              : EXWS_RESULT_IS_ADDED;
            chosen = &lookup->Current;
        }
    }
    if (chosen != NULL)
        return NlaReportUserNetwork(lookup, chosen, flags, resultFlags, bufferLength, results);

    lookup->EnumerationEnded = TRUE;
    return NlaFailNext(lookup, EXWS_WSA_E_NO_MORE);

failed:
    return NlaFailNext(lookup, GetLastError());
}

/* NSPLookupServiceEnd. */
static INT WINAPI NlaLookupServiceEnd(HANDLE lookupHandle)
{
    NLA_LOOKUP *lookup = (NLA_LOOKUP *)lookupHandle;
    if (!NlaEnterCall())
        return -1;
    if (!NlaAcquireLookup(lookup)) {
        NlaLeaveCall();
        return -1;
    }
    NlaEndLookup(lookup);
    NlaLeaveCall();
    SetLastError(0);
    return 0;
}

/*---------------------------------------------------------------------------
  Change notification (NSPIoctl, SIO_NSP_NOTIFY_CHANGE).
---------------------------------------------------------------------------*/

/* NspApcCallback: the APC the service queues to the program's thread runs
   this, which calls the program's completion routine as Winsock does. */
static VOID WINAPI NlaApcDispatcher(PVOID routine, PVOID overlapped, PVOID error)
{
    ((EXWS_COMPLETION_ROUTINE)routine)((DWORD)(ULONG_PTR)error, 0, (EXWS_OVERLAPPED *)overlapped, 0);
}

/* RequestChangeNotification: ask the service to complete the notification
   when the networks (or the user's friendly names) change. 0 when the
   service completed it at once, ERROR_IO_PENDING when it will later, or the
   error. Called with the lookup locked. */
static DWORD NlaRequestChangeNotification(NLA_LOOKUP *lookup, EXWS_COMPLETION *completion, EXWS_THREAD_ID *threadId)
{
    EXNLA_MESSAGE message;

    NlaPrepareMessage(&message, (lookup->ControlFlags & EXWS_LUP_DEEP) | EXNLA_REQUEST_NOTIFY_CHANGE);
    message.SerialNumber = lookup->SerialNumber;
    message.QueryIdentifier = (ULONG)(ULONG_PTR)lookup;
    message.UserKeyHandle = (ULONG)(ULONG_PTR)lookup->UserKey;
    message.UserKeyWriteTimeLow = lookup->UserKeyWriteTime.dwLowDateTime;
    message.UserKeyWriteTimeHigh = lookup->UserKeyWriteTime.dwHighDateTime;
    if (completion != NULL) {
        message.CompletionType = completion->Type;
        switch (completion->Type) {
        case EXNLA_NOTIFY_HWND:
            message.CompletionHandle = (ULONG)(ULONG_PTR)completion->Parameters.WindowMessage.hWnd;
            message.CompletionArgument1 = completion->Parameters.WindowMessage.uMsg;
            message.CompletionArgument2 = (ULONG)completion->Parameters.WindowMessage.context;
            break;
        case EXNLA_NOTIFY_EVENT:
            completion->Parameters.Event.lpOverlapped->Internal = (ULONG_PTR)EXWS_STATUS_PENDING;
            message.CompletionHandle = (ULONG)(ULONG_PTR)completion->Parameters.Event.lpOverlapped->hEvent;
            message.ClientOverlapped = (ULONG)(ULONG_PTR)completion->Parameters.Event.lpOverlapped;
            break;
        case EXNLA_NOTIFY_PORT:
            completion->Parameters.Port.lpOverlapped->Internal = (ULONG_PTR)EXWS_STATUS_PENDING;
            message.CompletionHandle = (ULONG)(ULONG_PTR)completion->Parameters.Port.lpOverlapped->hEvent;
            message.CompletionArgument1 = (ULONG)completion->Parameters.Port.Key;
            message.CompletionArgument2 = (ULONG)(ULONG_PTR)completion->Parameters.Port.hPort;
            message.ClientOverlapped = (ULONG)(ULONG_PTR)completion->Parameters.Port.lpOverlapped;
            break;
        case EXNLA_NOTIFY_APC:
            completion->Parameters.Apc.lpOverlapped->Internal = (ULONG_PTR)EXWS_STATUS_PENDING;
            message.CompletionHandle = (ULONG)(ULONG_PTR)threadId->ThreadHandle;
            message.CompletionArgument1 = (ULONG)(ULONG_PTR)completion->Parameters.Apc.lpfnCompletionProc;
            message.CompletionArgument2 = (ULONG)(ULONG_PTR)NlaApcDispatcher;
            message.ClientOverlapped = (ULONG)(ULONG_PTR)completion->Parameters.Apc.lpOverlapped;
            break;
        default:
            return EXWS_WSAEINVAL;
        }
    }
    if (g_ntdll.NtRequestWaitReplyPort(g_servicePort, &message.Header, &message.Header) != 0)
        return EXWS_WSASYSNOTREADY;
    switch (message.Status) {
    case EXWS_STATUS_SUCCESS:                return 0;
    case EXWS_STATUS_PENDING:                return EXWS_ERROR_IO_PENDING;
    case EXWS_STATUS_NO_MEMORY:              return EXWS_ERROR_NOT_ENOUGH_MEMORY;
    case EXWS_STATUS_DEVICE_NOT_READY:       return EXWS_WSASYSNOTREADY;
    case EXWS_STATUS_ADDRESS_ALREADY_EXISTS: return EXWS_WSAEALREADY;
    default:                                 return EXWS_WSAEINVAL;
    }
}

/* A program's WSAOVERLAPPED must be readable and writable. */
static BOOL NlaBadOverlapped(EXWS_OVERLAPPED *overlapped)
{
    return IsBadReadPtr(overlapped, sizeof(EXWS_OVERLAPPED)) || IsBadWritePtr(overlapped, sizeof(EXWS_OVERLAPPED));
}

/* NSPIoctl (WSM_NSPIoctl). SIO_NSP_NOTIFY_CHANGE only: without a completion
   it waits for the change; NSP_NOTIFY_IMMEDIATELY answers at once
   (WSAEWOULDBLOCK: nothing changed yet); the other completions are
   completed at once when the lookup's data is already old, else by the
   service later. Exported to the module for WSANSPIoctl
   (exwsock_nsquery.c). */
INT WINAPI ExWsockNlaIoctl(HANDLE lookupHandle, DWORD controlCode, PVOID inputBuffer, DWORD inputLength,
                           PVOID outputBuffer, DWORD outputLength, DWORD *bytesReturned,
                           EXWS_COMPLETION *completion, EXWS_THREAD_ID *threadId)
{
    NLA_LOOKUP *lookup = (NLA_LOOKUP *)lookupHandle;
    DWORD error = 0;
    (void)inputBuffer; (void)inputLength; (void)outputBuffer; (void)outputLength;

    if (!NlaEnterCall())
        return -1;
    *bytesReturned = 0;
    if (!NlaAcquireLookup(lookup)) {
        NlaLeaveCall();
        return -1;
    }
    if (controlCode != EXWS_SIO_NSP_NOTIFY_CHANGE) {
        LeaveCriticalSection(&lookup->Lock);
        error = EXWS_WSAEOPNOTSUPP;
    } else if (completion == NULL) {
        /* Block until the networks change. */
        if (NlaChangeDiscernable(lookup) != 0) {
            LeaveCriticalSection(&lookup->Lock);
        } else {
            EXWS_OVERLAPPED overlapped;
            EXWS_COMPLETION waitCompletion;
            NlaZeroMemory(&overlapped, sizeof(overlapped));
            overlapped.hEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
            if (overlapped.hEvent == NULL) {
                LeaveCriticalSection(&lookup->Lock);
                error = EXWS_ERROR_NOT_ENOUGH_MEMORY;
            } else {
                waitCompletion.Type = EXNLA_NOTIFY_EVENT;
                waitCompletion.Parameters.Event.lpOverlapped = &overlapped;
                error = NlaRequestChangeNotification(lookup, &waitCompletion, threadId);
                LeaveCriticalSection(&lookup->Lock);
                if (error == EXWS_ERROR_IO_PENDING) {
                    WaitForSingleObject(overlapped.hEvent, EXWS_INFINITE);
                    error = (overlapped.Internal != 0) ? EXWS_ERROR_OPERATION_ABORTED : 0;
                }
                CloseHandle(overlapped.hEvent);
            }
        }
    } else {
        switch (completion->Type) {
        case EXNLA_NOTIFY_IMMEDIATELY:
            error = (NlaChangeDiscernable(lookup) != 0) ? 0 : EXWS_WSAEWOULDBLOCK;
            LeaveCriticalSection(&lookup->Lock);
            break;

        case EXNLA_NOTIFY_HWND:
            if (!IsWindow(completion->Parameters.WindowMessage.hWnd)) {
                LeaveCriticalSection(&lookup->Lock);
                error = EXWS_WSAEINVAL;
            } else if (NlaChangeDiscernable(lookup) == 0) {
                error = NlaRequestChangeNotification(lookup, completion, threadId);
                LeaveCriticalSection(&lookup->Lock);
            } else {
                LeaveCriticalSection(&lookup->Lock);
                if (!PostMessageA(completion->Parameters.WindowMessage.hWnd, completion->Parameters.WindowMessage.uMsg,
                                  completion->Parameters.WindowMessage.context, 0))
                    error = EXWS_WSAEINVAL;
            }
            break;

        case EXNLA_NOTIFY_EVENT: {
            EXWS_OVERLAPPED *overlapped = completion->Parameters.Event.lpOverlapped;
            if (NlaBadOverlapped(overlapped)) {
                LeaveCriticalSection(&lookup->Lock);
                error = EXWS_WSAEFAULT;
            } else if (!ResetEvent(overlapped->hEvent)) {
                LeaveCriticalSection(&lookup->Lock);
                error = EXWS_WSA_INVALID_HANDLE;
            } else {
                overlapped->InternalHigh = 0;
                if (NlaChangeDiscernable(lookup) == 0) {
                    error = NlaRequestChangeNotification(lookup, completion, threadId);
                    LeaveCriticalSection(&lookup->Lock);
                } else {
                    LeaveCriticalSection(&lookup->Lock);
                    overlapped->Internal = 0;
                    if (!SetEvent(overlapped->hEvent))
                        error = EXWS_WSA_INVALID_HANDLE;
                }
            }
            break;
        }

        case EXNLA_NOTIFY_PORT: {
            EXWS_OVERLAPPED *overlapped = completion->Parameters.Port.lpOverlapped;
            if (NlaBadOverlapped(overlapped)) {
                LeaveCriticalSection(&lookup->Lock);      /* (XP keeps the lookup locked here) */
                error = EXWS_WSAEFAULT;
            } else if (overlapped->hEvent != NULL && !ResetEvent(overlapped->hEvent)) {
                LeaveCriticalSection(&lookup->Lock);
                error = EXWS_WSA_INVALID_HANDLE;
            } else {
                overlapped->InternalHigh = 0;
                if (NlaChangeDiscernable(lookup) == 0) {
                    error = NlaRequestChangeNotification(lookup, completion, threadId);
                    LeaveCriticalSection(&lookup->Lock);
                } else {
                    LeaveCriticalSection(&lookup->Lock);
                    overlapped->Internal = 0;
                    if ((overlapped->hEvent != NULL && !SetEvent(overlapped->hEvent)) ||
                        g_ntdll.NtSetIoCompletion(completion->Parameters.Port.hPort, completion->Parameters.Port.Key,
                                                  overlapped, 0, 0) != 0)
                        error = EXWS_WSA_INVALID_HANDLE;
                }
            }
            break;
        }

        case EXNLA_NOTIFY_APC: {
            EXWS_OVERLAPPED *overlapped = completion->Parameters.Apc.lpOverlapped;
            if (NlaBadOverlapped(overlapped) ||
                IsBadCodePtr((FARPROC)completion->Parameters.Apc.lpfnCompletionProc) || threadId == NULL) {
                LeaveCriticalSection(&lookup->Lock);
                error = EXWS_WSAEFAULT;
            } else {
                overlapped->InternalHigh = 0;
                if (NlaChangeDiscernable(lookup) == 0) {
                    error = NlaRequestChangeNotification(lookup, completion, threadId);
                    LeaveCriticalSection(&lookup->Lock);
                } else {
                    LeaveCriticalSection(&lookup->Lock);
                    overlapped->Internal = 0;
                    if (g_ntdll.NtQueueApcThread(threadId->ThreadHandle, (PVOID)NlaApcDispatcher,
                                                 (PVOID)completion->Parameters.Apc.lpfnCompletionProc, overlapped,
                                                 NULL) != 0)
                        error = EXWS_WSASYSCALLFAILURE;
                }
            }
            break;
        }

        default:
            LeaveCriticalSection(&lookup->Lock);
            error = EXWS_WSAEOPNOTSUPP;
            break;
        }
    }
    NlaLeaveCall();
    if (error == 0)
        return 0;
    SetLastError(error);
    return -1;
}

/* For WSANSPIoctl (exwsock_nsquery.c): Windows XP's ws2_32 marks its own
   lookup object when a change notification was asked for, and then keeps the
   lookup on this provider after it reported everything, so that the next
   WSALookupServiceNext reports the changes. Windows 2000's lookup object has
   no room for the mark; the provider's lookup, which lives as long, keeps it,
   with its link to the Windows 2000 lookup (NlaFailNext uses it). */
void ExWsockNlaNoteChangeNotification(HANDLE lookupHandle, PVOID query, PVOID providerState)
{
    NLA_LOOKUP *lookup = (NLA_LOOKUP *)lookupHandle;
    DWORD error = GetLastError();
    if (NlaAcquireLookup(lookup)) {
        lookup->ChangeNotificationRequested = TRUE;
        lookup->OwnerQuery.Query = query;
        lookup->OwnerQuery.ProviderState = providerState;
        LeaveCriticalSection(&lookup->Lock);
    }
    SetLastError(error);
}

/*---------------------------------------------------------------------------
  Friendly names and service classes.
---------------------------------------------------------------------------*/

/* NSPSetService: name a network -- RNRSERVICE_REGISTER writes the friendly
   name (lpszComment with NLA_FRIENDLY_NAME, else an empty one) under the
   network's name, for the user or, with NLA_ALLUSERS_NETWORK, for all users;
   RNRSERVICE_DELETE removes it. */
static INT WINAPI NlaSetService(EXWS_GUID *providerId, EXWS_SERVICE_CLASS_INFO *classInfo,
                                EXWS_QUERYSET *registration, INT operation, DWORD controlFlags)
{
    static const WCHAR emptyName[] = { 0 };
    EXWS_HKEY key = NULL;
    SIZE_T commentLength = 0;
    BOOL friendly = (controlFlags & EXWS_NLA_FRIENDLY_NAME) != 0;
    DWORD error;
    (void)classInfo;

    if (!NlaEnterCall())
        return -1;
    if (providerId == NULL || !NlaGuidEqual(providerId, &kNlaProviderId)) {
        error = EXWS_WSASERVICE_NOT_FOUND;
        goto done;
    }
    if ((operation != EXWS_RNRSERVICE_REGISTER && operation != EXWS_RNRSERVICE_DELETE) || registration == NULL ||
        registration->dwSize != sizeof(EXWS_QUERYSET) || registration->lpszServiceInstanceName == NULL ||
        registration->lpszServiceInstanceName[0] == 0 ||
        (friendly && (registration->lpszComment == NULL ||
                      (commentLength = NlaWideLength(registration->lpszComment)) == 0)) ||
        registration->lpVersion != NULL || registration->lpszContext != NULL || registration->lpcsaBuffer != NULL ||
        registration->lpBlob != NULL) {
        error = EXWS_WSAEINVAL;
        goto done;
    }
    if (registration->lpServiceClassId != NULL && !NlaGuidEqual(registration->lpServiceClassId, &kNlaServiceClassId)) {
        error = EXWS_WSASERVICE_NOT_FOUND;
        goto done;
    }
    if (controlFlags & EXWS_NLA_ALLUSERS_NETWORK) {
        if (RegCreateKeyExA(EXWS_HKEY_LOCAL_MACHINE, EXNLA_FRIENDLY_NAMES_KEY, 0, (LPSTR)"REG_SZ", 0,
                            EXWS_KEY_WRITE_NAMES, NULL, &key, NULL) != EXWS_ERROR_SUCCESS)
            key = NULL;
    } else {
        EXWS_HKEY currentUser = NULL;
        if (RegOpenCurrentUser(EXWS_KEY_WRITE_NAMES, &currentUser) == EXWS_ERROR_SUCCESS) {
            if (RegCreateKeyExA(currentUser, EXNLA_FRIENDLY_NAMES_KEY, 0, (LPSTR)"REG_SZ", 0, EXWS_KEY_WRITE_NAMES,
                                NULL, &key, NULL) != EXWS_ERROR_SUCCESS)
                key = NULL;
            RegCloseKey(currentUser);
        }
    }
    if (key == NULL) {
        error = EXWS_WSAEACCES;
        goto done;
    }
    if (operation == EXWS_RNRSERVICE_REGISTER) {
        const WCHAR *data = friendly ? registration->lpszComment : emptyName;
        DWORD dataBytes = friendly ? (DWORD)(commentLength * sizeof(WCHAR) + sizeof(WCHAR)) : sizeof(WCHAR);
        error = (RegSetValueExW(key, registration->lpszServiceInstanceName, 0, EXWS_REG_SZ, (const BYTE *)data,
                                dataBytes) == EXWS_ERROR_SUCCESS) ? 0 : EXWS_WSAEACCES;
    } else if (friendly) {
        error = EXWS_WSAEINVAL;                           /* a friendly name is not deleted alone */
    } else {
        error = (RegDeleteValueW(key, registration->lpszServiceInstanceName) == EXWS_ERROR_SUCCESS)
                    ? 0 : EXWS_WSAEACCES;
    }
    RegCloseKey(key);

done:
    NlaLeaveCall();
    SetLastError(error);
    return (error != 0) ? -1 : 0;
}

/* NLA has one service class of its own and keeps no class information. */
static INT WINAPI NlaInstallServiceClass(EXWS_GUID *providerId, EXWS_SERVICE_CLASS_INFO *classInfo)
{
    DWORD error;
    if (!NlaEnterCall())
        return -1;
    if (providerId == NULL || !NlaGuidEqual(providerId, &kNlaProviderId))
        error = EXWS_WSASERVICE_NOT_FOUND;
    else
        error = (classInfo != NULL) ? EXWS_WSAEOPNOTSUPP : EXWS_WSAEINVAL;
    NlaLeaveCall();
    SetLastError(error);
    return -1;
}

static INT WINAPI NlaRemoveServiceClass(EXWS_GUID *providerId, EXWS_GUID *serviceClassId)
{
    DWORD error;
    if (!NlaEnterCall())
        return -1;
    if (providerId == NULL || serviceClassId == NULL)
        error = EXWS_WSAEINVAL;
    else if (NlaGuidEqual(providerId, &kNlaProviderId) && NlaGuidEqual(serviceClassId, &kNlaServiceClassId))
        error = EXWS_WSAEOPNOTSUPP;
    else
        error = EXWS_WSASERVICE_NOT_FOUND;
    NlaLeaveCall();
    SetLastError(error);
    return -1;
}

static INT WINAPI NlaGetServiceClassInfo(EXWS_GUID *providerId, DWORD *bufferSize, EXWS_SERVICE_CLASS_INFO *classInfo)
{
    DWORD error;
    if (!NlaEnterCall())
        return -1;
    if (providerId == NULL || !NlaGuidEqual(providerId, &kNlaProviderId))
        error = EXWS_WSASERVICE_NOT_FOUND;
    else
        error = (bufferSize != NULL && classInfo != NULL) ? EXWS_WSAEOPNOTSUPP : EXWS_WSAEINVAL;
    NlaLeaveCall();
    SetLastError(error);
    return -1;
}

/*---------------------------------------------------------------------------
  Start-up and clean-up.
---------------------------------------------------------------------------*/

/* NSPCleanup: the last one ends every open lookup and lets everything go. */
static INT WINAPI NlaCleanup(EXWS_GUID *providerId)
{
    LONG count;
    if (!NlaEnterCall())
        return -1;
    if (providerId == NULL || !NlaGuidEqual(providerId, &kNlaProviderId)) {
        NlaLeaveCall();
        SetLastError(EXWS_WSASERVICE_NOT_FOUND);
        return -1;
    }
    do {
        count = g_startupCount;
    } while (InterlockedCompareExchange(&g_startupCount, count - 1, count) != count);
    if (count == 1) {
        EXWS_LIST_ENTRY *link;
        ULONG rounds = 0;
        while (g_callsInProgress > 1) {            /* this call is one of them */
            if (!ExSpinWait(&rounds)) {
                /* The program ends, and WSACleanup was called in a DLL's DLL_PROCESS_DETACH: the
                   threads of the other calls have been ended in them, and what the provider has
                   goes with the process. */
                NlaLeaveCall();
                SetLastError(0);
                return 0;
            }
        }
        link = g_lookups.Flink;
        while (link != &g_lookups) {
            NLA_LOOKUP *lookup = (NLA_LOOKUP *)link;
            link = link->Flink;
            EnterCriticalSection(&lookup->Lock);
            NlaEndLookup(lookup);
        }
        HeapDestroy(g_heap);
        g_heap = NULL;
        DeleteCriticalSection(&g_serviceLock);
        DeleteCriticalSection(&g_lookupsLock);
        g_startupCount = -1;
    }
    NlaLeaveCall();
    SetLastError(0);
    return 0;
}

/* NSPStartup (the export ws2_32 looks up in a name space provider's DLL;
   ExWsock.dll is registered for NS_NLA only). Fills the caller's routine
   table -- NSPIoctl only when the table has room for it (Windows XP's
   ws2_32; Windows 2000's has none) -- and, the first time, sets up the
   provider. */
INT WINAPI ExWsockNSPStartup(EXWS_GUID *providerId, EXWS_NSP_ROUTINE *routines)
{
    DWORD tableBytes;
    LONG count;
    ULONG rounds = 0;

    if (providerId == NULL || !NlaGuidEqual(providerId, &kNlaProviderId)) {
        SetLastError(EXWS_WSASERVICE_NOT_FOUND);
        return -1;
    }
    if (routines == NULL) {
        SetLastError(EXWS_WSAEINVAL);
        return -1;
    }
    if (!NlaResolveNtdll()) {
        SetLastError(EXWS_WSASYSNOTREADY);
        return -1;
    }
    tableBytes = (routines->cbSize >= sizeof(EXWS_NSP_ROUTINE)) ? sizeof(EXWS_NSP_ROUTINE)
                                                                : EXWS_NSP_ROUTINE_WITHOUT_IOCTL;
    NlaZeroMemory(routines, tableBytes);
    routines->cbSize = tableBytes;
    routines->dwMajorVersion = 1;

    for (;;) {
        if (InterlockedCompareExchange(&g_startupCount, 0, -1) == -1) {
            /* The first start-up: everything the provider keeps. */
            g_heap = HeapCreate(0, 1, 0);
            if (g_heap == NULL) {
                g_startupCount = -1;
                SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
                return -1;
            }
            InitializeCriticalSection(&g_serviceLock);
            InitializeCriticalSection(&g_lookupsLock);
            NlaInitializeList(&g_lookups);
            g_servicePort = NULL;
            g_servicePortUsers = 0;
            g_header = NULL;
            g_headerSection = NULL;
            g_networks = NULL;
            g_networksSection = NULL;
            g_lengthyNetworks = NULL;
            g_lengthySection = NULL;
            g_networksSerial = 0;
            g_lengthySerial = 0;
            NlaPinModule();
            g_startupCount = 1;
            break;
        }
        while ((count = g_startupCount) == 0) {    /* another thread is starting */
            if (!ExSpinWait(&rounds)) {            /* ... and was ended with the process */
                SetLastError(EXWS_WSASYSNOTREADY);
                return -1;
            }
        }
        if (count != -1 && InterlockedCompareExchange(&g_startupCount, count + 1, count) == count)
            break;
    }
    routines->NSPCleanup = (PVOID)NlaCleanup;
    routines->NSPLookupServiceBegin = (PVOID)NlaLookupServiceBegin;
    routines->NSPLookupServiceNext = (PVOID)ExWsockNlaLookupServiceNext;
    routines->NSPLookupServiceEnd = (PVOID)NlaLookupServiceEnd;
    routines->NSPSetService = (PVOID)NlaSetService;
    routines->NSPInstallServiceClass = (PVOID)NlaInstallServiceClass;
    routines->NSPRemoveServiceClass = (PVOID)NlaRemoveServiceClass;
    routines->NSPGetServiceClassInfo = (PVOID)NlaGetServiceClassInfo;
    if (tableBytes >= sizeof(EXWS_NSP_ROUTINE))
        routines->NSPIoctl = (PVOID)ExWsockNlaIoctl;
    SetLastError(0);
    return 0;
}
