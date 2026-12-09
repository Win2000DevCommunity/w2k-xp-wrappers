/*============================================================================
 * exwsock_icmp.c -- iphlpapi's ICMP echo functions, as Windows XP has them
 *
 * Windows XP moved the ICMP echo ("ping") functions from icmp.dll into
 * iphlpapi.dll: programs written for XP import IcmpCreateFile, IcmpSendEcho,
 * IcmpSendEcho2, IcmpParseReplies and IcmpCloseHandle from iphlpapi (XP's
 * icmp.dll only forwards there), and the IPv6 forms Icmp6CreateFile,
 * Icmp6SendEcho2 and Icmp6ParseReplies exist only there. Windows 2000's
 * iphlpapi has none of them, so such a program does not start ("The procedure
 * entry point IcmpCreateFile could not be located in the dynamic link library
 * iphlpapi.dll"). The augmented iphlpapi forwards each of them here.
 *
 * Ported from Windows XP SP3's iphlpapi.dll 5.1.2600.5512 (with its symbols):
 *   IcmpCreateFile 0x76D64D5E, IcmpCloseHandle 0x76D64D33,
 *   IcmpSendEcho 0x76D64B79, IcmpSendEcho2 0x76D6B73C,
 *   IcmpParseReplies 0x76D64CD6, IcmpParseReplies2 (internal) 0x76D6B6E9,
 *   Icmp6CreateFile 0x76D6B65D, Icmp6SendEcho2 0x76D6B98D,
 *   Icmp6ParseReplies 0x76D6B946, register_icmp 0x76D6BB2D,
 *   do_echo_req 0x76D6BB48, do_echo_rep 0x76D6BC18 (StatusTable 0x76D74DD8).
 * Only the Windows NT path is ported (XP's code keeps a Windows 9x path
 * through wsock32's WsControl, which _Platform never selects on NT).
 *
 * The functions talk to the TCP/IP driver exactly as XP's do: open
 * \Device\Ip (IPv4) or \Device\Ip6 (IPv6) with NtCreateFile, and send the echo
 * request as IOCTL_ICMP_ECHO_REQUEST (0x120000). Windows 2000's tcpip.sys
 * serves that request with the same structures (Windows 2000's own icmp.dll
 * sends it the same way), so the replies are the driver's own. Windows 2000
 * ships no IPv6 stack: Icmp6CreateFile fails as it does on a Windows XP
 * without IPv6 installed (XP's default) -- \Device\Ip6 does not exist.
 *
 * Windows 2000's icmp.dll is the same code but for two places where Windows
 * XP's differs, and those are XP's here:
 *   - a synchronous request that the driver completes later (STATUS_PENDING)
 *     is judged by the status of the I/O (the IO_STATUS_BLOCK), not by the
 *     wait's own result -- Windows 2000's took a successful wait for a
 *     successful request;
 *   - CreateEventA's failure is tested against NULL (Windows 2000's tested
 *     INVALID_HANDLE_VALUE, which CreateEventA never returns).
 *============================================================================*/
#include "excore.h"

/*----------------------------------------------------------------------------
  Native services (ntdll), resolved once through ExCore.
----------------------------------------------------------------------------*/
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } EXWS_UNICODE_STRING;

typedef struct {
    ULONG                Length;
    HANDLE               RootDirectory;
    EXWS_UNICODE_STRING *ObjectName;
    ULONG                Attributes;
    PVOID                SecurityDescriptor;
    PVOID                SecurityQualityOfService;
} EXWS_OBJECT_ATTRIBUTES;

typedef struct { NTSTATUS Status; ULONG_PTR Information; } EXWS_IO_STATUS_BLOCK;

typedef VOID     (WINAPI *PFN_RtlInitUnicodeString)(EXWS_UNICODE_STRING *, PCWSTR);
typedef NTSTATUS (WINAPI *PFN_NtCreateFile)(HANDLE *, ULONG, EXWS_OBJECT_ATTRIBUTES *, EXWS_IO_STATUS_BLOCK *,
                                            LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, EXWS_IO_STATUS_BLOCK *,
                                                     ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtWaitForSingleObject)(HANDLE, BOOLEAN, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE);
typedef ULONG    (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS);

static PFN_RtlInitUnicodeString  g_RtlInitUnicodeString;
static PFN_NtCreateFile          g_NtCreateFile;
static PFN_NtDeviceIoControlFile g_NtDeviceIoControlFile;
static PFN_NtWaitForSingleObject g_NtWaitForSingleObject;
static PFN_NtClose               g_NtClose;
static PFN_RtlNtStatusToDosError g_RtlNtStatusToDosError;

/* All six or none (ntdll exports every one of them on Windows 2000). */
static BOOL ResolveNativeServices(void)
{
    if (g_RtlNtStatusToDosError != NULL) return TRUE;
    g_RtlInitUnicodeString  = (PFN_RtlInitUnicodeString)ExCoreGetNtRoutine("RtlInitUnicodeString");
    g_NtCreateFile          = (PFN_NtCreateFile)ExCoreGetNtRoutine("NtCreateFile");
    g_NtDeviceIoControlFile = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    g_NtWaitForSingleObject = (PFN_NtWaitForSingleObject)ExCoreGetNtRoutine("NtWaitForSingleObject");
    g_NtClose               = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    if (g_RtlInitUnicodeString == NULL || g_NtCreateFile == NULL || g_NtDeviceIoControlFile == NULL ||
        g_NtWaitForSingleObject == NULL || g_NtClose == NULL)
        return FALSE;
    g_RtlNtStatusToDosError = (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    return g_RtlNtStatusToDosError != NULL;
}

/*----------------------------------------------------------------------------
  kernel32.
----------------------------------------------------------------------------*/
typedef struct {
    PVOID DebugInfo; LONG LockCount; LONG RecursionCount;
    HANDLE OwningThread; HANDLE LockSemaphore; ULONG_PTR SpinCount;
} EXWS_CRITICAL_SECTION;

__declspec(dllimport) PVOID  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID  WINAPI LocalFree(PVOID memory);
__declspec(dllimport) HANDLE WINAPI CreateEventA(PVOID attributes, BOOL manualReset, BOOL initialState, LPCSTR name);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI InitializeCriticalSection(EXWS_CRITICAL_SECTION *lock);
__declspec(dllimport) VOID   WINAPI DeleteCriticalSection(EXWS_CRITICAL_SECTION *lock);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(EXWS_CRITICAL_SECTION *lock);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(EXWS_CRITICAL_SECTION *lock);

/*----------------------------------------------------------------------------
  Constants and the driver's structures (the IPv4 echo request is 20 bytes,
  a reply 28, as XP's and Windows 2000's code lays them out).
----------------------------------------------------------------------------*/
#define EXWS_INVALID_HANDLE             ((HANDLE)(LONG_PTR)-1)
#define EXWS_LMEM_FIXED                 0u
#define EXWS_GENERIC_EXECUTE            0x20000000u   /* the access XP opens the device with */
#define EXWS_OBJ_CASE_INSENSITIVE       0x00000040u
#define EXWS_FILE_ATTRIBUTE_NORMAL      0x00000080u
#define EXWS_FILE_SHARE_READ_WRITE      3u
#define EXWS_FILE_OPEN_IF               3u
#define EXWS_IOCTL_ICMP_ECHO_REQUEST    0x00120000u
#define EXWS_STATUS_PENDING             ((NTSTATUS)0x00000103)
#define EXWS_ERROR_GEN_FAILURE          1u            /* do_echo_rep's and register_icmp's error */
#define EXWS_ERROR_NOT_ENOUGH_MEMORY    8u
#define EXWS_ERROR_INSUFFICIENT_BUFFER  122u
#define EXWS_REGISTER_ICMP_FAILED       ((HANDLE)(LONG_PTR)-3)

#define EXWS_ECHO_REQUEST_BYTES         0x14u         /* ICMP_ECHO_REQUEST, options follow   */
#define EXWS_ECHO_REPLY_BYTES           0x1Cu         /* ICMP_ECHO_REPLY                     */
#define EXWS_ECHO6_REQUEST_BYTES        0x40u         /* the IPv6 request, data follows      */
#define EXWS_ECHO6_REPLY_BYTES          0x24u         /* ICMPV6_ECHO_REPLY                   */

/* IP status codes the parsers and do_echo_rep know (ipexport.h). */
#define EXWS_IP_SUCCESS                 0u
#define EXWS_IP_DEST_HOST_UNREACHABLE   11003u
#define EXWS_IP_REQ_TIMED_OUT           11010u
#define EXWS_IP_HOP_LIMIT_EXCEEDED      11013u
#define EXWS_IP_NEGOTIATING_IPSEC       11032u
#define EXWS_IP_STATUS_TABLE_END        11050u       /* IP_GENERAL_FAILURE: the table's end */

/* struct ip_option_information */
typedef struct {
    UCHAR  Ttl, Tos, Flags, OptionsSize;
    UCHAR *OptionsData;
} EXWS_IP_OPTION_INFORMATION;

/* struct icmp_echo_reply (28 bytes): the driver writes Data and
   Options.OptionsData as offsets from the reply's start, and the reply
   count in the first reply's Reserved field; the parsers make pointers of
   the offsets and clear the count. */
typedef struct {
    ULONG                      Address;
    ULONG                      Status;
    ULONG                      RoundTripTime;
    USHORT                     DataSize;
    USHORT                     Reserved;
    PVOID                      Data;
    EXWS_IP_OPTION_INFORMATION Options;
} EXWS_ICMP_ECHO_REPLY;

#define EXWS_PARSE_STATUS_OFFSET        4u            /* ICMP_ECHO_REPLY.Status               */
#define EXWS_ECHO6_STATUS_OFFSET        0x1Cu         /* ICMPV6_ECHO_REPLY.Status             */

/*============================================================================
  Opening the driver.
============================================================================*/
static HANDLE OpenIpDevice(const WCHAR *deviceName)
{
    EXWS_UNICODE_STRING    name;
    EXWS_OBJECT_ATTRIBUTES attributes;
    EXWS_IO_STATUS_BLOCK   ioStatus;
    HANDLE                 device = EXWS_INVALID_HANDLE;
    NTSTATUS               status;

    if (!ResolveNativeServices()) {
        SetLastError(EXWS_ERROR_GEN_FAILURE);
        return EXWS_INVALID_HANDLE;
    }
    g_RtlInitUnicodeString(&name, deviceName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = EXWS_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = g_NtCreateFile(&device, EXWS_GENERIC_EXECUTE, &attributes, &ioStatus, NULL,
                            EXWS_FILE_ATTRIBUTE_NORMAL, EXWS_FILE_SHARE_READ_WRITE, EXWS_FILE_OPEN_IF,
                            0, NULL, 0);
    if (status < 0) {
        SetLastError(g_RtlNtStatusToDosError(status));
        return EXWS_INVALID_HANDLE;
    }
    return device;
}

HANDLE WINAPI ExWsockIcmpCreateFile(void)
{
    static const WCHAR deviceName[] = { '\\','D','e','v','i','c','e','\\','I','p', 0 };
    return OpenIpDevice(deviceName);
}

HANDLE WINAPI ExWsockIcmp6CreateFile(void)
{
    static const WCHAR deviceName[] = { '\\','D','e','v','i','c','e','\\','I','p','6', 0 };
    return OpenIpDevice(deviceName);
}

BOOL WINAPI ExWsockIcmpCloseHandle(HANDLE IcmpHandle)
{
    NTSTATUS status;
    if (!ResolveNativeServices()) {
        SetLastError(EXWS_ERROR_GEN_FAILURE);
        return FALSE;
    }
    status = g_NtClose(IcmpHandle);
    if (status < 0) {
        SetLastError(g_RtlNtStatusToDosError(status));
        return FALSE;
    }
    return TRUE;
}

/*============================================================================
  The reply parsers. Both turn the offsets in each reply into pointers and
  return the number of replies (the first reply's Reserved field, which they
  clear); with no reply, the first reply's Status becomes the thread's last
  error. IcmpParseReplies -- the export, and IcmpSendEcho's -- also reports
  IP_NEGOTIATING_IPSEC as IP_DEST_HOST_UNREACHABLE; the internal form
  IcmpSendEcho2 uses does not.
============================================================================*/
static DWORD ParseReplies(PVOID ReplyBuffer, DWORD ReplySize, BOOL mapNegotiatingIpsec)
{
    EXWS_ICMP_ECHO_REPLY *reply = (EXWS_ICMP_ECHO_REPLY *)ReplyBuffer;
    ULONG count;
    USHORT index;

    if (ReplyBuffer == NULL || ReplySize == 0) return 0;
    if (mapNegotiatingIpsec && reply->Status == EXWS_IP_NEGOTIATING_IPSEC)
        reply->Status = EXWS_IP_DEST_HOST_UNREACHABLE;
    count = reply->Reserved;
    reply->Reserved = 0;
    if (count == 0) {
        SetLastError(reply->Status);
        return 0;
    }
    for (index = 0; index < count; index++, reply++) {
        reply->Data = (BYTE *)reply + (ULONG_PTR)reply->Data;
        reply->Options.OptionsData = (BYTE *)reply + (ULONG_PTR)reply->Options.OptionsData;
    }
    return count;
}

DWORD WINAPI ExWsockIcmpParseReplies(PVOID ReplyBuffer, DWORD ReplySize)
{
    return ParseReplies(ReplyBuffer, ReplySize, TRUE);
}

/* IPv6: the status sits at offset 0x1C of the reply; success is IP_SUCCESS or
   IP_HOP_LIMIT_EXCEEDED (a traceroute's answer), each one reply. */
DWORD WINAPI ExWsockIcmp6ParseReplies(PVOID ReplyBuffer, DWORD ReplySize)
{
    ULONG *status;
    if (ReplyBuffer == NULL || ReplySize == 0) return 0;
    status = (ULONG *)((BYTE *)ReplyBuffer + EXWS_ECHO6_STATUS_OFFSET);
    if (*status == EXWS_IP_NEGOTIATING_IPSEC) *status = EXWS_IP_DEST_HOST_UNREACHABLE;
    if (*status == EXWS_IP_SUCCESS || *status == EXWS_IP_HOP_LIMIT_EXCEEDED) return 1;
    SetLastError(*status);
    return 0;
}

/*============================================================================
  Building the IPv4 request: destination, timeout, options (copied right
  after the 20-byte header), then the data. The block is at least as large
  as the reply buffer (the driver may use it so) and, as XP's, is not zeroed:
  TTL/TOS/flags are left as they are when no options are given -- the driver
  reads them only when OptionsValid is set.
============================================================================*/
static BYTE *BuildEchoRequest(ULONG DestinationAddress, const VOID *RequestData, WORD RequestSize,
                              const EXWS_IP_OPTION_INFORMATION *RequestOptions, DWORD ReplySize,
                              DWORD Timeout, DWORD *requestBytes)
{
    DWORD bytes = (DWORD)RequestSize + EXWS_ECHO_REQUEST_BYTES;
    BYTE *request;
    USHORT dataOffset;
    ULONG i;

    if (RequestOptions != NULL) bytes += RequestOptions->OptionsSize;
    if (bytes < ReplySize) bytes = ReplySize;
    request = (BYTE *)LocalAlloc(EXWS_LMEM_FIXED, bytes);
    if (request == NULL) {
        SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    *(ULONG *)(request + 0)  = DestinationAddress;          /* Address        */
    *(ULONG *)(request + 4)  = Timeout;                     /* Timeout        */
    *(USHORT *)(request + 10) = RequestSize;                /* DataSize       */
    *(USHORT *)(request + 16) = EXWS_ECHO_REQUEST_BYTES;    /* OptionsOffset  */
    if (RequestOptions == NULL) {
        request[12] = 0;                                    /* OptionsValid   */
        request[18] = 0;                                    /* OptionsSize    */
    } else {
        request[12] = 1;
        request[13] = RequestOptions->Ttl;
        request[14] = RequestOptions->Tos;
        request[15] = RequestOptions->Flags;
        request[18] = RequestOptions->OptionsSize;
        for (i = 0; i < RequestOptions->OptionsSize; i++)
            request[EXWS_ECHO_REQUEST_BYTES + i] = RequestOptions->OptionsData[i];
    }
    dataOffset = (USHORT)(request[18] + *(USHORT *)(request + 16));
    *(USHORT *)(request + 8) = dataOffset;                  /* DataOffset     */
    for (i = 0; i < RequestSize; i++)
        request[dataOffset + i] = ((const BYTE *)RequestData)[i];
    *requestBytes = bytes;
    return request;
}

DWORD WINAPI ExWsockIcmpSendEcho(HANDLE IcmpHandle, ULONG DestinationAddress, PVOID RequestData,
                                 WORD RequestSize, EXWS_IP_OPTION_INFORMATION *RequestOptions,
                                 PVOID ReplyBuffer, DWORD ReplySize, DWORD Timeout)
{
    EXWS_IO_STATUS_BLOCK ioStatus;
    DWORD requestBytes = 0, replies = 0;
    HANDLE event;
    NTSTATUS status;
    BYTE *request;

    if (ReplySize < EXWS_ECHO_REPLY_BYTES) {
        SetLastError(EXWS_ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!ResolveNativeServices()) {
        SetLastError(EXWS_ERROR_GEN_FAILURE);
        return 0;
    }
    request = BuildEchoRequest(DestinationAddress, RequestData, RequestSize, RequestOptions, ReplySize,
                               Timeout, &requestBytes);
    if (request == NULL) return 0;
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (event != NULL) {
        status = g_NtDeviceIoControlFile(IcmpHandle, event, NULL, NULL, &ioStatus, EXWS_IOCTL_ICMP_ECHO_REQUEST,
                                         request, requestBytes, ReplyBuffer, ReplySize);
        if (status == EXWS_STATUS_PENDING) {
            g_NtWaitForSingleObject(event, FALSE, NULL);
            status = ioStatus.Status;
        }
        CloseHandle(event);
        if (status != 0)
            SetLastError(g_RtlNtStatusToDosError(status));
        else
            replies = ParseReplies(ReplyBuffer, ReplySize, TRUE);
    }
    LocalFree(request);
    return replies;
}

/* With an event or an APC routine the request completes later: the call
   returns 0 (ERROR_IO_PENDING, from the driver's STATUS_PENDING) and the
   caller parses the replies with IcmpParseReplies. The I/O status block of
   the request is kept in the last 8-byte-aligned 8 bytes of the reply
   buffer, which the driver therefore does not get. */
DWORD WINAPI ExWsockIcmpSendEcho2(HANDLE IcmpHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                  ULONG DestinationAddress, PVOID RequestData, WORD RequestSize,
                                  EXWS_IP_OPTION_INFORMATION *RequestOptions, PVOID ReplyBuffer,
                                  DWORD ReplySize, DWORD Timeout)
{
    BOOL asynchronous = Event != NULL || ApcRoutine != NULL;
    DWORD requestBytes = 0, replies = 0, error;
    EXWS_IO_STATUS_BLOCK *ioStatus;
    HANDLE event;
    NTSTATUS status;
    BYTE *request;

    if (ReplySize < EXWS_ECHO_REPLY_BYTES) {
        SetLastError(EXWS_ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!ResolveNativeServices()) {
        SetLastError(EXWS_ERROR_GEN_FAILURE);
        return 0;
    }
    request = BuildEchoRequest(DestinationAddress, RequestData, RequestSize, RequestOptions, ReplySize,
                               Timeout, &requestBytes);
    if (request == NULL) return 0;

    ioStatus = (EXWS_IO_STATUS_BLOCK *)(((ULONG_PTR)ReplyBuffer + (ReplySize - 8)) & ~(ULONG_PTR)7);
    ReplySize = (DWORD)((ULONG_PTR)ioStatus - (ULONG_PTR)ReplyBuffer);
    if ((ULONG_PTR)ioStatus < (ULONG_PTR)ReplyBuffer || ReplySize < EXWS_ECHO_REPLY_BYTES) {
        error = EXWS_ERROR_INSUFFICIENT_BUFFER;
    } else {
        /* the caller's event (which may be NULL when an APC routine is
           given), or one of the call's own -- whose creation failing ends
           the call with CreateEventA's error */
        if (asynchronous) {
            event = Event;
        } else if ((event = CreateEventA(NULL, FALSE, FALSE, NULL)) == NULL) {
            LocalFree(request);
            return 0;
        }
        status = g_NtDeviceIoControlFile(IcmpHandle, event, ApcRoutine, ApcContext, ioStatus,
                                         EXWS_IOCTL_ICMP_ECHO_REQUEST, request, requestBytes,
                                         ReplyBuffer, ReplySize);
        if (!asynchronous) {
            if (status == EXWS_STATUS_PENDING) {
                g_NtWaitForSingleObject(event, FALSE, NULL);
                status = ioStatus->Status;
            }
            CloseHandle(event);
            if (status == 0) {
                replies = ParseReplies(ReplyBuffer, ReplySize, FALSE);
                LocalFree(request);
                return replies;
            }
        }
        error = g_RtlNtStatusToDosError(status);
    }
    SetLastError(error);
    LocalFree(request);
    return replies;
}

/*============================================================================
  Icmp6SendEcho2: the IPv6 echo. The request (64 bytes, then the data) holds
  the destination and the source SOCKADDR_IN6 from their sin6_port on (26
  bytes each), the timeout, the TTL and the flags of the options; a reply
  needs at least 0x24 bytes. Otherwise as IcmpSendEcho2.
============================================================================*/
DWORD WINAPI ExWsockIcmp6SendEcho2(HANDLE IcmpHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                   const BYTE *SourceAddress, const BYTE *DestinationAddress,
                                   PVOID RequestData, WORD RequestSize,
                                   EXWS_IP_OPTION_INFORMATION *RequestOptions, PVOID ReplyBuffer,
                                   DWORD ReplySize, DWORD Timeout)
{
    BOOL asynchronous = Event != NULL || ApcRoutine != NULL;
    DWORD requestBytes, replies = 0, error;
    EXWS_IO_STATUS_BLOCK *ioStatus;
    HANDLE event;
    NTSTATUS status;
    BYTE *request;
    ULONG i;

    if (ReplySize < EXWS_ECHO6_REPLY_BYTES) {
        SetLastError(EXWS_ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!ResolveNativeServices()) {
        SetLastError(EXWS_ERROR_GEN_FAILURE);
        return 0;
    }
    requestBytes = (DWORD)RequestSize + EXWS_ECHO6_REQUEST_BYTES;
    request = (BYTE *)LocalAlloc(EXWS_LMEM_FIXED, requestBytes);
    if (request == NULL) {
        SetLastError(EXWS_ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    /* XP's layout: the 26 bytes from sin6_port of the destination at 0, of
       the source at 0x1A, then the timeout, the TTL (a byte) and the flags
       (as a ULONG), and the data at 0x40. */
    for (i = 0; i < 26; i++) request[i] = DestinationAddress[2 + i];
    for (i = 0; i < 26; i++) request[0x1A + i] = SourceAddress[2 + i];
    *(ULONG *)(request + 0x34) = Timeout;
    request[0x38] = RequestOptions->Ttl;
    *(ULONG *)(request + 0x3C) = RequestOptions->Flags;
    for (i = 0; i < RequestSize; i++) request[EXWS_ECHO6_REQUEST_BYTES + i] = ((const BYTE *)RequestData)[i];

    ioStatus = (EXWS_IO_STATUS_BLOCK *)(((ULONG_PTR)ReplyBuffer + (ReplySize - 8)) & ~(ULONG_PTR)7);
    ReplySize = (DWORD)((ULONG_PTR)ioStatus - (ULONG_PTR)ReplyBuffer);
    if ((ULONG_PTR)ioStatus < (ULONG_PTR)ReplyBuffer || ReplySize < EXWS_ECHO6_REPLY_BYTES) {
        error = EXWS_ERROR_INSUFFICIENT_BUFFER;
    } else {
        if (asynchronous) {
            event = Event;
        } else if ((event = CreateEventA(NULL, FALSE, FALSE, NULL)) == NULL) {
            LocalFree(request);
            return 0;
        }
        status = g_NtDeviceIoControlFile(IcmpHandle, event, ApcRoutine, ApcContext, ioStatus,
                                         EXWS_IOCTL_ICMP_ECHO_REQUEST, request, requestBytes,
                                         ReplyBuffer, ReplySize);
        if (!asynchronous) {
            if (status == EXWS_STATUS_PENDING) {
                g_NtWaitForSingleObject(event, FALSE, NULL);
                status = ioStatus->Status;
            }
            CloseHandle(event);
            if (status == 0) {
                replies = ExWsockIcmp6ParseReplies(ReplyBuffer, ReplySize);
                LocalFree(request);
                return replies;
            }
        }
        error = g_RtlNtStatusToDosError(status);
    }
    SetLastError(error);
    LocalFree(request);
    return replies;
}

/*============================================================================
  register_icmp / do_echo_req / do_echo_rep -- the older interface the
  ping and tracert of earlier Windows versions used (icmp.dll exports it on
  Windows 2000 too): do_echo_req sends one echo and queues its result under
  the handle; do_echo_rep takes it back and unpacks it.
============================================================================*/
static EXWS_CRITICAL_SECTION g_icmpRequestLock;     /* initialised by ExWsockIcmpAttach */
static BYTE                 *g_icmpRequestHead;     /* the queued results, newest first */

/* A queued result: next, handle, reply buffer, replies, error; the reply
   buffer follows (offset 20). */
#define EXWS_QUEUED_NEXT        0
#define EXWS_QUEUED_HANDLE      1
#define EXWS_QUEUED_REPLY       2
#define EXWS_QUEUED_REPLIES     3
#define EXWS_QUEUED_ERROR       4
#define EXWS_QUEUED_HEADER      20u
#define EXWS_DEFAULT_TTL        32u
#define EXWS_IP_FLAG_DF         0x02u
#define EXWS_DO_ECHO_TIMEOUT_MS 1000u

void ExWsockIcmpAttach(void) { InitializeCriticalSection(&g_icmpRequestLock); }
void ExWsockIcmpDetach(void) { DeleteCriticalSection(&g_icmpRequestLock); }

HANDLE WINAPI ExWsockregister_icmp(void)
{
    HANDLE handle = ExWsockIcmpCreateFile();
    if (handle == EXWS_INVALID_HANDLE) {
        SetLastError(EXWS_ERROR_GEN_FAILURE);
        return EXWS_REGISTER_ICMP_FAILED;
    }
    return handle;
}

DWORD WINAPI ExWsockdo_echo_req(HANDLE handle, ULONG address, PVOID data, int dataSize, UCHAR *optionsData,
                                int optionsSize, int dontFragment, int ttl, int precedence, int typeOfService)
{
    EXWS_IP_OPTION_INFORMATION options;
    DWORD replySize = (DWORD)dataSize + EXWS_ECHO_REPLY_BYTES + (DWORD)optionsSize;
    ULONG_PTR *queued = (ULONG_PTR *)LocalAlloc(EXWS_LMEM_FIXED, replySize + EXWS_QUEUED_HEADER);
    DWORD replies;

    if (queued == NULL) return GetLastError();
    options.Ttl = (UCHAR)(ttl != 0 ? ttl : EXWS_DEFAULT_TTL);
    options.Tos = (UCHAR)((precedence << 4) | (typeOfService & 0xFF));
    options.Flags = (UCHAR)(dontFragment != 0 ? EXWS_IP_FLAG_DF : 0);
    options.OptionsSize = (UCHAR)optionsSize;
    options.OptionsData = optionsData;
    replies = ExWsockIcmpSendEcho(handle, address, data, (WORD)dataSize, &options,
                                  (BYTE *)queued + EXWS_QUEUED_HEADER, replySize, EXWS_DO_ECHO_TIMEOUT_MS);
    queued[EXWS_QUEUED_REPLIES] = replies;
    queued[EXWS_QUEUED_ERROR] = replies == 0 ? GetLastError() : 0;
    queued[EXWS_QUEUED_HANDLE] = (ULONG_PTR)handle;
    queued[EXWS_QUEUED_REPLY] = (ULONG_PTR)((BYTE *)queued + EXWS_QUEUED_HEADER);
    EnterCriticalSection(&g_icmpRequestLock);
    queued[EXWS_QUEUED_NEXT] = (ULONG_PTR)g_icmpRequestHead;
    g_icmpRequestHead = (BYTE *)queued;
    LeaveCriticalSection(&g_icmpRequestLock);
    return 0;
}

/* XP's StatusTable: the IP status of a failed echo and the code do_echo_rep
   reports for it, up to IP_GENERAL_FAILURE, which ends the table. */
static const ULONG kEchoStatusTable[][2] = {
    { 0, 0 }, { 11002, 3 }, { 11003, 3 }, { 11032, 3 }, { 11004, 3 }, { 11013, 11 }, { 11014, 11 },
    { 11015, 12 }, { 11012, 12 }, { 11007, 12 }, { 11001, 12 }, { 11009, 12 }, { 11018, 12 },
    { EXWS_IP_STATUS_TABLE_END, 1 },
};

DWORD WINAPI ExWsockdo_echo_rep(HANDLE handle, PVOID data, int dataCapacity, int *result, int *ttl,
                                int *precedence, int *typeOfService, int *dontFragment, UCHAR *options,
                                int *optionsSize)
{
    ULONG_PTR *queued, *previous = NULL, *rest;
    EXWS_ICMP_ECHO_REPLY *reply;
    ULONG status, error = EXWS_ERROR_GEN_FAILURE, i;

    EnterCriticalSection(&g_icmpRequestLock);
    rest = (ULONG_PTR *)g_icmpRequestHead;
    for (queued = (ULONG_PTR *)g_icmpRequestHead; queued != NULL; queued = (ULONG_PTR *)queued[EXWS_QUEUED_NEXT]) {
        if (queued[EXWS_QUEUED_HANDLE] == (ULONG_PTR)handle) {
            if ((BYTE *)queued == g_icmpRequestHead)
                rest = (ULONG_PTR *)queued[EXWS_QUEUED_NEXT];
            else
                previous[EXWS_QUEUED_NEXT] = queued[EXWS_QUEUED_NEXT];
            break;
        }
        previous = queued;
    }
    g_icmpRequestHead = (BYTE *)rest;
    LeaveCriticalSection(&g_icmpRequestLock);
    if (queued == NULL) {
        SetLastError(EXWS_ERROR_GEN_FAILURE);
        return (DWORD)-1;
    }

    if (queued[EXWS_QUEUED_REPLIES] == 0) {
        status = (ULONG)queued[EXWS_QUEUED_ERROR];
        reply = NULL;
    } else {
        reply = (EXWS_ICMP_ECHO_REPLY *)queued[EXWS_QUEUED_REPLY];
        status = reply->Status;
    }

    if (status == EXWS_IP_SUCCESS) {
        if (reply == NULL || (int)reply->DataSize > dataCapacity)
            goto failed;
        for (i = 0; i < reply->DataSize; i++) ((BYTE *)data)[i] = ((const BYTE *)reply->Data)[i];
        *result = 0;
    } else if (status >= 11000) {
        if (status == EXWS_IP_REQ_TIMED_OUT) {
            error = 0;
            goto failed;
        }
        for (i = 0; kEchoStatusTable[i][0] != EXWS_IP_STATUS_TABLE_END; i++)
            if (kEchoStatusTable[i][0] == status) break;
        if (kEchoStatusTable[i][0] == EXWS_IP_STATUS_TABLE_END)
            goto failed;
        *result = (int)kEchoStatusTable[i][1];
    } else {
        goto failed;
    }

    if (reply != NULL) {
        *dontFragment = reply->Options.Flags != 0;
        *ttl = reply->Options.Ttl;
        *precedence = reply->Options.Tos >> 4;
        *typeOfService = reply->Options.Tos & 0xF;
        if (options != NULL) {
            if (*optionsSize < (int)reply->Options.OptionsSize)
                reply->Options.OptionsSize = (UCHAR)*optionsSize;
            *optionsSize = reply->Options.OptionsSize;
            for (i = 0; i < reply->Options.OptionsSize; i++) options[i] = reply->Options.OptionsData[i];
        }
    }
    LocalFree(queued);
    return 0;

failed:
    LocalFree(queued);
    SetLastError(error);
    return (DWORD)-1;
}
