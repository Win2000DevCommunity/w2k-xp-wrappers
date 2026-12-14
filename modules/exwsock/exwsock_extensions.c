/*===========================================================================
  exwsock_extensions.c -- Windows XP's Microsoft Winsock extension functions
                          ConnectEx and DisconnectEx, and the socket option
                          SO_UPDATE_CONNECT_CONTEXT that goes with them, for
                          Windows 2000's TCP/IP service provider (msafd.dll).

  WHAT PROGRAMS EXPECT
  --------------------
  Windows XP's base service provider (mswsock.dll) answers
  WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) from a table of seven GUIDs:
  AcceptEx, GetAcceptExSockaddrs, TransmitFile -- which Windows 2000's
  msafd.dll answers too -- and TransmitPackets, ConnectEx, DisconnectEx and
  WSARecvMsg, for which Windows 2000 answers WSAEINVAL. Steam's
  PlatformSocketsInit asks for ConnectEx and DisconnectEx right after
  WSAStartup and stops the client when either is missing ("Fatal Assertion
  Failed: PlatformSocketsInit failed, error ... (10022)"); IOCP servers and
  frameworks built for Windows XP (.NET's ConnectAsync, libuv, Boost.Asio)
  use ConnectEx the same way.

  HOW THEY REACH PROGRAMS ON WINDOWS 2000
  ---------------------------------------
  Exactly where Windows XP has them: in the base provider. The augmented
  msafd.dll (tools/augment_sysrepl_office.py, MSAFD_REDIRECTS) redirects its
  WSPStartup export here and keeps the original at ordinal 1100.
  ExWsockWSPStartup calls that original and then replaces two entries of the
  procedure table msafd hands ws2_32 -- WSPIoctl and WSPSetSockOpt -- with
  the wrappers below, which answer what Windows XP's provider answers and
  pass everything else to msafd unchanged. ws2_32, layered providers and
  msafd's own internal calls see Windows 2000's msafd otherwise.

  CONNECTEX
  ---------
  Windows XP (mswsock MSAFD_ConnectEx / SockDoConnectEx) issues one request
  on the socket handle itself, IOCTL_AFD_SUPER_CONNECT, with the caller's
  OVERLAPPED as its I/O status block, its event and (unless the event's low
  bit is set) the completion-port context. AFD connects, sends the optional
  data, and the I/O manager completes the caller's request: the event,
  GetOverlappedResult and the socket's completion port all see the
  transport's status and the bytes sent. The user-mode socket state is not
  touched (that is SO_UPDATE_CONNECT_CONTEXT's job).

  Windows 2000's afd.sys has no SUPER_CONNECT (function 49 is a WinSock
  Direct request there). Its connect request, IOCTL_AFD_CONNECT -- the one
  msafd's own connect issues -- takes the same remote TRANSPORT_ADDRESS
  behind a three-field header (SanActive, RootEndpoint, ConnectEndpoint;
  ConnectEndpoint names the socket only when the request is issued on AFD's
  asynchronous-connect helper endpoint, and is ignored on the socket itself)
  and is completed by AFD only when the transport has connected or failed.
  ConnectEx issues it the way Windows XP issues SUPER_CONNECT: on the socket
  handle, with the caller's OVERLAPPED. Completion, cancellation (CancelIo on
  the issuing thread, closing the socket, the thread's exit) and the status
  the caller sees are therefore the kernel's own, as on Windows XP.

  The optional send buffer has no place in Windows 2000's connect request.
  With one, ConnectEx connects first with a private status block and event
  and no completion-port context (nothing reaches the caller), and a
  persistent thread-pool thread continues when AFD completes the connect:
    * connected -- the data goes out as IOCTL_AFD_SEND with the caller's
      OVERLAPPED, so the caller's request completes with the send's status
      and byte count, as XP reports the bytes sent after the connection;
    * failed -- IOCTL_AFD_NO_OPERATION, AFD's request that completes with a
      status and byte count given by its caller (msafd completes locally
      handled overlapped ioctls with it), completes the caller's OVERLAPPED
      with the connect's status: event, GetOverlappedResult and completion
      port see it exactly as they would see AFD's own completion.

  DISCONNECTEX
  ------------
  Windows XP (MSAFD_DisconnectEx) accepts flags 0 or TF_REUSE_SOCKET and a
  zero reserved argument (else WSAEINVAL) and issues
  IOCTL_AFD_SUPER_DISCONNECT, which AFD runs as a TransmitPackets request
  with TF_DISCONNECT: queued behind pending transmissions, then the graceful
  disconnect; without an OVERLAPPED the call waits on the socket handle.
  Windows 2000's afd.sys has the same machinery behind TransmitFile: a
  TransmitFile with no file, no buffers and TF_DISCONNECT (plus
  TF_REUSE_SOCKET when asked) is exactly that request -- it is also what
  Windows XP itself falls back to on WinSock Direct sockets
  (SanTransmitFile with these arguments). DisconnectEx therefore calls the
  provider's own TransmitFile (msafd's, from its extension table), which
  issues IOCTL_AFD_TRANSMIT_FILE with the same synchronous and overlapped
  conventions as XP's DisconnectEx.

  SO_UPDATE_CONNECT_CONTEXT
  -------------------------
  Windows XP's WSPSetSockOpt closes the socket's cached transport handles
  and, for a bound or connected socket, reads the remote address from AFD
  and runs SockPostProcessConnect: the helper DLL's WSH_NOTIFY_CONNECT
  (which applies TCP options set before the connection), the "connected"
  state, the saved socket context and the window sizes; otherwise
  WSAENOTCONN. Windows 2000's msafd does the same transition for
  AcceptEx sockets under SO_UPDATE_ACCEPT_CONTEXT (SockCoreAccept: cached
  transport handles closed, state connected, the helper context applied,
  window sizes, saved context), taking the listening socket's properties --
  given the socket itself, its own. So the wrapper:
    1. asks AFD whether the endpoint is connected (SO_CONNECT_TIME is
       0xFFFFFFFF while it is not): WSAENOTCONN when it is not;
    2. has msafd make the transition: SO_UPDATE_ACCEPT_CONTEXT naming the
       socket itself;
    3. re-applies the options WSH_NOTIFY_CONNECT applies, now that the
       transport connection exists: TCP_NODELAY, SO_KEEPALIVE,
       TCP_EXPEDITED_1122 and IP_TOS, each only when it differs from the
       transport's default. The TCP/IP helper only reaches the transport
       when a value CHANGES, so each is set to its default and back.

  WHAT DIFFERS FROM WINDOWS XP (DEFERRED_LOWLEVEL.md, "ConnectEx")
    * ConnectEx with a send buffer: the send and a failure's completion are
      issued from a thread-pool thread, so CancelIo on the calling thread
      does not cancel them, and a socket closed while the connect is pending
      completes the caller's OVERLAPPED only through its event and status
      block (no completion packet: the handle is gone).
    * SO_UPDATE_CONNECT_CONTEXT: Windows 2000's AFD cannot report a
      connection's remote address, so getpeername keeps msafd's view;
      keep-alive timing set with SIO_KEEPALIVE_VALS and SO_RCVBUF set
      before the connection are not re-applied (neither can be read back).
    * TransmitPackets and WSARecvMsg stay unanswered (WSAEINVAL), as on
      Windows 2000.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32.
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState,
                                                  LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) BOOL    WINAPI RegisterWaitForSingleObject(HANDLE *waitHandle, HANDLE object,
                                                                 PVOID callback, PVOID context,
                                                                 ULONG milliseconds, ULONG flags);
__declspec(dllimport) BOOL    WINAPI UnregisterWait(HANDLE waitHandle);
__declspec(dllimport) BOOL    WINAPI IsBadReadPtr(const VOID *pointer, ULONG_PTR bytes);
__declspec(dllimport) BOOL    WINAPI IsBadWritePtr(LPVOID pointer, ULONG_PTR bytes);
__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

#define EXWS_INFINITE                     0xFFFFFFFFUL
#define EXWS_WT_EXECUTEONLYONCE           0x00000008UL
#define EXWS_WT_EXECUTEINPERSISTENTTHREAD 0x00000080UL
#define EXWS_HEAP_ZERO_MEMORY             0x00000008UL

/*---------------------------------------------------------------------------
  Winsock: the service provider interface (ws2spi.h) and the values the
  extension functions use.
---------------------------------------------------------------------------*/
typedef ULONG_PTR EXWS_SOCKET;
#define EXWS_SOCKET_ERROR   (-1)

typedef struct {
    DWORD Data1;
    WORD  Data2, Data3;
    BYTE  Data4[8];
} EXWS_GUID;

typedef struct {                  /* OVERLAPPED / WSAOVERLAPPED */
    ULONG_PTR Internal;           /* NTSTATUS of the request        */
    ULONG_PTR InternalHigh;       /* bytes transferred              */
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;             /* low bit set: no completion-port packet */
} EXWS_OVERLAPPED;

typedef struct {                  /* WSABUF */
    ULONG len;
    char *buf;
} EXWS_WSABUF;

typedef struct {
    NTSTATUS  Status;
    ULONG_PTR Information;
} EXWS_IO_STATUS_BLOCK;

typedef int (WINAPI *PFN_WSPIOCTL)(EXWS_SOCKET s, DWORD ioControlCode, PVOID inBuffer, DWORD inLength,
                                   PVOID outBuffer, DWORD outLength, DWORD *bytesReturned,
                                   EXWS_OVERLAPPED *overlapped, PVOID completionRoutine, PVOID threadId,
                                   int *errorCode);
typedef int (WINAPI *PFN_WSPSETSOCKOPT)(EXWS_SOCKET s, int level, int optionName, const char *optionValue,
                                        int optionLength, int *errorCode);
typedef int (WINAPI *PFN_WSPGETSOCKOPT)(EXWS_SOCKET s, int level, int optionName, char *optionValue,
                                        int *optionLength, int *errorCode);

/* WSPPROC_TABLE: the 30 entry points a provider gives ws2_32, in ws2spi.h's
   order. Only the three this module wraps or calls are typed. */
typedef struct {
    PVOID lpWSPAccept, lpWSPAddressToString, lpWSPAsyncSelect, lpWSPBind, lpWSPCancelBlockingCall,
          lpWSPCleanup, lpWSPCloseSocket, lpWSPConnect, lpWSPDuplicateSocket, lpWSPEnumNetworkEvents,
          lpWSPEventSelect, lpWSPGetOverlappedResult, lpWSPGetPeerName, lpWSPGetSockName;
    PFN_WSPGETSOCKOPT lpWSPGetSockOpt;
    PVOID lpWSPGetQOSByName;
    PFN_WSPIOCTL lpWSPIoctl;
    PVOID lpWSPJoinLeaf, lpWSPListen, lpWSPRecv, lpWSPRecvDisconnect, lpWSPRecvFrom, lpWSPSelect,
          lpWSPSend, lpWSPSendDisconnect, lpWSPSendTo;
    PFN_WSPSETSOCKOPT lpWSPSetSockOpt;
    PVOID lpWSPShutdown, lpWSPSocket, lpWSPStringToAddress;
} EXWS_WSPPROC_TABLE;

/* WSPUPCALLTABLE: the 15 upcalls ws2_32 offers a provider. WSPStartup takes
   it BY VALUE (60 bytes on the stack), so the wrapper's signature must too. */
typedef struct {
    PVOID lpWPUCloseEvent, lpWPUCloseSocketHandle, lpWPUCreateEvent, lpWPUCreateSocketHandle,
          lpWPUFDIsSet, lpWPUGetProviderPath, lpWPUModifyIFSHandle, lpWPUPostMessage,
          lpWPUQueryBlockingCallback, lpWPUQuerySocketHandleContext, lpWPUQueueApc, lpWPUResetEvent,
          lpWPUSetEvent, lpWPUOpenCurrentThread, lpWPUCloseThread;
} EXWS_WSPUPCALLTABLE;

typedef int (WINAPI *PFN_WSPSTARTUP)(WORD versionRequested, PVOID wspData, PVOID protocolInfo,
                                     EXWS_WSPUPCALLTABLE upcallTable, EXWS_WSPPROC_TABLE *procTable);

typedef BOOL (WINAPI *PFN_TRANSMITFILE)(EXWS_SOCKET s, HANDLE file, DWORD bytesToWrite, DWORD bytesPerSend,
                                        EXWS_OVERLAPPED *overlapped, PVOID transmitBuffers, DWORD flags);

#define EXWS_SIO_GET_EXTENSION_FUNCTION_POINTER 0xC8000006UL

#define EXWS_SOL_SOCKET                 0xFFFF
#define EXWS_SO_KEEPALIVE               0x0008
#define EXWS_SO_TYPE                    0x1008
#define EXWS_SO_UPDATE_ACCEPT_CONTEXT   0x700B
#define EXWS_SO_CONNECT_TIME            0x700C
#define EXWS_SO_UPDATE_CONNECT_CONTEXT  0x7010
#define EXWS_IPPROTO_IP                 0
#define EXWS_IP_TOS                     3
#define EXWS_IPPROTO_TCP                6
#define EXWS_TCP_NODELAY                0x0001
#define EXWS_TCP_EXPEDITED_1122         0x0002
#define EXWS_SOCK_DGRAM                 2
#define EXWS_SOCK_RAW                   3
#define EXWS_NOT_CONNECTED_TIME         0xFFFFFFFFUL  /* SO_CONNECT_TIME of an unconnected socket */

#define EXWS_TF_DISCONNECT              0x01
#define EXWS_TF_REUSE_SOCKET            0x02

#define EXWS_WSAEFAULT          10014
#define EXWS_WSAEINVAL          10022
#define EXWS_WSAENOBUFS         10055
#define EXWS_WSAEISCONN         10056
#define EXWS_WSAENOTCONN        10057
#define EXWS_WSASYSNOTREADY     10091
#define EXWS_ERROR_INVALID_PARAMETER 87
#define EXWS_ERROR_IO_PENDING        997

/* The Microsoft extension GUIDs (mswsock.h). */
static const EXWS_GUID WsaIdConnectEx =
    { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } };
static const EXWS_GUID WsaIdDisconnectEx =
    { 0x7fda2e11, 0x8630, 0x436f, { 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee, 0xc1, 0x57 } };
static const EXWS_GUID WsaIdTransmitFile =
    { 0xb5367df0, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } };
static const EXWS_GUID WsaIdGetAcceptExSockaddrs =
    { 0xb5367df2, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } };

/*---------------------------------------------------------------------------
  Windows 2000's afd.sys requests (W2K SP4 afd.sys 5.0.2195.7044 dispatch
  table; msafd.dll 5.0.2195.6602 issues each of them the same way).
---------------------------------------------------------------------------*/
#define EXWS_IOCTL_AFD_CONNECT       0x00012007UL  /* function 1                       */
#define EXWS_IOCTL_AFD_SEND          0x0001201FUL  /* function 7                       */
#define EXWS_IOCTL_AFD_NO_OPERATION  0x0001209FUL  /* function 39: completes with the  */
                                                   /* {status, information} it is given */
#define EXWS_AFD_OVERLAPPED          0x00000002UL  /* AFD_SEND_INFO.AfdFlags           */

/* IOCTL_AFD_CONNECT's input: the header, then the TRANSPORT_ADDRESS
   { LONG TAAddressCount = 1; { USHORT AddressLength; USHORT AddressType;
   UCHAR Address[AddressLength]; } }. AFD requires at least 24 bytes. */
typedef struct {
    BOOLEAN SanActive;            /* FALSE: no WinSock Direct switch involved          */
    HANDLE  RootEndpoint;         /* multipoint root (WSAJoinLeaf): none               */
    HANDLE  ConnectEndpoint;      /* only on AFD's async-connect helper: none          */
} EXWS_AFD_CONNECT_HEADER;
#define EXWS_TRANSPORT_ADDRESS_HEADER  6  /* TAAddressCount + AddressLength             */
#define EXWS_SOCKADDR_MINIMUM          6  /* Windows XP: shorter is STATUS_BUFFER_TOO_SMALL */
#define EXWS_CONNECT_STACK_BYTES       64 /* header + TRANSPORT_ADDRESS of a sockaddr_in6  */

typedef struct {                  /* IOCTL_AFD_SEND's input */
    EXWS_WSABUF *BufferArray;
    ULONG        BufferCount;
    ULONG        AfdFlags;
    ULONG        TdiFlags;
} EXWS_AFD_SEND_INFO;

typedef struct {                  /* IOCTL_AFD_NO_OPERATION's input */
    NTSTATUS  Status;
    ULONG_PTR Information;
} EXWS_AFD_COMPLETION;

/*---------------------------------------------------------------------------
  NTSTATUS values used here.
---------------------------------------------------------------------------*/
#define EXWS_STATUS_PENDING             ((NTSTATUS)0x00000103L)
#define EXWS_STATUS_INVALID_HANDLE      ((NTSTATUS)0xC0000008L)
#define EXWS_STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#define EXWS_NT_ERROR(status)           ((((ULONG)(status)) >> 30) == 3)

/*---------------------------------------------------------------------------
  ntdll, resolved through ExCore (no loader involvement).
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine,
                                                     PVOID apcContext, EXWS_IO_STATUS_BLOCK *ioStatus,
                                                     ULONG ioControlCode, PVOID inBuffer, ULONG inLength,
                                                     PVOID outBuffer, ULONG outLength);
typedef NTSTATUS (WINAPI *PFN_NtQueryEvent)(HANDLE event, ULONG informationClass, PVOID information,
                                            ULONG length, ULONG *returnLength);
typedef ULONG    (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS status);

static PFN_NtDeviceIoControlFile g_NtDeviceIoControlFile;
static PFN_NtQueryEvent          g_NtQueryEvent;
static PFN_RtlNtStatusToDosError g_RtlNtStatusToDosError;

static BOOL ResolveNativeRoutines(void)
{
    if (g_NtDeviceIoControlFile != NULL && g_NtQueryEvent != NULL && g_RtlNtStatusToDosError != NULL)
        return TRUE;
    g_NtQueryEvent          = (PFN_NtQueryEvent)ExCoreGetNtRoutine("NtQueryEvent");
    g_RtlNtStatusToDosError = (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    g_NtDeviceIoControlFile = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    return g_NtDeviceIoControlFile != NULL && g_NtQueryEvent != NULL && g_RtlNtStatusToDosError != NULL;
}

/*===========================================================================
  NTSTATUS -> Winsock error: Windows XP SP3 mswsock.dll's NtStatusToSocketError
  (5.1.2600.5512, 0x71a53cb2), entry for entry; anything else that is an
  error is WSAEINVAL, anything else 0. Like Windows XP's, the routine first
  lets RtlNtStatusToDosError record the status as the thread's last NTSTATUS.
===========================================================================*/
typedef struct {
    ULONG status;
    ULONG socketError;
} EXWS_STATUS_MAPPING;

static const EXWS_STATUS_MAPPING kStatusToSocketError[] = {
    { 0x00000102, 10060 },  /* STATUS_TIMEOUT                    -> WSAETIMEDOUT    */
    { 0x00000103,   997 },  /* STATUS_PENDING                    -> WSA_IO_PENDING  */
    { 0x80000005, 10040 },  /* STATUS_BUFFER_OVERFLOW            -> WSAEMSGSIZE     */
    { 0xC0000001, 10022 },  /* STATUS_UNSUCCESSFUL               -> WSAEINVAL       */
    { 0xC0000002, 10045 },  /* STATUS_NOT_IMPLEMENTED            -> WSAEOPNOTSUPP   */
    { 0xC0000005, 10014 },  /* STATUS_ACCESS_VIOLATION           -> WSAEFAULT       */
    { 0xC0000007, 10055 },  /* STATUS_PAGEFILE_QUOTA             -> WSAENOBUFS      */
    { 0xC0000008, 10038 },  /* STATUS_INVALID_HANDLE             -> WSAENOTSOCK     */
    { 0xC000000D, 10022 },  /* STATUS_INVALID_PARAMETER          -> WSAEINVAL       */
    { 0xC000000E, 10050 },  /* STATUS_NO_SUCH_DEVICE             -> WSAENETDOWN     */
    { 0xC000000F, 10050 },  /* STATUS_NO_SUCH_FILE               -> WSAENETDOWN     */
    { 0xC0000010, 10022 },  /* STATUS_INVALID_DEVICE_REQUEST     -> WSAEINVAL       */
    { 0xC0000017, 10055 },  /* STATUS_NO_MEMORY                  -> WSAENOBUFS      */
    { 0xC0000018, 10055 },  /* STATUS_CONFLICTING_ADDRESSES      -> WSAENOBUFS      */
    { 0xC0000022, 10013 },  /* STATUS_ACCESS_DENIED              -> WSAEACCES       */
    { 0xC0000023, 10014 },  /* STATUS_BUFFER_TOO_SMALL           -> WSAEFAULT       */
    { 0xC0000024, 10038 },  /* STATUS_OBJECT_TYPE_MISMATCH       -> WSAENOTSOCK     */
    { 0xC0000034, 10050 },  /* STATUS_OBJECT_NAME_NOT_FOUND      -> WSAENETDOWN     */
    { 0xC000003A, 10050 },  /* STATUS_OBJECT_PATH_NOT_FOUND      -> WSAENETDOWN     */
    { 0xC0000043, 10048 },  /* STATUS_SHARING_VIOLATION          -> WSAEADDRINUSE   */
    { 0xC0000044, 10055 },  /* STATUS_QUOTA_EXCEEDED             -> WSAENOBUFS      */
    { 0xC0000097, 10055 },  /* STATUS_TOO_MANY_PAGING_FILES      -> WSAENOBUFS      */
    { 0xC000009A, 10055 },  /* STATUS_INSUFFICIENT_RESOURCES     -> WSAENOBUFS      */
    { 0xC00000A1, 10055 },  /* STATUS_WORKING_SET_QUOTA          -> WSAENOBUFS      */
    { 0xC00000A3, 10035 },  /* STATUS_DEVICE_NOT_READY           -> WSAEWOULDBLOCK  */
    { 0xC00000B0, 10058 },  /* STATUS_PIPE_DISCONNECTED          -> WSAESHUTDOWN    */
    { 0xC00000B5, 10060 },  /* STATUS_IO_TIMEOUT                 -> WSAETIMEDOUT    */
    { 0xC00000BB, 10045 },  /* STATUS_NOT_SUPPORTED              -> WSAEOPNOTSUPP   */
    { 0xC00000BC, 10061 },  /* STATUS_REMOTE_NOT_LISTENING       -> WSAECONNREFUSED */
    { 0xC00000BE, 10051 },  /* STATUS_BAD_NETWORK_PATH           -> WSAENETUNREACH  */
    { 0xC00000BF, 10050 },  /* STATUS_NETWORK_BUSY               -> WSAENETDOWN     */
    { 0xC00000C3, 10050 },  /* STATUS_INVALID_NETWORK_RESPONSE   -> WSAENETDOWN     */
    { 0xC00000C4, 10050 },  /* STATUS_UNEXPECTED_NETWORK_ERROR   -> WSAENETDOWN     */
    { 0xC00000D0, 10035 },  /* STATUS_REQUEST_NOT_ACCEPTED       -> WSAEWOULDBLOCK  */
    { 0xC0000120, 10004 },  /* STATUS_CANCELLED                  -> WSAEINTR        */
    { 0xC000012D, 10055 },  /* STATUS_COMMITMENT_LIMIT           -> WSAENOBUFS      */
    { 0xC000013B, 10053 },  /* STATUS_LOCAL_DISCONNECT           -> WSAECONNABORTED */
    { 0xC000013C, 10054 },  /* STATUS_REMOTE_DISCONNECT          -> WSAECONNRESET   */
    { 0xC000013D, 10055 },  /* STATUS_REMOTE_RESOURCES           -> WSAENOBUFS      */
    { 0xC000013E, 10054 },  /* STATUS_LINK_FAILED                -> WSAECONNRESET   */
    { 0xC000013F, 10060 },  /* STATUS_LINK_TIMEOUT               -> WSAETIMEDOUT    */
    { 0xC0000140, 10057 },  /* STATUS_INVALID_CONNECTION         -> WSAENOTCONN     */
    { 0xC0000141, 10049 },  /* STATUS_INVALID_ADDRESS            -> WSAEADDRNOTAVAIL */
    { 0xC0000184, 10022 },  /* STATUS_INVALID_DEVICE_STATE       -> WSAEINVAL       */
    { 0xC0000206, 10040 },  /* STATUS_INVALID_BUFFER_SIZE        -> WSAEMSGSIZE     */
    { 0xC0000207, 10049 },  /* STATUS_INVALID_ADDRESS_COMPONENT  -> WSAEADDRNOTAVAIL */
    { 0xC0000209, 10055 },  /* STATUS_TOO_MANY_ADDRESSES         -> WSAENOBUFS      */
    { 0xC000020A, 10048 },  /* STATUS_ADDRESS_ALREADY_EXISTS     -> WSAEADDRINUSE   */
    { 0xC000020B, 10022 },  /* STATUS_ADDRESS_CLOSED             -> WSAEINVAL       */
    { 0xC000020C, 10054 },  /* STATUS_CONNECTION_DISCONNECTED    -> WSAECONNRESET   */
    { 0xC000020D, 10054 },  /* STATUS_CONNECTION_RESET           -> WSAECONNRESET   */
    { 0xC000020F, 10053 },  /* STATUS_TRANSACTION_ABORTED        -> WSAECONNABORTED */
    { 0xC0000236, 10061 },  /* STATUS_CONNECTION_REFUSED         -> WSAECONNREFUSED */
    { 0xC0000237, 10101 },  /* STATUS_GRACEFUL_DISCONNECT        -> WSAEDISCON      */
    { 0xC0000238, 10022 },  /* STATUS_ADDRESS_ALREADY_ASSOCIATED -> WSAEINVAL       */
    { 0xC0000239, 10022 },  /* STATUS_ADDRESS_NOT_ASSOCIATED     -> WSAEINVAL       */
    { 0xC000023A, 10022 },  /* STATUS_CONNECTION_INVALID         -> WSAEINVAL       */
    { 0xC000023B, 10056 },  /* STATUS_CONNECTION_ACTIVE          -> WSAEISCONN      */
    { 0xC000023C, 10051 },  /* STATUS_NETWORK_UNREACHABLE        -> WSAENETUNREACH  */
    { 0xC000023D, 10065 },  /* STATUS_HOST_UNREACHABLE           -> WSAEHOSTUNREACH */
    { 0xC000023E, 10051 },  /* STATUS_PROTOCOL_UNREACHABLE       -> WSAENETUNREACH  */
    { 0xC000023F, 10054 },  /* STATUS_PORT_UNREACHABLE           -> WSAECONNRESET   */
    { 0xC0000240, 10004 },  /* STATUS_REQUEST_ABORTED            -> WSAEINTR        */
    { 0xC0000241, 10053 },  /* STATUS_CONNECTION_ABORTED         -> WSAECONNABORTED */
    { 0xC00002C5, 10014 },  /* STATUS_DATATYPE_MISALIGNMENT_ERROR -> WSAEFAULT      */
    { 0xC0000350, 10064 },  /* STATUS_HOST_DOWN                  -> WSAEHOSTDOWN    */
};

int ExWsockStatusToSocketError(NTSTATUS status)
{
    ULONG i;
    if (ResolveNativeRoutines())
        g_RtlNtStatusToDosError(status);              /* the thread's last NTSTATUS, as XP */
    for (i = 0; i < sizeof(kStatusToSocketError) / sizeof(kStatusToSocketError[0]); i++)
        if (kStatusToSocketError[i].status == (ULONG)status)
            return (int)kStatusToSocketError[i].socketError;
    return status < 0 ? EXWS_WSAEINVAL : 0;
}

/*===========================================================================
  The provider's original entry points.
===========================================================================*/
/* msafd.dll keeps the original WSPStartup at this ordinal-only alias
   (MSAFD_FIRST_ALIAS in tools/augment_sysrepl_office.py). */
#define EXWS_MSAFD_WSPSTARTUP_ALIAS  1100

static PFN_WSPIOCTL       g_providerIoctl;      /* msafd's WSPIoctl, once wrapped      */
static PFN_WSPSETSOCKOPT  g_providerSetSockOpt; /* msafd's WSPSetSockOpt, once wrapped */
static PFN_WSPGETSOCKOPT  g_providerGetSockOpt; /* msafd's WSPGetSockOpt               */
static LONG volatile      g_providerTableState; /* PROVIDER_TABLE_* below              */
static PFN_TRANSMITFILE   g_providerTransmitFile;

#define PROVIDER_TABLE_UNSEEN     0
#define PROVIDER_TABLE_RECORDING  1
#define PROVIDER_TABLE_RECORDED   2

static const WCHAR kMsafdName[] = { 'm','s','a','f','d','.','d','l','l', 0 };

/* This module's own image range, so that a msafd.dll whose WSPStartup name
   leads here but has no alias is recognised (and refused) instead of
   recursing into itself. */
static BOOL IsInsideThisModule(const void *address)
{
    static const WCHAR ourName[] = { 'E','x','W','s','o','c','k','.','d','l','l', 0 };
    const BYTE *base = (const BYTE *)GetModuleHandleW(ourName);
    ULONG headerOffset, imageSize;
    if (base == NULL || address == NULL) return FALSE;
    headerOffset = *(const ULONG *)(base + 0x3C);                  /* e_lfanew              */
    imageSize    = *(const ULONG *)(base + headerOffset + 0x50);   /* OptionalHeader.SizeOfImage */
    return (const BYTE *)address >= base && (const BYTE *)address < base + imageSize;
}

/* msafd's original WSPStartup: the alias of the augmented DLL, or -- on a
   msafd.dll that does not redirect the name, where this module is only
   reached when a program loads it itself -- the name. */
static PFN_WSPSTARTUP OriginalWspStartup(void)
{
    HMODULE msafd = GetModuleHandleW(kMsafdName);
    PFN_WSPSTARTUP original;
    if (msafd == NULL) return NULL;
    original = (PFN_WSPSTARTUP)GetProcAddress(msafd, (LPCSTR)(ULONG_PTR)EXWS_MSAFD_WSPSTARTUP_ALIAS);
    if (original == NULL) {
        original = (PFN_WSPSTARTUP)GetProcAddress(msafd, "WSPStartup");
        if (IsInsideThisModule((const void *)original)) original = NULL;
    }
    return original;
}

int WINAPI ExWsockWSPIoctl(EXWS_SOCKET s, DWORD ioControlCode, PVOID inBuffer, DWORD inLength,
                           PVOID outBuffer, DWORD outLength, DWORD *bytesReturned,
                           EXWS_OVERLAPPED *overlapped, PVOID completionRoutine, PVOID threadId,
                           int *errorCode);
int WINAPI ExWsockWSPSetSockOpt(EXWS_SOCKET s, int level, int optionName, const char *optionValue,
                                int optionLength, int *errorCode);

/* Point the provider table at the wrappers. msafd hands every catalog entry
   (TCP, UDP, raw, ...) the same routines; they are recorded once, and a
   table whose routines differ from the recorded ones is left as it is --
   the wrappers could not tell which provider a socket belongs to. */
static void WrapProviderTable(EXWS_WSPPROC_TABLE *table)
{
    LONG state = InterlockedCompareExchange(&g_providerTableState, PROVIDER_TABLE_RECORDING,
                                            PROVIDER_TABLE_UNSEEN);
    if (state == PROVIDER_TABLE_UNSEEN) {
        g_providerIoctl      = table->lpWSPIoctl;
        g_providerSetSockOpt = table->lpWSPSetSockOpt;
        g_providerGetSockOpt = table->lpWSPGetSockOpt;
        InterlockedExchange(&g_providerTableState, PROVIDER_TABLE_RECORDED);
    } else {
        /* Another thread is recording (ws2_32 serialises provider loading,
           so this does not happen in practice): wait for it. */
        while (InterlockedCompareExchange(&g_providerTableState, PROVIDER_TABLE_RECORDED,
                                          PROVIDER_TABLE_RECORDED) != PROVIDER_TABLE_RECORDED) {
        }
    }
    if (table->lpWSPIoctl != g_providerIoctl || table->lpWSPSetSockOpt != g_providerSetSockOpt ||
        table->lpWSPGetSockOpt != g_providerGetSockOpt)
        return;
    table->lpWSPIoctl = ExWsockWSPIoctl;
    table->lpWSPSetSockOpt = ExWsockWSPSetSockOpt;
}

/*
 * WSPStartup of the augmented msafd.dll: msafd's own startup, then Windows
 * XP's extension functions in the procedure table it returns.
 */
int WINAPI ExWsockWSPStartup(WORD versionRequested, PVOID wspData, PVOID protocolInfo,
                             EXWS_WSPUPCALLTABLE upcallTable, EXWS_WSPPROC_TABLE *procTable)
{
    PFN_WSPSTARTUP original = OriginalWspStartup();
    int result;
    if (original == NULL) return EXWS_WSASYSNOTREADY;
    result = original(versionRequested, wspData, protocolInfo, upcallTable, procTable);
    if (result == 0 && procTable != NULL) WrapProviderTable(procTable);
    return result;
}

/*===========================================================================
  ConnectEx.
===========================================================================*/
static BOOL SameGuid(const EXWS_GUID *left, const EXWS_GUID *right)
{
    const BYTE *a = (const BYTE *)left, *b = (const BYTE *)right;
    ULONG i;
    for (i = 0; i < sizeof(EXWS_GUID); i++) if (a[i] != b[i]) return FALSE;
    return TRUE;
}

/* What a failed request's NTSTATUS becomes for the caller, as Windows XP's
   SockDoConnectEx decides it: an invalid handle that is in fact the
   caller's EVENT is reported as the Win32 error for that, everything else
   through the socket mapping. */
static DWORD RequestFailureError(NTSTATUS status, HANDLE event)
{
    if ((status == EXWS_STATUS_INVALID_HANDLE || status == EXWS_STATUS_OBJECT_TYPE_MISMATCH) &&
        ((ULONG_PTR)event & ~(ULONG_PTR)1) != 0) {
        BYTE basicInformation[8];
        if (g_NtQueryEvent(event, 0, basicInformation, sizeof(basicInformation), NULL) == status)
            return g_RtlNtStatusToDosError(status);
    }
    return (DWORD)ExWsockStatusToSocketError(status);
}

/* The completion-port context of an OVERLAPPED: none when the event's low
   bit is set (Win32's convention, as kernel32 and mswsock apply it). */
static PVOID CompletionContextOf(EXWS_OVERLAPPED *overlapped)
{
    return ((ULONG_PTR)overlapped->hEvent & 1) != 0 ? NULL : (PVOID)overlapped;
}

/* Socket-level preconditions Windows XP's AFD applies to SUPER_CONNECT that
   Windows 2000's AFD_CONNECT does not: a datagram or raw socket is refused
   (WSAEINVAL; Windows 2000 would "connect" it), a connected one reported as
   such (WSAEISCONN; Windows 2000 says WSAEINVAL). A socket the provider
   cannot answer for is left to AFD, as Windows XP leaves everything to it. */
static int ConnectExPreconditionError(EXWS_SOCKET s)
{
    int socketType = 0, typeLength = sizeof(socketType), error = 0;
    DWORD connectTime = 0;
    int timeLength = sizeof(connectTime);
    if (g_providerGetSockOpt == NULL) return 0;
    if (g_providerGetSockOpt(s, EXWS_SOL_SOCKET, EXWS_SO_TYPE, (char *)&socketType, &typeLength, &error) == 0 &&
        (socketType == EXWS_SOCK_DGRAM || socketType == EXWS_SOCK_RAW))
        return EXWS_WSAEINVAL;
    if (g_providerGetSockOpt(s, EXWS_SOL_SOCKET, EXWS_SO_CONNECT_TIME, (char *)&connectTime, &timeLength,
                             &error) == 0 && connectTime != EXWS_NOT_CONNECTED_TIME)
        return EXWS_WSAEISCONN;
    return 0;
}

/* Build IOCTL_AFD_CONNECT's input for `name` into `request` (header and
   TRANSPORT_ADDRESS, as Windows XP's SockBuildTdiAddress lays the address
   out: TAAddressCount 1, AddressLength = namelen - 2, then the sockaddr from
   its family on). Returns the request's length. */
static ULONG BuildConnectRequest(BYTE *request, const BYTE *name, int nameLength)
{
    EXWS_AFD_CONNECT_HEADER *header = (EXWS_AFD_CONNECT_HEADER *)request;
    BYTE *address = request + sizeof(EXWS_AFD_CONNECT_HEADER);
    int i;
    for (i = 0; i < (int)sizeof(EXWS_AFD_CONNECT_HEADER); i++) request[i] = 0;   /* padding too */
    header->SanActive = FALSE;
    header->RootEndpoint = NULL;
    header->ConnectEndpoint = NULL;
    *(LONG *)address = 1;                                     /* TAAddressCount */
    *(USHORT *)(address + 4) = (USHORT)(nameLength - 2);      /* AddressLength  */
    for (i = 0; i < nameLength; i++) address[EXWS_TRANSPORT_ADDRESS_HEADER + i] = name[i];
    return (ULONG)(sizeof(EXWS_AFD_CONNECT_HEADER) + EXWS_TRANSPORT_ADDRESS_HEADER + nameLength);
}

/* A ConnectEx with data to send after the connection: what the thread-pool
   continuation needs. */
typedef struct {
    EXWS_SOCKET          socket;
    EXWS_OVERLAPPED     *overlapped;      /* the caller's                       */
    EXWS_WSABUF          sendBuffer;
    EXWS_IO_STATUS_BLOCK connectStatus;   /* the private connect's status block */
    HANDLE               connectEvent;    /* signalled when AFD completes it    */
    HANDLE               waitHandle;
} EXWS_CONNECT_WITH_DATA;

static void FreeConnectWithData(EXWS_CONNECT_WITH_DATA *request)
{
    if (request->connectEvent != NULL) CloseHandle(request->connectEvent);
    HeapFree(GetProcessHeap(), 0, request);
}

/* Complete the caller's OVERLAPPED with `status` through AFD, so its event,
   GetOverlappedResult and the socket's completion port all see it as an
   asynchronous completion: AFD marks a request it completes with an error
   status pending, so issuing it returns STATUS_PENDING then. An error
   returned at once means nothing was completed -- the socket is already gone
   (closed while the connect was pending) -- and only the status block and
   the event can be set. */
static void CompleteThroughAfd(EXWS_SOCKET s, EXWS_OVERLAPPED *overlapped, NTSTATUS status)
{
    EXWS_AFD_COMPLETION completion;
    NTSTATUS issued;
    completion.Status = status;
    completion.Information = 0;
    issued = g_NtDeviceIoControlFile((HANDLE)s, overlapped->hEvent, NULL, CompletionContextOf(overlapped),
                                     (EXWS_IO_STATUS_BLOCK *)overlapped, EXWS_IOCTL_AFD_NO_OPERATION,
                                     &completion, sizeof(completion), NULL, 0);
    if (EXWS_NT_ERROR(issued)) {
        overlapped->InternalHigh = 0;
        overlapped->Internal = (ULONG_PTR)status;
        if (((ULONG_PTR)overlapped->hEvent & ~(ULONG_PTR)1) != 0)
            SetEvent((HANDLE)((ULONG_PTR)overlapped->hEvent & ~(ULONG_PTR)1));
    }
}

/* Thread-pool continuation of a ConnectEx with data: AFD has completed the
   private connect. Send the data with the caller's OVERLAPPED, or complete
   it with the connect's failure. */
static VOID WINAPI ContinueConnectWithData(PVOID context, BOOLEAN timedOut)
{
    EXWS_CONNECT_WITH_DATA *request = (EXWS_CONNECT_WITH_DATA *)context;
    EXWS_OVERLAPPED *overlapped = request->overlapped;
    NTSTATUS status = request->connectStatus.Status;
    (void)timedOut;

    if (!EXWS_NT_ERROR(status)) {
        EXWS_AFD_SEND_INFO send;
        send.BufferArray = &request->sendBuffer;
        send.BufferCount = 1;
        send.AfdFlags = EXWS_AFD_OVERLAPPED;
        send.TdiFlags = 0;
        status = g_NtDeviceIoControlFile((HANDLE)request->socket, overlapped->hEvent, NULL,
                                         CompletionContextOf(overlapped), (EXWS_IO_STATUS_BLOCK *)overlapped,
                                         EXWS_IOCTL_AFD_SEND, &send, sizeof(send), NULL, 0);
        /* A send refused at once completes no request: report it through AFD. */
        if (EXWS_NT_ERROR(status)) CompleteThroughAfd(request->socket, overlapped, status);
    } else {
        CompleteThroughAfd(request->socket, overlapped, status);
    }
    UnregisterWait(request->waitHandle);           /* from the callback: does not block */
    FreeConnectWithData(request);
}

/* Start a ConnectEx with data: register the continuation, then issue the
   connect with a private status block and event and no completion-port
   context. Returns the NTSTATUS of issuing it (the continuation owns the
   request unless that is an error). */
static NTSTATUS StartConnectWithData(EXWS_SOCKET s, BYTE *connectRequest, ULONG requestLength,
                                     PVOID sendBuffer, DWORD sendLength, EXWS_OVERLAPPED *overlapped)
{
    EXWS_CONNECT_WITH_DATA *request;
    NTSTATUS status;

    request = (EXWS_CONNECT_WITH_DATA *)HeapAlloc(GetProcessHeap(), EXWS_HEAP_ZERO_MEMORY, sizeof(*request));
    if (request == NULL) return (NTSTATUS)0xC000009AL;            /* STATUS_INSUFFICIENT_RESOURCES */
    request->socket = s;
    request->overlapped = overlapped;
    request->sendBuffer.len = sendLength;
    request->sendBuffer.buf = (char *)sendBuffer;
    request->connectStatus.Status = EXWS_STATUS_PENDING;
    request->connectEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (request->connectEvent == NULL ||
        !RegisterWaitForSingleObject(&request->waitHandle, request->connectEvent,
                                     (PVOID)ContinueConnectWithData, request, EXWS_INFINITE,
                                     EXWS_WT_EXECUTEONLYONCE | EXWS_WT_EXECUTEINPERSISTENTTHREAD)) {
        FreeConnectWithData(request);
        return (NTSTATUS)0xC000009AL;
    }
    status = g_NtDeviceIoControlFile((HANDLE)s, request->connectEvent, NULL, NULL, &request->connectStatus,
                                     EXWS_IOCTL_AFD_CONNECT, connectRequest, requestLength, NULL, 0);
    if (EXWS_NT_ERROR(status)) {
        /* Refused at once: the event will never be set. Unregister (the
           continuation cannot be running) and report the error here. */
        UnregisterWait(request->waitHandle);
        FreeConnectWithData(request);
    }
    return status;
}

/*
 * ConnectEx (LPFN_CONNECTEX): connect a bound, unconnected stream socket and
 * optionally send data once connected; always overlapped. Windows XP returns
 * FALSE with WSA_IO_PENDING whenever the request was accepted (even when it
 * completed at once -- the completion is delivered the same way), FALSE with
 * the error otherwise, and never writes *bytesSent (the byte count arrives
 * with the completion).
 */
BOOL WINAPI ExWsockConnectEx(EXWS_SOCKET s, const void *name, int nameLength, PVOID sendBuffer,
                             DWORD sendLength, DWORD *bytesSent, EXWS_OVERLAPPED *overlapped)
{
    BYTE stackRequest[EXWS_CONNECT_STACK_BYTES];
    BYTE *request = stackRequest;
    ULONG requestBytes;
    NTSTATUS status;
    DWORD error;
    int preconditionError;
    (void)bytesSent;

    if (overlapped == NULL) {                       /* Windows XP: ERROR_INVALID_PARAMETER */
        SetLastError(EXWS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!ResolveNativeRoutines()) {
        SetLastError(EXWS_WSASYSNOTREADY);
        return FALSE;
    }
    if (nameLength < EXWS_SOCKADDR_MINIMUM || name == NULL || IsBadReadPtr(name, (ULONG_PTR)nameLength) ||
        (sendLength != 0 && (sendBuffer == NULL || IsBadReadPtr(sendBuffer, sendLength)))) {
        SetLastError(EXWS_WSAEFAULT);
        return FALSE;
    }
    preconditionError = ConnectExPreconditionError(s);
    if (preconditionError != 0) {
        SetLastError((DWORD)preconditionError);
        return FALSE;
    }

    requestBytes = (ULONG)(sizeof(EXWS_AFD_CONNECT_HEADER) + EXWS_TRANSPORT_ADDRESS_HEADER + nameLength);
    if (requestBytes > sizeof(stackRequest)) {
        request = (BYTE *)HeapAlloc(GetProcessHeap(), 0, requestBytes);
        if (request == NULL) {
            SetLastError(EXWS_WSAENOBUFS);
            return FALSE;
        }
    }
    BuildConnectRequest(request, (const BYTE *)name, nameLength);

    overlapped->Internal = (ULONG_PTR)EXWS_STATUS_PENDING;
    if (sendLength == 0) {
        status = g_NtDeviceIoControlFile((HANDLE)s, overlapped->hEvent, NULL, CompletionContextOf(overlapped),
                                         (EXWS_IO_STATUS_BLOCK *)overlapped, EXWS_IOCTL_AFD_CONNECT,
                                         request, requestBytes, NULL, 0);
    } else {
        status = StartConnectWithData(s, request, requestBytes, sendBuffer, sendLength, overlapped);
    }
    if (request != stackRequest) HeapFree(GetProcessHeap(), 0, request);

    error = EXWS_NT_ERROR(status) ? RequestFailureError(status, overlapped->hEvent) : EXWS_ERROR_IO_PENDING;
    SetLastError(error);
    return FALSE;
}

/*===========================================================================
  DisconnectEx.
===========================================================================*/
/* The provider's TransmitFile, from its own extension table (msafd's
   WSPIoctl answers the GUID without looking at the socket). */
static PFN_TRANSMITFILE ProviderTransmitFile(EXWS_SOCKET s, int *error)
{
    PFN_TRANSMITFILE transmitFile = g_providerTransmitFile;
    DWORD bytes = 0;
    *error = 0;
    if (transmitFile != NULL) return transmitFile;
    if (g_providerIoctl == NULL) {
        *error = EXWS_WSAEINVAL;
        return NULL;
    }
    if (g_providerIoctl(s, EXWS_SIO_GET_EXTENSION_FUNCTION_POINTER, (PVOID)&WsaIdTransmitFile,
                        sizeof(EXWS_GUID), &transmitFile, sizeof(transmitFile), &bytes, NULL, NULL, NULL,
                        error) != 0)
        return NULL;
    g_providerTransmitFile = transmitFile;           /* the same routine for every socket */
    return transmitFile;
}

/*
 * DisconnectEx (LPFN_DISCONNECTEX): gracefully disconnect a connected socket,
 * after its pending transmissions; TF_REUSE_SOCKET prepares the handle for
 * AcceptEx / ConnectEx again. Synchronous without an OVERLAPPED.
 */
BOOL WINAPI ExWsockDisconnectEx(EXWS_SOCKET s, EXWS_OVERLAPPED *overlapped, DWORD flags, DWORD reserved)
{
    PFN_TRANSMITFILE transmitFile;
    int error;
    if ((flags & ~(DWORD)EXWS_TF_REUSE_SOCKET) != 0 || reserved != 0) {
        SetLastError(EXWS_WSAEINVAL);
        return FALSE;
    }
    transmitFile = ProviderTransmitFile(s, &error);
    if (transmitFile == NULL) {
        SetLastError((DWORD)error);
        return FALSE;
    }
    return transmitFile(s, NULL, 0, 0, overlapped, NULL, EXWS_TF_DISCONNECT | flags);
}

/*===========================================================================
  The WSPIoctl wrapper: Windows XP's two extension GUIDs Windows 2000 lacks.
===========================================================================*/
int WINAPI ExWsockWSPIoctl(EXWS_SOCKET s, DWORD ioControlCode, PVOID inBuffer, DWORD inLength,
                           PVOID outBuffer, DWORD outLength, DWORD *bytesReturned,
                           EXWS_OVERLAPPED *overlapped, PVOID completionRoutine, PVOID threadId,
                           int *errorCode)
{
    PVOID extension = NULL;

    /* Ours: a well-formed request for ConnectEx or DisconnectEx. A malformed
       one (sizes, unreadable buffers) is left to msafd, which refuses it
       exactly as Windows XP's provider does, before looking at the GUID. */
    if (ioControlCode == EXWS_SIO_GET_EXTENSION_FUNCTION_POINTER && bytesReturned != NULL &&
        inBuffer != NULL && inLength >= sizeof(EXWS_GUID) && outBuffer != NULL && outLength >= sizeof(PVOID) &&
        !IsBadReadPtr(inBuffer, sizeof(EXWS_GUID)) && !IsBadWritePtr(outBuffer, sizeof(PVOID)) &&
        !IsBadWritePtr(bytesReturned, sizeof(DWORD))) {
        if (SameGuid((const EXWS_GUID *)inBuffer, &WsaIdConnectEx)) extension = (PVOID)ExWsockConnectEx;
        else if (SameGuid((const EXWS_GUID *)inBuffer, &WsaIdDisconnectEx)) extension = (PVOID)ExWsockDisconnectEx;
    }
    if (extension == NULL)
        return g_providerIoctl(s, ioControlCode, inBuffer, inLength, outBuffer, outLength, bytesReturned,
                               overlapped, completionRoutine, threadId, errorCode);

    if (overlapped == NULL && completionRoutine == NULL) {
        *(PVOID *)outBuffer = extension;
        *bytesReturned = sizeof(PVOID);
        return 0;
    }

    /* An overlapped request: its completion carries nothing but success and
       the pointer already in the caller's buffer, so it is msafd's own
       completion of an extension request -- the event, the completion port,
       the completion routine, the non-overlapped socket that completes
       nothing -- obtained by asking msafd, with the caller's OVERLAPPED and
       routine, for a GUID it knows into a scratch pointer. The answer is in
       the caller's buffer before msafd can complete anything. */
    {
        PVOID previous = *(PVOID *)outBuffer, scratch = NULL;
        int result;
        *(PVOID *)outBuffer = extension;
        result = g_providerIoctl(s, ioControlCode, (PVOID)&WsaIdGetAcceptExSockaddrs, sizeof(EXWS_GUID),
                                 &scratch, sizeof(scratch), bytesReturned, overlapped, completionRoutine,
                                 threadId, errorCode);
        if (result != 0) *(PVOID *)outBuffer = previous;
        return result;
    }
}

/*===========================================================================
  The WSPSetSockOpt wrapper: SO_UPDATE_CONNECT_CONTEXT.
===========================================================================*/
/* One option WSH_NOTIFY_CONNECT applies to the transport connection, with
   the value that needs no applying (the transport's own default). */
typedef struct {
    int level, optionName;
    int transportDefault;
} EXWS_CONNECTION_OPTION;

static const EXWS_CONNECTION_OPTION kConnectionOptions[] = {
    { EXWS_IPPROTO_TCP, EXWS_TCP_NODELAY,        0 },   /* Nagle on                  */
    { EXWS_SOL_SOCKET,  EXWS_SO_KEEPALIVE,       0 },   /* no keep-alive              */
    { EXWS_IPPROTO_TCP, EXWS_TCP_EXPEDITED_1122, 0 },   /* BSD urgent-data semantics  */
    { EXWS_IPPROTO_IP,  EXWS_IP_TOS,             0 },   /* type of service 0          */
};

/* Apply to the now-existing transport connection each option the program
   set before it connected (what WSH_NOTIFY_CONNECT does on Windows XP). The
   TCP/IP helper reaches the transport only when a value changes, so a set
   option goes to its default and back. An option the socket's helper does
   not know is skipped. */
static void ReapplyConnectionOptions(EXWS_SOCKET s)
{
    ULONG i;
    for (i = 0; i < sizeof(kConnectionOptions) / sizeof(kConnectionOptions[0]); i++) {
        const EXWS_CONNECTION_OPTION *option = &kConnectionOptions[i];
        int value = 0, length = sizeof(value), error = 0;
        if (g_providerGetSockOpt(s, option->level, option->optionName, (char *)&value, &length, &error) != 0)
            continue;
        if (length == 1) value = *(BYTE *)&value;      /* IP_TOS may answer one byte */
        if (value == option->transportDefault) continue;
        g_providerSetSockOpt(s, option->level, option->optionName, (const char *)&option->transportDefault,
                             sizeof(int), &error);
        g_providerSetSockOpt(s, option->level, option->optionName, (const char *)&value, sizeof(int), &error);
    }
}

static int UpdateConnectContext(EXWS_SOCKET s, int *errorCode)
{
    DWORD connectTime = EXWS_NOT_CONNECTED_TIME;
    int length = sizeof(connectTime);
    EXWS_SOCKET self = s;

    /* 1. Connected at all? (Windows XP: WSAENOTCONN otherwise.) */
    if (g_providerGetSockOpt(s, EXWS_SOL_SOCKET, EXWS_SO_CONNECT_TIME, (char *)&connectTime, &length,
                             errorCode) != 0)
        return EXWS_SOCKET_ERROR;
    if (connectTime == EXWS_NOT_CONNECTED_TIME) {
        *errorCode = EXWS_WSAENOTCONN;
        return EXWS_SOCKET_ERROR;
    }
    /* 2. msafd's own transition to "connected", with the socket's own
          properties. */
    if (g_providerSetSockOpt(s, EXWS_SOL_SOCKET, EXWS_SO_UPDATE_ACCEPT_CONTEXT, (const char *)&self,
                             sizeof(self), errorCode) != 0)
        return EXWS_SOCKET_ERROR;
    /* 3. The options set before the connection, onto the connection. */
    ReapplyConnectionOptions(s);
    return 0;
}

int WINAPI ExWsockWSPSetSockOpt(EXWS_SOCKET s, int level, int optionName, const char *optionValue,
                                int optionLength, int *errorCode)
{
    if (level == EXWS_SOL_SOCKET && optionName == EXWS_SO_UPDATE_CONNECT_CONTEXT)
        return UpdateConnectContext(s, errorCode);   /* takes no value (Windows XP: NULL allowed) */
    return g_providerSetSockOpt(s, level, optionName, optionValue, optionLength, errorCode);
}
