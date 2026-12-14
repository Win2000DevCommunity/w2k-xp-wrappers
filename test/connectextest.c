/*===========================================================================
  connectextest.c -- on-target test of Windows XP's Winsock extension
                     functions ConnectEx and DisconnectEx and the option
                     SO_UPDATE_CONNECT_CONTEXT, through the public Winsock
                     API (Windows 2000 + ExWrapper: ExWsock in the TCP/IP
                     provider; Windows XP: mswsock.dll's own).

  Everything runs over the loopback interface in one process: a listening
  socket on 127.0.0.1, client sockets bound to 127.0.0.1:0, the extension
  functions obtained the way programs obtain them --
  WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) on a TCP socket. The checks
  (one "CONNECTEX: PASS|FAIL <check> ..." line each, console and COM1, then
  "CONNECTEX: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures) give the same verdicts on Windows XP SP3:

    lookup-*            the provider answers ConnectEx and DisconnectEx (and
                        still AcceptEx, GetAcceptExSockaddrs, TransmitFile):
                        4 bytes, a non-NULL routine; an output buffer too
                        small for a pointer is refused (SOCKET_ERROR; the
                        providers of both systems set no error code then);
                        an overlapped lookup succeeds and completes its
                        OVERLAPPED;
    connectex-event     ConnectEx with an event: FALSE + WSA_IO_PENDING, the
                        event is set, GetOverlappedResult TRUE with 0 bytes,
                        the server accepts the connection, SO_CONNECT_TIME is
                        no longer 0xFFFFFFFF;
    connectex-iocp      the same through an I/O completion port: one packet
                        with the socket's key, the OVERLAPPED and 0 bytes;
    connectex-data*     ConnectEx with 5 bytes to send: the completion reports
                        5 bytes (event and completion port) and the server
                        receives exactly them;
    connectex-refused*  ConnectEx to a port nobody listens on: the request is
                        accepted (WSA_IO_PENDING) and completes with
                        WSAECONNREFUSED (WSAGetOverlappedResult) /
                        ERROR_CONNECTION_REFUSED (GetQueuedCompletionStatus),
                        also when data was to be sent;
    connectex-unbound / -udp / -connected / -no-overlapped / -short-name
                        WSAEINVAL / WSAEINVAL / WSAEISCONN /
                        ERROR_INVALID_PARAMETER / WSAEFAULT, at once;
    io-after-connectex  WSASend / WSARecv over the connection, both ways,
                        without SO_UPDATE_CONNECT_CONTEXT;
    no-update-shutdown  without SO_UPDATE_CONNECT_CONTEXT the socket is not
                        "connected" for shutdown (WSAENOTCONN), as Windows XP
                        documents;
    update-context*     SO_UPDATE_CONNECT_CONTEXT (no value) succeeds on the
                        connected socket and then shutdown succeeds; on a
                        bound, unconnected socket it is WSAENOTCONN;
                        TCP_NODELAY set before ConnectEx reads back set;
    disconnectex-*      DisconnectEx without an OVERLAPPED returns TRUE and
                        the server reads end-of-stream; with an OVERLAPPED it
                        completes successfully; flags other than
                        TF_REUSE_SOCKET or a non-zero reserved argument are
                        WSAEINVAL; an unconnected socket is WSAENOTCONN;
                        TF_REUSE_SOCKET on a connected socket succeeds.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL    WINAPI GetQueuedCompletionStatus(HANDLE, DWORD *, ULONG_PTR *, PVOID *, DWORD);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE, PVOID, DWORD *, BOOL);

typedef ULONG_PTR SOCKET;
#define INVALID_SOCKET_ ((SOCKET)~(ULONG_PTR)0)
#define SOCKET_ERROR_   (-1)

typedef struct {
    WORD  wVersion, wHighVersion;
    char  szDescription[257];
    char  szSystemStatus[129];
    unsigned short iMaxSockets, iMaxUdpDg;
    char *lpVendorInfo;
} TEST_WSADATA;

typedef struct {
    SHORT  sin_family;
    USHORT sin_port;              /* network order */
    ULONG  sin_addr;              /* network order */
    char   sin_zero[8];
} TEST_SOCKADDR_IN;

typedef struct {
    ULONG_PTR Internal, InternalHigh;
    DWORD Offset, OffsetHigh;
    HANDLE hEvent;
} TEST_OVERLAPPED;

typedef struct { ULONG len; char *buf; } TEST_WSABUF;
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;

__declspec(dllimport) int    WINAPI WSAStartup(WORD, TEST_WSADATA *);
__declspec(dllimport) int    WINAPI WSACleanup(void);
__declspec(dllimport) SOCKET WINAPI socket(int, int, int);
__declspec(dllimport) int    WINAPI bind(SOCKET, const void *, int);
__declspec(dllimport) int    WINAPI listen(SOCKET, int);
__declspec(dllimport) SOCKET WINAPI accept(SOCKET, void *, int *);
__declspec(dllimport) int    WINAPI closesocket(SOCKET);
__declspec(dllimport) int    WINAPI getsockname(SOCKET, void *, int *);
__declspec(dllimport) int    WINAPI getpeername(SOCKET, void *, int *);
__declspec(dllimport) int    WINAPI setsockopt(SOCKET, int, int, const char *, int);
__declspec(dllimport) int    WINAPI getsockopt(SOCKET, int, int, char *, int *);
__declspec(dllimport) int    WINAPI WSAIoctl(SOCKET, DWORD, PVOID, DWORD, PVOID, DWORD, DWORD *, TEST_OVERLAPPED *,
                                             PVOID);
__declspec(dllimport) BOOL   WINAPI WSAGetOverlappedResult(SOCKET, TEST_OVERLAPPED *, DWORD *, BOOL, DWORD *);
__declspec(dllimport) int    WINAPI WSASend(SOCKET, TEST_WSABUF *, DWORD, DWORD *, DWORD, TEST_OVERLAPPED *, PVOID);
__declspec(dllimport) int    WINAPI WSARecv(SOCKET, TEST_WSABUF *, DWORD, DWORD *, DWORD *, TEST_OVERLAPPED *, PVOID);
__declspec(dllimport) int    WINAPI recv(SOCKET, char *, int, int);
__declspec(dllimport) int    WINAPI send(SOCKET, const char *, int, int);
__declspec(dllimport) int    WINAPI shutdown(SOCKET, int);
__declspec(dllimport) int    WINAPI WSAGetLastError(void);

typedef BOOL (WINAPI *PFN_CONNECTEX)(SOCKET, const void *, int, PVOID, DWORD, DWORD *, TEST_OVERLAPPED *);
typedef BOOL (WINAPI *PFN_DISCONNECTEX)(SOCKET, TEST_OVERLAPPED *, DWORD, DWORD);

#define AF_INET_                    2
#define SOCK_STREAM_                1
#define SOCK_DGRAM_                 2
#define IPPROTO_TCP_                6
#define IPPROTO_UDP_                17
#define SOL_SOCKET_                 0xFFFF
#define SO_CONNECT_TIME_            0x700C
#define SO_UPDATE_CONNECT_CONTEXT_  0x7010
#define TCP_NODELAY_                0x0001
#define SD_SEND_                    1
#define SIO_GET_EXTENSION_FUNCTION_POINTER_ 0xC8000006UL
#define TF_REUSE_SOCKET_            0x02
#define NOT_CONNECTED_TIME          0xFFFFFFFFUL
#define LOOPBACK_ADDRESS            0x0100007FUL     /* 127.0.0.1, network order */
#define WAIT_OBJECT_0_              0
#define COMPLETION_WAIT_MS          5000
#define COMPLETION_KEY              0x0C0FFEE0UL

#define WSAEFAULT_          10014
#define WSAEINVAL_          10022
#define WSAEISCONN_         10056
#define WSAENOTCONN_        10057
#define WSAECONNREFUSED_    10061
#define WSA_IO_PENDING_     997
#define ERROR_INVALID_PARAMETER_ 87
#define ERROR_CONNECTION_REFUSED_ 1225

static const TEST_GUID WsaIdConnectEx =
    { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } };
static const TEST_GUID WsaIdDisconnectEx =
    { 0x7fda2e11, 0x8630, 0x436f, { 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee, 0xc1, 0x57 } };
static const TEST_GUID WsaIdAcceptEx =
    { 0xb5367df1, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } };
static const TEST_GUID WsaIdGetAcceptExSockaddrs =
    { 0xb5367df2, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } };
static const TEST_GUID WsaIdTransmitFile =
    { 0xb5367df0, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } };

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitNamed(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitDecimal(value);
}

/* "CONNECTEX: PASS|FAIL <check>" -- the caller adds detail and ends the line. */
static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "CONNECTEX: PASS " : "CONNECTEX: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Sockets.
---------------------------------------------------------------------------*/
static void Zero(void *memory, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = 0;
}

static void LoopbackAddress(TEST_SOCKADDR_IN *address, USHORT networkPort)
{
    Zero(address, sizeof(*address));
    address->sin_family = AF_INET_;
    address->sin_port = networkPort;
    address->sin_addr = LOOPBACK_ADDRESS;
}

/* A TCP socket bound to 127.0.0.1 on an ephemeral port. */
static SOCKET BoundTcpSocket(void)
{
    TEST_SOCKADDR_IN address;
    SOCKET s = socket(AF_INET_, SOCK_STREAM_, IPPROTO_TCP_);
    if (s == INVALID_SOCKET_) return s;
    LoopbackAddress(&address, 0);
    if (bind(s, &address, sizeof(address)) != 0) {
        closesocket(s);
        return INVALID_SOCKET_;
    }
    return s;
}

static USHORT PortOf(SOCKET s)
{
    TEST_SOCKADDR_IN address;
    int length = sizeof(address);
    Zero(&address, sizeof(address));
    getsockname(s, &address, &length);
    return address.sin_port;
}

/* A port on 127.0.0.1 nobody listens on: bound once, then released. */
static USHORT ClosedPort(void)
{
    SOCKET s = BoundTcpSocket();
    USHORT port = PortOf(s);
    closesocket(s);
    return port;
}

static PVOID LookUpExtension(SOCKET s, const TEST_GUID *guid, DWORD *bytes, int *error)
{
    PVOID routine = NULL;
    *bytes = 0;
    *error = 0;
    if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER_, (PVOID)guid, sizeof(*guid), &routine, sizeof(routine),
                 bytes, NULL, NULL) != 0)
        *error = WSAGetLastError();
    return routine;
}

static PFN_CONNECTEX    g_ConnectEx;
static PFN_DISCONNECTEX g_DisconnectEx;
static SOCKET           g_listener = INVALID_SOCKET_;
static TEST_SOCKADDR_IN g_serverAddress;

/* Wait for the request on `overlapped` (with an event) and give its outcome. */
static BOOL WaitOverlapped(SOCKET s, TEST_OVERLAPPED *overlapped, DWORD *bytes, DWORD *error)
{
    DWORD flags = 0;
    BOOL ok;
    *bytes = 0;
    *error = 0;
    if (WaitForSingleObject(overlapped->hEvent, COMPLETION_WAIT_MS) != WAIT_OBJECT_0_) {
        *error = 0xFFFFFFFF;                  /* never completed */
        return FALSE;
    }
    ok = WSAGetOverlappedResult(s, overlapped, bytes, FALSE, &flags);
    if (!ok) *error = (DWORD)WSAGetLastError();
    return ok;
}

/* A client connected to the listener through ConnectEx with an event, and
   the server's end of it. */
static BOOL ConnectThroughConnectEx(SOCKET *client, SOCKET *server)
{
    TEST_OVERLAPPED overlapped;
    DWORD bytes, error;
    *client = BoundTcpSocket();
    *server = INVALID_SOCKET_;
    if (*client == INVALID_SOCKET_) return FALSE;
    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_ConnectEx(*client, &g_serverAddress, sizeof(g_serverAddress), NULL, 0, NULL, &overlapped) ||
        WSAGetLastError() != WSA_IO_PENDING_ || !WaitOverlapped(*client, &overlapped, &bytes, &error)) {
        CloseHandle(overlapped.hEvent);
        return FALSE;
    }
    CloseHandle(overlapped.hEvent);
    *server = accept(g_listener, NULL, NULL);
    return *server != INVALID_SOCKET_;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckLookups(SOCKET probe)
{
    static const struct { const TEST_GUID *guid; const char *name; } known[] = {
        { &WsaIdConnectEx, "lookup-connectex" }, { &WsaIdDisconnectEx, "lookup-disconnectex" },
        { &WsaIdAcceptEx, "lookup-acceptex" }, { &WsaIdGetAcceptExSockaddrs, "lookup-getacceptexsockaddrs" },
        { &WsaIdTransmitFile, "lookup-transmitfile" },
    };
    TEST_OVERLAPPED overlapped;
    PVOID routine, small = NULL;
    DWORD bytes;
    int error, i, result;

    for (i = 0; i < (int)(sizeof(known) / sizeof(known[0])); i++) {
        routine = LookUpExtension(probe, known[i].guid, &bytes, &error);
        Verdict(routine != NULL && bytes == sizeof(PVOID) && error == 0, known[i].name);
        EmitNamed("bytes", bytes); EmitNamed("error", (DWORD)error); Emit("\r\n");
        if (i == 0) g_ConnectEx = (PFN_CONNECTEX)routine;
        if (i == 1) g_DisconnectEx = (PFN_DISCONNECTEX)routine;
    }

    /* An output buffer too small for a pointer: refused. (Windows XP's
       provider, like Windows 2000's, refuses it before looking at the GUID
       and without setting an error code, so the error is reported, not
       required.) */
    result = WSAIoctl(probe, SIO_GET_EXTENSION_FUNCTION_POINTER_, (PVOID)&WsaIdConnectEx, sizeof(TEST_GUID),
                      &small, 2, &bytes, NULL, NULL);
    error = result == 0 ? 0 : WSAGetLastError();
    Verdict(result == SOCKET_ERROR_ && small == NULL, "lookup-small-output");
    EmitNamed("result", (DWORD)result); EmitNamed("error", (DWORD)error); Emit("\r\n");

    /* An overlapped lookup: answered, and its OVERLAPPED completed. */
    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    routine = NULL;
    result = WSAIoctl(probe, SIO_GET_EXTENSION_FUNCTION_POINTER_, (PVOID)&WsaIdConnectEx, sizeof(TEST_GUID),
                      &routine, sizeof(routine), &bytes, &overlapped, NULL);
    error = result == 0 ? 0 : WSAGetLastError();
    {
        BOOL signalled = WaitForSingleObject(overlapped.hEvent, COMPLETION_WAIT_MS) == WAIT_OBJECT_0_;
        Verdict((result == 0 || error == WSA_IO_PENDING_) && signalled && routine == (PVOID)g_ConnectEx,
                "lookup-overlapped");
        EmitNamed("result", (DWORD)result); EmitNamed("error", (DWORD)error); EmitNamed("signalled", signalled);
        EmitNamed("same-routine", routine == (PVOID)g_ConnectEx); Emit("\r\n");
    }
    CloseHandle(overlapped.hEvent);
}

static void CheckConnectWithEvent(void)
{
    TEST_OVERLAPPED overlapped;
    SOCKET client = BoundTcpSocket(), server;
    DWORD bytes, error, connectTime = NOT_CONNECTED_TIME;
    int length = sizeof(connectTime), issueError;
    BOOL issued, completed;

    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    issued = g_ConnectEx(client, &g_serverAddress, sizeof(g_serverAddress), NULL, 0, NULL, &overlapped);
    issueError = WSAGetLastError();
    completed = WaitOverlapped(client, &overlapped, &bytes, &error);
    server = accept(g_listener, NULL, NULL);
    getsockopt(client, SOL_SOCKET_, SO_CONNECT_TIME_, (char *)&connectTime, &length);
    Verdict(!issued && issueError == WSA_IO_PENDING_ && completed && bytes == 0 && server != INVALID_SOCKET_ &&
            connectTime != NOT_CONNECTED_TIME, "connectex-event");
    EmitNamed("issued", issued); EmitNamed("issue-error", (DWORD)issueError); EmitNamed("completed", completed);
    EmitNamed("bytes", bytes); EmitNamed("error", error); EmitNamed("accepted", server != INVALID_SOCKET_);
    EmitNamed("connect-time-set", connectTime != NOT_CONNECTED_TIME); Emit("\r\n");
    CloseHandle(overlapped.hEvent);
    if (server != INVALID_SOCKET_) closesocket(server);
    closesocket(client);
}

/* ConnectEx through a completion port; with data when `data` is set, to the
   listener or to a port nobody listens on. */
static void CheckConnectWithPort(const char *check, const char *data, DWORD dataLength, BOOL refused)
{
    TEST_OVERLAPPED overlapped;
    TEST_SOCKADDR_IN target;
    SOCKET client = BoundTcpSocket(), server = INVALID_SOCKET_;
    HANDLE port;
    DWORD bytes = 0, packetError = 0;
    ULONG_PTR key = 0;
    PVOID dequeued = NULL;
    BOOL issued, packet;
    int issueError;
    char received[16];
    int receivedLength = 0;

    if (refused) LoopbackAddress(&target, ClosedPort()); else target = g_serverAddress;
    port = CreateIoCompletionPort((HANDLE)client, NULL, COMPLETION_KEY, 0);
    Zero(&overlapped, sizeof(overlapped));
    issued = g_ConnectEx(client, &target, sizeof(target), (PVOID)data, dataLength, NULL, &overlapped);
    issueError = WSAGetLastError();
    packet = GetQueuedCompletionStatus(port, &bytes, &key, &dequeued, COMPLETION_WAIT_MS);
    if (!packet) packetError = GetLastError();
    if (!refused) {
        server = accept(g_listener, NULL, NULL);
        if (server != INVALID_SOCKET_ && dataLength != 0)
            receivedLength = recv(server, received, sizeof(received), 0);
    }
    if (refused)
        Verdict(!issued && issueError == WSA_IO_PENDING_ && !packet && packetError == ERROR_CONNECTION_REFUSED_ &&
                key == COMPLETION_KEY && dequeued == &overlapped, check);
    else
        Verdict(!issued && issueError == WSA_IO_PENDING_ && packet && key == COMPLETION_KEY &&
                dequeued == &overlapped && bytes == dataLength && server != INVALID_SOCKET_ &&
                receivedLength == (int)dataLength, check);
    EmitNamed("issue-error", (DWORD)issueError); EmitNamed("packet", packet); EmitNamed("packet-error", packetError);
    EmitNamed("bytes", bytes); EmitNamed("key-ok", key == COMPLETION_KEY);
    EmitNamed("overlapped-ok", dequeued == &overlapped); EmitNamed("received", (DWORD)receivedLength); Emit("\r\n");
    if (server != INVALID_SOCKET_) closesocket(server);
    closesocket(client);
    CloseHandle(port);
}

/* ConnectEx with data or to a closed port, completion through the event. */
static void CheckConnectWithEventOutcome(const char *check, const char *data, DWORD dataLength, BOOL refused)
{
    TEST_OVERLAPPED overlapped;
    TEST_SOCKADDR_IN target;
    SOCKET client = BoundTcpSocket(), server = INVALID_SOCKET_;
    DWORD bytes, error;
    BOOL issued, completed;
    int issueError, receivedLength = 0;
    char received[16];

    if (refused) LoopbackAddress(&target, ClosedPort()); else target = g_serverAddress;
    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    issued = g_ConnectEx(client, &target, sizeof(target), (PVOID)data, dataLength, NULL, &overlapped);
    issueError = WSAGetLastError();
    completed = WaitOverlapped(client, &overlapped, &bytes, &error);
    if (!refused) {
        server = accept(g_listener, NULL, NULL);
        if (server != INVALID_SOCKET_) receivedLength = recv(server, received, sizeof(received), 0);
        Verdict(!issued && issueError == WSA_IO_PENDING_ && completed && bytes == dataLength &&
                receivedLength == (int)dataLength, check);
    } else {
        Verdict(!issued && issueError == WSA_IO_PENDING_ && !completed && error == WSAECONNREFUSED_, check);
    }
    EmitNamed("issue-error", (DWORD)issueError); EmitNamed("completed", completed); EmitNamed("bytes", bytes);
    EmitNamed("error", error); EmitNamed("received", (DWORD)receivedLength); Emit("\r\n");
    CloseHandle(overlapped.hEvent);
    if (server != INVALID_SOCKET_) closesocket(server);
    closesocket(client);
}

/* ConnectEx refused at once: the expected error, and no completion. */
static void CheckRefusedAtOnce(const char *check, SOCKET s, const void *name, int nameLength, BOOL withOverlapped,
                               int expectedError)
{
    TEST_OVERLAPPED overlapped;
    BOOL issued;
    int error;
    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    issued = g_ConnectEx(s, name, nameLength, NULL, 0, NULL, withOverlapped ? &overlapped : NULL);
    error = WSAGetLastError();
    Verdict(!issued && error == expectedError, check);
    EmitNamed("issued", issued); EmitNamed("error", (DWORD)error); Emit("\r\n");
    CloseHandle(overlapped.hEvent);
}

static void CheckPreconditions(void)
{
    SOCKET unbound = socket(AF_INET_, SOCK_STREAM_, IPPROTO_TCP_);
    SOCKET datagram = socket(AF_INET_, SOCK_DGRAM_, IPPROTO_UDP_);
    SOCKET bound = BoundTcpSocket(), client, server;
    TEST_SOCKADDR_IN address;

    CheckRefusedAtOnce("connectex-unbound", unbound, &g_serverAddress, sizeof(g_serverAddress), TRUE, WSAEINVAL_);
    LoopbackAddress(&address, 0);
    bind(datagram, &address, sizeof(address));
    CheckRefusedAtOnce("connectex-udp", datagram, &g_serverAddress, sizeof(g_serverAddress), TRUE, WSAEINVAL_);
    CheckRefusedAtOnce("connectex-no-overlapped", bound, &g_serverAddress, sizeof(g_serverAddress), FALSE,
                       ERROR_INVALID_PARAMETER_);
    CheckRefusedAtOnce("connectex-short-name", bound, &g_serverAddress, 4, TRUE, WSAEFAULT_);
    if (ConnectThroughConnectEx(&client, &server)) {
        CheckRefusedAtOnce("connectex-connected", client, &g_serverAddress, sizeof(g_serverAddress), TRUE,
                           WSAEISCONN_);
        closesocket(server);
        closesocket(client);
    } else {
        Verdict(FALSE, "connectex-connected"); Emit(" (no connection)\r\n");
    }
    closesocket(unbound);
    closesocket(datagram);
    closesocket(bound);
}

/* Data both ways over a ConnectEx connection, overlapped, without
   SO_UPDATE_CONNECT_CONTEXT (Steam's use). */
static void CheckInputOutput(void)
{
    static char outbound[] = "client->server", inbound[] = "server->client";
    char buffer[32];
    TEST_OVERLAPPED overlapped;
    TEST_WSABUF wsabuf;
    SOCKET client, server;
    DWORD bytes = 0, flags = 0, error = 0, sent = 0;
    int serverReceived = 0, sendResult, recvResult;
    BOOL received = FALSE;

    if (!ConnectThroughConnectEx(&client, &server)) {
        Verdict(FALSE, "io-after-connectex"); Emit(" (no connection)\r\n");
        return;
    }
    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    wsabuf.buf = outbound; wsabuf.len = sizeof(outbound) - 1;
    sendResult = WSASend(client, &wsabuf, 1, &sent, 0, &overlapped, NULL);
    if (sendResult != 0 && WSAGetLastError() == WSA_IO_PENDING_) WaitOverlapped(client, &overlapped, &sent, &error);
    serverReceived = recv(server, buffer, sizeof(buffer), 0);
    send(server, inbound, sizeof(inbound) - 1, 0);
    ResetEvent(overlapped.hEvent);
    wsabuf.buf = buffer; wsabuf.len = sizeof(buffer);
    recvResult = WSARecv(client, &wsabuf, 1, &bytes, &flags, &overlapped, NULL);
    if (recvResult == 0 || WSAGetLastError() == WSA_IO_PENDING_)
        received = WaitOverlapped(client, &overlapped, &bytes, &error);
    Verdict(serverReceived == (int)(sizeof(outbound) - 1) && received && bytes == sizeof(inbound) - 1,
            "io-after-connectex");
    EmitNamed("server-received", (DWORD)serverReceived); EmitNamed("client-received", bytes);
    EmitNamed("error", error); Emit("\r\n");
    CloseHandle(overlapped.hEvent);

    /* Without SO_UPDATE_CONNECT_CONTEXT the socket is not "connected" for
       shutdown (Windows XP documents it). */
    recvResult = shutdown(client, SD_SEND_);
    error = recvResult == 0 ? 0 : (DWORD)WSAGetLastError();
    Verdict(recvResult == SOCKET_ERROR_ && error == WSAENOTCONN_, "no-update-shutdown");
    EmitNamed("result", (DWORD)recvResult); EmitNamed("error", error); Emit("\r\n");
    closesocket(server);
    closesocket(client);
}

static void CheckUpdateConnectContext(void)
{
    SOCKET client, server, bound = BoundTcpSocket();
    int result, error, nodelay = 1, length;
    TEST_OVERLAPPED overlapped;
    DWORD bytes, completionError;

    /* TCP_NODELAY before the connection, then the update. */
    client = BoundTcpSocket();
    setsockopt(client, IPPROTO_TCP_, TCP_NODELAY_, (const char *)&nodelay, sizeof(nodelay));
    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ConnectEx(client, &g_serverAddress, sizeof(g_serverAddress), NULL, 0, NULL, &overlapped);
    WaitOverlapped(client, &overlapped, &bytes, &completionError);
    CloseHandle(overlapped.hEvent);
    server = accept(g_listener, NULL, NULL);

    result = setsockopt(client, SOL_SOCKET_, SO_UPDATE_CONNECT_CONTEXT_, NULL, 0);
    error = result == 0 ? 0 : WSAGetLastError();
    Verdict(result == 0, "update-context");
    EmitNamed("result", (DWORD)result); EmitNamed("error", (DWORD)error); Emit("\r\n");

    nodelay = 0;
    length = sizeof(nodelay);
    result = getsockopt(client, IPPROTO_TCP_, TCP_NODELAY_, (char *)&nodelay, &length);
    Verdict(result == 0 && nodelay != 0, "update-context-nodelay");
    EmitNamed("result", (DWORD)result); EmitNamed("nodelay", (DWORD)nodelay); Emit("\r\n");

    result = shutdown(client, SD_SEND_);
    error = result == 0 ? 0 : WSAGetLastError();
    Verdict(result == 0, "update-context-shutdown");
    EmitNamed("result", (DWORD)result); EmitNamed("error", (DWORD)error); Emit("\r\n");
    {
        char buffer[4];
        int eof = server != INVALID_SOCKET_ ? recv(server, buffer, sizeof(buffer), 0) : -1;
        Verdict(eof == 0, "update-context-server-eof");
        EmitNamed("recv", (DWORD)eof); Emit("\r\n");
    }
    if (server != INVALID_SOCKET_) closesocket(server);
    closesocket(client);

    result = setsockopt(bound, SOL_SOCKET_, SO_UPDATE_CONNECT_CONTEXT_, NULL, 0);
    error = result == 0 ? 0 : WSAGetLastError();
    Verdict(result == SOCKET_ERROR_ && error == WSAENOTCONN_, "update-context-unconnected");
    EmitNamed("result", (DWORD)result); EmitNamed("error", (DWORD)error); Emit("\r\n");
    closesocket(bound);
}

static void CheckDisconnectEx(void)
{
    SOCKET client, server, bound = BoundTcpSocket();
    TEST_OVERLAPPED overlapped;
    DWORD bytes, error;
    BOOL ok;
    int lastError, eof;
    char buffer[4];

    /* Synchronous: TRUE, and the server reads end-of-stream. */
    if (ConnectThroughConnectEx(&client, &server)) {
        ok = g_DisconnectEx(client, NULL, 0, 0);
        lastError = ok ? 0 : WSAGetLastError();
        eof = recv(server, buffer, sizeof(buffer), 0);
        Verdict(ok && eof == 0, "disconnectex-sync");
        EmitNamed("ok", ok); EmitNamed("error", (DWORD)lastError); EmitNamed("server-recv", (DWORD)eof); Emit("\r\n");
        closesocket(server);
        closesocket(client);
    } else {
        Verdict(FALSE, "disconnectex-sync"); Emit(" (no connection)\r\n");
    }

    /* Overlapped. */
    if (ConnectThroughConnectEx(&client, &server)) {
        Zero(&overlapped, sizeof(overlapped));
        overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ok = g_DisconnectEx(client, &overlapped, 0, 0);
        lastError = ok ? 0 : WSAGetLastError();
        if (ok || lastError == WSA_IO_PENDING_) ok = WaitOverlapped(client, &overlapped, &bytes, &error);
        else error = (DWORD)lastError;
        eof = recv(server, buffer, sizeof(buffer), 0);
        Verdict(ok && eof == 0, "disconnectex-overlapped");
        EmitNamed("issue-error", (DWORD)lastError); EmitNamed("ok", ok); EmitNamed("error", error);
        EmitNamed("server-recv", (DWORD)eof); Emit("\r\n");
        CloseHandle(overlapped.hEvent);
        closesocket(server);
        closesocket(client);
    } else {
        Verdict(FALSE, "disconnectex-overlapped"); Emit(" (no connection)\r\n");
    }

    /* Arguments Windows XP refuses: other flags, a reserved value. */
    ok = g_DisconnectEx(bound, NULL, 1, 0);
    lastError = ok ? 0 : WSAGetLastError();
    Verdict(!ok && lastError == WSAEINVAL_, "disconnectex-bad-flags");
    EmitNamed("error", (DWORD)lastError); Emit("\r\n");
    ok = g_DisconnectEx(bound, NULL, 0, 1);
    lastError = ok ? 0 : WSAGetLastError();
    Verdict(!ok && lastError == WSAEINVAL_, "disconnectex-reserved");
    EmitNamed("error", (DWORD)lastError); Emit("\r\n");

    /* Not connected. */
    ok = g_DisconnectEx(bound, NULL, 0, 0);
    lastError = ok ? 0 : WSAGetLastError();
    Verdict(!ok && lastError == WSAENOTCONN_, "disconnectex-unconnected");
    EmitNamed("error", (DWORD)lastError); Emit("\r\n");
    closesocket(bound);

    /* TF_REUSE_SOCKET on a connected socket. */
    if (ConnectThroughConnectEx(&client, &server)) {
        ok = g_DisconnectEx(client, NULL, TF_REUSE_SOCKET_, 0);
        lastError = ok ? 0 : WSAGetLastError();
        eof = recv(server, buffer, sizeof(buffer), 0);
        Verdict(ok && eof == 0, "disconnectex-reuse");
        EmitNamed("ok", ok); EmitNamed("error", (DWORD)lastError); EmitNamed("server-recv", (DWORD)eof); Emit("\r\n");
        closesocket(server);
        closesocket(client);
    } else {
        Verdict(FALSE, "disconnectex-reuse"); Emit(" (no connection)\r\n");
    }
}

static int RunChecks(void)
{
    TEST_WSADATA data;
    SOCKET probe;
    int length;
    static const char payload[] = "hello";

    if (WSAStartup(0x0202, &data) != 0) {
        Emit("CONNECTEX: FAIL wsastartup\r\n");
        return 1;
    }
    probe = socket(AF_INET_, SOCK_STREAM_, IPPROTO_TCP_);
    CheckLookups(probe);
    closesocket(probe);
    if (g_ConnectEx == NULL || g_DisconnectEx == NULL) {
        Emit("CONNECTEX: RESULT pass="); EmitDecimal((DWORD)g_passed); Emit(" fail=");
        EmitDecimal((DWORD)g_failed); Emit(" (no extension functions: the remaining checks cannot run)\r\n");
        return g_failed;
    }

    g_listener = BoundTcpSocket();
    listen(g_listener, 8);
    length = sizeof(g_serverAddress);
    getsockname(g_listener, &g_serverAddress, &length);

    CheckConnectWithEvent();
    CheckConnectWithPort("connectex-iocp", NULL, 0, FALSE);
    CheckConnectWithEventOutcome("connectex-data", payload, sizeof(payload) - 1, FALSE);
    CheckConnectWithPort("connectex-data-iocp", payload, sizeof(payload) - 1, FALSE);
    CheckConnectWithEventOutcome("connectex-refused", NULL, 0, TRUE);
    CheckConnectWithPort("connectex-refused-iocp", NULL, 0, TRUE);
    CheckConnectWithEventOutcome("connectex-refused-data", payload, sizeof(payload) - 1, TRUE);
    CheckConnectWithPort("connectex-refused-data-iocp", payload, sizeof(payload) - 1, TRUE);
    CheckPreconditions();
    CheckInputOutput();
    CheckUpdateConnectContext();
    CheckDisconnectEx();

    closesocket(g_listener);
    WSACleanup();
    Emit("CONNECTEX: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void) { ExitProcess((UINT)RunChecks()); }
