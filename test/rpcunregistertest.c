/*===========================================================================
  rpcunregistertest.c -- RPCUNRT.EXE: on-target test of Windows XP's
                         RpcServerUnregisterIfEx -- on Windows 2000 through
                         the augmented rpcrt4 (ExRpcrt4,
                         modules/exrpcrt4/exrpcrt4_unregister.c, over
                         Windows 2000's own RPC runtime) and on Windows XP SP3
                         (its own rpcrt4). Both must give Windows XP's
                         answers.

  The program is an RPC server and its own client. Two interfaces, A and B,
  are registered; each has three procedures, written by hand the way a MIDL
  stub drives the NDR's context-handle routines:
      0 Open(cookie, strict)   a new context handle whose context holds the
                               cookie; strict: guarded by its interface
                               (MIDL's [strict_context_handle]), otherwise
                               the NDR's default guard
      1 Use(handle)            the handle's cookie
      2 Close(handle)          the handle closed (no rundown)
  Every handle is serialized (RPC_CONTEXT_HANDLE_SERIALIZE). The rundown
  routine records each cookie it is given.

  On a local (ncalrpc) and a connection-oriented (ncacn_ip_tcp, loopback)
  binding, the client opens two strict handles and a non-strict one on A and
  a strict one on B, and the server calls RpcServerUnregisterIfEx(A, NULL,
  TRUE): the two strict handles of A -- and only they -- are run down; B's
  handle still answers; A refuses local calls (RPC_S_UNKNOWN_IF); A registered
  again, its non-strict handle still answers and the strict ones are gone
  (RPC_X_SS_CONTEXT_MISMATCH). Then RpcServerUnregisterIfEx(A, NULL, FALSE)
  with two new strict handles: destroyed, not run down. Finally the argument
  checks: a NULL interface (ERROR_INVALID_PARAMETER), an interface never
  registered (RPC_S_UNKNOWN_IF), one unregistered already
  (RPC_S_UNKNOWN_MGR_TYPE).

  One "RPCUNRT: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "RPCUNRT: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, PVOID);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)

/*---------------------------------------------------------------------------
  The RPC runtime's types (rpcdce.h, rpcdcep.h, rpcndr.h).
---------------------------------------------------------------------------*/
typedef LONG  RPC_STATUS;
typedef PVOID RPC_BINDING_HANDLE;

#define RPC_S_OK                            0L
#define ERROR_INVALID_PARAMETER_            87L
#define RPC_S_UNKNOWN_MGR_TYPE_             1716L
#define RPC_S_UNKNOWN_IF_                   1717L
#define RPC_X_SS_CONTEXT_MISMATCH_          6L        /* ERROR_INVALID_HANDLE */
#define RPC_C_PROTSEQ_MAX_REQS_DEFAULT_     10U
#define RPC_C_LISTEN_MAX_CALLS_DEFAULT_     1234U
#define RPC_CONTEXT_HANDLE_SERIALIZE_       0x10000000UL
#define RPC_C_AUTHN_WINNT_                  10UL      /* NTLM */
#define RPC_C_AUTHN_LEVEL_CONNECT_          2UL
#define RPC_C_AUTHZ_NONE_                   0UL
#define RPC_CONTEXT_HANDLE_DEFAULT_GUARD_   ((void *)(LONG_PTR)0xFFFFF00DL)
#define WIRE_CONTEXT_SIZE                   20        /* attributes + UUID */

typedef struct { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } TEST_UUID;
typedef struct { TEST_UUID SyntaxGUID; WORD MajorVersion; WORD MinorVersion; } TEST_SYNTAX_IDENTIFIER;

typedef struct TEST_RPC_MESSAGE {
    RPC_BINDING_HANDLE Handle;
    ULONG              DataRepresentation;
    void              *Buffer;
    UINT               BufferLength;
    UINT               ProcNum;
    TEST_SYNTAX_IDENTIFIER *TransferSyntax;
    void              *RpcInterfaceInformation;
    void              *ReservedForRuntime;
    void              *ManagerEpv;
    void              *ImportContext;
    ULONG              RpcFlags;
} TEST_RPC_MESSAGE;

typedef void (WINAPI *TEST_DISPATCH_FUNCTION)(TEST_RPC_MESSAGE *message);

typedef struct TEST_DISPATCH_TABLE {
    UINT                    DispatchTableCount;
    TEST_DISPATCH_FUNCTION *DispatchTable;
    LONG_PTR                Reserved;
} TEST_DISPATCH_TABLE;

/* RPC_SERVER_INTERFACE and RPC_CLIENT_INTERFACE share this layout. */
typedef struct TEST_RPC_INTERFACE {
    UINT                    Length;
    TEST_SYNTAX_IDENTIFIER  InterfaceId;
    TEST_SYNTAX_IDENTIFIER  TransferSyntax;
    TEST_DISPATCH_TABLE    *DispatchTable;
    UINT                    RpcProtseqEndpointCount;
    void                   *RpcProtseqEndpoint;
    void                   *DefaultManagerEpv;
    const void             *InterpreterInfo;
    UINT                    Flags;
} TEST_RPC_INTERFACE;

typedef char TEST_RPC_INTERFACE_IS_44H[sizeof(TEST_RPC_INTERFACE) == 0x44 ? 1 : -1];

typedef struct TEST_NDR_SCONTEXT { void *pad[2]; void *userContext; } *TEST_NDR_SCONTEXT;
typedef void (WINAPI *TEST_NDR_RUNDOWN)(void *context);

/* rpcrt4, looked up so the program starts on a Windows 2000 whose rpcrt4
   lacks Windows XP's name (and says so). */
typedef RPC_STATUS (WINAPI *PFN_RpcServerUseProtseqEpW)(const WCHAR *, UINT, const WCHAR *, void *);
typedef RPC_STATUS (WINAPI *PFN_RpcServerUseProtseqW)(const WCHAR *, UINT, void *);
typedef RPC_STATUS (WINAPI *PFN_RpcServerRegisterIfEx)(void *, void *, void *, UINT, UINT, void *);
typedef RPC_STATUS (WINAPI *PFN_RpcServerRegisterAuthInfoW)(const WCHAR *, ULONG, void *, void *);
typedef RPC_STATUS (WINAPI *PFN_RpcBindingSetAuthInfoW)(RPC_BINDING_HANDLE, const WCHAR *, ULONG, ULONG, void *,
                                                       ULONG);
typedef RPC_STATUS (WINAPI *PFN_RpcServerUnregisterIf)(void *, void *, UINT);
typedef RPC_STATUS (WINAPI *PFN_RpcServerUnregisterIfEx)(void *, void *, int);
typedef RPC_STATUS (WINAPI *PFN_RpcServerListen)(UINT, UINT, UINT);
typedef RPC_STATUS (WINAPI *PFN_RpcMgmtStopServerListening)(RPC_BINDING_HANDLE);
typedef RPC_STATUS (WINAPI *PFN_RpcMgmtWaitServerListen)(void);
typedef RPC_STATUS (WINAPI *PFN_RpcServerInqBindings)(void **);
typedef RPC_STATUS (WINAPI *PFN_RpcBindingVectorFree)(void **);
typedef RPC_STATUS (WINAPI *PFN_RpcBindingToStringBindingW)(RPC_BINDING_HANDLE, WCHAR **);
typedef RPC_STATUS (WINAPI *PFN_RpcStringBindingParseW)(const WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **);
typedef RPC_STATUS (WINAPI *PFN_RpcStringBindingComposeW)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
                                                         const WCHAR *, WCHAR **);
typedef RPC_STATUS (WINAPI *PFN_RpcBindingFromStringBindingW)(const WCHAR *, RPC_BINDING_HANDLE *);
typedef RPC_STATUS (WINAPI *PFN_RpcBindingFree)(RPC_BINDING_HANDLE *);
typedef RPC_STATUS (WINAPI *PFN_RpcStringFreeW)(WCHAR **);
typedef RPC_STATUS (WINAPI *PFN_I_RpcGetBuffer)(TEST_RPC_MESSAGE *);
typedef RPC_STATUS (WINAPI *PFN_I_RpcSendReceive)(TEST_RPC_MESSAGE *);
typedef RPC_STATUS (WINAPI *PFN_I_RpcFreeBuffer)(TEST_RPC_MESSAGE *);
typedef TEST_NDR_SCONTEXT (WINAPI *PFN_NDRSContextUnmarshall2)(RPC_BINDING_HANDLE, void *, ULONG, void *, ULONG);
typedef void (WINAPI *PFN_NDRSContextMarshall2)(RPC_BINDING_HANDLE, TEST_NDR_SCONTEXT, void *, TEST_NDR_RUNDOWN,
                                                void *, ULONG);

static PFN_RpcServerUseProtseqEpW       pRpcServerUseProtseqEpW;
static PFN_RpcServerUseProtseqW         pRpcServerUseProtseqW;
static PFN_RpcServerRegisterIfEx        pRpcServerRegisterIfEx;
static PFN_RpcServerRegisterAuthInfoW   pRpcServerRegisterAuthInfoW;
static PFN_RpcBindingSetAuthInfoW       pRpcBindingSetAuthInfoW;
static PFN_RpcServerUnregisterIf        pRpcServerUnregisterIf;
static PFN_RpcServerUnregisterIfEx      pRpcServerUnregisterIfEx;
static PFN_RpcServerListen              pRpcServerListen;
static PFN_RpcMgmtStopServerListening   pRpcMgmtStopServerListening;
static PFN_RpcMgmtWaitServerListen      pRpcMgmtWaitServerListen;
static PFN_RpcServerInqBindings         pRpcServerInqBindings;
static PFN_RpcBindingVectorFree         pRpcBindingVectorFree;
static PFN_RpcBindingToStringBindingW   pRpcBindingToStringBindingW;
static PFN_RpcStringBindingParseW       pRpcStringBindingParseW;
static PFN_RpcStringBindingComposeW     pRpcStringBindingComposeW;
static PFN_RpcBindingFromStringBindingW pRpcBindingFromStringBindingW;
static PFN_RpcBindingFree               pRpcBindingFree;
static PFN_RpcStringFreeW               pRpcStringFreeW;
static PFN_I_RpcGetBuffer               pI_RpcGetBuffer;
static PFN_I_RpcSendReceive             pI_RpcSendReceive;
static PFN_I_RpcFreeBuffer              pI_RpcFreeBuffer;
static PFN_NDRSContextUnmarshall2       pNDRSContextUnmarshall2;
static PFN_NDRSContextMarshall2         pNDRSContextMarshall2;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = L"COM1";
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

/* "<transport>-<check>" or the check alone. */
static void EmitCheckName(const char *transport, const char *check)
{
    if (transport != NULL) { Emit(transport); Emit("-"); }
    Emit(check);
}

static void Check(BOOL passed, const char *transport, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "RPCUNRT: PASS " : "RPCUNRT: FAIL ");
    EmitCheckName(transport, check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

static void Info(const char *transport, const char *check, DWORD value)
{
    Emit("RPCUNRT: INFO ");
    EmitCheckName(transport, check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  The two interfaces and a third that is never registered.
---------------------------------------------------------------------------*/
#define PROCEDURE_OPEN    0
#define PROCEDURE_USE     1
#define PROCEDURE_CLOSE   2

static const TEST_SYNTAX_IDENTIFIER kNdrTransferSyntax =
    { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, 2, 0 };

static void WINAPI OpenOnA(TEST_RPC_MESSAGE *message);
static void WINAPI UseOnA(TEST_RPC_MESSAGE *message);
static void WINAPI CloseOnA(TEST_RPC_MESSAGE *message);
static void WINAPI OpenOnB(TEST_RPC_MESSAGE *message);
static void WINAPI UseOnB(TEST_RPC_MESSAGE *message);
static void WINAPI CloseOnB(TEST_RPC_MESSAGE *message);

static TEST_DISPATCH_FUNCTION g_dispatchA[3] = { OpenOnA, UseOnA, CloseOnA };
static TEST_DISPATCH_FUNCTION g_dispatchB[3] = { OpenOnB, UseOnB, CloseOnB };
static TEST_DISPATCH_TABLE    g_dispatchTableA = { 3, g_dispatchA, 0 };
static TEST_DISPATCH_TABLE    g_dispatchTableB = { 3, g_dispatchB, 0 };

/* What the server registers: a strict handle's guard is &InterfaceId here. */
static TEST_RPC_INTERFACE g_serverInterfaceA = {
    sizeof(TEST_RPC_INTERFACE),
    { { 0x6F6C1D2A, 0x3B4E, 0x4C5D, { 0x8E, 0x9F, 0xA0, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5 } }, 1, 0 },
    { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, 2, 0 },
    &g_dispatchTableA, 0, NULL, NULL, NULL, 0 };
static TEST_RPC_INTERFACE g_serverInterfaceB = {
    sizeof(TEST_RPC_INTERFACE),
    { { 0x6F6C1D2A, 0x3B4E, 0x4C5D, { 0x8E, 0x9F, 0xA0, 0xB1, 0xC2, 0xD3, 0xE4, 0xF6 } }, 1, 0 },
    { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, 2, 0 },
    &g_dispatchTableB, 0, NULL, NULL, NULL, 0 };
static TEST_RPC_INTERFACE g_serverInterfaceNeverRegistered = {
    sizeof(TEST_RPC_INTERFACE),
    { { 0x6F6C1D2A, 0x3B4E, 0x4C5D, { 0x8E, 0x9F, 0xA0, 0xB1, 0xC2, 0xD3, 0xE4, 0xF7 } }, 1, 0 },
    { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, 2, 0 },
    NULL, 0, NULL, NULL, NULL, 0 };

/* What the client calls through (no dispatch table). */
static TEST_RPC_INTERFACE g_clientInterfaceA, g_clientInterfaceB;

static void MakeClientInterface(TEST_RPC_INTERFACE *client, const TEST_RPC_INTERFACE *server)
{
    *client = *server;
    client->DispatchTable = NULL;
    client->TransferSyntax = kNdrTransferSyntax;
}

/*---------------------------------------------------------------------------
  The server's procedures, as a MIDL stub drives the NDR.
---------------------------------------------------------------------------*/
#define MAXIMUM_RUNDOWNS 64

static LONG volatile g_rundownCount;
static DWORD         g_rundownCookies[MAXIMUM_RUNDOWNS];

/* The handle's context: a heap DWORD holding the cookie. */
static void WINAPI RundownContext(void *context)
{
    LONG index = InterlockedIncrement(&g_rundownCount) - 1;
    if (index < MAXIMUM_RUNDOWNS) g_rundownCookies[index] = *(DWORD *)context;
    HeapFree(GetProcessHeap(), 0, context);
}

static void Open(TEST_RPC_MESSAGE *message, TEST_RPC_INTERFACE *serverInterface)
{
    const DWORD *input = (const DWORD *)message->Buffer;
    DWORD cookie = input[0], strict = input[1];
    void *guard = strict ? (void *)&serverInterface->InterfaceId : RPC_CONTEXT_HANDLE_DEFAULT_GUARD_;
    DWORD *context;
    TEST_NDR_SCONTEXT handle;

    handle = pNDRSContextUnmarshall2(message->Handle, NULL, message->DataRepresentation, guard,
                                     RPC_CONTEXT_HANDLE_SERIALIZE_);
    context = (DWORD *)HeapAlloc(GetProcessHeap(), 0, sizeof(DWORD));
    if (context != NULL) *context = cookie;
    handle->userContext = context;
    message->BufferLength = WIRE_CONTEXT_SIZE;
    if (pI_RpcGetBuffer(message) != RPC_S_OK) return;
    pNDRSContextMarshall2(message->Handle, handle, message->Buffer, RundownContext, guard,
                          RPC_CONTEXT_HANDLE_SERIALIZE_);
}

static TEST_NDR_SCONTEXT ReceiveHandle(TEST_RPC_MESSAGE *message, TEST_RPC_INTERFACE *serverInterface,
                                       void **guard)
{
    /* The client tells which guard the handle was opened with (after the wire
       handle), as the stub of a strict or a non-strict handle knows. */
    const BYTE *input = (const BYTE *)message->Buffer;
    DWORD strict = *(const DWORD *)(input + WIRE_CONTEXT_SIZE);
    *guard = strict ? (void *)&serverInterface->InterfaceId : RPC_CONTEXT_HANDLE_DEFAULT_GUARD_;
    return pNDRSContextUnmarshall2(message->Handle, (void *)input, message->DataRepresentation, *guard,
                                   RPC_CONTEXT_HANDLE_SERIALIZE_);
}

static void Use(TEST_RPC_MESSAGE *message, TEST_RPC_INTERFACE *serverInterface)
{
    void *guard;
    TEST_NDR_SCONTEXT handle = ReceiveHandle(message, serverInterface, &guard);
    DWORD cookie = handle->userContext != NULL ? *(DWORD *)handle->userContext : 0;
    message->BufferLength = sizeof(DWORD);
    if (pI_RpcGetBuffer(message) != RPC_S_OK) return;
    *(DWORD *)message->Buffer = cookie;
}

static void Close(TEST_RPC_MESSAGE *message, TEST_RPC_INTERFACE *serverInterface)
{
    void *guard;
    TEST_NDR_SCONTEXT handle = ReceiveHandle(message, serverInterface, &guard);
    if (handle->userContext != NULL) HeapFree(GetProcessHeap(), 0, handle->userContext);
    handle->userContext = NULL;                    /* closed: no rundown */
    message->BufferLength = WIRE_CONTEXT_SIZE;
    if (pI_RpcGetBuffer(message) != RPC_S_OK) return;
    pNDRSContextMarshall2(message->Handle, handle, message->Buffer, RundownContext, guard,
                          RPC_CONTEXT_HANDLE_SERIALIZE_);
}

static void WINAPI OpenOnA(TEST_RPC_MESSAGE *message)  { Open(message, &g_serverInterfaceA); }
static void WINAPI UseOnA(TEST_RPC_MESSAGE *message)   { Use(message, &g_serverInterfaceA); }
static void WINAPI CloseOnA(TEST_RPC_MESSAGE *message) { Close(message, &g_serverInterfaceA); }
static void WINAPI OpenOnB(TEST_RPC_MESSAGE *message)  { Open(message, &g_serverInterfaceB); }
static void WINAPI UseOnB(TEST_RPC_MESSAGE *message)   { Use(message, &g_serverInterfaceB); }
static void WINAPI CloseOnB(TEST_RPC_MESSAGE *message) { Close(message, &g_serverInterfaceB); }

/*---------------------------------------------------------------------------
  Registration: a plain interface (no flags, no security callback). Windows
  XP SP2's runtime refuses unauthenticated calls that arrive over a network
  protocol, so the loopback TCP binding authenticates (NTLM, connect level,
  the caller's own credentials) and the server registers NTLM for it; local
  (ncalrpc) calls need no authentication on either system.
---------------------------------------------------------------------------*/
static RPC_STATUS RegisterInterface(TEST_RPC_INTERFACE *serverInterface)
{
    return pRpcServerRegisterIfEx(serverInterface, NULL, NULL, 0, RPC_C_LISTEN_MAX_CALLS_DEFAULT_, NULL);
}

/*---------------------------------------------------------------------------
  The client's side: one call, its reply copied out.
---------------------------------------------------------------------------*/
typedef struct CLIENT_HANDLE {
    TEST_RPC_INTERFACE *Interface;
    DWORD               Strict;
    DWORD               Cookie;
    BYTE                Wire[WIRE_CONTEXT_SIZE];
} CLIENT_HANDLE;

static RPC_STATUS Call(RPC_BINDING_HANDLE binding, TEST_RPC_INTERFACE *clientInterface, UINT procedure,
                       const void *input, UINT inputLength, void *output, UINT outputLength)
{
    TEST_RPC_MESSAGE message;
    RPC_STATUS status;
    UINT index;
    BYTE *clear = (BYTE *)&message;
    for (index = 0; index < sizeof(message); index++) clear[index] = 0;
    message.Handle = binding;
    message.RpcInterfaceInformation = clientInterface;
    message.ProcNum = procedure;
    message.BufferLength = inputLength;
    status = pI_RpcGetBuffer(&message);
    if (status != RPC_S_OK) return status;
    for (index = 0; index < inputLength; index++) ((BYTE *)message.Buffer)[index] = ((const BYTE *)input)[index];
    status = pI_RpcSendReceive(&message);          /* on a failure the runtime has freed the buffer */
    if (status != RPC_S_OK) return status;
    if (message.BufferLength < outputLength) status = -1;
    else for (index = 0; index < outputLength; index++) ((BYTE *)output)[index] = ((const BYTE *)message.Buffer)[index];
    pI_RpcFreeBuffer(&message);
    return status;
}

static RPC_STATUS OpenHandle(RPC_BINDING_HANDLE binding, CLIENT_HANDLE *handle, TEST_RPC_INTERFACE *clientInterface,
                             DWORD cookie, DWORD strict)
{
    DWORD input[2];
    input[0] = cookie;
    input[1] = strict;
    handle->Interface = clientInterface;
    handle->Strict = strict;
    handle->Cookie = cookie;
    return Call(binding, clientInterface, PROCEDURE_OPEN, input, sizeof(input), handle->Wire, WIRE_CONTEXT_SIZE);
}

static RPC_STATUS HandleCall(RPC_BINDING_HANDLE binding, CLIENT_HANDLE *handle, UINT procedure, void *output,
                             UINT outputLength)
{
    BYTE input[WIRE_CONTEXT_SIZE + sizeof(DWORD)];
    UINT index;
    for (index = 0; index < WIRE_CONTEXT_SIZE; index++) input[index] = handle->Wire[index];
    *(DWORD *)(input + WIRE_CONTEXT_SIZE) = handle->Strict;
    return Call(binding, handle->Interface, procedure, input, sizeof(input), output, outputLength);
}

/* Use: RPC_S_OK and the handle's own cookie, or the call's failure. */
static RPC_STATUS UseHandle(RPC_BINDING_HANDLE binding, CLIENT_HANDLE *handle, DWORD *cookie)
{
    *cookie = 0;
    return HandleCall(binding, handle, PROCEDURE_USE, cookie, sizeof(DWORD));
}

static RPC_STATUS CloseClientHandle(RPC_BINDING_HANDLE binding, CLIENT_HANDLE *handle)
{
    return HandleCall(binding, handle, PROCEDURE_CLOSE, handle->Wire, WIRE_CONTEXT_SIZE);
}

static BOOL WasRunDown(DWORD cookie, LONG firstRundown)
{
    LONG index;
    for (index = firstRundown; index < g_rundownCount && index < MAXIMUM_RUNDOWNS; index++)
        if (g_rundownCookies[index] == cookie) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  The checks on one binding.
---------------------------------------------------------------------------*/
static void TestTransport(const char *transport, RPC_BINDING_HANDLE binding, DWORD cookieBase, BOOL localBinding)
{
    CLIENT_HANDLE strictA1, strictA2, plainA3, strictB1, strictA4, strictA5;
    RPC_STATUS status, statusA1, statusA2, statusA3, statusB1;
    DWORD cookie, cookieA1, cookieA2, cookieA3, cookieB1;
    LONG rundownsBefore;

    /* four handles, each answering with its own cookie */
    statusA1 = OpenHandle(binding, &strictA1, &g_clientInterfaceA, cookieBase + 1, TRUE);
    statusA2 = OpenHandle(binding, &strictA2, &g_clientInterfaceA, cookieBase + 2, TRUE);
    statusA3 = OpenHandle(binding, &plainA3,  &g_clientInterfaceA, cookieBase + 3, FALSE);
    statusB1 = OpenHandle(binding, &strictB1, &g_clientInterfaceB, cookieBase + 4, TRUE);
    Check(statusA1 == RPC_S_OK && statusA2 == RPC_S_OK && statusA3 == RPC_S_OK && statusB1 == RPC_S_OK,
          transport, "open-handles", (DWORD)(statusA1 | statusA2 | statusA3 | statusB1));
    statusA1 = UseHandle(binding, &strictA1, &cookieA1);
    statusA2 = UseHandle(binding, &strictA2, &cookieA2);
    statusA3 = UseHandle(binding, &plainA3,  &cookieA3);
    statusB1 = UseHandle(binding, &strictB1, &cookieB1);
    Check(statusA1 == RPC_S_OK && cookieA1 == cookieBase + 1 && statusA2 == RPC_S_OK && cookieA2 == cookieBase + 2 &&
          statusA3 == RPC_S_OK && cookieA3 == cookieBase + 3 && statusB1 == RPC_S_OK && cookieB1 == cookieBase + 4,
          transport, "use-handles", (DWORD)(statusA1 | statusA2 | statusA3 | statusB1));

    /* A unregistered, its strict handles run down */
    rundownsBefore = g_rundownCount;
    status = pRpcServerUnregisterIfEx(&g_serverInterfaceA, NULL, TRUE);
    Check(status == RPC_S_OK, transport, "unregister-with-rundown", (DWORD)status);
    Check(g_rundownCount - rundownsBefore == 2 && WasRunDown(cookieBase + 1, rundownsBefore) &&
          WasRunDown(cookieBase + 2, rundownsBefore),
          transport, "strict-handles-of-interface-run-down", (DWORD)(g_rundownCount - rundownsBefore));
    status = UseHandle(binding, &strictB1, &cookie);
    Check(status == RPC_S_OK && cookie == cookieBase + 4, transport, "other-interface-handle-kept", (DWORD)status);
    /* A call to the unregistered interface: on the local binding only -- over
       TCP, Windows XP SP2 answers ERROR_ACCESS_DENIED and closes the
       association (its handles run down), which is the runtime's affair,
       not the function's. */
    if (localBinding) {
        /* Windows XP: RPC_S_UNKNOWN_IF; Windows 2000 SP4's hardened runtime
           refuses with ERROR_ACCESS_DENIED -- the runtime's answer, either way
           a refusal */
        status = UseHandle(binding, &plainA3, &cookie);
        Check(status != RPC_S_OK, transport, "unregistered-interface-refuses-calls", (DWORD)status);
    }

    /* A registered again: its non-strict handle is there, the strict ones are not */
    status = RegisterInterface(&g_serverInterfaceA);
    Check(status == RPC_S_OK, transport, "register-again", (DWORD)status);
    status = UseHandle(binding, &plainA3, &cookie);
    Check(status == RPC_S_OK && cookie == cookieBase + 3, transport, "non-strict-handle-kept", (DWORD)status);
    statusA1 = UseHandle(binding, &strictA1, &cookie);
    statusA2 = UseHandle(binding, &strictA2, &cookie);
    Check(statusA1 == RPC_X_SS_CONTEXT_MISMATCH_ && statusA2 == RPC_X_SS_CONTEXT_MISMATCH_,
          transport, "run-down-handles-gone", (DWORD)statusA1);

    /* without rundown: destroyed, the rundown routine not called */
    statusA1 = OpenHandle(binding, &strictA4, &g_clientInterfaceA, cookieBase + 5, TRUE);
    statusA2 = OpenHandle(binding, &strictA5, &g_clientInterfaceA, cookieBase + 6, TRUE);
    Check(statusA1 == RPC_S_OK && statusA2 == RPC_S_OK, transport, "open-more-handles", (DWORD)(statusA1 | statusA2));
    rundownsBefore = g_rundownCount;
    status = pRpcServerUnregisterIfEx(&g_serverInterfaceA, NULL, FALSE);
    Check(status == RPC_S_OK, transport, "unregister-without-rundown", (DWORD)status);
    Check(g_rundownCount == rundownsBefore, transport, "no-rundown-when-not-asked",
          (DWORD)(g_rundownCount - rundownsBefore));
    status = RegisterInterface(&g_serverInterfaceA);
    statusA1 = UseHandle(binding, &strictA4, &cookie);
    statusA2 = UseHandle(binding, &strictA5, &cookie);
    Check(status == RPC_S_OK && statusA1 == RPC_X_SS_CONTEXT_MISMATCH_ && statusA2 == RPC_X_SS_CONTEXT_MISMATCH_,
          transport, "destroyed-without-rundown", (DWORD)statusA1);
    status = UseHandle(binding, &plainA3, &cookie);
    Check(status == RPC_S_OK && cookie == cookieBase + 3, transport, "non-strict-handle-kept-again", (DWORD)status);

    /* the remaining handles closed (no rundown) */
    rundownsBefore = g_rundownCount;
    statusA3 = CloseClientHandle(binding, &plainA3);
    statusB1 = CloseClientHandle(binding, &strictB1);
    Check(statusA3 == RPC_S_OK && statusB1 == RPC_S_OK && g_rundownCount == rundownsBefore,
          transport, "close-remaining", (DWORD)(statusA3 | statusB1));
}

/*---------------------------------------------------------------------------
  The server's endpoints and the client's bindings.
---------------------------------------------------------------------------*/
static BOOL ResolveRuntime(void)
{
    static const WCHAR kRpcrt4[] = L"rpcrt4.dll";
    HMODULE rpcrt4 = LoadLibraryW(kRpcrt4);
    if (rpcrt4 == NULL) return FALSE;
#define RESOLVE(variable, type, name) variable = (type)GetProcAddress(rpcrt4, name)
    RESOLVE(pRpcServerUseProtseqEpW,       PFN_RpcServerUseProtseqEpW,       "RpcServerUseProtseqEpW");
    RESOLVE(pRpcServerUseProtseqW,         PFN_RpcServerUseProtseqW,         "RpcServerUseProtseqW");
    RESOLVE(pRpcServerRegisterIfEx,        PFN_RpcServerRegisterIfEx,        "RpcServerRegisterIfEx");
    RESOLVE(pRpcServerRegisterAuthInfoW,   PFN_RpcServerRegisterAuthInfoW,   "RpcServerRegisterAuthInfoW");
    RESOLVE(pRpcBindingSetAuthInfoW,       PFN_RpcBindingSetAuthInfoW,       "RpcBindingSetAuthInfoW");
    RESOLVE(pRpcServerUnregisterIf,        PFN_RpcServerUnregisterIf,        "RpcServerUnregisterIf");
    RESOLVE(pRpcServerUnregisterIfEx,      PFN_RpcServerUnregisterIfEx,      "RpcServerUnregisterIfEx");
    RESOLVE(pRpcServerListen,              PFN_RpcServerListen,              "RpcServerListen");
    RESOLVE(pRpcMgmtStopServerListening,   PFN_RpcMgmtStopServerListening,   "RpcMgmtStopServerListening");
    RESOLVE(pRpcMgmtWaitServerListen,      PFN_RpcMgmtWaitServerListen,      "RpcMgmtWaitServerListen");
    RESOLVE(pRpcServerInqBindings,         PFN_RpcServerInqBindings,         "RpcServerInqBindings");
    RESOLVE(pRpcBindingVectorFree,         PFN_RpcBindingVectorFree,         "RpcBindingVectorFree");
    RESOLVE(pRpcBindingToStringBindingW,   PFN_RpcBindingToStringBindingW,   "RpcBindingToStringBindingW");
    RESOLVE(pRpcStringBindingParseW,       PFN_RpcStringBindingParseW,       "RpcStringBindingParseW");
    RESOLVE(pRpcStringBindingComposeW,     PFN_RpcStringBindingComposeW,     "RpcStringBindingComposeW");
    RESOLVE(pRpcBindingFromStringBindingW, PFN_RpcBindingFromStringBindingW, "RpcBindingFromStringBindingW");
    RESOLVE(pRpcBindingFree,               PFN_RpcBindingFree,               "RpcBindingFree");
    RESOLVE(pRpcStringFreeW,               PFN_RpcStringFreeW,               "RpcStringFreeW");
    RESOLVE(pI_RpcGetBuffer,               PFN_I_RpcGetBuffer,               "I_RpcGetBuffer");
    RESOLVE(pI_RpcSendReceive,             PFN_I_RpcSendReceive,             "I_RpcSendReceive");
    RESOLVE(pI_RpcFreeBuffer,              PFN_I_RpcFreeBuffer,              "I_RpcFreeBuffer");
    RESOLVE(pNDRSContextUnmarshall2,       PFN_NDRSContextUnmarshall2,       "NDRSContextUnmarshall2");
    RESOLVE(pNDRSContextMarshall2,         PFN_NDRSContextMarshall2,         "NDRSContextMarshall2");
#undef RESOLVE
    return pRpcServerUseProtseqEpW && pRpcServerUseProtseqW && pRpcServerRegisterIfEx && pRpcServerUnregisterIf &&
           pRpcServerRegisterAuthInfoW && pRpcBindingSetAuthInfoW &&
           pRpcServerListen && pRpcMgmtStopServerListening && pRpcMgmtWaitServerListen && pRpcServerInqBindings &&
           pRpcBindingVectorFree && pRpcBindingToStringBindingW && pRpcStringBindingParseW &&
           pRpcStringBindingComposeW && pRpcBindingFromStringBindingW && pRpcBindingFree && pRpcStringFreeW &&
           pI_RpcGetBuffer && pI_RpcSendReceive && pI_RpcFreeBuffer && pNDRSContextUnmarshall2 &&
           pNDRSContextMarshall2;
}

/* "ExRpcUnregTest<pid>": this run's local endpoint. */
static void MakeLocalEndpoint(WCHAR *endpoint)
{
    static const WCHAR kPrefix[] = L"ExRpcUnregTest";
    WCHAR digits[11];
    DWORD pid = GetCurrentProcessId();
    int length = 0, position = 10;
    while (kPrefix[length] != 0) { endpoint[length] = kPrefix[length]; length++; }
    digits[position] = 0;
    do { digits[--position] = (WCHAR)('0' + pid % 10); pid /= 10; } while (pid != 0);
    while (digits[position] != 0) endpoint[length++] = digits[position++];
    endpoint[length] = 0;
}

/* The loopback binding to the server's dynamic TCP endpoint. */
static RPC_STATUS BindToTcpEndpoint(RPC_BINDING_HANDLE *binding)
{
    static const WCHAR kTcp[] = L"ncacn_ip_tcp";
    static const WCHAR kLoopback[] = L"127.0.0.1";
    struct { ULONG Count; RPC_BINDING_HANDLE BindingH[1]; } *vector = NULL;
    RPC_STATUS status = pRpcServerInqBindings((void **)&vector);
    ULONG index;
    if (status != RPC_S_OK) return status;
    status = RPC_S_UNKNOWN_IF_;                    /* "no TCP endpoint" unless one is found */
    for (index = 0; index < vector->Count && status != RPC_S_OK; index++) {
        WCHAR *text = NULL, *protocol = NULL, *endpoint = NULL, *composed = NULL;
        if (pRpcBindingToStringBindingW(vector->BindingH[index], &text) != RPC_S_OK) continue;
        if (pRpcStringBindingParseW(text, NULL, &protocol, NULL, &endpoint, NULL) == RPC_S_OK &&
            lstrcmpiW(protocol, kTcp) == 0 &&
            pRpcStringBindingComposeW(NULL, kTcp, kLoopback, endpoint, NULL, &composed) == RPC_S_OK) {
            status = pRpcBindingFromStringBindingW(composed, binding);
            pRpcStringFreeW(&composed);
        }
        if (protocol != NULL) pRpcStringFreeW(&protocol);
        if (endpoint != NULL) pRpcStringFreeW(&endpoint);
        pRpcStringFreeW(&text);
    }
    pRpcBindingVectorFree((void **)&vector);
    return status;
}

void __cdecl start(void)
{
    static const WCHAR kLocal[] = L"ncalrpc";
    static const WCHAR kTcp[] = L"ncacn_ip_tcp";
    WCHAR endpoint[40], localBinding[64];
    RPC_BINDING_HANDLE local = NULL, tcp = NULL;
    RPC_STATUS status, statusB;
    int length;

    if (!ResolveRuntime()) {
        Check(FALSE, NULL, "rpc-runtime", 0);
        goto done;
    }
    Check(pRpcServerUnregisterIfEx != NULL, NULL, "function-present", 0);
    if (pRpcServerUnregisterIfEx == NULL) goto done;
    MakeClientInterface(&g_clientInterfaceA, &g_serverInterfaceA);
    MakeClientInterface(&g_clientInterfaceB, &g_serverInterfaceB);

    /* the server: a local endpoint, a dynamic TCP one, both interfaces, listening */
    MakeLocalEndpoint(endpoint);
    status = pRpcServerUseProtseqEpW(kLocal, RPC_C_PROTSEQ_MAX_REQS_DEFAULT_, endpoint, NULL);
    Check(status == RPC_S_OK, NULL, "local-endpoint", (DWORD)status);
    status = pRpcServerUseProtseqW(kTcp, RPC_C_PROTSEQ_MAX_REQS_DEFAULT_, NULL);
    Check(status == RPC_S_OK, NULL, "tcp-endpoint", (DWORD)status);
    status = pRpcServerRegisterAuthInfoW(NULL, RPC_C_AUTHN_WINNT_, NULL, NULL);
    Check(status == RPC_S_OK, NULL, "ntlm-for-tcp", (DWORD)status);
    status  = RegisterInterface(&g_serverInterfaceA);
    statusB = RegisterInterface(&g_serverInterfaceB);
    Check(status == RPC_S_OK && statusB == RPC_S_OK, NULL, "register-interfaces", (DWORD)(status | statusB));
    status = pRpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT_, TRUE);
    Check(status == RPC_S_OK, NULL, "listen", (DWORD)status);

    /* the argument checks first: Windows XP's answers */
    status = pRpcServerUnregisterIfEx(NULL, NULL, TRUE);
    Check(status == ERROR_INVALID_PARAMETER_, NULL, "null-interface", (DWORD)status);
    status = pRpcServerUnregisterIfEx(&g_serverInterfaceNeverRegistered, NULL, TRUE);
    Check(status == RPC_S_UNKNOWN_IF_, NULL, "interface-never-registered", (DWORD)status);

    /* the local binding: "ncalrpc:[ExRpcUnregTest<pid>]" */
    {
        static const WCHAR kPrefix[] = L"ncalrpc:[";
        int index = 0;
        length = 0;
        while (kPrefix[index] != 0) localBinding[length++] = kPrefix[index++];
        index = 0;
        while (endpoint[index] != 0) localBinding[length++] = endpoint[index++];
        localBinding[length++] = ']';
        localBinding[length] = 0;
    }
    status = pRpcBindingFromStringBindingW(localBinding, &local);
    Check(status == RPC_S_OK, "ncalrpc", "binding", (DWORD)status);
    if (status == RPC_S_OK) TestTransport("ncalrpc", local, 100, TRUE);

    status = BindToTcpEndpoint(&tcp);
    if (status == RPC_S_OK)
        status = pRpcBindingSetAuthInfoW(tcp, NULL, RPC_C_AUTHN_LEVEL_CONNECT_, RPC_C_AUTHN_WINNT_, NULL,
                                         RPC_C_AUTHZ_NONE_);
    Check(status == RPC_S_OK, "ncacn_ip_tcp", "binding", (DWORD)status);
    if (status == RPC_S_OK) TestTransport("ncacn_ip_tcp", tcp, 200, FALSE);

    /* an interface unregistered already: its manager is gone */
    status  = pRpcServerUnregisterIfEx(&g_serverInterfaceA, NULL, TRUE);
    statusB = pRpcServerUnregisterIfEx(&g_serverInterfaceA, NULL, TRUE);
    Check(status == RPC_S_OK && statusB == RPC_S_UNKNOWN_MGR_TYPE_, NULL, "interface-unregistered-already",
          (DWORD)statusB);
    Info(NULL, "rundowns", (DWORD)g_rundownCount);

    if (local != NULL) pRpcBindingFree(&local);
    if (tcp != NULL) pRpcBindingFree(&tcp);
    pRpcServerUnregisterIf(NULL, NULL, FALSE);
    pRpcMgmtStopServerListening(NULL);
    pRpcMgmtWaitServerListen();

done:
    Emit("RPCUNRT: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
