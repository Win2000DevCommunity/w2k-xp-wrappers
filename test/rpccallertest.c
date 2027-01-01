/*===========================================================================
  rpccallertest.c -- RPCCALLR.EXE: on-target test of Windows XP's
                     RpcServerInqCallAttributesW and A -- on Windows 2000
                     through the augmented rpcrt4 (ExRpcrt4,
                     modules/exrpcrt4/exrpcrt4_callattributes.c, over Windows
                     2000's own RPC runtime) and on Windows XP SP3 (its own
                     rpcrt4). Both must give Windows XP's answers.

  A server asks with this function who calls it. Windows' user-mode driver
  framework 1.0 does (wdfmgr.exe, which opens a portable device for the user it
  is told here), and Office 2010's Software Protection service.

  The program is an RPC server and its own client. The client calls one
  procedure; the server's side of it asks who the caller is and checks the
  answers, with the caller's own account (GetUserNameExW) to compare them with:

    over ncalrpc   the level is always 6 (packet privacy), the service 10
                   (NTLM), it is no null session and the client's name is
                   "authority\account"; the name's length is told in bytes, with
                   its NUL; in no buffer, or in one that is too small, there is
                   only the length it needs, and the answer is ERROR_MORE_DATA;
                   the ANSI form tells the same in characters. The interface's
                   security callback is told the same about its caller;
    over TCP       RPC_S_BINDING_HAS_NO_AUTH when the client has set no
                   authentication; else the level it has set, the name the
                   server has registered, and no client's name;
    wrong requests another version than 1, a buffer that is missing, a question
                   without a call, a client's own binding.

  One "RPCCALLR: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "RPCCALLR: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures. Nothing of the system is changed.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, BOOL *);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define CP_ACP_                     0U
#define NAME_SAM_COMPATIBLE_        2       /* EXTENDED_NAME_FORMAT: "authority\account" */

/*---------------------------------------------------------------------------
  The RPC runtime's types (rpcdce.h, rpcdcep.h).
---------------------------------------------------------------------------*/
typedef LONG  RPC_STATUS;
typedef PVOID RPC_BINDING_HANDLE;

#define RPC_S_OK                            0L
#define ERROR_INVALID_PARAMETER_            87L
#define ERROR_MORE_DATA_                    234L
#define RPC_S_INVALID_BINDING_              1702L
#define RPC_S_UNKNOWN_IF_                   1717L
#define RPC_S_NO_CALL_ACTIVE_               1725L
#define RPC_S_BINDING_HAS_NO_AUTH_          1746L
#define RPC_C_PROTSEQ_MAX_REQS_DEFAULT_     10U
#define RPC_C_LISTEN_MAX_CALLS_DEFAULT_     1234U
#define RPC_C_AUTHN_WINNT_                  10UL      /* NTLM */
#define RPC_C_AUTHN_LEVEL_CONNECT_          2UL
#define RPC_C_AUTHN_LEVEL_PKT_PRIVACY_      6UL
#define RPC_C_AUTHZ_NONE_                   0UL
/* Windows XP SP2 refuses calls without authentication unless the interface takes them. */
#define RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH_ 0x10U

#define RPC_QUERY_SERVER_PRINCIPAL_NAME_    2UL
#define RPC_QUERY_CLIENT_PRINCIPAL_NAME_    4UL

typedef struct { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } TEST_UUID;
typedef struct { TEST_UUID SyntaxGUID; WORD MajorVersion; WORD MinorVersion; } TEST_SYNTAX_IDENTIFIER;

typedef struct TEST_RPC_MESSAGE {
    RPC_BINDING_HANDLE      Handle;
    ULONG                   DataRepresentation;
    void                   *Buffer;
    UINT                    BufferLength;
    UINT                    ProcNum;
    TEST_SYNTAX_IDENTIFIER *TransferSyntax;
    void                   *RpcInterfaceInformation;
    void                   *ReservedForRuntime;
    void                   *ManagerEpv;
    void                   *ImportContext;
    ULONG                   RpcFlags;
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

/* RPC_CALL_ATTRIBUTES_V1_W, and the ANSI form, which has char pointers. */
typedef struct TEST_CALL_ATTRIBUTES {
    UINT   Version;
    ULONG  Flags;
    ULONG  ServerNameLength;
    void  *ServerName;
    ULONG  ClientNameLength;
    void  *ClientName;
    ULONG  Level;
    ULONG  Service;
    BOOL   NullSession;
} TEST_CALL_ATTRIBUTES;

typedef char TEST_CALL_ATTRIBUTES_IS_24H[sizeof(TEST_CALL_ATTRIBUTES) == 0x24 ? 1 : -1];

/* rpcrt4, looked up so the program starts on a Windows 2000 whose rpcrt4
   lacks Windows XP's name (and says so). */
typedef RPC_STATUS (WINAPI *PFN_InqCallAttributes)(RPC_BINDING_HANDLE, void *);

static struct {
    PFN_InqCallAttributes InqCallAttributesW;
    PFN_InqCallAttributes InqCallAttributesA;
    RPC_STATUS (WINAPI *ServerUseProtseqEp)(const WCHAR *, UINT, const WCHAR *, void *);
    RPC_STATUS (WINAPI *ServerUseProtseq)(const WCHAR *, UINT, void *);
    RPC_STATUS (WINAPI *ServerRegisterIfEx)(void *, void *, void *, UINT, UINT, void *);
    RPC_STATUS (WINAPI *ServerUnregisterIf)(void *, void *, UINT);
    RPC_STATUS (WINAPI *ServerRegisterAuthInfo)(const WCHAR *, ULONG, void *, void *);
    RPC_STATUS (WINAPI *ServerListen)(UINT, UINT, UINT);
    RPC_STATUS (WINAPI *ServerInqBindings)(void **);
    RPC_STATUS (WINAPI *MgmtStopServerListening)(RPC_BINDING_HANDLE);
    RPC_STATUS (WINAPI *MgmtWaitServerListen)(void);
    RPC_STATUS (WINAPI *BindingVectorFree)(void **);
    RPC_STATUS (WINAPI *BindingToStringBinding)(RPC_BINDING_HANDLE, WCHAR **);
    RPC_STATUS (WINAPI *StringBindingParse)(const WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **);
    RPC_STATUS (WINAPI *StringBindingCompose)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
                                              WCHAR **);
    RPC_STATUS (WINAPI *BindingFromStringBinding)(const WCHAR *, RPC_BINDING_HANDLE *);
    RPC_STATUS (WINAPI *BindingSetAuthInfo)(RPC_BINDING_HANDLE, const WCHAR *, ULONG, ULONG, void *, ULONG);
    RPC_STATUS (WINAPI *BindingFree)(RPC_BINDING_HANDLE *);
    RPC_STATUS (WINAPI *StringFree)(WCHAR **);
    RPC_STATUS (WINAPI *GetBuffer)(TEST_RPC_MESSAGE *);
    RPC_STATUS (WINAPI *SendReceive)(TEST_RPC_MESSAGE *);
    RPC_STATUS (WINAPI *FreeBuffer)(TEST_RPC_MESSAGE *);
} g_rpc;

static BOOLEAN (WINAPI *g_getUserNameEx)(int format, WCHAR *name, ULONG *characters);      /* secur32 */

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
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;

    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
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

static void Line(const char *verdict, const char *check, DWORD value)
{
    Emit("RPCCALLR: ");
    Emit(verdict);
    Emit(" ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

static void Check(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Line(passed ? "PASS" : "FAIL", check, value);
}

/*---------------------------------------------------------------------------
  The questions. Every one starts from a block whose answers are values that no
  answer has, so that a field left alone can be told from one that is written.
---------------------------------------------------------------------------*/
#define NAME_CAPACITY     300                   /* characters */
#define UNWRITTEN         0xC0DEC0DEUL
#define UNWRITTEN_LETTER  0x2603                /* in no account's name */

static WCHAR g_callerName[NAME_CAPACITY];       /* the account this program runs as, "authority\account" */
static ULONG g_callerNameBytes;                 /* with its NUL */
static WCHAR g_clientName[NAME_CAPACITY], g_serverName[NAME_CAPACITY];

/* The name the server registers for its authentication over TCP. */
static const WCHAR kServerPrincipalName[] = L"ExRpcCallerTest";

static void PrepareQuestion(TEST_CALL_ATTRIBUTES *question, ULONG flags, ULONG clientNameBytes, ULONG serverNameBytes)
{
    int i;

    for (i = 0; i < NAME_CAPACITY; i++) g_clientName[i] = g_serverName[i] = UNWRITTEN_LETTER;
    question->Version = 1;
    question->Flags = flags;
    question->ClientName = clientNameBytes != 0 ? g_clientName : NULL;
    question->ClientNameLength = clientNameBytes;
    question->ServerName = serverNameBytes != 0 ? g_serverName : NULL;
    question->ServerNameLength = serverNameBytes;
    question->Level = question->Service = UNWRITTEN;
    question->NullSession = (BOOL)UNWRITTEN;
}

static BOOL IsSameText(const char *one, const char *other)
{
    while (*one != 0 && *one == *other) { one++; other++; }
    return *one == *other;
}

/* Whether the answer is the one for every local call of this program. */
static BOOL IsLocalCallersAnswer(RPC_STATUS status, const TEST_CALL_ATTRIBUTES *answer)
{
    return status == RPC_S_OK && answer->Level == RPC_C_AUTHN_LEVEL_PKT_PRIVACY_ && answer->Service == RPC_C_AUTHN_WINNT_ &&
           answer->NullSession == FALSE && answer->ClientNameLength == g_callerNameBytes &&
           lstrcmpiW(g_clientName, g_callerName) == 0;
}

/* The server's side of a local call. */
static void AskAboutLocalCaller(RPC_BINDING_HANDLE client)
{
    TEST_CALL_ATTRIBUTES question;
    RPC_STATUS status;
    char ansiName[NAME_CAPACITY], expectedAnsiName[NAME_CAPACITY];
    int ansiBytes;

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_ | RPC_QUERY_SERVER_PRINCIPAL_NAME_, sizeof(g_clientName),
                    sizeof(g_serverName));
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(IsLocalCallersAnswer(status, &question), "local-caller", (DWORD)status);
    Check(question.ServerNameLength == 0, "local-no-server-name", question.ServerNameLength);
    /* the same name as the ANSI form has to give it */
    ansiBytes = WideCharToMultiByte(CP_ACP_, 0, g_clientName, -1, expectedAnsiName, NAME_CAPACITY, NULL, NULL);

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, sizeof(g_clientName), 0);
    status = g_rpc.InqCallAttributesW(NULL, &question);
    Check(IsLocalCallersAnswer(status, &question), "local-call-of-this-thread", (DWORD)status);

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, 0, 0);
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == ERROR_MORE_DATA_ && question.ClientNameLength == g_callerNameBytes, "local-length-alone",
          question.ClientNameLength);
    Line("INFO", "local-length-alone-level", question.Level);

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, g_callerNameBytes - sizeof(WCHAR), 0);
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == ERROR_MORE_DATA_ && question.ClientNameLength == g_callerNameBytes &&
          g_clientName[0] == UNWRITTEN_LETTER, "local-buffer-too-small", question.ClientNameLength);

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, g_callerNameBytes, 0);
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(IsLocalCallersAnswer(status, &question), "local-buffer-just-enough", (DWORD)status);

    PrepareQuestion(&question, 0, sizeof(g_clientName), sizeof(g_serverName));
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == RPC_S_OK && question.Level == RPC_C_AUTHN_LEVEL_PKT_PRIVACY_ && question.Service == RPC_C_AUTHN_WINNT_ &&
          g_clientName[0] == UNWRITTEN_LETTER && question.ClientNameLength == sizeof(g_clientName),
          "local-no-names-asked", (DWORD)status);

    /* the ANSI form: characters, and the system's ANSI code page */
    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, 0, 0);
    question.ClientName = ansiName;
    question.ClientNameLength = sizeof(ansiName);
    ansiName[0] = 0;
    status = g_rpc.InqCallAttributesA(client, &question);
    Check(status == RPC_S_OK && question.Level == RPC_C_AUTHN_LEVEL_PKT_PRIVACY_ && question.ClientName == ansiName &&
          question.ClientNameLength == (ULONG)ansiBytes && IsSameText(ansiName, expectedAnsiName),
          "local-caller-ansi", (DWORD)status);

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, 0, 0);
    status = g_rpc.InqCallAttributesA(client, &question);
    Check(status == ERROR_MORE_DATA_ && question.ClientNameLength == g_callerNameBytes / sizeof(WCHAR),
          "local-length-alone-ansi", question.ClientNameLength);

    /* wrong requests */
    PrepareQuestion(&question, 0, 0, 0);
    question.Version = 0;
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == ERROR_INVALID_PARAMETER_, "version-0", (DWORD)status);
    question.Version = 4;
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == ERROR_INVALID_PARAMETER_ && question.Level == UNWRITTEN, "version-4", (DWORD)status);
    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, 0, 0);
    question.ClientNameLength = 40;
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == ERROR_INVALID_PARAMETER_, "client-buffer-missing", (DWORD)status);
    PrepareQuestion(&question, RPC_QUERY_SERVER_PRINCIPAL_NAME_, 0, 0);
    question.ServerNameLength = 40;
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == ERROR_INVALID_PARAMETER_, "server-buffer-missing", (DWORD)status);
}

/* The server's side of a call over TCP without authentication. */
static void AskAboutUnknownCaller(RPC_BINDING_HANDLE client)
{
    TEST_CALL_ATTRIBUTES question;
    RPC_STATUS status;

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, sizeof(g_clientName), 0);
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == RPC_S_BINDING_HAS_NO_AUTH_, "tcp-without-authentication", (DWORD)status);
}

/* The server's side of a call over TCP with authentication; which one the client has set. */
static ULONG g_levelOfTcpCall;

static void AskAboutTcpCaller(RPC_BINDING_HANDLE client)
{
    TEST_CALL_ATTRIBUTES question;
    RPC_STATUS status;
    const char *check = g_levelOfTcpCall == RPC_C_AUTHN_LEVEL_CONNECT_ ? "tcp-level-connect" : "tcp-level-privacy";

    PrepareQuestion(&question, 0, 0, 0);
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == RPC_S_OK && question.Level == g_levelOfTcpCall && question.Service == RPC_C_AUTHN_WINNT_ &&
          question.NullSession == FALSE, check, status == RPC_S_OK ? question.Level : (DWORD)status);

    PrepareQuestion(&question, RPC_QUERY_SERVER_PRINCIPAL_NAME_, 0, sizeof(g_serverName));
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == RPC_S_OK && question.ServerNameLength == sizeof(kServerPrincipalName) &&
          lstrcmpiW(g_serverName, kServerPrincipalName) == 0, "tcp-server-name",
          status == RPC_S_OK ? question.ServerNameLength : (DWORD)status);

    PrepareQuestion(&question, RPC_QUERY_SERVER_PRINCIPAL_NAME_, 0, 0);
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == ERROR_MORE_DATA_ && question.ServerNameLength == sizeof(kServerPrincipalName), "tcp-server-name-length",
          question.ServerNameLength);

    PrepareQuestion(&question, RPC_QUERY_CLIENT_PRINCIPAL_NAME_, sizeof(g_clientName), 0);
    status = g_rpc.InqCallAttributesW(client, &question);
    Check(status == RPC_S_OK && question.ClientNameLength == 0, "tcp-no-client-name",
          status == RPC_S_OK ? question.ClientNameLength : (DWORD)status);
}

/*---------------------------------------------------------------------------
  The interface: its one procedure asks the question that is due; its security
  callback, which the runtime calls before, notes what it is told.
---------------------------------------------------------------------------*/
typedef void (*CALLERS_QUESTION)(RPC_BINDING_HANDLE client);

static CALLERS_QUESTION     g_question;
static BOOL                 g_callbackCalled;
static RPC_STATUS           g_callbackStatus;
static TEST_CALL_ATTRIBUTES g_callbackAnswer;
static WCHAR                g_callbackClientName[NAME_CAPACITY];

static void WINAPI AnswerCall(TEST_RPC_MESSAGE *message)
{
    g_question(message->Handle);
    message->BufferLength = sizeof(DWORD);
    if (g_rpc.GetBuffer(message) != RPC_S_OK) return;
    *(DWORD *)message->Buffer = 1;
}

static RPC_STATUS WINAPI InterfaceSecurityCallback(void *interfaceId, void *context)
{
    (void)interfaceId;
    if (!g_callbackCalled) {
        g_callbackCalled = TRUE;
        g_callbackAnswer.Version = 1;
        g_callbackAnswer.Flags = RPC_QUERY_CLIENT_PRINCIPAL_NAME_;
        g_callbackAnswer.ClientName = g_callbackClientName;
        g_callbackAnswer.ClientNameLength = sizeof(g_callbackClientName);
        g_callbackStatus = g_rpc.InqCallAttributesW(context, &g_callbackAnswer);
    }
    return RPC_S_OK;
}

static TEST_DISPATCH_FUNCTION g_dispatchFunctions[1] = { AnswerCall };
static TEST_DISPATCH_TABLE    g_dispatchTable = { 1, g_dispatchFunctions, 0 };

#define NDR_TRANSFER_SYNTAX { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, 2, 0 }

/* Two interfaces with the same procedure: one with the security callback, for the local calls, and one for TCP. */
static TEST_RPC_INTERFACE g_localServer = {
    sizeof(TEST_RPC_INTERFACE),
    { { 0xD24F3E60, 0x5C1B, 0x4A7E, { 0x9B, 0x2D, 0x61, 0x0F, 0x83, 0xC5, 0x47, 0xA1 } }, 1, 0 }, NDR_TRANSFER_SYNTAX,
    &g_dispatchTable, 0, NULL, NULL, NULL, 0 };
static TEST_RPC_INTERFACE g_tcpServer = {
    sizeof(TEST_RPC_INTERFACE),
    { { 0xD24F3E61, 0x5C1B, 0x4A7E, { 0x9B, 0x2D, 0x61, 0x0F, 0x83, 0xC5, 0x47, 0xA1 } }, 1, 0 }, NDR_TRANSFER_SYNTAX,
    &g_dispatchTable, 0, NULL, NULL, NULL, 0 };

static RPC_STATUS WINAPI AdmitEveryCaller(void *interfaceId, void *context)
{
    (void)interfaceId;
    (void)context;
    return RPC_S_OK;
}

/* One call from the client's side, whose server side asks "question". */
static RPC_STATUS Call(RPC_BINDING_HANDLE binding, const TEST_RPC_INTERFACE *server, CALLERS_QUESTION question)
{
    static TEST_RPC_INTERFACE client;           /* the runtime keeps its address */
    TEST_RPC_MESSAGE message;
    BYTE *bytes = (BYTE *)&message;
    RPC_STATUS status;
    UINT i;

    client = *server;
    client.DispatchTable = NULL;
    for (i = 0; i < sizeof(message); i++) bytes[i] = 0;
    message.Handle = binding;
    message.RpcInterfaceInformation = &client;
    message.BufferLength = sizeof(DWORD);
    g_question = question;
    status = g_rpc.GetBuffer(&message);
    if (status != RPC_S_OK) return status;
    *(DWORD *)message.Buffer = 0;
    status = g_rpc.SendReceive(&message);       /* on a failure the runtime has freed the buffer */
    if (status == RPC_S_OK) g_rpc.FreeBuffer(&message);
    return status;
}

/*---------------------------------------------------------------------------
  The server's endpoints and the client's bindings.
---------------------------------------------------------------------------*/
static BOOL ResolveRuntime(void)
{
    static const struct { const char *name; void *place; } kFunctions[] = {
        { "RpcServerUseProtseqEpW",       &g_rpc.ServerUseProtseqEp },
        { "RpcServerUseProtseqW",         &g_rpc.ServerUseProtseq },
        { "RpcServerRegisterIfEx",        &g_rpc.ServerRegisterIfEx },
        { "RpcServerUnregisterIf",        &g_rpc.ServerUnregisterIf },
        { "RpcServerRegisterAuthInfoW",   &g_rpc.ServerRegisterAuthInfo },
        { "RpcServerListen",              &g_rpc.ServerListen },
        { "RpcServerInqBindings",         &g_rpc.ServerInqBindings },
        { "RpcMgmtStopServerListening",   &g_rpc.MgmtStopServerListening },
        { "RpcMgmtWaitServerListen",      &g_rpc.MgmtWaitServerListen },
        { "RpcBindingVectorFree",         &g_rpc.BindingVectorFree },
        { "RpcBindingToStringBindingW",   &g_rpc.BindingToStringBinding },
        { "RpcStringBindingParseW",       &g_rpc.StringBindingParse },
        { "RpcStringBindingComposeW",     &g_rpc.StringBindingCompose },
        { "RpcBindingFromStringBindingW", &g_rpc.BindingFromStringBinding },
        { "RpcBindingSetAuthInfoW",       &g_rpc.BindingSetAuthInfo },
        { "RpcBindingFree",               &g_rpc.BindingFree },
        { "RpcStringFreeW",               &g_rpc.StringFree },
        { "I_RpcGetBuffer",               &g_rpc.GetBuffer },
        { "I_RpcSendReceive",             &g_rpc.SendReceive },
        { "I_RpcFreeBuffer",              &g_rpc.FreeBuffer },
    };
    HMODULE rpcrt4 = LoadLibraryW(L"rpcrt4.dll"), secur32 = LoadLibraryW(L"secur32.dll");
    UINT i;

    *(FARPROC *)&g_rpc.InqCallAttributesW = GetProcAddress(rpcrt4, "RpcServerInqCallAttributesW");
    *(FARPROC *)&g_rpc.InqCallAttributesA = GetProcAddress(rpcrt4, "RpcServerInqCallAttributesA");
    *(FARPROC *)&g_getUserNameEx = GetProcAddress(secur32, "GetUserNameExW");
    for (i = 0; i < sizeof(kFunctions) / sizeof(kFunctions[0]); i++) {
        FARPROC function = GetProcAddress(rpcrt4, kFunctions[i].name);
        if (function == NULL) return FALSE;
        *(FARPROC *)kFunctions[i].place = function;
    }
    return g_getUserNameEx != NULL;
}

/* "ncalrpc:[ExRpcCaller<process>]" and the endpoint in it. */
static void MakeLocalNames(WCHAR *endpoint, WCHAR *binding)
{
    static const WCHAR kEndpoint[] = L"ExRpcCaller", kBinding[] = L"ncalrpc:[";
    WCHAR digits[11];
    DWORD process = GetCurrentProcessId();
    int length = 0, position = 10, i;

    while (kEndpoint[length] != 0) { endpoint[length] = kEndpoint[length]; length++; }
    digits[position] = 0;
    do { digits[--position] = (WCHAR)('0' + process % 10); process /= 10; } while (process != 0);
    while (digits[position] != 0) endpoint[length++] = digits[position++];
    endpoint[length] = 0;
    for (length = 0; kBinding[length] != 0; length++) binding[length] = kBinding[length];
    for (i = 0; endpoint[i] != 0; i++) binding[length++] = endpoint[i];
    binding[length++] = ']';
    binding[length] = 0;
}

/* A loopback binding to the server's dynamic TCP endpoint. */
static RPC_STATUS BindToTcpEndpoint(RPC_BINDING_HANDLE *binding)
{
    static const WCHAR kTcp[] = L"ncacn_ip_tcp";
    struct { ULONG Count; RPC_BINDING_HANDLE BindingH[1]; } *vector = NULL;
    RPC_STATUS status = g_rpc.ServerInqBindings((void **)&vector);
    ULONG i;

    if (status != RPC_S_OK) return status;
    status = RPC_S_UNKNOWN_IF_;                 /* "no TCP endpoint" unless one is found */
    for (i = 0; i < vector->Count && status != RPC_S_OK; i++) {
        WCHAR *text = NULL, *protocol = NULL, *endpoint = NULL, *composed = NULL;
        if (g_rpc.BindingToStringBinding(vector->BindingH[i], &text) != RPC_S_OK) continue;
        if (g_rpc.StringBindingParse(text, NULL, &protocol, NULL, &endpoint, NULL) == RPC_S_OK &&
            lstrcmpiW(protocol, kTcp) == 0 &&
            g_rpc.StringBindingCompose(NULL, kTcp, L"127.0.0.1", endpoint, NULL, &composed) == RPC_S_OK) {
            status = g_rpc.BindingFromStringBinding(composed, binding);
            g_rpc.StringFree(&composed);
        }
        if (protocol != NULL) g_rpc.StringFree(&protocol);
        if (endpoint != NULL) g_rpc.StringFree(&endpoint);
        g_rpc.StringFree(&text);
    }
    g_rpc.BindingVectorFree((void **)&vector);
    return status;
}

static RPC_STATUS StartServer(const WCHAR *localEndpoint)
{
    BOOL isWindowsXpOrLater = (GetVersion() & 0xFF) > 5 || ((GetVersion() & 0xFF) == 5 && ((GetVersion() >> 8) & 0xFF) >= 1);
    RPC_STATUS status = g_rpc.ServerUseProtseqEp(L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT_, localEndpoint, NULL);

    if (status == RPC_S_OK) status = g_rpc.ServerUseProtseq(L"ncacn_ip_tcp", RPC_C_PROTSEQ_MAX_REQS_DEFAULT_, NULL);
    if (status == RPC_S_OK) status = g_rpc.ServerRegisterAuthInfo(kServerPrincipalName, RPC_C_AUTHN_WINNT_, NULL, NULL);
    if (status == RPC_S_OK)
        status = g_rpc.ServerRegisterIfEx(&g_localServer, NULL, NULL, 0, RPC_C_LISTEN_MAX_CALLS_DEFAULT_,
                                          InterfaceSecurityCallback);
    if (status == RPC_S_OK)
        status = g_rpc.ServerRegisterIfEx(&g_tcpServer, NULL, NULL,
                                          isWindowsXpOrLater ? RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH_ : 0,
                                          RPC_C_LISTEN_MAX_CALLS_DEFAULT_, isWindowsXpOrLater ? AdmitEveryCaller : NULL);
    if (status == RPC_S_OK) status = g_rpc.ServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT_, TRUE);
    return status;
}

/* One call over a TCP binding of its own with the given level (0: no authentication). */
static void CallOverTcp(ULONG level, CALLERS_QUESTION question, const char *check)
{
    RPC_BINDING_HANDLE binding = NULL;
    RPC_STATUS status = BindToTcpEndpoint(&binding);

    g_levelOfTcpCall = level;
    if (status == RPC_S_OK && level != 0)
        status = g_rpc.BindingSetAuthInfo(binding, NULL, level, RPC_C_AUTHN_WINNT_, NULL, RPC_C_AUTHZ_NONE_);
    if (status == RPC_S_OK) status = Call(binding, &g_tcpServer, question);
    Check(status == RPC_S_OK, check, (DWORD)status);
    if (binding != NULL) g_rpc.BindingFree(&binding);
}

void __cdecl start(void)
{
    WCHAR endpoint[40], localBinding[64];
    RPC_BINDING_HANDLE local = NULL;
    TEST_CALL_ATTRIBUTES question;
    ULONG characters = NAME_CAPACITY;
    RPC_STATUS status;

    if (!ResolveRuntime() || !g_getUserNameEx(NAME_SAM_COMPATIBLE_, g_callerName, &characters)) {
        Check(FALSE, "runtime", 0);
        goto done;
    }
    Check(g_rpc.InqCallAttributesW != NULL && g_rpc.InqCallAttributesA != NULL, "functions-present", 0);
    if (g_rpc.InqCallAttributesW == NULL || g_rpc.InqCallAttributesA == NULL) goto done;
    for (characters = 0; g_callerName[characters] != 0; characters++) { }
    g_callerNameBytes = (characters + 1) * sizeof(WCHAR);

    MakeLocalNames(endpoint, localBinding);
    status = StartServer(endpoint);
    Check(status == RPC_S_OK, "server", (DWORD)status);
    if (status != RPC_S_OK) goto done;

    status = g_rpc.BindingFromStringBinding(localBinding, &local);
    if (status == RPC_S_OK) status = Call(local, &g_localServer, AskAboutLocalCaller);
    Check(status == RPC_S_OK, "local-call", (DWORD)status);
    Check(g_callbackCalled && g_callbackStatus == RPC_S_OK && g_callbackAnswer.Level == RPC_C_AUTHN_LEVEL_PKT_PRIVACY_ &&
          g_callbackAnswer.Service == RPC_C_AUTHN_WINNT_ && g_callbackAnswer.ClientNameLength == g_callerNameBytes &&
          lstrcmpiW(g_callbackClientName, g_callerName) == 0, "security-callback-caller", (DWORD)g_callbackStatus);

    CallOverTcp(0, AskAboutUnknownCaller, "tcp-call-without-authentication");
    CallOverTcp(RPC_C_AUTHN_LEVEL_CONNECT_, AskAboutTcpCaller, "tcp-call-connect");
    CallOverTcp(RPC_C_AUTHN_LEVEL_PKT_PRIVACY_, AskAboutTcpCaller, "tcp-call-privacy");

    /* no call to ask about */
    PrepareQuestion(&question, 0, 0, 0);
    status = g_rpc.InqCallAttributesW(NULL, &question);
    Check(status == RPC_S_NO_CALL_ACTIVE_, "no-call", (DWORD)status);
    status = g_rpc.InqCallAttributesW(local, &question);
    Check(status == RPC_S_INVALID_BINDING_, "clients-own-binding", (DWORD)status);

    if (local != NULL) g_rpc.BindingFree(&local);
    g_rpc.ServerUnregisterIf(NULL, NULL, FALSE);
    g_rpc.MgmtStopServerListening(NULL);
    g_rpc.MgmtWaitServerListen();

done:
    Emit("RPCCALLR: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
