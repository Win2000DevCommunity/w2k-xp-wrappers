/*============================================================================
 * exadvapi_wtsusertoken.c -- WTSQueryUserToken, Windows XP's way for a service
 *                            to obtain the primary token of the user logged on
 *                            to a session.
 *
 *     BOOL WTSQueryUserToken(ULONG SessionId, PHANDLE phToken);
 *
 * Windows XP added the function to wtsapi32.dll; Windows 2000's wtsapi32.dll has
 * none, and a program that imports it -- Google Chrome's chrome.dll and its
 * installer's setup.exe both do (installer::LaunchSetupAsConsoleUser, which a
 * system-level installation run by the SYSTEM account uses to start a program
 * as the user at the console) -- does not load. The augmented wtsapi32.dll
 * forwards the name here.
 *
 * WINDOWS XP'S CODE (wtsapi32.dll 5.1.2600.5512, reverse engineered with its
 * symbols), followed step by step below:
 *
 *   1. phToken NULL: ERROR_INVALID_PARAMETER.
 *   2. The caller must hold SeTcbPrivilege, enabled: its thread token when the
 *      thread impersonates, else its process token, checked with PrivilegeCheck
 *      (IsProcessPrivileged). Otherwise ERROR_PRIVILEGE_NOT_HELD. In practice
 *      only the SYSTEM account holds it.
 *   3. Session 0, the console session: GetCurrentUserTokenW(L"WinSta0",
 *      TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY) -- a remote
 *      procedure call to winlogon: interface a002b3a0-c9b7-11d1-ae88-
 *      0080c75e4ec1 version 1.0 on the named pipe \pipe\winlogonrpc, procedure 0
 *      (SecpGetCurrentUserToken). Winlogon finds the token of the user logged on
 *      to the named window station, opens the caller's process for
 *      PROCESS_DUP_HANDLE and duplicates its token handle into it with the
 *      access asked for; the handle value comes back. A winlogon that does not
 *      answer (RPC_S_SERVER_UNAVAILABLE, RPC_S_CALL_FAILED,
 *      RPC_S_UNKNOWN_AUTHN_SERVICE) means no one is logged on:
 *      ERROR_NOT_LOGGED_ON.
 *   4. Any other session: Terminal Services must be running (the "TermService"
 *      service in SERVICE_RUNNING), else ERROR_CTX_WINSTATION_NOT_FOUND; then
 *      winsta.dll's WinStationQueryInformationW(SERVERNAME_CURRENT, session,
 *      WinStationUserToken, {process id, thread id, token}) hands the token
 *      over.
 *
 * WHY THIS IS WINDOWS XP'S CODE AND NOT AN IMITATION. Windows 2000 SP4's
 * winlogon serves the same interface: its notification package wlnotify.dll
 * registers \pipe\winlogonrpc with the same single procedure -- the same NDR
 * format, and a server routine that does what Windows XP's does (look up the
 * window station's user token, OpenProcess(PROCESS_DUP_HANDLE),
 * DuplicateHandle with the access asked for). Windows 2000's own programs call
 * it -- the Automatic Updates engine (wuaueng.dll), BITS (qmgr.dll), Utility
 * Manager, Wireless Zero Configuration -- with client stubs that are, byte for
 * byte, the one below. And winsta.dll answers WinStationUserToken where
 * Terminal Services runs. So every step runs against Windows 2000's own
 * servers, exactly as Windows XP's wtsapi32.dll runs against Windows XP's.
 *
 * THE RPC CLIENT STUB. The structures below are what MIDL generates for the
 * procedure (in Windows XP's wtsapi32.dll and Windows 2000's wuaueng.dll
 * alike):
 *
 *   error_status_t SecpGetCurrentUserToken(        [comm_status, fault_status]
 *       [in] handle_t      Binding,
 *       [in, string] wchar_t *WindowStationName,
 *       [in] DWORD         ProcessId,
 *       [out] DWORD       *TokenHandle,
 *       [in] DWORD         DesiredAccess);
 *
 * NdrClientCall2, the RPC runtime's interpreter, marshals the call from the
 * format strings; communication and server faults come back as the return
 * value (the [comm_status, fault_status] attributes), never as exceptions.
 *============================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Win32 declarations (kernel32 / advapi32).
---------------------------------------------------------------------------*/
typedef struct { DWORD LowPart; LONG HighPart; } EXA_LUID;
typedef struct { EXA_LUID Luid; DWORD Attributes; } EXA_LUID_AND_ATTRIBUTES;
typedef struct {
    DWORD                   PrivilegeCount;
    DWORD                   Control;
    EXA_LUID_AND_ATTRIBUTES Privilege[1];
} EXA_PRIVILEGE_SET;
typedef struct {
    DWORD dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode,
          dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint;
} EXA_SERVICE_STATUS;

__declspec(dllimport) BOOL    WINAPI LookupPrivilegeValueW(LPCWSTR systemName, LPCWSTR name, EXA_LUID *luid);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI PrivilegeCheck(HANDLE token, EXA_PRIVILEGE_SET *privileges, BOOL *result);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE manager, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE service, EXA_SERVICE_STATUS *status);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, const char *name);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD error);

/* The access WTSQueryUserToken asks winlogon for (Windows XP's 0xB):
   TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY -- what
   CreateProcessAsUser needs. */
#define EXA_TOKEN_ASSIGN_PRIMARY        0x0001
#define EXA_TOKEN_DUPLICATE             0x0002
#define EXA_TOKEN_QUERY                 0x0008
#define EXA_USER_TOKEN_ACCESS           (EXA_TOKEN_ASSIGN_PRIMARY | EXA_TOKEN_DUPLICATE | EXA_TOKEN_QUERY)

#define EXA_MAXIMUM_ALLOWED             0x02000000
#define EXA_GENERIC_READ                0x80000000
#define EXA_SERVICE_QUERY_STATUS        0x0004
#define EXA_SERVICE_RUNNING             4
#define EXA_SE_PRIVILEGE_ENABLED        0x00000002
#define EXA_PRIVILEGE_SET_ALL_NECESSARY 1
#define EXA_LMEM_FIXED                  0x0000

#define EXA_ERROR_INVALID_PARAMETER         87
#define EXA_ERROR_PRIVILEGE_NOT_HELD        1314
#define EXA_ERROR_NOT_LOGGED_ON             1245
#define EXA_ERROR_PROC_NOT_FOUND            127
#define EXA_ERROR_CTX_WINSTATION_NOT_FOUND  7022
#define EXA_RPC_S_SERVER_UNAVAILABLE        1722
#define EXA_RPC_S_CALL_FAILED               1726
#define EXA_RPC_S_UNKNOWN_AUTHN_SERVICE     1747

/* The console session: the one winlogon answers for over \pipe\winlogonrpc. */
#define EXA_CONSOLE_SESSION_ID   0

/*---------------------------------------------------------------------------
  The RPC runtime's structures (rpcdce.h / rpcdcep.h / rpcndr.h), as far as a
  stubless client needs them.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD  Data1;
    USHORT Data2;
    USHORT Data3;
    BYTE   Data4[8];
} EXA_GUID;

typedef struct {                       /* RPC_SYNTAX_IDENTIFIER */
    EXA_GUID SyntaxGuid;
    USHORT   MajorVersion;
    USHORT   MinorVersion;
} EXA_RPC_SYNTAX_IDENTIFIER;

typedef struct {                       /* RPC_PROTSEQ_ENDPOINT */
    const char *ProtocolSequence;
    const char *Endpoint;
} EXA_RPC_PROTSEQ_ENDPOINT;

typedef struct {                       /* RPC_CLIENT_INTERFACE */
    UINT                            Length;
    EXA_RPC_SYNTAX_IDENTIFIER       InterfaceId;
    EXA_RPC_SYNTAX_IDENTIFIER       TransferSyntax;
    const void                     *DispatchTable;
    UINT                            ProtseqEndpointCount;
    const EXA_RPC_PROTSEQ_ENDPOINT *ProtseqEndpoints;
    ULONG_PTR                       Reserved;
    const void                     *InterpreterInfo;
    UINT                            Flags;
} EXA_RPC_CLIENT_INTERFACE;

typedef struct {                       /* COMM_FAULT_OFFSETS */
    SHORT CommOffset;                  /* -1: the procedure's return value */
    SHORT FaultOffset;
} EXA_COMM_FAULT_OFFSETS;

typedef struct {                       /* MIDL_STUB_DESC */
    const void                   *RpcInterfaceInformation;
    void                       *(WINAPI *Allocate)(SIZE_T bytes);
    void                        (WINAPI *Free)(void *memory);
    void                         *ImplicitHandleInfo;
    const void                   *NdrRundownRoutines;
    const void                   *GenericBindingRoutinePairs;
    const void                   *ExpressionEvaluators;
    const void                   *TransmitQuintuple;
    const BYTE                   *TypeFormatString;
    int                           CheckBounds;
    ULONG                         NdrVersion;
    void                         *MallocFreeStruct;
    LONG                          MidlVersion;
    const EXA_COMM_FAULT_OFFSETS *CommFaultOffsets;
    const void                   *UserMarshalQuadruple;
    const void                   *NotifyRoutineTable;
    ULONG_PTR                     MidlFlags;
    const void                   *CsRoutineTables;
    void                         *ProxyServerInfo;
    const void                   *ExpressionInfo;
} EXA_MIDL_STUB_DESC;

typedef struct {                       /* RPC_SECURITY_QOS */
    ULONG Version;
    ULONG Capabilities;
    ULONG IdentityTracking;
    ULONG ImpersonationType;
} EXA_RPC_SECURITY_QOS;

#define EXA_RPC_C_AUTHN_LEVEL_PKT_INTEGRITY 5
#define EXA_RPC_C_AUTHN_WINNT               10
#define EXA_RPC_C_AUTHZ_NONE                0
#define EXA_RPC_C_QOS_CAPABILITIES_DEFAULT  0
#define EXA_RPC_C_QOS_IDENTITY_DYNAMIC      1
#define EXA_RPC_C_IMP_LEVEL_IMPERSONATE     3

typedef LONG (WINAPI *EXA_PFN_RpcBindingFromStringBindingW)(const WCHAR *stringBinding, void **binding);
typedef LONG (WINAPI *EXA_PFN_RpcBindingSetAuthInfoExW)(void *binding, const WCHAR *serverPrincipalName,
                                                        ULONG authnLevel, ULONG authnService, void *authIdentity,
                                                        ULONG authzService, EXA_RPC_SECURITY_QOS *securityQos);
typedef LONG (WINAPI *EXA_PFN_RpcBindingFree)(void **binding);
/* NdrClientCall2 is a cdecl varargs entry: (stub descriptor, procedure format,
   pointer to the procedure's arguments as they lie on an x86 stack). Its
   result, CLIENT_CALL_RETURN, is a pointer-sized union returned in EAX. */
typedef LONG_PTR (__cdecl *EXA_PFN_NdrClientCall2)(const EXA_MIDL_STUB_DESC *stubDescriptor,
                                                    const BYTE *procedureFormat, ...);

/* winsta.dll's WinStationQueryInformationW and its WinStationUserToken class. */
typedef BOOLEAN (WINAPI *EXA_PFN_WinStationQueryInformationW)(HANDLE server, ULONG sessionId, ULONG informationClass,
                                                              void *information, ULONG informationLength,
                                                              ULONG *returnLength);
#define EXA_SERVERNAME_CURRENT        ((HANDLE)NULL)
#define EXA_WINSTATION_USER_TOKEN     14
typedef struct {                       /* WINSTATIONUSERTOKEN */
    HANDLE ProcessId;                  /* the process the token handle is made for */
    HANDLE ThreadId;
    HANDLE UserToken;                  /* out: the token handle, valid in that process */
} EXA_WINSTATION_USER_TOKEN_INFO;

/*---------------------------------------------------------------------------
  The winlogonrpc interface and the SecpGetCurrentUserToken stub.
---------------------------------------------------------------------------*/
static const EXA_RPC_PROTSEQ_ENDPOINT kWinlogonRpcEndpoints[] = {
    { "ncacn_np", "\\pipe\\winlogonrpc" },
};

static const EXA_RPC_CLIENT_INTERFACE kWinlogonRpcInterface = {
    sizeof(EXA_RPC_CLIENT_INTERFACE),                                    /* 0x44 */
    { { 0xa002b3a0, 0xc9b7, 0x11d1, { 0xae, 0x88, 0x00, 0x80, 0xc7, 0x5e, 0x4e, 0xc1 } }, 1, 0 },
    /* the transfer syntax: NDR 2.0 */
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, 2, 0 },
    NULL,                                       /* no dispatch table: a client */
    sizeof(kWinlogonRpcEndpoints) / sizeof(kWinlogonRpcEndpoints[0]),
    kWinlogonRpcEndpoints,                      /* the well-known endpoint the binding "ncacn_np:" leaves open */
    0, NULL, 0
};

/* The type format string: offset 2, the [in, string] wide string; offset 4,
   the [out] DWORD (a reference pointer allocated on the caller's stack). */
static const BYTE kWinlogonRpcTypeFormat[] = {
    0x00, 0x00,
    0x25, 0x5c,                 /* FC_C_WSTRING, FC_PAD */
    0x11, 0x0c,                 /* FC_RP, FC_ALLOCED_ON_STACK | FC_SIMPLE_POINTER */
    0x08, 0x5c,                 /* FC_LONG, FC_PAD */
    0x00
};

/* The procedure format string of SecpGetCurrentUserToken (-Oicf). */
static const BYTE kSecpGetCurrentUserTokenFormat[] = {
    0x00,                       /* the binding handle is explicit */
    0x68,                       /* Oi flags: has RPC flags, has comm/fault status, new init routines */
    0x00, 0x00, 0x00, 0x00,     /* RPC flags */
    0x00, 0x00,                 /* procedure number 0 */
    0x18, 0x00,                 /* x86 stack size: 24 bytes (five arguments and the return slot) */
    0x32, 0x00,                 /* FC_BIND_PRIMITIVE, flags */
    0x00, 0x00,                 /* the binding handle's stack offset: 0 */
    0x10, 0x00,                 /* client buffer size */
    0x24, 0x00,                 /* server buffer size */
    0x46,                       /* Oi2 flags: client must size, has return, has extensions */
    0x05,                       /* five parameters (the return value included) */
    0x08, 0x01,                 /* extension: 8 bytes, new correlation descriptors */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* WindowStationName: must size, must free, in; stack 4; type offset 2 */
    0x0b, 0x00, 0x04, 0x00, 0x02, 0x00,
    /* ProcessId: in, base type; stack 8; FC_LONG */
    0x48, 0x00, 0x08, 0x00, 0x08, 0x00,
    /* TokenHandle: out, base type, simple reference, 8 bytes of server room; stack 12; FC_LONG */
    0x50, 0x21, 0x0c, 0x00, 0x08, 0x00,
    /* DesiredAccess: in, base type; stack 16; FC_LONG */
    0x48, 0x00, 0x10, 0x00, 0x08, 0x00,
    /* the return value: out, return, base type; stack 20; FC_ERROR_STATUS_T */
    0x70, 0x00, 0x14, 0x00, 0x10, 0x00,
    0x00
};

/* Communication and server faults are reported as the return value. */
static const EXA_COMM_FAULT_OFFSETS kWinlogonRpcCommFaultOffsets[] = { { -1, -1 } };

static void *WINAPI ExaRpcAllocate(SIZE_T bytes) { return LocalAlloc(EXA_LMEM_FIXED, bytes); }
static void  WINAPI ExaRpcFree(void *memory)     { LocalFree(memory); }

/* The implicit handle MIDL always declares; the procedure binds explicitly. */
static void *g_winlogonRpcImplicitBinding;

static const EXA_MIDL_STUB_DESC kWinlogonRpcStubDescriptor = {
    &kWinlogonRpcInterface,
    ExaRpcAllocate,
    ExaRpcFree,
    &g_winlogonRpcImplicitBinding,
    NULL, NULL, NULL, NULL,
    kWinlogonRpcTypeFormat,
    1,                          /* check bounds */
    0x50002,                    /* NDR engine 5.2 -- Windows 2000's, the version its own clients state */
    NULL,
    0x600015b,                  /* MIDL 6.0.347, as in Windows XP's wtsapi32.dll */
    kWinlogonRpcCommFaultOffsets,
    NULL, NULL,
    1,                          /* MIDL flags */
    NULL, NULL, NULL
};

/* SecpGetCurrentUserToken's arguments, laid out as they lie on an x86 stack
   after the call: NdrClientCall2 reads each from the offset the procedure
   format gives. The last slot is the return value's (offset 20). */
typedef struct {
    void        *Binding;            /* +0  */
    const WCHAR *WindowStationName;  /* +4  */
    DWORD        ProcessId;          /* +8  */
    DWORD       *TokenHandle;        /* +12 */
    DWORD        DesiredAccess;      /* +16 */
    DWORD        ReturnValueSlot;    /* +20 */
} EXA_SECP_GET_CURRENT_USER_TOKEN_ARGUMENTS;

/*---------------------------------------------------------------------------
  The RPC runtime, found on first need. rpcrt4.dll is already in every
  process that has advapi32.dll (Windows 2000's advapi32 imports it); a load
  is the fallback. A benign race: two threads resolving at once store the
  same addresses.
---------------------------------------------------------------------------*/
static const WCHAR kRpcRuntimeDll[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
static const WCHAR kWinStationDll[] = { 'w','i','n','s','t','a','.','d','l','l', 0 };

static FARPROC ExaRuntimeRoutine(const WCHAR *dllName, const char *routineName)
{
    HMODULE module = GetModuleHandleW(dllName);
    if (module == NULL) module = LoadLibraryW(dllName);
    return module != NULL ? GetProcAddress(module, routineName) : NULL;
}

/*---------------------------------------------------------------------------
  IsProcessPrivileged (Windows XP's wtsapi32): is the named privilege held and
  enabled in the token the caller acts with -- its thread's when it
  impersonates, its process's otherwise?
---------------------------------------------------------------------------*/
static BOOL ExaCallerHoldsEnabledPrivilege(LPCWSTR privilegeName)
{
    EXA_LUID          privilegeLuid;
    EXA_PRIVILEGE_SET required;
    HANDLE            token = NULL;
    BOOL              held = FALSE, checked;

    if (!LookupPrivilegeValueW(NULL, privilegeName, &privilegeLuid)) return FALSE;
    if (!OpenThreadToken(GetCurrentThread(), EXA_MAXIMUM_ALLOWED, FALSE, &token) &&
        !OpenProcessToken(GetCurrentProcess(), EXA_MAXIMUM_ALLOWED, &token)) {
        return FALSE;
    }
    required.PrivilegeCount         = 1;
    required.Control                = EXA_PRIVILEGE_SET_ALL_NECESSARY;
    required.Privilege[0].Luid      = privilegeLuid;
    required.Privilege[0].Attributes = EXA_SE_PRIVILEGE_ENABLED;
    checked = PrivilegeCheck(token, &required, &held);
    CloseHandle(token);
    return checked && held;
}

/*---------------------------------------------------------------------------
  IsTerminalServiceRunning (Windows XP's wtsapi32).
---------------------------------------------------------------------------*/
static BOOL ExaTerminalServicesRunning(void)
{
    static const WCHAR kTermService[] = { 'T','e','r','m','S','e','r','v','i','c','e', 0 };
    EXA_SERVICE_STATUS status;
    HANDLE             manager, service;
    BOOL               running = FALSE;

    manager = OpenSCManagerW(NULL, NULL, EXA_GENERIC_READ);
    if (manager == NULL) return FALSE;
    service = OpenServiceW(manager, kTermService, EXA_SERVICE_QUERY_STATUS);
    if (service != NULL) {
        running = QueryServiceStatus(service, &status) && status.dwCurrentState == EXA_SERVICE_RUNNING;
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return running;
}

/*---------------------------------------------------------------------------
  GetCurrentUserTokenW (Windows XP's wtsapi32): ask winlogon for the token of
  the user logged on to WINDOW_STATION, as a handle in this process with
  DESIRED_ACCESS. NULL with the last error set on failure.
---------------------------------------------------------------------------*/
static HANDLE ExaWinlogonUserToken(const WCHAR *windowStation, DWORD desiredAccess)
{
    static const WCHAR kLocalNamedPipeBinding[] = { 'n','c','a','c','n','_','n','p',':', 0 };
    EXA_PFN_RpcBindingFromStringBindingW bindingFromString;
    EXA_PFN_RpcBindingSetAuthInfoExW     setAuthInfo;
    EXA_PFN_RpcBindingFree               bindingFree;
    EXA_PFN_NdrClientCall2               clientCall;
    EXA_RPC_SECURITY_QOS                 securityQos;
    EXA_SECP_GET_CURRENT_USER_TOKEN_ARGUMENTS arguments;
    void                                *binding = NULL;
    DWORD                                tokenHandle = 0;
    LONG                                 status;

    bindingFromString = (EXA_PFN_RpcBindingFromStringBindingW)ExaRuntimeRoutine(kRpcRuntimeDll, "RpcBindingFromStringBindingW");
    setAuthInfo       = (EXA_PFN_RpcBindingSetAuthInfoExW)ExaRuntimeRoutine(kRpcRuntimeDll, "RpcBindingSetAuthInfoExW");
    bindingFree       = (EXA_PFN_RpcBindingFree)ExaRuntimeRoutine(kRpcRuntimeDll, "RpcBindingFree");
    clientCall        = (EXA_PFN_NdrClientCall2)ExaRuntimeRoutine(kRpcRuntimeDll, "NdrClientCall2");
    if (bindingFromString == NULL || setAuthInfo == NULL || bindingFree == NULL || clientCall == NULL) {
        SetLastError(EXA_ERROR_PROC_NOT_FOUND);
        return NULL;
    }

    /* A binding to this machine's named pipes; the endpoint comes from the
       interface (\pipe\winlogonrpc). */
    status = bindingFromString(kLocalNamedPipeBinding, &binding);
    if (status != 0) {
        SetLastError((DWORD)status);
        return NULL;
    }

    /* Authenticated as Windows XP authenticates it: NTLM, packet integrity,
       dynamic identity tracking, impersonation allowed -- winlogon checks who
       is asking. */
    securityQos.Version           = 1;
    securityQos.Capabilities      = EXA_RPC_C_QOS_CAPABILITIES_DEFAULT;
    securityQos.IdentityTracking  = EXA_RPC_C_QOS_IDENTITY_DYNAMIC;
    securityQos.ImpersonationType = EXA_RPC_C_IMP_LEVEL_IMPERSONATE;
    status = setAuthInfo(binding, NULL, EXA_RPC_C_AUTHN_LEVEL_PKT_INTEGRITY, EXA_RPC_C_AUTHN_WINNT,
                         NULL, EXA_RPC_C_AUTHZ_NONE, &securityQos);
    if (status != 0) {
        bindingFree(&binding);
        SetLastError((DWORD)status);
        return NULL;
    }

    arguments.Binding           = binding;
    arguments.WindowStationName = windowStation;
    arguments.ProcessId         = GetCurrentProcessId();
    arguments.TokenHandle       = &tokenHandle;
    arguments.DesiredAccess     = desiredAccess;
    arguments.ReturnValueSlot   = 0;
    status = (LONG)clientCall(&kWinlogonRpcStubDescriptor, kSecpGetCurrentUserTokenFormat, &arguments);
    bindingFree(&binding);

    if (status == 0) return (HANDLE)(ULONG_PTR)tokenHandle;

    /* No winlogon to answer: no one is logged on. */
    if (status == EXA_RPC_S_UNKNOWN_AUTHN_SERVICE || status == EXA_RPC_S_SERVER_UNAVAILABLE ||
        status == EXA_RPC_S_CALL_FAILED) {
        status = EXA_ERROR_NOT_LOGGED_ON;
    }
    SetLastError((DWORD)status);
    return NULL;
}

/*===========================================================================
  WTSQueryUserToken -- forwarded from the augmented wtsapi32.dll.
===========================================================================*/
BOOL WINAPI ExAdvapiWTSQueryUserToken(ULONG sessionId, HANDLE *userToken)
{
    static const WCHAR kTcbPrivilege[]        = { 'S','e','T','c','b','P','r','i','v','i','l','e','g','e', 0 };
    static const WCHAR kConsoleWindowStation[] = { 'W','i','n','S','t','a','0', 0 };
    EXA_PFN_WinStationQueryInformationW queryInformation;
    EXA_WINSTATION_USER_TOKEN_INFO      tokenInformation;
    ULONG                               returnedLength;
    HANDLE                              token;

    if (userToken == NULL) {
        SetLastError(EXA_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!ExaCallerHoldsEnabledPrivilege(kTcbPrivilege)) {
        SetLastError(EXA_ERROR_PRIVILEGE_NOT_HELD);
        return FALSE;
    }

    if (sessionId == EXA_CONSOLE_SESSION_ID) {
        token = ExaWinlogonUserToken(kConsoleWindowStation, EXA_USER_TOKEN_ACCESS);
        if (token == NULL) return FALSE;
        *userToken = token;
        return TRUE;
    }

    if (!ExaTerminalServicesRunning()) {
        SetLastError(EXA_ERROR_CTX_WINSTATION_NOT_FOUND);
        return FALSE;
    }
    queryInformation = (EXA_PFN_WinStationQueryInformationW)ExaRuntimeRoutine(kWinStationDll, "WinStationQueryInformationW");
    if (queryInformation == NULL) {
        SetLastError(EXA_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    tokenInformation.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    tokenInformation.ThreadId  = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
    tokenInformation.UserToken = NULL;
    if (!queryInformation(EXA_SERVERNAME_CURRENT, sessionId, EXA_WINSTATION_USER_TOKEN,
                          &tokenInformation, sizeof(tokenInformation), &returnedLength)) {
        return FALSE;                       /* winsta.dll has set the error */
    }
    *userToken = tokenInformation.UserToken;
    return TRUE;
}
