/*===========================================================================
  exrpcrt4_callattributes.c -- Windows XP's RpcServerInqCallAttributesW and A:
                               a server asks who calls it.

  WHO NEEDS IT
  ------------
  Servers written for Windows XP decide with it, in the security callback of
  their interface or in a call, whether they answer:
    * Office 2010's Software Protection service (osppsvc.exe): the level;
    * Windows' user-mode driver framework 1.0, which Windows Media Player 10
      brings for portable devices: the driver manager (wdfmgr.exe) lets only the
      account Local Service and the user of a driver's own host call it and opens
      a device for the user it is told here. For a long time there was no name
      here, and the player saw no device: its question for the length of the name
      was answered with "nothing" in place of ERROR_MORE_DATA, and the manager
      with ERROR_ACCESS_DENIED;
    * Kaspersky Anti-Virus 2019 (the ANSI form).

  WHAT WINDOWS XP ANSWERS (rpcrt4 5.1.2600.5512, RpcServerInqCallAttributesW
  77EB9860, LRPC_SCALL 77EB9FFD and OSF_SCONNECTION::InquireCallAttributes
  77EBDED2)
  ----------------------------------------------------------------------------
    * Version 1 is known, no other, and a name that is asked for needs a buffer
      unless the length is 0: else ERROR_INVALID_PARAMETER. Without a binding the
      call the thread is answering is meant (RPC_S_NO_CALL_ACTIVE when there is
      none); a handle that is no server's binding is RPC_S_INVALID_BINDING.
    * A local call (ncalrpc) always has the level RPC_C_AUTHN_LEVEL_PKT_PRIVACY
      and the service RPC_C_AUTHN_WINNT, whatever its client has asked for, and is
      no null session. Its client's name is "authority\account" of the client's
      token. The server's name is empty.
    * A call over a connection (ncacn_*) has those its client has set --
      RPC_S_BINDING_HAS_NO_AUTH when it has set none --, is a null session when
      its client logged on as nobody, and has a server's name but no client's.
    * Any other (a datagram's): RPC_S_CANNOT_SUPPORT.
    * A name's length is given in bytes, with its NUL. In a buffer that is too
      small there is no name, but the length it needs, and the answer is
      ERROR_MORE_DATA.

  WHERE THE ANSWERS COME FROM
  ---------------------------
  Windows 2000's runtime knows all this and tells it by RpcBindingInqAuthClientW,
  the function Windows XP made the new one of (LRPC_SCALL::InquireAuthClient is
  the same in both: 77D419D6 and 77E8A95B). The name of a service's account is
  the one Windows XP has, in this Windows' language, because the runtime asks
  LookupAccountSid (modules/exadvapi/exadvapi_sid.c).
===========================================================================*/
#include "exrpcrt4_private.h"

/* RPC_CALL_ATTRIBUTES_V1_W (rpcdce.h); 36 bytes on x86. */
typedef struct _EXRPC_CALL_ATTRIBUTES_V1_W {
    unsigned int  Version;
    ULONG         Flags;
    ULONG         ServerPrincipalNameBufferLength;      /* bytes */
    WCHAR        *ServerPrincipalName;
    ULONG         ClientPrincipalNameBufferLength;
    WCHAR        *ClientPrincipalName;
    ULONG         AuthenticationLevel;
    ULONG         AuthenticationService;
    BOOL          NullSession;
} EXRPC_CALL_ATTRIBUTES_V1_W;

/* RPC_QUERY_...: the names that are asked for. */
#define EXRPC_QUERY_SERVER_PRINCIPAL_NAME 0x02u
#define EXRPC_QUERY_CLIENT_PRINCIPAL_NAME 0x04u

#define EXRPC_ERROR_OUTOFMEMORY    14L
#define EXRPC_ERROR_MORE_DATA      234L

/* I_RpcBindingInqTransportType's answers (rpcdcep.h, TRANSPORT_TYPE_...). */
#define EXRPC_TRANSPORT_CONNECTION 1u
#define EXRPC_TRANSPORT_LOCAL      4u

/* Windows 2000's runtime. This module is where its own exports lead, so they are
   found by name and not imported. */
typedef struct _EXRPC_RUNTIME {
    RPC_STATUS (WINAPI *InquireClient)(RPC_BINDING_HANDLE client, PVOID *privileges, WCHAR **serverName, ULONG *level,
                                       ULONG *service, ULONG *authorization);           /* RpcBindingInqAuthClientW */
    RPC_STATUS (WINAPI *InquireTransport)(RPC_BINDING_HANDLE client, unsigned int *transport);
    RPC_STATUS (WINAPI *Impersonate)(RPC_BINDING_HANDLE client);
    RPC_STATUS (WINAPI *RevertToSelf)(RPC_BINDING_HANDLE client);
    RPC_STATUS (WINAPI *FreeText)(WCHAR **text);
} EXRPC_RUNTIME;

__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, const char *procedureName);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, ULONG_PTR bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);

__declspec(dllimport) LONG WINAPI NtOpenThreadToken(HANDLE thread, ULONG access, BYTE openAsSelf, HANDLE *token);
__declspec(dllimport) LONG WINAPI NtQueryInformationToken(HANDLE token, ULONG informationClass, PVOID information,
                                                          ULONG informationBytes, ULONG *returnedBytes);
__declspec(dllimport) LONG WINAPI NtSetInformationThread(HANDLE thread, ULONG informationClass, const VOID *information,
                                                         ULONG informationBytes);
__declspec(dllimport) LONG WINAPI NtClose(HANDLE handle);
#define EXRPC_CURRENT_THREAD             ((HANDLE)(LONG_PTR)-2)
#define EXRPC_TOKEN_QUERY                0x0008u
#define EXRPC_TOKEN_IMPERSONATE          0x0004u
#define EXRPC_TOKEN_USER                 1u             /* TokenUser */
#define EXRPC_THREAD_IMPERSONATION_TOKEN 5u             /* ThreadImpersonationToken */

static BOOL FindRuntime(EXRPC_RUNTIME *runtime)
{
    HANDLE rpcrt4 = GetModuleHandleW(L"rpcrt4.dll");
    *(FARPROC *)&runtime->InquireClient    = GetProcAddress(rpcrt4, "RpcBindingInqAuthClientW");
    *(FARPROC *)&runtime->InquireTransport = GetProcAddress(rpcrt4, "I_RpcBindingInqTransportType");
    *(FARPROC *)&runtime->Impersonate      = GetProcAddress(rpcrt4, "RpcImpersonateClient");
    *(FARPROC *)&runtime->RevertToSelf     = GetProcAddress(rpcrt4, "RpcRevertToSelfEx");
    *(FARPROC *)&runtime->FreeText         = GetProcAddress(rpcrt4, "RpcStringFreeW");
    return runtime->InquireClient != NULL && runtime->InquireTransport != NULL && runtime->Impersonate != NULL &&
           runtime->RevertToSelf != NULL && runtime->FreeText != NULL;
}

/* Whether the client logged on as nobody: its token is the anonymous logon's, S-1-5-7.
   Windows XP reads that in its security context (ASC_RET_NULL_SESSION), which has no way
   out of Windows 2000's. A thread that impersonates somebody already goes on with it. */
static BOOL IsNullSession(const EXRPC_RUNTIME *runtime, RPC_BINDING_HANDLE client)
{
    static const BYTE kAnonymousLogon[] = { 1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0 };
    struct { const BYTE *Sid; ULONG Attributes; BYTE SidBytes[68]; } user;      /* TOKEN_USER and the longest SID */
    HANDLE before = NULL, token = NULL;
    ULONG returned = 0, i;
    BOOL isNull = FALSE;

    if (NtOpenThreadToken(EXRPC_CURRENT_THREAD, EXRPC_TOKEN_IMPERSONATE, TRUE, &before) < 0) before = NULL;
    if (runtime->Impersonate(client) == RPC_S_OK) {
        if (NtOpenThreadToken(EXRPC_CURRENT_THREAD, EXRPC_TOKEN_QUERY, TRUE, &token) >= 0) {
            if (NtQueryInformationToken(token, EXRPC_TOKEN_USER, &user, sizeof(user), &returned) >= 0) {
                for (i = 0; i < sizeof(kAnonymousLogon) && user.Sid[i] == kAnonymousLogon[i]; i++) { }
                isNull = i == sizeof(kAnonymousLogon);
            }
            NtClose(token);
        }
        runtime->RevertToSelf(client);
        if (before != NULL) NtSetInformationThread(EXRPC_CURRENT_THREAD, EXRPC_THREAD_IMPERSONATION_TOKEN, &before, sizeof(before));
    }
    if (before != NULL) NtClose(before);
    return isNull;
}

/* A name into the caller's buffer, or the length it needs. */
static RPC_STATUS GiveName(const WCHAR *name, WCHAR *buffer, ULONG *bufferBytes)
{
    ULONG characters = 0, bytes, i;

    while (name[characters] != 0) characters++;
    bytes = (characters + 1) * sizeof(WCHAR);
    if (*bufferBytes < bytes) {
        *bufferBytes = bytes;
        return EXRPC_ERROR_MORE_DATA;
    }
    for (i = 0; i <= characters; i++) buffer[i] = name[i];
    *bufferBytes = bytes;
    return RPC_S_OK;
}

RPC_STATUS WINAPI ExRpcrt4_RpcServerInqCallAttributesW(RPC_BINDING_HANDLE ClientBinding, PVOID RpcCallAttributes)
{
    EXRPC_CALL_ATTRIBUTES_V1_W *attributes = (EXRPC_CALL_ATTRIBUTES_V1_W *)RpcCallAttributes;
    EXRPC_RUNTIME runtime;
    WCHAR *clientName = NULL, *serverName = NULL;
    ULONG level = 0, service = 0, authorization;
    unsigned int transport = 0;
    BOOL asksForClient, asksForServer, isLocal;
    RPC_STATUS status;

    /* Office's Software Protection service asks here at a good moment to see to its key
       import: its engine is loaded, and has checked no key yet. */
    ExRpcrt4EnsureCryptRedirect();

    if (attributes == NULL || attributes->Version != 1) return RPC_S_INVALID_ARG;
    asksForClient = (attributes->Flags & EXRPC_QUERY_CLIENT_PRINCIPAL_NAME) != 0;
    asksForServer = (attributes->Flags & EXRPC_QUERY_SERVER_PRINCIPAL_NAME) != 0;
    if ((asksForServer && attributes->ServerPrincipalName == NULL && attributes->ServerPrincipalNameBufferLength != 0) ||
        (asksForClient && attributes->ClientPrincipalName == NULL && attributes->ClientPrincipalNameBufferLength != 0))
        return RPC_S_INVALID_ARG;
    if (!FindRuntime(&runtime)) return RPC_S_CANNOT_SUPPORT;

    status = runtime.InquireTransport(ClientBinding, &transport);
    if (status != RPC_S_OK) return status;
    isLocal = transport == EXRPC_TRANSPORT_LOCAL;
    if (!isLocal && transport != EXRPC_TRANSPORT_CONNECTION) return RPC_S_CANNOT_SUPPORT;

    /* For a local call the "privileges" are the client's name; it belongs to the runtime. */
    status = runtime.InquireClient(ClientBinding, isLocal && asksForClient ? (PVOID *)&clientName : NULL,
                                   !isLocal && asksForServer ? &serverName : NULL, &level, &service, &authorization);
    if (status != RPC_S_OK) return status;

    attributes->AuthenticationLevel = level;
    attributes->AuthenticationService = service;
    attributes->NullSession = !isLocal && IsNullSession(&runtime, ClientBinding);
    if (asksForClient) {
        if (clientName != NULL)
            status = GiveName(clientName, attributes->ClientPrincipalName, &attributes->ClientPrincipalNameBufferLength);
        else
            attributes->ClientPrincipalNameBufferLength = 0;
    }
    if (asksForServer) {
        if (serverName != NULL)
            status = GiveName(serverName, attributes->ServerPrincipalName, &attributes->ServerPrincipalNameBufferLength);
        else
            attributes->ServerPrincipalNameBufferLength = 0;
    }
    if (serverName != NULL) runtime.FreeText(&serverName);
    return status;
}

/*===========================================================================
  RpcServerInqCallAttributesA -- the ANSI form, Windows XP's own wrapper of the
  Unicode one (rpcrt4 5.1.2600.5512, reverse engineered with REA's Ghidra).
  Kaspersky Anti-Virus 2019's prremote.dll, its setup's custom-action library
  and ztuu_utility.exe import it (prremote calls it only on Windows Vista and
  later, with a version-2 block); a module importing a name rpcrt4 lacks does
  not load at all.

  Windows XP, step for step:
    * for each principal name the Flags ask for (RPC_QUERY_SERVER_PRINCIPAL_NAME
      0x2, RPC_QUERY_CLIENT_PRINCIPAL_NAME 0x4) whose buffer length is not 0, a
      Unicode buffer of twice that many bytes (none: ERROR_OUTOFMEMORY, the
      buffers already made freed); with length 0 the caller's pointer stays;
    * the block lent to RpcServerInqCallAttributesW with those buffers and the
      lengths doubled (the ANSI structure is the Unicode one with char
      pointers), and the caller's lengths and pointers put back afterwards;
    * on RPC_S_OK or ERROR_MORE_DATA each asked-for length becomes the Unicode
      answer's length in characters, and when that is not 0 and fits the
      caller's buffer the name is converted into it (RtlUnicodeToMultiByteN:
      the system's ANSI code page); on any other status the buffers are freed
      and the status returned unchanged.
  Two differences, both invisible to a caller that uses ASCII names: Windows
  XP keeps its Unicode buffers after a success (they are never freed); here
  they are freed. And Windows XP converts at most one byte per character, so
  on a double-byte code page (Japanese, Chinese, Korean Windows 2000) a name
  with non-ASCII characters would come out cut; here the length reported is
  the converted name's size in bytes -- for an ASCII name Windows XP's
  character count -- and a name whose conversion does not fit the caller's
  buffer is answered ERROR_MORE_DATA with that size, so the same names
  convert on every language of Windows 2000.
===========================================================================*/
/* RPC_CALL_ATTRIBUTES_V1_A (rpcdce.h): EXRPC_CALL_ATTRIBUTES_V1_W with char
   pointers. */
typedef struct {
    unsigned int   Version;
    ULONG          Flags;
    ULONG          ServerPrincipalNameBufferLength;
    unsigned char *ServerPrincipalName;
    ULONG          ClientPrincipalNameBufferLength;
    unsigned char *ClientPrincipalName;
    ULONG          AuthenticationLevel;
    ULONG          AuthenticationService;
    LONG           NullSession;
} EXRPC_CALL_ATTRIBUTES_V1_A;

/* One principal name of the ANSI request, while the Unicode call has it. */
typedef struct {
    BOOL           Asked;               /* its RPC_QUERY_ bit is set              */
    ULONG          AnsiBufferLength;    /* the caller's length, bytes             */
    unsigned char *AnsiBuffer;          /* the caller's buffer                    */
    WCHAR         *WideBuffer;          /* lent to the Unicode call (or the caller's
                                           pointer when its length is 0)          */
    BOOL           WideBufferOwned;
} EXRPC_ANSI_NAME;

static BOOL PrepareAnsiName(EXRPC_ANSI_NAME *name, BOOL asked, ULONG length, unsigned char *buffer)
{
    name->Asked = asked;
    name->AnsiBufferLength = length;
    name->AnsiBuffer = buffer;
    name->WideBuffer = (WCHAR *)buffer;
    name->WideBufferOwned = FALSE;
    if (!asked || length == 0) return TRUE;
    name->WideBuffer = (WCHAR *)LocalAlloc(0, (ULONG_PTR)length * 2);
    name->WideBufferOwned = name->WideBuffer != NULL;
    return name->WideBuffer != NULL;
}

static void ReleaseAnsiName(EXRPC_ANSI_NAME *name)
{
    if (name->WideBufferOwned) LocalFree(name->WideBuffer);
    name->WideBufferOwned = FALSE;
}

/* The Unicode answer (wideBytes long, its NUL included) into the caller's ANSI
   buffer; the length the caller sees in *reportedLength. ERROR_MORE_DATA when
   the converted name does not fit. */
static RPC_STATUS ConvertAnsiName(EXRPC_ANSI_NAME *name, ULONG wideBytes, ULONG *reportedLength)
{
    INT characters = (INT)(wideBytes / sizeof(WCHAR)), ansiBytes;
    *reportedLength = (ULONG)characters;
    if (characters == 0) return RPC_S_OK;
    if ((ULONG)characters > name->AnsiBufferLength) return EXRPC_ERROR_MORE_DATA;   /* Unicode said so already */
    ansiBytes = ExCoreWideToAnsi(name->WideBuffer, characters, NULL, 0);
    if (ansiBytes <= 0) return RPC_S_OK;                                 /* nothing that converts */
    *reportedLength = (ULONG)ansiBytes;
    if ((ULONG)ansiBytes > name->AnsiBufferLength) return EXRPC_ERROR_MORE_DATA;
    ExCoreWideToAnsi(name->WideBuffer, characters, (LPSTR)name->AnsiBuffer, ansiBytes);
    return RPC_S_OK;
}

RPC_STATUS WINAPI ExRpcrt4_RpcServerInqCallAttributesA(RPC_BINDING_HANDLE ClientBinding,
                                                       PVOID RpcCallAttributes)
{
    EXRPC_CALL_ATTRIBUTES_V1_A *attributes = (EXRPC_CALL_ATTRIBUTES_V1_A *)RpcCallAttributes;
    EXRPC_CALL_ATTRIBUTES_V1_W *wide = (EXRPC_CALL_ATTRIBUTES_V1_W *)RpcCallAttributes;
    EXRPC_ANSI_NAME server, client;
    ULONG serverWideBytes = 0, clientWideBytes = 0;
    RPC_STATUS status, conversion;

    if (attributes == NULL) return RPC_S_INVALID_ARG;
    if (!PrepareAnsiName(&client, (attributes->Flags & EXRPC_QUERY_CLIENT_PRINCIPAL_NAME) != 0,
                         attributes->ClientPrincipalNameBufferLength, attributes->ClientPrincipalName))
        return EXRPC_ERROR_OUTOFMEMORY;
    if (!PrepareAnsiName(&server, (attributes->Flags & EXRPC_QUERY_SERVER_PRINCIPAL_NAME) != 0,
                         attributes->ServerPrincipalNameBufferLength, attributes->ServerPrincipalName)) {
        ReleaseAnsiName(&client);
        return EXRPC_ERROR_OUTOFMEMORY;
    }

    /* The block lent to the Unicode call. */
    if (server.Asked) {
        wide->ServerPrincipalNameBufferLength = server.AnsiBufferLength * 2;
        wide->ServerPrincipalName = server.WideBuffer;
    }
    if (client.Asked) {
        wide->ClientPrincipalNameBufferLength = client.AnsiBufferLength * 2;
        wide->ClientPrincipalName = client.WideBuffer;
    }
    status = ExRpcrt4_RpcServerInqCallAttributesW(ClientBinding, RpcCallAttributes);

    /* And given back. */
    if (client.Asked) {
        clientWideBytes = wide->ClientPrincipalNameBufferLength;
        attributes->ClientPrincipalNameBufferLength = client.AnsiBufferLength;
        attributes->ClientPrincipalName = client.AnsiBuffer;
    }
    if (server.Asked) {
        serverWideBytes = wide->ServerPrincipalNameBufferLength;
        attributes->ServerPrincipalNameBufferLength = server.AnsiBufferLength;
        attributes->ServerPrincipalName = server.AnsiBuffer;
    }
    if (status == RPC_S_OK || status == EXRPC_ERROR_MORE_DATA) {
        if (server.Asked) {
            conversion = ConvertAnsiName(&server, serverWideBytes, &attributes->ServerPrincipalNameBufferLength);
            if (conversion != RPC_S_OK) status = conversion;
        }
        if (client.Asked) {
            conversion = ConvertAnsiName(&client, clientWideBytes, &attributes->ClientPrincipalNameBufferLength);
            if (conversion != RPC_S_OK) status = conversion;
        }
    }
    ReleaseAnsiName(&server);
    ReleaseAnsiName(&client);
    return status;
}
