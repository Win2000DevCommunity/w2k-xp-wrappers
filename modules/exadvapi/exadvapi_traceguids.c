/*============================================================================
 * exadvapi_traceguids.c -- Windows XP's EnumerateTraceGuids on Windows 2000.
 *
 * WHAT A PROGRAM ASKS
 * -------------------
 *     ULONG EnumerateTraceGuids(PTRACE_GUID_PROPERTIES *GuidPropertiesArray,
 *                               ULONG PropertyArrayCount, PULONG GuidCount);
 *
 * Windows XP added it to advapi32: the event trace providers registered on the
 * machine (their control GUIDs, RegisterTraceGuids), each with the trace
 * session that enabled it, if any. .NET Framework 4's setup engine
 * (SetupEngine.dll) imports it, so on a Windows 2000 without it the setup does
 * not even load.
 *
 * WINDOWS XP'S CODE (advapi32 5.1.2600.5512, with Microsoft's symbols)
 * ---------------------------------------------------------------------
 * EnumerateTraceGuids (77E2AE59):
 *   - inside an exception handler: GuidPropertiesArray must not be NULL, nor
 *     *GuidPropertiesArray, nor any of the first PropertyArrayCount pointers
 *     (ERROR_INVALID_PARAMETER); a fault while checking is answered with the
 *     exception code turned into a Win32 error (an access violation:
 *     ERROR_NOACCESS);
 *   - WmipEnumRegGuids (77E323A7) asks the kernel's WMI for every registered
 *     GUID with its properties (IOCTL 0x224160 on \\.\WMIDataDevice: a
 *     WMIGUIDLISTINFO -- total count, returned count, then 36-byte
 *     WMIGUIDPROPERTIES records), with room for 100 records first and, when
 *     the kernel reports more, again with room for all of them;
 *   - inside a second exception handler, every record whose GuidType is
 *     WMI_GUIDTYPE_TRACECONTROL (0) is copied, 36 bytes, into the caller's next
 *     TRACE_GUID_PROPERTIES while there is room; with more of them than room,
 *     the answer is ERROR_MORE_DATA; *GuidCount gets the number found;
 *   - the error (or ERROR_SUCCESS) is set as the thread's last error and
 *     returned.
 * The kernel computes each record (ntoskrnl WmipGetGuidPropertiesFromGuidEntry,
 * 0056C343): GuidType WMI_GUIDTYPE_DATA, then for each instance set of the
 * GUID: an event-only set makes it WMI_GUIDTYPE_EVENT, an enabled one sets
 * IsEnable, a traced control GUID makes it WMI_GUIDTYPE_TRACECONTROL; a trace
 * control GUID that a session has enabled carries the session's logger id
 * (0xFFFF for none), enable level and enable flags.
 *
 * WHERE WINDOWS 2000 KEEPS THE SAME FACTS
 * ---------------------------------------
 * Windows 2000's kernel knows only kernel-mode registrations; the machine's
 * registration authority for WMI and event tracing is the WMI service,
 * wmicore.dll inside services.exe, which advapi32 reaches over RPC
 * (interface 3ba0ffc0-93fc-11d0-a4ec-00a0c9062910 version 1.0, on
 * ncacn_np:[\pipe\ntsvcs]). RegisterTraceGuids registers there, EnableTrace
 * enables there, and its GUID enumeration -- procedure 6, the one
 * WmiEnumerateGuids calls -- already computes, for each GUID, the very record
 * Windows XP's kernel computes: wmicore's routine (76757098 in Windows 2000
 * SP4's wmicore.dll) applies the same instance-set rules and fills GuidType,
 * LoggerId, EnableLevel, EnableFlags and IsEnable. Windows 2000's own
 * WmiEnumerateGuids asks for the GUIDs only; this module asks for the
 * properties too, and so gets from Windows 2000's registration authority what
 * Windows XP gets from its kernel. One difference in representation is
 * smoothed: for a session whose logger id is 0xFFFF, wmicore writes
 * 0xFFFFFFFF where Windows XP writes 0xFFFF.
 *
 * The protocol, as Windows 2000's advapi32 uses it:
 *   procedure 0  open a session:   [in, string] wchar_t *CallbackBinding,
 *                                  [out] context handle; returns ULONG
 *                (the callback binding is where the service would deliver
 *                 event notifications -- "ncacn_np:[\pipe\WMIEP_<process id
 *                 in hex>]" -- and is only kept by the service; this module
 *                 registers for no notifications, so nothing is ever sent);
 *   procedure 6  enumerate:        [in] context, ULONG MaxGuidCount,
 *                                  ULONG MaxInfoCount, [out] ULONG
 *                                  TotalGuidCount, ULONG ReturnedGuidCount,
 *                                  ULONG ReturnedInfoCount, GUID
 *                                  GuidList[MaxGuidCount] (ReturnedGuidCount
 *                                  sent), WMIGUIDINFO InfoList[MaxInfoCount]
 *                                  (ReturnedInfoCount sent); returns
 *                                  ERROR_MORE_DATA when TotalGuidCount >
 *                                  MaxGuidCount;
 *   procedure 13 the registration handles of the trace providers' GUIDs, which
 *                events of TraceEventInstance carry instead of the GUID:
 *                                  [in] context, ULONG MaxMapCount, [out]
 *                                  ULONG TotalMapCount, ULONG ReturnedMapCount,
 *                                  TRACEGUIDMAP MapList[MaxMapCount]
 *                                  (ReturnedMapCount sent, each a 64-bit
 *                                  handle, the GUID and a 64-bit time); returns
 *                                  ERROR_MORE_DATA like procedure 6. This
 *                                  module's reader of live sessions asks it
 *                                  (exadvapi_traceconsumer.c);
 *   procedure 1  close the session: [in, out] context, [out] two bytes;
 *                                  returns ULONG.
 * The requests are marshalled here by hand in NDR (little-endian, the only
 * representation a local service answers in) through the RPC runtime's
 * message interface (I_RpcGetBuffer / I_RpcSendReceive / I_RpcFreeBuffer), the
 * layer every MIDL-generated stub stands on: three procedures with fixed
 * layouts are clearer written out than as interpreter format strings.
 *============================================================================*/
#include "excore.h"
#include "exadvapi_tracereader.h"

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID block);
__declspec(dllimport) void    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);

/*---------------------------------------------------------------------------
  The caller's records (evntrace.h) and the service's per-GUID record.
---------------------------------------------------------------------------*/
typedef struct EXTG_GUID { ULONG Data1; USHORT Data2; USHORT Data3; UCHAR Data4[8]; } EXTG_GUID;

/* TRACE_GUID_PROPERTIES -- Windows XP's WMIGUIDPROPERTIES has the same 36 bytes. */
typedef struct EXTG_TRACE_GUID_PROPERTIES {
    EXTG_GUID Guid;
    ULONG     GuidType;          /* WMI_GUIDTYPE_*                                  */
    ULONG     LoggerId;          /* the enabling session's logger id (0xFFFF none)  */
    ULONG     EnableLevel;
    ULONG     EnableFlags;
    BOOLEAN   IsEnable;
} EXTG_TRACE_GUID_PROPERTIES;

#define WMI_GUIDTYPE_TRACECONTROL    0u

/* The service's per-GUID record as procedure 6 sends it: four ULONGs and a
   BOOLEAN, padded to 20 bytes on the wire (the record's 4-byte alignment). */
#define EXTG_WIRE_INFO_BYTES         20u
#define EXTG_WIRE_GUID_BYTES         16u
#define EXTG_CONTEXT_HANDLE_BYTES    20u   /* NDR context handle: attributes + UUID */
#define EXTG_WIRE_MAP_BYTES          32u   /* TRACEGUIDMAP, 8-byte aligned           */

/* Windows XP's first request has room for this many records (0xE18 bytes). */
#define EXTG_FIRST_CAPACITY          100u

/* Win32 errors used here (winerror.h). */
#define EXTG_ERROR_SUCCESS                0u
#define EXTG_ERROR_NOT_ENOUGH_MEMORY      8u
#define EXTG_ERROR_INVALID_PARAMETER      87u
#define EXTG_ERROR_MORE_DATA              234u
#define EXTG_ERROR_NOACCESS               998u
#define EXTG_RPC_S_CALL_FAILED            1726u
#define EXTG_RPC_X_BAD_STUB_DATA          1783u

/*---------------------------------------------------------------------------
  The RPC runtime's message interface (rpcdcep.h), resolved from rpcrt4.dll.
---------------------------------------------------------------------------*/
typedef struct EXTG_SYNTAX_IDENTIFIER { EXTG_GUID SyntaxGuid; USHORT MajorVersion; USHORT MinorVersion; } EXTG_SYNTAX_IDENTIFIER;

typedef struct EXTG_RPC_CLIENT_INTERFACE {
    UINT                   Length;
    EXTG_SYNTAX_IDENTIFIER InterfaceId;
    EXTG_SYNTAX_IDENTIFIER TransferSyntax;
    PVOID                  DispatchTable;
    UINT                   RpcProtseqEndpointCount;
    PVOID                  RpcProtseqEndpoint;
    ULONG_PTR              Reserved;
    const void            *InterpreterInfo;
    UINT                   Flags;
} EXTG_RPC_CLIENT_INTERFACE;

typedef struct EXTG_RPC_MESSAGE {
    PVOID   Handle;
    ULONG   DataRepresentation;
    PVOID   Buffer;
    UINT    BufferLength;
    UINT    ProcNum;
    PVOID   TransferSyntax;
    PVOID   RpcInterfaceInformation;
    PVOID   ReservedForRuntime;
    PVOID   ManagerEpv;
    PVOID   ImportContext;
    ULONG   RpcFlags;
} EXTG_RPC_MESSAGE;

#define EXTG_RPC_FLAGS_VALID_BIT          0x00008000u
#define EXTG_NDR_LITTLE_ENDIAN_ASCII      0x00000010u   /* byte 0 of the data representation */

/* The WMI service's interface (Windows 2000 wmicore.dll) and NDR 2.0. */
static const EXTG_RPC_CLIENT_INTERFACE kWmiServiceInterface = {
    sizeof(EXTG_RPC_CLIENT_INTERFACE),
    { { 0x3ba0ffc0, 0x93fc, 0x11d0, { 0xa4, 0xec, 0x00, 0xa0, 0xc9, 0x06, 0x29, 0x10 } }, 1, 0 },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, 2, 0 },
    NULL, 0, NULL, 0, NULL, 0
};

#define EXTG_PROCEDURE_OPEN_SESSION       0u
#define EXTG_PROCEDURE_CLOSE_SESSION      1u
#define EXTG_PROCEDURE_ENUMERATE_GUIDS    6u
#define EXTG_PROCEDURE_ENUMERATE_MAPS     13u

typedef LONG (WINAPI *PFN_RpcStringBindingComposeW)(const WCHAR *objectUuid, const WCHAR *protseq,
                                                     const WCHAR *networkAddress, const WCHAR *endpoint,
                                                     const WCHAR *options, WCHAR **stringBinding);
typedef LONG (WINAPI *PFN_RpcBindingFromStringBindingW)(const WCHAR *stringBinding, PVOID *binding);
typedef LONG (WINAPI *PFN_RpcStringFreeW)(WCHAR **string);
typedef LONG (WINAPI *PFN_RpcBindingFree)(PVOID *binding);
typedef LONG (WINAPI *PFN_I_RpcMessage)(EXTG_RPC_MESSAGE *message);

typedef struct EXTG_RPC_ROUTINES {
    PFN_RpcStringBindingComposeW     StringBindingCompose;
    PFN_RpcBindingFromStringBindingW BindingFromStringBinding;
    PFN_RpcStringFreeW               StringFree;
    PFN_RpcBindingFree               BindingFree;
    PFN_I_RpcMessage                 GetBuffer;
    PFN_I_RpcMessage                 SendReceive;
    PFN_I_RpcMessage                 FreeBuffer;
} EXTG_RPC_ROUTINES;

static EXTG_RPC_ROUTINES g_rpc;
static LONG volatile     g_rpcResolved;            /* 0 not yet, 1 resolved, -1 unavailable */

/* rpcrt4.dll is already in every process that has advapi32 (advapi32 imports
   it); LoadLibraryW only takes a reference. Resolved once per process. */
static BOOL ResolveRpcRoutines(void)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l', 0 };
    EXTG_RPC_ROUTINES found;
    HMODULE rpcrt4;
    if (g_rpcResolved != 0) return g_rpcResolved > 0;
    rpcrt4 = LoadLibraryW(kRpcrt4);
    if (rpcrt4 == NULL) { InterlockedCompareExchange(&g_rpcResolved, -1, 0); return FALSE; }
    found.StringBindingCompose     = (PFN_RpcStringBindingComposeW)GetProcAddress(rpcrt4, "RpcStringBindingComposeW");
    found.BindingFromStringBinding = (PFN_RpcBindingFromStringBindingW)GetProcAddress(rpcrt4, "RpcBindingFromStringBindingW");
    found.StringFree               = (PFN_RpcStringFreeW)GetProcAddress(rpcrt4, "RpcStringFreeW");
    found.BindingFree              = (PFN_RpcBindingFree)GetProcAddress(rpcrt4, "RpcBindingFree");
    found.GetBuffer                = (PFN_I_RpcMessage)GetProcAddress(rpcrt4, "I_RpcGetBuffer");
    found.SendReceive              = (PFN_I_RpcMessage)GetProcAddress(rpcrt4, "I_RpcSendReceive");
    found.FreeBuffer               = (PFN_I_RpcMessage)GetProcAddress(rpcrt4, "I_RpcFreeBuffer");
    if (!found.StringBindingCompose || !found.BindingFromStringBinding || !found.StringFree || !found.BindingFree ||
        !found.GetBuffer || !found.SendReceive || !found.FreeBuffer) {
        InterlockedCompareExchange(&g_rpcResolved, -1, 0);
        return FALSE;
    }
    g_rpc = found;                         /* the same values whichever thread wins */
    InterlockedCompareExchange(&g_rpcResolved, 1, 0);
    return TRUE;
}

/*---------------------------------------------------------------------------
  NDR helpers: little-endian ULONGs at 4-byte aligned positions of a buffer
  (every item of these three procedures is 4-byte aligned).
---------------------------------------------------------------------------*/
static void PutUlong(BYTE *buffer, ULONG *position, ULONG value)
{
    buffer[*position + 0] = (BYTE)value;
    buffer[*position + 1] = (BYTE)(value >> 8);
    buffer[*position + 2] = (BYTE)(value >> 16);
    buffer[*position + 3] = (BYTE)(value >> 24);
    *position += 4;
}

static BOOL GetUlong(const BYTE *buffer, ULONG length, ULONG *position, ULONG *value)
{
    if (*position > length || length - *position < 4) return FALSE;
    *value = (ULONG)buffer[*position] | ((ULONG)buffer[*position + 1] << 8) |
             ((ULONG)buffer[*position + 2] << 16) | ((ULONG)buffer[*position + 3] << 24);
    *position += 4;
    return TRUE;
}

static void CopyBytes(BYTE *target, const BYTE *source, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++) target[index] = source[index];
}

static BOOL ContextIsNull(const BYTE context[EXTG_CONTEXT_HANDLE_BYTES])
{
    ULONG index;
    for (index = 0; index < EXTG_CONTEXT_HANDLE_BYTES; index++) if (context[index] != 0) return FALSE;
    return TRUE;
}

/* One call of the WMI service: the request (built by the caller) goes out, the
   response comes back in message->Buffer (released by FinishCall). */
static LONG StartCall(EXTG_RPC_MESSAGE *message, PVOID binding, ULONG procedure, ULONG requestBytes)
{
    BYTE *raw = (BYTE *)message;
    ULONG index;
    for (index = 0; index < sizeof(*message); index++) raw[index] = 0;
    message->Handle = binding;
    message->RpcInterfaceInformation = (PVOID)&kWmiServiceInterface;
    message->ProcNum = procedure | EXTG_RPC_FLAGS_VALID_BIT;
    message->RpcFlags = 0;
    message->BufferLength = requestBytes;
    return g_rpc.GetBuffer(message);
}

static LONG SendAndCheckRepresentation(EXTG_RPC_MESSAGE *message)
{
    LONG status = g_rpc.SendReceive(message);
    if (status != 0) return status;
    if ((message->DataRepresentation & 0xFFu) != EXTG_NDR_LITTLE_ENDIAN_ASCII) {
        g_rpc.FreeBuffer(message);
        return EXTG_RPC_X_BAD_STUB_DATA;
    }
    return 0;
}

/*---------------------------------------------------------------------------
  A session with the WMI service: the binding and the context handle.
---------------------------------------------------------------------------*/
typedef struct EXTG_WMI_SESSION {
    PVOID Binding;
    BYTE  Context[EXTG_CONTEXT_HANDLE_BYTES];
} EXTG_WMI_SESSION;

/* "\pipe\WMIEP_<process id in hex>": the callback endpoint name Windows 2000's
   advapi32 gives the service for this process. */
static void FormatCallbackEndpoint(WCHAR endpoint[32])
{
    static const WCHAR kPrefix[] = { '\\','p','i','p','e','\\','W','M','I','E','P','_', 0 };
    static const char kHexDigits[] = "0123456789abcdef";
    ULONG processId = GetCurrentProcessId(), position = 0, index;
    WCHAR digits[8];
    int digitCount = 0;
    for (index = 0; kPrefix[index] != 0; index++) endpoint[position++] = kPrefix[index];
    do { digits[digitCount++] = (WCHAR)kHexDigits[processId & 0xF]; processId >>= 4; } while (processId != 0);
    while (digitCount > 0) endpoint[position++] = digits[--digitCount];
    endpoint[position] = 0;
}

static LONG OpenWmiSession(EXTG_WMI_SESSION *session)
{
    static const WCHAR kNamedPipes[] = { 'n','c','a','c','n','_','n','p', 0 };
    static const WCHAR kServiceEndpoint[] = { '\\','p','i','p','e','\\','n','t','s','v','c','s', 0 };
    WCHAR *serviceBinding = NULL, *callbackBinding = NULL;
    WCHAR callbackEndpoint[32];
    EXTG_RPC_MESSAGE message;
    ULONG characters = 0, position = 0, index, returned;
    LONG status;

    session->Binding = NULL;
    for (index = 0; index < EXTG_CONTEXT_HANDLE_BYTES; index++) session->Context[index] = 0;

    status = g_rpc.StringBindingCompose(NULL, kNamedPipes, NULL, kServiceEndpoint, NULL, &serviceBinding);
    if (status != 0) return status;
    status = g_rpc.BindingFromStringBinding(serviceBinding, &session->Binding);
    g_rpc.StringFree(&serviceBinding);
    if (status != 0) { session->Binding = NULL; return status; }

    FormatCallbackEndpoint(callbackEndpoint);
    status = g_rpc.StringBindingCompose(NULL, kNamedPipes, NULL, callbackEndpoint, NULL, &callbackBinding);
    if (status != 0) goto failed;
    while (callbackBinding[characters] != 0) characters++;
    characters++;                                             /* the terminating NUL */

    /* procedure 0: the callback binding as a conformant varying wide string */
    status = StartCall(&message, session->Binding, EXTG_PROCEDURE_OPEN_SESSION, 12 + characters * 2);
    if (status != 0) { g_rpc.StringFree(&callbackBinding); goto failed; }
    PutUlong((BYTE *)message.Buffer, &position, characters);  /* maximum count */
    PutUlong((BYTE *)message.Buffer, &position, 0);           /* offset        */
    PutUlong((BYTE *)message.Buffer, &position, characters);  /* actual count  */
    for (index = 0; index < characters; index++) {
        ((BYTE *)message.Buffer)[position++] = (BYTE)callbackBinding[index];
        ((BYTE *)message.Buffer)[position++] = (BYTE)(callbackBinding[index] >> 8);
    }
    g_rpc.StringFree(&callbackBinding);
    status = SendAndCheckRepresentation(&message);
    if (status != 0) goto failed;
    /* response: the context handle, then the procedure's answer */
    position = EXTG_CONTEXT_HANDLE_BYTES;
    if (message.BufferLength < EXTG_CONTEXT_HANDLE_BYTES ||
        !GetUlong((const BYTE *)message.Buffer, message.BufferLength, &position, &returned)) {
        g_rpc.FreeBuffer(&message);
        status = EXTG_RPC_X_BAD_STUB_DATA;
        goto failed;
    }
    CopyBytes(session->Context, (const BYTE *)message.Buffer, EXTG_CONTEXT_HANDLE_BYTES);
    g_rpc.FreeBuffer(&message);
    if (returned != 0) { status = (LONG)returned; goto failed; }
    if (ContextIsNull(session->Context)) { status = EXTG_RPC_X_BAD_STUB_DATA; goto failed; }
    return 0;

failed:
    if (session->Binding != NULL) g_rpc.BindingFree(&session->Binding);
    session->Binding = NULL;
    return status;
}

/* procedure 1, then the binding: the service frees the session at once rather
   than when the connection's context handles are run down. */
static void CloseWmiSession(EXTG_WMI_SESSION *session)
{
    EXTG_RPC_MESSAGE message;
    ULONG position = 0;
    if (session->Binding == NULL) return;
    if (!ContextIsNull(session->Context) &&
        StartCall(&message, session->Binding, EXTG_PROCEDURE_CLOSE_SESSION, EXTG_CONTEXT_HANDLE_BYTES) == 0) {
        CopyBytes((BYTE *)message.Buffer + position, session->Context, EXTG_CONTEXT_HANDLE_BYTES);
        if (SendAndCheckRepresentation(&message) == 0) g_rpc.FreeBuffer(&message);
    }
    g_rpc.BindingFree(&session->Binding);
    session->Binding = NULL;
}

/*---------------------------------------------------------------------------
  The registered GUIDs with their properties: Windows XP's WMIGUIDLISTINFO,
  built from procedure 6's two arrays.
---------------------------------------------------------------------------*/
typedef struct EXTG_GUID_LIST {
    ULONG                      TotalGuidCount;
    ULONG                      ReturnedGuidCount;
    EXTG_TRACE_GUID_PROPERTIES Records[1];
} EXTG_GUID_LIST;

static EXTG_GUID_LIST *AllocateGuidList(ULONG capacity)
{
    SIZE_T bytes = sizeof(EXTG_GUID_LIST) + (SIZE_T)(capacity ? capacity - 1 : 0) * sizeof(EXTG_TRACE_GUID_PROPERTIES);
    return (EXTG_GUID_LIST *)HeapAlloc(GetProcessHeap(), 0, bytes);
}

/* One call of procedure 6 with room for `capacity` GUIDs and records. */
static LONG QueryRegisteredGuids(EXTG_WMI_SESSION *session, ULONG capacity, EXTG_GUID_LIST *list)
{
    EXTG_RPC_MESSAGE message;
    const BYTE *reply;
    ULONG position = 0, length, total, returnedGuids, returnedInfos, maximum, offset, actual, answer, index;
    LONG status;

    status = StartCall(&message, session->Binding, EXTG_PROCEDURE_ENUMERATE_GUIDS, EXTG_CONTEXT_HANDLE_BYTES + 8);
    if (status != 0) return status;
    CopyBytes((BYTE *)message.Buffer, session->Context, EXTG_CONTEXT_HANDLE_BYTES);
    position = EXTG_CONTEXT_HANDLE_BYTES;
    PutUlong((BYTE *)message.Buffer, &position, capacity);   /* MaxGuidCount */
    PutUlong((BYTE *)message.Buffer, &position, capacity);   /* MaxInfoCount */
    status = SendAndCheckRepresentation(&message);
    if (status != 0) return status;

    reply = (const BYTE *)message.Buffer;
    length = message.BufferLength;
    position = 0;
    status = EXTG_RPC_X_BAD_STUB_DATA;
    if (!GetUlong(reply, length, &position, &total) || !GetUlong(reply, length, &position, &returnedGuids) ||
        !GetUlong(reply, length, &position, &returnedInfos))
        goto done;
    /* GuidList: conformant varying array of GUIDs */
    if (!GetUlong(reply, length, &position, &maximum) || !GetUlong(reply, length, &position, &offset) ||
        !GetUlong(reply, length, &position, &actual) || offset != 0 || actual != returnedGuids ||
        actual > maximum || actual > capacity || length - position < actual * EXTG_WIRE_GUID_BYTES)
        goto done;
    for (index = 0; index < actual; index++) {
        CopyBytes((BYTE *)&list->Records[index].Guid, reply + position, EXTG_WIRE_GUID_BYTES);
        position += EXTG_WIRE_GUID_BYTES;
    }
    /* InfoList: conformant varying array of the 20-byte records */
    if (!GetUlong(reply, length, &position, &maximum) || !GetUlong(reply, length, &position, &offset) ||
        !GetUlong(reply, length, &position, &actual) || offset != 0 || actual != returnedInfos ||
        actual > maximum || actual > returnedGuids || length - position < actual * EXTG_WIRE_INFO_BYTES)
        goto done;
    for (index = 0; index < actual; index++) {
        EXTG_TRACE_GUID_PROPERTIES *record = &list->Records[index];
        ULONG field = position;
        GetUlong(reply, length, &field, &record->GuidType);
        GetUlong(reply, length, &field, &record->LoggerId);
        GetUlong(reply, length, &field, &record->EnableLevel);
        GetUlong(reply, length, &field, &record->EnableFlags);
        record->IsEnable = reply[field] != 0;
        /* Windows XP's kernel reports the logger id 0xFFFF as 0xFFFF. */
        if (record->LoggerId == 0xFFFFFFFFu) record->LoggerId = 0xFFFFu;
        position += EXTG_WIRE_INFO_BYTES;
    }
    for (; index < returnedGuids; index++) {           /* a GUID the service sent no record for */
        list->Records[index].GuidType = 2;             /* WMI_GUIDTYPE_DATA, the kernel's default */
        list->Records[index].LoggerId = 0;
        list->Records[index].EnableLevel = 0;
        list->Records[index].EnableFlags = 0;
        list->Records[index].IsEnable = FALSE;
    }
    if (!GetUlong(reply, length, &position, &answer)) goto done;
    list->TotalGuidCount = total;
    list->ReturnedGuidCount = returnedGuids;
    /* ERROR_MORE_DATA only tells that the room was short: the counts say it too. */
    status = (answer == EXTG_ERROR_MORE_DATA) ? 0 : (LONG)answer;

done:
    g_rpc.FreeBuffer(&message);
    return status;
}

/* One call of procedure 13 with room for `capacity` maps. */
static LONG QueryGuidMaps(EXTG_WMI_SESSION *session, ULONG capacity, EXTR_SERVICE_GUID_MAP *maps, ULONG *total,
                          ULONG *returned)
{
    EXTG_RPC_MESSAGE message;
    const BYTE *reply;
    ULONG position = EXTG_CONTEXT_HANDLE_BYTES, length, maximum, offset, actual, answer;
    LONG status = StartCall(&message, session->Binding, EXTG_PROCEDURE_ENUMERATE_MAPS, EXTG_CONTEXT_HANDLE_BYTES + 4);
    if (status != 0) return status;
    CopyBytes((BYTE *)message.Buffer, session->Context, EXTG_CONTEXT_HANDLE_BYTES);
    PutUlong((BYTE *)message.Buffer, &position, capacity);
    status = SendAndCheckRepresentation(&message);
    if (status != 0) return status;

    reply = (const BYTE *)message.Buffer;
    length = message.BufferLength;
    position = 0;
    status = EXTG_RPC_X_BAD_STUB_DATA;
    if (!GetUlong(reply, length, &position, total) || !GetUlong(reply, length, &position, returned) ||
        !GetUlong(reply, length, &position, &maximum) || !GetUlong(reply, length, &position, &offset) ||
        !GetUlong(reply, length, &position, &actual) || offset != 0 || actual != *returned || actual > maximum ||
        actual > capacity)
        goto done;
    position = (position + 7) & ~7u;                   /* the maps begin with 64-bit handles */
    if (position > length || length - position < actual * EXTG_WIRE_MAP_BYTES) goto done;
    CopyBytes((BYTE *)maps, reply + position, actual * EXTG_WIRE_MAP_BYTES);
    position += actual * EXTG_WIRE_MAP_BYTES;
    if (!GetUlong(reply, length, &position, &answer)) goto done;
    status = (answer == EXTG_ERROR_MORE_DATA) ? 0 : (LONG)answer;

done:
    g_rpc.FreeBuffer(&message);
    return status;
}

ULONG ExtrQueryServiceGuidMaps(EXTR_SERVICE_GUID_MAP **entries, ULONG *count)
{
    EXTG_WMI_SESSION session;
    ULONG capacity = EXTG_FIRST_CAPACITY, total = 0, returned = 0;
    LONG status;
    *entries = NULL;
    *count = 0;
    if (!ResolveRpcRoutines()) return EXTG_RPC_S_CALL_FAILED;
    status = OpenWmiSession(&session);
    if (status != 0) return (ULONG)status;
    for (;;) {
        EXTR_SERVICE_GUID_MAP *maps = (EXTR_SERVICE_GUID_MAP *)HeapAlloc(GetProcessHeap(), 0, capacity * sizeof(*maps));
        if (maps == NULL) { status = EXTG_ERROR_NOT_ENOUGH_MEMORY; break; }
        status = QueryGuidMaps(&session, capacity, maps, &total, &returned);
        if (status == 0 && total <= returned) { *entries = maps; *count = returned; break; }
        HeapFree(GetProcessHeap(), 0, maps);
        if (status != 0) break;
        capacity = total;                              /* the machine registered more meanwhile */
    }
    CloseWmiSession(&session);
    return (ULONG)status;
}

/* Windows XP's WmipEnumRegGuids over the WMI service: room for 100 records,
   then, when the service counts more, room for all of them. */
static ULONG EnumerateRegisteredGuids(EXTG_GUID_LIST **result)
{
    EXTG_WMI_SESSION session;
    EXTG_GUID_LIST *list;
    ULONG capacity = EXTG_FIRST_CAPACITY;
    LONG status;

    *result = NULL;
    if (!ResolveRpcRoutines()) return EXTG_RPC_S_CALL_FAILED;
    status = OpenWmiSession(&session);
    if (status != 0) return (ULONG)status;
    for (;;) {
        list = AllocateGuidList(capacity);
        if (list == NULL) { status = EXTG_ERROR_NOT_ENOUGH_MEMORY; break; }
        status = QueryRegisteredGuids(&session, capacity, list);
        if (status != 0) { HeapFree(GetProcessHeap(), 0, list); break; }
        if (list->TotalGuidCount <= list->ReturnedGuidCount) { *result = list; break; }
        capacity = list->TotalGuidCount;               /* the machine registered more meanwhile */
        HeapFree(GetProcessHeap(), 0, list);
    }
    CloseWmiSession(&session);
    return (ULONG)status;
}

/*---------------------------------------------------------------------------
  The two guarded parts (Windows XP's __try blocks), run through
  ExCoreGuardedCall: a fault while reading the caller's arrays ends the call
  with the exception's code turned into a Win32 error, as XP's handlers do.
---------------------------------------------------------------------------*/
typedef ULONG (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS status);

typedef struct EXTG_CHECK_REQUEST {
    EXTG_TRACE_GUID_PROPERTIES **Targets;
    ULONG                        TargetCount;
    ULONG                        Status;
} EXTG_CHECK_REQUEST;

typedef struct EXTG_COPY_REQUEST {
    EXTG_TRACE_GUID_PROPERTIES **Targets;
    ULONG                        TargetCount;
    const EXTG_GUID_LIST        *List;
    ULONG                       *GuidCount;
    ULONG                        Status;
} EXTG_COPY_REQUEST;

/* XP: the array and its first PropertyArrayCount pointers must be there. */
static void __cdecl CheckTargets(void *argument)
{
    EXTG_CHECK_REQUEST *request = (EXTG_CHECK_REQUEST *)argument;
    ULONG index;
    request->Status = EXTG_ERROR_SUCCESS;
    if (request->Targets == NULL || request->Targets[0] == NULL) { request->Status = EXTG_ERROR_INVALID_PARAMETER; return; }
    for (index = 0; index < request->TargetCount; index++)
        if (request->Targets[index] == NULL) { request->Status = EXTG_ERROR_INVALID_PARAMETER; return; }
}

/* XP: every trace control record into the caller's next one while there is
   room; ERROR_MORE_DATA when there is not; the count found in *GuidCount. */
static void __cdecl CopyTraceControlRecords(void *argument)
{
    EXTG_COPY_REQUEST *request = (EXTG_COPY_REQUEST *)argument;
    ULONG index, found = 0;
    request->Status = EXTG_ERROR_SUCCESS;
    for (index = 0; index < request->List->ReturnedGuidCount; index++) {
        const EXTG_TRACE_GUID_PROPERTIES *record = &request->List->Records[index];
        if (record->GuidType != WMI_GUIDTYPE_TRACECONTROL) continue;
        if (found >= request->TargetCount) request->Status = EXTG_ERROR_MORE_DATA;
        else *request->Targets[found] = *record;
        found++;
    }
    *request->GuidCount = found;
}

static ULONG ExceptionToWin32Error(ULONG exceptionCode)
{
    PFN_RtlNtStatusToDosError toDosError = (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    if (exceptionCode == 0) return EXTG_ERROR_SUCCESS;
    return toDosError != NULL ? toDosError((NTSTATUS)exceptionCode) : EXTG_ERROR_NOACCESS;
}

/*===========================================================================
  EnumerateTraceGuids -- Windows XP's (77E2AE59), over Windows 2000's WMI
  service for the registered GUIDs.
===========================================================================*/
ULONG WINAPI ExAdvapiEnumerateTraceGuids(EXTG_TRACE_GUID_PROPERTIES **GuidPropertiesArray, ULONG PropertyArrayCount,
                                         ULONG *GuidCount)
{
    EXTG_CHECK_REQUEST check;
    EXTG_COPY_REQUEST copy;
    EXTG_GUID_LIST *list;
    ULONG status, exceptionCode;

    /* the caller's array of record pointers, checked as XP checks it */
    check.Targets = GuidPropertiesArray;
    check.TargetCount = PropertyArrayCount;
    exceptionCode = ExCoreGuardedCall(CheckTargets, &check);
    if (exceptionCode != 0) { status = ExceptionToWin32Error(exceptionCode); SetLastError(status); return status; }
    if (check.Status != EXTG_ERROR_SUCCESS) { SetLastError(check.Status); return check.Status; }

    status = EnumerateRegisteredGuids(&list);
    if (status != EXTG_ERROR_SUCCESS) { SetLastError(status); return status; }

    copy.Targets = GuidPropertiesArray;
    copy.TargetCount = PropertyArrayCount;
    copy.List = list;
    copy.GuidCount = GuidCount;
    exceptionCode = ExCoreGuardedCall(CopyTraceControlRecords, &copy);
    status = exceptionCode != 0 ? ExceptionToWin32Error(exceptionCode) : copy.Status;
    HeapFree(GetProcessHeap(), 0, list);
    SetLastError(status);
    return status;
}
