/*============================================================================
 * exadvapi_tracemessage.c -- Windows XP's TraceMessage and TraceMessageVa for
 *                            Windows 2000: one message of WPP software tracing
 *                            into the buffers of a trace session.
 *
 * WHAT WINDOWS XP DOES (advapi32 5.1.2600.5755, WmipTraceMessage 77E2B0D5)
 * ------------------------------------------------------------------------
 *   ULONG TraceMessage(TRACEHANDLE LoggerHandle, ULONG MessageFlags,
 *                      LPGUID MessageGuid, USHORT MessageNumber, ...)
 *   ULONG TraceMessageVa(..., va_list MessageArgList)
 * The arguments of the message are pairs of an address and a length, a NULL
 * address ends them. A program built with WPP calls it for every trace line of
 * a provider that a session has enabled, with the handle the provider's
 * control callback got.
 *   - The arguments are gathered behind a header (MESSAGE_TRACE_USER) with the
 *     handle, the flags, the number and the GUID -- or the component number
 *     when the flags say TRACE_MESSAGE_COMPONENTID.
 *   - A handle without a logger id, or the kernel logger's, is
 *     ERROR_INVALID_HANDLE; more than 8 KB in all ERROR_BUFFER_OVERFLOW; no
 *     memory ERROR_NOT_ENOUGH_MEMORY.
 *   - NtTraceEvent writes the event. Its status comes back as a Win32 error
 *     and becomes the thread's last error as well.
 *   - A handle of a private session (EVENT_TRACE_PRIVATE_LOGGER_MODE: the
 *     buffers are in the program's own process) goes to advapi32's own
 *     buffers instead.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same, over ExNtdll's NtTraceEvent (modules/exntdll/exntdll_trace.c),
 * which reaches Windows 2000's trace sessions through ExNtos.sys.
 *
 * A private session's buffers are Windows 2000's advapi32's, which takes
 * classic events only (TraceEvent). For Windows 2000 Microsoft's own WPP
 * templates (the DDK's um-w2k.tpl) write a message as a classic event, and the
 * tools that read trace files know it: the message's GUID in the header's GUID,
 * 0xFF as the type, the message's number as the first two bytes of the data
 * and the arguments behind it. So does this file for a private session.
 *============================================================================*/
#include "excore.h"
#include "extrace.h"

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
/* Windows XP's system service; the augmented ntdll's name leads to ExNtdll. */
typedef NTSTATUS (WINAPI *PFN_NtTraceEvent)(HANDLE traceHandle, ULONG flags, ULONG fieldSize, PVOID fields);

#define TM_ERROR_SUCCESS                0UL
#define TM_ERROR_INVALID_HANDLE         6UL
#define TM_ERROR_NOT_ENOUGH_MEMORY      8UL
#define TM_ERROR_BUFFER_OVERFLOW        111UL
#define TM_ERROR_CALL_NOT_IMPLEMENTED   120UL

/* A TRACEHANDLE: TRACE_ENABLE_CONTEXT -- the logger's id, the level, a byte of
   the tracing's own whose bit 0 marks a private session, the flags. */
#define HANDLE_LOGGER_ID(handle)        ((USHORT)(handle))
#define HANDLE_PRIVATE_SESSION          0x01000000UL
#define KERNEL_LOGGER_ID                0xFFFFu
#define MESSAGE_EVENT_MARKER            0x90000000UL    /* TRACE_HEADER_FLAG | TRACE_MESSAGE */
#define MESSAGE_ROOM                    (EXTRACE_MESSAGE_SMALLEST_BYTES)

/* EVENT_TRACE_HEADER, and one MOF_FIELD behind it, for a private session. */
typedef struct _TM_EVENT_TRACE_HEADER {
    USHORT    Size;
    USHORT    FieldTypeFlags;
    UCHAR     Type;
    UCHAR     Level;
    USHORT    Version;
    ULONG     ThreadId, ProcessId;
    ULONGLONG TimeStamp;
    ULONG     Guid[4];
    ULONG     ClientContext;
    ULONG     Flags;
} TM_EVENT_TRACE_HEADER;
#define WNODE_FLAG_TRACED_GUID          0x00020000UL
#define EVENT_TYPE_WPP_MESSAGE          0xFFu           /* um-w2k.tpl's type of a message     */
__declspec(dllimport) ULONG WINAPI TraceEvent(ULONGLONG sessionHandle, TM_EVENT_TRACE_HEADER *eventTrace);

typedef __builtin_va_list TM_ARGUMENT_LIST;
#define TM_HEAP_ZERO_MEMORY             0x00000008UL

/* One call's arguments, for the part that runs under an exception handler. */
typedef struct _TM_MESSAGE_CALL {
    ULONGLONG        LoggerHandle;
    ULONG            MessageFlags;
    const ULONG     *MessageGuid;
    USHORT           MessageNumber;
    TM_ARGUMENT_LIST Arguments;
    void            *Event;             /* the event's memory while it is being filled       */
    ULONG            Error;
} TM_MESSAGE_CALL;

static ULONG ArgumentBytes(TM_ARGUMENT_LIST arguments)
{
    ULONG bytes = 0;
    while (__builtin_va_arg(arguments, const void *) != NULL) bytes += (ULONG)__builtin_va_arg(arguments, SIZE_T);
    return bytes;
}

static void GatherArguments(BYTE *destination, ULONG room, TM_ARGUMENT_LIST arguments)
{
    const BYTE *argument;
    while ((argument = __builtin_va_arg(arguments, const BYTE *)) != NULL) {
        SIZE_T length = __builtin_va_arg(arguments, SIZE_T);
        if (length > room) return;                      /* the list changed since it was added up */
        room -= (ULONG)length;
        while (length-- != 0) *destination++ = *argument++;
    }
}

/* The GUID, or the component's number in its place, as the flags say. */
static void CopyMessageName(ULONG *destination, const TM_MESSAGE_CALL *call)
{
    ULONG index;
    if (call->MessageFlags & EXTRACE_MESSAGE_COMPONENTID) destination[0] = call->MessageGuid[0];
    else if (call->MessageFlags & EXTRACE_MESSAGE_GUID)
        for (index = 0; index < 4; index++) destination[index] = call->MessageGuid[index];
}

/* The message as the classic event of a private session. */
static ULONG TraceIntoPrivateSession(TM_MESSAGE_CALL *call, ULONG dataBytes)
{
    ULONG eventBytes = sizeof(TM_EVENT_TRACE_HEADER) + sizeof(USHORT) + dataBytes;
    TM_EVENT_TRACE_HEADER *event;
    if (eventBytes > EXTRACE_MESSAGE_MAXIMUM_SIZE) return TM_ERROR_BUFFER_OVERFLOW;
    event = (TM_EVENT_TRACE_HEADER *)HeapAlloc(GetProcessHeap(), TM_HEAP_ZERO_MEMORY, eventBytes);
    if (event == NULL) return TM_ERROR_NOT_ENOUGH_MEMORY;
    call->Event = event;
    event->Size = (USHORT)eventBytes;
    event->Type = EVENT_TYPE_WPP_MESSAGE;
    event->Flags = WNODE_FLAG_TRACED_GUID;
    CopyMessageName(event->Guid, call);
    *(USHORT *)(event + 1) = call->MessageNumber;
    GatherArguments((BYTE *)(event + 1) + sizeof(USHORT), dataBytes, call->Arguments);
    return TraceEvent(call->LoggerHandle, event);
}

/* The message into the buffers the kernel keeps for its session. */
static ULONG TraceIntoSession(TM_MESSAGE_CALL *call, ULONG dataBytes)
{
    static PFN_NtTraceEvent traceEvent;                 /* found once; the same whichever thread does */
    ULONG fieldBytes = MESSAGE_ROOM + dataBytes;
    EXTRACE_MESSAGE *message;
    NTSTATUS status;
    if (fieldBytes > EXTRACE_MESSAGE_MAXIMUM_SIZE) return TM_ERROR_BUFFER_OVERFLOW;
    if (traceEvent == NULL) traceEvent = (PFN_NtTraceEvent)ExCoreGetNtRoutine("NtTraceEvent");
    if (traceEvent == NULL) return TM_ERROR_CALL_NOT_IMPLEMENTED;
    message = (EXTRACE_MESSAGE *)HeapAlloc(GetProcessHeap(), TM_HEAP_ZERO_MEMORY, fieldBytes);
    if (message == NULL) return TM_ERROR_NOT_ENOUGH_MEMORY;
    call->Event = message;
    message->Marker = MESSAGE_EVENT_MARKER;
    message->MessageNumber = call->MessageNumber;
    message->MessageFlags = call->MessageFlags;
    message->LoggerHandle[0] = (ULONG)call->LoggerHandle;
    message->LoggerHandle[1] = (ULONG)(call->LoggerHandle >> 32);
    CopyMessageName(message->MessageGuid, call);
    message->DataSize = dataBytes;
    GatherArguments((BYTE *)(message + 1), dataBytes, call->Arguments);
    status = traceEvent((HANDLE)(ULONG_PTR)(ULONG)call->LoggerHandle, EXTRACE_NT_FLAG_MESSAGE, fieldBytes, message);
    return status == 0 ? TM_ERROR_SUCCESS : ExCoreSetLastErrorFromNtStatus(status);
}

/* What reads the caller's memory, run through ExCoreGuardedCall. */
static void __cdecl TraceMessageCall(void *argument)
{
    TM_MESSAGE_CALL *call = (TM_MESSAGE_CALL *)argument;
    TM_ARGUMENT_LIST argumentsToAddUp;
    ULONG dataBytes;

    if (((ULONG)call->LoggerHandle & HANDLE_PRIVATE_SESSION) == 0 &&
        (HANDLE_LOGGER_ID(call->LoggerHandle) == 0 || HANDLE_LOGGER_ID(call->LoggerHandle) == KERNEL_LOGGER_ID)) {
        call->Error = TM_ERROR_INVALID_HANDLE;
        return;
    }
    __builtin_va_copy(argumentsToAddUp, call->Arguments);
    dataBytes = ArgumentBytes(argumentsToAddUp);
    __builtin_va_end(argumentsToAddUp);
    if (dataBytes > EXTRACE_MESSAGE_MAXIMUM_SIZE) call->Error = TM_ERROR_BUFFER_OVERFLOW;
    else if ((ULONG)call->LoggerHandle & HANDLE_PRIVATE_SESSION) call->Error = TraceIntoPrivateSession(call, dataBytes);
    else call->Error = TraceIntoSession(call, dataBytes);
}

/* A fault while the caller's memory is read is the call's error, as Windows
   XP's advapi32 turns it into one. */
static ULONG TraceOneMessage(ULONGLONG loggerHandle, ULONG messageFlags, const void *messageGuid, USHORT messageNumber,
                             TM_ARGUMENT_LIST arguments)
{
    TM_MESSAGE_CALL call;
    ULONG exceptionCode;
    call.LoggerHandle = loggerHandle;
    call.MessageFlags = messageFlags;
    call.MessageGuid = (const ULONG *)messageGuid;
    call.MessageNumber = messageNumber;
    __builtin_va_copy(call.Arguments, arguments);
    call.Event = NULL;
    call.Error = TM_ERROR_SUCCESS;
    exceptionCode = ExCoreGuardedCall(TraceMessageCall, &call);
    if (exceptionCode != 0) call.Error = ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    if (call.Event != NULL) HeapFree(GetProcessHeap(), 0, call.Event);
    __builtin_va_end(call.Arguments);
    if (call.Error != TM_ERROR_SUCCESS) SetLastError(call.Error);
    return call.Error;
}

ULONG WINAPI ExAdvapiTraceMessageVa(ULONGLONG LoggerHandle, ULONG MessageFlags, const void *MessageGuid,
                                    ULONG MessageNumber, TM_ARGUMENT_LIST MessageArgList)
{
    return TraceOneMessage(LoggerHandle, MessageFlags, MessageGuid, (USHORT)MessageNumber, MessageArgList);
}

/* Variadic, so __cdecl: the caller takes the arguments off the stack. */
ULONG __cdecl ExAdvapiTraceMessage(ULONGLONG LoggerHandle, ULONG MessageFlags, const void *MessageGuid,
                                   ULONG MessageNumber, ...)
{
    TM_ARGUMENT_LIST arguments;
    ULONG error;
    __builtin_va_start(arguments, MessageNumber);
    error = TraceOneMessage(LoggerHandle, MessageFlags, MessageGuid, (USHORT)MessageNumber, arguments);
    __builtin_va_end(arguments);
    return error;
}
