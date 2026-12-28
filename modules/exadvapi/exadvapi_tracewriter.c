/*============================================================================
 * exadvapi_tracewriter.c -- Windows XP's TraceEvent and TraceEventInstance for
 *                           Windows 2000: one classic event into the buffers
 *                           of a trace session. (Messages of WPP software
 *                           tracing: exadvapi_tracemessage.c.)
 *
 * WHAT WINDOWS XP CHANGED (advapi32 5.1.2600.5755, TraceEvent 77E2A8D9)
 * --------------------------------------------------------------------
 *   ULONG TraceEvent(TRACEHANDLE SessionHandle, PEVENT_TRACE_HEADER EventTrace)
 *   ULONG TraceEventInstance(TRACEHANDLE SessionHandle,
 *                            PEVENT_INSTANCE_HEADER EventTrace,
 *                            PEVENT_INSTANCE_INFO pInstInfo,
 *                            PEVENT_INSTANCE_INFO pParentInstInfo)
 * Both systems turn the caller's header into the form the kernel wants -- the
 * size and the header's type in its first four bytes, the session's handle
 * where the thread will stand --, hand it over and put it back as it was.
 * Windows XP hands it to the system service NtTraceEvent, whose kernel writes
 * the process into the header beside the thread: a reader's Header.ProcessId.
 * Windows 2000's takes the two for one 64-bit thread id; and it replaces the
 * time of an event that brings its own (WNODE_FLAG_USE_TIMESTAMP). Windows XP's
 * TraceEvent also sets WNODE_FLAG_TRACED_GUID itself; Windows 2000's answers
 * ERROR_INVALID_FLAG_NUMBER when the caller forgot it.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same, over ExNtdll's NtTraceEvent (modules/exntdll/exntdll_trace.c). The
 * augmented advapi32 sends both names here (tools/augment_sysrepl_office.py,
 * ADVAPI32_TRACE_REDIRECTS). What stays with Windows 2000's own routines:
 *   - a private session (EVENT_TRACE_PRIVATE_LOGGER_MODE), whose buffers are
 *     its advapi32's;
 *   - a WNODE to be logged as it is (WNODE_FLAG_LOG_WNODE without a traced
 *     GUID), which Windows XP's TraceEvent no longer knows.
 *============================================================================*/
#include "excore.h"
#include "extrace.h"
#include "exadvapi_tracereader.h"

__declspec(dllimport) VOID WINAPI SetLastError(DWORD error);

/* Windows XP's system service; the augmented ntdll's name leads to ExNtdll. */
typedef NTSTATUS (WINAPI *PFN_NtTraceEvent)(HANDLE traceHandle, ULONG flags, ULONG fieldSize, PVOID fields);

#define TW_ERROR_SUCCESS                0UL
#define TW_ERROR_INVALID_HANDLE         6UL
#define TW_ERROR_INVALID_PARAMETER      87UL
#define TW_ERROR_CALL_NOT_IMPLEMENTED   120UL

#define TW_HANDLE_PRIVATE_SESSION       0x01000000UL    /* the TRACEHANDLE of a private session */
#define TW_KERNEL_LOGGER_ID             0xFFFFu
#define TW_FLAG_TRACED_GUID             0x00020000UL    /* WNODE_FLAG_TRACED_GUID               */
#define TW_FLAG_LOG_NODE                0x00040000UL    /* WNODE_FLAG_LOG_WNODE                 */
#define TW_FLAG_GUID_POINTER            0x00080000UL    /* WNODE_FLAG_USE_GUID_PTR              */

/* An event as TraceEvent's caller fills it: EVENT_TRACE_HEADER; and with the
   last field EVENT_INSTANCE_HEADER, whose first GUID is a registration handle
   and two instance numbers. */
typedef struct _TW_EVENT {
    USHORT    Size;
    USHORT    FieldTypeFlags;
    ULONG     Class;
    ULONGLONG SessionHandle;                /* in the file: the thread and the process          */
    ULONGLONG TimeStamp;
    ULONGLONG RegistrationHandle;           /* or the event's GUID, or its address               */
    ULONG     InstanceId, ParentInstanceId;
    ULONG     ClientContext;
    ULONG     Flags;
    ULONGLONG ParentRegistrationHandle;     /* EVENT_INSTANCE_HEADER alone                       */
} TW_EVENT;
#define TW_EVENT_HEADER_BYTES           0x30u
#define TW_INSTANCE_HEADER_BYTES        0x38u
typedef char AssertInstanceHeaderSize[sizeof(TW_EVENT) == TW_INSTANCE_HEADER_BYTES ? 1 : -1];
#define TW_TYPE_EVENT                   0xC00Au         /* TRACE_HEADER_FLAG, _EVENT_TRACE, _FULL_HEADER */
#define TW_TYPE_INSTANCE                0xC00Bu         /* ... _INSTANCE                         */

/* EVENT_INSTANCE_INFO: a registered class of events, as RegisterTraceGuids
   gave it (Windows 2000's own structure: its registration handle eight bytes
   into it), and the instance's number. */
typedef struct _TW_CLASS { ULONG Reserved[2]; ULONGLONG RegistrationHandle; } TW_CLASS;
typedef struct _TW_INSTANCE { const TW_CLASS *Class; ULONG InstanceId; } TW_INSTANCE;

typedef ULONG (WINAPI *PFN_TraceEvent)(ULONGLONG sessionHandle, TW_EVENT *event);
typedef ULONG (WINAPI *PFN_TraceEventInstance)(ULONGLONG sessionHandle, TW_EVENT *event, const TW_INSTANCE *instance,
                                              const TW_INSTANCE *parent);
ULONG WINAPI ExAdvapiTraceEvent(ULONGLONG SessionHandle, TW_EVENT *EventTrace);
ULONG WINAPI ExAdvapiTraceEventInstance(ULONGLONG SessionHandle, TW_EVENT *EventTrace, const TW_INSTANCE *pInstInfo,
                                        const TW_INSTANCE *pParentInstInfo);

/* One call, for the part that runs under an exception handler. */
typedef struct _TW_CALL {
    ULONGLONG          SessionHandle;
    TW_EVENT          *Event;
    const TW_INSTANCE *Instance, *Parent;
    BOOL               IsForWindows2000;    /* Windows 2000's own routine is to do it            */
    ULONG              Error;
} TW_CALL;

/* The event, its header complete, to the kernel's buffers. */
static ULONG SendToSession(ULONGLONG sessionHandle, TW_EVENT *event)
{
    static PFN_NtTraceEvent traceEvent;     /* found once; the same whichever thread does        */
    NTSTATUS status;
    USHORT loggerId = (USHORT)sessionHandle;
    if (loggerId == 0 || loggerId == TW_KERNEL_LOGGER_ID) return TW_ERROR_INVALID_HANDLE;
    if (traceEvent == NULL) traceEvent = (PFN_NtTraceEvent)ExCoreGetNtRoutine("NtTraceEvent");
    if (traceEvent == NULL) return TW_ERROR_CALL_NOT_IMPLEMENTED;
    event->SessionHandle = sessionHandle;
    status = traceEvent(NULL, EXTRACE_NT_FLAG_HEADER, TW_EVENT_HEADER_BYTES, event);
    return status == 0 ? TW_ERROR_SUCCESS : ExCoreSetLastErrorFromNtStatus(status);
}

static void __cdecl WriteEvent(void *argument)
{
    TW_CALL *call = (TW_CALL *)argument;
    TW_EVENT *event = call->Event;
    USHORT size = event->Size, fieldTypeFlags = event->FieldTypeFlags;
    ULONG flags = event->Flags;
    if ((flags & (TW_FLAG_LOG_NODE | TW_FLAG_TRACED_GUID)) == TW_FLAG_LOG_NODE) { call->IsForWindows2000 = TRUE; return; }
    if (size < TW_EVENT_HEADER_BYTES) { call->Error = TW_ERROR_INVALID_PARAMETER; return; }
    event->Flags = flags | TW_FLAG_TRACED_GUID;
    event->FieldTypeFlags = TW_TYPE_EVENT;
    call->Error = SendToSession(call->SessionHandle, event);
    event->FieldTypeFlags = fieldTypeFlags;
    event->Flags = flags;
}

static void __cdecl WriteInstanceEvent(void *argument)
{
    TW_CALL *call = (TW_CALL *)argument;
    TW_EVENT *event = call->Event;
    const TW_CLASS *eventClass = call->Instance->Class, *parentClass = NULL;
    USHORT size = event->Size, fieldTypeFlags = event->FieldTypeFlags;
    ULONG flags = event->Flags;
    call->Error = TW_ERROR_INVALID_PARAMETER;
    if (size < TW_INSTANCE_HEADER_BYTES || eventClass == NULL) return;
    if (call->Parent != NULL && (parentClass = call->Parent->Class) == NULL) return;
    event->FieldTypeFlags = TW_TYPE_INSTANCE;
    event->Flags = flags & ~TW_FLAG_GUID_POINTER;       /* the handles stand for the GUIDs       */
    event->InstanceId = call->Instance->InstanceId;
    event->RegistrationHandle = eventClass->RegistrationHandle;
    if (parentClass != NULL) {
        event->ParentInstanceId = call->Parent->InstanceId;
        event->ParentRegistrationHandle = parentClass->RegistrationHandle;
    }
    call->Error = SendToSession(call->SessionHandle, event);
    event->FieldTypeFlags = fieldTypeFlags;
    event->Flags = flags;
}

/* A fault while the caller's memory is used is the call's error, as in
   Windows XP's advapi32. */
static ULONG RunCall(void (__cdecl *write)(void *), TW_CALL *call)
{
    ULONG exceptionCode = ExCoreGuardedCall(write, call);
    if (exceptionCode != 0) call->Error = ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    if (call->Error != TW_ERROR_SUCCESS) SetLastError(call->Error);
    return call->Error;
}

ULONG WINAPI ExAdvapiTraceEvent(ULONGLONG SessionHandle, TW_EVENT *EventTrace)
{
    static PFN_TraceEvent native;           /* found once; the same whichever thread does        */
    TW_CALL call = { SessionHandle, EventTrace, NULL, NULL, FALSE, TW_ERROR_SUCCESS };
    ULONG error;
    if (EventTrace == NULL) { SetLastError(TW_ERROR_INVALID_PARAMETER); return TW_ERROR_INVALID_PARAMETER; }
    if ((ULONG)SessionHandle & TW_HANDLE_PRIVATE_SESSION) call.IsForWindows2000 = TRUE;
    else error = RunCall(WriteEvent, &call);
    if (!call.IsForWindows2000) return error;
    if (native == NULL)
        native = (PFN_TraceEvent)ExtrNativeRoutine(EXTR_ALIAS_TRACE_EVENT, "TraceEvent", (FARPROC)ExAdvapiTraceEvent);
    if (native == NULL) { SetLastError(TW_ERROR_CALL_NOT_IMPLEMENTED); return TW_ERROR_CALL_NOT_IMPLEMENTED; }
    return native(SessionHandle, EventTrace);
}

ULONG WINAPI ExAdvapiTraceEventInstance(ULONGLONG SessionHandle, TW_EVENT *EventTrace, const TW_INSTANCE *pInstInfo,
                                        const TW_INSTANCE *pParentInstInfo)
{
    static PFN_TraceEventInstance native;   /* found once; the same whichever thread does        */
    TW_CALL call = { SessionHandle, EventTrace, pInstInfo, pParentInstInfo, FALSE, TW_ERROR_SUCCESS };
    if (EventTrace == NULL || pInstInfo == NULL) { SetLastError(TW_ERROR_INVALID_PARAMETER); return TW_ERROR_INVALID_PARAMETER; }
    if (((ULONG)SessionHandle & TW_HANDLE_PRIVATE_SESSION) == 0) return RunCall(WriteInstanceEvent, &call);
    if (native == NULL)
        native = (PFN_TraceEventInstance)ExtrNativeRoutine(EXTR_ALIAS_TRACE_EVENT_INSTANCE, "TraceEventInstance",
                                                           (FARPROC)ExAdvapiTraceEventInstance);
    if (native == NULL) { SetLastError(TW_ERROR_CALL_NOT_IMPLEMENTED); return TW_ERROR_CALL_NOT_IMPLEMENTED; }
    return native(SessionHandle, EventTrace, pInstInfo, pParentInstInfo);
}
