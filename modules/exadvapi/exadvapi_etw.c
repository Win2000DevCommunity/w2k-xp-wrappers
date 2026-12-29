/*============================================================================
 * exadvapi_etw.c -- Windows XP's control of event trace sessions on Windows
 *                   2000: ControlTrace with a flush, its named shorthands
 *                   QueryTrace, StopTrace, UpdateTrace and FlushTrace, and
 *                   QueryAllTraces with room for 64 sessions, each in its W and
 *                   A form.
 *
 * WHAT WINDOWS XP HAS
 * -------------------
 *   ULONG ControlTrace(TRACEHANDLE TraceHandle, LPCTSTR InstanceName,
 *                      PEVENT_TRACE_PROPERTIES Properties, ULONG ControlCode)
 * with the codes QUERY (0), STOP (1), UPDATE (2) and FLUSH (3), and four
 * functions that are ControlTrace with a fixed code: QueryTraceW, decompiled
 * from Windows XP's advapi32, is
 *     { ControlTraceW(TraceHandle, InstanceName, Properties, 0); return; }
 * FLUSH hands every buffer with an event in it to the session's writer and
 * comes back when they are written, with the session's properties then.
 *
 * ON WINDOWS 2000
 * ---------------
 * ControlTraceW and ControlTraceA are there, with the first three codes; for 3
 * they return ERROR_INVALID_PARAMETER, and the kernel has no request for it.
 * The augmented advapi32 sends both here (tools/augment_sysrepl_office.py,
 * ADVAPI32_TRACE_REDIRECTS): the first three codes go to Windows 2000's own
 * routines, kept at ordinals of their own, and a flush is
 *   - Windows 2000's query, which finds the session by its name or handle,
 *     checks the caller's right to it and gives its logger id;
 *   - a request to ExNtos.sys, which flushes the session's buffers in the
 *     kernel as Windows XP's does (modules/exntos/exntos_trace.c);
 *   - the query again, for the numbers after the flush.
 *
 * UpdateTrace with a session's handle and no name does not find the session on
 * Windows 2000 (ERROR_WMI_INSTANCE_NOT_FOUND): there the handle is taken out of
 * the properties, which only a query puts there. Windows XP takes the caller's.
 * The whole call is in exadvapi_tracestart.c, and so is StopTrace for a session
 * with several files.
 *
 * A private session (EVENT_TRACE_PRIVATE_LOGGER_MODE) lives in the program's
 * own process, in Windows 2000's advapi32, which cannot flush one: a flush of
 * it is ERROR_INVALID_PARAMETER, as Windows 2000 answers it.
 *
 * QueryAllTraces lists the sessions. A computer with Windows XP can have 64,
 * and its programs bring an array for as many; Windows 2000 has 32 at most and
 * refuses a longer array with ERROR_INVALID_PARAMETER (Windows XP's provider of
 * the WMI class TraceLogger is one of those programs).
 *============================================================================*/
#include "excore.h"
#include "extrace.h"
#include "exadvapi_tracereader.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR nameOrOrdinal);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);

typedef ULONGLONG TRACEHANDLE;

#define ETW_ERROR_SUCCESS               EXTR_ERROR_SUCCESS
#define ETW_ERROR_INVALID_PARAMETER     EXTR_ERROR_INVALID_PARAMETER
#define ETW_ERROR_MORE_DATA             234u
#define ETW_ERROR_CALL_NOT_IMPLEMENTED  120u

#define SESSIONS_OF_WINDOWS_2000        32u     /* the most each system can have */
#define SESSIONS_OF_WINDOWS_XP          64u

/*----------------------------------------------------------------------------
 * Windows 2000's own routines (exadvapi_tracereader.h, "exadvapi_etw.c").
 *----------------------------------------------------------------------------*/
typedef ULONG (WINAPI *PFN_ControlTrace)(TRACEHANDLE TraceHandle, const void *InstanceName, PVOID Properties,
                                         ULONG ControlCode);
ULONG WINAPI ExAdvapiControlTraceW(TRACEHANDLE TraceHandle, const void *InstanceName, PVOID Properties, ULONG ControlCode);
ULONG WINAPI ExAdvapiControlTraceA(TRACEHANDLE TraceHandle, const void *InstanceName, PVOID Properties, ULONG ControlCode);

FARPROC ExtrNativeRoutine(ULONG aliasOrdinal, const char *name, FARPROC ownRoutine)
{
    static const WCHAR kAdvapi32[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    HMODULE advapi32 = GetModuleHandleW(kAdvapi32);
    FARPROC routine;
    if (advapi32 == NULL) return NULL;
    routine = GetProcAddress(advapi32, (LPCSTR)(ULONG_PTR)aliasOrdinal);
    if (routine == NULL) routine = GetProcAddress(advapi32, name);
    return routine == ownRoutine ? NULL : routine;
}

static ULONG NativeControlTrace(BOOL unicode, TRACEHANDLE traceHandle, const void *instanceName, PVOID properties,
                                ULONG controlCode)
{
    static PFN_ControlTrace nativeW, nativeA;           /* found once; the same whichever thread does */
    PFN_ControlTrace *native = unicode ? &nativeW : &nativeA;
    if (*native == NULL)
        *native = (PFN_ControlTrace)(unicode ? ExtrNativeRoutine(EXTR_ALIAS_CONTROL_TRACE_W, "ControlTraceW",
                                                                 (FARPROC)ExAdvapiControlTraceW)
                                             : ExtrNativeRoutine(EXTR_ALIAS_CONTROL_TRACE_A, "ControlTraceA",
                                                                 (FARPROC)ExAdvapiControlTraceA));
    if (*native == NULL) { SetLastError(ETW_ERROR_CALL_NOT_IMPLEMENTED); return ETW_ERROR_CALL_NOT_IMPLEMENTED; }
    return (*native)(traceHandle, instanceName, properties, controlCode);
}

ULONG ExtrNativeControlTraceW(ULONGLONG sessionHandle, LPCWSTR sessionName, EXTR_SESSION_PROPERTIES *session, ULONG controlCode)
{
    return NativeControlTrace(TRUE, sessionHandle, sessionName, session, controlCode);
}

/*----------------------------------------------------------------------------
 * The flush request to ExNtos.sys.
 *----------------------------------------------------------------------------*/
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } ETW_UNICODE_STRING;
typedef struct {
    ULONG               Length;
    HANDLE              RootDirectory;
    ETW_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor, SecurityQualityOfService;
} ETW_OBJECT_ATTRIBUTES;
typedef struct { NTSTATUS Status; ULONG_PTR Information; } ETW_IO_STATUS_BLOCK;
typedef NTSTATUS (WINAPI *PFN_NtOpenFile)(HANDLE *file, ULONG access, ETW_OBJECT_ATTRIBUTES *attributes,
                                          ETW_IO_STATUS_BLOCK *ioStatus, ULONG shareAccess, ULONG options);
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                     ETW_IO_STATUS_BLOCK *ioStatus, ULONG controlCode, PVOID input,
                                                     ULONG inputLength, PVOID output, ULONG outputLength);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);

#define ETW_STATUS_PROCEDURE_NOT_FOUND  ((NTSTATUS)0xC000007AL)
#define ETW_OBJ_CASE_INSENSITIVE        0x00000040UL
#define ETW_GENERIC_READ_SYNCHRONIZE    0x80100000UL
#define ETW_FILE_SHARE_READ_WRITE       0x00000003UL
#define ETW_FILE_SYNCHRONOUS_IO         0x00000020UL

static NTSTATUS FlushLoggerBuffers(ULONG loggerId)
{
    static WCHAR deviceName[] = { '\\','D','e','v','i','c','e','\\','E','x','N','t','o','s', 0 };
    PFN_NtOpenFile openFile = (PFN_NtOpenFile)ExCoreGetNtRoutine("NtOpenFile");
    PFN_NtDeviceIoControlFile deviceControl = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    ETW_UNICODE_STRING name;
    ETW_OBJECT_ATTRIBUTES attributes;
    ETW_IO_STATUS_BLOCK ioStatus;
    HANDLE device = NULL;
    NTSTATUS status;

    if (openFile == NULL || deviceControl == NULL || closeHandle == NULL) return ETW_STATUS_PROCEDURE_NOT_FOUND;
    name.Buffer = deviceName;
    name.Length = sizeof(deviceName) - sizeof(WCHAR);
    name.MaximumLength = sizeof(deviceName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = ETW_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = openFile(&device, ETW_GENERIC_READ_SYNCHRONIZE, &attributes, &ioStatus, ETW_FILE_SHARE_READ_WRITE,
                      ETW_FILE_SYNCHRONOUS_IO);
    if (status < 0) return status;
    status = deviceControl(device, NULL, NULL, NULL, &ioStatus, IOCTL_EXTRACE_FLUSH, &loggerId, sizeof(loggerId), NULL, 0);
    closeHandle(device);
    return status;
}

static ULONG FlushSession(BOOL unicode, TRACEHANDLE traceHandle, const void *instanceName, PVOID properties)
{
    const EXTR_SESSION_PROPERTIES *session = (const EXTR_SESSION_PROPERTIES *)properties;
    ULONG error = NativeControlTrace(unicode, traceHandle, instanceName, properties, EXTR_CONTROL_QUERY);
    NTSTATUS status;
    if (error != ETW_ERROR_SUCCESS) return error;
    if (session->LogFileMode & EXTR_MODE_PRIVATE_LOGGER) {
        SetLastError(ETW_ERROR_INVALID_PARAMETER);
        return ETW_ERROR_INVALID_PARAMETER;
    }
    status = FlushLoggerBuffers((USHORT)session->LoggerHandle);
    if (status < 0) {
        error = ExCoreSetLastErrorFromNtStatus(status);
        SetLastError(error);
        return error;
    }
    return NativeControlTrace(unicode, traceHandle, instanceName, properties, EXTR_CONTROL_QUERY);
}

/*----------------------------------------------------------------------------
 * ControlTrace and its shorthands. TRACEHANDLE has 64 bits, two stack slots.
 *----------------------------------------------------------------------------*/
static ULONG ControlSession(BOOL unicode, TRACEHANDLE traceHandle, const void *instanceName, BOOL hasName, BOOL isKernelLogger,
                            PVOID properties, ULONG controlCode)
{
    EXTR_SESSION_PROPERTIES *session = (EXTR_SESSION_PROPERTIES *)properties;
    if (ExtrIsNameTooLong(unicode, instanceName)) {
        SetLastError(EXTR_ERROR_WMI_INSTANCE_NOT_FOUND);
        return EXTR_ERROR_WMI_INSTANCE_NOT_FOUND;
    }
    if (session != NULL && session->WnodeBufferSize >= sizeof(*session)) {      /* else Windows 2000's says what is wrong */
        if (!ExtrMatchKernelLogger(session, isKernelLogger, hasName && !isKernelLogger)) {
            SetLastError(ETW_ERROR_INVALID_PARAMETER);
            return ETW_ERROR_INVALID_PARAMETER;
        }
        if (!ExtrIsHandle(traceHandle)) {
            SetLastError(EXTR_ERROR_INVALID_HANDLE);
            return EXTR_ERROR_INVALID_HANDLE;
        }
        if (controlCode == EXTR_CONTROL_UPDATE) return ExtrUpdateSession(unicode, traceHandle, instanceName, session);
        if (controlCode == EXTR_CONTROL_FLUSH) return FlushSession(unicode, traceHandle, instanceName, properties);
        if (controlCode == EXTR_CONTROL_STOP && ExtrHasSeveralFiles(unicode, traceHandle, instanceName))
            return ExtrStopSeveralFiles(unicode, traceHandle, instanceName, session);
    }
    return NativeControlTrace(unicode, traceHandle, instanceName, properties, controlCode);
}

ULONG WINAPI ExAdvapiControlTraceW(TRACEHANDLE TraceHandle, const void *InstanceName, PVOID Properties, ULONG ControlCode)
{
    LPCWSTR name = (LPCWSTR)InstanceName;
    return ControlSession(TRUE, TraceHandle, InstanceName, name != NULL && *name != 0, name != NULL && ExtrIsKernelLoggerW(name),
                          Properties, ControlCode);
}

ULONG WINAPI ExAdvapiControlTraceA(TRACEHANDLE TraceHandle, const void *InstanceName, PVOID Properties, ULONG ControlCode)
{
    LPCSTR name = (LPCSTR)InstanceName;
    return ControlSession(FALSE, TraceHandle, InstanceName, name != NULL && *name != 0, name != NULL && ExtrIsKernelLoggerA(name),
                          Properties, ControlCode);
}

ULONG WINAPI ExAdvapiQueryTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EXTR_CONTROL_QUERY); }

ULONG WINAPI ExAdvapiStopTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EXTR_CONTROL_STOP); }

ULONG WINAPI ExAdvapiUpdateTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EXTR_CONTROL_UPDATE); }

ULONG WINAPI ExAdvapiFlushTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EXTR_CONTROL_FLUSH); }

ULONG WINAPI ExAdvapiQueryTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EXTR_CONTROL_QUERY); }

ULONG WINAPI ExAdvapiStopTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EXTR_CONTROL_STOP); }

ULONG WINAPI ExAdvapiUpdateTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EXTR_CONTROL_UPDATE); }

ULONG WINAPI ExAdvapiFlushTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EXTR_CONTROL_FLUSH); }

/*----------------------------------------------------------------------------
 * QueryAllTraces, with an array that may be as long as Windows XP's.
 *----------------------------------------------------------------------------*/
typedef ULONG (WINAPI *PFN_QueryAllTraces)(PVOID *PropertyArray, ULONG PropertyArrayCount, ULONG *SessionCount);
ULONG WINAPI ExAdvapiQueryAllTracesW(PVOID *PropertyArray, ULONG PropertyArrayCount, ULONG *SessionCount);
ULONG WINAPI ExAdvapiQueryAllTracesA(PVOID *PropertyArray, ULONG PropertyArrayCount, ULONG *SessionCount);

static ULONG QueryAllTraces(PFN_QueryAllTraces native, PVOID *propertyArray, ULONG arrayCount, ULONG *sessionCount)
{
    BOOL hasRoomForAll = arrayCount > SESSIONS_OF_WINDOWS_2000 && arrayCount <= SESSIONS_OF_WINDOWS_XP;
    ULONG error;
    if (native == NULL) { SetLastError(ETW_ERROR_CALL_NOT_IMPLEMENTED); return ETW_ERROR_CALL_NOT_IMPLEMENTED; }
    error = native(propertyArray, hasRoomForAll ? SESSIONS_OF_WINDOWS_2000 : arrayCount, sessionCount);
    if (hasRoomForAll && error == ETW_ERROR_MORE_DATA) {
        /* Windows 2000's kernel has no more: what found no room are sessions inside of
           programs, which it lists after its own. Windows XP never lists those. */
        *sessionCount = SESSIONS_OF_WINDOWS_2000;
        error = ETW_ERROR_SUCCESS;
    }
    return error;
}

ULONG WINAPI ExAdvapiQueryAllTracesW(PVOID *PropertyArray, ULONG PropertyArrayCount, ULONG *SessionCount)
{
    return QueryAllTraces((PFN_QueryAllTraces)ExtrNativeRoutine(EXTR_ALIAS_QUERY_ALL_TRACES_W, "QueryAllTracesW",
                                                                (FARPROC)ExAdvapiQueryAllTracesW),
                          PropertyArray, PropertyArrayCount, SessionCount);
}

ULONG WINAPI ExAdvapiQueryAllTracesA(PVOID *PropertyArray, ULONG PropertyArrayCount, ULONG *SessionCount)
{
    return QueryAllTraces((PFN_QueryAllTraces)ExtrNativeRoutine(EXTR_ALIAS_QUERY_ALL_TRACES_A, "QueryAllTracesA",
                                                                (FARPROC)ExAdvapiQueryAllTracesA),
                          PropertyArray, PropertyArrayCount, SessionCount);
}
