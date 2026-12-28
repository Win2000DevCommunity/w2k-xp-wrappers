/*============================================================================
 * exadvapi_etw.c -- Windows XP's control of event trace sessions on Windows
 *                   2000: ControlTrace with a flush, and its named shorthands
 *                   QueryTrace, StopTrace, UpdateTrace and FlushTrace, each in
 *                   its W and A form.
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
 * A private session (EVENT_TRACE_PRIVATE_LOGGER_MODE) lives in the program's
 * own process, in Windows 2000's advapi32, which cannot flush one: a flush of
 * it is ERROR_INVALID_PARAMETER, as Windows 2000 answers it.
 *============================================================================*/
#include "excore.h"
#include "extrace.h"
#include "exadvapi_tracereader.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR nameOrOrdinal);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);

typedef ULONGLONG TRACEHANDLE;

/* EVENT_TRACE_CONTROL_xxx (evntrace.h). */
#define EVENT_TRACE_CONTROL_QUERY       0u
#define EVENT_TRACE_CONTROL_STOP        1u
#define EVENT_TRACE_CONTROL_UPDATE      2u
#define EVENT_TRACE_CONTROL_FLUSH       3u

#define EVENT_TRACE_PRIVATE_LOGGER_MODE 0x00000800u

#define ETW_ERROR_SUCCESS               0u
#define ETW_ERROR_INVALID_PARAMETER     87u
#define ETW_ERROR_CALL_NOT_IMPLEMENTED  120u

/* The part of EVENT_TRACE_PROPERTIES this file reads. */
typedef struct _SESSION_PROPERTIES_HEAD {
    ULONG     WnodeBufferSize;
    ULONG     ProviderId;
    ULONGLONG LoggerHandle;             /* a query's answer: the low word is the logger's id */
    BYTE      RestOfWnode[0x20];
    ULONG     BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize;
    ULONG     LogFileMode;
} SESSION_PROPERTIES_HEAD;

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
    const SESSION_PROPERTIES_HEAD *session = (const SESSION_PROPERTIES_HEAD *)properties;
    ULONG error = NativeControlTrace(unicode, traceHandle, instanceName, properties, EVENT_TRACE_CONTROL_QUERY);
    NTSTATUS status;
    if (error != ETW_ERROR_SUCCESS) return error;
    if (session->LogFileMode & EVENT_TRACE_PRIVATE_LOGGER_MODE) {
        SetLastError(ETW_ERROR_INVALID_PARAMETER);
        return ETW_ERROR_INVALID_PARAMETER;
    }
    status = FlushLoggerBuffers((USHORT)session->LoggerHandle);
    if (status < 0) {
        error = ExCoreSetLastErrorFromNtStatus(status);
        SetLastError(error);
        return error;
    }
    return NativeControlTrace(unicode, traceHandle, instanceName, properties, EVENT_TRACE_CONTROL_QUERY);
}

/*----------------------------------------------------------------------------
 * ControlTrace and its shorthands. TRACEHANDLE has 64 bits, two stack slots.
 *----------------------------------------------------------------------------*/
ULONG WINAPI ExAdvapiControlTraceW(TRACEHANDLE TraceHandle, const void *InstanceName, PVOID Properties, ULONG ControlCode)
{
    if (ControlCode == EVENT_TRACE_CONTROL_FLUSH) return FlushSession(TRUE, TraceHandle, InstanceName, Properties);
    return NativeControlTrace(TRUE, TraceHandle, InstanceName, Properties, ControlCode);
}

ULONG WINAPI ExAdvapiControlTraceA(TRACEHANDLE TraceHandle, const void *InstanceName, PVOID Properties, ULONG ControlCode)
{
    if (ControlCode == EVENT_TRACE_CONTROL_FLUSH) return FlushSession(FALSE, TraceHandle, InstanceName, Properties);
    return NativeControlTrace(FALSE, TraceHandle, InstanceName, Properties, ControlCode);
}

ULONG WINAPI ExAdvapiQueryTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_QUERY); }

ULONG WINAPI ExAdvapiStopTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_STOP); }

ULONG WINAPI ExAdvapiUpdateTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_UPDATE); }

ULONG WINAPI ExAdvapiFlushTraceW(TRACEHANDLE TraceHandle, LPCWSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceW(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_FLUSH); }

ULONG WINAPI ExAdvapiQueryTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_QUERY); }

ULONG WINAPI ExAdvapiStopTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_STOP); }

ULONG WINAPI ExAdvapiUpdateTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_UPDATE); }

ULONG WINAPI ExAdvapiFlushTraceA(TRACEHANDLE TraceHandle, LPCSTR InstanceName, PVOID Properties)
{ return ExAdvapiControlTraceA(TraceHandle, InstanceName, Properties, EVENT_TRACE_CONTROL_FLUSH); }
