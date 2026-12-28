/*===========================================================================
  exntdll_trace.c -- Windows XP's NtTraceEvent / ZwTraceEvent for Windows
                     2000: one trace event from a program into the buffers of a
                     trace session.

  WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, NtTraceEvent 0046EB18)
  -------------------------------------------------------------------
    NTSTATUS NtTraceEvent(HANDLE TraceHandle, ULONG Flags, ULONG FieldSize,
                          PVOID Fields)
  Flags 1 (ETW_NT_FLAGS_TRACE_HEADER): Fields is an EVENT_TRACE_HEADER, the
    event of Windows 2000's own tracing; the session's handle is in it. The
    kernel completes the header: the time, the thread and -- new in Windows XP
    -- the process.
  Flags 2 (ETW_NT_FLAGS_TRACE_MESSAGE): Fields is a MESSAGE_TRACE_USER, the
    message event of WPP software tracing, for the session TraceHandle names;
    fewer than 48 bytes are STATUS_UNSUCCESSFUL.
  Neither: STATUS_INVALID_PARAMETER.
  It is a system service because every traced call makes one; advapi32's
  TraceEvent and TraceMessage are its callers.

  ON WINDOWS 2000
  ---------------
  There is no such service. An event goes to \Device\ExNtos, whose driver
  writes it into Windows 2000's buffers as Windows XP's kernel does
  (include/extrace.h, modules/exntos/exntos_trace.c). Without that driver -- or
  on a kernel it does not know -- an event with a header goes where Windows
  2000's advapi32 sends it, to \Device\WMIDataDevice (IOCTL_WMI_TRACE_EVENT),
  and a message has nowhere to go: STATUS_INVALID_DEVICE_REQUEST.

  Each device is opened by a process's first event and stays open, as
  advapi32 keeps its own handle. ExNtos is opened without FILE_SYNCHRONOUS_IO:
  the I/O manager lets one request at a time through such a file, and threads
  that log at the same time would wait for each other. Its answers are there
  when the call returns.
===========================================================================*/
#include "excore.h"
#include "extrace.h"

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } TRACE_UNICODE_STRING;
typedef struct {
    ULONG                 Length;
    HANDLE                RootDirectory;
    TRACE_UNICODE_STRING *ObjectName;
    ULONG                 Attributes;
    PVOID                 SecurityDescriptor, SecurityQualityOfService;
} TRACE_OBJECT_ATTRIBUTES;
typedef struct { NTSTATUS Status; ULONG_PTR Information; } TRACE_IO_STATUS_BLOCK;

typedef NTSTATUS (WINAPI *PFN_NtOpenFile)(HANDLE *file, ULONG access, TRACE_OBJECT_ATTRIBUTES *attributes,
                                         TRACE_IO_STATUS_BLOCK *ioStatus, ULONG shareAccess, ULONG options);
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                    TRACE_IO_STATUS_BLOCK *ioStatus, ULONG controlCode, PVOID input,
                                                    ULONG inputLength, PVOID output, ULONG outputLength);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);

__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);

#define TRACE_STATUS_UNSUCCESSFUL               ((NTSTATUS)0xC0000001L)
#define TRACE_STATUS_INVALID_PARAMETER          ((NTSTATUS)0xC000000DL)
#define TRACE_STATUS_INVALID_DEVICE_REQUEST     ((NTSTATUS)0xC0000010L)
#define TRACE_OBJ_CASE_INSENSITIVE              0x00000040UL
#define TRACE_GENERIC_READ_WRITE                0xC0000000UL
#define TRACE_SYNCHRONIZE                       0x00100000UL
#define TRACE_FILE_SHARE_READ_WRITE             0x00000003UL
#define TRACE_FILE_SYNCHRONOUS_IO_NONALERT      0x00000020UL
/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x23, METHOD_NEITHER, FILE_WRITE_ACCESS): the
   event where the caller has it. */
#define IOCTL_WMI_TRACE_EVENT                   0x0022808FUL

/* The two devices. */
typedef struct { const WCHAR *Name; ULONG OpenOptions; HANDLE volatile Handle; } TRACE_DEVICE;
static const WCHAR kWmiDataDeviceName[] = { '\\','D','e','v','i','c','e','\\','W','M','I','D','a','t','a','D','e','v','i','c','e', 0 };
static const WCHAR kExNtosDeviceName[] = { '\\','D','e','v','i','c','e','\\','E','x','N','t','o','s', 0 };
static TRACE_DEVICE g_wmiDataDevice = { kWmiDataDeviceName, TRACE_FILE_SYNCHRONOUS_IO_NONALERT, NULL };
static TRACE_DEVICE g_exNtosDevice = { kExNtosDeviceName, 0, NULL };

/* The device's handle, opened once: of two threads that open it at the same
   time one keeps the other's. NULL when the device is not there. */
static HANDLE HandleOf(TRACE_DEVICE *device)
{
    PFN_NtOpenFile openFile;
    TRACE_UNICODE_STRING name;
    TRACE_OBJECT_ATTRIBUTES attributes;
    TRACE_IO_STATUS_BLOCK ioStatus;
    HANDLE handle = NULL, earlier;
    ULONG length = 0;

    if (device->Handle != NULL) return device->Handle;
    openFile = (PFN_NtOpenFile)ExCoreGetNtRoutine("NtOpenFile");
    if (openFile == NULL) return NULL;
    while (device->Name[length] != 0) length++;
    name.Buffer = (PWSTR)device->Name;
    name.Length = (USHORT)(length * sizeof(WCHAR));
    name.MaximumLength = (USHORT)(name.Length + sizeof(WCHAR));
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = TRACE_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (openFile(&handle, TRACE_GENERIC_READ_WRITE | TRACE_SYNCHRONIZE, &attributes, &ioStatus,
                 TRACE_FILE_SHARE_READ_WRITE, device->OpenOptions) < 0) return NULL;
    earlier = (HANDLE)(LONG_PTR)InterlockedCompareExchange((LONG volatile *)&device->Handle, (LONG)(LONG_PTR)handle, 0);
    if (earlier != NULL) {
        PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
        if (closeHandle != NULL) closeHandle(handle);
        return earlier;
    }
    return handle;
}

static NTSTATUS SendEvent(TRACE_DEVICE *device, ULONG controlCode, PVOID event, ULONG eventBytes)
{
    PFN_NtDeviceIoControlFile deviceControl = (PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    HANDLE handle = HandleOf(device);
    TRACE_IO_STATUS_BLOCK ioStatus;
    if (handle == NULL || deviceControl == NULL) return TRACE_STATUS_INVALID_DEVICE_REQUEST;
    return deviceControl(handle, NULL, NULL, NULL, &ioStatus, controlCode, event, eventBytes, NULL, 0);
}

NTSTATUS WINAPI ExNtdllNtTraceEvent(HANDLE TraceHandle, ULONG Flags, ULONG FieldSize, PVOID Fields)
{
    EXTRACE_MESSAGE *message = (EXTRACE_MESSAGE *)Fields;
    if (Flags & EXTRACE_NT_FLAG_HEADER) {
        NTSTATUS status = SendEvent(&g_exNtosDevice, IOCTL_EXTRACE_EVENT, Fields, FieldSize);
        return status == TRACE_STATUS_INVALID_DEVICE_REQUEST
               ? SendEvent(&g_wmiDataDevice, IOCTL_WMI_TRACE_EVENT, Fields, FieldSize) : status;
    }
    if ((Flags & EXTRACE_NT_FLAG_MESSAGE) == 0) return TRACE_STATUS_INVALID_PARAMETER;
    if (FieldSize < EXTRACE_MESSAGE_SMALLEST_BYTES) return TRACE_STATUS_UNSUCCESSFUL;
    /* The driver takes the session from the message, where TraceMessage puts
       its handle too; Windows XP's service takes it from the argument, sign-
       extended to the 64 bits of a TRACEHANDLE. */
    message->LoggerHandle[0] = (ULONG)(ULONG_PTR)TraceHandle;
    message->LoggerHandle[1] = (LONG)(LONG_PTR)TraceHandle < 0 ? 0xFFFFFFFFUL : 0;
    return SendEvent(&g_exNtosDevice, IOCTL_EXTRACE_MESSAGE, Fields, FieldSize);
}
