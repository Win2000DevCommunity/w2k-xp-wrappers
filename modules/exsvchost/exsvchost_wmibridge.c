/*============================================================================
 * exsvchost_wmibridge.c -- the service's end of the WMI bridge: Windows 2000's
 *                          WMI answers for Windows XP's kernel-mode WMI
 *                          consumer routines (include/exwmibridge.h tells
 *                          why, modules/exntos/exntos_wmi.c is the kernel's
 *                          end).
 *
 * One thread, for the life of the service:
 *   - opens \Device\ExNtos (retrying every EXS_WMI_BRIDGE_RETRY_MILLISECONDS
 *     while ExNtos.sys is not there) and asks it for the next request
 *     (IOCTL_EXWMIBRIDGE_NEXT, pending until there is one);
 *   - whether a block is registered (EXWMIBRIDGE_CHECK_BLOCK): WmiOpenBlock
 *     and WmiQueryGuidInformation, which asks the WMI service;
 *   - a query (EXWMIBRIDGE_QUERY_ALL_DATA): WmiOpenBlock(WMIGUID_QUERY),
 *     WmiQueryAllDataW with the consumer's buffer size, WmiCloseBlock --
 *     Windows 2000's own WMI client, which asks the WMI service -- and the
 *     answer back (IOCTL_EXWMIBRIDGE_ANSWER): the data, the size the data
 *     needs, or the failure as an NTSTATUS;
 *   - an operation on one instance (EXWMIBRIDGE_QUERY_SINGLE_INSTANCE, ...):
 *     its name and data fetched (IOCTL_EXWMIBRIDGE_INPUT), then
 *     WmiQuerySingleInstanceW, WmiSetSingleInstanceW, WmiSetSingleItemW or
 *     WmiExecuteMethodW;
 *   - a subscription (EXWMIBRIDGE_SUBSCRIBE / UNSUBSCRIBE):
 *     WmiNotificationRegistrationW for the block, events delivered to
 *     BridgeEventCallback on advapi32's delivery thread, which hands each
 *     WNODE to ExNtos.sys (IOCTL_EXWMIBRIDGE_EVENT).
 * At the service's stop the thread unsubscribes everything and closes the
 * device: ExNtos.sys ends the bridge (its pending NEXT completes, queries
 * still waiting fail as with no bridge).
 *
 * The device is opened for asynchronous I/O, so the delivery thread's events
 * do not wait behind the thread's pending NEXT.
 *============================================================================*/
#include "excore.h"
#include "exwmibridge.h"

#define EXS_WMI_BRIDGE_RETRY_MILLISECONDS   5000
#define EXS_WMI_MAXIMUM_SUBSCRIPTIONS       64
#define EXS_WMI_STOP_WAIT_MILLISECONDS      5000

#define WMIGUID_QUERY                       0x0001UL
#define WMIGUID_SET                         0x0002UL
#define WMIGUID_EXECUTE                     0x0010UL
#define NOTIFICATION_CALLBACK_DIRECT        0x00000004UL

#define EXS_GENERIC_READ                    0x80000000UL
#define EXS_GENERIC_WRITE                   0x40000000UL
#define EXS_FILE_SHARE_READ_WRITE           0x00000003UL
#define EXS_FILE_OPEN                       0x00000001UL
#define EXS_OBJ_CASE_INSENSITIVE            0x00000040UL
#define EXS_WAIT_OBJECT_0                   0x00000000UL
#define EXS_ERROR_IO_PENDING                997UL

/* Windows 2000's WMI client errors, and the NTSTATUS Windows XP's kernel
   answers for each. */
#define EXS_ERROR_SUCCESS                   0UL
#define EXS_ERROR_INVALID_FUNCTION          1UL
#define EXS_ERROR_ACCESS_DENIED             5UL
#define EXS_ERROR_NOT_ENOUGH_MEMORY         8UL
#define EXS_ERROR_OUTOFMEMORY               14UL
#define EXS_ERROR_NOT_SUPPORTED             50UL
#define EXS_ERROR_INVALID_PARAMETER         87UL
#define EXS_ERROR_INSUFFICIENT_BUFFER       122UL
#define EXS_ERROR_WMI_GUID_NOT_FOUND        4200UL
#define EXS_ERROR_WMI_INSTANCE_NOT_FOUND    4201UL
#define EXS_ERROR_WMI_ITEMID_NOT_FOUND      4202UL
#define EXS_ERROR_WMI_TRY_AGAIN             4203UL
#define EXS_ERROR_WMI_READ_ONLY             4213UL
#define EXS_ERROR_WMI_SET_FAILURE           4214UL

#define EXS_STATUS_SUCCESS                  0x00000000L
#define EXS_STATUS_UNSUCCESSFUL             ((LONG)0xC0000001L)
#define EXS_STATUS_INVALID_DEVICE_REQUEST   ((LONG)0xC0000010L)
#define EXS_STATUS_ACCESS_DENIED            ((LONG)0xC0000022L)
#define EXS_STATUS_BUFFER_TOO_SMALL         ((LONG)0xC0000023L)
#define EXS_STATUS_INSUFFICIENT_RESOURCES   ((LONG)0xC000009AL)
#define EXS_STATUS_WMI_GUID_NOT_FOUND       ((LONG)0xC0000295L)
#define EXS_STATUS_WMI_INSTANCE_NOT_FOUND   ((LONG)0xC0000296L)
#define EXS_STATUS_INVALID_PARAMETER        ((LONG)0xC000000DL)
#define EXS_STATUS_NOT_SUPPORTED            ((LONG)0xC00000BBL)
#define EXS_STATUS_WMI_ITEMID_NOT_FOUND     ((LONG)0xC0000297L)
#define EXS_STATUS_WMI_TRY_AGAIN            ((LONG)0xC0000298L)
#define EXS_STATUS_WMI_READ_ONLY            ((LONG)0xC00002C6L)
#define EXS_STATUS_WMI_SET_FAILURE          ((LONG)0xC00002C7L)

typedef struct _EXS_WMI_OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;
} EXS_WMI_OVERLAPPED;

typedef struct _EXS_WMI_UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } EXS_WMI_UNICODE_STRING;
typedef struct _EXS_WMI_OBJECT_ATTRIBUTES {
    ULONG                   Length;
    HANDLE                  RootDirectory;
    EXS_WMI_UNICODE_STRING *ObjectName;
    ULONG                   Attributes;
    PVOID                   SecurityDescriptor;
    PVOID                   SecurityQualityOfService;
} EXS_WMI_OBJECT_ATTRIBUTES;
typedef struct _EXS_WMI_IO_STATUS_BLOCK { LONG Status; ULONG_PTR Information; } EXS_WMI_IO_STATUS_BLOCK;

/* The WNODE_HEADER fields an event needs: its size and its GUID. */
#define WNODE_BUFFER_SIZE_OFFSET            0x00
#define WNODE_GUID_OFFSET                   0x18
#define WNODE_HEADER_BYTES                  0x30

typedef LONG  (WINAPI *PFN_NtCreateFile)(HANDLE *file, ULONG access, EXS_WMI_OBJECT_ATTRIBUTES *attributes,
                                         EXS_WMI_IO_STATUS_BLOCK *ioStatus, LARGE_INTEGER *allocationSize,
                                         ULONG fileAttributes, ULONG shareAccess, ULONG disposition,
                                         ULONG options, PVOID eaBuffer, ULONG eaLength);
typedef ULONG (WINAPI *PFN_WmiOpenBlock)(void *guid, ULONG desiredAccess, HANDLE *dataBlockHandle);
typedef ULONG (WINAPI *PFN_WmiCloseBlock)(HANDLE dataBlockHandle);
typedef ULONG (WINAPI *PFN_WmiQueryAllDataW)(HANDLE dataBlockHandle, ULONG *bufferSize, void *buffer);
typedef ULONG (WINAPI *PFN_WmiQuerySingleInstanceW)(HANDLE dataBlockHandle, const WCHAR *instanceName, ULONG *bufferSize,
                                                    void *buffer);
typedef ULONG (WINAPI *PFN_WmiSetSingleInstanceW)(HANDLE dataBlockHandle, const WCHAR *instanceName, ULONG version,
                                                  ULONG valueBytes, const void *value);
typedef ULONG (WINAPI *PFN_WmiSetSingleItemW)(HANDLE dataBlockHandle, const WCHAR *instanceName, ULONG dataItemId,
                                              ULONG version, ULONG valueBytes, const void *value);
typedef ULONG (WINAPI *PFN_WmiExecuteMethodW)(HANDLE dataBlockHandle, const WCHAR *instanceName, ULONG methodId,
                                              ULONG inputBytes, const void *input, ULONG *outputBytes, void *output);
typedef ULONG (WINAPI *PFN_WmiNotificationRegistrationW)(void *guid, BOOLEAN enable, void *deliveryInfo,
                                                         ULONG_PTR deliveryContext, ULONG flags);
/* WMIGUIDINFORMATION: Size (set by the caller), IsExpensive, IsEventOnly. */
typedef struct _EXS_WMI_GUID_INFORMATION { ULONG Size; BOOLEAN IsExpensive; BOOLEAN IsEventOnly; } EXS_WMI_GUID_INFORMATION;
typedef ULONG (WINAPI *PFN_WmiQueryGuidInformation)(HANDLE dataBlockHandle, EXS_WMI_GUID_INFORMATION *information);

__declspec(dllimport) HANDLE  WINAPI CreateEventW(void *sa, BOOL manualReset, BOOL initial, const WCHAR *name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll,
                                                            DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(void *sa, SIZE_T stack, void *start, void *parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, const char *name);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE device, DWORD code, void *in, DWORD inSize, void *out,
                                                     DWORD outSize, DWORD *returned, EXS_WMI_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE file, EXS_WMI_OVERLAPPED *overlapped, DWORD *bytes,
                                                         BOOL wait);
__declspec(dllimport) BOOL    WINAPI CancelIo(HANDLE file);

static HANDLE g_bridgeThread;
static HANDLE volatile g_bridgeDevice;       /* NULL while ExNtos.sys is not open */

static PFN_WmiOpenBlock                 g_wmiOpenBlock;
static PFN_WmiCloseBlock                g_wmiCloseBlock;
static PFN_WmiQueryAllDataW             g_wmiQueryAllData;
static PFN_WmiQuerySingleInstanceW      g_wmiQuerySingleInstance;
static PFN_WmiSetSingleInstanceW        g_wmiSetSingleInstance;
static PFN_WmiSetSingleItemW            g_wmiSetSingleItem;
static PFN_WmiExecuteMethodW            g_wmiExecuteMethod;
static PFN_WmiNotificationRegistrationW g_wmiNotificationRegistration;
static PFN_WmiQueryGuidInformation      g_wmiQueryGuidInformation;

/* The blocks this bridge subscribed to (only the bridge thread changes the
   list; it unsubscribes them all at the stop). */
static EXWMIBRIDGE_GUID g_subscriptions[EXS_WMI_MAXIMUM_SUBSCRIPTIONS];
static ULONG            g_subscriptionCount;

/* The service links no C runtime. */
static void BridgeCopyMemory(void *destination, const void *source, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
}

static BOOL BridgeBytesEqual(const void *left, const void *right, SIZE_T bytes)
{
    const BYTE *a = (const BYTE *)left, *b = (const BYTE *)right;
    while (bytes-- != 0) if (*a++ != *b++) return FALSE;
    return TRUE;
}

/*----------------------------------------------------------------------------
 * Requests to \Device\ExNtos, each with its own event (the device is opened
 * for asynchronous I/O). Returns the request's NTSTATUS-style outcome as
 * TRUE / FALSE and the bytes returned.
 *--------------------------------------------------------------------------*/
static BOOL DeviceRequest(HANDLE device, DWORD code, void *input, DWORD inputSize, void *output, DWORD outputSize,
                          DWORD *returned, HANDLE stopEvent)
{
    EXS_WMI_OVERLAPPED overlapped;
    DWORD bytes = 0;
    BOOL done;
    HANDLE event = CreateEventW(0, TRUE, FALSE, 0);
    if (event == (HANDLE)0) return FALSE;
    overlapped.Internal = overlapped.InternalHigh = 0;
    overlapped.Offset = overlapped.OffsetHigh = 0;
    overlapped.hEvent = event;
    done = DeviceIoControl(device, code, input, inputSize, output, outputSize, &bytes, &overlapped);
    if (!done && GetLastError() == EXS_ERROR_IO_PENDING) {
        if (stopEvent != (HANDLE)0) {
            HANDLE waits[2];
            waits[0] = event;
            waits[1] = stopEvent;
            if (WaitForMultipleObjects(2, waits, FALSE, 0xFFFFFFFFUL) != EXS_WAIT_OBJECT_0) {
                /* The service stops: this thread's own request is cancelled
                   (CancelIo cancels the calling thread's I/O on the handle). */
                CancelIo(device);
                GetOverlappedResult(device, &overlapped, &bytes, TRUE);
                CloseHandle(event);
                return FALSE;
            }
        }
        done = GetOverlappedResult(device, &overlapped, &bytes, TRUE);
    }
    CloseHandle(event);
    if (returned != NULL) *returned = bytes;
    return done;
}

/*----------------------------------------------------------------------------
 * Events: advapi32's delivery thread calls this for every event of a
 * subscribed block.
 *--------------------------------------------------------------------------*/
static VOID WINAPI BridgeEventCallback(void *wnode, ULONG_PTR context)
{
    HANDLE device = g_bridgeDevice;
    ULONG wnodeSize;
    EXWMIBRIDGE_EVENT *event;
    (void)context;
    if (device == (HANDLE)0 || wnode == NULL) return;
    wnodeSize = *(ULONG *)((BYTE *)wnode + WNODE_BUFFER_SIZE_OFFSET);
    if (wnodeSize < WNODE_HEADER_BYTES || wnodeSize > EXWMIBRIDGE_MAXIMUM_DATA) return;
    event = (EXWMIBRIDGE_EVENT *)HeapAlloc(GetProcessHeap(), 0, sizeof(*event) + wnodeSize);
    if (event == NULL) return;
    BridgeCopyMemory(&event->Guid, (BYTE *)wnode + WNODE_GUID_OFFSET, sizeof(event->Guid));
    event->WnodeSize = wnodeSize;
    BridgeCopyMemory(event + 1, wnode, wnodeSize);
    DeviceRequest(device, IOCTL_EXWMIBRIDGE_EVENT, event, sizeof(*event) + wnodeSize, NULL, 0, NULL, (HANDLE)0);
    HeapFree(GetProcessHeap(), 0, event);
}

/*----------------------------------------------------------------------------
 * The requests.
 *--------------------------------------------------------------------------*/
static LONG StatusFromWmiError(ULONG error)
{
    switch (error) {
    case EXS_ERROR_SUCCESS:                return EXS_STATUS_SUCCESS;
    case EXS_ERROR_INSUFFICIENT_BUFFER:    return EXS_STATUS_BUFFER_TOO_SMALL;
    case EXS_ERROR_WMI_GUID_NOT_FOUND:     return EXS_STATUS_WMI_GUID_NOT_FOUND;
    case EXS_ERROR_WMI_INSTANCE_NOT_FOUND: return EXS_STATUS_WMI_INSTANCE_NOT_FOUND;
    case EXS_ERROR_WMI_ITEMID_NOT_FOUND:   return EXS_STATUS_WMI_ITEMID_NOT_FOUND;
    case EXS_ERROR_WMI_TRY_AGAIN:          return EXS_STATUS_WMI_TRY_AGAIN;
    case EXS_ERROR_WMI_READ_ONLY:          return EXS_STATUS_WMI_READ_ONLY;
    case EXS_ERROR_WMI_SET_FAILURE:        return EXS_STATUS_WMI_SET_FAILURE;
    case EXS_ERROR_INVALID_PARAMETER:      return EXS_STATUS_INVALID_PARAMETER;
    case EXS_ERROR_NOT_SUPPORTED:          return EXS_STATUS_NOT_SUPPORTED;
    case EXS_ERROR_ACCESS_DENIED:          return EXS_STATUS_ACCESS_DENIED;
    case EXS_ERROR_NOT_ENOUGH_MEMORY:
    case EXS_ERROR_OUTOFMEMORY:            return EXS_STATUS_INSUFFICIENT_RESOURCES;
    case EXS_ERROR_INVALID_FUNCTION:       return EXS_STATUS_INVALID_DEVICE_REQUEST;
    default:                               return EXS_STATUS_UNSUCCESSFUL;
    }
}

/* An answer without data. */
static void AnswerStatus(HANDLE device, const EXWMIBRIDGE_REQUEST *request, LONG status)
{
    EXWMIBRIDGE_ANSWER answer;
    answer.RequestId = request->RequestId;
    answer.Status = status;
    answer.RequiredSize = 0;
    answer.DataSize = 0;
    DeviceRequest(device, IOCTL_EXWMIBRIDGE_ANSWER, &answer, sizeof(answer), NULL, 0, NULL, (HANDLE)0);
}

static void AnswerQuery(HANDLE device, const EXWMIBRIDGE_REQUEST *request)
{
    ULONG bufferSize = request->BufferSize > EXWMIBRIDGE_MAXIMUM_DATA ? EXWMIBRIDGE_MAXIMUM_DATA : request->BufferSize;
    EXWMIBRIDGE_ANSWER *answer;
    HANDLE block = (HANDLE)0;
    ULONG error, size = bufferSize;

    answer = (EXWMIBRIDGE_ANSWER *)HeapAlloc(GetProcessHeap(), 0, sizeof(*answer) + bufferSize);
    if (answer == NULL) {
        AnswerStatus(device, request, EXS_STATUS_INSUFFICIENT_RESOURCES);
        return;
    }
    error = g_wmiOpenBlock((void *)&request->Guid, WMIGUID_QUERY, &block);
    if (error == EXS_ERROR_SUCCESS) {
        error = g_wmiQueryAllData(block, &size, answer + 1);
        g_wmiCloseBlock(block);
    }
    answer->RequestId = request->RequestId;
    answer->Status = StatusFromWmiError(error);
    answer->RequiredSize = error == EXS_ERROR_INSUFFICIENT_BUFFER ? size : 0;
    answer->DataSize = (error == EXS_ERROR_SUCCESS && size <= bufferSize) ? size : 0;
    DeviceRequest(device, IOCTL_EXWMIBRIDGE_ANSWER, answer, sizeof(*answer) + answer->DataSize, NULL, 0, NULL,
                  (HANDLE)0);
    HeapFree(GetProcessHeap(), 0, answer);
}

/* What an operation is about, fetched from the driver: the header, the
   instance's name, the data (HeapFree it) -- NULL when the request has gone
   or its sizes do not agree. */
static EXWMIBRIDGE_OPERATION *FetchOperation(HANDLE device, const EXWMIBRIDGE_REQUEST *request)
{
    ULONG requestId = request->RequestId, inputSize = request->InputSize;
    DWORD returned = 0;
    EXWMIBRIDGE_OPERATION *operation;
    if (inputSize < sizeof(*operation) || inputSize > EXWMIBRIDGE_MAXIMUM_DATA + 0x20000) return NULL;
    operation = (EXWMIBRIDGE_OPERATION *)HeapAlloc(GetProcessHeap(), 0, inputSize);
    if (operation == NULL) return NULL;
    if (DeviceRequest(device, IOCTL_EXWMIBRIDGE_INPUT, &requestId, sizeof(requestId), operation, inputSize, &returned,
                      (HANDLE)0) &&
        returned == inputSize && operation->InstanceNameSize <= inputSize - sizeof(*operation) &&
        operation->DataSize == inputSize - sizeof(*operation) - operation->InstanceNameSize)
        return operation;
    HeapFree(GetProcessHeap(), 0, operation);
    return NULL;
}

/* An operation on one instance, through Windows 2000's WMI service as any
   program's. */
static void AnswerOperation(HANDLE device, const EXWMIBRIDGE_REQUEST *request)
{
    ULONG bufferSize = request->BufferSize > EXWMIBRIDGE_MAXIMUM_DATA ? EXWMIBRIDGE_MAXIMUM_DATA : request->BufferSize;
    ULONG size = bufferSize, error, access = WMIGUID_QUERY;
    EXWMIBRIDGE_OPERATION *operation = FetchOperation(device, request);
    EXWMIBRIDGE_ANSWER *answer;
    const WCHAR *instanceName;
    const BYTE *data;
    HANDLE block = (HANDLE)0;

    if (operation == NULL) {
        AnswerStatus(device, request, EXS_STATUS_INSUFFICIENT_RESOURCES);
        return;
    }
    answer = (EXWMIBRIDGE_ANSWER *)HeapAlloc(GetProcessHeap(), 0, sizeof(*answer) + bufferSize);
    if (answer == NULL) {
        AnswerStatus(device, request, EXS_STATUS_INSUFFICIENT_RESOURCES);
        HeapFree(GetProcessHeap(), 0, operation);
        return;
    }
    instanceName = (const WCHAR *)(operation + 1);
    data = (const BYTE *)instanceName + operation->InstanceNameSize;
    if (request->Kind == EXWMIBRIDGE_SET_SINGLE_INSTANCE || request->Kind == EXWMIBRIDGE_SET_SINGLE_ITEM)
        access = WMIGUID_SET;
    else if (request->Kind == EXWMIBRIDGE_EXECUTE_METHOD) access = WMIGUID_EXECUTE;
    error = g_wmiOpenBlock((void *)&request->Guid, access, &block);
    if (error == EXS_ERROR_SUCCESS) {
        switch (request->Kind) {
        case EXWMIBRIDGE_QUERY_SINGLE_INSTANCE:
            error = g_wmiQuerySingleInstance(block, instanceName, &size, answer + 1);
            break;
        case EXWMIBRIDGE_SET_SINGLE_INSTANCE:
            size = 0;
            error = g_wmiSetSingleInstance(block, instanceName, operation->Version, operation->DataSize, data);
            break;
        case EXWMIBRIDGE_SET_SINGLE_ITEM:
            size = 0;
            error = g_wmiSetSingleItem(block, instanceName, operation->ItemOrMethod, operation->Version,
                                       operation->DataSize, data);
            break;
        default:
            error = g_wmiExecuteMethod(block, instanceName, operation->ItemOrMethod, operation->DataSize, data, &size,
                                       answer + 1);
            break;
        }
        g_wmiCloseBlock(block);
    }
    answer->RequestId = request->RequestId;
    answer->Status = StatusFromWmiError(error);
    answer->RequiredSize = error == EXS_ERROR_INSUFFICIENT_BUFFER ? size : 0;
    answer->DataSize = (error == EXS_ERROR_SUCCESS && size <= bufferSize) ? size : 0;
    DeviceRequest(device, IOCTL_EXWMIBRIDGE_ANSWER, answer, sizeof(*answer) + answer->DataSize, NULL, 0, NULL,
                  (HANDLE)0);
    HeapFree(GetProcessHeap(), 0, answer);
    HeapFree(GetProcessHeap(), 0, operation);
}

/* Is the block registered with Windows 2000's WMI? WmiQueryGuidInformation
   asks the WMI service, which knows every registration. */
static void AnswerCheck(HANDLE device, const EXWMIBRIDGE_REQUEST *request)
{
    EXS_WMI_GUID_INFORMATION information;
    HANDLE block = (HANDLE)0;
    ULONG error = g_wmiOpenBlock((void *)&request->Guid, WMIGUID_QUERY, &block);
    if (error == EXS_ERROR_SUCCESS) {
        information.Size = sizeof(information);
        error = g_wmiQueryGuidInformation(block, &information);
        g_wmiCloseBlock(block);
    }
    AnswerStatus(device, request, StatusFromWmiError(error));
}

static BOOL GuidsEqual(const EXWMIBRIDGE_GUID *left, const EXWMIBRIDGE_GUID *right)
{
    return BridgeBytesEqual(left, right, sizeof(*left));
}

static void Subscribe(const EXWMIBRIDGE_GUID *guid)
{
    ULONG index;
    for (index = 0; index < g_subscriptionCount; index++)
        if (GuidsEqual(&g_subscriptions[index], guid)) return;       /* already */
    if (g_subscriptionCount == EXS_WMI_MAXIMUM_SUBSCRIPTIONS) return;
    if (g_wmiNotificationRegistration((void *)guid, TRUE, (void *)BridgeEventCallback, 0,
                                      NOTIFICATION_CALLBACK_DIRECT) == EXS_ERROR_SUCCESS)
        g_subscriptions[g_subscriptionCount++] = *guid;
}

static void Unsubscribe(const EXWMIBRIDGE_GUID *guid)
{
    ULONG index;
    for (index = 0; index < g_subscriptionCount; index++) {
        if (!GuidsEqual(&g_subscriptions[index], guid)) continue;
        g_wmiNotificationRegistration((void *)guid, FALSE, (void *)BridgeEventCallback, 0,
                                      NOTIFICATION_CALLBACK_DIRECT);
        g_subscriptions[index] = g_subscriptions[--g_subscriptionCount];
        return;
    }
}

static void UnsubscribeAll(void)
{
    while (g_subscriptionCount != 0) Unsubscribe(&g_subscriptions[g_subscriptionCount - 1]);
}

/*----------------------------------------------------------------------------
 * The thread.
 *--------------------------------------------------------------------------*/
static HANDLE OpenExNtosDevice(void)
{
    static const WCHAR deviceName[] = { '\\','D','e','v','i','c','e','\\','E','x','N','t','o','s', 0 };
    PFN_NtCreateFile ntCreateFile = (PFN_NtCreateFile)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile");
    EXS_WMI_UNICODE_STRING name;
    EXS_WMI_OBJECT_ATTRIBUTES attributes;
    EXS_WMI_IO_STATUS_BLOCK ioStatus;
    HANDLE device = (HANDLE)0;

    if (ntCreateFile == (PFN_NtCreateFile)0) return (HANDLE)0;
    name.Buffer = (PWSTR)deviceName;
    name.Length = (USHORT)(sizeof(deviceName) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(deviceName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = (HANDLE)0;
    attributes.ObjectName = &name;
    attributes.Attributes = EXS_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    /* No FILE_SYNCHRONOUS_IO_* option: asynchronous I/O. */
    if (ntCreateFile(&device, EXS_GENERIC_READ | EXS_GENERIC_WRITE, &attributes, &ioStatus, NULL, 0,
                     EXS_FILE_SHARE_READ_WRITE, EXS_FILE_OPEN, 0, NULL, 0) < 0)
        return (HANDLE)0;
    return device;
}

static DWORD WINAPI BridgeThread(void *parameter)
{
    HANDLE stopEvent = (HANDLE)parameter;
    for (;;) {
        HANDLE device = OpenExNtosDevice();
        if (device == (HANDLE)0) {
            /* ExNtos.sys not (yet) there: look again later. */
            if (WaitForSingleObject(stopEvent, EXS_WMI_BRIDGE_RETRY_MILLISECONDS) == EXS_WAIT_OBJECT_0) return 0;
            continue;
        }
        g_bridgeDevice = device;
        for (;;) {
            EXWMIBRIDGE_REQUEST request;
            DWORD returned = 0;
            if (!DeviceRequest(device, IOCTL_EXWMIBRIDGE_NEXT, NULL, 0, &request, sizeof(request), &returned,
                               stopEvent) ||
                returned < sizeof(request))
                break;
            switch (request.Kind) {
            case EXWMIBRIDGE_QUERY_ALL_DATA: AnswerQuery(device, &request); break;
            case EXWMIBRIDGE_CHECK_BLOCK:    AnswerCheck(device, &request); break;
            case EXWMIBRIDGE_QUERY_SINGLE_INSTANCE:
            case EXWMIBRIDGE_SET_SINGLE_INSTANCE:
            case EXWMIBRIDGE_SET_SINGLE_ITEM:
            case EXWMIBRIDGE_EXECUTE_METHOD: AnswerOperation(device, &request); break;
            case EXWMIBRIDGE_SUBSCRIBE:      Subscribe(&request.Guid);     break;
            case EXWMIBRIDGE_UNSUBSCRIBE:    Unsubscribe(&request.Guid);   break;
            default:                         break;
            }
        }
        /* The service stops, or the device refused us (another bridge, a
           driver being stopped): no events any more, then the bridge ends
           with the handle. */
        UnsubscribeAll();
        g_bridgeDevice = (HANDLE)0;
        CloseHandle(device);
        if (WaitForSingleObject(stopEvent, EXS_WMI_BRIDGE_RETRY_MILLISECONDS) == EXS_WAIT_OBJECT_0) return 0;
    }
}

void ExsStartWmiBridge(HANDLE stopEvent)
{
    HMODULE advapi = LoadLibraryW(L"advapi32.dll");
    if (advapi == (HMODULE)0) return;
    g_wmiOpenBlock = (PFN_WmiOpenBlock)GetProcAddress(advapi, "WmiOpenBlock");
    g_wmiCloseBlock = (PFN_WmiCloseBlock)GetProcAddress(advapi, "WmiCloseBlock");
    g_wmiQueryAllData = (PFN_WmiQueryAllDataW)GetProcAddress(advapi, "WmiQueryAllDataW");
    g_wmiQuerySingleInstance = (PFN_WmiQuerySingleInstanceW)GetProcAddress(advapi, "WmiQuerySingleInstanceW");
    g_wmiSetSingleInstance = (PFN_WmiSetSingleInstanceW)GetProcAddress(advapi, "WmiSetSingleInstanceW");
    g_wmiSetSingleItem = (PFN_WmiSetSingleItemW)GetProcAddress(advapi, "WmiSetSingleItemW");
    g_wmiExecuteMethod = (PFN_WmiExecuteMethodW)GetProcAddress(advapi, "WmiExecuteMethodW");
    g_wmiNotificationRegistration =
        (PFN_WmiNotificationRegistrationW)GetProcAddress(advapi, "WmiNotificationRegistrationW");
    g_wmiQueryGuidInformation = (PFN_WmiQueryGuidInformation)GetProcAddress(advapi, "WmiQueryGuidInformation");
    if (g_wmiOpenBlock == (PFN_WmiOpenBlock)0 || g_wmiCloseBlock == (PFN_WmiCloseBlock)0 ||
        g_wmiQueryAllData == (PFN_WmiQueryAllDataW)0 ||
        g_wmiQuerySingleInstance == (PFN_WmiQuerySingleInstanceW)0 ||
        g_wmiSetSingleInstance == (PFN_WmiSetSingleInstanceW)0 || g_wmiSetSingleItem == (PFN_WmiSetSingleItemW)0 ||
        g_wmiExecuteMethod == (PFN_WmiExecuteMethodW)0 ||
        g_wmiNotificationRegistration == (PFN_WmiNotificationRegistrationW)0 ||
        g_wmiQueryGuidInformation == (PFN_WmiQueryGuidInformation)0)
        return;
    g_bridgeThread = CreateThread(0, 0, (void *)BridgeThread, (void *)stopEvent, 0, 0);
}

void ExsStopWmiBridge(void)
{
    if (g_bridgeThread == (HANDLE)0) return;
    /* The stop event is set: the thread cancels its NEXT, unsubscribes and
       closes the device. */
    WaitForSingleObject(g_bridgeThread, EXS_WMI_STOP_WAIT_MILLISECONDS);
    CloseHandle(g_bridgeThread);
    g_bridgeThread = (HANDLE)0;
}
