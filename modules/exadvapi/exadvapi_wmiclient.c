/*============================================================================
 * exadvapi_wmiclient.c -- the WMI client functions Windows XP added to
 *                         advapi32, on Windows 2000:
 *                           WmiQueryAllDataMultipleW / A
 *                           WmiQuerySingleInstanceMultipleW / A
 *                           WmiReceiveNotificationsW / A
 *                           WdmWmiServiceMain
 *
 * WHAT WINDOWS XP DOES (advapi32 5.1.2600.5755 and its kernel's WMI)
 * -------------------------------------------------------------------
 * The Multiple functions ask for the data of several blocks at once: of each
 * handle in a list everything (WmiQueryAllData), or one instance of each
 * (WmiQuerySingleInstance, with a list of names). The kernel puts one
 * WNODE behind the other, each at a multiple of eight bytes, and links them
 * with WnodeHeader.Linkage; a block that cannot answer is left out. When the
 * buffer is too small the answer is ERROR_INSUFFICIENT_BUFFER and the bytes
 * all of them need. At most 4095 handles.
 *
 * WmiReceiveNotifications gives the events of a list of blocks opened for
 * them to a callback, one call for each event: those that have come since the
 * last call, or, when there are none, the first ones to come -- it waits. (On
 * Windows XP a block's handle is a kernel object with a queue of events;
 * WmiNotificationRegistration, which both systems have, calls back from a
 * thread of its own instead.)
 *
 * WdmWmiServiceMain is the service "Wmi" of Windows XP: it runs and does
 * nothing until it is stopped, as the kernel has taken over its work.
 *
 * ON WINDOWS 2000
 * ---------------
 * The blocks of a list are asked one after another with Windows 2000's own
 * WmiQueryAllData and WmiQuerySingleInstance, and the answers linked as the
 * kernel of Windows XP links them.
 *
 * Windows XP opens a block for its data or for its events, by the rights the
 * caller asks for (WMIGUID_NOTIFICATION alone: its events). Windows 2000's
 * advapi32 knows the first kind only: its handle is a structure without
 * events, and there is none for a GUID that stands for an event. So
 * WmiOpenBlock and WmiCloseBlock come here (tools/augment_sysrepl_office.py,
 * ADVAPI32_TRACE_REDIRECTS).
 *   - Opened for its events, a block is this file's own: any GUID, whether a
 *     provider has registered it yet or not, as on Windows XP. The caller's
 *     right to the GUID is checked where Windows 2000's advapi32 checks it, by
 *     its kernel's object of the GUID (IOCTL_WMI_OPEN_GUID). The events are
 *     registered for with WmiNotificationRegistration and wait in the block's
 *     queue from here on until WmiReceiveNotifications or WmiCloseBlock; and
 *     the handle is an event object signaled while there are any, as a program
 *     may wait for Windows XP's.
 *   - Everything else is Windows 2000's block, of which the GUID is noted: a
 *     Windows 2000 program may ask for all rights at once, which Windows XP
 *     refuses, and have the events as well. They are queued from its first
 *     WmiReceiveNotifications on -- registering for them earlier would ask
 *     drivers for events nobody takes.
 * Windows 2000's object of a GUID cannot be waited for and its type does not
 * know SYNCHRONIZE, the right to: asking for it would be refused, so it is not
 * passed on.
 *============================================================================*/
#include "excore.h"
#include "exadvapi_tracereader.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR nameOrOrdinal);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(LPVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPVOID security, DWORD creation,
                                                 DWORD attributes, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE device, DWORD ioControlCode, LPVOID input, DWORD inputBytes,
                                                     LPVOID output, DWORD outputBytes, DWORD *returned, LPVOID overlapped);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);

/* Windows 2000's advapi32. */
__declspec(dllimport) ULONG   WINAPI WmiQueryAllDataW(HANDLE block, ULONG *inOutBufferSize, PVOID outBuffer);
__declspec(dllimport) ULONG   WINAPI WmiQueryAllDataA(HANDLE block, ULONG *inOutBufferSize, PVOID outBuffer);
__declspec(dllimport) ULONG   WINAPI WmiQuerySingleInstanceW(HANDLE block, LPCWSTR instanceName, ULONG *inOutBufferSize,
                                                             PVOID outBuffer);
__declspec(dllimport) ULONG   WINAPI WmiQuerySingleInstanceA(HANDLE block, LPCSTR instanceName, ULONG *inOutBufferSize,
                                                             PVOID outBuffer);

/* WNODE_HEADER, its first 0x30 bytes the header of every block. */
typedef struct _WMI_NODE {
    ULONG     BufferSize;
    ULONG     ProviderId;
    ULONG     Version;
    ULONG     Linkage;                      /* bytes to the next one, 0 for the last     */
    ULONGLONG TimeStamp;
    EXTR_GUID Guid;
    ULONG     ClientContext;
    ULONG     Flags;
} WMI_NODE;

typedef void (WINAPI *WMI_EVENT_CALLBACK)(WMI_NODE *wnode, ULONG_PTR context);
__declspec(dllimport) ULONG   WINAPI WmiNotificationRegistrationW(const EXTR_GUID *guid, BOOLEAN enable, PVOID callback,
                                                                  ULONG_PTR context, ULONG flags);
__declspec(dllimport) ULONG   WINAPI WmiNotificationRegistrationA(const EXTR_GUID *guid, BOOLEAN enable, PVOID callback,
                                                                  ULONG_PTR context, ULONG flags);
#define WC_NOTIFICATION_CALLBACK_DIRECT     4u

#define WC_HEAP_ZERO_MEMORY                 0x00000008u
#define WC_INFINITE                         0xFFFFFFFFu
#define WC_ERROR_SUCCESS                    0u
#define WC_ERROR_INVALID_HANDLE             6u
#define WC_ERROR_NOT_ENOUGH_MEMORY          8u
#define WC_ERROR_INVALID_PARAMETER          87u
#define WC_ERROR_CALL_NOT_IMPLEMENTED       120u
#define WC_ERROR_INSUFFICIENT_BUFFER        122u

/* The rights to a GUID (wmistr.h): the last 12 bits are the GUID's own. */
#define WC_WMIGUID_NOTIFICATION             0x0004u
#define WC_WMIGUID_RIGHTS                   0x0FFFu
#define WC_SYNCHRONIZE                      0x00100000u

/* The kernel's object of a GUID, opened through \Device\WMIDataDevice. */
#define IOCTL_WMI_OPEN_GUID                 0x00224108u
#define WC_GENERIC_READ                     0x80000000u
#define WC_FILE_SHARE_READ_WRITE            3u
#define WC_OPEN_EXISTING                    3u
#define WC_INVALID_HANDLE_VALUE             ((HANDLE)(LONG_PTR)-1)
typedef struct _WC_UNICODE_STRING { USHORT Length, MaximumLength; PWSTR Buffer; } WC_UNICODE_STRING;
typedef struct _WC_OBJECT_ATTRIBUTES {
    ULONG              Length;
    HANDLE             RootDirectory;
    WC_UNICODE_STRING *ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor, SecurityQualityOfService;
} WC_OBJECT_ATTRIBUTES;
typedef struct _WC_OPEN_GUID_REQUEST {
    WC_OBJECT_ATTRIBUTES *ObjectAttributes;
    ULONG                 DesiredAccess;
    HANDLE                Handle;                       /* the answer */
} WC_OPEN_GUID_REQUEST;

#define BLOCKS_AT_ONCE                      0xFFFu
#define ALIGNED_TO_8(bytes)                 (((bytes) + 7u) & ~7u)

static void *Allocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), WC_HEAP_ZERO_MEMORY, bytes); }
static void Release(void *memory) { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }

/*============================================================================
 * Several blocks at once.
 *============================================================================*/
typedef struct _BLOCK_LIST {
    BOOL           Unicode;
    BOOL           SingleInstances;
    const HANDLE  *Handles;                 /* the caller's list                          */
    const void *const *InstanceNames;       /* and its names, LPCWSTR or LPCSTR           */
    ULONG          Count;
    ULONG         *InOutBufferSize;
    BYTE          *OutBuffer;
    ULONG          Error;
} BLOCK_LIST;

static ULONG QueryOneBlock(const BLOCK_LIST *list, ULONG index, ULONG *size, void *buffer)
{
    HANDLE block = list->Handles[index];
    if (!list->SingleInstances)
        return list->Unicode ? WmiQueryAllDataW(block, size, buffer) : WmiQueryAllDataA(block, size, buffer);
    return list->Unicode ? WmiQuerySingleInstanceW(block, (LPCWSTR)list->InstanceNames[index], size, buffer)
                         : WmiQuerySingleInstanceA(block, (LPCSTR)list->InstanceNames[index], size, buffer);
}

/* Reads the caller's memory: runs through ExCoreGuardedCall. */
static void __cdecl QueryBlockList(void *argument)
{
    BLOCK_LIST *list = (BLOCK_LIST *)argument;
    ULONG room = list->OutBuffer != NULL ? *list->InOutBufferSize : 0, bytes = 0, index;
    WMI_NODE *last = NULL;                  /* of those already in the buffer             */
    BOOL isTooSmall = FALSE;

    for (index = 0; index < list->Count; index++) {
        BOOL hasRoom = !isTooSmall && room > bytes;
        ULONG size = hasRoom ? room - bytes : 0;
        WMI_NODE *node = hasRoom ? (WMI_NODE *)(list->OutBuffer + bytes) : NULL;
        ULONG error = QueryOneBlock(list, index, &size, node);
        if (error == WC_ERROR_INSUFFICIENT_BUFFER) isTooSmall = TRUE;
        else if (error != WC_ERROR_SUCCESS) continue;           /* a block without an answer is left out */
        if (error == WC_ERROR_SUCCESS && node != NULL && size != 0) {
            if (last != NULL) last->Linkage = (ULONG)((BYTE *)node - (BYTE *)last);
            for (last = node; last->Linkage != 0; last = (WMI_NODE *)((BYTE *)last + last->Linkage)) ;
        }
        bytes += ALIGNED_TO_8(size);
    }
    *list->InOutBufferSize = bytes;
    list->Error = isTooSmall ? WC_ERROR_INSUFFICIENT_BUFFER : WC_ERROR_SUCCESS;
}

static ULONG QuerySeveral(BLOCK_LIST *list)
{
    ULONG exceptionCode;
    if (list->Count == 0 || list->Count > BLOCKS_AT_ONCE) {
        list->Error = WC_ERROR_INVALID_PARAMETER;
    } else {
        exceptionCode = ExCoreGuardedCall(QueryBlockList, list);
        if (exceptionCode != 0) list->Error = ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    }
    SetLastError(list->Error);
    return list->Error;
}

static ULONG QueryAllDataOfSeveral(BOOL unicode, const HANDLE *handles, ULONG count, ULONG *inOutBufferSize, PVOID outBuffer)
{
    BLOCK_LIST list;
    list.Unicode = unicode;
    list.SingleInstances = FALSE;
    list.Handles = handles;
    list.InstanceNames = NULL;
    list.Count = count;
    list.InOutBufferSize = inOutBufferSize;
    list.OutBuffer = (BYTE *)outBuffer;
    return QuerySeveral(&list);
}

ULONG WINAPI ExAdvapiWmiQueryAllDataMultipleW(const HANDLE *HandleList, ULONG HandleCount, ULONG *InOutBufferSize,
                                              PVOID OutBuffer)
{ return QueryAllDataOfSeveral(TRUE, HandleList, HandleCount, InOutBufferSize, OutBuffer); }

ULONG WINAPI ExAdvapiWmiQueryAllDataMultipleA(const HANDLE *HandleList, ULONG HandleCount, ULONG *InOutBufferSize,
                                              PVOID OutBuffer)
{ return QueryAllDataOfSeveral(FALSE, HandleList, HandleCount, InOutBufferSize, OutBuffer); }

static ULONG QueryInstancesOfSeveral(BOOL unicode, const HANDLE *handles, const void *const *instanceNames, ULONG count,
                                     ULONG *inOutBufferSize, PVOID outBuffer)
{
    BLOCK_LIST list;
    list.Unicode = unicode;
    list.SingleInstances = TRUE;
    list.Handles = handles;
    list.InstanceNames = instanceNames;
    list.Count = count;
    list.InOutBufferSize = inOutBufferSize;
    list.OutBuffer = (BYTE *)outBuffer;
    return QuerySeveral(&list);
}

ULONG WINAPI ExAdvapiWmiQuerySingleInstanceMultipleW(const HANDLE *HandleList, LPCWSTR *InstanceNames, ULONG HandleCount,
                                                     ULONG *InOutBufferSize, PVOID OutBuffer)
{ return QueryInstancesOfSeveral(TRUE, HandleList, (const void *const *)InstanceNames, HandleCount, InOutBufferSize, OutBuffer); }

ULONG WINAPI ExAdvapiWmiQuerySingleInstanceMultipleA(const HANDLE *HandleList, LPCSTR *InstanceNames, ULONG HandleCount,
                                                     ULONG *InOutBufferSize, PVOID OutBuffer)
{ return QueryInstancesOfSeveral(FALSE, HandleList, (const void *const *)InstanceNames, HandleCount, InOutBufferSize, OutBuffer); }

/*============================================================================
 * The opened blocks and the events waiting for them.
 *============================================================================*/
typedef enum _EVENT_FORM { EventsInUnicode = 0, EventsInAnsi, EventForms } EVENT_FORM;
#define QUEUED_BYTES_AT_MOST        0x10000u    /* of one block; what comes then is lost      */

typedef struct _WAITING_EVENT {
    struct _WAITING_EVENT *Next;
    ULONG    Bytes;
    WMI_NODE Node;                          /* BufferSize bytes                          */
} WAITING_EVENT;

typedef struct _EVENT_QUEUE {
    BOOL           IsRegistered;
    ULONG          Bytes;
    WAITING_EVENT *First, *Last;
} EVENT_QUEUE;

typedef struct _OPENED_BLOCK {
    struct _OPENED_BLOCK *Next;
    HANDLE      Handle;
    EXTR_GUID   Guid;
    BOOL        IsForEvents;                /* the handle is an event object of this file's */
    EVENT_QUEUE Queues[EventForms];
} OPENED_BLOCK;

/* A thread in WmiReceiveNotifications without an event. */
typedef struct _WAITING_THREAD {
    struct _WAITING_THREAD *Next;
    HANDLE EventArrived;
} WAITING_THREAD;

static LONG volatile   g_blockLock;         /* the lists below                           */
static OPENED_BLOCK   *g_openedBlocks;
static WAITING_THREAD *g_waitingThreads;
/* Held around the registration calls, which take a while; its waiters sleep. */
static LONG volatile   g_eventRegistrationLock;

typedef ULONG (WINAPI *PFN_WmiOpenBlock)(const EXTR_GUID *guid, ULONG desiredAccess, HANDLE *block);
typedef ULONG (WINAPI *PFN_WmiCloseBlock)(HANDLE block);
ULONG WINAPI ExAdvapiWmiOpenBlock(const EXTR_GUID *Guid, ULONG DesiredAccess, HANDLE *DataBlockHandle);
ULONG WINAPI ExAdvapiWmiCloseBlock(HANDLE DataBlockHandle);

/* With the lock held. */
static OPENED_BLOCK **FindBlock(HANDLE handle)
{
    OPENED_BLOCK **link;
    for (link = &g_openedBlocks; *link != NULL && (*link)->Handle != handle; link = &(*link)->Next) ;
    return link;
}

static void BlockEventArrived(const WMI_NODE *node, EVENT_FORM form)
{
    OPENED_BLOCK *block;
    const WAITING_THREAD *thread;
    ULONG served = 0, position;
    /* A copy for each block with this GUID. */
    for (;;) {
        WAITING_EVENT *event = (WAITING_EVENT *)Allocate(sizeof(*event) - sizeof(event->Node) + node->BufferSize);
        BOOL isTaken = FALSE;
        if (event == NULL) return;
        event->Bytes = node->BufferSize;
        ExtrCopy(&event->Node, node, node->BufferSize);
        ExSpinLockAcquire(&g_blockLock);
        position = 0;
        for (block = g_openedBlocks; block != NULL; block = block->Next)
            if (block->Queues[form].IsRegistered && ExtrSameGuid(&block->Guid, &node->Guid) && position++ == served) break;
        if (block != NULL) {
            EVENT_QUEUE *queue = &block->Queues[form];
            served++;
            if (queue->Bytes + event->Bytes <= QUEUED_BYTES_AT_MOST) {
                if (queue->First == NULL) queue->First = event;
                else queue->Last->Next = event;
                queue->Last = event;
                queue->Bytes += event->Bytes;
                if (block->IsForEvents) SetEvent(block->Handle);
                isTaken = TRUE;
            }
        }
        for (thread = g_waitingThreads; thread != NULL; thread = thread->Next) SetEvent(thread->EventArrived);
        ExSpinLockRelease(&g_blockLock);
        if (!isTaken) Release(event);
        if (block == NULL) return;
    }
}

static void WINAPI UnicodeEventArrived(WMI_NODE *wnode, ULONG_PTR context) { (void)context; BlockEventArrived(wnode, EventsInUnicode); }
static void WINAPI AnsiEventArrived(WMI_NODE *wnode, ULONG_PTR context) { (void)context; BlockEventArrived(wnode, EventsInAnsi); }

static ULONG RegisterForGuid(const EXTR_GUID *guid, EVENT_FORM form, BOOLEAN enable)
{
    return form == EventsInUnicode
           ? WmiNotificationRegistrationW(guid, enable, (PVOID)(ULONG_PTR)UnicodeEventArrived, 0, WC_NOTIFICATION_CALLBACK_DIRECT)
           : WmiNotificationRegistrationA(guid, enable, (PVOID)(ULONG_PTR)AnsiEventArrived, 0, WC_NOTIFICATION_CALLBACK_DIRECT);
}

/* With the lock held: how many blocks of the GUID get its events. Windows
   2000's advapi32 takes one registration of a callback for a GUID, which all
   of them share. */
static ULONG RegisteredBlocks(const EXTR_GUID *guid, EVENT_FORM form)
{
    const OPENED_BLOCK *block;
    ULONG count = 0;
    for (block = g_openedBlocks; block != NULL; block = block->Next)
        if (block->Queues[form].IsRegistered && ExtrSameGuid(&block->Guid, guid)) count++;
    return count;
}

/* From now on the block's events wait in its queue. */
static ULONG StartQueue(HANDLE handle, EVENT_FORM form)
{
    OPENED_BLOCK *block;
    EXTR_GUID guid;
    ULONG error = WC_ERROR_SUCCESS;
    BOOL isFirst = FALSE;
    ExSpinLockAcquire(&g_eventRegistrationLock);
    ExSpinLockAcquire(&g_blockLock);
    block = *FindBlock(handle);
    if (block == NULL) {
        error = WC_ERROR_INVALID_HANDLE;
    } else if (!block->Queues[form].IsRegistered) {
        guid = block->Guid;
        isFirst = RegisteredBlocks(&guid, form) == 0;
        block->Queues[form].IsRegistered = TRUE;
    }
    ExSpinLockRelease(&g_blockLock);
    if (isFirst) {
        error = RegisterForGuid(&guid, form, TRUE);
        if (error != WC_ERROR_SUCCESS) {
            ExSpinLockAcquire(&g_blockLock);
            block = *FindBlock(handle);
            if (block != NULL) block->Queues[form].IsRegistered = FALSE;
            ExSpinLockRelease(&g_blockLock);
        }
    }
    ExSpinLockRelease(&g_eventRegistrationLock);
    return error;
}

/* L"\\WmiGuid\\" and the GUID in the usual form. */
#define GUID_OBJECT_NAME_CHARACTERS 46u
static void NameGuidObject(WCHAR *name, const EXTR_GUID *guid)
{
    static const WCHAR kDirectory[] = { '\\','W','m','i','G','u','i','d','\\', 0 };
    static const char kDigits[] = "0123456789abcdef";
    ULONG index;
    int digit;
    for (index = 0; kDirectory[index] != 0; index++) *name++ = kDirectory[index];
    for (digit = 7; digit >= 0; digit--) *name++ = kDigits[(guid->Data1 >> (4 * digit)) & 15];
    *name++ = '-';
    for (digit = 3; digit >= 0; digit--) *name++ = kDigits[(guid->Data2 >> (4 * digit)) & 15];
    *name++ = '-';
    for (digit = 3; digit >= 0; digit--) *name++ = kDigits[(guid->Data3 >> (4 * digit)) & 15];
    *name++ = '-';
    for (index = 0; index < 8; index++) {
        if (index == 2) *name++ = '-';
        *name++ = kDigits[guid->Data4[index] >> 4];
        *name++ = kDigits[guid->Data4[index] & 15];
    }
    *name = 0;
}

/* May the caller open the GUID with these rights? Windows 2000's kernel says
   it when its object of the GUID is opened (WmipOpenKernelGuid). */
static ULONG CheckGuidAccess(const EXTR_GUID *guid, ULONG desiredAccess)
{
    static const WCHAR kDeviceName[] = { '\\','\\','.','\\','W','M','I','D','a','t','a','D','e','v','i','c','e', 0 };
    WCHAR objectName[GUID_OBJECT_NAME_CHARACTERS];
    WC_UNICODE_STRING name;
    WC_OBJECT_ATTRIBUTES attributes;
    WC_OPEN_GUID_REQUEST request;
    HANDLE device;
    ULONG error = WC_ERROR_SUCCESS;
    DWORD returned;

    NameGuidObject(objectName, guid);
    name.Buffer = objectName;
    name.Length = (USHORT)((GUID_OBJECT_NAME_CHARACTERS - 1) * sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(objectName);
    ExtrClear(&attributes, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &name;
    request.ObjectAttributes = &attributes;
    request.DesiredAccess = desiredAccess;
    request.Handle = NULL;
    device = CreateFileW(kDeviceName, WC_GENERIC_READ, WC_FILE_SHARE_READ_WRITE, NULL, WC_OPEN_EXISTING, 0, NULL);
    if (device == WC_INVALID_HANDLE_VALUE) return GetLastError();
    if (!DeviceIoControl(device, IOCTL_WMI_OPEN_GUID, &request, sizeof(request), &request, sizeof(request), &returned, NULL))
        error = GetLastError();
    else if (request.Handle != NULL) CloseHandle(request.Handle);
    CloseHandle(device);
    return error;
}

/* One WmiOpenBlock, for the part that runs under an exception handler. */
typedef struct _OPEN_CALL {
    const EXTR_GUID *Guid;                  /* the caller's */
    HANDLE          *DataBlockHandle;       /* the caller's */
    EXTR_GUID        GuidCopy;
    HANDLE           Handle;
} OPEN_CALL;
static void __cdecl TakeGuid(void *argument)
{
    OPEN_CALL *call = (OPEN_CALL *)argument;
    ExtrCopy(&call->GuidCopy, call->Guid, sizeof(call->GuidCopy));
    *call->DataBlockHandle = NULL;
}
static void __cdecl GiveHandle(void *argument)
{
    OPEN_CALL *call = (OPEN_CALL *)argument;
    *call->DataBlockHandle = call->Handle;
}

ULONG WINAPI ExAdvapiWmiOpenBlock(const EXTR_GUID *Guid, ULONG DesiredAccess, HANDLE *DataBlockHandle)
{
    static PFN_WmiOpenBlock native;         /* found once; the same whichever thread does */
    OPENED_BLOCK *block;
    OPEN_CALL call;
    ULONG error, exceptionCode, rights = DesiredAccess & ~WC_SYNCHRONIZE;
    BOOL isForEvents;
    if (rights == 0 && DesiredAccess != 0) rights = WC_WMIGUID_NOTIFICATION;   /* only to wait: for events */
    isForEvents = (rights & WC_WMIGUID_RIGHTS) == WC_WMIGUID_NOTIFICATION;
    if (Guid == NULL || DataBlockHandle == NULL) { SetLastError(WC_ERROR_INVALID_PARAMETER); return WC_ERROR_INVALID_PARAMETER; }
    call.Guid = Guid;
    call.DataBlockHandle = DataBlockHandle;
    call.Handle = NULL;
    exceptionCode = ExCoreGuardedCall(TakeGuid, &call);
    if (exceptionCode != 0) return ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    if (native == NULL)
        native = (PFN_WmiOpenBlock)ExtrNativeRoutine(EXTR_ALIAS_WMI_OPEN_BLOCK, "WmiOpenBlock", (FARPROC)ExAdvapiWmiOpenBlock);
    if (native == NULL) { SetLastError(WC_ERROR_CALL_NOT_IMPLEMENTED); return WC_ERROR_CALL_NOT_IMPLEMENTED; }
    if (!isForEvents) {
        error = native(&call.GuidCopy, rights, &call.Handle);
        if (error != WC_ERROR_SUCCESS) return error;
    } else {
        error = CheckGuidAccess(&call.GuidCopy, rights);
        if (error == WC_ERROR_SUCCESS && (call.Handle = CreateEventW(NULL, TRUE, FALSE, NULL)) == NULL) error = GetLastError();
        if (error != WC_ERROR_SUCCESS) { SetLastError(error); return error; }
    }
    block = (OPENED_BLOCK *)Allocate(sizeof(*block));
    if (block != NULL) {
        block->Handle = call.Handle;
        block->Guid = call.GuidCopy;
        block->IsForEvents = isForEvents;
        ExSpinLockAcquire(&g_blockLock);
        block->Next = g_openedBlocks;
        g_openedBlocks = block;
        ExSpinLockRelease(&g_blockLock);
        /* A registration that fails is tried again, and its error told, by
           WmiReceiveNotifications. */
        if (isForEvents) StartQueue(call.Handle, EventsInUnicode);
    } else if (isForEvents) {
        /* (Windows 2000's block is good without the note, for all but
           WmiReceiveNotifications.) */
        CloseHandle(call.Handle);
        SetLastError(WC_ERROR_NOT_ENOUGH_MEMORY);
        return WC_ERROR_NOT_ENOUGH_MEMORY;
    }
    exceptionCode = ExCoreGuardedCall(GiveHandle, &call);
    if (exceptionCode != 0) {
        ExAdvapiWmiCloseBlock(call.Handle);
        return ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    }
    SetLastError(WC_ERROR_SUCCESS);
    return WC_ERROR_SUCCESS;
}

static void ReleaseEvents(WAITING_EVENT *event)
{
    while (event != NULL) {
        WAITING_EVENT *next = event->Next;
        Release(event);
        event = next;
    }
}

ULONG WINAPI ExAdvapiWmiCloseBlock(HANDLE DataBlockHandle)
{
    static PFN_WmiCloseBlock native;        /* found once; the same whichever thread does */
    OPENED_BLOCK *block, **link;
    BOOL isForEvents;
    ULONG form;
    if (native == NULL)
        native = (PFN_WmiCloseBlock)ExtrNativeRoutine(EXTR_ALIAS_WMI_CLOSE_BLOCK, "WmiCloseBlock",
                                                      (FARPROC)ExAdvapiWmiCloseBlock);
    if (native == NULL) { SetLastError(WC_ERROR_CALL_NOT_IMPLEMENTED); return WC_ERROR_CALL_NOT_IMPLEMENTED; }
    ExSpinLockAcquire(&g_eventRegistrationLock);
    ExSpinLockAcquire(&g_blockLock);
    link = FindBlock(DataBlockHandle);
    block = *link;
    if (block != NULL) *link = block->Next;
    isForEvents = block != NULL && block->IsForEvents;
    ExSpinLockRelease(&g_blockLock);
    if (block != NULL) {
        for (form = 0; form < EventForms; form++) {
            if (!block->Queues[form].IsRegistered) continue;
            if (RegisteredBlocks(&block->Guid, (EVENT_FORM)form) == 0) RegisterForGuid(&block->Guid, (EVENT_FORM)form, FALSE);
            ReleaseEvents(block->Queues[form].First);
        }
        Release(block);
    }
    ExSpinLockRelease(&g_eventRegistrationLock);
    if (!isForEvents) return native(DataBlockHandle);
    CloseHandle(DataBlockHandle);
    SetLastError(WC_ERROR_SUCCESS);
    return WC_ERROR_SUCCESS;
}

/*============================================================================
 * WmiReceiveNotifications.
 *============================================================================*/
typedef struct _RECEIVE_CALL { const HANDLE *HandleList; ULONG HandleCount; HANDLE *Handles; } RECEIVE_CALL;
static void __cdecl CopyHandles(void *argument)
{
    RECEIVE_CALL *call = (RECEIVE_CALL *)argument;
    ULONG index;
    for (index = 0; index < call->HandleCount; index++) call->Handles[index] = call->HandleList[index];
}

/* With the lock held: everything that waits for the blocks, in the order of
   the list. */
static WAITING_EVENT *TakeEvents(const HANDLE *handles, ULONG count, EVENT_FORM form)
{
    WAITING_EVENT *first = NULL, *last = NULL;
    ULONG index;
    for (index = 0; index < count; index++) {
        OPENED_BLOCK *block = *FindBlock(handles[index]);
        EVENT_QUEUE *queue;
        if (block == NULL) continue;
        queue = &block->Queues[form];
        if (queue->First == NULL) continue;
        if (first == NULL) first = queue->First;
        else last->Next = queue->First;
        last = queue->Last;
        queue->First = queue->Last = NULL;
        queue->Bytes = 0;
        if (block->IsForEvents && block->Queues[EventsInUnicode].First == NULL && block->Queues[EventsInAnsi].First == NULL)
            ResetEvent(block->Handle);
    }
    return first;
}

static WAITING_EVENT *WaitForEvents(const HANDLE *handles, ULONG count, EVENT_FORM form, ULONG *error)
{
    WAITING_THREAD thread, **link;
    WAITING_EVENT *events;
    *error = WC_ERROR_SUCCESS;
    thread.EventArrived = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (thread.EventArrived == NULL) { *error = GetLastError(); return NULL; }
    ExSpinLockAcquire(&g_blockLock);
    thread.Next = g_waitingThreads;
    g_waitingThreads = &thread;
    while ((events = TakeEvents(handles, count, form)) == NULL) {
        ExSpinLockRelease(&g_blockLock);
        WaitForSingleObject(thread.EventArrived, WC_INFINITE);
        ExSpinLockAcquire(&g_blockLock);
    }
    for (link = &g_waitingThreads; *link != &thread; link = &(*link)->Next) ;
    *link = thread.Next;
    ExSpinLockRelease(&g_blockLock);
    CloseHandle(thread.EventArrived);
    return events;
}

static ULONG ReceiveEvents(const HANDLE *handleList, ULONG count, WMI_EVENT_CALLBACK callback, ULONG_PTR context, EVENT_FORM form)
{
    RECEIVE_CALL call;
    WAITING_EVENT *event, *next;
    ULONG error = WC_ERROR_SUCCESS, exceptionCode, index;
    if (count == 0 || count > 0x7FFFFFFFu / sizeof(HANDLE)) return WC_ERROR_INVALID_PARAMETER;
    call.HandleList = handleList;
    call.HandleCount = count;
    call.Handles = (HANDLE *)Allocate(count * sizeof(HANDLE));
    if (call.Handles == NULL) return WC_ERROR_NOT_ENOUGH_MEMORY;
    exceptionCode = ExCoreGuardedCall(CopyHandles, &call);
    if (exceptionCode != 0) error = ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    for (index = 0; index < count && error == WC_ERROR_SUCCESS; index++) error = StartQueue(call.Handles[index], form);
    if (error == WC_ERROR_SUCCESS) {
        for (event = WaitForEvents(call.Handles, count, form, &error); event != NULL; event = next) {
            next = event->Next;
            callback(&event->Node, context);
            Release(event);
        }
    }
    Release(call.Handles);
    return error;
}

ULONG WINAPI ExAdvapiWmiReceiveNotificationsW(ULONG HandleCount, const HANDLE *HandleList, WMI_EVENT_CALLBACK Callback,
                                              ULONG_PTR DeliveryContext)
{
    ULONG error = ReceiveEvents(HandleList, HandleCount, Callback, DeliveryContext, EventsInUnicode);
    SetLastError(error);
    return error;
}

ULONG WINAPI ExAdvapiWmiReceiveNotificationsA(ULONG HandleCount, const HANDLE *HandleList, WMI_EVENT_CALLBACK Callback,
                                              ULONG_PTR DeliveryContext)
{
    ULONG error = ReceiveEvents(HandleList, HandleCount, Callback, DeliveryContext, EventsInAnsi);
    SetLastError(error);
    return error;
}

/*============================================================================
 * WdmWmiServiceMain: Windows XP's service "Wmi" (77E2B4B2).
 *============================================================================*/
typedef struct _WC_SERVICE_STATUS {
    DWORD ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
} WC_SERVICE_STATUS;
typedef void (WINAPI *WC_HANDLER)(DWORD control);
__declspec(dllimport) HANDLE WINAPI RegisterServiceCtrlHandlerW(LPCWSTR serviceName, WC_HANDLER handler);
__declspec(dllimport) BOOL   WINAPI SetServiceStatus(HANDLE status, WC_SERVICE_STATUS *serviceStatus);

#define WC_SERVICE_WIN32_SHARE_PROCESS  0x20u
#define WC_SERVICE_ACCEPT_STOP          0x01u
#define WC_SERVICE_CONTROL_STOP         1u
#define WC_SERVICE_STOPPED              1u
#define WC_SERVICE_STOP_PENDING         3u
#define WC_SERVICE_RUNNING              4u

static WC_SERVICE_STATUS g_wmiServiceStatus;
static HANDLE            g_wmiServiceStatusHandle;
static HANDLE            g_wmiServiceStops;

static void ReportWmiServiceState(DWORD state)
{
    g_wmiServiceStatus.CurrentState = state;
    SetServiceStatus(g_wmiServiceStatusHandle, &g_wmiServiceStatus);
}

static void WINAPI WmiServiceControl(DWORD control)
{
    if (control != WC_SERVICE_CONTROL_STOP) { SetServiceStatus(g_wmiServiceStatusHandle, &g_wmiServiceStatus); return; }
    ReportWmiServiceState(WC_SERVICE_STOP_PENDING);
    SetEvent(g_wmiServiceStops);
}

VOID WINAPI ExAdvapiWdmWmiServiceMain(DWORD ArgumentCount, LPWSTR *Arguments)
{
    static const WCHAR kServiceName[] = { 'W','m','i', 0 };
    (void)ArgumentCount; (void)Arguments;
    ExtrClear(&g_wmiServiceStatus, sizeof(g_wmiServiceStatus));
    g_wmiServiceStatus.ServiceType = WC_SERVICE_WIN32_SHARE_PROCESS;
    g_wmiServiceStatus.ControlsAccepted = WC_SERVICE_ACCEPT_STOP;
    g_wmiServiceStops = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_wmiServiceStatusHandle = RegisterServiceCtrlHandlerW(kServiceName, WmiServiceControl);
    if (g_wmiServiceStatusHandle == NULL) return;
    ReportWmiServiceState(WC_SERVICE_RUNNING);
    if (g_wmiServiceStops != NULL) WaitForSingleObject(g_wmiServiceStops, WC_INFINITE);
    ReportWmiServiceState(WC_SERVICE_STOPPED);
}
