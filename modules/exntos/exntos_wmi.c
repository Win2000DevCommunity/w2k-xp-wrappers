/*============================================================================
 * exntos_wmi.c -- Windows XP's kernel-mode WMI consumer routines for Windows
 *                 2000, published in the kernel's export table by
 *                 exntos_exports.c:
 *                   IoWMIOpenBlock
 *                   IoWMIQueryAllData
 *                   IoWMISetNotificationCallback
 *                 (those that work on instances are in exntos_wmiquery.c)
 *                 and the kernel's end of the WMI bridge (include/exwmibridge.h
 *                 tells why Windows 2000's WMI service answers what Windows
 *                 XP's kernel answers itself).
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, reverse engineered with its
 * public symbols)
 * ---------------------------------------------------------------------------
 * IoWMIOpenBlock(Guid, DesiredAccess, &DataBlockObject): a WMI data block
 *   object for the GUID is created and a kernel handle opened to it, the
 *   object referenced through the handle with DesiredAccess, the handle
 *   closed; the caller lets the object go with ObDereferenceObject. A block
 *   no provider has registered is refused (STATUS_WMI_GUID_NOT_FOUND) --
 *   unless it is opened for its events (WMIGUID_NOTIFICATION): they arrive
 *   once a provider registers it.
 * IoWMIQueryAllData(DataBlockObject, &BufferSize, Buffer): every instance of
 *   the block, as a chain of WNODE_ALL_DATA structures. A NULL buffer or one
 *   smaller than 0x48 bytes is replaced by a 0x48-byte buffer of the
 *   routine's own, and the answer is then STATUS_BUFFER_TOO_SMALL with the
 *   size the data needs; when the data does not fit, STATUS_BUFFER_TOO_SMALL
 *   and the size it needs; a block marked internal answers
 *   STATUS_NOT_SUPPORTED; otherwise BufferSize receives the size of the data.
 * IoWMISetNotificationCallback(DataBlockObject, Callback, Context): the
 *   object's callback and its context, set under WMI's lock; NULL stops the
 *   calls. Each event of the block reaches Callback(Wnode, Context) at
 *   PASSIVE_LEVEL, in a system worker thread, while the object lives.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The data block object is an object of its own type, "WmiDataBlock",
 * created when the driver starts (ObCreateObjectType: Windows 2000's own
 * "WmiGuid" objects carry nothing but the GUID): its body keeps the GUID, the
 * access asked for, and the callback; its delete procedure -- the last
 * ObDereferenceObject of its driver -- ends the callback. Objects are created
 * and opened exactly as Windows XP opens its own (a kernel handle,
 * referenced, closed).
 *
 * Whether a block is registered (for an open of its data) and a query are
 * handed to the bridge (the ExSvcHost service) as an EXWMIBRIDGE_CHECK_BLOCK
 * or EXWMIBRIDGE_QUERY_ALL_DATA request and the caller waits for the answer --
 * Windows 2000's WMI service's answer, through advapi32's WmiQueryAllData --
 * at most EXN_WMI_QUERY_TIMEOUT. With no bridge connected (before the
 * service starts, or after it stopped) the block has no provider any
 * Windows 2000 component can reach, and the query answers
 * STATUS_WMI_GUID_NOT_FOUND, Windows XP's answer for a block nobody
 * provides.
 *
 * A callback subscribes its block: the first object of a GUID with a
 * callback asks the bridge to subscribe (EXWMIBRIDGE_SUBSCRIBE), the last one
 * going asks it to unsubscribe; a bridge that connects is asked to subscribe
 * to every block a callback waits for. Each event the bridge forwards
 * (IOCTL_EXWMIBRIDGE_EVENT) is delivered by a system work item to every
 * object of its GUID that still has a callback, each object referenced for
 * the call.
 *
 * LOCKS
 * -----
 * g_consumerMutex (a kernel mutex, PASSIVE_LEVEL): the objects with a
 *   callback (g_subscribers) and every object's Callback / Context.
 * g_bridgeLock (a spin lock, DISPATCH_LEVEL): the request queues, the
 *   bridge's file object and its pending NEXT request -- the I/O manager may
 *   cancel that request at DISPATCH_LEVEL.
 * The mutex is never acquired with the spin lock held.
 *============================================================================*/
#include "exntos.h"
#include "exwmibridge.h"

#define WMIGUID_NOTIFICATION            0x0004UL

#define WNODE_HEADER_BYTES              0x30        /* sizeof(WNODE_HEADER)                    */
#define WNODE_FLAGS_OFFSET              0x2C        /* WNODE_HEADER.Flags                      */
#define WNODE_FLAG_INTERNAL             0x00000100UL
#define XP_QUERY_SMALLEST_BUFFER        0x48        /* below it, IoWMIQueryAllData uses its own */

#define STATUS_PENDING                  ((NTSTATUS)0x00000103L)
#define STATUS_TIMEOUT                  ((NTSTATUS)0x00000102L)
#define STATUS_CANCELLED                ((NTSTATUS)0xC0000120L)
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#define STATUS_NOT_SUPPORTED            ((NTSTATUS)0xC00000BBL)
#define STATUS_DEVICE_BUSY              ((NTSTATUS)0x80000011L)
#define STATUS_PRIVILEGE_NOT_HELD       ((NTSTATUS)0xC0000061L)
#define STATUS_IO_TIMEOUT               ((NTSTATUS)0xC00000B5L)
#define STATUS_OBJECT_TYPE_MISMATCH     ((NTSTATUS)0xC0000024L)
#define STATUS_WMI_GUID_NOT_FOUND       ((NTSTATUS)0xC0000295L)

#define SE_TCB_PRIVILEGE                7
#define EXN_WMI_POOL_TAG                0x6D576E45UL    /* "EnWm" */

/* How long a query waits for the WMI service's answer: 120 seconds (the
   kernel's relative times are negative, in 100-nanosecond units). */
#define EXN_WMI_QUERY_TIMEOUT           (-120LL * 10 * 1000 * 1000)

typedef void (__stdcall *WMI_NOTIFICATION_CALLBACK)(PVOID wnode, PVOID context);

/*----------------------------------------------------------------------------
 * The data block object's body.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_WMI_DATA_BLOCK {
    EXWMIBRIDGE_GUID          Guid;
    ULONG                     DesiredAccess;
    WMI_NOTIFICATION_CALLBACK Callback;          /* g_consumerMutex             */
    PVOID                     CallbackContext;   /* g_consumerMutex             */
    LIST_ENTRY                SubscriberLink;    /* in g_subscribers: Subscribed */
    BOOLEAN                   Subscribed;
} EXN_WMI_DATA_BLOCK;

/*----------------------------------------------------------------------------
 * A request for the bridge.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_WMI_REQUEST {
    LIST_ENTRY       Link;              /* in g_waitingRequests or g_takenRequests    */
    BOOLEAN          Queued;            /* in one of the lists (g_bridgeLock)         */
    ULONG            Id;
    ULONG            Kind;              /* EXWMIBRIDGE_QUERY_ALL_DATA, ...            */
    EXWMIBRIDGE_GUID Guid;
    ULONG            BufferSize;
    UCHAR           *Input;             /* nonpaged pool, InputSize bytes: an EXWMIBRIDGE_OPERATION */
    ULONG            InputSize;
    KEVENT           Answered;          /* queries: the answer (or its failure) is in */
    NTSTATUS         Status;
    ULONG            RequiredSize;
    ULONG            DataSize;
    UCHAR           *Data;              /* pool, DataSize bytes                       */
} EXN_WMI_REQUEST;

/* An event on its way to the callbacks. */
typedef struct _EXN_WMI_EVENT {
    WORK_QUEUE_ITEM  WorkItem;
    EXWMIBRIDGE_GUID Guid;
    ULONG            WnodeSize;
    UCHAR            Wnode[1];          /* WnodeSize bytes */
} EXN_WMI_EVENT;

static PVOID      g_dataBlockType;      /* POBJECT_TYPE "WmiDataBlock"  */
static KMUTEX     g_consumerMutex;
static LIST_ENTRY g_subscribers;        /* EXN_WMI_DATA_BLOCK.SubscriberLink */

static KSPIN_LOCK g_bridgeLock;
static LIST_ENTRY g_waitingRequests;    /* not yet handed to the bridge */
static LIST_ENTRY g_takenRequests;      /* handed over, answer awaited  */
static PVOID      g_bridgeFileObject;   /* the bridge's open device     */
static PVOID      g_pendingNextIrp;     /* its NEXT, while nothing waits */
static ULONG      g_nextRequestId = 1;

static BOOLEAN GuidsEqual(const EXWMIBRIDGE_GUID *left, const EXWMIBRIDGE_GUID *right)
{
    const ULONG *a = (const ULONG *)left, *b = (const ULONG *)right;
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

/*----------------------------------------------------------------------------
 * IRP fields this file uses (x86, the same on Windows 2000 and XP).
 *--------------------------------------------------------------------------*/
#define IRP_CANCEL                      0x24    /* BOOLEAN Cancel                   */
#define IRP_CANCEL_IRQL                 0x25    /* KIRQL CancelIrql                 */
#define IRP_CANCEL_ROUTINE              0x38    /* PDRIVER_CANCEL CancelRoutine     */
#define STACK_CONTROL                   0x03    /* IO_STACK_LOCATION.Control        */
#define SL_PENDING_RETURNED             0x01

typedef void (__stdcall *DRIVER_CANCEL)(PVOID deviceObject, PVOID irp);

static UCHAR *CurrentStackOf(PVOID irp) { return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION); }

static DRIVER_CANCEL SetCancelRoutine(PVOID irp, DRIVER_CANCEL routine)
{
    return (DRIVER_CANCEL)InterlockedExchange((volatile LONG *)((UCHAR *)irp + IRP_CANCEL_ROUTINE), (LONG)routine);
}

static void CompleteIrp(PVOID irp, NTSTATUS status, ULONG information)
{
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = information;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
}

/*----------------------------------------------------------------------------
 * Requests.
 *--------------------------------------------------------------------------*/
static EXN_WMI_REQUEST *NewRequest(ULONG kind, const EXWMIBRIDGE_GUID *guid, ULONG bufferSize)
{
    EXN_WMI_REQUEST *request = (EXN_WMI_REQUEST *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*request),
                                                                       EXN_WMI_POOL_TAG);
    if (request == NULL) return NULL;
    memset(request, 0, sizeof(*request));
    request->Kind = kind;
    request->Guid = *guid;
    request->BufferSize = bufferSize;
    KeInitializeEvent(&request->Answered, NotificationEvent, FALSE);
    return request;
}

static void FreeRequest(EXN_WMI_REQUEST *request)
{
    if (request->Data != NULL) ExFreePool(request->Data);
    if (request->Input != NULL) ExFreePool(request->Input);
    ExFreePool(request);
}

/* Does a request await the bridge's answer (queries and operations), or is it
   finished once handed over (subscriptions)? */
static BOOLEAN RequestAwaitsAnswer(const EXN_WMI_REQUEST *request)
{
    return request->Kind != EXWMIBRIDGE_SUBSCRIBE && request->Kind != EXWMIBRIDGE_UNSUBSCRIBE;
}

/* Fill the bridge's NEXT with `request` and complete it. A subscription is
   finished once handed over; a query moves to g_takenRequests (done by the
   caller, under g_bridgeLock). */
static void HandRequestToBridge(PVOID nextIrp, const EXN_WMI_REQUEST *request)
{
    EXWMIBRIDGE_REQUEST *out = *(EXWMIBRIDGE_REQUEST **)((UCHAR *)nextIrp + IRP_SYSTEM_BUFFER);
    out->RequestId = request->Id;
    out->Kind = request->Kind;
    out->Guid = request->Guid;
    out->BufferSize = request->BufferSize;
    out->InputSize = request->InputSize;
    CompleteIrp(nextIrp, STATUS_SUCCESS, sizeof(*out));
}

/* Queue a request for the bridge -- straight into its pending NEXT when it
   waits for one. FALSE when no bridge is connected (the request is not
   queued). */
static BOOLEAN QueueRequest(EXN_WMI_REQUEST *request)
{
    PVOID nextIrp = NULL;
    KIRQL oldIrql = KfAcquireSpinLock(&g_bridgeLock);
    if (g_bridgeFileObject == NULL) {
        KfReleaseSpinLock(&g_bridgeLock, oldIrql);
        return FALSE;
    }
    request->Id = g_nextRequestId++;
    if (g_nextRequestId == 0) g_nextRequestId = 1;
    if (g_pendingNextIrp != NULL && SetCancelRoutine(g_pendingNextIrp, NULL) != NULL) {
        /* The bridge waits: this request is its answer. (A NEXT whose cancel
           routine is already running is left to it; the request queues.) */
        nextIrp = g_pendingNextIrp;
        g_pendingNextIrp = NULL;
    }
    if (nextIrp != NULL && !RequestAwaitsAnswer(request)) {
        KfReleaseSpinLock(&g_bridgeLock, oldIrql);
        HandRequestToBridge(nextIrp, request);
        FreeRequest(request);
        return TRUE;
    }
    InsertTailList(nextIrp != NULL ? &g_takenRequests : &g_waitingRequests, &request->Link);
    request->Queued = TRUE;
    KfReleaseSpinLock(&g_bridgeLock, oldIrql);
    if (nextIrp != NULL) HandRequestToBridge(nextIrp, request);
    return TRUE;
}

/* Subscriptions are told to a connected bridge only; one that connects later
   is told them all (SubscribeNewBridge). */
static void NotifyBridgeOfSubscription(ULONG kind, const EXWMIBRIDGE_GUID *guid)
{
    EXN_WMI_REQUEST *request = NewRequest(kind, guid, 0);
    if (request != NULL && !QueueRequest(request)) FreeRequest(request);
}

/*----------------------------------------------------------------------------
 * The data block object type.
 *--------------------------------------------------------------------------*/
/* Is another object of `guid` subscribed? (g_consumerMutex held.) */
static BOOLEAN GuidHasSubscriber(const EXWMIBRIDGE_GUID *guid, const EXN_WMI_DATA_BLOCK *except)
{
    LIST_ENTRY *entry;
    for (entry = g_subscribers.Flink; entry != &g_subscribers; entry = entry->Flink) {
        EXN_WMI_DATA_BLOCK *block = CONTAINING_RECORD(entry, EXN_WMI_DATA_BLOCK, SubscriberLink);
        if (block != except && GuidsEqual(&block->Guid, guid)) return TRUE;
    }
    return FALSE;
}

/* Take an object off the subscribers; TRUE when it was the last of its GUID
   (g_consumerMutex held). */
static BOOLEAN Unsubscribe(EXN_WMI_DATA_BLOCK *block)
{
    if (!block->Subscribed) return FALSE;
    RemoveEntryList(&block->SubscriberLink);
    block->Subscribed = FALSE;
    return !GuidHasSubscriber(&block->Guid, NULL);
}

/* The type's delete procedure: the object's last reference is gone. */
static void __stdcall DeleteDataBlock(PVOID object)
{
    EXN_WMI_DATA_BLOCK *block = (EXN_WMI_DATA_BLOCK *)object;
    BOOLEAN lastOfGuid;
    KeWaitForSingleObject(&g_consumerMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    block->Callback = NULL;
    block->CallbackContext = NULL;
    lastOfGuid = Unsubscribe(block);
    KeReleaseMutex(&g_consumerMutex, FALSE);
    if (lastOfGuid) NotifyBridgeOfSubscription(EXWMIBRIDGE_UNSUBSCRIBE, &block->Guid);
}

void ExnStartWmiConsumer(void)
{
    static const WCHAR typeName[] = { 'W','m','i','D','a','t','a','B','l','o','c','k', 0 };
    OBJECT_TYPE_INITIALIZER initializer;
    UNICODE_STRING name;

    KeInitializeMutex(&g_consumerMutex, 0);
    InitializeListHead(&g_subscribers);
    g_bridgeLock = 0;
    InitializeListHead(&g_waitingRequests);
    InitializeListHead(&g_takenRequests);

    memset(&initializer, 0, sizeof(initializer));
    initializer.Length = sizeof(initializer);
    initializer.InvalidAttributes = OBJ_OPENLINK;
    /* WMI's access rights, mapped and bounded as Windows 2000's own WmiGuid
       type maps and bounds them. */
    initializer.GenericMapping.GenericRead = WMI_GENERIC_READ_MAPPING;
    initializer.GenericMapping.GenericWrite = WMI_GENERIC_WRITE_MAPPING;
    initializer.GenericMapping.GenericExecute = WMI_GENERIC_EXECUTE_MAPPING;
    initializer.GenericMapping.GenericAll = WMI_GENERIC_ALL_MAPPING;
    initializer.ValidAccessMask = WMI_VALID_ACCESS_MASK;
    initializer.PoolType = NONPAGED_POOL;
    initializer.DefaultNonPagedPoolCharge = sizeof(EXN_WMI_DATA_BLOCK);
    initializer.DeleteProcedure = (PVOID)DeleteDataBlock;
    name.Buffer = (WCHAR *)typeName;
    name.Length = (USHORT)(sizeof(typeName) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(typeName);
    if (!NT_SUCCESS(ObCreateObjectType(&name, &initializer, NULL, &g_dataBlockType))) g_dataBlockType = NULL;
}

/*----------------------------------------------------------------------------
 * A question for the bridge, answered by Windows 2000's WMI service.
 *--------------------------------------------------------------------------*/
static void AwaitAnswer(EXN_WMI_REQUEST *request);

/* Queue a request that awaits an answer and wait for it; `input` (nonpaged
   pool, NULL for a query of a whole block) goes with it. The answered
   request is returned through *answered (the caller frees it) when wanted;
   the status is the answer's -- or STATUS_WMI_GUID_NOT_FOUND with no bridge,
   which is what no registration authority means for a block. */
static NTSTATUS AskBridge(ULONG kind, const void *guid, ULONG bufferSize, UCHAR *input, ULONG inputSize,
                          EXN_WMI_REQUEST **answered)
{
    EXN_WMI_REQUEST *request = NewRequest(kind, (const EXWMIBRIDGE_GUID *)guid, bufferSize);
    NTSTATUS status;
    if (answered != NULL) *answered = NULL;
    if (request == NULL) {
        if (input != NULL) ExFreePool(input);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    request->Input = input;                                 /* freed with the request */
    request->InputSize = inputSize;
    if (!QueueRequest(request)) {
        FreeRequest(request);
        return STATUS_WMI_GUID_NOT_FOUND;
    }
    AwaitAnswer(request);
    status = request->Status;
    if (answered != NULL) *answered = request;
    else FreeRequest(request);
    return status;
}

/*----------------------------------------------------------------------------
 * IoWMIOpenBlock.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnWmiOpenBlock(const void *guid, ULONG desiredAccess, PVOID *dataBlockObject)
{
    OBJECT_ATTRIBUTES attributes;
    EXN_WMI_DATA_BLOCK *block;
    HANDLE handle;
    PVOID referenced = NULL;
    NTSTATUS status;

    if (g_dataBlockType == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    if ((desiredAccess & WMIGUID_NOTIFICATION) == 0) {
        /* Opened for its data: Windows XP refuses a block nobody registered
           (STATUS_WMI_GUID_NOT_FOUND); Windows 2000's registrations are the
           WMI service's. */
        status = AskBridge(EXWMIBRIDGE_CHECK_BLOCK, guid, 0, NULL, 0, NULL);
        if (!NT_SUCCESS(status)) return status;
    }
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.Attributes = OBJ_KERNEL_HANDLE;
    status = ObCreateObject(KERNEL_MODE, g_dataBlockType, &attributes, KERNEL_MODE, NULL, sizeof(*block), 0, 0,
                            (PVOID *)&block);
    if (!NT_SUCCESS(status)) return status;
    memset(block, 0, sizeof(*block));
    memcpy(&block->Guid, guid, sizeof(block->Guid));
    block->DesiredAccess = desiredAccess;
    block->SubscriberLink.Flink = block->SubscriberLink.Blink = &block->SubscriberLink;

    /* The kernel handle Windows XP opens, then the object referenced through
       it, then the handle closed: the reference is the caller's. (A failed
       insertion has let the new object go.) */
    status = ObInsertObject(block, NULL, desiredAccess, 0, NULL, &handle);
    if (!NT_SUCCESS(status)) return status;
    status = ObReferenceObjectByHandle(handle, desiredAccess, g_dataBlockType, KERNEL_MODE, &referenced, NULL);
    ZwClose(handle);
    *dataBlockObject = NT_SUCCESS(status) ? referenced : NULL;
    return status;
}

/*----------------------------------------------------------------------------
 * IoWMISetNotificationCallback.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnWmiSetNotificationCallback(PVOID object, PVOID callback, PVOID context)
{
    EXN_WMI_DATA_BLOCK *block = (EXN_WMI_DATA_BLOCK *)object;
    BOOLEAN subscribeGuid = FALSE, unsubscribeGuid = FALSE;

    if (g_dataBlockType == NULL || ExnObjectTypeOf(object) != g_dataBlockType) return STATUS_OBJECT_TYPE_MISMATCH;
    KeWaitForSingleObject(&g_consumerMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    block->Callback = (WMI_NOTIFICATION_CALLBACK)callback;
    block->CallbackContext = context;
    if (callback != NULL && !block->Subscribed) {
        subscribeGuid = !GuidHasSubscriber(&block->Guid, NULL);
        InsertTailList(&g_subscribers, &block->SubscriberLink);
        block->Subscribed = TRUE;
    } else if (callback == NULL) {
        unsubscribeGuid = Unsubscribe(block);
    }
    KeReleaseMutex(&g_consumerMutex, FALSE);
    if (subscribeGuid) NotifyBridgeOfSubscription(EXWMIBRIDGE_SUBSCRIBE, &block->Guid);
    if (unsubscribeGuid) NotifyBridgeOfSubscription(EXWMIBRIDGE_UNSUBSCRIBE, &block->Guid);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * IoWMIQueryAllData.
 *--------------------------------------------------------------------------*/
/* Wait for a queued query's answer. On a timeout the request is taken back
   if it is still queued; if the bridge's answer is being stored right then,
   that answer is awaited instead. */
static void AwaitAnswer(EXN_WMI_REQUEST *request)
{
    LONGLONG timeout = EXN_WMI_QUERY_TIMEOUT;
    if (KeWaitForSingleObject(&request->Answered, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, &timeout) ==
        STATUS_TIMEOUT) {
        BOOLEAN takenBack = FALSE;
        KIRQL oldIrql = KfAcquireSpinLock(&g_bridgeLock);
        if (request->Queued) {
            RemoveEntryList(&request->Link);
            request->Queued = FALSE;
            takenBack = TRUE;
        }
        KfReleaseSpinLock(&g_bridgeLock, oldIrql);
        if (takenBack) {
            request->Status = STATUS_IO_TIMEOUT;
            return;
        }
        KeWaitForSingleObject(&request->Answered, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    }
}

NTSTATUS __stdcall ExnWmiQueryAllData(PVOID dataBlockObject, ULONG *inOutBufferSize, PVOID outBuffer)
{
    EXN_WMI_DATA_BLOCK *block = (EXN_WMI_DATA_BLOCK *)dataBlockObject;
    ULONG callerSize = *inOutBufferSize;
    BOOLEAN ownBuffer = outBuffer == NULL || callerSize < XP_QUERY_SMALLEST_BUFFER;
    EXN_WMI_REQUEST *request;
    NTSTATUS status;

    status = AskBridge(EXWMIBRIDGE_QUERY_ALL_DATA, &block->Guid, ownBuffer ? XP_QUERY_SMALLEST_BUFFER : callerSize,
                       NULL, 0, &request);
    if (request == NULL) return status;
    if (status == STATUS_BUFFER_TOO_SMALL) {
        *inOutBufferSize = request->RequiredSize;
    } else if (NT_SUCCESS(status)) {
        if (request->DataSize >= WNODE_HEADER_BYTES &&
            (*(ULONG *)(request->Data + WNODE_FLAGS_OFFSET) & WNODE_FLAG_INTERNAL) != 0) {
            status = STATUS_NOT_SUPPORTED;
        } else {
            *inOutBufferSize = request->DataSize;
            if (ownBuffer) status = STATUS_BUFFER_TOO_SMALL;           /* the size is the answer */
            else memcpy(outBuffer, request->Data, request->DataSize);
        }
    }
    FreeRequest(request);
    return status;
}

/*----------------------------------------------------------------------------
 * The questions of exntos_wmiquery.c.
 *--------------------------------------------------------------------------*/
/* The operation as the bridge takes it: the header, the instance's name with
   a NUL, the data. */
static UCHAR *MakeOperationInput(const EXN_WMI_QUESTION *question, ULONG *inputSize)
{
    const UNICODE_STRING *name = question->InstanceName;
    ULONG nameBytes = name->Length & ~1UL;
    EXWMIBRIDGE_OPERATION *operation;
    UCHAR *input;

    if (question->DataSize > EXWMIBRIDGE_MAXIMUM_DATA) return NULL;
    *inputSize = sizeof(*operation) + nameBytes + sizeof(WCHAR) + question->DataSize;
    input = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, *inputSize, EXN_WMI_POOL_TAG);
    if (input == NULL) return NULL;
    operation = (EXWMIBRIDGE_OPERATION *)input;
    operation->Version = question->Version;
    operation->ItemOrMethod = question->ItemOrMethod;
    operation->InstanceNameSize = nameBytes + sizeof(WCHAR);
    operation->DataSize = question->DataSize;
    memcpy(input + sizeof(*operation), name->Buffer, nameBytes);
    *(WCHAR *)(input + sizeof(*operation) + nameBytes) = 0;
    if (question->DataSize != 0)
        memcpy(input + sizeof(*operation) + operation->InstanceNameSize, question->Data, question->DataSize);
    return input;
}

NTSTATUS ExnAskWmiService(const EXN_WMI_QUESTION *question, EXN_WMI_REPLY *reply)
{
    const EXN_WMI_DATA_BLOCK *block = (const EXN_WMI_DATA_BLOCK *)question->DataBlockObject;
    EXN_WMI_REQUEST *request;
    UCHAR *input = NULL;
    ULONG inputSize = 0;
    NTSTATUS status;

    memset(reply, 0, sizeof(*reply));
    if (g_dataBlockType == NULL || ExnObjectTypeOf(block) != g_dataBlockType) return STATUS_OBJECT_TYPE_MISMATCH;
    if (question->InstanceName != NULL) {
        input = MakeOperationInput(question, &inputSize);
        if (input == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = AskBridge(question->Kind, &block->Guid, question->AnswerSize, input, inputSize, &request);
    if (request == NULL) return status;
    reply->RequiredSize = request->RequiredSize;
    if (NT_SUCCESS(status)) {
        reply->Data = request->Data;                        /* the caller's now */
        reply->DataSize = request->DataSize;
        request->Data = NULL;
    }
    FreeRequest(request);
    return status;
}

/*----------------------------------------------------------------------------
 * Events: a work item calls the callbacks.
 *--------------------------------------------------------------------------*/
#define MAXIMUM_CALLBACKS_PER_PASS  32
#define OBJECT_HEADER_POINTER_COUNT 0x00        /* OBJECT_HEADER.PointerCount (x86) */

/* Windows XP's ObReferenceObjectSafe, which Windows 2000's kernel does not
   export: one more reference to an object -- unless its last reference is
   already gone and its delete procedure is about to unlink it, in which case
   it is left alone. (Windows XP's event delivery references each consumer's
   object so; a plain reference would bring a dying object back.) */
static BOOLEAN ReferenceObjectUnlessDeleting(PVOID object)
{
    volatile LONG *pointerCount = (volatile LONG *)((UCHAR *)object - OBJECT_HEADER_BODY +
                                                    OBJECT_HEADER_POINTER_COUNT);
    LONG count = *pointerCount;
    while (count > 0) {
        LONG previous = InterlockedCompareExchange(pointerCount, count + 1, count);
        if (previous == count) return TRUE;
        count = previous;
    }
    return FALSE;
}

static void __stdcall DeliverEvent(PVOID parameter)
{
    EXN_WMI_EVENT *event = (EXN_WMI_EVENT *)parameter;
    EXN_WMI_DATA_BLOCK *blocks[MAXIMUM_CALLBACKS_PER_PASS];
    ULONG count = 0, index;
    LIST_ENTRY *entry;

    /* The objects of the GUID with a callback, each referenced so that it
       outlives the call. */
    KeWaitForSingleObject(&g_consumerMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    for (entry = g_subscribers.Flink; entry != &g_subscribers && count < MAXIMUM_CALLBACKS_PER_PASS;
         entry = entry->Flink) {
        EXN_WMI_DATA_BLOCK *block = CONTAINING_RECORD(entry, EXN_WMI_DATA_BLOCK, SubscriberLink);
        if (!GuidsEqual(&block->Guid, &event->Guid)) continue;
        if (ReferenceObjectUnlessDeleting(block)) blocks[count++] = block;
    }
    KeReleaseMutex(&g_consumerMutex, FALSE);

    for (index = 0; index < count; index++) {
        WMI_NOTIFICATION_CALLBACK callback;
        PVOID context;
        /* The callback as it is now: one set to NULL meanwhile is not called. */
        KeWaitForSingleObject(&g_consumerMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        callback = blocks[index]->Callback;
        context = blocks[index]->CallbackContext;
        KeReleaseMutex(&g_consumerMutex, FALSE);
        if (callback != NULL) callback(event->Wnode, context);
        ObfDereferenceObject(blocks[index]);
    }
    ExFreePool(event);
}

/*----------------------------------------------------------------------------
 * The bridge's requests.
 *--------------------------------------------------------------------------*/
static void __stdcall CancelNext(PVOID deviceObject, PVOID irp)
{
    KIRQL oldIrql;
    (void)deviceObject;
    IoReleaseCancelSpinLock(*((KIRQL *)irp + IRP_CANCEL_IRQL));
    oldIrql = KfAcquireSpinLock(&g_bridgeLock);
    if (g_pendingNextIrp == irp) g_pendingNextIrp = NULL;
    KfReleaseSpinLock(&g_bridgeLock, oldIrql);
    CompleteIrp(irp, STATUS_CANCELLED, 0);
}

/* A new bridge (already in g_bridgeFileObject): every subscribed GUID, once,
   as a request to subscribe. */
static void SubscribeNewBridge(void)
{
    EXWMIBRIDGE_GUID guids[MAXIMUM_CALLBACKS_PER_PASS];
    ULONG count = 0, index;
    LIST_ENTRY *entry;

    KeWaitForSingleObject(&g_consumerMutex, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    for (entry = g_subscribers.Flink; entry != &g_subscribers && count < MAXIMUM_CALLBACKS_PER_PASS;
         entry = entry->Flink) {
        EXN_WMI_DATA_BLOCK *block = CONTAINING_RECORD(entry, EXN_WMI_DATA_BLOCK, SubscriberLink);
        for (index = 0; index < count && !GuidsEqual(&guids[index], &block->Guid); index++) {}
        if (index == count) guids[count++] = block->Guid;
    }
    KeReleaseMutex(&g_consumerMutex, FALSE);
    for (index = 0; index < count; index++) NotifyBridgeOfSubscription(EXWMIBRIDGE_SUBSCRIBE, &guids[index]);
}

static NTSTATUS BridgeNext(PVOID irp, PVOID fileObject, ULONG outputLength)
{
    EXN_WMI_REQUEST *request = NULL;
    BOOLEAN newlyConnected;
    KIRQL oldIrql;

    if (outputLength < sizeof(EXWMIBRIDGE_REQUEST)) {
        CompleteIrp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        return STATUS_BUFFER_TOO_SMALL;
    }
    /* The first NEXT of a file object while no bridge is connected makes it
       the bridge. */
    oldIrql = KfAcquireSpinLock(&g_bridgeLock);
    newlyConnected = g_bridgeFileObject == NULL;
    if (newlyConnected) g_bridgeFileObject = fileObject;
    KfReleaseSpinLock(&g_bridgeLock, oldIrql);
    if (newlyConnected) SubscribeNewBridge();

    oldIrql = KfAcquireSpinLock(&g_bridgeLock);
    if (g_bridgeFileObject != fileObject || g_pendingNextIrp != NULL) {
        /* Another bridge is connected, or this one already waits. */
        KfReleaseSpinLock(&g_bridgeLock, oldIrql);
        CompleteIrp(irp, STATUS_DEVICE_BUSY, 0);
        return STATUS_DEVICE_BUSY;
    }
    if (!IsListEmpty(&g_waitingRequests)) {
        request = CONTAINING_RECORD(g_waitingRequests.Flink, EXN_WMI_REQUEST, Link);
        RemoveEntryList(&request->Link);
        if (RequestAwaitsAnswer(request)) {
            InsertTailList(&g_takenRequests, &request->Link);
        } else {
            request->Queued = FALSE;
        }
        KfReleaseSpinLock(&g_bridgeLock, oldIrql);
        HandRequestToBridge(irp, request);
        if (!RequestAwaitsAnswer(request)) FreeRequest(request);
        return STATUS_SUCCESS;
    }

    /* Nothing yet: the request waits, cancellable (its thread may end). */
    SetCancelRoutine(irp, CancelNext);
    if (*((BOOLEAN *)irp + IRP_CANCEL) && SetCancelRoutine(irp, NULL) != NULL) {
        KfReleaseSpinLock(&g_bridgeLock, oldIrql);
        CompleteIrp(irp, STATUS_CANCELLED, 0);
        return STATUS_CANCELLED;
    }
    g_pendingNextIrp = irp;
    CurrentStackOf(irp)[STACK_CONTROL] |= SL_PENDING_RETURNED;
    KfReleaseSpinLock(&g_bridgeLock, oldIrql);
    return STATUS_PENDING;
}

/* The bridge fetches what a request it has just received is about. The
   request may have timed out and gone meanwhile: it is looked up, and its
   input copied, under the lock. */
static NTSTATUS BridgeInput(PVOID irp, UCHAR *systemBuffer, ULONG inputLength, ULONG outputLength)
{
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    ULONG requestId, copied = 0;
    LIST_ENTRY *entry;
    KIRQL oldIrql;

    if (inputLength != sizeof(requestId)) {
        CompleteIrp(irp, STATUS_INVALID_PARAMETER, 0);
        return STATUS_INVALID_PARAMETER;
    }
    memcpy(&requestId, systemBuffer, sizeof(requestId));
    oldIrql = KfAcquireSpinLock(&g_bridgeLock);
    for (entry = g_takenRequests.Flink; entry != &g_takenRequests; entry = entry->Flink) {
        const EXN_WMI_REQUEST *request = CONTAINING_RECORD(entry, EXN_WMI_REQUEST, Link);
        if (request->Id != requestId) continue;
        status = STATUS_BUFFER_TOO_SMALL;
        if (outputLength >= request->InputSize) {
            memcpy(systemBuffer, request->Input, request->InputSize);
            copied = request->InputSize;
            status = STATUS_SUCCESS;
        }
        break;
    }
    KfReleaseSpinLock(&g_bridgeLock, oldIrql);
    CompleteIrp(irp, status, copied);
    return status;
}

static NTSTATUS BridgeAnswer(const UCHAR *input, ULONG inputLength)
{
    EXWMIBRIDGE_ANSWER answer;
    EXN_WMI_REQUEST *request = NULL;
    UCHAR *data = NULL;
    LIST_ENTRY *entry;
    KIRQL oldIrql;

    if (inputLength < sizeof(answer)) return STATUS_INVALID_PARAMETER;
    memcpy(&answer, input, sizeof(answer));
    if (answer.DataSize > inputLength - sizeof(answer) || answer.DataSize > EXWMIBRIDGE_MAXIMUM_DATA)
        return STATUS_INVALID_PARAMETER;
    if (answer.DataSize != 0) {
        data = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, answer.DataSize, EXN_WMI_POOL_TAG);
        if (data == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        memcpy(data, input + sizeof(answer), answer.DataSize);
    }

    oldIrql = KfAcquireSpinLock(&g_bridgeLock);
    for (entry = g_takenRequests.Flink; entry != &g_takenRequests; entry = entry->Flink) {
        EXN_WMI_REQUEST *candidate = CONTAINING_RECORD(entry, EXN_WMI_REQUEST, Link);
        if (candidate->Id == answer.RequestId) {
            RemoveEntryList(&candidate->Link);
            candidate->Queued = FALSE;
            request = candidate;
            break;
        }
    }
    KfReleaseSpinLock(&g_bridgeLock, oldIrql);
    if (request == NULL) {                              /* timed out meanwhile */
        if (data != NULL) ExFreePool(data);
        return STATUS_SUCCESS;
    }
    if (NT_SUCCESS(answer.Status) && answer.DataSize > request->BufferSize) {
        /* More than the consumer asked for: not an answer a WMI service
           gives. */
        if (data != NULL) ExFreePool(data);
        data = NULL;
        answer.DataSize = 0;
        answer.Status = STATUS_UNSUCCESSFUL;
    }
    request->Status = answer.Status;
    request->RequiredSize = answer.RequiredSize;
    request->DataSize = answer.DataSize;
    request->Data = data;
    KeSetEvent(&request->Answered, 0, FALSE);
    return STATUS_SUCCESS;
}

static NTSTATUS BridgeEvent(const UCHAR *input, ULONG inputLength)
{
    EXWMIBRIDGE_EVENT header;
    EXN_WMI_EVENT *event;

    if (inputLength < sizeof(header)) return STATUS_INVALID_PARAMETER;
    memcpy(&header, input, sizeof(header));
    if (header.WnodeSize < WNODE_HEADER_BYTES || header.WnodeSize > inputLength - sizeof(header) ||
        header.WnodeSize > EXWMIBRIDGE_MAXIMUM_DATA)
        return STATUS_INVALID_PARAMETER;
    event = (EXN_WMI_EVENT *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(EXN_WMI_EVENT) + header.WnodeSize,
                                                   EXN_WMI_POOL_TAG);
    if (event == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    event->Guid = header.Guid;
    event->WnodeSize = header.WnodeSize;
    memcpy(event->Wnode, input + sizeof(header), header.WnodeSize);
    event->WorkItem.List.Flink = NULL;
    event->WorkItem.WorkerRoutine = DeliverEvent;
    event->WorkItem.Parameter = event;
    ExQueueWorkItem(&event->WorkItem, DELAYED_WORK_QUEUE);
    return STATUS_SUCCESS;
}

/* \Device\ExNtos's dispatch routine hands the bridge's requests here; the
   request is completed here (or left pending: STATUS_PENDING). */
NTSTATUS ExnWmiBridgeDeviceControl(PVOID irp, ULONG ioControlCode, PVOID systemBuffer, ULONG inputLength,
                                   ULONG outputLength, PVOID fileObject, CHAR requestorMode)
{
    EXN_PRIVILEGE_LUID tcbPrivilege;
    NTSTATUS status;

    tcbPrivilege.LowPart = SE_TCB_PRIVILEGE;
    tcbPrivilege.HighPart = 0;
    if (!SeSinglePrivilegeCheck(tcbPrivilege, requestorMode)) {
        CompleteIrp(irp, STATUS_PRIVILEGE_NOT_HELD, 0);
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    switch (ioControlCode) {
    case IOCTL_EXWMIBRIDGE_NEXT:
        return BridgeNext(irp, fileObject, outputLength);
    case IOCTL_EXWMIBRIDGE_INPUT:
        return BridgeInput(irp, (UCHAR *)systemBuffer, inputLength, outputLength);
    case IOCTL_EXWMIBRIDGE_ANSWER:
        status = BridgeAnswer((const UCHAR *)systemBuffer, inputLength);
        break;
    case IOCTL_EXWMIBRIDGE_EVENT:
        status = BridgeEvent((const UCHAR *)systemBuffer, inputLength);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    CompleteIrp(irp, status, 0);
    return status;
}

/* The last handle of a file object on \Device\ExNtos closed: if it was the
   bridge's, the bridge is gone -- its waiting NEXT ends, every query it was
   to answer fails as a query with no bridge does, and subscriptions are told
   to the next bridge when it connects. */
void ExnWmiBridgeFileClosed(PVOID fileObject)
{
    LIST_ENTRY orphans;
    PVOID nextIrp = NULL;
    KIRQL oldIrql;

    InitializeListHead(&orphans);
    oldIrql = KfAcquireSpinLock(&g_bridgeLock);
    if (fileObject == NULL || g_bridgeFileObject != fileObject) {
        KfReleaseSpinLock(&g_bridgeLock, oldIrql);
        return;
    }
    g_bridgeFileObject = NULL;
    if (g_pendingNextIrp != NULL && SetCancelRoutine(g_pendingNextIrp, NULL) != NULL) nextIrp = g_pendingNextIrp;
    g_pendingNextIrp = NULL;
    while (!IsListEmpty(&g_waitingRequests)) {
        LIST_ENTRY *entry = g_waitingRequests.Flink;
        RemoveEntryList(entry);
        InsertTailList(&orphans, entry);
    }
    while (!IsListEmpty(&g_takenRequests)) {
        LIST_ENTRY *entry = g_takenRequests.Flink;
        RemoveEntryList(entry);
        InsertTailList(&orphans, entry);
    }
    KfReleaseSpinLock(&g_bridgeLock, oldIrql);

    if (nextIrp != NULL) CompleteIrp(nextIrp, STATUS_CANCELLED, 0);
    while (!IsListEmpty(&orphans)) {
        EXN_WMI_REQUEST *request = CONTAINING_RECORD(orphans.Flink, EXN_WMI_REQUEST, Link);
        RemoveEntryList(&request->Link);
        request->Queued = FALSE;
        if (RequestAwaitsAnswer(request)) {
            request->Status = STATUS_WMI_GUID_NOT_FOUND;
            KeSetEvent(&request->Answered, 0, FALSE);    /* its caller frees it */
        } else {
            FreeRequest(request);
        }
    }
}
