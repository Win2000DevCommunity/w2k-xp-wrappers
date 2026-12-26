/*============================================================================
 * exntos_startio.c -- Windows XP's StartIo attributes
 *                     (IoSetStartIoAttributes) for drivers built for
 *                     Windows XP, and Windows XP's StartIo packet routines
 *                     that honour them.
 *
 * WHY
 * ---
 * A driver that serializes its requests through the I/O manager's device
 * queue gets each IRP in its StartIo routine: IoStartPacket queues the IRP
 * or, when the device is idle, calls StartIo at once; when the driver is
 * done it calls IoStartNextPacket, which calls StartIo with the next IRP --
 * from inside the driver's own StartIo or DPC. Windows XP added two
 * attributes a driver can give a device (IoSetStartIoAttributes):
 *   DeferredStartIo  IoStartNextPacket called while StartIo is running for
 *                    the device does not call StartIo again from inside;
 *                    the outermost call starts the next packet once the
 *                    current StartIo has returned -- no recursion, however
 *                    many packets complete synchronously;
 *   NonCancelable    the IRP StartIo gets can no longer be cancelled: its
 *                    cancel routine is taken off as it is handed over.
 * A driver built for Windows XP that calls IoSetStartIoAttributes imports it
 * from ntoskrnl.exe and does not load on Windows 2000.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * The attributes live in the device's DEVOBJ_EXTENSION -- StartIoCount,
 * StartIoKey and StartIoFlags, three fields Windows XP added to it:
 *     DOE_SIO_START_NEXT_PACKET         0x20   a deferred IoStartNextPacket
 *     DOE_SIO_START_NEXT_PACKET_BY_KEY  0x40   a deferred ...ByKey (key kept)
 *     DOE_SIO_CANCELABLE                0x80   the deferred call's argument
 *     DOE_SIO_DEFERRED                 0x100   IoSetStartIoAttributes(TRUE, -)
 *     DOE_SIO_NO_CANCEL                0x200   IoSetStartIoAttributes(-, TRUE)
 *   IoSetStartIoAttributes(Device, Deferred, NonCancelable)
 *                     sets DOE_SIO_DEFERRED and / or DOE_SIO_NO_CANCEL
 *   IoStartPacket     as Windows 2000's (raise to DISPATCH_LEVEL, the cancel
 *                     routine set under the cancel spin lock, the IRP queued
 *                     or started), and when the IRP is started at once with a
 *                     cancel routine on a DOE_SIO_NO_CANCEL device, the IRP's
 *                     cancel routine is cleared before the cancel spin lock
 *                     is released
 *   IoStartNextPacket / IoStartNextPacketByKey
 *                     without DOE_SIO_DEFERRED: Windows 2000's routine
 *                     (IopStartNextPacket / ...ByKey), with the same
 *                     DOE_SIO_NO_CANCEL rule for the IRP it starts;
 *                     with DOE_SIO_DEFERRED: IopStartNextPacketByKeyEx --
 *       loop:  if InterlockedIncrement(&StartIoCount) > 1 (StartIo is
 *                running): StartIoFlags |= the request, StartIoKey = key;
 *              else: clear the three request bits and the key, and start
 *                the next packet (by key or not, cancelable or not);
 *              if InterlockedDecrement(&StartIoCount) != 0: done;
 *              else take the request recorded meanwhile, if any, and loop.
 *
 * ON WINDOWS 2000
 * ---------------
 * Windows 2000's DEVOBJ_EXTENSION has no room for the three fields, and its
 * own IoStartPacket / IoStartNextPacket / IoStartNextPacketByKey know nothing
 * of the attributes. So:
 *   - the fields are kept by this file, in a record per device that has
 *     attributes (a fixed set of records, then nonpaged pool), found by the
 *     device object under a spin lock;
 *   - a driver that imports IoSetStartIoAttributes gets Windows XP's
 *     IoStartPacket, IoStartNextPacket and IoStartNextPacketByKey -- the
 *     routines below, Windows XP's code over Windows 2000's device queue
 *     (KeInsertDeviceQueue, KeInsertByKeyDeviceQueue, KeRemoveDeviceQueue,
 *     KeRemoveByKeyDeviceQueue: the same queue) -- and an IoDeleteDevice that
 *     drops the device's record before Windows 2000's deletes the device:
 *     the four entries of its import address table, which the loader filled
 *     with Windows 2000's routines, are pointed at these
 *     (ExnRebindStartIoImport, from exntos_wmiprovider.c's rebinding of the
 *     drivers built for Windows XP, before the driver's DriverEntry runs).
 *     For a device without attributes the routines do exactly what Windows
 *     2000's do -- the two kernels' routines are the same code but for the
 *     attribute checks.
 *============================================================================*/
#include "exntos.h"

/* DEVICE_OBJECT, IRP and KDEVICE_QUEUE_ENTRY (x86, Windows 2000 and XP). */
#define DEVICE_OBJECT_DRIVER_OBJECT     0x08
#define DEVICE_OBJECT_CURRENT_IRP       0x14
#define DEVICE_OBJECT_DEVICE_QUEUE      0x60    /* KDEVICE_QUEUE                       */
#define DRIVER_OBJECT_DRIVER_START_IO   0x30
#define IRP_CANCEL_FLAG                 0x24    /* BOOLEAN Cancel                      */
#define IRP_CANCEL_IRQL_BYTE            0x25    /* KIRQL CancelIrql                    */
#define IRP_CANCEL_ROUTINE_FIELD        0x38    /* PDRIVER_CANCEL CancelRoutine        */
#define IRP_DEVICE_QUEUE_ENTRY          0x40    /* Tail.Overlay.DeviceQueueEntry       */

/* Windows XP's StartIoFlags. */
#define DOE_SIO_START_NEXT_PACKET           0x020UL
#define DOE_SIO_START_NEXT_PACKET_BY_KEY    0x040UL
#define DOE_SIO_CANCELABLE                  0x080UL
#define DOE_SIO_DEFERRED                    0x100UL
#define DOE_SIO_NO_CANCEL                   0x200UL
#define DOE_SIO_REQUEST_BITS                (DOE_SIO_START_NEXT_PACKET | DOE_SIO_START_NEXT_PACKET_BY_KEY | \
                                             DOE_SIO_CANCELABLE)

#define STARTIO_RECORD_TAG              0x6F537845UL    /* "ExSo" */
#define STATIC_STARTIO_RECORDS          64

typedef void (__stdcall *DRIVER_STARTIO)(PVOID deviceObject, PVOID irp);
typedef void (__stdcall *DRIVER_CANCEL)(PVOID deviceObject, PVOID irp);

/* Windows 2000's kernel exports this file uses beyond exntos.h's. */
__declspec(dllimport) void     __stdcall IoAcquireCancelSpinLock(KIRQL *irql);
__declspec(dllimport) BOOLEAN  __stdcall KeInsertDeviceQueue(PVOID deviceQueue, PVOID deviceQueueEntry);
__declspec(dllimport) BOOLEAN  __stdcall KeInsertByKeyDeviceQueue(PVOID deviceQueue, PVOID deviceQueueEntry,
                                                                  ULONG sortKey);
__declspec(dllimport) PVOID    __stdcall KeRemoveDeviceQueue(PVOID deviceQueue);
__declspec(dllimport) PVOID    __stdcall KeRemoveByKeyDeviceQueue(PVOID deviceQueue, ULONG sortKey);

/*----------------------------------------------------------------------------
 * The records: Windows XP's three DEVOBJ_EXTENSION fields for each device
 * that has attributes.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_STARTIO_RECORD {
    struct _EXN_STARTIO_RECORD *Next;
    PVOID                       DeviceObject;   /* NULL: a free static record */
    volatile LONG               StartIoCount;
    ULONG                       StartIoKey;
    volatile ULONG              StartIoFlags;
    BOOLEAN                     FromPool;
} EXN_STARTIO_RECORD;

static EXN_STARTIO_RECORD  g_staticRecords[STATIC_STARTIO_RECORDS];
static EXN_STARTIO_RECORD *g_records;           /* the devices with attributes */
static KSPIN_LOCK          g_recordsLock;

/* Windows 2000's routines, which the rebinding replaces in a driver's import
   table, and the one IoDeleteDevice calls on. */
static PVOID g_windowsStartPacket, g_windowsStartNextPacket, g_windowsStartNextPacketByKey, g_windowsDeleteDevice;

/* The device's record, or NULL when it has no attributes. A record stays
   until the device is deleted, so the pointer remains good for the caller,
   who is acting on the device. */
static EXN_STARTIO_RECORD *FindRecord(PVOID deviceObject)
{
    EXN_STARTIO_RECORD *record;
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    for (record = g_records; record != NULL && record->DeviceObject != deviceObject; record = record->Next) {
    }
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    return record;
}

static ULONG StartIoFlagsOf(EXN_STARTIO_RECORD *record)
{
    return record != NULL ? record->StartIoFlags : 0;
}

/*============================================================================
 * Windows XP's routines.
 *==========================================================================*/

/* IopStartNextPacket / IopStartNextPacketByKey: take the next IRP off the
   device queue (by key, or the head) and give it to StartIo. */
static void StartNextPacketNow(PVOID deviceObject, EXN_STARTIO_RECORD *record, BOOLEAN cancelable,
                               BOOLEAN byKey, ULONG key)
{
    UCHAR *device = (UCHAR *)deviceObject;
    UCHAR *queueEntry, *irp;
    KIRQL cancelIrql = 0;

    if (cancelable) IoAcquireCancelSpinLock(&cancelIrql);
    *(PVOID *)(device + DEVICE_OBJECT_CURRENT_IRP) = NULL;
    queueEntry = (UCHAR *)(byKey ? KeRemoveByKeyDeviceQueue(device + DEVICE_OBJECT_DEVICE_QUEUE, key)
                                 : KeRemoveDeviceQueue(device + DEVICE_OBJECT_DEVICE_QUEUE));
    if (queueEntry == NULL) {
        if (cancelable) IoReleaseCancelSpinLock(cancelIrql);
        return;
    }
    irp = queueEntry - IRP_DEVICE_QUEUE_ENTRY;
    *(PVOID *)(device + DEVICE_OBJECT_CURRENT_IRP) = irp;
    if (cancelable) {
        if (StartIoFlagsOf(record) & DOE_SIO_NO_CANCEL) *(PVOID *)(irp + IRP_CANCEL_ROUTINE_FIELD) = NULL;
        IoReleaseCancelSpinLock(cancelIrql);
    }
    (*(DRIVER_STARTIO *)(*(UCHAR **)(device + DEVICE_OBJECT_DRIVER_OBJECT) + DRIVER_OBJECT_DRIVER_START_IO))(
        deviceObject, irp);
}

/* IopStartNextPacketByKeyEx: the deferred start (see the top of the file). */
static void StartNextPacketDeferred(PVOID deviceObject, EXN_STARTIO_RECORD *record, ULONG key, ULONG request)
{
    for (;;) {
        if (InterlockedIncrement(&record->StartIoCount) > 1) {
            /* StartIo is running for the device: record the request for the
               outermost call. */
            __sync_fetch_and_or(&record->StartIoFlags, request);
            record->StartIoKey = key;
        } else {
            BOOLEAN cancelable = (request & DOE_SIO_CANCELABLE) != 0;
            __sync_fetch_and_and(&record->StartIoFlags, ~DOE_SIO_REQUEST_BITS);
            record->StartIoKey = 0;
            if (request & DOE_SIO_START_NEXT_PACKET_BY_KEY)
                StartNextPacketNow(deviceObject, record, cancelable, TRUE, key);
            else if (request & DOE_SIO_START_NEXT_PACKET)
                StartNextPacketNow(deviceObject, record, cancelable, FALSE, 0);
        }
        if (InterlockedDecrement(&record->StartIoCount) != 0) return;
        /* The outermost call: a request recorded meanwhile is run now. */
        request = record->StartIoFlags & DOE_SIO_REQUEST_BITS;
        key = record->StartIoKey;
        if ((request & (DOE_SIO_START_NEXT_PACKET | DOE_SIO_START_NEXT_PACKET_BY_KEY)) == 0) return;
    }
}

void __stdcall ExnXpIoStartPacket(PVOID deviceObject, PVOID irpPointer, ULONG *key, PVOID cancelFunction)
{
    UCHAR *device = (UCHAR *)deviceObject, *irp = (UCHAR *)irpPointer;
    EXN_STARTIO_RECORD *record = FindRecord(deviceObject);
    KIRQL oldIrql = KfRaiseIrql(DISPATCH_LEVEL), cancelIrql = 0;
    BOOLEAN queued;

    if (cancelFunction != NULL) {
        IoAcquireCancelSpinLock(&cancelIrql);
        *(PVOID *)(irp + IRP_CANCEL_ROUTINE_FIELD) = cancelFunction;
    }
    if (key != NULL)
        queued = KeInsertByKeyDeviceQueue(device + DEVICE_OBJECT_DEVICE_QUEUE, irp + IRP_DEVICE_QUEUE_ENTRY, *key);
    else
        queued = KeInsertDeviceQueue(device + DEVICE_OBJECT_DEVICE_QUEUE, irp + IRP_DEVICE_QUEUE_ENTRY);

    if (!queued) {
        /* The device was idle: StartIo gets the IRP now. */
        *(PVOID *)(device + DEVICE_OBJECT_CURRENT_IRP) = irp;
        if (cancelFunction != NULL) {
            if (StartIoFlagsOf(record) & DOE_SIO_NO_CANCEL) *(PVOID *)(irp + IRP_CANCEL_ROUTINE_FIELD) = NULL;
            IoReleaseCancelSpinLock(cancelIrql);
        }
        (*(DRIVER_STARTIO *)(*(UCHAR **)(device + DEVICE_OBJECT_DRIVER_OBJECT) + DRIVER_OBJECT_DRIVER_START_IO))(
            deviceObject, irp);
    } else if (cancelFunction != NULL) {
        /* Queued: an IRP cancelled meanwhile is cancelled now. */
        if (irp[IRP_CANCEL_FLAG]) {
            *(PVOID *)(irp + IRP_CANCEL_ROUTINE_FIELD) = NULL;
            irp[IRP_CANCEL_IRQL_BYTE] = cancelIrql;
            ((DRIVER_CANCEL)cancelFunction)(deviceObject, irp);       /* releases the cancel spin lock */
        } else {
            IoReleaseCancelSpinLock(cancelIrql);
        }
    }
    KfLowerIrql(oldIrql);
}

void __stdcall ExnXpIoStartNextPacket(PVOID deviceObject, BOOLEAN cancelable)
{
    EXN_STARTIO_RECORD *record = FindRecord(deviceObject);
    if ((StartIoFlagsOf(record) & DOE_SIO_DEFERRED) == 0)
        StartNextPacketNow(deviceObject, record, cancelable, FALSE, 0);
    else
        StartNextPacketDeferred(deviceObject, record, 0,
                                (cancelable ? DOE_SIO_CANCELABLE : 0) | DOE_SIO_START_NEXT_PACKET);
}

void __stdcall ExnXpIoStartNextPacketByKey(PVOID deviceObject, BOOLEAN cancelable, ULONG key)
{
    EXN_STARTIO_RECORD *record = FindRecord(deviceObject);
    if ((StartIoFlagsOf(record) & DOE_SIO_DEFERRED) == 0)
        StartNextPacketNow(deviceObject, record, cancelable, TRUE, key);
    else
        StartNextPacketDeferred(deviceObject, record, key,
                                (cancelable ? DOE_SIO_CANCELABLE : 0) | DOE_SIO_START_NEXT_PACKET_BY_KEY);
}

/* IoSetStartIoAttributes: the device's record, made the first time. */
void __stdcall ExnIoSetStartIoAttributes(PVOID deviceObject, BOOLEAN deferredStartIo, BOOLEAN nonCancelable)
{
    EXN_STARTIO_RECORD *record, *fresh = NULL;
    ULONG index, flags = (deferredStartIo ? DOE_SIO_DEFERRED : 0) | (nonCancelable ? DOE_SIO_NO_CANCEL : 0);
    KIRQL oldIrql;

    if (flags == 0) return;                         /* nothing to set, as on Windows XP */
    oldIrql = KfAcquireSpinLock(&g_recordsLock);
    for (record = g_records; record != NULL && record->DeviceObject != deviceObject; record = record->Next) {
    }
    if (record == NULL) {
        for (index = 0; index < STATIC_STARTIO_RECORDS && fresh == NULL; index++)
            if (g_staticRecords[index].DeviceObject == NULL) fresh = &g_staticRecords[index];
        if (fresh != NULL) {
            fresh->FromPool = FALSE;
        } else {
            /* Pool at DISPATCH_LEVEL: nonpaged. */
            fresh = (EXN_STARTIO_RECORD *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*fresh), STARTIO_RECORD_TAG);
            if (fresh != NULL) fresh->FromPool = TRUE;
        }
        if (fresh != NULL) {
            fresh->DeviceObject = deviceObject;
            fresh->StartIoCount = 0;
            fresh->StartIoKey = 0;
            fresh->StartIoFlags = 0;
            fresh->Next = g_records;
            g_records = fresh;
            record = fresh;
        }
    }
    if (record != NULL) __sync_fetch_and_or(&record->StartIoFlags, flags);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
}

/* IoDeleteDevice for the drivers rebound here: the record goes with the
   device. */
void __stdcall ExnXpIoDeleteDevice(PVOID deviceObject)
{
    EXN_STARTIO_RECORD **link, *gone = NULL;
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    for (link = &g_records; *link != NULL; link = &(*link)->Next) {
        if ((*link)->DeviceObject == deviceObject) {
            gone = *link;
            *link = gone->Next;
            break;
        }
    }
    if (gone != NULL && !gone->FromPool) gone->DeviceObject = NULL;     /* the static record is free again */
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    if (gone != NULL && gone->FromPool) ExFreePool(gone);
    ((void (__stdcall *)(PVOID))g_windowsDeleteDevice)(deviceObject);
}

/*============================================================================
 * The rebinding of a driver that imports IoSetStartIoAttributes
 * (exntos_wmiprovider.c walks its import address table).
 *==========================================================================*/

/* The address the loader bound a driver's IoSetStartIoAttributes to: how
   the walk tells a driver that uses the attributes. */
PVOID ExnStartIoAttributesRoutine(void)
{
    return g_windowsStartPacket != NULL ? (PVOID)ExnIoSetStartIoAttributes : NULL;
}

/* One import address table entry: Windows 2000's routine becomes Windows
   XP's. TRUE when it did. */
BOOLEAN ExnRebindStartIoImport(volatile ULONG *slot)
{
    ULONG value = *slot;
    PVOID replacement = NULL;
    if (g_windowsStartPacket == NULL) return FALSE;
    if (value == (ULONG)(ULONG_PTR)g_windowsStartPacket) replacement = (PVOID)ExnXpIoStartPacket;
    else if (value == (ULONG)(ULONG_PTR)g_windowsStartNextPacket) replacement = (PVOID)ExnXpIoStartNextPacket;
    else if (value == (ULONG)(ULONG_PTR)g_windowsStartNextPacketByKey) replacement = (PVOID)ExnXpIoStartNextPacketByKey;
    else if (value == (ULONG)(ULONG_PTR)g_windowsDeleteDevice) replacement = (PVOID)ExnXpIoDeleteDevice;
    if (replacement == NULL) return FALSE;
    ExnStoreIntoReadOnlyKernelWord(slot, (ULONG)(ULONG_PTR)replacement);
    return TRUE;
}

/* DriverEntry, before the exports are published and the drivers rebound. */
void ExnStartXpStartIo(void)
{
    UNICODE_STRING name;
    PVOID startPacket, startNextPacket, startNextPacketByKey, deleteDevice;

    g_recordsLock = 0;
    RtlInitUnicodeString(&name, L"IoStartPacket");
    startPacket = MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"IoStartNextPacket");
    startNextPacket = MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"IoStartNextPacketByKey");
    startNextPacketByKey = MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"IoDeleteDevice");
    deleteDevice = MmGetSystemRoutineAddress(&name);
    if (startPacket == NULL || startNextPacket == NULL || startNextPacketByKey == NULL || deleteDevice == NULL)
        return;
    g_windowsStartNextPacket = startNextPacket;
    g_windowsStartNextPacketByKey = startNextPacketByKey;
    g_windowsDeleteDevice = deleteDevice;
    g_windowsStartPacket = startPacket;             /* last: the routines are ready */
}

BOOLEAN ExnStartIoAttributesAvailable(void)
{
    return g_windowsStartPacket != NULL;
}
