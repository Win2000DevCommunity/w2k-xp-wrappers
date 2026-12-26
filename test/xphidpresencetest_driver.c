/*===========================================================================
  xphidpresencetest_driver.c -- XPHIDP.SYS: a virtual HID device whose
                    presence the test program switches (XPHIDT.EXE,
                    test/xphidpresencetest.c), for the test of Windows XP's
                    HidNotifyPresence on Windows 2000
                    (modules/exntos/exntos_hidclass.c) and on Windows XP.

  A HID minidriver as Windows XP's Driver Development Kit describes one,
  built for Windows XP (subsystem 5.01): it registers with hidclass.sys
  (HidRegisterMinidriver) and announces the device's presence
  (HidNotifyPresence). On Windows 2000 it therefore loads only when
  hidclass.sys exports both. Its device is a root-enumerated one with two
  top-level collections, each with an input, an output and a feature report
  of eight bytes; the reads hidclass.sys sends are held until there is a
  report. The service's Parameters key chooses variants: a polled device, one
  collection, a device absent from the start, an AddDevice that fails.

  Beside the HID device it has a control device, \\.\<service name>, through
  which the program switches the presence, sends reports and asks for the
  driver's state -- the number of its device objects among it, which tells
  whether hidclass.sys has deleted those of collections that have gone. The
  driver's dispatch routines are hidclass.sys's after the registration, so
  the control device's requests are sorted out in front of them, the usual
  way for a HID minidriver that needs a device of its own.
===========================================================================*/
#include "exntos.h"
#include "../test/xphidpresencetest.h"

/*---------------------------------------------------------------------------
  The Driver Development Kit's (hidport.h, wdm.h), x86.
---------------------------------------------------------------------------*/
typedef struct _HID_MINIDRIVER_REGISTRATION {
    ULONG           Revision;
    PVOID           DriverObject;
    UNICODE_STRING *RegistryPath;
    ULONG           DeviceExtensionSize;
    BOOLEAN         DevicesArePolled;
    UCHAR           Reserved[3];
} HID_MINIDRIVER_REGISTRATION;
#define HID_REVISION 1

typedef struct _HID_DEVICE_EXTENSION {
    PVOID PhysicalDeviceObject;
    PVOID NextDeviceObject;
    PVOID MiniDeviceExtension;
} HID_DEVICE_EXTENSION;

typedef struct _HID_XFER_PACKET {
    UCHAR *reportBuffer;
    ULONG  reportBufferLen;
    UCHAR  reportId;
} HID_XFER_PACKET;

typedef struct _HID_DEVICE_ATTRIBUTES {
    ULONG  Size;
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
    USHORT Reserved[11];
} HID_DEVICE_ATTRIBUTES;

__declspec(dllimport) NTSTATUS __stdcall HidRegisterMinidriver(HID_MINIDRIVER_REGISTRATION *registration);
__declspec(dllimport) NTSTATUS __stdcall HidNotifyPresence(PVOID deviceObject, BOOLEAN isPresent);

typedef struct _KTIMER { ULONG Opaque[10]; } KTIMER;
typedef struct _KDPC { ULONG Opaque[8]; } KDPC;
typedef void (__stdcall *DEFERRED_ROUTINE)(KDPC *dpc, PVOID context, PVOID argument1, PVOID argument2);
typedef void (__stdcall *CANCEL_ROUTINE)(PVOID deviceObject, PVOID irp);

__declspec(dllimport) void      __stdcall KeInitializeTimer(KTIMER *timer);
__declspec(dllimport) void      __stdcall KeInitializeDpc(KDPC *dpc, DEFERRED_ROUTINE routine, PVOID context);
__declspec(dllimport) BOOLEAN   __stdcall KeSetTimerEx(KTIMER *timer, LONGLONG dueTime, LONG period, KDPC *dpc);
__declspec(dllimport) BOOLEAN   __stdcall KeCancelTimer(KTIMER *timer);
__declspec(dllimport) NTSTATUS  __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) NTSTATUS  __stdcall PoCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) void      __stdcall PoStartNextPowerIrp(PVOID irp);
__declspec(dllimport) NTSTATUS  __stdcall IoCreateSymbolicLink(UNICODE_STRING *linkName, UNICODE_STRING *deviceName);
__declspec(dllimport) NTSTATUS  __stdcall IoDeleteSymbolicLink(UNICODE_STRING *linkName);

#define IRP_MJ_READ_                    0x03
#define IRP_MJ_INTERNAL_DEVICE_CONTROL  0x0F
#define IRP_MJ_POWER                    0x16
#define IRP_MJ_SYSTEM_CONTROL           0x17
#define IRP_MJ_PNP                      0x1B
#define IRP_MN_START_DEVICE             0x00
#define IRP_MN_REMOVE_DEVICE            0x02
#define IRP_MN_QUERY_ID                 0x13
#define BUS_QUERY_HARDWARE_IDS          1       /* BUS_QUERY_ID_TYPE BusQueryHardwareIDs */
#define STACK_ID_TYPE                   0x04    /* Parameters.QueryId.IdType             */

#define IOCTL_HID_GET_DEVICE_DESCRIPTOR 0x000B0003UL
#define IOCTL_HID_GET_REPORT_DESCRIPTOR 0x000B0007UL
#define IOCTL_HID_READ_REPORT           0x000B000BUL
#define IOCTL_HID_WRITE_REPORT          0x000B000FUL
#define IOCTL_HID_GET_STRING            0x000B0013UL
#define IOCTL_HID_ACTIVATE_DEVICE       0x000B001FUL
#define IOCTL_HID_DEACTIVATE_DEVICE     0x000B0023UL
#define IOCTL_HID_GET_DEVICE_ATTRIBUTES 0x000B0027UL
#define IOCTL_HID_SET_FEATURE           0x000B0191UL
#define IOCTL_HID_GET_FEATURE           0x000B0192UL

/* IRP and IO_STACK_LOCATION fields. */
#define IRP_CANCEL                      0x24    /* BOOLEAN */
#define IRP_CANCEL_IRQL                 0x25    /* KIRQL   */
#define IRP_CANCEL_ROUTINE              0x38
#define IRP_USER_BUFFER                 0x3C
#define IRP_CURRENT_LOCATION            0x23    /* CHAR    */
#define IRP_TAIL_LIST_ENTRY             0x58
#define IO_STACK_LOCATION_BYTES         0x24
#define STACK_MINOR_FUNCTION            0x01
#define STACK_CONTROL                   0x03
#define SL_PENDING_RETURNED             0x01
#define SL_INVOKE_ALWAYS                0xE0
#define STACK_COMPLETION_ROUTINE        0x1C
#define STACK_COMPLETION_CONTEXT        0x20

#define DRIVER_OBJECT_DEVICE_OBJECT     0x04
#define DEVICE_OBJECT_NEXT_DEVICE       0x0C
#define DEVICE_OBJECT_FLAGS             0x1C
#define DEVICE_OBJECT_EXTENSION         0x28
#define DO_BUFFERED_IO                  0x00000004UL
#define DO_DEVICE_INITIALIZING          0x00000080UL
#define DRIVER_EXTENSION_ADD_DEVICE     0x04

#define STATUS_PENDING                  ((NTSTATUS)0x00000103L)
#define STATUS_MORE_PROCESSING_REQUIRED ((NTSTATUS)0xC0000016L)
#define STATUS_CANCELLED                ((NTSTATUS)0xC0000120L)
#define STATUS_NOT_SUPPORTED            ((NTSTATUS)0xC00000BBL)
#define STATUS_DEVICE_NOT_READY         ((NTSTATUS)0xC00000A3L)
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#define STATUS_INVALID_BUFFER_SIZE      ((NTSTATUS)0xC0000206L)

#define TEST_POOL_TAG                   0x54487845UL    /* "ExHT" */

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
#define COLLECTION_DESCRIPTOR(number)                                          \
    0x06, 0x00, 0xFF,           /* Usage Page (vendor-defined, FF00h)       */ \
    0x09, (number),             /* Usage                                    */ \
    0xA1, 0x01,                 /* Collection (Application)                 */ \
    0x85, (number),             /*   Report ID                              */ \
    0x15, 0x00,                 /*   Logical Minimum (0)                    */ \
    0x26, 0xFF, 0x00,           /*   Logical Maximum (255)                  */ \
    0x75, 0x08,                 /*   Report Size (8)                        */ \
    0x95, TEST_REPORT_DATA_BYTES, /* Report Count                           */ \
    0x09, 0x10, 0x81, 0x02,     /*   Usage; Input (Data, Variable, Abs)     */ \
    0x09, 0x11, 0x91, 0x02,     /*   Usage; Output                          */ \
    0x09, 0x12, 0xB1, 0x02,     /*   Usage; Feature                         */ \
    0xC0                        /* End Collection                           */
#define COLLECTION_DESCRIPTOR_BYTES 31
static const UCHAR g_reportDescriptor[] = { COLLECTION_DESCRIPTOR(1), COLLECTION_DESCRIPTOR(2) };
_Static_assert(sizeof(g_reportDescriptor) == 2 * COLLECTION_DESCRIPTOR_BYTES, "report descriptor");

typedef struct _TEST_DEVICE {
    PVOID       FunctionalDeviceObject;
    PVOID       NextDeviceObject;
    KSPIN_LOCK  Lock;                       /* everything below                             */
    LIST_ENTRY  Reads;                      /* held read requests (IRP Tail.Overlay.ListEntry) */
    KTIMER      Timer;                      /* the reports sent all the time, or a polled
                                               device's held reads                          */
    KDPC        TimerDpc;
    UCHAR       NextReportId;
    ULONG       Sequence;
    UCHAR       Feature[2][TEST_REPORT_BYTES];
    TEST_DEVICE_STATE State;
} TEST_DEVICE;

static PVOID            g_driverObject;
static PVOID            g_controlDevice;
static TEST_DEVICE     *g_device;           /* the one HID device, NULL without             */
static KSPIN_LOCK       g_deviceLock;       /* g_device and, in it, IsBeingUsed's count     */
static volatile LONG    g_deviceUsers;
static ULONG            g_collections = 2, g_pollDelay;
static BOOLEAN          g_isPolled;
static DRIVER_DISPATCH  g_hidclassDispatch[28];

#define NAME_CHARACTERS 100
static WCHAR            g_registryPathBuffer[NAME_CHARACTERS + 40];
static UNICODE_STRING   g_registryPath;
static WCHAR            g_deviceNameBuffer[NAME_CHARACTERS], g_linkNameBuffer[NAME_CHARACTERS];
static UNICODE_STRING   g_deviceName, g_linkName;

static __inline UCHAR *StackOf(PVOID irp) { return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION); }
static __inline LIST_ENTRY *ReadLink(PVOID irp) { return (LIST_ENTRY *)((UCHAR *)irp + IRP_TAIL_LIST_ENTRY); }
static __inline PVOID ReadOfLink(LIST_ENTRY *link) { return (UCHAR *)link - IRP_TAIL_LIST_ENTRY; }
static __inline CANCEL_ROUTINE SetCancelRoutine(PVOID irp, CANCEL_ROUTINE routine)
{
    return (CANCEL_ROUTINE)InterlockedExchange((volatile LONG *)((UCHAR *)irp + IRP_CANCEL_ROUTINE), (LONG)routine);
}

static NTSTATUS Complete(PVOID irp, NTSTATUS status, ULONG_PTR information)
{
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG_PTR *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = information;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* The device for the control device's requests, kept until released. */
static TEST_DEVICE *UseDevice(void)
{
    KIRQL oldIrql = KfAcquireSpinLock(&g_deviceLock);
    TEST_DEVICE *device = g_device;
    if (device != NULL) g_deviceUsers++;
    KfReleaseSpinLock(&g_deviceLock, oldIrql);
    return device;
}
static void StopUsingDevice(void)
{
    KIRQL oldIrql = KfAcquireSpinLock(&g_deviceLock);
    g_deviceUsers--;
    KfReleaseSpinLock(&g_deviceLock, oldIrql);
}

/* One DWORD of the service's Parameters key, `fallback` when it is missing. */
static ULONG ReadParameter(const WCHAR *valueName, ULONG fallback)
{
    static const WCHAR parameters[] = L"\\Parameters";
    WCHAR pathBuffer[NAME_CHARACTERS + 60];
    struct { ULONG TitleIndex, Type, DataLength; ULONG Data; ULONG Spare[2]; } value;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING path, name;
    ULONG length = 0, answer = fallback;
    HANDLE key;

    memcpy(pathBuffer, g_registryPath.Buffer, g_registryPath.Length);
    memcpy((UCHAR *)pathBuffer + g_registryPath.Length, parameters, sizeof(parameters));
    RtlInitUnicodeString(&path, pathBuffer);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &path;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_VALUE_ACCESS, &attributes))) return fallback;
    RtlInitUnicodeString(&name, valueName);
    if (NT_SUCCESS(ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, &value, sizeof(value), &length)) &&
        value.Type == REG_DWORD_TYPE && value.DataLength == sizeof(ULONG)) answer = value.Data;
    ZwClose(key);
    return answer;
}

/*---------------------------------------------------------------------------
  Read requests.
---------------------------------------------------------------------------*/
static void __stdcall CancelRead(PVOID deviceObject, PVOID irp)
{
    HID_DEVICE_EXTENSION *extension = *(HID_DEVICE_EXTENSION **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);
    TEST_DEVICE *device = (TEST_DEVICE *)extension->MiniDeviceExtension;
    LIST_ENTRY *link = ReadLink(irp);
    KIRQL oldIrql;
    IoReleaseCancelSpinLock(*((UCHAR *)irp + IRP_CANCEL_IRQL));
    oldIrql = KfAcquireSpinLock(&device->Lock);
    if (link->Flink != link) device->State.ReadsHeld--;
    link->Blink->Flink = link->Flink;
    link->Flink->Blink = link->Blink;
    device->State.ReadsCanceled++;
    KfReleaseSpinLock(&device->Lock, oldIrql);
    Complete(irp, STATUS_CANCELLED, 0);
}

static NTSTATUS HoldRead(TEST_DEVICE *device, PVOID irp)
{
    LIST_ENTRY *link = ReadLink(irp);
    KIRQL oldIrql = KfAcquireSpinLock(&device->Lock);
    SetCancelRoutine(irp, CancelRead);
    if (*((UCHAR *)irp + IRP_CANCEL) && SetCancelRoutine(irp, NULL) != NULL) {
        KfReleaseSpinLock(&device->Lock, oldIrql);
        return Complete(irp, STATUS_CANCELLED, 0);
    }
    StackOf(irp)[STACK_CONTROL] |= SL_PENDING_RETURNED;
    link->Flink = &device->Reads;
    link->Blink = device->Reads.Blink;
    device->Reads.Blink->Flink = link;
    device->Reads.Blink = link;
    device->State.ReadsHeld++;
    KfReleaseSpinLock(&device->Lock, oldIrql);
    return STATUS_PENDING;
}

/* The oldest held read, no longer cancelable; NULL without one. */
static PVOID TakeRead(TEST_DEVICE *device)
{
    PVOID irp = NULL;
    KIRQL oldIrql = KfAcquireSpinLock(&device->Lock);
    while (irp == NULL && device->Reads.Flink != &device->Reads) {
        LIST_ENTRY *link = device->Reads.Flink;
        link->Blink->Flink = link->Flink;
        link->Flink->Blink = link->Blink;
        link->Flink = link->Blink = link;
        device->State.ReadsHeld--;
        if (SetCancelRoutine(ReadOfLink(link), NULL) != NULL) irp = ReadOfLink(link);
    }
    KfReleaseSpinLock(&device->Lock, oldIrql);
    return irp;
}

static NTSTATUS CompleteRead(TEST_DEVICE *device, PVOID irp, const UCHAR *report)
{
    ULONG capacity = *(ULONG *)(StackOf(irp) + STACK_OUTPUT_BUFFER_LENGTH);
    UCHAR *buffer = *(UCHAR **)((UCHAR *)irp + IRP_USER_BUFFER);
    if (capacity < TEST_REPORT_BYTES) return Complete(irp, STATUS_INVALID_BUFFER_SIZE, 0);
    memcpy(buffer, report, TEST_REPORT_BYTES);
    InterlockedIncrement((volatile LONG *)&device->State.ReportsSent);
    return Complete(irp, STATUS_SUCCESS, TEST_REPORT_BYTES);
}

/* The next report of the ones sent all the time: its id takes turns, its
   data is a sequence number. */
static void MakeReport(TEST_DEVICE *device, UCHAR *report)
{
    KIRQL oldIrql = KfAcquireSpinLock(&device->Lock);
    memset(report, 0, TEST_REPORT_BYTES);
    report[0] = device->NextReportId;
    device->NextReportId = (UCHAR)(device->NextReportId >= g_collections ? 1 : device->NextReportId + 1);
    device->Sequence++;
    memcpy(report + 1, &device->Sequence, sizeof(device->Sequence));
    KfReleaseSpinLock(&device->Lock, oldIrql);
}

static void __stdcall TimerRoutine(KDPC *dpc, PVOID context, PVOID argument1, PVOID argument2)
{
    TEST_DEVICE *device = (TEST_DEVICE *)context;
    PVOID irp = TakeRead(device);
    UCHAR report[TEST_REPORT_BYTES];
    (void)dpc; (void)argument1; (void)argument2;
    if (irp == NULL) return;
    MakeReport(device, report);
    CompleteRead(device, irp, report);
}

static void SetTimer(TEST_DEVICE *device, ULONG milliseconds)
{
    if (milliseconds == 0) KeCancelTimer(&device->Timer);
    else KeSetTimerEx(&device->Timer, -10000LL * (LONG)milliseconds, (LONG)milliseconds, &device->TimerDpc);
}

/*---------------------------------------------------------------------------
  hidclass.sys's requests to the minidriver.
---------------------------------------------------------------------------*/
static NTSTATUS CopyAnswer(PVOID irp, const void *answer, ULONG bytes)
{
    ULONG capacity = *(ULONG *)(StackOf(irp) + STACK_OUTPUT_BUFFER_LENGTH);
    if (capacity < bytes) return Complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
    memcpy(*(PVOID *)((UCHAR *)irp + IRP_USER_BUFFER), answer, bytes);
    return Complete(irp, STATUS_SUCCESS, bytes);
}

static NTSTATUS TransferReport(TEST_DEVICE *device, PVOID irp, ULONG controlCode)
{
    HID_XFER_PACKET *packet = *(HID_XFER_PACKET **)((UCHAR *)irp + IRP_USER_BUFFER);
    UCHAR *feature;
    KIRQL oldIrql;
    if (packet->reportId < 1 || packet->reportId > g_collections || packet->reportBufferLen < TEST_REPORT_BYTES)
        return Complete(irp, STATUS_INVALID_PARAMETER, 0);
    feature = device->Feature[packet->reportId - 1];
    oldIrql = KfAcquireSpinLock(&device->Lock);
    if (controlCode == IOCTL_HID_WRITE_REPORT) {
        memcpy(device->State.LastWrite, packet->reportBuffer, TEST_REPORT_BYTES);
        device->State.WritesReceived++;
    } else if (controlCode == IOCTL_HID_SET_FEATURE) {
        memcpy(feature, packet->reportBuffer, TEST_REPORT_BYTES);
    } else {
        memcpy(packet->reportBuffer, feature, TEST_REPORT_BYTES);
        packet->reportBuffer[0] = packet->reportId;
    }
    KfReleaseSpinLock(&device->Lock, oldIrql);
    return Complete(irp, STATUS_SUCCESS, TEST_REPORT_BYTES);
}

static NTSTATUS __stdcall InternalDeviceControl(PVOID deviceObject, PVOID irp)
{
    HID_DEVICE_EXTENSION *extension = *(HID_DEVICE_EXTENSION **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);
    TEST_DEVICE *device = (TEST_DEVICE *)extension->MiniDeviceExtension;
    ULONG controlCode = *(ULONG *)(StackOf(irp) + STACK_IO_CONTROL_CODE);
    USHORT descriptorBytes = (USHORT)(g_collections * COLLECTION_DESCRIPTOR_BYTES);
    UCHAR hidDescriptor[9] = { 9, 0x21, 0x10, 0x01, 0, 1, 0x22, (UCHAR)descriptorBytes, (UCHAR)(descriptorBytes >> 8) };
    HID_DEVICE_ATTRIBUTES attributes;
    static const WCHAR deviceString[] = L"ExWrapper virtual HID device";
    UCHAR report[TEST_REPORT_BYTES];

    switch (controlCode) {
    case IOCTL_HID_GET_DEVICE_DESCRIPTOR:
        return CopyAnswer(irp, hidDescriptor, sizeof(hidDescriptor));
    case IOCTL_HID_GET_REPORT_DESCRIPTOR:
        return CopyAnswer(irp, g_reportDescriptor, descriptorBytes);
    case IOCTL_HID_GET_DEVICE_ATTRIBUTES:
        memset(&attributes, 0, sizeof(attributes));
        attributes.Size = sizeof(attributes);
        attributes.VendorID = TEST_VENDOR_ID;
        attributes.ProductID = TEST_PRODUCT_ID;
        attributes.VersionNumber = TEST_VERSION_NUMBER;
        return CopyAnswer(irp, &attributes, sizeof(attributes));
    case IOCTL_HID_GET_STRING:
        return CopyAnswer(irp, deviceString, sizeof(deviceString));
    case IOCTL_HID_ACTIVATE_DEVICE:
    case IOCTL_HID_DEACTIVATE_DEVICE:
        return Complete(irp, STATUS_SUCCESS, 0);
    case IOCTL_HID_READ_REPORT:
        InterlockedIncrement((volatile LONG *)&device->State.ReadsReceived);
        if (g_isPolled && g_pollDelay == 0) {
            MakeReport(device, report);
            return CompleteRead(device, irp, report);
        }
        return HoldRead(device, irp);
    case IOCTL_HID_WRITE_REPORT:
    case IOCTL_HID_SET_FEATURE:
    case IOCTL_HID_GET_FEATURE:
        return TransferReport(device, irp, controlCode);
    default:
        return Complete(irp, STATUS_NOT_SUPPORTED, 0);
    }
}

/*---------------------------------------------------------------------------
  Plug and Play, power and WMI requests: on to the device below.
---------------------------------------------------------------------------*/
static void SkipStackLocation(PVOID irp)
{
    ++*(CHAR *)((UCHAR *)irp + IRP_CURRENT_LOCATION);
    *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) += IO_STACK_LOCATION_BYTES;
}

static NTSTATUS __stdcall SignalCompletion(PVOID deviceObject, PVOID irp, PVOID context)
{
    (void)deviceObject; (void)irp;
    KeSetEvent((KEVENT *)context, 0, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS SendDownAndWait(PVOID nextDevice, PVOID irp)
{
    KEVENT done;
    UCHAR *stack = StackOf(irp), *next = stack - IO_STACK_LOCATION_BYTES;
    NTSTATUS status;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    memcpy(next, stack, STACK_COMPLETION_ROUTINE);
    *(PVOID *)(next + STACK_COMPLETION_ROUTINE) = (PVOID)SignalCompletion;
    *(PVOID *)(next + STACK_COMPLETION_CONTEXT) = &done;
    next[STACK_CONTROL] = SL_INVOKE_ALWAYS;
    status = IofCallDriver(nextDevice, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        status = *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS);
    }
    return status;
}

static void DeleteControlDevice(void)
{
    if (g_controlDevice == NULL) return;
    IoDeleteSymbolicLink(&g_linkName);
    IoDeleteDevice(g_controlDevice);
    g_controlDevice = NULL;
}

/* The device's hardware identifiers, from which hidclass.sys makes those of
   the collections (with them the system finds its own INF for the
   collections, as for every real HID device). A device the I/O manager made
   for the root enumerator has none to give. */
static NTSTATUS AnswerHardwareIds(PVOID irp)
{
    static const WCHAR hardwareIds[] = L"ROOT\\XpHidPresence\0";     /* a REG_MULTI_SZ */
    PVOID answer = ExAllocatePoolWithTag(PAGED_POOL, sizeof(hardwareIds), TEST_POOL_TAG);
    if (answer == NULL) return Complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    memcpy(answer, hardwareIds, sizeof(hardwareIds));
    return Complete(irp, STATUS_SUCCESS, (ULONG_PTR)answer);        /* whoever asked frees it */
}

static NTSTATUS __stdcall PlugAndPlay(PVOID deviceObject, PVOID irp)
{
    HID_DEVICE_EXTENSION *extension = *(HID_DEVICE_EXTENSION **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);
    TEST_DEVICE *device = (TEST_DEVICE *)extension->MiniDeviceExtension;
    UCHAR minorFunction = StackOf(irp)[STACK_MINOR_FUNCTION];
    LONGLONG interval = -10000LL;
    KIRQL oldIrql;

    if (minorFunction == IRP_MN_QUERY_ID && *(ULONG *)(StackOf(irp) + STACK_ID_TYPE) == BUS_QUERY_HARDWARE_IDS)
        return AnswerHardwareIds(irp);
    if (minorFunction == IRP_MN_START_DEVICE) {
        NTSTATUS status = SendDownAndWait(extension->NextDeviceObject, irp);
        device->State.StartsReceived++;
        if (NT_SUCCESS(status) && g_isPolled && g_pollDelay != 0) SetTimer(device, g_pollDelay);
        return Complete(irp, status, *(ULONG_PTR *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION));
    }
    if (minorFunction == IRP_MN_REMOVE_DEVICE) {
        oldIrql = KfAcquireSpinLock(&g_deviceLock);
        if (g_device == device) g_device = NULL;
        KfReleaseSpinLock(&g_deviceLock, oldIrql);
        while (g_deviceUsers != 0) KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
        KeCancelTimer(&device->Timer);
        for (;;) {                                          /* a polled device's held reads */
            PVOID read = TakeRead(device);
            if (read == NULL) break;
            Complete(read, STATUS_CANCELLED, 0);
        }
        DeleteControlDevice();
        *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_SUCCESS;
    }
    SkipStackLocation(irp);
    return IofCallDriver(extension->NextDeviceObject, irp);
}

static NTSTATUS __stdcall Power(PVOID deviceObject, PVOID irp)
{
    HID_DEVICE_EXTENSION *extension = *(HID_DEVICE_EXTENSION **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);
    PoStartNextPowerIrp(irp);
    SkipStackLocation(irp);
    return PoCallDriver(extension->NextDeviceObject, irp);
}

static NTSTATUS __stdcall SystemControl(PVOID deviceObject, PVOID irp)
{
    HID_DEVICE_EXTENSION *extension = *(HID_DEVICE_EXTENSION **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);
    SkipStackLocation(irp);
    return IofCallDriver(extension->NextDeviceObject, irp);
}

/*---------------------------------------------------------------------------
  The control device.
---------------------------------------------------------------------------*/
static ULONG CountDeviceObjects(void)
{
    ULONG count = 0;
    KIRQL oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    UCHAR *deviceObject = *(UCHAR **)((UCHAR *)g_driverObject + DRIVER_OBJECT_DEVICE_OBJECT);
    for (; deviceObject != NULL; deviceObject = *(UCHAR **)(deviceObject + DEVICE_OBJECT_NEXT_DEVICE)) count++;
    KfLowerIrql(oldIrql);
    return count;
}

static NTSTATUS ControlRequest(PVOID irp)
{
    UCHAR *stack = StackOf(irp);
    ULONG controlCode = *(ULONG *)(stack + STACK_IO_CONTROL_CODE);
    ULONG inputBytes = *(ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH);
    ULONG outputBytes = *(ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH);
    PVOID buffer = *(PVOID *)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
    TEST_DEVICE *device = UseDevice();
    TEST_DEVICE_STATE state;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG answerBytes = 0;
    PVOID read;

    if (device == NULL) return Complete(irp, STATUS_DEVICE_NOT_READY, 0);
    if (controlCode == IOCTL_TEST_SET_PRESENCE && inputBytes == sizeof(ULONG) && outputBytes == sizeof(LONG)) {
        device->State.PresenceCalls++;
        *(LONG *)buffer = HidNotifyPresence(device->FunctionalDeviceObject, (BOOLEAN)*(ULONG *)buffer);
        answerBytes = sizeof(LONG);
    } else if (controlCode == IOCTL_TEST_SEND_REPORT && inputBytes == TEST_REPORT_BYTES) {
        read = TakeRead(device);
        if (read != NULL) CompleteRead(device, read, (const UCHAR *)buffer);
        else status = STATUS_DEVICE_NOT_READY;
    } else if (controlCode == IOCTL_TEST_QUERY && outputBytes == sizeof(state)) {
        state = device->State;
        state.DeviceObjects = CountDeviceObjects();
        memcpy(buffer, &state, sizeof(state));
        answerBytes = sizeof(state);
    } else if (controlCode == IOCTL_TEST_SEND_ALWAYS && inputBytes == sizeof(ULONG)) {
        SetTimer(device, *(ULONG *)buffer);
    } else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }
    StopUsingDevice();
    return Complete(irp, status, answerBytes);
}

/* In front of hidclass.sys's dispatch routines. */
static NTSTATUS __stdcall SortRequest(PVOID deviceObject, PVOID irp)
{
    UCHAR majorFunction = StackOf(irp)[0];
    if (deviceObject != g_controlDevice) return g_hidclassDispatch[majorFunction](deviceObject, irp);
    if (majorFunction == IRP_MJ_DEVICE_CONTROL) return ControlRequest(irp);
    return Complete(irp, STATUS_SUCCESS, 0);                /* create, close */
}

static NTSTATUS CreateControlDevice(void)
{
    NTSTATUS status;
    if (g_controlDevice != NULL) return STATUS_SUCCESS;
    status = IoCreateDevice(g_driverObject, 0, &g_deviceName, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_controlDevice);
    if (!NT_SUCCESS(status)) return status;
    status = IoCreateSymbolicLink(&g_linkName, &g_deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_controlDevice);
        g_controlDevice = NULL;
        return status;
    }
    *(ULONG *)((UCHAR *)g_controlDevice + DEVICE_OBJECT_FLAGS) |= DO_BUFFERED_IO;
    *(ULONG *)((UCHAR *)g_controlDevice + DEVICE_OBJECT_FLAGS) &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

/*---------------------------------------------------------------------------
  AddDevice, DriverUnload, DriverEntry.
---------------------------------------------------------------------------*/
static NTSTATUS __stdcall AddDevice(PVOID driverObject, PVOID functionalDeviceObject)
{
    HID_DEVICE_EXTENSION *extension =
        *(HID_DEVICE_EXTENSION **)((UCHAR *)functionalDeviceObject + DEVICE_OBJECT_EXTENSION);
    TEST_DEVICE *device = (TEST_DEVICE *)extension->MiniDeviceExtension;
    NTSTATUS status;
    (void)driverObject;

    if (ReadParameter(TEST_VALUE_FAIL_ADD, 0) != 0) return STATUS_INSUFFICIENT_RESOURCES;
    memset(device, 0, sizeof(*device));
    device->FunctionalDeviceObject = functionalDeviceObject;
    device->NextDeviceObject = extension->NextDeviceObject;
    device->Reads.Flink = device->Reads.Blink = &device->Reads;
    device->NextReportId = 1;
    KeInitializeTimer(&device->Timer);
    KeInitializeDpc(&device->TimerDpc, TimerRoutine, device);
    status = CreateControlDevice();
    if (!NT_SUCCESS(status)) return status;
    if (ReadParameter(TEST_VALUE_START_ABSENT, 0) != 0) {
        device->State.PresenceCalls++;
        HidNotifyPresence(functionalDeviceObject, FALSE);
    }
    g_device = device;
    *(ULONG *)((UCHAR *)functionalDeviceObject + DEVICE_OBJECT_FLAGS) &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

static void __stdcall DriverUnload(PVOID driverObject)
{
    (void)driverObject;
}

static void MakeName(UNICODE_STRING *name, WCHAR *buffer, const WCHAR *prefix, const WCHAR *serviceName)
{
    ULONG length = 0;
    while (*prefix != 0) buffer[length++] = *prefix++;
    while (*serviceName != 0 && length < NAME_CHARACTERS - 1) buffer[length++] = *serviceName++;
    buffer[length] = 0;
    RtlInitUnicodeString(name, buffer);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    DRIVER_DISPATCH *majorFunction = (DRIVER_DISPATCH *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    UCHAR *driverExtension = *(UCHAR **)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_EXTENSION);
    HID_MINIDRIVER_REGISTRATION registration;
    const WCHAR *serviceName;
    NTSTATUS status;

    if (registryPath->Length > NAME_CHARACTERS * sizeof(WCHAR)) return STATUS_INVALID_PARAMETER;
    g_driverObject = driverObject;
    memcpy(g_registryPathBuffer, registryPath->Buffer, registryPath->Length);
    RtlInitUnicodeString(&g_registryPath, g_registryPathBuffer);
    serviceName = g_registryPathBuffer + registryPath->Length / sizeof(WCHAR);
    while (serviceName[-1] != L'\\') serviceName--;
    MakeName(&g_deviceName, g_deviceNameBuffer, L"\\Device\\", serviceName);
    MakeName(&g_linkName, g_linkNameBuffer, L"\\DosDevices\\", serviceName);
    g_collections = ReadParameter(TEST_VALUE_COLLECTIONS, 2) == 1 ? 1 : 2;
    g_isPolled = ReadParameter(TEST_VALUE_POLLED, 0) != 0;
    g_pollDelay = ReadParameter(TEST_VALUE_POLL_DELAY, 0);

    majorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL] = InternalDeviceControl;
    majorFunction[IRP_MJ_PNP] = PlugAndPlay;
    majorFunction[IRP_MJ_POWER] = Power;
    majorFunction[IRP_MJ_SYSTEM_CONTROL] = SystemControl;
    *(PVOID *)(driverExtension + DRIVER_EXTENSION_ADD_DEVICE) = (PVOID)AddDevice;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)DriverUnload;

    memset(&registration, 0, sizeof(registration));
    registration.Revision = HID_REVISION;
    registration.DriverObject = driverObject;
    registration.RegistryPath = registryPath;
    registration.DeviceExtensionSize = sizeof(TEST_DEVICE);
    registration.DevicesArePolled = g_isPolled;
    status = HidRegisterMinidriver(&registration);
    if (!NT_SUCCESS(status)) return status;

    memcpy(g_hidclassDispatch, majorFunction, sizeof(g_hidclassDispatch));
    majorFunction[IRP_MJ_CREATE] = SortRequest;
    majorFunction[IRP_MJ_CLOSE] = SortRequest;
    majorFunction[IRP_MJ_DEVICE_CONTROL] = SortRequest;
    return STATUS_SUCCESS;
}
