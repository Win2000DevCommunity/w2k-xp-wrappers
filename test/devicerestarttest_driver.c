/*===========================================================================
  devicerestarttest_driver.c -- DEVREST.SYS: the driver of a root-enumerated
                    device that reports a failure when it is told to, for the
                    test of Windows XP's restart of such a device on Windows
                    2000 (modules/exntos/exntos_devicerestart.c). It is built
                    for Windows 2000 (subsystem 5.00) and runs on both systems.
                    test/devicerestarttest.c (DEVREST.EXE) installs it.

  Each time Plug and Play starts the device, the driver makes a new function
  device object with a device interface, which programs can open. Asked with
  TEST_IOCTL_REPORT_FAILURE, it has Plug and Play ask for the device's state
  (IoInvalidateDeviceState) and answers PNP_DEVICE_FAILED. A control device,
  made in DriverEntry, keeps the driver loaded between two starts and its
  counters with it.
===========================================================================*/
#include "exntos.h"
#include "devicerestarttest.h"

__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) NTSTATUS __stdcall PoCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) void     __stdcall PoStartNextPowerIrp(PVOID irp);
__declspec(dllimport) PVOID    __stdcall IoAttachDeviceToDeviceStack(PVOID sourceDevice, PVOID targetDevice);
__declspec(dllimport) void     __stdcall IoDetachDevice(PVOID targetDevice);
__declspec(dllimport) NTSTATUS __stdcall IoCreateSymbolicLink(UNICODE_STRING *linkName, UNICODE_STRING *deviceName);
__declspec(dllimport) NTSTATUS __stdcall IoDeleteSymbolicLink(UNICODE_STRING *linkName);
typedef struct { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } TEST_GUID;
__declspec(dllimport) NTSTATUS __stdcall IoRegisterDeviceInterface(PVOID physicalDevice, const TEST_GUID *interfaceClass,
                                                                   UNICODE_STRING *referenceString,
                                                                   UNICODE_STRING *symbolicLinkName);
__declspec(dllimport) NTSTATUS __stdcall IoSetDeviceInterfaceState(UNICODE_STRING *symbolicLinkName, BOOLEAN enable);
__declspec(dllimport) void     __stdcall IoInvalidateDeviceState(PVOID physicalDevice);
__declspec(dllimport) void     __stdcall RtlFreeUnicodeString(UNICODE_STRING *string);

static const TEST_GUID kInterface = TEST_INTERFACE_GUID_INIT;

#define DRIVER_OBJECT_DRIVER_EXTENSION  0x18
#define DRIVER_EXTENSION_ADD_DEVICE     0x04
#define DEVICE_OBJECT_FLAGS             0x1C
#define DEVICE_OBJECT_EXTENSION         0x28
#define DO_DEVICE_INITIALIZING          0x00000080UL
#define DO_POWER_PAGABLE                0x00002000UL
#define FILE_DEVICE_SECURE_OPEN         0x00000100UL

#define IRP_MN_START_DEVICE             0x00
#define IRP_MN_QUERY_REMOVE_DEVICE      0x01
#define IRP_MN_CANCEL_REMOVE_DEVICE     0x03
#define IRP_MN_STOP_DEVICE              0x04
#define IRP_MN_QUERY_STOP_DEVICE        0x05
#define IRP_MN_CANCEL_STOP_DEVICE       0x06
#define IRP_MN_QUERY_PNP_DEVICE_STATE   0x14
#define IRP_MN_SURPRISE_REMOVAL         0x17
#define PNP_DEVICE_FAILED               0x00000004UL

#define STATUS_PENDING_VALUE            ((NTSTATUS)0x00000103L)
#define STATUS_MORE_PROCESSING          ((NTSTATUS)0xC0000016L)
#define STATUS_INVALID_REQUEST          ((NTSTATUS)0xC0000010L)
#define STATUS_TOO_SMALL                ((NTSTATUS)0xC0000023L)
#define STATUS_NO_DEVICE                ((NTSTATUS)0xC000000EL)

/* The function device object's extension. */
typedef struct _TEST_DEVICE {
    PVOID            PhysicalDevice;
    PVOID            LowerDevice;
    UNICODE_STRING   InterfaceLink;
    volatile BOOLEAN HasFailed;
} TEST_DEVICE;

static PVOID             g_controlDevice;
static PVOID volatile    g_functionDevice;              /* of the device while it is there, or NULL */
static TEST_DRIVER_STATE g_state;

static TEST_DEVICE *DeviceOf(PVOID deviceObject) { return *(TEST_DEVICE **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION); }
static UCHAR *CurrentLocation(PVOID irp)         { return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION); }

static NTSTATUS Complete(PVOID irp, NTSTATUS status, ULONG information)
{
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = information;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* The request goes to the driver below as it is (IoSkipCurrentIrpStackLocation). */
static NTSTATUS PassDown(const TEST_DEVICE *device, PVOID irp)
{
    *(CHAR *)((UCHAR *)irp + IRP_CURRENT_LOCATION) += 1;
    *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) += IO_STACK_LOCATION_BYTES;
    return IofCallDriver(device->LowerDevice, irp);
}

static NTSTATUS __stdcall WakeWaiter(PVOID deviceObject, PVOID irp, PVOID event)
{
    (void)deviceObject;
    (void)irp;
    KeSetEvent(event, 0, FALSE);
    return STATUS_MORE_PROCESSING;
}

/* The driver below first; the request comes back to this driver. */
static NTSTATUS PassDownAndWait(const TEST_DEVICE *device, PVOID irp)
{
    UCHAR *current = CurrentLocation(irp), *next = current - IO_STACK_LOCATION_BYTES;
    KEVENT isBack;
    NTSTATUS status;
    KeInitializeEvent(&isBack, 0 /* NotificationEvent */, FALSE);
    memcpy(next, current, STACK_COMPLETION_ROUTINE);
    *(PVOID *)(next + STACK_COMPLETION_ROUTINE) = (PVOID)WakeWaiter;
    *(PVOID *)(next + STACK_COMPLETION_CONTEXT) = &isBack;
    next[STACK_CONTROL] = SL_INVOKE_ALWAYS;
    status = IofCallDriver(device->LowerDevice, irp);
    if (status == STATUS_PENDING_VALUE) {
        KeWaitForSingleObject(&isBack, 0 /* Executive */, KERNEL_MODE, FALSE, NULL);
        status = *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS);
    }
    return status;
}

/*---------------------------------------------------------------------------
  Plug and Play.
---------------------------------------------------------------------------*/
static NTSTATUS __stdcall AddDevice(PVOID driverObject, PVOID physicalDevice)
{
    PVOID functionDevice;
    TEST_DEVICE *device;
    ULONG *flags;
    NTSTATUS status = IoCreateDevice(driverObject, sizeof(TEST_DEVICE), NULL, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                     FALSE, &functionDevice);
    if (!NT_SUCCESS(status)) return status;
    device = DeviceOf(functionDevice);
    memset(device, 0, sizeof(*device));
    device->PhysicalDevice = physicalDevice;
    device->LowerDevice = IoAttachDeviceToDeviceStack(functionDevice, physicalDevice);
    if (device->LowerDevice == NULL) {
        IoDeleteDevice(functionDevice);
        return STATUS_NO_DEVICE;
    }
    status = IoRegisterDeviceInterface(physicalDevice, &kInterface, NULL, &device->InterfaceLink);
    if (!NT_SUCCESS(status)) {
        IoDetachDevice(device->LowerDevice);
        IoDeleteDevice(functionDevice);
        return status;
    }
    g_state.DevicesAdded++;
    g_functionDevice = functionDevice;
    flags = (ULONG *)((UCHAR *)functionDevice + DEVICE_OBJECT_FLAGS);
    *flags |= DO_POWER_PAGABLE;
    *flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

static NTSTATUS RemoveDevice(PVOID functionDevice, PVOID irp)
{
    TEST_DEVICE *device = DeviceOf(functionDevice);
    NTSTATUS status;
    g_state.Removals++;
    IoSetDeviceInterfaceState(&device->InterfaceLink, FALSE);
    RtlFreeUnicodeString(&device->InterfaceLink);
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_SUCCESS;
    status = PassDown(device, irp);
    if (g_functionDevice == functionDevice) g_functionDevice = NULL;
    IoDetachDevice(device->LowerDevice);
    IoDeleteDevice(functionDevice);
    return status;
}

static NTSTATUS __stdcall DispatchPnp(PVOID functionDevice, PVOID irp)
{
    TEST_DEVICE *device = DeviceOf(functionDevice);
    NTSTATUS status;
    switch (CurrentLocation(irp)[STACK_MINOR_FUNCTION]) {
    case IRP_MN_START_DEVICE:
        status = PassDownAndWait(device, irp);
        if (NT_SUCCESS(status)) {
            g_state.Starts++;
            status = IoSetDeviceInterfaceState(&device->InterfaceLink, TRUE);
        }
        return Complete(irp, status, 0);
    case IRP_MN_QUERY_PNP_DEVICE_STATE:
        if (device->HasFailed) {
            g_state.FailuresReported++;
            *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) |= PNP_DEVICE_FAILED;
        }
        break;
    case IRP_MN_SURPRISE_REMOVAL:
        g_state.SurpriseRemovals++;
        IoSetDeviceInterfaceState(&device->InterfaceLink, FALSE);
        break;
    case IRP_MN_REMOVE_DEVICE:
        return RemoveDevice(functionDevice, irp);
    case IRP_MN_QUERY_REMOVE_DEVICE:
    case IRP_MN_CANCEL_REMOVE_DEVICE:
    case IRP_MN_STOP_DEVICE:
    case IRP_MN_QUERY_STOP_DEVICE:
    case IRP_MN_CANCEL_STOP_DEVICE:
        break;
    default:
        return PassDown(device, irp);
    }
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_SUCCESS;
    return PassDown(device, irp);
}

static NTSTATUS __stdcall DispatchPower(PVOID functionDevice, PVOID irp)
{
    PoStartNextPowerIrp(irp);
    *(CHAR *)((UCHAR *)irp + IRP_CURRENT_LOCATION) += 1;
    *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) += IO_STACK_LOCATION_BYTES;
    return PoCallDriver(DeviceOf(functionDevice)->LowerDevice, irp);
}

/*---------------------------------------------------------------------------
  Programs.
---------------------------------------------------------------------------*/
static NTSTATUS __stdcall DispatchOpenClose(PVOID deviceObject, PVOID irp)
{
    (void)deviceObject;
    return Complete(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS __stdcall DispatchControl(PVOID deviceObject, PVOID irp)
{
    const UCHAR *request = CurrentLocation(irp);
    PVOID functionDevice;
    if (deviceObject != g_controlDevice) return Complete(irp, STATUS_INVALID_REQUEST, 0);
    switch (*(const ULONG *)(request + STACK_IO_CONTROL_CODE)) {
    case TEST_IOCTL_QUERY_STATE:
        if (*(const ULONG *)(request + STACK_OUTPUT_BUFFER_LENGTH) < sizeof(g_state)) return Complete(irp, STATUS_TOO_SMALL, 0);
        memcpy(*(PVOID *)((UCHAR *)irp + IRP_SYSTEM_BUFFER), &g_state, sizeof(g_state));
        return Complete(irp, STATUS_SUCCESS, sizeof(g_state));
    case TEST_IOCTL_REPORT_FAILURE:
        functionDevice = g_functionDevice;              /* the test removes no device meanwhile */
        if (functionDevice == NULL) return Complete(irp, STATUS_NO_DEVICE, 0);
        DeviceOf(functionDevice)->HasFailed = TRUE;
        IoInvalidateDeviceState(DeviceOf(functionDevice)->PhysicalDevice);
        return Complete(irp, STATUS_SUCCESS, 0);
    default:
        return Complete(irp, STATUS_INVALID_REQUEST, 0);
    }
}

static void __stdcall Unload(PVOID driverObject)
{
    UNICODE_STRING link;
    (void)driverObject;
    RtlInitUnicodeString(&link, TEST_CONTROL_DOS_NAME);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(g_controlDevice);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    PVOID *dispatch = (PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    UNICODE_STRING name, link;
    NTSTATUS status;
    (void)registryPath;

    RtlInitUnicodeString(&name, TEST_CONTROL_NT_NAME);
    RtlInitUnicodeString(&link, TEST_CONTROL_DOS_NAME);
    status = IoCreateDevice(driverObject, 0, &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &g_controlDevice);
    if (!NT_SUCCESS(status)) return status;
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_controlDevice);
        return status;
    }
    dispatch[IRP_MJ_CREATE] = dispatch[IRP_MJ_CLOSE] = dispatch[IRP_MJ_CLEANUP] = (PVOID)DispatchOpenClose;
    dispatch[IRP_MJ_DEVICE_CONTROL] = (PVOID)DispatchControl;
    dispatch[IRP_MJ_PNP] = (PVOID)DispatchPnp;
    dispatch[IRP_MJ_POWER] = (PVOID)DispatchPower;
    *(PVOID *)(*(UCHAR **)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_EXTENSION) + DRIVER_EXTENSION_ADD_DEVICE) = (PVOID)AddDevice;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)Unload;
    return STATUS_SUCCESS;
}
