/*===========================================================================
  xppaneltest_probe.c -- XPPNLK.SYS: asks the panel of the test's display
                    adapter itself, for test/xppaneltest.c.

  What a program is told about the brightness proves nothing about the panel.
  This driver calls the methods of the panel's ACPI device -- how bright it is,
  how often that was set, on which power the machine runs --, and it turns the
  panel's device off and on, as win32k.sys does with the monitors of the
  desktop. It runs on Windows 2000 and on Windows XP.
===========================================================================*/
#include "exntos.h"
#include "xppaneltest.h"

__declspec(dllimport) extern PVOID IoDriverObjectType;
__declspec(dllimport) NTSTATUS __stdcall IoCreateSymbolicLink(UNICODE_STRING *link, UNICODE_STRING *target);
__declspec(dllimport) NTSTATUS __stdcall IoDeleteSymbolicLink(UNICODE_STRING *link);
__declspec(dllimport) PVOID    __stdcall IoGetAttachedDeviceReference(PVOID deviceObject);
__declspec(dllimport) NTSTATUS __stdcall IoEnumerateDeviceObjectList(PVOID driverObject, PVOID *list, ULONG listBytes, ULONG *count);
__declspec(dllimport) NTSTATUS __stdcall ObReferenceObjectByName(UNICODE_STRING *objectName, ULONG attributes,
                                                                 PVOID passedAccessState, ULONG desiredAccess, PVOID objectType,
                                                                 CHAR accessMode, PVOID parseContext, PVOID *object);
__declspec(dllimport) PVOID    __stdcall IoBuildDeviceIoControlRequest(ULONG ioControlCode, PVOID deviceObject, PVOID input,
                                                                       ULONG inputBytes, PVOID output, ULONG outputBytes,
                                                                       BOOLEAN isInternal, KEVENT *event, IO_STATUS_BLOCK *ioStatus);
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
typedef void (__stdcall *POWER_COMPLETION)(PVOID deviceObject, UCHAR minorFunction, ULONG powerState, PVOID context,
                                           IO_STATUS_BLOCK *ioStatus);
__declspec(dllimport) NTSTATUS __stdcall PoRequestPowerIrp(PVOID deviceObject, UCHAR minorFunction, ULONG powerState,
                                                           POWER_COMPLETION completion, PVOID context, PVOID *irp);

#define DEVICE_FLAGS                    0x1C        /* DEVICE_OBJECT.Flags          */
#define DEVICE_IS_ENUMERATED            0x1000UL    /* DO_BUS_ENUMERATED_DEVICE     */
#define DEVICES_MAXIMUM                 32
#define SET_POWER                       2           /* IRP_MN_SET_POWER             */
#define PROBE_STATUS_NO_SUCH_DEVICE     ((NTSTATUS)0xC000000EL)

/* acpiioct.h */
#define EVALUATE_METHOD                 0x0032C004UL
typedef struct _METHOD_INPUT {
    ULONG  Signature, Method, ArgumentBytes, ArgumentCount;
    USHORT Type, DataBytes;
    ULONG  Data;
} METHOD_INPUT;
#define WITHOUT_ARGUMENTS               0x42696541UL    /* 'AeiB': the first two members only */
#define WITH_ARGUMENTS                  0x43696541UL    /* 'AeiC'                             */
typedef struct _METHOD_OUTPUT {
    ULONG  Signature, Length, Count;
    USHORT Type, DataBytes;
    ULONG  Data;
} METHOD_OUTPUT;

static PVOID g_probeDevice;

/* A method that returns an integer, or nothing (`value` is 0 then). */
static NTSTATUS CallMethod(PVOID topDevice, const PANEL_CALL *call, ULONG *value)
{
    IO_STATUS_BLOCK ioStatus;
    METHOD_OUTPUT output;
    METHOD_INPUT input;
    NTSTATUS status;
    KEVENT done;
    PVOID irp;

    input.Signature = call->HasArgument ? WITH_ARGUMENTS : WITHOUT_ARGUMENTS;
    input.Method = call->Method;
    input.ArgumentBytes = 8;
    input.ArgumentCount = 1;
    input.Type = 0;
    input.DataBytes = sizeof(ULONG);
    input.Data = call->Argument;
    memset(&output, 0, sizeof(output));
    ioStatus.Status = 0;
    ioStatus.Information = 0;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    irp = IoBuildDeviceIoControlRequest(EVALUATE_METHOD, topDevice, &input, call->HasArgument ? sizeof(input) : 2 * sizeof(ULONG),
                                        &output, sizeof(output), FALSE, &done, &ioStatus);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = IofCallDriver(topDevice, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        status = ioStatus.Status;
    }
    *value = output.Count != 0 ? output.Data : 0;
    return status;
}

/* The panel among the devices of the test's display miniport: the one device
   the video port has enumerated that knows the test's own method. Both the
   device and the top of its stack are referenced for the caller. */
static BOOLEAN FindPanel(PVOID *panel, PVOID *top)
{
    static const PANEL_CALL askLevel = { PANEL_METHOD_LEVEL, FALSE, 0 };
    PVOID driverObject, devices[DEVICES_MAXIMUM];
    UNICODE_STRING name;
    ULONG count = 0, index, level;
    NTSTATUS status;

    *panel = *top = NULL;
    RtlInitUnicodeString(&name, L"\\Driver\\" PANEL_DISPLAY_SERVICE);
    if (!NT_SUCCESS(ObReferenceObjectByName(&name, OBJ_CASE_INSENSITIVE, NULL, 0, IoDriverObjectType, KERNEL_MODE, NULL, &driverObject)))
        return FALSE;
    status = IoEnumerateDeviceObjectList(driverObject, devices, sizeof(devices), &count);
    ObfDereferenceObject(driverObject);
    if (!NT_SUCCESS(status)) return FALSE;
    for (index = 0; index < count; index++) {
        if (*panel == NULL && (*(ULONG *)((UCHAR *)devices[index] + DEVICE_FLAGS) & DEVICE_IS_ENUMERATED) != 0) {
            *top = IoGetAttachedDeviceReference(devices[index]);
            if (NT_SUCCESS(CallMethod(*top, &askLevel, &level))) {
                *panel = devices[index];
                continue;                                   /* its reference is the caller's */
            }
            ObfDereferenceObject(*top);
        }
        ObfDereferenceObject(devices[index]);
    }
    return *panel != NULL;
}

typedef struct _POWER_WAIT { KEVENT Done; NTSTATUS Status; } POWER_WAIT;

static void __stdcall PowerIsSet(PVOID deviceObject, UCHAR minorFunction, ULONG powerState, PVOID context, IO_STATUS_BLOCK *ioStatus)
{
    POWER_WAIT *wait = (POWER_WAIT *)context;
    (void)deviceObject; (void)minorFunction; (void)powerState;
    wait->Status = ioStatus->Status;
    KeSetEvent(&wait->Done, 0, FALSE);
}

static NTSTATUS SetPanelPower(PVOID panel, ULONG powerState)
{
    POWER_WAIT wait;
    NTSTATUS status;
    KeInitializeEvent(&wait.Done, NOTIFICATION_EVENT, FALSE);
    status = PoRequestPowerIrp(panel, SET_POWER, powerState, PowerIsSet, &wait, NULL);
    if (status != STATUS_PENDING) return status;
    KeWaitForSingleObject(&wait.Done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    return wait.Status;
}

static NTSTATUS __stdcall Dispatch(PVOID deviceObject, PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    ULONG *buffer = *(ULONG **)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG returned = 0, value = 0;
    PVOID panel, top;

    (void)deviceObject;
    if (stack[STACK_MAJOR_FUNCTION] == IRP_MJ_DEVICE_CONTROL) {
        ULONG code = *(const ULONG *)(stack + STACK_IO_CONTROL_CODE);
        ULONG inputBytes = *(const ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH);
        ULONG outputBytes = *(const ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH);
        if (!((code == IOCTL_PANEL_CALL_METHOD && inputBytes >= sizeof(PANEL_CALL) && outputBytes >= sizeof(ULONG)) ||
              (code == IOCTL_PANEL_SET_POWER && inputBytes >= sizeof(ULONG)))) {
            status = STATUS_INVALID_PARAMETER;
        } else if (!FindPanel(&panel, &top)) {
            status = PROBE_STATUS_NO_SUCH_DEVICE;
        } else {
            if (code == IOCTL_PANEL_SET_POWER) {
                status = SetPanelPower(panel, *buffer);
            } else {
                PANEL_CALL call = *(const PANEL_CALL *)buffer;
                status = CallMethod(top, &call, &value);
                *buffer = value;
                returned = sizeof(ULONG);
            }
            ObfDereferenceObject(top);
            ObfDereferenceObject(panel);
        }
    }
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = NT_SUCCESS(status) ? returned : 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static void __stdcall Unload(PVOID driverObject)
{
    UNICODE_STRING link;
    (void)driverObject;
    RtlInitUnicodeString(&link, PANEL_PROBE_LINK_NAME);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(g_probeDevice);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, PVOID registryPath)
{
    DRIVER_DISPATCH *dispatch = (DRIVER_DISPATCH *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    UNICODE_STRING name, link;
    NTSTATUS status;

    (void)registryPath;
    RtlInitUnicodeString(&name, PANEL_PROBE_DEVICE_NAME);
    RtlInitUnicodeString(&link, PANEL_PROBE_LINK_NAME);
    status = IoCreateDevice(driverObject, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_probeDevice);
    if (!NT_SUCCESS(status)) return status;
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_probeDevice);
        return status;
    }
    dispatch[IRP_MJ_CREATE] = dispatch[IRP_MJ_CLOSE] = dispatch[IRP_MJ_DEVICE_CONTROL] = Dispatch;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)Unload;
    return STATUS_SUCCESS;
}
