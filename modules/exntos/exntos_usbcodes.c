/*============================================================================
 * exntos_usbcodes.c -- the control codes of a USB hub Windows XP added, for the
 *                      hubs of USB 1.1 (usbhub.sys):
 *                        IOCTL_USB_GET_HUB_CAPABILITIES
 *                        IOCTL_USB_GET_NODE_CONNECTION_ATTRIBUTES
 *                        IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX
 *                        IOCTL_USB_HUB_CYCLE_PORT
 *
 * WHO CALLS THEM
 * --------------
 * The programs that show the tree of USB devices or start a device again
 * without pulling its plug.
 *
 * WHAT WINDOWS XP DOES (usbhub.sys 5.1.2600.5512, read with its public symbols)
 * ---------------------------------------------------------------------------
 *   - the capabilities: one bit, whether the hub works at high speed (USB 2.0);
 *   - the attributes of a port: whether something is connected, and what the
 *     controller's driver knows of the port (shared with a USB 2.0 controller,
 *     without a connector, ...);
 *   - the information about the device on a port, as the older code gives it but
 *     for one byte: its speed -- low, full, high -- instead of "low speed or
 *     not";
 *   - cycling a port: the device on it goes and comes back, as if its plug had
 *     been pulled. A port the hub does not have is no error; a port without a
 *     device is.
 *
 * ON WINDOWS 2000
 * ---------------
 * Service Pack 4's drivers for USB 2.0 controllers (usbport.sys, usbhub20.sys)
 * answer all four themselves. The drivers for UHCI and OHCI controllers are
 * Windows 2000's own of 1999: their hubs and devices know low and full speed
 * only, and their controllers' drivers know nothing more about a port.
 *
 * Cycling a port is a request Windows 2000's hub driver has for the driver of the
 * device on it (IOCTL_INTERNAL_USB_CYCLE_PORT). Here the device is looked for
 * among the hub driver's (IoEnumerateDeviceObjectList, which the Update Rollup's
 * kernel has as Windows XP's): each of them tells which hub and port it is on.
 *
 * PASSIVE_LEVEL.
 *============================================================================*/
#include "exntos.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) NTSTATUS __stdcall IoEnumerateDeviceObjectList(PVOID driverObject, PVOID *deviceObjectList,
                                                                     ULONG deviceObjectListSize, ULONG *actualCount);

#define USB_POOL_TAG                                    0x5578784EUL    /* "NxxU" */

#define IOCTL_USB_GET_NODE_INFORMATION                  0x00220408UL    /* Windows 2000's own           */
#define IOCTL_USB_GET_NODE_CONNECTION_INFORMATION       0x0022040CUL
#define IOCTL_USB_GET_HUB_CAPABILITIES                  0x0022043CUL
#define IOCTL_USB_GET_NODE_CONNECTION_ATTRIBUTES        0x00220440UL
#define IOCTL_USB_HUB_CYCLE_PORT                        0x00220444UL
#define IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX    0x00220448UL
/* Between drivers, to the device on a port. */
#define IOCTL_INTERNAL_USB_CYCLE_PORT                   0x0022001FUL
#define IOCTL_INTERNAL_USB_GET_PARENT_HUB_INFO          0x0022042CUL    /* the number it has in Windows 2000 */

#pragma pack(push, 1)
typedef struct _NODE_CONNECTION_INFORMATION {           /* USB_NODE_CONNECTION_INFORMATION(_EX)          */
    ULONG  ConnectionIndex;                             /* the port, from 1 on                           */
    UCHAR  DeviceDescriptor[18];
    UCHAR  CurrentConfigurationValue;
    UCHAR  Speed;                                       /* the older code: TRUE for low speed            */
    UCHAR  DeviceIsHub;
    USHORT DeviceAddress;                               /* 0: there is no device that works              */
    ULONG  NumberOfOpenPipes;
    ULONG  ConnectionStatus;                            /* the pipes follow                              */
} NODE_CONNECTION_INFORMATION;
#pragma pack(pop)
typedef char AssertConnectionInformationSize[sizeof(NODE_CONNECTION_INFORMATION) == 0x23 ? 1 : -1];
enum { USB_LOW_SPEED, USB_FULL_SPEED, USB_HIGH_SPEED };

typedef struct _NODE_CONNECTION_ATTRIBUTES { ULONG ConnectionIndex, ConnectionStatus, PortAttributes; } NODE_CONNECTION_ATTRIBUTES;
#define NODE_INFORMATION_BYTES                          0x4C            /* USB_NODE_INFORMATION          */

#define DEVICE_OBJECT_FLAGS                             0x1C
#define DO_BUS_ENUMERATED_DEVICE                        0x00001000UL
#define DEVICES_AT_FIRST                                32u

/* Whether the request came to a hub: the driver also serves the devices on its
   ports and those of several functions. */
static BOOLEAN IsForHub(const EXN_CONTROL_REQUEST *request)
{
    ULONG information[NODE_INFORMATION_BYTES / sizeof(ULONG)];
    memset(information, 0, sizeof(information));
    return NT_SUCCESS(ExnAskDriverItself(request, IOCTL_USB_GET_NODE_INFORMATION, information, sizeof(information), information,
                                         sizeof(information), NULL));
}

static NTSTATUS AskConnection(const EXN_CONTROL_REQUEST *request, ULONG port, NODE_CONNECTION_INFORMATION *connection)
{
    memset(connection, 0, sizeof(*connection));
    connection->ConnectionIndex = port;
    return ExnAskDriverItself(request, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION, connection, sizeof(*connection), connection,
                              sizeof(*connection), NULL);
}

static NTSTATUS GetHubCapabilities(EXN_CONTROL_REQUEST *request)
{
    static const ULONG isHighSpeedHub = 0;
    if (!IsForHub(request)) return EXN_LEFT_TO_THE_DRIVER;
    memset(request->Buffer, 0, request->OutputLength);
    request->Returned = request->OutputLength < sizeof(isHighSpeedHub) ? request->OutputLength : sizeof(isHighSpeedHub);
    memcpy(request->Buffer, &isHighSpeedHub, request->Returned);
    return STATUS_SUCCESS;
}

static NTSTATUS GetConnectionAttributes(EXN_CONTROL_REQUEST *request)
{
    NODE_CONNECTION_ATTRIBUTES *attributes = (NODE_CONNECTION_ATTRIBUTES *)request->Buffer;
    NODE_CONNECTION_INFORMATION connection;
    ULONG port;
    NTSTATUS status;
    if (!IsForHub(request)) return EXN_LEFT_TO_THE_DRIVER;
    if (request->OutputLength < sizeof(*attributes)) return STATUS_BUFFER_TOO_SMALL;
    port = attributes->ConnectionIndex;
    status = AskConnection(request, port, &connection);
    if (!NT_SUCCESS(status)) return status;
    memset(request->Buffer, 0, request->OutputLength);
    attributes->ConnectionIndex = port;
    attributes->ConnectionStatus = connection.ConnectionStatus;
    request->Returned = sizeof(*attributes);
    return STATUS_SUCCESS;
}

static NTSTATUS GetConnectionInformationEx(EXN_CONTROL_REQUEST *request)
{
    NODE_CONNECTION_INFORMATION *connection = (NODE_CONNECTION_INFORMATION *)request->Buffer;
    NTSTATUS status;
    if (!IsForHub(request)) return EXN_LEFT_TO_THE_DRIVER;
    /* The driver's own answer, pipes and all, in the caller's buffer. */
    status = ExnAskDriverItself(request, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION, request->Buffer, request->InputLength, request->Buffer,
                                request->OutputLength, &request->Returned);
    if (NT_SUCCESS(status) && request->OutputLength >= sizeof(*connection))
        connection->Speed = connection->DeviceAddress == 0 || connection->Speed != 0 ? USB_LOW_SPEED : USB_FULL_SPEED;
    return status;
}

/*----------------------------------------------------------------------------
 * The device on a port.
 *--------------------------------------------------------------------------*/
static BOOLEAN IsOnPort(PVOID device, PVOID hub, ULONG port)
{
    PVOID itsHub = NULL;
    ULONG itsPort = 0;
    return (*(const ULONG *)((const UCHAR *)device + DEVICE_OBJECT_FLAGS) & DO_BUS_ENUMERATED_DEVICE) != 0 &&
           NT_SUCCESS(ExnSendInternalControl(device, IOCTL_INTERNAL_USB_GET_PARENT_HUB_INFO, &itsHub, &itsPort)) &&
           itsHub == hub && itsPort == port;
}

/* The device, referenced for the caller, or NULL. */
static PVOID DeviceOnPort(PVOID hubDevice, ULONG port)
{
    PVOID driverObject = *(PVOID *)((UCHAR *)hubDevice + DEVICE_OBJECT_DRIVER_OBJECT), hub, *devices, found = NULL;
    ULONG capacity = DEVICES_AT_FIRST, count, index;
    NTSTATUS status;

    if (!NT_SUCCESS(ExnPhysicalDeviceOf(hubDevice, &hub))) return NULL;
    for (;;) {
        devices = (PVOID *)ExAllocatePoolWithTag(NONPAGED_POOL, capacity * sizeof(PVOID), USB_POOL_TAG);
        if (devices == NULL) break;
        /* All of them, referenced, or -- there are more than fit -- none. */
        status = IoEnumerateDeviceObjectList(driverObject, devices, capacity * sizeof(PVOID), &count);
        for (index = 0; NT_SUCCESS(status) && index < count; index++) {
            if (found == NULL && IsOnPort(devices[index], hub, port)) found = devices[index];
            else ObfDereferenceObject(devices[index]);
        }
        ExFreePool(devices);
        if (status != STATUS_BUFFER_TOO_SMALL) break;
        capacity = count + DEVICES_AT_FIRST;
    }
    ObfDereferenceObject(hub);
    return found;
}

static NTSTATUS CyclePort(EXN_CONTROL_REQUEST *request)
{
    NODE_CONNECTION_INFORMATION connection;
    PVOID device;
    ULONG port;
    NTSTATUS status;
    if (!IsForHub(request)) return EXN_LEFT_TO_THE_DRIVER;
    if (request->InputLength < sizeof(ULONG)) return STATUS_BUFFER_TOO_SMALL;
    port = *(const ULONG *)request->Buffer;
    status = AskConnection(request, port, &connection);
    if (status == STATUS_INVALID_PARAMETER) return STATUS_SUCCESS;      /* the hub has no such port   */
    if (!NT_SUCCESS(status)) return status;
    device = DeviceOnPort(request->DeviceObject, port);
    if (device == NULL) return STATUS_UNSUCCESSFUL;
    status = ExnSendInternalControl(device, IOCTL_INTERNAL_USB_CYCLE_PORT, NULL, NULL);
    ObfDereferenceObject(device);
    return status;
}

const EXN_CONTROL_CODE g_exnUsbHubControlCodes[] = {
    { IOCTL_USB_GET_HUB_CAPABILITIES,               GetHubCapabilities },
    { IOCTL_USB_GET_NODE_CONNECTION_ATTRIBUTES,     GetConnectionAttributes },
    { IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, GetConnectionInformationEx },
    { IOCTL_USB_HUB_CYCLE_PORT,                     CyclePort },
    { 0, NULL }
};
