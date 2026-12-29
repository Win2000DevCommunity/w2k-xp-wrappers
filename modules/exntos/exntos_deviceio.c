/*============================================================================
 * exntos_deviceio.c -- requests of ExNtos.sys's own to another driver's
 *                      device, answered before the call returns.
 *
 *   ExnSendDeviceControl   a device control request; ExnSendDeviceControlAs
 *                          with what else its stack location says
 *   ExnSendInternalControl a request of the kind drivers send each other;
 *                          ExnSendInternalQuery one that returns something
 *   ExnQueryWmiBlock       a block of data a driver has for WMI
 *   ExnTransferSectors     a read or a write of whole sectors
 *   ExnPhysicalDeviceOf    the physical device object under a device object
 *   ExnReferenceDevicesOf  the devices of a driver
 *   ExnQueryCapabilities   what a device says it can do
 *   ExnQueryInterface      the routines a device offers other drivers
 *
 * Each builds the request with the I/O manager's own routine for a request
 * somebody waits for (IoBuildDeviceIoControlRequest, IoBuildSynchronousFsd-
 * Request), hands it to the device and waits for its end. So all of them are
 * for PASSIVE_LEVEL and a thread that may wait.
 *============================================================================*/
#include "exntos.h"

__declspec(dllimport) PVOID    __stdcall IoBuildDeviceIoControlRequest(ULONG ioControlCode, PVOID deviceObject,
                                                                       PVOID inputBuffer, ULONG inputLength,
                                                                       PVOID outputBuffer, ULONG outputLength,
                                                                       BOOLEAN internalDeviceControl, KEVENT *event,
                                                                       IO_STATUS_BLOCK *ioStatusBlock);
__declspec(dllimport) PVOID    __stdcall IoBuildSynchronousFsdRequest(ULONG majorFunction, PVOID deviceObject, PVOID buffer,
                                                                      ULONG length, LONGLONG *startingOffset, KEVENT *event,
                                                                      IO_STATUS_BLOCK *ioStatusBlock);
__declspec(dllimport) PVOID    __stdcall IoGetAttachedDeviceReference(PVOID deviceObject);
__declspec(dllimport) NTSTATUS __stdcall IoEnumerateDeviceObjectList(PVOID driverObject, PVOID *deviceObjectList,
                                                                     ULONG deviceObjectListSize, ULONG *actualCount);
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);

#define STACK_PNP_ARGUMENTS             0x04    /* Parameters: up to four words          */
#define STACK_FIRST_ARGUMENT            0x04    /* Parameters.Others                     */
#define STACK_SECOND_ARGUMENT           0x08
#define STACK_WMI_PROVIDER              0x04    /* Parameters.WMI: the device asked      */
#define STACK_WMI_DATA_PATH             0x08    /* ... the block's GUID                  */
#define STACK_WMI_BUFFER_SIZE           0x0C
#define STACK_WMI_BUFFER                0x10
#define IRP_MJ_SYSTEM_CONTROL           0x17
#define IRP_MN_QUERY_ALL_DATA           0x00
#define WNODE_FLAGS                     0x2C    /* WNODE_HEADER.Flags                    */
#define WNODE_FLAG_TOO_SMALL            0x00000020UL
#define TOO_SMALL_SIZE_NEEDED           0x30    /* WNODE_TOO_SMALL                       */
#define IRP_MN_QUERY_INTERFACE          0x08
#define IRP_MN_QUERY_CAPABILITIES       0x09
#define TARGET_DEVICE_RELATION          4
#define SL_OVERRIDE_VERIFY_VOLUME       0x02    /* a stack location's flag               */
#define DEVICES_AT_FIRST                32u
#define DEVICE_LIST_TAG                 0x4478784EUL    /* "NxxD"                       */

/* The stack location the device called will get. */
static UCHAR *NextStackLocation(PVOID irp)
{
    return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - IO_STACK_LOCATION_BYTES;
}

/* The request to its device, and its end. */
static NTSTATUS CallAndWait(PVOID deviceObject, PVOID irp, KEVENT *done, const IO_STATUS_BLOCK *ioStatus)
{
    NTSTATUS status = IofCallDriver(deviceObject, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        status = ioStatus->Status;
    }
    return status;
}

NTSTATUS ExnSendDeviceControlAs(PVOID deviceObject, ULONG ioControlCode, const void *input, ULONG inputLength, PVOID output,
                                ULONG outputLength, UCHAR stackFlags, const void *type3InputBuffer, ULONG *returnedLength)
{
    IO_STATUS_BLOCK ioStatus;
    NTSTATUS status;
    KEVENT done;
    PVOID irp;

    ioStatus.Status = STATUS_UNSUCCESSFUL;
    ioStatus.Information = 0;
    if (returnedLength != NULL) *returnedLength = 0;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    irp = IoBuildDeviceIoControlRequest(ioControlCode, deviceObject, (PVOID)input, inputLength, output, outputLength, FALSE,
                                        &done, &ioStatus);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    NextStackLocation(irp)[STACK_FLAGS] |= stackFlags;
    if (type3InputBuffer != NULL) *(const void **)(NextStackLocation(irp) + STACK_TYPE3_INPUT_BUFFER) = type3InputBuffer;
    status = CallAndWait(deviceObject, irp, &done, &ioStatus);
    if (returnedLength != NULL && NT_SUCCESS(status)) *returnedLength = (ULONG)ioStatus.Information;
    return status;
}

NTSTATUS ExnSendDeviceControl(PVOID deviceObject, ULONG ioControlCode, const void *input, ULONG inputLength, PVOID output,
                              ULONG outputLength, ULONG *returnedLength)
{
    return ExnSendDeviceControlAs(deviceObject, ioControlCode, input, inputLength, output, outputLength, 0, NULL, returnedLength);
}

/* IRP_MJ_INTERNAL_DEVICE_CONTROL with two arguments and no buffers. */
NTSTATUS ExnSendInternalControl(PVOID deviceObject, ULONG ioControlCode, PVOID firstArgument, PVOID secondArgument)
{
    IO_STATUS_BLOCK ioStatus;
    KEVENT done;
    PVOID irp;

    ioStatus.Status = STATUS_UNSUCCESSFUL;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    irp = IoBuildDeviceIoControlRequest(ioControlCode, deviceObject, NULL, 0, NULL, 0, TRUE, &done, &ioStatus);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    *(PVOID *)(NextStackLocation(irp) + STACK_FIRST_ARGUMENT) = firstArgument;
    *(PVOID *)(NextStackLocation(irp) + STACK_SECOND_ARGUMENT) = secondArgument;
    return CallAndWait(deviceObject, irp, &done, &ioStatus);
}

/* IRP_MJ_INTERNAL_DEVICE_CONTROL that returns something in `output`. */
NTSTATUS ExnSendInternalQuery(PVOID deviceObject, ULONG ioControlCode, PVOID output, ULONG outputLength, ULONG *returnedLength)
{
    IO_STATUS_BLOCK ioStatus;
    NTSTATUS status;
    KEVENT done;
    PVOID irp;

    ioStatus.Status = STATUS_UNSUCCESSFUL;
    ioStatus.Information = 0;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    irp = IoBuildDeviceIoControlRequest(ioControlCode, deviceObject, NULL, 0, output, outputLength, TRUE, &done, &ioStatus);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = CallAndWait(deviceObject, irp, &done, &ioStatus);
    *returnedLength = NT_SUCCESS(status) ? (ULONG)ioStatus.Information : 0;
    return status;
}

/* Every instance of a block, as the WMI service asks a driver for it: `answer`
   (nonpaged) gets the WNODE_ALL_DATA. STATUS_BUFFER_TOO_SMALL, and the size the
   answer has, when it does not fit. */
NTSTATUS ExnQueryWmiBlock(PVOID deviceObject, const EXN_GUID *block, UCHAR *answer, ULONG answerBytes, ULONG *neededBytes)
{
    IO_STATUS_BLOCK ioStatus;
    NTSTATUS status;
    KEVENT done;
    UCHAR *stack;
    PVOID irp;

    *neededBytes = 0;
    memset(answer, 0, answerBytes);
    ioStatus.Status = STATUS_UNSUCCESSFUL;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    /* The I/O manager has no routine for a WMI request somebody waits for. The one
       for Plug and Play requests builds the same, but for the function and its
       arguments, which are the caller's to fill in there, too. */
    irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, deviceObject, NULL, 0, NULL, &done, &ioStatus);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_NOT_SUPPORTED;
    stack = NextStackLocation(irp);
    stack[STACK_MAJOR_FUNCTION] = IRP_MJ_SYSTEM_CONTROL;
    stack[STACK_MINOR_FUNCTION] = IRP_MN_QUERY_ALL_DATA;
    *(PVOID *)(stack + STACK_WMI_PROVIDER) = deviceObject;
    *(const EXN_GUID **)(stack + STACK_WMI_DATA_PATH) = block;
    *(ULONG *)(stack + STACK_WMI_BUFFER_SIZE) = answerBytes;
    *(UCHAR **)(stack + STACK_WMI_BUFFER) = answer;
    status = CallAndWait(deviceObject, irp, &done, &ioStatus);
    if (NT_SUCCESS(status) && (*(const ULONG *)(answer + WNODE_FLAGS) & WNODE_FLAG_TOO_SMALL) != 0) {
        *neededBytes = *(const ULONG *)(answer + TOO_SMALL_SIZE_NEEDED);
        status = STATUS_BUFFER_TOO_SMALL;
    }
    return status;
}

NTSTATUS ExnTransferSectors(PVOID deviceObject, ULONG majorFunction, LONGLONG byteOffset, PVOID buffer, ULONG length)
{
    IO_STATUS_BLOCK ioStatus;
    KEVENT done;
    PVOID irp;

    ioStatus.Status = STATUS_UNSUCCESSFUL;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    irp = IoBuildSynchronousFsdRequest(majorFunction, deviceObject, buffer, length, &byteOffset, &done, &ioStatus);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    /* Below the file systems: a changed medium is not this request's matter. */
    NextStackLocation(irp)[STACK_FLAGS] |= SL_OVERRIDE_VERIFY_VOLUME;
    return CallAndWait(deviceObject, irp, &done, &ioStatus);
}

/* A question of the Plug and Play manager's to a device's stack, from its top:
   `arguments` stand where its parameters do. */
static NTSTATUS AskStack(PVOID deviceObject, UCHAR minorFunction, const void *arguments, ULONG argumentBytes, ULONG_PTR *information)
{
    PVOID top = IoGetAttachedDeviceReference(deviceObject), irp;
    IO_STATUS_BLOCK ioStatus;
    KEVENT done;
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;

    ioStatus.Information = 0;
    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, top, NULL, 0, NULL, &done, &ioStatus);
    if (irp != NULL) {
        NextStackLocation(irp)[STACK_MINOR_FUNCTION] = minorFunction;
        memcpy(NextStackLocation(irp) + STACK_PNP_ARGUMENTS, arguments, argumentBytes);
        *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_NOT_SUPPORTED;
        status = CallAndWait(top, irp, &done, &ioStatus);
    }
    ObfDereferenceObject(top);
    *information = ioStatus.Information;
    return status;
}

/* Every device object of a driver, referenced for the caller. */
PVOID *ExnReferenceDevicesOf(PVOID driverObject, ULONG *count)
{
    ULONG capacity = DEVICES_AT_FIRST;
    PVOID *devices;
    NTSTATUS status;
    for (;;) {
        *count = 0;
        devices = (PVOID *)ExAllocatePoolWithTag(NONPAGED_POOL, capacity * sizeof(PVOID), DEVICE_LIST_TAG);
        if (devices == NULL) return NULL;
        /* All of them, referenced, or -- there are more than fit -- none. */
        status = IoEnumerateDeviceObjectList(driverObject, devices, capacity * sizeof(PVOID), count);
        if (NT_SUCCESS(status)) return devices;
        ExFreePool(devices);
        if (status != STATUS_BUFFER_TOO_SMALL) break;
        capacity = *count + DEVICES_AT_FIRST;
    }
    *count = 0;
    return NULL;
}

/* The physical device object under a device object, as Windows XP finds it;
   referenced for the caller. */
NTSTATUS ExnPhysicalDeviceOf(PVOID deviceObject, PVOID *physicalDevice)
{
    struct { ULONG Count; PVOID Objects[1]; } *relations;       /* DEVICE_RELATIONS */
    ULONG_PTR information;
    ULONG relationType = TARGET_DEVICE_RELATION;
    NTSTATUS status = AskStack(deviceObject, IRP_MN_QUERY_DEVICE_RELATIONS, &relationType, sizeof(relationType), &information);
    if (NT_SUCCESS(status)) {
        relations = (PVOID)information;
        *physicalDevice = relations->Objects[0];                /* the driver referenced it */
        ExFreePool(relations);
    }
    return status;
}

/* What a device can do. */
NTSTATUS ExnQueryCapabilities(PVOID deviceObject, EXN_DEVICE_CAPABILITIES *capabilities)
{
    ULONG_PTR information;
    memset(capabilities, 0, sizeof(*capabilities));
    capabilities->Size = sizeof(*capabilities);
    capabilities->Version = 1;
    capabilities->Address = capabilities->UINumber = 0xFFFFFFFFUL;
    return AskStack(deviceObject, IRP_MN_QUERY_CAPABILITIES, &capabilities, sizeof(capabilities), &information);
}

/* The interface of a device below `deviceObject`, or its own. */
NTSTATUS ExnQueryInterface(PVOID deviceObject, const EXN_GUID *interfaceType, USHORT size, USHORT version, PVOID interface)
{
    struct { const EXN_GUID *InterfaceType; USHORT Size, Version; PVOID Interface, SpecificData; } arguments =
        { interfaceType, size, version, interface, NULL };
    ULONG_PTR information;
    return AskStack(deviceObject, IRP_MN_QUERY_INTERFACE, &arguments, sizeof(arguments), &information);
}
