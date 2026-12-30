/*============================================================================
 * exntos_usbwmi.c -- the firmware revision of a USB device in WMI, as Windows
 *                    XP's hub driver tells it.
 *
 * WHY
 * ---
 * Whether a camera, a modem or a reader still has the firmware with the fault, a
 * program finds on Windows XP in the class MSDeviceUI_FirmwareRevision of
 * root\wmi: every USB device that has started is there with the name of its
 * instance ("USB\Vid_0627&Pid_0001\...") and a text such as "01.10". On Windows
 * 2000 the number is only in the device's descriptor, which programs do not get
 * at, and in the middle of its hardware identifier.
 *
 * WHAT WINDOWS XP DOES (usbhub.sys 5.1.2600.5512, read with its public symbols)
 * ---------------------------------------------------------------------------
 * When a device on a port starts, the hub driver registers its physical device
 * object with WMI, with one block, and withdraws it when the device is removed.
 * The block is a text made of the two bytes of the descriptor's bcdDevice, digit
 * by digit: '0' plus the digit's value, also for one above 9, which such a number
 * should not have. What a device of several functions is divided into has no
 * block: the device itself has it.
 *
 * ON WINDOWS 2000 (usbhub.sys, and Service Pack 4's usbhub20.sys)
 * --------------------------------------------------------------
 * The same objects are there, and their driver answers WMI "not supported". Two
 * of its dispatch entries lead here (in memory): the requests of WMI for a device
 * on a port are answered with WMILIB.SYS, and a device's start and removal are
 * followed. bcdDevice is taken from the hardware identifier the hub driver has
 * given the device ("USB\Vid_0627&Pid_0001&Rev_0110").
 *
 * The class is in modules/exwmiprv/xpdrivers.mof.
 *============================================================================*/
#include "exntos_wmilib.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) NTSTATUS __stdcall IoWMIRegistrationControl(PVOID deviceObject, ULONG action);
__declspec(dllimport) NTSTATUS __stdcall IoGetDeviceProperty(PVOID deviceObject, int deviceProperty, ULONG bufferLength, PVOID buffer,
                                                             ULONG *returnedLength);

#define IRP_MJ_SYSTEM_CONTROL           0x17
#define IRP_MN_START_DEVICE             0x00            /* of IRP_MJ_PNP                             */
#define DEVICE_OBJECT_ATTACHED          0x10            /* PDEVICE_OBJECT: the driver above it       */
#define DEVICE_OBJECT_FLAGS             0x1C
#define DO_BUS_ENUMERATED_DEVICE        0x00001000UL
#define DEVICE_PROPERTY_HARDWARE_ID     1               /* DevicePropertyHardwareID, REG_MULTI_SZ    */
#define HARDWARE_ID_CHARACTERS          200             /* "USB\Vid_vvvv&Pid_pppp&Rev_rrrr" and more */
#define WMIREG_FLAG_INSTANCE_PDO        0x00000020UL    /* the instance has the device's name        */
#define REVISION_DIGITS                 4u

static const EXN_GUID kFirmwareRevisionBlock =          /* MSDeviceUI_FirmwareRevision               */
    { 0x4504B1D4, 0xC5EE, 0x4DF6, { 0x95, 0x1F, 0x16, 0x18, 0x0E, 0x3D, 0xD8, 0x15 } };
static const WMILIB_BLOCK kUsbDeviceBlocks[] = { { &kFirmwareRevisionBlock, 1, 0 } };

/* The hub drivers served, with their own routines. */
typedef struct _HUB_DRIVER {
    PVOID volatile  DriverObject;                       /* NULL: this place is free                  */
    DRIVER_DISPATCH PlugAndPlay, SystemControl;
} HUB_DRIVER;
static HUB_DRIVER g_hubDrivers[2];                      /* usbhub.sys, usbhub20.sys                  */
#define HUB_DRIVERS                     (sizeof(g_hubDrivers) / sizeof(g_hubDrivers[0]))

static const HUB_DRIVER *HubDriverOf(PVOID device)
{
    PVOID driverObject = *(PVOID *)((UCHAR *)device + DEVICE_OBJECT_DRIVER_OBJECT);
    ULONG index;
    for (index = 0; index < HUB_DRIVERS; index++) if (g_hubDrivers[index].DriverObject == driverObject) return &g_hubDrivers[index];
    return NULL;                                        /* cannot be: every driver sent here has its record */
}

/*----------------------------------------------------------------------------
 * The device.
 *--------------------------------------------------------------------------*/
static ULONG ValueOfHexDigit(WCHAR character)
{
    if (character >= '0' && character <= '9') return (ULONG)(character - '0');
    if (character >= 'A' && character <= 'F') return (ULONG)(character - 'A' + 10);
    if (character >= 'a' && character <= 'f') return (ULONG)(character - 'a' + 10);
    return 16;
}

/* What follows `part` in an identifier, whose letters may be capitals or not; NULL: it is not in it. */
static const WCHAR *Behind(const WCHAR *identifier, const char *part)
{
    ULONG length;
    for (; *identifier != 0; identifier++) {
        for (length = 0; part[length] != 0 && (identifier[length] | 0x20) == ((WCHAR)part[length] | 0x20); length++) { }
        if (part[length] == 0) return identifier + length;
    }
    return NULL;
}

/* The digits of bcdDevice. FALSE: this is no device on a port -- the hub driver has others, a
   hub's own and the functions of a device -- or it has no descriptor. PASSIVE_LEVEL. */
static BOOLEAN ReadRevision(PVOID device, ULONG digits[REVISION_DIGITS])
{
    WCHAR hardwareId[HARDWARE_ID_CHARACTERS + 1];
    const WCHAR *revision;
    ULONG bytes, digit;
    if ((*(const ULONG *)((const UCHAR *)device + DEVICE_OBJECT_FLAGS) & DO_BUS_ENUMERATED_DEVICE) == 0 ||
        !NT_SUCCESS(IoGetDeviceProperty(device, DEVICE_PROPERTY_HARDWARE_ID, HARDWARE_ID_CHARACTERS * sizeof(WCHAR), hardwareId, &bytes)))
        return FALSE;
    hardwareId[bytes / sizeof(WCHAR)] = 0;              /* the first identifier has the most to say */
    revision = Behind(hardwareId, "&rev_");
    if (revision == NULL || Behind(hardwareId, "&mi_") != NULL) return FALSE;
    for (digit = 0; digit < REVISION_DIGITS; digit++) {
        digits[digit] = ValueOfHexDigit(revision[digit]);
        if (digits[digit] > 15) return FALSE;
    }
    return TRUE;
}

/*----------------------------------------------------------------------------
 * WMI's requests.
 *--------------------------------------------------------------------------*/
static NTSTATUS __stdcall QueryUsbRegistration(PVOID device, ULONG *flags, UNICODE_STRING *instanceName, UNICODE_STRING **registryPath,
                                               UNICODE_STRING *mofResourceName, PVOID *physicalDevice)
{
    static UNICODE_STRING noKey;                        /* the class is not in the driver's resources */
    (void)instanceName; (void)mofResourceName;
    *flags = WMIREG_FLAG_INSTANCE_PDO;
    *registryPath = &noKey;
    *physicalDevice = device;
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall QueryUsbBlock(PVOID device, PVOID irp, ULONG block, ULONG firstInstance, ULONG instanceCount,
                                        ULONG *instanceLengths, ULONG available, UCHAR *buffer)
{
    WMI_DATA data = { buffer, available, 0 };
    ULONG digits[REVISION_DIGITS];
    WCHAR text[REVISION_DIGITS + 1];
    NTSTATUS status = STATUS_SUCCESS;
    if (block != 0) return ExnCompleteWmiRequest(device, irp, STATUS_WMI_GUID_NOT_FOUND, 0);
    if (firstInstance != 0 || instanceCount != 1) return ExnCompleteWmiRequest(device, irp, STATUS_WMI_INSTANCE_NOT_FOUND, 0);
    if (ReadRevision(device, digits)) {
        text[0] = (WCHAR)('0' + digits[0]);
        text[1] = (WCHAR)('0' + digits[1]);
        text[2] = '.';
        text[3] = (WCHAR)('0' + digits[2]);
        text[4] = (WCHAR)('0' + digits[3]);
        ExnPutWmiText(&data, text, REVISION_DIGITS + 1);
    } else {
        status = STATUS_UNSUCCESSFUL;
    }
    return ExnCompleteWmiData(device, irp, status, &data, instanceLengths);
}

static const WMILIB_CONTEXT kUsbDeviceContext = {
    sizeof(kUsbDeviceBlocks) / sizeof(kUsbDeviceBlocks[0]), kUsbDeviceBlocks, QueryUsbRegistration, QueryUsbBlock, NULL, NULL, NULL, NULL
};

static NTSTATUS __stdcall DispatchSystemControl(PVOID device, PVOID irp)
{
    ULONG digits[REVISION_DIGITS];
    if (ReadRevision(device, digits)) return ExnAnswerWmiRequest(&kUsbDeviceContext, device, irp);
    return HubDriverOf(device)->SystemControl(device, irp);
}

/*----------------------------------------------------------------------------
 * A device starts and goes.
 *--------------------------------------------------------------------------*/
static void RegisterDevice(PVOID device)
{
    ULONG digits[REVISION_DIGITS];
    if (ReadRevision(device, digits)) IoWMIRegistrationControl(device, WMIREG_ACTION_REGISTER);
}

static NTSTATUS __stdcall DispatchPlugAndPlay(PVOID device, PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    UCHAR minorFunction = stack[STACK_MINOR_FUNCTION];  /* the request is gone when the driver returns */
    BOOLEAN isOnPort = (*(const ULONG *)((const UCHAR *)device + DEVICE_OBJECT_FLAGS) & DO_BUS_ENUMERATED_DEVICE) != 0;
    NTSTATUS status;
    /* One that has not been registered is not found, and nothing happens. The driver deletes the object. */
    if (isOnPort && minorFunction == IRP_MN_REMOVE_DEVICE) IoWMIRegistrationControl(device, WMIREG_ACTION_DEREGISTER);
    status = HubDriverOf(device)->PlugAndPlay(device, irp);
    if (isOnPort && minorFunction == IRP_MN_START_DEVICE && NT_SUCCESS(status)) RegisterDevice(device);
    return status;
}

void ExnExtendUsbHubWmi(PVOID driverObject)
{
    DRIVER_DISPATCH volatile *routines = (DRIVER_DISPATCH volatile *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    HUB_DRIVER *hub = NULL;
    PVOID *devices;
    ULONG count, index;
    if (!ExnFindWmiLibrary()) return;
    for (index = 0; index < HUB_DRIVERS && hub == NULL; index++)        /* the two may start at the same time */
        if (InterlockedCompareExchange((LONG volatile *)&g_hubDrivers[index].DriverObject, (LONG)driverObject, 0) == 0) hub = &g_hubDrivers[index];
    if (hub == NULL) return;
    /* The record first: requests come here from the moment the routines stand in the driver object. */
    hub->PlugAndPlay = routines[IRP_MJ_PNP];
    hub->SystemControl = routines[IRP_MJ_SYSTEM_CONTROL];
    InterlockedExchange((LONG volatile *)&routines[IRP_MJ_SYSTEM_CONTROL], (LONG)DispatchSystemControl);
    InterlockedExchange((LONG volatile *)&routines[IRP_MJ_PNP], (LONG)DispatchPlugAndPlay);
    /* Those that have started already have a driver above them. */
    devices = ExnReferenceDevicesOf(driverObject, &count);
    for (index = 0; index < count; index++) {
        if (*(PVOID const *)((const UCHAR *)devices[index] + DEVICE_OBJECT_ATTACHED) != NULL) RegisterDevice(devices[index]);
        ObfDereferenceObject(devices[index]);
    }
    if (devices != NULL) ExFreePool(devices);
}
