/*============================================================================
 * exntos_classcodes.c -- the control codes Windows XP's class driver library
 *                        (classpnp.sys) answers for every drive -- hard disks,
 *                        CD-ROM drives, floppy drives of the SCSI kind -- and
 *                        Windows 2000's does not:
 *                          IOCTL_STORAGE_GET_HOTPLUG_INFO
 *                          IOCTL_STORAGE_SET_HOTPLUG_INFO
 *
 * WHAT WINDOWS XP DOES (classpnp.sys and ntoskrnl 5.1.2600.5512, read with
 * their public symbols)
 * ------------------------------------------------------------------------
 * STORAGE_HOTPLUG_INFO tells whether a drive's medium can be taken out,
 * whether that happens without a word, whether the drive itself may be unplugged
 * at any time -- "optimize for quick removal" --, and whether its write cache
 * stays on nevertheless. Programs that format or write to memory sticks ask for
 * it, and the Policies page of the Device Manager.
 *   - The first comes from the drive's own description, the second from the
 *     drive's registry value "HackMask".
 *   - The third is the user's choice (the registry value "UserRemovalPolicy",
 *     3 or 2, which the second code sets) or, without one, the removal policy
 *     the kernel finds for the device: "surprise removal" for what hangs on a
 *     removable device of USB, IEEE 1394 or PCMCIA (PpHotSwapUpdateRemovalPolicy).
 * The values are in the subkey "Classpnp" of the device's own parameters.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same values at the same place, and the same policy: Windows 2000's kernel
 * does not compute one, but its devices say what they can do (IRP_MN_QUERY_-
 * CAPABILITIES), and its tree of device nodes tells what a device hangs on.
 *
 * PASSIVE_LEVEL.
 *============================================================================*/
#include "exntos.h"
#include "exntos_class.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) NTSTATUS __stdcall IoOpenDeviceRegistryKey(PVOID deviceObject, ULONG devInstKeyType,
                                                                 ULONG desiredAccess, HANDLE *key);
__declspec(dllimport) NTSTATUS __stdcall IoGetDeviceProperty(PVOID deviceObject, int deviceProperty, ULONG bufferLength,
                                                             PVOID propertyBuffer, ULONG *resultLength);

#define PLUGPLAY_REGKEY_DEVICE                  1
#define KEY_READ_ACCESS                         0x00020019UL
#define KEY_READ_WRITE_ACCESS                   0x0002001FUL
#define REG_OPTION_NON_VOLATILE                 0
#define CLASS_LIBRARY_KEY                       L"Classpnp"
#define HACK_MASK_VALUE                         L"HackMask"
#define HACK_CANNOT_LOCK_MEDIA                  0x01UL
#define REMOVAL_POLICY_VALUE                    L"UserRemovalPolicy"
#define WRITE_CACHE_OVERRIDE_VALUE              L"WriteCacheEnableOverride"

/* The statuses Windows XP's library tells a wrong field with. */
#define STATUS_INVALID_PARAMETER_1              ((NTSTATUS)0xC00000EFL)
#define STATUS_INVALID_PARAMETER_2              ((NTSTATUS)0xC00000F0L)
#define STATUS_INVALID_PARAMETER_3              ((NTSTATUS)0xC00000F1L)
#define STATUS_INVALID_PARAMETER_5              ((NTSTATUS)0xC00000F3L)

typedef struct _HOTPLUG_INFORMATION {                   /* STORAGE_HOTPLUG_INFO          */
    ULONG   Size;
    BOOLEAN MediaRemovable, MediaHotplug, DeviceHotplug, WriteCacheEnableOverride;
} HOTPLUG_INFORMATION;

/*----------------------------------------------------------------------------
 * The kernel's removal policy of a device.
 *--------------------------------------------------------------------------*/
#define POLICY_NO_REMOVAL                       1       /* DEVICE_REMOVAL_POLICY         */
#define POLICY_ORDERLY_REMOVAL                  2
#define POLICY_SURPRISE_REMOVAL                 3
#define POLICY_BUS_ORDERLY                      4       /* the kernel's own: from the    */
#define POLICY_BUS_SURPRISE                     5       /* kind of bus, or not known     */
#define POLICY_UNSPECIFIED                      6

/* A device object's node in the Plug and Play tree (Windows 2000). */
#define DEVICE_OBJECT_ATTACHED_DEVICE           0x10
#define DEVICE_OBJECT_DEVICE_OBJECT_EXTENSION   0xB0
#define DEVICE_EXTENSION_NODE                   0x14
#define DEVICE_NODE_PARENT                      0x08
#define DEVICE_NODE_PHYSICAL_DEVICE             0x24
#define DEVICE_PROPERTY_ENUMERATOR_NAME         0x0F
#define ENUMERATOR_CHARACTERS                   32u
#define CHARACTERISTICS_REMOVAL_MASK            0x300UL /* FILE_CHARACTERISTICS_REMOVAL_POLICY_MASK */
#define CHARACTERISTICS_ORDERLY_REMOVAL         0x200UL
#define CHARACTERISTICS_SURPRISE_REMOVAL        0x300UL
#define DEVICE_TREE_DEPTH_AT_MOST               32u

static UCHAR *DeviceNodeOf(PVOID physicalDevice)
{
    const UCHAR *extension = *(const UCHAR **)((UCHAR *)physicalDevice + DEVICE_OBJECT_DEVICE_OBJECT_EXTENSION);
    return *(UCHAR *const *)(extension + DEVICE_EXTENSION_NODE);
}

/* Whether the bus the device was found on is called `name`. */
static BOOLEAN IsEnumeratedBy(PVOID physicalDevice, const WCHAR *name)
{
    WCHAR enumerator[ENUMERATOR_CHARACTERS];
    ULONG bytes;
    if (!NT_SUCCESS(IoGetDeviceProperty(physicalDevice, DEVICE_PROPERTY_ENUMERATOR_NAME, sizeof(enumerator), enumerator, &bytes)) ||
        bytes < sizeof(WCHAR))
        return FALSE;
    return ExnWideEqualCaseless(enumerator, bytes / sizeof(WCHAR) - 1, name, ExnWideLength(name));
}

/* Whether a driver of this name serves the device: CardBus cards are found by
   the PCI driver, below a bridge that the PCMCIA driver serves. */
static BOOLEAN IsServedBy(PVOID physicalDevice, const WCHAR *driverObjectName)
{
    const UCHAR *device;
    for (device = (const UCHAR *)physicalDevice; device != NULL; device = *(const UCHAR *const *)(device + DEVICE_OBJECT_ATTACHED_DEVICE)) {
        const UNICODE_STRING *name = (const UNICODE_STRING *)(*(const UCHAR *const *)(device + DEVICE_OBJECT_DRIVER_OBJECT) +
                                                              DRIVER_OBJECT_DRIVER_NAME);
        if (name->Buffer != NULL &&
            ExnWideEqualCaseless(name->Buffer, name->Length / sizeof(WCHAR), driverObjectName, ExnWideLength(driverObjectName)))
            return TRUE;
    }
    return FALSE;
}

static ULONG PolicyOfBus(PVOID physicalDevice, const UCHAR *parentNode)
{
    if (IsEnumeratedBy(physicalDevice, L"USB") || IsEnumeratedBy(physicalDevice, L"1394") || IsEnumeratedBy(physicalDevice, L"SBP2") ||
        IsEnumeratedBy(physicalDevice, L"PCMCIA"))
        return POLICY_BUS_SURPRISE;
    if (IsEnumeratedBy(physicalDevice, L"PCI") && parentNode != NULL) {
        PVOID bridge = *(PVOID const *)(parentNode + DEVICE_NODE_PHYSICAL_DEVICE);
        if (bridge != NULL && IsServedBy(bridge, L"\\Driver\\Pcmcia")) return POLICY_BUS_SURPRISE;
    }
    return POLICY_BUS_ORDERLY;
}

/* The policy of a device: its own word on it, or its bus's when it is the one
   that can be removed; and not more lenient than that of what it hangs on. */
static ULONG RemovalPolicyOf(PVOID physicalDevice)
{
    ULONG policy = POLICY_NO_REMOVAL, own, depth;
    const UCHAR *node = DeviceNodeOf(physicalDevice);
    BOOLEAN isRemovable = FALSE;

    for (depth = 0; node != NULL && !isRemovable && depth < DEVICE_TREE_DEPTH_AT_MOST; depth++) {
        PVOID device = *(PVOID const *)(node + DEVICE_NODE_PHYSICAL_DEVICE);
        const UCHAR *parent = *(const UCHAR *const *)(node + DEVICE_NODE_PARENT);
        EXN_DEVICE_CAPABILITIES capabilities;
        if (device == NULL) break;
        isRemovable = NT_SUCCESS(ExnQueryCapabilities(device, &capabilities)) &&
                      (capabilities.Flags & (DEVICE_CAN_BE_EJECTED | DEVICE_CAN_BE_REMOVED)) != 0;
        switch (*(const ULONG *)((const UCHAR *)device + DEVICE_OBJECT_CHARACTERISTICS) & CHARACTERISTICS_REMOVAL_MASK) {
        case CHARACTERISTICS_ORDERLY_REMOVAL:   own = POLICY_ORDERLY_REMOVAL; break;
        case CHARACTERISTICS_SURPRISE_REMOVAL:  own = POLICY_SURPRISE_REMOVAL; break;
        default:                                own = isRemovable ? PolicyOfBus(device, parent) : POLICY_UNSPECIFIED; break;
        }
        policy = depth == 0 || own < policy ? own : policy;
        node = parent;
    }
    if (!isRemovable) return POLICY_NO_REMOVAL;         /* nothing up to the root can be */
    return policy == POLICY_BUS_SURPRISE ? POLICY_SURPRISE_REMOVAL : policy >= POLICY_BUS_ORDERLY ? POLICY_ORDERLY_REMOVAL : policy;
}

/*----------------------------------------------------------------------------
 * The library's values in the device's own parameters.
 *--------------------------------------------------------------------------*/
static NTSTATUS OpenLibraryKey(PVOID physicalDevice, BOOLEAN isToWrite, HANDLE *key)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE parameters;
    NTSTATUS status = IoOpenDeviceRegistryKey(physicalDevice, PLUGPLAY_REGKEY_DEVICE,
                                              isToWrite ? KEY_READ_WRITE_ACCESS : KEY_READ_ACCESS, &parameters);
    if (!NT_SUCCESS(status)) return status;
    RtlInitUnicodeString(&name, CLASS_LIBRARY_KEY);
    ExnInitializeAttributes(&attributes, &name, parameters);
    status = isToWrite ? ZwCreateKey(key, KEY_READ_WRITE_ACCESS, &attributes, 0, NULL, REG_OPTION_NON_VOLATILE, NULL)
                       : ZwOpenKey(key, KEY_READ_ACCESS, &attributes);
    ZwClose(parameters);
    return status;
}

static void ReadHotplugInformation(PVOID deviceObject, HOTPLUG_INFORMATION *information)
{
    const UCHAR *extension = ExnWholeDiskExtensionOf(deviceObject);
    PVOID physicalDevice = *(PVOID const *)(extension + WHOLE_DISK_PHYSICAL_DEVICE);
    const UCHAR *descriptor = *(const UCHAR *const *)(extension + WHOLE_DISK_DEVICE_DESCRIPTOR);
    ULONG hackMask = 0, removalPolicy = 0, writeCacheOverride = 0;
    HANDLE key;

    if (NT_SUCCESS(OpenLibraryKey(physicalDevice, FALSE, &key))) {
        ExnReadDword(key, HACK_MASK_VALUE, &hackMask);
        ExnReadDword(key, REMOVAL_POLICY_VALUE, &removalPolicy);
        ExnReadDword(key, WRITE_CACHE_OVERRIDE_VALUE, &writeCacheOverride);
        ZwClose(key);
    }
    if (removalPolicy == 0) removalPolicy = RemovalPolicyOf(physicalDevice);
    information->Size = sizeof(*information);
    information->MediaRemovable = (BOOLEAN)(descriptor != NULL && descriptor[DEVICE_DESCRIPTOR_REMOVABLE_MEDIA] != 0);
    information->MediaHotplug = (BOOLEAN)((hackMask & HACK_CANNOT_LOCK_MEDIA) != 0);
    information->DeviceHotplug = (BOOLEAN)(removalPolicy == POLICY_SURPRISE_REMOVAL);
    information->WriteCacheEnableOverride = (BOOLEAN)(writeCacheOverride != 0);
}

/*----------------------------------------------------------------------------
 * The codes. A partition's device passes them on to the whole disk's.
 *--------------------------------------------------------------------------*/
NTSTATUS ExnGetHotplugInformation(EXN_CONTROL_REQUEST *request)
{
    request->Returned = sizeof(HOTPLUG_INFORMATION);
    if (request->OutputLength < sizeof(HOTPLUG_INFORMATION)) return STATUS_BUFFER_TOO_SMALL;
    ReadHotplugInformation(request->DeviceObject, (HOTPLUG_INFORMATION *)request->Buffer);
    return STATUS_SUCCESS;
}

/* Only the third field can be set; the others must be those the drive has. */
NTSTATUS ExnSetHotplugInformation(EXN_CONTROL_REQUEST *request)
{
    const HOTPLUG_INFORMATION *wanted = (const HOTPLUG_INFORMATION *)request->Buffer;
    PVOID physicalDevice = *(PVOID *)(ExnWholeDiskExtensionOf(request->DeviceObject) + WHOLE_DISK_PHYSICAL_DEVICE);
    HOTPLUG_INFORMATION present;
    UNICODE_STRING name;
    ULONG removalPolicy;
    HANDLE key;

    if (request->InputLength < sizeof(*wanted)) return STATUS_INFO_LENGTH_MISMATCH;
    ReadHotplugInformation(request->DeviceObject, &present);
    if (wanted->WriteCacheEnableOverride != present.WriteCacheEnableOverride) return STATUS_INVALID_PARAMETER_5;
    if (wanted->MediaHotplug != present.MediaHotplug) return STATUS_INVALID_PARAMETER_3;
    if (wanted->MediaRemovable != present.MediaRemovable) return STATUS_INVALID_PARAMETER_2;
    if (wanted->Size != present.Size) return STATUS_INVALID_PARAMETER_1;
    removalPolicy = wanted->DeviceHotplug ? POLICY_SURPRISE_REMOVAL : POLICY_ORDERLY_REMOVAL;
    RtlInitUnicodeString(&name, REMOVAL_POLICY_VALUE);
    if (NT_SUCCESS(OpenLibraryKey(physicalDevice, TRUE, &key))) {
        ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, &removalPolicy, sizeof(removalPolicy));
        ZwClose(key);
    }
    return STATUS_SUCCESS;                              /* as Windows XP's, whatever the registry says */
}

const EXN_CONTROL_CODE g_exnClassDriverCodes[] = {
    { IOCTL_STORAGE_GET_HOTPLUG_INFO, ExnGetHotplugInformation },
    { IOCTL_STORAGE_SET_HOTPLUG_INFO, ExnSetHotplugInformation },
    { 0, NULL }
};
