/*============================================================================
 * exntos_usbmsdescriptors.c -- Windows XP's Microsoft descriptors: a USB device
 *                              says what Windows shall take it for.
 *
 * WHY
 * ---
 * Windows finds the driver of a USB device by identifiers, which its hub driver
 * makes of the numbers of maker and product and of the device's USB class. A
 * media player or a telephone that speaks the Media Transfer Protocol had no
 * class that says so, and no INF can name every model. So Microsoft defined
 * descriptors of its own that a device can carry, with a name for what it is:
 * MTP, for one. Since its first service pack Windows XP reads them and adds the
 * identifier USB\MS_COMP_MTP to the others, and the INF of Microsoft's driver for
 * all these devices (wpdmtp.inf) is written for this identifier. Windows 2000's
 * hub drivers do not ask, and the device stays without a driver.
 *
 * WHAT WINDOWS XP DOES (usbhub.sys 5.1.2600.5512 and, for the functions of a
 * composite device, usbccgp.sys, both read with their symbols)
 * ---------------------------------------------------------------------------
 *   Does the device have such descriptors?  (GetMsOsVendorCode @ 0001AF7E)
 *       It does when its string descriptor 0xEE is "MSFT100" with one byte more, the
 *       number of the request for the others. The answer is kept in the registry
 *       (Control\usbflags\<maker><product><release>, value osvc), so that a model is
 *       asked once. A device that does not is reset: the question confuses some.
 *   What is it?  (GetExtConfigDesc @ 0001B2DA, ValidateExtConfigDesc @ 0001B3C8)
 *       The extended configuration descriptor tells of each function of the
 *       device the interfaces it has and two names, the compatible and the
 *       sub-compatible identifier. One mistake in it, and none of it counts.
 *   The identifiers  (PdoQueryId @ 0001BA78, BuildCompatibleIDs @ 0001B4FE)
 *       USB\MS_COMP_<name>&MS_SUBCOMP_<name> and USB\MS_COMP_<name> come before
 *       the identifiers of the device's class. A device with several interfaces
 *       and one function that has them all is no composite device any more.
 *   Its settings  (InstallExtPropDesc @ 0001BD26)
 *       The extended properties descriptor has values for the device's registry
 *       key: its name, its icon, the interface its programs look for. They are
 *       written once for each device (value ExtPropDescSemaphore).
 *
 * WHAT THIS FILE DOES
 * -------------------
 * The same, in front of Windows 2000's hub drivers: usbhub.sys and, for USB 2.0
 * controllers, usbhub20.sys. The Plug and Play manager's questions to the devices
 * they have found come here first (exntos_ctlcodes.c). Asked for the compatible
 * identifiers, the driver answers as ever, and what the device says of itself is
 * put in front; asked for the resources, the last question before a driver is looked
 * for, the settings are written. To talk with the device this file uses the
 * same requests as the device's own driver.
 *
 *   - Windows XP writes the first property as often as there are properties; here
 *     each is written once, as Microsoft's description of the descriptor has it.
 *   - Of a composite device Windows 2000 makes one device for each interface, of the
 *     interfaces of a sound function one for all. Where the descriptor has a
 *     function with the same interfaces, as MTP is one, its identifiers count.
 *     Windows XP puts the interfaces of any function together (usbccgp.sys);
 *     Windows 2000's hub driver cannot, and such a function stays as it was.
 *   - Windows 2000's usbd.sys cannot reset a device that has no configuration yet, as
 *     a device that has just been found; see THE RESET below.
 *
 * All of it happens at PASSIVE_LEVEL, in the thread of the Plug and Play manager. A
 * device that does not answer within five seconds is not waited for, as on Windows XP.
 *============================================================================*/
#include "exntos.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) PVOID    __stdcall IoAllocateIrp(CHAR stackSize, BOOLEAN chargeQuota);
__declspec(dllimport) void     __stdcall IoFreeIrp(PVOID irp);
__declspec(dllimport) BOOLEAN  __stdcall IoCancelIrp(PVOID irp);
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) NTSTATUS __stdcall IoOpenDeviceRegistryKey(PVOID deviceObject, ULONG keyType, ULONG desiredAccess,
                                                                 HANDLE *key);
__declspec(dllimport) NTSTATUS __stdcall RtlCreateRegistryKey(ULONG relativeTo, const WCHAR *path);
__declspec(dllimport) ULONG    __stdcall RtlCompareMemory(const void *first, const void *second, ULONG length); /* the bytes that are equal */

#define MS_DESCRIPTORS_TAG              0x6D4D7845UL    /* "ExMm" (shown reversed in pool dumps) */
#define DEVICE_OBJECT_STACK_SIZE        0x30            /* CHAR StackSize                        */
#define DEVICE_OBJECT_FLAGS             0x1C
#define DO_BUS_ENUMERATED_DEVICE        0x00001000UL

/* Of IRP_MJ_PNP. */
#define IRP_MN_QUERY_RESOURCE_REQUIREMENTS  0x0B
#define IRP_MN_QUERY_ID                 0x13
#define STACK_QUERY_ID_TYPE             0x04            /* Parameters.QueryId.IdType             */
#define BUS_QUERY_HARDWARE_IDS          1UL
#define BUS_QUERY_COMPATIBLE_IDS        2UL

/* Between a USB device's driver and the hub driver. */
#define IOCTL_INTERNAL_USB_SUBMIT_URB   0x00220003UL
#define IOCTL_INTERNAL_USB_RESET_PORT   0x00220007UL
#define STACK_URB                       0x04            /* Parameters.Others.Argument1           */
#define URB_FUNCTION_GET_DESCRIPTOR_FROM_DEVICE 0x000B
#define URB_FUNCTION_VENDOR_DEVICE      0x0017
#define URB_FUNCTION_VENDOR_INTERFACE   0x0018
#define USBD_TRANSFER_DIRECTION_IN      0x00000001UL
#define ANSWER_LIMIT                    (-5 * 10000000LL)   /* five seconds                      */

#define DEVICE_DESCRIPTOR               1
#define CONFIGURATION_DESCRIPTOR        2
#define STRING_DESCRIPTOR               3

/* _URB_CONTROL_DESCRIPTOR_REQUEST and _URB_CONTROL_VENDOR_OR_CLASS_REQUEST, x86. */
typedef struct _CONTROL_URB {
    USHORT Length, Function;
    LONG   Status;
    PVOID  DeviceHandle;                                /* the hub driver enters it              */
    ULONG  Flags;
    PVOID  Reserved;
    ULONG  TransferFlags;
    ULONG  BufferLength;                                /* then: the bytes transferred           */
    PVOID  Buffer;
    PVOID  BufferMdl, Link;
    ULONG  ForTheController[8];
    union {
        struct { USHORT Reserved; UCHAR Index, Type; USHORT LanguageId, Reserved2; } Descriptor;
        struct { UCHAR TypeReservedBits, Request; USHORT Value, Index, Reserved; } Vendor;
    } Setup;
} CONTROL_URB;
typedef char CONTROL_URB_IS_80_BYTES[sizeof(CONTROL_URB) == 0x50 ? 1 : -1];

#pragma pack(push, 1)
typedef struct _USB_DEVICE_DESCRIPTOR_ {
    UCHAR  Length, Type;
    USHORT UsbVersion;
    UCHAR  Class, SubClass, Protocol, MaximumPacketSize;
    USHORT Maker, Product, Release;
    UCHAR  MakerString, ProductString, SerialNumberString, Configurations;
} USB_DEVICE_DESCRIPTOR_;
typedef struct _USB_CONFIGURATION_DESCRIPTOR_ {
    UCHAR  Length, Type;
    USHORT TotalLength;
    UCHAR  Interfaces, Value, NameString, Attributes, MaximumPower;
} USB_CONFIGURATION_DESCRIPTOR_;

/* String descriptor 0xEE. */
typedef struct _MS_STRING {
    UCHAR  Length, Type;
    WCHAR  Signature[7];                                /* "MSFT100"                             */
    UCHAR  VendorCode, Padding;
} MS_STRING;

/* The extended configuration descriptor. */
#define NAME_BYTES                      8
typedef struct _MS_FUNCTION {
    UCHAR  FirstInterface, Interfaces;
    UCHAR  CompatibleId[NAME_BYTES];                    /* with zeros at the end, if shorter     */
    UCHAR  SubCompatibleId[NAME_BYTES];
    UCHAR  Reserved[6];
} MS_FUNCTION;
typedef struct _MS_CONFIGURATION {
    ULONG  Length;
    USHORT Version, Index;
    UCHAR  Functions, Reserved[7];
    MS_FUNCTION Function[1];
} MS_CONFIGURATION;
#define MS_CONFIGURATION_HEADER_BYTES   16

/* The extended properties descriptor: the header, then the properties, each with
   its length, the registry's type of the value, its name and its data. */
typedef struct _MS_PROPERTIES {
    ULONG  Length;
    USHORT Version, Index;
    USHORT Count;
} MS_PROPERTIES;
typedef struct _MS_PROPERTY { ULONG Length, Type; USHORT NameBytes; } MS_PROPERTY;
#pragma pack(pop)
typedef char MS_DESCRIPTORS_HAVE_THEIR_SIZES[sizeof(USB_DEVICE_DESCRIPTOR_) == 18 && sizeof(USB_CONFIGURATION_DESCRIPTOR_) == 9 &&
                                             sizeof(MS_STRING) == 18 && sizeof(MS_FUNCTION) == 24 && sizeof(MS_PROPERTIES) == 10 &&
                                             sizeof(MS_PROPERTY) == 10 ? 1 : -1];
#define MS_DESCRIPTOR_VERSION           0x0100          /* 1.00                                  */
#define MS_CONFIGURATION_INDEX          4
#define MS_PROPERTIES_INDEX             5
#define MS_STRING_INDEX                 0xEE
#define MS_DESCRIPTOR_BYTES_AT_MOST     0x00FEFF01UL    /* as Windows XP's hub driver asks at most */
#define PAGE_OF_DESCRIPTOR_BYTES        0xFFFFUL        /* one request gets this much            */

/*----------------------------------------------------------------------------
 * Requests to a device.
 *--------------------------------------------------------------------------*/
static NTSTATUS __stdcall RequestIsComplete(PVOID deviceObject, PVOID irp, PVOID context)
{
    (void)deviceObject; (void)irp;
    KeSetEvent((KEVENT *)context, 0, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;             /* the request stays this file's         */
}

/* A request of this file's own to `device`, whose stack location the caller fills in;
   NULL without memory. `done` is set when the device's driver has completed it. */
static PVOID MakeRequest(PVOID device, KEVENT *done, UCHAR **devicesStackLocation)
{
    PVOID irp = IoAllocateIrp(*((const CHAR *)device + DEVICE_OBJECT_STACK_SIZE), FALSE);
    UCHAR *stack;

    if (irp == NULL) return NULL;
    KeInitializeEvent(done, NOTIFICATION_EVENT, FALSE);
    stack = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - IO_STACK_LOCATION_BYTES;
    *(PVOID *)(stack + STACK_COMPLETION_ROUTINE) = (PVOID)RequestIsComplete;
    *(PVOID *)(stack + STACK_COMPLETION_CONTEXT) = done;
    stack[STACK_CONTROL] = SL_INVOKE_ALWAYS;
    *devicesStackLocation = stack;
    return irp;
}

/* A control transfer that reads into `buffer` (nonpaged); `*returned` gets the
   bytes that came. */
static NTSTATUS SendUrb(PVOID device, CONTROL_URB *urb, USHORT function, PVOID buffer, ULONG bytes, ULONG *returned)
{
    LONGLONG limit = ANSWER_LIMIT;
    NTSTATUS status;
    UCHAR *stack;
    KEVENT done;
    PVOID irp;

    *returned = 0;
    irp = MakeRequest(device, &done, &stack);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    urb->Length        = sizeof(*urb);
    urb->Function      = function;
    urb->TransferFlags = USBD_TRANSFER_DIRECTION_IN;
    urb->BufferLength  = bytes;
    urb->Buffer        = buffer;
    stack[STACK_MAJOR_FUNCTION] = IRP_MJ_INTERNAL_DEVICE_CONTROL;
    *(ULONG *)(stack + STACK_IO_CONTROL_CODE) = IOCTL_INTERNAL_USB_SUBMIT_URB;
    *(PVOID *)(stack + STACK_URB) = urb;
    IofCallDriver(device, irp);
    if (KeWaitForSingleObject(&done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, &limit) == STATUS_TIMEOUT) {
        IoCancelIrp(irp);
        KeWaitForSingleObject(&done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    }
    status = *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS);
    IoFreeIrp(irp);
    if (NT_SUCCESS(status) && urb->BufferLength <= bytes) *returned = urb->BufferLength;
    return status;
}

static NTSTATUS GetDescriptor(PVOID device, UCHAR type, UCHAR index, PVOID buffer, ULONG bytes, ULONG *returned)
{
    CONTROL_URB *urb = (CONTROL_URB *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*urb), MS_DESCRIPTORS_TAG);
    NTSTATUS status;

    *returned = 0;
    if (urb == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(urb, 0, sizeof(*urb));
    urb->Setup.Descriptor.Type = type;
    urb->Setup.Descriptor.Index = index;
    status = SendUrb(device, urb, URB_FUNCTION_GET_DESCRIPTOR_FROM_DEVICE, buffer, bytes, returned);
    ExFreePool(urb);
    return status;
}

/* One of Microsoft's descriptors (GetMsOsFeatureDescriptor @ 0001B19E): `function`
   says whether the device or one interface is asked. A long one comes in pages;
   the page's number and the interface's are the request's value. */
static NTSTATUS GetMsDescriptor(PVOID device, UCHAR vendorCode, USHORT function, UCHAR interfaceNumber, USHORT index, PVOID buffer,
                                ULONG bytes, ULONG *returned)
{
    CONTROL_URB *urb;
    NTSTATUS status;
    UCHAR page = 0;
    ULONG asked, came;

    *returned = 0;
    if (bytes == 0 || bytes > MS_DESCRIPTOR_BYTES_AT_MOST) return STATUS_INVALID_PARAMETER;
    urb = (CONTROL_URB *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*urb), MS_DESCRIPTORS_TAG);
    if (urb == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    do {
        asked = bytes < PAGE_OF_DESCRIPTOR_BYTES ? bytes : PAGE_OF_DESCRIPTOR_BYTES;
        memset(urb, 0, sizeof(*urb));
        urb->Setup.Vendor.Request = vendorCode;
        urb->Setup.Vendor.Value   = (USHORT)((interfaceNumber << 8) | page);
        urb->Setup.Vendor.Index   = index;
        status = SendUrb(device, urb, function, (UCHAR *)buffer + *returned, asked, &came);
        if (!NT_SUCCESS(status)) break;
        *returned += came;
        bytes -= came;
        page++;
    } while (came == PAGE_OF_DESCRIPTOR_BYTES && bytes != 0);
    ExFreePool(urb);
    return status;
}

/*----------------------------------------------------------------------------
 * THE RESET
 *
 * A device that has been reset has forgotten its address and its configuration. The
 * hub driver makes it known anew and asks usbd.sys to give it the configuration it
 * had (USBD_RestoreDevice). Where the device had none yet, there is nothing to
 * give, and Windows XP's port driver says that all is well. Windows 2000's usbd.sys
 * says that the parameter is wrong, and the hub driver turns the device off: any
 * driver that resets its device before it has chosen a configuration loses it. So
 * usbhub.sys gets this rule of Windows XP's. usbhub20.sys asks usbport.sys
 * instead, which has it on Windows 2000, too (USBPORT_CloneDevice).
 *--------------------------------------------------------------------------*/
/* USBD_DEVICE_DATA, usbd.sys's record of a device, as far as USBD_RestoreDevice's own
   code shows it: the handle of its configuration, NULL without one. */
#define USB_DEVICE_CONFIGURATION        0x08
/* mov ebx,[edi+8] (the handle); lea eax,[edi+28h] (the device descriptor); push 12h. */
static const USHORT kReadConfiguration[] = { 0x8B,0x5F,0x08, 0x8D,0x47,0x28, 0x6A,0x12 };
#define RESTORE_DEVICE_BEGIN_BYTES      0x40

typedef NTSTATUS (__stdcall *RESTORE_DEVICE)(PVOID formerDevice, PVOID device, PVOID hostController);
static RESTORE_DEVICE g_restoreDevice;                  /* usbd.sys's                            */

/* USBD_RestoreDevice for usbhub.sys: the record of the device before the reset and the
   new one. usbd.sys compares both and frees the former. */
static NTSTATUS __stdcall RestoreDevice(PVOID formerDevice, PVOID device, PVOID hostController)
{
    const BOOLEAN hadNoConfiguration = formerDevice != NULL && device != NULL &&
                                       *(PVOID *)((UCHAR *)formerDevice + USB_DEVICE_CONFIGURATION) == NULL;
    NTSTATUS status = g_restoreDevice(formerDevice, device, hostController);
    return hadNoConfiguration && status == STATUS_INVALID_PARAMETER ? STATUS_SUCCESS : status;
}

/* usbd.sys's routine, when its record is the one this file knows. */
static RESTORE_DEVICE FindRestoreDevice(void)
{
    const UCHAR *routine = (const UCHAR *)ExnFindLoadedExport(EXN_USB_DRIVER, "USBD_RestoreDevice");
    EXN_SYSTEM_MODULES *modules;
    EXN_CODE_IMAGE image;
    BOOLEAN isKnown = FALSE;
    ULONG index;

    if (routine == NULL || (modules = ExnTakeSystemModules(MS_DESCRIPTORS_TAG)) == NULL) return NULL;
    for (index = 0; index < modules->NumberOfModules && !isKnown; index++) {
        if (!ExnIsModuleNamed(&modules->Modules[index], EXN_USB_DRIVER)) continue;
        image.Base = (const UCHAR *)modules->Modules[index].ImageBase;
        image.Size = modules->Modules[index].ImageSize;
        isKnown = ExnHasSequence(&image, routine, RESTORE_DEVICE_BEGIN_BYTES, EXN_SEQUENCE(kReadConfiguration));
    }
    ExFreePool(modules);
    return isKnown ? (RESTORE_DEVICE)routine : NULL;
}

/* Windows 2000's usbhub.sys has been loaded (exntos_imports.c), and usbd.sys with it. */
void ExnBindUsbDeviceReset(PVOID imageBase, ULONG imageSize)
{
    EXN_IMPORT_BINDING binding;

    if (ExnImageBuiltForWindowsXp((const UCHAR *)imageBase, imageSize)) return;
    if (g_restoreDevice == NULL) g_restoreDevice = FindRestoreDevice();
    if (g_restoreDevice == NULL) return;
    binding.WindowsRoutine = (PVOID)g_restoreDevice;
    binding.XpRoutine = (PVOID)RestoreDevice;
    if (ExnReplaceImports(imageBase, imageSize, &binding, 1) != 0) ExnKeepLoadedUntilRestart();
}

/*----------------------------------------------------------------------------
 * Does the device have Microsoft's descriptors?
 *--------------------------------------------------------------------------*/
#define REG_BINARY_TYPE                 3UL
static const WCHAR kModelsKey[] = { 'u','s','b','f','l','a','g','s', 0 };       /* of CurrentControlSet\Control */
static const WCHAR kAnswerValue[] = { 'o','s','v','c', 0 };

/* The value: whether there are any, and the number of the request for them. */
typedef struct _KNOWN_ANSWER { UCHAR HasDescriptors, VendorCode; } KNOWN_ANSWER;

static NTSTATUS __stdcall TakeKnownAnswer(WCHAR *valueName, ULONG valueType, PVOID valueData, ULONG valueLength, PVOID context,
                                          PVOID entryContext)
{
    (void)valueName; (void)context;
    if (valueType != REG_BINARY_TYPE || valueLength != sizeof(KNOWN_ANSWER)) return STATUS_INVALID_PARAMETER;
    *(KNOWN_ANSWER *)entryContext = *(const KNOWN_ANSWER *)valueData;
    return STATUS_SUCCESS;
}

static WCHAR *PutHexadecimal(WCHAR *text, USHORT value)
{
    ULONG shift;
    for (shift = 16; shift != 0; shift -= 4) {
        ULONG digit = (value >> (shift - 4)) & 0xF;
        *text++ = (WCHAR)(digit < 10 ? '0' + digit : 'A' + digit - 10);
    }
    return text;
}

/* The key of this model: "usbflags\" and its three numbers. */
#define MODEL_KEY_CHARACTERS            (sizeof(kModelsKey) / sizeof(WCHAR) + 3 * 4 + 1)
static void MakeModelKey(const USB_DEVICE_DESCRIPTOR_ *descriptor, WCHAR *path)
{
    ULONG index;
    for (index = 0; kModelsKey[index] != 0; index++) *path++ = kModelsKey[index];
    *path++ = '\\';
    path = PutHexadecimal(path, descriptor->Maker);
    path = PutHexadecimal(path, descriptor->Product);
    path = PutHexadecimal(path, descriptor->Release);
    *path = 0;
}

/* The device's own answer. `buffer` is nonpaged. */
static BOOLEAN AskForMsString(PVOID device, MS_STRING *buffer, UCHAR *vendorCode)
{
    static const WCHAR kSignature[] = { 'M','S','F','T','1','0','0' };
    ULONG returned;

    if (!NT_SUCCESS(GetDescriptor(device, STRING_DESCRIPTOR, MS_STRING_INDEX, buffer, sizeof(*buffer), &returned)) ||
        returned != sizeof(*buffer) || RtlCompareMemory(buffer->Signature, kSignature, sizeof(kSignature)) != sizeof(kSignature)) return FALSE;
    *vendorCode = buffer->VendorCode;
    return TRUE;
}

/* Whether the device has Microsoft's descriptors, and the request for them. `buffer`
   (nonpaged) is the caller's for the answer. An interface of a composite device is not
   asked: the device itself has been before. */
static BOOLEAN HasMsDescriptors(PVOID device, BOOLEAN isInterface, const USB_DEVICE_DESCRIPTOR_ *descriptor, MS_STRING *buffer,
                                UCHAR *vendorCode)
{
    WCHAR modelKey[MODEL_KEY_CHARACTERS];
    RTL_QUERY_REGISTRY_TABLE query[2];
    KNOWN_ANSWER answer = { FALSE, 0 };

    MakeModelKey(descriptor, modelKey);
    memset(query, 0, sizeof(query));                    /* the second entry ends the table       */
    query[0].QueryRoutine = TakeKnownAnswer;
    query[0].Flags        = REGISTRY_QUERY_REQUIRED;
    query[0].Name         = kAnswerValue;
    query[0].EntryContext = &answer;
    if (!NT_SUCCESS(RtlQueryRegistryValues(REGISTRY_CONTROL, modelKey, query, NULL, NULL)) && !isInterface) {
        /* A device without numbers and names is not asked, as on Windows XP. */
        if (descriptor->Maker != 0 || descriptor->ProductString != 0 || descriptor->SerialNumberString != 0) {
            answer.HasDescriptors = AskForMsString(device, buffer, &answer.VendorCode);
            if (!answer.HasDescriptors) ExnSendInternalControl(device, IOCTL_INTERNAL_USB_RESET_PORT, NULL, NULL);
        }
        RtlCreateRegistryKey(REGISTRY_CONTROL, kModelsKey);     /* Windows 2000 does not come with it */
        RtlWriteRegistryValue(REGISTRY_CONTROL, modelKey, kAnswerValue, REG_BINARY_TYPE, &answer, sizeof(answer));
    }
    *vendorCode = answer.VendorCode;
    return answer.HasDescriptors == TRUE;
}

/*----------------------------------------------------------------------------
 * The extended configuration descriptor.
 *--------------------------------------------------------------------------*/
/* A name: capital letters, digits and "_", then zeros up to its eight places. */
static BOOLEAN IsNameRight(const UCHAR *name)
{
    BOOLEAN hasEnded = FALSE;
    ULONG index;
    for (index = 0; index < NAME_BYTES; index++) {
        UCHAR letter = name[index];
        if (letter == 0) hasEnded = TRUE;
        else if (hasEnded || !((letter >= 'A' && letter <= 'Z') || (letter >= '0' && letter <= '9') || letter == '_')) return FALSE;
    }
    return TRUE;
}

/* Every function has interfaces, they follow each other, and the names are names. */
static BOOLEAN IsMsConfigurationRight(const MS_CONFIGURATION *configuration)
{
    const MS_FUNCTION *function = configuration->Function;
    ULONG index;

    for (index = 0; index < configuration->Functions; index++, function++) {
        if (function->Interfaces == 0) return FALSE;
        if (index != 0 && function[-1].FirstInterface + function[-1].Interfaces != function->FirstInterface) return FALSE;
        if (!IsNameRight(function->CompatibleId) || !IsNameRight(function->SubCompatibleId)) return FALSE;
        if (function->SubCompatibleId[0] != 0 && function->CompatibleId[0] == 0) return FALSE;
    }
    return TRUE;
}

/* The descriptor, for the caller to free (nonpaged), or NULL. */
static MS_CONFIGURATION *GetMsConfiguration(PVOID device, UCHAR vendorCode)
{
    MS_CONFIGURATION *header, *configuration = NULL;
    ULONG returned, length = 0;

    header = (MS_CONFIGURATION *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*header), MS_DESCRIPTORS_TAG);
    if (header == NULL) return NULL;
    if (NT_SUCCESS(GetMsDescriptor(device, vendorCode, URB_FUNCTION_VENDOR_DEVICE, 0, MS_CONFIGURATION_INDEX, header,
                                   MS_CONFIGURATION_HEADER_BYTES, &returned)) &&
        returned == MS_CONFIGURATION_HEADER_BYTES && header->Version == MS_DESCRIPTOR_VERSION &&
        header->Index == MS_CONFIGURATION_INDEX && header->Functions != 0 &&
        header->Length == MS_CONFIGURATION_HEADER_BYTES + header->Functions * sizeof(MS_FUNCTION)) {
        length = header->Length;
        configuration = (MS_CONFIGURATION *)ExAllocatePoolWithTag(NONPAGED_POOL, length, MS_DESCRIPTORS_TAG);
    }
    if (configuration != NULL &&
        (!NT_SUCCESS(GetMsDescriptor(device, vendorCode, URB_FUNCTION_VENDOR_DEVICE, 0, MS_CONFIGURATION_INDEX, configuration,
                                     length, &returned)) ||
         returned != length || RtlCompareMemory(configuration, header, MS_CONFIGURATION_HEADER_BYTES) != MS_CONFIGURATION_HEADER_BYTES ||
         !IsMsConfigurationRight(configuration))) {
        ExFreePool(configuration);
        configuration = NULL;
    }
    ExFreePool(header);
    return configuration;
}

/*----------------------------------------------------------------------------
 * The device that is asked about.
 *--------------------------------------------------------------------------*/
typedef struct _ASKED_DEVICE {                          /* nonpaged: the device's answers go there */
    PVOID   Device;                                     /* the hub driver's device object        */
    BOOLEAN IsInterface;                                /* of a composite device                 */
    UCHAR   FirstInterface;                             /* ... this one; else 0                  */
    UCHAR   VendorCode;
    union {
        USB_DEVICE_DESCRIPTOR_        Device;
        USB_CONFIGURATION_DESCRIPTOR_ Configuration;
        MS_STRING                     MsString;
    } Answer;
} ASKED_DEVICE;

/* A question to the hub driver itself about one of its devices, past ExNtos.sys:
   `*identifiers` gets the answer, for the caller to free, or NULL. */
static NTSTATUS AskHubDriver(PVOID device, DRIVER_DISPATCH hubDriversRoutine, ULONG idType, WCHAR **identifiers)
{
    NTSTATUS status;
    UCHAR *stack;
    KEVENT done;
    PVOID irp;

    *identifiers = NULL;
    irp = MakeRequest(device, &done, &stack);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    stack[STACK_MAJOR_FUNCTION] = IRP_MJ_PNP;
    stack[STACK_MINOR_FUNCTION] = IRP_MN_QUERY_ID;
    *(ULONG *)(stack + STACK_QUERY_ID_TYPE) = idType;
    *(PVOID *)(stack + STACK_DEVICE_OBJECT) = device;
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = STATUS_NOT_SUPPORTED;
    /* What IofCallDriver does, which would call ExNtos.sys again: the next stack
       location is the current one, and the driver's routine gets the request. */
    *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) = stack;
    (*((CHAR *)irp + IRP_CURRENT_LOCATION))--;
    hubDriversRoutine(device, irp);
    KeWaitForSingleObject(&done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    status = *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS);
    if (NT_SUCCESS(status)) *identifiers = *(WCHAR **)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION);
    IoFreeIrp(irp);
    return status;
}

static WCHAR SmallLetter(WCHAR character)
{
    return character >= 'A' && character <= 'Z' ? (WCHAR)(character + ('a' - 'A')) : character;
}

/* Where `text` goes on behind `beginning` (in small letters); NULL when it does not
   begin with it. */
static const WCHAR *Behind(const WCHAR *text, const char *beginning)
{
    for (; *beginning != 0; text++, beginning++)
        if (SmallLetter(*text) != (WCHAR)(UCHAR)*beginning) return NULL;
    return text;
}

static BOOLEAN IsHexadecimalDigit(WCHAR character, UCHAR *value)
{
    character = SmallLetter(character);
    if (character >= '0' && character <= '9') *value = (UCHAR)(character - '0');
    else if (character >= 'a' && character <= 'f') *value = (UCHAR)(character - 'a' + 10);
    else return FALSE;
    return TRUE;
}

/* What the first hardware identifier says: "USB\Vid_0547&Pid_1002&Rev_0000", with "&MI_01"
   behind it for interface 1 of a composite device. FALSE for a device the hub
   driver could not talk with ("USB\UNKNOWN"). */
static BOOLEAN ReadHardwareId(const WCHAR *hardwareId, ASKED_DEVICE *asked)
{
    const WCHAR *number = NULL;
    UCHAR high, low;

    if (Behind(hardwareId, "usb\\vid_") == NULL) return FALSE;
    for (; *hardwareId != 0 && number == NULL; hardwareId++) number = Behind(hardwareId, "&mi_");
    asked->IsInterface = number != NULL && IsHexadecimalDigit(number[0], &high) && IsHexadecimalDigit(number[1], &low);
    asked->FirstInterface = asked->IsInterface ? (UCHAR)((high << 4) | low) : 0;
    return TRUE;
}

/* All that has to be known of a device before its Microsoft descriptors are asked
   for, for the caller to free; NULL when it has none. */
static ASKED_DEVICE *FindMsDescriptors(PVOID device, DRIVER_DISPATCH hubDriversRoutine)
{
    ASKED_DEVICE *asked = (ASKED_DEVICE *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*asked), MS_DESCRIPTORS_TAG);
    USB_DEVICE_DESCRIPTOR_ descriptor;
    BOOLEAN hasThem = FALSE;
    WCHAR *hardwareIds;
    ULONG returned;

    if (asked == NULL) return NULL;
    memset(asked, 0, sizeof(*asked));
    asked->Device = device;
    AskHubDriver(device, hubDriversRoutine, BUS_QUERY_HARDWARE_IDS, &hardwareIds);
    if (hardwareIds != NULL) {
        if (ReadHardwareId(hardwareIds, asked) &&
            NT_SUCCESS(GetDescriptor(device, DEVICE_DESCRIPTOR, 0, &asked->Answer.Device, sizeof(descriptor), &returned)) &&
            returned == sizeof(descriptor)) {
            descriptor = asked->Answer.Device;
            hasThem = HasMsDescriptors(device, asked->IsInterface, &descriptor, &asked->Answer.MsString, &asked->VendorCode);
        }
        ExFreePool(hardwareIds);
    }
    if (hasThem) return asked;
    ExFreePool(asked);
    return NULL;
}

/*----------------------------------------------------------------------------
 * The identifiers.
 *--------------------------------------------------------------------------*/
static const char kMsIdBegins[] = "USB\\MS_COMP_";
static const char kMsSubIdBegins[] = "&MS_SUBCOMP_";
#define TEXT_CHARACTERS(text)           (sizeof(text) - 1)
/* Both identifiers at their longest, each with its zero. */
#define MS_IDS_CHARACTERS_AT_MOST       (2 * (TEXT_CHARACTERS(kMsIdBegins) + NAME_BYTES + 1) + TEXT_CHARACTERS(kMsSubIdBegins) + NAME_BYTES)

/* What Windows XP has for a device with several interfaces and one function that has
   them all: it is no composite device, and no interface's class is the device's. */
static const WCHAR kNoClassIds[] = L"USB\\Class_00&SubClass_00&Prot_00\0USB\\Class_00&SubClass_00\0USB\\Class_00\0";

static WCHAR *PutText(WCHAR *to, const char *text)
{
    while (*text != 0) *to++ = (WCHAR)(UCHAR)*text++;
    return to;
}
static WCHAR *PutName(WCHAR *to, const UCHAR *name)
{
    ULONG index;
    for (index = 0; index < NAME_BYTES && name[index] != 0; index++) *to++ = name[index];
    return to;
}
static WCHAR *PutMsIds(WCHAR *to, const MS_FUNCTION *function)
{
    if (function->SubCompatibleId[0] != 0) {
        to = PutName(PutText(to, kMsIdBegins), function->CompatibleId);
        to = PutName(PutText(to, kMsSubIdBegins), function->SubCompatibleId);
        *to++ = 0;
    }
    if (function->CompatibleId[0] != 0) {
        to = PutName(PutText(to, kMsIdBegins), function->CompatibleId);
        *to++ = 0;
    }
    return to;
}

static const WCHAR *NextOfList(const WCHAR *text)
{
    while (*text != 0) text++;
    return text + 1;
}
/* The characters of a list of texts, with the zero that ends it. */
static ULONG ListLength(const WCHAR *list)
{
    const WCHAR *text = list;
    while (*text != 0) text = NextOfList(text);
    return (ULONG)(text - list) + 1;
}
/* Whether a text of the list begins with `beginning` (in small letters). */
static BOOLEAN ListHas(const WCHAR *list, const char *beginning)
{
    for (; *list != 0; list = NextOfList(list))
        if (Behind(list, beginning) != NULL) return TRUE;
    return FALSE;
}

/* The function with exactly the interfaces this question is about, or NULL: all of the
   device, of which there must be no other function then, or those Windows 2000 has made
   one device object of. */
static const MS_FUNCTION *FunctionAskedAbout(const ASKED_DEVICE *asked, const MS_CONFIGURATION *configuration, UCHAR interfaces)
{
    const MS_FUNCTION *function = configuration->Function;
    ULONG index;

    if (!asked->IsInterface && configuration->Functions != 1) return NULL;
    for (index = 0; index < configuration->Functions; index++, function++)
        if (function->FirstInterface == asked->FirstInterface && function->Interfaces == interfaces) return function;
    return NULL;
}

/* The hub driver's list `windowsIds` with the device's own identifiers in front, for the
   Plug and Play manager to free; NULL when there are none. */
static WCHAR *AddMsIds(ASKED_DEVICE *asked, const WCHAR *windowsIds)
{
    const ULONG windowsIdsLength = ListLength(windowsIds);
    MS_CONFIGURATION *configuration;
    const MS_FUNCTION *function;
    WCHAR *ids = NULL, *to;
    UCHAR interfaces;
    ULONG returned;

    if (!NT_SUCCESS(GetDescriptor(asked->Device, CONFIGURATION_DESCRIPTOR, 0, &asked->Answer.Configuration,
                                  sizeof(asked->Answer.Configuration), &returned)) ||
        returned != sizeof(asked->Answer.Configuration)) return NULL;
    interfaces = asked->Answer.Configuration.Interfaces;
    configuration = GetMsConfiguration(asked->Device, asked->VendorCode);
    if (configuration == NULL) return NULL;
    function = FunctionAskedAbout(asked, configuration, interfaces);
    if (function != NULL)
        ids = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, (MS_IDS_CHARACTERS_AT_MOST + windowsIdsLength) * sizeof(WCHAR) +
                                             sizeof(kNoClassIds), MS_DESCRIPTORS_TAG);
    if (ids != NULL) {
        to = PutMsIds(ids, function);
        if (ListHas(windowsIds, "usb\\composite")) memcpy(to, kNoClassIds, sizeof(kNoClassIds));
        else memcpy(to, windowsIds, windowsIdsLength * sizeof(WCHAR));
    }
    ExFreePool(configuration);
    return ids;
}

/*----------------------------------------------------------------------------
 * The settings.
 *--------------------------------------------------------------------------*/
#define PLUGPLAY_REGKEY_DEVICE          1UL
#define KEY_QUERY_AND_SET               0x0003UL        /* KEY_QUERY_VALUE | KEY_SET_VALUE       */
#define REG_DWORD_TYPE                  4UL
#define HIGHEST_PROPERTY_TYPE           7UL             /* REG_SZ (1) ... REG_MULTI_SZ           */
#define PROPERTY_FIXED_BYTES            (sizeof(MS_PROPERTY) + sizeof(ULONG))   /* all but the name and the data */

typedef struct _PROPERTY_VIEW {
    const WCHAR *Name;                                  /* with its zero                         */
    const void  *Data;
    ULONG        Type, NameBytes, DataBytes, Length;    /* Length: of it all                     */
} PROPERTY_VIEW;

/* The property at `property`, where the descriptor has `bytesLeft` bytes more; FALSE
   when it is not as it should be. Nothing in the descriptor is aligned. */
static BOOLEAN ReadProperty(const UCHAR *property, ULONG bytesLeft, PROPERTY_VIEW *view)
{
    const MS_PROPERTY *header = (const MS_PROPERTY *)property;
    const UCHAR *name = property + sizeof(*header);

    if (bytesLeft < PROPERTY_FIXED_BYTES || header->Length < PROPERTY_FIXED_BYTES || header->Length > bytesLeft) return FALSE;
    view->Length    = header->Length;
    view->Type      = header->Type;
    view->NameBytes = header->NameBytes;
    if (view->NameBytes == 0 || view->NameBytes % sizeof(WCHAR) != 0 || view->NameBytes > view->Length - PROPERTY_FIXED_BYTES ||
        view->Type == 0 || view->Type > HIGHEST_PROPERTY_TYPE) return FALSE;
    view->DataBytes = *(const ULONG *)(name + view->NameBytes);
    if (view->DataBytes > view->Length - PROPERTY_FIXED_BYTES - view->NameBytes) return FALSE;
    view->Name = (const WCHAR *)name;
    view->Data = name + view->NameBytes + sizeof(ULONG);
    return view->Name[view->NameBytes / sizeof(WCHAR) - 1] == 0;
}

/* Goes through the properties and writes each to `key`; without a key it only says
   whether all of them are right. */
static BOOLEAN ReadProperties(const MS_PROPERTIES *properties, HANDLE key)
{
    const UCHAR *property = (const UCHAR *)(properties + 1);
    ULONG bytesLeft = properties->Length - sizeof(*properties), index;
    PROPERTY_VIEW view;
    UNICODE_STRING name;

    for (index = 0; index < properties->Count; index++) {
        if (!ReadProperty(property, bytesLeft, &view)) return FALSE;
        if (key != NULL) {
            RtlInitUnicodeString(&name, view.Name);
            ZwSetValueKey(key, &name, 0, view.Type, (PVOID)view.Data, view.DataBytes);
        }
        property += view.Length;
        bytesLeft -= view.Length;
    }
    return TRUE;
}

static void WriteProperties(const ASKED_DEVICE *asked, HANDLE key)
{
    MS_PROPERTIES *header, *properties = NULL;
    ULONG returned, length = 0;

    header = (MS_PROPERTIES *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*header), MS_DESCRIPTORS_TAG);
    if (header == NULL) return;
    if (NT_SUCCESS(GetMsDescriptor(asked->Device, asked->VendorCode, URB_FUNCTION_VENDOR_INTERFACE, asked->FirstInterface,
                                   MS_PROPERTIES_INDEX, header, sizeof(*header), &returned)) &&
        returned == sizeof(*header) && header->Length >= sizeof(*header) && header->Length <= MS_DESCRIPTOR_BYTES_AT_MOST &&
        header->Version == MS_DESCRIPTOR_VERSION && header->Index == MS_PROPERTIES_INDEX && header->Count != 0) {
        length = header->Length;
        properties = (MS_PROPERTIES *)ExAllocatePoolWithTag(NONPAGED_POOL, length, MS_DESCRIPTORS_TAG);
    }
    if (properties != NULL) {
        if (NT_SUCCESS(GetMsDescriptor(asked->Device, asked->VendorCode, URB_FUNCTION_VENDOR_INTERFACE, asked->FirstInterface,
                                       MS_PROPERTIES_INDEX, properties, length, &returned)) &&
            returned == length && RtlCompareMemory(properties, header, sizeof(*header)) == sizeof(*header) &&
            ReadProperties(properties, NULL))
            ReadProperties(properties, key);
        ExFreePool(properties);
    }
    ExFreePool(header);
}

/* The values of the device's own key (Device Parameters in its key under Enum), once for
   each device. */
static void WritePropertiesOnce(PVOID device, DRIVER_DISPATCH hubDriversRoutine)
{
    static const ULONG isWritten = 1;
    UCHAR buffer[32];                                   /* KEY_VALUE_PARTIAL_INFORMATION with a number */
    UNICODE_STRING name;
    ASKED_DEVICE *asked;
    ULONG returned;
    HANDLE key;

    if (!NT_SUCCESS(IoOpenDeviceRegistryKey(device, PLUGPLAY_REGKEY_DEVICE, KEY_QUERY_AND_SET, &key))) return;
    RtlInitUnicodeString(&name, L"ExtPropDescSemaphore");
    if (ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, buffer, sizeof(buffer), &returned) ==
        STATUS_OBJECT_NAME_NOT_FOUND) {
        ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, (PVOID)&isWritten, sizeof(isWritten));
        asked = FindMsDescriptors(device, hubDriversRoutine);
        if (asked != NULL) {
            WriteProperties(asked, key);
            ExFreePool(asked);
        }
    }
    ZwClose(key);
}

/*----------------------------------------------------------------------------
 * The Plug and Play manager's questions (exntos_ctlcodes.c).
 *--------------------------------------------------------------------------*/
/* The compatible identifiers: the hub driver's answer, with the device's own in front.
   A hub driver that has asked for them itself, Windows XP's, is left alone. */
static NTSTATUS AnswerCompatibleIds(PVOID device, PVOID irp, DRIVER_DISPATCH hubDriversRoutine)
{
    WCHAR *windowsIds, *ids = NULL;
    ASKED_DEVICE *asked;
    NTSTATUS status = AskHubDriver(device, hubDriversRoutine, BUS_QUERY_COMPATIBLE_IDS, &windowsIds);

    if (windowsIds != NULL && !ListHas(windowsIds, "usb\\ms_comp_") &&
        (asked = FindMsDescriptors(device, hubDriversRoutine)) != NULL) {
        ids = AddMsIds(asked, windowsIds);
        ExFreePool(asked);
    }
    if (ids != NULL) ExFreePool(windowsIds);
    else ids = windowsIds;
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(WCHAR **)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = ids;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

BOOLEAN ExnAnswerForUsbDevice(PVOID deviceObject, PVOID irp, const UCHAR *stack, DRIVER_DISPATCH driversRoutine, NTSTATUS *status)
{
    /* Only for what the hub driver has found; the hub itself is its device as well. */
    if ((*(const ULONG *)((const UCHAR *)deviceObject + DEVICE_OBJECT_FLAGS) & DO_BUS_ENUMERATED_DEVICE) == 0 ||
        KeGetCurrentIrql() != PASSIVE_IRQL) return FALSE;
    if (stack[STACK_MINOR_FUNCTION] == IRP_MN_QUERY_ID &&
        *(const ULONG *)(stack + STACK_QUERY_ID_TYPE) == BUS_QUERY_COMPATIBLE_IDS) {
        *status = AnswerCompatibleIds(deviceObject, irp, driversRoutine);
        return TRUE;
    }
    if (stack[STACK_MINOR_FUNCTION] == IRP_MN_QUERY_RESOURCE_REQUIREMENTS) WritePropertiesOnce(deviceObject, driversRoutine);
    return FALSE;
}
