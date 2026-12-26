/*============================================================================
 * exntos_videoprt.c -- Windows XP's video port routines for display miniport
 *                      drivers built for Windows XP, published in Windows
 *                      2000's videoprt.sys.
 *
 * WHY
 * ---
 * A display miniport imports its services from videoprt.sys. Windows XP's
 * video port added a set of them -- events and spin locks the miniport can
 * create, pool, a buffer locked into memory, the DMA adapter of the new
 * (Windows XP) DMA model and its common buffers, the performance counter,
 * the device's PCI siblings, a registry flush, a callback for the "display
 * driver stuck" bug check -- and a miniport built for Windows XP that imports
 * any of them does not load on Windows 2000, so the machine runs on the VGA
 * driver. BlackWingCat's extended kernel adds 24 of these names to Windows
 * 2000's videoprt.sys; this file gives them, with Windows XP's code, plus the
 * routines they are used with (VideoPortDeleteSpinLock beside
 * VideoPortCreateSpinLock, VideoPortPutDmaAdapter beside
 * VideoPortGetDmaAdapter, and VideoPortCheckForDeviceExistance, the older
 * spelling Windows XP's videoprt.sys forwards to
 * VideoPortCheckForDeviceExistence).
 *
 * Not given: VideoPortCreateSecondaryDisplay. It creates the second device
 * object of Windows XP's DualView (one adapter, two independent desktops),
 * which needs Windows XP's video port to handle that device's requests and
 * Windows XP's win32k.sys to treat it as a display of its own; Windows 2000
 * has neither (see DEFERRED_LOWLEVEL.md).
 *
 * WHAT WINDOWS XP DOES (videoprt.sys 5.1.2600.5512, read with its symbols)
 * ------------------------------------------------------------------------
 * Most of the routines are the kernel's own service under the video port's
 * name, the HwDeviceExtension argument unused:
 *   VideoPortAllocatePool / FreePool     ExAllocatePoolWithTag / ExFreePool
 *   VideoPortCreateSpinLock              a KSPIN_LOCK from nonpaged pool
 *                                        (tag 'vPrt'), initialized;
 *                                        ERROR_NOT_ENOUGH_MEMORY without it
 *   VideoPortDeleteSpinLock              frees it, NO_ERROR
 *   VideoPortAcquireSpinLock[AtDpcLevel] / ReleaseSpinLock[FromDpcLevel]
 *                                        the HAL's and the kernel's
 *   VideoPortCreateEvent                 a VIDEO_PORT_EVENT from nonpaged pool
 *                                        (pEvent, bFlags, the KEVENT):
 *                                        notification when EventFlag has
 *                                        NOTIFICATION_EVENT (bit 0), else
 *                                        synchronization; signaled when it
 *                                        has INITIAL_EVENT_SIGNALED (bit 1)
 *   VideoPortDeleteEvent                 frees an event the miniport made
 *                                        (not one bFlags marks as the display
 *                                        driver's), ERROR_INVALID_PARAMETER
 *                                        otherwise
 *   VideoPortSetEvent / ClearEvent / ReadStateEvent
 *                                        KeSetEvent / KeClearEvent /
 *                                        KeReadStateEvent on pEvent
 *   VideoPortWaitForSingleObject         KeWaitForSingleObject (Executive,
 *                                        KernelMode, not alertable):
 *                                        WAIT_TIMEOUT, NO_ERROR, or
 *                                        ERROR_INVALID_PARAMETER
 *   VideoPortQueryPerformanceCounter     KeQueryPerformanceCounter
 *   VideoPortQuerySystemTime             the kernel's KeQuerySystemTime (an
 *                                        export forwarded to it)
 *   VideoPortLockBuffer / UnlockBuffer   an MDL probed and locked
 *                                        (KernelMode; an exception frees it
 *                                        and gives NULL) / unlocked and freed
 *   VideoPortAllocateCommonBuffer / ReleaseCommonBuffer
 *                                        the DMA adapter's own
 *                                        AllocateCommonBuffer /
 *                                        FreeCommonBuffer
 * and four read the device's state:
 *   VideoPortGetDmaAdapter     IoGetDmaAdapter for the device's physical
 *                              device object, with a DEVICE_DESCRIPTION built
 *                              from the miniport's VP_DEVICE_DESCRIPTION
 *                              (bus master; scatter/gather, 32- and 64-bit
 *                              addresses, maximum length) and the device's
 *                              bus type and number; the VP_DMA_ADAPTER
 *                              (next, adapter, map registers) kept on the
 *                              device's list
 *   VideoPortPutDmaAdapter     the adapter's PutDmaAdapter, off the list,
 *                              freed
 *   VideoPortFlushRegistry     ZwFlushKey on the device's registry key
 *   VideoPortCheckForDeviceExistence
 *                              FALSE for a legacy (non-Plug-and-Play)
 *                              miniport; otherwise the PCI bus driver's
 *                              PCI_DEVICE_PRESENT_INTERFACE, asked whether a
 *                              device with the vendor and device ids -- the
 *                              subsystem ids too with CDE_USE_SUBSYSTEM_IDS,
 *                              the revision with CDE_USE_REVISION -- is on
 *                              any PCI bus (pci.sys's PcipDevicePresentOnBus:
 *                              every device it enumerated)
 *   VideoPortRegisterBugcheckCallback
 *                              only for bug check 0xEA
 *                              (THREAD_STUCK_IN_DEVICE_DRIVER, else
 *                              STATUS_INVALID_PARAMETER), data size rounded
 *                              up to 16 and at most 0xFD0 (else
 *                              STATUS_INVALID_PARAMETER); a NULL callback or
 *                              no data unregisters; the callback is kept
 *                              for the dump Windows XP's watchdog writes when
 *                              a display driver hangs
 *
 * ON WINDOWS 2000
 * ---------------
 * The kernel's services are Windows 2000's, so the routines of the first
 * group are Windows XP's code as they are.
 *
 * Windows 2000's video port keeps a device's state in its own extension, the
 * 0x228 bytes in front of the miniport's HwDeviceExtension, which its exported
 * routines reach through the pointer just in front (VideoPortGetBusData:
 * mov eax, [HwDeviceExtension - 228h]); in it, read from Windows 2000's own
 * code (its AddDevice and start routines, VideoPortGetBusData,
 * VideoPortSetRegistryParameters):
 *     +0x54  the functional device object   +0x58  the physical one
 *     +0xBC  the bus type (IoGetDeviceProperty, DevicePropertyLegacyBusType)
 *     +0xC0  the bus number (DevicePropertyBusNumber)
 *     +0xFC  the device's registry path (the key RtlWriteRegistryValue writes)
 *     +0x1D4 flags, LEGACY_DRIVER (8) for a non-Plug-and-Play miniport
 * The layout is checked against those exported routines' code when the
 * driver publishes the names (VideoPortGetBusData's reads of -228h, +1D4h and
 * +0C0h, VideoPortSetRegistryParameters' of -228h and +0FCh,
 * VideoPortGetDeviceBase's of +0C0h and +0BCh, the bus number and type it
 * hands HalTranslateBusAddress), and each call
 * checks that the extension's functional device object is a device object
 * whose extension is this one and that its physical device object is a
 * device object; the four routines are withheld when the code does not match.
 *
 * VideoPortGetDmaAdapter / PutDmaAdapter: Windows XP's code. Windows 2000's
 * video port keeps no list of the adapters (it releases none at removal);
 * a miniport releases its adapter with VideoPortPutDmaAdapter, as Windows
 * XP's miniports do.
 *
 * VideoPortCheckForDeviceExistence: Windows 2000's PCI bus driver has no
 * PCI_DEVICE_PRESENT_INTERFACE (Windows XP added it), so the question is
 * answered as the interface answers it -- every PCI device on every bus,
 * compared by Windows XP's rules -- from the PCI configuration space through
 * the HAL (HalGetBusDataByOffset): each bus, device and function, a function
 * present when its vendor id is not 0xFFFF, functions 1-7 only for a
 * multi-function device, the subsystem ids from a type-0 header.
 *
 * VideoPortRegisterBugcheckCallback: Windows XP's checks and answers.
 * Windows 2000 has no watchdog and never stops with bug check 0xEA, so the
 * callback -- which Windows XP calls only for that bug check -- is never
 * called, and nothing is kept for it.
 *============================================================================*/
#include "exntos.h"

/* VP_STATUS values (Win32 error codes) and the routines' NTSTATUS answers. */
#define NO_ERROR_VALUE                      0UL
#define ERROR_NOT_ENOUGH_MEMORY_VALUE       8UL
#define ERROR_INVALID_PARAMETER_VALUE       87UL
#define WAIT_TIMEOUT_VALUE                  0x102UL
#define STATUS_TIMEOUT_VALUE                ((NTSTATUS)0x00000102L)

#define VIDEO_PORT_POOL_TAG                 0x74725076UL    /* "vPrt" */
#define KEY_READ_WRITE_ACCESS               0x2001FUL       /* KEY_READ | KEY_WRITE, as Windows XP opens it */

/* VIDEO_PORT_EVENT and its flags. */
#define NOTIFICATION_EVENT_FLAG             0x01UL  /* VideoPortCreateEvent's EventFlag */
#define INITIAL_EVENT_SIGNALED_FLAG         0x02UL
#define ENG_EVENT_FLAG                      0x01UL  /* bFlags: the display driver's event */
typedef struct _VIDEO_PORT_EVENT {
    KEVENT *pEvent;
    ULONG   bFlags;
    KEVENT  Event;
} VIDEO_PORT_EVENT;

/* The new DMA model (video.h, wdm.h). */
typedef struct _VP_DEVICE_DESCRIPTION {
    BOOLEAN ScatterGather;
    BOOLEAN Dma32BitAddresses;
    BOOLEAN Dma64BitAddresses;
    ULONG   MaximumLength;
} VP_DEVICE_DESCRIPTION;

typedef struct _VP_DMA_ADAPTER {
    struct _VP_DMA_ADAPTER *NextVpDmaAdapter;
    PVOID                   DmaAdapterObject;   /* DMA_ADAPTER                       */
    ULONG                   NumberOfMapRegisters;
} VP_DMA_ADAPTER;

typedef struct _DEVICE_DESCRIPTION {
    ULONG   Version;
    BOOLEAN Master;
    BOOLEAN ScatterGather;
    BOOLEAN DemandMode;
    BOOLEAN AutoInitialize;
    BOOLEAN Dma32BitAddresses;
    BOOLEAN IgnoreCount;
    BOOLEAN Reserved1;
    BOOLEAN Dma64BitAddresses;
    ULONG   BusNumber;
    ULONG   DmaChannel;
    ULONG   InterfaceType;
    ULONG   DmaWidth;
    ULONG   DmaSpeed;
    ULONG   MaximumLength;
    ULONG   DmaPort;
} DEVICE_DESCRIPTION;

#define DMA_ADAPTER_OPERATIONS              0x04    /* PDMA_OPERATIONS               */
#define DMA_OPERATIONS_PUT_DMA_ADAPTER      0x04
#define DMA_OPERATIONS_ALLOCATE_COMMON      0x08
#define DMA_OPERATIONS_FREE_COMMON          0x0C
typedef void  (__stdcall *PUT_DMA_ADAPTER)(PVOID dmaAdapter);
typedef PVOID (__stdcall *ALLOCATE_COMMON_BUFFER)(PVOID dmaAdapter, ULONG length, LONGLONG *logicalAddress,
                                                   BOOLEAN cacheEnabled);
typedef void  (__stdcall *FREE_COMMON_BUFFER)(PVOID dmaAdapter, ULONG length, LONGLONG logicalAddress,
                                              PVOID virtualAddress, BOOLEAN cacheEnabled);

/* Windows 2000's video port extension (see ON WINDOWS 2000). */
#define W2K_FDO_EXTENSION_BYTES             0x228   /* in front of the HwDeviceExtension */
#define W2K_FDO_FUNCTIONAL_DEVICE_OBJECT    0x54
#define W2K_FDO_PHYSICAL_DEVICE_OBJECT      0x58
#define W2K_FDO_ADAPTER_INTERFACE_TYPE      0xBC
#define W2K_FDO_SYSTEM_IO_BUS_NUMBER        0xC0
#define W2K_FDO_DRIVER_REGISTRY_PATH        0xFC
#define W2K_FDO_FLAGS                       0x1D4
#define W2K_FDO_LEGACY_DRIVER               0x08
#define DEVICE_OBJECT_TYPE_FIELD            0x00    /* CSHORT Type                    */
#define DEVICE_OBJECT_EXTENSION_FIELD       0x28    /* DeviceExtension                */
#define IO_TYPE_DEVICE                      3

/* PCI configuration space, read through the HAL. */
#define PCI_CONFIGURATION_BUS_DATA          4       /* BUS_DATA_TYPE PCIConfiguration */
#define PCI_MAXIMUM_BUSES                   256
#define PCI_MAXIMUM_DEVICES                 32
#define PCI_MAXIMUM_FUNCTIONS               8
#define PCI_INVALID_VENDOR_ID               0xFFFF
#define PCI_COMMON_HEADER_BYTES             0x30
#define PCI_HEADER_TYPE_MASK                0x7F
#define PCI_MULTIFUNCTION_DEVICE            0x80
#define PCI_DEVICE_TYPE_HEADER              0x00
#define CDE_USE_SUBSYSTEM_IDS               0x01UL
#define CDE_USE_REVISION                    0x02UL

typedef struct _EXN_PCI_COMMON_HEADER {
    USHORT VendorID;            /* 0x00 */
    USHORT DeviceID;
    USHORT Command;
    USHORT Status;
    UCHAR  RevisionID;          /* 0x08 */
    UCHAR  ProgIf;
    UCHAR  SubClass;
    UCHAR  BaseClass;
    UCHAR  CacheLineSize;       /* 0x0C */
    UCHAR  LatencyTimer;
    UCHAR  HeaderType;
    UCHAR  BIST;
    ULONG  BaseAddresses[6];    /* 0x10 */
    ULONG  CIS;                 /* 0x28 */
    USHORT SubVendorID;         /* 0x2C, type 0 */
    USHORT SubSystemID;
} EXN_PCI_COMMON_HEADER;

/* VideoPortRegisterBugcheckCallback's limits (Windows XP's). */
#define THREAD_STUCK_IN_DEVICE_DRIVER       0xEAUL
#define BUGCHECK_DATA_SIZE_LIMIT            0xFD0UL
#define BUGCHECK_DATA_ALIGNMENT             0x10UL

/* Kernel and HAL exports beyond exntos.h's. */
__declspec(dllimport) void      __stdcall KeClearEvent(KEVENT *event);
__declspec(dllimport) LONG      __stdcall KeReadStateEvent(KEVENT *event);
__declspec(dllimport) LONGLONG  __stdcall KeQueryPerformanceCounter(LONGLONG *performanceFrequency);
__declspec(dllimport) PVOID     __stdcall IoAllocateMdl(PVOID virtualAddress, ULONG length, BOOLEAN secondaryBuffer,
                                                        BOOLEAN chargeQuota, PVOID irp);
__declspec(dllimport) void      __stdcall IoFreeMdl(PVOID mdl);
__declspec(dllimport) void      __stdcall MmProbeAndLockPages(PVOID memoryDescriptorList, CHAR accessMode,
                                                              int operation);
__declspec(dllimport) void      __stdcall MmUnlockPages(PVOID memoryDescriptorList);
__declspec(dllimport) PVOID     __stdcall IoGetDmaAdapter(PVOID physicalDeviceObject,
                                                          DEVICE_DESCRIPTION *deviceDescription,
                                                          ULONG *numberOfMapRegisters);
__declspec(dllimport) NTSTATUS  __stdcall ZwFlushKey(HANDLE keyHandle);
__declspec(dllimport) ULONG     __stdcall HalGetBusDataByOffset(int busDataType, ULONG busNumber, ULONG slotNumber,
                                                                PVOID buffer, ULONG offset, ULONG length);

/*============================================================================
 * The routines that are the kernel's services.
 *==========================================================================*/
PVOID __stdcall ExnVideoPortAllocatePool(PVOID hwDeviceExtension, int poolType, ULONG numberOfBytes, ULONG tag)
{
    (void)hwDeviceExtension;
    return ExAllocatePoolWithTag(poolType, numberOfBytes, tag);
}

void __stdcall ExnVideoPortFreePool(PVOID hwDeviceExtension, PVOID pointer)
{
    (void)hwDeviceExtension;
    ExFreePool(pointer);
}

ULONG __stdcall ExnVideoPortCreateSpinLock(PVOID hwDeviceExtension, KSPIN_LOCK **spinLock)
{
    KSPIN_LOCK *lock = (KSPIN_LOCK *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(KSPIN_LOCK), VIDEO_PORT_POOL_TAG);
    (void)hwDeviceExtension;
    *spinLock = lock;
    if (lock == NULL) return ERROR_NOT_ENOUGH_MEMORY_VALUE;
    *lock = 0;                                      /* KeInitializeSpinLock */
    return NO_ERROR_VALUE;
}

ULONG __stdcall ExnVideoPortDeleteSpinLock(PVOID hwDeviceExtension, KSPIN_LOCK *spinLock)
{
    (void)hwDeviceExtension;
    ExFreePool(spinLock);
    return NO_ERROR_VALUE;
}

void __stdcall ExnVideoPortAcquireSpinLock(PVOID hwDeviceExtension, KSPIN_LOCK *spinLock, KIRQL *oldIrql)
{
    (void)hwDeviceExtension;
    *oldIrql = KfAcquireSpinLock(spinLock);
}

void __stdcall ExnVideoPortAcquireSpinLockAtDpcLevel(PVOID hwDeviceExtension, KSPIN_LOCK *spinLock)
{
    (void)hwDeviceExtension;
    KefAcquireSpinLockAtDpcLevel(spinLock);
}

void __stdcall ExnVideoPortReleaseSpinLock(PVOID hwDeviceExtension, KSPIN_LOCK *spinLock, KIRQL newIrql)
{
    (void)hwDeviceExtension;
    KfReleaseSpinLock(spinLock, newIrql);
}

void __stdcall ExnVideoPortReleaseSpinLockFromDpcLevel(PVOID hwDeviceExtension, KSPIN_LOCK *spinLock)
{
    (void)hwDeviceExtension;
    KefReleaseSpinLockFromDpcLevel(spinLock);
}

ULONG __stdcall ExnVideoPortCreateEvent(PVOID hwDeviceExtension, ULONG eventFlag, PVOID unused,
                                        VIDEO_PORT_EVENT **event)
{
    VIDEO_PORT_EVENT *created;
    (void)hwDeviceExtension;
    (void)unused;
    created = (VIDEO_PORT_EVENT *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*created), VIDEO_PORT_POOL_TAG);
    if (created == NULL) return ERROR_NOT_ENOUGH_MEMORY_VALUE;
    created->bFlags = 0;
    created->pEvent = &created->Event;
    /* Windows XP passes the INITIAL_EVENT_SIGNALED bit itself as the initial
       state, so a signaled event starts with a signal state of 2. */
    KeInitializeEvent(&created->Event,
                      (eventFlag & NOTIFICATION_EVENT_FLAG) ? NOTIFICATION_EVENT : SYNCHRONIZATION_EVENT,
                      (BOOLEAN)(eventFlag & INITIAL_EVENT_SIGNALED_FLAG));
    *event = created;
    return NO_ERROR_VALUE;
}

ULONG __stdcall ExnVideoPortDeleteEvent(PVOID hwDeviceExtension, VIDEO_PORT_EVENT *event)
{
    (void)hwDeviceExtension;
    if (event == NULL || (event->bFlags & ENG_EVENT_FLAG) != 0 || event->pEvent == NULL)
        return ERROR_INVALID_PARAMETER_VALUE;
    ExFreePool(event);
    return NO_ERROR_VALUE;
}

LONG __stdcall ExnVideoPortSetEvent(PVOID hwDeviceExtension, VIDEO_PORT_EVENT *event)
{
    (void)hwDeviceExtension;
    return KeSetEvent(event->pEvent, 0, FALSE);
}

void __stdcall ExnVideoPortClearEvent(PVOID hwDeviceExtension, VIDEO_PORT_EVENT *event)
{
    (void)hwDeviceExtension;
    KeClearEvent(event->pEvent);
}

LONG __stdcall ExnVideoPortReadStateEvent(PVOID hwDeviceExtension, VIDEO_PORT_EVENT *event)
{
    (void)hwDeviceExtension;
    return KeReadStateEvent(event->pEvent);
}

ULONG __stdcall ExnVideoPortWaitForSingleObject(PVOID hwDeviceExtension, VIDEO_PORT_EVENT *object, LONGLONG *timeout)
{
    NTSTATUS status;
    (void)hwDeviceExtension;
    if (object == NULL || object->pEvent == NULL || (object->bFlags & ENG_EVENT_FLAG) != 0)
        return ERROR_INVALID_PARAMETER_VALUE;
    status = KeWaitForSingleObject(object->pEvent, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, timeout);
    if (status == STATUS_TIMEOUT_VALUE) return WAIT_TIMEOUT_VALUE;
    if (NT_SUCCESS(status)) return NO_ERROR_VALUE;
    return ERROR_INVALID_PARAMETER_VALUE;
}

LONGLONG __stdcall ExnVideoPortQueryPerformanceCounter(PVOID hwDeviceExtension, LONGLONG *performanceFrequency)
{
    (void)hwDeviceExtension;
    return KeQueryPerformanceCounter(performanceFrequency);
}

/* The exception handler only notes the failure in a volatile local and the
   MDL is freed after it (through a volatile copy): the handler runs with the
   frame restored but not the registers, so a value the compiler kept in a
   register is not to be used there (see exntos_xpservices.c). */
PVOID __stdcall ExnVideoPortLockBuffer(PVOID hwDeviceExtension, PVOID baseAddress, ULONG length, int operation)
{
    PVOID volatile mdl;
    volatile BOOLEAN locked = FALSE;
    (void)hwDeviceExtension;
    mdl = IoAllocateMdl(baseAddress, length, FALSE, FALSE, NULL);
    if (mdl == NULL) return NULL;
    __try {
        MmProbeAndLockPages(mdl, KERNEL_MODE, operation);
        locked = TRUE;
    } __except (1) {
        locked = FALSE;
    }
    if (!locked) {
        IoFreeMdl(mdl);
        return NULL;
    }
    return mdl;
}

void __stdcall ExnVideoPortUnlockBuffer(PVOID hwDeviceExtension, PVOID mdl)
{
    (void)hwDeviceExtension;
    if (mdl != NULL) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
    }
}

static UCHAR *DmaOperationsOf(PVOID dmaAdapter)
{
    return *(UCHAR **)((UCHAR *)dmaAdapter + DMA_ADAPTER_OPERATIONS);
}

PVOID __stdcall ExnVideoPortAllocateCommonBuffer(PVOID hwDeviceExtension, VP_DMA_ADAPTER *vpDmaAdapter,
                                                 ULONG desiredLength, LONGLONG *logicalAddress, BOOLEAN cacheEnabled,
                                                 ULONG *reserved)
{
    PVOID virtualAddress;
    (void)hwDeviceExtension;
    if (vpDmaAdapter == NULL || vpDmaAdapter->DmaAdapterObject == NULL) return NULL;
    virtualAddress = (*(ALLOCATE_COMMON_BUFFER *)(DmaOperationsOf(vpDmaAdapter->DmaAdapterObject) +
                                                  DMA_OPERATIONS_ALLOCATE_COMMON))(
        vpDmaAdapter->DmaAdapterObject, desiredLength, logicalAddress, cacheEnabled);
    if (reserved != NULL) *reserved = virtualAddress != NULL ? desiredLength : 0;
    return virtualAddress;
}

void __stdcall ExnVideoPortReleaseCommonBuffer(PVOID hwDeviceExtension, VP_DMA_ADAPTER *vpDmaAdapter, ULONG length,
                                               LONGLONG logicalAddress, PVOID virtualAddress, BOOLEAN cacheEnabled)
{
    (void)hwDeviceExtension;
    if (vpDmaAdapter == NULL || vpDmaAdapter->DmaAdapterObject == NULL) return;
    (*(FREE_COMMON_BUFFER *)(DmaOperationsOf(vpDmaAdapter->DmaAdapterObject) + DMA_OPERATIONS_FREE_COMMON))(
        vpDmaAdapter->DmaAdapterObject, length, logicalAddress, virtualAddress, cacheEnabled);
}

/*============================================================================
 * The routines that read the device's state from Windows 2000's video port
 * extension.
 *==========================================================================*/
static BOOLEAN g_videoPortLayoutKnown;

/* The extension of the device a miniport's HwDeviceExtension belongs to, or
   NULL when it does not look like one of Windows 2000's video port devices. */
static UCHAR *DeviceExtensionOf(PVOID hwDeviceExtension)
{
    UCHAR *fdoExtension, *functionalDevice, *physicalDevice;
    if (!g_videoPortLayoutKnown || hwDeviceExtension == NULL) return NULL;
    fdoExtension = *(UCHAR **)((UCHAR *)hwDeviceExtension - W2K_FDO_EXTENSION_BYTES);
    if (fdoExtension == NULL || !MmIsAddressValid(fdoExtension)) return NULL;
    functionalDevice = *(UCHAR **)(fdoExtension + W2K_FDO_FUNCTIONAL_DEVICE_OBJECT);
    physicalDevice = *(UCHAR **)(fdoExtension + W2K_FDO_PHYSICAL_DEVICE_OBJECT);
    if (functionalDevice == NULL || !MmIsAddressValid(functionalDevice) ||
        *(short *)(functionalDevice + DEVICE_OBJECT_TYPE_FIELD) != IO_TYPE_DEVICE ||
        *(UCHAR **)(functionalDevice + DEVICE_OBJECT_EXTENSION_FIELD) != fdoExtension)
        return NULL;
    if (physicalDevice != NULL &&
        (!MmIsAddressValid(physicalDevice) || *(short *)(physicalDevice + DEVICE_OBJECT_TYPE_FIELD) != IO_TYPE_DEVICE))
        return NULL;
    return fdoExtension;
}

VP_DMA_ADAPTER *__stdcall ExnVideoPortGetDmaAdapter(PVOID hwDeviceExtension, VP_DEVICE_DESCRIPTION *description)
{
    UCHAR *fdoExtension = DeviceExtensionOf(hwDeviceExtension);
    VP_DMA_ADAPTER *adapter;
    DEVICE_DESCRIPTION deviceDescription;
    PVOID physicalDevice;
    ULONG mapRegisters = 0;

    if (fdoExtension == NULL) return NULL;
    /* A legacy miniport's device has no physical device object: IoGetDmaAdapter
       then answers from the HAL, as on Windows XP. */
    physicalDevice = *(PVOID *)(fdoExtension + W2K_FDO_PHYSICAL_DEVICE_OBJECT);
    adapter = (VP_DMA_ADAPTER *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*adapter), VIDEO_PORT_POOL_TAG);
    if (adapter == NULL) return NULL;
    memset(adapter, 0, sizeof(*adapter));

    memset(&deviceDescription, 0, sizeof(deviceDescription));
    deviceDescription.Version = 0;                  /* DEVICE_DESCRIPTION_VERSION */
    deviceDescription.Master = TRUE;
    deviceDescription.ScatterGather = description->ScatterGather;
    deviceDescription.Dma32BitAddresses = description->Dma32BitAddresses;
    deviceDescription.Dma64BitAddresses = description->Dma64BitAddresses;
    deviceDescription.BusNumber = *(ULONG *)(fdoExtension + W2K_FDO_SYSTEM_IO_BUS_NUMBER);
    deviceDescription.InterfaceType = *(ULONG *)(fdoExtension + W2K_FDO_ADAPTER_INTERFACE_TYPE);
    deviceDescription.MaximumLength = description->MaximumLength;

    adapter->DmaAdapterObject = IoGetDmaAdapter(physicalDevice, &deviceDescription, &mapRegisters);
    if (adapter->DmaAdapterObject == NULL) {
        ExFreePool(adapter);
        return NULL;
    }
    adapter->NumberOfMapRegisters = mapRegisters;
    return adapter;
}

void __stdcall ExnVideoPortPutDmaAdapter(PVOID hwDeviceExtension, VP_DMA_ADAPTER *vpDmaAdapter)
{
    (void)hwDeviceExtension;
    (*(PUT_DMA_ADAPTER *)(DmaOperationsOf(vpDmaAdapter->DmaAdapterObject) + DMA_OPERATIONS_PUT_DMA_ADAPTER))(
        vpDmaAdapter->DmaAdapterObject);
    ExFreePool(vpDmaAdapter);
}

ULONG __stdcall ExnVideoPortFlushRegistry(PVOID hwDeviceExtension)
{
    UCHAR *fdoExtension = DeviceExtensionOf(hwDeviceExtension);
    const WCHAR *registryPath;
    UNICODE_STRING keyName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;

    if (fdoExtension == NULL) return NO_ERROR_VALUE;    /* Windows XP answers NO_ERROR whatever happens */
    registryPath = *(const WCHAR **)(fdoExtension + W2K_FDO_DRIVER_REGISTRY_PATH);
    if (registryPath == NULL) return NO_ERROR_VALUE;
    RtlInitUnicodeString(&keyName, registryPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (NT_SUCCESS(ZwOpenKey(&key, KEY_READ_WRITE_ACCESS, &attributes))) {
        ZwFlushKey(key);
        ZwClose(key);
    }
    return NO_ERROR_VALUE;
}

/* Whether the PCI device at bus / slot matches, by Windows XP's
   PcipDevicePresentOnBus with PCI_USE_VENDEV_IDS (and the miniport's two
   flags). */
static BOOLEAN PciFunctionMatches(const EXN_PCI_COMMON_HEADER *header, USHORT vendorId, USHORT deviceId,
                                  UCHAR revisionId, USHORT subVendorId, USHORT subSystemId, ULONG flags)
{
    USHORT headerSubVendor = 0, headerSubSystem = 0;
    if ((header->HeaderType & PCI_HEADER_TYPE_MASK) == PCI_DEVICE_TYPE_HEADER) {
        headerSubVendor = header->SubVendorID;
        headerSubSystem = header->SubSystemID;
    }
    if (header->VendorID != vendorId || header->DeviceID != deviceId) return FALSE;
    if ((flags & CDE_USE_SUBSYSTEM_IDS) && (headerSubVendor != subVendorId || headerSubSystem != subSystemId))
        return FALSE;
    if ((flags & CDE_USE_REVISION) && header->RevisionID != revisionId) return FALSE;
    return TRUE;
}

static BOOLEAN PciDeviceIsPresent(USHORT vendorId, USHORT deviceId, UCHAR revisionId, USHORT subVendorId,
                                  USHORT subSystemId, ULONG flags)
{
    ULONG bus, device, function;
    EXN_PCI_COMMON_HEADER header;

    for (bus = 0; bus < PCI_MAXIMUM_BUSES; bus++) {
        for (device = 0; device < PCI_MAXIMUM_DEVICES; device++) {
            for (function = 0; function < PCI_MAXIMUM_FUNCTIONS; function++) {
                ULONG slot = device | (function << 5), bytes;    /* PCI_SLOT_NUMBER */
                memset(&header, 0xFF, sizeof(header));
                bytes = HalGetBusDataByOffset(PCI_CONFIGURATION_BUS_DATA, bus, slot, &header, 0,
                                              PCI_COMMON_HEADER_BYTES);
                if (bytes == 0) {
                    if (device == 0 && function == 0) goto next_bus;    /* no such bus */
                    break;
                }
                if (header.VendorID == PCI_INVALID_VENDOR_ID) {
                    if (function == 0) break;                  /* no device in this slot */
                    continue;
                }
                if (PciFunctionMatches(&header, vendorId, deviceId, revisionId, subVendorId, subSystemId, flags))
                    return TRUE;
                if (function == 0 && (header.HeaderType & PCI_MULTIFUNCTION_DEVICE) == 0) break;
            }
        }
next_bus:
        ;
    }
    return FALSE;
}

BOOLEAN __stdcall ExnVideoPortCheckForDeviceExistence(PVOID hwDeviceExtension, USHORT vendorId, USHORT deviceId,
                                                      UCHAR revisionId, USHORT subVendorId, USHORT subSystemId,
                                                      ULONG flags)
{
    UCHAR *fdoExtension = DeviceExtensionOf(hwDeviceExtension);
    if (fdoExtension == NULL) return FALSE;
    if (*(ULONG *)(fdoExtension + W2K_FDO_FLAGS) & W2K_FDO_LEGACY_DRIVER) return FALSE;
    return PciDeviceIsPresent(vendorId, deviceId, revisionId, subVendorId, subSystemId, flags);
}

NTSTATUS __stdcall ExnVideoPortRegisterBugcheckCallback(PVOID hwDeviceExtension, ULONG bugcheckCode,
                                                        PVOID callback, ULONG bugcheckDataSize)
{
    ULONG roundedSize;
    (void)hwDeviceExtension;
    (void)callback;
    if (bugcheckCode != THREAD_STUCK_IN_DEVICE_DRIVER) return STATUS_INVALID_PARAMETER;
    roundedSize = (bugcheckDataSize + BUGCHECK_DATA_ALIGNMENT - 1) & ~(BUGCHECK_DATA_ALIGNMENT - 1);
    if (roundedSize > BUGCHECK_DATA_SIZE_LIMIT) return STATUS_INVALID_PARAMETER;
    /* Registered or unregistered: Windows 2000 never stops with bug check
       0xEA, the only one Windows XP calls the routine for. */
    return STATUS_SUCCESS;
}

/*============================================================================
 * The layout check, when the names are published in videoprt.sys.
 *==========================================================================*/
static BOOLEAN CodeContains(const UCHAR *code, ULONG length, const UCHAR *sequence, ULONG sequenceLength)
{
    ULONG offset, index;
    if (code == NULL || !MmIsAddressValid((PVOID)code)) return FALSE;
    for (offset = 0; offset + sequenceLength <= length; offset++) {
        for (index = 0; index < sequenceLength && code[offset + index] == sequence[index]; index++) {
        }
        if (index == sequenceLength) return TRUE;
    }
    return FALSE;
}

void ExnLearnVideoPortLayout(EXN_LIBRARY_EXPORT_LOOKUP exportOf)
{
    static const UCHAR kReadExtensionPointer[] = { 0x8B, 0x80, 0xD8, 0xFD, 0xFF, 0xFF };    /* mov eax, [eax-228h]     */
    static const UCHAR kTestLegacyFlag[]       = { 0xF6, 0x80, 0xD4, 0x01, 0x00, 0x00, 0x08 }; /* test byte [eax+1D4h], 8 */
    static const UCHAR kPushBusNumber[]        = { 0xFF, 0xB0, 0xC0, 0x00, 0x00, 0x00 };    /* push [eax+0C0h]          */
    static const UCHAR kReadExtensionIntoEsi[] = { 0x8B, 0xB0, 0xD8, 0xFD, 0xFF, 0xFF };    /* mov esi, [eax-228h]     */
    static const UCHAR kPushRegistryPath[]     = { 0xFF, 0xB6, 0xFC, 0x00, 0x00, 0x00 };    /* push [esi+0FCh]          */
    static const UCHAR kPushBusNumberAndType[] = { 0xFF, 0xB0, 0xC0, 0x00, 0x00, 0x00,          /* push [eax+0C0h]  */
                                                   0xFF, 0xB0, 0xBC, 0x00, 0x00, 0x00 };        /* push [eax+0BCh]  */
    const UCHAR *getBusData = (const UCHAR *)exportOf("VideoPortGetBusData");
    const UCHAR *setRegistry = (const UCHAR *)exportOf("VideoPortSetRegistryParameters");
    const UCHAR *getDeviceBase = (const UCHAR *)exportOf("VideoPortGetDeviceBase");

    g_videoPortLayoutKnown =
        CodeContains(getBusData, 0x60, kReadExtensionPointer, sizeof(kReadExtensionPointer)) &&
        CodeContains(getBusData, 0x60, kTestLegacyFlag, sizeof(kTestLegacyFlag)) &&
        CodeContains(getBusData, 0x60, kPushBusNumber, sizeof(kPushBusNumber)) &&
        CodeContains(setRegistry, 0x60, kReadExtensionIntoEsi, sizeof(kReadExtensionIntoEsi)) &&
        CodeContains(setRegistry, 0x60, kPushRegistryPath, sizeof(kPushRegistryPath)) &&
        CodeContains(getDeviceBase, 0x80, kPushBusNumberAndType, sizeof(kPushBusNumberAndType));
}

BOOLEAN ExnVideoPortLayoutKnown(void)
{
    return g_videoPortLayoutKnown;
}
