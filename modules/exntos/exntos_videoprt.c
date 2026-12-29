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
 * VideoPortCreateSpinLock, VideoPortPutDmaAdapter, VideoPortStartDma and
 * VideoPortCompleteDma beside VideoPortGetDmaAdapter, and
 * VideoPortCheckForDeviceExistance, the older spelling Windows XP's
 * videoprt.sys forwards to VideoPortCheckForDeviceExistence) and two more of
 * Windows XP's, VideoPortGetVersion and VideoPortGetAssociatedDeviceID.
 *
 * VideoPortCreateSecondaryDisplay -- one adapter, two independent displays,
 * Windows XP's DualView -- has files of its own: exntos_dualview.c and
 * exntos_displaychange.c.
 *
 * Not given, and imported by no driver on the Windows XP CD: what Windows
 * XP's kernel watchdog and win32k.sys use to report a display driver that
 * hangs (VideoPortDbgReportCreate, ...SecondaryData, ...Complete,
 * VpNotifyEaData, VideoPortNotification and its other name PortNotification).
 * Windows 2000 has no such watchdog.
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
 *   VideoPortStartDma          the scatter/gather list of a locked buffer,
 *                              from an offset on, as much as the adapter's map
 *                              registers cover (*pLength), through the DMA
 *                              adapter's GetScatterGatherList at
 *                              DISPATCH_LEVEL; the miniport's routine gets it
 *                              synchronized with its interrupt
 *                              (VideoPortSynchronizeExecution, medium
 *                              priority); ERROR_NOT_ENOUGH_MEMORY and a length
 *                              of 0 when it cannot
 *   VideoPortCompleteDma       the DMA adapter's PutScatterGatherList at
 *                              DISPATCH_LEVEL
 *   VideoPortGetVersion        RtlGetVersion's three numbers and the service
 *                              pack's two, for a VPOSVERSIONINFO of at least
 *                              14h bytes
 *   VideoPortGetAssociatedDeviceID
 *                              the identifier a miniport gave its child device
 *                              (HwVidGetVideoChildDescriptor's *UId), from the
 *                              child's device object; 0xFFFFFFFF for any other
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
 * VideoPortStartDma: Windows XP's code. VideoPortCompleteDma is a name both
 * systems have for two different routines: Windows 2000's ends a transfer of
 * its own older DMA model (HwDeviceExtension, DMA, flags), Windows XP's gives
 * a scatter/gather list back (HwDeviceExtension, VP_DMA_ADAPTER, list,
 * direction). A miniport built for Windows XP gets Windows XP's
 * (exntos_dualview.c, ExnBindXpVideoMiniport), every other one Windows 2000's.
 *
 * VideoPortGetVersion: the kernel's RtlGetVersion, as on Windows XP; the
 * miniport is told that this is Windows 2000 (exntos_xprtl.c).
 *
 * VideoPortGetAssociatedDeviceID: Windows 2000's video port keeps a child
 * device's identifier in the child's extension too:
 *     +0x00  the adapter's data             +0x54  the identifier
 *     +0x04  the adapter's HwDeviceExtension, as at +4 of the adapter's data
 *     +0x5C  the child's device object
 * A device object whose extension does not agree in all of this is no child.
 * (The child's descriptor, which has the identifier too, is in paged pool:
 * MmIsAddressValid says no while it is paged out, which is how Driver Verifier
 * found a check that used it.)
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
#include "exntos_brightness.h"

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
#define DMA_OPERATIONS_GET_SCATTER_GATHER   0x2C
#define DMA_OPERATIONS_PUT_SCATTER_GATHER   0x30
typedef void  (__stdcall *PUT_DMA_ADAPTER)(PVOID dmaAdapter);
typedef PVOID (__stdcall *ALLOCATE_COMMON_BUFFER)(PVOID dmaAdapter, ULONG length, LONGLONG *logicalAddress,
                                                   BOOLEAN cacheEnabled);
typedef void  (__stdcall *FREE_COMMON_BUFFER)(PVOID dmaAdapter, ULONG length, LONGLONG logicalAddress,
                                              PVOID virtualAddress, BOOLEAN cacheEnabled);
typedef void  (__stdcall *LIST_CONTROL)(PVOID deviceObject, PVOID irp, PVOID scatterGatherList, PVOID context);
typedef NTSTATUS (__stdcall *GET_SCATTER_GATHER_LIST)(PVOID dmaAdapter, PVOID deviceObject, PVOID mdl,
                                                      PVOID currentAddress, ULONG length, LIST_CONTROL executionRoutine,
                                                      PVOID context, BOOLEAN writeToDevice);
typedef void  (__stdcall *PUT_SCATTER_GATHER_LIST)(PVOID dmaAdapter, PVOID scatterGatherList, BOOLEAN writeToDevice);

/* The miniport's routine for a scatter/gather list (video.h, PEXECUTE_DMA),
   and videoprt.sys's VideoPortSynchronizeExecution. */
typedef void  (__stdcall *EXECUTE_DMA)(PVOID hwDeviceExtension, VP_DMA_ADAPTER *vpDmaAdapter, PVOID scatterGatherList,
                                       PVOID context);
typedef BOOLEAN (__stdcall *SYNCHRONIZE_EXECUTION)(PVOID hwDeviceExtension, int priority,
                                                   BOOLEAN (__stdcall *routine)(PVOID context), PVOID context);
#define VP_MEDIUM_PRIORITY                  1       /* synchronized with the interrupt */

/* An MDL (wdm.h), and pages. */
#define MDL_START_ADDRESS                   0x10
#define MDL_BYTE_OFFSET                     0x18
#define PAGE_BYTES                          0x1000UL

/* VideoPortGetVersion's answer (video.h). */
typedef struct _VPOSVERSIONINFO {
    ULONG  Size;
    ULONG  MajorVersion;
    ULONG  MinorVersion;
    ULONG  BuildNumber;
    USHORT ServicePackMajor;
    USHORT ServicePackMinor;
} VPOSVERSIONINFO;

/* Windows 2000's video port extension (see ON WINDOWS 2000). */
#define W2K_FDO_EXTENSION_BYTES             0x228   /* in front of the HwDeviceExtension */
#define W2K_FDO_FUNCTIONAL_DEVICE_OBJECT    0x54
#define W2K_FDO_PHYSICAL_DEVICE_OBJECT      0x58
#define W2K_FDO_ADAPTER_INTERFACE_TYPE      0xBC
#define W2K_FDO_SYSTEM_IO_BUS_NUMBER        0xC0
#define W2K_FDO_DRIVER_REGISTRY_PATH        0xFC
#define W2K_FDO_FLAGS                       0x1D4
#define W2K_FDO_LEGACY_DRIVER               0x08
/* Its extension of a child device: a monitor or another device an adapter
   has reported. */
#define W2K_CHILD_ADAPTER_DATA              0x00
#define W2K_CHILD_IDENTIFIER                0x54
#define W2K_CHILD_DEVICE_OBJECT             0x5C
#define W2K_HW_DEVICE_EXTENSION             0x04    /* in the adapter's data and in a child's */
#define NO_DEVICE_IDENTIFIER                0xFFFFFFFFUL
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
static SYNCHRONIZE_EXECUTION g_synchronizeExecution;    /* videoprt.sys's own */

/* Whether these are videoprt.sys's data about an adapter: its functional
   device object leads back to them, its physical one is a device object. */
static BOOLEAN IsAdapterData(const UCHAR *fdoExtension)
{
    const UCHAR *functionalDevice, *physicalDevice;
    if (fdoExtension == NULL || !MmIsAddressValid((PVOID)fdoExtension)) return FALSE;
    functionalDevice = *(const UCHAR *const *)(fdoExtension + W2K_FDO_FUNCTIONAL_DEVICE_OBJECT);
    physicalDevice = *(const UCHAR *const *)(fdoExtension + W2K_FDO_PHYSICAL_DEVICE_OBJECT);
    if (functionalDevice == NULL || !MmIsAddressValid((PVOID)functionalDevice) ||
        *(const short *)(functionalDevice + DEVICE_OBJECT_TYPE_FIELD) != IO_TYPE_DEVICE ||
        *(const UCHAR *const *)(functionalDevice + DEVICE_OBJECT_EXTENSION_FIELD) != fdoExtension)
        return FALSE;
    return physicalDevice == NULL ||
           (MmIsAddressValid((PVOID)physicalDevice) &&
            *(const short *)(physicalDevice + DEVICE_OBJECT_TYPE_FIELD) == IO_TYPE_DEVICE);
}

/* videoprt.sys's extension of the adapter a miniport's HwDeviceExtension
   belongs to -- a DualView display's leads to its adapter's
   (exntos_dualview.c) --, or NULL when it does not look like one of Windows
   2000's video port devices. */
UCHAR *ExnVideoPortAdapterDataOf(PVOID hwDeviceExtension)
{
    UCHAR *fdoExtension;
    if (!g_videoPortLayoutKnown || hwDeviceExtension == NULL) return NULL;
    fdoExtension = *(UCHAR **)((UCHAR *)hwDeviceExtension - W2K_FDO_EXTENSION_BYTES);
    return IsAdapterData(fdoExtension) ? fdoExtension : NULL;
}

VP_DMA_ADAPTER *__stdcall ExnVideoPortGetDmaAdapter(PVOID hwDeviceExtension, VP_DEVICE_DESCRIPTION *description)
{
    UCHAR *fdoExtension = ExnVideoPortAdapterDataOf(hwDeviceExtension);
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

/* One VideoPortStartDma, until the miniport has its scatter/gather list. */
typedef struct _EXN_DMA_TRANSFER {
    PVOID           HwDeviceExtension;
    VP_DMA_ADAPTER *VpDmaAdapter;
    EXECUTE_DMA     ExecuteDma;
    PVOID           Context;                    /* the miniport's */
    PVOID           ScatterGatherList;
} EXN_DMA_TRANSFER;

static BOOLEAN __stdcall ExecuteTransfer(PVOID context)
{
    EXN_DMA_TRANSFER *transfer = (EXN_DMA_TRANSFER *)context;
    transfer->ExecuteDma(transfer->HwDeviceExtension, transfer->VpDmaAdapter, transfer->ScatterGatherList,
                         transfer->Context);
    return TRUE;
}

/* The HAL has the map registers: at once, or later when others give theirs
   back. */
static void __stdcall TransferIsMapped(PVOID deviceObject, PVOID irp, PVOID scatterGatherList, PVOID context)
{
    EXN_DMA_TRANSFER *transfer = (EXN_DMA_TRANSFER *)context;
    (void)deviceObject;
    (void)irp;
    transfer->ScatterGatherList = scatterGatherList;
    g_synchronizeExecution(transfer->HwDeviceExtension, VP_MEDIUM_PRIORITY, ExecuteTransfer, transfer);
    ExFreePool(transfer);
}

ULONG __stdcall ExnVideoPortStartDma(PVOID hwDeviceExtension, VP_DMA_ADAPTER *vpDmaAdapter, PVOID mdl, ULONG offset,
                                     ULONG *length, EXECUTE_DMA executeDma, PVOID context, BOOLEAN writeToDevice)
{
    UCHAR *fdoExtension = ExnVideoPortAdapterDataOf(hwDeviceExtension);
    EXN_DMA_TRANSFER *transfer = NULL;
    ULONG start, offsetInPage;
    NTSTATUS status;
    KIRQL oldIrql;

    if (fdoExtension != NULL)
        transfer = (EXN_DMA_TRANSFER *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*transfer), VIDEO_PORT_POOL_TAG);
    if (transfer == NULL) {
        *length = 0;
        return ERROR_NOT_ENOUGH_MEMORY_VALUE;
    }
    start = *(const ULONG *)((const UCHAR *)mdl + MDL_START_ADDRESS) +
            *(const ULONG *)((const UCHAR *)mdl + MDL_BYTE_OFFSET) + offset;
    offsetInPage = start % PAGE_BYTES;
    if (vpDmaAdapter->NumberOfMapRegisters < (offsetInPage + *length + PAGE_BYTES - 1) / PAGE_BYTES)
        *length = vpDmaAdapter->NumberOfMapRegisters * PAGE_BYTES - offsetInPage;
    transfer->HwDeviceExtension = hwDeviceExtension;
    transfer->VpDmaAdapter = vpDmaAdapter;
    transfer->ExecuteDma = executeDma;
    transfer->Context = context;
    transfer->ScatterGatherList = NULL;

    oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    status = (*(GET_SCATTER_GATHER_LIST *)(DmaOperationsOf(vpDmaAdapter->DmaAdapterObject) +
                                           DMA_OPERATIONS_GET_SCATTER_GATHER))(
        vpDmaAdapter->DmaAdapterObject, *(PVOID *)(fdoExtension + W2K_FDO_FUNCTIONAL_DEVICE_OBJECT), mdl,
        (PVOID)(ULONG_PTR)start, *length, TransferIsMapped, transfer, writeToDevice);
    KfLowerIrql(oldIrql);
    if (NT_SUCCESS(status)) return NO_ERROR_VALUE;
    *length = 0;
    ExFreePool(transfer);
    return ERROR_NOT_ENOUGH_MEMORY_VALUE;
}

ULONG __stdcall ExnVideoPortCompleteDma(PVOID hwDeviceExtension, VP_DMA_ADAPTER *vpDmaAdapter, PVOID scatterGatherList,
                                        BOOLEAN writeToDevice)
{
    KIRQL oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    (void)hwDeviceExtension;
    (*(PUT_SCATTER_GATHER_LIST *)(DmaOperationsOf(vpDmaAdapter->DmaAdapterObject) + DMA_OPERATIONS_PUT_SCATTER_GATHER))(
        vpDmaAdapter->DmaAdapterObject, scatterGatherList, writeToDevice);
    KfLowerIrql(oldIrql);
    return NO_ERROR_VALUE;
}

void __stdcall ExnVideoPortGetVersion(PVOID hwDeviceExtension, VPOSVERSIONINFO *versionInformation)
{
    EXN_OSVERSIONINFOEXW version;
    (void)hwDeviceExtension;
    if (versionInformation->Size < sizeof(*versionInformation)) return;
    memset(&version, 0, sizeof(version));
    version.dwOSVersionInfoSize = sizeof(version);
    if (!NT_SUCCESS(ExnRtlGetVersion(&version))) return;
    versionInformation->MajorVersion = version.dwMajorVersion;
    versionInformation->MinorVersion = version.dwMinorVersion;
    versionInformation->BuildNumber = version.dwBuildNumber;
    versionInformation->ServicePackMajor = version.wServicePackMajor;
    versionInformation->ServicePackMinor = version.wServicePackMinor;
}

ULONG __stdcall ExnVideoPortGetAssociatedDeviceID(PVOID deviceObject)
{
    const UCHAR *child = *(const UCHAR *const *)((const UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION_FIELD);
    const UCHAR *adapterData;

    if (!g_videoPortLayoutKnown || child == NULL || !MmIsAddressValid((PVOID)child)) return NO_DEVICE_IDENTIFIER;
    adapterData = *(const UCHAR *const *)(child + W2K_CHILD_ADAPTER_DATA);
    if (adapterData == child || !IsAdapterData(adapterData) ||
        *(const PVOID *)(child + W2K_HW_DEVICE_EXTENSION) != *(const PVOID *)(adapterData + W2K_HW_DEVICE_EXTENSION) ||
        *(const PVOID *)(child + W2K_CHILD_DEVICE_OBJECT) != deviceObject) return NO_DEVICE_IDENTIFIER;
    return *(const ULONG *)(child + W2K_CHILD_IDENTIFIER);
}

ULONG __stdcall ExnVideoPortFlushRegistry(PVOID hwDeviceExtension)
{
    const WCHAR *registryPath;
    HANDLE key;

    if (ExnVideoPortAdapterDataOf(hwDeviceExtension) == NULL) return NO_ERROR_VALUE;
    registryPath = ExnVideoPortRegistryPathOf(hwDeviceExtension);
    if (registryPath != NULL && NT_SUCCESS(ExnOpenKey(&key, registryPath, KEY_READ_WRITE_ACCESS))) {
        ZwFlushKey(key);
        ZwClose(key);
    }
    return NO_ERROR_VALUE;                          /* Windows XP's answer, whatever happened */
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
    UCHAR *fdoExtension = ExnVideoPortAdapterDataOf(hwDeviceExtension);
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
void ExnLearnVideoPortLayout(const EXN_CODE_IMAGE *library, EXN_LIBRARY_EXPORT_LOOKUP exportOf)
{
    static const USHORT kReadExtensionPointer[] = { 0x8B, 0x80, 0xD8, 0xFD, 0xFF, 0xFF };       /* mov eax, [eax-228h]      */
    static const USHORT kTestLegacyFlag[]       = { 0xF6, 0x80, 0xD4, 0x01, 0x00, 0x00, 0x08 }; /* test byte [eax+1D4h], 8  */
    static const USHORT kPushBusNumber[]        = { 0xFF, 0xB0, 0xC0, 0x00, 0x00, 0x00 };       /* push [eax+0C0h]          */
    static const USHORT kReadExtensionIntoEsi[] = { 0x8B, 0xB0, 0xD8, 0xFD, 0xFF, 0xFF };       /* mov esi, [eax-228h]      */
    static const USHORT kPushRegistryPath[]     = { 0xFF, 0xB6, 0xFC, 0x00, 0x00, 0x00 };       /* push [esi+0FCh]          */
    static const USHORT kPushBusNumberAndType[] = { 0xFF, 0xB0, 0xC0, 0x00, 0x00, 0x00,         /* push [eax+0C0h]          */
                                                    0xFF, 0xB0, 0xBC, 0x00, 0x00, 0x00 };       /* push [eax+0BCh]          */
    const UCHAR *getBusData = (const UCHAR *)exportOf("VideoPortGetBusData");
    const UCHAR *setRegistry = (const UCHAR *)exportOf("VideoPortSetRegistryParameters");
    const UCHAR *getDeviceBase = (const UCHAR *)exportOf("VideoPortGetDeviceBase");

    g_synchronizeExecution = (SYNCHRONIZE_EXECUTION)exportOf("VideoPortSynchronizeExecution");
    g_videoPortLayoutKnown = g_synchronizeExecution != NULL &&
        ExnFindSequence(library, getBusData, 0x60, EXN_SEQUENCE(kReadExtensionPointer)) >= 0 &&
        ExnFindSequence(library, getBusData, 0x60, EXN_SEQUENCE(kTestLegacyFlag)) >= 0 &&
        ExnFindSequence(library, getBusData, 0x60, EXN_SEQUENCE(kPushBusNumber)) >= 0 &&
        ExnFindSequence(library, setRegistry, 0x60, EXN_SEQUENCE(kReadExtensionIntoEsi)) >= 0 &&
        ExnFindSequence(library, setRegistry, 0x60, EXN_SEQUENCE(kPushRegistryPath)) >= 0 &&
        ExnFindSequence(library, getDeviceBase, 0x80, EXN_SEQUENCE(kPushBusNumberAndType)) >= 0;
    ExnLearnDualViewLayout(library, exportOf);      /* what DualView needs beyond it (exntos_dualview.c) */
    ExnLearnDisplayMiniports((PVOID)exportOf("VideoPortInitialize"));           /* (exntos_brightness.c) */
}

BOOLEAN ExnVideoPortLayoutKnown(void)
{
    return g_videoPortLayoutKnown;
}
