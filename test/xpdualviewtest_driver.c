/*===========================================================================
  xpdualviewtest_driver.c -- XPDVP.SYS: a display miniport with DualView, for
                      the test of Windows XP's VideoPortCreateSecondaryDisplay
                      on Windows 2000 (modules/exntos/exntos_dualview.c) and
                      on Windows XP, whose answers are the reference.

  A display miniport as Windows XP's Driver Development Kit describes one,
  built for Windows XP (subsystem 5.01): it imports the routine, fills
  Windows XP's VIDEO_HW_INITIALIZATION_DATA and checks the length of the
  configuration information. Its display driver is XPDVD.DLL
  (test/xpdualviewtest_display.c) or Windows' own framebuf.dll. The adapter is
  QEMU's bochs-display (PCI 1234:1111), a linear frame buffer; HwFindAdapter
  adds one more display to it, or as many as the registry says.

  Where the pictures are: when the machine has a second bochs-display, the
  first view is shown on that one -- the adapter's second output. Any other
  view has a part of the adapter's own video memory, which no output shows;
  as with a real adapter of that kind, the first display has the whole memory
  until IOCTL_VIDEO_SWITCH_DUALVIEW says that a view is in use.

  What the miniport is asked, and what the video port's routines answer it,
  goes into its displays' registry keys (xpdualviewtest.h), where the test
  program (XPDVT.EXE, test/xpdualviewtest.c) reads it.
===========================================================================*/
#include "exntos.h"
#include "../test/xpdualviewtest.h"

/*---------------------------------------------------------------------------
  video.h and ntddvdeo.h, x86.
---------------------------------------------------------------------------*/
typedef struct _VIDEO_HW_INITIALIZATION_DATA {
    ULONG   HwInitDataSize;
    ULONG   AdapterInterfaceType;
    PVOID   HwFindAdapter;
    PVOID   HwInitialize;
    PVOID   HwInterrupt;
    PVOID   HwStartIO;
    ULONG   HwDeviceExtensionSize;
    ULONG   StartingDeviceNumber;
    PVOID   HwResetHw;
    PVOID   HwTimer;
    PVOID   HwStartDma;
    PVOID   HwSetPowerState;
    PVOID   HwGetPowerState;
    PVOID   HwGetVideoChildDescriptor;
    PVOID   HwQueryInterface;
    ULONG   HwChildDeviceExtensionSize;
    PVOID   HwLegacyResourceList;
    ULONG   HwLegacyResourceCount;
    PVOID   HwGetLegacyResources;
    BOOLEAN AllowEarlyEnumeration;
    ULONG   Reserved;
} VIDEO_HW_INITIALIZATION_DATA;
_Static_assert(sizeof(VIDEO_HW_INITIALIZATION_DATA) == 0x54, "Windows XP's structure");
#define INTERFACE_TYPE_PCI              5

typedef struct _VIDEO_PORT_CONFIG_INFO {
    ULONG    Length;
    ULONG    SystemIoBusNumber;
    ULONG    AdapterInterfaceType;
    ULONG    BusInterruptLevel;
    ULONG    BusInterruptVector;
    ULONG    InterruptMode;
    ULONG    NumEmulatorAccessEntries;
    PVOID    EmulatorAccessEntries;
    ULONG    EmulatorAccessEntriesContext;
    ULONG    Reserved;                              /* the next member is 8-byte aligned */
    LONGLONG VdmPhysicalVideoMemoryAddress;
    ULONG    VdmPhysicalVideoMemoryLength;
    ULONG    HardwareStateSize;
    UCHAR    DmaSettings[0x60 - 0x38];
    PVOID  (__stdcall *VideoPortGetProcAddress)(PVOID hwDeviceExtension, const char *functionName);
    WCHAR   *DriverRegistryPath;
    ULONGLONG SystemMemorySize;
} VIDEO_PORT_CONFIG_INFO;
_Static_assert(sizeof(VIDEO_PORT_CONFIG_INFO) == 0x70, "VIDEO_PORT_CONFIG_INFO");

typedef struct _VIDEO_ACCESS_RANGE {
    LONGLONG RangeStart;
    ULONG    RangeLength;
    UCHAR    RangeInIoSpace;
    UCHAR    RangeVisible;
    UCHAR    RangeShareable;
    UCHAR    RangePassive;
} VIDEO_ACCESS_RANGE;

typedef struct _STATUS_BLOCK { ULONG Status; ULONG_PTR Information; } STATUS_BLOCK;
typedef struct _VIDEO_REQUEST_PACKET {
    ULONG         IoControlCode;
    STATUS_BLOCK *StatusBlock;
    PVOID         InputBuffer;
    ULONG         InputBufferLength;
    PVOID         OutputBuffer;
    ULONG         OutputBufferLength;
} VIDEO_REQUEST_PACKET;

typedef struct _VIDEO_NUM_MODES { ULONG NumModes; ULONG ModeInformationLength; } VIDEO_NUM_MODES;
typedef struct _VIDEO_MODE_INFORMATION {
    ULONG Length, ModeIndex, VisScreenWidth, VisScreenHeight, ScreenStride, NumberOfPlanes, BitsPerPlane, Frequency;
    ULONG XMillimeter, YMillimeter, NumberRedBits, NumberGreenBits, NumberBlueBits, RedMask, GreenMask, BlueMask;
    ULONG AttributeFlags, VideoMemoryBitmapWidth, VideoMemoryBitmapHeight, DriverSpecificAttributeFlags;
} VIDEO_MODE_INFORMATION;
#define VIDEO_MODE_COLOR                0x0001
#define VIDEO_MODE_GRAPHICS             0x0002
#define VIDEO_MODE_NO_OFF_SCREEN        0x0008
typedef struct _VIDEO_MEMORY_INFORMATION {
    PVOID VideoRamBase;
    ULONG VideoRamLength;
    PVOID FrameBufferBase;
    ULONG FrameBufferLength;
} VIDEO_MEMORY_INFORMATION;

typedef struct _VIDEO_CHILD_ENUM_INFO {
    ULONG Size;
    ULONG ChildDescriptorSize;
    ULONG ChildIndex;
    ULONG ACPIHwId;
    PVOID ChildHwDeviceExtension;
} VIDEO_CHILD_ENUM_INFO;
#define VIDEO_CHILD_TYPE_MONITOR        1

typedef struct _VP_DEVICE_DESCRIPTION {
    BOOLEAN ScatterGather, Dma32BitAddresses, Dma64BitAddresses;
    ULONG   MaximumLength;
} VP_DEVICE_DESCRIPTION;

#define IOCTL_VIDEO_QUERY_AVAIL_MODES       0x00230400UL
#define IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES   0x00230404UL
#define IOCTL_VIDEO_QUERY_CURRENT_MODE      0x00230408UL
#define IOCTL_VIDEO_SET_CURRENT_MODE        0x0023040CUL
#define IOCTL_VIDEO_RESET_DEVICE            0x00230410UL
#define IOCTL_VIDEO_MAP_VIDEO_MEMORY        0x00230458UL
#define IOCTL_VIDEO_UNMAP_VIDEO_MEMORY      0x0023045CUL
#define IOCTL_VIDEO_GET_CHILD_STATE         0x00230480UL
#define IOCTL_VIDEO_SWITCH_DUALVIEW         0x0023048CUL

/* Win32 error codes. */
#define NO_ERROR_                       0UL
#define ERROR_INVALID_FUNCTION_         1UL
#define ERROR_NOT_ENOUGH_MEMORY_        8UL
#define ERROR_DEV_NOT_EXIST_            55UL
#define ERROR_INVALID_PARAMETER_        87UL
#define ERROR_INSUFFICIENT_BUFFER_      122UL
#define ERROR_NO_MORE_DEVICES_          1248UL
#define ERROR_CONTINUE_                 1246UL
#define VIDEO_ENUM_MORE_DEVICES         ERROR_CONTINUE_
#define VIDEO_ENUM_NO_MORE_DEVICES      ERROR_NO_MORE_DEVICES_
#define VIDEO_DUALVIEW_REMOVABLE        1UL

typedef ULONG (__stdcall *REGISTRY_CALLBACK)(PVOID hwDeviceExtension, PVOID context, WCHAR *valueName, PVOID valueData,
                                             ULONG valueLength);
__declspec(dllimport) ULONG   __stdcall VideoPortInitialize(PVOID argument1, PVOID argument2,
                                                            VIDEO_HW_INITIALIZATION_DATA *data, PVOID hwContext);
__declspec(dllimport) ULONG   __stdcall VideoPortCreateSecondaryDisplay(PVOID hwDeviceExtension,
                                                                        PVOID *secondaryDeviceExtension, ULONG flag);
__declspec(dllimport) ULONG   __stdcall VideoPortGetAccessRanges(PVOID hwDeviceExtension, ULONG numRequestedResources,
                                                                 PVOID requestedResources, ULONG numAccessRanges,
                                                                 VIDEO_ACCESS_RANGE *accessRanges, PVOID vendorId,
                                                                 PVOID deviceId, ULONG *slot);
__declspec(dllimport) PVOID   __stdcall VideoPortGetDeviceBase(PVOID hwDeviceExtension, LONGLONG ioAddress,
                                                               ULONG numberOfUchars, UCHAR inIoSpace);
__declspec(dllimport) ULONG   __stdcall VideoPortMapMemory(PVOID hwDeviceExtension, LONGLONG physicalAddress,
                                                           ULONG *length, ULONG *inIoSpace, PVOID *virtualAddress);
__declspec(dllimport) ULONG   __stdcall VideoPortUnmapMemory(PVOID hwDeviceExtension, PVOID virtualAddress,
                                                             HANDLE processHandle);
__declspec(dllimport) ULONG   __stdcall VideoPortGetRegistryParameters(PVOID hwDeviceExtension, const WCHAR *valueName,
                                                                       UCHAR isParameterFileName,
                                                                       REGISTRY_CALLBACK callback, PVOID context);
__declspec(dllimport) ULONG   __stdcall VideoPortSetRegistryParameters(PVOID hwDeviceExtension, const WCHAR *valueName,
                                                                       PVOID valueData, ULONG valueLength);
__declspec(dllimport) ULONG   __stdcall VideoPortFlushRegistry(PVOID hwDeviceExtension);
__declspec(dllimport) BOOLEAN __stdcall VideoPortCheckForDeviceExistence(PVOID hwDeviceExtension, USHORT vendorId,
                                                                         USHORT deviceId, UCHAR revisionId,
                                                                         USHORT subVendorId, USHORT subSystemId,
                                                                         ULONG flags);
__declspec(dllimport) PVOID   __stdcall VideoPortGetDmaAdapter(PVOID hwDeviceExtension,
                                                               VP_DEVICE_DESCRIPTION *description);
__declspec(dllimport) void    __stdcall VideoPortPutDmaAdapter(PVOID hwDeviceExtension, PVOID vpDmaAdapter);
__declspec(dllimport) PVOID   __stdcall VideoPortAllocateCommonBuffer(PVOID hwDeviceExtension, PVOID vpDmaAdapter,
                                                                      ULONG length, LONGLONG *logicalAddress,
                                                                      BOOLEAN cacheEnabled, PVOID reserved);
__declspec(dllimport) void    __stdcall VideoPortReleaseCommonBuffer(PVOID hwDeviceExtension, PVOID vpDmaAdapter,
                                                                     ULONG length, LONGLONG logicalAddress,
                                                                     PVOID virtualAddress, BOOLEAN cacheEnabled);
typedef struct _VP_SCATTER_GATHER_ELEMENT { LONGLONG Address; ULONG Length; ULONG Reserved; } VP_SCATTER_GATHER_ELEMENT;
typedef struct _VP_SCATTER_GATHER_LIST {
    ULONG                     NumberOfElements;
    ULONG                     Reserved;
    VP_SCATTER_GATHER_ELEMENT Elements[1];
} VP_SCATTER_GATHER_LIST;
typedef void (__stdcall *EXECUTE_DMA)(PVOID hwDeviceExtension, PVOID vpDmaAdapter, VP_SCATTER_GATHER_LIST *list,
                                      PVOID context);
__declspec(dllimport) PVOID   __stdcall VideoPortAllocatePool(PVOID hwDeviceExtension, int poolType, ULONG bytes, ULONG tag);
__declspec(dllimport) void    __stdcall VideoPortFreePool(PVOID hwDeviceExtension, PVOID pool);
__declspec(dllimport) PVOID   __stdcall VideoPortLockBuffer(PVOID hwDeviceExtension, PVOID baseAddress, ULONG length,
                                                            int operation);
__declspec(dllimport) void    __stdcall VideoPortUnlockBuffer(PVOID hwDeviceExtension, PVOID mdl);
__declspec(dllimport) ULONG   __stdcall VideoPortStartDma(PVOID hwDeviceExtension, PVOID vpDmaAdapter, PVOID mdl,
                                                          ULONG offset, ULONG *length, EXECUTE_DMA executeDma,
                                                          PVOID context, BOOLEAN writeToDevice);
__declspec(dllimport) ULONG   __stdcall VideoPortCompleteDma(PVOID hwDeviceExtension, PVOID vpDmaAdapter,
                                                             VP_SCATTER_GATHER_LIST *list, BOOLEAN writeToDevice);
#define IO_READ_ACCESS                  0
typedef struct _VPOSVERSIONINFO {
    ULONG  Size, MajorVersion, MinorVersion, BuildNumber;
    USHORT ServicePackMajor, ServicePackMinor;
} VPOSVERSIONINFO;
__declspec(dllimport) void    __stdcall VideoPortGetVersion(PVOID hwDeviceExtension, VPOSVERSIONINFO *versionInformation);
__declspec(dllimport) ULONG   __stdcall VideoPortGetAssociatedDeviceID(PVOID deviceObject);
#define NO_DEVICE_IDENTIFIER            0xFFFFFFFFUL
/* DRIVER_OBJECT.DeviceObject, DEVICE_OBJECT.NextDevice. */
#define DRIVER_OBJECT_FIRST_DEVICE      0x04
#define DEVICE_OBJECT_NEXT_DEVICE       0x0C

__declspec(dllimport) ULONG   __stdcall HalGetBusDataByOffset(int busDataType, ULONG busNumber, ULONG slotNumber,
                                                              PVOID buffer, ULONG offset, ULONG length);
#define PCI_CONFIGURATION_BUS_DATA      4

/*---------------------------------------------------------------------------
  The adapter.
---------------------------------------------------------------------------*/
/* The Bochs graphics adapter's 16-bit registers, in the second memory range. */
#define REGISTERS_OFFSET                0x500
#define REGISTER_X_RESOLUTION           1
#define REGISTER_Y_RESOLUTION           2
#define REGISTER_BITS_PER_PIXEL         3
#define REGISTER_ENABLE                 4
#define ENABLE_LINEAR_FRAME_BUFFER      0x41
#define REGISTER_RANGE_BYTES            0x1000

typedef struct _TEST_MODE { USHORT Width, Height, BitsPerPixel; } TEST_MODE;
static const TEST_MODE kCommonModes[] = { TEST_COMMON_MODES };
static const TEST_MODE kAdapterModes[] = { TEST_ADAPTER_MODES };
static const TEST_MODE kViewModes[] = { TEST_VIEW_MODES };
#define COUNT_OF(array)                 (sizeof(array) / sizeof((array)[0]))

typedef struct _TEST_ADAPTER TEST_ADAPTER;
/* Every display's HwDeviceExtension; the adapter's own is the first member of
   TEST_ADAPTER. */
typedef struct _TEST_DISPLAY {
    TEST_ADAPTER       *Adapter;
    volatile USHORT    *Registers;                  /* NULL: no output shows this display */
    LONGLONG            MemoryStart;                /* the video memory this display draws in */
    ULONG               MemoryLength;
    BOOLEAN             HasFormerMode;              /* set before the last IOCTL_VIDEO_SWITCH_DUALVIEW */
    TEST_DISPLAY_REPORT Report;
} TEST_DISPLAY;
struct _TEST_ADAPTER {
    TEST_DISPLAY        Display;
    TEST_DISPLAY       *Views[TEST_DISPLAYS_MAXIMUM - 1];
    LONGLONG            VideoMemory;
    ULONG               VideoMemoryLength;
    ULONG               ViewsWanted;
    BOOLEAN             CreatesLate;
    TEST_ADAPTER_REPORT Report;
};

static ULONG g_initializationStatus;
static UCHAR *g_driverObject;

/* What HwStartIO is asked while the test runs: a request the miniport has
   seen, and the reports that follow from it. */
static void WriteAdapterReport(TEST_ADAPTER *adapter)
{
    VideoPortSetRegistryParameters(adapter, TEST_REPORT_ADAPTER, &adapter->Report, sizeof(adapter->Report));
}
static void WriteDisplayReport(TEST_DISPLAY *display)
{
    VideoPortSetRegistryParameters(display, TEST_REPORT_DISPLAY, &display->Report, sizeof(display->Report));
}
static void LogRequest(TEST_DISPLAY *display, ULONG ioControlCode, ULONG argument)
{
    TEST_ADAPTER_REPORT *report = &display->Adapter->Report;
    TEST_LOG_ENTRY *entry = &report->Log[report->LogCount++ % TEST_LOG_ENTRIES];
    entry->IoControlCode = ioControlCode;
    entry->Display = (USHORT)display->Report.Display;
    entry->Argument = (USHORT)argument;
}

static ULONG __stdcall KeepDword(PVOID hwDeviceExtension, PVOID context, WCHAR *valueName, PVOID valueData,
                                 ULONG valueLength)
{
    (void)hwDeviceExtension;
    (void)valueName;
    if (valueLength != sizeof(ULONG)) return ERROR_INVALID_PARAMETER_;
    *(ULONG *)context = *(ULONG *)valueData;
    return NO_ERROR_;
}
static ULONG SwitchValue(PVOID hwDeviceExtension, const WCHAR *valueName, ULONG otherwise)
{
    ULONG value = otherwise;
    if (VideoPortGetRegistryParameters(hwDeviceExtension, valueName, FALSE, KeepDword, &value) != NO_ERROR_) return otherwise;
    return value;
}

/* The second bochs-display: its frame buffer and registers, from its PCI
   configuration space. The test program keeps any other driver off it. */
static BOOLEAN FindSecondOutput(LONGLONG firstVideoMemory, ULONG *frameBuffer, ULONG *registers)
{
    ULONG device, header[7];                        /* up to the third base address                 */
    for (device = 0; device < 32; device++) {
        memset(header, 0xFF, sizeof(header));
        if (HalGetBusDataByOffset(PCI_CONFIGURATION_BUS_DATA, 0, device, header, 0, sizeof(header)) != sizeof(header))
            continue;
        if (header[0] != (TEST_VENDOR_ID | (ULONG)TEST_DEVICE_ID << 16)) continue;
        *frameBuffer = header[4] & ~0xFUL;          /* base address 0                               */
        *registers = header[6] & ~0xFUL;            /* base address 2                               */
        if (*frameBuffer != 0 && *registers != 0 && *frameBuffer != (ULONG)firstVideoMemory) return TRUE;
    }
    return FALSE;
}

__declspec(dllimport) LONGLONG __stdcall MmGetPhysicalAddress(PVOID baseAddress);

/* A transfer from a buffer that begins and ends inside a page, from an offset
   in it on: the list must name exactly these bytes. (On a PC the address on
   the bus is the physical one, and with scatter/gather nothing is copied.) */
#define TRANSFER_POOL_BYTES             0x4000
#define TRANSFER_BUFFER_OFFSET          0x123
#define TRANSFER_BUFFER_BYTES           0x3000
#define TRANSFER_START                  0x456
#define TEST_POOL_TAG                   0x54564458UL    /* "XDVT" */
typedef struct _TEST_TRANSFER {
    PVOID        HwDeviceExtension;
    PVOID        DmaAdapter;
    const UCHAR *Buffer;                            /* its first byte                              */
    ULONG        Calls;
    ULONG        BytesListed;
    BOOLEAN      IsRight;
    VP_SCATTER_GATHER_LIST *List;
} TEST_TRANSFER;

static void __stdcall TransferListed(PVOID hwDeviceExtension, PVOID vpDmaAdapter, VP_SCATTER_GATHER_LIST *list, PVOID context)
{
    TEST_TRANSFER *transfer = (TEST_TRANSFER *)context;
    ULONG element, position;

    transfer->Calls++;
    transfer->List = list;
    transfer->IsRight = hwDeviceExtension == transfer->HwDeviceExtension && vpDmaAdapter == transfer->DmaAdapter;
    for (element = 0; element < list->NumberOfElements; element++)
        for (position = 0; position < list->Elements[element].Length; position++, transfer->BytesListed++)
            if (MmGetPhysicalAddress((PVOID)(transfer->Buffer + transfer->BytesListed)) !=
                list->Elements[element].Address + position) transfer->IsRight = FALSE;
}

static void TryTransfer(TEST_ADAPTER *adapter, PVOID dmaAdapter)
{
    TEST_ADAPTER_REPORT *report = &adapter->Report;
    UCHAR *pool = (UCHAR *)VideoPortAllocatePool(adapter, NONPAGED_POOL, TRANSFER_POOL_BYTES, TEST_POOL_TAG);
    ULONG length = TRANSFER_BUFFER_BYTES - TRANSFER_START;
    TEST_TRANSFER transfer;
    PVOID mdl;

    if (pool == NULL) return;
    memset(&transfer, 0, sizeof(transfer));
    transfer.HwDeviceExtension = adapter;
    transfer.DmaAdapter = dmaAdapter;
    transfer.Buffer = pool + TRANSFER_BUFFER_OFFSET + TRANSFER_START;
    mdl = VideoPortLockBuffer(adapter, pool + TRANSFER_BUFFER_OFFSET, TRANSFER_BUFFER_BYTES, IO_READ_ACCESS);
    if (mdl != NULL) {
        report->TransferStatus = VideoPortStartDma(adapter, dmaAdapter, mdl, TRANSFER_START, &length, TransferListed,
                                                   &transfer, TRUE);
        report->TransferWorks = report->TransferStatus == NO_ERROR_ && transfer.Calls == 1 && transfer.IsRight &&
                                length == TRANSFER_BUFFER_BYTES - TRANSFER_START && transfer.BytesListed == length;
        if (transfer.List != NULL) VideoPortCompleteDma(adapter, dmaAdapter, transfer.List, TRUE);
        VideoPortUnlockBuffer(adapter, mdl);
    }
    VideoPortFreePool(adapter, pool);
}

/* The devices of this miniport, by the identifiers it gave its monitors. */
static void IdentifyDevices(TEST_ADAPTER_REPORT *report)
{
    PVOID device = *(PVOID *)(g_driverObject + DRIVER_OBJECT_FIRST_DEVICE);
    report->MonitorsIdentified = report->DevicesNotIdentified = 0;
    for (; device != NULL; device = *(PVOID *)((UCHAR *)device + DEVICE_OBJECT_NEXT_DEVICE)) {
        ULONG identifier = VideoPortGetAssociatedDeviceID(device), monitor = identifier - TEST_MONITOR_IDENTIFIER(0);
        if (identifier == NO_DEVICE_IDENTIFIER) report->DevicesNotIdentified++;
        else report->MonitorsIdentified |= monitor < 31 ? 1UL << monitor : 1UL << 31;
    }
}

/* What Windows XP's routines give the adapter's miniport, for the report. */
static void TryRoutines(TEST_ADAPTER *adapter, const VIDEO_PORT_CONFIG_INFO *configInfo)
{
    static const char *const kNames[] = { TEST_ROUTINE_NAMES };
    TEST_ADAPTER_REPORT *report = &adapter->Report;
    VP_DEVICE_DESCRIPTION description = { TRUE, TRUE, FALSE, 0x10000 };
    VPOSVERSIONINFO version = { sizeof(version), 0, 0, 0, 0, 0 };
    LONGLONG logicalAddress = 0;
    PVOID dmaAdapter, buffer;
    ULONG index, value;

    for (index = 0; index < COUNT_OF(kNames); index++)
        if (configInfo->VideoPortGetProcAddress(adapter, kNames[index]) != NULL) report->RoutinesFound |= 1UL << index;
    report->DeviceExists = VideoPortCheckForDeviceExistence(adapter, TEST_VENDOR_ID, TEST_DEVICE_ID, 0, 0, 0, 0) &&
                           !VideoPortCheckForDeviceExistence(adapter, TEST_VENDOR_ID, 0x7E57, 0, 0, 0, 0);
    dmaAdapter = VideoPortGetDmaAdapter(adapter, &description);
    if (dmaAdapter != NULL) {
        buffer = VideoPortAllocateCommonBuffer(adapter, dmaAdapter, 0x2000, &logicalAddress, FALSE, NULL);
        if (buffer != NULL) {
            memset(buffer, 0x5A, 0x2000);
            report->DmaAdapterWorks = logicalAddress != 0;
            VideoPortReleaseCommonBuffer(adapter, dmaAdapter, 0x2000, logicalAddress, buffer, FALSE);
        }
        TryTransfer(adapter, dmaAdapter);
        VideoPortPutDmaAdapter(adapter, dmaAdapter);
    }
    VideoPortGetVersion(adapter, &version);
    report->Version[0] = version.MajorVersion;
    report->Version[1] = version.MinorVersion;
    report->Version[2] = version.BuildNumber;
    report->Version[3] = version.ServicePackMajor;
    value = 0x12345678;
    if (VideoPortSetRegistryParameters(adapter, L"TestSubkey\\Value", &value, sizeof(value)) == NO_ERROR_)
        report->SubkeyValueWorks = SwitchValue(adapter, L"TestSubkey\\Value", 0) == value;
}

/* The views, each with its HwDeviceExtension filled. */
static void CreateViews(TEST_ADAPTER *adapter)
{
    TEST_ADAPTER_REPORT *report = &adapter->Report;
    ULONG flags = SwitchValue(adapter, TEST_VALUE_REMOVABLE, 0) != 0 ? VIDEO_DUALVIEW_REMOVABLE : 0;
    ULONG index, frameBuffer = 0, registers = 0, slice, value;

    slice = adapter->VideoMemoryLength / (adapter->ViewsWanted + 1);
    for (index = 0; index < adapter->ViewsWanted; index++) {
        TEST_DISPLAY *view = NULL;
        report->CreateStatus[index] = VideoPortCreateSecondaryDisplay(adapter, (PVOID *)&view, flags);
        if (report->CreateStatus[index] != NO_ERROR_ || view == NULL) break;
        adapter->Views[report->Views++] = view;
        view->Adapter = adapter;
        view->Report.Display = report->Views;
        view->MemoryStart = adapter->VideoMemory + slice * (index + 1);
        view->MemoryLength = slice;
        if (index == 0 && FindSecondOutput(adapter->VideoMemory, &frameBuffer, &registers)) {
            PVOID mapped = VideoPortGetDeviceBase(adapter, registers, REGISTER_RANGE_BYTES, FALSE);
            if (mapped != NULL) {
                report->HasSecondOutput = TRUE;
                view->Registers = (volatile USHORT *)((UCHAR *)mapped + REGISTERS_OFFSET);
                view->MemoryStart = frameBuffer;
                view->MemoryLength = adapter->VideoMemoryLength;
            }
        }
        /* A value of its own: not the adapter's. */
        value = 0x56495700 + view->Report.Display;
        VideoPortSetRegistryParameters(view, L"TestOfView", &value, sizeof(value));
        VideoPortFlushRegistry(view);
        if (index == 0)
            report->ViewValueIsOwn = SwitchValue(view, L"TestOfView", 0) == value &&
                                     SwitchValue(adapter, L"TestOfView", 0) == 0;
        WriteDisplayReport(view);
    }
}

/*---------------------------------------------------------------------------
  The miniport's routines.
---------------------------------------------------------------------------*/
static ULONG __stdcall FindAdapter(PVOID hwDeviceExtension, PVOID hwContext, WCHAR *argumentString,
                                   VIDEO_PORT_CONFIG_INFO *configInfo, UCHAR *again)
{
    TEST_ADAPTER *adapter = (TEST_ADAPTER *)hwDeviceExtension;
    VIDEO_ACCESS_RANGE ranges[3];
    PVOID registers;
    ULONG status;

    (void)hwContext;
    (void)argumentString;
    *again = 0;
    if (configInfo->Length < sizeof(VIDEO_PORT_CONFIG_INFO)) return ERROR_INVALID_PARAMETER_;
    memset(ranges, 0, sizeof(ranges));
    status = VideoPortGetAccessRanges(adapter, 0, NULL, COUNT_OF(ranges), ranges, NULL, NULL, NULL);
    if (status != NO_ERROR_) return status;
    if (ranges[0].RangeLength == 0 || ranges[1].RangeLength < REGISTER_RANGE_BYTES || ranges[0].RangeInIoSpace ||
        ranges[1].RangeInIoSpace) return ERROR_DEV_NOT_EXIST_;
    registers = VideoPortGetDeviceBase(adapter, ranges[1].RangeStart, REGISTER_RANGE_BYTES, FALSE);
    if (registers == NULL) return ERROR_DEV_NOT_EXIST_;

    adapter->VideoMemory = ranges[0].RangeStart;
    adapter->VideoMemoryLength = ranges[0].RangeLength;
    adapter->Display.Adapter = adapter;
    adapter->Display.Registers = (volatile USHORT *)((UCHAR *)registers + REGISTERS_OFFSET);
    adapter->Display.MemoryStart = adapter->VideoMemory;
    adapter->Display.MemoryLength = adapter->VideoMemoryLength;
    adapter->Report.InitializationStatus = g_initializationStatus;
    adapter->Report.ConfigurationLength = configInfo->Length;
    adapter->Report.FindAdapterCalls++;
    adapter->ViewsWanted = SwitchValue(adapter, TEST_VALUE_VIEWS, 1);
    if (adapter->ViewsWanted > TEST_DISPLAYS_MAXIMUM - 1) adapter->ViewsWanted = TEST_DISPLAYS_MAXIMUM - 1;
    adapter->CreatesLate = SwitchValue(adapter, TEST_VALUE_LATE, 0) != 0;

    configInfo->NumEmulatorAccessEntries = 0;
    configInfo->EmulatorAccessEntries = NULL;
    configInfo->EmulatorAccessEntriesContext = 0;
    configInfo->VdmPhysicalVideoMemoryAddress = 0;
    configInfo->VdmPhysicalVideoMemoryLength = 0;
    configInfo->HardwareStateSize = 0;
    VideoPortSetRegistryParameters(adapter, L"HardwareInformation.MemorySize", &adapter->VideoMemoryLength, sizeof(ULONG));
    VideoPortSetRegistryParameters(adapter, L"HardwareInformation.ChipType", L"XpDualView", sizeof(L"XpDualView"));

    TryRoutines(adapter, configInfo);
    if (!adapter->CreatesLate) CreateViews(adapter);
    WriteDisplayReport(&adapter->Display);
    WriteAdapterReport(adapter);
    return SwitchValue(adapter, TEST_VALUE_FAIL, 0) != 0 ? ERROR_DEV_NOT_EXIST_ : NO_ERROR_;
}

static BOOLEAN __stdcall Initialize(PVOID hwDeviceExtension)
{
    TEST_ADAPTER *adapter = (TEST_ADAPTER *)hwDeviceExtension;
    adapter->Report.InitializeCalls++;
    if (adapter->CreatesLate && adapter->Report.Views == 0) CreateViews(adapter);
    WriteAdapterReport(adapter);
    return TRUE;
}

/* The modes of a display: the common ones, then its own kind's. */
static ULONG ModeCount(const TEST_DISPLAY *display)
{
    return COUNT_OF(kCommonModes) + (display->Report.Display == 0 ? COUNT_OF(kAdapterModes) : COUNT_OF(kViewModes));
}
static const TEST_MODE *ModeOf(const TEST_DISPLAY *display, ULONG index)
{
    if (index < COUNT_OF(kCommonModes)) return &kCommonModes[index];
    index -= COUNT_OF(kCommonModes);
    return display->Report.Display == 0 ? &kAdapterModes[index] : &kViewModes[index];
}

static void DescribeMode(const TEST_DISPLAY *display, ULONG index, VIDEO_MODE_INFORMATION *information)
{
    const TEST_MODE *mode = ModeOf(display, index);
    memset(information, 0, sizeof(*information));
    information->Length = sizeof(*information);
    information->ModeIndex = index;
    information->VisScreenWidth = mode->Width;
    information->VisScreenHeight = mode->Height;
    information->ScreenStride = mode->Width * (mode->BitsPerPixel / 8);
    information->NumberOfPlanes = 1;
    information->BitsPerPlane = mode->BitsPerPixel;
    information->Frequency = 60;
    information->XMillimeter = 320;
    information->YMillimeter = 240;
    if (mode->BitsPerPixel == 32) {
        information->NumberRedBits = information->NumberGreenBits = information->NumberBlueBits = 8;
        information->RedMask = 0x00FF0000;
        information->GreenMask = 0x0000FF00;
        information->BlueMask = 0x000000FF;
    } else {
        information->NumberRedBits = information->NumberBlueBits = 5;
        information->NumberGreenBits = 6;
        information->RedMask = 0xF800;
        information->GreenMask = 0x07E0;
        information->BlueMask = 0x001F;
    }
    information->AttributeFlags = VIDEO_MODE_COLOR | VIDEO_MODE_GRAPHICS | VIDEO_MODE_NO_OFF_SCREEN;
    information->VideoMemoryBitmapWidth = mode->Width;
    information->VideoMemoryBitmapHeight = mode->Height;
}

static void ShowMode(TEST_DISPLAY *display, const TEST_MODE *mode)
{
    if (display->Registers == NULL) return;
    display->Registers[REGISTER_ENABLE] = 0;
    if (mode == NULL) return;
    display->Registers[REGISTER_X_RESOLUTION] = mode->Width;
    display->Registers[REGISTER_Y_RESOLUTION] = mode->Height;
    display->Registers[REGISTER_BITS_PER_PIXEL] = mode->BitsPerPixel;
    display->Registers[REGISTER_ENABLE] = ENABLE_LINEAR_FRAME_BUFFER;
}

/* The adapter's own display has all the memory but what the views in use
   have taken from it. */
static ULONG MemoryLengthOf(const TEST_DISPLAY *display)
{
    const TEST_ADAPTER *adapter = display->Adapter;
    ULONG index;
    if (display->Report.Display != 0) return display->MemoryLength;
    for (index = 0; index < adapter->Report.Views; index++)
        if (adapter->Views[index]->Report.LastAttached && adapter->Views[index]->Registers == NULL)
            return adapter->VideoMemoryLength / (adapter->ViewsWanted + 1);
    return adapter->VideoMemoryLength;
}

static ULONG MapVideoMemory(TEST_DISPLAY *display, const VIDEO_REQUEST_PACKET *request)
{
    VIDEO_MEMORY_INFORMATION *memory = (VIDEO_MEMORY_INFORMATION *)request->OutputBuffer;
    ULONG length = MemoryLengthOf(display), inIoSpace = 0, status;
    PVOID address;

    if (request->InputBufferLength < sizeof(PVOID) || request->OutputBufferLength < sizeof(*memory))
        return ERROR_INSUFFICIENT_BUFFER_;
    address = *(PVOID *)request->InputBuffer;       /* VIDEO_MEMORY.RequestedVirtualAddress */
    status = VideoPortMapMemory(display, display->MemoryStart, &length, &inIoSpace, &address);
    if (status != NO_ERROR_) return status;
    memory->VideoRamBase = memory->FrameBufferBase = address;
    memory->VideoRamLength = memory->FrameBufferLength = length;
    request->StatusBlock->Information = sizeof(*memory);
    display->Report.MapCalls++;
    display->Report.FrameBufferPhysical = (ULONG)display->MemoryStart;
    display->Report.FrameBufferLength = length;
    return NO_ERROR_;
}

/* The adapter's displays: its own (0), then the views. */
static TEST_DISPLAY *DisplayOf(TEST_ADAPTER *adapter, ULONG number)
{
    return number == 0 ? &adapter->Display : adapter->Views[number - 1];
}

/* What must not happen (TEST_ADAPTER_REPORT). */
static void CheckSetMode(const TEST_DISPLAY *display)
{
    TEST_ADAPTER *adapter = display->Adapter;
    BOOLEAN isTooEarly = FALSE;
    ULONG number;
    for (number = 0; number <= adapter->Report.Views; number++)
        if (DisplayOf(adapter, number)->HasFormerMode) isTooEarly = TRUE;
    if (isTooEarly) adapter->Report.ModesSetTooEarly++;
    if (!display->Report.LastAttached) adapter->Report.ModesSetForDetached++;
}

static BOOLEAN __stdcall StartIo(PVOID hwDeviceExtension, VIDEO_REQUEST_PACKET *request)
{
    TEST_DISPLAY *display = (TEST_DISPLAY *)hwDeviceExtension;
    TEST_DISPLAY_REPORT *report = &display->Report;
    ULONG status = NO_ERROR_, index, argument = 0;
    BOOLEAN isReported = TRUE, isLogged = TRUE;

    switch (request->IoControlCode) {
    case IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES:
        if (request->OutputBufferLength < sizeof(VIDEO_NUM_MODES)) { status = ERROR_INSUFFICIENT_BUFFER_; break; }
        ((VIDEO_NUM_MODES *)request->OutputBuffer)->NumModes = ModeCount(display);
        ((VIDEO_NUM_MODES *)request->OutputBuffer)->ModeInformationLength = sizeof(VIDEO_MODE_INFORMATION);
        request->StatusBlock->Information = sizeof(VIDEO_NUM_MODES);
        break;
    case IOCTL_VIDEO_QUERY_AVAIL_MODES:
        if (request->OutputBufferLength < ModeCount(display) * sizeof(VIDEO_MODE_INFORMATION)) {
            status = ERROR_INSUFFICIENT_BUFFER_;
            break;
        }
        for (index = 0; index < ModeCount(display); index++)
            DescribeMode(display, index, (VIDEO_MODE_INFORMATION *)request->OutputBuffer + index);
        request->StatusBlock->Information = ModeCount(display) * sizeof(VIDEO_MODE_INFORMATION);
        break;
    case IOCTL_VIDEO_QUERY_CURRENT_MODE:
        if (request->OutputBufferLength < sizeof(VIDEO_MODE_INFORMATION)) { status = ERROR_INSUFFICIENT_BUFFER_; break; }
        DescribeMode(display, report->LastMode, (VIDEO_MODE_INFORMATION *)request->OutputBuffer);
        request->StatusBlock->Information = sizeof(VIDEO_MODE_INFORMATION);
        isReported = FALSE;
        break;
    case IOCTL_VIDEO_SET_CURRENT_MODE:
        index = request->InputBufferLength < sizeof(ULONG) ? ~0UL : *(ULONG *)request->InputBuffer & 0x3FFFFFFF;
        if (index >= ModeCount(display)) { status = ERROR_INVALID_PARAMETER_; break; }
        if (SwitchValue(display->Adapter, report->Display == 0 ? TEST_VALUE_REFUSE_ADAPTER : TEST_VALUE_REFUSE_VIEWS, 0) >>
            index & 1) {
            report->RefusedModes++;
            status = ERROR_INVALID_FUNCTION_;
            break;
        }
        CheckSetMode(display);
        report->SetModeCalls++;
        report->LastMode = argument = index;
        report->Width = ModeOf(display, index)->Width;
        report->Height = ModeOf(display, index)->Height;
        report->BitsPerPixel = ModeOf(display, index)->BitsPerPixel;
        ShowMode(display, ModeOf(display, index));
        IdentifyDevices(&display->Adapter->Report);
        break;
    case IOCTL_VIDEO_RESET_DEVICE:
        report->ResetCalls++;
        if (report->Width == 0) display->Adapter->Report.ResetsWhileOff++;
        display->HasFormerMode = FALSE;
        report->Width = report->Height = 0;
        ShowMode(display, NULL);
        break;
    case IOCTL_VIDEO_MAP_VIDEO_MEMORY:
        status = MapVideoMemory(display, request);
        break;
    case IOCTL_VIDEO_UNMAP_VIDEO_MEMORY:
        if (request->InputBufferLength < sizeof(PVOID)) { status = ERROR_INSUFFICIENT_BUFFER_; break; }
        report->UnmapCalls++;
        status = VideoPortUnmapMemory(display, *(PVOID *)request->InputBuffer, NULL);
        break;
    case IOCTL_VIDEO_GET_CHILD_STATE:
        /* Monitor n is display n's. */
        if (request->InputBufferLength < sizeof(ULONG) || request->OutputBufferLength < sizeof(ULONG)) {
            status = ERROR_INSUFFICIENT_BUFFER_;
            break;
        }
        report->ChildStateCalls++;
        isLogged = FALSE;                           /* Windows 2000 makes many */
        argument = *(ULONG *)request->InputBuffer;
        *(ULONG *)request->OutputBuffer = argument == TEST_MONITOR_IDENTIFIER(report->Display);
        request->StatusBlock->Information = sizeof(ULONG);
        break;
    case IOCTL_VIDEO_SWITCH_DUALVIEW:
        if (request->InputBufferLength < sizeof(ULONG)) { status = ERROR_INSUFFICIENT_BUFFER_; break; }
        report->SwitchCalls++;
        report->LastAttached = argument = *(ULONG *)request->InputBuffer;
        display->HasFormerMode = report->Width != 0;
        break;
    case IOCTL_TEST_DRAWN_WHILE_OFF:
        display->Adapter->Report.DrawnWhileOff++;
        break;
    case IOCTL_TEST_DRAWING_CALLS:
        if (request->InputBufferLength < sizeof(ULONG)) { status = ERROR_INSUFFICIENT_BUFFER_; break; }
        display->Adapter->Report.DrawingCalls += *(ULONG *)request->InputBuffer;
        isLogged = FALSE;                           /* it follows no order */
        break;
    default:
        report->OtherRequests++;
        report->LastOtherRequest = request->IoControlCode;
        status = ERROR_INVALID_FUNCTION_;
        break;
    }
    request->StatusBlock->Status = status;
    if (isLogged) LogRequest(display, request->IoControlCode, argument);
    if (isReported) {
        WriteDisplayReport(display);
        WriteAdapterReport(display->Adapter);
    }
    return TRUE;
}

static ULONG __stdcall PowerState(PVOID hwDeviceExtension, ULONG hwId, PVOID powerManagement)
{
    (void)hwDeviceExtension;
    (void)hwId;
    (void)powerManagement;
    return NO_ERROR_;
}

/* One monitor for each display, without a descriptor of its own. */
static ULONG __stdcall GetVideoChildDescriptor(PVOID hwDeviceExtension, VIDEO_CHILD_ENUM_INFO *childEnumInfo,
                                               ULONG *childType, UCHAR *childDescriptor, ULONG *childId, ULONG *unused)
{
    TEST_ADAPTER *adapter = (TEST_ADAPTER *)hwDeviceExtension;
    (void)childDescriptor;
    *unused = 0;
    if (childEnumInfo->ChildIndex == 0 || childEnumInfo->ChildIndex > adapter->Report.Views + 1)
        return VIDEO_ENUM_NO_MORE_DEVICES;
    *childType = VIDEO_CHILD_TYPE_MONITOR;
    *childId = TEST_MONITOR_IDENTIFIER(childEnumInfo->ChildIndex - 1);
    return VIDEO_ENUM_MORE_DEVICES;
}

ULONG __stdcall DriverEntry(PVOID driverObject, PVOID registryPath)
{
    VIDEO_HW_INITIALIZATION_DATA data;
    g_driverObject = (UCHAR *)driverObject;
    memset(&data, 0, sizeof(data));
    data.HwInitDataSize = sizeof(data);
    data.AdapterInterfaceType = INTERFACE_TYPE_PCI;
    data.HwFindAdapter = (PVOID)FindAdapter;
    data.HwInitialize = (PVOID)Initialize;
    data.HwStartIO = (PVOID)StartIo;
    data.HwDeviceExtensionSize = sizeof(TEST_ADAPTER);
    data.HwSetPowerState = (PVOID)PowerState;
    data.HwGetPowerState = (PVOID)PowerState;
    data.HwGetVideoChildDescriptor = (PVOID)GetVideoChildDescriptor;
    g_initializationStatus = VideoPortInitialize(driverObject, registryPath, &data, NULL);
    return g_initializationStatus;
}
