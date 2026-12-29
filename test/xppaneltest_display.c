/*===========================================================================
  xppaneltest_display.c -- XPPNLD.SYS: the display miniport of a notebook, for
                    the test of the panel's brightness (test/xppaneltest.c).

  Built for Windows 2000 (subsystem 5.00, Windows 2000's initialization data,
  no name of Windows XP's): ExNtos.sys watches the panels of every miniport,
  and test/xpdualviewtest_driver.c is one built for Windows XP. The adapter is
  QEMU's bochs-display in PCI slot 5, for which test/xppaneltest.asl describes
  the panel.

  The miniport shows nothing: it has no display mode, so Windows never makes it
  part of the desktop. All it does is what matters here: when the video port
  asks which display belongs to the ACPI identifier the firmware has listed, it
  says that it is a monitor and that this is its identifier, as the miniports
  of notebooks do.
===========================================================================*/
#include "exntos.h"
#include "xppaneltest.h"

/*---------------------------------------------------------------------------
  video.h, x86, as in Windows 2000's Driver Development Kit.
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
} VIDEO_HW_INITIALIZATION_DATA;
_Static_assert(sizeof(VIDEO_HW_INITIALIZATION_DATA) == 0x50, "Windows 2000's structure");
#define INTERFACE_TYPE_PCI              5

typedef struct _VIDEO_REQUEST_PACKET {
    ULONG  IoControlCode;
    struct { ULONG Status; ULONG Information; } *StatusBlock;
    PVOID  InputBuffer;
    ULONG  InputBufferLength;
    PVOID  OutputBuffer;
    ULONG  OutputBufferLength;
} VIDEO_REQUEST_PACKET;

typedef struct _VIDEO_CHILD_ENUM_INFO {
    ULONG Size;
    ULONG ChildDescriptorSize;
    ULONG ChildIndex;
    ULONG ACPIHwId;                                 /* 0: not a question about an ACPI display */
    PVOID ChildHwDeviceExtension;
} VIDEO_CHILD_ENUM_INFO;

#define VIDEO_CHILD_TYPE_MONITOR        1
#define VIDEO_ENUM_MORE_DEVICES         234         /* ERROR_MORE_DATA       */
#define VIDEO_ENUM_NO_MORE_DEVICES      1248        /* ERROR_NO_MORE_DEVICES */
#define NO_ERROR_                       0
#define ERROR_INVALID_FUNCTION_         1

__declspec(dllimport) ULONG __stdcall VideoPortInitialize(PVOID driverObject, PVOID registryPath,
                                                          VIDEO_HW_INITIALIZATION_DATA *hwInitializationData, PVOID hwContext);

static ULONG __stdcall FindAdapter(PVOID hwDeviceExtension, PVOID hwContext, WCHAR *argumentString, PVOID configurationInfo,
                                   UCHAR *again)
{
    (void)hwDeviceExtension; (void)hwContext; (void)argumentString; (void)configurationInfo;
    *again = FALSE;
    return NO_ERROR_;
}

static BOOLEAN __stdcall Initialize(PVOID hwDeviceExtension) { (void)hwDeviceExtension; return TRUE; }

static BOOLEAN __stdcall StartIo(PVOID hwDeviceExtension, VIDEO_REQUEST_PACKET *request)
{
    (void)hwDeviceExtension;
    request->StatusBlock->Status = ERROR_INVALID_FUNCTION_;
    request->StatusBlock->Information = 0;
    return TRUE;
}

static ULONG __stdcall PowerState(PVOID hwDeviceExtension, ULONG hwId, PVOID powerManagement)
{
    (void)hwDeviceExtension; (void)hwId; (void)powerManagement;
    return NO_ERROR_;
}

static ULONG __stdcall GetVideoChildDescriptor(PVOID hwDeviceExtension, VIDEO_CHILD_ENUM_INFO *childEnumInfo, ULONG *childType,
                                               UCHAR *childDescriptor, ULONG *childId, ULONG *unused)
{
    (void)hwDeviceExtension; (void)childDescriptor;
    *unused = 0;
    if (childEnumInfo->ACPIHwId != PANEL_IDENTIFIER) return VIDEO_ENUM_NO_MORE_DEVICES;
    *childType = VIDEO_CHILD_TYPE_MONITOR;
    *childId = childEnumInfo->ACPIHwId;
    return VIDEO_ENUM_MORE_DEVICES;
}

ULONG __stdcall DriverEntry(PVOID driverObject, PVOID registryPath)
{
    VIDEO_HW_INITIALIZATION_DATA data;
    memset(&data, 0, sizeof(data));
    data.HwInitDataSize = sizeof(data);
    data.AdapterInterfaceType = INTERFACE_TYPE_PCI;
    data.HwFindAdapter = (PVOID)FindAdapter;
    data.HwInitialize = (PVOID)Initialize;
    data.HwStartIO = (PVOID)StartIo;
    data.HwDeviceExtensionSize = sizeof(ULONG);
    data.HwSetPowerState = (PVOID)PowerState;
    data.HwGetPowerState = (PVOID)PowerState;
    data.HwGetVideoChildDescriptor = (PVOID)GetVideoChildDescriptor;
    return VideoPortInitialize(driverObject, registryPath, &data, NULL);
}
