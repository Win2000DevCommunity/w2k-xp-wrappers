/*============================================================================
 * exntos_dualview.c -- Windows XP's DualView in Windows 2000's video port:
 *                      VideoPortCreateSecondaryDisplay, and what Windows XP's
 *                      video port gives the display miniports built for it.
 *
 * WHY
 * ---
 * A graphics adapter with two outputs can show two independent desktops. For
 * Windows 2000 every display is an adapter of its own: one device object of
 * videoprt.sys -- \Device\Video0, \Device\Video1 ... --, which win32k.sys
 * opens, asks for its modes and gives its part of the desktop. Windows XP
 * lets a display miniport add displays to its one adapter,
 *
 *     VP_STATUS VideoPortCreateSecondaryDisplay(PVOID HwDeviceExtension,
 *                              PVOID *SecondaryDeviceExtension, ULONG ulFlag);
 *
 * and calls it DualView. Nine of the display drivers on Windows XP's own CD
 * import the routine (Matrox G100/G200/G400/G450, ATI Rage 128 and Radeon,
 * SiS 300 and 315, S3 Savage/MX, Trident Blade and CyberBlade), so that none
 * of them loads on Windows 2000.
 *
 * WHAT WINDOWS XP DOES (videoprt.sys and win32k.sys 5.1.2600.5512, read with
 * their symbols)
 * --------------------------------------------------------------------------
 * VideoPortCreateSecondaryDisplay makes a second device object for the
 * adapter, called a view below, with the next free number (\Device\Video<n>)
 * and a HwDeviceExtension of its own, which it returns. The view gets what
 * each adapter's device object has:
 *   - its registry key, <service>\Device<k> with the next k, where the
 *     display's mode, position and monitor settings are kept;
 *   - the link \DosDevices\DISPLAY<n + 1>;
 *   - its line in HARDWARE\DEVICEMAP\VIDEO, and MaxObjectNumber, from which
 *     win32k.sys knows how many device objects to open.
 * The video port then answers win32k.sys's requests to a view: an open
 * succeeds; the requests about the adapter's monitors, about its driver and
 * its registry lead to the adapter's own data; everything else goes to the
 * miniport's HwStartIO with the view's HwDeviceExtension, under the lock and
 * with the start-up of the adapter itself. A program may open a view but not
 * send it requests (ACCESS_DENIED).
 *
 * win32k.sys treats a view like any other display, but changes the displays
 * of one adapter together: the miniport divides the adapter -- its video
 * memory, its modes -- differently when the second one is in use. Before
 * such a change, IOCTL_VIDEO_SWITCH_DUALVIEW tells each of them whether it
 * will be part of the desktop (Attach.ToDesktop in the display's key), and
 * all of them are turned off before the first is set up anew.
 *
 * WHAT WINDOWS 2000 HAS (videoprt.sys 5.0.2195.6655, win32k.sys)
 * --------------------------------------------------------------
 * Several displays, each with its own device object -- of different
 * adapters, that is. Its win32k.sys opens every \Device\Video<n>, keeps each
 * display's settings in its own key and shares one lock among the displays,
 * and does not mind two that name the same physical device. Its videoprt.sys
 * has one HwDeviceExtension per adapter, behind 228h bytes of its own data;
 * every routine it exports finds the adapter's data through the pointer at
 * the start of those bytes.
 *
 * HOW THIS FILE GIVES WINDOWS XP'S
 * --------------------------------
 * A view is a device object of the miniport's driver object whose extension
 * begins like the adapter's -- the 228h bytes, their first pointer leading to
 * the adapter's data, then the miniport's HwDeviceExtension -- so that every
 * routine of Windows 2000's video port works with a view's HwDeviceExtension
 * as with the adapter's, and that is what Windows XP's do too. The rest of
 * the 228h bytes is this file's (EXN_DISPLAY_VIEW).
 *
 *   The requests. Once a miniport has a view, its driver object's five
 *   dispatch entries that videoprt.sys has set lead through this file
 *   (DispatchDisplayRequest). Requests to a view are answered here as
 *   Windows XP's video port answers them; all others go to Windows 2000's
 *   video port unchanged. A miniport without views is never involved.
 *
 *   The desktop. exntos_displaychange.c reports from win32k.sys when a
 *   change of the desktop begins and when it comes to a display. At the
 *   first display of an adapter with views, all of them are compared with
 *   their Attach.ToDesktop values, and when one is to appear or to go, the
 *   adapter is divided anew (DivideAnew).
 *
 *   The registry. VideoPortGetRegistryParameters, VideoPortSetRegistry-
 *   Parameters and VideoPortFlushRegistry use a view's own key for a view's
 *   HwDeviceExtension. The key is made when it is not there yet and filled
 *   with the adapter's values, all but the settings of the one display.
 *
 * The miniports served are those that import a name only Windows XP's
 * videoprt.sys has (ExnBindXpVideoMiniport): a driver that runs on Windows
 * 2000 by itself never does. More of what such a miniport relies on differs on
 * Windows 2000, and is given with the same binding:
 *   - Windows XP's VIDEO_HW_INITIALIZATION_DATA is four bytes longer (54h);
 *     Windows 2000's VideoPortInitialize refuses it, and with it every
 *     miniport of Windows XP. The field added is reserved; the structure is
 *     handed on without it.
 *   - VideoPortCompleteDma is another routine on Windows XP
 *     (exntos_videoprt.c).
 *   - VideoPortGetProcAddress, which HwFindAdapter gets in the configuration
 *     information, finds Windows XP's names and routines.
 *
 * WHAT IS DIFFERENT
 * -----------------
 *   - A view goes with its adapter, or when HwFindAdapter fails after having
 *     made it. Windows XP leaves it behind.
 *   - Windows XP publishes a device interface for every display adapter
 *     (GUID_DISPLAY_ADAPTER_INTERFACE); Windows 2000 has none, for an adapter
 *     or for a view.
 *   - ulFlag's VIDEO_DUALVIEW_REMOVABLE is shown to programs by Windows XP's
 *     EnumDisplayDevices, and such a view cannot be made the primary display
 *     there; Windows 2000 has no such state.
 *   - A program that adds one display to the desktop by its name alone,
 *     without CDS_NORESET and a change of the whole desktop after it, gets
 *     DISP_CHANGE_FAILED from Windows XP. Windows 2000's win32k.sys does not
 *     add the display either, but says that nothing had to be changed.
 *
 * LOCKS
 * -----
 *   the adapter's mutex (videoprt.sys's own, in its data)
 *                     one call into the miniport at a time, whichever of the
 *                     adapter's displays it is for
 *   g_recordsLock (a spin lock)
 *                     the lists of miniports, adapters and views, and each
 *                     adapter's count of the requests that are using it
 *   win32k.sys's lock of all changes of the desktop
 *                     everything about the change in progress
 *                     (exntos_displaychange.c)
 *
 * Every offset and address of videoprt.sys used here is read from, or
 * checked against, the running videoprt.sys's code before the name is
 * published (ExnLearnDualViewLayout); on another build it is withheld.
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * The Driver Development Kit's structures (video.h, ntddvdeo.h, wdm.h), x86.
 *--------------------------------------------------------------------------*/
/* VIDEO_HW_INITIALIZATION_DATA. Windows 2000's ends before `Reserved`. */
typedef struct _VIDEO_HW_INITIALIZATION_DATA {
    ULONG   HwInitDataSize;                 /* 0x00 */
    ULONG   AdapterInterfaceType;
    PVOID   HwFindAdapter;                  /* 0x08 */
    PVOID   HwInitialize;
    PVOID   HwInterrupt;                    /* 0x10 */
    PVOID   HwStartIO;
    ULONG   HwDeviceExtensionSize;          /* 0x18 */
    ULONG   StartingDeviceNumber;
    PVOID   HwResetHw;                      /* 0x20 */
    PVOID   HwTimer;
    PVOID   HwStartDma;                     /* 0x28 */
    PVOID   HwSetPowerState;
    PVOID   HwGetPowerState;                /* 0x30 */
    PVOID   HwGetVideoChildDescriptor;
    PVOID   HwQueryInterface;               /* 0x38 */
    ULONG   HwChildDeviceExtensionSize;
    PVOID   HwLegacyResourceList;           /* 0x40 */
    ULONG   HwLegacyResourceCount;
    PVOID   HwGetLegacyResources;           /* 0x48 */
    BOOLEAN AllowEarlyEnumeration;
    UCHAR   Padding[3];
    ULONG   Reserved;                       /* 0x50, Windows XP */
} VIDEO_HW_INITIALIZATION_DATA;
#define W2K_INITIALIZATION_DATA_BYTES   0x50
#define XP_INITIALIZATION_DATA_BYTES    0x54

/* VIDEO_PORT_CONFIG_INFO.VideoPortGetProcAddress (70h bytes on both). */
#define CONFIG_INFO_GET_PROC_ADDRESS    0x60

typedef struct _VIDEO_STATUS_BLOCK {        /* video.h's STATUS_BLOCK: the request's IO_STATUS_BLOCK */
    ULONG     Status;                       /* a Win32 error code, until it is translated            */
    ULONG_PTR Information;
} VIDEO_STATUS_BLOCK;

typedef struct _VIDEO_REQUEST_PACKET {
    ULONG               IoControlCode;
    VIDEO_STATUS_BLOCK *StatusBlock;
    PVOID               InputBuffer;
    ULONG               InputBufferLength;
    PVOID               OutputBuffer;
    ULONG               OutputBufferLength;
} VIDEO_REQUEST_PACKET;

typedef BOOLEAN (__stdcall *HW_START_IO)(PVOID hwDeviceExtension, VIDEO_REQUEST_PACKET *requestPacket);
typedef ULONG   (__stdcall *HW_FIND_ADAPTER)(PVOID hwDeviceExtension, PVOID hwContext, WCHAR *argumentString,
                                             UCHAR *configInfo, UCHAR *again);
typedef PVOID   (__stdcall *VIDEO_GET_PROC_ADDRESS)(PVOID hwDeviceExtension, const char *functionName);
typedef ULONG   (__stdcall *VIDEO_PORT_INITIALIZE)(PVOID driverObject, PVOID registryPath,
                                                   VIDEO_HW_INITIALIZATION_DATA *hwInitializationData, PVOID hwContext);
typedef ULONG   (__stdcall *VIDEO_REGISTRY_CALLBACK)(PVOID hwDeviceExtension, PVOID context, WCHAR *valueName,
                                                     PVOID valueData, ULONG valueLength);
typedef void    (__stdcall *DRIVER_UNLOAD_ROUTINE)(PVOID driverObject);

/* What win32k.sys sends a display (ntddvdeo.h). */
#define IOCTL_VIDEO_ENABLE_VDM                      0x00230000UL
#define IOCTL_VIDEO_DISABLE_VDM                     0x00230004UL
#define IOCTL_VIDEO_REGISTER_VDM                    0x00230008UL
#define IOCTL_VIDEO_SET_OUTPUT_DEVICE_POWER_STATE   0x0023000CUL
#define IOCTL_VIDEO_GET_OUTPUT_DEVICE_POWER_STATE   0x00230010UL
#define IOCTL_VIDEO_MONITOR_DEVICE                  0x00230014UL
#define IOCTL_VIDEO_ENUM_MONITOR_PDO                0x00230018UL
#define IOCTL_VIDEO_INIT_WIN32K_CALLBACKS           0x0023001CUL
#define IOCTL_VIDEO_IS_VGA_DEVICE                   0x00230024UL
#define IOCTL_VIDEO_SAVE_HARDWARE_STATE             0x00230200UL
#define IOCTL_VIDEO_RESTORE_HARDWARE_STATE          0x00230204UL
#define IOCTL_VIDEO_QUERY_AVAIL_MODES               0x00230400UL
#define IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES           0x00230404UL
#define IOCTL_VIDEO_SET_CURRENT_MODE                0x0023040CUL
#define IOCTL_VIDEO_RESET_DEVICE                    0x00230410UL
#define IOCTL_VIDEO_MAP_VIDEO_MEMORY                0x00230458UL
#define IOCTL_VIDEO_SET_POWER_MANAGEMENT            0x0023046CUL
#define IOCTL_VIDEO_GET_POWER_MANAGEMENT            0x00230470UL
#define IOCTL_VIDEO_GET_CHILD_STATE                 0x00230480UL
#define IOCTL_VIDEO_SWITCH_DUALVIEW                 0x0023048CUL

/* One monitor of IOCTL_VIDEO_ENUM_MONITOR_PDO's answer; one with no device
   object ends the array, which the caller frees. */
typedef struct _VIDEO_MONITOR_DEVICE {
    ULONG Flags;                            /* the monitor is in use                             */
    PVOID PhysicalDeviceObject;             /* referenced                                        */
    ULONG HwId;                             /* the miniport's identifier of the child            */
} VIDEO_MONITOR_DEVICE;

/* IOCTL_VIDEO_INIT_WIN32K_CALLBACKS, in and out (Windows 2000's; Windows
   XP's has the DualView flags behind it). */
typedef struct _VIDEO_WIN32K_CALLBACKS {
    PVOID GraphicsDevice;                   /* in: win32k.sys's record of the display            */
    PVOID Callout;                          /* in                                                */
    ULONG IsAcpiDevice;                     /* out                                               */
    PVOID PhysicalDeviceObject;             /* out                                               */
} VIDEO_WIN32K_CALLBACKS;

typedef struct _DEVICE_RELATIONS {
    ULONG Count;
    PVOID Objects[1];
} DEVICE_RELATIONS;

/* VP_STATUS values: Win32 error codes. */
#define VP_NO_ERROR                     0UL
#define VP_INVALID_FUNCTION             1UL
#define VP_NOT_ENOUGH_MEMORY            8UL
#define VP_DEV_NOT_EXIST                55UL
#define VP_INVALID_PARAMETER            87UL
#define VP_INSUFFICIENT_BUFFER          122UL
#define VP_MORE_DATA                    234UL
#define VP_IO_PENDING                   997UL

#define STATUS_NOT_IMPLEMENTED_VALUE            ((NTSTATUS)0xC0000002L)
#define STATUS_BUFFER_TOO_SMALL_VALUE           ((NTSTATUS)0xC0000023L)
#define STATUS_OBJECT_NAME_COLLISION_VALUE      ((NTSTATUS)0xC0000035L)
#define STATUS_NOT_SUPPORTED_VALUE              ((NTSTATUS)0xC00000BBL)
#define STATUS_DEVICE_DOES_NOT_EXIST_VALUE      ((NTSTATUS)0xC00000C0L)
#define STATUS_DEVICE_CONFIGURATION_ERROR_VALUE ((NTSTATUS)0xC0000182L)
#define STATUS_INVALID_DEVICE_STATE_VALUE       ((NTSTATUS)0xC0000184L)
#define STATUS_BUFFER_OVERFLOW_VALUE            ((NTSTATUS)0x80000005L)
#define STATUS_PENDING_VALUE                    ((NTSTATUS)0x00000103L)

/* Requests and device objects. */
#define IRP_MJ_POWER                    0x16
#define IRP_MJ_PNP                      0x1B
#define IRP_MN_REMOVE_DEVICE            0x02
#define IRP_MN_QUERY_DEVICE_RELATIONS   0x07
#define TARGET_DEVICE_RELATION          4       /* DEVICE_RELATION_TYPE TargetDeviceRelation */
#define STACK_MAJOR_FUNCTION            0x00    /* IO_STACK_LOCATION                         */
#define STACK_MINOR_FUNCTION            0x01
#define STACK_RELATIONS_TYPE            0x04    /* Parameters.QueryDeviceRelations.Type      */
#define STACK_SECURITY_CONTEXT          0x04    /* Parameters.Create.SecurityContext         */
#define SECURITY_CONTEXT_DESIRED_ACCESS 0x08    /* IO_SECURITY_CONTEXT.DesiredAccess         */
#define FILE_READ_ATTRIBUTES_ACCESS     0x0080UL
#define FILE_OPENED_INFORMATION         1
#define DEVICE_OBJECT_DRIVER_OBJECT     0x08    /* DEVICE_OBJECT                             */
#define DEVICE_OBJECT_FLAGS             0x1C
#define DEVICE_OBJECT_EXTENSION         0x28
#define DO_BUFFERED_IO                  0x00000004UL
#define DO_DEVICE_INITIALIZING          0x00000080UL
#define DO_POWER_PAGABLE                0x00002000UL
#define DO_POWER_INRUSH                 0x00004000UL
#define FILE_DEVICE_VIDEO               0x00000023UL

/* The registry. */
#define REG_BINARY_TYPE                 3UL
#define REG_OPTION_NON_VOLATILE_VALUE   0UL
#define REG_CREATED_NEW_KEY_VALUE       1UL
#define KEY_READ_ACCESS_RIGHTS          0x00020019UL
#define KEY_ALL_ACCESS_RIGHTS           0x000F003FUL
#define KEY_BASIC_INFORMATION_CLASS     0

typedef struct _KEY_BASIC_INFORMATION {
    LONGLONG LastWriteTime;
    ULONG    TitleIndex;
    ULONG    NameLength;                    /* bytes */
    WCHAR    Name[1];
} KEY_BASIC_INFORMATION;

/* A file's size (FILE_STANDARD_INFORMATION, class 5). */
#define FILE_STANDARD_INFORMATION_CLASS 5
typedef struct _FILE_STANDARD_INFORMATION {
    LONGLONG AllocationSize;
    LONGLONG EndOfFile;
    ULONG    NumberOfLinks;
    BOOLEAN  DeletePending;
    BOOLEAN  Directory;
} FILE_STANDARD_INFORMATION;

/* Kernel exports beyond exntos.h's. */
__declspec(dllimport) PVOID     __stdcall IoGetDriverObjectExtension(PVOID driverObject, PVOID clientIdentification);
__declspec(dllimport) NTSTATUS  __stdcall IoCreateSymbolicLink(UNICODE_STRING *symbolicLinkName,
                                                               UNICODE_STRING *deviceName);
__declspec(dllimport) NTSTATUS  __stdcall IoDeleteSymbolicLink(UNICODE_STRING *symbolicLinkName);
__declspec(dllimport) NTSTATUS  __stdcall IoGetDeviceObjectPointer(UNICODE_STRING *objectName, ULONG desiredAccess,
                                                                   PVOID *fileObject, PVOID *deviceObject);
__declspec(dllimport) PVOID     __stdcall IoBuildDeviceIoControlRequest(ULONG ioControlCode, PVOID deviceObject,
                                                                        PVOID inputBuffer, ULONG inputBufferLength,
                                                                        PVOID outputBuffer, ULONG outputBufferLength,
                                                                        BOOLEAN internalDeviceIoControl, KEVENT *event,
                                                                        IO_STATUS_BLOCK *ioStatusBlock);
__declspec(dllimport) NTSTATUS  __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) void      __stdcall PoStartNextPowerIrp(PVOID irp);
__declspec(dllimport) NTSTATUS  __stdcall RtlDeleteRegistryValue(ULONG relativeTo, const WCHAR *path,
                                                                 const WCHAR *valueName);
__declspec(dllimport) NTSTATUS  __stdcall RtlCreateRegistryKey(ULONG relativeTo, const WCHAR *path);
__declspec(dllimport) NTSTATUS  __stdcall ZwEnumerateValueKey(HANDLE key, ULONG index, ULONG informationClass,
                                                              PVOID information, ULONG length, ULONG *resultLength);
__declspec(dllimport) NTSTATUS  __stdcall ZwQueryInformationFile(HANDLE file, IO_STATUS_BLOCK *ioStatus,
                                                                 PVOID information, ULONG length,
                                                                 ULONG informationClass);

/*----------------------------------------------------------------------------
 * Windows 2000's video port (see ExnLearnDualViewLayout for where each offset
 * is read from its code). Its data about an adapter lies in front of the
 * miniport's HwDeviceExtension.
 *--------------------------------------------------------------------------*/
#define W2K_ADAPTER_DATA_BYTES          0x228
#define W2K_ADAPTER_REQUESTOR_MODE      0x08    /* the mode of the request being served            */
#define W2K_ADAPTER_MUTEX               0x30    /* KMUTEX: held while the miniport is called       */
#define W2K_ADAPTER_FUNCTIONAL_DEVICE   0x54
#define W2K_ADAPTER_PHYSICAL_DEVICE     0x58
#define W2K_ADAPTER_REGISTRY_PATH       0xFC    /* PWSTR                                           */
#define W2K_ADAPTER_FLAGS               0x1D4
#define W2K_ADAPTER_IS_PLUG_AND_PLAY    0x01
/* What VideoPortInitialize keeps with the driver object: the registry path
   (a UNICODE_STRING), then its copy of the initialization data, whose
   StartingDeviceNumber is the number of the next Device<k> key. */
#define W2K_KEPT_INITIALIZATION_DATA    0x08

/*----------------------------------------------------------------------------
 * This file's records.
 *--------------------------------------------------------------------------*/
#define DUALVIEW_POOL_TAG               0x76447845UL    /* "ExDv" (shown reversed in pool dumps)    */
#define VIEW_SIGNATURE                  0x76447845UL    /* no address in the kernel's half          */

static const UCHAR kTakenMajorFunctions[] = { IRP_MJ_CREATE, IRP_MJ_CLOSE, IRP_MJ_DEVICE_CONTROL, IRP_MJ_POWER, IRP_MJ_PNP };
#define TAKEN_MAJOR_FUNCTIONS           (sizeof(kTakenMajorFunctions) / sizeof(kTakenMajorFunctions[0]))

/* A display miniport built for Windows XP. */
typedef struct _EXN_VIDEO_MINIPORT {
    LIST_ENTRY                    Link;
    PVOID                         DriverObject;
    VIDEO_HW_INITIALIZATION_DATA  InitializationData;   /* the miniport's own                       */
    VIDEO_HW_INITIALIZATION_DATA *KeptData;             /* Windows 2000's copy; NULL: not found     */
    DRIVER_UNLOAD_ROUTINE         WindowsUnload;
    DRIVER_DISPATCH               WindowsDispatch[TAKEN_MAJOR_FUNCTIONS];
    BOOLEAN                       IsDispatchTaken;
} EXN_VIDEO_MINIPORT;

/* One display of an adapter that has views: the adapter's own, or a view. */
typedef struct _EXN_DISPLAY {
    PVOID          HwDeviceExtension;
    PVOID          GraphicsDevice;                      /* win32k.sys's record of it                */
    BOOLEAN        ShowsMode;                           /* a mode is set: it is part of the desktop */
    BOOLEAN        ToldAttached;                        /* what IOCTL_VIDEO_SWITCH_DUALVIEW said    */
    /* In a change of the desktop: */
    BOOLEAN        IsListed;                            /* win32k.sys has listed it with all others */
    BOOLEAN        WillBeAttached;
    BOOLEAN        HasShownMode;                        /* before the change                        */
    PVOID volatile ThreadRefused;                       /* must not set a mode (RefuseModeByName)   */
} EXN_DISPLAY;

/* An adapter with views. */
typedef struct _EXN_VIDEO_ADAPTER {
    LIST_ENTRY          Link;
    EXN_VIDEO_MINIPORT *Miniport;
    UCHAR              *WindowsData;                    /* videoprt.sys's data about the adapter    */
    PVOID               FunctionalDevice;
    LIST_ENTRY          Views;                          /* EXN_DISPLAY_VIEW.Link                    */
    EXN_DISPLAY         Display;                        /* the adapter's own                        */
    volatile LONG       RequestsInside;
    BOOLEAN             IsLeaving;                      /* no new request finds it                  */
    BOOLEAN             IsStarted;                      /* win32k.sys's first open: HwInitialize    */
    BOOLEAN             HasToldAttached;
    ULONG               Divisions;                      /* how often it was divided anew            */
    ULONG               LastChange;                     /* the change (g_changeNumber) that came to */
    ULONG               LastDivision;                   /* it last, and that divided it last        */
} EXN_VIDEO_ADAPTER;

/* A view: the first bytes of its device object's extension. The miniport's
   HwDeviceExtension follows at W2K_ADAPTER_DATA_BYTES. */
typedef struct _EXN_DISPLAY_VIEW {
    UCHAR             *WindowsData;                     /* the adapter's: videoprt.sys looks here   */
    ULONG              Signature;
    LIST_ENTRY         Link;
    PVOID              DeviceObject;
    EXN_VIDEO_ADAPTER *Adapter;                         /* NULL: the adapter has gone               */
    ULONG              DeviceNumber;                    /* \Device\Video<n>                         */
    WCHAR             *RegistryPath;                    /* its Device<k> key                        */
    EXN_DISPLAY        Display;
    BOOLEAN            IsOpened;
} EXN_DISPLAY_VIEW;
typedef char EXN_VIEW_FITS_IN_FRONT[sizeof(EXN_DISPLAY_VIEW) <= W2K_ADAPTER_DATA_BYTES ? 1 : -1];

/* An adapter whose HwFindAdapter is running, on its caller's stack. */
typedef struct _EXN_ADAPTER_BEING_FOUND {
    LIST_ENTRY Link;
    UCHAR     *WindowsData;
} EXN_ADAPTER_BEING_FOUND;

static LIST_ENTRY g_miniports = { &g_miniports, &g_miniports };
static LIST_ENTRY g_adapters = { &g_adapters, &g_adapters };
static LIST_ENTRY g_adaptersBeingFound = { &g_adaptersBeingFound, &g_adaptersBeingFound };
static KSPIN_LOCK g_recordsLock;

/* The change of the desktop in progress, or the last one. */
static ULONG g_changeNumber;
static BOOLEAN g_isFirstDesktop;

/* The running videoprt.sys. */
static struct {
    BOOLEAN                IsKnown;
    ULONG                 *NextDeviceNumber;            /* of the next \Device\Video<n>             */
    VIDEO_PORT_INITIALIZE  Initialize;
    VIDEO_GET_PROC_ADDRESS GetProcAddress;              /* from the configuration information       */
} g_videoPort;

/* Its routines that are different ones on Windows XP, and Windows XP's. */
#define XP_ROUTINES                     4
static EXN_IMPORT_BINDING g_xpRoutines[XP_ROUTINES];

/*----------------------------------------------------------------------------
 * Small helpers.
 *--------------------------------------------------------------------------*/
static __inline PVOID DriverObjectOf(PVOID deviceObject)
{
    return *(PVOID *)((UCHAR *)deviceObject + DEVICE_OBJECT_DRIVER_OBJECT);
}
static __inline UCHAR *CurrentStackLocation(PVOID irp) { return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION); }

static NTSTATUS CompleteRequest(PVOID irp, NTSTATUS status, ULONG_PTR information)
{
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG_PTR *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = information;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* The view a device object is, or NULL. Every device object of a miniport's
   driver has videoprt.sys's extension or this file's. */
static EXN_DISPLAY_VIEW *ViewOfDevice(PVOID deviceObject)
{
    EXN_DISPLAY_VIEW *view = *(EXN_DISPLAY_VIEW **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);
    return view != NULL && view->Signature == VIEW_SIGNATURE && view->DeviceObject == deviceObject ? view : NULL;
}

/* The view a HwDeviceExtension belongs to, or NULL: the adapter's own. */
static EXN_DISPLAY_VIEW *ViewOfHwDeviceExtension(PVOID hwDeviceExtension)
{
    EXN_DISPLAY_VIEW *view = (EXN_DISPLAY_VIEW *)((UCHAR *)hwDeviceExtension - W2K_ADAPTER_DATA_BYTES);
    return view->Signature == VIEW_SIGNATURE && view->Display.HwDeviceExtension == hwDeviceExtension ? view : NULL;
}

static __inline PVOID HwDeviceExtensionOf(EXN_DISPLAY_VIEW *view) { return (UCHAR *)view + W2K_ADAPTER_DATA_BYTES; }

/*----------------------------------------------------------------------------
 * The records.
 *--------------------------------------------------------------------------*/
static EXN_VIDEO_MINIPORT *FindMiniport(PVOID driverObject)
{
    EXN_VIDEO_MINIPORT *found = NULL;
    LIST_ENTRY *link;
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    for (link = g_miniports.Flink; link != &g_miniports && found == NULL; link = link->Flink) {
        EXN_VIDEO_MINIPORT *miniport = CONTAINING_RECORD(link, EXN_VIDEO_MINIPORT, Link);
        if (miniport->DriverObject == driverObject) found = miniport;
    }
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    return found;
}

/* The adapter of videoprt.sys's data `windowsData`, counted as in use --
   ReleaseAdapter ends that --, or NULL when it has no views or is leaving. */
static EXN_VIDEO_ADAPTER *ReferenceAdapter(const UCHAR *windowsData)
{
    EXN_VIDEO_ADAPTER *found = NULL;
    LIST_ENTRY *link;
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    for (link = g_adapters.Flink; link != &g_adapters && found == NULL; link = link->Flink) {
        EXN_VIDEO_ADAPTER *adapter = CONTAINING_RECORD(link, EXN_VIDEO_ADAPTER, Link);
        if (adapter->WindowsData == windowsData && !adapter->IsLeaving) found = adapter;
    }
    if (found != NULL) InterlockedIncrement(&found->RequestsInside);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    return found;
}

static EXN_VIDEO_ADAPTER *ReferenceAdapterOfView(EXN_DISPLAY_VIEW *view)
{
    EXN_VIDEO_ADAPTER *adapter;
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    adapter = view->Adapter;
    if (adapter != NULL && adapter->IsLeaving) adapter = NULL;
    if (adapter != NULL) InterlockedIncrement(&adapter->RequestsInside);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    return adapter;
}

static void ReleaseAdapter(EXN_VIDEO_ADAPTER *adapter) { InterlockedDecrement(&adapter->RequestsInside); }

/* The adapters with views one after the other, each counted as in use until
   the next is asked for: the one after `previous`, or the first (NULL). */
static EXN_VIDEO_ADAPTER *NextAdapter(EXN_VIDEO_ADAPTER *previous)
{
    EXN_VIDEO_ADAPTER *next = NULL;
    LIST_ENTRY *link;
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    for (link = previous != NULL ? previous->Link.Flink : g_adapters.Flink; link != &g_adapters && next == NULL;
         link = link->Flink) {
        next = CONTAINING_RECORD(link, EXN_VIDEO_ADAPTER, Link);
        if (next->IsLeaving) next = NULL;
    }
    if (next != NULL) InterlockedIncrement(&next->RequestsInside);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    if (previous != NULL) ReleaseAdapter(previous);
    return next;
}

/* The displays of an adapter in use: its own (after NULL), then its views.
   Views are only added while HwFindAdapter runs or by the miniport itself,
   and go when no request is left. */
static EXN_DISPLAY *NextDisplay(EXN_VIDEO_ADAPTER *adapter, EXN_DISPLAY *previous)
{
    LIST_ENTRY *link;
    if (previous == NULL) return &adapter->Display;
    link = previous == &adapter->Display ? adapter->Views.Flink
                                         : CONTAINING_RECORD(previous, EXN_DISPLAY_VIEW, Display)->Link.Flink;
    return link == &adapter->Views ? NULL : &CONTAINING_RECORD(link, EXN_DISPLAY_VIEW, Link)->Display;
}

/* videoprt.sys's own lock of the adapter. It belongs to a thread, which may
   take it again. */
static void EnterAdapter(EXN_VIDEO_ADAPTER *adapter)
{
    KeWaitForSingleObject(adapter->WindowsData + W2K_ADAPTER_MUTEX, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
}
static void LeaveAdapter(EXN_VIDEO_ADAPTER *adapter)
{
    KeReleaseMutex((KMUTEX *)(adapter->WindowsData + W2K_ADAPTER_MUTEX), FALSE);
}

/*============================================================================
 * Calling the miniport (the adapter's lock held).
 *==========================================================================*/
/* Windows XP's pVideoPortMapToNtStatus (Windows 2000's is the same). */
static NTSTATUS StatusOfVideoError(ULONG error)
{
    switch (error) {
    case VP_NO_ERROR:
    case VP_IO_PENDING:          return STATUS_SUCCESS;
    case VP_INVALID_FUNCTION:    return STATUS_NOT_IMPLEMENTED_VALUE;
    case VP_NOT_ENOUGH_MEMORY:   return STATUS_INSUFFICIENT_RESOURCES;
    case VP_DEV_NOT_EXIST:       return STATUS_DEVICE_DOES_NOT_EXIST_VALUE;
    case VP_INVALID_PARAMETER:   return STATUS_INVALID_PARAMETER;
    case VP_INSUFFICIENT_BUFFER: return STATUS_BUFFER_TOO_SMALL_VALUE;
    case VP_MORE_DATA:           return STATUS_BUFFER_OVERFLOW_VALUE;
    default:                     return STATUS_UNSUCCESSFUL;
    }
}

/* A request to the miniport's HwStartIO for one of the adapter's displays;
   *information has the bytes it returned. */
static NTSTATUS CallMiniport(EXN_VIDEO_ADAPTER *adapter, PVOID hwDeviceExtension, ULONG ioControlCode,
                             PVOID inputBuffer, ULONG inputLength, PVOID outputBuffer, ULONG outputLength,
                             ULONG_PTR *information)
{
    HW_START_IO startIo = (HW_START_IO)adapter->Miniport->InitializationData.HwStartIO;
    VIDEO_REQUEST_PACKET request;
    VIDEO_STATUS_BLOCK statusBlock;

    adapter->WindowsData[W2K_ADAPTER_REQUESTOR_MODE] = KERNEL_MODE;     /* no program's request comes this far */
    statusBlock.Status = VP_NO_ERROR;
    statusBlock.Information = 0;
    request.IoControlCode = ioControlCode;
    request.StatusBlock = &statusBlock;
    request.InputBuffer = inputBuffer;
    request.InputBufferLength = inputLength;
    request.OutputBuffer = outputBuffer;
    request.OutputBufferLength = outputLength;
    startIo(hwDeviceExtension, &request);
    if (statusBlock.Status != VP_NO_ERROR && statusBlock.Status != VP_MORE_DATA) statusBlock.Information = 0;
    if (information != NULL) *information = statusBlock.Information;
    return StatusOfVideoError(statusBlock.Status);
}

/*============================================================================
 * The registry: which key a display has, and what is in it (PASSIVE_LEVEL).
 *==========================================================================*/
#define REGISTRY_NAME_CHARACTERS        256             /* a key's or value's name read here        */
#define DEVICE_KEY_PREFIX               L"\\Device"
#define SERVICES_COMPONENT              L"\\Services\\"
#define CONTROL_SET                     L"\\Registry\\Machine\\System\\CurrentControlSet"
#define HARDWARE_PROFILE                L"\\Hardware Profiles\\Current\\System\\CurrentControlSet"
#define DEVICE_MAP_KEY                  L"VIDEO"
#define VIDEO_DEVICE_NAME               L"\\Device\\Video"
#define DISPLAY_LINK_NAME               L"\\DosDevices\\DISPLAY"
#define NAME_CHARACTERS                 40              /* either of these with a number            */
#define CONSTANT_LENGTH(text)           (sizeof(text) / sizeof(WCHAR) - 1)

/* "<prefix><number>". */
static void NumberedName(WCHAR *name, const WCHAR *prefix, ULONG number)
{
    ULONG used = 0;
    ExnAppendText(name, NAME_CHARACTERS, &used, prefix, ExnWideLength(prefix));
    ExnAppendDecimal(name, NAME_CHARACTERS, &used, number);
}

const WCHAR *ExnVideoPortRegistryPathOf(PVOID hwDeviceExtension)
{
    EXN_DISPLAY_VIEW *view = ViewOfHwDeviceExtension(hwDeviceExtension);
    const UCHAR *windowsData;
    if (view != NULL) return view->RegistryPath;
    windowsData = *(const UCHAR *const *)((UCHAR *)hwDeviceExtension - W2K_ADAPTER_DATA_BYTES);
    return *(const WCHAR *const *)(windowsData + W2K_ADAPTER_REGISTRY_PATH);
}

/* The display's key, in paged pool, with the subkeys a value's name begins
   with ("Subkey\Value") when it may name any; *valueName moves on to the last
   component. Windows XP's routines take such names, Windows 2000's do not. */
static WCHAR *KeyOfValue(PVOID hwDeviceExtension, const WCHAR **valueName, BOOLEAN mayNameSubkeys, BOOLEAN createSubkeys)
{
    const WCHAR *displayKey = ExnVideoPortRegistryPathOf(hwDeviceExtension), *component = *valueName, *end;
    ULONG capacity, used = 0;
    WCHAR *path;

    if (displayKey == NULL) return NULL;
    capacity = ExnWideLength(displayKey) + ExnWideLength(*valueName) + 2;
    path = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, capacity * sizeof(WCHAR), DUALVIEW_POOL_TAG);
    if (path == NULL) return NULL;
    ExnAppendText(path, capacity, &used, displayKey, ExnWideLength(displayKey));
    for (end = component; mayNameSubkeys && *end != 0; end++) {
        if (*end != '\\') continue;
        ExnAppendText(path, capacity, &used, L"\\", 1);
        ExnAppendText(path, capacity, &used, component, (ULONG)(end - component));
        component = end + 1;
        if (createSubkeys && !NT_SUCCESS(RtlCreateRegistryKey(REGISTRY_ABSOLUTE, path))) {
            ExFreePool(path);
            return NULL;
        }
    }
    *valueName = component;
    return path;
}

typedef struct _EXN_VALUE_READER {
    PVOID                   HwDeviceExtension;
    VIDEO_REGISTRY_CALLBACK Callback;
    PVOID                   Context;
    BOOLEAN                 IsFileName;
    ULONG                   Status;                     /* the miniport's answer                    */
} EXN_VALUE_READER;

/* The file a value names, whole, in paged pool. */
static UCHAR *ReadWholeFile(const WCHAR *path, ULONG *length)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    FILE_STANDARD_INFORMATION standard;
    LONGLONG start = 0;
    UCHAR *contents = NULL;
    HANDLE file;

    RtlInitUnicodeString(&name, path);
    ExnInitializeAttributes(&attributes, &name, NULL);
    if (!NT_SUCCESS(ZwCreateFile(&file, GENERIC_READ | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0, FILE_SHARE_READ,
                                 FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0)))
        return NULL;
    if (NT_SUCCESS(ZwQueryInformationFile(file, &ioStatus, &standard, sizeof(standard), FILE_STANDARD_INFORMATION_CLASS)) &&
        (ULONG)(standard.EndOfFile >> 32) == 0) {
        *length = (ULONG)standard.EndOfFile;
        contents = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, *length != 0 ? *length : 1, DUALVIEW_POOL_TAG);
        if (contents != NULL &&
            !NT_SUCCESS(ZwReadFile(file, NULL, NULL, NULL, &ioStatus, contents, *length, &start, NULL)) && *length != 0) {
            ExFreePool(contents);
            contents = NULL;
        }
    }
    ZwClose(file);
    return contents;
}

static NTSTATUS __stdcall ValueRead(WCHAR *valueName, ULONG valueType, PVOID valueData, ULONG valueLength, PVOID context,
                                    PVOID entryContext)
{
    EXN_VALUE_READER *reader = (EXN_VALUE_READER *)context;
    UCHAR *contents = NULL;

    (void)valueType;
    (void)entryContext;
    if (reader->IsFileName) {
        contents = ReadWholeFile((const WCHAR *)valueData, &valueLength);
        if (contents == NULL) return STATUS_UNSUCCESSFUL;
        valueData = contents;
    }
    reader->Status = reader->Callback(reader->HwDeviceExtension, reader->Context, valueName, valueData, valueLength);
    if (contents != NULL) ExFreePool(contents);
    return STATUS_SUCCESS;
}

/* Windows XP's VideoPortGetRegistryParameters: the name of a value that names
   a file is never taken for a path of subkeys. */
static ULONG __stdcall GetRegistryParameters(PVOID hwDeviceExtension, const WCHAR *valueName, UCHAR isParameterFileName,
                                             VIDEO_REGISTRY_CALLBACK callback, PVOID context)
{
    RTL_QUERY_REGISTRY_TABLE query[2];
    EXN_VALUE_READER reader;
    const WCHAR *lastComponent = valueName;
    NTSTATUS status;
    WCHAR *path;

    path = KeyOfValue(hwDeviceExtension, &lastComponent, isParameterFileName == 0, FALSE);
    if (path == NULL) return VP_NOT_ENOUGH_MEMORY;
    reader.HwDeviceExtension = hwDeviceExtension;
    reader.Callback = callback;
    reader.Context = context;
    reader.IsFileName = isParameterFileName != 0;
    reader.Status = VP_NO_ERROR;
    memset(query, 0, sizeof(query));
    query[0].QueryRoutine = ValueRead;
    query[0].Flags = REGISTRY_QUERY_REQUIRED;
    query[0].Name = lastComponent;
    status = RtlQueryRegistryValues(REGISTRY_ABSOLUTE, path, query, &reader, NULL);
    ExFreePool(path);
    return NT_SUCCESS(status) ? reader.Status : VP_INVALID_PARAMETER;
}

/* Windows XP's VideoPortSetRegistryParameters. (Windows XP refuses the name
   "DefaultSettings." -- that very text; the mode values it means to protect,
   DefaultSettings.XResolution and so on, are longer -- to a Plug and Play
   miniport.) */
static ULONG __stdcall SetRegistryParameters(PVOID hwDeviceExtension, const WCHAR *valueName, PVOID valueData,
                                             ULONG valueLength)
{
    const UCHAR *windowsData = *(const UCHAR *const *)((UCHAR *)hwDeviceExtension - W2K_ADAPTER_DATA_BYTES);
    const WCHAR *lastComponent = valueName;
    NTSTATUS status = STATUS_ACCESS_DENIED;
    WCHAR *path = KeyOfValue(hwDeviceExtension, &lastComponent, TRUE, TRUE);

    if (path == NULL) return VP_INVALID_PARAMETER;
    if ((*(const ULONG *)(windowsData + W2K_ADAPTER_FLAGS) & W2K_ADAPTER_IS_PLUG_AND_PLAY) == 0 ||
        !ExnWideEqualCaseless(lastComponent, ExnWideLength(lastComponent), L"DefaultSettings.",
                              CONSTANT_LENGTH(L"DefaultSettings.")))
        status = RtlWriteRegistryValue(REGISTRY_ABSOLUTE, path, lastComponent, REG_BINARY_TYPE, valueData, valueLength);
    ExFreePool(path);
    return NT_SUCCESS(status) ? VP_NO_ERROR : VP_INVALID_PARAMETER;
}

static BOOLEAN StartsWith(const WCHAR *text, ULONG length, const WCHAR *prefix)
{
    ULONG prefixLength = ExnWideLength(prefix);
    return length >= prefixLength && ExnWideEqualCaseless(text, prefixLength, prefix, prefixLength);
}

/* What win32k.sys keeps in a display's key for that display alone: its mode,
   its place on the desktop, and a key for each monitor it has had
   ("Mon<eight digits>"). */
static BOOLEAN IsSettingOfOneDisplay(const WCHAR *valueName, ULONG length)
{
    return StartsWith(valueName, length, L"DefaultSettings.") || StartsWith(valueName, length, L"Attach.");
}
#define MONITOR_KEY_LENGTH              11
static BOOLEAN IsKeyOfOneMonitor(const WCHAR *keyName, ULONG length)
{
    return length == MONITOR_KEY_LENGTH && StartsWith(keyName, length, L"Mon");
}

/* The values and subkeys of one display's key, for another display. */
#define COPY_BUFFER_BYTES               0x1000
#define COPY_DEPTH                      8               /* keys within keys                         */
static void CopyDisplayKey(HANDLE from, HANDLE to, BOOLEAN isTopKey, ULONG depth)
{
    UCHAR *buffer = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, COPY_BUFFER_BYTES, DUALVIEW_POOL_TAG);
    ULONG index, needed;
    NTSTATUS status;

    if (buffer == NULL) return;
    for (index = 0;; index++) {
        KEY_VALUE_FULL_INFORMATION *value = (KEY_VALUE_FULL_INFORMATION *)buffer;
        UCHAR *large = NULL;
        UNICODE_STRING name;
        status = ZwEnumerateValueKey(from, index, KEY_VALUE_FULL_INFORMATION_CLASS, value, COPY_BUFFER_BYTES, &needed);
        if (status == STATUS_BUFFER_OVERFLOW_VALUE || status == STATUS_BUFFER_TOO_SMALL_VALUE) {
            large = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, needed, DUALVIEW_POOL_TAG);
            if (large == NULL) continue;
            value = (KEY_VALUE_FULL_INFORMATION *)large;
            status = ZwEnumerateValueKey(from, index, KEY_VALUE_FULL_INFORMATION_CLASS, value, needed, &needed);
        }
        if (NT_SUCCESS(status)) {
            name.Buffer = value->Name;
            name.Length = name.MaximumLength = (USHORT)value->NameLength;
            if (!isTopKey || !IsSettingOfOneDisplay(value->Name, value->NameLength / sizeof(WCHAR)))
                ZwSetValueKey(to, &name, value->TitleIndex, value->Type, (UCHAR *)value + value->DataOffset,
                              value->DataLength);
        }
        if (large != NULL) ExFreePool(large);
        else if (!NT_SUCCESS(status)) break;            /* no more                                  */
    }
    for (index = 0; depth != 0; index++) {
        KEY_BASIC_INFORMATION *subkey = (KEY_BASIC_INFORMATION *)buffer;
        OBJECT_ATTRIBUTES attributes;
        UNICODE_STRING name;
        HANDLE fromSubkey, toSubkey;
        if (!NT_SUCCESS(ZwEnumerateKey(from, index, KEY_BASIC_INFORMATION_CLASS, subkey, COPY_BUFFER_BYTES, &needed)))
            break;
        if (isTopKey && IsKeyOfOneMonitor(subkey->Name, subkey->NameLength / sizeof(WCHAR))) continue;
        name.Buffer = subkey->Name;
        name.Length = name.MaximumLength = (USHORT)subkey->NameLength;
        ExnInitializeAttributes(&attributes, &name, from);
        if (!NT_SUCCESS(ZwOpenKey(&fromSubkey, KEY_READ_ACCESS_RIGHTS, &attributes))) continue;
        ExnInitializeAttributes(&attributes, &name, to);
        if (NT_SUCCESS(ZwCreateKey(&toSubkey, KEY_ALL_ACCESS_RIGHTS, &attributes, 0, NULL, REG_OPTION_NON_VOLATILE_VALUE,
                                   NULL))) {
            CopyDisplayKey(fromSubkey, toSubkey, FALSE, depth - 1);
            ZwClose(toSubkey);
        }
        ZwClose(fromSubkey);
    }
    ExFreePool(buffer);
}

/* The view's key. A new one gets the values its adapter's key has -- what
   the driver's setup wrote, which may know of one display only. */
static NTSTATUS PrepareViewKey(const WCHAR *viewPath, const WCHAR *adapterPath)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    HANDLE viewKey, adapterKey;
    ULONG disposition = 0;
    NTSTATUS status;

    RtlInitUnicodeString(&name, viewPath);
    ExnInitializeAttributes(&attributes, &name, NULL);
    status = ZwCreateKey(&viewKey, KEY_ALL_ACCESS_RIGHTS, &attributes, 0, NULL, REG_OPTION_NON_VOLATILE_VALUE, &disposition);
    if (!NT_SUCCESS(status)) return status;
    if (disposition == REG_CREATED_NEW_KEY_VALUE && NT_SUCCESS(ExnOpenKey(&adapterKey, adapterPath, KEY_READ_ACCESS_RIGHTS))) {
        CopyDisplayKey(adapterKey, viewKey, TRUE, COPY_DEPTH);
        ZwClose(adapterKey);
    }
    ZwClose(viewKey);
    return STATUS_SUCCESS;
}

/* Whether a display is to be part of the desktop: Attach.ToDesktop, where
   win32k.sys reads it -- under the current hardware profile when the display
   has a key there, else in its own. */
static BOOLEAN IsAttachedInRegistry(const WCHAR *displayKey)
{
    static const WCHAR *const kRoots[] = { CONTROL_SET HARDWARE_PROFILE, CONTROL_SET };
    LONG service = displayKey == NULL ? -1
                 : ExnWideFindCaseless(displayKey, ExnWideLength(displayKey), SERVICES_COMPONENT);
    ULONG index, attached = 0;

    for (index = 0; service >= 0 && index < sizeof(kRoots) / sizeof(kRoots[0]); index++) {
        ULONG capacity = ExnWideLength(kRoots[index]) + ExnWideLength(displayKey + service) + 1, used = 0;
        WCHAR *path = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, capacity * sizeof(WCHAR), DUALVIEW_POOL_TAG);
        NTSTATUS status;
        HANDLE key;
        if (path == NULL) return FALSE;
        ExnAppendText(path, capacity, &used, kRoots[index], ExnWideLength(kRoots[index]));
        ExnAppendText(path, capacity, &used, displayKey + service, ExnWideLength(displayKey + service));
        status = ExnOpenKey(&key, path, KEY_READ_ACCESS_RIGHTS);
        ExFreePool(path);
        if (!NT_SUCCESS(status)) continue;
        ExnReadDword(key, L"Attach.ToDesktop", &attached);
        ZwClose(key);
        break;
    }
    return attached != 0;
}

/* The key of the display \Device\Video<number>, from the device map, in
   paged pool; NULL when there is no such display. */
static WCHAR *KeyOfDisplayNumber(HANDLE deviceMap, ULONG number)
{
    WCHAR name[NAME_CHARACTERS], *path = NULL;
    UNICODE_STRING valueName;
    ULONG needed = 0;
    UCHAR *information;

    NumberedName(name, VIDEO_DEVICE_NAME, number);
    RtlInitUnicodeString(&valueName, name);
    ZwQueryValueKey(deviceMap, &valueName, KEY_VALUE_PARTIAL_INFORMATION_CLASS, NULL, 0, &needed);
    if (needed == 0) return NULL;
    information = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, needed + sizeof(WCHAR), DUALVIEW_POOL_TAG);
    if (information == NULL) return NULL;
    /* KEY_VALUE_PARTIAL_INFORMATION: type at +4, length at +8, data at +12. */
    if (NT_SUCCESS(ZwQueryValueKey(deviceMap, &valueName, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information, needed,
                                   &needed)) &&
        *(ULONG *)(information + 4) == REG_SZ_TYPE) {
        ULONG bytes = *(ULONG *)(information + 8) & ~1UL;
        path = (WCHAR *)information;
        memmove(path, information + 12, bytes);
        path[bytes / sizeof(WCHAR)] = 0;
    } else {
        ExFreePool(information);
    }
    return path;
}

/* With no display attached in the registry -- the first start with a new
   adapter --, win32k.sys shows the desktop on the first one that is not a
   mirror driver's: whether that is the display with the key `displayKey`. */
static BOOLEAN IsFirstDisplayOfNone(const WCHAR *displayKey)
{
    BOOLEAN isFirst = FALSE, isAnyAttached = FALSE, hasFirst = FALSE;
    ULONG number, last = 0;
    HANDLE deviceMap;

    if (displayKey == NULL ||
        !NT_SUCCESS(ExnOpenKey(&deviceMap, L"\\Registry\\Machine\\Hardware\\DeviceMap\\Video", KEY_READ_ACCESS_RIGHTS)))
        return FALSE;
    ExnReadDword(deviceMap, L"MaxObjectNumber", &last);
    for (number = 0; number <= last && !isAnyAttached; number++) {
        WCHAR *path = KeyOfDisplayNumber(deviceMap, number);
        ULONG isMirror = 0;
        HANDLE key;
        if (path == NULL) continue;
        if (NT_SUCCESS(ExnOpenKey(&key, path, KEY_READ_ACCESS_RIGHTS))) {
            ExnReadDword(key, L"MirrorDriver", &isMirror);
            ZwClose(key);
        }
        if (isMirror == 0) {
            isAnyAttached = IsAttachedInRegistry(path);
            if (!hasFirst) isFirst = ExnWideEqualCaseless(path, ExnWideLength(path), displayKey, ExnWideLength(displayKey));
            hasFirst = TRUE;
        }
        ExFreePool(path);
    }
    ZwClose(deviceMap);
    return isFirst && !isAnyAttached;
}

/*============================================================================
 * The adapter's displays in a change of the desktop (exntos_displaychange.c
 * calls the routines for it, under win32k.sys's lock of all changes).
 *==========================================================================*/
static void NoteRequest(EXN_DISPLAY *display, ULONG ioControlCode, NTSTATUS status)
{
    if (ioControlCode == IOCTL_VIDEO_SET_CURRENT_MODE && NT_SUCCESS(status)) display->ShowsMode = TRUE;
    else if (ioControlCode == IOCTL_VIDEO_RESET_DEVICE) display->ShowsMode = FALSE;
}

/* What each display will be (WillBeAttached), when the desktop is as the
   registry says; TRUE when the adapter has to be divided anew for that. */
static BOOLEAN PlanDisplays(EXN_VIDEO_ADAPTER *adapter)
{
    EXN_DISPLAY *display = NULL;
    BOOLEAN isDifferent = g_isFirstDesktop;             /* as Windows XP: told once when Windows starts */
    while ((display = NextDisplay(adapter, display)) != NULL) {
        const WCHAR *displayKey = ExnVideoPortRegistryPathOf(display->HwDeviceExtension);
        display->WillBeAttached = IsAttachedInRegistry(displayKey) ||
                                  (display == &adapter->Display && IsFirstDisplayOfNone(displayKey));
        if (display->WillBeAttached != display->ShowsMode ||
            (adapter->HasToldAttached && display->WillBeAttached != display->ToldAttached)) isDifferent = TRUE;
    }
    return isDifferent;
}

/* IOCTL_VIDEO_SWITCH_DUALVIEW: every display's WillBeAttached. */
static void TellDisplays(EXN_VIDEO_ADAPTER *adapter)
{
    EXN_DISPLAY *display = NULL;
    EnterAdapter(adapter);
    adapter->HasToldAttached = TRUE;
    while ((display = NextDisplay(adapter, display)) != NULL) {
        ULONG attached = display->WillBeAttached;       /* buffered: the miniport's output buffer too */
        display->ToldAttached = display->WillBeAttached;
        CallMiniport(adapter, display->HwDeviceExtension, IOCTL_VIDEO_SWITCH_DUALVIEW, &attached, sizeof(attached),
                     &attached, 0, NULL);
    }
    LeaveAdapter(adapter);
}

/* The adapter for the displays with WillBeAttached: Windows XP's steps 1 to
   4 (exntos_displaychange.c). With none of them left, win32k.sys turns the
   former ones off itself. */
static void DivideAnew(EXN_VIDEO_ADAPTER *adapter)
{
    EXN_DISPLAY *display = NULL;
    BOOLEAN isAnyAttached = FALSE;

    while ((display = NextDisplay(adapter, display)) != NULL) {
        if (display->WillBeAttached) isAnyAttached = TRUE;
        if (adapter->LastDivision != g_changeNumber) display->HasShownMode = display->ShowsMode;
    }
    adapter->LastDivision = g_changeNumber;
    TellDisplays(adapter);
    adapter->Divisions++;
    while ((display = NextDisplay(adapter, display)) != NULL) ExnReadDisplayModesAgain(display->GraphicsDevice);
    while (isAnyAttached && (display = NextDisplay(adapter, display)) != NULL)
        if (display->ShowsMode) ExnTurnDisplayOff(display->GraphicsDevice);
}

/* The display with the registry key `displayKey` -- its own or the one under
   a hardware profile: the same from \Services\ on --; its adapter is
   counted as in use. */
static EXN_VIDEO_ADAPTER *FindDisplayByKey(const WCHAR *displayKey, EXN_DISPLAY **found)
{
    ULONG length = ExnWideLength(displayKey);
    LONG service = ExnWideFindCaseless(displayKey, length, SERVICES_COMPONENT);
    EXN_VIDEO_ADAPTER *adapter = NULL;

    if (service < 0) return NULL;
    while ((adapter = NextAdapter(adapter)) != NULL) {
        EXN_DISPLAY *display = NULL;
        while ((display = NextDisplay(adapter, display)) != NULL) {
            const WCHAR *path = ExnVideoPortRegistryPathOf(display->HwDeviceExtension);
            ULONG pathLength = path == NULL ? 0 : ExnWideLength(path);
            LONG pathService = path == NULL ? -1 : ExnWideFindCaseless(path, pathLength, SERVICES_COMPONENT);
            if (pathService < 0 || !ExnWideEqualCaseless(path + pathService, pathLength - (ULONG)pathService,
                                                         displayKey + service, length - (ULONG)service)) continue;
            *found = display;
            return adapter;
        }
    }
    return NULL;
}

BOOLEAN ExnDualViewHasAdapters(void) { return !IsListEmpty(&g_adapters); }

void ExnDualViewChangeBegins(BOOLEAN isFirst)
{
    EXN_VIDEO_ADAPTER *adapter = NULL;
    g_changeNumber++;
    g_isFirstDesktop = isFirst;
    while ((adapter = NextAdapter(adapter)) != NULL) {
        EXN_DISPLAY *display = NULL;
        while ((display = NextDisplay(adapter, display)) != NULL) {
            display->IsListed = FALSE;
            display->ThreadRefused = NULL;
        }
    }
}

/* A change for one display by its name, or a program's CreateDC for one: the
   other displays of the adapter stay as they are, so that it cannot be
   divided anew. Windows XP refuses both when they would add a display to
   those shown. The display's settings stay in the registry: it comes with
   the next change of the whole desktop. */
static void RefuseModeByName(EXN_DISPLAY *display, ULONG *isAttached)
{
    if (display->ShowsMode || (!ExnIsChangingDisplays() && display->ToldAttached)) return;
    display->ThreadRefused = KeGetCurrentThread();      /* until the next change begins */
    *isAttached = 0;
}

/* win32k.sys has come to a display, with the Attach.ToDesktop value it has
   read. For the whole desktop, it lists each display right before (its query
   for the display's physical device); for one by its name, it does not. */
void ExnDualViewDisplayAsked(const WCHAR *displayKey, ULONG *isAttached)
{
    EXN_DISPLAY *display;
    EXN_VIDEO_ADAPTER *adapter = FindDisplayByKey(displayKey, &display);

    if (adapter == NULL) return;
    if (!ExnIsChangingDisplays() || !display->IsListed) {
        RefuseModeByName(display, isAttached);
    } else if (adapter->LastChange != g_changeNumber) {     /* else it is back for the mirror drivers */
        adapter->LastChange = g_changeNumber;
        if (PlanDisplays(adapter)) DivideAnew(adapter);
    }
    display->IsListed = FALSE;
    ReleaseAdapter(adapter);
}

/* win32k.sys is about to set a display up: how often its adapter has been
   divided anew. */
ULONG ExnDualViewDisplaySetUp(const WCHAR *displayKey)
{
    EXN_DISPLAY *display, *other = NULL;
    EXN_VIDEO_ADAPTER *adapter = FindDisplayByKey(displayKey, &display);
    ULONG divisions;

    if (adapter == NULL) return 0;
    if (ExnIsChangingDisplays() && adapter->LastChange == g_changeNumber && !display->WillBeAttached) {
        /* No display of the desktop could be set up, and win32k.sys goes
           through all there are for any single one that can. */
        while ((other = NextDisplay(adapter, other)) != NULL) other->WillBeAttached = other == display;
        DivideAnew(adapter);
    }
    divisions = adapter->Divisions;
    ReleaseAdapter(adapter);
    return divisions;
}

/* The former desktop stays: its displays are told so before they are turned
   on again. */
void ExnDualViewChangeFailed(void)
{
    EXN_VIDEO_ADAPTER *adapter = NULL;
    while ((adapter = NextAdapter(adapter)) != NULL) {
        EXN_DISPLAY *display = NULL;
        if (adapter->LastDivision != g_changeNumber) continue;
        while ((display = NextDisplay(adapter, display)) != NULL) display->WillBeAttached = display->HasShownMode;
        TellDisplays(adapter);
        while ((display = NextDisplay(adapter, display)) != NULL) ExnReadDisplayModesAgain(display->GraphicsDevice);
    }
}

/* A request of win32k.sys's that a display must not get: a mode for one that
   RefuseModeByName has refused. */
static BOOLEAN IsRefused(const EXN_DISPLAY *display, ULONG ioControlCode)
{
    return ioControlCode == IOCTL_VIDEO_SET_CURRENT_MODE && display->ThreadRefused == KeGetCurrentThread();
}

/* win32k.sys's query for the physical device of a display. */
static BOOLEAN IsTargetDeviceQuery(const UCHAR *stack)
{
    return stack[STACK_MINOR_FUNCTION] == IRP_MN_QUERY_DEVICE_RELATIONS &&
           *(const ULONG *)(stack + STACK_RELATIONS_TYPE) == TARGET_DEVICE_RELATION;
}

/*============================================================================
 * Requests to a view.
 *==========================================================================*/
/* The adapter's own start-up -- videoprt.sys calls HwInitialize when the
   adapter is first opened --, for a view that is opened before the adapter. */
static BOOLEAN IsAdapterStarted(EXN_VIDEO_ADAPTER *adapter)
{
    OBJECT_NAME_INFORMATION *name;
    PVOID fileObject, deviceObject;
    ULONG length = 0;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    if (adapter->IsStarted) return TRUE;
    ObQueryNameString(adapter->FunctionalDevice, NULL, 0, &length);
    name = (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, length + sizeof(*name), DUALVIEW_POOL_TAG);
    if (name == NULL) return FALSE;
    if (NT_SUCCESS(ObQueryNameString(adapter->FunctionalDevice, name, length + sizeof(*name), &length)) &&
        name->Name.Length != 0) {
        status = IoGetDeviceObjectPointer(&name->Name, 0, &fileObject, &deviceObject);
        if (NT_SUCCESS(status)) ObfDereferenceObject(fileObject);
    }
    ExFreePool(name);
    /* Denied: someone has it open, so that it was started. */
    if (NT_SUCCESS(status) || status == STATUS_ACCESS_DENIED) adapter->IsStarted = TRUE;
    return adapter->IsStarted;
}

static NTSTATUS OpenView(EXN_VIDEO_ADAPTER *adapter, EXN_DISPLAY_VIEW *view, PVOID irp, const UCHAR *stack)
{
    const UCHAR *securityContext = *(const UCHAR *const *)(stack + STACK_SECURITY_CONTEXT);
    if (*((CHAR *)irp + IRP_REQUESTOR_MODE) == KERNEL_MODE && !view->IsOpened &&
        *(const ULONG *)(securityContext + SECURITY_CONTEXT_DESIRED_ACCESS) != FILE_READ_ATTRIBUTES_ACCESS) {
        if (!IsAdapterStarted(adapter)) return CompleteRequest(irp, STATUS_DEVICE_CONFIGURATION_ERROR_VALUE, 0);
        view->IsOpened = TRUE;
    }
    return CompleteRequest(irp, STATUS_SUCCESS, FILE_OPENED_INFORMATION);
}

/* A device control request of this file's own, answered before it returns. */
static NTSTATUS SendDeviceControl(PVOID deviceObject, ULONG ioControlCode, PVOID outputBuffer, ULONG outputLength)
{
    IO_STATUS_BLOCK ioStatus;
    NTSTATUS status;
    KEVENT done;
    PVOID irp;

    KeInitializeEvent(&done, NOTIFICATION_EVENT, FALSE);
    irp = IoBuildDeviceIoControlRequest(ioControlCode, deviceObject, NULL, 0, outputBuffer, outputLength, FALSE, &done,
                                        &ioStatus);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = IofCallDriver(deviceObject, irp);
    if (status == STATUS_PENDING_VALUE) {
        KeWaitForSingleObject(&done, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        status = ioStatus.Status;
    }
    return status;
}

/* The adapter's monitors, as videoprt.sys lists them, each in use or not as
   the miniport says for this view. */
static NTSTATUS ListMonitorsOfView(EXN_VIDEO_ADAPTER *adapter, EXN_DISPLAY_VIEW *view, VIDEO_MONITOR_DEVICE **monitors)
{
    VIDEO_MONITOR_DEVICE *monitor;
    NTSTATUS status = SendDeviceControl(adapter->FunctionalDevice, IOCTL_VIDEO_ENUM_MONITOR_PDO, monitors,
                                        sizeof(*monitors));
    if (!NT_SUCCESS(status) || *monitors == NULL) return status;
    EnterAdapter(adapter);
    for (monitor = *monitors; monitor->PhysicalDeviceObject != NULL; monitor++) {
        ULONG childId = monitor->HwId, isInUse = 0;
        if (NT_SUCCESS(CallMiniport(adapter, view->Display.HwDeviceExtension, IOCTL_VIDEO_GET_CHILD_STATE, &childId,
                                    sizeof(childId), &isInUse, sizeof(isInUse), NULL)))
            monitor->Flags = isInUse;
    }
    LeaveAdapter(adapter);
    return status;
}

static NTSTATUS ControlView(EXN_VIDEO_ADAPTER *adapter, EXN_DISPLAY_VIEW *view, PVOID irp, const UCHAR *stack,
                            DRIVER_DISPATCH windowsDispatch)
{
    PVOID buffer = *(PVOID *)((UCHAR *)irp + IRP_SYSTEM_BUFFER);        /* input and output */
    ULONG code = *(const ULONG *)(stack + STACK_IO_CONTROL_CODE);
    ULONG inputLength = *(const ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH);
    ULONG outputLength = *(const ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH);
    ULONG_PTR information = 0;
    NTSTATUS status;

    if (*((CHAR *)irp + IRP_REQUESTOR_MODE) != KERNEL_MODE) return CompleteRequest(irp, STATUS_ACCESS_DENIED, 0);

    switch (code) {
    case IOCTL_VIDEO_ENABLE_VDM:                    /* about the adapter as a whole */
    case IOCTL_VIDEO_DISABLE_VDM:
    case IOCTL_VIDEO_REGISTER_VDM:
    case IOCTL_VIDEO_SET_OUTPUT_DEVICE_POWER_STATE:
    case IOCTL_VIDEO_GET_OUTPUT_DEVICE_POWER_STATE:
    case IOCTL_VIDEO_SAVE_HARDWARE_STATE:
    case IOCTL_VIDEO_RESTORE_HARDWARE_STATE:
        return windowsDispatch(adapter->FunctionalDevice, irp);

    case IOCTL_VIDEO_SET_POWER_MANAGEMENT:
    case IOCTL_VIDEO_GET_POWER_MANAGEMENT:
        return CompleteRequest(irp, STATUS_SUCCESS, 0);

    case IOCTL_VIDEO_MONITOR_DEVICE:                /* Windows 2000's: is this a monitor that is a display? */
        return CompleteRequest(irp, STATUS_NOT_SUPPORTED_VALUE, 0);

    case IOCTL_VIDEO_ENUM_MONITOR_PDO:
        if (outputLength < sizeof(PVOID)) return CompleteRequest(irp, STATUS_BUFFER_TOO_SMALL_VALUE, 0);
        {
            VIDEO_MONITOR_DEVICE *monitors = NULL;
            status = ListMonitorsOfView(adapter, view, &monitors);
            if (!NT_SUCCESS(status)) return CompleteRequest(irp, status, 0);
            *(VIDEO_MONITOR_DEVICE **)buffer = monitors;
            return CompleteRequest(irp, status, sizeof(monitors));
        }

    case IOCTL_VIDEO_INIT_WIN32K_CALLBACKS:
        if (inputLength < sizeof(VIDEO_WIN32K_CALLBACKS) || outputLength < sizeof(VIDEO_WIN32K_CALLBACKS))
            return CompleteRequest(irp, STATUS_BUFFER_TOO_SMALL_VALUE, 0);
        /* videoprt.sys has the callout from the adapter's own request, and
           calls it about the adapter only. */
        view->Display.GraphicsDevice = ((VIDEO_WIN32K_CALLBACKS *)buffer)->GraphicsDevice;
        ((VIDEO_WIN32K_CALLBACKS *)buffer)->IsAcpiDevice = FALSE;
        ((VIDEO_WIN32K_CALLBACKS *)buffer)->PhysicalDeviceObject =
            *(PVOID *)(adapter->WindowsData + W2K_ADAPTER_PHYSICAL_DEVICE);
        return CompleteRequest(irp, STATUS_SUCCESS, sizeof(VIDEO_WIN32K_CALLBACKS));

    case IOCTL_VIDEO_IS_VGA_DEVICE:                 /* that is the adapter, if any */
        if (outputLength < sizeof(BOOLEAN)) return CompleteRequest(irp, STATUS_BUFFER_TOO_SMALL_VALUE, 0);
        *(BOOLEAN *)buffer = FALSE;
        return CompleteRequest(irp, STATUS_SUCCESS, sizeof(BOOLEAN));

    default:
        if (IsRefused(&view->Display, code)) return CompleteRequest(irp, STATUS_INVALID_DEVICE_STATE_VALUE, 0);
        EnterAdapter(adapter);
        status = CallMiniport(adapter, view->Display.HwDeviceExtension, code, buffer, inputLength, buffer, outputLength,
                              &information);
        NoteRequest(&view->Display, code, status);
        LeaveAdapter(adapter);
        return CompleteRequest(irp, status, information);
    }
}

/* A view is in no device stack of Plug and Play's. win32k.sys asks which
   device it is about, and finds the driver's key by the answer. */
static NTSTATUS PlugAndPlayView(EXN_VIDEO_ADAPTER *adapter, EXN_DISPLAY_VIEW *view, PVOID irp, const UCHAR *stack)
{
    PVOID physicalDevice = *(PVOID *)(adapter->WindowsData + W2K_ADAPTER_PHYSICAL_DEVICE);
    DEVICE_RELATIONS *relations;

    if (!IsTargetDeviceQuery(stack) || physicalDevice == NULL) return CompleteRequest(irp, STATUS_NOT_SUPPORTED_VALUE, 0);
    if (ExnIsChangingDisplays()) view->Display.IsListed = TRUE;
    relations = (DEVICE_RELATIONS *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(*relations), DUALVIEW_POOL_TAG);
    if (relations == NULL) return CompleteRequest(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    ObfReferenceObject(physicalDevice);
    relations->Count = 1;
    relations->Objects[0] = physicalDevice;
    return CompleteRequest(irp, STATUS_SUCCESS, (ULONG_PTR)relations);
}

static NTSTATUS DispatchViewRequest(EXN_DISPLAY_VIEW *view, PVOID irp, DRIVER_DISPATCH windowsDispatch)
{
    const UCHAR *stack = CurrentStackLocation(irp);
    EXN_VIDEO_ADAPTER *adapter;
    NTSTATUS status;

    if (stack[STACK_MAJOR_FUNCTION] == IRP_MJ_POWER) {
        PoStartNextPowerIrp(irp);
        return CompleteRequest(irp, *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS), 0);
    }
    if (stack[STACK_MAJOR_FUNCTION] == IRP_MJ_CLOSE) return CompleteRequest(irp, STATUS_SUCCESS, 0);

    adapter = ReferenceAdapterOfView(view);
    if (adapter == NULL) return CompleteRequest(irp, STATUS_DEVICE_DOES_NOT_EXIST_VALUE, 0);
    switch (stack[STACK_MAJOR_FUNCTION]) {
    case IRP_MJ_CREATE:         status = OpenView(adapter, view, irp, stack); break;
    case IRP_MJ_DEVICE_CONTROL: status = ControlView(adapter, view, irp, stack, windowsDispatch); break;
    default:                    status = PlugAndPlayView(adapter, view, irp, stack); break;
    }
    ReleaseAdapter(adapter);
    return status;
}

/*============================================================================
 * Views that go: with their adapter, or with a HwFindAdapter that failed.
 *==========================================================================*/
static void RemoveView(EXN_DISPLAY_VIEW *view)
{
    WCHAR name[NAME_CHARACTERS];
    UNICODE_STRING linkName;
    WCHAR *registryPath = view->RegistryPath;

    NumberedName(name, DISPLAY_LINK_NAME, view->DeviceNumber + 1);
    RtlInitUnicodeString(&linkName, name);
    IoDeleteSymbolicLink(&linkName);
    NumberedName(name, VIDEO_DEVICE_NAME, view->DeviceNumber);
    RtlDeleteRegistryValue(REGISTRY_DEVICEMAP, DEVICE_MAP_KEY, name);
    view->RegistryPath = NULL;
    if (registryPath != NULL) ExFreePool(registryPath);
    /* Its memory stays until the last handle to it is closed. */
    IoDeleteDevice(view->DeviceObject);
}

/* No request finds the adapter any more; when those inside have left, its
   views and its record go. */
static void RemoveAdapter(EXN_VIDEO_ADAPTER *adapter)
{
    LONGLONG interval = -10000;                         /* one millisecond, relative                */
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    adapter->IsLeaving = TRUE;
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    while (adapter->RequestsInside != 0) KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
    for (;;) {
        EXN_DISPLAY_VIEW *view = NULL;
        oldIrql = KfAcquireSpinLock(&g_recordsLock);
        if (!IsListEmpty(&adapter->Views)) {
            view = CONTAINING_RECORD(adapter->Views.Flink, EXN_DISPLAY_VIEW, Link);
            RemoveEntryList(&view->Link);
            view->Adapter = NULL;
        } else {
            RemoveEntryList(&adapter->Link);
        }
        KfReleaseSpinLock(&g_recordsLock, oldIrql);
        if (view == NULL) break;
        RemoveView(view);
    }
    ExFreePool(adapter);
}

/*============================================================================
 * The dispatch routine of a miniport with views.
 *==========================================================================*/
static NTSTATUS DispatchAdapterRequest(EXN_VIDEO_ADAPTER *adapter, PVOID deviceObject, PVOID irp,
                                       DRIVER_DISPATCH windowsDispatch)
{
    const UCHAR *stack = CurrentStackLocation(irp);
    ULONG code, desiredAccess;
    NTSTATUS status;

    switch (stack[STACK_MAJOR_FUNCTION]) {
    case IRP_MJ_CREATE:
        desiredAccess = *(const ULONG *)(*(const UCHAR *const *)(stack + STACK_SECURITY_CONTEXT) +
                                         SECURITY_CONTEXT_DESIRED_ACCESS);
        status = windowsDispatch(deviceObject, irp);
        if (NT_SUCCESS(status) && desiredAccess != FILE_READ_ATTRIBUTES_ACCESS) adapter->IsStarted = TRUE;
        return status;
    case IRP_MJ_DEVICE_CONTROL:
        code = *(const ULONG *)(stack + STACK_IO_CONTROL_CODE);
        if (*((CHAR *)irp + IRP_REQUESTOR_MODE) != KERNEL_MODE) return windowsDispatch(deviceObject, irp);
        if (IsRefused(&adapter->Display, code)) return CompleteRequest(irp, STATUS_INVALID_DEVICE_STATE_VALUE, 0);
        if (code == IOCTL_VIDEO_INIT_WIN32K_CALLBACKS &&
            *(const ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH) >= sizeof(VIDEO_WIN32K_CALLBACKS))
            adapter->Display.GraphicsDevice =
                (*(VIDEO_WIN32K_CALLBACKS **)((UCHAR *)irp + IRP_SYSTEM_BUFFER))->GraphicsDevice;
        status = windowsDispatch(deviceObject, irp);
        NoteRequest(&adapter->Display, code, status);
        return status;
    case IRP_MJ_PNP:
        if (IsTargetDeviceQuery(stack) && ExnIsChangingDisplays()) adapter->Display.IsListed = TRUE;
        return windowsDispatch(deviceObject, irp);
    default:
        return windowsDispatch(deviceObject, irp);
    }
}

static NTSTATUS __stdcall DispatchDisplayRequest(PVOID deviceObject, PVOID irp)
{
    const UCHAR *stack = CurrentStackLocation(irp);
    EXN_VIDEO_MINIPORT *miniport = FindMiniport(DriverObjectOf(deviceObject));
    EXN_DISPLAY_VIEW *view = ViewOfDevice(deviceObject);
    EXN_VIDEO_ADAPTER *adapter;
    DRIVER_DISPATCH windowsDispatch = NULL;
    NTSTATUS status;
    ULONG index;

    for (index = 0; miniport != NULL && index < TAKEN_MAJOR_FUNCTIONS; index++)
        if (kTakenMajorFunctions[index] == stack[STACK_MAJOR_FUNCTION]) windowsDispatch = miniport->WindowsDispatch[index];
    if (windowsDispatch == NULL) return CompleteRequest(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (view != NULL) return DispatchViewRequest(view, irp, windowsDispatch);

    /* The adapter itself is known by its data; a monitor's device object has
       its own in that place. */
    adapter = ReferenceAdapter(*(const UCHAR *const *)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION));
    if (adapter == NULL) {
        /* With HwChildDeviceExtensionSize set, Windows 2000 would take each
           monitor of the adapter for a display -- a plan Windows XP gave up
           for DualView. */
        if (stack[STACK_MAJOR_FUNCTION] == IRP_MJ_DEVICE_CONTROL &&
            *(const ULONG *)(stack + STACK_IO_CONTROL_CODE) == IOCTL_VIDEO_MONITOR_DEVICE)
            return CompleteRequest(irp, STATUS_NOT_SUPPORTED_VALUE, 0);
        return windowsDispatch(deviceObject, irp);
    }
    if (stack[STACK_MAJOR_FUNCTION] == IRP_MJ_PNP && stack[STACK_MINOR_FUNCTION] == IRP_MN_REMOVE_DEVICE) {
        ReleaseAdapter(adapter);
        RemoveAdapter(adapter);
        return windowsDispatch(deviceObject, irp);
    }
    status = DispatchAdapterRequest(adapter, deviceObject, irp, windowsDispatch);
    ReleaseAdapter(adapter);
    return status;
}

/* The driver object's entries videoprt.sys set lead through this file from
   now on. Any order will do: each entry serves the other devices as before. */
static void TakeDispatch(EXN_VIDEO_MINIPORT *miniport)
{
    DRIVER_DISPATCH *entries = (DRIVER_DISPATCH *)((UCHAR *)miniport->DriverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    ULONG index;
    if (miniport->IsDispatchTaken) return;
    for (index = 0; index < TAKEN_MAJOR_FUNCTIONS; index++)
        miniport->WindowsDispatch[index] = entries[kTakenMajorFunctions[index]];
    miniport->IsDispatchTaken = TRUE;
    for (index = 0; index < TAKEN_MAJOR_FUNCTIONS; index++)
        InterlockedExchange((volatile LONG *)&entries[kTakenMajorFunctions[index]], (LONG)(ULONG_PTR)DispatchDisplayRequest);
}

/*============================================================================
 * VideoPortCreateSecondaryDisplay (PASSIVE_LEVEL).
 *==========================================================================*/
static BOOLEAN IsBeingFound(const UCHAR *windowsData)
{
    BOOLEAN isBeingFound = FALSE;
    LIST_ENTRY *link;
    KIRQL oldIrql = KfAcquireSpinLock(&g_recordsLock);
    for (link = g_adaptersBeingFound.Flink; link != &g_adaptersBeingFound; link = link->Flink)
        if (CONTAINING_RECORD(link, EXN_ADAPTER_BEING_FOUND, Link)->WindowsData == windowsData) isBeingFound = TRUE;
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    return isBeingFound;
}

/* The path of the driver's next Device<k> key: the adapter's with another
   number. videoprt.sys gives an adapter the number its copy of the
   initialization data has and counts it up when HwFindAdapter has succeeded:
   while that runs, the number is still the adapter's own. */
static WCHAR *NextRegistryPath(EXN_VIDEO_MINIPORT *miniport, const UCHAR *windowsData, const WCHAR *adapterPath)
{
    ULONG length = ExnWideLength(adapterPath), capacity, used = 0;
    ULONG number = miniport->KeptData->StartingDeviceNumber + (IsBeingFound(windowsData) ? 1 : 0);
    WCHAR *path;

    while (length != 0 && adapterPath[length - 1] != '\\') length--;
    if (length == 0) return NULL;
    length--;                                           /* the service's key                        */
    capacity = length + NAME_CHARACTERS;
    path = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, capacity * sizeof(WCHAR), DUALVIEW_POOL_TAG);
    if (path == NULL) return NULL;
    ExnAppendText(path, capacity, &used, adapterPath, length);
    ExnAppendText(path, capacity, &used, DEVICE_KEY_PREFIX, CONSTANT_LENGTH(DEVICE_KEY_PREFIX));
    ExnAppendDecimal(path, capacity, &used, number);
    return path;
}

/* The device object, with the next free number: another adapter may be added
   at the same moment, and take it first. */
#define DEVICE_NUMBER_ATTEMPTS          64
static NTSTATUS CreateViewDevice(EXN_VIDEO_MINIPORT *miniport, PVOID *deviceObject, ULONG *deviceNumber)
{
    ULONG extensionBytes = W2K_ADAPTER_DATA_BYTES + miniport->InitializationData.HwDeviceExtensionSize, attempt;
    LONGLONG interval = -10000;                         /* one millisecond, relative                */
    WCHAR name[NAME_CHARACTERS];
    UNICODE_STRING deviceName;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    for (attempt = 0; attempt < DEVICE_NUMBER_ATTEMPTS; attempt++) {
        *deviceNumber = *g_videoPort.NextDeviceNumber;
        NumberedName(name, VIDEO_DEVICE_NAME, *deviceNumber);
        RtlInitUnicodeString(&deviceName, name);
        status = IoCreateDevice(miniport->DriverObject, extensionBytes, &deviceName, FILE_DEVICE_VIDEO, 0, TRUE,
                                deviceObject);
        if (status != STATUS_OBJECT_NAME_COLLISION_VALUE) break;
        KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
    }
    if (NT_SUCCESS(status)) InterlockedIncrement((volatile LONG *)g_videoPort.NextDeviceNumber);
    return status;
}

/* What every display has outside its device object: the link, and its line in
   the device map. */
static NTSTATUS PublishView(EXN_DISPLAY_VIEW *view)
{
    WCHAR deviceNameText[NAME_CHARACTERS], linkNameText[NAME_CHARACTERS];
    UNICODE_STRING deviceName, linkName;
    ULONG lastNumber;
    NTSTATUS status;

    NumberedName(deviceNameText, VIDEO_DEVICE_NAME, view->DeviceNumber);
    NumberedName(linkNameText, DISPLAY_LINK_NAME, view->DeviceNumber + 1);
    RtlInitUnicodeString(&deviceName, deviceNameText);
    RtlInitUnicodeString(&linkName, linkNameText);
    status = IoCreateSymbolicLink(&linkName, &deviceName);
    if (!NT_SUCCESS(status)) return status;
    status = RtlWriteRegistryValue(REGISTRY_DEVICEMAP, DEVICE_MAP_KEY, deviceNameText, REG_SZ_TYPE, view->RegistryPath,
                                   (ExnWideLength(view->RegistryPath) + 1) * sizeof(WCHAR));
    lastNumber = *g_videoPort.NextDeviceNumber - 1;     /* of any adapter's, not only of this view */
    if (NT_SUCCESS(status))
        status = RtlWriteRegistryValue(REGISTRY_DEVICEMAP, DEVICE_MAP_KEY, L"MaxObjectNumber", REG_DWORD_TYPE, &lastNumber,
                                       sizeof(lastNumber));
    if (!NT_SUCCESS(status)) {
        RtlDeleteRegistryValue(REGISTRY_DEVICEMAP, DEVICE_MAP_KEY, deviceNameText);
        IoDeleteSymbolicLink(&linkName);
    }
    return status;
}

/* The adapter's record, made with its first view. */
static EXN_VIDEO_ADAPTER *AdapterFor(EXN_VIDEO_MINIPORT *miniport, UCHAR *windowsData)
{
    EXN_VIDEO_ADAPTER *adapter = ReferenceAdapter(windowsData);
    KIRQL oldIrql;

    if (adapter != NULL) return adapter;
    adapter = (EXN_VIDEO_ADAPTER *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*adapter), DUALVIEW_POOL_TAG);
    if (adapter == NULL) return NULL;
    memset(adapter, 0, sizeof(*adapter));
    adapter->Miniport = miniport;
    adapter->WindowsData = windowsData;
    adapter->FunctionalDevice = *(PVOID *)(windowsData + W2K_ADAPTER_FUNCTIONAL_DEVICE);
    adapter->Display.HwDeviceExtension = windowsData + W2K_ADAPTER_DATA_BYTES;
    adapter->RequestsInside = 1;
    InitializeListHead(&adapter->Views);
    oldIrql = KfAcquireSpinLock(&g_recordsLock);
    InsertTailList(&g_adapters, &adapter->Link);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    return adapter;
}

/* An adapter whose first view could not be made has none and needs no
   record. */
static void ReleaseAdapterWithoutViews(EXN_VIDEO_ADAPTER *adapter)
{
    BOOLEAN hasViews = !IsListEmpty(&adapter->Views);
    ReleaseAdapter(adapter);
    if (!hasViews) RemoveAdapter(adapter);
}

ULONG __stdcall ExnVideoPortCreateSecondaryDisplay(PVOID hwDeviceExtension, PVOID *secondaryDeviceExtension, ULONG flags)
{
    UCHAR *windowsData = ExnVideoPortAdapterDataOf(hwDeviceExtension);
    EXN_VIDEO_MINIPORT *miniport = NULL;
    EXN_VIDEO_ADAPTER *adapter;
    EXN_DISPLAY_VIEW *view;
    PVOID deviceObject;
    ULONG deviceNumber, *deviceFlags;
    const WCHAR *adapterPath;
    WCHAR *registryPath;
    NTSTATUS status;
    KIRQL oldIrql;

    (void)flags;                                        /* see WHAT IS DIFFERENT                    */
    if (windowsData != NULL && g_videoPort.IsKnown)
        miniport = FindMiniport(DriverObjectOf(*(PVOID *)(windowsData + W2K_ADAPTER_FUNCTIONAL_DEVICE)));
    if (miniport == NULL || miniport->KeptData == NULL) return (ULONG)STATUS_NOT_SUPPORTED_VALUE;

    adapter = AdapterFor(miniport, windowsData);
    if (adapter == NULL) return (ULONG)STATUS_INSUFFICIENT_RESOURCES;
    adapterPath = ExnVideoPortRegistryPathOf(adapter->Display.HwDeviceExtension);
    registryPath = adapterPath == NULL ? NULL : NextRegistryPath(miniport, windowsData, adapterPath);
    status = registryPath == NULL ? STATUS_INSUFFICIENT_RESOURCES : PrepareViewKey(registryPath, adapterPath);
    if (NT_SUCCESS(status)) status = CreateViewDevice(miniport, &deviceObject, &deviceNumber);
    if (!NT_SUCCESS(status)) {
        if (registryPath != NULL) ExFreePool(registryPath);
        ReleaseAdapterWithoutViews(adapter);
        return (ULONG)status;
    }

    view = *(EXN_DISPLAY_VIEW **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);     /* zeroed */
    view->WindowsData = windowsData;
    view->DeviceObject = deviceObject;
    view->DeviceNumber = deviceNumber;
    view->RegistryPath = registryPath;
    view->Display.HwDeviceExtension = HwDeviceExtensionOf(view);
    view->Signature = VIEW_SIGNATURE;
    status = PublishView(view);
    if (!NT_SUCCESS(status)) {
        ExFreePool(registryPath);
        IoDeleteDevice(deviceObject);
        ReleaseAdapterWithoutViews(adapter);
        return (ULONG)status;
    }

    TakeDispatch(miniport);
    oldIrql = KfAcquireSpinLock(&g_recordsLock);
    view->Adapter = adapter;
    InsertTailList(&adapter->Views, &view->Link);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    InterlockedIncrement((volatile LONG *)&miniport->KeptData->StartingDeviceNumber);
    deviceFlags = (ULONG *)((UCHAR *)deviceObject + DEVICE_OBJECT_FLAGS);
    *deviceFlags = (*deviceFlags | DO_BUFFERED_IO | DO_POWER_PAGABLE) & ~(DO_POWER_INRUSH | DO_DEVICE_INITIALIZING);
    *secondaryDeviceExtension = view->Display.HwDeviceExtension;
    ReleaseAdapter(adapter);
    return VP_NO_ERROR;
}

BOOLEAN ExnDualViewAvailable(void) { return g_videoPort.IsKnown && ExnVideoPortLayoutKnown(); }

/*============================================================================
 * A miniport built for Windows XP starts.
 *==========================================================================*/
/* The configuration information's VideoPortGetProcAddress: Windows 2000's
   names -- with Windows XP's routine where that is another one --, then the
   names only Windows XP has. */
static PVOID __stdcall GetVideoPortRoutine(PVOID hwDeviceExtension, const char *functionName)
{
    PVOID routine = g_videoPort.GetProcAddress(hwDeviceExtension, functionName);
    ULONG index;
    if (routine == NULL) return ExnFindPublishedRoutine("videoprt.sys", functionName);
    for (index = 0; index < XP_ROUTINES; index++)
        if (routine == g_xpRoutines[index].WindowsRoutine) return g_xpRoutines[index].XpRoutine;
    return routine;
}

/* What videoprt.sys calls as the miniport's HwFindAdapter. */
static ULONG __stdcall FindAdapter(PVOID hwDeviceExtension, PVOID hwContext, WCHAR *argumentString, UCHAR *configInfo,
                                   UCHAR *again)
{
    UCHAR *windowsData = ExnVideoPortAdapterDataOf(hwDeviceExtension);
    VIDEO_GET_PROC_ADDRESS *getProcAddress = (VIDEO_GET_PROC_ADDRESS *)(configInfo + CONFIG_INFO_GET_PROC_ADDRESS);
    EXN_VIDEO_MINIPORT *miniport = NULL;
    EXN_ADAPTER_BEING_FOUND beingFound;
    EXN_VIDEO_ADAPTER *adapter;
    ULONG status;
    KIRQL oldIrql;

    if (windowsData != NULL) miniport = FindMiniport(DriverObjectOf(*(PVOID *)(windowsData + W2K_ADAPTER_FUNCTIONAL_DEVICE)));
    if (miniport == NULL) return VP_DEV_NOT_EXIST;      /* cannot be: this is that miniport's device */
    if (*getProcAddress != NULL && *getProcAddress != GetVideoPortRoutine) {
        g_videoPort.GetProcAddress = *getProcAddress;   /* the same for every adapter               */
        *getProcAddress = GetVideoPortRoutine;
    }
    beingFound.WindowsData = windowsData;
    oldIrql = KfAcquireSpinLock(&g_recordsLock);
    InsertTailList(&g_adaptersBeingFound, &beingFound.Link);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);

    status = ((HW_FIND_ADAPTER)miniport->InitializationData.HwFindAdapter)(hwDeviceExtension, hwContext, argumentString,
                                                                           configInfo, again);

    oldIrql = KfAcquireSpinLock(&g_recordsLock);
    RemoveEntryList(&beingFound.Link);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    if (status != VP_NO_ERROR && (adapter = ReferenceAdapter(windowsData)) != NULL) {
        ReleaseAdapter(adapter);
        RemoveAdapter(adapter);
    }
    return status;
}

static void __stdcall UnloadMiniport(PVOID driverObject)
{
    EXN_VIDEO_MINIPORT *miniport = FindMiniport(driverObject);
    KIRQL oldIrql;
    if (miniport == NULL) return;
    if (miniport->WindowsUnload != NULL) miniport->WindowsUnload(driverObject);
    oldIrql = KfAcquireSpinLock(&g_recordsLock);
    RemoveEntryList(&miniport->Link);
    KfReleaseSpinLock(&g_recordsLock, oldIrql);
    ExFreePool(miniport);
}

/* videoprt.sys's copy of the initialization data, where it keeps it with the
   driver object. */
static VIDEO_HW_INITIALIZATION_DATA *KeptInitializationData(PVOID driverObject, const VIDEO_HW_INITIALIZATION_DATA *given)
{
    UCHAR *extension = (UCHAR *)IoGetDriverObjectExtension(driverObject, driverObject);
    const UCHAR *left = (const UCHAR *)given, *right;
    ULONG index;
    if (extension == NULL) return NULL;
    right = extension + W2K_KEPT_INITIALIZATION_DATA;
    for (index = 0; index < W2K_INITIALIZATION_DATA_BYTES; index++)
        if (left[index] != right[index]) return NULL;
    return (VIDEO_HW_INITIALIZATION_DATA *)(extension + W2K_KEPT_INITIALIZATION_DATA);
}

/* Windows XP's VideoPortInitialize over Windows 2000's. */
static ULONG __stdcall InitializeMiniport(PVOID driverObject, PVOID registryPath,
                                          VIDEO_HW_INITIALIZATION_DATA *hwInitializationData, PVOID hwContext)
{
    DRIVER_UNLOAD_ROUTINE *unload = (DRIVER_UNLOAD_ROUTINE *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD);
    ULONG bytes = hwInitializationData->HwInitDataSize, status;
    EXN_VIDEO_MINIPORT *miniport = FindMiniport(driverObject);
    VIDEO_HW_INITIALIZATION_DATA given;
    BOOLEAN isNew = miniport == NULL, wasTaken;
    KIRQL oldIrql;

    if (bytes > XP_INITIALIZATION_DATA_BYTES || hwInitializationData->HwFindAdapter == NULL)
        return g_videoPort.Initialize(driverObject, registryPath, hwInitializationData, hwContext);     /* its refusal */
    if (!isNew && *unload != UnloadMiniport) {
        /* the record of a driver whose DriverEntry failed after this call */
        miniport->IsDispatchTaken = FALSE;
        miniport->WindowsUnload = NULL;
    }
    if (isNew) {
        miniport = (EXN_VIDEO_MINIPORT *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*miniport), DUALVIEW_POOL_TAG);
        if (miniport == NULL) return (ULONG)STATUS_INSUFFICIENT_RESOURCES;
        memset(miniport, 0, sizeof(*miniport));
        miniport->DriverObject = driverObject;
        oldIrql = KfAcquireSpinLock(&g_recordsLock);
        InsertTailList(&g_miniports, &miniport->Link);
        KfReleaseSpinLock(&g_recordsLock, oldIrql);
    }
    memset(&miniport->InitializationData, 0, sizeof(miniport->InitializationData));
    memcpy(&miniport->InitializationData, hwInitializationData, bytes);

    memcpy(&given, &miniport->InitializationData, sizeof(given));
    if (given.HwInitDataSize > W2K_INITIALIZATION_DATA_BYTES) given.HwInitDataSize = W2K_INITIALIZATION_DATA_BYTES;
    given.HwFindAdapter = (PVOID)FindAdapter;
    status = g_videoPort.Initialize(driverObject, registryPath, &given, hwContext);
    if (status != VP_NO_ERROR) {
        if (isNew) {
            oldIrql = KfAcquireSpinLock(&g_recordsLock);
            RemoveEntryList(&miniport->Link);
            KfReleaseSpinLock(&g_recordsLock, oldIrql);
            ExFreePool(miniport);
        }
        return status;
    }
    miniport->KeptData = KeptInitializationData(driverObject, &given);
    if (*unload != UnloadMiniport) {
        miniport->WindowsUnload = *unload;
        *unload = UnloadMiniport;
    }
    /* videoprt.sys has just set the dispatch entries (again). */
    wasTaken = miniport->IsDispatchTaken;
    miniport->IsDispatchTaken = FALSE;
    if (wasTaken || miniport->InitializationData.HwChildDeviceExtensionSize != 0) TakeDispatch(miniport);
    return status;
}

/* One driver image the kernel has loaded (exntos_imports.c): a display
   miniport that imports a name only Windows XP's videoprt.sys has. */
ULONG ExnBindXpVideoMiniport(PVOID imageBase, ULONG imageSize)
{
    if (!g_videoPort.IsKnown || !ExnImageImports(imageBase, imageSize, (PVOID)g_videoPort.Initialize) ||
        !ExnImageImportsPublishedName(imageBase, imageSize, "videoprt.sys")) return 0;
    return ExnReplaceImports(imageBase, imageSize, g_xpRoutines, XP_ROUTINES);
}

/*============================================================================
 * The running videoprt.sys's layout, from its own code (videoprt.sys
 * 5.0.2195.6655's addresses are given for the reader).
 *==========================================================================*/
#define ANY EXN_ANY_BYTE
/* VideoPortInitialize (18894): the size it accepts; the dispatch routine set
   for IRP_MJ_CREATE, IRP_MJ_CLOSE and IRP_MJ_DEVICE_CONTROL; AddDevice; the
   Plug and Play and power dispatch routines; the copy of the initialization
   data at +8 of the driver object extension. */
static const USHORT kInitDataLimit[]    = { 0x83,0x3E,0x50, 0x0F,0x87 };                                     /* cmp [esi], 50h; ja        */
static const USHORT kSetDispatch[]      = { 0xB8,ANY,ANY,ANY,ANY, 0x89,0x43,0x70, 0x89,0x43,0x38, 0x89,0x43,0x40 };
static const USHORT kSetAddDevice[]     = { 0x8B,0x43,0x18, 0x53, 0x53, 0xC7,0x40,0x04,ANY,ANY,ANY,ANY };    /* mov [eax+4], AddDevice    */
static const USHORT kSetPnpAndPower[]   = { 0xC7,0x83,0xA4,0x00,0x00,0x00,ANY,ANY,ANY,ANY, 0xC7,0x83,0x90,0x00,0x00,0x00 };
static const USHORT kKeepInitData[]     = { 0x6A,0x14, 0x8D,0x78,0x08, 0x59, 0x33,0xC0, 0xF3,0xA5 };         /* 14h dwords to [eax+8]     */
/* AddDevice (18750): the extension's size; the count of device objects; the
   physical device object; the Plug and Play flag. */
static const USHORT kExtensionSize[]    = { 0x8B,0x47,0x20, 0x05,0x28,0x02,0x00,0x00, 0x50 };                /* [edi+20h] + 228h          */
static const USHORT kCountDevice[]      = { 0xFF,0x05,ANY,ANY,ANY,ANY, 0x8B,0x70,0x28 };                     /* inc [NextDeviceNumber]    */
static const USHORT kKeepPhysicalDevice[] = { 0x89,0x46,0x58 };                                              /* mov [esi+58h], eax        */
static const USHORT kSetPlugAndPlay[]   = { 0xC7,0x86,0xD4,0x01,0x00,0x00,0x01,0x00,0x00,0x00 };             /* mov [esi+1D4h], 1         */
/* The routine AddDevice makes the device object with (18816): the number in
   its name, the pointer to its own data, itself, its mutex. */
static const USHORT kNameWithNumber[]   = { 0xFF,0x35,ANY,ANY,ANY,ANY, 0x68,ANY,ANY,ANY,ANY, 0xE8 };         /* push [NextDeviceNumber]   */
static const USHORT kOwnData[]          = { 0x89,0x88,0xA8,0x01,0x00,0x00, 0x89,0x00 };                      /* mov [eax], eax            */
static const USHORT kOwnDeviceAndMutex[] = { 0x89,0x48,0x54, 0x83,0xC0,0x30, 0x50, 0xFF,0x15 };              /* +54h; KeInitializeMutex(+30h) */
/* The dispatch routine (1734C): the adapter's data and mutex, the requestor's
   mode, HwStartIO's request. */
static const USHORT kDispatchLock[]     = { 0x8D,0x47,0x30, 0x51, 0x51, 0x50 };                              /* lea eax, [edi+30h]        */
static const USHORT kKeepRequestorMode[] = { 0x8A,0x40,0x20, 0x88,0x47,0x08 };                               /* mov [edi+8], al           */
static const USHORT kStartIo[]          = { 0xFF,0x77,0x04, 0xFF,0x53,0x78 };                                /* push [edi+4]; call [ebx+78h] */
#undef ANY
#define INITIALIZE_CODE_BYTES           0x198
#define ADD_DEVICE_CODE_BYTES           0xB0
#define CREATE_DEVICE_CODE_BYTES        0x80
#define DISPATCH_CODE_BYTES             0x550

static BOOLEAN IsCreateAdapterDevice(const EXN_CODE_IMAGE *image, const UCHAR *routine)
{
    return ExnHasSequence(image, routine, CREATE_DEVICE_CODE_BYTES, EXN_SEQUENCE(kNameWithNumber)) &&
           ExnHasSequence(image, routine, CREATE_DEVICE_CODE_BYTES, EXN_SEQUENCE(kOwnData)) &&
           ExnHasSequence(image, routine, CREATE_DEVICE_CODE_BYTES, EXN_SEQUENCE(kOwnDeviceAndMutex));
}

void ExnLearnDualViewLayout(const EXN_CODE_IMAGE *library, EXN_LIBRARY_EXPORT_LOOKUP exportOf)
{
    static const struct {
        const char *Name;
        PVOID       XpRoutine;
    } kXpRoutines[XP_ROUTINES] = {
        { "VideoPortInitialize",            (PVOID)InitializeMiniport },
        { "VideoPortGetRegistryParameters", (PVOID)GetRegistryParameters },
        { "VideoPortSetRegistryParameters", (PVOID)SetRegistryParameters },
        { "VideoPortCompleteDma",           (PVOID)ExnVideoPortCompleteDma },
    };
    const UCHAR *initialize = (const UCHAR *)exportOf("VideoPortInitialize");
    const UCHAR *dispatch, *addDevice, *createDevice;
    UCHAR *counter;
    ULONG index;

    g_videoPort.IsKnown = FALSE;
    if (!ExnHasSequence(library, initialize, INITIALIZE_CODE_BYTES, EXN_SEQUENCE(kInitDataLimit)) ||
        !ExnHasSequence(library, initialize, INITIALIZE_CODE_BYTES, EXN_SEQUENCE(kSetPnpAndPower)) ||
        !ExnHasSequence(library, initialize, INITIALIZE_CODE_BYTES, EXN_SEQUENCE(kKeepInitData))) return;
    dispatch = ExnAddressInSequence(library, initialize, INITIALIZE_CODE_BYTES, EXN_SEQUENCE(kSetDispatch), 1);
    addDevice = ExnAddressInSequence(library, initialize, INITIALIZE_CODE_BYTES, EXN_SEQUENCE(kSetAddDevice), 8);
    if (!ExnHasSequence(library, dispatch, DISPATCH_CODE_BYTES, EXN_SEQUENCE(kDispatchLock)) ||
        !ExnHasSequence(library, dispatch, DISPATCH_CODE_BYTES, EXN_SEQUENCE(kKeepRequestorMode)) ||
        !ExnHasSequence(library, dispatch, DISPATCH_CODE_BYTES, EXN_SEQUENCE(kStartIo)) ||
        !ExnHasSequence(library, addDevice, ADD_DEVICE_CODE_BYTES, EXN_SEQUENCE(kExtensionSize)) ||
        !ExnHasSequence(library, addDevice, ADD_DEVICE_CODE_BYTES, EXN_SEQUENCE(kKeepPhysicalDevice)) ||
        !ExnHasSequence(library, addDevice, ADD_DEVICE_CODE_BYTES, EXN_SEQUENCE(kSetPlugAndPlay))) return;
    createDevice = ExnFindCalledRoutine(library, addDevice, ADD_DEVICE_CODE_BYTES, IsCreateAdapterDevice);
    counter = ExnAddressInSequence(library, addDevice, ADD_DEVICE_CODE_BYTES, EXN_SEQUENCE(kCountDevice), 2);
    if (createDevice == NULL || counter == NULL ||
        counter != ExnAddressInSequence(library, createDevice, CREATE_DEVICE_CODE_BYTES, EXN_SEQUENCE(kNameWithNumber), 2))
        return;
    for (index = 0; index < XP_ROUTINES; index++) {
        g_xpRoutines[index].WindowsRoutine = exportOf(kXpRoutines[index].Name);
        g_xpRoutines[index].XpRoutine = kXpRoutines[index].XpRoutine;
        if (g_xpRoutines[index].WindowsRoutine == NULL) return;
    }
    g_videoPort.NextDeviceNumber = (ULONG *)counter;
    g_videoPort.Initialize = (VIDEO_PORT_INITIALIZE)initialize;
    g_videoPort.IsKnown = TRUE;
}
