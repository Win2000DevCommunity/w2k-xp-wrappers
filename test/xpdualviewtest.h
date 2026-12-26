/*===========================================================================
  xpdualviewtest.h -- what the test display miniport (XPDVP.SYS,
                      test/xpdualviewtest_driver.c) and its test program
                      (XPDVT.EXE, test/xpdualviewtest.c) share: the switches
                      the miniport reads in its registry key, and what it
                      reports there.

  Included after excore.h (the program) or exntos.h (the driver).
===========================================================================*/
#ifndef XPDUALVIEWTEST_H
#define XPDUALVIEWTEST_H

/* The adapter: QEMU's bochs-display, a frame buffer with the Bochs graphics
   adapter's registers. A second one in the same machine is the test
   adapter's second output, when there is one. */
#define TEST_VENDOR_ID              0x1234
#define TEST_DEVICE_ID              0x1111

#define TEST_DISPLAYS_MAXIMUM       4               /* the adapter's own and up to three views   */

/* REG_DWORD values of the adapter's Device0 key, read by HwFindAdapter. */
#define TEST_VALUE_VIEWS            L"Views"        /* how many to create (1 when missing)       */
#define TEST_VALUE_FAIL             L"FailAfterView"    /* HwFindAdapter fails after having done so */
#define TEST_VALUE_LATE             L"CreateLate"   /* the views from HwInitialize instead       */
#define TEST_VALUE_REMOVABLE        L"RemovableViews"   /* created with VIDEO_DUALVIEW_REMOVABLE: Windows XP
                                                           lets no such view be the primary display */
/* Two REG_DWORD values there, read before every mode is set: bit n: the
   adapter's own display, or a view, refuses its mode n. A display must take
   the mode it has had: win32k.sys tries that until it is taken. */
#define TEST_VALUE_REFUSE_ADAPTER   L"RefuseModes"
#define TEST_VALUE_REFUSE_VIEWS     L"RefuseModesOfViews"
/* A value the program puts into the adapter's Device0 key and expects in a
   view's new one, and one that belongs to a single display and must not
   appear there. */
#define TEST_VALUE_COPIED           L"CopiedToViews"
#define TEST_VALUE_NOT_COPIED       L"DefaultSettings.TestOnly"

/* What the test's own display driver (XPDVD.DLL, test/xpdualviewtest_display.c)
   tells the miniport: that it was asked to draw on a screen that is off; how
   often it was asked to draw at all (a ULONG, when an instance of it ends). */
#define IOCTL_TEST_DRAWN_WHILE_OFF  0x00232400UL    /* CTL_CODE(FILE_DEVICE_VIDEO, 0x900, ...)   */
#define IOCTL_TEST_DRAWING_CALLS    0x00232404UL

/* What the miniport writes with VideoPortSetRegistryParameters (REG_BINARY). */
#define TEST_REPORT_ADAPTER         L"TestAdapter"  /* TEST_ADAPTER_REPORT, the adapter's key    */
#define TEST_REPORT_DISPLAY         L"TestDisplay"  /* TEST_DISPLAY_REPORT, each display's key   */

/* The names HwFindAdapter asks VideoPortGetProcAddress for: bit n of
   RoutinesFound is the n-th. */
#define TEST_ROUTINE_NAMES                                                     \
    "VideoPortQueryServices", "VideoPortCreateSecondaryDisplay",               \
    "VideoPortFlushRegistry", "VideoPortCreateEvent", "VideoPortAllocatePool", \
    "VideoPortGetDmaAdapter", "VideoPortNoSuchRoutine"
#define TEST_ROUTINES_EXPECTED      0x3F

/* The identifier of display n's monitor. */
#define TEST_MONITOR_IDENTIFIER(display)    (0x100 + (display))

#define TEST_LOG_ENTRIES            128
typedef struct _TEST_LOG_ENTRY {
    unsigned long  IoControlCode;
    unsigned short Display;                         /* 0: the adapter's own                      */
    unsigned short Argument;                        /* SWITCH_DUALVIEW: attached; SET_CURRENT_MODE: the mode */
} TEST_LOG_ENTRY;

typedef struct _TEST_ADAPTER_REPORT {
    unsigned long  InitializationStatus;            /* VideoPortInitialize with Windows XP's structure */
    unsigned long  ConfigurationLength;             /* VIDEO_PORT_CONFIG_INFO.Length             */
    unsigned long  RoutinesFound;
    unsigned long  FindAdapterCalls;
    unsigned long  InitializeCalls;
    unsigned long  Views;                           /* created                                   */
    unsigned long  CreateStatus[TEST_DISPLAYS_MAXIMUM];
    unsigned long  HasSecondOutput;                 /* the second bochs-display                  */
    unsigned long  ViewValueIsOwn;                  /* a value set for a view: read back for it, not there for the adapter */
    unsigned long  SubkeyValueWorks;                /* "TestSubkey\\Value"                       */
    unsigned long  DeviceExists;                    /* VideoPortCheckForDeviceExistence: this one, and not another */
    unsigned long  DmaAdapterWorks;                 /* a common buffer allocated and freed       */
    unsigned long  TransferStatus;                  /* VideoPortStartDma's answer                */
    unsigned long  TransferWorks;                   /* its list is that of the buffer, byte for byte */
    unsigned long  Version[4];                      /* VideoPortGetVersion: major, minor, build, service pack */
    /* VideoPortGetAssociatedDeviceID for every device object of the miniport,
       when a mode is set: bit n: monitor n's identifier was given; how many
       had none (the adapter's own and the views'). */
    unsigned long  MonitorsIdentified;
    unsigned long  DevicesNotIdentified;
    /* What must not happen: a mode set after IOCTL_VIDEO_SWITCH_DUALVIEW
       while a display still has the mode it had before; one set for a
       display that is not part of the desktop; a display turned off that is
       off already; one drawn on that is off (IOCTL_TEST_DRAWN_WHILE_OFF). */
    unsigned long  ModesSetTooEarly;
    unsigned long  ModesSetForDetached;
    unsigned long  ResetsWhileOff;
    unsigned long  DrawnWhileOff;
    unsigned long  DrawingCalls;                    /* IOCTL_TEST_DRAWING_CALLS, all together    */
    unsigned long  LogCount;                        /* requests logged; the last are in Log      */
    TEST_LOG_ENTRY Log[TEST_LOG_ENTRIES];
} TEST_ADAPTER_REPORT;

typedef struct _TEST_DISPLAY_REPORT {
    unsigned long Display;
    unsigned long SwitchCalls;                      /* IOCTL_VIDEO_SWITCH_DUALVIEW               */
    unsigned long LastAttached;
    unsigned long SetModeCalls;
    unsigned long LastMode;
    unsigned long Width;                            /* 0: no mode set                            */
    unsigned long Height;
    unsigned long BitsPerPixel;
    unsigned long ResetCalls;
    unsigned long MapCalls;
    unsigned long UnmapCalls;
    unsigned long FrameBufferPhysical;              /* of the last MAP_VIDEO_MEMORY              */
    unsigned long FrameBufferLength;
    unsigned long ChildStateCalls;                  /* not in the log: Windows 2000 makes many   */
    unsigned long RefusedModes;
    unsigned long OtherRequests;                    /* answered ERROR_INVALID_FUNCTION           */
    unsigned long LastOtherRequest;
} TEST_DISPLAY_REPORT;

/* The modes: every display has the common ones; the second list is only the
   adapter's own, the third only the views'. All 32 bits per pixel but the
   last common one. */
#define TEST_COMMON_MODES           { 640, 480, 32 }, { 800, 600, 32 }, { 1024, 768, 32 }, { 800, 600, 16 }
#define TEST_ADAPTER_MODES          { 1280, 1024, 32 }
#define TEST_VIEW_MODES             { 1152, 864, 32 }, { 720, 576, 32 }

#endif /* XPDUALVIEWTEST_H */
