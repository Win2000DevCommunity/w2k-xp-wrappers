/*===========================================================================
  xppaneltest.h -- what the test of a notebook panel's brightness
                   (XPPANEL.EXE, test/xppaneltest.c) shares with its two
                   drivers: the display miniport whose adapter has the panel
                   (XPPNLD.SYS, test/xppaneltest_display.c) and the probe that
                   asks the panel itself (XPPNLK.SYS, test/xppaneltest_probe.c).

  Included after excore.h (the program) or exntos.h (the drivers).
===========================================================================*/
#ifndef XPPANELTEST_H
#define XPPANELTEST_H

#define PANEL_DISPLAY_SERVICE       L"XpPanelDisplay"
#define PANEL_PROBE_SERVICE         L"XpPanelProbe"
#define PANEL_PROBE_DEVICE_NAME     L"\\Device\\XpPanelProbe"
#define PANEL_PROBE_LINK_NAME       L"\\DosDevices\\XpPanelProbe"

/* The panel as test/xppaneltest.asl describes it. */
#define PANEL_IDENTIFIER            0x0110UL
#define PANEL_LEVEL_ON_MAINS        80              /* what the maker recommends */
#define PANEL_LEVEL_ON_BATTERY      40
#define PANEL_LEVEL_OF_FIRMWARE     55              /* before anybody has set it */
#define PANEL_LEVELS                10              /* 10, 20 ... 100            */
#define PANEL_LEVEL(index)          (10 * ((index) + 1))

/* A method's name as ACPI's requests have it. */
#define PANEL_METHOD(a, b, c, d)    ((unsigned long)(a) | (unsigned long)(b) << 8 | (unsigned long)(c) << 16 | \
                                     (unsigned long)(d) << 24)
#define PANEL_METHOD_SET_LEVEL      PANEL_METHOD('_', 'B', 'C', 'M')
#define PANEL_METHOD_LEVEL          PANEL_METHOD('X', 'L', 'E', 'V')    /* the level now         */
#define PANEL_METHOD_COUNT          PANEL_METHOD('X', 'C', 'N', 'T')    /* how often it was set  */
#define PANEL_METHOD_POWER          PANEL_METHOD('X', 'P', 'W', 'R')    /* 1: mains power, 0: battery */

/* The probe's requests. */
#define IOCTL_PANEL_CALL_METHOD     0x00222400UL    /* in: PANEL_CALL, out: the ULONG the method returned */
#define IOCTL_PANEL_SET_POWER       0x00222404UL    /* in: a ULONG, the panel's DEVICE_POWER_STATE        */
typedef struct _PANEL_CALL {
    unsigned long Method;
    unsigned long HasArgument;
    unsigned long Argument;
} PANEL_CALL;
#define PANEL_TURNED_ON             1               /* PowerDeviceD0 */
#define PANEL_TURNED_OFF            4               /* PowerDeviceD3 */

#endif /* XPPANELTEST_H */
