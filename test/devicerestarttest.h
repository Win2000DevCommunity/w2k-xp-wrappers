/*===========================================================================
  devicerestarttest.h -- what the driver DEVREST.SYS (devicerestarttest_driver.c)
                         and the program DEVREST.EXE (devicerestarttest.c) share.
===========================================================================*/
#ifndef DEVICERESTARTTEST_H
#define DEVICERESTARTTEST_H

/* The driver's control device, there as long as the driver is loaded. */
#define TEST_CONTROL_NT_NAME            L"\\Device\\ExDeviceRestart"
#define TEST_CONTROL_DOS_NAME           L"\\DosDevices\\ExDeviceRestart"
#define TEST_CONTROL_WIN32_NAME         L"\\\\.\\ExDeviceRestart"

/* The interface of the started device: {6F0C2B0E-51D2-4E0B-9C64-2B1E5B7D1A43}. */
#define TEST_INTERFACE_GUID_INIT        { 0x6f0c2b0e, 0x51d2, 0x4e0b, { 0x9c, 0x64, 0x2b, 0x1e, 0x5b, 0x7d, 0x1a, 0x43 } }

/* The control device's requests (FILE_DEVICE_UNKNOWN, METHOD_BUFFERED, FILE_ANY_ACCESS). */
#define TEST_IOCTL_QUERY_STATE          0x00222000UL    /* answer: TEST_DRIVER_STATE                 */
#define TEST_IOCTL_REPORT_FAILURE       0x00222004UL    /* the device reports PNP_DEVICE_FAILED      */

/* What Plug and Play has asked of the driver's device since the driver was loaded. */
typedef struct _TEST_DRIVER_STATE {
    unsigned long DevicesAdded;
    unsigned long Starts;
    unsigned long SurpriseRemovals;
    unsigned long Removals;
    unsigned long FailuresReported;                     /* answers with PNP_DEVICE_FAILED            */
} TEST_DRIVER_STATE;

#endif
