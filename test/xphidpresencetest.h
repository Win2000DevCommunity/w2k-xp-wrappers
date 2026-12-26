/*===========================================================================
  xphidpresencetest.h -- what the virtual HID device (XPHIDP.SYS,
                         test/xphidpresencetest_driver.c) and its test program
                         (XPHIDT.EXE, test/xphidpresencetest.c) share: the
                         control device's requests and the device's reports.

  Included after excore.h (the program) or exntos.h (the driver).
===========================================================================*/
#ifndef XPHIDPRESENCETEST_H
#define XPHIDPRESENCETEST_H

/* The device's identity (HidD_GetAttributes). */
#define TEST_VENDOR_ID          0xF055
#define TEST_PRODUCT_ID         0x0E57
#define TEST_VERSION_NUMBER     0x0102

/* Every report: its id -- the number of its collection, 1 or 2 -- and eight
   bytes. */
#define TEST_REPORT_DATA_BYTES  8
#define TEST_REPORT_BYTES       (1 + TEST_REPORT_DATA_BYTES)
#define TEST_USAGE_PAGE         0xFF00

/* The control device, \\.\<service name>: METHOD_BUFFERED requests. */
#define TEST_CONTROL_CODE(number)   (0x00220000UL | (0x800UL + (number)) << 2)
#define IOCTL_TEST_SET_PRESENCE     TEST_CONTROL_CODE(1)    /* in: ULONG; out: LONG, HidNotifyPresence's status   */
#define IOCTL_TEST_SEND_REPORT      TEST_CONTROL_CODE(2)    /* in: a report, completed to a read the device holds  */
#define IOCTL_TEST_QUERY            TEST_CONTROL_CODE(3)    /* out: TEST_DEVICE_STATE                              */
#define IOCTL_TEST_SEND_ALWAYS      TEST_CONTROL_CODE(4)    /* in: ULONG, a report every so many ms (0: no more)   */

typedef struct _TEST_DEVICE_STATE {
    unsigned long DeviceObjects;        /* of the driver: control, functional, one per collection    */
    unsigned long ReadsHeld;            /* read requests of hidclass.sys waiting in the driver        */
    unsigned long ReadsReceived;
    unsigned long ReadsCanceled;
    unsigned long ReportsSent;
    unsigned long WritesReceived;
    unsigned long PresenceCalls;
    unsigned long StartsReceived;
    unsigned char LastWrite[TEST_REPORT_BYTES];
} TEST_DEVICE_STATE;

/* Values the driver reads in its service's Parameters key. */
#define TEST_VALUE_COLLECTIONS      L"Collections"          /* 1 or 2 (2 when missing)                             */
#define TEST_VALUE_POLLED           L"DevicesArePolled"     /* REG_DWORD, 0 or 1                                   */
#define TEST_VALUE_POLL_DELAY       L"PolledReadDelay"      /* ms a polled read is held                            */
#define TEST_VALUE_START_ABSENT     L"StartAbsent"          /* HidNotifyPresence(FALSE) from AddDevice             */
#define TEST_VALUE_FAIL_ADD         L"FailAddDevice"        /* AddDevice fails                                     */

#endif /* XPHIDPRESENCETEST_H */
