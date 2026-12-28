/*===========================================================================
  xptracetest.h -- what XPTRACE.EXE (test/xptracetest.c) and its driver
                   XPTRACE.SYS (test/xptracetest_driver.c) share: the control
                   device's requests, the GUIDs of the driver's WMI providers
                   and what their data looks like.
===========================================================================*/
#ifndef XPTRACETEST_H
#define XPTRACETEST_H

/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800 .. 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS). */
#define IOCTL_XPTRACE_STATE     0x00222000UL    /* out: XPTRACE_STATE                              */
#define IOCTL_XPTRACE_EMIT      0x00222004UL    /* in, out: XPTRACE_EMIT                           */
#define IOCTL_XPTRACE_CONSUME   0x00222008UL    /* in: XPTRACE_INSTANCE_NAMES; out: XPTRACE_RESULTS,
                                                   Windows XP's WMI consumer routines in the kernel */
#define IOCTL_XPTRACE_LOGGER    0x0022200CUL    /* in: ULONGLONG, a session's handle; out:
                                                   XPTRACE_RESULTS, the kernel's trace control     */
#define IOCTL_XPTRACE_EVENT     0x00222010UL    /* in: ULONG, a number for the WMI event to write  */
#define IOCTL_XPTRACE_NAME      0x00222014UL    /* in, out: XPTRACE_NAME, a device's instance name */

/* What the driver's trace provider has been told and has asked for. */
typedef struct _XPTRACE_STATE {
    ULONG     RegisterStatus;                   /* IoWMIRegistrationControl's, of the trace provider */
    ULONG     DataRegisterStatus;               /* and of the data provider                         */
    ULONG     EnableCalls, DisableCalls;
    ULONG     HandleStatus, LevelStatus, FlagsStatus;   /* WmiQueryTraceInformation while enabled   */
    ULONG     HandleBytes, HandleOfId;          /* its answer for the handle of logger id 5         */
    ULONGLONG LoggerHandle;
    ULONG     EnableLevel, EnableFlags;
} XPTRACE_STATE;

/* Messages with WmiTraceMessage: number `FirstNumber` + i % 16, and as arguments the
   ULONG i and `DataBytes` bytes with the value (UCHAR)i. */
typedef struct _XPTRACE_EMIT {
    ULONG Count, FirstNumber, DataBytes;
    ULONG AtDispatchLevel;                      /* not 0: from a DPC's level                        */
    ULONG Written, LastFailure;                 /* out                                              */
} XPTRACE_EMIT;

/* A list of named answers. */
#define XPTRACE_NAME_CHARACTERS 36
#define XPTRACE_RESULTS_AT_MOST 48
typedef struct _XPTRACE_RESULT { char Name[XPTRACE_NAME_CHARACTERS]; ULONG Status, Value; } XPTRACE_RESULT;
typedef struct _XPTRACE_RESULTS { ULONG Count; XPTRACE_RESULT Results[XPTRACE_RESULTS_AT_MOST]; } XPTRACE_RESULTS;

/* The trace provider's control GUID, the GUID of its messages, the data block
   and the event of the data provider. */
#define XPTRACE_CONTROL_GUID    { 0x2F7C9A10, 0x6B1D, 0x4E35, { 0x9A, 0x42, 0x71, 0x0C, 0x5E, 0xD8, 0x3B, 0x01 } }
#define XPTRACE_MESSAGE_GUID    { 0x2F7C9A11, 0x6B1D, 0x4E35, { 0x9A, 0x42, 0x71, 0x0C, 0x5E, 0xD8, 0x3B, 0x02 } }
#define XPTRACE_DATA_GUID       { 0x2F7C9A12, 0x6B1D, 0x4E35, { 0x9A, 0x42, 0x71, 0x0C, 0x5E, 0xD8, 0x3B, 0x03 } }
#define XPTRACE_EVENT_GUID      { 0x2F7C9A13, 0x6B1D, 0x4E35, { 0x9A, 0x42, 0x71, 0x0C, 0x5E, 0xD8, 0x3B, 0x04 } }

/* One instance of the data block; there are three, with static names. */
#define XPTRACE_INSTANCES       3u
typedef struct _XPTRACE_DATA {
    ULONG Instance;                             /* its number, never changed                        */
    ULONG Value;                                /* 0x1000 + 0x111 * Instance until it is set        */
    ULONG InstancesSet, ItemsSet;               /* how often it was                                 */
} XPTRACE_DATA;
#define XPTRACE_FIRST_VALUE(instance)   (0x1000u + 0x111u * (instance))
#define XPTRACE_ITEM_VALUE      2u              /* WmiDataId of Value                               */
/* The names WMI gives the instances: the block's base name and their number. */
#define XPTRACE_INSTANCE_NAME_CHARACTERS 64
typedef struct _XPTRACE_INSTANCE_NAMES { WCHAR Names[XPTRACE_INSTANCES][XPTRACE_INSTANCE_NAME_CHARACTERS]; } XPTRACE_INSTANCE_NAMES;
/* The name of the instance a data block has for an opened device, from
   IoWMIHandleToInstanceName and IoWMIDeviceObjectToInstanceName. */
#define XPTRACE_DEVICE_NAME_CHARACTERS 260
typedef struct _XPTRACE_NAME {
    ULONG BlockGuid[4];                         /* in                                               */
    ULONG FileHandle;                           /* in: the device, opened by the asking program     */
    ULONG OpenStatus, HandleStatus, DeviceStatus;                                           /* out  */
    WCHAR HandleName[XPTRACE_DEVICE_NAME_CHARACTERS], DeviceName[XPTRACE_DEVICE_NAME_CHARACTERS];
} XPTRACE_NAME;
/* Its method 5: the sum of two numbers. */
#define XPTRACE_METHOD_SUM      5u
typedef struct _XPTRACE_METHOD { ULONG First, Second, Sum; } XPTRACE_METHOD;

#endif /* XPTRACETEST_H */
