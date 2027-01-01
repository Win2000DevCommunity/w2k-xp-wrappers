/*============================================================================
 * exntos_ctlcodes.h -- how the parts of ExNtos.sys that answer Windows XP's
 *                      device control codes plug into the drivers of Windows
 *                      2000 (exntos_ctlcodes.c).
 *============================================================================*/
#ifndef EXNTOS_CTLCODES_H
#define EXNTOS_CTLCODES_H

/* A request for one of the codes, at PASSIVE_LEVEL and in the caller's
   thread. `Buffer` holds the input and, for the METHOD_BUFFERED codes (nearly
   all), takes the output; for the others see ExnDirectBuffer. */
typedef struct _EXN_CONTROL_REQUEST {
    PVOID  DeviceObject;                /* the device the request came to                */
    ULONG  IoControlCode;
    UCHAR *Buffer;
    PVOID  DirectMemory;                /* METHOD_IN_DIRECT, _OUT_DIRECT: the MDL of the caller's
                                           second buffer, OutputLength bytes                       */
    ULONG  InputLength, OutputLength;
    ULONG  Returned;                    /* the answer's IoStatus.Information; 0 at first */
    PVOID  FileObject;                  /* the caller's open file, NULL without one      */
    UCHAR  StackFlags;                  /* SL_xxx of the request, for those a handler
                                           sends to the device itself                     */
    CHAR   RequestorMode;
} EXN_CONTROL_REQUEST;

/* A handler returns the request's status. EXN_LEFT_TO_THE_DRIVER hands the
   request to the driver as if nobody had looked at it (a success code no
   driver uses: the customer bit is set). */
typedef NTSTATUS (*EXN_CONTROL_HANDLER)(EXN_CONTROL_REQUEST *request);
#define EXN_LEFT_TO_THE_DRIVER          ((NTSTATUS)0x20000001L)

typedef struct _EXN_CONTROL_CODE {
    ULONG               IoControlCode;
    EXN_CONTROL_HANDLER Handler;
} EXN_CONTROL_CODE;

/* Each part's codes, ended by an entry without a handler. */
extern const EXN_CONTROL_CODE g_exnDiskControlCodes[];          /* exntos_diskcodes.c: disk.sys    */
extern const EXN_CONTROL_CODE g_exnPartitionManagerCodes[];     /*                     partmgr.sys */
extern const EXN_CONTROL_CODE g_exnVolumeManagerCodes[];        /*                     ftdisk.sys  */
extern const EXN_CONTROL_CODE g_exnDynamicDiskCodes[];          /* exntos_dynamicdisks.c: dmio.sys */
extern const EXN_CONTROL_CODE g_exnCdRomControlCodes[];         /* exntos_cdromcodes.c: cdrom.sys  */
extern const EXN_CONTROL_CODE g_exnMountManagerCodes[];         /* exntos_mountcodes.c: mountmgr.sys */
extern const EXN_CONTROL_CODE g_exnAtaControlCodes[];           /* exntos_atacodes.c: atapi.sys    */
extern const EXN_CONTROL_CODE g_exnUsbHubControlCodes[];        /* exntos_usbcodes.c: usbhub.sys   */
extern const EXN_CONTROL_CODE g_exnUsb2HubControlCodes[];       /*                    usbhub20.sys: none, it has them */
extern const EXN_CONTROL_CODE g_exnSecurityCodes[];             /* exntos_securitycodes.c: ksecdd.sys */
extern const EXN_CONTROL_CODE g_exnIpControlCodes[];            /* exntos_ipcodes.c: tcpip.sys     */
extern const EXN_CONTROL_CODE g_exnTraceControlCodes[];         /* exntos_trace.c: the kernel's WMI */

/* A look at requests of a driver before the driver, whether a list has their
   code or not: STATUS_SUCCESS lets a request go on, any other status ends it.
   At the caller's IRQL, up to DISPATCH_LEVEL; `stack` is the request's stack
   location. */
typedef NTSTATUS (*EXN_REQUEST_GATE)(PVOID deviceObject, PVOID irp, const UCHAR *stack);
NTSTATUS ExnGateCdRomRequest(PVOID deviceObject, PVOID irp, const UCHAR *stack);       /* exntos_cdromcodes.c */
NTSTATUS ExnGateIpRequest(PVOID deviceObject, PVOID irp, const UCHAR *stack);          /* exntos_ipcodes.c    */
/* A device of the driver has been removed: what is kept about it goes. */
typedef void (*EXN_DEVICE_REMOVED)(PVOID deviceObject);
void     ExnForgetCdRomDevice(PVOID deviceObject);
void     ExnForgetAtaDrive(PVOID deviceObject);                                        /* exntos_atacodes.c   */

/* A question of the Plug and Play manager's to one of the driver's devices, before the
   driver (`driversRoutine`) sees it: TRUE when the part has answered it, with `*status`, and
   completed the request. At the caller's IRQL. A driver with such a part is served
   before it makes its first device. */
typedef BOOLEAN (*EXN_PLUG_AND_PLAY)(PVOID deviceObject, PVOID irp, const UCHAR *stack, DRIVER_DISPATCH driversRoutine,
                                     NTSTATUS *status);
BOOLEAN  ExnAnswerForUsbDevice(PVOID deviceObject, PVOID irp, const UCHAR *stack, DRIVER_DISPATCH driversRoutine,
                               NTSTATUS *status);                                      /* exntos_usbmsdescriptors.c */

/* The driver is served from now on: what a part of ExNtos.sys has for it besides
   control codes. */
typedef void (*EXN_DRIVER_SERVED)(PVOID driverObject);
void     ExnExtendDiskWmi(PVOID driverObject);                                         /* exntos_diskwmi.c    */
void     ExnExtendUsbHubWmi(PVOID driverObject);                                       /* exntos_usbwmi.c     */

/* For the list of disk.sys (exntos_diskwmi.c): a disk's verdict on itself and its
   SMART values. */
#define IOCTL_STORAGE_PREDICT_FAILURE   0x002D1100UL
NTSTATUS ExnPredictDiskFailure(EXN_CONTROL_REQUEST *request);

/* The counters of a volume or a disk, for the lists of the two volume managers and the
   partition manager (exntos_diskcodes.c). */
NTSTATUS ExnGetDiskPerformance(EXN_CONTROL_REQUEST *request);
NTSTATUS ExnEndDiskPerformance(EXN_CONTROL_REQUEST *request);

/* The codes every class driver answers (exntos_classcodes.c), for the lists of
   disk.sys, cdrom.sys and sfloppy.sys. */
#define IOCTL_STORAGE_GET_HOTPLUG_INFO  0x002D0C14UL
#define IOCTL_STORAGE_SET_HOTPLUG_INFO  0x002DCC18UL
NTSTATUS ExnGetHotplugInformation(EXN_CONTROL_REQUEST *request);
NTSTATUS ExnSetHotplugInformation(EXN_CONTROL_REQUEST *request);
extern const EXN_CONTROL_CODE g_exnClassDriverCodes[];          /* these alone, for sfloppy.sys   */

/* The caller's own memory a METHOD_xxx_DIRECT code works on, as the system
   sees it; NULL when it cannot be mapped or there is none. */
PVOID ExnDirectBuffer(const EXN_CONTROL_REQUEST *request);

/* A request of a handler's own to the device its request came to, as the
   caller would send it. `returnedLength` may be NULL. */
NTSTATUS ExnAskDevice(const EXN_CONTROL_REQUEST *request, ULONG ioControlCode, const void *input, ULONG inputLength,
                      void *output, ULONG outputLength, ULONG *returnedLength);
/* The same past this file: the driver's own answer to a code a handler has. */
NTSTATUS ExnAskDriverItself(const EXN_CONTROL_REQUEST *request, ULONG ioControlCode, const void *input, ULONG inputLength,
                            void *output, ULONG outputLength, ULONG *returnedLength);

#endif /* EXNTOS_CTLCODES_H */
