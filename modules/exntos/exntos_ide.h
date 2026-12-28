/*============================================================================
 * exntos_ide.h -- requests to Windows 2000's port driver for IDE channels
 *                 (atapi.sys): the SCSI request block, as srb.h publishes it,
 *                 and the driver's own request with a command for a drive's
 *                 registers. For the quick search for drives
 *                 (exntos_idesearch.c) and for Windows XP's ATA pass-through
 *                 (exntos_atacodes.c).
 *============================================================================*/
#ifndef EXNTOS_IDE_H
#define EXNTOS_IDE_H

#define DRIVES_PER_CHANNEL              2       /* the master, 0, and the slave, 1             */
#define SAFE_BOOT_MINIMAL               1       /* InitSafeBootMode: Safe Mode, no networking  */

/* DEVICE_OBJECT, IRP and IO_STACK_LOCATION (x86, Windows 2000 and XP). */
#define DEVICE_OBJECT_CURRENT_IRP       0x14    /* the request the driver is working on        */
#define STACK_SCSI_REQUEST_BLOCK        0x04    /* Parameters.Scsi.Srb                         */
#define IRP_MJ_SCSI                     0x0F    /* IRP_MJ_INTERNAL_DEVICE_CONTROL              */

#define COMMAND_DESCRIPTOR_BYTES        16
typedef struct _SCSI_REQUEST_BLOCK {
    USHORT         Length;
    UCHAR          Function;
    volatile UCHAR SrbStatus;                   /* SRB_STATUS_xxx; 0 while the request runs    */
    UCHAR          ScsiStatus;
    UCHAR          PathId;
    UCHAR          TargetId;                    /* the drive on the channel                    */
    UCHAR          Lun;
    UCHAR          QueueTag;
    UCHAR          QueueAction;
    UCHAR          CdbLength;
    UCHAR          SenseInfoBufferLength;
    ULONG          SrbFlags;
    ULONG          DataTransferLength;
    ULONG          TimeOutValue;                /* the time limit in seconds                   */
    PVOID          DataBuffer;
    PVOID          SenseInfoBuffer;
    PVOID          NextSrb;
    PVOID          OriginalRequest;             /* the IRP                                     */
    ULONG_PTR      SrbExtension;                /* for the port driver's use                   */
    ULONG          QueueSortKey;
    UCHAR          Cdb[COMMAND_DESCRIPTOR_BYTES];
} SCSI_REQUEST_BLOCK;

/* Two values of Function are the port driver's own, a command for a drive's
   registers: the first also for a drive that sleeps, the second in the queue's
   order. */
#define FUNCTION_ATA_POWER_COMMAND      0xC7
#define FUNCTION_ATA_COMMAND            0xC8

/* What the data buffer of such a request begins with: the registers to write
   to the drive and, once the command is over, those read from it. */
typedef struct _DRIVE_REGISTERS {
    UCHAR Features;                     /* read: the error register                            */
    UCHAR SectorCount;
    UCHAR SectorNumber;
    UCHAR CylinderLow;
    UCHAR CylinderHigh;
    UCHAR DriveAndHead;
    UCHAR CommandOrStatus;              /* written: the command; read: the status              */
    UCHAR Flags;                        /* for the port driver: what kind of command it is     */
} DRIVE_REGISTERS;
#define COMMAND_TESTS_EMPTY_CHANNEL     0x04    /* no command: "is the channel empty?"         */
#define COMMAND_PROBES_DRIVE            0x10    /* the drive may not be there                  */
#define COMMAND_READS_REGISTERS         0x20    /* no command: the registers as they are       */
#define COMMAND_NEEDS_READY_DRIVE       0x40    /* only for a drive that says it is ready      */

/* The commands and register bits of the ATA standard used here. */
#define ATA_IDENTIFY_DEVICE             0xEC
#define ATA_IDENTIFY_PACKET_DEVICE      0xA1    /* for a CD-ROM drive and its like             */
#define ATA_STATUS_ERROR                0x01
#define ATA_STATUS_DATA_REQUEST         0x08    /* the drive waits for data, or has some       */
#define ATA_STATUS_FAULT                0x20
#define ATA_STATUS_BUSY                 0x80

__declspec(dllimport) extern ULONG InitSafeBootMode;
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);
__declspec(dllimport) void     __stdcall KeStallExecutionProcessor(ULONG microseconds);

#endif /* EXNTOS_IDE_H */
