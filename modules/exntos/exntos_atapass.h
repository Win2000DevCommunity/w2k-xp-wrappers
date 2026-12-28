/*============================================================================
 * exntos_atapass.h -- Windows XP's request that gives a drive a command register
 *                     by register (ntddscsi.h): exntos_atacodes.c answers it,
 *                     exntos_diskwmi.c sends it. The registers are DRIVE_REGISTERS
 *                     of exntos_ide.h.
 *============================================================================*/
#ifndef EXNTOS_ATAPASS_H
#define EXNTOS_ATAPASS_H

#define IOCTL_ATA_PASS_THROUGH          0x0004D02CUL
#define IOCTL_ATA_PASS_THROUGH_DIRECT   0x0004D030UL

/* ATA_PASS_THROUGH_EX and ATA_PASS_THROUGH_DIRECT. The registers stand in the order
   of DRIVE_REGISTERS, the eighth byte is unused. */
#define PASSED_REGISTERS                7
typedef struct _ATA_PASS_THROUGH {
    USHORT Length;                              /* of this structure                          */
    USHORT Flags;                               /* ATA_FLAGS_xxx                              */
    UCHAR  PathId;                              /* the drive's address: told, not asked for   */
    UCHAR  TargetId;
    UCHAR  Lun;
    UCHAR  Reserved;
    ULONG  DataTransferLength;
    ULONG  TimeOutValue;                        /* seconds                                    */
    ULONG  Reserved2;
    ULONG  DataBuffer;                          /* where the data stand, from the structure's
                                                   start; _DIRECT: their address              */
    UCHAR  PreviousRegisters[8];
    UCHAR  CurrentRegisters[8];
} ATA_PASS_THROUGH;
#define ATA_FLAGS_DRDY_REQUIRED         0x0001
#define ATA_FLAGS_DATA_IN               0x0002
#define ATA_FLAGS_DATA_OUT              0x0004
#define ATA_FLAGS_48BIT_COMMAND         0x0008
#define ATA_FLAGS_USE_DMA               0x0010

/* Where a drive is. */
#define IOCTL_SCSI_GET_ADDRESS          0x00041018UL
typedef struct _SCSI_ADDRESS { ULONG Length; UCHAR PortNumber, PathId, TargetId, Lun; } SCSI_ADDRESS;

#endif /* EXNTOS_ATAPASS_H */
