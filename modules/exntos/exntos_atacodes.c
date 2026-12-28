/*============================================================================
 * exntos_atacodes.c -- Windows XP's ATA pass-through: a program gives a drive
 *                      on an IDE channel a command of its own, register by
 *                      register.
 *                        IOCTL_ATA_PASS_THROUGH         the data stand in the
 *                                                       request
 *                        IOCTL_ATA_PASS_THROUGH_DIRECT  the data stand at an
 *                                                       address of the caller's
 *
 * WHO NEEDS IT
 * ------------
 * The programs that look after drives: health and self-tests (SMART), the real
 * end of a disk, passwords, erasing, power saving, new firmware.
 *
 * WHAT WINDOWS XP DOES (atapi.sys 5.1.2600.5512, read with its public symbols)
 * --------------------------------------------------------------------------
 * ATA_PASS_THROUGH_EX holds the values of the drive's registers, the command
 * among them, says which way the data go and how long the drive may take, and
 * brings back the registers as they are after the command. A command the drive
 * refuses is no failure of the request: the drive's status and error registers
 * tell. The registers of a 48-bit command have two values each; the older ones
 * ("previous") are written first and are read back through the device control
 * register. The port driver puts the command into the channel's queue with
 * everybody else's (SRB function C9), so it needs no arrangement with the disk
 * driver.
 *
 * ON WINDOWS 2000
 * ---------------
 * Windows 2000's port driver has such a request too, for itself and for the
 * older IOCTL_IDE_PASS_THROUGH (SRB function C8, exntos_ide.h): it writes the
 * registers, reads the drive's data at its interrupts, ends the request and
 * reads the registers back, and it resets the channel when the time is up. The
 * commands go that way here. What the driver's request cannot do is done here
 * at the right moment:
 *
 *   - writing. A drive wants the first block of data without an interrupt, and
 *     no more at a time than the command says;
 *   - the second values of the registers, before and after;
 *   - DMA. The driver prepares a transfer for every request with data, but
 *     starts the bus master only for its own reads and writes;
 *   - IDENTIFY DEVICE: the driver answers it from its memory, which tells how
 *     the drive was when Windows started. A program asks because it wants to
 *     know how the drive is.
 *
 * The right moment: atapi.sys does everything with a channel's registers in its
 * interrupt routine or in routines it gives KeSynchronizeExecution, which keeps
 * the interrupt off meanwhile. ExNtos.sys stands in the driver's import address
 * table for KeSynchronizeExecution, in memory (ExnBindAtaPassThrough); while the
 * driver starts one of the commands of this file, and before it looks at one
 * that has ended, the channel is ours for a moment, too (WorkOnChannel). Two
 * more imports, WRITE_PORT_UCHAR and WRITE_PORT_BUFFER_USHORT, carry the
 * command and the further blocks of data. As long as no program passes a
 * command through, each of the three hands the driver's call on at once.
 *
 * What of the driver is relied on: the documented structures of a request, the
 * request C8 above, two marks the driver keeps in a request's SrbExtension
 * field, and the addresses of a channel's registers, which stand one after the
 * other in its device extension (FindChannelPorts). A channel whose addresses
 * are not found gets only what the driver's request does by itself.
 *
 * WHERE IT DIFFERS FROM WINDOWS XP
 * --------------------------------
 *   - Windows XP sends a drive as much data at a time as the drive takes for
 *     WRITE MULTIPLE, whatever the command: a WRITE SECTORS of two sectors or
 *     more goes wrong. Here every command gets its own block size.
 *   - A drive without DMA that is given a command with ATA_FLAGS_USE_DMA waits
 *     on Windows XP until the time is up and the channel is reset. Here the
 *     request fails at once (STATUS_NOT_SUPPORTED).
 *   - DEVICE RESET (08) ends without an interrupt, for which Windows XP waits
 *     until the time is up. Windows 2000's driver knows better.
 *============================================================================*/
#include "exntos.h"
#include "exntos_ctlcodes.h"
#include "exntos_ide.h"

#define ATA_POOL_TAG                    0x4178784EUL    /* "NxxA" */

#define IOCTL_ATA_PASS_THROUGH          0x0004D02CUL
#define IOCTL_ATA_PASS_THROUGH_DIRECT   0x0004D030UL
#define IOCTL_SCSI_GET_CAPABILITIES     0x00041010UL
#define IOCTL_SCSI_GET_ADDRESS          0x00041018UL
#define IOCTL_STORAGE_QUERY_PROPERTY    0x002D1400UL

/* ATA_PASS_THROUGH_EX and ATA_PASS_THROUGH_DIRECT (ntddscsi.h). The registers
   stand in the order of DRIVE_REGISTERS, the eighth byte is unused. */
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
#define TIME_OUT_AT_MOST                0x1A5E0UL       /* Windows XP's limit: 30 hours        */

typedef struct _SCSI_ADDRESS { ULONG Length; UCHAR PortNumber, PathId, TargetId, Lun; } SCSI_ADDRESS;
typedef struct _IO_SCSI_CAPABILITIES {
    ULONG   Length;
    ULONG   MaximumTransferLength;
    ULONG   MaximumPhysicalPages;
    ULONG   SupportedAsynchronousEvents;
    ULONG   AlignmentMask;
    BOOLEAN TaggedQueuing, AdapterScansDown, AdapterUsesPio;
} IO_SCSI_CAPABILITIES;
typedef struct _STORAGE_PROPERTY_QUERY { ULONG PropertyId, QueryType; UCHAR AdditionalParameters[4]; } STORAGE_PROPERTY_QUERY;
#define DEVICE_DESCRIPTOR_BUS_TYPE      0x1C            /* STORAGE_DEVICE_DESCRIPTOR           */
#define DEVICE_DESCRIPTOR_BYTES         0x28
#define BUS_TYPE_ATAPI                  2               /* a CD-ROM drive or its like          */

/* More of a request block (srb.h) and of the driver's marks in SrbExtension. */
#define SRB_STATUS_PENDING              0x00
#define SRB_STATUS_SUCCESS              0x01
#define SRB_STATUS_ERROR                0x04
#define SRB_STATUS_DATA_OVERRUN         0x12
#define SRB_STATUS_CODE(status)         ((status) & 0x3F)
#define SRB_FLAGS_DISABLE_AUTOSENSE     0x00000020UL
#define SRB_FLAGS_DATA_IN               0x00000040UL
#define SRB_FLAGS_DATA_OUT              0x00000080UL
#define SRB_FLAGS_NO_QUEUE_FREEZE       0x00000100UL
#define SRB_FLAGS_IS_ACTIVE             0x00010000UL    /* the driver has started the request  */
#define SRB_IS_FOR_DMA                  0x02            /* the bus master is prepared for it   */
/* The driver decides by the SCSI command whether a request may use DMA; the
   request for registers does not look at the command otherwise. */
#define SCSI_COMMAND_FOR_PIO_ON_DISK    0x00
#define SCSI_COMMAND_FOR_PIO_ON_PACKET_DEVICE   0x1A
#define SCSI_COMMAND_FOR_DMA_IN         0x28
#define SCSI_COMMAND_FOR_DMA_OUT        0x2A

/* The registers' places in the command block, from its first port on; and bits
   of the device control register. */
#define REGISTER_FEATURES               1               /* read: the error register            */
#define REGISTER_DRIVE_AND_HEAD         6
#define REGISTER_COMMAND                7               /* read: the status                    */
#define COMMAND_BLOCK_PORTS             8
#define CONTROL_SHOW_PREVIOUS           0x80            /* the registers read as before the last write */

/* Commands this file treats differently. */
#define ATA_NOP                         0x00            /* does nothing, and says so           */
#define ATA_FLUSH_CACHE_EXT             0xEA
#define ATA_WRITE_MULTIPLE              0xC5
#define ATA_WRITE_MULTIPLE_EXT          0x39
#define ATA_WRITE_MULTIPLE_FUA_EXT      0xCE
#define SECTOR_BYTES                    512u
#define IDENTIFY_TIME_OUT               15u             /* the driver's own limit for it       */
#define IDENTIFY_MULTIPLE_SETTING       59              /* words of the answer                 */
#define MULTIPLE_SETTING_IS_VALID       0x0100
#define IDENTIFY_COMMAND_SETS           83
#define IDENTIFY_ENABLED_SETS           86
#define COMMAND_SETS_ARE_VALID(word)    (((word) & 0xC000) == 0x4000)
#define COMMAND_SET_48BIT               0x0400
#define IDENTIFY_SECTORS_48BIT          100             /* four words                          */
#define SECTORS_OF_28_BITS              0x0FFFFFFFUL

__declspec(dllimport) UCHAR    __stdcall READ_PORT_UCHAR(UCHAR *port);
__declspec(dllimport) void     __stdcall WRITE_PORT_UCHAR(UCHAR *port, UCHAR value);
__declspec(dllimport) void     __stdcall WRITE_PORT_BUFFER_USHORT(USHORT *port, const USHORT *buffer, ULONG count);
typedef BOOLEAN (__stdcall *SYNCHRONIZED_ROUTINE)(PVOID context);
__declspec(dllimport) BOOLEAN  __stdcall KeSynchronizeExecution(PVOID interrupt, SYNCHRONIZED_ROUTINE routine, PVOID context);
__declspec(dllimport) PVOID    __stdcall IoAllocateIrp(CHAR stackSize, BOOLEAN chargeQuota);
__declspec(dllimport) void     __stdcall IoFreeIrp(PVOID irp);
__declspec(dllimport) PVOID    __stdcall IoAllocateMdl(PVOID address, ULONG length, BOOLEAN isSecondary, BOOLEAN chargeQuota, PVOID irp);
__declspec(dllimport) void     __stdcall IoFreeMdl(PVOID mdl);
__declspec(dllimport) void     __stdcall MmBuildMdlForNonPagedPool(PVOID mdl);
__declspec(dllimport) void     __stdcall ProbeForRead(const void *address, ULONG length, ULONG alignment);

#define DEVICE_OBJECT_TYPE              0x00            /* USHORT: IO_TYPE_DEVICE              */
#define IO_TYPE_DEVICE                  3
#define DEVICE_OBJECT_SIZE              0x02            /* USHORT: with the device extension   */
#define DEVICE_OBJECT_EXTENSION         0x28
#define DEVICE_OBJECT_STACK_SIZE        0x30            /* CHAR                                */
#define DEVICE_OBJECT_ALIGNMENT         0x5C            /* ULONG: AlignmentRequirement, a mask */
#define STATUS_REVISION_MISMATCH        ((NTSTATUS)0xC0000059L)
#define PAGE_BYTES                      0x1000UL
#define PAGE_SHIFT                      12

/* The interface the driver of an IDE controller gives the port driver
   (PCIIDE_BUSMASTER_INTERFACE); two of its members are used. */
typedef struct _BUS_MASTER_INTERFACE {
    ULONG     Reserved[6];
    PVOID     Context;
    PVOID     PrepareTransfer;
    NTSTATUS (__stdcall *StartTransfer)(PVOID context);
    PVOID     OtherRoutines[4];
    ULONG     Flags;
} BUS_MASTER_INTERFACE;
#define BUS_MASTER_INTERFACE_VERSION    1
static const EXN_GUID kBusMasterInterface = { 0x681190EA, 0xE4EA, 0x11D0, { 0xAB, 0x82, 0x00, 0xA0, 0xC9, 0x06, 0x96, 0x2F } };

/*----------------------------------------------------------------------------
 * What is known of a channel and of a drive.
 *--------------------------------------------------------------------------*/
struct _ATA_COMMAND;

typedef struct _CHANNEL_PORTS {                 /* 0 when they were not found                 */
    UCHAR *CommandBlock;
    UCHAR *Control;                             /* read: the status, without taking back the
                                                   drive's interrupt                          */
} CHANNEL_PORTS;

/* Channels whose drives were given a command; a record stays until the next
   restart. `Running` belongs to the holder of the channel's interrupt lock. */
#define CHANNELS_AT_MOST                32
typedef struct _CHANNEL {
    PVOID                         DeviceObject;
    CHANNEL_PORTS                 Ports;
    struct _ATA_COMMAND *volatile Running;
} CHANNEL;
static CHANNEL       g_channels[CHANNELS_AT_MOST];
static volatile LONG g_channelCount;

/* A drive is asked about itself before its first command and never again: a
   program may rely on two commands following each other without a third one. */
typedef struct _ATA_DRIVE {
    struct _ATA_DRIVE   *Next;
    PVOID                DeviceObject;
    LONG                 References;            /* the list's and one for each request        */
    SCSI_ADDRESS         Address;
    BOOLEAN              IsPacketDevice;        /* a CD-ROM drive or its like                 */
    BOOLEAN              Has48BitCommands;
    BOOLEAN              NeedsThem;             /* it has more sectors than 28 bits can count */
    ULONG                MultipleBytes;         /* the block of the MULTIPLE commands         */
    CHANNEL             *Channel;               /* known after the first command              */
    volatile LONG        HasAskedForBusMaster;
    BUS_MASTER_INTERFACE BusMaster;             /* StartTransfer NULL: there is none          */
} ATA_DRIVE;
static ATA_DRIVE  *g_drives;
static KSPIN_LOCK  g_drivesLock;

/* What the driver's request points to: the registers, how many bytes the driver
   shall move at the drive's interrupts, and their place. */
typedef struct _DRIVER_COMMAND {
    DRIVE_REGISTERS Registers;
    ULONG           DataLength;
    UCHAR           Data[1];
} DRIVER_COMMAND;
#define DRIVER_COMMAND_HEADER_BYTES     12u

typedef struct _ATA_COMMAND {
    struct _ATA_COMMAND *Next;                  /* in g_commands                              */
    ATA_DRIVE           *Drive;
    /* What the caller wants. */
    DRIVE_REGISTERS      Registers;             /* afterwards: those of the drive             */
    UCHAR                Previous[PASSED_REGISTERS];
    USHORT               Flags;                 /* ATA_FLAGS_xxx                              */
    ULONG                Length;                /* of the data, without a direction 0         */
    ULONG                TimeOut;
    /* How the driver is asked. */
    SCSI_REQUEST_BLOCK   Request;
    PVOID                Irp;
    KEVENT               IsOver;
    DRIVER_COMMAND      *DriverCommand;         /* with room for the data                     */
    ULONG                DriverDataLength;
    /* Of the channel's interrupt lock. */
    PVOID                Interrupt;             /* NULL until the command has been started    */
    UCHAR                WrittenCommand;        /* what the driver was told to write: once it
                                                   has read the registers, the status stands
                                                   there                                      */
    DRIVE_REGISTERS      AtReset;               /* of a DMA command whose time ran out        */
    BOOLEAN              IsWithheld;            /* the drive got ATA_NOP instead              */
    BOOLEAN              WasSent;               /* the drive got the command, now or before   */
    BOOLEAN              IsRead;                /* the registers have been read back          */
    const UCHAR         *NextData;              /* for the drive, and how much is left        */
    ULONG                DataLeft;
} ATA_COMMAND;

/* The commands under way. The lock is held while the driver works on a channel
   as long as there are any: none of them goes away meanwhile. */
static ATA_COMMAND *volatile g_commands;
static KSPIN_LOCK            g_commandsLock;
/* The one whose registers the driver is writing. */
static ATA_COMMAND *volatile g_commandBeingStarted;
static BOOLEAN               g_isBound;

/*----------------------------------------------------------------------------
 * On the channel: at the interrupt's level, its lock held.
 *--------------------------------------------------------------------------*/
/* The addresses of a channel's registers stand in the driver's extension of the
   channel's device in the order of the ATA standard: the command block's eight
   ports, one after the other, then the control block's first, twice (as the
   block's address and as its register's). Nothing else looks like this. */
static BOOLEAN FindChannelPorts(PVOID channelDevice, CHANNEL_PORTS *ports)
{
    const ULONG *entry = *(const ULONG *const *)((const UCHAR *)channelDevice + DEVICE_OBJECT_EXTENSION);
    const ULONG *end = (const ULONG *)((const UCHAR *)channelDevice + *(const USHORT *)((const UCHAR *)channelDevice + DEVICE_OBJECT_SIZE));
    ULONG index;
    for (; entry + COMMAND_BLOCK_PORTS + 2 <= end; entry++) {
        if (entry[0] == 0 || entry[0] > 0xFFF8 || (entry[0] & (COMMAND_BLOCK_PORTS - 1)) != 0) continue;
        for (index = 1; index < COMMAND_BLOCK_PORTS && entry[index] == entry[0] + index; index++) ;
        if (index < COMMAND_BLOCK_PORTS) continue;
        if (entry[index] == 0 || entry[index] > 0xFFFF || entry[index + 1] != entry[index]) continue;
        ports->CommandBlock = (UCHAR *)entry[0];
        ports->Control = (UCHAR *)entry[index];
        return TRUE;
    }
    return FALSE;
}

/* The record of a channel, made at its first command. Two channels can be here
   at the same time. */
static CHANNEL *ChannelOf(PVOID channelDevice)
{
    CHANNEL_PORTS ports = { NULL, NULL };
    ULONG index;
    for (index = 0; index < CHANNELS_AT_MOST; index++) {
        if (g_channels[index].DeviceObject == channelDevice) break;
        if (g_channels[index].DeviceObject == NULL &&
            InterlockedCompareExchange((LONG volatile *)&g_channels[index].DeviceObject, (LONG)channelDevice, 0) == 0) {
            if ((LONG)index >= g_channelCount) InterlockedExchange(&g_channelCount, (LONG)index + 1);
            break;
        }
        if (g_channels[index].DeviceObject == channelDevice) break;
    }
    if (index == CHANNELS_AT_MOST) return NULL;
    /* Looked for each time: a device of a channel that went may have come back
       at the same address in memory for another one. */
    FindChannelPorts(channelDevice, &ports);
    g_channels[index].Ports = ports;
    return &g_channels[index];
}

/* The channel's status once the drive is not busy any more, or the last one
   seen; `waits` times `microseconds` at the most, as Windows XP waits. */
static UCHAR WaitWhileBusy(const CHANNEL_PORTS *ports, ULONG waits, ULONG microseconds)
{
    UCHAR status = READ_PORT_UCHAR(ports->Control);
    for (; (status & ATA_STATUS_BUSY) != 0 && waits != 0; waits--) {
        KeStallExecutionProcessor(microseconds);
        status = READ_PORT_UCHAR(ports->Control);
    }
    return status;
}

/* The bytes a drive takes at a time for a command that writes. */
static ULONG BlockBytesOf(const ATA_COMMAND *command)
{
    UCHAR ataCommand = command->Registers.CommandOrStatus;
    return ataCommand == ATA_WRITE_MULTIPLE || ataCommand == ATA_WRITE_MULTIPLE_EXT || ataCommand == ATA_WRITE_MULTIPLE_FUA_EXT ?
           command->Drive->MultipleBytes : SECTOR_BYTES;
}

static void SendNextBlock(ATA_COMMAND *command)
{
    ULONG length = BlockBytesOf(command);
    if (length > command->DataLeft) length = command->DataLeft;
    if (length == 0) return;
    WRITE_PORT_BUFFER_USHORT((USHORT *)command->Drive->Channel->Ports.CommandBlock, (const USHORT *)command->NextData,
                             length / sizeof(USHORT));
    command->NextData += length;
    command->DataLeft -= length;
}

/* The driver is about to start the command, for the first time or, after the
   drive was busy, once more. */
static void PrepareStart(ATA_COMMAND *command, PVOID channelDevice)
{
    ATA_DRIVE *drive = command->Drive;
    DRIVE_REGISTERS *registers = &command->DriverCommand->Registers;
    const CHANNEL_PORTS *ports;
    ULONG index;

    drive->Channel = ChannelOf(channelDevice);
    command->AtReset = *registers;
    *registers = command->Registers;
    registers->Flags = (command->Flags & ATA_FLAGS_DRDY_REQUIRED) != 0 ? COMMAND_NEEDS_READY_DRIVE : 0;
    command->DriverCommand->DataLength = command->DriverDataLength;
    command->IsWithheld = FALSE;
    if ((command->Flags & ATA_FLAGS_USE_DMA) != 0) {
        /* The driver has prepared the bus master for the data (DataBuffer) and
           reads the registers now. When it has not -- the drive does not use
           DMA, or the driver tries a second time without, because the first
           time took too long --, the drive must not get the command. */
        command->IsWithheld = (command->Request.SrbExtension & SRB_IS_FOR_DMA) == 0;
        command->Request.DataBuffer = command->DriverCommand;
    }
    if (drive->Channel == NULL || drive->Channel->Ports.CommandBlock == NULL) {
        /* Without the ports: what the driver's request does by itself, and
           nothing (RunCommand asks for no more). */
        if (command->IsWithheld) registers->CommandOrStatus = ATA_NOP;
        command->WrittenCommand = registers->CommandOrStatus;
        return;
    }
    ports = &drive->Channel->Ports;
    /* The driver answers IDENTIFY DEVICE itself and replaces a flush by the one
       it has chosen for the drive: it gets ATA_NOP to write, and WriteChannelPort
       puts the command in its place. */
    if (command->IsWithheld || registers->CommandOrStatus == ATA_IDENTIFY_DEVICE || registers->CommandOrStatus == ATA_FLUSH_CACHE_EXT)
        registers->CommandOrStatus = ATA_NOP;
    command->WrittenCommand = registers->CommandOrStatus;

    /* The drive selected and ready to listen. It answers for its registers 400
       nanoseconds later; reading a port takes 100 or more. */
    WRITE_PORT_UCHAR(ports->CommandBlock + REGISTER_DRIVE_AND_HEAD,
                     (UCHAR)((command->Registers.DriveAndHead & 0x4F) | 0xA0 | (drive->Address.TargetId & 1) << 4));
    for (index = 0; index < 4; index++) READ_PORT_UCHAR(ports->Control);
    if ((WaitWhileBusy(ports, 2000, 100) & ATA_STATUS_BUSY) != 0) return;   /* the driver sees it, too, and tries again later */
    if ((command->Flags & ATA_FLAGS_48BIT_COMMAND) != 0 && !command->IsWithheld)
        for (index = 0; index < REGISTER_DRIVE_AND_HEAD - REGISTER_FEATURES; index++)
            WRITE_PORT_UCHAR(ports->CommandBlock + REGISTER_FEATURES + index, command->Previous[index]);
}

/* The driver has written the registers -- or has not started the request after
   all, or has ended it because the drive was busy. */
static void FinishStart(ATA_COMMAND *command, PVOID interrupt)
{
    CHANNEL *channel = command->Drive->Channel;
    ULONG waits;
    if ((command->Request.SrbFlags & SRB_FLAGS_IS_ACTIVE) == 0 || command->Request.SrbStatus != SRB_STATUS_PENDING) return;
    command->Interrupt = interrupt;
    if (command->IsWithheld) return;
    command->WasSent = TRUE;
    if (channel == NULL) return;
    channel->Running = command;
    if ((command->Flags & ATA_FLAGS_USE_DMA) != 0) {
        command->Drive->BusMaster.StartTransfer(command->Drive->BusMaster.Context);
    } else if (command->DataLeft != 0) {
        /* The first block. A drive that refuses the command asks for none and
           reports with an interrupt, which is the driver's to handle. */
        if ((WaitWhileBusy(&channel->Ports, 5000, 100) & ATA_STATUS_BUSY) != 0) return;
        for (waits = 0; waits < 1000; waits++) {
            UCHAR status = READ_PORT_UCHAR(channel->Ports.Control);
            if ((status & ATA_STATUS_DATA_REQUEST) != 0) {
                SendNextBlock(command);
                return;
            }
            if ((status & (ATA_STATUS_ERROR | ATA_STATUS_FAULT)) != 0) return;
            KeStallExecutionProcessor(200);
        }
    }
}

/* The registers' previous values, which can be read until the next command:
   after a 48-bit command, and from a drive that needs such commands always, as
   Windows XP does. (From a smaller drive Windows XP never reads them.) */
static void ReadPrevious(ATA_COMMAND *command)
{
    const CHANNEL *channel = command->Drive->Channel;
    ULONG index;
    if (channel == NULL || channel->Ports.CommandBlock == NULL || command->IsWithheld ||
        ((command->Flags & ATA_FLAGS_48BIT_COMMAND) == 0 && !command->Drive->NeedsThem)) return;
    WRITE_PORT_UCHAR(channel->Ports.Control, CONTROL_SHOW_PREVIOUS);
    for (index = 0; index < PASSED_REGISTERS; index++)
        command->Previous[index] = READ_PORT_UCHAR(channel->Ports.CommandBlock + REGISTER_FEATURES + index);
    WRITE_PORT_UCHAR(channel->Ports.Control, 0);
}

/* The command has ended: the drive has done or refused it, and the driver has
   read the registers; or the channel has been reset (ReadPrevious came first). */
static void NoteEnd(ATA_COMMAND *command)
{
    CHANNEL *channel = command->Drive->Channel;
    UCHAR status = SRB_STATUS_CODE(command->Request.SrbStatus);
    command->IsRead = TRUE;
    if (channel != NULL && channel->Running == command) channel->Running = NULL;
    if (status == SRB_STATUS_SUCCESS || status == SRB_STATUS_ERROR || status == SRB_STATUS_DATA_OVERRUN) ReadPrevious(command);
}

/*----------------------------------------------------------------------------
 * In atapi.sys's import address table.
 *--------------------------------------------------------------------------*/
typedef struct _CHANNEL_WORK {
    SYNCHRONIZED_ROUTINE DriverRoutine;
    PVOID                DriverContext;
    PVOID                Interrupt;
    ATA_COMMAND         *Starting;              /* the request the driver may start now       */
    ATA_COMMAND         *Running;               /* started on this channel before             */
    BOOLEAN              IsTimeOut;             /* and its time is up: a reset comes          */
} CHANNEL_WORK;

static BOOLEAN __stdcall WorkOnChannel(PVOID context)
{
    const CHANNEL_WORK *work = (const CHANNEL_WORK *)context;
    BOOLEAN result;
    if (work->Running != NULL) {
        if (work->Running->Request.SrbStatus != SRB_STATUS_PENDING) NoteEnd(work->Running);
        else if (work->IsTimeOut) ReadPrevious(work->Running);
    }
    if (work->Starting != NULL) {
        PrepareStart(work->Starting, work->DriverContext);
        g_commandBeingStarted = work->Starting;
    }
    result = work->DriverRoutine(work->DriverContext);
    if (work->Starting != NULL) {
        g_commandBeingStarted = NULL;
        FinishStart(work->Starting, work->Interrupt);
    }
    return result;
}

/* Two of the driver's routines get the channel's device object: the one that
   starts the channel's current request, and the one that resets the channel when
   that request's time is up (or, some time after a reset, starts a request that
   had to wait). The others get structures of the driver's own, on its stack. */
static BOOLEAN IsAboutCurrentRequest(const void *context, const ATA_COMMAND *command)
{
    return *(const USHORT *)((const UCHAR *)context + DEVICE_OBJECT_TYPE) == IO_TYPE_DEVICE &&
           *(PVOID const *)((const UCHAR *)context + DEVICE_OBJECT_DRIVER_OBJECT) ==
               *(PVOID const *)((const UCHAR *)command->Drive->DeviceObject + DEVICE_OBJECT_DRIVER_OBJECT) &&
           *(PVOID const *)((const UCHAR *)context + DEVICE_OBJECT_CURRENT_IRP) == command->Irp;
}

static BOOLEAN __stdcall SynchronizeChannel(PVOID interrupt, SYNCHRONIZED_ROUTINE routine, PVOID context)
{
    CHANNEL_WORK work;
    ATA_COMMAND *command;
    BOOLEAN result;
    KIRQL irql;
    if (g_commands == NULL || KeGetCurrentIrql() > DISPATCH_LEVEL) return KeSynchronizeExecution(interrupt, routine, context);
    work.DriverRoutine = routine;
    work.DriverContext = context;
    work.Interrupt = interrupt;
    work.Starting = work.Running = NULL;
    work.IsTimeOut = FALSE;
    irql = KfAcquireSpinLock(&g_commandsLock);
    for (command = g_commands; command != NULL; command = command->Next) {
        if (command->Interrupt == interrupt && !command->IsRead) work.Running = command;
        if (!IsAboutCurrentRequest(context, command)) continue;
        if ((command->Request.SrbFlags & SRB_FLAGS_IS_ACTIVE) == 0) work.Starting = command;
        else work.IsTimeOut = TRUE;
    }
    result = work.Starting != NULL || work.Running != NULL ? KeSynchronizeExecution(interrupt, WorkOnChannel, &work)
                                                           : KeSynchronizeExecution(interrupt, routine, context);
    KfReleaseSpinLock(&g_commandsLock, irql);
    return result;
}

static void __stdcall WriteChannelPort(UCHAR *port, UCHAR value)
{
    const ATA_COMMAND *command = g_commandBeingStarted;
    if (command != NULL && value == ATA_NOP && !command->IsWithheld && command->Drive->Channel != NULL &&
        port == command->Drive->Channel->Ports.CommandBlock + REGISTER_COMMAND)
        value = command->Registers.CommandOrStatus;
    WRITE_PORT_UCHAR(port, value);
}

/* The driver sends a drive its next block at the drive's interrupt. For the
   commands of this file it has nothing to send (DataLength is 0). */
static void __stdcall WriteChannelData(USHORT *port, const USHORT *buffer, ULONG count)
{
    LONG index;
    if (count == 0)
        for (index = 0; index < g_channelCount; index++) {
            ATA_COMMAND *command = g_channels[index].Running;
            if ((UCHAR *)port != g_channels[index].Ports.CommandBlock || command == NULL) continue;
            if (command->Request.SrbStatus == SRB_STATUS_PENDING) SendNextBlock(command);
            return;
        }
    WRITE_PORT_BUFFER_USHORT(port, buffer, count);
}

void ExnBindAtaPassThrough(PVOID imageBase, ULONG imageSize)
{
    static const struct { const WCHAR *RoutineName; PVOID Replacement; } redirections[] = {
        { L"KeSynchronizeExecution",   (PVOID)SynchronizeChannel },
        { L"WRITE_PORT_UCHAR",         (PVOID)WriteChannelPort },
        { L"WRITE_PORT_BUFFER_USHORT", (PVOID)WriteChannelData },
    };
    enum { REDIRECTIONS = sizeof(redirections) / sizeof(redirections[0]) };
    EXN_IMPORT_BINDING bindings[REDIRECTIONS];
    UNICODE_STRING name;
    ULONG index;

    if (g_isBound || InitSafeBootMode == SAFE_BOOT_MINIMAL || ExnImageBuiltForWindowsXp((const UCHAR *)imageBase, imageSize)) return;
    for (index = 0; index < REDIRECTIONS; index++) {
        RtlInitUnicodeString(&name, redirections[index].RoutineName);
        bindings[index].WindowsRoutine = MmGetSystemRoutineAddress(&name);
        bindings[index].XpRoutine = redirections[index].Replacement;
        if (!ExnImageImports(imageBase, imageSize, bindings[index].WindowsRoutine)) return;
    }
    ExnKeepLoadedUntilRestart();                        /* the driver calls into ExNtos.sys from now on */
    ExnReplaceImports(imageBase, imageSize, bindings, REDIRECTIONS);
    g_isBound = TRUE;
}

/*----------------------------------------------------------------------------
 * A command, from the caller's thread.
 *--------------------------------------------------------------------------*/
static NTSTATUS __stdcall CommandIsOver(PVOID deviceObject, PVOID irp, PVOID context)
{
    (void)deviceObject;
    (void)irp;
    KeSetEvent(&((ATA_COMMAND *)context)->IsOver, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static void DescribeRequest(ATA_COMMAND *command)
{
    SCSI_REQUEST_BLOCK *request = &command->Request;
    BOOLEAN isDma = (command->Flags & ATA_FLAGS_USE_DMA) != 0, isWrite = (command->Flags & ATA_FLAGS_DATA_OUT) != 0;
    request->Length = sizeof(*request);
    request->Function = FUNCTION_ATA_COMMAND;
    request->PathId = command->Drive->Address.PathId;
    request->TargetId = command->Drive->Address.TargetId;
    request->Lun = command->Drive->Address.Lun;
    request->SrbFlags = SRB_FLAGS_NO_QUEUE_FREEZE | SRB_FLAGS_DISABLE_AUTOSENSE;
    if (command->Length != 0) request->SrbFlags |= isWrite ? SRB_FLAGS_DATA_OUT : SRB_FLAGS_DATA_IN;
    request->TimeOutValue = command->TimeOut;
    request->OriginalRequest = command->Irp;
    request->CdbLength = 6;
    request->Cdb[0] = isDma ? (isWrite ? SCSI_COMMAND_FOR_DMA_OUT : SCSI_COMMAND_FOR_DMA_IN)
                            : command->Drive->IsPacketDevice ? SCSI_COMMAND_FOR_PIO_ON_PACKET_DEVICE : SCSI_COMMAND_FOR_PIO_ON_DISK;
    if (isDma) {
        request->DataBuffer = command->DriverCommand->Data;
        request->DataTransferLength = command->Length;
    } else {
        request->DataBuffer = command->DriverCommand;
        request->DataTransferLength = DRIVER_COMMAND_HEADER_BYTES + command->DriverDataLength;
    }
}

/* Sends the command and waits for its end. `command` has the caller's part;
   the data are in its driver command. */
static NTSTATUS RunCommand(ATA_COMMAND *command)
{
    PVOID deviceObject = command->Drive->DeviceObject, mdl = NULL, irp;
    ATA_COMMAND *volatile *link;
    const DRIVE_REGISTERS *registers;
    UCHAR *stack, srbStatus;
    NTSTATUS status;
    KIRQL irql;

    irp = IoAllocateIrp(*((const CHAR *)deviceObject + DEVICE_OBJECT_STACK_SIZE), FALSE);
    if (irp == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    command->Irp = irp;
    command->Interrupt = NULL;
    command->IsRead = FALSE;
    KeInitializeEvent(&command->IsOver, NOTIFICATION_EVENT, FALSE);
    DescribeRequest(command);
    if (command->Length != 0) {
        mdl = IoAllocateMdl(command->Request.DataBuffer, command->Request.DataTransferLength, FALSE, FALSE, NULL);
        if (mdl == NULL) {
            IoFreeIrp(irp);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        MmBuildMdlForNonPagedPool(mdl);
        *(PVOID *)((UCHAR *)irp + IRP_MDL_ADDRESS) = mdl;
    }
    stack = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - IO_STACK_LOCATION_BYTES;
    stack[STACK_MAJOR_FUNCTION] = IRP_MJ_SCSI;
    *(SCSI_REQUEST_BLOCK **)(stack + STACK_SCSI_REQUEST_BLOCK) = &command->Request;
    *(IO_COMPLETION_ROUTINE *)(stack + STACK_COMPLETION_ROUTINE) = CommandIsOver;
    *(PVOID *)(stack + STACK_COMPLETION_CONTEXT) = command;
    stack[STACK_CONTROL] = SL_INVOKE_ALWAYS;

    irql = KfAcquireSpinLock(&g_commandsLock);
    command->Next = g_commands;
    g_commands = command;
    KfReleaseSpinLock(&g_commandsLock, irql);

    IofCallDriver(deviceObject, irp);
    KeWaitForSingleObject(&command->IsOver, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);

    irql = KfAcquireSpinLock(&g_commandsLock);
    for (link = &g_commands; *link != command; link = (ATA_COMMAND *volatile *)&(*link)->Next) ;
    *link = command->Next;
    KfReleaseSpinLock(&g_commandsLock, irql);

    status = *(const NTSTATUS *)((const UCHAR *)irp + IRP_IO_STATUS_STATUS);
    if (mdl != NULL) IoFreeMdl(mdl);
    IoFreeIrp(irp);

    /* When the drive has done the command, whether it liked it or not, the
       request has succeeded, and the registers tell. They do, too, when the time
       was up: the driver has read them before it reset the channel. (A command
       for DMA it has then tried once more, see PrepareStart.) */
    srbStatus = SRB_STATUS_CODE(command->Request.SrbStatus);
    registers = command->IsWithheld ? &command->AtReset : &command->DriverCommand->Registers;
    if (command->WasSent && (srbStatus == SRB_STATUS_SUCCESS || srbStatus == SRB_STATUS_ERROR || srbStatus == SRB_STATUS_DATA_OVERRUN ||
                             registers->CommandOrStatus != command->WrittenCommand)) {
        command->Registers = *registers;
        status = STATUS_SUCCESS;
    } else if (command->IsWithheld && command->Interrupt != NULL) {
        status = STATUS_NOT_SUPPORTED;
    }
    if (srbStatus != SRB_STATUS_SUCCESS &&
        (srbStatus != SRB_STATUS_ERROR || command->DataLeft != 0 || command->Request.DataTransferLength == 0 ||
         (command->Flags & ATA_FLAGS_USE_DMA) != 0))
        command->Length = 0;
    return status;
}

/* Room for the driver's registers and `length` bytes of data; the driver is told
   to move them unless they are written, which this file does, or go by DMA. */
static ATA_COMMAND *NewCommand(ATA_DRIVE *drive, USHORT flags, ULONG length)
{
    ATA_COMMAND *command = (ATA_COMMAND *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*command), ATA_POOL_TAG);
    if (command == NULL) return NULL;
    memset(command, 0, sizeof(*command));
    command->DriverCommand = (DRIVER_COMMAND *)ExAllocatePoolWithTag(NONPAGED_POOL, DRIVER_COMMAND_HEADER_BYTES + length, ATA_POOL_TAG);
    if (command->DriverCommand == NULL) {
        ExFreePool(command);
        return NULL;
    }
    memset(command->DriverCommand, 0, DRIVER_COMMAND_HEADER_BYTES + length);
    command->Drive = drive;
    command->Flags = flags;
    command->Length = length;
    if ((flags & (ATA_FLAGS_DATA_OUT | ATA_FLAGS_USE_DMA)) == 0) command->DriverDataLength = length;
    if ((flags & (ATA_FLAGS_DATA_OUT | ATA_FLAGS_USE_DMA)) == ATA_FLAGS_DATA_OUT) {
        command->NextData = command->DriverCommand->Data;
        command->DataLeft = length;
    }
    return command;
}

static void FreeCommand(ATA_COMMAND *command)
{
    ExFreePool(command->DriverCommand);
    ExFreePool(command);
}

/*----------------------------------------------------------------------------
 * The drives.
 *--------------------------------------------------------------------------*/
static void ReleaseDrive(ATA_DRIVE *drive)
{
    if (InterlockedDecrement(&drive->References) == 0) ExFreePool(drive);
}

static ATA_DRIVE *FindDrive(PVOID deviceObject)         /* the lock is held                    */
{
    ATA_DRIVE *drive;
    for (drive = g_drives; drive != NULL && drive->DeviceObject != deviceObject; drive = drive->Next) ;
    if (drive != NULL) InterlockedIncrement(&drive->References);
    return drive;
}

/* What the drive says about itself. */
static NTSTATUS IdentifyDrive(ATA_DRIVE *drive)
{
    ATA_COMMAND *command = NewCommand(drive, ATA_FLAGS_DATA_IN, SECTOR_BYTES);
    const USHORT *words;
    NTSTATUS status;
    if (command == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    command->Registers.CommandOrStatus = drive->IsPacketDevice ? ATA_IDENTIFY_PACKET_DEVICE : ATA_IDENTIFY_DEVICE;
    command->TimeOut = IDENTIFY_TIME_OUT;
    status = RunCommand(command);
    if (NT_SUCCESS(status) && command->Length == SECTOR_BYTES) {
        words = (const USHORT *)command->DriverCommand->Data;
        drive->Has48BitCommands = COMMAND_SETS_ARE_VALID(words[IDENTIFY_COMMAND_SETS]) &&
                                  (words[IDENTIFY_COMMAND_SETS] & words[IDENTIFY_ENABLED_SETS] & COMMAND_SET_48BIT) != 0;
        drive->NeedsThem = drive->Has48BitCommands && (*(const ULONG *)(words + IDENTIFY_SECTORS_48BIT) > SECTORS_OF_28_BITS ||
                                                       *(const ULONG *)(words + IDENTIFY_SECTORS_48BIT + 2) != 0);
        if ((words[IDENTIFY_MULTIPLE_SETTING] & MULTIPLE_SETTING_IS_VALID) != 0 && (UCHAR)words[IDENTIFY_MULTIPLE_SETTING] != 0)
            drive->MultipleBytes = (UCHAR)words[IDENTIFY_MULTIPLE_SETTING] * SECTOR_BYTES;
    }
    FreeCommand(command);
    return status;
}

/* The record of the drive a request came to, referenced for the caller. */
static NTSTATUS OpenDrive(const EXN_CONTROL_REQUEST *request, const SCSI_ADDRESS *address, ATA_DRIVE **found)
{
    static const STORAGE_PROPERTY_QUERY deviceDescriptor = { 0, 0, { 0 } };
    ULONG descriptor[DEVICE_DESCRIPTOR_BYTES / sizeof(ULONG)];
    ATA_DRIVE *drive, *other;
    NTSTATUS status;
    KIRQL irql = KfAcquireSpinLock(&g_drivesLock);
    *found = FindDrive(request->DeviceObject);
    KfReleaseSpinLock(&g_drivesLock, irql);
    if (*found != NULL) return STATUS_SUCCESS;

    memset(descriptor, 0, sizeof(descriptor));
    status = ExnAskDriverItself(request, IOCTL_STORAGE_QUERY_PROPERTY, &deviceDescriptor, sizeof(deviceDescriptor), descriptor,
                                sizeof(descriptor), NULL);
    if (!NT_SUCCESS(status)) return status;
    drive = (ATA_DRIVE *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*drive), ATA_POOL_TAG);
    if (drive == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(drive, 0, sizeof(*drive));
    drive->DeviceObject = request->DeviceObject;
    drive->References = 1;
    drive->Address = *address;
    drive->IsPacketDevice = descriptor[DEVICE_DESCRIPTOR_BUS_TYPE / sizeof(ULONG)] == BUS_TYPE_ATAPI;
    drive->MultipleBytes = SECTOR_BYTES;
    status = IdentifyDrive(drive);
    if (!NT_SUCCESS(status)) {
        ReleaseDrive(drive);
        return status;
    }

    irql = KfAcquireSpinLock(&g_drivesLock);
    other = FindDrive(request->DeviceObject);
    if (other == NULL) {                                /* nobody else was faster              */
        InterlockedIncrement(&drive->References);
        drive->Next = g_drives;
        g_drives = drive;
        *found = drive;
    }
    KfReleaseSpinLock(&g_drivesLock, irql);
    if (other != NULL) {
        ReleaseDrive(drive);
        *found = other;
    }
    return STATUS_SUCCESS;
}

void ExnForgetAtaDrive(PVOID deviceObject)
{
    ATA_DRIVE **link, *drive;
    KIRQL irql = KfAcquireSpinLock(&g_drivesLock);
    for (link = &g_drives; *link != NULL && (*link)->DeviceObject != deviceObject; link = &(*link)->Next) ;
    drive = *link;
    if (drive != NULL) *link = drive->Next;
    KfReleaseSpinLock(&g_drivesLock, irql);
    if (drive != NULL) ReleaseDrive(drive);
}

/* The bus master of the drive's channel. */
static BOOLEAN HasBusMaster(ATA_DRIVE *drive)
{
    BUS_MASTER_INTERFACE interface;
    if (!drive->HasAskedForBusMaster) {
        memset(&interface, 0, sizeof(interface));
        if (NT_SUCCESS(ExnQueryInterface(drive->Channel->DeviceObject, &kBusMasterInterface, sizeof(interface),
                                         BUS_MASTER_INTERFACE_VERSION, &interface))) {
            drive->BusMaster.Context = interface.Context;
            drive->BusMaster.StartTransfer = interface.StartTransfer;
        }
        InterlockedExchange(&drive->HasAskedForBusMaster, TRUE);
    }
    return drive->BusMaster.StartTransfer != NULL;
}

/*----------------------------------------------------------------------------
 * The two control codes.
 *--------------------------------------------------------------------------*/
/* Windows XP's rules for a request. */
static NTSTATUS CheckRequest(const EXN_CONTROL_REQUEST *request, const ATA_PASS_THROUGH *passed, BOOLEAN isDirect)
{
    ULONG alignmentMask = *(const ULONG *)((const UCHAR *)request->DeviceObject + DEVICE_OBJECT_ALIGNMENT);
    ULONG length = passed->DataTransferLength, place = passed->DataBuffer, address, pages;
    IO_SCSI_CAPABILITIES capabilities;

    if (passed->Length != sizeof(*passed)) return STATUS_REVISION_MISMATCH;
    if (isDirect) {
        address = place;
    } else {
        if (place < sizeof(*passed) && length != 0) return STATUS_INVALID_PARAMETER;
        if ((passed->Flags & ATA_FLAGS_DATA_OUT) != 0 && (request->InputLength < place || request->InputLength - place < length))
            return STATUS_INVALID_PARAMETER;
        if ((passed->Flags & ATA_FLAGS_DATA_IN) != 0 && (request->OutputLength < place || request->OutputLength - place < length))
            return STATUS_INVALID_PARAMETER;
        address = (ULONG)request->Buffer + place;
    }
    if ((address & alignmentMask) != 0 || (length & alignmentMask) != 0) return STATUS_INVALID_PARAMETER;
    if (passed->TimeOutValue == 0 || passed->TimeOutValue > TIME_OUT_AT_MOST) return STATUS_INVALID_PARAMETER;
    if (length != 0) {
        memset(&capabilities, 0, sizeof(capabilities));
        if (NT_SUCCESS(ExnAskDriverItself(request, IOCTL_SCSI_GET_CAPABILITIES, NULL, 0, &capabilities, sizeof(capabilities), NULL))) {
            pages = ((address & (PAGE_BYTES - 1)) + PAGE_BYTES - 1 + length) >> PAGE_SHIFT;
            if (length > capabilities.MaximumTransferLength || pages > capabilities.MaximumPhysicalPages) return STATUS_INVALID_PARAMETER;
        }
    }
    return STATUS_SUCCESS;
}

/* The data between a command and an address of the caller's, in the caller's
   thread. Before a command that reads, the address is only tried. */
static NTSTATUS MoveCallersData(const EXN_CONTROL_REQUEST *request, UCHAR *callers, UCHAR *ours, ULONG length, BOOLEAN isToCaller,
                                BOOLEAN isOnlyTried)
{
    NTSTATUS status = STATUS_SUCCESS;
    __try {
        if (request->RequestorMode != KERNEL_MODE) {
            if (isToCaller) ProbeForWrite(callers, length, 1);
            else ProbeForRead(callers, length, 1);
        }
        if (!isOnlyTried) memcpy(isToCaller ? callers : ours, isToCaller ? ours : callers, length);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        /* What Windows XP says when the pages cannot be locked. */
        status = STATUS_INSUFFICIENT_RESOURCES;
    }
    return status;
}

static NTSTATUS PassThrough(EXN_CONTROL_REQUEST *request, BOOLEAN isDirect)
{
    ATA_PASS_THROUGH *passed = (ATA_PASS_THROUGH *)request->Buffer;
    SCSI_ADDRESS address;
    ATA_COMMAND *command;
    ATA_DRIVE *drive;
    USHORT flags;
    ULONG length;
    UCHAR *data;
    NTSTATUS status;

    /* A channel itself has no address on it: the request is the driver's to
       refuse, and so is every one while the driver is not served. */
    if (!g_isBound || !NT_SUCCESS(ExnAskDriverItself(request, IOCTL_SCSI_GET_ADDRESS, NULL, 0, &address, sizeof(address), NULL)))
        return EXN_LEFT_TO_THE_DRIVER;
    if (request->InputLength < sizeof(*passed)) return STATUS_INVALID_PARAMETER;
    passed->PathId = address.PathId;
    passed->TargetId = address.TargetId;
    passed->Lun = address.Lun;
    status = CheckRequest(request, passed, isDirect);
    if (!NT_SUCCESS(status)) return status;

    flags = passed->Flags;
    length = (flags & (ATA_FLAGS_DATA_IN | ATA_FLAGS_DATA_OUT)) != 0 ? passed->DataTransferLength : 0;
    if (length == 0) flags &= ~(ATA_FLAGS_DATA_IN | ATA_FLAGS_DATA_OUT | ATA_FLAGS_USE_DMA);
    if ((flags & ATA_FLAGS_DATA_IN) != 0 && (flags & ATA_FLAGS_DATA_OUT) != 0) return STATUS_INVALID_PARAMETER;
    data = isDirect ? (UCHAR *)passed->DataBuffer : request->Buffer + passed->DataBuffer;
    if (isDirect && (flags & ATA_FLAGS_DATA_IN) != 0) {
        status = MoveCallersData(request, data, NULL, length, TRUE, TRUE);
        if (!NT_SUCCESS(status)) return status;
    }

    status = OpenDrive(request, &address, &drive);
    if (!NT_SUCCESS(status)) return status;
    if ((flags & ATA_FLAGS_48BIT_COMMAND) != 0 && !drive->Has48BitCommands) {
        status = STATUS_INVALID_DEVICE_REQUEST;         /* as Windows XP answers               */
    } else if ((flags & (ATA_FLAGS_48BIT_COMMAND | ATA_FLAGS_DATA_OUT | ATA_FLAGS_USE_DMA)) != 0 &&
               (drive->Channel == NULL || drive->Channel->Ports.CommandBlock == NULL)) {
        status = STATUS_NOT_SUPPORTED;
    } else if ((flags & ATA_FLAGS_USE_DMA) != 0 && !HasBusMaster(drive)) {
        status = STATUS_NOT_SUPPORTED;
    } else if ((command = NewCommand(drive, flags, length)) == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
    } else {
        memcpy(&command->Registers, passed->CurrentRegisters, PASSED_REGISTERS);
        memcpy(command->Previous, passed->PreviousRegisters, PASSED_REGISTERS);
        command->TimeOut = passed->TimeOutValue;
        if ((flags & ATA_FLAGS_DATA_OUT) != 0 && !isDirect) memcpy(command->DriverCommand->Data, data, length);
        else if ((flags & ATA_FLAGS_DATA_OUT) != 0) status = MoveCallersData(request, data, command->DriverCommand->Data, length, FALSE, FALSE);
        if (NT_SUCCESS(status)) {
            status = RunCommand(command);
            if (!isDirect && (flags & ATA_FLAGS_DATA_IN) != 0) {
                /* Nothing between the structure and the data is handed out. */
                memset(passed + 1, 0, passed->DataBuffer - sizeof(*passed));
                memcpy(data, command->DriverCommand->Data, command->Length);
            } else if ((flags & ATA_FLAGS_DATA_IN) != 0 && command->Length != 0) {
                NTSTATUS moved = MoveCallersData(request, data, command->DriverCommand->Data, command->Length, TRUE, FALSE);
                if (!NT_SUCCESS(moved)) status = moved;
            }
            memcpy(passed->CurrentRegisters, &command->Registers, PASSED_REGISTERS);
            memcpy(passed->PreviousRegisters, command->Previous, PASSED_REGISTERS);
            passed->CurrentRegisters[PASSED_REGISTERS] = passed->PreviousRegisters[PASSED_REGISTERS] = 0;
            passed->DataTransferLength = command->Length;
            request->Returned = sizeof(*passed);
            if (!isDirect && (flags & ATA_FLAGS_DATA_IN) != 0) request->Returned = passed->DataBuffer + command->Length;
            if (request->Returned > request->OutputLength) request->Returned = request->OutputLength;
        }
        FreeCommand(command);
    }
    ReleaseDrive(drive);
    return status;
}

static NTSTATUS PassThroughWithData(EXN_CONTROL_REQUEST *request)
{
    return PassThrough(request, FALSE);
}

static NTSTATUS PassThroughWithAddress(EXN_CONTROL_REQUEST *request)
{
    return PassThrough(request, TRUE);
}

const EXN_CONTROL_CODE g_exnAtaControlCodes[] = {
    { IOCTL_ATA_PASS_THROUGH,        PassThroughWithData },
    { IOCTL_ATA_PASS_THROUGH_DIRECT, PassThroughWithAddress },
    { 0, NULL }
};
