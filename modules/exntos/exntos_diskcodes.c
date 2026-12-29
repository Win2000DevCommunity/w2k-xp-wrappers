/*============================================================================
 * exntos_diskcodes.c -- Windows XP's control codes of disks, partitions and
 *                       basic volumes on Windows 2000.
 *
 * WHAT WINDOWS XP ADDED (disk.sys, partmgr.sys and ftdisk.sys 5.1.2600.5512,
 * read with their public symbols)
 * --------------------------------------------------------------------------
 *   IOCTL_DISK_GET_DRIVE_GEOMETRY_EX   the geometry with the disk's size in
 *       bytes; with more room also what tells the disk from others (its
 *       signature) and what the BIOS said about it
 *   IOCTL_DISK_GET_LENGTH_INFO         the size of a disk, a partition or a
 *       volume in bytes
 *   IOCTL_DISK_GET_PARTITION_INFO_EX, _SET_PARTITION_INFO_EX,
 *   IOCTL_DISK_GET_DRIVE_LAYOUT_EX, _SET_DRIVE_LAYOUT_EX
 *       a partition and the disk's table of them, in the form that has room
 *       for a GUID partition table
 *   IOCTL_DISK_CREATE_DISK             an empty partition table
 *   IOCTL_DISK_UPDATE_PROPERTIES       the table was changed by writing to the
 *       disk: look at it again
 *   IOCTL_DISK_GET_WRITE_CACHE_STATE   whether the disk's write cache has to
 *       stay off
 *   IOCTL_DISK_PERFORMANCE_OFF         ends the counting that a request for
 *       the performance counters began
 *   IOCTL_VOLUME_IS_PARTITION          whether a volume is a partition
 *   IOCTL_MOUNTDEV_QUERY_STABLE_GUID   a GUID partition's own GUID
 *   IOCTL_PARTMGR_CHECK_UNCLAIMED_PARTITIONS  under a new number
 *   IOCTL_PARTMGR_QUERY_DISK_SIGNATURE the signature alone
 * And a disk whose layout is set tells the programs that watch it
 * (GUID_IO_DISK_LAYOUT_CHANGE).
 *
 * The 32-bit Windows XP has no GUID partition tables either: its disk driver
 * shows such a disk as its protective MBR says (one partition of type EE) and
 * refuses to write one. So does this file.
 *
 * ON WINDOWS 2000
 * ---------------
 * What the disk is and what its table says comes from Windows 2000's own
 * drivers, asked with the older codes at the same device; only the form is new.
 * Setting a layout goes the same way: Windows 2000's disk driver writes it and
 * brings its partitions' devices in line. An empty table is written as Windows
 * XP's kernel writes it (ExnIoCreateDisk); reading the layout then makes
 * Windows 2000's driver look at the disk again.
 *
 * The volume manager gets codes for a volume of several partitions, which it
 * answers itself; those for a volume that is one partition it passes to the
 * partition's device, as Windows XP's does.
 *============================================================================*/
#include "exntos.h"
#include "exntos_disk.h"
#include "exntos_class.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) void     __stdcall IoInvalidateDeviceRelations(PVOID physicalDevice, int relationType);
#define DISK_POOL_TAG                           0x6B734445UL    /* "EDsk" */
#define BUS_RELATIONS                           0

#define IOCTL_SCSI_GET_ADDRESS                  0x00041018UL
#define IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS    0x00560000UL
#define IOCTL_VOLUME_IS_PARTITION               0x00560028UL
#define IOCTL_MOUNTDEV_QUERY_STABLE_GUID        0x004D0018UL
#define IOCTL_PARTMGR_CHECK_UNCLAIMED_2000      0x00700000UL    /* the same request on both systems, */
#define IOCTL_PARTMGR_CHECK_UNCLAIMED_XP        0x0070C000UL    /* under two numbers                 */
#define IOCTL_PARTMGR_QUERY_DISK_SIGNATURE      0x00704008UL

/*----------------------------------------------------------------------------
 * The device.
 *--------------------------------------------------------------------------*/
static PVOID WholeDiskOf(PVOID deviceObject) { return *(PVOID *)(ExnWholeDiskExtensionOf(deviceObject) + CLASS_DEVICE_OBJECT); }
static BOOLEAN IsWholeDisk(PVOID deviceObject)
{
    return (ExnClassExtensionOf(deviceObject)[CLASS_FLAGS] & CLASS_FLAG_IS_WHOLE_DISK) != 0;
}

/* What Windows XP's drivers answer when the output does not fit. */
static NTSTATUS TooSmall(EXN_CONTROL_REQUEST *request, ULONG neededLength)
{
    request->Returned = neededLength;
    return STATUS_BUFFER_TOO_SMALL;
}

/*----------------------------------------------------------------------------
 * One partition, and lengths. Windows 2000's IOCTL_DISK_GET_PARTITION_INFO
 * answers for a whole disk (its length is the disk's), for a partition and for
 * a volume of several partitions.
 *--------------------------------------------------------------------------*/
static NTSTATUS AskPartition(const EXN_CONTROL_REQUEST *request, EXN_PARTITION_INFORMATION *partition)
{
    ULONG returned;
    NTSTATUS status = ExnAskDevice(request, IOCTL_DISK_GET_PARTITION_INFO, NULL, 0, partition, sizeof(*partition), &returned);
    return NT_SUCCESS(status) && returned < sizeof(*partition) ? STATUS_INVALID_DEVICE_REQUEST : status;
}

static NTSTATUS GetLengthInfo(EXN_CONTROL_REQUEST *request)
{
    EXN_PARTITION_INFORMATION partition;
    NTSTATUS status;
    if (request->OutputLength < sizeof(LONGLONG)) return TooSmall(request, sizeof(LONGLONG));
    status = AskPartition(request, &partition);
    if (!NT_SUCCESS(status)) return status;
    *(LONGLONG *)request->Buffer = partition.PartitionLength;
    request->Returned = sizeof(LONGLONG);
    return STATUS_SUCCESS;
}

static NTSTATUS GetPartitionInfoEx(EXN_CONTROL_REQUEST *request)
{
    EXN_PARTITION_INFORMATION partition;
    NTSTATUS status;
    if (request->OutputLength < sizeof(EXN_PARTITION_INFORMATION_EX))
        return TooSmall(request, sizeof(EXN_PARTITION_INFORMATION));    /* the size Windows XP names, not the one it needs */
    status = AskPartition(request, &partition);
    if (!NT_SUCCESS(status)) return status;
    ExnExtendPartition(&partition, (EXN_PARTITION_INFORMATION_EX *)request->Buffer);
    request->Returned = sizeof(EXN_PARTITION_INFORMATION_EX);
    return STATUS_SUCCESS;
}

/* Another type for the partition. */
static NTSTATUS SetPartitionInfoEx(EXN_CONTROL_REQUEST *request)
{
    const EXN_SET_PARTITION_INFORMATION_EX *information = (const EXN_SET_PARTITION_INFORMATION_EX *)request->Buffer;
    if (request->InputLength < sizeof(*information)) return STATUS_INFO_LENGTH_MISMATCH;
    if (information->PartitionStyle != PARTITION_STYLE_MBR) return STATUS_NOT_SUPPORTED;
    return ExnAskDevice(request, IOCTL_DISK_SET_PARTITION_INFO, &information->u.Mbr.PartitionType, sizeof(UCHAR), NULL, 0, NULL);
}

/*----------------------------------------------------------------------------
 * The layout of a disk.
 *--------------------------------------------------------------------------*/
#define FIRST_LAYOUT_ENTRIES                    64u             /* a first try               */
#define LARGEST_LAYOUT_ENTRIES                  4096u

/* What IOCTL_DISK_GET_DRIVE_LAYOUT says, in pool memory. Windows 2000's driver
   reads the table from the disk each time and brings the partitions' devices
   in line with it. */
static NTSTATUS AskLayout(const EXN_CONTROL_REQUEST *request, EXN_DRIVE_LAYOUT **layout)
{
    ULONG entries, returned;
    NTSTATUS status = STATUS_BUFFER_TOO_SMALL;
    for (entries = FIRST_LAYOUT_ENTRIES; status == STATUS_BUFFER_TOO_SMALL && entries <= LARGEST_LAYOUT_ENTRIES; entries *= 4) {
        ULONG bytes = EXN_DRIVE_LAYOUT_HEADER_BYTES + entries * sizeof(EXN_PARTITION_INFORMATION);
        EXN_DRIVE_LAYOUT *answer = (EXN_DRIVE_LAYOUT *)ExAllocatePoolWithTag(NONPAGED_POOL, bytes, DISK_POOL_TAG);
        if (answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        status = ExnAskDevice(request, IOCTL_DISK_GET_DRIVE_LAYOUT, NULL, 0, answer, bytes, &returned);
        if (NT_SUCCESS(status) && (returned < EXN_DRIVE_LAYOUT_HEADER_BYTES || answer->PartitionCount > entries))
            status = STATUS_INVALID_DEVICE_REQUEST;             /* not a disk driver's answer */
        if (NT_SUCCESS(status)) {
            *layout = answer;
            return status;
        }
        ExFreePool(answer);
    }
    return status;
}

static NTSTATUS GetDriveLayoutEx(EXN_CONTROL_REQUEST *request)
{
    EXN_DISK_GEOMETRY geometry;
    LONGLONG diskSize;
    EXN_DRIVE_LAYOUT *layout;
    EXN_DRIVE_LAYOUT_EX *extended;
    ULONG bytes;
    NTSTATUS status = AskLayout(request, &layout);
    if (!NT_SUCCESS(status)) return status;
    if (layout->PartitionCount != 0 && layout->PartitionEntry[0].PartitionType == PARTITION_TYPE_GPT_PROTECTIVE &&
        NT_SUCCESS(ExnReadDiskGeometry(request->DeviceObject, &geometry, &diskSize)))
        ExnLimitProtectivePartitions(layout, diskSize);
    bytes = EXN_DRIVE_LAYOUT_EX_HEADER_BYTES + layout->PartitionCount * sizeof(EXN_PARTITION_INFORMATION_EX);
    extended = request->OutputLength < bytes ? NULL : ExnExtendLayout(layout);
    ExFreePool(layout);
    if (request->OutputLength < bytes) return TooSmall(request, bytes);
    if (extended == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memcpy(request->Buffer, extended, bytes);
    ExFreePool(extended);
    request->Returned = bytes;
    return STATUS_SUCCESS;
}

/* The programs and drivers that watch the disk hear that its layout was set,
   as Windows XP's disk driver tells them, whatever came of it. */
static void ReportLayoutChange(PVOID deviceObject)
{
    static const EXN_GUID kLayoutChange =               /* GUID_IO_DISK_LAYOUT_CHANGE */
        { 0x11DFF54C, 0x8469, 0x41F9, { 0xB3, 0xDE, 0xEF, 0x83, 0x64, 0x87, 0xC5, 0x4A } };
    ExnReportDeviceEvent(deviceObject, &kLayoutChange);
}

/* IOCTL_DISK_SET_DRIVE_LAYOUT, which Windows 2000's driver knows: the report is
   new, and the number of partitions in the answer. (Windows 2000's kernel
   leaves the number of tables there, a quarter of it.) */
static NTSTATUS SetDriveLayout(EXN_CONTROL_REQUEST *request)
{
    EXN_DRIVE_LAYOUT *layout = (EXN_DRIVE_LAYOUT *)request->Buffer;
    ULONG partitionCount = request->InputLength < EXN_DRIVE_LAYOUT_HEADER_BYTES ? 0 : layout->PartitionCount, returned = 0;
    NTSTATUS status = ExnAskDriverItself(request, IOCTL_DISK_SET_DRIVE_LAYOUT, request->Buffer, request->InputLength,
                                         request->Buffer, request->OutputLength, &returned);
    if (NT_SUCCESS(status) && returned >= EXN_DRIVE_LAYOUT_HEADER_BYTES) layout->PartitionCount = partitionCount;
    request->Returned = returned;
    ReportLayoutChange(request->DeviceObject);
    return status;
}

/* An empty partition table, and Windows 2000's driver sees that the partitions
   are gone. */
static NTSTATUS WriteEmptyTable(const EXN_CONTROL_REQUEST *request, const EXN_CREATE_DISK *disk)
{
    EXN_DRIVE_LAYOUT *layout;
    NTSTATUS status = ExnIoCreateDisk(WholeDiskOf(request->DeviceObject), disk);
    if (NT_SUCCESS(AskLayout(request, &layout))) ExFreePool(layout);
    return status;
}

static NTSTATUS SetDriveLayoutEx(EXN_CONTROL_REQUEST *request)
{
    EXN_DRIVE_LAYOUT_EX *extended = (EXN_DRIVE_LAYOUT_EX *)request->Buffer;
    EXN_DRIVE_LAYOUT *layout;
    EXN_CREATE_DISK emptyDisk;
    ULONG bytes, index;
    NTSTATUS status;

    if (request->InputLength < EXN_DRIVE_LAYOUT_EX_HEADER_BYTES) {
        request->Returned = EXN_DRIVE_LAYOUT_EX_HEADER_BYTES;
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    bytes = EXN_DRIVE_LAYOUT_EX_HEADER_BYTES + extended->PartitionCount * sizeof(EXN_PARTITION_INFORMATION_EX);
    if (extended->PartitionCount > LARGEST_LAYOUT_ENTRIES || request->InputLength < bytes) {
        request->Returned = bytes;
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if (extended->PartitionCount == 0) {
        /* No partition: the disk gets an empty table of the kind it has. */
        memset(&emptyDisk, 0, sizeof(emptyDisk));
        emptyDisk.PartitionStyle = PARTITION_STYLE_MBR;
        emptyDisk.u.Mbr.Signature = extended->u.Mbr.Signature;
        status = WriteEmptyTable(request, &emptyDisk);
    } else if (extended->PartitionStyle != PARTITION_STYLE_MBR) {
        status = STATUS_NOT_SUPPORTED;
    } else {
        layout = ExnReduceLayout(extended);
        if (layout == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        /* The driver numbers the partitions and gives the layout back. */
        status = ExnAskDriverItself(request, IOCTL_DISK_SET_DRIVE_LAYOUT, layout,
                                    EXN_DRIVE_LAYOUT_HEADER_BYTES + layout->PartitionCount * sizeof(layout->PartitionEntry[0]),
                                    layout, EXN_DRIVE_LAYOUT_HEADER_BYTES + layout->PartitionCount * sizeof(layout->PartitionEntry[0]),
                                    NULL);
        for (index = 0; NT_SUCCESS(status) && index < extended->PartitionCount; index++)
            extended->PartitionEntry[index].PartitionNumber = layout->PartitionEntry[index].PartitionNumber;
        ExFreePool(layout);
    }
    if (NT_SUCCESS(status)) request->Returned = request->OutputLength < bytes ? request->OutputLength : bytes;
    ReportLayoutChange(request->DeviceObject);
    return status;
}

static NTSTATUS CreateDisk(EXN_CONTROL_REQUEST *request)
{
    const EXN_CREATE_DISK *disk = (const EXN_CREATE_DISK *)request->Buffer;
    if (request->InputLength < sizeof(*disk)) return STATUS_INFO_LENGTH_MISMATCH;
    if (disk->PartitionStyle == PARTITION_STYLE_GPT) return STATUS_INVALID_PARAMETER;
    return WriteEmptyTable(request, disk);
}

/* The table was written without the driver: it looks at the disk again when
   the Plug and Play manager asks it for the partitions. */
static NTSTATUS UpdateProperties(EXN_CONTROL_REQUEST *request)
{
    if (IsWholeDisk(request->DeviceObject))
        IoInvalidateDeviceRelations(*(PVOID *)(ExnClassExtensionOf(request->DeviceObject) + WHOLE_DISK_PHYSICAL_DEVICE), BUS_RELATIONS);
    return STATUS_SUCCESS;
}

/* DISK_WRITE_CACHE_STATE, of the drives the driver knows for a write cache
   that loses data. */
static NTSTATUS GetWriteCacheState(EXN_CONTROL_REQUEST *request)
{
    enum { WriteCacheNormal, WriteCacheForceDisable, WriteCacheDisableNotSupported };
    ULONG specialFlags;
    if (request->OutputLength < sizeof(ULONG)) return TooSmall(request, sizeof(ULONG));
    specialFlags = *(const ULONG *)(ExnWholeDiskExtensionOf(request->DeviceObject) + WHOLE_DISK_SPECIAL_FLAGS);
    *(ULONG *)request->Buffer = (specialFlags & SPECIAL_DISABLE_WRITE_CACHE) != 0  ? WriteCacheForceDisable
                              : (specialFlags & SPECIAL_WRITE_CACHE_STAYS_ON) != 0 ? WriteCacheDisableNotSupported
                                                                                   : WriteCacheNormal;
    request->Returned = sizeof(ULONG);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * IOCTL_DISK_GET_DRIVE_GEOMETRY_EX.
 *--------------------------------------------------------------------------*/
typedef struct _GEOMETRY_ANSWER {
    EXN_DISK_GEOMETRY_EX Disk;
    struct {                                            /* DISK_PARTITION_INFO           */
        ULONG Size, PartitionStyle, Signature, CheckSum, Reserved[2];
    } Partition;
    EXN_DISK_DETECTION Detection;                       /* DISK_DETECTION_INFO           */
} GEOMETRY_ANSWER;
typedef char AssertGeometryAnswerSize[sizeof(GEOMETRY_ANSWER) == 0x70 ? 1 : -1];
#define GEOMETRY_ANSWER_WITH_PARTITION          0x38u

/* The signature in the partition table; and the checksum of the first sector,
   which Windows XP's driver computes for fixed disks. */
static void ReadIdentity(PVOID wholeDisk, ULONG sectorSize, ULONG *signature, ULONG *checkSum)
{
    EXN_DISK_SIGNATURE firstSector;
    PVOID layout;
    if (NT_SUCCESS(ExnIoReadPartitionTable(wholeDisk, sectorSize, FALSE, &layout))) {
        *signature = ((const EXN_DRIVE_LAYOUT *)layout)->Signature;
        ExFreePool(layout);
    }
    if (!ExnHasRemovableMedia(wholeDisk) && NT_SUCCESS(ExnIoReadDiskSignature(wholeDisk, sectorSize, &firstSector)) &&
        firstSector.PartitionStyle == PARTITION_STYLE_MBR)
        *checkSum = firstSector.u.Mbr.CheckSum;
}

static NTSTATUS GetDriveGeometryEx(EXN_CONTROL_REQUEST *request)
{
    PVOID wholeDisk = WholeDiskOf(request->DeviceObject);
    GEOMETRY_ANSWER answer;
    ULONG bytes = request->OutputLength < sizeof(answer) ? request->OutputLength : sizeof(answer);
    NTSTATUS status;

    if (request->OutputLength < sizeof(answer.Disk)) return TooSmall(request, 0);
    memset(&answer, 0, sizeof(answer));
    status = ExnReadOlderDiskGeometry(wholeDisk, &answer.Disk.Geometry, &answer.Disk.DiskSize);
    if (!NT_SUCCESS(status)) return status;
    if (bytes >= GEOMETRY_ANSWER_WITH_PARTITION) {
        answer.Partition.Size = sizeof(answer.Partition);
        answer.Partition.PartitionStyle = PARTITION_STYLE_MBR;
        ReadIdentity(wholeDisk, answer.Disk.Geometry.BytesPerSector, &answer.Partition.Signature, &answer.Partition.CheckSum);
    }
    if (bytes == sizeof(answer)) {
        answer.Detection.Size = sizeof(answer.Detection);
        if (!ExnHasRemovableMedia(wholeDisk))
            ExnFindBiosDisk(answer.Partition.Signature, answer.Partition.CheckSum, &answer.Detection);
    }
    memcpy(request->Buffer, &answer, bytes);
    request->Returned = bytes;
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The performance counters. On Windows XP the partition manager and the volume
 * manager count for a disk or a volume while somebody asks for it, on Windows
 * 2000 diskperf.sys, above both, for every disk it is on: a request for the
 * counters that comes down to the managers finds nothing counted.
 *--------------------------------------------------------------------------*/
#define DISK_PERFORMANCE_BYTES                  0x58u

NTSTATUS ExnGetDiskPerformance(EXN_CONTROL_REQUEST *request)
{
    return request->OutputLength < DISK_PERFORMANCE_BYTES ? STATUS_BUFFER_TOO_SMALL : STATUS_UNSUCCESSFUL;
}

/* Ends the counting that IOCTL_DISK_PERFORMANCE began, if any; diskperf.sys's
   goes on, as Windows XP's does when others need it. */
NTSTATUS ExnEndDiskPerformance(EXN_CONTROL_REQUEST *request)
{
    (void)request;
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The partition manager's own codes.
 *--------------------------------------------------------------------------*/
static NTSTATUS CheckUnclaimedPartitions(EXN_CONTROL_REQUEST *request)
{
    if (ExnHasRemovableMedia(request->DeviceObject)) return EXN_LEFT_TO_THE_DRIVER;
    return ExnAskDevice(request, IOCTL_PARTMGR_CHECK_UNCLAIMED_2000, NULL, 0, NULL, 0, NULL);
}

static NTSTATUS QueryDiskSignature(EXN_CONTROL_REQUEST *request)
{
    EXN_DISK_GEOMETRY geometry;
    PVOID layout;
    NTSTATUS status;
    if (ExnHasRemovableMedia(request->DeviceObject)) return EXN_LEFT_TO_THE_DRIVER;
    if (request->OutputLength < sizeof(ULONG)) return STATUS_INVALID_PARAMETER;
    status = ExnAskDevice(request, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &geometry, sizeof(geometry), NULL);
    if (NT_SUCCESS(status)) status = ExnIoReadPartitionTable(request->DeviceObject, geometry.BytesPerSector, FALSE, &layout);
    if (!NT_SUCCESS(status)) return status;
    *(ULONG *)request->Buffer = ((const EXN_DRIVE_LAYOUT *)layout)->Signature;
    ExFreePool(layout);
    request->Returned = sizeof(ULONG);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The volume manager's own codes.
 *--------------------------------------------------------------------------*/
/* Whether the volume is a partition, or a mirror of partitions: either has a
   whole partition's contents on one disk. The volume manager passes
   IOCTL_SCSI_GET_ADDRESS on to the disk of just these. */
static NTSTATUS IsPartition(EXN_CONTROL_REQUEST *request)
{
    struct { ULONG Count; ULONG DiskNumber[2]; LONGLONG StartingOffset, Length; } oneExtent;    /* VOLUME_DISK_EXTENTS */
    UCHAR scsiAddress[8];
    if (NT_SUCCESS(ExnAskDevice(request, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, &oneExtent, sizeof(oneExtent), NULL)) ||
        NT_SUCCESS(ExnAskDevice(request, IOCTL_SCSI_GET_ADDRESS, NULL, 0, scsiAddress, sizeof(scsiAddress), NULL)))
        return STATUS_SUCCESS;
    return STATUS_UNSUCCESSFUL;
}

/* A GUID partition's own GUID: Windows 2000 has no such volume. */
static NTSTATUS QueryStableGuid(EXN_CONTROL_REQUEST *request)
{
    (void)request;
    return STATUS_UNSUCCESSFUL;
}

/*----------------------------------------------------------------------------
 * The lists.
 *--------------------------------------------------------------------------*/
const EXN_CONTROL_CODE g_exnDiskControlCodes[] = {
    { IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, GetDriveGeometryEx },
    { IOCTL_DISK_GET_LENGTH_INFO,       GetLengthInfo },
    { IOCTL_DISK_GET_PARTITION_INFO_EX, GetPartitionInfoEx },
    { IOCTL_DISK_SET_PARTITION_INFO_EX, SetPartitionInfoEx },
    { IOCTL_DISK_GET_DRIVE_LAYOUT_EX,   GetDriveLayoutEx },
    { IOCTL_DISK_SET_DRIVE_LAYOUT,      SetDriveLayout },
    { IOCTL_DISK_SET_DRIVE_LAYOUT_EX,   SetDriveLayoutEx },
    { IOCTL_DISK_CREATE_DISK,           CreateDisk },
    { IOCTL_DISK_UPDATE_PROPERTIES,     UpdateProperties },
    { IOCTL_DISK_GET_WRITE_CACHE_STATE, GetWriteCacheState },
    { IOCTL_STORAGE_GET_HOTPLUG_INFO,   ExnGetHotplugInformation },
    { IOCTL_STORAGE_SET_HOTPLUG_INFO,   ExnSetHotplugInformation },
    { IOCTL_STORAGE_PREDICT_FAILURE,    ExnPredictDiskFailure },
    { 0, NULL }
};

const EXN_CONTROL_CODE g_exnPartitionManagerCodes[] = {
    { IOCTL_DISK_PERFORMANCE,             ExnGetDiskPerformance },
    { IOCTL_DISK_PERFORMANCE_OFF,         ExnEndDiskPerformance },
    { IOCTL_PARTMGR_CHECK_UNCLAIMED_XP,   CheckUnclaimedPartitions },
    { IOCTL_PARTMGR_QUERY_DISK_SIGNATURE, QueryDiskSignature },
    { 0, NULL }
};

const EXN_CONTROL_CODE g_exnVolumeManagerCodes[] = {
    { IOCTL_DISK_GET_LENGTH_INFO,       GetLengthInfo },
    { IOCTL_DISK_GET_PARTITION_INFO_EX, GetPartitionInfoEx },
    { IOCTL_DISK_SET_PARTITION_INFO_EX, SetPartitionInfoEx },
    { IOCTL_DISK_GET_DRIVE_LAYOUT_EX,   GetDriveLayoutEx },
    { IOCTL_DISK_PERFORMANCE,           ExnGetDiskPerformance },
    { IOCTL_DISK_PERFORMANCE_OFF,       ExnEndDiskPerformance },
    { IOCTL_VOLUME_IS_PARTITION,        IsPartition },
    { IOCTL_MOUNTDEV_QUERY_STABLE_GUID, QueryStableGuid },
    { 0, NULL }
};
