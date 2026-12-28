/*============================================================================
 * exntos_disk.h -- the structures and control codes of disks, partitions and
 *                  volumes, in the forms of both systems, for the parts of
 *                  ExNtos.sys that work with disks:
 *                    exntos_partitionex.c  Windows XP's partition routines
 *                    exntos_diskcodes.c    Windows XP's control codes of
 *                                          disks, partitions and volumes
 *
 * Windows XP describes a partition and a disk's layout in an extended form
 * that has room for a GUID partition table; the names here follow the DDK's
 * (PARTITION_INFORMATION_EX is EXN_PARTITION_INFORMATION_EX, ...).
 *============================================================================*/
#ifndef EXNTOS_DISK_H
#define EXNTOS_DISK_H


/* What both systems' disk drivers answer ... */
#define IOCTL_DISK_GET_DRIVE_GEOMETRY           0x00070000UL
#define IOCTL_DISK_PERFORMANCE                  0x00070020UL
#define IOCTL_DISK_GET_PARTITION_INFO           0x00074004UL
#define IOCTL_DISK_SET_PARTITION_INFO           0x0007C008UL
#define IOCTL_DISK_GET_DRIVE_LAYOUT             0x0007400CUL
#define IOCTL_DISK_SET_DRIVE_LAYOUT             0x0007C010UL
#define IOCTL_DISK_GET_CACHE_SETTING            0x000740E0UL
#define IOCTL_DISK_DELETE_DRIVE_LAYOUT          0x0007C100UL
/* ... and what Windows XP's answer besides. */
#define IOCTL_DISK_GET_PARTITION_INFO_EX        0x00070048UL
#define IOCTL_DISK_SET_PARTITION_INFO_EX        0x0007C04CUL
#define IOCTL_DISK_GET_DRIVE_LAYOUT_EX          0x00070050UL
#define IOCTL_DISK_SET_DRIVE_LAYOUT_EX          0x0007C054UL
#define IOCTL_DISK_CREATE_DISK                  0x0007C058UL
#define IOCTL_DISK_GET_LENGTH_INFO              0x0007405CUL
#define IOCTL_DISK_PERFORMANCE_OFF              0x00070060UL
#define IOCTL_DISK_GET_DRIVE_GEOMETRY_EX        0x000700A0UL
#define IOCTL_DISK_GET_WRITE_CACHE_STATE        0x000740DCUL
#define IOCTL_DISK_UPDATE_PROPERTIES            0x00070140UL

typedef struct _EXN_DISK_GEOMETRY {
    LONGLONG Cylinders;
    ULONG    MediaType;                                 /* 12: fixed, 11: removable      */
    ULONG    TracksPerCylinder, SectorsPerTrack, BytesPerSector;
} EXN_DISK_GEOMETRY;
typedef struct _EXN_DISK_GEOMETRY_EX { EXN_DISK_GEOMETRY Geometry; LONGLONG DiskSize; } EXN_DISK_GEOMETRY_EX;
typedef char AssertDiskGeometryExSize[sizeof(EXN_DISK_GEOMETRY_EX) == 0x20 ? 1 : -1];

/*----------------------------------------------------------------------------
 * Partitions and layouts: the older form, for a master boot record (MBR).
 *--------------------------------------------------------------------------*/
typedef struct _EXN_PARTITION_INFORMATION {
    LONGLONG StartingOffset, PartitionLength;
    ULONG    HiddenSectors, PartitionNumber;
    UCHAR    PartitionType;
    BOOLEAN  BootIndicator, RecognizedPartition, RewritePartition;
} EXN_PARTITION_INFORMATION;
typedef char AssertPartitionInformationSize[sizeof(EXN_PARTITION_INFORMATION) == 0x20 ? 1 : -1];
typedef struct _EXN_DRIVE_LAYOUT {
    ULONG PartitionCount, Signature;
    EXN_PARTITION_INFORMATION PartitionEntry[1];
} EXN_DRIVE_LAYOUT;
#define EXN_DRIVE_LAYOUT_HEADER_BYTES           0x08u
#define PARTITION_TYPE_GPT_PROTECTIVE           0xEEu           /* in front of a GUID partition table */

/*----------------------------------------------------------------------------
 * The extended form, for either kind of table.
 *--------------------------------------------------------------------------*/
#define PARTITION_STYLE_MBR                     0u
#define PARTITION_STYLE_GPT                     1u
#define PARTITION_STYLE_RAW                     2u

typedef struct _EXN_MBR_PARTITION {
    UCHAR   PartitionType;
    BOOLEAN BootIndicator, RecognizedPartition;
    ULONG   HiddenSectors;
} EXN_MBR_PARTITION;
typedef struct _EXN_GPT_PARTITION {
    EXN_GUID  PartitionType, PartitionId;
    ULONGLONG Attributes;
    WCHAR     Name[36];
} EXN_GPT_PARTITION;
typedef struct _EXN_PARTITION_INFORMATION_EX {
    ULONG    PartitionStyle;
    LONGLONG StartingOffset, PartitionLength;
    ULONG    PartitionNumber;
    BOOLEAN  RewritePartition;
    union { EXN_MBR_PARTITION Mbr; EXN_GPT_PARTITION Gpt; } u;
} EXN_PARTITION_INFORMATION_EX;
typedef char AssertPartitionInformationExSize[sizeof(EXN_PARTITION_INFORMATION_EX) == 0x90 ? 1 : -1];
typedef struct _EXN_DRIVE_LAYOUT_EX {
    ULONG PartitionStyle, PartitionCount;
    union {
        struct { ULONG Signature; } Mbr;
        struct { EXN_GUID DiskId; LONGLONG StartingUsableOffset, UsableLength; ULONG MaxPartitionCount; } Gpt;
    } u;
    EXN_PARTITION_INFORMATION_EX PartitionEntry[1];
} EXN_DRIVE_LAYOUT_EX;
#define EXN_DRIVE_LAYOUT_EX_HEADER_BYTES        0x30u
typedef char AssertDriveLayoutExSize[sizeof(EXN_DRIVE_LAYOUT_EX) == 0x30 + 0x90 ? 1 : -1];

/* IoSetPartitionInformationEx and IOCTL_DISK_SET_PARTITION_INFO_EX. */
typedef struct _EXN_SET_PARTITION_INFORMATION_EX {
    ULONG PartitionStyle;
    union { struct { UCHAR PartitionType; } Mbr; EXN_GPT_PARTITION Gpt; } u;
} EXN_SET_PARTITION_INFORMATION_EX;
typedef char AssertSetPartitionInformationExSize[sizeof(EXN_SET_PARTITION_INFORMATION_EX) == 0x78 ? 1 : -1];

/* IoCreateDisk and IOCTL_DISK_CREATE_DISK. */
typedef struct _EXN_CREATE_DISK {
    ULONG PartitionStyle;
    union {
        struct { ULONG Signature; } Mbr;
        struct { EXN_GUID DiskId; ULONG MaxPartitionCount; } Gpt;
    } u;
} EXN_CREATE_DISK;
typedef char AssertCreateDiskSize[sizeof(EXN_CREATE_DISK) == 0x18 ? 1 : -1];

/* What the BIOS said about a disk (DISK_DETECTION_INFO): the parameters of
   its interrupt 13h. Windows XP leaves those of its extended services out. */
#define DETECTION_BY_INT13                      1u
typedef struct _EXN_DISK_DETECTION {
    ULONG  Size, DetectionType;                         /* 0: the BIOS did not see it    */
    USHORT DriveSelect;
    ULONG  MaxCylinders;
    USHORT SectorsPerTrack, MaxHeads, NumberDrives;
    UCHAR  ExtendedInt13[0x20];
} EXN_DISK_DETECTION;
typedef char AssertDiskDetectionSize[sizeof(EXN_DISK_DETECTION) == 0x38 ? 1 : -1];

/* IoReadDiskSignature. */
typedef struct _EXN_DISK_SIGNATURE {
    ULONG PartitionStyle;
    union {
        struct { ULONG Signature, CheckSum; } Mbr;
        struct { EXN_GUID DiskId; } Gpt;
    } u;
} EXN_DISK_SIGNATURE;

/*----------------------------------------------------------------------------
 * exntos_partitionex.c: Windows XP's routines, and the two forms' conversion.
 * What a routine returns through a pointer is pool memory for ExFreePool.
 * Everything is for PASSIVE_LEVEL.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnIoReadPartitionTableEx(PVOID deviceObject, EXN_DRIVE_LAYOUT_EX **driveLayout);
NTSTATUS __stdcall ExnIoWritePartitionTableEx(PVOID deviceObject, const EXN_DRIVE_LAYOUT_EX *driveLayout);
NTSTATUS __stdcall ExnIoSetPartitionInformationEx(PVOID deviceObject, ULONG partitionNumber,
                                                  const EXN_SET_PARTITION_INFORMATION_EX *partitionInfo);
NTSTATUS __stdcall ExnIoVerifyPartitionTable(PVOID deviceObject, BOOLEAN fixErrors);
NTSTATUS __stdcall ExnIoCreateDisk(PVOID deviceObject, const EXN_CREATE_DISK *disk);
NTSTATUS __stdcall ExnIoReadDiskSignature(PVOID deviceObject, ULONG bytesPerSector, EXN_DISK_SIGNATURE *signature);
/* The geometry and the size of a disk, with Windows XP's code or, where the
   driver does not know it, and always with the second, with Windows 2000's. */
NTSTATUS ExnReadDiskGeometry(PVOID deviceObject, EXN_DISK_GEOMETRY *geometry, LONGLONG *diskSize);
NTSTATUS ExnReadOlderDiskGeometry(PVOID deviceObject, EXN_DISK_GEOMETRY *geometry, LONGLONG *diskSize);
/* A protective partition reaches to the end of the largest disk its table can
   describe; Windows XP's kernel shows it as long as the disk is. */
void     ExnLimitProtectivePartitions(EXN_DRIVE_LAYOUT *layout, LONGLONG diskSize);
void     ExnExtendPartition(const EXN_PARTITION_INFORMATION *partition, EXN_PARTITION_INFORMATION_EX *extended);
EXN_DRIVE_LAYOUT_EX *ExnExtendLayout(const EXN_DRIVE_LAYOUT *layout);
EXN_DRIVE_LAYOUT    *ExnReduceLayout(const EXN_DRIVE_LAYOUT_EX *extended);

/* exntos_partition.c, exntos_partitionex.c: the older routines, for a master
   boot record (exntos_xpexports.h). `partitionBuffer` is an EXN_DRIVE_LAYOUT. */
NTSTATUS __fastcall ExnIoReadPartitionTable(PVOID deviceObject, ULONG sectorSize, BOOLEAN returnRecognizedPartitions,
                                            PVOID *partitionBuffer);
NTSTATUS __fastcall ExnIoSetPartitionInformation(PVOID deviceObject, ULONG sectorSize, ULONG partitionNumber,
                                                 ULONG partitionType);
NTSTATUS __fastcall ExnIoWritePartitionTable(PVOID deviceObject, ULONG sectorSize, ULONG sectorsPerTrack,
                                             ULONG numberOfHeads, PVOID partitionBuffer);

/* exntos_biosdisks.c: what the BIOS said about the disk with this signature or,
   when it has none, this checksum of its first sector; `detection` stays as it
   is when the BIOS did not see such a disk. */
void ExnFindBiosDisk(ULONG signature, ULONG checkSum, EXN_DISK_DETECTION *detection);

#endif /* EXNTOS_DISK_H */
