/*============================================================================
 * exntos_partitionex.c -- the partition table routines Windows XP added to its
 *                         kernel, for disks with a master boot record (MBR)
 *                         and for disks with a GUID partition table (GPT):
 *                           IoReadPartitionTableEx, IoWritePartitionTableEx,
 *                           IoSetPartitionInformationEx,
 *                           IoVerifyPartitionTable, IoCreateDisk,
 *                           IoReadDiskSignature
 *                         (the five older ones: exntos_partition.c).
 *
 * WHO CALLS THEM
 * --------------
 * Disk drivers and filters built for Windows XP; on Windows XP disk.sys and
 * partmgr.sys, whose control codes ExNtos.sys answers on Windows 2000
 * (exntos_diskcodes.c) with these routines.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols: the
 * Fstub routines)
 * ------------------------------------------------------------------------
 * The first sector tells the kind of a disk: without the signature 55 AA at
 * its end it has none ("raw"); with one partition of type EE and three empty
 * entries it is a GPT disk, the entry being there to protect it; anything else
 * is an MBR disk.
 *
 * MBR: the table is read, written and changed by the older routines
 *   (IoReadPartitionTable and its companions, which follow the chain of
 *   extended partitions); the new ones only turn DRIVE_LAYOUT_INFORMATION into
 *   its extended form and back.
 * GPT: a header in the second sector, behind it the partitions' entries of 128
 *   bytes; and a copy of both at the end of the disk, entries first. The
 *   header has a checksum over itself and one over the entries. Reading takes
 *   the copy when the first header is damaged, and the MBR's one partition
 *   when both are; writing writes both; verifying may restore the damaged one
 *   from the other. (Windows XP's own code stops the machine when the copy is
 *   the damaged one: it takes the number of entries from the header it did not
 *   get. Here the copy is restored like the first.)
 * Creating a disk empties its table: the MBR's four entries with a new disk
 *   signature; a GPT with the protective MBR in front; or neither, raw.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same. The disk's geometry and size come from IOCTL_DISK_GET_DRIVE_-
 * GEOMETRY_EX, as in Windows XP, which ExNtos.sys answers for Windows 2000's
 * disk driver; from another driver that does not know the code, from the two
 * older ones.
 *
 * All of it is for PASSIVE_LEVEL, as on Windows XP.
 *============================================================================*/
#include "exntos.h"
#include "exntos_disk.h"

#define PARTITION_POOL_TAG              0x42747346UL    /* "FstB", as Windows XP's       */
#define NONPAGED_POOL_CACHE_ALIGNED     4

#define STATUS_DEVICE_NOT_READY         ((NTSTATUS)0xC00000A3L)
#define STATUS_DISK_CORRUPT_ERROR       ((NTSTATUS)0xC0000032L)
#define STATUS_NO_MEMORY_VALUE          ((NTSTATUS)0xC0000017L)

/* The first sector: the master boot record. */
#define SECTOR_BYTES_AT_LEAST           0x200u
#define MBR_DISK_SIGNATURE              0x1B8           /* ULONG                         */
#define MBR_PARTITION_ENTRIES           0x1BE           /* four of 16 bytes              */
#define MBR_ENTRY_BYTES                 0x10
#define MBR_ENTRY_TYPE                  0x04            /* UCHAR in an entry             */
#define MBR_ENTRIES                     4
#define MBR_BOOT_SIGNATURE              0x1FE           /* USHORT                        */
#define MBR_BOOT_SIGNATURE_VALUE        0xAA55u

/* The GUID partition table's header, in the second sector and in the last. */
typedef struct _GPT_HEADER {
    ULONG     Signature[2];                             /* "EFI PART"                    */
    ULONG     Revision;                                 /* 1.0                           */
    ULONG     HeaderSize;                               /* this structure's 0x5C bytes   */
    ULONG     HeaderChecksum;                           /* over them, with a 0 here      */
    ULONG     Reserved;
    ULONGLONG OwnSector, OtherSector;                   /* this header's and its copy's  */
    ULONGLONG FirstUsableSector, LastUsableSector;
    EXN_GUID  DiskId;
    ULONGLONG EntriesSector;
    ULONG     EntryCount, EntrySize;
    ULONG     EntriesChecksum;
} GPT_HEADER;
#define GPT_HEADER_BYTES                0x5Cu
#define GPT_SIGNATURE_LOW               0x20494645UL
#define GPT_SIGNATURE_HIGH              0x54524150UL
#define GPT_REVISION                    0x00010000UL
#define GPT_ENTRIES_AT_LEAST            128u
#define GPT_ENTRIES_AT_MOST             0x4000u         /* two megabytes of them         */

typedef struct _GPT_ENTRY {
    EXN_GUID  PartitionType, PartitionId;
    ULONGLONG FirstSector, LastSector;
    ULONGLONG Attributes;
    WCHAR     Name[36];
} GPT_ENTRY;
typedef char AssertGptEntrySize[sizeof(GPT_ENTRY) == 0x80 ? 1 : -1];

/* A disk while one of the routines works on it. */
typedef struct _OPEN_DISK {
    PVOID     DeviceObject;
    ULONG     SectorSize, SectorsPerTrack, TracksPerCylinder;
    ULONGLONG SectorCount;
    UCHAR    *Sector;                                   /* room for one sector           */
} OPEN_DISK;

/*----------------------------------------------------------------------------
 * Sectors.
 *--------------------------------------------------------------------------*/
static NTSTATUS ReadSector(const OPEN_DISK *disk, ULONGLONG sector, void *buffer)
{
    return ExnTransferSectors(disk->DeviceObject, IRP_MJ_READ, (LONGLONG)(sector * disk->SectorSize), buffer, disk->SectorSize);
}
static NTSTATUS WriteSector(const OPEN_DISK *disk, ULONGLONG sector, void *buffer)
{
    return ExnTransferSectors(disk->DeviceObject, IRP_MJ_WRITE, (LONGLONG)(sector * disk->SectorSize), buffer, disk->SectorSize);
}

NTSTATUS ExnReadOlderDiskGeometry(PVOID deviceObject, EXN_DISK_GEOMETRY *geometry, LONGLONG *diskSize)
{
    EXN_PARTITION_INFORMATION wholeDisk;
    ULONG returned;
    NTSTATUS status = ExnSendDeviceControl(deviceObject, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, geometry, sizeof(*geometry),
                                           &returned);
    if (!NT_SUCCESS(status)) return status;
    if (returned < sizeof(*geometry)) return STATUS_DEVICE_NOT_READY;
    *diskSize = geometry->Cylinders * geometry->TracksPerCylinder * geometry->SectorsPerTrack * geometry->BytesPerSector;
    status = ExnSendDeviceControl(deviceObject, IOCTL_DISK_GET_PARTITION_INFO, NULL, 0, &wholeDisk, sizeof(wholeDisk), &returned);
    if (NT_SUCCESS(status) && returned >= sizeof(wholeDisk) && wholeDisk.PartitionLength > *diskSize)
        *diskSize = wholeDisk.PartitionLength;          /* with what the last cylinder leaves over */
    return STATUS_SUCCESS;
}

NTSTATUS ExnReadDiskGeometry(PVOID deviceObject, EXN_DISK_GEOMETRY *geometry, LONGLONG *diskSize)
{
    EXN_DISK_GEOMETRY_EX extended;
    ULONG returned;
    NTSTATUS status = ExnSendDeviceControl(deviceObject, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, &extended, sizeof(extended),
                                           &returned);
    if (!NT_SUCCESS(status) || returned < sizeof(extended)) return ExnReadOlderDiskGeometry(deviceObject, geometry, diskSize);
    *geometry = extended.Geometry;
    *diskSize = extended.DiskSize;
    return STATUS_SUCCESS;
}

static NTSTATUS OpenDisk(PVOID deviceObject, OPEN_DISK *disk)
{
    EXN_DISK_GEOMETRY geometry;
    LONGLONG diskSize;
    NTSTATUS status = ExnReadDiskGeometry(deviceObject, &geometry, &diskSize);
    if (!NT_SUCCESS(status)) return status;
    if (geometry.BytesPerSector < SECTOR_BYTES_AT_LEAST || diskSize <= 0) return STATUS_DEVICE_NOT_READY;
    disk->DeviceObject = deviceObject;
    disk->SectorSize = geometry.BytesPerSector;
    disk->SectorsPerTrack = geometry.SectorsPerTrack;
    disk->TracksPerCylinder = geometry.TracksPerCylinder;
    disk->SectorCount = (ULONGLONG)diskSize / geometry.BytesPerSector;
    disk->Sector = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, disk->SectorSize, PARTITION_POOL_TAG);
    return disk->Sector != NULL ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}
static void CloseDisk(OPEN_DISK *disk) { ExFreePool(disk->Sector); }

/* A first sector that protects a GUID partition table. */
static BOOLEAN IsProtectiveMbr(const UCHAR *sector)
{
    const UCHAR *entry = sector + MBR_PARTITION_ENTRIES;
    ULONG index;
    if (entry[MBR_ENTRY_TYPE] != PARTITION_TYPE_GPT_PROTECTIVE) return FALSE;
    for (index = 1; index < MBR_ENTRIES; index++)
        if (entry[index * MBR_ENTRY_BYTES + MBR_ENTRY_TYPE] != 0) return FALSE;
    return TRUE;
}

/* The kind of the disk; its first sector stays in disk->Sector. */
static NTSTATUS DetectPartitionStyle(const OPEN_DISK *disk, ULONG *partitionStyle)
{
    NTSTATUS status = ReadSector(disk, 0, disk->Sector);
    *partitionStyle = PARTITION_STYLE_RAW;
    if (!NT_SUCCESS(status)) return status;
    if (*(const USHORT *)(disk->Sector + MBR_BOOT_SIGNATURE) != MBR_BOOT_SIGNATURE_VALUE) return STATUS_UNSUCCESSFUL;
    *partitionStyle = IsProtectiveMbr(disk->Sector) ? PARTITION_STYLE_GPT : PARTITION_STYLE_MBR;
    return STATUS_SUCCESS;
}

/* CRC-32 as Ethernet uses it (RtlComputeCrc32), four bits at a time. */
static ULONG ComputeChecksum(ULONG checksum, const void *data, ULONG bytes)
{
    static const ULONG kNibbleTable[16] = {
        0x00000000UL, 0x1DB71064UL, 0x3B6E20C8UL, 0x26D930ACUL, 0x76DC4190UL, 0x6B6B51F4UL, 0x4DB26158UL, 0x5005713CUL,
        0xEDB88320UL, 0xF00F9344UL, 0xD6D6A3E8UL, 0xCB61B38CUL, 0x9B64C2B0UL, 0x86D3D2D4UL, 0xA00AE278UL, 0xBDBDF21CUL
    };
    const UCHAR *at = (const UCHAR *)data;
    checksum = ~checksum;
    while (bytes-- != 0) {
        checksum ^= *at++;
        checksum = (checksum >> 4) ^ kNibbleTable[checksum & 15];
        checksum = (checksum >> 4) ^ kNibbleTable[checksum & 15];
    }
    return ~checksum;
}

/*----------------------------------------------------------------------------
 * Disks with a master boot record: the older routines, in the extended form.
 *--------------------------------------------------------------------------*/
static ULONG LayoutBytes(ULONG partitionCount) { return sizeof(EXN_DRIVE_LAYOUT) - sizeof(EXN_PARTITION_INFORMATION) +
                                                        partitionCount * sizeof(EXN_PARTITION_INFORMATION); }
static ULONG LayoutExBytes(ULONG partitionCount) { return sizeof(EXN_DRIVE_LAYOUT_EX) - sizeof(EXN_PARTITION_INFORMATION_EX) +
                                                          partitionCount * sizeof(EXN_PARTITION_INFORMATION_EX); }

void ExnExtendPartition(const EXN_PARTITION_INFORMATION *partition, EXN_PARTITION_INFORMATION_EX *extended)
{
    memset(extended, 0, sizeof(*extended));
    extended->PartitionStyle = PARTITION_STYLE_MBR;
    extended->StartingOffset = partition->StartingOffset;
    extended->PartitionLength = partition->PartitionLength;
    extended->PartitionNumber = partition->PartitionNumber;
    extended->RewritePartition = partition->RewritePartition;
    extended->u.Mbr.PartitionType = partition->PartitionType;
    extended->u.Mbr.BootIndicator = partition->BootIndicator;
    extended->u.Mbr.RecognizedPartition = partition->RecognizedPartition;
    extended->u.Mbr.HiddenSectors = partition->HiddenSectors;
}

EXN_DRIVE_LAYOUT_EX *ExnExtendLayout(const EXN_DRIVE_LAYOUT *layout)
{
    EXN_DRIVE_LAYOUT_EX *extended = (EXN_DRIVE_LAYOUT_EX *)ExAllocatePoolWithTag(NONPAGED_POOL, LayoutExBytes(layout->PartitionCount),
                                                                                 PARTITION_POOL_TAG);
    ULONG index;
    if (extended == NULL) return NULL;
    memset(extended, 0, LayoutExBytes(0));              /* the entries follow: there may be none */
    extended->PartitionStyle = PARTITION_STYLE_MBR;
    extended->PartitionCount = layout->PartitionCount;
    extended->u.Mbr.Signature = layout->Signature;
    for (index = 0; index < layout->PartitionCount; index++)
        ExnExtendPartition(&layout->PartitionEntry[index], &extended->PartitionEntry[index]);
    return extended;
}

EXN_DRIVE_LAYOUT *ExnReduceLayout(const EXN_DRIVE_LAYOUT_EX *extended)
{
    EXN_DRIVE_LAYOUT *layout = (EXN_DRIVE_LAYOUT *)ExAllocatePoolWithTag(NONPAGED_POOL, LayoutBytes(extended->PartitionCount),
                                                                         PARTITION_POOL_TAG);
    ULONG index;
    if (layout == NULL) return NULL;
    memset(layout, 0, LayoutBytes(extended->PartitionCount));
    layout->PartitionCount = extended->PartitionCount;
    layout->Signature = extended->u.Mbr.Signature;
    for (index = 0; index < extended->PartitionCount; index++) {
        const EXN_PARTITION_INFORMATION_EX *from = &extended->PartitionEntry[index];
        EXN_PARTITION_INFORMATION *to = &layout->PartitionEntry[index];
        to->StartingOffset = from->StartingOffset;
        to->PartitionLength = from->PartitionLength;
        to->PartitionNumber = from->PartitionNumber;
        to->RewritePartition = from->RewritePartition;
        to->PartitionType = from->u.Mbr.PartitionType;
        to->BootIndicator = from->u.Mbr.BootIndicator;
        to->RecognizedPartition = from->u.Mbr.RecognizedPartition;
        to->HiddenSectors = from->u.Mbr.HiddenSectors;
    }
    return layout;
}

void ExnLimitProtectivePartitions(EXN_DRIVE_LAYOUT *layout, LONGLONG diskSize)
{
    ULONG index;
    for (index = 0; index < layout->PartitionCount; index++) {
        EXN_PARTITION_INFORMATION *partition = &layout->PartitionEntry[index];
        if (partition->PartitionType == PARTITION_TYPE_GPT_PROTECTIVE &&
            partition->StartingOffset + partition->PartitionLength > diskSize)
            partition->PartitionLength = diskSize - partition->StartingOffset;
    }
}

static NTSTATUS ReadMbrTable(const OPEN_DISK *disk, EXN_DRIVE_LAYOUT_EX **driveLayout)
{
    PVOID layout = NULL;
    ULONG index;
    NTSTATUS status = ExnIoReadPartitionTable(disk->DeviceObject, disk->SectorSize, FALSE, &layout);
    if (!NT_SUCCESS(status)) return status;
    /* The disk's driver numbers the partitions; until then nothing stands there. */
    for (index = 0; index < ((EXN_DRIVE_LAYOUT *)layout)->PartitionCount; index++)
        ((EXN_DRIVE_LAYOUT *)layout)->PartitionEntry[index].PartitionNumber = 0;
    ExnLimitProtectivePartitions((EXN_DRIVE_LAYOUT *)layout, (LONGLONG)(disk->SectorCount * disk->SectorSize));
    *driveLayout = ExnExtendLayout((const EXN_DRIVE_LAYOUT *)layout);
    ExFreePool(layout);
    return *driveLayout != NULL ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS WriteMbrTable(const OPEN_DISK *disk, const EXN_DRIVE_LAYOUT_EX *driveLayout)
{
    EXN_DRIVE_LAYOUT *layout = ExnReduceLayout(driveLayout);
    NTSTATUS status;
    if (layout == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = ExnIoWritePartitionTable(disk->DeviceObject, disk->SectorSize, disk->SectorsPerTrack, disk->TracksPerCylinder, layout);
    ExFreePool(layout);
    return status;
}

/*----------------------------------------------------------------------------
 * GUID partition tables.
 *--------------------------------------------------------------------------*/
static BOOLEAN IsNoGuid(const EXN_GUID *guid)
{
    const ULONG *words = (const ULONG *)guid;
    return (words[0] | words[1] | words[2] | words[3]) == 0;
}

/* The sectors that `entryCount` entries take. */
static ULONG EntrySectors(const OPEN_DISK *disk, ULONG entryCount)
{
    return (entryCount * sizeof(GPT_ENTRY) + disk->SectorSize - 1) / disk->SectorSize;
}

/* The header at the disk's beginning or its copy at the end, with every check
   Windows XP makes; it stays in disk->Sector. `entries` is a second sector's
   room. */
static NTSTATUS ReadGptHeader(const OPEN_DISK *disk, BOOLEAN isCopy, GPT_HEADER **header)
{
    GPT_HEADER *found = (GPT_HEADER *)disk->Sector;
    ULONGLONG ownSector = isCopy ? disk->SectorCount - 1 : 1;
    ULONG checksum, bytesLeft, sector;
    UCHAR *entries;
    NTSTATUS status = ReadSector(disk, ownSector, disk->Sector);

    if (!NT_SUCCESS(status)) return status;
    if (found->Signature[0] != GPT_SIGNATURE_LOW || found->Signature[1] != GPT_SIGNATURE_HIGH || found->Revision != GPT_REVISION ||
        found->HeaderSize != GPT_HEADER_BYTES || found->OwnSector != ownSector || found->EntryCount > GPT_ENTRIES_AT_MOST)
        return STATUS_DISK_CORRUPT_ERROR;
    checksum = found->HeaderChecksum;
    found->HeaderChecksum = 0;
    if (ComputeChecksum(0, found, GPT_HEADER_BYTES) != checksum) return STATUS_DISK_CORRUPT_ERROR;
    found->HeaderChecksum = checksum;

    entries = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, disk->SectorSize, PARTITION_POOL_TAG);
    if (entries == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    checksum = 0;
    bytesLeft = found->EntryCount * sizeof(GPT_ENTRY);
    for (sector = 0; bytesLeft != 0 && NT_SUCCESS(status); sector++) {
        ULONG bytes = bytesLeft < disk->SectorSize ? bytesLeft : disk->SectorSize;
        status = ReadSector(disk, found->EntriesSector + sector, entries);
        checksum = ComputeChecksum(checksum, entries, bytes);
        bytesLeft -= bytes;
    }
    ExFreePool(entries);
    if (!NT_SUCCESS(status)) return status;
    if (checksum != found->EntriesChecksum) return STATUS_DISK_CORRUPT_ERROR;
    *header = found;
    return STATUS_SUCCESS;
}

static void ExtendGptEntry(const OPEN_DISK *disk, const GPT_ENTRY *entry, EXN_PARTITION_INFORMATION_EX *extended)
{
    memset(extended, 0, sizeof(*extended));
    extended->PartitionStyle = PARTITION_STYLE_GPT;
    extended->StartingOffset = (LONGLONG)(entry->FirstSector * disk->SectorSize);
    extended->PartitionLength = (LONGLONG)((entry->LastSector - entry->FirstSector + 1) * disk->SectorSize);
    extended->PartitionNumber = 0xFFFFFFFFUL;           /* the disk driver numbers them  */
    extended->u.Gpt.PartitionType = entry->PartitionType;
    extended->u.Gpt.PartitionId = entry->PartitionId;
    extended->u.Gpt.Attributes = entry->Attributes;
    memcpy(extended->u.Gpt.Name, entry->Name, sizeof(entry->Name));
}

static NTSTATUS ReadGptTable(const OPEN_DISK *disk, BOOLEAN isCopy, EXN_DRIVE_LAYOUT_EX **driveLayout)
{
    GPT_HEADER *found, header;
    EXN_DRIVE_LAYOUT_EX *layout;
    ULONG index, entriesPerSector = disk->SectorSize / sizeof(GPT_ENTRY);
    NTSTATUS status = ReadGptHeader(disk, isCopy, &found);

    if (!NT_SUCCESS(status)) return status;
    header = *found;                                    /* its sector's room is used again */
    layout = (EXN_DRIVE_LAYOUT_EX *)ExAllocatePoolWithTag(NONPAGED_POOL, LayoutExBytes(header.EntryCount), PARTITION_POOL_TAG);
    if (layout == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(layout, 0, LayoutExBytes(0));
    layout->PartitionStyle = PARTITION_STYLE_GPT;
    layout->u.Gpt.DiskId = header.DiskId;
    layout->u.Gpt.StartingUsableOffset = (LONGLONG)(header.FirstUsableSector * disk->SectorSize);
    /* Up to the last usable sector, not with it: see CreateGptDisk. */
    layout->u.Gpt.UsableLength = (LONGLONG)((header.LastUsableSector - header.FirstUsableSector) * disk->SectorSize);
    layout->u.Gpt.MaxPartitionCount = header.EntryCount;
    for (index = 0; index < header.EntryCount && NT_SUCCESS(status); index++) {
        const GPT_ENTRY *entry = (const GPT_ENTRY *)disk->Sector + index % entriesPerSector;
        if (index % entriesPerSector == 0) status = ReadSector(disk, header.EntriesSector + index / entriesPerSector, disk->Sector);
        if (NT_SUCCESS(status) && !IsNoGuid(&entry->PartitionType))
            ExtendGptEntry(disk, entry, &layout->PartitionEntry[layout->PartitionCount++]);
    }
    if (!NT_SUCCESS(status)) {
        ExFreePool(layout);
        return status;
    }
    *driveLayout = layout;
    return STATUS_SUCCESS;
}

/* A header with its checksum, at its place. */
static NTSTATUS WriteGptHeader(const OPEN_DISK *disk, BOOLEAN isCopy, const EXN_GUID *diskId, ULONG entryCount,
                               ULONGLONG firstUsableSector, ULONGLONG lastUsableSector, ULONG entriesChecksum)
{
    GPT_HEADER *header = (GPT_HEADER *)disk->Sector;
    memset(disk->Sector, 0, disk->SectorSize);
    header->Signature[0] = GPT_SIGNATURE_LOW;
    header->Signature[1] = GPT_SIGNATURE_HIGH;
    header->Revision = GPT_REVISION;
    header->HeaderSize = GPT_HEADER_BYTES;
    header->OwnSector = isCopy ? disk->SectorCount - 1 : 1;
    header->OtherSector = isCopy ? 1 : disk->SectorCount - 1;
    header->FirstUsableSector = firstUsableSector;
    header->LastUsableSector = lastUsableSector;
    header->DiskId = *diskId;
    header->EntriesSector = isCopy ? header->OwnSector - EntrySectors(disk, entryCount) : header->OwnSector + 1;
    header->EntryCount = entryCount;
    header->EntrySize = sizeof(GPT_ENTRY);
    header->EntriesChecksum = entriesChecksum;
    header->HeaderChecksum = ComputeChecksum(0, header, GPT_HEADER_BYTES);
    return WriteSector(disk, header->OwnSector, disk->Sector);
}

/* One of the two tables: the partitions that have a type, one after another,
   empty entries up to the table's end, the header last. */
static NTSTATUS WriteGptTable(const OPEN_DISK *disk, BOOLEAN isCopy, const EXN_GUID *diskId, ULONG entryCount,
                              ULONGLONG firstUsableSector, ULONGLONG lastUsableSector, ULONG partitionCount,
                              const EXN_PARTITION_INFORMATION_EX *partitions)
{
    ULONG entriesPerSector = disk->SectorSize / sizeof(GPT_ENTRY), sectors = EntrySectors(disk, entryCount);
    ULONGLONG entriesSector = isCopy ? disk->SectorCount - 1 - sectors : 2;
    ULONG checksum = 0, partition = 0, index, bytesLeft = entryCount * sizeof(GPT_ENTRY);
    NTSTATUS status = STATUS_SUCCESS;

    for (index = 0; index < sectors && NT_SUCCESS(status); index++) {
        GPT_ENTRY *entry = (GPT_ENTRY *)disk->Sector;
        ULONG inSector, bytes = bytesLeft < disk->SectorSize ? bytesLeft : disk->SectorSize;
        memset(disk->Sector, 0, disk->SectorSize);
        for (inSector = 0; inSector < entriesPerSector; inSector++, entry++) {
            const EXN_PARTITION_INFORMATION_EX *from;
            while (partition < partitionCount && IsNoGuid(&partitions[partition].u.Gpt.PartitionType)) partition++;
            if (partition == partitionCount) break;
            from = &partitions[partition++];
            entry->PartitionType = from->u.Gpt.PartitionType;
            entry->PartitionId = from->u.Gpt.PartitionId;
            entry->FirstSector = (ULONGLONG)from->StartingOffset / disk->SectorSize;
            entry->LastSector = (ULONGLONG)(from->StartingOffset + from->PartitionLength - 1) / disk->SectorSize;
            entry->Attributes = from->u.Gpt.Attributes;
            memcpy(entry->Name, from->u.Gpt.Name, sizeof(entry->Name));
        }
        checksum = ComputeChecksum(checksum, disk->Sector, bytes);
        bytesLeft -= bytes;
        status = WriteSector(disk, entriesSector + index, disk->Sector);
    }
    return NT_SUCCESS(status) ? WriteGptHeader(disk, isCopy, diskId, entryCount, firstUsableSector, lastUsableSector, checksum)
                              : status;
}

/* Both tables. */
static NTSTATUS WriteBothGptTables(const OPEN_DISK *disk, const EXN_GUID *diskId, ULONG entryCount, ULONGLONG firstUsableSector,
                                   ULONGLONG lastUsableSector, ULONG partitionCount, const EXN_PARTITION_INFORMATION_EX *partitions)
{
    NTSTATUS status = WriteGptTable(disk, FALSE, diskId, entryCount, firstUsableSector, lastUsableSector, partitionCount, partitions);
    return NT_SUCCESS(status) ? WriteGptTable(disk, TRUE, diskId, entryCount, firstUsableSector, lastUsableSector, partitionCount,
                                              partitions)
                              : status;
}

/* The MBR in front of a GUID partition table: one partition over the disk of a
   type nobody else touches. */
static NTSTATUS WriteProtectiveMbr(const OPEN_DISK *disk)
{
    static const UCHAR kProtectiveEntry[MBR_ENTRY_BYTES] = {
        0x00, 0x00, 0x02, 0x00, PARTITION_TYPE_GPT_PROTECTIVE, 0xFF, 0xFF, 0xFF,    /* its heads, sectors, cylinders */
        0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF                              /* from sector 1 to the end      */
    };
    memset(disk->Sector, 0, disk->SectorSize);
    memcpy(disk->Sector + MBR_PARTITION_ENTRIES, kProtectiveEntry, sizeof(kProtectiveEntry));
    *(USHORT *)(disk->Sector + MBR_BOOT_SIGNATURE) = MBR_BOOT_SIGNATURE_VALUE;
    return WriteSector(disk, 0, disk->Sector);
}

/* One of the two tables is damaged: written anew from the other, whose header
   is `good`. */
static NTSTATUS RestoreGptTable(const OPEN_DISK *disk, const GPT_HEADER *good, BOOLEAN copyIsGood)
{
    ULONG sectors = EntrySectors(disk, good->EntryCount), index;
    ULONGLONG first = 2, atEnd = disk->SectorCount - 1 - sectors;
    ULONGLONG from = copyIsGood ? atEnd : first, to = copyIsGood ? first : atEnd;
    NTSTATUS status = STATUS_SUCCESS;
    for (index = 0; index < sectors && NT_SUCCESS(status); index++) {
        status = ReadSector(disk, from + index, disk->Sector);
        if (NT_SUCCESS(status)) status = WriteSector(disk, to + index, disk->Sector);
    }
    return NT_SUCCESS(status) ? WriteGptHeader(disk, (BOOLEAN)!copyIsGood, &good->DiskId, good->EntryCount, good->FirstUsableSector,
                                               good->LastUsableSector, good->EntriesChecksum)
                              : status;
}

/*----------------------------------------------------------------------------
 * The routines.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnIoReadPartitionTableEx(PVOID deviceObject, EXN_DRIVE_LAYOUT_EX **driveLayout)
{
    OPEN_DISK disk;
    ULONG partitionStyle;
    NTSTATUS status = OpenDisk(deviceObject, &disk);
    if (!NT_SUCCESS(status)) return status;
    *driveLayout = NULL;
    status = DetectPartitionStyle(&disk, &partitionStyle);
    if (NT_SUCCESS(status) && partitionStyle == PARTITION_STYLE_GPT) {
        status = ReadGptTable(&disk, FALSE, driveLayout);
        if (!NT_SUCCESS(status)) status = ReadGptTable(&disk, TRUE, driveLayout);
    } else {
        status = STATUS_UNSUCCESSFUL;
    }
    /* A master boot record, a raw disk -- no partitions -- or a GUID partition
       table nobody can read: its protective partition. */
    if (!NT_SUCCESS(status)) status = ReadMbrTable(&disk, driveLayout);
    CloseDisk(&disk);
    return status;
}

NTSTATUS __stdcall ExnIoWritePartitionTableEx(PVOID deviceObject, const EXN_DRIVE_LAYOUT_EX *driveLayout)
{
    OPEN_DISK disk;
    GPT_HEADER *header;
    NTSTATUS status = OpenDisk(deviceObject, &disk);
    if (!NT_SUCCESS(status)) return status;
    if (driveLayout->PartitionStyle == PARTITION_STYLE_MBR) {
        status = WriteMbrTable(&disk, driveLayout);
    } else if (driveLayout->PartitionStyle == PARTITION_STYLE_GPT) {
        /* What the disk's table has room for says one of its headers. */
        status = ReadGptHeader(&disk, FALSE, &header);
        if (!NT_SUCCESS(status)) status = ReadGptHeader(&disk, TRUE, &header);
        if (NT_SUCCESS(status))
            status = driveLayout->PartitionCount > header->EntryCount
                     ? STATUS_INVALID_PARAMETER
                     : WriteBothGptTables(&disk, &driveLayout->u.Gpt.DiskId, header->EntryCount, header->FirstUsableSector,
                                          header->LastUsableSector, driveLayout->PartitionCount, driveLayout->PartitionEntry);
    } else {
        status = STATUS_NOT_SUPPORTED;
    }
    CloseDisk(&disk);
    return status;
}

/* Another type for a GPT partition -- and its GUID, attributes and name. */
static NTSTATUS SetGptPartition(PVOID deviceObject, ULONG partitionNumber, const EXN_GPT_PARTITION *partition)
{
    EXN_DRIVE_LAYOUT_EX *layout;
    NTSTATUS status;
    if (partitionNumber == 0) return STATUS_INVALID_PARAMETER;
    status = ExnIoReadPartitionTableEx(deviceObject, &layout);
    if (!NT_SUCCESS(status)) return status;
    if (partitionNumber <= layout->PartitionCount && layout->PartitionStyle == PARTITION_STYLE_GPT) {
        layout->PartitionEntry[partitionNumber - 1].u.Gpt = *partition;
        status = ExnIoWritePartitionTableEx(deviceObject, layout);
    } else {
        status = STATUS_INVALID_PARAMETER;
    }
    ExFreePool(layout);
    return status;
}

NTSTATUS __stdcall ExnIoSetPartitionInformationEx(PVOID deviceObject, ULONG partitionNumber,
                                                  const EXN_SET_PARTITION_INFORMATION_EX *partitionInfo)
{
    OPEN_DISK disk;
    ULONG partitionStyle, sectorSize;
    NTSTATUS status = OpenDisk(deviceObject, &disk);
    if (!NT_SUCCESS(status)) return status;
    status = DetectPartitionStyle(&disk, &partitionStyle);
    sectorSize = disk.SectorSize;
    CloseDisk(&disk);
    if (!NT_SUCCESS(status)) return status;
    if (partitionStyle != partitionInfo->PartitionStyle) return STATUS_INVALID_PARAMETER;
    return partitionStyle == PARTITION_STYLE_GPT
           ? SetGptPartition(deviceObject, partitionNumber, &partitionInfo->u.Gpt)
           : ExnIoSetPartitionInformation(deviceObject, sectorSize, partitionNumber, partitionInfo->u.Mbr.PartitionType);
}

NTSTATUS __stdcall ExnIoVerifyPartitionTable(PVOID deviceObject, BOOLEAN fixErrors)
{
    OPEN_DISK disk;
    ULONG partitionStyle;
    NTSTATUS status = OpenDisk(deviceObject, &disk);
    if (!NT_SUCCESS(status)) return status;
    status = DetectPartitionStyle(&disk, &partitionStyle);
    if (NT_SUCCESS(status) && partitionStyle == PARTITION_STYLE_GPT) {
        GPT_HEADER *header, good;
        BOOLEAN firstIsGood, copyIsGood;
        firstIsGood = NT_SUCCESS(ReadGptHeader(&disk, FALSE, &header));
        if (firstIsGood) good = *header;
        copyIsGood = NT_SUCCESS(ReadGptHeader(&disk, TRUE, &header));
        if (copyIsGood && !firstIsGood) good = *header;
        if (firstIsGood && copyIsGood) status = STATUS_SUCCESS;
        else if ((firstIsGood || copyIsGood) && fixErrors) status = RestoreGptTable(&disk, &good, copyIsGood);
        else status = STATUS_DISK_CORRUPT_ERROR;
    }
    CloseDisk(&disk);
    return status;
}

/* An empty table of the kind asked for. */
static NTSTATUS CreateMbrDisk(const OPEN_DISK *disk, ULONG signature)
{
    NTSTATUS status = ReadSector(disk, 0, disk->Sector);        /* the boot code stays */
    if (!NT_SUCCESS(status)) return status;
    memset(disk->Sector + MBR_PARTITION_ENTRIES, 0, MBR_ENTRIES * MBR_ENTRY_BYTES);
    *(ULONG *)(disk->Sector + MBR_DISK_SIGNATURE) = signature;
    *(USHORT *)(disk->Sector + MBR_BOOT_SIGNATURE) = MBR_BOOT_SIGNATURE_VALUE;
    return WriteSector(disk, 0, disk->Sector);
}

static NTSTATUS CreateGptDisk(const OPEN_DISK *disk, const EXN_GUID *diskId, ULONG maximumPartitionCount)
{
    ULONG entryCount = maximumPartitionCount > GPT_ENTRIES_AT_LEAST ? maximumPartitionCount : GPT_ENTRIES_AT_LEAST, sectors;
    NTSTATUS status;
    if (entryCount > GPT_ENTRIES_AT_MOST) return STATUS_INVALID_PARAMETER;
    sectors = EntrySectors(disk, entryCount);
    entryCount = sectors * (disk->SectorSize / sizeof(GPT_ENTRY));              /* whole sectors of them */
    if (disk->SectorCount < 2ull * (sectors + 2)) return STATUS_INVALID_PARAMETER;  /* no room for both */
    status = WriteProtectiveMbr(disk);
    /* The last usable sector is Windows XP's: the first one of the copy's
       entries, which its own reading counts out again (UsableLength). */
    return NT_SUCCESS(status) ? WriteBothGptTables(disk, diskId, entryCount, sectors + 2, disk->SectorCount - sectors - 1, 0, NULL)
                              : status;
}

static NTSTATUS CreateRawDisk(const OPEN_DISK *disk)
{
    ULONG partitionStyle;
    NTSTATUS status = DetectPartitionStyle(disk, &partitionStyle);
    if (!NT_SUCCESS(status)) return status;                     /* it is raw already */
    memset(disk->Sector + MBR_PARTITION_ENTRIES, 0, MBR_ENTRIES * MBR_ENTRY_BYTES);
    *(ULONG *)(disk->Sector + MBR_DISK_SIGNATURE) = 0;
    *(USHORT *)(disk->Sector + MBR_BOOT_SIGNATURE) = 0;
    status = WriteSector(disk, 0, disk->Sector);
    if (partitionStyle != PARTITION_STYLE_GPT || !NT_SUCCESS(status)) return status;
    memset(disk->Sector, 0, disk->SectorSize);
    status = WriteSector(disk, 1, disk->Sector);
    return NT_SUCCESS(status) ? WriteSector(disk, disk->SectorCount - 1, disk->Sector) : status;
}

NTSTATUS __stdcall ExnIoCreateDisk(PVOID deviceObject, const EXN_CREATE_DISK *disk)
{
    OPEN_DISK opened;
    ULONG partitionStyle = disk != NULL ? disk->PartitionStyle : PARTITION_STYLE_RAW;
    NTSTATUS status;
    if (partitionStyle > PARTITION_STYLE_RAW) return STATUS_NOT_SUPPORTED;
    status = OpenDisk(deviceObject, &opened);
    if (!NT_SUCCESS(status)) return status;
    if (partitionStyle == PARTITION_STYLE_MBR) status = CreateMbrDisk(&opened, disk->u.Mbr.Signature);
    else if (partitionStyle == PARTITION_STYLE_GPT) status = CreateGptDisk(&opened, &disk->u.Gpt.DiskId, disk->u.Gpt.MaxPartitionCount);
    else status = CreateRawDisk(&opened);
    CloseDisk(&opened);
    return status;
}

/* What tells a disk from every other: the MBR's signature and a checksum of
   the sector, or the GPT's GUID. */
NTSTATUS __stdcall ExnIoReadDiskSignature(PVOID deviceObject, ULONG bytesPerSector, EXN_DISK_SIGNATURE *signature)
{
    OPEN_DISK disk;
    NTSTATUS status;
    ULONG index, sum = 0;

    disk.DeviceObject = deviceObject;
    disk.SectorSize = bytesPerSector < SECTOR_BYTES_AT_LEAST ? SECTOR_BYTES_AT_LEAST : bytesPerSector;
    disk.Sector = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, disk.SectorSize, PARTITION_POOL_TAG);
    if (disk.Sector == NULL) return STATUS_NO_MEMORY_VALUE;
    status = ReadSector(&disk, 0, disk.Sector);
    if (NT_SUCCESS(status) && IsProtectiveMbr(disk.Sector)) {
        GPT_HEADER *header = (GPT_HEADER *)disk.Sector;
        status = ReadSector(&disk, 1, disk.Sector);
        if (NT_SUCCESS(status)) {
            ULONG checksum = header->HeaderChecksum;
            header->HeaderChecksum = 0;
            if (header->HeaderSize > disk.SectorSize || ComputeChecksum(0, header, header->HeaderSize) != checksum) {
                status = STATUS_DISK_CORRUPT_ERROR;
            } else {
                signature->PartitionStyle = PARTITION_STYLE_GPT;
                signature->u.Gpt.DiskId = header->DiskId;
            }
        }
    } else if (NT_SUCCESS(status)) {
        for (index = 0; index < SECTOR_BYTES_AT_LEAST / sizeof(ULONG); index++) sum += ((const ULONG *)disk.Sector)[index];
        signature->PartitionStyle = PARTITION_STYLE_MBR;
        signature->u.Mbr.Signature = *(const ULONG *)(disk.Sector + MBR_DISK_SIGNATURE);
        signature->u.Mbr.CheckSum = 0 - sum;
    }
    ExFreePool(disk.Sector);
    return status;
}
