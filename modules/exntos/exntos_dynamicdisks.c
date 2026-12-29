/*============================================================================
 * exntos_dynamicdisks.c -- Windows XP's control codes of the volumes on dynamic
 *                          disks, on Windows 2000.
 *
 * WHY
 * ---
 * On a dynamic disk the volumes belong to the Logical Disk Manager: its driver
 * dmio.sys shows each as a device, as ftdisk.sys does on a basic disk. Programs
 * ask a volume without knowing which of the two it has, so what Windows XP's
 * ftdisk.sys answers its dmio.sys answers, too: the size in bytes, the
 * partition's description in the extended form, where a volume's data is.
 * Windows 2000's dmio.sys answers "invalid parameter".
 *
 * WHAT WINDOWS XP ADDED (dmio.sys 5.1.2600.5512, read with its public symbols)
 * ---------------------------------------------------------------------------
 *   IOCTL_DISK_GET_LENGTH_INFO         the volume's size
 *   IOCTL_DISK_GET_PARTITION_INFO_EX   the partition behind the volume. Only few
 *       volumes have one: Windows leaves the partition table's entry to those
 *       Windows starts from, for the BIOS, and to those that were partitions when
 *       the disk became a dynamic one.
 *   IOCTL_DISK_SET_PARTITION_INFO_EX   another type for such a volume
 *   IOCTL_DISK_GET_DRIVE_LAYOUT_EX     the table of the disk; asked at the volume
 *       Windows starts from, as the older code
 *   IOCTL_DISK_PERFORMANCE, _OFF       the volume's counters
 *   IOCTL_MOUNTDEV_QUERY_STABLE_GUID   the volume's identifier
 *   IOCTL_VOLUME_QUERY_VOLUME_NUMBER   its number, with the driver's name
 *   IOCTL_VOLUME_QUERY_FAILOVER_SET    the disks of its disk group: they can
 *       only go to another machine together
 *   IOCTL_VOLUME_LOGICAL_TO_PHYSICAL, _PHYSICAL_TO_LOGICAL
 *       where a byte of the volume is on the disks, for each copy of a mirrored
 *       one, and back
 *   IOCTL_VOLUME_IS_PARTITION          whether the volume is one piece with an entry
 *       in the partition table, where Windows can be installed
 *   IOCTL_VOLUME_GET_GPT_ATTRIBUTES    those a volume of this kind has
 *   IOCTL_VOLUME_READ_PLEX             reads one copy of a mirrored volume
 *
 * ON WINDOWS 2000
 * ---------------
 * What Windows 2000's dmio.sys knows by an older code comes from there. Where the
 * data is comes from the disks: each dynamic disk has the description of its whole
 * disk group (exntos_ldm.c).
 *============================================================================*/
#include "exntos.h"
#include "exntos_disk.h"
#include "exntos_ctlcodes.h"
#include "exntos_ldm.h"

__declspec(dllimport) NTSTATUS __stdcall IoGetDeviceObjectPointer(UNICODE_STRING *objectName, ULONG desiredAccess,
                                                                  PVOID *fileObject, PVOID *deviceObject);
typedef struct _IO_CONFIGURATION { ULONG DiskCount, FloppyCount, CdRomCount; } IO_CONFIGURATION;    /* CONFIGURATION_INFORMATION's beginning */
__declspec(dllimport) IO_CONFIGURATION *__stdcall IoGetConfigurationInformation(void);

#define DYNAMIC_POOL_TAG                        0x6B446445UL    /* "EdDk" */
#define STATUS_NO_SUCH_DEVICE                   ((NTSTATUS)0xC000000EL)
#define STATUS_UNRECOGNIZED_VOLUME              ((NTSTATUS)0xC000014FL)

/* Codes of both systems ... */
#define IOCTL_MOUNTDEV_QUERY_UNIQUE_ID          0x004D0000UL
#define IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS    0x00560000UL
/* ... and Windows XP's. */
#define IOCTL_MOUNTDEV_QUERY_STABLE_GUID        0x004D0018UL
#define IOCTL_VOLUME_QUERY_FAILOVER_SET         0x00560018UL
#define IOCTL_VOLUME_QUERY_VOLUME_NUMBER        0x0056001CUL
#define IOCTL_VOLUME_LOGICAL_TO_PHYSICAL        0x00560020UL
#define IOCTL_VOLUME_PHYSICAL_TO_LOGICAL        0x00560024UL
#define IOCTL_VOLUME_IS_PARTITION               0x00560028UL
#define IOCTL_VOLUME_GET_GPT_ATTRIBUTES         0x00560038UL
#define IOCTL_VOLUME_READ_PLEX                  0x0056402EUL

typedef struct _DISK_EXTENT { ULONG DiskNumber; LONGLONG StartingOffset, Length; } DISK_EXTENT;
typedef struct _VOLUME_EXTENTS { ULONG Count; DISK_EXTENT Extents[1]; } VOLUME_EXTENTS;
#define VOLUME_EXTENTS_HEADER_BYTES             0x08u
#define EXTENTS_AT_FIRST                        8u
#define EXTENTS_AT_MOST                         1024u
typedef struct _PHYSICAL_OFFSET { ULONG DiskNumber; LONGLONG Offset; } PHYSICAL_OFFSET;
typedef struct _PHYSICAL_OFFSETS { ULONG Count; PHYSICAL_OFFSET Offsets[1]; } PHYSICAL_OFFSETS;
typedef struct _FAILOVER_SET { ULONG Count, DiskNumbers[1]; } FAILOVER_SET;
typedef struct _READ_PLEX_INPUT { LONGLONG ByteOffset; ULONG Length, PlexNumber; } READ_PLEX_INPUT;
typedef struct _VOLUME_NUMBER { ULONG Number; WCHAR DriverName[8]; } VOLUME_NUMBER;
typedef struct _UNIQUE_ID { USHORT Length; UCHAR Name[8], Identifier[16]; } UNIQUE_ID;              /* "DMIO:ID:" and a GUID */
typedef char AssertExtentsSize[sizeof(VOLUME_EXTENTS) == 0x20 ? 1 : -1];
typedef char AssertPhysicalOffsetsSize[sizeof(PHYSICAL_OFFSETS) == 0x18 ? 1 : -1];
typedef char AssertReadPlexInputSize[sizeof(READ_PLEX_INPUT) == 0x10 ? 1 : -1];
typedef char AssertVolumeNumberSize[sizeof(VOLUME_NUMBER) == 0x14 ? 1 : -1];
typedef char AssertUniqueIdSize[sizeof(UNIQUE_ID) == 0x1A ? 1 : -1];

/*----------------------------------------------------------------------------
 * What Windows 2000's driver says about the volume.
 *--------------------------------------------------------------------------*/
static NTSTATUS AskIdentifier(const EXN_CONTROL_REQUEST *request, EXN_GUID *identifier)
{
    UNIQUE_ID answer;
    ULONG returned;
    NTSTATUS status = ExnAskDevice(request, IOCTL_MOUNTDEV_QUERY_UNIQUE_ID, NULL, 0, &answer, sizeof(answer), &returned);
    if (!NT_SUCCESS(status)) return status;
    if (returned != sizeof(answer) || answer.Length != sizeof(answer) - sizeof(answer.Length)) return STATUS_INVALID_DEVICE_REQUEST;
    memcpy(identifier, answer.Identifier, sizeof(*identifier));
    return STATUS_SUCCESS;
}

/* Where the volume's pieces are, in pool memory. */
static NTSTATUS AskExtents(const EXN_CONTROL_REQUEST *request, VOLUME_EXTENTS **extents)
{
    ULONG room = EXTENTS_AT_FIRST;
    for (;;) {
        ULONG bytes = VOLUME_EXTENTS_HEADER_BYTES + room * sizeof(DISK_EXTENT);
        VOLUME_EXTENTS *answer = (VOLUME_EXTENTS *)ExAllocatePoolWithTag(NONPAGED_POOL, bytes, DYNAMIC_POOL_TAG);
        NTSTATUS status;
        if (answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        answer->Count = 0;
        status = ExnAskDevice(request, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, answer, bytes, NULL);
        if (NT_SUCCESS(status) && answer->Count <= room) {
            *extents = answer;
            return status;
        }
        if (status == STATUS_BUFFER_OVERFLOW && answer->Count > room && answer->Count <= EXTENTS_AT_MOST) room = answer->Count;
        else room = 0;
        ExFreePool(answer);
        if (room == 0) return NT_SUCCESS(status) ? STATUS_INVALID_DEVICE_REQUEST : status;
    }
}

static NTSTATUS AskPartition(const EXN_CONTROL_REQUEST *request, EXN_PARTITION_INFORMATION *partition)
{
    ULONG returned;
    NTSTATUS status = ExnAskDevice(request, IOCTL_DISK_GET_PARTITION_INFO, NULL, 0, partition, sizeof(*partition), &returned);
    return NT_SUCCESS(status) && returned < sizeof(*partition) ? STATUS_INVALID_DEVICE_REQUEST : status;
}

/*----------------------------------------------------------------------------
 * Disks.
 *--------------------------------------------------------------------------*/
#define HEADER_SECTOR                           6u              /* the header's first copy; the other is the disk's last sector */
#define DISK_PATH_CHARACTERS                    48u
#define FILE_READ_ATTRIBUTES_ONLY               0x00000080UL    /* opens the device and nothing on it */

static NTSTATUS OpenDisk(ULONG diskNumber, PVOID *fileObject, PVOID *deviceObject)
{
    WCHAR path[DISK_PATH_CHARACTERS];
    UNICODE_STRING name;
    ULONG used = 0;
    ExnAppendText(path, DISK_PATH_CHARACTERS, &used, L"\\Device\\Harddisk", 16);
    ExnAppendDecimal(path, DISK_PATH_CHARACTERS, &used, diskNumber);
    ExnAppendText(path, DISK_PATH_CHARACTERS, &used, L"\\Partition0", 11);
    RtlInitUnicodeString(&name, path);
    return IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES_ONLY, fileObject, deviceObject);
}

/* What the disk says about itself; STATUS_UNRECOGNIZED_VOLUME when it is no dynamic
   disk. */
static NTSTATUS ReadDisk(ULONG diskNumber, EXN_LDM_DISK *disk)
{
    PVOID fileObject, deviceObject;
    LONGLONG diskBytes;
    UCHAR *sector;
    NTSTATUS status = OpenDisk(diskNumber, &fileObject, &deviceObject);
    if (!NT_SUCCESS(status)) return status;
    sector = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, EXN_SECTOR_BYTES, DYNAMIC_POOL_TAG);
    if (sector == NULL) {
        ObfDereferenceObject(fileObject);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    disk->DiskNumber = diskNumber;
    status = ExnTransferSectors(deviceObject, IRP_MJ_READ, HEADER_SECTOR * EXN_SECTOR_BYTES, sector, EXN_SECTOR_BYTES);
    if (!NT_SUCCESS(status) || !ExnReadLdmHeader(sector, disk)) {
        status = ExnSendDeviceControl(deviceObject, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &diskBytes, sizeof(diskBytes), NULL);
        if (NT_SUCCESS(status) && diskBytes >= EXN_SECTOR_BYTES)
            status = ExnTransferSectors(deviceObject, IRP_MJ_READ, diskBytes - EXN_SECTOR_BYTES, sector, EXN_SECTOR_BYTES);
        if (NT_SUCCESS(status) && !ExnReadLdmHeader(sector, disk)) status = STATUS_UNRECOGNIZED_VOLUME;
    }
    ExFreePool(sector);
    ObfDereferenceObject(fileObject);
    return status;
}

/* The disk group's description from one of its disks, in pool memory. */
static NTSTATUS ReadDatabase(const EXN_LDM_DISK *disk, EXN_LDM_DATABASE *database)
{
    static const USHORT kContentsSectors[] = { 1, 2, EXN_LDM_REGION_SECTORS - 3, EXN_LDM_REGION_SECTORS - 2 };  /* four copies */
    PVOID fileObject, deviceObject;
    ULONG index, firstSector = 0, sectors = 0;
    UCHAR *bytes = NULL, *contents;
    NTSTATUS status = OpenDisk(disk->DiskNumber, &fileObject, &deviceObject);
    if (!NT_SUCCESS(status)) return status;
    contents = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, EXN_SECTOR_BYTES, DYNAMIC_POOL_TAG);
    for (index = 0; contents != NULL && sectors == 0 && index < sizeof(kContentsSectors) / sizeof(kContentsSectors[0]); index++) {
        status = ExnTransferSectors(deviceObject, IRP_MJ_READ, (LONGLONG)(disk->DatabaseSector + kContentsSectors[index]) * EXN_SECTOR_BYTES,
                                    contents, EXN_SECTOR_BYTES);
        if (NT_SUCCESS(status) && !ExnReadLdmContents(contents, &firstSector, &sectors)) status = STATUS_UNRECOGNIZED_VOLUME;
    }
    if (sectors != 0) bytes = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, sectors * EXN_SECTOR_BYTES, DYNAMIC_POOL_TAG);
    if (contents == NULL || (sectors != 0 && bytes == NULL)) status = STATUS_INSUFFICIENT_RESOURCES;
    if (bytes != NULL) {
        status = ExnTransferSectors(deviceObject, IRP_MJ_READ, (LONGLONG)(disk->DatabaseSector + firstSector) * EXN_SECTOR_BYTES, bytes,
                                    sectors * EXN_SECTOR_BYTES);
        if (!NT_SUCCESS(status)) {
            ExFreePool(bytes);
            bytes = NULL;
        }
    }
    if (contents != NULL) ExFreePool(contents);
    ObfDereferenceObject(fileObject);
    database->Bytes = bytes;
    database->Length = sectors * EXN_SECTOR_BYTES;
    return bytes != NULL ? STATUS_SUCCESS : status;
}

/* The disks the volume is on, each once; how many could be read. */
static ULONG ReadDisksOf(const VOLUME_EXTENTS *extents, EXN_LDM_DISK *disks)
{
    ULONG extent, disk, count = 0;
    for (extent = 0; extent < extents->Count; extent++) {
        for (disk = 0; disk < count && disks[disk].DiskNumber != extents->Extents[extent].DiskNumber; disk++) { }
        if (disk == count && NT_SUCCESS(ReadDisk(extents->Extents[extent].DiskNumber, &disks[count]))) count++;
    }
    return count;
}

/* How the volume is laid out, in pool memory: from the first of its disks that has a
   description of it. */
static NTSTATUS LoadVolume(const EXN_CONTROL_REQUEST *request, EXN_LDM_VOLUME **volume)
{
    EXN_LDM_DATABASE database;
    VOLUME_EXTENTS *extents;
    EXN_LDM_DISK *disks;
    EXN_GUID identifier;
    ULONG count, index;
    NTSTATUS status = AskIdentifier(request, &identifier);
    if (NT_SUCCESS(status)) status = AskExtents(request, &extents);
    if (!NT_SUCCESS(status)) return status;
    disks = (EXN_LDM_DISK *)ExAllocatePoolWithTag(PAGED_POOL, (extents->Count + 1) * sizeof(*disks), DYNAMIC_POOL_TAG);
    count = disks != NULL ? ReadDisksOf(extents, disks) : 0;
    status = disks != NULL ? STATUS_NO_SUCH_DEVICE : STATUS_INSUFFICIENT_RESOURCES;
    for (index = 0; index < count && !NT_SUCCESS(status); index++) {
        status = ReadDatabase(&disks[index], &database);
        if (!NT_SUCCESS(status)) continue;
        status = ExnFindLdmVolume(&database, &identifier, disks, count, volume);
        ExFreePool((PVOID)database.Bytes);
    }
    if (disks != NULL) ExFreePool(disks);
    ExFreePool(extents);
    return status;
}

/*----------------------------------------------------------------------------
 * The volume's entry in a partition table.
 *--------------------------------------------------------------------------*/
#define LAYOUT_BYTES_AT_FIRST                   0x930u          /* as Windows XP's driver: 16 entries, then 16 more ... */
#define LAYOUT_BYTES_MORE                       0x900u
#define LAYOUT_BYTES_AT_MOST                    0x9030u
/* What Windows 2000's driver says about the place of a volume that has no entry. */
#define PLACE_WITHOUT_ENTRY                     0x3A00
#define HIDDEN_WITHOUT_ENTRY                    0x1Du

/* The partition table of a disk, in pool memory. */
static NTSTATUS ReadLayout(ULONG diskNumber, EXN_DRIVE_LAYOUT_EX **layout)
{
    PVOID fileObject, deviceObject;
    ULONG bytes;
    NTSTATUS status = OpenDisk(diskNumber, &fileObject, &deviceObject);
    if (!NT_SUCCESS(status)) return status;
    *layout = NULL;
    status = STATUS_BUFFER_TOO_SMALL;
    for (bytes = LAYOUT_BYTES_AT_FIRST; status == STATUS_BUFFER_TOO_SMALL && bytes <= LAYOUT_BYTES_AT_MOST; bytes += LAYOUT_BYTES_MORE) {
        *layout = (EXN_DRIVE_LAYOUT_EX *)ExAllocatePoolWithTag(NONPAGED_POOL, bytes, DYNAMIC_POOL_TAG);
        if (*layout == NULL) status = STATUS_INSUFFICIENT_RESOURCES;
        else status = ExnSendDeviceControl(deviceObject, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, *layout, bytes, NULL);
        if (!NT_SUCCESS(status) && *layout != NULL) {
            ExFreePool(*layout);
            *layout = NULL;
        }
    }
    ObfDereferenceObject(fileObject);
    return status;
}

/* The entry with the place and the size of the volume's piece, as Windows XP looks
   for it; STATUS_INVALID_DEVICE_REQUEST when the volume has none. `partition` gets
   what Windows 2000's driver says. */
static NTSTATUS FindEntry(const EXN_CONTROL_REQUEST *request, EXN_PARTITION_INFORMATION *partition, EXN_PARTITION_INFORMATION_EX *entry)
{
    VOLUME_EXTENTS *extents;
    EXN_DRIVE_LAYOUT_EX *layout;
    ULONG extent, index;
    BOOLEAN isFound = FALSE;
    NTSTATUS status = AskPartition(request, partition);
    if (!NT_SUCCESS(status)) return status;
    if (partition->StartingOffset == PLACE_WITHOUT_ENTRY && partition->HiddenSectors == HIDDEN_WITHOUT_ENTRY) return STATUS_INVALID_DEVICE_REQUEST;
    status = AskExtents(request, &extents);
    if (!NT_SUCCESS(status)) return status;
    for (extent = 0; extent < extents->Count && !isFound; extent++) {
        const DISK_EXTENT *piece = &extents->Extents[extent];
        if (piece->StartingOffset != partition->StartingOffset || !NT_SUCCESS(ReadLayout(piece->DiskNumber, &layout))) continue;
        for (index = 0; index < layout->PartitionCount && !isFound; index++) {
            isFound = layout->PartitionEntry[index].StartingOffset == piece->StartingOffset &&
                      layout->PartitionEntry[index].PartitionLength == piece->Length;
            if (isFound) *entry = layout->PartitionEntry[index];
        }
        ExFreePool(layout);
    }
    ExFreePool(extents);
    return isFound ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_REQUEST;
}

/*----------------------------------------------------------------------------
 * The answers.
 *--------------------------------------------------------------------------*/
static NTSTATUS GetLengthInfo(EXN_CONTROL_REQUEST *request)
{
    EXN_PARTITION_INFORMATION partition;
    NTSTATUS status = AskPartition(request, &partition);
    if (!NT_SUCCESS(status)) return status;
    *(LONGLONG *)request->Buffer = partition.PartitionLength;
    request->Returned = sizeof(LONGLONG);
    return STATUS_SUCCESS;
}

/* The entry, with the volume's own size, type and mark: the table's type is the
   Logical Disk Manager's (42h). */
static NTSTATUS GetPartitionInfoEx(EXN_CONTROL_REQUEST *request)
{
    EXN_PARTITION_INFORMATION partition;
    EXN_PARTITION_INFORMATION_EX entry;
    NTSTATUS status = FindEntry(request, &partition, &entry);
    if (!NT_SUCCESS(status)) return status;
    entry.RewritePartition = FALSE;
    entry.PartitionLength = partition.PartitionLength;
    if (entry.PartitionStyle == PARTITION_STYLE_MBR) {
        entry.u.Mbr.PartitionType = partition.PartitionType;
        entry.u.Mbr.BootIndicator = partition.BootIndicator;
        entry.u.Mbr.RecognizedPartition = TRUE;
    }
    memcpy(request->Buffer, &entry, sizeof(entry));
    request->Returned = sizeof(entry);
    return STATUS_SUCCESS;
}

static NTSTATUS SetPartitionInfoEx(EXN_CONTROL_REQUEST *request)
{
    const EXN_SET_PARTITION_INFORMATION_EX *information = (const EXN_SET_PARTITION_INFORMATION_EX *)request->Buffer;
    EXN_PARTITION_INFORMATION partition;
    EXN_PARTITION_INFORMATION_EX entry;
    NTSTATUS status;
    if (information->PartitionStyle != PARTITION_STYLE_MBR) return STATUS_INVALID_DEVICE_REQUEST;
    status = FindEntry(request, &partition, &entry);
    if (NT_SUCCESS(status) && entry.PartitionStyle != PARTITION_STYLE_MBR) status = STATUS_INVALID_DEVICE_REQUEST;
    if (!NT_SUCCESS(status)) return status;
    return ExnAskDevice(request, IOCTL_DISK_SET_PARTITION_INFO, &information->u.Mbr.PartitionType, sizeof(UCHAR), NULL, 0, NULL);
}

/* Windows 2000's driver answers the older code at the volume Windows starts from, and
   at no other; which of a mirrored volume's disks it means, the signature tells. */
#define OLDER_LAYOUT_BYTES                      0x1000u
static NTSTATUS GetDriveLayoutEx(EXN_CONTROL_REQUEST *request)
{
    EXN_DRIVE_LAYOUT *olderLayout = (EXN_DRIVE_LAYOUT *)ExAllocatePoolWithTag(NONPAGED_POOL, OLDER_LAYOUT_BYTES, DYNAMIC_POOL_TAG);
    EXN_DRIVE_LAYOUT_EX *layout = NULL;
    VOLUME_EXTENTS *extents = NULL;
    ULONG extent, signature, bytes;
    NTSTATUS status;
    if (olderLayout == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = ExnAskDevice(request, IOCTL_DISK_GET_DRIVE_LAYOUT, NULL, 0, olderLayout, OLDER_LAYOUT_BYTES, NULL);
    signature = olderLayout->Signature;
    ExFreePool(olderLayout);
    if (NT_SUCCESS(status)) status = AskExtents(request, &extents);
    if (!NT_SUCCESS(status)) return status;
    for (extent = 0; extent < extents->Count && layout == NULL; extent++) {
        status = ReadLayout(extents->Extents[extent].DiskNumber, &layout);
        if (NT_SUCCESS(status) && layout->PartitionStyle == PARTITION_STYLE_MBR && layout->u.Mbr.Signature != signature) {
            ExFreePool(layout);
            layout = NULL;
        }
    }
    ExFreePool(extents);
    if (layout == NULL) return NT_SUCCESS(status) ? STATUS_INVALID_DEVICE_REQUEST : status;
    bytes = EXN_DRIVE_LAYOUT_EX_HEADER_BYTES + layout->PartitionCount * sizeof(EXN_PARTITION_INFORMATION_EX);
    status = request->OutputLength < bytes ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
    if (NT_SUCCESS(status)) memcpy(request->Buffer, layout, bytes);
    request->Returned = bytes;
    ExFreePool(layout);
    return status;
}

static NTSTATUS QueryStableGuid(EXN_CONTROL_REQUEST *request)
{
    NTSTATUS status = AskIdentifier(request, (EXN_GUID *)request->Buffer);
    if (NT_SUCCESS(status)) request->Returned = sizeof(EXN_GUID);
    return status;
}

/* The number is in the name of the volume's device:
   \Device\HarddiskDmVolumes\PhysicalDmVolumes\BlockVolume1. */
static NTSTATUS QueryVolumeNumber(EXN_CONTROL_REQUEST *request)
{
    static const WCHAR kDriverName[8] = { 'D', 'M', 'I', 'O', ' ', ' ', ' ', ' ' };
    VOLUME_NUMBER *answer = (VOLUME_NUMBER *)request->Buffer;
    OBJECT_NAME_INFORMATION *name;
    ULONG capacity = 0, returned, digits, index, number = 0;
    NTSTATUS status;
    ObQueryNameString(request->DeviceObject, NULL, 0, &capacity);
    name = (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, capacity + sizeof(*name), DYNAMIC_POOL_TAG);
    if (name == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = ObQueryNameString(request->DeviceObject, name, capacity + sizeof(*name), &returned);
    if (NT_SUCCESS(status)) {
        const WCHAR *text = name->Name.Buffer;
        ULONG length = name->Name.Length / sizeof(WCHAR);
        for (digits = 0; digits < length && text[length - digits - 1] >= '0' && text[length - digits - 1] <= '9'; digits++) { }
        for (index = length - digits; index < length; index++) number = number * 10 + (ULONG)(text[index] - '0');
        if (digits == 0) status = STATUS_NO_SUCH_DEVICE;
    }
    ExFreePool(name);
    if (!NT_SUCCESS(status)) return status;
    answer->Number = number;
    memcpy(answer->DriverName, kDriverName, sizeof(kDriverName));
    request->Returned = sizeof(*answer);
    return STATUS_SUCCESS;
}

/* Every disk that names the same disk group. Windows numbers its disks one after
   another, but a number is left out when a disk has gone. */
#define NUMBERS_LEFT_OUT_AT_MOST                32u
static NTSTATUS QueryFailoverSet(EXN_CONTROL_REQUEST *request)
{
    FAILOVER_SET *answer = (FAILOVER_SET *)request->Buffer;
    ULONG room = (request->OutputLength - sizeof(ULONG)) / sizeof(ULONG);
    ULONG present = IoGetConfigurationInformation()->DiskCount, seen = 0, number, count = 0;
    EXN_LDM_DISK own, disk;
    VOLUME_EXTENTS *extents;
    NTSTATUS status = AskExtents(request, &extents);
    if (!NT_SUCCESS(status)) return status;
    status = STATUS_NO_SUCH_DEVICE;
    for (number = 0; number < extents->Count && !NT_SUCCESS(status); number++) status = ReadDisk(extents->Extents[number].DiskNumber, &own);
    ExFreePool(extents);
    if (!NT_SUCCESS(status)) return status;
    for (number = 0; seen < present && number < present + NUMBERS_LEFT_OUT_AT_MOST; number++) {
        status = ReadDisk(number, &disk);
        if (NT_SUCCESS(status) || status == STATUS_UNRECOGNIZED_VOLUME) seen++;
        if (!NT_SUCCESS(status) || !ExnIsSameDiskGroup(&disk, &own)) continue;
        if (count < room) answer->DiskNumbers[count] = number;
        count++;
    }
    answer->Count = count;
    request->Returned = count <= room ? (count + 1) * sizeof(ULONG) : sizeof(FAILOVER_SET);
    return count <= room ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS LogicalToPhysical(EXN_CONTROL_REQUEST *request)
{
    PHYSICAL_OFFSETS *answer = (PHYSICAL_OFFSETS *)request->Buffer;
    ULONGLONG logicalOffset = *(const ULONGLONG *)request->Buffer, diskSector, inARow;
    ULONG byteInSector = (ULONG)logicalOffset & (EXN_SECTOR_BYTES - 1), copy, count = 0, bytes;
    EXN_LDM_VOLUME *volume;
    NTSTATUS status = LoadVolume(request, &volume);
    if (!NT_SUCCESS(status)) return status;
    bytes = sizeof(*answer) + (volume->CopyCount - 1) * sizeof(PHYSICAL_OFFSET);
    if (request->OutputLength < bytes) {
        request->Returned = bytes;
        status = STATUS_BUFFER_TOO_SMALL;
    } else {
        for (copy = 0; copy < volume->CopyCount; copy++)
            if (ExnLocateVolumeSector(volume, copy, logicalOffset / EXN_SECTOR_BYTES, &answer->Offsets[count].DiskNumber, &diskSector, &inARow))
                answer->Offsets[count++].Offset = (LONGLONG)(diskSector * EXN_SECTOR_BYTES + byteInSector);
        answer->Count = count;
        status = count != 0 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
        if (count != 0) request->Returned = sizeof(*answer) + (count - 1) * sizeof(PHYSICAL_OFFSET);
    }
    ExFreePool(volume);
    return status;
}

static NTSTATUS PhysicalToLogical(EXN_CONTROL_REQUEST *request)
{
    const PHYSICAL_OFFSET place = *(const PHYSICAL_OFFSET *)request->Buffer;
    ULONGLONG volumeSector;
    EXN_LDM_VOLUME *volume;
    NTSTATUS status = LoadVolume(request, &volume);
    if (!NT_SUCCESS(status)) return status;
    if (ExnFindVolumeSector(volume, place.DiskNumber, (ULONGLONG)place.Offset / EXN_SECTOR_BYTES, &volumeSector)) {
        *(ULONGLONG *)request->Buffer = volumeSector * EXN_SECTOR_BYTES + ((ULONG)place.Offset & (EXN_SECTOR_BYTES - 1));
        request->Returned = sizeof(ULONGLONG);
    } else {
        status = STATUS_INVALID_PARAMETER;
    }
    ExFreePool(volume);
    return status;
}

/* One piece, and an entry in the table. */
static NTSTATUS IsPartition(EXN_CONTROL_REQUEST *request)
{
    EXN_PARTITION_INFORMATION partition;
    EXN_PARTITION_INFORMATION_EX entry;
    VOLUME_EXTENTS *extents;
    ULONG count;
    NTSTATUS status = AskExtents(request, &extents);
    if (!NT_SUCCESS(status)) return status;
    count = extents->Count;
    ExFreePool(extents);
    return count == 1 && NT_SUCCESS(FindEntry(request, &partition, &entry)) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* A basic data partition that gets no letter by itself: what Windows XP says of every
   volume on dynamic disks. */
#define GPT_ATTRIBUTE_NO_DRIVE_LETTER           0x8000000000000000ULL
static NTSTATUS GetGptAttributes(EXN_CONTROL_REQUEST *request)
{
    *(ULONGLONG *)request->Buffer = GPT_ATTRIBUTE_NO_DRIVE_LETTER;
    request->Returned = sizeof(ULONGLONG);
    return STATUS_SUCCESS;
}

/* Reads `length` bytes of a copy; the caller has made sure that they are there. */
#define LARGEST_TRANSFER                        0x10000u
static NTSTATUS ReadCopy(const EXN_LDM_VOLUME *volume, ULONG copy, ULONGLONG byteOffset, UCHAR *buffer, ULONG length)
{
    PVOID fileObject = NULL, deviceObject = NULL;
    ULONG openedDisk = 0, diskNumber, bytes;
    ULONGLONG diskSector, inARow;
    NTSTATUS status = STATUS_SUCCESS;
    for (; length != 0 && NT_SUCCESS(status); buffer += bytes, byteOffset += bytes, length -= bytes) {
        bytes = length < LARGEST_TRANSFER ? length : LARGEST_TRANSFER;
        if (!ExnLocateVolumeSector(volume, copy, byteOffset / EXN_SECTOR_BYTES, &diskNumber, &diskSector, &inARow)) {
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
        if (inARow < bytes / EXN_SECTOR_BYTES) bytes = (ULONG)inARow * EXN_SECTOR_BYTES;
        if (fileObject == NULL || openedDisk != diskNumber) {
            if (fileObject != NULL) ObfDereferenceObject(fileObject);
            fileObject = NULL;
            status = OpenDisk(diskNumber, &fileObject, &deviceObject);
            if (!NT_SUCCESS(status)) return status;
            openedDisk = diskNumber;
        }
        status = ExnTransferSectors(deviceObject, IRP_MJ_READ, (LONGLONG)(diskSector * EXN_SECTOR_BYTES), buffer, bytes);
    }
    if (fileObject != NULL) ObfDereferenceObject(fileObject);
    return status;
}

static NTSTATUS ReadPlex(EXN_CONTROL_REQUEST *request)
{
    const READ_PLEX_INPUT input = *(const READ_PLEX_INPUT *)request->Buffer;
    ULONGLONG volumeBytes;
    UCHAR *output;
    EXN_LDM_VOLUME *volume;
    ULONG length = input.Length;
    NTSTATUS status;
    if (length == 0) return STATUS_SUCCESS;
    if ((((ULONG)input.ByteOffset | length) & (EXN_SECTOR_BYTES - 1)) != 0 || request->OutputLength < length) return STATUS_INVALID_PARAMETER;
    status = LoadVolume(request, &volume);
    if (!NT_SUCCESS(status)) return status;
    volumeBytes = volume->Sectors * EXN_SECTOR_BYTES;
    if (input.ByteOffset < 0 || (ULONGLONG)input.ByteOffset > volumeBytes || volume->CopyCount < 2 || input.PlexNumber >= volume->CopyCount) {
        status = STATUS_INVALID_DEVICE_REQUEST;
    } else {
        if (length > volumeBytes - (ULONGLONG)input.ByteOffset) length = (ULONG)(volumeBytes - (ULONGLONG)input.ByteOffset);
        output = (UCHAR *)ExnDirectBuffer(request);
        status = output == NULL ? STATUS_INSUFFICIENT_RESOURCES
                                : ReadCopy(volume, input.PlexNumber, (ULONGLONG)input.ByteOffset, output, length);
        if (NT_SUCCESS(status)) request->Returned = length;
    }
    ExFreePool(volume);
    return status;
}

/*----------------------------------------------------------------------------
 * The codes, with the least input and output Windows XP's driver takes and what it
 * says to less.
 *--------------------------------------------------------------------------*/
typedef struct _VOLUME_CODE {
    ULONG               IoControlCode;
    ULONG               LeastInput, LeastOutput;
    NTSTATUS            ToLess;
    ULONG               ReturnedToLess;
    EXN_CONTROL_HANDLER Answer;
} VOLUME_CODE;

static const VOLUME_CODE kVolumeCodes[] = {
    { IOCTL_DISK_GET_LENGTH_INFO,       0, sizeof(LONGLONG), STATUS_INVALID_PARAMETER, 0, GetLengthInfo },
    { IOCTL_DISK_GET_PARTITION_INFO_EX, 0, sizeof(EXN_PARTITION_INFORMATION_EX), STATUS_INVALID_PARAMETER, 0, GetPartitionInfoEx },
    { IOCTL_DISK_SET_PARTITION_INFO_EX, sizeof(EXN_SET_PARTITION_INFORMATION_EX), 0, STATUS_INVALID_PARAMETER, 0, SetPartitionInfoEx },
    { IOCTL_DISK_GET_DRIVE_LAYOUT_EX,   0, 0, STATUS_SUCCESS, 0, GetDriveLayoutEx },
    { IOCTL_DISK_PERFORMANCE,           0, 0, STATUS_SUCCESS, 0, ExnGetDiskPerformance },
    { IOCTL_DISK_PERFORMANCE_OFF,       0, 0, STATUS_SUCCESS, 0, ExnEndDiskPerformance },
    { IOCTL_MOUNTDEV_QUERY_STABLE_GUID, 0, sizeof(EXN_GUID), STATUS_INVALID_PARAMETER, 0, QueryStableGuid },
    { IOCTL_VOLUME_QUERY_VOLUME_NUMBER, 0, sizeof(VOLUME_NUMBER), STATUS_INVALID_PARAMETER, 0, QueryVolumeNumber },
    { IOCTL_VOLUME_QUERY_FAILOVER_SET,  0, sizeof(FAILOVER_SET), STATUS_INVALID_PARAMETER, 0, QueryFailoverSet },
    { IOCTL_VOLUME_LOGICAL_TO_PHYSICAL, sizeof(LONGLONG), 0, STATUS_INVALID_PARAMETER, 0, LogicalToPhysical },
    { IOCTL_VOLUME_PHYSICAL_TO_LOGICAL, sizeof(PHYSICAL_OFFSET), sizeof(LONGLONG), STATUS_BUFFER_TOO_SMALL, sizeof(LONGLONG),
      PhysicalToLogical },
    { IOCTL_VOLUME_IS_PARTITION,        0, 0, STATUS_SUCCESS, 0, IsPartition },
    { IOCTL_VOLUME_GET_GPT_ATTRIBUTES,  0, sizeof(ULONGLONG), STATUS_INVALID_PARAMETER, 0, GetGptAttributes },
    { IOCTL_VOLUME_READ_PLEX,           sizeof(READ_PLEX_INPUT), 0, STATUS_INVALID_PARAMETER, 0, ReadPlex },
};
#define VOLUME_CODE_COUNT                       (sizeof(kVolumeCodes) / sizeof(kVolumeCodes[0]))

/* Whether the device is a volume: dmio.sys has others, for its own programs. */
static BOOLEAN IsVolume(const EXN_CONTROL_REQUEST *request)
{
    VOLUME_EXTENTS oneExtent;
    NTSTATUS status = ExnAskDevice(request, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, &oneExtent, sizeof(oneExtent), NULL);
    return NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS AnswerVolumeCode(EXN_CONTROL_REQUEST *request)
{
    const VOLUME_CODE *code = kVolumeCodes;
    while (code < &kVolumeCodes[VOLUME_CODE_COUNT] && code->IoControlCode != request->IoControlCode) code++;
    if (code == &kVolumeCodes[VOLUME_CODE_COUNT] || !IsVolume(request)) return EXN_LEFT_TO_THE_DRIVER;
    if (request->InputLength < code->LeastInput || request->OutputLength < code->LeastOutput) {
        request->Returned = code->ReturnedToLess;
        return code->ToLess;
    }
    return code->Answer(request);
}

const EXN_CONTROL_CODE g_exnDynamicDiskCodes[] = {
    { IOCTL_DISK_GET_LENGTH_INFO,       AnswerVolumeCode },
    { IOCTL_DISK_GET_PARTITION_INFO_EX, AnswerVolumeCode },
    { IOCTL_DISK_SET_PARTITION_INFO_EX, AnswerVolumeCode },
    { IOCTL_DISK_GET_DRIVE_LAYOUT_EX,   AnswerVolumeCode },
    { IOCTL_DISK_PERFORMANCE,           AnswerVolumeCode },
    { IOCTL_DISK_PERFORMANCE_OFF,       AnswerVolumeCode },
    { IOCTL_MOUNTDEV_QUERY_STABLE_GUID, AnswerVolumeCode },
    { IOCTL_VOLUME_QUERY_VOLUME_NUMBER, AnswerVolumeCode },
    { IOCTL_VOLUME_QUERY_FAILOVER_SET,  AnswerVolumeCode },
    { IOCTL_VOLUME_LOGICAL_TO_PHYSICAL, AnswerVolumeCode },
    { IOCTL_VOLUME_PHYSICAL_TO_LOGICAL, AnswerVolumeCode },
    { IOCTL_VOLUME_IS_PARTITION,        AnswerVolumeCode },
    { IOCTL_VOLUME_GET_GPT_ATTRIBUTES,  AnswerVolumeCode },
    { IOCTL_VOLUME_READ_PLEX,           AnswerVolumeCode },
    { 0, NULL }
};
