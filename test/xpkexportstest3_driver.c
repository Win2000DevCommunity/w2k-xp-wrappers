/*===========================================================================
  xpkexportstest3_driver.c -- XPKTST3.SYS: the kernel half of the test of
                    Windows XP's routines for partition tables and for the
                    stacks of devices: the first as ExNtos.sys gives them
                    (modules/exntos/exntos_partitionex.c), the others as the
                    kernel of Windows 2000's Update Rollup 1 has them.

  test/xpkexportstest.c (XPKTEST.EXE) installs and starts this driver after
  XPKTST2.SYS, runs its checks through \\.\XpKernelTest3 and prints the
  report. The driver imports the nine routines BY NAME, as a driver built for
  Windows XP does: on Windows 2000 it loads only when ExNtos.sys published
  them, on Windows XP SP3 it binds to XP's own kernel. Every check must give
  Windows XP's answer on both; what depends on the machine is an INFO line.

  The request's input is the number of a disk that may be written
  (XPKTEST.EXE /disk N; EVERYTHING ON IT IS LOST), or NO_DISK.

  What is checked (one "PASS|FAIL|INFO <check> <value>" line each):
    stack-*     from the top of the first disk's stack IoGetLowerDeviceObject
                goes down device by device, and ends at the device
                IoGetDeviceAttachmentBaseRef gives; every reference taken is
                one the caller can give back
    devices-*   IoEnumerateDeviceObjectList of the disk driver: the number
                alone, all of them, and as many as there is room for
    table-*     the first disk, only read: IoReadPartitionTableEx says what
                IoReadPartitionTable says, IoReadDiskSignature what the first
                sector says, IoVerifyPartitionTable finds nothing wrong
    gpt-*       the disk that may be written, with a GUID partition table:
                IoCreateDisk, IoWritePartitionTableEx,
                IoSetPartitionInformationEx, each read back; a damaged header
                is found, read past and repaired
    mbr-*       the same with a master boot record
    raw-*       and with neither
===========================================================================*/
#include "exntos.h"
#include "exntos_disk.h"
#include "xpkexportstest_report.h"

#define IOCTL_XPKTEST_RUN               0x00222000UL    /* as XPKTEST.SYS's */
#define NO_DISK                         0xFFFFFFFFUL
#define FILE_DEVICE_UNKNOWN_            0x00000022UL
#define FILE_READ_ATTRIBUTES_           0x0080UL
#define TEST_POOL_TAG                   0x3354504BUL    /* "KPT3" */
#define STATUS_DISK_CORRUPT_ERROR_      ((NTSTATUS)0xC0000032L)
#define FILE_OBJECT_DEVICE_OBJECT       0x04
#define DRIVER_OBJECT_FIRST_DEVICE      0x04
#define OBJECT_HEADER_POINTER_COUNT     (-0x18)         /* from the object; both systems */
#define MBR_DISK_SIGNATURE              0x1B8
#define SECTOR_BYTES_AT_MOST            0x1000u
#define MAXIMUM_LAYERS                  32u

/* The routines under test. */
__declspec(dllimport) NTSTATUS __stdcall IoReadPartitionTableEx(PVOID deviceObject, EXN_DRIVE_LAYOUT_EX **driveLayout);
__declspec(dllimport) NTSTATUS __stdcall IoWritePartitionTableEx(PVOID deviceObject, const EXN_DRIVE_LAYOUT_EX *driveLayout);
__declspec(dllimport) NTSTATUS __stdcall IoSetPartitionInformationEx(PVOID deviceObject, ULONG partitionNumber,
                                                                     const EXN_SET_PARTITION_INFORMATION_EX *partitionInfo);
__declspec(dllimport) NTSTATUS __stdcall IoVerifyPartitionTable(PVOID deviceObject, BOOLEAN fixErrors);
__declspec(dllimport) NTSTATUS __stdcall IoCreateDisk(PVOID deviceObject, const EXN_CREATE_DISK *disk);
__declspec(dllimport) NTSTATUS __stdcall IoReadDiskSignature(PVOID deviceObject, ULONG bytesPerSector,
                                                             EXN_DISK_SIGNATURE *signature);
__declspec(dllimport) NTSTATUS __stdcall IoEnumerateDeviceObjectList(PVOID driverObject, PVOID *deviceObjectList,
                                                                     ULONG deviceObjectListSize, ULONG *actualCount);
__declspec(dllimport) PVOID    __stdcall IoGetLowerDeviceObject(PVOID deviceObject);
__declspec(dllimport) PVOID    __stdcall IoGetDeviceAttachmentBaseRef(PVOID deviceObject);
/* What both systems have, for comparison. */
__declspec(dllimport) NTSTATUS __fastcall IoReadPartitionTable(PVOID deviceObject, ULONG sectorSize,
                                                               BOOLEAN returnRecognizedPartitions, EXN_DRIVE_LAYOUT **layout);
__declspec(dllimport) PVOID    __stdcall IoGetAttachedDeviceReference(PVOID deviceObject);
__declspec(dllimport) NTSTATUS __stdcall IoGetDeviceObjectPointer(UNICODE_STRING *name, ULONG access, PVOID *fileObject,
                                                                  PVOID *deviceObject);
__declspec(dllimport) NTSTATUS __stdcall IoCreateSymbolicLink(UNICODE_STRING *link, UNICODE_STRING *target);
__declspec(dllimport) NTSTATUS __stdcall IoDeleteSymbolicLink(UNICODE_STRING *link);

static PVOID  g_device;
static const WCHAR g_deviceName[] = L"\\Device\\XpKernelTest3";
static const WCHAR g_linkName[] = L"\\DosDevices\\XpKernelTest3";

/* Large for a kernel stack, and there is one request at a time. */
static UCHAR g_sector[SECTOR_BYTES_AT_MOST];
static union {
    EXN_DRIVE_LAYOUT_EX Layout;
    UCHAR Bytes[EXN_DRIVE_LAYOUT_EX_HEADER_BYTES + 4 * sizeof(EXN_PARTITION_INFORMATION_EX)];
} g_newLayout;

/* {EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}: Microsoft's type for data. */
static const EXN_GUID g_dataPartition = { 0xEBD0A0A2UL, 0xB9E5, 0x4433, { 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7 } };
/* This test's own. */
static const EXN_GUID g_diskId = { 0x6B1D2A51UL, 0x7C0E, 0x4D61, { 0x9A, 0x13, 0x52, 0x0F, 0x3E, 0x77, 0x41, 0x08 } };
static const EXN_GUID g_partitionIds[2] = {
    { 0x6B1D2A52UL, 0x7C0E, 0x4D61, { 0x9A, 0x13, 0x52, 0x0F, 0x3E, 0x77, 0x41, 0x08 } },
    { 0x6B1D2A53UL, 0x7C0E, 0x4D61, { 0x9A, 0x13, 0x52, 0x0F, 0x3E, 0x77, 0x41, 0x08 } },
};
static const EXN_GUID g_otherType = { 0x6B1D2A54UL, 0x7C0E, 0x4D61, { 0x9A, 0x13, 0x52, 0x0F, 0x3E, 0x77, 0x41, 0x08 } };
#define TEST_SIGNATURE                  0x4B50AA33UL
#define TEST_ATTRIBUTES                 0x8000000000000000ULL   /* no drive letter by itself */

static BOOLEAN BytesEqual(const void *left, const void *right, ULONG bytes)
{
    const UCHAR *a = (const UCHAR *)left, *b = (const UCHAR *)right;
    while (bytes-- != 0) if (*a++ != *b++) return FALSE;
    return TRUE;
}

static LONG PointerCount(PVOID object)
{
    return *(LONG volatile *)((UCHAR *)object + OBJECT_HEADER_POINTER_COUNT);
}

/* The device of disk `number`: the top of its stack; and the file it was
   opened with, which holds it until ObfDereferenceObject. */
static NTSTATUS OpenDisk(ULONG number, PVOID *fileObject, PVOID *topDevice)
{
    static const WCHAR before[] = L"\\Device\\Harddisk", after[] = L"\\Partition0";
    WCHAR path[64], digits[10];
    UNICODE_STRING name;
    ULONG length = 0, digitCount = 0, index;
    for (index = 0; before[index] != 0; index++) path[length++] = before[index];
    do { digits[digitCount++] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
    while (digitCount != 0) path[length++] = digits[--digitCount];
    for (index = 0; after[index] != 0; index++) path[length++] = after[index];
    path[length] = 0;
    RtlInitUnicodeString(&name, path);
    return IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES_, fileObject, topDevice);
}

/*---------------------------------------------------------------------------
  A device's stack.
---------------------------------------------------------------------------*/
static void TestDeviceStack(PVOID topDevice)
{
    PVOID base = IoGetDeviceAttachmentBaseRef(topDevice), device, lower;
    LONG countBefore, countAfter;
    ULONG layers = 1;

    Check(base != NULL && base != topDevice, "stack-base-is-below", 0);
    if (base == NULL) return;
    countBefore = PointerCount(base);
    device = IoGetAttachedDeviceReference(topDevice);
    Check(device == topDevice, "stack-top", 0);
    while (layers < MAXIMUM_LAYERS && (lower = IoGetLowerDeviceObject(device)) != NULL) {
        ObfDereferenceObject(device);
        device = lower;
        layers++;
    }
    Check(device == base, "stack-lowest-is-the-base", 0);
    Info("stack-layers", layers);
    Check(PointerCount(base) == countBefore + 1, "stack-lower-device-is-referenced", 1);
    ObfDereferenceObject(device);
    lower = IoGetDeviceAttachmentBaseRef(base);
    Check(lower == base, "stack-base-of-the-base", 0);
    Check(PointerCount(base) == countBefore + 1, "stack-base-is-referenced", 1);
    ObfDereferenceObject(lower);
    countAfter = PointerCount(base);
    Check(countAfter == countBefore, "stack-references-given-back", 0);
    ObfDereferenceObject(base);
}

/*---------------------------------------------------------------------------
  A driver's devices. `diskDevice` is one of the disk driver's.
---------------------------------------------------------------------------*/
static void TestDeviceList(PVOID diskDevice)
{
    PVOID driverObject = *(PVOID *)((UCHAR *)diskDevice + DEVICE_OBJECT_DRIVER_OBJECT);
    PVOID firstDevice, *devices;
    ULONG count = 0, countWithRoom = 0, countForOne = 0, index, ofTheDriver = 0;
    LONG countBefore = PointerCount(diskDevice);
    BOOLEAN hasTheDevice = FALSE;
    NTSTATUS status = IoEnumerateDeviceObjectList(driverObject, NULL, 0, &count);

    Check(status == STATUS_BUFFER_TOO_SMALL, "devices-number-alone", (ULONG)status);
    Info("devices-count", count);
    Check(count >= 2, "devices-disk-and-partitions", 0);
    devices = (PVOID *)ExAllocatePoolWithTag(NONPAGED_POOL, (count + 1) * sizeof(PVOID), TEST_POOL_TAG);
    if (devices == NULL) return;
    for (index = 0; index <= count; index++) devices[index] = NULL;
    status = IoEnumerateDeviceObjectList(driverObject, devices, count * sizeof(PVOID), &countWithRoom);
    Check(status == STATUS_SUCCESS, "devices-all", (ULONG)status);
    Check(countWithRoom == count, "devices-same-number", 0);
    firstDevice = *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_FIRST_DEVICE);
    Check(devices[0] == firstDevice, "devices-first-is-first", 0);
    for (index = 0; index < count && devices[index] != NULL; index++) {
        if (*(PVOID *)((UCHAR *)devices[index] + DEVICE_OBJECT_DRIVER_OBJECT) == driverObject) ofTheDriver++;
        if (devices[index] == diskDevice) hasTheDevice = TRUE;
    }
    Check(ofTheDriver == count, "devices-of-the-driver", 0);
    Check(hasTheDevice, "devices-has-the-disk", 0);
    Check(devices[count] == NULL, "devices-nothing-behind", 0);
    Check(PointerCount(diskDevice) == countBefore + 1, "devices-are-referenced", 1);
    for (index = 0; index < count; index++) {
        if (devices[index] != NULL) ObfDereferenceObject(devices[index]);
        devices[index] = NULL;
    }
    status = IoEnumerateDeviceObjectList(driverObject, devices, sizeof(PVOID), &countForOne);
    Check(status == STATUS_BUFFER_TOO_SMALL, "devices-room-for-one", (ULONG)status);
    Check(countForOne == count, "devices-room-for-one-number", 0);
    /* Windows XP gives what fits, the Update Rollup's kernel for Windows 2000
       nothing. */
    Info("devices-room-for-one-given", devices[0] != NULL ? 1 : 0);
    Check((devices[0] == firstDevice || devices[0] == NULL) && devices[1] == NULL, "devices-room-for-one-only", 0);
    if (devices[0] != NULL) ObfDereferenceObject(devices[0]);
    Check(PointerCount(diskDevice) == countBefore, "devices-references-given-back", 0);
    ExFreePool(devices);
}

/*---------------------------------------------------------------------------
  Partitions compared.
---------------------------------------------------------------------------*/
/* The fields two descriptions of a partition differ in, one bit each (4: the
   part that belongs to the kind of table, 5: the kind). Not the partition's
   number: these routines leave numbering to the disk driver. */
static ULONG PartitionDifferences(const EXN_PARTITION_INFORMATION_EX *left, const EXN_PARTITION_INFORMATION_EX *right)
{
    ULONG differences = 0;
    if (left->StartingOffset != right->StartingOffset) differences |= 0x01;
    if (left->PartitionLength != right->PartitionLength) differences |= 0x02;
    if (left->PartitionStyle != right->PartitionStyle) return differences | 0x20;
    if (left->PartitionStyle == PARTITION_STYLE_MBR) {
        if (left->u.Mbr.PartitionType != right->u.Mbr.PartitionType) differences |= 0x10;
        if (left->u.Mbr.BootIndicator != right->u.Mbr.BootIndicator) differences |= 0x110;
        if (left->u.Mbr.RecognizedPartition != right->u.Mbr.RecognizedPartition) differences |= 0x210;
        if (left->u.Mbr.HiddenSectors != right->u.Mbr.HiddenSectors) differences |= 0x410;
    } else {
        if (!BytesEqual(&left->u.Gpt.PartitionType, &right->u.Gpt.PartitionType, sizeof(EXN_GUID))) differences |= 0x110;
        if (!BytesEqual(&left->u.Gpt.PartitionId, &right->u.Gpt.PartitionId, sizeof(EXN_GUID))) differences |= 0x210;
        if (left->u.Gpt.Attributes != right->u.Gpt.Attributes) differences |= 0x410;
        if (!BytesEqual(left->u.Gpt.Name, right->u.Gpt.Name, sizeof(left->u.Gpt.Name))) differences |= 0x810;
    }
    return differences;
}

/*---------------------------------------------------------------------------
  The first disk's table, only read.
---------------------------------------------------------------------------*/
static ULONG SumOfWords(const UCHAR *bytes, ULONG byteCount)
{
    ULONG sum = 0, offset;
    for (offset = 0; offset < byteCount; offset += sizeof(ULONG)) sum += *(const ULONG *)(bytes + offset);
    return sum;
}

static void TestTableReadOnly(PVOID disk, ULONG sectorSize)
{
    EXN_DRIVE_LAYOUT_EX *extended = NULL;
    EXN_DRIVE_LAYOUT *layout = NULL;
    EXN_DISK_SIGNATURE signature;
    ULONG index, differences = 0;
    NTSTATUS status = ExnTransferSectors(disk, IRP_MJ_READ, 0, g_sector, sectorSize);

    Check(NT_SUCCESS(status), "table-first-sector", (ULONG)status);
    if (!NT_SUCCESS(status)) return;
    memset(&signature, 0xEE, sizeof(signature));
    status = IoReadDiskSignature(disk, sectorSize, &signature);
    Check(status == STATUS_SUCCESS, "table-signature", (ULONG)status);
    Check(signature.PartitionStyle == PARTITION_STYLE_MBR, "table-signature-style", signature.PartitionStyle);
    Check(signature.u.Mbr.Signature == *(const ULONG *)(g_sector + MBR_DISK_SIGNATURE), "table-signature-value", 0);
    Check(signature.u.Mbr.CheckSum + SumOfWords(g_sector, 0x200) == 0, "table-signature-checksum", 0);

    status = IoReadPartitionTableEx(disk, &extended);
    Check(status == STATUS_SUCCESS && extended != NULL, "table-read", (ULONG)status);
    status = IoReadPartitionTable(disk, sectorSize, FALSE, &layout);
    Check(status == STATUS_SUCCESS && layout != NULL, "table-read-older", (ULONG)status);
    if (extended != NULL && layout != NULL) {
        Check(extended->PartitionStyle == PARTITION_STYLE_MBR, "table-style", extended->PartitionStyle);
        Check(extended->u.Mbr.Signature == layout->Signature, "table-disk-signature", 0);
        Check(extended->PartitionCount == layout->PartitionCount, "table-count", layout->PartitionCount);
        for (index = 0; index < layout->PartitionCount && index < extended->PartitionCount; index++) {
            const EXN_PARTITION_INFORMATION *older = &layout->PartitionEntry[index];
            EXN_PARTITION_INFORMATION_EX expected;
            memset(&expected, 0, sizeof(expected));
            expected.PartitionStyle = PARTITION_STYLE_MBR;
            expected.StartingOffset = older->StartingOffset;
            expected.PartitionLength = older->PartitionLength;
            expected.u.Mbr.PartitionType = older->PartitionType;
            expected.u.Mbr.BootIndicator = older->BootIndicator;
            expected.u.Mbr.RecognizedPartition = older->RecognizedPartition;
            expected.u.Mbr.HiddenSectors = older->HiddenSectors;
            differences |= PartitionDifferences(&extended->PartitionEntry[index], &expected);
        }
        Check(differences == 0, "table-same-partitions", differences);
    }
    if (extended != NULL) ExFreePool(extended);
    if (layout != NULL) ExFreePool(layout);
    status = IoVerifyPartitionTable(disk, FALSE);
    Check(status == STATUS_SUCCESS, "table-verify", (ULONG)status);
}

/*---------------------------------------------------------------------------
  A disk that may be written.
---------------------------------------------------------------------------*/
static void SetName(WCHAR *name, const WCHAR *text)
{
    ULONG index;
    memset(name, 0, 36 * sizeof(WCHAR));
    for (index = 0; text[index] != 0 && index < 35; index++) name[index] = text[index];
}

/* The two partitions every table here gets: a megabyte into the disk, four
   megabytes long; right behind it, eight megabytes long. */
static void DescribePartitions(ULONG style)
{
    static const WCHAR *const names[2] = { L"ExWrapper one", L"ExWrapper two" };
    ULONG index;
    memset(&g_newLayout, 0, sizeof(g_newLayout));
    g_newLayout.Layout.PartitionStyle = style;
    if (style == PARTITION_STYLE_MBR) {
        g_newLayout.Layout.PartitionCount = 4;
        g_newLayout.Layout.u.Mbr.Signature = TEST_SIGNATURE;
    } else {
        g_newLayout.Layout.PartitionCount = 2;
        g_newLayout.Layout.u.Gpt.DiskId = g_diskId;
        g_newLayout.Layout.u.Gpt.MaxPartitionCount = 128;
    }
    for (index = 0; index < 2; index++) {
        EXN_PARTITION_INFORMATION_EX *partition = &g_newLayout.Layout.PartitionEntry[index];
        partition->PartitionStyle = style;
        partition->StartingOffset = index == 0 ? 0x100000 : 0x500000;
        partition->PartitionLength = index == 0 ? 0x400000 : 0x800000;
        partition->RewritePartition = TRUE;
        if (style == PARTITION_STYLE_MBR) {
            partition->u.Mbr.PartitionType = index == 0 ? 0x07 : 0x0B;
            partition->u.Mbr.RecognizedPartition = TRUE;
            partition->u.Mbr.HiddenSectors = (ULONG)(partition->StartingOffset >> 9);
        } else {
            partition->u.Gpt.PartitionType = g_dataPartition;
            partition->u.Gpt.PartitionId = g_partitionIds[index];
            partition->u.Gpt.Attributes = index == 0 ? 0 : TEST_ATTRIBUTES;
            SetName(partition->u.Gpt.Name, names[index]);
        }
    }
}

/* The table on the disk holds the partitions of g_newLayout. */
static void CheckPartitions(PVOID disk, const char *check)
{
    EXN_DRIVE_LAYOUT_EX *read = NULL;
    ULONG differences;
    NTSTATUS status = IoReadPartitionTableEx(disk, &read);
    if (status != STATUS_SUCCESS || read == NULL) {
        Check(FALSE, check, (ULONG)status);
        return;
    }
    differences = PartitionDifferences(&read->PartitionEntry[0], &g_newLayout.Layout.PartitionEntry[0]) |
                  PartitionDifferences(&read->PartitionEntry[1], &g_newLayout.Layout.PartitionEntry[1]) << 16;
    if (read->PartitionStyle != g_newLayout.Layout.PartitionStyle || read->PartitionCount != g_newLayout.Layout.PartitionCount)
        differences |= 0x80000000UL;
    Check(differences == 0, check, differences);
    if (read->PartitionStyle == PARTITION_STYLE_GPT)
        Check(read->PartitionEntry[0].PartitionNumber == 0xFFFFFFFFUL, "  without-a-number", read->PartitionEntry[0].PartitionNumber);
    ExFreePool(read);
}

static void TestGptDisk(PVOID disk, ULONG sectorSize)
{
    static const UCHAR headerSignature[8] = { 'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T' };
    EXN_CREATE_DISK create;
    EXN_DRIVE_LAYOUT_EX *read = NULL;
    EXN_SET_PARTITION_INFORMATION_EX change;
    EXN_DISK_SIGNATURE signature;
    NTSTATUS status;

    memset(&create, 0, sizeof(create));
    create.PartitionStyle = PARTITION_STYLE_GPT;
    create.u.Gpt.DiskId = g_diskId;
    create.u.Gpt.MaxPartitionCount = 128;
    status = IoCreateDisk(disk, &create);
    Check(status == STATUS_SUCCESS, "gpt-create", (ULONG)status);
    status = IoReadPartitionTableEx(disk, &read);
    Check(status == STATUS_SUCCESS && read != NULL, "gpt-read-empty", (ULONG)status);
    if (read != NULL) {
        Check(read->PartitionStyle == PARTITION_STYLE_GPT, "gpt-style", read->PartitionStyle);
        Check(BytesEqual(&read->u.Gpt.DiskId, &g_diskId, sizeof(g_diskId)), "gpt-disk-id", 0);
        Check(read->PartitionCount == 0, "gpt-no-partitions", read->PartitionCount);
        Check(read->u.Gpt.MaxPartitionCount == 128, "gpt-room-for", read->u.Gpt.MaxPartitionCount);
        Check(read->u.Gpt.StartingUsableOffset == (LONGLONG)(2 * sectorSize + 128 * 128), "gpt-usable-from",
              (ULONG)read->u.Gpt.StartingUsableOffset);
        Info("gpt-usable-length", (ULONG)read->u.Gpt.UsableLength);
        ExFreePool(read);
        read = NULL;
    }
    memset(&signature, 0xEE, sizeof(signature));
    status = IoReadDiskSignature(disk, sectorSize, &signature);
    Check(status == STATUS_SUCCESS && signature.PartitionStyle == PARTITION_STYLE_GPT &&
          BytesEqual(&signature.u.Gpt.DiskId, &g_diskId, sizeof(g_diskId)), "gpt-signature", (ULONG)status);

    DescribePartitions(PARTITION_STYLE_GPT);
    status = IoWritePartitionTableEx(disk, &g_newLayout.Layout);
    Check(status == STATUS_SUCCESS, "gpt-write", (ULONG)status);
    CheckPartitions(disk, "gpt-read-back");
    status = IoVerifyPartitionTable(disk, FALSE);
    Check(status == STATUS_SUCCESS, "gpt-verify", (ULONG)status);

    memset(&change, 0, sizeof(change));
    change.PartitionStyle = PARTITION_STYLE_GPT;
    change.u.Gpt.PartitionType = g_otherType;
    change.u.Gpt.PartitionId = g_partitionIds[1];
    change.u.Gpt.Attributes = 1;
    SetName(change.u.Gpt.Name, L"Changed");
    status = IoSetPartitionInformationEx(disk, 2, &change);
    Check(status == STATUS_SUCCESS, "gpt-change-partition", (ULONG)status);
    g_newLayout.Layout.PartitionEntry[1].u.Gpt = change.u.Gpt;
    CheckPartitions(disk, "gpt-changed");
    status = IoSetPartitionInformationEx(disk, 3, &change);
    Check(!NT_SUCCESS(status), "gpt-change-no-such-partition", (ULONG)status);
    status = IoSetPartitionInformationEx(disk, 0, &change);
    Check(!NT_SUCCESS(status), "gpt-change-partition-zero", (ULONG)status);
    CheckPartitions(disk, "gpt-unchanged");

    /* The first header damaged: found, read past, repaired. */
    memset(g_sector, 0, sizeof(g_sector));
    status = ExnTransferSectors(disk, IRP_MJ_WRITE, sectorSize, g_sector, sectorSize);
    Check(NT_SUCCESS(status), "gpt-damage", (ULONG)status);
    status = IoVerifyPartitionTable(disk, FALSE);
    Check(status == STATUS_DISK_CORRUPT_ERROR_, "gpt-damage-found", (ULONG)status);
    CheckPartitions(disk, "gpt-read-from-the-copy");
    status = IoVerifyPartitionTable(disk, TRUE);
    Check(status == STATUS_SUCCESS, "gpt-repair", (ULONG)status);
    status = ExnTransferSectors(disk, IRP_MJ_READ, sectorSize, g_sector, sectorSize);
    Check(NT_SUCCESS(status) && BytesEqual(g_sector, headerSignature, sizeof(headerSignature)), "gpt-header-is-back", (ULONG)status);
    status = IoVerifyPartitionTable(disk, FALSE);
    Check(status == STATUS_SUCCESS, "gpt-verify-repaired", (ULONG)status);
    CheckPartitions(disk, "gpt-partitions-kept");
}

static void TestMbrDisk(PVOID disk, ULONG sectorSize)
{
    EXN_CREATE_DISK create;
    EXN_DRIVE_LAYOUT_EX *read = NULL;
    EXN_SET_PARTITION_INFORMATION_EX change;
    EXN_DISK_SIGNATURE signature;
    ULONG index, empty = 0;
    NTSTATUS status;

    memset(&create, 0, sizeof(create));
    create.PartitionStyle = PARTITION_STYLE_MBR;
    create.u.Mbr.Signature = TEST_SIGNATURE;
    status = IoCreateDisk(disk, &create);
    Check(status == STATUS_SUCCESS, "mbr-create", (ULONG)status);
    status = IoReadPartitionTableEx(disk, &read);
    Check(status == STATUS_SUCCESS && read != NULL, "mbr-read-empty", (ULONG)status);
    if (read != NULL) {
        Check(read->PartitionStyle == PARTITION_STYLE_MBR, "mbr-style", read->PartitionStyle);
        Check(read->u.Mbr.Signature == TEST_SIGNATURE, "mbr-disk-signature", read->u.Mbr.Signature);
        for (index = 0; index < read->PartitionCount; index++)
            if (read->PartitionEntry[index].u.Mbr.PartitionType == 0) empty++;
        Check(read->PartitionCount == 4 && empty == 4, "mbr-no-partitions", read->PartitionCount);
        ExFreePool(read);
    }
    memset(&signature, 0xEE, sizeof(signature));
    status = IoReadDiskSignature(disk, sectorSize, &signature);
    Check(status == STATUS_SUCCESS && signature.PartitionStyle == PARTITION_STYLE_MBR &&
          signature.u.Mbr.Signature == TEST_SIGNATURE, "mbr-signature", (ULONG)status);

    DescribePartitions(PARTITION_STYLE_MBR);
    status = IoWritePartitionTableEx(disk, &g_newLayout.Layout);
    Check(status == STATUS_SUCCESS, "mbr-write", (ULONG)status);
    CheckPartitions(disk, "mbr-read-back");
    memset(&change, 0, sizeof(change));
    change.PartitionStyle = PARTITION_STYLE_MBR;
    change.u.Mbr.PartitionType = 0x06;
    status = IoSetPartitionInformationEx(disk, 1, &change);
    Check(status == STATUS_SUCCESS, "mbr-change-partition", (ULONG)status);
    g_newLayout.Layout.PartitionEntry[0].u.Mbr.PartitionType = 0x06;
    CheckPartitions(disk, "mbr-changed");
    status = IoVerifyPartitionTable(disk, FALSE);
    Check(status == STATUS_SUCCESS, "mbr-verify", (ULONG)status);
}

static void TestRawDisk(PVOID disk, ULONG sectorSize)
{
    EXN_DRIVE_LAYOUT_EX *read = NULL;
    EXN_DISK_SIGNATURE signature;
    EXN_CREATE_DISK create;
    NTSTATUS status = IoCreateDisk(disk, NULL);

    Check(status == STATUS_SUCCESS, "raw-create", (ULONG)status);
    status = IoReadPartitionTableEx(disk, &read);
    Check(status == STATUS_SUCCESS && read != NULL, "raw-read", (ULONG)status);
    if (read != NULL) {
        /* The routine knows two kinds of tables: what is no GUID partition
           table is a master boot record, here without partitions. */
        Check(read->PartitionStyle == PARTITION_STYLE_MBR, "raw-style", read->PartitionStyle);
        Info("raw-partitions", read->PartitionCount);
        ExFreePool(read);
    }
    memset(&signature, 0xEE, sizeof(signature));
    status = IoReadDiskSignature(disk, sectorSize, &signature);
    Info("raw-signature-status", (ULONG)status);
    /* The disk is left with an empty table. */
    memset(&create, 0, sizeof(create));
    create.PartitionStyle = PARTITION_STYLE_MBR;
    create.u.Mbr.Signature = TEST_SIGNATURE;
    status = IoCreateDisk(disk, &create);
    Check(status == STATUS_SUCCESS, "raw-made-mbr-again", (ULONG)status);
}

static void RunChecks(ULONG writableDisk)
{
    PVOID fileObject = NULL, topDevice = NULL;
    EXN_DISK_GEOMETRY_EX geometry;
    ULONG returned = 0;
    NTSTATUS status = OpenDisk(0, &fileObject, &topDevice);

    Check(NT_SUCCESS(status), "first-disk-open", (ULONG)status);
    if (NT_SUCCESS(status)) {
        TestDeviceStack(topDevice);
        TestDeviceList(*(PVOID *)((UCHAR *)fileObject + FILE_OBJECT_DEVICE_OBJECT));
        TestTableReadOnly(topDevice, 0x200);
        ObfDereferenceObject(fileObject);
    }
    if (writableDisk == NO_DISK || writableDisk == 0) return;       /* never the first disk */
    status = OpenDisk(writableDisk, &fileObject, &topDevice);
    Check(NT_SUCCESS(status), "writable-disk-open", (ULONG)status);
    if (!NT_SUCCESS(status)) return;
    status = ExnSendDeviceControl(topDevice, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, &geometry, sizeof(geometry), &returned);
    Check(NT_SUCCESS(status) && returned >= sizeof(geometry), "writable-disk-geometry", (ULONG)status);
    if (NT_SUCCESS(status) && geometry.Geometry.BytesPerSector <= SECTOR_BYTES_AT_MOST) {
        TestGptDisk(topDevice, geometry.Geometry.BytesPerSector);
        TestMbrDisk(topDevice, geometry.Geometry.BytesPerSector);
        TestRawDisk(topDevice, geometry.Geometry.BytesPerSector);
    }
    ObfDereferenceObject(fileObject);
}

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
static NTSTATUS EndRequest(PVOID irp, NTSTATUS status, ULONG returnedLength)
{
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = returnedLength;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS __stdcall DispatchCreateClose(PVOID deviceObject, PVOID irp)
{
    (void)deviceObject;
    return EndRequest(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS __stdcall DispatchDeviceControl(PVOID deviceObject, PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    ULONG capacity = *(const ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH), writableDisk = NO_DISK;
    char *buffer = *(char **)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
    (void)deviceObject;
    if (*(const ULONG *)(stack + STACK_IO_CONTROL_CODE) != IOCTL_XPKTEST_RUN || capacity < 4096)
        return EndRequest(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (*(const ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH) >= sizeof(ULONG)) writableDisk = *(const ULONG *)buffer;
    BeginReport(buffer, capacity);
    RunChecks(writableDisk);
    return EndRequest(irp, STATUS_SUCCESS, g_reportLength + 1);
}

static void __stdcall DriverUnload(PVOID driverObject)
{
    UNICODE_STRING link;
    (void)driverObject;
    RtlInitUnicodeString(&link, g_linkName);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(g_device);
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, UNICODE_STRING *registryPath)
{
    DRIVER_DISPATCH *majorFunctions = (DRIVER_DISPATCH *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    UNICODE_STRING name, link;
    NTSTATUS status;
    (void)registryPath;

    RtlInitUnicodeString(&name, g_deviceName);
    status = IoCreateDevice(driverObject, 0, &name, FILE_DEVICE_UNKNOWN_, 0, FALSE, &g_device);
    if (!NT_SUCCESS(status)) return status;
    RtlInitUnicodeString(&link, g_linkName);
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_device);
        return status;
    }
    majorFunctions[IRP_MJ_CREATE] = DispatchCreateClose;
    majorFunctions[IRP_MJ_CLOSE] = DispatchCreateClose;
    majorFunctions[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)DriverUnload;
    return STATUS_SUCCESS;
}
