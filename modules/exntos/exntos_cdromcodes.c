/*============================================================================
 * exntos_cdromcodes.c -- the control codes Windows XP's CD-ROM driver answers
 *                        and Windows 2000's cdrom.sys does not.
 *
 * WHAT WINDOWS XP DOES (cdrom.sys 5.1.2600.5512, read with its public symbols)
 * --------------------------------------------------------------------------
 *   The disk drivers' codes. A program that can work with a disk can ask a
 *     CD-ROM drive the same questions: the geometry (IOCTL_DISK_GET_DRIVE_-
 *     GEOMETRY, _EX), the length (_GET_LENGTH_INFO) and, as if the disc had one
 *     partition over all of it, _GET_PARTITION_INFO(_EX) and _GET_DRIVE_-
 *     LAYOUT(_EX). IOCTL_DISK_IS_WRITABLE and _VERIFY say that the medium is
 *     write protected, unless the drive writes it like a disk (DVD-RAM), which
 *     Windows 2000's driver cannot.
 *   IOCTL_CDROM_GET_CONFIGURATION gives the features and profiles of the drive
 *     and the disc in it, the drive's own answer to the command GET CONFIGURA-
 *     TION: how a program finds out that a disc can be recorded. Only for
 *     drives that know the command (MMC drives); whether one does is found out
 *     once and kept in the registry when it does not ("NonMmc"). A drive that
 *     fails when it is asked for one feature alone ("NoTypeOneGetConfig") is
 *     asked for all from that one on, and the rest is cut off.
 *   IOCTL_CDROM_SET_SPEED sets the reading and writing speed (SET CD SPEED), or
 *     the performance over a range of the disc (SET STREAMING). Unless the
 *     caller wants the latter to last, the drive gets its own speeds back when
 *     another disc is put in.
 *   IOCTL_CDROM_GET_INQUIRY_DATA gives the drive's INQUIRY data, which is asked
 *     of it once.
 *   IOCTL_CDROM_EXCLUSIVE_ACCESS gives the drive to one open file: a program
 *     that records a disc is not disturbed by others that look what is in the
 *     drive. Reading and nearly every control code fail for everybody else with
 *     STATUS_ACCESS_DENIED, the look for a new disc every second stops, and
 *     both end with a second call or when the file is closed. Everybody may ask
 *     who has the drive.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same, on the routines of Windows 2000's class driver library that have
 * the same names (exntos_classlibrary.c). What Windows XP keeps in the device
 * extension of the drive is in a record of its own here (CDROM_DRIVE). For the
 * exclusive access three more kinds of request to cdrom.sys pass through
 * ExnGateCdRomRequest: reads, writes and the end of an open file.
 *
 * PASSIVE_LEVEL, but for the gate.
 *============================================================================*/
#include "exntos.h"
#include "exntos_disk.h"
#include "exntos_class.h"
#include "exntos_cdrom.h"

#define IOCTL_CDROM_GET_DRIVE_GEOMETRY          0x0002404CUL    /* Windows 2000's own: DISK_GEOMETRY   */
#define IOCTL_CDROM_GET_DRIVE_GEOMETRY_EX       0x00024050UL    /*   and the length behind it          */
#define IOCTL_CDROM_GET_CONFIGURATION           0x00024058UL
#define IOCTL_CDROM_SET_SPEED                   0x00024060UL
#define IOCTL_CDROM_GET_INQUIRY_DATA            0x00024064UL
#define IOCTL_CDROM_EXCLUSIVE_ACCESS            0x0002C05CUL
#define IOCTL_SCSI_GET_ADDRESS                  0x00041018UL
#define IOCTL_STORAGE_GET_MEDIA_TYPES_EX        0x002D0C04UL
#define IOCTL_STORAGE_GET_DEVICE_NUMBER         0x002D1080UL
#define IOCTL_STORAGE_QUERY_PROPERTY            0x002D1400UL
#define IOCTL_DISK_IS_WRITABLE                  0x00070024UL
#define IOCTL_DISK_VERIFY                       0x00070014UL

#define STATUS_INVALID_BUFFER_SIZE              ((NTSTATUS)0xC0000206L)
#define STATUS_INVALID_DEVICE_STATE             ((NTSTATUS)0xC0000184L)

#define CDROM_POOL_TAG                          0x64434E45UL    /* "ENCd"                              */
#define NONPAGED_POOL_CACHE_ALIGNED             4               /* POOL_TYPE                           */

/* SCSI and MMC commands. */
#define COMMAND_INQUIRY                         0x12
#define COMMAND_GET_CONFIGURATION               0x46
#define COMMAND_SET_STREAMING                   0xB6
#define COMMAND_SET_CD_SPEED                    0xBB

static void PutBigEndian16(UCHAR *to, ULONG value) { to[0] = (UCHAR)(value >> 8); to[1] = (UCHAR)value; }
static void PutBigEndian32(UCHAR *to, ULONG value) { PutBigEndian16(to, value >> 16); PutBigEndian16(to + 2, value); }
static ULONG BigEndian16(const UCHAR *from) { return (ULONG)from[0] << 8 | from[1]; }
static ULONG BigEndian32(const UCHAR *from) { return BigEndian16(from) << 16 | BigEndian16(from + 2); }

/* What Windows XP's drivers answer when the output does not fit. */
static NTSTATUS TooSmall(EXN_CONTROL_REQUEST *request, ULONG neededLength)
{
    request->Returned = neededLength;
    return STATUS_BUFFER_TOO_SMALL;
}

/*----------------------------------------------------------------------------
 * The drives.
 *--------------------------------------------------------------------------*/
static CDROM_DRIVE  *g_drives;
static KSPIN_LOCK    g_drivesLock;              /* the list, not the drives                  */
static volatile LONG g_ownedDrives;             /* drives with an owner: without one the gate
                                                   has nothing to look for                   */

static CDROM_DRIVE *FindDrive(PVOID deviceObject)
{
    CDROM_DRIVE *drive;
    KIRQL irql = KfAcquireSpinLock(&g_drivesLock);
    for (drive = g_drives; drive != NULL && drive->DeviceObject != deviceObject; drive = drive->Next) ;
    KfReleaseSpinLock(&g_drivesLock, irql);
    return drive;                               /* stays as long as the device               */
}

static CDROM_DRIVE *FindOrAddDrive(PVOID deviceObject)
{
    CDROM_DRIVE *drive = FindDrive(deviceObject), *added;
    KIRQL irql;
    if (drive != NULL) return drive;
    added = (CDROM_DRIVE *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*added), CDROM_POOL_TAG);
    if (added == NULL) return NULL;
    memset(added, 0, sizeof(*added));
    added->DeviceObject = deviceObject;
    KeInitializeMutex(&added->Lock, 0);
    irql = KfAcquireSpinLock(&g_drivesLock);
    for (drive = g_drives; drive != NULL && drive->DeviceObject != deviceObject; drive = drive->Next) ;
    if (drive == NULL) {                        /* nobody else was faster                    */
        added->Next = g_drives;
        g_drives = drive = added;
        added = NULL;
    }
    KfReleaseSpinLock(&g_drivesLock, irql);
    if (added != NULL) ExFreePool(added);
    return drive;
}

void ExnForgetCdRomDevice(PVOID deviceObject)
{
    CDROM_DRIVE **link, *drive;
    KIRQL irql = KfAcquireSpinLock(&g_drivesLock);
    for (link = &g_drives; *link != NULL && (*link)->DeviceObject != deviceObject; link = &(*link)->Next) ;
    drive = *link;
    if (drive != NULL) *link = drive->Next;
    KfReleaseSpinLock(&g_drivesLock, irql);
    if (drive == NULL) return;
    if (drive->Owner != NULL) InterlockedDecrement(&g_ownedDrives);
    if (drive->InquiryData != NULL) ExFreePool(drive->InquiryData);
    ExFreePool(drive);
}

/*----------------------------------------------------------------------------
 * GET CONFIGURATION.
 *--------------------------------------------------------------------------*/
#define CONFIGURATION_HEADER_BYTES              8u              /* length of the rest, current profile */
#define CONFIGURATION_LENGTH_BYTES              4u              /* the length itself is not in it      */
#define CONFIGURATION_BYTES_AT_MOST             0xFFFEu         /* what the command can ask for        */
#define FEATURE_HEADER_BYTES                    4u              /* code, flags, additional length      */
#define FEATURE_AACS                            0x010Du
enum { ALL_FEATURES, CURRENT_FEATURES, SINGLE_FEATURE };        /* the request type                    */
static const WCHAR kDriverKey[] = L"CdRom";
static const WCHAR kNoMmcValue[] = L"NonMmc";
static const WCHAR kNoSingleFeatureValue[] = L"NoTypeOneGetConfig";

static NTSTATUS AskConfiguration(PVOID deviceObject, ULONG requestType, ULONG feature, UCHAR *buffer, ULONG length, ULONG *transferred)
{
    EXN_SCSI_COMMAND command;
    NTSTATUS status;
    memset(&command, 0, sizeof(command));
    memset(buffer, 0, length);
    command.Command[0] = COMMAND_GET_CONFIGURATION;
    command.Command[1] = (UCHAR)requestType;
    PutBigEndian16(command.Command + 2, feature);
    PutBigEndian16(command.Command + 7, length);
    command.CommandLength = 10;
    command.Buffer = buffer;
    command.Length = length;
    status = ExnSendScsiCommand(deviceObject, &command);
    *transferred = command.Transferred;
    return status;
}

/* Whether the drive has a feature: its page in the list of all of them. */
static BOOLEAN HasFeature(const UCHAR *configuration, ULONG length, ULONG feature)
{
    const UCHAR *page = configuration + CONFIGURATION_HEADER_BYTES, *end;
    ULONG told = length < CONFIGURATION_HEADER_BYTES ? 0 : BigEndian32(configuration) + CONFIGURATION_LENGTH_BYTES;
    end = configuration + (told < length ? told : length);
    for (; page + FEATURE_HEADER_BYTES <= end; page += FEATURE_HEADER_BYTES + page[3])
        if (BigEndian16(page) == feature) return page + FEATURE_HEADER_BYTES + page[3] <= end;
    return FALSE;
}

/* What the drive can do, as Windows XP finds it out when a drive starts. */
static void ExamineDrive(CDROM_DRIVE *drive)
{
    PVOID deviceObject = drive->DeviceObject;
    ULONG isNoMmcDevice = 0, hasNoSingleFeatures = 0, length, transferred;
    UCHAR *configuration;
    NTSTATUS status;

    ExnGetClassParameter(deviceObject, kDriverKey, kNoMmcValue, &isNoMmcDevice);
    if (isNoMmcDevice != 0) return;
    configuration = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, CONFIGURATION_HEADER_BYTES, CDROM_POOL_TAG);
    if (configuration == NULL) return;
    status = AskConfiguration(deviceObject, ALL_FEATURES, 0, configuration, CONFIGURATION_HEADER_BYTES, &transferred);
    length = BigEndian32(configuration);
    ExFreePool(configuration);
    if (status == STATUS_INVALID_DEVICE_REQUEST || status == STATUS_NO_MEDIA_IN_DEVICE || status == STATUS_IO_DEVICE_ERROR ||
        status == STATUS_IO_TIMEOUT ||
        (NT_SUCCESS(status) && (transferred < CONFIGURATION_HEADER_BYTES || length <= CONFIGURATION_LENGTH_BYTES || (length & 1) != 0))) {
        ExnSetClassParameter(deviceObject, kDriverKey, kNoMmcValue, 1);
        return;
    }
    if (!NT_SUCCESS(status)) return;
    drive->IsMmcDevice = TRUE;

    length = length > CONFIGURATION_BYTES_AT_MOST - CONFIGURATION_LENGTH_BYTES ? CONFIGURATION_BYTES_AT_MOST : length + CONFIGURATION_LENGTH_BYTES;
    if (length < CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES) length = CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES;
    configuration = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, length, CDROM_POOL_TAG);
    if (configuration == NULL) return;
    if (NT_SUCCESS(AskConfiguration(deviceObject, ALL_FEATURES, 0, configuration, length, &transferred)))
        drive->HasAacs = HasFeature(configuration, transferred, FEATURE_AACS);

    /* One feature alone, and no more than that. */
    ExnGetClassParameter(deviceObject, kDriverKey, kNoSingleFeatureValue, &hasNoSingleFeatures);
    if (hasNoSingleFeatures == 0) {
        status = AskConfiguration(deviceObject, SINGLE_FEATURE, 0, configuration, CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES, &transferred);
        if (!NT_SUCCESS(status) || transferred < CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES ||
            BigEndian32(configuration) + CONFIGURATION_LENGTH_BYTES >
                CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES + (ULONG)configuration[CONFIGURATION_HEADER_BYTES + 3]) {
            hasNoSingleFeatures = 1;
            ExnSetClassParameter(deviceObject, kDriverKey, kNoSingleFeatureValue, 1);
        }
    }
    drive->HasNoSingleFeatures = (BOOLEAN)(hasNoSingleFeatures != 0);
    ExFreePool(configuration);
}

static void SetDefaultSpeed(PVOID deviceObject);

CDROM_DRIVE *ExnHoldDrive(PVOID deviceObject)
{
    CDROM_DRIVE *drive = FindOrAddDrive(deviceObject);
    if (drive == NULL) return NULL;
    KeWaitForSingleObject(&drive->Lock, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    if (!drive->IsExamined) {
        ExamineDrive(drive);
        drive->IsExamined = TRUE;
    }
    if (drive->RestoresSpeed &&
        drive->MediaChangeCount != *(const ULONG *)(ExnClassExtensionOf(deviceObject) + WHOLE_DISK_MEDIA_CHANGE_COUNT)) {
        drive->RestoresSpeed = FALSE;
        SetDefaultSpeed(deviceObject);
    }
    return drive;
}

void ExnReleaseDrive(CDROM_DRIVE *drive)
{
    KeReleaseMutex(&drive->Lock, FALSE);
}

typedef struct _CONFIGURATION_INPUT { ULONG Feature, RequestType, Reserved[2]; } CONFIGURATION_INPUT; /* GET_CONFIGURATION_IOCTL_INPUT */

static NTSTATUS GetConfiguration(EXN_CONTROL_REQUEST *request)
{
    const CONFIGURATION_INPUT *input = (const CONFIGURATION_INPUT *)request->Buffer;
    const UCHAR *adapter = *(const UCHAR *const *)(ExnClassExtensionOf(request->DeviceObject) + WHOLE_DISK_ADAPTER_DESCRIPTOR);
    ULONG length = request->OutputLength, feature, requestType, transferred, told;
    BOOLEAN isCutHere;
    CDROM_DRIVE *drive;
    UCHAR *answer;
    NTSTATUS status;

    if (length < CONFIGURATION_HEADER_BYTES) return TooSmall(request, CONFIGURATION_HEADER_BYTES);
    if (length > 0xFFFF) return STATUS_INVALID_BUFFER_SIZE;
    if ((*(const ULONG *)(adapter + ADAPTER_DESCRIPTOR_ALIGNMENT_MASK) & length) != 0) return STATUS_INVALID_PARAMETER;
    if (request->InputLength < sizeof(*input)) return STATUS_INFO_LENGTH_MISMATCH;
    feature = input->Feature;
    requestType = input->RequestType;
    if (feature > 0xFFFF || requestType > SINGLE_FEATURE || input->Reserved[0] != 0 || input->Reserved[1] != 0) return STATUS_INVALID_PARAMETER;

    drive = ExnHoldDrive(request->DeviceObject);
    if (drive == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    isCutHere = (BOOLEAN)(requestType == SINGLE_FEATURE && drive->HasNoSingleFeatures);
    status = drive->IsMmcDevice ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_REQUEST;
    ExnReleaseDrive(drive);
    if (!NT_SUCCESS(status)) return status;

    if (isCutHere && length < CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES) length = CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES;
    answer = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, length, CDROM_POOL_TAG);
    if (answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = AskConfiguration(request->DeviceObject, isCutHere ? ALL_FEATURES : requestType, feature, answer, length, &transferred);
    if (status == STATUS_DATA_OVERRUN) status = STATUS_SUCCESS;                 /* less than there is room for */
    if (NT_SUCCESS(status) && isCutHere) {
        if (transferred < CONFIGURATION_HEADER_BYTES) {
            status = STATUS_INVALID_DEVICE_REQUEST;
        } else {
            told = BigEndian32(answer) + CONFIGURATION_LENGTH_BYTES;
            if (told > transferred) told = transferred;
            /* The first one in the list is the one wanted, or the drive has not got it. */
            told = told >= CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES && BigEndian16(answer + CONFIGURATION_HEADER_BYTES) == feature
                       ? CONFIGURATION_HEADER_BYTES + FEATURE_HEADER_BYTES + answer[CONFIGURATION_HEADER_BYTES + 3] : CONFIGURATION_HEADER_BYTES;
            PutBigEndian32(answer, told - CONFIGURATION_LENGTH_BYTES);
            transferred = told < length ? told : length;
        }
    }
    if (NT_SUCCESS(status)) {
        request->Returned = transferred < request->OutputLength ? transferred : request->OutputLength;
        memcpy(request->Buffer, answer, request->Returned);
    }
    ExFreePool(answer);
    return status;
}

/*----------------------------------------------------------------------------
 * The speed.
 *--------------------------------------------------------------------------*/
enum { SET_SPEED, SET_STREAMING };                              /* the request type                    */
typedef struct _SPEED_INPUT {                                   /* CDROM_SET_SPEED                     */
    ULONG  RequestType;
    USHORT ReadSpeed, WriteSpeed;                               /* kilobytes in a second               */
    ULONG  RotationControl;
} SPEED_INPUT;
typedef struct _STREAMING_INPUT {                               /* CDROM_SET_STREAMING                 */
    ULONG   RequestType;
    ULONG   ReadSize, ReadTime, WriteSize, WriteTime;           /* kilobytes in milliseconds           */
    ULONG   StartSector, EndSector;
    ULONG   RotationControl;
    BOOLEAN RestoreDefaults, SetExact, RandomAccess, Persistent;
} STREAMING_INPUT;
typedef char AssertStreamingInputSize[sizeof(STREAMING_INPUT) == 0x24 ? 1 : -1];

/* The performance descriptor of SET STREAMING. */
#define PERFORMANCE_BYTES                       28u
#define PERFORMANCE_RANDOM_ACCESS               0x01
#define PERFORMANCE_EXACT                       0x02
#define PERFORMANCE_RESTORE_DEFAULTS            0x04
#define PERFORMANCE_ROTATION_SHIFT              3

static NTSTATUS SendPerformance(PVOID deviceObject, const STREAMING_INPUT *input)
{
    UCHAR *performance = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, PERFORMANCE_BYTES, CDROM_POOL_TAG);
    EXN_SCSI_COMMAND command;
    NTSTATUS status;
    if (performance == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(performance, 0, PERFORMANCE_BYTES);
    performance[0] = (UCHAR)((input->RandomAccess ? PERFORMANCE_RANDOM_ACCESS : 0) | (input->SetExact ? PERFORMANCE_EXACT : 0) |
                             (input->RestoreDefaults ? PERFORMANCE_RESTORE_DEFAULTS : 0) |
                             (input->RotationControl & 3) << PERFORMANCE_ROTATION_SHIFT);
    PutBigEndian32(performance + 4, input->StartSector);
    PutBigEndian32(performance + 8, input->EndSector);
    PutBigEndian32(performance + 12, input->ReadSize);
    PutBigEndian32(performance + 16, input->ReadTime);
    PutBigEndian32(performance + 20, input->WriteSize);
    PutBigEndian32(performance + 24, input->WriteTime);
    memset(&command, 0, sizeof(command));
    command.Command[0] = COMMAND_SET_STREAMING;
    command.Command[10] = PERFORMANCE_BYTES;
    command.CommandLength = 12;
    command.Buffer = performance;
    command.Length = PERFORMANCE_BYTES;
    command.IsWrite = TRUE;
    status = ExnSendScsiCommand(deviceObject, &command);
    ExFreePool(performance);
    return status;
}

static void SetDefaultSpeed(PVOID deviceObject)
{
    STREAMING_INPUT defaults;
    memset(&defaults, 0, sizeof(defaults));
    defaults.RestoreDefaults = TRUE;
    SendPerformance(deviceObject, &defaults);
}

static NTSTATUS SetSpeed(EXN_CONTROL_REQUEST *request)
{
    const SPEED_INPUT *speed = (const SPEED_INPUT *)request->Buffer;
    const STREAMING_INPUT *streaming = (const STREAMING_INPUT *)request->Buffer;
    EXN_SCSI_COMMAND command;
    CDROM_DRIVE *drive;
    NTSTATUS status;

    if (request->InputLength < sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
    if (speed->RequestType > SET_STREAMING) return STATUS_INVALID_PARAMETER;
    if (speed->RequestType == SET_SPEED) {
        if (request->InputLength < sizeof(*speed)) return STATUS_INFO_LENGTH_MISMATCH;
        memset(&command, 0, sizeof(command));
        command.Command[0] = COMMAND_SET_CD_SPEED;
        command.Command[1] = (UCHAR)(speed->RotationControl & 3);
        PutBigEndian16(command.Command + 2, speed->ReadSpeed);
        PutBigEndian16(command.Command + 4, speed->WriteSpeed);
        command.CommandLength = 12;
        return ExnSendScsiCommand(request->DeviceObject, &command);
    }

    drive = ExnHoldDrive(request->DeviceObject);
    if (drive == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    if (!drive->IsMmcDevice) {
        status = STATUS_INVALID_DEVICE_REQUEST;
    } else if (request->InputLength < sizeof(*streaming)) {
        status = STATUS_INFO_LENGTH_MISMATCH;
    } else {
        status = SendPerformance(request->DeviceObject, streaming);
        drive->RestoresSpeed = (BOOLEAN)(NT_SUCCESS(status) && !streaming->Persistent);
        drive->MediaChangeCount = *(const ULONG *)(ExnClassExtensionOf(request->DeviceObject) + WHOLE_DISK_MEDIA_CHANGE_COUNT);
    }
    ExnReleaseDrive(drive);
    return status;
}

/*----------------------------------------------------------------------------
 * The INQUIRY data.
 *--------------------------------------------------------------------------*/
#define INQUIRY_BYTES_AT_LEAST                  0x24u           /* what every device has               */
#define INQUIRY_ADDITIONAL_LENGTH               4               /* how much follows this byte          */
#define INQUIRY_ADDITIONAL_AT_LEAST             0x1F
#define ADDITIONAL_LENGTH_STARTS_AT             5u

static NTSTATUS AskInquiryData(PVOID deviceObject, UCHAR *buffer, ULONG length, ULONG *transferred)
{
    EXN_SCSI_COMMAND command;
    NTSTATUS status;
    memset(&command, 0, sizeof(command));
    memset(buffer, 0, length);
    command.Command[0] = COMMAND_INQUIRY;
    PutBigEndian16(command.Command + 3, length);
    command.CommandLength = 6;
    command.Buffer = buffer;
    command.Length = length;
    status = ExnSendScsiCommand(deviceObject, &command);
    *transferred = command.Transferred;
    return status == STATUS_DATA_OVERRUN && command.Transferred >= INQUIRY_BYTES_AT_LEAST ? STATUS_SUCCESS : status;
}

/* First the part every device has; it says how long the whole is. */
static NTSTATUS TakeInquiryData(CDROM_DRIVE *drive)
{
    ULONG length = INQUIRY_BYTES_AT_LEAST, transferred;
    UCHAR *data = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, ADDITIONAL_LENGTH_STARTS_AT + 0xFF, CDROM_POOL_TAG);
    NTSTATUS status;
    if (data == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = AskInquiryData(drive->DeviceObject, data, length, &transferred);
    if (NT_SUCCESS(status)) {
        length = ADDITIONAL_LENGTH_STARTS_AT + (data[INQUIRY_ADDITIONAL_LENGTH] != 0 ? data[INQUIRY_ADDITIONAL_LENGTH] : INQUIRY_ADDITIONAL_AT_LEAST);
        if (length > INQUIRY_BYTES_AT_LEAST) status = AskInquiryData(drive->DeviceObject, data, length, &transferred);
    }
    if (NT_SUCCESS(status) && data[INQUIRY_ADDITIONAL_LENGTH] == 0) data[INQUIRY_ADDITIONAL_LENGTH] = INQUIRY_ADDITIONAL_AT_LEAST;
    if (NT_SUCCESS(status) && (length < INQUIRY_BYTES_AT_LEAST || transferred < INQUIRY_BYTES_AT_LEAST)) status = STATUS_IO_DEVICE_ERROR;
    if (!NT_SUCCESS(status)) {
        ExFreePool(data);
        return status;
    }
    drive->InquiryData = data;
    drive->InquiryLength = transferred;
    return status;
}

static NTSTATUS GetInquiryData(EXN_CONTROL_REQUEST *request)
{
    CDROM_DRIVE *drive = ExnHoldDrive(request->DeviceObject);
    NTSTATUS status = STATUS_SUCCESS;
    if (drive == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    if (drive->InquiryData == NULL) status = TakeInquiryData(drive);
    if (NT_SUCCESS(status)) {
        request->Returned = request->OutputLength < drive->InquiryLength ? request->OutputLength : drive->InquiryLength;
        memcpy(request->Buffer, drive->InquiryData, request->Returned);
        if (request->OutputLength < drive->InquiryLength) status = STATUS_BUFFER_TOO_SMALL;
    }
    ExnReleaseDrive(drive);
    return status;
}

/*----------------------------------------------------------------------------
 * The disk drivers' codes.
 *--------------------------------------------------------------------------*/
static NTSTATUS GetGeometry(EXN_CONTROL_REQUEST *request)
{
    if (request->OutputLength < sizeof(EXN_DISK_GEOMETRY)) return TooSmall(request, sizeof(EXN_DISK_GEOMETRY));
    return ExnAskDevice(request, IOCTL_CDROM_GET_DRIVE_GEOMETRY, NULL, 0, request->Buffer, sizeof(EXN_DISK_GEOMETRY), &request->Returned);
}

static NTSTATUS GetGeometryEx(EXN_CONTROL_REQUEST *request)
{
    if (request->OutputLength < sizeof(EXN_DISK_GEOMETRY_EX)) return TooSmall(request, sizeof(EXN_DISK_GEOMETRY_EX));
    return ExnAskDevice(request, IOCTL_CDROM_GET_DRIVE_GEOMETRY_EX, NULL, 0, request->Buffer, sizeof(EXN_DISK_GEOMETRY_EX), &request->Returned);
}

static NTSTATUS GetLength(EXN_CONTROL_REQUEST *request)
{
    EXN_DISK_GEOMETRY_EX disc;
    NTSTATUS status;
    if (request->OutputLength < sizeof(LONGLONG)) return TooSmall(request, sizeof(LONGLONG));
    status = ExnAskDevice(request, IOCTL_CDROM_GET_DRIVE_GEOMETRY_EX, NULL, 0, &disc, sizeof(disc), NULL);
    if (!NT_SUCCESS(status)) return status;
    *(LONGLONG *)request->Buffer = disc.DiskSize;
    request->Returned = sizeof(LONGLONG);
    return STATUS_SUCCESS;
}

/* The one partition the disc has: everything on it, as long as the driver last
   found it, with the type of a FAT32 partition. */
#define PARTITION_TYPE_OF_A_DISC                0x0B
static void DescribeDisc(PVOID deviceObject, EXN_PARTITION_INFORMATION *partition)
{
    memset(partition, 0, sizeof(*partition));
    partition->PartitionLength = *(const LONGLONG *)(ExnClassExtensionOf(deviceObject) + CLASS_LENGTH);
    partition->PartitionType = PARTITION_TYPE_OF_A_DISC;
    partition->RecognizedPartition = TRUE;
}

static NTSTATUS GetPartitionInfo(EXN_CONTROL_REQUEST *request)
{
    if (request->OutputLength < sizeof(EXN_PARTITION_INFORMATION)) return TooSmall(request, sizeof(EXN_PARTITION_INFORMATION));
    DescribeDisc(request->DeviceObject, (EXN_PARTITION_INFORMATION *)request->Buffer);
    request->Returned = sizeof(EXN_PARTITION_INFORMATION);
    return STATUS_SUCCESS;
}

static NTSTATUS GetPartitionInfoEx(EXN_CONTROL_REQUEST *request)
{
    EXN_PARTITION_INFORMATION disc;
    if (request->OutputLength < sizeof(EXN_PARTITION_INFORMATION_EX)) return TooSmall(request, sizeof(EXN_PARTITION_INFORMATION_EX));
    DescribeDisc(request->DeviceObject, &disc);
    ExnExtendPartition(&disc, (EXN_PARTITION_INFORMATION_EX *)request->Buffer);
    request->Returned = sizeof(EXN_PARTITION_INFORMATION_EX);
    return STATUS_SUCCESS;
}

static NTSTATUS GetDriveLayout(EXN_CONTROL_REQUEST *request)
{
    EXN_DRIVE_LAYOUT *layout = (EXN_DRIVE_LAYOUT *)request->Buffer;
    ULONG bytes = EXN_DRIVE_LAYOUT_HEADER_BYTES + sizeof(EXN_PARTITION_INFORMATION);
    if (request->OutputLength < bytes) return TooSmall(request, bytes);
    layout->PartitionCount = 1;
    layout->Signature = 1;
    DescribeDisc(request->DeviceObject, &layout->PartitionEntry[0]);
    request->Returned = bytes;
    return STATUS_SUCCESS;
}

static NTSTATUS GetDriveLayoutEx(EXN_CONTROL_REQUEST *request)
{
    EXN_DRIVE_LAYOUT_EX *layout = (EXN_DRIVE_LAYOUT_EX *)request->Buffer;
    ULONG bytes = EXN_DRIVE_LAYOUT_EX_HEADER_BYTES + sizeof(EXN_PARTITION_INFORMATION_EX);
    EXN_PARTITION_INFORMATION disc;
    if (request->OutputLength < bytes) return TooSmall(request, bytes);
    memset(layout, 0, EXN_DRIVE_LAYOUT_EX_HEADER_BYTES);
    layout->PartitionStyle = PARTITION_STYLE_MBR;
    layout->PartitionCount = 1;
    layout->u.Mbr.Signature = 1;
    DescribeDisc(request->DeviceObject, &disc);
    ExnExtendPartition(&disc, &layout->PartitionEntry[0]);
    request->Returned = bytes;
    return STATUS_SUCCESS;
}

/* Windows 2000's driver writes no disc. */
static NTSTATUS IsWritable(EXN_CONTROL_REQUEST *request)
{
    (void)request;
    return STATUS_MEDIA_WRITE_PROTECTED;
}

static NTSTATUS Verify(EXN_CONTROL_REQUEST *request)
{
    static const ULONG kVerifyInformationBytes = 0x10;          /* VERIFY_INFORMATION                  */
    return request->InputLength < kVerifyInformationBytes ? STATUS_INFO_LENGTH_MISMATCH : STATUS_MEDIA_WRITE_PROTECTED;
}

/*----------------------------------------------------------------------------
 * Exclusive access.
 *--------------------------------------------------------------------------*/
enum { QUERY_STATE, LOCK_DEVICE, UNLOCK_DEVICE };               /* the request type                    */
typedef struct _EXCLUSIVE_ACCESS {                              /* CDROM_EXCLUSIVE_ACCESS              */
    ULONG RequestType;
    ULONG Flags;
} EXCLUSIVE_ACCESS;
#define LOCK_IGNORE_VOLUME                      0x01UL          /* also while a file system is mounted */
typedef struct _EXCLUSIVE_LOCK {                                /* CDROM_EXCLUSIVE_LOCK                */
    EXCLUSIVE_ACCESS Access;
    char             OwnerName[OWNER_NAME_BYTES];
} EXCLUSIVE_LOCK;
typedef struct _EXCLUSIVE_LOCK_STATE {                          /* CDROM_EXCLUSIVE_LOCK_STATE          */
    BOOLEAN IsLocked;
    char    OwnerName[OWNER_NAME_BYTES];
} EXCLUSIVE_LOCK_STATE;

#define FILE_OBJECT_VPB                         0x08            /* the volume the file is on, or NULL: the
                                                                   device was opened by its interface  */

static const EXN_GUID kExclusiveLock =                          /* GUID_IO_CDROM_EXCLUSIVE_LOCK        */
    { 0xBC56C139, 0x7A10, 0x47EE, { 0xA2, 0x94, 0x4C, 0x6A, 0x38, 0xF0, 0x14, 0x9A } };
static const EXN_GUID kExclusiveUnlock =                        /* GUID_IO_CDROM_EXCLUSIVE_UNLOCK      */
    { 0xA3B6D27D, 0x5E35, 0x4885, { 0x81, 0xE5, 0xEE, 0x18, 0xC0, 0x0E, 0xD7, 0x79 } };

static BOOLEAN IsVolumeMounted(PVOID deviceObject)
{
    const UCHAR *vpb = *(const UCHAR *const *)((const UCHAR *)deviceObject + DEVICE_OBJECT_VPB);
    return vpb != NULL && (*(const USHORT *)(vpb + VPB_FLAGS) & VPB_MOUNTED) != 0;
}

/* Letters, digits, blanks and " .,:;_-", at least one of them, ended by a NUL. */
static BOOLEAN IsOwnerName(const char *name)
{
    ULONG length;
    for (length = 0; length < OWNER_NAME_BYTES && name[length] != 0; length++) {
        static const char kOthers[] = " .,:;_-";
        char character = name[length], letter = (char)(character | 0x20);
        ULONG index;
        if ((character >= '0' && character <= '9') || (letter >= 'a' && letter <= 'z')) continue;
        for (index = 0; kOthers[index] != 0 && kOthers[index] != character; index++) ;
        if (kOthers[index] == 0) return FALSE;
    }
    return length != 0 && length < OWNER_NAME_BYTES;
}

/* The drive belongs to nobody again. */
static void EndOwnership(CDROM_DRIVE *drive)
{
    PVOID deviceObject = drive->DeviceObject;
    ExnWatchForNewMedia(deviceObject, TRUE);
    /* Whatever the owner did to the disc: the file system looks at it again. */
    InterlockedIncrement((LONG volatile *)(ExnClassExtensionOf(deviceObject) + WHOLE_DISK_MEDIA_CHANGE_COUNT));
    if (IsVolumeMounted(deviceObject)) __sync_fetch_and_or((LONG volatile *)((UCHAR *)deviceObject + DEVICE_OBJECT_FLAGS), DO_VERIFY_VOLUME);
    ExnReportDeviceEvent(deviceObject, &kExclusiveUnlock);
    memset(drive->OwnerName, 0, sizeof(drive->OwnerName));
    InterlockedExchange((LONG volatile *)&drive->Owner, 0);
    InterlockedDecrement(&g_ownedDrives);
}

static NTSTATUS LockDrive(CDROM_DRIVE *drive, const EXN_CONTROL_REQUEST *request)
{
    const EXCLUSIVE_LOCK *lock = (const EXCLUSIVE_LOCK *)request->Buffer;
    const UCHAR *file = (const UCHAR *)request->FileObject;
    if (request->InputLength < sizeof(*lock)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!IsOwnerName(lock->OwnerName)) return STATUS_INVALID_PARAMETER;
    /* The end of a file that was opened through a file system is not told to
       the drive's driver, and with it the drive would never be free again. */
    if (file == NULL || *(PVOID const *)(file + FILE_OBJECT_VPB) != NULL) return STATUS_INVALID_HANDLE;
    if ((lock->Access.Flags & LOCK_IGNORE_VOLUME) == 0 && IsVolumeMounted(drive->DeviceObject)) return STATUS_INVALID_DEVICE_STATE;
    if (drive->Owner != NULL) return STATUS_ACCESS_DENIED;

    memset(drive->OwnerName, 0, sizeof(drive->OwnerName));
    memcpy(drive->OwnerName, lock->OwnerName, sizeof(drive->OwnerName) - 1);
    ExnWatchForNewMedia(drive->DeviceObject, FALSE);
    InterlockedExchange((LONG volatile *)&drive->Owner, (LONG)request->FileObject);
    InterlockedIncrement(&g_ownedDrives);
    ExnReportDeviceEvent(drive->DeviceObject, &kExclusiveLock);
    return STATUS_SUCCESS;
}

static NTSTATUS UnlockDrive(CDROM_DRIVE *drive, const EXN_CONTROL_REQUEST *request)
{
    if (drive->Owner == NULL) return STATUS_INVALID_DEVICE_REQUEST;
    if (drive->Owner != request->FileObject) return STATUS_INVALID_HANDLE;
    EndOwnership(drive);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryOwner(const CDROM_DRIVE *drive, EXN_CONTROL_REQUEST *request)
{
    EXCLUSIVE_LOCK_STATE *state = (EXCLUSIVE_LOCK_STATE *)request->Buffer;
    if (request->OutputLength < sizeof(*state)) return TooSmall(request, sizeof(*state));
    memset(state, 0, sizeof(*state));
    if (drive->Owner != NULL) {
        state->IsLocked = TRUE;
        memcpy(state->OwnerName, drive->OwnerName, sizeof(state->OwnerName));
    }
    request->Returned = sizeof(*state);
    return STATUS_SUCCESS;
}

static NTSTATUS ExclusiveAccess(EXN_CONTROL_REQUEST *request)
{
    const EXCLUSIVE_ACCESS *access = (const EXCLUSIVE_ACCESS *)request->Buffer;
    CDROM_DRIVE *drive;
    NTSTATUS status;
    if (request->InputLength < sizeof(*access)) return STATUS_INFO_LENGTH_MISMATCH;
    drive = ExnHoldDrive(request->DeviceObject);
    if (drive == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    switch (access->RequestType) {
    case QUERY_STATE:   status = QueryOwner(drive, request); break;
    case LOCK_DEVICE:   status = LockDrive(drive, request); break;
    case UNLOCK_DEVICE: status = UnlockDrive(drive, request); break;
    default:            status = STATUS_INVALID_PARAMETER; break;
    }
    ExnReleaseDrive(drive);
    return status;
}

/* The codes that do not reach the drive are for everybody, always. */
static BOOLEAN IsForOwnerAlone(ULONG ioControlCode, const ULONG *input, ULONG inputLength)
{
    enum { DeviceCdRom = 0x02, DeviceController = 0x04, DeviceDisk = 0x07, DeviceMassStorage = 0x2D, DeviceDvd = 0x33 };
    enum { StandardQuery, ExistsQuery };                        /* STORAGE_PROPERTY_QUERY.QueryType    */
    enum { DeviceProperty, AdapterProperty };                   /*   PropertyId: both kept in memory   */
    switch (ioControlCode) {
    case IOCTL_SCSI_GET_ADDRESS: case IOCTL_STORAGE_GET_HOTPLUG_INFO: case IOCTL_STORAGE_GET_DEVICE_NUMBER:
    case IOCTL_STORAGE_GET_MEDIA_TYPES_EX: case IOCTL_CDROM_EXCLUSIVE_ACCESS: case IOCTL_CDROM_GET_INQUIRY_DATA:
        return FALSE;
    case IOCTL_STORAGE_QUERY_PROPERTY:
        if (input != NULL && inputLength >= 2 * sizeof(ULONG) &&
            (input[1] == ExistsQuery || (input[1] == StandardQuery && input[0] <= AdapterProperty)))
            return FALSE;
        break;
    }
    switch (ioControlCode >> 16) {
    case DeviceCdRom: case DeviceController: case DeviceDisk: case DeviceMassStorage: case DeviceDvd: return TRUE;
    default: return FALSE;
    }
}

/* Every read, write, control code and closed file of cdrom.sys, before the
   driver sees it; up to DISPATCH_LEVEL. */
NTSTATUS ExnGateCdRomRequest(PVOID deviceObject, PVOID irp, const UCHAR *stack)
{
    CDROM_DRIVE *drive;
    PVOID file = *(PVOID const *)(stack + STACK_FILE_OBJECT), owner;
    if (g_ownedDrives == 0 || (drive = FindDrive(deviceObject)) == NULL) return STATUS_SUCCESS;
    owner = drive->Owner;
    if (owner == NULL) return STATUS_SUCCESS;
    switch (stack[STACK_MAJOR_FUNCTION]) {
    case IRP_MJ_CLOSE:
        if (owner == file) {
            KeWaitForSingleObject(&drive->Lock, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
            if (drive->Owner == file) EndOwnership(drive);
            KeReleaseMutex(&drive->Lock, FALSE);
        }
        return STATUS_SUCCESS;
    case IRP_MJ_DEVICE_CONTROL:
        return owner == file || !IsForOwnerAlone(*(const ULONG *)(stack + STACK_IO_CONTROL_CODE),
                                                 *(const ULONG *const *)((const UCHAR *)irp + IRP_SYSTEM_BUFFER),
                                                 *(const ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH))
                   ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    default:                                                    /* a read or a write                   */
        return owner == file ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    }
}

/*----------------------------------------------------------------------------
 * The list.
 *--------------------------------------------------------------------------*/
const EXN_CONTROL_CODE g_exnCdRomControlCodes[] = {
    { IOCTL_DISK_GET_DRIVE_GEOMETRY,            GetGeometry },
    { IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,         GetGeometryEx },
    { IOCTL_DISK_GET_LENGTH_INFO,               GetLength },
    { IOCTL_DISK_GET_PARTITION_INFO,            GetPartitionInfo },
    { IOCTL_DISK_GET_PARTITION_INFO_EX,         GetPartitionInfoEx },
    { IOCTL_DISK_GET_DRIVE_LAYOUT,              GetDriveLayout },
    { IOCTL_DISK_GET_DRIVE_LAYOUT_EX,           GetDriveLayoutEx },
    { IOCTL_DISK_IS_WRITABLE,                   IsWritable },
    { IOCTL_DISK_VERIFY,                        Verify },
    { IOCTL_CDROM_GET_CONFIGURATION,            GetConfiguration },
    { IOCTL_CDROM_SET_SPEED,                    SetSpeed },
    { IOCTL_CDROM_GET_INQUIRY_DATA,             GetInquiryData },
    { IOCTL_CDROM_EXCLUSIVE_ACCESS,             ExclusiveAccess },
    { IOCTL_STORAGE_GET_HOTPLUG_INFO,           ExnGetHotplugInformation },
    { IOCTL_STORAGE_SET_HOTPLUG_INFO,           ExnSetHotplugInformation },
    { IOCTL_AACS_READ_MEDIA_KEY_BLOCK_SIZE,     ExnReadMediaKeyBlockSize },
    { IOCTL_AACS_READ_MEDIA_KEY_BLOCK,          ExnReadMediaKeyBlock },
    { IOCTL_AACS_START_SESSION,                 ExnStartAacsSession },
    { IOCTL_AACS_END_SESSION,                   ExnEndAacsSession },
    { IOCTL_AACS_SEND_CERTIFICATE,              ExnSendAacsKey },
    { IOCTL_AACS_GET_CERTIFICATE,               ExnGetAacsKey },
    { IOCTL_AACS_GET_CHALLENGE_KEY,             ExnGetAacsKey },
    { IOCTL_AACS_SEND_CHALLENGE_KEY,            ExnSendAacsKey },
    { IOCTL_AACS_READ_VOLUME_ID,                ExnReadAacsIdentifier },
    { IOCTL_AACS_READ_SERIAL_NUMBER,            ExnReadAacsIdentifier },
    { IOCTL_AACS_READ_MEDIA_ID,                 ExnReadAacsIdentifier },
    { IOCTL_AACS_READ_BINDING_NONCE,            ExnGetBindingNonce },
    { IOCTL_AACS_GENERATE_BINDING_NONCE,        ExnGetBindingNonce },
    { 0, NULL }
};
