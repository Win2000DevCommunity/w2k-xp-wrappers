/*============================================================================
 * exntos_aacscodes.c -- Windows XP's control codes for discs protected by AACS
 *                       (HD DVD, Blu-ray): the drive's side of the talk between
 *                       a player and a drive.
 *
 * WHAT WINDOWS XP DOES (cdrom.sys 5.1.2600.5512, read with its public symbols)
 * --------------------------------------------------------------------------
 * The driver carries messages, it neither makes nor checks a key. A player gets
 * an authentication grant from the drive (IOCTL_AACS_START_SESSION), the two
 * exchange certificates and challenge keys, and then the drive gives out what
 * the player needs to find the title keys: the media key block, the volume ID,
 * the serial number, the media ID, a binding nonce. Each code is one command of
 * the MMC standard: REPORT KEY and SEND KEY with the key class of AACS, READ
 * DISC STRUCTURE with one of its formats. The driver takes the header off the
 * answer and checks that the rest is as long as it must be.
 *
 * Every code needs a drive with the feature "AACS" and answers STATUS_INVALID_-
 * DEVICE_REQUEST for any other; then the lengths are checked: the input must be
 * exactly what the code takes, an output that is too small is told the size it
 * needs, a larger one is refused (STATUS_INVALID_BUFFER_SIZE).
 *
 * ONE DIFFERENCE
 * --------------
 * When a drive's answer has the wrong length, Windows XP's driver sets
 * STATUS_IO_DEVICE_ERROR and overwrites it a few instructions later with the
 * success of the command itself: the program gets TRUE and nothing in its
 * buffer. Here the error stays.
 *
 * PASSIVE_LEVEL.
 *============================================================================*/
#include "exntos.h"
#include "exntos_class.h"
#include "exntos_cdrom.h"

#define STATUS_INVALID_BUFFER_SIZE              ((NTSTATUS)0xC0000206L)
#define AACS_POOL_TAG                           0x63414E45UL    /* "ENAc"                             */
#define NONPAGED_POOL_CACHE_ALIGNED             4               /* POOL_TYPE                          */

/* The commands, their key class, and the key formats and structure formats. */
#define COMMAND_SEND_KEY                        0xA3
#define COMMAND_REPORT_KEY                      0xA4
#define COMMAND_READ_DISC_STRUCTURE             0xAD
#define COMMAND_BYTES                           12
#define COMMAND_BLOCK_ADDRESS                   2               /* where each stands in the command:  */
#define COMMAND_PACK_NUMBER                     5
#define COMMAND_LAYER                           6
#define COMMAND_BLOCK_COUNT                     6
#define COMMAND_KEY_CLASS                       7
#define COMMAND_STRUCTURE_FORMAT                7
#define COMMAND_LENGTH                          8
#define COMMAND_GRANT_AND_KEY_FORMAT            10
#define KEY_CLASS_AACS                          0x02
#define KEY_FORMAT_GRANT                        0x00
#define KEY_FORMAT_CERTIFICATE                  0x01
#define KEY_FORMAT_CHALLENGE_KEY                0x02
#define KEY_FORMAT_NEW_BINDING_NONCE            0x20
#define KEY_FORMAT_BINDING_NONCE                0x21
#define KEY_FORMAT_INVALIDATE_GRANT             0x3F
#define STRUCTURE_VOLUME_ID                     0x80
#define STRUCTURE_SERIAL_NUMBER                 0x81
#define STRUCTURE_MEDIA_ID                      0x82
#define STRUCTURE_MEDIA_KEY_BLOCK               0x83

/* An answer and a message begin with four bytes: the length of what follows the
   first two of them, and for the media key block the number of packs. */
#define HEADER_BYTES                            4u
#define HEADER_LENGTH_BYTES                     2u
#define HEADER_PACK_COUNT                       3
#define CERTIFICATE_BYTES                       0x70u
#define CHALLENGE_KEY_BYTES                     0x50u
#define IDENTIFIER_BYTES                        0x20u
#define PACK_BYTES                              0x8000u
#define LARGEST_GRANT                           4u              /* as the driver checks it            */
#define EVERY_SESSION                           0xFFFFFFFFUL

static ULONG BigEndian16(const UCHAR *from) { return (ULONG)from[0] << 8 | from[1]; }
static UCHAR GrantAndFormat(ULONG grant, UCHAR keyFormat) { return (UCHAR)(grant << 6 | keyFormat); }

static void PrepareCommand(EXN_SCSI_COMMAND *command, UCHAR code, ULONG length)
{
    memset(command, 0, sizeof(*command));
    command->Command[0] = code;
    command->Command[COMMAND_LENGTH] = (UCHAR)(length >> 8);
    command->Command[COMMAND_LENGTH + 1] = (UCHAR)length;
    command->CommandLength = COMMAND_BYTES;
    command->Length = length;
}

/* Whether the request's lengths are right for a drive that has AACS. */
static NTSTATUS CheckRequest(EXN_CONTROL_REQUEST *request, ULONG inputLength, ULONG outputLength)
{
    CDROM_DRIVE *drive = ExnHoldDrive(request->DeviceObject);
    BOOLEAN hasAacs;
    if (drive == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    hasAacs = drive->HasAacs;
    ExnReleaseDrive(drive);
    if (!hasAacs) return STATUS_INVALID_DEVICE_REQUEST;
    if (inputLength != 0 && request->InputLength != inputLength) return STATUS_INFO_LENGTH_MISMATCH;
    if (request->OutputLength < outputLength) {
        request->Returned = outputLength;
        return STATUS_BUFFER_TOO_SMALL;
    }
    return outputLength != 0 && request->OutputLength > outputLength ? STATUS_INVALID_BUFFER_SIZE : STATUS_SUCCESS;
}

/* A command that gives `payloadLength` bytes behind the header. */
static NTSTATUS AskPayload(EXN_CONTROL_REQUEST *request, EXN_SCSI_COMMAND *command, ULONG payloadLength)
{
    UCHAR *answer = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, HEADER_BYTES + payloadLength, AACS_POOL_TAG);
    NTSTATUS status;
    if (answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(answer, 0, HEADER_BYTES + payloadLength);
    command->Buffer = answer;
    status = ExnSendScsiCommand(request->DeviceObject, command);
    if (NT_SUCCESS(status) && BigEndian16(answer) != payloadLength + HEADER_BYTES - HEADER_LENGTH_BYTES) status = STATUS_IO_DEVICE_ERROR;
    if (NT_SUCCESS(status)) {
        memcpy(request->Buffer, answer + HEADER_BYTES, payloadLength);
        request->Returned = payloadLength;
    }
    ExFreePool(answer);
    return status;
}

/*----------------------------------------------------------------------------
 * The session.
 *--------------------------------------------------------------------------*/
NTSTATUS ExnStartAacsSession(EXN_CONTROL_REQUEST *request)
{
    enum { AnswerBytes = 8, GrantByte = 7 };
    EXN_SCSI_COMMAND command;
    UCHAR *answer;
    NTSTATUS status = CheckRequest(request, 0, sizeof(ULONG));
    if (!NT_SUCCESS(status)) return status;
    answer = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, AnswerBytes, AACS_POOL_TAG);
    if (answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(answer, 0, AnswerBytes);
    PrepareCommand(&command, COMMAND_REPORT_KEY, AnswerBytes);
    command.Command[COMMAND_KEY_CLASS] = KEY_CLASS_AACS;
    command.Command[COMMAND_GRANT_AND_KEY_FORMAT] = KEY_FORMAT_GRANT;
    command.Buffer = answer;
    status = ExnSendScsiCommand(request->DeviceObject, &command);
    if (NT_SUCCESS(status)) {
        *(ULONG *)request->Buffer = answer[GrantByte] >> 6;
        request->Returned = sizeof(ULONG);
    }
    ExFreePool(answer);
    return status;
}

static NTSTATUS InvalidateGrant(PVOID deviceObject, ULONG grant)
{
    EXN_SCSI_COMMAND command;
    PrepareCommand(&command, COMMAND_SEND_KEY, 0);
    command.Command[COMMAND_KEY_CLASS] = KEY_CLASS_AACS;
    command.Command[COMMAND_GRANT_AND_KEY_FORMAT] = GrantAndFormat(grant, KEY_FORMAT_INVALIDATE_GRANT);
    return ExnSendScsiCommand(deviceObject, &command);
}

NTSTATUS ExnEndAacsSession(EXN_CONTROL_REQUEST *request)
{
    ULONG grant;
    NTSTATUS status = CheckRequest(request, sizeof(ULONG), 0);
    if (!NT_SUCCESS(status)) return status;
    grant = *(const ULONG *)request->Buffer;
    if (grant != EVERY_SESSION) return InvalidateGrant(request->DeviceObject, grant);
    /* Most of them are not in use, and that is no error. */
    for (grant = 0; grant <= LARGEST_GRANT; grant++) InvalidateGrant(request->DeviceObject, grant);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * Certificates and challenge keys.
 *--------------------------------------------------------------------------*/
NTSTATUS ExnSendAacsKey(EXN_CONTROL_REQUEST *request)
{
    BOOLEAN isCertificate = (BOOLEAN)(request->IoControlCode == IOCTL_AACS_SEND_CERTIFICATE);
    ULONG payloadLength = isCertificate ? CERTIFICATE_BYTES : CHALLENGE_KEY_BYTES, grant;
    EXN_SCSI_COMMAND command;
    UCHAR *message;
    NTSTATUS status = CheckRequest(request, sizeof(ULONG) + payloadLength, 0);
    if (!NT_SUCCESS(status)) return status;
    grant = *(const ULONG *)request->Buffer;
    if (grant > LARGEST_GRANT) return STATUS_INVALID_PARAMETER;
    message = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, HEADER_BYTES + payloadLength, AACS_POOL_TAG);
    if (message == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(message, 0, HEADER_BYTES);
    message[1] = (UCHAR)(payloadLength + HEADER_BYTES - HEADER_LENGTH_BYTES);
    memcpy(message + HEADER_BYTES, request->Buffer + sizeof(ULONG), payloadLength);
    PrepareCommand(&command, COMMAND_SEND_KEY, HEADER_BYTES + payloadLength);
    command.Command[COMMAND_KEY_CLASS] = KEY_CLASS_AACS;
    command.Command[COMMAND_GRANT_AND_KEY_FORMAT] = GrantAndFormat(grant, isCertificate ? KEY_FORMAT_CERTIFICATE : KEY_FORMAT_CHALLENGE_KEY);
    command.Buffer = message;
    command.IsWrite = TRUE;
    status = ExnSendScsiCommand(request->DeviceObject, &command);
    ExFreePool(message);
    return status;
}

NTSTATUS ExnGetAacsKey(EXN_CONTROL_REQUEST *request)
{
    BOOLEAN isCertificate = (BOOLEAN)(request->IoControlCode == IOCTL_AACS_GET_CERTIFICATE);
    ULONG payloadLength = isCertificate ? CERTIFICATE_BYTES : CHALLENGE_KEY_BYTES, grant;
    EXN_SCSI_COMMAND command;
    NTSTATUS status = CheckRequest(request, sizeof(ULONG), payloadLength);
    if (!NT_SUCCESS(status)) return status;
    grant = *(const ULONG *)request->Buffer;
    if (grant > LARGEST_GRANT) return STATUS_INVALID_PARAMETER;
    PrepareCommand(&command, COMMAND_REPORT_KEY, HEADER_BYTES + payloadLength);
    command.Command[COMMAND_KEY_CLASS] = KEY_CLASS_AACS;
    command.Command[COMMAND_GRANT_AND_KEY_FORMAT] = GrantAndFormat(grant, isCertificate ? KEY_FORMAT_CERTIFICATE : KEY_FORMAT_CHALLENGE_KEY);
    return AskPayload(request, &command, payloadLength);
}

/*----------------------------------------------------------------------------
 * What the disc has.
 *--------------------------------------------------------------------------*/
NTSTATUS ExnReadAacsIdentifier(EXN_CONTROL_REQUEST *request)
{
    EXN_SCSI_COMMAND command;
    ULONG grant;
    NTSTATUS status = CheckRequest(request, sizeof(ULONG), IDENTIFIER_BYTES);
    if (!NT_SUCCESS(status)) return status;
    grant = *(const ULONG *)request->Buffer;
    if (grant > LARGEST_GRANT) return STATUS_INVALID_PARAMETER;
    PrepareCommand(&command, COMMAND_READ_DISC_STRUCTURE, HEADER_BYTES + IDENTIFIER_BYTES);
    command.Command[COMMAND_STRUCTURE_FORMAT] = request->IoControlCode == IOCTL_AACS_READ_VOLUME_ID       ? STRUCTURE_VOLUME_ID
                                              : request->IoControlCode == IOCTL_AACS_READ_SERIAL_NUMBER   ? STRUCTURE_SERIAL_NUMBER
                                                                                                          : STRUCTURE_MEDIA_ID;
    command.Command[COMMAND_GRANT_AND_KEY_FORMAT] = GrantAndFormat(grant, 0);
    return AskPayload(request, &command, IDENTIFIER_BYTES);
}

typedef struct _BINDING_NONCE_INPUT {                           /* AACS_READ_BINDING_NONCE            */
    ULONG Grant;
    ULONG SectorCount;
    ULONG StartSector, StartSectorHigh;
    ULONG FileObjectLow, FileObjectHigh;                        /* not looked at                      */
} BINDING_NONCE_INPUT;

NTSTATUS ExnGetBindingNonce(EXN_CONTROL_REQUEST *request)
{
    const BINDING_NONCE_INPUT *input = (const BINDING_NONCE_INPUT *)request->Buffer;
    UCHAR *address;
    EXN_SCSI_COMMAND command;
    NTSTATUS status = CheckRequest(request, sizeof(*input), IDENTIFIER_BYTES);
    if (!NT_SUCCESS(status)) return status;
    if (input->Grant > LARGEST_GRANT || input->SectorCount > 0xFF || input->StartSectorHigh != 0) return STATUS_INVALID_PARAMETER;
    PrepareCommand(&command, COMMAND_REPORT_KEY, HEADER_BYTES + IDENTIFIER_BYTES);
    address = command.Command + COMMAND_BLOCK_ADDRESS;
    address[0] = (UCHAR)(input->StartSector >> 24);
    address[1] = (UCHAR)(input->StartSector >> 16);
    address[2] = (UCHAR)(input->StartSector >> 8);
    address[3] = (UCHAR)input->StartSector;
    command.Command[COMMAND_BLOCK_COUNT] = (UCHAR)input->SectorCount;
    command.Command[COMMAND_KEY_CLASS] = KEY_CLASS_AACS;
    command.Command[COMMAND_GRANT_AND_KEY_FORMAT] =
        GrantAndFormat(input->Grant, request->IoControlCode == IOCTL_AACS_READ_BINDING_NONCE ? KEY_FORMAT_BINDING_NONCE : KEY_FORMAT_NEW_BINDING_NONCE);
    return AskPayload(request, &command, IDENTIFIER_BYTES);
}

/* One pack of a layer's media key block, or just its header. */
static NTSTATUS ReadKeyBlockPack(PVOID deviceObject, UCHAR layer, ULONG pack, UCHAR *buffer, ULONG length)
{
    EXN_SCSI_COMMAND command;
    memset(buffer, 0, length);
    PrepareCommand(&command, COMMAND_READ_DISC_STRUCTURE, length);
    command.Command[COMMAND_PACK_NUMBER] = (UCHAR)pack;
    command.Command[COMMAND_LAYER] = layer;
    command.Command[COMMAND_STRUCTURE_FORMAT] = STRUCTURE_MEDIA_KEY_BLOCK;
    command.Buffer = buffer;
    return ExnSendScsiCommand(deviceObject, &command);
}

/* The bytes a pack has behind its header; 0 when the answer makes no sense. */
static ULONG PackLength(const UCHAR *pack)
{
    ULONG told = BigEndian16(pack);
    return pack[HEADER_PACK_COUNT] == 0 || told < HEADER_BYTES - HEADER_LENGTH_BYTES ? 0 : told - (HEADER_BYTES - HEADER_LENGTH_BYTES);
}

/* All packs but the last are full. */
NTSTATUS ExnReadMediaKeyBlockSize(EXN_CONTROL_REQUEST *request)
{
    UCHAR *header, layer;
    ULONG lastPack;
    NTSTATUS status = CheckRequest(request, sizeof(ULONG), sizeof(ULONG));
    if (!NT_SUCCESS(status)) return status;
    if (*(const ULONG *)request->Buffer > 0xFF) return STATUS_INVALID_PARAMETER;
    layer = request->Buffer[0];
    header = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, HEADER_BYTES, AACS_POOL_TAG);
    if (header == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = ReadKeyBlockPack(request->DeviceObject, layer, 0, header, HEADER_BYTES);
    lastPack = header[HEADER_PACK_COUNT] - 1u;
    if (NT_SUCCESS(status) && header[HEADER_PACK_COUNT] > 1) status = ReadKeyBlockPack(request->DeviceObject, layer, lastPack, header, HEADER_BYTES);
    if (NT_SUCCESS(status) && PackLength(header) == 0) status = STATUS_IO_DEVICE_ERROR;
    if (NT_SUCCESS(status)) {
        *(ULONG *)request->Buffer = lastPack * PACK_BYTES + PackLength(header);
        request->Returned = sizeof(ULONG);
    }
    ExFreePool(header);
    return status;
}

NTSTATUS ExnReadMediaKeyBlock(EXN_CONTROL_REQUEST *request)
{
    enum { SmallestOutput = 8 };
    ULONG pack = 0, packCount = 1, copied = 0, length;
    CDROM_DRIVE *drive = ExnHoldDrive(request->DeviceObject);
    BOOLEAN hasAacs;
    UCHAR *buffer, layer;
    NTSTATUS status = STATUS_SUCCESS;

    if (drive == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    hasAacs = drive->HasAacs;
    ExnReleaseDrive(drive);
    if (!hasAacs) return STATUS_INVALID_DEVICE_REQUEST;
    if (request->InputLength != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
    if (request->OutputLength < SmallestOutput) {
        request->Returned = SmallestOutput;
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (*(const ULONG *)request->Buffer > 0xFF) return STATUS_INVALID_PARAMETER;
    layer = request->Buffer[0];
    buffer = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL_CACHE_ALIGNED, HEADER_BYTES + PACK_BYTES, AACS_POOL_TAG);
    if (buffer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    for (pack = 0; pack < packCount && NT_SUCCESS(status); pack++) {
        status = ReadKeyBlockPack(request->DeviceObject, layer, pack, buffer, HEADER_BYTES + PACK_BYTES);
        if (status == STATUS_DATA_OVERRUN) status = STATUS_SUCCESS;     /* the last pack is not full  */
        if (!NT_SUCCESS(status)) break;
        length = PackLength(buffer);
        packCount = buffer[HEADER_PACK_COUNT];
        if (length == 0 || length > PACK_BYTES) {
            status = STATUS_IO_DEVICE_ERROR;
        } else if (request->OutputLength < pack * PACK_BYTES + length) {
            copied = packCount * PACK_BYTES;                            /* room that is enough for certain */
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            memcpy(request->Buffer + pack * PACK_BYTES, buffer + HEADER_BYTES, length);
            copied = pack * PACK_BYTES + length;
        }
    }
    ExFreePool(buffer);
    request->Returned = NT_SUCCESS(status) || status == STATUS_BUFFER_TOO_SMALL ? copied : 0;
    return status;
}
