/*============================================================================
 * exntos_diskwmi.c -- what Windows XP's disk.sys tells about a disk's health
 *                     and Windows 2000's does not: the limits of its SMART
 *                     values, its logs and its self-tests, and the values
 *                     themselves while all is well.
 *
 * WMI has a disk's health in the namespace root\wmi. Windows 2000's disk.sys
 * gives the verdict (MSStorageDriver_FailurePredictStatus) and the 512 bytes of
 * SMART values (MSStorageDriver_FailurePredictData). A program that shows the
 * values needs their limits, too: a value means nothing without the one it must
 * not fall below. Windows XP's disk.sys has them in a class of its own, and
 * three more methods in the class of functions:
 *
 *   MSStorageDriver_FailurePredictThresholds      SMART READ THRESHOLDS
 *   MSStorageDriver_FailurePredictFunction
 *     ReadLogSectors (6), WriteLogSectors (7)     SMART READ LOG, WRITE LOG
 *     ExecuteSelfTest (8)                         SMART EXECUTE OFF-LINE IMMEDIATE
 *                                                 with a subcommand
 *
 * (The class MSStorageDriver_ATAPISmartData is a second description of the block
 * MSStorageDriver_FailurePredictData, with a name for each of its parts. The new
 * classes are in the file modules/exwmiprv/xpdrivers.mof.)
 *
 * Two things that Windows 2000's driver has do not work there:
 *   IOCTL_STORAGE_PREDICT_FAILURE, from which the driver takes its block of SMART
 *     values, too. The driver reads the values only of a disk that predicts its
 *     failure. For any other it returns their whole length all the same: 512
 *     bytes of whatever the kernel's memory held there. Windows XP's reads them
 *     always.
 *   EnableOfflineDiags (method 5), which has the disk collect data in the
 *     background. The driver leaves the register with the kind of test as it was
 *     in memory, and a disk refuses most of what that may be. Windows XP's
 *     asks for test 0.
 *
 * HOW A DISK HAS ITS BLOCKS
 * A class driver gives the class library (classpnp.sys) a list of its blocks'
 * GUIDs and five routines that read and write them (CLASS_WMI_INFO). The library
 * keeps the structure in the extension of the driver object, answers the
 * registration of every disk from it, looks a request's GUID up in the list and
 * calls the routine with its place there. Windows 2000's disk.sys has six blocks,
 * Windows XP's seven.
 *
 * WHAT IS DONE
 * The structure, in memory, gets a list with the seventh block at its end and
 * routines of this file in the place of the driver's: each answers for what is
 * new and hands everything else to the driver's own. The library then does for
 * the new block what it does for the others -- the instance's name, the
 * registration, the device kept while a request is under way. The control code
 * is one of ExNtos.sys's list (exntos_ctlcodes.c): the driver gives its verdict,
 * and this file adds the values.
 *
 * THE COMMANDS
 * The limits come from the driver itself: its control code for SMART data
 * (SMART_RCV_DRIVE_DATA) reads them, too, and refuses a disk without SMART. A log
 * and a self-test need registers that Windows 2000's port driver does not set
 * (atapi.sys knows neither the log commands nor a subcommand). So they go to the
 * drive through Windows XP's pass-through, which ExNtos.sys has for atapi.sys
 * (exntos_atacodes.c); a port driver of another maker without it is asked with
 * the request Windows XP's disk.sys sends (IOCTL_SCSI_MINIPORT, "SCSIDISK").
 *============================================================================*/
#include "exntos.h"
#include "exntos_class.h"
#include "exntos_ide.h"
#include "exntos_atapass.h"
#include "exntos_ctlcodes.h"

__declspec(dllimport) PVOID     __stdcall IoGetDriverObjectExtension(PVOID driverObject, PVOID clientIdentification);
__declspec(dllimport) NTSTATUS  __stdcall IoWMIRegistrationControl(PVOID deviceObject, ULONG action);

#define WMIREG_ACTION_UPDATE_GUIDS      4
#define STATUS_WMI_READ_ONLY            ((NTSTATUS)0xC00002C6L)

/* GUIDREGINFO: a block of the list. */
typedef struct _WMI_BLOCK {
    EXN_GUID Guid;
    ULONG    InstanceCount;
    ULONG    Flags;
} WMI_BLOCK;
#define WMIREG_FLAG_EXPENSIVE           0x0001      /* only collected while somebody asks for it */

/* CLASS_WMI_INFO, and where it stands in the driver object's extension
   (CLASS_DRIVER_EXTENSION.InitData.FdoData) of Windows 2000's classpnp.sys: its
   dispatch routine for WMI (ClassSystemControl) takes it from there. */
typedef struct _CLASS_WMI {
    ULONG            BlockCount;
    const WMI_BLOCK *Blocks;
    NTSTATUS (__stdcall *QueryRegistration)(PVOID device, ULONG *flags, UNICODE_STRING *instanceName);
    NTSTATUS (__stdcall *QueryBlock)(PVOID device, PVOID irp, ULONG block, ULONG available, UCHAR *buffer);
    NTSTATUS (__stdcall *SetBlock)(PVOID device, PVOID irp, ULONG block, ULONG length, UCHAR *buffer);
    NTSTATUS (__stdcall *SetItem)(PVOID device, PVOID irp, ULONG block, ULONG item, ULONG length, UCHAR *buffer);
    NTSTATUS (__stdcall *ExecuteMethod)(PVOID device, PVOID irp, ULONG block, ULONG method, ULONG inputLength, ULONG outputLength,
                                        UCHAR *buffer);
    NTSTATUS (__stdcall *FunctionControl)(PVOID device, PVOID irp, ULONG block, ULONG function, BOOLEAN isOn);
} CLASS_WMI;
#define DRIVER_EXTENSION_DISK_WMI       0x48
#define CLASS_REGISTERED_BLOCKS         0xDC        /* COMMON_DEVICE_EXTENSION: the list a disk was registered with */

/* The driver's blocks by their place in its list. */
enum { BLOCK_GEOMETRY, BLOCK_STATUS, BLOCK_DATA, BLOCK_FUNCTION, BLOCK_EVENT, BLOCK_SCSI_EXCEPTIONS, OWN_BLOCK_COUNT,
       BLOCK_THRESHOLDS = OWN_BLOCK_COUNT, ALL_BLOCK_COUNT };

static const EXN_GUID kOwnBlocks[OWN_BLOCK_COUNT] = {
    { 0x25007F51, 0x57C2, 0x11D1, { 0xA5, 0x28, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } },
    { 0x78EBC102, 0x4CF9, 0x11D2, { 0xBA, 0x4A, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } },
    { 0x78EBC103, 0x4CF9, 0x11D2, { 0xBA, 0x4A, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } },
    { 0x78EBC105, 0x4CF9, 0x11D2, { 0xBA, 0x4A, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } },
    { 0x78EBC104, 0x4CF9, 0x11D2, { 0xBA, 0x4A, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } },
    { 0x1101D829, 0x167B, 0x4EBF, { 0xAC, 0xAE, 0x28, 0xCA, 0xB7, 0xC3, 0x48, 0x02 } },
};
/* WMI_STORAGE_FAILURE_PREDICT_THRESHOLDS_GUID */
static const WMI_BLOCK kThresholdsBlock = {
    { 0xDAE10783, 0xCC31, 0x4D2A, { 0x8A, 0x0F, 0x86, 0x1C, 0x04, 0x07, 0x7A, 0x95 } }, 1, WMIREG_FLAG_EXPENSIVE
};
static WMI_BLOCK g_blocks[ALL_BLOCK_COUNT];
static CLASS_WMI g_own;                             /* the driver's structure as it was          */

/* The methods of BLOCK_FUNCTION that are answered here. */
#define METHOD_ENABLE_OFFLINE_DIAGS     5
#define METHOD_READ_LOG_SECTORS         6
#define METHOD_WRITE_LOG_SECTORS        7
#define METHOD_EXECUTE_SELF_TEST        8
#define SELF_TEST_IS_DONE               0           /* what the last one answers                 */
#define SELF_TEST_NEEDS_CAPTIVE_MODE    1
#define SELF_TEST_FAILED                2
#define COLLECT_DATA_IN_BACKGROUND      0           /* the subcommands: this, a short test, ...  */
#define LAST_SELF_TEST_IN_BACKGROUND    2           /* ... an extended one                       */

/*----------------------------------------------------------------------------
 * SMART commands.
 *--------------------------------------------------------------------------*/
#define COMMAND_SMART                   0xB0
#define SMART_READ_VALUES               0xD0
#define SMART_READ_THRESHOLDS           0xD1
#define SMART_EXECUTE_OFFLINE           0xD4
#define SMART_READ_LOG                  0xD5
#define SMART_WRITE_LOG                 0xD6
#define SMART_CYLINDER_LOW              0x4F
#define SMART_CYLINDER_HIGH             0xC2
#define SMART_SECTOR_BYTES              512u
#define SMART_COMMAND_SECONDS           10u
#define POOL_TAG_SMART                  0x6D537845UL /* 'ExSm' */

#define SMART_RCV_DRIVE_DATA            0x0007C088UL
#define IOCTL_SCSI_MINIPORT             0x0004D008UL

/* SENDCMDINPARAMS and SENDCMDOUTPARAMS (ntdddisk.h), and SRB_IO_CONTROL in front of
   them when the port driver is asked. The data stand behind. */
#pragma pack(push, 1)
typedef struct _SMART_INPUT {
    ULONG BufferLength;
    UCHAR Features, SectorCount, SectorNumber, CylinderLow, CylinderHigh, DriveHead, Command, Reserved;
    UCHAR DriveNumber;
    UCHAR Reserved2[3];
    ULONG Reserved3[4];
} SMART_INPUT;
typedef struct _SMART_OUTPUT {
    ULONG BufferLength;
    UCHAR DriverError, DriveError, Reserved[2];
    ULONG Reserved2[2];
} SMART_OUTPUT;
typedef struct _MINIPORT_CONTROL {
    ULONG HeaderLength;
    UCHAR Signature[8];
    ULONG TimeOut, ControlCode, ReturnCode, Length;
} MINIPORT_CONTROL;
#pragma pack(pop)
#define SMART_INPUT_BYTES_AT_LEAST      (sizeof(SMART_INPUT) + 1)   /* bBuffer[1] of the declaration       */

/* A command for a disk's logs and tests. */
typedef struct _SMART_COMMAND {
    UCHAR  Feature;
    UCHAR  SectorCount;
    UCHAR  SectorNumber;                            /* a log's address, a test's subcommand      */
    ULONG  MiniportCode;                            /* IOCTL_SCSI_MINIPORT_xxx of the command    */
    BOOLEAN IsWrite;
    UCHAR *Data;                                    /* SectorCount sectors; NULL: none           */
} SMART_COMMAND;
#define MINIPORT_EXECUTE_OFFLINE        0x001B0509UL
#define MINIPORT_READ_LOG               0x001B050BUL
#define MINIPORT_WRITE_LOG              0x001B050CUL

/* The 512 bytes of values or limits, by the driver's own control code. */
static NTSTATUS ReadSmartSector(PVOID device, UCHAR feature, UCHAR *sector)
{
    struct { SMART_OUTPUT Output; UCHAR Data[SMART_SECTOR_BYTES]; } *answer;
    UCHAR request[SMART_INPUT_BYTES_AT_LEAST];
    SMART_INPUT *input = (SMART_INPUT *)request;
    ULONG returned;
    NTSTATUS status;

    answer = ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*answer), POOL_TAG_SMART);
    if (answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(request, 0, sizeof(request));
    input->BufferLength = SMART_SECTOR_BYTES;
    input->Features = feature;
    input->SectorCount = 1;
    input->SectorNumber = 1;
    input->CylinderLow = SMART_CYLINDER_LOW;
    input->CylinderHigh = SMART_CYLINDER_HIGH;
    input->Command = COMMAND_SMART;
    status = ExnSendDeviceControl(device, SMART_RCV_DRIVE_DATA, request, sizeof(request), answer, sizeof(*answer), &returned);
    if (NT_SUCCESS(status) && returned < sizeof(*answer)) status = STATUS_IO_DEVICE_ERROR;
    if (NT_SUCCESS(status)) memcpy(sector, answer->Data, SMART_SECTOR_BYTES);
    ExFreePool(answer);
    return status;
}

/* The command through Windows XP's pass-through. */
static NTSTATUS PassCommandThrough(PVOID device, const SMART_COMMAND *command, UCHAR *room, ULONG dataLength)
{
    ATA_PASS_THROUGH *passed = (ATA_PASS_THROUGH *)room;
    DRIVE_REGISTERS *registers = (DRIVE_REGISTERS *)passed->CurrentRegisters;
    ULONG length = sizeof(*passed) + dataLength;
    NTSTATUS status;

    memset(passed, 0, sizeof(*passed));
    passed->Length = sizeof(*passed);
    passed->Flags = ATA_FLAGS_DRDY_REQUIRED;
    if (dataLength != 0) passed->Flags |= command->IsWrite ? ATA_FLAGS_DATA_OUT : ATA_FLAGS_DATA_IN;
    passed->TimeOutValue = SMART_COMMAND_SECONDS;
    passed->DataTransferLength = dataLength;
    passed->DataBuffer = dataLength != 0 ? sizeof(*passed) : 0;
    registers->Features = command->Feature;
    registers->SectorCount = command->SectorCount;
    registers->SectorNumber = command->SectorNumber;
    registers->CylinderLow = SMART_CYLINDER_LOW;
    registers->CylinderHigh = SMART_CYLINDER_HIGH;
    registers->CommandOrStatus = COMMAND_SMART;
    if (command->IsWrite) memcpy(room + sizeof(*passed), command->Data, dataLength);
    status = ExnSendDeviceControl(device, IOCTL_ATA_PASS_THROUGH, room, command->IsWrite ? length : sizeof(*passed), room, length, NULL);
    if (!NT_SUCCESS(status)) return status;
    if ((registers->CommandOrStatus & ATA_STATUS_ERROR) != 0) return STATUS_IO_DEVICE_ERROR;
    if (dataLength != 0 && !command->IsWrite) memcpy(command->Data, room + sizeof(*passed), dataLength);
    return STATUS_SUCCESS;
}

/* The same as Windows XP's disk.sys asks a port driver for it. */
static NTSTATUS AskPortDriver(PVOID device, const SMART_COMMAND *command, UCHAR *room, ULONG dataLength)
{
    MINIPORT_CONTROL *control = (MINIPORT_CONTROL *)room;
    SMART_INPUT *input = (SMART_INPUT *)(control + 1);
    ULONG inputLength = sizeof(*control) + SMART_INPUT_BYTES_AT_LEAST + (command->IsWrite ? dataLength : 0);
    ULONG outputLength = sizeof(*control) + sizeof(SMART_OUTPUT) + 1 + (command->IsWrite ? 0 : dataLength);
    ULONG length = inputLength > outputLength ? inputLength : outputLength;
    SCSI_ADDRESS address;
    NTSTATUS status;

    status = ExnSendDeviceControl(device, IOCTL_SCSI_GET_ADDRESS, NULL, 0, &address, sizeof(address), NULL);
    if (!NT_SUCCESS(status)) return status;
    memset(room, 0, length);
    control->HeaderLength = sizeof(*control);
    memcpy(control->Signature, "SCSIDISK", sizeof(control->Signature));
    control->TimeOut = SMART_COMMAND_SECONDS;
    control->ControlCode = command->MiniportCode;
    control->Length = length - sizeof(*control);
    input->BufferLength = dataLength;
    input->Features = command->Feature;
    input->SectorCount = command->SectorCount;
    input->SectorNumber = command->SectorNumber;
    input->CylinderLow = SMART_CYLINDER_LOW;
    input->CylinderHigh = SMART_CYLINDER_HIGH;
    input->Command = COMMAND_SMART;
    input->DriveNumber = address.TargetId;
    if (command->IsWrite) memcpy(input + 1, command->Data, dataLength);
    status = ExnSendDeviceControl(device, IOCTL_SCSI_MINIPORT, room, length, room, length, NULL);
    if (!NT_SUCCESS(status)) return status;
    if (dataLength != 0 && !command->IsWrite) memcpy(command->Data, (SMART_OUTPUT *)(control + 1) + 1, dataLength);
    return STATUS_SUCCESS;
}

static NTSTATUS SendSmartCommand(PVOID device, const SMART_COMMAND *command)
{
    ULONG dataLength = command->Data != NULL ? command->SectorCount * SMART_SECTOR_BYTES : 0;
    ULONG roomLength = sizeof(MINIPORT_CONTROL) + SMART_INPUT_BYTES_AT_LEAST + sizeof(ATA_PASS_THROUGH) + dataLength;
    UCHAR *room = ExAllocatePoolWithTag(NONPAGED_POOL, roomLength, POOL_TAG_SMART);
    NTSTATUS status;
    if (room == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = PassCommandThrough(device, command, room, dataLength);
    if (status == STATUS_INVALID_DEVICE_REQUEST || status == STATUS_NOT_SUPPORTED) status = AskPortDriver(device, command, room, dataLength);
    ExFreePool(room);
    return status;
}

/* Whether the disk has SMART: the driver reads the values of such a disk only. */
static BOOLEAN HasSmart(PVOID device)
{
    UCHAR *values = ExAllocatePoolWithTag(NONPAGED_POOL, SMART_SECTOR_BYTES, POOL_TAG_SMART);
    BOOLEAN hasSmart;
    if (values == NULL) return FALSE;
    hasSmart = NT_SUCCESS(ReadSmartSector(device, SMART_READ_VALUES, values));
    ExFreePool(values);
    return hasSmart;
}

/*----------------------------------------------------------------------------
 * IOCTL_STORAGE_PREDICT_FAILURE.
 *--------------------------------------------------------------------------*/
typedef struct _STORAGE_PREDICT_FAILURE {
    ULONG PredictFailure;                           /* not 0: the disk expects to fail           */
    UCHAR VendorSpecific[SMART_SECTOR_BYTES];
} STORAGE_PREDICT_FAILURE;

NTSTATUS ExnPredictDiskFailure(EXN_CONTROL_REQUEST *request)
{
    STORAGE_PREDICT_FAILURE *prediction = (STORAGE_PREDICT_FAILURE *)request->Buffer;
    NTSTATUS status;
    if (request->OutputLength < sizeof(*prediction)) return EXN_LEFT_TO_THE_DRIVER;
    status = ExnAskDriverItself(request, IOCTL_STORAGE_PREDICT_FAILURE, NULL, 0, prediction, sizeof(*prediction), &request->Returned);
    if (!NT_SUCCESS(status) || request->Returned < sizeof(*prediction) || prediction->PredictFailure != 0) return status;
    /* A disk without SMART says why it expects to fail; that all is well has no reason. */
    if (!NT_SUCCESS(ReadSmartSector(request->DeviceObject, SMART_READ_VALUES, prediction->VendorSpecific)))
        memset(prediction->VendorSpecific, 0, sizeof(prediction->VendorSpecific));
    return status;
}

/*----------------------------------------------------------------------------
 * The routines the library calls. ClassWmiCompleteRequest ends a request and
 * lets the device go.
 *--------------------------------------------------------------------------*/
static NTSTATUS __stdcall QueryBlock(PVOID device, PVOID irp, ULONG block, ULONG available, UCHAR *buffer)
{
    NTSTATUS status;
    if (block != BLOCK_THRESHOLDS) return g_own.QueryBlock(device, irp, block, available, buffer);
    status = available < SMART_SECTOR_BYTES ? STATUS_BUFFER_TOO_SMALL : ReadSmartSector(device, SMART_READ_THRESHOLDS, buffer);
    return ExnCompleteClassWmiRequest(device, irp, status, SMART_SECTOR_BYTES);
}

/* Enabling a block enables the disk's SMART: the driver does it for its data. */
static NTSTATUS __stdcall FunctionControl(PVOID device, PVOID irp, ULONG block, ULONG function, BOOLEAN isOn)
{
    return g_own.FunctionControl(device, irp, block == BLOCK_THRESHOLDS ? BLOCK_DATA : block, function, isOn);
}

static NTSTATUS __stdcall SetBlock(PVOID device, PVOID irp, ULONG block, ULONG length, UCHAR *buffer)
{
    if (block != BLOCK_THRESHOLDS) return g_own.SetBlock(device, irp, block, length, buffer);
    return ExnCompleteClassWmiRequest(device, irp, STATUS_WMI_READ_ONLY, 0);
}

static NTSTATUS __stdcall SetItem(PVOID device, PVOID irp, ULONG block, ULONG item, ULONG length, UCHAR *buffer)
{
    if (block != BLOCK_THRESHOLDS) return g_own.SetItem(device, irp, block, item, length, buffer);
    return ExnCompleteClassWmiRequest(device, irp, STATUS_WMI_READ_ONLY, 0);
}

/* void EnableOfflineDiags([out] boolean Success); */
static NTSTATUS EnableOfflineDiags(PVOID device, UCHAR *buffer, ULONG outputLength, ULONG *used)
{
    SMART_COMMAND command = { SMART_EXECUTE_OFFLINE };
    NTSTATUS status;
    command.SectorNumber = COLLECT_DATA_IN_BACKGROUND;
    command.MiniportCode = MINIPORT_EXECUTE_OFFLINE;
    *used = sizeof(UCHAR);
    if (outputLength < *used) return STATUS_BUFFER_TOO_SMALL;
    status = SendSmartCommand(device, &command);
    buffer[0] = NT_SUCCESS(status);
    return status;
}

/* void ReadLogSectors([in] uint8 LogAddress, [in] uint8 SectorCount, [out] uint32 Length, [out] uint8 LogSectors[]);
   A log that cannot be read has the length 0. */
static NTSTATUS ReadLogSectors(PVOID device, UCHAR *buffer, ULONG inputLength, ULONG outputLength, ULONG *used)
{
    SMART_COMMAND command = { SMART_READ_LOG };
    ULONG length;
    if (inputLength < 2) return STATUS_INVALID_PARAMETER;
    command.SectorNumber = buffer[0];
    command.SectorCount = buffer[1];
    command.MiniportCode = MINIPORT_READ_LOG;
    length = command.SectorCount * SMART_SECTOR_BYTES;
    *used = sizeof(ULONG) + length;
    if (outputLength < *used) return STATUS_BUFFER_TOO_SMALL;
    command.Data = buffer + sizeof(ULONG);
    *(ULONG *)buffer = length != 0 && NT_SUCCESS(SendSmartCommand(device, &command)) ? length : 0;
    return STATUS_SUCCESS;
}

/* void WriteLogSectors([in] uint8 LogAddress, [in] uint8 SectorCount, [in] uint32 Length, [in] uint8 LogSectors[],
                        [out] boolean Success); */
static NTSTATUS WriteLogSectors(PVOID device, UCHAR *buffer, ULONG inputLength, ULONG outputLength, ULONG *used)
{
    SMART_COMMAND command = { SMART_WRITE_LOG };
    if (inputLength < 2 * sizeof(ULONG)) return STATUS_INVALID_PARAMETER;
    command.SectorNumber = buffer[0];
    command.SectorCount = buffer[1];
    command.MiniportCode = MINIPORT_WRITE_LOG;
    command.IsWrite = TRUE;
    command.Data = buffer + 2 * sizeof(ULONG);
    if (inputLength < 2 * sizeof(ULONG) + command.SectorCount * SMART_SECTOR_BYTES) return STATUS_INVALID_PARAMETER;
    *used = sizeof(UCHAR);
    if (outputLength < *used) return STATUS_BUFFER_TOO_SMALL;
    buffer[0] = command.SectorCount != 0 && NT_SUCCESS(SendSmartCommand(device, &command));
    return STATUS_SUCCESS;
}

/* void ExecuteSelfTest([in] uint8 Subcommand, [out] uint32 ReturnCode);
   The tests that keep the disk for themselves until they are done ("captive") are
   not for a disk in use. */
static NTSTATUS ExecuteSelfTest(PVOID device, UCHAR *buffer, ULONG inputLength, ULONG outputLength, ULONG *used)
{
    SMART_COMMAND command = { SMART_EXECUTE_OFFLINE };
    if (inputLength < 1) return STATUS_INVALID_PARAMETER;
    command.SectorNumber = buffer[0];
    command.MiniportCode = MINIPORT_EXECUTE_OFFLINE;
    *used = sizeof(ULONG);
    if (outputLength < *used) return STATUS_BUFFER_TOO_SMALL;
    if (command.SectorNumber > LAST_SELF_TEST_IN_BACKGROUND) *(ULONG *)buffer = SELF_TEST_NEEDS_CAPTIVE_MODE;
    else *(ULONG *)buffer = NT_SUCCESS(SendSmartCommand(device, &command)) ? SELF_TEST_IS_DONE : SELF_TEST_FAILED;
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall ExecuteMethod(PVOID device, PVOID irp, ULONG block, ULONG method, ULONG inputLength, ULONG outputLength,
                                        UCHAR *buffer)
{
    ULONG used = 0;
    NTSTATUS status;
    if (block == BLOCK_THRESHOLDS) return ExnCompleteClassWmiRequest(device, irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (block != BLOCK_FUNCTION || method < METHOD_ENABLE_OFFLINE_DIAGS || method > METHOD_EXECUTE_SELF_TEST)
        return g_own.ExecuteMethod(device, irp, block, method, inputLength, outputLength, buffer);
    if (!HasSmart(device)) status = STATUS_INVALID_DEVICE_REQUEST;
    else if (method == METHOD_ENABLE_OFFLINE_DIAGS) status = EnableOfflineDiags(device, buffer, outputLength, &used);
    else if (method == METHOD_READ_LOG_SECTORS) status = ReadLogSectors(device, buffer, inputLength, outputLength, &used);
    else if (method == METHOD_WRITE_LOG_SECTORS) status = WriteLogSectors(device, buffer, inputLength, outputLength, &used);
    else status = ExecuteSelfTest(device, buffer, inputLength, outputLength, &used);
    return ExnCompleteClassWmiRequest(device, irp, status, used);
}

/*----------------------------------------------------------------------------
 * The driver's structure.
 *--------------------------------------------------------------------------*/
/* A disk that has been registered with the driver's own list is asked for it
   again. (At a start of Windows none has: the WMI service, which asks, comes
   later.) */
static void RegisterDisksAnew(PVOID driverObject)
{
    ULONG count, index;
    PVOID *devices = ExnReferenceDevicesOf(driverObject, &count);
    for (index = 0; index < count; index++) {
        const UCHAR *extension = ExnClassExtensionOf(devices[index]);
        if ((extension[CLASS_FLAGS] & CLASS_FLAG_IS_WHOLE_DISK) != 0 &&
            *(const WMI_BLOCK *const *)(extension + CLASS_REGISTERED_BLOCKS) == g_own.Blocks)
            IoWMIRegistrationControl(devices[index], WMIREG_ACTION_UPDATE_GUIDS);
        ObfDereferenceObject(devices[index]);
    }
    if (devices != NULL) ExFreePool(devices);
}

void ExnExtendDiskWmi(PVOID driverObject)
{
    UCHAR *extension = NULL;
    PVOID library = ExnFindLoadedExport("classpnp.sys", "ClassInitialize");  /* what the library knows its extension by */
    CLASS_WMI *wmi;
    ULONG block;

    if (library != NULL) extension = IoGetDriverObjectExtension(driverObject, library);
    if (extension == NULL) return;
    wmi = (CLASS_WMI *)(extension + DRIVER_EXTENSION_DISK_WMI);
    /* Exactly the driver this was written for, or nothing is touched. */
    if (wmi->BlockCount != OWN_BLOCK_COUNT || !MmIsAddressValid((PVOID)wmi->Blocks)) return;
    for (block = 0; block < OWN_BLOCK_COUNT; block++)
        if (!ExnIsSameGuid(&wmi->Blocks[block].Guid, &kOwnBlocks[block])) return;

    g_own = *wmi;
    memcpy(g_blocks, wmi->Blocks, OWN_BLOCK_COUNT * sizeof(WMI_BLOCK));
    g_blocks[BLOCK_THRESHOLDS] = kThresholdsBlock;
    /* The routines first: they answer for either list. */
    InterlockedExchange((LONG volatile *)&wmi->QueryBlock, (LONG)QueryBlock);
    InterlockedExchange((LONG volatile *)&wmi->SetBlock, (LONG)SetBlock);
    InterlockedExchange((LONG volatile *)&wmi->SetItem, (LONG)SetItem);
    InterlockedExchange((LONG volatile *)&wmi->ExecuteMethod, (LONG)ExecuteMethod);
    InterlockedExchange((LONG volatile *)&wmi->FunctionControl, (LONG)FunctionControl);
    InterlockedExchange((LONG volatile *)&wmi->Blocks, (LONG)g_blocks);
    InterlockedExchange((LONG volatile *)&wmi->BlockCount, ALL_BLOCK_COUNT);
    RegisterDisksAnew(driverObject);
}
