/*============================================================================
 * exntos_biosdisks.c -- what the BIOS said about a disk, for Windows XP's
 *                       IOCTL_DISK_GET_DRIVE_GEOMETRY_EX (exntos_diskcodes.c).
 *
 * WHERE IT IS
 * -----------
 * The detection program and the OS loader leave it in the registry, under
 * HKLM\HARDWARE\DESCRIPTION\System, on both systems:
 *   "Configuration Data" of that key     the parameters of interrupt 13h for
 *                                        each drive, in the BIOS's order
 *   ...Adapter\<n>\DiskController\<m>\DiskPeripheral\<drive>, "Identifier"
 *                                        the drive's checksum and signature:
 *                                        "5a2b1c3d-9e8f7a6b-A"
 * Windows XP's disk driver (5.1.2600.5512: DiskSaveDetectInfo and
 * DiskGetDetectInfo, read with its symbols) and Windows 2000's read both while
 * Windows starts and find a disk by its signature or, when it has none, by the
 * checksum of its first sector. Here it is read when somebody asks.
 *
 * PASSIVE_LEVEL.
 *============================================================================*/
#include "exntos.h"
#include "exntos_disk.h"

__declspec(dllimport) NTSTATUS __stdcall RtlUnicodeStringToInteger(const UNICODE_STRING *string, ULONG base, ULONG *value);

#define HARDWARE_KEY                    L"\\Registry\\Machine\\Hardware\\Description\\System"
#define BIOS_POOL_TAG                   0x73694245UL    /* "EBis" */
#define KEY_READ_ACCESS                 0x00020019UL
#define VALUE_INFORMATION_BYTES         0x800u
#define VALUE_DATA_OFFSET               0x0C            /* KEY_VALUE_PARTIAL_INFORMATION */
#define PATH_CHARACTERS                 160u
#define LARGEST_DRIVE_NUMBER            31u             /* a bit each in one ULONG       */

/* "Configuration Data": a CM_FULL_RESOURCE_DESCRIPTOR with device specific
   data, which are the CM_INT13_DRIVE_PARAMETERs. */
#define RESOURCE_COUNT                  0x0C
#define RESOURCE_TYPE                   0x10
#define RESOURCE_TYPE_DEVICE_SPECIFIC   5
#define RESOURCE_DATA_SIZE              0x14
#define RESOURCE_DATA                   0x20
#pragma pack(push, 1)
typedef struct _INT13_DRIVE_PARAMETER {
    USHORT DriveSelect;
    ULONG  MaxCylinders;
    USHORT SectorsPerTrack, MaxHeads, NumberDrives;
} INT13_DRIVE_PARAMETER;
#pragma pack(pop)
typedef char AssertInt13ParameterSize[sizeof(INT13_DRIVE_PARAMETER) == 12 ? 1 : -1];

/* "Identifier": eight hexadecimal digits, a hyphen, eight more. */
#define IDENTIFIER_SIGNATURE_BYTES      0x12u           /* where the signature begins    */

/* A value's data in `information`; NULL when it is not there. */
static const UCHAR *ReadValue(HANDLE key, const WCHAR *valueName, UCHAR *information, ULONG *bytes)
{
    UNICODE_STRING name;
    ULONG returned;
    RtlInitUnicodeString(&name, valueName);
    if (!NT_SUCCESS(ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information, VALUE_INFORMATION_BYTES, &returned)))
        return NULL;
    *bytes = *(const ULONG *)(information + VALUE_DATA_OFFSET - sizeof(ULONG));
    return information + VALUE_DATA_OFFSET;
}

/* One of the identifier's two numbers, `offset` bytes into it. */
static ULONG IdentifierNumber(const UCHAR *identifier, ULONG bytes, ULONG offset)
{
    UNICODE_STRING text;
    ULONG value = 0;
    text.Buffer = (WCHAR *)(identifier + offset);
    text.Length = text.MaximumLength = (USHORT)(bytes - offset);
    return NT_SUCCESS(RtlUnicodeStringToInteger(&text, 16, &value)) ? value : 0;
}

/* Whether the key at `path` names a drive with this signature or checksum. */
static BOOLEAN IsTheDrive(HANDLE driveKey, ULONG signature, ULONG checkSum, UCHAR *information, BOOLEAN *hasIdentifier)
{
    ULONG bytes;
    const UCHAR *identifier = ReadValue(driveKey, L"Identifier", information, &bytes);
    *hasIdentifier = (BOOLEAN)(identifier != NULL && bytes >= IDENTIFIER_SIGNATURE_BYTES);
    if (!*hasIdentifier) return FALSE;
    return signature != 0 ? IdentifierNumber(identifier, bytes, IDENTIFIER_SIGNATURE_BYTES) == signature
                          : checkSum != 0 && IdentifierNumber(identifier, bytes, 0) == checkSum;
}

/* The BIOS's number of the drive. An adapter's keys, its controllers' and
   their drives' are numbered from 0 without a gap. */
static BOOLEAN FindDriveNumber(ULONG signature, ULONG checkSum, UCHAR *information, ULONG *driveNumber)
{
    static const WCHAR *const kAdapterKinds[] = { L"\\EisaAdapter\\", L"\\MultifunctionAdapter\\" };
    WCHAR path[PATH_CHARACTERS];
    ULONG kind, adapter, controller, drive, identifiedDrives = 0;

    for (kind = 0; kind < sizeof(kAdapterKinds) / sizeof(kAdapterKinds[0]); kind++) {
        for (adapter = 0;; adapter++) {
            HANDLE key;
            ULONG used = 0;
            ExnAppendText(path, PATH_CHARACTERS, &used, HARDWARE_KEY, ExnWideLength(HARDWARE_KEY));
            ExnAppendText(path, PATH_CHARACTERS, &used, kAdapterKinds[kind], ExnWideLength(kAdapterKinds[kind]));
            ExnAppendDecimal(path, PATH_CHARACTERS, &used, adapter);
            if (!NT_SUCCESS(ExnOpenKey(&key, path, KEY_READ_ACCESS))) break;
            ZwClose(key);
            for (controller = 0;; controller++) {
                ULONG controllerUsed = used;
                ExnAppendText(path, PATH_CHARACTERS, &controllerUsed, L"\\DiskController\\", 16);
                ExnAppendDecimal(path, PATH_CHARACTERS, &controllerUsed, controller);
                if (!NT_SUCCESS(ExnOpenKey(&key, path, KEY_READ_ACCESS))) break;
                ZwClose(key);
                for (drive = 0; drive <= LARGEST_DRIVE_NUMBER; drive++) {
                    ULONG driveUsed = controllerUsed;
                    BOOLEAN hasIdentifier, isTheDrive;
                    ExnAppendText(path, PATH_CHARACTERS, &driveUsed, L"\\DiskPeripheral\\", 16);
                    ExnAppendDecimal(path, PATH_CHARACTERS, &driveUsed, drive);
                    if (!NT_SUCCESS(ExnOpenKey(&key, path, KEY_READ_ACCESS))) break;
                    isTheDrive = IsTheDrive(key, signature, checkSum, information, &hasIdentifier);
                    ZwClose(key);
                    /* The first key that identifies a drive number counts. */
                    if ((identifiedDrives & (1UL << drive)) != 0) continue;
                    if (hasIdentifier) identifiedDrives |= 1UL << drive;
                    if (isTheDrive) {
                        *driveNumber = drive;
                        return TRUE;
                    }
                }
            }
        }
    }
    return FALSE;
}

void ExnFindBiosDisk(ULONG signature, ULONG checkSum, EXN_DISK_DETECTION *detection)
{
    UCHAR *information = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, VALUE_INFORMATION_BYTES, BIOS_POOL_TAG);
    ULONG driveNumber, bytes;
    HANDLE key;

    if (information == NULL) return;
    if (FindDriveNumber(signature, checkSum, information, &driveNumber) &&
        NT_SUCCESS(ExnOpenKey(&key, HARDWARE_KEY, KEY_READ_ACCESS))) {
        const UCHAR *descriptor = ReadValue(key, L"Configuration Data", information, &bytes);
        ZwClose(key);
        if (descriptor != NULL && bytes >= RESOURCE_DATA && *(const ULONG *)(descriptor + RESOURCE_COUNT) != 0 &&
            descriptor[RESOURCE_TYPE] == RESOURCE_TYPE_DEVICE_SPECIFIC &&
            (driveNumber + 1) * sizeof(INT13_DRIVE_PARAMETER) <= *(const ULONG *)(descriptor + RESOURCE_DATA_SIZE) &&
            (driveNumber + 1) * sizeof(INT13_DRIVE_PARAMETER) <= bytes - RESOURCE_DATA) {
            const INT13_DRIVE_PARAMETER *drive = (const INT13_DRIVE_PARAMETER *)(descriptor + RESOURCE_DATA) + driveNumber;
            detection->DetectionType = DETECTION_BY_INT13;
            detection->DriveSelect = drive->DriveSelect;
            detection->MaxCylinders = drive->MaxCylinders;
            detection->SectorsPerTrack = drive->SectorsPerTrack;
            detection->MaxHeads = drive->MaxHeads;
            detection->NumberDrives = drive->NumberDrives;
        }
    }
    ExFreePool(information);
}
