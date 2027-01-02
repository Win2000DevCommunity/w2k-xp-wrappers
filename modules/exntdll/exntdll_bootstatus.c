/*============================================================================
 * exntdll_bootstatus.c -- Windows XP's boot status file: RtlLockBootStatusData,
 *                         RtlUnlockBootStatusData, RtlGetSetBootStatusData and
 *                         RtlCreateBootStatusDataFile.
 *
 * WHAT WINDOWS XP DOES (ntdll 5.1.2600.5512, read with its symbols)
 * ----------------------------------------------------------------
 * \SystemRoot\bootstat.dat says how the last start and the last shutdown went.
 * Setup makes it; the boot loader, the service controller and the kernel keep
 * it up to date; System Properties ("Startup and Recovery") reads and writes
 * the two values about the recovery menu. The file is 2048 bytes long, and the
 * data is at its start:
 *
 *     0  ULONG    the version: the length of this structure, 12
 *     4  ULONG    the kind of Windows (RtlGetNtProductType's numbers)
 *     8  BOOLEAN  show the recovery menu after a start that failed
 *     9  UCHAR    for how many seconds (30)
 *    10  BOOLEAN  the last start succeeded
 *    11  BOOLEAN  the last session ended with a shutdown
 *
 *   RtlLockBootStatusData(&File)
 *       opens the file to read and write, shared with nobody: that is the
 *       lock. A caller that comes while another one has it gets
 *       STATUS_SHARING_VIOLATION. NULL is stored when the file cannot be
 *       opened.
 *   RtlUnlockBootStatusData(File)
 *       takes NTFS compression off the file (the boot loader writes into its
 *       sectors, which it can only when they are plain), flushes it and closes
 *       it.
 *   RtlGetSetBootStatusData(File, Get, Item, Buffer, BufferLength, &Returned)
 *       reads (Get) or writes one item. Each call reads the version first:
 *       an item the file's structure is too short for is
 *       STATUS_REVISION_MISMATCH, an item there is not
 *       STATUS_INVALID_PARAMETER, a buffer shorter than the item
 *       STATUS_BUFFER_TOO_SMALL. A longer one is fine; only the item's bytes
 *       move. Returned (may be NULL) is how many did.
 *   RtlCreateBootStatusDataFile()
 *       makes the file, when there is none: a system file that has its whole
 *       length at once.
 *
 * ON WINDOWS 2000
 * ---------------
 * The functions are the same. Windows 2000's boot loader does not know the
 * file, and neither does its kernel: ExWrapper's service does what they do on
 * Windows XP (modules/exsvchost/exsvchost_bootstatus.c).
 *============================================================================*/
#include "exntdll_native.h"

/* RTL_BSD_DATA_VERSION... RTL_BSD_ITEM_TYPE in the order of Windows XP. */
enum {
    BOOT_STATUS_VERSION = 0,
    BOOT_STATUS_PRODUCT_TYPE,
    BOOT_STATUS_AUTO_ADVANCED_BOOT,
    BOOT_STATUS_ADVANCED_BOOT_MENU_TIMEOUT,
    BOOT_STATUS_LAST_BOOT_SUCCEEDED,
    BOOT_STATUS_LAST_BOOT_SHUTDOWN,
    BOOT_STATUS_ITEMS
};

typedef struct BOOT_STATUS_DATA {
    ULONG   Version;
    ULONG   ProductType;
    BOOLEAN AutoAdvancedBoot;
    UCHAR   AdvancedBootMenuTimeout;
    BOOLEAN LastBootSucceeded;
    BOOLEAN LastBootShutdown;
} BOOT_STATUS_DATA;

/* Where each item lies, and how long it is. */
static const struct { ULONG offset, length; } kItems[BOOT_STATUS_ITEMS] = {
    { 0, 4 }, { 4, 4 }, { 8, 1 }, { 9, 1 }, { 10, 1 }, { 11, 1 }
};

#define BOOT_STATUS_FILE_LENGTH             2048
#define ADVANCED_BOOT_MENU_SECONDS          30
#define PRODUCT_TYPE_WORKSTATION            1       /* NtProductWinNt                          */

#define FILE_GENERIC_READ_WRITE             0x0012019FUL
#define FSCTL_SET_COMPRESSION_              0x0009C040UL
#define COMPRESSION_FORMAT_NONE_            0
#define FILE_ATTRIBUTE_SYSTEM_              0x00000004UL
#define FILE_CREATE_                        0x00000002UL

typedef BOOLEAN (WINAPI *PFN_RtlGetNtProductType)(ULONG *productType);

/* \SystemRoot is the Windows directory wherever it is and whatever it is called. */
static const WCHAR kBootStatusFileName[] = {
    '\\','S','y','s','t','e','m','R','o','o','t','\\','b','o','o','t','s','t','a','t','.','d','a','t', 0
};

static void NameTheBootStatusFile(NATIVE_STRING *name, NATIVE_OBJECT_ATTRIBUTES *attributes, ULONG flags)
{
    name->Buffer = (PWSTR)kBootStatusFileName;
    name->Length = (USHORT)(sizeof(kBootStatusFileName) - sizeof(WCHAR));
    name->MaximumLength = (USHORT)sizeof(kBootStatusFileName);
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = name;
    attributes->Attributes = flags;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

NTSTATUS WINAPI ExNtdllRtlLockBootStatusData(HANDLE *bootStatusFile)
{
    PFN_NtOpenFile openFile = (PFN_NtOpenFile)ExCoreGetNtRoutine("NtOpenFile");
    NATIVE_STRING name;
    NATIVE_OBJECT_ATTRIBUTES attributes;
    NATIVE_IO_STATUS ioStatus;
    HANDLE file = NULL;
    NTSTATUS status;

    NameTheBootStatusFile(&name, &attributes, OBJ_CASE_INSENSITIVE_ | OBJ_OPENIF_);
    status = openFile(&file, FILE_GENERIC_READ_WRITE, &attributes, &ioStatus, 0 /* shared with nobody */,
                      FILE_SYNCHRONOUS_IO_NONALERT_);
    *bootStatusFile = status >= 0 ? file : NULL;
    return status;
}

VOID WINAPI ExNtdllRtlUnlockBootStatusData(HANDLE bootStatusFile)
{
    PFN_NtFsControlFile fsControlFile = (PFN_NtFsControlFile)ExCoreGetNtRoutine("NtFsControlFile");
    PFN_NtFlushBuffersFile flushBuffersFile = (PFN_NtFlushBuffersFile)ExCoreGetNtRoutine("NtFlushBuffersFile");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    NATIVE_IO_STATUS ioStatus;
    ULONG compressionFormat = COMPRESSION_FORMAT_NONE_;     /* a USHORT is read of it */

    fsControlFile(bootStatusFile, NULL, NULL, NULL, &ioStatus, FSCTL_SET_COMPRESSION_, &compressionFormat,
                  sizeof(USHORT), NULL, 0);
    flushBuffersFile(bootStatusFile, &ioStatus);
    closeHandle(bootStatusFile);
}

NTSTATUS WINAPI ExNtdllRtlGetSetBootStatusData(HANDLE bootStatusFile, BOOLEAN get, ULONG item, PVOID buffer,
                                               ULONG bufferLength, ULONG *returnedLength)
{
    PFN_NtReadFile readFile = (PFN_NtReadFile)ExCoreGetNtRoutine("NtReadFile");
    NATIVE_IO_STATUS ioStatus;
    LONGLONG position = 0;
    ULONG version = 0;
    NTSTATUS status;

    status = readFile(bootStatusFile, NULL, NULL, NULL, &ioStatus, &version, sizeof(version), &position, NULL);
    if (status < 0) return status;
    if (item >= BOOT_STATUS_ITEMS) return STATUS_INVALID_PARAMETER_;
    if (kItems[item].offset + kItems[item].length > version) return STATUS_REVISION_MISMATCH_;
    if (bufferLength < kItems[item].length) return STATUS_BUFFER_TOO_SMALL_;

    position = kItems[item].offset;
    if (get) {
        status = readFile(bootStatusFile, NULL, NULL, NULL, &ioStatus, buffer, kItems[item].length, &position, NULL);
    } else {
        PFN_NtWriteFile writeFile = (PFN_NtWriteFile)ExCoreGetNtRoutine("NtWriteFile");
        status = writeFile(bootStatusFile, NULL, NULL, NULL, &ioStatus, buffer, kItems[item].length, &position, NULL);
    }
    if (status >= 0 && returnedLength != NULL) *returnedLength = (ULONG)ioStatus.Information;
    return status;
}

NTSTATUS WINAPI ExNtdllRtlCreateBootStatusDataFile(void)
{
    PFN_NtCreateFile createFile = (PFN_NtCreateFile)ExCoreGetNtRoutine("NtCreateFile");
    PFN_NtWriteFile writeFile = (PFN_NtWriteFile)ExCoreGetNtRoutine("NtWriteFile");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    PFN_RtlGetNtProductType getProductType = (PFN_RtlGetNtProductType)ExCoreGetNtRoutine("RtlGetNtProductType");
    NATIVE_STRING name;
    NATIVE_OBJECT_ATTRIBUTES attributes;
    NATIVE_IO_STATUS ioStatus;
    LONGLONG length = BOOT_STATUS_FILE_LENGTH, position = BOOT_STATUS_FILE_LENGTH - 1;
    HANDLE file = NULL;
    NTSTATUS status;
    BYTE lastByte = 0;

    NameTheBootStatusFile(&name, &attributes, OBJ_CASE_INSENSITIVE_);
    status = createFile(&file, FILE_GENERIC_READ_WRITE, &attributes, &ioStatus, &length, FILE_ATTRIBUTE_SYSTEM_,
                        0 /* shared with nobody */, FILE_CREATE_, FILE_SYNCHRONOUS_IO_NONALERT_, NULL, 0);
    if (status < 0) return status;

    /* The last byte first: the file has all its sectors before anything relies on them. */
    status = writeFile(file, NULL, NULL, NULL, &ioStatus, &lastByte, 1, &position, NULL);
    if (status >= 0) {
        BOOT_STATUS_DATA data;
        data.Version = sizeof(data);
        data.ProductType = PRODUCT_TYPE_WORKSTATION;
        if (getProductType != NULL) getProductType(&data.ProductType);
        data.AutoAdvancedBoot = FALSE;
        data.AdvancedBootMenuTimeout = ADVANCED_BOOT_MENU_SECONDS;
        data.LastBootSucceeded = TRUE;
        data.LastBootShutdown = FALSE;
        position = 0;
        status = writeFile(file, NULL, NULL, NULL, &ioStatus, &data, sizeof(data), &position, NULL);
    }
    closeHandle(file);
    return status;
}
