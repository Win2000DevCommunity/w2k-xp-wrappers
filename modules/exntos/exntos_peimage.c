/*============================================================================
 * exntos_peimage.c -- reading a PE image file from disk in kernel mode: its
 *                     headers, its section table, any bytes at an RVA, its
 *                     data directories.
 *
 * WHY
 * ---
 * Some of what ExNtos.sys must learn about the running system is written in
 * images on disk rather than in memory: the system-service numbers are those
 * of ntdll.dll's stubs (exntos_services.c), and whether a boot-start driver
 * the OS loader left out was built for Windows XP is in its import table
 * (exntos_bootdrivers.c). Both read the file as the loader would map it: an
 * RVA is found in the section whose raw data holds it.
 *
 * Every read is a synchronous ZwReadFile of the bytes asked for at their file
 * offset; nothing is mapped. The headers -- the first HEADER_BYTES of the
 * file, which hold the DOS header, the NT headers and the section table of
 * every image the system's loaders accept -- are read once and kept while
 * the image is open.
 *============================================================================*/
#include "exntos.h"

/* The PE layout this file reads (winnt.h). */
#define IMAGE_DOS_SIGNATURE_VALUE            0x5A4D
#define IMAGE_NT_SIGNATURE_VALUE             0x00004550UL
#define DOS_HEADER_LFANEW                    0x3C
#define NT_NUMBER_OF_SECTIONS                0x06
#define NT_SIZE_OF_OPTIONAL_HEADER           0x14
#define NT_OPTIONAL_HEADER                   0x18
#define OPTIONAL_NUMBER_OF_RVA_AND_SIZES     0x5C
#define OPTIONAL_DATA_DIRECTORY              0x60
#define SECTION_HEADER_BYTES                 40
#define SECTION_VIRTUAL_ADDRESS              0x0C
#define SECTION_RAW_SIZE                     0x10
#define SECTION_RAW_POINTER                  0x14
#define FILE_IMAGE_HEADER_BYTES              0x1000
#define FILE_IMAGE_POOL_TAG                  0x69507845UL  /* "ExPi" */

static BOOLEAN ReadFileAt(HANDLE file, ULONG offset, PVOID buffer, ULONG length)
{
    IO_STATUS_BLOCK ioStatus;
    LONGLONG position = offset;
    NTSTATUS status = ZwReadFile(file, NULL, NULL, NULL, &ioStatus, buffer, length, &position, NULL);
    return NT_SUCCESS(status) && ioStatus.Information == length;
}

NTSTATUS ExnOpenFileImage(const WCHAR *ntPath, EXN_FILE_IMAGE *image)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    ULONG ntHeaders, optionalBytes, sectionsOffset;
    LONGLONG headerOffset = 0;
    NTSTATUS status;

    memset(image, 0, sizeof(*image));
    RtlInitUnicodeString(&path, ntPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &path;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = ZwCreateFile(&image->File, GENERIC_READ | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(status)) {
        image->File = NULL;
        return status;
    }
    image->Header = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, FILE_IMAGE_HEADER_BYTES, FILE_IMAGE_POOL_TAG);
    if (image->Header == NULL) {
        ExnCloseFileImage(image);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    /* A file shorter than the header area still has its headers in it. */
    memset(image->Header, 0, FILE_IMAGE_HEADER_BYTES);
    status = ZwReadFile(image->File, NULL, NULL, NULL, &ioStatus, image->Header, FILE_IMAGE_HEADER_BYTES,
                        &headerOffset, NULL);
    if (!NT_SUCCESS(status) || ioStatus.Information < 0x200 ||
        *(const USHORT *)image->Header != IMAGE_DOS_SIGNATURE_VALUE) {
        ExnCloseFileImage(image);
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    ntHeaders = *(const ULONG *)(image->Header + DOS_HEADER_LFANEW);
    if (ntHeaders > FILE_IMAGE_HEADER_BYTES - NT_OPTIONAL_HEADER - OPTIONAL_DATA_DIRECTORY ||
        *(const ULONG *)(image->Header + ntHeaders) != IMAGE_NT_SIGNATURE_VALUE) {
        ExnCloseFileImage(image);
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    optionalBytes = *(const USHORT *)(image->Header + ntHeaders + NT_SIZE_OF_OPTIONAL_HEADER);
    sectionsOffset = ntHeaders + NT_OPTIONAL_HEADER + optionalBytes;
    image->NtHeaders = ntHeaders;
    image->SectionCount = *(const USHORT *)(image->Header + ntHeaders + NT_NUMBER_OF_SECTIONS);
    image->Sections = image->Header + sectionsOffset;
    if (sectionsOffset >= FILE_IMAGE_HEADER_BYTES ||
        image->SectionCount > (FILE_IMAGE_HEADER_BYTES - sectionsOffset) / SECTION_HEADER_BYTES) {
        ExnCloseFileImage(image);
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    return STATUS_SUCCESS;
}

void ExnCloseFileImage(EXN_FILE_IMAGE *image)
{
    if (image->Header != NULL) ExFreePool(image->Header);
    if (image->File != NULL) ZwClose(image->File);
    image->Header = NULL;
    image->File = NULL;
}

/* The file offset of an RVA (0 when no section's raw data holds `length`
   bytes there). */
ULONG ExnFileImageOffsetOf(const EXN_FILE_IMAGE *image, ULONG rva, ULONG length)
{
    ULONG index;
    for (index = 0; index < image->SectionCount; index++) {
        const UCHAR *section = image->Sections + index * SECTION_HEADER_BYTES;
        ULONG virtualAddress = *(const ULONG *)(section + SECTION_VIRTUAL_ADDRESS);
        ULONG rawSize = *(const ULONG *)(section + SECTION_RAW_SIZE);
        ULONG rawPointer = *(const ULONG *)(section + SECTION_RAW_POINTER);
        if (rva >= virtualAddress && rva - virtualAddress <= rawSize && rawSize - (rva - virtualAddress) >= length)
            return rawPointer + (rva - virtualAddress);
    }
    return 0;
}

BOOLEAN ExnReadFileImageBytes(EXN_FILE_IMAGE *image, ULONG rva, PVOID buffer, ULONG length)
{
    ULONG offset = ExnFileImageOffsetOf(image, rva, length);
    return offset != 0 && ReadFileAt(image->File, offset, buffer, length);
}

BOOLEAN ExnFileImageDirectory(const EXN_FILE_IMAGE *image, ULONG index, ULONG *rva, ULONG *size)
{
    const UCHAR *optional = image->Header + image->NtHeaders + NT_OPTIONAL_HEADER;
    ULONG directories = *(const ULONG *)(optional + OPTIONAL_NUMBER_OF_RVA_AND_SIZES);
    if (index >= directories) return FALSE;
    *rva = *(const ULONG *)(optional + OPTIONAL_DATA_DIRECTORY + 8 * index);
    *size = *(const ULONG *)(optional + OPTIONAL_DATA_DIRECTORY + 8 * index + 4);
    return *rva != 0;
}
