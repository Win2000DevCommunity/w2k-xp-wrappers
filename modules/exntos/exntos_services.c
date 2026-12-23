/*============================================================================
 * exntos_services.c -- system services entered from kernel mode, for drivers
 *                      built for Windows XP: ZwQueryInformationThread, and
 *                      the running kernel's service numbers the other parts
 *                      of this driver need (exntos_regcallback.c,
 *                      exntos_threadctx.c).
 *
 * WHY
 * ---
 * A Zw routine is the kernel's own entry into a system service with the
 * previous mode KernelMode: the caller's buffers are kernel memory and are
 * not probed, kernel handles may be used. Windows 2000's kernel has the
 * service NtQueryInformationThread but does not export
 * ZwQueryInformationThread; Windows XP exports it, and Kaspersky Anti-Virus's
 * file system filter (klif) imports it.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 *   ZwQueryInformationThread  the system-service stub: the service number
 *                             in EAX, EDX at the arguments, into the service
 *                             dispatcher, which runs NtQueryInformationThread
 *                             with the previous mode KernelMode.
 *
 * ON WINDOWS 2000
 * ---------------
 * A kernel caller enters a service the way Windows 2000's own Zw stubs do --
 * `mov eax, <service number>`, `lea edx, [esp + 4]`, `int 2Eh` -- and the
 * dispatcher runs it with the previous mode KernelMode
 * (ExnInvokeSystemService below).
 *
 * The service numbers are those of the running kernel, read when the driver
 * starts from the system DLL that enters the same services from user mode:
 * the export of each name in \SystemRoot\System32\ntdll.dll (its export
 * directory and tables read wherever they lie, as the augmented ntdll keeps
 * them in sections of their own; each name found by a binary search of the
 * sorted name table, as the loader finds it), whose stub must
 * be Windows 2000's own -- `mov eax, <number>`, `lea edx, [esp + 4]`,
 * `int 2Eh` -- and whose number must lie within the kernel's service table
 * (KeServiceDescriptorTable). A routine whose service cannot be identified
 * so is not published.
 *
 * The same numbers serve exntos_regcallback.c, which calls Windows XP's
 * registry callbacks from the kernel's entries of the registry services
 * (ExnRegistryServiceNumber, ExnKernelServiceTable), and exntos_threadctx.c,
 * which finds Windows 2000's context routines from NtGetContextThread's entry
 * (ExnNtGetContextThreadEntry).
 *============================================================================*/
#include "exntos.h"



/* The kernel's descriptor of its service table (KeServiceDescriptorTable[0]). */
typedef struct _EXN_SERVICE_TABLE_DESCRIPTOR {
    PVOID *ServiceTableBase;
    ULONG *ServiceCounterTableBase;
    ULONG  NumberOfServices;
    UCHAR *ParamTableBase;
} EXN_SERVICE_TABLE_DESCRIPTOR;

__declspec(dllimport) extern EXN_SERVICE_TABLE_DESCRIPTOR KeServiceDescriptorTable;

/*----------------------------------------------------------------------------
 * Entering a service from kernel mode, as Windows 2000's own Zw stubs do.
 * C declaration: NTSTATUS __cdecl ExnInvokeSystemService(ULONG serviceNumber,
 * ...the service's arguments...). EDX points at the arguments, right after
 * the service number on the caller's stack; the dispatcher copies as many
 * bytes as the service takes.
 *--------------------------------------------------------------------------*/
NTSTATUS __cdecl ExnInvokeSystemService(ULONG serviceNumber, ...);
__asm__(".text\n"
        ".globl _ExnInvokeSystemService\n"
        "_ExnInvokeSystemService:\n"
        "    movl 4(%esp), %eax\n"            /* the service number            */
        "    leal 8(%esp), %edx\n"            /* its arguments                 */
        "    int  $0x2e\n"                    /* KiSystemService               */
        "    ret\n");

/*----------------------------------------------------------------------------
 * The service numbers, from ntdll's stubs.
 *--------------------------------------------------------------------------*/
enum {
    SERVICE_QUERY_INFORMATION_THREAD,
    SERVICE_GET_CONTEXT_THREAD,             /* exntos_threadctx.c reads its entry          */
    SERVICE_FIRST_REGISTRY,                 /* the registry services, in EXN_REGISTRY_SERVICE order */
    SERVICE_COUNT = SERVICE_FIRST_REGISTRY + EXN_REGISTRY_SERVICE_COUNT
};

static const char *const kServiceNames[SERVICE_COUNT] = {
    "NtQueryInformationThread",
    "NtGetContextThread",
    /* exntos_regcallback.c's services (EXN_REGISTRY_SERVICE, exntos.h) */
    "NtDeleteKey",
    "NtSetValueKey",
    "NtDeleteValueKey",
    "NtSetInformationKey",
    "NtEnumerateKey",
    "NtEnumerateValueKey",
    "NtQueryKey",
    "NtQueryValueKey",
    "NtQueryMultipleValueKey",
};

#define SERVICE_UNKNOWN                      EXN_SERVICE_NUMBER_UNKNOWN
static ULONG g_serviceNumber[SERVICE_COUNT];        /* SERVICE_UNKNOWN until learned */

/* Windows 2000's stub: mov eax, imm32 ; lea edx, [esp + 4] ; int 2Eh. */
static const UCHAR kStubAfterNumber[] = { 0x8D, 0x54, 0x24, 0x04, 0xCD, 0x2E };
#define STUB_MOV_EAX_IMM32                   0xB8
#define STUB_BYTES                           (5 + sizeof(kStubAfterNumber))

/* The PE layout this file reads (winnt.h). */
#define IMAGE_DOS_SIGNATURE_VALUE            0x5A4D
#define IMAGE_NT_SIGNATURE_VALUE             0x00004550UL
#define DOS_HEADER_LFANEW                    0x3C
#define NT_NUMBER_OF_SECTIONS                0x06
#define NT_SIZE_OF_OPTIONAL_HEADER           0x14
#define NT_OPTIONAL_HEADER                   0x18
#define NT_EXPORT_DIRECTORY                  (NT_OPTIONAL_HEADER + 0x60)
#define SECTION_HEADER_BYTES                 40
#define SECTION_VIRTUAL_SIZE                 0x08
#define SECTION_VIRTUAL_ADDRESS              0x0C
#define SECTION_RAW_SIZE                     0x10
#define SECTION_RAW_POINTER                  0x14
#define EXPORT_NUMBER_OF_NAMES               0x18
#define EXPORT_ADDRESS_OF_FUNCTIONS          0x1C
#define EXPORT_ADDRESS_OF_NAMES              0x20
#define EXPORT_ADDRESS_OF_NAME_ORDINALS      0x24
#define HEADER_BYTES                         0x1000
#define EXPORT_DIRECTORY_MAXIMUM             0x40000   /* far beyond ntdll's */
#define SERVICES_POOL_TAG                    0x76537845UL  /* "ExSv" */

typedef struct _EXN_FILE_IMAGE {
    HANDLE File;
    UCHAR *Header;                          /* HEADER_BYTES of the file       */
    ULONG  SectionCount;
    const UCHAR *Sections;                  /* the section table, in Header   */
} EXN_FILE_IMAGE;

static BOOLEAN ReadFileAt(HANDLE file, ULONG offset, PVOID buffer, ULONG length)
{
    IO_STATUS_BLOCK ioStatus;
    LONGLONG position = offset;
    NTSTATUS status = ZwReadFile(file, NULL, NULL, NULL, &ioStatus, buffer, length, &position, NULL);
    return NT_SUCCESS(status) && ioStatus.Information == length;
}

/* The file offset of an RVA (0 when no section's raw data holds `length`
   bytes there). */
static ULONG FileOffsetOf(const EXN_FILE_IMAGE *image, ULONG rva, ULONG length)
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


/* Read `length` bytes at an RVA of the file's image. */
static BOOLEAN ReadImageBytes(EXN_FILE_IMAGE *image, ULONG rva, PVOID buffer, ULONG length)
{
    ULONG offset = FileOffsetOf(image, rva, length);
    return offset != 0 && ReadFileAt(image->File, offset, buffer, length);
}

/* Compare the export name at `nameRva` with `wanted` (the loader's order:
   byte by byte, unsigned): <0, 0, >0; FALSE in *readable when it cannot be
   read. A name is read in one piece of up to NAME_READ_BYTES. */
#define NAME_READ_BYTES                      64
static LONG CompareImageName(EXN_FILE_IMAGE *image, ULONG nameRva, const char *wanted, BOOLEAN *readable)
{
    UCHAR name[NAME_READ_BYTES];
    ULONG length = NAME_READ_BYTES, index;
    *readable = FALSE;
    /* Near the end of a section fewer bytes may be there: shorten the read. */
    while (length >= 8 && FileOffsetOf(image, nameRva, length) == 0) length /= 2;
    if (length < 8 || !ReadImageBytes(image, nameRva, name, length)) return 0;
    *readable = TRUE;
    for (index = 0; index < length; index++) {
        UCHAR expected = (UCHAR)wanted[index];
        if (name[index] != expected) return (LONG)name[index] - (LONG)expected;
        if (expected == 0) return 0;
    }
    return 1;                                       /* longer than any wanted name */
}

/* Read the services' numbers from the stubs of ntdll's exports. The export
   directory and its tables are read where they are -- ExWrapper's augmented
   ntdll keeps its newest directory and its tables in sections of their own
   -- and each wanted name is found by a binary search of the sorted name
   table, as the loader finds it. */
static void LearnServiceNumbers(EXN_FILE_IMAGE *image)
{
    ULONG ntHeader, exportRva, exportSize, nameCount, functionCount, functionsRva, namesRva, ordinalsRva;
    UCHAR directory[0x28];
    ULONG *nameTable;
    ULONG service;

    ntHeader = *(const ULONG *)(image->Header + DOS_HEADER_LFANEW);
    exportRva = *(const ULONG *)(image->Header + ntHeader + NT_EXPORT_DIRECTORY);
    exportSize = *(const ULONG *)(image->Header + ntHeader + NT_EXPORT_DIRECTORY + 4);
    if (exportRva == 0 || exportSize < sizeof(directory)) return;
    if (!ReadImageBytes(image, exportRva, directory, sizeof(directory))) return;
    functionCount = *(const ULONG *)(directory + 0x14);
    nameCount = *(const ULONG *)(directory + EXPORT_NUMBER_OF_NAMES);
    functionsRva = *(const ULONG *)(directory + EXPORT_ADDRESS_OF_FUNCTIONS);
    namesRva = *(const ULONG *)(directory + EXPORT_ADDRESS_OF_NAMES);
    ordinalsRva = *(const ULONG *)(directory + EXPORT_ADDRESS_OF_NAME_ORDINALS);
    if (nameCount == 0 || nameCount > EXPORT_DIRECTORY_MAXIMUM / 4 || functionCount > 0xFFFF) return;

    nameTable = (ULONG *)ExAllocatePoolWithTag(PAGED_POOL, nameCount * sizeof(ULONG), SERVICES_POOL_TAG);
    if (nameTable == NULL) return;
    if (ReadImageBytes(image, namesRva, nameTable, nameCount * sizeof(ULONG))) {
        for (service = 0; service < SERVICE_COUNT; service++) {
            ULONG low = 0, high = nameCount;
            while (low < high) {
                ULONG middle = low + (high - low) / 2;
                BOOLEAN readable;
                LONG order = CompareImageName(image, nameTable[middle], kServiceNames[service], &readable);
                if (!readable) break;
                if (order < 0) low = middle + 1;
                else if (order > 0) high = middle;
                else {
                    USHORT ordinal;
                    ULONG stubRva, number, byteIndex;
                    UCHAR stub[STUB_BYTES];
                    BOOLEAN isStub;
                    if (!ReadImageBytes(image, ordinalsRva + 2 * middle, &ordinal, sizeof(ordinal)) ||
                        ordinal >= functionCount ||
                        !ReadImageBytes(image, functionsRva + 4 * (ULONG)ordinal, &stubRva, sizeof(stubRva)))
                        break;
                    if (stubRva >= exportRva && stubRva < exportRva + exportSize) break;   /* a forwarder */
                    if (!ReadImageBytes(image, stubRva, stub, STUB_BYTES)) break;
                    isStub = stub[0] == STUB_MOV_EAX_IMM32;
                    for (byteIndex = 0; byteIndex < sizeof(kStubAfterNumber); byteIndex++)
                        if (stub[5 + byteIndex] != kStubAfterNumber[byteIndex]) isStub = FALSE;
                    number = *(const ULONG *)(stub + 1);
                    if (isStub && number < KeServiceDescriptorTable.NumberOfServices)
                        g_serviceNumber[service] = number;
                    break;
                }
            }
        }
    }
    ExFreePool(nameTable);
}

/* The start, from DriverEntry: ntdll's file, its headers, its exports. */
void ExnLearnSystemServices(void)
{
    static const WCHAR kNtdllPath[] = L"\\SystemRoot\\System32\\ntdll.dll";
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    EXN_FILE_IMAGE image;
    NTSTATUS status;
    ULONG service;

    for (service = 0; service < SERVICE_COUNT; service++) g_serviceNumber[service] = SERVICE_UNKNOWN;
    RtlInitUnicodeString(&path, kNtdllPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &path;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = ZwCreateFile(&image.File, GENERIC_READ | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(status)) return;
    image.Header = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, HEADER_BYTES, SERVICES_POOL_TAG);
    if (image.Header != NULL) {
        if (ReadFileAt(image.File, 0, image.Header, HEADER_BYTES) &&
            *(const USHORT *)image.Header == IMAGE_DOS_SIGNATURE_VALUE) {
            ULONG ntHeader = *(const ULONG *)(image.Header + DOS_HEADER_LFANEW);
            if (ntHeader < HEADER_BYTES - NT_EXPORT_DIRECTORY - 8 &&
                *(const ULONG *)(image.Header + ntHeader) == IMAGE_NT_SIGNATURE_VALUE) {
                ULONG optionalBytes = *(const USHORT *)(image.Header + ntHeader + NT_SIZE_OF_OPTIONAL_HEADER);
                ULONG sectionsOffset = ntHeader + NT_OPTIONAL_HEADER + optionalBytes;
                image.SectionCount = *(const USHORT *)(image.Header + ntHeader + NT_NUMBER_OF_SECTIONS);
                image.Sections = image.Header + sectionsOffset;
                if (sectionsOffset < HEADER_BYTES &&
                    image.SectionCount <= (HEADER_BYTES - sectionsOffset) / SECTION_HEADER_BYTES)
                    LearnServiceNumbers(&image);
            }
        }
        ExFreePool(image.Header);
    }
    ZwClose(image.File);
}

BOOLEAN ExnQueryInformationThreadAvailable(void)
{
    return g_serviceNumber[SERVICE_QUERY_INFORMATION_THREAD] != SERVICE_UNKNOWN;
}

/* NtGetContextThread's entry in the kernel's service table (NULL when its
   number is unknown): exntos_threadctx.c finds Windows 2000's context
   routines from its code. */
PVOID ExnNtGetContextThreadEntry(void)
{
    ULONG number = g_serviceNumber[SERVICE_GET_CONTEXT_THREAD];
    if (number == SERVICE_UNKNOWN) return NULL;
    return KeServiceDescriptorTable.ServiceTableBase[number];
}

/* A registry service's number (exntos_regcallback.c). */
ULONG ExnRegistryServiceNumber(EXN_REGISTRY_SERVICE service)
{
    if ((ULONG)service >= EXN_REGISTRY_SERVICE_COUNT) return SERVICE_UNKNOWN;
    return g_serviceNumber[SERVICE_FIRST_REGISTRY + (ULONG)service];
}

/* The kernel's own service table: the entries KiSystemService calls, how
   many there are, and the bytes of arguments it copies for each. Windows
   2000's GUI threads use the same entries (KeServiceDescriptorTableShadow[0]
   is a copy of this descriptor). */
PVOID *ExnKernelServiceTable(ULONG *numberOfServices, const UCHAR **argumentBytes)
{
    *numberOfServices = KeServiceDescriptorTable.NumberOfServices;
    *argumentBytes = KeServiceDescriptorTable.ParamTableBase;
    return KeServiceDescriptorTable.ServiceTableBase;
}

/*============================================================================
 * The exports.
 *==========================================================================*/

NTSTATUS __stdcall ExnZwQueryInformationThread(HANDLE threadHandle, ULONG threadInformationClass,
                                               PVOID threadInformation, ULONG threadInformationLength,
                                               ULONG *returnLength)
{
    return ExnInvokeSystemService(g_serviceNumber[SERVICE_QUERY_INFORMATION_THREAD], threadHandle,
                                  threadInformationClass, threadInformation, threadInformationLength,
                                  returnLength);
}
