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
 * The service numbers are those of the running kernel, read from the system
 * DLL that enters the same services from user mode: the export of each name
 * in \SystemRoot\System32\ntdll.dll (its export directory and tables read
 * wherever they lie, as the augmented ntdll keeps them in sections of their
 * own; each name found by a binary search of the sorted name table, as the
 * loader finds it), whose stub must be Windows 2000's own -- `mov eax,
 * <number>`, `lea edx, [esp + 4]`, `int 2Eh` -- and whose number must lie
 * within the kernel's service table (KeServiceDescriptorTable).
 *
 * WHEN
 * ----
 * ExNtos.sys is a boot driver: its DriverEntry runs before the boot volume
 * can be read (exntos.c), so the numbers are read on first need
 * (ExnEnsureSystemServicesKnown, at PASSIVE_LEVEL) -- by the first caller of
 * a routine that needs one, at the latest by the driver's reinitialization
 * routine, which the kernel calls once its system-start drivers are in. No
 * driver can import one of these routines before then: the boot drivers'
 * imports are bound by the OS loader against the kernel's file, every later
 * driver is loaded by the kernel once the boot volume is there. The routines
 * are published at boot; a call that comes before the numbers can be read
 * (a boot driver that looked the name up with MmGetSystemRoutineAddress)
 * fails, as one whose service ntdll does not name.
 *
 * The same numbers serve exntos_regcallback.c, which calls Windows XP's
 * registry callbacks from the kernel's entries of the registry services
 * (ExnRegistryServiceNumber, ExnKernelServiceTable), exntos_threadctx.c,
 * which finds Windows 2000's context routines from NtGetContextThread's entry
 * (ExnNtGetContextThreadEntry).
 *
 * A service the kernel enters itself through an exported Zw stub has its
 * number in that stub, in memory from the start: ExnKernelServiceNumberOf
 * reads it there (exntos_driverload.c's NtUnloadDriver,
 * exntos_queryservices.c's NtQuerySystemInformation and
 * NtQueryInformationProcess), so those entries can be given Windows XP's
 * rules in DriverEntry, before the kernel loads its first driver.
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
    SERVICE_FIRST_XP = SERVICE_FIRST_REGISTRY + EXN_REGISTRY_SERVICE_COUNT,
                                            /* exntos_xpservices.c's, in EXN_XP_SERVICE order */
    SERVICE_COUNT = SERVICE_FIRST_XP + EXN_XP_SERVICE_COUNT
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
    /* exntos_xpservices.c's services (EXN_XP_SERVICE, exntos.h) */
    "NtCreateJobObject",
    "NtOpenJobObject",
    "NtAssignProcessToJobObject",
    "NtQueryInformationJobObject",
    "NtSetInformationJobObject",
    "NtTerminateJobObject",
    "NtQueryFullAttributesFile",
    "NtOpenThread",
    "NtOpenThreadToken",
    "NtFilterToken",
    "NtQueryOpenSubKeys",
    "NtLoadKey2",
    "NtRestoreKey",
    "NtPlugPlayControl",
};

/* The bytes of arguments each of exntos_xpservices.c's services takes, as
   the kernel's table must say (EXN_XP_SERVICE order). */
static const UCHAR kXpServiceArgumentBytes[EXN_XP_SERVICE_COUNT] = {
    12, 12, 8, 20, 16, 8, 8, 16, 16, 24, 8, 12, 12, 12
};

#define SERVICE_UNKNOWN                      EXN_SERVICE_NUMBER_UNKNOWN
static ULONG         g_serviceNumber[SERVICE_COUNT];    /* SERVICE_UNKNOWN until learned */
static volatile LONG g_servicesLearned;                 /* ntdll's exports read (TRUE/FALSE) */

#define STATUS_INVALID_SYSTEM_SERVICE        ((NTSTATUS)0xC000001CL)

/* Windows 2000's stub: mov eax, imm32 ; lea edx, [esp + 4] ; int 2Eh. */
static const UCHAR kStubAfterNumber[] = { 0x8D, 0x54, 0x24, 0x04, 0xCD, 0x2E };
#define STUB_MOV_EAX_IMM32                   0xB8
#define STUB_BYTES                           (5 + sizeof(kStubAfterNumber))

/* The export directory's fields this file reads (winnt.h). */
#define EXPORT_NUMBER_OF_FUNCTIONS           0x14
#define EXPORT_NUMBER_OF_NAMES               0x18
#define EXPORT_ADDRESS_OF_FUNCTIONS          0x1C
#define EXPORT_ADDRESS_OF_NAMES              0x20
#define EXPORT_ADDRESS_OF_NAME_ORDINALS      0x24
#define EXPORT_DIRECTORY_MAXIMUM             0x40000   /* far beyond ntdll's */
#define SERVICES_POOL_TAG                    0x76537845UL  /* "ExSv" */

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
    while (length >= 8 && ExnFileImageOffsetOf(image, nameRva, length) == 0) length /= 2;
    if (length < 8 || !ExnReadFileImageBytes(image, nameRva, name, length)) return 0;
    *readable = TRUE;
    for (index = 0; index < length; index++) {
        UCHAR expected = (UCHAR)wanted[index];
        if (name[index] != expected) return (LONG)name[index] - (LONG)expected;
        if (expected == 0) return 0;
    }
    return 1;                                       /* longer than any wanted name */
}

/* Read the services' numbers from the stubs of ntdll's exports into
   `numbers` (SERVICE_UNKNOWN where a name is missing or its stub is not
   Windows 2000's). The export directory and its tables are read where they
   are -- ExWrapper's augmented ntdll keeps its newest directory and its
   tables in sections of their own -- and each wanted name is found by a
   binary search of the sorted name table, as the loader finds it. */
static void LearnServiceNumbers(EXN_FILE_IMAGE *image, ULONG *numbers)
{
    ULONG exportRva, exportSize, nameCount, functionCount, functionsRva, namesRva, ordinalsRva;
    UCHAR directory[0x28];
    ULONG *nameTable;
    ULONG service;

    if (!ExnFileImageDirectory(image, IMAGE_DIRECTORY_ENTRY_EXPORT_INDEX, &exportRva, &exportSize) ||
        exportSize < sizeof(directory))
        return;
    if (!ExnReadFileImageBytes(image, exportRva, directory, sizeof(directory))) return;
    functionCount = *(const ULONG *)(directory + EXPORT_NUMBER_OF_FUNCTIONS);
    nameCount = *(const ULONG *)(directory + EXPORT_NUMBER_OF_NAMES);
    functionsRva = *(const ULONG *)(directory + EXPORT_ADDRESS_OF_FUNCTIONS);
    namesRva = *(const ULONG *)(directory + EXPORT_ADDRESS_OF_NAMES);
    ordinalsRva = *(const ULONG *)(directory + EXPORT_ADDRESS_OF_NAME_ORDINALS);
    if (nameCount == 0 || nameCount > EXPORT_DIRECTORY_MAXIMUM / 4 || functionCount > 0xFFFF) return;

    nameTable = (ULONG *)ExAllocatePoolWithTag(PAGED_POOL, nameCount * sizeof(ULONG), SERVICES_POOL_TAG);
    if (nameTable == NULL) return;
    if (ExnReadFileImageBytes(image, namesRva, nameTable, nameCount * sizeof(ULONG))) {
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
                    if (!ExnReadFileImageBytes(image, ordinalsRva + 2 * middle, &ordinal, sizeof(ordinal)) ||
                        ordinal >= functionCount ||
                        !ExnReadFileImageBytes(image, functionsRva + 4 * (ULONG)ordinal, &stubRva, sizeof(stubRva)))
                        break;
                    if (stubRva >= exportRva && stubRva < exportRva + exportSize) break;   /* a forwarder */
                    if (!ExnReadFileImageBytes(image, stubRva, stub, STUB_BYTES)) break;
                    isStub = stub[0] == STUB_MOV_EAX_IMM32;
                    for (byteIndex = 0; byteIndex < sizeof(kStubAfterNumber); byteIndex++)
                        if (stub[5 + byteIndex] != kStubAfterNumber[byteIndex]) isStub = FALSE;
                    number = *(const ULONG *)(stub + 1);
                    if (isStub && number < KeServiceDescriptorTable.NumberOfServices)
                        numbers[service] = number;
                    break;
                }
            }
        }
    }
    ExFreePool(nameTable);
}

/* DriverEntry: nothing known yet. */
void ExnStartSystemServices(void)
{
    ULONG service;
    for (service = 0; service < SERVICE_COUNT; service++) g_serviceNumber[service] = SERVICE_UNKNOWN;
    g_servicesLearned = FALSE;
}

/* Whether ntdll's exports have been read (reading them now if not, and if
   it can be done: at PASSIVE_LEVEL, with the boot volume there). A name
   ntdll does not have stays SERVICE_UNKNOWN for good. Two threads that come
   here at once both read the file and store the same numbers; the flag is
   set after the numbers, so whoever sees it sees them. */
BOOLEAN ExnEnsureSystemServicesKnown(void)
{
    static const WCHAR kNtdllPath[] = L"\\SystemRoot\\System32\\ntdll.dll";
    ULONG numbers[SERVICE_COUNT];
    EXN_FILE_IMAGE image;
    ULONG service;

    if (g_servicesLearned) return TRUE;
    if (KeGetCurrentIrql() != PASSIVE_IRQL) return FALSE;              /* file I/O needs PASSIVE_LEVEL */
    if (!NT_SUCCESS(ExnOpenFileImage(kNtdllPath, &image))) return FALSE; /* not yet: the boot volume   */
    for (service = 0; service < SERVICE_COUNT; service++) numbers[service] = SERVICE_UNKNOWN;
    LearnServiceNumbers(&image, numbers);
    ExnCloseFileImage(&image);
    for (service = 0; service < SERVICE_COUNT; service++) g_serviceNumber[service] = numbers[service];
    InterlockedExchange(&g_servicesLearned, TRUE);
    return TRUE;
}

/* ZwQueryInformationThread can be published: NtQueryInformationThread is a
   service of every Windows 2000 kernel, entered through the kernel's own
   service table (its number is read on first need). */
BOOLEAN ExnQueryInformationThreadAvailable(void)
{
    return KeServiceDescriptorTable.ServiceTableBase != NULL && KeServiceDescriptorTable.NumberOfServices != 0;
}

/* NtGetContextThread's entry in the kernel's service table (NULL when its
   number is unknown -- not read yet, or not in ntdll): exntos_threadctx.c
   finds Windows 2000's context routines from its code. */
PVOID ExnNtGetContextThreadEntry(void)
{
    ULONG number;
    if (!ExnEnsureSystemServicesKnown()) return NULL;
    number = g_serviceNumber[SERVICE_GET_CONTEXT_THREAD];
    if (number == SERVICE_UNKNOWN) return NULL;
    return KeServiceDescriptorTable.ServiceTableBase[number];
}

/* The number of the service the kernel's exported Zw stub `zwRoutineName`
   enters -- Windows 2000's stub: mov eax, <number> / lea edx, [esp + 4] /
   int 2Eh / ret <argument bytes> -- checked against the kernel's service
   table: the number lies in it, the table gives it `argumentBytes` of
   arguments, the stub's ret pops as many, and -- when `ntRoutineName` names
   an export -- the table's entry is that routine. EXN_SERVICE_NUMBER_UNKNOWN
   when anything differs. At any time from DriverEntry on (PASSIVE_LEVEL). */
#define STUB_RET_IMM16                       0xC2
ULONG ExnKernelServiceNumberOf(const WCHAR *zwRoutineName, const WCHAR *ntRoutineName, ULONG argumentBytes)
{
    UNICODE_STRING name;
    const UCHAR *stub;
    ULONG number, index;

    RtlInitUnicodeString(&name, zwRoutineName);
    stub = (const UCHAR *)MmGetSystemRoutineAddress(&name);
    if (stub == NULL || stub[0] != STUB_MOV_EAX_IMM32) return SERVICE_UNKNOWN;
    for (index = 0; index < sizeof(kStubAfterNumber); index++)
        if (stub[5 + index] != kStubAfterNumber[index]) return SERVICE_UNKNOWN;
    if (stub[STUB_BYTES] != STUB_RET_IMM16 || *(const USHORT *)(stub + STUB_BYTES + 1) != argumentBytes)
        return SERVICE_UNKNOWN;
    number = *(const ULONG *)(stub + 1);
    if (KeServiceDescriptorTable.ServiceTableBase == NULL || KeServiceDescriptorTable.ParamTableBase == NULL ||
        number >= KeServiceDescriptorTable.NumberOfServices ||
        KeServiceDescriptorTable.ParamTableBase[number] != argumentBytes)
        return SERVICE_UNKNOWN;
    if (ntRoutineName != NULL) {
        PVOID routine;
        RtlInitUnicodeString(&name, ntRoutineName);
        routine = MmGetSystemRoutineAddress(&name);
        if (routine == NULL || KeServiceDescriptorTable.ServiceTableBase[number] != routine) return SERVICE_UNKNOWN;
    }
    return number;
}

/* A registry service's number (exntos_regcallback.c, after
   ExnEnsureSystemServicesKnown). */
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

/* One of exntos_xpservices.c's services: its number, read from ntdll on
   first need, and only when the kernel's table gives it the bytes of
   arguments Windows XP's routine passes (EXN_SERVICE_NUMBER_UNKNOWN
   otherwise). */
ULONG ExnXpServiceNumber(EXN_XP_SERVICE service)
{
    ULONG number;
    if ((ULONG)service >= EXN_XP_SERVICE_COUNT || !ExnEnsureSystemServicesKnown()) return SERVICE_UNKNOWN;
    number = g_serviceNumber[SERVICE_FIRST_XP + (ULONG)service];
    if (number == SERVICE_UNKNOWN || KeServiceDescriptorTable.ParamTableBase == NULL ||
        KeServiceDescriptorTable.ParamTableBase[number] != kXpServiceArgumentBytes[service])
        return SERVICE_UNKNOWN;
    return number;
}

/* The kernel's own routine for such a service: what Windows XP exports as
   its Nt name (NULL when its number is unknown). */
PVOID ExnXpServiceRoutine(EXN_XP_SERVICE service)
{
    ULONG number = ExnXpServiceNumber(service);
    return number == SERVICE_UNKNOWN ? NULL : KeServiceDescriptorTable.ServiceTableBase[number];
}

/* The names can be published: the services are Windows 2000's own, entered
   through the kernel's service table (numbers read on first need). */
BOOLEAN ExnXpServicesAvailable(void)
{
    return ExnQueryInformationThreadAvailable() && KeServiceDescriptorTable.ParamTableBase != NULL;
}

/*============================================================================
 * The exports.
 *==========================================================================*/

/* STATUS_INVALID_SYSTEM_SERVICE -- what the service dispatcher answers for
   a service it does not have -- when NtQueryInformationThread's number
   cannot be read (see WHEN). */
NTSTATUS __stdcall ExnZwQueryInformationThread(HANDLE threadHandle, ULONG threadInformationClass,
                                               PVOID threadInformation, ULONG threadInformationLength,
                                               ULONG *returnLength)
{
    ULONG number;
    if (!ExnEnsureSystemServicesKnown()) return STATUS_INVALID_SYSTEM_SERVICE;
    number = g_serviceNumber[SERVICE_QUERY_INFORMATION_THREAD];
    if (number == SERVICE_UNKNOWN) return STATUS_INVALID_SYSTEM_SERVICE;
    return ExnInvokeSystemService(number, threadHandle, threadInformationClass, threadInformation,
                                  threadInformationLength, returnLength);
}

/* NtQueryInformationThread, Windows XP's export of the kernel's own routine:
   the service table's entry, called with the caller's previous mode (the
   same STATUS_INVALID_SYSTEM_SERVICE when the number cannot be read). */
NTSTATUS __stdcall ExnNtQueryInformationThread(HANDLE threadHandle, ULONG threadInformationClass,
                                               PVOID threadInformation, ULONG threadInformationLength,
                                               ULONG *returnLength)
{
    typedef NTSTATUS (__stdcall *NT_QUERY_INFORMATION_THREAD)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
    ULONG number;
    if (!ExnEnsureSystemServicesKnown()) return STATUS_INVALID_SYSTEM_SERVICE;
    number = g_serviceNumber[SERVICE_QUERY_INFORMATION_THREAD];
    if (number == SERVICE_UNKNOWN) return STATUS_INVALID_SYSTEM_SERVICE;
    return ((NT_QUERY_INFORMATION_THREAD)KeServiceDescriptorTable.ServiceTableBase[number])(
        threadHandle, threadInformationClass, threadInformation, threadInformationLength, returnLength);
}
