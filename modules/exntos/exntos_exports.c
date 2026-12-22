/*============================================================================
 * exntos_exports.c -- Windows XP's kernel exports for drivers built for
 *                     Windows XP: the names Windows XP's ntoskrnl.exe and
 *                     hal.dll export and Windows 2000's do not, published in
 *                     the running kernel's and HAL's own export tables.
 *
 * WHY
 * ---
 * A kernel driver names the kernel routines it calls in its import table
 * ("ntoskrnl.exe", "HAL.dll"), and the kernel's loader binds each name when
 * it loads the driver (MiResolveImageReferences / MiSnapThunk): one name the
 * kernel does not export, and the driver does not load at all
 * (STATUS_DRIVER_ENTRYPOINT_NOT_FOUND). Windows XP's HTTP driver, http.sys --
 * the kernel half of the HTTP Server API that WCF, the .NET Framework's
 * service registration and every HTTP Server API program use -- imports 25
 * routines Windows 2000 does not export: push locks, in-stack queued spin
 * locks, KeFlushQueuedDpcs, the kernel-mode WMI consumer routines, the IPv4
 * and IPv6 text routines, and a few smaller ones.
 *
 * WHAT IS PUBLISHED
 * -----------------
 * Each name in g_xpKernelExports below, with Windows XP's code for it in
 * ExNtos.sys (exntos_pushlock.c, exntos_queuedlock.c, exntos_xpkernel.c,
 * exntos_wmi.c, and modules/exntdll/exntdll_iptext.c -- the IPv4 / IPv6 text
 * routines, the same code in ntdll and in the kernel as on Windows XP), or,
 * where Windows XP's own export is a second name of a routine Windows 2000
 * already exports, that routine itself: PsGetCurrentProcess is
 * IoGetCurrentProcess and InterlockedPopEntrySList is
 * ExInterlockedPopEntrySList in Windows XP's kernel, one routine under two
 * names, and Windows 2000's routine of the first name does exactly what
 * Windows XP's does under both (its pop even keeps the kernel's page-fault
 * resumption, which only the kernel's own routine can have).
 *
 * A name the running module already exports is left to it ("native wins"):
 * a later Windows 2000 kernel that had one would keep its own.
 *
 * HOW
 * ---
 * The loader reads a module's export directory through the module's own PE
 * header each time it binds a driver to it (RtlImageDirectoryEntryToData,
 * DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]), and so does
 * MmGetSystemRoutineAddress. ExNtos.sys builds, for the kernel and for the
 * HAL, a complete export directory in nonpaged pool -- every export the
 * module has, at its own ordinal and address, and the new names, the name
 * table sorted as the loader's binary search needs it -- and points the
 * module's in-memory header at it. Nothing on disk changes, and the module's
 * own code and its original export directory stay as they are; only the
 * header's directory address (one aligned 32-bit word, written at once, so
 * a loader reading it on another processor sees the old directory or the new
 * one) moves. The directory's size is kept: the loader uses it only to tell
 * forwarded exports, which neither Windows 2000's kernel nor its HAL has, and
 * none of the new entries is one.
 *
 * Every relative address in the new directory is relative to the module's
 * base, as in any export directory; the pool block and ExNtos.sys both lie
 * above the kernel and the HAL, so each is a plain positive offset (checked
 * before anything is published).
 *
 * The header page of a module may be mapped read-only; the word is written
 * with the processor's write protection lifted for that one store, on one
 * processor, with interrupts off (CR0.WP), and the page touched first so
 * that the store cannot fault.
 *
 * Once published the entries must stay valid for every driver bound to them,
 * so the driver stays loaded until the restart (exntos.c,
 * ExnKeepLoadedUntilRestart) -- as the fast system calls already keep it.
 *
 * Runs once, from DriverEntry, at PASSIVE_LEVEL, before the service
 * controller starts any demand-start driver.
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * The PE structures this file reads (winnt.h), at their x86 offsets.
 *--------------------------------------------------------------------------*/
#define IMAGE_DOS_SIGNATURE                 0x5A4D        /* "MZ"                   */
#define IMAGE_NT_SIGNATURE                  0x00004550UL  /* "PE\0\0"               */
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC       0x010B
#define IMAGE_DIRECTORY_ENTRY_EXPORT        0

#define DOS_HEADER_LFANEW                   0x3C          /* e_lfanew               */
#define NT_HEADERS_OPTIONAL_MAGIC           0x18          /* OptionalHeader.Magic   */
#define NT_HEADERS_SIZE_OF_IMAGE            0x50          /* OptionalHeader.SizeOfImage */
#define NT_HEADERS_NUMBER_OF_RVA_AND_SIZES  0x74          /* OptionalHeader.NumberOfRvaAndSizes */
#define NT_HEADERS_DATA_DIRECTORY           0x78          /* OptionalHeader.DataDirectory[] */

typedef struct _IMAGE_DATA_DIRECTORY {
    ULONG VirtualAddress;
    ULONG Size;
} IMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_EXPORT_DIRECTORY {
    ULONG   Characteristics;
    ULONG   TimeDateStamp;
    USHORT  MajorVersion;
    USHORT  MinorVersion;
    ULONG   Name;                       /* RVA of the module's name               */
    ULONG   Base;                       /* the first ordinal                      */
    ULONG   NumberOfFunctions;
    ULONG   NumberOfNames;
    ULONG   AddressOfFunctions;         /* RVA of ULONG[NumberOfFunctions]        */
    ULONG   AddressOfNames;             /* RVA of ULONG[NumberOfNames], sorted    */
    ULONG   AddressOfNameOrdinals;      /* RVA of USHORT[NumberOfNames]           */
} IMAGE_EXPORT_DIRECTORY;

/*----------------------------------------------------------------------------
 * The loaded modules (ZwQuerySystemInformation class 11,
 * SystemModuleInformation): the kernel first, the HAL second -- the order in
 * which the OS loader loads them, on Windows 2000 as on Windows XP.
 *--------------------------------------------------------------------------*/
#define SYSTEM_MODULE_INFORMATION_CLASS     11

typedef struct _EXN_SYSTEM_MODULE {
    HANDLE  Section;
    PVOID   MappedBase;
    PVOID   ImageBase;
    ULONG   ImageSize;
    ULONG   Flags;
    USHORT  LoadOrderIndex;
    USHORT  InitOrderIndex;
    USHORT  LoadCount;
    USHORT  OffsetToFileName;
    UCHAR   FullPathName[256];
} EXN_SYSTEM_MODULE;

typedef struct _EXN_SYSTEM_MODULES {
    ULONG             NumberOfModules;
    EXN_SYSTEM_MODULE Modules[1];
} EXN_SYSTEM_MODULES;

#define KERNEL_MODULE_INDEX     0
#define HAL_MODULE_INDEX        1

/* A routine each module certainly exports: how this file knows the two
   modules it found are the kernel and the HAL. */
#define KERNEL_WITNESS_EXPORT   "KeSetEvent"
#define HAL_WITNESS_EXPORT      "KfRaiseIrql"

#define EXPORTS_POOL_TAG        0x78456E45UL    /* "EnEx" (shown reversed in pool dumps) */
#define CR0_WRITE_PROTECT       0x00010000UL    /* CR0.WP */

/*----------------------------------------------------------------------------
 * Windows XP's routines Windows 2000 lacks, and where each comes from.
 *--------------------------------------------------------------------------*/
typedef enum _EXN_EXPORT_MODULE {
    EXN_EXPORT_FROM_KERNEL,             /* ntoskrnl.exe */
    EXN_EXPORT_FROM_HAL                 /* hal.dll      */
} EXN_EXPORT_MODULE;

typedef struct _EXN_XP_EXPORT {
    EXN_EXPORT_MODULE Module;
    const char       *Name;             /* the name as Windows XP's module exports it      */
    PVOID             Routine;          /* ExNtos.sys's code for it, or NULL for a second   */
    const char       *SameRoutineAs;    /* name of the module's own routine (NULL if none)  */
} EXN_XP_EXPORT;

static const EXN_XP_EXPORT g_xpKernelExports[] = {
    /* Push locks (exntos_pushlock.c). */
    { EXN_EXPORT_FROM_KERNEL, "ExfAcquirePushLockExclusive",  (PVOID)ExnAcquirePushLockExclusive, NULL },
    { EXN_EXPORT_FROM_KERNEL, "ExfAcquirePushLockShared",     (PVOID)ExnAcquirePushLockShared,    NULL },
    { EXN_EXPORT_FROM_KERNEL, "ExfReleasePushLock",           (PVOID)ExnReleasePushLock,          NULL },
    /* In-stack queued spin locks (exntos_queuedlock.c): the HAL raises and
       lowers the IRQL, the kernel's pair is for callers at DISPATCH_LEVEL. */
    { EXN_EXPORT_FROM_HAL,    "KeAcquireInStackQueuedSpinLock",             (PVOID)ExnAcquireInStackQueuedSpinLock,           NULL },
    { EXN_EXPORT_FROM_HAL,    "KeReleaseInStackQueuedSpinLock",             (PVOID)ExnReleaseInStackQueuedSpinLock,           NULL },
    { EXN_EXPORT_FROM_KERNEL, "KeAcquireInStackQueuedSpinLockAtDpcLevel",   (PVOID)ExnAcquireInStackQueuedSpinLockAtDpcLevel, NULL },
    { EXN_EXPORT_FROM_KERNEL, "KeReleaseInStackQueuedSpinLockFromDpcLevel", (PVOID)ExnReleaseInStackQueuedSpinLockFromDpcLevel, NULL },
    /* Processors, quotas, interlocked operations (exntos_xpkernel.c). */
    { EXN_EXPORT_FROM_KERNEL, "KeFlushQueuedDpcs",                    (PVOID)ExnFlushQueuedDpcs,                  NULL },
    { EXN_EXPORT_FROM_KERNEL, "KeGetRecommendedSharedDataAlignment",  (PVOID)ExnGetRecommendedSharedDataAlignment, NULL },
    { EXN_EXPORT_FROM_KERNEL, "PsChargeProcessPoolQuota",             (PVOID)ExnChargeProcessPoolQuota,           NULL },
    { EXN_EXPORT_FROM_KERNEL, "ExfInterlockedCompareExchange64",      (PVOID)ExnInterlockedCompareExchange64,     NULL },
    { EXN_EXPORT_FROM_KERNEL, "InterlockedPushEntrySList",            (PVOID)ExnInterlockedPushEntrySList,        NULL },
    { EXN_EXPORT_FROM_KERNEL, "_aulldvrm",                            (PVOID)ExnUnsignedDivideWithRemainder64,    NULL },
    /* Second names of Windows 2000's own routines (see the top of this file). */
    { EXN_EXPORT_FROM_KERNEL, "InterlockedPopEntrySList", NULL, "ExInterlockedPopEntrySList" },
    { EXN_EXPORT_FROM_KERNEL, "PsGetCurrentProcess",      NULL, "IoGetCurrentProcess" },
    { EXN_EXPORT_FROM_KERNEL, "PsGetCurrentThread",       NULL, "KeGetCurrentThread" },
    /* The kernel-mode WMI consumer routines (exntos_wmi.c). */
    { EXN_EXPORT_FROM_KERNEL, "IoWMIOpenBlock",               (PVOID)ExnWmiOpenBlock,               NULL },
    { EXN_EXPORT_FROM_KERNEL, "IoWMIQueryAllData",            (PVOID)ExnWmiQueryAllData,            NULL },
    { EXN_EXPORT_FROM_KERNEL, "IoWMISetNotificationCallback", (PVOID)ExnWmiSetNotificationCallback, NULL },
    /* The sixteen IPv4 / IPv6 text routines: the very code ExNtdll exports
       for ntdll (modules/exntdll/exntdll_iptext.c, built into this driver
       too) -- Windows XP's ntdll and kernel have one source for them. */
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4StringToAddressA",   (PVOID)ExNtdllRtlIpv4StringToAddressA,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4StringToAddressW",   (PVOID)ExNtdllRtlIpv4StringToAddressW,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4StringToAddressExA", (PVOID)ExNtdllRtlIpv4StringToAddressExA, NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4StringToAddressExW", (PVOID)ExNtdllRtlIpv4StringToAddressExW, NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6StringToAddressA",   (PVOID)ExNtdllRtlIpv6StringToAddressA,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6StringToAddressW",   (PVOID)ExNtdllRtlIpv6StringToAddressW,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6StringToAddressExA", (PVOID)ExNtdllRtlIpv6StringToAddressExA, NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6StringToAddressExW", (PVOID)ExNtdllRtlIpv6StringToAddressExW, NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4AddressToStringA",   (PVOID)ExNtdllRtlIpv4AddressToStringA,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4AddressToStringW",   (PVOID)ExNtdllRtlIpv4AddressToStringW,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4AddressToStringExA", (PVOID)ExNtdllRtlIpv4AddressToStringExA, NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv4AddressToStringExW", (PVOID)ExNtdllRtlIpv4AddressToStringExW, NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6AddressToStringA",   (PVOID)ExNtdllRtlIpv6AddressToStringA,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6AddressToStringW",   (PVOID)ExNtdllRtlIpv6AddressToStringW,   NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6AddressToStringExA", (PVOID)ExNtdllRtlIpv6AddressToStringExA, NULL },
    { EXN_EXPORT_FROM_KERNEL, "RtlIpv6AddressToStringExW", (PVOID)ExNtdllRtlIpv6AddressToStringExW, NULL },
};

#define XP_KERNEL_EXPORT_COUNT  (sizeof(g_xpKernelExports) / sizeof(g_xpKernelExports[0]))

/* What the start published, for ExnKernelExportsPublished and the test. */
static ULONG g_publishedExportCount;

/*----------------------------------------------------------------------------
 * Small helpers (the kernel's C runtime has strcmp, but this driver links
 * none of it beyond memcpy / memset).
 *--------------------------------------------------------------------------*/
static ULONG AsciiLength(const char *text)
{
    ULONG length = 0;
    while (text[length] != '\0') length++;
    return length;
}

/* The loader's order of export names: byte by byte, unsigned, as
   MiSnapThunk's and MiFindExportedRoutineByName's binary searches compare. */
static LONG CompareExportNames(const char *left, const char *right)
{
    const UCHAR *a = (const UCHAR *)left, *b = (const UCHAR *)right;
    while (*a != 0 && *a == *b) { a++; b++; }
    return (LONG)*a - (LONG)*b;
}

/*----------------------------------------------------------------------------
 * One module's view: its base, size and export directory, checked to lie
 * inside the image before anything is read through it.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_MODULE_EXPORTS {
    UCHAR                  *Base;
    ULONG                   ImageSize;
    volatile ULONG         *DirectoryAddressWord;   /* DataDirectory[EXPORT].VirtualAddress in the header */
    IMAGE_EXPORT_DIRECTORY *Directory;
    ULONG                  *Functions;
    ULONG                  *Names;
    USHORT                 *NameOrdinals;
} EXN_MODULE_EXPORTS;

static BOOLEAN RangeInImage(const EXN_MODULE_EXPORTS *module, ULONG rva, ULONG bytes)
{
    return rva < module->ImageSize && bytes <= module->ImageSize - rva;
}

static BOOLEAN OpenModuleExports(UCHAR *base, ULONG imageSize, EXN_MODULE_EXPORTS *module)
{
    ULONG ntHeaders, numberOfDirectories;
    IMAGE_DATA_DIRECTORY *exportEntry;
    IMAGE_EXPORT_DIRECTORY *directory;

    memset(module, 0, sizeof(*module));
    module->Base = base;
    module->ImageSize = imageSize;
    if (base == NULL || imageSize < 0x200 || *(USHORT *)base != IMAGE_DOS_SIGNATURE) return FALSE;
    ntHeaders = *(ULONG *)(base + DOS_HEADER_LFANEW);
    if (!RangeInImage(module, ntHeaders, NT_HEADERS_DATA_DIRECTORY + sizeof(IMAGE_DATA_DIRECTORY))) return FALSE;
    if (*(ULONG *)(base + ntHeaders) != IMAGE_NT_SIGNATURE ||
        *(USHORT *)(base + ntHeaders + NT_HEADERS_OPTIONAL_MAGIC) != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return FALSE;
    numberOfDirectories = *(ULONG *)(base + ntHeaders + NT_HEADERS_NUMBER_OF_RVA_AND_SIZES);
    if (numberOfDirectories <= IMAGE_DIRECTORY_ENTRY_EXPORT) return FALSE;

    exportEntry = (IMAGE_DATA_DIRECTORY *)(base + ntHeaders + NT_HEADERS_DATA_DIRECTORY);
    if (exportEntry->VirtualAddress == 0 ||
        !RangeInImage(module, exportEntry->VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY)))
        return FALSE;
    directory = (IMAGE_EXPORT_DIRECTORY *)(base + exportEntry->VirtualAddress);
    if (directory->NumberOfFunctions == 0 || directory->NumberOfFunctions > 0xFFFF ||
        directory->NumberOfNames > directory->NumberOfFunctions ||
        !RangeInImage(module, directory->AddressOfFunctions, directory->NumberOfFunctions * sizeof(ULONG)) ||
        !RangeInImage(module, directory->AddressOfNames, directory->NumberOfNames * sizeof(ULONG)) ||
        !RangeInImage(module, directory->AddressOfNameOrdinals, directory->NumberOfNames * sizeof(USHORT)))
        return FALSE;

    module->DirectoryAddressWord = &exportEntry->VirtualAddress;
    module->Directory = directory;
    module->Functions = (ULONG *)(base + directory->AddressOfFunctions);
    module->Names = (ULONG *)(base + directory->AddressOfNames);
    module->NameOrdinals = (USHORT *)(base + directory->AddressOfNameOrdinals);
    return TRUE;
}

/* The name of one of the module's own exports (NULL when its name lies
   outside the image). */
static const char *ExportNameAt(const EXN_MODULE_EXPORTS *module, ULONG index)
{
    ULONG rva = module->Names[index];
    return RangeInImage(module, rva, 1) ? (const char *)(module->Base + rva) : NULL;
}

/* The function RVA of the module's own export `name`, or 0 when it has none
   -- the same binary search the loader runs. */
static ULONG FindModuleExport(const EXN_MODULE_EXPORTS *module, const char *name)
{
    LONG low = 0, high = (LONG)module->Directory->NumberOfNames - 1;
    while (low <= high) {
        LONG middle = (low + high) / 2;
        const char *candidate = ExportNameAt(module, (ULONG)middle);
        LONG order;
        if (candidate == NULL) return 0;
        order = CompareExportNames(name, candidate);
        if (order == 0) {
            USHORT ordinal = module->NameOrdinals[middle];
            return ordinal < module->Directory->NumberOfFunctions ? module->Functions[ordinal] : 0;
        }
        if (order < 0) high = middle - 1; else low = middle + 1;
    }
    return 0;
}

/*----------------------------------------------------------------------------
 * Writing the header's directory word.
 *--------------------------------------------------------------------------*/
static ULONG ReadControlRegister0(void)
{
    ULONG value;
    __asm__ __volatile__("movl %%cr0, %0" : "=r"(value));
    return value;
}

static void WriteControlRegister0(ULONG value)
{
    __asm__ __volatile__("movl %0, %%cr0" : : "r"(value) : "memory");
}

/* One aligned 32-bit store into a page that may be mapped read-only: the
   page is touched first (a resident kernel image page, but the store must not
   be the access that finds out), then, with interrupts off on this processor,
   CR0.WP is cleared for the store and set again. */
static void StoreIntoReadOnlyKernelWord(volatile ULONG *word, ULONG value)
{
    ULONG flags, controlRegister0;
    (void)*word;
    __asm__ __volatile__("pushfl\n\tpopl %0\n\tcli" : "=r"(flags) : : "memory");
    controlRegister0 = ReadControlRegister0();
    WriteControlRegister0(controlRegister0 & ~CR0_WRITE_PROTECT);
    *word = value;
    WriteControlRegister0(controlRegister0);
    __asm__ __volatile__("pushl %0\n\tpopfl" : : "r"(flags) : "memory", "cc");
}

/*----------------------------------------------------------------------------
 * One module: the new entries, the merged directory, the header word.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_NEW_EXPORT {
    const char *Name;
    ULONG       FunctionRva;
} EXN_NEW_EXPORT;

/* Publish the entries of g_xpKernelExports that belong to `which` in
   `module`. Returns how many names were added (0 also when the module
   already has every one of them). */
static ULONG PublishModuleExports(EXN_MODULE_EXPORTS *module, EXN_EXPORT_MODULE which)
{
    EXN_NEW_EXPORT additions[XP_KERNEL_EXPORT_COUNT];
    ULONG additionCount = 0, nameBytes = 0, index;
    ULONG oldFunctions, oldNames, newFunctions, newNames, blockBytes;
    UCHAR *block, *cursor;
    IMAGE_EXPORT_DIRECTORY *newDirectory;
    ULONG *newFunctionTable, *newNameTable;
    USHORT *newOrdinalTable;
    char *nameStrings;
    ULONG oldIndex, addIndex, outIndex;

    /* The entries this module gets, in ascending name order (insertion sort:
       a few dozen at most). */
    for (index = 0; index < XP_KERNEL_EXPORT_COUNT; index++) {
        const EXN_XP_EXPORT *entry = &g_xpKernelExports[index];
        ULONG functionRva, position;
        if (entry->Module != which) continue;
        if (FindModuleExport(module, entry->Name) != 0) continue;          /* native wins */
        if (entry->Routine != NULL) {
            if ((ULONG_PTR)entry->Routine <= (ULONG_PTR)module->Base) continue;
            functionRva = (ULONG)((ULONG_PTR)entry->Routine - (ULONG_PTR)module->Base);
        } else {
            functionRva = FindModuleExport(module, entry->SameRoutineAs);
            if (functionRva == 0) continue;                                /* nothing to name twice */
        }
        position = additionCount;
        while (position > 0 && CompareExportNames(entry->Name, additions[position - 1].Name) < 0) {
            additions[position] = additions[position - 1];
            position--;
        }
        additions[position].Name = entry->Name;
        additions[position].FunctionRva = functionRva;
        additionCount++;
        nameBytes += AsciiLength(entry->Name) + 1;
    }
    if (additionCount == 0) return 0;

    oldFunctions = module->Directory->NumberOfFunctions;
    oldNames = module->Directory->NumberOfNames;
    newFunctions = oldFunctions + additionCount;
    newNames = oldNames + additionCount;
    if (newFunctions > 0xFFFF) return 0;                                   /* ordinals are 16-bit */

    blockBytes = sizeof(IMAGE_EXPORT_DIRECTORY) + newFunctions * sizeof(ULONG) + newNames * sizeof(ULONG) +
                 newNames * sizeof(USHORT) + nameBytes;
    block = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, blockBytes, EXPORTS_POOL_TAG);
    if (block == NULL) return 0;
    if ((ULONG_PTR)block <= (ULONG_PTR)module->Base) {                     /* no positive RVA possible */
        ExFreePool(block);
        return 0;
    }

    cursor = block;
    newDirectory = (IMAGE_EXPORT_DIRECTORY *)cursor;      cursor += sizeof(IMAGE_EXPORT_DIRECTORY);
    newFunctionTable = (ULONG *)cursor;                    cursor += newFunctions * sizeof(ULONG);
    newNameTable = (ULONG *)cursor;                        cursor += newNames * sizeof(ULONG);
    newOrdinalTable = (USHORT *)cursor;                    cursor += newNames * sizeof(USHORT);
    nameStrings = (char *)cursor;

#define BLOCK_RVA(pointer) ((ULONG)((ULONG_PTR)(pointer) - (ULONG_PTR)module->Base))

    /* The functions: every original one at its own ordinal, the new ones
       after them. */
    memcpy(newFunctionTable, module->Functions, oldFunctions * sizeof(ULONG));
    for (addIndex = 0; addIndex < additionCount; addIndex++)
        newFunctionTable[oldFunctions + addIndex] = additions[addIndex].FunctionRva;

    /* The names: the two sorted lists merged. */
    oldIndex = addIndex = outIndex = 0;
    while (oldIndex < oldNames || addIndex < additionCount) {
        BOOLEAN takeOld;
        if (addIndex == additionCount) takeOld = TRUE;
        else if (oldIndex == oldNames) takeOld = FALSE;
        else {
            const char *oldName = ExportNameAt(module, oldIndex);
            takeOld = oldName != NULL && CompareExportNames(oldName, additions[addIndex].Name) < 0;
        }
        if (takeOld) {
            newNameTable[outIndex] = module->Names[oldIndex];
            newOrdinalTable[outIndex] = module->NameOrdinals[oldIndex];
            oldIndex++;
        } else {
            ULONG length = AsciiLength(additions[addIndex].Name) + 1;
            memcpy(nameStrings, additions[addIndex].Name, length);
            newNameTable[outIndex] = BLOCK_RVA(nameStrings);
            newOrdinalTable[outIndex] = (USHORT)(oldFunctions + addIndex);
            nameStrings += length;
            addIndex++;
        }
        outIndex++;
    }

    /* The directory itself: the module's own, with the new counts and
       tables. */
    *newDirectory = *module->Directory;
    newDirectory->NumberOfFunctions = newFunctions;
    newDirectory->NumberOfNames = newNames;
    newDirectory->AddressOfFunctions = BLOCK_RVA(newFunctionTable);
    newDirectory->AddressOfNames = BLOCK_RVA(newNameTable);
    newDirectory->AddressOfNameOrdinals = BLOCK_RVA(newOrdinalTable);

    /* From here on the loader binds drivers through the new directory. The
       block is never freed. */
    StoreIntoReadOnlyKernelWord(module->DirectoryAddressWord, BLOCK_RVA(newDirectory));
#undef BLOCK_RVA
    return additionCount;
}

/*----------------------------------------------------------------------------
 * The kernel and the HAL.
 *--------------------------------------------------------------------------*/
static EXN_SYSTEM_MODULES *TakeModuleList(void)
{
    ULONG bytes = 0x2000, needed = 0;
    for (;;) {
        EXN_SYSTEM_MODULES *list = (EXN_SYSTEM_MODULES *)ExAllocatePoolWithTag(PAGED_POOL, bytes, EXPORTS_POOL_TAG);
        NTSTATUS status;
        if (list == NULL) return NULL;
        status = ZwQuerySystemInformation(SYSTEM_MODULE_INFORMATION_CLASS, list, bytes, &needed);
        if (NT_SUCCESS(status)) return list;
        ExFreePool(list);
        if (status != STATUS_INFO_LENGTH_MISMATCH || bytes >= 0x100000) return NULL;
        bytes = needed > bytes ? needed + 0x400 : bytes * 2;
    }
}

void ExnPublishKernelExports(void)
{
    EXN_SYSTEM_MODULES *list = TakeModuleList();
    EXN_MODULE_EXPORTS kernel, hal;
    BOOLEAN haveKernel, haveHal;

    if (list == NULL) return;
    haveKernel = list->NumberOfModules > KERNEL_MODULE_INDEX &&
                 OpenModuleExports((UCHAR *)list->Modules[KERNEL_MODULE_INDEX].ImageBase,
                                   list->Modules[KERNEL_MODULE_INDEX].ImageSize, &kernel) &&
                 FindModuleExport(&kernel, KERNEL_WITNESS_EXPORT) != 0;
    haveHal = list->NumberOfModules > HAL_MODULE_INDEX &&
              OpenModuleExports((UCHAR *)list->Modules[HAL_MODULE_INDEX].ImageBase,
                                list->Modules[HAL_MODULE_INDEX].ImageSize, &hal) &&
              FindModuleExport(&hal, HAL_WITNESS_EXPORT) != 0;
    ExFreePool(list);

    /* Both or neither: a driver built for Windows XP that finds only half of
       what it imports still does not load, and nothing would be gained. */
    if (!haveKernel || !haveHal) return;
    g_publishedExportCount = PublishModuleExports(&kernel, EXN_EXPORT_FROM_KERNEL);
    g_publishedExportCount += PublishModuleExports(&hal, EXN_EXPORT_FROM_HAL);
    if (g_publishedExportCount != 0) ExnKeepLoadedUntilRestart();
}

ULONG ExnKernelExportsPublished(void)
{
    return g_publishedExportCount;
}
