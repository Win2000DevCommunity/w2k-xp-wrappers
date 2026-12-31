/*============================================================================
 * exntos_exporttable.c -- the export table of a loaded kernel-mode module,
 *                         extended with new names in memory.
 *
 * WHAT A TABLE IS
 * ---------------
 * The kernel's loader reads a module's export directory through the module's
 * own PE header each time it binds a driver to it (MiResolveImageReferences,
 * MiSnapThunk: RtlImageDirectoryEntryToData, DataDirectory[EXPORT]), and so
 * does MmGetSystemRoutineAddress. A module gets new names by a complete new
 * directory -- every export it has, at its own ordinal and address, and the
 * new ones, the names sorted as the loader's binary search needs them -- and
 * by its header naming that one. Nothing on disk changes, and the module's
 * code and its original directory stay as they are.
 *
 * Every relative address in the directory counts from the module's base, as
 * in any export directory, and is computed as the loader adds it back: modulo
 * 2^32. A new routine's code lies in ExNtos.sys, outside the module, which is
 * no matter to the loader: base + RVA is the routine.
 *
 * An entry whose address lies inside the directory's own extent (the data
 * directory's Size) is a forwarder: the text "MODULE.Name" of another
 * module's routine. Neither Windows 2000's kernel nor its HAL has one, but
 * the driver libraries do (videoprt.sys forwards VideoPortZeroMemory to
 * NTOSKRNL.RtlZeroMemory). So the texts are copied right behind the new
 * directory, inside its extent, and their entries point there. Taken as a
 * routine, such a text was jumped into: a display driver calling
 * VideoPortZeroMemory stopped Windows 2000 with KMODE_EXCEPTION_NOT_HANDLED
 * at boot while the first build of the libraries' tables left the texts
 * behind.
 *
 * WHERE
 * -----
 * In the module's own image, where every export table is on Windows XP. The
 * loader would find one anywhere, but it is not the only reader: a driver
 * that runs on many versions of Windows looks up what is not everywhere by
 * itself, and may refuse a table outside the image as damaged. VirtualBox's
 * guest drivers do (VBoxGuest.sys 7.2 checks the directory, its three tables
 * and every name against SizeOfImage before it believes them; otherwise it
 * does not start, and with it no shared folder, no clipboard, no mouse
 * integration and no change of the screen's size): as long as the kernel's
 * new table lay in pool, the Guest Additions did not work with ExWrapper.
 *
 * The room is the module's relocation section. The kernel, the HAL and every
 * driver end with one (".reloc", IMAGE_SCN_MEM_DISCARDABLE): the fix-ups that
 * whoever loads the image applies when it does not get the address it was
 * linked for. They have been used, or were not needed, by the time the module
 * is in the loaded-module list, and nothing reads them again; Windows 2000
 * itself throws the section away. Of the kernel's 55 KB the new table takes
 * 18, of the HAL's 5 KB one.
 *
 * Windows 2000 throws it away at two moments, and the section is taken only
 * before (`relocationsInMemory`, the callers' knowledge):
 *   - for what the OS loader loaded -- the kernel, the HAL, the boot drivers
 *     and their libraries -- at the end of the kernel's start, when phase 1's
 *     thread becomes the zero page thread (MmZeroPageThread,
 *     MiFindInitializationCode: every section named INIT and every
 *     discardable one, of every module);
 *   - for a driver the kernel loads, once its DriverEntry has returned
 *     (MmFreeDriverInitialization: the discardable sections at its end).
 * Both go by the section headers in memory: with the discardable mark taken
 * off, the pages stay the module's, as those of any other section. After
 * those moments the section's addresses must not be touched: they are not
 * mapped any more or, where Windows 2000 maps the kernel and the HAL with
 * large pages, lead to pages that belong to somebody else by now.
 *
 * The mark goes from every discardable section at the image's end, not from
 * the last one alone. Sections of these modules are not aligned to pages, and
 * MiFindInitializationCode is careful with the page at a border only as long
 * as it knows that a section follows: it takes discardable sections that
 * follow each other for one range, and when the section after them is the
 * image's last, it counts that one as looked at and gives away the page they
 * end in as if nothing came behind. The HAL and most libraries have INIT, a
 * discardable .rsrc and .reloc in this order: with the mark off .reloc alone,
 * the page with the beginning of the new table was freed with .rsrc. The HAL's
 * table read as zeros a few seconds after the start, ndis.sys's was not mapped
 * any more. Without a marked section in front of it, there is no such range.
 * (INIT is thrown away all the same, for its name.)
 *
 * What the section holds is checked before a byte is written: it is the last
 * one, no other part of the image reaches into it, its pages are mapped, and
 * its contents are whole relocation blocks from beginning to end
 * (RelocationsAreWhole). The header's entry for the relocations is cleared
 * with them, as in an image that never had any: nobody takes a table of names
 * for fix-ups.
 *
 * A module whose section is gone (ExNtos.sys was started on a running system
 * -- by setup, before the restart it asks for) or too small for the table
 * gets it in nonpaged pool, as every module did at first: the loader does not
 * mind. Its extent is then the one the header has, so that a single word
 * changes in it under the eyes of a loader on another processor.
 *
 * WRITING
 * -------
 * A module's pages may be mapped read-only: they are written with the
 * processor's write protection lifted for the store alone
 * (ExnStoreIntoReadOnlyKernelWord, ExnCopyIntoReadOnlyKernelMemory). The
 * table is complete before the header names it; then the header's address
 * changes first and the extent second: in between, a loader on another
 * processor sees the new table with the old extent, and in that lie the
 * forwarders' texts and nothing else an entry could mean. A table that is
 * withdrawn goes the same way back.
 *============================================================================*/
#include "exntos_exporttable.h"

/*----------------------------------------------------------------------------
 * The parts of a PE header this file reads (winnt.h), at their x86 offsets.
 *--------------------------------------------------------------------------*/
#define IMAGE_DOS_SIGNATURE                 0x5A4D        /* "MZ"                          */
#define IMAGE_NT_SIGNATURE                  0x00004550UL  /* "PE\0\0"                      */
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC       0x010B
#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES    16
#define IMAGE_DIRECTORY_ENTRY_EXPORT        0
#define IMAGE_DIRECTORY_ENTRY_SECURITY      4             /* a file offset, not an RVA      */
#define IMAGE_DIRECTORY_ENTRY_BASERELOC     5
#define IMAGE_SCN_MEM_DISCARDABLE           0x02000000UL
#define SMALLEST_IMAGE                      0x200         /* bytes: no less can hold the headers */

#define DOS_HEADER_LFANEW                   0x3C          /* e_lfanew                      */
#define NT_HEADERS_NUMBER_OF_SECTIONS       0x06          /* FileHeader.NumberOfSections   */
#define NT_HEADERS_SIZE_OF_OPTIONAL_HEADER  0x14          /* FileHeader.SizeOfOptionalHeader */
#define NT_HEADERS_OPTIONAL_HEADER          0x18          /* OptionalHeader, .Magic first  */
#define NT_HEADERS_SIZE_OF_IMAGE            0x50          /* OptionalHeader.SizeOfImage    */
#define NT_HEADERS_NUMBER_OF_RVA_AND_SIZES  0x74          /* OptionalHeader.NumberOfRvaAndSizes */
#define NT_HEADERS_DATA_DIRECTORY           0x78          /* OptionalHeader.DataDirectory[] */

typedef struct _IMAGE_SECTION_HEADER {
    UCHAR   Name[8];
    ULONG   VirtualSize;
    ULONG   VirtualAddress;
    ULONG   SizeOfRawData;
    ULONG   PointerToRawData;
    ULONG   PointerToRelocations;
    ULONG   PointerToLinenumbers;
    USHORT  NumberOfRelocations;
    USHORT  NumberOfLinenumbers;
    ULONG   Characteristics;
} IMAGE_SECTION_HEADER;

typedef struct _IMAGE_BASE_RELOCATION {
    ULONG   VirtualAddress;             /* the page the block's fix-ups are in      */
    ULONG   SizeOfBlock;                /* with this head; the fix-ups are USHORTs  */
} IMAGE_BASE_RELOCATION;

#define PAGE_OFFSET_MASK        0xFFFUL
#define TABLE_ALIGNMENT         8UL             /* of the table's place in the image */
#define MOST_ORDINALS           0xFFFFUL        /* name ordinals are 16-bit */
#define EXPORTS_POOL_TAG        0x78456E45UL    /* "EnEx" (shown reversed in pool dumps) */

#define ROUND_UP(value, unit)   (((value) + (unit) - 1) & ~((unit) - 1))

/*----------------------------------------------------------------------------
 * Reading a module's table.
 *--------------------------------------------------------------------------*/
static ULONG AsciiLength(const char *text)
{
    ULONG length = 0;
    while (text[length] != '\0') length++;
    return length;
}

/* As MiSnapThunk's and MiFindExportedRoutineByName's binary searches
   compare. */
LONG ExnCompareExportNames(const char *left, const char *right)
{
    const UCHAR *a = (const UCHAR *)left, *b = (const UCHAR *)right;
    while (*a != 0 && *a == *b) { a++; b++; }
    return (LONG)*a - (LONG)*b;
}

static BOOLEAN RangeInImage(const EXN_MODULE_EXPORTS *module, ULONG rva, ULONG bytes)
{
    return rva < module->ImageSize && bytes <= module->ImageSize - rva;
}

BOOLEAN ExnOpenModuleExports(UCHAR *base, ULONG imageSize, EXN_MODULE_EXPORTS *module)
{
    ULONG ntHeaders;
    IMAGE_DATA_DIRECTORY *exportEntry;
    IMAGE_EXPORT_DIRECTORY *directory;

    memset(module, 0, sizeof(*module));
    module->Base = base;
    module->ImageSize = imageSize;
    if (base == NULL || imageSize < SMALLEST_IMAGE || *(USHORT *)base != IMAGE_DOS_SIGNATURE) return FALSE;
    ntHeaders = *(ULONG *)(base + DOS_HEADER_LFANEW);
    if (!RangeInImage(module, ntHeaders, NT_HEADERS_DATA_DIRECTORY + sizeof(IMAGE_DATA_DIRECTORY))) return FALSE;
    if (*(ULONG *)(base + ntHeaders) != IMAGE_NT_SIGNATURE ||
        *(USHORT *)(base + ntHeaders + NT_HEADERS_OPTIONAL_HEADER) != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return FALSE;
    if (*(ULONG *)(base + ntHeaders + NT_HEADERS_NUMBER_OF_RVA_AND_SIZES) <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return FALSE;

    exportEntry = (IMAGE_DATA_DIRECTORY *)(base + ntHeaders + NT_HEADERS_DATA_DIRECTORY);
    exportEntry += IMAGE_DIRECTORY_ENTRY_EXPORT;
    if (exportEntry->VirtualAddress == 0 ||
        !RangeInImage(module, exportEntry->VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY)))
        return FALSE;
    directory = (IMAGE_EXPORT_DIRECTORY *)(base + exportEntry->VirtualAddress);
    if (directory->NumberOfFunctions == 0 || directory->NumberOfFunctions > MOST_ORDINALS ||
        directory->NumberOfNames > directory->NumberOfFunctions ||
        !RangeInImage(module, directory->AddressOfFunctions, directory->NumberOfFunctions * sizeof(ULONG)) ||
        !RangeInImage(module, directory->AddressOfNames, directory->NumberOfNames * sizeof(ULONG)) ||
        !RangeInImage(module, directory->AddressOfNameOrdinals, directory->NumberOfNames * sizeof(USHORT)))
        return FALSE;

    module->NtHeaders = ntHeaders;
    module->DirectoryEntry = exportEntry;
    module->DirectoryRva = exportEntry->VirtualAddress;
    module->DirectorySize = exportEntry->Size;
    module->Directory = directory;
    module->Functions = (ULONG *)(base + directory->AddressOfFunctions);
    module->Names = (ULONG *)(base + directory->AddressOfNames);
    module->NameOrdinals = (USHORT *)(base + directory->AddressOfNameOrdinals);
    return TRUE;
}

/* The name of one of the module's exports (NULL when it lies outside the
   image). */
static const char *ExportNameAt(const EXN_MODULE_EXPORTS *module, ULONG index)
{
    ULONG rva = module->Names[index];
    return RangeInImage(module, rva, 1) ? (const char *)(module->Base + rva) : NULL;
}

/* The same binary search the loader runs. */
ULONG ExnFindModuleExport(const EXN_MODULE_EXPORTS *module, const char *name)
{
    LONG low = 0, high = (LONG)module->Directory->NumberOfNames - 1;
    while (low <= high) {
        LONG middle = (low + high) / 2;
        const char *candidate = ExportNameAt(module, (ULONG)middle);
        LONG order;
        if (candidate == NULL) return 0;
        order = ExnCompareExportNames(name, candidate);
        if (order == 0) {
            USHORT ordinal = module->NameOrdinals[middle];
            return ordinal < module->Directory->NumberOfFunctions ? module->Functions[ordinal] : 0;
        }
        if (order < 0) high = middle - 1; else low = middle + 1;
    }
    return 0;
}

BOOLEAN ExnIsForwardedExport(const EXN_MODULE_EXPORTS *module, ULONG rva)
{
    return rva >= module->DirectoryRva && rva - module->DirectoryRva < module->DirectorySize;
}

/* The length of the forwarder's text at `rva` with its NUL, or 0 when the
   entry is a routine (or a text without an end). */
static ULONG ForwarderBytes(const EXN_MODULE_EXPORTS *module, ULONG rva)
{
    ULONG length = 0;
    if (!ExnIsForwardedExport(module, rva)) return 0;
    while (ExnIsForwardedExport(module, rva + length) && RangeInImage(module, rva + length, 1)) {
        if (module->Base[rva + length] == 0) return length + 1;
        length++;
    }
    return 0;
}

/*----------------------------------------------------------------------------
 * The new table's parts, one behind the other. The ordinals come before the
 * names' addresses: whoever checks their extent as if they were 32-bit words
 * (VirtualBox's guest drivers) still finds it inside the table.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_TABLE_PLAN {
    ULONG NumberOfFunctions;
    ULONG NumberOfNames;
    ULONG ForwarderTexts;               /* offsets from the table's beginning, where the ...    */
    ULONG ForwarderTextsEnd;            /* ... IMAGE_EXPORT_DIRECTORY is                        */
    ULONG Functions;
    ULONG NameOrdinals;
    ULONG Names;
    ULONG NameTexts;                    /* the new names; the module's own stay where they are  */
    ULONG Bytes;
} EXN_TABLE_PLAN;

static BOOLEAN PlanTable(const EXN_MODULE_EXPORTS *module, const EXN_NEW_EXPORT *additions, ULONG additionCount,
                         EXN_TABLE_PLAN *plan)
{
    ULONG index;
    plan->NumberOfFunctions = module->Directory->NumberOfFunctions + additionCount;
    plan->NumberOfNames = module->Directory->NumberOfNames + additionCount;
    if (plan->NumberOfFunctions > MOST_ORDINALS) return FALSE;

    plan->ForwarderTexts = plan->ForwarderTextsEnd = sizeof(IMAGE_EXPORT_DIRECTORY);
    for (index = 0; index < module->Directory->NumberOfFunctions; index++)
        plan->ForwarderTextsEnd += ForwarderBytes(module, module->Functions[index]);
    plan->Functions = ROUND_UP(plan->ForwarderTextsEnd, sizeof(ULONG));
    plan->NameOrdinals = plan->Functions + plan->NumberOfFunctions * sizeof(ULONG);
    plan->Names = ROUND_UP(plan->NameOrdinals + plan->NumberOfNames * sizeof(USHORT), sizeof(ULONG));
    plan->NameTexts = plan->Names + plan->NumberOfNames * sizeof(ULONG);
    plan->Bytes = plan->NameTexts;
    for (index = 0; index < additionCount; index++) plan->Bytes += AsciiLength(additions[index].Name) + 1;
    return TRUE;
}

/* Writes the table into `block`, for a module that will find it at
   `tableRva`. */
static void BuildTable(const EXN_MODULE_EXPORTS *module, const EXN_NEW_EXPORT *additions, ULONG additionCount,
                       const EXN_TABLE_PLAN *plan, ULONG tableRva, UCHAR *block)
{
    const ULONG ownFunctions = module->Directory->NumberOfFunctions, ownNames = module->Directory->NumberOfNames;
    IMAGE_EXPORT_DIRECTORY *directory = (IMAGE_EXPORT_DIRECTORY *)block;
    ULONG *functions = (ULONG *)(block + plan->Functions), *names = (ULONG *)(block + plan->Names);
    USHORT *nameOrdinals = (USHORT *)(block + plan->NameOrdinals);
    ULONG textAt = plan->ForwarderTexts, index, ownIndex, addIndex, outIndex;

    memset(block, 0, plan->Bytes);

    /* The functions: the module's own at their ordinals (a forwarder at its
       copied text), the new ones after them -- a second name of a forwarded
       routine forwarded the same way. */
    for (index = 0; index < ownFunctions; index++) {
        ULONG rva = module->Functions[index], length = ForwarderBytes(module, rva);
        functions[index] = rva;
        if (length == 0) continue;
        memcpy(block + textAt, module->Base + rva, length);
        functions[index] = tableRva + textAt;
        textAt += length;
    }
    for (addIndex = 0; addIndex < additionCount; addIndex++) {
        ULONG rva = additions[addIndex].FunctionRva;
        if (ForwarderBytes(module, rva) != 0) {
            for (index = 0; index < ownFunctions && module->Functions[index] != rva; index++) {
            }
            if (index < ownFunctions) rva = functions[index];
        }
        functions[ownFunctions + addIndex] = rva;
    }

    /* The names: the two sorted lists merged. */
    textAt = plan->NameTexts;
    ownIndex = addIndex = 0;
    for (outIndex = 0; outIndex < plan->NumberOfNames; outIndex++) {
        const char *ownName = ownIndex < ownNames ? ExportNameAt(module, ownIndex) : NULL;
        BOOLEAN takeOwn = addIndex == additionCount ||
                          (ownName != NULL && ExnCompareExportNames(ownName, additions[addIndex].Name) < 0);
        if (takeOwn) {
            names[outIndex] = module->Names[ownIndex];
            nameOrdinals[outIndex] = module->NameOrdinals[ownIndex];
            ownIndex++;
        } else {
            ULONG length = AsciiLength(additions[addIndex].Name) + 1;
            memcpy(block + textAt, additions[addIndex].Name, length);
            names[outIndex] = tableRva + textAt;
            nameOrdinals[outIndex] = (USHORT)(ownFunctions + addIndex);
            textAt += length;
            addIndex++;
        }
    }

    /* The directory itself: the module's own, with the new counts and
       tables. */
    *directory = *module->Directory;
    directory->NumberOfFunctions = plan->NumberOfFunctions;
    directory->NumberOfNames = plan->NumberOfNames;
    directory->AddressOfFunctions = tableRva + plan->Functions;
    directory->AddressOfNames = tableRva + plan->Names;
    directory->AddressOfNameOrdinals = tableRva + plan->NameOrdinals;
}

/*----------------------------------------------------------------------------
 * The room in the module's image (see WHERE).
 *--------------------------------------------------------------------------*/
typedef struct _EXN_IMAGE_ROOM {
    ULONG                          TableRva;
    IMAGE_SECTION_HEADER          *Sections;                /* the image's section table   */
    ULONG                          SectionCount;            /* the last is the relocations' */
    volatile IMAGE_DATA_DIRECTORY *RelocationEntry;         /* DataDirectory[BASERELOC]    */
} EXN_IMAGE_ROOM;

/* Whether the module's relocations are, from beginning to end, the blocks a
   linker writes: a page of the image each, and its fix-ups. */
static BOOLEAN RelocationsAreWhole(const EXN_MODULE_EXPORTS *module, ULONG rva, ULONG bytes)
{
    while (bytes != 0) {
        const IMAGE_BASE_RELOCATION *block = (const IMAGE_BASE_RELOCATION *)(module->Base + rva);
        if (bytes < sizeof(IMAGE_BASE_RELOCATION) || block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            block->SizeOfBlock > bytes || (block->SizeOfBlock & (sizeof(ULONG) - 1)) != 0 ||
            (block->VirtualAddress & PAGE_OFFSET_MASK) != 0 || block->VirtualAddress >= module->ImageSize)
            return FALSE;
        rva += block->SizeOfBlock;
        bytes -= block->SizeOfBlock;
    }
    return TRUE;
}

/* Whether every page of a part of the image that is never paged out is
   mapped. */
static BOOLEAN PagesAreMapped(const EXN_MODULE_EXPORTS *module, ULONG rva, ULONG bytes)
{
    ULONG_PTR page = (ULONG_PTR)(module->Base + rva) & ~(ULONG_PTR)PAGE_OFFSET_MASK;
    const ULONG_PTR last = (ULONG_PTR)(module->Base + rva + bytes - 1);
    for (; page <= last; page += PAGE_OFFSET_MASK + 1)
        if (!MmIsAddressValid((PVOID)page)) return FALSE;
    return TRUE;
}

/* The module's relocation section, when it has `bytes` of room and holds
   nothing but the relocations. */
static BOOLEAN FindRoomInImage(const EXN_MODULE_EXPORTS *module, ULONG bytes, EXN_IMAGE_ROOM *room)
{
    UCHAR *headers = module->Base + module->NtHeaders;
    IMAGE_DATA_DIRECTORY *directories = (IMAGE_DATA_DIRECTORY *)(headers + NT_HEADERS_DATA_DIRECTORY), *relocations;
    ULONG sectionCount = *(USHORT *)(headers + NT_HEADERS_NUMBER_OF_SECTIONS);
    ULONG sectionTable = module->NtHeaders + NT_HEADERS_OPTIONAL_HEADER +
                         *(USHORT *)(headers + NT_HEADERS_SIZE_OF_OPTIONAL_HEADER);
    ULONG imageEnd = *(ULONG *)(headers + NT_HEADERS_SIZE_OF_IMAGE);
    IMAGE_SECTION_HEADER *sections, *last;
    ULONG index;

    if (*(ULONG *)(headers + NT_HEADERS_NUMBER_OF_RVA_AND_SIZES) != IMAGE_NUMBEROF_DIRECTORY_ENTRIES ||
        imageEnd > module->ImageSize || sectionCount == 0 ||
        !RangeInImage(module, sectionTable, sectionCount * sizeof(IMAGE_SECTION_HEADER)))
        return FALSE;
    sections = (IMAGE_SECTION_HEADER *)(module->Base + sectionTable);
    last = &sections[sectionCount - 1];
    relocations = &directories[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if ((last->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0 || relocations->Size == 0 ||
        relocations->VirtualAddress < last->VirtualAddress || relocations->VirtualAddress >= imageEnd ||
        relocations->Size > imageEnd - relocations->VirtualAddress ||
        (relocations->VirtualAddress & (sizeof(ULONG) - 1)) != 0)
        return FALSE;

    /* Nothing else of the image is there: no other section begins behind this
       one's beginning, no other directory ends behind it. */
    for (index = 0; index + 1 < sectionCount; index++)
        if (sections[index].VirtualAddress >= last->VirtualAddress) return FALSE;
    for (index = 0; index < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; index++) {
        if (index == IMAGE_DIRECTORY_ENTRY_BASERELOC || index == IMAGE_DIRECTORY_ENTRY_SECURITY) continue;
        if (directories[index].Size != 0 &&
            (directories[index].VirtualAddress >= last->VirtualAddress ||
             directories[index].Size > last->VirtualAddress - directories[index].VirtualAddress))
            return FALSE;
    }
    if (!PagesAreMapped(module, last->VirtualAddress, imageEnd - last->VirtualAddress) ||
        !RelocationsAreWhole(module, relocations->VirtualAddress, relocations->Size))
        return FALSE;

    room->TableRva = ROUND_UP(last->VirtualAddress, TABLE_ALIGNMENT);
    room->Sections = sections;
    room->SectionCount = sectionCount;
    room->RelocationEntry = relocations;
    return room->TableRva < imageEnd && bytes <= imageEnd - room->TableRva;
}

/*----------------------------------------------------------------------------
 * Putting the new table in place.
 *--------------------------------------------------------------------------*/

/* The module keeps its last sections: see WHERE. */
static void KeepSectionsAtImageEnd(const EXN_IMAGE_ROOM *room)
{
    ULONG index = room->SectionCount;
    while (index > 0 && (room->Sections[index - 1].Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
        index--;
        ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&room->Sections[index].Characteristics,
                                       room->Sections[index].Characteristics & ~IMAGE_SCN_MEM_DISCARDABLE);
    }
}

/* The table goes into the relocation section: the section is the module's to
   keep and its header entry cleared before the first byte changes. */
static void PlaceTableInImage(const EXN_MODULE_EXPORTS *module, const EXN_IMAGE_ROOM *room, const UCHAR *block,
                              ULONG bytes)
{
    KeepSectionsAtImageEnd(room);
    ExnStoreIntoReadOnlyKernelWord(&room->RelocationEntry->Size, 0);
    ExnStoreIntoReadOnlyKernelWord(&room->RelocationEntry->VirtualAddress, 0);
    ExnCopyIntoReadOnlyKernelMemory(module->Base + room->TableRva, block, bytes);
    ExnStoreIntoReadOnlyKernelWord(&module->DirectoryEntry->VirtualAddress, room->TableRva);
    ExnStoreIntoReadOnlyKernelWord(&module->DirectoryEntry->Size, bytes);
}

BOOLEAN ExnExtendModuleExports(const EXN_MODULE_EXPORTS *module, const EXN_NEW_EXPORT *additions, ULONG additionCount,
                               BOOLEAN relocationsInMemory, EXN_PUBLISHED_TABLE *published)
{
    EXN_TABLE_PLAN plan;
    EXN_IMAGE_ROOM room;
    BOOLEAN inImage;
    UCHAR *block;
    ULONG tableRva;

    if (additionCount == 0 || !PlanTable(module, additions, additionCount, &plan)) return FALSE;
    inImage = relocationsInMemory && FindRoomInImage(module, plan.Bytes, &room);

    /* In pool the extent stays the header's: a module whose forwarders' texts
       do not fit into it keeps its table. */
    if (!inImage && plan.ForwarderTextsEnd != plan.ForwarderTexts && plan.ForwarderTextsEnd > module->DirectorySize)
        return FALSE;

    /* The table's final place in pool, or the block it is written in before
       it is copied into the image. */
    block = (UCHAR *)ExAllocatePoolWithTag(inImage ? PAGED_POOL : NONPAGED_POOL, plan.Bytes, EXPORTS_POOL_TAG);
    if (block == NULL) return FALSE;
    tableRva = inImage ? room.TableRva : (ULONG)((ULONG_PTR)block - (ULONG_PTR)module->Base);
    BuildTable(module, additions, additionCount, &plan, tableRva, block);

    published->DirectoryEntry = module->DirectoryEntry;
    published->ModulesOwn.VirtualAddress = module->DirectoryRva;
    published->ModulesOwn.Size = module->DirectorySize;
    if (inImage) {
        PlaceTableInImage(module, &room, block, plan.Bytes);
        ExFreePool(block);
        published->PoolBlock = NULL;
    } else {
        /* The block stays as long as the module does. */
        ExnStoreIntoReadOnlyKernelWord(&module->DirectoryEntry->VirtualAddress, tableRva);
        published->PoolBlock = block;
    }
    return TRUE;
}

void ExnWithdrawModuleExports(EXN_PUBLISHED_TABLE *published)
{
    if (published->DirectoryEntry == NULL) return;
    ExnStoreIntoReadOnlyKernelWord(&published->DirectoryEntry->Size, published->ModulesOwn.Size);
    ExnStoreIntoReadOnlyKernelWord(&published->DirectoryEntry->VirtualAddress, published->ModulesOwn.VirtualAddress);
    if (published->PoolBlock != NULL) ExFreePool(published->PoolBlock);
    memset(published, 0, sizeof(*published));
}
