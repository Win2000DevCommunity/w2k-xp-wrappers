/*============================================================================
 * exntos_codecheck.c -- reading a loaded module's own code, for the parts
 *                       that work with structures Windows 2000 keeps to
 *                       itself.
 *
 * WHY
 * ---
 * Several of Windows XP's routines have to work on what a Windows 2000
 * driver library keeps in private structures (ndis.sys's open blocks,
 * videoprt.sys's device extension, hidclass.sys's collections). Where a
 * field lies is known from reading Windows 2000's code -- of one build. A
 * part must not trust that the running library is that build: a language
 * version, a hotfix or another vendor's package may have replaced it. So,
 * before its names are published, each part looks in the running library's
 * code for the very instructions that use each field it needs, and finds
 * the library's internal routines it calls by following those instructions.
 * What does not match is not used: the names that would need it are
 * withheld, and a driver importing them does not load, exactly as on plain
 * Windows 2000.
 *
 * WHAT IS HERE
 * ------------
 *   ExnImageRangeIsResident  whether some bytes of a loaded image can be
 *                            read: inside one of its sections that the
 *                            kernel keeps
 *   ExnFindSequence          where an instruction sequence is in a routine
 *   ExnCallTarget            the routine a call instruction there calls
 *   ExnFindCalledRoutine     the routine, of all those a routine calls,
 *                            that a given test recognizes
 *
 * All of it runs at PASSIVE_LEVEL -- from DriverEntry or from the kernel's
 * load-image notification -- so a pageable section of the image may be read
 * like any other.
 *============================================================================*/
#include "exntos.h"

/* The PE headers this file reads in an image in memory (winnt.h). */
#define IMAGE_DOS_SIGNATURE_VALUE       0x5A4D          /* "MZ"     */
#define IMAGE_NT_SIGNATURE_VALUE        0x00004550UL    /* "PE\0\0" */
#define DOS_HEADER_LFANEW               0x3C
#define NT_FILE_NUMBER_OF_SECTIONS      0x06            /* from the NT headers on */
#define NT_FILE_SIZE_OF_OPTIONAL_HEADER 0x14
#define NT_OPTIONAL_HEADER              0x18
#define SECTION_HEADER_BYTES            40
#define SECTION_VIRTUAL_SIZE            0x08
#define SECTION_VIRTUAL_ADDRESS         0x0C
#define SECTION_CHARACTERISTICS         0x24
/* A discardable section (a driver's INIT, its relocations): the kernel frees
   its pages once the driver's DriverEntry has returned. */
#define SECTION_MEMORY_DISCARDABLE      0x02000000UL
/* The NT headers and the section table of every driver image lie in its
   first page, which stays mapped for the image's life. A small driver's whole
   image may be smaller than that page. */
#define IMAGE_HEADERS_PAGE_BYTES        0x1000
#define IMAGE_SMALLEST_BYTES            0x200

#define CALL_RELATIVE_OPCODE            0xE8
#define CALL_RELATIVE_BYTES             5

/* The end (an RVA) of the section that holds `rva` and that the kernel keeps
   mapped -- not discardable --, or 0 when no such section does. A driver
   whose DriverEntry has run no longer has its discardable sections -- the
   kernel freed their pages (MmFreeDriverInitialization) -- and reading one
   is a page fault in nonpaged memory, a stop (0x50). Many drivers keep their
   import descriptors in INIT: ExNtos.sys started by Setup on a running
   VirtualBox machine read VBoxGuest.sys's that way and stopped Windows with
   PAGE_FAULT_IN_NONPAGED_AREA (DEFERRED_LOWLEVEL.md B42). At boot, ExNtos.sys
   starts before the drivers it would read have run, which is why the boot
   never showed it. */
static ULONG ResidentSectionEnd(const UCHAR *base, ULONG imageSize, ULONG rva)
{
    ULONG headersEnd = imageSize < IMAGE_HEADERS_PAGE_BYTES ? imageSize : IMAGE_HEADERS_PAGE_BYTES;
    ULONG ntHeaders, sections, sectionCount, index;

    if (base == NULL || imageSize < IMAGE_SMALLEST_BYTES || rva >= imageSize ||
        *(const USHORT *)base != IMAGE_DOS_SIGNATURE_VALUE) return 0;
    ntHeaders = *(const ULONG *)(base + DOS_HEADER_LFANEW);
    if (ntHeaders > headersEnd - NT_OPTIONAL_HEADER ||
        *(const ULONG *)(base + ntHeaders) != IMAGE_NT_SIGNATURE_VALUE) return 0;
    sectionCount = *(const USHORT *)(base + ntHeaders + NT_FILE_NUMBER_OF_SECTIONS);
    sections = ntHeaders + NT_OPTIONAL_HEADER + *(const USHORT *)(base + ntHeaders + NT_FILE_SIZE_OF_OPTIONAL_HEADER);
    if (sections > headersEnd || sectionCount > (headersEnd - sections) / SECTION_HEADER_BYTES)
        return 0;                                           /* a section table this file does not read */
    for (index = 0; index < sectionCount; index++) {
        const UCHAR *section = base + sections + index * SECTION_HEADER_BYTES;
        ULONG start = *(const ULONG *)(section + SECTION_VIRTUAL_ADDRESS);
        ULONG size = *(const ULONG *)(section + SECTION_VIRTUAL_SIZE);
        if (rva < start || rva - start >= size) continue;
        if (*(const ULONG *)(section + SECTION_CHARACTERISTICS) & SECTION_MEMORY_DISCARDABLE) return 0;
        if (start > imageSize || size > imageSize - start) return 0;
        return start + size;
    }
    return 0;                                               /* in no section: the headers, or padding */
}

BOOLEAN ExnImageRangeIsResident(const UCHAR *base, ULONG imageSize, ULONG rva, ULONG length)
{
    ULONG end = ResidentSectionEnd(base, imageSize, rva);
    return end != 0 && length <= end - rva;
}

/* How many of the `length` bytes at `code` can be read: `code` lies in the
   image, in a section the kernel keeps, and the bytes end with it. */
static ULONG ReadableCodeBytes(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length)
{
    ULONG rva, end;
    if (code == NULL || code < image->Base || (ULONG)(code - image->Base) >= image->Size) return 0;
    rva = (ULONG)(code - image->Base);
    end = ResidentSectionEnd(image->Base, image->Size, rva);
    if (end == 0) return 0;
    return length < end - rva ? length : end - rva;
}

LONG ExnFindSequence(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length, const USHORT *sequence,
                     ULONG sequenceLength)
{
    ULONG readable = ReadableCodeBytes(image, code, length), offset, index;
    for (offset = 0; offset + sequenceLength <= readable; offset++) {
        for (index = 0; index < sequenceLength; index++)
            if (sequence[index] != EXN_ANY_BYTE && code[offset + index] != (UCHAR)sequence[index]) break;
        if (index == sequenceLength) return (LONG)offset;
    }
    return EXN_SEQUENCE_NOT_FOUND;
}

const UCHAR *ExnCallTarget(const EXN_CODE_IMAGE *image, const UCHAR *call)
{
    const UCHAR *target;
    if (ReadableCodeBytes(image, call, CALL_RELATIVE_BYTES) != CALL_RELATIVE_BYTES || *call != CALL_RELATIVE_OPCODE)
        return NULL;
    target = call + CALL_RELATIVE_BYTES + *(const LONG *)(call + 1);
    return ReadableCodeBytes(image, target, 1) != 0 ? target : NULL;
}

const UCHAR *ExnFindCalledRoutine(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length,
                                  EXN_ROUTINE_TEST isWanted)
{
    ULONG readable = ReadableCodeBytes(image, code, length), offset;
    for (offset = 0; offset < readable; offset++) {
        const UCHAR *target = ExnCallTarget(image, code + offset);
        if (target != NULL && isWanted(image, target)) return target;
    }
    return NULL;
}
