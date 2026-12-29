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
 *   ExnHasSequence           whether it is there
 *   ExnFindOnlyInImage       the one place in the whole image where it is
 *   ExnAddressInSequence     the address one of its instructions has
 *   ExnCallTarget            the routine a call instruction there calls
 *   ExnFindCalledRoutine     the routine, of all those a routine calls,
 *                            that a given test recognizes
 *   ExnFollowCode            the instructions of a routine as they run,
 *                            through every jump; ExnFindInPath and
 *                            ExnFindCalledInPath look for the same there
 *
 * Most of Windows 2000's drivers have the instructions of a routine one
 * after the other, and the first group is enough. win32k.sys comes in two
 * kinds: Service Pack 4's own has been rearranged by how often each path is
 * taken, so that the paths seldom taken lie far from the others and the
 * jumps between them have another form; a later one has not. In the order in
 * which they run, both have the same instructions.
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

#define SECTION_STEP_BYTES              0x20UL          /* the least a driver's sections are aligned to */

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

BOOLEAN ExnHasSequence(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length, const USHORT *sequence,
                       ULONG sequenceLength)
{
    return ExnFindSequence(image, code, length, sequence, sequenceLength) != EXN_SEQUENCE_NOT_FOUND;
}

const UCHAR *ExnFindOnlyInImage(const EXN_CODE_IMAGE *image, const USHORT *sequence, ULONG sequenceLength)
{
    const UCHAR *only = NULL;
    ULONG rva = 0, end;
    /* section by section: between two of them, and in one that is gone, there is nothing to read */
    while (rva < image->Size) {
        end = ResidentSectionEnd(image->Base, image->Size, rva);
        while (rva < end) {
            LONG found = ExnFindSequence(image, image->Base + rva, end - rva, sequence, sequenceLength);
            if (found == EXN_SEQUENCE_NOT_FOUND) break;
            if (only != NULL) return NULL;
            only = image->Base + rva + found;
            rva += (ULONG)found + 1;
        }
        rva = end > rva ? end : (rva + SECTION_STEP_BYTES) & ~(SECTION_STEP_BYTES - 1);
    }
    return only;
}

UCHAR *ExnAddressInSequence(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length, const USHORT *sequence,
                            ULONG sequenceLength, ULONG offset)
{
    LONG found = ExnFindSequence(image, code, length, sequence, sequenceLength);
    UCHAR *address;
    if (found == EXN_SEQUENCE_NOT_FOUND) return NULL;
    address = *(UCHAR *const *)(code + found + offset);
    return address >= image->Base && address < image->Base + image->Size ? address : NULL;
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

/*----------------------------------------------------------------------------
 * Following code.
 *--------------------------------------------------------------------------*/
/* What follows an opcode, for the one-byte opcodes and those after 0Fh: a
   ModR/M byte (M), an immediate value or displacement of one (B), two (W) or
   four bytes (D; two after an operand-size prefix), of another length (S,
   below), or nothing (N). P is a prefix, U an instruction no compiler
   writes. */
enum { N, M, B, W, D, MB, MD, S, P, U };
static const UCHAR kOneByteOpcodes[256] = {
/*        0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F */
/* 0 */   M, M, M, M, B, D, N, N, M, M, M, M, B, D, N, S,
/* 1 */   M, M, M, M, B, D, N, N, M, M, M, M, B, D, N, N,
/* 2 */   M, M, M, M, B, D, P, N, M, M, M, M, B, D, P, N,
/* 3 */   M, M, M, M, B, D, P, N, M, M, M, M, B, D, P, N,
/* 4 */   N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
/* 5 */   N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
/* 6 */   N, N, M, M, P, P, P, U, D, MD,B, MB,N, N, N, N,
/* 7 */   B, B, B, B, B, B, B, B, B, B, B, B, B, B, B, B,
/* 8 */   MB,MD,MB,MB,M, M, M, M, M, M, M, M, M, M, M, M,
/* 9 */   N, N, N, N, N, N, N, N, N, N, U, N, N, N, N, N,
/* A */   S, S, S, S, N, N, N, N, B, D, N, N, N, N, N, N,
/* B */   B, B, B, B, B, B, B, B, D, D, D, D, D, D, D, D,
/* C */   MB,MB,W, N, M, M, MB,MD,S, N, W, N, N, B, N, N,
/* D */   M, M, M, M, B, B, N, N, M, M, M, M, M, M, M, M,
/* E */   B, B, B, B, B, B, B, B, S, S, U, B, N, N, N, N,
/* F */   P, U, P, P, N, N, S, S, N, N, N, N, N, N, M, M
};
static const UCHAR kTwoByteOpcodes[256] = {
/*        0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F */
/* 0 */   M, M, M, M, U, N, N, N, N, N, U, N, U, M, N, MB,
/* 1 */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
/* 2 */   M, M, M, M, U, U, U, U, M, M, M, M, M, M, M, M,
/* 3 */   N, N, N, N, N, N, U, U, U, U, U, U, U, U, U, U,
/* 4 */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
/* 5 */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
/* 6 */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
/* 7 */   MB,MB,MB,MB,M, M, M, N, U, U, U, U, U, U, M, M,
/* 8 */   S, S, S, S, S, S, S, S, S, S, S, S, S, S, S, S,
/* 9 */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
/* A */   N, N, N, M, MB,M, U, U, N, N, N, M, MB,M, M, M,
/* B */   M, M, M, M, M, M, M, M, U, U, MB,M, M, M, M, M,
/* C */   M, M, MB,M, MB,MB,MB,M, N, N, N, N, N, N, N, N,
/* D */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
/* E */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, M,
/* F */   M, M, M, M, M, M, M, M, M, M, M, M, M, M, M, U
};
#define LONGEST_INSTRUCTION             15

/* The bytes of a ModR/M operand: the byte itself, a scaled index byte, a
   displacement. */
static ULONG OperandBytes(const UCHAR *modRm)
{
    ULONG mode = modRm[0] >> 6, base = modRm[0] & 7, bytes = 1;
    if (mode == 3) return bytes;                            /* a register */
    if (base == 4) {
        base = modRm[1] & 7;
        bytes++;
    }
    if (mode == 1) return bytes + 1;
    return mode == 2 || base == 5 ? bytes + 4 : bytes;
}

/* The length of the 32-bit instruction at `code`, of which LONGEST_
   INSTRUCTION bytes can be read; 0 for one no compiler writes. */
static ULONG InstructionLength(const UCHAR *code)
{
    ULONG length = 0, word = 4;
    UCHAR opcode, form;

    while (kOneByteOpcodes[code[length]] == P) {
        if (code[length] == 0x66) word = 2;
        if (++length > 4) return 0;
    }
    opcode = code[length++];
    form = kOneByteOpcodes[opcode];
    if (opcode == 0x0F) {
        opcode = code[length++];
        form = kTwoByteOpcodes[opcode];
        if (form == S) return length + 4;                   /* a conditional jump, near */
    }
    switch (form) {
    case N:  return length;
    case B:  return length + 1;
    case W:  return length + 2;
    case D:  return length + word;
    case M:  return length + OperandBytes(code + length);
    case MB: return length + OperandBytes(code + length) + 1;
    case MD: return length + OperandBytes(code + length) + word;
    case S:
        if (opcode >= 0xA0 && opcode <= 0xA3) return length + 4;        /* mov with an address */
        if (opcode == 0xE8 || opcode == 0xE9) return length + 4;        /* call, jump          */
        if (opcode == 0xC8) return length + 3;                          /* enter               */
        /* F6h, F7h: test, with a value; not, neg, mul, imul, div, idiv, without */
        if ((code[length] & 0x38) > 0x08) return length + OperandBytes(code + length);
        return length + OperandBytes(code + length) + (opcode == 0xF6 ? 1 : word);
    default: return 0;
    }
}

#define PATH_INSTRUCTIONS               512
#define PATH_VISITED_SLOTS              1024                /* a power of two */
#define CODE_PATH_POOL_TAG              0x63507845UL        /* "ExPc" (shown reversed in pool dumps) */

struct _EXN_CODE_PATH {
    EXN_CODE_IMAGE Image;
    ULONG          Count;
    const UCHAR   *Instructions[PATH_INSTRUCTIONS];
    ULONG          PendingCount;                            /* targets of conditional jumps not followed yet */
    const UCHAR   *Pending[PATH_INSTRUCTIONS];
    const UCHAR   *Visited[PATH_VISITED_SLOTS];             /* a hash table of Instructions */
};

/* FALSE when the path has the instruction already. */
static BOOLEAN AddToPath(EXN_CODE_PATH *path, const UCHAR *code)
{
    ULONG slot = ((ULONG)(ULONG_PTR)code * 0x9E3779B1UL) >> 22;
    while (path->Visited[slot] != NULL) {
        if (path->Visited[slot] == code) return FALSE;
        slot = (slot + 1) % PATH_VISITED_SLOTS;
    }
    path->Visited[slot] = code;
    path->Instructions[path->Count++] = code;
    return TRUE;
}

EXN_CODE_PATH *ExnFollowCode(const EXN_CODE_IMAGE *image, const UCHAR *entry)
{
    EXN_CODE_PATH *path = (EXN_CODE_PATH *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(*path), CODE_PATH_POOL_TAG);
    const UCHAR *code = entry;

    if (path == NULL) return NULL;
    memset(path, 0, sizeof(*path));
    path->Image = *image;
    for (;;) {
        ULONG length = 0;
        if (path->Count == PATH_INSTRUCTIONS) break;
        if (ReadableCodeBytes(image, code, LONGEST_INSTRUCTION) == LONGEST_INSTRUCTION) length = InstructionLength(code);
        if (length != 0 && AddToPath(path, code)) {
            const UCHAR *next = code + length, *target = NULL;
            BOOLEAN isEnd = FALSE;
            if (code[0] == 0xE9) target = next + *(const LONG *)(code + 1);
            else if (code[0] == 0xEB) target = next + (signed char)code[1];
            if (target != NULL) {
                code = target;
                continue;
            }
            /* ret, ret n; int 3; a jump through a register or a table */
            isEnd = code[0] == 0xC3 || code[0] == 0xC2 || code[0] == 0xCC || (code[0] == 0xFF && (code[1] & 0x38) == 0x20);
            if ((code[0] >= 0x70 && code[0] <= 0x7F) || (code[0] >= 0xE0 && code[0] <= 0xE3))
                target = next + (signed char)code[1];
            else if (code[0] == 0x0F && code[1] >= 0x80 && code[1] <= 0x8F)
                target = next + *(const LONG *)(code + 2);
            if (target != NULL) path->Pending[path->PendingCount++] = target;     /* at most one per instruction */
            if (!isEnd) {
                code = next;
                continue;
            }
        }
        if (path->PendingCount == 0) break;
        code = path->Pending[--path->PendingCount];
    }
    return path;
}

const UCHAR *ExnFindInPath(const EXN_CODE_PATH *path, const USHORT *sequence, ULONG sequenceLength)
{
    ULONG index;
    for (index = 0; index < path->Count; index++)
        if (ExnFindSequence(&path->Image, path->Instructions[index], sequenceLength, sequence, sequenceLength) == 0)
            return path->Instructions[index];
    return NULL;
}

const UCHAR *ExnFindCalledInPath(const EXN_CODE_PATH *path, EXN_ROUTINE_TEST isWanted)
{
    ULONG index;
    for (index = 0; index < path->Count; index++) {
        const UCHAR *target = ExnCallTarget(&path->Image, path->Instructions[index]);
        if (target != NULL && isWanted(&path->Image, target)) return target;
    }
    return NULL;
}
