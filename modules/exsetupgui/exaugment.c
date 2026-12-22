/*===========================================================================
  exaugment.c -- apply a recipe of export-table edits to a Windows 2000
                 system DLL (see exaugment.h for the why and the contract).

  Layout of the work:
    Section 1 -- byte, string and PE-header helpers;
    Section 2 -- the recipe: finding a DLL's block, splitting its lines;
    Section 3 -- the export model: the DLL's own export table, read into
                 static tables, then edited line by line; the routines the
                 block defines (tools/sysdll_routines.py);
    Section 4 -- writing the augmented image: the new ".exfwd" section (the
                 export data, then the routines), the header updates, the
                 checksum;
    Section 5 -- ExAugmentApply / ExAugmentRecipeDll;
    Section 6 -- where the augmented image sits: its range, the nearest free
                 place for it, moving it there (ExAugmentRebase).
  The PE mechanics follow tools/extend_pe_exports.py line for line (its
  comments explain each loader requirement); this is the same edit, made on the
  user's machine.
===========================================================================*/
#include "exaugment.h"

/*===========================================================================
  Section 1 -- helpers (no C runtime).
===========================================================================*/
static EXA_UINT32 Read16(const EXA_BYTE *p) { return (EXA_UINT32)p[0] | ((EXA_UINT32)p[1] << 8); }
static EXA_UINT32 Read32(const EXA_BYTE *p)
{
    return (EXA_UINT32)p[0] | ((EXA_UINT32)p[1] << 8) | ((EXA_UINT32)p[2] << 16) | ((EXA_UINT32)p[3] << 24);
}
static void Write16(EXA_BYTE *p, EXA_UINT32 v) { p[0] = (EXA_BYTE)v; p[1] = (EXA_BYTE)(v >> 8); }
static void Write32(EXA_BYTE *p, EXA_UINT32 v)
{
    p[0] = (EXA_BYTE)v; p[1] = (EXA_BYTE)(v >> 8); p[2] = (EXA_BYTE)(v >> 16); p[3] = (EXA_BYTE)(v >> 24);
}
static void CopyBytes(EXA_BYTE *to, const EXA_BYTE *from, EXA_UINT32 count)
{
    EXA_UINT32 i;
    for (i = 0; i < count; i++) to[i] = from[i];
}
static void ZeroBytes(EXA_BYTE *to, EXA_UINT32 count)
{
    EXA_UINT32 i;
    for (i = 0; i < count; i++) to[i] = 0;
}
static EXA_UINT32 AlignUp(EXA_UINT32 value, EXA_UINT32 alignment)
{
    return alignment ? (value + alignment - 1) / alignment * alignment : value;
}
static char UpperAscii(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c; }

/* A run of characters inside the recipe text (not NUL-terminated). */
typedef struct _EXA_TOKEN {
    const char *text;
    EXA_UINT32  length;
} EXA_TOKEN;

static int TokenEquals(EXA_TOKEN token, const char *literal)
{
    EXA_UINT32 i;
    for (i = 0; i < token.length; i++)
        if (literal[i] == 0 || token.text[i] != literal[i]) return 0;
    return literal[token.length] == 0;
}
static int TokensEqual(EXA_TOKEN first, EXA_TOKEN second)
{
    EXA_UINT32 i;
    if (first.length != second.length) return 0;
    for (i = 0; i < first.length; i++)
        if (first.text[i] != second.text[i]) return 0;
    return 1;
}
static int TokenEqualsNoCase(EXA_TOKEN token, const char *literal)
{
    EXA_UINT32 i;
    for (i = 0; i < token.length; i++)
        if (literal[i] == 0 || UpperAscii(token.text[i]) != UpperAscii(literal[i])) return 0;
    return literal[token.length] == 0;
}
/* Decimal number; 0 on success. */
static int TokenNumber(EXA_TOKEN token, EXA_UINT32 *value)
{
    EXA_UINT32 i, result = 0;
    if (token.length == 0 || token.length > 9) return 1;
    for (i = 0; i < token.length; i++) {
        if (token.text[i] < '0' || token.text[i] > '9') return 1;
        result = result * 10 + (EXA_UINT32)(token.text[i] - '0');
    }
    *value = result;
    return 0;
}
/* Compare a token with a NUL-terminated name like strcmp (unsigned bytes). */
static int CompareTokenWithName(EXA_TOKEN token, const char *name)
{
    EXA_UINT32 i;
    for (i = 0; i < token.length; i++) {
        EXA_BYTE a = (EXA_BYTE)token.text[i], b = (EXA_BYTE)name[i];
        if (b == 0 || a != b) return b == 0 ? 1 : (a < b ? -1 : 1);
    }
    return name[token.length] == 0 ? 0 : -1;
}
static int CompareNames(const char *first, const char *second)
{
    for (;; first++, second++) {
        EXA_BYTE a = (EXA_BYTE)*first, b = (EXA_BYTE)*second;
        if (a != b) return a < b ? -1 : 1;
        if (a == 0) return 0;
    }
}

/* Append a plain ASCII text to the report's message (once: the first problem). */
static void ReportProblem(EXA_REPORT *report, const char *what, EXA_TOKEN detail)
{
    EXA_UINT32 at = 0, i;
    if (report->message[0]) return;
    for (i = 0; what[i] && at < sizeof(report->message) - 1; i++) report->message[at++] = what[i];
    if (detail.length && at < sizeof(report->message) - 3) {
        report->message[at++] = ':'; report->message[at++] = ' ';
        for (i = 0; i < detail.length && at < sizeof(report->message) - 1; i++)
            report->message[at++] = detail.text[i];
    }
    report->message[at] = 0;
}

/* The PE32 fields this module reads and writes. */
typedef struct _EXA_PE {
    const EXA_BYTE *image;
    EXA_UINT32 size;
    EXA_UINT32 fileHeader;        /* offset of IMAGE_FILE_HEADER              */
    EXA_UINT32 optionalHeader;    /* offset of IMAGE_OPTIONAL_HEADER32        */
    EXA_UINT32 sectionTable;      /* offset of the first section header       */
    EXA_UINT32 sectionCount;
    EXA_UINT32 sectionAlignment;
    EXA_UINT32 fileAlignment;
    EXA_UINT32 directoryCount;
    EXA_UINT32 directories;       /* offset of DataDirectory[0]               */
} EXA_PE;

static int PeParse(EXA_PE *pe, const EXA_BYTE *image, EXA_UINT32 size)
{
    EXA_UINT32 peOffset, optionalSize;
    pe->image = image; pe->size = size;
    if (size < 0x40 || image[0] != 'M' || image[1] != 'Z') return 0;
    peOffset = Read32(image + 0x3C);
    if (peOffset > size - 24 || image[peOffset] != 'P' || image[peOffset + 1] != 'E' ||
        image[peOffset + 2] != 0 || image[peOffset + 3] != 0)
        return 0;
    pe->fileHeader = peOffset + 4;
    pe->sectionCount = Read16(image + pe->fileHeader + 2);
    optionalSize = Read16(image + pe->fileHeader + 16);
    pe->optionalHeader = pe->fileHeader + 20;
    if (pe->optionalHeader + 96 > size || Read16(image + pe->optionalHeader) != 0x10B) return 0;
    pe->sectionAlignment = Read32(image + pe->optionalHeader + 32);
    pe->fileAlignment = Read32(image + pe->optionalHeader + 36);
    pe->directoryCount = Read32(image + pe->optionalHeader + 92);
    pe->directories = pe->optionalHeader + 96;
    pe->sectionTable = pe->optionalHeader + optionalSize;
    if (pe->directoryCount < 1 || pe->directoryCount > 16 ||
        pe->directories + 8 * pe->directoryCount > size ||
        pe->sectionTable + 40 * pe->sectionCount > size || pe->sectionCount == 0 ||
        pe->fileAlignment == 0 || pe->sectionAlignment == 0)
        return 0;
    return 1;
}

static const EXA_BYTE *SectionHeader(const EXA_PE *pe, EXA_UINT32 index)
{
    return pe->image + pe->sectionTable + 40 * index;
}

/* The name of the section that holds the rebuilt export directory (8 bytes in
   the section header, NUL-padded). Every ExWrapper augmentation has one. */
static const char kExportSectionName[] = ".exfwd";
#define EXA_EXPORT_SECTION_NAME_LENGTH 6u

static int HasExportSection(const EXA_PE *pe)
{
    EXA_UINT32 index, i;
    for (index = 0; index < pe->sectionCount; index++) {
        const EXA_BYTE *name = SectionHeader(pe, index);
        for (i = 0; i < EXA_EXPORT_SECTION_NAME_LENGTH && name[i] == (EXA_BYTE)kExportSectionName[i]; i++) { }
        if (i == EXA_EXPORT_SECTION_NAME_LENGTH) return 1;
    }
    return 0;
}

/* File offset of an RVA inside a section's raw data; 0 when it is not there. */
static int RvaToOffset(const EXA_PE *pe, EXA_UINT32 rva, EXA_UINT32 *offset)
{
    EXA_UINT32 i;
    for (i = 0; i < pe->sectionCount; i++) {
        const EXA_BYTE *header = SectionHeader(pe, i);
        EXA_UINT32 virtualSize = Read32(header + 8), virtualAddress = Read32(header + 12);
        EXA_UINT32 rawSize = Read32(header + 16), rawPointer = Read32(header + 20);
        EXA_UINT32 span = virtualSize > rawSize ? virtualSize : rawSize;
        if (rva >= virtualAddress && rva - virtualAddress < span) {
            if (rva - virtualAddress >= rawSize) return 0;          /* uninitialised data */
            *offset = rawPointer + (rva - virtualAddress);
            return *offset < pe->size;
        }
    }
    return 0;
}

/* The NUL-terminated string at an RVA (checked to end inside the image). */
static const char *StringAtRva(const EXA_PE *pe, EXA_UINT32 rva)
{
    EXA_UINT32 offset, end;
    if (!RvaToOffset(pe, rva, &offset)) return 0;
    for (end = offset; end < pe->size; end++)
        if (pe->image[end] == 0) return (const char *)pe->image + offset;
    return 0;
}

/*===========================================================================
  Section 2 -- the recipe.
  A block starts with "dll NAME [VERSION]" and ends with "end"; '#' starts a
  comment line. Tokens are separated by spaces or tabs.
===========================================================================*/
typedef struct _EXA_LINE_READER {
    const char *text;
    EXA_UINT32  size;
    EXA_UINT32  position;
} EXA_LINE_READER;

/* The next line split into up to 6 tokens; returns the token count, -1 at the
   end of the text. Blank lines and comments give 0. */
static int NextLine(EXA_LINE_READER *reader, EXA_TOKEN *tokens)
{
    int count = 0;
    if (reader->position >= reader->size) return -1;
    while (reader->position < reader->size && reader->text[reader->position] != '\n') {
        char c = reader->text[reader->position];
        if (c == ' ' || c == '\t' || c == '\r') { reader->position++; continue; }
        if (c == '#' && count == 0) {                       /* comment: skip the line */
            while (reader->position < reader->size && reader->text[reader->position] != '\n')
                reader->position++;
            break;
        }
        if (count < 6) { tokens[count].text = reader->text + reader->position; tokens[count].length = 0; }
        while (reader->position < reader->size) {
            c = reader->text[reader->position];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') break;
            if (count < 6) tokens[count].length++;
            reader->position++;
        }
        count++;
    }
    if (reader->position < reader->size) reader->position++;   /* the '\n' */
    return count > 6 ? 6 : count;
}

/* Position the reader just after the "dll NAME" line of the wanted block. */
static int FindBlock(EXA_LINE_READER *reader, const char *recipe, EXA_UINT32 recipeSize, const char *dllName)
{
    EXA_TOKEN tokens[6];
    int count;
    reader->text = recipe; reader->size = recipeSize; reader->position = 0;
    while ((count = NextLine(reader, tokens)) >= 0)
        if (count >= 2 && TokenEquals(tokens[0], "dll") && TokenEqualsNoCase(tokens[1], dllName))
            return 1;
    return 0;
}

/*===========================================================================
  Section 3 -- the export model.
===========================================================================*/
enum { SLOT_EMPTY = 0, SLOT_CODE = 1, SLOT_FORWARDER = 2, SLOT_ROUTINE = 3 };

/* Export address table: per slot, what it holds -- a code RVA, the pool
   offset of a forwarder string, or the index of a routine (g_routines) with
   the offset of the slot's entry inside it (0 but for an interface's entries:
   Windows XP's KiFastSystemCallRet is its fast system call block at +4). */
static EXA_BYTE   g_slotKind[EXA_MAX_EXPORTS];
static EXA_UINT32 g_slotValue[EXA_MAX_EXPORTS];
static EXA_UINT32 g_slotEntryOffset[EXA_MAX_EXPORTS];
static EXA_BYTE   g_slotClaimed[EXA_MAX_EXPORTS];  /* taken by this recipe's pins */
static EXA_UINT32 g_slotCount;                     /* slots in use (max index + 1) */
static EXA_UINT32 g_originalSlotCount;

/* Name table: the name (original: pointer into the image; new: into the
   pool), its RVA source and the slot it names. */
static const char *g_nameText[EXA_MAX_EXPORTS];
static EXA_UINT32  g_nameIsNew[EXA_MAX_EXPORTS];   /* 0: original RVA in g_nameValue */
static EXA_UINT32  g_nameValue[EXA_MAX_EXPORTS];   /* original RVA, or pool offset   */
static EXA_UINT32  g_nameSlot[EXA_MAX_EXPORTS];
static EXA_UINT32  g_nameCount;

/* New strings (forwarder strings, new names), each NUL-terminated. */
static char       g_pool[EXA_MAX_STRING_BYTES];
static EXA_UINT32 g_poolUsed;

static EXA_UINT32 g_ordinalBase;

/* Routines (tools/sysdll_routines.py has each one's listing and the reason):
   machine code the block defines with a "routine" line and exports with
   "entry" lines (new exports, each at the routine's start or, "ROUTINE+N", N
   bytes in) or "reroute" lines (existing exports repointed at it). WriteImage places each exported one after the export data, at a
   16-byte boundary, and resolves its calls there -- to the ORIGINAL code
   they name, captured before any edit, so a rerouted export's routine calls
   the code the export had. A routine that enters the kernel itself (one that
   wraps a service which may block: its stack below the caller must stay as
   the stub leaves it) carries the machine's own service number instead,
   read from the original stub when the routine line is parsed. */
#define EXA_ROUTINE_ALIGNMENT     16u
#define EXA_ROUTINE_HEADER_BYTES  16u     /* the entry header: jmp rel32 + INT3s */
#define EXA_JMP_REL32_OPCODE    0xE9u
#define EXA_CALL_REL32_OPCODE   0xE8u
#define EXA_MOV_EAX_IMM32_OPCODE 0xB8u    /* before each service-number field */

typedef struct _EXA_ROUTINE {
    EXA_TOKEN  name;                                  /* as the recipe names it        */
    EXA_BYTE   code[EXA_MAX_ROUTINE_BYTES];           /* every call field 0            */
    EXA_UINT32 length;
    EXA_UINT32 callCount;
    EXA_UINT32 callField[EXA_MAX_ROUTINE_CALLS];      /* offset of each rel32 field    */
    EXA_UINT32 callTarget[EXA_MAX_ROUTINE_CALLS];     /* RVA of the original code      */
    EXA_UINT32 exported;                              /* an entry of this DLL uses it  */
    EXA_UINT32 sectionOffset;                         /* where WriteImage placed it    */
} EXA_ROUTINE;

static EXA_ROUTINE g_routines[EXA_MAX_ROUTINES];
static EXA_UINT32  g_routineCount;

/* Copy a string into the pool; returns its offset, or ~0 when full. */
static EXA_UINT32 PoolAdd(const char *text, EXA_UINT32 length)
{
    EXA_UINT32 offset = g_poolUsed, i;
    if (length + 1 > EXA_MAX_STRING_BYTES - g_poolUsed) return 0xFFFFFFFFu;
    for (i = 0; i < length; i++) g_pool[offset + i] = text[i];
    g_pool[offset + length] = 0;
    g_poolUsed += length + 1;
    return offset;
}
static EXA_UINT32 CStringLength(const char *text)
{
    EXA_UINT32 n = 0;
    while (text[n]) n++;
    return n;
}

/* Index of the name entry equal to the token, or -1. */
static int FindName(EXA_TOKEN name)
{
    EXA_UINT32 i;
    for (i = 0; i < g_nameCount; i++)
        if (CompareTokenWithName(name, g_nameText[i]) == 0) return (int)i;
    return -1;
}
static int SlotHasName(EXA_UINT32 slot)
{
    EXA_UINT32 i;
    for (i = 0; i < g_nameCount; i++)
        if (g_nameSlot[i] == slot) return 1;
    return 0;
}

/* Insert a new name (kept sorted, as the loader binary-searches the table). */
static int AddName(EXA_TOKEN name, EXA_UINT32 slot)
{
    EXA_UINT32 offset, position, i;
    if (g_nameCount >= EXA_MAX_EXPORTS) return 0;
    offset = PoolAdd(name.text, name.length);
    if (offset == 0xFFFFFFFFu) return 0;
    for (position = 0; position < g_nameCount; position++)
        if (CompareNames(g_pool + offset, g_nameText[position]) < 0) break;
    for (i = g_nameCount; i > position; i--) {
        g_nameText[i] = g_nameText[i - 1]; g_nameIsNew[i] = g_nameIsNew[i - 1];
        g_nameValue[i] = g_nameValue[i - 1]; g_nameSlot[i] = g_nameSlot[i - 1];
    }
    g_nameText[position] = g_pool + offset;
    g_nameIsNew[position] = 1;
    g_nameValue[position] = offset;
    g_nameSlot[position] = slot;
    g_nameCount++;
    return 1;
}

/* A slot is free when the DLL has no export there and no pin of this recipe
   claimed it. */
static int SlotFree(EXA_UINT32 slot)
{
    return slot < EXA_MAX_EXPORTS && (slot >= g_slotCount || g_slotKind[slot] == SLOT_EMPTY) &&
           !g_slotClaimed[slot];
}
static void UseSlot(EXA_UINT32 slot, EXA_BYTE kind, EXA_UINT32 value)
{
    EXA_UINT32 i;
    for (i = g_slotCount; i < slot; i++) { g_slotKind[i] = SLOT_EMPTY; g_slotValue[i] = 0; g_slotEntryOffset[i] = 0; }
    if (slot >= g_slotCount) g_slotCount = slot + 1;
    g_slotKind[slot] = kind; g_slotValue[slot] = value; g_slotEntryOffset[slot] = 0;
    g_slotClaimed[slot] = 1;
}

/* Read the DLL's export table into the model. */
static EXA_STATUS LoadExports(const EXA_PE *pe, EXA_UINT32 *exportRva, EXA_UINT32 *exportSize,
                              EXA_UINT32 *directoryOffset)
{
    EXA_UINT32 functions, names, functionTable, nameTable, ordinalTable, i, offset;
    EXA_UINT32 functionOffset, nameOffset, ordinalOffset;
    *exportRva = Read32(pe->image + pe->directories);
    *exportSize = Read32(pe->image + pe->directories + 4);
    if (*exportRva == 0 || !RvaToOffset(pe, *exportRva, &offset) || offset + 40 > pe->size)
        return EXA_BAD_IMAGE;
    *directoryOffset = offset;
    g_ordinalBase = Read32(pe->image + offset + 16);
    functions = Read32(pe->image + offset + 20);
    names = Read32(pe->image + offset + 24);
    functionTable = Read32(pe->image + offset + 28);
    nameTable = Read32(pe->image + offset + 32);
    ordinalTable = Read32(pe->image + offset + 36);
    if (functions > EXA_MAX_EXPORTS || names > functions) return EXA_TOO_LARGE;
    if (!RvaToOffset(pe, functionTable, &functionOffset) || functionOffset + 4 * functions > pe->size ||
        (names && (!RvaToOffset(pe, nameTable, &nameOffset) || nameOffset + 4 * names > pe->size ||
                   !RvaToOffset(pe, ordinalTable, &ordinalOffset) || ordinalOffset + 2 * names > pe->size)))
        return EXA_BAD_IMAGE;
    g_poolUsed = 0;
    g_routineCount = 0;
    for (i = 0; i < EXA_MAX_EXPORTS; i++) { g_slotClaimed[i] = 0; g_slotEntryOffset[i] = 0; }
    for (i = 0; i < functions; i++) {
        EXA_UINT32 rva = Read32(pe->image + functionOffset + 4 * i);
        if (rva == 0) { g_slotKind[i] = SLOT_EMPTY; g_slotValue[i] = 0; continue; }
        if (rva >= *exportRva && rva - *exportRva < *exportSize) {
            /* An original forwarder: its string moves with the export table. */
            const char *forwarder = StringAtRva(pe, rva);
            EXA_UINT32 pooled;
            if (!forwarder) return EXA_BAD_IMAGE;
            pooled = PoolAdd(forwarder, CStringLength(forwarder));
            if (pooled == 0xFFFFFFFFu) return EXA_TOO_LARGE;
            g_slotKind[i] = SLOT_FORWARDER; g_slotValue[i] = pooled;
        } else {
            g_slotKind[i] = SLOT_CODE; g_slotValue[i] = rva;
        }
    }
    g_slotCount = g_originalSlotCount = functions;
    for (i = 0; i < names; i++) {
        EXA_UINT32 nameRva = Read32(pe->image + nameOffset + 4 * i);
        EXA_UINT32 slot = Read16(pe->image + ordinalOffset + 2 * i);
        const char *text = StringAtRva(pe, nameRva);
        if (!text || slot >= functions) return EXA_BAD_IMAGE;
        g_nameText[i] = text; g_nameIsNew[i] = 0; g_nameValue[i] = nameRva; g_nameSlot[i] = slot;
    }
    g_nameCount = names;
    return EXA_OK;
}

/* The original code RVA of an export named by "Name" or "#ordinal" (before
   any redirect of this recipe); 0 when there is none. */
static EXA_UINT32 OriginalCode(EXA_TOKEN which)
{
    EXA_UINT32 slot;
    if (which.length > 1 && which.text[0] == '#') {
        EXA_TOKEN number; EXA_UINT32 ordinal;
        number.text = which.text + 1; number.length = which.length - 1;
        if (TokenNumber(number, &ordinal) || ordinal < g_ordinalBase) return 0;
        slot = ordinal - g_ordinalBase;
    } else {
        int index = FindName(which);
        if (index < 0) return 0;
        slot = g_nameSlot[index];
    }
    if (slot >= g_originalSlotCount || g_slotKind[slot] != SLOT_CODE) return 0;
    return g_slotValue[slot];
}

/* Index of the routine the block defines under this name, or -1. */
static int FindRoutine(EXA_TOKEN name)
{
    EXA_UINT32 i;
    for (i = 0; i < g_routineCount; i++)
        if (TokensEqual(g_routines[i].name, name)) return (int)i;
    return -1;
}

static int HexDigitValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* A routine's machine code from the recipe's hexadecimal text: whole bytes,
   at most EXA_MAX_ROUTINE_BYTES. A routine starting with a jmp rel32 must
   start with the whole entry header -- the jmp to the byte after it and 11
   INT3s (tools/sysdll_routines.py, "The entry shape"); any other routine is
   an interface's exact bytes, header-less (Windows XP's fast system call
   block). 0 on success. */
#define EXA_INT3_OPCODE         0xCCu
static int ParseRoutineCode(EXA_TOKEN hex, EXA_ROUTINE *routine)
{
    EXA_UINT32 i;
    if (hex.length == 0 || (hex.length & 1) || hex.length / 2 > EXA_MAX_ROUTINE_BYTES) return 1;
    for (i = 0; i < hex.length; i += 2) {
        int high = HexDigitValue(hex.text[i]), low = HexDigitValue(hex.text[i + 1]);
        if (high < 0 || low < 0) return 1;
        routine->code[i / 2] = (EXA_BYTE)(high * 16 + low);
    }
    routine->length = hex.length / 2;
    if (routine->code[0] == EXA_JMP_REL32_OPCODE) {
        if (routine->length < EXA_ROUTINE_HEADER_BYTES ||
            Read32(routine->code + 1) != EXA_ROUTINE_HEADER_BYTES - 5) return 1;
        for (i = 5; i < EXA_ROUTINE_HEADER_BYTES; i++)
            if (routine->code[i] != EXA_INT3_OPCODE) return 1;
    }
    return 0;
}

/* "ROUTINE" or "ROUTINE+N" (N decimal, inside the routine): the routine's
   index and the entry's offset. 0 on success, 1 for a malformed offset, 2
   for a routine the block does not define (*routineIndex -1). */
static int ParseRoutineEntry(EXA_TOKEN text, int *routineIndex, EXA_UINT32 *entryOffset)
{
    EXA_TOKEN name = text, number;
    EXA_UINT32 plus;
    *entryOffset = 0;
    for (plus = 0; plus < text.length && text.text[plus] != '+'; plus++) { }
    name.length = plus;
    *routineIndex = FindRoutine(name);
    if (plus < text.length) {
        number.text = text.text + plus + 1; number.length = text.length - plus - 1;
        if (number.length == 0 || TokenNumber(number, entryOffset)) return 1;
    }
    if (*routineIndex < 0) return 2;
    if (*entryOffset >= g_routines[*routineIndex].length) return 1;
    return 0;
}

/* Does the item start with this prefix ("call@", "service@")? */
static int ItemHasPrefix(EXA_TOKEN item, const char *prefix, EXA_UINT32 prefixLength)
{
    EXA_UINT32 i;
    if (item.length < prefixLength) return 0;
    for (i = 0; i < prefixLength; i++)
        if (item.text[i] != prefix[i]) return 0;
    return 1;
}

/* Windows 2000's system-service stub, the shape every user-mode entry into
   the kernel has (tools/sysdll_routines.py, system_service_number):
       B8 nn nn nn nn    mov eax, <service number>
       8D 54 24 04       lea edx, [esp+4]
       CD 2E             int 2Eh
       C2 xx xx | C3     ret <argument bytes> | ret
   Reads the service number of the export whose ORIGINAL code is at codeRva;
   0 when that code is not exactly this stub (nothing is guessed). */
#define EXA_STUB_ARGUMENTS_OFFSET      5u   /* after mov eax, imm32               */
#define EXA_STUB_TRAP_OFFSET           9u   /* after lea edx, [esp+4]             */
#define EXA_STUB_RETURN_OFFSET        11u   /* after int 2Eh                      */
#define EXA_STUB_SHORTEST_BYTES       12u   /* ending in ret (no arguments)       */
#define EXA_SYSTEM_SERVICE_STUB_BYTES 14u   /* ending in ret imm16                */
#define EXA_RET_OPCODE              0xC3u
#define EXA_RET_IMM16_OPCODE        0xC2u
static const EXA_BYTE kStubArgumentsInstruction[4] = { 0x8D, 0x54, 0x24, 0x04 };   /* lea edx, [esp+4] */
static const EXA_BYTE kStubTrapInstruction[2]      = { 0xCD, 0x2E };               /* int 2Eh          */

static int SystemServiceNumber(const EXA_PE *pe, EXA_UINT32 codeRva, EXA_UINT32 *serviceNumber)
{
    EXA_UINT32 offset, available, i;
    const EXA_BYTE *stub;
    if (!RvaToOffset(pe, codeRva, &offset) || offset > pe->size) return 0;
    available = pe->size - offset;
    if (available < EXA_STUB_SHORTEST_BYTES) return 0;
    stub = pe->image + offset;
    if (stub[0] != EXA_MOV_EAX_IMM32_OPCODE) return 0;
    for (i = 0; i < sizeof(kStubArgumentsInstruction); i++)
        if (stub[EXA_STUB_ARGUMENTS_OFFSET + i] != kStubArgumentsInstruction[i]) return 0;
    for (i = 0; i < sizeof(kStubTrapInstruction); i++)
        if (stub[EXA_STUB_TRAP_OFFSET + i] != kStubTrapInstruction[i]) return 0;
    if (stub[EXA_STUB_RETURN_OFFSET] != EXA_RET_OPCODE &&
        (stub[EXA_STUB_RETURN_OFFSET] != EXA_RET_IMM16_OPCODE || available < EXA_SYSTEM_SERVICE_STUB_BYTES))
        return 0;
    *serviceNumber = Read32(stub + 1);
    return 1;
}

/* A routine's fields: "-" (none) or items separated by commas, each
     call@OFFSET=Export     OFFSET is a rel32 field of the routine -- right
                            after a call opcode, zero in the recipe -- and
                            Export must name ORIGINAL code of this DLL (the
                            routine calls the machine's own function);
     service@OFFSET=Export  OFFSET is the imm32 of a `mov eax, imm32` of the
                            routine, zero in the recipe, and Export must be
                            ORIGINAL code of this DLL that is exactly a
                            Windows 2000 system-service stub: the field takes
                            the service number that stub loads, so the
                            routine enters the kernel as the machine's own
                            stub does (it is written into the routine here --
                            it does not depend on where the routine is placed).
   EXA_OK, EXA_BAD_RECIPE for a malformed item, EXA_CONFLICT when this DLL
   lacks the export or its code is not a system-service stub. */
static EXA_STATUS ParseRoutineCalls(const EXA_PE *pe, EXA_TOKEN calls, EXA_ROUTINE *routine, EXA_REPORT *report)
{
    static const char kCallPrefix[] = "call@";
    static const char kServicePrefix[] = "service@";
    EXA_UINT32 position = 0;
    routine->callCount = 0;
    if (TokenEquals(calls, "-")) return EXA_OK;
    for (;;) {
        EXA_TOKEN item, number, exportName;
        EXA_UINT32 end = position, equals, field, target, prefixLength;
        int isService;
        while (end < calls.length && calls.text[end] != ',') end++;
        item.text = calls.text + position; item.length = end - position;
        if (ItemHasPrefix(item, kCallPrefix, sizeof(kCallPrefix) - 1)) {
            isService = 0; prefixLength = sizeof(kCallPrefix) - 1;
        } else if (ItemHasPrefix(item, kServicePrefix, sizeof(kServicePrefix) - 1)) {
            isService = 1; prefixLength = sizeof(kServicePrefix) - 1;
        } else {
            return EXA_BAD_RECIPE;
        }
        for (equals = prefixLength; equals < item.length && item.text[equals] != '='; equals++) { }
        if (equals == prefixLength || equals + 1 >= item.length) return EXA_BAD_RECIPE;
        number.text = item.text + prefixLength; number.length = equals - prefixLength;
        exportName.text = item.text + equals + 1; exportName.length = item.length - equals - 1;
        if (TokenNumber(number, &field) || field < 1 || routine->length < 4 || field > routine->length - 4 ||
            routine->code[field - 1] != (isService ? EXA_MOV_EAX_IMM32_OPCODE : EXA_CALL_REL32_OPCODE) ||
            Read32(routine->code + field) != 0 ||
            (!isService && routine->callCount >= EXA_MAX_ROUTINE_CALLS))
            return EXA_BAD_RECIPE;
        target = OriginalCode(exportName);
        if (target == 0) {
            ReportProblem(report, "a routine calls a function this DLL does not have", exportName);
            return EXA_CONFLICT;
        }
        if (isService) {
            EXA_UINT32 serviceNumber;
            if (!SystemServiceNumber(pe, target, &serviceNumber)) {
                ReportProblem(report, "a routine's system service is not a system-service stub here", exportName);
                return EXA_CONFLICT;
            }
            Write32(routine->code + field, serviceNumber);
        } else {
            routine->callField[routine->callCount] = field;
            routine->callTarget[routine->callCount] = target;
            routine->callCount++;
        }
        if (end == calls.length) return EXA_OK;
        position = end + 1;
    }
}

/* Apply the block's edits, in the order the build applied them: names for
   ordinal-only exports, aliases (capturing original code before any redirect)
   and routine definitions (their calls resolved to original code the same
   way), pinned forwarders, entries and synonyms, the other forwarders, entries
   and synonyms, redirects and reroutes. */
static EXA_STATUS ApplyEdits(const EXA_PE *pe, EXA_LINE_READER blockStart, EXA_REPORT *report)
{
    EXA_TOKEN tokens[6];
    int count, pass;
    for (pass = 0; pass < 5; pass++) {
        EXA_LINE_READER reader = blockStart;
        while ((count = NextLine(&reader, tokens)) >= 0) {
            EXA_UINT32 ordinal, slot, offset;
            if (count == 0) continue;
            if (TokenEquals(tokens[0], "end")) break;
            if (TokenEquals(tokens[0], "name") && count == 3) {
                if (pass != 0) continue;
                if (TokenNumber(tokens[1], &ordinal)) { ReportProblem(report, "bad ordinal", tokens[1]); return EXA_BAD_RECIPE; }
                if (FindName(tokens[2]) >= 0) { report->namesNative++; continue; }
                slot = ordinal - g_ordinalBase;
                if (ordinal < g_ordinalBase || slot >= g_originalSlotCount || g_slotKind[slot] == SLOT_EMPTY ||
                    SlotHasName(slot))
                    continue;                  /* this DLL has no ordinal-only export there */
                if (!AddName(tokens[2], slot)) return EXA_TOO_LARGE;
                report->namesAdded++;
            } else if (TokenEquals(tokens[0], "alias") && count == 3) {
                EXA_UINT32 code;
                if (pass != 1) continue;
                if (TokenNumber(tokens[1], &ordinal) || ordinal < g_ordinalBase) {
                    ReportProblem(report, "bad ordinal", tokens[1]); return EXA_BAD_RECIPE;
                }
                code = OriginalCode(tokens[2]);
                if (code == 0) { ReportProblem(report, "no original code for alias", tokens[2]); return EXA_CONFLICT; }
                slot = ordinal - g_ordinalBase;
                if (!SlotFree(slot)) { ReportProblem(report, "alias ordinal already used", tokens[1]); return EXA_CONFLICT; }
                UseSlot(slot, SLOT_CODE, code);
                report->aliases++;
            } else if (TokenEquals(tokens[0], "routine") && count == 4) {
                EXA_ROUTINE *routine;
                EXA_STATUS callsStatus;
                if (pass != 1) continue;
                if (FindRoutine(tokens[1]) >= 0) { ReportProblem(report, "routine defined twice", tokens[1]); return EXA_BAD_RECIPE; }
                if (g_routineCount >= EXA_MAX_ROUTINES) return EXA_TOO_LARGE;
                routine = &g_routines[g_routineCount];
                routine->name = tokens[1];
                routine->exported = 0;
                routine->sectionOffset = 0;
                if (ParseRoutineCode(tokens[2], routine)) { ReportProblem(report, "bad routine code", tokens[1]); return EXA_BAD_RECIPE; }
                callsStatus = ParseRoutineCalls(pe, tokens[3], routine, report);
                if (callsStatus != EXA_OK) {
                    if (callsStatus == EXA_BAD_RECIPE) ReportProblem(report, "bad routine fields", tokens[1]);
                    return callsStatus;
                }
                g_routineCount++;
            } else if (TokenEquals(tokens[0], "entry") && count == 5) {
                int pinned = TokenEquals(tokens[2], "pin"), named = !TokenEquals(tokens[3], "-"), routineIndex;
                int entryStatus;
                EXA_UINT32 entryOffset;
                if (!pinned && !TokenEquals(tokens[2], "any")) { ReportProblem(report, "bad entry mode", tokens[2]); return EXA_BAD_RECIPE; }
                if (pass != (pinned ? 2 : 3)) continue;
                if (TokenNumber(tokens[1], &ordinal) || ordinal < g_ordinalBase) {
                    ReportProblem(report, "bad ordinal", tokens[1]); return EXA_BAD_RECIPE;
                }
                entryStatus = ParseRoutineEntry(tokens[4], &routineIndex, &entryOffset);
                if (entryStatus == 2) { ReportProblem(report, "entry of an undefined routine", tokens[4]); return EXA_BAD_RECIPE; }
                if (entryStatus != 0) { ReportProblem(report, "entry outside its routine", tokens[4]); return EXA_BAD_RECIPE; }
                if (named && FindName(tokens[3]) >= 0) { report->entriesNative++; continue; }
                slot = ordinal - g_ordinalBase;
                if (!SlotFree(slot)) {
                    if (pinned) { ReportProblem(report, "pinned ordinal already used", tokens[1]); return EXA_CONFLICT; }
                    slot = g_originalSlotCount;            /* first free slot after the DLL's own */
                    while (slot < EXA_MAX_EXPORTS && !SlotFree(slot)) slot++;
                    if (slot >= EXA_MAX_EXPORTS) return EXA_TOO_LARGE;
                    report->forwardersMoved++;
                }
                UseSlot(slot, SLOT_ROUTINE, (EXA_UINT32)routineIndex);
                g_slotEntryOffset[slot] = entryOffset;
                g_routines[routineIndex].exported = 1;
                if (named && !AddName(tokens[3], slot)) return EXA_TOO_LARGE;
                report->entriesAdded++;
            } else if (TokenEquals(tokens[0], "forward") && count == 5) {
                int pinned = TokenEquals(tokens[2], "pin"), named = !TokenEquals(tokens[3], "-");
                if (!pinned && !TokenEquals(tokens[2], "any")) { ReportProblem(report, "bad forward mode", tokens[2]); return EXA_BAD_RECIPE; }
                if (pass != (pinned ? 2 : 3)) continue;
                if (TokenNumber(tokens[1], &ordinal) || ordinal < g_ordinalBase) {
                    ReportProblem(report, "bad ordinal", tokens[1]); return EXA_BAD_RECIPE;
                }
                if (named && FindName(tokens[3]) >= 0) { report->forwardersNative++; continue; }
                slot = ordinal - g_ordinalBase;
                if (!SlotFree(slot)) {
                    if (pinned) { ReportProblem(report, "pinned ordinal already used", tokens[1]); return EXA_CONFLICT; }
                    slot = g_originalSlotCount;            /* first free slot after the DLL's own */
                    while (slot < EXA_MAX_EXPORTS && !SlotFree(slot)) slot++;
                    if (slot >= EXA_MAX_EXPORTS) return EXA_TOO_LARGE;
                    report->forwardersMoved++;
                }
                offset = PoolAdd(tokens[4].text, tokens[4].length);
                if (offset == 0xFFFFFFFFu) return EXA_TOO_LARGE;
                UseSlot(slot, SLOT_FORWARDER, offset);
                if (named && !AddName(tokens[3], slot)) return EXA_TOO_LARGE;
                report->forwardersAdded++;
            } else if (TokenEquals(tokens[0], "synonym") && count == 5) {
                /* "synonym ORDINAL MODE NAME ORIGINAL": a second name for code
                   this DLL already exports -- the name a later Windows gave
                   the same function (Windows XP's setupapi exports Windows
                   2000's StringTableInitialize as pSetupStringTableInitialize).
                   The new export's address is the ORIGINAL export's code, so
                   both names reach the one function. Placed like a forwarder:
                   a name the DLL exports already is left out (the DLL's own
                   wins), an "any" ordinal that is taken moves, a "pin" fails. */
                int pinned = TokenEquals(tokens[2], "pin");
                EXA_UINT32 code;
                if (!pinned && !TokenEquals(tokens[2], "any")) { ReportProblem(report, "bad synonym mode", tokens[2]); return EXA_BAD_RECIPE; }
                if (pass != (pinned ? 2 : 3)) continue;
                if (TokenNumber(tokens[1], &ordinal) || ordinal < g_ordinalBase) {
                    ReportProblem(report, "bad ordinal", tokens[1]); return EXA_BAD_RECIPE;
                }
                if (FindName(tokens[3]) >= 0) { report->synonymsNative++; continue; }
                code = OriginalCode(tokens[4]);
                if (code == 0) { ReportProblem(report, "no original code for synonym", tokens[4]); return EXA_CONFLICT; }
                slot = ordinal - g_ordinalBase;
                if (!SlotFree(slot)) {
                    if (pinned) { ReportProblem(report, "pinned ordinal already used", tokens[1]); return EXA_CONFLICT; }
                    slot = g_originalSlotCount;            /* first free slot after the DLL's own */
                    while (slot < EXA_MAX_EXPORTS && !SlotFree(slot)) slot++;
                    if (slot >= EXA_MAX_EXPORTS) return EXA_TOO_LARGE;
                    report->forwardersMoved++;
                }
                UseSlot(slot, SLOT_CODE, code);
                if (!AddName(tokens[3], slot)) return EXA_TOO_LARGE;
                report->synonymsAdded++;
            } else if (TokenEquals(tokens[0], "redirect") && count == 3) {
                int index;
                if (pass != 4) continue;
                index = FindName(tokens[1]);
                if (index < 0 || g_nameIsNew[index]) { ReportProblem(report, "redirected export missing", tokens[1]); return EXA_CONFLICT; }
                offset = PoolAdd(tokens[2].text, tokens[2].length);
                if (offset == 0xFFFFFFFFu) return EXA_TOO_LARGE;
                g_slotKind[g_nameSlot[index]] = SLOT_FORWARDER;
                g_slotValue[g_nameSlot[index]] = offset;
                report->redirects++;
            } else if (TokenEquals(tokens[0], "reroute") && count == 3) {
                /* An existing export of the DLL's own code, repointed at a
                   routine: its name and ordinal stay. */
                int index, routineIndex;
                if (pass != 4) continue;
                index = FindName(tokens[1]);
                if (index < 0 || g_nameIsNew[index] || g_nameSlot[index] >= g_originalSlotCount ||
                    g_slotKind[g_nameSlot[index]] != SLOT_CODE) {
                    ReportProblem(report, "rerouted export missing or not code", tokens[1]);
                    return EXA_CONFLICT;
                }
                routineIndex = FindRoutine(tokens[2]);
                if (routineIndex < 0) { ReportProblem(report, "reroute to an undefined routine", tokens[2]); return EXA_BAD_RECIPE; }
                g_slotKind[g_nameSlot[index]] = SLOT_ROUTINE;
                g_slotValue[g_nameSlot[index]] = (EXA_UINT32)routineIndex;
                g_slotEntryOffset[g_nameSlot[index]] = 0;
                g_routines[routineIndex].exported = 1;
                report->reroutes++;
            } else {
                ReportProblem(report, "unknown recipe line", tokens[0]);
                return EXA_BAD_RECIPE;
            }
        }
    }
    return EXA_OK;
}

/*===========================================================================
  Section 4 -- writing the augmented image.
===========================================================================*/
/* Characteristics of the new section: initialised, readable data; with
   routines also code that may be executed. */
#define EXA_SECTION_DATA          0x40000040u   /* CNT_INITIALIZED_DATA | MEM_READ */
#define EXA_SECTION_DATA_AND_CODE 0x60000060u   /* + CNT_CODE | MEM_EXECUTE        */
/* The standard PE image checksum (CheckSumMappedFile): 16-bit one's-complement
   style sum with the CheckSum field taken as zero, plus the file length. */
static EXA_UINT32 ImageChecksum(const EXA_BYTE *image, EXA_UINT32 size, EXA_UINT32 checksumOffset)
{
    EXA_UINT32 total = 0, i;
    for (i = 0; i + 1 < size; i += 2) {
        EXA_UINT32 word = (i == checksumOffset || i == checksumOffset + 2) ? 0 : Read16(image + i);
        total += word;
        total = (total & 0xFFFF) + (total >> 16);
    }
    if (size & 1) {
        total += image[size - 1];
        total = (total & 0xFFFF) + (total >> 16);
    }
    total = (total & 0xFFFF) + (total >> 16);
    total = (total + (total >> 16)) & 0xFFFF;
    return total + size;
}

static EXA_STATUS WriteImage(const EXA_PE *pe, EXA_UINT32 directoryOffset, EXA_BYTE *output,
                             EXA_UINT32 outputCapacity, EXA_UINT32 *outputSize, EXA_REPORT *report)
{
    EXA_UINT32 i, sectionEnd = 0, rawEnd = 0, firstRaw = 0xFFFFFFFFu;
    EXA_UINT32 newVirtualAddress, newRaw, tablesSize, exportDataSize, blobSize, blobRaw, totalSize;
    EXA_UINT32 functionTable, nameTable, ordinalTable, stringsRva, newHeader, timeStamp;
    EXA_BYTE *blob;
    EXA_TOKEN none = { 0, 0 };

    for (i = 0; i < pe->sectionCount; i++) {
        const EXA_BYTE *header = SectionHeader(pe, i);
        EXA_UINT32 virtualSize = Read32(header + 8), virtualAddress = Read32(header + 12);
        EXA_UINT32 rawSize = Read32(header + 16), rawPointer = Read32(header + 20);
        EXA_UINT32 span = virtualSize ? virtualSize : rawSize;
        if (virtualAddress + span > sectionEnd) sectionEnd = virtualAddress + span;
        if (rawPointer + rawSize > rawEnd) rawEnd = rawPointer + rawSize;
        if (rawSize && rawPointer < firstRaw) firstRaw = rawPointer;
    }
    newVirtualAddress = AlignUp(sectionEnd, pe->sectionAlignment);
    /* After ALL file content: some DLLs keep a debug record past the last
       section that the Debug directory addresses by file offset. */
    newRaw = AlignUp(rawEnd > pe->size ? rawEnd : pe->size, pe->fileAlignment);

    /* The export data ([Export] covers exactly it), then each exported
       routine at a 16-byte boundary -- outside that range, so its entry reads
       as code. */
    tablesSize = 40 + 4 * g_slotCount + 4 * g_nameCount + 2 * g_nameCount;
    exportDataSize = tablesSize + g_poolUsed;
    blobSize = exportDataSize;
    for (i = 0; i < g_routineCount; i++) {
        if (!g_routines[i].exported) continue;
        g_routines[i].sectionOffset = AlignUp(blobSize, EXA_ROUTINE_ALIGNMENT);
        blobSize = g_routines[i].sectionOffset + g_routines[i].length;
        report->routinesPlaced++;
    }
    blobRaw = AlignUp(blobSize, pe->fileAlignment);
    totalSize = newRaw + blobRaw;
    *outputSize = totalSize;
    if (totalSize > outputCapacity) return EXA_OUTPUT_TOO_SMALL;

    /* The new section header goes right after the section table, inside the
       header slack before the first section's raw data. */
    newHeader = pe->sectionTable + 40 * pe->sectionCount;
    if (newHeader + 40 > firstRaw) { ReportProblem(report, "no header room for another section", none); return EXA_CONFLICT; }

    CopyBytes(output, pe->image, pe->size);
    ZeroBytes(output + pe->size, totalSize - pe->size);

    /* A data directory in the bytes the new header takes: the bound-import
       table may live there (dropped: the loader then snaps imports normally);
       anything else would be corrupted, so the DLL is left alone. */
    for (i = 0; i < pe->directoryCount; i++) {
        EXA_UINT32 rva = Read32(output + pe->directories + 8 * i), size = Read32(output + pe->directories + 8 * i + 4);
        if (size && rva < newHeader + 40 && newHeader < rva + size) {
            if (i == 11) { Write32(output + pe->directories + 8 * 11, 0); Write32(output + pe->directories + 8 * 11 + 4, 0); }
            else { ReportProblem(report, "a data directory lies in the header slack", none); return EXA_CONFLICT; }
        }
    }

    /* The blob: [directory][address table][name pointers][ordinals][strings]. */
    blob = output + newRaw;
    functionTable = newVirtualAddress + 40;
    nameTable = functionTable + 4 * g_slotCount;
    ordinalTable = nameTable + 4 * g_nameCount;
    stringsRva = newVirtualAddress + tablesSize;
    CopyBytes(blob, pe->image + directoryOffset, 16);            /* flags, stamp, version, DLL name */
    Write32(blob + 16, g_ordinalBase);
    Write32(blob + 20, g_slotCount);
    Write32(blob + 24, g_nameCount);
    Write32(blob + 28, functionTable);
    Write32(blob + 32, nameTable);
    Write32(blob + 36, ordinalTable);
    for (i = 0; i < g_slotCount; i++) {
        EXA_UINT32 value = g_slotKind[i] == SLOT_FORWARDER ? stringsRva + g_slotValue[i]
                         : g_slotKind[i] == SLOT_CODE ? g_slotValue[i]
                         : g_slotKind[i] == SLOT_ROUTINE ? newVirtualAddress + g_routines[g_slotValue[i]].sectionOffset +
                                                            g_slotEntryOffset[i]
                         : 0;
        Write32(blob + 40 + 4 * i, value);
    }
    for (i = 0; i < g_nameCount; i++) {
        Write32(blob + 40 + 4 * g_slotCount + 4 * i, g_nameIsNew[i] ? stringsRva + g_nameValue[i] : g_nameValue[i]);
        Write16(blob + 40 + 4 * g_slotCount + 4 * g_nameCount + 2 * i, g_nameSlot[i]);
    }
    CopyBytes(blob + tablesSize, (const EXA_BYTE *)g_pool, g_poolUsed);

    /* The routines, each call resolved to the original code it names:
       rel32 = target - (address of the next instruction). */
    for (i = 0; i < g_routineCount; i++) {
        const EXA_ROUTINE *routine = &g_routines[i];
        EXA_UINT32 routineRva = newVirtualAddress + routine->sectionOffset, call;
        if (!routine->exported) continue;
        CopyBytes(blob + routine->sectionOffset, routine->code, routine->length);
        for (call = 0; call < routine->callCount; call++)
            Write32(blob + routine->sectionOffset + routine->callField[call],
                    routine->callTarget[call] - (routineRva + routine->callField[call] + 4));
    }

    /* Section header ".exfwd": initialised, readable data -- and code when
       it holds routines. */
    ZeroBytes(output + newHeader, 40);
    CopyBytes(output + newHeader, (const EXA_BYTE *)kExportSectionName, EXA_EXPORT_SECTION_NAME_LENGTH);
    Write32(output + newHeader + 8, blobSize);
    Write32(output + newHeader + 12, newVirtualAddress);
    Write32(output + newHeader + 16, blobRaw);
    Write32(output + newHeader + 20, newRaw);
    Write32(output + newHeader + 36, report->routinesPlaced ? EXA_SECTION_DATA_AND_CODE : EXA_SECTION_DATA);
    Write16(output + pe->fileHeader + 2, pe->sectionCount + 1);
    Write32(output + pe->optionalHeader + 56, AlignUp(newVirtualAddress + blobSize, pe->sectionAlignment));
    Write32(output + pe->directories, newVirtualAddress);           /* [Export] */
    Write32(output + pe->directories + 4, exportDataSize);

    /* Invalidate bindings to the original (see the header) and checksum. */
    timeStamp = Read32(output + pe->fileHeader + 4);
    Write32(output + pe->fileHeader + 4, timeStamp + 1);
    Write32(output + pe->optionalHeader + 64, 0);
    Write32(output + pe->optionalHeader + 64, ImageChecksum(output, totalSize, pe->optionalHeader + 64));
    return EXA_OK;
}

/*===========================================================================
  Section 5 -- entry points.
===========================================================================*/
EXA_STATUS ExAugmentApply(const EXA_BYTE *image, EXA_UINT32 imageSize,
                          const char *recipe, EXA_UINT32 recipeSize,
                          const char *dllName,
                          EXA_BYTE *output, EXA_UINT32 outputCapacity,
                          EXA_UINT32 *outputSize, EXA_REPORT *report)
{
    EXA_PE pe;
    EXA_LINE_READER block;
    EXA_UINT32 exportRva, exportSize, directoryOffset;
    EXA_STATUS status;

    ZeroBytes((EXA_BYTE *)report, sizeof(*report));
    *outputSize = 0;
    if (!FindBlock(&block, recipe, recipeSize, dllName)) return EXA_NOT_IN_RECIPE;
    if (!PeParse(&pe, image, imageSize)) return EXA_BAD_IMAGE;
    if (HasExportSection(&pe)) return EXA_ALREADY_AUGMENTED;   /* never augment twice */
    status = LoadExports(&pe, &exportRva, &exportSize, &directoryOffset);
    if (status != EXA_OK) return status;
    status = ApplyEdits(&pe, block, report);
    if (status != EXA_OK) return status;
    return WriteImage(&pe, directoryOffset, output, outputCapacity, outputSize, report);
}

int ExAugmentIsAugmented(const EXA_BYTE *image, EXA_UINT32 imageSize)
{
    EXA_PE pe;
    if (!PeParse(&pe, image, imageSize)) return -1;
    return HasExportSection(&pe);
}

int ExAugmentRecipeDll(const char *recipe, EXA_UINT32 recipeSize, EXA_UINT32 index,
                       char *name, EXA_UINT32 capacity)
{
    EXA_LINE_READER reader;
    EXA_TOKEN tokens[6];
    EXA_UINT32 seen = 0, i;
    int count;
    reader.text = recipe; reader.size = recipeSize; reader.position = 0;
    while ((count = NextLine(&reader, tokens)) >= 0) {
        if (count < 2 || !TokenEquals(tokens[0], "dll")) continue;
        if (seen++ != index) continue;
        if (tokens[1].length + 1 > capacity) return 0;
        for (i = 0; i < tokens[1].length; i++) name[i] = tokens[1].text[i];
        name[tokens[1].length] = 0;
        return 1;
    }
    return 0;
}

/*===========================================================================
  Section 6 -- where the augmented image sits (see exaugment.h).
===========================================================================*/
#define EXA_OPTIONAL_HEADER_IMAGE_BASE      28u    /* IMAGE_OPTIONAL_HEADER32.ImageBase   */
#define EXA_OPTIONAL_HEADER_SIZE_OF_IMAGE   56u    /* ...SizeOfImage                      */
#define EXA_OPTIONAL_HEADER_CHECKSUM        64u    /* ...CheckSum                         */
#define EXA_FILE_HEADER_CHARACTERISTICS     18u    /* IMAGE_FILE_HEADER.Characteristics   */
#define EXA_FILE_RELOCS_STRIPPED            0x0001u
#define EXA_DIRECTORY_BASE_RELOCATION       5u     /* IMAGE_DIRECTORY_ENTRY_BASERELOC     */
#define EXA_RELOCATION_BLOCK_HEADER_BYTES   8u     /* VirtualAddress, SizeOfBlock         */
#define EXA_RELOCATION_OFFSET_MASK          0x0FFFu
#define EXA_RELOCATION_TYPE_SHIFT           12u
#define EXA_REL_BASED_ABSOLUTE              0u     /* padding: no fix-up                  */
#define EXA_REL_BASED_HIGH                  1u     /* 16 bits += high 16 bits of the move */
#define EXA_REL_BASED_LOW                   2u     /* 16 bits += low 16 bits of the move  */
#define EXA_REL_BASED_HIGHLOW               3u     /* 32 bits += the move                 */

int ExAugmentImageRange(const EXA_BYTE *image, EXA_UINT32 imageSize,
                        EXA_UINT32 *base, EXA_UINT32 *size)
{
    EXA_PE pe;
    if (!PeParse(&pe, image, imageSize)) return 0;
    *base = Read32(image + pe.optionalHeader + EXA_OPTIONAL_HEADER_IMAGE_BASE);
    *size = Read32(image + pe.optionalHeader + EXA_OPTIONAL_HEADER_SIZE_OF_IMAGE);
    return 1;
}

int ExAugmentRangeTaken(const EXA_RANGE *occupied, EXA_UINT32 count,
                        EXA_UINT32 start, EXA_UINT32 size)
{
    EXA_UINT32 end = start + size, i;
    if (end < start) return 1;                       /* past the top of the address space */
    for (i = 0; i < count; i++)
        if (occupied[i].start < end && start < occupied[i].end) return 1;
    return 0;
}

/* A candidate base fits when the whole image lies inside [lowest, highest)
   and overlaps nothing occupied. */
static int BaseFits(const EXA_RANGE *occupied, EXA_UINT32 count, EXA_UINT32 size,
                    EXA_UINT32 candidate, EXA_UINT32 lowest, EXA_UINT32 highest)
{
    if (candidate < lowest || candidate > highest - size) return 0;
    return !ExAugmentRangeTaken(occupied, count, candidate, size);
}

int ExAugmentChooseBase(const EXA_RANGE *occupied, EXA_UINT32 count, EXA_UINT32 size,
                        EXA_UINT32 preferred, EXA_UINT32 lowest, EXA_UINT32 highest,
                        EXA_UINT32 *base)
{
    const EXA_UINT32 granularity = EXA_ALLOCATION_GRANULARITY;
    EXA_UINT32 origin = preferred & ~(granularity - 1u), distance;

    if ((lowest & (granularity - 1u)) != 0) {                   /* the first boundary at or above */
        if (lowest > 0xFFFFFFFFu - granularity) return 0;
        lowest = (lowest + granularity - 1u) & ~(granularity - 1u);
    }
    if (size == 0 || highest <= lowest || size > highest - lowest) return 0;
    for (distance = 0; ; distance += granularity) {
        /* Below: origin - distance, while it does not fall under lowest. */
        int belowExists = origin >= lowest && origin - lowest >= distance;
        /* Above: origin + distance, while the image still ends by highest. */
        int aboveExists = origin + distance >= origin && origin + distance <= highest - size;
        if (!belowExists && !aboveExists) return 0;
        if (belowExists && BaseFits(occupied, count, size, origin - distance, lowest, highest)) {
            *base = origin - distance;
            return 1;
        }
        if (distance != 0 && aboveExists &&
            BaseFits(occupied, count, size, origin + distance, lowest, highest)) {
            *base = origin + distance;
            return 1;
        }
        if (distance > 0xFFFFFFFFu - granularity) return 0;
    }
}

/* The file offset of `length` bytes at an RVA, when all of them lie inside one
   section's raw data (and so inside the file); 0 otherwise. */
static int RvaSpanToOffset(const EXA_PE *pe, EXA_UINT32 rva, EXA_UINT32 length, EXA_UINT32 *offset)
{
    EXA_UINT32 i;
    for (i = 0; i < pe->sectionCount; i++) {
        const EXA_BYTE *header = SectionHeader(pe, i);
        EXA_UINT32 virtualAddress = Read32(header + 12);
        EXA_UINT32 rawSize = Read32(header + 16), rawPointer = Read32(header + 20);
        if (rva < virtualAddress || rva - virtualAddress >= rawSize) continue;
        if (length > rawSize - (rva - virtualAddress)) return 0;   /* runs past the raw data */
        *offset = rawPointer + (rva - virtualAddress);
        return *offset <= pe->size && length <= pe->size - *offset;
    }
    return 0;
}

EXA_STATUS ExAugmentRebase(EXA_BYTE *image, EXA_UINT32 imageSize, EXA_UINT32 newBase,
                           EXA_REPORT *report)
{
    EXA_PE pe;
    EXA_UINT32 oldBase, delta, directoryRva, directorySize, directoryOffset, position, pass;
    EXA_TOKEN none = { 0, 0 };

    ZeroBytes((EXA_BYTE *)report, sizeof(*report));
    if (!PeParse(&pe, image, imageSize) || (newBase & (EXA_ALLOCATION_GRANULARITY - 1u)) != 0)
        return EXA_BAD_IMAGE;
    oldBase = Read32(image + pe.optionalHeader + EXA_OPTIONAL_HEADER_IMAGE_BASE);
    if (newBase == oldBase) return EXA_OK;
    if (Read16(image + pe.fileHeader + EXA_FILE_HEADER_CHARACTERISTICS) & EXA_FILE_RELOCS_STRIPPED) {
        ReportProblem(report, "the image has no relocations", none);
        return EXA_CONFLICT;
    }
    if (pe.directoryCount <= EXA_DIRECTORY_BASE_RELOCATION) {
        ReportProblem(report, "the image has no relocation directory", none);
        return EXA_CONFLICT;
    }
    directoryRva = Read32(image + pe.directories + 8 * EXA_DIRECTORY_BASE_RELOCATION);
    directorySize = Read32(image + pe.directories + 8 * EXA_DIRECTORY_BASE_RELOCATION + 4);
    if (directoryRva == 0 || directorySize == 0) {
        ReportProblem(report, "the image has no relocations", none);
        return EXA_CONFLICT;
    }
    if (!RvaSpanToOffset(&pe, directoryRva, directorySize, &directoryOffset)) {
        ReportProblem(report, "the relocation directory lies outside the file's data", none);
        return EXA_CONFLICT;
    }
    delta = newBase - oldBase;                   /* modulo 2^32, as the loader adds it */

    /* Pass 0 checks every block and every entry, pass 1 applies them: an image
       this function cannot move is left exactly as it was. */
    for (pass = 0; pass < 2; pass++) {
        for (position = 0; position < directorySize; ) {
            const EXA_BYTE *block = image + directoryOffset + position;
            EXA_UINT32 pageRva, blockSize, entryCount, entry;
            if (directorySize - position < EXA_RELOCATION_BLOCK_HEADER_BYTES) {
                ReportProblem(report, "a relocation block is cut short", none);
                return EXA_CONFLICT;
            }
            pageRva = Read32(block);
            blockSize = Read32(block + 4);
            if (blockSize < EXA_RELOCATION_BLOCK_HEADER_BYTES || blockSize > directorySize - position ||
                (blockSize & 1u) != 0) {
                ReportProblem(report, "a relocation block has an impossible size", none);
                return EXA_CONFLICT;
            }
            entryCount = (blockSize - EXA_RELOCATION_BLOCK_HEADER_BYTES) / 2;
            for (entry = 0; entry < entryCount; entry++) {
                EXA_UINT32 value = Read16(block + EXA_RELOCATION_BLOCK_HEADER_BYTES + 2 * entry);
                EXA_UINT32 type = value >> EXA_RELOCATION_TYPE_SHIFT;
                EXA_UINT32 fixupRva = pageRva + (value & EXA_RELOCATION_OFFSET_MASK);
                EXA_UINT32 width, fixupOffset;
                EXA_BYTE *fixup;
                if (type == EXA_REL_BASED_ABSOLUTE) continue;
                width = type == EXA_REL_BASED_HIGHLOW ? 4u
                      : (type == EXA_REL_BASED_HIGH || type == EXA_REL_BASED_LOW) ? 2u : 0u;
                if (width == 0) {
                    ReportProblem(report, "a relocation of a type ExAugmentRebase does not apply", none);
                    return EXA_CONFLICT;
                }
                if (fixupRva < pageRva || !RvaSpanToOffset(&pe, fixupRva, width, &fixupOffset)) {
                    ReportProblem(report, "a fix-up lies outside the file's data", none);
                    return EXA_CONFLICT;
                }
                if (pass == 0) continue;
                fixup = image + fixupOffset;
                if (type == EXA_REL_BASED_HIGHLOW)   Write32(fixup, Read32(fixup) + delta);
                else if (type == EXA_REL_BASED_HIGH) Write16(fixup, (Read16(fixup) + (delta >> 16)) & 0xFFFFu);
                else                                 Write16(fixup, (Read16(fixup) + delta) & 0xFFFFu);
            }
            position += blockSize;
        }
    }

    Write32(image + pe.optionalHeader + EXA_OPTIONAL_HEADER_IMAGE_BASE, newBase);
    Write32(image + pe.optionalHeader + EXA_OPTIONAL_HEADER_CHECKSUM, 0);
    Write32(image + pe.optionalHeader + EXA_OPTIONAL_HEADER_CHECKSUM,
            ImageChecksum(image, imageSize, pe.optionalHeader + EXA_OPTIONAL_HEADER_CHECKSUM));
    return EXA_OK;
}
