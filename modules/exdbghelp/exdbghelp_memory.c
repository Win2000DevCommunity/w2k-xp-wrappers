/*===========================================================================
  exdbghelp_memory.c -- the memory ranges a minidump carries, as Windows XP's
                        dbghelp.dll 5.1.2600.5512 collects them.

  Besides the thread stacks (written with their threads), a dump holds a list
  of memory ranges, each with the reason it is there: a module's writable
  data sections (MiniDumpWithDataSegs), the bytes around each thread's
  instruction pointer, the PEB and TEBs and what they point at
  (MiniDumpWithProcessThreadData), private read/write memory, memory around
  values found on the stacks (MiniDumpWithIndirectlyReferencedMemory), and
  ranges a MemoryCallback asks for. XP keeps them in one list:

    * a new range first loses its unreadable pages at both ends (XP probes
      one byte per page), so a range that cannot be read at all adds nothing;
    * it then absorbs every listed range it overlaps or touches -- the
      result is marked "merged" -- and goes to the END of the list;
    * the stacks are carved out of the list again before the layout, since
      the thread list writes them.

  The list order is the order of the memory descriptors in the file, so these
  rules are kept exactly (XP: FUN_59a8c6b2 add, FUN_59a8c93d carve,
  FUN_59a8bd70 unlink).

  This file also has the generator's small helpers (lists, wide strings, the
  allocator wrapper) and the PE header parser XP uses on module images.
===========================================================================*/
#include "exdbghelp_private.h"

/*---------------------------------------------------------------------------
  The compiler's helpers. There is no C runtime: the compiler may still copy
  a structure with memcpy or clear one with memset, so this module supplies
  both (not exported), and divides 64-bit values with ExDbgDivide64 instead
  of the runtime's __aulldiv.
---------------------------------------------------------------------------*/
#ifndef EXDBGHELP_HOSTED      /* host test builds use the C library's own */
void *memcpy(void *target, const void *source, unsigned int bytes)
{
    BYTE *write = (BYTE *)target;
    const BYTE *read = (const BYTE *)source;
    while (bytes--) *write++ = *read++;
    return target;
}

void *memset(void *target, int value, unsigned int bytes)
{
    BYTE *write = (BYTE *)target;
    while (bytes--) *write++ = (BYTE)value;
    return target;
}
#endif

/* value / divisor by shift and subtract (64 steps). */
ULONG64 ExDbgDivide64(ULONG64 value, DWORD divisor)
{
    ULONG64 quotient = 0, remainder = 0;
    int bit;
    for (bit = 63; bit >= 0; bit--) {
        remainder = (remainder << 1) | ((value >> bit) & 1);
        if (remainder >= divisor) {
            remainder -= divisor;
            quotient |= 1ULL << bit;
        }
    }
    return quotient;
}

/*---------------------------------------------------------------------------
  Lists and helpers.
---------------------------------------------------------------------------*/
void ExDbgListInit(EXDBG_LIST *head)
{
    head->Next = head;
    head->Previous = head;
}

/* InsertTailList. */
void ExDbgListAppend(EXDBG_LIST *head, EXDBG_LIST *entry)
{
    EXDBG_LIST *last = head->Previous;
    entry->Next = head;
    entry->Previous = last;
    last->Next = entry;
    head->Previous = entry;
}

void ExDbgListRemove(EXDBG_LIST *entry)
{
    entry->Previous->Next = entry->Next;
    entry->Next->Previous = entry->Previous;
}

DWORD ExDbgWideLength(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* XP's bounded wide copy (FUN_59a8bded): copies at most capacity - 1
   characters and always terminates (when capacity > 1). */
void ExDbgCopyWide(WCHAR *target, const WCHAR *source, int capacity)
{
    WCHAR *write = target;
    if (capacity <= 0) return;
    if (capacity == 1) return;              /* XP writes nothing at all then */
    while (capacity > 1) {
        WCHAR unit = *source++;
        *write++ = unit;
        if (unit == 0) return;
        capacity--;
    }
    *write = 0;
}

/* wcscmp (XP's FUN_59a8be58): <0, 0, >0 by code unit. */
int ExDbgCompareWide(const WCHAR *first, const WCHAR *second)
{
    for (;;) {
        if (*first == 0) return *second != 0 ? -1 : 0;
        if (*first < *second) return -1;
        if (*first > *second) return 1;
        first++;
        second++;
    }
}

/* XP's allocation wrapper (FUN_59a8bf18): zeroed memory from the process
   heap; a failure is remembered in the status bits the header carries. */
void *ExDbgAllocate(EXDBG_DUMP *dump, DWORD bytes)
{
    void *block = ExDbgSystemAllocate(bytes);
    if (block == NULL) dump->Status |= EXDBG_STATUS_NO_MEMORY;
    return block;
}

void ExDbgFree(void *block)
{
    ExDbgSystemFree(block);
}

/*---------------------------------------------------------------------------
  PE headers (XP: FUN_59a8edc8 checks "MZ", "PE\0\0" and the optional header
  magic). Returns the three values a module entry needs and where the section
  table starts. Unlike XP's (which relies on an exception handler), the
  reads are bounded by what is available.
---------------------------------------------------------------------------*/
#define IMAGE_DOS_SIGNATURE_MZ        0x5A4D
#define IMAGE_NT_SIGNATURE_PE         0x00004550UL
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC 0x10B
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x20B

static DWORD ReadDword(const BYTE *at) { return at[0] | (at[1] << 8) | (at[2] << 16) | ((DWORD)at[3] << 24); }
static WORD  ReadWord(const BYTE *at)  { return (WORD)(at[0] | (at[1] << 8)); }

BOOL ExDbgParseNtHeaders(const BYTE *image, DWORD available, DWORD *sizeOfImage,
                         DWORD *checkSum, DWORD *timeDateStamp, DWORD *sectionTableOffset,
                         DWORD *numberOfSections)
{
    DWORD ntOffset;
    WORD magic;
    if (image == NULL || image == (const BYTE *)(ULONG_PTR)-1) return FALSE;
    if (available < 0x40 || ReadWord(image) != IMAGE_DOS_SIGNATURE_MZ) return FALSE;
    ntOffset = ReadDword(image + 0x3C);                       /* e_lfanew */
    if (ntOffset > available || available - ntOffset < 0x18 + 0x60) return FALSE;
    if (ReadDword(image + ntOffset) != IMAGE_NT_SIGNATURE_PE) return FALSE;
    magic = ReadWord(image + ntOffset + 0x18);
    if (magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC && magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return FALSE;
    /* SizeOfImage and CheckSum sit at the same offsets in both optional
       header formats (XP converts a 32-bit header to the 64-bit layout and
       reads them there). */
    if (timeDateStamp)      *timeDateStamp = ReadDword(image + ntOffset + 0x08);
    if (sizeOfImage)        *sizeOfImage = ReadDword(image + ntOffset + 0x18 + 0x38);
    if (checkSum)           *checkSum = ReadDword(image + ntOffset + 0x18 + 0x40);
    if (numberOfSections)   *numberOfSections = ReadWord(image + ntOffset + 0x06);
    if (sectionTableOffset) *sectionTableOffset = ntOffset + 0x18 + ReadWord(image + ntOffset + 0x14);
    return TRUE;
}

/*---------------------------------------------------------------------------
  The range list.
---------------------------------------------------------------------------*/
static int Compare64(ULONG64 first, ULONG64 second) { return first < second ? -1 : first > second ? 1 : 0; }

static ULONG64 NextPage(ULONG64 address, DWORD pageSize)
{
    return (address + pageSize) & ~(ULONG64)(pageSize - 1);
}

/* XP: FUN_59a8bd70. */
static void UnlinkBlock(EXDBG_PROCESS *process, EXDBG_MEMORY_BLOCK *block)
{
    ExDbgListRemove(&block->Link);
    process->NumberOfMemoryBlocks--;
    process->SizeOfMemoryBlocks -= block->Size;
}

/* XP: FUN_59a8c6b2. */
HRESULT ExDbgAddMemoryBlock(EXDBG_DUMP *dump, EXDBG_PROCESS *process, DWORD type,
                            ULONG64 start, DWORD size)
{
    ULONG64 end = start + size;
    ULONG64 page;
    BYTE probe;
    EXDBG_MEMORY_BLOCK *reuse = NULL;
    EXDBG_LIST *link;

    if (end < start) end = ~(ULONG64)0;                 /* the range wraps: up to the top */
    if (start == end) return EXDBG_S_OK;
    /* A range of 4 GB or more, or one the total size could not hold. */
    if (((end - start) >> 32) != 0 || (DWORD)(end - start) > ~process->SizeOfMemoryBlocks) {
        dump->Status |= EXDBG_STATUS_MEMORY_RANGE;
        return EXDBG_E_INVALIDARG;
    }
    if (end <= start) return EXDBG_S_OK;

    /* Drop the unreadable pages at the start. */
    while (ExDbgSystemReadMemory(dump->System, dump->ProcessHandle, start, &probe, 1) != EXDBG_S_OK) {
        start = NextPage(start, dump->PageSize);
        if (start == 0) return EXDBG_S_OK;
        if (start >= end) break;
    }
    if (end <= start) return EXDBG_S_OK;

    /* Stop at the first unreadable page after that. */
    page = NextPage(start, dump->PageSize);
    while (page < end) {
        if (ExDbgSystemReadMemory(dump->System, dump->ProcessHandle, page, &probe, 1) != EXDBG_S_OK) {
            end = page;
            break;
        }
        page = NextPage(page, dump->PageSize);
        if (page == 0) break;
    }

    /* Absorb every range this one overlaps or touches. */
    for (link = process->MemoryBlocks.Next; link != &process->MemoryBlocks; ) {
        EXDBG_MEMORY_BLOCK *block = EXDBG_CONTAINER(link, EXDBG_MEMORY_BLOCK, Link);
        ULONG64 blockEnd = block->Start + block->Size;
        link = link->Next;
        if (Compare64(block->Start, end) <= 0 && Compare64(start, blockEnd) <= 0) {
            if (block->Start < start) start = block->Start;
            if (end < blockEnd) end = blockEnd;
            type = EXDBG_MEMORY_MERGED;
            UnlinkBlock(process, block);
            if (reuse == NULL) reuse = block;
            else ExDbgFree(block);
        }
    }
    if (reuse == NULL) {
        reuse = (EXDBG_MEMORY_BLOCK *)ExDbgAllocate(dump, sizeof(EXDBG_MEMORY_BLOCK));
        if (reuse == NULL) return EXDBG_E_OUTOFMEMORY;
    }
    reuse->Start = start;
    reuse->Size = ((end - start) >> 32) == 0 ? (DWORD)(end - start) : 0xFFFFFFFFUL;
    reuse->Type = type;
    ExDbgListAppend(&process->MemoryBlocks, &reuse->Link);
    process->NumberOfMemoryBlocks++;
    process->SizeOfMemoryBlocks += reuse->Size;
    return EXDBG_S_OK;
}

/* Carve [start, start + size) out of every listed range (XP: FUN_59a8c93d).
   A range that sticks out on both sides keeps its head and has its tail
   added back as a new range, after which the scan starts over. */
void ExDbgRemoveMemoryRange(EXDBG_DUMP *dump, EXDBG_PROCESS *process, ULONG64 start, DWORD size)
{
    ULONG64 end = start + size;
    EXDBG_LIST *link;
restart:
    for (link = process->MemoryBlocks.Next; link != &process->MemoryBlocks; ) {
        EXDBG_MEMORY_BLOCK *block = EXDBG_CONTAINER(link, EXDBG_MEMORY_BLOCK, Link);
        ULONG64 blockEnd = block->Start + block->Size;
        link = link->Next;
        if (end <= block->Start || blockEnd <= start) continue;      /* no overlap */
        if (block->Start < start) {
            block->Size = (DWORD)(start - block->Start);              /* keep the head */
            if (end < blockEnd) {
                ExDbgAddMemoryBlock(dump, process, block->Type, end, (DWORD)(blockEnd - end));
                goto restart;
            }
            continue;
        }
        if (blockEnd <= end) {                                         /* covered: gone */
            UnlinkBlock(process, block);
            ExDbgFree(block);
        } else {                                                       /* keep the tail */
            block->Start = end;
            block->Size = (DWORD)(blockEnd - end);
        }
    }
}

/* The thread list writes the stacks: take them out of the range list
   (XP: FUN_59a8a57a; the second range of each thread, its IA-64 backing
   store, is always empty on x86). */
void ExDbgRemoveThreadStacks(EXDBG_DUMP *dump, EXDBG_PROCESS *process)
{
    EXDBG_LIST *link;
    for (link = process->Threads.Next; link != &process->Threads; link = link->Next) {
        EXDBG_THREAD *thread = EXDBG_CONTAINER(link, EXDBG_THREAD, Link);
        ExDbgRemoveMemoryRange(dump, process, thread->StackEnd,
                               (DWORD)(thread->StackBase - thread->StackEnd));
    }
}

/*---------------------------------------------------------------------------
  Where ranges come from.
---------------------------------------------------------------------------*/

/* The code around a thread's instruction pointer (XP: FUN_59a8d14e): a
   window of InstructionWindowSize bytes centred on it, shrunk from the left
   page by page until it can be read and still reaches the pointer. */
HRESULT ExDbgAddInstructionWindow(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_THREAD *thread)
{
    DWORD windowSize = dump->InstructionWindowSize;
    ULONG64 address;
    BYTE *buffer;
    HRESULT result = EXDBG_E_FAIL;

    if (windowSize == 0) return EXDBG_S_OK;
    address = thread->InstructionPointer - (windowSize >> 1);
    buffer = (BYTE *)ExDbgAllocate(dump, windowSize);
    if (buffer == NULL) return EXDBG_E_OUTOFMEMORY;
    for (;;) {
        DWORD bytesRead;
        DWORD skip;
        ULONG64 pageMask = ~(ULONG64)(dump->PageSize - 1);
        if (ExDbgSystemReadMemoryPartial(dump->System, dump->ProcessHandle, address, buffer,
                                         windowSize, &bytesRead) == EXDBG_S_OK &&
            thread->InstructionPointer < address + bytesRead) {
            result = ExDbgAddMemoryBlock(dump, process, EXDBG_MEMORY_INSTRUCTION_WINDOW,
                                         address, bytesRead);
            break;
        }
        if ((address & pageMask) == (thread->InstructionPointer & pageMask)) break;
        skip = (DWORD)((dump->PageSize - address) & (dump->PageSize - 1));  /* to the next page */
        windowSize -= skip;
        address += skip;
    }
    ExDbgFree(buffer);
    return result;
}

/* The PEB and what it points at (XP: FUN_59a8ca17). */
HRESULT ExDbgAddPebMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process)
{
    HRESULT result = EXDBG_S_OK;
    HRESULT step = ExDbgAddMemoryBlock(dump, process, EXDBG_MEMORY_PEB, process->Peb, process->PebSize);
    if (step != EXDBG_S_OK) result = step;
    if ((dump->DumpType & MiniDumpWithoutOptionalData) == 0) {
        step = ExDbgSystemAddPebMemory(dump->System, dump, process, EXDBG_MEMORY_PEB);
        if (step != EXDBG_S_OK) result = step;
    }
    return result;
}

/* A thread's TEB and what it points at (XP: FUN_59a8ca8c). */
HRESULT ExDbgAddTebMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_THREAD *thread)
{
    HRESULT result = EXDBG_S_OK;
    HRESULT step = ExDbgAddMemoryBlock(dump, process, EXDBG_MEMORY_TEB, thread->Teb, thread->TebSize);
    if (step != EXDBG_S_OK) result = step;
    if ((dump->DumpType & MiniDumpWithoutOptionalData) == 0) {
        step = ExDbgSystemAddTebMemory(dump->System, dump, process, thread, EXDBG_MEMORY_TEB);
        if (step != EXDBG_S_OK) result = step;
    }
    return result;
}

/* One section header: a writable, readable section of initialised or
   uninitialised data goes into the dump (XP: FUN_59a8cebc). */
#define IMAGE_SCN_CNT_INITIALIZED_DATA   0x00000040UL
#define IMAGE_SCN_CNT_UNINITIALIZED_DATA 0x00000080UL
#define IMAGE_SCN_MEM_READ               0x40000000UL
#define IMAGE_SCN_MEM_WRITE              0x80000000UL
#define IMAGE_SECTION_HEADER_SIZE        0x28

static HRESULT AddDataSection(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_MODULE *module,
                              const BYTE *section)
{
    DWORD characteristics = ReadDword(section + 0x24);
    if ((characteristics & IMAGE_SCN_MEM_WRITE) && (characteristics & IMAGE_SCN_MEM_READ) &&
        (characteristics & (IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA)))
        return ExDbgAddMemoryBlock(dump, process, EXDBG_MEMORY_DATA_SECTION,
                                   module->BaseOfImage + ReadDword(section + 0x0C),   /* VirtualAddress */
                                   ReadDword(section + 0x08));                        /* VirtualSize */
    return EXDBG_S_OK;
}

/* A module's data sections (XP: FUN_59a8cf03). The section table comes from
   the module's file when it can be mapped, else from the image in memory. */
void ExDbgAddDataSegments(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_MODULE *module)
{
    BYTE headers[0x200];
    const BYTE *view = NULL;
    const BYTE *image;
    DWORD fileSize = 0, available, sectionTable, sections, index;

    if (ExDbgSystemOpenMapping(dump->System, module->FullPath, &fileSize, NULL, 0, &view) != EXDBG_S_OK) {
        view = NULL;
        if (ExDbgSystemReadMemory(dump->System, dump->ProcessHandle, module->BaseOfImage,
                                  headers, sizeof(headers)) != EXDBG_S_OK) {
            dump->Status |= EXDBG_STATUS_UNREADABLE_IMAGE;
            return;
        }
        image = headers;
        available = sizeof(headers);
    } else {
        image = view;
        available = fileSize;
    }
    if (ExDbgParseNtHeaders(image, available, NULL, NULL, NULL, &sectionTable, &sections)) {
        for (index = 0; index < sections; index++) {
            DWORD offset = sectionTable + index * IMAGE_SECTION_HEADER_SIZE;
            if (view == NULL) {
                BYTE section[IMAGE_SECTION_HEADER_SIZE];
                if (ExDbgSystemReadMemory(dump->System, dump->ProcessHandle,
                                          module->BaseOfImage + offset, section, sizeof(section)) == EXDBG_S_OK)
                    AddDataSection(dump, process, module, section);
            } else if (offset <= available && available - offset >= IMAGE_SECTION_HEADER_SIZE) {
                AddDataSection(dump, process, module, view + offset);
            }
        }
    }
    if (view != NULL) ExDbgSystemCloseMapping(dump->System, view);
}

/* Private read/write memory (MiniDumpWithPrivateReadWriteMemory; XP:
   FUN_59a8cb0c): every committed private region that is writable, in
   pieces of at most 2 GB - 1. */
#define EXDBG_MEM_COMMIT            0x00001000UL
#define EXDBG_MEM_PRIVATE           0x00020000UL
#define EXDBG_PAGE_WRITABLE_MASK    0x00000044UL   /* PAGE_READWRITE | PAGE_EXECUTE_READWRITE */

HRESULT ExDbgAddPrivateReadWriteMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process)
{
    HRESULT result = EXDBG_S_OK;
    ULONG64 address = 0, base, size;
    DWORD protect, state, type;

    if ((dump->DumpType & MiniDumpWithPrivateReadWriteMemory) == 0) return EXDBG_S_OK;
    while (ExDbgSystemQueryVirtual(dump->System, dump->ProcessHandle, address, &base, &size,
                                   &protect, &state, &type) == EXDBG_S_OK) {
        address = base + size;
        if (state == EXDBG_MEM_COMMIT && (protect & EXDBG_PAGE_WRITABLE_MASK) && (type & EXDBG_MEM_PRIVATE)) {
            while (size != 0) {
                DWORD piece = size > 0x7FFFFFFFULL ? 0x7FFFFFFFUL : (DWORD)size;
                HRESULT step = ExDbgAddMemoryBlock(dump, process, EXDBG_MEMORY_PRIVATE_RW, base, piece);
                if (step != EXDBG_S_OK) result = step;
                base += piece;
                size -= piece;
            }
        }
    }
    return result;
}
