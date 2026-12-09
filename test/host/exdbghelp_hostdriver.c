/*===========================================================================
  exdbghelp_hostdriver.c -- runs ExDbghelp.dll's minidump writer and reader
  (modules/exdbghelp/) on the build host, for test/host/exdbghelp_hosttest.py.

  The generator's sources (exdbghelp.c, _gather.c, _memory.c, _write.c) are
  compiled unchanged; this file takes the place of exdbghelp_system.c --
  everything that touches Windows -- with a simulated Windows 2000 process:

      memory      4 KB pages of a 32-bit address space (readable or not) and
                  the regions VirtualQueryEx reports for them
      threads     three threads with contexts, TEBs (with the NT_TIB stack
                  bounds) and suspend counts; the third one's stack pointer
                  lies outside its stack
      modules     an EXE whose file can be mapped (with a CodeView and a misc
                  debug record, and a TimeDateStamp that differs from the one
                  in memory, so a test can tell where the identity came from)
                  and a DLL with no file (identity from memory)
      handles     an event, a file and a registry key
      the dump    written into a growing buffer at absolute offsets

  and adds failure injection (a thread that has exited or cannot be opened,
  a context that cannot be read, the Nth allocation or output write failing,
  an unreadable or broken module image, no process times, no PEB, another
  machine or Windows build).

  Commands (one per run; everything is printed on stdout):

  dump <type-hex> <exception 0|1|2> <user-streams 0|1> <callbacks 0|1|2> [option...]
      exception 0 none, 1 the pointers are the target's (ClientPointers),
      2 the pointers are the caller's; callbacks 1 records and edits (see
      Callback), 2 aborts at the first ModuleCallback, 3 as 1 but the memory
      callback asks for 4 GB - 1 bytes. Prints the callback
      sequence, "result=<0|1> error=<hex>", the file ("file <hex>"), the
      suspend balance of every thread, outstanding allocations and mappings.
      Options:
          open=<thread>:<hresult>   OpenThread fails for that thread
          context=<thread>          GetThreadContext fails for that thread
          alloc=<n>                 the n-th allocation from now fails
          writefail=<n>             the n-th output write fails
          notimes                   GetProcessTimes fails
          nopeb                     the PEB cannot be found
          nohandles                 the process has no handles
          machine=<hex>             the CPU type reported
          build=<decimal>           the Windows build number reported
          badfile                   the EXE's file is not a PE image
          unreadabledll             the DLL's headers cannot be read
          unreadablestack=<thread>  that thread's stack cannot be read
          nostack=<thread>          the callback drops that thread's stack
                                    (instead of the second thread's)
          quiet                     no "file" line
          memory                    also print the simulated memory
                                    ("region" and "page" lines)
  blocks <operation...>
      memory-range operations on an empty process model, then the list:
          readable:<page> / unreadable:<page>   a page of the address space
          allreadable                           every address reads as 0
          failalloc                             the next allocation fails
          add:<type>:<start>:<size>             ExDbgAddMemoryBlock
          remove:<start>:<size>                 ExDbgRemoveMemoryRange
  units
      the small helpers: 64-bit division, wide-string copy and compare, the
      PE header parser
  read <file> <stream-type-hex...>
      MiniDumpReadDumpStream on a dump file, for each stream type; also with
      every output pointer NULL
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exdbghelp_private.h"

/*---------------------------------------------------------------------------
  Simulated memory: 4 KB pages, and the regions VirtualQueryEx reports.
---------------------------------------------------------------------------*/
#define PAGE 0x1000UL
typedef struct { DWORD Address; BOOL Readable; BYTE Data[PAGE]; } FAKE_PAGE;
typedef struct { DWORD Base, Size, Protect, State, Type; } FAKE_REGION;

#define MEM_COMMIT_STATE   0x1000UL
#define MEM_RESERVE_STATE  0x2000UL
#define MEM_FREE_STATE     0x10000UL
#define MEM_PRIVATE_TYPE   0x20000UL
#define MEM_IMAGE_TYPE     0x1000000UL

static FAKE_PAGE   g_pages[160];
static int         g_pageCount;
static FAKE_REGION g_regions[40];
static int         g_regionCount;
static BOOL        g_allReadable;            /* "blocks ... allreadable" */

static FAKE_PAGE *FindPage(DWORD address)
{
    int index;
    for (index = 0; index < g_pageCount; index++)
        if (g_pages[index].Address == (address & ~(PAGE - 1))) return &g_pages[index];
    return NULL;
}

static FAKE_PAGE *AddPage(DWORD address, BOOL readable)
{
    FAKE_PAGE *page = FindPage(address);
    if (page == NULL) {
        if (g_pageCount >= (int)(sizeof(g_pages) / sizeof(g_pages[0]))) { fprintf(stderr, "too many pages\n"); exit(3); }
        page = &g_pages[g_pageCount++];
        page->Address = address & ~(PAGE - 1);
        memset(page->Data, 0, PAGE);
    }
    page->Readable = readable;
    return page;
}

static void AddRegion(DWORD base, DWORD size, DWORD protect, DWORD state, DWORD type, BOOL readable)
{
    DWORD at;
    FAKE_REGION *region;
    if (g_regionCount >= (int)(sizeof(g_regions) / sizeof(g_regions[0]))) { fprintf(stderr, "too many regions\n"); exit(3); }
    region = &g_regions[g_regionCount++];
    region->Base = base; region->Size = size; region->Protect = protect; region->State = state; region->Type = type;
    if (state == MEM_COMMIT_STATE)
        for (at = base; at < base + size; at += PAGE) AddPage(at, readable);
}

static void Poke(DWORD address, const void *data, DWORD size)
{
    DWORD index;
    for (index = 0; index < size; index++) {
        FAKE_PAGE *page = FindPage(address + index);
        if (page == NULL) { fprintf(stderr, "poke outside memory %08lx\n", (unsigned long)(address + index)); exit(3); }
        page->Data[(address + index) & (PAGE - 1)] = ((const BYTE *)data)[index];
    }
}

static void PokeDword(DWORD address, DWORD value) { Poke(address, &value, 4); }

/* Fill a range with a recognisable pattern. */
static void Pattern(DWORD address, DWORD size, BYTE seed)
{
    DWORD index;
    for (index = 0; index < size; index++) {
        BYTE value = (BYTE)(seed + index * 13);
        Poke(address + index, &value, 1);
    }
}

/* A WCHAR string as ASCII (other code units as \uXXXX). -fshort-wchar makes
   WCHAR 16 bits, which the C library's %ls does not read. */
static void PrintWide(const WCHAR *text)
{
    for (; *text != 0; text++) {
        if (*text >= 0x20 && *text < 0x7F) putchar((int)*text);
        else printf("\\u%04x", (unsigned)*text);
    }
}

/*---------------------------------------------------------------------------
  The simulated process.
---------------------------------------------------------------------------*/
#define PROCESS_ID     0x4D2
#define CURRENT_THREAD 0x999           /* the writing thread: not in the target */
#define EXE_BASE       0x00400000UL
#define DLL_BASE       0x10000000UL
#define HEAP_BASE      0x00300000UL
#define PEB_ADDRESS    0x7FFDF000UL
#define PARAMS_ADDRESS 0x00020000UL
#define ENV_ADDRESS    0x00010000UL
#define TARGET_EXCEPTION_AREA 0x00600000UL

typedef struct {
    DWORD Id;
    DWORD Teb;
    DWORD StackBase, StackLimit, Esp, Eip;
    DWORD Registers[6];            /* Edi Esi Ebx Edx Ecx Eax */
    int   Suspends;                /* SuspendThread - ResumeThread balance */
    DWORD OpenFailure;             /* the HRESULT OpenThread returns; 0 = it opens */
    BOOL  ContextFails;
} FAKE_THREAD;

static FAKE_THREAD g_threads[3] = {
    { 0x104, 0x7FFDE000UL, 0x00130000UL, 0x0012E000UL, 0x0012FE10UL, EXE_BASE + 0x1010,
      { DLL_BASE + 0x1234, HEAP_BASE + 0x40, 7, 0, 0x12345678, EXE_BASE + 0x1000 }, 0, 0, FALSE },
    { 0x108, 0x7FFDD000UL, 0x00230000UL, 0x0022F000UL, 0x0022FF00UL, DLL_BASE + 0x1100,
      { 0, 0, 0, 0, 0, 0 }, 0, 0, FALSE },
    { 0x10C, 0x7FFDC000UL, 0x00330000UL, 0x0032F000UL, 0x00500000UL /* outside the stack */,
      EXE_BASE + 0x1FF8, { 0, 0, 0, 0, 0, 0 }, 0, 0, FALSE },
};
#define THREAD_COUNT 3

typedef struct {
    DWORD Base;
    const WCHAR *Path;              /* what psapi reports */
    const WCHAR *LongPath;          /* GetLongPathNameW of it */
    BOOL  HasFile;                  /* the file can be mapped */
    BOOL  HasVersion;
} FAKE_MODULE;

static const WCHAR g_exePath[] = L"\\??\\C:\\PROGRA~1\\APP\\APP.EXE";
static const WCHAR g_exeLong[] = L"C:\\Program Files\\App\\App.exe";
static const WCHAR g_dllPath[] = L"D:\\Windows 2000\\system32\\COMPONENT.DLL";
static FAKE_MODULE g_modules[2] = {
    { EXE_BASE, g_exePath, g_exeLong, TRUE, TRUE },
    { DLL_BASE, g_dllPath, g_dllPath, FALSE, FALSE },  /* no file: identity from memory */
};
#define MODULE_COUNT 2

/* Injected failures and variations. */
static int   g_failAllocation;        /* fail the n-th allocation from now (1-based) */
static int   g_failWrite;             /* fail the n-th output write from now */
static BOOL  g_noTimes, g_noPeb, g_noHandles, g_badFile, g_unreadableDll;
static DWORD g_unreadableStackThread;  /* a thread whose stack pages cannot be read */
static DWORD g_machine = 0x14C, g_build = 2195;

/* The EXE's file on disk: 2 sections and a debug directory with a CodeView
   and a misc record. */
static BYTE  g_exeFile[0x800];

static void BuildImageHeaders(BYTE *image, DWORD timeDateStamp, DWORD checkSum, BOOL withDebug)
{
    DWORD nt = 0x80, optional = nt + 0x18, sections = optional + 0xE0;
    memset(image, 0, 0x400);
    image[0] = 'M'; image[1] = 'Z';
    *(DWORD *)(image + 0x3C) = nt;
    memcpy(image + nt, "PE\0\0", 4);
    *(WORD *)(image + nt + 4) = 0x14C;
    *(WORD *)(image + nt + 6) = 2;                       /* NumberOfSections */
    *(DWORD *)(image + nt + 8) = timeDateStamp;
    *(WORD *)(image + nt + 0x14) = 0xE0;                 /* SizeOfOptionalHeader */
    *(WORD *)(image + optional) = 0x10B;
    *(DWORD *)(image + optional + 0x38) = 0x3000;        /* SizeOfImage */
    *(DWORD *)(image + optional + 0x3C) = 0x400;         /* SizeOfHeaders */
    *(DWORD *)(image + optional + 0x40) = checkSum;
    *(DWORD *)(image + optional + 0x5C) = 16;            /* NumberOfRvaAndSizes */
    if (withDebug) {
        *(DWORD *)(image + optional + 0x60 + 6 * 8) = 0x1100;     /* debug directory RVA (in .text) */
        *(DWORD *)(image + optional + 0x60 + 6 * 8 + 4) = 2 * 0x1C;
    }
    /* .text: RVA 0x1000, raw 0x400 (0x200 bytes), code */
    memcpy(image + sections, ".text", 5);
    *(DWORD *)(image + sections + 0x08) = 0x1000;        /* VirtualSize */
    *(DWORD *)(image + sections + 0x0C) = 0x1000;        /* VirtualAddress */
    *(DWORD *)(image + sections + 0x10) = 0x200;         /* SizeOfRawData */
    *(DWORD *)(image + sections + 0x14) = 0x400;         /* PointerToRawData */
    *(DWORD *)(image + sections + 0x24) = 0x60000020UL;  /* code, execute, read */
    /* .data: RVA 0x2000, raw 0x600, writable initialised data */
    memcpy(image + sections + 0x28, ".data", 5);
    *(DWORD *)(image + sections + 0x28 + 0x08) = 0x180;
    *(DWORD *)(image + sections + 0x28 + 0x0C) = 0x2000;
    *(DWORD *)(image + sections + 0x28 + 0x10) = 0x200;
    *(DWORD *)(image + sections + 0x28 + 0x14) = 0x600;
    *(DWORD *)(image + sections + 0x28 + 0x24) = 0xC0000040UL;
}

static void BuildExeFile(void)
{
    BYTE *debug;
    BuildImageHeaders(g_exeFile, 0x3C3C3C3CUL /* the file's stamp */, 0xC5C5, TRUE);
    /* the debug directory at RVA 0x1100 = file offset 0x400 + 0x100 */
    debug = g_exeFile + 0x500;
    *(DWORD *)(debug + 0x0C) = 2;                        /* IMAGE_DEBUG_TYPE_CODEVIEW */
    *(DWORD *)(debug + 0x10) = 0x18;                     /* SizeOfData */
    *(DWORD *)(debug + 0x18) = 0x540;                    /* PointerToRawData */
    *(DWORD *)(debug + 0x1C + 0x0C) = 4;                 /* IMAGE_DEBUG_TYPE_MISC */
    *(DWORD *)(debug + 0x1C + 0x10) = 0x10;
    *(DWORD *)(debug + 0x1C + 0x18) = 0x560;
    memcpy(g_exeFile + 0x540, "NB10\0\0\0\0CVCVCVCVapp.pdb", 0x18);
    memcpy(g_exeFile + 0x560, "MISCMISCMISCMISC", 0x10);
    memset(g_exeFile + 0x600, 0xDD, 0x200);              /* .data in the file */
    if (g_badFile) g_exeFile[0] = 'X';
}

static void BuildProcess(void)
{
    BYTE headers[0x400];
    int index;
    /* EXE image: headers page, .text, .data */
    AddRegion(EXE_BASE, 0x1000, 0x02, MEM_COMMIT_STATE, MEM_IMAGE_TYPE, TRUE);
    AddRegion(EXE_BASE + 0x1000, 0x1000, 0x20, MEM_COMMIT_STATE, MEM_IMAGE_TYPE, TRUE);
    AddRegion(EXE_BASE + 0x2000, 0x1000, 0x04, MEM_COMMIT_STATE, MEM_IMAGE_TYPE, TRUE);
    BuildImageHeaders(headers, 0x11111111UL /* the stamp in memory */, 0xC5C5, FALSE);
    Poke(EXE_BASE, headers, 0x400);
    Pattern(EXE_BASE + 0x1000, 0x1000, 0x10);
    Pattern(EXE_BASE + 0x2000, 0x1000, 0x20);
    /* DLL image (no file): headers in memory only */
    AddRegion(DLL_BASE, 0x3000, 0x20, MEM_COMMIT_STATE, MEM_IMAGE_TYPE, TRUE);
    BuildImageHeaders(headers, 0x22222222UL, 0xD11D, FALSE);
    Poke(DLL_BASE, headers, 0x400);
    Pattern(DLL_BASE + 0x1000, 0x2000, 0x30);
    if (g_unreadableDll) AddPage(DLL_BASE, FALSE);
    /* private heap: 3 readable pages, then a guard page */
    AddRegion(HEAP_BASE, 0x3000, 0x04, MEM_COMMIT_STATE, MEM_PRIVATE_TYPE, TRUE);
    AddRegion(HEAP_BASE + 0x3000, 0x1000, 0x104, MEM_COMMIT_STATE, MEM_PRIVATE_TYPE, FALSE);
    Pattern(HEAP_BASE, 0x3000, 0x40);
    /* stacks: reserved below, committed above the limit; TEBs */
    for (index = 0; index < THREAD_COUNT; index++) {
        FAKE_THREAD *thread = &g_threads[index];
        AddRegion(thread->StackLimit - 0x10000, 0x10000, 0, MEM_RESERVE_STATE, MEM_PRIVATE_TYPE, FALSE);
        AddRegion(thread->StackLimit, thread->StackBase - thread->StackLimit, 0x04, MEM_COMMIT_STATE,
                  MEM_PRIVATE_TYPE, TRUE);
        Pattern(thread->StackLimit, thread->StackBase - thread->StackLimit, (BYTE)(0x50 + index));
        if (thread->Id == g_unreadableStackThread) {
            DWORD page;
            for (page = thread->StackLimit; page < thread->StackBase; page += PAGE) AddPage(page, FALSE);
        }
        AddRegion(thread->Teb, 0x1000, 0x04, MEM_COMMIT_STATE, MEM_PRIVATE_TYPE, TRUE);
        PokeDword(thread->Teb + 4, thread->StackBase);   /* NT_TIB.StackBase */
        PokeDword(thread->Teb + 8, thread->StackLimit);  /* NT_TIB.StackLimit */
    }
    /* stack values: into the DLL, into the heap, into another stack, noise */
    PokeDword(g_threads[0].Esp + 0x10, DLL_BASE + 0x1800);
    PokeDword(g_threads[0].Esp + 0x14, HEAP_BASE + 0x1000);
    PokeDword(g_threads[0].Esp + 0x18, g_threads[1].Esp + 0x40);
    PokeDword(g_threads[0].Esp + 0x1C, 0x00000017);
    PokeDword(g_threads[1].Esp + 0x20, EXE_BASE + 0x1500);
    PokeDword(g_threads[1].Esp + 0x24, HEAP_BASE + 0x2000);
    /* PEB, process parameters, environment */
    AddRegion(PEB_ADDRESS, 0x1000, 0x04, MEM_COMMIT_STATE, MEM_PRIVATE_TYPE, TRUE);
    PokeDword(PEB_ADDRESS + 0x10, PARAMS_ADDRESS);
    AddRegion(PARAMS_ADDRESS, 0x1000, 0x04, MEM_COMMIT_STATE, MEM_PRIVATE_TYPE, TRUE);
    AddRegion(ENV_ADDRESS, 0x2000, 0x04, MEM_COMMIT_STATE, MEM_PRIVATE_TYPE, TRUE);
    Pattern(ENV_ADDRESS, 0x2000, 0x70);
    /* the exception record and context as the target holds them (ClientPointers) */
    AddRegion(TARGET_EXCEPTION_AREA, 0x1000, 0x04, MEM_COMMIT_STATE, MEM_PRIVATE_TYPE, TRUE);
    BuildExeFile();
}

/*---------------------------------------------------------------------------
  The simulated system (exdbghelp_system.c's interface).
---------------------------------------------------------------------------*/
struct _EXDBG_SYSTEM { int ThreadIndex, ModuleIndex, HandleIndex; };
static struct _EXDBG_SYSTEM g_system;
static int g_allocations, g_totalAllocations;
static BYTE *g_file; static DWORD g_fileSize, g_filePosition, g_fileCapacity;
static int g_openMappings;

HRESULT ExDbgLastErrorHr(void) { return EXDBG_E_FAIL; }

void *ExDbgSystemAllocate(DWORD bytes)
{
    if (g_failAllocation > 0 && --g_failAllocation == 0) return NULL;
    g_allocations++;
    g_totalAllocations++;
    return calloc(1, bytes ? bytes : 1);
}

void ExDbgSystemFree(void *block) { if (block != NULL) { g_allocations--; free(block); } }

HRESULT ExDbgOutputSeek(HANDLE file, DWORD offset) { (void)file; g_filePosition = offset; return EXDBG_S_OK; }
HRESULT ExDbgOutputTell(HANDLE file, DWORD *offset) { (void)file; *offset = g_filePosition; return EXDBG_S_OK; }
HRESULT ExDbgOutputWrite(HANDLE file, const void *data, DWORD bytes)
{
    (void)file;
    if (g_failWrite > 0 && --g_failWrite == 0) return EXDBG_E_WRITE_FAULT;
    if (g_filePosition + bytes > g_fileCapacity) {
        DWORD capacity = (g_filePosition + bytes) * 2 + 0x10000;
        g_file = realloc(g_file, capacity);
        memset(g_file + g_fileCapacity, 0, capacity - g_fileCapacity);
        g_fileCapacity = capacity;
    }
    if (bytes != 0) memcpy(g_file + g_filePosition, data, bytes);
    g_filePosition += bytes;
    if (g_filePosition > g_fileSize) g_fileSize = g_filePosition;
    return EXDBG_S_OK;
}

HRESULT ExDbgSystemCreate(EXDBG_SYSTEM **system) { memset(&g_system, 0, sizeof(g_system)); *system = &g_system; return EXDBG_S_OK; }
void ExDbgSystemDestroy(EXDBG_SYSTEM *system) { (void)system; }
HRESULT ExDbgSystemGetTimeDateStamp(EXDBG_SYSTEM *system, DWORD *stamp) { (void)system; *stamp = 0x5A5A5A5AUL; return EXDBG_S_OK; }
HRESULT ExDbgSystemGetCpuType(EXDBG_SYSTEM *system, DWORD *cpuType) { (void)system; *cpuType = g_machine; return EXDBG_S_OK; }
void ExDbgSystemGetCpuInfo(EXDBG_SYSTEM *system, WORD *architecture, WORD *level, WORD *revision,
                           BYTE *processors, DWORD cpu[6])
{
    (void)system;
    *architecture = 0; *level = 6; *revision = 0x0801; *processors = 2;
    cpu[0] = 0x756E6547; cpu[1] = 0x49656E69; cpu[2] = 0x6C65746E;   /* "GenuineIntel" */
    cpu[3] = 0x683; cpu[4] = 0x0383FBFF; cpu[5] = 0;
}
HRESULT ExDbgSystemGetOsInfo(EXDBG_SYSTEM *system, DWORD *platformId, DWORD *majorVersion, DWORD *minorVersion,
                             DWORD *buildNumber, WORD *productType, WORD *suiteMask)
{
    (void)system;
    *platformId = 2; *majorVersion = 5; *minorVersion = 0; *buildNumber = g_build; *productType = 1; *suiteMask = 0x100;
    return EXDBG_S_OK;
}
HRESULT ExDbgSystemGetCsdString(EXDBG_SYSTEM *system, WCHAR *buffer, int chars)
{
    (void)system;
    ExDbgCopyWide(buffer, L"Service Pack 4", chars);
    return EXDBG_S_OK;
}

/* Paths as the real provider has them: the enumeration's path has its NT
   prefix removed (exdbghelp_system.c, StripNtPrefix) before the generator
   sees it. */
static const WCHAR *WithoutNtPrefix(const WCHAR *path)
{
    if (path[0] == '\\' && path[1] == '?' && path[2] == '?' && path[3] == '\\') return path + 4;
    return path;
}

static FAKE_MODULE *ModuleByPath(const WCHAR *path)
{
    int index;
    for (index = 0; index < MODULE_COUNT; index++)
        if (ExDbgCompareWide(WithoutNtPrefix(g_modules[index].Path), path) == 0 ||
            ExDbgCompareWide(g_modules[index].LongPath, path) == 0)
            return &g_modules[index];
    return NULL;
}

HRESULT ExDbgSystemOpenMapping(EXDBG_SYSTEM *system, const WCHAR *path, DWORD *fileSize, WCHAR *fullPath,
                               int fullPathChars, const BYTE **view)
{
    FAKE_MODULE *module = ModuleByPath(path);
    BYTE *copy;
    (void)system;
    *view = NULL;
    if (module == NULL || !module->HasFile) return EXDBG_E_FILE_NOT_FOUND;
    if (fullPath != NULL && fullPathChars > 0) ExDbgCopyWide(fullPath, module->LongPath, fullPathChars);
    *fileSize = sizeof(g_exeFile);
    copy = (BYTE *)malloc(sizeof(g_exeFile));               /* a separate copy: a leak shows */
    memcpy(copy, g_exeFile, sizeof(g_exeFile));
    *view = copy;
    g_openMappings++;
    return EXDBG_S_OK;
}
void ExDbgSystemCloseMapping(EXDBG_SYSTEM *system, const BYTE *view) { (void)system; g_openMappings--; free((void *)view); }

HRESULT ExDbgSystemReadMemoryPartial(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address, void *buffer,
                                     DWORD bytes, DWORD *bytesRead)
{
    DWORD at = (DWORD)address, done = 0;        /* a 32-bit target: the address is truncated */
    (void)system; (void)process;
    if (g_allReadable) {
        memset(buffer, 0, bytes);
        *bytesRead = bytes;
        return EXDBG_S_OK;
    }
    while (bytes != 0) {
        DWORD chunk = PAGE - (at & (PAGE - 1));
        FAKE_PAGE *page = FindPage(at);
        if (chunk > bytes) chunk = bytes;
        if (page == NULL || !page->Readable) break;
        memcpy((BYTE *)buffer + done, page->Data + (at & (PAGE - 1)), chunk);
        done += chunk; at += chunk; bytes -= chunk;
    }
    *bytesRead = done;
    return done == 0 && bytes != 0 ? (HRESULT)0x8007012BL /* ERROR_PARTIAL_COPY */ : EXDBG_S_OK;
}

HRESULT ExDbgSystemReadMemory(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address, void *buffer, DWORD bytes)
{
    DWORD done = 0;
    HRESULT result = ExDbgSystemReadMemoryPartial(system, process, address, buffer, bytes, &done);
    if (result == EXDBG_S_OK && done != bytes) result = EXDBG_E_READ_FAULT;
    return result;
}

HRESULT ExDbgSystemGetImageHeaderInfo(EXDBG_SYSTEM *system, HANDLE process, ULONG64 base, DWORD *sizeOfImage,
                                      DWORD *checkSum, DWORD *timeDateStamp)
{
    BYTE headers[0x200];
    HRESULT result = ExDbgSystemReadMemory(system, process, base, headers, sizeof(headers));
    if (result != EXDBG_S_OK) return result;
    return ExDbgParseNtHeaders(headers, sizeof(headers), sizeOfImage, checkSum, timeDateStamp, NULL, NULL)
           ? EXDBG_S_OK : EXDBG_E_BAD_IMAGE;
}

HRESULT ExDbgSystemGetImageVersionInfo(EXDBG_SYSTEM *system, const WCHAR *path, EXDBG_FIXED_FILE_INFO *versionInfo)
{
    FAKE_MODULE *module = ModuleByPath(path);
    DWORD *field = (DWORD *)versionInfo, index;
    (void)system;
    if (module == NULL || !module->HasVersion) return EXDBG_E_FILE_NOT_FOUND;
    for (index = 0; index < 13; index++) field[index] = 0xFEEF0000UL + index;
    return EXDBG_S_OK;
}

static FAKE_THREAD *ThreadById(DWORD id)
{
    int index;
    for (index = 0; index < THREAD_COUNT; index++) if (g_threads[index].Id == id) return &g_threads[index];
    return NULL;
}

HRESULT ExDbgSystemOpenThread(EXDBG_SYSTEM *system, DWORD access, BOOL inherit, DWORD threadId, HANDLE *thread)
{
    FAKE_THREAD *fake = ThreadById(threadId);
    (void)system; (void)inherit;
    if (access != 0x001F03FFUL) { fprintf(stderr, "unexpected thread access %lx\n", (unsigned long)access); exit(3); }
    if (fake == NULL) return EXDBG_E_INVALID_CID;
    if (fake->OpenFailure != 0) return (HRESULT)fake->OpenFailure;
    *thread = (HANDLE)(ULONG_PTR)threadId;
    return EXDBG_S_OK;
}
void ExDbgSystemCloseThread(EXDBG_SYSTEM *system, HANDLE thread) { (void)system; (void)thread; }
DWORD ExDbgSystemGetCurrentThreadId(EXDBG_SYSTEM *system) { (void)system; return CURRENT_THREAD; }
DWORD ExDbgSystemSuspendThread(EXDBG_SYSTEM *system, HANDLE thread)
{
    FAKE_THREAD *fake = ThreadById((DWORD)(ULONG_PTR)thread);
    (void)system;
    return (DWORD)(fake->Suspends++);
}
void ExDbgSystemResumeThread(EXDBG_SYSTEM *system, HANDLE thread)
{
    FAKE_THREAD *fake = ThreadById((DWORD)(ULONG_PTR)thread);
    (void)system;
    fake->Suspends--;
}

/* The context the target's thread has: every DWORD numbered, with the
   integer registers, Ebp, Eip and Esp in place (a test rebuilds it). */
static void FakeContext(const FAKE_THREAD *fake, DWORD full[0x2CC / 4])
{
    DWORD index;
    for (index = 0; index < 0x2CC / 4; index++) full[index] = 0xC0000000UL + index;
    full[0] = 0x1003F;                               /* ContextFlags: CONTEXT_ALL */
    for (index = 0; index < 6; index++) full[0x9C / 4 + index] = fake->Registers[index];
    full[0xB4 / 4] = fake->Esp + 8;                  /* Ebp */
    full[0xB8 / 4] = fake->Eip;
    full[0xC4 / 4] = fake->Esp;
}

HRESULT ExDbgSystemGetThreadContext(EXDBG_SYSTEM *system, HANDLE thread, BYTE *context, DWORD contextSize,
                                    ULONG64 *instructionPointer, ULONG64 *stackPointer)
{
    FAKE_THREAD *fake = ThreadById((DWORD)(ULONG_PTR)thread);
    DWORD full[0x2CC / 4];
    (void)system;
    if (fake->ContextFails) return (HRESULT)0x80070005L;      /* access denied */
    FakeContext(fake, full);
    memcpy(context, full, contextSize);
    *instructionPointer = fake->Eip;
    *stackPointer = fake->Esp;
    return EXDBG_S_OK;
}

HRESULT ExDbgSystemGetThreadInfo(EXDBG_SYSTEM *system, HANDLE process, HANDLE thread, ULONG64 *teb, DWORD *tebSize,
                                 ULONG64 *stackBase, ULONG64 *stackLimit)
{
    FAKE_THREAD *fake = ThreadById((DWORD)(ULONG_PTR)thread);
    DWORD tib[7];
    HRESULT result;
    *teb = fake->Teb;
    *tebSize = 0x1000;
    result = ExDbgSystemReadMemory(system, process, *teb, tib, sizeof(tib));
    if (result != EXDBG_S_OK) return result;
    *stackBase = tib[1];
    *stackLimit = tib[2];
    return EXDBG_S_OK;
}

HRESULT ExDbgSystemGetPeb(EXDBG_SYSTEM *system, HANDLE process, ULONG64 *peb, DWORD *pebSize)
{
    (void)system; (void)process;
    if (g_noPeb) return EXDBG_E_FAIL;
    *peb = PEB_ADDRESS;
    *pebSize = 0x210;
    return EXDBG_S_OK;
}

HRESULT ExDbgSystemGetProcessTimes(EXDBG_SYSTEM *system, HANDLE process, ULONG64 *createTime, ULONG64 *kernelTime,
                                   ULONG64 *userTime)
{
    (void)system; (void)process;
    if (g_noTimes) return EXDBG_E_FAIL;
    *createTime = 0x01C2A1B2C3D4E5F6ULL;   /* in 2002 */
    *kernelTime = 70000000ULL;             /* 7 s */
    *userTime = 30000000ULL;               /* 3 s */
    return EXDBG_S_OK;
}

HRESULT ExDbgSystemQueryVirtual(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address, ULONG64 *base,
                                ULONG64 *size, DWORD *protect, DWORD *state, DWORD *type)
{
    int index, next = -1;
    DWORD at = (DWORD)address;
    (void)system; (void)process;
    if (address >= 0x80000000ULL) return (HRESULT)0x80070057L;      /* past the user address space */
    for (index = 0; index < g_regionCount; index++) {
        if (g_regions[index].Base <= at && at < g_regions[index].Base + g_regions[index].Size) {
            *base = g_regions[index].Base; *size = g_regions[index].Size;
            *protect = g_regions[index].Protect; *state = g_regions[index].State; *type = g_regions[index].Type;
            return EXDBG_S_OK;
        }
        if (g_regions[index].Base > at && (next < 0 || g_regions[index].Base < g_regions[next].Base)) next = index;
    }
    /* free memory up to the next region (or the top of the address space) */
    *base = at;
    *size = (next >= 0 ? g_regions[next].Base : 0x80000000UL) - at;
    *protect = 1; *state = MEM_FREE_STATE; *type = 0;
    return EXDBG_S_OK;
}

HRESULT ExDbgSystemStartProcessEnum(EXDBG_SYSTEM *system, HANDLE process, DWORD processId)
{
    (void)process; (void)processId;
    system->ThreadIndex = 0;
    system->ModuleIndex = 0;
    return EXDBG_S_OK;
}
HRESULT ExDbgSystemEnumThreads(EXDBG_SYSTEM *system, DWORD *threadId)
{
    if (system->ThreadIndex >= THREAD_COUNT) return EXDBG_S_FALSE;
    *threadId = g_threads[system->ThreadIndex++].Id;
    return EXDBG_S_OK;
}
HRESULT ExDbgSystemEnumModules(EXDBG_SYSTEM *system, ULONG64 *base, WCHAR *path, int chars)
{
    if (system->ModuleIndex >= MODULE_COUNT) return EXDBG_S_FALSE;
    *base = g_modules[system->ModuleIndex].Base;
    ExDbgCopyWide(path, WithoutNtPrefix(g_modules[system->ModuleIndex].Path), chars);
    system->ModuleIndex++;
    return EXDBG_S_OK;
}
void ExDbgSystemFinishProcessEnum(EXDBG_SYSTEM *system) { (void)system; }

/* The handles; as the real provider, no name is asked of a "File" handle. */
static const struct { const WCHAR *Type, *Name; DWORD Access; } g_handles[3] = {
    { L"Event", L"\\BaseNamedObjects\\ExDbgEvent", 0x1F0003 },
    { L"File", L"", 0x120089 },
    { L"Key", L"\\REGISTRY\\MACHINE\\SOFTWARE", 0x20019 },
};
HRESULT ExDbgSystemStartHandleEnum(EXDBG_SYSTEM *system, HANDLE process, DWORD processId, DWORD *handleCount)
{
    (void)process; (void)processId;
    system->HandleIndex = 0;
    *handleCount = g_noHandles ? 0 : 3;
    return EXDBG_S_OK;
}
HRESULT ExDbgSystemEnumHandles(EXDBG_SYSTEM *system, ULONG64 *handle, DWORD *attributes, DWORD *grantedAccess,
                               DWORD *handleCount, DWORD *pointerCount, WCHAR *typeName, int typeNameChars,
                               WCHAR *objectName, int objectNameChars)
{
    int index = system->HandleIndex;
    if (g_noHandles || index >= 3) return EXDBG_S_FALSE;
    system->HandleIndex++;
    *handle = 4 + 4 * index;
    *attributes = index;
    *grantedAccess = g_handles[index].Access;
    *handleCount = 2;
    *pointerCount = 5 + index;
    ExDbgCopyWide(typeName, g_handles[index].Type, typeNameChars);
    ExDbgCopyWide(objectName, g_handles[index].Name, objectNameChars);
    return EXDBG_S_OK;
}
void ExDbgSystemFinishHandleEnum(EXDBG_SYSTEM *system) { (void)system; }

/* What the real provider adds for the PEB: the process parameters and the
   environment (exdbghelp_system.c reads their addresses from the target). */
HRESULT ExDbgSystemAddPebMemory(EXDBG_SYSTEM *system, EXDBG_DUMP *dump, EXDBG_PROCESS *process, DWORD type)
{
    (void)system;
    ExDbgAddMemoryBlock(dump, process, type, PARAMS_ADDRESS, 0x290);
    ExDbgAddMemoryBlock(dump, process, type, ENV_ADDRESS, 0x2000);
    return EXDBG_S_OK;
}
HRESULT ExDbgSystemAddTebMemory(EXDBG_SYSTEM *system, EXDBG_DUMP *dump, EXDBG_PROCESS *process,
                                EXDBG_THREAD *thread, DWORD type)
{
    (void)system; (void)dump; (void)process; (void)thread; (void)type;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  kernel32 for exdbghelp.c, and the exports under test.
---------------------------------------------------------------------------*/
static DWORD g_lastError;
VOID WINAPI SetLastError(DWORD error) { g_lastError = error; }
BOOL WINAPI DisableThreadLibraryCalls(HMODULE module) { (void)module; return TRUE; }

BOOL WINAPI ExDbgMiniDumpWriteDump(HANDLE, DWORD, HANDLE, DWORD, const MINIDUMP_EXCEPTION_INFORMATION *,
                                   const MINIDUMP_USER_STREAM_INFORMATION *, const MINIDUMP_CALLBACK_INFORMATION *);
BOOL WINAPI ExDbgMiniDumpReadDumpStream(PVOID, ULONG, MINIDUMP_DIRECTORY **, PVOID *, ULONG *);

/* The callback (mode 1): records the sequence; leaves the third thread out,
   answers the DLL's IncludeModuleCallback with ModuleReferencedByMemory set
   (XP's writer keeps that bit), drops the EXE's CodeView record and the
   second thread's stack (or the one "nostack=" names), and asks for heap
   memory that runs into the guard page. Mode 2: aborts at the
   first ModuleCallback. Mode 3: as mode 1, but the memory asked for is
   4 GB - 1 bytes from the heap (more than the dump's ranges can add up to
   once any other range is listed). */
static int g_callbackMode;
static int g_memoryCallbacks;
static DWORD g_noStackThread = 0x108;
static BOOL WINAPI Callback(PVOID parameter, MINIDUMP_CALLBACK_INPUT *input, MINIDUMP_CALLBACK_OUTPUT *output)
{
    if (parameter != (PVOID)0xCA11) { fprintf(stderr, "callback parameter lost\n"); exit(3); }
    if (input->ProcessId != PROCESS_ID || input->ProcessHandle != (HANDLE)0x1234) {
        fprintf(stderr, "callback process lost\n");
        exit(3);
    }
    switch (input->CallbackType) {
    case IncludeThreadCallback:
        printf("callback include-thread %lx flags=%lx\n", (unsigned long)input->u.IncludeThreadId,
               (unsigned long)output->u.ThreadWriteFlags);
        return input->u.IncludeThreadId != 0x10C;
    case IncludeModuleCallback:
        printf("callback include-module %llx flags=%lx\n", (unsigned long long)input->u.IncludeModuleBase,
               (unsigned long)output->u.ModuleWriteFlags);
        if (input->u.IncludeModuleBase == DLL_BASE) output->u.ModuleWriteFlags |= ModuleReferencedByMemory;
        return TRUE;
    case ModuleCallback:
        printf("callback module %llx size=%lx checksum=%lx stamp=%lx cv=%lx misc=%lx flags=%lx path=",
               (unsigned long long)input->u.Module.BaseOfImage, (unsigned long)input->u.Module.SizeOfImage,
               (unsigned long)input->u.Module.CheckSum, (unsigned long)input->u.Module.TimeDateStamp,
               (unsigned long)input->u.Module.SizeOfCvRecord, (unsigned long)input->u.Module.SizeOfMiscRecord,
               (unsigned long)output->u.ModuleWriteFlags);
        PrintWide(input->u.Module.FullPath);
        printf("\n");
        if (g_callbackMode == 2) return FALSE;
        if (input->u.Module.BaseOfImage == EXE_BASE) output->u.ModuleWriteFlags &= ~(DWORD)ModuleWriteCvRecord;
        return TRUE;
    case ThreadCallback:
        printf("callback thread %lx stackend=%llx stackbase=%llx context-size=%lx eip=%lx flags=%lx\n",
               (unsigned long)input->u.Thread.ThreadId, (unsigned long long)input->u.Thread.StackEnd,
               (unsigned long long)input->u.Thread.StackBase, (unsigned long)input->u.Thread.SizeOfContext,
               (unsigned long)*(const DWORD *)(input->u.Thread.Context + 0xB8),
               (unsigned long)output->u.ThreadWriteFlags);
        if (input->u.Thread.ThreadId == g_noStackThread) output->u.ThreadWriteFlags &= ~(DWORD)ThreadWriteStack;
        return TRUE;
    case MemoryCallback:
        printf("callback memory %d\n", g_memoryCallbacks);
        if (g_memoryCallbacks++ == 0) {
            if (g_callbackMode == 3) {
                output->u.Memory.MemoryBase = HEAP_BASE;
                output->u.Memory.MemorySize = 0xFFFFFFFFUL;
            } else {
                output->u.Memory.MemoryBase = HEAP_BASE + 0x2F00;   /* runs into the guard page */
                output->u.Memory.MemorySize = 0x400;
            }
            return TRUE;
        }
        return FALSE;
    }
    printf("callback other %lu\n", (unsigned long)input->CallbackType);
    return TRUE;
}

static void PrintMemory(void)
{
    int index;
    DWORD at;
    for (index = 0; index < g_regionCount; index++)
        printf("region %lx %lx %lx %lx %lx\n", (unsigned long)g_regions[index].Base,
               (unsigned long)g_regions[index].Size, (unsigned long)g_regions[index].Protect,
               (unsigned long)g_regions[index].State, (unsigned long)g_regions[index].Type);
    for (index = 0; index < g_pageCount; index++) {
        printf("page %lx %d ", (unsigned long)g_pages[index].Address, g_pages[index].Readable);
        for (at = 0; at < PAGE; at++) printf("%02x", g_pages[index].Data[at]);
        printf("\n");
    }
}

static int CommandDump(int argc, char **argv)
{
    MINIDUMP_EXCEPTION_INFORMATION exception;
    EXDBG_EXCEPTION_POINTERS pointers;
    static DWORD record[20], targetRecord[20];
    static BYTE context[0x2CC], targetContext[0x2CC];
    static char userText[] = "user stream", userText2[] = "xyz";
    MINIDUMP_USER_STREAM streams[3];
    MINIDUMP_USER_STREAM_INFORMATION streamInformation;
    MINIDUMP_CALLBACK_INFORMATION callback;
    DWORD type, index;
    int exceptionMode, userStreams, option;
    BOOL result, quiet = FALSE, memory = FALSE;

    if (argc < 6) return 2;
    type = (DWORD)strtoul(argv[2], NULL, 16);
    exceptionMode = atoi(argv[3]);
    userStreams = atoi(argv[4]);
    g_callbackMode = atoi(argv[5]);
    for (option = 6; option < argc; option++) {
        const char *text = argv[option];
        if (!strncmp(text, "open=", 5)) {
            char *colon = strchr(text, ':');
            ThreadById((DWORD)strtoul(text + 5, NULL, 16))->OpenFailure = (DWORD)strtoul(colon + 1, NULL, 16);
        } else if (!strncmp(text, "context=", 8)) {
            ThreadById((DWORD)strtoul(text + 8, NULL, 16))->ContextFails = TRUE;
        } else if (!strncmp(text, "alloc=", 6)) {
            g_failAllocation = atoi(text + 6);
        } else if (!strncmp(text, "writefail=", 10)) {
            g_failWrite = atoi(text + 10);
        } else if (!strcmp(text, "notimes")) {
            g_noTimes = TRUE;
        } else if (!strcmp(text, "nopeb")) {
            g_noPeb = TRUE;
        } else if (!strcmp(text, "nohandles")) {
            g_noHandles = TRUE;
        } else if (!strncmp(text, "machine=", 8)) {
            g_machine = (DWORD)strtoul(text + 8, NULL, 16);
        } else if (!strncmp(text, "build=", 6)) {
            g_build = (DWORD)strtoul(text + 6, NULL, 10);
        } else if (!strncmp(text, "nostack=", 8)) {
            g_noStackThread = (DWORD)strtoul(text + 8, NULL, 16);
        } else if (!strcmp(text, "quiet")) {
            quiet = TRUE;
        } else if (!strcmp(text, "memory")) {
            memory = TRUE;
        } else if (strcmp(text, "badfile") && strcmp(text, "unreadabledll") &&
                   strncmp(text, "unreadablestack=", 16)) {
            fprintf(stderr, "unknown option %s\n", text);
            return 2;
        }
    }

    /* The exception: 20 parameters claimed (15 kept), addresses above 2 GB
       (sign extension). The caller's copy and the target's differ in the
       code and the context, so a test can tell which one was written. */
    record[0] = 0xC0000005UL; record[1] = 1; record[2] = 0x80001234UL; record[3] = EXE_BASE + 0x1010;
    record[4] = 20;
    for (index = 0; index < 15; index++) record[5 + index] = 0xFFFF0000UL + index;
    for (index = 0; index < sizeof(context); index++) context[index] = (BYTE)(index ^ 0x5A);
    memcpy(targetRecord, record, sizeof(record));
    targetRecord[0] = 0xE06D7363UL;
    targetRecord[4] = 3;
    for (index = 0; index < sizeof(targetContext); index++) targetContext[index] = (BYTE)(index ^ 0xA5);
    Poke(TARGET_EXCEPTION_AREA, targetRecord, sizeof(targetRecord));
    Poke(TARGET_EXCEPTION_AREA + 0x100, targetContext, sizeof(targetContext));
    PokeDword(TARGET_EXCEPTION_AREA + 0x800, TARGET_EXCEPTION_AREA);          /* EXCEPTION_POINTERS */
    PokeDword(TARGET_EXCEPTION_AREA + 0x804, TARGET_EXCEPTION_AREA + 0x100);
    pointers.ExceptionRecord = record;
    pointers.ContextRecord = context;
    exception.ThreadId = 0x104;
    if (exceptionMode == 1) {
        exception.ExceptionPointers = (EXDBG_EXCEPTION_POINTERS *)(ULONG_PTR)(TARGET_EXCEPTION_AREA + 0x800);
        exception.ClientPointers = TRUE;
    } else {
        exception.ExceptionPointers = &pointers;
        exception.ClientPointers = FALSE;
    }
    streams[0].Type = 0x10000; streams[0].BufferSize = sizeof(userText); streams[0].Buffer = userText;
    streams[1].Type = 0x10001; streams[1].BufferSize = 0;                streams[1].Buffer = NULL;
    streams[2].Type = 0x10002; streams[2].BufferSize = 3;                streams[2].Buffer = userText2;
    streamInformation.UserStreamCount = 3;
    streamInformation.UserStreamArray = streams;
    callback.CallbackRoutine = Callback;
    callback.CallbackParam = (PVOID)0xCA11;

    g_lastError = 0;
    result = ExDbgMiniDumpWriteDump((HANDLE)0x1234, PROCESS_ID, (HANDLE)0x5678, type,
                                    exceptionMode ? &exception : NULL, userStreams ? &streamInformation : NULL,
                                    g_callbackMode ? &callback : NULL);
    printf("result=%d error=%lx\n", result, (unsigned long)(result ? 0 : g_lastError));
    if (!quiet) {
        printf("file ");
        for (index = 0; index < g_fileSize; index++) printf("%02x", g_file[index]);
        printf("\n");
    }
    for (index = 0; index < THREAD_COUNT; index++)
        printf("suspends %lx %d\n", (unsigned long)g_threads[index].Id, g_threads[index].Suspends);
    printf("allocations %d total %d mappings %d\n", g_allocations, g_totalAllocations, g_openMappings);
    if (memory) {
        for (index = 0; index < THREAD_COUNT; index++) {
            DWORD full[0x2CC / 4], dword;
            FakeContext(&g_threads[index], full);
            printf("context %lx ", (unsigned long)g_threads[index].Id);
            for (dword = 0; dword < 0x2CC / 4; dword++) printf("%08lx", (unsigned long)full[dword]);
            printf("\n");
        }
        PrintMemory();
    }
    free(g_file);
    return 0;
}

/* Memory-range operations on an empty process model. */
static int CommandBlocks(int argc, char **argv)
{
    EXDBG_DUMP dump;
    EXDBG_PROCESS process;
    EXDBG_SYSTEM *system;
    EXDBG_LIST *link;
    int index;
    memset(&dump, 0, sizeof(dump));
    memset(&process, 0, sizeof(process));
    ExDbgSystemCreate(&system);
    dump.System = system;
    dump.PageSize = PAGE;
    dump.PointerSize = 4;
    ExDbgListInit(&process.Threads);
    ExDbgListInit(&process.Modules);
    ExDbgListInit(&process.MemoryBlocks);
    for (index = 2; index < argc; index++) {
        char *operation = argv[index];
        if (!strncmp(operation, "readable:", 9)) {
            AddPage((DWORD)strtoul(operation + 9, NULL, 16), TRUE);
        } else if (!strncmp(operation, "unreadable:", 11)) {
            AddPage((DWORD)strtoul(operation + 11, NULL, 16), FALSE);
        } else if (!strcmp(operation, "allreadable")) {
            g_allReadable = TRUE;
        } else if (!strcmp(operation, "failalloc")) {
            g_failAllocation = 1;
        } else if (!strncmp(operation, "add:", 4)) {
            char *cursor = operation + 4;
            DWORD type = (DWORD)strtoul(cursor, &cursor, 16);
            ULONG64 start = strtoull(cursor + 1, &cursor, 16);
            DWORD size = (DWORD)strtoul(cursor + 1, &cursor, 16);
            HRESULT result = ExDbgAddMemoryBlock(&dump, &process, type, start, size);
            printf("add %lx\n", (unsigned long)result);
        } else if (!strncmp(operation, "remove:", 7)) {
            char *cursor = operation + 7;
            ULONG64 start = strtoull(cursor, &cursor, 16);
            DWORD size = (DWORD)strtoul(cursor + 1, &cursor, 16);
            ExDbgRemoveMemoryRange(&dump, &process, start, size);
            printf("remove\n");
        } else {
            fprintf(stderr, "unknown operation %s\n", operation);
            return 2;
        }
    }
    for (link = process.MemoryBlocks.Next; link != &process.MemoryBlocks; link = link->Next) {
        EXDBG_MEMORY_BLOCK *block = EXDBG_CONTAINER(link, EXDBG_MEMORY_BLOCK, Link);
        if (link->Next->Previous != link) { fprintf(stderr, "broken list\n"); return 3; }
        printf("block %llx %lx %lx\n", (unsigned long long)block->Start, (unsigned long)block->Size,
               (unsigned long)block->Type);
    }
    printf("count %lu total %lx status %lx\n", (unsigned long)process.NumberOfMemoryBlocks,
           (unsigned long)process.SizeOfMemoryBlocks, (unsigned long)dump.Status);
    for (link = process.MemoryBlocks.Next; link != &process.MemoryBlocks; ) {
        EXDBG_MEMORY_BLOCK *block = EXDBG_CONTAINER(link, EXDBG_MEMORY_BLOCK, Link);
        link = link->Next;
        ExDbgFree(block);
    }
    printf("allocations %d\n", g_allocations);
    return 0;
}

/* The small helpers. */
static int CommandUnits(void)
{
    WCHAR buffer[8];
    BYTE header[0x400];                 /* BuildImageHeaders fills 0x400 bytes */
    DWORD size = 0, checksum = 0, stamp = 0, table = 0, sections = 0, index;
    printf("divide %llx\n", (unsigned long long)ExDbgDivide64(0x01C2A1B2C3D4E5F6ULL, 10000000UL));
    printf("divide-max %llx\n", (unsigned long long)ExDbgDivide64(~0ULL, 3));
    printf("divide-one %llx\n", (unsigned long long)ExDbgDivide64(0x123456789ABCDEFULL, 1));
    memset(buffer, 0x77, sizeof(buffer));
    ExDbgCopyWide(buffer, L"abcdefghij", 5);
    printf("copy5 ");
    PrintWide(buffer);
    printf(" %x\n", buffer[5]);
    memset(buffer, 0x77, sizeof(buffer));
    ExDbgCopyWide(buffer, L"ab", 8);
    printf("copy-short ");
    for (index = 0; index < 4; index++) printf("%04x", buffer[index]);
    printf("\n");
    memset(buffer, 0x77, sizeof(buffer));
    ExDbgCopyWide(buffer, L"ab", 1);
    printf("copy1 %x\n", buffer[0]);
    ExDbgCopyWide(buffer, L"ab", 0);
    printf("copy0 %x\n", buffer[0]);
    printf("compare %d %d %d %d %d\n", ExDbgCompareWide(L"File", L"File"), ExDbgCompareWide(L"Fil", L"File"),
           ExDbgCompareWide(L"Filf", L"File"), ExDbgCompareWide(L"", L""), ExDbgCompareWide(L"File", L"Fil"));
    printf("length %lu %lu\n", (unsigned long)ExDbgWideLength(L""), (unsigned long)ExDbgWideLength(L"Service"));
    BuildImageHeaders(header, 0x1234, 0x5678, FALSE);
    printf("parse %d", ExDbgParseNtHeaders(header, sizeof(header), &size, &checksum, &stamp, &table, &sections));
    printf(" size=%lx checksum=%lx stamp=%lx table=%lx sections=%lu\n", (unsigned long)size,
           (unsigned long)checksum, (unsigned long)stamp, (unsigned long)table, (unsigned long)sections);
    printf("parse-tight %d\n", ExDbgParseNtHeaders(header, 0x80 + 0x18 + 0x60, &size, NULL, NULL, NULL, NULL));
    printf("parse-short %d\n", ExDbgParseNtHeaders(header, 0x80 + 0x18 + 0x5F, &size, NULL, NULL, NULL, NULL));
    printf("parse-tiny %d\n", ExDbgParseNtHeaders(header, 0x3F, &size, NULL, NULL, NULL, NULL));
    printf("parse-null %d\n", ExDbgParseNtHeaders(NULL, sizeof(header), &size, NULL, NULL, NULL, NULL));
    *(WORD *)(header + 0x80 + 0x18) = 0x20B;                 /* a 64-bit optional header */
    printf("parse-pe32plus %d\n", ExDbgParseNtHeaders(header, sizeof(header), &size, NULL, NULL, NULL, NULL));
    *(WORD *)(header + 0x80 + 0x18) = 0x107;                 /* a ROM image */
    printf("parse-rom %d\n", ExDbgParseNtHeaders(header, sizeof(header), &size, NULL, NULL, NULL, NULL));
    *(WORD *)(header + 0x80 + 0x18) = 0x10B;
    *(DWORD *)(header + 0x3C) = 0x1F0;                       /* NT headers past the buffer */
    printf("parse-outside %d\n", ExDbgParseNtHeaders(header, sizeof(header), &size, NULL, NULL, NULL, NULL));
    *(DWORD *)(header + 0x3C) = 0xFFFFFFF0UL;                /* e_lfanew that would wrap */
    printf("parse-wrap %d\n", ExDbgParseNtHeaders(header, sizeof(header), &size, NULL, NULL, NULL, NULL));
    *(DWORD *)(header + 0x3C) = 0x80;
    header[0x80] = 'N';
    printf("parse-nope %d\n", ExDbgParseNtHeaders(header, sizeof(header), &size, NULL, NULL, NULL, NULL));
    header[0x80] = 'P';
    header[0] = 'N';
    printf("parse-nomz %d\n", ExDbgParseNtHeaders(header, sizeof(header), &size, NULL, NULL, NULL, NULL));
    return 0;
}

/* MiniDumpReadDumpStream over a dump file. */
static int CommandRead(int argc, char **argv)
{
    BYTE *dump;
    long length;
    int index;
    FILE *file;
    if (argc < 4) return 2;
    file = fopen(argv[2], "rb");
    if (file == NULL) return 2;
    fseek(file, 0, SEEK_END);
    length = ftell(file);
    fseek(file, 0, SEEK_SET);
    dump = (BYTE *)malloc(length > 0 ? (size_t)length : 1);
    if (length > 0 && fread(dump, 1, (size_t)length, file) != (size_t)length) { fclose(file); free(dump); return 2; }
    fclose(file);
    for (index = 3; index < argc; index++) {
        MINIDUMP_DIRECTORY *directory = NULL;
        PVOID stream = NULL;
        ULONG size = 0;
        DWORD type = (DWORD)strtoul(argv[index], NULL, 16);
        BOOL found = ExDbgMiniDumpReadDumpStream(dump, type, &directory, &stream, &size);
        BOOL foundWithoutOutputs = ExDbgMiniDumpReadDumpStream(dump, type, NULL, NULL, NULL);
        printf("read %lx %d %ld %ld %lu %d\n", (unsigned long)type, found,
               directory ? (long)((BYTE *)directory - dump) : -1L, stream ? (long)((BYTE *)stream - dump) : -1L,
               (unsigned long)size, foundWithoutOutputs);
    }
    free(dump);
    return 0;
}

int main(int argc, char **argv)
{
    int option;
    if (argc < 2) return 2;
    for (option = 2; option < argc; option++) {         /* options that shape the process itself */
        if (!strcmp(argv[option], "badfile")) g_badFile = TRUE;
        if (!strcmp(argv[option], "unreadabledll")) g_unreadableDll = TRUE;
        if (!strncmp(argv[option], "unreadablestack=", 16))
            g_unreadableStackThread = (DWORD)strtoul(argv[option] + 16, NULL, 16);
    }
    BuildProcess();
    if (!strcmp(argv[1], "dump")) return CommandDump(argc, argv);
    if (!strcmp(argv[1], "blocks")) { g_pageCount = 0; return CommandBlocks(argc, argv); }
    if (!strcmp(argv[1], "units")) return CommandUnits();
    if (!strcmp(argv[1], "read")) return CommandRead(argc, argv);
    return 2;
}
