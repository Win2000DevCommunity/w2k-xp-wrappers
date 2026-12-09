/*===========================================================================
  exdbghelp_private.h -- declarations shared by the source files of
  ExDbghelp.dll, Windows XP's minidump writer and reader for Windows 2000.

  Windows XP's dbghelp.dll (5.1) brought the minidump: MiniDumpWriteDump
  writes a compact snapshot of a process -- its threads with their contexts
  and stacks, its modules, chosen memory -- and MiniDumpReadDumpStream finds a
  stream in one. Windows 2000's dbghelp.dll (5.0.2195) has neither, so on
  Windows 2000 every error report goes without its minidump:

      faultrep.dll   Windows XP's error reporting (Office's ink analysis
                     imports it) looks MiniDumpWriteDump up in
                     <system32>\dbghelp.dll and writes no minidump without it
      DW20.EXE       Office 2010's own crash reporter (Microsoft Shared\DW)
                     loads dbghelp.dll for both functions ("Failed to get
                     minidump")

  ExDbghelp is that writer and reader, reverse engineered from Windows XP
  SP3's dbghelp.dll 5.1.2600.5512 -- MiniDumpWriteDump 0x59a8b9b0 and the
  generator behind it, MiniDumpReadDumpStream 0x59a8b019, and the live-system
  provider XP's dbghelp chooses for Windows 2000 (it has one per Windows
  version: build < 2195 Windows NT 4, < 2469 Windows 2000, newer the XP one;
  on Windows 2000 it lists modules through psapi). Given the same process and
  the same arguments it writes the same file, byte for byte, as Windows XP's
  dbghelp.dll does on Windows 2000 (test/minidumptest.c compares the two on
  the target). The augmented system dbghelp.dll forwards both names here.

      exdbghelp.c          entry point, MiniDumpWriteDump (the generator's
                           driver) and MiniDumpReadDumpStream
      exdbghelp_gather.c   the process model: threads, modules, the dump's
                           callbacks, the memory scans
      exdbghelp_memory.c   the list of memory ranges a dump carries
      exdbghelp_write.c    the file layout and every stream
      exdbghelp_system.c   everything that touches Windows: the live process,
                           the files of its modules, the output file, memory
                           allocation

  The generator keeps XP's order of work and of the data it writes; the
  comments name the XP routine each piece comes from. Paths of XP's writer
  that cannot run on Windows 2000 on x86 are not carried over and are named
  where they would be: IA-64 register backing stores and the ThreadEx stream
  they need, AMD64/IA-64 function tables, the unloaded-module list (Windows
  2000's ntdll keeps no unload event trace, so XP's writer never finds an
  unloaded module there), and the CLR data-access hooks (which, in this
  version of XP's writer, have no effect on the file).

  Not a public header: the DLL's API is its exports (exdbghelp.def).
===========================================================================*/
#ifndef EXDBGHELP_PRIVATE_H
#define EXDBGHELP_PRIVATE_H

#include "excore.h"

/*---------------------------------------------------------------------------
  Status codes (HRESULTs, as XP's writer passes them around and finally hands
  to SetLastError).
---------------------------------------------------------------------------*/
typedef LONG HRESULT;

#define EXDBG_S_OK              ((HRESULT)0x00000000L)
#define EXDBG_S_FALSE           ((HRESULT)0x00000001L)  /* "no more" from an enumeration */
#define EXDBG_E_NOTIMPL         ((HRESULT)0x80004001L)
#define EXDBG_E_NOINTERFACE     ((HRESULT)0x80004002L)
#define EXDBG_E_ABORT           ((HRESULT)0x80004004L)  /* a callback returned FALSE */
#define EXDBG_E_FAIL            ((HRESULT)0x80004005L)
#define EXDBG_E_OUTOFMEMORY     ((HRESULT)0x8007000EL)
#define EXDBG_E_INVALIDARG      ((HRESULT)0x80070057L)
#define EXDBG_E_FILE_NOT_FOUND  ((HRESULT)0x80070002L)  /* the thread is gone */
#define EXDBG_E_WRITE_FAULT     ((HRESULT)0x8007001DL)  /* short write */
#define EXDBG_E_READ_FAULT      ((HRESULT)0x8007001EL)  /* short read */
#define EXDBG_E_BAD_IMAGE       ((HRESULT)0x80070482L)  /* no PE image where one was expected */
#define EXDBG_E_INVALID_CID     ((HRESULT)0xD000000BL)  /* HRESULT of STATUS_INVALID_CID */
#define EXDBG_FACILITY_NT_BIT   0x10000000UL            /* HRESULT_FROM_NT(status) = status | this */

/*---------------------------------------------------------------------------
  The public minidump structures (dbghelp.h). dbghelp.h declares them under
  4-byte packing; the file format is exactly these bytes.
---------------------------------------------------------------------------*/
#pragma pack(push, 4)

typedef unsigned long long ULONG64;
typedef ULONG64 RVA64;
typedef DWORD   RVA;

#define MINIDUMP_SIGNATURE          0x504D444DUL   /* "MDMP" */
#define MINIDUMP_VERSION            42899          /* 0xA793 */
#define EXDBG_IMPLEMENTATION_VERSION 0x5128        /* the high word XP's 5.1 writer stores */

typedef struct _MINIDUMP_LOCATION_DESCRIPTOR {
    DWORD DataSize;
    RVA   Rva;
} MINIDUMP_LOCATION_DESCRIPTOR;

typedef struct _MINIDUMP_MEMORY_DESCRIPTOR {
    ULONG64 StartOfMemoryRange;
    MINIDUMP_LOCATION_DESCRIPTOR Memory;
} MINIDUMP_MEMORY_DESCRIPTOR;

typedef struct _MINIDUMP_MEMORY_DESCRIPTOR64 {
    ULONG64 StartOfMemoryRange;
    ULONG64 DataSize;
} MINIDUMP_MEMORY_DESCRIPTOR64;

typedef struct _MINIDUMP_HEADER {
    DWORD   Signature;
    DWORD   Version;
    DWORD   NumberOfStreams;
    RVA     StreamDirectoryRva;
    DWORD   CheckSum;          /* XP's 5.1 writer stores its status bits here (EXDBG_STATUS_*) */
    DWORD   TimeDateStamp;
    ULONG64 Flags;             /* the MINIDUMP_TYPE the dump was written with */
} MINIDUMP_HEADER;

typedef struct _MINIDUMP_DIRECTORY {
    DWORD StreamType;
    MINIDUMP_LOCATION_DESCRIPTOR Location;
} MINIDUMP_DIRECTORY;

/* Stream types. */
#define UnusedStream                0
#define ThreadListStream            3
#define ModuleListStream            4
#define MemoryListStream            5
#define ExceptionStream             6
#define SystemInfoStream            7
#define Memory64ListStream          9
#define HandleDataStream            12
#define MiscInfoStream              15

typedef struct _MINIDUMP_THREAD {
    DWORD   ThreadId;
    DWORD   SuspendCount;
    DWORD   PriorityClass;
    DWORD   Priority;
    ULONG64 Teb;
    MINIDUMP_MEMORY_DESCRIPTOR   Stack;
    MINIDUMP_LOCATION_DESCRIPTOR ThreadContext;
} MINIDUMP_THREAD;

typedef struct _EXDBG_FIXED_FILE_INFO {    /* VS_FIXEDFILEINFO, 13 DWORDs */
    DWORD dwSignature, dwStrucVersion, dwFileVersionMS, dwFileVersionLS,
          dwProductVersionMS, dwProductVersionLS, dwFileFlagsMask, dwFileFlags,
          dwFileOS, dwFileType, dwFileSubtype, dwFileDateMS, dwFileDateLS;
} EXDBG_FIXED_FILE_INFO;

typedef struct _MINIDUMP_MODULE {
    ULONG64 BaseOfImage;
    DWORD   SizeOfImage;
    DWORD   CheckSum;
    DWORD   TimeDateStamp;
    RVA     ModuleNameRva;
    EXDBG_FIXED_FILE_INFO        VersionInfo;
    MINIDUMP_LOCATION_DESCRIPTOR CvRecord;
    MINIDUMP_LOCATION_DESCRIPTOR MiscRecord;
    ULONG64 Reserved0;
    ULONG64 Reserved1;
} MINIDUMP_MODULE;

typedef struct _MINIDUMP_EXCEPTION {      /* = EXCEPTION_RECORD64 */
    DWORD   ExceptionCode;
    DWORD   ExceptionFlags;
    ULONG64 ExceptionRecord;
    ULONG64 ExceptionAddress;
    DWORD   NumberParameters;
    DWORD   __unusedAlignment;
    ULONG64 ExceptionInformation[15];
} MINIDUMP_EXCEPTION;

typedef struct _MINIDUMP_EXCEPTION_STREAM {
    DWORD ThreadId;
    DWORD __alignment;
    MINIDUMP_EXCEPTION           ExceptionRecord;
    MINIDUMP_LOCATION_DESCRIPTOR ThreadContext;
} MINIDUMP_EXCEPTION_STREAM;

typedef struct _MINIDUMP_SYSTEM_INFO {
    WORD  ProcessorArchitecture;
    WORD  ProcessorLevel;
    WORD  ProcessorRevision;
    BYTE  NumberOfProcessors;
    BYTE  ProductType;
    DWORD MajorVersion;
    DWORD MinorVersion;
    DWORD BuildNumber;
    DWORD PlatformId;
    RVA   CSDVersionRva;
    WORD  SuiteMask;
    WORD  Reserved2;
    DWORD Cpu[6];        /* x86: VendorId[3], VersionInformation, FeatureInformation,
                            AMDExtendedCpuFeatures */
} MINIDUMP_SYSTEM_INFO;

typedef struct _MINIDUMP_MISC_INFO {
    DWORD SizeOfInfo;
    DWORD Flags1;
    DWORD ProcessId;
    DWORD ProcessCreateTime;
    DWORD ProcessUserTime;
    DWORD ProcessKernelTime;
} MINIDUMP_MISC_INFO;

#define MINIDUMP_MISC1_PROCESS_ID     0x00000001
#define MINIDUMP_MISC1_PROCESS_TIMES  0x00000002

typedef struct _MINIDUMP_HANDLE_DATA_STREAM {
    DWORD SizeOfHeader;
    DWORD SizeOfDescriptor;
    DWORD NumberOfDescriptors;
    DWORD Reserved;
} MINIDUMP_HANDLE_DATA_STREAM;

typedef struct _MINIDUMP_HANDLE_DESCRIPTOR {
    ULONG64 Handle;
    RVA     TypeNameRva;
    RVA     ObjectNameRva;
    DWORD   Attributes;
    DWORD   GrantedAccess;
    DWORD   HandleCount;
    DWORD   PointerCount;
} MINIDUMP_HANDLE_DESCRIPTOR;

typedef struct _MINIDUMP_MEMORY64_LIST_HEADER {
    ULONG64 NumberOfMemoryRanges;
    RVA64   BaseRva;
} MINIDUMP_MEMORY64_LIST_HEADER;

/* The caller's arguments. */
typedef struct _EXDBG_EXCEPTION_POINTERS {   /* EXCEPTION_POINTERS */
    PVOID ExceptionRecord;
    PVOID ContextRecord;
} EXDBG_EXCEPTION_POINTERS;

typedef struct _MINIDUMP_EXCEPTION_INFORMATION {
    DWORD ThreadId;
    EXDBG_EXCEPTION_POINTERS *ExceptionPointers;
    BOOL  ClientPointers;      /* TRUE: the pointers are the target process's */
} MINIDUMP_EXCEPTION_INFORMATION;

typedef struct _MINIDUMP_USER_STREAM {
    DWORD Type;
    DWORD BufferSize;
    PVOID Buffer;
} MINIDUMP_USER_STREAM;

typedef struct _MINIDUMP_USER_STREAM_INFORMATION {
    DWORD UserStreamCount;
    MINIDUMP_USER_STREAM *UserStreamArray;
} MINIDUMP_USER_STREAM_INFORMATION;

/* MINIDUMP_TYPE flags, all XP's 5.1 writer accepts (0x7FF). */
#define MiniDumpWithDataSegs                 0x00000001
#define MiniDumpWithFullMemory               0x00000002
#define MiniDumpWithHandleData               0x00000004
#define MiniDumpFilterMemory                 0x00000008
#define MiniDumpScanMemory                   0x00000010
#define MiniDumpWithUnloadedModules          0x00000020
#define MiniDumpWithIndirectlyReferencedMemory 0x00000040
#define MiniDumpFilterModulePaths            0x00000080
#define MiniDumpWithProcessThreadData        0x00000100
#define MiniDumpWithPrivateReadWriteMemory   0x00000200
#define MiniDumpWithoutOptionalData          0x00000400
#define EXDBG_VALID_DUMP_TYPES               0x000007FFUL

/* Callbacks. */
#define ModuleCallback          0
#define ThreadCallback          1
#define ThreadExCallback        2
#define IncludeThreadCallback   3
#define IncludeModuleCallback   4
#define MemoryCallback          5

/* ThreadWriteFlags / ModuleWriteFlags. */
#define ThreadWriteThread             0x0001
#define ThreadWriteStack              0x0002
#define ThreadWriteContext            0x0004
#define ThreadWriteBackingStore       0x0008
#define ThreadWriteInstructionWindow  0x0010
#define ThreadWriteThreadData         0x0020
#define ModuleWriteModule             0x0001
#define ModuleWriteDataSeg            0x0002
#define ModuleWriteMiscRecord         0x0004
#define ModuleWriteCvRecord           0x0008
#define ModuleReferencedByMemory      0x0010

#define EXDBG_X86_CONTEXT_SIZE        0x2CC     /* CONTEXT with ExtendedRegisters */

typedef struct _MINIDUMP_THREAD_CALLBACK {
    DWORD   ThreadId;
    HANDLE  ThreadHandle;
    BYTE    Context[EXDBG_X86_CONTEXT_SIZE];
    DWORD   SizeOfContext;
    ULONG64 StackBase;
    ULONG64 StackEnd;
} MINIDUMP_THREAD_CALLBACK;

typedef struct _MINIDUMP_MODULE_CALLBACK {
    PWSTR   FullPath;
    ULONG64 BaseOfImage;
    DWORD   SizeOfImage;
    DWORD   CheckSum;
    DWORD   TimeDateStamp;
    EXDBG_FIXED_FILE_INFO VersionInfo;
    PVOID   CvRecord;
    DWORD   SizeOfCvRecord;
    PVOID   MiscRecord;
    DWORD   SizeOfMiscRecord;
} MINIDUMP_MODULE_CALLBACK;

typedef struct _MINIDUMP_CALLBACK_INPUT {
    DWORD  ProcessId;
    HANDLE ProcessHandle;
    DWORD  CallbackType;
    union {
        MINIDUMP_THREAD_CALLBACK Thread;
        MINIDUMP_MODULE_CALLBACK Module;
        DWORD   IncludeThreadId;          /* MINIDUMP_INCLUDE_THREAD_CALLBACK */
        ULONG64 IncludeModuleBase;        /* MINIDUMP_INCLUDE_MODULE_CALLBACK */
    } u;
} MINIDUMP_CALLBACK_INPUT;

typedef struct _MINIDUMP_CALLBACK_OUTPUT {
    union {
        DWORD ModuleWriteFlags;
        DWORD ThreadWriteFlags;
        struct {
            ULONG64 MemoryBase;
            DWORD   MemorySize;
        } Memory;
    } u;
} MINIDUMP_CALLBACK_OUTPUT;

typedef BOOL (WINAPI *MINIDUMP_CALLBACK_ROUTINE)(PVOID CallbackParam,
                                                 MINIDUMP_CALLBACK_INPUT *CallbackInput,
                                                 MINIDUMP_CALLBACK_OUTPUT *CallbackOutput);

typedef struct _MINIDUMP_CALLBACK_INFORMATION {
    MINIDUMP_CALLBACK_ROUTINE CallbackRoutine;
    PVOID CallbackParam;
} MINIDUMP_CALLBACK_INFORMATION;

#pragma pack(pop)

/*---------------------------------------------------------------------------
  The process model the generator builds (XP's internal objects, with names).
---------------------------------------------------------------------------*/
typedef struct _EXDBG_LIST {            /* a circular doubly linked list (LIST_ENTRY) */
    struct _EXDBG_LIST *Next;
    struct _EXDBG_LIST *Previous;
} EXDBG_LIST;

#define EXDBG_CONTAINER(link, type, field) \
    ((type *)((BYTE *)(link) - (ULONG_PTR)&((type *)0)->field))

#define EXDBG_PATH_CHARS     0x105      /* MAX_PATH + 1, XP's module path buffers */
#define EXDBG_ENUM_PATH_CHARS 0x10E     /* the enumeration's path buffer */

typedef struct _EXDBG_THREAD {
    DWORD    ThreadId;
    HANDLE   Handle;
    DWORD    SuspendCount;       /* SuspendThread's result (0xFFFFFFFF: not suspended);
                                    0 for the thread that writes the dump */
    DWORD    PriorityClass;      /* XP's 5.1 writer never fills these two: 0 */
    DWORD    Priority;
    ULONG64  Teb;
    DWORD    TebSize;
    BYTE    *Context;            /* ContextSize bytes, behind this structure */
    ULONG64  InstructionPointer;
    ULONG64  StackBase;
    ULONG64  StackEnd;           /* lowest stack address written: ESP - 4, or the stack
                                    limit when ESP lies outside the stack */
    DWORD    WriteFlags;         /* ThreadWrite* */
    EXDBG_LIST Link;
} EXDBG_THREAD;

typedef struct _EXDBG_MODULE {
    ULONG64  BaseOfImage;
    DWORD    SizeOfImage;
    DWORD    CheckSum;
    DWORD    TimeDateStamp;
    EXDBG_FIXED_FILE_INFO VersionInfo;
    BYTE    *CvRecord;
    DWORD    CvRecordSize;
    BYTE    *MiscRecord;
    DWORD    MiscRecordSize;
    WCHAR    FullPath[EXDBG_PATH_CHARS];
    WCHAR   *Name;               /* FullPath, or its file part with MiniDumpFilterModulePaths */
    DWORD    WriteFlags;         /* ModuleWrite* */
    EXDBG_LIST Link;
} EXDBG_MODULE;

/* Why a range is in the dump (XP's memory block types). */
#define EXDBG_MEMORY_MERGED            1    /* two or more ranges joined */
#define EXDBG_MEMORY_STACK             2
#define EXDBG_MEMORY_DATA_SECTION      4
#define EXDBG_MEMORY_INSTRUCTION_WINDOW 6
#define EXDBG_MEMORY_PEB               7
#define EXDBG_MEMORY_TEB               8
#define EXDBG_MEMORY_INDIRECT          9    /* around a value found on a stack */
#define EXDBG_MEMORY_PRIVATE_RW        10
#define EXDBG_MEMORY_CALLBACK          12   /* asked for by a MemoryCallback */

typedef struct _EXDBG_MEMORY_BLOCK {
    ULONG64  Start;
    DWORD    Size;
    DWORD    Type;               /* EXDBG_MEMORY_* */
    EXDBG_LIST Link;
} EXDBG_MEMORY_BLOCK;

typedef struct _EXDBG_PROCESS {
    DWORD    ProcessId;
    ULONG64  Peb;
    DWORD    PebSize;
    BOOL     TimesValid;
    DWORD    CreateTime;         /* seconds since 1970 */
    DWORD    UserTimeField;      /* written as ProcessUserTime: XP's 5.1 writer stores the
                                    kernel time here (GetProcessTimes' fourth argument) */
    DWORD    KernelTimeField;    /* ... and the user time here */
    HANDLE   ProcessHandle;
    DWORD    NumberOfThreads;
    DWORD    NumberOfThreadsToWrite;
    DWORD    MaxStackSize;       /* the largest stack range: the scan buffer's size */
    DWORD    NumberOfModules;
    DWORD    NumberOfModulesToWrite;
    EXDBG_LIST Threads;
    EXDBG_LIST Modules;
    EXDBG_LIST MemoryBlocks;
    DWORD    NumberOfMemoryBlocks;
    DWORD    SizeOfMemoryBlocks;
} EXDBG_PROCESS;

/* Bits XP's writer collects while it works and stores as the header's CheckSum. */
#define EXDBG_STATUS_NO_MEMORY         0x00000001   /* an allocation failed */
#define EXDBG_STATUS_UNREADABLE_IMAGE  0x00000002   /* a module's headers could not be read */
#define EXDBG_STATUS_THREAD_OR_MODULE  0x00000004   /* a thread's or module's data failed */
#define EXDBG_STATUS_MEMORY_RANGE      0x00000008   /* an impossible memory range */

struct _EXDBG_SYSTEM;

/* Everything one MiniDumpWriteDump call works with (XP's state block). */
typedef struct _EXDBG_DUMP {
    HANDLE   ProcessHandle;
    DWORD    ProcessId;
    struct _EXDBG_SYSTEM *System;
    HANDLE   File;
    DWORD    DumpType;
    MINIDUMP_CALLBACK_ROUTINE CallbackRoutine;
    PVOID    CallbackParam;
    DWORD    CpuType;            /* IMAGE_FILE_MACHINE_I386 */
    DWORD    PlatformId;
    DWORD    MajorVersion;
    DWORD    MinorVersion;
    DWORD    BuildNumber;
    WORD     ProductType;
    WORD     SuiteMask;
    DWORD    ContextSize;        /* 0x2CC on Windows 2000 */
    DWORD    RegistersOffset;    /* where in the context the integer registers start */
    DWORD    RegisterCount;
    DWORD    PointerSize;
    DWORD    PageSize;
    DWORD    InstructionWindowSize;
    DWORD    Status;             /* EXDBG_STATUS_*, the header's CheckSum */
} EXDBG_DUMP;

/* The exception a dump records: the caller's MINIDUMP_EXCEPTION_INFORMATION
   with the record widened to 64 bits (XP's exception block). */
typedef struct _EXDBG_EXCEPTION {
    DWORD    ThreadId;
    MINIDUMP_EXCEPTION Record;
    BYTE    *Context;            /* the caller's context, or the copy behind this
                                    structure when the pointers are the target's */
} EXDBG_EXCEPTION;

/* Where every part of the file goes (XP's stream information block). */
typedef struct _EXDBG_LAYOUT {
    DWORD NumberOfStreams;
    DWORD RvaOfDirectory;
    DWORD SizeOfDirectory;
    DWORD RvaOfSystemInfo;
    DWORD SizeOfSystemInfo;
    DWORD SizeOfCsdString;
    DWORD RvaOfMiscInfo;
    DWORD RvaOfException;
    DWORD SizeOfException;
    DWORD RvaOfThreadList;
    DWORD SizeOfThreadList;
    DWORD RvaForCurrentThread;
    DWORD ThreadStructSize;
    DWORD RvaOfModuleList;
    DWORD SizeOfModuleList;
    DWORD RvaForCurrentModule;
    DWORD RvaOfMemoryDescriptors;
    DWORD SizeOfMemoryDescriptors;
    DWORD RvaForCurrentMemoryDescriptor;
    DWORD RvaOfMemoryData;
    DWORD SizeOfMemoryData;
    DWORD RvaForCurrentMemoryData;
    DWORD RvaOfStringData;
    DWORD SizeOfStringData;
    DWORD RvaForCurrentString;
    DWORD RvaOfOther;
    DWORD SizeOfOther;
    DWORD RvaForCurrentOther;
    DWORD RvaOfUserStreams;
    DWORD SizeOfUserStreams;
    DWORD RvaOfHandleData;
    DWORD SizeOfHandleData;
} EXDBG_LAYOUT;

/*---------------------------------------------------------------------------
  Lists and small helpers (exdbghelp_memory.c).
---------------------------------------------------------------------------*/
ULONG64 ExDbgDivide64(ULONG64 value, DWORD divisor);
void   ExDbgListInit(EXDBG_LIST *head);
void   ExDbgListAppend(EXDBG_LIST *head, EXDBG_LIST *entry);
void   ExDbgListRemove(EXDBG_LIST *entry);
DWORD  ExDbgWideLength(const WCHAR *text);
void   ExDbgCopyWide(WCHAR *target, const WCHAR *source, int capacity);
int    ExDbgCompareWide(const WCHAR *first, const WCHAR *second);
void  *ExDbgAllocate(EXDBG_DUMP *dump, DWORD bytes);     /* zeroed; failure sets a status bit */
void   ExDbgFree(void *block);

/* The memory ranges (exdbghelp_memory.c). */
HRESULT ExDbgAddMemoryBlock(EXDBG_DUMP *dump, EXDBG_PROCESS *process, DWORD type,
                            ULONG64 start, DWORD size);
void    ExDbgRemoveMemoryRange(EXDBG_DUMP *dump, EXDBG_PROCESS *process, ULONG64 start, DWORD size);
void    ExDbgRemoveThreadStacks(EXDBG_DUMP *dump, EXDBG_PROCESS *process);
HRESULT ExDbgAddInstructionWindow(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_THREAD *thread);
HRESULT ExDbgAddPebMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process);
HRESULT ExDbgAddTebMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_THREAD *thread);
void    ExDbgAddDataSegments(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_MODULE *module);
HRESULT ExDbgAddPrivateReadWriteMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process);
BOOL    ExDbgParseNtHeaders(const BYTE *image, DWORD available, DWORD *sizeOfImage,
                            DWORD *checkSum, DWORD *timeDateStamp, DWORD *sectionTableOffset,
                            DWORD *numberOfSections);

/* The process model (exdbghelp_gather.c). */
HRESULT ExDbgGatherProcess(EXDBG_DUMP *dump, EXDBG_PROCESS **process);
void    ExDbgFreeProcess(EXDBG_DUMP *dump, EXDBG_PROCESS *process);
HRESULT ExDbgScanMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process);
HRESULT ExDbgRunCallbacks(EXDBG_DUMP *dump, EXDBG_PROCESS *process);
EXDBG_MODULE *ExDbgFindModule(EXDBG_PROCESS *process, ULONG64 address);
void    ExDbgFilterMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process, ULONG64 start, DWORD size,
                          BYTE *data, DWORD type);

/* The file (exdbghelp_write.c). */
HRESULT ExDbgLayout(EXDBG_DUMP *dump, EXDBG_PROCESS *process, EXDBG_LAYOUT *layout,
                    BOOL hasException, const MINIDUMP_USER_STREAM *userStreams, DWORD userStreamCount);
HRESULT ExDbgWriteDump(EXDBG_DUMP *dump, EXDBG_LAYOUT *layout, EXDBG_PROCESS *process,
                       EXDBG_EXCEPTION *exception, const MINIDUMP_USER_STREAM *userStreams,
                       DWORD userStreamCount);

/*---------------------------------------------------------------------------
  Windows (exdbghelp_system.c): XP's Windows 2000 live-system provider, the
  output file and the allocator. Each returns an HRESULT the way XP's does.
---------------------------------------------------------------------------*/
typedef struct _EXDBG_SYSTEM EXDBG_SYSTEM;

HRESULT ExDbgSystemCreate(EXDBG_SYSTEM **system);
void    ExDbgSystemDestroy(EXDBG_SYSTEM *system);
HRESULT ExDbgLastErrorHr(void);

void   *ExDbgSystemAllocate(DWORD bytes);                 /* zeroed */
void    ExDbgSystemFree(void *block);
HRESULT ExDbgOutputSeek(HANDLE file, DWORD offset);       /* from the file's start */
HRESULT ExDbgOutputTell(HANDLE file, DWORD *offset);
HRESULT ExDbgOutputWrite(HANDLE file, const void *data, DWORD bytes);

HRESULT ExDbgSystemGetTimeDateStamp(EXDBG_SYSTEM *system, DWORD *timeDateStamp);
HRESULT ExDbgSystemGetCpuType(EXDBG_SYSTEM *system, DWORD *cpuType);
void    ExDbgSystemGetCpuInfo(EXDBG_SYSTEM *system, WORD *architecture, WORD *level,
                              WORD *revision, BYTE *processors, DWORD cpu[6]);
HRESULT ExDbgSystemGetOsInfo(EXDBG_SYSTEM *system, DWORD *platformId, DWORD *majorVersion,
                             DWORD *minorVersion, DWORD *buildNumber, WORD *productType,
                             WORD *suiteMask);
HRESULT ExDbgSystemGetCsdString(EXDBG_SYSTEM *system, WCHAR *buffer, int chars);
HRESULT ExDbgSystemOpenMapping(EXDBG_SYSTEM *system, const WCHAR *path, DWORD *fileSize,
                               WCHAR *fullPath, int fullPathChars, const BYTE **view);
void    ExDbgSystemCloseMapping(EXDBG_SYSTEM *system, const BYTE *view);
HRESULT ExDbgSystemGetImageHeaderInfo(EXDBG_SYSTEM *system, HANDLE process, ULONG64 base,
                                      DWORD *sizeOfImage, DWORD *checkSum, DWORD *timeDateStamp);
HRESULT ExDbgSystemGetImageVersionInfo(EXDBG_SYSTEM *system, const WCHAR *path,
                                       EXDBG_FIXED_FILE_INFO *versionInfo);
HRESULT ExDbgSystemOpenThread(EXDBG_SYSTEM *system, DWORD access, BOOL inherit,
                              DWORD threadId, HANDLE *thread);
void    ExDbgSystemCloseThread(EXDBG_SYSTEM *system, HANDLE thread);
DWORD   ExDbgSystemGetCurrentThreadId(EXDBG_SYSTEM *system);
DWORD   ExDbgSystemSuspendThread(EXDBG_SYSTEM *system, HANDLE thread);
void    ExDbgSystemResumeThread(EXDBG_SYSTEM *system, HANDLE thread);
HRESULT ExDbgSystemGetThreadContext(EXDBG_SYSTEM *system, HANDLE thread, BYTE *context,
                                    DWORD contextSize, ULONG64 *instructionPointer,
                                    ULONG64 *stackPointer);
HRESULT ExDbgSystemGetThreadInfo(EXDBG_SYSTEM *system, HANDLE process, HANDLE thread,
                                 ULONG64 *teb, DWORD *tebSize, ULONG64 *stackBase,
                                 ULONG64 *stackLimit);
HRESULT ExDbgSystemGetPeb(EXDBG_SYSTEM *system, HANDLE process, ULONG64 *peb, DWORD *pebSize);
HRESULT ExDbgSystemGetProcessTimes(EXDBG_SYSTEM *system, HANDLE process, ULONG64 *createTime,
                                   ULONG64 *kernelTime, ULONG64 *userTime);
HRESULT ExDbgSystemReadMemoryPartial(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address,
                                     void *buffer, DWORD bytes, DWORD *bytesRead);
HRESULT ExDbgSystemReadMemory(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address,
                              void *buffer, DWORD bytes);
HRESULT ExDbgSystemQueryVirtual(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address,
                                ULONG64 *base, ULONG64 *size, DWORD *protect, DWORD *state,
                                DWORD *type);
HRESULT ExDbgSystemStartProcessEnum(EXDBG_SYSTEM *system, HANDLE process, DWORD processId);
HRESULT ExDbgSystemEnumThreads(EXDBG_SYSTEM *system, DWORD *threadId);
HRESULT ExDbgSystemEnumModules(EXDBG_SYSTEM *system, ULONG64 *base, WCHAR *path, int chars);
void    ExDbgSystemFinishProcessEnum(EXDBG_SYSTEM *system);
HRESULT ExDbgSystemStartHandleEnum(EXDBG_SYSTEM *system, HANDLE process, DWORD processId,
                                   DWORD *handleCount);
HRESULT ExDbgSystemEnumHandles(EXDBG_SYSTEM *system, ULONG64 *handle, DWORD *attributes,
                               DWORD *grantedAccess, DWORD *handleCount, DWORD *pointerCount,
                               WCHAR *typeName, int typeNameChars, WCHAR *objectName,
                               int objectNameChars);
void    ExDbgSystemFinishHandleEnum(EXDBG_SYSTEM *system);
/* The memory a PEB / TEB points at, added as ranges of the given type. */
HRESULT ExDbgSystemAddPebMemory(EXDBG_SYSTEM *system, EXDBG_DUMP *dump, EXDBG_PROCESS *process,
                                DWORD type);
HRESULT ExDbgSystemAddTebMemory(EXDBG_SYSTEM *system, EXDBG_DUMP *dump, EXDBG_PROCESS *process,
                                EXDBG_THREAD *thread, DWORD type);

#endif /* EXDBGHELP_PRIVATE_H */
