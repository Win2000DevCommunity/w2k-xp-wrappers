/*===========================================================================
  minidumptest.c -- on-target test of Windows XP's minidump writer and reader
                    (MiniDumpWriteDump, MiniDumpReadDumpStream) on Windows
                    2000 + ExWrapper (ExDbghelp.dll).

  Windows 2000's dbghelp.dll has no minidump functions; ExWrapper's augmented
  dbghelp.dll forwards both to ExDbghelp.dll, Windows XP SP3's writer and
  reader reimplemented. This program checks, on the installed system:

    * forwarding: the system dbghelp.dll's MiniDumpWriteDump and
      MiniDumpReadDumpStream are ExDbghelp's;
    * the file, byte for byte: a child process of this program parks itself
      (its threads wait, its memory holds known patterns, it has loaded
      version.dll and psapi.dll, it carries an exception record) and is
      dumped once by Windows XP's own dbghelp.dll and once through the
      system dbghelp.dll, for every dump type and combination that matters,
      with an exception (the target's pointers and the caller's), with user
      streams, and with callbacks that include, exclude, trim and add. The
      two files must be identical but for what cannot be: the header's
      TimeDateStamp, the CPU field XP's writer leaves uninitialised on a CPU
      that is not AMD's, the clock in the shared user data page, the x87
      last-instruction and last-operand pointers in a thread's context (which
      Windows 2000's GetThreadContext does not return the same twice), and
      memory the system changes underneath (Windows XP's writer writes each
      dump again after ours; a byte may differ only where ours equals XP's
      second dump or XP's two dumps disagree). Both writers must call the callbacks
      with the same sequence and fail the same way (an aborting callback, an
      unknown dump type, a memory callback on a full-memory dump);
    * the dump of the calling process itself, which differs in the calling
      thread's stack only: the same streams, modules and threads;
    * MiniDumpReadDumpStream finds what Windows XP's finds, for every stream
      type.

  Windows XP's dbghelp.dll is the reference: XPDBGHL.DLL beside the program
  (test lab only -- never part of ExWrapper's package). Without it only the
  checks that need no reference run. The dumps go to a folder MDUMPS beside
  the program; a pair that differs is kept there for analysis.

  Results go to the console and to COM1: "MDUMP: PASS|FAIL <case> ..." lines,
  then "MDUMP: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failed checks. Run as "minidumptest child <pid>" by itself to be the child.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Win32 (no SDK headers in this build).
---------------------------------------------------------------------------*/
#define IMPORT __declspec(dllimport)

typedef struct _STARTUPINFOW {
    DWORD cb; LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD  wShowWindow, cbReserved2; BYTE *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;

typedef struct _PROCESS_INFORMATION {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} PROCESS_INFORMATION;

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID);

IMPORT DWORD   WINAPI GetLastError(void);
IMPORT VOID    WINAPI SetLastError(DWORD);
IMPORT HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
IMPORT BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
IMPORT BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
IMPORT DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
IMPORT BOOL    WINAPI DeleteFileW(LPCWSTR);
IMPORT BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
IMPORT BOOL    WINAPI CloseHandle(HANDLE);
IMPORT HANDLE  WINAPI GetStdHandle(DWORD);
IMPORT VOID    WINAPI ExitProcess(UINT);
IMPORT LPWSTR  WINAPI GetCommandLineW(void);
IMPORT DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
IMPORT HMODULE WINAPI GetModuleHandleW(LPCWSTR);
IMPORT HMODULE WINAPI LoadLibraryW(LPCWSTR);
IMPORT FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
IMPORT VOID    WINAPI Sleep(DWORD);
IMPORT BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                     STARTUPINFOW *, PROCESS_INFORMATION *);
IMPORT BOOL    WINAPI TerminateProcess(HANDLE, UINT);
IMPORT HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
IMPORT HANDLE  WINAPI OpenEventW(DWORD, BOOL, LPCWSTR);
IMPORT DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
IMPORT DWORD   WINAPI SignalObjectAndWait(HANDLE, HANDLE, DWORD, BOOL);
IMPORT HANDLE  WINAPI CreateFileMappingW(HANDLE, PVOID, DWORD, DWORD, DWORD, LPCWSTR);
IMPORT HANDLE  WINAPI OpenFileMappingW(DWORD, BOOL, LPCWSTR);
IMPORT LPVOID  WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
IMPORT HANDLE  WINAPI CreateThread(PVOID, SIZE_T, THREAD_ROUTINE, PVOID, DWORD, PDWORD);
IMPORT LPVOID  WINAPI VirtualAlloc(LPVOID, SIZE_T, DWORD, DWORD);
IMPORT DWORD   WINAPI GetCurrentProcessId(void);
IMPORT DWORD   WINAPI GetCurrentThreadId(void);
IMPORT HANDLE  WINAPI GetCurrentProcess(void);
IMPORT HANDLE  WINAPI GetCurrentThread(void);
IMPORT BOOL    WINAPI GetThreadContext(HANDLE, PVOID);
IMPORT HANDLE  WINAPI GetProcessHeap(void);
IMPORT LPVOID  WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
IMPORT BOOL    WINAPI HeapFree(HANDLE, DWORD, LPVOID);

#define GENERIC_READ_ACCESS        0x80000000UL
#define GENERIC_WRITE_ACCESS       0x40000000UL
#define FILE_SHARE_READ_ACCESS     0x00000001UL
#define OPEN_EXISTING_DISPOSITION  3
#define CREATE_ALWAYS_DISPOSITION  2
#define STD_OUTPUT_HANDLE_ID       ((DWORD)-11)
#define EVENT_ALL_ACCESS_RIGHTS    0x001F0003UL
#define FILE_MAP_ALL               0x000F001FUL
#define PAGE_READWRITE_PROTECTION  0x04
#define MEM_COMMIT_RESERVE         0x00003000UL
#define WAIT_OBJECT_0_RESULT       0
#define INFINITE_WAIT              0xFFFFFFFFUL
#define MAX_PATH_CHARS             260

/*---------------------------------------------------------------------------
  The minidump API (dbghelp.h).
---------------------------------------------------------------------------*/
#pragma pack(push, 4)
typedef struct { DWORD Signature, Version, NumberOfStreams, StreamDirectoryRva, CheckSum, TimeDateStamp;
                 unsigned long long Flags; } MD_HEADER;
typedef struct { DWORD StreamType, DataSize, Rva; } MD_DIRECTORY;
typedef struct { PVOID ExceptionRecord; PVOID ContextRecord; } MD_EXCEPTION_POINTERS;
typedef struct { DWORD ThreadId; MD_EXCEPTION_POINTERS *ExceptionPointers; BOOL ClientPointers; } MD_EXCEPTION_INFORMATION;
typedef struct { DWORD Type; DWORD BufferSize; PVOID Buffer; } MD_USER_STREAM;
typedef struct { DWORD UserStreamCount; MD_USER_STREAM *UserStreamArray; } MD_USER_STREAM_INFORMATION;
typedef struct {
    DWORD  ProcessId;
    HANDLE ProcessHandle;
    DWORD  CallbackType;
    union {
        struct { DWORD ThreadId; HANDLE ThreadHandle; BYTE Context[0x2CC]; DWORD SizeOfContext;
                 unsigned long long StackBase, StackEnd; } Thread;
        struct { PWSTR FullPath; unsigned long long BaseOfImage; DWORD SizeOfImage, CheckSum, TimeDateStamp;
                 DWORD VersionInfo[13]; PVOID CvRecord; DWORD SizeOfCvRecord; PVOID MiscRecord;
                 DWORD SizeOfMiscRecord; } Module;
        DWORD IncludeThreadId;
        unsigned long long IncludeModuleBase;
    } u;
} MD_CALLBACK_INPUT;
typedef struct {
    union {
        DWORD WriteFlags;
        struct { unsigned long long MemoryBase; DWORD MemorySize; } Memory;
    } u;
} MD_CALLBACK_OUTPUT;
typedef BOOL (WINAPI *MD_CALLBACK)(PVOID, MD_CALLBACK_INPUT *, MD_CALLBACK_OUTPUT *);
typedef struct { MD_CALLBACK CallbackRoutine; PVOID CallbackParam; } MD_CALLBACK_INFORMATION;
#pragma pack(pop)

typedef BOOL (WINAPI *PFN_MiniDumpWriteDump)(HANDLE, DWORD, HANDLE, DWORD, const MD_EXCEPTION_INFORMATION *,
                                             const MD_USER_STREAM_INFORMATION *, const MD_CALLBACK_INFORMATION *);
typedef BOOL (WINAPI *PFN_MiniDumpReadDumpStream)(PVOID, ULONG, MD_DIRECTORY **, PVOID *, ULONG *);

#define MD_SIGNATURE 0x504D444DUL

/*---------------------------------------------------------------------------
  What the child publishes for the parent (a named section).
---------------------------------------------------------------------------*/
typedef struct _CHILD_INFORMATION {
    DWORD  MainThreadId;
    DWORD  WaitingThreadId;      /* the thread the exception is reported for */
    DWORD  DeepThreadId;         /* a thread with a deeper stack; excluded by a callback */
    PVOID  ExceptionPointers;    /* EXCEPTION_POINTERS in the child */
    PVOID  PrivateMemory;        /* 3 pages of VirtualAlloc'ed patterns */
    PVOID  VersionDll;           /* version.dll's base in the child */
    PVOID  PsapiDll;
} CHILD_INFORMATION;

/*---------------------------------------------------------------------------
  Output: console and COM1.
---------------------------------------------------------------------------*/
#define LINE_CAPACITY 512
static char  g_line[LINE_CAPACITY];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void WriteToSerialPort(const char *text, DWORD length)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = (HANDLE)(LONG_PTR)-1;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_ACCESS, 0, NULL, OPEN_EXISTING_DISPOSITION, 0, NULL);
        if (port != (HANDLE)(LONG_PTR)-1) break;
        Sleep(4);
    }
    if (port != (HANDLE)(LONG_PTR)-1) {
        WriteFile(port, text, length, &written, NULL);
        CloseHandle(port);
    }
}

static void Put(const char *text) { while (*text && g_lineLength < LINE_CAPACITY - 3) g_line[g_lineLength++] = *text++; }

static void PutDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(text + position);
}

static void PutHex(DWORD value)
{
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x';
    for (index = 0; index < 8; index++) text[2 + index] = "0123456789ABCDEF"[(value >> (28 - 4 * index)) & 0xF];
    text[10] = 0;
    Put(text);
}

static void EndLine(void)
{
    DWORD written;
    g_line[g_lineLength++] = '\r';
    g_line[g_lineLength++] = '\n';
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_ID), g_line, g_lineLength, &written, NULL);
    WriteToSerialPort(g_line, g_lineLength);
    g_lineLength = 0;
}

static void Verdict(BOOL passed, const char *name)
{
    if (passed) g_passed++; else g_failed++;
    Put(passed ? "MDUMP: PASS " : "MDUMP: FAIL ");
    Put(name);
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static void CopyWide(WCHAR *target, const WCHAR *source) { while ((*target++ = *source++) != 0) {} }
static void AppendWide(WCHAR *target, const WCHAR *source) { while (*target) target++; CopyWide(target, source); }
static void AppendAscii(WCHAR *target, const char *source) { while (*target) target++; while ((*target++ = (WCHAR)(BYTE)*source++) != 0) {} }
static void AppendHexWide(WCHAR *target, DWORD value)
{
    int index;
    while (*target) target++;
    for (index = 0; index < 8; index++) *target++ = (WCHAR)"0123456789ABCDEF"[(value >> (28 - 4 * index)) & 0xF];
    *target = 0;
}

/* The folder this program lives in, with a trailing backslash. */
static void ProgramFolder(WCHAR *folder)
{
    DWORD length = GetModuleFileNameW(NULL, folder, MAX_PATH_CHARS), index, slash = 0;
    for (index = 0; index < length; index++) if (folder[index] == '\\') slash = index + 1;
    folder[slash] = 0;
}

static void ObjectName(WCHAR *name, DWORD parentId, const char *suffix)
{
    name[0] = 0;
    AppendAscii(name, "ExDbgMdump-");
    AppendHexWide(name, parentId);
    AppendAscii(name, suffix);
}

/* The command line's arguments after the program name. */
static const WCHAR *Arguments(void)
{
    const WCHAR *cursor = GetCommandLineW();
    if (*cursor == '"') { cursor++; while (*cursor && *cursor != '"') cursor++; if (*cursor) cursor++; }
    else while (*cursor && *cursor != ' ' && *cursor != '\t') cursor++;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    return cursor;
}

static DWORD ParseHex(const WCHAR *text)
{
    DWORD value = 0;
    for (;; text++) {
        WCHAR c = *text;
        if (c >= '0' && c <= '9') value = value * 16 + (c - '0');
        else if (c >= 'A' && c <= 'F') value = value * 16 + (c - 'A' + 10);
        else return value;
    }
}

/*---------------------------------------------------------------------------
  The child: known memory, three parked threads, an exception record.
---------------------------------------------------------------------------*/
static DWORD g_dataPattern[1024] = { 0x11111111UL };      /* .data: MiniDumpWithDataSegs */
static BYTE  g_exceptionRecord[0x50];
static BYTE  g_context[0x2CC];
static MD_EXCEPTION_POINTERS g_exceptionPointers;
static HANDLE g_never;
static CHILD_INFORMATION *g_information;
static HANDLE g_waitingReady, g_deepReady;

/* Values that look like pointers stay on these stacks while they wait. */
static DWORD WINAPI WaitingThread(PVOID parameter)
{
    volatile PVOID references[4];
    references[0] = (BYTE *)g_information->PrivateMemory + 0x1800;    /* private memory */
    references[1] = g_information->VersionDll;                        /* inside a module */
    references[2] = (PVOID)(ULONG_PTR)0x7FFE0000UL;                   /* the shared data page */
    references[3] = parameter;
    SignalObjectAndWait(g_waitingReady, g_never, INFINITE_WAIT, FALSE);
    return (DWORD)(ULONG_PTR)references[0];
}

static DWORD Recurse(DWORD depth)
{
    volatile DWORD frame[16];
    DWORD index;
    for (index = 0; index < 16; index++) frame[index] = depth * 16 + index;
    if (depth == 0) {
        SignalObjectAndWait(g_deepReady, g_never, INFINITE_WAIT, FALSE);
        return frame[0];
    }
    return Recurse(depth - 1) + frame[depth & 15];
}

static DWORD WINAPI DeepThread(PVOID parameter)
{
    (void)parameter;
    return Recurse(24);
}

static void ChildMain(DWORD parentId)
{
    static const WCHAR versionName[] = { 'v','e','r','s','i','o','n','.','d','l','l', 0 };
    static const WCHAR psapiName[] = { 'p','s','a','p','i','.','d','l','l', 0 };
    WCHAR name[64];
    HANDLE mapping, mainReady, thread;
    DWORD index, threadId;
    BYTE *memory;

    ObjectName(name, parentId, "-info");
    mapping = OpenFileMappingW(FILE_MAP_ALL, FALSE, name);
    if (mapping == NULL) ExitProcess(1);
    g_information = (CHILD_INFORMATION *)MapViewOfFile(mapping, FILE_MAP_ALL, 0, 0, 0);
    if (g_information == NULL) ExitProcess(2);
    ObjectName(name, parentId, "-main");  mainReady = OpenEventW(EVENT_ALL_ACCESS_RIGHTS, FALSE, name);
    ObjectName(name, parentId, "-wait");  g_waitingReady = OpenEventW(EVENT_ALL_ACCESS_RIGHTS, FALSE, name);
    ObjectName(name, parentId, "-deep");  g_deepReady = OpenEventW(EVENT_ALL_ACCESS_RIGHTS, FALSE, name);
    if (mainReady == NULL || g_waitingReady == NULL || g_deepReady == NULL) ExitProcess(3);
    g_never = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (index = 0; index < 1024; index++) g_dataPattern[index] = 0xDA7A0000UL + index;
    memory = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_COMMIT_RESERVE, PAGE_READWRITE_PROTECTION);
    if (memory == NULL) ExitProcess(4);
    for (index = 0; index < 0x3000; index++) memory[index] = (BYTE)(index * 7 + 3);
    g_information->PrivateMemory = memory;
    g_information->VersionDll = LoadLibraryW(versionName);
    g_information->PsapiDll = LoadLibraryW(psapiName);
    g_information->MainThreadId = GetCurrentThreadId();

    thread = CreateThread(NULL, 0, WaitingThread, memory, 0, &threadId);
    if (thread == NULL) ExitProcess(5);
    g_information->WaitingThreadId = threadId;
    thread = CreateThread(NULL, 0, DeepThread, NULL, 0, &threadId);
    if (thread == NULL) ExitProcess(6);
    g_information->DeepThreadId = threadId;

    /* An exception record (x86 EXCEPTION_RECORD) with addresses and
       parameters above 2 GB, which the writers widen by sign extension, and
       more parameters than the record holds. */
    ((DWORD *)g_exceptionRecord)[0] = 0xE0001234UL;                   /* ExceptionCode */
    ((DWORD *)g_exceptionRecord)[1] = 1;                              /* EXCEPTION_NONCONTINUABLE */
    ((DWORD *)g_exceptionRecord)[2] = 0x80001000UL;                   /* ExceptionRecord */
    ((DWORD *)g_exceptionRecord)[3] = (DWORD)(ULONG_PTR)Recurse;      /* ExceptionAddress */
    ((DWORD *)g_exceptionRecord)[4] = 40;                             /* NumberParameters (> 15) */
    for (index = 0; index < 15; index++) ((DWORD *)g_exceptionRecord)[5 + index] = 0x7FFFFFF0UL + index;
    ((DWORD *)g_context)[0] = 0x0001003FUL;
    GetThreadContext(GetCurrentThread(), g_context);
    g_exceptionPointers.ExceptionRecord = g_exceptionRecord;
    g_exceptionPointers.ContextRecord = g_context;
    g_information->ExceptionPointers = &g_exceptionPointers;

    /* Every thread parks in a wait that never ends; the parent waits for
       all three "parked" events (manual-reset) before it dumps. */
    SignalObjectAndWait(mainReady, g_never, INFINITE_WAIT, FALSE);
    ExitProcess(0);
}

/*---------------------------------------------------------------------------
  The parent: the two writers, the cases, the comparison.
---------------------------------------------------------------------------*/
static PFN_MiniDumpWriteDump      g_xpWrite, g_exWrite;
static PFN_MiniDumpReadDumpStream g_xpRead, g_exRead;
static WCHAR g_dumpFolder[MAX_PATH_CHARS + 16];
static PROCESS_INFORMATION g_child;
static CHILD_INFORMATION *g_childInformation;

/* The callback: records every call (to compare XP's sequence with ours) and
   includes, excludes, trims and adds in a fixed way. */
#define CALLBACK_RECORDS 512
typedef struct _CALLBACK_RECORD { DWORD Type, Key, Flags, Extra; } CALLBACK_RECORD;
static CALLBACK_RECORD g_records[3][CALLBACK_RECORDS];
static DWORD g_recordCount[3];
static int   g_writer;                 /* 0 Windows XP's, 1 ExDbghelp, 2 Windows XP's again */
static DWORD g_memoryCallbacks;
static BOOL  g_abortOnModuleCallback;

#define CB_MODULE          0
#define CB_THREAD          1
#define CB_INCLUDE_THREAD  3
#define CB_INCLUDE_MODULE  4
#define CB_MEMORY          5

static BOOL WINAPI RecordingCallback(PVOID parameter, MD_CALLBACK_INPUT *input, MD_CALLBACK_OUTPUT *output)
{
    CALLBACK_RECORD *record, ignored;
    (void)parameter;
    record = g_recordCount[g_writer] < CALLBACK_RECORDS ? &g_records[g_writer][g_recordCount[g_writer]++] : &ignored;
    record->Type = input->CallbackType;
    record->Key = record->Flags = record->Extra = 0;
    switch (input->CallbackType) {
    case CB_INCLUDE_THREAD:
        record->Key = input->u.IncludeThreadId;
        record->Flags = output->u.WriteFlags;
        return input->u.IncludeThreadId != g_childInformation->DeepThreadId;
    case CB_INCLUDE_MODULE:
        record->Key = (DWORD)input->u.IncludeModuleBase;
        record->Flags = output->u.WriteFlags;
        return (DWORD)input->u.IncludeModuleBase != (DWORD)(ULONG_PTR)g_childInformation->PsapiDll;
    case CB_MODULE:
        record->Key = (DWORD)input->u.Module.BaseOfImage;
        record->Flags = output->u.WriteFlags;
        record->Extra = input->u.Module.SizeOfImage ^ input->u.Module.SizeOfCvRecord;
        if (g_abortOnModuleCallback) return FALSE;
        if ((DWORD)input->u.Module.BaseOfImage == (DWORD)(ULONG_PTR)g_childInformation->VersionDll)
            output->u.WriteFlags &= ~(DWORD)(0x8 | 0x4);              /* no CodeView, no misc record */
        return TRUE;
    case CB_THREAD:
        record->Key = input->u.Thread.ThreadId;
        record->Flags = output->u.WriteFlags;
        record->Extra = (DWORD)input->u.Thread.StackEnd;
        if (input->u.Thread.ThreadId == g_childInformation->MainThreadId)
            output->u.WriteFlags &= ~(DWORD)0x10;                    /* no instruction window */
        return TRUE;
    case CB_MEMORY:
        record->Key = g_memoryCallbacks;
        if (g_memoryCallbacks++ == 0) {
            output->u.Memory.MemoryBase = (ULONG_PTR)g_childInformation->PrivateMemory + 0x100;
            output->u.Memory.MemorySize = 0x300;
            return TRUE;
        }
        return FALSE;
    }
    return TRUE;
}

typedef struct _DUMP_CASE {
    const char *Name;
    DWORD DumpType;
    int   Exception;          /* 0 none, 1 the target's pointers, 2 the caller's */
    BOOL  UserStreams;
    int   Callbacks;          /* 0 none, 1 the recording callback, 2 one that aborts */
} DUMP_CASE;

static const DUMP_CASE g_cases[] = {
    { "normal",                 0x000, 0, FALSE, 0 },
    { "data-segments",          0x001, 0, FALSE, 0 },
    { "full-memory",            0x002, 0, FALSE, 0 },
    { "handle-data",            0x004, 0, FALSE, 0 },
    { "filter-memory",          0x008, 0, FALSE, 0 },
    { "scan-memory",            0x010, 0, FALSE, 0 },
    { "unloaded-modules",       0x020, 0, FALSE, 0 },
    { "indirect-memory",        0x040, 0, FALSE, 0 },
    { "filter-module-paths",    0x080, 0, FALSE, 0 },
    { "process-thread-data",    0x100, 0, FALSE, 0 },
    { "private-read-write",     0x200, 0, FALSE, 0 },
    { "without-optional-data",  0x741, 0, FALSE, 0 },
    { "full-memory-handles",    0x006, 0, FALSE, 0 },
    { "everything",             0x7FF, 0, FALSE, 0 },
    { "error-report",           0x145, 1, FALSE, 0 },
    { "exception-target",       0x000, 1, FALSE, 0 },
    { "exception-caller",       0x040, 2, FALSE, 0 },
    { "user-streams",           0x000, 0, TRUE,  0 },
    { "callbacks",              0x059, 1, TRUE,  1 },
    { "callback-abort",         0x000, 0, FALSE, 2 },
    { "unknown-type",           0x800, 0, FALSE, 0 },
    /* combinations: a memory callback with a full-memory dump (XP refuses
       it), full memory with an exception, the PEB/TEB and private memory
       with callbacks, handles with an exception, path filtering with scans */
    { "full-memory-callbacks",  0x002, 0, FALSE, 1 },
    { "full-memory-exception",  0x002, 1, TRUE,  0 },
    { "thread-data-callbacks",  0x300, 2, TRUE,  1 },
    { "handles-exception",      0x004, 2, TRUE,  0 },
    { "scan-filter-paths",      0x098, 0, FALSE, 0 },
};
#define CASE_COUNT (sizeof(g_cases) / sizeof(g_cases[0]))

/* The caller's own exception record and context (ClientPointers FALSE). */
static BYTE g_callerRecord[0x50];
static BYTE g_callerContext[0x2CC];
static MD_EXCEPTION_POINTERS g_callerPointers;

static char g_userText1[] = "ExDbghelp user stream";
static char g_userText2[] = "abcde";
static MD_USER_STREAM g_userStreams[3] = {
    { 0x10000, sizeof(g_userText1), g_userText1 },
    { 0x10001, 0, NULL },                            /* empty: no directory entry */
    { 0x10002, 5, g_userText2 },
};

static void DumpPath(WCHAR *path, const char *writer, DWORD index)
{
    CopyWide(path, g_dumpFolder);
    AppendAscii(path, writer);
    AppendHexWide(path, index);
    AppendAscii(path, ".DMP");
}

static BOOL WriteWith(PFN_MiniDumpWriteDump write, int writer, const DUMP_CASE *dumpCase,
                      const WCHAR *path, HANDLE process, DWORD processId, DWORD *error)
{
    MD_EXCEPTION_INFORMATION exception;
    MD_USER_STREAM_INFORMATION streams;
    MD_CALLBACK_INFORMATION callback;
    HANDLE file;
    BOOL result;
    file = CreateFileW(path, GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS, 0, NULL, CREATE_ALWAYS_DISPOSITION, 0, NULL);
    if (file == (HANDLE)(LONG_PTR)-1) { *error = GetLastError(); return FALSE; }
    exception.ThreadId = g_childInformation->WaitingThreadId;
    if (dumpCase->Exception == 1) {
        exception.ExceptionPointers = (MD_EXCEPTION_POINTERS *)g_childInformation->ExceptionPointers;
        exception.ClientPointers = TRUE;
    } else {
        exception.ExceptionPointers = &g_callerPointers;
        exception.ClientPointers = FALSE;
    }
    streams.UserStreamCount = 3;
    streams.UserStreamArray = g_userStreams;
    callback.CallbackRoutine = RecordingCallback;
    callback.CallbackParam = NULL;
    g_writer = writer;
    g_recordCount[writer] = 0;
    g_memoryCallbacks = 0;
    g_abortOnModuleCallback = dumpCase->Callbacks == 2;
    SetLastError(0);
    result = write(process, processId, file, dumpCase->DumpType,
                   dumpCase->Exception ? &exception : NULL,
                   dumpCase->UserStreams ? &streams : NULL,
                   dumpCase->Callbacks ? &callback : NULL);
    *error = result ? 0 : GetLastError();
    CloseHandle(file);
    return result;
}

static BOOL ReadWholeFile(const WCHAR *path, BYTE **data, DWORD *size)
{
    HANDLE file = CreateFileW(path, GENERIC_READ_ACCESS, FILE_SHARE_READ_ACCESS, NULL, OPEN_EXISTING_DISPOSITION, 0, NULL);
    DWORD done = 0;
    if (file == (HANDLE)(LONG_PTR)-1) return FALSE;
    *size = GetFileSize(file, NULL);
    *data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, *size + 1);
    if (*data == NULL || !ReadFile(file, *data, *size, &done, NULL) || done != *size) {
        CloseHandle(file);
        return FALSE;
    }
    CloseHandle(file);
    return TRUE;
}

/* Name where in the file an offset lies, from the reference's directory. */
static void PutLocation(const BYTE *dump, DWORD size, DWORD offset)
{
    const MD_HEADER *header = (const MD_HEADER *)dump;
    const MD_DIRECTORY *entries;
    DWORD index;
    if (offset < sizeof(MD_HEADER)) { Put(" (header)"); return; }
    if (size < sizeof(MD_HEADER) || header->StreamDirectoryRva > size ||
        header->NumberOfStreams > (size - header->StreamDirectoryRva) / sizeof(MD_DIRECTORY)) return;
    entries = (const MD_DIRECTORY *)(dump + header->StreamDirectoryRva);
    if (offset < header->StreamDirectoryRva + header->NumberOfStreams * sizeof(MD_DIRECTORY) &&
        offset >= header->StreamDirectoryRva) { Put(" (directory)"); return; }
    for (index = 0; index < header->NumberOfStreams; index++) {
        if (entries[index].Rva <= offset && offset - entries[index].Rva < entries[index].DataSize) {
            Put(" (stream type "); PutDecimal(entries[index].StreamType);
            Put(" +"); PutHex(offset - entries[index].Rva); Put(")");
            return;
        }
    }
    Put(" (data outside the streams' headers)");
}

/* The bytes two dumps of the same parked process may legitimately differ
   in:
     * the header's TimeDateStamp (when each was written);
     * MINIDUMP_SYSTEM_INFO.Cpu.X86CpuInfo.AMDExtendedCpuFeatures on a CPU
       that is not AuthenticAMD: Windows XP's writer leaves that field
       uninitialised then (its CPU query only fills it for AMD), so XP's
       dump carries whatever its stack held; ExDbghelp writes 0;
     * the clock fields of the shared user data page (0x7FFE0000: the tick
       count, the interrupt time and the system time) wherever a dump holds
       that page's memory. */
#define SHARED_USER_DATA          0x7FFE0000UL
#define SHARED_USER_CLOCK_BYTES   0x20

static const MD_DIRECTORY *FindStream(const BYTE *dump, DWORD size, DWORD type)
{
    const MD_HEADER *header = (const MD_HEADER *)dump;
    DWORD index;
    if (size < sizeof(MD_HEADER) || header->StreamDirectoryRva > size ||
        header->NumberOfStreams > (size - header->StreamDirectoryRva) / sizeof(MD_DIRECTORY)) return NULL;
    for (index = 0; index < header->NumberOfStreams; index++) {
        const MD_DIRECTORY *entry = (const MD_DIRECTORY *)(dump + header->StreamDirectoryRva) + index;
        if (entry->StreamType == type && entry->Rva <= size && entry->DataSize <= size - entry->Rva) return entry;
    }
    return NULL;
}

static BOOL CpuIsAmd(const BYTE *systemInfo)
{
    static const char amd[12] = { 'A','u','t','h','e','n','t','i','c','A','M','D' };
    DWORD index;
    for (index = 0; index < 12; index++) if (systemInfo[0x20 + index] != (BYTE)amd[index]) return FALSE;
    return TRUE;
}

/* The target address a file offset holds, from the memory list; 0 if none. */
static DWORD MemoryAddressOf(const BYTE *dump, DWORD size, DWORD offset)
{
    const MD_DIRECTORY *list = FindStream(dump, size, 5);
    DWORD index, count;
    if (list != NULL && list->DataSize >= 4) {
        count = *(const DWORD *)(dump + list->Rva);
        for (index = 0; index < count && 4 + (index + 1) * 16 <= list->DataSize; index++) {
            const BYTE *descriptor = dump + list->Rva + 4 + index * 16;
            DWORD start = *(const DWORD *)descriptor, length = *(const DWORD *)(descriptor + 8);
            DWORD rva = *(const DWORD *)(descriptor + 12);
            if (rva <= offset && offset - rva < length) return start + (offset - rva);
        }
    }
    list = FindStream(dump, size, 9);
    if (list != NULL && list->DataSize >= 16) {
        DWORD rva = *(const DWORD *)(dump + list->Rva + 8);
        count = *(const DWORD *)(dump + list->Rva);
        for (index = 0; index < count && 16 + (index + 1) * 16 <= list->DataSize; index++) {
            const BYTE *descriptor = dump + list->Rva + 16 + index * 16;
            DWORD start = *(const DWORD *)descriptor, length = *(const DWORD *)(descriptor + 8);
            if (rva <= offset && offset - rva < length) return start + (offset - rva);
            rva += length;
        }
    }
    return 0;
}

/* The x87 FPU's last instruction and operand pointers in a thread's context
   (FLOATING_SAVE_AREA's ErrorOffset, ErrorSelector, DataOffset and
   DataSelector: context bytes 0x28..0x37). Windows 2000's GetThreadContext
   does not return the same values twice for the child's main thread, which
   has been parked all along (it once asked for its own full context): run
   #26 found Windows XP's own writer, dumping that thread twice, with
   different values there and the same everywhere else. Both writers copy
   the context exactly as GetThreadContext returns it. */
#define CONTEXT_X87_POINTERS_OFFSET  0x28
#define CONTEXT_X87_POINTERS_BYTES   0x10
#define MD_THREAD_SIZE               0x30
#define MD_THREAD_CONTEXT_SIZE_AT    0x28
#define MD_THREAD_CONTEXT_RVA_AT     0x2C

static BOOL InThreadX87Pointers(const BYTE *dump, DWORD size, DWORD offset)
{
    const MD_DIRECTORY *list = FindStream(dump, size, 3);
    DWORD count, index;
    if (list == NULL || list->DataSize < 4) return FALSE;
    count = *(const DWORD *)(dump + list->Rva);
    for (index = 0; index < count && 4 + (index + 1) * MD_THREAD_SIZE <= list->DataSize; index++) {
        const BYTE *thread = dump + list->Rva + 4 + index * MD_THREAD_SIZE;
        DWORD contextSize = *(const DWORD *)(thread + MD_THREAD_CONTEXT_SIZE_AT);
        DWORD contextRva = *(const DWORD *)(thread + MD_THREAD_CONTEXT_RVA_AT);
        if (contextRva != 0 && contextSize >= CONTEXT_X87_POINTERS_OFFSET + CONTEXT_X87_POINTERS_BYTES &&
            offset >= contextRva + CONTEXT_X87_POINTERS_OFFSET &&
            offset < contextRva + CONTEXT_X87_POINTERS_OFFSET + CONTEXT_X87_POINTERS_BYTES)
            return TRUE;
    }
    return FALSE;
}

static BOOL DifferenceIsExpected(const BYTE *dump, DWORD size, DWORD offset)
{
    const MD_DIRECTORY *systemInfo = FindStream(dump, size, 7);
    DWORD address;
    if (offset >= 0x14 && offset < 0x18) return TRUE;
    if (systemInfo != NULL && systemInfo->DataSize >= 0x38 && offset >= systemInfo->Rva + 0x34 &&
        offset < systemInfo->Rva + 0x38 && !CpuIsAmd(dump + systemInfo->Rva))
        return TRUE;
    address = MemoryAddressOf(dump, size, offset);
    return address >= SHARED_USER_DATA && address < SHARED_USER_DATA + SHARED_USER_CLOCK_BYTES;
}

/* Identical but for the differences named above -- and but for memory the
   target's own process does not control: a section shared with the system
   or other processes can change between two dumps (a counter in a shared
   section did, in a full-memory dump). So Windows XP's writer writes every
   dump twice, before and after ours: a byte may differ from XP's first dump
   only where ours equals XP's second, or where XP's two dumps disagree. */
static BOOL ByteMatches(const BYTE *xp, const BYTE *ex, const BYTE *xpAgain, DWORD index)
{
    if (xp[index] == ex[index]) return TRUE;
    if (xpAgain == NULL) return FALSE;
    return ex[index] == xpAgain[index] || xp[index] != xpAgain[index];
}

static BOOL CompareDumpFiles(const char *name, const WCHAR *xpPath, const WCHAR *exPath, const WCHAR *xpAgainPath)
{
    BYTE *xp = NULL, *ex = NULL, *xpAgain = NULL;
    DWORD xpSize = 0, exSize = 0, xpAgainSize = 0, index, differing = 0, volatileBytes = 0, x87Bytes = 0;
    DWORD first = 0xFFFFFFFFUL, shown = 0;
    BOOL same;
    if (!ReadWholeFile(xpPath, &xp, &xpSize) || !ReadWholeFile(exPath, &ex, &exSize)) {
        Verdict(FALSE, name); Put(" cannot read the dump files"); EndLine();
        return FALSE;
    }
    /* XP's second dump is only usable when it has the same layout. */
    if (!ReadWholeFile(xpAgainPath, &xpAgain, &xpAgainSize) || xpAgainSize != xpSize) {
        if (xpAgain) HeapFree(GetProcessHeap(), 0, xpAgain);
        xpAgain = NULL;
    }
    for (index = 0; index < xpSize && index < exSize; index++) {
        if (xp[index] == ex[index] || DifferenceIsExpected(xp, xpSize, index)) continue;
        if (InThreadX87Pointers(xp, xpSize, index)) { x87Bytes++; continue; }
        if (ByteMatches(xp, ex, xpAgain, index)) { volatileBytes++; continue; }
        if (first == 0xFFFFFFFFUL) first = index;
        differing++;
    }
    same = xpSize == exSize && differing == 0;
    Verdict(same, name);
    Put(" size="); PutDecimal(xpSize);
    if (volatileBytes != 0) { Put(" changing-under-both="); PutDecimal(volatileBytes); }
    if (x87Bytes != 0) { Put(" x87-pointers="); PutDecimal(x87Bytes); }
    if (!same) {
        Put(" ours="); PutDecimal(exSize);
        Put(" differing-bytes="); PutDecimal(differing);
        if (first != 0xFFFFFFFFUL) {
            Put(" first="); PutHex(first); PutLocation(xp, xpSize, first);
            Put(" xp="); PutHex(xp[first]); Put(" ours="); PutHex(ex[first]);
        }
        EndLine();
        /* a few more places, for the analysis */
        for (index = first + 1; index < xpSize && index < exSize && shown < 6; index++) {
            if (!ByteMatches(xp, ex, xpAgain, index) && ByteMatches(xp, ex, xpAgain, index - 1) &&
                !DifferenceIsExpected(xp, xpSize, index) && !InThreadX87Pointers(xp, xpSize, index)) {
                Put("MDUMP:   also at "); PutHex(index); PutLocation(xp, xpSize, index); EndLine();
                shown++;
            }
        }
    } else {
        EndLine();
    }
    HeapFree(GetProcessHeap(), 0, xp);
    HeapFree(GetProcessHeap(), 0, ex);
    if (xpAgain) HeapFree(GetProcessHeap(), 0, xpAgain);
    return same;
}

static void RunCase(const DUMP_CASE *dumpCase, DWORD index)
{
    WCHAR xpPath[MAX_PATH_CHARS + 32], exPath[MAX_PATH_CHARS + 32], xpAgainPath[MAX_PATH_CHARS + 32];
    DWORD xpError = 0, exError = 0, xpAgainError = 0, record;
    BOOL xpResult, exResult, same = TRUE;
    DumpPath(xpPath, "XP", index);
    DumpPath(exPath, "EX", index);
    DumpPath(xpAgainPath, "XQ", index);
    xpResult = WriteWith(g_xpWrite, 0, dumpCase, xpPath, g_child.hProcess, g_child.dwProcessId, &xpError);
    exResult = WriteWith(g_exWrite, 1, dumpCase, exPath, g_child.hProcess, g_child.dwProcessId, &exError);
    WriteWith(g_xpWrite, 2, dumpCase, xpAgainPath, g_child.hProcess, g_child.dwProcessId, &xpAgainError);
    if (xpResult != exResult || (!xpResult && xpError != exError)) {
        Verdict(FALSE, dumpCase->Name);
        Put(" xp="); PutDecimal(xpResult); Put("/"); PutHex(xpError);
        Put(" ours="); PutDecimal(exResult); Put("/"); PutHex(exError);
        EndLine();
        return;
    }
    if (dumpCase->Callbacks) {
        if (g_recordCount[0] != g_recordCount[1]) same = FALSE;
        for (record = 0; same && record < g_recordCount[0]; record++) {
            const CALLBACK_RECORD *a = &g_records[0][record], *b = &g_records[1][record];
            if (a->Type != b->Type || a->Key != b->Key || a->Flags != b->Flags || a->Extra != b->Extra) {
                Verdict(FALSE, dumpCase->Name);
                Put(" callback "); PutDecimal(record); Put(" type "); PutDecimal(a->Type);
                Put(" xp key/flags/extra "); PutHex(a->Key); Put("/"); PutHex(a->Flags); Put("/"); PutHex(a->Extra);
                Put(" ours "); PutDecimal(b->Type); Put(" "); PutHex(b->Key); Put("/"); PutHex(b->Flags); Put("/"); PutHex(b->Extra);
                EndLine();
                return;
            }
        }
        if (!same) {
            Verdict(FALSE, dumpCase->Name);
            Put(" callback count xp="); PutDecimal(g_recordCount[0]); Put(" ours="); PutDecimal(g_recordCount[1]);
            EndLine();
            return;
        }
    }
    if (!xpResult) {
        Verdict(TRUE, dumpCase->Name); Put(" both fail with "); PutHex(xpError); EndLine();
        DeleteFileW(xpPath); DeleteFileW(exPath); DeleteFileW(xpAgainPath);
        return;
    }
    if (CompareDumpFiles(dumpCase->Name, xpPath, exPath, xpAgainPath)) {
        DeleteFileW(exPath);
        DeleteFileW(xpAgainPath);
        if (index != 0x11) DeleteFileW(xpPath);      /* the user-streams dump serves the reader check */
    }
}

/* MiniDumpReadDumpStream: the same answers as Windows XP's for every type. */
static void CheckReader(void)
{
    static const DWORD types[] = { 0, 1, 3, 4, 5, 6, 7, 9, 12, 14, 15, 0x10000, 0x10001, 0x10002, 99 };
    WCHAR path[MAX_PATH_CHARS + 32];
    BYTE *dump = NULL;
    DWORD size = 0, index;
    BOOL same = TRUE;
    DumpPath(path, "XP", 0x11);
    if (!ReadWholeFile(path, &dump, &size)) { Verdict(FALSE, "read-dump-stream"); Put(" no dump to read"); EndLine(); return; }
    for (index = 0; index < sizeof(types) / sizeof(types[0]); index++) {
        MD_DIRECTORY *xpDirectory = NULL, *exDirectory = NULL;
        PVOID xpStream = NULL, exStream = NULL;
        ULONG xpSize = 0, exSize = 0;
        BOOL xpFound = g_xpRead(dump, types[index], &xpDirectory, &xpStream, &xpSize);
        BOOL exFound = g_exRead(dump, types[index], &exDirectory, &exStream, &exSize);
        if (xpFound != exFound || xpDirectory != exDirectory || xpStream != exStream || xpSize != exSize) {
            same = FALSE;
            Put("MDUMP:   stream type "); PutDecimal(types[index]); Put(" xp="); PutDecimal(xpFound);
            Put(" ours="); PutDecimal(exFound); EndLine();
        }
    }
    dump[0] ^= 1;                                               /* not a minidump any more */
    if (g_xpRead(dump, 3, NULL, NULL, NULL) != g_exRead(dump, 3, NULL, NULL, NULL)) same = FALSE;
    Verdict(same, "read-dump-stream"); Put(" 15 stream types and a damaged header"); EndLine();
    HeapFree(GetProcessHeap(), 0, dump);
    DeleteFileW(path);
}

/* A dump of this very process: the calling thread's stack differs between
   the two writers, everything else must not -- the same streams in the same
   order, the same system information, threads and module list.  This process
   keeps running between the two dumps, so the process times in the misc
   information (whole seconds) may have moved on by one. */
#define MISC_INFO_TIMES_OFFSET  0x10
#define MISC_INFO_TIMES_BYTES   8

static BOOL TimesAgree(const BYTE *xpMisc, const BYTE *exMisc)
{
    DWORD field;
    for (field = 0; field < MISC_INFO_TIMES_BYTES; field += 4) {
        DWORD xpSeconds = *(const DWORD *)(xpMisc + MISC_INFO_TIMES_OFFSET + field);
        DWORD exSeconds = *(const DWORD *)(exMisc + MISC_INFO_TIMES_OFFSET + field);
        if (exSeconds < xpSeconds || exSeconds - xpSeconds > 1) return FALSE;
    }
    return TRUE;
}

static void CheckSelfDump(void)
{
    static const DUMP_CASE selfCase = { "self", 0, 0, FALSE, 0 };
    WCHAR xpPath[MAX_PATH_CHARS + 32], exPath[MAX_PATH_CHARS + 32];
    BYTE *xp = NULL, *ex = NULL;
    DWORD xpSize, exSize, xpError, exError, index;
    DWORD failedStream = 0xFFFFFFFFUL, failedByte = 0xFFFFFFFFUL;      /* where a mismatch was seen */
    BOOL same;
    DumpPath(xpPath, "XP", 0xFF);
    DumpPath(exPath, "EX", 0xFF);
    same = WriteWith(g_xpWrite, 0, &selfCase, xpPath, GetCurrentProcess(), GetCurrentProcessId(), &xpError) &&
           WriteWith(g_exWrite, 1, &selfCase, exPath, GetCurrentProcess(), GetCurrentProcessId(), &exError) &&
           ReadWholeFile(xpPath, &xp, &xpSize) && ReadWholeFile(exPath, &ex, &exSize);
    if (same) {
        const MD_HEADER *xpHeader = (const MD_HEADER *)xp, *exHeader = (const MD_HEADER *)ex;
        same = xpHeader->NumberOfStreams == exHeader->NumberOfStreams &&
               xpHeader->StreamDirectoryRva == exHeader->StreamDirectoryRva;
        for (index = 0; same && index < xpHeader->NumberOfStreams; index++) {
            const MD_DIRECTORY *a = (const MD_DIRECTORY *)(xp + xpHeader->StreamDirectoryRva) + index;
            const MD_DIRECTORY *b = (const MD_DIRECTORY *)(ex + exHeader->StreamDirectoryRva) + index;
            failedStream = a->StreamType;
            if (a->StreamType != b->StreamType) same = FALSE;
            /* system information, misc information, module list: byte for byte */
            if (same && (a->StreamType == 7 || a->StreamType == 15 || a->StreamType == 4)) {
                DWORD byte;
                if (a->DataSize != b->DataSize || a->Rva != b->Rva) same = FALSE;
                for (byte = 0; same && byte < a->DataSize; byte++) {
                    if (a->StreamType == 15 && byte >= MISC_INFO_TIMES_OFFSET &&
                        byte < MISC_INFO_TIMES_OFFSET + MISC_INFO_TIMES_BYTES) continue;
                    if (xp[a->Rva + byte] != ex[b->Rva + byte] && !DifferenceIsExpected(xp, xpSize, a->Rva + byte)) {
                        same = FALSE;
                        failedByte = byte;
                    }
                }
                if (same && a->StreamType == 15 && a->DataSize >= MISC_INFO_TIMES_OFFSET + MISC_INFO_TIMES_BYTES &&
                    !TimesAgree(xp + a->Rva, ex + b->Rva)) {
                    same = FALSE;
                    failedByte = MISC_INFO_TIMES_OFFSET;
                }
            }
            if (same && a->StreamType == 3 && *(const DWORD *)(xp + a->Rva) != *(const DWORD *)(ex + b->Rva)) same = FALSE;
        }
    }
    Verdict(same, "self-dump"); Put(" the calling process: same streams, system, modules, threads");
    if (!same && failedStream != 0xFFFFFFFFUL) {
        Put(" (stream "); PutDecimal(failedStream);
        if (failedByte != 0xFFFFFFFFUL) { Put(" byte "); PutHex(failedByte); }
        Put(")");
    }
    EndLine();
    if (xp) HeapFree(GetProcessHeap(), 0, xp);
    if (ex) HeapFree(GetProcessHeap(), 0, ex);
    if (same) { DeleteFileW(xpPath); DeleteFileW(exPath); }
}

static BOOL StartChild(void)
{
    WCHAR name[64], commandLine[MAX_PATH_CHARS + 64], self[MAX_PATH_CHARS + 2];
    HANDLE mapping, parked[3];
    STARTUPINFOW startup;
    BYTE *clear = (BYTE *)&startup;
    DWORD index, me = GetCurrentProcessId();
    static const char *events[3] = { "-main", "-wait", "-deep" };

    ObjectName(name, me, "-info");
    mapping = CreateFileMappingW((HANDLE)(LONG_PTR)-1, NULL, PAGE_READWRITE_PROTECTION, 0, 0x1000, name);
    if (mapping == NULL) return FALSE;
    g_childInformation = (CHILD_INFORMATION *)MapViewOfFile(mapping, FILE_MAP_ALL, 0, 0, 0);
    if (g_childInformation == NULL) return FALSE;
    for (index = 0; index < 3; index++) {
        ObjectName(name, me, events[index]);
        parked[index] = CreateEventW(NULL, TRUE, FALSE, name);
        if (parked[index] == NULL) return FALSE;
    }
    GetModuleFileNameW(NULL, self, MAX_PATH_CHARS);
    commandLine[0] = 0;
    AppendAscii(commandLine, "\"");
    AppendWide(commandLine, self);
    AppendAscii(commandLine, "\" child ");
    AppendHexWide(commandLine, me);
    for (index = 0; index < sizeof(startup); index++) clear[index] = 0;
    startup.cb = sizeof(startup);
    if (!CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &g_child)) return FALSE;
    for (index = 0; index < 3; index++)
        if (WaitForSingleObject(parked[index], 60000) != WAIT_OBJECT_0_RESULT) return FALSE;
    Sleep(500);                       /* every thread is inside its wait by now */
    return TRUE;
}

static void ParentMain(void)
{
    static const WCHAR dbghelpName[] = { 'd','b','g','h','e','l','p','.','d','l','l', 0 };
    static const WCHAR exdbghelpName[] = { 'E','x','D','b','g','h','e','l','p','.','d','l','l', 0 };
    WCHAR path[MAX_PATH_CHARS + 32];
    HMODULE dbghelp, exdbghelp, xp;
    DWORD index;
    BYTE *clear;

    Put("MDUMP: START"); EndLine();
    dbghelp = LoadLibraryW(dbghelpName);
    g_exWrite = dbghelp ? (PFN_MiniDumpWriteDump)GetProcAddress(dbghelp, "MiniDumpWriteDump") : NULL;
    g_exRead = dbghelp ? (PFN_MiniDumpReadDumpStream)GetProcAddress(dbghelp, "MiniDumpReadDumpStream") : NULL;
    exdbghelp = GetModuleHandleW(exdbghelpName);
    Verdict(g_exWrite != NULL && g_exRead != NULL && exdbghelp != NULL &&
            g_exWrite == (PFN_MiniDumpWriteDump)GetProcAddress(exdbghelp, "MiniDumpWriteDump") &&
            g_exRead == (PFN_MiniDumpReadDumpStream)GetProcAddress(exdbghelp, "MiniDumpReadDumpStream"),
            "forwarding");
    Put(" the system dbghelp.dll's minidump functions are ExDbghelp's"); EndLine();
    if (g_exWrite == NULL || g_exRead == NULL) {
        /* A development run on a Windows 2000 without ExWrapper: the module
           beside the program. */
        ProgramFolder(path);
        AppendWide(path, exdbghelpName);
        exdbghelp = LoadLibraryW(path);
        g_exWrite = exdbghelp ? (PFN_MiniDumpWriteDump)GetProcAddress(exdbghelp, "MiniDumpWriteDump") : NULL;
        g_exRead = exdbghelp ? (PFN_MiniDumpReadDumpStream)GetProcAddress(exdbghelp, "MiniDumpReadDumpStream") : NULL;
        if (g_exWrite == NULL || g_exRead == NULL) goto done;
        Put("MDUMP: NOTE using ExDbghelp.dll beside the program"); EndLine();
    }

    ProgramFolder(path);
    AppendAscii(path, "XPDBGHL.DLL");
    xp = LoadLibraryW(path);
    g_xpWrite = xp ? (PFN_MiniDumpWriteDump)GetProcAddress(xp, "MiniDumpWriteDump") : NULL;
    g_xpRead = xp ? (PFN_MiniDumpReadDumpStream)GetProcAddress(xp, "MiniDumpReadDumpStream") : NULL;
    if (g_xpWrite == NULL || g_xpRead == NULL) {
        Put("MDUMP: NOTE no Windows XP dbghelp.dll (XPDBGHL.DLL) beside the program: no comparison"); EndLine();
        goto done;
    }
    ProgramFolder(g_dumpFolder);
    AppendAscii(g_dumpFolder, "MDUMPS");
    CreateDirectoryW(g_dumpFolder, NULL);
    AppendAscii(g_dumpFolder, "\\");

    /* the caller-side exception: a record whose addresses lie above 2 GB */
    clear = g_callerRecord;
    for (index = 0; index < sizeof(g_callerRecord); index++) clear[index] = (BYTE)(0x90 + index);
    ((DWORD *)g_callerRecord)[4] = 3;
    for (index = 0; index < sizeof(g_callerContext); index++) g_callerContext[index] = (BYTE)index;
    g_callerPointers.ExceptionRecord = g_callerRecord;
    g_callerPointers.ContextRecord = g_callerContext;

    if (!StartChild()) {
        Verdict(FALSE, "child"); Put(" the child process did not park (error "); PutDecimal(GetLastError()); Put(")"); EndLine();
        goto done;
    }
    for (index = 0; index < CASE_COUNT; index++) RunCase(&g_cases[index], index);
    CheckReader();
    CheckSelfDump();
    TerminateProcess(g_child.hProcess, 0);
done:
    Put("MDUMP: RESULT pass="); PutDecimal((DWORD)g_passed); Put(" fail="); PutDecimal((DWORD)g_failed); EndLine();
    ExitProcess((UINT)g_failed);
}

void __stdcall start(void)
{
    const WCHAR *arguments = Arguments();
    if (arguments[0] == 'c' && arguments[1] == 'h' && arguments[2] == 'i' && arguments[3] == 'l' &&
        arguments[4] == 'd' && arguments[5] == ' ')
        ChildMain(ParseHex(arguments + 6));
    ParentMain();
}
