/*===========================================================================
  launchtrace.c -- LTRACE.EXE: a small user-mode debugger that records how a
                   program starts and runs, process by process, so that a
                   run on Windows 2000 + ExWrapper can be compared line for
                   line with the same run on Windows XP.

  WHY
  ---
  A program that "does nothing" when started -- no window, no error box, no
  log of its own -- has usually stopped in the loader or in its first few
  calls: a DLL that would not load, a delay-loaded import that could not be
  bound, an exception nobody caught. Windows shows none of these to the user
  when the program handles them itself (a delay-load failure caught by the
  program's own handler and turned into a silent exit, for instance). A
  debugger sees every one of them, in order, with the address it happened
  at. LTRACE is that debugger, reduced to what such a comparison needs. It
  uses only functions Windows 2000 already has, so the same LTRACE.EXE runs
  on Windows 2000 and on Windows XP.

  USAGE
  -----
      LTRACE [/log <file>] [/minutes <n> | /seconds <n>] [/here] [/locks]
             [/serial all|key|none] <program> [arguments...]

    /log <file>    where the full trace goes (default: LTRACE.LOG in the
                   current directory), as UTF-8 text.
    /minutes <n>   stop after n minutes (default 0: run until every traced
                   process has ended). Windows ends the traced processes
                   together with their debugger, so a time-limited trace
                   ends the program as well.
    /seconds <n>   the same limit in seconds: to catch a program at a
                   moment of its start-up.
    /here          start the program in LTRACE's own current directory
                   instead of the program's folder (the folder is what a
                   shortcut's "Start in" normally gives a program).
    /locks         record the contended critical-section operations of the
                   traced processes, and every other call made on their
                   lock events, and print the history of each section a
                   thread is found waiting for at the time limit (see
                   "Critical-section hand-off history" below).
    /serial ...    which lines are copied to COM1 as well (default key:
                   process starts and exits, the loader breakpoint, every
                   exception that is not routine, stack reports and the
                   summary; all: every line; none: no line).

  The program is started with DEBUG_PROCESS, so every process it starts in
  turn is traced too (a launcher's real program, a browser engine's helper
  processes, ...). LTRACE's exit code is the first program's exit code.

  WHAT IS RECORDED
  ----------------
  One line per event, "[+seconds] p<process id> ...":
    * process start: the image path and command line (read from the new
      process's own parameter block), and its end with the exit code and,
      for the NTSTATUS codes a failed start produces, what the code means;
    * every DLL mapped and unmapped: path, base address and size;
    * the loader breakpoint: each process stops once, after its static
      imports are loaded and before their initialisation routines run. A
      process that never reaches it failed while loading its imports;
    * every exception: code, first or second chance, and the address as
      module+offset with the nearest exported function. Codes that carry
      more are decoded: an access violation's target address, a failed
      delay-load's DLL and function, a C++ exception's type, a thread
      name. A repeated exception (same process, code and address) is
      written three times and then only counted;
    * a stack report (registers, the frame-pointer chain and the return
      addresses found on the stack) for every second-chance exception and
      for the first occurrence of the serious first-chance ones;
    * OutputDebugString text;
    * when the time limit ends the run with processes still running, a
      report of every thread of theirs -- what a program that hangs or
      idles is waiting for (log file only). Each process is frozen whole
      for its reports, so they show one moment; each thread comes with the
      name the program gave it (SetThreadName), its registers, frame chain
      and stack, the processor time it has used, and what it waits for:
      the objects of its wait (their type, state and how many threads wait
      on each), or a critical section -- its owner, counts and lock event,
      and with /locks the history of its contended operations, interleaved
      with every other call made on its lock event;
    * a summary per process at the end.

  WHAT THE TRACE DOES NOT CHANGE
  ------------------------------
  Every exception is passed back to the program unhandled, exactly as it
  is dispatched without a debugger, so the program's own handlers see the
  same exceptions in the same order. The two exceptions to that rule are
  breakpoints Windows raises only because a debugger is present: the
  loader breakpoint, and a breakpoint inside ntdll (the heap manager stops
  there when it finds a damaged heap block -- LTRACE reports it as such
  and lets the process continue, as it would without a debugger).
  Being traced still differs in two ways Windows itself decides: a process
  started under a debugger gets the stricter checking heap (the PEB's
  NtGlobalFlag gains the debug-heap flags) and IsDebuggerPresent answers
  TRUE. And /locks, when given, changes each traced process's own ntdll in
  memory: jumps to small recording routines LTRACE puts in the process --
  three in the critical-section code, one at the start of each system call
  stub that takes a handle (see "Critical-section hand-off history") --
  which leave every register and flag as they find them.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Windows declarations (the cross-build is freestanding: no SDK headers).
  The structures mirror the Win32 SDK's i386 layouts exactly.
---------------------------------------------------------------------------*/
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID,
                                                    LPCWSTR, PVOID, PVOID);
__declspec(dllimport) BOOL    WINAPI WaitForDebugEvent(PVOID, DWORD);
__declspec(dllimport) BOOL    WINAPI ContinueDebugEvent(DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE, LPCVOID, PVOID, SIZE_T, SIZE_T *);
__declspec(dllimport) BOOL    WINAPI GetThreadContext(HANDLE, PVOID);
__declspec(dllimport) DWORD   WINAPI SuspendThread(HANDLE);
__declspec(dllimport) DWORD   WINAPI ResumeThread(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI GetVersionExW(PVOID);
__declspec(dllimport) VOID    WINAPI GetLocalTime(SYSTEMTIME *);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI GetThreadTimes(HANDLE, FILETIME *, FILETIME *, FILETIME *, FILETIME *);
__declspec(dllimport) PVOID   WINAPI VirtualAllocEx(HANDLE, PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI WriteProcessMemory(HANDLE, PVOID, LPCVOID, SIZE_T, SIZE_T *);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE, LPCVOID, SIZE_T);

#define GENERIC_WRITE              0x40000000UL
#define FILE_SHARE_READ            0x00000001UL
#define CREATE_ALWAYS              2UL
#define OPEN_EXISTING              3UL
#define FILE_ATTRIBUTE_NORMAL      0x00000080UL
#define STD_OUTPUT_HANDLE          ((DWORD)-11)
#define HEAP_ZERO_MEMORY           0x00000008UL
#define ERROR_BAD_EXE_FORMAT_      193UL

#define DEBUG_PROCESS              0x00000001UL
#define DBG_CONTINUE               0x00010002UL
#define DBG_EXCEPTION_NOT_HANDLED  0x80010001UL

#define EXCEPTION_DEBUG_EVENT      1
#define CREATE_THREAD_DEBUG_EVENT  2
#define CREATE_PROCESS_DEBUG_EVENT 3
#define EXIT_THREAD_DEBUG_EVENT    4
#define EXIT_PROCESS_DEBUG_EVENT   5
#define LOAD_DLL_DEBUG_EVENT       6
#define UNLOAD_DLL_DEBUG_EVENT     7
#define OUTPUT_DEBUG_STRING_EVENT  8
#define RIP_EVENT                  9

#define EXCEPTION_MAXIMUM_PARAMETERS 15

typedef struct _TRACE_EXCEPTION_RECORD {
    DWORD     ExceptionCode;
    DWORD     ExceptionFlags;
    struct _TRACE_EXCEPTION_RECORD *ExceptionRecord;
    PVOID     ExceptionAddress;
    DWORD     NumberParameters;
    ULONG_PTR ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS];
} TRACE_EXCEPTION_RECORD;

typedef struct {
    TRACE_EXCEPTION_RECORD ExceptionRecord;
    DWORD dwFirstChance;
} TRACE_EXCEPTION_DEBUG_INFO;

typedef struct {
    HANDLE hThread;
    PVOID  lpThreadLocalBase;                 /* the thread's TEB */
    PVOID  lpStartAddress;
} TRACE_CREATE_THREAD_DEBUG_INFO;

typedef struct {
    HANDLE hFile;
    HANDLE hProcess;
    HANDLE hThread;
    PVOID  lpBaseOfImage;
    DWORD  dwDebugInfoFileOffset;
    DWORD  nDebugInfoSize;
    PVOID  lpThreadLocalBase;
    PVOID  lpStartAddress;
    PVOID  lpImageName;
    WORD   fUnicode;
} TRACE_CREATE_PROCESS_DEBUG_INFO;

typedef struct { DWORD dwExitCode; } TRACE_EXIT_DEBUG_INFO;

typedef struct {
    HANDLE hFile;
    PVOID  lpBaseOfDll;
    DWORD  dwDebugInfoFileOffset;
    DWORD  nDebugInfoSize;
    PVOID  lpImageName;                       /* -> pointer to the path, in the debuggee */
    WORD   fUnicode;
} TRACE_LOAD_DLL_DEBUG_INFO;

typedef struct { PVOID lpBaseOfDll; } TRACE_UNLOAD_DLL_DEBUG_INFO;

typedef struct {
    LPSTR lpDebugStringData;                  /* in the debuggee */
    WORD  fUnicode;
    WORD  nDebugStringLength;                 /* characters, including the terminator */
} TRACE_OUTPUT_DEBUG_STRING_INFO;

typedef struct { DWORD dwError; DWORD dwType; } TRACE_RIP_INFO;

typedef struct {
    DWORD dwDebugEventCode;
    DWORD dwProcessId;
    DWORD dwThreadId;
    union {
        TRACE_EXCEPTION_DEBUG_INFO      Exception;
        TRACE_CREATE_THREAD_DEBUG_INFO  CreateThread;
        TRACE_CREATE_PROCESS_DEBUG_INFO CreateProcessInfo;
        TRACE_EXIT_DEBUG_INFO           ExitThread;
        TRACE_EXIT_DEBUG_INFO           ExitProcess;
        TRACE_LOAD_DLL_DEBUG_INFO       LoadDll;
        TRACE_UNLOAD_DLL_DEBUG_INFO     UnloadDll;
        TRACE_OUTPUT_DEBUG_STRING_INFO  DebugString;
        TRACE_RIP_INFO                  RipInfo;
    } u;
} TRACE_DEBUG_EVENT;

typedef struct {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} TRACE_STARTUPINFOW;

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} TRACE_PROCESS_INFORMATION;

typedef struct {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
} TRACE_OSVERSIONINFOW;

/* The i386 CONTEXT. Only the control and integer registers are read. */
#define CONTEXT_I386_CONTROL  0x00010001UL
#define CONTEXT_I386_INTEGER  0x00010002UL
typedef struct {
    DWORD ContextFlags;
    DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    BYTE  FloatSave[112];                     /* FLOATING_SAVE_AREA */
    DWORD SegGs, SegFs, SegEs, SegDs;
    DWORD Edi, Esi, Ebx, Edx, Ecx, Eax;
    DWORD Ebp, Eip, SegCs, EFlags, Esp, SegSs;
    BYTE  ExtendedRegisters[512];
} TRACE_CONTEXT;

/* Offsets into the native structures LTRACE reads from a traced process.
   They are the same on Windows 2000 and Windows XP (i386). */
#define PEB_PROCESS_PARAMETERS_OFFSET     0x10  /* PEB.ProcessParameters               */
#define PARAMETERS_FLAGS_OFFSET           0x08  /* RTL_USER_PROCESS_PARAMETERS.Flags   */
#define PARAMETERS_IMAGE_PATH_OFFSET      0x38  /*   .ImagePathName (UNICODE_STRING)   */
#define PARAMETERS_COMMAND_LINE_OFFSET    0x40  /*   .CommandLine   (UNICODE_STRING)   */
#define PARAMETERS_NORMALIZED             0x01  /* Flags: the Buffer fields are pointers,
                                                   not offsets from the block (the new
                                                   process's loader normalises them) */
#define TEB_STACK_BASE_OFFSET             0x04  /* NT_TIB.StackBase  */
#define TEB_STACK_LIMIT_OFFSET            0x08  /* NT_TIB.StackLimit */

/* Native object queries, used to describe the kernel object a waiting thread
   is blocked on (a critical section's lock event, for instance). Both
   services exist, with these information classes and layouts, on Windows
   2000 and on Windows XP. */
#define OBJECT_BASIC_INFORMATION_CLASS  0     /* NtQueryObject: counts and access   */
#define OBJECT_TYPE_INFORMATION_CLASS   2     /* NtQueryObject: the type's name     */
#define EVENT_BASIC_INFORMATION_CLASS   0     /* NtQueryEvent: type and state       */
#define EVENT_TYPE_NOTIFICATION         0     /* manual-reset                       */
#define EVENT_TYPE_SYNCHRONIZATION      1     /* auto-reset                         */
#define PROCESS_DUP_HANDLE_             0x0040UL
#define DUPLICATE_SAME_ACCESS_          0x00000002UL
#define OBJECT_TYPE_BUFFER_BYTES        256

typedef struct {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;                        /* open handles, in every process     */
    ULONG PointerCount;                       /* handles plus kernel references --
                                                 a thread blocked on the object
                                                 holds one for its whole wait       */
    ULONG PagedPoolUsage;
    ULONG NonPagedPoolUsage;
    ULONG Reserved[3];
    ULONG NameInformationLength;
    ULONG TypeInformationLength;
    ULONG SecurityDescriptorLength;
    LARGE_INTEGER CreateTime;
} TRACE_OBJECT_BASIC_INFORMATION;

typedef struct {
    ULONG EventType;                          /* EVENT_TYPE_*                       */
    LONG  EventState;                         /* nonzero: signaled                  */
} TRACE_EVENT_BASIC_INFORMATION;

typedef struct {
    USHORT Length;                            /* bytes, without a terminator        */
    USHORT MaximumLength;
    WCHAR *Buffer;
} TRACE_UNICODE_STRING;                       /* starts OBJECT_TYPE_INFORMATION     */

typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryEvent)(HANDLE, ULONG, PVOID, ULONG, PULONG);

/* NTSTATUS / exception codes LTRACE names or decodes. */
#define STATUS_BREAKPOINT_              0x80000003UL
#define STATUS_SINGLE_STEP_             0x80000004UL
#define STATUS_ACCESS_VIOLATION_        0xC0000005UL
#define STATUS_IN_PAGE_ERROR_           0xC0000006UL
#define STATUS_INVALID_HANDLE_          0xC0000008UL
#define STATUS_ILLEGAL_INSTRUCTION_     0xC000001DUL
#define STATUS_NONCONTINUABLE_          0xC0000025UL
#define STATUS_INT_DIVIDE_BY_ZERO_      0xC0000094UL
#define STATUS_PRIVILEGED_INSTRUCTION_  0xC0000096UL
#define STATUS_STACK_OVERFLOW_          0xC00000FDUL
#define STATUS_DLL_NOT_FOUND_           0xC0000135UL
#define STATUS_ORDINAL_NOT_FOUND_       0xC0000138UL
#define STATUS_ENTRYPOINT_NOT_FOUND_    0xC0000139UL
#define STATUS_DLL_INIT_FAILED_         0xC0000142UL
#define STATUS_INVALID_IMAGE_FORMAT_    0xC000007BUL
#define STATUS_STACK_BUFFER_OVERRUN_    0xC0000409UL
#define STATUS_INVALID_CRT_PARAMETER_   0xC0000417UL
#define STATUS_HEAP_CORRUPTION_         0xC0000374UL
#define MSVC_CPP_EXCEPTION              0xE06D7363UL  /* 'msc' | 0xE0000000            */
#define MSVC_THREAD_NAME_EXCEPTION      0x406D1388UL  /* SetThreadName convention       */
#define DELAYLOAD_MODULE_NOT_FOUND      0xC06D007EUL  /* VcppException(ERROR_SEVERITY_ERROR,
                                                         ERROR_MOD_NOT_FOUND)           */
#define DELAYLOAD_PROC_NOT_FOUND        0xC06D007FUL  /* ... ERROR_PROC_NOT_FOUND        */
#define RPC_SERVER_UNAVAILABLE_         0x000006BAUL  /* raised by RPC, handled by it    */
#define MSVC_CPP_MAGIC_VC6_TO_VC2003    0x19930520UL
#define MSVC_CPP_MAGIC_VC2005           0x19930521UL
#define MSVC_CPP_MAGIC_VC2008           0x19930522UL

/*---------------------------------------------------------------------------
  Limits.
---------------------------------------------------------------------------*/
#define MAX_TRACED_PROCESSES        48
#define MAX_MODULES_PER_PROCESS     320
#define MAX_THREADS_PER_PROCESS     256
#define MODULE_NAME_CHARS           64    /* file name only, for module+offset */
#define LINE_CAPACITY               1536  /* bytes of UTF-8 in one trace line   */
#define TEXT_READ_CHARS             600   /* longest remote string read         */
#define REPEAT_TABLE_SIZE           1024  /* distinct (process, code, address)  */
#define REPEATS_WRITTEN_IN_FULL     3
#define MAX_DEBUG_STRING_LINES      20000
#define FRAME_CHAIN_DEPTH           24
#define STACK_SCAN_BYTES            8192
#define STACK_SCAN_HITS             24
#define MAX_EXPORTS_SEARCHED        65536
#define WAIT_SLICE_MS               1000
#define SERIAL_OPEN_ATTEMPTS        25
#define SERIAL_RETRY_DELAY_MS       4

/*---------------------------------------------------------------------------
  What LTRACE knows about each traced process.
---------------------------------------------------------------------------*/
typedef struct {
    ULONG_PTR base;
    ULONG     size;                           /* SizeOfImage */
    WCHAR     name[MODULE_NAME_CHARS];        /* file name, e.g. "kernel32.dll" */
} TRACED_MODULE;

#define THREAD_NAME_BYTES           64    /* a name given with SetThreadName    */

typedef struct {
    DWORD     threadId;
    HANDLE    handle;                         /* owned by the debug subsystem */
    ULONG_PTR teb;
    char      name[THREAD_NAME_BYTES];        /* "" until the program names it */
} TRACED_THREAD;

/* /locks: where a traced process's critical-section recorder lives (see
   "Critical-section hand-off history" below). */
typedef struct {
    ULONG_PTR ring;                           /* the record ring in the process, or 0 */
    ULONG_PTR handleRing;                     /* the lock-event handle ring, or 0      */
    ULONG_PTR code;                           /* the recording routines in the process */
    struct LockRecordTag *copy;               /* the ring as read for one report, or NULL */
    ULONG     copyCount;                      /* the record counter read with it       */
    struct HandleRecordTag *handleCopy;       /* the handle ring as read for one report */
    ULONG     handleCopyCount;
    ULONG     sequenceAtStates;               /* the records' sequence counter when the
                                                 threads' kernel states were read      */
    BOOL      haveSequenceAtStates;
} LOCK_RECORDER;

typedef struct {
    DWORD         processId;
    HANDLE        handle;                     /* owned by the debug subsystem */
    BOOL          running;
    BOOL          reachedLoaderBreakpoint;
    DWORD         exitCode;
    DWORD         startTick;
    WCHAR         imageName[MODULE_NAME_CHARS];
    ULONG_PTR     ntdllBase;
    ULONG         ntdllSize;
    ULONG         dllLoads;
    ULONG         firstChanceExceptions;
    ULONG         secondChanceExceptions;
    ULONG         debugStrings;
    ULONG         moduleCount;
    TRACED_MODULE modules[MAX_MODULES_PER_PROCESS];
    ULONG         threadCount;
    TRACED_THREAD threads[MAX_THREADS_PER_PROCESS];
    LOCK_RECORDER lockRecorder;               /* /locks                               */
} TRACED_PROCESS;

typedef struct {
    const TRACED_PROCESS *process;         /* the process instance (ids are reused) */
    DWORD     processId;
    DWORD     code;
    ULONG_PTR address;
    ULONG     count;
} REPEAT_ENTRY;

/*---------------------------------------------------------------------------
  Global state (one tracer per run).
---------------------------------------------------------------------------*/
enum SerialMode { SERIAL_NONE, SERIAL_KEY, SERIAL_ALL };

static HANDLE          g_logFile = INVALID_HANDLE_VALUE;
static enum SerialMode g_serialMode = SERIAL_KEY;
static DWORD           g_startTick;
static DWORD           g_rootProcessId;
static DWORD           g_rootExitCode;
static TRACED_PROCESS *g_processes[MAX_TRACED_PROCESSES];
static ULONG           g_runningProcesses;
static REPEAT_ENTRY    g_repeats[REPEAT_TABLE_SIZE];
static ULONG           g_repeatCount;
static ULONG           g_debugStringLines;
static PFN_NtQueryInformationProcess g_NtQueryInformationProcess;
static PFN_NtQueryObject             g_NtQueryObject;
static PFN_NtQuerySystemInformation  g_NtQuerySystemInformation;
static BOOL                          g_recordLockHistory;   /* /locks */
static PFN_NtQueryEvent              g_NtQueryEvent;

static char  g_line[LINE_CAPACITY];
static DWORD g_lineLength;
static BOOL  g_lineIsKey;

/*===========================================================================
  Output: one line at a time, to the log file, the console and (key lines,
  or all with /serial all) COM1. Text is UTF-8.
===========================================================================*/
static void Append(const char *text)
{
    while (*text != 0 && g_lineLength < LINE_CAPACITY - 2)
        g_line[g_lineLength++] = *text++;
}

static void AppendChar(char character)
{
    if (g_lineLength < LINE_CAPACITY - 2)
        g_line[g_lineLength++] = character;
}

/* One UTF-16 string (length in characters, or -1 when terminated), as UTF-8.
   Control characters become spaces so that one event stays one line. */
static void AppendWide(const WCHAR *text, int length)
{
    int i;
    for (i = 0; (length < 0) ? text[i] != 0 : i < length; i++) {
        ULONG codePoint = text[i];
        if (codePoint >= 0xD800 && codePoint <= 0xDBFF &&
            ((length < 0) ? text[i + 1] != 0 : i + 1 < length) &&
            text[i + 1] >= 0xDC00 && text[i + 1] <= 0xDFFF) {
            codePoint = 0x10000 + ((codePoint - 0xD800) << 10) + (text[i + 1] - 0xDC00);
            i++;
        } else if (codePoint >= 0xD800 && codePoint <= 0xDFFF) {
            codePoint = 0xFFFD;                   /* unpaired surrogate */
        }
        if (codePoint < 0x20) {
            AppendChar(' ');
        } else if (codePoint < 0x80) {
            AppendChar((char)codePoint);
        } else if (codePoint < 0x800) {
            AppendChar((char)(0xC0 | (codePoint >> 6)));
            AppendChar((char)(0x80 | (codePoint & 0x3F)));
        } else if (codePoint < 0x10000) {
            AppendChar((char)(0xE0 | (codePoint >> 12)));
            AppendChar((char)(0x80 | ((codePoint >> 6) & 0x3F)));
            AppendChar((char)(0x80 | (codePoint & 0x3F)));
        } else {
            AppendChar((char)(0xF0 | (codePoint >> 18)));
            AppendChar((char)(0x80 | ((codePoint >> 12) & 0x3F)));
            AppendChar((char)(0x80 | ((codePoint >> 6) & 0x3F)));
            AppendChar((char)(0x80 | (codePoint & 0x3F)));
        }
    }
}

/* A string in the system's ANSI code page (a program's narrow text), as UTF-8.
   On a Japanese, Russian or Greek Windows the code page is not Latin-1, so
   the text goes through MultiByteToWideChar(CP_ACP) rather than byte by byte. */
static void AppendAnsi(const char *text, int length)
{
    WCHAR wide[TEXT_READ_CHARS];
    int converted;
    if (length < 0) {
        length = 0;
        while (text[length] != 0) length++;
    }
    if (length > TEXT_READ_CHARS) length = TEXT_READ_CHARS;
    converted = length ? MultiByteToWideChar(CP_ACP, 0, text, length, wide, TEXT_READ_CHARS) : 0;
    AppendWide(wide, converted);
}

static void AppendHex(ULONG value, int digits)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    int shift;
    for (shift = (digits - 1) * 4; shift >= 0; shift -= 4)
        AppendChar(hexDigits[(value >> shift) & 0xF]);
}

static void AppendDecimal(ULONG value)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (count > 0) AppendChar(digits[--count]);
}

/* "[+   12.345] " -- seconds since LTRACE started the program. */
static void AppendElapsedPrefix(void)
{
    ULONG elapsed = GetTickCount() - g_startTick;
    ULONG seconds = elapsed / 1000, milliseconds = elapsed % 1000;
    ULONG width;
    Append("[+");
    for (width = 10000; width > 1 && seconds < width; width /= 10) AppendChar(' ');
    AppendDecimal(seconds);
    AppendChar('.');
    AppendChar((char)('0' + milliseconds / 100));
    AppendChar((char)('0' + (milliseconds / 10) % 10));
    AppendChar((char)('0' + milliseconds % 10));
    Append("] ");
}

static void WriteToSerialPort(const char *bytes, DWORD length)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, bytes, length, &written, NULL);
        CloseHandle(port);
    }
}

/* Start a line: the time prefix and, when the event has one, the process. */
static void BeginLine(DWORD processId, BOOL isKey)
{
    g_lineLength = 0;
    g_lineIsKey = isKey;
    AppendElapsedPrefix();
    if (processId != 0) {
        AppendChar('p');
        AppendDecimal(processId);
        AppendChar(' ');
    }
}

/* Continue an event on its own line (stack reports): indented, no time. */
static void BeginContinuationLine(BOOL isKey)
{
    g_lineLength = 0;
    g_lineIsKey = isKey;
    Append("              ");
}

static void EndLine(void)
{
    DWORD written;
    g_line[g_lineLength++] = '\r';
    g_line[g_lineLength++] = '\n';
    if (g_logFile != INVALID_HANDLE_VALUE)
        WriteFile(g_logFile, g_line, g_lineLength, &written, NULL);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), g_line, g_lineLength, &written, NULL);
    if (g_serialMode == SERIAL_ALL || (g_serialMode == SERIAL_KEY && g_lineIsKey)) {
        static const char serialPrefix[] = "LTRACE: ";
        WriteToSerialPort(serialPrefix, sizeof(serialPrefix) - 1);
        WriteToSerialPort(g_line, g_lineLength);
    }
    g_lineLength = 0;
}

/*===========================================================================
  Small memory and string helpers (no C runtime).
===========================================================================*/
/* Byte copy for structure moves (the freestanding build has no memcpy, and a
   plain structure assignment of this size would call it). */
static void CopyBytes(void *destination, const void *source, ULONG length)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (length-- != 0) *to++ = *from++;
}

static WCHAR LowerAscii(WCHAR character)
{
    return (character >= 'A' && character <= 'Z') ? (WCHAR)(character + ('a' - 'A')) : character;
}

static BOOL SameTextIgnoringAsciiCase(const WCHAR *left, const WCHAR *right)
{
    while (*left != 0 && LowerAscii(*left) == LowerAscii(*right)) { left++; right++; }
    return LowerAscii(*left) == LowerAscii(*right);
}

/* Copy the file-name part of a path ("C:\x\y.dll" -> "y.dll"). */
static void CopyFileNamePart(WCHAR *destination, ULONG capacity, const WCHAR *path)
{
    const WCHAR *name = path, *scan;
    ULONG i;
    for (scan = path; *scan != 0; scan++)
        if (*scan == '\\' || *scan == '/') name = scan + 1;
    for (i = 0; i + 1 < capacity && name[i] != 0; i++) destination[i] = name[i];
    destination[i] = 0;
}

/*===========================================================================
  Reading a traced process's memory.
===========================================================================*/
static BOOL ReadRemote(HANDLE process, ULONG_PTR address, void *buffer, ULONG length)
{
    SIZE_T done = 0;
    return address != 0 &&
           ReadProcessMemory(process, (LPCVOID)address, buffer, length, &done) && done == length;
}

/* A terminated string from the traced process, read up to a page boundary at
   a time so that a string ending just before unreadable memory is still
   read. Returns the number of characters (bytes for ANSI) stored. */
static ULONG ReadRemoteString(HANDLE process, ULONG_PTR address, BOOL isUnicode,
                              void *buffer, ULONG capacityCharacters)
{
    ULONG characterSize = isUnicode ? 2 : 1;
    ULONG stored = 0;
    BYTE *bytes = (BYTE *)buffer;
    if (capacityCharacters == 0) return 0;
    while (stored + 1 < capacityCharacters) {
        ULONG_PTR cursor = address + stored * characterSize;
        ULONG toPageEnd = 0x1000 - (ULONG)(cursor & 0xFFF);
        ULONG chunkCharacters = toPageEnd / characterSize;
        ULONG i;
        if (chunkCharacters == 0) chunkCharacters = 1;
        if (chunkCharacters > capacityCharacters - 1 - stored)
            chunkCharacters = capacityCharacters - 1 - stored;
        if (!ReadRemote(process, cursor, bytes + stored * characterSize, chunkCharacters * characterSize))
            break;
        for (i = 0; i < chunkCharacters; i++) {
            BOOL isTerminator = isUnicode ? ((WCHAR *)buffer)[stored + i] == 0
                                          : bytes[stored + i] == 0;
            if (isTerminator) { stored += i; goto done; }
        }
        stored += chunkCharacters;
    }
done:
    if (isUnicode) ((WCHAR *)buffer)[stored] = 0; else bytes[stored] = 0;
    return stored;
}

/* A UNICODE_STRING inside the traced process's RTL_USER_PROCESS_PARAMETERS.
   Before the new process's loader has normalised the block, each Buffer is
   an offset from the block's start rather than a pointer. */
static BOOL ReadRemoteParameterString(HANDLE process, ULONG_PTR parameters, BOOL normalized,
                                      ULONG fieldOffset, WCHAR *buffer, ULONG capacity)
{
    struct { USHORT Length, MaximumLength; ULONG_PTR Buffer; } field;
    ULONG characters;
    if (!ReadRemote(process, parameters + fieldOffset, &field, sizeof(field)) || field.Buffer == 0)
        return FALSE;
    characters = field.Length / 2;
    if (characters + 1 > capacity) characters = capacity - 1;
    if (!ReadRemote(process, (normalized ? 0 : parameters) + field.Buffer, buffer, characters * 2))
        return FALSE;
    buffer[characters] = 0;
    return TRUE;
}

/* SizeOfImage from the PE header of a module mapped in the traced process. */
static ULONG ReadRemoteImageSize(HANDLE process, ULONG_PTR base)
{
    LONG  headerOffset = 0;
    ULONG sizeOfImage = 0;
    if (!ReadRemote(process, base + 0x3C, &headerOffset, sizeof(headerOffset)) ||
        headerOffset <= 0 || headerOffset > 0x10000)
        return 0;
    /* IMAGE_NT_HEADERS32: Signature(4) + FileHeader(20) + OptionalHeader.SizeOfImage at +56 */
    if (!ReadRemote(process, base + (ULONG)headerOffset + 4 + 20 + 56, &sizeOfImage, sizeof(sizeOfImage)))
        return 0;
    return sizeOfImage;
}

/* The export directory of a module mapped in the traced process, when it has
   one: its RVA and size. */
static BOOL ReadRemoteExportDirectory(HANDLE process, ULONG_PTR base, ULONG *directoryRva, ULONG *directorySize)
{
    LONG  headerOffset = 0;
    ULONG entry[2];
    if (!ReadRemote(process, base + 0x3C, &headerOffset, sizeof(headerOffset)) ||
        headerOffset <= 0 || headerOffset > 0x10000)
        return FALSE;
    /* OptionalHeader (at NT headers + 24) .DataDirectory[0] is at +96. */
    if (!ReadRemote(process, base + (ULONG)headerOffset + 24 + 96, entry, sizeof(entry)) || entry[0] == 0)
        return FALSE;
    *directoryRva = entry[0];
    *directorySize = entry[1];
    return TRUE;
}

/* The name a module gives itself in its export directory ("USER32.dll") --
   the fallback when the debug event carried no path (ntdll's never does). */
static BOOL ReadRemoteExportName(HANDLE process, ULONG_PTR base, WCHAR *buffer, ULONG capacity)
{
    ULONG directoryRva, directorySize, nameRva = 0;
    char name[MODULE_NAME_CHARS];
    ULONG length, i;
    if (!ReadRemoteExportDirectory(process, base, &directoryRva, &directorySize) ||
        !ReadRemote(process, base + directoryRva + 12, &nameRva, sizeof(nameRva)) || nameRva == 0)
        return FALSE;
    length = ReadRemoteString(process, base + nameRva, FALSE, name, sizeof(name));
    if (length == 0) return FALSE;
    for (i = 0; i < length && i + 1 < capacity; i++) buffer[i] = (WCHAR)(BYTE)name[i];
    buffer[i] = 0;
    return TRUE;
}

/*===========================================================================
  The process, thread and module tables.
===========================================================================*/
/* The running process with this id. Windows gives an ended process's id to a
   new process, and an ended process stays in the table for the summary: an
   event is always about the running one (before this rule, a new process
   with a reused id had its events -- its loader breakpoint among them --
   recorded against the ended one). */
static TRACED_PROCESS *FindProcess(DWORD processId)
{
    ULONG i;
    for (i = 0; i < MAX_TRACED_PROCESSES; i++)
        if (g_processes[i] != NULL && g_processes[i]->processId == processId && g_processes[i]->running)
            return g_processes[i];
    return NULL;
}

static TRACED_PROCESS *AddProcess(DWORD processId, HANDLE handle)
{
    ULONG i;
    for (i = 0; i < MAX_TRACED_PROCESSES; i++) {
        if (g_processes[i] == NULL) {
            TRACED_PROCESS *process = (TRACED_PROCESS *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                                  sizeof(TRACED_PROCESS));
            if (process == NULL) return NULL;
            process->processId = processId;
            process->handle = handle;
            process->running = TRUE;
            process->startTick = GetTickCount();
            g_processes[i] = process;
            return process;
        }
    }
    return NULL;                               /* table full: the process runs untraced in detail */
}

static void AddThread(TRACED_PROCESS *process, DWORD threadId, HANDLE handle, ULONG_PTR teb)
{
    if (process != NULL && process->threadCount < MAX_THREADS_PER_PROCESS) {
        TRACED_THREAD *thread = &process->threads[process->threadCount++];
        thread->threadId = threadId;
        thread->handle = handle;
        thread->teb = teb;
        thread->name[0] = 0;                  /* a reused slot keeps no old name */
    }
}

static TRACED_THREAD *FindThread(TRACED_PROCESS *process, DWORD threadId)
{
    ULONG i;
    if (process == NULL) return NULL;
    for (i = 0; i < process->threadCount; i++)
        if (process->threads[i].threadId == threadId) return &process->threads[i];
    return NULL;
}

static void RemoveThread(TRACED_PROCESS *process, DWORD threadId)
{
    ULONG i;
    if (process == NULL) return;
    for (i = 0; i < process->threadCount; i++) {
        if (process->threads[i].threadId == threadId) {
            process->threadCount--;
            CopyBytes(&process->threads[i], &process->threads[process->threadCount], sizeof(TRACED_THREAD));
            return;
        }
    }
}

static TRACED_MODULE *AddModule(TRACED_PROCESS *process, ULONG_PTR base, ULONG size, const WCHAR *path)
{
    TRACED_MODULE *module;
    if (process == NULL || process->moduleCount >= MAX_MODULES_PER_PROCESS) return NULL;
    module = &process->modules[process->moduleCount++];
    module->base = base;
    module->size = size;
    CopyFileNamePart(module->name, MODULE_NAME_CHARS, path);
    return module;
}

static TRACED_MODULE *FindModuleByBase(TRACED_PROCESS *process, ULONG_PTR base)
{
    ULONG i;
    if (process == NULL) return NULL;
    for (i = 0; i < process->moduleCount; i++)
        if (process->modules[i].base == base) return &process->modules[i];
    return NULL;
}

static TRACED_MODULE *FindModuleContaining(TRACED_PROCESS *process, ULONG_PTR address)
{
    ULONG i;
    if (process == NULL) return NULL;
    for (i = 0; i < process->moduleCount; i++) {
        TRACED_MODULE *module = &process->modules[i];
        if (address >= module->base && address - module->base < module->size) return module;
    }
    return NULL;
}

static void RemoveModule(TRACED_PROCESS *process, TRACED_MODULE *module)
{
    process->moduleCount--;
    CopyBytes(module, &process->modules[process->moduleCount], sizeof(TRACED_MODULE));
}

/*===========================================================================
  Naming an address: "module+0xOFFSET", and the nearest exported function
  at or below it ("RaiseException+0x52"), read from the module's own export
  table in the traced process.
===========================================================================*/
static void AppendNearestExport(TRACED_PROCESS *process, TRACED_MODULE *module, ULONG targetRva)
{
    ULONG directoryRva, directorySize;
    struct {
        ULONG Characteristics, TimeDateStamp;
        USHORT MajorVersion, MinorVersion;
        ULONG Name, Base, NumberOfFunctions, NumberOfNames;
        ULONG AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
    } directory;
    ULONG *functions = NULL, *names = NULL;
    USHORT *nameOrdinals = NULL;
    ULONG bestIndex = 0, bestRva = 0, i;
    BOOL found = FALSE;
    HANDLE heap = GetProcessHeap();
    char name[96];

    if (!ReadRemoteExportDirectory(process->handle, module->base, &directoryRva, &directorySize) ||
        !ReadRemote(process->handle, module->base + directoryRva, &directory, sizeof(directory)) ||
        directory.NumberOfFunctions == 0 || directory.NumberOfFunctions > MAX_EXPORTS_SEARCHED ||
        directory.NumberOfNames > MAX_EXPORTS_SEARCHED)
        return;
    functions = (ULONG *)HeapAlloc(heap, 0, directory.NumberOfFunctions * sizeof(ULONG));
    if (functions == NULL ||
        !ReadRemote(process->handle, module->base + directory.AddressOfFunctions, functions,
                    directory.NumberOfFunctions * sizeof(ULONG)))
        goto cleanup;
    for (i = 0; i < directory.NumberOfFunctions; i++) {
        ULONG rva = functions[i];
        BOOL isForwarder = rva >= directoryRva && rva < directoryRva + directorySize;
        if (rva != 0 && !isForwarder && rva <= targetRva && (!found || rva > bestRva)) {
            bestRva = rva;
            bestIndex = i;
            found = TRUE;
        }
    }
    if (!found) goto cleanup;

    Append(" (");
    if (directory.NumberOfNames != 0) {
        names = (ULONG *)HeapAlloc(heap, 0, directory.NumberOfNames * sizeof(ULONG));
        nameOrdinals = (USHORT *)HeapAlloc(heap, 0, directory.NumberOfNames * sizeof(USHORT));
        if (names != NULL && nameOrdinals != NULL &&
            ReadRemote(process->handle, module->base + directory.AddressOfNames, names,
                       directory.NumberOfNames * sizeof(ULONG)) &&
            ReadRemote(process->handle, module->base + directory.AddressOfNameOrdinals, nameOrdinals,
                       directory.NumberOfNames * sizeof(USHORT))) {
            for (i = 0; i < directory.NumberOfNames; i++) {
                if (nameOrdinals[i] == bestIndex &&
                    ReadRemoteString(process->handle, module->base + names[i], FALSE, name, sizeof(name)) != 0) {
                    AppendAnsi(name, -1);
                    goto named;
                }
            }
        }
    }
    AppendChar('#');                            /* exported by ordinal only */
    AppendDecimal(directory.Base + bestIndex);
named:
    Append("+0x");
    AppendHex(targetRva - bestRva, 1 + ((targetRva - bestRva) > 0xF) + ((targetRva - bestRva) > 0xFF) +
                                   ((targetRva - bestRva) > 0xFFF) + ((targetRva - bestRva) > 0xFFFF));
    AppendChar(')');

cleanup:
    if (functions != NULL) HeapFree(heap, 0, functions);
    if (names != NULL) HeapFree(heap, 0, names);
    if (nameOrdinals != NULL) HeapFree(heap, 0, nameOrdinals);
}

static void AppendAddress(TRACED_PROCESS *process, ULONG_PTR address, BOOL withNearestExport)
{
    TRACED_MODULE *module = FindModuleContaining(process, address);
    if (module == NULL) {
        Append("0x");
        AppendHex(address, 8);
        return;
    }
    AppendWide(module->name, -1);
    Append("+0x");
    AppendHex(address - module->base, 8);
    if (withNearestExport)
        AppendNearestExport(process, module, address - module->base);
}

/*===========================================================================
  Process start: the image path and command line, from the new process's
  own parameter block (CreateProcess has written it before the first event).
===========================================================================*/
static void RecordProcessImage(TRACED_PROCESS *process, ULONG_PTR imageBase)
{
    PROCESS_BASIC_INFORMATION basic;
    ULONG_PTR parameters = 0;
    ULONG flags = 0;
    WCHAR text[TEXT_READ_CHARS];
    BOOL haveParameters = FALSE, normalized = FALSE;

    if (g_NtQueryInformationProcess != NULL &&
        g_NtQueryInformationProcess(process->handle, ProcessBasicInformation, &basic, sizeof(basic), NULL) >= 0 &&
        ReadRemote(process->handle, (ULONG_PTR)basic.PebBaseAddress + PEB_PROCESS_PARAMETERS_OFFSET,
                   &parameters, sizeof(parameters)) &&
        ReadRemote(process->handle, parameters + PARAMETERS_FLAGS_OFFSET, &flags, sizeof(flags))) {
        haveParameters = TRUE;
        normalized = (flags & PARAMETERS_NORMALIZED) != 0;
    }

    BeginLine(process->processId, TRUE);
    Append("process start, image base 0x");
    AppendHex(imageBase, 8);
    if (haveParameters &&
        ReadRemoteParameterString(process->handle, parameters, normalized, PARAMETERS_IMAGE_PATH_OFFSET,
                                  text, TEXT_READ_CHARS)) {
        Append(": ");
        AppendWide(text, -1);
        CopyFileNamePart(process->imageName, MODULE_NAME_CHARS, text);
        AddModule(process, imageBase, ReadRemoteImageSize(process->handle, imageBase), text);
    } else {
        static const WCHAR unnamedImage[] = { '(','i','m','a','g','e',')', 0 };
        AddModule(process, imageBase, ReadRemoteImageSize(process->handle, imageBase), unnamedImage);
    }
    EndLine();
    if (haveParameters &&
        ReadRemoteParameterString(process->handle, parameters, normalized, PARAMETERS_COMMAND_LINE_OFFSET,
                                  text, TEXT_READ_CHARS)) {
        BeginContinuationLine(TRUE);
        Append("command line: ");
        AppendWide(text, -1);
        EndLine();
    }
}

/*===========================================================================
  Exceptions.
===========================================================================*/
static const char *ExceptionName(DWORD code)
{
    switch (code) {
    case STATUS_BREAKPOINT_:             return "breakpoint";
    case STATUS_SINGLE_STEP_:            return "single step";
    case STATUS_ACCESS_VIOLATION_:       return "access violation";
    case STATUS_IN_PAGE_ERROR_:          return "in-page error";
    case STATUS_INVALID_HANDLE_:         return "invalid handle";
    case STATUS_ILLEGAL_INSTRUCTION_:    return "illegal instruction";
    case STATUS_NONCONTINUABLE_:         return "noncontinuable exception";
    case STATUS_INT_DIVIDE_BY_ZERO_:     return "integer divide by zero";
    case STATUS_PRIVILEGED_INSTRUCTION_: return "privileged instruction";
    case STATUS_STACK_OVERFLOW_:         return "stack overflow";
    case STATUS_DLL_NOT_FOUND_:          return "DLL not found";
    case STATUS_ORDINAL_NOT_FOUND_:      return "ordinal not found";
    case STATUS_ENTRYPOINT_NOT_FOUND_:   return "entry point not found";
    case STATUS_DLL_INIT_FAILED_:        return "DLL initialization failed";
    case STATUS_INVALID_IMAGE_FORMAT_:   return "invalid image format";
    case STATUS_STACK_BUFFER_OVERRUN_:   return "stack buffer overrun (/GS)";
    case STATUS_INVALID_CRT_PARAMETER_:  return "invalid C runtime parameter";
    case STATUS_HEAP_CORRUPTION_:        return "heap corruption";
    case MSVC_CPP_EXCEPTION:             return "C++ exception";
    case MSVC_THREAD_NAME_EXCEPTION:     return "thread name";
    case DELAYLOAD_MODULE_NOT_FOUND:     return "delay-load: DLL not found";
    case DELAYLOAD_PROC_NOT_FOUND:       return "delay-load: function not found";
    case RPC_SERVER_UNAVAILABLE_:        return "RPC server unavailable";
    default:                             return NULL;
    }
}

/* Routine exceptions are raised and handled by design (C++ throw, thread
   naming, RPC's own signalling); they stay in the log but off COM1. */
static BOOL IsRoutineException(DWORD code)
{
    return code == MSVC_CPP_EXCEPTION || code == MSVC_THREAD_NAME_EXCEPTION ||
           code == RPC_SERVER_UNAVAILABLE_;
}

/* Exceptions whose first occurrence gets a stack report even when the
   program handles them: a fault in its own code, or a failed delay-load
   (the report shows which code asked for the missing function). */
static BOOL DeservesStackReport(DWORD code)
{
    return code == STATUS_ACCESS_VIOLATION_ || code == STATUS_ILLEGAL_INSTRUCTION_ ||
           code == STATUS_PRIVILEGED_INSTRUCTION_ || code == STATUS_INT_DIVIDE_BY_ZERO_ ||
           code == STATUS_STACK_OVERFLOW_ || code == STATUS_STACK_BUFFER_OVERRUN_ ||
           code == STATUS_INVALID_CRT_PARAMETER_ || code == STATUS_HEAP_CORRUPTION_ ||
           code == DELAYLOAD_MODULE_NOT_FOUND || code == DELAYLOAD_PROC_NOT_FOUND ||
           code == STATUS_BREAKPOINT_;
}

/* How many times this (process, code, address) has been seen, counting this
   one: per process instance, as ids are reused. A full table counts every
   new key as a first sighting. */
static ULONG CountOccurrence(const TRACED_PROCESS *process, DWORD code, ULONG_PTR address)
{
    ULONG i;
    for (i = 0; i < g_repeatCount; i++) {
        REPEAT_ENTRY *entry = &g_repeats[i];
        if (entry->process == process && entry->code == code &&
            entry->address == address)
            return ++entry->count;
    }
    if (g_repeatCount < REPEAT_TABLE_SIZE) {
        g_repeats[g_repeatCount].process = process;
        g_repeats[g_repeatCount].processId = process->processId;
        g_repeats[g_repeatCount].code = code;
        g_repeats[g_repeatCount].address = address;
        g_repeats[g_repeatCount].count = 1;
        g_repeatCount++;
    }
    return 1;
}

/* The details an exception code carries in its parameters. */
static void AppendExceptionDetails(TRACED_PROCESS *process, const TRACE_EXCEPTION_RECORD *record)
{
    char text[TEXT_READ_CHARS];

    switch (record->ExceptionCode) {
    case STATUS_ACCESS_VIOLATION_:
    case STATUS_IN_PAGE_ERROR_:
        if (record->NumberParameters >= 2) {
            ULONG_PTR kind = record->ExceptionInformation[0];
            Append(kind == 0 ? ": reading " : kind == 1 ? ": writing " : kind == 8 ? ": executing " : ": at ");
            Append("0x");
            AppendHex(record->ExceptionInformation[1], 8);
        }
        break;

    case DELAYLOAD_MODULE_NOT_FOUND:
    case DELAYLOAD_PROC_NOT_FOUND:
        /* The parameter is the delay-load helper's DelayLoadInfo:
             { cb, pidd, ppfn, szDll, dlp { fImportByName, szProcName|dwOrdinal },
               hmodCur, pfnCur, dwLastError } */
        if (record->NumberParameters >= 1) {
            struct {
                DWORD cb;
                ULONG_PTR descriptor, functionSlot, dllName;
                BOOL importByName;
                ULONG_PTR nameOrOrdinal;
                ULONG_PTR moduleHandle, function;
                DWORD lastError;
            } info;
            if (ReadRemote(process->handle, record->ExceptionInformation[0], &info, sizeof(info))) {
                Append(": ");
                if (ReadRemoteString(process->handle, info.dllName, FALSE, text, sizeof(text)) != 0)
                    AppendAnsi(text, -1);
                else
                    Append("(unreadable DLL name)");
                if (record->ExceptionCode == DELAYLOAD_PROC_NOT_FOUND) {
                    AppendChar('!');
                    if (!info.importByName) {
                        AppendChar('#');
                        AppendDecimal(info.nameOrOrdinal);
                    } else if (ReadRemoteString(process->handle, info.nameOrOrdinal, FALSE, text, sizeof(text)) != 0) {
                        AppendAnsi(text, -1);
                    }
                }
                Append(" (error ");
                AppendDecimal(info.lastError);
                AppendChar(')');
            }
        }
        break;

    case MSVC_CPP_EXCEPTION:
        /* Visual C++'s throw: parameters { magic, object, ThrowInfo }. The type
           is the first CatchableType's TypeDescriptor name, e.g.
           ".?AVbad_alloc@std@@". ThrowInfo = { attributes, pmfnUnwind,
           pForwardCompat, pCatchableTypeArray }; CatchableTypeArray =
           { count, types[] }; CatchableType = { properties, pType, ... };
           TypeDescriptor = { pVFTable, spare, name[] }. */
        if (record->NumberParameters >= 3 &&
            (record->ExceptionInformation[0] == MSVC_CPP_MAGIC_VC6_TO_VC2003 ||
             record->ExceptionInformation[0] == MSVC_CPP_MAGIC_VC2005 ||
             record->ExceptionInformation[0] == MSVC_CPP_MAGIC_VC2008)) {
            ULONG_PTR throwInfo = record->ExceptionInformation[2];
            ULONG_PTR catchableArray = 0, firstCatchable = 0, typeDescriptor = 0;
            if (ReadRemote(process->handle, throwInfo + 12, &catchableArray, sizeof(catchableArray)) &&
                ReadRemote(process->handle, catchableArray + 4, &firstCatchable, sizeof(firstCatchable)) &&
                ReadRemote(process->handle, firstCatchable + 4, &typeDescriptor, sizeof(typeDescriptor)) &&
                ReadRemoteString(process->handle, typeDescriptor + 8, FALSE, text, sizeof(text)) != 0) {
                Append(": type ");
                AppendAnsi(text, -1);
            }
        }
        break;

    case MSVC_THREAD_NAME_EXCEPTION:
        /* THREADNAME_INFO { dwType = 0x1000, szName, dwThreadID, dwFlags } */
        if (record->NumberParameters >= 3 && record->ExceptionInformation[0] == 0x1000 &&
            ReadRemoteString(process->handle, record->ExceptionInformation[1], FALSE, text, 128) != 0) {
            Append(": \"");
            AppendAnsi(text, -1);
            Append("\" for thread ");
            AppendDecimal(record->ExceptionInformation[2] == (ULONG_PTR)-1 ? 0 : record->ExceptionInformation[2]);
        }
        break;

    default:
        if (record->NumberParameters != 0) {
            ULONG i;
            Append(": parameters");
            for (i = 0; i < record->NumberParameters && i < 4; i++) {
                Append(" 0x");
                AppendHex(record->ExceptionInformation[i], 8);
            }
        }
        break;
    }
}

/* Does the code just before `returnAddress` end in a CALL instruction? A
   cheap test that keeps data words out of the stack scan. */
static BOOL FollowsCallInstruction(HANDLE process, ULONG_PTR returnAddress)
{
    BYTE before[7];
    if (returnAddress < 7 || !ReadRemote(process, returnAddress - 7, before, sizeof(before)))
        return FALSE;
    /* before[6] is the byte just before the return address. */
    if (before[2] == 0xE8) return TRUE;                                        /* call rel32       */
    if (before[1] == 0xFF && (before[2] & 0x38) == 0x10 &&                     /* call [disp32] or */
        ((before[2] & 0xC7) == 0x05 || (before[2] & 0xC0) == 0x80)) return TRUE; /* call [reg+d32] */
    if (before[4] == 0xFF && (before[5] & 0x38) == 0x10 && (before[5] & 0xC0) == 0x40) return TRUE;
                                                                               /* call [reg+d8]    */
    if (before[5] == 0xFF && (before[6] & 0x38) == 0x10 && (before[6] & 0xC0) == 0xC0) return TRUE;
                                                                               /* call reg         */
    if (before[5] == 0xFF && (before[6] & 0x38) == 0x10 && (before[6] & 0xC0) == 0x00 &&
        (before[6] & 0x07) != 0x04 && (before[6] & 0x07) != 0x05) return TRUE; /* call [reg]       */
    if (before[3] == 0xFF && (before[4] & 0x38) == 0x10 && (before[4] & 0x07) == 0x04 &&
        (before[4] & 0xC0) == 0x40) return TRUE;                               /* call [sib+d8]    */
    return FALSE;
}

/* A thread stopped inside ntdll's critical-section wait (RtlEnterCriticalSection
   calls RtlpWaitForCriticalSection, a frame-pointer routine): which critical
   section, and which thread of the process holds it. The routine keeps the
   critical section in a register while it waits (Windows 2000's in ESI: it
   reuses its argument slot [ebp+8] for a flag), so the candidates are ESI, EBX,
   EDI and [ebp+8], and the one taken is the one whose debug block points back
   at it (RTL_CRITICAL_SECTION_DEBUG.CriticalSection), as every critical
   section initialized by ntdll has. WriteCriticalSectionWait reports it with
   its lock event and answers TRUE; FALSE when the thread is not in such a
   wait. */
#define CRITICAL_SECTION_LOCK_COUNT_OFFSET     4
#define CRITICAL_SECTION_RECURSION_OFFSET      8
#define CRITICAL_SECTION_OWNER_OFFSET          12
#define CRITICAL_SECTION_SEMAPHORE_OFFSET      16
#define CRITICAL_SECTION_DEBUG_BACK_POINTER_OFFSET 4
#define CRITICAL_SECTION_READ_BYTES            20

/* The call to RtlpWaitForCriticalSection lies this close to the start of
   RtlEnterCriticalSection (offset 0x41 on Windows 2000, about as near on XP). */
#define ENTER_CRITICAL_SECTION_WAIT_CALL_WINDOW  0x100

/* The RVA of an export of a module of the traced process, found by name; 0
   when it has none of that name. */
static ULONG RemoteExportRva(TRACED_PROCESS *process, TRACED_MODULE *module, const char *exportName)
{
    ULONG directoryRva, directorySize, found = 0, i;
    struct {
        ULONG Characteristics, TimeDateStamp;
        USHORT MajorVersion, MinorVersion;
        ULONG Name, Base, NumberOfFunctions, NumberOfNames;
        ULONG AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
    } directory;
    char name[96];

    if (!ReadRemoteExportDirectory(process->handle, module->base, &directoryRva, &directorySize) ||
        !ReadRemote(process->handle, module->base + directoryRva, &directory, sizeof(directory)) ||
        directory.NumberOfNames > MAX_EXPORTS_SEARCHED)
        return 0;
    for (i = 0; i < directory.NumberOfNames && found == 0; i++) {
        ULONG nameRva = 0, functionRva = 0, j;
        USHORT ordinalIndex = 0;
        BOOL same = TRUE;
        if (!ReadRemote(process->handle, module->base + directory.AddressOfNames + i * sizeof(ULONG), &nameRva,
                        sizeof(nameRva)) ||
            ReadRemoteString(process->handle, module->base + nameRva, FALSE, name, sizeof(name)) == 0)
            continue;
        for (j = 0; same && (name[j] != 0 || exportName[j] != 0); j++) same = name[j] == exportName[j];
        if (!same) continue;
        if (ReadRemote(process->handle, module->base + directory.AddressOfNameOrdinals + i * sizeof(USHORT),
                       &ordinalIndex, sizeof(ordinalIndex)) &&
            ReadRemote(process->handle, module->base + directory.AddressOfFunctions + ordinalIndex * sizeof(ULONG),
                       &functionRva, sizeof(functionRva)))
            found = functionRva;
    }
    return found;
}

/* A handle of a traced process, duplicated into LTRACE so that the object
   behind it can be queried: through the debug subsystem's process handle when
   that grants PROCESS_DUP_HANDLE, otherwise through a process handle opened
   for just this. NULL when the value is not a valid handle in that process
   (any more); the caller closes what it gets. */
static HANDLE DuplicateRemoteHandle(TRACED_PROCESS *process, ULONG_PTR remoteHandle)
{
    HANDLE local = NULL, source;
    if (DuplicateHandle(process->handle, (HANDLE)remoteHandle, GetCurrentProcess(), &local, 0, FALSE,
                        DUPLICATE_SAME_ACCESS_))
        return local;
    source = OpenProcess(PROCESS_DUP_HANDLE_, FALSE, process->processId);
    if (source == NULL) return NULL;
    if (!DuplicateHandle(source, (HANDLE)remoteHandle, GetCurrentProcess(), &local, 0, FALSE,
                         DUPLICATE_SAME_ACCESS_))
        local = NULL;
    CloseHandle(source);
    return local;
}

/* How many kernel references beyond its handles a quiet object shows to
   NtQueryObject on this system (the query itself takes one on some versions).
   Measured once on an event of LTRACE's own that nothing waits on, so that the
   waiter count below needs no assumption about the kernel's bookkeeping. */
static LONG QuietObjectExtraReferences(void)
{
    static BOOL measured;
    static LONG extraReferences;
    if (!measured && g_NtQueryObject != NULL) {
        HANDLE probe = CreateEventW(NULL, FALSE, FALSE, NULL);
        TRACE_OBJECT_BASIC_INFORMATION basic;
        if (probe != NULL) {
            if (g_NtQueryObject(probe, OBJECT_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), NULL) >= 0)
                extraReferences = (LONG)basic.PointerCount - (LONG)basic.HandleCount;
            CloseHandle(probe);
        }
        measured = TRUE;
    }
    return extraReferences;
}

/* Describes the kernel object behind a handle of a traced process for a wait
   report: its type, for an event its kind and state, and how many threads are
   blocked on it right now. The count comes from the object's own counters:
   every thread blocked on an object holds one reference to it for the whole
   wait, so its references minus its handles (minus what a quiet object shows,
   see above) is the number of waiters. A thread that waits for a critical
   section although the section's lock event has no waiter at all is blocked
   on some other object -- the event it began to wait on was closed and its
   handle value reused. */
static void AppendWaitObjectDescription(TRACED_PROCESS *process, ULONG_PTR remoteHandle)
{
    ULONG typeBuffer[OBJECT_TYPE_BUFFER_BYTES / sizeof(ULONG)];
    const TRACE_UNICODE_STRING *typeName = (const TRACE_UNICODE_STRING *)typeBuffer;
    TRACE_OBJECT_BASIC_INFORMATION basic;
    TRACE_EVENT_BASIC_INFORMATION eventState;
    HANDLE local;

    if (g_NtQueryObject == NULL) {
        Append("(object queries unavailable)");
        return;
    }
    local = DuplicateRemoteHandle(process, remoteHandle);
    if (local == NULL) {
        Append("not a valid handle in the process (error ");
        AppendDecimal(GetLastError());
        AppendChar(')');
        return;
    }
    if (g_NtQueryObject(local, OBJECT_TYPE_INFORMATION_CLASS, typeBuffer, sizeof(typeBuffer), NULL) >= 0 &&
        typeName->Buffer != NULL && typeName->Length != 0)
        AppendWide(typeName->Buffer, typeName->Length / sizeof(WCHAR));
    else
        Append("object of unknown type");
    if (g_NtQueryEvent != NULL &&
        g_NtQueryEvent(local, EVENT_BASIC_INFORMATION_CLASS, &eventState, sizeof(eventState), NULL) >= 0) {
        Append(eventState.EventType == EVENT_TYPE_SYNCHRONIZATION ? " (auto-reset)" : " (manual-reset)");
        Append(eventState.EventState != 0 ? ", signaled" : ", not signaled");
    }
    if (g_NtQueryObject(local, OBJECT_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), NULL) >= 0) {
        LONG waiters = (LONG)basic.PointerCount - (LONG)basic.HandleCount - QuietObjectExtraReferences();
        Append(", threads blocked on it ");
        AppendDecimal(waiters < 0 ? 0 : (ULONG)waiters);
        Append(" (handles ");
        AppendDecimal(basic.HandleCount);
        Append(" with LTRACE's copy, references ");
        AppendDecimal(basic.PointerCount);
        AppendChar(')');
    }
    CloseHandle(local);
}

/* The RVA of ntdll's system-call stub for a service export: the export
   itself -- a stub, or a routine of the augmented ntdll that enters the
   kernel itself (tools/sysdll_routines.py: NtWaitForMultipleObjects answering
   as Windows XP's kernel does; after its 16-byte entry header it loads the
   service number, points EDX at the caller's arguments and executes int 2Eh,
   so a thread waiting there stops 0x1B bytes into it, inside WAIT_STUB_BYTES,
   with the caller's return address at [esp] exactly as in a stub) -- or, for
   the routine's earlier form on an older installation, which pushed the
   caller's arguments again ("push dword [esp+disp8]" each) and called the
   stub, that stub. 0 when the module has no such export. */
#define CALL_REL32_OPCODE           0xE8
#define JMP_REL32_OPCODE            0xE9
#define JMP_REL32_BYTES             5
#define INT3_OPCODE                 0xCC
#define ROUTINE_ENTRY_HEADER_BYTES  16
#define ROUTINE_SCAN_BYTES          64        /* header, pushes and the call fit in here */
static ULONG SystemCallStubRva(TRACED_PROCESS *process, TRACED_MODULE *module, const char *exportName)
{
    BYTE code[ROUTINE_SCAN_BYTES];
    ULONG rva = RemoteExportRva(process, module, exportName), at, i;
    LONG displacement;

    if (rva == 0 || !ReadRemote(process->handle, module->base + rva, code, sizeof(code))) return rva;
    if (code[0] != JMP_REL32_OPCODE || code[1] != ROUTINE_ENTRY_HEADER_BYTES - JMP_REL32_BYTES ||
        code[2] != 0 || code[3] != 0 || code[4] != 0)
        return rva;                           /* a stub (or other code): the export itself */
    for (i = JMP_REL32_BYTES; i < ROUTINE_ENTRY_HEADER_BYTES; i++)
        if (code[i] != INT3_OPCODE) return rva;
    at = ROUTINE_ENTRY_HEADER_BYTES;
    while (at + 4 <= sizeof(code) && code[at] == 0xFF && code[at + 1] == 0x74 && code[at + 2] == 0x24)
        at += 4;                              /* push dword ptr [esp+disp8] */
    if (at + JMP_REL32_BYTES > sizeof(code) || code[at] != CALL_REL32_OPCODE) return rva;
    displacement = (LONG)(code[at + 1] | (code[at + 2] << 8) | (code[at + 3] << 16) | ((ULONG)code[at + 4] << 24));
    return (ULONG)((LONG)(rva + at + JMP_REL32_BYTES) + displacement);
}

/* Where the arguments of a wait system call are, for a thread stopped in one
   of ntdll's wait stubs (exportName, e.g. "NtWaitForSingleObject"): the
   address of the first argument, or 0 when the thread is not in that stub.
   Windows 2000's stubs enter the kernel with "int 2e", so the thread stops
   inside the stub with the caller's return address at [esp] and the first
   argument at [esp+4]; Windows XP's stubs call KiFastSystemCall, so the
   thread stops in KiFastSystemCallRet with the stub's own return address at
   [esp], the caller's at [esp+4] and the first argument at [esp+8]. */
#define WAIT_STUB_BYTES 0x20                  /* every wait stub is shorter than this */
static ULONG_PTR WaitStubArguments(TRACED_PROCESS *process, const TRACE_CONTEXT *context, const char *exportName)
{
    TRACED_MODULE *module = FindModuleContaining(process, context->Eip);
    ULONG_PTR stubStart, topOfStack = 0;
    ULONG stubRva;

    if (module == NULL || process->ntdllBase == 0 || module->base != process->ntdllBase) return 0;
    stubRva = SystemCallStubRva(process, module, exportName);
    if (stubRva == 0) return 0;
    stubStart = module->base + stubRva;
    if (context->Eip > stubStart && context->Eip < stubStart + WAIT_STUB_BYTES)
        return context->Esp + 4;
    if (ReadRemote(process->handle, context->Esp, &topOfStack, sizeof(topOfStack)) &&
        topOfStack > stubStart && topOfStack < stubStart + WAIT_STUB_BYTES)
        return context->Esp + 8;
    return 0;
}

/* The handle a thread stopped in NtWaitForSingleObject waits on: the system
   call's first argument. */
static BOOL ReadWaitedHandle(TRACED_PROCESS *process, const TRACE_CONTEXT *context, ULONG_PTR *handle)
{
    ULONG_PTR arguments = WaitStubArguments(process, context, "NtWaitForSingleObject");
    return arguments != 0 && ReadRemote(process->handle, arguments, handle, sizeof(*handle));
}

/* A thread stopped in NtWaitForMultipleObjects(Count, Handles, WaitType,
   Alertable, Timeout): one line per handle of its array, each with the object
   behind it. */
#define MAXIMUM_WAIT_OBJECTS_       64
#define WAIT_TYPE_ALL               0         /* WaitAll: every object at once */
static BOOL WriteMultipleObjectWait(TRACED_PROCESS *process, const TRACE_CONTEXT *context, BOOL isKey)
{
    ULONG_PTR arguments = WaitStubArguments(process, context, "NtWaitForMultipleObjects");
    ULONG_PTR handles[MAXIMUM_WAIT_OBJECTS_];
    ULONG_PTR call[3];                        /* Count, Handles, WaitType */
    ULONG index;

    if (arguments == 0 || !ReadRemote(process->handle, arguments, call, sizeof(call)) ||
        call[0] == 0 || call[0] > MAXIMUM_WAIT_OBJECTS_ ||
        !ReadRemote(process->handle, call[1], handles, (ULONG)(call[0] * sizeof(ULONG_PTR))))
        return FALSE;
    BeginContinuationLine(isKey);
    Append("waits for ");
    Append(call[2] == WAIT_TYPE_ALL ? "all of " : "any of ");
    AppendDecimal((ULONG)call[0]);
    Append(" handles:");
    EndLine();
    for (index = 0; index < call[0]; index++) {
        BeginContinuationLine(isKey);
        Append("  handle 0x");
        AppendHex(handles[index], 8);
        Append(": ");
        AppendWaitObjectDescription(process, handles[index]);
        EndLine();
    }
    return TRUE;
}

/*===========================================================================
  Critical-section hand-off history (/locks).

  A thread found waiting for a critical section that no thread holds is the
  mark of a lost wake-up: the section's last owner released it while threads
  were queued, and none of them was woken. The time-limit report shows the
  state, not how the section got there. With /locks LTRACE also has every
  traced process record the contended operations of its critical sections:
    - a thread starting to wait     (ntdll's RtlpWaitForCriticalSection),
    - an owner waking a waiter      (RtlpUnWaitCriticalSection, which
                                     RtlLeaveCriticalSection calls when
                                     threads are queued),
    - a waiter coming back as owner (the instruction after the wait call in
                                     RtlEnterCriticalSection),
  each with the thread, the time, the section's fields at that moment and the
  program's own call (the return address of its EnterCriticalSection or
  LeaveCriticalSection call). A time-limit report of a thread waiting for a
  critical section then prints that section's latest records. Uncontended
  EnterCriticalSection / LeaveCriticalSection calls never reach these places.

  HOW. The records are written by the process itself, so the program runs at
  its own pace (a debugger stop per record would change its timing beyond
  recognition): at the loader breakpoint -- the process's single thread
  stopped, ntdll mapped -- LTRACE allocates in the process a ring of
  LOCK_RECORDS records and three small recording routines, and puts a jump to
  them over the first instructions of each place (the instructions moved into
  the routine, which runs them and jumps back). A routine saves every
  register and the flags, takes the next record number with one locked
  instruction (so threads record side by side), fills the record and returns
  to ntdll's code unchanged. The two routines of ntdll are not exported; on
  Windows 2000 and on Windows XP alike each is the target of the one
  "push edx; call rel32" of the exported RtlEnterCriticalSection and
  RtlLeaveCriticalSection. Only short, position-independent instructions are
  moved (the forms these places begin with on both systems); any other code
  makes LTRACE leave the process unrecorded, and say so in the log.

  THE LOCK EVENTS' OTHER USERS. A critical section wakes its next owner with
  its lock event, an auto-reset event: one NtSetEvent releases exactly one
  waiter. Any other operation on that event -- a wait that takes the signal,
  a reset that clears it, a close -- by code that is not the critical
  section's own (a handle closed elsewhere and its value reused, typically)
  loses that wake-up. So the routines that record a contended operation also
  mark the section's event handle in a bitmap (handle values below
  LOCK_EVENT_HANDLE_LIMIT), and the same jumps go over ntdll's system call
  stubs that take a handle -- NtWaitForSingleObject, NtWaitForMultipleObjects
  (its first four handles), NtSetEvent, NtResetEvent, NtClearEvent,
  NtPulseEvent, NtClose, NtSignalAndWaitForSingleObject, NtDuplicateObject --
  each of whose routines records the call, with the caller's stack, only
  when its handle is marked: every use of a lock event, by whatever code.
  The stubs begin with "mov eax, <service number>" on both systems; where
  the augmented ntdll reroutes an export to a routine (NtWaitForMultipleObjects),
  the stub the routine calls is watched (SystemCallStubRva).
===========================================================================*/
#define LOCK_ROUTINE_SCAN_BYTES     0x80  /* how far into the exported routine the call is */
#define PUSH_EDX_OPCODE             0x52
#define NOP_OPCODE                  0x90
#define LOCK_RECORDS                (1UL << 18)   /* records in a process's ring           */
#define LOCK_RING_HEADER_BYTES      64            /* the counters, then the records        */
#define LOCK_RING_SEQUENCE_OFFSET   4             /* the second counter: the records' order
                                                     across both rings                     */
#define LOCK_STUB_BYTES             0x100         /* room for one recording routine        */
#define LOCK_RELOCATED_BYTES_MAX    16
#define LOCK_HISTORY_EVENTS         32            /* records printed per section           */
#define LOCK_EVENT_HANDLE_LIMIT     0x10000UL     /* lock-event handles watched: values below */
#define HANDLE_RECORDS              (1UL << 16)   /* records in a process's handle ring      */
#define HANDLE_RING_BITMAP_OFFSET   64            /* the record counter, then the bitmap ... */
#define HANDLE_RING_BITMAP_BYTES    (LOCK_EVENT_HANDLE_LIMIT / 4 / 8)  /* a bit per handle value */
#define HANDLE_RING_RECORDS_OFFSET  (HANDLE_RING_BITMAP_OFFSET + HANDLE_RING_BITMAP_BYTES)
#define HANDLE_HISTORY_EVENTS       24            /* handle records printed per lock event    */
#define MEM_COMMIT_                 0x00001000UL
#define MEM_RESERVE_                0x00002000UL
#define PAGE_READWRITE_             0x04UL
#define PAGE_EXECUTE_READWRITE_     0x40UL
#define USER_SHARED_TICK_COUNT_LOW  0x7FFE0000UL  /* KUSER_SHARED_DATA.TickCountLow        */
#define USER_SHARED_TICK_MULTIPLIER 0x7FFE0004UL  /* ... and its TickCountMultiplier       */
#define FIELD_OFFSET_OF(type, field) ((ULONG)__builtin_offsetof(type, field))

enum LockEventKind {
    LOCK_EVENT_WAIT = 1,                      /* a thread starts waiting for a section */
    LOCK_EVENT_WAKE,                          /* its owner releases it to a waiter     */
    LOCK_EVENT_ACQUIRE                        /* a waiter comes back as its owner      */
};

/* One record, as the recording routine writes it (40 bytes). */
typedef struct LockRecordTag {
    ULONG kind;                               /* enum LockEventKind                     */
    ULONG threadId;
    ULONG tick;                               /* TickCountLow at the event              */
    ULONG section;                            /* the CRITICAL_SECTION                   */
    ULONG caller;                             /* the program's EnterCriticalSection or
                                                 LeaveCriticalSection call             */
    LONG  lockCount;                          /* the section's fields at that moment    */
    ULONG recursion;
    ULONG owner;
    ULONG semaphore;
    ULONG sequence;                           /* the order among all records (both rings) */
} LOCK_RECORD;

/* The system calls watched for lock events (see "THE LOCK EVENTS' OTHER
   USERS"): the ntdll stub, what the call does to an event (for the report)
   and which of its arguments are handles. */
enum HandleArguments {
    HANDLE_ARGUMENT_FIRST,                    /* the first argument is the handle        */
    HANDLE_ARGUMENT_SECOND,                   /* the second: a source handle, an I/O event */
    HANDLE_ARGUMENT_FIRST_AND_SECOND,         /* both (signal one, wait for the other)   */
    HANDLE_ARGUMENT_ARRAY                     /* a count, then an array of handles        */
};
typedef struct {
    const char *exportName;                   /* the system call stub in ntdll            */
    const char *meaning;                      /* what the call does to the event          */
    ULONG       arguments;                    /* enum HandleArguments                     */
} HANDLE_OPERATION;
static const HANDLE_OPERATION kHandleOperations[] = {
    /* A wait on an auto-reset event takes its signal. */
    { "NtWaitForSingleObject",          "waits for its lock event",                    HANDLE_ARGUMENT_FIRST },
    { "NtWaitForMultipleObjects",       "waits for its lock event among others",       HANDLE_ARGUMENT_ARRAY },
    { "NtSignalAndWaitForSingleObject", "signals or waits for its lock event",         HANDLE_ARGUMENT_FIRST_AND_SECOND },
    /* The event's state (NtSetEventBoostPriority is Windows XP's). */
    { "NtSetEvent",                     "sets its lock event",                         HANDLE_ARGUMENT_FIRST },
    { "NtSetEventBoostPriority",        "sets its lock event",                         HANDLE_ARGUMENT_FIRST },
    { "NtResetEvent",                   "resets its lock event",                       HANDLE_ARGUMENT_FIRST },
    { "NtClearEvent",                   "clears its lock event",                       HANDLE_ARGUMENT_FIRST },
    { "NtPulseEvent",                   "pulses its lock event",                       HANDLE_ARGUMENT_FIRST },
    /* The handle itself. */
    { "NtClose",                        "closes its lock event's handle",              HANDLE_ARGUMENT_FIRST },
    { "NtDuplicateObject",              "duplicates its lock event's handle",          HANDLE_ARGUMENT_SECOND },
    /* I/O told to signal the event when it completes: the I/O manager clears
       the event as the request starts. */
    { "NtReadFile",                     "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND },
    { "NtWriteFile",                    "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND },
    { "NtDeviceIoControlFile",          "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND },
    { "NtFsControlFile",                "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND },
    { "NtLockFile",                     "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND },
    { "NtNotifyChangeDirectoryFile",    "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND },
    { "NtReadFileScatter",              "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND },
    { "NtWriteFileGather",              "gives its lock event to an I/O request",      HANDLE_ARGUMENT_SECOND }
};
#define HANDLE_OPERATION_COUNT      (sizeof(kHandleOperations) / sizeof(kHandleOperations[0]))
#define HANDLE_RECORD_KIND_FIRST    0x100     /* a handle record's kind: this + its operation */
#define LOCK_PLACE_COUNT            3         /* wait, wake, acquire                     */
#define RECORDING_ROUTINES_MAX      (LOCK_PLACE_COUNT + HANDLE_OPERATION_COUNT)
#define LOCK_RECORDER_CODE_BYTES    (RECORDING_ROUTINES_MAX * LOCK_STUB_BYTES)
#define HANDLE_EXCLUDED_CALLERS     2         /* calls of one stub by one ntdll routine   */
#define CS_WAIT_ROUTINE_SCAN_BYTES  0x200     /* RtlpWaitForCriticalSection's call is in here */
#define CS_WAKE_ROUTINE_SCAN_BYTES  0x100     /* RtlpUnWaitCriticalSection's, in here     */
#define MOV_EAX_IMM32_OPCODE        0xB8      /* a system call stub's first instruction   */
#define MAXIMUM_WAIT_OBJECTS_       64

/* One record of a call naming a lock event (96 bytes), as the routine writes
   it. */
#define HANDLE_RECORD_STACK_WORDS   18
typedef struct HandleRecordTag {
    ULONG kind;                               /* HANDLE_RECORD_KIND_FIRST + operation    */
    ULONG threadId;
    ULONG tick;                               /* TickCountLow at the call                */
    ULONG handle;                             /* the lock event's handle the call names  */
    ULONG sequence;                           /* the order among all records (both rings) */
    ULONG stackWords;                         /* how much of stack[] was copied          */
    ULONG stack[HANDLE_RECORD_STACK_WORDS];   /* the caller's stack from the stub's return
                                                 address on: [0] that return address,
                                                 [1...] the arguments, then the callers'
                                                 frames                                 */
} HANDLE_RECORD;

/* One place recorded: where, which kind, and where the program's call is on
   the stack once the routine has saved the flags and the eight registers
   (36 bytes): RtlEnterCriticalSection / RtlLeaveCriticalSection pushed the
   section and called the routine, so at a routine's first instruction the
   section is at [esp+4] and the program's return address at [esp+8]; after
   the wait call the section is RtlEnterCriticalSection's own argument at
   [esp+4], under its return address at [esp]. A system call stub's caller
   pushed the arguments and called it: its return address is at [esp], the
   first argument at [esp+4]. */
#define SAVED_FLAGS_AND_REGISTERS   36
#define SAVED_RETURN_ADDRESS        SAVED_FLAGS_AND_REGISTERS
#define SAVED_FIRST_ARGUMENT        (SAVED_FLAGS_AND_REGISTERS + 4)
#define SAVED_SECOND_ARGUMENT       (SAVED_FLAGS_AND_REGISTERS + 8)
typedef struct {
    ULONG_PTR address;
    ULONG     kind;
    BYTE      callerOffset;                   /* above the original esp                */
} LOCK_PLACE;

/* One place in ntdll that gets a jump to its recording routine. */
typedef struct {
    ULONG_PTR address;
    BYTE      original[LOCK_RELOCATED_BYTES_MAX];  /* the code the jump replaces   */
    ULONG     movedLength;                    /* whole instructions moved: >= 5 bytes  */
} PATCH_SITE;

/* Conditions of the jumps the routines use ("jcc rel32" is 0F 80+condition). */
#define JUMP_ALWAYS                 0x00
#define JUMP_IF_CARRY               0x82      /* jc / jb                               */
#define JUMP_IF_EQUAL               0x84      /* je / jz                               */
#define JUMP_IF_ABOVE               0x87      /* ja                                    */
#define CONDITIONAL_JUMP_REL32_BYTES 6

/* The length of one of the instructions a place may begin with, or 0. */
static ULONG MovableInstructionLength(const BYTE *code)
{
    if (code[0] >= 0x50 && code[0] <= 0x57) return 1;                     /* push r32            */
    if (code[0] == 0x8B && (code[1] == 0xFF || code[1] == 0xEC)) return 2; /* mov edi,edi / ebp,esp */
    if (code[0] == 0x83 && code[1] == 0xEC) return 3;                     /* sub esp, imm8       */
    if (code[0] == 0x8B && code[1] == 0x74 && code[2] == 0x24) return 4;  /* mov esi,[esp+imm8]  */
    if (code[0] == 0x64 && code[1] == 0x8B && code[2] == 0x0D) return 7;  /* mov ecx, fs:[imm32] */
    if (code[0] == MOV_EAX_IMM32_OPCODE) return 5;                        /* mov eax, imm32      */
    return 0;
}

/* What a jump at address would cover: whole instructions of the known forms,
   at least the jump's five bytes. FALSE when the code there is another. */
static BOOL ReadPatchSite(TRACED_PROCESS *process, ULONG_PTR address, PATCH_SITE *site)
{
    ULONG length;
    site->address = address;
    site->movedLength = 0;
    if (!ReadRemote(process->handle, address, site->original, LOCK_RELOCATED_BYTES_MAX)) return FALSE;
    while (site->movedLength < JMP_REL32_BYTES) {
        length = MovableInstructionLength(site->original + site->movedLength);
        if (length == 0 || site->movedLength + length > LOCK_RELOCATED_BYTES_MAX - 4) {
            site->movedLength = 0;
            return FALSE;
        }
        site->movedLength += length;
    }
    return TRUE;
}

/* The target of the first "push edx; call rel32" in an exported routine of
   ntdll, and where the call returns to; FALSE when there is none. */
static BOOL FindPushEdxCall(TRACED_PROCESS *process, TRACED_MODULE *ntdll, const char *exportName,
                            ULONG_PTR *callTarget, ULONG_PTR *returnAddress)
{
    BYTE code[LOCK_ROUTINE_SCAN_BYTES];
    ULONG rva = RemoteExportRva(process, ntdll, exportName), i;
    if (rva == 0 || !ReadRemote(process->handle, ntdll->base + rva, code, sizeof(code))) return FALSE;
    for (i = 0; i + 6 <= sizeof(code); i++) {
        if (code[i] == PUSH_EDX_OPCODE && code[i + 1] == CALL_REL32_OPCODE) {
            LONG displacement = (LONG)(code[i + 2] | (code[i + 3] << 8) | (code[i + 4] << 16) |
                                       ((ULONG)code[i + 5] << 24));
            *returnAddress = ntdll->base + rva + i + 6;
            *callTarget = *returnAddress + displacement;
            return TRUE;
        }
    }
    return FALSE;
}

/* The return addresses of a routine's direct calls ("call rel32") to target
   among its first scanBytes bytes, at most max of them: how the critical
   sections' own waits and wake-ups are told from other calls of a stub. */
static ULONG FindCallsTo(TRACED_PROCESS *process, ULONG_PTR routine, ULONG scanBytes, ULONG_PTR target,
                         ULONG_PTR *returnAddresses, ULONG max)
{
    BYTE code[CS_WAIT_ROUTINE_SCAN_BYTES];
    ULONG found = 0, i;
    if (scanBytes > sizeof(code) || !ReadRemote(process->handle, routine, code, scanBytes)) return 0;
    for (i = 0; i + JMP_REL32_BYTES <= scanBytes && found < max; i++) {
        if (code[i] == CALL_REL32_OPCODE) {
            LONG displacement = (LONG)(code[i + 1] | (code[i + 2] << 8) | (code[i + 3] << 16) |
                                       ((ULONG)code[i + 4] << 24));
            ULONG_PTR returnAddress = routine + i + JMP_REL32_BYTES;
            if (returnAddress + displacement == target) returnAddresses[found++] = returnAddress;
        }
    }
    return found;
}

static ULONG EmitBytes(BYTE *code, ULONG at, const BYTE *bytes, ULONG count)
{
    ULONG i;
    for (i = 0; i < count; i++) code[at + i] = bytes[i];
    return at + count;
}

static ULONG EmitDword(BYTE *code, ULONG at, ULONG value)
{
    code[at] = (BYTE)value;
    code[at + 1] = (BYTE)(value >> 8);
    code[at + 2] = (BYTE)(value >> 16);
    code[at + 3] = (BYTE)(value >> 24);
    return at + 4;
}

/* A jump whose target is placed later: emitted with no displacement, the
   displacement's position kept in *displacementAt for PatchJump. */
static ULONG EmitJump(BYTE *code, ULONG at, BYTE condition, ULONG *displacementAt)
{
    if (condition == JUMP_ALWAYS) {
        code[at++] = JMP_REL32_OPCODE;
    } else {
        code[at++] = 0x0F;
        code[at++] = condition;
    }
    *displacementAt = at;
    return EmitDword(code, at, 0);
}

static void PatchJump(BYTE *code, ULONG displacementAt, ULONG target)
{
    EmitDword(code, displacementAt, target - (displacementAt + 4));
}

/* The routines' common start and end. */
static const BYTE kSaveFlagsAndRegisters[]    = { 0x9C, 0x60 };            /* pushfd; pushad */
static const BYTE kRestoreFlagsAndRegisters[] = { 0x61, 0x9D };            /* popad; popfd   */

/* Takes the next global sequence number (the lock ring's second counter,
   shared by both rings, so that the records of the two rings interleave in
   the order they were made) into [edi+fieldOffset]. Uses ecx. */
static ULONG EmitSequenceNumber(BYTE *code, ULONG at, ULONG_PTR ring, BYTE fieldOffset)
{
    static const BYTE one[]      = { 0xB9, 0x01, 0x00, 0x00, 0x00 };        /* mov ecx, 1            */
    static const BYTE lockXadd[] = { 0xF0, 0x0F, 0xC1, 0x0D };              /* lock xadd [abs], ecx  */
    static const BYTE store[]    = { 0x89, 0x4F };                          /* mov [edi+imm8], ecx   */
    at = EmitBytes(code, at, one, sizeof(one));
    at = EmitBytes(code, at, lockXadd, sizeof(lockXadd));
    at = EmitDword(code, at, (ULONG)(ring + LOCK_RING_SEQUENCE_OFFSET));
    at = EmitBytes(code, at, store, sizeof(store));
    return EmitBytes(code, at, &fieldOffset, 1);
}

/* The recording routine of one critical-section place, built at
   routineAddress in the process: record, mark the section's lock event in
   the handle ring's bitmap, then the moved instructions, then back to the
   place. Returns its length. */
static ULONG BuildRecordingRoutine(BYTE *code, ULONG_PTR routineAddress, const LOCK_PLACE *place,
                                   const PATCH_SITE *site, ULONG_PTR ring, ULONG_PTR handleRing)
{
    static const BYTE loadSection[]   = { 0x8B, 0x44, 0x24, 0x28 };             /* mov eax, [esp+0x28]     */
    static const BYTE one[]           = { 0xB9, 0x01, 0x00, 0x00, 0x00 };       /* mov ecx, 1              */
    static const BYTE lockXadd[]      = { 0xF0, 0x0F, 0xC1, 0x0D };             /* lock xadd [abs], ecx    */
    static const BYTE andEcx[]        = { 0x81, 0xE1 };                         /* and ecx, imm32          */
    static const BYTE timesRecord[]   = { 0x6B, 0xC9, (BYTE)sizeof(LOCK_RECORD) }; /* imul ecx, ecx, 40   */
    static const BYTE leaEdi[]        = { 0x8D, 0xB9 };                         /* lea edi, [ecx+abs]      */
    static const BYTE storeKind[]     = { 0xC7, 0x07 };                         /* mov dword [edi], imm32  */
    static const BYTE threadId[]      = { 0x64, 0x8B, 0x15, 0x24, 0x00, 0x00, 0x00, /* mov edx, fs:[0x24]  */
                                          0x89, 0x57, 0x04 };                   /* mov [edi+4], edx        */
    static const BYTE tick[]          = { 0x8B, 0x15, 0x00, 0x00, 0xFE, 0x7F,   /* mov edx, [0x7FFE0000]   */
                                          0x89, 0x57, 0x08,                     /* mov [edi+8], edx        */
                                          0x89, 0x47, 0x0C };                   /* mov [edi+12], eax       */
    static const BYTE loadCaller[]    = { 0x8B, 0x54, 0x24 };                   /* mov edx, [esp+imm8]     */
    static const BYTE fields[]        = { 0x89, 0x57, 0x10,                     /* mov [edi+16], edx       */
                                          0x8B, 0x50, 0x04, 0x89, 0x57, 0x14,   /* LockCount      -> +20   */
                                          0x8B, 0x50, 0x08, 0x89, 0x57, 0x18,   /* RecursionCount -> +24   */
                                          0x8B, 0x50, 0x0C, 0x89, 0x57, 0x1C,   /* OwningThread   -> +28   */
                                          0x8B, 0x50, 0x10, 0x89, 0x57, 0x20 }; /* LockSemaphore  -> +32,
                                                                                   and left in edx         */
    /* The lock event (edx) marked in the bitmap: a bit per handle value
       below LOCK_EVENT_HANDLE_LIMIT, none for a section without one yet. */
    static const BYTE skipNoEvent[]   = { 0x85, 0xD2,                           /* test edx, edx           */
                                          0x74, 6 + 2 + 3 + 8 };                /* jz: past the mark       */
    static const BYTE belowLimit[]    = { 0x81, 0xFA };                         /* cmp edx, imm32          */
    static const BYTE skipAbove[]     = { 0x73, 3 + 8 };                        /* jae: past the mark      */
    static const BYTE markEvent[]     = { 0xC1, 0xEA, 0x02,                     /* shr edx, 2              */
                                          0xF0, 0x0F, 0xAB, 0x15 };             /* lock bts [abs], edx     */
    BYTE caller = (BYTE)(SAVED_FLAGS_AND_REGISTERS + place->callerOffset);
    ULONG at = 0;

    at = EmitBytes(code, at, kSaveFlagsAndRegisters, sizeof(kSaveFlagsAndRegisters));
    at = EmitBytes(code, at, loadSection, sizeof(loadSection));
    at = EmitBytes(code, at, one, sizeof(one));
    at = EmitBytes(code, at, lockXadd, sizeof(lockXadd));
    at = EmitDword(code, at, (ULONG)ring);                                   /* the record counter */
    at = EmitBytes(code, at, andEcx, sizeof(andEcx));
    at = EmitDword(code, at, LOCK_RECORDS - 1);
    at = EmitBytes(code, at, timesRecord, sizeof(timesRecord));
    at = EmitBytes(code, at, leaEdi, sizeof(leaEdi));
    at = EmitDword(code, at, (ULONG)(ring + LOCK_RING_HEADER_BYTES));        /* the records */
    at = EmitBytes(code, at, storeKind, sizeof(storeKind));
    at = EmitDword(code, at, place->kind);
    at = EmitBytes(code, at, threadId, sizeof(threadId));
    at = EmitBytes(code, at, tick, sizeof(tick));
    at = EmitBytes(code, at, loadCaller, sizeof(loadCaller));
    at = EmitBytes(code, at, &caller, 1);
    at = EmitBytes(code, at, fields, sizeof(fields));
    at = EmitSequenceNumber(code, at, ring, (BYTE)FIELD_OFFSET_OF(LOCK_RECORD, sequence));
    if (handleRing != 0) {
        at = EmitBytes(code, at, skipNoEvent, sizeof(skipNoEvent));
        at = EmitBytes(code, at, belowLimit, sizeof(belowLimit));
        at = EmitDword(code, at, LOCK_EVENT_HANDLE_LIMIT);
        at = EmitBytes(code, at, skipAbove, sizeof(skipAbove));
        at = EmitBytes(code, at, markEvent, sizeof(markEvent));
        at = EmitDword(code, at, (ULONG)(handleRing + HANDLE_RING_BITMAP_OFFSET));
    }
    at = EmitBytes(code, at, kRestoreFlagsAndRegisters, sizeof(kRestoreFlagsAndRegisters));
    at = EmitBytes(code, at, site->original, site->movedLength);             /* ntdll's own instructions */
    code[at] = JMP_REL32_OPCODE;
    at = EmitDword(code, at + 1, (ULONG)(site->address + site->movedLength - (routineAddress + at + JMP_REL32_BYTES)));
    return at;
}

/* mov edx, [esp+offset]: a handle argument of the stub's call. */
static ULONG EmitLoadHandleArgument(BYTE *code, ULONG at, BYTE offset)
{
    static const BYTE loadEdx[] = { 0x8B, 0x54, 0x24 };
    at = EmitBytes(code, at, loadEdx, sizeof(loadEdx));
    return EmitBytes(code, at, &offset, 1);
}

/* Tests the handle in edx against the bitmap of lock events: jumps to the
   record (the displacement's position kept in *recordJump) when it is one,
   falls through when not. Uses eax. */
static ULONG EmitLockEventTest(BYTE *code, ULONG at, ULONG_PTR bitmap, ULONG *recordJump)
{
    static const BYTE belowLimit[] = { 0x81, 0xFA };                        /* cmp edx, imm32          */
    static const BYTE bitIndex[]   = { 0x8B, 0xC2,                          /* mov eax, edx            */
                                       0xC1, 0xE8, 0x02 };                  /* shr eax, 2: handle values
                                                                               are multiples of four   */
    static const BYTE testBit[]    = { 0x0F, 0xA3, 0x05 };                  /* bt [abs], eax           */
    BYTE skipAbove[2];
    skipAbove[0] = 0x73;                                                    /* jae: not a watched value */
    skipAbove[1] = (BYTE)(sizeof(bitIndex) + sizeof(testBit) + 4 + CONDITIONAL_JUMP_REL32_BYTES);
    at = EmitBytes(code, at, belowLimit, sizeof(belowLimit));
    at = EmitDword(code, at, LOCK_EVENT_HANDLE_LIMIT);
    at = EmitBytes(code, at, skipAbove, sizeof(skipAbove));
    at = EmitBytes(code, at, bitIndex, sizeof(bitIndex));
    at = EmitBytes(code, at, testBit, sizeof(testBit));
    at = EmitDword(code, at, (ULONG)bitmap);
    return EmitJump(code, at, JUMP_IF_CARRY, recordJump);                    /* its bit is set */
}

/* The record of a call naming a lock event (edx = the handle): numbered with
   one locked instruction like the lock records, then the thread, the time,
   the handle, the sequence number and as much of the caller's stack as the
   record holds -- never reading past the stack's base (the TEB's
   StackBase). */
static ULONG EmitHandleRecord(BYTE *code, ULONG at, ULONG_PTR ring, ULONG_PTR handleRing, ULONG kind)
{
    static const BYTE one[]         = { 0xB9, 0x01, 0x00, 0x00, 0x00 };     /* mov ecx, 1              */
    static const BYTE lockXadd[]    = { 0xF0, 0x0F, 0xC1, 0x0D };           /* lock xadd [abs], ecx    */
    static const BYTE andEcx[]      = { 0x81, 0xE1 };                       /* and ecx, imm32          */
    static const BYTE timesRecord[] = { 0x6B, 0xC9, (BYTE)sizeof(HANDLE_RECORD) }; /* imul ecx, ecx, 96 */
    static const BYTE leaEdi[]      = { 0x8D, 0xB9 };                       /* lea edi, [ecx+abs]      */
    static const BYTE storeKind[]   = { 0xC7, 0x07 };                       /* mov dword [edi], imm32  */
    static const BYTE identity[]    = { 0x64, 0xA1, 0x24, 0x00, 0x00, 0x00, /* mov eax, fs:[0x24]      */
                                        0x89, 0x47, 0x04,                   /* mov [edi+4], eax        */
                                        0xA1, 0x00, 0x00, 0xFE, 0x7F,       /* mov eax, [0x7FFE0000]   */
                                        0x89, 0x47, 0x08,                   /* mov [edi+8], eax        */
                                        0x89, 0x57, 0x0C };                 /* mov [edi+12], edx       */
    static const BYTE stackCopy[]   = { 0x8D, 0x74, 0x24, SAVED_RETURN_ADDRESS, /* lea esi, [esp+36]   */
                                        0x64, 0x8B, 0x0D, 0x04, 0x00, 0x00, 0x00, /* mov ecx, fs:[4]   */
                                        0x2B, 0xCE,                         /* sub ecx, esi            */
                                        0x73, 0x02,                         /* jae: the base is above  */
                                        0x33, 0xC9,                         /* xor ecx, ecx            */
                                        0xC1, 0xE9, 0x02,                   /* shr ecx, 2: in dwords   */
                                        0x83, 0xF9, HANDLE_RECORD_STACK_WORDS, /* cmp ecx, imm8        */
                                        0x76, 0x05,                         /* jbe: it fits            */
                                        0xB9, HANDLE_RECORD_STACK_WORDS, 0x00, 0x00, 0x00, /* mov ecx, imm32 */
                                        0x89, 0x4F, (BYTE)FIELD_OFFSET_OF(HANDLE_RECORD, stackWords), /* mov [edi+20], ecx */
                                        0x83, 0xC7, (BYTE)FIELD_OFFSET_OF(HANDLE_RECORD, stack), /* add edi, 24 */
                                        0xFC,                               /* cld                     */
                                        0xF3, 0xA5 };                       /* rep movsd               */
    at = EmitBytes(code, at, one, sizeof(one));
    at = EmitBytes(code, at, lockXadd, sizeof(lockXadd));
    at = EmitDword(code, at, (ULONG)handleRing);                            /* the record counter */
    at = EmitBytes(code, at, andEcx, sizeof(andEcx));
    at = EmitDword(code, at, HANDLE_RECORDS - 1);
    at = EmitBytes(code, at, timesRecord, sizeof(timesRecord));
    at = EmitBytes(code, at, leaEdi, sizeof(leaEdi));
    at = EmitDword(code, at, (ULONG)(handleRing + HANDLE_RING_RECORDS_OFFSET));
    at = EmitBytes(code, at, storeKind, sizeof(storeKind));
    at = EmitDword(code, at, kind);
    at = EmitBytes(code, at, identity, sizeof(identity));
    at = EmitSequenceNumber(code, at, ring, (BYTE)FIELD_OFFSET_OF(HANDLE_RECORD, sequence));
    return EmitBytes(code, at, stackCopy, sizeof(stackCopy));
}

/* The routine over one system call stub: when a handle the call names is a
   marked lock event and the caller is not a critical section's own wait or
   wake-up (those are in the lock ring), record the call; then run the
   stub's moved "mov eax, <service number>" and go on into the stub.
   Returns its length. */
static ULONG BuildHandleRoutine(BYTE *code, ULONG_PTR routineAddress, const PATCH_SITE *site,
                                ULONG operationIndex, ULONG_PTR ring, ULONG_PTR handleRing,
                                const ULONG_PTR *ownCallers, ULONG ownCallerCount)
{
    static const BYTE compareReturn[] = { 0x81, 0x7C, 0x24, SAVED_RETURN_ADDRESS }; /* cmp dword [esp+36], imm32 */
    const HANDLE_OPERATION *operation = &kHandleOperations[operationIndex];
    ULONG_PTR bitmap = handleRing + HANDLE_RING_BITMAP_OFFSET;
    ULONG doneJumps[2 * HANDLE_EXCLUDED_CALLERS + 3], doneJumpCount = 0;
    ULONG recordJumps[2], recordJumpCount = 0;
    ULONG at = 0, i;

    at = EmitBytes(code, at, kSaveFlagsAndRegisters, sizeof(kSaveFlagsAndRegisters));
    for (i = 0; i < ownCallerCount; i++) {
        at = EmitBytes(code, at, compareReturn, sizeof(compareReturn));
        at = EmitDword(code, at, (ULONG)ownCallers[i]);
        at = EmitJump(code, at, JUMP_IF_EQUAL, &doneJumps[doneJumpCount++]);
    }
    switch (operation->arguments) {
    case HANDLE_ARGUMENT_FIRST:
        at = EmitLoadHandleArgument(code, at, SAVED_FIRST_ARGUMENT);
        at = EmitLockEventTest(code, at, bitmap, &recordJumps[recordJumpCount++]);
        break;
    case HANDLE_ARGUMENT_SECOND:
        at = EmitLoadHandleArgument(code, at, SAVED_SECOND_ARGUMENT);
        at = EmitLockEventTest(code, at, bitmap, &recordJumps[recordJumpCount++]);
        break;
    case HANDLE_ARGUMENT_FIRST_AND_SECOND:
        at = EmitLoadHandleArgument(code, at, SAVED_FIRST_ARGUMENT);
        at = EmitLockEventTest(code, at, bitmap, &recordJumps[recordJumpCount++]);
        at = EmitLoadHandleArgument(code, at, SAVED_SECOND_ARGUMENT);
        at = EmitLockEventTest(code, at, bitmap, &recordJumps[recordJumpCount++]);
        break;
    case HANDLE_ARGUMENT_ARRAY: {
        /* NtWaitForMultipleObjects(count, handles, ...): kernel32 and ntdll
           pass a copy of the handles on their own stack; a count the kernel
           would refuse is not looked into. */
        static const BYTE countAndArray[] = { 0x8B, 0x4C, 0x24, SAVED_FIRST_ARGUMENT,  /* mov ecx, [esp+40] */
                                              0x8B, 0x74, 0x24, SAVED_SECOND_ARGUMENT, /* mov esi, [esp+44] */
                                              0x83, 0xF9, MAXIMUM_WAIT_OBJECTS_ };     /* cmp ecx, 64       */
        static const BYTE anyLeft[]       = { 0x85, 0xC9 };                            /* test ecx, ecx     */
        static const BYTE nextHandle[]    = { 0x8B, 0x16,                              /* mov edx, [esi]    */
                                              0x83, 0xC6, 0x04,                        /* add esi, 4        */
                                              0x49 };                                  /* dec ecx           */
        ULONG loopStart, loopJump;
        at = EmitBytes(code, at, countAndArray, sizeof(countAndArray));
        at = EmitJump(code, at, JUMP_IF_ABOVE, &doneJumps[doneJumpCount++]);
        loopStart = at;
        at = EmitBytes(code, at, anyLeft, sizeof(anyLeft));
        at = EmitJump(code, at, JUMP_IF_EQUAL, &doneJumps[doneJumpCount++]);
        at = EmitBytes(code, at, nextHandle, sizeof(nextHandle));
        at = EmitLockEventTest(code, at, bitmap, &recordJumps[recordJumpCount++]);
        at = EmitJump(code, at, JUMP_ALWAYS, &loopJump);
        PatchJump(code, loopJump, loopStart);
        break;
    }
    }
    at = EmitJump(code, at, JUMP_ALWAYS, &doneJumps[doneJumpCount++]);     /* no lock event named */
    for (i = 0; i < recordJumpCount; i++) PatchJump(code, recordJumps[i], at);
    at = EmitHandleRecord(code, at, ring, handleRing, HANDLE_RECORD_KIND_FIRST + operationIndex);
    for (i = 0; i < doneJumpCount; i++) PatchJump(code, doneJumps[i], at);
    at = EmitBytes(code, at, kRestoreFlagsAndRegisters, sizeof(kRestoreFlagsAndRegisters));
    at = EmitBytes(code, at, site->original, site->movedLength);             /* mov eax, <service> */
    code[at] = JMP_REL32_OPCODE;
    at = EmitDword(code, at + 1, (ULONG)(site->address + site->movedLength - (routineAddress + at + JMP_REL32_BYTES)));
    return at;
}

/* Sets up the recorder in a process (once, at its loader breakpoint). */
static void InstallLockRecorder(TRACED_PROCESS *process)
{
    TRACED_MODULE *ntdll = FindModuleByBase(process, process->ntdllBase);
    ULONG_PTR waitRoutine, acquirePoint, wakeRoutine, ignored, ring, handleRing, codeBase;
    LOCK_PLACE places[LOCK_PLACE_COUNT];
    PATCH_SITE sites[RECORDING_ROUTINES_MAX];
    ULONG siteOperation[RECORDING_ROUTINES_MAX];   /* a stub's index in kHandleOperations */
    ULONG siteCount, site, operation;
    BYTE *code;

    if (ntdll == NULL ||
        !FindPushEdxCall(process, ntdll, "RtlEnterCriticalSection", &waitRoutine, &acquirePoint) ||
        !FindPushEdxCall(process, ntdll, "RtlLeaveCriticalSection", &wakeRoutine, &ignored)) {
        BeginLine(process->processId, TRUE);
        Append("/locks: ntdll's critical-section routines are not laid out as expected; nothing recorded");
        EndLine();
        return;
    }
    places[0].address = waitRoutine;  places[0].kind = LOCK_EVENT_WAIT;    places[0].callerOffset = 8;
    places[1].address = wakeRoutine;  places[1].kind = LOCK_EVENT_WAKE;    places[1].callerOffset = 8;
    places[2].address = acquirePoint; places[2].kind = LOCK_EVENT_ACQUIRE; places[2].callerOffset = 0;
    for (site = 0; site < LOCK_PLACE_COUNT; site++) {
        if (!ReadPatchSite(process, places[site].address, &sites[site])) {
            BeginLine(process->processId, TRUE);
            Append("/locks: unexpected instructions at ");
            AppendAddress(process, places[site].address, TRUE);
            Append("; nothing recorded");
            EndLine();
            return;
        }
        siteOperation[site] = 0;
    }
    /* The system call stubs that take handles (behind a rerouted export, the
       stub its routine calls: SystemCallStubRva). One this ntdll lacks
       (NtSetEventBoostPriority on Windows 2000) is skipped; one that does not
       begin like a stub is left unwatched, and the log says so. */
    siteCount = LOCK_PLACE_COUNT;
    for (operation = 0; operation < HANDLE_OPERATION_COUNT; operation++) {
        ULONG rva = SystemCallStubRva(process, ntdll, kHandleOperations[operation].exportName);
        if (rva == 0) continue;
        if (!ReadPatchSite(process, ntdll->base + rva, &sites[siteCount]) ||
            sites[siteCount].original[0] != MOV_EAX_IMM32_OPCODE) {
            BeginLine(process->processId, TRUE);
            Append("/locks: ");
            Append(kHandleOperations[operation].exportName);
            Append(" does not begin like a system call stub; its calls are not watched");
            EndLine();
            continue;
        }
        siteOperation[siteCount++] = operation;
    }

    /* Fresh committed pages read as zero: both rings start with their
       counters at 0 and no lock event marked. */
    ring = (ULONG_PTR)VirtualAllocEx(process->handle, NULL,
                                     LOCK_RING_HEADER_BYTES + LOCK_RECORDS * sizeof(LOCK_RECORD),
                                     MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
    handleRing = (ULONG_PTR)VirtualAllocEx(process->handle, NULL,
                                           HANDLE_RING_RECORDS_OFFSET + HANDLE_RECORDS * sizeof(HANDLE_RECORD),
                                           MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
    codeBase = (ULONG_PTR)VirtualAllocEx(process->handle, NULL, LOCK_RECORDER_CODE_BYTES,
                                         MEM_COMMIT_ | MEM_RESERVE_, PAGE_EXECUTE_READWRITE_);
    code = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, LOCK_RECORDER_CODE_BYTES);
    if (ring == 0 || handleRing == 0 || codeBase == 0 || code == NULL) {
        if (code != NULL) HeapFree(GetProcessHeap(), 0, code);
        BeginLine(process->processId, TRUE);
        Append("/locks: no memory for the recorder in the process; nothing recorded");
        EndLine();
        return;
    }
    for (site = 0; site < siteCount; site++) {
        BYTE *routineCode = code + site * LOCK_STUB_BYTES;
        ULONG_PTR routineAddress = codeBase + site * LOCK_STUB_BYTES;
        ULONG length;
        if (site < LOCK_PLACE_COUNT) {
            length = BuildRecordingRoutine(routineCode, routineAddress, &places[site], &sites[site],
                                           ring, handleRing);
        } else {
            /* the stub's calls from the critical sections' own wait and
               wake-up routines are not recorded twice */
            ULONG_PTR ownCallers[2 * HANDLE_EXCLUDED_CALLERS];
            ULONG ownCallerCount = FindCallsTo(process, waitRoutine, CS_WAIT_ROUTINE_SCAN_BYTES,
                                               sites[site].address, ownCallers, HANDLE_EXCLUDED_CALLERS);
            ownCallerCount += FindCallsTo(process, wakeRoutine, CS_WAKE_ROUTINE_SCAN_BYTES, sites[site].address,
                                          ownCallers + ownCallerCount, HANDLE_EXCLUDED_CALLERS);
            length = BuildHandleRoutine(routineCode, routineAddress, &sites[site], siteOperation[site],
                                        ring, handleRing, ownCallers, ownCallerCount);
        }
        if (length > LOCK_STUB_BYTES) {                          /* a programming error: say so */
            HeapFree(GetProcessHeap(), 0, code);
            BeginLine(process->processId, TRUE);
            Append("/locks: a recording routine outgrew its room; nothing recorded");
            EndLine();
            return;
        }
    }
    if (!WriteProcessMemory(process->handle, (PVOID)codeBase, code, LOCK_RECORDER_CODE_BYTES, NULL)) {
        HeapFree(GetProcessHeap(), 0, code);
        BeginLine(process->processId, TRUE);
        Append("/locks: could not write the recording routines; nothing recorded");
        EndLine();
        return;
    }
    FlushInstructionCache(process->handle, (LPCVOID)codeBase, LOCK_RECORDER_CODE_BYTES);
    HeapFree(GetProcessHeap(), 0, code);

    /* The jumps, last: the process's one thread is stopped at its loader
       breakpoint, so no thread runs through a place while it changes. */
    for (site = 0; site < siteCount; site++) {
        BYTE jump[LOCK_RELOCATED_BYTES_MAX];
        ULONG_PTR routineAddress = codeBase + site * LOCK_STUB_BYTES;
        ULONG i;
        jump[0] = JMP_REL32_OPCODE;
        EmitDword(jump, 1, (ULONG)(routineAddress - (sites[site].address + JMP_REL32_BYTES)));
        for (i = JMP_REL32_BYTES; i < sites[site].movedLength; i++) jump[i] = NOP_OPCODE;
        if (!WriteProcessMemory(process->handle, (PVOID)sites[site].address, jump, sites[site].movedLength, NULL)) {
            ULONG undo;
            DWORD error = GetLastError();
            for (undo = 0; undo < site; undo++) {
                WriteProcessMemory(process->handle, (PVOID)sites[undo].address, sites[undo].original,
                                   sites[undo].movedLength, NULL);
                FlushInstructionCache(process->handle, (LPCVOID)sites[undo].address, sites[undo].movedLength);
            }
            BeginLine(process->processId, TRUE);
            Append("/locks: could not change ntdll's code (error ");
            AppendDecimal(error);
            Append("); nothing recorded");
            EndLine();
            return;
        }
        FlushInstructionCache(process->handle, (LPCVOID)sites[site].address, sites[site].movedLength);
    }
    process->lockRecorder.ring = ring;
    process->lockRecorder.handleRing = handleRing;
    process->lockRecorder.code = codeBase;
    BeginLine(process->processId, FALSE);
    Append("/locks: recording contended critical sections (wait ");
    AppendAddress(process, waitRoutine, FALSE);
    Append(", wake ");
    AppendAddress(process, wakeRoutine, FALSE);
    Append(", acquire ");
    AppendAddress(process, acquirePoint, FALSE);
    Append(") and other code's calls on their lock events (");
    AppendDecimal(siteCount - LOCK_PLACE_COUNT);
    Append(" system calls watched)");
    EndLine();
}

/* A record's time as LTRACE's elapsed milliseconds: TickCountLow times the
   multiplier, shifted right by 24, is GetTickCount's value on both systems. */
static DWORD RecordElapsedMilliseconds(ULONG tick)
{
    ULONG multiplier = *(volatile ULONG *)USER_SHARED_TICK_MULTIPLIER;
    unsigned __int64 product = (unsigned __int64)tick * multiplier;
    return (DWORD)(product >> 24) - g_startTick;
}

/* "+123.456" seconds since LTRACE started. */
static void AppendRecordTime(ULONG tick)
{
    DWORD elapsed = RecordElapsedMilliseconds(tick);
    AppendChar('+');
    AppendDecimal(elapsed / 1000);
    AppendChar('.');
    AppendChar((char)('0' + elapsed / 100 % 10));
    AppendChar((char)('0' + elapsed / 10 % 10));
    AppendChar((char)('0' + elapsed % 10));
}

/* "t1234" and, when the program named the thread, its name. */
static void AppendThreadReference(TRACED_PROCESS *process, ULONG threadId)
{
    TRACED_THREAD *thread = FindThread(process, threadId);
    AppendChar('t');
    AppendDecimal(threadId);
    if (thread != NULL && thread->name[0] != 0) {
        Append(" \"");
        AppendAnsi(thread->name, -1);
        AppendChar('"');
    }
}

/* A ring of the process as it is now, read once per report: its record
   counter and its records. NULL when there is no memory for the copy. */
static void *ReadRingCopy(TRACED_PROCESS *process, ULONG_PTR ring, ULONG recordsOffset, ULONG recordBytes,
                          ULONG *recordCount)
{
    void *copy = HeapAlloc(GetProcessHeap(), 0, recordBytes);
    if (copy == NULL) return NULL;
    if (!ReadRemote(process->handle, ring, recordCount, sizeof(*recordCount)) ||
        !ReadRemote(process->handle, ring + recordsOffset, copy, recordBytes))
        *recordCount = 0;
    return copy;
}

/* One line of a section's history: a record of either ring. */
typedef struct {
    ULONG                sequence;
    const LOCK_RECORD   *lockRecord;              /* one of the two                     */
    const HANDLE_RECORD *handleRecord;
} HISTORY_ENTRY;

static void WriteLockRecordLine(TRACED_PROCESS *process, const LOCK_RECORD *record, ULONG_PTR section,
                                BOOL isKey)
{
    BeginContinuationLine(isKey);
    Append("  ");
    AppendRecordTime(record->tick);
    AppendChar(' ');
    AppendThreadReference(process, record->threadId);
    Append(record->kind == LOCK_EVENT_WAIT ? " starts waiting" :
           record->kind == LOCK_EVENT_WAKE ? " releases it to a waiter" :
           record->kind == LOCK_EVENT_ACQUIRE ? " gets it after waiting" : " (damaged record)");
    if (record->section != section) {
        /* another critical section with the same lock event: a copy of
           this one, or one used after its deletion */
        Append(" -- critical section 0x");
        AppendHex(record->section, 8);
        Append(", with the same lock event,");
    }
    Append(" (lock count ");
    if (record->lockCount < 0) { AppendChar('-'); AppendDecimal((ULONG)-record->lockCount); }
    else AppendDecimal((ULONG)record->lockCount);
    Append(", owner ");
    if (record->owner != 0) { AppendChar('t'); AppendDecimal(record->owner); } else Append("none");
    Append(", recursion ");
    AppendDecimal(record->recursion);
    Append(", event 0x");
    AppendHex(record->semaphore, 4);
    Append(") from ");
    AppendAddress(process, record->caller, TRUE);
    EndLine();
}

/* A call of other code on the lock event: who, what, the stub's caller, and
   the words of the caller's stack that point into loaded modules (the
   likely callers above it -- or code pointers passed as arguments). */
#define HANDLE_RECORD_STACK_MODULES_SHOWN  4
static void WriteHandleRecordLine(TRACED_PROCESS *process, const HANDLE_RECORD *record, BOOL isKey)
{
    ULONG operation = record->kind - HANDLE_RECORD_KIND_FIRST, word, shown = 0;
    BeginContinuationLine(isKey);
    Append("  ");
    AppendRecordTime(record->tick);
    AppendChar(' ');
    AppendThreadReference(process, record->threadId);
    if (operation >= HANDLE_OPERATION_COUNT || record->stackWords > HANDLE_RECORD_STACK_WORDS) {
        Append(" (damaged record)");
        EndLine();
        return;
    }
    AppendChar(' ');
    Append(kHandleOperations[operation].meaning);
    Append(" (");
    Append(kHandleOperations[operation].exportName);
    Append(" of 0x");
    AppendHex(record->handle, 4);
    AppendChar(')');
    if (record->stackWords > 0) {
        Append(" from ");
        AppendAddress(process, record->stack[0], TRUE);
    }
    for (word = 1; word < record->stackWords && shown < HANDLE_RECORD_STACK_MODULES_SHOWN; word++) {
        if (FindModuleContaining(process, record->stack[word]) == NULL) continue;
        Append(shown == 0 ? "; on the stack: " : ", ");
        AppendAddress(process, record->stack[word], FALSE);
        shown++;
    }
    EndLine();
}

/* The history of one critical section that keeps a thread waiting: its
   contended operations, those of any other section with the same lock event,
   and every other call made on that event -- oldest first, in the order they
   were recorded. The rings are read once per process report. */
static void WriteLockHistory(TRACED_PROCESS *process, ULONG_PTR section, ULONG_PTR lockEvent, BOOL isKey)
{
    LOCK_RECORDER *recorder = &process->lockRecorder;
    HISTORY_ENTRY entries[LOCK_HISTORY_EVENTS + HANDLE_HISTORY_EVENTS];
    ULONG lockFound = 0, handleFound = 0, lockTotal = 0, handleTotal = 0;
    ULONG lockAvailable, handleAvailable, scan, count, i, j;

    if (recorder->ring == 0) return;
    if (recorder->copy == NULL) {
        recorder->copy = (LOCK_RECORD *)ReadRingCopy(process, recorder->ring, LOCK_RING_HEADER_BYTES,
                                                     LOCK_RECORDS * sizeof(LOCK_RECORD), &recorder->copyCount);
        if (recorder->copy == NULL) return;
    }
    if (recorder->handleRing != 0 && recorder->handleCopy == NULL)
        recorder->handleCopy = (HANDLE_RECORD *)ReadRingCopy(process, recorder->handleRing,
                                                             HANDLE_RING_RECORDS_OFFSET,
                                                             HANDLE_RECORDS * sizeof(HANDLE_RECORD),
                                                             &recorder->handleCopyCount);

    /* Newest first, as far back as each ring reaches. */
    lockAvailable = recorder->copyCount < LOCK_RECORDS ? recorder->copyCount : LOCK_RECORDS;
    for (scan = 0; scan < lockAvailable; scan++) {
        const LOCK_RECORD *record = &recorder->copy[(recorder->copyCount - 1 - scan) & (LOCK_RECORDS - 1)];
        if (record->section != section && (lockEvent == 0 || record->semaphore != lockEvent)) continue;
        lockTotal++;
        if (lockFound < LOCK_HISTORY_EVENTS) {
            entries[lockFound].sequence = record->sequence;
            entries[lockFound].lockRecord = record;
            entries[lockFound].handleRecord = NULL;
            lockFound++;
        }
    }
    count = lockFound;
    handleAvailable = 0;
    if (recorder->handleCopy != NULL && lockEvent != 0) {
        handleAvailable = recorder->handleCopyCount < HANDLE_RECORDS ? recorder->handleCopyCount : HANDLE_RECORDS;
        for (scan = 0; scan < handleAvailable; scan++) {
            const HANDLE_RECORD *record =
                &recorder->handleCopy[(recorder->handleCopyCount - 1 - scan) & (HANDLE_RECORDS - 1)];
            if (record->handle != lockEvent) continue;
            handleTotal++;
            if (handleFound < HANDLE_HISTORY_EVENTS) {
                entries[count].sequence = record->sequence;
                entries[count].lockRecord = NULL;
                entries[count].handleRecord = record;
                count++;
                handleFound++;
            }
        }
    }
    if (count == 0) return;
    /* Oldest first (insertion sort: a few dozen entries). */
    for (i = 1; i < count; i++) {
        HISTORY_ENTRY entry = entries[i];
        for (j = i; j > 0 && entries[j - 1].sequence > entry.sequence; j--) entries[j] = entries[j - 1];
        entries[j] = entry;
    }
    BeginContinuationLine(isKey);
    Append("its history: the last ");
    AppendDecimal(lockFound);
    Append(" of ");
    AppendDecimal(lockTotal);
    Append(" contended operations in the process's last ");
    AppendDecimal(lockAvailable);
    Append(" records");
    if (recorder->handleCopy != NULL) {
        Append(", the last ");
        AppendDecimal(handleFound);
        Append(" of ");
        AppendDecimal(handleTotal);
        Append(" other calls on its lock event in the last ");
        AppendDecimal(handleAvailable);
        Append(" calls on lock events");
    }
    AppendChar(':');
    EndLine();
    for (i = 0; i < count; i++) {
        if (recorder->haveSequenceAtStates && entries[i].sequence >= recorder->sequenceAtStates &&
            (i == 0 || entries[i - 1].sequence < recorder->sequenceAtStates)) {
            BeginContinuationLine(isKey);
            Append("  (the threads' kernel states were read here: what follows happened while LTRACE stopped them)");
            EndLine();
        }
        if (entries[i].lockRecord != NULL) WriteLockRecordLine(process, entries[i].lockRecord, section, isKey);
        else WriteHandleRecordLine(process, entries[i].handleRecord, isKey);
    }
}

/* The ring copies of one report are dropped once the report is written: the
   next report reads the rings as they are then. */
static void ReleaseLockRingCopy(TRACED_PROCESS *process)
{
    if (process->lockRecorder.copy != NULL) {
        HeapFree(GetProcessHeap(), 0, process->lockRecorder.copy);
        process->lockRecorder.copy = NULL;
        process->lockRecorder.copyCount = 0;
    }
    if (process->lockRecorder.handleCopy != NULL) {
        HeapFree(GetProcessHeap(), 0, process->lockRecorder.handleCopy);
        process->lockRecorder.handleCopy = NULL;
        process->lockRecorder.handleCopyCount = 0;
    }
}

static BOOL WriteCriticalSectionWait(TRACED_PROCESS *process, const TRACE_CONTEXT *context, BOOL isKey)
{
    TRACED_MODULE *module = FindModuleContaining(process, context->Eip);
    ULONG_PTR candidate = 0, returnAddress = 0, waitedHandle = 0;
    ULONG fields[CRITICAL_SECTION_READ_BYTES / sizeof(ULONG)];
    ULONG owner, lockCount, recursion, enterRva;

    /* the wait is a system call in ntdll ... */
    if (module == NULL || process->ntdllBase == 0 || module->base != process->ntdllBase) return FALSE;
    /* ... made by RtlpWaitForCriticalSection, called from RtlEnterCriticalSection */
    if (!ReadRemote(process->handle, context->Ebp + 4, &returnAddress, sizeof(returnAddress))) return FALSE;
    enterRva = RemoteExportRva(process, module, "RtlEnterCriticalSection");
    if (enterRva == 0 || returnAddress <= module->base + enterRva ||
        returnAddress >= module->base + enterRva + ENTER_CRITICAL_SECTION_WAIT_CALL_WINDOW)
        return FALSE;
    {
        ULONG_PTR candidates[4];
        ULONG index;
        candidates[0] = context->Esi;
        candidates[1] = context->Ebx;
        candidates[2] = context->Edi;
        candidates[3] = 0;
        ReadRemote(process->handle, context->Ebp + 8, &candidates[3], sizeof(candidates[3]));
        for (index = 0; index < 4 && candidate == 0; index++) {
            ULONG_PTR debugInfo = 0, backPointer = 0;
            if (candidates[index] == 0 ||
                !ReadRemote(process->handle, candidates[index], &debugInfo, sizeof(debugInfo)) || debugInfo == 0 ||
                !ReadRemote(process->handle, debugInfo + CRITICAL_SECTION_DEBUG_BACK_POINTER_OFFSET, &backPointer,
                            sizeof(backPointer)))
                continue;
            if (backPointer == candidates[index]) candidate = candidates[index];
        }
    }
    if (candidate == 0 || !ReadRemote(process->handle, candidate, fields, sizeof(fields))) return FALSE;
    lockCount = fields[CRITICAL_SECTION_LOCK_COUNT_OFFSET / sizeof(ULONG)];
    recursion = fields[CRITICAL_SECTION_RECURSION_OFFSET / sizeof(ULONG)];
    owner = fields[CRITICAL_SECTION_OWNER_OFFSET / sizeof(ULONG)];
    /* a critical section: its lock count says it is taken (-1 when free),
       its owner is a thread of this process or none at all -- the latter a
       lock nobody holds that still makes its waiters wait */
    if ((LONG)lockCount < 0 || (owner != 0 && FindThread(process, owner) == NULL)) return FALSE;
    BeginContinuationLine(isKey);
    Append("waits for critical section 0x");
    AppendHex(candidate, 8);
    if (owner != 0) {
        Append(" held by t");
        AppendDecimal(owner);
    } else {
        Append(" held by no thread");
    }
    Append(" (lock count ");
    AppendDecimal(lockCount);
    Append(", recursion ");
    AppendDecimal(recursion);
    Append(", semaphore 0x");
    AppendHex(fields[CRITICAL_SECTION_SEMAPHORE_OFFSET / sizeof(ULONG)], 8);
    Append(")");
    EndLine();

    /* The lock event itself: a section nobody holds keeps its waiters only if
       the wake-up its last owner gave went elsewhere. */
    if (fields[CRITICAL_SECTION_SEMAPHORE_OFFSET / sizeof(ULONG)] != 0) {
        BeginContinuationLine(isKey);
        Append("lock event 0x");
        AppendHex(fields[CRITICAL_SECTION_SEMAPHORE_OFFSET / sizeof(ULONG)], 8);
        Append(": ");
        AppendWaitObjectDescription(process, fields[CRITICAL_SECTION_SEMAPHORE_OFFSET / sizeof(ULONG)]);
        EndLine();
    }
    /* /locks: how the section got here, and who else used its lock event. */
    WriteLockHistory(process, candidate, fields[CRITICAL_SECTION_SEMAPHORE_OFFSET / sizeof(ULONG)], isKey);
    /* The handle the wait system call was given, when it is another. */
    if (ReadWaitedHandle(process, context, &waitedHandle) &&
        waitedHandle != fields[CRITICAL_SECTION_SEMAPHORE_OFFSET / sizeof(ULONG)]) {
        BeginContinuationLine(isKey);
        Append("the wait itself is on handle 0x");
        AppendHex(waitedHandle, 8);
        Append(": ");
        AppendWaitObjectDescription(process, waitedHandle);
        EndLine();
    }
    return TRUE;
}

/* Registers, the frame-pointer chain, and the return addresses on the stack. */
static void WriteStackReport(TRACED_PROCESS *process, DWORD threadId, BOOL isKey)
{
    TRACED_THREAD *thread = FindThread(process, threadId);
    TRACE_CONTEXT context;
    ULONG_PTR stackBase = 0, stackLimit = 0, frame, cursor;
    ULONG depth, hits;
    ULONG_PTR *window;

    if (thread == NULL) return;
    context.ContextFlags = CONTEXT_I386_CONTROL | CONTEXT_I386_INTEGER;
    if (!GetThreadContext(thread->handle, &context)) {
        BeginContinuationLine(isKey);
        Append("(thread context unavailable, error ");
        AppendDecimal(GetLastError());
        AppendChar(')');
        EndLine();
        return;
    }
    ReadRemote(process->handle, thread->teb + TEB_STACK_BASE_OFFSET, &stackBase, sizeof(stackBase));
    ReadRemote(process->handle, thread->teb + TEB_STACK_LIMIT_OFFSET, &stackLimit, sizeof(stackLimit));

    BeginContinuationLine(isKey);
    Append("eax="); AppendHex(context.Eax, 8); Append(" ebx="); AppendHex(context.Ebx, 8);
    Append(" ecx="); AppendHex(context.Ecx, 8); Append(" edx="); AppendHex(context.Edx, 8);
    Append(" esi="); AppendHex(context.Esi, 8); Append(" edi="); AppendHex(context.Edi, 8);
    EndLine();
    BeginContinuationLine(isKey);
    Append("eip="); AppendHex(context.Eip, 8); Append(" esp="); AppendHex(context.Esp, 8);
    Append(" ebp="); AppendHex(context.Ebp, 8); Append(" stack ");
    AppendHex(stackLimit, 8); AppendChar('-'); AppendHex(stackBase, 8);
    Append(" eip at ");
    AppendAddress(process, context.Eip, TRUE);
    EndLine();

    /* What the thread waits for: a critical section (with its lock event),
       the objects of a multiple-object wait, or the object of a single one. */
    if (!WriteCriticalSectionWait(process, &context, isKey) &&
        !WriteMultipleObjectWait(process, &context, isKey)) {
        ULONG_PTR waitedHandle = 0;
        if (ReadWaitedHandle(process, &context, &waitedHandle)) {
            BeginContinuationLine(isKey);
            Append("waits on handle 0x");
            AppendHex(waitedHandle, 8);
            Append(": ");
            AppendWaitObjectDescription(process, waitedHandle);
            EndLine();
        }
    }

    /* The frame-pointer chain: [ebp] = caller's ebp, [ebp+4] = return address. */
    frame = context.Ebp;
    for (depth = 0; depth < FRAME_CHAIN_DEPTH; depth++) {
        ULONG_PTR link[2];
        if (frame < stackLimit || frame + 8 > stackBase || (frame & 3) != 0 ||
            !ReadRemote(process->handle, frame, link, sizeof(link)) || link[1] == 0)
            break;
        BeginContinuationLine(isKey);
        Append("frame ");
        AppendDecimal(depth);
        Append(": ");
        AppendAddress(process, link[1], TRUE);
        EndLine();
        if (link[0] <= frame) break;
        frame = link[0];
    }

    /* Return addresses found anywhere in the top of the stack (code built
       without frame pointers does not appear in the chain above). */
    window = (ULONG_PTR *)HeapAlloc(GetProcessHeap(), 0, STACK_SCAN_BYTES);
    if (window == NULL) return;
    cursor = context.Esp & ~(ULONG_PTR)3;
    if (stackBase > cursor) {
        ULONG span = (ULONG)(stackBase - cursor);
        ULONG i;
        if (span > STACK_SCAN_BYTES) span = STACK_SCAN_BYTES;
        span &= ~3UL;
        if (ReadRemote(process->handle, cursor, window, span)) {
            for (i = 0, hits = 0; i < span / 4 && hits < STACK_SCAN_HITS; i++) {
                TRACED_MODULE *module = FindModuleContaining(process, window[i]);
                if (module == NULL || !FollowsCallInstruction(process->handle, window[i])) continue;
                BeginContinuationLine(isKey);
                Append("stack [esp+0x");
                AppendHex(i * 4, 4);
                Append("] ");
                AppendAddress(process, window[i], TRUE);
                EndLine();
                hits++;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, window);
}

/* The SetThreadName convention (exception 0x406D1388 carrying a
   THREADNAME_INFO { dwType = 0x1000, szName, dwThreadID, dwFlags }): keep the
   name with the thread it names -- the raising thread when dwThreadID is -1 --
   so that the time-limit reports can say which of a program's threads each
   one is ("MediaPDecoder #2", "Chrome_ChildThread", ...). Programs name every
   thread they create, so the exception is raised far more often than it is
   written to the log; the name is kept every time. */
static void RecordThreadName(TRACED_PROCESS *process, const TRACE_DEBUG_EVENT *event)
{
    const TRACE_EXCEPTION_RECORD *record = &event->u.Exception.ExceptionRecord;
    TRACED_THREAD *thread;
    DWORD namedThreadId;

    if (record->NumberParameters < 3 || record->ExceptionInformation[0] != 0x1000) return;
    namedThreadId = record->ExceptionInformation[2] == (ULONG_PTR)-1 ? event->dwThreadId
                                                                      : (DWORD)record->ExceptionInformation[2];
    thread = FindThread(process, namedThreadId);
    if (thread == NULL ||
        ReadRemoteString(process->handle, record->ExceptionInformation[1], FALSE, thread->name,
                         sizeof(thread->name)) == 0)
        return;
}

/* EXCEPTION_DEBUG_EVENT: record it and decide how the system continues. */
static DWORD OnException(TRACED_PROCESS *process, const TRACE_DEBUG_EVENT *event)
{
    const TRACE_EXCEPTION_RECORD *record = &event->u.Exception.ExceptionRecord;
    BOOL firstChance = event->u.Exception.dwFirstChance != 0;
    ULONG_PTR address = (ULONG_PTR)record->ExceptionAddress;
    const char *name = ExceptionName(record->ExceptionCode);
    ULONG occurrence;
    BOOL isKey;

    if (process == NULL) return DBG_EXCEPTION_NOT_HANDLED;

    /* The loader's breakpoint: once per process, raised only because the
       process is being debugged, after its static imports are loaded. */
    if (record->ExceptionCode == STATUS_BREAKPOINT_ && !process->reachedLoaderBreakpoint) {
        process->reachedLoaderBreakpoint = TRUE;
        BeginLine(process->processId, TRUE);
        Append("loader breakpoint: static imports loaded (");
        AppendDecimal(process->moduleCount);
        Append(" modules)");
        EndLine();
        if (g_recordLockHistory) InstallLockRecorder(process);
        return DBG_CONTINUE;
    }

    if (firstChance) process->firstChanceExceptions++; else process->secondChanceExceptions++;
    if (record->ExceptionCode == MSVC_THREAD_NAME_EXCEPTION) RecordThreadName(process, event);
    occurrence = CountOccurrence(process, record->ExceptionCode, address);
    if (firstChance && occurrence > REPEATS_WRITTEN_IN_FULL) {
        /* Seen enough of this one; it is counted for the summary. */
    } else {
        isKey = !firstChance || !IsRoutineException(record->ExceptionCode);
        BeginLine(process->processId, isKey);
        AppendChar('t');
        AppendDecimal(event->dwThreadId);
        Append(firstChance ? " exception " : " UNHANDLED exception ");
        AppendHex(record->ExceptionCode, 8);
        if (name != NULL) { AppendChar(' '); Append(name); }
        Append(" at ");
        AppendAddress(process, address, TRUE);
        AppendExceptionDetails(process, record);
        if (occurrence == REPEATS_WRITTEN_IN_FULL && firstChance)
            Append(" [further repeats only counted]");
        EndLine();
        if (!firstChance || (occurrence == 1 && DeservesStackReport(record->ExceptionCode))) {
            WriteStackReport(process, event->dwThreadId, isKey);
            ReleaseLockRingCopy(process);
        }
    }

    /* A breakpoint inside ntdll after the loader's: the heap manager (or
       another debugger-only check) stopping because a debugger is present.
       Without a debugger the process would carry on, so it does here. */
    if (record->ExceptionCode == STATUS_BREAKPOINT_ && firstChance && process->ntdllBase != 0 &&
        address >= process->ntdllBase && address - process->ntdllBase < process->ntdllSize) {
        BeginLine(process->processId, TRUE);
        Append("ntdll breakpoint (a debugger-only check, typically a damaged heap block): continuing");
        EndLine();
        return DBG_CONTINUE;
    }
    return DBG_EXCEPTION_NOT_HANDLED;
}

/*===========================================================================
  The other debug events.
===========================================================================*/
static void OnCreateProcess(const TRACE_DEBUG_EVENT *event)
{
    const TRACE_CREATE_PROCESS_DEBUG_INFO *info = &event->u.CreateProcessInfo;
    TRACED_PROCESS *process = AddProcess(event->dwProcessId, info->hProcess);
    if (info->hFile != NULL && info->hFile != INVALID_HANDLE_VALUE) CloseHandle(info->hFile);
    g_runningProcesses++;
    if (process == NULL) {
        BeginLine(event->dwProcessId, TRUE);
        Append("process start (not traced in detail: process table full)");
        EndLine();
        return;
    }
    AddThread(process, event->dwThreadId, info->hThread, (ULONG_PTR)info->lpThreadLocalBase);
    RecordProcessImage(process, (ULONG_PTR)info->lpBaseOfImage);
}

static void OnLoadDll(TRACED_PROCESS *process, const TRACE_DEBUG_EVENT *event)
{
    const TRACE_LOAD_DLL_DEBUG_INFO *info = &event->u.LoadDll;
    ULONG_PTR base = (ULONG_PTR)info->lpBaseOfDll, namePointer = 0;
    WCHAR path[MAX_PATH];
    char ansiPath[MAX_PATH];
    ULONG size;
    TRACED_MODULE *module;
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };

    if (info->hFile != NULL && info->hFile != INVALID_HANDLE_VALUE) CloseHandle(info->hFile);
    if (process == NULL) return;
    process->dllLoads++;
    path[0] = 0;
    /* lpImageName is the address of a pointer (the loader's
       TEB.ArbitraryUserPointer) to the path being mapped. */
    if (info->lpImageName != NULL &&
        ReadRemote(process->handle, (ULONG_PTR)info->lpImageName, &namePointer, sizeof(namePointer)) &&
        namePointer != 0) {
        if (info->fUnicode) {
            ReadRemoteString(process->handle, namePointer, TRUE, path, MAX_PATH);
        } else if (ReadRemoteString(process->handle, namePointer, FALSE, ansiPath, MAX_PATH) != 0) {
            int converted = MultiByteToWideChar(CP_ACP, 0, ansiPath, -1, path, MAX_PATH);
            if (converted <= 0) path[0] = 0;
        }
    }
    if (path[0] == 0 && !ReadRemoteExportName(process->handle, base, path, MAX_PATH)) {
        static const WCHAR unnamed[] = { '(','u','n','n','a','m','e','d',')', 0 };
        int i;
        for (i = 0; unnamed[i] != 0; i++) path[i] = unnamed[i];
        path[i] = 0;
    }
    size = ReadRemoteImageSize(process->handle, base);
    module = AddModule(process, base, size, path);
    if (module != NULL && process->ntdllBase == 0 && SameTextIgnoringAsciiCase(module->name, ntdllName)) {
        process->ntdllBase = base;
        process->ntdllSize = size;
    }
    BeginLine(process->processId, FALSE);
    Append("load 0x");
    AppendHex(base, 8);
    Append(" size 0x");
    AppendHex(size, size > 0x00FFFFFFUL ? 8 : 6);     /* six digits, eight for an image past 16 MB */
    AppendChar(' ');
    AppendWide(path, -1);
    EndLine();
}

static void OnUnloadDll(TRACED_PROCESS *process, const TRACE_DEBUG_EVENT *event)
{
    TRACED_MODULE *module = FindModuleByBase(process, (ULONG_PTR)event->u.UnloadDll.lpBaseOfDll);
    if (process == NULL) return;
    BeginLine(process->processId, FALSE);
    Append("unload 0x");
    AppendHex((ULONG_PTR)event->u.UnloadDll.lpBaseOfDll, 8);
    if (module != NULL) {
        AppendChar(' ');
        AppendWide(module->name, -1);
        RemoveModule(process, module);
    }
    EndLine();
}

static void OnDebugString(TRACED_PROCESS *process, const TRACE_DEBUG_EVENT *event)
{
    const TRACE_OUTPUT_DEBUG_STRING_INFO *info = &event->u.DebugString;
    union { char ansi[TEXT_READ_CHARS]; WCHAR wide[TEXT_READ_CHARS]; } text;
    ULONG length;

    if (process == NULL) return;
    process->debugStrings++;
    if (++g_debugStringLines > MAX_DEBUG_STRING_LINES) {
        if (g_debugStringLines == MAX_DEBUG_STRING_LINES + 1) {
            BeginLine(process->processId, TRUE);
            Append("debug output: limit reached, further strings only counted");
            EndLine();
        }
        return;
    }
    length = ReadRemoteString(process->handle, (ULONG_PTR)info->lpDebugStringData, info->fUnicode != 0,
                              &text, TEXT_READ_CHARS);
    if (info->fUnicode) {
        while (length > 0 && (text.wide[length - 1] == '\n' || text.wide[length - 1] == '\r')) length--;
    } else {
        while (length > 0 && (text.ansi[length - 1] == '\n' || text.ansi[length - 1] == '\r')) length--;
    }
    BeginLine(process->processId, FALSE);
    AppendChar('t');
    AppendDecimal(event->dwThreadId);
    Append(" debug output: ");
    if (info->fUnicode) AppendWide(text.wide, (int)length); else AppendAnsi(text.ansi, (int)length);
    EndLine();
}

/* What an exit code means, for the codes a failed start leaves behind. */
static const char *ExitCodeMeaning(DWORD code)
{
    switch (code) {
    case STATUS_DLL_NOT_FOUND_:        return "a DLL it imports was not found";
    case STATUS_ORDINAL_NOT_FOUND_:    return "an imported ordinal was not found";
    case STATUS_ENTRYPOINT_NOT_FOUND_: return "an imported function was not found";
    case STATUS_DLL_INIT_FAILED_:      return "a DLL's initialisation failed";
    case STATUS_INVALID_IMAGE_FORMAT_: return "an image is not valid for this system";
    case STATUS_ACCESS_VIOLATION_:     return "ended by an access violation";
    case STATUS_STACK_OVERFLOW_:       return "ended by a stack overflow";
    case STATUS_STACK_BUFFER_OVERRUN_: return "ended by its own stack check (/GS)";
    case MSVC_CPP_EXCEPTION:           return "ended by an uncaught C++ exception";
    case DELAYLOAD_MODULE_NOT_FOUND:   return "ended by a failed delay-load (DLL)";
    case DELAYLOAD_PROC_NOT_FOUND:     return "ended by a failed delay-load (function)";
    default:                           return ExceptionName(code);
    }
}

static void OnExitProcess(TRACED_PROCESS *process, const TRACE_DEBUG_EVENT *event)
{
    DWORD exitCode = event->u.ExitProcess.dwExitCode;
    const char *meaning = ExitCodeMeaning(exitCode);

    if (g_runningProcesses > 0) g_runningProcesses--;
    if (event->dwProcessId == g_rootProcessId) g_rootExitCode = exitCode;
    BeginLine(event->dwProcessId, TRUE);
    Append("process exit, code 0x");
    AppendHex(exitCode, 8);
    Append(" (");
    AppendDecimal(exitCode);
    AppendChar(')');
    if (meaning != NULL) { Append(": "); Append(meaning); }
    if (process != NULL) {
        if (!process->reachedLoaderBreakpoint) Append(" -- before the loader breakpoint");
        Append(", ");
        AppendDecimal((GetTickCount() - process->startTick) / 1000);
        Append(" s after it started");
        process->running = FALSE;
        process->exitCode = exitCode;
    }
    EndLine();
}

/*===========================================================================
  At the time limit: where every thread of the processes still running is.
  All threads of a process are suspended first and resumed only after the
  last report, so the reports show one consistent moment: a lock that looks
  free with threads still queued on it really is in that state, not merely
  being handed from one thread to the next while LTRACE looked. Each report
  gives the thread's registers, what it waits for, its frame chain, the
  return addresses on its stack and the processor time it has used (a thread
  that has used far more than the others is the one that runs or spins). The
  lines go to the log file only; the serial port keeps its short form.
===========================================================================*/

/* Processor time a thread has used, in milliseconds (user, kernel). FILETIME
   counts 100 ns units; the high part is ignored, which is exact up to about
   seven minutes of processor time -- far beyond any traced run's threads. */
#define FILETIME_UNITS_PER_MILLISECOND 10000UL
static void WriteThreadTimes(HANDLE thread)
{
    FILETIME creation, exit, kernel, user;
    if (!GetThreadTimes(thread, &creation, &exit, &kernel, &user)) return;
    BeginContinuationLine(FALSE);
    Append("processor time: user ");
    AppendDecimal(user.dwLowDateTime / FILETIME_UNITS_PER_MILLISECOND);
    Append(" ms, kernel ");
    AppendDecimal(kernel.dwLowDateTime / FILETIME_UNITS_PER_MILLISECOND);
    Append(" ms");
    EndLine();
}

/* What the kernel says of each thread just before LTRACE freezes the
   process (SystemProcessInformation, class 5, the same layout on Windows
   2000 and XP): its scheduling state and wait reason, its priority, and how
   often it has been switched to. A thread that waits for an object is
   "waiting (UserRequest)"; one that an object has released but that has not
   run since is "ready" -- or "transition" while its kernel stack is still
   swapped out -- so a report can tell a lost wake-up from a wake-up still
   on its way; one suspended by a program shows "waiting (Suspended)". */
#define SYSTEM_PROCESS_INFORMATION_CLASS   5
#define STATUS_INFO_LENGTH_MISMATCH_      ((NTSTATUS)0xC0000004L)
#define PROCESS_ENTRY_NEXT_OFFSET          0x00  /* bytes to the next process entry, 0: last */
#define PROCESS_ENTRY_THREAD_COUNT_OFFSET  0x04
#define PROCESS_ENTRY_PROCESS_ID_OFFSET    0x44
#define PROCESS_ENTRY_THREADS_OFFSET       0xB8  /* the thread entries follow           */
#define THREAD_ENTRY_BYTES                 0x40
#define THREAD_ENTRY_THREAD_ID_OFFSET      0x24  /* ClientId.UniqueThread               */
#define THREAD_ENTRY_PRIORITY_OFFSET       0x28
#define THREAD_ENTRY_BASE_PRIORITY_OFFSET  0x2C
#define THREAD_ENTRY_SWITCHES_OFFSET       0x30
#define THREAD_ENTRY_STATE_OFFSET          0x34
#define THREAD_ENTRY_WAIT_REASON_OFFSET    0x38
#define PROCESS_LIST_FIRST_BYTES           0x20000
#define PROCESS_LIST_MOST_BYTES            0x1000000

typedef struct {
    DWORD threadId;
    ULONG state, waitReason, contextSwitches;
    LONG  priority, basePriority;
} KERNEL_THREAD_STATE;

/* The kernel's thread entries of one process, copied into states[]; the
   number copied. */
static ULONG ReadKernelThreadStates(DWORD processId, KERNEL_THREAD_STATE *states, ULONG capacity)
{
    ULONG bytes = PROCESS_LIST_FIRST_BYTES, copied = 0;
    BYTE *list = NULL;
    NTSTATUS status;

    if (g_NtQuerySystemInformation == NULL) return 0;
    for (;;) {
        list = (BYTE *)HeapAlloc(GetProcessHeap(), 0, bytes);
        if (list == NULL) return 0;
        status = g_NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION_CLASS, list, bytes, NULL);
        if (status != STATUS_INFO_LENGTH_MISMATCH_ || bytes >= PROCESS_LIST_MOST_BYTES) break;
        HeapFree(GetProcessHeap(), 0, list);
        bytes *= 2;
    }
    if (status >= 0) {
        BYTE *entry = list;
        for (;;) {
            if (*(DWORD *)(entry + PROCESS_ENTRY_PROCESS_ID_OFFSET) == processId) {
                ULONG threads = *(ULONG *)(entry + PROCESS_ENTRY_THREAD_COUNT_OFFSET), i;
                for (i = 0; i < threads && copied < capacity; i++) {
                    BYTE *thread = entry + PROCESS_ENTRY_THREADS_OFFSET + i * THREAD_ENTRY_BYTES;
                    states[copied].threadId = *(DWORD *)(thread + THREAD_ENTRY_THREAD_ID_OFFSET);
                    states[copied].priority = *(LONG *)(thread + THREAD_ENTRY_PRIORITY_OFFSET);
                    states[copied].basePriority = *(LONG *)(thread + THREAD_ENTRY_BASE_PRIORITY_OFFSET);
                    states[copied].contextSwitches = *(ULONG *)(thread + THREAD_ENTRY_SWITCHES_OFFSET);
                    states[copied].state = *(ULONG *)(thread + THREAD_ENTRY_STATE_OFFSET);
                    states[copied].waitReason = *(ULONG *)(thread + THREAD_ENTRY_WAIT_REASON_OFFSET);
                    copied++;
                }
                break;
            }
            if (*(ULONG *)(entry + PROCESS_ENTRY_NEXT_OFFSET) == 0) break;
            entry += *(ULONG *)(entry + PROCESS_ENTRY_NEXT_OFFSET);
        }
    }
    HeapFree(GetProcessHeap(), 0, list);
    return copied;
}

/* KTHREAD_STATE and KWAIT_REASON names (the values are the same on Windows
   2000 and XP for every name printed here). */
static const char *ThreadStateName(ULONG state)
{
    static const char *const names[] = { "initialized", "ready", "running", "standby", "terminated",
                                         "waiting", "transition" };
    return state < sizeof(names) / sizeof(names[0]) ? names[state] : "unknown";
}

static const char *WaitReasonName(ULONG reason)
{
    static const char *const names[] = {
        "Executive", "FreePage", "PageIn", "PoolAllocation", "DelayExecution", "Suspended",
        "UserRequest", "WrExecutive", "WrFreePage", "WrPageIn", "WrPoolAllocation",
        "WrDelayExecution", "WrSuspended", "WrUserRequest", "WrEventPair", "WrQueue",
        "WrLpcReceive", "WrLpcReply", "WrVirtualMemory", "WrPageOut", "WrRendezvous" };
    return reason < sizeof(names) / sizeof(names[0]) ? names[reason] : "other";
}

static void WriteKernelThreadState(const KERNEL_THREAD_STATE *states, ULONG count, DWORD threadId,
                                   DWORD suspendCount)
{
    ULONG i;
    for (i = 0; i < count && states[i].threadId != threadId; i++) { }
    BeginContinuationLine(FALSE);
    Append("kernel: ");
    if (i == count) {
        Append("(not in the system's process list)");
    } else {
        Append(ThreadStateName(states[i].state));
        if (states[i].state == 5) {                    /* waiting: why */
            Append(" (");
            Append(WaitReasonName(states[i].waitReason));
            AppendChar(')');
        }
        Append(", priority ");
        AppendDecimal((ULONG)states[i].priority);
        Append(" (base ");
        AppendDecimal((ULONG)states[i].basePriority);
        Append("), ");
        AppendDecimal(states[i].contextSwitches);
        Append(" context switches");
    }
    if (suspendCount != (DWORD)-1 && suspendCount != 0) {
        Append(", suspended ");
        AppendDecimal(suspendCount);
        Append(" time(s) by the program");
    }
    EndLine();
}

static void WriteThreadSnapshots(void)
{
    ULONG processIndex, threadIndex, kernelStateCount;
    DWORD previousSuspendCounts[MAX_THREADS_PER_PROCESS];
    KERNEL_THREAD_STATE *kernelStates = (KERNEL_THREAD_STATE *)HeapAlloc(
        GetProcessHeap(), 0, MAX_THREADS_PER_PROCESS * sizeof(KERNEL_THREAD_STATE));
    for (processIndex = 0; processIndex < MAX_TRACED_PROCESSES; processIndex++) {
        TRACED_PROCESS *process = g_processes[processIndex];
        if (process == NULL || !process->running) continue;
        kernelStateCount = kernelStates != NULL
                           ? ReadKernelThreadStates(process->processId, kernelStates, MAX_THREADS_PER_PROCESS)
                           : 0;
        /* /locks: the threads run on until they are stopped below, so a
           section's history may go on past the moment of their kernel
           states; the sequence counter read now marks that moment. */
        process->lockRecorder.haveSequenceAtStates =
            process->lockRecorder.ring != 0 &&
            ReadRemote(process->handle, process->lockRecorder.ring + LOCK_RING_SEQUENCE_OFFSET,
                       &process->lockRecorder.sequenceAtStates, sizeof(process->lockRecorder.sequenceAtStates));
        for (threadIndex = 0; threadIndex < process->threadCount; threadIndex++)
            previousSuspendCounts[threadIndex] = SuspendThread(process->threads[threadIndex].handle);
        for (threadIndex = 0; threadIndex < process->threadCount; threadIndex++) {
            TRACED_THREAD *thread = &process->threads[threadIndex];
            BeginLine(process->processId, FALSE);
            AppendChar('t');
            AppendDecimal(thread->threadId);
            if (thread->name[0] != 0) {
                Append(" \"");
                AppendAnsi(thread->name, -1);
                AppendChar('"');
            }
            Append(" at the time limit:");
            EndLine();
            WriteStackReport(process, thread->threadId, FALSE);
            WriteThreadTimes(thread->handle);
            if (kernelStates != NULL)
                WriteKernelThreadState(kernelStates, kernelStateCount, thread->threadId,
                                       previousSuspendCounts[threadIndex]);
        }
        ReleaseLockRingCopy(process);
        for (threadIndex = 0; threadIndex < process->threadCount; threadIndex++)
            if (previousSuspendCounts[threadIndex] != (DWORD)-1)
                ResumeThread(process->threads[threadIndex].handle);
    }
    if (kernelStates != NULL) HeapFree(GetProcessHeap(), 0, kernelStates);
}

/*===========================================================================
  The summary, one line per traced process.
===========================================================================*/
static void WriteSummary(BOOL timeLimitReached)
{
    ULONG i;
    BeginLine(0, TRUE);
    Append(timeLimitReached ? "summary (time limit reached; the processes still running end with LTRACE):"
                            : "summary (every traced process has ended):");
    EndLine();
    for (i = 0; i < MAX_TRACED_PROCESSES; i++) {
        TRACED_PROCESS *process = g_processes[i];
        if (process == NULL) continue;
        BeginContinuationLine(TRUE);
        AppendChar('p');
        AppendDecimal(process->processId);
        AppendChar(' ');
        if (process->imageName[0] != 0) AppendWide(process->imageName, -1); else Append("(unnamed)");
        if (process->running) {
            Append(": running");
        } else {
            Append(": exit 0x");
            AppendHex(process->exitCode, 8);
        }
        Append(process->reachedLoaderBreakpoint ? ", loaded" : ", NOT past the loader");
        Append(", ");
        AppendDecimal(process->dllLoads);
        Append(" DLL loads, ");
        AppendDecimal(process->firstChanceExceptions);
        Append(" first-chance and ");
        AppendDecimal(process->secondChanceExceptions);
        Append(" unhandled exceptions, ");
        AppendDecimal(process->debugStrings);
        Append(" debug strings");
        EndLine();
    }
    for (i = 0; i < g_repeatCount; i++) {
        if (g_repeats[i].count > REPEATS_WRITTEN_IN_FULL) {
            TRACED_PROCESS *process = (TRACED_PROCESS *)g_repeats[i].process;
            BeginContinuationLine(FALSE);
            AppendChar('p');
            AppendDecimal(g_repeats[i].processId);
            Append(" exception ");
            AppendHex(g_repeats[i].code, 8);
            Append(" at ");
            if (process != NULL && process->running) AppendAddress(process, g_repeats[i].address, FALSE);
            else { Append("0x"); AppendHex(g_repeats[i].address, 8); }
            Append(" seen ");
            AppendDecimal(g_repeats[i].count);
            Append(" times");
            EndLine();
        }
    }
}

/*===========================================================================
  Command line.
===========================================================================*/
typedef struct {
    WCHAR  logPath[MAX_PATH];
    ULONG  timeLimitMilliseconds;            /* 0: no limit                        */
    BOOL   startInOwnDirectory;
    LPWSTR programCommandLine;               /* the rest of LTRACE's command line */
} TRACE_OPTIONS;

static LPWSTR SkipSpaces(LPWSTR text)
{
    while (*text == ' ' || *text == '\t') text++;
    return text;
}

/* Copy one (possibly quoted) token; return the text after it. */
static LPWSTR TakeToken(LPWSTR text, WCHAR *token, ULONG capacity)
{
    ULONG length = 0;
    BOOL quoted = (*text == '"');
    if (quoted) text++;
    while (*text != 0 && (quoted ? *text != '"' : (*text != ' ' && *text != '\t'))) {
        if (length + 1 < capacity) token[length++] = *text;
        text++;
    }
    if (quoted && *text == '"') text++;
    token[length] = 0;
    return text;
}

static BOOL ParseOptions(TRACE_OPTIONS *options)
{
    static const WCHAR defaultLog[] = { 'L','T','R','A','C','E','.','L','O','G', 0 };
    static const WCHAR optionLog[] = { '/','l','o','g', 0 };
    static const WCHAR optionMinutes[] = { '/','m','i','n','u','t','e','s', 0 };
    static const WCHAR optionSeconds[] = { '/','s','e','c','o','n','d','s', 0 };
    static const WCHAR optionHere[] = { '/','h','e','r','e', 0 };
    static const WCHAR optionSerial[] = { '/','s','e','r','i','a','l', 0 };
    static const WCHAR optionLocks[] = { '/','l','o','c','k','s', 0 };
    static const WCHAR serialAll[] = { 'a','l','l', 0 };
    static const WCHAR serialKey[] = { 'k','e','y', 0 };
    static const WCHAR serialNone[] = { 'n','o','n','e', 0 };
    WCHAR token[MAX_PATH];
    LPWSTR cursor = GetCommandLineW();
    ULONG i;

    for (i = 0; defaultLog[i] != 0; i++) options->logPath[i] = defaultLog[i];
    options->logPath[i] = 0;
    options->timeLimitMilliseconds = 0;
    options->startInOwnDirectory = FALSE;

    cursor = TakeToken(SkipSpaces(cursor), token, MAX_PATH);      /* LTRACE itself */
    for (;;) {
        cursor = SkipSpaces(cursor);
        if (*cursor != '/') break;
        cursor = TakeToken(cursor, token, MAX_PATH);
        if (SameTextIgnoringAsciiCase(token, optionLog)) {
            cursor = TakeToken(SkipSpaces(cursor), options->logPath, MAX_PATH);
        } else if (SameTextIgnoringAsciiCase(token, optionMinutes) ||
                   SameTextIgnoringAsciiCase(token, optionSeconds)) {
            ULONG unitMilliseconds = SameTextIgnoringAsciiCase(token, optionMinutes) ? 60000UL : 1000UL;
            ULONG count = 0;
            cursor = TakeToken(SkipSpaces(cursor), token, MAX_PATH);
            for (i = 0; token[i] >= '0' && token[i] <= '9'; i++)
                count = count * 10 + (token[i] - '0');
            options->timeLimitMilliseconds = count * unitMilliseconds;
        } else if (SameTextIgnoringAsciiCase(token, optionHere)) {
            options->startInOwnDirectory = TRUE;
        } else if (SameTextIgnoringAsciiCase(token, optionLocks)) {
            g_recordLockHistory = TRUE;
        } else if (SameTextIgnoringAsciiCase(token, optionSerial)) {
            cursor = TakeToken(SkipSpaces(cursor), token, MAX_PATH);
            if (SameTextIgnoringAsciiCase(token, serialAll)) g_serialMode = SERIAL_ALL;
            else if (SameTextIgnoringAsciiCase(token, serialKey)) g_serialMode = SERIAL_KEY;
            else if (SameTextIgnoringAsciiCase(token, serialNone)) g_serialMode = SERIAL_NONE;
            else return FALSE;
        } else {
            return FALSE;
        }
    }
    options->programCommandLine = cursor;
    return *cursor != 0;
}

/* The folder of the program named first in its command line, or FALSE when
   it is named without one (then the current directory is inherited). */
static BOOL ProgramFolder(LPWSTR programCommandLine, WCHAR *folder, ULONG capacity)
{
    WCHAR program[MAX_PATH];
    ULONG length, lastSeparator = 0, i;
    BOOL haveSeparator = FALSE;
    TakeToken(programCommandLine, program, MAX_PATH);
    for (length = 0; program[length] != 0; length++) {
        if (program[length] == '\\' || program[length] == '/') { lastSeparator = length; haveSeparator = TRUE; }
    }
    if (!haveSeparator || lastSeparator + 2 > capacity) return FALSE;
    /* Keep the separator after a drive ("E:\"), drop it otherwise ("E:\steam"). */
    if (lastSeparator == 2 && program[1] == ':') lastSeparator = 3;
    for (i = 0; i < lastSeparator; i++) folder[i] = program[i];
    folder[lastSeparator] = 0;
    return TRUE;
}

/*===========================================================================
  Entry point.
===========================================================================*/
static void WriteHeader(const TRACE_OPTIONS *options)
{
    TRACE_OSVERSIONINFOW version;
    SYSTEMTIME now;

    BeginLine(0, TRUE);
    Append("LTRACE started ");
    GetLocalTime(&now);
    AppendDecimal(now.wYear); AppendChar('-');
    AppendChar((char)('0' + now.wMonth / 10)); AppendChar((char)('0' + now.wMonth % 10)); AppendChar('-');
    AppendChar((char)('0' + now.wDay / 10)); AppendChar((char)('0' + now.wDay % 10)); AppendChar(' ');
    AppendChar((char)('0' + now.wHour / 10)); AppendChar((char)('0' + now.wHour % 10)); AppendChar(':');
    AppendChar((char)('0' + now.wMinute / 10)); AppendChar((char)('0' + now.wMinute % 10)); AppendChar(':');
    AppendChar((char)('0' + now.wSecond / 10)); AppendChar((char)('0' + now.wSecond % 10));
    version.dwOSVersionInfoSize = sizeof(version);
    if (GetVersionExW(&version)) {
        Append(" on Windows ");
        AppendDecimal(version.dwMajorVersion); AppendChar('.');
        AppendDecimal(version.dwMinorVersion); AppendChar('.');
        AppendDecimal(version.dwBuildNumber);
        if (version.szCSDVersion[0] != 0) { AppendChar(' '); AppendWide(version.szCSDVersion, -1); }
    }
    EndLine();
    BeginLine(0, TRUE);
    Append("program: ");
    AppendWide(options->programCommandLine, -1);
    if (options->timeLimitMilliseconds != 0) {
        Append(" (for ");
        if (options->timeLimitMilliseconds % 60000UL == 0) {
            AppendDecimal(options->timeLimitMilliseconds / 60000UL);
            Append(" min)");
        } else {
            AppendDecimal(options->timeLimitMilliseconds / 1000UL);
            Append(" s)");
        }
    }
    EndLine();
}

void __stdcall start(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    TRACE_OPTIONS options;
    TRACE_STARTUPINFOW startup;
    TRACE_PROCESS_INFORMATION created;
    TRACE_DEBUG_EVENT event;
    WCHAR folder[MAX_PATH];
    BOOL haveFolder, timeLimitReached = FALSE;
    ULONG i;
    BYTE *clear;

    if (!ParseOptions(&options)) {
        static const char usage[] =
            "usage: LTRACE [/log <file>] [/minutes <n> | /seconds <n>] [/here] [/locks] [/serial all|key|none] <program> [arguments]\r\n";
        DWORD written;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), usage, sizeof(usage) - 1, &written, NULL);
        ExitProcess(2);
    }
    /* user32 first, as every launcher has it (Explorer, cmd.exe, any GUI
       program): user32's start-up loads the AppInit_DLLs, and on Windows 2000
       + ExWrapper that is ExCompat, which gives this process Windows XP's
       launch gate -- without it Windows 2000's kernel32 refuses to start any
       program built for Windows XP (subsystem version 5.1) with
       ERROR_BAD_EXE_FORMAT. On Windows XP it changes nothing. */
    {
        static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
        LoadLibraryW(user32Name);
    }
    g_NtQueryInformationProcess = (PFN_NtQueryInformationProcess)
        GetProcAddress(GetModuleHandleW(ntdllName), "NtQueryInformationProcess");
    g_NtQueryObject = (PFN_NtQueryObject)GetProcAddress(GetModuleHandleW(ntdllName), "NtQueryObject");
    g_NtQuerySystemInformation = (PFN_NtQuerySystemInformation)
        GetProcAddress(GetModuleHandleW(ntdllName), "NtQuerySystemInformation");
    g_NtQueryEvent = (PFN_NtQueryEvent)GetProcAddress(GetModuleHandleW(ntdllName), "NtQueryEvent");
    g_logFile = CreateFileW(options.logPath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    g_startTick = GetTickCount();
    WriteHeader(&options);

    clear = (BYTE *)&startup;
    for (i = 0; i < sizeof(startup); i++) clear[i] = 0;
    startup.cb = sizeof(startup);
    haveFolder = !options.startInOwnDirectory && ProgramFolder(options.programCommandLine, folder, MAX_PATH);
    if (!CreateProcessW(NULL, options.programCommandLine, NULL, NULL, FALSE, DEBUG_PROCESS, NULL,
                        haveFolder ? folder : NULL, &startup, &created)) {
        DWORD error = GetLastError();
        BeginLine(0, TRUE);
        Append("could not start the program: error ");
        AppendDecimal(error);
        if (error == ERROR_BAD_EXE_FORMAT_)
            Append(" (not a valid Win32 application for this system: the subsystem-version launch gate refused it)");
        EndLine();
        ExitProcess(3);
    }
    g_rootProcessId = created.dwProcessId;
    /* The debug events carry their own process and thread handles; these two
       are not needed. */
    CloseHandle(created.hThread);
    CloseHandle(created.hProcess);

    for (;;) {
        DWORD continueStatus = DBG_CONTINUE;
        TRACED_PROCESS *process;

        if (options.timeLimitMilliseconds != 0 && GetTickCount() - g_startTick >= options.timeLimitMilliseconds) {
            timeLimitReached = TRUE;            /* checked on every event too: a steady
                                                   stream of them would otherwise never let
                                                   the wait below time out */
            break;
        }
        if (!WaitForDebugEvent(&event, WAIT_SLICE_MS)) continue;
        process = FindProcess(event.dwProcessId);
        switch (event.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            OnCreateProcess(&event);
            break;
        case CREATE_THREAD_DEBUG_EVENT:
            AddThread(process, event.dwThreadId, event.u.CreateThread.hThread,
                      (ULONG_PTR)event.u.CreateThread.lpThreadLocalBase);
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            RemoveThread(process, event.dwThreadId);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            OnLoadDll(process, &event);
            break;
        case UNLOAD_DLL_DEBUG_EVENT:
            OnUnloadDll(process, &event);
            break;
        case OUTPUT_DEBUG_STRING_EVENT:
            OnDebugString(process, &event);
            break;
        case EXCEPTION_DEBUG_EVENT:
            continueStatus = OnException(process, &event);
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            OnExitProcess(process, &event);
            break;
        case RIP_EVENT:
            BeginLine(event.dwProcessId, TRUE);
            Append("RIP event: error ");
            AppendDecimal(event.u.RipInfo.dwError);
            EndLine();
            break;
        default:
            break;
        }
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, continueStatus);
        if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT && g_runningProcesses == 0)
            break;
    }

    if (timeLimitReached) WriteThreadSnapshots();
    WriteSummary(timeLimitReached);
    if (g_logFile != INVALID_HANDLE_VALUE) CloseHandle(g_logFile);
    ExitProcess(g_rootExitCode);
}
