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
      LTRACE [/log <file>] [/minutes <n>] [/here] [/serial all|key|none]
             <program> [arguments...]

    /log <file>    where the full trace goes (default: LTRACE.LOG in the
                   current directory), as UTF-8 text.
    /minutes <n>   stop after n minutes (default 0: run until every traced
                   process has ended). Windows ends the traced processes
                   together with their debugger, so a time-limited trace
                   ends the program as well.
    /here          start the program in LTRACE's own current directory
                   instead of the program's folder (the folder is what a
                   shortcut's "Start in" normally gives a program).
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
      stack report of every thread of theirs -- what a program that hangs
      or idles is waiting for (log file only);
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
  TRUE.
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

typedef struct {
    DWORD     threadId;
    HANDLE    handle;                         /* owned by the debug subsystem */
    ULONG_PTR teb;
} TRACED_THREAD;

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
} TRACED_PROCESS;

typedef struct {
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
static TRACED_PROCESS *FindProcess(DWORD processId)
{
    ULONG i;
    for (i = 0; i < MAX_TRACED_PROCESSES; i++)
        if (g_processes[i] != NULL && g_processes[i]->processId == processId)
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
   one. A full table counts every new key as a first sighting. */
static ULONG CountOccurrence(DWORD processId, DWORD code, ULONG_PTR address)
{
    ULONG i;
    for (i = 0; i < g_repeatCount; i++) {
        REPEAT_ENTRY *entry = &g_repeats[i];
        if (entry->processId == processId && entry->code == code && entry->address == address)
            return ++entry->count;
    }
    if (g_repeatCount < REPEAT_TABLE_SIZE) {
        g_repeats[g_repeatCount].processId = processId;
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
        return DBG_CONTINUE;
    }

    if (firstChance) process->firstChanceExceptions++; else process->secondChanceExceptions++;
    occurrence = CountOccurrence(process->processId, record->ExceptionCode, address);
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
        if (!firstChance || (occurrence == 1 && DeservesStackReport(record->ExceptionCode)))
            WriteStackReport(process, event->dwThreadId, isKey);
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
    AppendHex(size, 6);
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
  Each thread is suspended for its report (its registers, frame chain and the
  return addresses on its stack) and resumed; the lines go to the log file
  only, the serial port keeps its short form.
===========================================================================*/
static void WriteThreadSnapshots(void)
{
    ULONG processIndex, threadIndex;
    for (processIndex = 0; processIndex < MAX_TRACED_PROCESSES; processIndex++) {
        TRACED_PROCESS *process = g_processes[processIndex];
        if (process == NULL || !process->running) continue;
        for (threadIndex = 0; threadIndex < process->threadCount; threadIndex++) {
            TRACED_THREAD *thread = &process->threads[threadIndex];
            DWORD previousSuspendCount = SuspendThread(thread->handle);
            BeginLine(process->processId, FALSE);
            AppendChar('t');
            AppendDecimal(thread->threadId);
            Append(" at the time limit:");
            EndLine();
            WriteStackReport(process, thread->threadId, FALSE);
            if (previousSuspendCount != (DWORD)-1) ResumeThread(thread->handle);
        }
    }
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
            TRACED_PROCESS *process = FindProcess(g_repeats[i].processId);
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
    ULONG  minutes;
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
    static const WCHAR optionHere[] = { '/','h','e','r','e', 0 };
    static const WCHAR optionSerial[] = { '/','s','e','r','i','a','l', 0 };
    static const WCHAR serialAll[] = { 'a','l','l', 0 };
    static const WCHAR serialKey[] = { 'k','e','y', 0 };
    static const WCHAR serialNone[] = { 'n','o','n','e', 0 };
    WCHAR token[MAX_PATH];
    LPWSTR cursor = GetCommandLineW();
    ULONG i;

    for (i = 0; defaultLog[i] != 0; i++) options->logPath[i] = defaultLog[i];
    options->logPath[i] = 0;
    options->minutes = 0;
    options->startInOwnDirectory = FALSE;

    cursor = TakeToken(SkipSpaces(cursor), token, MAX_PATH);      /* LTRACE itself */
    for (;;) {
        cursor = SkipSpaces(cursor);
        if (*cursor != '/') break;
        cursor = TakeToken(cursor, token, MAX_PATH);
        if (SameTextIgnoringAsciiCase(token, optionLog)) {
            cursor = TakeToken(SkipSpaces(cursor), options->logPath, MAX_PATH);
        } else if (SameTextIgnoringAsciiCase(token, optionMinutes)) {
            cursor = TakeToken(SkipSpaces(cursor), token, MAX_PATH);
            options->minutes = 0;
            for (i = 0; token[i] >= '0' && token[i] <= '9'; i++)
                options->minutes = options->minutes * 10 + (token[i] - '0');
        } else if (SameTextIgnoringAsciiCase(token, optionHere)) {
            options->startInOwnDirectory = TRUE;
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
    if (options->minutes != 0) { Append(" (for "); AppendDecimal(options->minutes); Append(" min)"); }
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
            "usage: LTRACE [/log <file>] [/minutes <n>] [/here] [/serial all|key|none] <program> [arguments]\r\n";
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

        if (!WaitForDebugEvent(&event, WAIT_SLICE_MS)) {
            if (options.minutes != 0 && GetTickCount() - g_startTick >= options.minutes * 60000UL) {
                timeLimitReached = TRUE;
                break;
            }
            continue;
        }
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
