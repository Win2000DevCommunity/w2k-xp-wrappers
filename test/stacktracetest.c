/*===========================================================================
  stacktracetest.c -- STACKBT.EXE: on-target test of RtlCaptureStackBackTrace
                      and RtlWalkFrameChain as Windows XP's ntdll gives them
                      (modules/exntdll/exntdll_stacktrace.c), through
                      kernel32 (CaptureStackBackTrace) and through ntdll.

  Windows XP (ntdll 5.1.2600.5512): a walk of the frame-pointer chain that
  never leaves the thread's stack -- it stops at a frame that is not above the
  last one or not inside the stack (storing that frame's return address
  first), at a return address on the stack and at one outside every loaded
  module -- and RtlCaptureStackBackTrace over it: its own frame skipped, 0
  when FramesToSkip + FramesToCapture + 1 reaches 64, the hash stored only
  when BackTraceHash is not NULL. Windows 2000's ntdll writes the hash
  through a NULL BackTraceHash, and Supermium 150 died on Windows 2000 in the
  frame walk ExWrapper had before, which followed a broken chain out of the
  stack.

  Each check runs in a child process (this program started again with the
  check's name), so a check that faults is reported with the child's exit
  code instead of ending the test:
    known-chain-k32      a chain of three functions with frame pointers:
                         CaptureStackBackTrace's first three frames are the
                         return addresses into each of them (kernel32)
    known-chain-ntdll    the same through ntdll's RtlCaptureStackBackTrace
    null-hash-k32        BackTraceHash NULL: frames returned, no fault
    null-hash-ntdll      the same through ntdll (Windows 2000's own faults)
    hash                 the hash is the sum of the frames returned
    skip                 FramesToSkip 1: the trace of FramesToSkip 0 less its
                         first frame
    limit                FramesToSkip + FramesToCapture + 1 = 64: 0; 63: frames
    broken-chain         a frame whose saved frame pointer is 0xBAADF00D: its
                         return address is the last frame returned, no fault
    return-on-stack      a frame whose return address lies on the stack: the
                         walk ends before it
    return-outside-modules  a frame whose return address is private memory:
                         the walk ends before it
    walk-frame-chain     ntdll's RtlWalkFrameChain directly: its first frame is
                         the return address into its caller
  "STACKBT: RESULT pass=<n> fail=<m>" ends the output (exit code: failures).
  Console and COM1.
===========================================================================*/
#include "excore.h"

typedef WORD  (WINAPI *PFN_CaptureStackBackTrace)(ULONG framesToSkip, ULONG framesToCapture, PVOID *backTrace,
                                                  ULONG *backTraceHash);
typedef ULONG (WINAPI *PFN_WalkFrameChain)(PVOID *callers, ULONG count, ULONG flags);

typedef struct {
    DWORD cb; LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD  wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError;
} STARTUP_INFO_W;
typedef struct {
    HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId;
} PROCESS_INFO;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    STARTUP_INFO_W *, PROCESS_INFO *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) UINT    WINAPI SetErrorMode(UINT);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);

#define CHECK_PASSED            0
#define CHECK_FAILED            1
#define CHECK_NOT_AVAILABLE     2          /* the function is missing */
#define CHILD_TIMEOUT_MS        60000
#define CHILD_TIMED_OUT         0xFFFFFFFDUL  /* reported when a child had to be ended */
#define CHILD_NOT_STARTED       0xFFFFFFFEUL
#define SEM_FAILCRITICALERRORS_ 0x0001
#define SEM_NOGPFAULTERRORBOX_  0x0002     /* a fault ends the child at once, its code the exit code */
#define CREATE_NO_WINDOW_       0x08000000UL
#define MEM_COMMIT_RESERVE      0x00003000UL
#define PAGE_EXECUTE_READWRITE_ 0x40UL
#define TRACE_CAPACITY          64
#define BROKEN_FRAME_POINTER    0xBAADF00DUL
#define CODE_SPAN_BYTES         0x200      /* a call site lies this close after a function's start */

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    char text[11];
    int k;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (k = 0; k < 8; k++) text[9 - k] = hexDigits[(value >> (4 * k)) & 0xF];
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12]; int k = 11;
    text[k] = 0;
    do { text[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Emit(text + k);
}

/*---------------------------------------------------------------------------
  The functions under test.
---------------------------------------------------------------------------*/
static PFN_CaptureStackBackTrace g_kernel32Capture, g_ntdllCapture;
static PFN_WalkFrameChain        g_ntdllWalk;

static void FindFunctions(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    g_kernel32Capture = (PFN_CaptureStackBackTrace)GetProcAddress(GetModuleHandleW(kernel32Name),
                                                                  "RtlCaptureStackBackTrace");
    g_ntdllCapture = (PFN_CaptureStackBackTrace)GetProcAddress(GetModuleHandleW(ntdllName),
                                                               "RtlCaptureStackBackTrace");
    g_ntdllWalk = (PFN_WalkFrameChain)GetProcAddress(GetModuleHandleW(ntdllName), "RtlWalkFrameChain");
}

static BOOL AddressAfter(PVOID address, PVOID functionStart)
{
    ULONG_PTR value = (ULONG_PTR)address, start = (ULONG_PTR)functionStart;
    return value > start && value < start + CODE_SPAN_BYTES;
}

/*---------------------------------------------------------------------------
  known-chain: Level1 -> Level2 -> Level3 -> the capture. The first frame is
  the return address into Level3 (right after its call), the second Level3's
  return address into Level2, the third Level2's into Level1.
---------------------------------------------------------------------------*/
typedef struct {
    PFN_CaptureStackBackTrace capture;
    PVOID trace[TRACE_CAPACITY];
    WORD  count;
    PVOID level3ReturnAddress;               /* into Level2 */
    PVOID level2ReturnAddress;               /* into Level1 */
} KNOWN_CHAIN;

__attribute__((noinline)) static void Level3(KNOWN_CHAIN *chain)
{
    chain->level3ReturnAddress = __builtin_return_address(0);
    chain->count = chain->capture(0, 16, chain->trace, NULL);
    __asm__ volatile ("" ::: "memory");      /* keep the call where it is */
}

__attribute__((noinline)) static void Level2(KNOWN_CHAIN *chain)
{
    chain->level2ReturnAddress = __builtin_return_address(0);
    Level3(chain);
    __asm__ volatile ("" ::: "memory");
}

__attribute__((noinline)) static void Level1(KNOWN_CHAIN *chain)
{
    Level2(chain);
    __asm__ volatile ("" ::: "memory");
}

static int CheckKnownChain(PFN_CaptureStackBackTrace capture)
{
    static KNOWN_CHAIN chain;
    if (capture == NULL) return CHECK_NOT_AVAILABLE;
    chain.capture = capture;
    Level1(&chain);
    return chain.count >= 3 && AddressAfter(chain.trace[0], (PVOID)Level3) &&
           chain.trace[1] == chain.level3ReturnAddress && chain.trace[2] == chain.level2ReturnAddress
           ? CHECK_PASSED : CHECK_FAILED;
}

static int CheckNullHash(PFN_CaptureStackBackTrace capture)
{
    PVOID trace[TRACE_CAPACITY];
    if (capture == NULL) return CHECK_NOT_AVAILABLE;
    return capture(0, 8, trace, NULL) > 0 ? CHECK_PASSED : CHECK_FAILED;
}

static int CheckHash(void)
{
    PVOID trace[TRACE_CAPACITY];
    ULONG hash = 0x12345678, sum = 0;
    WORD count, index;
    if (g_kernel32Capture == NULL) return CHECK_NOT_AVAILABLE;
    count = g_kernel32Capture(0, 8, trace, &hash);
    for (index = 0; index < count; index++) sum += (ULONG)(ULONG_PTR)trace[index];
    return count > 0 && hash == sum ? CHECK_PASSED : CHECK_FAILED;
}

__attribute__((noinline)) static int CheckSkip(void)
{
    PVOID unskipped[TRACE_CAPACITY], skipped[TRACE_CAPACITY];
    WORD unskippedCount, skippedCount, index;
    if (g_kernel32Capture == NULL) return CHECK_NOT_AVAILABLE;
    unskippedCount = g_kernel32Capture(0, 8, unskipped, NULL);
    skippedCount = g_kernel32Capture(1, 7, skipped, NULL);
    if (unskippedCount < 2 || skippedCount != unskippedCount - 1) return CHECK_FAILED;
    /* unskipped[0] is the return address into this function (one call site),
       every frame after it is the same in both: skipped[i] = unskipped[i + 1]. */
    for (index = 0; index < skippedCount; index++)
        if (skipped[index] != unskipped[index + 1]) return CHECK_FAILED;
    return CHECK_PASSED;
}

static int CheckLimit(void)
{
    PVOID trace[TRACE_CAPACITY];
    if (g_kernel32Capture == NULL) return CHECK_NOT_AVAILABLE;
    if (g_kernel32Capture(10, 53, trace, NULL) != 0) return CHECK_FAILED;      /* 10 + 53 + 1 = 64 */
    return g_kernel32Capture(0, 62, trace, NULL) > 0 ? CHECK_PASSED : CHECK_FAILED;   /* 63 */
}

/*---------------------------------------------------------------------------
  A capture made with EBP pointing at a hand-made frame record: { saved frame
  pointer, return address }. The capture's own frames lead to it.
---------------------------------------------------------------------------*/
static WORD CaptureThroughFrameRecord(ULONG_PTR savedFramePointer, ULONG_PTR returnAddress, PVOID *trace)
{
    WORD count;
    PFN_CaptureStackBackTrace capture = g_kernel32Capture;
    __asm__ volatile (
        "pushl %%ebp\n\t"                    /* the real frame pointer */
        "pushl %[returnAddress]\n\t"         /* the record: return address ... */
        "pushl %[savedFramePointer]\n\t"     /* ... and saved frame pointer */
        "movl %%esp, %%ebp\n\t"
        "pushl $0\n\t"                       /* BackTraceHash */
        "pushl %[trace]\n\t"                 /* BackTrace */
        "pushl $16\n\t"                      /* FramesToCapture */
        "pushl $0\n\t"                       /* FramesToSkip */
        "call *%[capture]\n\t"               /* stdcall: pops its 4 arguments */
        "addl $8, %%esp\n\t"                 /* the record */
        "popl %%ebp\n\t"
        : "=a"(count)
        : [returnAddress] "r"(returnAddress), [savedFramePointer] "r"(savedFramePointer),
          [trace] "r"(trace), [capture] "r"(capture)
        : "ecx", "edx", "memory");
    return count;
}

static int CheckBrokenChain(void)
{
    PVOID trace[TRACE_CAPACITY];
    WORD count;
    if (g_kernel32Capture == NULL) return CHECK_NOT_AVAILABLE;
    /* The record's return address: code of this program; its saved frame
       pointer: the fill value of an uninitialised heap block. */
    count = CaptureThroughFrameRecord(BROKEN_FRAME_POINTER, (ULONG_PTR)CheckHash + 1, trace);
    return count >= 2 && trace[count - 1] == (PVOID)((ULONG_PTR)CheckHash + 1) ? CHECK_PASSED : CHECK_FAILED;
}

static int CheckReturnOnStack(void)
{
    PVOID trace[TRACE_CAPACITY];
    ULONG_PTR stackAddress = (ULONG_PTR)trace + 0x40;   /* above the walk's start: inside the walked stack */
    WORD count;
    if (g_kernel32Capture == NULL) return CHECK_NOT_AVAILABLE;
    count = CaptureThroughFrameRecord(BROKEN_FRAME_POINTER, stackAddress, trace);
    return count >= 1 && trace[count - 1] != (PVOID)stackAddress ? CHECK_PASSED : CHECK_FAILED;
}

static int CheckReturnOutsideModules(void)
{
    PVOID trace[TRACE_CAPACITY];
    UCHAR *privateMemory = (UCHAR *)VirtualAlloc((PVOID)0x60000000, 0x1000, MEM_COMMIT_RESERVE,
                                                 PAGE_EXECUTE_READWRITE_);
    WORD count;
    if (g_kernel32Capture == NULL) return CHECK_NOT_AVAILABLE;
    if (privateMemory == NULL)
        privateMemory = (UCHAR *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE_);
    if (privateMemory == NULL) return CHECK_FAILED;
    count = CaptureThroughFrameRecord(BROKEN_FRAME_POINTER, (ULONG_PTR)privateMemory + 0x10, trace);
    return count >= 1 && trace[count - 1] != (PVOID)(privateMemory + 0x10) ? CHECK_PASSED : CHECK_FAILED;
}

__attribute__((noinline)) static int CheckWalkFrameChain(void)
{
    PVOID trace[TRACE_CAPACITY];
    ULONG count;
    if (g_ntdllWalk == NULL) return CHECK_NOT_AVAILABLE;
    count = g_ntdllWalk(trace, 8, 0);
    __asm__ volatile ("" ::: "memory");
    return count >= 2 && AddressAfter(trace[0], (PVOID)CheckWalkFrameChain) ? CHECK_PASSED : CHECK_FAILED;
}

/*---------------------------------------------------------------------------
  The checks, run each in a child process.
---------------------------------------------------------------------------*/
typedef struct {
    const char *name;
    int (*run)(void);
} CHECK;

static int RunKnownChainK32(void)   { return CheckKnownChain(g_kernel32Capture); }
static int RunKnownChainNtdll(void) { return CheckKnownChain(g_ntdllCapture); }
static int RunNullHashK32(void)     { return CheckNullHash(g_kernel32Capture); }
static int RunNullHashNtdll(void)   { return CheckNullHash(g_ntdllCapture); }

static const CHECK g_checks[] = {
    { "known-chain-k32", RunKnownChainK32 }, { "known-chain-ntdll", RunKnownChainNtdll },
    { "null-hash-k32", RunNullHashK32 },     { "null-hash-ntdll", RunNullHashNtdll },
    { "hash", CheckHash },                   { "skip", CheckSkip },
    { "limit", CheckLimit },                 { "broken-chain", CheckBrokenChain },
    { "return-on-stack", CheckReturnOnStack },
    { "return-outside-modules", CheckReturnOutsideModules },
    { "walk-frame-chain", CheckWalkFrameChain },
};
#define CHECK_COUNT (sizeof(g_checks) / sizeof(g_checks[0]))

/* The command line's last argument (the check a child runs), or NULL. */
static const WCHAR *ChildCheckName(void)
{
    const WCHAR *line = GetCommandLineW(), *last = NULL;
    BOOL quoted = FALSE;
    for (; *line; line++) {
        if (*line == '"') quoted = !quoted;
        else if (*line == ' ' && !quoted && line[1] != ' ' && line[1] != 0) last = line + 1;
    }
    return last;
}

static BOOL SameName(const WCHAR *wide, const char *narrow)
{
    while (*narrow && *wide == (WCHAR)*narrow) { wide++; narrow++; }
    return *narrow == 0 && (*wide == 0 || *wide == ' ');
}

static DWORD RunChild(const WCHAR *programPath, const char *checkName)
{
    static WCHAR commandLine[600];
    STARTUP_INFO_W startup;
    PROCESS_INFO process;
    DWORD exitCode = 0xFFFFFFFFUL, length = 0, i;
    BYTE *clear = (BYTE *)&startup;
    for (i = 0; i < sizeof(startup); i++) clear[i] = 0;
    startup.cb = sizeof(startup);
    commandLine[length++] = '"';
    for (i = 0; programPath[i] && length < 560; i++) commandLine[length++] = programPath[i];
    commandLine[length++] = '"';
    commandLine[length++] = ' ';
    for (i = 0; checkName[i] && length < 598; i++) commandLine[length++] = (WCHAR)checkName[i];
    commandLine[length] = 0;
    if (!CreateProcessW(programPath, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW_, NULL, NULL,
                        &startup, &process))
        return CHILD_NOT_STARTED;
    if (WaitForSingleObject(process.hProcess, CHILD_TIMEOUT_MS) != 0 /* WAIT_OBJECT_0 */) {
        TerminateProcess(process.hProcess, CHILD_TIMED_OUT);
        WaitForSingleObject(process.hProcess, CHILD_TIMEOUT_MS);
    }
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return exitCode;
}

void __stdcall start(void)
{
    static WCHAR programPath[520];
    const WCHAR *childCheck = ChildCheckName();
    DWORD index;

    /* No error dialog for a check that faults: the child ends at once and
       its exit code is the exception code. Children inherit the error mode. */
    SetErrorMode(SEM_FAILCRITICALERRORS_ | SEM_NOGPFAULTERRORBOX_);
    FindFunctions();
    if (childCheck != NULL) {                 /* a child: run one check, its result the exit code */
        for (index = 0; index < CHECK_COUNT; index++)
            if (SameName(childCheck, g_checks[index].name)) ExitProcess((UINT)g_checks[index].run());
        ExitProcess(CHECK_FAILED);
    }

    Emit("STACKBT: START kernel32="); EmitHex((DWORD)(ULONG_PTR)g_kernel32Capture);
    Emit(" ntdll="); EmitHex((DWORD)(ULONG_PTR)g_ntdllCapture);
    Emit(" walk="); EmitHex((DWORD)(ULONG_PTR)g_ntdllWalk); Emit("\r\n");
    GetModuleFileNameW(NULL, programPath, 512);
    for (index = 0; index < CHECK_COUNT; index++) {
        DWORD exitCode = RunChild(programPath, g_checks[index].name);
        BOOL ok = exitCode == CHECK_PASSED;
        if (ok) g_passed++; else g_failed++;
        Emit(ok ? "STACKBT: PASS " : "STACKBT: FAIL "); Emit(g_checks[index].name);
        if (!ok) { Emit(" exit="); EmitHex(exitCode); }
        Emit("\r\n");
    }
    Emit("STACKBT: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
