/*===========================================================================
  fastcalltest.c -- FASTCALL.EXE: on-target test of Windows XP's fast system
                    calls (DEFERRED_LOWLEVEL.md, A10), on Windows 2000 +
                    ExWrapper (ExNtos.sys's SYSENTER entry,
                    modules/exntos/exntos_fastcall.c, and the augmented
                    ntdll's KiFastSystemCall block, tools/sysdll_routines.py)
                    and on Windows XP SP3 (its own kernel and ntdll). Both
                    must give Windows XP's answers.

  What Windows XP gives every program: ntdll's KiFastSystemCall,
  KiFastSystemCallRet and KiIntSystemCall -- one 24-byte block, the second at
  +4, the third at +10h -- and SharedUserData->SystemCallReturn (7FFE0304h)
  = KiFastSystemCallRet, SharedUserData->SystemCall (7FFE0300h) =
  KiFastSystemCall when the processor has SYSENTER by XP's rule (CPUID's SEP
  bit, not on an Intel Pentium Pro before model 3 stepping 3), KiIntSystemCall
  otherwise. A program enters the kernel with XP's stub:
      mov eax, <service>; mov edx, 7FFE0300h; call [edx]; ret <arguments>

  The checks:
    exports          ntdll exports the three entries, at XP's offsets from
                     each other, with Windows XP's 24 bytes;
    shared-return    SharedUserData->SystemCallReturn is KiFastSystemCallRet;
    shared-call      SharedUserData->SystemCall is the entry XP's rule picks
                     for this processor;
    call-<path>-<service>
                     services entered with XP's stub -- through SystemCall as
                     XP's ntdll does ("shared"), through KiFastSystemCall
                     ("fast", processors with SYSENTER) and through
                     KiIntSystemCall ("int") -- give the kernel's answers
                     (NtQuerySystemTime against GetSystemTimeAsFileTime,
                     NtQueryVirtualMemory's six arguments against
                     VirtualQuery, NtYieldExecution without arguments,
                     NtClose's STATUS_INVALID_HANDLE), pop exactly their
                     arguments and keep EBX, ESI and EDI;
    processor        on every processor the process may run on, one after
                     the other (the thread pinned there): every service
                     through every entry, then a run of calls -- each
                     processor has its own SYSENTER registers, SYSENTER
                     stack and interrupt table, set up on each by
                     ExNtos.sys (one line per processor; the initial APIC ID
                     CPUID reports there is shown, so the lines show the
                     thread really moved);
    threads          four threads at once, each thousands of calls through
                     both entries, every answer right (on a machine with
                     several processors the threads are spread over them,
                     so the processors enter the kernel at the same time);
    step-<path>      a debugger single-stepping a child process through a
                     call (TF set across SYSENTER / int 2Eh): the step after
                     the kernel entry lands where Windows XP's lands -- at
                     the stub's `ret`, past KiFastSystemCallRet -- the
                     child's call gets its answer, the child ends normally;
                     once per processor, the child pinned there (each
                     processor's interrupt table has its own debug trap).
  Timing lines ("INFO timing") give the cycles of one call each way.
  One "FASTCALL: PASS|FAIL <check> ..." line per check (console and COM1) and
  "FASTCALL: RESULT pass=<n> fail=<m>" at the end; the exit code is the
  number of failures. Started with "--child <path>" it is the stepped child.
===========================================================================*/
#include "excore.h"

typedef DWORD (WINAPI *TEST_THREAD_ROUTINE)(PVOID parameter);

typedef struct _MEMORY_BASIC_INFORMATION_ {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    DWORD  AllocationProtect;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
} MEMORY_BASIC_INFORMATION_;

typedef struct _STARTUPINFOW_ {
    DWORD  cb;
    PVOID  lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    PVOID  lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW_;

typedef struct _PROCESS_INFORMATION_ {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} PROCESS_INFORMATION_;

/* CONTEXT (x86), CONTEXT_CONTROL part: the debugger reads EIP and EFLAGS. */
#define CONTEXT_I386_            0x00010000UL
#define CONTEXT_CONTROL_         (CONTEXT_I386_ | 0x00000001UL)
typedef struct _CONTEXT_ {
    DWORD ContextFlags;
    DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    BYTE  FloatSave[112];
    DWORD SegGs, SegFs, SegEs, SegDs;
    DWORD Edi, Esi, Ebx, Edx, Ecx, Eax;
    DWORD Ebp, Eip, SegCs, EFlags, Esp, SegSs;
    BYTE  ExtendedRegisters[512];
} CONTEXT_;

/* DEBUG_EVENT: the code, the ids, and the union; only the parts read here. */
typedef struct _DEBUG_EVENT_ {
    DWORD dwDebugEventCode;
    DWORD dwProcessId;
    DWORD dwThreadId;
    union {
        struct { DWORD ExceptionCode, ExceptionFlags; PVOID ExceptionRecord, ExceptionAddress;
                 DWORD NumberParameters; ULONG_PTR ExceptionInformation[15]; DWORD dwFirstChance; } Exception;
        struct { HANDLE hFile, hProcess, hThread; PVOID lpBaseOfImage; DWORD dwDebugInfoFileOffset,
                 nDebugInfoSize; PVOID lpThreadLocalBase, lpStartAddress, lpImageName; WORD fUnicode; } CreateProcessInfo;
        struct { DWORD dwExitCode; } ExitProcess;
        struct { HANDLE hFile; PVOID lpBaseOfDll; DWORD dwDebugInfoFileOffset, nDebugInfoSize;
                 PVOID lpImageName; WORD fUnicode; } LoadDll;
        BYTE padding[84];
    } u;
} DEBUG_EVENT_;

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION_ *, SIZE_T);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, TEST_THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    STARTUPINFOW_ *, PROCESS_INFORMATION_ *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI WaitForDebugEvent(DEBUG_EVENT_ *, DWORD);
__declspec(dllimport) BOOL    WINAPI ContinueDebugEvent(DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI GetThreadContext(HANDLE, CONTEXT_ *);
__declspec(dllimport) BOOL    WINAPI SetThreadContext(HANDLE, const CONTEXT_ *);
__declspec(dllimport) BOOL    WINAPI ReadProcessMemory(HANDLE, LPCVOID, PVOID, SIZE_T, SIZE_T *);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI GetProcessAffinityMask(HANDLE, ULONG_PTR *, ULONG_PTR *);
__declspec(dllimport) ULONG_PTR WINAPI SetThreadAffinityMask(HANDLE, ULONG_PTR);

/*---------------------------------------------------------------------------
  The numbers this test depends on.
---------------------------------------------------------------------------*/
/* SharedUserData (KUSER_SHARED_DATA), read-only at 7FFE0000h in every
   process: Windows XP's two words. */
#define SHARED_DATA_SYSTEM_CALL          0x7FFE0300UL
#define SHARED_DATA_SYSTEM_CALL_RETURN   0x7FFE0304UL

/* Windows XP's block (ntdll 5.1.2600.5512, 7C90E4F0): KiFastSystemCall,
   KiFastSystemCallRet at +4, KiIntSystemCall at +10h. */
static const BYTE kXpFastSystemCallBlock[24] = {
    0x8B, 0xD4, 0x0F, 0x34, 0xC3, 0x8D, 0xA4, 0x24, 0x00, 0x00, 0x00, 0x00,
    0x8D, 0x64, 0x24, 0x00, 0x8D, 0x54, 0x24, 0x08, 0xCD, 0x2E, 0xC3, 0x90 };
#define KI_FAST_SYSTEM_CALL_RET_OFFSET   0x04
#define KI_INT_SYSTEM_CALL_OFFSET        0x10

/* CPUID: SYSENTER (SEP, leaf 1 EDX bit 11) and Windows XP's Pentium Pro rule. */
#define CPUID_SEP                        0x00000800UL
#define INTEL_FAMILY_PENTIUM_PRO         6
#define INTEL_FIRST_WORKING_SYSENTER     0x0303

/* XP's stub: mov eax, imm32; mov edx, imm32; call [edx]; ret imm16 | ret. */
#define STUB_BYTES                       16
#define STUB_RETURN_OFFSET               12   /* the stub's ret: where XP's step lands */

/* The answers checked. */
#define STATUS_SUCCESS_                  0x00000000UL
#define STATUS_NO_YIELD_PERFORMED_       0x40000024UL
#define STATUS_INVALID_HANDLE_           0xC0000008UL
#define NO_SUCH_HANDLE                   0x00FFFFF0UL   /* a multiple of 4 far past any table */
#define FILE_TIME_UNITS_PER_SECOND       10000000UL
#define TIME_TOLERANCE_SECONDS           10
#define MEMORY_BASIC_INFORMATION_CLASS   0

/* The processors check: a mask bit per processor (32 on x86), the calls made
   through each entry on each processor after every service once, the initial
   APIC ID's place in CPUID leaf 1's EBX. */
#define MAXIMUM_PROCESSORS               32
#define CALLS_PER_PROCESSOR              2000
#define CPUID_INITIAL_APIC_ID_SHIFT      24

/* The threads check and the timing. */
#define CALLING_THREADS                  4
#define CALLS_PER_THREAD                 20000
#define THREAD_TIMEOUT_MS                120000
#define TIMED_CALLS                      50000

/* The stepping debugger. */
#define DEBUG_ONLY_THIS_PROCESS_         0x00000002UL
#define CREATE_PROCESS_DEBUG_EVENT_      3
#define EXIT_PROCESS_DEBUG_EVENT_        5
#define LOAD_DLL_DEBUG_EVENT_            6
#define EXCEPTION_DEBUG_EVENT_           1
#define DBG_CONTINUE_                    0x00010002UL
#define DBG_EXCEPTION_NOT_HANDLED_       0x80010001UL
#define STATUS_BREAKPOINT_               0x80000003UL
#define STATUS_SINGLE_STEP_              0x80000004UL
#define EFLAGS_TRAP                      0x00000100UL
#define INT3_OPCODE                      0xCC
#define MAXIMUM_STEPS                    400
#define DEBUG_EVENT_TIMEOUT_MS           60000
#define CHILD_TIMEOUT_MS                 60000

#define MEM_COMMIT_RESERVE_              0x00003000UL
#define PAGE_EXECUTE_READWRITE_          0x40UL
#define WAIT_FAILED_                     0xFFFFFFFFUL

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held.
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
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int i = 11;
    text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + i);
}

static void Verdict(BOOL ok, const char *check)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "FASTCALL: PASS " : "FASTCALL: FAIL ");
    Emit(check);
}

/*---------------------------------------------------------------------------
  Calling a stub (x86 assembly): CallServiceStub(stub, argumentCount,
  arguments, kept) pushes the arguments (the last first), calls the stub with
  marker values in EBX, ESI and EDI, and sets *kept to 1 when the stub popped
  exactly its arguments and left the three registers alone (EBP is the frame
  pointer here: a stub that lost it would not come back at all). Returns EAX,
  the service's status.
---------------------------------------------------------------------------*/
DWORD __cdecl CallServiceStub(const BYTE *stub, DWORD argumentCount, const DWORD *arguments, DWORD *kept);
__asm__(
    ".text\n"
    ".intel_syntax noprefix\n"
    ".globl _CallServiceStub\n"
    "_CallServiceStub:\n"
    "    push    ebp\n"
    "    mov     ebp, esp\n"
    "    push    ebx\n"
    "    push    esi\n"
    "    push    edi\n"
    "    mov     ecx, dword ptr [ebp + 12]\n"      /* argumentCount */
    "    mov     esi, dword ptr [ebp + 16]\n"      /* arguments     */
    ".LPushArguments:\n"
    "    test    ecx, ecx\n"
    "    jz      .LCallStub\n"
    "    dec     ecx\n"
    "    push    dword ptr [esi + ecx*4]\n"
    "    jmp     .LPushArguments\n"
    ".LCallStub:\n"
    "    mov     eax, dword ptr [ebp + 8]\n"       /* the stub */
    "    mov     ebx, 0x0B0B0B0B\n"
    "    mov     esi, 0x05050505\n"
    "    mov     edi, 0x0D0D0D0D\n"
    "    call    eax\n"
    "    xor     ecx, ecx\n"
    "    cmp     ebx, 0x0B0B0B0B\n"
    "    jne     .LReport\n"
    "    cmp     esi, 0x05050505\n"
    "    jne     .LReport\n"
    "    cmp     edi, 0x0D0D0D0D\n"
    "    jne     .LReport\n"
    "    lea     edx, [ebp - 12]\n"                /* where ESP was before the pushes */
    "    cmp     esp, edx\n"
    "    jne     .LReport\n"
    "    inc     ecx\n"
    ".LReport:\n"
    "    lea     esp, [ebp - 12]\n"                /* the frame back, whatever the stub did */
    "    mov     edx, dword ptr [ebp + 20]\n"
    "    mov     dword ptr [edx], ecx\n"
    "    pop     edi\n"
    "    pop     esi\n"
    "    pop     ebx\n"
    "    pop     ebp\n"
    "    ret\n"
    ".att_syntax prefix\n");

/* The time stamp counter, for the timing lines. */
static ULONGLONG ReadTimeStampCounter(void)
{
    DWORD low, high;
    __asm__ __volatile__("rdtsc" : "=a"(low), "=d"(high));
    return ((ULONGLONG)high << 32) | low;
}

static void Cpuid(DWORD leaf, DWORD *eax, DWORD *ebx, DWORD *ecx, DWORD *edx)
{
    DWORD a = leaf, b, c = 0, d;
    __asm__ __volatile__("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    *eax = a; *ebx = b; *ecx = c; *edx = d;
}

static void Breakpoint(void)
{
    __asm__ __volatile__("int3");
}

/*---------------------------------------------------------------------------
  What the test calls: ntdll's entries, the services (numbers and argument
  counts read from ntdll's own stubs), the stubs it builds.
---------------------------------------------------------------------------*/
typedef struct {
    const char *name;
    DWORD       argumentCount;     /* the service's, by its definition */
    DWORD       number;            /* read from ntdll's stub           */
    BOOL        found;
} SERVICE;

enum { SERVICE_QUERY_SYSTEM_TIME, SERVICE_QUERY_VIRTUAL_MEMORY, SERVICE_YIELD_EXECUTION, SERVICE_CLOSE,
       SERVICE_COUNT };
static SERVICE g_services[SERVICE_COUNT] = {
    { "NtQuerySystemTime", 1, 0, FALSE },
    { "NtQueryVirtualMemory", 6, 0, FALSE },
    { "NtYieldExecution", 0, 0, FALSE },
    { "NtClose", 1, 0, FALSE },
};

/* The ways in: through SharedUserData's word (as XP's ntdll), through a word
   holding KiFastSystemCall, through one holding KiIntSystemCall. */
enum { PATH_SHARED, PATH_FAST, PATH_INT, PATH_COUNT };
static const char *const kPathNames[PATH_COUNT] = { "shared", "fast", "int" };

static const BYTE *g_kiFastSystemCall, *g_kiFastSystemCallRet, *g_kiIntSystemCall;
static DWORD       g_entryWord[PATH_COUNT];              /* what each stub's [edx] holds */
static BYTE       *g_stubs;                              /* [PATH][SERVICE] stubs, 16 bytes each */
static BOOL        g_processorHasXpSysenter;

/* The processors this process may run on (GetProcessAffinityMask), and how
   many they are. */
static ULONG_PTR   g_processorMask;
static DWORD       g_processorCount;

/* The stepped child's stub, read by the debugging parent (the same image is
   at the same address in both processes). */
volatile DWORD g_childStubAddress;

static BYTE *StubFor(int path, int service)
{
    return g_stubs + (path * SERVICE_COUNT + service) * STUB_BYTES;
}

/* The service number and argument bytes of an ntdll export that is a system
   service stub -- Windows 2000's (mov eax; lea edx, [esp+4]; int 2Eh; ret) or
   Windows XP's (mov eax; mov edx; call [edx]; ret). */
static BOOL ReadServiceStub(const BYTE *code, DWORD *number, DWORD *argumentBytes)
{
    DWORD returnAt;
    if (code == NULL || code[0] != 0xB8) return FALSE;
    if (code[5] == 0x8D && code[6] == 0x54 && code[7] == 0x24 && code[8] == 0x04 && code[9] == 0xCD && code[10] == 0x2E)
        returnAt = 11;                                         /* Windows 2000 */
    else if (code[5] == 0xBA && code[10] == 0xFF && code[11] == 0x12)
        returnAt = 12;                                         /* Windows XP   */
    else
        return FALSE;
    *number = *(const DWORD *)(code + 1);
    if (code[returnAt] == 0xC3) { *argumentBytes = 0; return TRUE; }
    if (code[returnAt] != 0xC2) return FALSE;
    *argumentBytes = *(const WORD *)(code + returnAt + 1);
    return TRUE;
}

/* XP's stub for `service`, its [edx] the word at `entryWord`. */
static void BuildStub(BYTE *stub, DWORD number, DWORD argumentBytes, DWORD entryWord)
{
    stub[0] = 0xB8; *(DWORD *)(stub + 1) = number;           /* mov eax, number      */
    stub[5] = 0xBA; *(DWORD *)(stub + 6) = entryWord;        /* mov edx, entryWord   */
    stub[10] = 0xFF; stub[11] = 0x12;                        /* call dword ptr [edx] */
    if (argumentBytes != 0) {
        stub[12] = 0xC2; *(WORD *)(stub + 13) = (WORD)argumentBytes;  /* ret argumentBytes */
    } else {
        stub[12] = 0xC3; stub[13] = 0x90; stub[14] = 0x90;  /* ret                  */
    }
    stub[15] = 0x90;
}

/* Windows XP's KF_FAST_SYSCALL for this processor (KiGetFeatureBits). */
static BOOL ProcessorHasXpSysenter(void)
{
    DWORD maximumLeaf, vendorEbx, vendorEcx, vendorEdx, signature, unusedEbx, unusedEcx, features;
    DWORD family, modelAndStepping;
    Cpuid(0, &maximumLeaf, &vendorEbx, &vendorEcx, &vendorEdx);
    if (maximumLeaf < 1) return FALSE;
    Cpuid(1, &signature, &unusedEbx, &unusedEcx, &features);
    if ((features & CPUID_SEP) == 0) return FALSE;
    family = (signature >> 8) & 0x0F;
    modelAndStepping = (((signature >> 4) & 0x0F) << 8) | (signature & 0x0F);
    if (vendorEbx == 0x756E6547UL && vendorEdx == 0x49656E69UL && vendorEcx == 0x6C65746EUL &&  /* GenuineIntel */
        family == INTEL_FAMILY_PENTIUM_PRO && modelAndStepping < INTEL_FIRST_WORKING_SYSENTER)
        return FALSE;
    return TRUE;
}

static BOOL SameBytes(const BYTE *a, const BYTE *b, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++)
        if (a[i] != b[i]) return FALSE;
    return TRUE;
}

/* The processors this process may run on: g_processorMask and
   g_processorCount (one processor, the first, when Windows does not say). */
static void LearnProcessors(void)
{
    ULONG_PTR systemMask = 0;
    DWORD processor;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &g_processorMask, &systemMask) || g_processorMask == 0)
        g_processorMask = 1;
    g_processorCount = 0;
    for (processor = 0; processor < MAXIMUM_PROCESSORS; processor++)
        if (g_processorMask & ((ULONG_PTR)1 << processor)) g_processorCount++;
}

/* The affinity mask of the index-th processor in g_processorMask (counting
   from 0, wrapping around), for spreading threads over the processors. */
static ULONG_PTR NthProcessorMask(DWORD index)
{
    DWORD processor, seen = 0;
    index %= g_processorCount;
    for (processor = 0; processor < MAXIMUM_PROCESSORS; processor++) {
        ULONG_PTR mask = (ULONG_PTR)1 << processor;
        if ((g_processorMask & mask) == 0) continue;
        if (seen++ == index) return mask;
    }
    return g_processorMask;
}

/* The initial APIC ID of the processor running this code (CPUID leaf 1, EBX
   bits 24-31): which processor a pinned thread is on, for the report only --
   processors before the Pentium 4 may report 0 on every processor. */
static DWORD InitialApicId(void)
{
    DWORD signature, brandAndApic, features, extendedFeatures;
    Cpuid(1, &signature, &brandAndApic, &extendedFeatures, &features);
    return brandAndApic >> CPUID_INITIAL_APIC_ID_SHIFT;
}

/* Find the entries and the services; build every stub. FALSE when ntdll
   lacks what the test needs (reported). */
static BOOL Prepare(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(ntdllName);
    int path, service;
    BOOL ok = TRUE;
    g_kiFastSystemCall = (const BYTE *)GetProcAddress(ntdll, "KiFastSystemCall");
    g_kiFastSystemCallRet = (const BYTE *)GetProcAddress(ntdll, "KiFastSystemCallRet");
    g_kiIntSystemCall = (const BYTE *)GetProcAddress(ntdll, "KiIntSystemCall");
    g_processorHasXpSysenter = ProcessorHasXpSysenter();
    LearnProcessors();
    for (service = 0; service < SERVICE_COUNT; service++) {
        DWORD argumentBytes = 0;
        g_services[service].found =
            ReadServiceStub((const BYTE *)GetProcAddress(ntdll, g_services[service].name),
                            &g_services[service].number, &argumentBytes) &&
            argumentBytes == 4 * g_services[service].argumentCount;
        if (!g_services[service].found) {
            Emit("FASTCALL: INFO ntdll's "); Emit(g_services[service].name);
            Emit(" is not a system-service stub with the arguments expected\r\n");
            ok = FALSE;
        }
    }
    if (g_kiFastSystemCall == NULL || g_kiFastSystemCallRet == NULL || g_kiIntSystemCall == NULL) return FALSE;
    g_entryWord[PATH_SHARED] = *(volatile const DWORD *)SHARED_DATA_SYSTEM_CALL;
    g_entryWord[PATH_FAST] = (DWORD)g_kiFastSystemCall;
    g_entryWord[PATH_INT] = (DWORD)g_kiIntSystemCall;
    g_stubs = (BYTE *)VirtualAlloc(NULL, PATH_COUNT * SERVICE_COUNT * STUB_BYTES, MEM_COMMIT_RESERVE_,
                                   PAGE_EXECUTE_READWRITE_);
    if (g_stubs == NULL) return FALSE;
    for (path = 0; path < PATH_COUNT; path++)
        for (service = 0; service < SERVICE_COUNT; service++)
            BuildStub(StubFor(path, service), g_services[service].number, 4 * g_services[service].argumentCount,
                      path == PATH_SHARED ? SHARED_DATA_SYSTEM_CALL : (DWORD)&g_entryWord[path]);
    return ok;
}

/*---------------------------------------------------------------------------
  The services, each checked against what kernel32 answers.
---------------------------------------------------------------------------*/
static volatile DWORD g_queriedVariable;       /* NtQueryVirtualMemory's address */

static BOOL QuerySystemTimeRight(const BYTE *stub, ULONGLONG *time)
{
    ULONGLONG before, after;
    DWORD argument = (DWORD)time, kept = 0, status;
    GetSystemTimeAsFileTime(&before);
    status = CallServiceStub(stub, 1, &argument, &kept);
    GetSystemTimeAsFileTime(&after);
    return status == STATUS_SUCCESS_ && kept &&
           *time + (ULONGLONG)TIME_TOLERANCE_SECONDS * FILE_TIME_UNITS_PER_SECOND >= before &&
           *time <= after + (ULONGLONG)TIME_TOLERANCE_SECONDS * FILE_TIME_UNITS_PER_SECOND;
}

static BOOL QueryVirtualMemoryRight(const BYTE *stub)
{
    MEMORY_BASIC_INFORMATION_ answer, expected;
    DWORD returnLength = 0, kept = 0, status, arguments[6];
    arguments[0] = (DWORD)-1;                                   /* NtCurrentProcess() */
    arguments[1] = (DWORD)&g_queriedVariable;
    arguments[2] = MEMORY_BASIC_INFORMATION_CLASS;
    arguments[3] = (DWORD)&answer;
    arguments[4] = sizeof(answer);
    arguments[5] = (DWORD)&returnLength;
    status = CallServiceStub(stub, 6, arguments, &kept);
    if (VirtualQuery((const void *)&g_queriedVariable, &expected, sizeof(expected)) != sizeof(expected)) return FALSE;
    return status == STATUS_SUCCESS_ && kept && returnLength == sizeof(answer) &&
           answer.BaseAddress == expected.BaseAddress && answer.AllocationBase == expected.AllocationBase &&
           answer.RegionSize == expected.RegionSize && answer.State == expected.State &&
           answer.Protect == expected.Protect && answer.Type == expected.Type;
}

static BOOL YieldExecutionRight(const BYTE *stub)
{
    DWORD kept = 0, status = CallServiceStub(stub, 0, NULL, &kept);
    return kept && (status == STATUS_SUCCESS_ || status == STATUS_NO_YIELD_PERFORMED_);
}

static BOOL CloseRight(const BYTE *stub)
{
    DWORD argument = NO_SUCH_HANDLE, kept = 0, status = CallServiceStub(stub, 1, &argument, &kept);
    return kept && status == STATUS_INVALID_HANDLE_;
}

/* Can calls go in this way here? Not through KiFastSystemCall on a processor
   without SYSENTER by XP's rule, not through SharedUserData's word while it
   is empty (both reported elsewhere). */
static BOOL PathUsable(int path)
{
    if (path == PATH_FAST && !g_processorHasXpSysenter) return FALSE;
    if (path == PATH_SHARED && g_entryWord[PATH_SHARED] == 0) return FALSE;
    return TRUE;
}

/* One call of `service` entered through `path`, checked against kernel32. */
static BOOL ServiceAnswersRight(int path, int service)
{
    ULONGLONG time = 0;
    const BYTE *stub = StubFor(path, service);
    return service == SERVICE_QUERY_SYSTEM_TIME ? QuerySystemTimeRight(stub, &time)
         : service == SERVICE_QUERY_VIRTUAL_MEMORY ? QueryVirtualMemoryRight(stub)
         : service == SERVICE_YIELD_EXECUTION ? YieldExecutionRight(stub)
         : CloseRight(stub);
}

static void CheckCalls(void)
{
    static char check[64];
    int path, service;
    for (path = 0; path < PATH_COUNT; path++) {
        if (path == PATH_FAST && !g_processorHasXpSysenter) {
            Emit("FASTCALL: INFO the processor has no SYSENTER by Windows XP's rule: KiFastSystemCall not called\r\n");
            continue;
        }
        if (!PathUsable(path)) continue;                    /* an empty SystemCall: reported by shared-call */
        for (service = 0; service < SERVICE_COUNT; service++) {
            BOOL right;
            if (!g_services[service].found) continue;
            right = ServiceAnswersRight(path, service);
            {
                const char *parts[4];
                int p, at = 0, k;
                parts[0] = "call-"; parts[1] = kPathNames[path]; parts[2] = "-"; parts[3] = g_services[service].name;
                for (p = 0; p < 4; p++)
                    for (k = 0; parts[p][k] != 0 && at < (int)sizeof(check) - 1; k++) check[at++] = parts[p][k];
                check[at] = 0;
            }
            Verdict(right, check);
            Emit("\r\n");
        }
    }
}

/*---------------------------------------------------------------------------
  Every processor, one after the other.
---------------------------------------------------------------------------*/
/* The thread is pinned to each processor in turn (SetThreadAffinityMask moves
   it there before it returns): every service through every usable entry,
   then CALLS_PER_PROCESSOR calls through each. Each processor has its own
   SYSENTER registers, SYSENTER stack and interrupt table -- ExNtos.sys sets
   them up on every processor -- so each must give the same answers. The
   initial APIC ID read before and after the calls must not change while the
   thread is pinned. The thread may run anywhere again afterwards. */
static void CheckProcessors(void)
{
    DWORD processor;
    for (processor = 0; processor < MAXIMUM_PROCESSORS; processor++) {
        ULONG_PTR mask = (ULONG_PTR)1 << processor;
        DWORD apicIdBefore, apicIdAfter, call, calls = 0, wrong = 0;
        BOOL pinned;
        int path, service;
        if ((g_processorMask & mask) == 0) continue;
        pinned = SetThreadAffinityMask(GetCurrentThread(), mask) != 0;
        apicIdBefore = InitialApicId();
        for (path = 0; path < PATH_COUNT; path++) {
            if (!PathUsable(path)) continue;
            for (service = 0; service < SERVICE_COUNT; service++) {
                if (!g_services[service].found) continue;
                calls++;
                if (!ServiceAnswersRight(path, service)) wrong++;
            }
            for (call = 0; call < CALLS_PER_PROCESSOR; call++) {
                calls++;
                if (!ServiceAnswersRight(path, SERVICE_QUERY_SYSTEM_TIME)) wrong++;
            }
        }
        apicIdAfter = InitialApicId();
        Verdict(pinned && wrong == 0 && apicIdBefore == apicIdAfter, "processor");
        Emit(" number="); EmitDecimal(processor);
        Emit(" of="); EmitDecimal(g_processorCount);
        Emit(" apic-id="); EmitDecimal(apicIdBefore);
        Emit(" calls="); EmitDecimal(calls);
        Emit(" wrong="); EmitDecimal(wrong);
        if (!pinned) Emit(" (could not be pinned)");
        Emit("\r\n");
    }
    SetThreadAffinityMask(GetCurrentThread(), g_processorMask);
}

/*---------------------------------------------------------------------------
  Threads at once.
---------------------------------------------------------------------------*/
/* Each thread first pins itself to a processor of its own (spread over all of
   them, so on a machine with several the processors enter the kernel at the
   same time), then calls through every entry. */
static DWORD WINAPI CallingThread(PVOID parameter)
{
    DWORD index = (DWORD)parameter, call, wrong = 0;
    ULONGLONG previous = 0;
    if (SetThreadAffinityMask(GetCurrentThread(), NthProcessorMask(index)) == 0) wrong++;
    for (call = 0; call < CALLS_PER_THREAD; call++) {
        int path = ((call + index) & 1) ? PATH_INT : (g_processorHasXpSysenter ? PATH_FAST : PATH_INT);
        ULONGLONG time = 0;
        if (call % 64 == (index & 63)) path = PATH_SHARED;
        if (path == PATH_SHARED && g_entryWord[PATH_SHARED] == 0) path = PATH_INT;
        if (!QuerySystemTimeRight(StubFor(path, SERVICE_QUERY_SYSTEM_TIME), &time) || time < previous) wrong++;
        previous = time;
        if (call % 1024 == 0 && !CloseRight(StubFor(path, SERVICE_CLOSE))) wrong++;
    }
    return wrong;
}

static void CheckThreads(void)
{
    HANDLE threads[CALLING_THREADS];
    DWORD i, wrong = 0, created = 0, code;
    for (i = 0; i < CALLING_THREADS; i++) {
        threads[i] = CreateThread(NULL, 0, CallingThread, (PVOID)i, 0, NULL);
        if (threads[i] != NULL) created++;
    }
    if (created == CALLING_THREADS &&
        WaitForMultipleObjects(CALLING_THREADS, threads, TRUE, THREAD_TIMEOUT_MS) != WAIT_FAILED_) {
        for (i = 0; i < CALLING_THREADS; i++) {
            code = 1;
            if (!GetExitCodeThread(threads[i], &code)) code = 1;
            wrong += code;
        }
    } else {
        wrong = 1;
    }
    for (i = 0; i < CALLING_THREADS; i++)
        if (threads[i] != NULL) CloseHandle(threads[i]);
    Verdict(created == CALLING_THREADS && wrong == 0, "threads");
    Emit(" threads="); EmitDecimal(created);
    Emit(" processors="); EmitDecimal(g_processorCount);
    Emit(" calls-each="); EmitDecimal(CALLS_PER_THREAD);
    Emit(" wrong="); EmitDecimal(wrong);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Timing (information only).
---------------------------------------------------------------------------*/
/* elapsed / calls in 32-bit arithmetic (no C runtime for a 64-bit division):
   both halved until the cycle count fits. */
static DWORD CyclesPerCall(ULONGLONG elapsed, DWORD calls)
{
    while ((elapsed >> 32) != 0 && calls > 1) { elapsed >>= 1; calls >>= 1; }
    return calls != 0 ? (DWORD)elapsed / calls : 0;
}

static void ShowTiming(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    const BYTE *ownStub = (const BYTE *)GetProcAddress(GetModuleHandleW(ntdllName), "NtQuerySystemTime");
    const BYTE *stubs[PATH_COUNT + 1];
    const char *names[PATH_COUNT + 1];
    int which;
    stubs[0] = StubFor(PATH_SHARED, SERVICE_QUERY_SYSTEM_TIME); names[0] = "shared";
    stubs[1] = StubFor(PATH_FAST, SERVICE_QUERY_SYSTEM_TIME);   names[1] = "fast";
    stubs[2] = StubFor(PATH_INT, SERVICE_QUERY_SYSTEM_TIME);    names[2] = "int";
    stubs[3] = ownStub;                                         names[3] = "ntdll-own-stub";
    for (which = 0; which <= PATH_COUNT; which++) {
        ULONGLONG time, start, elapsed;
        DWORD argument = (DWORD)&time, kept, call;
        if ((which == 1 && !g_processorHasXpSysenter) || (which == 0 && g_entryWord[PATH_SHARED] == 0) ||
            stubs[which] == NULL)
            continue;
        start = ReadTimeStampCounter();
        for (call = 0; call < TIMED_CALLS; call++) CallServiceStub(stubs[which], 1, &argument, &kept);
        elapsed = ReadTimeStampCounter() - start;
        Emit("FASTCALL: INFO timing "); Emit(names[which]);
        Emit(" cycles-per-call="); EmitDecimal(CyclesPerCall(elapsed, TIMED_CALLS));
        Emit("\r\n");
    }
}

/*---------------------------------------------------------------------------
  Single-stepping through a call: the child.
---------------------------------------------------------------------------*/
/* The child runs on `processor` only (pinned before the debugger starts
   stepping), so the step through the kernel entry is that processor's. */
static void RunSteppedChild(int path, DWORD processor)
{
    ULONGLONG time = 0;
    BOOL right;
    if (processor < MAXIMUM_PROCESSORS) SetThreadAffinityMask(GetCurrentThread(), (ULONG_PTR)1 << processor);
    if (!Prepare()) ExitProcess(2);
    g_childStubAddress = (DWORD)StubFor(path, SERVICE_QUERY_SYSTEM_TIME);
    Breakpoint();                                /* the debugger sets TF from here */
    right = QuerySystemTimeRight(StubFor(path, SERVICE_QUERY_SYSTEM_TIME), &time);
    Breakpoint();                                /* ... and stops stepping here */
    ExitProcess(right ? 0 : 1);
}

/*---------------------------------------------------------------------------
  Single-stepping through a call: the debugger.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD steps;                   /* single-step events                         */
    DWORD afterEntry;              /* EIP of the step after the kernel entry      */
    BOOL  sawEntry;                /* a step stopped at the instruction entering  */
    DWORD childStub;               /* the child's stub (its g_childStubAddress)  */
    DWORD childExitCode;
    BOOL  completed;               /* both breakpoints seen, the child ended      */
} STEP_RESULT;

/* Step the child's thread -- started as "--child <path> <processor>", so it
   runs on that processor -- from its first breakpoint of ours to its second,
   recording the step after `enteringInstruction` (the SYSENTER of
   KiFastSystemCall, the int 2Eh of KiIntSystemCall). */
static void StepChild(int path, DWORD processor, DWORD enteringInstruction, STEP_RESULT *result)
{
    static WCHAR commandLine[600];
    static WCHAR imagePath[520];
    static const char childFlag[] = " --child ";
    STARTUPINFOW_ startup;
    PROCESS_INFORMATION_ process;
    DEBUG_EVENT_ event;
    HANDLE thread = NULL;
    DWORD breakpoints = 0, at = 0, i, previousEip = 0, digits = 1, divisor;
    SIZE_T read = 0;
    BOOL stepping = FALSE, running = TRUE;

    result->steps = 0; result->afterEntry = 0; result->sawEntry = FALSE; result->childStub = 0;
    result->childExitCode = 0xFFFFFFFFUL; result->completed = FALSE;
    if (GetModuleFileNameW(NULL, imagePath, 512) == 0) return;
    commandLine[at++] = '"';
    for (i = 0; imagePath[i] != 0 && at < 560; i++) commandLine[at++] = imagePath[i];
    commandLine[at++] = '"';
    for (i = 0; childFlag[i] != 0; i++) commandLine[at++] = (WCHAR)childFlag[i];
    for (i = 0; kPathNames[path][i] != 0; i++) commandLine[at++] = (WCHAR)kPathNames[path][i];
    commandLine[at++] = ' ';
    for (divisor = 1; processor / divisor >= 10; divisor *= 10) digits++;
    for (; digits > 0; digits--, divisor /= 10) commandLine[at++] = (WCHAR)('0' + processor / divisor % 10);
    commandLine[at] = 0;
    for (i = 0; i < sizeof(startup); i++) ((BYTE *)&startup)[i] = 0;
    startup.cb = sizeof(startup);
    if (!CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS_, NULL, NULL,
                        &startup, &process))
        return;
    while (running && WaitForDebugEvent(&event, DEBUG_EVENT_TIMEOUT_MS)) {
        DWORD continueStatus = DBG_CONTINUE_;
        switch (event.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT_:
            thread = event.u.CreateProcessInfo.hThread;
            if (event.u.CreateProcessInfo.hFile != NULL) CloseHandle(event.u.CreateProcessInfo.hFile);
            break;
        case LOAD_DLL_DEBUG_EVENT_:
            if (event.u.LoadDll.hFile != NULL) CloseHandle(event.u.LoadDll.hFile);
            break;
        case EXIT_PROCESS_DEBUG_EVENT_:
            result->childExitCode = event.u.ExitProcess.dwExitCode;
            running = FALSE;
            break;
        case EXCEPTION_DEBUG_EVENT_: {
            CONTEXT_ context;
            DWORD code = event.u.Exception.ExceptionCode;
            context.ContextFlags = CONTEXT_CONTROL_;
            if (thread == NULL || event.dwThreadId != process.dwThreadId || !GetThreadContext(thread, &context)) {
                continueStatus = DBG_EXCEPTION_NOT_HANDLED_;
                break;
            }
            if (code == STATUS_BREAKPOINT_) {
                BYTE instruction = 0;
                /* The kernel reports a breakpoint with EIP at the int3; step past it. */
                if (ReadProcessMemory(process.hProcess, (LPCVOID)context.Eip, &instruction, 1, &read) &&
                    read == 1 && instruction == INT3_OPCODE)
                    context.Eip++;
                breakpoints++;
                /* the loader's breakpoint first, then the child's two; at its
                   first the child has published its stub's address (the
                   variable is at the same address in both processes: the
                   same image) */
                stepping = breakpoints == 2;
                if (breakpoints == 2)
                    ReadProcessMemory(process.hProcess, (LPCVOID)&g_childStubAddress, &result->childStub,
                                      sizeof(result->childStub), &read);
                if (breakpoints == 3) result->completed = TRUE;
            } else if (code == STATUS_SINGLE_STEP_ && stepping) {
                result->steps++;
                if (previousEip == enteringInstruction) result->afterEntry = context.Eip;
                if (context.Eip == enteringInstruction) result->sawEntry = TRUE;
                previousEip = context.Eip;
                if (result->steps >= MAXIMUM_STEPS) stepping = FALSE;
            } else {
                continueStatus = DBG_EXCEPTION_NOT_HANDLED_;
                break;
            }
            if (stepping) context.EFlags |= EFLAGS_TRAP;
            else context.EFlags &= ~EFLAGS_TRAP;
            SetThreadContext(thread, &context);
            break;
        }
        default:
            break;
        }
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, continueStatus);
    }
    if (running) TerminateProcess(process.hProcess, 3);
    WaitForSingleObject(process.hProcess, CHILD_TIMEOUT_MS);
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
}

static void CheckStepping(void)
{
    DWORD processor;
    int path;
    for (processor = 0; processor < MAXIMUM_PROCESSORS; processor++) {
        if ((g_processorMask & ((ULONG_PTR)1 << processor)) == 0) continue;
        for (path = PATH_FAST; path <= PATH_INT; path++) {
            STEP_RESULT result;
            DWORD enteringInstruction;
            if (path == PATH_FAST && !g_processorHasXpSysenter) continue;
            /* ntdll is at the same address in every process: the child's
               entries are this process's */
            enteringInstruction = path == PATH_FAST ? (DWORD)g_kiFastSystemCall + 2       /* sysenter */
                                                    : (DWORD)g_kiIntSystemCall + 4;       /* int 2Eh  */
            StepChild(path, processor, enteringInstruction, &result);
            Verdict(result.completed && result.childExitCode == 0 && result.sawEntry && result.childStub != 0 &&
                    result.afterEntry == result.childStub + STUB_RETURN_OFFSET,
                    path == PATH_FAST ? "step-fast" : "step-int");
            Emit(" processor="); EmitDecimal(processor);
            Emit(" steps="); EmitDecimal(result.steps);
            Emit(" entering="); EmitHex(enteringInstruction);
            Emit(" after-entry="); EmitHex(result.afterEntry);
            Emit(" expected="); EmitHex(result.childStub + STUB_RETURN_OFFSET);
            Emit(" child-exit="); EmitHex(result.childExitCode);
            Emit("\r\n");
        }
    }
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static BOOL ArgumentIs(LPCWSTR commandLine, const char *flag, const WCHAR **rest)
{
    DWORD i = 0, k;
    /* skip the program's own name (quoted or not) */
    if (commandLine[0] == '"') { i = 1; while (commandLine[i] != 0 && commandLine[i] != '"') i++; if (commandLine[i]) i++; }
    else { while (commandLine[i] != 0 && commandLine[i] != ' ') i++; }
    while (commandLine[i] == ' ') i++;
    for (k = 0; flag[k] != 0; k++)
        if (commandLine[i + k] != (WCHAR)flag[k]) return FALSE;
    i += k;
    while (commandLine[i] == ' ') i++;
    *rest = commandLine + i;
    return TRUE;
}

static BOOL WideEquals(const WCHAR *text, const char *literal)
{
    DWORD i;
    for (i = 0; literal[i] != 0; i++)
        if (text[i] != (WCHAR)literal[i]) return FALSE;
    return text[i] == 0 || text[i] == ' ';
}

/* The number in the word after the first one of `text` ("fast 1" -> 1);
   MAXIMUM_PROCESSORS when there is none. */
static DWORD SecondWordNumber(const WCHAR *text)
{
    DWORD i = 0, number = 0;
    BOOL digits = FALSE;
    while (text[i] != 0 && text[i] != ' ') i++;
    while (text[i] == ' ') i++;
    for (; text[i] >= '0' && text[i] <= '9' && number < MAXIMUM_PROCESSORS; i++) {
        number = number * 10 + (DWORD)(text[i] - '0');
        digits = TRUE;
    }
    return digits ? number : MAXIMUM_PROCESSORS;
}

void __stdcall start(void)
{
    const WCHAR *rest;
    DWORD expectedEntry, systemCall, systemCallReturn;
    BOOL prepared;

    if (ArgumentIs(GetCommandLineW(), "--child", &rest)) {
        RunSteppedChild(WideEquals(rest, "int") ? PATH_INT : PATH_FAST, SecondWordNumber(rest));
        ExitProcess(4);
    }

    prepared = Prepare();
    Verdict(g_kiFastSystemCall != NULL && g_kiFastSystemCallRet == g_kiFastSystemCall + KI_FAST_SYSTEM_CALL_RET_OFFSET &&
            g_kiIntSystemCall == g_kiFastSystemCall + KI_INT_SYSTEM_CALL_OFFSET &&
            SameBytes(g_kiFastSystemCall, kXpFastSystemCallBlock, sizeof(kXpFastSystemCallBlock)),
            "exports");
    Emit(" KiFastSystemCall="); EmitHex((DWORD)g_kiFastSystemCall);
    Emit(" KiFastSystemCallRet="); EmitHex((DWORD)g_kiFastSystemCallRet);
    Emit(" KiIntSystemCall="); EmitHex((DWORD)g_kiIntSystemCall);
    Emit("\r\n");
    if (g_kiFastSystemCall == NULL || g_kiFastSystemCallRet == NULL || g_kiIntSystemCall == NULL) {
        Emit("FASTCALL: RESULT pass="); EmitDecimal((DWORD)g_passed);
        Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
        ExitProcess((UINT)g_failed);
    }

    systemCall = *(volatile const DWORD *)SHARED_DATA_SYSTEM_CALL;
    systemCallReturn = *(volatile const DWORD *)SHARED_DATA_SYSTEM_CALL_RETURN;
    expectedEntry = g_processorHasXpSysenter ? (DWORD)g_kiFastSystemCall : (DWORD)g_kiIntSystemCall;
    Verdict(systemCallReturn == (DWORD)g_kiFastSystemCallRet, "shared-return");
    Emit(" SystemCallReturn="); EmitHex(systemCallReturn); Emit("\r\n");
    Verdict(systemCall == expectedEntry, "shared-call");
    Emit(" SystemCall="); EmitHex(systemCall);
    Emit(" expected="); EmitHex(expectedEntry);
    Emit(g_processorHasXpSysenter ? " (SYSENTER by Windows XP's rule)" : " (no SYSENTER by Windows XP's rule)");
    Emit("\r\n");

    if (prepared) {
        CheckCalls();
        CheckProcessors();
        CheckThreads();
        CheckStepping();
        ShowTiming();
    }
    Emit("FASTCALL: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
