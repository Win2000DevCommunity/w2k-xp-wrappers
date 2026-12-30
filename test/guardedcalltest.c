/*===========================================================================
  guardedcalltest.c -- GUARDT.EXE: a routine called under an exception handler
                       (ExCoreGuardedCall, ExCoreGuardedCallFiltered in
                       core/excore.c) ends as a __try / __except block of
                       Microsoft's compiler does; on Windows 2000 and on Windows
                       XP SP3, which has to say the same (ExCore.dll beside the
                       program there).

  WHAT IT CHECKS
  --------------
  codes      a routine that returns; an access violation; an exception that may be
             continued and one that must not be (EXCEPTION_NONCONTINUABLE), as the
             RPC runtime raises for every failure (RpcRaiseException).
  frames     a handler registered between the guard and the exception (what a
             __finally block is made of) is asked first and gets its unwinding call,
             once, before the guarded call returns; so does one that lies further
             in; the chain of handlers, the stack and the callee-saved registers are
             as they were, and the direction flag is clear.
  nested     a guard within a guard: the inner one has the exception; one raised
             behind it goes to the outer one.
  filter     it sees the exception's code; what it declines goes to the next guard;
             what it continues goes on where it was raised.
  stress     100000 exceptions of every kind on one thread, then on four at once: the
             stack does not grow.

  Usage: GUARDT.EXE. Output: "GUARDT: PASS|FAIL <check> <value>" on the console and
  COM1, the last line "GUARDT: RESULT pass=<n> fail=<m>". Exit code: the failures.
===========================================================================*/
#include "excore.h"

#define REPORT_PREFIX           "GUARDT: "
#define LINE_BYTES              200u
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define INFINITE_               0xFFFFFFFFUL
#define NONCONTINUABLE          1u              /* EXCEPTION_NONCONTINUABLE */
#define UNWINDING               6u              /* EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND */
#define OWN_EXCEPTION           0xE0465857u
#define ACCESS_VIOLATION        0xC0000005u
#define SERVER_UNAVAILABLE      1722u           /* RPC_S_SERVER_UNAVAILABLE */
#define STRESS_EXCEPTIONS       100000u
#define STRESS_THREADS          4u
#define DIRECTION_FLAG          0x400u

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, DWORD, DWORD (WINAPI *)(PVOID), PVOID, DWORD, DWORD *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedExchangeAdd(LONG volatile *, LONG);

static DWORD g_passed, g_failed;

static char *PutText(char *to, const char *text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

static char *PutHex(char *to, ULONG number)
{
    int digit;
    for (digit = 7; digit >= 0; digit--) *to++ = "0123456789ABCDEF"[(number >> (4 * digit)) & 15];
    *to = 0;
    return to;
}

static char *PutNumber(char *to, DWORD number)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    while (count != 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

static void Say(const char *line)
{
    DWORD bytes = 0, written;
    int attempt;
    while (line[bytes] != 0) bytes++;
    WriteFile(GetStdHandle((DWORD)-11), line, bytes, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        HANDLE serial = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (serial != INVALID_HANDLE_VALUE) {
            WriteFile(serial, line, bytes, &written, NULL);
            CloseHandle(serial);
            return;
        }
        Sleep(4);
    }
}

static void Check(BOOL isRight, const char *check, ULONG value)
{
    char line[LINE_BYTES];
    PutText(PutHex(PutText(PutText(PutText(PutText(line, REPORT_PREFIX), isRight ? "PASS " : "FAIL "), check), " "), value), "\r\n");
    Say(line);
    if (isRight) g_passed++; else g_failed++;
}

static void Same(const char *check, ULONG value, ULONG expected) { Check(value == expected, check, value); }

/*---------------------------------------------------------------------------
  What is called under the guard.
---------------------------------------------------------------------------*/
typedef struct { ULONG Code, Flags; LONG Ran; } RAISE;

static void __cdecl Return(void *argument) { InterlockedIncrement(&((RAISE *)argument)->Ran); }

static void __cdecl ReadNowhere(void *argument)
{
    InterlockedIncrement(&((RAISE *)argument)->Ran);
    *(volatile ULONG *)4 = 1;
}

/* An access violation in the middle of a string instruction that goes backwards. */
static void __cdecl StoreBackwards(void *argument)
{
    InterlockedIncrement(&((RAISE *)argument)->Ran);
    ULONG target = 0x100, count = 4;
    __asm__ volatile ("std; rep stosl; cld" : "+D"(target), "+c"(count) : "a"((ULONG)0) : "memory", "cc");
}

static void __cdecl Raise(void *argument)
{
    RAISE *raise = (RAISE *)argument;
    InterlockedIncrement(&raise->Ran);
    RaiseException(raise->Code, raise->Flags, 0, NULL);
    InterlockedExchangeAdd(&raise->Ran, 100);                               /* it has been continued */
}

/*---------------------------------------------------------------------------
  A frame between the guard and the exception: what a __finally block is made of.
---------------------------------------------------------------------------*/
typedef struct FRAME_ {
    struct FRAME_ *Next;                        /* EXCEPTION_REGISTRATION_RECORD */
    PVOID          Handler;
    LONG           Searched, Unwound, WasSearchedFirst;
} FRAME;

static int __cdecl FrameHandler(const DWORD *record, FRAME *frame, PVOID context, PVOID dispatcher)
{
    (void)context; (void)dispatcher;
    if (record[1] & UNWINDING) {
        if (frame->Unwound++ == 0) frame->WasSearchedFirst = frame->Searched;
    } else {
        frame->Searched++;
    }
    return 1;                                   /* ExceptionContinueSearch */
}

static FRAME *CurrentFrame(void) { FRAME *frame; __asm__ volatile ("movl %%fs:0, %0" : "=r"(frame)); return frame; }
static void   SetFrame(FRAME *frame) { __asm__ volatile ("movl %0, %%fs:0" : : "r"(frame) : "memory"); }

/*---------------------------------------------------------------------------
  The guard: what is as it was afterwards.
---------------------------------------------------------------------------*/
typedef struct { ULONG Code, Stack[2], Registers[2][4], Flags; } GUARDED;           /* [0] before, [1] afterwards */

/* ExCoreGuardedCall with known values in the callee-saved registers. */
__attribute__((naked, noinline)) static void __cdecl CallAndLook(EXCORE_GUARDED_ROUTINE routine, void *argument, GUARDED *guarded)
{
    __asm__ volatile (
        "pushl %ebp\n\tpushl %ebx\n\tpushl %esi\n\tpushl %edi\n\t"
        "movl 28(%esp), %eax\n\t"               /* guarded */
        "pushl %eax\n\t"
        "movl %esp, 4(%eax)\n\t"
        "movl $0x11111111, %ebx\n\tmovl $0x22222222, %esi\n\tmovl $0x33333333, %edi\n\tmovl $0x44444444, %ebp\n\t"
        "movl %ebx, 12(%eax)\n\tmovl %esi, 16(%eax)\n\tmovl %edi, 20(%eax)\n\tmovl %ebp, 24(%eax)\n\t"
        "pushl 28(%esp)\n\t"                    /* argument */
        "pushl 28(%esp)\n\t"                    /* routine */
        "call *__imp__ExCoreGuardedCall@8\n\t"
        "pushfl\n\t"
        "movl 4(%esp), %ecx\n\t"                /* guarded */
        "movl %eax, 0(%ecx)\n\t"
        "popl 44(%ecx)\n\t"
        "movl %esp, 8(%ecx)\n\t"
        "movl %ebx, 28(%ecx)\n\tmovl %esi, 32(%ecx)\n\tmovl %edi, 36(%ecx)\n\tmovl %ebp, 40(%ecx)\n\t"
        "popl %eax\n\t"
        "popl %edi\n\tpopl %esi\n\tpopl %ebx\n\tpopl %ebp\n\t"
        "ret\n");
}
static void CheckGuarded(const char *check, EXCORE_GUARDED_ROUTINE routine, ULONG code, ULONG flags, ULONG expected)
{
    RAISE raise = { code, flags, 0 };
    GUARDED guarded;
    FRAME *before = CurrentFrame();
    char line[LINE_BYTES];
    int index;
    BOOL isAsBefore;
    guarded.Code = 0xFFFFFFFF;
    CallAndLook(routine, &raise, &guarded);
    Same(check, guarded.Code, expected);
    isAsBefore = CurrentFrame() == before && guarded.Stack[0] == guarded.Stack[1] && (guarded.Flags & DIRECTION_FLAG) == 0 && raise.Ran == 1;
    for (index = 0; index < 4; index++) if (guarded.Registers[0][index] != guarded.Registers[1][index]) isAsBefore = FALSE;
    PutText(PutText(line, check), ": handlers, stack, registers, flags as before");
    Check(isAsBefore, line, guarded.Flags);
}

static void TestCodes(void)
{
    CheckGuarded("a routine that returns", Return, 0, 0, 0);
    CheckGuarded("an access violation", ReadNowhere, 0, 0, ACCESS_VIOLATION);
    CheckGuarded("an access violation on the way down", StoreBackwards, 0, 0, ACCESS_VIOLATION);
    CheckGuarded("an exception that may be continued", Raise, OWN_EXCEPTION, 0, OWN_EXCEPTION);
    CheckGuarded("an exception that must not be continued", Raise, OWN_EXCEPTION, NONCONTINUABLE, OWN_EXCEPTION);
}

/*---------------------------------------------------------------------------
  The RPC runtime's exception.
---------------------------------------------------------------------------*/
typedef VOID (WINAPI *RPC_RAISE)(LONG status);
static RPC_RAISE g_rpcRaise;
static void __cdecl RaiseForRpc(void *argument) { (void)argument; g_rpcRaise((LONG)SERVER_UNAVAILABLE); }

static void TestRpc(void)
{
    HMODULE runtime = LoadLibraryW(L"rpcrt4.dll");
    g_rpcRaise = runtime != NULL ? (RPC_RAISE)GetProcAddress(runtime, "RpcRaiseException") : NULL;
    if (g_rpcRaise == NULL) { Check(FALSE, "the RPC runtime is there", 0); return; }
    Same("RpcRaiseException", ExCoreGuardedCall(RaiseForRpc, NULL), SERVER_UNAVAILABLE);
}

/*---------------------------------------------------------------------------
  Frames in between, guards in guards, filters.
---------------------------------------------------------------------------*/
static LONG g_sawSearch, g_sawUnwind, g_wrongOrder;
static int __cdecl CountingHandler(const DWORD *record, FRAME *frame, PVOID context, PVOID dispatcher)
{
    int answer = FrameHandler(record, frame, context, dispatcher);
    if (record[1] & UNWINDING) {
        InterlockedIncrement(&g_sawUnwind);
        if (frame->WasSearchedFirst == 0) InterlockedIncrement(&g_wrongOrder);
    } else {
        InterlockedIncrement(&g_sawSearch);
    }
    return answer;
}

typedef struct { RAISE Raise; EXCORE_GUARDED_ROUTINE Routine; int Frames; } FRAMED;
static void __cdecl CallInFrames(void *argument)
{
    FRAMED *framed = (FRAMED *)argument;
    FRAME frame = { CurrentFrame(), (PVOID)CountingHandler, 0, 0, 0 };
    if (framed->Frames-- == 0) { framed->Routine(&framed->Raise); return; }
    SetFrame(&frame);
    CallInFrames(framed);
    SetFrame(frame.Next);
}

static void TestFrames(void)
{
    static const ULONG kFlags[] = { 0, NONCONTINUABLE };
    int index;
    for (index = 0; index < 3; index++) {
        FRAMED framed = { { OWN_EXCEPTION, index < 2 ? kFlags[index] : 0, 0 }, index < 2 ? Raise : ReadNowhere, 5 };
        FRAME *before = CurrentFrame();
        ULONG code;
        g_sawSearch = g_sawUnwind = g_wrongOrder = 0;
        code = ExCoreGuardedCall(CallInFrames, &framed);
        Same("five frames in between: the exception's code", code, index < 2 ? OWN_EXCEPTION : ACCESS_VIOLATION);
        Same("... each is asked, once", (ULONG)g_sawSearch, 5);
        Same("... and unwound, once", (ULONG)g_sawUnwind, 5);
        Same("... first asked, then unwound", (ULONG)g_wrongOrder, 0);
        Check(CurrentFrame() == before, "... and none is left", 0);
    }
}

static ULONG g_innerCode;
static void __cdecl GuardWithin(void *argument)
{
    RAISE inner = { 0xE0000001, NONCONTINUABLE, 0 };
    g_innerCode = ExCoreGuardedCall(Raise, &inner);
    Raise(argument);
}

static LONG  g_filterCalls, g_filterAnswer;
static ULONG g_filterCode;
static LONG WINAPI Filter(ULONG code) { g_filterCalls++; g_filterCode = code; return g_filterAnswer; }

static void __cdecl FilteredWithin(void *argument)
{
    g_innerCode = 0;
    g_innerCode = ExCoreGuardedCallFiltered(Raise, argument, Filter);
}

static void TestNestedAndFiltered(void)
{
    RAISE raise = { 0xE0000002, 0, 0 };
    FRAME *before = CurrentFrame();
    Same("a guard within a guard: the outer one has the second exception", ExCoreGuardedCall(GuardWithin, &raise), 0xE0000002);
    Same("... the inner one the first", g_innerCode, 0xE0000001);
    Check(CurrentFrame() == before, "... no handler is left", 0);

    raise.Flags = NONCONTINUABLE;
    g_filterCalls = 0; g_filterAnswer = EXCORE_EXCEPTION_EXECUTE_HANDLER;
    Same("a filter that takes it", ExCoreGuardedCallFiltered(Raise, &raise, Filter), 0xE0000002);
    Check(g_filterCalls == 1 && g_filterCode == 0xE0000002, "... is asked once, with the code", g_filterCode);

    g_filterCalls = 0; g_filterAnswer = EXCORE_EXCEPTION_CONTINUE_SEARCH;
    Same("a filter that declines: the outer guard has it", ExCoreGuardedCall(FilteredWithin, &raise), 0xE0000002);
    Check(g_filterCalls == 1 && g_innerCode == 0, "... and the inner call has not returned", g_innerCode);
    Check(CurrentFrame() == before, "... no handler is left", 0);

    raise.Flags = 0; raise.Ran = 0;
    g_filterCalls = 0; g_filterAnswer = EXCORE_EXCEPTION_CONTINUE_EXECUTION;
    Same("a filter that continues", ExCoreGuardedCallFiltered(Raise, &raise, Filter), 0);
    Check(g_filterCalls == 1 && raise.Ran == 101, "... the routine goes on where it was", (ULONG)raise.Ran);
}

/*---------------------------------------------------------------------------
  Many of them.
---------------------------------------------------------------------------*/
static LONG volatile g_wrongCodes, g_stackMoved;

static DWORD WINAPI Stress(PVOID parameter)
{
    ULONG index, exceptions = (ULONG)(ULONG_PTR)parameter;
    for (index = 0; index < exceptions; index++) {
        RAISE raise = { 0xE0000000 + (index & 0xFFFF), index & NONCONTINUABLE, 0 };
        ULONG stackBefore, stackAfter, code, expected = raise.Code;
        __asm__ volatile ("movl %%esp, %0" : "=r"(stackBefore));
        if (index % 3 == 0) { code = ExCoreGuardedCall(ReadNowhere, &raise); expected = ACCESS_VIOLATION; }
        else code = ExCoreGuardedCall(Raise, &raise);
        __asm__ volatile ("movl %%esp, %0" : "=r"(stackAfter));
        if (code != expected) InterlockedIncrement(&g_wrongCodes);
        if (stackAfter != stackBefore) InterlockedIncrement(&g_stackMoved);
    }
    return 0;
}

static void TestStress(void)
{
    HANDLE threads[STRESS_THREADS];
    DWORD threadId;
    int index;
    Stress((PVOID)(ULONG_PTR)STRESS_EXCEPTIONS);
    Check(g_wrongCodes == 0 && g_stackMoved == 0, "100000 exceptions on one thread", (ULONG)(g_wrongCodes + g_stackMoved));
    for (index = 0; index < (int)STRESS_THREADS; index++) threads[index] = CreateThread(NULL, 0, Stress, (PVOID)(ULONG_PTR)(STRESS_EXCEPTIONS / STRESS_THREADS), 0, &threadId);
    for (index = 0; index < (int)STRESS_THREADS; index++) { WaitForSingleObject(threads[index], INFINITE_); CloseHandle(threads[index]); }
    Check(g_wrongCodes == 0 && g_stackMoved == 0, "... and on four threads", (ULONG)(g_wrongCodes + g_stackMoved));
}

void start(void)
{
    char line[LINE_BYTES];
    TestCodes();
    TestRpc();
    TestFrames();
    TestNestedAndFiltered();
    TestStress();
    PutText(PutNumber(PutText(PutNumber(PutText(line, REPORT_PREFIX "RESULT pass="), g_passed), " fail="), g_failed), "\r\n");
    Say(line);
    ExitProcess(g_failed);
}
