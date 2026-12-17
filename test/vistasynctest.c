/*===========================================================================
  vistasynctest.c -- VISTASYN.EXE: on-target test of Windows Vista's slim
                     reader/writer locks, condition variables and one-time
                     initialization on Windows 2000 + ExWrapper (the augmented
                     kernel32 and ntdll, ExNtdll's port of Vista SP2's code,
                     modules/exntdll/exntdll_vistasync.c, and ExKernel's
                     kernel32 halves, modules/exkernel/exkernel_vistasync.c).

  It imports the functions from kernel32 by name, as a program built for
  Vista does (Windows 7's TryAcquireSRWLockExclusive / Shared it looks up), so
  the loader's way through the augmented kernel32's forwarders to ntdll and on
  to ExNtdll is part of the test. The checks:
    exports         kernel32 exports every name; ntdll exports the Rtl*
                    names; each kernel32 forwarder lands on ntdll's routine;
    srw-words       the lock word after each call, as Vista leaves it
                    (1 for an exclusive owner, 0x11 per shared owner...), and
                    the Try functions;
    cv-results      a sleep's result and last error as Vista's kernel32 sets
                    them: FALSE + ERROR_TIMEOUT after a timeout (also after
                    0 ms), TRUE + 0 after a wake, ERROR_INVALID_PARAMETER for
                    a bad SleepConditionVariableSRW flag; the lock is held
                    again on return either way;
    timeout-length  a 100 ms sleep nobody ends takes about 100 ms;
    initonce        every flag check and state of InitOnceBeginInitialize /
                    InitOnceComplete / InitOnceExecuteOnce, and their last
                    errors (ExecuteOnce leaves the function's own);
    srw-exclusive   threads that take a lock exclusively never overlap and
                    lose no update;
    srw-mixed       shared owners overlap only with each other;
    cv-cs / cv-srw  producers and consumers over a critical section / an SRW
                    lock: every item arrives once, no wait is lost (with and
                    without short timeouts);
    cv-shared       waiters in shared mode follow a writer's generations;
    initonce-race   threads racing InitOnceExecuteOnce: one initialization
                    (two when the first fails), everyone gets its context;
    handles         threads that waited leave no handle behind (the keyed
                    event's per-thread event is closed when a thread ends);
    createex        CreateEventEx / CreateMutexEx / CreateSemaphoreEx /
                    CreateWaitableTimerEx (A and W): each flag's object,
                    Vista's flag checks (ERROR_INVALID_PARAMETER), the access
                    asked for and no more (SetEvent on a SYNCHRONIZE-only
                    handle is refused), ERROR_ALREADY_EXISTS for a name that
                    exists, one namespace with Windows 2000's CreateEvent /
                    OpenEvent, ERROR_FILENAME_EXCED_RANGE for an ANSI name too
                    long.
  On a machine with several processors the threads run on all of them; the
  PEB's processor count decides Vista's spinning (none on one processor).
  One "VISTASYN: PASS|FAIL <check> ..." line per check (console and COM1),
  "VISTASYN: RESULT pass=<n> fail=<m>" at the end; the exit code is the
  number of failures.
===========================================================================*/
#include "excore.h"

typedef DWORD (WINAPI *TEST_THREAD_ROUTINE)(PVOID parameter);

typedef struct _CRITICAL_SECTION_ {
    PVOID DebugInfo;
    LONG  LockCount, RecursionCount;
    HANDLE OwningThread, LockSemaphore;
    ULONG_PTR SpinCount;
} CRITICAL_SECTION_;

typedef struct _SRWLOCK_ { PVOID Ptr; } SRWLOCK_;
typedef struct _CONDITION_VARIABLE_ { PVOID Ptr; } CONDITION_VARIABLE_;
typedef struct _INIT_ONCE_ { PVOID Ptr; } INIT_ONCE_;
typedef BOOL (WINAPI *INIT_ONCE_FUNCTION_)(INIT_ONCE_ *initOnce, PVOID parameter, PVOID *context);

/* Windows Vista's kernel32 functions, by name. */
__declspec(dllimport) VOID WINAPI InitializeSRWLock(SRWLOCK_ *lock);
__declspec(dllimport) VOID WINAPI AcquireSRWLockExclusive(SRWLOCK_ *lock);
__declspec(dllimport) VOID WINAPI AcquireSRWLockShared(SRWLOCK_ *lock);
__declspec(dllimport) VOID WINAPI ReleaseSRWLockExclusive(SRWLOCK_ *lock);
__declspec(dllimport) VOID WINAPI ReleaseSRWLockShared(SRWLOCK_ *lock);
__declspec(dllimport) VOID WINAPI InitializeConditionVariable(CONDITION_VARIABLE_ *condition);
__declspec(dllimport) VOID WINAPI WakeConditionVariable(CONDITION_VARIABLE_ *condition);
__declspec(dllimport) VOID WINAPI WakeAllConditionVariable(CONDITION_VARIABLE_ *condition);
__declspec(dllimport) BOOL WINAPI SleepConditionVariableCS(CONDITION_VARIABLE_ *condition, CRITICAL_SECTION_ *section,
                                                           DWORD milliseconds);
__declspec(dllimport) BOOL WINAPI SleepConditionVariableSRW(CONDITION_VARIABLE_ *condition, SRWLOCK_ *lock,
                                                            DWORD milliseconds, ULONG flags);
__declspec(dllimport) VOID WINAPI InitOnceInitialize(INIT_ONCE_ *initOnce);
__declspec(dllimport) BOOL WINAPI InitOnceBeginInitialize(INIT_ONCE_ *initOnce, DWORD flags, BOOL *pending,
                                                          PVOID *context);
__declspec(dllimport) BOOL WINAPI InitOnceComplete(INIT_ONCE_ *initOnce, DWORD flags, PVOID context);
__declspec(dllimport) BOOL WINAPI InitOnceExecuteOnce(INIT_ONCE_ *initOnce, INIT_ONCE_FUNCTION_ function,
                                                      PVOID parameter, PVOID *context);
typedef BOOLEAN (WINAPI *TRY_ACQUIRE_FUNCTION)(SRWLOCK_ *lock);
__declspec(dllimport) HANDLE WINAPI CreateEventExW(PVOID attributes, LPCWSTR name, DWORD flags, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateEventExA(PVOID attributes, LPCSTR name, DWORD flags, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateMutexExW(PVOID attributes, LPCWSTR name, DWORD flags, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateMutexExA(PVOID attributes, LPCSTR name, DWORD flags, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateSemaphoreExW(PVOID attributes, LONG initialCount, LONG maximumCount,
                                                       LPCWSTR name, DWORD flags, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateSemaphoreExA(PVOID attributes, LONG initialCount, LONG maximumCount,
                                                       LPCSTR name, DWORD flags, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateWaitableTimerExW(PVOID attributes, LPCWSTR name, DWORD flags, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateWaitableTimerExA(PVOID attributes, LPCSTR name, DWORD flags, DWORD access);

/* Windows 2000's own. */
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, TEST_THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) BOOL    WINAPI SwitchToThread(void);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(CRITICAL_SECTION_ *);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *);
__declspec(dllimport) BOOL    WINAPI TryEnterCriticalSection(CRITICAL_SECTION_ *);
__declspec(dllimport) VOID    WINAPI DeleteCriticalSection(CRITICAL_SECTION_ *);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) VOID    WINAPI GetSystemInfo(SYSTEM_INFO *);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL    WINAPI ReleaseMutex(HANDLE);
__declspec(dllimport) BOOL    WINAPI ReleaseSemaphore(HANDLE, LONG, LONG *);
__declspec(dllimport) BOOL    WINAPI SetWaitableTimer(HANDLE, const LARGE_INTEGER *, LONG, PVOID, PVOID, BOOL);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenEventA(DWORD, BOOL, LPCSTR);

#define INFINITE_                    0xFFFFFFFFUL
#define ERROR_TIMEOUT_               1460UL
#define ERROR_GEN_FAILURE_           31UL
#define ERROR_INVALID_PARAMETER_     87UL
#define CONDITION_VARIABLE_LOCKMODE_SHARED_ 1UL
#define INIT_ONCE_CHECK_ONLY_        1UL
#define INIT_ONCE_ASYNC_             2UL
#define INIT_ONCE_INIT_FAILED_       4UL
#define MAXIMUM_THREADS              16
#define ERROR_ACCESS_DENIED_         5UL
#define ERROR_ALREADY_EXISTS_        183UL
#define ERROR_NOT_OWNER_             288UL
#define ERROR_FILENAME_EXCED_RANGE_  206UL
#define WAIT_TIMEOUT_                0x102UL
#define SYNCHRONIZE_                 0x00100000UL
#define EVENT_MODIFY_STATE_          0x0002UL
#define EVENT_ALL_ACCESS_            0x001F0003UL
#define MUTEX_ALL_ACCESS_            0x001F0001UL
#define SEMAPHORE_ALL_ACCESS_        0x001F0003UL
#define TIMER_ALL_ACCESS_            0x001F0003UL
#define CREATE_EVENT_MANUAL_RESET_   1UL
#define CREATE_EVENT_INITIAL_SET_    2UL
#define CREATE_MUTEX_INITIAL_OWNER_  1UL
#define CREATE_WAITABLE_TIMER_MANUAL_RESET_ 1UL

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

/* One verdict line: "VISTASYN: PASS|FAIL <check> <detail>". */
static void Verdict(BOOL ok, const char *check, const char *detail)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "VISTASYN: PASS " : "VISTASYN: FAIL ");
    Emit(check);
    if (detail != NULL) { Emit(" "); Emit(detail); }
    Emit("\n");
}

/* A failure found inside a thread: counted, reported once per check. */
static LONG volatile g_threadFailures;
static void ThreadFailure(void) { InterlockedIncrement(&g_threadFailures); }

/* Run `count` copies of `routine`, each given its index; wait for all. */
typedef struct _THREAD_ARGUMENT { PVOID shared; DWORD index; } THREAD_ARGUMENT;
static BOOL RunThreads(DWORD count, TEST_THREAD_ROUTINE routine, PVOID shared)
{
    HANDLE threads[MAXIMUM_THREADS];
    THREAD_ARGUMENT arguments[MAXIMUM_THREADS];
    DWORD index, id;
    BOOL ok = TRUE;
    if (count > MAXIMUM_THREADS) count = MAXIMUM_THREADS;
    for (index = 0; index < count; index++) {
        arguments[index].shared = shared;
        arguments[index].index = index;
        threads[index] = CreateThread(NULL, 0, routine, &arguments[index], 0, &id);
        if (threads[index] == NULL) ok = FALSE;
    }
    for (index = 0; index < count; index++) {
        if (threads[index] == NULL) continue;
        if (WaitForSingleObject(threads[index], 600000) != 0) ok = FALSE;    /* a lost wake-up hangs */
        CloseHandle(threads[index]);
    }
    return ok;
}

static DWORD NextRandom(DWORD *state)
{
    DWORD x = *state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return *state = x ? x : 0x9E3779B9u;
}

static ULONG_PTR Word(const void *primitive) { return *(ULONG_PTR volatile const *)primitive; }

/*===========================================================================
  exports
===========================================================================*/
static void CheckExports(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const char *const forwarded[][2] = {
        { "InitializeSRWLock", "RtlInitializeSRWLock" },
        { "AcquireSRWLockExclusive", "RtlAcquireSRWLockExclusive" },
        { "AcquireSRWLockShared", "RtlAcquireSRWLockShared" },
        { "ReleaseSRWLockExclusive", "RtlReleaseSRWLockExclusive" },
        { "ReleaseSRWLockShared", "RtlReleaseSRWLockShared" },
        { "TryAcquireSRWLockExclusive", "RtlTryAcquireSRWLockExclusive" },
        { "TryAcquireSRWLockShared", "RtlTryAcquireSRWLockShared" },
        { "InitializeConditionVariable", "RtlInitializeConditionVariable" },
        { "WakeConditionVariable", "RtlWakeConditionVariable" },
        { "WakeAllConditionVariable", "RtlWakeAllConditionVariable" },
        { "InitOnceInitialize", "RtlRunOnceInitialize" } };
    static const char *const kernel32Own[] = {
        "SleepConditionVariableCS", "SleepConditionVariableSRW", "InitOnceBeginInitialize",
        "InitOnceComplete", "InitOnceExecuteOnce" };
    static const char *const ntdllOnly[] = {
        "RtlUpdateClonedSRWLock", "RtlSleepConditionVariableCS", "RtlSleepConditionVariableSRW",
        "RtlRunOnceBeginInitialize", "RtlRunOnceComplete", "RtlRunOnceExecuteOnce" };
    HMODULE kernel32 = GetModuleHandleW(kernel32Name), ntdll = GetModuleHandleW(ntdllName);
    DWORD index;
    BOOL ok = TRUE;
    for (index = 0; index < sizeof(forwarded) / sizeof(forwarded[0]); index++) {
        FARPROC viaKernel32 = GetProcAddress(kernel32, forwarded[index][0]);
        FARPROC viaNtdll = GetProcAddress(ntdll, forwarded[index][1]);
        if (viaKernel32 == NULL || viaNtdll == NULL || viaKernel32 != viaNtdll) {
            ok = FALSE;
            Emit("VISTASYN: INFO not the same routine: ");
            Emit(forwarded[index][0]);
            Emit("\n");
        }
    }
    for (index = 0; index < sizeof(kernel32Own) / sizeof(kernel32Own[0]); index++)
        if (GetProcAddress(kernel32, kernel32Own[index]) == NULL) { ok = FALSE; Emit("VISTASYN: INFO missing "); Emit(kernel32Own[index]); Emit("\n"); }
    for (index = 0; index < sizeof(ntdllOnly) / sizeof(ntdllOnly[0]); index++)
        if (GetProcAddress(ntdll, ntdllOnly[index]) == NULL) { ok = FALSE; Emit("VISTASYN: INFO missing "); Emit(ntdllOnly[index]); Emit("\n"); }
    Verdict(ok, "exports", "(kernel32's 16 names, ntdll's 17; kernel32's forwarders land on ntdll's routines)");
}

/*===========================================================================
  srw-words, cv-results, timeout-length, initonce
===========================================================================*/
static TRY_ACQUIRE_FUNCTION g_tryExclusive, g_tryShared;

static void CheckSrwWords(void)
{
    SRWLOCK_ lock;
    BOOL ok = TRUE;
    InitializeSRWLock(&lock);
    ok &= Word(&lock) == 0;
    AcquireSRWLockExclusive(&lock);
    ok &= Word(&lock) == 1;
    ok &= !g_tryExclusive(&lock) && !g_tryShared(&lock) && Word(&lock) == 1;
    ReleaseSRWLockExclusive(&lock);
    ok &= Word(&lock) == 0;
    AcquireSRWLockShared(&lock);
    AcquireSRWLockShared(&lock);
    ok &= Word(&lock) == 0x21;
    ok &= g_tryShared(&lock) && Word(&lock) == 0x31;
    ok &= !g_tryExclusive(&lock) && Word(&lock) == 0x31;
    ReleaseSRWLockShared(&lock);
    ReleaseSRWLockShared(&lock);
    ok &= Word(&lock) == 0x11;
    ReleaseSRWLockShared(&lock);
    ok &= Word(&lock) == 0;
    ok &= g_tryExclusive(&lock) && Word(&lock) == 1;
    ReleaseSRWLockExclusive(&lock);
    ok &= g_tryShared(&lock) && Word(&lock) == 0x11;
    ReleaseSRWLockShared(&lock);
    ok &= Word(&lock) == 0;
    Verdict(ok, "srw-words", ok ? "(0, 1, 0x21, 0x31, 0x11 as Vista)" : "(a word differs from Vista's)");
}

/* A thread that wakes a condition variable after a pause, once its waiter
   is likely parked. */
typedef struct _WAKER { CONDITION_VARIABLE_ *condition; DWORD delayMs; } WAKER;
static DWORD WINAPI WakeLater(PVOID raw)
{
    WAKER *waker = (WAKER *)raw;
    Sleep(waker->delayMs);
    WakeConditionVariable(waker->condition);
    return 0;
}

static void CheckCvResults(void)
{
    CONDITION_VARIABLE_ condition;
    CRITICAL_SECTION_ section;
    SRWLOCK_ lock;
    BOOL ok = TRUE, result;
    DWORD error, started, elapsed, id;
    HANDLE thread;
    WAKER waker;

    InitializeConditionVariable(&condition);
    InitializeCriticalSection(&section);
    InitializeSRWLock(&lock);
    ok &= Word(&condition) == 0;
    WakeConditionVariable(&condition);
    WakeAllConditionVariable(&condition);
    ok &= Word(&condition) == 0;

    EnterCriticalSection(&section);
    SetLastError(0xDEAD);
    result = SleepConditionVariableCS(&condition, &section, 0);
    error = GetLastError();
    ok &= !result && error == ERROR_TIMEOUT_ && Word(&condition) == 0;
    ok &= section.OwningThread != NULL && section.RecursionCount == 1;      /* held again */
    if (result || error != ERROR_TIMEOUT_) { Emit("VISTASYN: INFO 0 ms CS sleep -> "); EmitDecimal(result); Emit(" error "); EmitDecimal(error); Emit("\n"); }

    /* a wake: TRUE and last error 0 */
    waker.condition = &condition;
    waker.delayMs = 50;
    thread = CreateThread(NULL, 0, WakeLater, &waker, 0, &id);
    SetLastError(0xDEAD);
    result = SleepConditionVariableCS(&condition, &section, 10000);
    error = GetLastError();
    ok &= result && error == 0 && section.RecursionCount == 1;
    if (!result || error != 0) { Emit("VISTASYN: INFO woken CS sleep -> "); EmitDecimal(result); Emit(" error "); EmitDecimal(error); Emit("\n"); }
    WaitForSingleObject(thread, INFINITE_);
    CloseHandle(thread);
    LeaveCriticalSection(&section);

    /* SRW, exclusive and shared, and a bad flag */
    AcquireSRWLockExclusive(&lock);
    result = SleepConditionVariableSRW(&condition, &lock, 0, 0);
    error = GetLastError();
    ok &= !result && error == ERROR_TIMEOUT_ && Word(&lock) == 1 && Word(&condition) == 0;
    SetLastError(0xDEAD);
    result = SleepConditionVariableSRW(&condition, &lock, 0, 2);
    error = GetLastError();
    ok &= !result && error == ERROR_INVALID_PARAMETER_ && Word(&lock) == 1 && Word(&condition) == 0;
    ReleaseSRWLockExclusive(&lock);
    AcquireSRWLockShared(&lock);
    result = SleepConditionVariableSRW(&condition, &lock, 0, CONDITION_VARIABLE_LOCKMODE_SHARED_);
    error = GetLastError();
    ok &= !result && error == ERROR_TIMEOUT_ && Word(&lock) == 0x11;
    waker.delayMs = 50;
    thread = CreateThread(NULL, 0, WakeLater, &waker, 0, &id);
    result = SleepConditionVariableSRW(&condition, &lock, 10000, CONDITION_VARIABLE_LOCKMODE_SHARED_);
    error = GetLastError();
    ok &= result && error == 0 && Word(&lock) == 0x11;
    WaitForSingleObject(thread, INFINITE_);
    CloseHandle(thread);
    ReleaseSRWLockShared(&lock);
    Verdict(ok, "cv-results", "(timeout: FALSE + ERROR_TIMEOUT; wake: TRUE + 0; bad flag: ERROR_INVALID_PARAMETER)");

    /* a 100 ms sleep nobody ends */
    EnterCriticalSection(&section);
    started = GetTickCount();
    result = SleepConditionVariableCS(&condition, &section, 100);
    elapsed = GetTickCount() - started;
    LeaveCriticalSection(&section);
    Emit("VISTASYN: INFO a 100 ms sleep took ");
    EmitDecimal(elapsed);
    Emit(" ms\n");
    Verdict(!result && elapsed >= 80 && elapsed < 1000 && Word(&condition) == 0, "timeout-length", NULL);
    DeleteCriticalSection(&section);
}

static DWORD g_initCalls;
static BOOL WINAPI InitFunction(INIT_ONCE_ *initOnce, PVOID parameter, PVOID *context)
{
    (void)initOnce;
    g_initCalls++;
    if (parameter == NULL) {
        SetLastError(0x1234);             /* the function's own error, which Vista keeps */
        return FALSE;
    }
    if (context != NULL) *context = parameter;
    return TRUE;
}

static void CheckInitOnce(void)
{
    INIT_ONCE_ once;
    BOOL ok = TRUE, pending, result;
    PVOID context;
    DWORD error;

    InitOnceInitialize(&once);
    ok &= Word(&once) == 0;
    result = InitOnceBeginInitialize(&once, 3, &pending, &context);
    ok &= !result && GetLastError() == ERROR_INVALID_PARAMETER_;
    result = InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY_, &pending, &context);
    error = GetLastError();
    ok &= !result && error == ERROR_GEN_FAILURE_;
    if (result || error != ERROR_GEN_FAILURE_) { Emit("VISTASYN: INFO CHECK_ONLY before -> error "); EmitDecimal(error); Emit("\n"); }
    pending = FALSE;
    result = InitOnceBeginInitialize(&once, 0, &pending, &context);
    ok &= result && pending && Word(&once) == 1;
    result = InitOnceComplete(&once, 0, (PVOID)0x1001);              /* low bits set */
    ok &= !result && GetLastError() == ERROR_INVALID_PARAMETER_;
    result = InitOnceComplete(&once, INIT_ONCE_ASYNC_, NULL);         /* not async */
    ok &= !result && GetLastError() == ERROR_INVALID_PARAMETER_;
    result = InitOnceComplete(&once, 0, (PVOID)0x12340);
    ok &= result && Word(&once) == 0x12342;
    pending = TRUE;
    context = NULL;
    result = InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY_, &pending, &context);
    ok &= result && !pending && context == (PVOID)0x12340;

    /* asynchronous */
    InitOnceInitialize(&once);
    result = InitOnceBeginInitialize(&once, INIT_ONCE_ASYNC_, &pending, &context);
    ok &= result && pending && Word(&once) == 3;
    result = InitOnceBeginInitialize(&once, 0, &pending, &context);
    ok &= !result && GetLastError() == ERROR_INVALID_PARAMETER_;
    result = InitOnceComplete(&once, INIT_ONCE_ASYNC_, (PVOID)0x5550);
    ok &= result && Word(&once) == 0x5552;
    result = InitOnceComplete(&once, INIT_ONCE_ASYNC_, (PVOID)0x6660);
    ok &= !result && GetLastError() == ERROR_GEN_FAILURE_;

    /* a failed initialization goes back to the start */
    InitOnceInitialize(&once);
    InitOnceBeginInitialize(&once, 0, &pending, &context);
    result = InitOnceComplete(&once, INIT_ONCE_INIT_FAILED_, NULL);
    ok &= result && Word(&once) == 0;

    /* ExecuteOnce */
    g_initCalls = 0;
    SetLastError(0);
    result = InitOnceExecuteOnce(&once, InitFunction, NULL, &context);
    error = GetLastError();
    ok &= !result && error == 0x1234 && Word(&once) == 0;
    context = NULL;
    result = InitOnceExecuteOnce(&once, InitFunction, (PVOID)0x7770, &context);
    ok &= result && context == (PVOID)0x7770 && Word(&once) == 0x7772;
    context = NULL;
    result = InitOnceExecuteOnce(&once, InitFunction, (PVOID)0x8880, &context);
    ok &= result && context == (PVOID)0x7770 && g_initCalls == 2;
    Verdict(ok, "initonce", "(Begin / Complete / ExecuteOnce: states, flag checks, last errors)");
}

/*===========================================================================
  srw-exclusive, srw-mixed
===========================================================================*/
typedef struct _SRW_TEST {
    SRWLOCK_      lock;
    LONG volatile writersInside, readersInside;
    DWORD         first, second;         /* changed only under the exclusive lock */
    DWORD         iterations;
    int           mixed;
} SRW_TEST;

static DWORD WINAPI SrwThread(PVOID raw)
{
    THREAD_ARGUMENT *argument = (THREAD_ARGUMENT *)raw;
    SRW_TEST *test = (SRW_TEST *)argument->shared;
    DWORD random = 0x1234567u + argument->index * 7919u, round;
    BOOL writer = !test->mixed || (argument->index % 3) == 0;
    for (round = 0; round < test->iterations; round++) {
        DWORD choice = NextRandom(&random);
        if (writer && (!test->mixed || (choice & 3) != 0)) {
            if ((choice & 0x70) == 0) {
                if (!g_tryExclusive(&test->lock)) continue;
            } else {
                AcquireSRWLockExclusive(&test->lock);
            }
            if (InterlockedIncrement(&test->writersInside) != 1 || test->readersInside != 0) ThreadFailure();
            test->first++;
            if ((choice & 0xFF) == 7) SwitchToThread();       /* preempted while owning it */
            test->second++;
            InterlockedDecrement(&test->writersInside);
            ReleaseSRWLockExclusive(&test->lock);
        } else {
            if ((choice & 0x70) == 0) {
                if (!g_tryShared(&test->lock)) continue;
            } else {
                AcquireSRWLockShared(&test->lock);
            }
            InterlockedIncrement(&test->readersInside);
            if (test->writersInside != 0 || test->first != test->second) ThreadFailure();
            if ((choice & 0xFF) == 9) SwitchToThread();
            InterlockedDecrement(&test->readersInside);
            ReleaseSRWLockShared(&test->lock);
        }
    }
    return 0;
}

static void CheckSrwStress(int mixed, DWORD threads)
{
    SRW_TEST test;
    DWORD started = GetTickCount();
    BOOL ran;
    test.writersInside = test.readersInside = 0;
    test.first = test.second = 0;
    test.iterations = 50000;
    test.mixed = mixed;
    InitializeSRWLock(&test.lock);
    g_threadFailures = 0;
    ran = RunThreads(threads, SrwThread, &test);
    Emit("VISTASYN: INFO ");
    Emit(mixed ? "srw-mixed" : "srw-exclusive");
    Emit(": ");
    EmitDecimal(threads);
    Emit(" threads x 50000 in ");
    EmitDecimal(GetTickCount() - started);
    Emit(" ms, ");
    EmitDecimal(test.first);
    Emit(" exclusive sections\n");
    Verdict(ran && g_threadFailures == 0 && Word(&test.lock) == 0 && test.first == test.second,
            mixed ? "srw-mixed" : "srw-exclusive", NULL);
}

/*===========================================================================
  cv-cs, cv-srw: a bounded queue
===========================================================================*/
#define QUEUE_CAPACITY 8
typedef struct _QUEUE_TEST {
    int                  useSrw, timedWaits;
    CRITICAL_SECTION_    section;
    SRWLOCK_             lock;
    CONDITION_VARIABLE_  notEmpty, notFull;
    DWORD                items[QUEUE_CAPACITY];
    DWORD                head, count;
    DWORD                producers, itemsPerProducer;
    DWORD                consumedCount;
    ULONGLONG            consumedTotal;
} QUEUE_TEST;

static void QueueLock(QUEUE_TEST *test)
{
    if (test->useSrw) AcquireSRWLockExclusive(&test->lock); else EnterCriticalSection(&test->section);
}
static void QueueUnlock(QUEUE_TEST *test)
{
    if (test->useSrw) ReleaseSRWLockExclusive(&test->lock); else LeaveCriticalSection(&test->section);
}
static BOOL QueueSleep(QUEUE_TEST *test, CONDITION_VARIABLE_ *condition, DWORD milliseconds)
{
    if (test->useSrw) return SleepConditionVariableSRW(condition, &test->lock, milliseconds, 0);
    return SleepConditionVariableCS(condition, &test->section, milliseconds);
}

static DWORD WINAPI QueueThread(PVOID raw)
{
    THREAD_ARGUMENT *argument = (THREAD_ARGUMENT *)raw;
    QUEUE_TEST *test = (QUEUE_TEST *)argument->shared;
    DWORD total = test->producers * test->itemsPerProducer, item;
    if (argument->index < test->producers) {
        for (item = 0; item < test->itemsPerProducer; item++) {
            QueueLock(test);
            while (test->count == QUEUE_CAPACITY)
                if (!QueueSleep(test, &test->notFull, INFINITE_)) ThreadFailure();
            test->items[(test->head + test->count) % QUEUE_CAPACITY] =
                argument->index * test->itemsPerProducer + item + 1;
            test->count++;
            QueueUnlock(test);
            if (item & 1) WakeConditionVariable(&test->notEmpty);
            else          WakeAllConditionVariable(&test->notEmpty);
        }
        return 0;
    }
    for (;;) {
        QueueLock(test);
        while (test->count == 0 && test->consumedCount < total) {
            BOOL woken = QueueSleep(test, &test->notEmpty, test->timedWaits ? 1 : INFINITE_);
            if (!woken && (!test->timedWaits || GetLastError() != ERROR_TIMEOUT_)) ThreadFailure();
        }
        if (test->consumedCount == total) {
            QueueUnlock(test);
            WakeAllConditionVariable(&test->notEmpty);
            return 0;
        }
        test->consumedTotal += test->items[test->head];
        test->head = (test->head + 1) % QUEUE_CAPACITY;
        test->count--;
        test->consumedCount++;
        QueueUnlock(test);
        WakeConditionVariable(&test->notFull);
    }
}

static void CheckQueue(int useSrw, int timedWaits, DWORD threads)
{
    static QUEUE_TEST test;               /* zeroed below; static: large */
    DWORD started = GetTickCount(), total;
    ULONGLONG expected;
    BOOL ran;
    BYTE *bytes = (BYTE *)&test;
    DWORD i;
    for (i = 0; i < sizeof(test); i++) bytes[i] = 0;
    test.useSrw = useSrw;
    test.timedWaits = timedWaits;
    InitializeCriticalSection(&test.section);
    test.producers = threads / 2;
    test.itemsPerProducer = 20000;
    g_threadFailures = 0;
    ran = RunThreads(threads, QueueThread, &test);
    total = test.producers * test.itemsPerProducer;
    expected = (ULONGLONG)total * (total + 1) / 2;
    Emit("VISTASYN: INFO ");
    Emit(useSrw ? "cv-srw" : "cv-cs");
    Emit(timedWaits ? " (1 ms waits): " : ": ");
    EmitDecimal(total);
    Emit(" items in ");
    EmitDecimal(GetTickCount() - started);
    Emit(" ms\n");
    Verdict(ran && g_threadFailures == 0 && test.consumedCount == total && test.consumedTotal == expected &&
            Word(&test.notEmpty) == 0 && Word(&test.notFull) == 0 && Word(&test.lock) == 0,
            useSrw ? (timedWaits ? "cv-srw-timed" : "cv-srw") : (timedWaits ? "cv-cs-timed" : "cv-cs"), NULL);
    DeleteCriticalSection(&test.section);
}

/*===========================================================================
  cv-shared: shared waiters follow a writer's generations
===========================================================================*/
typedef struct _GENERATION_TEST {
    SRWLOCK_            lock;
    CONDITION_VARIABLE_ changed;
    DWORD               generation, lastGeneration;
    LONG volatile       waitersDone;
    DWORD               waiters;
} GENERATION_TEST;

static DWORD WINAPI GenerationThread(PVOID raw)
{
    THREAD_ARGUMENT *argument = (THREAD_ARGUMENT *)raw;
    GENERATION_TEST *test = (GENERATION_TEST *)argument->shared;
    if (argument->index == 0) {
        DWORD random = 0x51ED27u;
        while ((DWORD)test->waitersDone < test->waiters) {
            AcquireSRWLockExclusive(&test->lock);
            if (test->generation < test->lastGeneration) test->generation++;
            ReleaseSRWLockExclusive(&test->lock);
            if (NextRandom(&random) & 1) WakeAllConditionVariable(&test->changed);
            else                         WakeConditionVariable(&test->changed);
            if ((random & 0xF) == 0) SwitchToThread();
        }
    } else {
        DWORD seen = 0;
        AcquireSRWLockShared(&test->lock);
        while (seen < test->lastGeneration) {
            while (test->generation == seen) {
                if (!SleepConditionVariableSRW(&test->changed, &test->lock, (argument->index & 1) ? 5 : INFINITE_,
                                               CONDITION_VARIABLE_LOCKMODE_SHARED_) &&
                    GetLastError() != ERROR_TIMEOUT_)
                    ThreadFailure();
            }
            if (test->generation < seen) ThreadFailure();
            seen = test->generation;
        }
        ReleaseSRWLockShared(&test->lock);
        InterlockedIncrement(&test->waitersDone);
    }
    return 0;
}

static void CheckGenerations(DWORD threads)
{
    GENERATION_TEST test;
    DWORD started = GetTickCount();
    BOOL ran;
    InitializeSRWLock(&test.lock);
    InitializeConditionVariable(&test.changed);
    test.generation = 0;
    test.lastGeneration = 20000;
    test.waitersDone = 0;
    test.waiters = threads - 1;
    g_threadFailures = 0;
    ran = RunThreads(threads, GenerationThread, &test);
    Emit("VISTASYN: INFO cv-shared: ");
    EmitDecimal(test.waiters);
    Emit(" shared waiters, 20000 generations in ");
    EmitDecimal(GetTickCount() - started);
    Emit(" ms\n");
    Verdict(ran && g_threadFailures == 0 && Word(&test.lock) == 0 && Word(&test.changed) == 0, "cv-shared", NULL);
}

/*===========================================================================
  initonce-race
===========================================================================*/
typedef struct _RACE_TEST {
    INIT_ONCE_    once;
    LONG volatile calls, started, failedCallers;
    DWORD         threads;
    BOOL          failFirst;
    PVOID         context;
    PVOID         results[MAXIMUM_THREADS];
} RACE_TEST;

static BOOL WINAPI RacingInit(INIT_ONCE_ *initOnce, PVOID parameter, PVOID *context)
{
    RACE_TEST *test = (RACE_TEST *)parameter;
    LONG call = InterlockedIncrement(&test->calls);
    (void)initOnce;
    Sleep(2);                             /* the others arrive and wait */
    if (test->failFirst && call == 1) return FALSE;
    *context = test->context;
    return TRUE;
}

static DWORD WINAPI RaceThread(PVOID raw)
{
    THREAD_ARGUMENT *argument = (THREAD_ARGUMENT *)raw;
    RACE_TEST *test = (RACE_TEST *)argument->shared;
    PVOID context = NULL;
    InterlockedIncrement(&test->started);
    while ((DWORD)test->started < test->threads) SwitchToThread();
    if (!InitOnceExecuteOnce(&test->once, RacingInit, test, &context)) {
        InterlockedIncrement(&test->failedCallers);
        if (!InitOnceExecuteOnce(&test->once, RacingInit, test, &context)) ThreadFailure();
    }
    test->results[argument->index] = context;
    return 0;
}

static void CheckInitOnceRace(DWORD threads)
{
    DWORD round, index;
    BOOL ok = TRUE;
    g_threadFailures = 0;
    for (round = 0; round < 60; round++) {
        RACE_TEST test;
        BYTE *bytes = (BYTE *)&test;
        for (index = 0; index < sizeof(test); index++) bytes[index] = 0;
        test.threads = threads;
        test.failFirst = (round % 3) == 1;
        test.context = (PVOID)(ULONG_PTR)(0x40000u + round * 0x10u);
        InitOnceInitialize(&test.once);
        ok &= RunThreads(threads, RaceThread, &test);
        ok &= test.calls == (test.failFirst ? 2 : 1);
        ok &= test.failedCallers == (test.failFirst ? 1 : 0);
        for (index = 0; index < threads; index++) ok &= test.results[index] == test.context;
    }
    Verdict(ok && g_threadFailures == 0, "initonce-race", "(60 rounds; every third: the first initializer fails)");
}

/*===========================================================================
  handles: threads that waited leave none behind
===========================================================================*/
typedef BOOL (WINAPI *GET_PROCESS_HANDLE_COUNT)(HANDLE process, PDWORD count);

static void CheckHandles(DWORD threads)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    GET_PROCESS_HANDLE_COUNT getHandleCount =
        (GET_PROCESS_HANDLE_COUNT)GetProcAddress(GetModuleHandleW(kernel32Name), "GetProcessHandleCount");
    DWORD before = 0, after = 0, round;
    if (getHandleCount == NULL) { Verdict(FALSE, "handles", "(no GetProcessHandleCount)"); return; }
    CheckQueue(0, 0, threads);            /* warm up: everything loaded once */
    getHandleCount(GetCurrentProcess(), &before);
    for (round = 0; round < 3; round++) CheckSrwStress(1, threads);
    CheckQueue(1, 1, threads);
    getHandleCount(GetCurrentProcess(), &after);
    Emit("VISTASYN: INFO handles before ");
    EmitDecimal(before);
    Emit(", after ");
    EmitDecimal(after);
    Emit("\n");
    Verdict(after <= before + 2, "handles", "(each waiting thread's park event closed when it ends)");
}

/*===========================================================================
  createex
===========================================================================*/
static void Note(const char *what, BOOL ok)
{
    if (ok) return;
    Emit("VISTASYN: INFO createex: ");
    Emit(what);
    Emit(" -- last error ");
    EmitDecimal(GetLastError());
    Emit("\n");
}

static void CheckCreateEx(void)
{
    static const WCHAR eventName[] = { 'V','i','s','t','a','S','y','n','c','E','v','e','n','t', 0 };
    static const WCHAR sharedName[] = { 'V','i','s','t','a','S','y','n','c','S','h','a','r','e','d', 0 };
    char longName[300];
    BOOL ok = TRUE, step;
    HANDLE first, second, opened;
    LONG previous = -1;
    LARGE_INTEGER due;
    DWORD i;

    /* events: auto reset, unsignaled; manual reset, signaled */
    first = CreateEventExW(NULL, NULL, 0, EVENT_ALL_ACCESS_);
    step = first != NULL && WaitForSingleObject(first, 0) == WAIT_TIMEOUT_ && SetEvent(first) &&
           WaitForSingleObject(first, 0) == 0 && WaitForSingleObject(first, 0) == WAIT_TIMEOUT_;
    Note("auto-reset event", step); ok &= step;
    if (first) CloseHandle(first);
    first = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET_ | CREATE_EVENT_INITIAL_SET_, EVENT_ALL_ACCESS_);
    step = first != NULL && WaitForSingleObject(first, 0) == 0 && WaitForSingleObject(first, 0) == 0;
    Note("manual-reset event, set", step); ok &= step;
    if (first) CloseHandle(first);
    SetLastError(0);
    step = CreateEventExW(NULL, NULL, 4, EVENT_ALL_ACCESS_) == NULL && GetLastError() == ERROR_INVALID_PARAMETER_;
    Note("event flag 4 refused", step); ok &= step;

    /* a name: created, then opened (ERROR_ALREADY_EXISTS); the access asked for and no more */
    first = CreateEventExW(NULL, eventName, 0, SYNCHRONIZE_ | EVENT_MODIFY_STATE_);
    step = first != NULL && GetLastError() == 0;
    Note("named event created", step); ok &= step;
    second = CreateEventExW(NULL, eventName, 0, SYNCHRONIZE_);
    step = second != NULL && GetLastError() == ERROR_ALREADY_EXISTS_;
    Note("named event opened", step); ok &= step;
    step = second != NULL && !SetEvent(second) && GetLastError() == ERROR_ACCESS_DENIED_;
    Note("SYNCHRONIZE-only handle refuses SetEvent", step); ok &= step;
    step = first != NULL && SetEvent(first) && second != NULL && WaitForSingleObject(second, 0) == 0;
    Note("one object through both handles", step); ok &= step;
    opened = OpenEventW(SYNCHRONIZE_, FALSE, eventName);
    step = opened != NULL;
    Note("Windows 2000's OpenEventW finds it", step); ok &= step;
    if (opened) CloseHandle(opened);
    if (first) CloseHandle(first);
    if (second) CloseHandle(second);

    /* Windows 2000's CreateEventW and the Ex form share the namespace; the A form too */
    first = CreateEventW(NULL, TRUE, FALSE, sharedName);
    second = CreateEventExA(NULL, "VistaSyncShared", CREATE_EVENT_MANUAL_RESET_, EVENT_ALL_ACCESS_);
    step = first != NULL && second != NULL && GetLastError() == ERROR_ALREADY_EXISTS_;
    Note("CreateEventExA opens CreateEventW's object", step); ok &= step;
    opened = OpenEventA(SYNCHRONIZE_, FALSE, "VistaSyncShared");
    step = opened != NULL;
    Note("OpenEventA finds it", step); ok &= step;
    if (opened) CloseHandle(opened);
    if (first) CloseHandle(first);
    if (second) CloseHandle(second);
    for (i = 0; i < sizeof(longName) - 1; i++) longName[i] = 'x';
    longName[sizeof(longName) - 1] = 0;
    SetLastError(0);
    step = CreateEventExA(NULL, longName, 0, EVENT_ALL_ACCESS_) == NULL && GetLastError() == ERROR_FILENAME_EXCED_RANGE_;
    Note("an ANSI name too long", step); ok &= step;

    /* mutexes */
    first = CreateMutexExW(NULL, NULL, CREATE_MUTEX_INITIAL_OWNER_, MUTEX_ALL_ACCESS_);
    step = first != NULL && ReleaseMutex(first) && !ReleaseMutex(first) && GetLastError() == ERROR_NOT_OWNER_;
    Note("mutex owned at creation", step); ok &= step;
    if (first) CloseHandle(first);
    first = CreateMutexExA(NULL, "VistaSyncMutex", 0, MUTEX_ALL_ACCESS_);
    step = first != NULL && !ReleaseMutex(first) && WaitForSingleObject(first, 0) == 0 && ReleaseMutex(first);
    Note("named mutex, not owned", step); ok &= step;
    if (first) CloseHandle(first);
    SetLastError(0);
    step = CreateMutexExW(NULL, NULL, 2, MUTEX_ALL_ACCESS_) == NULL && GetLastError() == ERROR_INVALID_PARAMETER_;
    Note("mutex flag 2 refused", step); ok &= step;

    /* semaphores */
    first = CreateSemaphoreExW(NULL, 1, 2, NULL, 0, SEMAPHORE_ALL_ACCESS_);
    step = first != NULL && WaitForSingleObject(first, 0) == 0 && WaitForSingleObject(first, 0) == WAIT_TIMEOUT_ &&
           ReleaseSemaphore(first, 1, &previous) && previous == 0;
    Note("semaphore counts", step); ok &= step;
    if (first) CloseHandle(first);
    SetLastError(0);
    step = CreateSemaphoreExW(NULL, 1, 2, NULL, 1, SEMAPHORE_ALL_ACCESS_) == NULL &&
           GetLastError() == ERROR_INVALID_PARAMETER_;
    Note("semaphore flags refused", step); ok &= step;
    SetLastError(0);
    step = CreateSemaphoreExA(NULL, 3, 2, "VistaSyncSemaphore", 0, SEMAPHORE_ALL_ACCESS_) == NULL &&
           GetLastError() == ERROR_INVALID_PARAMETER_;
    Note("semaphore initial count above the maximum refused", step); ok &= step;

    /* waitable timers */
    first = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_MANUAL_RESET_, TIMER_ALL_ACCESS_);
    due.QuadPart = -100000;              /* 10 ms */
    step = first != NULL && SetWaitableTimer(first, &due, 0, NULL, NULL, FALSE) &&
           WaitForSingleObject(first, 5000) == 0 && WaitForSingleObject(first, 0) == 0;
    Note("manual-reset timer", step); ok &= step;
    if (first) CloseHandle(first);
    first = CreateWaitableTimerExA(NULL, "VistaSyncTimer", 0, TIMER_ALL_ACCESS_);
    step = first != NULL && SetWaitableTimer(first, &due, 0, NULL, NULL, FALSE) &&
           WaitForSingleObject(first, 5000) == 0 && WaitForSingleObject(first, 0) == WAIT_TIMEOUT_;
    Note("synchronization timer", step); ok &= step;
    if (first) CloseHandle(first);
    SetLastError(0);
    step = CreateWaitableTimerExW(NULL, NULL, 2, TIMER_ALL_ACCESS_) == NULL && GetLastError() == ERROR_INVALID_PARAMETER_;
    Note("timer flag 2 refused", step); ok &= step;

    Verdict(ok, "createex", "(events, mutexes, semaphores, timers: flags, access, names, errors)");
}

/*===========================================================================
  start
===========================================================================*/
void start(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    SYSTEM_INFO system;
    BYTE *peb;
    DWORD threads;
    HMODULE kernel32 = GetModuleHandleW(kernel32Name);

    GetSystemInfo(&system);
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    Emit("VISTASYN: INFO processors ");
    EmitDecimal(system.dwNumberOfProcessors);
    Emit(", PEB NumberOfProcessors ");
    EmitDecimal(*(DWORD *)(peb + 0x64));
    Emit(*(DWORD *)(peb + 0x64) == 1 ? " (Vista's one-processor behavior: no spinning)\n"
                                     : " (Vista's spinning before parking)\n");
    g_tryExclusive = (TRY_ACQUIRE_FUNCTION)GetProcAddress(kernel32, "TryAcquireSRWLockExclusive");
    g_tryShared = (TRY_ACQUIRE_FUNCTION)GetProcAddress(kernel32, "TryAcquireSRWLockShared");
    if (g_tryExclusive == NULL || g_tryShared == NULL) {
        Verdict(FALSE, "try-functions", "(kernel32 has no TryAcquireSRWLockExclusive / Shared)");
        ExitProcess(100);
    }
    threads = system.dwNumberOfProcessors * 4;
    if (threads < 8) threads = 8;
    if (threads > MAXIMUM_THREADS) threads = MAXIMUM_THREADS;

    CheckExports();
    CheckCreateEx();
    CheckSrwWords();
    CheckCvResults();
    CheckInitOnce();
    CheckSrwStress(0, threads);
    CheckSrwStress(1, threads);
    CheckQueue(0, 0, threads);
    CheckQueue(0, 1, threads);
    CheckQueue(1, 0, threads);
    CheckQueue(1, 1, threads);
    CheckGenerations(threads);
    CheckInitOnceRace(threads);
    CheckHandles(threads);

    Emit("VISTASYN: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\n");
    (void)EmitHex;
    ExitProcess((UINT)g_failed);
}
