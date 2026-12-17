/*============================================================================
 * exntdll_vistasync_hostdriver.c -- drive ExNtdll's port of Windows Vista's
 * slim reader/writer locks, condition variables and one-time initialization
 * (modules/exntdll/exntdll_vistasync.c) from many threads at once.
 *
 *     exntdll_vistasync_hostdriver PROCESSORS SCALE [SCENARIO...]
 *
 * PROCESSORS is the processor count the PEB reports (1: Vista's
 * one-processor behavior, no spinning and no backing off); SCALE multiplies
 * the iteration counts. With no scenario named, all run. Each prints
 * "PASS <name>" or "FAIL <name>: <what>"; the exit status is the number of
 * failures. A scenario that hangs (a lost wake-up) is ended by a watchdog,
 * which prints "HANG <name>" and exits with status 99.
 *
 * Scenarios:
 *   layout          one thread: each primitive's word after each call, and
 *                   every argument check and status of Vista's code
 *   srw-exclusive   exclusive owners never overlap; nothing is lost
 *   srw-mixed       shared owners overlap only with each other; Try* never
 *                   waits and never takes a lock it must not
 *   cv-cs           producers and consumers over a critical section
 *   cv-srw          the same over an SRW lock held exclusively
 *   cv-srw-shared   waiters in shared mode follow a generation counter
 *   cv-timeouts     waits with short timeouts racing wakes: every waiter
 *                   leaves the list, by a wake or by its timeout
 *   runonce         threads racing ExecuteOnce / Begin / Complete
 *   eventless       (with ExNtdll's keyed-event engine) threads that cannot
 *                   create their park event still wait and wake correctly
 *   failures        child processes: an unowned release raises, a misused
 *                   run-once word ends the process with the status
 *==========================================================================*/
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "excore.h"

/*---- the code under test (exntdll_vistasync.c) ----*/
typedef struct _HOST_CRITICAL_SECTION { pthread_mutex_t mutex; } HOST_CRITICAL_SECTION;
typedef ULONG (*RUN_ONCE_INIT_FN)(ULONG_PTR volatile *runOnce, PVOID parameter, PVOID *context);

VOID     ExNtdllRtlInitializeSRWLock(ULONG_PTR volatile *lock);
VOID     ExNtdllRtlAcquireSRWLockExclusive(ULONG_PTR volatile *lock);
VOID     ExNtdllRtlAcquireSRWLockShared(ULONG_PTR volatile *lock);
VOID     ExNtdllRtlReleaseSRWLockExclusive(ULONG_PTR volatile *lock);
VOID     ExNtdllRtlReleaseSRWLockShared(ULONG_PTR volatile *lock);
BOOLEAN  ExNtdllRtlTryAcquireSRWLockExclusive(ULONG_PTR volatile *lock);
BOOLEAN  ExNtdllRtlTryAcquireSRWLockShared(ULONG_PTR volatile *lock);
VOID     ExNtdllRtlUpdateClonedSRWLock(ULONG_PTR volatile *lock, ULONG shared);
VOID     ExNtdllRtlInitializeConditionVariable(ULONG_PTR volatile *condition);
VOID     ExNtdllRtlWakeConditionVariable(ULONG_PTR volatile *condition);
VOID     ExNtdllRtlWakeAllConditionVariable(ULONG_PTR volatile *condition);
NTSTATUS ExNtdllRtlSleepConditionVariableCS(ULONG_PTR volatile *condition, HOST_CRITICAL_SECTION *section,
                                            LARGE_INTEGER *timeout);
NTSTATUS ExNtdllRtlSleepConditionVariableSRW(ULONG_PTR volatile *condition, ULONG_PTR volatile *lock,
                                             LARGE_INTEGER *timeout, ULONG flags);
VOID     ExNtdllRtlRunOnceInitialize(ULONG_PTR volatile *runOnce);
NTSTATUS ExNtdllRtlRunOnceBeginInitialize(ULONG_PTR volatile *runOnce, ULONG flags, PVOID *context);
NTSTATUS ExNtdllRtlRunOnceComplete(ULONG_PTR volatile *runOnce, ULONG flags, PVOID context);
NTSTATUS ExNtdllRtlRunOnceExecuteOnce(ULONG_PTR volatile *runOnce, RUN_ONCE_INIT_FN initFunction,
                                      PVOID parameter, PVOID *context);

/*---- the shim (exntdll_vistasync_hostshim.c) and ExNtdll's keyed events ----*/
void HostSetProcessorCount(ULONG processors);
void HostInitializeCriticalSection(HOST_CRITICAL_SECTION *section);
void HostFailEventCreationOnThisThread(int fail);
long HostEventsCreated(void);
long HostEventsClosed(void);
void ExNtdllKeyedEventThreadDetach(void);

#define STATUS_SUCCESS_               0x00000000
#define STATUS_TIMEOUT_               0x00000102
#define STATUS_PENDING_               0x00000103
#define STATUS_UNSUCCESSFUL_          ((NTSTATUS)0xC0000001)
#define STATUS_INVALID_PARAMETER_2_   ((NTSTATUS)0xC00000F0)
#define STATUS_INVALID_PARAMETER_3_   ((NTSTATUS)0xC00000F1)
#define STATUS_OBJECT_NAME_COLLISION_ ((NTSTATUS)0xC0000035)

#define RUN_ONCE_CHECK_ONLY  1u
#define RUN_ONCE_ASYNC       2u
#define RUN_ONCE_INIT_FAILED 4u
#define LOCKMODE_SHARED      1u

/*============================================================================
 * Bookkeeping
 *==========================================================================*/
static int g_failures;
static const char *g_scenario = "";
static unsigned g_scale = 1;
static int g_realEngine;                 /* ExNtdll's keyed-event engine linked in */

#define FAIL(...) do { \
        printf("FAIL %s: ", g_scenario); printf(__VA_ARGS__); printf("\n"); fflush(stdout); \
        __atomic_fetch_add(&g_failures, 1, __ATOMIC_SEQ_CST); \
    } while (0)
#define EXPECT(condition, ...) do { if (!(condition)) FAIL(__VA_ARGS__); } while (0)

static void OnWatchdog(int signalNumber)
{
    char line[128];
    int length = snprintf(line, sizeof(line), "HANG %s\n", g_scenario);
    (void)signalNumber;
    if (length > 0) { ssize_t ignored = write(1, line, (size_t)length); (void)ignored; }
    _exit(99);
}

/* xorshift: each thread's own random numbers */
static unsigned NextRandom(unsigned *state)
{
    unsigned x = *state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return *state = x ? x : 0x9E3779B9u;
}

typedef void *(*THREAD_BODY)(void *);

/* Run `count` threads of `body`, each given (argument, its index). */
typedef struct _THREAD_START { THREAD_BODY body; void *argument; int index; } THREAD_START;

static void *ThreadTrampoline(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    void *result = start->body(start);
    ExNtdllKeyedEventThreadDetach();     /* DLL_THREAD_DETACH: close the park event */
    return result;
}

static void RunThreads(int count, THREAD_BODY body, void *argument)
{
    pthread_t threads[64];
    THREAD_START starts[64];
    int index;
    for (index = 0; index < count; index++) {
        starts[index].body = body;
        starts[index].argument = argument;
        starts[index].index = index;
        if (pthread_create(&threads[index], NULL, ThreadTrampoline, &starts[index]) != 0) {
            FAIL("pthread_create");
            exit(98);
        }
    }
    for (index = 0; index < count; index++) pthread_join(threads[index], NULL);
}

static LARGE_INTEGER RelativeMilliseconds(long milliseconds)
{
    LARGE_INTEGER timeout;
    timeout.QuadPart = -(LONGLONG)milliseconds * 10000;
    return timeout;
}

/*============================================================================
 * layout -- one thread, every word and status
 *==========================================================================*/
static ULONG g_initCalls;
static ULONG InitReturning(ULONG_PTR volatile *runOnce, PVOID parameter, PVOID *context)
{
    (void)runOnce;
    g_initCalls++;
    if (context != NULL) *context = parameter;
    return parameter != NULL;            /* NULL parameter: "initialization failed" */
}

static void ScenarioLayout(void)
{
    ULONG_PTR volatile lock = 0xDEAD, condition = 0xDEAD, runOnce = 0xDEAD;
    HOST_CRITICAL_SECTION section;
    LARGE_INTEGER zero;
    PVOID context;
    NTSTATUS status;

    HostInitializeCriticalSection(&section);
    zero.QuadPart = 0;

    /* SRW lock words, as Vista's code leaves them */
    ExNtdllRtlInitializeSRWLock(&lock);
    EXPECT(lock == 0, "InitializeSRWLock -> %lx", (unsigned long)lock);
    ExNtdllRtlAcquireSRWLockExclusive(&lock);
    EXPECT(lock == 1, "exclusive owner -> %lx, want 1", (unsigned long)lock);
    EXPECT(!ExNtdllRtlTryAcquireSRWLockExclusive(&lock), "TryExclusive took an owned lock");
    EXPECT(!ExNtdllRtlTryAcquireSRWLockShared(&lock), "TryShared took an exclusively owned lock");
    EXPECT(lock == 1, "failed Try changed the word: %lx", (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockExclusive(&lock);
    EXPECT(lock == 0, "released -> %lx", (unsigned long)lock);
    ExNtdllRtlAcquireSRWLockShared(&lock);
    ExNtdllRtlAcquireSRWLockShared(&lock);
    ExNtdllRtlAcquireSRWLockShared(&lock);
    EXPECT(lock == 0x31, "three shared owners -> %lx, want 0x31", (unsigned long)lock);
    EXPECT(ExNtdllRtlTryAcquireSRWLockShared(&lock), "TryShared refused a lock held shared");
    EXPECT(lock == 0x41, "four shared owners -> %lx, want 0x41", (unsigned long)lock);
    EXPECT(!ExNtdllRtlTryAcquireSRWLockExclusive(&lock), "TryExclusive took a lock held shared");
    EXPECT(lock == 0x41, "TryExclusive on a shared lock changed it: %lx", (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockShared(&lock);
    ExNtdllRtlReleaseSRWLockShared(&lock);
    ExNtdllRtlReleaseSRWLockShared(&lock);
    EXPECT(lock == 0x11, "one shared owner left -> %lx", (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockShared(&lock);
    EXPECT(lock == 0, "all shared owners gone -> %lx", (unsigned long)lock);
    EXPECT(ExNtdllRtlTryAcquireSRWLockShared(&lock) && lock == 0x11, "TryShared on a free lock -> %lx",
           (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockShared(&lock);
    EXPECT(ExNtdllRtlTryAcquireSRWLockExclusive(&lock) && lock == 1, "TryExclusive on a free lock -> %lx",
           (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockExclusive(&lock);
    ExNtdllRtlUpdateClonedSRWLock(&lock, 1);
    EXPECT(lock == 0x11, "UpdateCloned(shared) -> %lx", (unsigned long)lock);
    ExNtdllRtlUpdateClonedSRWLock(&lock, 0);
    EXPECT(lock == 1, "UpdateCloned(exclusive) -> %lx", (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockExclusive(&lock);

    /* condition variables */
    ExNtdllRtlInitializeConditionVariable(&condition);
    EXPECT(condition == 0, "InitializeConditionVariable -> %lx", (unsigned long)condition);
    ExNtdllRtlWakeConditionVariable(&condition);
    ExNtdllRtlWakeAllConditionVariable(&condition);
    EXPECT(condition == 0, "a wake with no waiter changed the word: %lx", (unsigned long)condition);

    pthread_mutex_lock(&section.mutex);
    status = ExNtdllRtlSleepConditionVariableCS(&condition, &section, &zero);
    EXPECT(status == STATUS_TIMEOUT_, "SleepCS with a zero timeout -> %x", (unsigned)status);
    EXPECT(condition == 0, "a timed-out waiter stayed on the list: %lx", (unsigned long)condition);
    EXPECT(pthread_mutex_trylock(&section.mutex) == 0, "SleepCS did not retake the critical section");
    pthread_mutex_unlock(&section.mutex);
    pthread_mutex_unlock(&section.mutex);

    ExNtdllRtlAcquireSRWLockExclusive(&lock);
    status = ExNtdllRtlSleepConditionVariableSRW(&condition, &lock, &zero, 0);
    EXPECT(status == STATUS_TIMEOUT_ && condition == 0 && lock == 1,
           "SleepSRW exclusive, zero timeout -> %x, cv %lx, lock %lx", (unsigned)status,
           (unsigned long)condition, (unsigned long)lock);
    status = ExNtdllRtlSleepConditionVariableSRW(&condition, &lock, &zero, 2);
    EXPECT(status == STATUS_INVALID_PARAMETER_2_ && lock == 1 && condition == 0,
           "SleepSRW with flag 2 -> %x (lock %lx)", (unsigned)status, (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockExclusive(&lock);
    ExNtdllRtlAcquireSRWLockShared(&lock);
    status = ExNtdllRtlSleepConditionVariableSRW(&condition, &lock, &zero, LOCKMODE_SHARED);
    EXPECT(status == STATUS_TIMEOUT_ && condition == 0 && lock == 0x11,
           "SleepSRW shared, zero timeout -> %x, cv %lx, lock %lx", (unsigned)status,
           (unsigned long)condition, (unsigned long)lock);
    ExNtdllRtlReleaseSRWLockShared(&lock);

    /* one-time initialization: the argument checks */
    ExNtdllRtlRunOnceInitialize(&runOnce);
    EXPECT(runOnce == 0, "RunOnceInitialize -> %lx", (unsigned long)runOnce);
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, 3, &context) == STATUS_INVALID_PARAMETER_2_,
           "Begin with CHECK_ONLY|ASYNC");
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, 8, &context) == STATUS_INVALID_PARAMETER_2_,
           "Begin with an unknown flag");
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, RUN_ONCE_CHECK_ONLY, &context) == STATUS_UNSUCCESSFUL_,
           "Begin CHECK_ONLY before initialization");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, 0, NULL) == STATUS_UNSUCCESSFUL_, "Complete before Begin");

    /* synchronous: Begin, the checks while it runs, Complete with a context */
    status = ExNtdllRtlRunOnceBeginInitialize(&runOnce, 0, &context);
    EXPECT(status == STATUS_PENDING_ && runOnce == 1, "Begin -> %x, word %lx", (unsigned)status,
           (unsigned long)runOnce);
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, RUN_ONCE_ASYNC, &context) == STATUS_INVALID_PARAMETER_2_,
           "async Begin during a synchronous one");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, RUN_ONCE_ASYNC, NULL) == STATUS_INVALID_PARAMETER_2_,
           "async Complete of a synchronous one");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, 0, (PVOID)0x1001) == STATUS_INVALID_PARAMETER_3_,
           "Complete with a context whose low bits are set");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, RUN_ONCE_INIT_FAILED, (PVOID)0x1000) == STATUS_INVALID_PARAMETER_3_,
           "failed Complete with a context");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, RUN_ONCE_ASYNC | RUN_ONCE_INIT_FAILED, NULL) ==
           STATUS_INVALID_PARAMETER_2_, "Complete with ASYNC|INIT_FAILED");
    EXPECT(runOnce == 1, "a refused Complete changed the word: %lx", (unsigned long)runOnce);
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, 0, (PVOID)0x12340) == STATUS_SUCCESS_ && runOnce == 0x12342,
           "Complete -> word %lx, want 0x12342", (unsigned long)runOnce);
    context = NULL;
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, RUN_ONCE_CHECK_ONLY, &context) == STATUS_SUCCESS_ &&
           context == (PVOID)0x12340, "CHECK_ONLY after Complete -> context %p", context);
    context = NULL;
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, 0, &context) == STATUS_SUCCESS_ &&
           context == (PVOID)0x12340, "Begin after Complete -> context %p", context);
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, 0, NULL) == STATUS_UNSUCCESSFUL_, "Complete after done");

    /* a failed synchronous initialization: back to the start */
    runOnce = 0;
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, 0, &context) == STATUS_PENDING_, "Begin (to fail)");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, RUN_ONCE_INIT_FAILED, NULL) == STATUS_SUCCESS_ && runOnce == 0,
           "failed Complete -> word %lx", (unsigned long)runOnce);
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, 0, &context) == STATUS_PENDING_, "Begin after a failure");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, 0, NULL) == STATUS_SUCCESS_ && runOnce == 2,
           "Complete without a context -> word %lx", (unsigned long)runOnce);

    /* asynchronous */
    runOnce = 0;
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, RUN_ONCE_ASYNC, &context) == STATUS_PENDING_ && runOnce == 3,
           "async Begin -> word %lx", (unsigned long)runOnce);
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, RUN_ONCE_ASYNC, &context) == STATUS_PENDING_,
           "a second async Begin");
    EXPECT(ExNtdllRtlRunOnceBeginInitialize(&runOnce, 0, &context) == STATUS_INVALID_PARAMETER_2_,
           "synchronous Begin during an async one");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, 0, NULL) == STATUS_INVALID_PARAMETER_2_,
           "synchronous Complete of an async one");
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, RUN_ONCE_ASYNC, (PVOID)0x5550) == STATUS_SUCCESS_ &&
           runOnce == 0x5552, "async Complete -> word %lx", (unsigned long)runOnce);
    EXPECT(ExNtdllRtlRunOnceComplete(&runOnce, RUN_ONCE_ASYNC, (PVOID)0x6660) == STATUS_UNSUCCESSFUL_ &&
           runOnce == 0x5552, "a second async Complete -> word %lx", (unsigned long)runOnce);

    /* ExecuteOnce */
    runOnce = 0;
    g_initCalls = 0;
    EXPECT(ExNtdllRtlRunOnceExecuteOnce(&runOnce, InitReturning, NULL, &context) == STATUS_UNSUCCESSFUL_ &&
           runOnce == 0, "ExecuteOnce whose function fails -> word %lx", (unsigned long)runOnce);
    context = NULL;
    EXPECT(ExNtdllRtlRunOnceExecuteOnce(&runOnce, InitReturning, (PVOID)0x7770, &context) == STATUS_SUCCESS_ &&
           context == (PVOID)0x7770 && runOnce == 0x7772, "ExecuteOnce -> word %lx, context %p",
           (unsigned long)runOnce, context);
    context = NULL;
    EXPECT(ExNtdllRtlRunOnceExecuteOnce(&runOnce, InitReturning, (PVOID)0x8880, &context) == STATUS_SUCCESS_ &&
           context == (PVOID)0x7770 && g_initCalls == 2, "ExecuteOnce again: context %p, calls %lu", context,
           (unsigned long)g_initCalls);
}

/*============================================================================
 * srw-exclusive
 *==========================================================================*/
typedef struct _SRW_EXCLUSIVE_TEST {
    ULONG_PTR volatile lock;
    int               inside;            /* plain: guarded by the lock alone */
    unsigned long     counter;           /* plain: guarded by the lock alone */
    unsigned          iterations;
} SRW_EXCLUSIVE_TEST;

static void *SrwExclusiveThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    SRW_EXCLUSIVE_TEST *test = (SRW_EXCLUSIVE_TEST *)start->argument;
    unsigned random = 0x1234567u + (unsigned)start->index * 7919u, round;
    for (round = 0; round < test->iterations; round++) {
        unsigned choice = NextRandom(&random);
        if ((choice & 7) == 0) {
            if (!ExNtdllRtlTryAcquireSRWLockExclusive(&test->lock)) continue;
        } else {
            ExNtdllRtlAcquireSRWLockExclusive(&test->lock);
        }
        if (test->inside != 0) FAIL("two exclusive owners at once");
        test->inside = 1;
        test->counter++;
        if ((choice & 0x3F) == 1) sched_yield();     /* get preempted while owning it */
        test->inside = 0;
        ExNtdllRtlReleaseSRWLockExclusive(&test->lock);
    }
    return NULL;
}

static void ScenarioSrwExclusive(int threads)
{
    SRW_EXCLUSIVE_TEST test;
    unsigned long tries;
    memset(&test, 0, sizeof(test));
    test.iterations = 20000u * g_scale;
    RunThreads(threads, SrwExclusiveThread, &test);
    EXPECT(test.lock == 0, "lock word left %lx", (unsigned long)test.lock);
    tries = (unsigned long)threads * test.iterations;
    EXPECT(test.counter <= tries && test.counter >= tries - tries / 4,
           "counter %lu of %lu (lost increments or too many failed tries)", test.counter, tries);
}

/*============================================================================
 * srw-mixed
 *==========================================================================*/
typedef struct _SRW_MIXED_TEST {
    ULONG_PTR volatile lock;
    long volatile      readersInside;    /* atomic: checked by writers */
    long volatile      writersInside;    /* atomic: checked by readers */
    unsigned long      first, second;    /* plain: writers keep them equal */
    unsigned           iterations;
} SRW_MIXED_TEST;

static void *SrwMixedThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    SRW_MIXED_TEST *test = (SRW_MIXED_TEST *)start->argument;
    unsigned random = 0xABCDEFu + (unsigned)start->index * 104729u, round;
    int writer = (start->index % 3) == 0;
    for (round = 0; round < test->iterations; round++) {
        unsigned choice = NextRandom(&random);
        if (writer && (choice & 3) != 0) {
            if ((choice & 0x30) == 0) {
                if (!ExNtdllRtlTryAcquireSRWLockExclusive(&test->lock)) continue;
            } else {
                ExNtdllRtlAcquireSRWLockExclusive(&test->lock);
            }
            if (__atomic_add_fetch(&test->writersInside, 1, __ATOMIC_SEQ_CST) != 1 ||
                __atomic_load_n(&test->readersInside, __ATOMIC_SEQ_CST) != 0)
                FAIL("a writer is not alone");
            test->first++;
            if ((choice & 0xFF) == 7) sched_yield();
            test->second++;
            __atomic_sub_fetch(&test->writersInside, 1, __ATOMIC_SEQ_CST);
            ExNtdllRtlReleaseSRWLockExclusive(&test->lock);
        } else {
            if ((choice & 0x30) == 0) {
                if (!ExNtdllRtlTryAcquireSRWLockShared(&test->lock)) continue;
            } else {
                ExNtdllRtlAcquireSRWLockShared(&test->lock);
            }
            __atomic_add_fetch(&test->readersInside, 1, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&test->writersInside, __ATOMIC_SEQ_CST) != 0) FAIL("a reader beside a writer");
            if (test->first != test->second) FAIL("a reader saw a write half done");
            if ((choice & 0xFF) == 9) sched_yield();
            __atomic_sub_fetch(&test->readersInside, 1, __ATOMIC_SEQ_CST);
            ExNtdllRtlReleaseSRWLockShared(&test->lock);
        }
    }
    return NULL;
}

static void ScenarioSrwMixed(int threads)
{
    SRW_MIXED_TEST test;
    memset(&test, 0, sizeof(test));
    test.iterations = 20000u * g_scale;
    RunThreads(threads, SrwMixedThread, &test);
    EXPECT(test.lock == 0, "lock word left %lx", (unsigned long)test.lock);
    EXPECT(test.first == test.second, "first %lu, second %lu", test.first, test.second);
}

/*============================================================================
 * cv-cs and cv-srw: a bounded queue
 *==========================================================================*/
#define QUEUE_CAPACITY 8
typedef struct _QUEUE_TEST {
    int                    useSrw;
    HOST_CRITICAL_SECTION  section;
    ULONG_PTR volatile     lock;
    ULONG_PTR volatile     notEmpty, notFull;
    unsigned long          items[QUEUE_CAPACITY];
    unsigned               head, count;
    unsigned               producers, itemsPerProducer;
    unsigned long long     consumedTotal;
    unsigned long          consumedCount;
    unsigned long          wokenWithoutWork;
    int                    timedWaits;   /* consumers wait with a 1 ms timeout */
} QUEUE_TEST;

static void QueueLock(QUEUE_TEST *test)
{
    if (test->useSrw) ExNtdllRtlAcquireSRWLockExclusive(&test->lock);
    else              pthread_mutex_lock(&test->section.mutex);
}
static void QueueUnlock(QUEUE_TEST *test)
{
    if (test->useSrw) ExNtdllRtlReleaseSRWLockExclusive(&test->lock);
    else              pthread_mutex_unlock(&test->section.mutex);
}
static NTSTATUS QueueSleep(QUEUE_TEST *test, ULONG_PTR volatile *condition, LARGE_INTEGER *timeout)
{
    if (test->useSrw) return ExNtdllRtlSleepConditionVariableSRW(condition, &test->lock, timeout, 0);
    return ExNtdllRtlSleepConditionVariableCS(condition, &test->section, timeout);
}

static void *QueueProducer(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    QUEUE_TEST *test = (QUEUE_TEST *)start->argument;
    unsigned item;
    for (item = 0; item < test->itemsPerProducer; item++) {
        QueueLock(test);
        while (test->count == QUEUE_CAPACITY) {
            NTSTATUS status = QueueSleep(test, &test->notFull, NULL);
            if (status != STATUS_SUCCESS_) FAIL("producer sleep -> %x", (unsigned)status);
        }
        test->items[(test->head + test->count) % QUEUE_CAPACITY] =
            (unsigned long)start->index * test->itemsPerProducer + item + 1;
        test->count++;
        QueueUnlock(test);
        if (item & 1) ExNtdllRtlWakeConditionVariable(&test->notEmpty);
        else          ExNtdllRtlWakeAllConditionVariable(&test->notEmpty);
    }
    return NULL;
}

static void *QueueConsumer(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    QUEUE_TEST *test = (QUEUE_TEST *)start->argument;
    unsigned long total = (unsigned long)test->producers * test->itemsPerProducer;
    LARGE_INTEGER oneMillisecond = RelativeMilliseconds(1);
    for (;;) {
        unsigned long item;
        QueueLock(test);
        while (test->count == 0 && test->consumedCount < total) {
            NTSTATUS status = QueueSleep(test, &test->notEmpty, test->timedWaits ? &oneMillisecond : NULL);
            if (status != STATUS_SUCCESS_ && status != STATUS_TIMEOUT_) FAIL("consumer sleep -> %x", (unsigned)status);
            if (status == STATUS_TIMEOUT_ && !test->timedWaits) FAIL("an untimed sleep timed out");
            if (status == STATUS_SUCCESS_ && test->count == 0) test->wokenWithoutWork++;
        }
        if (test->consumedCount == total) {
            QueueUnlock(test);
            ExNtdllRtlWakeAllConditionVariable(&test->notEmpty);  /* the others are done too */
            break;
        }
        item = test->items[test->head];
        test->head = (test->head + 1) % QUEUE_CAPACITY;
        test->count--;
        test->consumedTotal += item;
        test->consumedCount++;
        QueueUnlock(test);
        ExNtdllRtlWakeConditionVariable(&test->notFull);
        (void)start;
    }
    return NULL;
}

static void *QueueThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    QUEUE_TEST *test = (QUEUE_TEST *)start->argument;
    if ((unsigned)start->index < test->producers) return QueueProducer(raw);
    return QueueConsumer(raw);
}

static void ScenarioQueue(int threads, int useSrw, int timedWaits)
{
    QUEUE_TEST *test = (QUEUE_TEST *)calloc(1, sizeof(QUEUE_TEST));
    unsigned long total;
    unsigned long long expectedSum;
    test->useSrw = useSrw;
    test->timedWaits = timedWaits;
    HostInitializeCriticalSection(&test->section);
    test->producers = (unsigned)(threads / 2 > 0 ? threads / 2 : 1);
    test->itemsPerProducer = 4000u * g_scale;
    RunThreads(threads < 2 ? 2 : threads, QueueThread, test);
    total = (unsigned long)test->producers * test->itemsPerProducer;
    expectedSum = (unsigned long long)total * (total + 1) / 2;
    EXPECT(test->consumedCount == total, "consumed %lu of %lu", test->consumedCount, total);
    EXPECT(test->consumedTotal == expectedSum, "sum %llu, want %llu", test->consumedTotal, expectedSum);
    EXPECT(test->notEmpty == 0 && test->notFull == 0, "condition words left %lx / %lx",
           (unsigned long)test->notEmpty, (unsigned long)test->notFull);
    EXPECT(test->lock == 0, "lock word left %lx", (unsigned long)test->lock);
    free(test);
}

/*============================================================================
 * cv-srw-shared: shared waiters follow a generation counter
 *==========================================================================*/
typedef struct _GENERATION_TEST {
    ULONG_PTR volatile lock, changed;
    unsigned long      generation;       /* plain: written under the lock held exclusively */
    unsigned long      lastGeneration;
    long volatile      waitersDone;
    int                waiters;
} GENERATION_TEST;

static void *GenerationThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    GENERATION_TEST *test = (GENERATION_TEST *)start->argument;
    if (start->index == 0) {
        /* the writer: advance, wake one or all, until every waiter is done */
        unsigned random = 0x51ED27u;
        while (__atomic_load_n(&test->waitersDone, __ATOMIC_SEQ_CST) < test->waiters) {
            ExNtdllRtlAcquireSRWLockExclusive(&test->lock);
            if (test->generation < test->lastGeneration) test->generation++;
            ExNtdllRtlReleaseSRWLockExclusive(&test->lock);
            if (NextRandom(&random) & 1) ExNtdllRtlWakeAllConditionVariable(&test->changed);
            else                         ExNtdllRtlWakeConditionVariable(&test->changed);
            if ((random & 0xF) == 0) sched_yield();
        }
    } else {
        unsigned long seen = 0;
        ExNtdllRtlAcquireSRWLockShared(&test->lock);
        while (seen < test->lastGeneration) {
            while (test->generation == seen) {
                LARGE_INTEGER fiveMs = RelativeMilliseconds(5);
                NTSTATUS status = ExNtdllRtlSleepConditionVariableSRW(&test->changed, &test->lock,
                                                                      (start->index & 1) ? &fiveMs : NULL,
                                                                      LOCKMODE_SHARED);
                if (status != STATUS_SUCCESS_ && status != STATUS_TIMEOUT_) FAIL("shared sleep -> %x", (unsigned)status);
            }
            if (test->generation < seen) FAIL("the generation went back");
            seen = test->generation;
        }
        ExNtdllRtlReleaseSRWLockShared(&test->lock);
        __atomic_add_fetch(&test->waitersDone, 1, __ATOMIC_SEQ_CST);
    }
    return NULL;
}

static void ScenarioGenerations(int threads)
{
    GENERATION_TEST test;
    memset(&test, 0, sizeof(test));
    test.waiters = threads - 1 > 0 ? threads - 1 : 1;
    test.lastGeneration = 3000u * g_scale;
    RunThreads(test.waiters + 1, GenerationThread, &test);
    EXPECT(test.lock == 0 && test.changed == 0, "words left: lock %lx, cv %lx", (unsigned long)test.lock,
           (unsigned long)test.changed);
}

/*============================================================================
 * cv-timeouts: short waits racing wakes
 *==========================================================================*/
typedef struct _TIMEOUT_TEST {
    HOST_CRITICAL_SECTION section;
    ULONG_PTR volatile    condition;
    long volatile         stop;
    unsigned long         wakes, timeouts;   /* under the section */
    unsigned              rounds;
} TIMEOUT_TEST;

static void *TimeoutThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    TIMEOUT_TEST *test = (TIMEOUT_TEST *)start->argument;
    unsigned random = 0xC0FFEEu + (unsigned)start->index * 31337u;
    if (start->index == 0) {
        while (!__atomic_load_n(&test->stop, __ATOMIC_SEQ_CST)) {
            unsigned choice = NextRandom(&random);
            if (choice & 1) ExNtdllRtlWakeConditionVariable(&test->condition);
            else if ((choice & 6) == 0) ExNtdllRtlWakeAllConditionVariable(&test->condition);
            if ((choice & 0x18) == 0) usleep(choice & 0x1FF);
        }
    } else {
        unsigned round;
        for (round = 0; round < test->rounds; round++) {
            LARGE_INTEGER timeout = RelativeMilliseconds((long)(NextRandom(&random) % 3));
            NTSTATUS status;
            pthread_mutex_lock(&test->section.mutex);
            status = ExNtdllRtlSleepConditionVariableCS(&test->condition, &test->section, &timeout);
            if (status == STATUS_SUCCESS_) test->wakes++;
            else if (status == STATUS_TIMEOUT_) test->timeouts++;
            else FAIL("timed sleep -> %x", (unsigned)status);
            pthread_mutex_unlock(&test->section.mutex);
        }
    }
    return NULL;
}

static void ScenarioTimeouts(int threads)
{
    TIMEOUT_TEST test;
    pthread_t waker;
    THREAD_START wakerStart;
    memset(&test, 0, sizeof(test));
    HostInitializeCriticalSection(&test.section);
    test.rounds = 600u * g_scale;
    wakerStart.body = TimeoutThread;
    wakerStart.argument = &test;
    wakerStart.index = 0;
    pthread_create(&waker, NULL, ThreadTrampoline, &wakerStart);
    {
        /* waiters are indexes 1..threads: shift RunThreads' indexes by one */
        pthread_t waiters[64];
        THREAD_START starts[64];
        int index, count = threads > 1 ? threads : 2;
        for (index = 0; index < count; index++) {
            starts[index].body = TimeoutThread;
            starts[index].argument = &test;
            starts[index].index = index + 1;
            pthread_create(&waiters[index], NULL, ThreadTrampoline, &starts[index]);
        }
        for (index = 0; index < count; index++) pthread_join(waiters[index], NULL);
    }
    __atomic_store_n(&test.stop, 1, __ATOMIC_SEQ_CST);
    pthread_join(waker, NULL);
    EXPECT(test.condition == 0, "condition word left %lx", (unsigned long)test.condition);
    EXPECT(test.wakes + test.timeouts == (unsigned long)(threads > 1 ? threads : 2) * test.rounds,
           "%lu wakes + %lu timeouts", test.wakes, test.timeouts);
    if (test.timeouts == 0 || test.wakes == 0)
        printf("note %s: %lu wakes, %lu timeouts (one path not reached this run)\n", g_scenario, test.wakes,
               test.timeouts);
}

/*============================================================================
 * runonce: racing initializers
 *==========================================================================*/
typedef struct _RUN_ONCE_TEST {
    ULONG_PTR volatile runOnce;
    long volatile      calls;
    long volatile      started;          /* a start barrier */
    int                threads;
    int                failFirst;        /* the first initializer fails */
    long volatile      unsuccessful;
    PVOID              context;
    PVOID              results[64];
} RUN_ONCE_TEST;

static ULONG RacingInit(ULONG_PTR volatile *runOnce, PVOID parameter, PVOID *context)
{
    RUN_ONCE_TEST *test = (RUN_ONCE_TEST *)parameter;
    long call = __atomic_add_fetch(&test->calls, 1, __ATOMIC_SEQ_CST);
    (void)runOnce;
    usleep(200);                         /* others arrive and wait */
    if (test->failFirst && call == 1) return 0;
    *context = test->context;
    return 1;
}

static void *RunOnceThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    RUN_ONCE_TEST *test = (RUN_ONCE_TEST *)start->argument;
    PVOID context = NULL;
    NTSTATUS status;
    __atomic_add_fetch(&test->started, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&test->started, __ATOMIC_SEQ_CST) < test->threads) sched_yield();
    status = ExNtdllRtlRunOnceExecuteOnce(&test->runOnce, RacingInit, test, &context);
    if (status == STATUS_UNSUCCESSFUL_) {
        __atomic_add_fetch(&test->unsuccessful, 1, __ATOMIC_SEQ_CST);
        status = ExNtdllRtlRunOnceExecuteOnce(&test->runOnce, RacingInit, test, &context);
    }
    if (status != STATUS_SUCCESS_) FAIL("ExecuteOnce -> %x", (unsigned)status);
    test->results[start->index] = context;
    return NULL;
}

/* Begin / Complete by hand, asynchronous: every thread may initialize, one wins. */
typedef struct _ASYNC_TEST {
    ULONG_PTR volatile runOnce;
    long volatile      started, winners, losers;
    int                threads;
    PVOID              results[64];
} ASYNC_TEST;

static void *AsyncThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    ASYNC_TEST *test = (ASYNC_TEST *)start->argument;
    PVOID context = NULL, mine = (PVOID)(ULONG_PTR)(0x10000u + (unsigned)start->index * 0x100u);
    NTSTATUS status;
    __atomic_add_fetch(&test->started, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&test->started, __ATOMIC_SEQ_CST) < test->threads) sched_yield();
    status = ExNtdllRtlRunOnceBeginInitialize(&test->runOnce, RUN_ONCE_ASYNC, &context);
    if (status == STATUS_PENDING_) {
        status = ExNtdllRtlRunOnceComplete(&test->runOnce, RUN_ONCE_ASYNC, mine);
        if (status == STATUS_SUCCESS_) __atomic_add_fetch(&test->winners, 1, __ATOMIC_SEQ_CST);
        else if (status == STATUS_OBJECT_NAME_COLLISION_ || status == STATUS_UNSUCCESSFUL_)
            __atomic_add_fetch(&test->losers, 1, __ATOMIC_SEQ_CST);
        else FAIL("async Complete -> %x", (unsigned)status);
        status = ExNtdllRtlRunOnceBeginInitialize(&test->runOnce, RUN_ONCE_CHECK_ONLY, &context);
    }
    if (status != STATUS_SUCCESS_) FAIL("async Begin -> %x", (unsigned)status);
    test->results[start->index] = context;
    return NULL;
}

static void ScenarioRunOnce(int threads)
{
    unsigned round, rounds = 60u * g_scale;
    int index;
    if (threads > 64) threads = 64;
    for (round = 0; round < rounds; round++) {
        RUN_ONCE_TEST test;
        ASYNC_TEST async;
        memset(&test, 0, sizeof(test));
        test.threads = threads;
        test.failFirst = (round % 3) == 1;
        test.context = (PVOID)(ULONG_PTR)(0x40000u + round * 0x10u);
        RunThreads(threads, RunOnceThread, &test);
        EXPECT(test.calls == (test.failFirst ? 2 : 1), "round %u: %ld initializations", round, test.calls);
        EXPECT(test.unsuccessful == (test.failFirst ? 1 : 0), "round %u: %ld failed callers", round,
               test.unsuccessful);
        for (index = 0; index < threads; index++)
            EXPECT(test.results[index] == test.context, "round %u: thread %d got %p", round, index,
                   test.results[index]);
        EXPECT(test.runOnce == ((ULONG_PTR)test.context | 2), "round %u: word %lx", round,
               (unsigned long)test.runOnce);

        memset(&async, 0, sizeof(async));
        async.threads = threads;
        RunThreads(threads, AsyncThread, &async);
        EXPECT(async.winners == 1, "round %u: %ld async winners", round, async.winners);
        for (index = 1; index < threads; index++)
            EXPECT(async.results[index] == async.results[0], "round %u: async contexts differ", round);
    }
}

/*============================================================================
 * eventless: threads whose park event cannot be created
 *==========================================================================*/
static void *EventlessThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    if (start->index & 1) HostFailEventCreationOnThisThread(1);
    return SrwExclusiveThread(raw);
}

static void *EventlessQueueThread(void *raw)
{
    THREAD_START *start = (THREAD_START *)raw;
    if (start->index & 1) HostFailEventCreationOnThisThread(1);
    return QueueThread(raw);
}

static void ScenarioEventless(int threads)
{
    SRW_EXCLUSIVE_TEST test;
    QUEUE_TEST *queue;
    unsigned long total;
    memset(&test, 0, sizeof(test));
    test.iterations = 3000u * g_scale;
    RunThreads(threads < 2 ? 2 : threads, EventlessThread, &test);
    EXPECT(test.lock == 0, "lock word left %lx", (unsigned long)test.lock);

    queue = (QUEUE_TEST *)calloc(1, sizeof(QUEUE_TEST));
    HostInitializeCriticalSection(&queue->section);
    queue->producers = 2;
    queue->itemsPerProducer = 1000u * g_scale;
    RunThreads(4, EventlessQueueThread, queue);
    total = (unsigned long)queue->producers * queue->itemsPerProducer;
    EXPECT(queue->consumedCount == total && queue->consumedTotal == (unsigned long long)total * (total + 1) / 2,
           "eventless queue: %lu items, sum %llu", queue->consumedCount, queue->consumedTotal);
    EXPECT(queue->notEmpty == 0 && queue->notFull == 0, "eventless queue: words left");
    free(queue);
}

/*============================================================================
 * failures: child processes
 *==========================================================================*/
static int ExitStatusOfChild(void (*body)(void))
{
    int status = 0;
    pid_t child = fork();
    if (child == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) dup2(devnull, 2);     /* the shim's report goes to stderr */
        body();
        _exit(0);
    }
    waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void ReleaseFreeExclusive(void) { ULONG_PTR volatile lock = 0; ExNtdllRtlReleaseSRWLockExclusive(&lock); }
static void ReleaseFreeShared(void)    { ULONG_PTR volatile lock = 0; ExNtdllRtlReleaseSRWLockShared(&lock); }
static void ExecuteOnceDuringAsync(void)
{
    ULONG_PTR volatile runOnce = 3;      /* an asynchronous initialization in progress */
    PVOID context;
    ExNtdllRtlRunOnceExecuteOnce(&runOnce, InitReturning, (PVOID)0x10, &context);
}

static void ScenarioFailures(void)
{
    int status;
    status = ExitStatusOfChild(ReleaseFreeExclusive);
    EXPECT(status == 0x52, "releasing a free lock exclusively: exit %d, want RtlRaiseStatus", status);
    status = ExitStatusOfChild(ReleaseFreeShared);
    EXPECT(status == 0x52, "releasing a free lock shared: exit %d, want RtlRaiseStatus", status);
    status = ExitStatusOfChild(ExecuteOnceDuringAsync);
    EXPECT(status == 0xF0, "ExecuteOnce during an async initialization: exit %d, want 0xF0 "
           "(NtTerminateProcess with STATUS_INVALID_PARAMETER_2)", status);
}

/*============================================================================
 * main
 *==========================================================================*/

int main(int argc, char **argv)
{
    static const char *const allScenarios[] = {
        "layout", "srw-exclusive", "srw-mixed", "cv-cs", "cv-srw", "cv-srw-shared", "cv-timeouts",
        "runonce", "eventless", "failures", NULL };
    int processors, threads, argumentIndex;
    const char *const *names;
    const char *chosen[16];
    long createdBefore;

    if (argc < 3) {
        fprintf(stderr, "usage: %s PROCESSORS SCALE [SCENARIO...]\n", argv[0]);
        return 100;
    }
    processors = atoi(argv[1]);
    g_scale = (unsigned)atoi(argv[2]);
    if (g_scale == 0) g_scale = 1;
    HostSetProcessorCount((ULONG)processors);
#ifdef HOST_KEYED_EVENT
    g_realEngine = 0;
#else
    g_realEngine = 1;
#endif
    threads = 8;
    signal(SIGALRM, OnWatchdog);
    setvbuf(stdout, NULL, _IOLBF, 0);

    if (argc > 3) {
        for (argumentIndex = 3; argumentIndex < argc && argumentIndex - 3 < 15; argumentIndex++)
            chosen[argumentIndex - 3] = argv[argumentIndex];
        chosen[argumentIndex - 3] = NULL;
        names = chosen;
    } else {
        names = allScenarios;
    }

    createdBefore = HostEventsCreated();
    for (; *names != NULL; names++) {
        int failuresBefore = g_failures;
        g_scenario = *names;
        alarm(300);
        if      (strcmp(g_scenario, "layout") == 0)        ScenarioLayout();
        else if (strcmp(g_scenario, "srw-exclusive") == 0) ScenarioSrwExclusive(threads);
        else if (strcmp(g_scenario, "srw-mixed") == 0)     ScenarioSrwMixed(threads);
        else if (strcmp(g_scenario, "cv-cs") == 0)         { ScenarioQueue(threads, 0, 0); ScenarioQueue(threads, 0, 1); }
        else if (strcmp(g_scenario, "cv-srw") == 0)        { ScenarioQueue(threads, 1, 0); ScenarioQueue(threads, 1, 1); }
        else if (strcmp(g_scenario, "cv-srw-shared") == 0) ScenarioGenerations(threads);
        else if (strcmp(g_scenario, "cv-timeouts") == 0)   ScenarioTimeouts(threads);
        else if (strcmp(g_scenario, "runonce") == 0)       ScenarioRunOnce(threads);
        else if (strcmp(g_scenario, "eventless") == 0)     { if (g_realEngine) ScenarioEventless(threads); }
        else if (strcmp(g_scenario, "failures") == 0)      ScenarioFailures();
        else { FAIL("no such scenario"); continue; }
        alarm(0);
        if (g_failures == failuresBefore) printf("PASS %s\n", g_scenario);
    }
    ExNtdllKeyedEventThreadDetach();                 /* this thread's park event too */
    if (g_realEngine) {
        long created = HostEventsCreated() - createdBefore, closed = HostEventsClosed();
        printf("note: %ld park events created (threads that parked at least once)\n", created);
        g_scenario = "park events";
        EXPECT(created == closed, "%ld park events created, %ld closed", created, closed);
    }
    return g_failures > 90 ? 90 : g_failures;
}
