/*============================================================================
 * exntdll_vistasync.c -- Windows Vista's slim reader/writer locks, condition
 *                        variables and one-time initialization, for
 *                        Windows 2000
 *
 * WHAT THIS IS
 * ------------
 * Windows Vista added three synchronization primitives that live entirely in
 * the caller's memory -- one pointer-sized word each: no handle, nothing to
 * create or close -- and programs built for Vista and later import them from
 * kernel32, which forwards most of them to ntdll:
 *
 *   slim reader/writer (SRW) locks   RtlInitializeSRWLock,
 *                                    RtlAcquireSRWLockExclusive / Shared,
 *                                    RtlReleaseSRWLockExclusive / Shared,
 *                                    RtlTryAcquireSRWLockExclusive / Shared
 *                                    (exported from Windows 7 on; Vista SP2
 *                                    has them inside ntdll), and
 *                                    RtlUpdateClonedSRWLock;
 *   condition variables              RtlInitializeConditionVariable,
 *                                    RtlWakeConditionVariable,
 *                                    RtlWakeAllConditionVariable,
 *                                    RtlSleepConditionVariableCS / SRW;
 *   one-time initialization          RtlRunOnceInitialize,
 *                                    RtlRunOnceBeginInitialize,
 *                                    RtlRunOnceComplete,
 *                                    RtlRunOnceExecuteOnce.
 *
 * Windows 2000 has none of them, so a program that imports any of them does
 * not start there. kernel32's own halves (SleepConditionVariableCS / SRW and
 * InitOnceBeginInitialize / Complete / ExecuteOnce: a timeout in milliseconds,
 * a BOOL and the last error) are ExKernel's (modules/exkernel/
 * exkernel_vistasync.c), which calls these as Vista's kernel32 calls ntdll;
 * kernel32's other names forward to these, as on Vista.
 *
 * WHERE IT COMES FROM
 * -------------------
 * Windows Vista SP2's own algorithms, read instruction by instruction from its
 * ntdll.dll 6.0.6002.18005 with Microsoft's symbols (RtlAcquireSRWLockExclusive
 * at 77F11122, RtlpWakeSRWLock 77EDA5EC, RtlpOptimizeSRWLockList 77F3B7D0,
 * RtlBackoff 77F05DA3, RtlpQueueWaitBlockToSRWLock 77F635DC,
 * RtlpWakeConditionVariable 77F63068, RtlpWakeSingle 77F632BC,
 * RtlSleepConditionVariableSRW 77F634A2, RtlRunOnceBeginInitialize 77EFB039,
 * ...). Every word keeps Vista's layout bit for bit -- a program or a debugger
 * extension that looks at one sees what it would see on Vista -- and the
 * protocol is Vista's: a thread that must wait builds a wait block on its own
 * stack, links it into the word, spins a little while another processor may
 * hand it the lock, and otherwise parks on the keyed event, keyed by its wait
 * block's address; the thread that wakes it releases that key.
 *
 * THE ONE DIFFERENCE: WHICH KEYED EVENT
 * -------------------------------------
 * Vista parks with NtWaitForKeyedEvent(NULL, ...): its kernel takes a NULL
 * handle as its one global keyed event and pairs a waiter only with a releaser
 * of the same process. Windows 2000's kernel has no keyed events; ExNtdll's
 * (exntdll_keyedevent.c, Windows XP's semantics, where NULL is no keyed event)
 * give this file the same rendezvous through ExNtdllWaitForProcessKeyedEvent /
 * ExNtdllReleaseProcessKeyedEvent: one keyed event per process that nothing
 * names or closes -- the scope Vista's global keyed event has for a process.
 * A release there waits until its waiter arrives, which Vista's protocol
 * relies on (a waker may release a waiter that has not quite started to wait).
 *
 * MEMORY ORDER
 * ------------
 * Vista's code is written for the x86 memory model, as this file is: every
 * change of a word is one locked instruction (a full barrier), and a wait
 * block's fields are written before the locked instruction that publishes the
 * block. What one thread reads while another may be changing it -- a word
 * read before a compare-exchange, a wait block's flags during the spin, the
 * walk to the oldest wait block of a lock held shared -- is read and written
 * with the compiler's atomic operations, relaxed: the same single move
 * instructions Vista uses, and no data race in C's terms.
 *
 * HOST TESTING
 * ------------
 * test/host/exntdll_vistasync_hosttest.py builds this file (with
 * EXNTDLL_HOSTED: the PEB comes from the test) together with the real
 * exntdll_keyedevent.c over a threaded Windows shim, and under
 * ThreadSanitizer over a pthread keyed event, and drives every primitive from
 * many threads at once -- with one processor's spin counts and with several.
 *==========================================================================*/

#include "excore.h"

/*============================================================================
 * SECTION 1 -- what this file stands on
 *==========================================================================*/

/* An RTL_CRITICAL_SECTION, which this file only passes to ntdll. */
typedef struct _VS_CRITICAL_SECTION VS_CRITICAL_SECTION;

typedef VOID     (WINAPI *VS_PFN_RtlCriticalSectionRoutine)(VS_CRITICAL_SECTION *criticalSection);
typedef VOID     (WINAPI *VS_PFN_RtlRaiseStatus)(NTSTATUS status);
typedef NTSTATUS (WINAPI *VS_PFN_NtTerminateProcess)(HANDLE process, NTSTATUS exitStatus);

__declspec(dllimport) VOID WINAPI OutputDebugStringA(LPCSTR text);

/* The keyed event of this process (exntdll_keyedevent.c, SECTION 6b). */
NTSTATUS WINAPI ExNtdllWaitForProcessKeyedEvent(PVOID key, BOOLEAN alertable, LARGE_INTEGER *timeout);
NTSTATUS WINAPI ExNtdllReleaseProcessKeyedEvent(PVOID key, BOOLEAN alertable, LARGE_INTEGER *timeout);

/* Windows 2000's critical-section routines, RtlRaiseStatus and
   NtTerminateProcess, found once through ExCore, which reads ntdll's export
   directory without the loader (a thread may wait on a condition variable
   while another holds the loader lock). Two threads finding them at once
   store the same addresses. */
static VS_PFN_RtlCriticalSectionRoutine g_enterCriticalSection;
static VS_PFN_RtlCriticalSectionRoutine g_leaveCriticalSection;
static VS_PFN_RtlRaiseStatus            g_raiseStatus;
static VS_PFN_NtTerminateProcess        g_terminateProcess;

static void FindNtdllRoutines(void)
{
    if (g_leaveCriticalSection != NULL) return;
    g_enterCriticalSection = (VS_PFN_RtlCriticalSectionRoutine)ExCoreGetNtRoutine("RtlEnterCriticalSection");
    g_raiseStatus          = (VS_PFN_RtlRaiseStatus)ExCoreGetNtRoutine("RtlRaiseStatus");
    g_terminateProcess     = (VS_PFN_NtTerminateProcess)ExCoreGetNtRoutine("NtTerminateProcess");
    g_leaveCriticalSection = (VS_PFN_RtlCriticalSectionRoutine)ExCoreGetNtRoutine("RtlLeaveCriticalSection");
}

/* The Process Environment Block, and the two fields read here (the same
   offsets on Windows 2000, XP and Vista). */
#define PEB_BEING_DEBUGGED_OFFSET        0x02
#define PEB_NUMBER_OF_PROCESSORS_OFFSET  0x64

#ifndef EXNTDLL_HOSTED
static BYTE *CurrentPeb(void)
{
    BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}
#else
extern BYTE *HostCurrentPeb(void);           /* the host test's PEB */
#define CurrentPeb HostCurrentPeb
#endif

static ULONG ProcessorCount(void)
{
    return *(volatile ULONG *)(CurrentPeb() + PEB_NUMBER_OF_PROCESSORS_OFFSET);
}

/* The processor's spin-wait hint (Vista's PAUSE) and its time-stamp counter's
   low half (Vista's RDTSC, which RtlBackoff uses as a random spread). */
static __inline void SpinWaitHint(void) { __asm__ volatile ("pause"); }
static __inline ULONG TimeStampLow(void)
{
    ULONG low, high;
    __asm__ volatile ("rdtsc" : "=a"(low), "=d"(high));
    (void)high;
    return low;
}

/* A word's changes, each one locked instruction as in Vista's code. */
static __inline ULONG_PTR CompareExchangeWord(ULONG_PTR volatile *word, ULONG_PTR desired, ULONG_PTR expected)
{
    return __sync_val_compare_and_swap(word, expected, desired);   /* lock cmpxchg: answers what was there */
}
static __inline ULONG_PTR ExchangeWord(ULONG_PTR volatile *word, ULONG_PTR value)
{
    return __atomic_exchange_n(word, value, __ATOMIC_SEQ_CST);     /* xchg */
}
static __inline ULONG_PTR ExchangeAddWord(ULONG_PTR volatile *word, ULONG_PTR addend)
{
    return __atomic_fetch_add(word, addend, __ATOMIC_SEQ_CST);     /* lock xadd: answers the old value */
}
static __inline void AndWord(ULONG_PTR volatile *word, ULONG_PTR mask)
{
    __atomic_fetch_and(word, mask, __ATOMIC_SEQ_CST);               /* lock and */
}
/* lock bts / lock btr: set or clear one bit, answering whether it was set. */
static __inline BOOLEAN TestAndSetBit(ULONG_PTR volatile *word, ULONG_PTR bit)
{
    return (__atomic_fetch_or(word, bit, __ATOMIC_SEQ_CST) & bit) != 0;
}
static __inline BOOLEAN TestAndClearBit(ULONG volatile *word, ULONG bit)
{
    return (__atomic_fetch_and(word, ~bit, __ATOMIC_SEQ_CST) & bit) != 0;
}
/* A word as another thread may be changing it: one plain move, as in Vista's
   code (an atomic load in C's terms, so no data race). */
static __inline ULONG_PTR ReadWord(ULONG_PTR volatile *word)
{
    return __atomic_load_n(word, __ATOMIC_RELAXED);
}
/* Vista's "xchg [ebp+8],eax" -- an exchange with a word of its own frame: a
   full barrier before the caller reads what an initializer published. */
static __inline void FullMemoryBarrier(void)
{
    LONG volatile scratch = 0;
    __atomic_exchange_n(&scratch, 0, __ATOMIC_SEQ_CST);
}

/*============================================================================
 * SECTION 2 -- the words and the wait block
 *==========================================================================*/

/* An SRW lock word (RTL_SRWLOCK.Ptr). Without waiters the upper 28 bits count
   the shared owners; with waiters they point at the NEWEST wait block, and a
   count of several shared owners moves into the OLDEST wait block. */
#define SRW_LOCK_OWNED            0x1u   /* held, shared or exclusive                       */
#define SRW_LOCK_WAITERS          0x2u   /* the upper bits point at the newest wait block    */
#define SRW_LOCK_WAKING           0x4u   /* a thread is waking waiters or tidying the list   */
#define SRW_LOCK_MULTIPLE_SHARED  0x8u   /* with waiters: held shared by several owners      */
#define SRW_LOCK_FLAG_BITS        0xFu
#define SRW_LOCK_SHARE_UNIT       0x10u  /* one shared owner, in a word without waiters      */
#define SRW_LOCK_ONE_SHARED_OWNER (SRW_LOCK_SHARE_UNIT | SRW_LOCK_OWNED)   /* 0x11 */

/* A condition variable word (RTL_CONDITION_VARIABLE.Ptr): the upper 28 bits
   point at the newest wait block. */
#define CV_WAKE_COUNT_MASK        0x7u   /* wakes asked for while the list was locked        */
#define CV_WAKE_ALL               0x7u   /* ...a count of 7: wake every waiter               */
#define CV_LIST_LOCKED            0x8u   /* a thread is tidying the list or waking from it   */
#define CV_FLAG_BITS              0xFu

/* A run-once word (RTL_RUN_ONCE.Ptr, kernel32's INIT_ONCE): the state in the
   low two bits; the upper bits hold the newest waiter's slot while a
   synchronous initialization runs, and the caller's context once it is done. */
#define RUN_ONCE_STATE_MASK          0x3u
#define RUN_ONCE_NOT_STARTED         0x0u
#define RUN_ONCE_SYNC_IN_PROGRESS    0x1u
#define RUN_ONCE_DONE                0x2u
#define RUN_ONCE_ASYNC_IN_PROGRESS   0x3u
#define RUN_ONCE_CONTEXT_MASK        (~(ULONG_PTR)RUN_ONCE_STATE_MASK)

/* RtlRunOnce* flags (winnt.h's RTL_RUN_ONCE_*, kernel32's INIT_ONCE_*). */
#define RTL_RUN_ONCE_CHECK_ONLY   0x1u
#define RTL_RUN_ONCE_ASYNC        0x2u
#define RTL_RUN_ONCE_INIT_FAILED  0x4u

/* RtlSleepConditionVariableSRW's one flag (CONDITION_VARIABLE_LOCKMODE_SHARED). */
#define CONDITION_VARIABLE_LOCKMODE_SHARED 0x1u

/* The wait block a waiting thread keeps on its own stack: 16-byte aligned, so
   its address leaves a word's four flag bits free. Condition variables use
   the same block -- its first five fields are the SRW lock's -- so a thread
   that wakes a waiter of SleepConditionVariableSRW can move it straight onto
   the SRW lock it will retake instead of waking it only to block it again. */
typedef struct __attribute__((aligned(16))) _VISTA_WAIT_BLOCK {
    struct _VISTA_WAIT_BLOCK *older;    /* +0x00 the block queued before this one (Vista's Back)        */
    struct _VISTA_WAIT_BLOCK *oldest;   /* +0x04 in the newest block, once tidied: the oldest one; the  */
                                        /*       first block points at itself (Vista's Notify)          */
    struct _VISTA_WAIT_BLOCK *newer;    /* +0x08 the block queued after this one (Vista's Next)         */
    ULONG_PTR volatile sharedOwners;    /* +0x0C SRW, oldest block: the count of several shared owners  */
    ULONG volatile     flags;           /* +0x10 WAIT_BLOCK_* below                                     */
    ULONG_PTR volatile *lockToRetake;   /* +0x14 condition variables: the SRW lock the waiter retakes   */
} VISTA_WAIT_BLOCK;

#define WAIT_BLOCK_EXCLUSIVE   0x1u    /* SRW: waits to own the lock exclusively                      */
#define WAIT_BLOCK_SPINNING    0x2u    /* not parked yet: a waker clears this instead of releasing it */
#define WAIT_BLOCK_SHARED_MODE 0x4u    /* condition variable: the SRW lock is retaken shared          */

#define POINTER_BITS(word, flagBits)  ((word) & ~(ULONG_PTR)(flagBits))
#define SRW_NEWEST_BLOCK(word)        ((VISTA_WAIT_BLOCK *)POINTER_BITS((word), SRW_LOCK_FLAG_BITS))
#define CV_NEWEST_BLOCK(word)         ((VISTA_WAIT_BLOCK *)POINTER_BITS((word), CV_FLAG_BITS))

/* The oldest-block field a shared owner's release reads without owning the
   list (see ExNtdllRtlReleaseSRWLockShared): relaxed atomic loads and stores. */
static __inline VISTA_WAIT_BLOCK *OldestOf(VISTA_WAIT_BLOCK *block)
{
    return __atomic_load_n(&block->oldest, __ATOMIC_RELAXED);
}
static __inline void SetOldest(VISTA_WAIT_BLOCK *block, VISTA_WAIT_BLOCK *oldest)
{
    __atomic_store_n(&block->oldest, oldest, __ATOMIC_RELAXED);
}
/* A wait block's flags as its owner may be changing them (the spin, a waker's
   look at a block whose owner is still spinning). */
static __inline ULONG FlagsOf(VISTA_WAIT_BLOCK *block)
{
    return __atomic_load_n(&block->flags, __ATOMIC_RELAXED);
}

/* How long a waiter spins before it parks: Vista's SRWLockSpinCount and
   ConditionVariableSpinCount, 1024 rounds -- none on a machine with one
   processor, where no other processor can hand over the lock meanwhile
   (RtlpInitSRWLock, RtlpInitConditionVariable at process start). Read from
   the PEB at each wait, so it is right however early a wait comes. */
#define VISTA_SPIN_COUNT 1024u
static ULONG SpinCountBeforeParking(void)
{
    return ProcessorCount() == 1 ? 0 : VISTA_SPIN_COUNT;
}

/* RtlBackoff's waits: from 64 rounds of the spin hint, doubling below 0x1FFF. */
#define BACKOFF_INITIAL_ROUNDS 0x40u
#define BACKOFF_GROWTH_LIMIT   0x1FFFu

/* The NT status codes these functions return. */
#define VS_STATUS_SUCCESS               ((NTSTATUS)0x00000000L)
#define VS_STATUS_TIMEOUT               ((NTSTATUS)0x00000102L)
#define VS_STATUS_PENDING               ((NTSTATUS)0x00000103L)
#define VS_STATUS_UNSUCCESSFUL          ((NTSTATUS)0xC0000001L)
#define VS_STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#define VS_STATUS_INVALID_OWNER         ((NTSTATUS)0xC000005AL)
#define VS_STATUS_INVALID_PARAMETER_2   ((NTSTATUS)0xC00000F0L)
#define VS_STATUS_INVALID_PARAMETER_3   ((NTSTATUS)0xC00000F1L)
#define VS_STATUS_RESOURCE_NOT_OWNED    ((NTSTATUS)0xC0000264L)

/*============================================================================
 * SECTION 3 -- backing off, spinning, parking, waking, failing
 *==========================================================================*/

/* RtlBackoff: after a lost compare-exchange, wait a little (a random spread
   from the time-stamp counter) before reading the word again -- longer each
   time; not at all on one processor, where waiting cannot help. */
static void Backoff(ULONG *backoffRounds)
{
    ULONG rounds = *backoffRounds, spins, spin;
    if (rounds == 0) {
        if (ProcessorCount() == 1) return;
        rounds = BACKOFF_INITIAL_ROUNDS;
    } else if (rounds < BACKOFF_GROWTH_LIMIT) {
        rounds += rounds;
    }
    *backoffRounds = rounds;
    spins = rounds + (TimeStampLow() & (rounds - 1));
    for (spin = 0; spin < spins; spin++) SpinWaitHint();
}

/* A queued waiter's last moments before it parks: spin while its SPINNING
   flag stays set (a waker on another processor clears it instead of
   releasing), then clear the flag itself. Answers TRUE when it must park: it
   cleared the flag, so its waker will release it through the keyed event. */
static BOOLEAN SpinThenMustPark(VISTA_WAIT_BLOCK *waitBlock)
{
    ULONG spinCount = SpinCountBeforeParking();
    while (spinCount != 0 && (FlagsOf(waitBlock) & WAIT_BLOCK_SPINNING) != 0) {
        SpinWaitHint();
        spinCount--;
    }
    return TestAndClearBit(&waitBlock->flags, WAIT_BLOCK_SPINNING);
}

/* Park on the process's keyed event until this key is released. */
static NTSTATUS Park(PVOID key, LARGE_INTEGER *timeout)
{
    return ExNtdllWaitForProcessKeyedEvent(key, FALSE, timeout);
}

/* Release the waiter parked (or about to park) under this key. */
static void Unpark(PVOID key)
{
    ExNtdllReleaseProcessKeyedEvent(key, FALSE, NULL);
}

/* Wake a waiter taken off a list: one still spinning only has its SPINNING
   flag cleared (it sees that and goes on); one that is parking or parked is
   released through the keyed event. The block may be gone the moment either
   happens -- its owner returns -- so callers read what they need first. */
static void WakeWaitBlock(VISTA_WAIT_BLOCK *waitBlock)
{
    if (!TestAndClearBit(&waitBlock->flags, WAIT_BLOCK_SPINNING))
        Unpark(waitBlock);
}

/* What RtlRaiseStatus does here, as in Vista: a release of a lock nobody holds
   raises a noncontinuable exception (it does not return). */
static void RaiseStatus(NTSTATUS status)
{
    FindNtdllRoutines();
    if (g_raiseStatus != NULL) g_raiseStatus(status);
}

/* RtlReportCriticalFailure, as RtlRunOnceExecuteOnce uses it: a misused
   run-once word ends the process. Vista breaks into an attached debugger
   ("Critical error detected"), reports the failure to Windows Error Reporting
   and terminates the process with the status; Windows 2000 has no error
   reporting service -- the rest is the same. */
static void ReportCriticalFailure(NTSTATUS status)
{
    if (CurrentPeb()[PEB_BEING_DEBUGGED_OFFSET] != 0) {
        OutputDebugStringA("Critical error detected in RtlRunOnceExecuteOnce\n");
        __asm__ volatile ("int3");                       /* DbgBreakPoint */
    }
    FindNtdllRoutines();
    if (g_terminateProcess != NULL) g_terminateProcess((HANDLE)(LONG_PTR)-1, status);
}

/*============================================================================
 * SECTION 4 -- slim reader/writer locks
 *==========================================================================*/

static void SrwWakeWaiters(ULONG_PTR volatile *lockWord, ULONG_PTR lockValue);

/* RtlpOptimizeSRWLockList: the thread that queued and set WAKING tidies the
   list -- links each block to the newer one, back to the first block that
   knows the oldest, and caches the oldest in the newest block -- then clears
   WAKING. Should the lock have been released meanwhile, it wakes instead. */
static void SrwTidyWaitList(ULONG_PTR volatile *lockWord, ULONG_PTR lockValue)
{
    ULONG_PTR observed;
    if ((lockValue & SRW_LOCK_OWNED) == 0) {
        SrwWakeWaiters(lockWord, lockValue);
        return;
    }
    for (;;) {
        VISTA_WAIT_BLOCK *newest = SRW_NEWEST_BLOCK(lockValue);
        if (newest != NULL) {
            VISTA_WAIT_BLOCK *block = newest;
            while (OldestOf(block) == NULL) {
                VISTA_WAIT_BLOCK *newer = block;
                block = block->older;
                block->newer = newer;
            }
            SetOldest(newest, OldestOf(block));
        }
        observed = CompareExchangeWord(lockWord, lockValue - SRW_LOCK_WAKING, lockValue);
        if (observed == lockValue) return;
        lockValue = observed;
        if ((lockValue & SRW_LOCK_OWNED) == 0) {
            SrwWakeWaiters(lockWord, lockValue);
            return;
        }
    }
}

/* RtlpWakeSRWLock: the thread that set WAKING on a lock nobody owns wakes the
   waiters. When the oldest waits to own the lock exclusively and others wait
   after it, only it is woken and leaves the list; otherwise -- a shared
   waiter, or the only waiter -- the whole list leaves the lock, the lock is
   free, and every waiter is woken to race for it. Should someone take the
   lock meanwhile, WAKING is just cleared: that owner's release wakes. */
static void SrwWakeWaiters(ULONG_PTR volatile *lockWord, ULONG_PTR lockValue)
{
    VISTA_WAIT_BLOCK *newest, *oldest, *next;
    ULONG_PTR observed;

    for (;;) {
        if ((lockValue & SRW_LOCK_OWNED) != 0) {
            observed = CompareExchangeWord(lockWord, lockValue - SRW_LOCK_WAKING, lockValue);
            if (observed == lockValue) return;
            lockValue = observed;
            continue;
        }
        newest = SRW_NEWEST_BLOCK(lockValue);
        oldest = OldestOf(newest);
        if (oldest == NULL) {
            /* not tidied: link the blocks back to one that knows the oldest,
               and cache it in the newest block */
            VISTA_WAIT_BLOCK *block = newest;
            do {
                VISTA_WAIT_BLOCK *newer = block;
                block = block->older;
                block->newer = newer;
                oldest = OldestOf(block);
            } while (oldest == NULL);
            if (newest != block) SetOldest(newest, oldest);
        }

        if (oldest->newer != NULL && (FlagsOf(oldest) & WAIT_BLOCK_EXCLUSIVE) != 0) {
            /* an exclusive waiter first, others after it: wake that one alone */
            SetOldest(newest, oldest->newer);
            oldest->newer = NULL;
            AndWord(lockWord, ~(ULONG_PTR)SRW_LOCK_WAKING);
            WakeWaitBlock(oldest);
            return;
        }

        /* wake every waiter: the lock word becomes free and empty */
        observed = CompareExchangeWord(lockWord, 0, lockValue);
        if (observed != lockValue) {
            SetOldest(newest, oldest);          /* keep what was found for the next round */
            lockValue = observed;
            continue;
        }
        for (; oldest != NULL; oldest = next) {
            next = oldest->newer;               /* before its owner may return */
            WakeWaitBlock(oldest);
        }
        return;
    }
}

/* Queue the calling thread's wait block on a held lock, built from the word
   as read (lockValue): answers the word's new value when the compare-exchange
   took, 0 when another thread changed the word first. *mustTidy is set when
   this thread set WAKING, and so must tidy the list. */
static ULONG_PTR SrwQueueWaiter(ULONG_PTR volatile *lockWord, ULONG_PTR lockValue,
                                VISTA_WAIT_BLOCK *waitBlock, BOOLEAN exclusive, BOOLEAN *mustTidy)
{
    ULONG_PTR desired;
    waitBlock->flags = exclusive ? (WAIT_BLOCK_EXCLUSIVE | WAIT_BLOCK_SPINNING) : WAIT_BLOCK_SPINNING;
    waitBlock->newer = NULL;
    *mustTidy = FALSE;
    if ((lockValue & SRW_LOCK_WAITERS) == 0) {
        /* the first waiter: it is its own oldest. Several shared owners move
           their count into it (only an exclusive waiter can find the lock
           held shared: a shared one queues only behind an exclusive owner). */
        waitBlock->oldest = waitBlock;
        waitBlock->sharedOwners = exclusive ? (lockValue >> 4) : 0;
        if (waitBlock->sharedOwners > 1) {
            desired = (ULONG_PTR)waitBlock | SRW_LOCK_OWNED | SRW_LOCK_WAITERS | SRW_LOCK_MULTIPLE_SHARED;
        } else {
            waitBlock->sharedOwners = 0;
            desired = (ULONG_PTR)waitBlock | SRW_LOCK_OWNED | SRW_LOCK_WAITERS;
        }
    } else {
        /* behind others: link to the newest, and take the list's tidying
           unless another thread has it */
        waitBlock->older = SRW_NEWEST_BLOCK(lockValue);
        waitBlock->oldest = NULL;
        waitBlock->sharedOwners = 0;
        desired = (ULONG_PTR)waitBlock | SRW_LOCK_WAITERS | SRW_LOCK_WAKING;
        if (exclusive)
            desired |= SRW_LOCK_OWNED | (lockValue & SRW_LOCK_MULTIPLE_SHARED);
        else
            desired |= lockValue & (SRW_LOCK_OWNED | SRW_LOCK_MULTIPLE_SHARED);
        if ((lockValue & SRW_LOCK_WAKING) == 0) *mustTidy = TRUE;
    }
    return CompareExchangeWord(lockWord, desired, lockValue) == lockValue ? desired : 0;
}

/* Having queued: tidy the list when this thread set WAKING, spin, and park
   unless woken while spinning. */
static void SrwWaitAsQueued(ULONG_PTR volatile *lockWord, ULONG_PTR queuedValue,
                            VISTA_WAIT_BLOCK *waitBlock, BOOLEAN mustTidy)
{
    if (mustTidy) SrwTidyWaitList(lockWord, queuedValue);
    if (SpinThenMustPark(waitBlock)) Park(waitBlock, NULL);
}

VOID WINAPI ExNtdllRtlInitializeSRWLock(ULONG_PTR volatile *lockWord)
{
    *lockWord = 0;
}

VOID WINAPI ExNtdllRtlAcquireSRWLockExclusive(ULONG_PTR volatile *lockWord)
{
    VISTA_WAIT_BLOCK waitBlock;
    ULONG backoffRounds = 0;
    ULONG_PTR lockValue, queuedValue;
    BOOLEAN mustTidy;

    if (!TestAndSetBit(lockWord, SRW_LOCK_OWNED)) return;     /* it was free: ours */
    lockValue = ReadWord(lockWord);
    for (;;) {
        if ((lockValue & SRW_LOCK_OWNED) == 0) {
            /* free (perhaps with its waiters being woken): take it */
            if (CompareExchangeWord(lockWord, lockValue + SRW_LOCK_OWNED, lockValue) == lockValue) return;
            Backoff(&backoffRounds);
            lockValue = ReadWord(lockWord);
            continue;
        }
        queuedValue = SrwQueueWaiter(lockWord, lockValue, &waitBlock, TRUE, &mustTidy);
        if (queuedValue == 0) {
            Backoff(&backoffRounds);
            lockValue = ReadWord(lockWord);
            continue;
        }
        SrwWaitAsQueued(lockWord, queuedValue, &waitBlock, mustTidy);
        /* Woken. Like Vista, go round again with the word as it was when this
           thread queued: the compare-exchange it leads to fails, and the next
           round reads the word afresh. */
    }
}

VOID WINAPI ExNtdllRtlAcquireSRWLockShared(ULONG_PTR volatile *lockWord)
{
    VISTA_WAIT_BLOCK waitBlock;
    ULONG backoffRounds = 0;
    ULONG_PTR lockValue, desired, queuedValue;
    BOOLEAN mustTidy;

    lockValue = CompareExchangeWord(lockWord, SRW_LOCK_ONE_SHARED_OWNER, 0);
    if (lockValue == 0) return;                                 /* it was free: the first owner */
    for (;;) {
        if ((lockValue & SRW_LOCK_OWNED) != 0 &&
            ((lockValue & SRW_LOCK_WAITERS) != 0 || POINTER_BITS(lockValue, SRW_LOCK_FLAG_BITS) == 0)) {
            /* held exclusively, or waiters ahead: queue behind them */
            queuedValue = SrwQueueWaiter(lockWord, lockValue, &waitBlock, FALSE, &mustTidy);
            if (queuedValue == 0) {
                Backoff(&backoffRounds);
                lockValue = ReadWord(lockWord);
                continue;
            }
            SrwWaitAsQueued(lockWord, queuedValue, &waitBlock, mustTidy);
            continue;                                           /* with the word as queued on, as Vista */
        }
        /* free, or held shared with nobody waiting: one owner more -- in the
           word's count, or (its waiters being woken) as the owned bit alone */
        desired = (lockValue & SRW_LOCK_WAITERS) != 0 ? lockValue + SRW_LOCK_OWNED
                                                      : (lockValue + SRW_LOCK_SHARE_UNIT) | SRW_LOCK_OWNED;
        if (CompareExchangeWord(lockWord, desired, lockValue) == lockValue) return;
        Backoff(&backoffRounds);
        lockValue = ReadWord(lockWord);
    }
}

VOID WINAPI ExNtdllRtlReleaseSRWLockExclusive(ULONG_PTR volatile *lockWord)
{
    ULONG_PTR lockValue = ExchangeAddWord(lockWord, (ULONG_PTR)-1);   /* clears OWNED */
    ULONG_PTR released;
    if ((lockValue & SRW_LOCK_OWNED) == 0) {
        RaiseStatus(VS_STATUS_RESOURCE_NOT_OWNED);
        return;
    }
    if ((lockValue & SRW_LOCK_WAITERS) == 0 || (lockValue & SRW_LOCK_WAKING) != 0) return;
    /* waiters, and nobody waking them: become their waker */
    released = lockValue - SRW_LOCK_OWNED;
    if (CompareExchangeWord(lockWord, released + SRW_LOCK_WAKING, released) == released)
        SrwWakeWaiters(lockWord, released + SRW_LOCK_WAKING);
}

VOID WINAPI ExNtdllRtlReleaseSRWLockShared(ULONG_PTR volatile *lockWord)
{
    ULONG_PTR lockValue, desired, observed;

    lockValue = CompareExchangeWord(lockWord, 0, SRW_LOCK_ONE_SHARED_OWNER);
    if (lockValue == SRW_LOCK_ONE_SHARED_OWNER) return;         /* the only owner, nobody waiting */
    if ((lockValue & SRW_LOCK_OWNED) == 0) {
        RaiseStatus(VS_STATUS_RESOURCE_NOT_OWNED);
        return;
    }
    while ((lockValue & SRW_LOCK_WAITERS) == 0) {
        /* no waiters: one owner fewer in the word's count */
        desired = POINTER_BITS(lockValue, SRW_LOCK_FLAG_BITS) <= SRW_LOCK_SHARE_UNIT
                ? 0 : lockValue - SRW_LOCK_SHARE_UNIT;
        observed = CompareExchangeWord(lockWord, desired, lockValue);
        if (observed == lockValue) return;
        lockValue = observed;
    }

    if ((lockValue & SRW_LOCK_MULTIPLE_SHARED) != 0) {
        /* several owners: their count is in the oldest wait block. A thread
           tidying the list may be caching the oldest in the newest block as
           this one walks back to it; either value leads to the same block. */
        VISTA_WAIT_BLOCK *block = SRW_NEWEST_BLOCK(lockValue);
        while (OldestOf(block) == NULL) block = block->older;
        if ((LONG_PTR)(ExchangeAddWord(&OldestOf(block)->sharedOwners, (ULONG_PTR)-1) - 1) > 0)
            return;                                             /* others still own it */
    }
    /* the last owner: free the lock, and wake its waiters unless someone is */
    for (;;) {
        desired = lockValue & ~(ULONG_PTR)(SRW_LOCK_OWNED | SRW_LOCK_MULTIPLE_SHARED);
        if ((lockValue & SRW_LOCK_WAKING) != 0) {
            observed = CompareExchangeWord(lockWord, desired, lockValue);
            if (observed == lockValue) return;
        } else {
            desired |= SRW_LOCK_WAKING;
            observed = CompareExchangeWord(lockWord, desired, lockValue);
            if (observed == lockValue) {
                SrwWakeWaiters(lockWord, desired);
                return;
            }
        }
        lockValue = observed;
    }
}

/* Windows 7's exports (Vista SP2 has the exclusive one, and a shared one that
   only takes a free lock, inside ntdll): one attempt, no waiting. The shared
   one takes the lock wherever RtlAcquireSRWLockShared would take it without
   queueing -- free, held shared with nobody waiting, or free with its waiters
   being woken. */
BOOLEAN WINAPI ExNtdllRtlTryAcquireSRWLockExclusive(ULONG_PTR volatile *lockWord)
{
    return !TestAndSetBit(lockWord, SRW_LOCK_OWNED);
}

BOOLEAN WINAPI ExNtdllRtlTryAcquireSRWLockShared(ULONG_PTR volatile *lockWord)
{
    ULONG backoffRounds = 0;
    ULONG_PTR lockValue = CompareExchangeWord(lockWord, SRW_LOCK_ONE_SHARED_OWNER, 0), desired;
    if (lockValue == 0) return TRUE;
    for (;;) {
        if ((lockValue & SRW_LOCK_OWNED) != 0 &&
            ((lockValue & SRW_LOCK_WAITERS) != 0 || POINTER_BITS(lockValue, SRW_LOCK_FLAG_BITS) == 0))
            return FALSE;                                       /* it would have to wait */
        desired = (lockValue & SRW_LOCK_WAITERS) != 0 ? lockValue + SRW_LOCK_OWNED
                                                      : (lockValue + SRW_LOCK_SHARE_UNIT) | SRW_LOCK_OWNED;
        if (CompareExchangeWord(lockWord, desired, lockValue) == lockValue) return TRUE;
        Backoff(&backoffRounds);
        lockValue = ReadWord(lockWord);
    }
}

/* RtlUpdateClonedSRWLock: in a process cloned from another
   (RtlCloneUserProcess), a lock the cloning thread held becomes held by that
   one thread -- shared or exclusively -- with nobody waiting. */
VOID WINAPI ExNtdllRtlUpdateClonedSRWLock(ULONG_PTR volatile *lockWord, ULONG shared)
{
    *lockWord = shared ? SRW_LOCK_ONE_SHARED_OWNER : SRW_LOCK_OWNED;
}

/* RtlpQueueWaitBlockToSRWLock: move a condition variable's waiter straight
   onto the SRW lock it will retake, when that lock is held so that it would
   have to wait. Answers FALSE when it could take the lock now -- the waiter
   must then be woken to take it itself. */
static BOOLEAN SrwQueueConditionWaiter(VISTA_WAIT_BLOCK *waitBlock, ULONG_PTR volatile *lockWord,
                                       BOOLEAN sharedMode)
{
    ULONG backoffRounds = 0;
    ULONG_PTR lockValue = ReadWord(lockWord), desired;

    if ((lockValue & SRW_LOCK_OWNED) == 0) return FALSE;
    for (;;) {
        if (sharedMode) {
            if ((lockValue & SRW_LOCK_WAITERS) == 0 && POINTER_BITS(lockValue, SRW_LOCK_FLAG_BITS) != 0)
                return FALSE;                                   /* held shared, nobody waiting: it may join */
        } else {
            waitBlock->flags |= WAIT_BLOCK_EXCLUSIVE;           /* parked: only this thread touches it */
        }
        waitBlock->newer = NULL;
        if ((lockValue & SRW_LOCK_WAITERS) != 0) {
            waitBlock->older = SRW_NEWEST_BLOCK(lockValue);
            waitBlock->oldest = NULL;
            waitBlock->sharedOwners = 0;
            desired = (lockValue & SRW_LOCK_FLAG_BITS) | (ULONG_PTR)waitBlock;
        } else {
            waitBlock->sharedOwners = lockValue >> 4;
            waitBlock->oldest = waitBlock;
            if (waitBlock->sharedOwners > 1) {
                desired = (ULONG_PTR)waitBlock | SRW_LOCK_OWNED | SRW_LOCK_WAITERS | SRW_LOCK_MULTIPLE_SHARED;
            } else {
                waitBlock->sharedOwners = 0;
                desired = (ULONG_PTR)waitBlock | SRW_LOCK_OWNED | SRW_LOCK_WAITERS;
            }
        }
        if (CompareExchangeWord(lockWord, desired, lockValue) == lockValue) return TRUE;
        Backoff(&backoffRounds);
        lockValue = ReadWord(lockWord);
        if ((lockValue & SRW_LOCK_OWNED) == 0) return FALSE;
    }
}

/*============================================================================
 * SECTION 5 -- condition variables
 *==========================================================================*/

/* RtlpWakeConditionVariable: the thread holding the list lock (CV_LIST_LOCKED
   in conditionValue) wakes the oldest `wakeCount` waiters plus the wakes
   others asked for meanwhile (the word's count; 7 = every waiter), and gives
   the list lock up. Each waiter taken off the list is woken -- or, a waiter of
   SleepConditionVariableSRW whose lock is held, moved onto that lock. */
static void CvWakeWaiters(ULONG_PTR volatile *conditionWord, ULONG_PTR conditionValue, ULONG wakeCount)
{
    VISTA_WAIT_BLOCK *toWake = NULL, **toWakeTail = &toWake;
    ULONG collected = 0;
    ULONG_PTR observed;

    for (;;) {
        VISTA_WAIT_BLOCK *newest = CV_NEWEST_BLOCK(conditionValue), *oldest;
        ULONG wanted;

        if ((conditionValue & CV_WAKE_COUNT_MASK) == CV_WAKE_ALL) {
            /* every waiter: take the whole list at once */
            *toWakeTail = CV_NEWEST_BLOCK(ExchangeWord(conditionWord, 0));
            break;
        }
        wanted = (ULONG)(conditionValue & CV_WAKE_COUNT_MASK) + wakeCount;
        oldest = newest;
        while (oldest->oldest == NULL) {
            VISTA_WAIT_BLOCK *newer = oldest;
            oldest = oldest->older;
            oldest->newer = newer;
        }
        oldest = oldest->oldest;

        /* take waiters from the oldest end while more are wanted and more remain */
        while (wanted > collected && oldest->newer != NULL) {
            VISTA_WAIT_BLOCK *nextOldest = oldest->newer;
            collected++;
            *toWakeTail = oldest;              /* the to-wake list is linked through `older` */
            oldest->older = NULL;
            newest->oldest = nextOldest;
            nextOldest->older = NULL;
            toWakeTail = &oldest->older;
            oldest = nextOldest;
        }
        if (wanted > collected) {
            /* the last one too: the list empties, and the word with it */
            observed = CompareExchangeWord(conditionWord, 0, conditionValue);
            if (observed == conditionValue) {
                *toWakeTail = oldest;
                oldest->older = NULL;
                break;
            }
            conditionValue = observed;
            continue;
        }
        /* enough: give up the list lock and the count asked for */
        observed = CompareExchangeWord(conditionWord, POINTER_BITS(conditionValue, CV_FLAG_BITS), conditionValue);
        if (observed == conditionValue) break;
        conditionValue = observed;
    }

    while (toWake != NULL) {
        VISTA_WAIT_BLOCK *next = toWake->older;          /* before its owner may return */
        if (!TestAndClearBit(&toWake->flags, WAIT_BLOCK_SPINNING)) {
            if (toWake->lockToRetake == NULL ||
                !SrwQueueConditionWaiter(toWake, toWake->lockToRetake,
                                         (FlagsOf(toWake) & WAIT_BLOCK_SHARED_MODE) != 0))
                Unpark(toWake);
        }
        toWake = next;
    }
}

/* RtlpOptimizeConditionVariableWaitList: the thread that queued and took the
   list lock tidies the list and gives the lock up -- or, when wakes were asked
   for meanwhile, performs them. */
static void CvTidyWaitList(ULONG_PTR volatile *conditionWord, ULONG_PTR conditionValue)
{
    ULONG_PTR observed;
    for (;;) {
        VISTA_WAIT_BLOCK *newest = CV_NEWEST_BLOCK(conditionValue), *block = newest;
        while (block->oldest == NULL) {
            VISTA_WAIT_BLOCK *newer = block;
            block = block->older;
            block->newer = newer;
        }
        newest->oldest = block->oldest;
        observed = CompareExchangeWord(conditionWord, POINTER_BITS(conditionValue, CV_FLAG_BITS), conditionValue);
        if (observed == conditionValue) return;
        conditionValue = observed;
        if ((conditionValue & CV_WAKE_COUNT_MASK) != 0) {
            CvWakeWaiters(conditionWord, conditionValue, 0);
            return;
        }
    }
}

/* RtlpWakeSingle: a waiter whose wait timed out takes its own block off the
   list. Answers TRUE when it did -- the timeout stands -- and FALSE when a
   waker had taken the block already (the waiter must then wait for that
   waker's release), or when the list was locked: it then asks for every
   waiter to be woken, itself among them (a condition variable may always
   wake a waiter spuriously). */
static BOOLEAN CvRemoveTimedOutWaiter(ULONG_PTR volatile *conditionWord, VISTA_WAIT_BLOCK *ownBlock)
{
    ULONG_PTR conditionValue = ReadWord(conditionWord), lockedValue = 0, observed;
    VISTA_WAIT_BLOCK *block, *newer, *newest;
    BOOLEAN removed = FALSE;

    for (;;) {
        if (conditionValue == 0) return FALSE;
        if ((conditionValue & CV_WAKE_COUNT_MASK) == CV_WAKE_ALL) return FALSE;
        if ((conditionValue & CV_LIST_LOCKED) != 0) {
            observed = CompareExchangeWord(conditionWord, conditionValue | CV_WAKE_ALL, conditionValue);
            if (observed == conditionValue) return FALSE;
        } else {
            lockedValue = conditionValue + CV_LIST_LOCKED;
            observed = CompareExchangeWord(conditionWord, lockedValue, conditionValue);
            if (observed == conditionValue) break;
        }
        conditionValue = observed;
    }

    /* the list is this thread's: walk it from the newest, linking each block
       to the newer one, and take this thread's block out where it is found */
    newest = CV_NEWEST_BLOCK(lockedValue);
    block = newest;
    newer = NULL;
    while (block != NULL) {
        VISTA_WAIT_BLOCK *older = block->older;
        if (block != ownBlock) {
            block->newer = newer;
            newer = block;
            block = older;
            continue;
        }
        if (newer != NULL) {
            /* inside the list: unlink it */
            removed = TRUE;
            newer->older = older;
            if (older == NULL) break;
            older->newer = newer;
            block = older;
            continue;
        }
        /* the newest block: take it off the word (the whole word when it is
           the only one -- the list lock goes with it) */
        {
            ULONG_PTR desired = older != NULL ? ((ULONG_PTR)older | (lockedValue & CV_FLAG_BITS)) : 0;
            observed = CompareExchangeWord(conditionWord, desired, lockedValue);
            if (observed == lockedValue) {
                if (older == NULL) return TRUE;
                lockedValue = desired;
                removed = TRUE;
            } else {
                lockedValue = observed;                         /* newer waiters arrived: start over */
            }
            newest = CV_NEWEST_BLOCK(lockedValue);
            block = newest;
            newer = NULL;
        }
    }
    if (newest != NULL) newest->oldest = newer;                 /* the last block walked is the oldest */
    CvWakeWaiters(conditionWord, lockedValue, 0);               /* give the list up (and wake what was asked) */
    return removed;
}

VOID WINAPI ExNtdllRtlInitializeConditionVariable(ULONG_PTR volatile *conditionWord)
{
    *conditionWord = 0;
}

VOID WINAPI ExNtdllRtlWakeConditionVariable(ULONG_PTR volatile *conditionWord)
{
    ULONG_PTR conditionValue = ReadWord(conditionWord), observed;
    while (conditionValue != 0) {
        if ((conditionValue & CV_LIST_LOCKED) != 0) {
            /* another thread holds the list: leave one wake more to it */
            if ((conditionValue & CV_WAKE_COUNT_MASK) == CV_WAKE_ALL) return;
            observed = CompareExchangeWord(conditionWord, conditionValue + 1, conditionValue);
            if (observed == conditionValue) return;
        } else {
            observed = CompareExchangeWord(conditionWord, conditionValue + CV_LIST_LOCKED, conditionValue);
            if (observed == conditionValue) {
                CvWakeWaiters(conditionWord, conditionValue + CV_LIST_LOCKED, 1);
                return;
            }
        }
        conditionValue = observed;
    }
}

VOID WINAPI ExNtdllRtlWakeAllConditionVariable(ULONG_PTR volatile *conditionWord)
{
    ULONG_PTR conditionValue = ReadWord(conditionWord), observed;
    while (conditionValue != 0) {
        if ((conditionValue & CV_WAKE_COUNT_MASK) == CV_WAKE_ALL) return;
        if ((conditionValue & CV_LIST_LOCKED) != 0) {
            observed = CompareExchangeWord(conditionWord, conditionValue | CV_WAKE_ALL, conditionValue);
            if (observed == conditionValue) return;
        } else {
            observed = CompareExchangeWord(conditionWord, 0, conditionValue);
            if (observed == conditionValue) {
                VISTA_WAIT_BLOCK *block = CV_NEWEST_BLOCK(conditionValue), *next;
                for (; block != NULL; block = next) {
                    next = block->older;                       /* before its owner may return */
                    WakeWaitBlock(block);
                }
                return;
            }
        }
        conditionValue = observed;
    }
}

/* Queue the calling thread on the condition variable. Answers the word's new
   value (with CV_LIST_LOCKED set by this thread when others wait already: it
   must then tidy the list) and, in *previousValue, the word it replaced. */
static ULONG_PTR CvQueueWaiter(ULONG_PTR volatile *conditionWord, VISTA_WAIT_BLOCK *waitBlock,
                               ULONG_PTR *previousValue)
{
    ULONG_PTR conditionValue = ReadWord(conditionWord), desired, observed;
    for (;;) {
        desired = (conditionValue & CV_FLAG_BITS) | (ULONG_PTR)waitBlock;
        waitBlock->older = CV_NEWEST_BLOCK(conditionValue);
        if (waitBlock->older == NULL) {
            waitBlock->oldest = waitBlock;
        } else {
            waitBlock->oldest = NULL;
            desired |= CV_LIST_LOCKED;
        }
        observed = CompareExchangeWord(conditionWord, desired, conditionValue);
        if (observed == conditionValue) {
            *previousValue = conditionValue;
            return desired;
        }
        conditionValue = observed;
    }
}

/* The waiting half both sleeps share: tidy the list when this thread locked
   it, spin, park with the caller's timeout; on a timeout take the block off
   the list -- or, a waker having taken it already, wait for its release. */
static NTSTATUS CvWaitAsQueued(ULONG_PTR volatile *conditionWord, VISTA_WAIT_BLOCK *waitBlock,
                               ULONG_PTR queuedValue, ULONG_PTR previousValue, LARGE_INTEGER *timeout)
{
    NTSTATUS status = VS_STATUS_SUCCESS;
    if (((queuedValue ^ previousValue) & CV_LIST_LOCKED) != 0)
        CvTidyWaitList(conditionWord, queuedValue);
    if (SpinThenMustPark(waitBlock)) {
        status = Park(waitBlock, timeout);
        if (status == VS_STATUS_TIMEOUT && !CvRemoveTimedOutWaiter(conditionWord, waitBlock)) {
            Park(waitBlock, NULL);
            status = VS_STATUS_SUCCESS;
        }
    }
    return status;
}

NTSTATUS WINAPI ExNtdllRtlSleepConditionVariableCS(ULONG_PTR volatile *conditionWord,
                                                   VS_CRITICAL_SECTION *criticalSection,
                                                   LARGE_INTEGER *timeout)
{
    VISTA_WAIT_BLOCK waitBlock;
    ULONG_PTR queuedValue, previousValue;
    NTSTATUS status;

    FindNtdllRoutines();
    waitBlock.flags = WAIT_BLOCK_SPINNING;
    waitBlock.newer = NULL;
    waitBlock.lockToRetake = NULL;
    queuedValue = CvQueueWaiter(conditionWord, &waitBlock, &previousValue);
    g_leaveCriticalSection(criticalSection);
    status = CvWaitAsQueued(conditionWord, &waitBlock, queuedValue, previousValue, timeout);
    g_enterCriticalSection(criticalSection);
    return status;
}

NTSTATUS WINAPI ExNtdllRtlSleepConditionVariableSRW(ULONG_PTR volatile *conditionWord,
                                                    ULONG_PTR volatile *lockWord,
                                                    LARGE_INTEGER *timeout, ULONG flags)
{
    VISTA_WAIT_BLOCK waitBlock;
    ULONG_PTR queuedValue, previousValue;
    BOOLEAN shared = (flags & CONDITION_VARIABLE_LOCKMODE_SHARED) != 0;
    NTSTATUS status;

    if ((flags & ~CONDITION_VARIABLE_LOCKMODE_SHARED) != 0) return VS_STATUS_INVALID_PARAMETER_2;
    waitBlock.flags = WAIT_BLOCK_SPINNING | (shared ? WAIT_BLOCK_SHARED_MODE : 0);
    waitBlock.newer = NULL;
    waitBlock.lockToRetake = lockWord;
    queuedValue = CvQueueWaiter(conditionWord, &waitBlock, &previousValue);
    if (shared) ExNtdllRtlReleaseSRWLockShared(lockWord);
    else        ExNtdllRtlReleaseSRWLockExclusive(lockWord);
    status = CvWaitAsQueued(conditionWord, &waitBlock, queuedValue, previousValue, timeout);
    if (shared) ExNtdllRtlAcquireSRWLockShared(lockWord);
    else        ExNtdllRtlAcquireSRWLockExclusive(lockWord);
    return status;
}

/*============================================================================
 * SECTION 6 -- one-time initialization
 *==========================================================================*/

/* RtlpRunOnceWaitForInit: wait while another thread's synchronous
   initialization runs. The waiter links a slot on its own stack -- holding the
   waiters before it -- into the word and parks on the slot's address; the
   completing thread releases every slot. Answers the word once it is no
   longer "in progress". */
static ULONG_PTR RunOnceWaitForCompletion(ULONG_PTR runOnceValue, ULONG_PTR volatile *runOnceWord)
{
    ULONG_PTR volatile waiterSlot;
    ULONG_PTR linkedValue = ((ULONG_PTR)&waiterSlot & RUN_ONCE_CONTEXT_MASK) | RUN_ONCE_SYNC_IN_PROGRESS;
    ULONG_PTR observed;

    do {
        waiterSlot = runOnceValue & RUN_ONCE_CONTEXT_MASK;
        observed = CompareExchangeWord(runOnceWord, linkedValue, runOnceValue);
        if (observed == runOnceValue) {
            Park((PVOID)&waiterSlot, NULL);
            observed = ReadWord(runOnceWord);
        }
        runOnceValue = observed;
    } while ((runOnceValue & RUN_ONCE_STATE_MASK) == RUN_ONCE_SYNC_IN_PROGRESS);
    return runOnceValue;
}

/* RtlpRunOnceWakeAll: release every waiter linked in the word's old value. */
static void RunOnceWakeWaiters(ULONG_PTR previousValue)
{
    ULONG_PTR volatile *slot = (ULONG_PTR volatile *)(previousValue & RUN_ONCE_CONTEXT_MASK);
    while (slot != NULL) {
        ULONG_PTR volatile *next = (ULONG_PTR volatile *)*slot;  /* before its owner may return */
        Unpark((PVOID)slot);
        slot = next;
    }
}

VOID WINAPI ExNtdllRtlRunOnceInitialize(ULONG_PTR volatile *runOnceWord)
{
    *runOnceWord = 0;
}

NTSTATUS WINAPI ExNtdllRtlRunOnceBeginInitialize(ULONG_PTR volatile *runOnceWord, ULONG flags, PVOID *context)
{
    ULONG_PTR runOnceValue, observed;
    BOOLEAN synchronous;

    if ((flags & ~(RTL_RUN_ONCE_CHECK_ONLY | RTL_RUN_ONCE_ASYNC)) != 0 || (flags & (flags - 1)) != 0)
        return VS_STATUS_INVALID_PARAMETER_2;
    runOnceValue = __atomic_load_n(runOnceWord, __ATOMIC_ACQUIRE);   /* a plain move on x86 */
    if ((runOnceValue & RUN_ONCE_STATE_MASK) == RUN_ONCE_DONE) {
        FullMemoryBarrier();                                   /* see what the initializer wrote */
        if (context != NULL) *context = (PVOID)(runOnceValue & RUN_ONCE_CONTEXT_MASK);
        return VS_STATUS_SUCCESS;
    }
    if ((flags & RTL_RUN_ONCE_CHECK_ONLY) != 0) return VS_STATUS_UNSUCCESSFUL;
    synchronous = (flags & RTL_RUN_ONCE_ASYNC) == 0;

    for (;;) {
        switch (runOnceValue & RUN_ONCE_STATE_MASK) {
        case RUN_ONCE_NOT_STARTED:
            observed = CompareExchangeWord(runOnceWord,
                                           synchronous ? RUN_ONCE_SYNC_IN_PROGRESS : RUN_ONCE_ASYNC_IN_PROGRESS,
                                           runOnceValue);
            if (observed == runOnceValue) return VS_STATUS_PENDING;   /* the caller initializes */
            runOnceValue = observed;
            break;
        case RUN_ONCE_SYNC_IN_PROGRESS:
            if (!synchronous) return VS_STATUS_INVALID_PARAMETER_2;
            runOnceValue = RunOnceWaitForCompletion(runOnceValue, runOnceWord);
            break;
        case RUN_ONCE_ASYNC_IN_PROGRESS:
            return synchronous ? VS_STATUS_INVALID_PARAMETER_2 : VS_STATUS_PENDING;
        default:                                                      /* done meanwhile */
            if (context != NULL) *context = (PVOID)(runOnceValue & RUN_ONCE_CONTEXT_MASK);
            return VS_STATUS_SUCCESS;
        }
    }
}

NTSTATUS WINAPI ExNtdllRtlRunOnceComplete(ULONG_PTR volatile *runOnceWord, ULONG flags, PVOID context)
{
    BOOLEAN synchronous, succeeded;
    ULONG_PTR runOnceValue, finalValue, previousValue;

    if ((flags & ~(RTL_RUN_ONCE_ASYNC | RTL_RUN_ONCE_INIT_FAILED)) != 0 || (flags & (flags - 1)) != 0)
        return VS_STATUS_INVALID_PARAMETER_2;
    synchronous = (flags & RTL_RUN_ONCE_ASYNC) == 0;
    succeeded   = (flags & RTL_RUN_ONCE_INIT_FAILED) == 0;
    if (context != NULL && (!succeeded || ((ULONG_PTR)context & RUN_ONCE_STATE_MASK) != 0))
        return VS_STATUS_INVALID_PARAMETER_3;

    /* success: done, holding the context; failure: back to "not started" */
    finalValue = succeeded ? ((ULONG_PTR)context | RUN_ONCE_DONE) : RUN_ONCE_NOT_STARTED;
    runOnceValue = ReadWord(runOnceWord);
    switch (runOnceValue & RUN_ONCE_STATE_MASK) {
    case RUN_ONCE_SYNC_IN_PROGRESS:
        if (!synchronous) return VS_STATUS_INVALID_PARAMETER_2;
        previousValue = ExchangeWord(runOnceWord, finalValue);
        if ((previousValue & RUN_ONCE_STATE_MASK) != RUN_ONCE_SYNC_IN_PROGRESS) return VS_STATUS_INVALID_OWNER;
        RunOnceWakeWaiters(previousValue);
        return VS_STATUS_SUCCESS;
    case RUN_ONCE_ASYNC_IN_PROGRESS:
        if (synchronous) return VS_STATUS_INVALID_PARAMETER_2;
        if (CompareExchangeWord(runOnceWord, finalValue, runOnceValue) == runOnceValue) return VS_STATUS_SUCCESS;
        return VS_STATUS_OBJECT_NAME_COLLISION;                     /* another thread completed first */
    default:
        return VS_STATUS_UNSUCCESSFUL;
    }
}

/* PRTL_RUN_ONCE_INIT_FN: answers nonzero when it initialized. */
typedef ULONG (WINAPI *VS_PFN_RunOnceInitFunction)(ULONG_PTR volatile *runOnceWord, PVOID parameter, PVOID *context);

NTSTATUS WINAPI ExNtdllRtlRunOnceExecuteOnce(ULONG_PTR volatile *runOnceWord, VS_PFN_RunOnceInitFunction initFunction,
                                             PVOID parameter, PVOID *context)
{
    NTSTATUS status = ExNtdllRtlRunOnceBeginInitialize(runOnceWord, 0, context);
    if (status < 0) {
        ReportCriticalFailure(status);
        return status;
    }
    if (status != VS_STATUS_PENDING) return status;             /* done already: *context is set */

    if (!initFunction(runOnceWord, parameter, context)) {
        NTSTATUS completion = ExNtdllRtlRunOnceComplete(runOnceWord, RTL_RUN_ONCE_INIT_FAILED, NULL);
        if (completion < 0) {
            ReportCriticalFailure(completion);
            return completion;
        }
        return VS_STATUS_UNSUCCESSFUL;                          /* the next caller tries again */
    }
    status = ExNtdllRtlRunOnceComplete(runOnceWord, 0, context != NULL ? *context : NULL);
    if (status < 0) {
        ReportCriticalFailure(status);
        return status;
    }
    return VS_STATUS_SUCCESS;
}
