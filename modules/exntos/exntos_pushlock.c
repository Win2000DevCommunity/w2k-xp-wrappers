/*============================================================================
 * exntos_pushlock.c -- Windows XP's push locks for Windows 2000:
 *                        ExfAcquirePushLockExclusive
 *                        ExfAcquirePushLockShared
 *                        ExfReleasePushLock
 *                      published in the kernel's export table by
 *                      exntos_exports.c.
 *
 * A push lock (EX_PUSH_LOCK) is one pointer-sized word that a driver keeps in
 * its own memory and initializes to zero. Windows XP introduced it; Windows
 * 2000's kernel has none. Drivers built for Windows XP take and release an
 * uncontended push lock INLINE -- the DDK's ExAcquirePushLockShared and its
 * siblings are a single InterlockedCompareExchange on the word -- and call
 * these three routines only when that exchange finds the lock contended. So
 * the word's layout is a contract between the driver's own code and this
 * file, and it is Windows XP's exactly:
 *
 *   value 0                       free
 *   value EX_PUSH_LOCK_EXCLUSIVE  held exclusively, nobody waiting
 *   value n * SHARE_INC           held shared by n owners, nobody waiting
 *   value block | WAITING         somebody waits: the word points at the
 *                                 newest waiter's wait block (4-byte aligned,
 *                                 on the waiter's stack), which points at the
 *                                 next older one, and so on to the oldest
 *
 * (Windows XP's inline forms, as Windows XP's http.sys has them: shared
 * acquire  old = word & ~3, exchange old -> old + 4;  shared release
 * old = word & ~1, exchange old -> old - 4;  exclusive acquire  exchange
 * 0 -> 2;  exclusive release  exchange 2 -> 0.)
 *
 * The routines are Windows XP SP3's (ntoskrnl 5.1.2600.5512, reverse
 * engineered with its public symbols): the same wait block, the same walk of
 * the waiters when the lock is released, the same rules for who is woken --
 * the oldest waiter if it wants the lock exclusively, else the run of oldest
 * waiters that want it shared, all of them at once -- and the same accounting
 * of shared owners an exclusive waiter is waiting for (the oldest waiter's
 * ShareCount, counted down by each shared owner's release). The waiter
 * sleeps on a synchronization event in its wait block and is woken with
 * KeSetEventBoostPriority, as on Windows XP; both exist in Windows 2000's
 * kernel.
 *
 * Callers run at or below APC_LEVEL (they may wait), with normal kernel APCs
 * disabled (KeEnterCriticalRegion), as Windows XP requires.
 *============================================================================*/
#include "exntos.h"

#define EX_PUSH_LOCK_WAITING        ((ULONG_PTR)0x1)  /* the word points at a wait block           */
#define EX_PUSH_LOCK_EXCLUSIVE      ((ULONG_PTR)0x2)  /* held exclusively (no waiters)             */
#define EX_PUSH_LOCK_SHARE_INC      ((ULONG_PTR)0x4)  /* one shared owner (no waiters)             */
#define EX_PUSH_LOCK_SHARE_SHIFT    2

/* Windows XP's EX_PUSH_LOCK_WAIT_BLOCK, on the waiting thread's stack. */
typedef struct _EX_PUSH_LOCK_WAIT_BLOCK {
    KEVENT                           WakeEvent;   /* 0x00: set when the lock is this waiter's  */
    struct _EX_PUSH_LOCK_WAIT_BLOCK *Next;        /* 0x10: the next older waiter               */
    volatile LONG                    ShareCount;  /* 0x14: shared owners the oldest exclusive
                                                           waiter still waits for              */
    BOOLEAN                          Exclusive;   /* 0x18: does this waiter want it exclusively */
} EX_PUSH_LOCK_WAIT_BLOCK;

static ULONG_PTR CompareExchangeWord(EX_PUSH_LOCK *pushLock, ULONG_PTR newValue, ULONG_PTR expected)
{
    return (ULONG_PTR)InterlockedCompareExchange((volatile LONG *)&pushLock->Value, (LONG)newValue, (LONG)expected);
}

static EX_PUSH_LOCK_WAIT_BLOCK *WaitBlockOf(ULONG_PTR value)
{
    return (EX_PUSH_LOCK_WAIT_BLOCK *)(value - EX_PUSH_LOCK_WAITING);
}

/*----------------------------------------------------------------------------
 * ExfAcquirePushLockExclusive (fastcall: the lock in ECX).
 *--------------------------------------------------------------------------*/
void __fastcall ExnAcquirePushLockExclusive(EX_PUSH_LOCK *pushLock)
{
    EX_PUSH_LOCK_WAIT_BLOCK waitBlock;
    ULONG_PTR oldValue = pushLock->Value, previous;

    for (;;) {
        if (oldValue == 0) {
            /* Free: take it. */
            previous = CompareExchangeWord(pushLock, EX_PUSH_LOCK_EXCLUSIVE, 0);
            if (previous == 0) return;
            oldValue = previous;
            continue;
        }

        /* Held, or waited for: become the newest waiter. The first waiter of
           a shared-held lock records how many shared owners it waits for;
           while the lock is held exclusively that count is 0. */
        KeInitializeEvent(&waitBlock.WakeEvent, SynchronizationEvent, FALSE);
        waitBlock.Exclusive = TRUE;
        if (oldValue & EX_PUSH_LOCK_WAITING) {
            waitBlock.Next = WaitBlockOf(oldValue);
            waitBlock.ShareCount = 0;
        } else {
            waitBlock.Next = NULL;
            waitBlock.ShareCount = (LONG)(oldValue >> EX_PUSH_LOCK_SHARE_SHIFT);
        }
        previous = CompareExchangeWord(pushLock, (ULONG_PTR)&waitBlock + EX_PUSH_LOCK_WAITING, oldValue);
        if (previous == oldValue) {
            /* The releaser that wakes this block hands the lock over. */
            KeWaitForSingleObject(&waitBlock.WakeEvent, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
            return;
        }
        oldValue = previous;
    }
}

/*----------------------------------------------------------------------------
 * ExfAcquirePushLockShared (fastcall: the lock in ECX).
 *--------------------------------------------------------------------------*/
void __fastcall ExnAcquirePushLockShared(EX_PUSH_LOCK *pushLock)
{
    EX_PUSH_LOCK_WAIT_BLOCK waitBlock;
    ULONG_PTR oldValue = pushLock->Value, previous;

    for (;;) {
        if ((oldValue & (EX_PUSH_LOCK_WAITING | EX_PUSH_LOCK_EXCLUSIVE)) == 0) {
            /* Free or held shared with nobody waiting: one more owner. */
            previous = CompareExchangeWord(pushLock, oldValue + EX_PUSH_LOCK_SHARE_INC, oldValue);
            if (previous == oldValue) return;
            oldValue = previous;
            continue;
        }

        /* Held exclusively, or somebody already waits (a shared request
           never overtakes a waiting exclusive one): become the newest
           waiter. */
        KeInitializeEvent(&waitBlock.WakeEvent, SynchronizationEvent, FALSE);
        waitBlock.Exclusive = FALSE;
        waitBlock.ShareCount = 0;
        waitBlock.Next = (oldValue & EX_PUSH_LOCK_WAITING) ? WaitBlockOf(oldValue) : NULL;
        previous = CompareExchangeWord(pushLock, (ULONG_PTR)&waitBlock + EX_PUSH_LOCK_WAITING, oldValue);
        if (previous == oldValue) {
            KeWaitForSingleObject(&waitBlock.WakeEvent, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
            return;
        }
        oldValue = previous;
    }
}

/*----------------------------------------------------------------------------
 * ExfReleasePushLock (fastcall: the lock in ECX) -- releases an exclusive or
 * a shared hold, whichever the caller has.
 *--------------------------------------------------------------------------*/
void __fastcall ExnReleasePushLock(EX_PUSH_LOCK *pushLock)
{
    ULONG_PTR oldValue = pushLock->Value, previous;
    EX_PUSH_LOCK_WAIT_BLOCK *waitBlock, *nextBlock;
    EX_PUSH_LOCK_WAIT_BLOCK *wakeFrom;      /* the first block of the run that is woken          */
    EX_PUSH_LOCK_WAIT_BLOCK *newLastBlock;  /* the block before it, which stays as the oldest one */
    ULONG sharedWaiters;                    /* shared waiters in the run being counted           */

    for (;;) {
        if ((oldValue & EX_PUSH_LOCK_WAITING) == 0) {
            /* Nobody waits: give up this hold. For the exclusive word (2)
               that leaves 0; for n shares (n * 4) it leaves n - 1 shares:
               (n * 4 - 2) with bit 1 cleared. */
            previous = CompareExchangeWord(pushLock, (oldValue - EX_PUSH_LOCK_EXCLUSIVE) & ~EX_PUSH_LOCK_EXCLUSIVE,
                                           oldValue);
            if (previous == oldValue) return;
            oldValue = previous;
            continue;
        }

        /* Walk the waiters from the newest to the oldest, finding the run at
           the old end that gets the lock now: one exclusive waiter, or every
           shared waiter after the last exclusive one. */
        waitBlock = WaitBlockOf(oldValue);
        wakeFrom = waitBlock;
        newLastBlock = NULL;
        sharedWaiters = 0;
        for (;;) {
            if (waitBlock->Exclusive) {
                /* An exclusive waiter that still counts shared owners (only
                   the oldest one can): this release is one of them. The last
                   of them goes on to wake it; the others are done. */
                if (waitBlock->ShareCount != 0 && InterlockedDecrement(&waitBlock->ShareCount) != 0) return;
                sharedWaiters = 0;
            } else {
                sharedWaiters++;
            }
            nextBlock = waitBlock->Next;
            if (nextBlock == NULL) break;
            if (nextBlock->Exclusive || wakeFrom->Exclusive) {
                /* A new run starts at the next block. */
                newLastBlock = waitBlock;
                wakeFrom = nextBlock;
            }
            waitBlock = nextBlock;
        }

        if (newLastBlock != NULL) {
            /* Newer waiters stay queued: the run is cut off the chain, and
               the block before it -- now the oldest waiter -- counts the
               shared owners it will wait for (none when the run is one
               exclusive waiter). The lock word does not change. */
            newLastBlock->Next = NULL;
            newLastBlock->ShareCount = (LONG)sharedWaiters;
            break;
        }

        /* The run is every waiter: the lock becomes theirs -- held
           exclusively by the one exclusive waiter, or shared by all the
           shared ones. */
        previous = CompareExchangeWord(pushLock,
                                       (wakeFrom->Exclusive ? EX_PUSH_LOCK_EXCLUSIVE : 0) |
                                       ((ULONG_PTR)sharedWaiters << EX_PUSH_LOCK_SHARE_SHIFT),
                                       oldValue);
        if (previous == oldValue) break;
        oldValue = previous;    /* a new waiter came: walk again */
    }

    /* Wake the run, oldest last. The next pointer is read before each wake:
       a woken waiter returns and its stack -- the block -- is gone. */
    do {
        nextBlock = wakeFrom->Next;
        KeSetEventBoostPriority(&wakeFrom->WakeEvent, NULL);
        wakeFrom = nextBlock;
    } while (wakeFrom != NULL);
}
