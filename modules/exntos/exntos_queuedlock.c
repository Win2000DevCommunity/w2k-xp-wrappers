/*============================================================================
 * exntos_queuedlock.c -- Windows XP's in-stack queued spin locks for
 *                        Windows 2000:
 *                          KeAcquireInStackQueuedSpinLock      (hal.dll)
 *                          KeReleaseInStackQueuedSpinLock      (hal.dll)
 *                          KeAcquireInStackQueuedSpinLockAtDpcLevel
 *                          KeReleaseInStackQueuedSpinLockFromDpcLevel
 *                        published in the HAL's and the kernel's export
 *                        tables by exntos_exports.c.
 *
 * An in-stack queued spin lock is an ordinary KSPIN_LOCK word taken through a
 * KLOCK_QUEUE_HANDLE the caller keeps on its stack: the lock word points at
 * the newest waiter's queue entry, each waiter spins on a bit of its own
 * entry, and the holder hands the lock to the next waiter in order -- fair,
 * and without every processor hammering one shared cache line. Windows XP
 * added the interface (its HAL exports the IRQL-raising pair, its kernel the
 * pair for callers already at DISPATCH_LEVEL); Windows 2000 has queued spin
 * locks only for the kernel's own numbered locks.
 *
 * Windows XP SP3's multiprocessor code (halmacpi.dll and ntkrnlmp.exe
 * 5.1.2600.5512, reverse engineered with their public symbols):
 *
 *   acquire:  entry.Next = NULL; entry.Lock = lock;
 *             previous = exchange(*lock, &entry);
 *             no previous: entry.Lock |= OWNER -- the lock is ours;
 *             else         entry.Lock |= WAIT; previous->Next = &entry;
 *                          spin (pause) while entry.Lock & WAIT
 *   release:  entry.Lock &= ~OWNER;
 *             no entry.Next: compare-exchange(*lock, &entry -> NULL) --
 *                          done if nobody came; else wait (pause) until the
 *                          newcomer has linked itself as entry.Next;
 *             entry.Next->Lock ^= WAIT | OWNER (it owns the lock now);
 *             entry.Next = NULL
 *
 * The HAL forms raise the IRQL to DISPATCH_LEVEL first (the old IRQL kept in
 * the handle) and lower it back after the release -- here through the
 * running HAL's own KfRaiseIrql / KfLowerIrql, whichever HAL that is.
 *
 * ONE PROCESSOR
 * -------------
 * Windows XP's uniprocessor HALs (halacpi, halaacpi, hal) only raise and
 * lower the IRQL -- the old IRQL in the handle, the lock word and the queue
 * entry untouched -- and its uniprocessor kernel's two DISPATCH_LEVEL forms
 * are empty: on one processor, DISPATCH_LEVEL alone excludes everybody else.
 * Windows 2000's uniprocessor builds treat their own spin locks the same way.
 * So does this file, decided when the driver starts from what the running
 * Windows 2000 does itself (ExnLearnSpinLockFlavours): its HAL's
 * KfAcquireSpinLock writes the lock word only in a multiprocessor HAL, its
 * kernel's KefAcquireSpinLockAtDpcLevel only in a multiprocessor kernel. The
 * HAL forms here follow the HAL, the DISPATCH_LEVEL forms the kernel -- the
 * answers Windows XP's HAL and kernel of the same kind give.
 *============================================================================*/
#include "exntos.h"

#define LOCK_QUEUE_WAIT     ((ULONG_PTR)1)      /* the entry's owner spins: not its turn yet */
#define LOCK_QUEUE_OWNER    ((ULONG_PTR)2)      /* the entry's owner holds the lock          */

static void ProcessorPause(void)
{
    __asm__ __volatile__("pause" : : : "memory");
}

/* Is the running HAL / kernel a multiprocessor build? (TRUE until learned:
   the queue protocol is correct on any machine.) */
static BOOLEAN g_multiprocessorHal = TRUE;
static BOOLEAN g_multiprocessorKernel = TRUE;

void ExnLearnSpinLockFlavours(void)
{
    KSPIN_LOCK probe = 0;
    KIRQL oldIrql = KfAcquireSpinLock(&probe);
    g_multiprocessorHal = probe != 0;               /* a uniprocessor HAL leaves the word alone */
    KfReleaseSpinLock(&probe, oldIrql);

    probe = 0;
    oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    KefAcquireSpinLockAtDpcLevel(&probe);
    g_multiprocessorKernel = probe != 0;            /* so does a uniprocessor kernel */
    KefReleaseSpinLockFromDpcLevel(&probe);
    KfLowerIrql(oldIrql);
}

/*----------------------------------------------------------------------------
 * The queue protocol (callers at DISPATCH_LEVEL).
 *--------------------------------------------------------------------------*/
/* The queue protocol itself. */
static void AcquireQueued(KSPIN_LOCK *spinLock, KLOCK_QUEUE_HANDLE *lockHandle)
{
    KSPIN_LOCK_QUEUE *entry = &lockHandle->LockQueue;
    KSPIN_LOCK_QUEUE *previous;

    entry->Next = NULL;
    entry->Lock = (ULONG_PTR)spinLock;
    previous = (KSPIN_LOCK_QUEUE *)InterlockedExchange((volatile LONG *)spinLock, (LONG)entry);
    if (previous == NULL) {
        entry->Lock = (ULONG_PTR)spinLock | LOCK_QUEUE_OWNER;
        return;
    }
    entry->Lock = (ULONG_PTR)spinLock | LOCK_QUEUE_WAIT;
    previous->Next = entry;
    while (entry->Lock & LOCK_QUEUE_WAIT) ProcessorPause();
}

static void ReleaseQueued(KLOCK_QUEUE_HANDLE *lockHandle)
{
    KSPIN_LOCK_QUEUE *entry = &lockHandle->LockQueue;
    KSPIN_LOCK_QUEUE *next = entry->Next;
    ULONG_PTR spinLock = entry->Lock & ~LOCK_QUEUE_OWNER;

    entry->Lock = spinLock;
    if (next == NULL) {
        /* Nobody linked behind this entry: free the lock -- unless somebody
           swapped in after it and is about to link itself. */
        if ((KSPIN_LOCK_QUEUE *)InterlockedCompareExchange((volatile LONG *)spinLock, 0, (LONG)entry) == entry)
            return;
        while ((next = entry->Next) == NULL) ProcessorPause();
    }
    /* Hand the lock over: the next entry stops waiting and owns it. */
    next->Lock ^= (LOCK_QUEUE_WAIT | LOCK_QUEUE_OWNER);
    entry->Next = NULL;
}

/*----------------------------------------------------------------------------
 * The kernel's forms (callers at DISPATCH_LEVEL): the queue on a
 * multiprocessor kernel, nothing on a uniprocessor one.
 *--------------------------------------------------------------------------*/
void __fastcall ExnAcquireInStackQueuedSpinLockAtDpcLevel(KSPIN_LOCK *spinLock, KLOCK_QUEUE_HANDLE *lockHandle)
{
    if (g_multiprocessorKernel) AcquireQueued(spinLock, lockHandle);
}

void __fastcall ExnReleaseInStackQueuedSpinLockFromDpcLevel(KLOCK_QUEUE_HANDLE *lockHandle)
{
    if (g_multiprocessorKernel) ReleaseQueued(lockHandle);
}

/*----------------------------------------------------------------------------
 * The HAL forms: raise to DISPATCH_LEVEL (and queue, on a multiprocessor
 * HAL); release (likewise), lower.
 *--------------------------------------------------------------------------*/
void __fastcall ExnAcquireInStackQueuedSpinLock(KSPIN_LOCK *spinLock, KLOCK_QUEUE_HANDLE *lockHandle)
{
    lockHandle->OldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    if (g_multiprocessorHal) AcquireQueued(spinLock, lockHandle);
}

void __fastcall ExnReleaseInStackQueuedSpinLock(KLOCK_QUEUE_HANDLE *lockHandle)
{
    KIRQL oldIrql = lockHandle->OldIrql;
    if (g_multiprocessorHal) ReleaseQueued(lockHandle);
    KfLowerIrql(oldIrql);
}
