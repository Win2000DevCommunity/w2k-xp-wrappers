/*============================================================================
 * exntos_rundown.c -- Windows XP's run-down protection (ExAcquireRundown-
 *                     Protection and its family), for drivers built for
 *                     Windows XP.
 *
 * WHY
 * ---
 * Run-down protection lets code that is about to use a shared object take a
 * cheap reference to it, and lets the code that is about to delete the
 * object refuse new references and wait until the last one is given back.
 * Windows XP introduced it (Windows 2000's kernel uses neither the structure
 * nor the routines) and exports it to drivers; Kaspersky Anti-Virus's file
 * system filter (klif) and its disk filter (kldisk) protect their callback
 * tables with it, and do not load on a kernel that lacks the names.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * The caller's EX_RUNDOWN_REF is one pointer-sized word:
 *
 *   bit 0       EX_RUNDOWN_ACTIVE: run-down has started; no new references
 *   bits 1..31  while bit 0 is clear: the number of references held, times 2
 *               (each reference adds EX_RUNDOWN_COUNT_INC, 2);
 *               once bit 0 is set: the address of the waiter's wait block
 *               (an EX_RUNDOWN_WAIT_BLOCK on the waiter's stack, aligned so
 *               that bit 0 is free), or nothing at all after
 *               ExRundownCompleted.
 *
 *   ExInitializeRundownProtection    the word becomes 0
 *   ExReInitializeRundownProtection  the word becomes 0, atomically
 *   ExRundownCompleted               the word becomes EX_RUNDOWN_ACTIVE alone
 *   ExAcquireRundownProtection[Ex]   while bit 0 is clear, add 2 (2 * Count)
 *                                    with a compare-exchange; FALSE as soon
 *                                    as bit 0 is seen set
 *   ExReleaseRundownProtection[Ex]   while bit 0 is clear, subtract 2
 *                                    (2 * Count) with a compare-exchange;
 *                                    once it is set, take the references off
 *                                    the waiter's wait block instead, and
 *                                    wake the waiter (its synchronization
 *                                    event) when the count reaches zero
 *   ExWaitForRundownProtectionRelease
 *                                    no references: set bit 0 and return;
 *                                    otherwise publish a wait block holding
 *                                    the count (and bit 0) in the word and
 *                                    wait on its event until the holders
 *                                    have released everything
 *
 * Windows XP declares all eight FASTCALL (the reference in ECX, the count in
 * EDX); the routines below have the same calling convention and the same
 * word, so code compiled against Windows XP's DDK -- including its inline use
 * of the structure -- works with them unchanged.
 *
 * ON WINDOWS 2000
 * ---------------
 * Nothing in the kernel is involved but its synchronization event and the
 * wait for it; the same code is published in the kernel's export table by
 * exntos_exports.c.
 *============================================================================*/
#include "exntos.h"

#define EX_RUNDOWN_ACTIVE          0x1UL
#define EX_RUNDOWN_COUNT_SHIFT     1
#define EX_RUNDOWN_COUNT_INC       (1UL << EX_RUNDOWN_COUNT_SHIFT)

/* The waiter's block (Windows XP's EX_RUNDOWN_WAIT_BLOCK): the references
   still held when run-down started, and the event the last release sets. */
typedef struct _EX_RUNDOWN_WAIT_BLOCK {
    volatile ULONG_PTR Count;
    KEVENT             WakeEvent;
} EX_RUNDOWN_WAIT_BLOCK;

/* The word's value compared and exchanged at once: the value found. */
static ULONG_PTR CompareExchangeWord(volatile ULONG_PTR *word, ULONG_PTR exchange, ULONG_PTR comparand)
{
    return (ULONG_PTR)InterlockedCompareExchange((volatile LONG *)word, (LONG)exchange, (LONG)comparand);
}

static EX_RUNDOWN_WAIT_BLOCK *WaitBlockOf(ULONG_PTR value)
{
    return (EX_RUNDOWN_WAIT_BLOCK *)(value & ~EX_RUNDOWN_ACTIVE);
}

/*============================================================================
 * The exports (FASTCALL, as Windows XP declares them).
 *==========================================================================*/

void __fastcall ExnInitializeRundownProtection(EX_RUNDOWN_REF *runRef)
{
    runRef->Count = 0;
}

void __fastcall ExnReInitializeRundownProtection(EX_RUNDOWN_REF *runRef)
{
    InterlockedExchange((volatile LONG *)&runRef->Count, 0);
}

void __fastcall ExnRundownCompleted(EX_RUNDOWN_REF *runRef)
{
    InterlockedExchange((volatile LONG *)&runRef->Count, (LONG)EX_RUNDOWN_ACTIVE);
}

BOOLEAN __fastcall ExnAcquireRundownProtectionEx(EX_RUNDOWN_REF *runRef, ULONG count)
{
    ULONG_PTR value = runRef->Count;
    for (;;) {
        ULONG_PTR found;
        if (value & EX_RUNDOWN_ACTIVE) return FALSE;             /* run-down has started */
        found = CompareExchangeWord(&runRef->Count, value + (ULONG_PTR)count * EX_RUNDOWN_COUNT_INC, value);
        if (found == value) return TRUE;
        value = found;
    }
}

BOOLEAN __fastcall ExnAcquireRundownProtection(EX_RUNDOWN_REF *runRef)
{
    return ExnAcquireRundownProtectionEx(runRef, 1);
}

void __fastcall ExnReleaseRundownProtectionEx(EX_RUNDOWN_REF *runRef, ULONG count)
{
    ULONG_PTR value = runRef->Count;
    for (;;) {
        ULONG_PTR found;
        if (value & EX_RUNDOWN_ACTIVE) {
            /* A waiter holds the remaining count in its wait block: the
               release that takes it to zero wakes the waiter. */
            EX_RUNDOWN_WAIT_BLOCK *waitBlock = WaitBlockOf(value);
            LONG before = InterlockedExchangeAdd((volatile LONG *)&waitBlock->Count, -(LONG)count);
            if ((ULONG)before == count) KeSetEvent(&waitBlock->WakeEvent, 0, FALSE);
            return;
        }
        found = CompareExchangeWord(&runRef->Count, value - (ULONG_PTR)count * EX_RUNDOWN_COUNT_INC, value);
        if (found == value) return;
        value = found;
    }
}

void __fastcall ExnReleaseRundownProtection(EX_RUNDOWN_REF *runRef)
{
    ExnReleaseRundownProtectionEx(runRef, 1);
}

/* Called at PASSIVE_LEVEL (it may wait), by the one code that runs the
   object down. Calling it again after the run-down completed returns at once,
   as on Windows XP (the handle table runs down that way). */
void __fastcall ExnWaitForRundownProtectionRelease(EX_RUNDOWN_REF *runRef)
{
    EX_RUNDOWN_WAIT_BLOCK waitBlock;
    BOOLEAN eventReady = FALSE;
    ULONG_PTR value = CompareExchangeWord(&runRef->Count, EX_RUNDOWN_ACTIVE, 0);

    if (value == 0 || value == EX_RUNDOWN_ACTIVE) return;       /* nobody holds a reference */

    for (;;) {
        ULONG_PTR found;
        waitBlock.Count = value >> EX_RUNDOWN_COUNT_SHIFT;
        if (waitBlock.Count != 0 && !eventReady) {
            KeInitializeEvent(&waitBlock.WakeEvent, SynchronizationEvent, FALSE);
            eventReady = TRUE;
        }
        /* The wait block lies on this stack, aligned to four bytes, so its
           address leaves bit 0 free for EX_RUNDOWN_ACTIVE. */
        found = CompareExchangeWord(&runRef->Count, (ULONG_PTR)&waitBlock | EX_RUNDOWN_ACTIVE, value);
        if (found == value) {
            if (waitBlock.Count != 0)
                KeWaitForSingleObject(&waitBlock.WakeEvent, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
            return;
        }
        value = found;                          /* a reference came or went: count again */
    }
}
