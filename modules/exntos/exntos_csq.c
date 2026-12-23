/*============================================================================
 * exntos_csq.c -- Windows XP's cancel-safe IRP queues (IoCsqInitialize,
 *                 IoCsqInsertIrp, IoCsqRemoveIrp, IoCsqRemoveNextIrp) for
 *                 drivers built for Windows XP.
 *
 * WHY
 * ---
 * A driver that keeps IRPs pending must let the I/O manager cancel them at
 * any moment, and getting the cancel spin lock, the cancel routine and the
 * driver's own queue lock right is notoriously hard. Windows XP put the
 * protocol into the kernel: the driver supplies its queue (insert, remove,
 * peek), its lock, and what to do with a cancelled IRP; the kernel's routines
 * own the cancel routine. (For Windows 2000 Microsoft shipped the same code
 * as a static library, csq.lib, for drivers to link in; drivers built for
 * Windows XP import the routines from the kernel instead.) Kaspersky
 * Anti-Virus's network-event driver (kneps) imports IoCsqInitialize,
 * IoCsqInsertIrp and IoCsqRemoveNextIrp.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * The queue's description, IO_CSQ, is the driver's memory:
 *     +0x00 Type                 IO_TYPE_CSQ (2)
 *     +0x04 CsqInsertIrp         +0x08 CsqRemoveIrp     +0x0C CsqPeekNextIrp
 *     +0x10 CsqAcquireLock       +0x14 CsqReleaseLock
 *     +0x18 CsqCompleteCanceledIrp                      +0x1C ReservePointer
 * and so is the optional per-IRP context, IO_CSQ_IRP_CONTEXT (Type
 * IO_TYPE_CSQ_IRP_CONTEXT (1), Irp, Csq), through which the driver can later
 * take one particular IRP back. A queued IRP's DriverContext[3]
 * (Tail.Overlay, IRP + 0x4C) points at its context, or at the IO_CSQ when it
 * has none.
 *
 *   IoCsqInitialize      fills the description, ReservePointer 0, Type 2
 *   IoCsqInsertIrp       links the context (or the queue) to the IRP, marks
 *                        it pending, and under the driver's lock inserts it
 *                        and sets the kernel's cancel routine; if the IRP was
 *                        cancelled meanwhile and the cancel routine can still
 *                        be taken back, the IRP is removed again and
 *                        completed as cancelled (outside the lock)
 *   IoCsqRemoveNextIrp   under the lock, the first IRP the driver's peek
 *                        routine offers whose cancel routine can be taken
 *                        back (IRPs being cancelled are skipped), removed
 *   IoCsqRemoveIrp       under the lock, the context's IRP, if it is still
 *                        queued and not being cancelled, removed
 *   the cancel routine   releases the cancel spin lock, finds the queue
 *                        through DriverContext[3], removes the IRP under the
 *                        driver's lock, and completes it as cancelled
 *                        (outside the lock)
 * Each routine clears ReservePointer before it takes the driver's lock.
 * Taking the cancel routine back is one atomic exchange with NULL -- whoever
 * gets the non-NULL value owns the IRP; IoSetCancelRoutine is that exchange.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same code. The IRP's layout is Windows 2000's as well (identical on
 * both), and Windows 2000's I/O manager calls a cancel routine exactly as
 * Windows XP's does: at DISPATCH_LEVEL with the cancel spin lock held,
 * Irp->CancelIrql the level to return to.
 *============================================================================*/
#include "exntos.h"

/* The IRP and its stack location (wdm.h, x86; Windows 2000 and XP alike). */
#define IRP_CANCEL                      0x24    /* BOOLEAN Cancel                        */
#define IRP_CANCEL_IRQL                 0x25    /* KIRQL CancelIrql                      */
#define IRP_CANCEL_ROUTINE              0x38    /* PDRIVER_CANCEL CancelRoutine          */
#define IRP_DRIVER_CONTEXT_3            0x4C    /* Tail.Overlay.DriverContext[3]         */
#define STACK_CONTROL                   0x03    /* IO_STACK_LOCATION.Control             */
#define SL_PENDING_RETURNED             0x01

#define IO_TYPE_CSQ_IRP_CONTEXT         1
#define IO_TYPE_CSQ                     2

struct _IO_CSQ;
typedef void    (__stdcall *IO_CSQ_INSERT_IRP)(struct _IO_CSQ *csq, PVOID irp);
typedef void    (__stdcall *IO_CSQ_REMOVE_IRP)(struct _IO_CSQ *csq, PVOID irp);
typedef PVOID   (__stdcall *IO_CSQ_PEEK_NEXT_IRP)(struct _IO_CSQ *csq, PVOID irp, PVOID peekContext);
typedef void    (__stdcall *IO_CSQ_ACQUIRE_LOCK)(struct _IO_CSQ *csq, KIRQL *irql);
typedef void    (__stdcall *IO_CSQ_RELEASE_LOCK)(struct _IO_CSQ *csq, KIRQL irql);
typedef void    (__stdcall *IO_CSQ_COMPLETE_CANCELED_IRP)(struct _IO_CSQ *csq, PVOID irp);

typedef struct _IO_CSQ {
    ULONG                         Type;
    IO_CSQ_INSERT_IRP             CsqInsertIrp;
    IO_CSQ_REMOVE_IRP             CsqRemoveIrp;
    IO_CSQ_PEEK_NEXT_IRP          CsqPeekNextIrp;
    IO_CSQ_ACQUIRE_LOCK           CsqAcquireLock;
    IO_CSQ_RELEASE_LOCK           CsqReleaseLock;
    IO_CSQ_COMPLETE_CANCELED_IRP  CsqCompleteCanceledIrp;
    PVOID                         ReservePointer;
} IO_CSQ;

typedef struct _IO_CSQ_IRP_CONTEXT {
    ULONG   Type;
    PVOID   Irp;
    IO_CSQ *Csq;
} IO_CSQ_IRP_CONTEXT;

/* An IRP's fields, by offset. */
static PVOID volatile *CancelRoutineOf(PVOID irp)
{
    return (PVOID volatile *)((UCHAR *)irp + IRP_CANCEL_ROUTINE);
}

static PVOID *QueueLinkOf(PVOID irp)
{
    return (PVOID *)((UCHAR *)irp + IRP_DRIVER_CONTEXT_3);
}

/* IoSetCancelRoutine: one atomic exchange; the old routine is returned. */
static PVOID ExchangeCancelRoutine(PVOID irp, PVOID routine)
{
    return (PVOID)InterlockedExchange((volatile LONG *)CancelRoutineOf(irp), (LONG)(ULONG_PTR)routine);
}

/* IoMarkIrpPending. */
static void MarkIrpPending(PVOID irp)
{
    UCHAR *stackLocation = *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    stackLocation[STACK_CONTROL] |= SL_PENDING_RETURNED;
}

/*----------------------------------------------------------------------------
 * The cancel routine the queued IRPs carry (XP's IopCsqCancelRoutine).
 *--------------------------------------------------------------------------*/
static void __stdcall CsqCancelRoutine(PVOID deviceObject, PVOID irp)
{
    IO_CSQ_IRP_CONTEXT *irpContext;
    IO_CSQ *csq;
    KIRQL irql;

    (void)deviceObject;
    IoReleaseCancelSpinLock(*((UCHAR *)irp + IRP_CANCEL_IRQL));

    irpContext = (IO_CSQ_IRP_CONTEXT *)*QueueLinkOf(irp);
    if (irpContext->Type == IO_TYPE_CSQ_IRP_CONTEXT) csq = irpContext->Csq;
    else if (irpContext->Type == IO_TYPE_CSQ) csq = (IO_CSQ *)irpContext;
    else return;                                     /* not one of ours: as XP, nothing */

    csq->ReservePointer = NULL;
    csq->CsqAcquireLock(csq, &irql);
    csq->CsqRemoveIrp(csq, irp);
    if ((PVOID)irpContext != (PVOID)csq) {
        irpContext->Irp = NULL;
        *QueueLinkOf(irp) = NULL;
    }
    csq->CsqReleaseLock(csq, irql);
    csq->CsqCompleteCanceledIrp(csq, irp);
}

/*============================================================================
 * The exports.
 *==========================================================================*/

NTSTATUS __stdcall ExnIoCsqInitialize(IO_CSQ *csq, IO_CSQ_INSERT_IRP insertIrp, IO_CSQ_REMOVE_IRP removeIrp,
                                      IO_CSQ_PEEK_NEXT_IRP peekNextIrp, IO_CSQ_ACQUIRE_LOCK acquireLock,
                                      IO_CSQ_RELEASE_LOCK releaseLock,
                                      IO_CSQ_COMPLETE_CANCELED_IRP completeCanceledIrp)
{
    csq->ReservePointer = NULL;
    csq->CsqInsertIrp = insertIrp;
    csq->CsqRemoveIrp = removeIrp;
    csq->CsqPeekNextIrp = peekNextIrp;
    csq->CsqAcquireLock = acquireLock;
    csq->CsqReleaseLock = releaseLock;
    csq->CsqCompleteCanceledIrp = completeCanceledIrp;
    csq->Type = IO_TYPE_CSQ;
    return STATUS_SUCCESS;
}

void __stdcall ExnIoCsqInsertIrp(IO_CSQ *csq, PVOID irp, IO_CSQ_IRP_CONTEXT *context)
{
    KIRQL irql;

    if (context != NULL) {
        *QueueLinkOf(irp) = context;
        context->Irp = irp;
        context->Csq = csq;
        context->Type = IO_TYPE_CSQ_IRP_CONTEXT;
    } else {
        *QueueLinkOf(irp) = csq;
    }
    MarkIrpPending(irp);

    csq->ReservePointer = NULL;
    csq->CsqAcquireLock(csq, &irql);
    csq->CsqInsertIrp(csq, irp);
    ExchangeCancelRoutine(irp, (PVOID)CsqCancelRoutine);
    if (*((volatile UCHAR *)irp + IRP_CANCEL) != 0 && ExchangeCancelRoutine(irp, NULL) != NULL) {
        /* Cancelled while it was being queued, and the cancel routine is
           ours again: take it out and complete it as cancelled. */
        csq->CsqRemoveIrp(csq, irp);
        if (context != NULL) context->Irp = NULL;
        *QueueLinkOf(irp) = NULL;
        csq->CsqReleaseLock(csq, irql);
        csq->CsqCompleteCanceledIrp(csq, irp);
        return;
    }
    csq->CsqReleaseLock(csq, irql);
}

PVOID __stdcall ExnIoCsqRemoveNextIrp(IO_CSQ *csq, PVOID peekContext)
{
    PVOID irp = NULL;
    KIRQL irql;

    csq->ReservePointer = NULL;
    csq->CsqAcquireLock(csq, &irql);
    for (;;) {
        irp = csq->CsqPeekNextIrp(csq, irp, peekContext);
        if (irp == NULL) break;
        if (ExchangeCancelRoutine(irp, NULL) == NULL) continue;   /* being cancelled: skip it */
        csq->CsqRemoveIrp(csq, irp);
        if (((IO_CSQ_IRP_CONTEXT *)*QueueLinkOf(irp))->Type == IO_TYPE_CSQ_IRP_CONTEXT)
            ((IO_CSQ_IRP_CONTEXT *)*QueueLinkOf(irp))->Irp = NULL;
        *QueueLinkOf(irp) = NULL;
        break;
    }
    csq->CsqReleaseLock(csq, irql);
    return irp;
}

PVOID __stdcall ExnIoCsqRemoveIrp(IO_CSQ *csq, IO_CSQ_IRP_CONTEXT *context)
{
    PVOID irp;
    KIRQL irql;

    csq->ReservePointer = NULL;
    csq->CsqAcquireLock(csq, &irql);
    irp = context->Irp;
    if (irp != NULL) {
        if (ExchangeCancelRoutine(irp, NULL) != NULL) {
            csq->CsqRemoveIrp(csq, irp);
            context->Irp = NULL;
            *QueueLinkOf(irp) = NULL;
        } else {
            irp = NULL;                                            /* being cancelled */
        }
    }
    csq->CsqReleaseLock(csq, irql);
    return irp;
}
