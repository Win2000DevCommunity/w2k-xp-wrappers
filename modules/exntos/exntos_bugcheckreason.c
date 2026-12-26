/*============================================================================
 * exntos_bugcheckreason.c -- Windows XP's bug check reason callbacks
 *                            (KeRegisterBugCheckReasonCallback,
 *                            KeDeregisterBugCheckReasonCallback) for drivers
 *                            built for Windows XP.
 *
 * WHY
 * ---
 * A driver can ask to be called when the system stops with a bug check.
 * Windows 2000 has one kind of such routine (KeRegisterBugCheckCallback);
 * Windows XP SP1 added routines called for a reason -- at the bug check's
 * very start, to add data of their own to the crash dump, or for every write
 * the dump makes -- registered with KeRegisterBugCheckReasonCallback. Storage
 * and network drivers built for Windows XP register one, and import the two
 * routines from ntoskrnl.exe.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * The caller's record, KBUGCHECK_REASON_CALLBACK_RECORD (0x1C bytes):
 *     +0x00 Entry            LIST_ENTRY in KeBugCheckReasonCallbackListHead
 *     +0x08 CallbackRoutine  +0x0C Component (the driver's name, for the
 *     +0x10 Checksum              debugger)
 *     +0x14 Reason           KBUGCHECK_CALLBACK_REASON:
 *                              1 KbCallbackReserved1  at the bug check's start
 *                              2 KbCallbackSecondaryDumpData
 *                              3 KbCallbackDumpIo
 *     +0x18 State            UCHAR: 0 BufferEmpty, 1 BufferInserted,
 *                            2 BufferStarted, 3 BufferFinished, ...
 *   KeRegisterBugCheckReasonCallback(Record, Routine, Reason, Component)
 *       at HIGH_LEVEL under KeBugCheckCallbackLock: only a record whose State
 *       is BufferEmpty is taken -- Routine, Component and Reason stored,
 *       Checksum = Routine + Reason + Component, State BufferInserted, the
 *       record put at the list's head -- and TRUE returned; any other record
 *       is left alone and FALSE returned.
 *   KeDeregisterBugCheckReasonCallback(Record)
 *       the same lock: a record in State BufferInserted is taken off the
 *       list and its State set to BufferEmpty, TRUE returned; otherwise
 *       FALSE.
 *   KiInvokeBugCheckEntryCallbacks, at the start of KeBugCheck2, walks the
 *       list -- a record whose address is not pointer-aligned, any of whose
 *       0x1C bytes is not valid memory, or whose Blink does not point back
 *       at the previous record ends the walk (a list damaged by the very
 *       crash is not followed) -- and calls every record that is
 *       BufferInserted, whose Checksum matches, whose Reason is
 *       KbCallbackReserved1 and whose routine's address is valid, as
 *           Routine(KbCallbackReserved1, Record, NULL, 0)
 *       then marks it BufferFinished. The SecondaryDumpData and DumpIo
 *       routines are called by the dump writer (IopInvokeSecondaryDumpData-
 *       Callbacks, IopInvokeDumpIoCallbacks) while it writes a crash dump.
 *
 * ON WINDOWS 2000
 * ---------------
 * Registration and deregistration are Windows XP's code, over a list and a
 * lock of this driver's (Windows 2000 has neither). Windows 2000's bug check
 * (KeBugCheckEx) calls its own bug check callbacks -- KiScanBugCheckCallback-
 * List, after the blue screen is up and before the crash dump is written --
 * and that is where this driver walks the list exactly as Windows XP's
 * KiInvokeBugCheckEntryCallbacks walks it: one callback of Windows 2000's
 * kind, registered at the driver's start, calls the KbCallbackReserved1
 * routines. Windows XP calls them a few steps earlier (before the screen);
 * on both systems they run before the dump, with interrupts off, on the one
 * processor left running.
 *
 * Windows 2000's crash dump has no secondary dump data and its writer no
 * per-write callback: a routine registered for KbCallbackSecondaryDumpData or
 * KbCallbackDumpIo is kept on the list and stays BufferInserted -- what
 * Windows XP does too when it writes no crash dump (dumps turned off).
 *============================================================================*/
#include "exntos.h"

#define HIGH_LEVEL                          31

/* KBUGCHECK_CALLBACK_REASON and KBUGCHECK_BUFFER_DUMP_STATE. */
#define KB_CALLBACK_RESERVED1               1
#define BUFFER_EMPTY                        0
#define BUFFER_INSERTED                     1
#define BUFFER_FINISHED                     3

typedef void (__stdcall *KBUGCHECK_REASON_CALLBACK_ROUTINE)(ULONG reason, PVOID record, PVOID reasonSpecificData,
                                                            ULONG reasonSpecificDataLength);

typedef struct _KBUGCHECK_REASON_CALLBACK_RECORD {
    LIST_ENTRY                         Entry;
    KBUGCHECK_REASON_CALLBACK_ROUTINE  CallbackRoutine;
    UCHAR                             *Component;
    ULONG_PTR                          Checksum;
    ULONG                              Reason;
    UCHAR                              State;
} KBUGCHECK_REASON_CALLBACK_RECORD;
#define REASON_RECORD_BYTES                 0x1C    /* what the walk checks is valid memory */

/* Windows 2000's callbacks: KBUGCHECK_CALLBACK_RECORD, 0x20 bytes, the
   caller's memory (KeRegisterBugCheckCallback fills it). */
typedef void (__stdcall *KBUGCHECK_CALLBACK_ROUTINE)(PVOID buffer, ULONG length);
typedef struct _KBUGCHECK_CALLBACK_RECORD { ULONG Opaque[8]; } KBUGCHECK_CALLBACK_RECORD;

/* Windows 2000's kernel exports this file uses beyond exntos.h's. */
__declspec(dllimport) BOOLEAN __stdcall KeRegisterBugCheckCallback(KBUGCHECK_CALLBACK_RECORD *callbackRecord,
                                                                   KBUGCHECK_CALLBACK_ROUTINE callbackRoutine,
                                                                   PVOID buffer, ULONG length, UCHAR *component);
__declspec(dllimport) BOOLEAN __stdcall KeDeregisterBugCheckCallback(KBUGCHECK_CALLBACK_RECORD *callbackRecord);

/*----------------------------------------------------------------------------
 * The list and its lock (Windows XP's KeBugCheckReasonCallbackListHead and
 * KeBugCheckCallbackLock).
 *--------------------------------------------------------------------------*/
static LIST_ENTRY                g_reasonCallbackListHead;
static KSPIN_LOCK                g_reasonCallbackLock;
static KBUGCHECK_CALLBACK_RECORD g_windowsCallbackRecord;   /* our callback of Windows 2000's kind */
static BOOLEAN                   g_reasonCallbacksStarted;
static UCHAR                     g_componentName[] = "ExNtos";

/* The lock at HIGH_LEVEL, as Windows XP takes KeBugCheckCallbackLock:
   KfRaiseIrql(HIGH_LEVEL), then the spin lock itself. */
static KIRQL AcquireReasonCallbackLock(void)
{
    KIRQL oldIrql = KfRaiseIrql(HIGH_LEVEL);
    KefAcquireSpinLockAtDpcLevel(&g_reasonCallbackLock);
    return oldIrql;
}

static void ReleaseReasonCallbackLock(KIRQL oldIrql)
{
    KefReleaseSpinLockFromDpcLevel(&g_reasonCallbackLock);
    KfLowerIrql(oldIrql);
}

BOOLEAN __stdcall ExnKeRegisterBugCheckReasonCallback(KBUGCHECK_REASON_CALLBACK_RECORD *record,
                                                      KBUGCHECK_REASON_CALLBACK_ROUTINE callbackRoutine,
                                                      ULONG reason, UCHAR *component)
{
    BOOLEAN inserted = FALSE;
    KIRQL oldIrql = AcquireReasonCallbackLock();
    if (record->State == BUFFER_EMPTY) {
        record->CallbackRoutine = callbackRoutine;
        record->Component = component;
        record->Reason = reason;
        record->Checksum = (ULONG_PTR)callbackRoutine + reason + (ULONG_PTR)component;
        record->State = BUFFER_INSERTED;
        record->Entry.Flink = g_reasonCallbackListHead.Flink;       /* at the head */
        record->Entry.Blink = &g_reasonCallbackListHead;
        g_reasonCallbackListHead.Flink->Blink = &record->Entry;
        g_reasonCallbackListHead.Flink = &record->Entry;
        inserted = TRUE;
    }
    ReleaseReasonCallbackLock(oldIrql);
    return inserted;
}

BOOLEAN __stdcall ExnKeDeregisterBugCheckReasonCallback(KBUGCHECK_REASON_CALLBACK_RECORD *record)
{
    BOOLEAN removed = FALSE;
    KIRQL oldIrql = AcquireReasonCallbackLock();
    if (record->State == BUFFER_INSERTED) {
        LIST_ENTRY *next = record->Entry.Flink, *previous = record->Entry.Blink;
        record->State = BUFFER_EMPTY;
        previous->Flink = next;
        next->Blink = previous;
        removed = TRUE;
    }
    ReleaseReasonCallbackLock(oldIrql);
    return removed;
}

/*----------------------------------------------------------------------------
 * At the bug check: Windows XP's KiInvokeBugCheckEntryCallbacks, from
 * Windows 2000's own bug check callbacks. The lock is not taken: the system
 * is stopping, and one processor runs this with interrupts off.
 *--------------------------------------------------------------------------*/
static BOOLEAN RecordIsReadable(const UCHAR *record)
{
    ULONG index;
    for (index = 0; index < REASON_RECORD_BYTES; index++)
        if (!MmIsAddressValid((PVOID)(record + index))) return FALSE;
    return TRUE;
}

static void __stdcall InvokeBugCheckEntryCallbacks(PVOID buffer, ULONG length)
{
    LIST_ENTRY *previous = &g_reasonCallbackListHead, *entry;
    (void)buffer;
    (void)length;
    if (g_reasonCallbackListHead.Flink == NULL || g_reasonCallbackListHead.Blink == NULL) return;
    for (entry = g_reasonCallbackListHead.Flink; entry != &g_reasonCallbackListHead; ) {
        KBUGCHECK_REASON_CALLBACK_RECORD *record = (KBUGCHECK_REASON_CALLBACK_RECORD *)entry;
        if (((ULONG_PTR)entry & (sizeof(PVOID) - 1)) != 0) return;
        if (!RecordIsReadable((const UCHAR *)entry)) return;
        if (entry->Blink != previous) return;
        previous = entry;
        entry = entry->Flink;
        if (record->State == BUFFER_INSERTED &&
            record->Checksum == (ULONG_PTR)record->Component + (ULONG_PTR)record->CallbackRoutine + record->Reason &&
            record->Reason == KB_CALLBACK_RESERVED1 && MmIsAddressValid((PVOID)record->CallbackRoutine)) {
            record->CallbackRoutine(KB_CALLBACK_RESERVED1, record, NULL, 0);
            record->State = BUFFER_FINISHED;
        }
    }
}

/* DriverEntry: the list, and our callback of Windows 2000's kind. */
void ExnStartBugCheckReasonCallbacks(void)
{
    g_reasonCallbackListHead.Flink = &g_reasonCallbackListHead;
    g_reasonCallbackListHead.Blink = &g_reasonCallbackListHead;
    g_reasonCallbackLock = 0;
    memset(&g_windowsCallbackRecord, 0, sizeof(g_windowsCallbackRecord));  /* BufferEmpty, as the kernel asks */
    g_reasonCallbacksStarted = KeRegisterBugCheckCallback(&g_windowsCallbackRecord, InvokeBugCheckEntryCallbacks,
                                                          NULL, 0, g_componentName);
}

BOOLEAN ExnBugCheckReasonCallbacksAvailable(void)
{
    return g_reasonCallbacksStarted;
}

/* The unload routine (only while nothing is published: published names keep
   the driver until the restart). */
void ExnStopBugCheckReasonCallbacks(void)
{
    if (g_reasonCallbacksStarted) {
        KeDeregisterBugCheckCallback(&g_windowsCallbackRecord);
        g_reasonCallbacksStarted = FALSE;
    }
}
