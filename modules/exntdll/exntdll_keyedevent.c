/*============================================================================
 * exntdll_keyedevent.c -- user-mode keyed-event rendezvous for Windows 2000
 *
 * WHAT THIS IS
 * ------------
 * Windows XP introduced the "keyed event" synchronization primitive and
 * exported four native services for it from ntdll.dll:
 *
 *     NtCreateKeyedEvent  (syscall 0x117 on XP, stdcall ret 0x10 -> 4 args)
 *     NtOpenKeyedEvent    (syscall 0x118 on XP, stdcall ret 0x0C -> 3 args)
 *     NtReleaseKeyedEvent (syscall 0x119 on XP, stdcall ret 0x10 -> 4 args)
 *     NtWaitForKeyedEvent (syscall 0x11A on XP, stdcall ret 0x10 -> 4 args)
 *
 * (plus the identical Zw* aliases). The argument counts above were read
 * directly from XP's ntdll syscall stubs -- the trailing `ret N` -- rather
 * than trusting a historical signature; see delta/ntdll.missing.txt and the
 * DEFERRED_LOWLEVEL.md "A1" note. Windows 2000's ntdll exports NONE of them,
 * so an XP-era binary that imports any of these by name fails to load on
 * Windows 2000. This module supplies them.
 *
 * A keyed event is a rendezvous object. A thread blocks in
 * NtWaitForKeyedEvent(handle, Key, ...) and is released only when another
 * thread calls NtReleaseKeyedEvent(handle, Key, ...) with the SAME keyed
 * event and the SAME Key value (an arbitrary pointer-sized token, in practice
 * the address of the lock word the two threads are contending on). The pairing
 * is symmetric: if the releaser arrives first it blocks until a waiter appears.
 * That symmetry -- release waits for wait, as well as wait waiting for release
 * -- is the property that makes a keyed event usable as the slow path of a
 * lock with no per-lock kernel object: the Key identifies the rendezvous, so a
 * single keyed event serves an unbounded number of distinct lock addresses.
 *
 * WHY A USER-MODE IMPLEMENTATION IS THE CORRECT LAYER
 * ---------------------------------------------------
 * On real Windows these are thin syscall stubs into a kernel keyed-event
 * object. One might therefore expect the shim to need a kernel driver. It does
 * not, and a driver would in fact be the WRONG layer: a binary that imports
 * `NtWaitForKeyedEvent` by name is bound to THIS module's export, which runs in
 * user mode -- a kernel object would never be reached by that import. The
 * primitive's contract is a keyed rendezvous, and that contract can be honoured
 * exactly on Windows 2000's own user-mode primitives (auto-reset events, a
 * spinlock-guarded pair of wait lists). This module reproduces the mechanism,
 * not a stub of it: threads genuinely block, genuinely pair by Key, and the
 * release side genuinely blocks when no waiter is present.
 *
 * SCOPE BOUNDARY (stated honestly, not stubbed)
 * ---------------------------------------------
 * A keyed event can also be a *named* kernel object shared across processes.
 * Applications never use that form -- the universal pattern is the unnamed
 * process-local keyed event created with NtCreateKeyedEvent. This module
 * implements that form fully and faithfully, and resolves NtOpenKeyedEvent by
 * name against objects created in the SAME process. It deliberately matches the
 * Windows XP oracle in two further respects, both confirmed by comparative
 * testing against native XP:
 *   - a NULL handle is rejected with STATUS_INVALID_HANDLE. The "NULL means the
 *     single global keyed event" convenience is a Windows Vista addition; on XP
 *     (and therefore here) NULL is simply not a valid keyed-event handle, so a
 *     caller must create or open one. (The critical-section low-memory fallback
 *     references its global keyed event by a real internal handle, never by a
 *     NULL passed from application code.)
 *   - cross-process sharing of a *named* keyed event is not reproduced (that
 *     truly needs a kernel object).
 * The common paths are complete; the omitted paths are ones no XP-targeted
 * program exercises.
 *
 * Author's note for future maintainers: the subtle correctness lives in the
 * timeout / APC wake race (a thread can time out at the same instant its
 * partner pairs it) -- see KeTransact(). The invariant that makes it safe is
 * "a wait block is paired if and only if it is no longer on its list", decided
 * under the object spinlock, with the park event (auto-reset) absorbing the
 * one-and-only wakeup regardless of ordering.
 *==========================================================================*/

#include "excore.h"

/*----------------------------------------------------------------------------
 * NT status codes and Win32 wait results used below. Defined locally (guarded)
 * because the freestanding excore.h does not declare them.
 *--------------------------------------------------------------------------*/
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((NTSTATUS)0x00000000)
#endif
#define STATUS_TIMEOUT              ((NTSTATUS)0x00000102)
#define STATUS_USER_APC             ((NTSTATUS)0x000000C0)
#define STATUS_NO_MEMORY            ((NTSTATUS)0xC0000017)
#define STATUS_INVALID_HANDLE       ((NTSTATUS)0xC0000008)
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define STATUS_INVALID_PARAMETER_1  ((NTSTATUS)0xC00000EF)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)

#define WAIT_OBJECT_0_              ((DWORD)0x00000000)
#define WAIT_IO_COMPLETION_         ((DWORD)0x000000C0)
#define WAIT_TIMEOUT_               ((DWORD)0x00000102)
#define WAIT_FAILED_                ((DWORD)0xFFFFFFFF)

#ifndef INFINITE
#define INFINITE                    ((DWORD)0xFFFFFFFF)
#endif
#ifndef NULL
#define NULL                        ((void*)0)
#endif

#define TLS_UNALLOCATED_INDEX       ((DWORD)0xFFFFFFFF)

/*----------------------------------------------------------------------------
 * Imports from Windows 2000's own kernel32. Every primitive used here has been
 * available since Windows 2000 (and earlier), so the shim rests only on what
 * the target OS already provides.
 *--------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID securityAttributes,
                                                  BOOL manualReset, BOOL initialState,
                                                  LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObjectEx(HANDLE object, DWORD milliseconds,
                                                           BOOL alertable);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);

__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID heap, DWORD flags, PVOID mem);

__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD index, PVOID value);

__declspec(dllimport) BOOL    WINAPI SwitchToThread(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI SleepEx(DWORD milliseconds, BOOL alertable);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *dest,
                                                                LONG exchange, LONG comparand);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(LPFILETIME systemTimeAsFileTime);

#define HEAP_ZERO_MEMORY 0x00000008

/*----------------------------------------------------------------------------
 * NT structures we must read. Only the fields we touch are described; the
 * layouts match the 32-bit SDK exactly so a caller's real OBJECT_ATTRIBUTES is
 * interpreted correctly.
 *--------------------------------------------------------------------------*/
typedef struct _UNICODE_STRING {
    USHORT Length;          /* bytes in Buffer, excluding any terminator */
    USHORT MaximumLength;   /* capacity of Buffer in bytes               */
    PWSTR  Buffer;          /* the UTF-16 characters                     */
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG           Length;                   /* sizeof(OBJECT_ATTRIBUTES) */
    HANDLE          RootDirectory;
    PUNICODE_STRING ObjectName;               /* NULL for an unnamed object */
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef ULONG ACCESS_MASK;

/*============================================================================
 * SECTION 1 -- data model
 *
 * A keyed event owns two singly-linked queues of "wait blocks": one for
 * threads parked in NtWaitForKeyedEvent, one for threads parked in
 * NtReleaseKeyedEvent. A transaction on one side first looks for a partner on
 * the OTHER side with a matching Key; finding one completes the rendezvous
 * without blocking, otherwise the caller enqueues itself and blocks.
 *==========================================================================*/

/*
 * A parked operation. Allocated on the blocking thread's own stack (the frame
 * is alive for the whole wait, exactly as the NT kernel keeps its wait block on
 * the thread's kernel stack), so no per-wait heap traffic. The queue holds a
 * pointer to this stack object; the invariant "linked <=> not yet paired" keeps
 * that pointer valid for as long as it is reachable.
 */
typedef struct _KE_WAIT_BLOCK {
    struct _KE_WAIT_BLOCK *next;   /* next block in the same queue, or NULL   */
    PVOID                  key;    /* rendezvous key this operation waits on  */
    HANDLE                 park;   /* the thread's auto-reset park event      */
} KE_WAIT_BLOCK;

/* A FIFO queue of wait blocks (head is the oldest, tail the newest). FIFO
   pairing matches the order the NT object would release waiters in. */
typedef struct _KE_QUEUE {
    KE_WAIT_BLOCK *head;
    KE_WAIT_BLOCK *tail;
} KE_QUEUE;

/*
 * A keyed-event object. `lock` guards both queues (held only for short,
 * non-blocking list splices -- never across a wait). `handleToken` is a real
 * Windows 2000 event handle handed back to the caller purely so the caller can
 * close it with the native NtClose, keeping the create/close contract intact;
 * it is never waited on. The global NULL-handle keyed event has handleToken
 * NULL and name NULL.
 */
typedef struct _KE_OBJECT {
    struct _KE_OBJECT *nextObject; /* link in the process-wide registry       */
    struct _KE_OBJECT *delegate;   /* if set, an alias: use THIS object's      */
                                   /* queues/lock (a second handle, created    */
                                   /* by NtOpenKeyedEvent, to one rendezvous)  */
    KE_QUEUE           waiters;    /* threads in NtWaitForKeyedEvent           */
    KE_QUEUE           releasers;  /* threads in NtReleaseKeyedEvent           */
    LONG volatile      lock;       /* spinlock over the two queues             */
    HANDLE             handleToken;/* closable token handle, or NULL (global)  */
    PWSTR              name;       /* object name for open-by-name, or NULL    */
    USHORT             nameChars;  /* length of name in characters             */
} KE_OBJECT;

/*============================================================================
 * SECTION 2 -- process-wide state
 *==========================================================================*/

/* Registry of every created keyed event, and the spinlock protecting it. */
static KE_OBJECT  *g_keRegistry       = NULL;
static LONG volatile g_keRegistryLock = 0;

/* TLS index (biased by +1 so 0 means "not yet allocated") for the per-thread
   park event. Mirrors the allocation pattern used by the SxS subsystem. */
static LONG volatile g_parkTlsIndexPlus1 = 0;

/*============================================================================
 * SECTION 3 -- small helpers
 *==========================================================================*/

/*
 * Short-duration spinlock over a keyed event's queues (and the registry).
 * Only ever held across a bounded list walk, never across a wait -- but the
 * holder runs in user mode, so the scheduler can preempt it inside that
 * window. A waiter that only spun would then burn its whole time slice, and
 * on one processor a waiter of HIGHER priority than the preempted holder
 * would spin until Windows' balance-set manager boosted the starved holder
 * seconds later. Since Windows Vista's slim reader/writer locks, condition
 * variables and one-time initialization park on this engine
 * (exntdll_vistasync.c), contended locks come through here often. So:
 *   - spin briefly while another processor may be finishing the walk
 *     (KE_LOCK_SPINS_BEFORE_YIELD rounds, each with the processor's pause
 *     hint), then
 *   - give the processor away (SwitchToThread runs any ready thread of this
 *     processor), and every KE_LOCK_YIELDS_BEFORE_SLEEP yields
 *   - sleep a millisecond, which lets a holder of LOWER priority run.
 */
#define KE_LOCK_SPINS_BEFORE_YIELD   64
#define KE_LOCK_YIELDS_BEFORE_SLEEP  16

/* How often a thread without a park event looks whether it was paired
   (KeWaitWithoutEvent), in milliseconds. */
#define KE_EVENTLESS_POLL_MS         1

static void KeLock(LONG volatile *lock)
{
    ULONG attempts = 0;
    while (InterlockedExchange(lock, 1) != 0) {
        attempts++;
        if (attempts < KE_LOCK_SPINS_BEFORE_YIELD) {
            __asm__ __volatile__("pause");          /* YieldProcessor: a spin-wait hint */
        } else if ((attempts - KE_LOCK_SPINS_BEFORE_YIELD) % KE_LOCK_YIELDS_BEFORE_SLEEP ==
                   KE_LOCK_YIELDS_BEFORE_SLEEP - 1) {
            Sleep(1);
        } else {
            SwitchToThread();
        }
    }
}
static void KeUnlock(LONG volatile *lock) { InterlockedExchange(lock, 0); }

/*
 * ParkEventForThisThread -- return the calling thread's auto-reset park event,
 * creating it on first use and caching it in a TLS slot. A thread performs at
 * most one keyed-event wait at a time (it is blocked for the duration), so one
 * reusable event per thread is sufficient and matches how the NT kernel reuses
 * the thread's built-in event object. Returns NULL only if TLS or the event
 * cannot be allocated (the thread then waits by KeWaitWithoutEvent).
 */
static HANDLE ParkEventForThisThread(void)
{
    LONG   biased;
    DWORD  index;
    HANDLE park;

    /* Allocate the shared TLS index once, race-safe (index+1 published via CAS;
       a loser frees its spare index). */
    biased = g_parkTlsIndexPlus1;
    if (biased == 0) {
        index = TlsAlloc();
        if (index == TLS_UNALLOCATED_INDEX) return NULL;
        if (InterlockedCompareExchange(&g_parkTlsIndexPlus1, (LONG)(index + 1), 0) != 0) {
            /* Another thread won; release our redundant index. (TlsFree lives
               in kernel32 but we deliberately avoid importing it for a single
               cold-path call -- leaking at most one TLS index per process on a
               rare race is cheaper than the dependency. The winner's index is
               the one used henceforth.) */
        }
        biased = g_parkTlsIndexPlus1;
    }
    index = (DWORD)(biased - 1);

    park = TlsGetValue(index);
    if (park == NULL) {
        /* Auto-reset, initially non-signalled: a release SetEvent's it, the
           waiter's wait consumes-and-resets it, ready for this thread's next
           keyed-event wait. */
        park = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (park == NULL) return NULL;
        TlsSetValue(index, park);
    }
    return park;
}

/*
 * KeDivModU64 -- divide the 64-bit value held as (hi:lo) 32-bit halves by a
 * small divisor d (d <= 0xFFFF), entirely in 32-bit arithmetic, so this
 * freestanding build never needs the __aulldiv support routine it does not
 * link. The quotient is written back to *hi and *lo; the remainder returned.
 *
 * This is the same technique the suite already uses in ExNtdll's DivStepU64
 * and exformat's RenderUnsigned: for value = hi*2^32 + lo with
 * hi = qhi*d + remHi, value/d = qhi*2^32 + (remHi*2^32 + lo)/d, and the
 * 48-bit term is split into two 16-bit pieces that each stay within 32 bits
 * because remHi and the running remainder are always < d <= 0xFFFF.
 */
static ULONG KeDivModU64(ULONG *hi, ULONG *lo, ULONG d)
{
    ULONG h = *hi, l = *lo;
    ULONG qhi = h / d, remHi = h % d;
    ULONG t1 = (remHi << 16) | (l >> 16);
    ULONG q1 = t1 / d, r1 = t1 % d;
    ULONG t2 = (r1 << 16) | (l & 0xFFFFu);
    ULONG q2 = t2 / d, r2 = t2 % d;
    *hi = qhi;
    *lo = (q1 << 16) | q2;
    return r2;
}

/*
 * NtTimeoutToMillis -- convert an NT PLARGE_INTEGER timeout to a Win32
 * millisecond count for WaitForSingleObjectEx.
 *   NULL            -> INFINITE (wait forever)
 *   value == 0      -> 0        (do not block; poll once)
 *   value <  0      -> relative interval, in 100 ns units (rounded up to ms)
 *   value >  0      -> absolute UTC deadline, in 100 ns units since 1601
 * Absolute deadlines are converted against the current system time. All work
 * is done on the 32-bit halves (no 64-bit multiply/divide/variable-shift) so
 * nothing outside the Windows 2000 import set is required to link.
 */
static DWORD NtTimeoutToMillis(const LARGE_INTEGER *timeout)
{
    ULONG hi, lo, carry;

    if (timeout == NULL) return INFINITE;

    hi = (ULONG)timeout->u.HighPart;
    lo = timeout->u.LowPart;
    if (hi == 0 && lo == 0) return 0;              /* zero interval: no wait */

    if (timeout->u.HighPart < 0) {
        /* Relative: magnitude = -(hi:lo) = ~(hi:lo) + 1 (two's complement). */
        ULONG nlo = ~lo;
        lo = nlo + 1;
        carry = (lo == 0) ? 1 : 0;                 /* +1 wrapped -> carry out */
        hi = ~hi + carry;
    } else {
        /* Absolute: remaining = deadline(hi:lo) - now(nhi:nlo), with borrow. */
        FILETIME nowFt;
        ULONG nlo, nhi, borrow;
        GetSystemTimeAsFileTime(&nowFt);
        nlo = nowFt.dwLowDateTime;
        nhi = nowFt.dwHighDateTime;
        if (hi < nhi || (hi == nhi && lo < nlo)) return 0;   /* deadline passed */
        borrow = (lo < nlo) ? 1 : 0;
        lo = lo - nlo;
        hi = hi - nhi - borrow;
    }

    /* Round up to the next whole millisecond (add 10000-1 to the 100 ns count)
       so the wait is never shorter than asked -- NT's at-least guarantee. */
    carry = (lo > 0xFFFFFFFFu - 9999u) ? 1 : 0;
    lo = lo + 9999u;
    hi = hi + carry;

    /* 100 ns units -> milliseconds. */
    KeDivModU64(&hi, &lo, 10000u);

    /* Clamp an enormous interval to a long-but-finite wait (never INFINITE,
       which would turn a timed wait into an unbounded one). */
    if (hi != 0 || lo >= INFINITE) return INFINITE - 1;
    return (DWORD)lo;
}

/*---- queue manipulation (all callers hold the owning object's spinlock) ----*/

/* Append a block at the tail (newest), preserving FIFO release order. */
static void QueuePushTail(KE_QUEUE *q, KE_WAIT_BLOCK *block)
{
    block->next = NULL;
    if (q->tail) q->tail->next = block; else q->head = block;
    q->tail = block;
}

/* Remove and return the oldest block whose key matches, or NULL if none. */
static KE_WAIT_BLOCK *QueuePopMatch(KE_QUEUE *q, PVOID key)
{
    KE_WAIT_BLOCK *prev = NULL, *cur = q->head;
    while (cur) {
        if (cur->key == key) {
            if (prev) prev->next = cur->next; else q->head = cur->next;
            if (q->tail == cur) q->tail = prev;
            cur->next = NULL;
            return cur;
        }
        prev = cur;
        cur = cur->next;
    }
    return NULL;
}

/* Remove a specific block if it is still queued. Returns TRUE if it was found
   and unlinked (i.e. the caller had NOT yet been paired by a partner). */
static BOOL QueueRemove(KE_QUEUE *q, KE_WAIT_BLOCK *block)
{
    KE_WAIT_BLOCK *prev = NULL, *cur = q->head;
    while (cur) {
        if (cur == block) {
            if (prev) prev->next = cur->next; else q->head = cur->next;
            if (q->tail == cur) q->tail = prev;
            cur->next = NULL;
            return TRUE;
        }
        prev = cur;
        cur = cur->next;
    }
    return FALSE;
}

/* Is the block still queued? (The caller holds the owning object's lock.) */
static BOOL QueueContains(const KE_QUEUE *q, const KE_WAIT_BLOCK *block)
{
    const KE_WAIT_BLOCK *cur;
    for (cur = q->head; cur != NULL; cur = cur->next)
        if (cur == block) return TRUE;
    return FALSE;
}

/*
 * KeWaitWithoutEvent -- the wait of a thread that could not get its park
 * event (no TLS slot, or no handle left for the event). A kernel keyed event
 * never fails a wait for that reason, and its callers cannot take a failure:
 * Windows Vista's slim reader/writer locks and condition variables
 * (exntdll_vistasync.c) have linked the waiter's block into a lock before
 * they wait, and a releaser has unlinked its waiter before it releases. So
 * such a thread stays queued, and looks each millisecond whether a partner has
 * taken it off its queue -- pairing it -- until then, or until the timeout or
 * (alertable) an APC. Slow, but never wrong; an ordinary thread never comes
 * here. `self` is already on `myQueue`; the object's lock is not held.
 */
static NTSTATUS KeWaitWithoutEvent(KE_OBJECT *obj, KE_WAIT_BLOCK *self, KE_QUEUE *myQueue,
                                   BOOLEAN alertable, DWORD timeoutMs)
{
    DWORD started = GetTickCount();
    for (;;) {
        BOOL  stillQueued;
        DWORD slept = SleepEx(KE_EVENTLESS_POLL_MS, alertable ? TRUE : FALSE);

        KeLock(&obj->lock);
        stillQueued = QueueContains(myQueue, self);
        if (stillQueued &&
            (slept == WAIT_IO_COMPLETION_ ||
             (timeoutMs != INFINITE && GetTickCount() - started >= timeoutMs))) {
            QueueRemove(myQueue, self);
            KeUnlock(&obj->lock);
            return slept == WAIT_IO_COMPLETION_ ? STATUS_USER_APC : STATUS_TIMEOUT;
        }
        KeUnlock(&obj->lock);
        if (!stillQueued) return STATUS_SUCCESS;     /* a partner paired us */
    }
}

/*============================================================================
 * SECTION 4 -- object registry and handle resolution
 *==========================================================================*/

/*
 * RegistryInsert -- publish a newly created keyed event, first discarding any
 * stale entry that happens to share its token-handle value. (NtClose is the
 * native syscall, which this shim does not intercept, so a closed keyed event's
 * KE_OBJECT lingers; if the OS later recycles that handle value for a new
 * keyed event, dropping the stale entry here keeps handle lookup unambiguous.
 * The lingering object is a small, bounded leak for a create-then-close pattern
 * no normal program uses -- created keyed events are process-lifetime.)
 */
static void RegistryInsert(KE_OBJECT *obj)
{
    KeLock(&g_keRegistryLock);
    if (obj->handleToken != NULL) {
        KE_OBJECT *prev = NULL, *cur = g_keRegistry;
        while (cur) {
            if (cur->handleToken == obj->handleToken) {
                if (prev) prev->nextObject = cur->nextObject;
                else      g_keRegistry     = cur->nextObject;
                break;      /* unlink the single possible stale collision */
            }
            prev = cur;
            cur = cur->nextObject;
        }
    }
    obj->nextObject = g_keRegistry;
    g_keRegistry = obj;
    KeUnlock(&g_keRegistryLock);
}

/* Find a created keyed event by its public token handle. */
static KE_OBJECT *RegistryFindByHandle(HANDLE handleToken)
{
    KE_OBJECT *cur;
    KeLock(&g_keRegistryLock);
    for (cur = g_keRegistry; cur; cur = cur->nextObject)
        if (cur->handleToken == handleToken) break;
    KeUnlock(&g_keRegistryLock);
    return cur;
}

/* Case-sensitive match of a registry object's name against a UNICODE_STRING
   (keyed-event names, like other NT object names, are matched exactly). */
static BOOL NameMatches(const KE_OBJECT *obj, const UNICODE_STRING *name)
{
    USHORT chars = (USHORT)(name->Length / sizeof(WCHAR));
    USHORT i;
    if (obj->name == NULL || obj->nameChars != chars) return FALSE;
    for (i = 0; i < chars; i++)
        if (obj->name[i] != name->Buffer[i]) return FALSE;
    return TRUE;
}

/* Find a named keyed event created earlier in this process. */
static KE_OBJECT *RegistryFindByName(const UNICODE_STRING *name)
{
    KE_OBJECT *cur;
    KeLock(&g_keRegistryLock);
    for (cur = g_keRegistry; cur; cur = cur->nextObject)
        if (NameMatches(cur, name)) break;
    KeUnlock(&g_keRegistryLock);
    return cur;
}

/*
 * ResolveHandle -- map a caller-supplied keyed-event handle to its object.
 * The handle must be a token we handed out from NtCreateKeyedEvent or
 * NtOpenKeyedEvent. NULL and any unknown value are invalid handles, exactly as
 * on Windows XP (where NULL is not the global keyed event -- see the header).
 * *status carries STATUS_INVALID_HANDLE on failure.
 */
static KE_OBJECT *ResolveHandle(HANDLE handle, NTSTATUS *status)
{
    KE_OBJECT *obj;
    if (handle == NULL) { *status = STATUS_INVALID_HANDLE; return NULL; }
    obj = RegistryFindByHandle(handle);
    if (obj == NULL) { *status = STATUS_INVALID_HANDLE; return NULL; }
    /* An alias handle (from NtOpenKeyedEvent) forwards to the object it was
       opened against, so both handles share one set of queues. */
    if (obj->delegate != NULL) obj = obj->delegate;
    *status = STATUS_SUCCESS;
    return obj;
}

/*============================================================================
 * SECTION 5 -- the rendezvous engine
 *==========================================================================*/

/*
 * KeTransact -- perform one side of a keyed-event rendezvous.
 *
 *   obj        the keyed event
 *   key        the rendezvous key (low bit must be clear -- see below)
 *   alertable  TRUE to allow an alertable wait (user APCs may interrupt)
 *   timeout    NT timeout, or NULL for infinite
 *   myQueue    the queue this operation parks on (waiters for a wait,
 *              releasers for a release)
 *   otherQueue the partner queue to pair against
 *
 * Returns STATUS_SUCCESS (paired), STATUS_TIMEOUT (interval elapsed first),
 * STATUS_USER_APC (an alertable wait was interrupted) or STATUS_INVALID_
 * PARAMETER_1 (key has its low bit set). The two public operations differ only
 * in which queue is "mine": release and wait are perfectly symmetric.
 */
static NTSTATUS KeTransact(KE_OBJECT *obj, PVOID key, BOOLEAN alertable,
                           const LARGE_INTEGER *timeout,
                           KE_QUEUE *myQueue, KE_QUEUE *otherQueue)
{
    KE_WAIT_BLOCK  self;
    KE_WAIT_BLOCK *partner;
    HANDLE         park;
    DWORD          ms, wr;

    /* NT reserves the low bit of the Key for internal tagging and rejects a key
       that has it set with STATUS_INVALID_PARAMETER_1. Reproduce exactly. */
    if (((ULONG_PTR)key & 1) != 0)
        return STATUS_INVALID_PARAMETER_1;

    KeLock(&obj->lock);

    /* Fast path: a partner is already parked on the other side for this key.
       Pair with it, wake it, and complete without blocking. */
    partner = QueuePopMatch(otherQueue, key);
    if (partner != NULL) {
        HANDLE partnerPark = partner->park;
        KeUnlock(&obj->lock);
        /* Release the partner. One waiting without an event (park NULL) needs
           no signal: leaving its queue is what it watches for. */
        if (partnerPark != NULL) SetEvent(partnerPark);
        return STATUS_SUCCESS;          /* our side completes immediately */
    }

    /* Slow path: no partner yet. Park ourselves and block until a partner
       arrives (or the timeout / an APC intervenes). */
    park = ParkEventForThisThread();
    self.key  = key;
    self.park = park;
    QueuePushTail(myQueue, &self);

    KeUnlock(&obj->lock);

    ms = NtTimeoutToMillis(timeout);
    if (park == NULL)                   /* no event for this thread: see KeWaitWithoutEvent */
        return KeWaitWithoutEvent(obj, &self, myQueue, alertable, ms);
    wr = WaitForSingleObjectEx(park, ms, alertable ? TRUE : FALSE);

    if (wr == WAIT_OBJECT_0_) {
        /* A partner paired us and signalled the park event: success. The
           partner already removed `self` from the queue under the lock. */
        return STATUS_SUCCESS;
    }

    /*
     * WAIT_TIMEOUT or WAIT_IO_COMPLETION (or an unexpected WAIT_FAILED). Decide
     * the race under the lock using the controlling invariant: a block that is
     * still on its queue was NOT paired, so the timeout/APC genuinely stands; a
     * block that is gone was paired by a partner between our wait returning and
     * our taking the lock, so we must honour that pairing instead.
     */
    KeLock(&obj->lock);
    if (QueueRemove(myQueue, &self)) {
        KeUnlock(&obj->lock);
        if (wr == WAIT_IO_COMPLETION_) return STATUS_USER_APC;
        return STATUS_TIMEOUT;          /* also the WAIT_FAILED fallback */
    }
    KeUnlock(&obj->lock);

    /* We were paired after all. The partner has signalled (or is about to
       signal) the park event; consume that one signal so the auto-reset event
       is clean for this thread's next wait, and report success. */
    WaitForSingleObject(park, INFINITE);
    return STATUS_SUCCESS;
}

/*============================================================================
 * SECTION 6 -- exported NT services
 *
 * Each is published under both its Nt* and Zw* names (the .def maps the Zw
 * aliases to these same implementations, exactly as real ntdll aliases them).
 *==========================================================================*/

/*
 * NtCreateKeyedEvent -- create a keyed event and return a closable handle.
 * Flags is reserved and must be 0 on XP; honour that. If ObjectAttributes
 * carries a name, the object is registered under it for later open-by-name
 * within this process.
 */
NTSTATUS WINAPI ExNtdllNtCreateKeyedEvent(HANDLE *keyedEventHandle,
                                          ACCESS_MASK desiredAccess,
                                          POBJECT_ATTRIBUTES objectAttributes,
                                          ULONG flags)
{
    KE_OBJECT *obj;
    PVOID      heap = GetProcessHeap();
    (void)desiredAccess;
    (void)flags;   /* reserved on XP (always 0 in practice); accepted and ignored */

    if (keyedEventHandle == NULL) return STATUS_INVALID_PARAMETER;

    obj = (KE_OBJECT *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(KE_OBJECT));
    if (obj == NULL) return STATUS_NO_MEMORY;

    /* A real Windows 2000 event serves as the token handle so the caller's
       NtClose is a valid operation on a real kernel object. It is never
       waited on; it exists only to make the create/close contract genuine. */
    obj->handleToken = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (obj->handleToken == NULL) {
        HeapFree(heap, 0, obj);
        return STATUS_NO_MEMORY;
    }

    /* Capture an optional object name for open-by-name. */
    if (objectAttributes != NULL && objectAttributes->ObjectName != NULL &&
        objectAttributes->ObjectName->Buffer != NULL &&
        objectAttributes->ObjectName->Length > 0) {
        USHORT chars = (USHORT)(objectAttributes->ObjectName->Length / sizeof(WCHAR));
        PWSTR  copy  = (PWSTR)HeapAlloc(heap, 0, (SIZE_T)(chars + 1) * sizeof(WCHAR));
        if (copy == NULL) {
            CloseHandle(obj->handleToken);
            HeapFree(heap, 0, obj);
            return STATUS_NO_MEMORY;
        }
        { USHORT i; for (i = 0; i < chars; i++) copy[i] = objectAttributes->ObjectName->Buffer[i]; }
        copy[chars]   = 0;
        obj->name     = copy;
        obj->nameChars = chars;
    }

    RegistryInsert(obj);
    *keyedEventHandle = obj->handleToken;
    return STATUS_SUCCESS;
}

/*
 * NtOpenKeyedEvent -- open a keyed event by name. Within this process a name
 * created by NtCreateKeyedEvent is found and a fresh closable token handle is
 * returned for the SAME underlying object (so two handles share one rendezvous
 * namespace, as on real Windows). A name never created here is reported
 * STATUS_OBJECT_NAME_NOT_FOUND (cross-process named sharing is out of scope --
 * see the file header).
 */
NTSTATUS WINAPI ExNtdllNtOpenKeyedEvent(HANDLE *keyedEventHandle,
                                        ACCESS_MASK desiredAccess,
                                        POBJECT_ATTRIBUTES objectAttributes)
{
    KE_OBJECT *existing, *alias;
    PVOID      heap = GetProcessHeap();
    (void)desiredAccess;

    if (keyedEventHandle == NULL) return STATUS_INVALID_PARAMETER;
    if (objectAttributes == NULL || objectAttributes->ObjectName == NULL ||
        objectAttributes->ObjectName->Buffer == NULL ||
        objectAttributes->ObjectName->Length == 0)
        return STATUS_INVALID_PARAMETER;

    existing = RegistryFindByName(objectAttributes->ObjectName);
    if (existing == NULL) return STATUS_OBJECT_NAME_NOT_FOUND;

    /* Hand back a distinct handle that refers to the SAME rendezvous, matching
       real NtOpenKeyedEvent (a new handle to one object). The alias is a
       registry entry with its own closable token handle but empty queues of
       its own; its `delegate` points at the named object, so ResolveHandle
       routes every wait/release on the alias handle to the original's queues
       and lock. Closing either handle leaves the object in place (created
       keyed events are process-lifetime; see the file header). */
    alias = (KE_OBJECT *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(KE_OBJECT));
    if (alias == NULL) return STATUS_NO_MEMORY;
    alias->handleToken = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (alias->handleToken == NULL) { HeapFree(heap, 0, alias); return STATUS_NO_MEMORY; }
    alias->delegate = existing;

    RegistryInsert(alias);
    *keyedEventHandle = alias->handleToken;
    return STATUS_SUCCESS;
}

/*
 * NtWaitForKeyedEvent -- block until a release arrives for (handle, Key).
 */
NTSTATUS WINAPI ExNtdllNtWaitForKeyedEvent(HANDLE keyedEventHandle, PVOID key,
                                           BOOLEAN alertable, LARGE_INTEGER *timeout)
{
    NTSTATUS   status;
    KE_OBJECT *obj = ResolveHandle(keyedEventHandle, &status);
    if (obj == NULL) return status;
    return KeTransact(obj, key, alertable, timeout, &obj->waiters, &obj->releasers);
}

/*
 * NtReleaseKeyedEvent -- release a waiter for (handle, Key); block until one
 * exists if none is waiting yet (the symmetric half of the rendezvous).
 */
NTSTATUS WINAPI ExNtdllNtReleaseKeyedEvent(HANDLE keyedEventHandle, PVOID key,
                                           BOOLEAN alertable, LARGE_INTEGER *timeout)
{
    NTSTATUS   status;
    KE_OBJECT *obj = ResolveHandle(keyedEventHandle, &status);
    if (obj == NULL) return status;
    return KeTransact(obj, key, alertable, timeout, &obj->releasers, &obj->waiters);
}

/*============================================================================
 * SECTION 6b -- the process's own keyed event, for Windows Vista's primitives
 *
 * Windows Vista's slim reader/writer locks, condition variables and one-time
 * initialization park a contending thread with NtWaitForKeyedEvent(NULL, ...)
 * and wake it with NtReleaseKeyedEvent(NULL, ...): Vista's kernel takes a NULL
 * handle as its single global keyed event (ExpCritSecOutOfMemoryEvent) and
 * pairs a waiter only with a releaser of the same process, the key being the
 * address of the waiter's wait block. Windows XP has no such convenience (a
 * NULL handle is STATUS_INVALID_HANDLE there, and so in this module's
 * exports, above), so ExNtdll's Vista primitives (exntdll_vistasync.c) reach
 * the same rendezvous through these two internal entry points instead: one
 * keyed event per process that no handle names and nothing can close --
 * exactly the scope of Vista's global keyed event as one process sees it.
 * ExNtdll exports both, by these names, for ExWrapper's own use (the host
 * test that runs Vista's ntdll beside ExNtdll serves them as it serves
 * Vista's NtWaitForKeyedEvent / NtReleaseKeyedEvent).
 *==========================================================================*/

/* Zero-initialized: both queues empty, the lock free, no handle, no name. */
static KE_OBJECT g_processKeyedEvent;

NTSTATUS WINAPI ExNtdllWaitForProcessKeyedEvent(PVOID key, BOOLEAN alertable, LARGE_INTEGER *timeout)
{
    return KeTransact(&g_processKeyedEvent, key, alertable, timeout,
                      &g_processKeyedEvent.waiters, &g_processKeyedEvent.releasers);
}

NTSTATUS WINAPI ExNtdllReleaseProcessKeyedEvent(PVOID key, BOOLEAN alertable, LARGE_INTEGER *timeout)
{
    return KeTransact(&g_processKeyedEvent, key, alertable, timeout,
                      &g_processKeyedEvent.releasers, &g_processKeyedEvent.waiters);
}

/*============================================================================
 * SECTION 7 -- lifecycle
 *==========================================================================*/

/*
 * ExNtdllKeyedEventThreadDetach -- called from ExNtdll's DllEntry on
 * DLL_THREAD_DETACH. Closes this thread's park event so a thread that ever
 * performed a keyed-event wait leaves no handle behind. Safe to call on a
 * thread that never waited (the slot is simply empty).
 */
void ExNtdllKeyedEventThreadDetach(void)
{
    LONG  biased = g_parkTlsIndexPlus1;
    DWORD index;
    HANDLE park;
    if (biased == 0) return;                 /* TLS slot never allocated */
    index = (DWORD)(biased - 1);
    park  = TlsGetValue(index);
    if (park != NULL) {
        CloseHandle(park);
        TlsSetValue(index, NULL);
    }
}
