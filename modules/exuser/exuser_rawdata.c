/*===========================================================================
  exuser_rawdata.c -- HRAWINPUT objects and their lifetime:
                      GetRawInputData, GetRawInputBuffer, DefRawInputProc,
                      and the message hook that keeps the books.

  Windows XP's life of an HRAWINPUT
  ---------------------------------
  For every input it delivers, win32k allocates a HIDDATA object -- the
  RAWINPUT record plus its target window -- and posts WM_INPUT, wParam
  RIM_INPUT or RIM_INPUTSINK, lParam the object's handle, into the receiving
  thread's input queue. The handle stays valid while the message waits and,
  once GetMessage or PeekMessage(PM_REMOVE) has returned it, until that thread
  next removes a message: xxxRealInternalGetMessage frees the previous
  WM_INPUT's object then and remembers the new one. GetRawInputBuffer reads
  the waiting WM_INPUT records of the thread's queue in order, copies as many
  as fit, frees their objects and deletes their messages.

  The same on Windows 2000
  ------------------------
  Here a "slot" plays the HIDDATA object: the record, the receiving thread
  and window, and a state:

    QUEUED      posted, its WM_INPUT not yet removed from the queue;
    RETRIEVED   its WM_INPUT is the one the thread removed last;
    CONSUMED    read by GetRawInputBuffer while its WM_INPUT still waits.

  The WM_INPUT itself is posted with PostMessageW (exuser_rawthread.c).
  Every thread that receives raw input gets a WH_GETMESSAGE hook, which runs
  at exactly the moment xxxRealInternalGetMessage does its bookkeeping --
  when a message is about to be returned -- and does the same: on each
  PM_REMOVE retrieval it frees the previous WM_INPUT's slot and records the
  new one. A CONSUMED slot's WM_INPUT is turned into WM_NULL as it is
  retrieved, so an application that drained its input with
  GetRawInputBuffer never sees those messages again, as on Windows XP where
  they were deleted. The same hook carries out RIDEV_NOLEGACY: the legacy
  keyboard and mouse messages the input thread recorded as suppressed reach
  the application as WM_NULL.

  The handle of a slot is (generation << 16) | index, index 1..0x7FFF; a
  freed slot's generation advances, so a stale handle no longer matches.
  Bit 15 is always clear, which keeps these handles apart from device
  handles (exuser_rawdevices.c).

  This file also owns the module's lock and memory helpers.
===========================================================================*/
#include "exuser_rawinput.h"

/*---------------------------------------------------------------------------
  The lock, the heap, and small memory helpers (freestanding: no CRT).
---------------------------------------------------------------------------*/
HINSTANCE g_exUserInstance;
static EXRAW_CRITICAL_SECTION g_rawLock;
static HANDLE g_heap;

#define HEAP_ZERO_MEMORY_   0x00000008

VOID ExRawLock(void)   { EnterCriticalSection(&g_rawLock); }
VOID ExRawUnlock(void) { LeaveCriticalSection(&g_rawLock); }

PVOID ExRawAllocate(SIZE_T bytes)              { return HeapAlloc(g_heap, HEAP_ZERO_MEMORY_, bytes); }
PVOID ExRawReallocate(PVOID memory, SIZE_T bytes) { return HeapReAlloc(g_heap, HEAP_ZERO_MEMORY_, memory, bytes); }
VOID  ExRawFree(PVOID memory)                  { if (memory != NULL) HeapFree(g_heap, 0, memory); }

VOID ExRawCopy(VOID *destination, const VOID *source, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
}

VOID ExRawZero(VOID *destination, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    while (bytes-- != 0) *to++ = 0;
}

/*---------------------------------------------------------------------------
  Slots.
---------------------------------------------------------------------------*/
#define SLOT_FREE         0
#define SLOT_QUEUED       1
#define SLOT_RETRIEVED    2
#define SLOT_CONSUMED     3

#define SLOTS_PER_CHUNK   512
#define SLOT_CHUNKS       64                          /* 64 * 512 = 0x8000 slots; index 0 unused */
#define MAX_SLOT_INDEX    (SLOTS_PER_CHUNK * SLOT_CHUNKS - 1)
#define NO_SLOT           0

typedef struct {
    USHORT    generation;      /* part of the handle; advances when the slot is freed */
    UCHAR     state;           /* SLOT_* */
    UCHAR     reserved;
    DWORD     ownerThreadId;   /* the thread its WM_INPUT was posted to */
    HWND      window;          /* the window its WM_INPUT was posted to */
    LONG      next, previous;  /* the owner thread's queue order (QUEUED), or the free list */
    RAWINPUT *record;          /* inlineRecord, or a heap block for a large HID report */
    BYTE      inlineRecord[EXRAW_INLINE_RECORD_SIZE];
} EXRAW_SLOT;

static EXRAW_SLOT *g_slotChunks[SLOT_CHUNKS];
static LONG        g_freeSlots = NO_SLOT;      /* head of the free list */
static LONG        g_slotsCreated = 1;         /* slots 1 .. g_slotsCreated-1 exist */

static EXRAW_SLOT *SlotAt(LONG index)
{
    return &g_slotChunks[index / SLOTS_PER_CHUNK][index % SLOTS_PER_CHUNK];
}

static HRAWINPUT HandleOfSlot(LONG index)
{
    return (HRAWINPUT)(ULONG_PTR)(((DWORD)SlotAt(index)->generation << 16) | (DWORD)index);
}

/* The slot a handle names, or NO_SLOT for anything that is not a live
   handle of this process. */
static LONG SlotOfHandle(HRAWINPUT handle)
{
    DWORD value = (DWORD)(ULONG_PTR)handle;
    LONG index = (LONG)(value & 0xFFFF);
    EXRAW_SLOT *slot;
    if (index == NO_SLOT || index > MAX_SLOT_INDEX || index >= g_slotsCreated) return NO_SLOT;
    slot = SlotAt(index);
    if (slot->state == SLOT_FREE || slot->generation != (USHORT)(value >> 16)) return NO_SLOT;
    return index;
}

/*---------------------------------------------------------------------------
  Threads that receive raw input.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD threadId;
    HHOOK messageHook;      /* WH_GETMESSAGE on that thread */
    LONG  firstQueued;      /* its QUEUED slots in posting order */
    LONG  lastQueued;
    LONG  retrieved;        /* the slot of the WM_INPUT it removed last */
    BOOL  newInput;         /* raw input was posted since the thread last looked at its queue */
} EXRAW_THREAD;

static EXRAW_THREAD *g_threads;
static UINT          g_threadCount, g_threadCapacity;

static EXRAW_THREAD *FindThread(DWORD threadId)
{
    UINT index;
    for (index = 0; index < g_threadCount; index++)
        if (g_threads[index].threadId == threadId) return &g_threads[index];
    return NULL;
}

static EXRAW_THREAD *FindOrAddThread(DWORD threadId)
{
    EXRAW_THREAD *thread = FindThread(threadId);
    if (thread != NULL) return thread;
    if (g_threadCount == g_threadCapacity) {
        UINT capacity = g_threadCapacity == 0 ? 8 : g_threadCapacity * 2;
        EXRAW_THREAD *grown = (EXRAW_THREAD *)(g_threads == NULL
                                  ? ExRawAllocate(capacity * sizeof(EXRAW_THREAD))
                                  : ExRawReallocate(g_threads, capacity * sizeof(EXRAW_THREAD)));
        if (grown == NULL) return NULL;
        g_threads = grown;
        g_threadCapacity = capacity;
    }
    thread = &g_threads[g_threadCount++];
    ExRawZero(thread, sizeof(*thread));
    thread->threadId = threadId;
    return thread;
}

/* Unlinks a QUEUED slot from its thread's queue order. */
static VOID UnlinkQueued(EXRAW_THREAD *thread, LONG index)
{
    EXRAW_SLOT *slot = SlotAt(index);
    if (slot->previous != NO_SLOT) SlotAt(slot->previous)->next = slot->next;
    else if (thread != NULL) thread->firstQueued = slot->next;
    if (slot->next != NO_SLOT) SlotAt(slot->next)->previous = slot->previous;
    else if (thread != NULL) thread->lastQueued = slot->previous;
    slot->next = slot->previous = NO_SLOT;
}

static VOID FreeSlot(LONG index)
{
    EXRAW_SLOT *slot = SlotAt(index);
    if (slot->record != (RAWINPUT *)slot->inlineRecord) ExRawFree(slot->record);
    slot->record = NULL;
    slot->state = SLOT_FREE;
    slot->ownerThreadId = 0;
    slot->window = NULL;
    slot->generation = (USHORT)(slot->generation == 0xFFFF ? 1 : slot->generation + 1);
    slot->previous = NO_SLOT;
    slot->next = g_freeSlots;
    g_freeSlots = index;
}

/* Frees a slot whatever its state, keeping its thread's queue consistent. */
static VOID DiscardSlot(LONG index)
{
    EXRAW_SLOT *slot = SlotAt(index);
    EXRAW_THREAD *thread = FindThread(slot->ownerThreadId);
    if (slot->state == SLOT_QUEUED) UnlinkQueued(thread, index);
    if (thread != NULL && thread->retrieved == index) thread->retrieved = NO_SLOT;
    FreeSlot(index);
}

/* When every slot is taken: slots whose WM_INPUT went to a window that no
   longer exists are freed -- their messages died with the window. */
static VOID ReclaimOrphanedSlots(void)
{
    LONG index;
    for (index = 1; index < g_slotsCreated; index++) {
        EXRAW_SLOT *slot = SlotAt(index);
        if ((slot->state == SLOT_QUEUED || slot->state == SLOT_CONSUMED) && !IsWindow(slot->window))
            DiscardSlot(index);
    }
}

static LONG AllocateSlot(void)
{
    LONG index;
    if (g_freeSlots == NO_SLOT && g_slotsCreated > MAX_SLOT_INDEX) ReclaimOrphanedSlots();
    if (g_freeSlots != NO_SLOT) {
        index = g_freeSlots;
        g_freeSlots = SlotAt(index)->next;
    } else {
        if (g_slotsCreated > MAX_SLOT_INDEX) return NO_SLOT;
        if (g_slotChunks[g_slotsCreated / SLOTS_PER_CHUNK] == NULL) {
            g_slotChunks[g_slotsCreated / SLOTS_PER_CHUNK] =
                (EXRAW_SLOT *)ExRawAllocate(SLOTS_PER_CHUNK * sizeof(EXRAW_SLOT));
            if (g_slotChunks[g_slotsCreated / SLOTS_PER_CHUNK] == NULL) return NO_SLOT;
        }
        index = g_slotsCreated++;
        SlotAt(index)->generation = 1;
    }
    SlotAt(index)->next = SlotAt(index)->previous = NO_SLOT;
    return index;
}

/*---------------------------------------------------------------------------
  Delivery (called by the input thread).
---------------------------------------------------------------------------*/
static LRESULT CALLBACK MessageHookProcedure(INT code, WPARAM removeFlag, LPARAM lParam);

#define WH_GETMESSAGE_   3
#define HC_ACTION_       0
#define PM_REMOVE_       0x0001

/* Gives a thread of this process the WH_GETMESSAGE hook that keeps the
   books, before anything is posted to it. Takes the lock. */
VOID ExRawEnsureMessageHook(DWORD threadId)
{
    EXRAW_THREAD *thread;
    ExRawLock();
    thread = FindOrAddThread(threadId);
    if (thread != NULL && thread->messageHook == NULL)
        /* a hook on a thread of this very process: no module handle */
        thread->messageHook = ExUserSetWindowsHookExW(WH_GETMESSAGE_, MessageHookProcedure, NULL, threadId);
    ExRawUnlock();
}

/* Creates the record, posts WM_INPUT (wParam RIM_INPUT or RIM_INPUTSINK) to
   `window` and queues the slot on the window's thread. FALSE when the
   record could not be made or the message not posted. Takes the lock. */
BOOL ExRawPostInput(HWND window, WPARAM inputCode, DWORD type, HANDLE device, const VOID *data, DWORD dataSize)
{
    DWORD threadId, processId = 0, recordSize = sizeof(RAWINPUTHEADER) + dataSize;
    EXRAW_THREAD *thread;
    EXRAW_SLOT *slot;
    LONG index;
    BOOL posted;

    threadId = GetWindowThreadProcessId(window, &processId);
    if (threadId == 0 || processId != GetCurrentProcessId()) return FALSE;
    ExRawEnsureMessageHook(threadId);

    ExRawLock();
    thread = FindThread(threadId);
    index = thread != NULL ? AllocateSlot() : NO_SLOT;
    if (index == NO_SLOT) { ExRawUnlock(); return FALSE; }
    slot = SlotAt(index);
    slot->record = recordSize <= sizeof(slot->inlineRecord) ? (RAWINPUT *)slot->inlineRecord
                                                            : (RAWINPUT *)ExRawAllocate(recordSize);
    if (slot->record == NULL) { FreeSlot(index); ExRawUnlock(); return FALSE; }
    ExRawZero(slot->record, recordSize);
    slot->record->header.dwType = type;
    slot->record->header.dwSize = recordSize;
    slot->record->header.hDevice = device;
    slot->record->header.wParam = inputCode;
    ExRawCopy(&slot->record->data, data, dataSize);
    slot->ownerThreadId = threadId;
    slot->window = window;
    slot->state = SLOT_QUEUED;
    /* at the end of the thread's queue order */
    slot->previous = thread->lastQueued;
    slot->next = NO_SLOT;
    if (thread->lastQueued != NO_SLOT) SlotAt(thread->lastQueued)->next = index;
    else thread->firstQueued = index;
    thread->lastQueued = index;

    /* posted with the lock held, so the slot is complete before the
       receiver can see the message (PostMessageW never calls back) */
    posted = PostMessageW(window, WM_INPUT_, inputCode, (LPARAM)HandleOfSlot(index));
    if (posted) thread->newInput = TRUE;
    else DiscardSlot(index);
    ExRawUnlock();
    return posted;
}

/*---------------------------------------------------------------------------
  RIDEV_NOLEGACY: the legacy messages the input thread decided Windows XP
  would not have generated. Keys are matched by message, virtual key, scan
  code with the extended bit, and time; buttons by button and time (a
  button-down may arrive as its double-click or non-client form). An input
  message carries the time of its event, so a message an application posted
  itself never matches.
---------------------------------------------------------------------------*/
#define SUPPRESSED_RING   64

typedef struct { UINT message; WPARAM virtualKey; DWORD scanAndExtended; DWORD time; BOOL pending; } SUPPRESSED_KEY;
typedef struct { UINT message; DWORD time; BOOL pending; } SUPPRESSED_BUTTON;

static SUPPRESSED_KEY    g_suppressedKeys[SUPPRESSED_RING];
static UINT              g_nextSuppressedKey;
static SUPPRESSED_BUTTON g_suppressedButtons[SUPPRESSED_RING];
static UINT              g_nextSuppressedButton;

VOID ExRawRecordSuppressedKey(UINT message, WPARAM virtualKey, DWORD scanAndExtended, DWORD time)
{
    SUPPRESSED_KEY *entry;
    ExRawLock();
    entry = &g_suppressedKeys[g_nextSuppressedKey++ % SUPPRESSED_RING];
    entry->message = message;
    entry->virtualKey = virtualKey;
    entry->scanAndExtended = scanAndExtended;
    entry->time = time;
    entry->pending = TRUE;
    ExRawUnlock();
}

/* message: WM_MOUSEMOVE, a button-down or -up message, or WM_MOUSEWHEEL */
VOID ExRawRecordSuppressedMouse(UINT message, DWORD time)
{
    SUPPRESSED_BUTTON *entry;
    ExRawLock();
    entry = &g_suppressedButtons[g_nextSuppressedButton++ % SUPPRESSED_RING];
    entry->message = message;
    entry->time = time;
    entry->pending = TRUE;
    ExRawUnlock();
}

/* A mouse message's client-area, single-click form: WM_NC* -> WM_*,
   *DBLCLK -> *DOWN. */
static UINT ClientMouseMessage(UINT message)
{
    if (message >= WM_NCMOUSEMOVE_ && message <= 0x00AD) message += 0x0160;   /* WM_NCMOUSEMOVE -> WM_MOUSEMOVE ... */
    switch (message) {
    case 0x0203: return 0x0201;      /* WM_LBUTTONDBLCLK -> WM_LBUTTONDOWN */
    case 0x0206: return 0x0204;      /* WM_RBUTTONDBLCLK -> WM_RBUTTONDOWN */
    case 0x0209: return 0x0207;      /* WM_MBUTTONDBLCLK -> WM_MBUTTONDOWN */
    case 0x020D: return 0x020B;      /* WM_XBUTTONDBLCLK -> WM_XBUTTONDOWN */
    default:     return message;
    }
}


/* TRUE when Windows XP would not have generated this legacy message. With
   `consume`, the matching record is used up (the message leaves the queue). */
static BOOL IsSuppressedLegacyMessage(const EXRAW_MSG *message, BOOL consume)
{
    UINT index;
    if (message->message >= WM_KEYDOWN_ && message->message <= 0x0109 /* WM_KEYLAST */) {
        DWORD scanAndExtended = (DWORD)((message->lParam >> 16) & 0x1FF);
        for (index = 0; index < SUPPRESSED_RING; index++) {
            SUPPRESSED_KEY *entry = &g_suppressedKeys[index];
            if (entry->pending && entry->message == message->message && entry->virtualKey == message->wParam &&
                entry->scanAndExtended == scanAndExtended && entry->time == message->time) {
                if (consume) entry->pending = FALSE;
                return TRUE;
            }
        }
        return FALSE;
    }
    {
        /* a mouse message: a movement (a mouse-move message carries the time
           of the last movement it reports), a button or the wheel */
        UINT client = ClientMouseMessage(message->message);
        if (client < WM_MOUSEMOVE_ || client > 0x020C) return FALSE;
        for (index = 0; index < SUPPRESSED_RING; index++) {
            SUPPRESSED_BUTTON *entry = &g_suppressedButtons[index];
            if (entry->pending && entry->message == client && entry->time == message->time) {
                if (consume) entry->pending = FALSE;
                return TRUE;
            }
        }
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  The WH_GETMESSAGE hook: called on the receiving thread just before
  GetMessage or PeekMessage returns a message.
---------------------------------------------------------------------------*/
static VOID MakeNullMessage(EXRAW_MSG *message)
{
    message->message = WM_NULL_;
    message->wParam = 0;
    message->lParam = 0;
}

static LRESULT CALLBACK MessageHookProcedure(INT code, WPARAM removeFlag, LPARAM lParam)
{
    EXRAW_MSG *message = (EXRAW_MSG *)lParam;
    BOOL removing = (removeFlag & PM_REMOVE_) != 0;
    LRESULT result;

    if (code == HC_ACTION_ && message != NULL) {
        ExRawLock();
        if (message->message == WM_INPUT_) {
            /* a WM_INPUT whose record GetRawInputBuffer already took */
            LONG index = SlotOfHandle((HRAWINPUT)message->lParam);
            if (index != NO_SLOT && SlotAt(index)->state == SLOT_CONSUMED) {
                if (removing) FreeSlot(index);
                MakeNullMessage(message);
            }
        } else if ((message->message >= WM_KEYDOWN_ && message->message <= 0x0109) ||   /* keyboard */
                   (message->message >= WM_MOUSEMOVE_ && message->message <= 0x020D) ||  /* client mouse */
                   (message->message >= WM_NCMOUSEMOVE_ && message->message <= 0x00AD)) { /* non-client mouse */
            if (IsSuppressedLegacyMessage(message, removing)) MakeNullMessage(message);
        }
        ExRawUnlock();
    }

    result = CallNextHookEx(NULL, code, removeFlag, lParam);

    if (code == HC_ACTION_ && message != NULL) {
        /* xxxRealInternalGetMessage: what has arrived is known now; when the
           message leaves the queue, free the previous WM_INPUT's record and
           remember this one */
        EXRAW_THREAD *thread;
        ExRawLock();
        thread = FindThread(GetCurrentThreadId());
        if (thread != NULL) thread->newInput = FALSE;
        if (thread != NULL && removing) {
            if (thread->retrieved != NO_SLOT) {
                LONG previous = thread->retrieved;
                thread->retrieved = NO_SLOT;
                if (SlotAt(previous)->state == SLOT_RETRIEVED) FreeSlot(previous);
            }
            if (message->message == WM_INPUT_ && (message->wParam == RIM_INPUT || message->wParam == RIM_INPUTSINK)) {
                LONG index = SlotOfHandle((HRAWINPUT)message->lParam);
                if (index != NO_SLOT && SlotAt(index)->state == SLOT_QUEUED &&
                    SlotAt(index)->ownerThreadId == thread->threadId) {
                    UnlinkQueued(thread, index);
                    SlotAt(index)->state = SLOT_RETRIEVED;
                    thread->retrieved = index;
                }
            }
        }
        ExRawUnlock();
    }
    return result;
}

/*===========================================================================
  GetRawInputData (NtUserGetRawInputData)

  cbSizeHeader must be sizeof(RAWINPUTHEADER). An HRAWINPUT that is not
  live: ERROR_INVALID_HANDLE. RID_INPUT reads the whole record, RID_HEADER
  its header; any other command: ERROR_INVALID_PARAMETER. With no buffer the
  size is returned through pcbSize and the result is 0; a buffer too small
  gets ERROR_INSUFFICIENT_BUFFER (pcbSize left as it was); otherwise the
  data is copied and its size returned.
===========================================================================*/
UINT WINAPI ExUserGetRawInputData(HRAWINPUT hRawInput, UINT uiCommand, PVOID pData, PUINT pcbSize,
                                  UINT cbSizeHeader)
{
    EXRAW_SLOT *slot;
    LONG index;
    UINT size;

    if (cbSizeHeader != sizeof(RAWINPUTHEADER)) { SetLastError(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    ExRawLock();
    index = SlotOfHandle(hRawInput);
    if (index == NO_SLOT || SlotAt(index)->state == SLOT_CONSUMED) {
        ExRawUnlock();
        SetLastError(ERROR_INVALID_HANDLE);
        return (UINT)-1;
    }
    slot = SlotAt(index);
    if (uiCommand == RID_INPUT) size = slot->record->header.dwSize;
    else if (uiCommand == RID_HEADER) size = sizeof(RAWINPUTHEADER);
    else { ExRawUnlock(); SetLastError(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    if (pcbSize == NULL) { ExRawUnlock(); SetLastError(ERROR_NOACCESS_); return (UINT)-1; }
    if (pData == NULL) { *pcbSize = size; ExRawUnlock(); return 0; }
    if (*pcbSize < size) { ExRawUnlock(); SetLastError(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    ExRawCopy(pData, slot->record, size);
    ExRawUnlock();
    return size;
}

/*===========================================================================
  GetRawInputBuffer (user32 + NtUserGetRawInputBuffer)

  No pcbSize, or cbSizeHeader other than sizeof(RAWINPUTHEADER):
  ERROR_INVALID_PARAMETER. No raw input waiting for this thread: *pcbSize = 0,
  result 0. With no buffer: *pcbSize = the size of the first waiting record,
  rounded up to a multiple of 4, result 0. Otherwise the waiting records are
  copied in order, each at a 4-byte-aligned offset, while they fit; each one
  copied is released and its WM_INPUT will not be seen. The count is returned
  -- unless the record the copying stopped at (or the last one copied, when
  all fitted) is not smaller than the whole buffer: then Windows XP reports
  ERROR_INSUFFICIENT_BUFFER with that record's size in *pcbSize and -1, even
  when it copied records before it, and so does this.
===========================================================================*/
UINT WINAPI ExUserGetRawInputBuffer(RAWINPUT *pData, PUINT pcbSize, UINT cbSizeHeader)
{
    EXRAW_THREAD *thread;
    BYTE *output = (BYTE *)pData;
    UINT capacity, used = 0, aligned = 0, count = 0;

    if (pcbSize == NULL || cbSizeHeader != sizeof(RAWINPUTHEADER)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (UINT)-1;
    }
    ExRawLock();
    thread = FindThread(GetCurrentThreadId());
    if (thread == NULL || thread->firstQueued == NO_SLOT) {
        /* user32: no QS_RAWINPUT for this thread */
        *pcbSize = 0;
        ExRawUnlock();
        return 0;
    }
    capacity = *pcbSize;
    while (thread->firstQueued != NO_SLOT) {
        LONG index = thread->firstQueued;
        EXRAW_SLOT *slot = SlotAt(index);
        UINT size = slot->record->header.dwSize;
        aligned = (size + 3) & ~3U;
        if (output == NULL || used + aligned > capacity) break;
        ExRawCopy(output, slot->record, size);
        output += aligned;
        used += aligned;
        count++;
        /* the record is gone; its WM_INPUT will be retrieved as WM_NULL */
        UnlinkQueued(thread, index);
        if (slot->record != (RAWINPUT *)slot->inlineRecord) ExRawFree(slot->record);
        slot->record = NULL;
        slot->state = SLOT_CONSUMED;
    }
    if (output != NULL && capacity > aligned) {
        ExRawUnlock();
        return count;
    }
    *pcbSize = aligned;
    ExRawUnlock();
    if (output == NULL) return 0;
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return (UINT)-1;
}

/*---------------------------------------------------------------------------
  What waits for the calling thread (exuser_rawqueue.c).
---------------------------------------------------------------------------*/
BOOL ExRawInputWaits(void)
{
    EXRAW_THREAD *thread;
    BOOL waits;
    ExRawLock();
    thread = FindThread(GetCurrentThreadId());
    waits = thread != NULL && thread->firstQueued != NO_SLOT;
    ExRawUnlock();
    return waits;
}

/* _GetQueueStatus for one kind of input: the bit in the low word when raw
   input arrived since the thread last asked or looked, in the high word when
   some is waiting. */
DWORD ExRawQueueStatus(WORD statusBit)
{
    EXRAW_THREAD *thread;
    DWORD status = 0;
    ExRawLock();
    thread = FindThread(GetCurrentThreadId());
    if (thread != NULL) {
        if (thread->newInput) status |= statusBit;
        if (thread->firstQueued != NO_SLOT) status |= (DWORD)statusBit << 16;
        thread->newInput = FALSE;
    }
    ExRawUnlock();
    return status;
}

/*===========================================================================
  DefRawInputProc -- Windows XP's: nothing to do with the records; 0 when
  cbSizeHeader is sizeof(RAWINPUTHEADER), else -1.
===========================================================================*/
LRESULT WINAPI ExUserDefRawInputProc(RAWINPUT **paRawInput, INT nInput, UINT cbSizeHeader)
{
    (void)paRawInput; (void)nInput;
    return cbSizeHeader == sizeof(RAWINPUTHEADER) ? 0 : -1;
}

/*---------------------------------------------------------------------------
  Process and thread notifications (from ExUser's DllEntry).
---------------------------------------------------------------------------*/
BOOL ExRawProcessAttach(void)
{
    g_heap = GetProcessHeap();
    InitializeCriticalSection(&g_rawLock);
    return ExRawDevicesAttach();
}

/* A thread is ending: its queue dies with it, and so do the records posted
   to it. */
VOID ExRawThreadDetach(DWORD threadId)
{
    EXRAW_THREAD *thread;
    LONG index;
    ExRawLock();
    thread = FindThread(threadId);
    if (thread != NULL) {
        for (index = 1; index < g_slotsCreated; index++) {
            EXRAW_SLOT *slot = SlotAt(index);
            if (slot->state != SLOT_FREE && slot->ownerThreadId == threadId) DiscardSlot(index);
        }
        /* the hook was on this thread; it goes with it, and is released
           here first so that nothing outlives the thread */
        if (thread->messageHook != NULL) ExUserUnhookWindowsHookEx(thread->messageHook);
        *thread = g_threads[--g_threadCount];
    }
    ExRawUnlock();
}

VOID ExRawProcessThreadDetach(void)
{
    if (g_heap != NULL) ExRawThreadDetach(GetCurrentThreadId());
}
