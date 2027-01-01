/*===========================================================================
  exwbem_keptevents.c -- in WMI's service: events that come for a filter while a provider has
                         still to be asked whether the one behind it may listen.

  WHY
  ---
  A class is created, changed or deleted in a namespace -- a program is being installed, a class
  file compiled --, and programs that listen to events there miss some, with every class.

  WHAT WINDOWS 2000 DOES (wbemess.dll 1.50.1085.100, read with its symbols)
  --------------------------------------------------------------------------
  With each change of a class the event system goes through all event providers of the namespace
  and gives them their filters anew (CEssNamespace::HandleClassChange). For each provider a
  filter gets, CEventProviderCache::CRecord::ActivateIfNeeded adds one to a number in the
  filter, the questions that are open; the provider is asked later, when nothing is locked any
  more, and its yes takes the one away (CRecord::ActualExecNewQuery). In between the providers
  go on giving events, and CEventFilter::Deliver drops what comes as long as a question is
  open. Nobody learns of that.

  WHAT WINDOWS XP DOES (wbemess.dll 5.1.2600.5512)
  ------------------------------------------------
  The same number and the same Deliver, but a change of a class does not lead there any more:
  the event system looks the classes up when it needs them, and the filters stay as they are.
  No event is lost.

  HOW IT IS DONE HERE
  -------------------
  The questions of a filter are counted here (exwbem_eventsystem.c puts itself in the place of
  the two calls that change Windows 2000's number), and an event that comes while one is open is
  kept. With the last yes the events go on, in the order in which they have come; one that comes
  meanwhile waits behind them. A filter that is refused is switched off, and nobody gets what
  has been kept. So nobody gets an event before he may, as before, and none is lost.
===========================================================================*/
#include "exwbem_eventsystem.h"
#include "exwmiclient.h"

__declspec(dllimport) void WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void WINAPI LeaveCriticalSection(PVOID section);

#define KEPT_AT_MOST            2048u                           /* of a filter's: a provider may never answer */

typedef struct _KEPT_EVENT {
    WBEM_OBJECT        *Event;
    struct _KEPT_EVENT *Next;
} KEPT_EVENT;

typedef struct _KEEPER {
    PVOID           Filter;
    DWORD           OpenQuestions;
    BOOL            IsGiving;                                   /* a thread gives the filter what has been kept */
    DWORD           Count;
    KEPT_EVENT     *First, **End;
    struct _KEEPER *Next;
} KEEPER;

static DWORD   g_lock[6];                                       /* CRITICAL_SECTION: everything below */
static KEEPER *g_keepers;                                       /* one for each filter that has ever been switched on */

void ExwbemPrepareKeptEvents(void) { InitializeCriticalSection(g_lock); }

/* Under the lock; NULL: there is none. */
static KEEPER *KeeperOf(PVOID filter)
{
    KEEPER *keeper = g_keepers;
    while (keeper != NULL && keeper->Filter != filter) keeper = keeper->Next;
    return keeper;
}

static BOOL IsKeeping(const KEEPER *keeper) { return keeper != NULL && (keeper->OpenQuestions != 0 || keeper->IsGiving); }

static void FreeKept(KEPT_EVENT *kept)
{
    while (kept != NULL) {
        KEPT_EVENT *next = kept->Next;
        kept->Event->Methods->Release(kept->Event);
        ExwbemFree(kept);
        kept = next;
    }
}

/* All that are kept, for the caller to free without the lock. */
static KEPT_EVENT *TakeAll(KEEPER *keeper)
{
    KEPT_EVENT *all = keeper->First;
    keeper->First = NULL;
    keeper->End = &keeper->First;
    keeper->Count = 0;
    return all;
}

/* The first one, when it may go on; NULL: none may, and the thread that asks gives no more. */
static KEPT_EVENT *TakeNext(PVOID filter)
{
    KEPT_EVENT *kept = NULL;
    KEEPER *keeper;
    EnterCriticalSection(g_lock);
    keeper = KeeperOf(filter);
    if (keeper != NULL) {
        if (keeper->OpenQuestions == 0) kept = keeper->First;
        keeper->IsGiving = kept != NULL;
    }
    if (kept != NULL) {
        keeper->First = kept->Next;
        if (keeper->First == NULL) keeper->End = &keeper->First;
        keeper->Count--;
        kept->Next = NULL;
    }
    LeaveCriticalSection(g_lock);
    return kept;
}

/*---------------------------------------------------------------------------
  The filters.
---------------------------------------------------------------------------*/
BOOL ExwbemPrepareToKeep(PVOID filter)
{
    KEEPER *keeper;
    EnterCriticalSection(g_lock);
    keeper = KeeperOf(filter);
    if (keeper == NULL && (keeper = (KEEPER *)ExwbemAllocateEmpty(sizeof(*keeper))) != NULL) {
        keeper->Filter = filter;
        keeper->End = &keeper->First;
        keeper->Next = g_keepers;
        g_keepers = keeper;
    }
    LeaveCriticalSection(g_lock);
    return keeper != NULL;
}

void ExwbemForgetKeptEvents(PVOID filter)
{
    KEEPER **place, *keeper;
    EnterCriticalSection(g_lock);
    for (place = &g_keepers; *place != NULL && (*place)->Filter != filter; place = &(*place)->Next) { }
    keeper = *place;
    if (keeper != NULL) *place = keeper->Next;
    LeaveCriticalSection(g_lock);
    if (keeper == NULL) return;
    FreeKept(keeper->First);
    ExwbemFree(keeper);
}

void ExwbemDropKeptEvents(PVOID filter)
{
    KEEPER *keeper;
    KEPT_EVENT *all = NULL;
    EnterCriticalSection(g_lock);
    keeper = KeeperOf(filter);
    if (keeper != NULL) all = TakeAll(keeper);
    LeaveCriticalSection(g_lock);
    FreeKept(all);
}

/*---------------------------------------------------------------------------
  The questions.
---------------------------------------------------------------------------*/
BOOL ExwbemQuestionBegins(PVOID filter)
{
    KEEPER *keeper;
    EnterCriticalSection(g_lock);
    keeper = KeeperOf(filter);
    if (keeper != NULL) keeper->OpenQuestions++;
    LeaveCriticalSection(g_lock);
    return keeper != NULL;
}

/* The thread has nothing locked; the filter is there until it has asked everything. Another
   question can begin at any time: the events that are left then wait for its end. */
BOOL ExwbemQuestionEnds(PVOID filter)
{
    KEEPER *keeper;
    KEPT_EVENT *kept;
    BOOL isCounted, gives;
    EnterCriticalSection(g_lock);
    keeper = KeeperOf(filter);
    isCounted = keeper != NULL && keeper->OpenQuestions != 0;
    if (isCounted) keeper->OpenQuestions--;
    gives = isCounted && keeper->OpenQuestions == 0 && keeper->First != NULL && !keeper->IsGiving;
    if (gives) keeper->IsGiving = TRUE;
    LeaveCriticalSection(g_lock);
    while (gives && (kept = TakeNext(filter)) != NULL) {
        if (ExwbemIsAdmitted(filter)) ExwbemPassOn(filter, 1, &kept->Event);
        FreeKept(kept);
    }
    return isCounted;
}

/*---------------------------------------------------------------------------
  The events.
---------------------------------------------------------------------------*/
/* An event as it can be kept, with a reference: with the time at which it has come, for a
   filter that wants that, and never the object itself, which its provider may use for the next
   one. NULL: there is no memory. */
static WBEM_OBJECT *KeepableEvent(PVOID filter, WBEM_OBJECT *event)
{
    WBEM_OBJECT *copy = NULL, *timed = ExwbemWantsAll(filter) ? ExwbemTimeEvent(filter, event) : NULL;
    if (timed != NULL && timed != event) return timed;
    if (timed != NULL) timed->Methods->Release(timed);
    return EXWMI_SUCCEEDED(event->Methods->Clone(event, &copy)) ? copy : NULL;
}

/* What can be kept of these, the caller's to free. */
static KEPT_EVENT *CopyEvents(PVOID filter, LONG count, WBEM_OBJECT **events)
{
    KEPT_EVENT *first = NULL, **end = &first;
    LONG index;
    for (index = 0; index < count; index++) {
        WBEM_OBJECT *event = KeepableEvent(filter, events[index]);
        KEPT_EVENT *kept = event != NULL ? (KEPT_EVENT *)ExwbemAllocate(sizeof(*kept)) : NULL;
        if (kept == NULL) {
            if (event != NULL) event->Methods->Release(event);
            continue;
        }
        kept->Event = event;
        kept->Next = NULL;
        *end = kept;
        end = &kept->Next;
    }
    return first;
}

/* They are copied without the lock: an object of somebody else's is asked for that. When the
   last answer has come meanwhile they go on as they are. */
BOOL ExwbemKeepEvents(PVOID filter, LONG count, WBEM_OBJECT **events)
{
    KEPT_EVENT *copies, *kept;
    KEEPER *keeper;
    BOOL isKeeping;
    EnterCriticalSection(g_lock);
    isKeeping = IsKeeping(KeeperOf(filter));
    LeaveCriticalSection(g_lock);
    if (!isKeeping) return FALSE;
    copies = CopyEvents(filter, count, events);
    EnterCriticalSection(g_lock);
    keeper = KeeperOf(filter);
    isKeeping = IsKeeping(keeper);
    while (isKeeping && (kept = copies) != NULL && keeper->Count < KEPT_AT_MOST) {
        copies = kept->Next;
        kept->Next = NULL;
        *keeper->End = kept;
        keeper->End = &kept->Next;
        keeper->Count++;
    }
    LeaveCriticalSection(g_lock);
    FreeKept(copies);
    return isKeeping;
}
