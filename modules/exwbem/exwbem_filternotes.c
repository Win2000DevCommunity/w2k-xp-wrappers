/*===========================================================================
  exwbem_filternotes.c -- in WMI's service: what this module keeps of each filter of the
                          event system, from the first time it is switched on until the event
                          system lets it go.

      What it asks for      its query with LIKE, whose events it takes (EventAccess), and
                            whether it wants all properties: exwbem_eventsystem.c has read
                            them out of its text (FILTER_FACTS).
      Who asks              a program, whose call the event system keeps, or the maker of a
                            permanent subscription, whose SID it keeps. His identity decides
                            about events that not everybody may get (exwbem_eventaccess.c); it
                            is found out when the first of them comes.
      What the providers    that he may have every event of theirs, or that each event says it;
      have said of him      or a program that has come later refuses him, and what he has begun
                            is ended (exwbem_admission.c).
      Whether it is on      for the events with which Windows XP tells of that
                            (MSFT_WmiFilterActivated and _Deactivated). When the event system
                            has begun to switch a filter on, it can still fail: the event
                            waits until that is known.
===========================================================================*/
#include "exwbem_eventsystem.h"
#include "exwbem_providers.h"
#include "exwmiclient.h"

__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD slot, PVOID value);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD slot);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) DWORD   WINAPI GetLengthSid(PVOID sid);
__declspec(dllimport) BOOL    WINAPI EqualSid(PVOID one, PVOID other);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);

#define NO_SLOT                 0xFFFFFFFFu                     /* TLS_OUT_OF_INDEXES */
#define IDENTITY_PAUSE_MS       60000u                          /* as Windows XP waits with who could not be found out about */

#define ADMISSION_WHOLE         1u                              /* a provider: he may have every event */
#define ADMISSION_BY_EVENT      2u                              /* another one: each event says it, or nothing */
#define ADMISSION_TO_NONE       4u                              /* another one: nobody understands what */

typedef struct _FILTER_NOTE {
    PVOID                Filter;
    FILTER_FACTS         Facts;
    BSTR                 NamespaceName;                         /* of its events; NULL: not known */
    HANDLE               Identity;                              /* who asks; NULL as long as it did not matter, ... */
    BOOL                 IsNobodyKnown;                         /* ... or when it could not be found out, ... */
    DWORD                TriedAt;                               /* ... which was then (GetTickCount) */
    DWORD                Admission;                             /* what the providers have said to it: ADMISSION_... */
    WBEM_OBJECT_SINK    *Sink;                                  /* of the program that listens, without a reference; NULL: a permanent one */
    BOOL                 IsListening;                           /* it has begun: whoever refuses it now comes late */
    BOOL                 IsInDoubt;                             /* a provider is in trouble, and is asked about it once more */
    BOOL                 IsRefused;                             /* its listening is being ended */
    BOOL                 IsOn;
    const LISTENING_PLACE *SwitchedOnIn;                        /* until it is known whether it stays on; NULL: that is known */
    struct _FILTER_NOTE *Next;
} FILTER_NOTE;

static DWORD        g_lock[6];                                  /* CRITICAL_SECTION: the list */
static FILTER_NOTE *g_notes;
static DWORD        g_askedSlot = NO_SLOT;                      /* a thread's: the filter a provider is asked about */
static DWORD        g_placeSlot = NO_SLOT;                      /* a thread's: LISTENING_PLACE */

BOOL ExwbemPrepareFilterNotes(void)
{
    InitializeCriticalSection(g_lock);
    g_askedSlot = TlsAlloc();
    g_placeSlot = TlsAlloc();
    return g_askedSlot != NO_SLOT && g_placeSlot != NO_SLOT;
}

/* Under the lock; NULL: it has not been switched on. */
static FILTER_NOTE *NoteOf(PVOID filter)
{
    FILTER_NOTE *note = g_notes;
    while (note != NULL && note->Filter != filter) note = note->Next;
    return note;
}

/*---------------------------------------------------------------------------
  What the thread is doing: which namespace it works on, and for whom.
---------------------------------------------------------------------------*/
static LISTENING_PLACE *PlaceOfThread(void) { return g_placeSlot != NO_SLOT ? (LISTENING_PLACE *)TlsGetValue(g_placeSlot) : NULL; }

void ExwbemEnterPlace(LISTENING_PLACE *place)
{
    place->Former = PlaceOfThread();
    if (g_placeSlot != NO_SLOT) TlsSetValue(g_placeSlot, place);
}

/* One of those that have been switched on there, once each; NULL: there is none any more. */
static PVOID TakeSwitchedOn(const LISTENING_PLACE *place)
{
    FILTER_NOTE *note;
    PVOID filter = NULL;
    EnterCriticalSection(g_lock);
    for (note = g_notes; note != NULL && note->SwitchedOnIn != place; note = note->Next) { }
    if (note != NULL) {
        filter = note->Filter;
        note->SwitchedOnIn = NULL;
    }
    LeaveCriticalSection(g_lock);
    return filter;
}

void ExwbemLeavePlace(LISTENING_PLACE *place, BOOL listens)
{
    FILTER_NOTE *note;
    PVOID filter;
    if (g_placeSlot != NO_SLOT) TlsSetValue(g_placeSlot, place->Former);
    while ((filter = TakeSwitchedOn(place)) != NULL) ExwbemSettleEvent(filter, filter != place->Filter || listens);
    if (place->Filter == NULL || !listens) return;
    EnterCriticalSection(g_lock);
    note = NoteOf(place->Filter);
    if (note != NULL) note->IsListening = TRUE;
    LeaveCriticalSection(g_lock);
}

/*---------------------------------------------------------------------------
  The facts.
---------------------------------------------------------------------------*/
void ExwbemNoFacts(FILTER_FACTS *facts)
{
    facts->Text = facts->Asked = facts->FarNamespace = NULL;
    facts->Query = NULL;
    facts->Access = facts->Maker = NULL;
    facts->WantsAll = facts->TakesNobodys = facts->IsSubscriptions = FALSE;
}

void ExwbemFreeFacts(FILTER_FACTS *facts)
{
    SysFreeString(facts->Text);
    SysFreeString(facts->Asked);
    SysFreeString(facts->FarNamespace);
    if (facts->Query != NULL) ReleaseLikeQuery(facts->Query);
    if (facts->Access != NULL) LocalFree(facts->Access);
    if (facts->Maker != NULL) LocalFree(facts->Maker);
}

/* What the providers have said to it stays: the event system also asks for the text without
   asking them again. */
BOOL ExwbemNoteFilter(PVOID filter, const FILTER_FACTS *facts)
{
    LISTENING_PLACE *place = PlaceOfThread();
    FILTER_FACTS former;
    FILTER_NOTE *note;
    if (!ExwbemPrepareToKeep(filter)) return FALSE;
    ExwbemNoFacts(&former);
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    if (note != NULL) former = note->Facts;
    else if ((note = (FILTER_NOTE *)ExwbemAllocateEmpty(sizeof(*note))) != NULL) {
        note->Filter = filter;
        note->Next = g_notes;
        g_notes = note;
        if (place != NULL && place->Sink != NULL && place->Filter == NULL && !ExwbemIsPermanent(filter)) {
            place->Filter = filter;
            note->Sink = place->Sink;
        }
    }
    if (note != NULL) {
        note->Facts = *facts;
        if (note->NamespaceName == NULL && place != NULL && place->NamespaceName != NULL) note->NamespaceName = SysAllocString(place->NamespaceName);
    }
    LeaveCriticalSection(g_lock);
    ExwbemFreeFacts(&former);
    return note != NULL;
}

void ExwbemForgetFilter(PVOID filter)
{
    FILTER_NOTE **place, *note;
    ExwbemForgetKeptEvents(filter);
    EnterCriticalSection(g_lock);
    for (place = &g_notes; *place != NULL && (*place)->Filter != filter; place = &(*place)->Next) { }
    note = *place;
    if (note != NULL) *place = note->Next;
    LeaveCriticalSection(g_lock);
    if (note == NULL) return;
    ExwbemFreeFacts(&note->Facts);
    SysFreeString(note->NamespaceName);
    if (note->Identity != NULL) CloseHandle(note->Identity);
    ExwbemFree(note);
}

LIKE_QUERY *ExwbemQueryOfFilter(PVOID filter, BOOL *wantsAll)
{
    FILTER_NOTE *note;
    LIKE_QUERY *query = NULL;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    *wantsAll = note != NULL && note->Facts.WantsAll;
    if (note != NULL && note->Facts.Query != NULL) {
        query = note->Facts.Query;
        InterlockedIncrement(&query->References);
    }
    LeaveCriticalSection(g_lock);
    return query;
}

BOOL ExwbemWantsAll(PVOID filter)
{
    const FILTER_NOTE *note;
    BOOL wantsAll;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    wantsAll = note != NULL && note->Facts.WantsAll;
    LeaveCriticalSection(g_lock);
    return wantsAll;
}

/*---------------------------------------------------------------------------
  Who asks, and what he may get.
---------------------------------------------------------------------------*/
/* A copy for LocalFree; NULL without memory. */
static PVOID CopySid_(PVOID sid)
{
    DWORD bytes = GetLengthSid(sid);
    PVOID copy = LocalAlloc(0, bytes);
    if (copy != NULL) ExWmiCopyBytes(copy, sid, bytes);
    return copy;
}

/* The identity whose rights count for the events of a filter; NULL: that cannot be said. The
   handle is the note's, and there as long as the filter. Finding it out may take long, and is
   done without the lock. */
static HANDLE IdentityOf(PVOID filter)
{
    HANDLE identity = NULL;
    PVOID maker = NULL;
    FILTER_NOTE *note;
    BOOL isToFind, isMakers = FALSE;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    isToFind = note != NULL && note->Identity == NULL && !(note->IsNobodyKnown && GetTickCount() - note->TriedAt < IDENTITY_PAUSE_MS);
    if (isToFind && note->Facts.Maker != NULL) {
        isMakers = TRUE;
        maker = CopySid_(note->Facts.Maker);
    }
    if (note != NULL) identity = note->Identity;
    LeaveCriticalSection(g_lock);
    if (!isToFind) return identity;
    identity = !isMakers ? ExwbemIdentityBehind(filter) : maker != NULL ? ExwbemIdentityOfMaker(maker) : NULL;
    if (maker != NULL) LocalFree(maker);
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    if (note != NULL) {
        if (note->Identity == NULL) {
            note->Identity = identity;
            identity = NULL;
        }
        note->IsNobodyKnown = note->Identity == NULL;
        note->TriedAt = GetTickCount();
    }
    if (identity != NULL) CloseHandle(identity);                /* another thread was faster */
    identity = note != NULL ? note->Identity : NULL;
    LeaveCriticalSection(g_lock);
    return identity;
}

BOOL ExwbemIsAdmitted(PVOID filter)
{
    const FILTER_NOTE *note;
    BOOL isAdmitted;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    isAdmitted = note == NULL || (note->Admission & ADMISSION_TO_NONE) == 0;
    LeaveCriticalSection(g_lock);
    return isAdmitted;
}

BOOL ExwbemTakesThese(PVOID filter)
{
    const FILTER_NOTE *note;
    BOOL takesThem;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    takesThem = note == NULL || ((note->Admission & ADMISSION_TO_NONE) == 0 && (note->Facts.Access == NULL || ExwbemMaySend(note->Facts.Access)));
    LeaveCriticalSection(g_lock);
    return takesThem;
}

/* For a subscription in another namespace its provider can say no, but no more than what the
   events say themselves: as on Windows XP, whose own filter over there asks each event again. */
static BOOL MayHaveAll(PVOID filter)
{
    const FILTER_NOTE *note;
    BOOL mayHaveAll;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    mayHaveAll = note != NULL && note->Admission == ADMISSION_WHOLE && !note->Facts.IsSubscriptions;
    LeaveCriticalSection(g_lock);
    return mayHaveAll;
}

BOOL ExwbemMayGet(PVOID filter, WBEM_OBJECT *event)
{
    WMI_VALUE descriptor;
    BOOL mayGet = !ExwbemIsProtected(event, &descriptor) || MayHaveAll(filter) || ExwbemIsAllowed(&descriptor, IdentityOf(filter));
    VariantClear(&descriptor);
    return mayGet;
}

/*---------------------------------------------------------------------------
  What the providers say of him.
---------------------------------------------------------------------------*/
void ExwbemProviderIsAsked(PVOID filter) { TlsSetValue(g_askedSlot, filter); }

PVOID ExwbemFilterInQuestion(void)
{
    PVOID filter = g_askedSlot != NO_SLOT ? TlsGetValue(g_askedSlot) : NULL;
    if (filter != NULL) TlsSetValue(g_askedSlot, NULL);
    return filter;
}

LONG ExwbemMakerOf(PVOID filter, BYTE sid[SID_BYTES_AT_MOST])
{
    const FILTER_NOTE *note;
    DWORD bytes = 0;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    if (note != NULL && note->Facts.Maker != NULL) {
        bytes = GetLengthSid(note->Facts.Maker);
        ExWmiCopyBytes(sid, note->Facts.Maker, bytes);
    }
    LeaveCriticalSection(g_lock);
    return (LONG)bytes;
}

void ExwbemNoteAdmission(LPCWSTR query, PVOID callContext, const void *maker, HRESULT answer)
{
    DWORD admission = answer == S_OK_ ? ADMISSION_WHOLE : answer == WBEM_S_SUBJECT_TO_SDS_ ? ADMISSION_BY_EVENT : ADMISSION_TO_NONE;
    FILTER_NOTE *note;
    if (EXWMI_FAILED(answer) || query == NULL) return;          /* the event system switches the filter off */
    EnterCriticalSection(g_lock);
    for (note = g_notes; note != NULL; note = note->Next) {
        BOOL isHis = maker != NULL ? note->Facts.Maker != NULL && EqualSid(note->Facts.Maker, (PVOID)maker)
                                   : note->Facts.Maker == NULL && ExwbemCallOfFilter(note->Filter) == callContext;
        if (isHis && ExWmiSameName(note->Facts.Text, query)) note->Admission |= admission;
    }
    LeaveCriticalSection(g_lock);
}

void ExwbemNoteUnaskedProvider(LPCWSTR query)
{
    FILTER_NOTE *note;
    if (query == NULL) return;
    EnterCriticalSection(g_lock);
    for (note = g_notes; note != NULL; note = note->Next) if (ExWmiSameName(note->Facts.Text, query)) note->Admission |= ADMISSION_BY_EVENT;
    LeaveCriticalSection(g_lock);
}

/* An error that is not one of WMI's (FACILITY_ITF with a number below 0x2000): the event system
   takes the provider for broken, loads it anew, and asks it once more. */
#define IS_WMI_ERROR(result)    (((DWORD)(result) & 0x1FFF0000u) == 0x00040000u)

void ExwbemRefuseListener(PVOID filter, HRESULT answer)
{
    WBEM_OBJECT_SINK *sink = NULL;
    FILTER_NOTE *note;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    if (note != NULL && note->IsListening && !note->IsRefused && note->Sink != NULL) {
        note->IsRefused = IS_WMI_ERROR(answer) || note->IsInDoubt;
        note->IsInDoubt = !note->IsRefused;
        if (note->IsRefused) {
            sink = note->Sink;
            sink->Methods->AddRef(sink);
        }
    }
    LeaveCriticalSection(g_lock);
    if (sink != NULL) ExwbemEndListening(sink);
}

BOOL ExwbemQueryOfSink(const WBEM_OBJECT_SINK *sink, BSTR *namespaceName, BSTR *query)
{
    const FILTER_NOTE *note;
    BOOL isThere;
    *namespaceName = *query = NULL;
    EnterCriticalSection(g_lock);
    for (note = g_notes; note != NULL && !(note->IsListening && note->Sink == sink && !note->Facts.IsSubscriptions); note = note->Next) { }
    isThere = note != NULL;
    if (isThere) {
        *namespaceName = SysAllocString(note->NamespaceName);
        *query = SysAllocString(note->Facts.Asked);
    }
    LeaveCriticalSection(g_lock);
    return isThere;
}

/*---------------------------------------------------------------------------
  Whether it is on.
---------------------------------------------------------------------------*/
/* An event of this class about the filter; NULL: nobody wants it. */
static SELF_EVENT *EventAbout(PVOID filter, LPCWSTR className)
{
    SELF_EVENT *event = ExwbemBeginEvent(className);
    LISTENING_PLACE *place = PlaceOfThread();
    const FILTER_NOTE *note;
    BSTR name;
    if (event == NULL) return NULL;
    name = ExwbemNameOfFilter(filter);
    ExwbemPutText(event, L"Name", name);
    SysFreeString(name);
    ExwbemPutText(event, L"QueryLanguage", L"WQL");
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    if (note != NULL) {
        ExwbemPutNamespace(event, note->Facts.FarNamespace != NULL ? note->Facts.FarNamespace :
                                  note->NamespaceName != NULL ? note->NamespaceName : place != NULL ? place->NamespaceName : NULL);
        ExwbemPutText(event, L"Query", note->Facts.Asked);
    }
    LeaveCriticalSection(g_lock);
    return event;
}

/* TRUE: that is something new, and `isFar` says whether its events come from another
   namespace. One that takes nobody's events is never on. */
static BOOL ChangeState(PVOID filter, BOOL isOn, BOOL *isFar)
{
    FILTER_NOTE *note;
    BOOL isNew;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    isNew = note != NULL && note->IsOn != isOn && !note->Facts.TakesNobodys;
    if (isNew) {
        note->IsOn = isOn;
        note->SwitchedOnIn = isOn ? PlaceOfThread() : NULL;
    }
    *isFar = note != NULL && note->Facts.FarNamespace != NULL;
    LeaveCriticalSection(g_lock);
    return isNew;
}

void ExwbemFilterIsOn(PVOID filter)
{
    BOOL isFar;
    if (ChangeState(filter, TRUE, &isFar)) ExwbemGiveUncertainEvent(EventAbout(filter, L"MSFT_WmiFilterActivated"), filter);
}

void ExwbemFilterHasFailed(PVOID filter)
{
    BOOL isFar;
    if (ChangeState(filter, FALSE, &isFar)) ExwbemSettleEvent(filter, FALSE);
    if (isFar) ExwbemForgetFarFilter(filter);
}

/* As on Windows XP, the end of one whose events come from another namespace is only told by the
   filter that is on over there. */
void ExwbemFilterIsOff(PVOID filter)
{
    BOOL isFar;
    ExwbemDropKeptEvents(filter);
    if (ChangeState(filter, FALSE, &isFar)) {
        ExwbemSettleEvent(filter, TRUE);
        if (!isFar) ExwbemGiveEvent(EventAbout(filter, L"MSFT_WmiFilterDeactivated"));
    }
    if (isFar) ExwbemForgetFarFilter(filter);
}
