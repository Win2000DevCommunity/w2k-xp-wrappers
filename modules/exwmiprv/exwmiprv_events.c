/*===========================================================================
  exwmiprv_events.c -- an event provider as the WMI service sees it, and the
                       sink for its events as the provider sees it.

  WHY
  ---
  An event provider gets an object from the service to hand its events to
  (IWbemEventProvider::ProvideEvents). Windows XP's object can do more than
  Windows 2000's: beside IWbemObjectSink it has IWbemEventSink, by which a
  provider
      * gets a sink of its own for some of its events (GetRestrictedSink),
      * learns whether any program listens for them (IsActive), to save itself
        the work for those nobody waits for, and
      * says who may get them (SetSinkSecurity, exwmiprv_sinksecurity.c).
  Windows XP's provider of the kernel's events (krnlprov.dll) asks for it at its
  start and gives up without it.

  WHAT WINDOWS XP DOES (esscli.dll 5.1.2600.5512, read with its symbols)
  ----------------------------------------------------------------------
  The object is the service's filter proxy (CFilterProxy). It lives in the
  provider's process, knows the queries of all programs that listen, and lets an
  event through when one of them asks for it. A restricted sink is a second one
  with the same queries, less those that none of the events the provider has
  named for it can answer; IsActive says WBEM_S_FALSE when no query is left. A
  callback given with it is told of every query that comes and goes.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000 has the filter proxy, too, and it stays what the events go
  through; it only does not say what it knows. But Windows 2000's service tells a
  provider that asks for it (IWbemEventProviderQuerySink) of every query itself:
  NewQuery when a program begins to listen, CancelQuery when it stops. So every
  event provider's stand-in has this interface, keeps the queries, and passes the
  calls on to the provider's own if it has one.

  Whether an event of a sink can answer a query is told by the classes the two
  name: a query means a class and all that are derived from it, so they meet when
  one is the other or derived from it. What a query says behind WHERE only makes
  less of it. A sink may therefore be called active without being so, never the
  other way round, and the proxy looks at every event all the same.

  The service does not repeat its queries by itself: when a host has been ended with
  programs still listening, and somebody new begins to listen, the next host is told
  of the new query alone. ExWrapper's service has them all told anew a moment later
  (exwmiprv_revive.c); a host that has begun before that calls all its sinks active
  until then (g_formerQueriesMayExist, exwmiprv.c). The query sink also has a use of
  its own then: without one Windows 2000's service would not notice that the provider
  is gone.

  WHAT IS DIFFERENT
  -----------------
  A callback's IWbemEventProvider is not called: Windows XP calls it the wrong
  way round, when a sink is *not* active (75337541), and none of its providers
  has one.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"

#define WBEM_FLAG_BATCH_IF_NEEDED_      0               /* SetBatchingParameters: when events are sent ... */
#define WBEM_FLAG_MUST_NOT_BATCH_       2

static const EXWMI_GUID kIidObjectSink = EXWMI_IID_WBEM_OBJECT_SINK;
static const EXWMI_GUID kIidEventSink =  EXWMI_IID_WBEM_EVENT_SINK;
static const EXWMI_GUID kIidQuerySink =  EXWMI_IID_EVENT_QUERY_SINK;

/* The class a query names. */
typedef struct _NAMED_CLASS {
    BSTR         Name;
    WBEM_OBJECT *Definition;                    /* NULL: the service has not given it            */
} NAMED_CLASS;

typedef struct _KNOWN_CLASS {                   /* a class the service has once told about       */
    struct _KNOWN_CLASS *Next;
    NAMED_CLASS          Class;
} KNOWN_CLASS;

typedef struct _QUERY {                         /* what one program listens for                  */
    struct _QUERY *Next;
    DWORD          Id;                          /* the service's number for it                   */
    BSTR           Text;
    NAMED_CLASS    Class;
} QUERY;

typedef struct _GIVEN_SINK {
    WBEM_EVENT_SINK     Sink;                   /* what the provider calls                       */
    LONG volatile       References;
    AUDIENCE           *Audience;
    WBEM_OBJECT_SINK   *OfTheService;
    SINK_SECURITY       Security;               /* who may get its events                        */
    struct _GIVEN_SINK *Next;                   /* in the audience's list                        */
    LONG volatile       QueriesMet;             /* the queries an event of this sink can answer  */
    WBEM_QUERY_SINK    *Callback;               /* told of them; NULL: nobody                    */
    LONG                ClassCount;             /* 0: the provider's main sink, for every event  */
    NAMED_CLASS         Classes[1];             /* ClassCount of them                            */
} GIVEN_SINK;

struct _AUDIENCE {
    LONG volatile    References;                /* the provider's stand-in and every sink        */
    CRITICAL_SECTION_ Lock;                     /* for all that follows                          */
    WBEM_SERVICES   *Namespace;                 /* where the classes are asked for               */
    KNOWN_CLASS     *KnownClasses;              /* ... and what has been answered                */
    QUERY           *Queries;
    GIVEN_SINK      *Sinks;                     /* each takes itself out at its end              */
};

BOOL volatile g_formerQueriesMayExist;
static BOOL volatile g_isQueryLost;             /* one has come that this program could not keep */

BOOL MayMissQueries(void) { return g_formerQueriesMayExist || g_isQueryLost; }

static PVOID Take(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static void  Give(PVOID memory) { HeapFree(GetProcessHeap(), 0, memory); }

/*---------------------------------------------------------------------------
  The class a query names.
---------------------------------------------------------------------------*/
static BOOL IsWordCharacter(WCHAR character)
{
    WCHAR small = (WCHAR)(character | 0x20);
    return (character >= '0' && character <= '9') || (small >= 'a' && small <= 'z') || character == '_' || character >= 0x80;
}

static BOOL IsFrom(LPCWSTR word, UINT length)
{
    return length == 4 && (word[0] | 0x20) == 'f' && (word[1] | 0x20) == 'r' && (word[2] | 0x20) == 'o' && (word[3] | 0x20) == 'm';
}

/* The word behind FROM, the caller's to free; NULL when there is none. A text in
   quotation marks may hold any word. */
BSTR ClassNameIn(LPCWSTR query)
{
    BOOL isNext = FALSE;
    LPCWSTR at = query, word;
    while (*at != 0) {
        if (*at == '"' || *at == '\'') {
            WCHAR quotationMark = *at++;
            while (*at != 0 && *at != quotationMark) at += *at == '\\' && at[1] != 0 ? 2 : 1;
            if (*at != 0) at++;
        } else if (!IsWordCharacter(*at)) {
            at++;
        } else {
            for (word = at; IsWordCharacter(*at); at++) { }
            if (isNext) return SysAllocStringLen(word, (UINT)(at - word));
            isNext = IsFrom(word, (UINT)(at - word));
        }
    }
    return NULL;
}

static void ForgetClass(NAMED_CLASS *named)
{
    if (named->Definition != NULL) named->Definition->Methods->Release(named->Definition);
    SysFreeString(named->Name);
}

/* A program that has a provider outlives the WMI service it is connected to. What the
   service has said about a class is kept for the time when it does not answer any more. */
static void KeepOrRecall(AUDIENCE *audience, NAMED_CLASS *named)
{
    KNOWN_CLASS *known;
    EnterCriticalSection(audience->Lock);
    for (known = audience->KnownClasses; known != NULL && !ExWmiSameName(known->Class.Name, named->Name); known = known->Next) { }
    if (known == NULL && named->Definition != NULL && (known = (KNOWN_CLASS *)Take(sizeof(*known))) != NULL) {
        known->Class.Name = SysAllocString(named->Name);        /* without memory for it nothing is found again */
        known->Next = audience->KnownClasses;
        audience->KnownClasses = known;
    }
    if (known != NULL && named->Definition != NULL) {
        if (known->Class.Definition != NULL) known->Class.Definition->Methods->Release(known->Class.Definition);
        known->Class.Definition = named->Definition;
        named->Definition->Methods->AddRef(named->Definition);
    } else if (known != NULL) {
        named->Definition = known->Class.Definition;
        named->Definition->Methods->AddRef(named->Definition);
    }
    LeaveCriticalSection(audience->Lock);
}

/* FALSE when the query names no class. (It asks the service: not to be called
   with the audience locked.) */
static BOOL ReadClass(AUDIENCE *audience, LPCWSTR query, NAMED_CLASS *named)
{
    named->Definition = NULL;
    named->Name = ClassNameIn(query);
    if (named->Name == NULL) return FALSE;
    if (audience->Namespace != NULL &&
        EXWMI_FAILED(audience->Namespace->Methods->GetObject(audience->Namespace, named->Name, 0, NULL,
                                                             (PVOID *)&named->Definition, NULL)))
        named->Definition = NULL;
    KeepOrRecall(audience, named);
    return TRUE;
}

static BOOL IsDerivedFrom(const NAMED_CLASS *named, const NAMED_CLASS *ancestor)
{
    return named->Definition->Methods->InheritsFrom(named->Definition, ancestor->Name) == S_OK_;
}

/* Whether an object can be of both classes. */
static BOOL ClassesMeet(const NAMED_CLASS *one, const NAMED_CLASS *other)
{
    if (ExWmiSameName(one->Name, other->Name)) return TRUE;
    if (one->Definition == NULL || other->Definition == NULL) return TRUE;      /* not known: it may be */
    return IsDerivedFrom(one, other) || IsDerivedFrom(other, one);
}

/*---------------------------------------------------------------------------
  The audience: the queries, and the sinks they are counted for.
---------------------------------------------------------------------------*/
AUDIENCE *MakeAudience(void)
{
    AUDIENCE *audience = (AUDIENCE *)Take(sizeof(*audience));
    if (audience == NULL) return NULL;
    audience->References = 1;
    InitializeCriticalSection(audience->Lock);
    return audience;
}

static void ForgetQuery(QUERY *query)
{
    if (query == NULL) return;
    ForgetClass(&query->Class);
    SysFreeString(query->Text);
    Give(query);
}

void ReleaseAudience(AUDIENCE *audience)
{
    if (InterlockedDecrement(&audience->References) != 0) return;
    while (audience->Queries != NULL) {
        QUERY *query = audience->Queries;
        audience->Queries = query->Next;
        ForgetQuery(query);
    }
    while (audience->KnownClasses != NULL) {
        KNOWN_CLASS *known = audience->KnownClasses;
        audience->KnownClasses = known->Next;
        ForgetClass(&known->Class);
        Give(known);
    }
    if (audience->Namespace != NULL) audience->Namespace->Methods->Release(audience->Namespace);
    DeleteCriticalSection(audience->Lock);
    Give(audience);
}

/* The classes can be asked for as soon as the provider has been given its
   namespace, which comes before everything here. */
static void SetNamespace(HOSTED_PROVIDER *hosted)
{
    AUDIENCE *audience = hosted->Audience;
    EnterCriticalSection(audience->Lock);
    if (audience->Namespace == NULL && hosted->Namespace != NULL) {
        audience->Namespace = hosted->Namespace;
        audience->Namespace->Methods->AddRef(audience->Namespace);
    }
    LeaveCriticalSection(audience->Lock);
}

static BOOL CanAnswer(const GIVEN_SINK *sink, const QUERY *query)
{
    LONG index;
    if (sink->ClassCount == 0) return TRUE;
    for (index = 0; index < sink->ClassCount; index++) if (ClassesMeet(&sink->Classes[index], &query->Class)) return TRUE;
    return FALSE;
}

/* With the audience locked, after every change. */
static void CountQueries(AUDIENCE *audience)
{
    GIVEN_SINK *sink;
    for (sink = audience->Sinks; sink != NULL; sink = sink->Next) {
        const QUERY *query;
        LONG met = 0;
        for (query = audience->Queries; query != NULL; query = query->Next) if (CanAnswer(sink, query)) met++;
        sink->QueriesMet = met;
    }
}

/* The query with this number is taken out of the list; NULL when there is none. */
static QUERY *TakeOut(AUDIENCE *audience, DWORD id)
{
    QUERY **link, *query;
    for (link = &audience->Queries; (query = *link) != NULL; link = &query->Next) {
        if (query->Id != id) continue;
        *link = query->Next;
        return query;
    }
    return NULL;
}

/* The callbacks of the sinks that can answer a query, each held for the caller:
   they are called when the audience is no longer locked. */
typedef struct _CALLBACKS { DWORD Count; WBEM_QUERY_SINK **Callback; } CALLBACKS;

static CALLBACKS CallbacksFor(AUDIENCE *audience, const QUERY *query)
{
    CALLBACKS found = { 0, NULL };
    const GIVEN_SINK *sink;
    DWORD capacity = 0;
    for (sink = audience->Sinks; sink != NULL; sink = sink->Next) if (sink->Callback != NULL) capacity++;
    if (capacity != 0) found.Callback = (WBEM_QUERY_SINK **)Take(capacity * sizeof(*found.Callback));
    if (found.Callback == NULL) return found;
    for (sink = audience->Sinks; sink != NULL; sink = sink->Next) {
        if (sink->Callback == NULL || !CanAnswer(sink, query)) continue;
        sink->Callback->Methods->AddRef(sink->Callback);
        found.Callback[found.Count++] = sink->Callback;
    }
    return found;
}

/* `text`: the query that has come; NULL when it is over. */
static void TellCallbacks(CALLBACKS *callbacks, DWORD id, LPWSTR text)
{
    while (callbacks->Count != 0) {
        WBEM_QUERY_SINK *callback = callbacks->Callback[--callbacks->Count];
        if (text != NULL) callback->Methods->NewQuery(callback, id, L"WQL", text);
        else callback->Methods->CancelQuery(callback, id);
        callback->Methods->Release(callback);
    }
    if (callbacks->Callback != NULL) Give(callbacks->Callback);
}

/* IWbemEventProviderQuerySink::NewQuery, as the service calls it. */
HRESULT AddQuery(HOSTED_PROVIDER *hosted, DWORD id, LPWSTR language, LPWSTR text)
{
    AUDIENCE *audience = hosted->Audience;
    HRESULT result = S_OK_;
    QUERY *query, *replaced;
    CALLBACKS callbacks;

    if (text == NULL) return WBEM_E_INVALID_PARAMETER_;
    if (hosted->ProviderQueries != NULL) {
        result = hosted->ProviderQueries->Methods->NewQuery(hosted->ProviderQueries, id, language, text);
        if (EXWMI_FAILED(result)) return result;                /* refused: the service goes on without it */
    }
    SetNamespace(hosted);
    query = (QUERY *)Take(sizeof(*query));
    if (query != NULL) query->Text = SysAllocString(text);
    if (query == NULL || query->Text == NULL || !ReadClass(audience, text, &query->Class)) {
        if (query != NULL) ForgetQuery(query);
        g_isQueryLost = TRUE;
        return result;
    }
    query->Id = id;
    EnterCriticalSection(audience->Lock);
    replaced = TakeOut(audience, id);
    query->Next = audience->Queries;
    audience->Queries = query;
    CountQueries(audience);
    callbacks = CallbacksFor(audience, query);
    LeaveCriticalSection(audience->Lock);
    ForgetQuery(replaced);
    TellCallbacks(&callbacks, id, text);
    return result;
}

/* IWbemEventProviderQuerySink::CancelQuery. */
HRESULT RemoveQuery(HOSTED_PROVIDER *hosted, DWORD id)
{
    AUDIENCE *audience = hosted->Audience;
    CALLBACKS callbacks = { 0, NULL };
    QUERY *query;

    EnterCriticalSection(audience->Lock);
    query = TakeOut(audience, id);
    if (query != NULL) {
        CountQueries(audience);
        callbacks = CallbacksFor(audience, query);
    }
    LeaveCriticalSection(audience->Lock);
    ForgetQuery(query);
    TellCallbacks(&callbacks, id, NULL);
    return hosted->ProviderQueries != NULL ? hosted->ProviderQueries->Methods->CancelQuery(hosted->ProviderQueries, id) : S_OK_;
}

/*---------------------------------------------------------------------------
  The sinks.
---------------------------------------------------------------------------*/
static const WBEM_EVENT_SINK_METHODS kSinkMethods;

/* A sink with room for `classCount` classes, not in the audience's list yet. */
static GIVEN_SINK *MakeSink(AUDIENCE *audience, WBEM_OBJECT_SINK *ofTheService, LONG classCount)
{
    GIVEN_SINK *sink = (GIVEN_SINK *)Take(sizeof(*sink) + (SIZE_T)classCount * sizeof(sink->Classes[0]));
    if (sink == NULL) return NULL;
    sink->Sink.Methods = &kSinkMethods;
    sink->References = 1;
    sink->OfTheService = ofTheService;
    ofTheService->Methods->AddRef(ofTheService);
    BeginSinkSecurity(&sink->Security);
    sink->Audience = audience;
    InterlockedIncrement(&audience->References);
    return sink;
}

static void EnterList(GIVEN_SINK *sink)
{
    AUDIENCE *audience = sink->Audience;
    sink->Next = audience->Sinks;
    audience->Sinks = sink;
    CountQueries(audience);
}

static HRESULT WINAPI SinkQueryInterface(WBEM_EVENT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink) &&
        !ExWmiSameGuid(interfaceId, &kIidEventSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((GIVEN_SINK *)self)->References);
    return S_OK_;
}

static ULONG WINAPI SinkAddRef(WBEM_EVENT_SINK *self)
{
    return (ULONG)InterlockedIncrement(&((GIVEN_SINK *)self)->References);
}

static ULONG WINAPI SinkRelease(WBEM_EVENT_SINK *self)
{
    GIVEN_SINK *sink = (GIVEN_SINK *)self, **link;
    AUDIENCE *audience = sink->Audience;
    LONG remaining = InterlockedDecrement(&sink->References), index;
    if (remaining != 0) return (ULONG)remaining;

    EnterCriticalSection(audience->Lock);
    for (link = &audience->Sinks; *link != NULL && *link != sink; link = &(*link)->Next) { }
    if (*link != NULL) *link = sink->Next;
    LeaveCriticalSection(audience->Lock);
    for (index = 0; index < sink->ClassCount; index++) ForgetClass(&sink->Classes[index]);
    if (sink->Callback != NULL) sink->Callback->Methods->Release(sink->Callback);
    sink->OfTheService->Methods->Release(sink->OfTheService);
    EndSinkSecurity(&sink->Security);
    ReleaseAudience(audience);
    Give(sink);
    return 0;
}

static HRESULT WINAPI SinkIsActive(WBEM_EVENT_SINK *self)
{
    return ((GIVEN_SINK *)self)->QueriesMet != 0 || MayMissQueries() ? S_OK_ : WBEM_S_FALSE_;
}

/* What the provider learns of a call to the service. The service lets go of a provider nobody
   has listened to for some time, and Windows XP's keeps the sink then. Here the way of a
   program's events ends with that, and later its host may end, too: what is told to nobody is
   a success as before. */
static HRESULT AnswerOfTheService(WBEM_EVENT_SINK *self, HRESULT answer)
{
    return ExWmiIsProcessGone(answer) && SinkIsActive(self) != S_OK_ ? S_OK_ : answer;
}

static HRESULT WINAPI SinkIndicate(WBEM_EVENT_SINK *self, LONG count, WBEM_OBJECT **events)
{
    GIVEN_SINK *sink = (GIVEN_SINK *)self;
    return AnswerOfTheService(self, IndicateSecurely(&sink->Security, sink->OfTheService, count, events));
}

static HRESULT WINAPI SinkSetStatus(WBEM_EVENT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    WBEM_OBJECT_SINK *ofTheService = ((GIVEN_SINK *)self)->OfTheService;
    return AnswerOfTheService(self, ofTheService->Methods->SetStatus(ofTheService, flags, result, text, object));
}

static HRESULT WINAPI SinkSetSecurity(WBEM_EVENT_SINK *self, LONG bytes, BYTE *descriptor)
{
    return SetSinkDescriptor(&((GIVEN_SINK *)self)->Security, bytes, descriptor);
}

/* When the events may be sent: Windows 2000's proxy sends each at once, which is
   within every limit a provider can set. */
HRESULT WINAPI SinkSetBatching(WBEM_EVENT_SINK *self, LONG flags, DWORD maximumBytes, DWORD maximumMilliseconds)
{
    (void)self;
    (void)maximumBytes;
    (void)maximumMilliseconds;
    return flags >= WBEM_FLAG_BATCH_IF_NEEDED_ && flags <= WBEM_FLAG_MUST_NOT_BATCH_ ? S_OK_ : WBEM_E_INVALID_PARAMETER_;
}

/* The queries there are when a sink with a callback is made: the callback is
   told of those it can answer. (Next links copies of them.) */
static void TellOfPresentQueries(GIVEN_SINK *sink)
{
    AUDIENCE *audience = sink->Audience;
    QUERY *copies = NULL;
    const QUERY *query;
    if (sink->Callback == NULL) return;
    EnterCriticalSection(audience->Lock);
    for (query = audience->Queries; query != NULL; query = query->Next) {
        QUERY *copy = CanAnswer(sink, query) ? (QUERY *)Take(sizeof(*copy)) : NULL;
        if (copy == NULL) continue;
        copy->Id = query->Id;
        copy->Text = SysAllocString(query->Text);
        copy->Next = copies;
        copies = copy;
    }
    LeaveCriticalSection(audience->Lock);
    while (copies != NULL) {
        QUERY *copy = copies;
        copies = copy->Next;
        if (copy->Text != NULL) sink->Callback->Methods->NewQuery(sink->Callback, copy->Id, L"WQL", copy->Text);
        ForgetQuery(copy);
    }
}

static HRESULT WINAPI SinkGetRestricted(WBEM_EVENT_SINK *self, LONG count, const LPCWSTR *queries, COM_UNKNOWN *callback,
                                        WBEM_EVENT_SINK **restrictedSink)
{
    const GIVEN_SINK *whole = (const GIVEN_SINK *)self;
    AUDIENCE *audience = whole->Audience;
    GIVEN_SINK *sink;

    if (restrictedSink == NULL || queries == NULL || count < 1) return WBEM_E_INVALID_PARAMETER_;
    *restrictedSink = NULL;
    sink = MakeSink(audience, whole->OfTheService, count);
    if (sink == NULL) return WBEM_E_OUT_OF_MEMORY_;
    while (sink->ClassCount < count) {
        LPCWSTR query = queries[sink->ClassCount];
        if (query == NULL || !ReadClass(audience, query, &sink->Classes[sink->ClassCount])) {
            SinkRelease(&sink->Sink);
            return query == NULL ? WBEM_E_INVALID_PARAMETER_ : WBEM_E_INVALID_QUERY_;
        }
        sink->ClassCount++;
    }
    if (callback != NULL &&
        EXWMI_FAILED(callback->Methods->QueryInterface(callback, &kIidQuerySink, (PVOID *)&sink->Callback))) sink->Callback = NULL;
    EnterCriticalSection(audience->Lock);
    EnterList(sink);
    LeaveCriticalSection(audience->Lock);
    TellOfPresentQueries(sink);
    *restrictedSink = &sink->Sink;
    return S_OK_;
}

static const WBEM_EVENT_SINK_METHODS kSinkMethods = {
    SinkQueryInterface, SinkAddRef, SinkRelease, SinkIndicate, SinkSetStatus,
    SinkSetSecurity, SinkIsActive, SinkGetRestricted, SinkSetBatching
};

/* In a program that has the provider: another host has come. The one before it may have
   been ended without a word, and with it all that it had asked for. */
static void EndFormerQueries(HOSTED_PROVIDER *hosted)
{
    AUDIENCE *audience = hosted->Audience;
    for (;;) {
        BOOL isLeft;
        DWORD id = 0;
        EnterCriticalSection(audience->Lock);
        isLeft = audience->Queries != NULL;
        if (isLeft) id = audience->Queries->Id;
        LeaveCriticalSection(audience->Lock);
        if (!isLeft) return;
        RemoveQuery(hosted, id);
    }
}

/* IWbemEventProvider::ProvideEvents, as the service calls it: the provider gets
   Windows XP's sink before the service's. */
HRESULT StartEvents(HOSTED_PROVIDER *hosted, WBEM_OBJECT_SINK *ofTheService, LONG flags)
{
    WBEM_EVENT_PROVIDER *provider = hosted->ProviderEvents;
    AUDIENCE *audience = hosted->Audience;
    GIVEN_SINK *sink;
    HRESULT result;

    if (ofTheService == NULL) return provider->Methods->ProvideEvents(provider, NULL, flags);
    if (hosted->Start != NULL) EndFormerQueries(hosted);
    SetNamespace(hosted);
    sink = MakeSink(audience, ofTheService, 0);
    if (sink == NULL) return WBEM_E_OUT_OF_MEMORY_;
    EnterCriticalSection(audience->Lock);
    EnterList(sink);
    LeaveCriticalSection(audience->Lock);
    result = provider->Methods->ProvideEvents(provider, (WBEM_OBJECT_SINK *)&sink->Sink, flags);
    SinkRelease(&sink->Sink);                                   /* the provider keeps it as long as it needs it */
    return result;
}
