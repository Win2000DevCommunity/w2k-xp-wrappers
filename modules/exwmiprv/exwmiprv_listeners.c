/*===========================================================================
  exwmiprv_listeners.c -- those who listen to the events of a provider that runs in
                          programs ("decoupled"), and the programs.

  WHAT WINDOWS XP DOES (wmidcprv.dll and ncprov.dll 5.1.2600.5512, read with their
  symbols)
  -----------------------------------------------------------------------
  Each program that has the provider gets every query, also one that comes later, and
  gives its events to the service's sink. A program that does not answer any more is
  taken off.

  HOW IT IS DONE HERE
  -------------------
  The service hands out the queries of all programs that listen to events one after the
  other, and one program with a provider that hangs would hold up the whole event system.
  So each program has a thread here that works with it: it compares what the program
  knows with what it should know, and tells it. The service's call, and the program's
  registration, wait for that only so long, and for a program that has let them wait in
  vain once not again until it answers. The same thread asks the program whether somebody
  may listen (exwmiprv_admission.c).

  There are two kinds of programs. One with COM has registered an object of its own
  (exwmiprv_clients.c), which is called. One without COM (ncobjapi.dll, HostingModel
  "Decoupled:NonCOM") has a pipe (exwmiprv_pipes.c).
===========================================================================*/
#include "exwmiprv_listeners.h"
#include "exwmiclient.h"

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter, DWORD flags,
                                                  PDWORD threadId);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL all, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD model);
__declspec(dllimport) void    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoDisconnectObject(PVOID object, DWORD reserved);

#define COINIT_MULTITHREADED_           0x0u
#define WAIT_OBJECT_0_                  0u
#define INFINITE_                       0xFFFFFFFFUL
#define LISTENERS_WAIT_MS               10000u          /* the longest a caller waits for hanging programs ... */
#define PROGRAMS_WAIT_MS                3000u           /* ... and for those that have yet to connect          */
#define LOOK_AGAIN_MS                   10u

static const EXWMI_GUID kIidObjectSink =    EXWMI_IID_WBEM_OBJECT_SINK;
static const EXWMI_GUID kIidEventProvider = EXWMI_IID_EVENT_PROVIDER;
static const EXWMI_GUID kIidQuerySink =     EXWMI_IID_EVENT_QUERY_SINK;
static const EXWMI_GUID kIidEventSecurity = EXWMI_IID_EVENT_SECURITY;

static CRITICAL_SECTION_ g_listenersLock;       /* for the list */
static LISTENERS *g_listeners;
LONG volatile g_programsAtWork;

void PrepareDecoupledProviders(void) { InitializeCriticalSection(g_listenersLock); }

static PVOID Take(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static void  Give(PVOID memory) { HeapFree(GetProcessHeap(), 0, memory); }

static void ForgetListenedQuery(LISTENED_QUERY *query)
{
    if (query == NULL) return;
    SysFreeString(query->Language);
    SysFreeString(query->Text);
    SysFreeString(query->ClassName);
    ForgetUser(&query->User);
    Give(query);
}

static void ReleaseListeners(LISTENERS *listeners)
{
    if (InterlockedDecrement(&listeners->References) != 0) return;
    while (listeners->Queries != NULL) {
        LISTENED_QUERY *query = listeners->Queries;
        listeners->Queries = query->Next;
        ForgetListenedQuery(query);
    }
    if (listeners->Registration != NULL) listeners->Registration->Methods->Release(listeners->Registration);
    if (listeners->Namespace != NULL) listeners->Namespace->Methods->Release(listeners->Namespace);
    ReleasePipeServer(listeners->Server);
    SysFreeString(listeners->AskedText);
    ForgetUser(&listeners->AskedUser);
    SysFreeString(listeners->Scope);
    SysFreeString(listeners->Provider);
    DeleteCriticalSection(listeners->Lock);
    Give(listeners);
}

/*---------------------------------------------------------------------------
  The sink a program with COM has: it leads to the service's as long as somebody listens.
  Each program has one of its own, so that the service learns whose events they are: a filter
  may say whose it takes (Windows XP's __EventFilter.EventAccess). They go on with the
  program's identity, and nobody else can give any there.
---------------------------------------------------------------------------*/
typedef struct {
    WBEM_OBJECT_SINK Sink;
    LONG volatile    References;
    LISTENERS       *Listeners;                 /* held, both */
    CLIENT          *Client;
    BOOL volatile    IsShut;                    /* somebody listens whom the program refuses: no event goes
                                                   on before the service has asked anew */
} EVENT_GATE;

static HRESULT WINAPI GateQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((EVENT_GATE *)self)->References);
    return S_OK_;
}
static ULONG WINAPI GateAddRef(WBEM_OBJECT_SINK *self) { return (ULONG)InterlockedIncrement(&((EVENT_GATE *)self)->References); }
static ULONG WINAPI GateRelease(WBEM_OBJECT_SINK *self)
{
    EVENT_GATE *gate = (EVENT_GATE *)self;
    LONG remaining = InterlockedDecrement(&gate->References);
    if (remaining == 0) {
        ReleaseListeners(gate->Listeners);
        ReleaseClient(gate->Client);
        Give(gate);
    }
    return (ULONG)remaining;
}

WBEM_OBJECT_SINK *SinkOfTheService(LISTENERS *listeners)
{
    WBEM_OBJECT_SINK *sink;
    EnterCriticalSection(listeners->Lock);
    sink = listeners->OfTheService;
    if (sink != NULL) sink->Methods->AddRef(sink);
    LeaveCriticalSection(listeners->Lock);
    return sink;
}

static HRESULT WINAPI GateIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **events)
{
    const EVENT_GATE *gate = (const EVENT_GATE *)self;
    WBEM_OBJECT_SINK *sink = SinkOfTheService(gate->Listeners);
    HRESULT result = S_OK_;
    CLIENT_CALL call;
    if (sink == NULL) return RPC_E_DISCONNECTED_;
    if (!IsCallOf(gate->Client)) result = E_ACCESSDENIED_;
    else if (count != 0 && !gate->IsShut) {
        BeginCallTo(gate->Client, &call);
        result = sink->Methods->Indicate(sink, count, events);
        EndCallTo(&call);
    }
    sink->Methods->Release(sink);
    return result;
}

static HRESULT WINAPI GateSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    WBEM_OBJECT_SINK *sink = SinkOfTheService(((EVENT_GATE *)self)->Listeners);
    HRESULT answer;
    if (sink == NULL) return RPC_E_DISCONNECTED_;
    answer = sink->Methods->SetStatus(sink, flags, result, text, object);
    sink->Methods->Release(sink);
    return answer;
}

static EVENT_GATE *MakeGate(LISTENERS *listeners, CLIENT *client)
{
    static const WBEM_OBJECT_SINK_METHODS methods = { GateQueryInterface, GateAddRef, GateRelease, GateIndicate, GateSetStatus };
    EVENT_GATE *gate = (EVENT_GATE *)Take(sizeof(*gate));
    if (gate == NULL) return NULL;
    gate->Sink.Methods = &methods;
    gate->References = 1;
    gate->Listeners = listeners;
    InterlockedIncrement(&listeners->References);
    gate->Client = client;
    HoldClient(client);
    return gate;
}

/* Nobody comes through any more, whatever the program still has. */
static void CloseGate(EVENT_GATE *gate)
{
    if (gate == NULL) return;
    CoDisconnectObject(&gate->Sink, 0);
    GateRelease(&gate->Sink);
}

/*---------------------------------------------------------------------------
  What a program knows, and what it should know.
---------------------------------------------------------------------------*/
static BOOL IsTold(const EVENT_LINK *link, DWORD id)
{
    const TOLD_QUERY *told;
    for (told = link->Told; told != NULL; told = told->Next) if (told->Id == id) return TRUE;
    return FALSE;
}

static BOOL IsListenedFor(const LISTENERS *listeners, DWORD id)
{
    const LISTENED_QUERY *query;
    for (query = listeners->Queries; query != NULL; query = query->Next) if (query->Id == id) return TRUE;
    return FALSE;
}

BOOL NextToTell(EVENT_LINK *link, QUERY_NEWS *news)
{
    LISTENERS *listeners = link->Listeners;
    const LISTENED_QUERY *query;
    TOLD_QUERY **at, *told;
    BOOL isFound = FALSE;
    news->Language = news->Text = NULL;
    news->IsUnasked = FALSE;
    news->User.Token = NULL;
    news->User.SidBytes = 0;
    EnterCriticalSection(listeners->Lock);
    for (at = &link->Told; !isFound && (told = *at) != NULL; ) {
        if (IsListenedFor(listeners, told->Id)) {
            at = &told->Next;
            continue;
        }
        news->Id = told->Id;
        *at = told->Next;
        Give(told);
        isFound = TRUE;
    }
    for (query = listeners->Queries; !isFound && query != NULL; query = query->Next) {
        if (IsTold(link, query->Id) || (told = (TOLD_QUERY *)Take(sizeof(*told))) == NULL) continue;
        told->Id = news->Id = query->Id;
        told->Next = link->Told;
        link->Told = told;
        news->Language = SysAllocString(query->Language);
        news->Text = SysAllocString(query->Text);
        news->IsUnasked = query->Asked < link->Begun;
        if (news->IsUnasked && !CopyUser(&news->User, &query->User)) news->User.Token = NULL;
        isFound = TRUE;
    }
    LeaveCriticalSection(listeners->Lock);
    return isFound;
}

void ForgetNews(QUERY_NEWS *news)
{
    SysFreeString(news->Language);
    SysFreeString(news->Text);
    ForgetUser(&news->User);
}

DWORD ChangesOf(LISTENERS *listeners)
{
    DWORD changes;
    EnterCriticalSection(listeners->Lock);
    changes = listeners->Changes;
    LeaveCriticalSection(listeners->Lock);
    return changes;
}

void LinkKnows(EVENT_LINK *link, DWORD changes)
{
    EnterCriticalSection(link->Listeners->Lock);
    link->Known = changes;
    link->IsLate = FALSE;
    LeaveCriticalSection(link->Listeners->Lock);
}

BOOL IsListenedTo(LISTENERS *listeners, LPCWSTR className, WBEM_OBJECT *definition)
{
    const LISTENED_QUERY *query;
    if (MayMissQueries()) return TRUE;                          /* the service looks at every event anyway */
    EnterCriticalSection(listeners->Lock);
    for (query = listeners->Queries; query != NULL; query = query->Next) {
        if (query->ClassName == NULL) continue;
        if (ExWmiSameName(query->ClassName, className)) break;
        if (definition != NULL && definition->Methods->InheritsFrom(definition, query->ClassName) == S_OK_) break;
    }
    LeaveCriticalSection(listeners->Lock);
    return query != NULL;
}

/* Everybody has something to learn. With the listeners locked. */
static void WakeAll(LISTENERS *listeners)
{
    EVENT_LINK *link;
    listeners->Changes++;
    for (link = listeners->Links; link != NULL; link = link->Next) SetEvent(link->Changed);
}

/* How many programs without COM are here, and how many could be. */
static DWORD CountMissing(LISTENERS *listeners)
{
    const EVENT_LINK *link;
    DWORD connected = 0, expected;
    if (listeners->Server == NULL) return 0;
    EnterCriticalSection(listeners->Lock);
    for (link = listeners->Links; link != NULL; link = link->Next) if (link->Client == NULL) connected++;
    LeaveCriticalSection(listeners->Lock);
    expected = ProgramsOf(listeners->Server);
    return expected > connected ? expected - connected : 0;
}

void AwaitConnections(LISTENERS *listeners)
{
    DWORD waited;
    for (waited = 0; waited < PROGRAMS_WAIT_MS && CountMissing(listeners) > listeners->Absent; waited += LOOK_AGAIN_MS) Sleep(LOOK_AGAIN_MS);
    listeners->Absent = CountMissing(listeners);
}

/* Until every program knows everything there is now, but not for ever: a program may hang. */
static void AwaitAll(LISTENERS *listeners)
{
    DWORD changes = ChangesOf(listeners), waited;
    EVENT_LINK *link;
    AwaitConnections(listeners);
    for (waited = 0; waited < LISTENERS_WAIT_MS; waited += LOOK_AGAIN_MS) {
        BOOL isMissing = FALSE;
        EnterCriticalSection(listeners->Lock);
        for (link = listeners->Links; link != NULL; link = link->Next) if (!link->IsLate && (LONG)(link->Known - changes) < 0) isMissing = TRUE;
        LeaveCriticalSection(listeners->Lock);
        if (!isMissing) return;
        Sleep(LOOK_AGAIN_MS);
    }
    EnterCriticalSection(listeners->Lock);
    for (link = listeners->Links; link != NULL; link = link->Next) if ((LONG)(link->Known - changes) < 0) link->IsLate = TRUE;
    LeaveCriticalSection(listeners->Lock);
}

/*---------------------------------------------------------------------------
  The threads.
---------------------------------------------------------------------------*/
BOOL StartLink(LISTENERS *listeners, EVENT_LINK *link, THREAD_ROUTINE routine)
{
    HANDLE thread = NULL;
    link->Changed = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (link->Changed == NULL) return FALSE;
    InterlockedIncrement(&g_programsAtWork);
    EnterCriticalSection(listeners->Lock);
    if (!listeners->IsOver) {
        InterlockedIncrement(&listeners->References);
        link->Listeners = listeners;
        link->Known = listeners->Changes - 1;                   /* nothing yet */
        link->Begun = ++listeners->Moment;
        link->Next = listeners->Links;
        listeners->Links = link;
        thread = CreateThread(NULL, 0, routine, link, 0, NULL);
        if (thread == NULL) {
            listeners->Links = link->Next;
            InterlockedDecrement(&listeners->References);       /* the caller has one */
        }
    }
    LeaveCriticalSection(listeners->Lock);
    if (thread == NULL) InterlockedDecrement(&g_programsAtWork);
    CloseHandle(thread != NULL ? thread : link->Changed);
    return thread != NULL;
}

void EndLink(EVENT_LINK *link)
{
    LISTENERS *listeners = link->Listeners;
    EVENT_LINK **at;
    QUESTION *question;
    EnterCriticalSection(listeners->Lock);
    for (at = &listeners->Links; *at != NULL && *at != link; at = &(*at)->Next) { }
    if (*at != NULL) *at = link->Next;
    LeaveCriticalSection(listeners->Lock);
    while ((question = TakeQuestion(link)) != NULL) AnswerQuestion(question, PROGRAM_IS_GONE);
    while (link->Told != NULL) {
        TOLD_QUERY *told = link->Told;
        link->Told = told->Next;
        Give(told);
    }
    CloseHandle(link->Changed);
    Give(link);
    ReleaseListeners(listeners);
}

/* An interface of the program's provider, or NULL. */
static PVOID OwnInterfaceOf(CLIENT *client, const EXWMI_GUID *interfaceId)
{
    PVOID object;
    return EXWMI_SUCCEEDED(ClientInterface(client, interfaceId, &object)) ? object : NULL;
}

/* The queries that have come and gone since the last time. FALSE: among them is one of
   somebody who listens already, and whom the program refuses. */
static BOOL TellOfQueries(EVENT_LINK *link, WBEM_QUERY_SINK *queries, EVENT_SECURITY *security)
{
    QUERY_NEWS news;
    CLIENT_CALL call;
    BOOL isNobodyRefused = TRUE;
    while (NextToTell(link, &news)) {
        if (news.IsUnasked && IsRefusal(AskProgram(link->Client, security, news.Language, news.Text, &news.User))) isNobodyRefused = FALSE;
        else if (queries != NULL) {
            BeginCallTo(link->Client, &call);
            if (news.Text != NULL) queries->Methods->NewQuery(queries, news.Id, news.Language, news.Text);
            else queries->Methods->CancelQuery(queries, news.Id);
            EndCallTo(&call);
        }
        ForgetNews(&news);
    }
    return isNobodyRefused;
}

/* The WMI service has ended: it has cancelled none of its queries, but nobody listens any more. */
static void EndQueries(EVENT_LINK *link, WBEM_QUERY_SINK *queries)
{
    CLIENT_CALL call;
    while (link->Told != NULL) {
        TOLD_QUERY *told = link->Told;
        link->Told = told->Next;
        BeginCallTo(link->Client, &call);
        if (queries != NULL) queries->Methods->CancelQuery(queries, told->Id);
        EndCallTo(&call);
        Give(told);
    }
}

/* A program with COM. */
static DWORD WINAPI WorkWithProgram(PVOID parameter)
{
    EVENT_LINK *link = (EVENT_LINK *)parameter;
    LISTENERS *listeners = link->Listeners;
    CLIENT *client = link->Client;
    WBEM_EVENT_PROVIDER *events;
    WBEM_QUERY_SINK *queries;
    EVENT_SECURITY *security;
    QUESTION *question;
    HANDLE either[2] = { link->Changed, client->Process };
    EVENT_GATE *gate = MakeGate(listeners, client);
    BOOL isProviding = FALSE;
    CLIENT_CALL call;

    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    events = (WBEM_EVENT_PROVIDER *)OwnInterfaceOf(client, &kIidEventProvider);
    queries = events != NULL ? (WBEM_QUERY_SINK *)OwnInterfaceOf(client, &kIidQuerySink) : NULL;
    security = events != NULL ? (EVENT_SECURITY *)OwnInterfaceOf(client, &kIidEventSecurity) : NULL;
    while (!link->IsOver) {
        DWORD changes = ChangesOf(listeners);
        WBEM_OBJECT_SINK *sink = SinkOfTheService(listeners);
        if (sink != NULL && events != NULL && gate != NULL && !isProviding) {
            BeginCallTo(client, &call);
            isProviding = EXWMI_SUCCEEDED(events->Methods->ProvideEvents(events, &gate->Sink, listeners->Flags));
            EndCallTo(&call);
        }
        if (sink != NULL) sink->Methods->Release(sink);
        while ((question = TakeQuestion(link)) != NULL)
            AnswerQuestion(question, AskProgram(client, security, question->Language, question->Text, &question->User));
        /* the sink first: with it the program forgets what a former host has told it (StartEvents) */
        if (isProviding && !TellOfQueries(link, queries, security) && !gate->IsShut) {
            gate->IsShut = TRUE;
            HaveServiceAskAnew(listeners);
        }
        LinkKnows(link, changes);
        if (WaitForMultipleObjects(2, either, FALSE, INFINITE_) != WAIT_OBJECT_0_) break;       /* the program has ended */
    }
    if (listeners->IsOver && !IsClientGone(client)) EndQueries(link, queries);
    BeginCallTo(client, &call);
    if (security != NULL) security->Methods->Release(security);
    if (queries != NULL) queries->Methods->Release(queries);
    if (events != NULL) events->Methods->Release(events);
    EndCallTo(&call);
    if (IsClientGone(client)) ForgetClient(client->Id);
    CloseGate(gate);
    EndLink(link);
    ReleaseClient(client);
    CoUninitialize();
    InterlockedDecrement(&g_programsAtWork);
    return 0;
}

/* The programs with COM. */
void MeetPrograms(LISTENERS *listeners)
{
    CLIENT *clients[CLIENTS_AT_MOST];
    EVENT_LINK *link;
    DWORD known = 0, count, index;
    EnterCriticalSection(listeners->Lock);
    for (link = listeners->Links; link != NULL && known < CLIENTS_AT_MOST; link = link->Next) {
        if (link->Client == NULL) continue;
        clients[known] = link->Client;
        HoldClient(clients[known++]);
    }
    LeaveCriticalSection(listeners->Lock);
    count = AddNewClients(listeners->Scope, listeners->Provider, clients, known);
    for (index = 0; index < known; index++) ReleaseClient(clients[index]);
    for (; index < count; index++) {
        BOOL isStarted = FALSE;
        EnterCriticalSection(listeners->Lock);                  /* another thread may have found it, too */
        for (link = listeners->Links; link != NULL; link = link->Next)
            if (link->Client != NULL && ExWmiSameName(link->Client->Id, clients[index]->Id)) break;
        if (link == NULL && (link = (EVENT_LINK *)Take(sizeof(*link))) != NULL) {
            link->Client = clients[index];
            isStarted = StartLink(listeners, link, WorkWithProgram);
            if (!isStarted) Give(link);
        }
        LeaveCriticalSection(listeners->Lock);
        if (!isStarted) ReleaseClient(clients[index]);
    }
}

/*---------------------------------------------------------------------------
  Programs that come and go.
---------------------------------------------------------------------------*/
/* Something done with each of the host's event providers, none of them locked. */
static void WithEachOfThem(void (*action)(LISTENERS *listeners, PVOID context), PVOID context)
{
    LISTENERS *held[CLIENTS_AT_MOST], *listeners;
    DWORD count = 0, index;
    EnterCriticalSection(g_listenersLock);
    for (listeners = g_listeners; listeners != NULL && count < CLIENTS_AT_MOST; listeners = listeners->Next) {
        InterlockedIncrement(&listeners->References);
        held[count++] = listeners;
    }
    LeaveCriticalSection(g_listenersLock);
    for (index = 0; index < count; index++) {
        action(held[index], context);
        ReleaseListeners(held[index]);
    }
}

static BOOL IsSameRegistration(const LISTENERS *listeners, LPCWSTR scope, LPCWSTR provider)
{
    return ExWmiSameName(listeners->Scope, scope) && ExWmiSameName(listeners->Provider, provider);
}

typedef struct { LPCWSTR Scope, Provider; } REGISTERED_PROVIDER;

static void LetJoin(LISTENERS *listeners, PVOID context)
{
    const REGISTERED_PROVIDER *registered = (const REGISTERED_PROVIDER *)context;
    if (!IsSameRegistration(listeners, registered->Scope, registered->Provider)) return;
    MeetPrograms(listeners);
    AwaitAll(listeners);
}

void TellListeners(LPCWSTR scope, LPCWSTR provider)
{
    REGISTERED_PROVIDER registered = { scope, provider };
    WithEachOfThem(LetJoin, &registered);
}

/* `context`: the number of the program that goes; NULL: all of them. */
static void LetLeave(LISTENERS *listeners, PVOID context)
{
    EVENT_LINK *link;
    EnterCriticalSection(listeners->Lock);
    for (link = listeners->Links; link != NULL; link = link->Next) {
        if (context != NULL && (link->Client == NULL || !ExWmiSameName(link->Client->Id, (LPCWSTR)context))) continue;
        link->IsOver = TRUE;
        SetEvent(link->Changed);
    }
    LeaveCriticalSection(listeners->Lock);
}

void TellListenersOfEnd(LPCWSTR clientId) { WithEachOfThem(LetLeave, (PVOID)clientId); }

static void LetLearn(LISTENERS *listeners, PVOID context)
{
    (void)context;
    EnterCriticalSection(listeners->Lock);
    WakeAll(listeners);
    LeaveCriticalSection(listeners->Lock);
}

void TellProgramsAnew(void) { WithEachOfThem(LetLearn, NULL); }

/*---------------------------------------------------------------------------
  What the service calls an event provider for.
---------------------------------------------------------------------------*/
/* "Decoupled:NonCOM", in any letters. */
static BOOL IsWithoutCom(WBEM_OBJECT *registration)
{
    BSTR model = registration != NULL ? ExWmiText(registration, L"HostingModel") : NULL;
    BOOL isWithout = model != NULL && ExWmiSameName(model, L"Decoupled:NonCOM");
    SysFreeString(model);
    return isWithout;
}

LISTENERS *MakeListeners(LPCWSTR scope, LPCWSTR provider, WBEM_OBJECT *registration, WBEM_SERVICES *services)
{
    LISTENERS *listeners = (LISTENERS *)Take(sizeof(*listeners));
    if (listeners == NULL) return NULL;
    listeners->References = 1;                                  /* the provider's */
    InitializeCriticalSection(listeners->Lock);
    listeners->Scope = SysAllocString(scope);
    listeners->Provider = SysAllocString(provider);
    if (registration != NULL) registration->Methods->AddRef(registration);
    listeners->Registration = registration;
    if (services != NULL) services->Methods->AddRef(services);
    listeners->Namespace = services;
    if (listeners->Scope == NULL || listeners->Provider == NULL) {
        ReleaseListeners(listeners);
        return NULL;
    }
    EnterCriticalSection(g_listenersLock);
    listeners->Next = g_listeners;
    g_listeners = listeners;
    if (IsWithoutCom(registration)) listeners->Server = StartPipeServer(listeners);
    LeaveCriticalSection(g_listenersLock);
    return listeners;
}

HRESULT ListenersTakeSink(LISTENERS *listeners, WBEM_OBJECT_SINK *sink, LONG flags)
{
    WBEM_OBJECT_SINK *former;
    sink->Methods->AddRef(sink);
    EnterCriticalSection(listeners->Lock);
    former = listeners->OfTheService;
    listeners->OfTheService = sink;
    listeners->Flags = flags;
    WakeAll(listeners);
    LeaveCriticalSection(listeners->Lock);
    if (former != NULL) former->Methods->Release(former);
    MeetPrograms(listeners);
    AwaitAll(listeners);
    return S_OK_;
}

HRESULT ListenersAddQuery(LISTENERS *listeners, DWORD id, BSTR language, BSTR text)
{
    LISTENED_QUERY *query = (LISTENED_QUERY *)Take(sizeof(*query)), **at, *replaced = NULL;
    if (query == NULL) return WBEM_E_OUT_OF_MEMORY_;
    query->Id = id;
    query->Language = SysAllocString(language);
    query->Text = SysAllocString(text);
    query->ClassName = ClassNameIn(text);
    if (query->Language == NULL || query->Text == NULL) {
        ForgetListenedQuery(query);
        return WBEM_E_OUT_OF_MEMORY_;
    }
    EnterCriticalSection(listeners->Lock);
    TakeAskedUser(listeners, query);
    for (at = &listeners->Queries; *at != NULL && (*at)->Id != id; at = &(*at)->Next) { }
    if (*at != NULL) {
        replaced = *at;
        *at = replaced->Next;
    }
    query->Next = listeners->Queries;
    listeners->Queries = query;
    listeners->LastQueryTime = GetTickCount();
    WakeAll(listeners);
    LeaveCriticalSection(listeners->Lock);
    ForgetListenedQuery(replaced);
    AwaitAll(listeners);
    return S_OK_;
}

HRESULT ListenersRemoveQuery(LISTENERS *listeners, DWORD id)
{
    LISTENED_QUERY **at, *query;
    EnterCriticalSection(listeners->Lock);
    for (at = &listeners->Queries; (query = *at) != NULL && query->Id != id; at = &query->Next) { }
    if (query != NULL) *at = query->Next;
    WakeAll(listeners);
    LeaveCriticalSection(listeners->Lock);
    ForgetListenedQuery(query);
    return S_OK_;
}

void EndListeners(LISTENERS *listeners)
{
    LISTENERS **at;
    const LISTENERS *other;
    WBEM_OBJECT_SINK *sink;
    EnterCriticalSection(g_listenersLock);
    for (at = &g_listeners; *at != NULL && *at != listeners; at = &(*at)->Next) { }
    if (*at != NULL) *at = listeners->Next;
    EnterCriticalSection(listeners->Lock);
    listeners->IsOver = TRUE;                                   /* no other program joins */
    sink = listeners->OfTheService;
    listeners->OfTheService = NULL;
    LeaveCriticalSection(listeners->Lock);
    for (other = g_listeners; other != NULL; other = other->Next)
        if (other->Server != NULL && IsSameRegistration(other, listeners->Scope, listeners->Provider)) break;
    if (listeners->Server != NULL) EndPipeServer(listeners->Server, other == NULL);
    LeaveCriticalSection(g_listenersLock);
    LetLeave(listeners, NULL);
    if (sink != NULL) sink->Methods->Release(sink);
    ReleaseListeners(listeners);
}
