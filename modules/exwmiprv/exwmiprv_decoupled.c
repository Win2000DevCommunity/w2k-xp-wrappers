/*===========================================================================
  exwmiprv_decoupled.c -- a provider that runs in the programs whose data it gives
                          ("decoupled"), as the WMI service sees it.

  WHAT WINDOWS XP DOES (wmidcprv.dll 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
  The registration of such a provider names a class of Windows XP's, {54D8502C-...},
  or none and says "Decoupled:Com" instead. The service makes one object of it for
  each registration. It has no data of its own: it passes every request on to the
  programs that have registered the provider at the time.
      * One object is wanted (GetObject, PutInstance, DeleteInstance, ExecMethod):
        they are asked one after the other. One that does not know the object or the
        class is passed over; the first other answer counts. Nobody knows it:
        WBEM_E_NOT_FOUND.
      * All objects are wanted (CreateInstanceEnum, ExecQuery): everybody's are
        given. Without any program: WBEM_S_SOURCE_NOT_AVAILABLE, a success.
      * Events: each program gets the sink and every query, also one that comes later.
      * A program that does not answer any more is taken off.

  HOW IT IS DONE HERE
  -------------------
  The same in the host. Two things need a way of their own:

  Which provider is it? Windows 2000's service tells an object of a class only the
  namespace it works for; an event provider it also gives its registration
  (IWbemProviderIdentity). For the others the first request says it: it names a class,
  and the class's qualifier "provider" is the name of the registration.

  Programs that hang. A request waits for the program's answer or its end, as it does
  for every provider. But the service hands out the queries of all programs that listen
  to events one after the other, and one hanging program would hold up the whole event
  system. So each program that gives events has a thread here that works with it: it
  compares what the program knows with what it should know, and tells it. The
  service's call, and the program's registration, wait for that only so long.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                  DWORD flags, PDWORD threadId);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL all, DWORD milliseconds);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD model);
__declspec(dllimport) void    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoDisconnectObject(PVOID object, DWORD reserved);

#define COINIT_MULTITHREADED_           0x0u
#define WAIT_OBJECT_0_                  0u
#define INFINITE_                       0xFFFFFFFFUL
#define WBEM_STATUS_COMPLETE_           0               /* IWbemObjectSink::SetStatus: the last call */
#define LISTENERS_WAIT_MS               10000u          /* the longest a caller waits for hanging programs */
#define LOOK_AGAIN_MS                   10u

static const EXWMI_GUID kIidObjectSink =    EXWMI_IID_WBEM_OBJECT_SINK;
static const EXWMI_GUID kIidEventProvider = EXWMI_IID_EVENT_PROVIDER;
static const EXWMI_GUID kIidQuerySink =     EXWMI_IID_EVENT_QUERY_SINK;

typedef struct _LISTENERS LISTENERS;
typedef struct {
    CRITICAL_SECTION_ Lock;                     /* for the clients                                      */
    BSTR              Name;                     /* the registration's (__Win32Provider), once known ... */
    BSTR              Scope;                    /* ... and its namespace                                */
    CLIENT           *Clients[CLIENTS_AT_MOST];
    DWORD             ClientCount;
    LISTENERS        *Listeners;                /* an event provider's                                  */
} DECOUPLED;

static PVOID Take(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static void  Give(PVOID memory) { HeapFree(GetProcessHeap(), 0, memory); }

/*---------------------------------------------------------------------------
  Which provider it is.
---------------------------------------------------------------------------*/
/* The class an object path means: behind the namespace, before the keys. */
static BSTR ClassOfPath(LPCWSTR path)
{
    LPCWSTR at;
    for (at = path; *at != 0 && *at != '"' && *at != '='; at++) if (*at == ':') path = at + 1;
    for (at = path; *at != 0 && *at != '.' && *at != '='; at++) { }
    return SysAllocStringLen(path, (UINT)(at - path));
}

static HRESULT ReadProviderQualifier(OWN_PROVIDER *provider, BSTR className, BSTR *name)
{
    WBEM_OBJECT *definition = NULL;
    QUALIFIER_SET *qualifiers = NULL;
    WMI_VALUE value;
    HRESULT result = provider->Namespace->Methods->GetObject(provider->Namespace, className, 0, NULL, (PVOID *)&definition, NULL);
    if (EXWMI_FAILED(result)) return result;
    result = definition->Methods->GetQualifierSet(definition, (PVOID *)&qualifiers);
    if (EXWMI_SUCCEEDED(result)) {
        value.Kind = VT_EMPTY_;
        result = qualifiers->Methods->Get(qualifiers, L"provider", 0, &value, NULL);
        if (EXWMI_SUCCEEDED(result) && value.Kind == VT_BSTR_) *name = value.Text;
        else if (EXWMI_SUCCEEDED(result)) result = WBEM_E_PROVIDER_FAILURE_;
        qualifiers->Methods->Release(qualifiers);
    }
    definition->Methods->Release(definition);
    return result;
}

/* Takes `className` over; NULL: the class is not known. */
static HRESULT LearnName(OWN_PROVIDER *provider, BSTR className)
{
    DECOUPLED *decoupled = (DECOUPLED *)OwnState(provider);
    HRESULT result = S_OK_;
    BSTR name = NULL, scope = NULL;
    if (decoupled->Name == NULL || decoupled->Scope == NULL) {
        if (decoupled->Name == NULL) result = className != NULL ? ReadProviderQualifier(provider, className, &name) : E_OUTOFMEMORY_;
        if (EXWMI_SUCCEEDED(result) && (scope = ExWmiNamespaceOf(provider->NamespaceName)) == NULL) result = E_OUTOFMEMORY_;
        EnterCriticalSection(decoupled->Lock);
        if (EXWMI_SUCCEEDED(result) && decoupled->Name == NULL) { decoupled->Name = name; name = NULL; }
        if (EXWMI_SUCCEEDED(result) && decoupled->Scope == NULL) { decoupled->Scope = scope; scope = NULL; }
        LeaveCriticalSection(decoupled->Lock);
        SysFreeString(name);                                    /* another request was faster */
        SysFreeString(scope);
    }
    SysFreeString(className);
    return result;
}

static HRESULT TakeRegistration(OWN_PROVIDER *provider, WBEM_OBJECT *registration)
{
    DECOUPLED *decoupled = (DECOUPLED *)OwnState(provider);
    BSTR name = ExWmiText(registration, L"Name");
    EnterCriticalSection(decoupled->Lock);
    if (name != NULL && decoupled->Name == NULL) { decoupled->Name = name; name = NULL; }
    LeaveCriticalSection(decoupled->Lock);
    SysFreeString(name);
    return S_OK_;
}

/*---------------------------------------------------------------------------
  The programs.
---------------------------------------------------------------------------*/
static void DropClient(DECOUPLED *decoupled, LPCWSTR id)
{
    CLIENT *dropped = NULL;
    DWORD index;
    EnterCriticalSection(decoupled->Lock);
    for (index = 0; index < decoupled->ClientCount && dropped == NULL; index++) {
        if (lstrcmpiW(decoupled->Clients[index]->Id, id) != 0) continue;
        dropped = decoupled->Clients[index];
        decoupled->Clients[index] = decoupled->Clients[--decoupled->ClientCount];
    }
    LeaveCriticalSection(decoupled->Lock);
    if (dropped != NULL) ReleaseClient(dropped);
}

/* Those there are now, each held for the caller. */
static DWORD TakeClients(DECOUPLED *decoupled, CLIENT **clients)
{
    DWORD count, known, index;
    EnterCriticalSection(decoupled->Lock);
    known = decoupled->ClientCount;
    for (index = 0; index < known; index++) {
        clients[index] = decoupled->Clients[index];
        HoldClient(clients[index]);
    }
    LeaveCriticalSection(decoupled->Lock);
    /* those that have ended or taken the provider back */
    for (index = 0; index < known; ) {
        if (IsClientRegistered(clients[index])) {
            index++;
            continue;
        }
        DropClient(decoupled, clients[index]->Id);
        ReleaseClient(clients[index]);
        clients[index] = clients[--known];
    }
    /* and the new ones */
    count = AddNewClients(decoupled->Scope, decoupled->Name, clients, known);
    EnterCriticalSection(decoupled->Lock);
    for (index = known; index < count && decoupled->ClientCount < CLIENTS_AT_MOST; index++) {
        DWORD other;
        for (other = 0; other < decoupled->ClientCount && lstrcmpiW(decoupled->Clients[other]->Id, clients[index]->Id) != 0; other++) { }
        if (other < decoupled->ClientCount) continue;           /* another request has found it, too */
        HoldClient(clients[index]);
        decoupled->Clients[decoupled->ClientCount++] = clients[index];
    }
    LeaveCriticalSection(decoupled->Lock);
    return count;
}

/* The other side is not there any more: its process has ended, or the object is
   disconnected. */
static BOOL IsConnectionLost(HRESULT result)
{
    static const DWORD lost[] = {
        0x800706BAUL, 0x800706BEUL, 0x800706BFUL,               /* RPC_S_SERVER_UNAVAILABLE, _CALL_FAILED, _CALL_FAILED_DNE */
        0x80010007UL, 0x80010012UL, 0x80010108UL, 0x800401FDUL  /* RPC_E_SERVER_DIED, _DIED_DNE, _DISCONNECTED, CO_E_OBJNOTCONNECTED */
    };
    DWORD index;
    for (index = 0; index < sizeof(lost) / sizeof(lost[0]); index++) if ((DWORD)result == lost[index]) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  A program's answer: what it finds goes on, its end is waited for.
---------------------------------------------------------------------------*/
typedef struct {
    WBEM_OBJECT_SINK  Sink;
    LONG volatile     References;
    CRITICAL_SECTION_ Lock;
    WBEM_OBJECT_SINK *Answer;                   /* the service's; NULL when nobody waits any more */
    HANDLE            Done;
    HRESULT           Result;
} COLLECTOR;

static HRESULT WINAPI CollectorQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((COLLECTOR *)self)->References);
    return S_OK_;
}

static ULONG WINAPI CollectorAddRef(WBEM_OBJECT_SINK *self) { return (ULONG)InterlockedIncrement(&((COLLECTOR *)self)->References); }

static ULONG WINAPI CollectorRelease(WBEM_OBJECT_SINK *self)
{
    COLLECTOR *collector = (COLLECTOR *)self;
    LONG remaining = InterlockedDecrement(&collector->References);
    if (remaining == 0) {
        CloseHandle(collector->Done);
        DeleteCriticalSection(collector->Lock);
        Give(collector);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI CollectorIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    COLLECTOR *collector = (COLLECTOR *)self;
    WBEM_OBJECT_SINK *answer;
    HRESULT result = S_OK_;
    if (count == 0) return S_OK_;                               /* exwmiprv_answers.c tells why */
    EnterCriticalSection(collector->Lock);
    answer = collector->Answer;
    if (answer != NULL) answer->Methods->AddRef(answer);
    LeaveCriticalSection(collector->Lock);
    if (answer == NULL) return WBEM_E_FAILED_;
    result = answer->Methods->Indicate(answer, count, objects);
    answer->Methods->Release(answer);
    return result;
}

static HRESULT WINAPI CollectorSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    COLLECTOR *collector = (COLLECTOR *)self;
    (void)text; (void)object;
    if (flags != WBEM_STATUS_COMPLETE_) return S_OK_;           /* how far it is */
    collector->Result = result;
    SetEvent(collector->Done);
    return S_OK_;
}

static const WBEM_OBJECT_SINK_METHODS kCollectorMethods = {
    CollectorQueryInterface, CollectorAddRef, CollectorRelease, CollectorIndicate, CollectorSetStatus
};

static COLLECTOR *MakeCollector(WBEM_OBJECT_SINK *answer)
{
    COLLECTOR *collector = (COLLECTOR *)Take(sizeof(*collector));
    if (collector == NULL) return NULL;
    collector->Done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (collector->Done == NULL) {
        Give(collector);
        return NULL;
    }
    InitializeCriticalSection(collector->Lock);
    collector->Sink.Methods = &kCollectorMethods;
    collector->References = 1;
    collector->Answer = answer;
    return collector;
}

/* The program may still have it: it leads nowhere now. */
static void EndCollector(COLLECTOR *collector)
{
    EnterCriticalSection(collector->Lock);
    collector->Answer = NULL;
    LeaveCriticalSection(collector->Lock);
    CoDisconnectObject(collector, 0);
    CollectorRelease(&collector->Sink);
}

/*---------------------------------------------------------------------------
  Requests.
---------------------------------------------------------------------------*/
typedef struct _REQUEST_TO_CLIENTS {
    HRESULT (*Send)(WBEM_SERVICES *services, const struct _REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink);
    BSTR  Name, Text;                           /* a path or a class, a method; a language, a query */
    LONG  Flags;
    PVOID Context, Object;
} REQUEST_TO_CLIENTS;

static HRESULT AskOne(CLIENT *client, const REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink)
{
    REQUEST_TO_CLIENTS itsRequest = *request;
    COLLECTOR *collector;
    TOLD_REQUEST told;
    CLIENT_CALL call;
    HANDLE either[2];
    HRESULT result;
    if (client->Services == NULL) return WBEM_E_NOT_SUPPORTED_;
    result = TellWhoAsks(client, request->Context, &told);
    if (EXWMI_FAILED(result)) return result;
    collector = MakeCollector(sink);
    if (collector == NULL) {
        EndTelling(client, &told);
        return WBEM_E_OUT_OF_MEMORY_;
    }
    itsRequest.Context = told.Context;
    BeginCallTo(client, &call);
    result = request->Send(client->Services, &itsRequest, &collector->Sink);
    EndCallTo(&call);
    EndTelling(client, &told);
    if (EXWMI_SUCCEEDED(result)) {
        either[0] = collector->Done;
        either[1] = client->Process;
        result = WaitForMultipleObjects(2, either, FALSE, INFINITE_) == WAIT_OBJECT_0_ ? collector->Result : RPC_E_DISCONNECTED_;
    }
    EndCollector(collector);
    return result;
}

static HRESULT AskClients(OWN_PROVIDER *provider, BSTR className, const REQUEST_TO_CLIENTS *request, BOOL isForAll, WBEM_OBJECT_SINK *sink)
{
    DECOUPLED *decoupled = (DECOUPLED *)OwnState(provider);
    CLIENT *clients[CLIENTS_AT_MOST];
    HRESULT result = LearnName(provider, className), refusal = S_OK_;
    BOOL isAnswered = FALSE;
    DWORD count, index;
    if (EXWMI_FAILED(result)) return result;
    count = TakeClients(decoupled, clients);
    for (index = 0; index < count; index++) {
        if (isForAll || !isAnswered) {
            result = AskOne(clients[index], request, sink);
            if (IsConnectionLost(result)) DropClient(decoupled, clients[index]->Id);
            else if (isForAll) {
                if (EXWMI_SUCCEEDED(result)) isAnswered = TRUE;
                else refusal = result;
            } else if (result != WBEM_E_NOT_FOUND_ && result != WBEM_E_INVALID_CLASS_) isAnswered = TRUE;
        }
        ReleaseClient(clients[index]);
    }
    if (isForAll) return isAnswered ? S_OK_ : EXWMI_FAILED(refusal) ? refusal : WBEM_S_SOURCE_NOT_AVAILABLE_;
    return isAnswered ? result : WBEM_E_NOT_FOUND_;
}

static HRESULT SendGetObject(WBEM_SERVICES *services, const REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink)
{
    return services->Methods->GetObjectAsync(services, request->Name, request->Flags, request->Context, sink);
}
static HRESULT SendEnumerate(WBEM_SERVICES *services, const REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink)
{
    return services->Methods->CreateInstanceEnumAsync(services, request->Name, request->Flags, request->Context, sink);
}
static HRESULT SendQuery(WBEM_SERVICES *services, const REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink)
{
    return services->Methods->ExecQueryAsync(services, request->Name, request->Text, request->Flags, request->Context, sink);
}
static HRESULT SendPutInstance(WBEM_SERVICES *services, const REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink)
{
    return services->Methods->PutInstanceAsync(services, request->Object, request->Flags, request->Context, sink);
}
static HRESULT SendDeleteInstance(WBEM_SERVICES *services, const REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink)
{
    return services->Methods->DeleteInstanceAsync(services, request->Name, request->Flags, request->Context, sink);
}
static HRESULT SendCallMethod(WBEM_SERVICES *services, const REQUEST_TO_CLIENTS *request, WBEM_OBJECT_SINK *sink)
{
    return services->Methods->ExecMethodAsync(services, request->Name, request->Text, request->Flags, request->Context, request->Object, sink);
}

static HRESULT GetFromClients(OWN_PROVIDER *provider, BSTR path, PVOID context, WBEM_OBJECT_SINK *sink)
{
    REQUEST_TO_CLIENTS request = { SendGetObject, path, NULL, 0, context, NULL };
    return AskClients(provider, ClassOfPath(path), &request, FALSE, sink);
}

static HRESULT EnumerateClients(OWN_PROVIDER *provider, BSTR className, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink)
{
    REQUEST_TO_CLIENTS request = { SendEnumerate, className, NULL, flags, context, NULL };
    return AskClients(provider, SysAllocString(className), &request, TRUE, sink);
}

static HRESULT QueryClients(OWN_PROVIDER *provider, BSTR language, BSTR query, PVOID context, WBEM_OBJECT_SINK *sink)
{
    REQUEST_TO_CLIENTS request = { SendQuery, language, query, 0, context, NULL };
    return AskClients(provider, ClassNameIn(query), &request, TRUE, sink);
}

static HRESULT PutToClients(OWN_PROVIDER *provider, WBEM_OBJECT *instance, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink)
{
    REQUEST_TO_CLIENTS request = { SendPutInstance, NULL, NULL, flags, context, instance };
    return AskClients(provider, ExWmiText(instance, L"__CLASS"), &request, FALSE, sink);
}

static HRESULT DeleteInClients(OWN_PROVIDER *provider, BSTR path, PVOID context, WBEM_OBJECT_SINK *sink)
{
    REQUEST_TO_CLIENTS request = { SendDeleteInstance, path, NULL, 0, context, NULL };
    return AskClients(provider, ClassOfPath(path), &request, FALSE, sink);
}

static HRESULT CallInClients(OWN_PROVIDER *provider, BSTR path, BSTR method, PVOID context, WBEM_OBJECT *input, WBEM_OBJECT_SINK *sink)
{
    REQUEST_TO_CLIENTS request = { SendCallMethod, path, method, 0, context, input };
    return AskClients(provider, ClassOfPath(path), &request, FALSE, sink);
}

/*---------------------------------------------------------------------------
  Events: the service's side of it, and the programs that give them.
---------------------------------------------------------------------------*/
typedef struct _LISTENED_QUERY {                /* what somebody listens for */
    struct _LISTENED_QUERY *Next;
    DWORD Id;                                   /* the service's number for it */
    BSTR  Language, Text;
} LISTENED_QUERY;

typedef struct _TOLD_QUERY { struct _TOLD_QUERY *Next; DWORD Id; } TOLD_QUERY;

typedef struct _EVENT_CLIENT {                  /* a program, and the thread that works with it */
    struct _EVENT_CLIENT *Next;
    LISTENERS  *Listeners;
    CLIENT     *Client;
    HANDLE      Changed;                        /* there is something to tell, or it is over    */
    BOOL        IsOver, HasCaughtUp;
    TOLD_QUERY *Told;                           /* the queries the program knows                */
} EVENT_CLIENT;

/* The way to the service's sink: the programs have this one. */
typedef struct {
    WBEM_OBJECT_SINK Sink;
    LISTENERS       *Listeners;
} EVENT_GATE;

struct _LISTENERS {
    EVENT_GATE        Gate;
    LONG volatile     References;               /* the provider, each program's thread, the gate's holders */
    struct _LISTENERS *Next;                    /* in the host's list                                      */
    CRITICAL_SECTION_ Lock;                     /* for all that follows                                    */
    BSTR              Scope, Provider;
    WBEM_OBJECT_SINK *OfTheService;             /* NULL before ProvideEvents and after the end             */
    LONG              Flags;
    LISTENED_QUERY   *Queries;
    EVENT_CLIENT     *Clients;
    BOOL              IsOver;
};

static CRITICAL_SECTION_ g_listenersLock;       /* for the list */
static LISTENERS *g_listeners;

void PrepareDecoupledProviders(void) { InitializeCriticalSection(g_listenersLock); }

static void ForgetListenedQuery(LISTENED_QUERY *query)
{
    if (query == NULL) return;
    SysFreeString(query->Language);
    SysFreeString(query->Text);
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
    SysFreeString(listeners->Scope);
    SysFreeString(listeners->Provider);
    DeleteCriticalSection(listeners->Lock);
    Give(listeners);
}

static HRESULT WINAPI GateQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((EVENT_GATE *)self)->Listeners->References);
    return S_OK_;
}
static ULONG WINAPI GateAddRef(WBEM_OBJECT_SINK *self)
{
    return (ULONG)InterlockedIncrement(&((EVENT_GATE *)self)->Listeners->References);
}
static ULONG WINAPI GateRelease(WBEM_OBJECT_SINK *self)
{
    ReleaseListeners(((EVENT_GATE *)self)->Listeners);
    return 1;
}

/* The service's sink, held for the caller, or NULL. */
static WBEM_OBJECT_SINK *SinkOfTheService(LISTENERS *listeners)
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
    WBEM_OBJECT_SINK *sink = SinkOfTheService(((EVENT_GATE *)self)->Listeners);
    HRESULT result;
    if (sink == NULL) return RPC_E_DISCONNECTED_;
    result = count == 0 ? S_OK_ : sink->Methods->Indicate(sink, count, events);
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

static const WBEM_OBJECT_SINK_METHODS kGateMethods = { GateQueryInterface, GateAddRef, GateRelease, GateIndicate, GateSetStatus };

/*---------------------------------------------------------------------------
  The thread that works with one program.
---------------------------------------------------------------------------*/
static BOOL IsTold(const EVENT_CLIENT *link, DWORD id)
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

/* The next thing the program does not know yet: a query that has come (its texts are
   the caller's to free) or one that is over (`*text` NULL). FALSE when it knows
   everything: whoever waits for that may go on. */
static BOOL NextToTell(EVENT_CLIENT *link, DWORD *id, BSTR *language, BSTR *text)
{
    LISTENERS *listeners = link->Listeners;
    const LISTENED_QUERY *query;
    TOLD_QUERY **at, *told;
    BOOL isFound = FALSE;
    *language = *text = NULL;
    EnterCriticalSection(listeners->Lock);
    for (at = &link->Told; !isFound && (told = *at) != NULL; ) {
        if (IsListenedFor(listeners, told->Id)) {
            at = &told->Next;
            continue;
        }
        *id = told->Id;
        *at = told->Next;
        Give(told);
        isFound = TRUE;
    }
    for (query = listeners->Queries; !isFound && query != NULL; query = query->Next) {
        if (IsTold(link, query->Id) || (told = (TOLD_QUERY *)Take(sizeof(*told))) == NULL) continue;
        told->Id = *id = query->Id;
        told->Next = link->Told;
        link->Told = told;
        *language = SysAllocString(query->Language);
        *text = SysAllocString(query->Text);
        isFound = TRUE;
    }
    if (!isFound) link->HasCaughtUp = TRUE;
    LeaveCriticalSection(listeners->Lock);
    return isFound;
}

/* An interface of the program's provider, or NULL. */
static PVOID OwnInterfaceOf(CLIENT *client, const EXWMI_GUID *interfaceId)
{
    PVOID object;
    return EXWMI_SUCCEEDED(ClientInterface(client, interfaceId, &object)) ? object : NULL;
}

static DWORD WINAPI WorkWithProgram(PVOID parameter)
{
    EVENT_CLIENT *link = (EVENT_CLIENT *)parameter, **at;
    LISTENERS *listeners = link->Listeners;
    CLIENT *client = link->Client;
    WBEM_EVENT_PROVIDER *events;
    WBEM_QUERY_SINK *queries;
    HANDLE either[2] = { link->Changed, client->Process };
    BOOL isProviding = FALSE;
    CLIENT_CALL call;

    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    events = (WBEM_EVENT_PROVIDER *)OwnInterfaceOf(client, &kIidEventProvider);
    queries = events != NULL ? (WBEM_QUERY_SINK *)OwnInterfaceOf(client, &kIidQuerySink) : NULL;
    while (!link->IsOver) {
        WBEM_OBJECT_SINK *sink = SinkOfTheService(listeners);
        BSTR language, text;
        DWORD id = 0;
        if (sink != NULL && events != NULL && !isProviding) {
            BeginCallTo(client, &call);
            isProviding = EXWMI_SUCCEEDED(events->Methods->ProvideEvents(events, &listeners->Gate.Sink, listeners->Flags));
            EndCallTo(&call);
        }
        if (sink != NULL) sink->Methods->Release(sink);
        while (NextToTell(link, &id, &language, &text)) {
            BeginCallTo(client, &call);
            if (queries != NULL && text != NULL) queries->Methods->NewQuery(queries, id, language, text);
            else if (queries != NULL) queries->Methods->CancelQuery(queries, id);
            EndCallTo(&call);
            SysFreeString(language);
            SysFreeString(text);
        }
        if (WaitForMultipleObjects(2, either, FALSE, INFINITE_) != WAIT_OBJECT_0_) break;       /* the program has ended */
    }
    EnterCriticalSection(listeners->Lock);
    for (at = &listeners->Clients; *at != NULL && *at != link; at = &(*at)->Next) { }
    if (*at != NULL) *at = link->Next;
    LeaveCriticalSection(listeners->Lock);

    BeginCallTo(client, &call);
    if (queries != NULL) queries->Methods->Release(queries);
    if (events != NULL) events->Methods->Release(events);
    EndCallTo(&call);
    if (IsClientGone(client)) ForgetClient(client->Id);
    ReleaseClient(client);
    while (link->Told != NULL) {
        TOLD_QUERY *told = link->Told;
        link->Told = told->Next;
        Give(told);
    }
    CloseHandle(link->Changed);
    Give(link);
    ReleaseListeners(listeners);
    CoUninitialize();
    return 0;
}

/* Everybody has something to learn. With the listeners locked. */
static void WakeAll(LISTENERS *listeners)
{
    EVENT_CLIENT *link;
    for (link = listeners->Clients; link != NULL; link = link->Next) {
        link->HasCaughtUp = FALSE;
        SetEvent(link->Changed);
    }
}

/* Until every program knows everything, but not for ever. */
static void AwaitAll(LISTENERS *listeners)
{
    DWORD waited;
    for (waited = 0; waited < LISTENERS_WAIT_MS; waited += LOOK_AGAIN_MS) {
        const EVENT_CLIENT *link;
        EnterCriticalSection(listeners->Lock);
        for (link = listeners->Clients; link != NULL && link->HasCaughtUp; link = link->Next) { }
        LeaveCriticalSection(listeners->Lock);
        if (link == NULL) return;
        Sleep(LOOK_AGAIN_MS);
    }
}

/* A thread for a program (which this takes over); with the listeners locked. */
static void StartWorkingWith(LISTENERS *listeners, CLIENT *client)
{
    EVENT_CLIENT *link = (EVENT_CLIENT *)Take(sizeof(*link));
    HANDLE thread = NULL;
    if (link != NULL) link->Changed = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (link != NULL && link->Changed != NULL) {
        link->Listeners = listeners;
        link->Client = client;
        InterlockedIncrement(&listeners->References);
        link->Next = listeners->Clients;
        listeners->Clients = link;
        thread = CreateThread(NULL, 0, WorkWithProgram, link, 0, NULL);
        if (thread != NULL) {
            CloseHandle(thread);
            return;
        }
        listeners->Clients = link->Next;
        InterlockedDecrement(&listeners->References);
        CloseHandle(link->Changed);
    }
    if (link != NULL) Give(link);
    ReleaseClient(client);
}

/* The programs that have registered the provider and are not in the list yet. */
static void FindNewPrograms(LISTENERS *listeners)
{
    CLIENT *clients[CLIENTS_AT_MOST];
    EVENT_CLIENT *link;
    DWORD known = 0, count, index;
    EnterCriticalSection(listeners->Lock);
    for (link = listeners->Clients; link != NULL && known < CLIENTS_AT_MOST; link = link->Next) {
        clients[known] = link->Client;
        HoldClient(clients[known++]);
    }
    LeaveCriticalSection(listeners->Lock);
    count = AddNewClients(listeners->Scope, listeners->Provider, clients, known);
    for (index = 0; index < known; index++) ReleaseClient(clients[index]);
    EnterCriticalSection(listeners->Lock);
    for (; index < count; index++) {
        for (link = listeners->Clients; link != NULL && lstrcmpiW(link->Client->Id, clients[index]->Id) != 0; link = link->Next) { }
        if (link != NULL || listeners->IsOver) ReleaseClient(clients[index]);     /* another thread has found it, too */
        else StartWorkingWith(listeners, clients[index]);
    }
    LeaveCriticalSection(listeners->Lock);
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

typedef struct { LPCWSTR Scope, Provider; } REGISTERED_PROVIDER;

static void LetJoin(LISTENERS *listeners, PVOID context)
{
    const REGISTERED_PROVIDER *registered = (const REGISTERED_PROVIDER *)context;
    if (lstrcmpiW(listeners->Scope, registered->Scope) != 0 || lstrcmpiW(listeners->Provider, registered->Provider) != 0) return;
    FindNewPrograms(listeners);
    AwaitAll(listeners);
}

void TellListeners(LPCWSTR scope, LPCWSTR provider)
{
    REGISTERED_PROVIDER registered = { scope, provider };
    WithEachOfThem(LetJoin, &registered);
}

static void LetLeave(LISTENERS *listeners, PVOID context)
{
    EVENT_CLIENT *link;
    EnterCriticalSection(listeners->Lock);
    for (link = listeners->Clients; link != NULL; link = link->Next) {
        if (context != NULL && lstrcmpiW(link->Client->Id, (LPCWSTR)context) != 0) continue;
        link->IsOver = TRUE;
        SetEvent(link->Changed);
    }
    LeaveCriticalSection(listeners->Lock);
}

void TellListenersOfEnd(LPCWSTR clientId) { WithEachOfThem(LetLeave, (PVOID)clientId); }

/*---------------------------------------------------------------------------
  What the service calls an event provider for.
---------------------------------------------------------------------------*/
/* Made at the first call; NULL when the registration's name is not known. */
static LISTENERS *ListenersOf(OWN_PROVIDER *provider)
{
    DECOUPLED *decoupled = (DECOUPLED *)OwnState(provider);
    LISTENERS *made = NULL;
    if (EXWMI_FAILED(LearnName(provider, NULL))) return NULL;
    EnterCriticalSection(decoupled->Lock);
    if (decoupled->Listeners == NULL && (made = (LISTENERS *)Take(sizeof(*made))) != NULL) {
        made->Gate.Sink.Methods = &kGateMethods;
        made->Gate.Listeners = made;
        made->References = 1;                                   /* the provider's */
        InitializeCriticalSection(made->Lock);
        made->Scope = SysAllocString(decoupled->Scope);
        made->Provider = SysAllocString(decoupled->Name);
        if (made->Scope != NULL && made->Provider != NULL) decoupled->Listeners = made;
        else ReleaseListeners(made);
    }
    if (made != NULL && decoupled->Listeners == made) {
        EnterCriticalSection(g_listenersLock);
        made->Next = g_listeners;
        g_listeners = made;
        LeaveCriticalSection(g_listenersLock);
    }
    LeaveCriticalSection(decoupled->Lock);
    return decoupled->Listeners;
}

static HRESULT ProvideEvents(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink, LONG flags)
{
    LISTENERS *listeners = ListenersOf(provider);
    WBEM_OBJECT_SINK *former;
    if (sink == NULL) return WBEM_E_INVALID_PARAMETER_;
    if (listeners == NULL) return WBEM_E_PROVIDER_FAILURE_;
    sink->Methods->AddRef(sink);
    EnterCriticalSection(listeners->Lock);
    former = listeners->OfTheService;
    listeners->OfTheService = sink;
    listeners->Flags = flags;
    WakeAll(listeners);
    LeaveCriticalSection(listeners->Lock);
    if (former != NULL) former->Methods->Release(former);
    FindNewPrograms(listeners);
    AwaitAll(listeners);
    return S_OK_;
}

static HRESULT NewQuery(OWN_PROVIDER *provider, DWORD id, BSTR language, BSTR text)
{
    LISTENERS *listeners = ListenersOf(provider);
    LISTENED_QUERY *query, **at, *replaced = NULL;
    if (language == NULL || text == NULL) return WBEM_E_INVALID_PARAMETER_;
    if (listeners == NULL) return WBEM_E_PROVIDER_FAILURE_;
    query = (LISTENED_QUERY *)Take(sizeof(*query));
    if (query == NULL) return WBEM_E_OUT_OF_MEMORY_;
    query->Id = id;
    query->Language = SysAllocString(language);
    query->Text = SysAllocString(text);
    if (query->Language == NULL || query->Text == NULL) {
        ForgetListenedQuery(query);
        return WBEM_E_OUT_OF_MEMORY_;
    }
    EnterCriticalSection(listeners->Lock);
    for (at = &listeners->Queries; *at != NULL && (*at)->Id != id; at = &(*at)->Next) { }
    if (*at != NULL) {
        replaced = *at;
        *at = replaced->Next;
    }
    query->Next = listeners->Queries;
    listeners->Queries = query;
    WakeAll(listeners);
    LeaveCriticalSection(listeners->Lock);
    ForgetListenedQuery(replaced);
    AwaitAll(listeners);
    return S_OK_;
}

static HRESULT CancelQuery(OWN_PROVIDER *provider, DWORD id)
{
    LISTENERS *listeners = ListenersOf(provider);
    LISTENED_QUERY **at, *query;
    if (listeners == NULL) return WBEM_E_PROVIDER_FAILURE_;
    EnterCriticalSection(listeners->Lock);
    for (at = &listeners->Queries; (query = *at) != NULL && query->Id != id; at = &query->Next) { }
    if (query != NULL) *at = query->Next;
    WakeAll(listeners);
    LeaveCriticalSection(listeners->Lock);
    ForgetListenedQuery(query);
    return S_OK_;
}

/* Nobody listens any more: the service's sink is let go, whatever a program still has. */
static void EndListeners(LISTENERS *listeners)
{
    LISTENERS **at;
    WBEM_OBJECT_SINK *sink;
    EnterCriticalSection(g_listenersLock);
    for (at = &g_listeners; *at != NULL && *at != listeners; at = &(*at)->Next) { }
    if (*at != NULL) *at = listeners->Next;
    LeaveCriticalSection(g_listenersLock);
    EnterCriticalSection(listeners->Lock);
    listeners->IsOver = TRUE;
    sink = listeners->OfTheService;
    listeners->OfTheService = NULL;
    LeaveCriticalSection(listeners->Lock);
    LetLeave(listeners, NULL);
    if (sink != NULL) sink->Methods->Release(sink);
    CoDisconnectObject(&listeners->Gate.Sink, 0);
    ReleaseListeners(listeners);
}

/*---------------------------------------------------------------------------
  The provider (exwmiprv_own.c).
---------------------------------------------------------------------------*/
static void Begin(OWN_PROVIDER *provider) { InitializeCriticalSection(((DECOUPLED *)OwnState(provider))->Lock); }

static void End(OWN_PROVIDER *provider)
{
    DECOUPLED *decoupled = (DECOUPLED *)OwnState(provider);
    if (decoupled->Listeners != NULL) EndListeners(decoupled->Listeners);
    while (decoupled->ClientCount != 0) ReleaseClient(decoupled->Clients[--decoupled->ClientCount]);
    SysFreeString(decoupled->Scope);
    SysFreeString(decoupled->Name);
    DeleteCriticalSection(decoupled->Lock);
}

const OWN_PROVIDER_KIND g_decoupledProvider = {
    .GetObject = GetFromClients, .Enumerate = EnumerateClients, .Query = QueryClients, .PutInstance = PutToClients,
    .DeleteInstance = DeleteInClients, .CallMethod = CallInClients,
    .ProvideEvents = ProvideEvents, .NewQuery = NewQuery, .CancelQuery = CancelQuery, .TakeRegistration = TakeRegistration,
    .StateBytes = sizeof(DECOUPLED), .Begin = Begin, .End = End
};
