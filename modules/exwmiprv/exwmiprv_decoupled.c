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
      * A program that does not answer any more is taken off.
  Its events are the matter of exwmiprv_listeners.c, and who may have them that of
  exwmiprv_admission.c.

  HOW IT IS DONE HERE
  -------------------
  The same in the host. A request waits for the program's answer or its end, as it does
  for every provider.
  Which provider is it? Windows 2000's service tells an object of a class only the
  namespace it works for; an event provider it also gives its registration
  (IWbemProviderIdentity). For the others the first request says it: it names a class,
  and the class's qualifier "provider" is the name of the registration.
===========================================================================*/
#include "exwmiprv_listeners.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL all, DWORD milliseconds);
__declspec(dllimport) HRESULT WINAPI CoDisconnectObject(PVOID object, DWORD reserved);

#define WAIT_OBJECT_0_                  0u
#define INFINITE_                       0xFFFFFFFFUL
#define WBEM_STATUS_COMPLETE_           0               /* IWbemObjectSink::SetStatus: the last call */

static const EXWMI_GUID kIidObjectSink =    EXWMI_IID_WBEM_OBJECT_SINK;

typedef struct {
    CRITICAL_SECTION_ Lock;                     /* for the clients                                      */
    BSTR              Name;                     /* the registration's (__Win32Provider), once known ... */
    BSTR              Scope;                    /* ... and its namespace                                */
    WBEM_OBJECT      *Registration;             /* an event provider's: the service gives it            */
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
    if (decoupled->Registration == NULL) {
        registration->Methods->AddRef(registration);
        decoupled->Registration = registration;
    }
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
        if (!ExWmiSameName(decoupled->Clients[index]->Id, id)) continue;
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
        for (other = 0; other < decoupled->ClientCount && !ExWmiSameName(decoupled->Clients[other]->Id, clients[index]->Id); other++) { }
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
  Events: exwmiprv_listeners.c.
---------------------------------------------------------------------------*/
/* Made at the first call; NULL when the registration's name is not known. */
static LISTENERS *ListenersOf(OWN_PROVIDER *provider)
{
    DECOUPLED *decoupled = (DECOUPLED *)OwnState(provider);
    if (EXWMI_FAILED(LearnName(provider, NULL))) return NULL;
    EnterCriticalSection(decoupled->Lock);
    if (decoupled->Listeners == NULL)
        decoupled->Listeners = MakeListeners(decoupled->Scope, decoupled->Name, decoupled->Registration, provider->Namespace);
    LeaveCriticalSection(decoupled->Lock);
    return decoupled->Listeners;
}

static HRESULT ProvideEvents(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink, LONG flags)
{
    LISTENERS *listeners = ListenersOf(provider);
    if (sink == NULL) return WBEM_E_INVALID_PARAMETER_;
    return listeners != NULL ? ListenersTakeSink(listeners, sink, flags) : WBEM_E_PROVIDER_FAILURE_;
}

static HRESULT AskWhetherHeMay(OWN_PROVIDER *provider, LPCWSTR language, LPCWSTR text, LONG sidBytes, const BYTE *sid)
{
    LISTENERS *listeners = ListenersOf(provider);
    return listeners != NULL ? MayListen(listeners, language, text, sidBytes, sid) : WBEM_E_PROVIDER_FAILURE_;
}

static HRESULT NewQuery(OWN_PROVIDER *provider, DWORD id, BSTR language, BSTR text)
{
    LISTENERS *listeners = ListenersOf(provider);
    if (language == NULL || text == NULL) return WBEM_E_INVALID_PARAMETER_;
    return listeners != NULL ? ListenersAddQuery(listeners, id, language, text) : WBEM_E_PROVIDER_FAILURE_;
}

static HRESULT CancelQuery(OWN_PROVIDER *provider, DWORD id)
{
    LISTENERS *listeners = ListenersOf(provider);
    return listeners != NULL ? ListenersRemoveQuery(listeners, id) : WBEM_E_PROVIDER_FAILURE_;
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
    if (decoupled->Registration != NULL) decoupled->Registration->Methods->Release(decoupled->Registration);
    SysFreeString(decoupled->Scope);
    SysFreeString(decoupled->Name);
    DeleteCriticalSection(decoupled->Lock);
}

const OWN_PROVIDER_KIND g_decoupledProvider = {
    .GetObject = GetFromClients, .Enumerate = EnumerateClients, .Query = QueryClients, .PutInstance = PutToClients,
    .DeleteInstance = DeleteInClients, .CallMethod = CallInClients,
    .ProvideEvents = ProvideEvents, .NewQuery = NewQuery, .CancelQuery = CancelQuery, .MayListen = AskWhetherHeMay,
    .TakeRegistration = TakeRegistration,
    .StateBytes = sizeof(DECOUPLED), .Begin = Begin, .End = End
};
