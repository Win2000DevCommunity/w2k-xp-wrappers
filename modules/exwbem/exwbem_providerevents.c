/*===========================================================================
  exwbem_providerevents.c -- what happens to a provider, as Windows XP's events
                             (Msft_WmiProvider_OperationEvent; exwbem_selfevents.c takes
                             them to who listens).

  THE LOADING
      ...ComServerLoadOperationEvent, ...InitializationOperationEvent, ...LoadOperationEvent:
      COM has the class, the provider has been started, it is ready; each with a
      ...FailureEvent. (Windows XP's own service looks for the first one's failure under a
      name its class does not have, and so nobody has ever seen it there.)
      ...UnLoadOperationEvent: the service has let it go.

  THE REQUESTS
      ...GetObjectAsyncEvent_Pre and ..._Post, and so on for thirteen kinds: before the
      request goes to the provider, and after its end. The end of a request with a sink is
      SetStatus, and that can come from any thread, long after the call; so, while somebody
      listens, the provider gets a sink of this file's, which passes everything on.

  As on Windows XP, HostingSpecification and HostingGroup have no value in the events.

  THE CONSUMERS
      Events of the event system about the providers of permanent consumers
      (MSFT_WmiConsumerProviderEvent): one is loaded for the first of its consumers, and it
      makes for each what takes the events. As on Windows XP nobody is told that this is
      let go when its consumer is not there any more. (Windows XP's event system has events
      of its own about providers of events, too, but not their classes: nobody can get them.)
===========================================================================*/
#include "exwbem_providers.h"

#define WBEM_STATUS_COMPLETE_           0

static const EXWMI_GUID kIidObjectSink = EXWMI_IID_WBEM_OBJECT_SINK;

/*---------------------------------------------------------------------------
  The loading.
---------------------------------------------------------------------------*/
/* Whom an event is about; NULL: not there. */
typedef struct { LPCWSTR NamespaceName, Name, User, Locale; const EXWMI_GUID *ClassId; } EVENT_PROVIDER;

static EVENT_PROVIDER AboutLoaded(const LOADED_PROVIDER *provider)
{
    EVENT_PROVIDER about = { provider->NamespaceName, provider->Name, provider->User, provider->Locale, &provider->ClassId };
    return about;
}

static SELF_EVENT *BeginProviderEvent(LPCWSTR className, const EVENT_PROVIDER *about)
{
    SELF_EVENT *event = ExwbemBeginEvent(className);
    ExwbemPutText(event, L"Namespace", about->NamespaceName);
    ExwbemPutText(event, L"Provider", about->Name);
    ExwbemPutText(event, L"User", about->User);
    ExwbemPutText(event, L"Locale", about->Locale);
    return event;
}

static SELF_EVENT *BeginConsumerEvent(LPCWSTR className, const LOADED_PROVIDER *provider, const PERMANENT_CONSUMER *consumer)
{
    SELF_EVENT *event = ExwbemBeginEvent(className);
    ExwbemPutNamespace(event, consumer->NamespaceName);
    ExwbemPutText(event, L"ProviderName", provider->Name);
    ExwbemPutText(event, L"Machine", consumer->Machine);
    return event;
}

void ExwbemTellOfConsumers(const LOADED_PROVIDER *provider, BOOL isLoaded)
{
    ExwbemGiveEvent(BeginConsumerEvent(isLoaded ? L"MSFT_WmiConsumerProviderLoaded" : L"MSFT_WmiConsumerProviderUnloaded", provider,
                                       &provider->Consumer));
}

void ExwbemTellOfConsumersSink(const LOADED_PROVIDER *provider, const PERMANENT_CONSUMER *consumer, BOOL isLoaded)
{
    SELF_EVENT *event = BeginConsumerEvent(isLoaded ? L"MSFT_WmiConsumerProviderSinkLoaded" : L"MSFT_WmiConsumerProviderSinkUnloaded", provider,
                                           consumer);
    ExwbemPutText(event, L"Consumer", consumer->Path);
    ExwbemGiveEventWith(event, consumer->NamespaceName, isLoaded ? NULL : consumer->PathThere);
}

/* What COM knows of the class. */
static void PutServer(SELF_EVENT *event, const SERVER *server)
{
    ExwbemPutText(event, L"Clsid", server->ClassText);
    ExwbemPutText(event, L"ServerName", server->Name != NULL ? server->Name : L"");
    ExwbemPutTruth(event, L"InProcServer", server->Module != NULL);
    ExwbemPutTruth(event, L"LocalServer", server->Program != NULL);
    ExwbemPutText(event, L"InProcServerPath", server->Module);
    ExwbemPutText(event, L"LocalServerPath", server->Program);
}

/* One of the two events that say what COM knows; with an error it is about a failure. */
static void TellWithServer(LPCWSTR className, const EVENT_PROVIDER *about, BOOL hasThreads, HRESULT result)
{
    SELF_EVENT *event = BeginProviderEvent(className, about);
    SERVER server;
    if (event == NULL) return;
    ExwbemFindServer(about->ClassId, &server);
    PutServer(event, &server);
    if (hasThreads) {
        ExwbemPutNumber(event, L"ThreadingModel", server.ThreadingModel);
        ExwbemPutNumber(event, L"Synchronisation", 0);  /* "Ignored": COM+ has nothing to do with it */
    }
    if (EXWMI_FAILED(result)) ExwbemPutNumber(event, L"ResultCode", (DWORD)result);
    ExwbemForgetServer(&server);
    ExwbemGiveEvent(event);
}

void ExwbemTellOfFailedClass(const EXWMI_GUID *classId, LPCWSTR namespaceName, LPCWSTR name, HRESULT result)
{
    const EVENT_PROVIDER about = { namespaceName, name, NULL, NULL, classId };
    TellWithServer(L"Msft_WmiProvider_ComServerLoadOperationFailureEvent", &about, FALSE, result);
    TellWithServer(L"Msft_WmiProvider_LoadOperationFailureEvent", &about, TRUE, result);
}

void ExwbemTellOfStart(const LOADED_PROVIDER *provider, HRESULT result)
{
    const EVENT_PROVIDER about = AboutLoaded(provider);
    BOOL isStarted = EXWMI_SUCCEEDED(result);
    SELF_EVENT *event;
    TellWithServer(L"Msft_WmiProvider_ComServerLoadOperationEvent", &about, FALSE, S_OK_);
    event = BeginProviderEvent(isStarted ? L"Msft_WmiProvider_InitializationOperationEvent" : L"Msft_WmiProvider_InitializationOperationFailureEvent",
                               &about);
    if (!isStarted) ExwbemPutNumber(event, L"ResultCode", (DWORD)result);
    ExwbemGiveEvent(event);
    TellWithServer(isStarted ? L"Msft_WmiProvider_LoadOperationEvent" : L"Msft_WmiProvider_LoadOperationFailureEvent", &about, TRUE, result);
}

void ExwbemTellOfEnd(const LOADED_PROVIDER *provider)
{
    const EVENT_PROVIDER about = AboutLoaded(provider);
    ExwbemGiveEvent(BeginProviderEvent(L"Msft_WmiProvider_UnLoadOperationEvent", &about));
}

/*---------------------------------------------------------------------------
  The requests.
---------------------------------------------------------------------------*/
/* What the two events of a kind are called, and which of its details have which property.
   `Result`: where the provider's answer goes. */
static const struct { LPCWSTR Before, After, First, Second, Object; BOOL HasFlags, HasQueryId, HasSid; LPCWSTR Result; } kRequests[REQUEST_KINDS] = {
#define EVENTS_OF(name) L"Msft_WmiProvider_" name L"_Pre", L"Msft_WmiProvider_" name L"_Post"
    [REQUEST_GET_OBJECT] =          { EVENTS_OF(L"GetObjectAsyncEvent"),          L"ObjectPath",     NULL,           NULL, TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_PUT_CLASS] =           { EVENTS_OF(L"PutClassAsyncEvent"),           NULL,              NULL,           L"ClassObject", TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_DELETE_CLASS] =        { EVENTS_OF(L"DeleteClassAsyncEvent"),        L"ClassName",      NULL,           NULL, TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_ENUMERATE_CLASSES] =   { EVENTS_OF(L"CreateClassEnumAsyncEvent"),    L"SuperclassName", NULL,           NULL, TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_PUT_INSTANCE] =        { EVENTS_OF(L"PutInstanceAsyncEvent"),        NULL,              NULL,           L"InstanceObject", TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_DELETE_INSTANCE] =     { EVENTS_OF(L"DeleteInstanceAsyncEvent"),     L"ObjectPath",     NULL,           NULL, TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_ENUMERATE_INSTANCES] = { EVENTS_OF(L"CreateInstanceEnumAsyncEvent"), L"ClassName",      NULL,           NULL, TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_QUERY] =               { EVENTS_OF(L"ExecQueryAsyncEvent"),          L"QueryLanguage",  L"Query",       NULL, TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_CALL_METHOD] =         { EVENTS_OF(L"ExecMethodAsyncEvent"),         L"ObjectPath",     L"MethodName",  L"InputParameters", TRUE, FALSE, FALSE, L"ResultCode" },
    [REQUEST_NEW_QUERY] =           { EVENTS_OF(L"NewQuery"),                     L"QueryLanguage",  L"Query",       NULL, FALSE, TRUE, FALSE, L"Result" },
    [REQUEST_CANCEL_QUERY] =        { EVENTS_OF(L"CancelQuery"),                  NULL,              NULL,           NULL, FALSE, TRUE, FALSE, L"Result" },
    [REQUEST_ACCESS_CHECK] =        { EVENTS_OF(L"AccessCheck"),                  L"QueryLanguage",  L"Query",       NULL, FALSE, FALSE, TRUE, L"Result" },
    [REQUEST_PROVIDE_EVENTS] =      { EVENTS_OF(L"ProvideEvents"),                NULL,              NULL,           NULL, TRUE, FALSE, FALSE, L"Result" },
#undef EVENTS_OF
};

/* A request somebody wants to know the end of. With a sink it is an object in front of the
   service's own, for as long as the provider needs it. */
struct _WATCHED_REQUEST {
    WBEM_OBJECT_SINK      Sink;
    LONG volatile         References;
    WBEM_OBJECT_SINK     *ServicesSink;                 /* NULL: the request has none */
    LPCWSTR               ResultsProperty;
    SELF_EVENT * volatile After;                        /* the event of its end, until it is given; NULL: nobody wants it */
    struct _WATCHED_REQUEST *Next;
};
static CRITICAL_SECTION_ g_lock;
static WATCHED_REQUEST *g_requests;                        /* those with a sink */

void ExwbemPrepareProviderEvents(void) { InitializeCriticalSection(&g_lock); }

static SELF_EVENT *BeginRequestEvent(LPCWSTR className, const LOADED_PROVIDER *provider, REQUEST_KIND kind, const REQUEST_DETAILS *details)
{
    const EVENT_PROVIDER about = AboutLoaded(provider);
    SELF_EVENT *event = BeginProviderEvent(className, &about);
    if (event == NULL) return NULL;
    if (kRequests[kind].First != NULL)  ExwbemPutText(event, kRequests[kind].First, details->First);
    if (kRequests[kind].Second != NULL) ExwbemPutText(event, kRequests[kind].Second, details->Second);
    if (kRequests[kind].Object != NULL) ExwbemPutObject(event, kRequests[kind].Object, details->Object);
    if (kRequests[kind].HasFlags)       ExwbemPutNumber(event, L"Flags", (DWORD)details->Flags);
    if (kRequests[kind].HasQueryId)     ExwbemPutNumber(event, L"QueryId", details->QueryId);
    if (kRequests[kind].HasSid)         ExwbemPutBytes(event, L"Sid", details->Sid, details->SidBytes);
    return event;
}

/* Once for each request. */
static void TellOfRequestsEnd(WATCHED_REQUEST *request, HRESULT result, LPCWSTR text, WBEM_OBJECT *object)
{
    SELF_EVENT *event = (SELF_EVENT *)(ULONG_PTR)InterlockedExchange((LONG volatile *)&request->After, 0);
    if (event == NULL) return;
    ExwbemPutNumber(event, request->ResultsProperty, (DWORD)result);
    ExwbemPutText(event, L"StringParameter", text);
    ExwbemPutObject(event, L"ObjectParameter", object);
    ExwbemGiveEvent(event);
}

static ULONG WINAPI SinkAddRef(WBEM_OBJECT_SINK *self) { return (ULONG)InterlockedIncrement(&((WATCHED_REQUEST *)self)->References); }

static ULONG WINAPI SinkRelease(WBEM_OBJECT_SINK *self)
{
    WATCHED_REQUEST *request = (WATCHED_REQUEST *)self, **place;
    LONG remaining;
    EnterCriticalSection(&g_lock);
    remaining = InterlockedDecrement(&request->References);
    if (remaining == 0) {
        for (place = &g_requests; *place != NULL && *place != request; ) place = &(*place)->Next;
        if (*place != NULL) *place = request->Next;
    }
    LeaveCriticalSection(&g_lock);
    if (remaining != 0) return (ULONG)remaining;
    ExwbemForgetEvent(request->After);                  /* the provider has let go of the sink without a word */
    if (request->ServicesSink != NULL) request->ServicesSink->Methods->Release(request->ServicesSink);
    ExwbemFree(request);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

static HRESULT WINAPI SinkQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    SinkAddRef(self);
    return S_OK_;
}

static HRESULT WINAPI SinkIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    WBEM_OBJECT_SINK *servicesSink = ((WATCHED_REQUEST *)self)->ServicesSink;
    return servicesSink->Methods->Indicate(servicesSink, count, objects);
}

static HRESULT WINAPI SinkSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT status, BSTR text, WBEM_OBJECT *object)
{
    WBEM_OBJECT_SINK *servicesSink = ((WATCHED_REQUEST *)self)->ServicesSink;
    HRESULT result = servicesSink->Methods->SetStatus(servicesSink, flags, status, text, object);
    if (flags == WBEM_STATUS_COMPLETE_) TellOfRequestsEnd((WATCHED_REQUEST *)self, status, text, object);
    return result;
}

static const WBEM_OBJECT_SINK_METHODS kSinkMethods = { SinkQueryInterface, SinkAddRef, SinkRelease, SinkIndicate, SinkSetStatus };

WATCHED_REQUEST *ExwbemTellOfRequest(const LOADED_PROVIDER *provider, REQUEST_KIND kind, const REQUEST_DETAILS *details, PVOID *sink)
{
    WATCHED_REQUEST *request;
    ExwbemGiveEvent(BeginRequestEvent(kRequests[kind].Before, provider, kind, details));
    if (!ExwbemIsEventWanted(kRequests[kind].After)) return NULL;
    request = (WATCHED_REQUEST *)ExwbemAllocateEmpty(sizeof(*request));
    if (request == NULL) return NULL;
    request->Sink.Methods = &kSinkMethods;
    request->References = 1;
    request->ResultsProperty = kRequests[kind].Result;
    request->After = BeginRequestEvent(kRequests[kind].After, provider, kind, details);
    InterlockedIncrement(&g_liveObjects);
    if (sink == NULL || *sink == NULL) return request;
    request->ServicesSink = (WBEM_OBJECT_SINK *)*sink;
    request->ServicesSink->Methods->AddRef(request->ServicesSink);
    EnterCriticalSection(&g_lock);
    request->Next = g_requests;
    g_requests = request;
    LeaveCriticalSection(&g_lock);
    *sink = &request->Sink;
    return request;
}

void ExwbemRequestHasComeBack(WATCHED_REQUEST *request, HRESULT result)
{
    /* A provider that refuses a request need not say so to its sink. */
    if (request->ServicesSink == NULL || EXWMI_FAILED(result)) TellOfRequestsEnd(request, result, NULL, NULL);
    SinkRelease(&request->Sink);
}

PVOID ExwbemFindToldSink(PVOID servicesSink)
{
    WATCHED_REQUEST *request;
    EnterCriticalSection(&g_lock);
    for (request = g_requests; request != NULL && request->ServicesSink != servicesSink; ) request = request->Next;
    if (request != NULL) InterlockedIncrement(&request->References);
    LeaveCriticalSection(&g_lock);
    return request != NULL ? &request->Sink : NULL;
}
