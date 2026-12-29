/*===========================================================================
  exwmiprv_answers.c -- a provider's answers on their way to the WMI service.

  WHY
  ---
  A provider gets with each request the object to give its answer to, the
  service's sink: Indicate for the objects it has found, SetStatus at the end. A
  provider that has found nothing may leave Indicate out or call it with a count
  of 0; Windows XP's provider of Win32_PnPSignedDriver does the latter and takes
  what Indicate returns for the result of the request.

  WHAT WINDOWS XP DOES (wmiprvse.exe 5.1.2600.5512, read with its symbols)
  ----------------------------------------------------------------------
  Its host hands every provider a sink of its own
  (CCommon_IWbemSyncObjectSink), which puts the objects into a queue: none is
  nothing to do, and a success.

  HOW IT IS DONE HERE
  -------------------
  Without that, the count of 0 reaches the sink's proxy (fastprox.dll). For its
  first answer that one sends one object ahead, to learn whether the other side
  understands its packets -- also when there is none: it takes what stands in the
  memory behind the empty list for an object, and the request ends with
  WBEM_E_INVALID_PARAMETER, or worse. So the host hands out a sink of its own, too:
  everything goes on to the service's, but for an answer without objects, which is
  a success at once.

  For that, the service gets a stand-in for the provider's IWbemServices, as it
  gets one for its events (exwmiprv_events.c): each method calls the provider's,
  and those that take a sink give it ours.
===========================================================================*/
#include "exwmiprv.h"

static const EXWMI_GUID kIidObjectSink = EXWMI_IID_WBEM_OBJECT_SINK;

/*---------------------------------------------------------------------------
  The sink a provider gets for one request.
---------------------------------------------------------------------------*/
typedef struct {
    WBEM_OBJECT_SINK  Sink;                     /* what the provider calls */
    LONG volatile     References;
    WBEM_OBJECT_SINK *OfTheService;
} ANSWER;

static HRESULT WINAPI AnswerQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((ANSWER *)self)->References);
    return S_OK_;
}

static ULONG WINAPI AnswerAddRef(WBEM_OBJECT_SINK *self)
{
    return (ULONG)InterlockedIncrement(&((ANSWER *)self)->References);
}

static ULONG WINAPI AnswerRelease(WBEM_OBJECT_SINK *self)
{
    ANSWER *answer = (ANSWER *)self;
    LONG remaining = InterlockedDecrement(&answer->References);
    if (remaining == 0) {
        answer->OfTheService->Methods->Release(answer->OfTheService);
        HeapFree(GetProcessHeap(), 0, answer);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI AnswerIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    WBEM_OBJECT_SINK *sink = ((ANSWER *)self)->OfTheService;
    return count == 0 ? S_OK_ : sink->Methods->Indicate(sink, count, objects);
}

static HRESULT WINAPI AnswerSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    WBEM_OBJECT_SINK *sink = ((ANSWER *)self)->OfTheService;
    return sink->Methods->SetStatus(sink, flags, result, text, object);
}

static const WBEM_OBJECT_SINK_METHODS kAnswerMethods = {
    AnswerQueryInterface, AnswerAddRef, AnswerRelease, AnswerIndicate, AnswerSetStatus
};

/* A sink for the provider in front of the service's; the caller's to release. */
static WBEM_OBJECT_SINK *AnswerTo(PVOID sinkOfTheService)
{
    ANSWER *answer = (ANSWER *)HeapAlloc(GetProcessHeap(), 0, sizeof(*answer));
    if (answer == NULL) return NULL;
    answer->Sink.Methods = &kAnswerMethods;
    answer->References = 1;
    answer->OfTheService = (WBEM_OBJECT_SINK *)sinkOfTheService;
    answer->OfTheService->Methods->AddRef(answer->OfTheService);
    return &answer->Sink;
}

/*---------------------------------------------------------------------------
  The provider's IWbemServices as the service sees it.
---------------------------------------------------------------------------*/
static HRESULT WINAPI RequestsQueryInterface(WBEM_SERVICES *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *identity = &HOSTED_OF(Requests, self)->Identity;
    return identity->Methods->QueryInterface(identity, interfaceId, object);
}

static ULONG WINAPI RequestsAddRef(WBEM_SERVICES *self)
{
    COM_UNKNOWN *identity = &HOSTED_OF(Requests, self)->Identity;
    return identity->Methods->AddRef(identity);
}

static ULONG WINAPI RequestsRelease(WBEM_SERVICES *self)
{
    COM_UNKNOWN *identity = &HOSTED_OF(Requests, self)->Identity;
    return identity->Methods->Release(identity);
}

/* What stands around a request in a program with a provider of its own. */
static HRESULT BeginRequest(const HOSTED_PROVIDER *hosted, PVOID context, PVOID *state)
{
    *state = NULL;
    return hosted->Before != NULL ? hosted->Before(context, state) : S_OK_;
}

static void EndRequest(const HOSTED_PROVIDER *hosted, PVOID state) { if (hosted->After != NULL) hosted->After(state); }

/* A method that is no request: the provider's. `parameters` declares them, and
   `arguments` passes them on. */
#define PASS_ON(method, parameters, arguments) \
static HRESULT WINAPI Requests##method parameters \
{ \
    WBEM_SERVICES *provider = HOSTED_OF(Requests, self)->ProviderServices; \
    return provider->Methods->method arguments; \
}
/* A request without a sink. */
#define REQUEST(method, parameters, arguments) \
static HRESULT WINAPI Requests##method parameters \
{ \
    HOSTED_PROVIDER *hosted = HOSTED_OF(Requests, self); \
    WBEM_SERVICES *provider = hosted->ProviderServices; \
    PVOID state; \
    HRESULT result = BeginRequest(hosted, context, &state); \
    if (EXWMI_FAILED(result)) return result; \
    result = provider->Methods->method arguments; \
    EndRequest(hosted, state); \
    return result; \
}
/* One whose answer goes to `sink`. */
#define REQUEST_WITH_SINK(method, parameters, arguments) \
static HRESULT WINAPI Requests##method parameters \
{ \
    HOSTED_PROVIDER *hosted = HOSTED_OF(Requests, self); \
    WBEM_SERVICES *provider = hosted->ProviderServices; \
    WBEM_OBJECT_SINK *answer = NULL; \
    PVOID state; \
    HRESULT result; \
    if (sink != NULL && (answer = AnswerTo(sink)) == NULL) return WBEM_E_OUT_OF_MEMORY_; \
    result = BeginRequest(hosted, context, &state); \
    if (EXWMI_SUCCEEDED(result)) { \
        result = provider->Methods->method arguments; \
        EndRequest(hosted, state); \
    } \
    if (answer != NULL) answer->Methods->Release(answer); \
    return result; \
}
REQUEST(OpenNamespace, (WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult),
        (provider, name, flags, context, opened, callResult))
PASS_ON(CancelAsyncCall, (WBEM_SERVICES *self, PVOID sink), (provider, sink))
PASS_ON(QueryObjectSink, (WBEM_SERVICES *self, LONG flags, PVOID *sink), (provider, flags, sink))
REQUEST(GetObject, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult),
        (provider, path, flags, context, object, callResult))
REQUEST_WITH_SINK(GetObjectAsync, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink),
                  (provider, path, flags, context, answer))
REQUEST(PutClass, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID *callResult),
        (provider, object, flags, context, callResult))
REQUEST_WITH_SINK(PutClassAsync, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID sink),
                  (provider, object, flags, context, answer))
REQUEST(DeleteClass, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *callResult),
        (provider, className, flags, context, callResult))
REQUEST_WITH_SINK(DeleteClassAsync, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink),
                  (provider, className, flags, context, answer))
REQUEST(CreateClassEnum, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID *enumerator),
        (provider, superclass, flags, context, enumerator))
REQUEST_WITH_SINK(CreateClassEnumAsync, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID sink),
                  (provider, superclass, flags, context, answer))
REQUEST(PutInstance, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID *callResult),
        (provider, instance, flags, context, callResult))
REQUEST_WITH_SINK(PutInstanceAsync, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID sink),
                  (provider, instance, flags, context, answer))
REQUEST(DeleteInstance, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *callResult),
        (provider, path, flags, context, callResult))
REQUEST_WITH_SINK(DeleteInstanceAsync, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink),
                  (provider, path, flags, context, answer))
REQUEST(CreateInstanceEnum, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *enumerator),
        (provider, className, flags, context, enumerator))
REQUEST_WITH_SINK(CreateInstanceEnumAsync, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink),
                  (provider, className, flags, context, answer))
REQUEST(ExecQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator),
        (provider, language, query, flags, context, enumerator))
REQUEST_WITH_SINK(ExecQueryAsync, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink),
                  (provider, language, query, flags, context, answer))
REQUEST(ExecNotificationQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator),
        (provider, language, query, flags, context, enumerator))
REQUEST_WITH_SINK(ExecNotificationQueryAsync, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink),
                  (provider, language, query, flags, context, answer))
REQUEST(ExecMethod, (WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output, PVOID *callResult),
        (provider, path, method, flags, context, input, output, callResult))
REQUEST_WITH_SINK(ExecMethodAsync, (WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID sink),
                  (provider, path, method, flags, context, input, answer))

const WBEM_SERVICES_METHODS g_requestMethods = {
    RequestsQueryInterface, RequestsAddRef, RequestsRelease,
    RequestsOpenNamespace, RequestsCancelAsyncCall, RequestsQueryObjectSink,
    RequestsGetObject, RequestsGetObjectAsync,
    RequestsPutClass, RequestsPutClassAsync, RequestsDeleteClass, RequestsDeleteClassAsync,
    RequestsCreateClassEnum, RequestsCreateClassEnumAsync,
    RequestsPutInstance, RequestsPutInstanceAsync, RequestsDeleteInstance, RequestsDeleteInstanceAsync,
    RequestsCreateInstanceEnum, RequestsCreateInstanceEnumAsync,
    RequestsExecQuery, RequestsExecQueryAsync, RequestsExecNotificationQuery, RequestsExecNotificationQueryAsync,
    RequestsExecMethod, RequestsExecMethodAsync
};
