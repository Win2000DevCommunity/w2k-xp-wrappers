/*===========================================================================
  exwmiprv_provider.c -- a provider as the WMI service sees it.

  The service gets an object of this file's for each provider. It hands every
  interface of the provider out as it is, but for
      IWbemProviderInit   whose Initialize puts a stand-in in the place of the
                          namespace the provider is given (exwmiprv_namespace.c);
      IWbemServices       for the provider's answers (exwmiprv_answers.c);
      IWbemEventProvider and IWbemEventProviderQuerySink
                          for its events (exwmiprv_events.c);
      IWbemEventProviderSecurity
                          in a program: who listens it does not learn from COM there
                          (modules/exwbem/exwbem_requester.c).

  ExWbem.dll has this file, the answers and the events as well: for a provider that
  runs in a program of its own ("decoupled", modules/exwbem/exwbem_registrar.c),
  where the host is the one that asks. Its GiveNamespace gives such a provider the
  program's own connection.
===========================================================================*/
#include "exwmiprv.h"

static const EXWMI_GUID kIidWbemServices =          EXWMI_IID_WBEM_SERVICES;
static const EXWMI_GUID kIidWbemProviderInit =      EXWMI_IID_PROVIDER_INIT;
static const EXWMI_GUID kIidEventProvider =         EXWMI_IID_EVENT_PROVIDER;
static const EXWMI_GUID kIidEventQuerySink =        EXWMI_IID_EVENT_QUERY_SINK;
static const EXWMI_GUID kIidEventSecurity =         EXWMI_IID_EVENT_SECURITY;

LONG volatile g_providersAlive;

/* The interfaces that have a stand-in: the provider must have the first two
   itself; that for the queries is there for every event provider. */
static PVOID StandInFor(HOSTED_PROVIDER *hosted, const EXWMI_GUID *interfaceId)
{
    if (ExWmiSameGuid(interfaceId, &kIidUnknown)) return &hosted->Identity;
    if (hosted->ProviderInit != NULL && ExWmiSameGuid(interfaceId, &kIidWbemProviderInit)) return &hosted->Init;
    if (hosted->ProviderServices != NULL && ExWmiSameGuid(interfaceId, &kIidWbemServices)) return &hosted->Requests;
    if (hosted->ProviderEvents != NULL && ExWmiSameGuid(interfaceId, &kIidEventProvider)) return &hosted->Events;
    if (hosted->ProviderEvents != NULL && ExWmiSameGuid(interfaceId, &kIidEventQuerySink)) return &hosted->Queries;
    if (hosted->ProviderSecurity != NULL && hosted->MayListen != NULL && ExWmiSameGuid(interfaceId, &kIidEventSecurity)) return &hosted->Security;
    return NULL;
}

static HRESULT WINAPI ProviderQueryInterface(COM_UNKNOWN *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    HOSTED_PROVIDER *hosted = (HOSTED_PROVIDER *)self;
    if (object == NULL) return E_POINTER_;
    *object = StandInFor(hosted, interfaceId);
    if (*object == NULL)
        return hosted->Start != NULL ? E_NOINTERFACE_ : hosted->Provider->Methods->QueryInterface(hosted->Provider, interfaceId, object);
    InterlockedIncrement(&hosted->References);
    return S_OK_;
}

static ULONG WINAPI ProviderAddRef(COM_UNKNOWN *self)
{
    return (ULONG)InterlockedIncrement(&((HOSTED_PROVIDER *)self)->References);
}

static ULONG WINAPI ProviderRelease(COM_UNKNOWN *self)
{
    HOSTED_PROVIDER *hosted = (HOSTED_PROVIDER *)self;
    LONG remaining = InterlockedDecrement(&hosted->References);
    if (remaining == 0) {
        if (hosted->Gone != NULL) hosted->Gone(hosted);
        if (hosted->Namespace != NULL) EndNamespace(hosted->Namespace);     /* no answers for the provider any more */
        if (hosted->ProviderSecurity != NULL) hosted->ProviderSecurity->Methods->Release(hosted->ProviderSecurity);
        if (hosted->ProviderQueries != NULL) hosted->ProviderQueries->Methods->Release(hosted->ProviderQueries);
        if (hosted->ProviderEvents != NULL) hosted->ProviderEvents->Methods->Release(hosted->ProviderEvents);
        if (hosted->ProviderServices != NULL) hosted->ProviderServices->Methods->Release(hosted->ProviderServices);
        if (hosted->ProviderInit != NULL) hosted->ProviderInit->Methods->Release(hosted->ProviderInit);
        hosted->Provider->Methods->Release(hosted->Provider);
        if (hosted->Audience != NULL) ReleaseAudience(hosted->Audience);
        HeapFree(GetProcessHeap(), 0, hosted);
        InterlockedDecrement(&g_providersAlive);
    }
    return (ULONG)remaining;
}

/* IUnknown of each interface that has a stand-in: that of the whole object. */
#define UNKNOWN_OF_INTERFACE(type, field) \
static HRESULT WINAPI field##QueryInterface(type *self, const EXWMI_GUID *interfaceId, PVOID *object) \
{ \
    return ProviderQueryInterface(&HOSTED_OF(field, self)->Identity, interfaceId, object); \
} \
static ULONG WINAPI field##AddRef(type *self) { return ProviderAddRef(&HOSTED_OF(field, self)->Identity); } \
static ULONG WINAPI field##Release(type *self) { return ProviderRelease(&HOSTED_OF(field, self)->Identity); }
UNKNOWN_OF_INTERFACE(PROVIDER_INIT, Init)
UNKNOWN_OF_INTERFACE(WBEM_EVENT_PROVIDER, Events)
UNKNOWN_OF_INTERFACE(WBEM_QUERY_SINK, Queries)
UNKNOWN_OF_INTERFACE(EVENT_SECURITY, Security)

static HRESULT WINAPI InitInitialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                     WBEM_SERVICES *services, PVOID context, INIT_SINK *initSink)
{
    HOSTED_PROVIDER *hosted = HOSTED_OF(Init, self);
    PROVIDER_INIT *init = hosted->ProviderInit;
    HRESULT result;

    if (hosted->Start != NULL) return hosted->Start(hosted, user, flags, namespaceName, locale);
    if (services != NULL && hosted->Namespace == NULL) {        /* else: nothing to stand in for, or started once more */
        result = GiveNamespace(services, hosted->IsInsideWmi, &hosted->Namespace);
        if (EXWMI_FAILED(result)) return result;
        services = hosted->Namespace;
    }
    return init->Methods->Initialize(init, user, flags, namespaceName, locale, services, context, initSink);
}

static HRESULT WINAPI EventsProvideEvents(WBEM_EVENT_PROVIDER *self, WBEM_OBJECT_SINK *sink, LONG flags)
{
    return StartEvents(HOSTED_OF(Events, self), sink, flags);
}

static HRESULT WINAPI QueriesNewQuery(WBEM_QUERY_SINK *self, DWORD id, LPWSTR language, LPWSTR query)
{
    return AddQuery(HOSTED_OF(Queries, self), id, language, query);
}

static HRESULT WINAPI QueriesCancelQuery(WBEM_QUERY_SINK *self, DWORD id)
{
    return RemoveQuery(HOSTED_OF(Queries, self), id);
}

static HRESULT WINAPI SecurityAccessCheck(EVENT_SECURITY *self, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid)
{
    HOSTED_PROVIDER *hosted = HOSTED_OF(Security, self);
    return hosted->MayListen(hosted, language, query, sidBytes, sid);
}

static const COM_UNKNOWN_METHODS kProviderMethods = { ProviderQueryInterface, ProviderAddRef, ProviderRelease };
static const PROVIDER_INIT_METHODS kInitMethods = { InitQueryInterface, InitAddRef, InitRelease, InitInitialize };
static const WBEM_EVENT_PROVIDER_METHODS kEventsMethods = {
    EventsQueryInterface, EventsAddRef, EventsRelease, EventsProvideEvents
};
static const WBEM_QUERY_SINK_METHODS kQueriesMethods = {
    QueriesQueryInterface, QueriesAddRef, QueriesRelease, QueriesNewQuery, QueriesCancelQuery
};
static const EVENT_SECURITY_METHODS kSecurityMethods = {
    SecurityQueryInterface, SecurityAddRef, SecurityRelease, SecurityAccessCheck
};

/* An interface of the provider's own, or NULL when it does not have it. */
static PVOID OwnInterface(COM_UNKNOWN *provider, const EXWMI_GUID *interfaceId)
{
    PVOID object = NULL;
    return EXWMI_FAILED(provider->Methods->QueryInterface(provider, interfaceId, &object)) ? NULL : object;
}

HRESULT WrapProvider(COM_UNKNOWN *provider, const EXWMI_GUID *interfaceId, PVOID *object)
{
    HOSTED_PROVIDER *hosted = (HOSTED_PROVIDER *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*hosted));
    HRESULT result = E_OUTOFMEMORY_;
    *object = NULL;
    if (hosted == NULL) return result;
    hosted->Identity.Methods = &kProviderMethods;
    hosted->Init.Methods = &kInitMethods;
    hosted->Events.Methods = &kEventsMethods;
    hosted->Queries.Methods = &kQueriesMethods;
    hosted->Security.Methods = &kSecurityMethods;
    hosted->Requests.Methods = &g_requestMethods;
    hosted->References = 1;
    hosted->Provider = provider;
    provider->Methods->AddRef(provider);
    hosted->ProviderInit = (PROVIDER_INIT *)OwnInterface(provider, &kIidWbemProviderInit);
    hosted->ProviderServices = (WBEM_SERVICES *)OwnInterface(provider, &kIidWbemServices);
    hosted->ProviderEvents = (WBEM_EVENT_PROVIDER *)OwnInterface(provider, &kIidEventProvider);
    InterlockedIncrement(&g_providersAlive);
    if (hosted->ProviderEvents != NULL) {
        hosted->ProviderQueries = (WBEM_QUERY_SINK *)OwnInterface(provider, &kIidEventQuerySink);
        hosted->ProviderSecurity = (EVENT_SECURITY *)OwnInterface(provider, &kIidEventSecurity);
        hosted->Audience = MakeAudience();
    }
    if (hosted->ProviderEvents == NULL || hosted->Audience != NULL)
        result = ProviderQueryInterface(&hosted->Identity, interfaceId, object);
    ProviderRelease(&hosted->Identity);
    return result;
}
