/*===========================================================================
  exwmiprv_own.c -- the providers this program has itself, as COM objects.

  A provider of the host's own says in a table (OWN_PROVIDER_KIND) which requests
  it answers, each with a routine that finishes its work before it returns; this
  file is all that the WMI service wants of it besides: its start, the interfaces,
  the end of every request (SetStatus with what the routine returns), and the
  refusal of what is not in the table. The classes they are made from are in
  exwmiprv_ownclasses.c.

  XPWMIC.EXE (test/) has this file, too: for the provider of its own with which it
  tests those of programs.
===========================================================================*/
#include "exwmiprv.h"

#define WBEM_S_INITIALIZED_             0L              /* for IWbemProviderInitSink::SetStatus */

static const EXWMI_GUID kIidProviderInit =     EXWMI_IID_PROVIDER_INIT;
static const EXWMI_GUID kIidServices =         EXWMI_IID_WBEM_SERVICES;
static const EXWMI_GUID kIidEventProvider =    EXWMI_IID_EVENT_PROVIDER;
static const EXWMI_GUID kIidQuerySink =        EXWMI_IID_EVENT_QUERY_SINK;
static const EXWMI_GUID kIidEventSecurity =    EXWMI_IID_EVENT_SECURITY;
static const EXWMI_GUID kIidProviderIdentity = EXWMI_IID_PROVIDER_IDENTITY;

#define OWN_OF(field, self) ((OWN_PROVIDER *)((BYTE *)(self) - __builtin_offsetof(OWN_PROVIDER, field)))

/*---------------------------------------------------------------------------
  The object: several interfaces, one count.
---------------------------------------------------------------------------*/
static HRESULT Interface(OWN_PROVIDER *provider, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidProviderInit)) *object = &provider->Init;
    else if (ExWmiSameGuid(interfaceId, &kIidServices)) *object = &provider->Requests;
    else if (provider->Kind->ProvideEvents != NULL && ExWmiSameGuid(interfaceId, &kIidEventProvider)) *object = &provider->Events;
    else if (provider->Kind->ProvideEvents != NULL && ExWmiSameGuid(interfaceId, &kIidQuerySink)) *object = &provider->Queries;
    else if (provider->Kind->MayListen != NULL && ExWmiSameGuid(interfaceId, &kIidEventSecurity)) *object = &provider->Security;
    else if (provider->Kind->TakeRegistration != NULL && ExWmiSameGuid(interfaceId, &kIidProviderIdentity)) *object = &provider->Identity;
    else return E_NOINTERFACE_;
    InterlockedIncrement(&provider->References);
    return S_OK_;
}

static ULONG LetGo(OWN_PROVIDER *provider)
{
    LONG remaining = InterlockedDecrement(&provider->References);
    if (remaining == 0) {
        if (provider->Kind->End != NULL) provider->Kind->End(provider);
        if (provider->Namespace != NULL) provider->Namespace->Methods->Release(provider->Namespace);
        SysFreeString(provider->NamespaceName);
        HeapFree(GetProcessHeap(), 0, provider);
    }
    return (ULONG)remaining;
}

#define UNKNOWN_OF_INTERFACE(type, field) \
static HRESULT WINAPI field##QueryInterface(type *self, const EXWMI_GUID *interfaceId, PVOID *object) \
{ \
    return Interface(OWN_OF(field, self), interfaceId, object); \
} \
static ULONG WINAPI field##AddRef(type *self) { return (ULONG)InterlockedIncrement(&OWN_OF(field, self)->References); } \
static ULONG WINAPI field##Release(type *self) { return LetGo(OWN_OF(field, self)); }
UNKNOWN_OF_INTERFACE(PROVIDER_INIT, Init)
UNKNOWN_OF_INTERFACE(WBEM_SERVICES, Requests)
UNKNOWN_OF_INTERFACE(WBEM_EVENT_PROVIDER, Events)
UNKNOWN_OF_INTERFACE(WBEM_QUERY_SINK, Queries)
UNKNOWN_OF_INTERFACE(EVENT_SECURITY, Security)
UNKNOWN_OF_INTERFACE(PROVIDER_IDENTITY, Identity)

/*---------------------------------------------------------------------------
  Its start, and the events' side.
---------------------------------------------------------------------------*/
static HRESULT WINAPI InitInitialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                     WBEM_SERVICES *services, PVOID context, INIT_SINK *sink)
{
    OWN_PROVIDER *provider = OWN_OF(Init, self);
    (void)user; (void)flags; (void)locale; (void)context;
    if (services == NULL || provider->Namespace != NULL) return WBEM_E_INVALID_PARAMETER_;
    provider->NamespaceName = SysAllocString(namespaceName != NULL ? namespaceName : L"");
    if (provider->NamespaceName == NULL) return WBEM_E_OUT_OF_MEMORY_;
    services->Methods->AddRef(services);
    provider->Namespace = services;
    if (sink != NULL) sink->Methods->SetStatus(sink, WBEM_S_INITIALIZED_, 0);
    return S_OK_;
}

static HRESULT WINAPI EventsProvideEvents(WBEM_EVENT_PROVIDER *self, WBEM_OBJECT_SINK *sink, LONG flags)
{
    OWN_PROVIDER *provider = OWN_OF(Events, self);
    return provider->Kind->ProvideEvents(provider, sink, flags);
}

static HRESULT WINAPI QueriesNewQuery(WBEM_QUERY_SINK *self, DWORD id, LPWSTR language, LPWSTR query)
{
    OWN_PROVIDER *provider = OWN_OF(Queries, self);
    return provider->Kind->NewQuery(provider, id, language, query);
}

static HRESULT WINAPI QueriesCancelQuery(WBEM_QUERY_SINK *self, DWORD id)
{
    OWN_PROVIDER *provider = OWN_OF(Queries, self);
    return provider->Kind->CancelQuery(provider, id);
}

static HRESULT WINAPI SecurityAccessCheck(EVENT_SECURITY *self, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid)
{
    OWN_PROVIDER *provider = OWN_OF(Security, self);
    return provider->Kind->MayListen(provider, language, query, sidBytes, sid);
}

static HRESULT WINAPI IdentitySetRegistrationObject(PROVIDER_IDENTITY *self, LONG flags, WBEM_OBJECT *registration)
{
    OWN_PROVIDER *provider = OWN_OF(Identity, self);
    (void)flags;
    return registration != NULL ? provider->Kind->TakeRegistration(provider, registration) : WBEM_E_INVALID_PARAMETER_;
}

/*---------------------------------------------------------------------------
  The requests the service sends a provider: each has a sink for its answer.
---------------------------------------------------------------------------*/
/* The answer's end. That the service was told is the call's own result. */
static HRESULT Finish(PVOID sink, HRESULT result)
{
    WBEM_OBJECT_SINK *answer = (WBEM_OBJECT_SINK *)sink;
    return answer->Methods->SetStatus(answer, 0, result, NULL, NULL);
}

/* `parameters` declares the method's, `needed` is what must be there, `arguments`
   goes to the provider's routine. */
#define REQUEST(method, routine, parameters, needed, arguments) \
static HRESULT WINAPI Requests##method parameters \
{ \
    OWN_PROVIDER *provider = OWN_OF(Requests, self); \
    (void)flags; \
    if (provider->Kind->routine == NULL) return WBEM_E_NOT_SUPPORTED_; \
    if (provider->Namespace == NULL || sink == NULL || !(needed)) return WBEM_E_INVALID_PARAMETER_; \
    return Finish(sink, provider->Kind->routine arguments); \
}
REQUEST(GetObjectAsync, GetObject, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink),
        path != NULL, (provider, path, context, (WBEM_OBJECT_SINK *)sink))
REQUEST(CreateInstanceEnumAsync, Enumerate, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink),
        className != NULL, (provider, className, flags, context, (WBEM_OBJECT_SINK *)sink))
REQUEST(ExecQueryAsync, Query, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink),
        language != NULL && query != NULL, (provider, language, query, context, (WBEM_OBJECT_SINK *)sink))
REQUEST(PutInstanceAsync, PutInstance, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID sink),
        instance != NULL, (provider, (WBEM_OBJECT *)instance, flags, context, (WBEM_OBJECT_SINK *)sink))
REQUEST(DeleteInstanceAsync, DeleteInstance, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink),
        path != NULL, (provider, path, context, (WBEM_OBJECT_SINK *)sink))
REQUEST(ExecMethodAsync, CallMethod,
        (WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID sink),
        path != NULL && method != NULL, (provider, path, method, context, (WBEM_OBJECT *)input, (WBEM_OBJECT_SINK *)sink))

/* What the service never asks a provider for. */
#define REFUSED(method, parameters) \
static HRESULT WINAPI Requests##method parameters { return WBEM_E_NOT_SUPPORTED_; }
REFUSED(OpenNamespace, (WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult))
REFUSED(CancelAsyncCall, (WBEM_SERVICES *self, PVOID sink))
REFUSED(QueryObjectSink, (WBEM_SERVICES *self, LONG flags, PVOID *sink))
REFUSED(GetObject, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult))
REFUSED(PutClass, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID *callResult))
REFUSED(PutClassAsync, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID sink))
REFUSED(DeleteClass, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *callResult))
REFUSED(DeleteClassAsync, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink))
REFUSED(CreateClassEnum, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(CreateClassEnumAsync, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID sink))
REFUSED(PutInstance, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID *callResult))
REFUSED(DeleteInstance, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *callResult))
REFUSED(CreateInstanceEnum, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(ExecQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(ExecNotificationQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(ExecNotificationQueryAsync, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink))
REFUSED(ExecMethod, (WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output,
                     PVOID *callResult))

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
static const PROVIDER_IDENTITY_METHODS kIdentityMethods = {
    IdentityQueryInterface, IdentityAddRef, IdentityRelease, IdentitySetRegistrationObject
};
static const WBEM_SERVICES_METHODS kRequestMethods = {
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

/*---------------------------------------------------------------------------
  A new one.
---------------------------------------------------------------------------*/
HRESULT MakeOwnProvider(const OWN_PROVIDER_KIND *kind, const EXWMI_GUID *interfaceId, PVOID *object)
{
    OWN_PROVIDER *provider = (OWN_PROVIDER *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*provider) + kind->StateBytes);
    HRESULT result;
    if (provider == NULL) return E_OUTOFMEMORY_;
    provider->Init.Methods = &kInitMethods;
    provider->Requests.Methods = &kRequestMethods;
    provider->Events.Methods = &kEventsMethods;
    provider->Queries.Methods = &kQueriesMethods;
    provider->Security.Methods = &kSecurityMethods;
    provider->Identity.Methods = &kIdentityMethods;
    provider->References = 1;
    provider->Kind = kind;
    if (kind->Begin != NULL) kind->Begin(provider);
    result = Interface(provider, interfaceId, object);
    LetGo(provider);
    return result;
}
