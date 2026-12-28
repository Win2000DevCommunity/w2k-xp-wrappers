/*===========================================================================
  exwmiprv_provider.c -- a provider as the WMI service sees it, and the
                         namespace as the provider sees it.

  WHY
  ---
  A provider learns at its start which namespace it works for: the service
  passes it an IWbemServices (IWbemProviderInit::Initialize), through which it
  reads its classes and asks for other objects for as long as it lives. Whose
  identity do these calls have? A provider that asks for something while it
  answers a request asks for the program behind that request, and must not get
  more than the program would. Inside Windows 2000's service this comes by
  itself. From another process it does not: the call would be the host's, and the
  host is the system.

  WHAT WINDOWS XP DOES (wmiprvse.exe 5.1.2600.5512, read with its symbols)
  ----------------------------------------------------------------------
  Its host gives the provider an object of its own in place of the namespace
  (CInterceptor_IWbemServices_RestrictingInterceptor). Each method
      * answers WBEM_E_SHUTTING_DOWN once the provider has been let go;
      * takes the identity of the program whose request the thread is answering
        (CoImpersonateClient) and switches the privileges on that it has
        (EnableAllPrivileges);
      * calls the service with it (dynamic cloaking) -- or, when the program lets
        nobody act for it (its impersonation level is below "impersonate"), as the
        host, but so that the service, too, may only ask who that is;
      * goes back to what the thread was.
  A thread that answers no request, one the provider has started for events, asks
  as the host.

  HOW IT IS DONE HERE
  -------------------
  The same, with one step more. The first calls of every provider, those of its
  Initialize, are of the kind "as the host": Windows 2000's service makes that
  request in its own name and at the level "identify" (Windows XP's at
  "impersonate"). A thread that has such an identity can open nothing, no file and
  no registry key, and COM has something to open when the service answers with an
  object: the class that unpacks it. The call would fail with E_UNEXPECTED. So the
  thread puts the identity down for the time of such a call, as Windows 2000's
  service itself does when it calls a provider for such a program.

  A thread that has taken an identity by itself keeps it for the call. The object
  the service gets for a provider hands every interface of the provider out as it
  is, but for IWbemProviderInit, whose Initialize puts the namespace's stand-in in
  place, IWbemServices, for the answers (exwmiprv_answers.c), and an event
  provider's two (exwmiprv_events.c).
===========================================================================*/
#include "exwmiprv.h"

__declspec(dllimport) HRESULT WINAPI CoGetCallContext(const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoCopyProxy(PVOID proxy, PVOID *copy);
__declspec(dllimport) HRESULT WINAPI CoSetProxyBlanket(PVOID proxy, DWORD authentication, DWORD authorization, LPCWSTR principal,
                                                       DWORD authenticationLevel, DWORD impersonationLevel, PVOID identity,
                                                       DWORD capabilities);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) BOOL    WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disableAll, PVOID newState, DWORD length, PVOID previous,
                                                           PDWORD returned);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *thread, HANDLE token);

#define WBEM_E_ACCESS_DENIED_           ((HRESULT)0x80041003L)
#define WBEM_E_SHUTTING_DOWN_           ((HRESULT)0x80041033L)
#define RPC_C_AUTHN_WINNT_              10u
#define RPC_C_AUTHZ_NONE_               0u
#define RPC_C_AUTHN_LEVEL_DEFAULT_      0u
#define RPC_C_IMP_LEVEL_IDENTIFY_       2u
#define EOAC_NONE_                      0u
#define TOKEN_PRIVILEGES_CLASS          3u              /* TokenPrivileges          */
#define TOKEN_IMPERSONATION_LEVEL_CLASS 9u              /* TokenImpersonationLevel  */
#define SECURITY_IMPERSONATION_         2u              /* SecurityImpersonation    */
#define SE_PRIVILEGE_ENABLED_           2u
#define PRIVILEGES_AT_MOST              64u             /* Windows XP knows 29      */

static const EXWMI_GUID kIidWbemServices =          EXWMI_IID_WBEM_SERVICES;
static const EXWMI_GUID kIidServerSecurity =        { 0x0000013E, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const EXWMI_GUID kIidWbemProviderInit =      { 0x1BE41572, 0x91DD, 0x11D1, { 0xAE, 0xB2, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } };
static const EXWMI_GUID kIidEventProvider =         EXWMI_IID_EVENT_PROVIDER;
static const EXWMI_GUID kIidEventQuerySink =        EXWMI_IID_EVENT_QUERY_SINK;
static const EXWMI_GUID kIidWbemRefreshingServices = { 0x2C9273E0, 0x1DC3, 0x11D3, { 0xB3, 0x64, 0x00, 0x10, 0x5A, 0x1F, 0x81, 0x77 } };

typedef struct _SERVER_SECURITY SERVER_SECURITY;                        /* IServerSecurity */
typedef struct {
    EXWMI_UNKNOWN_METHODS(SERVER_SECURITY);
    HRESULT (WINAPI *QueryBlanket)(SERVER_SECURITY *self, PDWORD, PDWORD, LPWSTR *, PDWORD, PDWORD, PVOID *, PDWORD);
    HRESULT (WINAPI *ImpersonateClient)(SERVER_SECURITY *self);
    HRESULT (WINAPI *RevertToSelf)(SERVER_SECURITY *self);
    BOOL    (WINAPI *IsImpersonating)(SERVER_SECURITY *self);
} SERVER_SECURITY_METHODS;
struct _SERVER_SECURITY { const SERVER_SECURITY_METHODS *Methods; };

/*---------------------------------------------------------------------------
  The namespace as a provider sees it.
---------------------------------------------------------------------------*/
/* A call on its way to the service. */
typedef struct _CALL_FOR_CLIENT {
    WBEM_SERVICES   *Target;
    WBEM_SERVICES   *OwnCopy;                   /* Target, when it was copied for this call            */
    SERVER_SECURITY *Taken;                     /* the request whose client's identity the thread took */
    HANDLE           PutDown;                   /* the thread's own identity, put down for the call    */
} CALL_FOR_CLIENT;

/* The thread's token, for `access`, or NULL. */
static HANDLE ThreadToken(DWORD access)
{
    HANDLE token = NULL;
    return OpenThreadToken(GetCurrentThread(), access, TRUE, &token) ? token : NULL;
}

/* What the client has is switched on, as in a program of its own that needs it. */
static void EnableAllPrivileges(void)
{
    struct { DWORD Count; struct { DWORD Luid[2], Attributes; } Privilege[PRIVILEGES_AT_MOST]; } privileges;
    HANDLE token = ThreadToken(TOKEN_QUERY_ | TOKEN_ADJUST_PRIVILEGES_);
    DWORD returned, index;
    if (token == NULL) return;
    if (GetTokenInformation(token, TOKEN_PRIVILEGES_CLASS, &privileges, sizeof(privileges), &returned)) {
        for (index = 0; index < privileges.Count; index++) privileges.Privilege[index].Attributes |= SE_PRIVILEGE_ENABLED_;
        AdjustTokenPrivileges(token, FALSE, &privileges, 0, NULL, NULL);
    }
    CloseHandle(token);
}

/* Whether others may act with the thread's identity, or only ask who it is. */
static BOOL MayActWithIdentity(void)
{
    HANDLE token = ThreadToken(TOKEN_QUERY_);
    DWORD level = 0, returned;
    BOOL isKnown;
    if (token == NULL) return FALSE;
    isKnown = GetTokenInformation(token, TOKEN_IMPERSONATION_LEVEL_CLASS, &level, sizeof(level), &returned);
    CloseHandle(token);
    return isKnown && level >= SECURITY_IMPERSONATION_;
}

/* The client's identity the thread took is given back. */
static void GiveIdentityBack(CALL_FOR_CLIENT *call)
{
    if (call->Taken == NULL) return;
    call->Taken->Methods->RevertToSelf(call->Taken);
    call->Taken->Methods->Release(call->Taken);
    call->Taken = NULL;
}

/* A copy of the service's proxy for one call as the host, of whom the service
   may only ask who that is. */
static HRESULT TargetAsHost(GIVEN_NAMESPACE *given, CALL_FOR_CLIENT *call)
{
    HRESULT result = CoCopyProxy(given->OfTheService, (PVOID *)&call->OwnCopy);
    if (EXWMI_FAILED(result)) {
        call->OwnCopy = NULL;
        return result;
    }
    call->Target = call->OwnCopy;
    result = CoSetProxyBlanket(call->OwnCopy, RPC_C_AUTHN_WINNT_, RPC_C_AUTHZ_NONE_, NULL, RPC_C_AUTHN_LEVEL_DEFAULT_,
                               RPC_C_IMP_LEVEL_IDENTIFY_, NULL, EOAC_NONE_);
    if (EXWMI_FAILED(result)) {
        call->OwnCopy->Methods->Release(call->OwnCopy);
        call->OwnCopy = NULL;
    }
    return result;
}

static HRESULT EndCall(CALL_FOR_CLIENT *call, HRESULT result)
{
    if (call->OwnCopy != NULL) call->OwnCopy->Methods->Release(call->OwnCopy);
    if (call->PutDown != NULL) {
        SetThreadToken(NULL, call->PutDown);
        CloseHandle(call->PutDown);
    }
    GiveIdentityBack(call);
    return result;
}

static HRESULT BeginCall(GIVEN_NAMESPACE *given, CALL_FOR_CLIENT *call)
{
    HRESULT result;
    call->Target = given->OfTheService;
    call->OwnCopy = NULL;
    call->Taken = NULL;
    call->PutDown = NULL;
    if (given->IsOver) return WBEM_E_SHUTTING_DOWN_;

    call->PutDown = ThreadToken(TOKEN_QUERY_ | TOKEN_IMPERSONATE_);
    if (call->PutDown == NULL) {
        if (EXWMI_FAILED(CoGetCallContext(&kIidServerSecurity, (PVOID *)&call->Taken))) {
            call->Taken = NULL;
            return S_OK_;                                       /* no request: as the host */
        }
        if (EXWMI_FAILED(call->Taken->Methods->ImpersonateClient(call->Taken))) {
            call->Taken->Methods->Release(call->Taken);
            call->Taken = NULL;
            return WBEM_E_ACCESS_DENIED_;
        }
        EnableAllPrivileges();
    }
    if (MayActWithIdentity()) {
        if (call->PutDown != NULL) CloseHandle(call->PutDown);  /* it stays where it is */
        call->PutDown = NULL;
        return S_OK_;
    }
    /* Nobody may act with this identity, nor can the thread itself. */
    if (call->PutDown != NULL) SetThreadToken(NULL, NULL);
    GiveIdentityBack(call);
    result = TargetAsHost(given, call);
    return EXWMI_FAILED(result) ? EndCall(call, result) : S_OK_;
}

static HRESULT WINAPI NamespaceQueryInterface(WBEM_SERVICES *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    GIVEN_NAMESPACE *given = (GIVEN_NAMESPACE *)self;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    /* What refreshes objects at high speed is asked of the service directly. */
    if (ExWmiSameGuid(interfaceId, &kIidWbemRefreshingServices))
        return given->OfTheService->Methods->QueryInterface(given->OfTheService, interfaceId, object);
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidWbemServices)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&given->References);
    return S_OK_;
}

static ULONG WINAPI NamespaceAddRef(WBEM_SERVICES *self)
{
    return (ULONG)InterlockedIncrement(&((GIVEN_NAMESPACE *)self)->References);
}

static ULONG WINAPI NamespaceRelease(WBEM_SERVICES *self)
{
    GIVEN_NAMESPACE *given = (GIVEN_NAMESPACE *)self;
    LONG remaining = InterlockedDecrement(&given->References);
    if (remaining == 0) {
        given->OfTheService->Methods->Release(given->OfTheService);
        HeapFree(GetProcessHeap(), 0, given);
    }
    return (ULONG)remaining;
}

/* Each method: the call begun, made and ended. `parameters` declares them, and
   `arguments` passes them on. */
#define NAMESPACE_METHOD(method, parameters, arguments) \
static HRESULT WINAPI Namespace##method parameters \
{ \
    CALL_FOR_CLIENT call; \
    HRESULT result = BeginCall((GIVEN_NAMESPACE *)self, &call); \
    return EXWMI_FAILED(result) ? result : EndCall(&call, call.Target->Methods->method arguments); \
}
NAMESPACE_METHOD(OpenNamespace, (WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult),
                 (call.Target, name, flags, context, opened, callResult))
NAMESPACE_METHOD(CancelAsyncCall, (WBEM_SERVICES *self, PVOID sink), (call.Target, sink))
NAMESPACE_METHOD(QueryObjectSink, (WBEM_SERVICES *self, LONG flags, PVOID *sink), (call.Target, flags, sink))
NAMESPACE_METHOD(GetObjectAsync, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink),
                 (call.Target, path, flags, context, sink))
NAMESPACE_METHOD(PutClass, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID *callResult),
                 (call.Target, object, flags, context, callResult))
NAMESPACE_METHOD(PutClassAsync, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID sink),
                 (call.Target, object, flags, context, sink))
NAMESPACE_METHOD(DeleteClass, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *callResult),
                 (call.Target, className, flags, context, callResult))
NAMESPACE_METHOD(DeleteClassAsync, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink),
                 (call.Target, className, flags, context, sink))
NAMESPACE_METHOD(CreateClassEnum, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID *enumerator),
                 (call.Target, superclass, flags, context, enumerator))
NAMESPACE_METHOD(CreateClassEnumAsync, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID sink),
                 (call.Target, superclass, flags, context, sink))
NAMESPACE_METHOD(PutInstance, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID *callResult),
                 (call.Target, instance, flags, context, callResult))
NAMESPACE_METHOD(PutInstanceAsync, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID sink),
                 (call.Target, instance, flags, context, sink))
NAMESPACE_METHOD(DeleteInstance, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *callResult),
                 (call.Target, path, flags, context, callResult))
NAMESPACE_METHOD(DeleteInstanceAsync, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink),
                 (call.Target, path, flags, context, sink))
NAMESPACE_METHOD(CreateInstanceEnum, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *enumerator),
                 (call.Target, className, flags, context, enumerator))
NAMESPACE_METHOD(CreateInstanceEnumAsync, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink),
                 (call.Target, className, flags, context, sink))
NAMESPACE_METHOD(ExecQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator),
                 (call.Target, language, query, flags, context, enumerator))
NAMESPACE_METHOD(ExecQueryAsync, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink),
                 (call.Target, language, query, flags, context, sink))
NAMESPACE_METHOD(ExecNotificationQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator),
                 (call.Target, language, query, flags, context, enumerator))
NAMESPACE_METHOD(ExecNotificationQueryAsync, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink),
                 (call.Target, language, query, flags, context, sink))
NAMESPACE_METHOD(ExecMethod, (WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output, PVOID *callResult),
                 (call.Target, path, method, flags, context, input, output, callResult))
NAMESPACE_METHOD(ExecMethodAsync, (WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID sink),
                 (call.Target, path, method, flags, context, input, sink))

/* The class a provider reads is also where the objects learn what Windows XP's
   can do (exwmiprv_objects.c). */
static HRESULT WINAPI NamespaceGetObject(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
{
    CALL_FOR_CLIENT call;
    HRESULT result = BeginCall((GIVEN_NAMESPACE *)self, &call);
    if (EXWMI_FAILED(result)) return result;
    result = EndCall(&call, call.Target->Methods->GetObject(call.Target, path, flags, context, object, callResult));
    if (EXWMI_SUCCEEDED(result) && object != NULL && *object != NULL) TeachObjects((WBEM_OBJECT *)*object);
    return result;
}

static const WBEM_SERVICES_METHODS kNamespaceMethods = {
    NamespaceQueryInterface, NamespaceAddRef, NamespaceRelease,
    NamespaceOpenNamespace, NamespaceCancelAsyncCall, NamespaceQueryObjectSink,
    NamespaceGetObject, NamespaceGetObjectAsync,
    NamespacePutClass, NamespacePutClassAsync, NamespaceDeleteClass, NamespaceDeleteClassAsync,
    NamespaceCreateClassEnum, NamespaceCreateClassEnumAsync,
    NamespacePutInstance, NamespacePutInstanceAsync, NamespaceDeleteInstance, NamespaceDeleteInstanceAsync,
    NamespaceCreateInstanceEnum, NamespaceCreateInstanceEnumAsync,
    NamespaceExecQuery, NamespaceExecQueryAsync, NamespaceExecNotificationQuery, NamespaceExecNotificationQueryAsync,
    NamespaceExecMethod, NamespaceExecMethodAsync
};

/*---------------------------------------------------------------------------
  The provider as the service sees it.
---------------------------------------------------------------------------*/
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
    return NULL;
}

static HRESULT WINAPI ProviderQueryInterface(COM_UNKNOWN *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    HOSTED_PROVIDER *hosted = (HOSTED_PROVIDER *)self;
    if (object == NULL) return E_POINTER_;
    *object = StandInFor(hosted, interfaceId);
    if (*object == NULL) return hosted->Provider->Methods->QueryInterface(hosted->Provider, interfaceId, object);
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
        if (hosted->Namespace != NULL) hosted->Namespace->IsOver = TRUE;
        if (hosted->ProviderQueries != NULL) hosted->ProviderQueries->Methods->Release(hosted->ProviderQueries);
        if (hosted->ProviderEvents != NULL) hosted->ProviderEvents->Methods->Release(hosted->ProviderEvents);
        if (hosted->ProviderServices != NULL) hosted->ProviderServices->Methods->Release(hosted->ProviderServices);
        if (hosted->ProviderInit != NULL) hosted->ProviderInit->Methods->Release(hosted->ProviderInit);
        hosted->Provider->Methods->Release(hosted->Provider);
        if (hosted->Audience != NULL) ReleaseAudience(hosted->Audience);
        if (hosted->Namespace != NULL) NamespaceRelease(&hosted->Namespace->Services);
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

static HRESULT WINAPI InitInitialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                     WBEM_SERVICES *services, PVOID context, PVOID initSink)
{
    HOSTED_PROVIDER *hosted = HOSTED_OF(Init, self);
    PROVIDER_INIT *init = hosted->ProviderInit;
    GIVEN_NAMESPACE *given;

    if (services == NULL || hosted->Namespace != NULL)          /* nothing to stand in for, or started once more */
        return init->Methods->Initialize(init, user, flags, namespaceName, locale, services, context, initSink);
    given = (GIVEN_NAMESPACE *)HeapAlloc(GetProcessHeap(), 0, sizeof(*given));
    if (given == NULL) return WBEM_E_OUT_OF_MEMORY_;
    given->Services.Methods = &kNamespaceMethods;
    given->References = 1;                                      /* the hosted provider's */
    given->OfTheService = services;
    given->IsOver = FALSE;
    services->Methods->AddRef(services);
    hosted->Namespace = given;
    return init->Methods->Initialize(init, user, flags, namespaceName, locale, &given->Services, context, initSink);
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

static const COM_UNKNOWN_METHODS kProviderMethods = { ProviderQueryInterface, ProviderAddRef, ProviderRelease };
static const PROVIDER_INIT_METHODS kInitMethods = { InitQueryInterface, InitAddRef, InitRelease, InitInitialize };
static const WBEM_EVENT_PROVIDER_METHODS kEventsMethods = {
    EventsQueryInterface, EventsAddRef, EventsRelease, EventsProvideEvents
};
static const WBEM_QUERY_SINK_METHODS kQueriesMethods = {
    QueriesQueryInterface, QueriesAddRef, QueriesRelease, QueriesNewQuery, QueriesCancelQuery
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
        hosted->Audience = MakeAudience();
    }
    if (hosted->ProviderEvents == NULL || hosted->Audience != NULL)
        result = ProviderQueryInterface(&hosted->Identity, interfaceId, object);
    ProviderRelease(&hosted->Identity);
    return result;
}
