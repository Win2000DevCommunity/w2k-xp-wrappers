/*===========================================================================
  exwbem_loaded.c -- what Windows 2000's WMI service holds in a provider's place.

  WHY
  ---
  Windows XP's service can say which providers are loaded, in which process each runs and
  what it has been asked for (Msft_Providers), and an administrator can suspend a provider
  that causes trouble, unload it and load it again. Windows 2000's service keeps its
  providers to itself.

  WHAT WINDOWS XP DOES (wmiprvsd.dll 5.1.2600.5512, read with its symbols, and its answers
  to test/xpwmiclassestest_providers.c)
  -----------------------------------------------------------------------
  Between the service and each provider stands an object of the service's (the
  "interceptors") that passes the requests on and counts them.
      Suspend   every request is answered with WBEM_E_PROVIDER_SUSPENDED until Resume.
      UnLoad    the provider is let go. From then on requests to it are answered with
                WBEM_E_PROVIDER_DISABLED, until Load or the service's end.
      Load      one that was unloaded is loaded again; so is one that nobody has asked for
                anything yet.

  HOW IT IS DONE HERE
  -------------------
  The same object, made when COM gives the service a provider (exwbem_loading.c): it has
  each interface of the provider's that the service asks for, and no other one. A request
  holds a reference to the provider while it is on its way, so a provider can be let go at
  any time; the last request that comes back lets the object go for good.

  A provider that was unloaded is loaded again behind the same object, with what the service
  had started it with. Only an event provider is left to the service: its registration is
  written once more as it is, and Windows 2000's event system loads it and gives it all
  queries again. And one that is not loaded the service loads itself when it is asked for an
  object of one of its classes, which need not exist.

  A provider in another process works in the name of who asks: for each request the service
  has COM make a copy of the provider's proxy and sets the identity for that copy alone
  (IClientSecurity). The object has this interface, too, when the provider's has it. A copy
  is an object of this file's with COM's copy behind it, and it is one more way to the same
  provider: counted, suspended and unloaded with it.
===========================================================================*/
#include "exwbem_providers.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"

__declspec(dllimport) HANDLE WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) HRESULT WINAPI SafeArrayDestroy(WMI_ARRAY *array);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoGetCallContext(const EXWMI_GUID *interfaceId, PVOID *object);

#define WBEM_FLAG_UPDATE_ONLY_          0x1
#define VARIANT_TRUE_                   ((SHORT)-1)
#define WBEM_S_INITIALIZED_             0L
#define WBEM_E_PROVIDER_LOAD_FAILURE_   ((HRESULT)0x80041013L)
#define E_INVALIDARG_                   ((HRESULT)0x80070057L)
#define CLSCTX_INPROC_SERVER_           1u
#define WAIT_OBJECT_0_                  0u
#define START_AT_MOST_MS                120000u         /* as long as Windows XP waits for a provider's start */

static const EXWMI_GUID kInterfaceIds[PROVIDER_INTERFACES] = {
    EXWMI_IID_PROVIDER_INIT,
    EXWMI_IID_WBEM_SERVICES,
    { 0xCE61E841, 0x65BC, 0x11D0, { 0xB6, 0xBD, 0x00, 0xAA, 0x00, 0x32, 0x40, 0xC7 } },         /* IWbemPropertyProvider      */
    { 0x49353C93, 0x516B, 0x11D1, { 0xAE, 0xA6, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } },         /* IWbemHiPerfProvider        */
    EXWMI_IID_EVENT_PROVIDER,
    EXWMI_IID_EVENT_QUERY_SINK,
    EXWMI_IID_EVENT_SECURITY,
    EXWMI_IID_PROVIDER_IDENTITY,
    { 0xE246107A, 0xB06E, 0x11D0, { 0xAD, 0x61, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } },         /* IWbemEventConsumerProvider */
    { 0xE246107B, 0xB06E, 0x11D0, { 0xAD, 0x61, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } },         /* IWbemUnboundObjectSink     */
};
static const EXWMI_GUID kClsidContext =      EXWMI_CLSID_WBEM_CONTEXT, kIidContext = EXWMI_IID_WBEM_CONTEXT;
static const EXWMI_GUID kIidServerSecurity = { 0x0000013E, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EXWMI_GUID kIidMarshal =        { 0x00000003, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EXWMI_GUID kIidClientSecurity = { 0x0000013D, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* IClientSecurity: `proxy` is always the interface that is meant. */
typedef struct _CLIENT_SECURITY CLIENT_SECURITY;
typedef struct {
    EXWMI_UNKNOWN_METHODS(CLIENT_SECURITY);
    HRESULT (WINAPI *QueryBlanket)(CLIENT_SECURITY *self, PVOID proxy, DWORD *authentication, DWORD *authorization, LPWSTR *principal,
                                   DWORD *authenticationLevel, DWORD *impersonationLevel, PVOID *identity, DWORD *capabilities);
    HRESULT (WINAPI *SetBlanket)(CLIENT_SECURITY *self, PVOID proxy, DWORD authentication, DWORD authorization, LPWSTR principal,
                                 DWORD authenticationLevel, DWORD impersonationLevel, PVOID identity, DWORD capabilities);
    HRESULT (WINAPI *CopyProxy)(CLIENT_SECURITY *self, PVOID proxy, PVOID *copy);
} CLIENT_SECURITY_METHODS;
struct _CLIENT_SECURITY { const CLIENT_SECURITY_METHODS *Methods; };

typedef struct _INTERFACE_COPY {
    LOADED_INTERFACE        Interface;
    LONG volatile           References;                 /* of its own; all of them together are one of the provider's */
    DWORD                   Index;                      /* which interface */
    /* Under the provider's lock from here on. */
    struct _INTERFACE_COPY *Next;                       /* in the list of the provider's */
    PVOID                   Own;                        /* COM's copy; NULL: the provider has been unloaded since */
    DWORD                   TimesLoaded;                /* the provider's when that was made */
} INTERFACE_COPY;

LONG volatile g_requestsOfAll[REQUEST_KINDS];

static CRITICAL_SECTION_ g_listLock;                    /* the two lists below; nothing else is locked under it */
static LOADED_PROVIDER *g_loaded;

/* The providers somebody has unloaded, until they are loaded again. */
typedef struct _DISABLED_PROVIDER { struct _DISABLED_PROVIDER *Next; BSTR NamespaceName, Name; } DISABLED_PROVIDER;
static DISABLED_PROVIDER *g_disabled;

void ExwbemPrepareLoaded(void) { InitializeCriticalSection(&g_listLock); }

/*---------------------------------------------------------------------------
  The unloaded ones.
---------------------------------------------------------------------------*/
static DISABLED_PROVIDER **FindDisabled(LPCWSTR namespaceName, LPCWSTR name)            /* under g_listLock */
{
    DISABLED_PROVIDER **at = &g_disabled;
    while (*at != NULL && !(ExWmiSameName((*at)->Name, name) && ExWmiSameName((*at)->NamespaceName, namespaceName))) at = &(*at)->Next;
    return at;
}

static BOOL IsDisabled(LPCWSTR namespaceName, LPCWSTR name)
{
    BOOL isDisabled;
    if (namespaceName == NULL || name == NULL) return FALSE;
    EnterCriticalSection(&g_listLock);
    isDisabled = *FindDisabled(namespaceName, name) != NULL;
    LeaveCriticalSection(&g_listLock);
    return isDisabled;
}

static void FreeDisabled(DISABLED_PROVIDER *disabled)
{
    if (disabled == NULL) return;
    SysFreeString(disabled->NamespaceName);
    SysFreeString(disabled->Name);
    ExwbemFree(disabled);
}

static BOOL Disable(LPCWSTR namespaceName, LPCWSTR name)
{
    DISABLED_PROVIDER *disabled = (DISABLED_PROVIDER *)ExwbemAllocate(sizeof(*disabled));
    if (disabled == NULL) return FALSE;
    disabled->NamespaceName = SysAllocString(namespaceName);
    disabled->Name = SysAllocString(name);
    if (disabled->NamespaceName == NULL || disabled->Name == NULL) { FreeDisabled(disabled); return FALSE; }
    EnterCriticalSection(&g_listLock);
    if (*FindDisabled(namespaceName, name) == NULL) {
        disabled->Next = g_disabled;
        g_disabled = disabled;
        disabled = NULL;
    }
    LeaveCriticalSection(&g_listLock);
    FreeDisabled(disabled);                             /* somebody else has just done it */
    return TRUE;
}

static BOOL Enable(LPCWSTR namespaceName, LPCWSTR name)
{
    DISABLED_PROVIDER **at, *disabled;
    EnterCriticalSection(&g_listLock);
    at = FindDisabled(namespaceName, name);
    disabled = *at;
    if (disabled != NULL) *at = disabled->Next;
    LeaveCriticalSection(&g_listLock);
    FreeDisabled(disabled);
    return disabled != NULL;
}

/*---------------------------------------------------------------------------
  The provider's own object.
---------------------------------------------------------------------------*/
static void ReleaseUnknown(PVOID object)
{
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object);
}

/* The first copy's own object, which is taken from it; NULL: no copy has one any more. */
static PVOID TakeFromCopies(LOADED_PROVIDER *provider)
{
    INTERFACE_COPY *copy;
    PVOID own = NULL;
    EnterCriticalSection(&provider->Lock);
    for (copy = provider->Copies; copy != NULL && copy->Own == NULL; ) copy = copy->Next;
    if (copy != NULL) {
        own = copy->Own;
        copy->Own = NULL;
    }
    LeaveCriticalSection(&provider->Lock);
    return own;
}

/* It is let go; what is on its way to it still has it. */
static void LetOwnGo(LOADED_PROVIDER *provider)
{
    PVOID own[PROVIDER_INTERFACES], ofCopy;
    COM_UNKNOWN *object;
    DWORD index;
    EnterCriticalSection(&provider->Lock);
    provider->State = PROVIDER_UNLOADED;
    object = provider->Provider;
    provider->Provider = NULL;
    for (index = 0; index < PROVIDER_INTERFACES; index++) {
        own[index] = provider->Own[index];
        provider->Own[index] = NULL;
    }
    LeaveCriticalSection(&provider->Lock);
    while ((ofCopy = TakeFromCopies(provider)) != NULL) ReleaseUnknown(ofCopy);
    for (index = 0; index < PROVIDER_INTERFACES; index++) ReleaseUnknown(own[index]);
    ReleaseUnknown(object);
}

/* The provider's interface behind one of the service's, without a reference: under the lock.
   A copy that is older than the provider is of no use any more. */
static PVOID OwnOf(const LOADED_INTERFACE *called)
{
    const LOADED_PROVIDER *provider = called->Provider;
    const INTERFACE_COPY *copy = called->Copy;
    if (copy == NULL) return provider->Own[called - provider->Interfaces];
    return copy->Own != NULL && copy->TimesLoaded == provider->TimesLoaded ? copy->Own : provider->Own[copy->Index];
}

/* An interface of its own for as long as a request takes, or why there is none.

   The event system keeps a provider's object as long as somebody listens. It asks COM for a
   new one, and tells that all the queries, when the old one answers with an error that is none
   of WMI's: the provider's process has ended. An event provider that has been unloaded says the
   same. Until Load the event system does not get a new one (exwbem_loading.c), and whoever wants
   to listen is told why. */
static HRESULT BeginRequest(PVOID self, REQUEST_KIND request, PVOID *own)
{
    LOADED_INTERFACE *called = (LOADED_INTERFACE *)self;
    LOADED_PROVIDER *provider = called->Provider;
    HRESULT result = S_OK_;
    EnterCriticalSection(&provider->Lock);
    if (provider->State == PROVIDER_SUSPENDED) result = WBEM_E_PROVIDER_SUSPENDED_;
    else if (provider->State == PROVIDER_UNLOADED) result = provider->IsForEvents ? RPC_E_SERVER_UNAVAILABLE_ : WBEM_E_PROVIDER_DISABLED_;
    else {
        *own = OwnOf(called);
        if (*own == NULL) result = E_NOINTERFACE_;
        else ((COM_UNKNOWN *)*own)->Methods->AddRef((COM_UNKNOWN *)*own);
    }
    LeaveCriticalSection(&provider->Lock);
    if (EXWMI_SUCCEEDED(result) && request != REQUEST_NOT_COUNTED) {
        InterlockedIncrement(&provider->Requests[request]);
        InterlockedIncrement(&g_requestsOfAll[request]);
    }
    return result;
}

/* The body of a method of the service's interface: the same method of the provider's. */
#define PASS_ON(type, request, call) \
{ \
    PVOID held; \
    HRESULT result = BeginRequest(self, request, &held); \
    if (EXWMI_SUCCEEDED(result)) { \
        type *own = (type *)held; \
        result = own->Methods->call; \
        own->Methods->Release(own); \
    } \
    return result; \
}

/* The same for a request that has events: `sinkPlace` is where its sink stands, or NULL, and
   `details` are the fields of a REQUEST_DETAILS. One that is refused has none. `doIt` does
   something with `own`, the provider's interface. */
#define DETAILS(...) __VA_ARGS__
#define DO_AND_TELL(type, request, sinkPlace, details, doIt) \
{ \
    PVOID held; \
    HRESULT result = BeginRequest(self, request, &held); \
    if (EXWMI_SUCCEEDED(result)) { \
        const REQUEST_DETAILS about = { details }; \
        WATCHED_REQUEST *watched = ExwbemTellOfRequest(((LOADED_INTERFACE *)self)->Provider, request, &about, sinkPlace); \
        type *own = (type *)held; \
        result = doIt; \
        own->Methods->Release(own); \
        if (watched != NULL) ExwbemRequestHasComeBack(watched, result); \
    } \
    return result; \
}
#define PASS_ON_AND_TELL(type, request, sinkPlace, details, call) \
    DO_AND_TELL(type, request, sinkPlace, DETAILS(details), own->Methods->call)

/*---------------------------------------------------------------------------
  The object: one count, and the interfaces the provider has.
---------------------------------------------------------------------------*/
void ExwbemHoldLoaded(LOADED_PROVIDER *provider) { InterlockedIncrement(&provider->References); }

static void ForgetStart(LOADED_PROVIDER *provider)
{
    SysFreeString(provider->NamespaceName);
    SysFreeString(provider->User);
    SysFreeString(provider->Locale);
    ReleaseUnknown(provider->Namespace);
    provider->NamespaceName = provider->User = provider->Locale = NULL;
    provider->Namespace = NULL;
}

static void ForgetConsumer(PERMANENT_CONSUMER *consumer)
{
    SysFreeString(consumer->NamespaceName);
    SysFreeString(consumer->Path);
    SysFreeString(consumer->PathThere);
    SysFreeString(consumer->Machine);
}

/* The list holds no reference: a provider whose count is zero leaves it before it goes, and
   ExwbemListLoaded takes none that is on its way out. */
ULONG ExwbemReleaseLoaded(LOADED_PROVIDER *provider)
{
    LOADED_PROVIDER **at;
    LONG remaining;
    EnterCriticalSection(&g_listLock);
    remaining = InterlockedDecrement(&provider->References);
    if (remaining == 0) {
        for (at = &g_loaded; *at != NULL && *at != provider; ) at = &(*at)->Next;
        if (*at != NULL) *at = provider->Next;
    }
    LeaveCriticalSection(&g_listLock);
    if (remaining != 0) return (ULONG)remaining;
    if (provider->IsStarted && provider->State != PROVIDER_UNLOADED) ExwbemTellOfEnd(provider);
    if (provider->IsConsumersSink) ExwbemTellOfConsumersSink(provider, &provider->Consumer, FALSE);
    else if (provider->IsConsumerKnown) ExwbemTellOfConsumers(provider, FALSE);
    LetOwnGo(provider);
    ForgetStart(provider);
    ForgetConsumer(&provider->Consumer);
    SysFreeString(provider->Name);
    DeleteCriticalSection(&provider->Lock);
    ExwbemFree(provider);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

DWORD ExwbemListLoaded(LOADED_PROVIDER **providers, DWORD room)
{
    LOADED_PROVIDER *provider;
    DWORD count = 0;
    EnterCriticalSection(&g_listLock);
    for (provider = g_loaded; provider != NULL && count < room; provider = provider->Next) {
        if (!provider->IsStarted || provider->State == PROVIDER_UNLOADED) continue;
        InterlockedIncrement(&provider->References);
        providers[count++] = provider;
    }
    LeaveCriticalSection(&g_listLock);
    return count;
}

HRESULT ExwbemLoadedInterface(LOADED_PROVIDER *provider, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *own;
    PVOID found = NULL;
    DWORD index = 0;
    BOOL isKnown;
    HRESULT result = S_OK_;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (ExWmiSameGuid(interfaceId, &kIidUnknown)) {
        ExwbemHoldLoaded(provider);
        *object = &provider->Identity;
        return S_OK_;
    }
    while (index < PROVIDER_INTERFACES && !ExWmiSameGuid(interfaceId, &kInterfaceIds[index])) index++;
    EnterCriticalSection(&provider->Lock);
    own = provider->Provider;
    if (own != NULL) own->Methods->AddRef(own);
    isKnown = own == NULL || (index < PROVIDER_INTERFACES && provider->Own[index] != NULL);
    LeaveCriticalSection(&provider->Lock);
    if (index == PROVIDER_INTERFACES) {
        /* Nothing the service gives a provider requests with. COM is to take this object, and
           not the provider's, when it carries it to another thread. */
        result = own != NULL && !ExWmiSameGuid(interfaceId, &kIidMarshal) ? own->Methods->QueryInterface(own, interfaceId, object)
                                                                          : E_NOINTERFACE_;
        if (EXWMI_SUCCEEDED(result) && ExWmiSameGuid(interfaceId, &kIidClientSecurity)) {
            ReleaseUnknown(*object);                    /* the provider is in another process: its security is set here */
            ExwbemHoldLoaded(provider);
            *object = &provider->Security;
        }
        ReleaseUnknown(own);
        return result;
    }
    if (!isKnown) {
        result = own->Methods->QueryInterface(own, interfaceId, &found);
        if (EXWMI_SUCCEEDED(result)) {
            EnterCriticalSection(&provider->Lock);
            if (provider->Own[index] == NULL && provider->Provider != NULL) {
                provider->Own[index] = found;
                found = NULL;
            }
            LeaveCriticalSection(&provider->Lock);
            ReleaseUnknown(found);                      /* another thread was faster, or it has just been unloaded */
        } else if (index == INTERFACE_IDENTITY) {
            result = S_OK_;                             /* here the service tells the provider's name */
        } else if (index == INTERFACE_INIT) {
            provider->IsStarted = TRUE;                 /* it needs no start */
        }
    }
    ReleaseUnknown(own);
    if (EXWMI_FAILED(result)) return result;
    ExwbemHoldLoaded(provider);
    *object = &provider->Interfaces[index];
    return S_OK_;
}

static HRESULT WINAPI IdentityQueryInterface(COM_UNKNOWN *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return ExwbemLoadedInterface((LOADED_PROVIDER *)self, interfaceId, object);
}
static ULONG WINAPI IdentityAddRef(COM_UNKNOWN *self) { return (ULONG)InterlockedIncrement(&((LOADED_PROVIDER *)self)->References); }
static ULONG WINAPI IdentityRelease(COM_UNKNOWN *self) { return ExwbemReleaseLoaded((LOADED_PROVIDER *)self); }
static const COM_UNKNOWN_METHODS kIdentityMethods = { IdentityQueryInterface, IdentityAddRef, IdentityRelease };

static ULONG HoldInterface(LOADED_INTERFACE *held)
{
    return (ULONG)InterlockedIncrement(held->Copy != NULL ? &held->Copy->References : &held->Provider->References);
}

static ULONG ReleaseInterface(LOADED_INTERFACE *held)
{
    LOADED_PROVIDER *provider = held->Provider;
    INTERFACE_COPY *copy = held->Copy, **at;
    LONG remaining;
    if (copy == NULL) return ExwbemReleaseLoaded(provider);
    remaining = InterlockedDecrement(&copy->References);
    if (remaining != 0) return (ULONG)remaining;
    EnterCriticalSection(&provider->Lock);
    for (at = &provider->Copies; *at != copy; ) at = &(*at)->Next;
    *at = copy->Next;
    LeaveCriticalSection(&provider->Lock);
    ReleaseUnknown(copy->Own);
    ExwbemFree(copy);
    InterlockedDecrement(&g_liveObjects);
    ExwbemReleaseLoaded(provider);
    return 0;
}

#define UNKNOWN_OF(type, prefix) \
static HRESULT WINAPI prefix##QueryInterface(type *self, const EXWMI_GUID *interfaceId, PVOID *object) \
{ \
    return ExwbemLoadedInterface(((LOADED_INTERFACE *)self)->Provider, interfaceId, object); \
} \
static ULONG WINAPI prefix##AddRef(type *self) { return HoldInterface((LOADED_INTERFACE *)self); } \
static ULONG WINAPI prefix##Release(type *self) { return ReleaseInterface((LOADED_INTERFACE *)self); }
UNKNOWN_OF(PROVIDER_INIT, Init)
UNKNOWN_OF(WBEM_SERVICES, Services)
UNKNOWN_OF(PROPERTY_PROVIDER, Properties)
UNKNOWN_OF(PERFORMANCE_PROVIDER, Performance)
UNKNOWN_OF(WBEM_EVENT_PROVIDER, Events)
UNKNOWN_OF(WBEM_QUERY_SINK, Queries)
UNKNOWN_OF(EVENT_SECURITY, EventSecurity)
UNKNOWN_OF(PROVIDER_IDENTITY, Registration)
UNKNOWN_OF(CONSUMER_PROVIDER, Consumers)
UNKNOWN_OF(CONSUMER_SINK, ConsumerSink)
UNKNOWN_OF(CLIENT_SECURITY, Security)

/*---------------------------------------------------------------------------
  Its start. How it went the provider says to a sink.
---------------------------------------------------------------------------*/
typedef struct {
    INIT_SINK        Sink;
    LONG volatile    References, IsTold;
    LOADED_PROVIDER *Provider;                          /* with a reference */
    INIT_SINK       *ServicesSink;                      /* NULL when the provider is loaded again from here */
    HANDLE           Over;                              /* ... and this one, too, when the service starts it */
    LONG             Status;
} START_SINK;

static HRESULT WINAPI StartQueryInterface(INIT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const EXWMI_GUID initSink = EXWMI_IID_PROVIDER_INIT_SINK;
    if (object == NULL) return E_POINTER_;
    *object = ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &initSink) ? self : NULL;
    if (*object == NULL) return E_NOINTERFACE_;
    self->Methods->AddRef(self);
    return S_OK_;
}
static ULONG WINAPI StartAddRef(INIT_SINK *self) { return (ULONG)InterlockedIncrement(&((START_SINK *)self)->References); }
static ULONG WINAPI StartRelease(INIT_SINK *self)
{
    START_SINK *sink = (START_SINK *)self;
    LONG remaining = InterlockedDecrement(&sink->References);
    if (remaining == 0) {
        ReleaseUnknown(sink->ServicesSink);
        if (sink->Over != NULL) CloseHandle(sink->Over);
        ExwbemReleaseLoaded(sink->Provider);
        ExwbemFree(sink);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static void StartIsOver(START_SINK *sink, HRESULT result)
{
    if (InterlockedIncrement(&sink->IsTold) != 1) return;
    sink->Status = result;
    if (EXWMI_SUCCEEDED(result)) sink->Provider->IsStarted = TRUE;
    ExwbemTellOfStart(sink->Provider, result);
    if (sink->Over != NULL) SetEvent(sink->Over);
}

static HRESULT WINAPI StartSetStatus(INIT_SINK *self, LONG status, LONG flags)
{
    START_SINK *sink = (START_SINK *)self;
    StartIsOver(sink, status);
    return sink->ServicesSink != NULL ? sink->ServicesSink->Methods->SetStatus(sink->ServicesSink, status, flags) : S_OK_;
}

static START_SINK *MakeStartSink(LOADED_PROVIDER *provider, INIT_SINK *servicesSink)
{
    static const INIT_SINK_METHODS methods = { StartQueryInterface, StartAddRef, StartRelease, StartSetStatus };
    START_SINK *sink = (START_SINK *)ExwbemAllocate(sizeof(*sink));
    if (sink == NULL) return NULL;
    sink->Sink.Methods = &methods;
    sink->References = 1;
    sink->IsTold = 0;
    sink->Provider = provider;
    sink->ServicesSink = servicesSink;
    sink->Status = S_OK_;
    sink->Over = servicesSink == NULL ? CreateEventW(NULL, TRUE, FALSE, NULL) : NULL;
    if (servicesSink == NULL && sink->Over == NULL) { ExwbemFree(sink); return NULL; }
    if (servicesSink != NULL) servicesSink->Methods->AddRef(servicesSink);
    ExwbemHoldLoaded(provider);
    InterlockedIncrement(&g_liveObjects);
    return sink;
}

/* Once for each: the service starts a provider right after it has made it. */
static void RememberStart(LOADED_PROVIDER *provider, LPCWSTR user, LONG flags, LPCWSTR namespaceName, LPCWSTR locale, WBEM_SERVICES *services)
{
    ForgetStart(provider);
    EnterCriticalSection(&provider->Lock);
    provider->NamespaceName = namespaceName != NULL ? ExWmiNamespaceOf(namespaceName) : NULL;     /* the event system names the server, too */
    provider->User = user != NULL ? SysAllocString(user) : NULL;
    provider->Locale = locale != NULL ? SysAllocString(locale) : NULL;
    provider->InitFlags = flags;
    if (services != NULL) services->Methods->AddRef(services);
    provider->Namespace = services;
    LeaveCriticalSection(&provider->Lock);
}

/* What goes with an event provider's start, the caller's to release. Windows XP's event
   system says in it when it is starting itself and not at work for a program: for
   trnsprov.dll this is the moment of its MSFT_TransientRebootEvent. Windows 2000's puts the
   call that has started it aside for that time (CoSwitchCallContext in CEss::Initialize), so
   a start without a call is one of these. */
static WBEM_CONTEXT *ContextOfStart(const LOADED_PROVIDER *provider, WBEM_CONTEXT *given)
{
    WBEM_CONTEXT *context = NULL;
    COM_UNKNOWN *call = NULL;
    WMI_VALUE isStarting = { VT_BOOL_, { 0 }, { 0 } };
    if (provider->IsForEvents && EXWMI_FAILED(CoGetCallContext(&kIidServerSecurity, (PVOID *)&call))) {
        HRESULT result = given != NULL ? given->Methods->Clone(given, &context)
                                       : CoCreateInstance(&kClsidContext, NULL, CLSCTX_INPROC_SERVER_, &kIidContext, (PVOID *)&context);
        if (EXWMI_FAILED(result)) context = NULL;
    }
    ReleaseUnknown(call);
    if (context == NULL) {
        if (given != NULL) given->Methods->AddRef(given);
        return given;
    }
    isStarting.Truth = VARIANT_TRUE_;
    context->Methods->SetValue(context, L"__EssInInitialize", 0, &isStarting);
    return context;
}

static HRESULT WINAPI InitInitialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                     WBEM_SERVICES *services, PVOID context, INIT_SINK *servicesSink)
{
    LOADED_PROVIDER *provider = ((LOADED_INTERFACE *)self)->Provider;
    START_SINK *sink;
    PVOID held;
    PROVIDER_INIT *own;
    WBEM_CONTEXT *ofTheStart;
    HRESULT result;
    RememberStart(provider, user, flags, namespaceName, locale, services);
    if (!ExwbemIsNameRight(provider->Record, namespaceName)) {
        SysFreeString(provider->Name);                  /* no provider was held up to now that has asked for it */
        provider->Name = NULL;
    }
    provider->Record = NULL;
    if (IsDisabled(provider->NamespaceName, provider->Name)) {
        LetOwnGo(provider);          /* requests will say why there is none */
        if (servicesSink != NULL) servicesSink->Methods->SetStatus(servicesSink, WBEM_S_INITIALIZED_, 0);
        return S_OK_;
    }
    result = BeginRequest(self, REQUEST_NOT_COUNTED, &held);
    if (EXWMI_FAILED(result)) return result;
    own = (PROVIDER_INIT *)held;
    sink = servicesSink != NULL ? MakeStartSink(provider, servicesSink) : NULL;
    ofTheStart = ContextOfStart(provider, (WBEM_CONTEXT *)context);
    result = own->Methods->Initialize(own, user, flags, namespaceName, locale, services, ofTheStart, sink != NULL ? &sink->Sink : servicesSink);
    ReleaseUnknown(ofTheStart);
    own->Methods->Release(own);
    if (sink != NULL) {
        if (EXWMI_FAILED(result)) StartIsOver(sink, result);
        sink->Sink.Methods->Release(&sink->Sink);
    } else {
        provider->IsStarted = EXWMI_SUCCEEDED(result);
    }
    return result;
}

/*---------------------------------------------------------------------------
  The requests.
---------------------------------------------------------------------------*/
static HRESULT WINAPI ServicesOpenNamespace(WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult)
PASS_ON(WBEM_SERVICES, REQUEST_NOT_COUNTED, OpenNamespace(own, name, flags, context, opened, callResult))
static HRESULT WINAPI ServicesCancelAsyncCall(WBEM_SERVICES *self, PVOID sink)
{
    PVOID held, told = ExwbemFindToldSink(sink);                        /* the one the provider has got */
    HRESULT result = BeginRequest(self, REQUEST_NOT_COUNTED, &held);
    if (EXWMI_SUCCEEDED(result)) {
        WBEM_SERVICES *own = (WBEM_SERVICES *)held;
        result = own->Methods->CancelAsyncCall(own, told != NULL ? told : sink);
        own->Methods->Release(own);
    }
    ReleaseUnknown(told);
    return result;
}
static HRESULT WINAPI ServicesQueryObjectSink(WBEM_SERVICES *self, LONG flags, PVOID *sink)
PASS_ON(WBEM_SERVICES, REQUEST_NOT_COUNTED, QueryObjectSink(own, flags, sink))
static HRESULT WINAPI ServicesGetObject(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
PASS_ON(WBEM_SERVICES, REQUEST_GET_OBJECT, GetObject(own, path, flags, context, object, callResult))
static HRESULT WINAPI ServicesGetObjectAsync(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_GET_OBJECT, &sink, DETAILS(.First = path, .Flags = flags),
                 GetObjectAsync(own, path, flags, context, sink))
static HRESULT WINAPI ServicesPutClass(WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID *callResult)
PASS_ON(WBEM_SERVICES, REQUEST_PUT_CLASS, PutClass(own, object, flags, context, callResult))
static HRESULT WINAPI ServicesPutClassAsync(WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_PUT_CLASS, &sink, DETAILS(.Object = (WBEM_OBJECT *)object, .Flags = flags),
                 PutClassAsync(own, object, flags, context, sink))
static HRESULT WINAPI ServicesDeleteClass(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *callResult)
PASS_ON(WBEM_SERVICES, REQUEST_DELETE_CLASS, DeleteClass(own, className, flags, context, callResult))
static HRESULT WINAPI ServicesDeleteClassAsync(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_DELETE_CLASS, &sink, DETAILS(.First = className, .Flags = flags),
                 DeleteClassAsync(own, className, flags, context, sink))
static HRESULT WINAPI ServicesCreateClassEnum(WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID *enumerator)
PASS_ON(WBEM_SERVICES, REQUEST_ENUMERATE_CLASSES, CreateClassEnum(own, superclass, flags, context, enumerator))
static HRESULT WINAPI ServicesCreateClassEnumAsync(WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_ENUMERATE_CLASSES, &sink, DETAILS(.First = superclass, .Flags = flags),
                 CreateClassEnumAsync(own, superclass, flags, context, sink))
static HRESULT WINAPI ServicesPutInstance(WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID *callResult)
PASS_ON(WBEM_SERVICES, REQUEST_PUT_INSTANCE, PutInstance(own, instance, flags, context, callResult))
static HRESULT WINAPI ServicesPutInstanceAsync(WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_PUT_INSTANCE, &sink, DETAILS(.Object = (WBEM_OBJECT *)instance, .Flags = flags),
                 PutInstanceAsync(own, instance, flags, context, sink))
static HRESULT WINAPI ServicesDeleteInstance(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *callResult)
PASS_ON(WBEM_SERVICES, REQUEST_DELETE_INSTANCE, DeleteInstance(own, path, flags, context, callResult))
static HRESULT WINAPI ServicesDeleteInstanceAsync(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_DELETE_INSTANCE, &sink, DETAILS(.First = path, .Flags = flags),
                 DeleteInstanceAsync(own, path, flags, context, sink))
static HRESULT WINAPI ServicesCreateInstanceEnum(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *enumerator)
PASS_ON(WBEM_SERVICES, REQUEST_ENUMERATE_INSTANCES, CreateInstanceEnum(own, className, flags, context, enumerator))
static HRESULT WINAPI ServicesCreateInstanceEnumAsync(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_ENUMERATE_INSTANCES, &sink, DETAILS(.First = className, .Flags = flags),
                 CreateInstanceEnumAsync(own, className, flags, context, sink))
static HRESULT WINAPI ServicesExecQuery(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator)
PASS_ON(WBEM_SERVICES, REQUEST_QUERY, ExecQuery(own, language, query, flags, context, enumerator))
static HRESULT WINAPI ServicesExecQueryAsync(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_QUERY, &sink, DETAILS(.First = language, .Second = query, .Flags = flags),
                 ExecQueryAsync(own, language, query, flags, context, sink))
static HRESULT WINAPI ServicesExecNotificationQuery(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator)
PASS_ON(WBEM_SERVICES, REQUEST_NOT_COUNTED, ExecNotificationQuery(own, language, query, flags, context, enumerator))
static HRESULT WINAPI ServicesExecNotificationQueryAsync(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink)
PASS_ON(WBEM_SERVICES, REQUEST_NOT_COUNTED, ExecNotificationQueryAsync(own, language, query, flags, context, sink))
static HRESULT WINAPI ServicesExecMethod(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output,
                                         PVOID *callResult)
PASS_ON(WBEM_SERVICES, REQUEST_CALL_METHOD, ExecMethod(own, path, method, flags, context, input, output, callResult))
static HRESULT WINAPI ServicesExecMethodAsync(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID sink)
PASS_ON_AND_TELL(WBEM_SERVICES, REQUEST_CALL_METHOD, &sink, DETAILS(.First = path, .Second = method, .Object = (WBEM_OBJECT *)input, .Flags = flags),
                 ExecMethodAsync(own, path, method, flags, context, input, sink))

static HRESULT WINAPI PropertiesGetProperty(PROPERTY_PROVIDER *self, LONG flags, BSTR locale, BSTR classContext, BSTR instanceContext,
                                            BSTR propertyContext, WMI_VALUE *value)
PASS_ON(PROPERTY_PROVIDER, REQUEST_GET_PROPERTY, GetProperty(own, flags, locale, classContext, instanceContext, propertyContext, value))
static HRESULT WINAPI PropertiesPutProperty(PROPERTY_PROVIDER *self, LONG flags, BSTR locale, BSTR classContext, BSTR instanceContext,
                                            BSTR propertyContext, const WMI_VALUE *value)
PASS_ON(PROPERTY_PROVIDER, REQUEST_PUT_PROPERTY, PutProperty(own, flags, locale, classContext, instanceContext, propertyContext, value))

static HRESULT WINAPI PerformanceQueryInstances(PERFORMANCE_PROVIDER *self, PVOID services, LPWSTR className, LONG flags, PVOID context, PVOID sink)
PASS_ON(PERFORMANCE_PROVIDER, REQUEST_QUERY_INSTANCES, QueryInstances(own, services, className, flags, context, sink))
static HRESULT WINAPI PerformanceCreateRefresher(PERFORMANCE_PROVIDER *self, PVOID services, LONG flags, PVOID *refresher)
PASS_ON(PERFORMANCE_PROVIDER, REQUEST_CREATE_REFRESHER, CreateRefresher(own, services, flags, refresher))
static HRESULT WINAPI PerformanceCreateRefreshableObject(PERFORMANCE_PROVIDER *self, PVOID services, PVOID model, PVOID refresher, LONG flags,
                                                         PVOID context, PVOID *object, LONG *id)
PASS_ON(PERFORMANCE_PROVIDER, REQUEST_CREATE_REFRESHED_OBJECT, CreateRefreshableObject(own, services, model, refresher, flags, context, object, id))
static HRESULT WINAPI PerformanceStopRefreshing(PERFORMANCE_PROVIDER *self, PVOID refresher, LONG id, LONG flags)
PASS_ON(PERFORMANCE_PROVIDER, REQUEST_STOP_REFRESHING, StopRefreshing(own, refresher, id, flags))
static HRESULT WINAPI PerformanceCreateRefreshableEnum(PERFORMANCE_PROVIDER *self, PVOID services, LPCWSTR className, PVOID refresher, LONG flags,
                                                       PVOID context, PVOID enumerator, LONG *id)
PASS_ON(PERFORMANCE_PROVIDER, REQUEST_CREATE_REFRESHED_LIST,
        CreateRefreshableEnum(own, services, className, refresher, flags, context, enumerator, id))
static HRESULT WINAPI PerformanceGetObjects(PERFORMANCE_PROVIDER *self, PVOID services, LONG count, PVOID *objects, LONG flags, PVOID context)
PASS_ON(PERFORMANCE_PROVIDER, REQUEST_GET_OBJECTS, GetObjects(own, services, count, objects, flags, context))

static HRESULT WINAPI EventsProvideEvents(WBEM_EVENT_PROVIDER *self, WBEM_OBJECT_SINK *sink, LONG flags)
PASS_ON_AND_TELL(WBEM_EVENT_PROVIDER, REQUEST_PROVIDE_EVENTS, NULL, DETAILS(.Flags = flags),
                 ProvideEvents(own, sink, flags))
/* A provider of programs' own, which come and go behind one object (exwmidecoupled.h). */
static BOOL IsInPrograms(PVOID self)
{
    static const EXWMI_GUID decoupled = EXWMI_CLSID_DECOUPLED_PROVIDER;
    return ExWmiSameGuid(&((LOADED_INTERFACE *)self)->Provider->ClassId, &decoupled);
}

/* Whether the event system asks the provider who may listen. */
static BOOL IsAskedWhoListens(PVOID self) { return ((LOADED_INTERFACE *)self)->Provider->Own[INTERFACE_SECURITY] != NULL; }

static HRESULT WINAPI QueriesNewQuery(WBEM_QUERY_SINK *self, DWORD id, LPWSTR language, LPWSTR query)
DO_AND_TELL(WBEM_QUERY_SINK, REQUEST_NEW_QUERY, NULL, DETAILS(.First = language, .Second = query, .QueryId = id),
            ExwbemTellQuery(own, IsAskedWhoListens(self), id, language, query))
static HRESULT WINAPI QueriesCancelQuery(WBEM_QUERY_SINK *self, DWORD id)
PASS_ON_AND_TELL(WBEM_QUERY_SINK, REQUEST_CANCEL_QUERY, NULL, DETAILS(.QueryId = id),
                 CancelQuery(own, id))
static HRESULT WINAPI EventSecurityAccessCheck(EVENT_SECURITY *self, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid)
DO_AND_TELL(EVENT_SECURITY, REQUEST_ACCESS_CHECK, NULL, DETAILS(.First = language, .Second = query, .Sid = sid, .SidBytes = (DWORD)sidBytes),
            ExwbemMayListen(own, IsInPrograms(self), language, query, sidBytes, sid))
/* What there is to know of a permanent consumer. */
static PERMANENT_CONSUMER ReadConsumer(const LOADED_PROVIDER *provider, WBEM_OBJECT *object)
{
    PERMANENT_CONSUMER consumer = { NULL, ExWmiText(object, L"__PATH"), ExWmiText(object, L"__RELPATH"), ExWmiText(object, L"MachineName") };
    BSTR itsNamespace = provider->NamespaceName == NULL ? ExWmiText(object, L"__NAMESPACE") : NULL;
    LPCWSTR name = provider->NamespaceName != NULL ? provider->NamespaceName : itsNamespace;
    if (name != NULL) consumer.NamespaceName = ExWmiNamespaceOf(name);
    SysFreeString(itsNamespace);
    return consumer;
}

/* A provider of consumers gets something to do: for the first consumer it has just been
   loaded. TRUE: this is he. */
static BOOL IsFirstConsumer(LOADED_PROVIDER *provider, WBEM_OBJECT *consumer)
{
    if (provider->IsConsumersSink || consumer == NULL || InterlockedExchange(&provider->IsConsumerKnown, TRUE)) return FALSE;
    provider->Consumer = ReadConsumer(provider, consumer);
    ExwbemTellOfConsumers(provider, TRUE);
    return TRUE;
}

/* What a provider has made for a consumer gets an object like the providers' in front of it,
   whose end is his end. Without memory, or when it does not know its own interface, it stays
   alone. */
static void PutInFrontOfSink(const LOADED_PROVIDER *provider, WBEM_OBJECT *consumer, PVOID *sink)
{
    COM_UNKNOWN *own = (COM_UNKNOWN *)*sink;
    LOADED_PROVIDER *front = ExwbemMakeLoadedProvider(own, &provider->ClassId, provider->ClassContext, provider->Name);
    PVOID inFront;
    if (front == NULL) return;
    front->IsConsumersSink = TRUE;
    front->Consumer = ReadConsumer(provider, consumer);
    ExwbemTellOfConsumersSink(front, &front->Consumer, TRUE);
    if (EXWMI_SUCCEEDED(ExwbemLoadedInterface(front, &kInterfaceIds[INTERFACE_CONSUMER_SINK], &inFront))) *sink = inFront;
    else own->Methods->AddRef(own);                     /* its reference goes with the object in front */
    ExwbemReleaseLoaded(front);
}

static HRESULT WINAPI PassFindConsumer(CONSUMER_PROVIDER *self, WBEM_OBJECT *consumer, PVOID *sink)
PASS_ON(CONSUMER_PROVIDER, REQUEST_FIND_CONSUMER, FindConsumer(own, consumer, sink))
static HRESULT WINAPI ConsumersFindConsumer(CONSUMER_PROVIDER *self, WBEM_OBJECT *consumer, PVOID *sink)
{
    LOADED_PROVIDER *provider = ((LOADED_INTERFACE *)self)->Provider;
    HRESULT result;
    IsFirstConsumer(provider, consumer);
    result = PassFindConsumer(self, consumer, sink);
    if (EXWMI_SUCCEEDED(result) && consumer != NULL && sink != NULL && *sink != NULL) PutInFrontOfSink(provider, consumer, sink);
    return result;
}

static HRESULT WINAPI PassIndicateToConsumer(CONSUMER_SINK *self, WBEM_OBJECT *consumer, LONG count, WBEM_OBJECT **events)
PASS_ON(CONSUMER_SINK, REQUEST_NOT_COUNTED, IndicateToConsumer(own, consumer, count, events))
/* A provider that takes the events itself, for all its consumers. */
static HRESULT WINAPI ConsumerSinkIndicateToConsumer(CONSUMER_SINK *self, WBEM_OBJECT *consumer, LONG count, WBEM_OBJECT **events)
{
    LOADED_PROVIDER *provider = ((LOADED_INTERFACE *)self)->Provider;
    if (IsFirstConsumer(provider, consumer)) ExwbemTellOfConsumersSink(provider, &provider->Consumer, TRUE);
    return PassIndicateToConsumer(self, consumer, count, events);
}

/* The event system tells an event provider which registration it is loaded for: the name. A
   provider that does not want to know is not asked. */
static HRESULT WINAPI RegistrationSetRegistrationObject(PROVIDER_IDENTITY *self, LONG flags, WBEM_OBJECT *registration)
{
    LOADED_PROVIDER *provider = ((LOADED_INTERFACE *)self)->Provider;
    BSTR name = registration != NULL ? ExWmiText(registration, L"Name") : NULL, old = name;
    PVOID held;
    PROVIDER_IDENTITY *own;
    HRESULT result;
    if (name != NULL) {
        EnterCriticalSection(&provider->Lock);
        old = provider->Name;
        provider->Name = name;
        LeaveCriticalSection(&provider->Lock);
    }
    SysFreeString(old);
    result = BeginRequest(self, REQUEST_SET_REGISTRATION, &held);
    if (EXWMI_FAILED(result)) return S_OK_;
    own = (PROVIDER_IDENTITY *)held;
    result = own->Methods->SetRegistrationObject(own, flags, registration);
    own->Methods->Release(own);
    return result;
}

static const PROVIDER_INIT_METHODS kInitMethods = { InitQueryInterface, InitAddRef, InitRelease, InitInitialize };
static const WBEM_SERVICES_METHODS kServicesMethods = {
    ServicesQueryInterface, ServicesAddRef, ServicesRelease,
    ServicesOpenNamespace, ServicesCancelAsyncCall, ServicesQueryObjectSink,
    ServicesGetObject, ServicesGetObjectAsync,
    ServicesPutClass, ServicesPutClassAsync, ServicesDeleteClass, ServicesDeleteClassAsync,
    ServicesCreateClassEnum, ServicesCreateClassEnumAsync,
    ServicesPutInstance, ServicesPutInstanceAsync, ServicesDeleteInstance, ServicesDeleteInstanceAsync,
    ServicesCreateInstanceEnum, ServicesCreateInstanceEnumAsync,
    ServicesExecQuery, ServicesExecQueryAsync, ServicesExecNotificationQuery, ServicesExecNotificationQueryAsync,
    ServicesExecMethod, ServicesExecMethodAsync
};
static const PROPERTY_PROVIDER_METHODS kPropertiesMethods = {
    PropertiesQueryInterface, PropertiesAddRef, PropertiesRelease, PropertiesGetProperty, PropertiesPutProperty
};
static const PERFORMANCE_PROVIDER_METHODS kPerformanceMethods = {
    PerformanceQueryInterface, PerformanceAddRef, PerformanceRelease,
    PerformanceQueryInstances, PerformanceCreateRefresher, PerformanceCreateRefreshableObject, PerformanceStopRefreshing,
    PerformanceCreateRefreshableEnum, PerformanceGetObjects
};
static const WBEM_EVENT_PROVIDER_METHODS kEventsMethods = { EventsQueryInterface, EventsAddRef, EventsRelease, EventsProvideEvents };
static const WBEM_QUERY_SINK_METHODS kQueriesMethods = {
    QueriesQueryInterface, QueriesAddRef, QueriesRelease, QueriesNewQuery, QueriesCancelQuery
};
static const EVENT_SECURITY_METHODS kEventSecurityMethods = {
    EventSecurityQueryInterface, EventSecurityAddRef, EventSecurityRelease, EventSecurityAccessCheck
};
static const PROVIDER_IDENTITY_METHODS kRegistrationMethods = {
    RegistrationQueryInterface, RegistrationAddRef, RegistrationRelease, RegistrationSetRegistrationObject
};
static const CONSUMER_PROVIDER_METHODS kConsumersMethods = {
    ConsumersQueryInterface, ConsumersAddRef, ConsumersRelease, ConsumersFindConsumer
};
static const CONSUMER_SINK_METHODS kConsumerSinkMethods = {
    ConsumerSinkQueryInterface, ConsumerSinkAddRef, ConsumerSinkRelease, ConsumerSinkIndicateToConsumer
};
static const void *const kMethods[PROVIDER_INTERFACES] = {              /* as PROVIDER_INTERFACE has them */
    &kInitMethods, &kServicesMethods, &kPropertiesMethods, &kPerformanceMethods, &kEventsMethods, &kQueriesMethods,
    &kEventSecurityMethods, &kRegistrationMethods, &kConsumersMethods, &kConsumerSinkMethods,
};

/*---------------------------------------------------------------------------
  The security of a provider in another process.
---------------------------------------------------------------------------*/
/* The object of this file's that an interface pointer of the service's is, or NULL. */
static LOADED_INTERFACE *InterfaceAt(PVOID pointer)
{
    DWORD index;
    for (index = 0; index < PROVIDER_INTERFACES; index++) if (*(const void **)pointer == kMethods[index]) return (LOADED_INTERFACE *)pointer;
    return NULL;
}

/* COM's proxy for what the service means, with a reference; NULL while there is no provider. */
static PVOID ProxyFor(LOADED_PROVIDER *provider, PVOID meant)
{
    const LOADED_INTERFACE *called = InterfaceAt(meant);
    PVOID own = meant;                                  /* one the service has from the provider itself */
    EnterCriticalSection(&provider->Lock);
    if (called != NULL) own = OwnOf(called);
    else if (meant == &provider->Identity) own = provider->Provider;
    if (own != NULL) ((COM_UNKNOWN *)own)->Methods->AddRef((COM_UNKNOWN *)own);
    LeaveCriticalSection(&provider->Lock);
    return own;
}

static CLIENT_SECURITY *SecurityOf(PVOID proxy)
{
    CLIENT_SECURITY *security;
    if (proxy == NULL || EXWMI_FAILED(((COM_UNKNOWN *)proxy)->Methods->QueryInterface((COM_UNKNOWN *)proxy, &kIidClientSecurity, (PVOID *)&security)))
        return NULL;
    return security;
}

/* COM's copy of the provider's interface `index`, as it is now. */
static HRESULT CopyOwn(LOADED_PROVIDER *provider, DWORD index, PVOID *own, DWORD *timesLoaded)
{
    PVOID original;
    CLIENT_SECURITY *security;
    HRESULT result = WBEM_E_PROVIDER_DISABLED_;
    EnterCriticalSection(&provider->Lock);
    original = provider->Own[index];
    if (original != NULL) ((COM_UNKNOWN *)original)->Methods->AddRef((COM_UNKNOWN *)original);
    *timesLoaded = provider->TimesLoaded;
    LeaveCriticalSection(&provider->Lock);
    security = SecurityOf(original);
    if (security != NULL) {
        result = security->Methods->CopyProxy(security, original, own);
        security->Methods->Release(security);
    }
    ReleaseUnknown(original);
    return result;
}

/* The service keeps its copies and sets the identity each time it takes one. A copy of a
   provider that has been loaded again since then gets a new one behind it here. */
static void RenewCopy(INTERFACE_COPY *copy)
{
    LOADED_PROVIDER *provider = copy->Interface.Provider;
    PVOID own;
    DWORD timesLoaded;
    if (copy->TimesLoaded == provider->TimesLoaded || EXWMI_FAILED(CopyOwn(provider, copy->Index, &own, &timesLoaded))) return;
    EnterCriticalSection(&provider->Lock);
    if (timesLoaded == provider->TimesLoaded && provider->State != PROVIDER_UNLOADED) {
        PVOID old = copy->Own;
        copy->Own = own;
        copy->TimesLoaded = timesLoaded;
        own = old;
    }
    LeaveCriticalSection(&provider->Lock);
    ReleaseUnknown(own);
}

static HRESULT WINAPI SecurityQueryBlanket(CLIENT_SECURITY *self, PVOID proxy, DWORD *authentication, DWORD *authorization, LPWSTR *principal,
                                           DWORD *authenticationLevel, DWORD *impersonationLevel, PVOID *identity, DWORD *capabilities)
{
    PVOID own = proxy != NULL ? ProxyFor(((LOADED_INTERFACE *)self)->Provider, proxy) : NULL;
    CLIENT_SECURITY *security = SecurityOf(own);
    HRESULT result = E_INVALIDARG_;
    if (security != NULL) {
        result = security->Methods->QueryBlanket(security, own, authentication, authorization, principal, authenticationLevel, impersonationLevel,
                                                 identity, capabilities);
        security->Methods->Release(security);
    }
    ReleaseUnknown(own);
    return result;
}

static HRESULT WINAPI SecuritySetBlanket(CLIENT_SECURITY *self, PVOID proxy, DWORD authentication, DWORD authorization, LPWSTR principal,
                                         DWORD authenticationLevel, DWORD impersonationLevel, PVOID identity, DWORD capabilities)
{
    LOADED_PROVIDER *provider = ((LOADED_INTERFACE *)self)->Provider;
    LOADED_INTERFACE *called = proxy != NULL ? InterfaceAt(proxy) : NULL;
    PVOID own;
    CLIENT_SECURITY *security;
    HRESULT result;
    if (called != NULL && called->Copy != NULL) RenewCopy(called->Copy);
    own = proxy != NULL ? ProxyFor(provider, proxy) : NULL;
    security = SecurityOf(own);
    /* While the provider is unloaded there is nobody to set it for, and the request that
       follows says so. */
    result = proxy == NULL ? E_INVALIDARG_ : S_OK_;
    if (security != NULL) {
        result = security->Methods->SetBlanket(security, own, authentication, authorization, principal, authenticationLevel, impersonationLevel,
                                               identity, capabilities);
        security->Methods->Release(security);
    }
    ReleaseUnknown(own);
    return result;
}

static HRESULT WINAPI SecurityCopyProxy(CLIENT_SECURITY *self, PVOID proxy, PVOID *copied)
{
    LOADED_PROVIDER *provider = ((LOADED_INTERFACE *)self)->Provider;
    LOADED_INTERFACE *called;
    INTERFACE_COPY *copy;
    HRESULT result;
    if (proxy == NULL || copied == NULL) return E_INVALIDARG_;
    *copied = NULL;
    called = InterfaceAt(proxy);
    if (called == NULL) return E_INVALIDARG_;           /* COM does not copy an object's IUnknown either */
    copy = (INTERFACE_COPY *)ExwbemAllocateEmpty(sizeof(*copy));
    if (copy == NULL) return E_OUTOFMEMORY_;
    copy->Index = called->Copy != NULL ? called->Copy->Index : (DWORD)(called - provider->Interfaces);
    result = CopyOwn(provider, copy->Index, &copy->Own, &copy->TimesLoaded);
    if (EXWMI_FAILED(result)) {
        ExwbemFree(copy);
        return result;
    }
    copy->Interface.Methods = kMethods[copy->Index];
    copy->Interface.Provider = provider;
    copy->Interface.Copy = copy;
    copy->References = 1;
    ExwbemHoldLoaded(provider);
    InterlockedIncrement(&g_liveObjects);
    EnterCriticalSection(&provider->Lock);
    copy->Next = provider->Copies;
    provider->Copies = copy;
    LeaveCriticalSection(&provider->Lock);
    *copied = &copy->Interface;
    return S_OK_;
}

static const CLIENT_SECURITY_METHODS kSecurityOfProxy = {
    SecurityQueryInterface, SecurityAddRef, SecurityRelease, SecurityQueryBlanket, SecuritySetBlanket, SecurityCopyProxy
};

/*---------------------------------------------------------------------------
  A new one.
---------------------------------------------------------------------------*/
LOADED_PROVIDER *ExwbemMakeLoadedProvider(COM_UNKNOWN *own, const EXWMI_GUID *classId, DWORD classContext, LPCWSTR name)
{
    LOADED_PROVIDER *provider = (LOADED_PROVIDER *)ExwbemAllocateEmpty(sizeof(*provider));
    DWORD index;
    if (provider == NULL) return NULL;
    provider->Identity.Methods = &kIdentityMethods;
    for (index = 0; index < PROVIDER_INTERFACES; index++) {
        provider->Interfaces[index].Methods = kMethods[index];
        provider->Interfaces[index].Provider = provider;
    }
    provider->Security.Methods = &kSecurityOfProxy;
    provider->Security.Provider = provider;
    provider->References = 1;
    provider->ClassId = *classId;
    provider->ClassContext = classContext;
    provider->Name = name != NULL ? SysAllocString(name) : NULL;
    provider->Provider = own;
    provider->State = PROVIDER_IN_USE;
    InitializeCriticalSection(&provider->Lock);
    InterlockedIncrement(&g_liveObjects);
    EnterCriticalSection(&g_listLock);
    provider->Next = g_loaded;
    g_loaded = provider;
    LeaveCriticalSection(&g_listLock);
    return provider;
}

/*---------------------------------------------------------------------------
  Suspended, unloaded and loaded again.
---------------------------------------------------------------------------*/
static HRESULT ChangeState(LOADED_PROVIDER *provider, PROVIDER_STATE from, PROVIDER_STATE to)
{
    HRESULT result = S_OK_;                             /* also when there is nothing to change */
    EnterCriticalSection(&provider->Lock);
    if (provider->State == from) provider->State = to;
    else if (provider->State == PROVIDER_UNLOADED) result = WBEM_E_NOT_FOUND_;
    LeaveCriticalSection(&provider->Lock);
    return result;
}

HRESULT ExwbemSuspendProvider(LOADED_PROVIDER *provider) { return ChangeState(provider, PROVIDER_IN_USE, PROVIDER_SUSPENDED); }
HRESULT ExwbemResumeProvider(LOADED_PROVIDER *provider)  { return ChangeState(provider, PROVIDER_SUSPENDED, PROVIDER_IN_USE); }

HRESULT ExwbemUnloadProvider(LOADED_PROVIDER *provider)
{
    if (provider->NamespaceName == NULL || provider->Name == NULL) return WBEM_E_NOT_SUPPORTED_;        /* nobody could load it again */
    if (!Disable(provider->NamespaceName, provider->Name)) return WBEM_E_OUT_OF_MEMORY_;
    LetOwnGo(provider);
    ExwbemTellOfEnd(provider);
    return S_OK_;
}

/* The registration of an event provider, written once more. */
static HRESULT WriteEventRegistration(LPCWSTR namespaceName, LPCWSTR name)
{
    static const WCHAR kBegin[] = L"SELECT * FROM __EventProviderRegistration";
    WBEM_SERVICES *services;
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *registration;
    HRESULT result = ExWmiConnectInside(namespaceName, &services);
    if (EXWMI_FAILED(result)) return result;
    result = ExWmiQuery(services, kBegin, &found);
    if (EXWMI_SUCCEEDED(result)) {
        while ((registration = ExWmiNextFound(found)) != NULL) {
            BSTR reference = ExWmiText(registration, L"Provider");                      /* __Win32Provider.Name="..." */
            DWORD length = 0, end, index;
            while (name[length] != 0) length++;
            for (end = 0; reference != NULL && reference[end] != 0; end++) { }
            if (reference != NULL && end > length + 2 && reference[end - 1] == '"' && reference[end - length - 2] == '"') {
                reference[end - 1] = 0;
                for (index = 0; index <= length && ExWmiSmallLetter(reference[end - 1 - length + index]) == ExWmiSmallLetter(name[index]); ) index++;
                if (index > length) result = services->Methods->PutInstance(services, registration, WBEM_FLAG_UPDATE_ONLY_, NULL, NULL);
            }
            SysFreeString(reference);
            registration->Methods->Release(registration);
        }
        found->Methods->Release(found);
    }
    services->Methods->Release(services);
    return result;
}

/* A new object of the provider's class behind the same one of the service's. */
static HRESULT LoadBehind(LOADED_PROVIDER *provider)
{
    COM_UNKNOWN *own;
    PROVIDER_INIT *init = NULL;
    PVOID context = NULL;
    START_SINK *sink;
    HRESULT result = ExwbemCreateProvider(&provider->ClassId, provider->ClassContext, &kIidUnknown, &own);
    if (EXWMI_FAILED(result)) {
        ExwbemTellOfFailedClass(&provider->ClassId, provider->NamespaceName, provider->Name, result);
        return result;
    }
    if (EXWMI_SUCCEEDED(own->Methods->QueryInterface(own, &kInterfaceIds[INTERFACE_INIT], (PVOID *)&init))) {
        sink = MakeStartSink(provider, NULL);
        /* The service has always one, and the provider that pings does not start without. */
        CoCreateInstance(&kClsidContext, NULL, CLSCTX_INPROC_SERVER_, &kIidContext, &context);
        if (sink == NULL) result = WBEM_E_OUT_OF_MEMORY_;
        else {
            result = init->Methods->Initialize(init, provider->User, provider->InitFlags, provider->NamespaceName, provider->Locale,
                                               provider->Namespace, context, &sink->Sink);
            if (EXWMI_FAILED(result)) StartIsOver(sink, result);
            else if (WaitForSingleObject(sink->Over, START_AT_MOST_MS) != WAIT_OBJECT_0_) result = WBEM_E_PROVIDER_DISABLED_;
            else result = sink->Status;
            sink->Sink.Methods->Release(&sink->Sink);
        }
        ReleaseUnknown(context);
        init->Methods->Release(init);
    }
    if (EXWMI_SUCCEEDED(result)) {
        PVOID interfaces[PROVIDER_INTERFACES];
        DWORD index;
        for (index = 0; index < PROVIDER_INTERFACES; index++)
            if (EXWMI_FAILED(own->Methods->QueryInterface(own, &kInterfaceIds[index], &interfaces[index]))) interfaces[index] = NULL;
        EnterCriticalSection(&provider->Lock);
        if (provider->State == PROVIDER_UNLOADED) {
            provider->State = PROVIDER_IN_USE;
            provider->Provider = own;
            provider->TimesLoaded++;
            for (index = 0; index < REQUEST_KINDS; index++) provider->Requests[index] = 0;      /* counted anew, as on Windows XP */
            own = NULL;
            for (index = 0; index < PROVIDER_INTERFACES; index++) {
                provider->Own[index] = interfaces[index];
                interfaces[index] = NULL;
            }
        }
        LeaveCriticalSection(&provider->Lock);
        for (index = 0; index < PROVIDER_INTERFACES; index++) ReleaseUnknown(interfaces[index]);
    }
    ReleaseUnknown(own);
    return result;
}

/* The first one of that name that is unloaded, with a reference. */
static LOADED_PROVIDER *FindUnloaded(LPCWSTR namespaceName, LPCWSTR name, BOOL isForEvents)
{
    LOADED_PROVIDER *provider;
    EnterCriticalSection(&g_listLock);
    for (provider = g_loaded; provider != NULL; provider = provider->Next)
        if (provider->State == PROVIDER_UNLOADED && provider->IsForEvents == isForEvents && provider->Name != NULL &&
            provider->NamespaceName != NULL && ExWmiSameName(provider->Name, name) && ExWmiSameName(provider->NamespaceName, namespaceName)) {
            InterlockedIncrement(&provider->References);
            break;
        }
    LeaveCriticalSection(&g_listLock);
    return provider;
}

/*---------------------------------------------------------------------------
  One that is not loaded.
---------------------------------------------------------------------------*/
#define WBEM_FLAG_KEYS_ONLY_            0x4
#define CIM_REFERENCE_                  102
#define CIM_DATETIME_                   101
#define PATH_CHARACTERS                 1024

static BOOL AppendText(WCHAR *path, DWORD *length, LPCWSTR more)
{
    for (; *more != 0; more++) {
        if (*length + 1 >= PATH_CHARACTERS) return FALSE;
        path[(*length)++] = *more;
    }
    path[*length] = 0;
    return TRUE;
}

static BOOL IsServedBy(WBEM_OBJECT *definition, LPCWSTR name)
{
    QUALIFIER_SET *qualifiers;
    WMI_VALUE value;
    BOOL isIt = FALSE;
    if (EXWMI_FAILED(definition->Methods->GetQualifierSet(definition, (PVOID *)&qualifiers))) return FALSE;
    value.Kind = VT_EMPTY_;
    if (EXWMI_SUCCEEDED(qualifiers->Methods->Get(qualifiers, L"provider", 0, &value, NULL)) && value.Kind == VT_BSTR_) {
        isIt = value.Text != NULL && ExWmiSameName(value.Text, name);
        SysFreeString(value.Text);
    }
    qualifiers->Methods->Release(qualifiers);
    return isIt;
}

/* The path of an object of the class that nobody has: `Class.Key="...",Number=0`, or
   `Class=@` for a class of one object. */
static BOOL MakeUpPath(WBEM_OBJECT *definition, WCHAR *path)
{
    BSTR className = ExWmiText(definition, L"__CLASS");
    WMI_ARRAY *names = NULL;
    DWORD length = 0, index;
    LONG type;
    BOOL isRight = className != NULL && AppendText(path, &length, className) &&
                   EXWMI_SUCCEEDED(definition->Methods->GetNames(definition, NULL, WBEM_FLAG_KEYS_ONLY_, NULL, &names));
    for (index = 0; isRight && index < names->Count; index++) {
        LPCWSTR key = ((BSTR *)names->Data)[index];
        type = 0;
        definition->Methods->Get(definition, key, 0, NULL, &type, NULL);
        isRight = AppendText(path, &length, index == 0 ? L"." : L",") && AppendText(path, &length, key) &&
                  AppendText(path, &length, type == VT_BSTR_ || type == CIM_REFERENCE_ || type == CIM_DATETIME_ ? L"=\"ExWrapper: no such object\"" : L"=0");
    }
    if (isRight && names->Count == 0) isRight = AppendText(path, &length, L"=@");
    if (names != NULL) SafeArrayDestroy(names);
    SysFreeString(className);
    return isRight;
}

static BOOL IsLoaded(LPCWSTR namespaceName, LPCWSTR name)
{
    LOADED_PROVIDER *provider;
    EnterCriticalSection(&g_listLock);
    for (provider = g_loaded; provider != NULL; provider = provider->Next)
        if (provider->IsStarted && provider->State != PROVIDER_UNLOADED && provider->Name != NULL && provider->NamespaceName != NULL &&
            ExWmiSameName(provider->Name, name) && ExWmiSameName(provider->NamespaceName, namespaceName)) break;
    LeaveCriticalSection(&g_listLock);
    return provider != NULL;
}

static HRESULT HaveServiceLoad(LPCWSTR namespaceName, LPCWSTR name)
{
    WCHAR path[PATH_CHARACTERS];
    WBEM_SERVICES *services;
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *definition, *object = NULL;
    BSTR text;
    BOOL isAsked = FALSE;
    HRESULT result = ExWmiConnectInside(namespaceName, &services);
    if (EXWMI_FAILED(result)) return result;
    definition = ExWmiFindProvider(services, name);
    if (definition == NULL) result = WBEM_E_NOT_FOUND_;
    else {
        definition->Methods->Release(definition);
        result = ExWmiQuery(services, L"SELECT * FROM meta_class", &found);
    }
    if (EXWMI_SUCCEEDED(result)) {
        while (!isAsked && (definition = ExWmiNextFound(found)) != NULL) {
            if (IsServedBy(definition, name) && MakeUpPath(definition, path) && (text = SysAllocString(path)) != NULL) {
                if (EXWMI_SUCCEEDED(services->Methods->GetObject(services, text, 0, NULL, (PVOID *)&object, NULL)) && object != NULL)
                    object->Methods->Release(object);
                SysFreeString(text);
                isAsked = TRUE;
            }
            definition->Methods->Release(definition);
        }
        found->Methods->Release(found);
        result = IsLoaded(namespaceName, name) ? S_OK_ : isAsked ? WBEM_E_PROVIDER_LOAD_FAILURE_ : WBEM_E_NOT_SUPPORTED_;
    }
    services->Methods->Release(services);
    return result;
}

HRESULT ExwbemLoadProvider(LPCWSTR namespaceName, LPCWSTR name)
{
    LOADED_PROVIDER *provider;
    BOOL wasDisabled = Enable(namespaceName, name), hasFound = FALSE;
    HRESULT result = S_OK_;
    while (EXWMI_SUCCEEDED(result) && (provider = FindUnloaded(namespaceName, name, FALSE)) != NULL) {
        result = LoadBehind(provider);
        ExwbemReleaseLoaded(provider);
        hasFound = TRUE;
    }
    if (EXWMI_SUCCEEDED(result) && (provider = FindUnloaded(namespaceName, name, TRUE)) != NULL) {
        result = WriteEventRegistration(namespaceName, name);                           /* the event system lets the old one go */
        ExwbemReleaseLoaded(provider);
        hasFound = TRUE;
    }
    if (!hasFound && !IsLoaded(namespaceName, name)) result = HaveServiceLoad(namespaceName, name);
    if (EXWMI_FAILED(result) && wasDisabled) Disable(namespaceName, name);              /* it stays so, and can be tried again */
    return result;
}
