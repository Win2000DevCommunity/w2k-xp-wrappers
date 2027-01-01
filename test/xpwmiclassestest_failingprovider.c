/*===========================================================================
  xpwmiclassestest_failingprovider.c -- XPWMICF.DLL: a WMI provider that fails every second
                                        time, for the part "/again" of XPWMIC.EXE
                                        (xpwmiclassestest_again.c).

  It answers the enumeration of one class, FAILING_CLASS, with ANSWERS_OF_THE_FAILING objects.
  But each call with an odd number it refuses with E_OUTOFMEMORY: an error that is not one of
  WMI's own, after which the service takes the provider as broken, loads it anew and asks
  once more.

  A COM class of the plainest kind: nothing is counted that is not needed, and the library
  stays loaded.
===========================================================================*/
#include "xpwmiclassestest_again.h"

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *number);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *number);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);

#define HEAP_ZERO_MEMORY_               8u
#define CLASS_E_CLASSNOTAVAILABLE_      ((HRESULT)0x80040111L)
#define WBEM_E_PROVIDER_NOT_CAPABLE_    ((HRESULT)0x80041024L)
#define WORK_MS                         2       /* so long an answer takes: the others wait in the queue meanwhile */

static const EXWMI_GUID kIidUnknown = EXWMI_IID_UNKNOWN, kIidClassFactory = EXWMI_IID_CLASS_FACTORY;
static const EXWMI_GUID kIidProviderInit = EXWMI_IID_PROVIDER_INIT, kIidServices = EXWMI_IID_WBEM_SERVICES;
static const EXWMI_GUID kClass = FAILING_PROVIDER_CLSID;

static LONG volatile g_calls;

typedef struct {
    PROVIDER_INIT  Init;
    WBEM_SERVICES  Requests;
    LONG volatile  References;
    WBEM_SERVICES *Namespace;
} PROVIDER;
#define PROVIDER_OF(field, self) ((PROVIDER *)((BYTE *)(self) - __builtin_offsetof(PROVIDER, field)))

/*---------------------------------------------------------------------------
  The object.
---------------------------------------------------------------------------*/
static HRESULT Interface(PROVIDER *provider, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidProviderInit) ? (PVOID)&provider->Init
            : ExWmiSameGuid(interfaceId, &kIidServices) ? (PVOID)&provider->Requests : NULL;
    if (*object == NULL) return E_NOINTERFACE_;
    InterlockedIncrement(&provider->References);
    return S_OK_;
}

static ULONG LetGo(PROVIDER *provider)
{
    LONG left = InterlockedDecrement(&provider->References);
    if (left == 0) {
        if (provider->Namespace != NULL) provider->Namespace->Methods->Release(provider->Namespace);
        HeapFree(GetProcessHeap(), 0, provider);
    }
    return (ULONG)left;
}

#define UNKNOWN_OF(type, field) \
static HRESULT WINAPI field##QueryInterface(type *self, const EXWMI_GUID *interfaceId, PVOID *object) \
{ \
    return Interface(PROVIDER_OF(field, self), interfaceId, object); \
} \
static ULONG WINAPI field##AddRef(type *self) { return (ULONG)InterlockedIncrement(&PROVIDER_OF(field, self)->References); } \
static ULONG WINAPI field##Release(type *self) { return LetGo(PROVIDER_OF(field, self)); }
UNKNOWN_OF(PROVIDER_INIT, Init)
UNKNOWN_OF(WBEM_SERVICES, Requests)

static HRESULT WINAPI InitInitialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                     WBEM_SERVICES *services, PVOID context, INIT_SINK *sink)
{
    PROVIDER *provider = PROVIDER_OF(Init, self);
    (void)user; (void)flags; (void)namespaceName; (void)locale; (void)context;
    if (services == NULL || provider->Namespace != NULL) return WBEM_E_INVALID_PARAMETER_;
    services->Methods->AddRef(services);
    provider->Namespace = services;
    sink->Methods->SetStatus(sink, 0 /* WBEM_S_INITIALIZED */, 0);
    return S_OK_;
}

/*---------------------------------------------------------------------------
  The one request it knows.
---------------------------------------------------------------------------*/
static void GiveAnswers(WBEM_SERVICES *services, BSTR className, PVOID context, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *definition = NULL, *answer;
    WMI_VALUE number = { VT_I4_, { 0, 0, 0 }, { 0 } };
    HRESULT result = services->Methods->GetObject(services, className, 0, context, (PVOID *)&definition, NULL);
    for (number.Number = 0; number.Number < ANSWERS_OF_THE_FAILING && EXWMI_SUCCEEDED(result); number.Number++) {
        result = definition->Methods->SpawnInstance(definition, 0, &answer);
        if (EXWMI_FAILED(result)) break;
        answer->Methods->Put(answer, L"Number", 0, &number, 0);
        result = sink->Methods->Indicate(sink, 1, &answer);
        answer->Methods->Release(answer);
    }
    if (definition != NULL) definition->Methods->Release(definition);
    sink->Methods->SetStatus(sink, 0 /* WBEM_STATUS_COMPLETE */, result, NULL, NULL);
}

static HRESULT WINAPI RequestsCreateInstanceEnumAsync(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink)
{
    PROVIDER *provider = PROVIDER_OF(Requests, self);
    (void)flags;
    Sleep(WORK_MS);
    if (InterlockedIncrement(&g_calls) % 2 != 0) return E_OUTOFMEMORY_;
    GiveAnswers(provider->Namespace, className, context, (WBEM_OBJECT_SINK *)sink);
    return S_OK_;
}

/* All the others. How many parameters there are is the only difference: the method takes them
   from the stack. */
#define REFUSED(name, parameters) static HRESULT WINAPI Refused##name parameters { return WBEM_E_PROVIDER_NOT_CAPABLE_; }
REFUSED(Of1, (PVOID a, PVOID b))
REFUSED(Of2, (PVOID a, PVOID b, PVOID c))
REFUSED(Of4, (PVOID a, PVOID b, PVOID c, PVOID d, PVOID e))
REFUSED(Of5, (PVOID a, PVOID b, PVOID c, PVOID d, PVOID e, PVOID f))
REFUSED(Of7, (PVOID a, PVOID b, PVOID c, PVOID d, PVOID e, PVOID f, PVOID g, PVOID h))
REFUSED(Of6, (PVOID a, PVOID b, PVOID c, PVOID d, PVOID e, PVOID f, PVOID g))

static const PROVIDER_INIT_METHODS kInitMethods = { InitQueryInterface, InitAddRef, InitRelease, InitInitialize };
static const WBEM_SERVICES_METHODS kRequestMethods = {
    RequestsQueryInterface, RequestsAddRef, RequestsRelease,
    .OpenNamespace = (PVOID)RefusedOf5, .CancelAsyncCall = (PVOID)RefusedOf1, .QueryObjectSink = (PVOID)RefusedOf2,
    .GetObject = (PVOID)RefusedOf5, .GetObjectAsync = (PVOID)RefusedOf4, .PutClass = (PVOID)RefusedOf4, .PutClassAsync = (PVOID)RefusedOf4,
    .DeleteClass = (PVOID)RefusedOf4, .DeleteClassAsync = (PVOID)RefusedOf4, .CreateClassEnum = (PVOID)RefusedOf4,
    .CreateClassEnumAsync = (PVOID)RefusedOf4, .PutInstance = (PVOID)RefusedOf4, .PutInstanceAsync = (PVOID)RefusedOf4,
    .DeleteInstance = (PVOID)RefusedOf4, .DeleteInstanceAsync = (PVOID)RefusedOf4, .CreateInstanceEnum = (PVOID)RefusedOf4,
    .CreateInstanceEnumAsync = RequestsCreateInstanceEnumAsync, .ExecQuery = (PVOID)RefusedOf5, .ExecQueryAsync = (PVOID)RefusedOf5,
    .ExecNotificationQuery = (PVOID)RefusedOf5, .ExecNotificationQueryAsync = (PVOID)RefusedOf5,
    .ExecMethod = (PVOID)RefusedOf7, .ExecMethodAsync = (PVOID)RefusedOf6
};

/*---------------------------------------------------------------------------
  Its class.
---------------------------------------------------------------------------*/
static HRESULT WINAPI FactoryCreateInstance(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    PROVIDER *provider;
    HRESULT result;
    (void)self;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    provider = (PROVIDER *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*provider));
    if (provider == NULL) return E_OUTOFMEMORY_;
    provider->Init.Methods = &kInitMethods;
    provider->Requests.Methods = &kRequestMethods;
    provider->References = 1;
    result = Interface(provider, interfaceId, object);
    LetGo(provider);
    return result;
}

static HRESULT WINAPI FactoryQueryInterface(COM_CLASS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidClassFactory) ? (PVOID)self : NULL;
    return *object != NULL ? S_OK_ : E_NOINTERFACE_;
}
static ULONG WINAPI FactoryAddRef(COM_CLASS_FACTORY *self) { (void)self; return 2; }
static ULONG WINAPI FactoryRelease(COM_CLASS_FACTORY *self) { (void)self; return 1; }
static HRESULT WINAPI FactoryLockServer(COM_CLASS_FACTORY *self, BOOL lock) { (void)self; (void)lock; return S_OK_; }
static const COM_CLASS_FACTORY_METHODS kFactoryMethods = { FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer };
static COM_CLASS_FACTORY g_factory = { &kFactoryMethods };

HRESULT WINAPI GetClassObject(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    return ExWmiSameGuid(classId, &kClass) ? FactoryQueryInterface(&g_factory, interfaceId, object) : CLASS_E_CLASSNOTAVAILABLE_;
}

BOOL WINAPI DllEntry(HMODULE module, DWORD reason, PVOID reserved) { (void)module; (void)reason; (void)reserved; return TRUE; }
