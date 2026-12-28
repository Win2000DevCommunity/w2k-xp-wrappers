/*===========================================================================
  exwbem_namespace.c -- Windows XP's proxy of a WMI namespace (IWbemServices):
                        a program may pass its methods ordinary strings.

  WHY
  ---
  The methods of IWbemServices take BSTRs, strings whose length stands in the
  four bytes before them (SysAllocString). Very many programs, and Windows XP's
  own WMI providers, pass ordinary strings: GetObject(L"Win32_Process", ...),
  ExecQuery(L"WQL", L"SELECT ...", ...). On Windows XP that works. On Windows
  2000 the call that carries the string to the WMI service takes the four bytes
  before it, whatever they are, for its length: the call fails with
  E_OUTOFMEMORY or reads beyond the end of the program's memory. (Windows XP's
  provider of Win32_LocalTime asks for the class __InstanceModificationEvent
  like that; in front of the string in its file stands the address of a
  function, which makes a length of 1.5 GB.)

  WHAT WINDOWS XP DOES (fastprox.dll 5.1.2600.5512, read with its symbols, and
  followed live in a provider with gdb)
  ----------------------------------------------------------------------------
  COM reaches an object in another process through a proxy that the interface's
  proxy class makes. Windows 2000 registers for IWbemServices the class MIDL
  generated (wbemsvc.dll, {7C857801-7381-11CF-884D-00AA004B2E24}). Windows XP
  registers a class of fastprox.dll, {D68AF00A-29CB-43FA-8504-CE99A996D9EA}, that
  makes the same proxy and puts an object of its own (CWbemSvcWrapper) in front,
  which the program gets: each method
      * answers RPC_E_DISCONNECTED once COM has disconnected the proxy;
      * makes a true BSTR of every string (WrapBSTR; NULL stays NULL, no memory
        is WBEM_E_OUT_OF_MEMORY), calls the generated proxy and frees them;
      * for the four methods that return an enumerator, answers
        RPC_X_NULL_REF_POINTER when there is no place for it.
  On the side of the service the class hands COM the generated stub. (With the
  asynchronous methods Windows XP also tells a sink of its own unsecured kind
  which account the service runs under; Windows 2000 has no such sinks.)

  HOW IT IS DONE HERE
  -------------------
  The same class, under Windows XP's identifier, in ExWbem.dll. It is an ordinary
  proxy class: COM's proxy manager is the identity of the object (IUnknown and
  everything about security go to it), IRpcProxyBuffer is what the manager holds,
  and IWbemServices is what the program calls.

  A PROVIDER'S PROCESS THAT HAS ENDED
  -----------------------------------
  Windows 2000's WMI service calls the providers of Windows XP through this proxy,
  too: they are in a process of their own (exwmiprv.c). When that process ends in
  the middle of a request, the call fails and the service repeats it with the
  provider made anew. But it takes a request for finished only when the last
  reference to the sink it gave the provider is gone, and the process that has
  ended still holds one: COM takes back what a client held that says nothing any
  more after three pings of two minutes. The program that had asked waited six
  minutes for its answer. So the service's own objects are asked back at once
  (CoDisconnectObject) when the call says that the other process is gone. That is
  done in the service only, where each request has a sink of its own; another
  program may use one for calls to several computers.

  THE PERFORMANCE CLASSES
  -----------------------
  A class or an instance that has been written, and a class that has been deleted,
  is told to exwbem_performance.c, which waits for those of one program.

  REGISTRATION
  ------------
  As on Windows XP: the class, and the interface's ProxyStubClsid32, in whose key
  the class named before is kept ("ExWrapperPreviousClass") for
  DllUnregisterServer. When something else has registered the interface since,
  that registration stays.
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) HRESULT WINAPI CoGetClassObject(const EXWMI_GUID *classId, DWORD context, PVOID server,
                                                      const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoDisconnectObject(PVOID object, DWORD reserved);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define RPC_X_NULL_REF_POINTER_       ((HRESULT)0x800706F4L)
#define CLSCTX_INPROC_                0x3u      /* CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER, as Windows XP asks */

/* {D68AF00A-29CB-43FA-8504-CE99A996D9EA}, Windows XP's; and the generated one. */
const EXWMI_GUID kClsidNamespaceProxy =     { 0xD68AF00A, 0x29CB, 0x43FA, { 0x85, 0x04, 0xCE, 0x99, 0xA9, 0x96, 0xD9, 0xEA } };
static const EXWMI_GUID kClsidGeneratedProxy = { 0x7C857801, 0x7381, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const EXWMI_GUID kIidWbemServices =  EXWMI_IID_WBEM_SERVICES;
static const EXWMI_GUID kIidProxyBuffer =   { 0xD5F56A34, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };
static const EXWMI_GUID kIidPsFactory =     { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };

typedef struct _PROXY_BUFFER PROXY_BUFFER;                              /* IRpcProxyBuffer */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROXY_BUFFER);
    HRESULT (WINAPI *Connect)(PROXY_BUFFER *self, PVOID channel);
    void    (WINAPI *Disconnect)(PROXY_BUFFER *self);
} PROXY_BUFFER_METHODS;
struct _PROXY_BUFFER { const PROXY_BUFFER_METHODS *Methods; };

typedef struct _PS_FACTORY PS_FACTORY;                                  /* IPSFactoryBuffer */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PS_FACTORY);
    HRESULT (WINAPI *CreateProxy)(PS_FACTORY *self, COM_UNKNOWN *manager, const EXWMI_GUID *interfaceId, PROXY_BUFFER **proxy,
                                  PVOID *interfacePointer);
    HRESULT (WINAPI *CreateStub)(PS_FACTORY *self, const EXWMI_GUID *interfaceId, COM_UNKNOWN *server, PVOID *stub);
} PS_FACTORY_METHODS;
struct _PS_FACTORY { const PS_FACTORY_METHODS *Methods; };

/*---------------------------------------------------------------------------
  The proxy.
---------------------------------------------------------------------------*/
typedef struct _NAMESPACE_PROXY {
    PROXY_BUFFER   Buffer;              /* what COM's proxy manager holds                                */
    WBEM_SERVICES  Services;            /* what the program calls                                        */
    LONG volatile  References;          /* of Buffer; the program's are the manager's                    */
    COM_UNKNOWN   *Manager;             /* COM's proxy manager, the identity of the whole; not counted   */
    PROXY_BUFFER  *GeneratedBuffer;     /* the generated proxy behind this one, while connected          */
    WBEM_SERVICES *Generated;           /* its IWbemServices; lives as long as GeneratedBuffer           */
} NAMESPACE_PROXY;

static NAMESPACE_PROXY *ProxyOf(WBEM_SERVICES *services)
{
    return (NAMESPACE_PROXY *)((BYTE *)services - __builtin_offsetof(NAMESPACE_PROXY, Services));
}

/* A string of the program's as a true BSTR. */
static HRESULT CopyText(BSTR text, BSTR *copy)
{
    *copy = NULL;
    if (text == NULL) return S_OK_;
    *copy = SysAllocString(text);
    return *copy != NULL ? S_OK_ : WBEM_E_OUT_OF_MEMORY_;
}

/* Both strings of a call; what was copied is freed when the other cannot be. */
static HRESULT CopyTexts(BSTR first, BSTR second, BSTR *firstCopy, BSTR *secondCopy)
{
    HRESULT result = CopyText(first, firstCopy);
    *secondCopy = NULL;
    if (EXWMI_FAILED(result)) return result;
    result = CopyText(second, secondCopy);
    if (EXWMI_FAILED(result)) SysFreeString(*firstCopy);
    return result;
}

/* The end of a call with a sink: see "A provider's process that has ended". */
static HRESULT TakeBackSink(HRESULT result, PVOID sink)
{
    static const HRESULT kProcessIsGone[] = {
        (HRESULT)0x800706BAL,                   /* RPC_S_SERVER_UNAVAILABLE   */
        (HRESULT)0x800706BEL,                   /* RPC_S_CALL_FAILED          */
        (HRESULT)0x800706BFL,                   /* RPC_S_CALL_FAILED_DNE      */
        (HRESULT)0x80010007L,                   /* RPC_E_SERVER_DIED          */
        (HRESULT)0x80010012L,                   /* RPC_E_SERVER_DIED_DNE      */
        RPC_E_DISCONNECTED_
    };
    DWORD index;
    if (EXWMI_SUCCEEDED(result) || sink == NULL) return result;
    for (index = 0; index < sizeof(kProcessIsGone) / sizeof(kProcessIsGone[0]); index++)
        if (result == kProcessIsGone[index] && GetModuleHandleW(L"wbemcore.dll") != NULL) CoDisconnectObject(sink, 0);
    return result;
}

static HRESULT WINAPI ServicesQueryInterface(WBEM_SERVICES *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *manager = ProxyOf(self)->Manager;
    return manager->Methods->QueryInterface(manager, interfaceId, object);
}

static ULONG WINAPI ServicesAddRef(WBEM_SERVICES *self)
{
    COM_UNKNOWN *manager = ProxyOf(self)->Manager;
    return manager->Methods->AddRef(manager);
}

static ULONG WINAPI ServicesRelease(WBEM_SERVICES *self)
{
    COM_UNKNOWN *manager = ProxyOf(self)->Manager;
    return manager->Methods->Release(manager);
}

static HRESULT WINAPI ServicesOpenNamespace(WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened,
                                            PVOID *callResult)
{
    WBEM_SERVICES *generated = ProxyOf(self)->Generated;
    HRESULT result;
    BSTR copy;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    result = CopyText(name, &copy);
    if (EXWMI_FAILED(result)) return result;
    result = generated->Methods->OpenNamespace(generated, copy, flags, context, opened, callResult);
    SysFreeString(copy);
    return result;
}

static HRESULT WINAPI ServicesCancelAsyncCall(WBEM_SERVICES *self, PVOID sink)
{
    WBEM_SERVICES *generated = ProxyOf(self)->Generated;
    return generated != NULL ? generated->Methods->CancelAsyncCall(generated, sink) : RPC_E_DISCONNECTED_;
}

static HRESULT WINAPI ServicesQueryObjectSink(WBEM_SERVICES *self, LONG flags, PVOID *sink)
{
    WBEM_SERVICES *generated = ProxyOf(self)->Generated;
    return generated != NULL ? generated->Methods->QueryObjectSink(generated, flags, sink) : RPC_E_DISCONNECTED_;
}

static HRESULT WINAPI ServicesGetObject(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
{
    WBEM_SERVICES *generated = ProxyOf(self)->Generated;
    HRESULT result;
    BSTR copy;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    if (object != NULL) *object = NULL;
    result = CopyText(path, &copy);
    if (EXWMI_FAILED(result)) return result;
    result = generated->Methods->GetObject(generated, copy, flags, context, object, callResult);
    SysFreeString(copy);
    return result;
}

/* What a method has at its end: a sink, a place for the call's result, which may
   be missing, or a place for an enumerator, which may not. */
#define IS_SINK                       0
#define MAY_BE_NULL                   1
#define MUST_BE_THERE                 2

/* PutClass, PutInstance and their asynchronous forms have no string. */
#define NOBODY(what)                  ((void)0)
#define METHOD_WITHOUT_A_STRING(method, lastType, lastRule, tell) \
static HRESULT WINAPI Services##method(WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *generated = ProxyOf(self)->Generated; \
    HRESULT result; \
    if (generated == NULL) return RPC_E_DISCONNECTED_; \
    result = generated->Methods->method(generated, object, flags, context, last); \
    if (EXWMI_SUCCEEDED(result)) tell(object); \
    return lastRule == IS_SINK ? TakeBackSink(result, last) : result; \
}
METHOD_WITHOUT_A_STRING(PutClass,               PVOID *, MAY_BE_NULL, ExwbemClassIsWritten)
METHOD_WITHOUT_A_STRING(PutClassAsync,          PVOID,   IS_SINK,     NOBODY)
METHOD_WITHOUT_A_STRING(PutInstance,            PVOID *, MAY_BE_NULL, ExwbemInstanceIsWritten)
METHOD_WITHOUT_A_STRING(PutInstanceAsync,       PVOID,   IS_SINK,     NOBODY)

/* The methods with one string: a class or an object. */
#define METHOD_WITH_ONE_STRING(method, lastType, lastRule, tell) \
static HRESULT WINAPI Services##method(WBEM_SERVICES *self, BSTR text, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *generated = ProxyOf(self)->Generated; \
    HRESULT result; \
    BSTR copy; \
    if (generated == NULL) return RPC_E_DISCONNECTED_; \
    if (lastRule == MUST_BE_THERE && last == NULL) return RPC_X_NULL_REF_POINTER_; \
    result = CopyText(text, &copy); \
    if (EXWMI_FAILED(result)) return result; \
    result = generated->Methods->method(generated, copy, flags, context, last); \
    if (EXWMI_SUCCEEDED(result)) tell(copy); \
    SysFreeString(copy); \
    return lastRule == IS_SINK ? TakeBackSink(result, last) : result; \
}
METHOD_WITH_ONE_STRING(GetObjectAsync,          PVOID,   IS_SINK,       NOBODY)
METHOD_WITH_ONE_STRING(DeleteClass,             PVOID *, MAY_BE_NULL,   ExwbemClassIsDeleted)
METHOD_WITH_ONE_STRING(DeleteClassAsync,        PVOID,   IS_SINK,       NOBODY)
METHOD_WITH_ONE_STRING(CreateClassEnum,         PVOID *, MUST_BE_THERE, NOBODY)
METHOD_WITH_ONE_STRING(CreateClassEnumAsync,    PVOID,   IS_SINK,       NOBODY)
METHOD_WITH_ONE_STRING(DeleteInstance,          PVOID *, MAY_BE_NULL,   NOBODY)
METHOD_WITH_ONE_STRING(DeleteInstanceAsync,     PVOID,   IS_SINK,       NOBODY)
METHOD_WITH_ONE_STRING(CreateInstanceEnum,      PVOID *, MUST_BE_THERE, NOBODY)
METHOD_WITH_ONE_STRING(CreateInstanceEnumAsync, PVOID,   IS_SINK,       NOBODY)

/* The four queries: a language and a query. */
#define METHOD_WITH_A_QUERY(method, lastType, lastRule) \
static HRESULT WINAPI Services##method(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *generated = ProxyOf(self)->Generated; \
    BSTR languageCopy, queryCopy; \
    HRESULT result; \
    if (generated == NULL) return RPC_E_DISCONNECTED_; \
    if (lastRule == MUST_BE_THERE && last == NULL) return RPC_X_NULL_REF_POINTER_; \
    result = CopyTexts(language, query, &languageCopy, &queryCopy); \
    if (EXWMI_FAILED(result)) return result; \
    result = generated->Methods->method(generated, languageCopy, queryCopy, flags, context, last); \
    SysFreeString(queryCopy); \
    SysFreeString(languageCopy); \
    return lastRule == IS_SINK ? TakeBackSink(result, last) : result; \
}
METHOD_WITH_A_QUERY(ExecQuery,                  PVOID *, MUST_BE_THERE)
METHOD_WITH_A_QUERY(ExecQueryAsync,             PVOID,   IS_SINK)
METHOD_WITH_A_QUERY(ExecNotificationQuery,      PVOID *, MUST_BE_THERE)
METHOD_WITH_A_QUERY(ExecNotificationQueryAsync, PVOID,   IS_SINK)

static HRESULT WINAPI ServicesExecMethod(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input,
                                         PVOID *output, PVOID *callResult)
{
    WBEM_SERVICES *generated = ProxyOf(self)->Generated;
    BSTR pathCopy, methodCopy;
    HRESULT result;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    result = CopyTexts(path, method, &pathCopy, &methodCopy);
    if (EXWMI_FAILED(result)) return result;
    result = generated->Methods->ExecMethod(generated, pathCopy, methodCopy, flags, context, input, output, callResult);
    SysFreeString(methodCopy);
    SysFreeString(pathCopy);
    return result;
}

static HRESULT WINAPI ServicesExecMethodAsync(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input,
                                              PVOID sink)
{
    WBEM_SERVICES *generated = ProxyOf(self)->Generated;
    BSTR pathCopy, methodCopy;
    HRESULT result;
    if (generated == NULL) return RPC_E_DISCONNECTED_;
    result = CopyTexts(path, method, &pathCopy, &methodCopy);
    if (EXWMI_FAILED(result)) return result;
    result = generated->Methods->ExecMethodAsync(generated, pathCopy, methodCopy, flags, context, input, sink);
    SysFreeString(methodCopy);
    SysFreeString(pathCopy);
    return TakeBackSink(result, sink);
}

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

/*---------------------------------------------------------------------------
  The proxy as COM's proxy manager sees it.
---------------------------------------------------------------------------*/
static HRESULT WINAPI BufferQueryInterface(PROXY_BUFFER *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    NAMESPACE_PROXY *proxy = (NAMESPACE_PROXY *)self;
    if (ExWmiSameGuid(interfaceId, &kIidWbemServices)) {
        *object = &proxy->Services;
        proxy->Services.Methods->AddRef(&proxy->Services);
        return S_OK_;
    }
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidProxyBuffer)) return E_NOINTERFACE_;
    *object = self;
    self->Methods->AddRef(self);
    return S_OK_;
}

static ULONG WINAPI BufferAddRef(PROXY_BUFFER *self)
{
    return (ULONG)InterlockedIncrement(&((NAMESPACE_PROXY *)self)->References);
}

static ULONG WINAPI BufferRelease(PROXY_BUFFER *self)
{
    LONG remaining = InterlockedDecrement(&((NAMESPACE_PROXY *)self)->References);
    if (remaining == 0) {
        self->Methods->Disconnect(self);
        ExwbemFree(self);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static HRESULT GetGeneratedFactory(PS_FACTORY **factory)
{
    return CoGetClassObject(&kClsidGeneratedProxy, CLSCTX_INPROC_, NULL, &kIidPsFactory, (PVOID *)factory);
}

/* The generated proxy is made and connected. */
static HRESULT WINAPI BufferConnect(PROXY_BUFFER *self, PVOID channel)
{
    NAMESPACE_PROXY *proxy = (NAMESPACE_PROXY *)self;
    PROXY_BUFFER *buffer = NULL;
    WBEM_SERVICES *services = NULL;
    PS_FACTORY *factory;
    HRESULT result;

    if (proxy->GeneratedBuffer != NULL) return E_UNEXPECTED_;
    result = GetGeneratedFactory(&factory);
    if (EXWMI_FAILED(result)) return result;
    result = factory->Methods->CreateProxy(factory, proxy->Manager, &kIidWbemServices, &buffer, (PVOID *)&services);
    factory->Methods->Release(factory);
    if (EXWMI_FAILED(result)) return result;
    /* The interface came with a reference to the proxy manager. Kept, it would
       keep the manager alive by the proxy it holds itself. */
    services->Methods->Release(services);
    result = buffer->Methods->Connect(buffer, channel);
    if (EXWMI_FAILED(result)) {
        buffer->Methods->Release(buffer);
        return result;
    }
    proxy->GeneratedBuffer = buffer;
    proxy->Generated = services;
    return S_OK_;
}

static void WINAPI BufferDisconnect(PROXY_BUFFER *self)
{
    NAMESPACE_PROXY *proxy = (NAMESPACE_PROXY *)self;
    PROXY_BUFFER *buffer = proxy->GeneratedBuffer;
    proxy->Generated = NULL;
    proxy->GeneratedBuffer = NULL;
    if (buffer == NULL) return;
    buffer->Methods->Disconnect(buffer);
    buffer->Methods->Release(buffer);
}

static const PROXY_BUFFER_METHODS kBufferMethods = {
    BufferQueryInterface, BufferAddRef, BufferRelease, BufferConnect, BufferDisconnect
};

/*---------------------------------------------------------------------------
  The class: one object, as long as the module is loaded.
---------------------------------------------------------------------------*/
static HRESULT WINAPI PsFactoryQueryInterface(PS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidPsFactory)) return E_NOINTERFACE_;
    *object = self;
    self->Methods->AddRef(self);
    return S_OK_;
}

static ULONG WINAPI PsFactoryAddRef(PS_FACTORY *self)
{
    (void)self;
    return (ULONG)InterlockedIncrement(&g_liveObjects);
}

static ULONG WINAPI PsFactoryRelease(PS_FACTORY *self)
{
    (void)self;
    return (ULONG)InterlockedDecrement(&g_liveObjects);
}

static HRESULT WINAPI PsFactoryCreateProxy(PS_FACTORY *self, COM_UNKNOWN *manager, const EXWMI_GUID *interfaceId, PROXY_BUFFER **buffer,
                                           PVOID *interfacePointer)
{
    NAMESPACE_PROXY *proxy;
    (void)self;
    *buffer = NULL;
    *interfacePointer = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidWbemServices)) return E_NOINTERFACE_;
    proxy = (NAMESPACE_PROXY *)ExwbemAllocate(sizeof(*proxy));
    if (proxy == NULL) return E_OUTOFMEMORY_;
    proxy->Buffer.Methods = &kBufferMethods;
    proxy->Services.Methods = &kServicesMethods;
    proxy->References = 1;
    proxy->Manager = manager;
    proxy->GeneratedBuffer = NULL;
    proxy->Generated = NULL;
    InterlockedIncrement(&g_liveObjects);
    *buffer = &proxy->Buffer;
    *interfacePointer = &proxy->Services;
    proxy->Services.Methods->AddRef(&proxy->Services);
    return S_OK_;
}

static HRESULT WINAPI PsFactoryCreateStub(PS_FACTORY *self, const EXWMI_GUID *interfaceId, COM_UNKNOWN *server, PVOID *stub)
{
    PS_FACTORY *factory;
    HRESULT result;
    (void)self;
    *stub = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidWbemServices)) return E_NOINTERFACE_;
    result = GetGeneratedFactory(&factory);
    if (EXWMI_FAILED(result)) return result;
    result = factory->Methods->CreateStub(factory, interfaceId, server, stub);
    factory->Methods->Release(factory);
    return result;
}

static const PS_FACTORY_METHODS kPsFactoryMethods = {
    PsFactoryQueryInterface, PsFactoryAddRef, PsFactoryRelease, PsFactoryCreateProxy, PsFactoryCreateStub
};
static PS_FACTORY g_psFactory = { &kPsFactoryMethods };

HRESULT ExwbemGetNamespaceProxyFactory(const EXWMI_GUID *interfaceId, PVOID *object)
{
    return PsFactoryQueryInterface(&g_psFactory, interfaceId, object);
}

/*---------------------------------------------------------------------------
  Registration.
---------------------------------------------------------------------------*/
static const WCHAR kInterfaceKey[] = L"SOFTWARE\\Classes\\Interface\\{9556DC99-828C-11CF-A37E-00AA003240C7}\\ProxyStubClsid32";
static const WCHAR kClassKey[] = L"SOFTWARE\\Classes\\CLSID\\{D68AF00A-29CB-43FA-8504-CE99A996D9EA}";
static const WCHAR kClassServerKey[] = L"SOFTWARE\\Classes\\CLSID\\{D68AF00A-29CB-43FA-8504-CE99A996D9EA}\\InprocServer32";
static const WCHAR kClassText[] = L"{D68AF00A-29CB-43FA-8504-CE99A996D9EA}";
static const WCHAR kGeneratedClassText[] = L"{7C857801-7381-11CF-884D-00AA004B2E24}";
static const WCHAR kPreviousClassValue[] = L"ExWrapperPreviousClass";

BOOL ExwbemRegisterNamespaceProxy(LPCWSTR modulePath)
{
    WCHAR current[MAX_PATH + 1];
    HKEY key;
    BOOL ok;
    /* The class first: the interface must never name one that is not there. */
    if (!ExwbemWriteStringIn(kClassKey, NULL, L"Windows XP's proxy of a WMI namespace (ExWrapper)") ||
        !ExwbemWriteStringIn(kClassServerKey, NULL, modulePath) || !ExwbemWriteStringIn(kClassServerKey, L"ThreadingModel", L"Both"))
        return FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInterfaceKey, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0) return FALSE;
    ok = TRUE;
    if (!ExwbemReadString(key, NULL, current)) ok = ExwbemWriteString(key, kPreviousClassValue, kGeneratedClassText);
    else if (lstrcmpiW(current, kClassText) != 0) ok = ExwbemWriteString(key, kPreviousClassValue, current);
    ok = ok && ExwbemWriteString(key, NULL, kClassText);
    RegCloseKey(key);
    return ok;
}

BOOL ExwbemUnregisterNamespaceProxy(void)
{
    WCHAR current[MAX_PATH + 1], previous[MAX_PATH + 1];
    HKEY key;
    BOOL ok = TRUE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInterfaceKey, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) == 0) {
        if (ExwbemReadString(key, NULL, current) && lstrcmpiW(current, kClassText) == 0)
            ok = ExwbemWriteString(key, NULL, ExwbemReadString(key, kPreviousClassValue, previous) ? previous : kGeneratedClassText);
        if (ok) RegDeleteValueW(key, kPreviousClassValue);
        RegCloseKey(key);
    }
    if (ok) {                                                   /* the interface no longer names it */
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kClassServerKey);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kClassKey);
    }
    return ok;
}
