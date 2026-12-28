/*===========================================================================
  exwbem_proxy.c -- the COM side of a proxy that stands in front of another one.

  COM reaches an object in another process through a proxy, which the interface's
  proxy class makes (IPSFactoryBuffer). For the interfaces of WMI that is the class
  MIDL generated (wbemsvc.dll). Two of them have a proxy of this module's in front
  of it: IWbemServices, as on Windows XP (exwbem_namespace.c), and IWbemFilterProxy
  (exwbem_filters.c). Each file has the methods; everything the two have in common
  is here:

    - COM's proxy manager is the identity of the object: IUnknown and everything
      about security go to it (ExwbemProxyQueryInterface and its companions, the
      first three methods of each table).
    - IRpcProxyBuffer is what the manager holds. Connect makes the generated proxy
      and connects it, Disconnect lets it go.
    - On the side of the object the class hands COM the generated stub.

  REGISTRATION
  ------------
  The class, and the interface's ProxyStubClsid32, in whose key the class named
  before is kept ("ExWrapperPreviousClass") for DllUnregisterServer. When something
  else has registered the interface since, that registration stays.
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) HRESULT WINAPI CoGetClassObject(const EXWMI_GUID *classId, DWORD context, PVOID server,
                                                      const EXWMI_GUID *interfaceId, PVOID *object);

#define CLSCTX_INPROC_                0x3u      /* CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER, as Windows XP asks */

static const EXWMI_GUID kClsidGeneratedProxy = { 0x7C857801, 0x7381, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const WCHAR      kGeneratedClassText[] = L"{7C857801-7381-11CF-884D-00AA004B2E24}";
static const EXWMI_GUID kIidProxyBuffer =   { 0xD5F56A34, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };
static const EXWMI_GUID kIidPsFactory =     { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };

static const FRONTED_INTERFACE *const kFrontedInterfaces[] = { &g_frontedNamespace, &g_frontedFilters };
#define FRONTED_INTERFACES (sizeof(kFrontedInterfaces) / sizeof(kFrontedInterfaces[0]))

typedef struct _PS_FACTORY PS_FACTORY;                                  /* IPSFactoryBuffer */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PS_FACTORY);
    HRESULT (WINAPI *CreateProxy)(PS_FACTORY *self, COM_UNKNOWN *manager, const EXWMI_GUID *interfaceId, PROXY_BUFFER **proxy,
                                  PVOID *interfacePointer);
    HRESULT (WINAPI *CreateStub)(PS_FACTORY *self, const EXWMI_GUID *interfaceId, COM_UNKNOWN *server, PVOID *stub);
} PS_FACTORY_METHODS;
struct _PS_FACTORY { const PS_FACTORY_METHODS *Methods; };

/*---------------------------------------------------------------------------
  The interface as the program sees it: its IUnknown.
---------------------------------------------------------------------------*/
FRONT_PROXY *ExwbemProxyOf(PVOID interfacePointer)
{
    return (FRONT_PROXY *)((BYTE *)interfacePointer - __builtin_offsetof(FRONT_PROXY, Methods));
}

HRESULT WINAPI ExwbemProxyQueryInterface(PVOID self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *manager = ExwbemProxyOf(self)->Manager;
    return manager->Methods->QueryInterface(manager, interfaceId, object);
}

ULONG WINAPI ExwbemProxyAddRef(PVOID self)
{
    COM_UNKNOWN *manager = ExwbemProxyOf(self)->Manager;
    return manager->Methods->AddRef(manager);
}

ULONG WINAPI ExwbemProxyRelease(PVOID self)
{
    COM_UNKNOWN *manager = ExwbemProxyOf(self)->Manager;
    return manager->Methods->Release(manager);
}

BOOL ExwbemIsProcessGone(HRESULT result)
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
    for (index = 0; index < sizeof(kProcessIsGone) / sizeof(kProcessIsGone[0]); index++)
        if (result == kProcessIsGone[index]) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  The proxy as COM's proxy manager sees it.
---------------------------------------------------------------------------*/
static HRESULT WINAPI BufferQueryInterface(PROXY_BUFFER *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    FRONT_PROXY *proxy = (FRONT_PROXY *)self;
    if (ExWmiSameGuid(interfaceId, &proxy->Interface->InterfaceId)) {
        *object = &proxy->Methods;
        ExwbemProxyAddRef(*object);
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
    return (ULONG)InterlockedIncrement(&((FRONT_PROXY *)self)->References);
}

static ULONG WINAPI BufferRelease(PROXY_BUFFER *self)
{
    LONG remaining = InterlockedDecrement(&((FRONT_PROXY *)self)->References);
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
    FRONT_PROXY *proxy = (FRONT_PROXY *)self;
    PROXY_BUFFER *buffer = NULL;
    COM_UNKNOWN *generated = NULL;
    PS_FACTORY *factory;
    HRESULT result;

    if (proxy->GeneratedBuffer != NULL) return E_UNEXPECTED_;
    result = GetGeneratedFactory(&factory);
    if (EXWMI_FAILED(result)) return result;
    result = factory->Methods->CreateProxy(factory, proxy->Manager, &proxy->Interface->InterfaceId, &buffer, (PVOID *)&generated);
    factory->Methods->Release(factory);
    if (EXWMI_FAILED(result)) return result;
    /* The interface came with a reference to the proxy manager. Kept, it would
       keep the manager alive by the proxy it holds itself. */
    generated->Methods->Release(generated);
    result = buffer->Methods->Connect(buffer, channel);
    if (EXWMI_FAILED(result)) {
        buffer->Methods->Release(buffer);
        return result;
    }
    proxy->GeneratedBuffer = buffer;
    proxy->Generated = generated;
    return S_OK_;
}

static void WINAPI BufferDisconnect(PROXY_BUFFER *self)
{
    FRONT_PROXY *proxy = (FRONT_PROXY *)self;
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
  The class: one object for each interface, as long as the module is loaded.
---------------------------------------------------------------------------*/
typedef struct { PS_FACTORY Factory; const FRONTED_INTERFACE *Interface; } FRONT_FACTORY;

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
    const FRONTED_INTERFACE *interface = ((FRONT_FACTORY *)self)->Interface;
    FRONT_PROXY *proxy;
    *buffer = NULL;
    *interfacePointer = NULL;
    if (!ExWmiSameGuid(interfaceId, &interface->InterfaceId)) return E_NOINTERFACE_;
    proxy = (FRONT_PROXY *)ExwbemAllocate(sizeof(*proxy));
    if (proxy == NULL) return E_OUTOFMEMORY_;
    proxy->Buffer.Methods = &kBufferMethods;
    proxy->Methods = interface->Methods;
    proxy->Interface = interface;
    proxy->References = 1;
    proxy->Manager = manager;
    proxy->GeneratedBuffer = NULL;
    proxy->Generated = NULL;
    proxy->IsProcessGone = FALSE;
    InterlockedIncrement(&g_liveObjects);
    *buffer = &proxy->Buffer;
    *interfacePointer = &proxy->Methods;
    ExwbemProxyAddRef(*interfacePointer);
    return S_OK_;
}

static HRESULT WINAPI PsFactoryCreateStub(PS_FACTORY *self, const EXWMI_GUID *interfaceId, COM_UNKNOWN *server, PVOID *stub)
{
    PS_FACTORY *factory;
    HRESULT result;
    *stub = NULL;
    if (!ExWmiSameGuid(interfaceId, &((FRONT_FACTORY *)self)->Interface->InterfaceId)) return E_NOINTERFACE_;
    result = GetGeneratedFactory(&factory);
    if (EXWMI_FAILED(result)) return result;
    result = factory->Methods->CreateStub(factory, interfaceId, server, stub);
    factory->Methods->Release(factory);
    return result;
}

static const PS_FACTORY_METHODS kPsFactoryMethods = {
    PsFactoryQueryInterface, PsFactoryAddRef, PsFactoryRelease, PsFactoryCreateProxy, PsFactoryCreateStub
};
static FRONT_FACTORY g_factories[FRONTED_INTERFACES] = {
    { { &kPsFactoryMethods }, &g_frontedNamespace }, { { &kPsFactoryMethods }, &g_frontedFilters }
};

BOOL ExwbemGetProxyFactory(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object, HRESULT *result)
{
    DWORD index;
    for (index = 0; index < FRONTED_INTERFACES; index++) {
        if (!ExWmiSameGuid(classId, &g_factories[index].Interface->ClassId)) continue;
        *result = PsFactoryQueryInterface(&g_factories[index].Factory, interfaceId, object);
        return TRUE;
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  Registration.
---------------------------------------------------------------------------*/
static const WCHAR kPreviousClassValue[] = L"ExWrapperPreviousClass";

/* `first` + `second` + `third`: none of the names here is near the limit. */
static LPCWSTR Join(WCHAR *text, LPCWSTR first, LPCWSTR second, LPCWSTR third)
{
    const LPCWSTR parts[] = { first, second, third };
    DWORD length = 0, part;
    LPCWSTR from;
    for (part = 0; part < 3; part++)
        for (from = parts[part]; *from != 0 && length < MAX_PATH; from++) text[length++] = *from;
    text[length] = 0;
    return text;
}

static LPCWSTR InterfaceKey(const FRONTED_INTERFACE *interface, WCHAR *text)
{
    return Join(text, L"SOFTWARE\\Classes\\Interface\\", interface->InterfaceText, L"\\ProxyStubClsid32");
}

static LPCWSTR ClassKey(const FRONTED_INTERFACE *interface, WCHAR *text, LPCWSTR subKey)
{
    return Join(text, L"SOFTWARE\\Classes\\CLSID\\", interface->ClassText, subKey);
}

static BOOL RegisterProxy(const FRONTED_INTERFACE *interface, LPCWSTR modulePath)
{
    WCHAR current[MAX_PATH + 1], keyName[MAX_PATH + 1];
    HKEY key;
    BOOL ok;
    /* The class first: the interface must never name one that is not there. */
    if (!ExwbemWriteStringIn(ClassKey(interface, keyName, L""), NULL, interface->ClassName) ||
        !ExwbemWriteStringIn(ClassKey(interface, keyName, L"\\InprocServer32"), NULL, modulePath) ||
        !ExwbemWriteStringIn(keyName, L"ThreadingModel", L"Both")) return FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, InterfaceKey(interface, keyName), 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0) return FALSE;
    ok = TRUE;
    if (!ExwbemReadString(key, NULL, current)) ok = ExwbemWriteString(key, kPreviousClassValue, kGeneratedClassText);
    else if (lstrcmpiW(current, interface->ClassText) != 0) ok = ExwbemWriteString(key, kPreviousClassValue, current);
    ok = ok && ExwbemWriteString(key, NULL, interface->ClassText);
    RegCloseKey(key);
    return ok;
}

static BOOL UnregisterProxy(const FRONTED_INTERFACE *interface)
{
    WCHAR current[MAX_PATH + 1], previous[MAX_PATH + 1], keyName[MAX_PATH + 1];
    HKEY key;
    BOOL ok = TRUE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, InterfaceKey(interface, keyName), 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) == 0) {
        if (ExwbemReadString(key, NULL, current) && lstrcmpiW(current, interface->ClassText) == 0)
            ok = ExwbemWriteString(key, NULL, ExwbemReadString(key, kPreviousClassValue, previous) ? previous : kGeneratedClassText);
        if (ok) RegDeleteValueW(key, kPreviousClassValue);
        RegCloseKey(key);
    }
    if (ok) {                                                   /* the interface no longer names it */
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, ClassKey(interface, keyName, L"\\InprocServer32"));
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, ClassKey(interface, keyName, L""));
    }
    return ok;
}

BOOL ExwbemRegisterProxies(LPCWSTR modulePath)
{
    BOOL ok = TRUE;
    DWORD index;
    for (index = 0; index < FRONTED_INTERFACES; index++) ok = RegisterProxy(kFrontedInterfaces[index], modulePath) && ok;
    return ok;
}

BOOL ExwbemUnregisterProxies(void)
{
    BOOL ok = TRUE;
    DWORD index;
    for (index = 0; index < FRONTED_INTERFACES; index++) ok = UnregisterProxy(kFrontedInterfaces[index]) && ok;
    return ok;
}
