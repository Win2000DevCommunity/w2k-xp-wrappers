/*===========================================================================
  exwbem_loading.c -- how Windows 2000's WMI service comes to a provider.

  Both parts of the service ask COM for a provider's class: wbemcore.dll for one that
  answers requests, wbemess.dll for one that gives events and for one that takes them
  ("consumers"). ExWbem.dll is in the service's process because of the event system
  (exwbem.c); the two libraries' imports from ole32.dll go through this file, in memory.

  1. A PROVIDER WHOSE PROCESS HAS JUST ENDED
  Windows XP's providers run in a process of their own (modules/exwmiprv). When an error of
  a provider ends it, the service notices with the next call to a provider in it, asks COM
  for the provider's class once more, and COM starts another process. But COM's service
  manager needs a moment to notice the end itself. Until then the class is one that a
  process offers; the call to that process fails, and COM answers RPC_S_SERVER_UNAVAILABLE.
  The service takes this for a provider that cannot be loaded, and who has asked gets
  WBEM_E_PROVIDER_LOAD_FAILURE. (Seen on a computer with two processors, once in some twenty
  ends of the host.) The error says that nobody has got the call, so it is made again, until
  COM knows.

  2. EVERY PROVIDER GETS AN OBJECT IN FRONT OF IT (exwbem_loaded.c)
  For the classes that show Windows XP's administrators the loaded providers. COM's answer is
  a class object; the one the service gets here makes the provider with it and puts the
  object in front. A provider on another computer is left alone.

  Which provider it is the class does not say: more than one can have the same. The service
  keeps a record of each, with the class identifier in it, and hands COM the address of that
  one; the provider's name stands before it. Whether it is one the namespace shows that the
  provider is started with: it is in the record, too. An event provider is told its name
  (IWbemProviderIdentity).
===========================================================================*/
#include "exwbem_providers.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HRESULT WINAPI CoGetClassObject(const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);

#define PAUSE_MS                        50
#define ASK_AT_MOST                     40                          /* two seconds */

typedef HRESULT (WINAPI *GET_CLASS_OBJECT)(const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId,
                                           PVOID *object);
typedef HRESULT (WINAPI *CREATE_INSTANCE)(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                          PVOID *object);
static GET_CLASS_OBJECT g_getClassForService, g_getClassForEventSystem;
static CREATE_INSTANCE g_createForEventSystem;

static const EXWMI_GUID kIidClassFactory = EXWMI_IID_CLASS_FACTORY, kIidProviderInit = EXWMI_IID_PROVIDER_INIT;
static const EXWMI_GUID kClsidContext = EXWMI_CLSID_WBEM_CONTEXT;

static HRESULT GetClassPatiently(GET_CLASS_OBJECT getClass, const EXWMI_GUID *classId, DWORD context, PVOID server,
                                 const EXWMI_GUID *interfaceId, PVOID *object)
{
    HRESULT result = getClass(classId, context, server, interfaceId, object);
    DWORD asked;
    for (asked = 1; result == RPC_E_SERVER_UNAVAILABLE_ && server == NULL && asked < ASK_AT_MOST; asked++) {
        Sleep(PAUSE_MS);
        result = getClass(classId, context, server, interfaceId, object);
    }
    return result;
}

HRESULT ExwbemCreateProvider(const EXWMI_GUID *classId, DWORD classContext, const EXWMI_GUID *interfaceId, COM_UNKNOWN **provider)
{
    COM_CLASS_FACTORY *factory;
    HRESULT result = GetClassPatiently(CoGetClassObject, classId, classContext, NULL, &kIidClassFactory, (PVOID *)&factory);
    if (EXWMI_FAILED(result)) return result;
    result = factory->Methods->CreateInstance(factory, NULL, interfaceId, (PVOID *)provider);
    factory->Methods->Release(factory);
    return result;
}

/*---------------------------------------------------------------------------
  The service's records (1.50.1085, the version of all of Windows 2000): seen from the
  class identifier in them. wbemcore.dll: CInitializableProviderCacheRecord; wbemess.dll:
  CConsumerProviderRecord, which has no namespace's name.
---------------------------------------------------------------------------*/
#define SERVICES_NAME_BEFORE            4       /* a pointer to the text */
#define SERVICES_NAMESPACE_BEHIND       0x2C
#define CONSUMERS_NAME_BEFORE           8
#define NAME_CHARACTERS                 256

typedef struct { const BYTE *At; LPCWSTR Text; WCHAR Name[NAME_CHARACTERS]; } RECORDED_TEXT;

static void __cdecl ReadText(void *argument)
{
    RECORDED_TEXT *recorded = (RECORDED_TEXT *)argument;
    LPCWSTR text = *(const LPCWSTR *)recorded->At;
    DWORD length = 0;
    if (text == NULL) return;
    while (text[length] >= ' ' && length + 1 < NAME_CHARACTERS) { recorded->Name[length] = text[length]; length++; }
    recorded->Name[text[length] == 0 ? length : 0] = 0;                 /* no text at all: something else stands there */
    recorded->Text = text;
}

/* The text whose address is at `at`; FALSE when there is none. */
static BOOL ReadRecorded(const void *at, RECORDED_TEXT *recorded)
{
    recorded->At = (const BYTE *)at;
    recorded->Text = NULL;
    recorded->Name[0] = 0;
    return ExCoreGuardedCall(ReadText, recorded) == 0 && recorded->Name[0] != 0;
}

BOOL ExwbemIsNameRight(const void *record, LPCWSTR namespaceName)
{
    RECORDED_TEXT recorded;
    return record == NULL || (ReadRecorded((const BYTE *)record + SERVICES_NAMESPACE_BEHIND, &recorded) && recorded.Text == namespaceName);
}

/* `record`: wbemcore.dll's, or NULL; `name` can be empty. */
static void TellOfFailure(const EXWMI_GUID *classId, const void *record, LPCWSTR name, HRESULT result)
{
    RECORDED_TEXT namespaceName;
    BOOL isKnown = record != NULL && ReadRecorded((const BYTE *)record + SERVICES_NAMESPACE_BEHIND, &namespaceName);
    ExwbemTellOfFailedClass(classId, isKnown ? namespaceName.Name : NULL, name[0] != 0 ? name : NULL, result);
}

/*---------------------------------------------------------------------------
  The class object the service gets.
---------------------------------------------------------------------------*/
typedef struct {
    COM_CLASS_FACTORY  Factory;
    LONG volatile      References;
    COM_CLASS_FACTORY *Own;                             /* COM's */
    EXWMI_GUID         ClassId;
    DWORD              ClassContext;
    const void        *Record;                          /* wbemcore.dll's, or NULL */
    WCHAR              Name[NAME_CHARACTERS];           /* empty: not known yet */
} PROVIDER_CLASS;

static HRESULT WINAPI ClassQueryInterface(COM_CLASS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    PROVIDER_CLASS *class = (PROVIDER_CLASS *)self;
    if (object == NULL) return E_POINTER_;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidClassFactory))
        return class->Own->Methods->QueryInterface(class->Own, interfaceId, object);
    self->Methods->AddRef(self);
    *object = self;
    return S_OK_;
}
static ULONG WINAPI ClassAddRef(COM_CLASS_FACTORY *self) { return (ULONG)InterlockedIncrement(&((PROVIDER_CLASS *)self)->References); }
static ULONG WINAPI ClassRelease(COM_CLASS_FACTORY *self)
{
    PROVIDER_CLASS *class = (PROVIDER_CLASS *)self;
    LONG remaining = InterlockedDecrement(&class->References);
    if (remaining == 0) {
        class->Own->Methods->Release(class->Own);
        ExwbemFree(class);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

/* What COM has made goes behind an object of this module's, which answers the interface. */
static HRESULT PutObjectInFront(COM_UNKNOWN *own, const EXWMI_GUID *classId, DWORD classContext, LPCWSTR name, const void *record,
                                BOOL isForEvents, const EXWMI_GUID *interfaceId, PVOID *object)
{
    LOADED_PROVIDER *provider = ExwbemMakeLoadedProvider(own, classId, classContext, name[0] != 0 ? name : NULL);
    HRESULT result;
    if (provider == NULL) {                             /* the service goes on with the provider alone */
        result = own->Methods->QueryInterface(own, interfaceId, object);
        own->Methods->Release(own);
        return result;
    }
    provider->Record = record;
    provider->IsForEvents = isForEvents;
    result = ExwbemLoadedInterface(provider, interfaceId, object);
    ExwbemReleaseLoaded(provider);
    return result;
}

static HRESULT WINAPI ClassCreateInstance(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    PROVIDER_CLASS *class = (PROVIDER_CLASS *)self;
    COM_UNKNOWN *own;
    HRESULT result;
    if (outer != NULL || object == NULL) return class->Own->Methods->CreateInstance(class->Own, outer, interfaceId, object);
    *object = NULL;
    result = class->Own->Methods->CreateInstance(class->Own, NULL, interfaceId, (PVOID *)&own);
    if (EXWMI_SUCCEEDED(result) && own == NULL) result = E_UNEXPECTED_;
    if (EXWMI_FAILED(result)) {
        TellOfFailure(&class->ClassId, class->Record, class->Name, result);
        return result;
    }
    return PutObjectInFront(own, &class->ClassId, class->ClassContext, class->Name, class->Record, FALSE, interfaceId, object);
}
static HRESULT WINAPI ClassLockServer(COM_CLASS_FACTORY *self, BOOL lock)
{
    PROVIDER_CLASS *class = (PROVIDER_CLASS *)self;
    return class->Own->Methods->LockServer(class->Own, lock);
}
static const COM_CLASS_FACTORY_METHODS kClassMethods = {
    ClassQueryInterface, ClassAddRef, ClassRelease, ClassCreateInstance, ClassLockServer
};

static HRESULT GetClass(GET_CLASS_OBJECT getClass, const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId,
                        PVOID *object, DWORD nameBefore, BOOL hasNamespace)
{
    HRESULT result = GetClassPatiently(getClass, classId, context, server, interfaceId, object);
    RECORDED_TEXT recorded;
    PROVIDER_CLASS *class;
    BOOL hasRecord;
    DWORD index;
    if (server != NULL || !ExWmiSameGuid(interfaceId, &kIidClassFactory) || ExWmiSameGuid(classId, &kClsidContext)) return result;
    hasRecord = ReadRecorded((const BYTE *)classId - nameBefore, &recorded) && hasNamespace;
    if (EXWMI_FAILED(result)) {
        TellOfFailure(classId, hasRecord ? classId : NULL, recorded.Name, result);
        return result;
    }
    class = (PROVIDER_CLASS *)ExwbemAllocate(sizeof(*class));
    if (class == NULL) return result;
    class->Factory.Methods = &kClassMethods;
    class->References = 1;
    class->Own = (COM_CLASS_FACTORY *)*object;
    class->ClassId = *classId;
    class->ClassContext = context;
    class->Record = hasRecord ? classId : NULL;
    for (index = 0; (class->Name[index] = recorded.Name[index]) != 0; ) index++;
    InterlockedIncrement(&g_liveObjects);
    *object = &class->Factory;
    return result;
}

static HRESULT WINAPI GetClassForService(const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return GetClass(g_getClassForService, classId, context, server, interfaceId, object, SERVICES_NAME_BEFORE, TRUE);
}

static HRESULT WINAPI GetClassForEventSystem(const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId,
                                             PVOID *object)
{
    return GetClass(g_getClassForEventSystem, classId, context, server, interfaceId, object, CONSUMERS_NAME_BEFORE, FALSE);
}

static HRESULT WINAPI CreateForEventSystem(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *own;
    HRESULT result;
    if (outer != NULL || object == NULL || !ExWmiSameGuid(interfaceId, &kIidProviderInit))
        return g_createForEventSystem(classId, outer, context, interfaceId, object);
    *object = NULL;
    result = ExwbemCreateProvider(classId, context, interfaceId, &own);         /* the interface asked for: some have no other name for themselves */
    if (EXWMI_FAILED(result)) {
        TellOfFailure(classId, NULL, L"", result);
        return result;
    }
    return PutObjectInFront(own, classId, context, L"", NULL, TRUE, interfaceId, object);
}

/* Each time the service makes its event system: it may have loaded its libraries anew. */
void ExwbemPrepareLoading(HMODULE eventSystem)
{
    HMODULE service = GetModuleHandleW(L"wbemcore.dll");
    if (service != NULL) ExCoreRedirectImport(service, "ole32.dll", "CoGetClassObject", GetClassForService, (PVOID *)&g_getClassForService);
    ExCoreRedirectImport(eventSystem, "ole32.dll", "CoGetClassObject", GetClassForEventSystem, (PVOID *)&g_getClassForEventSystem);
    ExCoreRedirectImport(eventSystem, "ole32.dll", "CoCreateInstance", CreateForEventSystem, (PVOID *)&g_createForEventSystem);
}
