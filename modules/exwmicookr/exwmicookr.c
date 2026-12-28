/*===========================================================================
  exwmicookr.c -- wmicookr.dll: Windows XP's provider of the formatted performance
                  data, for Windows 2000.

  WHY
  ---
  WMI has the performance counters as classes. Windows 2000's hold the raw data,
  Win32_PerfRawData_PerfOS_Processor and the like: numbers that count up, with the
  time beside them, out of which a program has to calculate what it wants to know.
  Windows XP has a second class for each, Win32_PerfFormattedData_PerfOS_Processor,
  that has the answer: the processor's use in percent. A great many scripts and
  programs ask for these.

  WHAT WINDOWS XP DOES (wmicookr.dll 5.1.2600.5512, read with its symbols)
  ----------------------------------------------------------------------
  Its provider HiPerfCooker_v1 takes two samples of the raw class and works out
  each property as the class's qualifiers say (exwmicookr_class.c). It is a
  "high-performance" provider (IWbemHiPerfProvider): a program that watches
  counters with a refresher has it in its own process, where nothing goes from
  one process to another any more; a query is answered in the provider host.

  HOW IT IS DONE HERE
  -------------------
  The same provider under Windows XP's class and in a file of the same name. For
  a program's refresher it is what it is on Windows XP. A query is answered where
  Windows 2000 has its high-performance providers, in the service's own process,
  beside that of the raw data (wbemperf.dll).

  The classes themselves are made of the raw ones (exwmicookr_maker.c), after
  Setup and whenever counters are installed or removed: DllRegisterServer notes
  that they are due, and so does ExWbem.dll when raw classes change.

  Two interfaces of Windows XP's file that no documentation names
  (IWMISimpleObjectCooker, IWMIRefreshableCooker) are for its own parts and not
  here.
===========================================================================*/
#include "exwmicookr.h"

typedef HANDLE HKEY;
#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_SET_VALUE_                  0x0002u
#define KEY_CREATE_SUB_KEY_             0x0004u
#define REG_SZ_                         1u
#define REG_DWORD_                      4u
#define SELFREG_E_CLASS_                ((HRESULT)0x80040201L)
#define DLL_PROCESS_ATTACH_             1u
#define WBEM_STATUS_COMPLETE_           0
#define WBEM_S_INITIALIZED_             0
#define INDICATED_AT_ONCE               32u

__declspec(dllimport) DWORD WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD characters);
__declspec(dllimport) BOOL  WINAPI DisableThreadLibraryCalls(HMODULE module);
__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options,
                                                   DWORD access, PVOID security, HKEY *opened, PDWORD disposition);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HKEY key, LPCWSTR valueName, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG  WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HKEY key);

int _fltused = 0;                               /* what the compiler wants of a module that calculates with doubles */

const EXWMI_GUID kIidUnknown =                    EXWMI_IID_UNKNOWN;
const EXWMI_GUID kIidObjectAccess =               EXWMI_IID_OBJECT_ACCESS;
const EXWMI_GUID kIidRefresher =                  EXWMI_IID_REFRESHER;
static const EXWMI_GUID kIidClassFactory =        EXWMI_IID_CLASS_FACTORY;
static const EXWMI_GUID kIidProviderInit =        EXWMI_IID_PROVIDER_INIT;
static const EXWMI_GUID kIidPerformanceProvider = EXWMI_IID_PERFORMANCE_PROVIDER;
static const EXWMI_GUID kClsidCooker =            EXWMI_CLSID_PERFORMANCE_COOKER;

static HMODULE       g_module;
LONG volatile        g_liveObjects;
static LONG volatile g_serverLocks;

/*---------------------------------------------------------------------------
  The provider.
---------------------------------------------------------------------------*/
typedef struct _INIT_SINK INIT_SINK;                                    /* IWbemProviderInitSink */
typedef struct {
    EXWMI_UNKNOWN_METHODS(INIT_SINK);
    HRESULT (WINAPI *SetStatus)(INIT_SINK *self, LONG status, LONG flags);
} INIT_SINK_METHODS;
struct _INIT_SINK { const INIT_SINK_METHODS *Methods; };

typedef struct _PROVIDER_INIT PROVIDER_INIT;                            /* IWbemProviderInit */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROVIDER_INIT);
    HRESULT (WINAPI *Initialize)(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                 WBEM_SERVICES *services, PVOID context, INIT_SINK *sink);
} PROVIDER_INIT_METHODS;
struct _PROVIDER_INIT { const PROVIDER_INIT_METHODS *Methods; };

typedef struct {
    PROVIDER_INIT        Init;                  /* its first interface, and its identity */
    PERFORMANCE_PROVIDER Performance;
    LONG volatile        References;
} PROVIDER;

#define PROVIDER_OF(member, pointer) ((PROVIDER *)((BYTE *)(pointer) - __builtin_offsetof(PROVIDER, member)))

static HRESULT QueryProvider(PROVIDER *provider, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidProviderInit)) *object = &provider->Init;
    else if (ExWmiSameGuid(interfaceId, &kIidPerformanceProvider)) *object = &provider->Performance;
    else {
        *object = NULL;
        return E_NOINTERFACE_;
    }
    InterlockedIncrement(&provider->References);
    return S_OK_;
}

static ULONG ReleaseProvider(PROVIDER *provider)
{
    LONG remaining = InterlockedDecrement(&provider->References);
    if (remaining == 0) {
        Free(provider);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

#define UNKNOWN_OF_INTERFACE(prefix, type, member) \
static HRESULT WINAPI prefix##QueryInterface(type *self, const EXWMI_GUID *interfaceId, PVOID *object) \
{ return QueryProvider(PROVIDER_OF(member, self), interfaceId, object); } \
static ULONG WINAPI prefix##AddRef(type *self) { return (ULONG)InterlockedIncrement(&PROVIDER_OF(member, self)->References); } \
static ULONG WINAPI prefix##Release(type *self) { return ReleaseProvider(PROVIDER_OF(member, self)); }

UNKNOWN_OF_INTERFACE(Init, PROVIDER_INIT, Init)
UNKNOWN_OF_INTERFACE(Performance, PERFORMANCE_PROVIDER, Performance)

/* Every request brings its namespace with it: there is nothing to prepare. */
static HRESULT WINAPI Initialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale, WBEM_SERVICES *services,
                                 PVOID context, INIT_SINK *sink)
{
    (void)self; (void)user; (void)flags; (void)namespaceName; (void)locale; (void)services; (void)context;
    if (sink != NULL) sink->Methods->SetStatus(sink, WBEM_S_INITIALIZED_, 0);
    return S_OK_;
}
static const PROVIDER_INIT_METHODS kInitMethods = { InitQueryInterface, InitAddRef, InitRelease, Initialize };

/*---------------------------------------------------------------------------
  Questions.
---------------------------------------------------------------------------*/
/* Every instance of a class goes to the sink. */
static HRESULT AnswerWithClass(WBEM_SERVICES *services, LPCWSTR className, PVOID context, WBEM_OBJECT_SINK *sink)
{
    FORMATTED_SET set;
    FORMATTED_INSTANCE *instance;
    WBEM_OBJECT *objects[INDICATED_AT_ONCE];
    LONG count = 0;
    HRESULT result;

    if (sink == NULL) return WBEM_E_INVALID_PARAMETER_;
    result = services == NULL || className == NULL ? WBEM_E_INVALID_PARAMETER_ : ReadClass(services, className, context, &set);
    if (EXWMI_SUCCEEDED(result)) {
        for (instance = set.First; instance != NULL && EXWMI_SUCCEEDED(result); instance = instance->Next) {
            objects[count++] = (WBEM_OBJECT *)instance->Object;
            if (count == INDICATED_AT_ONCE || instance->Next == NULL) {
                result = sink->Methods->Indicate(sink, count, objects);
                count = 0;
            }
        }
        EmptySet(&set);
    }
    sink->Methods->SetStatus(sink, WBEM_STATUS_COMPLETE_, EXWMI_FAILED(result) ? result : S_OK_, NULL, NULL);
    return result;
}

/* The instance of a set with this name; it is the set's. */
static FORMATTED_INSTANCE *Find(FORMATTED_SET *set, LPCWSTR name)
{
    FORMATTED_INSTANCE *instance;
    for (instance = set->First; instance != NULL; instance = instance->Next)
        if (name == NULL || (instance->Name != NULL && lstrcmpiW(instance->Name, name) == 0)) return instance;
    return NULL;
}

/*---------------------------------------------------------------------------
  The provider's methods.
---------------------------------------------------------------------------*/
static HRESULT WINAPI QueryInstances(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LPWSTR className, LONG flags, PVOID context,
                                     WBEM_OBJECT_SINK *sink)
{
    (void)self; (void)flags;
    return AnswerWithClass(services, className, context, sink);
}

static HRESULT WINAPI CreateRefresher(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LONG flags, REFRESHER **refresher)
{
    (void)self; (void)flags;
    if (services == NULL || refresher == NULL) return WBEM_E_INVALID_PARAMETER_;
    return MakeRefresher(refresher);
}

static HRESULT WINAPI CreateRefreshableObject(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, OBJECT_ACCESS *object,
                                              REFRESHER *refresher, LONG flags, PVOID context, OBJECT_ACCESS **refreshed, LONG *id)
{
    (void)self; (void)flags;
    return RefreshObject(refresher, services, object, context, refreshed, id);
}

static HRESULT WINAPI StopRefreshingObject(PERFORMANCE_PROVIDER *self, REFRESHER *refresher, LONG id, LONG flags)
{
    (void)self; (void)flags;
    return StopRefreshing(refresher, id);
}

static HRESULT WINAPI CreateRefreshableEnum(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LPCWSTR className, REFRESHER *refresher,
                                            LONG flags, PVOID context, REFRESHED_SET *set, LONG *id)
{
    (void)self; (void)flags;
    return RefreshClass(refresher, services, className, context, set, id);
}

/* The objects a program has, with their keys in them, filled in. */
static HRESULT WINAPI GetObjects(PERFORMANCE_PROVIDER *self, WBEM_SERVICES *services, LONG count, OBJECT_ACCESS **objects, LONG flags,
                                 PVOID context)
{
    HRESULT result = S_OK_;
    LONG index;

    (void)self; (void)flags;
    if (services == NULL || objects == NULL || count <= 0) return WBEM_E_INVALID_PARAMETER_;
    for (index = 0; index < count && EXWMI_SUCCEEDED(result); index++) {
        WBEM_OBJECT *object = (WBEM_OBJECT *)objects[index];
        FORMATTED_INSTANCE *instance;
        FORMATTED_SET set;
        WMI_VALUE className, name;
        DWORD at;

        VariantInit(&className);
        VariantInit(&name);
        result = object->Methods->Get(object, L"__CLASS", 0, &className, NULL, NULL);
        if (EXWMI_SUCCEEDED(result) && className.Kind != VT_BSTR_) result = WBEM_E_INVALID_PARAMETER_;
        if (EXWMI_SUCCEEDED(result)) result = ReadClass(services, className.Text, context, &set);
        if (EXWMI_SUCCEEDED(result)) {
            object->Methods->Get(object, L"Name", 0, &name, NULL, NULL);
            instance = Find(&set, set.Class->HasName && name.Kind == VT_BSTR_ ? name.Text : NULL);
            if (instance == NULL) result = WBEM_E_NOT_FOUND_;
            else for (at = 0; at < set.Class->PropertyCount; at++) {
                const FORMATTED_PROPERTY *property = &set.Class->Property[at];
                ULONGLONG value = 0;
                LONG bytes = 0, room = property->IsLong ? 8 : 4;
                instance->Object->Methods->ReadPropertyValue(instance->Object, property->Handle, room, &bytes, (BYTE *)&value);
                objects[index]->Methods->WritePropertyValue(objects[index], property->Handle, room, (const BYTE *)&value);
            }
            EmptySet(&set);
        }
        VariantClear(&name);
        VariantClear(&className);
    }
    return result;
}

static const PERFORMANCE_PROVIDER_METHODS kPerformanceMethods = {
    PerformanceQueryInterface, PerformanceAddRef, PerformanceRelease,
    QueryInstances, CreateRefresher, CreateRefreshableObject, StopRefreshingObject, CreateRefreshableEnum, GetObjects
};

/*---------------------------------------------------------------------------
  The class factory.
---------------------------------------------------------------------------*/
static HRESULT WINAPI FactoryQueryInterface(COM_CLASS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidClassFactory)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&g_liveObjects);
    return S_OK_;
}
static ULONG WINAPI FactoryAddRef(COM_CLASS_FACTORY *self)  { (void)self; return (ULONG)InterlockedIncrement(&g_liveObjects); }
static ULONG WINAPI FactoryRelease(COM_CLASS_FACTORY *self) { (void)self; return (ULONG)InterlockedDecrement(&g_liveObjects); }

static HRESULT WINAPI FactoryCreateInstance(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    PROVIDER *provider;
    HRESULT result;
    (void)self;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    provider = (PROVIDER *)Allocate(sizeof(*provider));
    if (provider == NULL) return E_OUTOFMEMORY_;
    provider->Init.Methods = &kInitMethods;
    provider->Performance.Methods = &kPerformanceMethods;
    provider->References = 1;
    InterlockedIncrement(&g_liveObjects);
    result = QueryProvider(provider, interfaceId, object);
    ReleaseProvider(provider);
    return result;
}

static HRESULT WINAPI FactoryLockServer(COM_CLASS_FACTORY *self, BOOL lock)
{
    (void)self;
    if (lock) InterlockedIncrement(&g_serverLocks);
    else InterlockedDecrement(&g_serverLocks);
    return S_OK_;
}

static const COM_CLASS_FACTORY_METHODS kFactoryMethods = {
    FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer
};
static COM_CLASS_FACTORY g_factory = { &kFactoryMethods };

/*---------------------------------------------------------------------------
  The module.
---------------------------------------------------------------------------*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH_) {
        g_module = (HMODULE)instance;
        DisableThreadLibraryCalls((HMODULE)instance);
    }
    return TRUE;
}

HRESULT WINAPI DllGetClassObject(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    return ExWmiSameGuid(classId, &kClsidCooker) ? FactoryQueryInterface(&g_factory, interfaceId, object) : CLASS_E_CLASSNOTAVAILABLE_;
}

HRESULT WINAPI DllCanUnloadNow(void) { return g_liveObjects == 0 && g_serverLocks == 0 ? S_OK_ : S_FALSE_; }

static const WCHAR kClassKey[] =  L"SOFTWARE\\Classes\\CLSID\\{B0A2AB46-F612-4469-BEC4-7AB038BC476C}";
static const WCHAR kServerKey[] = L"SOFTWARE\\Classes\\CLSID\\{B0A2AB46-F612-4469-BEC4-7AB038BC476C}\\InprocServer32";

static BOOL WriteValue(LPCWSTR keyName, LPCWSTR valueName, DWORD type, PVOID data, DWORD bytes)
{
    HKEY key;
    BOOL isWritten;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, NULL, 0, KEY_SET_VALUE_ | KEY_CREATE_SUB_KEY_, NULL, &key, NULL) != 0) return FALSE;
    isWritten = RegSetValueExW(key, valueName, 0, type, (const BYTE *)data, bytes) == 0;
    RegCloseKey(key);
    return isWritten;
}

static BOOL WriteText(LPCWSTR keyName, LPCWSTR valueName, LPCWSTR text)
{
    return WriteValue(keyName, valueName, REG_SZ_, (PVOID)text, (lstrlenW(text) + 1) * sizeof(WCHAR));
}

/* The provider, and a note for ExWbem.dll that its classes are to be made: the
   service is asked for that when it runs undisturbed, not in the middle of Setup. */
HRESULT WINAPI DllRegisterServer(void)
{
    WCHAR path[MAX_PATH + 1];
    DWORD characters = GetModuleFileNameW(g_module, path, MAX_PATH), areDue = 1;
    path[MAX_PATH] = 0;
    return characters != 0 && characters < MAX_PATH &&
           WriteText(kClassKey, NULL, L"Windows XP's formatted performance data (ExWrapper)") &&
           WriteText(kServerKey, NULL, path) && WriteText(kServerKey, L"ThreadingModel", L"Both") &&
           WriteValue(EXWMI_PERFORMANCE_CLASSES_KEY, EXWMI_PERFORMANCE_CLASSES_DUE, REG_DWORD_, &areDue, sizeof(areDue))
           ? S_OK_ : SELFREG_E_CLASS_;
}

HRESULT WINAPI DllUnregisterServer(void)
{
    HRESULT result = RemoveFormattedClasses();
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, EXWMI_PERFORMANCE_CLASSES_KEY);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kServerKey);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kClassKey);
    return result;
}
