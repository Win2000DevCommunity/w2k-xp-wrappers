/*===========================================================================
  exwbem.c -- ExWbem.dll: WMI's locator class (CLSID_WbemLocator) with
  Windows XP's connection flags, for Windows 2000; the module itself and its
  registration. (The module's other classes: Windows XP's proxy of a WMI
  namespace, exwbem_namespace.c, its objects as text, exwbem_text.c, the
  registration of a program's own provider, exwbem_registrar.c, and in front of
  the service's event system, exwbem_eventsystem.c.)

  WHY
  ---
  IWbemLocator::ConnectServer is how every program reaches WMI. Windows XP's
  locator (wbemprox.dll 5.1.2600.5512) takes connection flags in
  lSecurityFlags; Windows 2000's (wbemprox.dll 5.0.2195, its DCOM transport
  CDCOMTrans::ConnectServer) refuses any flag with WBEM_E_INVALID_PARAMETER.
  The flag programs use is WBEM_FLAG_CONNECT_USE_MAX_WAIT (0x80), "the call
  returns within a bounded time even if the server does not answer" --
  Steam's client asks for it when it reads the BIOS (Win32_BIOS:
  Manufacturer, SerialNumber), so on Windows 2000 that connection failed and
  Steam went on without the BIOS (checked on the test machines: the same
  connection, through WbemScripting, answers 0x80041008 on Windows 2000 and
  succeeds on Windows XP SP3).

  WHAT WINDOWS XP DOES (wbemprox.dll 5.1.2600.5512 with its symbols)
  ----------------------------------------------------------------------
    CLocator::ConnectServer
      * strNetworkResource or ppNamespace NULL: WBEM_E_INVALID_PARAMETER
        (after a check for the WMI service shutting down, made through
        wmisvc.dll's IsShutDown when that module is loaded in the process --
        it is the XP WMI service's own module; Windows 2000 has no
        wmisvc.dll, so the check can never apply here and is left out);
      * CDCOMTrans::DoConnection: one attempt, and when it fails with
        RPC_S_CALL_FAILED (0x800706BE) a pause of 5 seconds and a second one.
    CDCOMTrans::DoActualConnection (one attempt)
      * the login type and the server's security from the arguments, then
        DoCCI -- the activation of the WMI service's login object
        (CoCreateInstanceEx of CLSID_WbemLevel1Login) -- then the login
        (IWbemLevel1Login::NTLMLogin) with lSecurityFlags less
        WBEM_FLAG_CONNECT_USE_MAX_WAIT: the other flags go to the WMI service.
    CDCOMTrans::DoCCI, when WBEM_FLAG_CONNECT_USE_MAX_WAIT is set
      * an auto-reset event (none: WBEM_E_OUT_OF_MEMORY);
      * CoEnableCallCancellation(NULL) on the calling thread (its failure is
        returned);
      * a timeout thread (none: CoDisableCallCancellation, then
        WBEM_E_OUT_OF_MEMORY) that waits 60 seconds for the event and, if it
        is not set by then, joins the multithreaded apartment, gets the
        calling thread's cancel object (CoGetCancelObject) and cancels the
        call that thread has outstanding (ICancelMethodCalls::Cancel(0));
      * the activation; CoDisableCallCancellation(NULL); the event set; the
        timeout thread waited for; the activation's result returned.

  HOW IT IS DONE HERE
  -------------------
  ExWbem.dll is registered as CLSID_WbemLocator's in-process server (see
  "Registration" below). Its locator wraps Windows 2000's own -- the object
  of the wbemprox.dll that was registered before, loaded by its path -- and
  carries out Windows XP's CLocator::ConnectServer around it: the argument
  check, DoConnection's single retry, and for WBEM_FLAG_CONNECT_USE_MAX_WAIT
  DoCCI's bounded wait, passing Windows 2000's locator the flags without
  WBEM_FLAG_CONNECT_USE_MAX_WAIT. Everything else -- the login type, the
  security, the activation and the login -- is Windows 2000's own code.
  Two consequences, both of Windows 2000's design:
    * Windows 2000's locator makes the activation and the login inside one
      method, so the 60-second window covers both, where Windows XP's covers
      the activation alone: a login that by itself outlasts the window is
      cancelled here where Windows XP would go on waiting. (Narrowing the
      window would mean changing a function pointer private to Windows 2000's
      wbemprox.dll.) Within the window the result is the same.
    * The other flags (WBEM_FLAG_CONNECT_REPOSITORY_ONLY 0x40,
      WBEM_FLAG_CONNECT_PROVIDERS 0x100) ask the WMI service for modes
      Windows 2000's service does not have; Windows 2000's locator refuses
      them, and that answer is returned.
  Every other call reaches Windows 2000's locator unchanged; the class
  factory, QueryInterface (IUnknown and IWbemLocator only), aggregation
  (CLASS_E_NOAGGREGATION) and LockServer behave as both systems' do.

  REGISTRATION
  ------------
  DllRegisterServer points HKLM\SOFTWARE\Classes\CLSID\{CLSID_WbemLocator}
  \InprocServer32 at this DLL (its path as loaded: it follows the Windows
  folder of every installation and language) and keeps the server registered
  before -- Windows 2000's wbemprox.dll -- in the value "ExWrapperPrevious-
  Server" of that key; DllUnregisterServer puts it back. The same for the class of
  the WMI service's event system, CLSID_WbemEventSubsystem (wbemess.dll). The installer
  registers the COM servers it puts into system32\wbem and unregisters them
  at uninstall (exwrapsetup.c, Section 10). When something else registered
  the class since (a repair of WMI re-registering wbemprox.dll), that
  registration is left as it is. The other two classes of Windows 2000's
  wbemprox.dll (its DCOM transport and address resolver, which its locator
  creates through COM) stay registered to it.
===========================================================================*/
#include "exwbem.h"
#include "exwmidecoupled.h"

#define RPC_S_CALL_FAILED_HRESULT     ((HRESULT)0x800706BEL)    /* HRESULT_FROM_WIN32(RPC_S_CALL_FAILED) */

#define WBEM_FLAG_CONNECT_USE_MAX_WAIT_  0x80L

#define CONNECTION_RETRY_PAUSE_MS     5000u     /* DoConnection's pause before its second attempt */
#define CONNECTION_WINDOW_MS          60000u    /* TimeoutThreadRoutine's wait before cancelling */

#define COINIT_MULTITHREADED_         0x0u
#define WAIT_TIMEOUT_                 0x00000102u
#define INFINITE_                     0xFFFFFFFFu
#define DLL_PROCESS_ATTACH_           1u

/*---------------------------------------------------------------------------
  Imports.
---------------------------------------------------------------------------*/
typedef DWORD (WINAPI *EXWBEM_THREAD_ROUTINE)(PVOID parameter);

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID attributes, SIZE_T stackSize, EXWBEM_THREAD_ROUTINE routine,
                                                  PVOID parameter, DWORD flags, PDWORD threadId);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD size);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT size);
__declspec(dllimport) DWORD   WINAPI ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR destination, DWORD size);
__declspec(dllimport) BOOL    WINAPI DisableThreadLibraryCalls(HMODULE module);
__declspec(dllimport) PVOID   WINAPI InterlockedCompareExchange(PVOID volatile *destination, PVOID exchange,
                                                                PVOID comparand);

__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoEnableCallCancellation(PVOID reserved);
__declspec(dllimport) HRESULT WINAPI CoDisableCallCancellation(PVOID reserved);
__declspec(dllimport) HRESULT WINAPI CoGetCancelObject(DWORD threadId, const void *iid, void **cancelObject);

/*---------------------------------------------------------------------------
  Interface and class identifiers.
---------------------------------------------------------------------------*/
const EXWMI_GUID kIidUnknown                   = EXWMI_IID_UNKNOWN;
static const EXWMI_GUID kIidClassFactory       = EXWMI_IID_CLASS_FACTORY;
static const EXWMI_GUID kIidCancelMethodCalls = { 0x00000029, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EXWMI_GUID kIidWbemLocator       = { 0xDC12A687, 0x737F, 0x11CF,
                                                   { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };

/*---------------------------------------------------------------------------
  The COM interfaces used besides those of exwmi.h, as their tables of methods
  are laid out.
---------------------------------------------------------------------------*/
typedef struct _EXWBEM_LOCATOR EXWBEM_LOCATOR;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EXWBEM_LOCATOR *self, const EXWMI_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EXWBEM_LOCATOR *self);
    ULONG   (WINAPI *Release)(EXWBEM_LOCATOR *self);
    HRESULT (WINAPI *ConnectServer)(EXWBEM_LOCATOR *self, BSTR networkResource, BSTR user, BSTR password,
                                    BSTR locale, LONG securityFlags, BSTR authority, PVOID context,
                                    PVOID *services);
} EXWBEM_LOCATOR_METHODS;
struct _EXWBEM_LOCATOR { const EXWBEM_LOCATOR_METHODS *Methods; };

typedef struct _EXWBEM_CANCEL_METHOD_CALLS EXWBEM_CANCEL_METHOD_CALLS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EXWBEM_CANCEL_METHOD_CALLS *self, const EXWMI_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EXWBEM_CANCEL_METHOD_CALLS *self);
    ULONG   (WINAPI *Release)(EXWBEM_CANCEL_METHOD_CALLS *self);
    HRESULT (WINAPI *Cancel)(EXWBEM_CANCEL_METHOD_CALLS *self, ULONG seconds);
    HRESULT (WINAPI *TestCancel)(EXWBEM_CANCEL_METHOD_CALLS *self);
} EXWBEM_CANCEL_METHODS;
struct _EXWBEM_CANCEL_METHOD_CALLS { const EXWBEM_CANCEL_METHODS *Methods; };

typedef HRESULT (WINAPI *PFN_DllGetClassObject)(const EXWMI_GUID *clsid, const EXWMI_GUID *iid, void **object);

/*---------------------------------------------------------------------------
  Module lifetime: the objects and server locks alive, for DllCanUnloadNow.
---------------------------------------------------------------------------*/
HMODULE              g_module;
LONG volatile        g_liveObjects;       /* locators, class factories, namespace proxies, text makers, registrars */
static LONG volatile g_serverLocks;       /* IClassFactory::LockServer(TRUE)s */

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH_) {
        g_module = (HMODULE)instance;
        DisableThreadLibraryCalls((HMODULE)instance);
        ExwbemPrepareSinks();
        ExwbemPrepareAnswers();
        ExwbemPrepareLoaded();
        ExwbemPrepareProviderEvents();
        ExwbemPrepareSelfEvents();
        ExwbemPrepareListeners();
        ExwbemPrepareCalls();
        ExwbemPrepareEventClasses();
    }
    return TRUE;
}

/*===========================================================================
  The servers registered before ExWbem: where they are, and their objects.
===========================================================================*/

/* The classes of Windows 2000's that this module stands in front of. */
typedef struct {
    EXWMI_GUID ClassId;
    LPCWSTR    ServerKey;
    LPCWSTR    UsualServer;            /* under the system folder, where Windows 2000 itself has it */
} TAKEN_CLASS;
enum { THE_LOCATOR, THE_EVENT_SYSTEM, TAKEN_CLASSES };
static const TAKEN_CLASS kTakenClasses[TAKEN_CLASSES] = {
    { { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } },
      L"SOFTWARE\\Classes\\CLSID\\{4590F811-1D3A-11D0-891F-00AA004B2E24}\\InprocServer32", L"\\wbem\\wbemprox.dll" },
    { { 0x5D08B586, 0x343A, 0x11D0, { 0xAD, 0x46, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } },
      L"SOFTWARE\\Classes\\CLSID\\{5D08B586-343A-11D0-AD46-00C04FD8FDFF}\\InprocServer32", L"\\wbem\\wbemess.dll" },
};
static const WCHAR kThreadingModelValue[]  = { 'T','h','r','e','a','d','i','n','g','M','o','d','e','l', 0 };
static const WCHAR kBoth[]                 = { 'B','o','t','h', 0 };
static const WCHAR kPreviousServerValue[]  = { 'E','x','W','r','a','p','p','e','r','P','r','e','v','i','o','u','s',
                                               'S','e','r','v','e','r', 0 };

static ULONG StringLength(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

BOOL ExwbemReadString(HKEY key, LPCWSTR valueName, LPWSTR path)
{
    WCHAR raw[MAX_PATH + 1];
    DWORD type = 0, bytes = sizeof(raw) - sizeof(WCHAR);
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)raw, &bytes) != 0) return FALSE;
    if ((type != REG_SZ_ && type != REG_EXPAND_SZ_) || bytes < sizeof(WCHAR)) return FALSE;
    raw[bytes / sizeof(WCHAR)] = 0;                       /* a value stored without its terminator */
    if (raw[0] == 0) return FALSE;
    if (type == REG_SZ_) {
        ULONG index;
        for (index = 0; raw[index] != 0; index++) path[index] = raw[index];
        path[index] = 0;
        return TRUE;
    }
    {
        DWORD needed = ExpandEnvironmentStringsW(raw, path, MAX_PATH + 1);
        return needed != 0 && needed <= MAX_PATH + 1;
    }
}

/* Where Windows 2000 itself registers the class's server, under this installation's
   system folder. */
static BOOL DefaultServerPath(const TAKEN_CLASS *class, LPWSTR path)
{
    UINT length = GetSystemDirectoryW(path, MAX_PATH + 1);
    ULONG suffix = StringLength(class->UsualServer), index;
    if (length == 0 || length + suffix > MAX_PATH) return FALSE;
    for (index = 0; index <= suffix; index++) path[length + index] = class->UsualServer[index];
    return TRUE;
}

static BOOL IsThisModule(LPCWSTR path)
{
    WCHAR own[MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(g_module, own, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return FALSE;
    own[length] = 0;
    return ExWmiSameName(own, path);
}

/* The previous server's path: the one DllRegisterServer kept, else Windows
   2000's own place for it. Never this module. */
static BOOL PreviousServerPath(const TAKEN_CLASS *class, LPWSTR path)
{
    HKEY key;
    BOOL found = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, class->ServerKey, 0, KEY_QUERY_VALUE_, &key) == 0) {
        found = ExwbemReadString(key, kPreviousServerValue, path) && !IsThisModule(path);
        RegCloseKey(key);
    }
    return found || DefaultServerPath(class, path);
}

/* A class's previous server, loaded once per load of this module and kept: the
   locators it creates are wrapped by objects of this module, so it must not
   go before they do. (COM loads and frees this module; the previous server
   stays with the reference taken here until the process ends, as a DLL COM
   itself had loaded would until COM chose to free it.) */
static HMODULE volatile g_previousServers[TAKEN_CLASSES];

static HMODULE PreviousServer(DWORD classIndex)
{
    HMODULE loaded = g_previousServers[classIndex], existing;
    WCHAR path[MAX_PATH + 1];
    if (loaded != NULL) return loaded;
    if (!PreviousServerPath(&kTakenClasses[classIndex], path)) return NULL;
    loaded = LoadLibraryW(path);
    if (loaded == NULL) return NULL;
    existing = (HMODULE)InterlockedCompareExchange((PVOID volatile *)&g_previousServers[classIndex], loaded, NULL);
    if (existing != NULL) {                    /* another thread loaded it first: keep one reference */
        FreeLibrary(loaded);
        return existing;
    }
    return loaded;
}

/* The class's own factory, from the previous server. */
static HRESULT GetPreviousFactory(DWORD classIndex, const EXWMI_GUID *iid, void **factory)
{
    HMODULE server = PreviousServer(classIndex);
    PFN_DllGetClassObject getClassObject;
    if (server == NULL) return CLASS_E_CLASSNOTAVAILABLE_;
    getClassObject = (PFN_DllGetClassObject)GetProcAddress(server, "DllGetClassObject");
    if (getClassObject == NULL) return CLASS_E_CLASSNOTAVAILABLE_;
    if (classIndex == THE_EVENT_SYSTEM) {                /* this is the WMI service's process */
        ExwbemPrepareEventSystem(server);
        ExwbemPrepareLoading(server);
        ExwbemWriteLogFolder();
    }
    return getClassObject(&kTakenClasses[classIndex].ClassId, iid, factory);
}

/* A new locator of the previous server (Windows 2000's CLocator). */
static HRESULT CreatePreviousLocator(EXWBEM_LOCATOR **locator)
{
    COM_CLASS_FACTORY *factory = NULL;
    HRESULT hr;
    *locator = NULL;
    hr = GetPreviousFactory(THE_LOCATOR, &kIidClassFactory, (void **)&factory);
    if (EXWMI_FAILED(hr)) return hr;
    hr = factory->Methods->CreateInstance(factory, NULL, &kIidWbemLocator, (void **)locator);
    factory->Methods->Release(factory);
    return hr;
}

/*===========================================================================
  The locator: Windows XP's CLocator::ConnectServer around Windows 2000's.
===========================================================================*/
typedef struct {
    EXWBEM_LOCATOR  base;              /* first: the IWbemLocator pointer handed out */
    LONG volatile   references;
    EXWBEM_LOCATOR *previous;          /* Windows 2000's locator */
} EXWBEM_XP_LOCATOR;

/* What the timeout thread needs (XP's DoCCI passes the same pair). */
typedef struct {
    DWORD  callingThreadId;
    HANDLE connectionEnded;            /* set when the bounded call has returned */
} EXWBEM_CONNECTION_WINDOW;

/* TimeoutThreadRoutine: waits CONNECTION_WINDOW_MS for the connection to end;
   if it has not, cancels the call the calling thread has outstanding. */
static DWORD WINAPI ConnectionWindowThread(PVOID parameter)
{
    const EXWBEM_CONNECTION_WINDOW *window = (const EXWBEM_CONNECTION_WINDOW *)parameter;
    EXWBEM_CANCEL_METHOD_CALLS *cancel = NULL;
    if (WaitForSingleObject(window->connectionEnded, CONNECTION_WINDOW_MS) != WAIT_TIMEOUT_) return 0;
    if (EXWMI_FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED_))) return 1;
    if (EXWMI_SUCCEEDED(CoGetCancelObject(window->callingThreadId, &kIidCancelMethodCalls, (void **)&cancel))) {
        cancel->Methods->Cancel(cancel, 0);
        cancel->Methods->Release(cancel);
    }
    CoUninitialize();
    return 0;
}

/* One connection attempt through Windows 2000's locator. With
   WBEM_FLAG_CONNECT_USE_MAX_WAIT: XP's DoCCI, the call cancelled when it has
   not returned within CONNECTION_WINDOW_MS, and the flag itself not passed on
   (Windows XP never sends it to the WMI service either). */
static HRESULT ConnectOnce(EXWBEM_XP_LOCATOR *self, BSTR networkResource, BSTR user, BSTR password, BSTR locale,
                           LONG securityFlags, BSTR authority, PVOID context, PVOID *services)
{
    EXWBEM_LOCATOR *previous = self->previous;
    EXWBEM_CONNECTION_WINDOW window;
    HANDLE windowThread;
    DWORD windowThreadId;
    HRESULT hr;

    if ((securityFlags & WBEM_FLAG_CONNECT_USE_MAX_WAIT_) == 0)
        return previous->Methods->ConnectServer(previous, networkResource, user, password, locale, securityFlags,
                                               authority, context, services);

    window.connectionEnded = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (window.connectionEnded == NULL) return WBEM_E_OUT_OF_MEMORY_;
    window.callingThreadId = GetCurrentThreadId();
    hr = CoEnableCallCancellation(NULL);
    if (EXWMI_FAILED(hr)) {
        CloseHandle(window.connectionEnded);
        return hr;
    }
    windowThread = CreateThread(NULL, 0, ConnectionWindowThread, &window, 0, &windowThreadId);
    if (windowThread == NULL) {
        CoDisableCallCancellation(NULL);
        CloseHandle(window.connectionEnded);
        return WBEM_E_OUT_OF_MEMORY_;
    }
    hr = previous->Methods->ConnectServer(previous, networkResource, user, password, locale,
                                         securityFlags & ~WBEM_FLAG_CONNECT_USE_MAX_WAIT_, authority, context,
                                         services);
    CoDisableCallCancellation(NULL);
    SetEvent(window.connectionEnded);
    WaitForSingleObject(windowThread, INFINITE_);
    CloseHandle(windowThread);
    CloseHandle(window.connectionEnded);
    return hr;
}

static HRESULT WINAPI LocatorConnectServer(EXWBEM_LOCATOR *base, BSTR networkResource, BSTR user, BSTR password,
                                           BSTR locale, LONG securityFlags, BSTR authority, PVOID context,
                                           PVOID *services)
{
    EXWBEM_XP_LOCATOR *self = (EXWBEM_XP_LOCATOR *)base;
    HRESULT hr;
    if (networkResource == NULL || services == NULL) return WBEM_E_INVALID_PARAMETER_;
    /* DoConnection: a call that failed in RPC is tried once more, 5 s later */
    hr = ConnectOnce(self, networkResource, user, password, locale, securityFlags, authority, context, services);
    if (hr == RPC_S_CALL_FAILED_HRESULT) {
        Sleep(CONNECTION_RETRY_PAUSE_MS);
        hr = ConnectOnce(self, networkResource, user, password, locale, securityFlags, authority, context,
                         services);
    }
    return hr;
}

static HRESULT WINAPI LocatorQueryInterface(EXWBEM_LOCATOR *base, const EXWMI_GUID *iid, void **object)
{
    *object = NULL;
    if (!ExWmiSameGuid(iid, &kIidUnknown) && !ExWmiSameGuid(iid, &kIidWbemLocator)) return E_NOINTERFACE_;
    *object = base;
    base->Methods->AddRef(base);
    return S_OK_;
}

static ULONG WINAPI LocatorAddRef(EXWBEM_LOCATOR *base)
{
    return (ULONG)InterlockedIncrement(&((EXWBEM_XP_LOCATOR *)base)->references);
}

static ULONG WINAPI LocatorRelease(EXWBEM_LOCATOR *base)
{
    EXWBEM_XP_LOCATOR *self = (EXWBEM_XP_LOCATOR *)base;
    LONG remaining = InterlockedDecrement(&self->references);
    if (remaining == 0) {
        self->previous->Methods->Release(self->previous);
        ExwbemFree(self);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static const EXWBEM_LOCATOR_METHODS kLocatorVtbl = {
    LocatorQueryInterface, LocatorAddRef, LocatorRelease, LocatorConnectServer
};

/*===========================================================================
  The class factory (one per DllGetClassObject call, as on both systems).
===========================================================================*/
typedef HRESULT (*PFN_MakeObject)(const EXWMI_GUID *iid, void **object);
typedef struct {
    COM_CLASS_FACTORY base;
    LONG volatile        references;
    PFN_MakeObject       makeObject;             /* of the class asked for */
} EXWBEM_FACTORY;

static HRESULT WINAPI FactoryQueryInterface(COM_CLASS_FACTORY *base, const EXWMI_GUID *iid, void **object)
{
    *object = NULL;
    if (!ExWmiSameGuid(iid, &kIidUnknown) && !ExWmiSameGuid(iid, &kIidClassFactory)) return E_NOINTERFACE_;
    *object = base;
    base->Methods->AddRef(base);
    return S_OK_;
}

static ULONG WINAPI FactoryAddRef(COM_CLASS_FACTORY *base)
{
    return (ULONG)InterlockedIncrement(&((EXWBEM_FACTORY *)base)->references);
}

static ULONG WINAPI FactoryRelease(COM_CLASS_FACTORY *base)
{
    EXWBEM_FACTORY *self = (EXWBEM_FACTORY *)base;
    LONG remaining = InterlockedDecrement(&self->references);
    if (remaining == 0) {
        ExwbemFree(self);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

/* A new locator wrapping a new Windows 2000 locator, answering the interface
   asked for or released again. */
static HRESULT MakeLocator(const EXWMI_GUID *iid, void **object)
{
    EXWBEM_XP_LOCATOR *locator;
    EXWBEM_LOCATOR *previous;
    HRESULT hr = CreatePreviousLocator(&previous);
    if (EXWMI_FAILED(hr)) return hr;
    locator = (EXWBEM_XP_LOCATOR *)ExwbemAllocate(sizeof(*locator));
    if (locator == NULL) {
        previous->Methods->Release(previous);
        return E_OUTOFMEMORY_;
    }
    locator->base.Methods = &kLocatorVtbl;
    locator->references  = 1;
    locator->previous    = previous;
    InterlockedIncrement(&g_liveObjects);
    hr = LocatorQueryInterface(&locator->base, iid, object);
    LocatorRelease(&locator->base);              /* the creation reference */
    return hr;
}

/* The event system of Windows 2000's, for the service's core. */
static HRESULT MakeEventSystem(const EXWMI_GUID *iid, void **object)
{
    COM_CLASS_FACTORY *factory = NULL;
    HRESULT hr = GetPreviousFactory(THE_EVENT_SYSTEM, &kIidClassFactory, (void **)&factory);
    if (EXWMI_FAILED(hr)) return hr;
    hr = factory->Methods->CreateInstance(factory, NULL, iid, object);
    factory->Methods->Release(factory);
    if (EXWMI_SUCCEEDED(hr)) ExwbemPutInFrontOfEventSystem(iid, object);
    return hr;
}

/* No aggregation: CLASS_E_NOAGGREGATION, as both systems' factories answer. */
static HRESULT WINAPI FactoryCreateInstance(COM_CLASS_FACTORY *base, COM_UNKNOWN *outer,
                                            const EXWMI_GUID *iid, void **object)
{
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    return ((EXWBEM_FACTORY *)base)->makeObject(iid, object);
}

static HRESULT WINAPI FactoryLockServer(COM_CLASS_FACTORY *base, BOOL lock)
{
    (void)base;
    if (lock) InterlockedIncrement(&g_serverLocks);
    else      InterlockedDecrement(&g_serverLocks);
    return S_OK_;
}

static const COM_CLASS_FACTORY_METHODS kFactoryVtbl = {
    FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer
};

/* The classes Windows 2000 does not have. */
static const struct { EXWMI_GUID ClassId; LPCWSTR Text, Name; PFN_MakeObject MakeObject; } kNewClasses[] = {
    { { 0x8D1C559D, 0x84F0, 0x4BB3, { 0xA7, 0xD5, 0x56, 0xA7, 0x43, 0x5A, 0x9B, 0xA6 } }, L"{8D1C559D-84F0-4BB3-A7D5-56A7435A9BA6}",
      L"Windows XP's WMI objects as text (ExWrapper)", ExwbemMakeObjectText },
    { { 0x78103FB7, 0xAED7, 0x4066, { 0x8B, 0xCD, 0x30, 0xBB, 0x27, 0xB0, 0x23, 0x31 } }, L"{78103FB7-AED7-4066-8BCD-30BB27B02331}",
      L"Windows XP's maker of WMI objects (ExWrapper)", ExwbemMakeObjectFactory },
    { EXWMI_CLSID_DECOUPLED_REGISTRAR, L"{4CFC7932-0F9D-4BEF-9C32-8EA2A6B56FCB}",
      L"Windows XP's registrar of programs' own WMI providers (ExWrapper)", ExwbemMakeRegistrar },
    { EXWMI_CLSID_DECOUPLED_EVENTS, L"{F5F75737-2843-4F22-933D-C76A97CDA62F}",
      L"Windows XP's registrar of programs' own WMI events (ExWrapper)", ExwbemMakeEventProvider },
    { { 0x7F598975, 0x37E0, 0x4A67, { 0xA9, 0x92, 0x11, 0x66, 0x80, 0xF0, 0xCE, 0xDA } }, L"{7F598975-37E0-4A67-A992-116680F0CEDA}",
      L"Windows XP's WMI classes about loaded providers (ExWrapper)", ExwbemMakeAboutProviders },
};
#define NEW_CLASSES (sizeof(kNewClasses) / sizeof(kNewClasses[0]))

HRESULT WINAPI DllGetClassObject(const EXWMI_GUID *clsid, const EXWMI_GUID *iid, void **object)
{
    PFN_MakeObject makeObject = ExWmiSameGuid(clsid, &kTakenClasses[THE_LOCATOR].ClassId) ? MakeLocator :
                                ExWmiSameGuid(clsid, &kTakenClasses[THE_EVENT_SYSTEM].ClassId) ? MakeEventSystem : NULL;
    EXWBEM_FACTORY *factory;
    DWORD index;
    HRESULT hr;
    *object = NULL;
    if (ExwbemGetProxyFactory(clsid, iid, object, &hr)) return hr;
    for (index = 0; index < NEW_CLASSES && makeObject == NULL; index++)
        if (ExWmiSameGuid(clsid, &kNewClasses[index].ClassId)) makeObject = kNewClasses[index].MakeObject;
    if (makeObject == NULL) return CLASS_E_CLASSNOTAVAILABLE_;
    factory = (EXWBEM_FACTORY *)ExwbemAllocate(sizeof(*factory));
    if (factory == NULL) return E_OUTOFMEMORY_;
    factory->base.Methods = &kFactoryVtbl;
    factory->references  = 1;
    factory->makeObject  = makeObject;
    InterlockedIncrement(&g_liveObjects);
    hr = FactoryQueryInterface(&factory->base, iid, object);
    FactoryRelease(&factory->base);              /* the creation reference */
    return hr;
}

HRESULT WINAPI DllCanUnloadNow(void)
{
    return g_liveObjects != 0 || g_providersAlive != 0 || g_serverLocks != 0 ? S_FALSE_ : S_OK_;
}

/*===========================================================================
  Registration.
===========================================================================*/
BOOL ExwbemWriteString(HKEY key, LPCWSTR valueName, LPCWSTR text)
{
    return RegSetValueExW(key, valueName, 0, REG_SZ_, (const BYTE *)text,
                          (StringLength(text) + 1) * sizeof(WCHAR)) == 0;
}

BOOL ExwbemWriteStringIn(LPCWSTR keyName, LPCWSTR valueName, LPCWSTR text)
{
    HKEY key;
    BOOL written;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, NULL, REG_OPTION_NON_VOLATILE_, KEY_SET_VALUE_ | KEY_CREATE_SUB_KEY_, NULL,
                        &key, NULL) != 0) return FALSE;
    written = ExwbemWriteString(key, valueName, text);
    RegCloseKey(key);
    return written;
}

LPCWSTR ExwbemJoin(LPWSTR text, LPCWSTR first, LPCWSTR second, LPCWSTR third)
{
    const LPCWSTR parts[] = { first, second, third };
    DWORD length = 0, part;
    LPCWSTR from;
    for (part = 0; part < 3; part++)
        for (from = parts[part]; *from != 0 && length < MAX_PATH; from++) text[length++] = *from;
    text[length] = 0;
    return text;
}

static LPCWSTR ClassKey(LPCWSTR classText, LPCWSTR subKey, LPWSTR text)
{
    return ExwbemJoin(text, L"SOFTWARE\\Classes\\CLSID\\", classText, subKey);
}

BOOL ExwbemRegisterClass(LPCWSTR classText, LPCWSTR name, LPCWSTR modulePath)
{
    WCHAR key[MAX_PATH + 1];
    return ExwbemWriteStringIn(ClassKey(classText, L"", key), NULL, name) &&
           ExwbemWriteStringIn(ClassKey(classText, L"\\InprocServer32", key), NULL, modulePath) &&
           ExwbemWriteStringIn(key, kThreadingModelValue, kBoth);
}

void ExwbemUnregisterClass(LPCWSTR classText)
{
    WCHAR key[MAX_PATH + 1];
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, ClassKey(classText, L"\\InprocServer32", key));
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, ClassKey(classText, L"", key));
}

static BOOL RegisterNewClasses(LPCWSTR modulePath)
{
    BOOL ok = TRUE;
    DWORD index;
    for (index = 0; index < NEW_CLASSES; index++)
        ok = ExwbemRegisterClass(kNewClasses[index].Text, kNewClasses[index].Name, modulePath) && ok;
    return ok;
}

/* The class's server becomes this module; the server registered before is kept
   (once: a second registration, as an upgrade makes, keeps the first one's
   record). Windows 2000 registers the class at setup, so the key exists. */
static BOOL TakeClass(const TAKEN_CLASS *class, LPCWSTR modulePath)
{
    WCHAR previous[MAX_PATH + 1];
    HKEY key;
    BOOL ok = TRUE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, class->ServerKey, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0) return FALSE;
    if (!(ExwbemReadString(key, NULL, previous) && IsThisModule(previous)))
        ok = (ExwbemReadString(key, NULL, previous) || DefaultServerPath(class, previous)) &&
             ExwbemWriteString(key, kPreviousServerValue, previous) && ExwbemWriteString(key, NULL, modulePath);
    ok = ok && ExwbemWriteString(key, kThreadingModelValue, kBoth);
    RegCloseKey(key);
    return ok;
}

/* The server registered before comes back -- unless the class has been
   registered to another server since, which is then left as it is -- and
   the record of it goes. TRUE also when nothing is registered. */
static BOOL GiveClassBack(const TAKEN_CLASS *class)
{
    WCHAR current[MAX_PATH + 1], previous[MAX_PATH + 1];
    HKEY key;
    BOOL ok = TRUE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, class->ServerKey, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0) return TRUE;
    if (ExwbemReadString(key, NULL, current) && IsThisModule(current)) {
        BOOL isKnown = (ExwbemReadString(key, kPreviousServerValue, previous) && !IsThisModule(previous)) ||
                       DefaultServerPath(class, previous);
        ok = isKnown && ExwbemWriteString(key, NULL, previous);
    }
    if (ok) RegDeleteValueW(key, kPreviousServerValue);
    RegCloseKey(key);
    return ok;
}

/* The locator first: without it nothing is registered. */
HRESULT WINAPI DllRegisterServer(void)
{
    WCHAR own[MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(g_module, own, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return SELFREG_E_CLASS_;
    own[length] = 0;
    return TakeClass(&kTakenClasses[THE_LOCATOR], own) && ExwbemRegisterProxies(own) && RegisterNewClasses(own) &&
           TakeClass(&kTakenClasses[THE_EVENT_SYSTEM], own) ? S_OK_ : SELFREG_E_CLASS_;
}

/* All of it, also when a part cannot be undone. */
HRESULT WINAPI DllUnregisterServer(void)
{
    BOOL ok = ExwbemUnregisterProxies();
    DWORD index;
    for (index = 0; index < NEW_CLASSES; index++) ExwbemUnregisterClass(kNewClasses[index].Text);
    for (index = 0; index < TAKEN_CLASSES; index++) ok = GiveClassBack(&kTakenClasses[index]) && ok;
    return ok ? S_OK_ : SELFREG_E_CLASS_;
}
