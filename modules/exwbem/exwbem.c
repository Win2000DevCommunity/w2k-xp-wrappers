/*===========================================================================
  exwbem.c -- ExWbem.dll: WMI's locator class (CLSID_WbemLocator) with
  Windows XP's connection flags, for Windows 2000.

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
  Server" of that key; DllUnregisterServer puts it back. The installer
  registers the COM servers it puts into system32\wbem and unregisters them
  at uninstall (exwrapsetup.c, Section 10). When something else registered
  the class since (a repair of WMI re-registering wbemprox.dll), that
  registration is left as it is. The other two classes of Windows 2000's
  wbemprox.dll (its DCOM transport and address resolver, which its locator
  creates through COM) stay registered to it.
===========================================================================*/
#include "excore.h"

typedef LONG HRESULT;
typedef WCHAR *BSTR;
typedef HANDLE HKEY;

#define EXWBEM_SUCCEEDED(hr)          ((HRESULT)(hr) >= 0)
#define EXWBEM_FAILED(hr)             ((HRESULT)(hr) < 0)

#define S_OK_                         ((HRESULT)0x00000000L)
#define S_FALSE_                      ((HRESULT)0x00000001L)
#define E_NOINTERFACE_                ((HRESULT)0x80004002L)
#define E_OUTOFMEMORY_                ((HRESULT)0x8007000EL)
#define CLASS_E_NOAGGREGATION_        ((HRESULT)0x80040110L)
#define CLASS_E_CLASSNOTAVAILABLE_    ((HRESULT)0x80040111L)
#define SELFREG_E_CLASS_              ((HRESULT)0x80040201L)
#define WBEM_E_OUT_OF_MEMORY_         ((HRESULT)0x80041006L)
#define WBEM_E_INVALID_PARAMETER_     ((HRESULT)0x80041008L)
#define RPC_S_CALL_FAILED_HRESULT     ((HRESULT)0x800706BEL)    /* HRESULT_FROM_WIN32(RPC_S_CALL_FAILED) */

#define WBEM_FLAG_CONNECT_USE_MAX_WAIT_  0x80L

#define CONNECTION_RETRY_PAUSE_MS     5000u     /* DoConnection's pause before its second attempt */
#define CONNECTION_WINDOW_MS          60000u    /* TimeoutThreadRoutine's wait before cancelling */

#define COINIT_MULTITHREADED_         0x0u
#define WAIT_TIMEOUT_                 0x00000102u
#define INFINITE_                     0xFFFFFFFFu
#define DLL_PROCESS_ATTACH_           1u

#define HKEY_LOCAL_MACHINE_           ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_              0x0001u
#define KEY_SET_VALUE_                0x0002u
#define REG_OPTION_NON_VOLATILE_      0u
#define REG_SZ_                       1u
#define REG_EXPAND_SZ_                2u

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
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) PVOID   WINAPI InterlockedCompareExchange(PVOID volatile *destination, PVOID exchange,
                                                                PVOID comparand);

__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoEnableCallCancellation(PVOID reserved);
__declspec(dllimport) HRESULT WINAPI CoDisableCallCancellation(PVOID reserved);
__declspec(dllimport) HRESULT WINAPI CoGetCancelObject(DWORD threadId, const void *iid, void **cancelObject);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR valueName, PDWORD reserved, PDWORD type,
                                                      BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR valueName, DWORD reserved, DWORD type,
                                                    const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR valueName);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

/*---------------------------------------------------------------------------
  Interface and class identifiers.
---------------------------------------------------------------------------*/
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } EXWBEM_GUID;

static const EXWBEM_GUID kIidUnknown           = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EXWBEM_GUID kIidClassFactory      = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EXWBEM_GUID kIidCancelMethodCalls = { 0x00000029, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EXWBEM_GUID kIidWbemLocator       = { 0xDC12A687, 0x737F, 0x11CF,
                                                   { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const EXWBEM_GUID kClsidWbemLocator     = { 0x4590F811, 0x1D3A, 0x11D0,
                                                   { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };

static BOOL GuidEqual(const EXWBEM_GUID *first, const EXWBEM_GUID *second)
{
    const BYTE *a = (const BYTE *)first, *b = (const BYTE *)second;
    UINT index;
    for (index = 0; index < sizeof(EXWBEM_GUID); index++)
        if (a[index] != b[index]) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The COM interfaces used, as their vtables are laid out.
---------------------------------------------------------------------------*/
typedef struct _EXWBEM_UNKNOWN EXWBEM_UNKNOWN;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EXWBEM_UNKNOWN *self, const EXWBEM_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EXWBEM_UNKNOWN *self);
    ULONG   (WINAPI *Release)(EXWBEM_UNKNOWN *self);
} EXWBEM_UNKNOWN_VTBL;
struct _EXWBEM_UNKNOWN { const EXWBEM_UNKNOWN_VTBL *lpVtbl; };

typedef struct _EXWBEM_CLASS_FACTORY EXWBEM_CLASS_FACTORY;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EXWBEM_CLASS_FACTORY *self, const EXWBEM_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EXWBEM_CLASS_FACTORY *self);
    ULONG   (WINAPI *Release)(EXWBEM_CLASS_FACTORY *self);
    HRESULT (WINAPI *CreateInstance)(EXWBEM_CLASS_FACTORY *self, EXWBEM_UNKNOWN *outer, const EXWBEM_GUID *iid,
                                     void **object);
    HRESULT (WINAPI *LockServer)(EXWBEM_CLASS_FACTORY *self, BOOL lock);
} EXWBEM_CLASS_FACTORY_VTBL;
struct _EXWBEM_CLASS_FACTORY { const EXWBEM_CLASS_FACTORY_VTBL *lpVtbl; };

typedef struct _EXWBEM_LOCATOR EXWBEM_LOCATOR;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EXWBEM_LOCATOR *self, const EXWBEM_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EXWBEM_LOCATOR *self);
    ULONG   (WINAPI *Release)(EXWBEM_LOCATOR *self);
    HRESULT (WINAPI *ConnectServer)(EXWBEM_LOCATOR *self, BSTR networkResource, BSTR user, BSTR password,
                                    BSTR locale, LONG securityFlags, BSTR authority, PVOID context,
                                    PVOID *services);
} EXWBEM_LOCATOR_VTBL;
struct _EXWBEM_LOCATOR { const EXWBEM_LOCATOR_VTBL *lpVtbl; };

typedef struct _EXWBEM_CANCEL_METHOD_CALLS EXWBEM_CANCEL_METHOD_CALLS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EXWBEM_CANCEL_METHOD_CALLS *self, const EXWBEM_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EXWBEM_CANCEL_METHOD_CALLS *self);
    ULONG   (WINAPI *Release)(EXWBEM_CANCEL_METHOD_CALLS *self);
    HRESULT (WINAPI *Cancel)(EXWBEM_CANCEL_METHOD_CALLS *self, ULONG seconds);
    HRESULT (WINAPI *TestCancel)(EXWBEM_CANCEL_METHOD_CALLS *self);
} EXWBEM_CANCEL_METHOD_CALLS_VTBL;
struct _EXWBEM_CANCEL_METHOD_CALLS { const EXWBEM_CANCEL_METHOD_CALLS_VTBL *lpVtbl; };

typedef HRESULT (WINAPI *PFN_DllGetClassObject)(const EXWBEM_GUID *clsid, const EXWBEM_GUID *iid, void **object);

/*---------------------------------------------------------------------------
  Module lifetime: the objects and server locks alive, for DllCanUnloadNow.
---------------------------------------------------------------------------*/
static HMODULE       g_module;
static LONG volatile g_liveObjects;       /* locators and class factories */
static LONG volatile g_serverLocks;       /* IClassFactory::LockServer(TRUE)s */

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH_) {
        g_module = (HMODULE)instance;
        DisableThreadLibraryCalls((HMODULE)instance);
    }
    return TRUE;
}

static PVOID Allocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), 0, bytes); }
static VOID  Free(PVOID memory)     { HeapFree(GetProcessHeap(), 0, memory); }

/*===========================================================================
  The server registered before ExWbem: where it is, and its locator.
===========================================================================*/
static const WCHAR kServerKey[] = {
    'S','O','F','T','W','A','R','E','\\','C','l','a','s','s','e','s','\\','C','L','S','I','D','\\',
    '{','4','5','9','0','F','8','1','1','-','1','D','3','A','-','1','1','D','0','-',
    '8','9','1','F','-','0','0','A','A','0','0','4','B','2','E','2','4','}','\\',
    'I','n','p','r','o','c','S','e','r','v','e','r','3','2', 0 };
static const WCHAR kThreadingModelValue[]  = { 'T','h','r','e','a','d','i','n','g','M','o','d','e','l', 0 };
static const WCHAR kBoth[]                 = { 'B','o','t','h', 0 };
static const WCHAR kPreviousServerValue[]  = { 'E','x','W','r','a','p','p','e','r','P','r','e','v','i','o','u','s',
                                               'S','e','r','v','e','r', 0 };
static const WCHAR kWbemProxRelativePath[] = { '\\','w','b','e','m','\\','w','b','e','m','p','r','o','x','.',
                                               'd','l','l', 0 };

static ULONG StringLength(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* A string value of the server key (REG_SZ, or REG_EXPAND_SZ expanded) into
   path (MAX_PATH + 1 characters). FALSE when the value is missing, empty,
   of another type or too long. */
static BOOL ReadServerPath(HKEY key, LPCWSTR valueName, LPWSTR path)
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

/* Where Windows 2000 itself registers its locator: system32\wbem\wbemprox.dll,
   under this installation's system folder. */
static BOOL DefaultServerPath(LPWSTR path)
{
    UINT length = GetSystemDirectoryW(path, MAX_PATH + 1);
    ULONG suffix = StringLength(kWbemProxRelativePath), index;
    if (length == 0 || length + suffix > MAX_PATH) return FALSE;
    for (index = 0; index <= suffix; index++) path[length + index] = kWbemProxRelativePath[index];
    return TRUE;
}

static BOOL IsThisModule(LPCWSTR path)
{
    WCHAR own[MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(g_module, own, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return FALSE;
    own[length] = 0;
    return lstrcmpiW(own, path) == 0;
}

/* The previous server's path: the one DllRegisterServer kept, else Windows
   2000's own place for it. Never this module. */
static BOOL PreviousServerPath(LPWSTR path)
{
    HKEY key;
    BOOL found = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kServerKey, 0, KEY_QUERY_VALUE_, &key) == 0) {
        found = ReadServerPath(key, kPreviousServerValue, path) && !IsThisModule(path);
        RegCloseKey(key);
    }
    return found || DefaultServerPath(path);
}

/* The previous server, loaded once per load of this module and kept: the
   locators it creates are wrapped by objects of this module, so it must not
   go before they do. (COM loads and frees this module; the previous server
   stays with the reference taken here until the process ends, as a DLL COM
   itself had loaded would until COM chose to free it.) */
static HMODULE volatile g_previousServer;

static HMODULE PreviousServer(void)
{
    HMODULE loaded = g_previousServer, existing;
    WCHAR path[MAX_PATH + 1];
    if (loaded != NULL) return loaded;
    if (!PreviousServerPath(path)) return NULL;
    loaded = LoadLibraryW(path);
    if (loaded == NULL) return NULL;
    existing = (HMODULE)InterlockedCompareExchange((PVOID volatile *)&g_previousServer, loaded, NULL);
    if (existing != NULL) {                    /* another thread loaded it first: keep one reference */
        FreeLibrary(loaded);
        return existing;
    }
    return loaded;
}

/* A new locator of the previous server (Windows 2000's CLocator). */
static HRESULT CreatePreviousLocator(EXWBEM_LOCATOR **locator)
{
    HMODULE server = PreviousServer();
    PFN_DllGetClassObject getClassObject;
    EXWBEM_CLASS_FACTORY *factory = NULL;
    HRESULT hr;
    *locator = NULL;
    if (server == NULL) return CLASS_E_CLASSNOTAVAILABLE_;
    getClassObject = (PFN_DllGetClassObject)GetProcAddress(server, "DllGetClassObject");
    if (getClassObject == NULL) return CLASS_E_CLASSNOTAVAILABLE_;
    hr = getClassObject(&kClsidWbemLocator, &kIidClassFactory, (void **)&factory);
    if (EXWBEM_FAILED(hr)) return hr;
    hr = factory->lpVtbl->CreateInstance(factory, NULL, &kIidWbemLocator, (void **)locator);
    factory->lpVtbl->Release(factory);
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
    if (EXWBEM_FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED_))) return 1;
    if (EXWBEM_SUCCEEDED(CoGetCancelObject(window->callingThreadId, &kIidCancelMethodCalls, (void **)&cancel))) {
        cancel->lpVtbl->Cancel(cancel, 0);
        cancel->lpVtbl->Release(cancel);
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
        return previous->lpVtbl->ConnectServer(previous, networkResource, user, password, locale, securityFlags,
                                               authority, context, services);

    window.connectionEnded = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (window.connectionEnded == NULL) return WBEM_E_OUT_OF_MEMORY_;
    window.callingThreadId = GetCurrentThreadId();
    hr = CoEnableCallCancellation(NULL);
    if (EXWBEM_FAILED(hr)) {
        CloseHandle(window.connectionEnded);
        return hr;
    }
    windowThread = CreateThread(NULL, 0, ConnectionWindowThread, &window, 0, &windowThreadId);
    if (windowThread == NULL) {
        CoDisableCallCancellation(NULL);
        CloseHandle(window.connectionEnded);
        return WBEM_E_OUT_OF_MEMORY_;
    }
    hr = previous->lpVtbl->ConnectServer(previous, networkResource, user, password, locale,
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

static HRESULT WINAPI LocatorQueryInterface(EXWBEM_LOCATOR *base, const EXWBEM_GUID *iid, void **object)
{
    *object = NULL;
    if (!GuidEqual(iid, &kIidUnknown) && !GuidEqual(iid, &kIidWbemLocator)) return E_NOINTERFACE_;
    *object = base;
    base->lpVtbl->AddRef(base);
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
        self->previous->lpVtbl->Release(self->previous);
        Free(self);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static const EXWBEM_LOCATOR_VTBL kLocatorVtbl = {
    LocatorQueryInterface, LocatorAddRef, LocatorRelease, LocatorConnectServer
};

/*===========================================================================
  The class factory (one per DllGetClassObject call, as on both systems).
===========================================================================*/
typedef struct {
    EXWBEM_CLASS_FACTORY base;
    LONG volatile        references;
} EXWBEM_FACTORY;

static HRESULT WINAPI FactoryQueryInterface(EXWBEM_CLASS_FACTORY *base, const EXWBEM_GUID *iid, void **object)
{
    *object = NULL;
    if (!GuidEqual(iid, &kIidUnknown) && !GuidEqual(iid, &kIidClassFactory)) return E_NOINTERFACE_;
    *object = base;
    base->lpVtbl->AddRef(base);
    return S_OK_;
}

static ULONG WINAPI FactoryAddRef(EXWBEM_CLASS_FACTORY *base)
{
    return (ULONG)InterlockedIncrement(&((EXWBEM_FACTORY *)base)->references);
}

static ULONG WINAPI FactoryRelease(EXWBEM_CLASS_FACTORY *base)
{
    EXWBEM_FACTORY *self = (EXWBEM_FACTORY *)base;
    LONG remaining = InterlockedDecrement(&self->references);
    if (remaining == 0) {
        Free(self);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

/* No aggregation (CLASS_E_NOAGGREGATION, as both systems' factories answer);
   a new locator wrapping a new Windows 2000 locator, answering the interface
   asked for or released again. */
static HRESULT WINAPI FactoryCreateInstance(EXWBEM_CLASS_FACTORY *base, EXWBEM_UNKNOWN *outer,
                                            const EXWBEM_GUID *iid, void **object)
{
    EXWBEM_XP_LOCATOR *locator;
    EXWBEM_LOCATOR *previous;
    HRESULT hr;
    (void)base;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    hr = CreatePreviousLocator(&previous);
    if (EXWBEM_FAILED(hr)) return hr;
    locator = (EXWBEM_XP_LOCATOR *)Allocate(sizeof(*locator));
    if (locator == NULL) {
        previous->lpVtbl->Release(previous);
        return E_OUTOFMEMORY_;
    }
    locator->base.lpVtbl = &kLocatorVtbl;
    locator->references  = 1;
    locator->previous    = previous;
    InterlockedIncrement(&g_liveObjects);
    hr = LocatorQueryInterface(&locator->base, iid, object);
    LocatorRelease(&locator->base);              /* the creation reference */
    return hr;
}

static HRESULT WINAPI FactoryLockServer(EXWBEM_CLASS_FACTORY *base, BOOL lock)
{
    (void)base;
    if (lock) InterlockedIncrement(&g_serverLocks);
    else      InterlockedDecrement(&g_serverLocks);
    return S_OK_;
}

static const EXWBEM_CLASS_FACTORY_VTBL kFactoryVtbl = {
    FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer
};

HRESULT WINAPI DllGetClassObject(const EXWBEM_GUID *clsid, const EXWBEM_GUID *iid, void **object)
{
    EXWBEM_FACTORY *factory;
    HRESULT hr;
    *object = NULL;
    if (!GuidEqual(clsid, &kClsidWbemLocator)) return CLASS_E_CLASSNOTAVAILABLE_;
    factory = (EXWBEM_FACTORY *)Allocate(sizeof(*factory));
    if (factory == NULL) return E_OUTOFMEMORY_;
    factory->base.lpVtbl = &kFactoryVtbl;
    factory->references  = 1;
    InterlockedIncrement(&g_liveObjects);
    hr = FactoryQueryInterface(&factory->base, iid, object);
    FactoryRelease(&factory->base);              /* the creation reference */
    return hr;
}

HRESULT WINAPI DllCanUnloadNow(void)
{
    return (g_liveObjects != 0 || g_serverLocks != 0) ? S_FALSE_ : S_OK_;
}

/*===========================================================================
  Registration.
===========================================================================*/
static BOOL WriteString(HKEY key, LPCWSTR valueName, LPCWSTR text)
{
    return RegSetValueExW(key, valueName, 0, REG_SZ_, (const BYTE *)text,
                          (StringLength(text) + 1) * sizeof(WCHAR)) == 0;
}

/* CLSID_WbemLocator's server becomes this module; the server registered
   before is kept (once: a second registration, as an upgrade makes, keeps
   the first one's record). Windows 2000 registers its locator at setup, so
   the key exists; without it nothing is registered (SELFREG_E_CLASS). */
HRESULT WINAPI DllRegisterServer(void)
{
    WCHAR own[MAX_PATH + 1], current[MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(g_module, own, MAX_PATH);
    HKEY key;
    BOOL ok = TRUE;
    if (length == 0 || length >= MAX_PATH) return SELFREG_E_CLASS_;
    own[length] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kServerKey, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0)
        return SELFREG_E_CLASS_;
    if (!(ReadServerPath(key, NULL, current) && IsThisModule(current))) {
        WCHAR previous[MAX_PATH + 1];
        if (!ReadServerPath(key, NULL, previous) && !DefaultServerPath(previous)) ok = FALSE;
        ok = ok && WriteString(key, kPreviousServerValue, previous) && WriteString(key, NULL, own);
    }
    ok = ok && WriteString(key, kThreadingModelValue, kBoth);
    RegCloseKey(key);
    return ok ? S_OK_ : SELFREG_E_CLASS_;
}

/* The server registered before comes back -- unless the class has been
   registered to another server since, which is then left as it is -- and
   the record of it goes. */
HRESULT WINAPI DllUnregisterServer(void)
{
    WCHAR current[MAX_PATH + 1], previous[MAX_PATH + 1];
    HKEY key;
    BOOL ok = TRUE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kServerKey, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0)
        return S_OK_;                                     /* nothing registered: nothing to undo */
    if (ReadServerPath(key, NULL, current) && IsThisModule(current)) {
        if (!(ReadServerPath(key, kPreviousServerValue, previous) && !IsThisModule(previous)))
            ok = DefaultServerPath(previous);
        ok = ok && WriteString(key, NULL, previous);
    }
    if (ok) RegDeleteValueW(key, kPreviousServerValue);
    RegCloseKey(key);
    return ok ? S_OK_ : SELFREG_E_CLASS_;
}
