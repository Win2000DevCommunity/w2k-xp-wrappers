/*===========================================================================
  exwbem_sinks.c -- the WMI service's sinks, and a provider's process that has ended.

  WHY
  ---
  A provider answers a request through the sink the WMI service gives it with the call:
  during the call or, like the one that pings (Win32_PingStatus), some time after it.
  Windows XP's service watches the processes of its providers. Windows 2000's takes a
  request for finished only when the last reference to that sink is gone, and a process
  that has ended still holds one: COM takes back what a client held that says nothing any
  more after three pings of two minutes. The program that had asked waited six minutes
  for its answer.

  HOW IT IS DONE HERE
  -------------------
  In the service the provider gets a sink of this module's, in front of the service's own;
  the proxy of a WMI namespace puts it there (exwbem_namespace.c). It passes everything on,
  lets go of the service's sink with the request's end, and so it is known which requests
  have had no end yet:
    - The call fails, because the other process is gone: what the process held is taken back
      at once (CoDisconnectObject). The service makes the provider anew and repeats the
      request.
    - The call has come back, and the answer is still to come. Then a thread asks the
      provider's object once a second for an interface nobody has. The answer is no, or that
      the process is gone; what it held is taken back as above, and the service ends the
      request with WBEM_E_PROVIDER_FAILURE. The thread is there only while there are such
      requests.
  All this in the service only, where each request has a sink of its own; another program may
  use one for calls to several computers.
===========================================================================*/
#include "exwbem.h"
#include "exwmiclient.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stackBytes, THREAD_ROUTINE routine, PVOID parameter, DWORD flags,
                                                  PDWORD threadId);
__declspec(dllimport) void    WINAPI FreeLibraryAndExitThread(HMODULE module, DWORD exitCode);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR path);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD characters);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);
__declspec(dllimport) void    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoDisconnectObject(PVOID object, DWORD reserved);

#define COINIT_MULTITHREADED_         0x0u
#define WBEM_STATUS_COMPLETE_         0
#define WBEM_E_CALL_CANCELLED_        ((HRESULT)0x80041032L)
#define WATCH_INTERVAL_MS             1000u
#define IDLE_LOOKS_BEFORE_THE_END     60u     /* the thread stays a minute longer, for the next such request */

static const EXWMI_GUID kIidObjectSink = EXWMI_IID_WBEM_OBJECT_SINK;
/* {E2A9B6D4-6C1F-4F0B-9D57-3B8E10C7A95E}: no object has it */
static const EXWMI_GUID kIidNobodyHas = { 0xE2A9B6D4, 0x6C1F, 0x4F0B, { 0x9D, 0x57, 0x3B, 0x8E, 0x10, 0xC7, 0xA9, 0x5E } };

typedef struct _HANDED_SINK {
    WBEM_OBJECT_SINK     Sink;                  /* what the provider has                                     */
    LONG                 References;
    WBEM_OBJECT_SINK    *ServicesSink;          /* until the request's end                                   */
    COM_UNKNOWN         *Provider;              /* the provider's object (COM's proxy manager), as long      */
    BOOL                 IsWatched;             /* the call has come back, and the request goes on           */
    DWORD                AskedInRound;
    struct _HANDED_SINK *Next;
} HANDED_SINK;

/* Every sink that is out, and all their fields. */
static DWORD         g_lock[6];                 /* CRITICAL_SECTION                                          */
static HANDED_SINK  *g_sinks;
static BOOL          g_isWatching;              /* the thread is there                                       */
static DWORD         g_round;

void ExwbemPrepareSinks(void) { InitializeCriticalSection(g_lock); }

static BOOL IsWmiService(void) { return GetModuleHandleW(L"wbemcore.dll") != NULL; }

/*---------------------------------------------------------------------------
  The sink the provider gets.
---------------------------------------------------------------------------*/
static ULONG WINAPI SinkAddRef(WBEM_OBJECT_SINK *self)
{
    ULONG references;
    EnterCriticalSection(g_lock);
    references = (ULONG)++((HANDED_SINK *)self)->References;
    LeaveCriticalSection(g_lock);
    return references;
}

/* The request is over: the service's sink and the provider's object, which are let go
   outside the lock -- the service goes on from there. */
static void EndRequest(HANDED_SINK *sink)
{
    WBEM_OBJECT_SINK *servicesSink;
    COM_UNKNOWN *provider;
    EnterCriticalSection(g_lock);
    servicesSink = sink->ServicesSink;
    provider = sink->Provider;
    sink->ServicesSink = NULL;
    sink->Provider = NULL;
    sink->IsWatched = FALSE;
    LeaveCriticalSection(g_lock);
    if (servicesSink != NULL) servicesSink->Methods->Release(servicesSink);
    if (provider != NULL) provider->Methods->Release(provider);
}

static ULONG WINAPI SinkRelease(WBEM_OBJECT_SINK *self)
{
    HANDED_SINK *sink = (HANDED_SINK *)self, **place;
    ULONG remaining;
    EnterCriticalSection(g_lock);
    remaining = (ULONG)--sink->References;
    if (remaining == 0) {
        for (place = &g_sinks; *place != sink; place = &(*place)->Next) { }
        *place = sink->Next;
    }
    LeaveCriticalSection(g_lock);
    if (remaining != 0) return remaining;
    EndRequest(sink);                           /* a provider may let go of a sink without having said that it is done */
    ExwbemFree(sink);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

static HRESULT WINAPI SinkQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    SinkAddRef(self);
    return S_OK_;
}

/* The service's sink with a reference of the caller's; NULL after the request's end. */
static WBEM_OBJECT_SINK *TakeServicesSink(WBEM_OBJECT_SINK *self)
{
    WBEM_OBJECT_SINK *servicesSink;
    EnterCriticalSection(g_lock);
    servicesSink = ((HANDED_SINK *)self)->ServicesSink;
    if (servicesSink != NULL) servicesSink->Methods->AddRef(servicesSink);
    LeaveCriticalSection(g_lock);
    return servicesSink;
}

static HRESULT WINAPI SinkIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    WBEM_OBJECT_SINK *servicesSink = TakeServicesSink(self);
    HRESULT result;
    if (servicesSink == NULL) return WBEM_E_CALL_CANCELLED_;
    result = servicesSink->Methods->Indicate(servicesSink, count, objects);
    servicesSink->Methods->Release(servicesSink);
    return result;
}

static HRESULT WINAPI SinkSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT status, BSTR text, WBEM_OBJECT *object)
{
    WBEM_OBJECT_SINK *servicesSink = TakeServicesSink(self);
    HRESULT result;
    if (servicesSink == NULL) return WBEM_E_CALL_CANCELLED_;
    result = servicesSink->Methods->SetStatus(servicesSink, flags, status, text, object);
    if (flags == WBEM_STATUS_COMPLETE_) EndRequest((HANDED_SINK *)self);
    servicesSink->Methods->Release(servicesSink);
    return result;
}

static const WBEM_OBJECT_SINK_METHODS kSinkMethods = { SinkQueryInterface, SinkAddRef, SinkRelease, SinkIndicate, SinkSetStatus };

/*---------------------------------------------------------------------------
  The thread that asks the providers.
---------------------------------------------------------------------------*/
/* The next provider of this round, with a reference; NULL when all have been asked. */
static COM_UNKNOWN *NextProvider(BOOL *isAnythingWatched)
{
    COM_UNKNOWN *provider = NULL;
    HANDED_SINK *sink;
    EnterCriticalSection(g_lock);
    for (sink = g_sinks; sink != NULL; sink = sink->Next) {
        if (!sink->IsWatched) continue;
        *isAnythingWatched = TRUE;
        if (provider == NULL && sink->AskedInRound != g_round) {
            provider = sink->Provider;
            provider->Methods->AddRef(provider);
        }
        if (sink->Provider == provider) sink->AskedInRound = g_round;
    }
    LeaveCriticalSection(g_lock);
    return provider;
}

/* The provider's process is gone, and with it the end of all these requests. */
static void EndRequestsOf(COM_UNKNOWN *provider)
{
    HANDED_SINK *sink;
    do {
        EnterCriticalSection(g_lock);
        for (sink = g_sinks; sink != NULL && !(sink->IsWatched && sink->Provider == provider); sink = sink->Next) { }
        if (sink != NULL) {
            sink->References++;
            sink->IsWatched = FALSE;
        }
        LeaveCriticalSection(g_lock);
        if (sink == NULL) break;
        CoDisconnectObject(&sink->Sink, 0);
        SinkRelease(&sink->Sink);
    } while (TRUE);
}

static DWORD WINAPI WatchProviders(PVOID parameter)
{
    HMODULE module = (HMODULE)parameter;
    DWORD idleLooks = 0;
    BOOL isOver = FALSE;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    while (!isOver) {
        BOOL isAnythingWatched = FALSE;
        COM_UNKNOWN *provider;
        Sleep(WATCH_INTERVAL_MS);
        g_round++;
        while ((provider = NextProvider(&isAnythingWatched)) != NULL) {
            COM_UNKNOWN *nothing = NULL;
            HRESULT result = provider->Methods->QueryInterface(provider, &kIidNobodyHas, (PVOID *)&nothing);
            if (EXWMI_SUCCEEDED(result) && nothing != NULL) nothing->Methods->Release(nothing);
            if (ExWmiIsProcessGone(result)) EndRequestsOf(provider);
            provider->Methods->Release(provider);
        }
        if (isAnythingWatched) {
            idleLooks = 0;
        } else if (++idleLooks >= IDLE_LOOKS_BEFORE_THE_END) {
            HANDED_SINK *sink;
            EnterCriticalSection(g_lock);
            for (sink = g_sinks; sink != NULL && !sink->IsWatched; sink = sink->Next) { }
            isOver = sink == NULL;
            if (isOver) g_isWatching = FALSE;
            LeaveCriticalSection(g_lock);
        }
    }
    CoUninitialize();
    FreeLibraryAndExitThread(module, 0);
    return 0;
}

/* The thread is there, with a reference of its own to this module. */
static void StartWatching(void)
{
    WCHAR path[MAX_PATH + 1];
    HMODULE module;
    HANDLE thread;
    DWORD threadId;
    BOOL isToStart;
    EnterCriticalSection(g_lock);
    isToStart = !g_isWatching;
    g_isWatching = TRUE;
    LeaveCriticalSection(g_lock);
    if (!isToStart) return;
    module = GetModuleFileNameW(g_module, path, MAX_PATH + 1) != 0 ? LoadLibraryW(path) : NULL;
    thread = module != NULL ? CreateThread(NULL, 0, WatchProviders, module, 0, &threadId) : NULL;
    if (thread != NULL) {
        CloseHandle(thread);
        return;
    }
    if (module != NULL) FreeLibrary(module);
    EnterCriticalSection(g_lock);
    g_isWatching = FALSE;                       /* the next request tries again; until then as on Windows 2000 */
    LeaveCriticalSection(g_lock);
}

/*---------------------------------------------------------------------------
  What the proxy of a namespace calls.
---------------------------------------------------------------------------*/
PVOID ExwbemHandOutSink(FRONT_PROXY *proxy, PVOID servicesSink)
{
    WBEM_OBJECT_SINK *original = (WBEM_OBJECT_SINK *)servicesSink;
    HANDED_SINK *sink;
    if (original == NULL) return NULL;
    original->Methods->AddRef(original);
    sink = IsWmiService() ? (HANDED_SINK *)ExwbemAllocate(sizeof(*sink)) : NULL;
    if (sink == NULL) return original;
    sink->Sink.Methods = &kSinkMethods;
    sink->References = 1;
    sink->ServicesSink = original;
    sink->Provider = proxy->Manager;
    sink->Provider->Methods->AddRef(sink->Provider);
    sink->IsWatched = FALSE;
    sink->AskedInRound = 0;
    InterlockedIncrement(&g_liveObjects);
    EnterCriticalSection(g_lock);
    sink->Next = g_sinks;
    g_sinks = sink;
    LeaveCriticalSection(g_lock);
    return &sink->Sink;
}

void ExwbemSinkIsOut(PVOID handedOut, PVOID servicesSink, HRESULT result)
{
    HANDED_SINK *sink = (HANDED_SINK *)handedOut;
    BOOL isToBeWatched = FALSE;
    if (handedOut == NULL) return;
    if (ExWmiIsProcessGone(result)) {
        if (IsWmiService()) CoDisconnectObject(handedOut, 0);
    } else if (handedOut != servicesSink && EXWMI_SUCCEEDED(result)) {
        EnterCriticalSection(g_lock);
        isToBeWatched = sink->ServicesSink != NULL && sink->References > 1;     /* the provider still has it */
        sink->IsWatched = isToBeWatched;
        LeaveCriticalSection(g_lock);
        if (isToBeWatched) StartWatching();
    }
    ((COM_UNKNOWN *)handedOut)->Methods->Release((COM_UNKNOWN *)handedOut);
}

PVOID ExwbemFindHandedOut(FRONT_PROXY *proxy, PVOID servicesSink)
{
    HANDED_SINK *sink;
    EnterCriticalSection(g_lock);
    for (sink = g_sinks; sink != NULL && !(sink->ServicesSink == servicesSink && sink->Provider == proxy->Manager); sink = sink->Next) { }
    if (sink != NULL) sink->References++;
    LeaveCriticalSection(g_lock);
    return sink != NULL ? &sink->Sink : NULL;
}
