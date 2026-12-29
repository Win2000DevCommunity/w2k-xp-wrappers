/*===========================================================================
  exwbem_farevents.c -- in WMI's service: the filter of a permanent subscription gets the
                        events of another namespace (exwbem_subscription.h).

  WHAT WINDOWS XP DOES (wbemess.dll 5.1.2600.5512, read with its symbols)
  ------------------------------------------------------------------------
  A filter is switched on in the namespace its EventNamespace names
  (CEssNamespace::GetFilterEventNamespace): the sources of events there are told its query,
  while its consumers are those of the namespace it lies in.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's event system switches a filter on where it lies. There it gets a query that
  no event ever meets (exwbem_eventsystem.c), and this file asks for the real one's events in
  the other namespace, as a program would, but inside the service. What comes goes on to the
  filter as if it had met the filter's own query, and from there to its consumers.
    - The question is asked by a thread of this file's: the event system tells a filter's
      query while it holds its locks. Whose events the filter takes stands in front of it
      there, too: who sends an event is known only where it comes in.
    - When the namespace or the class of events is not there yet, or the provider cannot be
      loaded, the thread asks again after a while; Windows XP does so when something in the
      namespace changes.
    - Whoever can write a filter into a namespace with consumers can have the system run
      programs there. So nobody gets events by this that he could not have otherwise.
    - When the service ends, its core refuses every call; from then on the thread leaves
      everything as it is.
===========================================================================*/
#include "exwbem_eventsystem.h"
#include "exwbem_subscription.h"
#include "exwmiclient.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL isManual, BOOL isSet, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stackBytes, THREAD_ROUTINE routine, PVOID parameter, DWORD flags,
                                                  PDWORD threadId);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) BSTR    WINAPI SysAllocStringLen(LPCWSTR text, UINT length);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);

#define COINIT_MULTITHREADED_           0x0u
#define CO_E_SERVER_STOPPING_           ((HRESULT)0x80080008L)
#define WBEM_STATUS_COMPLETE_           0
#define ASK_AGAIN_FIRST_MS              5000u
#define ASK_AGAIN_LAST_MS               60000u

typedef struct _FAR_FILTER FAR_FILTER;

/* What the other namespace gives its events to. */
typedef struct {
    WBEM_OBJECT_SINK Sink;
    LONG volatile    References;
    FAR_FILTER      *For;                       /* NULL when nobody waits for them any more */
} FAR_SINK;

/* A filter, from the first time it is switched on until the event system lets it go. Only
   the thread changes and frees it, but for `Filter` and `IsOver`. */
struct _FAR_FILTER {
    FAR_FILTER    *Next;
    PVOID          Filter;                      /* NULL: it is gone */
    BSTR           NamespaceName, Query;        /* with whose events it takes in front of it */
    WBEM_SERVICES *Services;                    /* the other namespace, and ... */
    FAR_SINK      *Sink;                        /* ... what listens there; both or none */
    BOOL           IsOver;                      /* the service has ended the listening */
    DWORD          Pause, AskAgainAt;           /* GetTickCount */
};

static DWORD       g_lock[6];                   /* CRITICAL_SECTION: the list, and who a sink is for */
static FAR_FILTER *g_farFilters;
static HANDLE      g_somethingToDo;             /* NULL: no thread yet */
static BOOL        g_isServiceEnding;           /* the thread's */

/*---------------------------------------------------------------------------
  The sink.
---------------------------------------------------------------------------*/
static const EXWMI_GUID kIidObjectSink = EXWMI_IID_WBEM_OBJECT_SINK;

static ULONG WINAPI SinkAddRef(WBEM_OBJECT_SINK *self) { return (ULONG)InterlockedIncrement(&((FAR_SINK *)self)->References); }

static ULONG WINAPI SinkRelease(WBEM_OBJECT_SINK *self)
{
    LONG remaining = InterlockedDecrement(&((FAR_SINK *)self)->References);
    if (remaining == 0) ExwbemFree(self);
    return (ULONG)remaining;
}

static HRESULT WINAPI SinkQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink)) return E_NOINTERFACE_;
    *object = self;
    SinkAddRef(self);
    return S_OK_;
}

static HRESULT WINAPI SinkIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **events)
{
    FAR_SINK *sink = (FAR_SINK *)self;
    PVOID filter = NULL;
    HRESULT result = S_OK_;
    EnterCriticalSection(g_lock);               /* a filter that is on its way out waits here (ExwbemForgetFarFilter) */
    if (sink->For != NULL && sink->For->Filter != NULL && ExwbemHoldFilter(sink->For->Filter)) filter = sink->For->Filter;
    LeaveCriticalSection(g_lock);
    if (filter == NULL) return S_OK_;
    if (count > 0) result = ExwbemGiveToFilter(filter, count, events);
    ExwbemLetFilterGo(filter);
    return result;
}

static HRESULT WINAPI SinkSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT status, BSTR text, WBEM_OBJECT *object)
{
    FAR_SINK *sink = (FAR_SINK *)self;
    (void)status; (void)text; (void)object;
    if (flags != WBEM_STATUS_COMPLETE_) return S_OK_;
    EnterCriticalSection(g_lock);
    if (sink->For != NULL) sink->For->IsOver = TRUE;
    LeaveCriticalSection(g_lock);
    SetEvent(g_somethingToDo);
    return S_OK_;
}

static const WBEM_OBJECT_SINK_METHODS kSinkMethods = { SinkQueryInterface, SinkAddRef, SinkRelease, SinkIndicate, SinkSetStatus };

/*---------------------------------------------------------------------------
  The thread.
---------------------------------------------------------------------------*/
static void StopListening(FAR_FILTER *far)
{
    HRESULT result;
    if (far->Sink == NULL) return;
    EnterCriticalSection(g_lock);
    far->Sink->For = NULL;
    far->IsOver = FALSE;
    LeaveCriticalSection(g_lock);
    result = far->Services->Methods->CancelAsyncCall(far->Services, &far->Sink->Sink);
    if (result == CO_E_SERVER_STOPPING_) {
        g_isServiceEnding = TRUE;
        return;
    }
    SinkRelease(&far->Sink->Sink);
    far->Services->Methods->Release(far->Services);
    far->Sink = NULL;
    far->Services = NULL;
}

static void StartListening(FAR_FILTER *far)
{
    BSTR language = SysAllocString(L"WQL");
    HRESULT result = WBEM_E_OUT_OF_MEMORY_;
    far->Sink = (FAR_SINK *)ExwbemAllocate(sizeof(*far->Sink));
    if (far->Sink != NULL && language != NULL) {
        far->Sink->Sink.Methods = &kSinkMethods;
        far->Sink->References = 1;
        far->Sink->For = far;
        result = ExWmiConnectInside(far->NamespaceName, &far->Services);
        if (EXWMI_SUCCEEDED(result)) {
            result = far->Services->Methods->ExecNotificationQueryAsync(far->Services, language, far->Query, 0, NULL, &far->Sink->Sink);
            if (EXWMI_FAILED(result)) StopListening(far);
        } else {
            SinkRelease(&far->Sink->Sink);
            far->Sink = NULL;
        }
    } else if (far->Sink != NULL) {
        ExwbemFree(far->Sink);
        far->Sink = NULL;
    }
    SysFreeString(language);
    if (EXWMI_SUCCEEDED(result)) far->Pause = 0;
}

static void PutOff(FAR_FILTER *far)
{
    far->Pause = far->Pause == 0 ? ASK_AGAIN_FIRST_MS : far->Pause * 2 < ASK_AGAIN_LAST_MS ? far->Pause * 2 : ASK_AGAIN_LAST_MS;
    far->AskAgainAt = GetTickCount() + far->Pause;
}

/* One that is gone, out of the list. */
static FAR_FILTER *TakeGone(void)
{
    FAR_FILTER **place, *gone;
    EnterCriticalSection(g_lock);
    for (place = &g_farFilters; *place != NULL && (*place)->Filter != NULL; place = &(*place)->Next) { }
    gone = *place;
    if (gone != NULL) *place = gone->Next;
    LeaveCriticalSection(g_lock);
    return gone;
}

/* The next filter behind `last` (NULL: the first). Only this thread takes one out, and a new
   one becomes the first: the pointers stay good. */
static FAR_FILTER *Next(const FAR_FILTER *last)
{
    FAR_FILTER *next;
    EnterCriticalSection(g_lock);
    next = last != NULL ? last->Next : g_farFilters;
    LeaveCriticalSection(g_lock);
    return next;
}

/* What there is to do now; returns how long there will be nothing. */
static DWORD LookAfterFilters(void)
{
    DWORD pause = 0xFFFFFFFFu;                  /* INFINITE */
    FAR_FILTER *far;
    while (!g_isServiceEnding && (far = TakeGone()) != NULL) {
        StopListening(far);
        SysFreeString(far->NamespaceName);
        SysFreeString(far->Query);
        ExwbemFree(far);
    }
    for (far = Next(NULL); far != NULL && !g_isServiceEnding; far = Next(far)) {
        LONG left;
        if (far->Sink != NULL && far->IsOver) {
            StopListening(far);
            PutOff(far);
        }
        if (far->Sink != NULL) continue;                        /* it listens */
        left = far->Pause == 0 ? 0 : (LONG)(far->AskAgainAt - GetTickCount());
        if (left <= 0) {
            StartListening(far);
            if (far->Sink != NULL) continue;
            PutOff(far);
            left = (LONG)far->Pause;
        }
        if ((DWORD)left < pause) pause = (DWORD)left;
    }
    return g_isServiceEnding ? 0xFFFFFFFFu : pause;
}

static DWORD WINAPI FarThread(PVOID unused)
{
    (void)unused;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    for (;;) WaitForSingleObject(g_somethingToDo, LookAfterFilters());
    return 0;                                   /* the thread is there as long as the service's process */
}

/* Under the lock. */
static BOOL HasThread(void)
{
    HANDLE thread;
    DWORD threadId;
    if (g_somethingToDo != NULL) return TRUE;
    g_somethingToDo = CreateEventW(NULL, FALSE, TRUE, NULL);
    if (g_somethingToDo == NULL) return FALSE;
    thread = CreateThread(NULL, 0, FarThread, NULL, 0, &threadId);
    if (thread != NULL) CloseHandle(thread);
    else {
        CloseHandle(g_somethingToDo);
        g_somethingToDo = NULL;
    }
    return g_somethingToDo != NULL;
}

/*---------------------------------------------------------------------------
  What exwbem_eventsystem.c calls.
---------------------------------------------------------------------------*/
void ExwbemPrepareFarEvents(void) { InitializeCriticalSection(g_lock); }

static FAR_FILTER *Find(PVOID filter)
{
    FAR_FILTER *far = g_farFilters;
    while (far != NULL && far->Filter != filter) far = far->Next;
    return far;
}

/* The text without the namespace in the middle of it. */
static BSTR JoinTexts(LPCWSTR first, DWORD firstLength, LPCWSTR second)
{
    DWORD secondLength = (DWORD)lstrlenW(second);
    BSTR whole = SysAllocStringLen(NULL, firstLength + secondLength);
    if (whole == NULL) return NULL;
    ExWmiCopyBytes(whole, first, firstLength * sizeof(WCHAR));
    ExWmiCopyBytes(whole + firstLength, second, secondLength * sizeof(WCHAR));
    return whole;
}

/* Into the list, for the thread to begin with. The namespace stands at `begin` behind the
   first `before` characters of the text, the query at `queryBegin`. */
static BOOL Add(PVOID filter, LPCWSTR text, DWORD before, DWORD begin, DWORD length, DWORD queryBegin)
{
    FAR_FILTER *far = HasThread() ? (FAR_FILTER *)HeapAlloc(GetProcessHeap(), 0x8 /* HEAP_ZERO_MEMORY */, sizeof(*far)) : NULL;
    BSTR asWritten = SysAllocStringLen(text + before + begin, length);
    if (far != NULL && asWritten != NULL) {
        far->Filter = filter;
        far->NamespaceName = ExWmiNamespaceOf(asWritten);
        far->Query = JoinTexts(text, before, text + before + queryBegin);
    }
    SysFreeString(asWritten);
    if (far == NULL) return FALSE;
    if (far->NamespaceName == NULL || far->Query == NULL) {
        SysFreeString(far->NamespaceName);
        SysFreeString(far->Query);
        ExwbemFree(far);
        return FALSE;
    }
    far->Next = g_farFilters;
    g_farFilters = far;
    return TRUE;
}

HRESULT ExwbemListenFar(PVOID filter, LPCWSTR text)
{
    DWORD begin, length, before = 0, query;
    BOOL isNoted;
    ExwbemSplitAccess(text, &begin, &length, &before);
    if (!ExwbemSplitFarQuery(text + before, &begin, &length, &query)) return S_FALSE_;
    EnterCriticalSection(g_lock);
    isNoted = Find(filter) != NULL || Add(filter, text, before, begin, length, query);          /* or switched on once more */
    if (g_somethingToDo != NULL) SetEvent(g_somethingToDo);
    LeaveCriticalSection(g_lock);
    return isNoted ? S_OK_ : WBEM_E_OUT_OF_MEMORY_;
}

void ExwbemForgetFarFilter(PVOID filter)
{
    FAR_FILTER *far;
    EnterCriticalSection(g_lock);
    far = Find(filter);
    if (far != NULL) {
        far->Filter = NULL;
        SetEvent(g_somethingToDo);
    }
    LeaveCriticalSection(g_lock);
}
