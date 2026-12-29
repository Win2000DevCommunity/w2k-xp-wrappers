/*===========================================================================
  exwbem_selfevents.c -- the events with which Windows XP's WMI tells about itself
                         (MSFT_WmiSelfEvent): their way from where something happens to those
                         who listen.

  Where something happens -- a provider is loaded, a request goes to it, a subscription
  begins -- the service is in the middle of its work and has things of its own locked. So an
  event is only written down there, and only when somebody listens to its class; a thread of
  this file's makes the WMI objects and gives them to the event system, in the order in which
  they came. The thread is there as long as somebody listens.

  The event system knows this module as an event provider like any other: it says which
  queries there are (exwbem_aboutproviders.c has the provider's other half), and looks itself
  whether an event meets them.
===========================================================================*/
#include "exwbem_providers.h"
#include "exwmiclient.h"

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID attributes, SIZE_T stackBytes, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) WMI_ARRAY *WINAPI SafeArrayCreateVector(WORD kind, LONG first, ULONG count);

#define COINIT_MULTITHREADED_           0u
#define INFINITE_                       0xFFFFFFFFu
#define VALUES_AT_MOST                  16u
#define WAITING_AT_MOST                 1000u           /* events nobody takes are not kept forever */

struct _SELF_EVENT {
    SELF_EVENT *Next;
    LPCWSTR     ClassName;
    DWORD       ValueCount;
    struct { LPCWSTR Property; WMI_VALUE Value; } Values[VALUES_AT_MOST];
};

#define LISTENER_OF(provider) ((SELF_EVENT_LISTENER *)OwnState(provider))

static struct {
    CRITICAL_SECTION_ Lock;
    OWN_PROVIDER * volatile Provider;                   /* the one that gives the events, without a reference; NULL: nobody listens */
    SELF_EVENT       *First, **End;
    DWORD             Waiting;
    HANDLE            HasCome;                          /* set: there is something to do for the thread; made with the first one */
    BOOL              HasThread;
} g_events;

void ExwbemPrepareSelfEvents(void)
{
    InitializeCriticalSection(&g_events.Lock);
    g_events.End = &g_events.First;
}

/*---------------------------------------------------------------------------
  Which queries want an event: those for its class and for one above it.
---------------------------------------------------------------------------*/
static BOOL EndsWith(LPCWSTR text, LPCWSTR end)
{
    DWORD length = 0, endLength = 0;
    while (text[length] != 0) length++;
    while (end[endLength] != 0) endLength++;
    return length > endLength && ExWmiSameName(text + length - endLength, end);
}

/* The class above, as modules/exwmiprv/xpproviders.mof has it; NULL: there is none. */
static LPCWSTR ClassAbove(LPCWSTR className)
{
    static const struct { LPCWSTR ClassName, Above; } kClasses[] = {
        { L"Msft_WmiProvider_OperationEvent_Pre",  L"Msft_WmiProvider_OperationEvent" },
        { L"Msft_WmiProvider_OperationEvent_Post", L"Msft_WmiProvider_OperationEvent" },
        { L"Msft_WmiProvider_OperationEvent",      L"MSFT_WmiSelfEvent" },
        { L"MSFT_WmiSelfEvent",                    L"__ExtrinsicEvent" },
        { L"__ExtrinsicEvent",                     L"__Event" },
        { L"__Event",                              L"__IndicationRelated" },
        { L"__IndicationRelated",                  L"__SystemClass" },
        { L"__SystemClass",                        NULL },
    };
    DWORD index;
    for (index = 0; index < sizeof(kClasses) / sizeof(kClasses[0]); index++)
        if (ExWmiSameName(kClasses[index].ClassName, className)) return kClasses[index].Above;
    return EndsWith(className, L"_Pre") ? kClasses[0].ClassName : EndsWith(className, L"_Post") ? kClasses[1].ClassName : kClasses[2].ClassName;
}

static BOOL IsWanted(LPCWSTR className)                                 /* under the lock */
{
    const SELF_EVENT_LISTENER *listener = g_events.Provider != NULL ? LISTENER_OF(g_events.Provider) : NULL;
    DWORD index;
    LPCWSTR above;
    for (index = 0; listener != NULL && index < listener->QueryCount; index++) {
        if (listener->Queries[index].ClassName[0] == 0) return TRUE;
        for (above = className; above != NULL; above = ClassAbove(above)) if (ExWmiSameName(above, listener->Queries[index].ClassName)) return TRUE;
    }
    return FALSE;
}

static BOOL IsAnyoneListening(void) { return g_events.Provider != NULL && LISTENER_OF(g_events.Provider)->QueryCount != 0; }    /* ... */

/* What stands behind FROM. */
static void ReadClassName(LPCWSTR query, WCHAR *className)
{
    DWORD length = 0;
    className[0] = 0;
    for (; *query != 0; query++) {
        if (query[0] != ' ' && query[0] != '\t' && query[0] != '\r' && query[0] != '\n') continue;
        if (ExWmiSmallLetter(query[1]) != 'f' || ExWmiSmallLetter(query[2]) != 'r' || ExWmiSmallLetter(query[3]) != 'o' ||
            ExWmiSmallLetter(query[4]) != 'm' || query[5] == 0 || query[5] > ' ') continue;
        for (query += 5; *query != 0 && *query <= ' '; ) query++;
        while (query[length] > ' ' && length < LISTENED_CLASS_CHARACTERS) { className[length] = query[length]; length++; }
        className[length < LISTENED_CLASS_CHARACTERS ? length : 0] = 0;
        return;
    }
}

/*---------------------------------------------------------------------------
  Writing an event down.
---------------------------------------------------------------------------*/
static void FreeEvent(SELF_EVENT *event)
{
    DWORD index;
    for (index = 0; index < event->ValueCount; index++) VariantClear(&event->Values[index].Value);
    ExwbemFree(event);
}

BOOL ExwbemIsEventWanted(LPCWSTR className)
{
    BOOL isWanted;
    if (g_events.Provider == NULL) return FALSE;        /* on most computers */
    EnterCriticalSection(&g_events.Lock);
    isWanted = IsWanted(className);
    LeaveCriticalSection(&g_events.Lock);
    return isWanted;
}

SELF_EVENT *ExwbemBeginEvent(LPCWSTR className)
{
    SELF_EVENT *event;
    if (!ExwbemIsEventWanted(className)) return NULL;
    event = (SELF_EVENT *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*event));
    if (event != NULL) event->ClassName = className;
    return event;
}

/* The next value, to be filled in: none as long as it is not. NULL: there is no room. */
static WMI_VALUE *NewValue(SELF_EVENT *event, LPCWSTR property)
{
    DWORD place = event->ValueCount;
    if (place == VALUES_AT_MOST) return NULL;
    event->ValueCount++;
    event->Values[place].Property = property;
    event->Values[place].Value.Kind = VT_NULL_;
    return &event->Values[place].Value;
}

void ExwbemPutText(SELF_EVENT *event, LPCWSTR property, LPCWSTR text)
{
    WMI_VALUE *value = event != NULL && text != NULL ? NewValue(event, property) : NULL;
    if (value == NULL) return;
    value->Text = SysAllocString(text);
    if (value->Text != NULL) value->Kind = VT_BSTR_;
}

void ExwbemPutNumber(SELF_EVENT *event, LPCWSTR property, DWORD number)
{
    WMI_VALUE *value = event != NULL ? NewValue(event, property) : NULL;
    if (value == NULL) return;
    value->Kind = VT_I4_;
    value->Number = (LONG)number;
}

void ExwbemPutTruth(SELF_EVENT *event, LPCWSTR property, BOOL isTrue)
{
    WMI_VALUE *value = event != NULL ? NewValue(event, property) : NULL;
    if (value == NULL) return;
    value->Kind = VT_BOOL_;
    value->Truth = isTrue ? -1 : 0;
}

void ExwbemPutObject(SELF_EVENT *event, LPCWSTR property, WBEM_OBJECT *object)
{
    WMI_VALUE *value = event != NULL && object != NULL ? NewValue(event, property) : NULL;
    WBEM_OBJECT *copy;
    if (value == NULL || EXWMI_FAILED(object->Methods->Clone(object, &copy))) return;
    value->Kind = VT_UNKNOWN_;
    value->Object = copy;
}

void ExwbemPutBytes(SELF_EVENT *event, LPCWSTR property, const BYTE *bytes, DWORD count)
{
    WMI_VALUE *value = event != NULL && bytes != NULL && count != 0 ? NewValue(event, property) : NULL;
    WMI_ARRAY *list = value != NULL ? SafeArrayCreateVector(VT_UI1_, 0, count) : NULL;
    DWORD index;
    if (list == NULL) return;
    for (index = 0; index < count; index++) ((BYTE *)list->Data)[index] = bytes[index];
    value->Kind = VT_ARRAY_ | VT_UI1_;
    value->Array = list;
}

void ExwbemForgetEvent(SELF_EVENT *event) { if (event != NULL) FreeEvent(event); }

void ExwbemGiveEvent(SELF_EVENT *event)
{
    if (event == NULL) return;
    EnterCriticalSection(&g_events.Lock);
    if (IsAnyoneListening() && g_events.Waiting < WAITING_AT_MOST) {
        *g_events.End = event;
        g_events.End = &event->Next;
        g_events.Waiting++;
        event = NULL;
    }
    LeaveCriticalSection(&g_events.Lock);
    if (event != NULL) FreeEvent(event);
    else SetEvent(g_events.HasCome);
}

/*---------------------------------------------------------------------------
  The thread.
---------------------------------------------------------------------------*/
static void GiveOut(WBEM_SERVICES *namespace, WBEM_OBJECT_SINK *sink, SELF_EVENT *event)
{
    WBEM_OBJECT *object;
    DWORD index;
    if (EXWMI_FAILED(ExwbemNewObject(namespace, event->ClassName, &object))) return;
    for (index = 0; index < event->ValueCount; index++)
        object->Methods->Put(object, event->Values[index].Property, 0, &event->Values[index].Value, 0);
    sink->Methods->Indicate(sink, 1, &object);
    object->Methods->Release(object);
}

static DWORD WINAPI EventThread(PVOID unused)
{
    BOOL goesOn = TRUE;
    (void)unused;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    while (goesOn) {
        WBEM_OBJECT_SINK *sink;
        WBEM_SERVICES *namespace;
        SELF_EVENT *event;
        WaitForSingleObject(g_events.HasCome, INFINITE_);
        do {
            EnterCriticalSection(&g_events.Lock);
            event = g_events.First;
            if (event != NULL) {
                g_events.First = event->Next;
                if (g_events.First == NULL) g_events.End = &g_events.First;
                g_events.Waiting--;
            } else if (!IsAnyoneListening()) {
                g_events.HasThread = goesOn = FALSE;
            }
            sink = NULL;
            namespace = NULL;
            if (event != NULL && g_events.Provider != NULL) {
                sink = LISTENER_OF(g_events.Provider)->Sink;
                sink->Methods->AddRef(sink);
                namespace = g_events.Provider->Namespace;
                namespace->Methods->AddRef(namespace);
            }
            LeaveCriticalSection(&g_events.Lock);
            if (sink != NULL) {
                GiveOut(namespace, sink, event);
                sink->Methods->Release(sink);
                namespace->Methods->Release(namespace);
            }
            if (event != NULL) FreeEvent(event);
        } while (event != NULL);
    }
    CoUninitialize();
    return 0;
}

/*---------------------------------------------------------------------------
  The event system's side: the provider's routines (OWN_PROVIDER_KIND).
---------------------------------------------------------------------------*/
/* There is somebody to listen now, or one more: the thread is there. Under the lock. */
static HRESULT HaveThread(void)
{
    HANDLE thread;
    if (!IsAnyoneListening() || g_events.HasThread) return S_OK_;
    if (g_events.HasCome == NULL) g_events.HasCome = CreateEventW(NULL, FALSE, FALSE, NULL);
    thread = g_events.HasCome != NULL ? CreateThread(NULL, 0, EventThread, NULL, 0, NULL) : NULL;
    if (thread == NULL) return WBEM_E_OUT_OF_MEMORY_;
    g_events.HasThread = TRUE;
    CloseHandle(thread);
    return S_OK_;
}

/* When the registration is written anew there is a new object before the old one goes: from
   now on the events are the new one's. */
HRESULT ExwbemProvideSelfEvents(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink, LONG flags)
{
    WBEM_OBJECT_SINK *before;
    HRESULT result;
    (void)flags;
    if (sink == NULL || provider->Namespace == NULL) return WBEM_E_INVALID_PARAMETER_;
    sink->Methods->AddRef(sink);
    EnterCriticalSection(&g_events.Lock);
    before = LISTENER_OF(provider)->Sink;
    LISTENER_OF(provider)->Sink = sink;
    g_events.Provider = provider;
    result = HaveThread();
    LeaveCriticalSection(&g_events.Lock);
    if (before != NULL) before->Methods->Release(before);
    return result;
}

HRESULT ExwbemNewSelfEventQuery(OWN_PROVIDER *provider, DWORD id, BSTR language, BSTR query)
{
    SELF_EVENT_LISTENER *listener = LISTENER_OF(provider);
    DWORD index;
    HRESULT result = WBEM_E_OUT_OF_MEMORY_;
    (void)language;
    EnterCriticalSection(&g_events.Lock);
    for (index = 0; index < listener->QueryCount && listener->Queries[index].Id != id; ) index++;
    if (index < LISTENED_QUERIES_AT_MOST) {
        listener->Queries[index].Id = id;
        ReadClassName(query != NULL ? query : L"", listener->Queries[index].ClassName);
        if (index == listener->QueryCount) listener->QueryCount++;
        result = HaveThread();
    }
    LeaveCriticalSection(&g_events.Lock);
    return result;
}

HRESULT ExwbemCancelSelfEventQuery(OWN_PROVIDER *provider, DWORD id)
{
    SELF_EVENT_LISTENER *listener = LISTENER_OF(provider);
    DWORD index, character;
    EnterCriticalSection(&g_events.Lock);
    for (index = 0; index < listener->QueryCount && listener->Queries[index].Id != id; ) index++;
    if (index < listener->QueryCount) {                 /* the last one takes its place */
        LISTENED_QUERY *gone = &listener->Queries[index];
        const LISTENED_QUERY *last = &listener->Queries[--listener->QueryCount];
        gone->Id = last->Id;
        for (character = 0; character < LISTENED_CLASS_CHARACTERS; character++) gone->ClassName[character] = last->ClassName[character];
    }
    if (g_events.HasThread) SetEvent(g_events.HasCome);                 /* it goes when there is no query any more */
    LeaveCriticalSection(&g_events.Lock);
    return S_OK_;
}

void ExwbemEndSelfEvents(OWN_PROVIDER *provider)
{
    WBEM_OBJECT_SINK *sink;
    EnterCriticalSection(&g_events.Lock);
    sink = LISTENER_OF(provider)->Sink;
    if (g_events.Provider == provider) g_events.Provider = NULL;
    if (g_events.HasThread) SetEvent(g_events.HasCome);
    LeaveCriticalSection(&g_events.Lock);
    if (sink != NULL) sink->Methods->Release(sink);
}
