/*===========================================================================
  exwbem_subsystem.c -- in WMI's service: what the service's core has in the place of its
                        event system (wbemess.dll's IWbemEventSubsystem_m4), and with it who
                        begins to listen to events and who ends.

  Every query for events of a program goes this way: the core gives the event system the
  program's sink with the query (RegisterNotificationSink), and takes it back in the end
  (RemoveNotificationSink). Both Windows XP tells whoever wants to know it
  (MSFT_WmiRegisterNotificationSink and MSFT_WmiCancelNotificationSink). What else happens in
  WMI's database (ProcessInternalEvent) is passed on as it is; it can change who listens, and
  the files behind this one know then in which namespace.

  A query about a class there is not is refused by both. Windows XP says WBEM_E_INVALID_CLASS
  then, Windows 2000 that something has not been found, as both do when it is a property: who
  begins to listen is told here which of the two it is. The event system tells the error to the
  sink itself, before it returns it, and only the first one a sink is told gets to the program.
  So it is given a sink of this file's instead, in front of the core's (LISTENER).

  SOMEBODY'S LISTENING ENDS FOR HIM
  ---------------------------------
  A provider in a program can refuse somebody who has begun to listen before the program came
  (modules/exwmiprv/exwmiprv_admission.c). On Windows XP he learns WBEM_E_CALL_CANCELLED then
  and gets no more events (wbemess.dll 5.1.2600.5512, CProviderSinkServer::
  DeliverProviderRequest). Windows 2000's event system leaves him waiting for nothing. So his
  query is taken back here, as if he had done it himself, and he is told. That is done by a
  thread of its own: the event system asks a provider while it holds its locks.
===========================================================================*/
#include "exwbem_eventsystem.h"
#include "exwbem_providers.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI DeleteCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stackBytes, THREAD_ROUTINE routine, PVOID parameter, DWORD flags,
                                                  PDWORD threadId);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) PVOID   WINAPI InterlockedCompareExchange(PVOID volatile *destination, PVOID exchange, PVOID comparand);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);
__declspec(dllimport) void    WINAPI CoUninitialize(void);

#define COINIT_MULTITHREADED_           0x0u
#define WBEM_STATUS_COMPLETE_           0
#define WBEM_E_CALL_CANCELLED_          ((HRESULT)0x80041032L)

typedef struct _EVENT_SUBSYSTEM EVENT_SUBSYSTEM;                        /* IWbemEventSubsystem_m4 */
typedef struct {
    EXWMI_UNKNOWN_METHODS(EVENT_SUBSYSTEM);
    HRESULT (WINAPI *ProcessInternalEvent)(EVENT_SUBSYSTEM *self, LONG kind, LPCWSTR namespaceName, LPCWSTR second, LPCWSTR third, DWORD flags,
                                           DWORD hint, DWORD count, WBEM_OBJECT **objects, PVOID context);
    HRESULT (WINAPI *VerifyInternalEvent)(EVENT_SUBSYSTEM *self, LONG kind, LPCWSTR namespaceName, LPCWSTR second, LPCWSTR third, DWORD flags,
                                          DWORD hint, DWORD count, WBEM_OBJECT **objects, PVOID context);
    HRESULT (WINAPI *RegisterNotificationSink)(EVENT_SUBSYSTEM *self, LPCWSTR namespaceName, LPCWSTR language, LPCWSTR query, LONG flags,
                                               PVOID context, WBEM_OBJECT_SINK *sink);
    HRESULT (WINAPI *RemoveNotificationSink)(EVENT_SUBSYSTEM *self, WBEM_OBJECT_SINK *sink);
    HRESULT (WINAPI *GetNamespaceSink)(EVENT_SUBSYSTEM *self, LPCWSTR namespaceName, WBEM_OBJECT_SINK **sink);
    HRESULT (WINAPI *Initialize)(EVENT_SUBSYSTEM *self, LPCWSTR server, PVOID locator, PVOID services);
    HRESULT (WINAPI *Shutdown)(EVENT_SUBSYSTEM *self);
    HRESULT (WINAPI *LastCallForCore)(EVENT_SUBSYSTEM *self);
} EVENT_SUBSYSTEM_METHODS;
struct _EVENT_SUBSYSTEM { const EVENT_SUBSYSTEM_METHODS *Methods; };

static const EXWMI_GUID kIidObjectSink = EXWMI_IID_WBEM_OBJECT_SINK;
static const EXWMI_GUID kIidEventSubsystem = { 0xA553F3F0, 0x3805, 0x11D0, { 0xB6, 0xB2, 0x00, 0xAA, 0x00, 0x32, 0x40, 0xC7 } };

typedef struct {
    EVENT_SUBSYSTEM  Subsystem;                 /* what the core has */
    LONG volatile    References;
    EVENT_SUBSYSTEM *Own;                       /* Windows 2000's */
    DWORD            Lock[6];                   /* CRITICAL_SECTION: somebody's listening is being ended */
    BOOL             IsOver;                    /* the service ends */
} SUBSYSTEM_FRONT;

static SUBSYSTEM_FRONT *volatile g_front;       /* the newest one, without a reference: the core makes one each time it starts */

static EVENT_SUBSYSTEM *OwnOf(EVENT_SUBSYSTEM *self) { return ((SUBSYSTEM_FRONT *)self)->Own; }

/*---------------------------------------------------------------------------
  What is only passed on.
---------------------------------------------------------------------------*/
static ULONG WINAPI SubsystemAddRef(EVENT_SUBSYSTEM *self) { return (ULONG)InterlockedIncrement(&((SUBSYSTEM_FRONT *)self)->References); }

static ULONG WINAPI SubsystemRelease(EVENT_SUBSYSTEM *self)
{
    SUBSYSTEM_FRONT *front = (SUBSYSTEM_FRONT *)self;
    LONG remaining = InterlockedDecrement(&front->References);
    if (remaining == 0) {
        InterlockedCompareExchange((PVOID volatile *)&g_front, NULL, front);
        front->Own->Methods->Release(front->Own);
        DeleteCriticalSection(front->Lock);
        ExwbemFree(front);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI SubsystemQueryInterface(EVENT_SUBSYSTEM *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidEventSubsystem))
        return OwnOf(self)->Methods->QueryInterface(OwnOf(self), interfaceId, object);
    *object = self;
    SubsystemAddRef(self);
    return S_OK_;
}

/* `namespaceName`: where something has been written, changed or deleted. */
static HRESULT WINAPI SubsystemProcessInternalEvent(EVENT_SUBSYSTEM *self, LONG kind, LPCWSTR namespaceName, LPCWSTR second, LPCWSTR third,
                                                    DWORD flags, DWORD hint, DWORD count, WBEM_OBJECT **objects, PVOID context)
{
    LISTENING_PLACE place = { namespaceName, NULL, NULL, NULL };
    HRESULT result;
    ExwbemEnterPlace(&place);
    result = OwnOf(self)->Methods->ProcessInternalEvent(OwnOf(self), kind, namespaceName, second, third, flags, hint, count, objects, context);
    ExwbemLeavePlace(&place, FALSE);
    return result;
}

static HRESULT WINAPI SubsystemVerifyInternalEvent(EVENT_SUBSYSTEM *self, LONG kind, LPCWSTR namespaceName, LPCWSTR second, LPCWSTR third,
                                                   DWORD flags, DWORD hint, DWORD count, WBEM_OBJECT **objects, PVOID context)
{
    return OwnOf(self)->Methods->VerifyInternalEvent(OwnOf(self), kind, namespaceName, second, third, flags, hint, count, objects, context);
}

static HRESULT WINAPI SubsystemGetNamespaceSink(EVENT_SUBSYSTEM *self, LPCWSTR namespaceName, WBEM_OBJECT_SINK **sink)
{
    return OwnOf(self)->Methods->GetNamespaceSink(OwnOf(self), namespaceName, sink);
}

static HRESULT WINAPI SubsystemInitialize(EVENT_SUBSYSTEM *self, LPCWSTR server, PVOID locator, PVOID services)
{
    return OwnOf(self)->Methods->Initialize(OwnOf(self), server, locator, services);
}

static HRESULT WINAPI SubsystemLastCallForCore(EVENT_SUBSYSTEM *self) { return OwnOf(self)->Methods->LastCallForCore(OwnOf(self)); }

/* From now on nobody's listening is ended here: the service does it for all. */
static HRESULT WINAPI SubsystemShutdown(EVENT_SUBSYSTEM *self)
{
    SUBSYSTEM_FRONT *front = (SUBSYSTEM_FRONT *)self;
    EnterCriticalSection(front->Lock);
    front->IsOver = TRUE;
    LeaveCriticalSection(front->Lock);
    return OwnOf(self)->Methods->Shutdown(OwnOf(self));
}

/*---------------------------------------------------------------------------
  The sink in front of the core's.
---------------------------------------------------------------------------*/
typedef struct _LISTENER {
    WBEM_OBJECT_SINK  Sink;                     /* what the event system has */
    LONG              References;               /* under the lock, as is the list */
    WBEM_OBJECT_SINK *Program;                  /* the core's, through which the program hears */
    DWORD volatile    BeginningThread;          /* the one that is telling the event system of him; 0: that is over */
    struct _LISTENER *Next;
} LISTENER;

static DWORD     g_listenersLock[6];            /* CRITICAL_SECTION */
static LISTENER *g_listeners;

void ExwbemPrepareListeners(void) { InitializeCriticalSection(g_listenersLock); }

static ULONG WINAPI ListenerAddRef(WBEM_OBJECT_SINK *self)
{
    LONG references;
    EnterCriticalSection(g_listenersLock);
    references = ++((LISTENER *)self)->References;
    LeaveCriticalSection(g_listenersLock);
    return (ULONG)references;
}

static ULONG WINAPI ListenerRelease(WBEM_OBJECT_SINK *self)
{
    LISTENER *listener = (LISTENER *)self, **place;
    LONG remaining;
    EnterCriticalSection(g_listenersLock);
    remaining = --listener->References;
    if (remaining == 0) {
        for (place = &g_listeners; *place != listener; place = &(*place)->Next) { }
        *place = listener->Next;
    }
    LeaveCriticalSection(g_listenersLock);
    if (remaining == 0) {
        listener->Program->Methods->Release(listener->Program);
        ExwbemFree(listener);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI ListenerQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink))
        return ((LISTENER *)self)->Program->Methods->QueryInterface(((LISTENER *)self)->Program, interfaceId, object);
    *object = self;
    ListenerAddRef(self);
    return S_OK_;
}

static HRESULT WINAPI ListenerIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    return ((LISTENER *)self)->Program->Methods->Indicate(((LISTENER *)self)->Program, count, objects);
}

/* What ends his listening goes on; that it has not begun, SubsystemRegisterNotificationSink says. */
static HRESULT WINAPI ListenerSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    LISTENER *listener = (LISTENER *)self;
    if (flags == WBEM_STATUS_COMPLETE_ && listener->BeginningThread == GetCurrentThreadId()) return S_OK_;
    return listener->Program->Methods->SetStatus(listener->Program, flags, result, text, object);
}

/* Under the lock: the one for this sink, with a reference; NULL: there is none. */
static LISTENER *TakeListener(const WBEM_OBJECT_SINK *program)
{
    LISTENER *listener = g_listeners;
    while (listener != NULL && listener->Program != program) listener = listener->Next;
    if (listener != NULL) listener->References++;
    return listener;
}

static LISTENER *FindListener(const WBEM_OBJECT_SINK *program)
{
    LISTENER *listener;
    EnterCriticalSection(g_listenersLock);
    listener = TakeListener(program);
    LeaveCriticalSection(g_listenersLock);
    return listener;
}

/* The event system knows a listener by his sink, so there is one of these for each. NULL:
   there is no memory. */
static LISTENER *MakeListener(WBEM_OBJECT_SINK *program)
{
    static const WBEM_OBJECT_SINK_METHODS kMethods = { ListenerQueryInterface, ListenerAddRef, ListenerRelease, ListenerIndicate, ListenerSetStatus };
    LISTENER *made = (LISTENER *)ExwbemAllocateEmpty(sizeof(*made)), *listener;
    if (made != NULL) {
        made->Sink.Methods = &kMethods;
        made->References = 1;
        made->Program = program;
        program->Methods->AddRef(program);
    }
    EnterCriticalSection(g_listenersLock);
    listener = TakeListener(program);
    if (listener == NULL && made != NULL) {
        InterlockedIncrement(&g_liveObjects);
        made->Next = g_listeners;
        g_listeners = listener = made;
    }
    LeaveCriticalSection(g_listenersLock);
    if (made != NULL && listener != made) {
        program->Methods->Release(program);
        ExwbemFree(made);
    }
    if (listener != NULL) listener->BeginningThread = GetCurrentThreadId();
    return listener;
}

/*---------------------------------------------------------------------------
  Who listens.
---------------------------------------------------------------------------*/
static void TellOfListener(LPCWSTR className, LPCWSTR namespaceName, LPCWSTR language, LPCWSTR query, const WBEM_OBJECT_SINK *sink)
{
    SELF_EVENT *event = ExwbemBeginEvent(className);
    if (event == NULL) return;
    ExwbemPutNamespace(event, namespaceName);
    ExwbemPutText(event, L"QueryLanguage", language);
    ExwbemPutText(event, L"Query", query);
    ExwbemPutAddress(event, L"Sink", sink);
    ExwbemGiveEvent(event);
}

static BOOL IsThere(LPCWSTR className, PVOID services)
{
    WBEM_OBJECT *definition = NULL;
    BSTR name = SysAllocString(className);
    HRESULT result = name != NULL ? ((WBEM_SERVICES *)services)->Methods->GetObject((WBEM_SERVICES *)services, name, 0, NULL, (PVOID *)&definition, NULL)
                                  : S_OK_;
    SysFreeString(name);
    if (definition != NULL) definition->Methods->Release(definition);
    return result != WBEM_E_NOT_FOUND_;
}

/* Why the event system has not found something. */
static HRESULT TellWhatIsMissing(LPCWSTR namespaceName, LPCWSTR query)
{
    WBEM_SERVICES *services;
    BSTR name = ExWmiNamespaceOf(namespaceName);
    HRESULT result = name != NULL ? ExWmiConnectInside(name, &services) : WBEM_E_NOT_FOUND_;
    SysFreeString(name);
    if (EXWMI_FAILED(result)) return WBEM_E_NOT_FOUND_;
    result = LookAtClasses(query, IsThere, services) ? WBEM_E_NOT_FOUND_ : WBEM_E_INVALID_CLASS_;
    services->Methods->Release(services);
    return result;
}

static HRESULT WINAPI SubsystemRegisterNotificationSink(EVENT_SUBSYSTEM *self, LPCWSTR namespaceName, LPCWSTR language, LPCWSTR query,
                                                        LONG flags, PVOID context, WBEM_OBJECT_SINK *sink)
{
    LISTENING_PLACE place = { namespaceName, sink, NULL, NULL };
    LISTENER *listener = sink != NULL ? MakeListener(sink) : NULL;
    HRESULT result;
    if (!ExwbemIsForSubscription(query)) TellOfListener(L"MSFT_WmiRegisterNotificationSink", namespaceName, language, query, sink);
    ExwbemEnterPlace(&place);
    result = OwnOf(self)->Methods->RegisterNotificationSink(OwnOf(self), namespaceName, language, query, flags, context,
                                                            listener != NULL ? &listener->Sink : sink);
    ExwbemLeavePlace(&place, EXWMI_SUCCEEDED(result));
    if (result == WBEM_E_NOT_FOUND_ && namespaceName != NULL && query != NULL) result = TellWhatIsMissing(namespaceName, query);
    if (listener != NULL) {
        listener->BeginningThread = 0;
        ListenerRelease(&listener->Sink);                       /* the event system has it, or it goes */
        if (EXWMI_FAILED(result)) sink->Methods->SetStatus(sink, WBEM_STATUS_COMPLETE_, result, NULL, NULL);
    }
    if (EXWMI_FAILED(result)) ExwbemListenerIsRefused(context, result);
    return result;
}

static HRESULT WINAPI SubsystemRemoveNotificationSink(EVENT_SUBSYSTEM *self, WBEM_OBJECT_SINK *sink)
{
    LPCWSTR className = L"MSFT_WmiCancelNotificationSink";
    LISTENER *listener = FindListener(sink);
    BSTR namespaceName, query;
    HRESULT result;
    if (ExwbemIsEventWanted(className) && ExwbemQueryOfSink(sink, &namespaceName, &query)) {
        TellOfListener(className, namespaceName, L"WQL", query, sink);
        SysFreeString(namespaceName);
        SysFreeString(query);
    }
    result = OwnOf(self)->Methods->RemoveNotificationSink(OwnOf(self), listener != NULL ? &listener->Sink : sink);
    if (listener != NULL) ListenerRelease(&listener->Sink);
    return result;
}

/* One listener's sink, with a reference, and the front, with another. */
typedef struct { SUBSYSTEM_FRONT *Front; WBEM_OBJECT_SINK *Sink; } ENDED_LISTENING;

static DWORD WINAPI EndingThread(PVOID parameter)
{
    ENDED_LISTENING ended = *(ENDED_LISTENING *)parameter;
    BOOL hasCom = EXWMI_SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED_));
    ExwbemFree(parameter);
    EnterCriticalSection(ended.Front->Lock);
    if (!ended.Front->IsOver) {
        SubsystemRemoveNotificationSink(&ended.Front->Subsystem, ended.Sink);
        ended.Sink->Methods->SetStatus(ended.Sink, WBEM_STATUS_COMPLETE_, WBEM_E_CALL_CANCELLED_, NULL, NULL);
    }
    LeaveCriticalSection(ended.Front->Lock);
    ended.Sink->Methods->Release(ended.Sink);
    SubsystemRelease(&ended.Front->Subsystem);
    if (hasCom) CoUninitialize();
    return 0;
}

void ExwbemEndListening(WBEM_OBJECT_SINK *sink)
{
    ENDED_LISTENING *ended = (ENDED_LISTENING *)ExwbemAllocate(sizeof(*ended));
    SUBSYSTEM_FRONT *front = g_front;           /* it is there as long as the event system asks providers */
    HANDLE thread = NULL;
    DWORD threadId;
    if (ended != NULL && front != NULL) {
        ended->Front = front;
        ended->Sink = sink;
        SubsystemAddRef(&front->Subsystem);
        thread = CreateThread(NULL, 0, EndingThread, ended, 0, &threadId);
        if (thread == NULL) SubsystemRelease(&front->Subsystem);
    }
    if (thread != NULL) {
        CloseHandle(thread);
        return;
    }
    if (ended != NULL) ExwbemFree(ended);       /* then he waits for nothing, as on Windows 2000 */
    sink->Methods->Release(sink);
}

static const EVENT_SUBSYSTEM_METHODS kSubsystemMethods = {
    SubsystemQueryInterface, SubsystemAddRef, SubsystemRelease, SubsystemProcessInternalEvent, SubsystemVerifyInternalEvent,
    SubsystemRegisterNotificationSink, SubsystemRemoveNotificationSink, SubsystemGetNamespaceSink, SubsystemInitialize, SubsystemShutdown,
    SubsystemLastCallForCore
};

/* What has been made for the core goes behind an object of this file's. Without memory, or
   when it is asked for in another way, it stays as it is. */
void ExwbemPutInFrontOfEventSystem(const EXWMI_GUID *interfaceId, PVOID *object)
{
    SUBSYSTEM_FRONT *front;
    if (!ExWmiSameGuid(interfaceId, &kIidEventSubsystem)) return;
    front = (SUBSYSTEM_FRONT *)ExwbemAllocate(sizeof(*front));
    if (front == NULL) return;
    front->Subsystem.Methods = &kSubsystemMethods;
    front->References = 1;
    front->Own = (EVENT_SUBSYSTEM *)*object;
    front->IsOver = FALSE;
    InitializeCriticalSection(front->Lock);
    InterlockedIncrement(&g_liveObjects);
    g_front = front;
    *object = &front->Subsystem;
}
