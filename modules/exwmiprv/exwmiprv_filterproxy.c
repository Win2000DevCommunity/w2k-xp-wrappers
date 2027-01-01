/*===========================================================================
  exwmiprv_filterproxy.c -- the filter proxy of an event provider in the host: an event is
                            sent to WMI's service when no lock is held that the service
                            may be waiting for.

  WHAT A FILTER PROXY IS
  ----------------------
  An event provider gets an object from WMI's service to give its events to. It goes to
  another process as a message of its own kind (IMarshal): the message names a class, and
  COM has that class make the object in the provider's process. Windows 2000's class is
  CFilterProxy in fastprox.dll, and the message is nothing but the way to the service's
  side of it (IWbemFilterStub). There the proxy registers itself; it is told of every query
  that somebody has for these events (IWbemFilterProxy), and of an event it sends on only
  what one of them asks for, with the numbers of those queries (IWbemMultiTarget).

  WHAT GOES WRONG (fastprox.dll and wbemess.dll 5.0.2195, read with their symbols)
  --------------------------------------------------------------------------------
  CFilterProxy::Indicate holds two locks while an event is compared with the queries *and*
  while it is sent and the service's answer is waited for: the proxy's lock (+94h), which the
  service takes before it changes the queries and gives back behind it (Lock, Unlock), and
  the critical section of the queries (+7Ch). The service takes all queries away whenever
  the event system builds itself anew -- a class or a registration has changed --, and does
  that with a section of its own held, the one an event needs that arrives
  (CProviderSinkServer::RemoveAllFilters, DeliverOneEvent; both +54h):

      the provider's thread   has the section of the queries, waits for the service's;
      the service's thread    has the service's, waits for the one of the queries.

  They would wait for each other for ever but for Lock, which the service calls before: no
  event is under way then. Windows 2000's own providers live in the service, and for them
  that is enough. For those of a host it is not, in two cases:

    - The lock belongs to a thread, which may take it again. The service's Lock is a call
      that arrives here on one of COM's threads, and so is an event of a program that has a
      provider of its own (exwmiprv_listeners.c). When COM gives that the same thread, as it
      likes to, the event passes the lock.
    - Lock is called for all proxies of a provider, one after the other. When the process of
      one has ended it fails for this one, the service gives back the others -- and goes on
      without any. (exwbem_filters.c makes such a call a success; that is ExWbem.dll's, which
      an upgrade puts in place only with the restart.)

  Then one event at the wrong moment stopped the event system for good, and with it every
  program that asks WMI for anything. In the first case an event could also be lost: for a
  moment there are no queries, and nobody asks for it.

  WHAT WINDOWS XP DOES (CFilterProxy and CFilterProxyManager, esscli.dll 5.1.2600.5512)
  -------------------------------------------------------------------------------------
  The section of the queries is held while an event is compared with them, and no longer.
  Only the lock that Lock and Unlock are for is held while it is sent.

  HOW IT IS DONE HERE
  -------------------
  The host offers COM a class object of its own for the class the message names, for this
  process alone. So COM has it make the object, and what it makes stands between fastprox.-
  dll's proxy and the service, on both sides:

      provider --- Sink ---> fastprox.dll's proxy --- Stub, Receiver ---> service
                                     ^                                       |
                                     +--------------- Proxy <----------------+

  Everything goes through as it is, except events:

    - From the service's Lock to its Unlock they wait, whatever threads the two calls and
      the event have. Not for ever: should the service once call a provider in between
      that gives an event before it returns, that is late and not the end of everything.
    - The provider's thread takes the proxy's lock before it gives them to the proxy, and
      Receiver only notes which of them have passed for which queries. When the proxy has
      come back the section of the queries is free, and the same thread sends the noted
      events to the service and gives back the lock. What the provider learns is the
      service's answer, as before.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"

__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) HRESULT WINAPI CoGetClassObject(const EXWMI_GUID *classId, DWORD context, PVOID server,
                                                      const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoRegisterClassObject(const EXWMI_GUID *classId, PVOID object, DWORD context, DWORD flags,
                                                           PDWORD registration);
__declspec(dllimport) HRESULT WINAPI CoMarshalInterface(COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                                        PVOID reserved, DWORD flags);
__declspec(dllimport) HRESULT WINAPI CoUnmarshalInterface(COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoReleaseMarshalData(COM_STREAM *stream);
__declspec(dllimport) HRESULT WINAPI CreateStreamOnHGlobal(HANDLE memory, BOOL isFreedWithIt, COM_STREAM **stream);

#define CLSCTX_INPROC_SERVER_           1u
#define REGCLS_MULTIPLEUSE_             1u
#define MSHCTX_INPROC_                  3u
#define MSHLFLAGS_NORMAL_               0u
#define STREAM_SEEK_SET_                0u
#define E_NOTIMPL_                      ((HRESULT)0x80004001L)
/* The service holds the events back while the event system builds itself anew: less than a second. */
#define HELD_BACK_AT_MOST_MS            20000u

/*---------------------------------------------------------------------------
  The interfaces between a filter proxy and the service (Windows 2000's wbemint.idl).
---------------------------------------------------------------------------*/
typedef struct { LONG Count; LONG *Numbers; } EVENT_TARGETS;            /* WBEM_REM_TARGETS: the queries an event has passed for */

typedef struct _EVENT_RECEIVER EVENT_RECEIVER;                          /* IWbemMultiTarget: takes events, one EVENT_TARGETS for each */
typedef struct {
    EXWMI_UNKNOWN_METHODS(EVENT_RECEIVER);
    HRESULT (WINAPI *DeliverEvent)(EVENT_RECEIVER *self, DWORD count, WBEM_OBJECT **events, EVENT_TARGETS *targets);
    HRESULT (WINAPI *DeliverStatus)(EVENT_RECEIVER *self, LONG flags, HRESULT status, LPCWSTR text, WBEM_OBJECT *object,
                                    EVENT_TARGETS *targets);
} EVENT_RECEIVER_METHODS;
struct _EVENT_RECEIVER { const EVENT_RECEIVER_METHODS *Methods; };

typedef struct _FILTER_PROXY FILTER_PROXY;                              /* IWbemFilterProxy: what the service calls */
typedef struct {
    EXWMI_UNKNOWN_METHODS(FILTER_PROXY);
    HRESULT (WINAPI *Initialize)(FILTER_PROXY *self, COM_UNKNOWN *classes, EVENT_RECEIVER *receiver);    /* the proxy is locked behind it */
    HRESULT (WINAPI *Lock)(FILTER_PROXY *self);
    HRESULT (WINAPI *Unlock)(FILTER_PROXY *self);
    HRESULT (WINAPI *AddFilter)(FILTER_PROXY *self, PVOID context, LPCWSTR query, DWORD number);
    HRESULT (WINAPI *RemoveFilter)(FILTER_PROXY *self, PVOID context, DWORD number);
    HRESULT (WINAPI *RemoveAllFilters)(FILTER_PROXY *self, PVOID context);
    HRESULT (WINAPI *AddDefinitionQuery)(FILTER_PROXY *self, PVOID context, LPCWSTR query);              /* what the provider has said it gives */
    HRESULT (WINAPI *RemoveAllDefinitionQueries)(FILTER_PROXY *self, PVOID context);
    HRESULT (WINAPI *Disconnect)(FILTER_PROXY *self);
} FILTER_PROXY_METHODS;
struct _FILTER_PROXY { const FILTER_PROXY_METHODS *Methods; };

typedef struct _FILTER_STUB FILTER_STUB;                                /* IWbemFilterStub: where proxies register themselves */
typedef struct {
    EXWMI_UNKNOWN_METHODS(FILTER_STUB);
    HRESULT (WINAPI *RegisterProxy)(FILTER_STUB *self, FILTER_PROXY *proxy);
    HRESULT (WINAPI *UnregisterProxy)(FILTER_STUB *self, FILTER_PROXY *proxy);
} FILTER_STUB_METHODS;
struct _FILTER_STUB { const FILTER_STUB_METHODS *Methods; };

static const EXWMI_GUID kClsidFilterProxy =  { 0x6C19BE35, 0x7500, 0x11D1, { 0xAD, 0x94, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const EXWMI_GUID kIidFilterStub =     { 0x6C19BE34, 0x7500, 0x11D1, { 0xAD, 0x94, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const EXWMI_GUID kIidFilterProxy =    { 0x60E512D4, 0xC47B, 0x11D2, { 0xB3, 0x38, 0x00, 0x10, 0x5A, 0x1F, 0x4A, 0xAF } };
static const EXWMI_GUID kIidEventReceiver =  { 0x755F9DA6, 0x7508, 0x11D1, { 0xAD, 0x94, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
/* IWbemEventProviderRequirements: asked of the receiver when a provider says it wants to be told how
   many listen (IWbemObjectSink::SetStatus with WBEM_STATUS_REQUIREMENTS) */
static const EXWMI_GUID kIidRequirements =   { 0x755F9DA7, 0x7508, 0x11D1, { 0xAD, 0x94, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const EXWMI_GUID kIidMarshal =        EXWMI_IID_MARSHAL;
static const EXWMI_GUID kIidObjectSink =     EXWMI_IID_WBEM_OBJECT_SINK;
static const EXWMI_GUID kIidClassFactory =   EXWMI_IID_CLASS_FACTORY;

/*---------------------------------------------------------------------------
  What stands between a proxy and the service.
---------------------------------------------------------------------------*/
/* The events of one call of the provider's that have passed. It is in the link's list while the proxy
   is at work, and stays with the thread that has called. The caller holds the events all the time. */
typedef struct _PASSED_EVENTS {
    struct _PASSED_EVENTS *Next;
    DWORD                  ThreadId;
    DWORD                  Count;
    WBEM_OBJECT          **Events;              /* one block of memory, with what follows; NULL: none */
    EVENT_TARGETS         *Targets;
} PASSED_EVENTS;

typedef struct _FILTER_LINK {
    COM_MARSHAL       Marshal;                  /* COM has the message made into an object here, ...  */
    WBEM_OBJECT_SINK  Sink;                     /* ... and this is what the provider gets             */
    FILTER_PROXY      Proxy;                    /* for the service: the proxy                         */
    FILTER_STUB       Stub;                     /* for fastprox.dll's proxy: the service, ...         */
    EVENT_RECEIVER    Receiver;                 /* ... and where it sends events                      */
    LONG volatile     SinkReferences;           /* to Marshal and Sink: with the last one the proxy
                                                   is taken back from the service                     */
    LONG volatile     References;               /* to all of them                                     */
    CRITICAL_SECTION_ Section;                  /* for what follows; never held during a call         */
    LONG              LocksOfTheService;        /* as long as there is one, events wait               */
    HANDLE            NoLocks;                  /* an event: set when there is none                   */
    WBEM_OBJECT_SINK *ProxySink;                /* fastprox.dll's proxy: for the provider, ...        */
    FILTER_PROXY     *ProxyInside;              /* ... and for the service                            */
    FILTER_STUB      *Service;
    EVENT_RECEIVER   *ServiceReceiver;
    PASSED_EVENTS    *UnderWay;
} FILTER_LINK;
#define LINK_OF(field, self) ((FILTER_LINK *)((BYTE *)(self) - __builtin_offsetof(FILTER_LINK, field)))

static COM_CLASS_FACTORY *g_proxyClass;         /* fastprox.dll's, for the life of the program */

static void ReleaseInterface(PVOID object)
{
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object);
}

/* One of the link's four pointers, held for the caller; NULL when it has been given up. */
static PVOID Hold(FILTER_LINK *link, PVOID const *pointer)
{
    COM_UNKNOWN *object;
    EnterCriticalSection(link->Section);
    object = (COM_UNKNOWN *)*pointer;
    if (object != NULL) object->Methods->AddRef(object);
    LeaveCriticalSection(link->Section);
    return object;
}
#define HOLD_PROXY(link)            ((FILTER_PROXY *)Hold(link, (PVOID const *)&(link)->ProxyInside))
#define HOLD_SERVICE(link)          ((FILTER_STUB *)Hold(link, (PVOID const *)&(link)->Service))
#define HOLD_SERVICE_RECEIVER(link) ((EVENT_RECEIVER *)Hold(link, (PVOID const *)&(link)->ServiceReceiver))

/* Puts `object` in the place of one of them (NULL: gives it up). */
static void Replace(FILTER_LINK *link, PVOID *pointer, PVOID object)
{
    PVOID former;
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->AddRef((COM_UNKNOWN *)object);
    EnterCriticalSection(link->Section);
    former = *pointer;
    *pointer = object;
    LeaveCriticalSection(link->Section);
    ReleaseInterface(former);
}

static ULONG AddLinkReference(FILTER_LINK *link) { return (ULONG)InterlockedIncrement(&link->References); }

static ULONG ReleaseLinkReference(FILTER_LINK *link)
{
    LONG remaining = InterlockedDecrement(&link->References);
    if (remaining == 0) {
        CloseHandle(link->NoLocks);
        DeleteCriticalSection(link->Section);
        HeapFree(GetProcessHeap(), 0, link);
    }
    return (ULONG)remaining;
}

/* The provider has let go of its sink. fastprox.dll's proxy takes itself back from the service then
   (StubUnregisterProxy), and with the second pointer to it goes what it has of the link. */
static void EndLink(FILTER_LINK *link)
{
    Replace(link, (PVOID *)&link->ProxySink, NULL);
    Replace(link, (PVOID *)&link->ProxyInside, NULL);
    Replace(link, (PVOID *)&link->ServiceReceiver, NULL);
    Replace(link, (PVOID *)&link->Service, NULL);
}

static ULONG AddSinkReference(FILTER_LINK *link)
{
    AddLinkReference(link);
    return (ULONG)InterlockedIncrement(&link->SinkReferences);
}

static ULONG ReleaseSinkReference(FILTER_LINK *link)
{
    LONG remaining = InterlockedDecrement(&link->SinkReferences);
    if (remaining == 0) EndLink(link);
    ReleaseLinkReference(link);
    return (ULONG)remaining;
}

/* QueryInterface of an object that has one interface besides IUnknown. */
static HRESULT AnswerQuery(PVOID self, const EXWMI_GUID *own, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, own)) return E_NOINTERFACE_;
    *object = self;
    ((COM_UNKNOWN *)self)->Methods->AddRef((COM_UNKNOWN *)self);
    return S_OK_;
}

/*---------------------------------------------------------------------------
  Receiver: what has passed is noted for the thread that has called Sink.
---------------------------------------------------------------------------*/
static HRESULT WINAPI ReceiverQueryInterface(EVENT_RECEIVER *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    EVENT_RECEIVER *service;
    HRESULT result;
    if (object == NULL || !ExWmiSameGuid(interfaceId, &kIidRequirements)) return AnswerQuery(self, &kIidEventReceiver, interfaceId, object);
    *object = NULL;
    service = HOLD_SERVICE_RECEIVER(LINK_OF(Receiver, self));
    if (service == NULL) return E_NOINTERFACE_;
    result = service->Methods->QueryInterface(service, interfaceId, object);
    ReleaseInterface(service);
    return result;
}
static ULONG WINAPI ReceiverAddRef(EVENT_RECEIVER *self)  { return AddLinkReference(LINK_OF(Receiver, self)); }
static ULONG WINAPI ReceiverRelease(EVENT_RECEIVER *self) { return ReleaseLinkReference(LINK_OF(Receiver, self)); }

static HRESULT SendToService(FILTER_LINK *link, DWORD count, WBEM_OBJECT **events, EVENT_TARGETS *targets)
{
    EVENT_RECEIVER *service = HOLD_SERVICE_RECEIVER(link);
    HRESULT result;
    if (service == NULL) return RPC_E_DISCONNECTED_;            /* the service has let go of the provider meanwhile */
    result = service->Methods->DeliverEvent(service, count, events, targets);
    ReleaseInterface(service);
    return result;
}

/* The call of this thread that is under way; NULL: none. */
static PASSED_EVENTS *FindUnderWay(FILTER_LINK *link)
{
    DWORD threadId = GetCurrentThreadId();
    PASSED_EVENTS *passed;
    EnterCriticalSection(link->Section);
    for (passed = link->UnderWay; passed != NULL && passed->ThreadId != threadId; passed = passed->Next) { }
    LeaveCriticalSection(link->Section);
    return passed;
}

/* The proxy's list of targets is its own and ends with the call: it is copied. */
static HRESULT NotePassed(PASSED_EVENTS *passed, DWORD count, WBEM_OBJECT **events, const EVENT_TARGETS *targets)
{
    SIZE_T numbersInAll = 0;
    LONG *numbers;
    DWORD index;
    for (index = 0; index < count; index++) numbersInAll += (SIZE_T)targets[index].Count;
    passed->Events = (WBEM_OBJECT **)HeapAlloc(GetProcessHeap(), 0,
        count * (sizeof(*passed->Events) + sizeof(*passed->Targets)) + numbersInAll * sizeof(*numbers));
    if (passed->Events == NULL) return WBEM_E_OUT_OF_MEMORY_;
    passed->Targets = (EVENT_TARGETS *)(passed->Events + count);
    numbers = (LONG *)(passed->Targets + count);
    for (index = 0; index < count; index++) {
        passed->Events[index] = events[index];
        passed->Targets[index].Count = targets[index].Count;
        passed->Targets[index].Numbers = numbers;
        ExWmiCopyBytes(numbers, targets[index].Numbers, (DWORD)targets[index].Count * sizeof(*numbers));
        numbers += targets[index].Count;
    }
    passed->Count = count;
    return S_OK_;
}

static HRESULT WINAPI ReceiverDeliverEvent(EVENT_RECEIVER *self, DWORD count, WBEM_OBJECT **events, EVENT_TARGETS *targets)
{
    FILTER_LINK *link = LINK_OF(Receiver, self);
    PASSED_EVENTS *passed = FindUnderWay(link);
    if (count == 0 || events == NULL || targets == NULL) return WBEM_E_INVALID_PARAMETER_;
    /* The proxy sends once in each call. What came in any other way would go on at once. */
    if (passed == NULL || passed->Events != NULL) return SendToService(link, count, events, targets);
    return NotePassed(passed, count, events, targets);
}

static HRESULT WINAPI ReceiverDeliverStatus(EVENT_RECEIVER *self, LONG flags, HRESULT status, LPCWSTR text, WBEM_OBJECT *object,
                                            EVENT_TARGETS *targets)
{
    EVENT_RECEIVER *service = HOLD_SERVICE_RECEIVER(LINK_OF(Receiver, self));
    HRESULT result;
    if (service == NULL) return RPC_E_DISCONNECTED_;
    result = service->Methods->DeliverStatus(service, flags, status, text, object, targets);
    ReleaseInterface(service);
    return result;
}

static const EVENT_RECEIVER_METHODS kReceiverMethods = {
    ReceiverQueryInterface, ReceiverAddRef, ReceiverRelease, ReceiverDeliverEvent, ReceiverDeliverStatus
};

/*---------------------------------------------------------------------------
  Sink: what the provider calls. It holds the sink then, so the proxy is there.
---------------------------------------------------------------------------*/
static HRESULT WINAPI SinkQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return AnswerQuery(self, &kIidObjectSink, interfaceId, object);
}
static ULONG WINAPI SinkAddRef(WBEM_OBJECT_SINK *self)  { return AddSinkReference(LINK_OF(Sink, self)); }
static ULONG WINAPI SinkRelease(WBEM_OBJECT_SINK *self) { return ReleaseSinkReference(LINK_OF(Sink, self)); }

static void BeginCall(FILTER_LINK *link, PASSED_EVENTS *passed)
{
    passed->ThreadId = GetCurrentThreadId();
    passed->Count = 0;
    passed->Events = NULL;
    passed->Targets = NULL;
    EnterCriticalSection(link->Section);
    passed->Next = link->UnderWay;
    link->UnderWay = passed;
    LeaveCriticalSection(link->Section);
}

static void EndCall(FILTER_LINK *link, const PASSED_EVENTS *passed)
{
    PASSED_EVENTS **place;
    EnterCriticalSection(link->Section);
    for (place = &link->UnderWay; *place != passed; place = &(*place)->Next) { }
    *place = passed->Next;
    LeaveCriticalSection(link->Section);
}

static HRESULT WINAPI SinkIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **events)
{
    FILTER_LINK *link = LINK_OF(Sink, self);
    PASSED_EVENTS passed;
    HRESULT result;
    WaitForSingleObject(link->NoLocks, HELD_BACK_AT_MOST_MS);
    result = link->ProxyInside->Methods->Lock(link->ProxyInside);
    if (EXWMI_FAILED(result)) return result;
    BeginCall(link, &passed);
    result = link->ProxySink->Methods->Indicate(link->ProxySink, count, events);
    EndCall(link, &passed);
    if (passed.Count != 0) result = SendToService(link, passed.Count, passed.Events, passed.Targets);
    link->ProxyInside->Methods->Unlock(link->ProxyInside);
    if (passed.Events != NULL) HeapFree(GetProcessHeap(), 0, passed.Events);
    return result;
}

static HRESULT WINAPI SinkSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    WBEM_OBJECT_SINK *proxy = LINK_OF(Sink, self)->ProxySink;
    return proxy->Methods->SetStatus(proxy, flags, result, text, object);
}

static const WBEM_OBJECT_SINK_METHODS kSinkMethods = { SinkQueryInterface, SinkAddRef, SinkRelease, SinkIndicate, SinkSetStatus };

/*---------------------------------------------------------------------------
  Proxy: what the service calls. When the provider has let go of its sink there is nothing left
  to change, and the service, which learns of that a moment later, is told that it is done.
---------------------------------------------------------------------------*/
static HRESULT WINAPI ProxyQueryInterface(FILTER_PROXY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return AnswerQuery(self, &kIidFilterProxy, interfaceId, object);
}
static ULONG WINAPI ProxyAddRef(FILTER_PROXY *self)  { return AddLinkReference(LINK_OF(Proxy, self)); }
static ULONG WINAPI ProxyRelease(FILTER_PROXY *self) { return ReleaseLinkReference(LINK_OF(Proxy, self)); }

/* One call passed on to fastprox.dll's proxy: PASS_ON(AddFilter, (proxy, context, query, number)). */
#define PASS_ON(method, arguments) do { \
        FILTER_PROXY *proxy = HOLD_PROXY(LINK_OF(Proxy, self)); \
        HRESULT result = proxy != NULL ? proxy->Methods->method arguments : S_OK_; \
        ReleaseInterface(proxy); \
        return result; \
    } while (0)

/* The service has the lock: from now on events wait. */
static void BeginServiceLock(FILTER_LINK *link)
{
    EnterCriticalSection(link->Section);
    link->LocksOfTheService++;
    ResetEvent(link->NoLocks);
    LeaveCriticalSection(link->Section);
}

/* ... and gives it back. FALSE: it has none. */
static BOOL EndServiceLock(FILTER_LINK *link)
{
    BOOL hasOne;
    EnterCriticalSection(link->Section);
    hasOne = link->LocksOfTheService != 0;
    if (hasOne && --link->LocksOfTheService == 0) SetEvent(link->NoLocks);
    LeaveCriticalSection(link->Section);
    return hasOne;
}

static HRESULT PassOnInitialize(FILTER_PROXY *self, COM_UNKNOWN *classes)
{
    PASS_ON(Initialize, (proxy, classes, &LINK_OF(Proxy, self)->Receiver));
}
static HRESULT PassOnLock(FILTER_PROXY *self)   { PASS_ON(Lock, (proxy)); }
static HRESULT PassOnUnlock(FILTER_PROXY *self) { PASS_ON(Unlock, (proxy)); }

static HRESULT WINAPI ProxyInitialize(FILTER_PROXY *self, COM_UNKNOWN *classes, EVENT_RECEIVER *receiver)
{
    FILTER_LINK *link = LINK_OF(Proxy, self);
    HRESULT result;
    Replace(link, (PVOID *)&link->ServiceReceiver, receiver);
    result = PassOnInitialize(self, classes);
    if (EXWMI_SUCCEEDED(result)) BeginServiceLock(link);
    return result;
}

static HRESULT WINAPI ProxyLock(FILTER_PROXY *self)
{
    FILTER_LINK *link = LINK_OF(Proxy, self);
    HRESULT result;
    BeginServiceLock(link);                                     /* no new events, and then those under way are waited for */
    result = PassOnLock(self);
    if (EXWMI_FAILED(result)) EndServiceLock(link);
    return result;
}

/* The service gives back a lock that it has not got when it could not have that of another proxy (WHAT
   GOES WRONG, the second case). fastprox.dll's proxy would take it for the one of an event that is
   under way, lose count, and in the end give the lock to nobody any more. */
static HRESULT WINAPI ProxyUnlock(FILTER_PROXY *self)
{
    return EndServiceLock(LINK_OF(Proxy, self)) ? PassOnUnlock(self) : S_OK_;
}

static HRESULT WINAPI ProxyAddFilter(FILTER_PROXY *self, PVOID context, LPCWSTR query, DWORD number)
{
    PASS_ON(AddFilter, (proxy, context, query, number));
}
static HRESULT WINAPI ProxyRemoveFilter(FILTER_PROXY *self, PVOID context, DWORD number)
{
    PASS_ON(RemoveFilter, (proxy, context, number));
}
static HRESULT WINAPI ProxyRemoveAllFilters(FILTER_PROXY *self, PVOID context) { PASS_ON(RemoveAllFilters, (proxy, context)); }
static HRESULT WINAPI ProxyAddDefinitionQuery(FILTER_PROXY *self, PVOID context, LPCWSTR query)
{
    PASS_ON(AddDefinitionQuery, (proxy, context, query));
}
static HRESULT WINAPI ProxyRemoveAllDefinitionQueries(FILTER_PROXY *self, PVOID context)
{
    PASS_ON(RemoveAllDefinitionQueries, (proxy, context));
}

/* The service gives up the provider, and with it a lock it may have. fastprox.dll's proxy waits for the
   lock, so no event is under way when it lets go of its stub and its receiver. */
static HRESULT WINAPI ProxyDisconnect(FILTER_PROXY *self)
{
    FILTER_LINK *link = LINK_OF(Proxy, self);
    FILTER_PROXY *proxy = HOLD_PROXY(link);
    HRESULT result = S_OK_;
    while (EndServiceLock(link)) PassOnUnlock(self);
    if (proxy != NULL) result = proxy->Methods->Disconnect(proxy);
    ReleaseInterface(proxy);
    Replace(link, (PVOID *)&link->ServiceReceiver, NULL);
    Replace(link, (PVOID *)&link->Service, NULL);
    return result;
}

static const FILTER_PROXY_METHODS kProxyMethods = {
    ProxyQueryInterface, ProxyAddRef, ProxyRelease, ProxyInitialize, ProxyLock, ProxyUnlock, ProxyAddFilter, ProxyRemoveFilter,
    ProxyRemoveAllFilters, ProxyAddDefinitionQuery, ProxyRemoveAllDefinitionQueries, ProxyDisconnect
};

/*---------------------------------------------------------------------------
  Stub: fastprox.dll's proxy registers itself, and the service gets Proxy in its place.
---------------------------------------------------------------------------*/
static HRESULT WINAPI StubQueryInterface(FILTER_STUB *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return AnswerQuery(self, &kIidFilterStub, interfaceId, object);
}
static ULONG WINAPI StubAddRef(FILTER_STUB *self)  { return AddLinkReference(LINK_OF(Stub, self)); }
static ULONG WINAPI StubRelease(FILTER_STUB *self) { return ReleaseLinkReference(LINK_OF(Stub, self)); }

static HRESULT WINAPI StubRegisterProxy(FILTER_STUB *self, FILTER_PROXY *proxy)
{
    FILTER_LINK *link = LINK_OF(Stub, self);
    FILTER_STUB *service = HOLD_SERVICE(link);
    HRESULT result;
    if (service == NULL) return RPC_E_DISCONNECTED_;
    Replace(link, (PVOID *)&link->ProxyInside, proxy);          /* the service calls Proxy before it answers */
    result = service->Methods->RegisterProxy(service, &link->Proxy);
    ReleaseInterface(service);
    return result;
}

static HRESULT WINAPI StubUnregisterProxy(FILTER_STUB *self, FILTER_PROXY *proxy)
{
    FILTER_LINK *link = LINK_OF(Stub, self);
    FILTER_STUB *service = HOLD_SERVICE(link);
    HRESULT result;
    (void)proxy;
    if (service == NULL) return S_OK_;
    result = service->Methods->UnregisterProxy(service, &link->Proxy);
    ReleaseInterface(service);
    return result;
}

static const FILTER_STUB_METHODS kStubMethods = {
    StubQueryInterface, StubAddRef, StubRelease, StubRegisterProxy, StubUnregisterProxy
};

/*---------------------------------------------------------------------------
  Marshal: the service's message is made into an object.
---------------------------------------------------------------------------*/
static HRESULT WINAPI MarshalQueryInterface(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return AnswerQuery(self, &kIidMarshal, interfaceId, object);
}
static ULONG WINAPI MarshalAddRef(COM_MARSHAL *self)  { return AddSinkReference(LINK_OF(Marshal, self)); }
static ULONG WINAPI MarshalRelease(COM_MARSHAL *self) { return ReleaseSinkReference(LINK_OF(Marshal, self)); }

/* fastprox.dll's proxy takes its message from a stream with nothing in it but the way to Stub. It also
   looks who has sent it: the call it came with is still under way. */
static HRESULT MakeProxyInside(FILTER_LINK *link)
{
    COM_MARSHAL *proxy;
    COM_STREAM *stream;
    HRESULT result = g_proxyClass->Methods->CreateInstance(g_proxyClass, NULL, &kIidMarshal, (PVOID *)&proxy);
    if (EXWMI_FAILED(result)) return result;
    result = CreateStreamOnHGlobal(NULL, TRUE, &stream);
    if (EXWMI_SUCCEEDED(result)) {
        result = CoMarshalInterface(stream, &kIidFilterStub, &link->Stub, MSHCTX_INPROC_, NULL, MSHLFLAGS_NORMAL_);
        if (EXWMI_SUCCEEDED(result)) {
            stream->Methods->Seek(stream, 0, STREAM_SEEK_SET_, NULL);
            result = proxy->Methods->UnmarshalInterface(proxy, stream, &kIidObjectSink, (PVOID *)&link->ProxySink);
            if (EXWMI_FAILED(result)) {                         /* it may not have got as far as the way to Stub */
                link->ProxySink = NULL;
                stream->Methods->Seek(stream, 0, STREAM_SEEK_SET_, NULL);
                CoReleaseMarshalData(stream);
            }
        }
        stream->Methods->Release(stream);
    }
    proxy->Methods->Release(proxy);
    return result;
}

static HRESULT WINAPI MarshalUnmarshalInterface(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID *object)
{
    FILTER_LINK *link = LINK_OF(Marshal, self);
    HRESULT result;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (link->Service != NULL) return E_UNEXPECTED_;            /* one object is made of one message */
    result = CoUnmarshalInterface(stream, &kIidFilterStub, (PVOID *)&link->Service);
    if (EXWMI_FAILED(result)) {
        link->Service = NULL;
        return result;
    }
    result = MakeProxyInside(link);
    return EXWMI_SUCCEEDED(result) ? SinkQueryInterface(&link->Sink, interfaceId, object) : result;
}

/* A message that nobody has made an object of. */
static HRESULT WINAPI MarshalReleaseMarshalData(COM_MARSHAL *self, COM_STREAM *stream)
{
    (void)self;
    return CoReleaseMarshalData(stream);
}

/* The object does not go to another process as such a message: Sink does not offer IMarshal. */
static HRESULT WINAPI MarshalGetUnmarshalClass(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                               PVOID reserved, DWORD flags, EXWMI_GUID *classId)
{
    (void)self; (void)interfaceId; (void)object; (void)context; (void)reserved; (void)flags; (void)classId;
    return E_NOTIMPL_;
}
static HRESULT WINAPI MarshalGetMarshalSizeMax(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                               PVOID reserved, DWORD flags, DWORD *bytes)
{
    (void)self; (void)interfaceId; (void)object; (void)context; (void)reserved; (void)flags; (void)bytes;
    return E_NOTIMPL_;
}
static HRESULT WINAPI MarshalMarshalInterface(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object,
                                              DWORD context, PVOID reserved, DWORD flags)
{
    (void)self; (void)stream; (void)interfaceId; (void)object; (void)context; (void)reserved; (void)flags;
    return E_NOTIMPL_;
}
static HRESULT WINAPI MarshalDisconnectObject(COM_MARSHAL *self, DWORD reserved) { (void)self; (void)reserved; return S_OK_; }

static const COM_MARSHAL_METHODS kMarshalMethods = {
    MarshalQueryInterface, MarshalAddRef, MarshalRelease, MarshalGetUnmarshalClass, MarshalGetMarshalSizeMax, MarshalMarshalInterface,
    MarshalUnmarshalInterface, MarshalReleaseMarshalData, MarshalDisconnectObject
};

/*---------------------------------------------------------------------------
  The class object.
---------------------------------------------------------------------------*/
static HRESULT WINAPI ClassQueryInterface(COM_CLASS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return AnswerQuery(self, &kIidClassFactory, interfaceId, object);
}
static ULONG WINAPI ClassAddRef(COM_CLASS_FACTORY *self)  { (void)self; return 2; }         /* it is there as long as the program */
static ULONG WINAPI ClassRelease(COM_CLASS_FACTORY *self) { (void)self; return 1; }

static HRESULT WINAPI ClassCreateInstance(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    FILTER_LINK *link;
    HRESULT result;
    (void)self;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    link = (FILTER_LINK *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*link));
    if (link == NULL) return E_OUTOFMEMORY_;
    link->Marshal.Methods = &kMarshalMethods;
    link->Sink.Methods = &kSinkMethods;
    link->Proxy.Methods = &kProxyMethods;
    link->Stub.Methods = &kStubMethods;
    link->Receiver.Methods = &kReceiverMethods;
    link->NoLocks = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (link->NoLocks == NULL) {
        HeapFree(GetProcessHeap(), 0, link);
        return E_OUTOFMEMORY_;
    }
    InitializeCriticalSection(link->Section);
    AddSinkReference(link);
    result = MarshalQueryInterface(&link->Marshal, interfaceId, object);
    ReleaseSinkReference(link);
    return result;
}

static HRESULT WINAPI ClassLockServer(COM_CLASS_FACTORY *self, BOOL lock) { (void)self; (void)lock; return S_OK_; }

void PrepareFilterProxies(void)
{
    static const COM_CLASS_FACTORY_METHODS methods = { ClassQueryInterface, ClassAddRef, ClassRelease, ClassCreateInstance, ClassLockServer };
    static COM_CLASS_FACTORY linkClass = { &methods };
    DWORD registration;
    /* fastprox.dll's has to be had first: from then on COM gives everybody here the other one. */
    if (EXWMI_FAILED(CoGetClassObject(&kClsidFilterProxy, CLSCTX_INPROC_SERVER_, NULL, &kIidClassFactory, (PVOID *)&g_proxyClass))) return;
    CoRegisterClassObject(&kClsidFilterProxy, &linkClass, CLSCTX_INPROC_SERVER_, REGCLS_MULTIPLEUSE_, &registration);
}
