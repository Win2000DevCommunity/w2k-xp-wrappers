/*===========================================================================
  exwmiprv_filterproxy_hostdriver.c -- the way of a provider's events to WMI's service
  (modules/exwmiprv/exwmiprv_filterproxy.c), on the build host:
  exwmiprv_filterproxy_hosttest.py builds this and runs it, with the address and undefined
  behaviour sanitizers, and once more with the thread sanitizer.

  The module is part of this file, between two models of Windows 2000's:
    * the filter proxy of fastprox.dll, with its two locks as they are (the proxy's lock knows
      the thread that has it, can be taken by it more than once and given back by another), which
      it holds while an event is sent;
    * the event system of the service, which gives each query a number, takes its section for
      every event that arrives, and has it while it takes all queries away.
  A call from one side to the other runs on another thread, as COM does it: on a new one, or on
  one of COM's own, of which the one that has been idle for the shortest time takes the next
  call. Then the service's lock and an event of a program may have the same thread.

  An event is a number. A query is a letter: 'a' asks for every event, 'b' for those that can
  be divided by 2, 'c' by 3 and so on.

  Usage:  driver ROUNDS SEED        lines "FAIL ..." for what is wrong, and in the end
                                    "RESULT checks failures"
          driver ended SEED         the provider gets the model of fastprox.dll's proxy as it
          driver threads SEED       is; "ended": a proxy of an ended process is registered, too;
                                    "threads": the calls come on COM's threads. "HANG" when
                                    provider and service wait for each other
===========================================================================*/
#include "exwbem_threads_hostmodel.h"
#include <signal.h>
#include "../../modules/exwmiprv/exwmiprv_filterproxy.c"

const EXWMI_GUID kIidUnknown = EXWMI_IID_UNKNOWN;

#define REFUSED             ((HRESULT)0x80041003L)      /* WBEM_E_ACCESS_DENIED */
#define PROXY_IS_OFF        ((HRESULT)0x8004101DL)      /* WBEM_E_UNEXPECTED: fastprox.dll's without a receiver */
#define PROCESS_IS_GONE     ((HRESULT)0x800706BAL)
#define READ_FAULT          ((HRESULT)0x8003001EL)
#define NUMBERS_AT_MOST     16
#define PROVIDERS_AT_MOST_  4
#define EVENTS_IN_A_CALL    4
#define SECONDS_BEFORE_HANG 30                          /* a round takes some milliseconds */
#define SECONDS_TO_HANG     6                           /* ... and the model alone hangs in one of the first */

static long volatile g_live;                            /* objects of the models */
static BOOL volatile g_refuseSender;                    /* fastprox.dll's proxy does not trust who has sent the message */
static BOOL volatile g_failInTheMessage;                /* ... or ends in the middle of it */

static ULONG CountUp(LONG *references)   { return (ULONG)__atomic_add_fetch(references, 1, __ATOMIC_SEQ_CST); }
static ULONG CountDown(LONG *references) { return (ULONG)__atomic_sub_fetch(references, 1, __ATOMIC_SEQ_CST); }
static BOOL  IsGuid(const EXWMI_GUID *one, const EXWMI_GUID *other) { return ExWmiSameGuid(one, other); }

/*---------------------------------------------------------------------------
  Events.
---------------------------------------------------------------------------*/
typedef struct { const WBEM_OBJECT_METHODS *Methods; long Value; } EVENT_MODEL;
static long ValueOf(const WBEM_OBJECT *event) { return ((const EVENT_MODEL *)event)->Value; }
static BOOL AsksFor(int divisor, long value) { return divisor != 0 && value % divisor == 0; }

/*---------------------------------------------------------------------------
  COM: streams, messages and class objects.
---------------------------------------------------------------------------*/
typedef struct { COM_STREAM Stream; LONG References; COM_UNKNOWN *Content; BOOL IsAtItsEnd; } STREAM_MODEL;
static long volatile g_messages;                        /* that hold an object */

static ULONG StreamAddRef(COM_STREAM *self)  { return CountUp(&((STREAM_MODEL *)self)->References); }
static ULONG StreamRelease(COM_STREAM *self)
{
    ULONG remaining = CountDown(&((STREAM_MODEL *)self)->References);
    if (remaining == 0) { free(self); __atomic_sub_fetch(&g_live, 1, __ATOMIC_SEQ_CST); }
    return remaining;
}
static HRESULT StreamSeek(COM_STREAM *self, ULONGLONG distance, DWORD from, ULONGLONG *place)
{
    if (distance != 0 || from != 0 || place != NULL) abort();
    ((STREAM_MODEL *)self)->IsAtItsEnd = FALSE;
    return S_OK_;
}
static const COM_STREAM_METHODS kStreamMethods = { .AddRef = StreamAddRef, .Release = StreamRelease, .Seek = StreamSeek };
HRESULT CreateStreamOnHGlobal(HANDLE memory, BOOL isFreedWithIt, COM_STREAM **stream)
{
    STREAM_MODEL *made = (STREAM_MODEL *)calloc(1, sizeof(*made));
    if (memory != NULL || !isFreedWithIt) abort();
    made->Stream.Methods = &kStreamMethods;
    made->References = 1;
    *stream = &made->Stream;
    __atomic_add_fetch(&g_live, 1, __ATOMIC_SEQ_CST);
    return S_OK_;
}
HRESULT CoMarshalInterface(COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved, DWORD flags)
{
    STREAM_MODEL *model = (STREAM_MODEL *)stream;
    HRESULT result = ((COM_UNKNOWN *)object)->Methods->QueryInterface((COM_UNKNOWN *)object, interfaceId, (PVOID *)&model->Content);
    (void)context; (void)reserved; (void)flags;
    if (EXWMI_SUCCEEDED(result)) __atomic_add_fetch(&g_messages, 1, __ATOMIC_SEQ_CST);
    model->IsAtItsEnd = TRUE;
    return result;
}
static COM_UNKNOWN *TakeContent(COM_STREAM *stream)
{
    STREAM_MODEL *model = (STREAM_MODEL *)stream;
    COM_UNKNOWN *content = model->IsAtItsEnd ? NULL : model->Content;
    model->IsAtItsEnd = TRUE;
    if (content == NULL) return NULL;
    model->Content = NULL;
    __atomic_sub_fetch(&g_messages, 1, __ATOMIC_SEQ_CST);
    return content;
}
HRESULT CoUnmarshalInterface(COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *content = TakeContent(stream);
    HRESULT result;
    *object = NULL;
    if (content == NULL) return READ_FAULT;
    result = content->Methods->QueryInterface(content, interfaceId, object);
    content->Methods->Release(content);
    return result;
}
HRESULT CoReleaseMarshalData(COM_STREAM *stream)
{
    COM_UNKNOWN *content = TakeContent(stream);
    if (content == NULL) return READ_FAULT;
    content->Methods->Release(content);
    return S_OK_;
}

static COM_CLASS_FACTORY *g_registered;                 /* the module's class object */
static BOOL g_isWindowsClassThere = TRUE;
static COM_CLASS_FACTORY g_windowsClass;
HRESULT CoGetClassObject(const EXWMI_GUID *classId, DWORD context, PVOID server, const EXWMI_GUID *interfaceId, PVOID *object)
{
    (void)server;
    if (!IsGuid(classId, &kClsidFilterProxy) || context != 1 || !IsGuid(interfaceId, &kIidClassFactory) || g_registered != NULL) abort();
    *object = g_isWindowsClassThere ? &g_windowsClass : NULL;
    return g_isWindowsClassThere ? S_OK_ : (HRESULT)0x80040154L;
}
HRESULT CoRegisterClassObject(const EXWMI_GUID *classId, PVOID object, DWORD context, DWORD flags, PDWORD registration)
{
    if (!IsGuid(classId, &kClsidFilterProxy) || context != 1 || flags != 1) abort();
    g_registered = (COM_CLASS_FACTORY *)object;
    *registration = 1;
    return S_OK_;
}

/*---------------------------------------------------------------------------
  Calls between the two processes.
---------------------------------------------------------------------------*/
typedef enum {
    /* to the provider's process */
    CALL_INITIALIZE, CALL_LOCK, CALL_UNLOCK, CALL_ADD_FILTER, CALL_REMOVE_FILTER, CALL_REMOVE_ALL_FILTERS, CALL_ADD_DEFINITION,
    CALL_REMOVE_DEFINITIONS, CALL_DISCONNECT, CALL_INDICATE,
    /* to the service */
    CALL_DELIVER, CALL_REGISTER, CALL_UNREGISTER
} CALL_KIND;
typedef struct {
    CALL_KIND Kind;
    PVOID     Object, Other;
    LPCWSTR   Query;
    DWORD     Number;
    WBEM_OBJECT  **Events;
    EVENT_TARGETS *Targets;
    HRESULT   Result;
} REMOTE_CALL;
static HRESULT ServeDeliver(PVOID service, DWORD count, WBEM_OBJECT **events, EVENT_TARGETS *targets);
static HRESULT ServeRegister(PVOID service, FILTER_PROXY *proxy);
static HRESULT ServeUnregister(PVOID service, FILTER_PROXY *proxy);
static int const kContext = 7;                          /* what the service passes as its context */
#define CONTEXT ((PVOID)&kContext)
static void *RunCall(void *parameter)
{
    REMOTE_CALL *call = (REMOTE_CALL *)parameter;
    FILTER_PROXY *proxy = (FILTER_PROXY *)call->Object;
    WBEM_OBJECT_SINK *sink = (WBEM_OBJECT_SINK *)call->Object;
    switch (call->Kind) {
    case CALL_INITIALIZE:         call->Result = proxy->Methods->Initialize(proxy, (COM_UNKNOWN *)call->Other, (EVENT_RECEIVER *)(PVOID)call->Events); break;
    case CALL_LOCK:               call->Result = proxy->Methods->Lock(proxy); break;
    case CALL_UNLOCK:             call->Result = proxy->Methods->Unlock(proxy); break;
    case CALL_ADD_FILTER:         call->Result = proxy->Methods->AddFilter(proxy, CONTEXT, call->Query, call->Number); break;
    case CALL_REMOVE_FILTER:      call->Result = proxy->Methods->RemoveFilter(proxy, CONTEXT, call->Number); break;
    case CALL_REMOVE_ALL_FILTERS: call->Result = proxy->Methods->RemoveAllFilters(proxy, CONTEXT); break;
    case CALL_ADD_DEFINITION:     call->Result = proxy->Methods->AddDefinitionQuery(proxy, CONTEXT, call->Query); break;
    case CALL_REMOVE_DEFINITIONS: call->Result = proxy->Methods->RemoveAllDefinitionQueries(proxy, CONTEXT); break;
    case CALL_DISCONNECT:         call->Result = proxy->Methods->Disconnect(proxy); break;
    case CALL_INDICATE:           call->Result = sink->Methods->Indicate(sink, (LONG)call->Number, call->Events); break;
    case CALL_DELIVER:            call->Result = ServeDeliver(call->Object, call->Number, call->Events, call->Targets); break;
    case CALL_REGISTER:           call->Result = ServeRegister(call->Object, (FILTER_PROXY *)call->Other); break;
    case CALL_UNREGISTER:         call->Result = ServeUnregister(call->Object, (FILTER_PROXY *)call->Other); break;
    }
    return NULL;
}

/* COM's threads in the provider's process. */
typedef struct _WORKER { struct _WORKER *Next; pthread_mutex_t Mutex; pthread_cond_t Changed; REMOTE_CALL *Call; } WORKER;
static WORKER *g_idleWorkers;
static pthread_mutex_t g_idleLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL volatile g_hasWorkers;                      /* calls are given to them in this round */
static void *Work(void *parameter)
{
    WORKER *worker = (WORKER *)parameter;
    pthread_mutex_lock(&worker->Mutex);
    for (;;) {
        while (worker->Call == NULL) pthread_cond_wait(&worker->Changed, &worker->Mutex);
        RunCall(worker->Call);
        worker->Call = NULL;
        pthread_cond_broadcast(&worker->Changed);
    }
    return NULL;
}
static void RunOnWorker(REMOTE_CALL *call)
{
    WORKER *worker;
    pthread_mutex_lock(&g_idleLock);
    worker = g_idleWorkers;
    if (worker != NULL) g_idleWorkers = worker->Next;
    pthread_mutex_unlock(&g_idleLock);
    if (worker == NULL) {
        pthread_t thread;
        worker = (WORKER *)calloc(1, sizeof(*worker));
        pthread_mutex_init(&worker->Mutex, NULL);
        pthread_cond_init(&worker->Changed, NULL);
        if (pthread_create(&thread, NULL, Work, worker) != 0) abort();
        pthread_detach(thread);
    }
    pthread_mutex_lock(&worker->Mutex);
    worker->Call = call;
    pthread_cond_broadcast(&worker->Changed);
    while (worker->Call != NULL) pthread_cond_wait(&worker->Changed, &worker->Mutex);
    pthread_mutex_unlock(&worker->Mutex);
    pthread_mutex_lock(&g_idleLock);
    worker->Next = g_idleWorkers;
    g_idleWorkers = worker;
    pthread_mutex_unlock(&g_idleLock);
}

static HRESULT Remotely(REMOTE_CALL call)
{
    pthread_t thread;
    if (g_hasWorkers && call.Kind < CALL_DELIVER) {
        RunOnWorker(&call);
        return call.Result;
    }
    if (pthread_create(&thread, NULL, RunCall, &call) != 0) abort();
    pthread_join(thread, NULL);
    return call.Result;
}
static HRESULT CallProxy(FILTER_PROXY *proxy, CALL_KIND kind, LPCWSTR query, DWORD number)
{
    return Remotely((REMOTE_CALL){ .Kind = kind, .Object = proxy, .Query = query, .Number = number });
}

/*---------------------------------------------------------------------------
  fastprox.dll's proxy.
---------------------------------------------------------------------------*/
/* The proxy's lock, CWbemCriticalSection. */
typedef struct { LONG Waiting, Taken; DWORD Owner; HANDLE Free; } PROXY_LOCK;
static void TakeProxyLock(PROXY_LOCK *lock)
{
    DWORD threadId = GetCurrentThreadId();
    if (__atomic_load_n(&lock->Owner, __ATOMIC_SEQ_CST) == threadId) { CountUp(&lock->Taken); return; }
    if ((int)CountUp(&lock->Waiting) != 0) WaitForSingleObject(lock->Free, 0xFFFFFFFFu);
    __atomic_store_n(&lock->Owner, threadId, __ATOMIC_SEQ_CST);
    __atomic_store_n(&lock->Taken, 1, __ATOMIC_SEQ_CST);
}
static void GiveProxyLock(PROXY_LOCK *lock)
{
    if ((int)CountDown(&lock->Taken) != 0) return;
    __atomic_store_n(&lock->Owner, 0, __ATOMIC_SEQ_CST);
    if ((int)CountDown(&lock->Waiting) >= 0) SetEvent(lock->Free);
}

typedef struct {
    WBEM_OBJECT_SINK Sink;
    COM_MARSHAL      Marshal;
    FILTER_PROXY     Inside;
    LONG             References, SinkReferences;
    pthread_mutex_t  Queries;
    PROXY_LOCK       Lock;
    int              Divisor[NUMBERS_AT_MOST];          /* of the query with this number; 0: there is none */
    int              Definitions;
    COM_UNKNOWN     *Classes;
    EVENT_RECEIVER  *Receiver;
    FILTER_STUB     *Stub;
} PROXY_MODEL;
#define MODEL_OF(field, self) ((PROXY_MODEL *)((BYTE *)(self) - __builtin_offsetof(PROXY_MODEL, field)))

static ULONG ReleaseModel(PROXY_MODEL *model)
{
    ULONG remaining = CountDown(&model->References);
    if (remaining != 0) return remaining;
    ReleaseInterface(model->Classes);
    ReleaseInterface(model->Receiver);
    ReleaseInterface(model->Stub);
    pthread_mutex_destroy(&model->Queries);
    free(model->Lock.Free);
    free(model);
    __atomic_sub_fetch(&g_live, 1, __ATOMIC_SEQ_CST);
    return 0;
}
static ULONG HoldModelSink(PROXY_MODEL *model) { CountUp(&model->References); return CountUp(&model->SinkReferences); }
static ULONG ReleaseModelSink(PROXY_MODEL *model)
{
    ULONG remaining = CountDown(&model->SinkReferences);
    if (remaining == 0) {
        FILTER_STUB *stub;
        pthread_mutex_lock(&model->Queries);
        stub = model->Stub;
        pthread_mutex_unlock(&model->Queries);
        if (stub != NULL) stub->Methods->UnregisterProxy(stub, &model->Inside);
    }
    ReleaseModel(model);
    return remaining;
}

static HRESULT ModelSinkQuery(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    PROXY_MODEL *model = MODEL_OF(Sink, self);
    *object = IsGuid(interfaceId, &kIidUnknown) || IsGuid(interfaceId, &kIidObjectSink) ? (PVOID)self :
              IsGuid(interfaceId, &kIidMarshal) ? (PVOID)&model->Marshal : NULL;
    if (*object == NULL) return E_NOINTERFACE_;
    HoldModelSink(model);
    return S_OK_;
}
static ULONG ModelSinkAddRef(WBEM_OBJECT_SINK *self)  { return HoldModelSink(MODEL_OF(Sink, self)); }
static ULONG ModelSinkRelease(WBEM_OBJECT_SINK *self) { return ReleaseModelSink(MODEL_OF(Sink, self)); }
static HRESULT ModelSinkIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **events)
{
    PROXY_MODEL *model = MODEL_OF(Sink, self);
    WBEM_OBJECT *passed[EVENTS_IN_A_CALL];
    EVENT_TARGETS targets[EVENTS_IN_A_CALL];
    LONG *numbers[EVENTS_IN_A_CALL], index;
    DWORD passedCount = 0;
    int number;
    HRESULT result = WBEM_S_FALSE_;
    if (count < 1 || events == NULL) return WBEM_E_INVALID_PARAMETER_;
    TakeProxyLock(&model->Lock);
    pthread_mutex_lock(&model->Queries);
    for (index = 0; index < count && model->Receiver != NULL; index++) {
        numbers[passedCount] = (LONG *)malloc(NUMBERS_AT_MOST * sizeof(LONG));          /* a block of its own, to be freed behind the call */
        targets[passedCount].Count = 0;
        targets[passedCount].Numbers = numbers[passedCount];
        for (number = 0; number < NUMBERS_AT_MOST; number++)
            if (AsksFor(model->Divisor[number], ValueOf(events[index]))) numbers[passedCount][targets[passedCount].Count++] = number;
        if (targets[passedCount].Count != 0) passed[passedCount++] = events[index];
        else free(numbers[passedCount]);
    }
    if (model->Receiver == NULL) result = PROXY_IS_OFF;
    else if (passedCount != 0) result = model->Receiver->Methods->DeliverEvent(model->Receiver, passedCount, passed, targets);
    while (passedCount != 0) free(numbers[--passedCount]);
    pthread_mutex_unlock(&model->Queries);
    GiveProxyLock(&model->Lock);
    return result;
}
typedef struct _REQUIREMENTS REQUIREMENTS;
typedef struct { EXWMI_UNKNOWN_METHODS(REQUIREMENTS); HRESULT (WINAPI *DeliverProviderRequest)(REQUIREMENTS *self, LONG request); } REQUIREMENTS_METHODS;
struct _REQUIREMENTS { const REQUIREMENTS_METHODS *Methods; };
static HRESULT ModelSinkSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT status, BSTR text, WBEM_OBJECT *object)
{
    PROXY_MODEL *model = MODEL_OF(Sink, self);
    REQUIREMENTS *requirements;
    HRESULT result;
    (void)text; (void)object;
    if (model->Receiver == NULL) return PROXY_IS_OFF;
    if (flags != 1 || status != 2) return WBEM_E_INVALID_PARAMETER_;
    result = model->Receiver->Methods->QueryInterface(model->Receiver, &kIidRequirements, (PVOID *)&requirements);
    if (EXWMI_FAILED(result)) return result;
    result = requirements->Methods->DeliverProviderRequest(requirements, status);
    requirements->Methods->Release(requirements);
    return result;
}
static const WBEM_OBJECT_SINK_METHODS kModelSinkMethods = { ModelSinkQuery, ModelSinkAddRef, ModelSinkRelease, ModelSinkIndicate, ModelSinkSetStatus };

static HRESULT ModelMarshalQuery(COM_MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return ModelSinkQuery(&MODEL_OF(Marshal, self)->Sink, interfaceId, object);
}
static ULONG ModelMarshalAddRef(COM_MARSHAL *self)  { return HoldModelSink(MODEL_OF(Marshal, self)); }
static ULONG ModelMarshalRelease(COM_MARSHAL *self) { return ReleaseModelSink(MODEL_OF(Marshal, self)); }
static HRESULT ModelUnmarshal(COM_MARSHAL *self, COM_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID *object)
{
    PROXY_MODEL *model = MODEL_OF(Marshal, self);
    HRESULT result;
    if (g_refuseSender) return REFUSED;
    if (g_failInTheMessage) {
        ((STREAM_MODEL *)stream)->IsAtItsEnd = TRUE;
        return READ_FAULT;
    }
    result = CoUnmarshalInterface(stream, &kIidFilterStub, (PVOID *)&model->Stub);
    if (EXWMI_FAILED(result)) return result;
    result = model->Stub->Methods->RegisterProxy(model->Stub, &model->Inside);
    return EXWMI_FAILED(result) ? result : ModelSinkQuery(&model->Sink, interfaceId, object);
}
static const COM_MARSHAL_METHODS kModelMarshalMethods = {
    .QueryInterface = ModelMarshalQuery, .AddRef = ModelMarshalAddRef, .Release = ModelMarshalRelease, .UnmarshalInterface = ModelUnmarshal
};

static HRESULT ModelInsideQuery(FILTER_PROXY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = IsGuid(interfaceId, &kIidUnknown) || IsGuid(interfaceId, &kIidFilterProxy) ? (PVOID)self : NULL;
    if (*object == NULL) return E_NOINTERFACE_;
    CountUp(&MODEL_OF(Inside, self)->References);
    return S_OK_;
}
static ULONG ModelInsideAddRef(FILTER_PROXY *self)  { return CountUp(&MODEL_OF(Inside, self)->References); }
static ULONG ModelInsideRelease(FILTER_PROXY *self) { return ReleaseModel(MODEL_OF(Inside, self)); }
static void  Exchange(PVOID *pointer, PVOID object)
{
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->AddRef((COM_UNKNOWN *)object);
    ReleaseInterface(*pointer);
    *pointer = object;
}
static HRESULT ModelInitialize(FILTER_PROXY *self, COM_UNKNOWN *classes, EVENT_RECEIVER *receiver)
{
    PROXY_MODEL *model = MODEL_OF(Inside, self);
    pthread_mutex_lock(&model->Queries);
    Exchange((PVOID *)&model->Classes, classes);
    Exchange((PVOID *)&model->Receiver, receiver);
    TakeProxyLock(&model->Lock);
    pthread_mutex_unlock(&model->Queries);
    return S_OK_;
}
static HRESULT ModelLock(FILTER_PROXY *self)   { TakeProxyLock(&MODEL_OF(Inside, self)->Lock); return S_OK_; }
static HRESULT ModelUnlock(FILTER_PROXY *self) { GiveProxyLock(&MODEL_OF(Inside, self)->Lock); return S_OK_; }
static HRESULT ModelAddFilter(FILTER_PROXY *self, PVOID context, LPCWSTR query, DWORD number)
{
    PROXY_MODEL *model = MODEL_OF(Inside, self);
    Check(context == CONTEXT, "the service's context comes with a new query");
    pthread_mutex_lock(&model->Queries);
    model->Divisor[number] = query[0] - 'a' + 1;
    pthread_mutex_unlock(&model->Queries);
    return S_OK_;
}
static HRESULT ModelRemoveFilter(FILTER_PROXY *self, PVOID context, DWORD number)
{
    PROXY_MODEL *model = MODEL_OF(Inside, self);
    HRESULT result;
    Check(context == CONTEXT, "the service's context comes with the end of a query");
    pthread_mutex_lock(&model->Queries);
    result = model->Divisor[number] != 0 ? S_OK_ : WBEM_E_NOT_FOUND_;
    model->Divisor[number] = 0;
    pthread_mutex_unlock(&model->Queries);
    return result;
}
static HRESULT ModelRemoveAllFilters(FILTER_PROXY *self, PVOID context)
{
    PROXY_MODEL *model = MODEL_OF(Inside, self);
    Check(context == CONTEXT, "the service's context comes with the end of all queries");
    pthread_mutex_lock(&model->Queries);
    memset(model->Divisor, 0, sizeof(model->Divisor));
    pthread_mutex_unlock(&model->Queries);
    return S_OK_;
}
static HRESULT ModelAddDefinition(FILTER_PROXY *self, PVOID context, LPCWSTR query)
{
    PROXY_MODEL *model = MODEL_OF(Inside, self);
    Check(context == CONTEXT && query[0] == 'x', "what the provider gives comes as the service has said it");
    pthread_mutex_lock(&model->Queries);
    model->Definitions++;
    pthread_mutex_unlock(&model->Queries);
    return S_OK_;
}
static HRESULT ModelRemoveDefinitions(FILTER_PROXY *self, PVOID context)
{
    PROXY_MODEL *model = MODEL_OF(Inside, self);
    HRESULT result;
    Check(context == CONTEXT, "the service's context comes with the end of what the provider gives");
    pthread_mutex_lock(&model->Queries);
    result = (HRESULT)model->Definitions;               /* the test wants to know how many there were */
    model->Definitions = 0;
    pthread_mutex_unlock(&model->Queries);
    return result;
}
static HRESULT ModelDisconnect(FILTER_PROXY *self)
{
    PROXY_MODEL *model = MODEL_OF(Inside, self);
    TakeProxyLock(&model->Lock);
    pthread_mutex_lock(&model->Queries);
    Exchange((PVOID *)&model->Classes, NULL);
    Exchange((PVOID *)&model->Stub, NULL);
    Exchange((PVOID *)&model->Receiver, NULL);
    pthread_mutex_unlock(&model->Queries);
    GiveProxyLock(&model->Lock);
    return S_OK_;
}
static const FILTER_PROXY_METHODS kModelInsideMethods = {
    ModelInsideQuery, ModelInsideAddRef, ModelInsideRelease, ModelInitialize, ModelLock, ModelUnlock, ModelAddFilter, ModelRemoveFilter,
    ModelRemoveAllFilters, ModelAddDefinition, ModelRemoveDefinitions, ModelDisconnect
};

static HRESULT WindowsCreate(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    PROXY_MODEL *model = (PROXY_MODEL *)calloc(1, sizeof(*model));
    pthread_mutexattr_t again;
    HRESULT result;
    (void)self;
    if (outer != NULL) abort();
    model->Sink.Methods = &kModelSinkMethods;
    model->Marshal.Methods = &kModelMarshalMethods;
    model->Inside.Methods = &kModelInsideMethods;
    pthread_mutexattr_init(&again);
    pthread_mutexattr_settype(&again, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&model->Queries, &again);
    model->Lock.Waiting = -1;
    model->Lock.Free = CreateEventW(NULL, FALSE, FALSE, NULL);
    __atomic_add_fetch(&g_live, 1, __ATOMIC_SEQ_CST);
    HoldModelSink(model);
    result = ModelSinkQuery(&model->Sink, interfaceId, object);
    ReleaseModelSink(model);
    return result;
}
static const COM_CLASS_FACTORY_METHODS kWindowsClassMethods = { .CreateInstance = WindowsCreate };
static COM_CLASS_FACTORY g_windowsClass = { &kWindowsClassMethods };

/*---------------------------------------------------------------------------
  The service's event system: one provider's place in it (CProviderSinkServer).
---------------------------------------------------------------------------*/
typedef struct { int Divisor; BOOL StaysAlways; long Got, Wrong; } LISTENER;
typedef struct {
    FILTER_STUB     Stub;
    EVENT_RECEIVER  Receiver;
    REQUIREMENTS    Requirements;
    COM_UNKNOWN     Classes;
    LONG            References;
    pthread_mutex_t Section;
    FILTER_PROXY   *Proxies[3];
    int             ProxyCount, LockCount;
    LISTENER       *Numbers[NUMBERS_AT_MOST];
    long            Requests, Deliveries;
    HRESULT         Answer;                             /* to every event */
    BOOL            RefusesProxies;
} SERVICE_MODEL;
#define SERVICE_OF(field, self) ((SERVICE_MODEL *)((BYTE *)(self) - __builtin_offsetof(SERVICE_MODEL, field)))

static ULONG ReleaseService(SERVICE_MODEL *service)
{
    ULONG remaining = CountDown(&service->References);
    if (remaining == 0) { pthread_mutex_destroy(&service->Section); free(service); __atomic_sub_fetch(&g_live, 1, __ATOMIC_SEQ_CST); }
    return remaining;
}
static HRESULT QueryService(SERVICE_MODEL *service, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = IsGuid(interfaceId, &kIidUnknown) || IsGuid(interfaceId, &kIidFilterStub) ? (PVOID)&service->Stub :
              IsGuid(interfaceId, &kIidEventReceiver) ? (PVOID)&service->Receiver :
              IsGuid(interfaceId, &kIidRequirements) ? (PVOID)&service->Requirements : NULL;
    if (*object == NULL) return E_NOINTERFACE_;
    CountUp(&service->References);
    return S_OK_;
}
static HRESULT StubQuery(FILTER_STUB *self, const EXWMI_GUID *id, PVOID *object)         { return QueryService(SERVICE_OF(Stub, self), id, object); }
static ULONG   StubHold(FILTER_STUB *self)                                                { return CountUp(&SERVICE_OF(Stub, self)->References); }
static ULONG   StubLetGo(FILTER_STUB *self)                                               { return ReleaseService(SERVICE_OF(Stub, self)); }
static HRESULT StubRegister(FILTER_STUB *self, FILTER_PROXY *proxy)
{
    return Remotely((REMOTE_CALL){ .Kind = CALL_REGISTER, .Object = SERVICE_OF(Stub, self), .Other = proxy });
}
static HRESULT StubUnregister(FILTER_STUB *self, FILTER_PROXY *proxy)
{
    return Remotely((REMOTE_CALL){ .Kind = CALL_UNREGISTER, .Object = SERVICE_OF(Stub, self), .Other = proxy });
}
static const FILTER_STUB_METHODS kServiceStubMethods = { StubQuery, StubHold, StubLetGo, StubRegister, StubUnregister };
static HRESULT ServiceReceiverQuery(EVENT_RECEIVER *self, const EXWMI_GUID *id, PVOID *object) { return QueryService(SERVICE_OF(Receiver, self), id, object); }
static ULONG   ServiceReceiverHold(EVENT_RECEIVER *self)                                   { return CountUp(&SERVICE_OF(Receiver, self)->References); }
static ULONG   ServiceReceiverLetGo(EVENT_RECEIVER *self)                                  { return ReleaseService(SERVICE_OF(Receiver, self)); }
static HRESULT ServiceReceiverDeliver(EVENT_RECEIVER *self, DWORD count, WBEM_OBJECT **events, EVENT_TARGETS *targets)
{
    return Remotely((REMOTE_CALL){ .Kind = CALL_DELIVER, .Object = SERVICE_OF(Receiver, self), .Number = count, .Events = events, .Targets = targets });
}
static HRESULT ServiceReceiverStatus(EVENT_RECEIVER *self, LONG flags, HRESULT status, LPCWSTR text, WBEM_OBJECT *object, EVENT_TARGETS *targets)
{
    (void)self; (void)text; (void)object; (void)targets;
    return (HRESULT)(flags * 100 + status);
}
static const EVENT_RECEIVER_METHODS kServiceReceiverMethods = {
    ServiceReceiverQuery, ServiceReceiverHold, ServiceReceiverLetGo, ServiceReceiverDeliver, ServiceReceiverStatus
};
static ULONG   RequirementsLetGo(REQUIREMENTS *self)                                       { return ReleaseService(SERVICE_OF(Requirements, self)); }
static HRESULT RequirementsDeliver(REQUIREMENTS *self, LONG request)
{
    __atomic_add_fetch(&SERVICE_OF(Requirements, self)->Requests, request, __ATOMIC_SEQ_CST);
    return S_OK_;
}
static const REQUIREMENTS_METHODS kRequirementsMethods = { .Release = RequirementsLetGo, .DeliverProviderRequest = RequirementsDeliver };
static ULONG   ClassesHold(COM_UNKNOWN *self)                                              { return CountUp(&SERVICE_OF(Classes, self)->References); }
static ULONG   ClassesLetGo(COM_UNKNOWN *self)                                             { return ReleaseService(SERVICE_OF(Classes, self)); }
static const COM_UNKNOWN_METHODS kClassesMethods = { .AddRef = ClassesHold, .Release = ClassesLetGo };

static SERVICE_MODEL *NewService(void)
{
    SERVICE_MODEL *service = (SERVICE_MODEL *)calloc(1, sizeof(*service));
    pthread_mutexattr_t again;
    pthread_mutexattr_init(&again);
    pthread_mutexattr_settype(&again, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&service->Section, &again);
    service->Stub.Methods = &kServiceStubMethods;
    service->Receiver.Methods = &kServiceReceiverMethods;
    service->Requirements.Methods = &kRequirementsMethods;
    service->Classes.Methods = &kClassesMethods;
    service->References = 1;
    __atomic_add_fetch(&g_live, 1, __ATOMIC_SEQ_CST);
    return service;
}

/* A proxy whose process has ended: every call to it fails. */
static HRESULT GoneCall(FILTER_PROXY *self) { (void)self; return PROCESS_IS_GONE; }
static ULONG   GoneCount(FILTER_PROXY *self) { (void)self; return 2; }
static HRESULT GoneAdd(FILTER_PROXY *self, PVOID context, LPCWSTR query, DWORD number) { (void)self; (void)context; (void)query; (void)number; return PROCESS_IS_GONE; }
static HRESULT GoneRemove(FILTER_PROXY *self, PVOID context, DWORD number) { (void)self; (void)context; (void)number; return PROCESS_IS_GONE; }
static HRESULT GoneRemoveAll(FILTER_PROXY *self, PVOID context) { (void)self; (void)context; return PROCESS_IS_GONE; }
static const FILTER_PROXY_METHODS kGoneMethods = {
    .AddRef = GoneCount, .Release = GoneCount, .Lock = GoneCall, .Unlock = GoneCall, .AddFilter = GoneAdd, .RemoveFilter = GoneRemove,
    .RemoveAllFilters = GoneRemoveAll, .Disconnect = GoneCall
};
static FILTER_PROXY g_goneProxy = { &kGoneMethods };

static LPCWSTR QueryFor(int divisor)
{
    static const WCHAR letters[] = L"a\0b\0c\0d\0e\0f\0g\0h";
    return letters + 2 * (divisor - 1);
}

static HRESULT ServeRegister(PVOID object, FILTER_PROXY *proxy)
{
    SERVICE_MODEL *service = (SERVICE_MODEL *)object;
    HRESULT result;
    int number;
    if (service->RefusesProxies) return REFUSED;
    result = Remotely((REMOTE_CALL){ .Kind = CALL_INITIALIZE, .Object = proxy, .Other = &service->Classes,
                                     .Events = (WBEM_OBJECT **)(PVOID)&service->Receiver });
    if (EXWMI_FAILED(result)) return result;
    pthread_mutex_lock(&service->Section);
    proxy->Methods->AddRef(proxy);
    service->Proxies[service->ProxyCount++] = proxy;
    for (number = 0; number < NUMBERS_AT_MOST; number++)
        if (service->Numbers[number] != NULL) CallProxy(proxy, CALL_ADD_FILTER, QueryFor(service->Numbers[number]->Divisor), (DWORD)number);
    if (service->LockCount == 0) CallProxy(proxy, CALL_UNLOCK, NULL, 0);
    pthread_mutex_unlock(&service->Section);
    return S_OK_;
}
static HRESULT ServeUnregister(PVOID object, FILTER_PROXY *proxy)
{
    SERVICE_MODEL *service = (SERVICE_MODEL *)object;
    HRESULT result = S_FALSE_;
    int index;
    pthread_mutex_lock(&service->Section);
    for (index = 0; index < service->ProxyCount; index++) {
        if (service->Proxies[index] != proxy) continue;
        proxy->Methods->Release(proxy);
        service->Proxies[index] = service->Proxies[--service->ProxyCount];
        result = S_OK_;
        break;
    }
    pthread_mutex_unlock(&service->Section);
    return result;
}
static HRESULT ServeDeliver(PVOID object, DWORD count, WBEM_OBJECT **events, EVENT_TARGETS *targets)
{
    SERVICE_MODEL *service = (SERVICE_MODEL *)object;
    DWORD index;
    LONG target;
    __atomic_add_fetch(&service->Deliveries, 1, __ATOMIC_SEQ_CST);
    for (index = 0; index < count; index++) {
        for (target = 0; target < targets[index].Count; target++) {
            LISTENER *listener;
            pthread_mutex_lock(&service->Section);
            listener = service->Numbers[targets[index].Numbers[target]];
            pthread_mutex_unlock(&service->Section);
            if (listener == NULL) continue;
            __atomic_add_fetch(AsksFor(listener->Divisor, ValueOf(events[index])) ? &listener->Got : &listener->Wrong, 1, __ATOMIC_SEQ_CST);
        }
    }
    return service->Answer;
}

/* What the event system does on its own threads. The list of proxies is copied as there. */
static int CopyProxies(SERVICE_MODEL *service, FILTER_PROXY **proxies)
{
    int index, count;
    pthread_mutex_lock(&service->Section);
    count = service->ProxyCount;
    for (index = 0; index < count; index++) {
        proxies[index] = service->Proxies[index];
        proxies[index]->Methods->AddRef(proxies[index]);
    }
    pthread_mutex_unlock(&service->Section);
    return count;
}
static void ReleaseProxies(FILTER_PROXY **proxies, int count) { while (count != 0) { count--; proxies[count]->Methods->Release(proxies[count]); } }
static void LockProxies(SERVICE_MODEL *service)
{
    FILTER_PROXY *proxies[3];
    int count = CopyProxies(service, proxies), index, locked;
    pthread_mutex_lock(&service->Section);
    service->LockCount++;
    pthread_mutex_unlock(&service->Section);
    for (index = 0; index < count; index++) {
        if (EXWMI_SUCCEEDED(CallProxy(proxies[index], CALL_LOCK, NULL, 0))) continue;
        for (locked = 0; locked < index; locked++) CallProxy(proxies[locked], CALL_UNLOCK, NULL, 0);
        break;
    }
    ReleaseProxies(proxies, count);
}
static void UnlockProxies(SERVICE_MODEL *service)
{
    FILTER_PROXY *proxies[3];
    int count = CopyProxies(service, proxies), index;
    pthread_mutex_lock(&service->Section);
    service->LockCount--;
    pthread_mutex_unlock(&service->Section);
    for (index = 0; index < count; index++) CallProxy(proxies[index], CALL_UNLOCK, NULL, 0);
    ReleaseProxies(proxies, count);
}
static void AddListener(SERVICE_MODEL *service, LISTENER *listener)
{
    FILTER_PROXY *proxies[3];
    int count = CopyProxies(service, proxies), index, number;
    pthread_mutex_lock(&service->Section);
    for (number = 0; service->Numbers[number] != NULL; number++) { }
    service->Numbers[number] = listener;
    pthread_mutex_unlock(&service->Section);
    for (index = 0; index < count; index++) CallProxy(proxies[index], CALL_ADD_FILTER, QueryFor(listener->Divisor), (DWORD)number);
    ReleaseProxies(proxies, count);
}
static void RemoveListener(SERVICE_MODEL *service, LISTENER *listener)
{
    FILTER_PROXY *proxies[3];
    int count = CopyProxies(service, proxies), index, number;
    pthread_mutex_lock(&service->Section);
    for (number = 0; service->Numbers[number] != listener; number++) { }
    service->Numbers[number] = NULL;
    pthread_mutex_unlock(&service->Section);
    for (index = 0; index < count; index++) CallProxy(proxies[index], CALL_REMOVE_FILTER, NULL, (DWORD)number);
    ReleaseProxies(proxies, count);
}
static void RemoveAllListeners(SERVICE_MODEL *service)          /* with its section held while it calls the proxies */
{
    int index;
    pthread_mutex_lock(&service->Section);
    for (index = 0; index < service->ProxyCount; index++) CallProxy(service->Proxies[index], CALL_REMOVE_ALL_FILTERS, NULL, 0);
    memset(service->Numbers, 0, sizeof(service->Numbers));
    pthread_mutex_unlock(&service->Section);
}
static void ClearService(SERVICE_MODEL *service)                /* the provider is unloaded */
{
    FILTER_PROXY *proxies[3];
    int count = CopyProxies(service, proxies), index;
    pthread_mutex_lock(&service->Section);
    while (service->ProxyCount != 0) { service->ProxyCount--; service->Proxies[service->ProxyCount]->Methods->Release(service->Proxies[service->ProxyCount]); }
    pthread_mutex_unlock(&service->Section);
    for (index = 0; index < count; index++) CallProxy(proxies[index], CALL_DISCONNECT, NULL, 0);
    RemoveAllListeners(service);
    ReleaseProxies(proxies, count);
}

/*---------------------------------------------------------------------------
  A provider: it gets its sink as COM gives it, and sends events from some threads.
---------------------------------------------------------------------------*/
/* `classObject`: whose object the message is made into. */
static HRESULT ReceiveSink(COM_CLASS_FACTORY *classObject, SERVICE_MODEL *service, WBEM_OBJECT_SINK **sink)
{
    COM_MARSHAL *marshal;
    COM_STREAM *message;
    HRESULT result;
    *sink = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &message);
    CoMarshalInterface(message, &kIidFilterStub, &service->Stub, 0, NULL, 0);
    message->Methods->Seek(message, 0, 0, NULL);
    result = classObject->Methods->CreateInstance(classObject, NULL, &kIidMarshal, (PVOID *)&marshal);
    if (EXWMI_SUCCEEDED(result)) {
        result = marshal->Methods->UnmarshalInterface(marshal, message, &kIidObjectSink, (PVOID *)sink);
        marshal->Methods->Release(marshal);
    }
    message->Methods->Seek(message, 0, 0, NULL);
    CoReleaseMarshalData(message);                              /* when nobody has taken it */
    message->Methods->Release(message);
    return result;
}

#define CALLS_AT_MOST 3000
static BOOL volatile g_isChanging;                      /* the service is at work: the events go on so long */
typedef struct {
    WBEM_OBJECT_SINK *Sink;
    unsigned          Seed;
    int               Calls;                            /* at least */
    long              Given[9];                                 /* events that can be divided by this, in calls that have succeeded */
    BOOL              FailedOnce;
} PROVIDER_THREAD;
static void *Provide(void *parameter)
{
    PROVIDER_THREAD *provider = (PROVIDER_THREAD *)parameter;
    int call, index, divisor;
    for (call = 0; call < provider->Calls || (__atomic_load_n(&g_isChanging, __ATOMIC_SEQ_CST) && call < CALLS_AT_MOST); call++) {
        EVENT_MODEL events[EVENTS_IN_A_CALL];
        WBEM_OBJECT *pointers[EVENTS_IN_A_CALL];
        int count = 1 + rand_r(&provider->Seed) % EVENTS_IN_A_CALL;
        HRESULT result;
        for (index = 0; index < count; index++) {
            events[index].Methods = NULL;
            events[index].Value = rand_r(&provider->Seed) % 1000;
            pointers[index] = (WBEM_OBJECT *)&events[index];
        }
        result = g_hasWorkers ? Remotely((REMOTE_CALL){ .Kind = CALL_INDICATE, .Object = provider->Sink, .Number = (DWORD)count, .Events = pointers })
                              : provider->Sink->Methods->Indicate(provider->Sink, count, pointers);
        if (EXWMI_FAILED(result)) { provider->FailedOnce = TRUE; continue; }
        for (index = 0; index < count; index++) for (divisor = 1; divisor <= 8; divisor++) if (events[index].Value % divisor == 0) provider->Given[divisor]++;
    }
    return NULL;
}

/* The event system builds itself anew, or a listener comes or goes, while events stream. */
typedef struct { SERVICE_MODEL *Service; unsigned Seed; int Changes; LISTENER *Listeners; int ListenerCount; } CHANGER;
static void *Change(void *parameter)
{
    CHANGER *changer = (CHANGER *)parameter;
    SERVICE_MODEL *service = changer->Service;
    LISTENER passing[3] = { { 2, FALSE, 0, 0 }, { 5, FALSE, 0, 0 }, { 7, FALSE, 0, 0 } };
    BOOL isThere[3] = { FALSE, FALSE, FALSE };
    int change, index;
    for (change = 0; change < changer->Changes; change++) {
        int which = rand_r(&changer->Seed) % 3;
        LockProxies(service);
        if (rand_r(&changer->Seed) % 2 == 0) {
            RemoveAllListeners(service);
            for (index = 0; index < changer->ListenerCount; index++) AddListener(service, &changer->Listeners[index]);
            for (index = 0; index < 3; index++) if (isThere[index]) AddListener(service, &passing[index]);
        } else {
            if (isThere[which]) RemoveListener(service, &passing[which]);
            else AddListener(service, &passing[which]);
            isThere[which] = !isThere[which];
        }
        UnlockProxies(service);
    }
    LockProxies(service);
    for (index = 0; index < 3; index++) if (isThere[index]) RemoveListener(service, &passing[index]);
    UnlockProxies(service);
    __atomic_store_n(&g_isChanging, FALSE, __ATOMIC_SEQ_CST);
    for (index = 0; index < 3; index++)
        if (service->ProxyCount == 1) Check(passing[index].Wrong == 0, "%ld events of %d came to one who had not asked for them", (long)passing[index].Wrong, passing[index].Divisor);
    return NULL;
}

static void OnHang(int signal) { (void)signal; printf("HANG\n"); fflush(stdout); _exit(3); }

/* `isOneGone`: the process of another proxy has ended. `hasWorkers`: the events are a program's, which
   come as calls, and all calls come on COM's threads. */
static void StreamRound(COM_CLASS_FACTORY *classObject, unsigned *seed, BOOL isOneGone, BOOL hasWorkers, int calls, int changes)
{
    SERVICE_MODEL *service = NewService();
    LISTENER listeners[4];
    PROVIDER_THREAD providers[PROVIDERS_AT_MOST_];
    pthread_t threads[PROVIDERS_AT_MOST_], changing;
    CHANGER changer;
    WBEM_OBJECT_SINK *sink;
    int providerCount = 1 + rand_r(seed) % PROVIDERS_AT_MOST_, listenerCount = 1 + rand_r(seed) % 4, index;
    BOOL endsWithService = rand_r(seed) % 2 == 0;
    HRESULT result;

    g_hasWorkers = hasWorkers;
    memset(listeners, 0, sizeof(listeners));
    memset(providers, 0, sizeof(providers));
    if (isOneGone) service->Proxies[service->ProxyCount++] = &g_goneProxy;
    for (index = 0; index < listenerCount; index++) { listeners[index].Divisor = 1 + index; AddListener(service, &listeners[index]); }
    result = ReceiveSink(classObject, service, &sink);
    if (!Check(result == S_OK_ && sink != NULL, "the provider gets its sink: %08lX", (unsigned long)result)) return;
    __atomic_store_n(&g_isChanging, TRUE, __ATOMIC_SEQ_CST);
    for (index = 0; index < providerCount; index++) {
        providers[index].Sink = sink;
        providers[index].Seed = (unsigned)rand_r(seed);
        providers[index].Calls = calls;
        sink->Methods->AddRef(sink);
        pthread_create(&threads[index], NULL, Provide, &providers[index]);
    }
    changer = (CHANGER){ service, (unsigned)rand_r(seed), changes, listeners, listenerCount };
    pthread_create(&changing, NULL, Change, &changer);
    for (index = 0; index < providerCount; index++) {
        pthread_join(threads[index], NULL);
        sink->Methods->Release(sink);
        Check(!providers[index].FailedOnce, "every call of the provider's succeeds");
    }
    pthread_join(changing, NULL);
    /* With the lock, no event can come between the end of a query and its new beginning. */
    for (index = 0; index < listenerCount && !isOneGone; index++) {
        long given = 0;
        int provider;
        for (provider = 0; provider < providerCount; provider++) given += providers[provider].Given[listeners[index].Divisor];
        Check(listeners[index].Got == given && listeners[index].Wrong == 0, "one who asks for every %d. event got %ld of %ld, and %ld others",
              listeners[index].Divisor, (long)listeners[index].Got, given, (long)listeners[index].Wrong);
    }
    if (endsWithService) {
        EVENT_MODEL event = { NULL, 0 };
        WBEM_OBJECT *pointer = (WBEM_OBJECT *)&event;
        long deliveries = service->Deliveries;
        if (rand_r(seed) % 2 == 0 && !isOneGone) LockProxies(service);          /* the provider is given up with the lock taken */
        ClearService(service);
        Check(service->References == 1, "the service has let go: nothing of it is kept, %ld", (long)service->References - 1);
        result = sink->Methods->Indicate(sink, 1, &pointer);
        Check(result == PROXY_IS_OFF && service->Deliveries == deliveries, "the service has let go: an event goes nowhere, %08lX", (unsigned long)result);
        sink->Methods->Release(sink);
    } else {
        sink->Methods->Release(sink);
        Check(service->ProxyCount == (isOneGone ? 1 : 0), "the proxy is taken back with the provider's sink");
    }
    Check(service->References == 1, "the service's objects are given back: %ld left", (long)service->References - 1);
    ReleaseService(service);
    g_hasWorkers = FALSE;
}

/*---------------------------------------------------------------------------
  One thing at a time.
---------------------------------------------------------------------------*/
static void CheckNothingIsLeft(const char *when)
{
    Check(g_blocks == 0 && g_live == 0 && g_messages == 0, "%s: %ld blocks, %ld objects, %ld messages are left", when, (long)g_blocks, (long)g_live, (long)g_messages);
}

static void *CallOnWorker(void *call) { RunOnWorker((REMOTE_CALL *)call); return NULL; }

/* The service's lock holds an event back that comes on the very thread the lock came on, and a lock
   that the service has not got changes nothing for an event that is under way. */
static void CheckLock(SERVICE_MODEL *service, FILTER_PROXY *proxy, WBEM_OBJECT_SINK *sink, WBEM_OBJECT **events)
{
    PROXY_MODEL *inside = MODEL_OF(Inside, LINK_OF(Proxy, proxy)->ProxyInside);
    REMOTE_CALL event = { .Kind = CALL_INDICATE, .Object = sink, .Number = 1, .Events = events };
    long deliveries = service->Deliveries;
    pthread_t thread;
    g_hasWorkers = TRUE;
    Check(CallProxy(proxy, CALL_LOCK, NULL, 0) == S_OK_, "the service takes the lock");
    pthread_create(&thread, NULL, CallOnWorker, &event);     /* on the one that has been idle for the shortest time */
    usleep(100000);
    RunOnWorker(&(REMOTE_CALL){ .Kind = CALL_ADD_FILTER, .Object = proxy, .Query = L"a", .Number = 12 });
    Check(__atomic_load_n(&service->Deliveries, __ATOMIC_SEQ_CST) == deliveries, "an event waits as long");
    Check(CallProxy(proxy, CALL_UNLOCK, NULL, 0) == S_OK_, "the service gives the lock back");
    pthread_join(thread, NULL);
    CallProxy(proxy, CALL_REMOVE_FILTER, NULL, 12);
    Check(EXWMI_SUCCEEDED(event.Result) && service->Deliveries == deliveries + 1, "the event goes on then: %08lX", (unsigned long)event.Result);
    Check(CallProxy(proxy, CALL_UNLOCK, NULL, 0) == S_OK_ && inside->Lock.Taken == 0 && inside->Lock.Waiting == -1,
          "a lock the service has not got: %ld, %ld", (long)inside->Lock.Taken, (long)inside->Lock.Waiting);
    g_hasWorkers = FALSE;
}

static void SingleCalls(void)
{
    static const EXWMI_GUID other = EXWMI_IID_WBEM_SERVICES;
    SERVICE_MODEL *service = NewService();
    LISTENER all = { 1, TRUE, 0, 0 }, even = { 2, TRUE, 0, 0 };
    EVENT_MODEL one = { NULL, 3 }, two = { NULL, 4 };
    WBEM_OBJECT *events[2] = { (WBEM_OBJECT *)&one, (WBEM_OBJECT *)&two };
    WBEM_OBJECT_SINK *sink = NULL;
    FILTER_PROXY *proxy;
    EVENT_TARGETS target;
    LONG number = 0;
    COM_MARSHAL *marshal;
    COM_STREAM *stream;
    PVOID object;
    HRESULT result;
    BYTE nothing;

    result = g_registered->Methods->CreateInstance(g_registered, (COM_UNKNOWN *)&nothing, &kIidMarshal, &object);
    Check(result == CLASS_E_NOAGGREGATION_ && object == NULL, "the object is no part of another one: %08lX", (unsigned long)result);
    result = g_registered->Methods->CreateInstance(g_registered, NULL, &other, &object);
    Check(result == E_NOINTERFACE_ && object == NULL, "... and is made for its interface only: %08lX", (unsigned long)result);
    Check(g_registered->Methods->QueryInterface(g_registered, &kIidClassFactory, &object) == S_OK_ && object == (PVOID)g_registered &&
          g_registered->Methods->QueryInterface(g_registered, &other, &object) == E_NOINTERFACE_, "the class object has one interface");
    g_noMemory = TRUE;
    result = g_registered->Methods->CreateInstance(g_registered, NULL, &kIidMarshal, &object);
    Check(result == E_OUTOFMEMORY_, "without memory there is no object: %08lX", (unsigned long)result);
    g_noMemory = FALSE;
    g_noEvents = TRUE;
    result = g_registered->Methods->CreateInstance(g_registered, NULL, &kIidMarshal, &object);
    Check(result == E_OUTOFMEMORY_ && object == NULL, "... nor without an event: %08lX", (unsigned long)result);
    g_noEvents = FALSE;

    AddListener(service, &all);
    AddListener(service, &even);
    result = ReceiveSink(g_registered, service, &sink);
    Check(result == S_OK_ && service->ProxyCount == 1, "the provider's sink: %08lX", (unsigned long)result);
    proxy = service->Proxies[0];

    /* who answers to which interface */
    Check(sink->Methods->QueryInterface(sink, &kIidMarshal, &object) == E_NOINTERFACE_, "the sink goes to another process as any object does");
    Check(sink->Methods->QueryInterface(sink, &kIidObjectSink, &object) == S_OK_ && object == (PVOID)sink, "the sink is one");
    sink->Methods->Release(sink);
    Check(proxy->Methods->QueryInterface(proxy, &kIidObjectSink, &object) == E_NOINTERFACE_ &&
          proxy->Methods->QueryInterface(proxy, &kIidFilterProxy, &object) == S_OK_ && object == (PVOID)proxy, "the proxy has one interface");
    proxy->Methods->Release(proxy);

    /* events */
    Check(sink->Methods->Indicate(sink, 2, events) == S_OK_ && all.Got == 2 && even.Got == 1 && service->Deliveries == 1,
          "two events go in one call: %ld and %ld", all.Got, even.Got);
    service->Answer = WBEM_E_INVALID_QUERY_;
    Check(sink->Methods->Indicate(sink, 1, events) == WBEM_E_INVALID_QUERY_, "the provider learns the service's answer");
    service->Answer = S_OK_;
    Check(sink->Methods->Indicate(sink, 0, events) == WBEM_E_INVALID_PARAMETER_, "no events are an error, as before");
    g_noMemory = TRUE;
    result = sink->Methods->Indicate(sink, 2, events);
    g_noMemory = FALSE;
    Check(result == WBEM_E_OUT_OF_MEMORY_ && service->Deliveries == 2, "without memory the events do not go: %08lX", (unsigned long)result);
    Check(sink->Methods->Indicate(sink, 1, events) == S_OK_ && service->Deliveries == 3, "... and the next ones do");
    RemoveListener(service, &all);
    Check(sink->Methods->Indicate(sink, 1, events) == WBEM_S_FALSE_ && service->Deliveries == 3, "an event nobody asks for does not go");
    Check(sink->Methods->SetStatus(sink, 1, 2, NULL, NULL) == S_OK_ && service->Requests == 2, "a provider asks to be told who listens");
    Check(sink->Methods->SetStatus(sink, 1, 3, NULL, NULL) == WBEM_E_INVALID_PARAMETER_, "another status is an error");

    /* what the service says to the proxy */
    Check(CallProxy(proxy, CALL_ADD_DEFINITION, L"x", 0) == S_OK_ && CallProxy(proxy, CALL_ADD_DEFINITION, L"x", 0) == S_OK_ &&
          CallProxy(proxy, CALL_REMOVE_DEFINITIONS, NULL, 0) == 2, "what the provider gives is passed on");
    Check(CallProxy(proxy, CALL_REMOVE_FILTER, NULL, 9) == WBEM_E_NOT_FOUND_, "the proxy's answer comes back");

    CheckLock(service, proxy, sink, &events[1]);

    /* what comes past the sink goes on at once */
    target.Count = 1;
    target.Numbers = &number;
    {
        PROXY_MODEL *inside = MODEL_OF(Inside, LINK_OF(Proxy, proxy)->ProxyInside);
        EVENT_RECEIVER *receiver = inside->Receiver;
        long deliveries = service->Deliveries;
        Check(receiver->Methods->DeliverEvent(receiver, 1, events, &target) == S_OK_ && service->Deliveries == deliveries + 1, "an event without a call of the sink's");
        Check(receiver->Methods->DeliverEvent(receiver, 0, events, &target) == WBEM_E_INVALID_PARAMETER_, "no event without one");
        Check(receiver->Methods->DeliverStatus(receiver, 3, 7, NULL, NULL, NULL) == 307, "a status is passed on");
        Check(receiver->Methods->QueryInterface(receiver, &other, &object) == E_NOINTERFACE_ &&
              receiver->Methods->QueryInterface(receiver, &kIidEventReceiver, &object) == S_OK_ && object == (PVOID)receiver, "the receiver's interfaces");
        receiver->Methods->Release(receiver);
        Check(inside->Stub->Methods->QueryInterface(inside->Stub, &kIidEventReceiver, &object) == E_NOINTERFACE_, "the stub is not the receiver");
    }

    /* the provider lets go; the service, which still has the proxy, calls it once more */
    proxy->Methods->AddRef(proxy);
    sink->Methods->Release(sink);
    Check(service->ProxyCount == 0, "the service has no proxy any more");
    Check(CallProxy(proxy, CALL_LOCK, NULL, 0) == S_OK_ && CallProxy(proxy, CALL_ADD_FILTER, L"a", 0) == S_OK_ &&
          CallProxy(proxy, CALL_REMOVE_ALL_FILTERS, NULL, 0) == S_OK_ && CallProxy(proxy, CALL_UNLOCK, NULL, 0) == S_OK_ &&
          CallProxy(proxy, CALL_DISCONNECT, NULL, 0) == S_OK_, "calls that come too late succeed");
    proxy->Methods->Release(proxy);
    Check(service->References == 1, "the service's objects are given back: %ld", (long)service->References - 1);

    /* a message from somebody fastprox.dll's proxy does not trust; one that the service refuses */
    g_refuseSender = TRUE;
    Check(ReceiveSink(g_registered, service, &sink) == REFUSED && sink == NULL, "a stranger's message makes no sink");
    g_refuseSender = FALSE;
    g_failInTheMessage = TRUE;
    Check(ReceiveSink(g_registered, service, &sink) == READ_FAULT && sink == NULL, "a message that ends too early makes no sink");
    g_failInTheMessage = FALSE;
    service->RefusesProxies = TRUE;
    Check(ReceiveSink(g_registered, service, &sink) == REFUSED && sink == NULL, "the service refuses the proxy");
    service->RefusesProxies = FALSE;
    Check(service->References == 1 && service->ProxyCount == 0 && g_messages == 0, "nothing is kept of any of them");

    /* messages: an empty one, one that nobody wants, a second one for the same object */
    CreateStreamOnHGlobal(NULL, TRUE, &stream);
    g_registered->Methods->CreateInstance(g_registered, NULL, &kIidMarshal, (PVOID *)&marshal);
    Check(marshal->Methods->UnmarshalInterface(marshal, stream, &kIidObjectSink, &object) == READ_FAULT && object == NULL, "an empty message");
    CoMarshalInterface(stream, &kIidFilterStub, &service->Stub, 0, NULL, 0);
    stream->Methods->Seek(stream, 0, 0, NULL);
    Check(marshal->Methods->ReleaseMarshalData(marshal, stream) == S_OK_ && g_messages == 0, "a message that nobody wants");
    CoMarshalInterface(stream, &kIidFilterStub, &service->Stub, 0, NULL, 0);
    stream->Methods->Seek(stream, 0, 0, NULL);
    Check(marshal->Methods->UnmarshalInterface(marshal, stream, &kIidObjectSink, (PVOID *)&sink) == S_OK_, "a message");
    Check(marshal->Methods->UnmarshalInterface(marshal, stream, &kIidObjectSink, &object) == E_UNEXPECTED_, "one object, one message");
    marshal->Methods->Release(marshal);
    sink->Methods->Release(sink);
    stream->Methods->Release(stream);
    Check(service->References == 1 && service->ProxyCount == 0, "nothing is kept of these");
    ReleaseService(service);
    CheckNothingIsLeft("single calls");
}

int main(int count, char **arguments)
{
    unsigned seed = (unsigned)strtoul(arguments[2], NULL, 0);
    int rounds = atoi(arguments[1]), round;
    (void)count;
    signal(SIGALRM, OnHang);
    alarm(SECONDS_BEFORE_HANG);
    if (rounds == 0) {
        BOOL isOneGone = strcmp(arguments[1], "ended") == 0;
        alarm(SECONDS_TO_HANG);
        for (round = 0; round < 1000; round++) StreamRound(&g_windowsClass, &seed, isOneGone, !isOneGone, 40, 20);
        printf("RESULT %ld %ld\n", g_checks, g_failures);
        return 0;
    }
    g_isWindowsClassThere = FALSE;
    PrepareFilterProxies();
    Check(g_registered == NULL, "without fastprox.dll's class nothing is put in its place");
    g_isWindowsClassThere = TRUE;
    PrepareFilterProxies();
    SingleCalls();
    for (round = 0; round < rounds; round++) {
        alarm(SECONDS_BEFORE_HANG);
        StreamRound(g_registered, &seed, round % 2 == 0, round % 4 >= 2, 5 + (int)(rand_r(&seed) % 10), 3 + (int)(rand_r(&seed) % 6));
        CheckNothingIsLeft("a round");
    }
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
