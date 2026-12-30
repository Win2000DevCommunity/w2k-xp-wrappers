/*===========================================================================
  exwbem_calls.c -- in WMI's service: the calls of programs for a namespace, as they arrive.

  WHY
  ---
  The stub that takes the calls gets an object of this file's with the service's namespace
  behind it. Most go on as they are. Three kinds need something done in the service itself:

  1. A QUERY FOR EVENTS THAT IS REFUSED. ExecNotificationQuery and ExecNotificationQueryAsync
     put the query into a queue, and a thread of the service's asks the event system. The
     calling thread waits for that one and returns the event system's answer. Windows 2000 has
     one variable for two results: whether the query is in the queue, and what the event
     system has said (wbemcore.dll, CWbemNamespace::ExecNotificationQueryAsync). When the
     service's thread is the quicker one, the calling thread writes "it is in the queue" over
     "refused". The program is told that it listens, and finds out with its first wait for an
     event that it does not. A query that is wrong in its first words is refused within
     microseconds: of 4000 that one program sends one after the other, 600 are lost so. (And
     when very many programs ask at a time, the queue makes the calling threads sleep on the way
     back, CExecQueue::SitOutPenalty.)
  2. A QUERY WITH LIKE FROM ANOTHER COMPUTER. On this one the program's proxy of the namespace
     has made something else of it (exwbem_namespace.c, exwbem_query.c). A Windows XP that asks
     this computer sends it as it is, and Windows 2000's service does not know the word.
  3. THE END OF A CALL THAT HAS ENDED ALREADY. Windows 2000's service says that there is none,
     which is an error for the program.

  WHAT WINDOWS XP DOES (wbemcore.dll 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
  1. The same with two variables. 2. Its service knows LIKE. 3. It says S_OK.

  HOW IT IS DONE HERE
  -------------------
  1. The two methods keep the event system's answer in a place of their own (LISTENING_CALL),
     which exwbem_subsystem.c, in front of the event system, fills. Which call an answer
     belongs to WMI says itself: each request has a context (IWbemContext), and a context has
     an identifier and knows the one it comes from (IWbemCausalityAccess), so that the service
     can tell which request has led to which. The call passes a context made for it alone;
     what the event system gets is a child of that one.
  2. The same as in the program's proxy, in the service: another query, whose answers go
     through an enumerator or a sink of exwbem_answers.c.
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);

#define CLSCTX_INPROC_SERVER_           1u

typedef struct _WBEM_CAUSALITY WBEM_CAUSALITY;                          /* IWbemCausalityAccess */
typedef struct {
    EXWMI_UNKNOWN_METHODS(WBEM_CAUSALITY);
    HRESULT (WINAPI *GetRequestId)(WBEM_CAUSALITY *self, EXWMI_GUID *id);
    HRESULT (WINAPI *IsChildOf)(WBEM_CAUSALITY *self, EXWMI_GUID id);
    HRESULT (WINAPI *CreateChild)(WBEM_CAUSALITY *self, WBEM_CAUSALITY **child);
    HRESULT (WINAPI *GetParentId)(WBEM_CAUSALITY *self, EXWMI_GUID *id);              /* S_FALSE: it has none */
} WBEM_CAUSALITY_METHODS;                                                               /* ... and more, not used here */
struct _WBEM_CAUSALITY { const WBEM_CAUSALITY_METHODS *Methods; };

static const EXWMI_GUID kIidCausality = { 0xA57BE31E, 0xEFE3, 0x11D0, { 0xAD, 0x71, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const EXWMI_GUID kClsidContext = EXWMI_CLSID_WBEM_CONTEXT, kIidContext = EXWMI_IID_WBEM_CONTEXT;
static const EXWMI_GUID kIidServices =  EXWMI_IID_WBEM_SERVICES;

/*---------------------------------------------------------------------------
  The calls that wait for the event system's answer.
---------------------------------------------------------------------------*/
typedef struct _LISTENING_CALL {                /* on the calling thread's stack */
    struct _LISTENING_CALL *Next;
    WBEM_CAUSALITY         *Request;            /* its own context's; NULL: it has none, and is not in the list */
    EXWMI_GUID              Id;                 /* ... and its identifier */
    HRESULT                 Answer;             /* the event system's, when it has refused */
} LISTENING_CALL;

static DWORD           g_callsLock[6];          /* CRITICAL_SECTION */
static LISTENING_CALL *g_calls;

void ExwbemPrepareCalls(void) { InitializeCriticalSection(g_callsLock); }

/* A context that no other call has. The program's goes with it: what it has put into its own
   is in the child as well. NULL: there is no memory, or the program's is of a kind of its own. */
static WBEM_CAUSALITY *MakeOwnRequest(COM_UNKNOWN *programsContext)
{
    WBEM_CAUSALITY *programs, *own = NULL;
    HRESULT result;
    if (programsContext == NULL) {
        result = CoCreateInstance(&kClsidContext, NULL, CLSCTX_INPROC_SERVER_, &kIidCausality, (PVOID *)&own);
    } else {
        result = programsContext->Methods->QueryInterface(programsContext, &kIidCausality, (PVOID *)&programs);
        if (EXWMI_SUCCEEDED(result)) {
            result = programs->Methods->CreateChild(programs, &own);
            programs->Methods->Release(programs);
        }
    }
    return EXWMI_SUCCEEDED(result) ? own : NULL;
}

/* Returns the context to pass, the caller's to release when it is not the program's. */
static PVOID BeginListeningCall(LISTENING_CALL *call, PVOID programsContext)
{
    PVOID context = NULL;
    call->Answer = S_OK_;
    call->Request = MakeOwnRequest((COM_UNKNOWN *)programsContext);
    if (call->Request == NULL) return programsContext;
    if (EXWMI_FAILED(call->Request->Methods->QueryInterface(call->Request, &kIidContext, &context)) ||
        call->Request->Methods->GetRequestId(call->Request, &call->Id) != S_OK_) {
        if (context != NULL) ((COM_UNKNOWN *)context)->Methods->Release((COM_UNKNOWN *)context);
        call->Request->Methods->Release(call->Request);
        call->Request = NULL;
        return programsContext;
    }
    EnterCriticalSection(g_callsLock);
    call->Next = g_calls;
    g_calls = call;
    LeaveCriticalSection(g_callsLock);
    return context;
}

/* The core has returned `result`. Returns what the program is to be told. */
static HRESULT EndListeningCall(LISTENING_CALL *call, PVOID context, HRESULT result)
{
    LISTENING_CALL **place;
    if (call->Request == NULL) return result;
    EnterCriticalSection(g_callsLock);
    for (place = &g_calls; *place != call; place = &(*place)->Next) { }
    *place = call->Next;
    LeaveCriticalSection(g_callsLock);
    ((COM_UNKNOWN *)context)->Methods->Release((COM_UNKNOWN *)context);
    call->Request->Methods->Release(call->Request);
    return EXWMI_SUCCEEDED(result) && EXWMI_FAILED(call->Answer) ? call->Answer : result;
}

/* A call of the service's own is not in the list; it is not told, as on Windows 2000. */
void ExwbemListenerIsRefused(PVOID context, HRESULT reason)
{
    COM_UNKNOWN *given = (COM_UNKNOWN *)context;
    WBEM_CAUSALITY *request;
    LISTENING_CALL *call;
    EXWMI_GUID parent;
    HRESULT result;
    if (given == NULL || EXWMI_FAILED(given->Methods->QueryInterface(given, &kIidCausality, (PVOID *)&request))) return;
    result = request->Methods->GetParentId(request, &parent);
    request->Methods->Release(request);
    if (result != S_OK_) return;
    EnterCriticalSection(g_callsLock);
    for (call = g_calls; call != NULL && !ExWmiSameGuid(&call->Id, &parent); call = call->Next) { }
    if (call != NULL) call->Answer = reason;
    LeaveCriticalSection(g_callsLock);
}

/*---------------------------------------------------------------------------
  A namespace of the service's as the stub has it.
---------------------------------------------------------------------------*/
typedef struct {
    WBEM_SERVICES  Services;
    LONG volatile  References;
    WBEM_SERVICES *Own;                         /* the service's */
} CALLED_NAMESPACE;

static WBEM_SERVICES *OwnOf(WBEM_SERVICES *self) { return ((CALLED_NAMESPACE *)self)->Own; }

static ULONG WINAPI CalledAddRef(WBEM_SERVICES *self) { return (ULONG)InterlockedIncrement(&((CALLED_NAMESPACE *)self)->References); }

static ULONG WINAPI CalledRelease(WBEM_SERVICES *self)
{
    LONG remaining = InterlockedDecrement(&((CALLED_NAMESPACE *)self)->References);
    if (remaining == 0) {
        OwnOf(self)->Methods->Release(OwnOf(self));
        ExwbemFree(self);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI CalledQueryInterface(WBEM_SERVICES *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidServices))
        return OwnOf(self)->Methods->QueryInterface(OwnOf(self), interfaceId, object);
    *object = self;
    CalledAddRef(self);
    return S_OK_;
}

static HRESULT WINAPI CalledExecNotificationQuery(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context,
                                                  PVOID *enumerator)
{
    LISTENING_CALL call;
    PVOID passed = BeginListeningCall(&call, context);
    HRESULT returned = OwnOf(self)->Methods->ExecNotificationQuery(OwnOf(self), language, query, flags, passed, enumerator);
    HRESULT result = EndListeningCall(&call, passed, returned);
    if (EXWMI_SUCCEEDED(returned) && EXWMI_FAILED(result) && enumerator != NULL && *enumerator != NULL) {
        COM_UNKNOWN *unwanted = (COM_UNKNOWN *)*enumerator;             /* there will never be an event in it */
        *enumerator = NULL;
        unwanted->Methods->Release(unwanted);
    }
    return result;
}

static HRESULT WINAPI CalledExecNotificationQueryAsync(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink)
{
    LISTENING_CALL call;
    PVOID passed = BeginListeningCall(&call, context);
    HRESULT returned = OwnOf(self)->Methods->ExecNotificationQueryAsync(OwnOf(self), language, query, flags, passed, sink);
    return EndListeningCall(&call, passed, returned);
}

/* A query with LIKE that has come as it was written, and what its answers go through. `last`:
   the place for an enumerator, or the program's sink. */
#define METHOD_WITH_A_QUERY(method, lastType, theSink, theEnumerator) \
static HRESULT WINAPI Called##method(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, lastType last) \
{ \
    WBEM_SERVICES *own = OwnOf(self); \
    QUERY_CALL call; \
    BSTR withoutLike; \
    HRESULT result = ExwbemBeforeCalledQuery(&call, language, query, flags, theSink, &withoutLike); \
    if (EXWMI_FAILED(result)) return result; \
    result = own->Methods->method(own, language, withoutLike != NULL ? withoutLike : query, flags, context, \
                                  theSink != NULL ? (lastType)call.Passed : last); \
    result = ExwbemAfterQuery(&call, result, theEnumerator); \
    SysFreeString(withoutLike); \
    return result; \
}
METHOD_WITH_A_QUERY(ExecQuery,      PVOID *, NULL,        last)
METHOD_WITH_A_QUERY(ExecQueryAsync, PVOID,   (PVOID)last, NULL)

static HRESULT WINAPI CalledCancelAsyncCall(WBEM_SERVICES *self, PVOID sink)
{
    HRESULT result = OwnOf(self)->Methods->CancelAsyncCall(OwnOf(self), sink);
    result = ExwbemCancelLikeQueries(OwnOf(self), sink, result);
    return result == WBEM_E_NOT_FOUND_ ? S_OK_ : result;                /* it has ended already */
}

/* The others go on to the service's as they are. */
#define PARAMETERS(...)                 (WBEM_SERVICES *self, __VA_ARGS__)
#define PASS_ON(method, parameters, ...) \
static HRESULT WINAPI Called##method parameters { return OwnOf(self)->Methods->method(OwnOf(self), __VA_ARGS__); }

PASS_ON(OpenNamespace,           PARAMETERS(BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult),
        name, flags, context, opened, callResult)
PASS_ON(QueryObjectSink,         PARAMETERS(LONG flags, PVOID *sink), flags, sink)
PASS_ON(GetObject,               PARAMETERS(BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult),
        path, flags, context, object, callResult)
PASS_ON(GetObjectAsync,          PARAMETERS(BSTR path, LONG flags, PVOID context, PVOID sink), path, flags, context, sink)
PASS_ON(PutClass,                PARAMETERS(PVOID object, LONG flags, PVOID context, PVOID *callResult), object, flags, context, callResult)
PASS_ON(PutClassAsync,           PARAMETERS(PVOID object, LONG flags, PVOID context, PVOID sink), object, flags, context, sink)
PASS_ON(DeleteClass,             PARAMETERS(BSTR className, LONG flags, PVOID context, PVOID *callResult),
        className, flags, context, callResult)
PASS_ON(DeleteClassAsync,        PARAMETERS(BSTR className, LONG flags, PVOID context, PVOID sink), className, flags, context, sink)
PASS_ON(CreateClassEnum,         PARAMETERS(BSTR superclass, LONG flags, PVOID context, PVOID *enumerator),
        superclass, flags, context, enumerator)
PASS_ON(CreateClassEnumAsync,    PARAMETERS(BSTR superclass, LONG flags, PVOID context, PVOID sink), superclass, flags, context, sink)
PASS_ON(PutInstance,             PARAMETERS(PVOID instance, LONG flags, PVOID context, PVOID *callResult),
        instance, flags, context, callResult)
PASS_ON(PutInstanceAsync,        PARAMETERS(PVOID instance, LONG flags, PVOID context, PVOID sink), instance, flags, context, sink)
PASS_ON(DeleteInstance,          PARAMETERS(BSTR path, LONG flags, PVOID context, PVOID *callResult), path, flags, context, callResult)
PASS_ON(DeleteInstanceAsync,     PARAMETERS(BSTR path, LONG flags, PVOID context, PVOID sink), path, flags, context, sink)
PASS_ON(CreateInstanceEnum,      PARAMETERS(BSTR className, LONG flags, PVOID context, PVOID *enumerator),
        className, flags, context, enumerator)
PASS_ON(CreateInstanceEnumAsync, PARAMETERS(BSTR className, LONG flags, PVOID context, PVOID sink), className, flags, context, sink)
PASS_ON(ExecMethod,              PARAMETERS(BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output, PVOID *callResult),
        path, method, flags, context, input, output, callResult)
PASS_ON(ExecMethodAsync,         PARAMETERS(BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID sink),
        path, method, flags, context, input, sink)

static const WBEM_SERVICES_METHODS kCalledMethods = {
    CalledQueryInterface, CalledAddRef, CalledRelease,
    CalledOpenNamespace, CalledCancelAsyncCall, CalledQueryObjectSink,
    CalledGetObject, CalledGetObjectAsync,
    CalledPutClass, CalledPutClassAsync, CalledDeleteClass, CalledDeleteClassAsync,
    CalledCreateClassEnum, CalledCreateClassEnumAsync,
    CalledPutInstance, CalledPutInstanceAsync, CalledDeleteInstance, CalledDeleteInstanceAsync,
    CalledCreateInstanceEnum, CalledCreateInstanceEnumAsync,
    CalledExecQuery, CalledExecQueryAsync, CalledExecNotificationQuery, CalledExecNotificationQueryAsync,
    CalledExecMethod, CalledExecMethodAsync
};

/* The service's process is the one its core is in. Providers' programs make stubs of this
   interface, too: for objects of their own, which stay as they are. */
COM_UNKNOWN *ExwbemServerForStub(COM_UNKNOWN *server)
{
    CALLED_NAMESPACE *called;
    PVOID own;
    if (GetModuleHandleW(L"wbemcore.dll") == NULL || EXWMI_FAILED(server->Methods->QueryInterface(server, &kIidServices, &own))) return NULL;
    called = (CALLED_NAMESPACE *)ExwbemAllocate(sizeof(*called));
    if (called == NULL) {
        ((WBEM_SERVICES *)own)->Methods->Release((WBEM_SERVICES *)own);
        return NULL;
    }
    called->Services.Methods = &kCalledMethods;
    called->References = 1;
    called->Own = (WBEM_SERVICES *)own;
    InterlockedIncrement(&g_liveObjects);
    return (COM_UNKNOWN *)&called->Services;
}
