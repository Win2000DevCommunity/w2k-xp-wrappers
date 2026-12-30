/*===========================================================================
  exwbem_calls_hostdriver.c -- the calls of programs as they arrive in WMI's service
  (modules/exwbem/exwbem_calls.c), on the build host: exwbem_calls_hosttest.py builds this and
  runs it, with the address and undefined behaviour sanitizers, and once more with the thread
  sanitizer.

  The module is part of this file. Around it: Windows (exwbem_threads_hostmodel.h), WMI's
  contexts with their identifiers, and a model of Windows 2000's namespace, which gives each
  query for events to a thread of its own and has one variable for "it is in the queue" and for
  the event system's answer (wbemcore.dll, CWbemNamespace::ExecNotificationQueryAsync). Which of
  the two threads is the quicker one the query says. Of exwbem_answers.c there is a model that
  only says what it has been called with.

  A query for events is some letters: "o" is taken, "r" refused; "q" with it: the service's
  thread is the quicker one; "n": it asks something itself meanwhile, which is refused; "v": the
  program has put a value into its context, and the event system must find it there. In another
  query "L" is a LIKE, "m" with it: there is no memory for it, and "p": the program wants no
  answers but their class.

  Usage:  driver ROUNDS SEED.  Lines "FAIL ..." for what is wrong, and in the end
  "RESULT checks failures".
===========================================================================*/
#include "exwbem_threads_hostmodel.h"
#include "../../modules/exwbem/exwbem_calls.c"

#define REFUSED        ((HRESULT)0x80041058L)
#define REFUSED_INSIDE ((HRESULT)0x80041003L)
#define NO_MEMORY      ((HRESULT)0x80041006L)

const EXWMI_GUID kIidUnknown = EXWMI_IID_UNKNOWN;
LONG volatile    g_liveObjects;
static BOOL      g_isTheService = TRUE;
HMODULE GetModuleHandleW(LPCWSTR name) { (void)name; return g_isTheService ? (HMODULE)0x9 : NULL; }

static BOOL IsIn(LPCWSTR text, char letter) { while (*text != 0 && *text != (WCHAR)letter) text++; return *text != 0; }

/* exwbem_answers.c: what the service is to ask instead, and what the program gets. */
#define TEXT_2   ((BSTR)0x102)
#define ITS_SINK ((PVOID)0x201)
static struct _LIKE_QUERY *const kLikeQuery = (struct _LIKE_QUERY *)0x202;
static int g_after, g_cancelled;
static HRESULT g_cancelResult;
HRESULT ExwbemBeforeCalledQuery(QUERY_CALL *call, LPCWSTR language, LPCWSTR text, LONG flags, PVOID sink, BSTR *forTheService)
{
    (void)language; (void)flags;
    call->Query = NULL;
    call->Sink = NULL;
    call->Passed = sink;
    *forTheService = NULL;
    if (text == NULL || text == TEXT_2 || !IsIn(text, 'L')) return S_OK_;
    if (IsIn(text, 'm')) return NO_MEMORY;
    *forTheService = SysAllocString(L"all");
    if (IsIn(text, 'p')) return S_OK_;
    call->Query = kLikeQuery;
    if (sink != NULL) call->Passed = ITS_SINK;
    return S_OK_;
}
HRESULT ExwbemAfterQuery(QUERY_CALL *call, HRESULT result, PVOID *enumerator)
{
    if (call->Query == NULL) return result;
    g_after++;
    if (enumerator != NULL && EXWMI_SUCCEEDED(result)) *enumerator = (PVOID)((BYTE *)*enumerator + 1);
    return result;
}
HRESULT ExwbemCancelLikeQueries(WBEM_SERVICES *services, PVOID sink, HRESULT result)
{
    (void)services; (void)sink;
    g_cancelled++;
    return g_cancelResult != S_OK_ ? g_cancelResult : result;
}

/*---------------------------------------------------------------------------
  WMI's contexts: one object with two interfaces.
---------------------------------------------------------------------------*/
#define ANCESTORS_AT_MOST 4
typedef struct {
    WBEM_CONTEXT   Context;
    WBEM_CAUSALITY Causality;
    LONG           References;
    LONG           Value;                       /* what a program puts into it goes on to the children */
    int            IdCount;
    EXWMI_GUID     Ids[ANCESTORS_AT_MOST];      /* its own first */
} CONTEXT_MODEL;
static long volatile g_contexts;
static long volatile g_nextId;

static CONTEXT_MODEL *ModelOf(WBEM_CAUSALITY *self) { return (CONTEXT_MODEL *)((BYTE *)self - __builtin_offsetof(CONTEXT_MODEL, Causality)); }
static HRESULT ContextQueryInterface(WBEM_CONTEXT *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    CONTEXT_MODEL *context = (CONTEXT_MODEL *)self;
    *object = ExWmiSameGuid(interfaceId, &kIidCausality) ? (PVOID)&context->Causality :
              ExWmiSameGuid(interfaceId, &kIidContext) || ExWmiSameGuid(interfaceId, &kIidUnknown) ? (PVOID)&context->Context : NULL;
    if (*object == NULL) return E_NOINTERFACE_;
    InterlockedIncrement(&context->References);
    return S_OK_;
}
static ULONG ContextAddRef(WBEM_CONTEXT *self) { return (ULONG)InterlockedIncrement(&((CONTEXT_MODEL *)self)->References); }
static ULONG ContextRelease(WBEM_CONTEXT *self)
{
    LONG remaining = InterlockedDecrement(&((CONTEXT_MODEL *)self)->References);
    if (remaining == 0) { GiveMemory(self); __atomic_sub_fetch(&g_contexts, 1, __ATOMIC_SEQ_CST); }
    return (ULONG)remaining;
}
static HRESULT CausalityQueryInterface(WBEM_CAUSALITY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return ContextQueryInterface(&ModelOf(self)->Context, interfaceId, object);
}
static ULONG CausalityAddRef(WBEM_CAUSALITY *self)  { return ContextAddRef(&ModelOf(self)->Context); }
static ULONG CausalityRelease(WBEM_CAUSALITY *self) { return ContextRelease(&ModelOf(self)->Context); }
static HRESULT CausalityGetRequestId(WBEM_CAUSALITY *self, EXWMI_GUID *id) { *id = ModelOf(self)->Ids[0]; return S_OK_; }
static HRESULT CausalityGetParentId(WBEM_CAUSALITY *self, EXWMI_GUID *id)
{
    const EXWMI_GUID none = { 0, 0, 0, { 0 } };
    *id = ModelOf(self)->IdCount > 1 ? ModelOf(self)->Ids[1] : none;
    return ModelOf(self)->IdCount > 1 ? S_OK_ : S_FALSE_;
}
static HRESULT CausalityCreateChild(WBEM_CAUSALITY *self, WBEM_CAUSALITY **child);
static const WBEM_CONTEXT_METHODS kContextMethods = { .QueryInterface = ContextQueryInterface, .AddRef = ContextAddRef, .Release = ContextRelease };
static const WBEM_CAUSALITY_METHODS kCausalityMethods = {
    .QueryInterface = CausalityQueryInterface, .AddRef = CausalityAddRef, .Release = CausalityRelease,
    .GetRequestId = CausalityGetRequestId, .CreateChild = CausalityCreateChild, .GetParentId = CausalityGetParentId
};
static CONTEXT_MODEL *NewContext(const CONTEXT_MODEL *parent)
{
    CONTEXT_MODEL *context = (CONTEXT_MODEL *)TakeMemory(sizeof(*context));
    int index;
    context->Context.Methods = &kContextMethods;
    context->Causality.Methods = &kCausalityMethods;
    context->References = 1;
    context->Ids[0].Data1 = (DWORD)__atomic_add_fetch(&g_nextId, 1, __ATOMIC_SEQ_CST);
    context->IdCount = 1;
    if (parent != NULL) {
        context->Value = parent->Value;
        for (index = 0; index < parent->IdCount && index + 1 < ANCESTORS_AT_MOST; index++) context->Ids[context->IdCount++] = parent->Ids[index];
    }
    __atomic_add_fetch(&g_contexts, 1, __ATOMIC_SEQ_CST);
    return context;
}
static HRESULT CausalityCreateChild(WBEM_CAUSALITY *self, WBEM_CAUSALITY **child)
{
    if (g_noMemory) return NO_MEMORY;
    *child = &NewContext(ModelOf(self))->Causality;
    return S_OK_;
}
HRESULT CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId, PVOID *object)
{
    CONTEXT_MODEL *made;
    HRESULT result;
    (void)outer; (void)context;
    if (g_noMemory || !ExWmiSameGuid(classId, &kClsidContext)) return NO_MEMORY;
    made = NewContext(NULL);
    result = ContextQueryInterface(&made->Context, interfaceId, object);
    ContextRelease(&made->Context);
    return result;
}

/* One of the program's own making: it has nothing but IWbemContext. */
static HRESULT ForeignQueryInterface(WBEM_CONTEXT *self, const EXWMI_GUID *interfaceId, PVOID *object) { (void)self; (void)interfaceId; *object = NULL; return E_NOINTERFACE_; }
static const WBEM_CONTEXT_METHODS kForeignMethods = { .QueryInterface = ForeignQueryInterface };
static WBEM_CONTEXT g_foreign = { &kForeignMethods };

/*---------------------------------------------------------------------------
  Windows 2000's namespace.
---------------------------------------------------------------------------*/
typedef struct { WBEM_SERVICES Services; LONG References; } NAMESPACE_MODEL;
static long volatile g_enumerators;
static PVOID volatile g_contextSeen;            /* what the last call has passed, for the checks one by one */

static ULONG EnumeratorRelease(COM_UNKNOWN *self) { GiveMemory(self); __atomic_sub_fetch(&g_enumerators, 1, __ATOMIC_SEQ_CST); return 0; }
static const COM_UNKNOWN_METHODS kEnumeratorMethods = { .Release = EnumeratorRelease };

typedef struct {
    BSTR           Query;
    CONTEXT_MODEL *Context;                     /* the request's: a child of what the call has passed */
    HRESULT       *Result;                      /* the calling thread's one variable */
    HANDLE         IsDone;
    HANDLE         IsNoted;                     /* only for the model: who is to be the quicker one */
} QUEUED_QUERY;

static CONTEXT_MODEL *ContextOfRequest(PVOID passed, const CONTEXT_MODEL *threadsOwn)
{
    WBEM_CAUSALITY *parent;
    CONTEXT_MODEL *context;
    if (passed == NULL || passed == &g_foreign) return NewContext(threadsOwn);
    ((WBEM_CONTEXT *)passed)->Methods->QueryInterface((WBEM_CONTEXT *)passed, &kIidCausality, (PVOID *)&parent);
    context = NewContext(ModelOf(parent));
    parent->Methods->Release(parent);
    return context;
}

/* The event system's side, on the service's thread. */
static DWORD AskEventSystem(PVOID parameter)
{
    QUEUED_QUERY *query = (QUEUED_QUERY *)parameter;
    HRESULT answer = IsIn(query->Query, 'r') ? REFUSED : S_OK_;
    if (!IsIn(query->Query, 'q')) WaitForSingleObject(query->IsNoted, 0xFFFFFFFFu);
    if (IsIn(query->Query, 'n')) {
        CONTEXT_MODEL *inside = NewContext(query->Context);     /* a query of the event system's own, on this thread */
        ExwbemListenerIsRefused(&inside->Context, REFUSED_INSIDE);
        ContextRelease(&inside->Context);
    }
    if (IsIn(query->Query, 'v')) Check(query->Context->Value == 7, "the program's value is there");
    if (EXWMI_FAILED(answer)) ExwbemListenerIsRefused(&query->Context->Context, answer);
    __atomic_store_n(query->Result, answer, __ATOMIC_SEQ_CST);
    if (IsIn(query->Query, 'q')) SetEvent(query->IsNoted);
    SetEvent(query->IsDone);
    return 0;
}

static ULONG OwnAddRef(WBEM_SERVICES *self) { return (ULONG)InterlockedIncrement(&((NAMESPACE_MODEL *)self)->References); }
static ULONG OwnRelease(WBEM_SERVICES *self) { return (ULONG)InterlockedDecrement(&((NAMESPACE_MODEL *)self)->References); }
static HRESULT OwnQueryInterface(WBEM_SERVICES *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidServices) && !ExWmiSameGuid(interfaceId, &kIidContext)) return E_NOINTERFACE_;
    *object = self;                                             /* it has a third interface, which the module does not know */
    OwnAddRef(self);
    return S_OK_;
}

static HRESULT OwnExecNotificationQueryAsync(WBEM_SERVICES *self, BSTR language, BSTR text, LONG flags, PVOID context, PVOID sink)
{
    HRESULT result = 0, inTheQueue = S_OK_;
    QUEUED_QUERY query = { text, ContextOfRequest(context, NULL), &result, CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
    BOOL isServiceQuicker = IsIn(text, 'q');
    (void)self; (void)language; (void)flags; (void)sink;
    __atomic_store_n(&g_contextSeen, context, __ATOMIC_SEQ_CST);
    CreateThread(NULL, 0, AskEventSystem, &query, 0, NULL);
    if (isServiceQuicker) WaitForSingleObject(query.IsNoted, 0xFFFFFFFFu);
    __atomic_store_n(&result, inTheQueue, __ATOMIC_SEQ_CST);    /* ... over what has been written there */
    if (!isServiceQuicker) SetEvent(query.IsNoted);
    WaitForSingleObject(query.IsDone, 0xFFFFFFFFu);
    ContextRelease(&query.Context->Context);
    free(query.IsDone);
    free(query.IsNoted);
    return __atomic_load_n(&result, __ATOMIC_SEQ_CST);
}
static HRESULT OwnExecNotificationQuery(WBEM_SERVICES *self, BSTR language, BSTR text, LONG flags, PVOID context, PVOID *enumerator)
{
    HRESULT result = OwnExecNotificationQueryAsync(self, language, text, flags, context, NULL);
    COM_UNKNOWN *made;
    *enumerator = NULL;
    if (EXWMI_FAILED(result)) return result;
    made = (COM_UNKNOWN *)TakeMemory(sizeof(*made));
    made->Methods = &kEnumeratorMethods;
    __atomic_add_fetch(&g_enumerators, 1, __ATOMIC_SEQ_CST);
    *enumerator = made;
    return result;
}

/* The others say which one it was, with which parameters. */
#define TEXT_1   ((BSTR)0x101)
#define CONTEXT_ ((PVOID)0x103)
#define OBJECT_1 ((PVOID)0x104)
#define PLACE_1  ((PVOID *)0x105)
#define PLACE_2  ((PVOID *)0x106)
#define FLAGS_   77
static LONG g_called;
#define OWN(number, method, condition, ...) \
static HRESULT Own##method(WBEM_SERVICES *self, __VA_ARGS__) { (void)self; g_called = (condition) ? number : -number; return 1000 + number; }
OWN(3,  OpenNamespace,           name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && (PVOID)opened == (PVOID)PLACE_1 && callResult == PLACE_2,
    BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult)
OWN(4,  CancelAsyncCall,         sink == OBJECT_1, PVOID sink)
OWN(5,  QueryObjectSink,         flags == FLAGS_ && sink == PLACE_1, LONG flags, PVOID *sink)
OWN(6,  GetObject,               path == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && object == PLACE_1 && callResult == PLACE_2,
    BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
OWN(7,  GetObjectAsync,          path == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && sink == OBJECT_1, BSTR path, LONG flags, PVOID context, PVOID sink)
OWN(8,  PutClass,                object == OBJECT_1 && flags == FLAGS_ && context == CONTEXT_ && callResult == PLACE_2, PVOID object, LONG flags, PVOID context, PVOID *callResult)
OWN(9,  PutClassAsync,           object == OBJECT_1 && flags == FLAGS_ && context == CONTEXT_ && sink == PLACE_1, PVOID object, LONG flags, PVOID context, PVOID sink)
OWN(10, DeleteClass,             name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && callResult == PLACE_2, BSTR name, LONG flags, PVOID context, PVOID *callResult)
OWN(11, DeleteClassAsync,        name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && sink == OBJECT_1, BSTR name, LONG flags, PVOID context, PVOID sink)
OWN(12, CreateClassEnum,         name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && enumerator == PLACE_1, BSTR name, LONG flags, PVOID context, PVOID *enumerator)
OWN(13, CreateClassEnumAsync,    name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && sink == OBJECT_1, BSTR name, LONG flags, PVOID context, PVOID sink)
OWN(14, PutInstance,             object == OBJECT_1 && flags == FLAGS_ && context == CONTEXT_ && callResult == PLACE_2, PVOID object, LONG flags, PVOID context, PVOID *callResult)
OWN(15, PutInstanceAsync,        object == OBJECT_1 && flags == FLAGS_ && context == CONTEXT_ && sink == PLACE_1, PVOID object, LONG flags, PVOID context, PVOID sink)
OWN(16, DeleteInstance,          name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && callResult == PLACE_2, BSTR name, LONG flags, PVOID context, PVOID *callResult)
OWN(17, DeleteInstanceAsync,     name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && sink == OBJECT_1, BSTR name, LONG flags, PVOID context, PVOID sink)
OWN(18, CreateInstanceEnum,      name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && enumerator == PLACE_1, BSTR name, LONG flags, PVOID context, PVOID *enumerator)
OWN(19, CreateInstanceEnumAsync, name == TEXT_1 && flags == FLAGS_ && context == CONTEXT_ && sink == OBJECT_1, BSTR name, LONG flags, PVOID context, PVOID sink)
OWN(20, ExecQuery,               language == TEXT_1 && query == TEXT_2 && flags == FLAGS_ && context == CONTEXT_ && enumerator == PLACE_1,
    BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator)
OWN(21, ExecQueryAsync,          language == TEXT_1 && query == TEXT_2 && flags == FLAGS_ && context == CONTEXT_ && sink == OBJECT_1,
    BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink)
OWN(24, ExecMethod,              path == TEXT_1 && method == TEXT_2 && flags == FLAGS_ && context == CONTEXT_ && input == OBJECT_1 && output == PLACE_1 && callResult == PLACE_2,
    BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output, PVOID *callResult)
OWN(25, ExecMethodAsync,         path == TEXT_1 && method == TEXT_2 && flags == FLAGS_ && context == CONTEXT_ && input == OBJECT_1 && sink == PLACE_1,
    BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID sink)

static const WBEM_SERVICES_METHODS kOwnMethods = {
    OwnQueryInterface, OwnAddRef, OwnRelease, OwnOpenNamespace, OwnCancelAsyncCall, OwnQueryObjectSink, OwnGetObject, OwnGetObjectAsync,
    OwnPutClass, OwnPutClassAsync, OwnDeleteClass, OwnDeleteClassAsync, OwnCreateClassEnum, OwnCreateClassEnumAsync,
    OwnPutInstance, OwnPutInstanceAsync, OwnDeleteInstance, OwnDeleteInstanceAsync, OwnCreateInstanceEnum, OwnCreateInstanceEnumAsync,
    OwnExecQuery, OwnExecQueryAsync, OwnExecNotificationQuery, OwnExecNotificationQueryAsync, OwnExecMethod, OwnExecMethodAsync
};
static NAMESPACE_MODEL g_own = { { &kOwnMethods }, 1 };

/* One that says which query it has got, and gives an enumerator for it. */
static BSTR g_asked;
static PVOID g_askedSink;
static HRESULT LikeExecQuery(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator)
{
    (void)self; (void)language; (void)flags; (void)context;
    g_asked = SysAllocString(query);
    *enumerator = (PVOID)0x300;
    return IsIn(query, 'r') ? REFUSED : S_OK_;
}
static HRESULT LikeExecQueryAsync(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink)
{
    (void)self; (void)language; (void)flags; (void)context;
    g_asked = SysAllocString(query);
    g_askedSink = sink;
    return S_OK_;
}
static HRESULT LikeCancelAsyncCall(WBEM_SERVICES *self, PVOID sink) { (void)self; return sink == ITS_SINK ? S_OK_ : (HRESULT)0x80041002L; }
static const WBEM_SERVICES_METHODS kLikeMethods = {
    .QueryInterface = OwnQueryInterface, .AddRef = OwnAddRef, .Release = OwnRelease, .ExecQuery = LikeExecQuery, .ExecQueryAsync = LikeExecQueryAsync,
    .CancelAsyncCall = LikeCancelAsyncCall
};
static NAMESPACE_MODEL g_like = { { &kLikeMethods }, 1 };

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static BOOL HasAsked(LPCWSTR text)
{
    BOOL has = g_asked != NULL && LengthOf(g_asked) == LengthOf(text) && memcmp(g_asked, text, LengthOf(text) * sizeof(WCHAR)) == 0;
    SysFreeString(g_asked);
    g_asked = NULL;
    return has;
}
static void TestLike(void)
{
    WBEM_SERVICES *called = (WBEM_SERVICES *)ExwbemServerForStub((COM_UNKNOWN *)&g_like);
    PVOID enumerator = NULL, sink = (PVOID)0x400;
    Check(called->Methods->ExecQuery(called, NULL, (BSTR)L"plain", 0, NULL, &enumerator) == S_OK_ && HasAsked(L"plain") && enumerator == (PVOID)0x300 && g_after == 0,
          "a query without LIKE goes on as it is");
    Check(called->Methods->ExecQuery(called, NULL, (BSTR)L"L", 0, NULL, &enumerator) == S_OK_ && HasAsked(L"all") && enumerator == (PVOID)0x301 && g_after == 1,
          "with LIKE another one is asked, and its answers go through an enumerator of the module's");
    Check(called->Methods->ExecQuery(called, NULL, (BSTR)L"Lp", 0, NULL, &enumerator) == S_OK_ && HasAsked(L"all") && enumerator == (PVOID)0x300 && g_after == 1,
          "who wants the class alone gets it as it is");
    Check(called->Methods->ExecQuery(called, NULL, (BSTR)L"Lm", 0, NULL, &enumerator) == NO_MEMORY && g_asked == NULL && g_after == 1, "without memory nothing is asked");
    Check(called->Methods->ExecQueryAsync(called, NULL, (BSTR)L"plain", 0, NULL, sink) == S_OK_ && HasAsked(L"plain") && g_askedSink == sink, "with a sink: the program's");
    Check(called->Methods->ExecQueryAsync(called, NULL, (BSTR)L"L", 0, NULL, sink) == S_OK_ && HasAsked(L"all") && g_askedSink == ITS_SINK && g_after == 2, "... or one in front of it");
    Check(called->Methods->ExecQueryAsync(called, NULL, (BSTR)L"L", 0, NULL, NULL) == S_OK_ && HasAsked(L"all") && g_askedSink == NULL, "none stays none");
    g_cancelled = 0;
    Check(called->Methods->CancelAsyncCall(called, sink) == S_OK_ && g_cancelled == 1, "what has ended already is no error");
    g_cancelResult = REFUSED;
    Check(called->Methods->CancelAsyncCall(called, sink) == REFUSED, "... what else goes wrong is one");
    g_cancelResult = S_OK_;
    Check(called->Methods->Release(called) == 0 && g_like.References == 1, "it goes with the stub, too");
}

static void TestPassedOn(WBEM_SERVICES *called)
{
    const WBEM_SERVICES_METHODS *of = called->Methods;
    static const LONG kNumbers[] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 24, 25 };
    size_t index;
    for (index = 0; index < sizeof(kNumbers) / sizeof(kNumbers[0]); index++) {
        LONG number = kNumbers[index];
        HRESULT result =
            number == 3  ? of->OpenNamespace(called, TEXT_1, FLAGS_, CONTEXT_, (WBEM_SERVICES **)PLACE_1, PLACE_2) :
            number == 4  ? of->CancelAsyncCall(called, OBJECT_1) :
            number == 5  ? of->QueryObjectSink(called, FLAGS_, PLACE_1) :
            number == 6  ? of->GetObject(called, TEXT_1, FLAGS_, CONTEXT_, PLACE_1, PLACE_2) :
            number == 7  ? of->GetObjectAsync(called, TEXT_1, FLAGS_, CONTEXT_, OBJECT_1) :
            number == 8  ? of->PutClass(called, OBJECT_1, FLAGS_, CONTEXT_, PLACE_2) :
            number == 9  ? of->PutClassAsync(called, OBJECT_1, FLAGS_, CONTEXT_, PLACE_1) :
            number == 10 ? of->DeleteClass(called, TEXT_1, FLAGS_, CONTEXT_, PLACE_2) :
            number == 11 ? of->DeleteClassAsync(called, TEXT_1, FLAGS_, CONTEXT_, OBJECT_1) :
            number == 12 ? of->CreateClassEnum(called, TEXT_1, FLAGS_, CONTEXT_, PLACE_1) :
            number == 13 ? of->CreateClassEnumAsync(called, TEXT_1, FLAGS_, CONTEXT_, OBJECT_1) :
            number == 14 ? of->PutInstance(called, OBJECT_1, FLAGS_, CONTEXT_, PLACE_2) :
            number == 15 ? of->PutInstanceAsync(called, OBJECT_1, FLAGS_, CONTEXT_, PLACE_1) :
            number == 16 ? of->DeleteInstance(called, TEXT_1, FLAGS_, CONTEXT_, PLACE_2) :
            number == 17 ? of->DeleteInstanceAsync(called, TEXT_1, FLAGS_, CONTEXT_, OBJECT_1) :
            number == 18 ? of->CreateInstanceEnum(called, TEXT_1, FLAGS_, CONTEXT_, PLACE_1) :
            number == 19 ? of->CreateInstanceEnumAsync(called, TEXT_1, FLAGS_, CONTEXT_, OBJECT_1) :
            number == 20 ? of->ExecQuery(called, TEXT_1, TEXT_2, FLAGS_, CONTEXT_, PLACE_1) :
            number == 21 ? of->ExecQueryAsync(called, TEXT_1, TEXT_2, FLAGS_, CONTEXT_, OBJECT_1) :
            number == 24 ? of->ExecMethod(called, TEXT_1, TEXT_2, FLAGS_, CONTEXT_, OBJECT_1, PLACE_1, PLACE_2) :
                           of->ExecMethodAsync(called, TEXT_1, TEXT_2, FLAGS_, CONTEXT_, OBJECT_1, PLACE_1);
        Check(g_called == number && result == 1000 + number, "method %d goes on as it is: %d, %d", (int)number, (int)g_called, (int)result);
    }
}

static HRESULT Ask(WBEM_SERVICES *called, LPCWSTR text, PVOID context, PVOID *enumerator)
{
    BSTR query = SysAllocString(text);
    HRESULT result = enumerator != NULL ? called->Methods->ExecNotificationQuery(called, NULL, query, 0, context, enumerator)
                                        : called->Methods->ExecNotificationQueryAsync(called, NULL, query, 0, context, NULL);
    SysFreeString(query);
    return result;
}
static void LetGo(PVOID enumerator) { if (enumerator != NULL) ((COM_UNKNOWN *)enumerator)->Methods->Release((COM_UNKNOWN *)enumerator); }

static void TestOneByOne(WBEM_SERVICES *called)
{
    static const struct { LPCWSTR Query; HRESULT Result; } kCases[] = {
        { L"o", S_OK_ }, { L"r", REFUSED }, { L"oq", S_OK_ }, { L"rq", REFUSED }, { L"on", S_OK_ }, { L"rn", REFUSED }, { L"oqn", S_OK_ }, { L"rqn", REFUSED }
    };
    CONTEXT_MODEL *programs = NewContext(NULL);
    PVOID enumerator;
    size_t index;
    int kind;
    programs->Value = 7;
    Check(OwnExecNotificationQueryAsync(&g_own.Services, NULL, (BSTR)L"rq", 0, NULL, NULL) == S_OK_, "the model loses an answer, as Windows 2000 does");
    for (kind = 0; kind < 2; kind++) for (index = 0; index < sizeof(kCases) / sizeof(kCases[0]); index++) {
        PVOID context = kind == 0 ? NULL : (PVOID)&programs->Context;
        enumerator = (PVOID)0x1;
        Check(Ask(called, kCases[index].Query, context, &enumerator) == kCases[index].Result, "what a call says: %d, %d", kind, (int)index);
        Check((enumerator != NULL) == (kCases[index].Result == S_OK_), "... and what it brings: %d, %d", kind, (int)index);
        LetGo(enumerator);
        Check(Ask(called, kCases[index].Query, context, NULL) == kCases[index].Result, "the same with a sink: %d, %d", kind, (int)index);
        Check(g_contextSeen != context && g_contextSeen != NULL, "the call has a context of its own: %d, %d", kind, (int)index);
        Check(g_calls == NULL && g_enumerators == 0 && g_contexts == 1 && programs->References == 1, "nothing is left of it: %d, %d", kind, (int)index);
    }
    Check(Ask(called, L"ov", &programs->Context, NULL) == S_OK_ && Ask(called, L"rqv", &programs->Context, NULL) == REFUSED, "the program's context goes with it");

    Check(Ask(called, L"r", &g_foreign, NULL) == REFUSED && g_contextSeen == &g_foreign, "a context of another kind stays as it is");
    g_noMemory = TRUE;
    Check(Ask(called, L"r", NULL, NULL) == REFUSED && g_contextSeen == NULL, "without memory it is as on Windows 2000");
    Check(Ask(called, L"o", &programs->Context, NULL) == S_OK_ && g_contextSeen == &programs->Context, "... also with a context");
    g_noMemory = FALSE;
    ExwbemListenerIsRefused(NULL, REFUSED);
    ExwbemListenerIsRefused(&programs->Context, REFUSED);
    ExwbemListenerIsRefused(&g_foreign, REFUSED);
    Check(g_calls == NULL, "nobody has asked, and nobody is told");
    ContextRelease(&programs->Context);
}

static void TestObject(void)
{
    COM_UNKNOWN *server = (COM_UNKNOWN *)&g_own, *inFront;
    WBEM_SERVICES *called, *same;
    PVOID other;
    static const EXWMI_GUID nothing = { 1, 2, 3, { 4 } };
    g_isTheService = FALSE;
    Check(ExwbemServerForStub(server) == NULL && g_own.References == 1, "a provider's program keeps its own objects");
    g_isTheService = TRUE;
    g_noMemory = TRUE;
    Check(ExwbemServerForStub(server) == NULL && g_own.References == 1, "so does the service without memory");
    g_noMemory = FALSE;
    inFront = ExwbemServerForStub(server);
    if (!Check(inFront != NULL && g_own.References == 2 && g_liveObjects == 1, "the service's gets one in front")) return;
    Check(inFront->Methods->QueryInterface(inFront, &kIidServices, (PVOID *)&called) == S_OK_ && (PVOID)called == (PVOID)inFront, "the stub asks for the namespace");
    Check(inFront->Methods->Release(inFront) == 1, "... and has it alone");
    Check(called->Methods->QueryInterface(called, &kIidUnknown, (PVOID *)&same) == S_OK_ && same == called, "it is itself");
    same->Methods->Release(same);
    Check(called->Methods->QueryInterface(called, &kIidContext, &other) == S_OK_ && other == (PVOID)&g_own, "what else there is the service's has");
    OwnRelease((WBEM_SERVICES *)other);
    Check(called->Methods->QueryInterface(called, &nothing, &other) == E_NOINTERFACE_ && other == NULL, "... or has not");
    TestPassedOn(called);
    TestOneByOne(called);
    Check(called->Methods->Release(called) == 0 && g_own.References == 1 && g_liveObjects == 0, "it goes with the stub");
}

#define THREADS 8
static WBEM_SERVICES *g_calledByAll;
static CONTEXT_MODEL *g_sharedContext;
typedef struct { DWORD Rounds; unsigned int Seed; } WORKER;
static void *Work(void *parameter)
{
    static const LPCWSTR kQueries[] = { L"o", L"r", L"oq", L"rq", L"on", L"rn", L"oqn", L"rqn" };
    WORKER *worker = (WORKER *)parameter;
    DWORD round;
    for (round = 0; round < worker->Rounds; round++) {
        LPCWSTR query = kQueries[rand_r(&worker->Seed) % 8];
        PVOID context = rand_r(&worker->Seed) % 2 != 0 ? (PVOID)&g_sharedContext->Context : NULL, enumerator = NULL;
        HRESULT expected = IsIn(query, 'r') ? REFUSED : S_OK_;
        BOOL hasSink = rand_r(&worker->Seed) % 2 != 0;
        Check(Ask(g_calledByAll, query, context, hasSink ? NULL : &enumerator) == expected, "each learns his own answer");
        Check((enumerator != NULL) == (!hasSink && expected == S_OK_), "... and has what goes with it");
        LetGo(enumerator);
    }
    return NULL;
}
static void TestManyAtOnce(DWORD rounds, unsigned int seed)
{
    pthread_t threads[THREADS];
    WORKER workers[THREADS];
    int index;
    g_calledByAll = (WBEM_SERVICES *)ExwbemServerForStub((COM_UNKNOWN *)&g_own);
    g_sharedContext = NewContext(NULL);
    for (index = 0; index < THREADS; index++) {
        workers[index].Rounds = rounds;
        workers[index].Seed = seed + (unsigned)index;
        pthread_create(&threads[index], NULL, Work, &workers[index]);
    }
    for (index = 0; index < THREADS; index++) pthread_join(threads[index], NULL);
    Check(AwaitNoThread(), "no thread is left");
    ContextRelease(&g_sharedContext->Context);
    g_calledByAll->Methods->Release(g_calledByAll);
}

int main(int count, char **arguments)
{
    DWORD rounds = count > 1 ? (DWORD)atoi(arguments[1]) : 1000;
    unsigned int seed = count > 2 ? (unsigned)atoi(arguments[2]) : 1;
    ExwbemPrepareCalls();
    TestObject();
    TestLike();
    TestManyAtOnce(rounds, seed);
    Check(g_calls == NULL && g_liveObjects == 0 && g_contexts == 0 && g_enumerators == 0 && g_own.References == 1,
          "nothing is left: %d, %ld, %ld, %d", (int)g_liveObjects, g_contexts, g_enumerators, (int)g_own.References);
    Check(g_blocks == 0, "every block of memory has been given back: %ld", g_blocks);
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
