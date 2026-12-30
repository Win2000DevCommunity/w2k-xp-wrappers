/*===========================================================================
  exwbem_subsystem_hostdriver.c -- who begins to listen to WMI's events and who ends
  (modules/exwbem/exwbem_subsystem.c), on the build host: exwbem_subsystem_hosttest.py builds
  this and runs it, with the address and undefined behaviour sanitizers, and once more with
  the thread sanitizer.

  The module is part of this file. Around it: Windows (exwbem_threads_hostmodel.h), and a model
  of Windows 2000's event system. That one keeps the sink it is given, by its address; tells it
  an error before it returns the error, after a message that something has been let go; and
  lets a sink go by itself when it ends.

  A query is one letter: "o" is taken, "n" is refused because its class is not there, "p" for
  a property, "a" for another reason.

  Usage:  driver ROUNDS SEED.  Lines "FAIL ..." for what is wrong, and in the end
  "RESULT checks failures".
===========================================================================*/
#include "exwbem_threads_hostmodel.h"
#include "../../modules/exwbem/exwbem_subsystem.c"

#define WBEM_S_OPERATION_CANCELLED_     0x40006
#define REFUSED                         ((HRESULT)0x80041003L)

/*---------------------------------------------------------------------------
  The parts of ExWbem.dll beside this one.
---------------------------------------------------------------------------*/
const EXWMI_GUID kIidUnknown = EXWMI_IID_UNKNOWN;
LONG volatile g_liveObjects;
static long volatile g_eventsTold[2], g_switchedOn;             /* begun and ended; places left with a listener */
static BOOL volatile g_isAnyoneListening = TRUE;

BOOL ExwbemIsForSubscription(LPCWSTR query) { return query[0] == 'f'; }
BOOL ExwbemIsEventWanted(LPCWSTR className) { (void)className; return g_isAnyoneListening; }
SELF_EVENT *ExwbemBeginEvent(LPCWSTR className)
{
    if (!g_isAnyoneListening) return NULL;
    __atomic_add_fetch(&g_eventsTold[className[8] == 'C'], 1, __ATOMIC_SEQ_CST);       /* MSFT_WmiCancelNotificationSink */
    return NULL;
}
void ExwbemPutNamespace(SELF_EVENT *event, LPCWSTR name) { (void)event; (void)name; }
void ExwbemPutText(SELF_EVENT *event, LPCWSTR property, LPCWSTR text) { (void)event; (void)property; (void)text; }
void ExwbemPutAddress(SELF_EVENT *event, LPCWSTR property, const void *address) { (void)event; (void)property; (void)address; }
void ExwbemGiveEvent(SELF_EVENT *event) { (void)event; }
void ExwbemEnterPlace(LISTENING_PLACE *place) { (void)place; }
void ExwbemLeavePlace(LISTENING_PLACE *place, BOOL listens) { (void)place; if (listens) __atomic_add_fetch(&g_switchedOn, 1, __ATOMIC_SEQ_CST); }
BOOL ExwbemQueryOfSink(const WBEM_OBJECT_SINK *sink, BSTR *namespaceName, BSTR *query)
{
    (void)sink;
    *namespaceName = SysAllocString(L"root");
    *query = SysAllocString(L"o");
    return TRUE;
}
/* "n": the class is asked for, and is not there. */
BOOL LookAtClasses(LPCWSTR text, BOOL (*isFine)(LPCWSTR className, PVOID context), PVOID context) { return isFine(text[0] == 'n' ? L"None" : L"There", context); }

static long volatile g_connections;
static ULONG ReleaseNamespace(WBEM_SERVICES *self) { (void)self; return (ULONG)__atomic_sub_fetch(&g_connections, 1, __ATOMIC_SEQ_CST); }
static ULONG ReleaseObject(WBEM_OBJECT *self) { GiveMemory(self); return 0; }
static const WBEM_OBJECT_METHODS kObjectMethods = { .Release = ReleaseObject };
static HRESULT GetFromNamespace(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
{
    WBEM_OBJECT *definition;
    (void)self; (void)flags; (void)context; (void)callResult;
    if (path[0] != 'T') return WBEM_E_NOT_FOUND_;
    definition = (WBEM_OBJECT *)TakeMemory(sizeof(*definition));
    definition->Methods = &kObjectMethods;
    *object = definition;
    return S_OK_;
}
static const WBEM_SERVICES_METHODS kNamespaceMethods = { .Release = ReleaseNamespace, .GetObject = GetFromNamespace };
static WBEM_SERVICES g_namespace = { &kNamespaceMethods };
HRESULT ExWmiConnectInside(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    (void)namespacePath;
    __atomic_add_fetch(&g_connections, 1, __ATOMIC_SEQ_CST);
    *services = &g_namespace;
    return S_OK_;
}

/*---------------------------------------------------------------------------
  Windows 2000's event system.
---------------------------------------------------------------------------*/
#define KEPT_AT_MOST 64
typedef struct { EVENT_SUBSYSTEM Subsystem; LONG References; } OWN_SUBSYSTEM;
static WBEM_OBJECT_SINK *g_kept[KEPT_AT_MOST];
static pthread_mutex_t   g_keptLock = PTHREAD_MUTEX_INITIALIZER;
static long volatile     g_ownObjects;
static BOOL volatile     g_isSlow;                              /* the registration takes a while */

/* Takes one of them out, or any; NULL: it is not there. */
static WBEM_OBJECT_SINK *TakeKept(const WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT_SINK *kept = NULL;
    int place;
    pthread_mutex_lock(&g_keptLock);
    for (place = 0; place < KEPT_AT_MOST && kept == NULL; place++) if (g_kept[place] != NULL && (sink == NULL || g_kept[place] == sink)) {
        kept = g_kept[place];
        g_kept[place] = NULL;
    }
    pthread_mutex_unlock(&g_keptLock);
    return kept;
}
/* One that has a query already gets one more, and stays one. */
static void Keep(WBEM_OBJECT_SINK *sink)
{
    int place, empty = -1;
    pthread_mutex_lock(&g_keptLock);
    for (place = 0; place < KEPT_AT_MOST && g_kept[place] != sink; place++) if (g_kept[place] == NULL) empty = place;
    if (place == KEPT_AT_MOST) {
        if (empty < 0) abort();
        sink->Methods->AddRef(sink);
        g_kept[empty] = sink;
    }
    pthread_mutex_unlock(&g_keptLock);
}

static HRESULT OwnQueryInterface(EVENT_SUBSYSTEM *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    (void)self; (void)interfaceId; (void)object;
    return E_NOINTERFACE_;
}
static ULONG OwnAddRef(EVENT_SUBSYSTEM *self) { return (ULONG)InterlockedIncrement(&((OWN_SUBSYSTEM *)self)->References); }
static ULONG OwnRelease(EVENT_SUBSYSTEM *self)
{
    LONG remaining = InterlockedDecrement(&((OWN_SUBSYSTEM *)self)->References);
    if (remaining == 0) { GiveMemory(self); __atomic_sub_fetch(&g_ownObjects, 1, __ATOMIC_SEQ_CST); }
    return (ULONG)remaining;
}
static HRESULT OwnRegister(EVENT_SUBSYSTEM *self, LPCWSTR namespaceName, LPCWSTR language, LPCWSTR query, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink)
{
    HRESULT result = query[0] == 'n' || query[0] == 'p' ? WBEM_E_NOT_FOUND_ : query[0] == 'a' ? REFUSED : S_OK_;
    (void)self; (void)namespaceName; (void)language; (void)flags; (void)context;
    sink->Methods->AddRef(sink);                                /* its consumer, for a while */
    if (g_isSlow) usleep(2000);
    if (result == S_OK_) Keep(sink);
    else {
        sink->Methods->SetStatus(sink, 0, WBEM_S_OPERATION_CANCELLED_, NULL, NULL);
        sink->Methods->SetStatus(sink, 0, result, NULL, NULL);
    }
    sink->Methods->Release(sink);
    return result;
}
static HRESULT OwnRemove(EVENT_SUBSYSTEM *self, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT_SINK *kept = TakeKept(sink);
    (void)self;
    if (kept == NULL) return WBEM_E_NOT_FOUND_;
    kept->Methods->Release(kept);
    return S_OK_;
}
/* All are told that it is over. */
static HRESULT OwnShutdown(EVENT_SUBSYSTEM *self)
{
    WBEM_OBJECT_SINK *kept;
    (void)self;
    while ((kept = TakeKept(NULL)) != NULL) {
        kept->Methods->SetStatus(kept, 0, WBEM_E_CALL_CANCELLED_, NULL, NULL);
        kept->Methods->Release(kept);
    }
    return S_OK_;
}
static const EVENT_SUBSYSTEM_METHODS kOwnMethods = {
    .QueryInterface = OwnQueryInterface, .AddRef = OwnAddRef, .Release = OwnRelease, .RegisterNotificationSink = OwnRegister,
    .RemoveNotificationSink = OwnRemove, .Shutdown = OwnShutdown
};

/* What the core gets: the module's object, with the model behind it. */
static EVENT_SUBSYSTEM *NewSubsystem(void)
{
    OWN_SUBSYSTEM *own = (OWN_SUBSYSTEM *)TakeMemory(sizeof(*own));
    PVOID object = own;
    own->Subsystem.Methods = &kOwnMethods;
    own->References = 1;
    __atomic_add_fetch(&g_ownObjects, 1, __ATOMIC_SEQ_CST);
    ExwbemPutInFrontOfEventSystem(&kIidEventSubsystem, &object);
    return (EVENT_SUBSYSTEM *)object;
}

/*---------------------------------------------------------------------------
  A program, as the core has it.
---------------------------------------------------------------------------*/
typedef struct { WBEM_OBJECT_SINK Sink; LONG References; LONG Objects, StatusCount; HRESULT Statuses[8], Refusal; } PROGRAM;
/* exwbem_calls.c: what his call returns. The context of a program here is the program. */
void ExwbemListenerIsRefused(PVOID context, HRESULT reason) { ((PROGRAM *)context)->Refusal = reason; }
static ULONG ProgramAddRef(WBEM_OBJECT_SINK *self) { return (ULONG)InterlockedIncrement(&((PROGRAM *)self)->References); }
static ULONG ProgramRelease(WBEM_OBJECT_SINK *self) { return (ULONG)InterlockedDecrement(&((PROGRAM *)self)->References); }
static HRESULT ProgramIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    (void)objects;
    __atomic_add_fetch(&((PROGRAM *)self)->Objects, count, __ATOMIC_SEQ_CST);
    return S_OK_;
}
static HRESULT ProgramSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT result, BSTR text, WBEM_OBJECT *object)
{
    LONG place = InterlockedIncrement(&((PROGRAM *)self)->StatusCount) - 1;
    (void)text; (void)object;
    if (flags == 0 && place < 8) __atomic_store_n(&((PROGRAM *)self)->Statuses[place], result, __ATOMIC_SEQ_CST);
    return S_OK_;
}
static const WBEM_OBJECT_SINK_METHODS kProgramMethods = {
    .AddRef = ProgramAddRef, .Release = ProgramRelease, .Indicate = ProgramIndicate, .SetStatus = ProgramSetStatus
};
static void BeginProgram(PROGRAM *program)
{
    memset(program, 0, sizeof(*program));
    program->Sink.Methods = &kProgramMethods;
    program->References = 1;
}
static HRESULT Listen(EVENT_SUBSYSTEM *subsystem, LPCWSTR query, PROGRAM *program)
{
    return subsystem->Methods->RegisterNotificationSink(subsystem, L"root", L"WQL", query, 0, program, &program->Sink);
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void TestOneByOne(void)
{
    static const struct { LPCWSTR Query; HRESULT Result; } kRefused[] = { { L"n", WBEM_E_INVALID_CLASS_ }, { L"p", WBEM_E_NOT_FOUND_ }, { L"a", REFUSED } };
    EVENT_SUBSYSTEM *subsystem = NewSubsystem(), *same;
    PROGRAM program;
    LISTENER *listener;
    WBEM_OBJECT_SINK *kept;
    PVOID object;
    int index;
    Check(subsystem->Methods->QueryInterface(subsystem, &kIidEventSubsystem, (PVOID *)&same) == S_OK_ && same == subsystem, "it is itself");
    subsystem->Methods->Release(same);
    Check(subsystem->Methods->QueryInterface(subsystem, &kIidObjectSink, &object) == E_NOINTERFACE_, "... and nothing else");
    for (index = 0; index < 3; index++) {
        BeginProgram(&program);
        Check(Listen(subsystem, kRefused[index].Query, &program) == kRefused[index].Result, "refused: %d", index);
        Check(program.StatusCount == 1 && program.Statuses[0] == kRefused[index].Result, "the program hears why, once: %d, %d", index, (int)program.StatusCount);
        Check(program.Refusal == kRefused[index].Result, "... and so does his call: %d", index);
        Check(program.References == 1 && g_listeners == NULL, "nothing is left of it: %d", index);
    }
    BeginProgram(&program);
    Check(Listen(subsystem, L"o", &program) == S_OK_ && program.StatusCount == 0 && program.Refusal == S_OK_, "somebody listens");
    listener = FindListener(&program.Sink);
    Check(listener != NULL && listener == g_listeners && listener->References == 2, "it is known who");
    kept = &listener->Sink;
    kept->Methods->Indicate(kept, 3, NULL);
    Check(program.Objects == 3, "events come");
    kept->Methods->SetStatus(kept, 0, (HRESULT)0x80041061L, NULL, NULL);        /* too many of them, on the same thread */
    Check(program.StatusCount == 1 && program.Statuses[0] == (HRESULT)0x80041061L, "... and what else there is to say");
    kept->Methods->Release(kept);
    Check(subsystem->Methods->RemoveNotificationSink(subsystem, &program.Sink) == S_OK_ && program.References == 1 && g_listeners == NULL, "he ends");
    Check(subsystem->Methods->RemoveNotificationSink(subsystem, &program.Sink) == WBEM_E_NOT_FOUND_, "... once");

    BeginProgram(&program);
    Listen(subsystem, L"o", &program);
    Check(Listen(subsystem, L"o", &program) == S_OK_ && g_listeners != NULL && g_listeners->Next == NULL, "one sink with two queries is one listener");
    Check(subsystem->Methods->RemoveNotificationSink(subsystem, &program.Sink) == S_OK_ && program.References == 1 && g_listeners == NULL, "... and ends with both");

    BeginProgram(&program);
    Listen(subsystem, L"o", &program);
    program.Sink.Methods->AddRef(&program.Sink);
    ExwbemEndListening(&program.Sink);
    Check(AwaitNoThread() && program.References == 1 && program.StatusCount == 1 && program.Statuses[0] == WBEM_E_CALL_CANCELLED_, "his listening is ended for him");
    g_noThreads = TRUE;
    BeginProgram(&program);
    Listen(subsystem, L"o", &program);
    program.Sink.Methods->AddRef(&program.Sink);
    ExwbemEndListening(&program.Sink);
    Check(program.StatusCount == 0 && program.References == 2, "without a thread he listens on");
    g_noThreads = FALSE;
    subsystem->Methods->RemoveNotificationSink(subsystem, &program.Sink);

    g_noMemory = TRUE;
    BeginProgram(&program);
    Check(Listen(subsystem, L"a", &program) == REFUSED && program.StatusCount == 2 && program.Statuses[1] == REFUSED, "without memory it is as on Windows 2000");
    g_noMemory = FALSE;
    BeginProgram(&program);
    Listen(subsystem, L"o", &program);
    subsystem->Methods->Shutdown(subsystem);
    Check(program.References == 1 && program.StatusCount == 1 && program.Statuses[0] == WBEM_E_CALL_CANCELLED_, "the service ends");
    Listen(subsystem, L"o", &program);
    program.Sink.Methods->AddRef(&program.Sink);
    ExwbemEndListening(&program.Sink);
    Check(AwaitNoThread() && program.StatusCount == 1, "... and then nobody's is ended any more");
    subsystem->Methods->RemoveNotificationSink(subsystem, &program.Sink);
    subsystem->Methods->Release(subsystem);
    Check(g_ownObjects == 0 && g_front == NULL, "nothing holds the event system");
}

/* Somebody is ended from outside while his query is still being registered. */
static EVENT_SUBSYSTEM *g_subsystem;
static PROGRAM g_slow;
static void *EndSlowOne(void *unused)
{
    WBEM_OBJECT_SINK *sink = NULL;
    (void)unused;
    while (sink == NULL) {
        LISTENER *listener = FindListener(&g_slow.Sink);
        if (listener != NULL) sink = &listener->Sink;
    }
    sink->Methods->SetStatus(sink, 0, WBEM_E_CALL_CANCELLED_, NULL, NULL);
    sink->Methods->Release(sink);
    return NULL;
}
static void TestFromOutside(void)
{
    pthread_t thread;
    g_subsystem = NewSubsystem();
    BeginProgram(&g_slow);
    g_isSlow = TRUE;
    pthread_create(&thread, NULL, EndSlowOne, NULL);
    Check(Listen(g_subsystem, L"o", &g_slow) == S_OK_, "it is registered");
    pthread_join(thread, NULL);
    g_isSlow = FALSE;
    Check(g_slow.StatusCount == 1 && g_slow.Statuses[0] == WBEM_E_CALL_CANCELLED_, "what another thread says is not kept back");
    g_subsystem->Methods->RemoveNotificationSink(g_subsystem, &g_slow.Sink);
    Check(g_slow.References == 1, "he has ended");
    g_subsystem->Methods->Release(g_subsystem);
}

#define THREADS 8
typedef struct { DWORD Rounds; unsigned int Seed; } WORKER;
static void *Work(void *parameter)
{
    WORKER *worker = (WORKER *)parameter;
    DWORD round;
    for (round = 0; round < worker->Rounds; round++) {
        static const LPCWSTR kQueries[] = { L"o", L"n", L"p", L"a", L"o", L"o", L"f" };
        int what = rand_r(&worker->Seed) % 7, tries;
        BOOL isEnded = rand_r(&worker->Seed) % 3 == 0;
        PROGRAM *program = (PROGRAM *)TakeMemory(sizeof(*program));
        HRESULT expected = what == 1 ? WBEM_E_INVALID_CLASS_ : what == 2 ? WBEM_E_NOT_FOUND_ : what == 3 ? REFUSED : S_OK_, result;
        BeginProgram(program);
        result = Listen(g_subsystem, kQueries[what], program);
        Check(result == expected && program->Refusal == expected, "what it says: %x", (unsigned)result);
        if (result != S_OK_) {
            Check(program->StatusCount == 1 && program->Statuses[0] == expected, "what the program hears: %d", (int)program->StatusCount);
        } else if (isEnded) {
            program->Sink.Methods->AddRef(&program->Sink);
            ExwbemEndListening(&program->Sink);
            for (tries = 0; tries < 5000 && __atomic_load_n(&program->References, __ATOMIC_SEQ_CST) != 1; tries++) usleep(1000);
            Check(program->StatusCount == 1 && program->Statuses[0] == WBEM_E_CALL_CANCELLED_, "he is ended: %d", (int)program->StatusCount);
        } else {
            LISTENER *listener = FindListener(&program->Sink);
            if (Check(listener != NULL, "he is known")) {
                listener->Sink.Methods->Indicate(&listener->Sink, 1, NULL);
                listener->Sink.Methods->Release(&listener->Sink);
            }
            g_subsystem->Methods->RemoveNotificationSink(g_subsystem, &program->Sink);
            Check(program->StatusCount == 0 && program->Objects == 1, "he hears events and nothing else");
        }
        Check(__atomic_load_n(&program->References, __ATOMIC_SEQ_CST) == 1, "his sink has been let go");
        GiveMemory(program);
    }
    return NULL;
}
static void TestManyAtOnce(DWORD rounds, unsigned int seed)
{
    pthread_t threads[THREADS];
    WORKER workers[THREADS];
    int index;
    g_subsystem = NewSubsystem();
    for (index = 0; index < THREADS; index++) {
        workers[index].Rounds = rounds;
        workers[index].Seed = seed + (unsigned)index;
        pthread_create(&threads[index], NULL, Work, &workers[index]);
    }
    for (index = 0; index < THREADS; index++) pthread_join(threads[index], NULL);
    Check(AwaitNoThread(), "no thread is left");
    g_subsystem->Methods->Shutdown(g_subsystem);
    g_subsystem->Methods->Release(g_subsystem);
}

int main(int count, char **arguments)
{
    DWORD rounds = count > 1 ? (DWORD)atoi(arguments[1]) : 1000;
    unsigned int seed = count > 2 ? (unsigned)atoi(arguments[2]) : 1;
    ExwbemPrepareListeners();
    TestOneByOne();
    TestFromOutside();
    TestManyAtOnce(rounds, seed);
    Check(g_listeners == NULL && g_liveObjects == 0 && g_ownObjects == 0 && g_connections == 0, "nothing is left: %d, %ld, %ld", (int)g_liveObjects, g_ownObjects, g_connections);
    Check(g_blocks == 0, "every block of memory has been given back: %ld", g_blocks);
    Check(g_eventsTold[0] >= g_eventsTold[1] && g_eventsTold[1] != 0 && g_switchedOn != 0, "beginnings and ends are told: %ld, %ld", g_eventsTold[0], g_eventsTold[1]);
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
