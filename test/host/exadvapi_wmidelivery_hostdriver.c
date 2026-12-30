/*============================================================================
 * exadvapi_wmidelivery_hostdriver.c -- the WMI service tells its listeners what
 * happens, and nobody else has to wait for them (modules/exadvapi/
 * exadvapi_wmidelivery.c), with real threads.
 *
 * The module's own source is part of this file. Around it stands what it meets in
 * services.exe:
 *
 *   * the kernel32 and advapi32 it calls: threads with a queue of procedure calls
 *     that run while the thread waits for them (APCs), events, tokens, memory. Each
 *     of them can be made to fail;
 *   * the RPC runtime, as far as one asynchronous call needs it. A call connects
 *     first, holding the lock of the binding, for as long as the listener does not
 *     answer; it raises an exception when the listener's process has ended; and
 *     when the listener has answered, the end of the call is reported to the thread
 *     that the call names. A call cannot be completed while the thread that makes
 *     it is still inside the runtime;
 *   * the WMI service, written after WmipDeliverNotification,
 *     WmipNotificationDeliveryApcRoutine, WmipCalcLostEvents and WmipDCCleanup:
 *     its records of the listeners with their references, 128 events at most on
 *     their way to one listener, a restricted token on the thread during a call. A
 *     binding that is freed gives its value to the next listener;
 *   * listeners: some answer at once, some take their time, some do not answer for
 *     a while, some end in the middle -- with calls on their way, or before the
 *     first connection.
 *
 * What is checked: the thread that has something to tell never waits; each listener
 * gets the events in their order, whole, and all but those the service has counted
 * as lost; every call ends exactly once, never too early, on the listener's thread;
 * the token is on the thread during a call and not afterwards; a freed binding is
 * not used; and at the end no thread, no handle and no memory is left. (Without memory
 * for its copy an event is told at once, as Windows 2000 does it, and may overtake others.)
 *
 * Output: "FAIL ..." for each check that fails, then "RESULT <checks> <failures>".
 * Usage: exadvapi_wmidelivery_hostdriver ROUNDS SEED
 *==========================================================================*/
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../modules/exadvapi/exadvapi_wmidelivery.c"

static int g_checks, g_failures;
static pthread_mutex_t g_reportLock = PTHREAD_MUTEX_INITIALIZER;

static void Check(int passed, const char *format, ...)
{
    va_list arguments;
    pthread_mutex_lock(&g_reportLock);
    g_checks++;
    if (!passed && g_failures++ < 40) {
        printf("FAIL ");
        va_start(arguments, format);
        vprintf(format, arguments);
        va_end(arguments);
        printf("\n");
        fflush(stdout);
    }
    pthread_mutex_unlock(&g_reportLock);
}

static double HostMilliseconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec * 1e3 + (double)now.tv_nsec / 1e6;
}

static void HostPause(double milliseconds)
{
    struct timespec pause;
    pause.tv_sec = (time_t)(milliseconds / 1e3);
    pause.tv_nsec = (long)((milliseconds - (double)pause.tv_sec * 1e3) * 1e6);
    nanosleep(&pause, NULL);
}

static unsigned Chance(unsigned *seed, unsigned limit) { return (unsigned)rand_r(seed) % limit; }

/* Another thread gets its turn here, now and then: where the module has let go of its lock, and where the value of a
   binding has just become free. */
static __thread unsigned g_turnSeed;
static void LetOthersHaveATurn(void)
{
    static unsigned lastSeed;
    if (g_turnSeed == 0) g_turnSeed = __sync_add_and_fetch(&lastSeed, 7919);
    if (Chance(&g_turnSeed, 40) == 0) HostPause(0.05 + Chance(&g_turnSeed, 20) / 100.0);
}

/*============================================================================
 * Windows underneath.
 *==========================================================================*/
/* The next call of this kind fails, one time in g_failOneIn; 0: never. */
enum { FAILS_MEMORY, FAILS_EVENT, FAILS_THREAD, FAILS_OPEN_TOKEN, FAILS_SET_TOKEN, KINDS_OF_FAILURE };
static int          g_failOneIn[KINDS_OF_FAILURE];
static unsigned     g_failureSeed = 1;
static int          g_failuresMade[KINDS_OF_FAILURE];
static pthread_mutex_t g_failureLock = PTHREAD_MUTEX_INITIALIZER;

static int IsToFail(int kind)
{
    int fails;
    pthread_mutex_lock(&g_failureLock);
    fails = g_failOneIn[kind] != 0 && Chance(&g_failureSeed, (unsigned)g_failOneIn[kind]) == 0;
    g_failuresMade[kind] += fails;
    pthread_mutex_unlock(&g_failureLock);
    return fails;
}

static void SetFailures(int oneIn)
{
    int kind;
    pthread_mutex_lock(&g_failureLock);
    for (kind = 0; kind < KINDS_OF_FAILURE; kind++) g_failOneIn[kind] = oneIn;
    pthread_mutex_unlock(&g_failureLock);
}

typedef struct PENDING_CALL_ {                   /* an APC */
    struct PENDING_CALL_ *next;
    CALL                 *call;
} PENDING_CALL;

/* What a handle is worth: an event, a thread or a token. */
typedef struct HOST_OBJECT_ {
    int kind;                                    /* 'E', 'T' or 'K' */
    int references;                              /* its handles, and a thread that runs */
    int isSignaled;                              /* event */
    THREAD_ROUTINE routine;
    PVOID          parameter;
    PENDING_CALL  *firstCall, *lastCall;
} HOST_OBJECT;

static pthread_mutex_t g_objectLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_objectChanged = PTHREAD_COND_INITIALIZER;
static int g_objects, g_blocks;                  /* in use */
static __thread HOST_OBJECT *g_thisThread;       /* NULL: a thread of the test's own */
static __thread HOST_OBJECT *g_token;            /* on this thread */
static __thread int          g_locksHeld;        /* of the module's */
static HOST_OBJECT *g_restrictedToken;           /* the service's */

static HOST_OBJECT *NewObject(int kind)
{
    HOST_OBJECT *object = calloc(1, sizeof(*object));
    object->kind = kind;
    object->references = 1;
    pthread_mutex_lock(&g_objectLock);
    g_objects++;
    pthread_mutex_unlock(&g_objectLock);
    return object;
}

/* With g_objectLock held. */
static void GiveBack(HOST_OBJECT *object)
{
    if (--object->references != 0) return;
    if (object->firstCall != NULL) Check(0, "a thread has gone with a report of a call waiting for it");
    g_objects--;
    free(object);
}

BOOL WINAPI CloseHandle(HANDLE handle)
{
    pthread_mutex_lock(&g_objectLock);
    GiveBack((HOST_OBJECT *)handle);
    pthread_mutex_unlock(&g_objectLock);
    return TRUE;
}

HANDLE WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name)
{
    (void)security; (void)name;
    if (manualReset || initialState) abort();
    return IsToFail(FAILS_EVENT) ? NULL : NewObject('E');
}

BOOL WINAPI SetEvent(HANDLE event)
{
    pthread_mutex_lock(&g_objectLock);
    ((HOST_OBJECT *)event)->isSignaled = 1;
    pthread_cond_broadcast(&g_objectChanged);
    pthread_mutex_unlock(&g_objectLock);
    return TRUE;
}

static void ReportEndOfCall(CALL *call);

/* Runs the procedure calls that wait for this thread; how many there were. */
static int RunPendingCalls(HOST_OBJECT *thread)
{
    int count = 0;
    pthread_mutex_lock(&g_objectLock);
    while (thread->firstCall != NULL) {
        PENDING_CALL *pending = thread->firstCall;
        thread->firstCall = pending->next;
        if (thread->firstCall == NULL) thread->lastCall = NULL;
        pthread_mutex_unlock(&g_objectLock);
        ReportEndOfCall(pending->call);
        free(pending);
        count++;
        pthread_mutex_lock(&g_objectLock);
    }
    pthread_mutex_unlock(&g_objectLock);
    return count;
}

DWORD WINAPI WaitForSingleObjectEx(HANDLE object, DWORD milliseconds, BOOL alertable)
{
    HOST_OBJECT *event = (HOST_OBJECT *)object;
    if (milliseconds != INFINITE_ || !alertable || event->kind != 'E' || g_thisThread == NULL) abort();
    Check(g_locksHeld == 0, "a thread waits with the lock held");
    Check(g_token == NULL, "a listener's thread waits with the token on it");
    for (;;) {
        if (RunPendingCalls(g_thisThread) != 0) return 0xC0;                 /* WAIT_IO_COMPLETION */
        pthread_mutex_lock(&g_objectLock);
        if (event->isSignaled) {
            event->isSignaled = 0;
            pthread_mutex_unlock(&g_objectLock);
            return 0;
        }
        if (g_thisThread->firstCall == NULL) pthread_cond_wait(&g_objectChanged, &g_objectLock);
        pthread_mutex_unlock(&g_objectLock);
    }
}

static void *HostThread(void *parameter)
{
    HOST_OBJECT *thread = parameter;
    g_thisThread = thread;
    thread->routine(thread->parameter);
    Check(g_token == NULL && g_locksHeld == 0, "a thread ends without token and lock");
    pthread_mutex_lock(&g_objectLock);
    GiveBack(thread);
    pthread_cond_broadcast(&g_objectChanged);
    pthread_mutex_unlock(&g_objectLock);
    return NULL;
}

HANDLE WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter, DWORD flags, DWORD *threadId)
{
    HOST_OBJECT *thread;
    pthread_t created;
    (void)security; (void)stack;
    if (flags != 0) abort();
    if (IsToFail(FAILS_THREAD)) return NULL;
    thread = NewObject('T');
    thread->references = 2;
    thread->routine = routine;
    thread->parameter = parameter;
    *threadId = 1;
    if (pthread_create(&created, NULL, HostThread, thread) != 0) abort();
    pthread_detach(created);
    return thread;
}

HANDLE WINAPI GetCurrentThread(void) { return (HANDLE)-2; }

BOOL WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token)
{
    if (thread != GetCurrentThread() || access != (TOKEN_QUERY_ | TOKEN_IMPERSONATE_) || !openAsSelf) abort();
    if (g_token == NULL || IsToFail(FAILS_OPEN_TOKEN)) return FALSE;
    pthread_mutex_lock(&g_objectLock);
    g_token->references++;
    pthread_mutex_unlock(&g_objectLock);
    *token = g_token;
    return TRUE;
}

BOOL WINAPI SetThreadToken(HANDLE *thread, HANDLE token)
{
    if (thread != NULL) abort();
    if (token != NULL && g_thisThread != NULL && IsToFail(FAILS_SET_TOKEN)) return FALSE;
    g_token = token;
    return TRUE;
}

PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes)
{
    if (flags != LMEM_ZEROINIT_) abort();
    if (IsToFail(FAILS_MEMORY)) return NULL;
    __sync_add_and_fetch(&g_blocks, 1);
    return calloc(1, bytes);
}
PVOID WINAPI LocalFree(PVOID memory)
{
    if (memory != NULL) __sync_sub_and_fetch(&g_blocks, 1);
    free(memory);
    return NULL;
}

_Static_assert(sizeof(pthread_mutex_t) <= sizeof(CRITICAL_SECTION_), "a mutex fits into a critical section");
VOID WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *section) { pthread_mutex_init((pthread_mutex_t *)section, NULL); }
VOID WINAPI EnterCriticalSection(CRITICAL_SECTION_ *section) { pthread_mutex_lock((pthread_mutex_t *)section); g_locksHeld++; }
VOID WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *section)
{
    g_locksHeld--;
    pthread_mutex_unlock((pthread_mutex_t *)section);
    LetOthersHaveATurn();
}

/* Exceptions. */
static __thread jmp_buf *g_handler;
static __thread ULONG    g_exception;
static void RaiseException_(ULONG code)
{
    if (g_handler == NULL) { Check(0, "an exception nobody handles"); abort(); }
    g_exception = code;
    longjmp(*g_handler, 1);
}
ULONG WINAPI ExCoreGuardedCall(EXCORE_GUARDED_ROUTINE routine, void *argument)
{
    jmp_buf handler, *outer = g_handler;
    ULONG volatile code = 0;
    g_handler = &handler;
    if (setjmp(handler) == 0) routine(argument);
    else code = g_exception;
    g_handler = outer;
    return code;
}

/*============================================================================
 * The RPC runtime and the processes that listen.
 *==========================================================================*/
#define PACKET_NUMBERS 8                         /* an event is 1 to this many copies of its number */

typedef struct PACKET_ {                         /* a call that has arrived in the listener's process */
    struct PACKET_ *next;
    CALL           *call;
    DWORD           number, bytes;
} PACKET;

typedef struct PROCESS_ {                        /* a listener's */
    pthread_mutex_t lock;
    pthread_cond_t  changed;
    int       answers;                           /* it has a thread for whoever connects */
    int       hasEnded;
    int       slowness;                          /* how long an event takes it, in units of 0.1 ms; 0: no time */
    int       isWithoutMemory;                   /* the service is, now and then */
    PACKET   *first, *last;
    DWORD     lastNumber, received;
    pthread_t thread;
} PROCESS;

typedef struct {                                 /* RPC_BINDING_HANDLE */
    int             isFree, users;
    pthread_mutex_t lock;                        /* held while a connection is made */
    int             isConnected;
    PROCESS        *process;
} BINDING;

#define BINDINGS 64
static BINDING g_bindings[BINDINGS];             /* the lowest free one is the next: its value comes again soon */
static pthread_mutex_t g_bindingsLock = PTHREAD_MUTEX_INITIALIZER;

static BINDING *NewBinding(PROCESS *process)
{
    int index;
    BINDING *binding = NULL;
    pthread_mutex_lock(&g_bindingsLock);
    for (index = 0; index < BINDINGS && binding == NULL; index++) if (g_bindings[index].isFree) binding = &g_bindings[index];
    if (binding == NULL) abort();
    binding->isFree = 0;
    binding->isConnected = 0;
    binding->process = process;
    pthread_mutex_unlock(&g_bindingsLock);
    return binding;
}

static LONG WINAPI HostRpcBindingFree(PVOID *binding)
{
    BINDING *freed = *binding;
    pthread_mutex_lock(&g_bindingsLock);
    if (freed->isFree || freed->users != 0) Check(0, "a binding is freed that is %s", freed->isFree ? "free already" : "in use");
    freed->isFree = 1;
    pthread_mutex_unlock(&g_bindingsLock);
    LetOthersHaveATurn();
    *binding = NULL;
    return 0;
}

static void UseBinding(BINDING *binding, int more)
{
    pthread_mutex_lock(&g_bindingsLock);
    if (binding->isFree) Check(0, "a call uses a binding that has been freed");
    binding->users += more;
    pthread_mutex_unlock(&g_bindingsLock);
}

static HOST_OBJECT *g_poolThread;                /* the thread of the pool, for calls the service makes itself */

/* The states of CALL.stubInformation. */
#define CALL_IS_ON_ITS_WAY ((PVOID)1)
#define CALL_HAS_ENDED     ((PVOID)2)

/* The end of a call is reported to the thread the call names. */
static void QueueEndOfCall(CALL *call)
{
    PENDING_CALL *pending = calloc(1, sizeof(*pending));
    HOST_OBJECT *thread = __atomic_load_n(&call->notifiedThread, __ATOMIC_ACQUIRE);
    pending->call = call;
    pthread_mutex_lock(&g_objectLock);
    if (thread->lastCall != NULL) thread->lastCall->next = pending; else thread->firstCall = pending;
    thread->lastCall = pending;
    pthread_cond_broadcast(&g_objectChanged);
    pthread_mutex_unlock(&g_objectLock);
}

static void ReportEndOfCall(CALL *call) { call->ended(call, NULL, 0); }

/* NdrAsyncClientCall. It keeps a copy of the arguments, with the place for the result. */
static PVOID __cdecl HostNdrAsyncClientCall(const VOID *stub, const VOID *procedure, DELIVERY_ARGUMENTS *arguments)
{
    BINDING *binding = arguments->binding;
    PROCESS *process = binding->process;
    CALL *call = arguments->call;
    const DWORD *numbers = arguments->event;
    DELIVERY_ARGUMENTS volatile kept = *arguments;
    PACKET *packet;
    DWORD index;
    int isLost;
    (void)kept;

    if (stub != (PVOID)0x1111 || procedure != (PVOID)0x2222 || arguments->fifth != 5 || arguments->sixth != 6)
        Check(0, "the call has got the arguments the service gave");
    if (g_token != g_restrictedToken) Check(0, "the call is made with the service's restricted token");
    if (g_locksHeld != 0) Check(0, "the call is made without the lock");
    if (__sync_lock_test_and_set(&call->lock, 1) != 0) Check(0, "a call is made that is on its way");
    UseBinding(binding, 1);
    pthread_mutex_lock(&binding->lock);
    pthread_mutex_lock(&process->lock);
    while (!binding->isConnected && !process->answers && !process->hasEnded) pthread_cond_wait(&process->changed, &process->lock);
    isLost = process->hasEnded;
    if (!isLost) {
        binding->isConnected = 1;
        packet = calloc(1, sizeof(*packet));
        packet->call = call;
        packet->bytes = arguments->eventBytes;
        packet->number = numbers[0];
        for (index = 1; index < packet->bytes / sizeof(DWORD); index++)
            if (numbers[index] != numbers[0]) Check(0, "an event arrives whole");
        call->stubInformation = CALL_IS_ON_ITS_WAY;
        if (process->last != NULL) process->last->next = packet; else process->first = packet;
        process->last = packet;
        pthread_cond_broadcast(&process->changed);
    }
    pthread_mutex_unlock(&process->lock);
    pthread_mutex_unlock(&binding->lock);
    if (!isLost && (numbers[0] & 7) == 0) HostPause(0.05);           /* the answer may be here before the runtime has returned */
    UseBinding(binding, -1);
    __sync_lock_release(&call->lock);
    if (isLost) RaiseException_(1722);           /* RPC_S_SERVER_UNAVAILABLE */
    return NULL;
}

/* A listener's process: takes the events in turn. When it ends, the calls it has not answered fail. */
static void *ProcessThread(void *parameter)
{
    PROCESS *process = parameter;
    pthread_mutex_lock(&process->lock);
    for (;;) {
        PACKET *packet;
        while (process->first == NULL && !process->hasEnded) pthread_cond_wait(&process->changed, &process->lock);
        packet = process->first;
        if (packet == NULL) break;
        process->first = packet->next;
        if (process->first == NULL) process->last = NULL;
        if (!process->hasEnded) {
            if (packet->number <= process->lastNumber && !process->isWithoutMemory)
                Check(0, "event %u arrives after event %u", (unsigned)packet->number, (unsigned)process->lastNumber);
            process->lastNumber = packet->number;
            process->received++;
            if (process->slowness != 0) {
                int slowness = process->slowness;
                pthread_mutex_unlock(&process->lock);
                HostPause(slowness / 10.0);
                pthread_mutex_lock(&process->lock);
            }
        }
        pthread_mutex_unlock(&process->lock);
        /* Windows 2000's own weakness: a call that is reported to the pool's thread may end while it is still being
           made. The model spares it that. */
        while (__atomic_load_n(&packet->call->notifiedThread, __ATOMIC_ACQUIRE) == g_poolThread &&
               __atomic_load_n(&packet->call->lock, __ATOMIC_ACQUIRE) != 0) HostPause(0.01);
        __atomic_store_n(&packet->call->stubInformation, CALL_HAS_ENDED, __ATOMIC_RELEASE);
        QueueEndOfCall(packet->call);
        free(packet);
        pthread_mutex_lock(&process->lock);
    }
    pthread_mutex_unlock(&process->lock);
    return NULL;
}

static void SetProcess(PROCESS *process, int answers, int hasEnded)
{
    pthread_mutex_lock(&process->lock);
    process->answers = answers;
    process->hasEnded = hasEnded;
    pthread_cond_broadcast(&process->changed);
    pthread_mutex_unlock(&process->lock);
}

/*============================================================================
 * The WMI service.
 *==========================================================================*/
#define MOST_ON_THEIR_WAY 128
typedef struct RECORD_ {                         /* DCENTRY */
    LONG    references;                          /* +10 */
    PVOID   binding;                             /* +18 */
    LONG    onTheirWay;                          /* +2C */
    LONG    lost;
    DWORD   sent;                                /* told or lost */
    pthread_mutex_t order;                       /* the model's: numbers are given out in the order of the calls */
    int             isCleanedUp;                 /* the model's: the last reference has been given back, and all is done */
    PROCESS process;
} RECORD;

/* wmicore.dll's import table. */
static ASYNCHRONOUS_CLIENT_CALL g_importNdrAsyncClientCall = HostNdrAsyncClientCall;
static BINDING_FREE             g_importRpcBindingFree = HostRpcBindingFree;
static LONG g_callsInUse;
static const HMODULE g_service = (HMODULE)0x76750000;
static int g_serviceIsLoaded;

HMODULE WINAPI GetModuleHandleW(LPCWSTR name)
{
    static const WCHAR expected[] = L"wmicore.dll";
    if (memcmp(name, expected, sizeof(expected)) != 0) abort();
    return g_serviceIsLoaded ? g_service : NULL;
}
PVOID *WINAPI ExCoreFindImportSlot(HMODULE module, LPCSTR dll, LPCSTR function)
{
    if (module != g_service || strcmp(dll, "rpcrt4.dll") != 0) abort();
    if (strcmp(function, "RpcBindingFree") == 0) return (PVOID *)&g_importRpcBindingFree;
    if (strcmp(function, "NdrAsyncClientCall") == 0) return (PVOID *)&g_importNdrAsyncClientCall;
    abort();
}
BOOL WINAPI ExCoreRedirectImport(HMODULE module, LPCSTR dll, LPCSTR function, PVOID replacement, PVOID *original)
{
    PVOID *slot = ExCoreFindImportSlot(module, dll, function);
    if (original != NULL) *original = *slot;
    *slot = replacement;
    return TRUE;
}

/* WmipUnreferenceEntry, WmipDCCleanup */
static void Unreference(RECORD *record)
{
    if (__sync_sub_and_fetch(&record->references, 1) != 0) return;
    g_importRpcBindingFree(&record->binding);
    __atomic_store_n(&record->isCleanedUp, 1, __ATOMIC_RELEASE);
}

/* WmipNotificationDeliveryApcRoutine */
static VOID WINAPI CallHasEnded(CALL *call, PVOID context, DWORD event)
{
    RECORD *record = call->listenerRecord;
    PVOID state = __atomic_load_n(&call->stubInformation, __ATOMIC_ACQUIRE);
    (void)context; (void)event;
    __sync_sub_and_fetch(&record->onTheirWay, 1);
    /* RpcAsyncCompleteCall */
    if (__sync_lock_test_and_set(&call->lock, 1) != 0) Check(0, "a call is completed that is still being made");
    if (state != NULL && state != CALL_HAS_ENDED) Check(0, "a call is completed that is on its way");
    if (g_thisThread != g_poolThread && g_thisThread != call->notifiedThread) Check(0, "a call ends on the thread that has made it");
    if (g_locksHeld != 0) Check(0, "the service is called with the lock held");
    memset(call, 0xEE, sizeof(*call));
    free(call);
    __sync_sub_and_fetch(&g_callsInUse, 1);
    Unreference(record);
}

/* WmipDeliverNotification, on a thread of whoever has registered. */
static void DeliverEvent(RECORD *record, const DWORD *event, DWORD bytes)
{
    DELIVERY_ARGUMENTS arguments;
    CALL *call;
    if (__atomic_load_n(&record->onTheirWay, __ATOMIC_ACQUIRE) >= MOST_ON_THEIR_WAY) {
        __sync_add_and_fetch(&record->lost, 1);                              /* WmipCalcLostEvents */
        return;
    }
    SetThreadToken(NULL, g_restrictedToken);
    call = calloc(1, sizeof(*call));
    call->size = sizeof(*call);                  /* RpcAsyncInitializeHandle */
    call->signature = CALL_SIGNATURE;
    call->notificationType = ENDED_BY_APC;
    call->ended = CallHasEnded;
    call->notifiedThread = g_poolThread;
    call->listenerRecord = record;
    __sync_add_and_fetch(&g_callsInUse, 1);
    __sync_add_and_fetch(&record->onTheirWay, 1);
    __sync_add_and_fetch(&record->references, 1);
    arguments.call = call;
    arguments.binding = record->binding;
    arguments.eventBytes = bytes;
    arguments.event = event;
    arguments.fifth = 5;
    arguments.sixth = 6;
    arguments.result = 0;
    {
        jmp_buf handler;                         /* its __except: Windows 2000 leaves the call's record behind, the model does not */
        g_handler = &handler;
        if (setjmp(handler) == 0) g_importNdrAsyncClientCall((PVOID)0x1111, (PVOID)0x2222, &arguments);
        else {
            __sync_sub_and_fetch(&record->onTheirWay, 1);
            free(call);
            __sync_sub_and_fetch(&g_callsInUse, 1);
            Unreference(record);
        }
        g_handler = NULL;
    }
    if (g_token != g_restrictedToken) Check(0, "the service's thread keeps its token");
    SetThreadToken(NULL, NULL);
}

/* Somebody has registered: the listener is told. How long that took, in ms. */
static double Tell(RECORD *record, unsigned *seed)
{
    DWORD event[PACKET_NUMBERS], count = 1 + Chance(seed, PACKET_NUMBERS), index;
    double began = HostMilliseconds();
    pthread_mutex_lock(&record->order);
    for (index = 0; index < count; index++) event[index] = record->sent + 1;
    record->sent++;
    DeliverEvent(record, event, count * sizeof(DWORD));
    pthread_mutex_unlock(&record->order);
    memset(event, 0xDD, sizeof(event));          /* it was the service's own memory */
    return HostMilliseconds() - began;
}

static RECORD *NewRecord(int answers, int slowness)
{
    RECORD *record = calloc(1, sizeof(*record));
    pthread_mutex_init(&record->process.lock, NULL);
    pthread_cond_init(&record->process.changed, NULL);
    pthread_mutex_init(&record->order, NULL);
    record->process.answers = answers;
    record->process.slowness = slowness;
    record->references = 1;
    record->binding = NewBinding(&record->process);
    pthread_create(&record->process.thread, NULL, ProcessThread, &record->process);
    return record;
}

/* Until every event on its way has arrived; FALSE after ten seconds. */
static int WaitUntilTold(RECORD *record)
{
    double began = HostMilliseconds();
    while (__atomic_load_n(&record->onTheirWay, __ATOMIC_ACQUIRE) != 0) {
        if (HostMilliseconds() - began > 10000) return 0;
        HostPause(0.2);
    }
    return 1;
}

/* The listener's process ends, and the service hears of it (DCCTXHANDLE_rundown). */
static void EndListener(RECORD *record)
{
    double began = HostMilliseconds();
    SetProcess(&record->process, 1, 1);
    Unreference(record);
    while (!__atomic_load_n(&record->isCleanedUp, __ATOMIC_ACQUIRE)) {
        if (HostMilliseconds() - began > 10000) { Check(0, "a listener's record is given back"); return; }
        HostPause(0.1);
    }
    pthread_join(record->process.thread, NULL);
    free(record);
}

/* Everything is as it was before: nobody's thread, handle, memory, call or binding is left. */
static void CheckNothingIsLeft(const char *after)
{
    double began = HostMilliseconds();
    int index, objects, tokens, blocks, inUse = 0;
    for (;;) {
        pthread_mutex_lock(&g_objectLock);
        objects = g_objects;
        tokens = g_restrictedToken->references;
        pthread_mutex_unlock(&g_objectLock);
        blocks = __sync_add_and_fetch(&g_blocks, 0);
        /* The service's token, with the service's handle, and the pool's thread stay. */
        if ((objects == 2 && tokens == 1 && blocks == 0) || HostMilliseconds() - began > 5000) break;
        HostPause(0.2);
    }
    pthread_mutex_lock(&g_bindingsLock);
    for (index = 0; index < BINDINGS; index++) if (!g_bindings[index].isFree) inUse++;
    pthread_mutex_unlock(&g_bindingsLock);
    Check(objects == 2 && tokens == 1 && blocks == 0 && __sync_add_and_fetch(&g_callsInUse, 0) == 0 && inUse == 0,
          "%s: %d objects, %d token handles, %d blocks, %d calls, %d bindings are left", after, objects - 2, tokens - 1, blocks,
          (int)g_callsInUse, inUse);
    EnterCriticalSection(&g_listenersLock);
    Check(g_listeners == NULL, "%s: no listener is left in the list", after);
    LeaveCriticalSection(&g_listenersLock);
}

/*============================================================================
 * The tests.
 *==========================================================================*/
#define AT_ONCE_MS 500.0                         /* a busy host */

static void TestStart(void)
{
    unsigned seed = 5;
    RECORD *record;
    ExaTakeWmiDeliveries();
    Check(g_importNdrAsyncClientCall == HostNdrAsyncClientCall && g_importRpcBindingFree == HostRpcBindingFree,
          "without the WMI service nothing is changed");
    record = NewRecord(1, 0);                    /* Windows 2000 alone */
    Tell(record, &seed);
    Check(WaitUntilTold(record) && record->process.received == 1, "the model works without the module");
    EndListener(record);
    g_serviceIsLoaded = 1;
    ExaTakeWmiDeliveries();
    Check(g_importNdrAsyncClientCall == PutIntoQueue && g_importRpcBindingFree == FreeBinding &&
          g_asynchronousClientCall == HostNdrAsyncClientCall && g_bindingFree == HostRpcBindingFree, "both imports are taken, the originals known");
    ExaTakeWmiDeliveries();
    Check(g_asynchronousClientCall == HostNdrAsyncClientCall && g_bindingFree == HostRpcBindingFree, "... once");
}

static void TestOneListener(unsigned *seed)
{
    RECORD *record = NewRecord(1, 0);
    int index;
    for (index = 0; index < 2000; index++) {
        Tell(record, seed);
        if (index % 100 == 99) Check(WaitUntilTold(record), "the events arrive");
    }
    Check(record->lost == 0 && record->process.received == 2000, "one listener gets 2000 events: %u, %d lost", (unsigned)record->process.received, (int)record->lost);
    EndListener(record);
    CheckNothingIsLeft("one listener");
}

/* The hang: a listener that does not answer its first connection. */
static void TestListenerThatDoesNotAnswer(unsigned *seed)
{
    RECORD *silent = NewRecord(0, 0), *other = NewRecord(1, 0);
    double longest = 0, took;
    int index;
    for (index = 0; index < 300; index++) {
        if ((took = Tell(silent, seed)) > longest) longest = took;
        if ((took = Tell(other, seed)) > longest) longest = took;
        if (index % 50 == 49) Check(WaitUntilTold(other), "the other listener gets its events meanwhile");
    }
    Check(longest < AT_ONCE_MS, "nobody waits for a listener that does not answer (%.0f ms)", longest);
    Check(silent->onTheirWay == MOST_ON_THEIR_WAY && silent->lost == 300 - MOST_ON_THEIR_WAY && silent->process.received == 0,
          "128 events wait for it, the others are counted: %d, %d", (int)silent->onTheirWay, (int)silent->lost);
    Check(other->process.received == 300 && other->lost == 0, "the other listener has them all");
    SetProcess(&silent->process, 1, 0);
    Check(WaitUntilTold(silent) && silent->process.received == MOST_ON_THEIR_WAY, "when it answers again, it gets those that wait");
    Tell(silent, seed);
    Check(WaitUntilTold(silent) && silent->process.received == MOST_ON_THEIR_WAY + 1 && silent->process.lastNumber == 301, "... and the next one");
    EndListener(silent);

    silent = NewRecord(0, 0);                    /* one that ends without ever having answered */
    for (index = 0; index < 5; index++) Tell(silent, seed);
    EndListener(silent);
    EndListener(other);
    CheckNothingIsLeft("a listener that does not answer");
}

/* What is not one of the service's deliveries is left to the runtime. */
static int g_strangeCalls;
static PVOID __cdecl CountStrangeCall(const VOID *stub, const VOID *procedure, DELIVERY_ARGUMENTS *arguments)
{
    (void)stub; (void)procedure; (void)arguments;
    g_strangeCalls++;
    return (PVOID)77;
}
static void TestStrangeCalls(void)
{
    static CALL good = { sizeof(CALL), CALL_SIGNATURE, 0, 0, NULL, (PVOID)1, NULL, 0, ENDED_BY_APC, CallHasEnded, NULL, { 0 } };
    DELIVERY_ARGUMENTS arguments = { &good, (PVOID)1, 4, &good, 0, 0, 0 };
    CALL bad;
    int variant;
    g_asynchronousClientCall = CountStrangeCall;
    for (variant = 0; variant < 8; variant++) {
        DELIVERY_ARGUMENTS strange = arguments;
        bad = good;
        strange.call = &bad;
        switch (variant) {
        case 0: strange.call = NULL; break;
        case 1: bad.signature++; break;
        case 2: bad.size--; break;
        case 3: bad.notificationType = 1; break;
        case 4: bad.ended = NULL; break;
        case 5: strange.binding = NULL; break;
        case 6: strange.event = NULL; break;
        case 7: strange.eventBytes = (DWORD)-1; break;
        }
        Check(PutIntoQueue((PVOID)1, (PVOID)2, &strange) == (PVOID)77 && g_strangeCalls == variant + 1, "a call of another kind (%d) goes its own way", variant);
    }
    g_asynchronousClientCall = HostNdrAsyncClientCall;
    CheckNothingIsLeft("calls of another kind");
}

/* Listeners that are there for a moment, on several threads: the value of a binding belongs to the next one at once. */
#define PASSERS_BY 4
static void *PassersByThread(void *parameter)
{
    unsigned seed = *(unsigned *)parameter;
    int index, events;
    for (index = 0; index < 150; index++) {
        RECORD *record = NewRecord(1, 0);
        for (events = (int)Chance(&seed, 6); events > 0; events--) Tell(record, &seed);
        if (Chance(&seed, 2) != 0) {
            Check(WaitUntilTold(record) && record->process.received == record->sent, "a listener that has just come hears of everything");
            for (events = (int)Chance(&seed, 3); events > 0; events--) Tell(record, &seed);
        }
        EndListener(record);
    }
    return NULL;
}
static void TestPassersBy(unsigned *seed)
{
    pthread_t threads[PASSERS_BY];
    unsigned seeds[PASSERS_BY];
    int index;
    for (index = 0; index < PASSERS_BY; index++) {
        seeds[index] = (unsigned)rand_r(seed);
        pthread_create(&threads[index], NULL, PassersByThread, &seeds[index]);
    }
    for (index = 0; index < PASSERS_BY; index++) pthread_join(threads[index], NULL);
    CheckNothingIsLeft("listeners that come and go");
}

/* Rounds of chance: several listeners of every kind, several threads that tell them. */
#define LISTENERS 6
#define TELLERS   4
typedef struct { RECORD **records; unsigned seed; int events; double longest; } TELLER;

static void *TellerThread(void *parameter)
{
    TELLER *teller = parameter;
    int index;
    for (index = 0; index < teller->events; index++) {
        double took = Tell(teller->records[Chance(&teller->seed, LISTENERS)], &teller->seed);
        if (took > teller->longest) teller->longest = took;
        if (Chance(&teller->seed, 10) == 0) HostPause(Chance(&teller->seed, 10) / 10.0);
    }
    return NULL;
}

static void TestChance(unsigned *seed, int failureEvery)
{
    RECORD *records[LISTENERS];
    pthread_t threads[TELLERS];
    TELLER tellers[TELLERS];
    int index, ends[LISTENERS], isSilent[LISTENERS];
    double longest = 0;
    SetFailures(failureEvery);
    for (index = 0; index < LISTENERS; index++) {
        /* Without memory or a thread a call is made at once, and waits: then nobody may be silent. */
        isSilent[index] = failureEvery == 0 && Chance(seed, 3) == 0;
        ends[index] = Chance(seed, 3) == 0;
        records[index] = NewRecord(!isSilent[index], Chance(seed, 4) == 0 ? (int)Chance(seed, 4) : 0);
        records[index]->process.isWithoutMemory = failureEvery != 0;
    }
    for (index = 0; index < TELLERS; index++) {
        tellers[index].records = records;
        tellers[index].seed = (unsigned)rand_r(seed);
        tellers[index].events = 100 + (int)Chance(seed, 200);
        tellers[index].longest = 0;
        pthread_create(&threads[index], NULL, TellerThread, &tellers[index]);
    }
    HostPause(Chance(seed, 8));
    for (index = 0; index < LISTENERS; index++) if (ends[index]) SetProcess(&records[index]->process, 1, 1);
    for (index = 0; index < TELLERS; index++) {
        pthread_join(threads[index], NULL);
        if (tellers[index].longest > longest) longest = tellers[index].longest;
    }
    SetFailures(0);
    if (failureEvery == 0) Check(longest < AT_ONCE_MS, "nobody waits for a listener (%.0f ms)", longest);
    for (index = 0; index < LISTENERS; index++) {
        RECORD *record = records[index];
        if (!ends[index]) {
            if (isSilent[index]) SetProcess(&record->process, 1, 0);
            Check(WaitUntilTold(record), "the events arrive");
            if (failureEvery == 0) Check(record->process.received + (DWORD)record->lost == record->sent, "listener %d: %u events, %u arrived, %d counted as lost",
                                         index, (unsigned)record->sent, (unsigned)record->process.received, (int)record->lost);
        }
        EndListener(record);
    }
    CheckNothingIsLeft(failureEvery != 0 ? "a round with failures" : "a round");
}

static DWORD WINAPI PoolThread(PVOID parameter)
{
    HOST_OBJECT *event = parameter;
    for (;;) if (WaitForSingleObjectEx(event, INFINITE_, TRUE) == 0) return 0;
}

int main(int argumentCount, char **arguments)
{
    int rounds = argumentCount > 1 ? atoi(arguments[1]) : 50, round, index;
    unsigned seed = argumentCount > 2 ? (unsigned)atoi(arguments[2]) : 1;
    HOST_OBJECT *poolEvent = calloc(1, sizeof(*poolEvent));
    DWORD threadId;
    for (index = 0; index < BINDINGS; index++) {
        g_bindings[index].isFree = 1;
        pthread_mutex_init(&g_bindings[index].lock, NULL);
    }
    poolEvent->kind = 'E';
    g_restrictedToken = NewObject('K');
    g_poolThread = CreateThread(NULL, 0, PoolThread, poolEvent, 0, &threadId);

    TestStart();
    TestStrangeCalls();
    TestOneListener(&seed);
    TestListenerThatDoesNotAnswer(&seed);
    for (round = 0; round < 1 + rounds / 10; round++) TestPassersBy(&seed);
    for (round = 0; round < rounds; round++) TestChance(&seed, 0);
    for (round = 0; round < rounds; round++) TestChance(&seed, 3 + round % 20);
    for (index = 0; index < KINDS_OF_FAILURE; index++) Check(g_failuresMade[index] != 0 || rounds < 5, "failure %d has been tried", index);
    SetEvent(poolEvent);
    pthread_mutex_lock(&g_reportLock);           /* for good: the pool's thread may still be on its way out */
    printf("RESULT %d %d\n", g_checks, g_failures);
    fflush(stdout);
    return g_failures != 0;
}
