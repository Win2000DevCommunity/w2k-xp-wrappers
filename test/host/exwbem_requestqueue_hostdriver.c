/*===========================================================================
  exwbem_requestqueue_hostdriver.c -- requests that the WMI core puts into its queue a second
  time (modules/exwbem/exwbem_requestqueue.c), on the build host:
  exwbem_requestqueue_hosttest.py builds this and runs it, with the address and undefined
  behaviour sanitizers, and once more with the thread sanitizer.

  The module is part of this file. Around it is a model of Windows 2000's queue (CExecQueue of
  wbemcomn.dll), which the core calls through its imports:
    * a list of requests by their priority, in which each points to the one after it; who
      becomes the last one is written down by the queue, and the request's own pointer stays
      as it is;
    * threads that take the first request out and do it; of some the provider answers with an
      error the first time, and those are put into the queue again;
    * a request that is done is deleted, and its memory is soon another one's.

  Usage:  driver ROUNDS SEED        lines "FAIL ..." for what is wrong, and in the end
                                    "RESULT checks failures"
          driver alone SEED         Windows 2000's core without the module: "WRONG n"
===========================================================================*/
#include "exwbem_threads_hostmodel.h"
#include "../../modules/exwbem/exwbem_requestqueue.c"

#define QUEUE_FULL          ((HRESULT)0x80041033)       /* any error */
#define PLACES              64                          /* for requests: their memory */
#define ASKERS              4
#define WORKERS             3
#define REQUESTS_OF_AN_ASKER 400

/*---------------------------------------------------------------------------
  The requests. What a place is at the moment says whether the queue is right.
---------------------------------------------------------------------------*/
typedef enum { IS_FREE, IS_MADE, IS_IN_THE_QUEUE, IS_TAKEN } STATE;
typedef struct {
    QUEUED_REQUEST Request;                     /* what the module knows of it */
    LONG           Priority;
    BOOL           Fails;                       /* the provider's first answer to it is an error */
    STATE          State;
} PLACE;

static struct {
    pthread_mutex_t Lock;
    QUEUED_REQUEST *First, *Last;
    long            Count;
    BOOL            IsFull;
    HANDLE         *WhenDone;                   /* what the last call has passed */
} g_queue;
static PLACE           g_places[PLACES];
static pthread_mutex_t g_placesLock = PTHREAD_MUTEX_INITIALIZER;
static long volatile   g_done, g_wrong, g_again;
static BOOL volatile   g_isAlone;
static PUT_INTO_QUEUE  g_core[2];               /* the core's imports: Enqueue, EnqueueWithoutSleep */

static STATE StateOf(PLACE *place) { return __atomic_load_n(&place->State, __ATOMIC_SEQ_CST); }
static void SetState(PLACE *place, STATE state) { __atomic_store_n(&place->State, state, __ATOMIC_SEQ_CST); }

/* A new request, in the place that became free first, or NULL. */
static PLACE *MakeRequest(unsigned *chance)
{
    static int next;
    PLACE *place = NULL;
    int tries;
    pthread_mutex_lock(&g_placesLock);
    for (tries = 0; tries < PLACES && place == NULL; tries++, next = (next + 1) % PLACES)
        if (StateOf(&g_places[next]) == IS_FREE) place = &g_places[next];
    if (place != NULL) {
        memset(&place->Request, 0, sizeof(place->Request));
        place->Priority = rand_r(chance) % 3;
        place->Fails = rand_r(chance) % 4 == 0;
        SetState(place, IS_MADE);
    }
    pthread_mutex_unlock(&g_placesLock);
    return place;
}

/*---------------------------------------------------------------------------
  The queue.
---------------------------------------------------------------------------*/
static HRESULT THISCALL ModelEnqueue(PVOID queue, QUEUED_REQUEST *request, HANDLE *whenDone)
{
    PLACE *place = (PLACE *)request;
    QUEUED_REQUEST *before = NULL, *after;
    long steps = 0;
    Check(queue == &g_queue, "the queue is the core's");
    pthread_mutex_lock(&g_queue.Lock);
    g_queue.WhenDone = whenDone;
    if (g_queue.IsFull) {
        pthread_mutex_unlock(&g_queue.Lock);
        return QUEUE_FULL;
    }
    for (after = g_queue.First; after != NULL && ((PLACE *)after)->Priority <= place->Priority && steps <= PLACES; after = after->Next, steps++) before = after;
    if (steps > PLACES) {                       /* a ring: Windows 2000 would be here for ever */
        __atomic_add_fetch(&g_wrong, 1, __ATOMIC_SEQ_CST);
        before = NULL;
        after = NULL;
        g_queue.Count = 0;
    }
    if (after == NULL) g_queue.Last = request;
    else request->Next = after;
    if (before == NULL) g_queue.First = request;
    else before->Next = request;
    g_queue.Count++;
    SetState(place, IS_IN_THE_QUEUE);
    pthread_mutex_unlock(&g_queue.Lock);
    return S_OK_;
}

static PLACE *TakeRequest(void)
{
    QUEUED_REQUEST *first;
    pthread_mutex_lock(&g_queue.Lock);
    first = g_queue.First;
    if (first != NULL) {
        g_queue.First = first->Next;
        if (first == g_queue.Last) g_queue.Last = NULL;
        g_queue.Count--;
        if (StateOf((PLACE *)first) != IS_IN_THE_QUEUE) {       /* deleted, or another thread is at it */
            __atomic_add_fetch(&g_wrong, 1, __ATOMIC_SEQ_CST);
            g_queue.First = g_queue.Last = first = NULL;
            g_queue.Count = 0;
        } else {
            SetState((PLACE *)first, IS_TAKEN);
        }
    }
    pthread_mutex_unlock(&g_queue.Lock);
    return (PLACE *)first;
}

/*---------------------------------------------------------------------------
  The module's surroundings: the core's imports.
---------------------------------------------------------------------------*/
static BOOL volatile g_isCoreThere;
HMODULE GetModuleHandleW(LPCWSTR name)
{
    static const WCHAR expected[] = L"wbemcore.dll";
    Check(LengthOf(name) == LengthOf(expected) && memcmp(name, expected, sizeof(expected)) == 0, "the core's name");
    return g_isCoreThere ? (HMODULE)&g_queue : NULL;
}

BOOL ExCoreRedirectImport(HMODULE module, LPCSTR importedDllName, LPCSTR functionName, PVOID replacement, PVOID *original)
{
    static const char *const names[] = { "?Enqueue@CExecQueue@@UAEJPAVCExecRequest@@PAPAX@Z",
                                         "?EnqueueWithoutSleep@CExecQueue@@QAEJPAVCExecRequest@@PAPAX@Z" };
    int index = strcmp(functionName, names[0]) == 0 ? 0 : 1;
    Check(module == (HMODULE)&g_queue && strcmp(importedDllName, "wbemcomn.dll") == 0, "the core's import from wbemcomn.dll");
    Check(strcmp(functionName, names[index]) == 0, "a name the core imports: %s", functionName);
    if ((PVOID)g_core[index] == replacement) return TRUE;
    *original = (PVOID)g_core[index];
    g_core[index] = (PUT_INTO_QUEUE)replacement;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Those who ask, and those who work.
---------------------------------------------------------------------------*/
static void *Ask(void *parameter)
{
    unsigned chance = *(unsigned *)parameter;
    int left = REQUESTS_OF_AN_ASKER;
    while (left > 0 && __atomic_load_n(&g_wrong, __ATOMIC_SEQ_CST) == 0) {
        PLACE *place = MakeRequest(&chance);
        if (place == NULL) {
            sched_yield();
            continue;
        }
        if (g_core[0](&g_queue, &place->Request, NULL) != S_OK_) abort();
        left--;
    }
    return NULL;
}

static void *Work(void *parameter)
{
    (void)parameter;
    while (__atomic_load_n(&g_done, __ATOMIC_SEQ_CST) < ASKERS * REQUESTS_OF_AN_ASKER && __atomic_load_n(&g_wrong, __ATOMIC_SEQ_CST) == 0) {
        PLACE *place = TakeRequest();
        if (place == NULL) {
            sched_yield();
            continue;
        }
        if (place->Fails) {                     /* the provider is loaded anew and asked once more */
            place->Fails = FALSE;
            __atomic_add_fetch(&g_again, 1, __ATOMIC_SEQ_CST);
            if (g_core[1](&g_queue, &place->Request, NULL) != S_OK_) abort();
            continue;
        }
        SetState(place, IS_FREE);
        __atomic_add_fetch(&g_done, 1, __ATOMIC_SEQ_CST);
    }
    return NULL;
}

static long RunRound(unsigned seed)
{
    pthread_t threads[ASKERS + WORKERS];
    unsigned chances[ASKERS];
    int index;
    memset(g_places, 0, sizeof(g_places));
    g_queue.First = g_queue.Last = NULL;
    g_queue.Count = 0;
    g_done = g_wrong = g_again = 0;
    for (index = 0; index < ASKERS; index++) {
        chances[index] = seed * 31 + (unsigned)index;
        pthread_create(&threads[index], NULL, Ask, &chances[index]);
    }
    for (index = 0; index < WORKERS; index++) pthread_create(&threads[ASKERS + index], NULL, Work, NULL);
    for (index = 0; index < ASKERS + WORKERS; index++) pthread_join(threads[index], NULL);
    if (!g_isAlone) {
        Check(g_wrong == 0, "nobody takes a request that is not in the queue");
        Check(g_done == ASKERS * REQUESTS_OF_AN_ASKER, "each request is done: %ld", g_done);
        Check(g_again > REQUESTS_OF_AN_ASKER / 2, "many of them came twice: %ld", g_again);
        Check(g_queue.First == NULL && g_queue.Last == NULL && g_queue.Count == 0, "the queue is empty");
    }
    return g_wrong;
}

static void CheckOneByOne(void)
{
    PLACE other, place;
    HANDLE whenDone;
    int way;
    ExwbemPrepareRequestQueue();
    Check(g_core[0] == ModelEnqueue && g_core[1] == ModelEnqueue, "without the core nothing is changed");
    g_isCoreThere = TRUE;
    ExwbemPrepareRequestQueue();
    Check(g_core[0] != ModelEnqueue && g_core[1] != ModelEnqueue && g_core[0] != g_core[1], "both ways into the queue go through the module");
    ExwbemPrepareRequestQueue();
    Check(g_enqueue == ModelEnqueue && g_enqueueWithoutSleep == ModelEnqueue, "a second time changes nothing");
    for (way = 0; way < 2; way++) {
        memset(&other, 0, sizeof(other));
        memset(&place, 0, sizeof(place));
        place.Request.Next = &other.Request;    /* as one that was taken out of the queue while others were in it */
        g_queue.First = g_queue.Last = NULL;
        Check(g_core[way](&g_queue, &place.Request, &whenDone) == S_OK_ && g_queue.First == &place.Request && place.Request.Next == NULL,
              "way %d: the last one has nobody after it", way);
        Check(g_queue.WhenDone == &whenDone, "way %d: the place for the event is passed on", way);
        other.Priority = -1;                    /* before the one there is */
        Check(g_core[way](&g_queue, &other.Request, NULL) == S_OK_ && g_queue.First == &other.Request && other.Request.Next == &place.Request,
              "way %d: one before others knows the next one", way);
        g_queue.IsFull = TRUE;
        Check(g_core[way](&g_queue, &other.Request, NULL) == QUEUE_FULL, "way %d: the queue's own answer", way);
        g_queue.IsFull = FALSE;
        g_queue.WhenDone = &whenDone;
        Check(g_core[way](&g_queue, NULL, NULL) == WBEM_E_OUT_OF_MEMORY_ && g_queue.WhenDone == &whenDone, "way %d: no memory for a request", way);
    }
}

int main(int count, char **words)
{
    unsigned seed = count > 2 ? (unsigned)strtoul(words[2], NULL, 10) : 1, round;
    long rounds;
    if (count < 3) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    pthread_mutex_init(&g_queue.Lock, NULL);
    g_core[0] = g_core[1] = ModelEnqueue;
    if (strcmp(words[1], "alone") == 0) {
        g_isAlone = TRUE;
        for (round = 0; round < 20 && g_wrong == 0; round++) RunRound(seed + round);
        printf("WRONG %ld\n", g_wrong);
        return 0;
    }
    CheckOneByOne();
    rounds = strtol(words[1], NULL, 10);
    for (round = 0; round < (unsigned)rounds; round++) RunRound(seed + round);
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
