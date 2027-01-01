/*===========================================================================
  exwbem_keptevents_hostdriver.c -- a filter's events while the providers are asked about it
  (modules/exwbem/exwbem_keptevents.c), on the build host: exwbem_keptevents_hosttest.py builds
  this and runs it, with the address and undefined behaviour sanitizers, and once more with the
  thread sanitizer.

  The module is part of this file. Around it is a model of Windows 2000's event system:
    * a provider's events come on threads of their own, each of which has the provider's lock
      while it gives one; an event is a number that says whose it is and which one;
    * when a class changes the event system takes the locks of all providers, begins a question
      to each about each filter, gives the locks back, and asks later, with nothing locked; the
      provider says yes or no. Several classes change at a time;
    * a filter drops whatever comes as long as a question is open.

  Usage:  driver ROUNDS SEED        lines "FAIL ..." for what is wrong, and in the end
                                    "RESULT checks failures"
          driver alone SEED         Windows 2000's event system without the module: "LOST n"
===========================================================================*/
#include "exwbem_threads_hostmodel.h"
#include "../../modules/exwbem/exwbem_keptevents.c"

#define FILTERS             3
#define PROVIDERS           3
#define EVENTS_OF_A_SENDER  300
#define CHANGERS            2
#define EVENTS_IN_A_CALL    3
#define PARTS(event)        (((const EVENT_MODEL *)(event))->Sender), (((const EVENT_MODEL *)(event))->Number)

/*---------------------------------------------------------------------------
  Events. Of a copy it is known that it is one, and when it has been made.
---------------------------------------------------------------------------*/
typedef struct { WBEM_OBJECT Object; LONG References; int Sender; long Number; BOOL IsCopy, HasTime; } EVENT_MODEL;
static const WBEM_OBJECT_METHODS kEventMethods;
static BOOL volatile g_noCopies;

static WBEM_OBJECT *MakeEvent(int sender, long number, BOOL isCopy)
{
    EVENT_MODEL *event = (EVENT_MODEL *)TakeMemory(sizeof(*event));
    event->Object.Methods = &kEventMethods;
    event->References = 1;
    event->Sender = sender;
    event->Number = number;
    event->IsCopy = isCopy;
    return &event->Object;
}
static ULONG EventAddRef(WBEM_OBJECT *self) { return (ULONG)__atomic_add_fetch(&((EVENT_MODEL *)self)->References, 1, __ATOMIC_SEQ_CST); }
static ULONG EventRelease(WBEM_OBJECT *self)
{
    LONG remaining = __atomic_sub_fetch(&((EVENT_MODEL *)self)->References, 1, __ATOMIC_SEQ_CST);
    if (remaining == 0) GiveMemory(self);
    return (ULONG)remaining;
}
static HRESULT EventClone(WBEM_OBJECT *self, WBEM_OBJECT **copy)
{
    if (g_noCopies) return WBEM_E_OUT_OF_MEMORY_;
    *copy = MakeEvent(PARTS(self), TRUE);
    ((EVENT_MODEL *)*copy)->HasTime = ((EVENT_MODEL *)self)->HasTime;
    return S_OK_;
}
static const WBEM_OBJECT_METHODS kEventMethods = { .AddRef = EventAddRef, .Release = EventRelease, .Clone = EventClone };

/*---------------------------------------------------------------------------
  The filters. The first one wants the events' time.
---------------------------------------------------------------------------*/
typedef struct {
    pthread_mutex_t Lock;                       /* of what follows */
    LONG            OpenQuestions;              /* Windows 2000's own number, and how many there really are */
    LONG            ReallyOpen;
    long            Heard, LastOf[PROVIDERS];   /* the last event of each sender's that has come */
    BOOL            IsNobody;                   /* the providers have said something nobody understands */
    long            OutOfTurn, TooEarly, WithoutTime;
} FILTER_MODEL;
static FILTER_MODEL g_filters[FILTERS];
static BOOL volatile g_isAlone, g_isSlow;

BOOL ExwbemWantsAll(PVOID filter)   { return filter == &g_filters[0]; }
BOOL ExwbemIsAdmitted(PVOID filter) { return !((FILTER_MODEL *)filter)->IsNobody; }

/* Of an event that has its time already it is the event itself. */
WBEM_OBJECT *ExwbemTimeEvent(PVOID filter, WBEM_OBJECT *event)
{
    (void)filter;
    if (((EVENT_MODEL *)event)->HasTime || ((EVENT_MODEL *)event)->Number % 5 == 0) {
        EventAddRef(event);
        return event;
    }
    event = MakeEvent(PARTS(event), TRUE);
    ((EVENT_MODEL *)event)->HasTime = TRUE;
    return event;
}

HRESULT ExwbemPassOn(PVOID context, LONG count, WBEM_OBJECT **events)
{
    FILTER_MODEL *filter = (FILTER_MODEL *)context;
    LONG index;
    pthread_mutex_lock(&filter->Lock);
    filter->TooEarly += filter->ReallyOpen != 0;
    if (filter->OpenQuestions < 1) {            /* CEventFilter::Deliver */
        for (index = 0; index < count; index++) {
            const EVENT_MODEL *event = (const EVENT_MODEL *)events[index];
            if (event->Number <= filter->LastOf[event->Sender]) filter->OutOfTurn++;
            if (ExwbemWantsAll(filter) && event->IsCopy && !event->HasTime && event->Number % 5 != 0) filter->WithoutTime++;
            filter->LastOf[event->Sender] = event->Number;
            filter->Heard++;
        }
    }
    pthread_mutex_unlock(&filter->Lock);
    if (g_isSlow) usleep(20);
    return S_OK_;
}

/* What the event system calls for the events of a provider (the method of the filter's table). */
static void GiveToFilter(FILTER_MODEL *filter, LONG count, WBEM_OBJECT **events)
{
    if (g_isAlone || !ExwbemKeepEvents(filter, count, events)) ExwbemPassOn(filter, count, events);
}

/* The two places in the event system's code, with exwbem_eventsystem.c between. */
static void Begin(FILTER_MODEL *filter)
{
    pthread_mutex_lock(&filter->Lock);
    filter->ReallyOpen++;
    pthread_mutex_unlock(&filter->Lock);
    if (g_isAlone || !ExwbemQuestionBegins(filter)) __atomic_add_fetch(&filter->OpenQuestions, 1, __ATOMIC_SEQ_CST);
}
static void End(FILTER_MODEL *filter)
{
    pthread_mutex_lock(&filter->Lock);
    filter->ReallyOpen--;
    pthread_mutex_unlock(&filter->Lock);
    if (g_isAlone || !ExwbemQuestionEnds(filter)) __atomic_sub_fetch(&filter->OpenQuestions, 1, __ATOMIC_SEQ_CST);
}

/*---------------------------------------------------------------------------
  The providers, and the classes that change.
---------------------------------------------------------------------------*/
static pthread_mutex_t g_proxyLocks[PROVIDERS];
static int             g_areSending;

static void *Send(void *parameter)
{
    int sender = (int)(long)parameter, index;
    unsigned seed = (unsigned)sender + 11;
    long number = 1;
    while (number <= EVENTS_OF_A_SENDER) {
        WBEM_OBJECT *events[EVENTS_IN_A_CALL];
        int count = 1 + (int)((unsigned)rand_r(&seed) % EVENTS_IN_A_CALL), filter;
        for (index = 0; index < count; index++) events[index] = MakeEvent(sender, number++, FALSE);
        pthread_mutex_lock(&g_proxyLocks[sender]);
        for (filter = 0; filter < FILTERS; filter++) GiveToFilter(&g_filters[filter], count, events);
        pthread_mutex_unlock(&g_proxyLocks[sender]);
        for (index = 0; index < count; index++) {
            ((EVENT_MODEL *)events[index])->Number = -1;        /* the provider's object is its own again */
            EventRelease(events[index]);
        }
        if (rand_r(&seed) % 4 == 0) usleep((unsigned)rand_r(&seed) % 60);
    }
    return NULL;
}

static pthread_mutex_t g_namespaceLock = PTHREAD_MUTEX_INITIALIZER;
static void *ChangeClasses(void *parameter)
{
    unsigned seed = (unsigned)(long)parameter;
    while (__atomic_load_n(&g_areSending, __ATOMIC_ACQUIRE)) {
        int provider, filter;
        pthread_mutex_lock(&g_namespaceLock);
        for (provider = 0; provider < PROVIDERS; provider++) pthread_mutex_lock(&g_proxyLocks[provider]);
        for (filter = 0; filter < FILTERS; filter++) for (provider = 0; provider < PROVIDERS; provider++) Begin(&g_filters[filter]);
        for (provider = 0; provider < PROVIDERS; provider++) pthread_mutex_unlock(&g_proxyLocks[provider]);
        pthread_mutex_unlock(&g_namespaceLock);
        for (filter = 0; filter < FILTERS; filter++) for (provider = 0; provider < PROVIDERS; provider++) {
            if (rand_r(&seed) % 3 == 0) usleep((unsigned)rand_r(&seed) % 40);
            End(&g_filters[filter]);
        }
        usleep((unsigned)rand_r(&seed) % 200);
    }
    return NULL;
}

/* One round: all send, and classes change. */
static long RunRound(unsigned seed)
{
    pthread_t senders[PROVIDERS], changers[CHANGERS];
    long index, lost = 0;
    int filter, sender;
    memset(g_filters, 0, sizeof(g_filters));
    g_isSlow = seed % 3 == 0;
    for (filter = 0; filter < FILTERS; filter++) {
        pthread_mutex_init(&g_filters[filter].Lock, NULL);
        if (!g_isAlone) Check(ExwbemPrepareToKeep(&g_filters[filter]) && ExwbemPrepareToKeep(&g_filters[filter]), "the filter has a keeper, and keeps it");
    }
    __atomic_store_n(&g_areSending, 1, __ATOMIC_RELEASE);
    for (index = 0; index < CHANGERS; index++) pthread_create(&changers[index], NULL, ChangeClasses, (void *)(long)(seed * 8 + (unsigned)index));
    for (index = 0; index < PROVIDERS; index++) pthread_create(&senders[index], NULL, Send, (void *)index);
    for (index = 0; index < PROVIDERS; index++) pthread_join(senders[index], NULL);
    __atomic_store_n(&g_areSending, 0, __ATOMIC_RELEASE);
    for (index = 0; index < CHANGERS; index++) pthread_join(changers[index], NULL);
    for (filter = 0; filter < FILTERS; filter++) {
        const FILTER_MODEL *model = &g_filters[filter];
        long right = 0;
        for (sender = 0; sender < PROVIDERS; sender++) right += EVENTS_OF_A_SENDER;
        lost += right - model->Heard;
        if (g_isAlone) continue;
        Check(model->Heard >= right && model->Heard <= right + PROVIDERS * EVENTS_IN_A_CALL, "filter %d has got %ld events of %ld", filter, model->Heard, right);
        Check(model->OutOfTurn == 0, "filter %d: %ld events overtook others of the same provider", filter, model->OutOfTurn);
        Check(model->WithoutTime == 0, "filter %d: %ld events have waited and have no time", filter, model->WithoutTime);
        ExwbemForgetKeptEvents(&g_filters[filter]);
    }
    return lost;
}

/*---------------------------------------------------------------------------
  One thing after the other, in one thread.
---------------------------------------------------------------------------*/
static void GiveNumbers(FILTER_MODEL *filter, long first, long count)
{
    long number;
    for (number = first; number < first + count; number++) {
        WBEM_OBJECT *event = MakeEvent(0, number, FALSE);
        GiveToFilter(filter, 1, &event);
        EventRelease(event);
    }
}

static void CheckSteps(void)
{
    FILTER_MODEL *filter = &g_filters[1];
    long blocks = g_blocks;
    memset(g_filters, 0, sizeof(g_filters));
    pthread_mutex_init(&filter->Lock, NULL);
    Check(!ExwbemQuestionBegins(filter) && !ExwbemQuestionEnds(filter), "a filter nobody knows is not counted");
    g_noMemory = TRUE;
    Check(!ExwbemPrepareToKeep(filter), "without memory there is no keeper");
    g_noMemory = FALSE;
    Check(ExwbemPrepareToKeep(filter), "a keeper");
    Check(!ExwbemQuestionEnds(filter), "no question is open");
    GiveNumbers(filter, 1, 3);
    Check(filter->Heard == 3, "without a question events go on: %ld", filter->Heard);
    Begin(filter);
    Begin(filter);
    GiveNumbers(filter, 4, 2);
    End(filter);
    GiveNumbers(filter, 6, 2);
    Check(filter->Heard == 3, "two questions, one answer: nothing goes on: %ld", filter->Heard);
    End(filter);
    Check(filter->Heard == 7 && filter->LastOf[0] == 7 && filter->OutOfTurn == 0, "both answers: all go on: %ld", filter->Heard);
    Check(filter->TooEarly == 0, "nothing goes on before an answer");
    /* refused: it is switched off, and what has been kept is nobody's */
    Begin(filter);
    GiveNumbers(filter, 8, 5);
    ExwbemDropKeptEvents(filter);
    End(filter);
    Check(filter->Heard == 7, "switched off: nobody gets them: %ld", filter->Heard);
    /* the providers say what nobody understands */
    Begin(filter);
    GiveNumbers(filter, 20, 5);
    filter->IsNobody = TRUE;
    End(filter);
    filter->IsNobody = FALSE;
    Check(filter->Heard == 7, "admitted to none: %ld", filter->Heard);
    /* no more than that, and the first ones */
    Begin(filter);
    GiveNumbers(filter, 100, KEPT_AT_MOST + 50);
    End(filter);
    Check(filter->Heard == 7 + (long)KEPT_AT_MOST && filter->LastOf[0] == 100 + (long)KEPT_AT_MOST - 1, "as many as there is room for: %ld", filter->Heard);
    GiveNumbers(filter, 5000, 1);
    Check(filter->LastOf[0] == 5000, "and then as before");
    /* without memory an event is lost, as on Windows 2000, and the next one is not */
    filter->Heard = 0;
    Begin(filter);
    g_noMemory = TRUE;
    GiveNumbers(filter, 5001, 1);
    g_noMemory = FALSE;
    g_noCopies = TRUE;
    GiveNumbers(filter, 5002, 1);
    g_noCopies = FALSE;
    GiveNumbers(filter, 5003, 1);
    End(filter);
    Check(filter->Heard == 1 && filter->LastOf[0] == 5003, "without memory: %ld, %ld", filter->Heard, filter->LastOf[0]);
    /* the filter goes with a question open */
    Begin(filter);
    GiveNumbers(filter, 6000, 4);
    ExwbemForgetKeptEvents(filter);
    ExwbemForgetKeptEvents(filter);
    Check(!ExwbemQuestionEnds(filter), "the one that has gone is not counted any more");
    Check(g_blocks == blocks, "everything has been given back: %ld", g_blocks - blocks);
}

int main(int count, char **words)
{
    unsigned seed = count > 2 ? (unsigned)strtoul(words[2], NULL, 10) : 1, round;
    long rounds, blocks;
    int provider;
    if (count < 3) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (provider = 0; provider < PROVIDERS; provider++) pthread_mutex_init(&g_proxyLocks[provider], NULL);
    if (strcmp(words[1], "alone") == 0) {
        g_isAlone = TRUE;
        printf("LOST %ld\n", RunRound(seed));
        return 0;
    }
    ExwbemPrepareKeptEvents();
    CheckSteps();
    rounds = strtol(words[1], NULL, 10);
    blocks = g_blocks;
    for (round = 0; round < (unsigned)rounds; round++) RunRound(seed + round);
    Check(g_blocks == blocks, "after all rounds everything has been given back: %ld", g_blocks - blocks);
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
