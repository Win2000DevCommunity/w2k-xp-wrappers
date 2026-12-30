/*===========================================================================
  exwbem_selfevents_hostdriver.c -- the queue of the events with which WMI's service tells
  about itself (modules/exwbem/exwbem_selfevents.c), on the build host:
  exwbem_selfevents_hosttest.py builds this and runs it, with the address and undefined
  behaviour sanitizers, and once more with the thread sanitizer.

  The module is part of this file. Around it: Windows (exwbem_threads_hostmodel.h); WMI objects
  that remember what has been put into them; and a sink that writes down what comes.

  Usage:  driver ROUNDS SEED.  Lines "FAIL ..." for what is wrong, and in the end
  "RESULT checks failures".
===========================================================================*/
#include "exwbem_threads_hostmodel.h"

/*---------------------------------------------------------------------------
  WMI.
---------------------------------------------------------------------------*/
typedef struct { const WBEM_OBJECT_METHODS *Methods; char Text[400]; } OBJECT;

static ULONG ReleaseObject(WBEM_OBJECT *self) { GiveMemory(self); return 0; }
static HRESULT PutProperty(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WMI_VALUE *value, LONG type)
{
    char *at = ((OBJECT *)self)->Text + strlen(((OBJECT *)self)->Text);
    (void)flags; (void)type;
    *at++ = ' ';
    while (*name != 0) *at++ = (char)*name++;
    *at++ = '=';
    if (value->Kind == VT_BSTR_) for (name = value->Text; *name != 0; name++) *at++ = (char)*name;
    else at += sprintf(at, "%d", value->Kind == VT_BOOL_ ? (int)value->Truth : (int)value->Number);
    *at = 0;
    return S_OK_;
}
static const WBEM_OBJECT_METHODS kObjectMethods = { .Release = ReleaseObject, .Put = PutProperty };

static OBJECT *NewObject(LPCWSTR className)
{
    OBJECT *object = (OBJECT *)TakeMemory(sizeof(*object));
    size_t at;
    object->Methods = &kObjectMethods;
    for (at = 0; className != NULL && className[at] != 0; at++) object->Text[at] = (char)className[at];
    return object;
}

static long volatile g_connections;
static ULONG AddRefNamespace(WBEM_SERVICES *self) { (void)self; return (ULONG)__atomic_add_fetch(&g_connections, 1, __ATOMIC_SEQ_CST); }
static ULONG ReleaseNamespace(WBEM_SERVICES *self) { (void)self; return (ULONG)__atomic_sub_fetch(&g_connections, 1, __ATOMIC_SEQ_CST); }
/* "There" is there, and nothing else. */
static HRESULT GetFromNamespace(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
{
    (void)self; (void)flags; (void)context; (void)callResult;
    if (path[0] != 'T') return WBEM_E_NOT_FOUND_;
    *object = NewObject(NULL);
    return S_OK_;
}
static const WBEM_SERVICES_METHODS kNamespaceMethods = { .AddRef = AddRefNamespace, .Release = ReleaseNamespace, .GetObject = GetFromNamespace };
static WBEM_SERVICES g_namespace = { &kNamespaceMethods };

HRESULT ExwbemNewObject(WBEM_SERVICES *namespace, LPCWSTR className, WBEM_OBJECT **object)
{
    if (namespace != &g_namespace) abort();
    *object = (WBEM_OBJECT *)NewObject(className);
    return S_OK_;
}
HRESULT ExWmiConnectInside(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    if (namespacePath[0] != 'r') return WBEM_E_NOT_FOUND_;
    AddRefNamespace(&g_namespace);
    *services = &g_namespace;
    return S_OK_;
}

#include "../../modules/exwbem/exwbem_selfevents.c"

/* What has come, each with the moment. */
#define COME_AT_MOST 200000
typedef struct { char Text[120]; DWORD At; } COME;
static COME          g_come[COME_AT_MOST];
static long volatile g_comeCount, g_sinkReferences;
static ULONG AddRefSink(WBEM_OBJECT_SINK *self) { (void)self; return (ULONG)__atomic_add_fetch(&g_sinkReferences, 1, __ATOMIC_SEQ_CST); }
static ULONG ReleaseSink(WBEM_OBJECT_SINK *self) { (void)self; return (ULONG)__atomic_sub_fetch(&g_sinkReferences, 1, __ATOMIC_SEQ_CST); }
static HRESULT TakeEvents(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    long place = g_comeCount;                   /* one thread gives them */
    (void)self;
    if (count != 1 || place == COME_AT_MOST) abort();
    snprintf(g_come[place].Text, sizeof(g_come[place].Text), "%.119s", ((OBJECT *)objects[0])->Text);
    g_come[place].At = GetTickCount();
    __atomic_store_n(&g_comeCount, place + 1, __ATOMIC_SEQ_CST);
    return S_OK_;
}
static const WBEM_OBJECT_SINK_METHODS kSinkMethods = { .AddRef = AddRefSink, .Release = ReleaseSink, .Indicate = TakeEvents };
static WBEM_OBJECT_SINK g_sink = { &kSinkMethods };

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static long Come(void) { return __atomic_load_n(&g_comeCount, __ATOMIC_SEQ_CST); }
static int AwaitCome(long count, DWORD milliseconds)
{
    DWORD begin = GetTickCount();
    while (Come() < count && GetTickCount() - begin < milliseconds) usleep(200);
    return Come() >= count;
}
/* So many have come: the one at the place, or an empty one. */
static const COME *AwaitAt(long place, long count, DWORD milliseconds)
{
    static const COME kNone;
    return AwaitCome(count, milliseconds) ? &g_come[place] : &kNone;
}
static OWN_PROVIDER *NewProvider(void)
{
    OWN_PROVIDER *provider = (OWN_PROVIDER *)TakeMemory(sizeof(OWN_PROVIDER) + sizeof(SELF_EVENT_LISTENER));
    provider->Namespace = &g_namespace;
    return provider;
}
static void ListenTo(OWN_PROVIDER *provider, DWORD id, LPCWSTR query)
{
    WCHAR copy[200];
    memcpy(copy, query, (LengthOf(query) + 1) * sizeof(WCHAR));
    Check(ExwbemNewSelfEventQuery(provider, id, NULL, copy) == S_OK_, "a query is taken");
}

static SELF_EVENT *NumberedEvent(LPCWSTR className, DWORD number)
{
    SELF_EVENT *event = ExwbemBeginEvent(className);
    ExwbemPutNumber(event, L"N", number);
    return event;
}

/* One event after the other, with what is known of it later. */
static void TestOneByOne(void)
{
    OWN_PROVIDER *provider = NewProvider(), *newer;
    const COME *come, *next;
    BOOL isQuick = FALSE;
    int one, other, tries;
    long before;
    DWORD given;
    Check(!ExwbemIsEventWanted(L"MSFT_WmiFilterActivated") && ExwbemBeginEvent(L"MSFT_WmiFilterActivated") == NULL, "nobody listens yet");
    ExwbemPutText(NULL, L"Name", L"x");         /* which nothing minds */
    ExwbemPutNamespace(NULL, L"root");
    ExwbemGiveEvent(NULL);
    ExwbemGiveUncertainEvent(NULL, &one);
    ExwbemGiveEventWith(NULL, L"root", L"There");
    ExwbemSettleEvent(&one, TRUE);
    ListenTo(provider, 1, L"select * from MSFT_WmiFilterEvent where Name = 'x'");
    Check(ExwbemProvideSelfEvents(provider, &g_sink, 0) == S_OK_, "the sink is taken");
    Check(ExwbemIsEventWanted(L"MSFT_WmiFilterActivated") && ExwbemIsEventWanted(L"msft_wmifilterdeactivated"), "events of a class below");
    Check(!ExwbemIsEventWanted(L"MSFT_WmiRegisterNotificationSink") && !ExwbemIsEventWanted(L"MSFT_WmiEssEvent"), "... but not beside it or above");
    ListenTo(provider, 2, L"SELECT Name\tFROM\r\n MSFT_WmiSelfEvent");
    Check(ExwbemIsEventWanted(L"MSFT_WmiRegisterNotificationSink") && ExwbemIsEventWanted(L"Msft_WmiProvider_GetObjectAsyncEvent_Pre"), "events of all");
    ExwbemCancelSelfEventQuery(provider, 2);
    Check(!ExwbemIsEventWanted(L"MSFT_WmiRegisterNotificationSink"), "... until that has ended");
    ListenTo(provider, 3, L"SELECT * FROM MSFT_WmiEssEvent");

    given = GetTickCount();
    ExwbemGiveUncertainEvent(NumberedEvent(L"MSFT_WmiFilterActivated", 1), &one);
    ExwbemGiveEvent(NumberedEvent(L"MSFT_WmiFilterDeactivated", 2));
    ExwbemGiveUncertainEvent(NumberedEvent(L"MSFT_WmiFilterActivated", 3), &other);
    ExwbemSettleEvent(&other, FALSE);
    Check(!AwaitCome(1, 300), "nothing comes before the first is known");
    ExwbemSettleEvent(&one, TRUE);
    come = AwaitAt(0, 2, 5000);
    next = AwaitAt(1, 2, 5000);
    Check(strcmp(come->Text, "MSFT_WmiFilterActivated N=1") == 0 && strcmp(next->Text, "MSFT_WmiFilterDeactivated N=2") == 0,
          "then both in their order, and not the third: %s, %s", come->Text, next->Text);
    given = GetTickCount();
    ExwbemGiveUncertainEvent(NumberedEvent(L"MSFT_WmiFilterActivated", 4), &one);
    come = AwaitAt(2, 3, 20000);
    Check(strstr(come->Text, "N=4") != NULL && come->At - given >= UNCERTAIN_AT_MOST_MS - CLOCK_SPEED,
          "one nobody says anything about comes after a second: %u", (unsigned)(come->At - given));

    /* ... and what is said is heeded at once, not when the second is over. The build host may be
       busy, and so it has some tries. */
    for (tries = 0; tries < 10 && !isQuick; tries++) {
        before = Come();
        ExwbemGiveUncertainEvent(NumberedEvent(L"MSFT_WmiFilterActivated", 4), &one);
        Pause_(100);
        given = GetTickCount();
        ExwbemSettleEvent(&one, TRUE);
        isQuick = AwaitAt(before, before + 1, 5000)->At - given < 400;
    }
    Check(isQuick, "one that is known now comes at once");

    before = Come();
    ExwbemGiveEventWith(NumberedEvent(L"MSFT_WmiFilterActivated", 5), L"root/a", L"Gone");
    ExwbemGiveEventWith(NumberedEvent(L"MSFT_WmiFilterActivated", 6), L"nowhere", L"There");
    ExwbemGiveEventWith(NumberedEvent(L"MSFT_WmiFilterActivated", 7), L"root/a", L"There");
    ExwbemGiveEventWith(NumberedEvent(L"MSFT_WmiFilterActivated", 8), L"root/a", NULL);
    come = AwaitAt(before, before + 2, 5000);
    next = AwaitAt(before + 1, before + 2, 5000);
    Check(strstr(come->Text, "N=7") != NULL && strstr(next->Text, "N=8") != NULL, "those whose object is there: %s, %s", come->Text, next->Text);

    before = Come();
    {
        SELF_EVENT *event = ExwbemBeginEvent(L"MSFT_WmiRegisterNotificationSink");
        ExwbemPutNamespace(event, L"root\\a\\b");
        ExwbemPutAddress(event, L"Sink", (const void *)(ULONG_PTR)4000000000u);
        ExwbemPutTruth(event, L"T", TRUE);
        ExwbemPutText(event, L"None", NULL);
        ExwbemGiveEvent(event);
        ExwbemForgetEvent(NumberedEvent(L"MSFT_WmiEssEvent", 9));
    }
    come = AwaitAt(before, before + 1, 5000);
    Check(strcmp(come->Text, "MSFT_WmiRegisterNotificationSink Namespace=//./root/a/b Sink=4000000000 T=-1") == 0, "values: %s", come->Text);

    /* The registration is written once more: a new object, before the old one goes. */
    newer = NewProvider();
    ListenTo(newer, 1, L"SELECT * FROM MSFT_WmiEssEvent");
    ExwbemProvideSelfEvents(newer, &g_sink, 0);
    ExwbemEndSelfEvents(provider);
    before = Come();
    ExwbemGiveEvent(NumberedEvent(L"MSFT_WmiFilterActivated", 10));
    Check(AwaitCome(before + 1, 5000), "the events are the new one's");
    ExwbemCancelSelfEventQuery(newer, 1);
    Check(AwaitNoThread(), "without a query the thread goes");
    Check(ExwbemBeginEvent(L"MSFT_WmiFilterActivated") == NULL, "... and nothing is written down");
    g_noThreads = TRUE;
    Check(ExwbemNewSelfEventQuery(newer, 5, NULL, NULL) == WBEM_E_OUT_OF_MEMORY_, "no thread can be made");
    g_noThreads = FALSE;
    ExwbemCancelSelfEventQuery(newer, 5);
    ListenTo(newer, 6, L"SELECT * FROM MSFT_WmiEssEvent");
    ExwbemGiveEvent(NumberedEvent(L"MSFT_WmiFilterActivated", 11));
    Check(AwaitCome(before + 2, 5000), "with a new query there is one again");
    ExwbemEndSelfEvents(newer);
    Check(AwaitNoThread(), "the last one ends");
    GiveMemory(provider);
    GiveMemory(newer);
    Check(g_sinkReferences == 0 && g_connections == 0, "nothing is held: %ld, %ld", g_sinkReferences, g_connections);
}

/* Many threads give events, some of which have not happened after all. */
#define THREADS 6
typedef struct { DWORD Number, Rounds, Seed; long Certain, Dropped; } GIVER;
static BOOL AreMany(void)                       /* waiting: more would be left out */
{
    BOOL areMany;
    EnterCriticalSection(&g_events.Lock);
    areMany = g_events.Waiting > WAITING_AT_MOST / 2;
    LeaveCriticalSection(&g_events.Lock);
    return areMany;
}
static void *GiveEvents(void *parameter)
{
    GIVER *giver = (GIVER *)parameter;
    DWORD round;
    unsigned int seed = giver->Seed;
    char about[4];
    for (round = 0; round < giver->Rounds; round++) {
        DWORD number = giver->Number * 1000000 + round, what = (DWORD)rand_r(&seed) % 100;
        SELF_EVENT *event = NumberedEvent(what % 2 != 0 ? L"MSFT_WmiFilterActivated" : L"MSFT_WmiFilterDeactivated", number);
        while (AreMany()) usleep(100);
        if (what < 70) {
            ExwbemGiveEvent(event);
            giver->Certain++;
        } else {
            BOOL hasHappened = what < 90;
            ExwbemGiveUncertainEvent(event, &about[round % 4]);
            if (what % 3 == 0) usleep((unsigned)rand_r(&seed) % 200);
            ExwbemSettleEvent(&about[round % 4], hasHappened);
            if (hasHappened) giver->Certain++; else giver->Dropped++;
        }
    }
    return NULL;
}

static void TestManyAtOnce(DWORD rounds, DWORD seed)
{
    OWN_PROVIDER *provider = NewProvider();
    GIVER givers[THREADS];
    pthread_t threads[THREADS];
    long before = Come(), expected = 0, index, dropped = 0;
    DWORD number, last[THREADS] = { 0 };
    ListenTo(provider, 1, L"SELECT * FROM MSFT_WmiEssEvent");
    ExwbemProvideSelfEvents(provider, &g_sink, 0);
    memset(givers, 0, sizeof(givers));
    for (number = 0; number < THREADS; number++) {
        givers[number].Number = number + 1;
        givers[number].Rounds = rounds;
        givers[number].Seed = seed + number;
        pthread_create(&threads[number], NULL, GiveEvents, &givers[number]);
    }
    for (number = 0; number < 200; number++) {                  /* queries come and go meanwhile */
        ListenTo(provider, 2, L"SELECT * FROM MSFT_WmiFilterEvent");
        ExwbemCancelSelfEventQuery(provider, 2);
        usleep(100);
    }
    for (number = 0; number < THREADS; number++) {
        pthread_join(threads[number], NULL);
        expected += givers[number].Certain;
        dropped += givers[number].Dropped;
    }
    Check(AwaitCome(before + expected, 60000), "all that have happened come: %ld of %ld", Come() - before, expected);
    Pause_(3000);
    Check(Come() == before + expected, "... once, and none of the %ld others: %ld", dropped, Come() - before);
    for (index = before; index < Come(); index++) {
        DWORD value = (DWORD)strtoul(strstr(g_come[index].Text, "N=") + 2, NULL, 10), giver = value / 1000000 - 1;
        if (!Check(giver < THREADS && value > last[giver], "each thread's in their order: %u after %u", (unsigned)value, giver < THREADS ? (unsigned)last[giver] : 0)) break;
        last[giver] = value;
    }
    ExwbemEndSelfEvents(provider);
    Check(AwaitNoThread(), "the thread ends");
    GiveMemory(provider);
}

int main(int count, char **arguments)
{
    DWORD rounds = count > 1 ? (DWORD)atoi(arguments[1]) : 1000, seed = count > 2 ? (DWORD)atoi(arguments[2]) : 1;
    ExwbemPrepareSelfEvents();
    TestOneByOne();
    TestManyAtOnce(rounds, seed);
    Check(g_blocks == 0, "every block of memory has been given back: %ld", g_blocks);
    Check(g_sinkReferences == 0 && g_connections == 0, "and every reference");
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
