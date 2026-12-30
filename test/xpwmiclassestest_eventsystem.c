/*===========================================================================
  xpwmiclassestest_eventsystem.c -- the part "/eventsystem" of XPWMIC.EXE: what WMI's event
                                    system tells about itself (MSFT_WmiEssEvent), and what it
                                    says to a query it does not take.

  One listener hears of everything the event system does; the parts below begin to listen to
  something and end it, make a permanent subscription and take it away, and look for what has
  been told about it. Other programs do the same all the time: what counts are the events that
  name a query, a filter or a consumer of this program's.

  Where the two systems differ: Windows XP's event system has a filter of its own for the
  definition of each class somebody listens to, and tells about that one, too. These events
  are left out here.
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) LONG WINAPI InterlockedExchangeAdd(LONG volatile *, LONG);

#define ANSWER_MS                   15000       /* so long an event may take */
#define QUIET_MS                    2500        /* what has not come by then does not come */
#define UNUSED_MS                   150000      /* after that nothing is kept any more that nobody uses */
#define SUBSCRIPTIONS               L"root\\subscription"
#define OWN_CONSUMER                L"LogFileEventConsumer.Name=\"" SUBSCRIPTION_NAME L"\""
#define OWN_FILTER                  L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\""

#define BEGINS                      L"MSFT_WmiRegisterNotificationSink"
#define ENDS                        L"MSFT_WmiCancelNotificationSink"
#define IS_ON                       L"MSFT_WmiFilterActivated"
#define IS_OFF                      L"MSFT_WmiFilterDeactivated"
#define PROVIDER_LOADED             L"MSFT_WmiConsumerProviderLoaded"
#define PROVIDER_UNLOADED           L"MSFT_WmiConsumerProviderUnloaded"
#define SINK_LOADED                 L"MSFT_WmiConsumerProviderSinkLoaded"
#define SINK_UNLOADED               L"MSFT_WmiConsumerProviderSinkUnloaded"
#define THREAD_CREATED              L"MSFT_WmiThreadPoolThreadCreated"
#define THREAD_DELETED              L"MSFT_WmiThreadPoolThreadDeleted"

/*---------------------------------------------------------------------------
  What has been told.
---------------------------------------------------------------------------*/
typedef struct {
    BSTR  Class, Namespace, Name, Language, Query, Sink, Provider, Consumer;
    BOOL  HasMachine;
    DWORD Thread;
} TOLD;

#define TOLD_AT_MOST 4000
static TOLD          g_told[TOLD_AT_MOST];
static LONG volatile g_toldCount;               /* what stands before that place is complete ... */
static LONG volatile g_toldBegun;               /* ... when it is as many as have been begun */

static void TakeTold(WBEM_OBJECT *event, PVOID unused)
{
    LONG place = InterlockedExchangeAdd(&g_toldBegun, 1);
    TOLD *told = &g_told[place];
    (void)unused;
    if (place >= TOLD_AT_MOST) return;
    told->Namespace = TextOf(event, L"Namespace");
    told->Name = TextOf(event, L"Name");
    told->Language = TextOf(event, L"QueryLanguage");
    told->Query = TextOf(event, L"Query");
    told->Sink = TextOf(event, L"Sink");
    told->Provider = TextOf(event, L"ProviderName");
    told->Consumer = TextOf(event, L"Consumer");
    told->HasMachine = HasValue(event, L"Machine");
    told->Thread = NumberIn(event, L"ThreadId");
    told->Class = TextOf(event, L"__CLASS");
    InterlockedIncrement(&g_toldCount);
}

static DWORD ToldSoFar(void) { return (DWORD)g_toldCount < TOLD_AT_MOST ? (DWORD)g_toldCount : TOLD_AT_MOST; }

/* An event is looked for by its class and by what one of its texts is; NULL: anything. */
typedef struct { LPCWSTR Class, Query, Name, Consumer; } WANTED;

static BOOL IsText(BSTR text, LPCWSTR wanted) { return wanted == NULL || (text != NULL && lstrcmpiW(text, wanted) == 0); }

static BOOL IsWanted(const TOLD *told, const WANTED *wanted)
{
    return IsText(told->Class, wanted->Class) && IsText(told->Query, wanted->Query) && IsText(told->Name, wanted->Name) &&
           (wanted->Consumer == NULL || Contains(told->Consumer, wanted->Consumer));
}

/* The first one since `from`, or NULL. */
static const TOLD *FindTold(DWORD from, const WANTED *wanted)
{
    DWORD index, count = ToldSoFar();
    for (index = from; index < count; index++) if (IsWanted(&g_told[index], wanted)) return &g_told[index];
    return NULL;
}

static DWORD CountTold(DWORD from, const WANTED *wanted)
{
    DWORD index, count = ToldSoFar(), found = 0;
    for (index = from; index < count; index++) found += IsWanted(&g_told[index], wanted) != FALSE;
    return found;
}

static const TOLD *AwaitTold(DWORD from, const WANTED *wanted, DWORD milliseconds, const char *check)
{
    DWORD begin = GetTickCount();
    const TOLD *told;
    while ((told = FindTold(from, wanted)) == NULL && GetTickCount() - begin < milliseconds) Sleep(50);
    Check(told != NULL, check, GetTickCount() - begin);
    return told;
}

/* Where it is told to be: Windows XP writes "//./root/cimv2". */
static void CheckPlace(const TOLD *told, LPCWSTR namespaceName, const char *check)
{
    CheckNamed(IsText(told->Namespace, namespaceName), check, told->Namespace, 0);
}

/*---------------------------------------------------------------------------
  A program listens.
---------------------------------------------------------------------------*/
/* The listener hears when somebody begins: that takes a while. */
static BOOL AwaitHearing(WBEM_SERVICES *services)
{
    static const WCHAR kAnything[] = L"SELECT * FROM __TimerEvent WHERE TimerId = 'XPWMIC, does anybody hear it'";
    const WANTED wanted = { BEGINS, kAnything, NULL, NULL };
    DWORD begin = GetTickCount();
    while (FindTold(0, &wanted) == NULL && GetTickCount() - begin < 30000) {
        WBEM_ENUMERATOR *events;
        BeginListening(services, kAnything, &events);
        Release(events);
    }
    return Check(FindTold(0, &wanted) != NULL, "it is told that somebody listens", GetTickCount() - begin);
}

static void CheckListener(LPCWSTR namespaceName, LPCWSTR told, LPCWSTR query)
{
    const WANTED begins = { BEGINS, query, NULL, NULL }, isOn = { IS_ON, query, NULL, NULL };
    const WANTED ends = { ENDS, query, NULL, NULL }, isOff = { IS_OFF, query, NULL, NULL };
    WBEM_SERVICES *services;
    WBEM_ENUMERATOR *events;
    const TOLD *first, *on, *last, *off;
    DWORD from = ToldSoFar();
    if (!Same("the namespace", (DWORD)Connect(namespaceName, &services), 0)) return;
    if (Same("somebody listens", (DWORD)BeginListening(services, query, &events), 0)) {
        first = AwaitTold(from, &begins, ANSWER_MS, "... that is told");
        on = AwaitTold(from, &isOn, ANSWER_MS, "... and that the query is on");
        if (first != NULL && on != NULL) {
            CheckPlace(first, told, "... where");
            SameText("... in which language", first->Language, L"WQL");
            CheckNamed(first->Sink != NULL && first->Sink[0] != '0', "... for whom", first->Sink, 0);
            Check(first < on, "... one after the other", 0);
            CheckPlace(on, told, "... the query's place");
            SameText("... and its language", on->Language, L"WQL");
            CheckNamed(on->Name != NULL && on->Name[0] == '$', "... and its name", on->Name, 0);
        }
        Release(events);
        last = AwaitTold(from, &ends, ANSWER_MS, "his end is told");
        off = AwaitTold(from, &isOff, ANSWER_MS, "... and that the query is off");
        if (first != NULL && last != NULL) {
            CheckPlace(last, told, "... where");
            SameText("... that it is he", last->Sink, first->Sink);
        }
        if (on != NULL && off != NULL) {
            SameText("... that it is this one", off->Name, on->Name);
            CheckPlace(off, told, "... the query's place");
        }
        Sleep(QUIET_MS);
        Same("he has begun once", CountTold(from, &begins), 1);
        Same("... and ended once", CountTold(from, &ends), 1);
        Same("his query has been on once", CountTold(from, &isOn), 1);
        Same("... and off once", CountTold(from, &isOff), 1);
    }
    Release(services);
}

/* A query nobody takes: he has begun, and that was all. */
static void CheckRefused(LPCWSTR query, HRESULT expected)
{
    const WANTED begins = { BEGINS, query, NULL, NULL }, isOn = { IS_ON, query, NULL, NULL }, ends = { ENDS, query, NULL, NULL };
    WBEM_ENUMERATOR *events;
    DWORD from = ToldSoFar();
    Same("a query that is refused", (DWORD)BeginListening(g_cimv2, query, &events), (DWORD)expected);
    Release(events);
    AwaitTold(from, &begins, ANSWER_MS, "... he has begun");
    Sleep(QUIET_MS);
    Same("... it is never on", CountTold(from, &isOn), 0);
    Same("... and he has not ended", CountTold(from, &ends), 0);
}

/*---------------------------------------------------------------------------
  A permanent subscription.
---------------------------------------------------------------------------*/
static const WCHAR kNearQuery[] = L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'LogFileEventConsumer' AND "
                                  L"TargetInstance.Name = 'XPWMIC happens'";
static const WCHAR kFarQuery[] = L"SELECT * FROM __InstanceModificationEvent WITHIN 7 WHERE TargetInstance ISA 'Win32_LocalTime' AND "
                                 L"TargetInstance.Second = 77";

static void EndSubscription(WBEM_SERVICES *subscriptions, DWORD *whenUnbound)
{
    DeleteBindings(subscriptions);
    Sleep(QUIET_MS);
    *whenUnbound = ToldSoFar();
    DeleteFrom(subscriptions, OWN_CONSUMER);
    DeleteFrom(subscriptions, OWN_FILTER);
}

/* `eventNamespace`: NULL for the one the filter lies in. */
static BOOL Subscribe(WBEM_SERVICES *subscriptions, LPCWSTR eventNamespace, LPCWSTR query, LPCWSTR fileName)
{
    WBEM_OBJECT *object = NewIn(subscriptions, L"__EventFilter");
    if (eventNamespace != NULL) PutText(object, L"EventNamespace", eventNamespace);
    PutText(object, L"QueryLanguage", L"WQL");
    PutText(object, L"Query", query);
    if (!Same("a filter", (DWORD)PutInto(subscriptions, object), 0)) return FALSE;
    object = NewIn(subscriptions, L"LogFileEventConsumer");
    PutText(object, L"Filename", fileName);
    PutText(object, L"Text", L"it has happened");
    if (!Same("a consumer", (DWORD)PutInto(subscriptions, object), 0)) return FALSE;
    Sleep(QUIET_MS);
    return TRUE;
}

/* What the filter waits for: one more consumer, which is gone at once. */
static void Happen(WBEM_SERVICES *subscriptions)
{
    static const WCHAR kName[] = L"XPWMIC happens";
    WBEM_OBJECT *object = NewIn(subscriptions, L"LogFileEventConsumer");
    PutText(object, L"Name", kName);
    PutText(object, L"Filename", L"none");
    PutText(object, L"Text", L"none");
    Same("something happens", (DWORD)PutInto(subscriptions, object), 0);
    DeleteFrom(subscriptions, L"LogFileEventConsumer.Name=\"XPWMIC happens\"");
}

static void CheckAboutConsumer(const TOLD *told, BOOL isAboutSink)
{
    static const WCHAR kPath[] = L":" OWN_CONSUMER;
    CheckPlace(told, L"//./root/subscription", "... in the consumer's namespace");
    SameText("... which one", told->Provider, L"LogFileEventConsumer");
    Check(!told->HasMachine, "... on this computer", 0);
    if (isAboutSink) CheckNamed(Contains(told->Consumer, kPath) && told->Consumer[0] == '\\', "... for which consumer", told->Consumer, 0);
}

static void CheckSubscription(WBEM_SERVICES *subscriptions)
{
    static MARK mark = { L"xpwmic9.txt", "the consumer has it", { 0 }, 0, FALSE };
    const WANTED isOn = { IS_ON, kNearQuery, NULL, NULL }, isOff = { IS_OFF, kNearQuery, NULL, NULL };
    const WANTED loaded = { PROVIDER_LOADED, NULL, NULL, NULL }, unloaded = { PROVIDER_UNLOADED, NULL, NULL, NULL };
    const WANTED sinkLoaded = { SINK_LOADED, NULL, NULL, OWN_CONSUMER }, sinkUnloaded = { SINK_UNLOADED, NULL, NULL, OWN_CONSUMER };
    const WANTED created = { THREAD_CREATED, NULL, NULL, NULL }, deleted = { THREAD_DELETED, NULL, NULL, NULL };
    const TOLD *told;
    DWORD from = ToldSoFar(), whenUnbound, seconds;
    g_part = "eventsystem, a subscription";
    PrepareMark(&mark);
    if (!Subscribe(subscriptions, NULL, kNearQuery, mark.Path)) return;
    Same("it is not on yet", CountTold(from, &isOn), 0);
    Same("they are bound", (DWORD)Bind(subscriptions, L"LogFileEventConsumer"), 0);
    told = AwaitTold(from, &isOn, ANSWER_MS, "now it is on");
    if (told != NULL) {
        SameText("... by its name", told->Name, SUBSCRIPTION_NAME);
        CheckPlace(told, L"//./root/subscription", "... where it lies");
    }

    Happen(subscriptions);
    for (seconds = 0; seconds < 20 && !LookForMarks(&mark, 1, seconds); seconds++) Sleep(1000);
    CheckMark(&mark, NULL);
    told = AwaitTold(from, &sinkLoaded, ANSWER_MS, "what takes the events of the consumer is loaded");
    if (told != NULL) CheckAboutConsumer(told, TRUE);
    Info("... and its provider, unless somebody has used it just before", CountTold(from, &loaded));
    Happen(subscriptions);
    Sleep(QUIET_MS);
    Same("... once", CountTold(from, &sinkLoaded), 1);
    Same("... and kept", CountTold(from, &sinkUnloaded), 0);

    told = AwaitTold(from, &sinkUnloaded, UNUSED_MS, "when nothing comes any more it is let go");
    if (told != NULL) CheckAboutConsumer(told, TRUE);
    told = AwaitTold(from, &unloaded, UNUSED_MS, "... and its provider");
    if (told != NULL) CheckAboutConsumer(told, FALSE);
    told = AwaitTold(from, &deleted, UNUSED_MS, "a thread that gives events to consumers is gone when there is nothing to do");
    if (told != NULL) Check(told->Thread != 0, "... it has a number", told->Thread);

    from = ToldSoFar();
    Happen(subscriptions);
    told = AwaitTold(from, &created, UNUSED_MS, "... and is made again for the next one");
    if (told != NULL) Check(told->Thread != 0, "... that has one, too", told->Thread);
    told = AwaitTold(from, &loaded, ANSWER_MS, "one more event, and the provider is loaded again");
    if (told != NULL) CheckAboutConsumer(told, FALSE);
    AwaitTold(from, &sinkLoaded, ANSWER_MS, "... and what takes the events");
    EndSubscription(subscriptions, &whenUnbound);
    told = AwaitTold(from, &isOff, ANSWER_MS, "without its binding it is off");
    if (told != NULL) SameText("... by its name", told->Name, SUBSCRIPTION_NAME);
    Same("... once", CountTold(0, &isOff), 1);
    Same("it has been on once", CountTold(0, &isOn), 1);
    Sleep(QUIET_MS);
    Info("... and this is let go when the consumer is already gone, or just before", CountTold(from, &sinkUnloaded));
    DeleteFileW(mark.Path);
}

/* The events of another namespace: the filter is on where it lies, and one like a program's
   there. */
static void CheckFarSubscription(WBEM_SERVICES *subscriptions)
{
    const WANTED own = { IS_ON, kFarQuery, SUBSCRIPTION_NAME, NULL }, any = { IS_ON, kFarQuery, NULL, NULL }, isOff = { IS_OFF, kFarQuery, NULL, NULL };
    const WANTED begins = { BEGINS, kFarQuery, NULL, NULL }, ends = { ENDS, kFarQuery, NULL, NULL };
    const TOLD *told, *off;
    DWORD from = ToldSoFar(), index, whenUnbound;
    g_part = "eventsystem, a subscription in another namespace";
    if (!Subscribe(subscriptions, L"root\\cimv2", kFarQuery, L"none")) return;
    Same("they are bound", (DWORD)Bind(subscriptions, L"LogFileEventConsumer"), 0);
    told = AwaitTold(from, &own, ANSWER_MS, "it is on");
    if (told != NULL) CheckPlace(told, L"//./root/cimv2", "... where the events are");
    for (index = 0; index < ANSWER_MS / 100 && CountTold(from, &any) < 2; index++) Sleep(100);
    Same("... and one over there", CountTold(from, &any), 2);
    told = NULL;
    for (index = from; index < ToldSoFar(); index++) if (IsWanted(&g_told[index], &any) && g_told[index].Name[0] == '$') told = &g_told[index];
    if (Check(told != NULL, "... with another name", 0)) CheckPlace(told, L"//./root/cimv2", "... in the same place");
    EndSubscription(subscriptions, &whenUnbound);
    off = AwaitTold(from, &isOff, ANSWER_MS, "without its binding it is off");
    if (off != NULL) {
        Check(off < &g_told[whenUnbound], "... at once", 0);
        if (told != NULL) SameText("... the one over there", off->Name, told->Name);
    }
    Sleep(QUIET_MS);
    Same("... and nothing is told of the other one", CountTold(from, &isOff), 1);
    Same("no program has begun to listen", CountTold(from, &begins), 0);
    Same("... nor ended", CountTold(from, &ends), 0);
}

/*---------------------------------------------------------------------------
  Many at once.
---------------------------------------------------------------------------*/
#define THREADS 4
#define ROUNDS  50
#define MANY    L"SELECT * FROM __TimerEvent WHERE TimerId = 'XPWMIC, one of many'"

static DWORD WINAPI ListenAgainAndAgain(PVOID failures)
{
    WBEM_SERVICES *services = NULL;
    DWORD round;
    CoInitializeEx(NULL, 0);
    if (EXWMI_FAILED(Connect(L"root\\cimv2", &services))) InterlockedIncrement((LONG volatile *)failures);
    for (round = 0; services != NULL && round < ROUNDS; round++) {
        BSTR language = SysAllocString(L"WQL"), query = SysAllocString(MANY);
        WBEM_ENUMERATOR *events = NULL;
        if (EXWMI_FAILED(services->Methods->ExecNotificationQuery(services, language, query, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_,
                                                                  NULL, (PVOID *)&events))) InterlockedIncrement((LONG volatile *)failures);
        Release(events);
        SysFreeString(query);
        SysFreeString(language);
    }
    Release(services);
    CoUninitialize();
    return 0;
}

static void CheckMany(void)
{
    static const WANTED kWanted[] = { { BEGINS, MANY, NULL, NULL }, { ENDS, MANY, NULL, NULL }, { IS_ON, MANY, NULL, NULL }, { IS_OFF, MANY, NULL, NULL } };
    static LONG volatile failures;
    HANDLE threads[THREADS];
    DWORD index, from = ToldSoFar(), begin = GetTickCount(), counts[4], waited;
    g_part = "eventsystem, many listeners";
    for (index = 0; index < THREADS; index++) threads[index] = CreateThread(NULL, 0, ListenAgainAndAgain, (PVOID)&failures, 0, NULL);
    for (index = 0; index < THREADS; index++) {
        Same("a thread that listens again and again", WaitForSingleObject(threads[index], 120000), WAIT_OBJECT_0_);
        CloseHandle(threads[index]);
    }
    Info("milliseconds", GetTickCount() - begin);
    Same("each time", (DWORD)failures, 0);
    for (waited = 0; waited < ANSWER_MS && CountTold(from, &kWanted[3]) < THREADS * ROUNDS; waited += 100) Sleep(100);
    Sleep(QUIET_MS);
    for (index = 0; index < 4; index++) counts[index] = CountTold(from, &kWanted[index]);
    Same("all beginnings are told", counts[0], THREADS * ROUNDS);
    Same("each query that is on is off again", counts[3], counts[2]);
    Check(counts[1] <= counts[0] && counts[1] >= counts[2], "... and he who has listened has ended", counts[1]);
}

/*---------------------------------------------------------------------------
  Queries that are refused, and why.
---------------------------------------------------------------------------*/
/* The same reason each time, also when much else is going on. */
static DWORD WINAPI AskForNothing(PVOID failures)
{
    WBEM_SERVICES *services = NULL;
    DWORD round;
    CoInitializeEx(NULL, 0);
    if (EXWMI_FAILED(Connect(L"root\\cimv2", &services))) InterlockedIncrement((LONG volatile *)failures);
    for (round = 0; services != NULL && round < ROUNDS * 2; round++) {
        WBEM_ENUMERATOR *events;
        if (BeginListening(services, L"SELECT * FROM NoSuchClass", &events) != WBEM_E_INVALID_CLASS_) InterlockedIncrement((LONG volatile *)failures);
        Release(events);
    }
    Release(services);
    CoUninitialize();
    return 0;
}

/* The quickest refusals there are: he who is refused learns it from the call, not from his first
   wait for an event. One program that asks again and again -- Windows 2000's own service tells
   one of its queries in seven that it is on --, and more at a time than WMI's queue has threads. */
#define WRONG_THREADS 32

typedef struct { DWORD Rounds; LONG volatile Accepted, OtherReasons, NotAsked; } WRONG_ANSWERS;

static DWORD WINAPI AskWrongly(PVOID parameter)
{
    static const struct { LPCWSTR Query; HRESULT Reason; } kWrong[] = {
        { L"SELECT * FROM", (HRESULT)0x80041058L }, { L"SELECT * FROM NoSuchClass", WBEM_E_INVALID_CLASS_ },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA", (HRESULT)0x80041058L },
    };
    WRONG_ANSWERS *answers = (WRONG_ANSWERS *)parameter;
    WBEM_SERVICES *services = NULL;
    DWORD round;
    CoInitializeEx(NULL, 0);
    if (EXWMI_FAILED(Connect(L"root\\cimv2", &services))) InterlockedIncrement(&answers->NotAsked);
    for (round = 0; services != NULL && round < answers->Rounds; round++) {
        DWORD which = round % (sizeof(kWrong) / sizeof(kWrong[0]));
        WBEM_ENUMERATOR *events;
        HRESULT result = BeginListening(services, kWrong[which].Query, &events);
        if (EXWMI_SUCCEEDED(result)) InterlockedIncrement(&answers->Accepted);
        else if (result != kWrong[which].Reason) InterlockedIncrement(&answers->OtherReasons);
        Release(events);
    }
    Release(services);
    CoUninitialize();
    return 0;
}

static void CheckWrongOnes(DWORD threadCount, DWORD rounds)
{
    WRONG_ANSWERS answers = { rounds, 0, 0, 0 };
    HANDLE threads[WRONG_THREADS];
    DWORD index, begin = GetTickCount();
    for (index = 0; index < threadCount; index++) threads[index] = CreateThread(NULL, 0, AskWrongly, &answers, 0, NULL);
    for (index = 0; index < threadCount; index++) {
        if (WaitForSingleObject(threads[index], 240000) != WAIT_OBJECT_0_) InterlockedIncrement(&answers.NotAsked);
        CloseHandle(threads[index]);
    }
    Info("milliseconds", GetTickCount() - begin);
    Same("threads that could not ask", (DWORD)answers.NotAsked, 0);
    Same("programs that are told they listen", (DWORD)answers.Accepted, 0);
    Same("... or another reason", (DWORD)answers.OtherReasons, 0);
}

static void CheckReasons(void)
{
    static const struct { LPCWSTR Query; DWORD Reason; } kRefused[] = {
        { L"SELECT * FROM NoSuchClass", 0x80041010 },
        { L"SELECT * FROM NoSuchClass WITHIN 2", 0x80041010 },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'NoSuchClass'", 0x80041010 },
        { L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA \"NoSuchClass\"", 0x80041010 },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 0 WHERE TargetInstance ISA 'Win32_LocalTime'", 0x80042002 },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.NoSuch = 1", 0x80041002 },
        { L"SELECT * FROM Win32_ProcessStartTrace WHERE NoSuch = 1", 0x80041002 },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_LocalTime' GROUP WITHIN 3 HAVING NoSuch > 1", 0x80041002 },
        { L"SELECT * FROM Win32_Process", 0x80041059 },
        { L"SELECT * FROM __EventFilter", 0x80041059 },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance = 'Win32_LocalTime'", 0x8004100C },
        { L"SELECT * FROM __InstanceModificationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_LocalTime' AND PreviousInstance.NoSuch = 2", 0x80041017 },
        { L"SELECT * FROM", 0x80041058 },
        { L"SELECT FROM __InstanceCreationEvent", 0x80041058 },
    };
    static LONG volatile failures, others;
    HANDLE threads[THREADS];
    DWORD index;
    g_part = "eventsystem, reasons";
    for (index = 0; index < sizeof(kRefused) / sizeof(kRefused[0]); index++) {
        WBEM_ENUMERATOR *events;
        HRESULT result = BeginListening(g_cimv2, kRefused[index].Query, &events);
        CheckNamed((DWORD)result == kRefused[index].Reason, "refused:", kRefused[index].Query, (DWORD)result);
        Release(events);
    }
    for (index = 0; index < THREADS; index++)
        threads[index] = CreateThread(NULL, 0, index < THREADS / 2 ? AskForNothing : ListenAgainAndAgain, (PVOID)(index < THREADS / 2 ? &failures : &others), 0, NULL);
    for (index = 0; index < THREADS; index++) {
        Same("a thread that is refused again and again, or listens", WaitForSingleObject(threads[index], 120000), WAIT_OBJECT_0_);
        CloseHandle(threads[index]);
    }
    Same("other reasons", (DWORD)failures, 0);
    Same("listeners that were refused", (DWORD)others, 0);
}

/* A program's own sink is told once why nothing begins, or that it has been cancelled. */
static void CheckResults(void)
{
    static const struct { LPCWSTR Query; HRESULT Result; BOOL Begins; } kCases[] = {
        { L"SELECT * FROM NoSuchClass", (HRESULT)0x80041010L, FALSE },
        { L"SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'NoSuchClass'", (HRESULT)0x80041010L, FALSE },
        { L"SELECT * FROM Win32_ProcessStartTrace WHERE NoSuch = 1", (HRESULT)0x80041002L, FALSE },
        { L"SELECT * FROM", (HRESULT)0x80041058L, FALSE },
        { L"SELECT * FROM Win32_ProcessStartTrace WHERE ProcessID = 1", (HRESULT)0x80041032L, TRUE },
        { L"SELECT * FROM __TimerEvent WHERE TimerId = 'XPWMIC, for a sink'", (HRESULT)0x80041032L, TRUE },
    };
    DWORD index;
    g_part = "eventsystem, a sink's results";
    for (index = 0; index < sizeof(kCases) / sizeof(kCases[0]); index++) {
        TEST_SINK *sink = MakeSink(NULL, NULL);
        BSTR language = SysAllocString(L"WQL"), query = SysAllocString(kCases[index].Query);
        HRESULT asked = g_cimv2->Methods->ExecNotificationQueryAsync(g_cimv2, language, query, 0, NULL, (WBEM_OBJECT_SINK *)sink);
        CheckNamed(asked == (kCases[index].Begins ? S_OK_ : kCases[index].Result), "asked:", kCases[index].Query, (DWORD)asked);
        Sleep(1000);
        Same("results before it is cancelled", (DWORD)sink->ResultCount, !kCases[index].Begins);
        Same("it is cancelled", (DWORD)g_cimv2->Methods->CancelAsyncCall(g_cimv2, (WBEM_OBJECT_SINK *)sink), 0);
        Same("... twice", (DWORD)g_cimv2->Methods->CancelAsyncCall(g_cimv2, (WBEM_OBJECT_SINK *)sink), 0);
        Sleep(1000);
        Same("results in all", (DWORD)sink->ResultCount, 1);
        Same("... which one", (DWORD)sink->Result, (DWORD)kCases[index].Result);
        Same("... and WMI has let the sink go", (DWORD)sink->References, 1);
        SysFreeString(query);
        SysFreeString(language);
        Release(sink);
    }
}

/* "/eventsystem reasons": only what who is refused learns. */
void CheckEventSystem(void)
{
    WBEM_SERVICES *subscriptions;
    TEST_SINK *sink = MakeSink(TakeTold, NULL);
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(L"SELECT * FROM MSFT_WmiEssEvent");
    LPCWSTR step = SwitchValue(L"/eventsystem");
    g_part = "eventsystem";
    if ((step == NULL || !Contains(step, L"reasons")) && Same("the event system tells about itself",
             (DWORD)g_cimv2->Methods->ExecNotificationQueryAsync(g_cimv2, language, query, 0, NULL, (WBEM_OBJECT_SINK *)sink), 0) && AwaitHearing(g_cimv2)) {
        CheckListener(L"root\\cimv2", L"//./root/cimv2", L"SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Share'");
        CheckListener(L"root\\cimv2", L"//./root/cimv2", L"SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName = 'none'");
        CheckListener(L"root\\default", L"//./root/default", L"SELECT * FROM __ClassCreationEvent WHERE TargetClass ISA 'XPWMIC_None'");
        CheckRefused(L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'Win32_Share'", (HRESULT)0x80042002L);
        CheckRefused(L"SELECT * FROM NoSuchClassAnywhere", WBEM_E_INVALID_CLASS_);
        if (Same("root\\subscription", (DWORD)Connect(SUBSCRIPTIONS, &subscriptions), 0)) {
            CheckSubscription(subscriptions);
            CheckFarSubscription(subscriptions);
            Release(subscriptions);
        }
        CheckMany();
        CheckNamed(g_toldBegun <= TOLD_AT_MOST, "there is room for all that is told", L"", (DWORD)g_toldBegun);
    }
    g_cimv2->Methods->CancelAsyncCall(g_cimv2, (WBEM_OBJECT_SINK *)sink);
    sink->Methods->Release(sink);
    SysFreeString(query);
    SysFreeString(language);
    CheckReasons();
    g_part = "eventsystem, one that is refused again and again";
    CheckWrongOnes(1, 1200);
    g_part = "eventsystem, many that are refused";
    CheckWrongOnes(WRONG_THREADS, 40);
    CheckResults();
}
