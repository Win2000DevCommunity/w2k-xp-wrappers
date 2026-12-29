/*===========================================================================
  xpwmiclassestest_filters.c -- XPWMIC.EXE /filters and /times: what the filters of permanent
                                subscriptions and the events have on Windows XP that they
                                have not on Windows 2000: EventNamespace, EventAccess,
                                TIME_CREATED. (Whose events a filter with EventAccess gets:
                                xpwmiclassestest_sinksecurity.c.)
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) VOID WINAPI GetSystemTimeAsFileTime(ULONGLONG *);

#define SUBSCRIPTIONS               L"root\\subscription"
#define FILTERS_PATH                L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\""
#define NO_MORE_EVENTS              0x80041058u         /* WBEM_E_UNPARSABLE_QUERY */
#define LOCAL_SERVER                L"\\\\.\\"

static const WCHAR kQuery[] = L"SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Second=77";
static const WCHAR kOtherQuery[] = L"SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Second=78";

/*---------------------------------------------------------------------------
  /filters: the class and its objects, in every way they come.
---------------------------------------------------------------------------*/

/* What the test's filter has to say. Capitals and small letters of a namespace are the same;
   its own one a filter on Windows 2000 gives back as the service writes it. */
typedef struct { LPCWSTR EventNamespace, Query; DWORD Seen; } EXPECTED_FILTER;

static void CheckText(WBEM_OBJECT *object, LPCWSTR property, const char *check, LPCWSTR expected)
{
    BSTR text = TextOf(object, property);
    if (expected == NULL) CheckNamed(!HasValue(object, property), check, text, 0);
    else CheckNamed(text != NULL && lstrcmpiW(text, expected) == 0, check, text, 0);
    SysFreeString(text);
}

static void CheckOrigin(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR expected)
{
    BSTR origin = NULL;
    HRESULT result = object->Methods->GetPropertyOrigin(object, property, &origin);
    CheckNamed(result == S_OK_ && origin != NULL && lstrcmpiW(origin, expected) == 0, "... which is from", origin, (DWORD)result);
    SysFreeString(origin);
}

/* An answer: when it is the test's filter, all of it. */
static void LookAtFilter(WBEM_OBJECT *object, PVOID context)
{
    EXPECTED_FILTER *expected = (EXPECTED_FILTER *)context;
    BSTR name = TextOf(object, L"Name"), path;
    BOOL isIt = name != NULL && lstrcmpiW(name, SUBSCRIPTION_NAME) == 0;
    SysFreeString(name);
    if (!isIt) return;
    expected->Seen++;
    CheckText(object, L"EventNamespace", "its namespace", expected->EventNamespace);
    CheckText(object, L"Query", "its query", expected->Query);
    CheckText(object, L"QueryLanguage", "its language", L"WQL");
    Same("its properties", NumberIn(object, L"__PROPERTY_COUNT"), 6);
    CheckText(object, L"__CLASS", "its class", L"__EventFilter");
    CheckText(object, L"__SUPERCLASS", "the class above it", L"__IndicationRelated");
    CheckText(object, L"__RELPATH", "its path", FILTERS_PATH);
    path = TextOf(object, L"__PATH");
    CheckNamed(Contains(path, L"\\root\\subscription:__EventFilter"), "its whole path", path, 0);
    SysFreeString(path);
    CheckOrigin(object, L"EventNamespace", L"__EventFilter");
    CheckOrigin(object, L"CreatorSID", L"__EventFilter");
    Check(HasValue(object, L"CreatorSID"), "who has made it", 0);
}

/* Every way in which a program gets it. */
typedef enum { BY_ITS_PATH, IN_A_LIST, IN_THE_LIST_ABOVE, BY_A_QUERY, WITH_A_CONDITION, WAY_COUNT } WAY;
static const char *const kWays[WAY_COUNT] = { "by its path", "in the list of its class", "in the list of the class above", "by a query", "by a query about its namespace" };

static void FindFilter(WBEM_SERVICES *services, WAY way, BOOL isWithSink, EXPECTED_FILTER *expected)
{
    static WCHAR condition[TEXT_CHARACTERS];
    BSTR language = SysAllocString(L"WQL"), path = SysAllocString(FILTERS_PATH), class = SysAllocString(way == IN_A_LIST ? L"__EventFilter" : L"__IndicationRelated");
    BSTR query;
    TEST_SINK *sink = isWithSink ? MakeSink(LookAtFilter, expected) : NULL;
    WBEM_ENUMERATOR *list = NULL;
    WBEM_OBJECT *object = NULL;
    HRESULT result = E_POINTER_;
    SetText(condition, L"SELECT * FROM __EventFilter");
    if (way == WITH_A_CONDITION) Append(condition, L" WHERE EventNamespace = \"root\\\\cimv2\" AND Query LIKE \"%Win32[_]LocalTime%\"");
    query = SysAllocString(condition);
    expected->Seen = 0;
    if (isWithSink) {
        if (way == BY_ITS_PATH) result = services->Methods->GetObjectAsync(services, path, 0, NULL, sink);
        else if (way == IN_A_LIST || way == IN_THE_LIST_ABOVE) result = services->Methods->CreateInstanceEnumAsync(services, class, 0, NULL, sink);
        else result = services->Methods->ExecQueryAsync(services, language, query, 0, NULL, sink);
        if (EXWMI_SUCCEEDED(result)) result = WaitForSink(sink, 20000);
        Release(sink);
    } else if (way == BY_ITS_PATH) {
        result = services->Methods->GetObject(services, path, 0, NULL, (PVOID *)&object, NULL);
        if (EXWMI_SUCCEEDED(result)) LookAtFilter(object, expected);
        Release(object);
    } else {
        if (way == IN_A_LIST || way == IN_THE_LIST_ABOVE) result = services->Methods->CreateInstanceEnum(services, class, 0, NULL, (PVOID *)&list);
        else result = services->Methods->ExecQuery(services, language, query, 0, NULL, (PVOID *)&list);
        while (EXWMI_SUCCEEDED(result)) {
            ULONG returned = 0;
            result = list->Methods->Next(list, 20000, 1, &object, &returned);
            if (returned == 0) break;
            LookAtFilter(object, expected);
            Release(object);
        }
        Release(list);
    }
    CheckNamed(EXWMI_SUCCEEDED(result) && expected->Seen == 1, isWithSink ? "a sink gets it" : "it is found", way == BY_ITS_PATH ? path : query, (DWORD)result);
    Info(kWays[way], expected->Seen);
    SysFreeString(query);
    SysFreeString(class);
    SysFreeString(path);
    SysFreeString(language);
}

static WBEM_OBJECT *NewFilter(WBEM_SERVICES *services, LPCWSTR eventNamespace, LPCWSTR query)
{
    WBEM_OBJECT *filter = NewIn(services, L"__EventFilter");
    if (filter != NULL && eventNamespace != NULL) CheckNamed(PutText(filter, L"EventNamespace", eventNamespace) == S_OK_, "takes the namespace", eventNamespace, 0);
    PutText(filter, L"QueryLanguage", L"WQL");
    PutText(filter, L"Query", query);
    return filter;
}

/* Written, and read again. */
static void CheckWritten(WBEM_SERVICES *services, const char *check, WBEM_OBJECT *filter, LPCWSTR eventNamespace, LPCWSTR query)
{
    EXPECTED_FILTER expected = { eventNamespace, query, 0 };
    if (Same(check, (DWORD)PutInto(services, filter), 0)) FindFilter(services, BY_ITS_PATH, FALSE, &expected);
}

static void CountAnswers(WBEM_SERVICES *services, LPCWSTR query, DWORD count, LONG properties)
{
    static FOUND found;
    DWORD index;
    Find(services, query, &found);
    CheckNamed(EXWMI_SUCCEEDED(found.Result) && found.Count == count, "answers to", query, EXWMI_SUCCEEDED(found.Result) ? found.Count : (DWORD)found.Result);
    for (index = 0; index < found.Count && properties != 0; index++) Same("... their properties", NumberIn(found.Object[index], L"__PROPERTY_COUNT"), (DWORD)properties);
    Forget(&found);
}

static void CheckClass(WBEM_SERVICES *services)
{
    static FOUND found;
    WBEM_OBJECT *class = GetOne(services, L"__EventFilter");
    LONG type = 0;
    g_part = "filters, the class";
    if (Check(class != NULL, "is there", 0)) {
        CheckMembers(class, L"EventNamespace EventAccess CreatorSID Name Query QueryLanguage");
        Same("the namespace is a text", class->Methods->Get(class, L"EventNamespace", 0, NULL, &type, NULL) == S_OK_ ? (DWORD)type : 0, 8);
        CheckOrigin(class, L"EventNamespace", L"__EventFilter");
    }
    Release(class);
    Find(services, L"SELECT * FROM meta_class WHERE __this ISA \"__EventFilter\"", &found);
    if (Same("found by a query", found.Count, 1)) Check(HasProperty(found.Object[0], L"EventNamespace"), "... with the namespace", 0);
    Forget(&found);
}

static void CheckObjects(WBEM_SERVICES *services)
{
    EXPECTED_FILTER expected = { L"root\\cimv2", kQuery, 0 };
    WBEM_OBJECT *filter;
    WAY way;
    g_part = "filters, the objects";
    CheckWritten(services, "written", NewFilter(services, L"root\\cimv2", kQuery), L"root\\cimv2", kQuery);
    for (way = BY_ITS_PATH; way < WAY_COUNT; way++) {
        FindFilter(services, way, FALSE, &expected);
        FindFilter(services, way, TRUE, &expected);
    }
    g_part = "filters, queries";
    CountAnswers(services, L"SELECT * FROM __EventFilter WHERE EventNamespace = 'root\\\\default'", 0, 0);
    CountAnswers(services, L"SELECT * FROM __EventFilter WHERE Name = '" SUBSCRIPTION_NAME L"'", 1, 6);
    CountAnswers(services, L"SELECT Name FROM __EventFilter WHERE Name = '" SUBSCRIPTION_NAME L"'", 1, 1);
    CountAnswers(services, L"SELECT Name, EventNamespace FROM __EventFilter WHERE Name = '" SUBSCRIPTION_NAME L"'", 1, 2);
    CountAnswers(services, L"SELECT Name FROM __EventFilter WHERE EventNamespace LIKE 'root%' AND Name = '" SUBSCRIPTION_NAME L"'", 1, 1);
    CountAnswers(services, L"SELECT Query, Name FROM __EventFilter WHERE Query LIKE 'SELECT%Second=77'", 1, 2);
    CountAnswers(services, L"SELECT * FROM __EventFilter WHERE NOT EventNamespace IS NULL AND Name = '" SUBSCRIPTION_NAME L"'", 1, 6);
    CountAnswers(services, L"SELECT * FROM __EventFilter WHERE EventNamespace IS NULL AND Name = '" SUBSCRIPTION_NAME L"'", 0, 0);
    CountAnswers(services, L"SELECT * FROM __EventFilter WHERE EventAccess IS NULL AND (EventNamespace = 'root\\\\nowhere' OR Name = '" SUBSCRIPTION_NAME L"')", 1, 6);

    g_part = "filters, changed";
    filter = GetOne(services, FILTERS_PATH);
    PutText(filter, L"Query", kOtherQuery);
    CheckWritten(services, "another query", filter, L"root\\cimv2", kOtherQuery);
    filter = GetOne(services, FILTERS_PATH);
    PutText(filter, L"EventNamespace", L"root\\default");
    CheckWritten(services, "another namespace", filter, L"root\\default", kOtherQuery);
    CheckWritten(services, "its own namespace", NewFilter(services, SUBSCRIPTIONS, kQuery), SUBSCRIPTIONS, kQuery);
    CheckWritten(services, "no namespace", NewFilter(services, NULL, kQuery), NULL, kQuery);
    CheckWritten(services, "one that does not exist", NewFilter(services, L"root\\nowhere", kQuery), L"root\\nowhere", kQuery);
    Same("a wrong query", (DWORD)PutInto(services, NewFilter(services, L"root\\cimv2", L"SELECT FROM nowhere")), NO_MORE_EVENTS);
    DeleteFrom(services, FILTERS_PATH);
    CountAnswers(services, L"SELECT * FROM __EventFilter WHERE Name = '" SUBSCRIPTION_NAME L"'", 0, 0);
}

/* Whose events a filter takes, with and without a namespace: written, read again, and found
   by it. What it does is a matter of /decoupled (xpwmiclassestest_sinksecurity.c). */
#define EVENT_ACCESS                L"O:SYG:SYD:(A;;0x80;;;SY)"
static void CheckAccess(WBEM_SERVICES *services)
{
    static const LPCWSTR namespaces[] = { L"root\\cimv2", SUBSCRIPTIONS, NULL };
    DWORD index;
    g_part = "filters, whose events";
    for (index = 0; index < sizeof(namespaces) / sizeof(namespaces[0]); index++) {
        WBEM_OBJECT *filter = NewFilter(services, namespaces[index], kQuery);
        Check(PutText(filter, L"EventAccess", EVENT_ACCESS) == S_OK_, "takes a descriptor", 0);
        CheckWritten(services, "written with it", filter, namespaces[index], kQuery);
        filter = GetOne(services, FILTERS_PATH);
        CheckText(filter, L"EventAccess", "read again", EVENT_ACCESS);
        Release(filter);
        CountAnswers(services, L"SELECT * FROM __EventFilter WHERE EventAccess = '" EVENT_ACCESS L"'", 1, 6);
    }
    Same("a wrong query with it", (DWORD)PutInto(services, NewFilter(services, NULL, L"[EventAccess=\"D:\"] SELECT FROM nowhere")), NO_MORE_EVENTS);
    DeleteFrom(services, FILTERS_PATH);
}

/*---------------------------------------------------------------------------
  Events from another namespace that comes after the filter: Windows XP looks for it again
  when WMI's service starts anew, Windows 2000 with ExWrapper also in between.
---------------------------------------------------------------------------*/
#define LATE_NAMESPACE              L"XPWMICLate"
#define LATE_PATH                   L"root\\" LATE_NAMESPACE
#define THING_CLASS                 L"XPWMICThing"
#define LATE_WAIT_SECONDS           120                 /* Windows 2000's service looks again after a minute at the latest */

static BOOL MakeNamespace(void)
{
    WBEM_SERVICES *root = NULL;
    WBEM_OBJECT *namespaceObject;
    HRESULT result = Connect(L"root", &root);
    if (EXWMI_SUCCEEDED(result)) {
        WBEM_OBJECT *class = GetOne(root, L"__Namespace");
        if (class != NULL && class->Methods->SpawnInstance(class, 0, &namespaceObject) == S_OK_) {
            PutText(namespaceObject, L"Name", LATE_NAMESPACE);
            result = PutInto(root, namespaceObject);
        }
        Release(class);
    }
    Release(root);
    return Same("the other namespace is made", (DWORD)result, 0);
}

static void RemoveNamespace(void)
{
    WBEM_SERVICES *root = NULL;
    if (EXWMI_FAILED(Connect(L"root", &root))) return;
    DeleteFrom(root, L"__Namespace.Name=\"" LATE_NAMESPACE L"\"");
    Release(root);
}

static BOOL MakeThingsClass(WBEM_SERVICES *services)
{
    WBEM_OBJECT *class = NULL;
    PVOID qualifiers = NULL;
    BSTR nothing = SysAllocString(L"");
    WMI_VALUE yes;
    HRESULT result = services->Methods->GetObject(services, nothing, 0, NULL, (PVOID *)&class, NULL);
    SysFreeString(nothing);
    if (EXWMI_SUCCEEDED(result)) {
        PutText(class, L"__CLASS", THING_CLASS);
        class->Methods->Put(class, L"Name", 0, NULL, 8 /* CIM_STRING */);
        yes.Kind = VT_BOOL_;
        yes.Truth = -1;
        if (class->Methods->GetPropertyQualifierSet(class, L"Name", &qualifiers) == S_OK_) {
            ((QUALIFIER_SET *)qualifiers)->Methods->Put((QUALIFIER_SET *)qualifiers, L"key", &yes, 0);
            Release(qualifiers);
        }
        result = services->Methods->PutClass(services, class, 0, NULL, NULL);
        Release(class);
    }
    return Same("its class", (DWORD)result, 0);
}

/* Things are made, one a second, until the file says that one was seen. */
static void AwaitThing(MARK *mark, LPCWSTR prefix, DWORD seconds)
{
    static WCHAR name[TEXT_CHARACTERS], expected[TEXT_CHARACTERS];
    WBEM_SERVICES *services = NULL;
    DWORD waited;
    if (!Same("a connection to it", (DWORD)Connect(LATE_PATH, &services), 0)) return;
    if (GetOne(services, THING_CLASS) == NULL && !MakeThingsClass(services)) { Release(services); return; }
    for (waited = 0; waited < seconds && !LookForMarks(mark, 1, waited); waited++) {
        WBEM_OBJECT *class = GetOne(services, THING_CLASS), *thing = NULL;
        if (class != NULL && class->Methods->SpawnInstance(class, 0, &thing) == S_OK_) {
            SetText(name, prefix);
            AppendNumber(name, waited);
            PutText(thing, L"Name", name);
            PutInto(services, thing);
        }
        Release(class);
        Sleep(1000);
    }
    SetText(expected, L"thing ");
    Append(expected, prefix);
    CheckMark(mark, expected);
    Release(services);
}

static void CheckOtherNamespace(void)
{
    static MARK mark = { L"xpwmic5.txt", "the consumer has seen a thing of the other namespace", { 0 }, 0, FALSE };
    WBEM_SERVICES *services = NULL;
    WBEM_OBJECT *consumer;
    g_part = "filters, another namespace";
    if (!Same("root\\subscription", (DWORD)Connect(SUBSCRIPTIONS, &services), 0)) return;
    PrepareMark(&mark);
    Same("a filter for one that will come", (DWORD)PutInto(services, NewFilter(services, LATE_PATH,
         L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA '" THING_CLASS L"'")), 0);
    consumer = NewIn(services, L"LogFileEventConsumer");
    PutText(consumer, L"Filename", mark.Path);
    PutText(consumer, L"Text", L"thing %TargetInstance.Name%");
    Same("its consumer", (DWORD)PutInto(services, consumer), 0);
    Same("they are bound", (DWORD)Bind(services, L"LogFileEventConsumer"), 0);
    Release(services);
    Sleep(2000);
    if (MakeNamespace()) {
        if (!IS_WINDOWS_XP()) AwaitThing(&mark, L"first", LATE_WAIT_SECONDS);
        g_part = "filters, the WMI service restarted";
        if (RestartWmi()) {
            PrepareMark(&mark);
            AwaitThing(&mark, L"second", LATE_WAIT_SECONDS);
        }
    }
    g_part = "filters, another namespace";
    if (Same("root\\subscription again", (DWORD)Connect(SUBSCRIPTIONS, &services), 0)) {
        DeleteBindings(services);
        DeleteFrom(services, L"LogFileEventConsumer.Name=\"" SUBSCRIPTION_NAME L"\"");
        DeleteFrom(services, FILTERS_PATH);
        Release(services);
    }
    RemoveNamespace();
    Sleep(1000);
    DeleteFileW(mark.Path);
}

void CheckFilters(void)
{
    WBEM_SERVICES *services = NULL;
    g_part = "filters";
    if (!Same("root\\subscription", (DWORD)Connect(SUBSCRIPTIONS, &services), 0)) return;
    CheckClass(services);
    CheckObjects(services);
    CheckAccess(services);
    Release(services);
    CheckOtherNamespace();
}

/*---------------------------------------------------------------------------
  /times: when an event has happened.
---------------------------------------------------------------------------*/
#define SECONDS_LISTENED            6
#define EVENTS_AT_MOST              40
#define TICKS_PER_SECOND            10000000u           /* of a FILETIME */

typedef struct {
    LONG volatile Count;
    ULONGLONG     Time[EVENTS_AT_MOST];
    DWORD         Key[EVENTS_AT_MOST];                  /* the second it is about */
    DWORD         Late[EVENTS_AT_MOST];                 /* milliseconds from the event's time to now */
    DWORD         Properties;
    WBEM_OBJECT  *First;                                /* held */
} TIMES;

static ULONGLONG NumberFrom(LPCWSTR digits)
{
    ULONGLONG number = 0;
    while (*digits >= '0' && *digits <= '9') number = number * 10 + (DWORD)(*digits++ - '0');
    return number;
}

/* Milliseconds between two times, without a division of 64 bits; at most 49 days. */
static DWORD MillisecondsBetween(ULONGLONG from, ULONGLONG to) { return (DWORD)((to - from) >> 4) / 625u; }

static void TakeTime(WBEM_OBJECT *event, PVOID context)
{
    TIMES *times = (TIMES *)context;
    LONG place = InterlockedIncrement(&times->Count) - 1;
    BSTR text = TextOf(event, L"TIME_CREATED");
    WBEM_OBJECT *clock = HeldObject(event, L"TargetInstance", 0);
    ULONGLONG now;
    GetSystemTimeAsFileTime(&now);
    if (place < EVENTS_AT_MOST) {
        times->Time[place] = text != NULL ? NumberFrom(text) : 0;
        times->Late[place] = MillisecondsBetween(times->Time[place], now);
        times->Key[place] = clock != NULL ? NumberIn(clock, L"Second") : 0;
        times->Properties = NumberIn(event, L"__PROPERTY_COUNT");
        if (place == 0) {
            event->Methods->AddRef(event);
            times->First = event;
        }
    }
    Release(clock);
    SysFreeString(text);
}

static TEST_SINK *ListenInto(LPCWSTR query, TIMES *times, HRESULT expected)
{
    TEST_SINK *sink = MakeSink(TakeTime, times);
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(query);
    HRESULT result = g_cimv2->Methods->ExecNotificationQueryAsync(g_cimv2, language, text, 0, NULL, sink);
    CheckNamed(result == expected, "listens:", query, (DWORD)result);
    SysFreeString(text);
    SysFreeString(language);
    return sink;
}

static void StopListening(TEST_SINK *sink)
{
    g_cimv2->Methods->CancelAsyncCall(g_cimv2, sink);
    WaitForSink(sink, 5000);
    Release(sink);
}

/* The clock's events, once a second, for several listeners; and those of processes this
   program starts, with the time in the condition. Windows XP takes such a condition, but
   looks at it before the event has its time: nothing is later than a date then. */
#define EVERY_SECOND                L"SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime'"
#define PROCESSES_STARTED           3
typedef enum { ALL, ALL_AGAIN, ONLY_TIME, WITHOUT_TIME, AFTER, AFTER_IN_QUOTES, BEFORE, WITH_A_TIME, LISTENER_COUNT } LISTENER;
static const LPCWSTR kListened[LISTENER_COUNT] = {
    EVERY_SECOND, EVERY_SECOND,
    L"SELECT TIME_CREATED FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime'",
    L"SELECT TargetInstance FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime'",
    L"SELECT * FROM Win32_ProcessStartTrace WHERE TIME_CREATED > 130000000000000000",
    L"SELECT * FROM Win32_ProcessStartTrace WHERE TIME_CREATED > '130000000000000000'",
    L"SELECT * FROM Win32_ProcessStartTrace WHERE TIME_CREATED < 130000000000000000",
    L"SELECT * FROM Win32_ProcessStartTrace WHERE TIME_CREATED IS NOT NULL",
};
static TIMES g_times[LISTENER_COUNT];

static void ShowSystemProperties(WBEM_OBJECT *event)
{
    static const LPCWSTR names[] = { L"__CLASS", L"__SUPERCLASS", L"__DYNASTY", L"__RELPATH", L"__PATH", L"__NAMESPACE" };
    DWORD index;
    for (index = 0; index < sizeof(names) / sizeof(names[0]); index++) {
        BSTR text = TextOf(event, names[index]);
        InfoText("the event says", names[index]);
        InfoText("...", text != NULL ? text : L"-");
        SysFreeString(text);
    }
}

/* What an event has: of this class four properties, two of them from the first class of all. */
static void CheckEvent(WBEM_OBJECT *event)
{
    LONG type = 0;
    PVOID qualifiers = NULL;
    WMI_VALUE value;
    g_part = "times, the event";
    Check(HasProperty(event, L"TargetInstance") && HasValue(event, L"TargetInstance"), "what has changed", 0);
    Check(HasProperty(event, L"PreviousInstance"), "what it was before", 0);
    Same("its time is a number of 64 bits", event->Methods->Get(event, L"TIME_CREATED", 0, NULL, &type, NULL) == S_OK_ ? (DWORD)type : 0, 21);
    CheckOrigin(event, L"TIME_CREATED", L"__Event");
    Same("its descriptor is a list of bytes", event->Methods->Get(event, L"SECURITY_DESCRIPTOR", 0, NULL, &type, NULL) == S_OK_ ? (DWORD)type : 0, 0x2011);
    CheckOrigin(event, L"SECURITY_DESCRIPTOR", L"__Event");
    CheckOrigin(event, L"PreviousInstance", L"__InstanceModificationEvent");
    CheckOrigin(event, L"TargetInstance", L"__InstanceOperationEvent");
    CheckText(event, L"__CLASS", "its class", L"__InstanceModificationEvent");
    CheckText(event, L"__SUPERCLASS", "the class above it", L"__InstanceOperationEvent");
    CheckText(event, L"__DYNASTY", "the first class of all", L"__SystemClass");
    ShowSystemProperties(event);
    value.Kind = VT_EMPTY_;
    if (Check(event->Methods->Get(event, L"__DERIVATION", 0, &value, NULL, NULL) == S_OK_ && value.Kind == (VT_ARRAY_ | VT_BSTR_), "the classes above it", value.Kind))
        Same("... are", value.Array->Count, 4);
    VariantClear(&value);
    if (event->Methods->GetPropertyQualifierSet(event, L"TIME_CREATED", &qualifiers) == S_OK_) {
        value.Kind = VT_EMPTY_;
        Check(((QUALIFIER_SET *)qualifiers)->Methods->Get((QUALIFIER_SET *)qualifiers, L"CIMTYPE", 0, &value, NULL) == S_OK_ &&
              value.Kind == VT_BSTR_ && lstrcmpiW(value.Text, L"uint64") == 0, "the time's kind", value.Kind);
        VariantClear(&value);
        Release(qualifiers);
    }
}

void CheckTimes(void)
{
    TEST_SINK *sinks[LISTENER_COUNT];
    LISTENER listener;
    DWORD index, other, same = 0, met = 0;
    BOOL isAscending = TRUE, isLate = FALSE;
    g_part = "times";
    for (listener = ALL; listener < LISTENER_COUNT; listener++) sinks[listener] = ListenInto(kListened[listener], &g_times[listener], S_OK_);
    Sleep(SECONDS_LISTENED * 500);
    for (index = 0; index < PROCESSES_STARTED; index++) CloseHandle(StartSelf(L"/wait 100", &other));
    Sleep(SECONDS_LISTENED * 500);
    for (listener = ALL; listener < LISTENER_COUNT; listener++) StopListening(sinks[listener]);

    Check(g_times[ALL].Count >= SECONDS_LISTENED - 2, "events", (DWORD)g_times[ALL].Count);
    for (index = 0; index < (DWORD)g_times[ALL].Count && index < EVENTS_AT_MOST; index++) {
        if (index != 0 && g_times[ALL].Time[index] <= g_times[ALL].Time[index - 1]) isAscending = FALSE;
        if (g_times[ALL].Time[index] == 0 || g_times[ALL].Late[index] > 5000) isLate = TRUE;
        for (other = 0; other < (DWORD)g_times[ALL_AGAIN].Count && other < EVENTS_AT_MOST; other++) {
            if (g_times[ALL_AGAIN].Key[other] != g_times[ALL].Key[index]) continue;
            met++;
            if (g_times[ALL_AGAIN].Time[other] == g_times[ALL].Time[index]) same++;
        }
    }
    Check(!isLate, "their times are now", g_times[ALL].Late[0]);
    Check(isAscending, "one after the other", 0);
    Same("the same for another listener", same, met);
    Same("all properties", g_times[ALL].Properties, 4);
    Check(g_times[ONLY_TIME].Count >= SECONDS_LISTENED - 2 && g_times[ONLY_TIME].Time[0] != 0, "asked for the time alone", (DWORD)g_times[ONLY_TIME].Count);
    Same("... it is", g_times[ONLY_TIME].Properties, 1);
    Check(g_times[WITHOUT_TIME].Count >= SECONDS_LISTENED - 2 && g_times[WITHOUT_TIME].Time[0] == 0, "asked for another property", (DWORD)g_times[WITHOUT_TIME].Count);
    Same("... it is alone, too", g_times[WITHOUT_TIME].Properties, 1);
    Check(g_times[AFTER].Count >= PROCESSES_STARTED || IS_WINDOWS_XP(), "a time in the condition", (DWORD)g_times[AFTER].Count);
    Check(g_times[AFTER_IN_QUOTES].Count >= PROCESSES_STARTED || IS_WINDOWS_XP(), "... in quotation marks", (DWORD)g_times[AFTER_IN_QUOTES].Count);
    Check(g_times[WITH_A_TIME].Count >= PROCESSES_STARTED || IS_WINDOWS_XP(), "events that have a time", (DWORD)g_times[WITH_A_TIME].Count);
    Same("events before the time there was one", (DWORD)g_times[BEFORE].Count, 0);
    if (g_times[ALL].First != NULL) CheckEvent(g_times[ALL].First);
    for (listener = ALL; listener < LISTENER_COUNT; listener++) Release(g_times[listener].First);
}
