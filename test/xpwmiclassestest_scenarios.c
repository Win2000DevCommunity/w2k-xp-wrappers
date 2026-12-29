/*===========================================================================
  xpwmiclassestest_scenarios.c -- XPWMIC.EXE /scenarios: what the consumers of
      Windows XP's event system keep, change and make by themselves; /forwarding:
      events that go to another computer.

  Four parts of root\subscription, which build on each other:
      objects that live only as long as the WMI service ("transient"), with timers
          and averages over time;
      consumers that change objects by statements ("updating"), as long as the
          scenario they belong to is there;
      templates: an object whose values are written into other objects;
      a consumer that sends events on, and the provider that tells them on the other
          side. Here both sides are this computer.
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwmiclassestest_nocom.h"

__declspec(dllimport) BOOL WINAPI GetComputerNameW(LPWSTR, DWORD *);

#define WBEM_FLAG_UPDATE_ONLY_          1
#define WBEM_FLAG_CREATE_ONLY_          2
#define WBEM_E_NOT_FOUND__              0x80041002u
#define WBEM_E_ALREADY_EXISTS__         0x80041019u
#define EVENT_WAIT_MS                   15000
#define QUIET_MS                        2000            /* so long nothing comes */
#define STATE                           L"XPWMIC_State"
#define INPUT                           L"XPWMIC_Input"

static WBEM_SERVICES *g_subscription;                   /* root\subscription */

static const char kClasses[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\subscription\")\r\n"
    "[dynamic, provider(\"Microsoft WMI Transient Provider\")]\r\n"
    "class XPWMIC_State : MSFT_TransientStateBase\r\n"
    "{\r\n"
    "    [key] string Name; uint32 Number; string Text;\r\n"
    "    [trns_egg_timer] uint32 Timer;\r\n"
    "    boolean Switch;\r\n"
    "    [trns_time_average, trns_value_is(\"Number\"), trns_switch_is(\"Switch\")] real64 Average;\r\n"
    "};\r\n"
    "class XPWMIC_Input { [key] string Name; uint32 Number; string Text; uint8 Bytes[]; };\r\n"
    "class XPWMIC_Made { [key] string Name; string Text; uint32 Number; };\r\n"
    "class XPWMIC_MadeToo { [key] string Name; string Text; };\r\n"
    "class XPWMIC_Template : MSFT_TemplateBase { [key] string Name; string Greeting; uint32 Number; boolean WithSecond; };\r\n";

/* The template's provider looks for the builders of a class when it is asked for the first
   time, so they come first. */
static const char kBuilders[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\subscription\")\r\n"
    "instance of MSFT_TemplateBuilder\r\n"
    "{\r\n"
    "    Name = \"XPWMICTest1\"; Template = \"XPWMIC_Template\"; Order = 0;\r\n"
    "    Target = instance of XPWMIC_Made\r\n"
    "    { [tmpl_subst_str(\"made for %Name%\")] Text; [tmpl_prop_val(\"Name\")] Name; [tmpl_prop_val(\"Number\")] Number; };\r\n"
    "};\r\n"
    "instance of MSFT_TemplateBuilder\r\n"
    "{\r\n"
    "    Name = \"XPWMICTest2\"; Template = \"XPWMIC_Template\"; Order = 1; ControllingProperty = \"WithSecond\";\r\n"
    "    Target = instance of XPWMIC_MadeToo\r\n"
    "    { [tmpl_subst_str(\"second of %Name%\")] Name; [tmpl_subst_str(\"%Greeting% there\")] Text; };\r\n"
    "};\r\n"
    "[dynamic, provider(\"Microsoft WMI Template Provider\")]\r\n"
    "class XPWMIC_Template : MSFT_TemplateBase { [key] string Name; string Greeting; uint32 Number; boolean WithSecond; };\r\n";

/*---------------------------------------------------------------------------
  Objects.
---------------------------------------------------------------------------*/
static void SetNamed(WCHAR *path, LPCWSTR className, LPCWSTR name)
{
    SetText(path, className);
    Append(path, L".Name=\"");
    Append(path, name);
    Append(path, L"\"");
}

static WBEM_OBJECT *Made(LPCWSTR className, LPCWSTR name)               /* the one with this name, or NULL */
{
    WCHAR path[TEXT_CHARACTERS];
    SetNamed(path, className, name);
    return GetOne(g_subscription, path);
}

static WBEM_OBJECT *New(LPCWSTR className, LPCWSTR name)
{
    WBEM_OBJECT *object = NewIn(g_subscription, className);
    if (object != NULL) PutText(object, L"Name", name);
    return object;
}

static DWORD PutWith(WBEM_OBJECT *object, LONG flags)                   /* and release it */
{
    DWORD result = object != NULL ? (DWORD)g_subscription->Methods->PutInstance(g_subscription, object, flags, NULL, NULL) : WBEM_E_NOT_FOUND__;
    Release(object);
    return result;
}

static DWORD DeletePath(LPCWSTR path)
{
    BSTR text = SysAllocString(path);
    DWORD result = (DWORD)g_subscription->Methods->DeleteInstance(g_subscription, text, 0, NULL, NULL);
    SysFreeString(text);
    return result;
}
static DWORD Delete(LPCWSTR className, LPCWSTR name)
{
    WCHAR path[TEXT_CHARACTERS];
    SetNamed(path, className, name);
    return DeletePath(path);
}

/* How many there are; with a property, how many whose text has `part` in it. */
static DWORD CountWith(LPCWSTR className, LPCWSTR property, LPCWSTR part)
{
    static FOUND found;
    WCHAR query[TEXT_CHARACTERS];
    DWORD count = 0, index;
    SetText(query, L"SELECT * FROM ");
    Append(query, className);
    Find(g_subscription, query, &found);
    for (index = 0; index < found.Count; index++) {
        BSTR text = property != NULL ? TextOf(found.Object[index], property) : NULL;
        if (property == NULL || Contains(text, part)) count++;
        SysFreeString(text);
    }
    if (found.Result != S_OK_) count = (DWORD)found.Result;
    Forget(&found);
    return count;
}
static DWORD CountOfAll(LPCWSTR className) { return CountWith(className, NULL, NULL); }

/* A 64-bit floating-point property as a whole number, rounded. */
static DWORD RoundedIn(WBEM_OBJECT *object, LPCWSTR property)
{
    WMI_VALUE value;
    DWORD number = 0xFFFFFFFFu;
    memset(&value, 0, sizeof(value));
    if (object != NULL && object->Methods->Get(object, property, 0, &value, NULL, NULL) == S_OK_ && value.Kind == VT_R8_)
        number = (DWORD)(LONG)(value.Real + 0.5);
    VariantClear(&value);
    return number;
}

/* The next event is of this class, about an object with this name; the caller's to release. */
static WBEM_OBJECT *Expect(WBEM_ENUMERATOR *events, LPCWSTR className, LPCWSTR about, LPCWSTR name)
{
    WBEM_OBJECT *event = NextEvent(events, EVENT_WAIT_MS), *object;
    BSTR text;
    if (!CheckNamed(event != NULL, "an event", className, 0)) return NULL;
    text = TextOf(event, L"__CLASS");
    SameText("... of the class", text, className);
    SysFreeString(text);
    if (about != NULL) {
        object = HeldObject(event, about, 0);
        text = object != NULL ? TextOf(object, L"Name") : NULL;
        SameText("... about", text, name);
        SysFreeString(text);
        Release(object);
    }
    return event;
}

static void ExpectQuiet(WBEM_ENUMERATOR *events)
{
    WBEM_OBJECT *event = NextEvent(events, QUIET_MS);
    BSTR name = event != NULL ? TextOf(event, L"__CLASS") : NULL;
    CheckNamed(event == NULL, "nothing more", name, 0);
    SysFreeString(name);
    Release(event);
}

/*---------------------------------------------------------------------------
  Objects that live as long as the service.
---------------------------------------------------------------------------*/
static void CheckStates(void)
{
    WBEM_ENUMERATOR *timers = ListenTo(g_subscription, L"SELECT * FROM MSFT_TransientEggTimerEvent");
    WBEM_ENUMERATOR *changes = ListenTo(g_subscription, L"SELECT * FROM __InstanceOperationEvent WHERE TargetInstance ISA 'XPWMIC_State'");
    WBEM_OBJECT *object, *event, *held;
    BSTR text;
    if (timers == NULL || changes == NULL) return;
    Same("none at first", CountOfAll(STATE), 0);
    object = New(STATE, L"one");
    PutNumber(object, L"Number", 10);
    PutNumber(object, L"Timer", 3);
    PutTruth(object, L"Switch", TRUE);
    Same("one is made", PutWith(object, 0), 0);
    object = New(STATE, L"two");
    PutNumber(object, L"Number", 3);
    PutText(object, L"Text", L"the second");
    Same("and one more", PutWith(object, WBEM_FLAG_CREATE_ONLY_), 0);
    Same("both are there", CountOfAll(STATE), 2);
    Same("one that is there cannot be made", PutWith(New(STATE, L"one"), WBEM_FLAG_CREATE_ONLY_), WBEM_E_ALREADY_EXISTS__);
    Same("one that is not cannot be changed", PutWith(New(STATE, L"three"), WBEM_FLAG_UPDATE_ONLY_), WBEM_E_NOT_FOUND__);

    object = Made(STATE, L"one");
    Check(object != NULL, "the first one", 0);
    Same("... its number", NumberIn(object, L"Number"), 10);
    Check(NumberIn(object, L"Timer") <= 3, "... its timer runs", NumberIn(object, L"Timer"));
    Same("... its average", RoundedIn(object, L"Average"), 10);
    PutNumber(object, L"Number", 30);
    Same("an average is not written", PutWith(object, 0), 0x8004102Bu);         /* it was, with what it had been read with */
    object = Made(STATE, L"two");
    Same("the second one's number", NumberIn(object, L"Number"), 3);
    text = TextOf(object, L"Text");
    SameText("... its text", text, L"the second");
    SysFreeString(text);
    Check(!HasValue(object, L"Switch"), "... what nobody has said", 0);
    PutNumber(object, L"Number", 4);
    Same("it is changed", PutWith(object, WBEM_FLAG_UPDATE_ONLY_), 0);
    object = New(STATE, L"two");
    PutNumber(object, L"Number", 5);
    Same("... by one with a number only", PutWith(object, 0), 0);
    object = Made(STATE, L"two");
    Same("... the number", NumberIn(object, L"Number"), 5);
    text = TextOf(object, L"Text");
    SameText("... what it does not say stays", text, L"the second");
    SysFreeString(text);
    Release(object);

    event = Expect(timers, L"MSFT_TransientEggTimerEvent", L"Object", L"one");
    if (event != NULL) {
        text = TextOf(event, L"ClassName");
        SameText("... its class", text, STATE);
        SysFreeString(text);
        text = TextOf(event, L"PropertyName");
        SameText("... its property", text, L"Timer");
        SysFreeString(text);
        held = HeldObject(event, L"Object", 0);
        Same("... which is over", NumberIn(held, L"Timer"), 0);
        Release(held);
    }
    Release(event);
    ExpectQuiet(timers);

    Same("one is deleted", Delete(STATE, L"two"), 0);
    Same("... and is gone", Delete(STATE, L"two"), WBEM_E_NOT_FOUND__);
    object = Made(STATE, L"two");
    Check(object == NULL, "... for everybody", 0);
    Release(object);
    Same("one is left", CountOfAll(STATE), 1);

    Release(Expect(changes, L"__InstanceCreationEvent", L"TargetInstance", L"one"));
    Release(Expect(changes, L"__InstanceCreationEvent", L"TargetInstance", L"two"));
    event = Expect(changes, L"__InstanceModificationEvent", L"TargetInstance", L"two");
    held = event != NULL ? HeldObject(event, L"PreviousInstance", 0) : NULL;
    Same("... it was", NumberIn(held, L"Number"), 3);
    Release(held);
    Release(event);
    Release(Expect(changes, L"__InstanceModificationEvent", L"TargetInstance", L"two"));
    Release(Expect(changes, L"__InstanceDeletionEvent", L"TargetInstance", L"two"));
    ExpectQuiet(changes);
    Release(changes);
    Release(timers);
}

/*---------------------------------------------------------------------------
  Consumers that change objects.
---------------------------------------------------------------------------*/
/* The filter of the test: every change of an XPWMIC_Input. */
static BOOL PutFilter(void)
{
    WBEM_OBJECT *filter = NewIn(g_subscription, L"__EventFilter");
    PutText(filter, L"EventNamespace", L"root\\subscription");
    PutText(filter, L"QueryLanguage", L"WQL");
    PutText(filter, L"Query", L"SELECT * FROM __InstanceOperationEvent WHERE TargetInstance ISA 'XPWMIC_Input'");
    return Same("a filter", (DWORD)PutInto(g_subscription, filter), 0);
}

static void GiveInput(LPCWSTR name, DWORD number)
{
    WBEM_OBJECT *input = New(INPUT, name);
    PutNumber(input, L"Number", number);
    CheckNamed(PutWith(input, 0) == 0, "an event", name, number);
}

/* The number of a state, once it is `expected`, or what it is after a while. */
static DWORD NumberOfState(LPCWSTR name, DWORD expected)
{
    DWORD tries, number = 0xFFFFFFFFu;
    for (tries = 0; tries < 40 && number != expected; tries++) {
        WBEM_OBJECT *state = Made(STATE, name);
        if (tries != 0) Sleep(250);
        number = state != NULL ? NumberIn(state, L"Number") : 0xFFFFFFFFu;
        Release(state);
    }
    return number;
}

static BOOL PutUpdatingConsumer(void)
{
    static const LPCWSTR statements[] = {
        L"INSERT INTO XPWMIC_State (Name, Number) ('all', 0)",
        L"UPDATE XPWMIC_State SET Number = Number + 1, Text = __THISEVENT.TargetInstance.Name WHERE Name = 'all'",
        L"INSERT INTO XPWMIC_State (Name, Number) (__THISEVENT.TargetInstance.Name, __THISEVENT.TargetInstance.Number * 2)",
        L"DELETE FROM XPWMIC_State WHERE Number > 1000",
        L"UPDATE XPWMIC_State SET Nothing = 1 WHERE Name = 'all'",
    };
    static const DWORD flags[] = { WBEM_FLAG_CREATE_ONLY_, 0, 0, 0, 0 };
    BSTR texts[sizeof(statements) / sizeof(statements[0])];
    WBEM_OBJECT *consumer = NewIn(g_subscription, L"MSFT_UpdatingConsumer"), *binding;
    DWORD index;
    PutText(consumer, L"Id", SUBSCRIPTION_NAME);
    PutText(consumer, L"Scenario", SUBSCRIPTION_NAME);
    for (index = 0; index < sizeof(texts) / sizeof(texts[0]); index++) texts[index] = SysAllocString(statements[index]);
    PutList(consumer, L"Commands", VT_BSTR_, texts, sizeof(texts[0]), sizeof(texts) / sizeof(texts[0]));
    PutList(consumer, L"Flags", VT_I4_, flags, sizeof(flags[0]), sizeof(flags) / sizeof(flags[0]));
    if (!Same("a consumer with statements", (DWORD)PutInto(g_subscription, consumer), 0)) return FALSE;
    binding = NewIn(g_subscription, L"__FilterToConsumerBinding");
    PutText(binding, L"Filter", L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\"");
    PutText(binding, L"Consumer", L"MSFT_UpdatingConsumer.Id=\"" SUBSCRIPTION_NAME L"\"");
    return Same("... bound", (DWORD)PutInto(g_subscription, binding), 0);
}

static WBEM_OBJECT *NewScenario(void)
{
    WBEM_OBJECT *scenario = NewIn(g_subscription, L"MSFT_UCScenario");
    PutText(scenario, L"Id", SUBSCRIPTION_NAME);
    return scenario;
}

/* What is told of one event's statements: each object that is changed, each statement, and
   the end of it all. */
static void CheckStatementTraces(WBEM_ENUMERATOR *traces)
{
    static const struct { LPCWSTR ClassName; DWORD Statement, Result; LPCWSTR Problem; } expected[] = {
        { L"MSFT_UCInsertInstanceTraceEvent", 0, 0, NULL }, { L"MSFT_UCInsertCommandTraceEvent", 0, 0, NULL },
        { L"MSFT_UCUpdateInstanceTraceEvent", 1, 0, NULL }, { L"MSFT_UCUpdateCommandTraceEvent", 1, 0, NULL },
        { L"MSFT_UCInsertInstanceTraceEvent", 2, 0, NULL }, { L"MSFT_UCInsertCommandTraceEvent", 2, 0, NULL },
        { L"MSFT_UCDeleteCommandTraceEvent",  3, 0, NULL },
        { L"MSFT_UCUpdateInstanceTraceEvent", 4, WBEM_E_NOT_FOUND__, L"Nothing" },    /* the property's name */
        { L"MSFT_UCUpdateCommandTraceEvent",  4, 0, NULL }, { L"MSFT_UCExecutedTraceEvent", 0, 0, NULL },
    };
    DWORD index;
    for (index = 0; index < sizeof(expected) / sizeof(expected[0]); index++) {
        WBEM_OBJECT *event = Expect(traces, expected[index].ClassName, NULL, NULL), *held;
        BSTR problem;
        if (event == NULL) return;
        Same("... of the statement", NumberIn(event, L"CommandIndex"), expected[index].Statement);
        Same("... its result", NumberIn(event, L"StatusCode"), expected[index].Result);
        problem = TextOf(event, L"ErrorStr");
        if (expected[index].Problem != NULL) SameText("... what is wrong", problem, expected[index].Problem);
        else CheckNamed(problem == NULL, "... nothing is wrong", problem, 0);
        SysFreeString(problem);
        held = HeldObject(event, L"Consumer", 0);
        problem = held != NULL ? TextOf(held, L"Id") : NULL;
        SameText("... of the consumer", problem, SUBSCRIPTION_NAME);
        SysFreeString(problem);
        Release(held);
        Release(event);
    }
    ExpectQuiet(traces);
}

static void CheckStatements(void)
{
    WBEM_ENUMERATOR *traces;
    DWORD before;
    BSTR text;
    WBEM_OBJECT *state;
    if (!PutFilter() || !Same("a scenario", (DWORD)PutInto(g_subscription, NewScenario()), 0) || !PutUpdatingConsumer()) return;
    traces = ListenTo(g_subscription, L"SELECT * FROM MSFT_UCTraceEventBase");
    GiveInput(L"first", 21);
    Same("the event is counted", NumberOfState(L"all", 1), 1);
    Same("... and noted with twice its number", NumberOfState(L"first", 42), 42);
    CheckStatementTraces(traces);
    GiveInput(L"second", 7);
    Same("so is the next one", NumberOfState(L"all", 2), 2);
    Same("... its number", NumberOfState(L"second", 14), 14);
    state = Made(STATE, L"all");
    text = TextOf(state, L"Text");
    SameText("... and its name", text, L"second");
    SysFreeString(text);
    Release(state);
    GiveInput(L"first", 900);
    Same("a change is an event, too", NumberOfState(L"all", 3), 3);
    Same("what is too large is deleted", NumberOfState(L"first", 0xFFFFFFFFu), 0xFFFFFFFFu);
    Same("the scenario goes", DeletePath(L"MSFT_UCScenario.Id=\"" SUBSCRIPTION_NAME L"\",Name=\"" SUBSCRIPTION_NAME L"\""), 0);
    Sleep(QUIET_MS);
    before = NumberOfState(L"all", 3);
    GiveInput(L"third", 1);
    Sleep(QUIET_MS);
    Same("the consumer rests", NumberOfState(L"all", before), before);
    Same("the scenario comes back", (DWORD)PutInto(g_subscription, NewScenario()), 0);
    Sleep(QUIET_MS);
    GiveInput(L"fourth", 1);
    Same("... and it goes on", NumberOfState(L"all", before + 1), before + 1);
    Release(traces);
}

static void RemoveStatements(void)
{
    DeleteBindings(g_subscription);
    DeleteFrom(g_subscription, L"MSFT_UpdatingConsumer.Id=\"" SUBSCRIPTION_NAME L"\"");
    DeleteFrom(g_subscription, L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\"");
    DeleteFrom(g_subscription, L"MSFT_UCScenario.Id=\"" SUBSCRIPTION_NAME L"\",Name=\"" SUBSCRIPTION_NAME L"\"");
}

/*---------------------------------------------------------------------------
  Templates.
---------------------------------------------------------------------------*/
static void CheckTemplates(void)
{
    WBEM_OBJECT *object;
    BSTR text;
    if (!CompileText(kBuilders, "a template and its builders")) return;
    object = New(L"XPWMIC_Template", L"one");
    PutText(object, L"Greeting", L"hello");
    PutNumber(object, L"Number", 5);
    PutTruth(object, L"WithSecond", TRUE);
    PutTruth(object, L"Active", TRUE);
    Same("an object of it", PutWith(object, 0), 0);
    object = Made(L"XPWMIC_Made", L"one");
    Check(object != NULL, "what it makes", 0);
    text = object != NULL ? TextOf(object, L"Text") : NULL;
    SameText("... its text", text, L"made for one");
    SysFreeString(text);
    Same("... its number", object != NULL ? NumberIn(object, L"Number") : 0, 5);
    Release(object);
    object = Made(L"XPWMIC_MadeToo", L"second of one");
    text = object != NULL ? TextOf(object, L"Text") : NULL;
    SameText("... and the second one", text, L"hello there");
    SysFreeString(text);
    Release(object);
    Same("what belongs to it", CountWith(L"MSFT_TargetToTemplateAssociation", L"Template", L"XPWMIC_Template"), 2);
    Same("... and is known of it", CountWith(L"MSFT_TemplateInfo", L"Name", L"XPWMIC_Template"), 1);

    object = Made(L"XPWMIC_Template", L"one");
    if (Check(object != NULL, "it is there", 0)) {
        PutNumber(object, L"Number", 6);
        PutTruth(object, L"WithSecond", FALSE);
        Same("it is changed", PutWith(object, 0), 0);
    }
    object = Made(L"XPWMIC_Made", L"one");
    Same("... with what it makes", object != NULL ? NumberIn(object, L"Number") : 0, 6);
    Release(object);
    Same("... but the second", CountOfAll(L"XPWMIC_MadeToo"), 0);
    Same("it is deleted", Delete(L"XPWMIC_Template", L"one"), 0);
    Same("... with what it has made", CountOfAll(L"XPWMIC_Made"), 0);
    Same("... and is gone", Delete(L"XPWMIC_Template", L"one"), WBEM_E_NOT_FOUND__);
}

static void RemoveTemplates(void)
{
    DeleteFrom(g_subscription, L"MSFT_TemplateBuilder.Name=\"XPWMICTest1\",Template=\"XPWMIC_Template\"");
    DeleteFrom(g_subscription, L"MSFT_TemplateBuilder.Name=\"XPWMICTest2\",Template=\"XPWMIC_Template\"");
}

/*---------------------------------------------------------------------------
  The WMI service starts anew: the transient objects are gone. An event tells it to those
  who have listened from the service's beginning, which only a permanent subscription can.
  On Windows XP the objects are in the process of the service, which is that of others,
  too: there they stay when the service alone is stopped, and the event comes nevertheless.
---------------------------------------------------------------------------*/
#define RESTART_WAIT_SECONDS            60

/* The objects' events have a provider of their own, which the service lets go when nobody has
   listened for some time. An object is made then as ever, and the next listener hears of the
   one after it. */
static void CheckObjectsNobodyHearsOf(void)
{
    static const LPCWSTR creation = L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'XPWMIC_State'";
    static const LPCWSTR names[] = { L"heard", L"not heard", L"heard again" };
    WBEM_ENUMERATOR *events = ListenTo(g_subscription, creation);
    DWORD index;
    Same("an object somebody hears of", PutWith(New(STATE, names[0]), 0), 0);
    Release(Expect(events, L"__InstanceCreationEvent", L"TargetInstance", names[0]));
    Release(events);
    Sleep(PROVIDER_IS_LET_GO_MS);
    Same("one nobody hears of", PutWith(New(STATE, names[1]), 0), 0);
    events = ListenTo(g_subscription, creation);
    Same("one for the next listener", PutWith(New(STATE, names[2]), 0), 0);
    Release(Expect(events, L"__InstanceCreationEvent", L"TargetInstance", names[2]));
    Release(events);
    for (index = 0; index < sizeof(names) / sizeof(names[0]); index++) Same("it is deleted", Delete(STATE, names[index]), 0);
}

static void CheckRestart(void)
{
    static MARK mark = { L"xpwmic6.txt", "a consumer is told that the objects are gone", { 0 }, 0, FALSE };
    WBEM_OBJECT *object;
    BSTR usualTime = NULL;
    DWORD waited;
    PrepareMark(&mark);
    object = NewIn(g_subscription, L"__EventFilter");
    PutText(object, L"QueryLanguage", L"WQL");
    PutText(object, L"Query", L"SELECT * FROM MSFT_TransientRebootEvent");
    Same("a filter", (DWORD)PutInto(g_subscription, object), 0);
    object = NewIn(g_subscription, L"LogFileEventConsumer");
    PutText(object, L"Filename", mark.Path);
    PutText(object, L"Text", L"%__CLASS%");
    Same("its consumer", (DWORD)PutInto(g_subscription, object), 0);
    Same("they are bound", (DWORD)Bind(g_subscription, L"LogFileEventConsumer"), 0);
    Same("a transient object", PutWith(New(STATE, L"gone"), 0), 0);
    Sleep(QUIET_MS);
    Check(!LookForMarks(&mark, 1, 0), "nothing is told while the service runs", 0);

    Release(g_subscription);
    g_subscription = NULL;
    if (RestartWmiWith(PROVIDER_LET_GO_AFTER, &usualTime) &&
        Same("root\\subscription again", (DWORD)Connect(L"root\\subscription", &g_subscription), 0)) {
        for (waited = 0; waited < RESTART_WAIT_SECONDS && !LookForMarks(&mark, 1, waited); waited++) Sleep(1000);
        CheckMark(&mark, L"MSFT_TransientRebootEvent");
        object = Made(STATE, L"gone");
        Check(object == NULL || IS_WINDOWS_XP(), "the object is gone", object != NULL);
        Release(object);
        DeleteBindings(g_subscription);
        DeleteFrom(g_subscription, L"LogFileEventConsumer.Name=\"" SUBSCRIPTION_NAME L"\"");
        DeleteFrom(g_subscription, L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\"");
        DeleteFileW(mark.Path);
        CheckObjectsNobodyHearsOf();
        Release(g_subscription);
        g_subscription = NULL;
    }
    if (usualTime != NULL && RestartWmiWith(usualTime, NULL)) Same("and once more", (DWORD)Connect(L"root\\subscription", &g_subscription), 0);
    SysFreeString(usualTime);
}

/* On Windows XP the transient objects outlive the WMI service, and so the test. */
static void DeleteStates(void)
{
    static FOUND found;
    DWORD index;
    Find(g_subscription, L"SELECT * FROM " STATE, &found);
    for (index = 0; index < found.Count; index++) {
        BSTR path = TextOf(found.Object[index], L"__RELPATH");
        CheckNamed(path != NULL && DeletePath(path) == 0, "an object that was left is deleted", path, 0);
        SysFreeString(path);
    }
    Forget(&found);
}

static BOOL Begin(void)
{
    if (!Same("root\\subscription", (DWORD)Connect(L"root\\subscription", &g_subscription), 0) ||
        !CompileText(kClasses, "the test's classes")) return FALSE;
    DeleteStates();                                             /* what a run before this one may have left */
    return TRUE;
}

static void End(void)
{
    static const LPCWSTR classes[] = { STATE, INPUT, L"XPWMIC_Made", L"XPWMIC_MadeToo", L"XPWMIC_Template" };
    DWORD index;
    DeleteStates();
    for (index = 0; index < sizeof(classes) / sizeof(classes[0]); index++) {
        BSTR name = SysAllocString(classes[index]);
        CheckNamed(g_subscription->Methods->DeleteClass(g_subscription, name, 0, NULL, NULL) == S_OK_, "a class is deleted", classes[index], 0);
        SysFreeString(name);
    }
    Release(g_subscription);
}

/*---------------------------------------------------------------------------
  Events that go to another computer.
---------------------------------------------------------------------------*/
#define BYTES_IN_EVENT                  300u
#define FORWARDED_TEXT                  L"what one computer tells the other"
#define WMIMSG_E_TARGET_NOT_FOUND       0x80042106u
#define TARGET_PREFIX                   L"7879E40D-9FB5-450a-8A6D-00C89F349FCE@ncacn_ip_tcp:"
#define NOBODY_THERE                    L"xpwmic.invalid"
#define DESCRIPTOR_FOR_ADMINISTRATORS   L"O:BAG:BAD:(A;;0x40;;;BA)"             /* WBEM_RIGHT_SUBSCRIBE */
#define DESCRIPTOR_FOR_THE_SYSTEM       L"O:BAG:BAD:(A;;0x40;;;SY)"
#define TARGETS_AT_MOST                 3u

/* A way to send events on. Each one that `Fails` is tried twice. */
typedef struct {
    const char *Name;
    LPCWSTR     Targets[TARGETS_AT_MOST];
    BOOL        IsAuthenticated, IsEncrypted, HasClass;
    LPCWSTR     Descriptor;
    BOOL        Arrives;
    DWORD       Fails;                          /* the first target's answer, 0 when it takes the event */
    BOOL        IsSecondUsed;
} FORWARDING;
static const FORWARDING kForwardings[] = {
    { "forwarding",             { L"localhost" }, TRUE,  FALSE, TRUE,  NULL, TRUE,  0, FALSE },
    { "forwarding-encrypted",   { L"localhost" }, TRUE,  TRUE,  TRUE,  NULL, TRUE,  0, FALSE },
    { "forwarding-classless",   { L"localhost" }, TRUE,  FALSE, FALSE, NULL, TRUE,  0, FALSE },     /* its class is found here */
    { "forwarding-anonymous",   { L"localhost" }, FALSE, FALSE, TRUE,  NULL, FALSE, 0x80041003u, FALSE },
    { "forwarding-second",      { NOBODY_THERE, L"127.0.0.1", L"localhost" }, TRUE, FALSE, TRUE, NULL, TRUE, WMIMSG_E_TARGET_NOT_FOUND, TRUE },
    { "forwarding-nowhere",     { NOBODY_THERE }, TRUE,  FALSE, TRUE,  NULL, FALSE, WMIMSG_E_TARGET_NOT_FOUND, FALSE },
    { "forwarding-protected",   { L"localhost" }, TRUE,  FALSE, TRUE,  DESCRIPTOR_FOR_ADMINISTRATORS, TRUE, 0, FALSE },
    { "forwarding-withheld",    { L"localhost" }, TRUE,  FALSE, TRUE,  DESCRIPTOR_FOR_THE_SYSTEM, FALSE, 0, FALSE },
};
static WBEM_ENUMERATOR *g_arrived, *g_traces;

static BOOL PutForwarding(const FORWARDING *how)
{
    WBEM_OBJECT *consumer = NewIn(g_subscription, L"MSFT_ForwardingConsumer");
    BSTR targets[TARGETS_AT_MOST];
    DWORD count = 0;
    for (; count < TARGETS_AT_MOST && how->Targets[count] != NULL; count++) targets[count] = SysAllocString(how->Targets[count]);
    PutList(consumer, L"Targets", VT_BSTR_, targets, sizeof(targets[0]), count);
    PutTruth(consumer, L"Authenticate", how->IsAuthenticated);
    PutTruth(consumer, L"Encryption", how->IsEncrypted);
    PutTruth(consumer, L"IncludeSchema", how->HasClass);
    if (how->Descriptor != NULL) PutText(consumer, L"TargetSD", how->Descriptor);
    return Same("a consumer that sends events on", (DWORD)PutInto(g_subscription, consumer), 0);
}

static void GiveLargeInput(LPCWSTR name, DWORD number)
{
    BYTE bytes[BYTES_IN_EVENT];
    WBEM_OBJECT *input = New(INPUT, name);
    DWORD index;
    for (index = 0; index < BYTES_IN_EVENT; index++) bytes[index] = (BYTE)(index + number);
    PutNumber(input, L"Number", number);
    PutText(input, L"Text", FORWARDED_TEXT);
    PutBytes(input, L"Bytes", bytes, BYTES_IN_EVENT);
    CheckNamed(PutWith(input, 0) == 0, "an event", name, number);
}

static void SameIn(WBEM_OBJECT *object, LPCWSTR property, const char *check, LPCWSTR expected)
{
    BSTR text = object != NULL ? TextOf(object, property) : NULL;
    SameText(check, text, expected);
    SysFreeString(text);
}

/* What the other side tells: who has sent it, when, and the event as it was. */
static void CheckArrived(const FORWARDING *how, LPCWSTR className, LPCWSTR name, DWORD number)
{
    static const BYTE system[] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };                       /* S-1-5-18 */
    WBEM_OBJECT *event = Expect(g_arrived, L"MSFT_ForwardedEvent", NULL, NULL), *inner, *input;
    static WCHAR computer[TEXT_CHARACTERS];
    DWORD count = TEXT_CHARACTERS, index;
    BYTE bytes[BYTES_IN_EVENT];
    if (event == NULL) return;
    GetComputerNameW(computer, &count);
    SameIn(event, L"Machine", "... from this computer", computer);
    SameIn(event, L"Consumer", "... its consumer", SUBSCRIPTION_NAME);
    SameIn(event, L"Namespace", "... which lies in", L"ROOT\\subscription");
    Check(HasValue(event, L"Time") && HasValue(event, L"TIME_CREATED"), "... its times", 0);
    Check(NumberIn(event, L"Authenticated") != 0, "... it is known who has sent it", 0);
    count = BytesIn(event, L"Account", bytes, sizeof(bytes));
    for (index = 0; index < count && index < sizeof(system) && bytes[index] == system[index]; index++) { }
    Check(index == sizeof(system) && count == index, "... the system", count);
    Check(HasValue(event, L"SECURITY_DESCRIPTOR") == (how->Descriptor != NULL), "... who may get it", 0);

    inner = HeldObject(event, L"Event", 0);
    SameIn(inner, L"__CLASS", "... with the event", className);
    input = inner != NULL ? HeldObject(inner, L"TargetInstance", 0) : NULL;
    SameIn(input, L"__CLASS", "... about one of the class", INPUT);
    SameIn(input, L"Name", "... with the name", name);
    SameIn(input, L"Text", "... its text", FORWARDED_TEXT);
    Same("... its number", input != NULL ? NumberIn(input, L"Number") : 0, number);
    count = input != NULL ? BytesIn(input, L"Bytes", bytes, sizeof(bytes)) : 0;
    for (index = 0; index < count && bytes[index] == (BYTE)(index + number); index++) { }
    Check(count == BYTES_IN_EVENT && index == count, "... its bytes", index);
    Release(input);
    Release(inner);
    Release(event);
}

static void SameTarget(WBEM_OBJECT *event, LPCWSTR property, const char *check, LPCWSTR computer)
{
    WCHAR target[TEXT_CHARACTERS];
    SetText(target, TARGET_PREFIX);
    Append(target, computer);
    SameIn(event, property, check, target);
}

/* What the sender's side tells of one event: each target that was tried, and the end. A
   consumer that has found out which target answers begins with that the next time, unless
   WMI has let it go in between. */
static void CheckForwardingTraces(const FORWARDING *how)
{
    LPCWSTR used = how->IsSecondUsed ? how->Targets[1] : how->Targets[0];
    DWORD tries = how->Fails == 0 ? 0 : how->IsSecondUsed ? 1 : 2;
    WBEM_OBJECT *event;
    for (; tries != 0; tries--) {
        event = Expect(g_traces, L"MSFT_FCTargetTraceEvent", NULL, NULL);
        if (event != NULL && how->IsSecondUsed && NumberIn(event, L"StatusCode") == 0) break;       /* it knew */
        Same("... which does not take it", event != NULL ? NumberIn(event, L"StatusCode") : 0, how->Fails);
        SameTarget(event, L"Target", "... the target", how->Targets[0]);
        Release(event);
        event = NULL;
    }
    if (how->Fails == 0 || how->IsSecondUsed) {
        if (tries == 0) event = Expect(g_traces, L"MSFT_FCTargetTraceEvent", NULL, NULL);
        Same("... which takes it", event != NULL ? NumberIn(event, L"StatusCode") : 1, 0);
        SameTarget(event, L"Target", "... the target", used);
        Release(event);
    }
    event = Expect(g_traces, L"MSFT_FCExecutedTraceEvent", NULL, NULL);
    if (event == NULL) return;
    if (how->Fails != 0 && !how->IsSecondUsed) {
        Same("... nobody has taken it", NumberIn(event, L"StatusCode"), how->Fails);
        Check(!HasValue(event, L"TargetUsed"), "... and nobody is named", 0);
    } else {
        Same("... the end", NumberIn(event, L"StatusCode"), how->IsSecondUsed);                     /* S_FALSE */
        SameTarget(event, L"TargetUsed", "... with the target", used);
        Check(HasValue(event, L"Queued") && NumberIn(event, L"Queued") == 0, "... at once", 0);
    }
    Release(event);
}

void CheckForwarding(void)
{
    DWORD kind;
    g_part = "forwarding";
    if (!Begin()) return;
    g_arrived = ListenTo(g_cimv2, L"SELECT * FROM MSFT_ForwardedEvent");
    g_traces = ListenTo(g_subscription, L"SELECT * FROM MSFT_FCTraceEventBase");
    if (g_arrived != NULL && g_traces != NULL && PutFilter() && PutForwarding(&kForwardings[0]) &&
        Same("... bound", (DWORD)Bind(g_subscription, L"MSFT_ForwardingConsumer"), 0)) {
        for (kind = 0; kind < sizeof(kForwardings) / sizeof(kForwardings[0]); kind++) {
            const FORWARDING *how = &kForwardings[kind];
            DWORD number;
            g_part = how->Name;
            if (kind != 0) PutForwarding(how);
            for (number = 1 + 2 * kind; number <= 2 + 2 * kind; number++) {     /* the second one is sent without its class */
                GiveLargeInput(L"one", number);
                if (how->Arrives) CheckArrived(how, number == 1 ? L"__InstanceCreationEvent" : L"__InstanceModificationEvent", L"one", number);
                CheckForwardingTraces(how);
            }
            ExpectQuiet(g_traces);
            ExpectQuiet(g_arrived);
        }
    }
    g_part = "forwarding";
    Release(g_traces);
    Release(g_arrived);
    DeleteBindings(g_subscription);
    DeleteFrom(g_subscription, L"MSFT_ForwardingConsumer.Name=\"" SUBSCRIPTION_NAME L"\"");
    DeleteFrom(g_subscription, L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\"");
    End();
}

/*---------------------------------------------------------------------------
  The parts.
---------------------------------------------------------------------------*/
void CheckScenarios(void)
{
    g_part = "scenarios";
    if (!Begin()) return;
    g_part = "scenarios-states";
    CheckStates();
    g_part = "scenarios-statements";
    CheckStatements();
    RemoveStatements();
    g_part = "scenarios-templates";
    CheckTemplates();
    RemoveTemplates();
    g_part = "scenarios-restart";
    CheckRestart();
    g_part = "scenarios";
    if (g_subscription != NULL) End();
}
