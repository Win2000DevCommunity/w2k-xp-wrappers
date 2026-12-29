/*===========================================================================
  xpwmiclassestest_sinksecurity.c -- "/decoupled security": who may get whose events.
      A program says who may get the events of its sinks (Windows XP's
          IWbemEventSink::SetSinkSecurity);
      an event says it itself (__Event.SECURITY_DESCRIPTOR);
      the filter of a permanent subscription says whose events it takes
          (__EventFilter.EventAccess).

  The test itself is the program with the events, and the one who listens for them: an
  administrator, who is not the system. An event he may not get does not come; whether it
  only comes late shows the next one, which he may have: events come in their order.
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwmiclassestest_decoupled.h"

__declspec(dllimport) BOOL  WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision, PVOID *descriptor,
                                                                                        DWORD *bytes);
__declspec(dllimport) DWORD WINAPI GetSecurityDescriptorLength(PVOID descriptor);
__declspec(dllimport) HANDLE WINAPI LocalFree(HANDLE memory);

#define CLSCTX_INPROC_SERVER_   1u
#define SDDL_REVISION_1_        1u
#define FOR_ADMINISTRATORS      L"O:BAG:BAD:(A;;0x40;;;BA)"     /* 0x40: WBEM_RIGHT_SUBSCRIBE */
#define FOR_THE_SYSTEM          L"O:BAG:BAD:(A;;0x40;;;SY)"
#define FOR_OTHER_THINGS        L"O:BAG:BAD:(A;;0x2003F;;;BA)"
#define WITHOUT_AN_OWNER        L"G:BAD:(A;;0x40;;;BA)"
#define WITHOUT_A_GROUP         L"O:BAD:(A;;0x40;;;BA)"
#define EVENTS_IN_A_ROW         300u
#define EVENT_WAIT_MS           20000
#define QUIET_MS                2000                            /* so long nothing comes */
#define SUBSCRIPTIONS           L"root\\subscription"
#define FILTERS_PATH            L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\""
#define CONSUMERS_PATH          L"LogFileEventConsumer.Name=\"" SUBSCRIPTION_NAME L"\""
#define THING_CLASS             L"XPWMIC_Thing"

/* The program and the listener. */
typedef struct {
    REGISTRAR        *Registrar;
    WBEM_OBJECT_SINK *Sink;
    WBEM_EVENT_SINK  *Whole, *Part;
    WBEM_OBJECT      *Kind;                     /* the events' class */
    WBEM_ENUMERATOR  *Events;
    DWORD             Number;                   /* the last event's */
} SECURED;

/* SetSinkSecurity with a descriptor from its text; `more`: bytes that are not there. */
static HRESULT SetFor(WBEM_EVENT_SINK *sink, LPCWSTR text, LONG more)
{
    PVOID descriptor = NULL;
    HRESULT result;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1_, &descriptor, NULL)) return HRESULT_OF_ERROR(GetLastError());
    result = sink->Methods->SetSinkSecurity(sink, (LONG)GetSecurityDescriptorLength(descriptor) + more, (BYTE *)descriptor);
    LocalFree(descriptor);
    return result;
}

/* The descriptor of the events from now on; NULL: they have none. */
static LPCWSTR g_eventsDescriptor;

static void PutDescriptor(WBEM_OBJECT *event)
{
    PVOID descriptor = NULL;
    if (g_eventsDescriptor == NULL) return;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(g_eventsDescriptor, SDDL_REVISION_1_, &descriptor, NULL))
        PutBytes(event, L"SECURITY_DESCRIPTOR", (const BYTE *)descriptor, GetSecurityDescriptorLength(descriptor));
    Check(HasValue(event, L"SECURITY_DESCRIPTOR"), "an event takes its own descriptor", 0);
    LocalFree(descriptor);
}

/* `count` events in one call; the last one's number, or 0. */
static DWORD Fire(SECURED *secured, WBEM_EVENT_SINK *sink, DWORD count)
{
    WBEM_OBJECT *events[8] = { NULL };
    HRESULT result = S_OK_;
    DWORD index;
    for (index = 0; index < count && index < 8; index++) {
        if (EXWMI_FAILED(secured->Kind->Methods->SpawnInstance(secured->Kind, 0, &events[index]))) return 0;
        PutNumber(events[index], L"Program", GetCurrentProcessId());
        PutNumber(events[index], L"Number", ++secured->Number);
        PutDescriptor(events[index]);
    }
    result = sink->Methods->Indicate(sink, (LONG)count, events);
    for (index = 0; index < count; index++) Release(events[index]);
    if (EXWMI_FAILED(result)) Same("an event is given", (DWORD)result, 0);
    return secured->Number;
}

/* The number of the next event that comes; 0: none does. */
static DWORD NextNumber(SECURED *secured, DWORD milliseconds)
{
    WBEM_OBJECT *event = NULL;
    ULONG returned = 0;
    DWORD number = 0;
    if (secured->Events->Methods->Next(secured->Events, (LONG)milliseconds, 1, &event, &returned) != S_OK_ || returned != 1) return 0;
    if (NumberIn(event, L"Program") == GetCurrentProcessId()) number = NumberIn(event, L"Number");
    Release(event);
    return number;
}

static BOOL Begin(SECURED *secured, WBEM_SERVICES *services)
{
    static const EXWMI_GUID basicClass = CLSID_BASIC_PROVIDER, basicInterface = IID_BASIC_PROVIDER, eventSink = EXWMI_IID_WBEM_EVENT_SINK;
    static const LPCWSTR happenings[] = { L"SELECT * FROM " BASIC_CLASS };
    REGISTRAR *registrar;
    BSTR language, query;
    DWORD waited;
    HRESULT result;
    if (!Same("a program's events", (DWORD)CoCreateInstance(&basicClass, NULL, CLSCTX_INPROC_SERVER_, &basicInterface, (PVOID *)&registrar), 0)) return FALSE;
    secured->Registrar = registrar;
    if (!Same("... registered", (DWORD)registrar->Methods->Register(registrar, 0, NULL, NULL, NULL, TEST_NAMESPACE, BASIC_PROVIDER, NULL), 0) ||
        !Same("its sink", (DWORD)registrar->Methods->GetSink(registrar, 0, NULL, &secured->Sink), 0) ||
        !Same("... is one of Windows XP's", (DWORD)secured->Sink->Methods->QueryInterface(secured->Sink, &eventSink, (PVOID *)&secured->Whole), 0) ||
        !Same("a part of it", (DWORD)secured->Whole->Methods->GetRestrictedSink(secured->Whole, 1, happenings, NULL, &secured->Part), 0)) return FALSE;
    secured->Kind = GetOne(services, BASIC_CLASS);
    if (!Check(secured->Kind != NULL, "the events' class", 0)) return FALSE;

    /* what is said before anybody listens is true from then on */
    Same("a descriptor before anybody listens", (DWORD)SetFor(secured->Whole, FOR_ADMINISTRATORS, 0), 0);
    language = SysAllocString(L"WQL");
    query = SysAllocString(L"SELECT * FROM " BASIC_CLASS);
    result = services->Methods->ExecNotificationQuery(services, language, query, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_, NULL,
                                                      (PVOID *)&secured->Events);
    SysFreeString(query);
    SysFreeString(language);
    if (!Same("somebody listens", (DWORD)result, 0)) return FALSE;
    GiveIdentity(secured->Events);
    for (waited = 0; waited < EVENT_WAIT_MS && secured->Whole->Methods->IsActive(secured->Whole) != S_OK_; waited += 50) Sleep(50);
    return Same("the sink is active", (DWORD)secured->Whole->Methods->IsActive(secured->Whole), 0);
}

static void End(SECURED *secured)
{
    Release(secured->Events);
    Release(secured->Kind);
    Release(secured->Part);
    Release(secured->Whole);
    Release(secured->Sink);
    if (secured->Registrar != NULL) Same("taken back", (DWORD)secured->Registrar->Methods->UnRegister(secured->Registrar), 0);
    Release(secured->Registrar);
}

/* What is no descriptor for a sink changes nothing. */
static void CheckWrongOnes(SECURED *secured)
{
    WBEM_EVENT_SINK *whole = secured->Whole;
    BYTE nothing[64] = { 0 };
    DWORD number;
    Same("a negative length", (DWORD)whole->Methods->SetSinkSecurity(whole, -1, nothing), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("bytes that are none", (DWORD)whole->Methods->SetSinkSecurity(whole, sizeof(nothing), nothing), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("a length without bytes", (DWORD)whole->Methods->SetSinkSecurity(whole, 20, NULL), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("bytes without a length", (DWORD)whole->Methods->SetSinkSecurity(whole, 0, nothing), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("no owner", (DWORD)SetFor(whole, WITHOUT_AN_OWNER, 0), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("no group", (DWORD)SetFor(whole, WITHOUT_A_GROUP, 0), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("a byte too many", (DWORD)SetFor(whole, FOR_THE_SYSTEM, 1), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("a byte too few", (DWORD)SetFor(whole, FOR_THE_SYSTEM, -1), (DWORD)WBEM_E_INVALID_PARAMETER_);
    number = Fire(secured, whole, 1);
    Same("the sink is as before", NextNumber(secured, EVENT_WAIT_MS), number);
}

/*---------------------------------------------------------------------------
  Whose events a filter takes. The consumer of a permanent subscription writes the number
  of each event it gets into a file.
---------------------------------------------------------------------------*/
typedef struct { LPCWSTR EventAccess; BOOL TakesPrograms, TakesOwn; } ACCESS_CASE;      /* WMI's own events: an instance has been made */
static const ACCESS_CASE kAccessCases[] = {
    { NULL, TRUE, TRUE },                                       { L"O:BAG:BAD:(A;;0x80;;;BA)", TRUE, TRUE },    /* 0x80: WBEM_RIGHT_PUBLISH */
    { L"O:BAG:BAD:(A;;0x80;;;SY)", FALSE, TRUE },               { L"D:(A;;0x80;;;LA)", TRUE, TRUE },            /* the test's user */
    { L"O:BAG:BAD:(A;;0x40;;;BA)", FALSE, TRUE },               { L"O:BAG:BA", TRUE, TRUE },
    { L"D:", FALSE, TRUE },                                     { L"D:(D;;0x80;;;LA)(A;;0x80;;;WD)", FALSE, TRUE },
    { L"", TRUE, TRUE },                                        { L"nobody understands this", FALSE, FALSE }
};

/* Whether the consumer has written the number. */
static BOOL IsWritten(const MARK *mark, DWORD number)
{
    static char bytes[8000];
    static WCHAR content[sizeof(bytes)], wanted[TEXT_CHARACTERS];
    DWORD read = 0, index;
    HANDLE file = CreateFileW(mark->Path, GENERIC_READ_, 7, NULL, OPEN_EXISTING_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE_) return FALSE;
    if (!ReadFile(file, bytes, sizeof(bytes) - 1, &read, NULL)) read = 0;
    CloseHandle(file);
    for (index = 0; index < read; index++) content[index] = (BYTE)bytes[index];
    content[index] = 0;
    SetText(wanted, L"<");
    AppendNumber(wanted, number);
    Append(wanted, L">");
    return Contains(content, wanted);
}

static BOOL PutConsumer(WBEM_SERVICES *subscriptions, const MARK *mark, LPCWSTR text)
{
    WBEM_OBJECT *consumer = NewIn(subscriptions, L"LogFileEventConsumer");
    PutText(consumer, L"Filename", mark->Path);
    PutText(consumer, L"Text", text);
    return Same("a consumer", (DWORD)PutInto(subscriptions, consumer), 0);
}

static BOOL PutFilter(WBEM_SERVICES *subscriptions, LPCWSTR eventNamespace, LPCWSTR query, LPCWSTR eventAccess)
{
    WBEM_OBJECT *filter = NewIn(subscriptions, L"__EventFilter");
    PutText(filter, L"EventNamespace", eventNamespace);
    PutText(filter, L"QueryLanguage", L"WQL");
    PutText(filter, L"Query", query);
    if (eventAccess != NULL) PutText(filter, L"EventAccess", eventAccess);
    if (!CheckNamed(PutInto(subscriptions, filter) == S_OK_, "a filter with", eventAccess, 0)) return FALSE;
    filter = GetOne(subscriptions, FILTERS_PATH);
    if (eventAccess == NULL) Check(!HasValue(filter, L"EventAccess"), "... takes everybody's", 0);
    else {
        BSTR read = TextOf(filter, L"EventAccess");
        SameText("... says it, too", read, eventAccess);
        SysFreeString(read);
    }
    Release(filter);
    return TRUE;
}

/* An event; its number. */
typedef DWORD (*MAKE_EVENT)(SECURED *secured, WBEM_SERVICES *services);
static DWORD MakeProgramsEvent(SECURED *secured, WBEM_SERVICES *services) { (void)services; return Fire(secured, secured->Whole, 1); }
static DWORD MakeOwnEvent(SECURED *secured, WBEM_SERVICES *services)
{
    WBEM_OBJECT *thing = NewIn(services, THING_CLASS);
    PutNumber(thing, L"Number", ++secured->Number);
    Same("a thing is made", (DWORD)PutInto(services, thing), 0);
    return secured->Number;
}

/* The filter works a moment after it has been written: events until one comes, or, when none
   is to come, one after a while. */
static void CheckWhetherItComes(SECURED *secured, WBEM_SERVICES *services, const MARK *mark, MAKE_EVENT makeEvent, BOOL hasToCome)
{
    DWORD number, waited = 0;
    BOOL comes;
    if (!hasToCome) Sleep(QUIET_MS);
    do {
        number = makeEvent(secured, services);
        Sleep(hasToCome ? 500 : QUIET_MS);
        comes = IsWritten(mark, number);
        waited += 500;
    } while (hasToCome && !comes && waited < EVENT_WAIT_MS);
    Same(hasToCome ? "... an event comes" : "... no event comes", (DWORD)comes, (DWORD)hasToCome);
}

/* The event of a program of an ordinary user: he is neither the system nor an administrator. */
static void CheckOrdinaryUsersEvent(WBEM_SERVICES *subscriptions, const MARK *mark, LPCWSTR eventAccess, BOOL hasToCome)
{
    DWORD exitCode = 259, waited;
    if (!PutFilter(subscriptions, TEST_NAMESPACE, L"SELECT * FROM " EVERYBODYS_CLASS, eventAccess)) return;
    Sleep(QUIET_MS);
    if (!RunAsNewUser(L"/program 0 " EVERYBODYS_EVENTS L" event", &exitCode)) return;
    Same("his program has given an event", exitCode, 0);
    for (waited = 0; waited < QUIET_MS && !IsWritten(mark, EVERYBODYS_NUMBER); waited += 100) Sleep(100);
    Same(hasToCome ? "... which comes" : "... which does not come", IsWritten(mark, EVERYBODYS_NUMBER), (DWORD)hasToCome);
}

static void CheckWhoseEvents(SECURED *secured, WBEM_SERVICES *services)
{
    static const char things[] = "#pragma namespace(\"\\\\\\\\.\\\\root\\\\subscription\")\r\nclass XPWMIC_Thing { [key] uint32 Number; };\r\n";
    static MARK mark = { L"xpwmic7.txt", "", { 0 }, 0, FALSE };
    static const WCHAR ofThings[] = L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA '" THING_CLASS L"'";
    WBEM_SERVICES *subscriptions = NULL;
    DWORD index;
    g_part = "decoupled security, whose events";
    if (!Same("root\\subscription", (DWORD)Connect(SUBSCRIPTIONS, &subscriptions), 0)) return;
    PrepareMark(&mark);
    if (PutConsumer(subscriptions, &mark, L"<%Number%>") && PutFilter(subscriptions, TEST_NAMESPACE, L"SELECT * FROM " BASIC_CLASS, NULL) &&
        Same("they are bound", (DWORD)Bind(subscriptions, L"LogFileEventConsumer"), 0)) {
        for (index = 0; index < sizeof(kAccessCases) / sizeof(kAccessCases[0]); index++)
            if (PutFilter(subscriptions, TEST_NAMESPACE, L"SELECT * FROM " BASIC_CLASS, kAccessCases[index].EventAccess))
                CheckWhetherItComes(secured, services, &mark, MakeProgramsEvent, kAccessCases[index].TakesPrograms);
        g_part = "decoupled security, an ordinary user's event";
        CheckOrdinaryUsersEvent(subscriptions, &mark, L"D:(A;;0x80;;;SY)(A;;0x80;;;BA)", FALSE);
        CheckOrdinaryUsersEvent(subscriptions, &mark, L"D:(A;;0x80;;;BU)", TRUE);
        g_part = "decoupled security, WMI's own events";
        PutConsumer(subscriptions, &mark, L"<%TargetInstance.Number%>");
        for (index = 1; index < sizeof(kAccessCases) / sizeof(kAccessCases[0]); index += 2)     /* the last is one that takes nobody's */
            if (PutFilter(subscriptions, TEST_NAMESPACE, ofThings, kAccessCases[index].EventAccess))
                CheckWhetherItComes(secured, services, &mark, MakeOwnEvent, kAccessCases[index].TakesOwn);
        g_part = "decoupled security, in the filter's own namespace";
        if (CompileText(things, "a class")) {
            BSTR name = SysAllocString(THING_CLASS);
            for (index = 1; index < sizeof(kAccessCases) / sizeof(kAccessCases[0]); index += 4)
                if (PutFilter(subscriptions, SUBSCRIPTIONS, ofThings, kAccessCases[index].EventAccess))
                    CheckWhetherItComes(secured, subscriptions, &mark, MakeOwnEvent, kAccessCases[index].TakesOwn);
            Same("the class goes", (DWORD)subscriptions->Methods->DeleteClass(subscriptions, name, 0, NULL, NULL), 0);
            SysFreeString(name);
        }
        g_part = "decoupled security, whose events";
        DeleteBindings(subscriptions);
    }
    DeleteFrom(subscriptions, CONSUMERS_PATH);
    DeleteFrom(subscriptions, FILTERS_PATH);
    Release(subscriptions);
    DeleteFileW(mark.Path);
}

/* An event with a descriptor of its own: that counts when the sink has none. */
static void CheckEventsOwn(SECURED *secured)
{
    DWORD number;
    g_part = "decoupled security, the event's own";
    Same("the sink has none", (DWORD)secured->Whole->Methods->SetSinkSecurity(secured->Whole, 0, NULL), 0);
    g_eventsDescriptor = FOR_THE_SYSTEM;
    Fire(secured, secured->Whole, 1);
    g_eventsDescriptor = FOR_ADMINISTRATORS;
    number = Fire(secured, secured->Whole, 1);
    Same("one is withheld, the other comes", NextNumber(secured, EVENT_WAIT_MS), number);
    Same("the sink has one for administrators", (DWORD)SetFor(secured->Whole, FOR_ADMINISTRATORS, 0), 0);
    g_eventsDescriptor = FOR_THE_SYSTEM;
    number = Fire(secured, secured->Whole, 1);
    Same("the event's does not count then", NextNumber(secured, EVENT_WAIT_MS), number);
    g_eventsDescriptor = NULL;
    Same("the sink has none again", (DWORD)secured->Whole->Methods->SetSinkSecurity(secured->Whole, 0, NULL), 0);
}

void CheckSinkSecurity(WBEM_SERVICES *services)
{
    SECURED secured = { NULL };
    DWORD number, index, wrong = 0, begun;
    g_part = "decoupled security";
    if (Begin(&secured, services)) {
        number = Fire(&secured, secured.Whole, 1);
        Same("an administrator may have the event", NextNumber(&secured, EVENT_WAIT_MS), number);

        Same("only the system may", (DWORD)SetFor(secured.Whole, FOR_THE_SYSTEM, 0), 0);
        Fire(&secured, secured.Whole, 1);
        number = Fire(&secured, secured.Part, 1);
        Same("one is withheld, that of the part comes", NextNumber(&secured, EVENT_WAIT_MS), number);
        Same("everybody may again", (DWORD)secured.Whole->Methods->SetSinkSecurity(secured.Whole, 0, NULL), 0);
        Same("the part has its own", (DWORD)SetFor(secured.Part, FOR_THE_SYSTEM, 0), 0);
        Fire(&secured, secured.Part, 1);
        number = Fire(&secured, secured.Whole, 1);
        Same("that of the part is withheld", NextNumber(&secured, EVENT_WAIT_MS), number);

        CheckWrongOnes(&secured);

        Same("he may do everything else", (DWORD)SetFor(secured.Whole, FOR_OTHER_THINGS, 0), 0);
        Fire(&secured, secured.Whole, 1);
        Same("... but have events now", (DWORD)SetFor(secured.Whole, FOR_ADMINISTRATORS, 0), 0);
        number = Fire(&secured, secured.Whole, 3);
        Same("three in one call: the first", NextNumber(&secured, EVENT_WAIT_MS), number - 2);
        Same("... the second", NextNumber(&secured, EVENT_WAIT_MS), number - 1);
        Same("... the third", NextNumber(&secured, EVENT_WAIT_MS), number);

        begun = GetTickCount();
        for (index = 0; index < EVENTS_IN_A_ROW; index++) {
            BOOL mayHave = index % 3 == 2 || index == EVENTS_IN_A_ROW - 1;
            SetFor(secured.Whole, mayHave ? FOR_ADMINISTRATORS : FOR_THE_SYSTEM, 0);
            number = Fire(&secured, secured.Whole, 1);
            if (mayHave && NextNumber(&secured, EVENT_WAIT_MS) != number) wrong++;
        }
        Same("of many in a row only the right ones", wrong, 0);
        Info("milliseconds for them", GetTickCount() - begun);
        Same("nothing else has come", NextNumber(&secured, 1000), 0);
        CheckEventsOwn(&secured);
        CheckWhoseEvents(&secured, services);
    }
    End(&secured);
}
