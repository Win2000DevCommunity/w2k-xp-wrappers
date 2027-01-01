/*===========================================================================
  xpwmiclassestest_decoupled.c -- XPWMIC.EXE /decoupled: programs that have a WMI
                                  provider of their own (IWbemDecoupledRegistrar,
                                  IWbemDecoupledBasicEventProvider).

  The test makes a namespace with classes of such a provider, registered as the .NET
  Framework registers its own, and starts this program once more, or several times, as
  the program that has it (xpwmiclassestest_program.c). Then it asks for the objects,
  changes them, calls a method, listens to events; programs come, go and are killed
  meanwhile. Windows XP's answers are the reference. "/decoupled identity" is only the
  step with this name (CheckDecoupled).
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwmiclassestest_decoupled.h"

#define CLSCTX_INPROC_SERVER_           1u
#define WBEM_E_PROVIDER_LOAD_FAILURE_   0x80041013u
#define RPC_SERVER_UNAVAILABLE_         ((HRESULT)0x800706BAL)
#define RPC_CALL_FAILED_                ((HRESULT)0x800706BEL)
#define RPC_CALL_NOT_EXECUTED_          ((HRESULT)0x800706BFL)
#define ITEMS_PROVIDER                  L"XPWMICItems"
#define EVERYBODYS_PROVIDER             L"XPWMICEverybody"

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
static const char kClasses[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\")\r\n"
    "instance of __Namespace { Name = \"XPWMICTest\"; };\r\n"
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\XPWMICTest\")\r\n"
    /* as aspnet.mof of the .NET Framework 2.0 has it: Windows 2000's __Win32Provider has none of the three */
    "class XPWMIC_DecoupledProvider : __Win32Provider\r\n"
    "{\r\n"
    "    [Override(\"Clsid\")] string ClsId = \"{54D8502C-527D-43F7-A506-A9DA075E229C}\";\r\n"
    "    [Override(\"HostingModel\")] string HostingModel = \"Decoupled:Com\";\r\n"
    "    [Override(\"SecurityDescriptor\")] string SecurityDescriptor;\r\n"
    "    uint32 version = 1;\r\n"
    "};\r\n"
    "instance of XPWMIC_DecoupledProvider as $Items { Name = \"XPWMICItems\"; ImpersonationLevel = 1; };\r\n"
    "instance of XPWMIC_DecoupledProvider as $Acting\r\n"
    "{ Name = \"XPWMICActing\"; ImpersonationLevel = 1; HostingModel = \"Decoupled:Com:FoldIdentity(FALSE)\"; };\r\n"
    "instance of XPWMIC_DecoupledProvider as $Everybody\r\n"
    "{ Name = \"XPWMICEverybody\"; SecurityDescriptor = \"O:BAG:BAD:(A;;0x1;;;WD)\"; };\r\n"
    "instance of XPWMIC_DecoupledProvider as $Basic { Name = \"XPWMICBasic\"; };\r\n"
    "instance of XPWMIC_DecoupledProvider as $EverybodysEvents\r\n"
    "{ Name = \"XPWMICEverybodysEvents\"; SecurityDescriptor = \"O:BAG:BAD:(A;;0x1;;;WD)\"; };\r\n"
    "instance of XPWMIC_DecoupledProvider as $Guarding { Name = \"XPWMICGuarding\"; ImpersonationLevel = 1; };\r\n"
    "instance of XPWMIC_DecoupledProvider as $GuardingActing\r\n"
    "{ Name = \"XPWMICGuardingActing\"; ImpersonationLevel = 1; HostingModel = \"Decoupled:Com:FoldIdentity(FALSE)\"; };\r\n"
    "instance of XPWMIC_DecoupledProvider as $GuardingPlain { Name = \"XPWMICGuardingPlain\"; };\r\n"
    "instance of __InstanceProviderRegistration\r\n"
    "{\r\n"
    "    Provider = $Items; SupportsGet = TRUE; SupportsPut = TRUE; SupportsDelete = TRUE; SupportsEnumeration = TRUE;\r\n"
    "};\r\n"
    "instance of __MethodProviderRegistration { Provider = $Items; };\r\n"
    "instance of __InstanceProviderRegistration { Provider = $Acting; SupportsGet = TRUE; SupportsEnumeration = TRUE; };\r\n"
    "instance of __MethodProviderRegistration { Provider = $Acting; };\r\n"
    "instance of __InstanceProviderRegistration { Provider = $Everybody; SupportsGet = TRUE; SupportsEnumeration = TRUE; };\r\n"
    "[dynamic, provider(\"XPWMICItems\")]\r\n"
    "class XPWMIC_Item\r\n"
    "{\r\n"
    "    [key] uint32 Program;\r\n"
    "    [key] uint32 Number;\r\n"
    "    [write] string Text;\r\n"
    "    [implemented] uint32 Double([in] uint32 Value, [out] uint32 Result, [out] uint32 Identity, [out] uint32 MayAct);\r\n"
    "};\r\n"
    "[dynamic, provider(\"XPWMICActing\")]\r\n"
    "class XPWMIC_ActingItem\r\n"
    "{\r\n"
    "    [key] uint32 Program;\r\n"
    "    [key] uint32 Number;\r\n"
    "    string Text;\r\n"
    "    [implemented] uint32 Double([in] uint32 Value, [out] uint32 Result, [out] uint32 Identity, [out] uint32 MayAct);\r\n"
    "};\r\n"
    "[dynamic, provider(\"XPWMICItems\")]\r\n"
    "class XPWMIC_Program\r\n"
    "{\r\n"
    "    [key] uint32 Program;\r\n"
    "    string Namespace;\r\n"
    "    uint32 Requests;\r\n"
    "    uint32 InOtherThreads;\r\n"
    "    uint32 OddContexts;\r\n"
    "    uint32 SinksGiven;\r\n"
    "    uint32 Queries;\r\n"
    "    uint32 Events;\r\n"
    "};\r\n"
    "class XPWMIC_Happening : __ExtrinsicEvent { uint32 Program; uint32 Number; };\r\n"
    "class XPWMIC_BasicHappening : __ExtrinsicEvent { uint32 Program; uint32 Number; };\r\n"
    "class XPWMIC_EverybodysHappening : __ExtrinsicEvent { uint32 Program; uint32 Number; };\r\n"
    "class XPWMIC_GuardedHappening : __ExtrinsicEvent { uint32 Number; };\r\n"
    "class XPWMIC_SharedHappening : __ExtrinsicEvent { uint32 Number; };\r\n"
    "class XPWMIC_ActingHappening : __ExtrinsicEvent { uint32 Number; };\r\n"
    "class XPWMIC_PlainHappening : __ExtrinsicEvent { uint32 Number; };\r\n"
    "class XPWMIC_Thing { [key] uint32 Number; };\r\n"
    "instance of __EventProviderRegistration\r\n"
    "{ Provider = $Items; EventQueryList = { \"select * from XPWMIC_Happening\" }; };\r\n"
    "instance of __EventProviderRegistration\r\n"
    "{ Provider = $Basic; EventQueryList = { \"select * from XPWMIC_BasicHappening\" }; };\r\n"
    "instance of __EventProviderRegistration\r\n"
    "{ Provider = $EverybodysEvents; EventQueryList = { \"select * from XPWMIC_EverybodysHappening\" }; };\r\n"
    "instance of __EventProviderRegistration\r\n"
    "{\r\n"
    "    Provider = $Guarding;\r\n"
    "    EventQueryList = { \"select * from XPWMIC_GuardedHappening\", \"select * from XPWMIC_SharedHappening\" };\r\n"
    "};\r\n"
    "instance of __EventProviderRegistration\r\n"
    "{ Provider = $GuardingActing; EventQueryList = { \"select * from XPWMIC_ActingHappening\" }; };\r\n"
    "instance of __EventProviderRegistration\r\n"
    "{\r\n"
    "    Provider = $GuardingPlain;\r\n"
    "    EventQueryList = { \"select * from XPWMIC_PlainHappening\", \"select * from XPWMIC_SharedHappening\" };\r\n"
    "};\r\n";

static void RemoveNamespace(BOOL isChecked)
{
    WBEM_SERVICES *root;
    BSTR path = SysAllocString(L"__Namespace.Name=\"XPWMICTest\"");
    HRESULT result = Connect(L"root", &root);
    if (EXWMI_SUCCEEDED(result)) {
        result = root->Methods->DeleteInstance(root, path, 0, NULL, NULL);
        Release(root);
    }
    SysFreeString(path);
    if (isChecked) Same("the namespace is gone", (DWORD)result, 0);
}

/*---------------------------------------------------------------------------
  The programs.
---------------------------------------------------------------------------*/
typedef struct { HANDLE Process, Ready, Stop; DWORD Id; } PROGRAM;

LPCWSTR EventName(WCHAR *text, LPCWSTR kind, LPCWSTR ticket)
{
    SetText(text, kind);
    Append(text, ticket);
    return text;
}

/* Started, and waited for until it has registered its provider. */
static BOOL Begin(PROGRAM *program, LPCWSTR provider, LPCWSTR how)
{
    static WCHAR line[TEXT_CHARACTERS], text[TEXT_CHARACTERS], ticket[TEXT_CHARACTERS];
    static DWORD ticketNumber;
    DWORD waited, exitCode = 259;                       /* STILL_ACTIVE */
    SetText(ticket, L"");
    AppendNumber(ticket, GetCurrentProcessId());
    Append(ticket, L"-");
    AppendNumber(ticket, ++ticketNumber);
    program->Ready = CreateEventW(NULL, TRUE, FALSE, EventName(text, READY_EVENT, ticket));
    program->Stop = CreateEventW(NULL, TRUE, FALSE, EventName(text, STOP_EVENT, ticket));
    SetText(line, L"/program ");
    Append(line, ticket);
    Append(line, L" ");
    Append(line, provider);
    Append(line, L" ");
    Append(line, how);
    program->Process = StartSelf(line, &program->Id);
    if (program->Process == NULL) return FALSE;
    for (waited = 0; waited < 120000; waited += 50) {
        if (WaitForSingleObject(program->Ready, 50) == WAIT_OBJECT_0_) return TRUE;
        if (GetExitCodeProcess(program->Process, &exitCode) && exitCode != 259) break;
    }
    Info("a program has not registered", exitCode);
    return FALSE;
}

static void Close(PROGRAM *program)
{
    CloseHandle(program->Process);
    CloseHandle(program->Ready);
    CloseHandle(program->Stop);
}

/* The same as a check, with the program's number. */
static BOOL BeginChecked(const char *check, PROGRAM *program, LPCWSTR provider, LPCWSTR how)
{
    BOOL hasBegun = Begin(program, provider, how);
    return Check(hasBegun, check, program->Id);
}

/* It takes its provider back; its exit code. */
static DWORD End(PROGRAM *program)
{
    DWORD exitCode = 259;
    SetEvent(program->Stop);
    WaitForSingleObject(program->Process, 120000);
    GetExitCodeProcess(program->Process, &exitCode);
    Close(program);
    return exitCode;
}

static void Kill(PROGRAM *program)
{
    TerminateProcess(program->Process, 1);
    WaitForSingleObject(program->Process, 30000);
    Close(program);
}

/*---------------------------------------------------------------------------
  Its objects.
---------------------------------------------------------------------------*/
static LPCWSTR PathOf(LPCWSTR className, DWORD program, DWORD number)
{
    static WCHAR path[TEXT_CHARACTERS];
    SetText(path, className);
    if (number < ITEMS_OF_A_PROGRAM) {
        Append(path, L".Number=");
        AppendNumber(path, number);
        Append(path, L",Program=");
    } else {
        Append(path, L".Program=");
    }
    AppendNumber(path, program);
    return path;
}

static HRESULT ResultOfGet(WBEM_SERVICES *services, LPCWSTR path)
{
    WBEM_OBJECT *object = NULL;
    BSTR text = SysAllocString(path);
    HRESULT result = services->Methods->GetObject(services, text, 0, NULL, (PVOID *)&object, NULL);
    SysFreeString(text);
    Release(object);
    return result;
}

static HRESULT Delete(WBEM_SERVICES *services, LPCWSTR path)
{
    BSTR text = SysAllocString(path);
    HRESULT result = services->Methods->DeleteInstance(services, text, 0, NULL, NULL);
    SysFreeString(text);
    return result;
}

/* Windows XP's service may end a query with the RPC error it gets from a program that has
   just been killed; the host here leaves that program out. */
static BOOL IsEndOfAProgram(HRESULT result)
{
    return IS_WINDOWS_XP() && (result == RPC_SERVER_UNAVAILABLE_ || result == RPC_CALL_FAILED_ || result == RPC_CALL_NOT_EXECUTED_);
}

/* How many items a query finds, and how many of them are one program's. */
static DWORD CountItems(WBEM_SERVICES *services, LPCWSTR query, DWORD program, DWORD *itsOwn)
{
    static FOUND found;
    DWORD index, count;
    *itsOwn = 0;
    Find(services, query, &found);
    for (index = 0; index < found.Count; index++) if (NumberIn(found.Object[index], L"Program") == program) (*itsOwn)++;
    count = found.Count;
    if (EXWMI_FAILED(found.Result) && !IsEndOfAProgram(found.Result)) Check(FALSE, "a query for the items", (DWORD)found.Result);
    Forget(&found);
    return count;
}

static DWORD ItemsOf(WBEM_SERVICES *services, DWORD program)
{
    DWORD itsOwn;
    CountItems(services, L"SELECT * FROM " ITEM_CLASS, program, &itsOwn);
    return itsOwn;
}

/* The method of an item; `identity`: whose the call had in the program and whether that may
   act with it, as two digits (IdentityOfCall, xpwmiclassestest_program.c). */
static DWORD CallDouble(WBEM_SERVICES *services, LPCWSTR className, DWORD program, DWORD number, DWORD value, DWORD *identity)
{
    WBEM_OBJECT *input = MethodInputIn(services, className, L"Double"), *output = NULL;
    DWORD result = 0xFFFFFFFFu, called;
    *identity = 0;
    PutNumber(input, L"Value", value);
    called = CallIn(services, PathOf(className, program, number), L"Double", input, &output);
    if (called == 0) result = NumberIn(output, L"Result");
    else Info("the call has failed", called);
    if (output != NULL) *identity = NumberIn(output, L"Identity") * 10 + NumberIn(output, L"MayAct");
    Release(output);
    Release(input);
    return result;
}

static DWORD Double(WBEM_SERVICES *services, DWORD program, DWORD number, DWORD value)
{
    DWORD identity;
    return CallDouble(services, ITEM_CLASS, program, number, value, &identity);
}

/* What a program tells about itself. */
static DWORD ToldBy(WBEM_SERVICES *services, DWORD program, LPCWSTR property)
{
    WBEM_OBJECT *object = GetOne(services, PathOf(PROGRAM_CLASS, program, ITEMS_OF_A_PROGRAM));
    DWORD number = object != NULL ? NumberIn(object, property) : 0xFFFFFFFFu;
    Release(object);
    return number;
}

static void CheckObjects(WBEM_SERVICES *services)
{
    PROGRAM one, other;
    WBEM_OBJECT *item;
    BSTR text;
    DWORD itsOwn;

    g_part = "decoupled objects";
    Same("without a program", CountItems(services, L"SELECT * FROM " ITEM_CLASS, 0, &itsOwn), 0);
    Same("... one of them", (DWORD)ResultOfGet(services, PathOf(ITEM_CLASS, 1, 0)), (DWORD)WBEM_E_NOT_FOUND_);
    if (!BeginChecked("a program registers", &one, ITEMS_PROVIDER, L"")) return;
    Same("its items", CountItems(services, L"SELECT * FROM " ITEM_CLASS, one.Id, &itsOwn), ITEMS_OF_A_PROGRAM);
    Same("... are its own", itsOwn, ITEMS_OF_A_PROGRAM);
    Same("a part of them", CountItems(services, L"SELECT * FROM " ITEM_CLASS L" WHERE Number > 0", one.Id, &itsOwn), ITEMS_OF_A_PROGRAM - 1);
    item = GetOne(services, PathOf(ITEM_CLASS, one.Id, 1));
    text = TextOf(item, L"Text");
    SameText("one of them", text, L"item 1");
    SysFreeString(text);
    if (item != NULL) {
        PutText(item, L"Text", L"changed");
        Same("it is changed", (DWORD)services->Methods->PutInstance(services, item, 0, NULL, NULL), 0);
        Release(item);
        item = GetOne(services, PathOf(ITEM_CLASS, one.Id, 1));
        text = TextOf(item, L"Text");
        SameText("... and stays so", text, L"changed");
        SysFreeString(text);
        PutText(item, L"Text", L"");
        /* Windows XP's service keeps the program's answer to itself */
        Same("a value it does not take", (DWORD)services->Methods->PutInstance(services, item, 0, NULL, NULL),
             (DWORD)(IS_WINDOWS_XP() ? WBEM_E_NOT_FOUND_ : WBEM_E_INVALID_PARAMETER_));
        Release(item);
    }
    Same("its method", Double(services, one.Id, 1, 21), 43);
    Same("... of an item there is not", (DWORD)ResultOfGet(services, PathOf(ITEM_CLASS, one.Id + 1, 1)), (DWORD)WBEM_E_NOT_FOUND_);
    item = GetOne(services, PathOf(PROGRAM_CLASS, one.Id, ITEMS_OF_A_PROGRAM));
    text = TextOf(item, L"Namespace");
    Check(Contains(text, L"XPWMICTest"), "the namespace it was told", 0);
    InfoText("the namespace", text);
    SysFreeString(text);
    Check(NumberIn(item, L"Requests") >= 9, "what it has been asked", NumberIn(item, L"Requests"));
    Same("requests without a good context", NumberIn(item, L"OddContexts"), 0);
    Release(item);

    g_part = "decoupled programs";
    if (BeginChecked("a second one, with windows", &other, ITEMS_PROVIDER, L"window")) {
        Same("the items of both", CountItems(services, L"SELECT * FROM " ITEM_CLASS, other.Id, &itsOwn), 2 * ITEMS_OF_A_PROGRAM);
        Same("... the second's", itsOwn, ITEMS_OF_A_PROGRAM);
        Same("an item of the second", (DWORD)ResultOfGet(services, PathOf(ITEM_CLASS, other.Id, 2)), 0);
        Same("one of the first", (DWORD)ResultOfGet(services, PathOf(ITEM_CLASS, one.Id, 2)), 0);
        Same("the second's method", Double(services, other.Id, 2, 100), 202);
        Same("the first's", Double(services, one.Id, 0, 100), 200);
        Same("the thread with the windows is asked, no other", ToldBy(services, other.Id, L"InOtherThreads"), 0);
        Same("an item of the second is deleted", (DWORD)Delete(services, PathOf(ITEM_CLASS, other.Id, 0)), 0);
        Same("... only once", (DWORD)Delete(services, PathOf(ITEM_CLASS, other.Id, 0)), (DWORD)WBEM_E_NOT_FOUND_);
        Same("what is left of them", ItemsOf(services, other.Id), ITEMS_OF_A_PROGRAM - 1);
        Same("the first takes its provider back", End(&one), 0);
        Same("only the second's are left", CountItems(services, L"SELECT * FROM " ITEM_CLASS, other.Id, &itsOwn), ITEMS_OF_A_PROGRAM - 1);
        Kill(&other);
        Same("the second is killed", CountItems(services, L"SELECT * FROM " ITEM_CLASS, 0, &itsOwn), 0);
    } else {
        Kill(&one);
    }
    /* a program may let the registrar go: its provider stays as long as it runs itself */
    if (BeginChecked("a program lets its registrar go", &one, ITEMS_PROVIDER, L"leave")) {
        Same("its items", ItemsOf(services, one.Id), ITEMS_OF_A_PROGRAM);
        Same("its method", Double(services, one.Id, 2, 7), 16);
        Same("it ends", End(&one), 0);
        Same("no items", CountItems(services, L"SELECT * FROM " ITEM_CLASS, 0, &itsOwn), 0);
    }
}

/*---------------------------------------------------------------------------
  Its events.
---------------------------------------------------------------------------*/
#define COMING_PROGRAMS     10                  /* CheckComingAndGoing */
#define PROGRAMS_AT_MOST    (COMING_PROGRAMS + 2)
typedef struct {
    LPCWSTR       Query;
    HANDLE        Thread, Listening;
    BOOL volatile IsOver;
    HRESULT       Result;
    struct { DWORD Id; LONG volatile Odd, Even; } Program[PROGRAMS_AT_MOST];
} LISTENER;

static void NoteEvent(LISTENER *listener, WBEM_OBJECT *event)
{
    DWORD program = NumberIn(event, L"Program"), number = NumberIn(event, L"Number"), index;
    for (index = 0; index < PROGRAMS_AT_MOST; index++) {
        if (listener->Program[index].Id != program && listener->Program[index].Id != 0) continue;
        listener->Program[index].Id = program;
        InterlockedIncrement((number & 1) != 0 ? &listener->Program[index].Odd : &listener->Program[index].Even);
        return;
    }
}

static DWORD WINAPI ListenThread(PVOID parameter)
{
    LISTENER *listener = (LISTENER *)parameter;
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(listener->Query);
    WBEM_ENUMERATOR *events = NULL;
    WBEM_SERVICES *services = NULL;
    CoInitializeEx(NULL, 0);
    listener->Result = Connect(TEST_NAMESPACE, &services);
    if (EXWMI_SUCCEEDED(listener->Result))
        listener->Result = services->Methods->ExecNotificationQuery(services, language, query,
                                                                    WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_, NULL, (PVOID *)&events);
    SetEvent(listener->Listening);
    while (EXWMI_SUCCEEDED(listener->Result) && !listener->IsOver) {
        WBEM_OBJECT *event = NULL;
        ULONG returned = 0;
        HRESULT result = events->Methods->Next(events, 100, 1, &event, &returned);
        if (EXWMI_FAILED(result)) listener->Result = result;
        else if (returned == 1) {
            NoteEvent(listener, event);
            Release(event);
        }
    }
    Release(events);
    Release(services);
    SysFreeString(query);
    SysFreeString(language);
    CoUninitialize();
    return 0;
}

static void Listen(LISTENER *listener, LPCWSTR query)
{
    memset(listener, 0, sizeof(*listener));
    listener->Query = query;
    listener->Listening = CreateEventW(NULL, TRUE, FALSE, NULL);
    listener->Thread = CreateThread(NULL, 0, ListenThread, listener, 0, NULL);
    WaitForSingleObject(listener->Listening, 60000);
}

static HRESULT StopListening(LISTENER *listener)
{
    listener->IsOver = TRUE;
    WaitForSingleObject(listener->Thread, 60000);
    CloseHandle(listener->Thread);
    CloseHandle(listener->Listening);
    return listener->Result;
}

static DWORD EventsFrom(const LISTENER *listener, DWORD program)
{
    DWORD index;
    for (index = 0; index < PROGRAMS_AT_MOST; index++)
        if (listener->Program[index].Id == program) return (DWORD)(listener->Program[index].Odd + listener->Program[index].Even);
    return 0;
}

/* Until `count` more events of the program have come, 20 seconds at most. */
static BOOL HearMore(const LISTENER *listener, DWORD program, DWORD count)
{
    DWORD before = EventsFrom(listener, program), waited;
    for (waited = 0; waited < 20000; waited += 50) {
        if (EventsFrom(listener, program) >= before + count) return TRUE;
        Sleep(50);
    }
    return FALSE;
}

static BOOL HearMoreChecked(const char *check, const LISTENER *listener, DWORD program, DWORD count)
{
    BOOL hasHeard = HearMore(listener, program, count);
    return Check(hasHeard, check, EventsFrom(listener, program));
}

/* The queries the program knows, waited for: it is told of the end of one a little later. */
static DWORD QueriesOf(WBEM_SERVICES *services, DWORD program, DWORD expected)
{
    DWORD waited, queries = 0;
    for (waited = 0; waited < 40000; waited += 200) {
        queries = ToldBy(services, program, L"Queries");
        if (queries == expected) break;
        Sleep(200);
    }
    return queries;
}

/* A program with events only; `how`: its switches. */
static void CheckBasicProgram(LPCWSTR how)
{
    static LISTENER listener;
    PROGRAM program;
    DWORD index;
    g_part = "decoupled basic";
    InfoText("the program's switches", how);
    if (!BeginChecked("a program with events only", &program, BASIC_PROVIDER, how)) return;
    Listen(&listener, L"SELECT * FROM " BASIC_CLASS);
    HearMoreChecked("its events", &listener, program.Id, 8);
    for (index = 0; index < PROGRAMS_AT_MOST && listener.Program[index].Id != program.Id; index++) { }
    if (index < PROGRAMS_AT_MOST) {
        Check(listener.Program[index].Odd >= 2, "through a part of its sink", (DWORD)listener.Program[index].Odd);
        Check(listener.Program[index].Even >= 2, "through the whole", (DWORD)listener.Program[index].Even);
    }
    Same("its own checks", End(&program), 0);
    Same("the listener goes", (DWORD)StopListening(&listener), 0);
}

static void CheckProgramsEvents(WBEM_SERVICES *services)
{
    static LISTENER first, second;
    PROGRAM one, other;
    DWORD before;

    g_part = "decoupled events";
    Listen(&first, L"SELECT * FROM " HAPPENING_CLASS);
    if (!BeginChecked("somebody listens, a program comes", &one, ITEMS_PROVIDER, L"")) {
        StopListening(&first);
        return;
    }
    HearMoreChecked("its events", &first, one.Id, 5);
    Same("the queries it knows", QueriesOf(services, one.Id, 1), 1);
    if (!BeginChecked("another program", &other, ITEMS_PROVIDER, L"window")) {
        StopListening(&first);
        Kill(&one);
        return;
    }
    HearMoreChecked("its events", &first, other.Id, 5);
    HearMoreChecked("those of the first go on", &first, one.Id, 5);
    Listen(&second, L"SELECT * FROM " HAPPENING_CLASS L" WHERE Number >= 0");
    HearMoreChecked("a second listener hears the first", &second, one.Id, 5);
    HearMoreChecked("... and the other", &second, other.Id, 5);
    Same("the queries the first knows", QueriesOf(services, one.Id, 2), 2);
    Same("the queries the other knows", QueriesOf(services, other.Id, 2), 2);
    Same("the second listener goes", (DWORD)StopListening(&second), 0);
    Same("one query is left", QueriesOf(services, one.Id, 1), 1);
    Kill(&other);
    HearMoreChecked("the other is killed, the first goes on", &first, one.Id, 5);
    Same("the listener goes", (DWORD)StopListening(&first), 0);
    if (IS_WINDOWS_XP()) {                                      /* there a program is not told that nobody listens any more */
        Info("queries left", QueriesOf(services, one.Id, 0));
    } else {
        Same("no query is left", QueriesOf(services, one.Id, 0), 0);
        before = ToldBy(services, one.Id, L"Events");
        Sleep(1000);
        Same("no more events", ToldBy(services, one.Id, L"Events"), before);
    }
    Listen(&first, L"SELECT * FROM " HAPPENING_CLASS);
    HearMoreChecked("somebody listens again", &first, one.Id, 5);
    Same("the program takes its provider back", End(&one), 0);
    before = EventsFrom(&first, one.Id);
    if (BeginChecked("a new program", &one, ITEMS_PROVIDER, L"")) {
        HearMoreChecked("its events", &first, one.Id, 5);
        Same("it takes its provider back", End(&one), 0);
    }
    Same("the listener goes", (DWORD)StopListening(&first), 0);
}

/* Classes of the namespace change all the time: the event system holds the events back while it builds
   itself anew, and then all of them come (modules/exwmiprv/exwmiprv_filterproxy.c). */
#define STREAMING_PROGRAMS  3
#define STREAMING_MS        40000u
#define ON_THEIR_WAY        3                   /* events given and not yet heard of, or the other way round, when both are asked for */
static void CheckProgramsWhileClassesChange(WBEM_SERVICES *services)
{
    static LISTENER listener;
    static CLASS_CHANGER changer;
    PROGRAM programs[STREAMING_PROGRAMS];
    DWORD index, lost, missing[STREAMING_PROGRAMS];
    g_part = "decoupled, classes changing";
    for (index = 0; index < STREAMING_PROGRAMS; index++)
        if (!BeginChecked("a program", &programs[index], ITEMS_PROVIDER, (index & 1) != 0 ? L"window" : L"")) return;
    Listen(&listener, L"SELECT * FROM " HAPPENING_CLASS);
    for (index = 0; index < STREAMING_PROGRAMS; index++) {
        HearMoreChecked("its events", &listener, programs[index].Id, 5);
        missing[index] = ToldBy(services, programs[index].Id, L"Events") - EventsFrom(&listener, programs[index].Id);
    }
    BeginClassChanges(&changer, TEST_NAMESPACE);
    Sleep(STREAMING_MS);
    EndClassChanges(&changer);
    for (index = 0; index < STREAMING_PROGRAMS; index++) {
        HearMoreChecked("its events go on", &listener, programs[index].Id, 5);
        lost = ToldBy(services, programs[index].Id, L"Events") - EventsFrom(&listener, programs[index].Id) - missing[index];
        Info("events of the program heard", EventsFrom(&listener, programs[index].Id));
        if (IS_WINDOWS_XP()) Info("lost", lost);
        else Check((LONG)lost <= ON_THEIR_WAY, "lost", lost);
    }
    Same("the listener goes", (DWORD)StopListening(&listener), 0);
    for (index = 0; index < STREAMING_PROGRAMS; index++) Same("it takes its provider back", End(&programs[index]), 0);
}

/*---------------------------------------------------------------------------
  What Register says to a program it does not serve.
---------------------------------------------------------------------------*/
static HRESULT TryToRegister(REGISTRAR *registrar, LPCWSTR scope, LPCWSTR registration, COM_UNKNOWN *provider)
{
    return registrar->Methods->Register(registrar, 0, NULL, NULL, NULL, scope, registration, provider);
}

static void CheckRegistrar(void)
{
    static const EXWMI_GUID registrarClass = CLSID_REGISTRAR, registrarInterface = IID_REGISTRAR;
    static const EXWMI_GUID basicClass = CLSID_BASIC_PROVIDER, basicInterface = IID_BASIC_PROVIDER;
    COM_UNKNOWN *provider = MakeProgramsProvider(), *another = MakeProgramsProvider(), *none = NULL;
    REGISTRAR *registrar, *basic;
    WBEM_OBJECT_SINK *sink = NULL;
    WBEM_SERVICES *services = NULL;
    HRESULT result;

    g_part = "decoupled registrar";
    if (!Same("its class", (DWORD)CoCreateInstance(&registrarClass, NULL, CLSCTX_INPROC_SERVER_, &registrarInterface, (PVOID *)&registrar), 0))
        return;
    Same("no other interface", (DWORD)registrar->Methods->QueryInterface(registrar, &basicInterface, (PVOID *)&none), (DWORD)E_NOINTERFACE_);
    Same("no namespace", (DWORD)TryToRegister(registrar, NULL, ITEMS_PROVIDER, provider), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("no name", (DWORD)TryToRegister(registrar, TEST_NAMESPACE, NULL, provider), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("no provider", (DWORD)TryToRegister(registrar, TEST_NAMESPACE, ITEMS_PROVIDER, NULL), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("nothing to take back", (DWORD)registrar->Methods->UnRegister(registrar), (DWORD)WBEM_E_NOT_REGISTERED_);
    Same("a namespace there is not", (DWORD)TryToRegister(registrar, L"root\\XPWMICNothing", ITEMS_PROVIDER, provider), (DWORD)WBEM_E_INVALID_NAMESPACE_);
    Same("a name nobody knows", (DWORD)TryToRegister(registrar, TEST_NAMESPACE, L"XPWMICNothing", provider), (DWORD)WBEM_E_PROVIDER_NOT_FOUND_);
    /* Windows XP's service forgets this answer when nobody has registered for the name so far */
    result = TryToRegister(registrar, TEST_NAMESPACE, ITEMS_PROVIDER, (COM_UNKNOWN *)registrar);
    if (IS_WINDOWS_XP() && result == S_OK_) registrar->Methods->UnRegister(registrar);
    else Same("an object that is no provider", (DWORD)result, WBEM_E_PROVIDER_LOAD_FAILURE_);
    /* the test itself as the program, twice */
    Same("this program registers", (DWORD)TryToRegister(registrar, TEST_NAMESPACE, ITEMS_PROVIDER, provider), 0);
    Same("... once only", (DWORD)TryToRegister(registrar, TEST_NAMESPACE, ITEMS_PROVIDER, provider), (DWORD)WBEM_E_ALREADY_REGISTERED_);
    if (EXWMI_SUCCEEDED(Connect(TEST_NAMESPACE, &services))) Same("its own items", ItemsOf(services, GetCurrentProcessId()), ITEMS_OF_A_PROGRAM);
    Same("taken back", (DWORD)registrar->Methods->UnRegister(registrar), 0);
    if (services != NULL) Same("no items", ItemsOf(services, GetCurrentProcessId()), 0);
    Same("the namespace's whole path", (DWORD)TryToRegister(registrar, L"\\\\.\\" TEST_NAMESPACE, ITEMS_PROVIDER, another), 0);
    if (services != NULL) Same("its items again", ItemsOf(services, GetCurrentProcessId()), ITEMS_OF_A_PROGRAM);
    Same("taken back again", (DWORD)registrar->Methods->UnRegister(registrar), 0);
    registrar->Methods->Release(registrar);
    Release(services);

    if (!Same("the one for events", (DWORD)CoCreateInstance(&basicClass, NULL, CLSCTX_INPROC_SERVER_, &basicInterface, (PVOID *)&basic), 0)) return;
    Same("is a registrar, too", (DWORD)basic->Methods->QueryInterface(basic, &registrarInterface, (PVOID *)&none), 0);
    Release(none);
    Same("no sink yet", (DWORD)basic->Methods->GetSink(basic, 0, NULL, &sink), (DWORD)WBEM_E_NOT_REGISTERED_);
    Same("no connection yet", (DWORD)basic->Methods->GetService(basic, 0, NULL, &services), (DWORD)WBEM_E_NOT_REGISTERED_);
    Same("nothing to take back", (DWORD)basic->Methods->UnRegister(basic), (DWORD)WBEM_E_NOT_REGISTERED_);
    Same("a name nobody knows", (DWORD)TryToRegister(basic, TEST_NAMESPACE, L"XPWMICNothing", NULL), (DWORD)WBEM_E_PROVIDER_NOT_FOUND_);
    Same("this program's events", (DWORD)TryToRegister(basic, TEST_NAMESPACE, BASIC_PROVIDER, NULL), 0);
    Same("... once only", (DWORD)TryToRegister(basic, TEST_NAMESPACE, BASIC_PROVIDER, NULL), (DWORD)WBEM_E_FAILED_);
    Same("taken back", (DWORD)basic->Methods->UnRegister(basic), 0);
    Release(basic);
    Release(another);
    Release(provider);
}

/*---------------------------------------------------------------------------
  Classes of events that a program with a provider of its own makes: through the class
  compiler, and itself from a class it asks for. What is stored has to be what it has written;
  on Windows XP the two properties of __Event are there, too.
---------------------------------------------------------------------------*/
#define CIM_UINT32_             19
#define WBEM_FLAG_UPDATE_SAFE_MODE_ 0x20
#define OF_EVERY_EVENT          (IS_WINDOWS_XP() ? 2u : 0u)
static const char kLaterClasses[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\XPWMICTest\")\r\n"
    "[Description(\"later\")] class XPWMIC_Later : __ExtrinsicEvent\r\n"
    "{\r\n"
    "    [Description(\"which one\")] uint32 Number = 7;\r\n"
    "    string Texts[] = { \"one\", \"two\" };\r\n"
    "    [static] uint32 Repeat([in] uint32 Times);\r\n"
    "};\r\n"
    "class XPWMIC_LaterStill : XPWMIC_Later { uint32 Number = 8; string More; };\r\n";

/* As the service has stored it: a query's answer is never changed on its way. */
static void CheckStoredClass(WBEM_SERVICES *services, LPCWSTR query, DWORD properties, DWORD number)
{
    WBEM_OBJECT *stored = FindOne(services, query);
    if (!Check(stored != NULL, "the class is stored", 0)) return;
    Same("... its properties", NumberIn(stored, L"__PROPERTY_COUNT"), properties + OF_EVERY_EVENT);
    Same("... its number", NumberIn(stored, L"Number"), number);
    Check(HasProperty(stored, L"SECURITY_DESCRIPTOR") == IS_WINDOWS_XP(), "... and nothing else", 0);
    Release(stored);
}

static HRESULT PutProperty(WBEM_OBJECT *class, LPCWSTR name, DWORD number)
{
    WMI_VALUE value = { VT_I4_, { 0, 0, 0 }, { 0 } };
    value.Number = (LONG)number;
    return class->Methods->Put(class, name, 0, &value, CIM_UINT32_);
}

static void CheckMadeClasses(WBEM_SERVICES *services)
{
    WBEM_OBJECT *above, *made = NULL;
    g_part = "decoupled, classes of events";
    if (CompileText(kLaterClasses, "two classes of events")) {
        CheckStoredClass(services, L"SELECT * FROM meta_class WHERE __CLASS='XPWMIC_Later'", 2, 7);
        CheckStoredClass(services, L"SELECT * FROM meta_class WHERE __CLASS='XPWMIC_LaterStill'", 3, 8);
        made = GetOne(services, L"XPWMIC_Later");
        if (Check(made != NULL, "one of them asked for", 0)) {
            Check(HasProperty(made, L"SECURITY_DESCRIPTOR"), "... with what Windows XP's events have", 0);
            Check(HasProperty(made, L"Texts") && HasMethod(made, L"Repeat"), "... and its own", 0);
            Same("... changed", (DWORD)PutProperty(made, L"Later", 9), 0);
            Same("... and written back", (DWORD)services->Methods->PutClass(services, made, WBEM_FLAG_UPDATE_SAFE_MODE_, NULL, NULL), 0);
            CheckStoredClass(services, L"SELECT * FROM meta_class WHERE __CLASS='XPWMIC_Later'", 3, 7);
            CheckStoredClass(services, L"SELECT * FROM meta_class WHERE __CLASS='XPWMIC_LaterStill'", 4, 8);
        }
        Release(made);
    }
    above = GetOne(services, L"__ExtrinsicEvent");
    made = NULL;
    if (Check(above != NULL && EXWMI_SUCCEEDED(above->Methods->SpawnDerivedClass(above, 0, &made)), "a class from the one of all", 0)) {
        PutText(made, L"__CLASS", L"XPWMIC_Made");
        PutProperty(made, L"Number", 11);
        Same("... written", (DWORD)services->Methods->PutClass(services, made, 0, NULL, NULL), 0);
        CheckStoredClass(services, L"SELECT * FROM meta_class WHERE __CLASS='XPWMIC_Made'", 1, 11);
        Release(made);
    }
    Release(above);
}

/* "/ask PROVIDER PROGRAM": another user's question to the program, or his wish to listen to
   its events. */
DWORD RunAsRequester(LPCWSTR line)
{
    WBEM_SERVICES *services = NULL;
    BOOL isActing = Contains(line, ACTING_PROVIDER);
    DWORD identity = 0;
    LPCWSTR program = line;
    while (*program != 0 && *program != ' ') program++;
    while (*program == ' ') program++;
    CoInitializeEx(NULL, 0);
    g_part = "decoupled another user";
    if (!Same("the namespace", (DWORD)Connect(TEST_NAMESPACE, &services), 0)) services = NULL;
    else if (Contains(line, GUARDING_PROVIDER)) identity = ListenAsAnother(services, line);
    else CallDouble(services, isActing ? ACTING_CLASS : ITEM_CLASS, NumberOf(program), 1, 1, &identity);
    Release(services);
    CoUninitialize();
    return identity;
}

/* A program learns who asks it, and may act for him only when the registration of the
   provider says so. */
static void CheckIdentity(WBEM_SERVICES *services, LPCWSTR provider, LPCWSTR className, DWORD mayAct)
{
    static WCHAR line[TEXT_CHARACTERS];
    PROGRAM program;
    DWORD identity, exitCode = 0;
    g_part = "decoupled identity";
    InfoText("the registration", provider);
    if (!BeginChecked("a program registers", &program, provider, L"")) return;
    Same("a call", CallDouble(services, className, program.Id, 1, 1, &identity), 3);
    Same("its own user's", identity, 10 + mayAct);
    SetText(line, L"/ask ");
    Append(line, provider);
    Append(line, L" ");
    AppendNumber(line, program.Id);
    if (RunAsNewUser(line, &exitCode)) Same("another user's", exitCode, 20 + mayAct);
    Same("the program takes its provider back", End(&program), 0);
}

/* Who may register it: the one the registration names, administrators without. */
static void CheckWhoMay(void)
{
    DWORD exitCode = 259;
    g_part = "decoupled access";
    if (RunAsNewUser(L"/program 0 " ITEMS_PROVIDER L" once", &exitCode)) Same("an ordinary user may not", exitCode, (DWORD)WBEM_E_ACCESS_DENIED_);
    if (RunAsNewUser(L"/program 0 " EVERYBODYS_PROVIDER L" once", &exitCode)) Same("he may what is for everybody", exitCode, 0);
}

/*---------------------------------------------------------------------------
  Programs come and go while others ask.
---------------------------------------------------------------------------*/
#define ASKING_THREADS  4
static struct { BOOL volatile IsOver; LONG volatile Questions, Wrong; HRESULT volatile LastWrong; } g_asking;

static DWORD WINAPI AskAlways(PVOID parameter)
{
    static FOUND foundBy[ASKING_THREADS];
    FOUND *found = &foundBy[(DWORD)(ULONG_PTR)parameter];
    WBEM_SERVICES *services = NULL;
    CoInitializeEx(NULL, 0);
    if (EXWMI_FAILED(Connect(TEST_NAMESPACE, &services))) InterlockedIncrement(&g_asking.Wrong);
    while (services != NULL && !g_asking.IsOver) {
        BOOL isWrong;
        DWORD index, other;
        Find(services, L"SELECT * FROM " ITEM_CLASS, found);
        isWrong = EXWMI_FAILED(found->Result) && !IsEndOfAProgram(found->Result);
        /* no item twice */
        for (index = 0; index < found->Count && !isWrong; index++)
            for (other = index + 1; other < found->Count && !isWrong; other++)
                isWrong = NumberIn(found->Object[index], L"Program") == NumberIn(found->Object[other], L"Program") &&
                          NumberIn(found->Object[index], L"Number") == NumberIn(found->Object[other], L"Number");
        InterlockedIncrement(&g_asking.Questions);
        if (isWrong) {
            InterlockedIncrement(&g_asking.Wrong);
            g_asking.LastWrong = found->Result;
        }
        Forget(found);
    }
    Release(services);
    CoUninitialize();
    return 0;
}

static void CheckComingAndGoing(WBEM_SERVICES *services)
{
    static LISTENER listener;
    HANDLE threads[ASKING_THREADS];
    PROGRAM stays, comes;
    DWORD index, wrong = 0, itsOwn;

    g_part = "decoupled coming and going";
    memset(&g_asking, 0, sizeof(g_asking));
    if (!BeginChecked("a program that stays", &stays, ITEMS_PROVIDER, L"")) return;
    Listen(&listener, L"SELECT * FROM " HAPPENING_CLASS);
    for (index = 0; index < ASKING_THREADS; index++) threads[index] = CreateThread(NULL, 0, AskAlways, (PVOID)(ULONG_PTR)index, 0, NULL);
    for (index = 0; index < COMING_PROGRAMS; index++) {
        if (!Begin(&comes, ITEMS_PROVIDER, (index & 1) != 0 ? L"window" : L"")) {
            wrong++;
            break;
        }
        if (ItemsOf(services, comes.Id) != ITEMS_OF_A_PROGRAM) wrong++;
        if (!HearMore(&listener, comes.Id, 2)) wrong++;
        if (index % 3 == 2) Kill(&comes);
        else if (End(&comes) != 0) wrong++;
    }
    if (IS_WINDOWS_XP()) Info("programs that came and went wrongly", wrong);
    else Same("programs that came and went", wrong, 0);
    HearMoreChecked("the events of the first", &listener, stays.Id, 5);
    g_asking.IsOver = TRUE;
    for (index = 0; index < ASKING_THREADS; index++) {
        WaitForSingleObject(threads[index], 60000);
        CloseHandle(threads[index]);
    }
    Check(g_asking.Questions != 0, "questions meanwhile", (DWORD)g_asking.Questions);
    /* Windows XP's service does not always keep up: errors for somebody else, an object found
       twice, a program without its events */
    if (IS_WINDOWS_XP()) Info("wrong answers", (DWORD)g_asking.Wrong);
    else if (!Same("wrong answers", (DWORD)g_asking.Wrong, 0)) Info("the last one", (DWORD)g_asking.LastWrong);
    Same("the listener goes", (DWORD)StopListening(&listener), 0);
    Same("the items at the end", CountItems(services, L"SELECT * FROM " ITEM_CLASS, stays.Id, &itsOwn), ITEMS_OF_A_PROGRAM);
    Same("the first takes its provider back", End(&stays), 0);
}

/* What is left in the host of programs that are gone. An event that Windows 2000's RPC
   makes for the connection to each stays for two or three minutes more. */
#define FORMER_PROGRAMS     30
#define FIRST_PROGRAMS      5                   /* until these have come and gone, the host is still growing */
#define EVENTS_OF_THE_REST  (FORMER_PROGRAMS - FIRST_PROGRAMS)
#define HANDLES_TO_AND_FRO  12
static void CheckWhatIsLeft(WBEM_SERVICES *services)
{
    static const LPCWSTR hostsProcess = L"Name='ExWmiPrv.exe'";
    HELD before = { 0, 0 }, after;
    PROGRAM program;
    DWORD index, wrong = 0;
    g_part = "decoupled leftovers";
    if (IS_WINDOWS_XP()) return;                /* there the service itself has them, with everything else */
    for (index = 0; index < FORMER_PROGRAMS; index++) {
        if (!Begin(&program, ITEMS_PROVIDER, L"")) break;
        if (ItemsOf(services, program.Id) != ITEMS_OF_A_PROGRAM) wrong++;
        if (index % 3 == 2) Kill(&program);
        else if (End(&program) != 0) wrong++;
        if (index % 5 == 4) {
            after = HeldBy(hostsProcess);
            Info("the host's handles", after.Handles);
            Info("... and kilobytes", after.Kilobytes);
            if (index == FIRST_PROGRAMS - 1) before = after;
        }
    }
    Same("programs", index, FORMER_PROGRAMS);
    Same("wrong ones", wrong, 0);
    Check(after.Handles <= before.Handles + EVENTS_OF_THE_REST + HANDLES_TO_AND_FRO, "the host's handles after them", after.Handles);
    Check(after.Kilobytes <= before.Kilobytes + 512, "... and kilobytes", after.Kilobytes);
}

/* The provider host is ended, as an error of a provider would end it, while somebody
   listens: he goes on getting the program's events, and the program knows of him once. */
static void CheckEndOfHost(WBEM_SERVICES *services)
{
    static LISTENER listener;
    PROGRAM program;
    g_part = "decoupled, the host ended";
    if (IS_WINDOWS_XP()) return;                /* there the service itself has the programs' providers */
    AllowPrivilege(L"SeDebugPrivilege");
    Listen(&listener, L"SELECT * FROM " HAPPENING_CLASS);
    if (!BeginChecked("a program", &program, ITEMS_PROVIDER, L"")) return;
    HearMoreChecked("its events", &listener, program.Id, 5);
    Check(LookAtHosts(TRUE).Processes != 0, "the host is ended", 0);
    Same("its items", ItemsOf(services, program.Id), ITEMS_OF_A_PROGRAM);
    HearMoreChecked("its events go on", &listener, program.Id, 10);
    Same("the queries it knows", QueriesOf(services, program.Id, 1), 1);
    Same("the listener goes", (DWORD)StopListening(&listener), 0);
    Same("no query is left", QueriesOf(services, program.Id, 0), 0);
    Same("the program takes its provider back", End(&program), 0);
}

/* The WMI service ends and starts again while programs have their providers: they do
   nothing for it, and are there again. `connection`: replaced by a new one. */
static void CheckRestartedService(WBEM_SERVICES **connection)
{
    static LISTENER listener, basicListener;
    WBEM_SERVICES *services = NULL;
    PROGRAM program, basic;
    DWORD given, heard;
    g_part = "decoupled, the WMI service restarted";
    Listen(&listener, L"SELECT * FROM " HAPPENING_CLASS);
    if (!BeginChecked("a program", &program, ITEMS_PROVIDER, L"") ||
        !BeginChecked("one with events only", &basic, BASIC_PROVIDER, L"basic")) return;
    Listen(&basicListener, L"SELECT * FROM " BASIC_CLASS);
    HearMoreChecked("the events of the other", &basicListener, basic.Id, 5);
    Same("its items", ItemsOf(*connection, program.Id), ITEMS_OF_A_PROGRAM);
    Same("the queries it knows", QueriesOf(*connection, program.Id, 1), 1);
    HearMoreChecked("its events", &listener, program.Id, 5);
    if (RestartWmi() && Same("a new connection", (DWORD)Connect(TEST_NAMESPACE, &services), 0)) {
        Info("the listener's end", (DWORD)StopListening(&listener));
        Info("the other listener's end", (DWORD)StopListening(&basicListener));
        Same("its items again", ItemsOf(services, program.Id), ITEMS_OF_A_PROGRAM);
        Same("nobody listens: the queries it knows", QueriesOf(services, program.Id, 0), 0);
        given = ToldBy(services, program.Id, L"Events");
        Listen(&listener, L"SELECT * FROM " HAPPENING_CLASS);
        HearMoreChecked("its events", &listener, program.Id, 20);
        Same("the listener goes", (DWORD)StopListening(&listener), 0);
        heard = EventsFrom(&listener, program.Id);
        given = ToldBy(services, program.Id, L"Events") - given;
        Info("events given", given);
        Check(heard <= given, "none comes twice", heard);
        Listen(&basicListener, L"SELECT * FROM " BASIC_CLASS);
        HearMoreChecked("the events of the other again", &basicListener, basic.Id, 20);
        Release(*connection);
        *connection = services;
    }
    Same("the other's own checks", End(&basic), 0);
    Same("its listener goes", (DWORD)StopListening(&basicListener), 0);
    Same("the program takes its provider back", End(&program), 0);
}

/* The service lets go of an event provider when nobody has listened to it for some time, and
   on Windows 2000 its host ends then, too. The program does not learn of it: what it goes on
   telling is for nobody, and a success. The next listener hears it again. */
static void CheckForgottenProgram(WBEM_SERVICES **connection)
{
    static LISTENER listener;
    BSTR usualTime = NULL;
    PROGRAM program;
    g_part = "decoupled, forgotten for a while";
    if (RestartWmiWith(PROVIDER_LET_GO_AFTER, &usualTime) && BeginChecked("a program", &program, BASIC_PROVIDER, L"basic strict")) {
        Listen(&listener, L"SELECT * FROM " BASIC_CLASS);
        HearMoreChecked("its events", &listener, program.Id, 5);
        Same("the listener goes", (DWORD)StopListening(&listener), 0);
        Sleep(PROVIDER_IS_LET_GO_MS);
        if (!IS_WINDOWS_XP()) {
            AllowPrivilege(L"SeDebugPrivilege");
            Check(LookAtHosts(TRUE).Processes != 0, "the host is ended", 0);
            Sleep(PROVIDER_IS_LET_GO_MS);
        }
        Listen(&listener, L"SELECT * FROM " BASIC_CLASS);
        HearMoreChecked("its events again", &listener, program.Id, 5);
        Same("its own checks", End(&program), 0);
        Same("the other listener goes", (DWORD)StopListening(&listener), 0);
    }
    if (usualTime != NULL && RestartWmiWith(usualTime, NULL)) {
        Release(*connection);
        *connection = NULL;
        Same("a new connection", (DWORD)Connect(TEST_NAMESPACE, connection), 0);
    }
    SysFreeString(usualTime);
}

/* "/decoupled WORD": only the step with this name; without a word all of them. */
static BOOL IsWanted(LPCWSTR step)
{
    LPCWSTR word = SwitchValue(L"/decoupled");
    return word == NULL || word[0] == 0 || word[0] == '/' || Contains(word, step);
}

void CheckDecoupled(void)
{
    WBEM_SERVICES *services = NULL;
    g_part = "decoupled";
    RemoveNamespace(FALSE);                                     /* what a run before this one may have left */
    if (CompileText(kClasses, "the test's classes") && Same("their namespace", (DWORD)Connect(TEST_NAMESPACE, &services), 0)) {
        if (IsWanted(L"registrar")) {
            CheckRegistrar();
            CheckMadeClasses(services);                         /* the program now is one with a provider */
        }
        if (IsWanted(L"objects")) CheckObjects(services);
        if (IsWanted(L"events")) CheckProgramsEvents(services);
        if (IsWanted(L"changing")) CheckProgramsWhileClassesChange(services);
        if (IsWanted(L"basic")) CheckBasicProgram(L"basic");
        if (IsWanted(L"basic")) CheckBasicProgram(L"basic leave");
        if (IsWanted(L"security")) CheckSinkSecurity(services);
        if (IsWanted(L"guard")) CheckGuard(services);
        if (IsWanted(L"identity")) CheckIdentity(services, ITEMS_PROVIDER, ITEM_CLASS, 0);
        if (IsWanted(L"identity")) CheckIdentity(services, ACTING_PROVIDER, ACTING_CLASS, 1);
        if (IsWanted(L"access")) CheckWhoMay();
        if (IsWanted(L"host")) CheckEndOfHost(services);
        if (IsWanted(L"restart")) CheckRestartedService(&services);
        if (IsWanted(L"forgotten")) CheckForgottenProgram(&services);
        /* the last: programs that are killed can leave Windows XP's service waiting for minutes */
        if (IsWanted(L"coming")) CheckComingAndGoing(services);
        if (IsWanted(L"leftovers")) CheckWhatIsLeft(services);
        Release(services);
        g_part = "decoupled";
    }
    RemoveNamespace(TRUE);
}
