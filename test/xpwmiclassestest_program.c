/*===========================================================================
  xpwmiclassestest_program.c -- XPWMIC.EXE /program: a program with a WMI provider of
                                its own, which /decoupled starts, asks and ends
                                (xpwmiclassestest_decoupled.c).

      /program TICKET REGISTRATION [once] [window] [leave] [basic] [strict] [event]
          TICKET         the number in the names of the two events it shares with the
                         test: "ready", which it sets when it is registered, and
                         "stop", which it waits for
          REGISTRATION   the name of the provider's registration
          once           takes the provider back at once and ends
          window         registers from a thread with a message loop, which then has
                         everything to do itself: the questions and the events
          leave          lets the registrar go at once, without taking the provider back
          basic          has events only and gives them through the sink of
                         IWbemDecoupledBasicEventProvider
          strict         with "basic": none of its events may be refused, whether somebody
                         listens or not
          event          the same, but gives one event only, as soon as somebody
                         listens, and ends
  Its exit code is the result of Register, or, when that has succeeded, the number of
  its own checks that have failed.

  What it has: three items (class XPWMIC_Item, each with a text that can be changed, a
  method, and the possibility to delete it), one object that tells what the program has
  been asked so far (class XPWMIC_Program), and an event every 50 milliseconds as long
  as somebody listens (XPWMIC_Happening). The provider's frame is the one the host's
  own providers have (modules/exwmiprv/exwmiprv_own.c).
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwmiclassestest_decoupled.h"
#include "../modules/exwmiprv/exwmiprv.h"

typedef struct { HANDLE Window; UINT Message; ULONG_PTR First, Second; DWORD Time; LONG X, Y; } MESSAGE;
typedef BOOL     (WINAPI *PEEK_MESSAGE)(MESSAGE *message, HANDLE window, UINT first, UINT last, UINT remove);
typedef LONG_PTR (WINAPI *DISPATCH_MESSAGE)(const MESSAGE *message);
typedef DWORD    (WINAPI *WAIT_WITH_MESSAGES)(DWORD count, const HANDLE *handles, BOOL all, DWORD milliseconds, DWORD wakeMask);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *value, LONG exchange, LONG comparand);
__declspec(dllimport) HRESULT WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT WINAPI CoRevertToSelf(void);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) BOOL    WINAPI EqualSid(PVOID one, PVOID other);

#define COINIT_MULTITHREADED_           0u
#define COINIT_APARTMENTTHREADED_       2u
#define CLSCTX_INPROC_SERVER_           1u
#define QS_ALLINPUT_                    0x04FFu
#define PM_REMOVE_                      1u
#define EVENT_INTERVAL_MS               50u
#define QUERIES_AT_MOST                 32

const EXWMI_GUID kIidUnknown = EXWMI_IID_UNKNOWN;      /* exwmiprv_own.c asks for it */

typedef struct { LPCWSTR Name; BOOL IsOnce, HasWindow, IsLeaving, IsBasic, IsStrict, IsOneEvent; HANDLE Ready, Stop; } ORDER;

/*---------------------------------------------------------------------------
  The items.
---------------------------------------------------------------------------*/
static WCHAR g_itemText[ITEMS_OF_A_PROGRAM][64];        /* empty: the item has been deleted */
static LPCWSTR g_itemClass = ITEM_CLASS;

static void MakeItems(void)
{
    DWORD number;
    for (number = 0; number < ITEMS_OF_A_PROGRAM; number++) {
        static WCHAR text[TEXT_CHARACTERS];
        SetText(text, L"item ");
        AppendNumber(text, number);
        memcpy(g_itemText[number], text, (Length(text) + 1) * sizeof(WCHAR));
    }
}

/* A number behind "Name=" in an object's path. */
static DWORD KeyIn(LPCWSTR path, LPCWSTR name)
{
    DWORD length = Length(name);
    for (; *path != 0; path++) {
        DWORD index = 0;
        while (index < length && path[index] == name[index]) index++;
        if (index == length) return NumberOf(path + length);
    }
    return 0xFFFFFFFFu;
}

/* The classes' definitions are kept from the first request on: the namespace the provider
   has been given is of no use any more when the WMI service has been started again. */
static WBEM_OBJECT *volatile g_itemDefinition, *volatile g_programDefinition;

static WBEM_OBJECT *SpawnFrom(WBEM_OBJECT *volatile *kept, WBEM_SERVICES *services, LPCWSTR className)
{
    WBEM_OBJECT *instance = NULL;
    if (*kept == NULL) {
        WBEM_OBJECT *definition = GetOne(services, className);
        if (InterlockedCompareExchange((LONG volatile *)kept, (LONG)(LONG_PTR)definition, 0) != 0) Release(definition);
    }
    if (*kept == NULL || EXWMI_FAILED((*kept)->Methods->SpawnInstance(*kept, 0, &instance))) instance = NULL;
    return instance;
}

static HRESULT Hand(WBEM_OBJECT_SINK *sink, WBEM_OBJECT *object)
{
    HRESULT result = object != NULL ? sink->Methods->Indicate(sink, 1, &object) : WBEM_E_OUT_OF_MEMORY_;
    Release(object);
    return result;
}

static HRESULT HandItem(OWN_PROVIDER *provider, DWORD number, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *item = SpawnFrom(&g_itemDefinition, provider->Namespace, g_itemClass);
    if (item != NULL) {
        PutNumber(item, L"Program", GetCurrentProcessId());
        PutNumber(item, L"Number", number);
        PutText(item, L"Text", g_itemText[number]);
    }
    return Hand(sink, item);
}

/* The item a path means, or ITEMS_OF_A_PROGRAM: another program's, or none. */
static DWORD ItemOf(BSTR path)
{
    DWORD number = KeyIn(path, L"Number=");
    BOOL isHere = KeyIn(path, L"Program=") == GetCurrentProcessId() && number < ITEMS_OF_A_PROGRAM && g_itemText[number][0] != 0;
    return isHere ? number : ITEMS_OF_A_PROGRAM;
}

/*---------------------------------------------------------------------------
  What the program tells about itself.
---------------------------------------------------------------------------*/
static struct { LONG volatile Requests, InOtherThreads, OddContexts, SinksGiven, Events; } g_told;
static DWORD g_registeringThread;
static DWORD volatile g_query[QUERIES_AT_MOST];         /* the queries it knows, by number + 1; Windows XP may name one twice */

/* Every request has a context, and in it nothing of ExWrapper's. */
static BOOL IsContextOdd(PVOID requestsContext)
{
    WBEM_CONTEXT *context = (WBEM_CONTEXT *)requestsContext;
    WMI_VALUE value;
    value.Kind = 0;
    return context == NULL || EXWMI_SUCCEEDED(context->Methods->GetValue(context, DECOUPLED_REQUESTER, 0, &value));
}

static void NoteRequest(PVOID context)
{
    InterlockedIncrement(&g_told.Requests);
    if (GetCurrentThreadId() != g_registeringThread) InterlockedIncrement(&g_told.InOtherThreads);
    if (IsContextOdd(context)) InterlockedIncrement(&g_told.OddContexts);
}

static DWORD CountQueries(void)
{
    DWORD index, count = 0;
    for (index = 0; index < QUERIES_AT_MOST; index++) if (g_query[index] != 0) count++;
    return count;
}

static HRESULT HandProgram(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *program = SpawnFrom(&g_programDefinition, provider->Namespace, PROGRAM_CLASS);
    if (program != NULL) {
        PutNumber(program, L"Program", GetCurrentProcessId());
        PutText(program, L"Namespace", provider->NamespaceName);
        PutNumber(program, L"Requests", (DWORD)g_told.Requests);
        PutNumber(program, L"InOtherThreads", (DWORD)g_told.InOtherThreads);
        PutNumber(program, L"OddContexts", (DWORD)g_told.OddContexts);
        PutNumber(program, L"SinksGiven", (DWORD)g_told.SinksGiven);
        PutNumber(program, L"Queries", CountQueries());
        PutNumber(program, L"Events", (DWORD)g_told.Events);
    }
    return Hand(sink, program);
}

/*---------------------------------------------------------------------------
  Its answers.
---------------------------------------------------------------------------*/
static HRESULT GiveObject(OWN_PROVIDER *provider, BSTR path, PVOID context, WBEM_OBJECT_SINK *sink)
{
    DWORD number = ItemOf(path);
    NoteRequest(context);
    if (Contains(path, PROGRAM_CLASS))
        return KeyIn(path, L"Program=") == GetCurrentProcessId() ? HandProgram(provider, sink) : WBEM_E_NOT_FOUND_;
    return number < ITEMS_OF_A_PROGRAM ? HandItem(provider, number, sink) : WBEM_E_NOT_FOUND_;
}

static HRESULT GiveAll(OWN_PROVIDER *provider, BSTR className, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink)
{
    HRESULT result = S_OK_;
    DWORD number;
    (void)flags;
    NoteRequest(context);
    if (lstrcmpiW(className, PROGRAM_CLASS) == 0) return HandProgram(provider, sink);
    if (lstrcmpiW(className, g_itemClass) != 0) return WBEM_E_INVALID_CLASS_;
    for (number = 0; number < ITEMS_OF_A_PROGRAM && EXWMI_SUCCEEDED(result); number++)
        if (g_itemText[number][0] != 0) result = HandItem(provider, number, sink);
    return result;
}

static HRESULT ChangeItem(OWN_PROVIDER *provider, WBEM_OBJECT *instance, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink)
{
    DWORD number = NumberIn(instance, L"Number"), length;
    BSTR text;
    (void)provider; (void)flags; (void)sink;
    NoteRequest(context);
    if (NumberIn(instance, L"Program") != GetCurrentProcessId() || number >= ITEMS_OF_A_PROGRAM) return WBEM_E_NOT_FOUND_;
    text = TextOf(instance, L"Text");
    if (text == NULL || (length = Length(text)) == 0 || length >= sizeof(g_itemText[0]) / sizeof(WCHAR)) {
        SysFreeString(text);
        return WBEM_E_INVALID_PARAMETER_;
    }
    memcpy(g_itemText[number], text, (length + 1) * sizeof(WCHAR));
    SysFreeString(text);
    return S_OK_;
}

static HRESULT DeleteItem(OWN_PROVIDER *provider, BSTR path, PVOID context, WBEM_OBJECT_SINK *sink)
{
    DWORD number = ItemOf(path);
    (void)provider; (void)sink;
    NoteRequest(context);
    if (number == ITEMS_OF_A_PROGRAM) return WBEM_E_NOT_FOUND_;
    g_itemText[number][0] = 0;
    return S_OK_;
}

typedef struct { PVOID Sid; DWORD Attributes; BYTE Room[80]; } TOKEN_USER_DATA;
#define TOKEN_USER_CLASS                1u
#define TOKEN_LEVEL_CLASS               9u              /* TokenImpersonationLevel */
#define SECURITY_IMPERSONATION_LEVEL_   2u              /* SecurityImpersonation   */

/* Whose identity a call has: 1 this program's user, 2 another one, 0 nobody's that can be
   asked about; and whether the program may act with it. */
static DWORD IdentityOfCall(DWORD *mayAct)
{
    TOKEN_USER_DATA own, caller;
    HANDLE token;
    DWORD bytes, level = 0, identity = 0;
    *mayAct = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token)) return 0;
    if (!GetTokenInformation(token, TOKEN_USER_CLASS, &own, sizeof(own), &bytes)) own.Sid = NULL;
    CloseHandle(token);
    if (own.Sid == NULL || EXWMI_FAILED(CoImpersonateClient())) return 0;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token)) {
        if (GetTokenInformation(token, TOKEN_USER_CLASS, &caller, sizeof(caller), &bytes)) identity = EqualSid(own.Sid, caller.Sid) ? 1 : 2;
        if (GetTokenInformation(token, TOKEN_LEVEL_CLASS, &level, sizeof(level), &bytes)) *mayAct = level >= SECURITY_IMPERSONATION_LEVEL_;
        CloseHandle(token);
    }
    CoRevertToSelf();
    return identity;
}

/* Double, the method of an item: Result = 2 * Value + the item's number; Identity and
   MayAct as above. */
static HRESULT CallDouble(OWN_PROVIDER *provider, BSTR path, BSTR method, PVOID context, WBEM_OBJECT *input, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *definition, *outputDefinition = NULL, *output = NULL;
    DWORD number = ItemOf(path), mayAct;
    NoteRequest(context);
    if (number == ITEMS_OF_A_PROGRAM) return WBEM_E_NOT_FOUND_;
    if (lstrcmpiW(method, L"Double") != 0 || input == NULL) return WBEM_E_INVALID_PARAMETER_;
    definition = GetOne(provider->Namespace, g_itemClass);
    if (definition != NULL && EXWMI_SUCCEEDED(definition->Methods->GetMethod(definition, method, 0, NULL, &outputDefinition)) &&
        EXWMI_FAILED(outputDefinition->Methods->SpawnInstance(outputDefinition, 0, &output))) output = NULL;
    Release(outputDefinition);
    Release(definition);
    if (output != NULL) {
        PutNumber(output, L"Result", 2 * NumberIn(input, L"Value") + number);
        PutNumber(output, L"ReturnValue", 0);
        PutNumber(output, L"Identity", IdentityOfCall(&mayAct));
        PutNumber(output, L"MayAct", mayAct);
    }
    return Hand(sink, output);
}

/*---------------------------------------------------------------------------
  Its events.
---------------------------------------------------------------------------*/
static WBEM_OBJECT_SINK *volatile g_sink;               /* the main provider's */

static HRESULT TakeSink(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink, LONG flags)
{
    (void)provider; (void)flags;
    InterlockedIncrement(&g_told.SinksGiven);
    if (sink != NULL) sink->Methods->AddRef(sink);
    g_sink = sink;                                      /* the former one stays: the event thread may be using it */
    return S_OK_;
}

static HRESULT BeginQuery(OWN_PROVIDER *provider, DWORD id, BSTR language, BSTR query)
{
    DWORD index;
    (void)language; (void)query;
    provider->Kind->CancelQuery(provider, id);
    for (index = 0; index < QUERIES_AT_MOST; index++)
        if (InterlockedCompareExchange((LONG volatile *)&g_query[index], (LONG)(id + 1), 0) == 0) return S_OK_;
    return WBEM_E_OUT_OF_MEMORY_;
}

static HRESULT EndQuery(OWN_PROVIDER *provider, DWORD id)
{
    DWORD index;
    (void)provider;
    for (index = 0; index < QUERIES_AT_MOST; index++) InterlockedCompareExchange((LONG volatile *)&g_query[index], 0, (LONG)(id + 1));
    return S_OK_;
}

static const OWN_PROVIDER_KIND kProgramsProvider = {
    .GetObject = GiveObject, .Enumerate = GiveAll, .PutInstance = ChangeItem, .DeleteInstance = DeleteItem, .CallMethod = CallDouble,
    .ProvideEvents = TakeSink, .NewQuery = BeginQuery, .CancelQuery = EndQuery
};

COM_UNKNOWN *MakeProgramsProvider(void)
{
    COM_UNKNOWN *provider = NULL;
    if (g_itemText[0][0] == 0) MakeItems();
    return EXWMI_SUCCEEDED(MakeOwnProvider(&kProgramsProvider, &kIidUnknown, (PVOID *)&provider)) ? provider : NULL;
}

static HRESULT Fire(WBEM_OBJECT_SINK *sink, WBEM_OBJECT *kind, DWORD number)
{
    WBEM_OBJECT *event = NULL;
    HRESULT result = kind->Methods->SpawnInstance(kind, 0, &event);
    if (EXWMI_FAILED(result)) return result;
    PutNumber(event, L"Program", GetCurrentProcessId());
    PutNumber(event, L"Number", number);
    result = Hand(sink, event);
    if (EXWMI_SUCCEEDED(result)) InterlockedIncrement(&g_told.Events);
    return result;
}

/* The events' class, for the thread that fires them. */
static WBEM_OBJECT *KindOfEvents(void)
{
    WBEM_SERVICES *services = NULL;
    WBEM_OBJECT *kind = NULL;
    if (EXWMI_SUCCEEDED(Connect(TEST_NAMESPACE, &services))) kind = GetOne(services, HAPPENING_CLASS);
    Release(services);
    return kind;
}

/* An event, when somebody listens. */
static void FireNext(WBEM_OBJECT *kind)
{
    static DWORD number;
    WBEM_OBJECT_SINK *sink = g_sink;
    if (sink != NULL && kind != NULL && CountQueries() != 0) Fire(sink, kind, number++);
}

/* As long as the program runs; one with windows does it itself (AwaitStop). */
static DWORD WINAPI FireEvents(PVOID parameter)
{
    const ORDER *order = (const ORDER *)parameter;
    WBEM_OBJECT *kind;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    kind = KindOfEvents();
    while (WaitForSingleObject(order->Stop, EVENT_INTERVAL_MS) != WAIT_OBJECT_0_) FireNext(kind);
    return 0;
}

/*---------------------------------------------------------------------------
  A program with events only: its sink, and two parts of it.
---------------------------------------------------------------------------*/
/* With "leave" the registrar is let go in between, and the sink goes on. */
static HRESULT CheckBasic(REGISTRAR *registrar, const ORDER *order)
{
    static const LPCWSTR happenings[] = { L"SELECT * FROM " BASIC_CLASS }, others[] = { L"SELECT * FROM " HAPPENING_CLASS };
    static const EXWMI_GUID eventSink = EXWMI_IID_WBEM_EVENT_SINK;
    WBEM_OBJECT_SINK *sink = NULL;
    WBEM_EVENT_SINK *whole = NULL, *part = NULL, *otherPart = NULL;
    WBEM_SERVICES *services = NULL;
    WBEM_OBJECT *kind;
    DWORD number = 0, refused = 0;
    HRESULT result, refusal = S_OK_;
    if (!Same("its sink", (DWORD)registrar->Methods->GetSink(registrar, 0, NULL, &sink), 0)) return WBEM_E_FAILED_;
    if (!Same("its namespace", (DWORD)registrar->Methods->GetService(registrar, 0, NULL, &services), 0)) return WBEM_E_FAILED_;
    Same("... no place for it", (DWORD)registrar->Methods->GetSink(registrar, 0, NULL, NULL), (DWORD)WBEM_E_INVALID_PARAMETER_);
    Same("a sink of Windows XP's", (DWORD)sink->Methods->QueryInterface(sink, &eventSink, (PVOID *)&whole), 0);
    Same("a part for these events", (DWORD)whole->Methods->GetRestrictedSink(whole, 1, happenings, NULL, &part), 0);
    Same("one for others", (DWORD)whole->Methods->GetRestrictedSink(whole, 1, others, NULL, &otherPart), 0);
    Same("active before anybody listens", (DWORD)whole->Methods->IsActive(whole), 1);
    kind = GetOne(services, BASIC_CLASS);
    Check(kind != NULL, "the events' class", 0);
    if (kind == NULL || part == NULL) return WBEM_E_NOT_FOUND_;
    result = Fire(sink, kind, 0);                               /* 1 when the service has had listeners before */
    Check(EXWMI_SUCCEEDED(result), "an event for nobody", (DWORD)result);
    if (order->IsLeaving) registrar->Methods->Release(registrar);
    SetEvent(order->Ready);
    /* odd numbers through the part, even ones through the whole */
    while (WaitForSingleObject(order->Stop, EVENT_INTERVAL_MS) != WAIT_OBJECT_0_) {
        number++;
        result = Fire((number & 1) != 0 ? (WBEM_OBJECT_SINK *)part : sink, kind, number);
        if (EXWMI_FAILED(result)) {
            refused++;
            refusal = result;
        }
    }
    if (order->IsStrict && !Same("events that were refused", refused, 0)) Info("... the last one with", (DWORD)refusal);
    /* the test listens for these events when it sets "stop" */
    Same("the part is active", (DWORD)part->Methods->IsActive(part), 0);
    Same("the other is not", (DWORD)otherPart->Methods->IsActive(otherPart), 1);
    if (!order->IsLeaving) {
        WBEM_OBJECT_SINK *none = NULL;
        Same("taken back", (DWORD)registrar->Methods->UnRegister(registrar), 0);
        Check(EXWMI_FAILED(Fire((WBEM_OBJECT_SINK *)part, kind, 1)) || IS_WINDOWS_XP(), "the sink leads nowhere now", 0);
        Same("no sink any more", (DWORD)registrar->Methods->GetSink(registrar, 0, NULL, &none), (DWORD)WBEM_E_NOT_REGISTERED_);
    }
    Release(otherPart);
    Release(part);
    Release(whole);
    Release(sink);
    Release(kind);
    Release(services);
    return S_OK_;
}

/* One event, when somebody listens. */
#define LISTENER_WAIT_MS        20000u
static HRESULT GiveOneEvent(REGISTRAR *registrar)
{
    static const EXWMI_GUID eventSink = EXWMI_IID_WBEM_EVENT_SINK;
    WBEM_OBJECT_SINK *sink = NULL;
    WBEM_EVENT_SINK *whole = NULL;
    WBEM_SERVICES *services = NULL;
    WBEM_OBJECT *kind = NULL;
    DWORD waited;
    HRESULT result = registrar->Methods->GetSink(registrar, 0, NULL, &sink);
    if (EXWMI_SUCCEEDED(result)) result = sink->Methods->QueryInterface(sink, &eventSink, (PVOID *)&whole);
    if (EXWMI_SUCCEEDED(result)) result = registrar->Methods->GetService(registrar, 0, NULL, &services);
    if (EXWMI_SUCCEEDED(result) && (kind = GetOne(services, EVERYBODYS_CLASS)) == NULL) result = WBEM_E_NOT_FOUND_;
    for (waited = 0; EXWMI_SUCCEEDED(result) && waited < LISTENER_WAIT_MS && whole->Methods->IsActive(whole) != S_OK_; waited += 50) Sleep(50);
    if (EXWMI_SUCCEEDED(result)) result = Fire(sink, kind, EVERYBODYS_NUMBER);
    Release(kind);
    Release(services);
    Release(whole);
    Release(sink);
    return result;
}

/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
static void AwaitStop(const ORDER *order)
{
    PEEK_MESSAGE peek = (PEEK_MESSAGE)Function(L"user32.dll", "PeekMessageW");
    DISPATCH_MESSAGE dispatch = (DISPATCH_MESSAGE)Function(L"user32.dll", "DispatchMessageW");
    WAIT_WITH_MESSAGES wait = (WAIT_WITH_MESSAGES)Function(L"user32.dll", "MsgWaitForMultipleObjects");
    MESSAGE message;
    WBEM_OBJECT *kind;
    DWORD lastTime = 0;
    if (!order->HasWindow) {
        WaitForSingleObject(order->Stop, 0xFFFFFFFFu);
        return;
    }
    kind = KindOfEvents();
    while (wait(1, &order->Stop, FALSE, EVENT_INTERVAL_MS, QS_ALLINPUT_) != WAIT_OBJECT_0_) {
        while (peek(&message, NULL, 0, 0, PM_REMOVE_)) dispatch(&message);
        if (GetTickCount() - lastTime < EVENT_INTERVAL_MS) continue;
        lastTime = GetTickCount();
        FireNext(kind);
    }
    Release(kind);
}

static HRESULT RunOrder(const ORDER *order)
{
    static const EXWMI_GUID registrarClass = CLSID_REGISTRAR, registrarInterface = IID_REGISTRAR;
    static const EXWMI_GUID basicClass = CLSID_BASIC_PROVIDER, basicInterface = IID_BASIC_PROVIDER;
    COM_UNKNOWN *provider = order->IsBasic ? NULL : MakeProgramsProvider();
    REGISTRAR *registrar;
    HRESULT result = CoCreateInstance(order->IsBasic ? &basicClass : &registrarClass, NULL, CLSCTX_INPROC_SERVER_,
                                      order->IsBasic ? &basicInterface : &registrarInterface, (PVOID *)&registrar);
    if (EXWMI_FAILED(result)) return result;
    g_registeringThread = GetCurrentThreadId();
    result = registrar->Methods->Register(registrar, 0, NULL, NULL, NULL, TEST_NAMESPACE, order->Name, provider);
    if (EXWMI_SUCCEEDED(result) && order->IsOneEvent) {
        result = GiveOneEvent(registrar);
        registrar->Methods->UnRegister(registrar);
    } else if (EXWMI_SUCCEEDED(result) && order->IsBasic) {
        result = CheckBasic(registrar, order);
    } else if (EXWMI_SUCCEEDED(result)) {
        if (order->IsLeaving) registrar->Methods->Release(registrar);
        if (!order->IsOnce) {
            if (!order->HasWindow) CloseHandle(CreateThread(NULL, 0, FireEvents, (PVOID)order, 0, NULL));
            SetEvent(order->Ready);
            AwaitStop(order);
        }
        if (!order->IsLeaving) {
            Same("taken back", (DWORD)registrar->Methods->UnRegister(registrar), 0);
            Same("once more", (DWORD)registrar->Methods->UnRegister(registrar), (DWORD)WBEM_E_NOT_REGISTERED_);
        }
    }
    if (EXWMI_FAILED(result) || !order->IsLeaving) registrar->Methods->Release(registrar);
    Release(provider);
    return result;
}

static DWORD WINAPI RunOrderInThread(PVOID parameter)
{
    const ORDER *order = (const ORDER *)parameter;
    HRESULT result = CoInitializeEx(NULL, order->HasWindow ? COINIT_APARTMENTTHREADED_ : COINIT_MULTITHREADED_);
    if (EXWMI_SUCCEEDED(result)) {
        result = RunOrder(order);
        CoUninitialize();
    }
    return (DWORD)result;
}

/* The next word of the switches, FALSE at their end. */
static BOOL NextWord(LPCWSTR *line, WCHAR *word)
{
    DWORD length = 0;
    while (**line == ' ') (*line)++;
    while (**line != 0 && **line != ' ' && length < TEXT_CHARACTERS - 1) word[length++] = *(*line)++;
    word[length] = 0;
    return length != 0;
}

DWORD RunAsProgram(LPCWSTR line)
{
    static WCHAR ticket[TEXT_CHARACTERS], name[TEXT_CHARACTERS], word[TEXT_CHARACTERS];
    ORDER order;
    HANDLE thread;
    DWORD result = 0;
    memset(&order, 0, sizeof(order));
    g_part = "program";
    NextWord(&line, ticket);
    NextWord(&line, name);
    order.Name = name;
    if (lstrcmpW(name, ACTING_PROVIDER) == 0) g_itemClass = ACTING_CLASS;
    while (NextWord(&line, word)) {
        if (lstrcmpW(word, L"once") == 0) order.IsOnce = TRUE;
        if (lstrcmpW(word, L"window") == 0) order.HasWindow = TRUE;
        if (lstrcmpW(word, L"leave") == 0) order.IsLeaving = TRUE;
        if (lstrcmpW(word, L"basic") == 0) order.IsBasic = TRUE;
        if (lstrcmpW(word, L"strict") == 0) order.IsStrict = TRUE;
        if (lstrcmpW(word, L"event") == 0) order.IsBasic = order.IsOneEvent = TRUE;
    }
    order.Ready = CreateEventW(NULL, TRUE, FALSE, EventName(word, READY_EVENT, ticket));
    order.Stop = CreateEventW(NULL, TRUE, FALSE, EventName(word, STOP_EVENT, ticket));
    thread = CreateThread(NULL, 0, RunOrderInThread, &order, 0, NULL);
    WaitForSingleObject(thread, 0xFFFFFFFFu);
    GetExitCodeThread(thread, &result);
    CloseHandle(thread);
    return result != 0 ? result : FailedChecks();
}
