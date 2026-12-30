/*===========================================================================
  xpwmiclassestest_guard.c -- "/decoupled guard": a provider says who may listen to its
                              events (IWbemEventProviderSecurity), and what its answer is
                              worth.

  The provider is asked when somebody begins to listen, and is told his query only when he
  may. Its answers:
      S_OK                      he may have all events, whatever they say about it themselves
                                (__Event.SECURITY_DESCRIPTOR);
      WBEM_S_SUBJECT_TO_SDS     he may listen, and each event says whether he gets it; as with
                                a provider that is not asked, since it does not have the
                                interface;
      an error                  he may not listen, and learns that error.
  Who he is says the call, or for a permanent subscription the SID of who has made it.

  The test itself is the program with the provider, and the one who listens; another user is
  a copy of it ("/ask", RunAsNewUser). Every listener is sent the same four events, which say
  that everybody, the administrators, this user or only the system may get them. All that is
  expected here Windows XP has answered; in one thing ExWrapper is stricter (CheckLaterProgram).
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwmiclassestest_decoupled.h"
#include "../modules/exwmiprv/exwmiprv.h"

__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length, PDWORD returned);
__declspec(dllimport) BOOL WINAPI EqualSid(PVOID one, PVOID other);
__declspec(dllimport) DWORD WINAPI GetLengthSid(PVOID sid);
__declspec(dllimport) BOOL WINAPI ConvertSidToStringSidW(PVOID sid, LPWSTR *text);
__declspec(dllimport) BOOL WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision, PVOID *descriptor,
                                                                                       DWORD *bytes);
__declspec(dllimport) DWORD WINAPI GetSecurityDescriptorLength(PVOID descriptor);
__declspec(dllimport) HANDLE WINAPI LocalFree(HANDLE memory);

#define CLSCTX_INPROC_SERVER_       1u
#define SDDL_REVISION_1_            1u
#define TOKEN_USER_CLASS            1u
#define WBEM_E_CALL_CANCELLED_      ((HRESULT)0x80041032L)
#define E_FAIL_                     ((HRESULT)0x80004005L)      /* no error of WMI's: the provider itself is in trouble */
#define NOBODY_KNOWS                ((HRESULT)2)                /* neither of the two good answers, nor an error */
#define ANSWER_WAIT_MS              2000
#define EVENT_WAIT_MS               20000

/* The registrations of the provider, and the events of each. The class both of the last two
   have is for "a registration that no program has". */
typedef struct { LPCWSTR Name, Class, Query; } REGISTRATION;
#define REGISTRATION_OF(name, class) { name, class, L"SELECT * FROM " class }
static const REGISTRATION kGuarding = REGISTRATION_OF(GUARDING_PROVIDER, GUARDED_CLASS);
static const REGISTRATION kShared = REGISTRATION_OF(GUARDING_PROVIDER, L"XPWMIC_SharedHappening");
static const REGISTRATION kGuardingActing = REGISTRATION_OF(GUARDING_PROVIDER L"Acting", L"XPWMIC_ActingHappening");
static const REGISTRATION kGuardingPlain = REGISTRATION_OF(GUARDING_PROVIDER L"Plain", L"XPWMIC_PlainHappening");

/*---------------------------------------------------------------------------
  The provider.
---------------------------------------------------------------------------*/
typedef struct {
    HRESULT          Answer;                    /* what it says to who wants to listen */
    BOOL             IsSilent;                  /* it does not have the interface */
    /* What it has been asked and told. */
    LONG volatile    Asked, Told, Cancelled;
    LONG volatile    ToldBefore;                /* how many queries it knew when it was asked last */
    LONG             SidBytes;                  /* who wants to: by a SID, ... */
    BOOL             IsOwnSid;                  /* ... this program's user's */
    DWORD            Identity, MayAct;          /* by the call: IdentityOfCall */
    WCHAR            Query[TEXT_CHARACTERS];
    WBEM_OBJECT_SINK *volatile Sink;
} GUARD;

typedef struct { PVOID Sid; DWORD Attributes; BYTE Room[SID_BYTES_AT_MOST]; } USER_OF_TOKEN;

static BOOL GetOwnUser(USER_OF_TOKEN *user)
{
    HANDLE token;
    DWORD bytes;
    BOOL isKnown;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token)) return FALSE;
    isKnown = GetTokenInformation(token, TOKEN_USER_CLASS, user, sizeof(*user), &bytes);
    CloseHandle(token);
    return isKnown;
}

static GUARD *GuardOf(OWN_PROVIDER *provider) { return *(GUARD **)OwnState(provider); }

static HRESULT AnswerWhetherHeMay(OWN_PROVIDER *provider, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid)
{
    GUARD *guard = GuardOf(provider);
    USER_OF_TOKEN own;
    (void)language;
    guard->SidBytes = sidBytes;
    guard->IsOwnSid = sidBytes != 0 && sid != NULL && GetOwnUser(&own) && EqualSid(own.Sid, (PVOID)sid);
    guard->Identity = IdentityOfCall(&guard->MayAct);
    guard->ToldBefore = guard->Told;
    SetText(guard->Query, query != NULL ? query : L"(none)");
    InterlockedIncrement(&guard->Asked);
    return guard->Answer;
}

static HRESULT TakeGuardsSink(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink, LONG flags)
{
    (void)flags;
    if (sink != NULL) sink->Methods->AddRef(sink);
    GuardOf(provider)->Sink = sink;                     /* a former one stays: somebody may be using it */
    return S_OK_;
}

static HRESULT HearOfQuery(OWN_PROVIDER *provider, DWORD id, BSTR language, BSTR query)
{
    (void)id; (void)language; (void)query;
    InterlockedIncrement(&GuardOf(provider)->Told);
    return S_OK_;
}

static HRESULT HearOfEnd(OWN_PROVIDER *provider, DWORD id)
{
    (void)id;
    InterlockedIncrement(&GuardOf(provider)->Cancelled);
    return S_OK_;
}

static const OWN_PROVIDER_KIND kGuardingProvider = {
    .ProvideEvents = TakeGuardsSink, .NewQuery = HearOfQuery, .CancelQuery = HearOfEnd, .MayListen = AnswerWhetherHeMay,
    .StateBytes = sizeof(GUARD *)
};
static const OWN_PROVIDER_KIND kSilentProvider = {
    .ProvideEvents = TakeGuardsSink, .NewQuery = HearOfQuery, .CancelQuery = HearOfEnd, .StateBytes = sizeof(GUARD *)
};

/* What the provider knows is forgotten, and it answers with this from now on. */
static void Begin(GUARD *guard, HRESULT answer)
{
    WBEM_OBJECT_SINK *sink = guard->Sink;
    BOOL isSilent = guard->IsSilent;
    memset(guard, 0, sizeof(*guard));
    guard->Answer = answer;
    guard->IsSilent = isSilent;
    guard->Sink = sink;
}

/* Registered, with the first class or with the one for events only; NULL: it could not be. */
static REGISTRAR *Register(GUARD *guard, const REGISTRATION *registration, BOOL isForEventsOnly)
{
    static const EXWMI_GUID registrarClass = CLSID_REGISTRAR, registrarInterface = IID_REGISTRAR;
    static const EXWMI_GUID basicClass = CLSID_BASIC_PROVIDER, basicInterface = IID_BASIC_PROVIDER;
    REGISTRAR *registrar = NULL;
    PROVIDER_INIT *provider = NULL;
    HRESULT result = MakeOwnProvider(guard->IsSilent ? &kSilentProvider : &kGuardingProvider, &kIidUnknown, (PVOID *)&provider);
    if (EXWMI_SUCCEEDED(result)) {
        *(GUARD **)OwnState((OWN_PROVIDER *)provider) = guard;                          /* Init is the first field */
        result = CoCreateInstance(isForEventsOnly ? &basicClass : &registrarClass, NULL, CLSCTX_INPROC_SERVER_,
                                  isForEventsOnly ? &basicInterface : &registrarInterface, (PVOID *)&registrar);
    }
    if (EXWMI_SUCCEEDED(result))
        result = registrar->Methods->Register(registrar, 0, NULL, NULL, NULL, TEST_NAMESPACE, registration->Name, (COM_UNKNOWN *)provider);
    Release(provider);
    if (Same("a program registers it", (DWORD)result, 0)) return registrar;
    Release(registrar);
    return NULL;
}

static void TakeBack(REGISTRAR *registrar)
{
    if (registrar == NULL) return;
    Same("it is taken back", (DWORD)registrar->Methods->UnRegister(registrar), 0);
    Release(registrar);
}

/*---------------------------------------------------------------------------
  The events.
---------------------------------------------------------------------------*/
#define FOR_EVERYBODY       1u
#define FOR_ADMINISTRATORS  2u
#define FOR_THIS_USER       4u
#define FOR_THE_SYSTEM      8u
#define KINDS_OF_EVENTS     4u
#define THOSE_HE_MAY_GET    (FOR_EVERYBODY | FOR_ADMINISTRATORS | FOR_THIS_USER)
#define ALL_EVENTS          (THOSE_HE_MAY_GET | FOR_THE_SYSTEM)

/* 0x40: WBEM_RIGHT_SUBSCRIBE. NULL: it says nothing about it; an empty text: this user. */
static const LPCWSTR kWhoMayGetIt[KINDS_OF_EVENTS] = { NULL, L"O:BAG:BAD:(A;;0x40;;;BA)", L"", L"O:BAG:BAD:(A;;0x40;;;SY)" };

static DWORD g_number;                          /* of the last event */

static void SayWhoMayGetIt(WBEM_OBJECT *event, LPCWSTR who)
{
    WCHAR text[TEXT_CHARACTERS];
    USER_OF_TOKEN own;
    LPWSTR sid = NULL;
    PVOID descriptor = NULL;
    SetText(text, who);
    if (who[0] == 0 && GetOwnUser(&own) && ConvertSidToStringSidW(own.Sid, &sid)) {
        SetText(text, L"O:BAG:BAD:(A;;0x40;;;");
        Append(text, sid);
        Append(text, L")");
        LocalFree(sid);
    }
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1_, &descriptor, NULL))
        PutBytes(event, L"SECURITY_DESCRIPTOR", (const BYTE *)descriptor, GetSecurityDescriptorLength(descriptor));
    LocalFree(descriptor);
}

DWORD ProtectionFor(BOOL isForNobodyHere, BYTE *bytes, DWORD room)
{
    LPCWSTR text = isForNobodyHere ? L"O:BAG:BAD:(A;;0x40;;;S-1-5-20)" : L"O:BAG:BAD:(A;;0x40;;;BA)";
    PVOID descriptor = NULL;
    DWORD count = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1_, &descriptor, NULL)) return 0;
    if (GetSecurityDescriptorLength(descriptor) <= room) {
        count = GetSecurityDescriptorLength(descriptor);
        memcpy(bytes, descriptor, count);
    }
    LocalFree(descriptor);
    return count;
}

/* One of each; the number of the first. */
static DWORD SendEvents(GUARD *guard, WBEM_SERVICES *services, const REGISTRATION *registration)
{
    WBEM_OBJECT *class = GetOne(services, registration->Class);
    DWORD first = g_number + 1, kind;
    for (kind = 0; kind < KINDS_OF_EVENTS; kind++) {
        WBEM_OBJECT *event = NULL;
        g_number++;
        if (class == NULL || guard->Sink == NULL || EXWMI_FAILED(class->Methods->SpawnInstance(class, 0, &event))) continue;
        PutNumber(event, L"Number", g_number);
        if (kWhoMayGetIt[kind] != NULL) SayWhoMayGetIt(event, kWhoMayGetIt[kind]);
        guard->Sink->Methods->Indicate(guard->Sink, 1, &event);
        Release(event);
    }
    Release(class);
    return first;
}

/* The number of the next event; 0: none has come. */
static DWORD NextNumber(WBEM_ENUMERATOR *events, DWORD milliseconds, HRESULT *result)
{
    WBEM_OBJECT *event = NULL;
    ULONG returned = 0;
    DWORD number = 0;
    *result = events->Methods->Next(events, (LONG)milliseconds, 1, &event, &returned);
    if (*result == S_OK_ && returned == 1) number = NumberIn(event, L"Number");
    Release(event);
    return number;
}

/* Which ones the listener gets; `isExpected`: some are, so there is time. The one for
   everybody is sent once more, as the last: what has not come before that does not come. */
static DWORD EventsHeGets(GUARD *guard, WBEM_SERVICES *services, const REGISTRATION *registration, WBEM_ENUMERATOR *events, BOOL isExpected)
{
    DWORD first = SendEvents(guard, services, registration), last = SendEvents(guard, services, registration), number, got = 0;
    HRESULT result = S_OK_;
    while (result == S_OK_) {
        number = NextNumber(events, isExpected ? EVENT_WAIT_MS : ANSWER_WAIT_MS, &result);
        if (number >= first && number < last) got |= 1u << (number - first);
        if (number == last) break;
    }
    while (result == S_OK_) NextNumber(events, 500, &result);                           /* the others of the second time */
    return got;
}

/*---------------------------------------------------------------------------
  The listener.
---------------------------------------------------------------------------*/
HRESULT BeginListening(WBEM_SERVICES *services, LPCWSTR text, WBEM_ENUMERATOR **events)
{
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(text);
    HRESULT result = services->Methods->ExecNotificationQuery(services, language, query, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_,
                                                              NULL, (PVOID *)events);
    SysFreeString(query);
    SysFreeString(language);
    if (EXWMI_FAILED(result)) {
        *events = NULL;
        return result;
    }
    GiveIdentity(*events);
    NextNumber(*events, ANSWER_WAIT_MS, &result);
    return result == WBEM_S_TIMEDOUT_ ? S_OK_ : result;
}

/* "/ask XPWMICGuarding...": another user wants to listen; what he learns. */
DWORD ListenAsAnother(WBEM_SERVICES *services, LPCWSTR line)
{
    const REGISTRATION *registration = Contains(line, kGuardingActing.Name) ? &kGuardingActing :
                                       Contains(line, kGuardingPlain.Name) ? &kGuardingPlain : &kGuarding;
    WBEM_ENUMERATOR *events = NULL;
    HRESULT result = BeginListening(services, registration->Query, &events);
    Release(events);
    return (DWORD)result;
}

static BOOL WaitFor(LONG volatile *count, LONG expected)
{
    DWORD waited;
    for (waited = 0; waited < EVENT_WAIT_MS && *count < expected; waited += 100) Sleep(100);
    return *count >= expected;
}

/* This user listens for a while: what he learns, and what he gets. */
static void Listen(WBEM_SERVICES *services, GUARD *guard, const REGISTRATION *registration, HRESULT learned, DWORD coming)
{
    WBEM_ENUMERATOR *events = NULL;
    HRESULT result = BeginListening(services, registration->Query, &events);
    Same("the listener learns", (DWORD)result, (DWORD)learned);
    if (events != NULL && EXWMI_SUCCEEDED(result)) {
        Same("the events he gets", EventsHeGets(guard, services, registration, events, coming != 0), coming);
        Release(events);
        Check(WaitFor(&guard->Cancelled, guard->Told), "the provider hears of the end", (DWORD)guard->Cancelled);
    } else {
        Release(events);
        Same("the provider is not told of his query", (DWORD)guard->Told, 0);
    }
}

/* `identity`: 1 this user, 2 another one. */
static void CheckQuestion(const GUARD *guard, const REGISTRATION *registration, DWORD identity, DWORD mayAct)
{
    SameText("the query it was asked about", guard->Query, registration->Query);
    Same("before it was told", (DWORD)guard->ToldBefore, 0);
    Same("who it is does not say a SID", (DWORD)guard->SidBytes, 0);
    Same("but the call", guard->Identity, identity);
    Same("whether the program may act for him", guard->MayAct, mayAct);
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckAnswers(WBEM_SERVICES *services, GUARD *guard)
{
    static const struct { const char *Name; HRESULT Answer, Learned; DWORD Coming, Questions; } cases[] = {
        { "he may",                        S_OK_,                        S_OK_,                 ALL_EVENTS,       1 },
        { "as the events say",             WBEM_S_SUBJECT_TO_SDS_,       S_OK_,                 THOSE_HE_MAY_GET, 1 },
        { "he may not",                    WBEM_E_ACCESS_DENIED_,        WBEM_E_ACCESS_DENIED_, 0,                1 },
        { "it cannot say",                 WBEM_E_PROVIDER_NOT_CAPABLE_, S_OK_,                 ALL_EVENTS,       1 },
        { "it is in trouble",              E_FAIL_,                      E_FAIL_,               0,                2 },     /* it is loaded once more */
        { "something that nobody knows",   NOBODY_KNOWS,                 S_OK_,                 0,                1 }
    };
    DWORD index, learned = 0;
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        Info(cases[index].Name, (DWORD)cases[index].Answer);
        Begin(guard, cases[index].Answer);
        Listen(services, guard, &kGuarding, cases[index].Learned, cases[index].Coming);
        Same("how often it was asked", (DWORD)guard->Asked, cases[index].Questions);
        CheckQuestion(guard, &kGuarding, 1, 0);
    }
    for (index = 0; index < 2; index++) {
        HRESULT answer = index == 0 ? S_OK_ : WBEM_E_ACCESS_DENIED_;
        Begin(guard, answer);
        if (!RunAsNewUser(L"/ask " GUARDING_PROVIDER L" 0", &learned)) continue;
        Same("another user learns", learned, (DWORD)answer);
        CheckQuestion(guard, &kGuarding, 2, 0);
    }
}

/* One that refuses is enough; and only when all are content with him he gets every event. */
static void CheckTwoPrograms(WBEM_SERVICES *services, GUARD *guard)
{
    static const struct { const char *Name; HRESULT First, Second; BOOL IsSecondSilent; HRESULT Learned; DWORD Coming; } cases[] = {
        { "both say he may",             S_OK_, S_OK_, FALSE, S_OK_, ALL_EVENTS },
        { "one says as the events say",  S_OK_, WBEM_S_SUBJECT_TO_SDS_, FALSE, S_OK_, THOSE_HE_MAY_GET },
        { "one is not to be asked",      S_OK_, S_OK_, TRUE, S_OK_, THOSE_HE_MAY_GET },
        { "the second refuses him",      S_OK_, WBEM_E_ACCESS_DENIED_, FALSE, WBEM_E_ACCESS_DENIED_, 0 },
        { "the first refuses him",       WBEM_E_ACCESS_DENIED_, S_OK_, FALSE, WBEM_E_ACCESS_DENIED_, 0 }
    };
    static GUARD other;
    REGISTRAR *registrar;
    DWORD index;
    g_part = "decoupled guard, two programs";
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        InfoText("the case", L"");
        Info(cases[index].Name, index);
        Begin(guard, cases[index].First);
        memset(&other, 0, sizeof(other));
        other.Answer = cases[index].Second;
        other.IsSilent = cases[index].IsSecondSilent;
        registrar = Register(&other, &kGuarding, FALSE);
        if (registrar == NULL) continue;
        Listen(services, guard, &kGuarding, cases[index].Learned, cases[index].Coming);
        Same("the other one is told of a query", (DWORD)other.Told, EXWMI_SUCCEEDED(cases[index].Learned) ? 1 : 0);
        TakeBack(registrar);
    }
}

/* A program that comes later is asked about those who listen, but only a refusal changes
   something. When there is no program Windows XP takes it that the listener may have every event,
   from then on; ExWrapper asks the events as long as nobody has said that. */
static void CheckLaterProgram(WBEM_SERVICES *services)
{
    static const struct { const char *Name; HRESULT Answer; BOOL IsComing; } cases[] = {
        { "it says he may",             S_OK_,                  TRUE },
        { "it says as the events say",  WBEM_S_SUBJECT_TO_SDS_, TRUE },
        { "it refuses him",             WBEM_E_ACCESS_DENIED_,  FALSE },
        { "one after that",             S_OK_,                  FALSE }
    };
    const DWORD without = IS_WINDOWS_XP() ? ALL_EVENTS : THOSE_HE_MAY_GET;
    static GUARD guard;
    WBEM_ENUMERATOR *events = NULL;
    REGISTRAR *registrar;
    HRESULT result;
    DWORD index;
    g_part = "decoupled guard, a later program";
    if (!Same("the listener learns", (DWORD)BeginListening(services, kGuarding.Query, &events), 0)) return;
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        Info(cases[index].Name, (DWORD)cases[index].Answer);
        Begin(&guard, cases[index].Answer);
        registrar = Register(&guard, &kGuarding, FALSE);
        if (registrar == NULL) break;
        if (index < 3) {
            if (Check(WaitFor(&guard.Asked, 1), "it is asked", (DWORD)guard.Asked)) CheckQuestion(&guard, &kGuarding, 1, 0);
            if (EXWMI_SUCCEEDED(cases[index].Answer)) Check(WaitFor(&guard.Told, 1), "it is told of his query", (DWORD)guard.Told);
        }
        Sleep(ANSWER_WAIT_MS);
        Same("the events he gets", EventsHeGets(&guard, services, &kGuarding, events, cases[index].IsComing), cases[index].IsComing ? without : 0);
        if (index >= 2) {
            NextNumber(events, ANSWER_WAIT_MS, &result);
            Same("his listening is over", (DWORD)result, (DWORD)WBEM_E_CALL_CANCELLED_);
            Same("it is not told of his query", (DWORD)guard.Told, 0);
        }
        TakeBack(registrar);
    }
    Release(events);
}

static void CheckRegistration(WBEM_SERVICES *services, const REGISTRATION *registration, DWORD mayAct)
{
    static GUARD guard;
    WCHAR line[TEXT_CHARACTERS];
    DWORD learned = 0;
    REGISTRAR *registrar;
    g_part = "decoupled guard, identity";
    InfoText("the registration", registration->Name);
    Begin(&guard, S_OK_);
    registrar = Register(&guard, registration, FALSE);
    if (registrar == NULL) return;
    Listen(services, &guard, registration, S_OK_, ALL_EVENTS);
    CheckQuestion(&guard, registration, 1, mayAct);
    Begin(&guard, S_OK_);
    SetText(line, L"/ask ");
    Append(line, registration->Name);
    Append(line, L" 0");
    if (RunAsNewUser(line, &learned)) {
        Same("another user learns", learned, 0);
        CheckQuestion(&guard, registration, 2, mayAct);
    }
    TakeBack(registrar);
}

/* A permanent subscription in root\subscription for the events of this namespace; its maker is
   this user. The provider can refuse him, but not give him what the events do not. */
static void Subscribe(WBEM_SERVICES *subscriptions, const REGISTRATION *registration, LPCWSTR fileName)
{
    WBEM_OBJECT *object = NewIn(subscriptions, L"__EventFilter");
    PutText(object, L"EventNamespace", TEST_NAMESPACE);
    PutText(object, L"QueryLanguage", L"WQL");
    PutText(object, L"Query", registration->Query);
    Same("a filter", (DWORD)PutInto(subscriptions, object), 0);
    object = NewIn(subscriptions, L"LogFileEventConsumer");
    PutText(object, L"Filename", fileName);
    PutText(object, L"Text", L"<%Number%>");
    Same("a consumer", (DWORD)PutInto(subscriptions, object), 0);
    Same("they are bound", (DWORD)Bind(subscriptions, L"LogFileEventConsumer"), 0);
}

static void EndSubscription(WBEM_SERVICES *subscriptions)
{
    DeleteBindings(subscriptions);
    DeleteFrom(subscriptions, L"LogFileEventConsumer.Name=\"" SUBSCRIPTION_NAME L"\"");
    DeleteFrom(subscriptions, L"__EventFilter.Name=\"" SUBSCRIPTION_NAME L"\"");
}

/* Which of the four events, beginning with `first`, the consumer has written. */
static DWORD WrittenEvents(LPCWSTR content, DWORD first)
{
    DWORD kind, written = 0;
    for (kind = 0; kind < KINDS_OF_EVENTS; kind++) {
        WCHAR number[TEXT_CHARACTERS];
        SetText(number, L"<");
        AppendNumber(number, first + kind);
        Append(number, L">");
        if (Contains(content, number)) written |= 1u << kind;
    }
    return written;
}

static void CheckPermanentSubscription(WBEM_SERVICES *services)
{
    static const struct { const char *Name; HRESULT Answer; DWORD Coming; } cases[] = {
        { "its maker may",              S_OK_,                  THOSE_HE_MAY_GET },
        { "as the events say",          WBEM_S_SUBJECT_TO_SDS_, THOSE_HE_MAY_GET },
        { "its maker may not",          WBEM_E_ACCESS_DENIED_,  0 }
    };
    static MARK mark = { L"xpwmic8.txt", "", { 0 }, 0, FALSE };
    static WCHAR content[TEXT_CHARACTERS];
    static GUARD guard;
    WBEM_SERVICES *subscriptions = NULL;
    USER_OF_TOKEN own;
    REGISTRAR *registrar;
    DWORD index, first, seconds, written = 0;
    g_part = "decoupled guard, a permanent subscription";
    if (!Same("root\\subscription", (DWORD)Connect(L"root\\subscription", &subscriptions), 0)) return;
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        Info(cases[index].Name, (DWORD)cases[index].Answer);
        Begin(&guard, cases[index].Answer);
        registrar = Register(&guard, &kGuarding, FALSE);
        if (registrar == NULL) break;
        PrepareMark(&mark);
        Subscribe(subscriptions, &kGuarding, mark.Path);
        if (Check(WaitFor(&guard.Asked, 1), "it is asked", (DWORD)guard.Asked)) {
            SameText("the query it was asked about", guard.Query, kGuarding.Query);
            Same("who it is says a SID", (DWORD)guard.SidBytes, GetOwnUser(&own) ? GetLengthSid(own.Sid) : 0);
            Check(guard.IsOwnSid, "the maker's", 0);
            Same("the call is the service's", guard.Identity, 2);
        }
        if (cases[index].Coming != 0) Check(WaitFor(&guard.Told, 1), "it is told of the query", (DWORD)guard.Told);
        else Sleep(ANSWER_WAIT_MS);
        Same("... or not", (DWORD)guard.Told, cases[index].Coming != 0);
        first = SendEvents(&guard, services, &kGuarding);
        content[0] = 0;
        for (seconds = 0, written = 0; seconds < 20 && written != cases[index].Coming; seconds++) {
            Sleep(1000);
            if (ReadMark(&mark, content, TEXT_CHARACTERS)) written = WrittenEvents(content, first);
        }
        Sleep(cases[index].Coming != 0 ? 1000 : ANSWER_WAIT_MS);                        /* one that should not come may come later */
        if (ReadMark(&mark, content, TEXT_CHARACTERS)) written = WrittenEvents(content, first);
        Same("the events the consumer gets", written, cases[index].Coming);
        EndSubscription(subscriptions);
        TakeBack(registrar);
        DeleteFileW(mark.Path);
    }
    Release(subscriptions);
}

void CheckGuard(WBEM_SERVICES *services)
{
    static GUARD guard;
    REGISTRAR *registrar;
    g_part = "decoupled guard";
    registrar = Register(&guard, &kGuarding, FALSE);
    if (registrar != NULL) {
        CheckAnswers(services, &guard);
        CheckTwoPrograms(services, &guard);
        g_part = "decoupled guard, a registration without a program";
        Begin(&guard, S_OK_);
        Listen(services, &guard, &kShared, S_OK_, THOSE_HE_MAY_GET);
        TakeBack(registrar);
    }
    CheckLaterProgram(services);
    CheckRegistration(services, &kGuardingPlain, 0);
    CheckRegistration(services, &kGuardingActing, 1);
    CheckPermanentSubscription(services);

    g_part = "decoupled guard, a provider of events only";
    Begin(&guard, WBEM_E_ACCESS_DENIED_);
    registrar = Register(&guard, &kGuarding, TRUE);
    if (registrar == NULL) return;
    Listen(services, &guard, &kGuarding, WBEM_E_ACCESS_DENIED_, 0);
    CheckQuestion(&guard, &kGuarding, 1, 0);
    Begin(&guard, S_OK_);
    Listen(services, &guard, &kGuarding, S_OK_, ALL_EVENTS);
    CheckQuestion(&guard, &kGuarding, 1, 0);
    TakeBack(registrar);
}
