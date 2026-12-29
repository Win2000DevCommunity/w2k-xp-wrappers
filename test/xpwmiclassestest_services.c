/*===========================================================================
  xpwmiclassestest_services.c -- XPWMIC.EXE /services: what the service controller tells
                                 WMI (MSFT_SCMEvent and the classes derived from it), on
                                 Windows XP and on Windows 2000 with ExWrapper.

  The test makes services that behave as they are told -- the program itself, /service
  BEHAVIOUR --, starts, pauses and stops them, lets them fail in every way it can bring
  about, and compares each event with what has happened. Then it does that a few hundred
  times, and with a listener that hangs.
===========================================================================*/
#include "xpwmiclassestest.h"

typedef struct { DWORD Type, State, Accepted, ExitCode, OwnExitCode, CheckPoint, WaitHint; } STATUS;    /* SERVICE_STATUS */
typedef struct { LPCWSTR Name; void (WINAPI *Main)(DWORD, LPWSTR *); } SERVICE_ENTRY;                    /* SERVICE_TABLE_ENTRYW */
typedef struct { DWORD Type, Delay; } FAILURE_ACTION;                                                    /* SC_ACTION */
typedef struct { DWORD ResetPeriod; LPCWSTR RebootMessage, Command; DWORD Count; const FAILURE_ACTION *Actions; } FAILURE_ACTIONS;
__declspec(dllimport) HANDLE WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) HANDLE WINAPI CreateServiceW(HANDLE manager, LPCWSTR name, LPCWSTR displayName, DWORD access, DWORD type, DWORD start,
                                                   DWORD errorControl, LPCWSTR program, LPCWSTR group, DWORD *tag, LPCWSTR dependencies,
                                                   LPCWSTR user, LPCWSTR password);
__declspec(dllimport) HANDLE WINAPI OpenServiceW(HANDLE manager, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL   WINAPI StartServiceW(HANDLE service, DWORD count, const LPCWSTR *arguments);
__declspec(dllimport) BOOL   WINAPI ControlService(HANDLE service, DWORD control, STATUS *status);
__declspec(dllimport) BOOL   WINAPI QueryServiceStatus(HANDLE service, STATUS *status);
typedef struct { LPWSTR Name, DisplayName; STATUS Status; } SERVICE_FOUND;                               /* ENUM_SERVICE_STATUSW */
__declspec(dllimport) BOOL   WINAPI EnumDependentServicesW(HANDLE service, DWORD state, SERVICE_FOUND *found, DWORD bytes, DWORD *needed,
                                                           DWORD *count);
__declspec(dllimport) BOOL   WINAPI DeleteService(HANDLE service);
__declspec(dllimport) BOOL   WINAPI CloseServiceHandle(HANDLE handle);
__declspec(dllimport) BOOL   WINAPI StartServiceCtrlDispatcherW(const SERVICE_ENTRY *entries);
__declspec(dllimport) HANDLE WINAPI RegisterServiceCtrlHandlerW(LPCWSTR name, void (WINAPI *handler)(DWORD control));
__declspec(dllimport) BOOL   WINAPI SetServiceStatus(HANDLE service, const STATUS *status);
__declspec(dllimport) BOOL   WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL   WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD bytes, DWORD *needed);
__declspec(dllimport) BOOL   WINAPI ConvertSidToStringSidW(PVOID sid, LPWSTR *text);
__declspec(dllimport) HANDLE WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) BOOL   WINAPI CopyFileW(LPCWSTR from, LPCWSTR to, BOOL failIfThere);
__declspec(dllimport) BOOL   WINAPI SetFileAttributesW(LPCWSTR file, DWORD attributes);
__declspec(dllimport) WORD   WINAPI GetUserDefaultUILanguage(void);

#define ALL_ACCESS                      0xF003Fu        /* SC_MANAGER_ALL_ACCESS; for a service 0xF01FF */
#define SERVICE_ALL_ACCESS_             0xF01FFu
#define OWN_PROCESS                     0x10u
#define DEMAND_START                    3u
#define ERROR_NORMAL_                   1u
#define FAILURE_ACTIONS_LEVEL           2u              /* SERVICE_CONFIG_FAILURE_ACTIONS */
#define ACTION_NONE                     0u
#define ACTION_RESTART                  1u
#define ACTION_RUN_COMMAND              3u
#define CONTROL_STOP                    1u
#define CONTROL_PAUSE                   2u
#define CONTROL_CONTINUE                3u
#define CONTROL_INTERROGATE             4u
#define CONTROL_OF_ITS_OWN              200u
#define STATE_STOPPED                   1u
#define STATE_START_PENDING             2u
#define STATE_RUNNING                   4u
#define STATE_PAUSED                    7u
#define ACCEPTS_STOP_AND_PAUSE          3u
#define ACTIVE_SERVICES                 1u              /* SERVICE_ACTIVE */
#define WMI_STATE_MS                    60000u          /* the longest it takes to start or to stop */
#define NO_SUCH_STATE                   99u
#define ERROR_FILE_NOT_FOUND_           2u
#define ERROR_ACCESS_DENIED_            5u
#define ERROR_INVALID_DATA_             13u
#define ERROR_SERVICE_REQUEST_TIMEOUT_  1053u
#define ERROR_SPECIFIC                  1066u           /* ERROR_SERVICE_SPECIFIC_ERROR */
#define ERROR_DEPENDENCY_FAIL           1068u
#define ERROR_LOGON_FAILED              1069u
#define ERROR_DEPENDENCY_DELETED        1075u
#define ERROR_LOGON_FAILURE_            1326u
#define OWN_ERROR                       42u
#define LANGUAGE_ENGLISH                9
#define FILE_ATTRIBUTE_NORMAL_          0x80u
#define TOKEN_QUERY_                    8u

/*---------------------------------------------------------------------------
  The program as a service.
---------------------------------------------------------------------------*/
static LPCWSTR g_behaviour;
static HANDLE g_serviceHandle, g_stopped;
static STATUS g_status = { OWN_PROCESS, STATE_START_PENDING, 0, 0, 0, 0, 0 };

static BOOL TellState(DWORD state, DWORD exitCode, DWORD ownExitCode)
{
    g_status.State = state;
    g_status.Accepted = state == STATE_RUNNING || state == STATE_PAUSED ? ACCEPTS_STOP_AND_PAUSE : 0;
    g_status.ExitCode = exitCode;
    g_status.OwnExitCode = ownExitCode;
    return SetServiceStatus(g_serviceHandle, &g_status);
}

static void WINAPI Handler(DWORD control)
{
    if (control == CONTROL_STOP) SetEvent(g_stopped);
    else if (control == CONTROL_PAUSE) TellState(STATE_PAUSED, 0, 0);
    else if (control == CONTROL_CONTINUE) TellState(STATE_RUNNING, 0, 0);
    else SetServiceStatus(g_serviceHandle, &g_status);
}

static void WINAPI ServiceMain(DWORD count, LPWSTR *arguments)
{
    (void)count; (void)arguments;
    g_stopped = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_serviceHandle = RegisterServiceCtrlHandlerW(L"", Handler);
    TellState(STATE_START_PENDING, 0, 0);
    if (Contains(g_behaviour, L"fails")) {
        TellState(STATE_STOPPED, ERROR_ACCESS_DENIED_, 0);
        return;
    }
    if (Contains(g_behaviour, L"has-its-own-error")) {
        TellState(STATE_STOPPED, ERROR_SPECIFIC, OWN_ERROR);
        return;
    }
    if (Contains(g_behaviour, L"is-confused")) TellState(NO_SUCH_STATE, 0, 0);
    TellState(STATE_RUNNING, 0, 0);
    if (Contains(g_behaviour, L"dies")) {
        Sleep(200);
        TerminateProcess(GetCurrentProcess(), 3);
    }
    WaitForSingleObject(g_stopped, 600000);
    TellState(STATE_STOPPED, 0, 0);
}

void RunAsService(LPCWSTR behaviour)
{
    SERVICE_ENTRY entries[2] = { { L"", ServiceMain }, { NULL, NULL } };
    g_behaviour = behaviour;
    StartServiceCtrlDispatcherW(entries);
}

/*---------------------------------------------------------------------------
  The services.
---------------------------------------------------------------------------*/
enum { OBEDIENT, FAILS, OWN, DIES, DIES_ONCE, DIES_BADLY, CONFUSED, MISSING, NEEDS_MISSING, NEEDS_NOBODY, NEEDS_GROUP, STRANGER, NO_SERVICE, SERVICES };
#define GROUP                           L"XpwmicGroup"
#define NOBODY                          L"XpwmicNobody"
#define STRANGERS_NAME                  L"XpwmicUser"
#define STRANGERS_PASSWORD              L"Xpwmic-1#Pw"
#define THE_WRONG_PASSWORD              L"Not-the-1#Pw"
static const struct { LPCWSTR Name, DisplayName, Behaviour, Group, Needs; } kServices[SERVICES] = {
    { L"XpwmicObedient",  L"XPWMIC, does as it is told \x00E4\x00F1\x0416", L"/service obedient" },
    { L"XpwmicFails",     L"XPWMIC, stops with an error",          L"/service fails" },
    { L"XpwmicOwn",       L"XPWMIC, has an error of its own",      L"/service has-its-own-error" },
    { L"XpwmicDies",      L"XPWMIC, dies",                         L"/service dies" },
    { L"XpwmicDiesOnce",  L"XPWMIC, dies and is started again",    L"/service dies" },
    { L"XpwmicDiesBadly", L"XPWMIC, dies and nothing helps",       L"/service dies" },
    { L"XpwmicConfused",  L"XPWMIC, is confused",                  L"/service is-confused" },
    { L"XpwmicMissing",   L"XPWMIC, has no program",               NULL, GROUP },
    { L"XpwmicNeedsIt",   L"XPWMIC, needs the one without one",    L"/service obedient", NULL, L"XpwmicMissing\0" },
    { L"XpwmicNeedsNone", L"XPWMIC, needs one there is not",       L"/service obedient", NULL, NOBODY L"\0" },
    { L"XpwmicNeedsAll",  L"XPWMIC, needs a group",                L"/service obedient", NULL, L"+" GROUP L"\0" },
    { L"XpwmicStranger",  L"XPWMIC, cannot log on",                L"/service obedient" },
    { L"XpwmicNoService", L"XPWMIC, is none",                      L"/wait 45000" },
};
static HANDLE g_manager, g_service[SERVICES];
static WCHAR g_program[TEXT_CHARACTERS], g_account[64];
static LPWSTR g_sid;                                    /* this user's */

typedef struct { LPCWSTR Name, Password; DWORD PasswordAge, Privilege; LPCWSTR Home, Comment; DWORD Flags; LPCWSTR Script; } NEW_USER;  /* USER_INFO_1 */
typedef DWORD (WINAPI *USER_ADD)(LPCWSTR server, DWORD level, BYTE *buffer, DWORD *errorParameter);
typedef DWORD (WINAPI *USER_DELETE)(LPCWSTR server, LPCWSTR name);

static void RemoveAll(void)
{
    DWORD index;
    STATUS status;
    for (index = 0; index < SERVICES; index++) {
        HANDLE service = OpenServiceW(g_manager, kServices[index].Name, SERVICE_ALL_ACCESS_);
        if (service == NULL) continue;
        ControlService(service, CONTROL_STOP, &status);
        DeleteService(service);
        CloseServiceHandle(service);
    }
    ((USER_DELETE)Function(L"netapi32.dll", "NetUserDel"))(NULL, STRANGERS_NAME);
}

static BOOL MakeAll(void)
{
    static WCHAR own[TEXT_CHARACTERS], line[TEXT_CHARACTERS];
    NEW_USER user = { STRANGERS_NAME, STRANGERS_PASSWORD, 0, 1, NULL, NULL, 0x10201, NULL };     /* script, normal account, the password never expires */
    DWORD index, made = 0;
    GetModuleFileNameW(NULL, own, TEXT_CHARACTERS);
    GetWindowsDirectoryW(g_program, TEXT_CHARACTERS);
    Append(g_program, L"\\xpwmicsv.exe");
    SetFileAttributesW(g_program, FILE_ATTRIBUTE_NORMAL_);
    if (!Check(CopyFileW(own, g_program, FALSE), "a copy of this program", GetLastError())) return FALSE;
    SetFileAttributesW(g_program, FILE_ATTRIBUTE_NORMAL_);
    Same("a user", ((USER_ADD)Function(L"netapi32.dll", "NetUserAdd"))(NULL, 1, (BYTE *)&user, NULL), 0);
    memcpy(g_account, L".\\" STRANGERS_NAME, sizeof(L".\\" STRANGERS_NAME));
    for (index = 0; index < SERVICES; index++) {
        SetText(line, L"\"");
        Append(line, g_program);
        if (kServices[index].Behaviour == NULL) Append(line, L".missing");
        Append(line, L"\" ");
        if (kServices[index].Behaviour != NULL) Append(line, kServices[index].Behaviour);
        g_service[index] = CreateServiceW(g_manager, kServices[index].Name, kServices[index].DisplayName, SERVICE_ALL_ACCESS_, OWN_PROCESS,
                                          DEMAND_START, ERROR_NORMAL_, line, kServices[index].Group, NULL, kServices[index].Needs,
                                          index == STRANGER ? g_account : NULL, index == STRANGER ? THE_WRONG_PASSWORD : NULL);
        if (g_service[index] != NULL) made++;
        else CheckNamed(FALSE, "is made", kServices[index].Name, GetLastError());
    }
    return Same("the services", made, SERVICES);
}

/* What is done when a service has died: the first time, the second and all later ones. */
static void SetActions(DWORD service, DWORD first, DWORD delay, DWORD second, LPCWSTR command)
{
    typedef BOOL (WINAPI *CHANGE_CONFIG)(HANDLE service, DWORD level, const void *information);
    FAILURE_ACTION actions[2] = { { first, delay }, { second, 0 } };
    FAILURE_ACTIONS all = { 3600, NULL, command, 2, actions };
    CHANGE_CONFIG change = (CHANGE_CONFIG)Function(L"advapi32.dll", "ChangeServiceConfig2W");
    CheckNamed(change(g_service[service], FAILURE_ACTIONS_LEVEL, &all), "actions are set", kServices[service].Name, GetLastError());
}

static BOOL AwaitStateOf(HANDLE service, DWORD state, DWORD milliseconds)
{
    STATUS status;
    DWORD begun = GetTickCount();
    do {
        if (QueryServiceStatus(service, &status) && status.State == state) return TRUE;
        Sleep(5);
    } while (GetTickCount() - begun < milliseconds);
    return FALSE;
}

static BOOL AwaitState(DWORD service, DWORD state, DWORD milliseconds) { return AwaitStateOf(g_service[service], state, milliseconds); }

/*---------------------------------------------------------------------------
  The WMI service itself.
---------------------------------------------------------------------------*/
static BOOL StopIt(HANDLE service)
{
    STATUS status;
    return ControlService(service, CONTROL_STOP, &status) && AwaitStateOf(service, STATE_STOPPED, WMI_STATE_MS);
}

static BOOL StartIt(HANDLE service) { return StartServiceW(service, 0, NULL) && AwaitStateOf(service, STATE_RUNNING, WMI_STATE_MS); }

BOOL RestartWmi(void)
{
    static union { SERVICE_FOUND Service; BYTE Room[8192]; } found;
    HANDLE manager = OpenSCManagerW(NULL, NULL, ALL_ACCESS), wmi = OpenServiceW(manager, L"WinMgmt", SERVICE_ALL_ACCESS_), dependent;
    DWORD needed, count = 0, index, begun = GetTickCount();
    BOOL isGood;
    EnumDependentServicesW(wmi, ACTIVE_SERVICES, &found.Service, sizeof(found), &needed, &count);
    for (index = 0, isGood = wmi != NULL; index < count; index++) {     /* the last one started comes first */
        dependent = OpenServiceW(manager, (&found.Service)[index].Name, SERVICE_ALL_ACCESS_);
        isGood = StopIt(dependent) && isGood;
        CloseServiceHandle(dependent);
    }
    isGood = StopIt(wmi) && isGood;
    isGood = StartIt(wmi) && isGood;
    while (index-- != 0) {
        dependent = OpenServiceW(manager, (&found.Service)[index].Name, SERVICE_ALL_ACCESS_);
        isGood = StartIt(dependent) && isGood;
        CloseServiceHandle(dependent);
    }
    CloseServiceHandle(wmi);
    CloseServiceHandle(manager);
    Release(g_cimv2);
    if (EXWMI_FAILED(Connect(L"root\\cimv2", &g_cimv2))) isGood = FALSE;
    return Check(isGood, "the WMI service is stopped and started", GetTickCount() - begun);
}

/* The service reads the time when it starts. */
BOOL RestartWmiWith(LPCWSTR letGoTime, BSTR *formerTime)
{
    WBEM_SERVICES *root = NULL;
    WBEM_OBJECT *setting;
    BSTR former;
    HRESULT result;
    if (!Same("the namespace root", (DWORD)Connect(L"root", &root), 0)) return FALSE;
    setting = GetOne(root, L"__EventProviderCacheControl=@");
    former = setting != NULL ? TextOf(setting, L"ClearAfter") : NULL;
    result = former != NULL ? PutText(setting, L"ClearAfter", letGoTime) : WBEM_E_NOT_FOUND_;
    if (EXWMI_SUCCEEDED(result)) result = root->Methods->PutInstance(root, setting, 0, NULL, NULL);
    CheckNamed(result == S_OK_, "the time after which a provider is let go was", former, (DWORD)result);
    Release(setting);
    Release(root);
    if (formerTime != NULL) *formerTime = former;
    else SysFreeString(former);
    return result == S_OK_ && RestartWmi();
}

/*---------------------------------------------------------------------------
  The events.
---------------------------------------------------------------------------*/
#define VALUES_AT_MOST 5
#define EXPECTED_AT_MOST 8
typedef struct { LPCWSTR Property, Text; DWORD Number; } VALUE;                 /* Text NULL: a number */
typedef struct { LPCWSTR ClassName; VALUE Values[VALUES_AT_MOST]; } EXPECTED;
#define ANY_TEXT                        L"*"
static WBEM_ENUMERATOR *g_listener;
static DWORD g_order[EXPECTED_AT_MOST];                 /* which one it was, from 1 */

static BOOL Listen(LPCWSTR query)
{
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(query);
    HRESULT result = g_cimv2->Methods->ExecNotificationQuery(g_cimv2, language, text, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_, NULL,
                                                             (PVOID *)&g_listener);
    SysFreeString(language);
    SysFreeString(text);
    if (EXWMI_FAILED(result)) g_listener = NULL;
    return Same("somebody listens", (DWORD)result, 0);
}

static void StopListening(void) { Release(g_listener); g_listener = NULL; }

/* The next event about one of the test's services, or NULL. */
static WBEM_OBJECT *NextEvent(DWORD milliseconds)
{
    DWORD begun = GetTickCount(), passed;
    while ((passed = GetTickCount() - begun) < milliseconds) {
        WBEM_OBJECT *event = NULL;
        ULONG count = 0;
        BSTR service;
        BOOL isOurs;
        HRESULT result = g_listener->Methods->Next(g_listener, (LONG)(milliseconds - passed), 1, &event, &count);
        if (EXWMI_FAILED(result)) {
            Same("the listener hears", (DWORD)result, 0);
            return NULL;
        }
        if (count == 0) continue;
        service = TextOf(event, L"Service");
        isOurs = service != NULL && Contains(service, L"XPWMIC");
        SysFreeString(service);
        if (isOurs) return event;
        Release(event);
    }
    return NULL;
}

static BOOL IsEnglish(void) { return (GetUserDefaultUILanguage() & 0x3FF) == LANGUAGE_ENGLISH; }

/* The controller's words are in the language of Windows. */
static BOOL IsAsExpected(WBEM_OBJECT *event, const VALUE *value)
{
    BSTR text;
    BOOL isSame;
    if (value->Text == NULL) return HasValue(event, value->Property) && NumberIn(event, value->Property) == value->Number;
    text = TextOf(event, value->Property);
    isSame = text != NULL && (value->Text[0] == '*' || (lstrcmpW(value->Property, L"Control") == 0 && !IsEnglish()) ? text[0] != 0
                                                                                                    : lstrcmpW(text, value->Text) == 0);
    SysFreeString(text);
    return isSame;
}

static BOOL IsTheExpected(WBEM_OBJECT *event, const EXPECTED *expected)
{
    BSTR className = TextOf(event, L"__CLASS");
    BOOL isIt = className != NULL && lstrcmpiW(className, expected->ClassName) == 0;
    DWORD index;
    SysFreeString(className);
    for (index = 0; isIt && index < VALUES_AT_MOST && expected->Values[index].Property != NULL; index++) isIt = IsAsExpected(event, &expected->Values[index]);
    return isIt;
}

static void ShowEvent(WBEM_OBJECT *event)
{
    BSTR text = NULL;
    if (EXWMI_SUCCEEDED(event->Methods->GetObjectText(event, 0, &text))) InfoText("this event", text);
    SysFreeString(text);
}

/* These events come, in any order, and no other one about the test's services. */
static void Expect(const EXPECTED *expected, DWORD count, DWORD milliseconds)
{
    BOOL isThere[EXPECTED_AT_MOST] = { FALSE };
    DWORD index, found = 0, unexpected = 0;
    WBEM_OBJECT *event;
    while ((event = NextEvent(found < count ? milliseconds : 400)) != NULL) {
        for (index = 0; index < count; index++) if (!isThere[index] && IsTheExpected(event, &expected[index])) break;
        if (index < count) {
            isThere[index] = TRUE;
            g_order[index] = ++found;
        } else {
            unexpected++;
            ShowEvent(event);
        }
        Release(event);
    }
    for (index = 0; index < count; index++) CheckNamed(isThere[index], "this event comes", expected[index].ClassName, index);
    Same("and no other one", unexpected, 0);
}

#define CONTROL_EVENT(which, word) \
    { L"MSFT_NetServiceControlSuccess", { { L"Service", kServices[which].DisplayName }, { L"Control", word }, { L"sid", g_sid } } }
#define STATE_EVENT(which, word) \
    { L"MSFT_NetServiceStatusSuccess", { { L"Service", kServices[which].DisplayName }, { L"Control", word } } }
#define EXPECT(...) do { \
    const EXPECTED expected[] = { __VA_ARGS__ }; \
    Expect(expected, sizeof(expected) / sizeof(expected[0]), 20000); \
} while (0)

static void Start(DWORD service, DWORD error)
{
    BOOL hasStarted = StartServiceW(g_service[service], 0, NULL);
    CheckNamed((hasStarted ? 0 : GetLastError()) == error, "is started", kServices[service].Name, hasStarted ? 0 : GetLastError());
}

static void Tell(DWORD service, DWORD control)
{
    STATUS status;
    BOOL isTold = ControlService(g_service[service], control, &status);
    CheckNamed(isTold, "is told", kServices[service].Name, isTold ? 0 : GetLastError());
}

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
static const struct { LPCWSTR Name; DWORD EventId, EventType; LPCWSTR Members; } kClasses[] = {
    { L"MSFT_NetBadAccount",                0xC0001B60, 1, L"" },
    { L"MSFT_NetCallToFunctionFailed",      0xC0001B5D, 1, L"FunctionName Error" },
    { L"MSFT_NetCallToFunctionFailedII",    0xC0001B5E, 1, L"FunctionName Argument Error" },
    { L"MSFT_NetFirstLogonFailed",          0xC0001B65, 1, L"Error" },
    { L"MSFT_NetRevertedToLastKnownGood",   0xC0001B5F, 1, L"" },
    { L"MSFT_NetConnectionTimeout",         0xC0001B61, 1, L"Milliseconds Service" },
    { L"MSFT_NetReadfileTimeout",           0xC0001B62, 1, L"Milliseconds" },
    { L"MSFT_NetTransactTimeout",           0xC0001B63, 1, L"Milliseconds Service" },
    { L"MSFT_NetTransactInvalid",           0xC0001B64, 1, L"" },
    { L"MSFT_NetServiceCrash",              0xC0001B77, 1, L"Service TimesFailed ActionDelay ActionType Action" },
    { L"MSFT_NetServiceCrashNoAction",      0xC0001B7A, 1, L"Service TimesFailed" },
    { L"MSFT_NetServiceNotInteractive",     0xC0001B76, 1, L"Service" },
    { L"MSFT_NetServiceRecoveryFailed",     0xC0001B78, 1, L"ActionType Action Service Error" },
    { L"MSFT_NetInvalidDriverDependency",   0xC0001B67, 1, L"Driver" },
    { L"MSFT_NetServiceStartFailed",        0xC0001B58, 1, L"Service Error" },
    { L"MSFT_NetServiceStartFailedII",      0xC0001B59, 1, L"Service DependedOnService Error" },
    { L"MSFT_NetCircularDependencyDemand",  0xC0001B69, 1, L"Service" },
    { L"MSFT_NetCircularDependencyAuto",    0xC0001B6A, 1, L"" },
    { L"MSFT_NetServiceStartFailedNone",    0xC0001B5B, 1, L"Service NonExistingService" },
    { L"MSFT_NetDependOnLaterService",      0xC0001B6B, 1, L"Service" },
    { L"MSFT_NetServiceStartFailedGroup",   0xC0001B5A, 1, L"Service Group" },
    { L"MSFT_NetDependOnLaterGroup",        0xC0001B6B, 1, L"Service" },
    { L"MSFT_NetServiceStartHung",          0xC0001B6E, 1, L"Service" },
    { L"MSFT_NetSevereServiceFailed",       0xC0001B6D, 1, L"Service" },
    { L"MSFT_NetTakeOwnership",             0xC0001B74, 1, L"RegistryKey" },
    { L"MSFT_NetBadServiceState",           0xC0001B68, 1, L"Service State" },
    { L"MSFT_NetServiceExitFailed",         0xC0001B6F, 1, L"Service Error" },
    { L"MSFT_NetServiceExitFailedSpecific", 0xC0001B70, 1, L"Service Error" },
    { L"MSFT_NetBootSystemDriversFailed",   0xC0001B72, 1, L"DriverList" },
    { L"MSFT_NetServiceControlSuccess",     0x40001B7B, 4, L"Service Control sid" },
    { L"MSFT_NetServiceStatusSuccess",      0x40001B7C, 4, L"Service Control" },
    { L"MSFT_NetServiceConfigBackoutFailed", 0xC0001B7D, 1, L"Service ConfigField" },
    { L"MSFT_NetFirstLogonFailedII",        0xC0001B7E, 1, L"Service Account Error" },
};

static DWORD QualifierNumber(WBEM_OBJECT *classObject, LPCWSTR name)
{
    QUALIFIER_SET *qualifiers;
    WMI_VALUE value = { 0 };
    DWORD number = 0;
    if (EXWMI_FAILED(classObject->Methods->GetQualifierSet(classObject, (PVOID *)&qualifiers))) return 0;
    if (EXWMI_SUCCEEDED(qualifiers->Methods->Get(qualifiers, name, 0, &value, NULL)))
        number = value.Kind == VT_I4_ ? (DWORD)value.Number : value.Kind == VT_BSTR_ ? NumberOf(value.Text) : 0;     /* a text above 0x7FFFFFFF */
    VariantClear(&value);
    Release(qualifiers);
    return number;
}

static void CheckEventClasses(void)
{
    DWORD index;
    WBEM_OBJECT *registration;
    g_part = "services' classes";
    for (index = 0; index < sizeof(kClasses) / sizeof(kClasses[0]); index++) {
        WBEM_OBJECT *classObject = GetOne(g_cimv2, kClasses[index].Name);
        if (!CheckNamed(classObject != NULL, "the class", kClasses[index].Name, 0)) continue;
        CheckNamed(classObject->Methods->InheritsFrom(classObject, L"MSFT_SCMEventLogEvent") == S_OK_ &&
                   classObject->Methods->InheritsFrom(classObject, L"MSFT_SCMEvent") == S_OK_ &&
                   classObject->Methods->InheritsFrom(classObject, L"__ExtrinsicEvent") == S_OK_, "what it is derived from", kClasses[index].Name, 0);
        CheckNamed(QualifierNumber(classObject, L"EventId") == kClasses[index].EventId, "its number", kClasses[index].Name,
                   QualifierNumber(classObject, L"EventId"));
        CheckNamed(QualifierNumber(classObject, L"EventType") == kClasses[index].EventType, "its type", kClasses[index].Name,
                   QualifierNumber(classObject, L"EventType"));
        if (kClasses[index].Members[0] != 0) CheckMembers(classObject, kClasses[index].Members);
        Release(classObject);
    }
    registration = FindOne(g_cimv2, L"SELECT * FROM __Win32Provider WHERE Name = \"SCM Event Provider\"");
    if (Check(registration != NULL, "the provider", 0)) {
        BSTR model = TextOf(registration, L"HostingModel");
        SameText("its hosting model", model, L"Decoupled:NonCOM");
        SysFreeString(model);
        Release(registration);
    }
}

/*---------------------------------------------------------------------------
  One after the other.
---------------------------------------------------------------------------*/
static void CheckObedient(const char *part)
{
    g_part = part;
    Start(OBEDIENT, 0);
    EXPECT(CONTROL_EVENT(OBEDIENT, L"start"), STATE_EVENT(OBEDIENT, L"running"));
    Tell(OBEDIENT, CONTROL_PAUSE);
    EXPECT(CONTROL_EVENT(OBEDIENT, L"pause"), STATE_EVENT(OBEDIENT, L"paused"));
    Tell(OBEDIENT, CONTROL_CONTINUE);
    EXPECT(CONTROL_EVENT(OBEDIENT, L"continue"), STATE_EVENT(OBEDIENT, L"running"));
    Tell(OBEDIENT, CONTROL_INTERROGATE);
    Tell(OBEDIENT, CONTROL_OF_ITS_OWN);
    Expect(NULL, 0, 0);                                 /* of these it says nothing */
    Tell(OBEDIENT, CONTROL_STOP);
    EXPECT(CONTROL_EVENT(OBEDIENT, L"stop"), STATE_EVENT(OBEDIENT, L"stopped"));
}

static void CheckFailing(void)
{
    LPCWSTR lost = g_program;
    static WCHAR command[TEXT_CHARACTERS];

    g_part = "services with errors";
    Start(FAILS, 0);
    EXPECT(CONTROL_EVENT(FAILS, L"start"), STATE_EVENT(FAILS, L"stopped"),
           { L"MSFT_NetServiceExitFailed", { { L"Service", kServices[FAILS].DisplayName }, { L"Error", NULL, ERROR_ACCESS_DENIED_ } } });
    Check(g_order[1] < g_order[2], "the state comes before the error", g_order[1]);
    Start(OWN, 0);
    EXPECT(CONTROL_EVENT(OWN, L"start"), STATE_EVENT(OWN, L"stopped"),
           { L"MSFT_NetServiceExitFailedSpecific", { { L"Service", kServices[OWN].DisplayName }, { L"Error", NULL, OWN_ERROR } } });
    Start(CONFUSED, 0);
    EXPECT(CONTROL_EVENT(CONFUSED, L"start"), STATE_EVENT(CONFUSED, L"running"),
           { L"MSFT_NetBadServiceState", { { L"Service", kServices[CONFUSED].DisplayName }, { L"State", NULL, NO_SUCH_STATE } } });
    Tell(CONFUSED, CONTROL_STOP);
    EXPECT(CONTROL_EVENT(CONFUSED, L"stop"), STATE_EVENT(CONFUSED, L"stopped"));

    g_part = "services that die";
    Start(DIES, 0);
    EXPECT(CONTROL_EVENT(DIES, L"start"), STATE_EVENT(DIES, L"running"),
           { L"MSFT_NetServiceCrashNoAction", { { L"Service", kServices[DIES].DisplayName }, { L"TimesFailed", NULL, 1 } } });
    Start(DIES, 0);
    EXPECT(CONTROL_EVENT(DIES, L"start"), STATE_EVENT(DIES, L"running"),
           { L"MSFT_NetServiceCrashNoAction", { { L"Service", kServices[DIES].DisplayName }, { L"TimesFailed", NULL, 2 } } });
    SetActions(DIES_ONCE, ACTION_RESTART, 500, ACTION_NONE, NULL);
    Start(DIES_ONCE, 0);
    EXPECT(CONTROL_EVENT(DIES_ONCE, L"start"), STATE_EVENT(DIES_ONCE, L"running"),
           { L"MSFT_NetServiceCrash", { { L"Service", kServices[DIES_ONCE].DisplayName }, { L"TimesFailed", NULL, 1 }, { L"ActionDelay", NULL, 500 },
                                        { L"ActionType", NULL, ACTION_RESTART }, { L"Action", ANY_TEXT } } },
           STATE_EVENT(DIES_ONCE, L"running"),
           { L"MSFT_NetServiceCrashNoAction", { { L"Service", kServices[DIES_ONCE].DisplayName }, { L"TimesFailed", NULL, 2 } } });
    SetText(command, lost);
    Append(command, L".missing");
    SetActions(DIES_BADLY, ACTION_RUN_COMMAND, 0, ACTION_NONE, command);
    Start(DIES_BADLY, 0);
    EXPECT(CONTROL_EVENT(DIES_BADLY, L"start"), STATE_EVENT(DIES_BADLY, L"running"),
           { L"MSFT_NetServiceCrash", { { L"Service", kServices[DIES_BADLY].DisplayName }, { L"TimesFailed", NULL, 1 }, { L"ActionDelay", NULL, 0 },
                                        { L"ActionType", NULL, ACTION_RUN_COMMAND }, { L"Action", ANY_TEXT } } },
           { L"MSFT_NetServiceRecoveryFailed", { { L"Service", kServices[DIES_BADLY].DisplayName }, { L"ActionType", NULL, ACTION_RUN_COMMAND },
                                                 { L"Action", ANY_TEXT }, { L"Error", NULL, ERROR_FILE_NOT_FOUND_ } } });
}

static void CheckNotStarting(void)
{
    static const VALUE missing[2] = { { L"Service", L"XPWMIC, has no program" }, { L"Error", NULL, ERROR_FILE_NOT_FOUND_ } };

    g_part = "services that do not start";
    Start(MISSING, ERROR_FILE_NOT_FOUND_);
    EXPECT({ L"MSFT_NetServiceStartFailed", { missing[0], missing[1] } });
    Start(NEEDS_MISSING, ERROR_DEPENDENCY_FAIL);
    EXPECT({ L"MSFT_NetServiceStartFailed", { missing[0], missing[1] } },
           { L"MSFT_NetServiceStartFailedII", { { L"Service", kServices[NEEDS_MISSING].DisplayName }, { L"DependedOnService", kServices[MISSING].DisplayName },
                                                { L"Error", NULL, ERROR_FILE_NOT_FOUND_ } } });
    Start(NEEDS_NOBODY, ERROR_DEPENDENCY_DELETED);
    EXPECT({ L"MSFT_NetServiceStartFailedNone", { { L"Service", kServices[NEEDS_NOBODY].DisplayName }, { L"NonExistingService", NOBODY } } });
    Start(NEEDS_GROUP, ERROR_DEPENDENCY_FAIL);
    EXPECT({ L"MSFT_NetServiceStartFailed", { missing[0], missing[1] } },
           { L"MSFT_NetServiceStartFailedGroup", { { L"Service", kServices[NEEDS_GROUP].DisplayName }, { L"Group", GROUP } } });
    Start(STRANGER, ERROR_LOGON_FAILED);
    EXPECT({ L"MSFT_NetFirstLogonFailedII", { { L"Service", kServices[STRANGER].Name }, { L"Account", g_account }, { L"Error", NULL, ERROR_LOGON_FAILURE_ } } },
           { L"MSFT_NetServiceStartFailed", { { L"Service", kServices[STRANGER].DisplayName }, { L"Error", NULL, ERROR_LOGON_FAILED } } });
    Start(NO_SERVICE, ERROR_SERVICE_REQUEST_TIMEOUT_);
    EXPECT({ L"MSFT_NetConnectionTimeout", { { L"Service", kServices[NO_SERVICE].DisplayName }, { L"Milliseconds", NULL, 30000 } } },
           { L"MSFT_NetServiceStartFailed", { { L"Service", kServices[NO_SERVICE].DisplayName }, { L"Error", NULL, ERROR_SERVICE_REQUEST_TIMEOUT_ } } });
}

/*---------------------------------------------------------------------------
  Many, and listeners that come, go and hang.
---------------------------------------------------------------------------*/
#define TIMES                           100u
#define EVENTS_EACH_TIME                4u              /* start, running, stop, stopped */

/* A service is started and stopped, so many times; how long that took. */
static DWORD StartAndStop(DWORD times)
{
    DWORD begun = GetTickCount(), time, failed = 0;
    STATUS status;
    for (time = 0; time < times; time++) {
        if (!StartServiceW(g_service[OBEDIENT], 0, NULL) || !AwaitState(OBEDIENT, STATE_RUNNING, 20000)) failed++;
        if (!ControlService(g_service[OBEDIENT], CONTROL_STOP, &status) || !AwaitState(OBEDIENT, STATE_STOPPED, 20000)) failed++;
    }
    Same("starts and stops that failed", failed, 0);
    return GetTickCount() - begun;
}

static HANDLE g_letGo;
static void Hang(WBEM_OBJECT *event, PVOID context) { (void)event; (void)context; WaitForSingleObject(g_letGo, 120000); }

static void CheckMany(void)
{
    static const WCHAR controller[] = L"Name='services.exe'";
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(L"SELECT * FROM MSFT_SCMEvent");
    DWORD events = 0, alone, listened, hanging;
    TEST_SINK *sink;
    WBEM_OBJECT *event;
    HELD before, after;

    g_part = "services, many times";
    StopListening();
    alone = StartAndStop(TIMES);
    before = HeldBy(controller);
    Listen(L"SELECT * FROM MSFT_SCMEvent");
    Expect(NULL, 0, 0);                                 /* what happened before is over */
    listened = StartAndStop(TIMES);
    while (events < TIMES * EVENTS_EACH_TIME && (event = NextEvent(20000)) != NULL) {
        events++;
        Release(event);
    }
    Same("events", events, TIMES * EVENTS_EACH_TIME);
    Expect(NULL, 0, 0);
    StopListening();
    after = HeldBy(controller);
    Info("milliseconds with nobody", alone);
    Info("milliseconds with a listener", listened);
    Info("the controller's handles before", before.Handles);
    Info("the controller's handles after", after.Handles);
    Info("the controller's kilobytes before", before.Kilobytes);
    Info("the controller's kilobytes after", after.Kilobytes);
    Check(after.Handles < before.Handles + 50, "the controller's handles", after.Handles);

    g_part = "services, a listener that hangs";
    g_letGo = CreateEventW(NULL, TRUE, FALSE, NULL);
    sink = MakeSink(Hang, NULL);
    Same("it listens", (DWORD)g_cimv2->Methods->ExecNotificationQueryAsync(g_cimv2, language, query, 0, NULL, sink), 0);
    hanging = StartAndStop(TIMES);
    Info("milliseconds", hanging);
    Check(hanging < 2 * alone + 5000, "the controller does not wait for it", hanging);
    SetEvent(g_letGo);
    Sleep(500);
    g_cimv2->Methods->CancelAsyncCall(g_cimv2, sink);
    sink->Methods->Release(sink);

    g_part = "services, one kind of event";
    Listen(L"SELECT * FROM MSFT_NetServiceStatusSuccess");
    StartAndStop(1);
    EXPECT(STATE_EVENT(OBEDIENT, L"running"), STATE_EVENT(OBEDIENT, L"stopped"));
    StopListening();
    SysFreeString(query);
    SysFreeString(language);
}

/* The controller's events come from a provider in its own process, which finds the next WMI
   service by itself. */
static void CheckAfterRestart(void)
{
    g_part = "services, the WMI service restarted";
    if (!RestartWmi() || !Listen(L"SELECT * FROM MSFT_SCMEvent")) return;
    Expect(NULL, 0, 0);                                 /* that of the WMI service's start may come yet */
    CheckObedient(g_part);
    StopListening();
}

static LPWSTR OwnSid(void)
{
    struct { PVOID Sid; DWORD Attributes; BYTE Room[80]; } user;
    HANDLE token;
    LPWSTR text = NULL;
    DWORD bytes;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token)) return NULL;
    if (!GetTokenInformation(token, 1, &user, sizeof(user), &bytes) || !ConvertSidToStringSidW(user.Sid, &text)) text = NULL;
    CloseHandle(token);
    return text;
}

void CheckServices(void)
{
    DWORD index;
    CheckEventClasses();
    g_part = "services";
    g_sid = OwnSid();
    g_manager = OpenSCManagerW(NULL, NULL, ALL_ACCESS);
    if (!Check(g_manager != NULL && g_sid != NULL, "the controller", GetLastError())) return;
    RemoveAll();
    if (MakeAll() && Listen(L"SELECT * FROM MSFT_SCMEvent")) {
        CheckObedient("services started and stopped");
        CheckFailing();
        CheckNotStarting();
        CheckMany();
        CheckAfterRestart();
    }
    g_part = "services";
    for (index = 0; index < SERVICES; index++) if (g_service[index] != NULL) CloseServiceHandle(g_service[index]);
    RemoveAll();
    CloseServiceHandle(g_manager);
    LocalFree(g_sid);
    for (index = 0; index < 20 && !DeleteFileW(g_program); index++) Sleep(500);
    Check(index < 20, "the copy is removed", GetLastError());
}
