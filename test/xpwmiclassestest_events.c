/*===========================================================================
  xpwmiclassestest_events.c -- XPWMIC.EXE /events: what WMI tells a program that
                               something has happened.
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) BOOL WINAPI DefineDosDeviceW(DWORD, LPCWSTR, LPCWSTR);
__declspec(dllimport) DWORD WINAPI GetLogicalDrives(VOID);
__declspec(dllimport) DWORD WINAPI ResumeThread(HANDLE);
__declspec(dllimport) BOOL WINAPI ProcessIdToSessionId(DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL WINAPI GetTokenInformation(HANDLE, DWORD, PVOID, DWORD, DWORD *);
#define DDD_REMOVE_DEFINITION_      2u
#define EVENT_WAIT_MS               20000u

/*---------------------------------------------------------------------------
  Waiting for one event: those that come are compared with what is expected, and
  the first that fits is kept.
---------------------------------------------------------------------------*/
typedef struct {
    LPCWSTR NumberProperty; DWORD Number;       /* both have to be as said: a number ...        */
    LPCWSTR TextProperty, Text;                 /* ... and (when it is given) a part of a text  */
    HANDLE  Came;
    WBEM_OBJECT *volatile Event;
} EXPECTED;

static void Compare(WBEM_OBJECT *event, PVOID context)
{
    EXPECTED *expected = (EXPECTED *)context;
    BSTR text = expected->TextProperty != NULL ? TextOf(event, expected->TextProperty) : NULL;
    if ((expected->NumberProperty == NULL || NumberIn(event, expected->NumberProperty) == expected->Number) &&
        (expected->TextProperty == NULL || Contains(text, expected->Text)) && expected->Event == NULL) {
        event->Methods->AddRef(event);
        expected->Event = event;
        SetEvent(expected->Came);
    }
    SysFreeString(text);
}

static TEST_SINK *ListenWith(void (*onEvent)(WBEM_OBJECT *, PVOID), PVOID context, LPCWSTR query)
{
    TEST_SINK *sink = MakeSink(onEvent, context);
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(query);
    HRESULT result = g_cimv2->Methods->ExecNotificationQueryAsync(g_cimv2, language, text, 0, NULL, sink);
    CheckNamed(result == S_OK_, "listens:", query, (DWORD)result);
    SysFreeString(text);
    SysFreeString(language);
    return sink;
}

static TEST_SINK *Listen(LPCWSTR query, EXPECTED *expected)
{
    expected->Came = CreateEventW(NULL, TRUE, FALSE, NULL);
    return ListenWith(Compare, expected, query);
}

static BOOL Came(EXPECTED *expected, const char *check)
{
    DWORD start = GetTickCount();
    BOOL came = WaitForSingleObject(expected->Came, EVENT_WAIT_MS) == WAIT_OBJECT_0_;
    return Check(came, check, GetTickCount() - start);
}

static void StopListening(TEST_SINK *sink, EXPECTED *expected)
{
    g_cimv2->Methods->CancelAsyncCall(g_cimv2, sink);
    WaitForSink(sink, 5000);
    Release(sink);
    if (expected == NULL) return;
    Release(expected->Event);
    CloseHandle(expected->Came);
}

/*---------------------------------------------------------------------------
  "/listen SECONDS QUERY": every event that comes, with all it says -- to look at
  what the two systems tell of the same thing.
---------------------------------------------------------------------------*/
#define NOT_THE_SYSTEMS_PROPERTIES  0x40                /* WBEM_FLAG_NONSYSTEM_ONLY */

static void ShowEvent(WBEM_OBJECT *event, PVOID context)
{
    static WCHAR line[TEXT_CHARACTERS];
    BSTR name = TextOf(event, L"__CLASS");
    WMI_VALUE value;
    (void)context;
    SetText(line, name != NULL ? name : L"?");
    SysFreeString(name);
    event->Methods->BeginEnumeration(event, NOT_THE_SYSTEMS_PROPERTIES);
    while (event->Methods->Next(event, 0, &name, &value, NULL, NULL) == S_OK_) {
        Append(line, L" ");
        Append(line, name);
        Append(line, L"=");
        if (value.Kind == VT_BSTR_) Append(line, value.Text);
        else if (value.Kind == VT_NULL_) Append(line, L"-");
        else if ((value.Kind & VT_ARRAY_) != 0) Append(line, L"[]");
        else AppendNumber(line, NumberIn(event, name));
        SysFreeString(name);
        VariantClear(&value);
    }
    event->Methods->EndEnumeration(event);
    InfoText("event", line);
}

void ListenAndShow(DWORD seconds, LPCWSTR query)
{
    TEST_SINK *sink;
    g_part = "listen";
    sink = ListenWith(ShowEvent, NULL, query);
    Info("for seconds", seconds);
    Sleep(seconds * 1000);
    StopListening(sink, NULL);
}

/*---------------------------------------------------------------------------
  The kernel's: a process of the test's own, a thread and a module of this one.
---------------------------------------------------------------------------*/
typedef struct { DWORD StackBase, StackLimit; } OWN_STACK;

/* What the thread itself knows of its stack: its TEB, right at its start. */
static DWORD WINAPI TellStack(PVOID parameter)
{
    OWN_STACK *stack = (OWN_STACK *)parameter;
    __asm__ __volatile__("movl %%fs:4, %0" : "=r"(stack->StackBase));
    __asm__ __volatile__("movl %%fs:8, %0" : "=r"(stack->StackLimit));
    return 0;
}

/* The SID of this program's user in an event's property, which holds its bytes. */
static BOOL IsOwnSid(WBEM_OBJECT *event, LPCWSTR property)
{
    static DWORD user[64];                              /* TOKEN_USER and the SID */
    HANDLE token;
    DWORD bytes = 0, index;
    const BYTE *sid;
    WMI_VALUE value;
    BOOL isOwn;
    if (!OpenProcessToken(GetCurrentProcess(), 8 /* TOKEN_QUERY */, &token)) return FALSE;
    isOwn = GetTokenInformation(token, 1 /* TokenUser */, user, sizeof(user), &bytes);
    CloseHandle(token);
    value.Kind = VT_EMPTY_;
    if (!isOwn || EXWMI_FAILED(event->Methods->Get(event, property, 0, &value, NULL, NULL))) return FALSE;
    sid = *(const BYTE *const *)user;
    bytes = 8 + sid[1] * 4u;
    isOwn = value.Kind == (VT_ARRAY_ | VT_UI1_) && value.Array->Count == bytes;
    for (index = 0; isOwn && index < bytes; index++) isOwn = ((const BYTE *)value.Array->Data)[index] == sid[index];
    VariantClear(&value);
    return isOwn;
}

/* A query about this process alone. */
static LPCWSTR OwnOnly(LPCWSTR query)
{
    static WCHAR text[TEXT_CHARACTERS];
    SetText(text, query);
    Append(text, L" WHERE ProcessID=");
    AppendNumber(text, GetCurrentProcessId());
    return text;
}

static void CheckProcessEvents(void)
{
    EXPECTED started = { L"ParentProcessID", 0, L"ProcessName", L"xpwmic", NULL, NULL };
    EXPECTED stopped = { L"ParentProcessID", 0, L"ProcessName", L"xpwmic", NULL, NULL };
    TEST_SINK *startSink, *stopSink;
    DWORD processId, session = 0;
    HANDLE child;

    g_part = "process events";
    started.Number = stopped.Number = GetCurrentProcessId();
    startSink = Listen(L"SELECT * FROM Win32_ProcessStartTrace", &started);
    stopSink = Listen(L"SELECT * FROM Win32_ProcessTrace WHERE __CLASS='Win32_ProcessStopTrace'", &stopped);
    Sleep(2000);                                        /* the kernel's events begin */
    child = StartSelf(L"/wait 60000", &processId);
    if (Came(&started, "a process starts")) {
        Same("which one", NumberIn(started.Event, L"ProcessID"), processId);
        ProcessIdToSessionId(processId, &session);
        Same("on which terminal", NumberIn(started.Event, L"SessionID"), session);
        Check(IsOwnSid(started.Event, L"Sid"), "whose it is", 0);
        Check(NumberIn(started.Event, L"PageDirectoryBase") != 0, "its page directory", NumberIn(started.Event, L"PageDirectoryBase"));
    }
    TerminateProcess(child, 4711);
    CloseHandle(child);
    if (Came(&stopped, "a process ends")) {
        Same("which one", NumberIn(stopped.Event, L"ProcessID"), processId);
        Check(IsOwnSid(stopped.Event, L"Sid"), "whose it was", 0);
    }
    StopListening(stopSink, &stopped);
    StopListening(startSink, &started);
}

static void CheckThreadEvents(void)
{
    EXPECTED started = { L"Win32StartAddr", (DWORD)(ULONG_PTR)TellStack, NULL, NULL, NULL, NULL };
    EXPECTED stopped = { L"ThreadID", 0, NULL, NULL, NULL, NULL };
    TEST_SINK *startSink, *stopSink;
    OWN_STACK stack = { 0, 0 };
    DWORD threadId = 0, base, limit;
    HANDLE thread;

    g_part = "thread events";
    startSink = Listen(OwnOnly(L"SELECT * FROM Win32_ThreadStartTrace"), &started);
    thread = CreateThread(NULL, 0, TellStack, &stack, 4 /* suspended: its id is known before it ends */, &threadId);
    stopped.Number = threadId;
    stopSink = Listen(OwnOnly(L"SELECT * FROM Win32_ThreadStopTrace"), &stopped);
    Sleep(2000);
    ResumeThread(thread);
    WaitForSingleObject(thread, EVENT_WAIT_MS);
    CloseHandle(thread);
    if (Came(&started, "a thread starts")) {
        Same("which one", NumberIn(started.Event, L"ThreadID"), threadId);
        Same("its stack's end", NumberIn(started.Event, L"UserStackBase"), stack.StackBase);
        /* The limit moves with every page the thread uses, downwards from the first. */
        limit = NumberIn(started.Event, L"UserStackLimit");
        Check(limit >= stack.StackLimit && limit < stack.StackBase, "and beginning", limit);
        base = NumberIn(started.Event, L"StackBase");
        limit = NumberIn(started.Event, L"StackLimit");
        Check(limit > 0x80000000u && base > limit && base - limit <= 0x10000, "the kernel's for it, bytes", base - limit);
        Check(NumberIn(started.Event, L"StartAddr") != 0, "where it begins", NumberIn(started.Event, L"StartAddr"));
        Same("it waits for nothing", NumberIn(started.Event, L"WaitMode"), 0xFFFFFFFFu);
    }
    if (Came(&stopped, "a thread ends")) Same("which one", NumberIn(stopped.Event, L"ThreadID"), threadId);
    StopListening(stopSink, &stopped);
    StopListening(startSink, &started);
}

static void CheckModuleEvents(void)
{
    static const WCHAR module[] = L"mscms.dll";         /* one this program has no use for */
    EXPECTED loaded = { NULL, 0, L"FileName", module, NULL, NULL };
    TEST_SINK *sink;
    HMODULE image;

    g_part = "module events";
    sink = Listen(OwnOnly(L"SELECT * FROM Win32_ModuleLoadTrace"), &loaded);
    Sleep(2000);
    image = LoadLibraryW(module);
    if (Came(&loaded, "a module is loaded")) {
        BSTR name = TextOf(loaded.Event, L"FileName");
        const BYTE *header = (const BYTE *)image;
        InfoText("its file", name);
        SysFreeString(name);
        Same("where", NumberIn(loaded.Event, L"ImageBase"), (DWORD)(ULONG_PTR)image);
        Same("its size", NumberIn(loaded.Event, L"ImageSize"), *(const DWORD *)(header + *(const DWORD *)(header + 0x3C) + 0x50));
    }
    StopListening(sink, &loaded);
}

/*---------------------------------------------------------------------------
  The clock's, a drive's, a route's.
---------------------------------------------------------------------------*/
static void CheckClockEvents(void)
{
    static WCHAR query[TEXT_CHARACTERS];
    EXPECTED second = { NULL, 0, NULL, NULL, NULL, NULL };
    TEST_SINK *sink;
    DWORD wanted = SecondAhead(6), at;
    CLOCK now;
    g_part = "clock events";
    SetText(query, L"SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Second=");
    AppendNumber(query, wanted);
    sink = Listen(query, &second);
    if (Came(&second, "a second comes")) {
        GetLocalTime(&now);
        at = (now.Second + 60 - wanted) % 60;
        Check(at <= 2, "seconds late", at);
    }
    StopListening(sink, &second);
}

static void CheckDriveEvents(void)
{
    static WCHAR folder[TEXT_CHARACTERS];
    WCHAR drive[4] = L"X:";
    EXPECTED arrived = { L"EventType", 2, L"DriveName", NULL, NULL, NULL }, left = { L"EventType", 3, L"DriveName", NULL, NULL, NULL };
    TEST_SINK *arrivedSink, *leftSink;
    g_part = "drive events";
    for (drive[0] = 'Z'; drive[0] > 'E' && (GetLogicalDrives() & (1u << (drive[0] - 'A'))) != 0; drive[0]--) { }
    arrived.Text = left.Text = drive;
    arrivedSink = Listen(L"SELECT * FROM Win32_VolumeChangeEvent WHERE EventType=2", &arrived);
    leftSink = Listen(L"SELECT * FROM Win32_DeviceChangeEvent WHERE EventType=3", &left);
    Sleep(1000);
    GetWindowsDirectoryW(folder, TEXT_CHARACTERS);
    Check(DefineDosDeviceW(0, drive, folder), "a drive appears", GetLastError());
    /* Windows XP tells only the windows of the user the drive belongs to; its
       provider runs as another one. On Windows 2000 a drive is everybody's. */
    if (IS_WINDOWS_XP()) {
        Info("is told", WaitForSingleObject(arrived.Came, 5000) == WAIT_OBJECT_0_);
        DefineDosDeviceW(DDD_REMOVE_DEFINITION_, drive, NULL);
    } else {
        Came(&arrived, "is told");
        DefineDosDeviceW(DDD_REMOVE_DEFINITION_, drive, NULL);
        Came(&left, "that it is gone, too");
    }
    StopListening(leftSink, &left);
    StopListening(arrivedSink, &arrived);
}

static void CheckRouteEvents(void)
{
    static DWORD table[4096];
    DWORD (WINAPI *forwardTable)(PVOID, DWORD *, BOOL) = (DWORD (WINAPI *)(PVOID, DWORD *, BOOL))Function(L"iphlpapi.dll", "GetIpForwardTable");
    DWORD (WINAPI *createEntry)(PVOID) = (DWORD (WINAPI *)(PVOID))Function(L"iphlpapi.dll", "CreateIpForwardEntry");
    DWORD (WINAPI *deleteEntry)(PVOID) = (DWORD (WINAPI *)(PVOID))Function(L"iphlpapi.dll", "DeleteIpForwardEntry");
    EXPECTED changed = { NULL, 0, NULL, NULL, NULL, NULL };
    DWORD bytes = sizeof(table), index, route[14];
    TEST_SINK *sink;

    g_part = "route events";
    if (forwardTable(table, &bytes, FALSE) != 0) return;
    for (index = 0; index < table[0]; index++) if (table[1 + index * 14] == 0) break;               /* the default route */
    if (index == table[0]) { Info("no gateway", 0); return; }
    memcpy(route, &table[1 + index * 14], sizeof(route));
    route[0] = 0x017100CB;                              /* 203.0.113.1 */
    route[1] = 0xFFFFFFFF;
    sink = Listen(L"SELECT * FROM Win32_IP4RouteTableEvent", &changed);
    Sleep(1000);
    Same("a route appears", createEntry(route), 0);
    Came(&changed, "is told");
    deleteEntry(route);
    StopListening(sink, &changed);
}

/* WMI looks for new processes itself, once a second, through the provider. */
static void CheckPolledEvents(void)
{
    static WCHAR query[TEXT_CHARACTERS];
    EXPECTED created = { NULL, 0, NULL, NULL, NULL, NULL };
    TEST_SINK *sink;
    DWORD processId;
    HANDLE child;
    g_part = "polled events";
    SetText(query, L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.ParentProcessId=");
    AppendNumber(query, GetCurrentProcessId());
    sink = Listen(query, &created);
    Sleep(3000);
    child = StartSelf(L"/wait 60000", &processId);
    Came(&created, "a process is seen");
    TerminateProcess(child, 0);
    CloseHandle(child);
    StopListening(sink, &created);
}

/* The provider's process ends while somebody listens, as an error in it would end it: he
   is told of what comes after that all the same. */
static void CountOwnChildren(WBEM_OBJECT *event, PVOID context)
{
    if (NumberIn(event, L"ParentProcessID") == GetCurrentProcessId()) InterlockedIncrement((LONG volatile *)context);
}

static void CheckAfterHostsEnd(void)
{
    LONG volatile told = 0;
    LONG before;
    DWORD processId, tries, start;
    TEST_SINK *sink;
    g_part = "events, the providers' process ended";
    AllowPrivilege(L"SeDebugPrivilege");
    sink = ListenWith(CountOwnChildren, (PVOID)&told, L"SELECT * FROM Win32_ProcessStartTrace");
    Sleep(2000);
    CloseHandle(StartSelf(L"/wait 100", &processId));
    for (tries = 0; tries < 100 && told == 0; tries++) Sleep(100);
    Check(told != 0, "a process starts", (DWORD)told);
    LookAtHosts(TRUE);
    start = GetTickCount();
    before = told;
    for (tries = 0; tries < 60 && told == before; tries++) {
        CloseHandle(StartSelf(L"/wait 100", &processId));
        Sleep(1000);
    }
    Check(told != before, "another one is told, too, after milliseconds", GetTickCount() - start);
    StopListening(sink, NULL);
}

/* The service ends under a listener, and the next one starts at once: a new listener gets
   each event once, whatever is left of the former provider. */
#define CHILDREN_AFTER_RESTART  5
static void CheckAfterRestart(void)
{
    static LONG volatile told, toldFormer;
    TEST_SINK *former, *sink;
    DWORD processId, index, tries;
    g_part = "events, the WMI service restarted";
    former = ListenWith(CountOwnChildren, (PVOID)&toldFormer, L"SELECT * FROM Win32_ProcessStartTrace");
    if (!RestartWmi()) return;
    sink = ListenWith(CountOwnChildren, (PVOID)&told, L"SELECT * FROM Win32_ProcessStartTrace");
    Sleep(2000);
    for (index = 0; index < CHILDREN_AFTER_RESTART; index++) CloseHandle(StartSelf(L"/wait 100", &processId));
    for (tries = 0; tries < 200 && told < CHILDREN_AFTER_RESTART; tries++) Sleep(100);
    Sleep(3000);                                                /* more than there should be would come now */
    Same("processes started, events told", (DWORD)told, CHILDREN_AFTER_RESTART);
    Same("the former listener's", (DWORD)toldFormer, 0);
    Info("how his call ended", (DWORD)former->Result);
    StopListening(sink, NULL);
    Release(former);
}

/*---------------------------------------------------------------------------
  "/changes": classes come and go while events stream and the providers' process ends again and
  again. The event system cannot hold a provider's events back while it builds itself anew for
  a change, when one of the provider's processes has ended and the next one is there already;
  Windows 2000's service and its filter proxy then waited for each other sooner or later, for
  good (modules/exwmiprv/exwmiprv_filterproxy.c). All the work is done by threads of their own:
  this one sees when they do not come to an end.
---------------------------------------------------------------------------*/
#define CHANGING_CLASS          L"XPWMICTest_Changing"
#define HOST_ENDS               15          /* ExWrapper's service sees to what is left of a host after a second at first, later after more and more */
#define STREAM_WITH_BOTH_MS     3000u
#define CHANGES_TAKE_MS         1200000u
#define STREAMING_THREADS       2
static LONG volatile g_hostEnds, g_isStreamOver, g_threadsMade, g_listenersTold;

/* Waits for a thread's end and gives its result; when it does not come the test is over: WMI answers
   nobody any more. */
static DWORD EndOf(HANDLE thread, const char *check, LONG volatile *progress)
{
    DWORD result = 0;
    BOOL hasEnded = WaitForSingleObject(thread, CHANGES_TAKE_MS) == WAIT_OBJECT_0_;
    if (!Check(hasEnded, check, (DWORD)*progress)) EndTest();
    GetExitCodeThread(thread, &result);
    CloseHandle(thread);
    return result;
}

static HRESULT ChangeClasses(WBEM_SERVICES *services, CLASS_CHANGER *changer)
{
    BSTR name = SysAllocString(CHANGING_CLASS);
    WBEM_OBJECT *changing = NULL;
    HRESULT result = services->Methods->GetObject(services, NULL, 0, NULL, (PVOID *)&changing, NULL);        /* an empty one */
    if (EXWMI_SUCCEEDED(result)) result = PutText(changing, L"__CLASS", CHANGING_CLASS);
    while (EXWMI_SUCCEEDED(result) && !changer->IsOver) {
        result = services->Methods->PutClass(services, changing, 0, NULL, NULL);
        if (EXWMI_SUCCEEDED(result)) result = services->Methods->DeleteClass(services, name, 0, NULL, NULL);
        if (EXWMI_SUCCEEDED(result)) InterlockedIncrement(&changer->Changes);
    }
    Release(changing);
    SysFreeString(name);
    return result;
}

static DWORD WINAPI ChangeClassesMeanwhile(PVOID parameter)
{
    CLASS_CHANGER *changer = (CLASS_CHANGER *)parameter;
    WBEM_SERVICES *services;
    HRESULT result;
    CoInitializeEx(NULL, 0);
    result = Connect(changer->Namespace, &services);
    if (EXWMI_SUCCEEDED(result)) {
        result = ChangeClasses(services, changer);
        Release(services);
    }
    CoUninitialize();
    return (DWORD)result;
}

void BeginClassChanges(CLASS_CHANGER *changer, LPCWSTR namespacePath)
{
    DWORD threadId;
    memset(changer, 0, sizeof(*changer));
    changer->Namespace = namespacePath;
    changer->Thread = CreateThread(NULL, 0, ChangeClassesMeanwhile, changer, 0, &threadId);
}

void EndClassChanges(CLASS_CHANGER *changer)
{
    changer->IsOver = TRUE;
    Same("the changes of classes", EndOf(changer->Thread, "they come to an end", &changer->Changes), 0);
    Check(changer->Changes > 1, "how many there were", (DWORD)changer->Changes);
}

static DWORD WINAPI MakeThreadsMeanwhile(PVOID parameter)
{
    OWN_STACK stack;
    DWORD threadId;
    HANDLE thread;
    (void)parameter;
    while (!g_isStreamOver) {
        thread = CreateThread(NULL, 0, TellStack, &stack, 0, &threadId);
        if (thread == NULL) { Sleep(10); continue; }
        WaitForSingleObject(thread, EVENT_WAIT_MS);
        CloseHandle(thread);
        InterlockedIncrement(&g_threadsMade);
    }
    return 0;
}

static void CountEvent(WBEM_OBJECT *event, PVOID context) { (void)event; InterlockedIncrement((LONG volatile *)context); }

static BOOL IsTold(LONG volatile *count, DWORD seconds)
{
    LONG before = *count;
    for (seconds *= 10; seconds != 0 && *count == before; seconds--) Sleep(100);
    return *count != before;
}

/* One listener is there all the time. Each time the host has ended another one comes at once, and has
   the service load the provider in the next host beside what it still has of the former one. */
static DWORD WINAPI EndHostsMeanwhile(PVOID parameter)
{
    static LONG volatile told[HOST_ENDS];
    TEST_SINK *sink;
    DWORD round;
    CoInitializeEx(NULL, 0);
    for (round = 0; round < HOST_ENDS; round++) {
        LookAtHosts(TRUE);
        sink = ListenWith(CountEvent, (PVOID)&told[round], OwnOnly(L"SELECT * FROM Win32_ThreadStartTrace"));
        if (IsTold(&told[round], 60)) InterlockedIncrement(&g_listenersTold);
        IsTold((LONG volatile *)parameter, 60);                         /* the one who was there before */
        Sleep(STREAM_WITH_BOTH_MS);
        StopListening(sink, NULL);
        InterlockedIncrement(&g_hostEnds);
    }
    CoUninitialize();
    return 0;
}

void CheckWhileClassesChange(void)
{
    static LONG volatile told;
    static CLASS_CHANGER changer;
    HANDLE makers[STREAMING_THREADS], ender;
    DWORD threadId, index, start;
    BOOL isTold;
    TEST_SINK *sink;
    g_part = "events while classes change";
    AllowPrivilege(L"SeDebugPrivilege");
    sink = ListenWith(CountEvent, (PVOID)&told, OwnOnly(L"SELECT * FROM Win32_ThreadStartTrace"));
    for (index = 0; index < STREAMING_THREADS; index++) makers[index] = CreateThread(NULL, 0, MakeThreadsMeanwhile, NULL, 0, &threadId);
    isTold = IsTold(&told, 30);
    Check(isTold, "threads start", (DWORD)told);
    start = GetTickCount();
    BeginClassChanges(&changer, L"root\\cimv2");
    ender = CreateThread(NULL, 0, EndHostsMeanwhile, (PVOID)&told, 0, &threadId);
    EndOf(ender, "the providers' process ends, and others listen", &g_hostEnds);
    Same("how many of these were told", (DWORD)g_listenersTold, HOST_ENDS);
    isTold = IsTold(&told, 60);
    Check(isTold, "the first one is told still", (DWORD)told);
    EndClassChanges(&changer);
    g_isStreamOver = TRUE;
    for (index = 0; index < STREAMING_THREADS; index++) EndOf(makers[index], "no more threads", &g_threadsMade);
    Info("milliseconds", GetTickCount() - start);
    Info("threads made", (DWORD)g_threadsMade);
    Info("events", (DWORD)told);
    StopListening(sink, NULL);
}

void CheckEvents(void)
{
    CheckProcessEvents();
    CheckThreadEvents();
    CheckModuleEvents();
    CheckClockEvents();
    CheckDriveEvents();
    CheckRouteEvents();
    CheckPolledEvents();
    CheckAfterHostsEnd();
    CheckAfterRestart();
}
