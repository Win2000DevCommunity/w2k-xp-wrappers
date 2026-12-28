/*===========================================================================
  xpwmiclassestest_events.c -- XPWMIC.EXE /events and /consumers: what WMI tells
                               a program that something has happened, and what it
                               does about it by itself.
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) BOOL WINAPI DefineDosDeviceW(DWORD, LPCWSTR, LPCWSTR);
__declspec(dllimport) DWORD WINAPI GetLogicalDrives(VOID);
__declspec(dllimport) DWORD WINAPI ResumeThread(HANDLE);
__declspec(dllimport) BOOL WINAPI ProcessIdToSessionId(DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL WINAPI GetTokenInformation(HANDLE, DWORD, PVOID, DWORD, DWORD *);
typedef struct { WORD Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds; } CLOCK;
__declspec(dllimport) VOID WINAPI GetLocalTime(CLOCK *);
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
/* The second in `ahead` seconds, but one that is not 0 (it would be another day's
   first one at midnight). */
static DWORD SecondAhead(DWORD ahead)
{
    CLOCK now;
    GetLocalTime(&now);
    return (now.Second + ahead) % 60;
}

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

void CheckEvents(void)
{
    CheckProcessEvents();
    CheckThreadEvents();
    CheckModuleEvents();
    CheckClockEvents();
    CheckDriveEvents();
    CheckRouteEvents();
    CheckPolledEvents();
}

/*---------------------------------------------------------------------------
  /consumers: a filter, three consumers and what binds them, in the namespace
  where the system has them. Windows 2000's filter sees the events of its own
  namespace; Windows XP's names the one it means.
---------------------------------------------------------------------------*/
#define TEST_NAME       L"XPWMICTest"

static HRESULT PutInto(WBEM_SERVICES *services, WBEM_OBJECT *object)
{
    HRESULT result = object != NULL ? services->Methods->PutInstance(services, object, 0, NULL, NULL) : E_POINTER_;
    Release(object);
    return result;
}

static WBEM_OBJECT *NewIn(WBEM_SERVICES *services, LPCWSTR className)
{
    WBEM_OBJECT *classObject = GetOne(services, className), *instance = NULL;
    if (classObject != NULL && EXWMI_FAILED(classObject->Methods->SpawnInstance(classObject, 0, &instance))) instance = NULL;
    Release(classObject);
    if (instance != NULL) PutText(instance, L"Name", TEST_NAME);
    return instance;
}

static HRESULT Bind(WBEM_SERVICES *services, LPCWSTR consumer)
{
    WBEM_OBJECT *binding = NewIn(services, L"__FilterToConsumerBinding");
    if (binding == NULL) return E_POINTER_;
    PutText(binding, L"Filter", L"__EventFilter.Name=\"" TEST_NAME L"\"");
    PutText(binding, L"Consumer", consumer);
    return PutInto(services, binding);
}

static void DeleteFrom(WBEM_SERVICES *services, LPCWSTR path)
{
    BSTR text = SysAllocString(path);
    CheckNamed(services->Methods->DeleteInstance(services, text, 0, NULL, NULL) == S_OK_, "is deleted:", path, 0);
    SysFreeString(text);
}

/* The bindings of the test's filter are found, not written: their path holds the
   others' as the system writes them. */
static void DeleteBindings(WBEM_SERVICES *services)
{
    static FOUND found;
    DWORD index;
    Find(services, L"SELECT * FROM __FilterToConsumerBinding", &found);
    for (index = 0; index < found.Count; index++) {
        BSTR filter = TextOf(found.Object[index], L"Filter"), path = TextOf(found.Object[index], L"__RELPATH");
        if (Contains(filter, TEST_NAME)) DeleteFrom(services, path);
        SysFreeString(path);
        SysFreeString(filter);
    }
    Forget(&found);
}

static BOOL IsFileThere(LPCWSTR path, char *content, DWORD capacity)
{
    HANDLE file = CreateFileW(path, GENERIC_READ_, 7, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD read = 0;
    if (file == INVALID_HANDLE_VALUE_) return FALSE;
    if (!ReadFile(file, content, capacity - 1, &read, NULL)) read = 0;
    content[read] = 0;
    CloseHandle(file);
    return read != 0;
}

void CheckConsumers(void)
{
    static WCHAR query[TEXT_CHARACTERS], logFile[TEXT_CHARACTERS], markFile[TEXT_CHARACTERS], command[TEXT_CHARACTERS];
    static char content[200];
    WMI_ARRAY *(WINAPI *createVector)(WORD, LONG, ULONG) =
        (WMI_ARRAY *(WINAPI *)(WORD, LONG, ULONG))Function(L"oleaut32.dll", "SafeArrayCreateVector");
    WBEM_SERVICES *services = NULL;
    WBEM_OBJECT *object;
    WMI_VALUE texts;
    DWORD second = SecondAhead(15), waited;
    BOOL logged = FALSE, started = FALSE, entered = FALSE;

    g_part = "consumers";
    if (!Same("their namespace", (DWORD)Connect(IS_WINDOWS_XP() ? L"root\\subscription" : L"root\\cimv2", &services), 0)) return;
    GetWindowsDirectoryW(logFile, TEXT_CHARACTERS);
    Append(logFile, L"\\xpwmic.log");
    GetWindowsDirectoryW(markFile, TEXT_CHARACTERS);
    Append(markFile, L"\\xpwmic.txt");
    DeleteFileW(logFile);
    DeleteFileW(markFile);

    SetText(query, L"SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Second=");
    AppendNumber(query, second);
    object = NewIn(services, L"__EventFilter");
    if (IS_WINDOWS_XP()) PutText(object, L"EventNamespace", L"root\\cimv2");
    PutText(object, L"QueryLanguage", L"WQL");
    PutText(object, L"Query", query);
    Same("a filter", (DWORD)PutInto(services, object), 0);

    object = NewIn(services, L"LogFileEventConsumer");
    PutText(object, L"Filename", logFile);
    PutText(object, L"Text", L"second %TargetInstance.Second%");
    Same("a log file", (DWORD)PutInto(services, object), 0);
    object = NewIn(services, L"CommandLineEventConsumer");
    GetSystemDirectoryW(command, TEXT_CHARACTERS);
    Append(command, L"\\cmd.exe /c echo second %TargetInstance.Second% > ");
    Append(command, markFile);
    PutText(object, L"CommandLineTemplate", command);
    Same("a program", (DWORD)PutInto(services, object), 0);
    object = NewIn(services, L"NTEventLogEventConsumer");
    PutText(object, L"SourceName", TEST_NAME);
    PutNumber(object, L"EventID", 4711);
    PutNumber(object, L"EventType", 4);
    PutNumber(object, L"Category", 0);
    PutNumber(object, L"NumberOfInsertionStrings", 1);
    texts.Kind = VT_ARRAY_ | VT_BSTR_;
    texts.Array = createVector(VT_BSTR_, 0, 1);
    ((BSTR *)texts.Array->Data)[0] = SysAllocString(L"second %TargetInstance.Second%");
    if (object != NULL) object->Methods->Put(object, L"InsertionStringTemplates", 0, &texts, 0);
    VariantClear(&texts);
    Same("the event log", (DWORD)PutInto(services, object), 0);
    Same("bound to the file", (DWORD)Bind(services, L"LogFileEventConsumer.Name=\"" TEST_NAME L"\""), 0);
    Same("bound to the program", (DWORD)Bind(services, L"CommandLineEventConsumer.Name=\"" TEST_NAME L"\""), 0);
    Same("bound to the event log", (DWORD)Bind(services, L"NTEventLogEventConsumer.Name=\"" TEST_NAME L"\""), 0);

    for (waited = 0; waited < 90 && !(logged && started && entered); waited++) {
        Sleep(1000);
        if (!logged) logged = IsFileThere(logFile, content, sizeof(content));
        if (!started) started = IsFileThere(markFile, content, sizeof(content));
        if (!entered && (logged || started)) {
            object = FindOne(g_cimv2, L"SELECT * FROM Win32_NTLogEvent WHERE Logfile='Application' AND SourceName='" TEST_NAME L"'");
            entered = object != NULL;
            Release(object);
        }
    }
    Check(logged, "the line is in the file", waited);
    Check(started, "the program has run", waited);
    Check(entered, "the entry is in the event log", waited);
    if (IsFileThere(logFile, content, sizeof(content))) {
        WCHAR said[200];
        for (waited = 0; content[waited] != 0; waited++) said[waited] = (BYTE)content[waited];
        said[waited] = 0;
        SetText(query, L"second ");
        AppendNumber(query, second);
        Check(Contains(said, query), "the line says when", second);
    }
    DeleteBindings(services);
    DeleteFrom(services, L"LogFileEventConsumer.Name=\"" TEST_NAME L"\"");
    DeleteFrom(services, L"CommandLineEventConsumer.Name=\"" TEST_NAME L"\"");
    DeleteFrom(services, L"NTEventLogEventConsumer.Name=\"" TEST_NAME L"\"");
    DeleteFrom(services, L"__EventFilter.Name=\"" TEST_NAME L"\"");
    Release(services);
    Sleep(1000);
    DeleteFileW(logFile);
    DeleteFileW(markFile);
}
