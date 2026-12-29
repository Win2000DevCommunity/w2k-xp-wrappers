/*===========================================================================
  xpwmiclassestest_consumers.c -- XPWMIC.EXE /consumers and /triggers: what
                                  Windows does with an event by itself.
===========================================================================*/
#include "xpwmiclassestest.h"

#define TEST_NAME               SUBSCRIPTION_NAME
#define TEST_EVENT_ID           4711
#define WAIT_SECONDS            90

/*---------------------------------------------------------------------------
  The marks the consumers leave: a file in the Windows folder each, with the
  second the event came at in it.
---------------------------------------------------------------------------*/
BOOL ReadMark(const MARK *mark, WCHAR *content, DWORD capacity)
{
    char bytes[200];
    DWORD read = 0, index;
    HANDLE file = CreateFileW(mark->Path, GENERIC_READ_, 7, NULL, OPEN_EXISTING_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE_) return FALSE;
    if (!ReadFile(file, bytes, sizeof(bytes) - 1, &read, NULL)) read = 0;
    CloseHandle(file);
    for (index = 0; index < read && index < capacity - 1; index++) content[index] = (BYTE)bytes[index];
    content[index] = 0;
    return read != 0;
}

void PrepareMark(MARK *mark)
{
    GetWindowsDirectoryW(mark->Path, TEXT_CHARACTERS);
    Append(mark->Path, L"\\");
    Append(mark->Path, mark->FileName);
    DeleteFileW(mark->Path);
    mark->IsThere = FALSE;
    mark->Seconds = 0;
}

BOOL LookForMarks(MARK *marks, DWORD count, DWORD seconds)
{
    static WCHAR content[200];
    BOOL all = TRUE;
    DWORD index;
    for (index = 0; index < count; index++) {
        if (!marks[index].IsThere && ReadMark(&marks[index], content, 200)) {
            marks[index].IsThere = TRUE;
            marks[index].Seconds = seconds;
        }
        all = all && marks[index].IsThere;
    }
    return all;
}

void CheckMark(MARK *mark, LPCWSTR expected)
{
    static WCHAR content[200];
    if (!Check(mark->IsThere, mark->Check, mark->Seconds) || expected == NULL) return;
    ReadMark(mark, content, 200);
    CheckNamed(Contains(content, expected), "... and says", content, 0);
}

/*---------------------------------------------------------------------------
  A post office for one message, on this computer.
---------------------------------------------------------------------------*/
#define SMTP_PORT               25
#define MESSAGE_CAPACITY        4000
typedef ULONG_PTR SOCKET_;
typedef struct { short Family; WORD Port; DWORD Address; char Zero[8]; } INTERNET_ADDRESS;
static struct {
    SOCKET_ (WINAPI *socket)(int, int, int);
    int     (WINAPI *bind)(SOCKET_, const INTERNET_ADDRESS *, int);
    int     (WINAPI *listen)(SOCKET_, int);
    SOCKET_ (WINAPI *accept)(SOCKET_, PVOID, int *);
    int     (WINAPI *recv)(SOCKET_, char *, int, int);
    int     (WINAPI *send)(SOCKET_, const char *, int, int);
    int     (WINAPI *closesocket)(SOCKET_);
} net;
static SOCKET_ g_counter;
static char  g_message[MESSAGE_CAPACITY];
static DWORD g_messageLength;
static BOOL volatile g_messageCame;

static BOOL StartsWith(const char *text, const char *beginning)
{
    while (*beginning != 0)
        if ((*text++ & ~0x20) != (*beginning++ & ~0x20)) return FALSE;
    return TRUE;
}

static void Say(SOCKET_ client, const char *line)
{
    int length = 0;
    while (line[length] != 0) length++;
    net.send(client, line, length, 0);
}

/* The server's side of the conversation (RFC 821), line by line. */
static DWORD WINAPI PostOffice(PVOID unused)
{
    static char line[1000];
    DWORD length = 0;
    BOOL inMessage = FALSE, isOver = FALSE;
    char next;
    SOCKET_ client = net.accept(g_counter, NULL, NULL);
    (void)unused;
    if (client == ~(SOCKET_)0) return 0;
    Say(client, "220 XPWMIC\r\n");
    while (!isOver && net.recv(client, &next, 1, 0) == 1) {
        if (inMessage && g_messageLength < MESSAGE_CAPACITY - 1) g_message[g_messageLength++] = next;
        if (next != '\n') {
            if (length < sizeof(line) - 1) line[length++] = next;
            continue;
        }
        line[length] = 0;
        length = 0;
        if (inMessage) {
            if (line[0] != '.' || line[1] != '\r') continue;
            inMessage = FALSE;
            g_messageCame = TRUE;
            Say(client, "250 taken\r\n");
        } else if (StartsWith(line, "DATA")) {
            inMessage = TRUE;
            Say(client, "354 go on\r\n");
        } else if (StartsWith(line, "QUIT")) {
            isOver = TRUE;
            Say(client, "221 good bye\r\n");
        } else {
            Say(client, "250 fine\r\n");
        }
    }
    net.closesocket(client);
    return 0;
}

/* For one more message. */
static void AwaitMessage(void)
{
    g_messageLength = 0;
    g_messageCame = FALSE;
    CloseHandle(CreateThread(NULL, 0, PostOffice, NULL, 0, NULL));
}

static BOOL OpenPostOffice(void)
{
    static BYTE wsaData[400];
    static const struct { const char *Name; FARPROC *Function; } functions[] = {
        { "socket", (FARPROC *)&net.socket }, { "bind", (FARPROC *)&net.bind }, { "listen", (FARPROC *)&net.listen },
        { "accept", (FARPROC *)&net.accept }, { "recv", (FARPROC *)&net.recv }, { "send", (FARPROC *)&net.send },
        { "closesocket", (FARPROC *)&net.closesocket },
    };
    int (WINAPI *startup)(WORD, PVOID) = (int (WINAPI *)(WORD, PVOID))Function(L"ws2_32.dll", "WSAStartup");
    INTERNET_ADDRESS here = { 2, (WORD)(SMTP_PORT << 8), 0x0100007F, { 0 } };           /* 127.0.0.1 */
    DWORD index;
    if (startup == NULL || startup(0x0202, wsaData) != 0) return FALSE;
    for (index = 0; index < sizeof(functions) / sizeof(functions[0]); index++) {
        *functions[index].Function = Function(L"ws2_32.dll", functions[index].Name);
        if (*functions[index].Function == NULL) return FALSE;
    }
    g_counter = net.socket(2, 1, 0);
    return net.bind(g_counter, &here, sizeof(here)) == 0 && net.listen(g_counter, 2) == 0;
}

static BOOL MessageSays(const char *part)
{
    DWORD start, index;
    for (start = 0; start < g_messageLength; start++) {
        for (index = 0; part[index] != 0 && start + index < g_messageLength && g_message[start + index] == part[index]; index++) ;
        if (part[index] == 0) return TRUE;
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  /consumers: a filter, five consumers and what binds them, in root\subscription, where
  Windows XP has them and the filter names the namespace of the events; and on
  Windows 2000 also as it knows them, beside the events in root\cimv2.
---------------------------------------------------------------------------*/
typedef struct { LPCWSTR Namespace, EventNamespace; } SUBSCRIPTION_PLACE;

static WBEM_OBJECT *NewFilter(WBEM_SERVICES *services, const SUBSCRIPTION_PLACE *place, LPCWSTR query)
{
    WBEM_OBJECT *filter = NewIn(services, L"__EventFilter");
    if (place->EventNamespace != NULL) PutText(filter, L"EventNamespace", place->EventNamespace);
    PutText(filter, L"QueryLanguage", L"WQL");
    PutText(filter, L"Query", query);
    return filter;
}

HRESULT PutInto(WBEM_SERVICES *services, WBEM_OBJECT *object)
{
    HRESULT result = object != NULL ? services->Methods->PutInstance(services, object, 0, NULL, NULL) : E_POINTER_;
    Release(object);
    return result;
}

WBEM_OBJECT *NewIn(WBEM_SERVICES *services, LPCWSTR className)
{
    WBEM_OBJECT *classObject = GetOne(services, className), *instance = NULL;
    if (classObject != NULL && EXWMI_FAILED(classObject->Methods->SpawnInstance(classObject, 0, &instance))) instance = NULL;
    Release(classObject);
    if (instance != NULL) PutText(instance, L"Name", TEST_NAME);
    return instance;
}

HRESULT Bind(WBEM_SERVICES *services, LPCWSTR className)
{
    WCHAR consumer[TEXT_CHARACTERS];
    WBEM_OBJECT *binding = NewIn(services, L"__FilterToConsumerBinding");
    if (binding == NULL) return E_POINTER_;
    SetText(consumer, className);
    Append(consumer, L".Name=\"" TEST_NAME L"\"");
    PutText(binding, L"Filter", L"__EventFilter.Name=\"" TEST_NAME L"\"");
    PutText(binding, L"Consumer", consumer);
    return PutInto(services, binding);
}

void DeleteFrom(WBEM_SERVICES *services, LPCWSTR path)
{
    BSTR text = SysAllocString(path);
    CheckNamed(services->Methods->DeleteInstance(services, text, 0, NULL, NULL) == S_OK_, "is deleted:", path, 0);
    SysFreeString(text);
}

/* The bindings of the test's filter are found, not written: their path holds the
   others' as the system writes them. */
void DeleteBindings(WBEM_SERVICES *services)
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

/* An instance of each consumer's class: what it is to do with the event. */
static WBEM_OBJECT *LogFile(WBEM_SERVICES *services, LPCWSTR path)
{
    WBEM_OBJECT *consumer = NewIn(services, L"LogFileEventConsumer");
    PutText(consumer, L"Filename", path);
    PutText(consumer, L"Text", L"second %TargetInstance.Second% at %TIME_CREATED%");
    return consumer;
}

static WBEM_OBJECT *CommandLine(WBEM_SERVICES *services, LPCWSTR path)
{
    static WCHAR command[TEXT_CHARACTERS];
    WBEM_OBJECT *consumer = NewIn(services, L"CommandLineEventConsumer");
    GetSystemDirectoryW(command, TEXT_CHARACTERS);
    Append(command, L"\\cmd.exe /c echo second %TargetInstance.Second% at %TIME_CREATED% > ");
    Append(command, path);
    PutText(consumer, L"CommandLineTemplate", command);
    return consumer;
}

static WBEM_OBJECT *EventLog(WBEM_SERVICES *services, LPCWSTR unused)
{
    WMI_ARRAY *(WINAPI *createVector)(WORD, LONG, ULONG) =
        (WMI_ARRAY *(WINAPI *)(WORD, LONG, ULONG))Function(L"oleaut32.dll", "SafeArrayCreateVector");
    WBEM_OBJECT *consumer = NewIn(services, L"NTEventLogEventConsumer");
    WMI_VALUE texts;
    (void)unused;
    PutText(consumer, L"SourceName", TEST_NAME);
    PutNumber(consumer, L"EventID", TEST_EVENT_ID);
    PutNumber(consumer, L"EventType", 4);
    PutNumber(consumer, L"Category", 0);
    PutNumber(consumer, L"NumberOfInsertionStrings", 1);
    texts.Kind = VT_ARRAY_ | VT_BSTR_;
    texts.Array = createVector(VT_BSTR_, 0, 1);
    ((BSTR *)texts.Array->Data)[0] = SysAllocString(L"second %TargetInstance.Second%");
    if (consumer != NULL) consumer->Methods->Put(consumer, L"InsertionStringTemplates", 0, &texts, 0);
    VariantClear(&texts);
    return consumer;
}

/* A script has the event as an object. */
static WBEM_OBJECT *Script(WBEM_SERVICES *services, LPCWSTR path)
{
    static WCHAR script[TEXT_CHARACTERS];
    WBEM_OBJECT *consumer = NewIn(services, L"ActiveScriptEventConsumer");
    PutText(consumer, L"ScriptingEngine", L"VBScript");
    SetText(script, L"Set mark = CreateObject(\"Scripting.FileSystemObject\").CreateTextFile(\"");
    Append(script, path);
    Append(script, L"\", True)\r\nmark.Write \"second \" & TargetEvent.TargetInstance.Second & \" at \" & TargetEvent.TIME_CREATED\r\nmark.Close\r\n");
    PutText(consumer, L"ScriptText", script);
    return consumer;
}

static WBEM_OBJECT *Message(WBEM_SERVICES *services, LPCWSTR unused)
{
    WBEM_OBJECT *consumer = NewIn(services, L"SMTPEventConsumer");
    (void)unused;
    PutText(consumer, L"SMTPServer", L"127.0.0.1");
    PutText(consumer, L"FromLine", L"windows@example.test");
    PutText(consumer, L"ToLine", L"somebody@example.test");
    PutText(consumer, L"Subject", L"an event of second %TargetInstance.Second%");
    PutText(consumer, L"Message", L"It is second %TargetInstance.Second%.");
    return consumer;
}

/* The consumers; the first three leave a mark each. */
#define MARKED_CONSUMERS 3
static const struct { LPCWSTR ClassName; WBEM_OBJECT *(*Make)(WBEM_SERVICES *, LPCWSTR); } kConsumers[] = {
    { L"LogFileEventConsumer", LogFile }, { L"CommandLineEventConsumer", CommandLine }, { L"ActiveScriptEventConsumer", Script },
    { L"NTEventLogEventConsumer", EventLog }, { L"SMTPEventConsumer", Message },
};
#define CONSUMER_COUNT (sizeof(kConsumers) / sizeof(kConsumers[0]))

/* The entries consumers and this test have written into the event log. */
static DWORD EntriesThere(void)
{
    static FOUND found;
    DWORD count;
    Find(g_cimv2, L"SELECT * FROM Win32_NTLogEvent WHERE Logfile='Application' AND SourceName='" TEST_NAME L"'", &found);
    count = found.Count;
    Forget(&found);
    return count;
}

/* A subscription whose query has LIKE, also turned round: of the two programs that begin, the
   log file gets the one that is meant. */
static void CheckLikeSubscription(WBEM_SERVICES *services, const SUBSCRIPTION_PLACE *place)
{
    static const LPCWSTR queries[] = {                          /* the first one is wrong */
        L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name LIKE",
        L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name LIKE 'xpwm_c%.exe' AND "
        L"NOT TargetInstance.CommandLine LIKE '%/wait 40_1%'" };
    static MARK mark = { L"xpwmic4.txt", "the consumer of a filter with LIKE", { 0 }, 0, FALSE };
    static WCHAR meant[TEXT_CHARACTERS], other[TEXT_CHARACTERS], content[200];
    HANDLE otherProgram, meantProgram;
    WBEM_OBJECT *consumer;
    DWORD otherId = 0, meantId = 0, waited, index;
    PrepareMark(&mark);
    for (index = 0; index < 2; index++)
        Same(index == 0 ? "a filter with LIKE and nothing behind it" : "a filter with LIKE",
             (DWORD)PutInto(services, NewFilter(services, place, queries[index])), index == 0 ? 0x80041058 : 0);
    consumer = NewIn(services, L"LogFileEventConsumer");
    PutText(consumer, L"Filename", mark.Path);
    PutText(consumer, L"Text", L"program %TargetInstance.ProcessId%.");
    Same("... its consumer", (DWORD)PutInto(services, consumer), 0);
    Same("... they are bound", (DWORD)Bind(services, L"LogFileEventConsumer"), 0);
    Sleep(4000);                                                /* the service has begun to look for processes */
    otherProgram = StartSelf(L"/wait 4001", &otherId);
    meantProgram = StartSelf(L"/wait 4000", &meantId);
    for (waited = 0; waited < WAIT_SECONDS && !LookForMarks(&mark, 1, waited); waited++) Sleep(1000);
    Sleep(3000);                                                /* another line would come */
    SetText(meant, L"program "); AppendNumber(meant, meantId); Append(meant, L".");
    SetText(other, L"program "); AppendNumber(other, otherId); Append(other, L".");
    CheckMark(&mark, meant);
    if (ReadMark(&mark, content, 200)) CheckNamed(!Contains(content, other), "... and nothing of the other program", content, 0);
    WaitForSingleObject(otherProgram, 20000);
    WaitForSingleObject(meantProgram, 20000);
    CloseHandle(otherProgram);
    CloseHandle(meantProgram);
    DeleteBindings(services);
    DeleteFrom(services, L"LogFileEventConsumer.Name=\"" TEST_NAME L"\"");
    DeleteFrom(services, L"__EventFilter.Name=\"" TEST_NAME L"\"");
    Sleep(1000);
    DeleteFileW(mark.Path);
}

/* "second 41 at 134115732941093750": the event's time is there, the same for each consumer. */
static void CheckTimeIn(const MARK *mark, WCHAR *time)
{
    static WCHAR content[200];
    WCHAR *at = content;
    DWORD digits = 0;
    if (!ReadMark(mark, content, 200)) return;
    while (*at != 0 && !(at[0] == 'a' && at[1] == 't' && at[2] == ' ')) at++;
    if (*at != 0) at += 3;
    while (at[digits] >= '0' && at[digits] <= '9') digits++;
    at[digits] = 0;
    CheckNamed(digits == 18, "... and the event's time", at, digits);
    if (time[0] == 0) SetText(time, at);
    else CheckNamed(lstrcmpW(at, time) == 0, "... which is the other consumer's", time, 0);
}

static void CheckSubscription(const SUBSCRIPTION_PLACE *place)
{
    static MARK marks[MARKED_CONSUMERS] = {
        { L"xpwmic1.txt", "the line is in the file", { 0 }, 0, FALSE },
        { L"xpwmic2.txt", "the program has run", { 0 }, 0, FALSE },
        { L"xpwmic3.txt", "the script has run", { 0 }, 0, FALSE },
    };
    static WCHAR query[TEXT_CHARACTERS], expected[64], path[TEXT_CHARACTERS], time[TEXT_CHARACTERS];
    static char subject[80];
    WBEM_SERVICES *services = NULL;
    DWORD second, waited, index, entriesBefore = EntriesThere();
    BOOL allMarks = FALSE, isEntered = FALSE;

    InfoText("in the namespace", place->Namespace);
    if (!Same("their namespace", (DWORD)Connect(place->Namespace, &services), 0)) return;
    for (index = 0; index < MARKED_CONSUMERS; index++) PrepareMark(&marks[index]);
    AwaitMessage();
    second = SecondAhead(20);
    SetText(query, L"SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Second=");
    AppendNumber(query, second);
    Same("a filter", (DWORD)PutInto(services, NewFilter(services, place, query)), 0);
    for (index = 0; index < CONSUMER_COUNT; index++) {
        HRESULT result = PutInto(services, kConsumers[index].Make(services, index < MARKED_CONSUMERS ? marks[index].Path : NULL));
        CheckNamed(result == S_OK_, "a consumer:", kConsumers[index].ClassName, (DWORD)result);
        result = Bind(services, kConsumers[index].ClassName);
        CheckNamed(result == S_OK_, "it is bound:", kConsumers[index].ClassName, (DWORD)result);
    }

    for (waited = 0; waited < WAIT_SECONDS && !(allMarks && isEntered && g_messageCame); waited++) {
        Sleep(1000);
        allMarks = LookForMarks(marks, MARKED_CONSUMERS, waited);
        if (!isEntered && marks[0].IsThere) isEntered = EntriesThere() > entriesBefore;
    }
    SetText(expected, L"second ");
    AppendNumber(expected, second);
    time[0] = 0;
    for (index = 0; index < MARKED_CONSUMERS; index++) {
        CheckMark(&marks[index], expected);
        if (marks[index].IsThere) CheckTimeIn(&marks[index], time);
    }
    Check(isEntered, "the entry is in the event log", waited);
    if (Check(g_messageCame, "the message has come", waited)) {
        static const char beginning[] = "Subject: an event of second ";
        DWORD length = sizeof(beginning) - 1;
        for (index = 0; index < length; index++) subject[index] = beginning[index];
        for (index = 7; expected[index] != 0; index++) subject[length++] = (char)expected[index];
        subject[length] = 0;
        Check(MessageSays(subject), "... with its subject", second);
        Check(MessageSays("It is second "), "... and its text", g_messageLength);
    }

    DeleteBindings(services);
    for (index = 0; index < CONSUMER_COUNT; index++) {
        SetText(path, kConsumers[index].ClassName);
        Append(path, L".Name=\"" TEST_NAME L"\"");
        DeleteFrom(services, path);
    }
    DeleteFrom(services, L"__EventFilter.Name=\"" TEST_NAME L"\"");
    CheckLikeSubscription(services, place);
    Release(services);
    Sleep(1000);
    for (index = 0; index < MARKED_CONSUMERS; index++) DeleteFileW(marks[index].Path);
}

void CheckConsumers(void)
{
    static const SUBSCRIPTION_PLACE places[2] = { { L"root\\subscription", L"root\\cimv2" }, { L"root\\cimv2", NULL } };
    g_part = "consumers";
    if (!Check(OpenPostOffice(), "a post office on this computer", GetLastError())) return;
    CheckSubscription(&places[0]);
    if (!IS_WINDOWS_XP()) CheckSubscription(&places[1]);
}

/*---------------------------------------------------------------------------
  /triggers: CmdTriggerConsumer, behind Windows XP's program eventtriggers.
---------------------------------------------------------------------------*/
static void WriteEntry(void)
{
    HANDLE (WINAPI *registerSource)(LPCWSTR, LPCWSTR) = (HANDLE (WINAPI *)(LPCWSTR, LPCWSTR))Function(L"advapi32.dll", "RegisterEventSourceW");
    BOOL (WINAPI *report)(HANDLE, WORD, WORD, DWORD, PVOID, WORD, DWORD, LPCWSTR *, PVOID) =
        (BOOL (WINAPI *)(HANDLE, WORD, WORD, DWORD, PVOID, WORD, DWORD, LPCWSTR *, PVOID))Function(L"advapi32.dll", "ReportEventW");
    LPCWSTR text = L"written by a test";
    HANDLE source = registerSource(NULL, TEST_NAME);
    Check(source != NULL && report(source, 4, 0, TEST_EVENT_ID, NULL, 1, 0, &text, NULL), "an entry in the event log", GetLastError());
}

void CheckTriggers(void)
{
    static MARK mark = { L"xpwmic4.txt", "the Task Scheduler has started the program", { 0 }, 0, FALSE };
    static WCHAR action[TEXT_CHARACTERS];
    WBEM_OBJECT *input, *trigger, *output = NULL;
    BSTR task = NULL;
    DWORD waited;

    g_part = "triggers";
    PrepareMark(&mark);
    GetSystemDirectoryW(action, TEXT_CHARACTERS);
    Append(action, L"\\cmd.exe /c echo started > ");
    Append(action, mark.Path);
    input = MethodInput(L"CmdTriggerConsumer", L"CreateETrigger");
    if (!Check(input != NULL, "the class has the method", 0)) return;
    PutText(input, L"TriggerName", TEST_NAME);
    PutText(input, L"TriggerDesc", L"made by a test");
    PutText(input, L"TriggerAction", action);
    PutText(input, L"TriggerQuery", L"select * from __instancecreationevent where targetinstance isa \"win32_ntlogevent\" "
            L"and targetinstance.EventCode=4711 and targetinstance.SourceName=\"" TEST_NAME L"\"");
    PutText(input, L"RunAsUser", L"SYSTEM");
    PutText(input, L"RunAsPwd", L"");
    Same("a trigger", Call(L"CmdTriggerConsumer", L"CreateETrigger", input, NULL), 0);

    trigger = FindOne(g_cimv2, L"SELECT * FROM CmdTriggerConsumer WHERE TriggerName='" TEST_NAME L"'");
    if (Check(trigger != NULL, "it is listed", 0)) {
        task = TextOf(trigger, L"ScheduledTaskName");
        InfoText("its task", task);
        input = MethodInput(L"CmdTriggerConsumer", L"QueryETrigger");
        PutText(input, L"ScheduledTaskName", task);
        Same("whom it runs for", Call(L"CmdTriggerConsumer", L"QueryETrigger", input, &output), 0);
        if (output != NULL) {
            BSTR user = TextOf(output, L"RunAsUser");
            InfoText("it runs for", user);
            SysFreeString(user);
            Release(output);
        }
        SysFreeString(task);
    }
    Release(trigger);

    WriteEntry();
    for (waited = 0; waited < WAIT_SECONDS && !LookForMarks(&mark, 1, waited); waited++) Sleep(1000);
    CheckMark(&mark, L"started");

    input = MethodInput(L"CmdTriggerConsumer", L"DeleteETrigger");
    PutText(input, L"TriggerName", TEST_NAME);
    Same("it is deleted", Call(L"CmdTriggerConsumer", L"DeleteETrigger", input, NULL), 0);
    trigger = FindOne(g_cimv2, L"SELECT * FROM CmdTriggerConsumer WHERE TriggerName='" TEST_NAME L"'");
    Check(trigger == NULL, "... and not listed any more", 0);
    Release(trigger);
    DeleteFileW(mark.Path);
}
