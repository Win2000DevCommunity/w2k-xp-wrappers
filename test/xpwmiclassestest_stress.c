/*===========================================================================
  xpwmiclassestest_stress.c -- XPWMIC.EXE /stress SECONDS: many programs at
                               once ask, listen and call, while the process of
                               the providers is ended under them again and again;
                               then the same without that, watching the memory and
                               the handles that process holds.
===========================================================================*/
#include "xpwmiclassestest.h"

typedef struct { DWORD Size, Usage, ProcessId; ULONG_PTR Heap; DWORD Module, Threads, Parent; LONG Priority; DWORD Flags; WCHAR Name[260]; } PROCESS_ENTRY;
__declspec(dllimport) HANDLE WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL   WINAPI Process32FirstW(HANDLE, PROCESS_ENTRY *);
__declspec(dllimport) BOOL   WINAPI Process32NextW(HANDLE, PROCESS_ENTRY *);
__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD, BOOL, DWORD);

#define SNAPSHOT_PROCESSES          2u
#define PROCESS_TERMINATE_          1u
#define PROCESS_VM_READ_            0x0010u
#define PROCESS_QUERY_INFORMATION_  0x0400u
#define ASKING_THREADS              8           /* ... for the providers' classes, ... */
#define DRIVER_THREADS              2           /* ... the drivers' ... */
#define ALL_THREADS                 (ASKING_THREADS + DRIVER_THREADS + 1)       /* ... and one that listens */
#define KILL_INTERVAL_MS            5000u
#define ROUND_MS                    1000u
/* When a host is ended in the moment it starts, COM waits two minutes for its
   classes, and the service then asks once more. */
#define LONGEST_ANSWER_MS           300000u
#define SLOW_ANSWER_MS              60000u      /* ... each of those is reported */

static LONG volatile g_stop, g_asked, g_driversAsked, g_wrong, g_events;
static HRESULT volatile g_lastError;

/* Windows XP's and ours have different names. */
static LPCWSTR HostName(void) { return IS_WINDOWS_XP() ? L"wmiprvse.exe" : L"ExWmiPrv.exe"; }

/* Every process of the providers: ended, or their memory and handles added up. */
typedef struct { DWORD Size, Faults; SIZE_T PeakWorkingSet, WorkingSet, PeakPaged, Paged, PeakNonPaged, NonPaged, PageFile, PeakPageFile; } MEMORY_COUNTERS;
typedef struct { DWORD Processes, Kilobytes, Handles; } HOSTS;

static HOSTS LookAtHosts(BOOL endThem)
{
    BOOL (WINAPI *memoryInfo)(HANDLE, MEMORY_COUNTERS *, DWORD) =
        (BOOL (WINAPI *)(HANDLE, MEMORY_COUNTERS *, DWORD))Function(L"psapi.dll", "GetProcessMemoryInfo");
    LONG (WINAPI *queryProcess)(HANDLE, DWORD, PVOID, DWORD, DWORD *) =
        (LONG (WINAPI *)(HANDLE, DWORD, PVOID, DWORD, DWORD *))Function(L"ntdll.dll", "NtQueryInformationProcess");
    HANDLE snapshot = CreateToolhelp32Snapshot(SNAPSHOT_PROCESSES, 0), process;
    HOSTS hosts = { 0, 0, 0 };
    PROCESS_ENTRY entry;
    MEMORY_COUNTERS memory;
    DWORD handles, returned;
    BOOL more;
    entry.Size = sizeof(entry);
    for (more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
        if (lstrcmpiW(entry.Name, HostName()) != 0) continue;
        process = OpenProcess(PROCESS_TERMINATE_ | PROCESS_VM_READ_ | PROCESS_QUERY_INFORMATION_, FALSE, entry.ProcessId);
        if (process == NULL) continue;
        hosts.Processes++;
        if (endThem) {
            TerminateProcess(process, 1);
        } else {
            memory.Size = sizeof(memory);
            if (memoryInfo(process, &memory, sizeof(memory))) hosts.Kilobytes += (DWORD)(memory.PageFile / 1024);
            handles = 0;
            if (queryProcess(process, 20 /* ProcessHandleCount */, &handles, sizeof(handles), &returned) >= 0) hosts.Handles += handles;
        }
        CloseHandle(process);
    }
    CloseHandle(snapshot);
    return hosts;
}

/* What a thread asks, over and over: classes of every provider, some with a
   condition, one through its key. */
static const struct { LPCWSTR Query; DWORD AtLeast; } kQuestions[] = {
    { L"SELECT * FROM Win32_LocalTime", 1 },
    { L"SELECT * FROM Win32_PingStatus WHERE Address='127.0.0.1'", 1 },
    { L"SELECT Handle, CommandLine FROM Win32_Process", 10 },
    { L"SELECT * FROM Win32_LoggedOnUser", 1 },
    { L"SELECT * FROM Win32_IP4RouteTable", 1 },
    { L"SELECT * FROM Win32_PhysicalMedia", 1 },
    { L"SELECT * FROM Win32_OperatingSystem", 1 },
    { L"SELECT * FROM Win32_NamedJobObject", 0 },
    { L"SELECT * FROM Win32_ServerSession", 0 },
    { L"SELECT * FROM Win32_QuotaSetting", 0 },
    { L"SELECT * FROM Win32_LogicalDisk", 1 },
    { L"SELECT * FROM Win32_Thread WHERE ProcessHandle='8'", 0 },
    { L"SELECT * FROM Win32_AutochkSetting", 1 },
    { L"SELECT * FROM Win32_ComputerSystem", 1 },
};
#define QUESTION_COUNT (sizeof(kQuestions) / sizeof(kQuestions[0]))

static void ReportSlowAnswer(LPCWSTR question, DWORD start, HRESULT result)
{
    DWORD milliseconds = GetTickCount() - start;
    if (milliseconds < SLOW_ANSWER_MS) return;
    InfoText("a slow answer to", question);
    Info("... milliseconds", milliseconds);
    Info("... its result", (DWORD)result);
}

static DWORD WINAPI AskAgainAndAgain(PVOID parameter)
{
    FOUND *found = (FOUND *)HeapAlloc(GetProcessHeap(), 0, sizeof(*found));
    WBEM_SERVICES *services = NULL;
    DWORD at = (DWORD)(ULONG_PTR)parameter * 3, start;
    CoInitializeEx(NULL, 0);
    while (!g_stop && found != NULL) {
        if (services == NULL && EXWMI_FAILED(Connect(L"root\\cimv2", &services))) { InterlockedIncrement(&g_wrong); Sleep(200); services = NULL; continue; }
        start = GetTickCount();
        Find(services, kQuestions[at % QUESTION_COUNT].Query, found);
        ReportSlowAnswer(kQuestions[at % QUESTION_COUNT].Query, start, found->Result);
        InterlockedIncrement(&g_asked);
        if (EXWMI_FAILED(found->Result) || found->Count < kQuestions[at % QUESTION_COUNT].AtLeast) {
            g_lastError = found->Result;
            InterlockedIncrement(&g_wrong);
        }
        Forget(found);
        if (++at % 16 == 0) { Release(services); services = NULL; }      /* a new connection from time to time */
    }
    Release(services);
    HeapFree(GetProcessHeap(), 0, found);
    CoUninitialize();
    return 0;
}

/* The drivers' classes: Windows 2000's provider for them and the host's own. */
static DWORD WINAPI AskDriversAgainAndAgain(PVOID parameter)
{
    FOUND *found = (FOUND *)HeapAlloc(GetProcessHeap(), 0, sizeof(*found));
    WBEM_SERVICES *drivers = NULL;
    (void)parameter;
    CoInitializeEx(NULL, 0);
    while (!g_stop && found != NULL) {
        if (drivers == NULL && EXWMI_FAILED(Connect(L"root\\wmi", &drivers))) { InterlockedIncrement(&g_wrong); Sleep(200); drivers = NULL; continue; }
        if (AskDriversOnce(drivers, found) != 0 || AskMachineOnce(drivers, found) != 0) InterlockedIncrement(&g_wrong);
        InterlockedIncrement(&g_asked);
        InterlockedIncrement(&g_driversAsked);
    }
    Release(drivers);
    HeapFree(GetProcessHeap(), 0, found);
    CoUninitialize();
    return 0;
}

static void CountEvent(WBEM_OBJECT *event, PVOID context) { (void)event; (void)context; InterlockedIncrement(&g_events); }

/* Listens for a while, stops, and listens again. */
static DWORD WINAPI ListenAgainAndAgain(PVOID parameter)
{
    WBEM_SERVICES *services = NULL;
    (void)parameter;
    CoInitializeEx(NULL, 0);
    if (EXWMI_SUCCEEDED(Connect(L"root\\cimv2", &services))) {
        while (!g_stop) {
            TEST_SINK *sink = MakeSink(CountEvent, NULL);
            BSTR language = SysAllocString(L"WQL");
            BSTR query = SysAllocString(L"SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_LocalTime'");
            if (EXWMI_SUCCEEDED(services->Methods->ExecNotificationQueryAsync(services, language, query, 0, NULL, sink))) {
                Sleep(3000);
                services->Methods->CancelAsyncCall(services, sink);
                WaitForSink(sink, 5000);
            } else {
                Sleep(500);
            }
            SysFreeString(query);
            SysFreeString(language);
            Release(sink);
        }
        Release(services);
    }
    CoUninitialize();
    return 0;
}

static void Run(DWORD seconds, BOOL endHosts)
{
    HANDLE threads[ALL_THREADS];
    DWORD index, threadId, start = GetTickCount(), lastEnd = start, ended = 0;
    g_stop = g_asked = g_driversAsked = g_wrong = g_events = 0;
    for (index = 0; index < ALL_THREADS; index++)
        threads[index] = CreateThread(NULL, 0, index < ASKING_THREADS ? AskAgainAndAgain
                                             : index < ASKING_THREADS + DRIVER_THREADS ? AskDriversAgainAndAgain : ListenAgainAndAgain,
                                      (PVOID)(ULONG_PTR)index, 0, &threadId);
    while (GetTickCount() - start < seconds * 1000) {
        Sleep(ROUND_MS);
        if (endHosts && GetTickCount() - lastEnd >= KILL_INTERVAL_MS) {
            ended += LookAtHosts(TRUE).Processes;
            lastEnd = GetTickCount();
        }
    }
    InterlockedIncrement(&g_stop);
    start = GetTickCount();
    for (index = 0; index < ALL_THREADS; index++) {
        Same("a thread ends", WaitForSingleObject(threads[index], LONGEST_ANSWER_MS), WAIT_OBJECT_0_);
        CloseHandle(threads[index]);
    }
    Info("the last answer took milliseconds", GetTickCount() - start);
    Info("questions", (DWORD)g_asked);
    Info("of them for drivers", (DWORD)g_driversAsked);
    Info("events", (DWORD)g_events);
    if (endHosts) Info("hosts ended", ended);
}

/* A ping is answered some time after its call has come back. When the host that waits
   for the echo is ended, the question must end, too, and not only when COM notices. */
#define ECHO_TIMEOUT_MS             L"60000"
#define END_AFTER_THE_HOST_MS       15000u
typedef struct { LPCWSTR Query; HRESULT Result; DWORD Count; } QUESTION;

static DWORD WINAPI AskOnce(PVOID parameter)
{
    QUESTION *question = (QUESTION *)parameter;
    FOUND *found = (FOUND *)HeapAlloc(GetProcessHeap(), 0, sizeof(*found));
    WBEM_SERVICES *services = NULL;
    CoInitializeEx(NULL, 0);
    question->Result = Connect(L"root\\cimv2", &services);
    if (found != NULL && EXWMI_SUCCEEDED(question->Result)) {
        Find(services, question->Query, found);
        question->Result = found->Result;
        question->Count = found->Count;
        Forget(found);
    }
    Release(services);
    HeapFree(GetProcessHeap(), 0, found);
    CoUninitialize();
    return 0;
}

static void CheckEndUnderPing(void)
{
    /* nobody has these addresses: the one is for a network with a gateway, the other for one without */
    static QUESTION questions[] = {
        { L"SELECT * FROM Win32_PingStatus WHERE Address='192.0.2.1' AND Timeout=" ECHO_TIMEOUT_MS, 0, 0 },
        { L"SELECT * FROM Win32_PingStatus WHERE Address='169.254.77.77' AND Timeout=" ECHO_TIMEOUT_MS, 0, 0 },
    };
    DWORD index, threadId, start;
    g_part = "a ping, its host ended";
    for (index = 0; index < sizeof(questions) / sizeof(questions[0]); index++) {
        HANDLE thread = CreateThread(NULL, 0, AskOnce, &questions[index], 0, &threadId);
        if (WaitForSingleObject(thread, 5000) != WAIT_OBJECT_0_) {
            Check(LookAtHosts(TRUE).Processes != 0, "there is one", 0);
            start = GetTickCount();
            Same("the question ends", WaitForSingleObject(thread, END_AFTER_THE_HOST_MS), WAIT_OBJECT_0_);
            Info("milliseconds", GetTickCount() - start);
            Info("its result", (DWORD)questions[index].Result);
            Info("objects", questions[index].Count);
            WaitForSingleObject(thread, LONGEST_ANSWER_MS * 2);
            CloseHandle(thread);
            return;
        }
        CloseHandle(thread);
    }
    Info("no network here on which an echo is waited for", 0);
}

void CheckUnderStress(DWORD seconds)
{
    HOSTS before, after;
    AllowPrivilege(L"SeDebugPrivilege");

    g_part = "stress";
    Run(10, FALSE);                                     /* everything is loaded once */
    before = LookAtHosts(FALSE);
    Run(seconds, FALSE);
    Same("wrong answers", (DWORD)g_wrong, 0);
    if (g_wrong != 0) Info("the last error", (DWORD)g_lastError);
    Check(g_asked >= (LONG)seconds, "it goes on", (DWORD)g_asked);
    Check(g_events > 0, "events came", (DWORD)g_events);
    after = LookAtHosts(FALSE);
    Info("kilobytes before", before.Kilobytes);
    Info("kilobytes after", after.Kilobytes);
    Info("handles before", before.Handles);
    Info("handles after", after.Handles);
    Check(after.Processes > 0 && after.Kilobytes < before.Kilobytes + 4096, "the host's memory", after.Kilobytes);
    Check(after.Processes > 0 && after.Handles < before.Handles + 100, "the host's handles", after.Handles);

    g_part = "stress, the host ended";
    Run(seconds, TRUE);
    Info("questions without an answer", (DWORD)g_wrong);
    Info("the last error", (DWORD)g_lastError);
    /* What was under way when the host went is lost, on Windows XP the most. */
    Check(g_wrong < g_asked, "the others are answered", (DWORD)(g_asked - g_wrong));
    CheckEndUnderPing();
    Sleep(3000);
    g_part = "after it";
    CheckValues();
}
