/*===========================================================================
  idletasktest.c -- IDLETASK.EXE: Windows XP's idle tasks (RegisterIdleTask,
                    UnregisterIdleTask, ProcessIdleTasks).

  WHAT
  ----
    refused     task numbers there are not; somebody who is no administrator;
    events      as a new task gets them: "start" not set, "stop" set, both for
                manual reset, both closed when the task is unregistered;
    process     ProcessIdleTasks lets the tasks run, one after the other in the
                order they came, and returns when none is left;
    ended       the tasks of a program that has ended are gone;
    most        512 tasks, and ERROR_TOO_MANY_OPEN_FILES for one more;
    stress      for some time: threads that have tasks, one that lets them run
                again and again, programs that end in the middle of it. Every task
                gets its turn, and the process that keeps the tasks has as many
                handles afterwards as before.
  With IDLE as the first argument only this:
    idle        a task, and nobody touches the computer: it has its turn after
                Windows XP's twelve minutes (and the confirming looks);
    input       the same once more, and then a key: "stop" is set, and "start" is
                not any more.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper, except
  that Windows XP's own tasks (System Restore's, the prefetcher's) may be among
  them, and that ProcessIdleTasks does the prefetcher's work there first: it can
  take minutes.

  Usage:  IDLETASK [SECONDS]     SECONDS: how long the stress lasts (20)
          IDLETASK IDLE
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "IDLETASK"
#include "testkit.h"

typedef DWORD (WINAPI *REGISTER_IDLE_TASK)(DWORD taskNumber, HANDLE *idleTask, HANDLE *startEvent, HANDLE *stopEvent);
typedef DWORD (WINAPI *UNREGISTER_IDLE_TASK)(HANDLE idleTask, HANDLE startEvent, HANDLE stopEvent);
typedef DWORD (WINAPI *PROCESS_IDLE_TASKS)(void);

typedef struct { PVOID Sid; DWORD Attributes; } SID_ENTRY;
typedef struct { BYTE Value[6]; } SID_AUTHORITY;

__declspec(dllimport) BOOL  WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL  WINAPI CreateRestrictedToken(HANDLE, DWORD, DWORD, SID_ENTRY *, DWORD, PVOID, DWORD, PVOID, HANDLE *);
__declspec(dllimport) BOOL  WINAPI DuplicateToken(HANDLE, int level, HANDLE *);
__declspec(dllimport) BOOL  WINAPI SetThreadToken(HANDLE *, HANDLE);
__declspec(dllimport) BOOL  WINAPI AllocateAndInitializeSid(SID_AUTHORITY *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                                                            PVOID *);
__declspec(dllimport) BOOL  WINAPI GetExitCodeThread(HANDLE, DWORD *);
__declspec(dllimport) VOID  WINAPI keybd_event(BYTE key, BYTE scanCode, DWORD flags, ULONG_PTR extra);

#define ERROR_TOO_MANY_OPEN_FILES_  4u
#define ERROR_ACCESS_DENIED_        5u
#define ERROR_INVALID_HANDLE_       6u
#define ERROR_BAD_FORMAT_           11u
#define RPC_X_ENUM_VALUE_OUT_OF_RANGE_ 1781u
#define TOKEN_FOR_ALL               0x000F00FFu
#define MOST_TASKS                  512u
#define TURN_MILLISECONDS           600000u         /* Windows XP's prefetcher may go first */
#define STRESS_THREADS              6

static REGISTER_IDLE_TASK   g_register;
static UNREGISTER_IDLE_TASK g_unregister;
static PROCESS_IDLE_TASKS   g_process;

typedef struct { HANDLE Number, Start, Stop; } IDLE_TASK;

static DWORD Register(IDLE_TASK *task)
{
    task->Number = task->Start = task->Stop = (HANDLE)(ULONG_PTR)0xDEAD;
    return g_register(1, &task->Number, &task->Start, &task->Stop);
}

static DWORD Unregister(const IDLE_TASK *task) { return g_unregister(task->Number, task->Start, task->Stop); }
static BOOL IsSet(HANDLE event) { return WaitForSingleObject(event, 0) == WAIT_OBJECT_0_; }

static DWORD WINAPI ProcessThread(PVOID unused)
{
    (void)unused;
    return g_process();
}

/*--------------------------------------------------------------------------- refused -----------*/
static void TestRefused(void)
{
    static const struct { DWORD Number, Error; } numbers[] = {
        { 6, ERROR_BAD_FORMAT_ }, { 0x7FFF, ERROR_BAD_FORMAT_ }, { 0x8000, RPC_X_ENUM_VALUE_OUT_OF_RANGE_ },
        { 0xFFFFFFFF, RPC_X_ENUM_VALUE_OUT_OF_RANGE_ }
    };
    SID_AUTHORITY ntAuthority = { { 0, 0, 0, 0, 0, 5 } };
    HANDLE token, restricted, impersonation = NULL;
    SID_ENTRY administrators = { NULL, 0 };
    IDLE_TASK task;
    DWORD index, error;

    for (index = 0; index < sizeof(numbers) / sizeof(numbers[0]); index++) {
        task.Start = task.Stop = (HANDLE)(ULONG_PTR)0xDEAD;
        error = g_register(numbers[index].Number, &task.Number, &task.Start, &task.Stop);
        CheckValue(error, numbers[index].Error, "refused", "a task number there is not");
        Check(task.Start == NULL && task.Stop == NULL, "refused", "there are no events then", numbers[index].Number);
    }
    for (index = 0; index < 6; index++) {
        error = g_register(index, &task.Number, &task.Start, &task.Stop);
        CheckValue(error, 0, "refused", "the numbers 0 to 5 are taken, this one with error");
        if (error == 0) Unregister(&task);
    }

    OpenProcessToken(GetCurrentProcess(), TOKEN_FOR_ALL, &token);
    AllocateAndInitializeSid(&ntAuthority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &administrators.Sid);
    if (!CreateRestrictedToken(token, 1 /* DISABLE_MAX_PRIVILEGE */, 1, &administrators, 0, NULL, 0, NULL, &restricted) ||
        !DuplicateToken(restricted, 2 /* SecurityImpersonation */, &impersonation) || !SetThreadToken(NULL, impersonation)) {
        Check(FALSE, "refused", "a token without the administrators' rights", GetLastError());
        return;
    }
    error = Register(&task);
    SetThreadToken(NULL, NULL);
    CheckValue(error, ERROR_ACCESS_DENIED_, "refused", "somebody who is no administrator");
    Check(error != 0 && task.Start == NULL && task.Stop == NULL, "refused", "there are no events then", error);
    CloseHandle(impersonation);
    CloseHandle(restricted);
    CloseHandle(token);
}

/*--------------------------------------------------------------------------- events ------------*/
/* An event that is there no more. */
static void CheckClosed(HANDLE event, const char *what)
{
    DWORD wait, error;
    SetLastError(0);
    wait = WaitForSingleObject(event, 0);
    error = GetLastError();
    Check(wait == 0xFFFFFFFFu && error == ERROR_INVALID_HANDLE_, "events", what, error);
}

static void TestEvents(void)
{
    IDLE_TASK task;

    if (!CheckValue(Register(&task), 0, "events", "a new task, error")) return;
    Check(task.Number != NULL, "events", "its number", (DWORD)(ULONG_PTR)task.Number);
    Check(!IsSet(task.Start) && !IsSet(task.Start), "events", "\"start\" is not set", 0);
    Check(IsSet(task.Stop) && IsSet(task.Stop), "events", "\"stop\" is set, and stays it", 1);
    SetEvent(task.Start);
    Check(IsSet(task.Start) && IsSet(task.Start), "events", "\"start\" is for manual reset, too", 1);
    CheckValue(Unregister(&task), 0, "events", "unregistered, error");
    CheckClosed(task.Start, "\"start\" is closed, last error");
    CheckClosed(task.Stop, "\"stop\" is closed, last error");
    CheckValue(g_unregister(task.Number, NULL, NULL), 0, "events", "unregistered once more, error");
}

/*--------------------------------------------------------------------------- process -----------*/
static void TestProcess(void)
{
    IDLE_TASK first, second;
    DWORD start, error = 0xFFFFFFFF;
    HANDLE thread;

    if (Register(&first) != 0 || Register(&second) != 0) {
        Check(FALSE, "process", "two tasks", 0);
        return;
    }
    start = GetTickCount();
    thread = CreateThread(NULL, 0, ProcessThread, NULL, 0, NULL);
    Check(WaitForSingleObject(first.Start, TURN_MILLISECONDS) == WAIT_OBJECT_0_, "process",
          "the first task has its turn, after milliseconds", GetTickCount() - start);
    Check(!IsSet(first.Stop), "process", "it need not stop", 0);
    Sleep(1500);
    Check(!IsSet(second.Start) && IsSet(second.Stop), "process", "the second one has to wait for it", 0);
    Check(WaitForSingleObject(thread, 0) == WAIT_TIMEOUT_, "process", "ProcessIdleTasks waits, too", 0);
    Unregister(&first);
    start = GetTickCount();
    Check(WaitForSingleObject(second.Start, TURN_MILLISECONDS) == WAIT_OBJECT_0_, "process",
          "then the second one, after milliseconds", GetTickCount() - start);
    Check(!IsSet(second.Stop), "process", "it need not stop, either", 0);
    Unregister(&second);
    start = GetTickCount();
    Check(WaitForSingleObject(thread, TURN_MILLISECONDS) == WAIT_OBJECT_0_, "process",
          "ProcessIdleTasks returns when none is left, after milliseconds", GetTickCount() - start);
    GetExitCodeThread(thread, &error);
    CheckValue(error, 0, "process", "its answer");
    CloseHandle(thread);
    start = GetTickCount();
    CheckValue(g_process(), 0, "process", "ProcessIdleTasks without a task of ours, error");
    Info("process", "that took milliseconds", GetTickCount() - start);
}

/*--------------------------------------------------------------------------- ended -------------*/
static void TestEnded(void)
{
    HANDLE child = StartMyself(L"LEAVE 3"), thread;
    DWORD code = 0;

    if (child == NULL || WaitForSingleObject(child, 60000) != WAIT_OBJECT_0_ || !GetExitCodeProcess(child, &code)) {
        Check(FALSE, "ended", "the program with three tasks", GetLastError());
        return;
    }
    CloseHandle(child);
    CheckValue(code, 3, "ended", "a program has ended with tasks:");
    thread = CreateThread(NULL, 0, ProcessThread, NULL, 0, NULL);
    Check(WaitForSingleObject(thread, TURN_MILLISECONDS) == WAIT_OBJECT_0_, "ended", "nobody waits for them", 0);
    CloseHandle(thread);
}

/* The child: this many tasks, and it ends. */
static DWORD LeaveTasks(DWORD count)
{
    DWORD index;
    IDLE_TASK task;
    for (index = 0; index < count; index++) if (Register(&task) != 0) break;
    return index;
}

/*--------------------------------------------------------------------------- most --------------*/
static IDLE_TASK g_tasks[MOST_TASKS + 1];

static void TestMost(void)
{
    DWORD count, error = 0, index;

    for (count = 0; count <= MOST_TASKS; count++) {
        error = Register(&g_tasks[count]);
        if (error != 0) break;
    }
    CheckValue(error, ERROR_TOO_MANY_OPEN_FILES_, "most", "one task too many, error");
    Check(count <= MOST_TASKS && count > MOST_TASKS - 16, "most", "there was room for", count);
    for (index = 0; index < count; index++) Unregister(&g_tasks[index]);
    error = Register(&g_tasks[0]);
    CheckValue(error, 0, "most", "and there is room again, error");
    if (error == 0) Unregister(&g_tasks[0]);
}

/*--------------------------------------------------------------------------- stress ------------*/
static LONG volatile g_isOver, g_turns, g_lateTurns, g_stillStopped, g_refusals, g_rounds, g_children;

/* A task, its turn, the next one. */
static DWORD WINAPI WorkerThread(PVOID which)
{
    DWORD turn = (DWORD)(ULONG_PTR)which;
    while (!g_isOver) {
        IDLE_TASK task;
        if (Register(&task) != 0) { InterlockedIncrement(&g_refusals); Sleep(50); continue; }
        if (turn++ % 5 != 0) {                          /* every fifth one changes its mind */
            if (WaitForSingleObject(task.Start, TURN_MILLISECONDS) != WAIT_OBJECT_0_) InterlockedIncrement(&g_lateTurns);
            if (IsSet(task.Stop)) InterlockedIncrement(&g_stillStopped);
            InterlockedIncrement(&g_turns);
            if (turn % 7 == 0) Sleep(10);
        }
        Unregister(&task);
    }
    return 0;
}

static DWORD WINAPI HurryThread(PVOID unused)
{
    (void)unused;
    while (!g_isOver) {
        g_process();
        InterlockedIncrement(&g_rounds);
        Sleep(1);
    }
    return 0;
}

static DWORD WINAPI ChildrenThread(PVOID unused)
{
    (void)unused;
    while (!g_isOver) {
        HANDLE child = StartMyself(L"LEAVE 2");
        if (child == NULL) { Sleep(100); continue; }
        WaitForSingleObject(child, 60000);
        CloseHandle(child);
        InterlockedIncrement(&g_children);
    }
    return 0;
}

static void TestStress(DWORD seconds)
{
    static const WCHAR kKeeper[] = L"ExSvcHost.exe";
    HANDLE threads[STRESS_THREADS + 2];
    DWORD index, before = HandlesOfPrograms(kKeeper), own = HandlesOfPrograms(L"IDLETASK.EXE"), after = 0;

    for (index = 0; index < STRESS_THREADS; index++)
        threads[index] = CreateThread(NULL, 0, WorkerThread, (PVOID)(ULONG_PTR)index, 0, NULL);
    threads[STRESS_THREADS] = CreateThread(NULL, 0, HurryThread, NULL, 0, NULL);
    threads[STRESS_THREADS + 1] = CreateThread(NULL, 0, ChildrenThread, NULL, 0, NULL);
    Sleep(seconds * 1000);
    g_isOver = 1;
    /* Workers that wait for their turn while nobody hurries any more. */
    for (index = 0; index < STRESS_THREADS + 2; index++) {
        while (WaitForSingleObject(threads[index], 200) == WAIT_TIMEOUT_) g_process();
        CloseHandle(threads[index]);
    }
    Check(g_turns > 0, "stress", "tasks that had their turn", (DWORD)g_turns);
    CheckValue((DWORD)g_lateTurns, 0, "stress", "tasks whose turn did not come");
    CheckValue((DWORD)g_stillStopped, 0, "stress", "tasks with \"stop\" set during their turn");
    CheckValue((DWORD)g_refusals, 0, "stress", "tasks that were refused");
    Info("stress", "programs that ended with tasks", (DWORD)g_children);
    Info("stress", "times ProcessIdleTasks came back", (DWORD)g_rounds);
    for (index = 0; index < 20 && before != 0; index++) {       /* the thread pool takes its time */
        after = HandlesOfPrograms(kKeeper);
        if (after <= before + 2) break;
        Sleep(500);
    }
    Info("stress", "handles of the tasks' keeper before", before);
    if (before != 0) Check(after <= before + 4, "stress", "and afterwards", after);
    Info("stress", "handles of this program before", own);
    after = HandlesOfPrograms(L"IDLETASK.EXE");
    Check(after <= own + 20, "stress", "and afterwards", after);        /* RPC keeps some threads and connections */
}

/*--------------------------------------------------------------------------- idle, input -------*/
static void TestIdle(void)
{
    IDLE_TASK task;
    DWORD start;

    if (!CheckValue(Register(&task), 0, "idle", "a task, error")) return;
    start = GetTickCount();
    Check(WaitForSingleObject(task.Start, 40 * 60 * 1000) == WAIT_OBJECT_0_, "idle", "it has its turn, after seconds",
          (GetTickCount() - start) / 1000);
    Check(!IsSet(task.Stop), "idle", "it need not stop", 0);
    Sleep(3000);
    Check(IsSet(task.Start) && !IsSet(task.Stop), "input", "nobody needs the computer", 0);
    start = GetTickCount();
    keybd_event(0x11 /* VK_CONTROL */, 0, 0, 0);
    keybd_event(0x11, 0, 2 /* KEYEVENTF_KEYUP */, 0);
    Check(WaitForSingleObject(task.Stop, 10000) == WAIT_OBJECT_0_, "input", "a key: it has to stop, after milliseconds",
          GetTickCount() - start);
    Check(!IsSet(task.Start), "input", "\"start\" is not set any more", 0);
    Unregister(&task);
}

/* The entry: there is no C runtime. */
void __stdcall start(void)
{
    LPCWSTR arguments = TestArguments();

    g_register   = (REGISTER_IDLE_TASK)Routine(L"advapi32.dll", "RegisterIdleTask");
    g_unregister = (UNREGISTER_IDLE_TASK)Routine(L"advapi32.dll", "UnregisterIdleTask");
    g_process    = (PROCESS_IDLE_TASKS)Routine(L"advapi32.dll", "ProcessIdleTasks");
    if (g_register == NULL || g_unregister == NULL || g_process == NULL) ExitProcess(TestResult());
    if (arguments[0] == 'L') ExitProcess(LeaveTasks(WideToNumber(arguments + 5)));
    if (arguments[0] == 'I') {
        TestIdle();
    } else {
        TestRefused();
        TestEvents();
        TestProcess();
        TestEnded();
        TestMost();
        TestStress(arguments[0] != 0 ? WideToNumber(arguments) : 20);
    }
    ExitProcess(TestResult());
}
