/*===========================================================================
  servicejointest.c -- SVCJOIN.EXE: does the service controller serve programs
                       while Windows is still starting the automatic services?

  Windows 2000 and Windows XP let every StartService wait until the last
  automatic service has started; with ExWrapper the request joins the automatic
  start (modules/exadvapi/exadvapi_servicestart.c). That can only be seen while
  Windows starts, so the test has two halves with a restart between them:

    SVCJOIN /install    copies itself into the Windows directory and creates the
                        services below; then restart the machine
    SVCJOIN             waits for the results, prints them and removes everything
    SVCJOIN /remove     removes everything

  While Windows starts, the automatic service "SvcJoinSlow" reports for up to
  three minutes that it is starting and so keeps the automatic start from
  ending. Beside it "SvcJoinTester", automatic too, asks for the others:
    * a service on demand, one that needs two others, one whose program is
      missing, one that stops again at once: they start, or fail with their
      error, while the automatic start is going on;
    * the state of a service and SetServiceBits: answered at any time;
    * six threads that ask for sixteen services, for a running one and for the
      one without a program, all at once and again and again: each service is
      started once, and every answer is the right one;
    * what has to wait: a service that needs the slow one, and the requests that
      take Windows 2000's own way (one that needs a disabled service, one that
      needs a load order group, one with arguments, and a second start of the
      service that has stopped: Windows completes a stop only when the automatic
      start is over). The tester then lets the slow service go on, and looks at
      their answers;
    * when the automatic start is over: starting and stopping as ever.

  "SVCJOIN: PASS|FAIL <check>" per check, "SVCJOIN: RESULT pass=<n> fail=<m>" at
  the end (exit code: failures). Console and COM1, hand-formatted (no C
  runtime). On Windows XP and on Windows 2000 without ExWrapper the answers are
  the same but come late: every check named "at once" fails there.
===========================================================================*/
#include "excore.h"

typedef HANDLE SC_HANDLE_;
typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);

typedef struct { DWORD type, state, accepted, win32Exit, serviceExit, checkPoint, waitHint; } SERVICE_STATUS_;
typedef struct { DWORD isLocked; LPWSTR owner; DWORD lockedForSeconds; } SERVICE_LOCK_STATUS_;
typedef VOID (WINAPI *SERVICE_MAIN)(DWORD, LPWSTR *);
typedef struct { LPCWSTR name; SERVICE_MAIN main; } SERVICE_TABLE_ENTRY_;

__declspec(dllimport) SC_HANDLE_ WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) SC_HANDLE_ WINAPI CreateServiceW(SC_HANDLE_, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
                                                       LPCWSTR, LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenServiceW(SC_HANDLE_, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(SC_HANDLE_, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI StartServiceA(SC_HANDLE_, DWORD, LPCSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(SC_HANDLE_, DWORD, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(SC_HANDLE_, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI QueryServiceLockStatusW(SC_HANDLE_, SERVICE_LOCK_STATUS_ *, DWORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI DeleteService(SC_HANDLE_);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(SC_HANDLE_);
__declspec(dllimport) BOOL    WINAPI StartServiceCtrlDispatcherW(const SERVICE_TABLE_ENTRY_ *);
__declspec(dllimport) HANDLE  WINAPI RegisterServiceCtrlHandlerW(LPCWSTR, VOID (WINAPI *)(DWORD));
__declspec(dllimport) BOOL    WINAPI SetServiceStatus(HANDLE, SERVICE_STATUS_ *);
__declspec(dllimport) BOOL    WINAPI SetServiceBits(HANDLE, DWORD, BOOL, BOOL);

#define GENERIC_READ_              0x80000000UL
#define GENERIC_WRITE_             0x40000000UL
#define FILE_APPEND_DATA_          0x00000004UL
#define FILE_SHARE_READ_WRITE_     0x00000003UL
#define OPEN_EXISTING_             3UL
#define OPEN_ALWAYS_               4UL
#define FILE_END_                  2UL
#define FILE_ATTRIBUTE_NORMAL_     0x00000080UL
#define EVENT_MODIFY_STATE_        0x00000002UL
#define INFINITE_                  0xFFFFFFFFUL
#define WAIT_TIMEOUT_              258UL

#define SC_MANAGER_ALL_ACCESS_     0x000F003FUL
#define SERVICE_ALL_ACCESS_        0x000F01FFUL
#define SERVICE_WIN32_OWN_PROCESS_ 0x00000010UL
#define SERVICE_AUTO_START_        2UL
#define SERVICE_DEMAND_START_      3UL
#define SERVICE_DISABLED_          4UL
#define SERVICE_ERROR_NORMAL_      1UL
#define SERVICE_STOPPED_           1UL
#define SERVICE_START_PENDING_     2UL
#define SERVICE_STOP_PENDING_      3UL
#define SERVICE_RUNNING_           4UL
#define SERVICE_ACCEPT_STOP_       0x00000001UL
#define SERVICE_CONTROL_STOP_      1UL
#define SV_TYPE_SERVER_MFPN_       0x00004000UL          /* one of the bits a service may announce */

#define ERROR_FILE_NOT_FOUND_                  2UL
#define ERROR_SERVICE_ALREADY_RUNNING_         1056UL
#define ERROR_SERVICE_DEPENDENCY_FAIL_         1068UL
#define ERROR_SERVICE_MARKED_FOR_DELETE_       1072UL

/*---------------------------------------------------------------------------
  The services.
---------------------------------------------------------------------------*/
typedef enum { RUNS, IS_SLOW, STOPS_AT_ONCE, TESTS, HAS_NO_PROGRAM } BEHAVIOUR;

typedef struct {
    LPCWSTR   name;
    DWORD     startType;
    BEHAVIOUR behaviour;
    LPCWSTR   group;
    LPCWSTR   needs;                                     /* each name with its zero; "+" before a group's */
} TEST_SERVICE;

#define MANY 16                                          /* "SvcJoinMany00" ..., on demand; every fourth needs the one before */
enum { SLOW, TESTER, PLAIN, FIRST, SECOND, THIRD, DISABLED, NEEDS_DISABLED, MISSING, STOPS, NEEDS_SLOW, MEMBER, NEEDS_GROUP,
       ARGUMENTS, FIRST_OF_MANY, SERVICE_COUNT = FIRST_OF_MANY + MANY };

static TEST_SERVICE g_services[SERVICE_COUNT] = {        /* what is needed comes before what needs it */
    { L"SvcJoinSlow",          SERVICE_AUTO_START_,   IS_SLOW,        NULL,            NULL },
    { L"SvcJoinTester",        SERVICE_AUTO_START_,   TESTS,          NULL,            NULL },
    { L"SvcJoinPlain",         SERVICE_DEMAND_START_, RUNS,           NULL,            NULL },
    { L"SvcJoinFirst",         SERVICE_DEMAND_START_, RUNS,           NULL,            L"SvcJoinSecond\0SvcJoinThird\0" },
    { L"SvcJoinSecond",        SERVICE_DEMAND_START_, RUNS,           NULL,            L"SvcJoinThird\0" },
    { L"SvcJoinThird",         SERVICE_DEMAND_START_, RUNS,           NULL,            NULL },
    { L"SvcJoinDisabled",      SERVICE_DISABLED_,     RUNS,           NULL,            NULL },
    { L"SvcJoinNeedsDisabled", SERVICE_DEMAND_START_, RUNS,           NULL,            L"SvcJoinDisabled\0" },
    { L"SvcJoinMissing",       SERVICE_DEMAND_START_, HAS_NO_PROGRAM, NULL,            NULL },
    { L"SvcJoinStops",         SERVICE_DEMAND_START_, STOPS_AT_ONCE,  NULL,            NULL },
    { L"SvcJoinNeedsSlow",     SERVICE_DEMAND_START_, RUNS,           NULL,            L"SvcJoinSlow\0" },
    { L"SvcJoinMember",        SERVICE_DEMAND_START_, RUNS,           L"SvcJoinGroup", NULL },
    { L"SvcJoinNeedsGroup",    SERVICE_DEMAND_START_, RUNS,           NULL,            L"+SvcJoinGroup\0" },
    { L"SvcJoinArguments",     SERVICE_DEMAND_START_, RUNS,           NULL,            NULL }
};

/* The rest of the table. */
static void NameTheMany(void)
{
    static const WCHAR pattern[] = L"SvcJoinMany00";
    static WCHAR names[MANY][sizeof(pattern) / sizeof(pattern[0]) + 1];          /* with the second zero of a list */
    int number, index;
    for (number = 0; number < MANY; number++) {
        TEST_SERVICE *service = &g_services[FIRST_OF_MANY + number];
        for (index = 0; pattern[index] != 0; index++) names[number][index] = pattern[index];
        names[number][index - 2] = (WCHAR)('0' + number / 10);
        names[number][index - 1] = (WCHAR)('0' + number % 10);
        service->name = names[number];
        service->startType = SERVICE_DEMAND_START_;
        service->behaviour = RUNS;
        service->needs = number % 4 == 3 ? names[number - 1] : NULL;
    }
}

static const WCHAR kGoOnEvent[] = L"SvcJoinSlowMayGoOn";
#define SLOW_AT_MOST_MS            180000                /* the slow service goes on by itself after this time */
#define AT_ONCE_MS                 6000                  /* a start "at once": a process is created, on a busy machine */
#define ANSWER_MS                  1500                  /* an answer "at once" */
#define REQUESTS_MS                20000                 /* how long the threads ask ... */
#define REQUESTS_AT_MOST_MS        90000                 /* ... and on a slow machine, until they have asked enough */
#define REQUESTS_WANTED            100
#define REQUEST_THREADS            6

/*---------------------------------------------------------------------------
  Lines of text: collected in a buffer of the caller's thread, then written to
  the console and COM1, or into the log.
---------------------------------------------------------------------------*/
typedef struct { char text[320]; DWORD length; } LINE;

static WCHAR g_programPath[MAX_PATH + 32], g_logPath[MAX_PATH + 32];

static void Put(LINE *line, const char *text)
{
    while (*text != 0 && line->length < sizeof(line->text) - 3) line->text[line->length++] = *text++;
}

static void PutNumber(LINE *line, DWORD value)
{
    char digits[12];
    int position = 11;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(line, digits + position);
}

static void WriteToConsole(LINE *line)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written, attempt;
    line->text[line->length++] = '\r';
    line->text[line->length++] = '\n';
    WriteFile(GetStdHandle((DWORD)-11), line->text, line->length, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, line->text, line->length, &written, NULL);
        CloseHandle(port);
    }
    line->length = 0;
}

static void WriteToLog(LINE *line)
{
    HANDLE log = CreateFileW(g_logPath, FILE_APPEND_DATA_, FILE_SHARE_READ_WRITE_, NULL, OPEN_ALWAYS_, 0, NULL);
    DWORD written;
    line->text[line->length++] = '\r';
    line->text[line->length++] = '\n';
    if (log != INVALID_HANDLE_VALUE) {
        SetFilePointer(log, 0, NULL, FILE_END_);
        WriteFile(log, line->text, line->length, &written, NULL);
        CloseHandle(log);
    }
    line->length = 0;
}

static LONG volatile g_passed, g_failed;

/* A check of the tester's: "PASS <check> (<value> <unit>)". */
static void Check(BOOL passed, const char *check, DWORD value, const char *unit)
{
    LINE line;
    line.length = 0;
    InterlockedIncrement(passed ? &g_passed : &g_failed);
    Put(&line, passed ? "PASS " : "FAIL ");
    Put(&line, check);
    Put(&line, " (");
    PutNumber(&line, value);
    Put(&line, unit);
    Put(&line, ")");
    WriteToLog(&line);
}

/*===========================================================================
  The services' side.
===========================================================================*/
static HANDLE g_statusHandle, g_stopEvent;
static const TEST_SERVICE *g_service;                    /* the one this process is */

static void ReportState(DWORD state, DWORD checkPoint, DWORD waitHint, DWORD error)
{
    SERVICE_STATUS_ status;
    status.type = SERVICE_WIN32_OWN_PROCESS_;
    status.state = state;
    status.accepted = state == SERVICE_RUNNING_ ? SERVICE_ACCEPT_STOP_ : 0;
    status.win32Exit = error;
    status.serviceExit = 0;
    status.checkPoint = checkPoint;
    status.waitHint = waitHint;
    SetServiceStatus(g_statusHandle, &status);
}

static VOID WINAPI ControlHandler(DWORD control)
{
    if (control == SERVICE_CONTROL_STOP_) SetEvent(g_stopEvent);
    else ReportState(SERVICE_RUNNING_, 0, 0, 0);
}

static DWORD WINAPI TesterThread(PVOID parameter);

static VOID WINAPI ServiceMain(DWORD argumentCount, LPWSTR *arguments)
{
    HANDLE goOn = NULL, tester;
    DWORD began = GetTickCount(), checkPoint = 1, threadId;
    LINE line;
    (void)arguments;

    if (g_service->behaviour == IS_SLOW) goOn = CreateEventW(NULL, TRUE, FALSE, kGoOnEvent);
    g_statusHandle = RegisterServiceCtrlHandlerW(g_service->name, ControlHandler);
    if (g_statusHandle == NULL) return;

    if (g_service == &g_services[ARGUMENTS]) {
        line.length = 0;
        Put(&line, "ARGUMENTS ");
        PutNumber(&line, argumentCount);
        WriteToLog(&line);
    }
    switch (g_service->behaviour) {
    case IS_SLOW:
        while (GetTickCount() - began < SLOW_AT_MOST_MS) {
            ReportState(SERVICE_START_PENDING_, checkPoint++, 10000, 0);
            if (WaitForSingleObject(goOn, 1000) != WAIT_TIMEOUT_) break;
        }
        break;
    case STOPS_AT_ONCE:
        line.length = 0;
        Put(&line, "STOPS-AT-ONCE STARTED");
        WriteToLog(&line);
        ReportState(SERVICE_STOPPED_, 0, 0, 0);
        return;
    case TESTS:
        tester = CreateThread(NULL, 0, TesterThread, NULL, 0, &threadId);
        if (tester != NULL) CloseHandle(tester);
        break;
    default:
        break;
    }
    ReportState(SERVICE_RUNNING_, 0, 0, 0);
    WaitForSingleObject(g_stopEvent, INFINITE_);
    ReportState(SERVICE_STOPPED_, 0, 0, 0);
}

static void RunAsService(DWORD number)
{
    SERVICE_TABLE_ENTRY_ table[2];
    if (number >= SERVICE_COUNT) return;
    g_service = &g_services[number];
    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    table[0].name = g_service->name; table[0].main = ServiceMain;
    table[1].name = NULL;            table[1].main = NULL;
    StartServiceCtrlDispatcherW(table);
}

/*===========================================================================
  The tester, while Windows starts.
===========================================================================*/
static SC_HANDLE_ g_manager, g_handles[SERVICE_COUNT];

static DWORD StateOf(int service)
{
    SERVICE_STATUS_ status;
    return QueryServiceStatus(g_handles[service], &status) ? status.state : 0;
}

static BOOL ReachesState(int service, DWORD wanted, DWORD milliseconds)
{
    DWORD began = GetTickCount();
    while (StateOf(service) != wanted) {
        if (GetTickCount() - began > milliseconds) return FALSE;
        Sleep(50);
    }
    return TRUE;
}

/* The controller's own lock on its list, held from the first automatic service
   to the last. */
static BOOL AutomaticStartIsGoingOn(void)
{
    static BYTE buffer[1024];
    DWORD needed;
    return QueryServiceLockStatusW(g_manager, (SERVICE_LOCK_STATUS_ *)buffer, sizeof(buffer), &needed) &&
           ((SERVICE_LOCK_STATUS_ *)buffer)->isLocked;
}

/* A StartService on a thread of its own: it may have to wait. */
typedef struct {
    int    service;
    BOOL   ansi;                                         /* StartServiceA */
    DWORD  argumentCount;
    DWORD volatile error;                                /* 0: started */
    DWORD volatile tookMs;
    HANDLE thread;
} START;

static DWORD WINAPI StartThread(PVOID parameter)
{
    static LPCWSTR arguments[2] = { L"one", L"two" };
    START *start = (START *)parameter;
    DWORD began = GetTickCount();
    BOOL started = start->ansi ? StartServiceA(g_handles[start->service], 0, NULL)
                               : StartServiceW(g_handles[start->service], start->argumentCount, start->argumentCount ? arguments : NULL);
    start->error = started ? 0 : GetLastError();
    start->tookMs = GetTickCount() - began;
    return 0;
}

static void BeginStart(START *start, int service, BOOL ansi, DWORD argumentCount)
{
    DWORD threadId;
    start->service = service;
    start->ansi = ansi;
    start->argumentCount = argumentCount;
    start->error = start->tookMs = 0xFFFFFFFFUL;
    start->thread = CreateThread(NULL, 0, StartThread, start, 0, &threadId);
}

static BOOL HasReturned(START *start, DWORD milliseconds)
{
    return WaitForSingleObject(start->thread, milliseconds) != WAIT_TIMEOUT_;
}

/* A start that has to be answered with `error` at once, while the automatic
   start is going on. */
static void CheckStartAtOnce(START *start, int service, BOOL ansi, DWORD error, DWORD milliseconds, const char *check)
{
    BeginStart(start, service, ansi, 0);
    if (!HasReturned(start, milliseconds)) Check(FALSE, check, milliseconds, " ms and no answer");
    else if (start->error != error) Check(FALSE, check, start->error, " is the error");
    else Check(AutomaticStartIsGoingOn(), check, start->tookMs, " ms");
}

/* Looks at a service's state all the time: how long does the controller take
   for an answer? */
static BOOL volatile  g_watchTheAnswers;
static DWORD volatile g_slowestAnswerMs, g_answers;
static DWORD WINAPI AnswerThread(PVOID parameter)
{
    (void)parameter;
    while (g_watchTheAnswers) {
        SERVICE_STATUS_ status;
        DWORD began = GetTickCount(), took;
        SC_HANDLE_ service = OpenServiceW(g_manager, g_services[PLAIN].name, SERVICE_ALL_ACCESS_);
        QueryServiceStatus(service, &status);
        CloseServiceHandle(service);
        took = GetTickCount() - began;
        if (took > g_slowestAnswerMs) g_slowestAnswerMs = took;
        g_answers++;
        Sleep(20);
    }
    return 0;
}

/* Asks for services all the time, on every thread in another order: for one of
   the many, for one that runs, for the one without a program. */
static BOOL volatile  g_askAllTheTime;
static LONG volatile  g_startsOfMany[MANY], g_asked[MANY], g_requests, g_wrongAnswers;
static DWORD volatile g_wrongAnswer;
/* Every one of the many was asked for, and often enough. */
static BOOL HasAskedEnough(void)
{
    DWORD index;
    for (index = 0; index < MANY; index++) if (g_asked[index] == 0) return FALSE;
    return g_requests >= REQUESTS_WANTED;
}
static DWORD WINAPI RequestThread(PVOID parameter)
{
    DWORD random = (DWORD)(ULONG_PTR)parameter * 7919 + 1;
    while (g_askAllTheTime) {
        int number;
        DWORD error;
        BOOL right;
        random = random * 1103515245UL + 12345UL;
        number = (int)((random >> 16) % MANY);
        switch ((random >> 22) & 3) {
        case 0:
            error = StartServiceW(g_handles[PLAIN], 0, NULL) ? 0 : GetLastError();
            right = error == ERROR_SERVICE_ALREADY_RUNNING_;
            break;
        case 1:
            error = StartServiceW(g_handles[MISSING], 0, NULL) ? 0 : GetLastError();
            right = error == ERROR_FILE_NOT_FOUND_;
            break;
        default:
            error = StartServiceW(g_handles[FIRST_OF_MANY + number], 0, NULL) ? 0 : GetLastError();
            if (error == 0) InterlockedIncrement(&g_startsOfMany[number]);
            InterlockedIncrement(&g_asked[number]);
            right = error == 0 || error == ERROR_SERVICE_ALREADY_RUNNING_;
        }
        InterlockedIncrement(&g_requests);
        if (!right) { g_wrongAnswer = error; InterlockedIncrement(&g_wrongAnswers); }
        Sleep((random >> 24) & 15);
    }
    return 0;
}

static BOOL LogContains(const char *text, DWORD times)
{
    static char content[32768];
    DWORD read = 0, position, length, found = 0;
    HANDLE log = CreateFileW(g_logPath, GENERIC_READ_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (log == INVALID_HANDLE_VALUE) return FALSE;
    if (!ReadFile(log, content, sizeof(content) - 1, &read, NULL)) read = 0;
    CloseHandle(log);
    content[read] = 0;
    for (position = 0; position < read; position++) {
        for (length = 0; text[length] != 0 && content[position + length] == text[length]; length++) {}
        if (text[length] == 0) found++;
    }
    return found >= times;
}

static void TestWhileWindowsStarts(void)
{
    static START plain, again, chain, missing, stops, stopsAgain, needsSlow, needsDisabled, needsGroup, withArguments, after;
    HANDLE answerThread, requestThreads[REQUEST_THREADS], goOn;
    DWORD threadId, index, began, tookMs, state, startedOnce = 0, running = 0;
    BOOL returned, right;
    SERVICE_STATUS_ status;

    right = ReachesState(SLOW, SERVICE_START_PENDING_, 120000) && AutomaticStartIsGoingOn();
    Check(right, "the slow service holds the automatic start", StateOf(SLOW), " is its state");
    if (!right) return;
    g_watchTheAnswers = TRUE;
    answerThread = CreateThread(NULL, 0, AnswerThread, NULL, 0, &threadId);

    CheckStartAtOnce(&plain, PLAIN, FALSE, 0, AT_ONCE_MS, "a service on demand starts at once");
    right = ReachesState(PLAIN, SERVICE_RUNNING_, AT_ONCE_MS);
    Check(right, "... and runs", StateOf(PLAIN), " is its state");
    CheckStartAtOnce(&again, PLAIN, FALSE, ERROR_SERVICE_ALREADY_RUNNING_, ANSWER_MS, "started again: already running, at once");
    CheckStartAtOnce(&chain, FIRST, TRUE, 0, 3 * AT_ONCE_MS, "a service that needs two others starts at once (StartServiceA)");
    Check(StateOf(SECOND) == SERVICE_RUNNING_ && StateOf(THIRD) == SERVICE_RUNNING_, "... and they run",
          StateOf(SECOND) * 10 + StateOf(THIRD), " are their states");
    CheckStartAtOnce(&missing, MISSING, FALSE, ERROR_FILE_NOT_FOUND_, AT_ONCE_MS, "a service without its program: its error at once");
    CheckStartAtOnce(&stops, STOPS, FALSE, 0, AT_ONCE_MS, "a service that stops by itself starts at once");
    for (began = GetTickCount(); (state = StateOf(STOPS)) != SERVICE_STOPPED_ && state != SERVICE_STOP_PENDING_ &&
                                 GetTickCount() - began < AT_ONCE_MS; ) Sleep(50);
    Check(state == SERVICE_STOPPED_ || state == SERVICE_STOP_PENDING_, "... and stops", state, " is its state");

    began = GetTickCount();
    right = SetServiceBits(g_statusHandle, SV_TYPE_SERVER_MFPN_, TRUE, TRUE);
    index = right ? 0 : GetLastError();
    SetServiceBits(g_statusHandle, SV_TYPE_SERVER_MFPN_, FALSE, TRUE);
    tookMs = GetTickCount() - began;
    Check(right, "a service announces something", index, " is the error");
    Check(tookMs < 2 * ANSWER_MS, "... at once", tookMs, " ms");

    BeginStart(&needsSlow, NEEDS_SLOW, FALSE, 0);
    BeginStart(&needsDisabled, NEEDS_DISABLED, FALSE, 0);
    BeginStart(&needsGroup, NEEDS_GROUP, FALSE, 0);
    BeginStart(&withArguments, ARGUMENTS, FALSE, 2);
    BeginStart(&stopsAgain, STOPS, FALSE, 0);

    g_askAllTheTime = TRUE;
    for (index = 0; index < REQUEST_THREADS; index++)
        requestThreads[index] = CreateThread(NULL, 0, RequestThread, (PVOID)(ULONG_PTR)(index + 1), 0, &threadId);
    Sleep(REQUESTS_MS);
    /* A slow machine -- an emulated one, a busy one -- asks less in the same time: it gets longer. */
    for (began = GetTickCount(); GetTickCount() - began < REQUESTS_AT_MOST_MS - REQUESTS_MS && !HasAskedEnough(); ) Sleep(500);
    Check(AutomaticStartIsGoingOn(), "the slow service still holds the automatic start", StateOf(SLOW), " is its state");
    Check(!HasReturned(&needsSlow, 0), "a service that needs the slow one waits for it", needsSlow.error, " is the answer");
    Check(!HasReturned(&needsDisabled, 0) && !HasReturned(&needsGroup, 0) && !HasReturned(&withArguments, 0) && !HasReturned(&stopsAgain, 0),
          "what has to go Windows 2000's own way waits, too", needsDisabled.error, " is the first answer");
    g_askAllTheTime = FALSE;
    for (index = 0; index < REQUEST_THREADS; index++) {
        if (WaitForSingleObject(requestThreads[index], 30000) == WAIT_TIMEOUT_) Check(FALSE, "a thread that asks for services hangs", index, "");
        CloseHandle(requestThreads[index]);
    }
    Check(g_wrongAnswers == 0, "six threads ask for services all the time: only right answers", g_wrongAnswers ? g_wrongAnswer : 0,
          " is the last wrong one");
    Check(g_requests >= REQUESTS_WANTED, "... and many", (DWORD)g_requests, " requests");
    for (index = 0; index < MANY; index++) {
        if (g_startsOfMany[index] == 1) startedOnce++;
        if (ReachesState(FIRST_OF_MANY + (int)index, SERVICE_RUNNING_, AT_ONCE_MS)) running++;
    }
    /* A service that another one needed first was started for that one: no request has got the answer "started". */
    Check(startedOnce >= MANY - MANY / 4 && startedOnce <= MANY, "... that start a service once each", startedOnce, " services");
    Check(running == MANY, "... all of them", running, " services run");
    g_watchTheAnswers = FALSE;
    WaitForSingleObject(answerThread, 30000);
    CloseHandle(answerThread);
    Check(g_slowestAnswerMs < ANSWER_MS && g_answers > 20, "a service's state is told at any time: the slowest answer", g_slowestAnswerMs, " ms");

    /* The slow service reports that it runs, and the automatic start ends. */
    goOn = OpenEventW(EVENT_MODIFY_STATE_, FALSE, kGoOnEvent);
    if (goOn != NULL) SetEvent(goOn);
    returned = HasReturned(&needsSlow, 60000);
    Check(returned && needsSlow.error == 0 && StateOf(SLOW) == SERVICE_RUNNING_, "a service that needs the slow one starts behind it",
          needsSlow.error, " is the error");
    right = ReachesState(NEEDS_SLOW, SERVICE_RUNNING_, 30000);
    Check(right, "... and runs", StateOf(NEEDS_SLOW), " is its state");
    returned = HasReturned(&needsDisabled, 60000);
    Check(returned && needsDisabled.error == ERROR_SERVICE_DEPENDENCY_FAIL_, "a service that needs a disabled one is refused",
          needsDisabled.error, " is the error");
    returned = HasReturned(&needsGroup, 60000);
    Check(returned && needsGroup.error == 0, "a service that needs a load order group starts", needsGroup.error, " is the error");
    right = ReachesState(MEMBER, SERVICE_RUNNING_, 30000);
    Check(right, "... behind the group's service", StateOf(MEMBER), " is its state");
    returned = HasReturned(&withArguments, 60000);
    Check(returned && withArguments.error == 0, "a service with arguments starts", withArguments.error, " is the error");
    for (began = GetTickCount(); !(right = LogContains("ARGUMENTS 3", 1)) && GetTickCount() - began < 30000; ) Sleep(200);
    Check(right, "... and gets them", 2, " of them");
    returned = HasReturned(&stopsAgain, 60000);
    Check(returned && stopsAgain.error == 0, "the service that has stopped starts once more", stopsAgain.error, " is the error");
    for (began = GetTickCount(); !(right = LogContains("STOPS-AT-ONCE STARTED", 2)) && GetTickCount() - began < 30000; ) Sleep(200);
    Check(right, "... really", 2, " runs");

    for (began = GetTickCount(); (right = AutomaticStartIsGoingOn()) && GetTickCount() - began < 120000; ) Sleep(200);
    Check(!right, "the automatic start ends", GetTickCount() - began, " ms later");
    right = ControlService(g_handles[PLAIN], SERVICE_CONTROL_STOP_, &status) && ReachesState(PLAIN, SERVICE_STOPPED_, 30000);
    Check(right, "then a service is stopped as ever", StateOf(PLAIN), " is its state");
    BeginStart(&after, PLAIN, FALSE, 0);
    returned = HasReturned(&after, 30000);
    Check(returned && after.error == 0 && ReachesState(PLAIN, SERVICE_RUNNING_, 30000), "and started as ever", after.error, " is the error");
}

static DWORD WINAPI TesterThread(PVOID parameter)
{
    LINE line;
    int service;
    (void)parameter;
    g_manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    for (service = 0; service < SERVICE_COUNT; service++)
        g_handles[service] = OpenServiceW(g_manager, g_services[service].name, SERVICE_ALL_ACCESS_);
    TestWhileWindowsStarts();
    line.length = 0;
    Put(&line, "END ");
    PutNumber(&line, (DWORD)g_passed);
    Put(&line, " ");
    PutNumber(&line, (DWORD)g_failed);
    WriteToLog(&line);
    return 0;
}

/*===========================================================================
  The two halves around the restart.
===========================================================================*/
static void Say(const char *text, DWORD value, BOOL withValue)
{
    LINE line;
    line.length = 0;
    Put(&line, "SVCJOIN: ");
    Put(&line, text);
    if (withValue) PutNumber(&line, value);
    WriteToConsole(&line);
}

static BOOL RemoveServices(void)
{
    SC_HANDLE_ manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    SERVICE_STATUS_ status;
    BOOL allGone = TRUE;
    int service;
    for (service = SERVICE_COUNT - 1; service >= 0; service--) {
        SC_HANDLE_ handle = OpenServiceW(manager, g_services[service].name, SERVICE_ALL_ACCESS_);
        DWORD began = GetTickCount();
        if (handle == NULL) continue;
        ControlService(handle, SERVICE_CONTROL_STOP_, &status);
        while (QueryServiceStatus(handle, &status) && status.state != SERVICE_STOPPED_ && GetTickCount() - began < 30000) Sleep(100);
        if (!DeleteService(handle) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE_) allGone = FALSE;
        CloseServiceHandle(handle);
    }
    CloseServiceHandle(manager);
    return allGone;
}

static void RemoveFiles(void)
{
    DWORD attempt;
    DeleteFileW(g_logPath);
    /* The last service's process may still be ending. */
    for (attempt = 0; attempt < 50 && !DeleteFileW(g_programPath) && GetLastError() != ERROR_FILE_NOT_FOUND_; attempt++) Sleep(100);
}

static int Install(void)
{
    static WCHAR ownPath[MAX_PATH], commandLine[MAX_PATH + 64], needs[256];
    static const WCHAR option[] = L"\" /service ";
    SC_HANDLE_ manager;
    int service, failures = 0;

    RemoveServices();
    RemoveFiles();
    GetModuleFileNameW(NULL, ownPath, MAX_PATH);
    if (!CopyFileW(ownPath, g_programPath, FALSE)) { Say("cannot copy the program, error ", GetLastError(), TRUE); return 1; }
    SetFileAttributesW(g_programPath, FILE_ATTRIBUTE_NORMAL_);       /* from a CD: read-only */
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_);
    for (service = 0; service < SERVICE_COUNT; service++) {
        const TEST_SERVICE *test = &g_services[service];
        SC_HANDLE_ handle;
        DWORD length = 0, index;
        commandLine[length++] = '"';
        for (index = 0; g_programPath[index] != 0; index++) commandLine[length++] = g_programPath[index];
        if (test->behaviour == HAS_NO_PROGRAM) commandLine[length - 1] = '_';             /* SVCJOIN.EX_ */
        for (index = 0; option[index] != 0; index++) commandLine[length++] = option[index];
        commandLine[length++] = (WCHAR)('0' + service / 10);
        commandLine[length++] = (WCHAR)('0' + service % 10);
        commandLine[length] = 0;
        for (index = 0; index < sizeof(needs) / sizeof(needs[0]); index++) needs[index] = 0;
        if (test->needs != NULL) for (index = 0; test->needs[index] != 0 || test->needs[index + 1] != 0; index++) needs[index] = test->needs[index];
        handle = CreateServiceW(manager, test->name, test->name, SERVICE_ALL_ACCESS_, SERVICE_WIN32_OWN_PROCESS_, test->startType,
                                SERVICE_ERROR_NORMAL_, commandLine, test->group, NULL, test->needs != NULL ? needs : NULL, NULL, NULL);
        if (handle == NULL) { Say("cannot create a service, error ", GetLastError(), TRUE); failures++; }
        else CloseServiceHandle(handle);
    }
    CloseServiceHandle(manager);
    if (failures == 0) Say("INSTALLED (restart the machine, then run SVCJOIN again)", 0, FALSE);
    return failures;
}

/* Prints the tester's log line by line; returns its number of failures, or -1
   when it has not ended. */
static int PrintResults(void)
{
    static char content[32768];
    HANDLE log = CreateFileW(g_logPath, GENERIC_READ_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD read = 0, position = 0, passed = 0, failed = 0;
    BOOL ended = FALSE;
    LINE line;
    if (log == INVALID_HANDLE_VALUE) return -1;
    if (!ReadFile(log, content, sizeof(content) - 1, &read, NULL)) read = 0;
    CloseHandle(log);
    content[read] = 0;
    while (position < read) {
        char *text = content + position;
        while (position < read && content[position] != '\r') position++;
        content[position] = 0;
        position += 2;
        if (text[0] == 'P' || text[0] == 'F') {
            if (text[0] == 'P') passed++; else failed++;
            line.length = 0;
            Put(&line, "SVCJOIN: ");
            Put(&line, text);
            WriteToConsole(&line);
        }
        if (text[0] == 'E' && text[1] == 'N' && text[2] == 'D') ended = TRUE;
    }
    if (!ended) Say("FAIL the tester has not come to its end", 0, FALSE);
    if (!ended) failed++;
    line.length = 0;
    Put(&line, "SVCJOIN: RESULT pass=");
    PutNumber(&line, passed);
    Put(&line, " fail=");
    PutNumber(&line, failed);
    WriteToConsole(&line);
    return (int)failed;
}

static int ReportAndRemove(void)
{
    DWORD began = GetTickCount();
    int failures;
    while (!LogContains("END ", 1) && GetTickCount() - began < 300000) Sleep(1000);
    failures = PrintResults();
    if (failures < 0) {
        Say("FAIL there are no results: SVCJOIN /install and a restart come first", 0, FALSE);
        Say("RESULT pass=0 fail=1", 0, FALSE);
        failures = 1;
    }
    if (!RemoveServices()) Say("not every service could be removed", 0, FALSE);
    RemoveFiles();
    return failures;
}

/* The word behind the program's name on the command line, or an empty string. */
static LPCWSTR Option(void)
{
    LPCWSTR line = GetCommandLineW();
    WCHAR end = ' ';
    if (*line == '"') { end = '"'; line++; }
    while (*line != 0 && *line != end) line++;
    if (*line == '"') line++;
    while (*line == ' ') line++;
    return line;
}

static void AppendName(LPWSTR path, UINT length, LPCWSTR name)
{
    if (length != 0 && path[length - 1] != '\\') path[length++] = '\\';
    while (*name != 0) path[length++] = *name++;
    path[length] = 0;
}

void start(void)
{
    static const WCHAR serviceOption[] = L"/service ";
    LPCWSTR option = Option();
    int index = 0, failures = 0;

    NameTheMany();
    AppendName(g_programPath, GetWindowsDirectoryW(g_programPath, MAX_PATH), L"SVCJOIN.EXE");
    AppendName(g_logPath, GetWindowsDirectoryW(g_logPath, MAX_PATH), L"SVCJOIN.LOG");
    while (serviceOption[index] != 0 && option[index] == serviceOption[index]) index++;
    if (serviceOption[index] == 0) RunAsService((DWORD)(option[index] - '0') * 10 + (DWORD)(option[index + 1] - '0'));
    else if (lstrcmpiW(option, L"/install") == 0) failures = Install();
    else if (lstrcmpiW(option, L"/remove") == 0) {
        RemoveServices();
        RemoveFiles();
        Say("REMOVED", 0, FALSE);
    } else failures = ReportAndRemove();
    ExitProcess((UINT)failures);
}
