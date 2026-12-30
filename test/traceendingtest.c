/*===========================================================================
  traceendingtest.c -- TRACEEND.EXE and TRACEEND.DLL: nobody waits for a program
                       that listens to WMI and does not answer, or that is just
                       ending; the same way on Windows XP SP3 and on Windows 2000
                       with ExWrapper.

  WHY
  ---
  A DLL that writes event traces registers in its DllMain and takes that back
  there when the program ends (Office 2010's MSO.DLL and GROOVEEX.DLL do). On
  Windows 2000 both are calls to a service, which tells every process that
  listens to WMI data about it, on the caller's time -- the ending one, too, which
  cannot answer any more. They waited for each other for ever, and with them
  everybody who wanted to register afterwards: Explorer stopped before the desktop
  was there (modules/exadvapi/exadvapi_wmidelivery.c).

  WHAT
  ----
  alone      A child process loads the DLL, which registers a number of providers,
             listens to WMI's event for every provider that comes or goes, and
             ends; the DLL takes the registrations back in its DllMain. One child
             after the other: nobody else registers meanwhile, so the first event
             the child is told of is that of its own end.
  together   Several of them at once, again and again: some listen before they
             register, some call FreeLibrary first, some are ended by
             TerminateProcess -- what they have registered goes with them.
  silent     A child that only listens, with all its threads suspended: before it
             has been told anything, and once more after that. This program
             registers providers and takes them back meanwhile. When the child goes
             on, it hears of every one of them twice, first of the one that came
             first. (Windows XP tells of those that have gone in another order.)
  session    A session that enables the providers of children that come and end.

  Every child has to be gone in a few seconds, and this program must be able to
  register and take back a provider at any time between.

  Usage: TRACEEND.EXE [/rounds N] (10), with TRACEEND.DLL beside it; administrators.
  Output: "TRACEEND: PASS|FAIL|INFO ..." on the console and COM1, the last line
  "TRACEEND: RESULT pass=... fail=...". Exit code: the number of failed checks.

  Built twice from this file: with TRACE_ENDING_DLL defined it is the DLL.
===========================================================================*/
#include "excore.h"

typedef struct { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } TEST_GUID;
typedef struct { const TEST_GUID *Guid; HANDLE Handle; } GUID_REGISTRATION_;
typedef ULONGLONG TRACE_HANDLE_;
typedef ULONG (WINAPI *CONTROL_CALLBACK)(ULONG code, PVOID context, ULONG *reserved, PVOID buffer);

__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) ULONG   WINAPI RegisterTraceGuidsW(CONTROL_CALLBACK, PVOID, const TEST_GUID *, ULONG, GUID_REGISTRATION_ *, LPCWSTR, LPCWSTR, TRACE_HANDLE_ *);
__declspec(dllimport) ULONG   WINAPI UnregisterTraceGuids(TRACE_HANDLE_);

#define PROVIDERS       8u              /* of the DLL */

static ULONG WINAPI Control(ULONG code, PVOID context, ULONG *reserved, PVOID buffer)
{
    (void)code; (void)context; (void)reserved; (void)buffer;
    return 0;
}

/* The GUID of a process's provider with this number. */
static TEST_GUID ProviderGuid(DWORD processId, ULONG number)
{
    TEST_GUID provider = { 0x7D1F3A00, 0, 0x4B7E, { 0x9C, 0x21, 0x0E, 0x6B, 0x57, 0xA8, 0x44, 0x01 } };
    provider.Data1 += number;
    provider.Data2 = (USHORT)processId;
    return provider;
}

/* A provider with one class of events. */
static ULONG RegisterProvider(ULONG number, TRACE_HANDLE_ *registration)
{
    TEST_GUID provider = ProviderGuid(GetCurrentProcessId(), number), events = provider;
    GUID_REGISTRATION_ classes[1] = { { &events, NULL } };
    events.Data4[7] = 2;
    *registration = 0;
    return RegisterTraceGuidsW(Control, NULL, &provider, 1, classes, NULL, NULL, registration);
}

#ifdef TRACE_ENDING_DLL
/*---------------------------------------------------------------------------
  The DLL.
---------------------------------------------------------------------------*/
static TRACE_HANDLE_ g_registrations[PROVIDERS];

/* How many of its providers are registered. */
__declspec(dllexport) ULONG RegisterProviders(void)
{
    ULONG number, registered = 0;
    for (number = 0; number < PROVIDERS; number++) if (RegisterProvider(number, &g_registrations[number]) == 0) registered++;
    return registered;
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, PVOID reserved)
{
    ULONG number;
    (void)instance; (void)reserved;
    if (reason == 0 /* DLL_PROCESS_DETACH */) for (number = 0; number < PROVIDERS; number++) if (g_registrations[number] != 0) UnregisterTraceGuids(g_registrations[number]);
    return TRUE;
}

#else
/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
#define REPORT_PREFIX           "TRACEEND: "
#define LINE_BYTES              300u
#define PATH_CHARACTERS         520u
#define CHILDREN                6u              /* at the same time */
#define KILLED_CHILD            4u              /* the one of them that is ended from outside */
#define SILENT_REGISTRATIONS    20u             /* while the listener is suspended: registered and taken back */
#define EVENTS_OF_A_PROVIDER    2u              /* it comes, it goes */
#define ENDS_WITHIN_MS          20000u          /* on a slow machine */
#define ANSWERS_WITHIN_MS       10000u
#define CALLBACK_DIRECT         4u              /* WmiNotificationRegistration: the callback, at once */
#define DID_NOT_ANSWER          0xFFFFFFFFu
#define CHILD_IS_READY          70000u          /* the child's exit code: this, and how many providers it had */
#define LISTENER_HEARD_ALL      80000u          /* the listener's */
#define LISTENER_MISSED         81000u          /* ... and how many events have come */
#define EVENTS_OUT_OF_ORDER     89999u
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define SNAPSHOT_OF_THREADS     4UL             /* TH32CS_SNAPTHREAD */
#define THREAD_SUSPEND_RESUME_  2UL
#define EVENT_MODIFY_STATE_     2UL
#define MODE_SEQUENTIAL_        1UL             /* EVENT_TRACE_PROPERTIES.LogFileMode */
#define CONTROL_STOP_           1UL             /* ControlTrace */
#define TRACED_GUID_            0x00020000UL

typedef struct { DWORD Size; LPWSTR Reserved, Desktop, Title; DWORD X, Y, Width, Height, CharsX, CharsY, Fill, Flags; WORD Show, Reserved2; PVOID Reserved3; HANDLE In, Out, Error; } STARTUP;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } STARTED;
typedef struct { DWORD Size, Usage, ThreadId, ProcessId; LONG BasePriority, DeltaPriority; DWORD Flags; } THREAD_ENTRY;       /* THREADENTRY32 */
typedef struct {                                /* WNODE_HEADER; the GUIDs of the provider lie somewhere behind it */
    ULONG BufferSize, ProviderId; ULONGLONG HistoricalContext, TimeStamp; TEST_GUID Guid; ULONG ClientContext, Flags;
} EVENT_HEADER_;
typedef struct {                                /* EVENT_TRACE_PROPERTIES and room for the names */
    EVENT_HEADER_ Wnode;
    ULONG BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer, EnableFlags; LONG AgeLimit;
    ULONG NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost; HANDLE LoggerThreadId;
    ULONG LogFileNameOffset, LoggerNameOffset;
    ULONG Padding; WCHAR SessionName[40], FileName[PATH_CHARACTERS];
} SESSION;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, STARTUP *, STARTED *);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, DWORD, DWORD (WINAPI *)(PVOID), PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, DWORD *);
__declspec(dllimport) HANDLE  WINAPI OpenThread(DWORD, BOOL, DWORD);
__declspec(dllimport) DWORD   WINAPI SuspendThread(HANDLE);
__declspec(dllimport) DWORD   WINAPI ResumeThread(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI Thread32First(HANDLE, THREAD_ENTRY *);
__declspec(dllimport) BOOL    WINAPI Thread32Next(HANDLE, THREAD_ENTRY *);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) ULONG   WINAPI WmiNotificationRegistrationW(const TEST_GUID *, BOOLEAN, PVOID, ULONG_PTR, ULONG);
__declspec(dllimport) ULONG   WINAPI StartTraceW(TRACE_HANDLE_ *, LPCWSTR, SESSION *);
__declspec(dllimport) ULONG   WINAPI ControlTraceW(TRACE_HANDLE_, LPCWSTR, SESSION *, ULONG);
__declspec(dllimport) ULONG   WINAPI EnableTrace(ULONG, ULONG, ULONG, const TEST_GUID *, TRACE_HANDLE_);

/* The event that tells of every provider that comes or goes; WMI's own provider listens to it, too. */
static const TEST_GUID kRegistrationsChanged = { 0xB48D49A1, 0xE777, 0x11D0, { 0xA5, 0x0C, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };
static const WCHAR     kListenerIsReady[] = L"TRACEEND.LISTENER.IS.READY";

static DWORD g_passed, g_failed;

static char *PutText(char *to, const char *text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

static char *PutNumber(char *to, DWORD number)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    while (count != 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

static void Say(const char *line)
{
    DWORD bytes = 0, written;
    int attempt;
    while (line[bytes] != 0) bytes++;
    WriteFile(GetStdHandle((DWORD)-11), line, bytes, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        HANDLE serial = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (serial != INVALID_HANDLE_VALUE) {
            WriteFile(serial, line, bytes, &written, NULL);
            CloseHandle(serial);
            return;
        }
        Sleep(4);
    }
}

static void Report(const char *verdict, const char *part, const char *check, DWORD number)
{
    char line[LINE_BYTES];
    PutText(PutNumber(PutText(PutText(PutText(PutText(PutText(PutText(line, REPORT_PREFIX), verdict), part), ": "), check), " "), number), "\r\n");
    Say(line);
}

static BOOL Check(BOOL isRight, const char *part, const char *check, DWORD number)
{
    Report(isRight ? "PASS " : "FAIL ", part, check, number);
    if (isRight) g_passed++; else g_failed++;
    return isRight;
}

/* What follows a switch on the command line, or NULL. */
static const WCHAR *SwitchValue(const WCHAR *name)
{
    const WCHAR *text = GetCommandLineW();
    ULONG index;
    for (; *text != 0; text++) {
        for (index = 0; name[index] != 0 && text[index] == name[index]; index++) { }
        if (name[index] == 0) return text + index;
    }
    return NULL;
}

/* The number behind a switch. */
static DWORD SwitchNumber(const WCHAR *name, DWORD otherwise)
{
    const WCHAR *text = SwitchValue(name);
    DWORD number = 0;
    if (text == NULL) return otherwise;
    for (; *text >= '0' && *text <= '9'; text++) number = number * 10 + (DWORD)(*text - '0');
    return number;
}

static WCHAR *PutWide(WCHAR *to, const WCHAR *text)
{
    while (*text != 0) *to++ = *text++;
    *to = 0;
    return to;
}

/*---------------------------------------------------------------------------
  The children.
---------------------------------------------------------------------------*/
static VOID WINAPI TakeEvent(PVOID event, ULONG_PTR context) { (void)event; (void)context; }

/* Providers and a listener, and then it ends. */
static void EndAsProvider(void)
{
    static WCHAR path[PATH_CHARACTERS];
    ULONG (*registerProviders)(void);
    ULONG registered = 0, error;
    BOOL listensFirst = SwitchValue(L" /listensfirst") != NULL;
    HMODULE dll;
    DWORD length = GetModuleFileNameW(NULL, path, PATH_CHARACTERS - 20);
    while (length != 0 && path[length - 1] != '\\') length--;
    PutWide(path + length, L"TRACEEND.DLL");
    dll = LoadLibraryW(path);
    registerProviders = dll != NULL ? (ULONG (*)(void))GetProcAddress(dll, "RegisterProviders") : NULL;
    if (registerProviders != NULL && !listensFirst) registered = registerProviders();
    error = WmiNotificationRegistrationW(&kRegistrationsChanged, TRUE, (PVOID)TakeEvent, 0, CALLBACK_DIRECT);
    if (error != 0) ExitProcess(error);
    if (registerProviders != NULL && listensFirst) registered = registerProviders();
    if (SwitchValue(L" /stay") != NULL) Sleep(0xFFFFFFFFu);
    if (SwitchValue(L" /unload") != NULL) FreeLibrary(dll);
    ExitProcess(CHILD_IS_READY + registered);
}

/* What the listener has heard of the providers of the program that has started it. */
#define MOST_PROVIDERS          256u
static DWORD         g_providersOf;             /* its process id */
static LONG volatile g_eventsHeard;
static DWORD         g_newestProvider;          /* Data1 of its GUID */
static BYTE          g_timesHeard[MOST_PROVIDERS];                          /* by the last eight bits of Data1 */
static BOOL volatile g_isOutOfOrder;

static VOID WINAPI CountEvent(PVOID event, ULONG_PTR context)
{
    const EVENT_HEADER_ *header = (const EVENT_HEADER_ *)event;
    const BYTE *bytes = (const BYTE *)event;
    TEST_GUID provider = ProviderGuid(g_providersOf, 0);
    ULONG at, index;
    (void)context;
    for (at = sizeof(*header); at + sizeof(TEST_GUID) <= header->BufferSize; at += sizeof(ULONG)) {
        const TEST_GUID *found = (const TEST_GUID *)(bytes + at);
        if (found->Data2 != provider.Data2 || found->Data3 != provider.Data3) continue;
        for (index = 0; index < 8 && found->Data4[index] == provider.Data4[index]; index++) { }
        if (index != 8) continue;
        if (++g_timesHeard[found->Data1 % MOST_PROVIDERS] == 1) {           /* it has come: the next one after the last */
            if (g_newestProvider != 0 && found->Data1 != g_newestProvider + 1) g_isOutOfOrder = TRUE;
            g_newestProvider = found->Data1;
        } else if (g_timesHeard[found->Data1 % MOST_PROVIDERS] > EVENTS_OF_A_PROVIDER) {
            g_isOutOfOrder = TRUE;
        }
        InterlockedIncrement(&g_eventsHeard);
        return;
    }
}

/* Listens until it has heard of so many events. */
static void ListenAndCount(void)
{
    HANDLE isReady = OpenEventW(EVENT_MODIFY_STATE_, FALSE, kListenerIsReady);
    LONG expected = (LONG)SwitchNumber(L" /count ", 0);
    DWORD begin = GetTickCount();
    ULONG error;
    g_providersOf = SwitchNumber(L" /of ", 0);
    error = WmiNotificationRegistrationW(&kRegistrationsChanged, TRUE, (PVOID)CountEvent, 0, CALLBACK_DIRECT);
    if (error != 0 || isReady == NULL) ExitProcess(error);
    SetEvent(isReady);
    while (g_eventsHeard < expected && GetTickCount() - begin < 4 * ENDS_WITHIN_MS) Sleep(20);
    Sleep(100);                                 /* no more than there should be */
    ExitProcess(g_isOutOfOrder ? EVENTS_OUT_OF_ORDER : g_eventsHeard == expected ? LISTENER_HEARD_ALL : LISTENER_MISSED + (DWORD)g_eventsHeard);
}

/*---------------------------------------------------------------------------
  This program's own calls, each on a thread of its own: whoever has to wait for
  a program that does not answer would wait for ever.
---------------------------------------------------------------------------*/
/* Ends with how long that took. */
static DWORD WINAPI RegisterAndTakeBack(PVOID number)
{
    DWORD begin = GetTickCount();
    TRACE_HANDLE_ registration;
    if (RegisterProvider(1000 + (ULONG)(ULONG_PTR)number, &registration) != 0) return DID_NOT_ANSWER;
    UnregisterTraceGuids(registration);
    return GetTickCount() - begin;
}

static TRACE_HANDLE_ g_session;
typedef struct { DWORD ProcessId; ULONG Enable; } ENABLE_REQUEST;
static DWORD WINAPI EnableProviders(PVOID parameter)
{
    const ENABLE_REQUEST *request = (const ENABLE_REQUEST *)parameter;
    DWORD begin = GetTickCount();
    ULONG number;
    for (number = 0; number < PROVIDERS; number++) {
        TEST_GUID provider = ProviderGuid(request->ProcessId, number);
        EnableTrace(request->Enable, 0, 0, &provider, g_session);          /* it may be there, or not yet, or not any more */
    }
    return GetTickCount() - begin;
}

/* How long a thread with this routine has taken, or DID_NOT_ANSWER. */
static DWORD TimeOf(DWORD (WINAPI *routine)(PVOID), PVOID parameter)
{
    DWORD threadId, took = DID_NOT_ANSWER;
    HANDLE thread = CreateThread(NULL, 0, routine, parameter, 0, &threadId);
    if (thread == NULL) return DID_NOT_ANSWER;
    if (WaitForSingleObject(thread, ANSWERS_WITHIN_MS) != 0 || !GetExitCodeThread(thread, &took)) took = DID_NOT_ANSWER;
    CloseHandle(thread);
    return took;
}

static ULONG g_providersRegistered;             /* by this program: every one has a number of its own */
static void RegisterOne(DWORD *slowest)
{
    DWORD took = TimeOf(RegisterAndTakeBack, (PVOID)(ULONG_PTR)g_providersRegistered++);
    if (took > *slowest) *slowest = took;
}

static void CheckTime(const char *part, const char *what, DWORD slowest)
{
    if (slowest == DID_NOT_ANSWER) Check(FALSE, part, what, 0);
    else Check(TRUE, part, what, slowest);
}

/*---------------------------------------------------------------------------
  Children that end.
---------------------------------------------------------------------------*/
static HANDLE StartChild(const WCHAR *switches, DWORD *processId)
{
    static WCHAR command[PATH_CHARACTERS + 100];
    STARTUP startup = { sizeof(startup) };
    STARTED started;
    DWORD length;
    command[0] = '"';
    length = 1 + GetModuleFileNameW(NULL, command + 1, PATH_CHARACTERS);
    command[length] = '"';
    PutWide(command + length + 1, switches);
    if (!CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &started)) return NULL;
    CloseHandle(started.Thread);
    if (processId != NULL) *processId = started.ProcessId;
    return started.Process;
}

/* What came of the children, all rounds together. */
typedef struct { DWORD Programs, Killed, Late, Wrong, WrongCode, LongestRound, SlowestRegistration, SlowestEnable; } OUTCOME;

/* One round: `count` children at once, this program's own registration while they come and go and after them. */
static void RunRound(const WCHAR *const *switches, ULONG count, ULONG killedChild, OUTCOME *outcome)
{
    HANDLE children[CHILDREN];
    ENABLE_REQUEST enable[CHILDREN];
    DWORD begin = GetTickCount(), index;
    for (index = 0; index < count; index++) {
        children[index] = StartChild(switches[index], &enable[index].ProcessId);
        enable[index].Enable = TRUE;
    }
    if (count > 1) RegisterOne(&outcome->SlowestRegistration);              /* the single child is to be alone */
    if (g_session != 0) {
        for (index = 0; index < count; index++) {
            DWORD took = TimeOf(EnableProviders, &enable[index]);
            if (took > outcome->SlowestEnable) outcome->SlowestEnable = took;
            Sleep(index * 10);
        }
    }
    for (index = 0; index < count; index++) {
        DWORD exitCode = 0, elapsed;
        outcome->Programs++;
        if (children[index] == NULL) { outcome->Wrong++; outcome->WrongCode = GetLastError(); continue; }
        if (index == killedChild) {
            Sleep(300);
            TerminateProcess(children[index], CHILD_IS_READY + PROVIDERS);
            outcome->Killed++;
        }
        elapsed = GetTickCount() - begin;
        if (WaitForSingleObject(children[index], elapsed < ENDS_WITHIN_MS ? ENDS_WITHIN_MS - elapsed : 0) != 0) {
            outcome->Late++;
            RegisterOne(&outcome->SlowestRegistration);                     /* does somebody else have to wait for it? */
            TerminateProcess(children[index], 2);
        } else if (!GetExitCodeProcess(children[index], &exitCode) || exitCode != CHILD_IS_READY + PROVIDERS) {
            outcome->Wrong++;
            outcome->WrongCode = exitCode;
        }
        CloseHandle(children[index]);
        enable[index].Enable = FALSE;
        if (g_session != 0) {
            DWORD took = TimeOf(EnableProviders, &enable[index]);
            if (took > outcome->SlowestEnable) outcome->SlowestEnable = took;
        }
    }
    if (GetTickCount() - begin > outcome->LongestRound) outcome->LongestRound = GetTickCount() - begin;
    RegisterOne(&outcome->SlowestRegistration);
}

static void ReportOutcome(const char *part, const OUTCOME *outcome)
{
    Report("INFO ", part, "programs", outcome->Programs);
    if (outcome->Killed != 0) Report("INFO ", part, "... of them ended from outside", outcome->Killed);
    Report("INFO ", part, "the longest round, ms", outcome->LongestRound);
    if (outcome->Wrong != 0) Report("INFO ", part, "the exit code of the last one that went wrong", outcome->WrongCode);
    Check(outcome->Late == 0, part, "programs that did not end", outcome->Late);
    Check(outcome->Wrong == 0, part, "programs that could not register", outcome->Wrong);
    CheckTime(part, "the slowest registration meanwhile, ms", outcome->SlowestRegistration);
    if (g_session != 0) CheckTime(part, "the slowest enabling of a program's providers, ms", outcome->SlowestEnable);
}

static const WCHAR *const kTogether[CHILDREN] = { L" /ending", L" /ending /listensfirst", L" /ending /unload", L" /ending",
                                                  L" /ending /stay", L" /ending /listensfirst /unload" };

static void TestEndingPrograms(DWORD rounds)
{
    static const WCHAR *const kAlone[] = { L" /ending", L" /ending /listensfirst", L" /ending /unload", L" /ending" };
    static OUTCOME alone, together;
    DWORD round;
    for (round = 0; round < rounds; round++) RunRound(&kAlone[round % 4], 1, CHILDREN, &alone);
    ReportOutcome("alone", &alone);
    for (round = 0; round < rounds; round++) RunRound(kTogether, CHILDREN, KILLED_CHILD, &together);
    ReportOutcome("together", &together);
}

/*---------------------------------------------------------------------------
  A listener that does not answer.
---------------------------------------------------------------------------*/
/* Suspends a process's threads, or lets them go on; how many there are. */
static DWORD SuspendProcess(DWORD processId, BOOL isToStop)
{
    THREAD_ENTRY entry = { sizeof(entry) };
    HANDLE snapshot = CreateToolhelp32Snapshot(SNAPSHOT_OF_THREADS, 0), thread;
    DWORD count = 0;
    BOOL isThere;
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    for (isThere = Thread32First(snapshot, &entry); isThere; isThere = Thread32Next(snapshot, &entry)) {
        if (entry.ProcessId != processId || (thread = OpenThread(THREAD_SUSPEND_RESUME_, FALSE, entry.ThreadId)) == NULL) continue;
        if ((isToStop ? SuspendThread(thread) : ResumeThread(thread)) != 0xFFFFFFFFu) count++;
        CloseHandle(thread);
    }
    CloseHandle(snapshot);
    return count;
}

static void TestSilentListener(BOOL hasBeenToldBefore)
{
    const char *part = hasBeenToldBefore ? "silent, told before" : "silent";
    static WCHAR switches[80];
    WCHAR digits[12], *to;
    char number[12];
    HANDLE isReady = CreateEventW(NULL, FALSE, FALSE, kListenerIsReady), listener;
    DWORD processId, slowest = 0, index, exitCode = 0, registrations = SILENT_REGISTRATIONS + (hasBeenToldBefore ? 1 : 0);

    PutNumber(number, GetCurrentProcessId());
    for (index = 0; (digits[index] = (WCHAR)number[index]) != 0; index++) { }
    to = PutWide(PutWide(PutWide(switches, L" /listening /of "), digits), L" /count ");
    PutNumber(number, registrations * EVENTS_OF_A_PROVIDER);
    for (index = 0; (digits[index] = (WCHAR)number[index]) != 0; index++) { }
    PutWide(to, digits);

    listener = StartChild(switches, &processId);
    if (listener == NULL || WaitForSingleObject(isReady, ENDS_WITHIN_MS) != 0) {
        Check(FALSE, part, "a listener is there", GetLastError());
    } else {
        if (hasBeenToldBefore) { RegisterOne(&slowest); Sleep(500); }
        Check(SuspendProcess(processId, TRUE) >= 2, part, "the listener's threads are suspended", 0);
        for (index = 0; index < SILENT_REGISTRATIONS && slowest != DID_NOT_ANSWER; index++) RegisterOne(&slowest);
        CheckTime(part, "the slowest registration meanwhile, ms", slowest);
        SuspendProcess(processId, FALSE);
        if (WaitForSingleObject(listener, 5 * ENDS_WITHIN_MS) != 0) TerminateProcess(listener, 2);
        GetExitCodeProcess(listener, &exitCode);
        Check(exitCode == LISTENER_HEARD_ALL, part, "then it hears of all of them, first of the first", exitCode);
    }
    if (listener != NULL) CloseHandle(listener);
    CloseHandle(isReady);
}

/*---------------------------------------------------------------------------
  A session that enables the providers.
---------------------------------------------------------------------------*/
/* What StartTrace and ControlTrace are given. */
static SESSION *DescribeSession(SESSION *session, const WCHAR *fileName)
{
    session->Wnode.BufferSize = sizeof(*session);
    session->Wnode.Flags = TRACED_GUID_;
    session->LogFileMode = MODE_SEQUENTIAL_;
    session->LoggerNameOffset = __builtin_offsetof(SESSION, SessionName);
    session->LogFileNameOffset = __builtin_offsetof(SESSION, FileName);
    PutWide(session->FileName, fileName);
    return session;
}

static void TestSession(DWORD rounds)
{
    static const WCHAR kSessionName[] = L"TRACEEND";
    static SESSION old, begun, stopped;
    static OUTCOME outcome;
    static WCHAR fileName[PATH_CHARACTERS];
    ULONG error, round;
    DWORD length = GetTempPathW(PATH_CHARACTERS - 20, fileName);
    PutWide(fileName + length, L"TRACEEND.ETL");
    ControlTraceW(0, kSessionName, DescribeSession(&old, fileName), CONTROL_STOP_);     /* one that is left from before */
    error = StartTraceW(&g_session, kSessionName, DescribeSession(&begun, fileName));
    if (Check(error == 0, "session", "it has begun", error)) {
        for (round = 0; round < rounds; round++) RunRound(kTogether, CHILDREN, KILLED_CHILD, &outcome);
        ReportOutcome("session", &outcome);
        error = ControlTraceW(g_session, NULL, DescribeSession(&stopped, fileName), CONTROL_STOP_);
        Check(error == 0, "session", "it has ended", error);
    }
    g_session = 0;
    DeleteFileW(fileName);
}

void start(void)
{
    DWORD rounds = SwitchNumber(L" /rounds ", 10), slowest = 0;
    char line[LINE_BYTES];
    if (SwitchValue(L" /ending") != NULL) EndAsProvider();
    if (SwitchValue(L" /listening") != NULL) ListenAndCount();
    RegisterOne(&slowest);
    CheckTime("first", "a provider is registered and taken back, ms", slowest);
    TestEndingPrograms(rounds);
    TestSilentListener(FALSE);
    TestSilentListener(TRUE);
    TestSession(rounds);
    PutText(PutNumber(PutText(PutNumber(PutText(line, REPORT_PREFIX "RESULT pass="), g_passed), " fail="), g_failed), "\r\n");
    Say(line);
    ExitProcess(g_failed);
}
#endif
