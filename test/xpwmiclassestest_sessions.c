/*===========================================================================
  xpwmiclassestest_sessions.c -- the part "/sessions" of XPWMIC.EXE: the sessions of event
                                 tracing as objects (root\wmi:TraceLogger), and the logs
                                 of "Performance Logs and Alerts" (root\wmi:SysmonLog).

  Every value of an object is compared with what the system itself says about the session
  (ControlTrace, QueryAllTraces). The sessions are made in both ways -- by this program,
  looked at with WMI, and by WMI, looked at by this program -- and a provider of events of
  this program's own is switched on and off through a session's object: its callback tells
  what has arrived.

  Windows XP's evntrprv.dll does the work on both systems, and so its own ways are checked,
  too:
    * a method answers with a Windows error in ReturnValue, and Put with one for a result;
    * EnableTrace never works: the method is given the object's path only, and in it there is
      no number of the session. What the object says with Put does switch a provider on;
    * Put for a session that is there names a new file for it, unless the object has none;
    * a session that does not exist has an object, too, with its name and nothing else.
===========================================================================*/
#include "xpwmiclassestest.h"

typedef ULONGLONG SESSION_HANDLE;
typedef struct {                                /* EVENT_TRACE_PROPERTIES */
    DWORD      Bytes, ProviderId;
    SESSION_HANDLE Handle;
    ULONGLONG  TimeStamp;
    EXWMI_GUID Guid;
    DWORD      ClientContext, Flags;
    DWORD      BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer, EnableFlags;
    LONG       AgeLimit;
    DWORD      NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost;
    DWORD      LoggerThreadId;
    DWORD      LogFileNameOffset, LoggerNameOffset;
} SESSION_PROPERTIES;
#define NAME_CHARACTERS 260
typedef struct { SESSION_PROPERTIES Is; WCHAR Name[NAME_CHARACTERS], File[NAME_CHARACTERS]; } SESSION;

typedef struct { const EXWMI_GUID *Guid; HANDLE Registration; } EVENT_CLASS;            /* TRACE_GUID_REGISTRATION */
typedef struct { WORD Bytes, FieldFlags; DWORD Class, ThreadId, ProcessId; ULONGLONG TimeStamp; EXWMI_GUID Guid;
                 DWORD ClientContext, Flags; } EVENT_HEADER;                             /* EVENT_TRACE_HEADER */
typedef DWORD (WINAPI *CONTROL_CALLBACK)(DWORD request, PVOID context, DWORD *reserved, PVOID buffer);

__declspec(dllimport) DWORD WINAPI StartTraceW(SESSION_HANDLE *session, LPCWSTR name, SESSION_PROPERTIES *properties);
__declspec(dllimport) DWORD WINAPI ControlTraceW(SESSION_HANDLE session, LPCWSTR name, SESSION_PROPERTIES *properties, DWORD control);
__declspec(dllimport) DWORD WINAPI EnableTrace(DWORD isOn, DWORD flags, DWORD level, const EXWMI_GUID *provider, SESSION_HANDLE session);
__declspec(dllimport) DWORD WINAPI RegisterTraceGuidsW(CONTROL_CALLBACK callback, PVOID context, const EXWMI_GUID *provider, DWORD classes,
                                                       EVENT_CLASS *classList, LPCWSTR image, LPCWSTR resource, SESSION_HANDLE *registration);
__declspec(dllimport) DWORD WINAPI UnregisterTraceGuids(SESSION_HANDLE registration);
__declspec(dllimport) SESSION_HANDLE WINAPI GetTraceLoggerHandle(PVOID buffer);
__declspec(dllimport) UCHAR WINAPI GetTraceEnableLevel(SESSION_HANDLE session);
__declspec(dllimport) DWORD WINAPI GetTraceEnableFlags(SESSION_HANDLE session);
__declspec(dllimport) DWORD WINAPI TraceEvent(SESSION_HANDLE session, EVENT_HEADER *event);
typedef DWORD (WINAPI *QUERY_ALL_TRACES)(SESSION_PROPERTIES **properties, DWORD room, DWORD *count);

#define CONTROL_QUERY               0u
#define CONTROL_STOP                1u
#define CONTROL_UPDATE              2u
#define MODE_SEQUENTIAL             0x00000001u
#define MODE_CIRCULAR               0x00000002u
#define MODE_REAL_TIME              0x00000100u
#define MODE_IN_MEMORY              0x00000400u         /* EVENT_TRACE_BUFFERING_MODE */
#define MODE_OWN_SEQUENCE           0x00008000u         /* EVENT_TRACE_USE_LOCAL_SEQUENCE */
#define FLAG_TRACED_GUID            0x00020000u         /* WNODE_FLAG_TRACED_GUID */
#define REQUEST_ENABLE              4u                  /* WMI_ENABLE_EVENTS */
#define REQUEST_DISABLE             5u
#define ERROR_SESSION_NOT_FOUND     4201u               /* ERROR_WMI_INSTANCE_NOT_FOUND */
#define ERROR_ALREADY_EXISTS_       183u
#define WBEM_FLAG_UPDATE_ONLY_      1
#define WBEM_FLAG_CREATE_ONLY_      2
#define SESSIONS_AT_MOST            64u                 /* on Windows XP */
#define ONE_PROVIDER                1u

static WBEM_SERVICES *g_drivers;                        /* root\wmi */

/*---------------------------------------------------------------------------
  The sessions, past WMI.
---------------------------------------------------------------------------*/
static void Prepare(SESSION *session)
{
    memset(session, 0, sizeof(*session));
    session->Is.Bytes = sizeof(*session);
    session->Is.Flags = FLAG_TRACED_GUID;
    session->Is.LoggerNameOffset = sizeof(session->Is);
    session->Is.LogFileNameOffset = sizeof(session->Is) + sizeof(session->Name);
}

static DWORD LookAt(LPCWSTR name, SESSION *session)
{
    Prepare(session);
    return ControlTraceW(0, name, &session->Is, CONTROL_QUERY);
}

static DWORD Stop(LPCWSTR name)
{
    static SESSION session;
    Prepare(&session);
    return ControlTraceW(0, name, &session.Is, CONTROL_STOP);
}

/* All the sessions there are, asked for as Windows XP's programs do. */
static DWORD CountSessions(void)
{
    static SESSION sessions[SESSIONS_AT_MOST];
    SESSION_PROPERTIES *list[SESSIONS_AT_MOST];
    QUERY_ALL_TRACES queryAllTraces = (QUERY_ALL_TRACES)Function(L"advapi32.dll", "QueryAllTracesW");
    DWORD index, count = 0;
    for (index = 0; index < SESSIONS_AT_MOST; index++) {
        Prepare(&sessions[index]);
        list[index] = &sessions[index].Is;
    }
    Same("all sessions, with room for 64", queryAllTraces(list, SESSIONS_AT_MOST, &count), 0);
    return count;
}

static void MakeFileName(WCHAR *path, LPCWSTR name)
{
    GetWindowsDirectoryW(path, TEXT_CHARACTERS);
    Append(path, L"\\Temp\\");
    Append(path, name);
}

/*---------------------------------------------------------------------------
  This program's provider of events.
---------------------------------------------------------------------------*/
static const EXWMI_GUID kProvider = { 0x7D2F0B54, 0x3C61, 0x4E0A, { 0x9B, 0x1E, 0x52, 0x8A, 0x6C, 0x44, 0x0F, 0x31 } };
static const EXWMI_GUID kEvent    = { 0x7D2F0B55, 0x3C61, 0x4E0A, { 0x9B, 0x1E, 0x52, 0x8A, 0x6C, 0x44, 0x0F, 0x31 } };
static const WCHAR kProviderText[] = L"{7D2F0B54-3C61-4E0A-9B1E-528A6C440F31}";

static struct { HANDLE Changed; DWORD volatile Request, Level, Flags; SESSION_HANDLE volatile Session; } g_told;

static DWORD WINAPI TakeRequest(DWORD request, PVOID context, DWORD *reserved, PVOID buffer)
{
    (void)context; (void)reserved;
    if (request == REQUEST_ENABLE) {
        g_told.Session = GetTraceLoggerHandle(buffer);
        g_told.Level = GetTraceEnableLevel(g_told.Session);
        g_told.Flags = GetTraceEnableFlags(g_told.Session);
    }
    if (request == REQUEST_ENABLE || request == REQUEST_DISABLE) {
        g_told.Request = request;
        SetEvent(g_told.Changed);
    }
    return 0;
}

static BOOL IsTold(DWORD request)
{
    return WaitForSingleObject(g_told.Changed, 10000) == WAIT_OBJECT_0_ && g_told.Request == request;
}

static DWORD WriteEvents(DWORD count)
{
    EVENT_HEADER event;
    DWORD index, failures = 0;
    for (index = 0; index < count; index++) {
        memset(&event, 0, sizeof(event));
        event.Bytes = sizeof(event);
        event.Guid = kEvent;
        event.Flags = FLAG_TRACED_GUID;
        event.Class = 1;
        if (TraceEvent(g_told.Session, &event) != 0) failures++;
    }
    return failures;
}

/*---------------------------------------------------------------------------
  An object and its session.
---------------------------------------------------------------------------*/
static void MakePath(WCHAR *path, LPCWSTR name)
{
    SetText(path, L"TraceLogger.Name=\"");
    Append(path, name);
    Append(path, L"\"");
}

static BOOL IsText(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR expected)
{
    BSTR text = TextOf(object, property);
    BOOL isSame = lstrcmpW(text != NULL ? text : L"", expected) == 0;
    if (!isSame) { InfoText("it has", text); InfoText("instead of", expected); }
    SysFreeString(text);
    return isSame;
}

/* Every number of the object is the session's. Those that go on changing by themselves may
   have grown between the two questions. */
static void CompareWithSession(WBEM_OBJECT *object, const SESSION *session)
{
    static const struct { LPCWSTR Property; DWORD Place; BOOL IsGrowing; } kNumbers[] = {
#define PLACE(field) (DWORD)(ULONG_PTR)&((SESSION_PROPERTIES *)0)->field
        { L"BufferSize", PLACE(BufferSize) }, { L"MinimumBuffers", PLACE(MinimumBuffers) },
        { L"MaximumBuffers", PLACE(MaximumBuffers) }, { L"MaximumFileSize", PLACE(MaximumFileSize) },
        { L"FlushTimer", PLACE(FlushTimer) }, { L"AgeLimit", PLACE(AgeLimit) }, { L"LoggerId", PLACE(Handle) },
        { L"NumberOfBuffers", PLACE(NumberOfBuffers), TRUE }, { L"FreeBuffers", PLACE(FreeBuffers), TRUE },
        { L"EventsLost", PLACE(EventsLost) }, { L"BuffersWritten", PLACE(BuffersWritten), TRUE },
        { L"LogBuffersLost", PLACE(LogBuffersLost) }, { L"RealTimeBuffersLost", PLACE(RealTimeBuffersLost) },
        { L"LoggerThreadId", PLACE(LoggerThreadId) },
    };
    DWORD index;
    for (index = 0; index < sizeof(kNumbers) / sizeof(kNumbers[0]); index++) {
        DWORD is = NumberIn(object, kNumbers[index].Property), expected = *(const DWORD *)((const BYTE *)&session->Is + kNumbers[index].Place);
        BOOL isRight = is == expected || (kNumbers[index].IsGrowing && (is > expected ? is - expected : expected - is) <= 2);
        if (!isRight) Info("the session has", expected);
        CheckNamed(isRight && HasValue(object, kNumbers[index].Property), "the session's", kNumbers[index].Property, is);
    }
    Check(IsText(object, L"Name", session->Name), "its name", 0);
    Check(IsText(object, L"LogFileName", session->File), "its file", 0);
}

/* A number at a place of a list (EnableFlags, Level); the list's length by the way. */
static DWORD NumberAt(WBEM_OBJECT *object, LPCWSTR property, DWORD place, DWORD *count)
{
    WMI_VALUE value;
    DWORD number = (DWORD)-1;
    *count = 0;
    memset(&value, 0, sizeof(value));
    if (EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return number;
    if (value.Kind == (VT_ARRAY_ | VT_I4_)) {
        *count = value.Array->Count;
        if (place < *count) number = ((DWORD *)value.Array->Data)[place];
    }
    VariantClear(&value);
    return number;
}

static BOOL IsTextAt(WBEM_OBJECT *object, LPCWSTR property, DWORD place, LPCWSTR expected)
{
    WMI_VALUE value;
    BOOL isSame = FALSE;
    memset(&value, 0, sizeof(value));
    if (EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return FALSE;
    if (value.Kind == (VT_ARRAY_ | VT_BSTR_) && place < value.Array->Count) isSame = lstrcmpiW(((BSTR *)value.Array->Data)[place], expected) == 0;
    VariantClear(&value);
    return isSame;
}

/* What the session has switched on: this program's provider and nothing else. */
static void CheckSwitchedOn(WBEM_OBJECT *object, DWORD flags, DWORD level)
{
    DWORD count = 0;
    Check(IsTextAt(object, L"Guid", 0, kProviderText), "the provider that is on", 0);
    Same("its flags", NumberAt(object, L"EnableFlags", 0, &count), flags);
    Same("... one of them", count, ONE_PROVIDER);
    Same("its level", NumberAt(object, L"Level", 0, &count), level);
    Same("... one of them, too", count, ONE_PROVIDER);
}

static void PutLists(WBEM_OBJECT *object, LPCWSTR flagsProperty, DWORD flags, DWORD level)
{
    BSTR provider = SysAllocString(kProviderText);
    PutList(object, L"Guid", VT_BSTR_, &provider, sizeof(provider), 1);         /* the list's from now on */
    PutList(object, flagsProperty, VT_I4_, &flags, sizeof(flags), 1);
    PutList(object, L"Level", VT_I4_, &level, sizeof(level), 1);
}

/*---------------------------------------------------------------------------
  Sessions of this program's.
---------------------------------------------------------------------------*/
typedef struct { LPCWSTR Name, File; DWORD Mode; LPCWSTR ModeText; DWORD BufferSize, Minimum, Maximum, FileSize, FlushTimer; } PLAN;
#define IS_FILE_WRITTEN(plan) ((plan)->File != NULL && (plan)->Mode != MODE_IN_MEMORY)

static BOOL Begin(const PLAN *plan, SESSION *session, SESSION_HANDLE *handle)
{
    WCHAR path[TEXT_CHARACTERS];
    DWORD error;
    Stop(plan->Name);                                   /* left by an earlier run */
    Prepare(session);
    session->Is.BufferSize = plan->BufferSize;
    session->Is.MinimumBuffers = plan->Minimum;
    session->Is.MaximumBuffers = plan->Maximum;
    session->Is.MaximumFileSize = plan->FileSize;
    session->Is.FlushTimer = plan->FlushTimer;
    session->Is.LogFileMode = plan->Mode;
    if (plan->File != NULL) {
        MakeFileName(path, plan->File);
        DeleteFileW(path);
        memcpy(session->File, path, (Length(path) + 1) * sizeof(WCHAR));
    } else {
        session->Is.LogFileNameOffset = 0;
    }
    error = StartTraceW(handle, plan->Name, &session->Is);
    return CheckNamed(error == 0, "a session", plan->Name, error);
}

static const PLAN kPlans[] = {
    { L"XPWMIC in a file",   L"XPWMIC-1.ETL", MODE_SEQUENTIAL, L"Sequential", 64, 4, 8, 0, 5 },
    { L"XPWMIC in a circle", L"XPWMIC-2.ETL", MODE_CIRCULAR,   L"Circular", 16, 6, 20, 2, 0 },
    { L"XPWMIC live",        NULL,            MODE_REAL_TIME,  L"RealTime", 8, 3, 30, 0, 1 },
    { L"XPWMIC in memory",   L"XPWMIC-4.ETL", MODE_IN_MEMORY,  L"BufferOnly", 32, 2, 12, 0, 0 },
    { L"XPWMIC \x0416\x00E9\x4E2D", L"XPWMIC-\x0416\x00E9\x4E2D.ETL", MODE_SEQUENTIAL, L"Sequential", 128, 5, 9, 0, 0 },
};
#define PLAN_COUNT (sizeof(kPlans) / sizeof(kPlans[0]))

static void CheckShown(void)
{
    static SESSION session;
    static FOUND found;
    SESSION_HANDLE handle;
    WBEM_OBJECT *object;
    WCHAR path[TEXT_CHARACTERS];
    DWORD plan, index, before;

    g_part = "sessions shown";
    for (plan = 0; plan < PLAN_COUNT; plan++) Stop(kPlans[plan].Name);
    before = CountSessions();
    for (plan = 0; plan < PLAN_COUNT; plan++) if (!Begin(&kPlans[plan], &session, &handle)) return;
    Find(g_drivers, L"SELECT * FROM TraceLogger", &found);
    Same("the question", (DWORD)found.Result, 0);
    Same("as many as there are", found.Count, before + PLAN_COUNT);
    for (plan = 0; plan < PLAN_COUNT; plan++) {
        for (index = 0, object = NULL; index < found.Count && object == NULL; index++) {
            BSTR name = TextOf(found.Object[index], L"Name");
            if (name != NULL && lstrcmpW(name, kPlans[plan].Name) == 0) object = found.Object[index];
            SysFreeString(name);
        }
        if (!CheckNamed(object != NULL, "is among them", kPlans[plan].Name, plan)) continue;
        if (!Same("the session itself", LookAt(kPlans[plan].Name, &session), 0)) continue;
        CompareWithSession(object, &session);
        Check(IsText(object, L"LogFileMode", kPlans[plan].ModeText), "its mode in words", session.Is.LogFileMode);
        Check(!HasValue(object, L"Guid"), "no provider is on", 0);
        MakePath(path, kPlans[plan].Name);
        object = GetOne(g_drivers, path);
        if (!Check(object != NULL, "by its path", 0)) continue;
        CompareWithSession(object, &session);
        Release(object);
    }
    Forget(&found);
    Find(g_drivers, L"SELECT * FROM TraceLogger WHERE Name='XPWMIC live'", &found);
    Same("one asked for by its name", found.Count, 1);
    Forget(&found);
    for (plan = 0; plan < PLAN_COUNT; plan++) {
        CheckNamed(Stop(kPlans[plan].Name) == 0, "stopped", kPlans[plan].Name, 0);
        MakePath(path, kPlans[plan].Name);
        object = GetOne(g_drivers, path);
        CheckNamed(object == NULL || !HasValue(object, L"BufferSize"), "and gone", kPlans[plan].Name, 0);
        Release(object);
        if (!IS_FILE_WRITTEN(&kPlans[plan])) continue;
        MakeFileName(path, kPlans[plan].File);
        CheckNamed(DeleteFileW(path), "its file", path, GetLastError());
    }
    Same("none is left", CountSessions(), before);
}

/*---------------------------------------------------------------------------
  A session's methods.
---------------------------------------------------------------------------*/
static DWORD SwitchProvider(LPCWSTR path, BOOL isOn, DWORD flags, DWORD level)
{
    WBEM_OBJECT *input = MethodInputIn(g_drivers, L"TraceLogger", L"EnableTrace");
    DWORD answer;
    PutTruth(input, L"Enable", isOn);
    PutLists(input, L"Flags", flags, level);
    answer = CallIn(g_drivers, path, L"EnableTrace", input, NULL);
    Release(input);
    return answer;
}

static void CheckMethodsOfOne(void)
{
    static SESSION session;
    SESSION_HANDLE handle;
    WBEM_OBJECT *object;
    static WCHAR path[TEXT_CHARACTERS], file[TEXT_CHARACTERS];
    DWORD written;

    g_part = "sessions methods";
    if (!Begin(&kPlans[0], &session, &handle)) return;
    MakePath(path, kPlans[0].Name);
    /* Windows XP's provider passes a handle here that it has never set: anything may be in it. */
    Info("EnableTrace does not know the session", SwitchProvider(path, TRUE, 5, 4));
    Same("the provider switched on", EnableTrace(TRUE, 5, 4, &kProvider, handle), 0);
    if (Check(IsTold(REQUEST_ENABLE), "it hears of it", g_told.Request)) {
        Same("... with the flags", g_told.Flags, 5);
        Same("... and the level", g_told.Level, 4);
    }
    object = GetOne(g_drivers, path);
    if (Check(object != NULL, "the session", 0)) CheckSwitchedOn(object, 5, 4);
    Release(object);
    LookAt(kPlans[0].Name, &session);
    written = session.Is.BuffersWritten;
    Same("ten events", WriteEvents(10), 0);
    Same("FlushTrace", CallIn(g_drivers, path, L"FlushTrace", NULL, NULL), 0);
    LookAt(kPlans[0].Name, &session);
    Check(session.Is.BuffersWritten > written, "their buffer is written", session.Is.BuffersWritten);
    Same("no event is lost", session.Is.EventsLost, 0);
    Same("the provider switched off", EnableTrace(FALSE, 0, 0, &kProvider, handle), 0);
    Check(IsTold(REQUEST_DISABLE), "it hears of it, too", g_told.Request);
    object = GetOne(g_drivers, path);
    Check(object != NULL && !HasValue(object, L"Guid"), "no provider is on", 0);
    Release(object);
    Same("StopTrace", CallIn(g_drivers, path, L"StopTrace", NULL, NULL), 0);
    Same("the session is gone", LookAt(kPlans[0].Name, &session), ERROR_SESSION_NOT_FOUND);
    MakeFileName(file, kPlans[0].File);
    Check(DeleteFileW(file), "its file", GetLastError());
}

/*---------------------------------------------------------------------------
  Sessions made with WMI. Each has a twin made by this program: the system changes some of
  the numbers it is given.
---------------------------------------------------------------------------*/
static const PLAN kTwin = { L"XPWMIC twin", L"XPWMIC-5.ETL", MODE_SEQUENTIAL | MODE_OWN_SEQUENCE, NULL, 32, 4, 40, 0, 7 };
static const WCHAR kMadeName[] = L"XPWMIC made by WMI \x00DF\x0130";
static const WCHAR kMadeFile[] = L"XPWMIC-3.ETL";
static const WCHAR kMadeMode[] = L"Sequential|LocalSequence";

static WBEM_OBJECT *NewSession(LPCWSTR name)
{
    WBEM_OBJECT *classObject = GetOne(g_drivers, L"TraceLogger"), *object = NULL;
    if (classObject != NULL && EXWMI_FAILED(classObject->Methods->SpawnInstance(classObject, 0, &object))) object = NULL;
    Release(classObject);
    if (object != NULL) PutText(object, L"Name", name);
    return object;
}

static void CompareWithTwin(const SESSION *session, const SESSION *twin)
{
    Same("its mode", session->Is.LogFileMode, twin->Is.LogFileMode);
    Same("a buffer's size", session->Is.BufferSize, twin->Is.BufferSize);
    Same("at least", session->Is.MinimumBuffers, twin->Is.MinimumBuffers);
    Same("at most", session->Is.MaximumBuffers, twin->Is.MaximumBuffers);
    Same("seconds until it is written", session->Is.FlushTimer, twin->Is.FlushTimer);
}

static DWORD Put(WBEM_OBJECT *object, LONG how)
{
    return (DWORD)g_drivers->Methods->PutInstance(g_drivers, object, how, NULL, NULL);
}

static void CheckChange(LPCWSTR path, SESSION_HANDLE twinHandle)
{
    static SESSION session, twin;
    WBEM_OBJECT *object = GetOne(g_drivers, path);
    if (!Check(object != NULL, "the object to change", 0)) return;
    Prepare(&twin);
    twin.Is.LogFileNameOffset = 0;
    twin.Is.MaximumBuffers = 55;
    twin.Is.FlushTimer = 9;
    Same("the twin is changed", ControlTraceW(twinHandle, NULL, &twin.Is, CONTROL_UPDATE), 0);
    LookAt(kTwin.Name, &twin);
    PutText(object, L"LogFileName", L"");
    PutNumber(object, L"MaximumBuffers", 55);
    PutNumber(object, L"FlushTimer", 9);
    PutLists(object, L"EnableFlags", 0x42, 5);
    Same("Put changes it", Put(object, WBEM_FLAG_UPDATE_ONLY_), 0);
    LookAt(kMadeName, &session);
    CompareWithTwin(&session, &twin);
    if (Check(IsTold(REQUEST_ENABLE), "the provider hears of the change", g_told.Request)) {
        Same("... with the flags", g_told.Flags, 0x42);
        Same("... and the level", g_told.Level, 5);
    }
    Release(object);
}

static void CheckMade(void)
{
    static SESSION session, twin;
    static WCHAR path[TEXT_CHARACTERS], file[TEXT_CHARACTERS];
    SESSION_HANDLE twinHandle;
    WBEM_OBJECT *object;

    g_part = "sessions made";
    Stop(kMadeName);
    MakeFileName(file, kMadeFile);
    DeleteFileW(file);
    MakePath(path, kMadeName);
    if (!Begin(&kTwin, &twin, &twinHandle)) return;
    LookAt(kTwin.Name, &twin);
    object = NewSession(kMadeName);
    if (!Check(object != NULL, "an object of the class", 0)) return;
    PutText(object, L"LogFileName", file);
    PutText(object, L"LogFileMode", kMadeMode);
    PutNumber(object, L"BufferSize", kTwin.BufferSize);
    PutNumber(object, L"MinimumBuffers", kTwin.Minimum);
    PutNumber(object, L"MaximumBuffers", kTwin.Maximum);
    PutNumber(object, L"FlushTimer", kTwin.FlushTimer);
    PutLists(object, L"EnableFlags", 0x21, 3);
    Same("Put begins it", Put(object, WBEM_FLAG_CREATE_ONLY_), 0);
    if (Same("the session is there", LookAt(kMadeName, &session), 0)) {
        SameText("its file", session.File, file);
        CompareWithTwin(&session, &twin);
    }
    if (Check(IsTold(REQUEST_ENABLE), "the provider hears of it", g_told.Request)) {
        Same("... with the flags", g_told.Flags, 0x21);
        Same("... and the level", g_told.Level, 3);
    }
    /* a result that is no error for WMI; Windows 2000's service makes 0 of all of these */
    Same("Put for one that is there", Put(object, WBEM_FLAG_CREATE_ONLY_), IS_WINDOWS_XP() ? ERROR_ALREADY_EXISTS_ : 0);
    Release(object);
    object = GetOne(g_drivers, path);
    if (Check(object != NULL, "by its path", 0)) {
        CompareWithSession(object, &session);
        Check(IsText(object, L"LogFileMode", kMadeMode), "its mode in words", session.Is.LogFileMode);
        CheckSwitchedOn(object, 0x21, 3);
    }
    Release(object);
    CheckChange(path, twinHandle);
    Same("StopTrace", CallIn(g_drivers, path, L"StopTrace", NULL, NULL), 0);
    Check(IsTold(REQUEST_DISABLE), "the provider hears of the end", g_told.Request);
    Same("the session is gone", LookAt(kMadeName, &session), ERROR_SESSION_NOT_FOUND);
    Check(DeleteFileW(file), "its file", GetLastError());
    Same("StopTrace for one that is gone", CallIn(g_drivers, path, L"StopTrace", NULL, NULL), ERROR_SESSION_NOT_FOUND);
    Same("the twin is stopped", Stop(kTwin.Name), 0);
    MakeFileName(file, kTwin.File);
    Check(DeleteFileW(file), "the twin's file", GetLastError());
}

void CheckSessions(void)
{
    SESSION_HANDLE registration = 0;
    EVENT_CLASS classes[1];
    g_part = "sessions";
    if (!Same("root\\wmi", (DWORD)Connect(L"root\\wmi", &g_drivers), 0)) return;
    g_told.Changed = CreateEventW(NULL, FALSE, FALSE, NULL);
    classes[0].Guid = &kEvent;
    classes[0].Registration = NULL;
    if (Same("a provider of events", RegisterTraceGuidsW(TakeRequest, NULL, &kProvider, 1, classes, NULL, NULL, &registration), 0)) {
        CheckShown();
        CheckMethodsOfOne();
        CheckMade();
        g_part = "sessions";
        Same("the provider taken back", UnregisterTraceGuids(registration), 0);
    }
    CloseHandle(g_told.Changed);
    Release(g_drivers);
}
