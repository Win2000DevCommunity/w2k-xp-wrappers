/*===========================================================================
  tracegtest.c -- TRACEGT.EXE: on-target test of event trace providers as
                  Windows XP has them: registered without a wait, whatever the
                  service controller is doing (the installer's Section 10o), and
                  listed by EnumerateTraceGuids (advapi32), which ExAdvapi gives
                  Windows 2000 over its WMI service (exadvapi_traceguids.c).

  First the wait. While Windows starts its automatic services, the service
  controller's database is locked, and Windows 2000's advapi32 does not start
  the service that keeps the trace providers ("Wmi") before the lock is gone.
  The test locks the database itself and registers a provider on another thread:

    services-locked        the database is locked by the test;
    register-while-locked  the registration succeeds, in less than a second;
    trace-service-*        on Windows 2000 only: the service starts with the
                           system, runs, and its load order group comes before
                           the one of SamSs, which every logon waits for.

  Then the test registers two providers of its own (RegisterTraceGuidsW,
  two control GUIDs), starts a trace session (StartTraceW, a sequential log
  file in the user's temporary folder) and enables one provider in it
  (EnableTrace: flags 5, level 4), and asks EnumerateTraceGuids at each step:

    params-*        the caller's array checked as Windows XP checks it: no
                    array, a NULL first record, a NULL record within the
                    count (ERROR_INVALID_PARAMETER), an unreadable array
                    (ERROR_NOACCESS, the access violation's error);
    registered-*    both providers listed as WMI_GUIDTYPE_TRACECONTROL, not
                    enabled, no logger, level and flags 0;
    more-data       room for one record: ERROR_MORE_DATA and the full count;
    enabled-*       the enabled provider with the session's logger id, level
                    4, flags 5 and IsEnable; the other one unchanged; the
                    provider's control callback was told;
    disabled-*      after EnableTrace(FALSE): back to not enabled;
    after-unregister-*  after UnregisterTraceGuids the enumeration still
                    answers; whether the GUIDs are still listed is reported
                    (Windows XP's kernel keeps their entries for a while).

  The test's GUIDs are its own (random), so other providers of the machine do
  not matter; their number is reported as INFO. The same verdicts print on
  Windows XP SP3 and on Windows 2000 + ExWrapper, but for trace-service-*, which
  Windows XP's kernel does not need. Administrators only (a trace session needs
  the right to control trace sessions, the lock an administrator). Results on the console
  and COM1, "TRACEG: PASS|FAIL <check>", "TRACEG: RESULT pass=<n> fail=<m>";
  the exit code is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter,
                                                  DWORD flags, PDWORD threadId);

typedef struct { DWORD serviceType, currentState, controlsAccepted, win32ExitCode, serviceExitCode, checkPoint, waitHint; }
    SERVICE_STATUS_;
typedef struct {
    DWORD  serviceType, startType, errorControl;
    LPWSTR binaryPathName, loadOrderGroup;
    DWORD  tagId;
    LPWSTR dependencies, serviceStartName, displayName;
} SERVICE_CONFIGURATION_;
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) HANDLE  WINAPI LockServiceDatabase(HANDLE manager);
__declspec(dllimport) BOOL    WINAPI UnlockServiceDatabase(HANDLE databaseLock);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE manager, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE service, SERVICE_STATUS_ *status);
__declspec(dllimport) BOOL    WINAPI QueryServiceConfigW(HANDLE service, SERVICE_CONFIGURATION_ *configuration, DWORD bytes,
                                                         PDWORD needed);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE handle);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data,
                                                      PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE key);

#define INFINITE_                0xFFFFFFFFUL
#define SC_MANAGER_CONNECT_      0x0001UL
#define SC_MANAGER_LOCK_         0x0008UL
#define SERVICE_QUERY_CONFIG_    0x0001UL
#define SERVICE_QUERY_STATUS_    0x0004UL
#define SERVICE_AUTO_START_      2UL
#define SERVICE_RUNNING_         4UL
#define HKEY_LOCAL_MACHINE_      ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                0x00020019UL

#define STD_OUTPUT_HANDLE_      ((DWORD)-11)
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define INVALID_HANDLE_VALUE_   ((HANDLE)(LONG_PTR)-1)

#define ERROR_INVALID_PARAMETER_  87u
#define ERROR_MORE_DATA_          234u
#define ERROR_NOACCESS_           998u
#define WMI_GUIDTYPE_TRACECONTROL_ 0u
#define WNODE_FLAG_TRACED_GUID_   0x00020000u
#define EVENT_TRACE_FILE_MODE_SEQUENTIAL_ 0x00000001u
#define EVENT_TRACE_CONTROL_STOP_ 1u
#define WMI_ENABLE_EVENTS_        4u
#define WMI_DISABLE_EVENTS_       5u

typedef ULONGLONG TRACEHANDLE_;
typedef struct TG_GUID { ULONG Data1; USHORT Data2; USHORT Data3; UCHAR Data4[8]; } TG_GUID;
typedef struct TG_TRACE_GUID_PROPERTIES {
    TG_GUID Guid; ULONG GuidType; ULONG LoggerId; ULONG EnableLevel; ULONG EnableFlags; BOOLEAN IsEnable;
} TG_TRACE_GUID_PROPERTIES;
typedef struct TG_TRACE_GUID_REGISTRATION { const TG_GUID *Guid; HANDLE RegHandle; } TG_TRACE_GUID_REGISTRATION;
typedef struct TG_WNODE_HEADER {
    ULONG BufferSize; ULONG ProviderId; ULONGLONG HistoricalContext; ULONGLONG TimeStamp;
    TG_GUID Guid; ULONG ClientContext; ULONG Flags;
} TG_WNODE_HEADER;
typedef struct TG_EVENT_TRACE_PROPERTIES {
    TG_WNODE_HEADER Wnode;
    ULONG BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer, EnableFlags;
    LONG  AgeLimit;
    ULONG NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost;
    HANDLE LoggerThreadId;
    ULONG LogFileNameOffset, LoggerNameOffset;
} TG_EVENT_TRACE_PROPERTIES;

typedef ULONG (WINAPI *PFN_ControlCallback)(ULONG requestCode, PVOID context, ULONG *reserved, PVOID buffer);
__declspec(dllimport) ULONG WINAPI RegisterTraceGuidsW(PFN_ControlCallback, PVOID, const TG_GUID *, ULONG,
                                                       TG_TRACE_GUID_REGISTRATION *, LPCWSTR, LPCWSTR, TRACEHANDLE_ *);
__declspec(dllimport) ULONG WINAPI UnregisterTraceGuids(TRACEHANDLE_);
__declspec(dllimport) ULONG WINAPI StartTraceW(TRACEHANDLE_ *, LPCWSTR, TG_EVENT_TRACE_PROPERTIES *);
__declspec(dllimport) ULONG WINAPI ControlTraceW(TRACEHANDLE_, LPCWSTR, TG_EVENT_TRACE_PROPERTIES *, ULONG);
__declspec(dllimport) ULONG WINAPI EnableTrace(ULONG, ULONG, ULONG, const TG_GUID *, TRACEHANDLE_);
typedef ULONG (WINAPI *PFN_EnumerateTraceGuids)(TG_TRACE_GUID_PROPERTIES **, ULONG, ULONG *);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as xpexports2test.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15u]; value >>= 4; }
    Emit(text);
}

static void VerdictValue(BOOL passed, const char *check, const char *name, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "TRACEG: PASS " : "TRACEG: FAIL ");
    Emit(check);
    Emit(" "); Emit(name); Emit("="); EmitHex(value); Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("TRACEG: INFO "); Emit(what); Emit("="); EmitHex(value); Emit("\n");
}

/*---------------------------------------------------------------------------
  The test's providers and session.
---------------------------------------------------------------------------*/
static const TG_GUID kEnabledProvider = { 0x5d1b3f31, 0x8e7a, 0x4c62, { 0x9b, 0x14, 0x2f, 0x6a, 0x51, 0xc0, 0x7e, 0x93 } };
static const TG_GUID kOtherProvider   = { 0xa4c96e02, 0x3b55, 0x41d8, { 0x86, 0x2e, 0x7d, 0x09, 0xb3, 0x4f, 0x18, 0xc6 } };
static const TG_GUID kEventClass      = { 0x0f3e7a58, 0x61c4, 0x4b9e, { 0xa1, 0x77, 0x5c, 0x28, 0xe9, 0x03, 0xd6, 0x4b } };

static volatile LONG g_enableCallbacks, g_disableCallbacks;

static ULONG WINAPI ControlCallback(ULONG requestCode, PVOID context, ULONG *reserved, PVOID buffer)
{
    (void)context; (void)reserved; (void)buffer;
    if (requestCode == WMI_ENABLE_EVENTS_) g_enableCallbacks++;
    if (requestCode == WMI_DISABLE_EVENTS_) g_disableCallbacks++;
    return 0;
}

static BOOL SameGuid(const TG_GUID *a, const TG_GUID *b)
{
    const BYTE *x = (const BYTE *)a, *y = (const BYTE *)b;
    int index;
    for (index = 0; index < 16; index++) if (x[index] != y[index]) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  A registration while the service controller is starting services.
---------------------------------------------------------------------------*/
#define DATABASE_LOCKED_MS   5000               /* the test keeps the lock for no longer than this */
#define PROMPT_ANSWER_MS     1000

static const TG_GUID kEarlyProvider = { 0x7c20e4b9, 0x15fa, 0x4d03, { 0xb8, 0x6d, 0x91, 0x3e, 0x47, 0xaa, 0x05, 0xf2 } };

typedef struct { TRACEHANDLE_ handle; ULONG answer; DWORD milliseconds; } EARLY_REGISTRATION;

static DWORD WINAPI RegisterEarlyProvider(PVOID parameter)
{
    static TG_TRACE_GUID_REGISTRATION eventClass = { &kEventClass, NULL };
    EARLY_REGISTRATION *registration = (EARLY_REGISTRATION *)parameter;
    DWORD began = GetTickCount();
    registration->answer = RegisterTraceGuidsW(ControlCallback, NULL, &kEarlyProvider, 1, &eventClass, NULL, NULL,
                                               &registration->handle);
    registration->milliseconds = GetTickCount() - began;
    return 0;
}

/* The process's first registration, made while the database is locked. The lock
   is given back after DATABASE_LOCKED_MS at the latest, so that a system that
   waits for it is found out and not hung. */
static void CheckRegistrationWhileLocked(EARLY_REGISTRATION *registration)
{
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_ | SC_MANAGER_LOCK_);
    HANDLE databaseLock = manager != NULL ? LockServiceDatabase(manager) : NULL, thread;
    DWORD threadId;

    VerdictValue(databaseLock != NULL, "services-locked", "error", databaseLock != NULL ? 0 : GetLastError());
    registration->answer = registration->milliseconds = 0xFFFFFFFFUL;
    thread = CreateThread(NULL, 0, RegisterEarlyProvider, registration, 0, &threadId);
    if (thread != NULL) WaitForSingleObject(thread, DATABASE_LOCKED_MS);
    if (databaseLock != NULL) UnlockServiceDatabase(databaseLock);
    if (manager != NULL) CloseServiceHandle(manager);
    if (thread != NULL) {
        WaitForSingleObject(thread, INFINITE_);
        CloseHandle(thread);
    }
    VerdictValue(registration->answer == 0, "register-while-locked", "answer", registration->answer);
    VerdictValue(registration->milliseconds < PROMPT_ANSWER_MS, "register-while-locked", "milliseconds",
                 registration->milliseconds);
}

/* A service's configuration and state; FALSE when the service controller does
   not give them. The configuration's texts lie behind it in the buffer. */
typedef union { SERVICE_CONFIGURATION_ configuration; BYTE bytes[4096]; } CONFIGURATION_BUFFER;

static BOOL ReadService(LPCWSTR name, CONFIGURATION_BUFFER *buffer, SERVICE_STATUS_ *status)
{
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_);
    HANDLE service = manager != NULL ? OpenServiceW(manager, name, SERVICE_QUERY_CONFIG_ | SERVICE_QUERY_STATUS_) : NULL;
    DWORD needed;
    BOOL read = service != NULL && QueryServiceConfigW(service, &buffer->configuration, sizeof(*buffer), &needed) &&
                QueryServiceStatus(service, status);
    if (service != NULL) CloseServiceHandle(service);
    if (manager != NULL) CloseServiceHandle(manager);
    return read;
}

static BOOL SameGroupName(const WCHAR *first, const WCHAR *second)
{
    for (;; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + ('a' - 'A'));
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

/* A load order group's place in the list the service controller works through;
   groups that are not in it, and services without one, come after all others. */
#define NOT_IN_THE_LIST 0xFFFFUL
static DWORD GroupPosition(const WCHAR *group)
{
    static WCHAR list[8192];
    DWORD type, bytes = sizeof(list) - 2 * sizeof(WCHAR), at = 0, position = 0;
    HANDLE key;
    LONG status;
    if (group == NULL || group[0] == 0 ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SYSTEM\\CurrentControlSet\\Control\\ServiceGroupOrder", 0, KEY_READ_, &key) != 0)
        return NOT_IN_THE_LIST;
    status = RegQueryValueExW(key, L"List", NULL, &type, (BYTE *)list, &bytes);
    RegCloseKey(key);
    if (status != 0) return NOT_IN_THE_LIST;
    list[bytes / sizeof(WCHAR)] = list[bytes / sizeof(WCHAR) + 1] = 0;
    for (; list[at] != 0; position++) {
        if (SameGroupName(list + at, group)) return position;
        while (list[at] != 0) at++;
        at++;
    }
    return NOT_IN_THE_LIST;
}

/* Windows 2000 keeps the trace providers in a service, where Windows XP has its
   kernel: that service must run before anybody can log on. */
static void CheckTraceServiceStartsWithSystem(void)
{
    static CONFIGURATION_BUFFER traceService, samService;
    SERVICE_STATUS_ traceStatus, samStatus;
    DWORD version = GetVersion(), tracePosition;
    if ((version & 0xFF) != 5 || ((version >> 8) & 0xFF) != 0) return;         /* Windows XP registers in its kernel */
    if (!ReadService(L"Wmi", &traceService, &traceStatus) || !ReadService(L"SamSs", &samService, &samStatus)) {
        VerdictValue(FALSE, "trace-service", "error", GetLastError());
        return;
    }
    VerdictValue(traceService.configuration.startType == SERVICE_AUTO_START_, "trace-service-start", "type",
                 traceService.configuration.startType);
    VerdictValue(traceStatus.currentState == SERVICE_RUNNING_, "trace-service-running", "state", traceStatus.currentState);
    tracePosition = GroupPosition(traceService.configuration.loadOrderGroup);
    VerdictValue(tracePosition < GroupPosition(samService.configuration.loadOrderGroup), "trace-service-before-logon",
                 "position", tracePosition);
}

#define TG_CAPACITY 256
static TG_TRACE_GUID_PROPERTIES g_records[TG_CAPACITY];
static TG_TRACE_GUID_PROPERTIES *g_pointers[TG_CAPACITY];
static PFN_EnumerateTraceGuids g_enumerate;

/* Enumerate with room for everything; returns the answer and fills count. */
static ULONG EnumerateAll(ULONG *count)
{
    int index;
    for (index = 0; index < TG_CAPACITY; index++) {
        BYTE *raw = (BYTE *)&g_records[index];
        int byteIndex;
        for (byteIndex = 0; byteIndex < (int)sizeof(TG_TRACE_GUID_PROPERTIES); byteIndex++) raw[byteIndex] = 0xA5;
        g_pointers[index] = &g_records[index];
    }
    *count = 0xFFFFFFFF;
    return g_enumerate(g_pointers, TG_CAPACITY, count);
}

static const TG_TRACE_GUID_PROPERTIES *Find(const TG_GUID *guid, ULONG count)
{
    ULONG index;
    for (index = 0; index < count && index < TG_CAPACITY; index++)
        if (SameGuid(&g_records[index].Guid, guid)) return &g_records[index];
    return NULL;
}

static void CheckRecord(const char *check, const TG_TRACE_GUID_PROPERTIES *record, ULONG loggerId, ULONG level,
                        ULONG flags, BOOLEAN enabled)
{
    BOOL ok = record != NULL && record->GuidType == WMI_GUIDTYPE_TRACECONTROL_ && record->LoggerId == loggerId &&
              record->EnableLevel == level && record->EnableFlags == flags && record->IsEnable == enabled;
    if (record == NULL) { VerdictValue(FALSE, check, "missing", 0); return; }
    VerdictValue(ok, check, "type-logger", (record->GuidType << 16) | (record->LoggerId & 0xFFFF));
    if (!ok) {
        Info("record-level", record->EnableLevel);
        Info("record-flags", record->EnableFlags);
        Info("record-enabled", record->IsEnable);
        Info("record-logger", record->LoggerId);
    }
}

/* The test's session: a sequential log file in the user's temporary folder. */
static struct {
    TG_EVENT_TRACE_PROPERTIES Properties;
    WCHAR LoggerName[64];
    WCHAR LogFileName[300];
} g_session;

static void PrepareSession(const WCHAR *name)
{
    static const WCHAR kFileName[] = { 't','r','a','c','e','g','t','.','e','t','l', 0 };
    BYTE *raw = (BYTE *)&g_session;
    ULONG index, length;
    for (index = 0; index < sizeof(g_session); index++) raw[index] = 0;
    g_session.Properties.Wnode.BufferSize = sizeof(g_session);
    g_session.Properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID_;
    g_session.Properties.Wnode.ClientContext = 1;                  /* the performance counter */
    g_session.Properties.LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL_;
    g_session.Properties.LoggerNameOffset = (ULONG)((BYTE *)g_session.LoggerName - raw);
    g_session.Properties.LogFileNameOffset = (ULONG)((BYTE *)g_session.LogFileName - raw);
    length = GetTempPathW(260, g_session.LogFileName);
    for (index = 0; kFileName[index] != 0; index++) g_session.LogFileName[length + index] = kFileName[index];
    g_session.LogFileName[length + index] = 0;
    (void)name;
}

void __stdcall start(void)
{
    static const WCHAR kAdvapi[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    static const WCHAR kSessionName[] = { 'E','x','W','r','a','p','p','e','r',' ','T','R','A','C','E','G','T', 0 };
    TG_TRACE_GUID_REGISTRATION enabledRegistration = { &kEventClass, NULL };
    TG_TRACE_GUID_REGISTRATION otherRegistration = { &kEventClass, NULL };
    TRACEHANDLE_ enabledHandle = 0, otherHandle = 0, sessionHandle = 0;
    EARLY_REGISTRATION earlyRegistration = { 0, 0, 0 };
    TG_TRACE_GUID_PROPERTIES *one[2];
    ULONG answer, count, total;
    const TG_TRACE_GUID_PROPERTIES *record;

    /* Before anything else: the first registration of a process is the one that
       looks for the service. The provider stays registered to the end, so that
       the numbers of providers below do not depend on it. */
    CheckRegistrationWhileLocked(&earlyRegistration);
    CheckTraceServiceStartsWithSystem();

    g_enumerate = (PFN_EnumerateTraceGuids)GetProcAddress(GetModuleHandleW(kAdvapi), "EnumerateTraceGuids");
    VerdictValue(g_enumerate != NULL, "export", "present", g_enumerate != NULL);
    if (g_enumerate == NULL) goto finish;

    /* the caller's array, as XP checks it */
    answer = g_enumerate(NULL, 1, &count);
    VerdictValue(answer == ERROR_INVALID_PARAMETER_, "params-no-array", "answer", answer);
    one[0] = NULL;
    answer = g_enumerate(one, 1, &count);
    VerdictValue(answer == ERROR_INVALID_PARAMETER_, "params-null-first", "answer", answer);
    one[0] = &g_records[0]; one[1] = NULL;
    answer = g_enumerate(one, 2, &count);
    VerdictValue(answer == ERROR_INVALID_PARAMETER_, "params-null-within-count", "answer", answer);
    answer = g_enumerate((TG_TRACE_GUID_PROPERTIES **)(ULONG_PTR)16, 1, &count);
    VerdictValue(answer == ERROR_NOACCESS_, "params-unreadable-array", "answer", answer);

    answer = EnumerateAll(&total);
    Info("trace-control-guids-before", total);
    VerdictValue(answer == 0 && Find(&kEnabledProvider, total) == NULL, "not-yet-registered", "answer", answer);

    answer = RegisterTraceGuidsW(ControlCallback, NULL, &kEnabledProvider, 1, &enabledRegistration, NULL, NULL,
                                 &enabledHandle);
    VerdictValue(answer == 0, "register-first", "answer", answer);
    answer = RegisterTraceGuidsW(ControlCallback, NULL, &kOtherProvider, 1, &otherRegistration, NULL, NULL,
                                 &otherHandle);
    VerdictValue(answer == 0, "register-second", "answer", answer);

    answer = EnumerateAll(&count);
    VerdictValue(answer == 0 && count == total + 2, "registered-count", "count", count);
    CheckRecord("registered-first", Find(&kEnabledProvider, count), 0, 0, 0, FALSE);
    CheckRecord("registered-second", Find(&kOtherProvider, count), 0, 0, 0, FALSE);
    {
        ULONG index, others = 0;
        for (index = 0; index < count && index < TG_CAPACITY; index++)
            if (g_records[index].GuidType != WMI_GUIDTYPE_TRACECONTROL_) others++;
        VerdictValue(others == 0, "only-trace-control-records", "others", others);
    }

    one[0] = &g_records[0];
    count = 0;
    answer = g_enumerate(one, 1, &count);
    VerdictValue(answer == ERROR_MORE_DATA_ && count == total + 2, "more-data", "count", count);

    PrepareSession(kSessionName);
    answer = StartTraceW(&sessionHandle, kSessionName, &g_session.Properties);
    VerdictValue(answer == 0, "session-start", "answer", answer);
    if (answer == 0) {
        Info("session-logger-id", (ULONG)(sessionHandle & 0xFFFF));
        answer = EnableTrace(TRUE, 5, 4, &kEnabledProvider, sessionHandle);
        VerdictValue(answer == 0, "enable", "answer", answer);
        Sleep(500);
        VerdictValue(g_enableCallbacks == 1, "enable-callback", "callbacks", (ULONG)g_enableCallbacks);
        answer = EnumerateAll(&count);
        VerdictValue(answer == 0, "enabled-answer", "answer", answer);
        CheckRecord("enabled-record", Find(&kEnabledProvider, count), (ULONG)(sessionHandle & 0xFFFF), 4, 5, TRUE);
        CheckRecord("enabled-other-unchanged", Find(&kOtherProvider, count), 0, 0, 0, FALSE);

        answer = EnableTrace(FALSE, 0, 0, &kEnabledProvider, sessionHandle);
        VerdictValue(answer == 0, "disable", "answer", answer);
        Sleep(500);
        answer = EnumerateAll(&count);
        record = Find(&kEnabledProvider, count);
        VerdictValue(answer == 0 && record != NULL && record->IsEnable == FALSE, "disabled-record", "enabled",
                     record != NULL ? record->IsEnable : 0xFF);
        answer = ControlTraceW(sessionHandle, NULL, &g_session.Properties, EVENT_TRACE_CONTROL_STOP_);
        VerdictValue(answer == 0, "session-stop", "answer", answer);
        DeleteFileW(g_session.LogFileName);
    }

    answer = UnregisterTraceGuids(enabledHandle);
    VerdictValue(answer == 0, "unregister-first", "answer", answer);
    answer = UnregisterTraceGuids(otherHandle);
    VerdictValue(answer == 0, "unregister-second", "answer", answer);
    /* Windows XP's kernel may keep a GUID's entry for a while after its last
       registration is gone: what is still listed is reported, not judged. */
    answer = EnumerateAll(&count);
    VerdictValue(answer == 0, "after-unregister-answer", "answer", answer);
    record = Find(&kEnabledProvider, count);
    Info("after-unregister-first-listed", record != NULL);
    if (record != NULL) Info("after-unregister-first-enabled", record->IsEnable);
    Info("after-unregister-second-listed", Find(&kOtherProvider, count) != NULL);

finish:
    if (earlyRegistration.handle != 0) UnregisterTraceGuids(earlyRegistration.handle);
    Emit("TRACEG: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
