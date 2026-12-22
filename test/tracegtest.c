/*===========================================================================
  tracegtest.c -- TRACEGT.EXE: on-target test of Windows XP's
                  EnumerateTraceGuids (advapi32), which ExAdvapi gives Windows
                  2000 over its WMI service (exadvapi_traceguids.c).

  The test registers two event trace providers of its own (RegisterTraceGuidsW,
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
  Windows XP SP3 and on Windows 2000 + ExWrapper. Administrators only (a trace
  session needs the right to control trace sessions). Results on the console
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
    TG_TRACE_GUID_PROPERTIES *one[2];
    ULONG answer, count, total;
    const TG_TRACE_GUID_PROPERTIES *record;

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
    Emit("TRACEG: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
