/*===========================================================================
  xptracetest.c -- XPTRACE.EXE: on-target test of Windows XP's event tracing
                   and WMI on Windows 2000, from a program, from a driver built
                   for Windows XP and through the kernel, with a stress part;
                   on Windows XP SP3 it gives the reference answers.

  WHAT IT CHECKS
  --------------
  events      a provider of its own and a session with a log file: classic
              events, events of instances (their GUID only by a registration
              handle), every form of TraceMessage, TraceMessageVa and
              NtTraceEvent, and what they refuse; FlushTrace (the session has
              written more buffers right after it); then OpenTrace /
              ProcessTrace give every event back with its parts and its
              arguments, in the order they were written;
  reader      a time window, raw events, two files at once in the order of
              their time stamps, the performance counter as clock, a callback
              for one GUID, a buffer callback that ends it, and what OpenTrace,
              ProcessTrace, CloseTrace, SetTraceCallback refuse; the buffer
              functions (WmiGetFirstTraceOffset, WmiGetTraceHeader,
              WmiParseTraceEvent) and the cursor functions over the same file;
  beginning   what StartTrace begins and what it refuses, a name that is taken,
              a file's whole path, the kernel's session by its name alone,
              UpdateTrace by the handle alone, EnableTrace for a session that is
              not there; a session with several files, whose events are all
              there, in order, each file complete;
  live        two consumers of one real-time session, one of them in a process
              of its own (this program with /consumer);
  stress      eight threads with 4000 messages each of changing length: every
              message is in the file once, whole and in its thread's order, or
              counted as lost;
  driver      XPTRACE.SYS (test/xptracetest_driver.c, next to this program)
              registers a trace provider as WPP does: a session enables it,
              it learns the handle, level and flags, and its WmiTraceMessage
              events -- at PASSIVE_LEVEL and DISPATCH_LEVEL -- are in the file;
  wmi         the driver's data block through Windows XP's kernel routines
              (IoWMI...) and through advapi32, several blocks at once, and its
              event through WmiReceiveNotifications;
  kernel      the kernel's own events for a session of the event logger's GUID:
              a process, a thread and a module of the test's, every number of
              them compared with what Windows says about the same thing; many
              processes and threads at once.

  Usage: XPTRACE [/events] [/reader] [/beginning] [/live] [/stress] [/driver]
  [/wmi] [/kernel]: these parts, all of them without a switch; administrators
  only.
  XPTRACE /processes SECONDS tests nothing: it shows every process that starts
  or ends in that time, with its exit status. Verdicts on the
  console and COM1: "XPTRACE: PASS|FAIL <check> <value>", INFO lines for what
  may differ between the systems, "XPTRACE: RESULT pass=<n> fail=<m>"; the
  exit code is the number of failures. The log files lie in the user's
  temporary folder and are deleted.
===========================================================================*/
#include "excore.h"
#include "xptracetest.h"

typedef struct { ULONG Data1; USHORT Data2, Data3; UCHAR Data4[8]; } TEST_GUID;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetFullPathNameW(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
__declspec(dllimport) BOOL    WINAPI SetCurrentDirectoryW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) ULONG_PTR WINAPI SetThreadAffinityMask(HANDLE, ULONG_PTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(ULONGLONG *);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, PVOID);
typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
typedef struct {
    DWORD cb; WCHAR *lpReserved, *lpDesktop, *lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    USHORT wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW_;
typedef struct { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } PROCESS_INFORMATION_;
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, STARTUPINFOW_ *, PROCESS_INFORMATION_ *);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) DWORD   WINAPI ResumeThread(HANDLE);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI ProcessIdToSessionId(DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE, DWORD, PVOID, DWORD, DWORD *);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedExchangeAdd(LONG volatile *, LONG);

__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR,
                                                    PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI ControlService(HANDLE, DWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);

#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define CREATE_ALWAYS_              2UL
#define FILE_ATTRIBUTE_NORMAL_      0x80UL
#define INFINITE_                   0xFFFFFFFFUL

/*---------------------------------------------------------------------------
  evntrace.h's structures, as far as the test uses them.
---------------------------------------------------------------------------*/
typedef ULONGLONG TRACE_HANDLE;
#define INVALID_TRACE_HANDLE        (~0ull)

typedef struct {
    USHORT Size, FieldTypeFlags; UCHAR Type, Level; USHORT Version;
    ULONG ThreadId, ProcessId; ULONGLONG TimeStamp; TEST_GUID Guid; ULONG KernelTime, UserTime;
} EVENT_HEADER_;
typedef struct {
    EVENT_HEADER_ Header; ULONG InstanceId, ParentInstanceId; TEST_GUID ParentGuid; BYTE *MofData; ULONG MofLength, ClientContext;
} EVENT_;
typedef struct {
    ULONG BufferSize, Version, ProviderVersion, NumberOfProcessors; ULONGLONG EndTime;
    ULONG TimerResolution, MaximumFileSize, LogFileMode, BuffersWritten, StartBuffers, PointerSize, EventsLost, CpuSpeedInMHz;
    WCHAR *LoggerName, *LogFileName; BYTE TimeZone[0xAC]; ULONGLONG BootTime, PerfFreq, StartTime; ULONG ReservedFlags, BuffersLost;
} LOGFILE_HEADER_;
typedef struct LOGFILE_ LOGFILE_;
typedef ULONG (WINAPI *BUFFER_CALLBACK)(LOGFILE_ *);
typedef void (WINAPI *EVENT_CALLBACK)(EVENT_ *);
struct LOGFILE_ {
    const void *LogFileName, *LoggerName; ULONGLONG CurrentTime; ULONG BuffersRead, LogFileMode; EVENT_ CurrentEvent;
    LOGFILE_HEADER_ LogfileHeader; BUFFER_CALLBACK BufferCallback; ULONG BufferSize, Filled, EventsLost;
    EVENT_CALLBACK EventCallback; ULONG IsKernelTrace; PVOID Context;
};
typedef struct {
    ULONG WnodeBufferSize, ProviderId; ULONGLONG LoggerHandle, TimeStamp; TEST_GUID Guid; ULONG ClientContext, Flags;
    ULONG BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer, EnableFlags; LONG AgeLimit;
    ULONG NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost; HANDLE LoggerThreadId;
    ULONG LogFileNameOffset, LoggerNameOffset; ULONG Padding; BYTE Names[0x800];
} PROPERTIES_;
typedef struct { const TEST_GUID *Guid; HANDLE RegHandle; } GUID_REGISTRATION_;
typedef struct { HANDLE RegHandle; ULONG InstanceId; } INSTANCE_INFO_;
typedef struct {
    USHORT Size, FieldTypeFlags; UCHAR Type, Level; USHORT Version; ULONG ThreadId, ProcessId; ULONGLONG TimeStamp;
    ULONGLONG RegHandle; ULONG InstanceId, ParentInstanceId; ULONG ClientContext, Flags; ULONGLONG ParentRegHandle;
} INSTANCE_HEADER_;

#define TRACED_GUID_                0x00020000UL
#define USE_TIMESTAMP_              0x00000200UL            /* WNODE_FLAG_USE_TIMESTAMP */
#define GUID_MAP_TYPE               10u                     /* EVENT_TRACE_TYPE_GUIDMAP */
#define MODE_SEQUENTIAL_            0x00000001UL
#define MODE_CIRCULAR_              0x00000002UL
#define MODE_APPEND_                0x00000004UL
#define MODE_NEW_FILES_             0x00000008UL            /* EVENT_TRACE_FILE_MODE_NEWFILE */
#define MODE_PREALLOCATE_           0x00000020UL
#define MODE_REAL_TIME_             0x00000100UL
#define MODE_PRIVATE_               0x00000800UL
#define MODE_RELOG_                 0x00010000UL
#define GET_RAW_EVENT_              0x00000100UL
#define CONTROL_QUERY_              0UL
#define CONTROL_STOP_               1UL
#define CONTROL_UPDATE_             2UL
#define MESSAGE_SEQUENCE_           1UL
#define MESSAGE_GUID_               2UL
#define MESSAGE_COMPONENTID_        4UL
#define MESSAGE_TIMESTAMP_          8UL
#define MESSAGE_PERF_TIMESTAMP_     16UL
#define MESSAGE_SYSTEMINFO_         32UL

typedef ULONG (WINAPI *CONTROL_CALLBACK)(ULONG, PVOID, ULONG *, PVOID);
__declspec(dllimport) ULONG        WINAPI RegisterTraceGuidsW(CONTROL_CALLBACK, PVOID, const TEST_GUID *, ULONG, GUID_REGISTRATION_ *,
                                                              LPCWSTR, LPCWSTR, TRACE_HANDLE *);
__declspec(dllimport) ULONG        WINAPI UnregisterTraceGuids(TRACE_HANDLE);
__declspec(dllimport) TRACE_HANDLE WINAPI GetTraceLoggerHandle(PVOID);
__declspec(dllimport) UCHAR        WINAPI GetTraceEnableLevel(TRACE_HANDLE);
__declspec(dllimport) ULONG        WINAPI GetTraceEnableFlags(TRACE_HANDLE);
__declspec(dllimport) ULONG        WINAPI StartTraceW(TRACE_HANDLE *, LPCWSTR, PROPERTIES_ *);
__declspec(dllimport) ULONG        WINAPI StartTraceA(TRACE_HANDLE *, LPCSTR, PROPERTIES_ *);
__declspec(dllimport) ULONG        WINAPI ControlTraceW(TRACE_HANDLE, LPCWSTR, PROPERTIES_ *, ULONG);
__declspec(dllimport) ULONG        WINAPI EnableTrace(ULONG, ULONG, ULONG, const TEST_GUID *, TRACE_HANDLE);
__declspec(dllimport) ULONG        WINAPI TraceEvent(TRACE_HANDLE, EVENT_HEADER_ *);
__declspec(dllimport) ULONG        WINAPI CreateTraceInstanceId(HANDLE, INSTANCE_INFO_ *);
__declspec(dllimport) ULONG        WINAPI TraceEventInstance(TRACE_HANDLE, INSTANCE_HEADER_ *, INSTANCE_INFO_ *, INSTANCE_INFO_ *);
__declspec(dllimport) TRACE_HANDLE WINAPI OpenTraceW(LOGFILE_ *);
__declspec(dllimport) TRACE_HANDLE WINAPI OpenTraceA(LOGFILE_ *);
__declspec(dllimport) ULONG        WINAPI ProcessTrace(TRACE_HANDLE *, ULONG, ULONGLONG *, ULONGLONG *);
__declspec(dllimport) ULONG        WINAPI CloseTrace(TRACE_HANDLE);
__declspec(dllimport) ULONG        WINAPI SetTraceCallback(const TEST_GUID *, EVENT_CALLBACK);
__declspec(dllimport) ULONG        WINAPI RemoveTraceCallback(const TEST_GUID *);
/* Windows 2000's advapi32 has these too ... */
__declspec(dllimport) ULONG        WINAPI WmiOpenBlock(const TEST_GUID *, ULONG, HANDLE *);
__declspec(dllimport) ULONG        WINAPI WmiCloseBlock(HANDLE);
__declspec(dllimport) ULONG        WINAPI WmiQueryAllDataW(HANDLE, ULONG *, PVOID);
/* ... and these are Windows XP's, looked up so that the program starts without them. */
typedef ULONG   (__cdecl *PFN_TraceMessage)(TRACE_HANDLE, ULONG, const void *, USHORT, ...);
typedef ULONG   (WINAPI *PFN_TraceMessageVa)(TRACE_HANDLE, ULONG, const void *, USHORT, __builtin_va_list);
typedef ULONG   (WINAPI *PFN_FlushTraceW)(TRACE_HANDLE, LPCWSTR, PROPERTIES_ *);
typedef LONG    (WINAPI *PFN_NtTraceEvent)(HANDLE, ULONG, ULONG, PVOID);
typedef ULONG   (WINAPI *PFN_WmiGetFirstTraceOffset)(PVOID);
typedef ULONG   (WINAPI *PFN_WmiGetTraceHeader)(PVOID, ULONG, ULONG *);
typedef ULONG   (WINAPI *PFN_WmiParseTraceEvent)(PVOID, ULONG, ULONG, EVENT_ *, ULONG);
typedef ULONG   (WINAPI *PFN_WmiOpenTraceWithCursor)(PVOID);
typedef BOOLEAN (WINAPI *PFN_WmiGetNextEvent)(PVOID);
typedef VOID    (WINAPI *PFN_WmiConvertTimestamp)(ULONGLONG *, ULONGLONG *, PVOID);
typedef ULONG   (WINAPI *PFN_WmiCloseTraceWithCursor)(PVOID);
typedef ULONG   (WINAPI *PFN_WmiQueryAllDataMultiple)(HANDLE *, ULONG, ULONG *, PVOID);
typedef ULONG   (WINAPI *PFN_WmiQuerySingleInstanceMultipleW)(HANDLE *, LPCWSTR *, ULONG, ULONG *, PVOID);
typedef void    (WINAPI *WMI_CALLBACK)(PVOID, ULONG_PTR);
typedef ULONG   (WINAPI *PFN_WmiReceiveNotificationsW)(ULONG, HANDLE *, WMI_CALLBACK, ULONG_PTR);

static PFN_TraceMessage            pTraceMessage;
static PFN_TraceMessageVa          pTraceMessageVa;
static PFN_FlushTraceW             pFlushTraceW;
static PFN_NtTraceEvent            pNtTraceEvent;
static PFN_WmiGetFirstTraceOffset  pWmiGetFirstTraceOffset;
static PFN_WmiGetTraceHeader       pWmiGetTraceHeader;
static PFN_WmiParseTraceEvent      pWmiParseTraceEvent;
static PFN_WmiOpenTraceWithCursor  pWmiOpenTraceWithCursor;
static PFN_WmiGetNextEvent         pWmiGetNextEvent;
static PFN_WmiConvertTimestamp     pWmiConvertTimestamp;
static PFN_WmiCloseTraceWithCursor pWmiCloseTraceWithCursor;
static PFN_WmiQueryAllDataMultiple pWmiQueryAllDataMultipleW, pWmiQueryAllDataMultipleA;
static PFN_WmiQuerySingleInstanceMultipleW pWmiQuerySingleInstanceMultipleW;
static PFN_WmiReceiveNotificationsW pWmiReceiveNotificationsW;

/*---------------------------------------------------------------------------
  Output: console + COM1.
---------------------------------------------------------------------------*/
#define LINE_CAPACITY           240
#define SERIAL_OPEN_ATTEMPTS    25
#define SERIAL_RETRY_DELAY_MS   4
static char  g_line[LINE_CAPACITY];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void FlushLine(void)
{
    static const WCHAR kSerialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS && port == INVALID_HANDLE_VALUE_; attempt++) {
        port = CreateFileW(kSerialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE_) Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text) { while (*text != 0 && g_lineLength < LINE_CAPACITY - 1) g_line[g_lineLength++] = *text++; }

static void PutNumber(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Put(text + position);
}

static void PutHex(DWORD value)
{
    static const char kDigits[] = "0123456789ABCDEF";
    char text[9];
    int index;
    for (index = 7; index >= 0; index--) { text[index] = kDigits[value & 15u]; value >>= 4; }
    text[8] = 0;
    Put("0x"); Put(text);
}

static void Say(const char *verdict, const char *check, DWORD value)
{
    Put("XPTRACE: "); Put(verdict); Put(" "); Put(check); Put(" ");
    if (value > 99999999u) PutHex(value); else PutNumber(value);
    Put("\r\n");
    FlushLine();
}

static BOOL Check(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Say(passed ? "PASS" : "FAIL", check, value);
    return passed;
}

/* Did the call work? If not, its error is shown. (The call stands in the first
   argument: it is over before the error is asked for.) */
static BOOL Worked(BOOL worked, const char *check)
{
    DWORD error = worked ? 0 : GetLastError();
    return Check(worked, check, error);
}

/* An answer that has to be this one. */
static BOOL Same(const char *check, DWORD value, DWORD expected) { return Check(value == expected, check, value); }
static void Info(const char *what, DWORD value) { Say("INFO", what, value); }

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
/* The compiler copies large structures with it; there is no C runtime. */
void *memcpy(void *target, const void *source, unsigned int bytes)
{
    BYTE volatile *to = (BYTE volatile *)target;
    const BYTE *from = (const BYTE *)source;
    while (bytes--) *to++ = *from++;
    return target;
}

static void Clear(void *memory, ULONG bytes) { BYTE volatile *at = (BYTE volatile *)memory; while (bytes--) *at++ = 0; }

static BOOL SameGuid(const TEST_GUID *first, const TEST_GUID *second)
{
    const ULONG *left = (const ULONG *)first, *right = (const ULONG *)second;
    return left[0] == right[0] && left[1] == right[1] && left[2] == right[2] && left[3] == right[3];
}

static ULONG Length(const WCHAR *text) { ULONG length = 0; while (text[length] != 0) length++; return length; }

static void Append(WCHAR *text, const WCHAR *more)
{
    text += Length(text);
    while ((*text++ = *more++) != 0) ;
}

/* A file of the test's in the user's temporary folder. */
#define PATH_CHARACTERS 300
static void TemporaryFile(WCHAR *path, const WCHAR *name)
{
    path[0] = 0;
    GetTempPathW(PATH_CHARACTERS - 40, path);
    Append(path, name);
}

static BOOL HasSwitch(const WCHAR *name)
{
    const WCHAR *line = GetCommandLineW();
    ULONG at, length = Length(name), index;
    for (at = 0; line[at] != 0; at++) {
        for (index = 0; index < length && line[at + index] == name[index]; index++) ;
        if (index == length) return TRUE;
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  The provider and the sessions.
---------------------------------------------------------------------------*/
static const TEST_GUID kProvider = { 0x8E3C1D40, 0x2A9B, 0x4C17, { 0xB3, 0x5E, 0x60, 0x19, 0xD4, 0x7F, 0xA2, 0x11 } };
static const TEST_GUID kLiveProvider = { 0x8E3C1D44, 0x2A9B, 0x4C17, { 0xB3, 0x5E, 0x60, 0x19, 0xD4, 0x7F, 0xA2, 0x15 } };
static const TEST_GUID kClass    = { 0x8E3C1D41, 0x2A9B, 0x4C17, { 0xB3, 0x5E, 0x60, 0x19, 0xD4, 0x7F, 0xA2, 0x12 } };
static const TEST_GUID kParent   = { 0x8E3C1D42, 0x2A9B, 0x4C17, { 0xB3, 0x5E, 0x60, 0x19, 0xD4, 0x7F, 0xA2, 0x13 } };
static const TEST_GUID kMessages = { 0x8E3C1D43, 0x2A9B, 0x4C17, { 0xB3, 0x5E, 0x60, 0x19, 0xD4, 0x7F, 0xA2, 0x14 } };
static const TEST_GUID kEventTrace = { 0x68FDD900, 0x4A3E, 0x11D1, { 0x84, 0xF4, 0x00, 0x00, 0xF8, 0x04, 0x64, 0xE3 } };
static const TEST_GUID kDriverControl = XPTRACE_CONTROL_GUID;
static const TEST_GUID kDriverMessages = XPTRACE_MESSAGE_GUID;
static const TEST_GUID kDriverData = XPTRACE_DATA_GUID;
static const TEST_GUID kDriverEvent = XPTRACE_EVENT_GUID;

#define ENABLE_FLAGS    0x00000105UL
#define ENABLE_LEVEL    4UL

static GUID_REGISTRATION_ g_classes[2] = { { &kClass, NULL }, { &kParent, NULL } };
static TRACE_HANDLE volatile g_providerSession;     /* what the control callback was given; 0 while disabled */
static LONG volatile g_enabled, g_disabled;

static ULONG WINAPI ProviderControl(ULONG requestCode, PVOID context, ULONG *reserved, PVOID buffer)
{
    (void)context; (void)reserved;
    if (requestCode == 4) { g_providerSession = GetTraceLoggerHandle(buffer); g_enabled++; }
    else if (requestCode == 5) { g_providerSession = 0; g_disabled++; }
    return 0;
}

static void PrepareProperties(PROPERTIES_ *properties, const WCHAR *logFile)
{
    Clear(properties, sizeof(*properties));
    properties->WnodeBufferSize = sizeof(*properties);
    properties->Flags = TRACED_GUID_;
    properties->LoggerNameOffset = (ULONG)((BYTE *)properties->Names - (BYTE *)properties);
    properties->LogFileNameOffset = properties->LoggerNameOffset + 0x200;
    if (logFile != NULL) Append((WCHAR *)((BYTE *)properties + properties->LogFileNameOffset), logFile);
}

static ULONG StopSession(const WCHAR *name, PROPERTIES_ *properties)
{
    PrepareProperties(properties, NULL);
    return ControlTraceW(0, name, properties, CONTROL_STOP_);
}

static TRACE_HANDLE StartSession(const WCHAR *name, const WCHAR *logFile, ULONG mode, ULONG clock, ULONG bufferKilobytes,
                                 ULONG buffers, const char *check)
{
    static PROPERTIES_ properties;
    TRACE_HANDLE session = 0;
    ULONG error;
    StopSession(name, &properties);                     /* one an earlier run left */
    PrepareProperties(&properties, logFile);
    if (logFile == NULL) properties.LogFileNameOffset = 0;
    properties.ClientContext = clock;
    properties.BufferSize = bufferKilobytes;
    properties.MinimumBuffers = buffers;
    properties.MaximumBuffers = buffers;
    properties.LogFileMode = mode;
    error = StartTraceW(&session, name, &properties);
    Same(check, error, 0);
    return error == 0 ? session : 0;
}

/*---------------------------------------------------------------------------
  What the consumers find.
---------------------------------------------------------------------------*/
#define CLASSICS        40u
#define INSTANCES       6u
#define MESSAGES        600u
#define NT_MESSAGES     6u

typedef struct {
    LONG volatile Events, Headers, Classics, Instances, Messages, Others;
    LONG volatile WrongClassic, WrongInstance, InstancesWithGuid, WrongMessage, MessageTwice, OutOfOrder, OwnTimes;
    ULONGLONG OwnTime;
    ULONG NextClassic;
    ULONG RunFirst, RunLast, Runs;              /* messages that came one after the other               */
    BYTE  MessageSeen[(MESSAGES + NT_MESSAGES + 7) / 8];
    ULONGLONG LastTime;
    ULONG LastClassicType;
} FINDINGS;
static FINDINGS g_found;

#define CLASSIC_BYTES   12u
#define INSTANCE_TYPE   120u
#define OWN_TIME_TYPE   121u                    /* an event that brings its time */
#define MESSAGE_FORMS   6u
/* Message `form` was written with these parts. */
static const ULONG kFormFlags[MESSAGE_FORMS] = {
    MESSAGE_SEQUENCE_ | MESSAGE_GUID_ | MESSAGE_TIMESTAMP_ | MESSAGE_SYSTEMINFO_,       /* WPP's usual ones */
    MESSAGE_GUID_,
    MESSAGE_COMPONENTID_ | MESSAGE_SEQUENCE_,
    MESSAGE_GUID_ | MESSAGE_PERF_TIMESTAMP_ | MESSAGE_SYSTEMINFO_,
    0,
    MESSAGE_SYSTEMINFO_ | MESSAGE_TIMESTAMP_
};
#define COMPONENT_ID    0x00C0FFEEUL

/* The arguments of the message form: a number and a text. */
static const char kText[] = "a message of Windows XP's software tracing";

static ULONG PartsBytes(ULONG flags)
{
    return (flags & MESSAGE_SEQUENCE_ ? 4 : 0) + (flags & MESSAGE_GUID_ ? 16 : 0) + (flags & MESSAGE_COMPONENTID_ ? 4 : 0) +
           (flags & (MESSAGE_TIMESTAMP_ | MESSAGE_PERF_TIMESTAMP_) ? 8 : 0) + (flags & MESSAGE_SYSTEMINFO_ ? 8 : 0);
}

/* A message as it came: its header's words, then its data. */
static void ShowMessage(const char *what, const EVENT_ *event)
{
    static const char kDigits[] = "0123456789ABCDEF";
    ULONG index;
    Put("XPTRACE: "); Put(what); Put(" ");
    PutHex(*(const ULONG *)&event->Header.Size); Put(" ");
    PutHex(*(const ULONG *)&event->Header.Type); Put(" ");
    PutNumber(event->MofLength); Put(":");
    for (index = 0; index < event->MofLength && index < 64; index++) {
        char pair[3];
        pair[0] = kDigits[event->MofData[index] >> 4];
        pair[1] = kDigits[event->MofData[index] & 15];
        pair[2] = 0;
        Put(pair);
    }
    Put("\r\n");
    FlushLine();
}

/* Is the message whole? Its number comes back, or MESSAGES + NT_MESSAGES.
   Windows XP counts a performance counter's stamp whose flag stands alone but
   does not write it: its eight bytes are left over at the end. A session
   without a sequence mode leaves the sequence number as it was. */
static BOOL MessageIsWhole(const EVENT_ *event, ULONG *messageNumber)
{
    const USHORT *number = (const USHORT *)&event->Header.Type;         /* MessageNumber, OptionFlags */
    ULONG form = number[0] - 100u, flags, index, ownNumber;
    const BYTE *at = event->MofData;
    *messageNumber = MESSAGES + NT_MESSAGES;
    if (form >= MESSAGE_FORMS) return FALSE;
    flags = kFormFlags[form];
    if (number[1] != flags) return FALSE;
    if (event->MofLength != PartsBytes(flags) + sizeof(ULONG) + sizeof(kText)) return FALSE;
    if (flags & MESSAGE_SEQUENCE_) at += sizeof(ULONG);
    if (flags & MESSAGE_GUID_) { if (!SameGuid((const TEST_GUID *)at, &kMessages)) return FALSE; at += sizeof(TEST_GUID); }
    if (flags & MESSAGE_COMPONENTID_) { if (*(const ULONG *)at != COMPONENT_ID) return FALSE; at += sizeof(ULONG); }
    if (flags & MESSAGE_TIMESTAMP_) { if (*(const ULONGLONG *)at == 0) return FALSE; at += sizeof(ULONGLONG); }
    if (flags & MESSAGE_SYSTEMINFO_) {
        if (((const ULONG *)at)[0] != GetCurrentThreadId() && ((const ULONG *)at)[0] == 0) return FALSE;
        if (((const ULONG *)at)[1] != GetCurrentProcessId()) return FALSE;
        at += 2 * sizeof(ULONG);
    }
    ownNumber = *(const ULONG *)at;
    if (ownNumber >= MESSAGES + NT_MESSAGES || ownNumber % MESSAGE_FORMS != form) return FALSE;
    *messageNumber = ownNumber;
    at += sizeof(ULONG);
    for (index = 0; index < sizeof(kText); index++) if (at[index] != (BYTE)kText[index]) return FALSE;
    return TRUE;
}

/* The first and last number of messages that came one after the other: the
   order in which a system's reader gives events without a time of their own. */
static void ShowRun(void)
{
    if (g_found.Runs == 0 || g_found.Runs > 16) return;
    Put("XPTRACE: RUN "); PutNumber(g_found.RunFirst); Put(" "); PutNumber(g_found.RunLast); Put("\r\n");
    FlushLine();
}
static void NoteMessage(const EVENT_ *event)
{
    ULONG number;
    BOOL whole = MessageIsWhole(event, &number);
    if (g_found.Messages <= (LONG)MESSAGE_FORMS) ShowMessage("MESSAGE", event);
    if (!whole) {
        if (g_found.WrongMessage++ == 0) ShowMessage("FIRST-WRONG", event);
        return;
    }
    if (g_found.MessageSeen[number / 8] & (1u << (number % 8))) g_found.MessageTwice++;
    g_found.MessageSeen[number / 8] |= (BYTE)(1u << (number % 8));
    if (g_found.Runs == 0 || number != g_found.RunLast + 1) {
        ShowRun();
        g_found.Runs++;
        g_found.RunFirst = number;
    }
    g_found.RunLast = number;
}

static BOOL IsMessage(const EVENT_ *event) { return (event->Header.FieldTypeFlags & 0xF000) == 0x9000; }

static void WINAPI TakeEvent(EVENT_ *event)
{
    g_found.Events++;
    if (IsMessage(event)) {
        g_found.Messages++;
        NoteMessage(event);
        return;
    }
    if (SameGuid(&event->Header.Guid, &kClass) && event->Header.Type == OWN_TIME_TYPE) {
        g_found.OwnTimes++;
        g_found.OwnTime = event->Header.TimeStamp;
        return;
    }
    if (event->Header.TimeStamp < g_found.LastTime) g_found.OutOfOrder++;
    g_found.LastTime = event->Header.TimeStamp;
    if (SameGuid(&event->Header.Guid, &kEventTrace)) { g_found.Headers++; return; }
    if (event->Header.Type == INSTANCE_TYPE) {
        g_found.Instances++;
        if (event->InstanceId == 0 || event->ParentInstanceId == 0 || event->Header.ProcessId != GetCurrentProcessId() ||
            event->Header.ThreadId == 0) g_found.WrongInstance++;
        if (SameGuid(&event->Header.Guid, &kClass) && SameGuid(&event->ParentGuid, &kParent)) g_found.InstancesWithGuid++;
    } else if (SameGuid(&event->Header.Guid, &kClass)) {
        const ULONG *data = (const ULONG *)event->MofData;
        g_found.Classics++;
        g_found.LastClassicType = event->Header.Type;
        if (event->MofLength != CLASSIC_BYTES || data == NULL || data[0] != g_found.NextClassic || data[2] != ~data[0] ||
            event->Header.ProcessId != GetCurrentProcessId() || event->Header.ThreadId == 0) g_found.WrongClassic++;
        g_found.NextClassic++;
    } else {
        g_found.Others++;
    }
}

/*---------------------------------------------------------------------------
  Writing.
---------------------------------------------------------------------------*/
typedef struct { EVENT_HEADER_ Header; ULONG Number, Tick, Complement; } CLASSIC_EVENT;
#define CLASSIC_EVENT_BYTES (sizeof(EVENT_HEADER_) + CLASSIC_BYTES)    /* without the structure's padding */

static ULONG WriteClassic(TRACE_HANDLE session, ULONG number)
{
    CLASSIC_EVENT event;
    Clear(&event, sizeof(event));
    event.Header.Size = CLASSIC_EVENT_BYTES;
    event.Header.Type = (UCHAR)(1 + number % 9);
    event.Header.Guid = kClass;
    event.Header.UserTime = TRACED_GUID_;               /* EVENT_TRACE_HEADER.Flags */
    event.Number = number;
    event.Tick = GetTickCount();
    event.Complement = ~number;
    return TraceEvent(session, &event.Header);
}

/* An event with its own time (WNODE_FLAG_USE_TIMESTAMP), and without the flag
   that Windows XP's TraceEvent sets itself (WNODE_FLAG_TRACED_GUID). */
static ULONG WriteWithOwnTime(TRACE_HANDLE session, ULONGLONG time)
{
    CLASSIC_EVENT event;
    ULONG error;
    Clear(&event, sizeof(event));
    event.Header.Size = CLASSIC_EVENT_BYTES;
    event.Header.Type = OWN_TIME_TYPE;
    event.Header.Guid = kClass;
    event.Header.TimeStamp = time;
    event.Header.UserTime = USE_TIMESTAMP_;             /* EVENT_TRACE_HEADER.Flags */
    error = TraceEvent(session, &event.Header);
    Check(event.Header.UserTime == USE_TIMESTAMP_ && event.Header.Size == CLASSIC_EVENT_BYTES && event.Header.FieldTypeFlags == 0,
          "TraceEvent-header-as-before", event.Header.UserTime);
    return error;
}

static ULONG WriteInstance(TRACE_HANDLE session)
{
    INSTANCE_HEADER_ event;
    INSTANCE_INFO_ instance, parent;
    ULONG error;
    Clear(&event, sizeof(event));
    error = CreateTraceInstanceId(g_classes[0].RegHandle, &instance);
    if (error == 0) error = CreateTraceInstanceId(g_classes[1].RegHandle, &parent);
    if (error != 0) return error;
    event.Size = sizeof(event);
    event.Type = INSTANCE_TYPE;
    event.Flags = TRACED_GUID_;
    return TraceEventInstance(session, &event, &instance, &parent);
}

static const void *NameOfForm(ULONG form)
{
    static const ULONG component = COMPONENT_ID;
    return kFormFlags[form] & MESSAGE_COMPONENTID_ ? (const void *)&component : (const void *)&kMessages;
}

static ULONG __cdecl CallTraceMessageVa(TRACE_HANDLE session, ULONG flags, const void *name, ULONG number, ...)
{
    __builtin_va_list arguments;
    ULONG error;
    __builtin_va_start(arguments, number);
    error = pTraceMessageVa(session, flags, name, (USHORT)number, arguments);
    __builtin_va_end(arguments);
    return error;
}

static ULONG WriteMessage(TRACE_HANDLE session, ULONG number)
{
    ULONG form = number % MESSAGE_FORMS;
    if (number % 2 == 0)
        return pTraceMessage(session, kFormFlags[form], NameOfForm(form), (USHORT)(100 + form), &number, (SIZE_T)sizeof(number),
                             kText, (SIZE_T)sizeof(kText), NULL);
    return CallTraceMessageVa(session, kFormFlags[form], NameOfForm(form), 100 + form, &number, (SIZE_T)sizeof(number),
                              kText, (SIZE_T)sizeof(kText), NULL);
}

/* NtTraceEvent with a message as TraceMessage would give it. */
typedef struct {
    ULONG Marker; USHORT Number, Options; ULONG Flags, Reserved; TRACE_HANDLE Session; TEST_GUID Guid; ULONG DataSize; BYTE Data[52];
} NT_MESSAGE;

static LONG WriteNtMessage(TRACE_HANDLE session, ULONG number, ULONG flags, ULONG bytes)
{
    static NT_MESSAGE message;
    ULONG form = number % MESSAGE_FORMS, index;
    Clear(&message, sizeof(message));
    message.Marker = 0x90000000UL;
    message.Number = (USHORT)(100 + form);
    message.Flags = kFormFlags[form];
    message.Session = session;
    if (kFormFlags[form] & MESSAGE_COMPONENTID_) message.Guid.Data1 = COMPONENT_ID; else message.Guid = kMessages;
    message.DataSize = sizeof(number) + sizeof(kText);
    *(ULONG *)message.Data = number;
    for (index = 0; index < sizeof(kText); index++) message.Data[sizeof(number) + index] = (BYTE)kText[index];
    return pNtTraceEvent((HANDLE)(ULONG_PTR)(ULONG)session, flags, bytes != 0 ? bytes : (ULONG)sizeof(message), &message);
}

/*---------------------------------------------------------------------------
  Reading a file.
---------------------------------------------------------------------------*/
static LONG volatile g_buffersDone, g_lastFilled;
static ULONG WINAPI CountBuffer(LOGFILE_ *logfile)
{
    g_buffersDone++;
    g_lastFilled = (LONG)logfile->Filled;
    return TRUE;
}

static ULONG ReadLog(const WCHAR *path, ULONG conversionFlags, EVENT_CALLBACK callback, BUFFER_CALLBACK bufferCallback,
                     ULONGLONG *start, ULONGLONG *end, LOGFILE_ *description)
{
    LOGFILE_ logfile;
    TRACE_HANDLE trace;
    ULONG error, closed;
    Clear(&logfile, sizeof(logfile));
    logfile.LogFileName = path;
    logfile.EventCallback = callback;
    logfile.BufferCallback = bufferCallback;
    logfile.LogfileHeader.ReservedFlags = conversionFlags;
    trace = OpenTraceW(&logfile);
    if (trace == INVALID_TRACE_HANDLE) return 100000 + GetLastError();
    if (description != NULL) *description = logfile;
    error = ProcessTrace(&trace, 1, start, end);
    closed = CloseTrace(trace);
    return error != 0 ? error : closed != 0 ? 200000 + closed : 0;
}

static LONG volatile g_seen;
static void WINAPI CountEvent(EVENT_ *event) { (void)event; g_seen++; }

/*===========================================================================
  events: a session with a file.
===========================================================================*/
static WCHAR g_firstLog[PATH_CHARACTERS], g_secondLog[PATH_CHARACTERS];
static ULONG g_eventsInFirstLog;

static void TestEvents(void)
{
    static PROPERTIES_ properties;
    static LOGFILE_ description;
    static BYTE large[9000];
    TRACE_HANDLE session, provider = 0;
    ULONG index, failures = 0, lastError = 0, written, error;
    ULONGLONG before, after;

    TemporaryFile(g_firstLog, L"XPTRACE1.ETL");
    Same("register-provider", RegisterTraceGuidsW(ProviderControl, NULL, &kProvider, 2, g_classes, NULL, NULL, &provider), 0);
    GetSystemTimeAsFileTime(&before);
    session = StartSession(L"XPTRACE file", g_firstLog, MODE_SEQUENTIAL_, 0, 8, 8, "start-session");
    if (session == 0) return;
    Same("enable-provider", EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kProvider, session), 0);
    for (index = 0; index < 50 && g_enabled == 0; index++) Sleep(100);
    Same("provider-told", (DWORD)g_enabled, 1);
    Same("provider-session", (USHORT)g_providerSession, (USHORT)session);
    Same("provider-level", GetTraceEnableLevel(g_providerSession), ENABLE_LEVEL);
    Same("provider-flags", GetTraceEnableFlags(g_providerSession), ENABLE_FLAGS);

    for (index = 0; index < CLASSICS; index++) if ((error = WriteClassic(g_providerSession, index)) != 0) { failures++; lastError = error; }
    Check(failures == 0, "TraceEvent", lastError);
    Same("TraceEvent-own-time", WriteWithOwnTime(g_providerSession, before), 0);
    Same("TraceEvent-no-event", TraceEvent(g_providerSession, NULL), 87);
    Same("TraceEvent-no-session", WriteClassic(0, 0), 6);
    Info("TraceEvent-session-that-does-not-run", WriteClassic(0x1F, 0));
    for (index = 0, failures = 0; index < INSTANCES; index++) if ((error = WriteInstance(g_providerSession)) != 0) { failures++; lastError = error; }
    Check(failures == 0, "TraceEventInstance", lastError);
    for (index = 0, failures = 0; index < MESSAGES; index++) if ((error = WriteMessage(g_providerSession, index)) != 0) { failures++; lastError = error; }
    Check(failures == 0, "TraceMessage", lastError);
    if (pNtTraceEvent != NULL) {
        for (index = 0, failures = 0; index < NT_MESSAGES; index++)
            if ((error = (ULONG)WriteNtMessage(g_providerSession, MESSAGES + index, 2, 0)) != 0) { failures++; lastError = error; }
        Check(failures == 0, "NtTraceEvent-message", lastError);
        Same("NtTraceEvent-no-kind", (DWORD)WriteNtMessage(g_providerSession, 0, 0, 0), 0xC000000DUL);
        Same("NtTraceEvent-too-small", (DWORD)WriteNtMessage(g_providerSession, 0, 2, 0x2F), 0xC0000001UL);
        Info("NtTraceEvent-no-session", (DWORD)WriteNtMessage(0x1F, 0, 2, 0));
    }
    Same("TraceMessage-no-handle", pTraceMessage(0, 0, NULL, 1, NULL), 6);
    Same("TraceMessage-kernel-logger", pTraceMessage(0xFFFF, 0, NULL, 1, NULL), 6);
    Info("TraceMessage-no-session", pTraceMessage(0x1F, 0, NULL, 1, NULL));
    error = pTraceMessage(g_providerSession, 0, NULL, 1, large, (SIZE_T)sizeof(large), NULL);
    lastError = GetLastError();
    Same("TraceMessage-too-large", error, 0x6F);
    Same("TraceMessage-too-large-last-error", lastError, 0x6F);

    PrepareProperties(&properties, NULL);
    Same("QueryTrace", ControlTraceW(session, NULL, &properties, 0), 0);
    written = properties.BuffersWritten;
    PrepareProperties(&properties, NULL);
    Same("FlushTrace", pFlushTraceW(session, NULL, &properties), 0);
    Check(properties.BuffersWritten > written, "FlushTrace-wrote", properties.BuffersWritten - written);
    PrepareProperties(&properties, NULL);
    Same("ControlTrace-flush", ControlTraceW(session, NULL, &properties, 3), 0);
    PrepareProperties(&properties, NULL);
    Same("FlushTrace-no-session", pFlushTraceW(0, L"XPTRACE no such session", &properties), 4201);

    Same("disable-provider", EnableTrace(FALSE, 0, 0, &kProvider, session), 0);
    for (index = 0; index < 50 && g_disabled == 0; index++) Sleep(100);
    Same("provider-told-of-end", (DWORD)g_disabled, 1);
    Same("stop-session", StopSession(L"XPTRACE file", &properties), 0);
    Same("no-events-lost", properties.EventsLost, 0);
    GetSystemTimeAsFileTime(&after);

    Clear(&g_found, sizeof(g_found));
    g_buffersDone = 0;
    Same("read-file", ReadLog(g_firstLog, 0, TakeEvent, CountBuffer, NULL, NULL, &description), 0);
    g_eventsInFirstLog = (ULONG)g_found.Events;
    Check(g_found.Headers >= 1, "file-header", (DWORD)g_found.Headers);
    Same("classic-events", (DWORD)g_found.Classics, CLASSICS);
    Same("classic-events-wrong", (DWORD)g_found.WrongClassic, 0);
    Same("events-with-own-time", (DWORD)g_found.OwnTimes, 1);
    Check(g_found.OwnTime == before, "own-time-as-it-was", (DWORD)(g_found.OwnTime - before));
    Same("instance-events", (DWORD)g_found.Instances, INSTANCES);
    Same("instance-events-wrong", (DWORD)g_found.WrongInstance, 0);
    Info("instance-events-with-guid", (DWORD)g_found.InstancesWithGuid);
    Same("messages", (DWORD)g_found.Messages, MESSAGES + (pNtTraceEvent != NULL ? NT_MESSAGES : 0));
    Same("messages-wrong", (DWORD)g_found.WrongMessage, 0);
    Same("messages-twice", (DWORD)g_found.MessageTwice, 0);
    Same("other-events", (DWORD)g_found.Others, 0);
    Same("out-of-order", (DWORD)g_found.OutOfOrder, 0);
    Check(g_buffersDone >= 2 && (g_lastFilled > 0x48 && g_lastFilled <= 8192), "buffers-read", (DWORD)g_buffersDone);
    Check(description.LogfileHeader.BufferSize == 8192, "header-buffer-size", description.LogfileHeader.BufferSize);
    Check(description.LogfileHeader.StartTime >= before - 10000000 && description.LogfileHeader.StartTime <= after,
          "header-start-time", (DWORD)(description.LogfileHeader.StartTime >> 32));
    ShowRun();
    Info("runs-of-messages", g_found.Runs);
    Same("unregister-provider", UnregisterTraceGuids(provider), 0);
}

/*===========================================================================
  reader: what else the reader can, and refuses.
===========================================================================*/
static LONG volatile g_rawWrong, g_rawSeen;
static void WINAPI TakeRawEvent(EVENT_ *event)
{
    g_rawSeen++;
    /* The data begins with the event's own header, whose size is its first or
       third word, and has the event's length. */
    if (event->MofData == NULL || event->MofLength == 0 ||
        (((const USHORT *)event->MofData)[0] != event->MofLength && ((const USHORT *)event->MofData)[2] != event->MofLength))
        g_rawWrong++;
}

static ULONG WINAPI StopAtFirstBuffer(LOGFILE_ *logfile) { (void)logfile; g_buffersDone++; return FALSE; }

static ULONGLONG g_mergedLast;
static LONG volatile g_mergedWrong, g_mergedClassics;
static void WINAPI TakeMergedEvent(EVENT_ *event)
{
    if (!SameGuid(&event->Header.Guid, &kClass)) return;
    if (event->Header.TimeStamp < g_mergedLast) g_mergedWrong++;
    g_mergedLast = event->Header.TimeStamp;
    g_mergedClassics++;
}

static void TestTwoFilesAndClock(void)
{
    static PROPERTIES_ properties;
    static LOGFILE_ logfiles[2];
    TRACE_HANDLE sessions[2], traces[2];
    ULONG index;
    ULONGLONG before, after;

    TemporaryFile(g_secondLog, L"XPTRACE2.ETL");
    GetSystemTimeAsFileTime(&before);
    /* the performance counter as clock in both */
    sessions[0] = StartSession(L"XPTRACE one", g_firstLog, MODE_SEQUENTIAL_, 1, 4, 6, "start-counter-session-1");
    sessions[1] = StartSession(L"XPTRACE two", g_secondLog, MODE_SEQUENTIAL_, 1, 4, 6, "start-counter-session-2");
    if (sessions[0] == 0 || sessions[1] == 0) return;
    for (index = 0; index < 60; index++) {
        WriteClassic(sessions[index & 1], index / 2);
        Sleep(10);
    }
    StopSession(L"XPTRACE one", &properties);
    StopSession(L"XPTRACE two", &properties);
    GetSystemTimeAsFileTime(&after);
    for (index = 0; index < 2; index++) {
        Clear(&logfiles[index], sizeof(logfiles[index]));
        logfiles[index].LogFileName = index == 0 ? g_firstLog : g_secondLog;
        logfiles[index].EventCallback = TakeMergedEvent;
        traces[index] = OpenTraceW(&logfiles[index]);
    }
    g_mergedLast = 0;
    Same("two-files", ProcessTrace(traces, 2, NULL, NULL), 0);
    Same("two-files-events", (DWORD)g_mergedClassics, 60);
    Info("two-files-out-of-order", (DWORD)g_mergedWrong);
    Check(g_mergedLast > before && g_mergedLast < after + 20000000, "counter-as-system-time",
          (DWORD)((g_mergedLast - before) >> 10));
    Same("two-files-close-1", CloseTrace(traces[0]), 0);
    Same("two-files-close-2", CloseTrace(traces[1]), 0);
}

/* TRACE_LOG_CURSOR and WMIBUFFERINFO. */
typedef struct {
    BYTE *Buffer; ULONG Padding; ULONGLONG BufferOffset; ULONG EventOffset, Padding2; EVENT_ Event; BOOLEAN NoMoreEvents; BYTE Padding3[7];
} CURSOR_PROCESSOR;
typedef struct { ULONG Flags; HANDLE Mapping; BYTE *Base; ULONG CurrentProcessor; CURSOR_PROCESSOR Processors[32]; LOGFILE_ Logfile; } CURSOR_;
typedef struct { ULONG Source, BufferSize, Reserved, Alignment; PVOID Buffer; } BUFFER_DESCRIPTION;

/* A buffer of the file through the buffer functions: how many events. */
/* Windows 2000's advapi32 writes the map from registration handles to GUIDs
   into a file; Windows XP's no longer does. */
static BOOL IsGuidMap(const EVENT_ *event)
{
    return !IsMessage(event) && SameGuid(&event->Header.Guid, &kEventTrace) && event->Header.Type == GUID_MAP_TYPE;
}

static ULONG CountBufferEvents(BYTE *buffer, ULONG bufferSize, ULONG *parsed, ULONG *guidMaps)
{
    BUFFER_DESCRIPTION description;
    EVENT_ event;
    ULONG offset, kind, size, count = 0;
    description.Source = 4;
    description.BufferSize = bufferSize;
    description.Reserved = description.Alignment = 0;
    description.Buffer = buffer;
    for (offset = pWmiGetFirstTraceOffset(&description); offset != 0; offset += size) {
        size = 0;
        kind = pWmiGetTraceHeader(buffer, offset, &size);
        if (kind == 0 || size == 0) break;
        count++;
        if (pWmiParseTraceEvent(buffer, offset, kind, &event, sizeof(event)) != 0) continue;
        (*parsed)++;
        if (IsGuidMap(&event)) (*guidMaps)++;
    }
    return count;
}

/* The first file again with the mode of a relogged one, for the cursor. */
static BOOL MakeReloggedCopy(const WCHAR *copy, ULONG modeOffset)
{
    HANDLE file;
    DWORD bytes = 0, mode;
    if (!CopyFileW(g_firstLog, copy, FALSE)) return FALSE;
    file = CreateFileW(copy, GENERIC_READ_ | GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE_) return FALSE;
    SetFilePointer(file, (LONG)modeOffset, NULL, 0);
    ReadFile(file, &mode, sizeof(mode), &bytes, NULL);
    mode |= MODE_RELOG_;
    SetFilePointer(file, (LONG)modeOffset, NULL, 0);
    WriteFile(file, &mode, sizeof(mode), &bytes, NULL);
    CloseHandle(file);
    return bytes == sizeof(mode);
}

static void TestBuffersAndCursor(ULONG eventsInFile)
{
    static BYTE buffer[8192];
    static CURSOR_ cursor;
    static WCHAR relogged[PATH_CHARACTERS];
    HANDLE file = CreateFileW(g_firstLog, GENERIC_READ_, 0, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD bytes, events = 0, parsed = 0, count = 0, guidMaps = 0, processor;
    ULONGLONG last = 0, converted;
    BOOL ordered = TRUE;
    ULONG modeOffset = 0;
    if (!Worked(file != INVALID_HANDLE_VALUE_, "file-opened")) return;
    while (ReadFile(file, buffer, sizeof(buffer), &bytes, NULL) && bytes == sizeof(buffer)) {
        if (events == 0) {                              /* LogFileMode lies 0x20 into the header event's data */
            ULONG size;
            modeOffset = 0x48 + (pWmiGetTraceHeader(buffer, 0x48, &size) == 2 ? 0x20 : 0x30) + 0x20;
        }
        events += CountBufferEvents(buffer, bytes, &parsed, &guidMaps);
    }
    Same("buffer-functions-events", events - guidMaps, eventsInFile);
    Info("buffer-functions-guid-maps", guidMaps);
    /* Windows XP refuses an instance's event without the trace it is from. */
    Check(parsed + INSTANCES >= events, "buffer-functions-parsed", parsed);
    CloseHandle(file);

    TemporaryFile(relogged, L"XPTRACE3.ETL");
    if (!Worked(MakeReloggedCopy(relogged, modeOffset), "relogged-copy")) return;
    Clear(&cursor, sizeof(cursor));
    cursor.Logfile.LogFileName = g_firstLog;
    Same("cursor-needs-a-relogged-file", pWmiOpenTraceWithCursor(&cursor), 11);
    Clear(&cursor, sizeof(cursor));
    cursor.Logfile.LogFileName = relogged;
    if (!Same("cursor-open", pWmiOpenTraceWithCursor(&cursor), 0)) return;
    do {
        const EVENT_ *event = &cursor.Processors[cursor.CurrentProcessor].Event;
        if (!IsMessage(event) && event->Header.Type != OWN_TIME_TYPE) {
            if (event->Header.TimeStamp < last) ordered = FALSE;
            last = event->Header.TimeStamp;
        }
        if (!IsGuidMap(event)) count++;
    } while (count < 100000 && pWmiGetNextEvent(&cursor));
    Same("cursor-events", count, eventsInFile);
    Same("cursor-order", ordered, TRUE);
    pWmiConvertTimestamp(&converted, &last, &cursor);
    Check(converted == last, "cursor-time", (DWORD)(converted >> 32));
    for (processor = 0; processor < cursor.Logfile.LogfileHeader.NumberOfProcessors && cursor.Processors[processor].NoMoreEvents; processor++) ;
    Same("cursor-at-its-end", processor, cursor.Logfile.LogfileHeader.NumberOfProcessors);
    Same("cursor-close", pWmiCloseTraceWithCursor(&cursor), 0);
    DeleteFileW(relogged);
}

static void TestReader(void)
{
    static LOGFILE_ logfile;
    static WCHAR other[PATH_CHARACTERS];
    static char ansiPath[PATH_CHARACTERS];
    TRACE_HANDLE trace, invalid = INVALID_TRACE_HANDLE, unknown = 0x12345;
    ULONGLONG start, end = 1;
    HANDLE file;
    DWORD bytes, index;

    g_seen = 0;
    Same("read-again", ReadLog(g_firstLog, 0, CountEvent, NULL, NULL, NULL, NULL), 0);
    Same("read-again-events", (DWORD)g_seen, g_eventsInFirstLog);
    g_rawSeen = g_rawWrong = 0;
    Same("read-raw", ReadLog(g_firstLog, GET_RAW_EVENT_, TakeRawEvent, NULL, NULL, NULL, NULL), 0);
    Check((DWORD)g_rawSeen >= g_eventsInFirstLog, "read-raw-events", (DWORD)g_rawSeen - g_eventsInFirstLog);
    Same("read-raw-wrong", (DWORD)g_rawWrong, 0);

    GetSystemTimeAsFileTime(&start);
    start += 600000000ull;                              /* a minute from now: only the header */
    Clear(&g_found, sizeof(g_found));
    Same("time-window", ReadLog(g_firstLog, 0, TakeEvent, NULL, &start, NULL, NULL), 0);
    Same("time-window-classics", (DWORD)g_found.Classics, 0);
    Check(g_found.Headers >= 1, "time-window-header", (DWORD)g_found.Headers);

    g_buffersDone = 0;
    Same("buffer-callback-ends-it", ReadLog(g_firstLog, 0, CountEvent, StopAtFirstBuffer, NULL, NULL, NULL), 1223);
    Same("buffer-callback-calls", (DWORD)g_buffersDone, 1);

    /* a callback for one GUID, besides the trace's */
    g_seen = 0;
    Same("SetTraceCallback", SetTraceCallback(&kClass, CountEvent), 0);
    Same("read-with-guid-callback", ReadLog(g_firstLog, 0, NULL, NULL, NULL, NULL, NULL), 0);
    Check(g_seen >= (LONG)CLASSICS && g_seen <= (LONG)(CLASSICS + INSTANCES + 1), "guid-callback-events", (DWORD)g_seen);
    Same("RemoveTraceCallback", RemoveTraceCallback(&kClass), 0);
    Same("RemoveTraceCallback-again", RemoveTraceCallback(&kClass), 4200);
    Same("SetTraceCallback-no-guid", SetTraceCallback(NULL, CountEvent), 87);
    Same("SetTraceCallback-no-callback", SetTraceCallback(&kClass, NULL), 87);

    /* what is refused */
    Same("ProcessTrace-no-handles", ProcessTrace(&invalid, 0, NULL, NULL), 24);
    Same("ProcessTrace-64-handles", ProcessTrace(&invalid, 64, NULL, NULL), 24);
    Same("ProcessTrace-no-array", ProcessTrace(NULL, 1, NULL, NULL), 87);
    Same("ProcessTrace-invalid", ProcessTrace(&invalid, 1, NULL, NULL), 6);
    Same("ProcessTrace-unknown", ProcessTrace(&unknown, 1, NULL, NULL), 6);
    Same("ProcessTrace-end-before-start", ProcessTrace(&invalid, 1, &start, &end), 1901);
    Same("CloseTrace-zero", CloseTrace(0), 6);
    Same("CloseTrace-invalid", CloseTrace(invalid), 6);
    Same("CloseTrace-unknown", CloseTrace(unknown), 6);
    trace = OpenTraceW(NULL);
    Check(trace == INVALID_TRACE_HANDLE && GetLastError() == 87, "OpenTrace-nothing", GetLastError());
    Clear(&logfile, sizeof(logfile));
    logfile.LogFileName = L"XPTRACE.no such file";
    trace = OpenTraceW(&logfile);
    Check(trace == INVALID_TRACE_HANDLE && GetLastError() == 161, "OpenTrace-no-file", GetLastError());
    TemporaryFile(other, L"XPTRACE.TXT");
    file = CreateFileW(other, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
    for (index = 0; index < 100; index++) WriteFile(file, kText, sizeof(kText), &bytes, NULL);
    CloseHandle(file);
    Clear(&logfile, sizeof(logfile));
    logfile.LogFileName = other;
    trace = OpenTraceW(&logfile);
    Check(trace == INVALID_TRACE_HANDLE && GetLastError() == 1392, "OpenTrace-other-file", GetLastError());
    DeleteFileW(other);
    for (index = 0; g_firstLog[index] != 0; index++) ansiPath[index] = (char)g_firstLog[index];
    Clear(&logfile, sizeof(logfile));
    logfile.LogFileName = ansiPath;
    logfile.EventCallback = CountEvent;
    g_seen = 0;
    trace = OpenTraceA(&logfile);
    Check(trace != INVALID_TRACE_HANDLE, "OpenTraceA", GetLastError());
    Same("OpenTraceA-read", ProcessTrace(&trace, 1, NULL, NULL), 0);
    Same("OpenTraceA-events", (DWORD)g_seen, g_eventsInFirstLog);
    Same("CloseTrace", CloseTrace(trace), 0);
    Same("CloseTrace-again", CloseTrace(trace), 6);
}

/*===========================================================================
  live: two consumers of one real-time session, one of them in a process of
  its own. (In one process Windows XP takes one consumer of a session: the
  second gets ERROR_WMI_ALREADY_ENABLED and ends the first one's delivery.)
===========================================================================*/
#define LIVE_MESSAGES   1000u
#define LIVE_SESSION    L"XPTRACE live"
static struct { LONG volatile Messages, Classics, Instances, InstancesWithoutGuid; ULONG Answer; LOGFILE_ Logfile; } g_live;

static void WINAPI TakeLiveEvent(EVENT_ *event)
{
    if (IsMessage(event)) g_live.Messages++;
    else if (event->Header.Type == INSTANCE_TYPE) {
        g_live.Instances++;
        if (!SameGuid(&event->Header.Guid, &kClass) || !SameGuid(&event->ParentGuid, &kParent)) g_live.InstancesWithoutGuid++;
    } else if (SameGuid(&event->Header.Guid, &kClass)) g_live.Classics++;
}

static DWORD WINAPI ConsumeLive(PVOID parameter)
{
    TRACE_HANDLE trace;
    (void)parameter;
    Clear(&g_live, sizeof(g_live));
    g_live.Logfile.LoggerName = LIVE_SESSION;
    g_live.Logfile.LogFileMode = MODE_REAL_TIME_;
    g_live.Logfile.EventCallback = TakeLiveEvent;
    trace = OpenTraceW(&g_live.Logfile);
    if (trace == INVALID_TRACE_HANDLE) { g_live.Answer = 100000 + GetLastError(); return 0; }
    g_live.Answer = ProcessTrace(&trace, 1, NULL, NULL);
    CloseTrace(trace);
    return 0;
}

/* The second consumer is this program with /consumer; its exit code says what
   it got: instances, classic events and messages, or its error. */
#define CONSUMER_FAILED 0x80000000UL
static ULONG ConsumerAnswer(ULONG answer, ULONG messages, ULONG classics, ULONG instances)
{
    return answer != 0 ? CONSUMER_FAILED | answer : instances << 24 | classics << 16 | messages;
}
static HANDLE StartConsumerProcess(void)
{
    static WCHAR commandLine[PATH_CHARACTERS + 16];
    STARTUPINFOW_ startup;
    PROCESS_INFORMATION_ process;
    commandLine[0] = '"';
    commandLine[1 + GetModuleFileNameW(NULL, commandLine + 1, PATH_CHARACTERS)] = 0;
    Append(commandLine, L"\" /consumer");
    Clear(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    if (!Worked(CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process), "live-second-process"))
        return NULL;
    CloseHandle(process.hThread);
    return process.hProcess;
}

static void TestLive(void)
{
    static PROPERTIES_ properties;
    TRACE_HANDLE provider = 0, session, opened;
    HANDLE consumer, secondConsumer;
    ULONG index, error, failures = 0, lastError = 0, began;
    DWORD exitCode = 0;

    g_enabled = 0;
    g_providerSession = 0;
    session = StartSession(LIVE_SESSION, NULL, MODE_REAL_TIME_, 0, 8, 16, "start-live-session");
    if (session == 0) return;
    Same("live-register", RegisterTraceGuidsW(ProviderControl, NULL, &kLiveProvider, 2, g_classes, NULL, NULL, &provider), 0);
    Same("live-enable", EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kLiveProvider, session), 0);
    for (index = 0; index < 50 && g_providerSession == 0; index++) Sleep(100);
    Check(g_providerSession != 0, "live-provider-told", (DWORD)g_enabled);
    consumer = CreateThread(NULL, 0, ConsumeLive, NULL, 0, NULL);
    secondConsumer = StartConsumerProcess();
    Sleep(5000);                                        /* until both are registered */
    for (index = 0; index < LIVE_MESSAGES; index++) {
        if ((error = WriteMessage(g_providerSession, index)) != 0) { failures++; lastError = error; }
        if (index % 50 == 49) Sleep(10);
    }
    for (index = 0; index < CLASSICS; index++) if ((error = WriteClassic(g_providerSession, index)) != 0) { failures++; lastError = error; }
    for (index = 0; index < INSTANCES; index++) if ((error = WriteInstance(g_providerSession)) != 0) { failures++; lastError = error; }
    Check(failures == 0, "live-written", lastError);
    PrepareProperties(&properties, NULL);
    Same("live-flush", pFlushTraceW(session, NULL, &properties), 0);
    for (began = GetTickCount(); GetTickCount() - began < 20000; Sleep(100))
        if (g_live.Messages == LIVE_MESSAGES && g_live.Instances == INSTANCES) break;
    Info("live-delivered-after-ms", GetTickCount() - began);
    Same("live-first-messages", (DWORD)g_live.Messages, LIVE_MESSAGES);
    Same("live-first-classics", (DWORD)g_live.Classics, CLASSICS);
    Same("live-first-instances", (DWORD)g_live.Instances, INSTANCES);
    Info("live-first-instances-without-guid", (DWORD)g_live.InstancesWithoutGuid);
    Sleep(1000);                                        /* the other process is as far, too */
    UnregisterTraceGuids(provider);
    Same("live-stop", StopSession(LIVE_SESSION, &properties), 0);
    Same("live-buffers-lost", properties.RealTimeBuffersLost, 0);
    Same("live-first-ends", WaitForSingleObject(consumer, 60000), 0);
    CloseHandle(consumer);
    Same("live-first-answer", g_live.Answer, 0);
    if (secondConsumer != NULL) {
        if (!Same("live-second-ends", WaitForSingleObject(secondConsumer, 60000), 0)) TerminateProcess(secondConsumer, CONSUMER_FAILED);
        GetExitCodeProcess(secondConsumer, &exitCode);
        Same("live-second-found", exitCode, ConsumerAnswer(0, LIVE_MESSAGES, CLASSICS, INSTANCES));
        CloseHandle(secondConsumer);
    }
    Clear(&g_live, sizeof(g_live));
    g_live.Logfile.LoggerName = LIVE_SESSION;
    g_live.Logfile.LogFileMode = MODE_REAL_TIME_;
    opened = OpenTraceW(&g_live.Logfile);
    Check(opened != INVALID_TRACE_HANDLE, "live-open-stopped", GetLastError());
    Same("live-process-stopped", ProcessTrace(&opened, 1, NULL, NULL), 4201);
    CloseTrace(opened);
}

/*===========================================================================
  stress.
===========================================================================*/
#define STRESS_THREADS      8u
#define STRESS_MESSAGES     4000u
#define STRESS_BYTES        200u
/* The parts of each message: the message GUID (16 bytes), the time (8), the
   thread and process (8). */
#define STRESS_FLAGS        (MESSAGE_GUID_ | MESSAGE_TIMESTAMP_ | MESSAGE_SYSTEMINFO_)
#define STRESS_PARTS_BYTES  32u
static TRACE_HANDLE g_stressSession;
static LONG volatile g_stressWritten, g_stressRefused, g_stressOtherErrors;

static ULONG StressBytes(ULONG thread, ULONG number) { return (number * 7 + thread * 13) % STRESS_BYTES; }

static DWORD WINAPI StressThread(PVOID parameter)
{
    ULONG thread = (ULONG)(ULONG_PTR)parameter, number, index;
    BYTE data[STRESS_BYTES];
    for (number = 0; number < STRESS_MESSAGES; number++) {
        ULONG bytes = StressBytes(thread, number), error;
        for (index = 0; index < bytes; index++) data[index] = (BYTE)(thread * 31 + number + index);
        error = bytes != 0 ? pTraceMessage(g_stressSession, STRESS_FLAGS, &kMessages, 500, &thread, (SIZE_T)4, &number,
                                           (SIZE_T)4, data, (SIZE_T)bytes, NULL)
                           : pTraceMessage(g_stressSession, STRESS_FLAGS, &kMessages, 500, &thread, (SIZE_T)4, &number,
                                           (SIZE_T)4, NULL);
        if (error == 0) InterlockedIncrement(&g_stressWritten);
        else if (error == 8 || error == 14) { InterlockedIncrement(&g_stressRefused); Sleep(1); }
        else InterlockedIncrement(&g_stressOtherErrors);
    }
    return 0;
}

static LONG volatile g_stressFound, g_stressWrong, g_stressTwice, g_stressOutOfTurn, g_stressTimeGoesBack;
static ULONG g_stressNext[STRESS_THREADS];
static BYTE  g_stressSeen[STRESS_THREADS][(STRESS_MESSAGES + 7) / 8];
static ULONGLONG g_stressLastTime;
static void WINAPI TakeStressEvent(EVENT_ *event)
{
    const BYTE *parts = event->MofData, *data = parts + STRESS_PARTS_BYTES + 2 * sizeof(ULONG);
    ULONG thread, number, bytes, index;
    ULONGLONG time;
    if (!IsMessage(event)) return;
    g_stressFound++;
    if (event->MofLength < STRESS_PARTS_BYTES + 2 * sizeof(ULONG)) { g_stressWrong++; return; }
    time = *(const ULONGLONG *)(parts + 16);
    thread = *(const ULONG *)(parts + STRESS_PARTS_BYTES);
    number = *(const ULONG *)(parts + STRESS_PARTS_BYTES + sizeof(ULONG));
    if (thread >= STRESS_THREADS || number >= STRESS_MESSAGES) { g_stressWrong++; return; }
    if (g_stressSeen[thread][number / 8] & (1u << (number % 8))) g_stressTwice++;
    g_stressSeen[thread][number / 8] |= (BYTE)(1u << (number % 8));
    if (number < g_stressNext[thread]) g_stressOutOfTurn++;
    g_stressNext[thread] = number + 1;
    if (time < g_stressLastTime) g_stressTimeGoesBack++;
    g_stressLastTime = time;
    bytes = StressBytes(thread, number);
    if (event->MofLength != STRESS_PARTS_BYTES + 2 * sizeof(ULONG) + bytes) { g_stressWrong++; return; }
    for (index = 0; index < bytes; index++) if (data[index] != (BYTE)(thread * 31 + number + index)) { g_stressWrong++; return; }
}

static void TestStress(void)
{
    static PROPERTIES_ properties;
    HANDLE threads[STRESS_THREADS];
    ULONG index, began = GetTickCount();
    g_stressSession = StartSession(L"XPTRACE stress", g_firstLog, MODE_SEQUENTIAL_, 0, 64, 32, "start-stress-session");
    if (g_stressSession == 0) return;
    for (index = 0; index < STRESS_THREADS; index++) threads[index] = CreateThread(NULL, 0, StressThread, (PVOID)(ULONG_PTR)index, 0, NULL);
    for (index = 0; index < STRESS_THREADS; index++) { WaitForSingleObject(threads[index], INFINITE_); CloseHandle(threads[index]); }
    Same("stress-stop", StopSession(L"XPTRACE stress", &properties), 0);
    Info("stress-milliseconds", GetTickCount() - began);
    Info("stress-refused", (DWORD)g_stressRefused);
    Info("stress-events-lost", properties.EventsLost);
    Same("stress-other-errors", (DWORD)g_stressOtherErrors, 0);
    Same("stress-all-answered", (DWORD)(g_stressWritten + g_stressRefused), STRESS_THREADS * STRESS_MESSAGES);
    Same("stress-read", ReadLog(g_firstLog, 0, TakeStressEvent, NULL, NULL, NULL, NULL), 0);
    Same("stress-found", (DWORD)g_stressFound, (DWORD)g_stressWritten);
    Same("stress-wrong", (DWORD)g_stressWrong, 0);
    Same("stress-twice", (DWORD)g_stressTwice, 0);
    Info("stress-out-of-turn", (DWORD)g_stressOutOfTurn);
    Info("stress-time-goes-back", (DWORD)g_stressTimeGoesBack);
}

/*===========================================================================
  driver, wmi.
===========================================================================*/
static const WCHAR kServiceName[] = L"XpTraceProbe";
static const WCHAR kDriverFile[] = L"XPTRACE.SYS";
static HANDLE g_manager, g_service, g_driver = INVALID_HANDLE_VALUE_;
static WCHAR g_driverPath[PATH_CHARACTERS];

static BOOL StartDriver(void)
{
    static WCHAR source[PATH_CHARACTERS];
    DWORD length = GetModuleFileNameW(NULL, source, PATH_CHARACTERS - 20), slash = 0, index;
    for (index = 0; index < length; index++) if (source[index] == '\\') slash = index + 1;
    source[slash] = 0;
    Append(source, kDriverFile);
    GetSystemDirectoryW(g_driverPath, PATH_CHARACTERS - 40);
    Append(g_driverPath, L"\\drivers\\");
    Append(g_driverPath, kDriverFile);
    SetFileAttributesW(g_driverPath, FILE_ATTRIBUTE_NORMAL_);   /* a copy from a CD is read-only */
    if (!Worked(CopyFileW(source, g_driverPath, FALSE), "driver-copied")) return FALSE;
    g_manager = OpenSCManagerW(NULL, NULL, 0x000F003FUL);
    if (!Check(g_manager != NULL, "service-manager", GetLastError())) return FALSE;
    g_service = CreateServiceW(g_manager, kServiceName, kServiceName, 0x000F01FFUL, 1, 3, 1, L"System32\\drivers\\XPTRACE.SYS",
                               NULL, NULL, NULL, NULL, NULL);
    if (g_service == NULL && GetLastError() == 1073) g_service = OpenServiceW(g_manager, kServiceName, 0x000F01FFUL);
    if (!Check(g_service != NULL, "driver-service", GetLastError())) return FALSE;
    if (!Worked(StartServiceW(g_service, 0, NULL), "driver-started")) return FALSE;
    g_driver = CreateFileW(L"\\\\.\\XpTraceProbe", GENERIC_READ_ | GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
    return Check(g_driver != INVALID_HANDLE_VALUE_, "driver-opened", GetLastError());
}

static void StopDriver(void)
{
    BYTE status[28];
    if (g_driver != INVALID_HANDLE_VALUE_) CloseHandle(g_driver);
    if (g_service != NULL) {
        BOOL stopped = ControlService(g_service, 1, status);
        Check(stopped, "driver-stopped", stopped ? 0 : GetLastError());
        DeleteService(g_service);
        CloseServiceHandle(g_service);
    }
    if (g_manager != NULL) CloseServiceHandle(g_manager);
    SetFileAttributesW(g_driverPath, FILE_ATTRIBUTE_NORMAL_);
    DeleteFileW(g_driverPath);
}

static BOOL AskDriver(ULONG code, PVOID input, ULONG inputBytes, PVOID output, ULONG outputBytes)
{
    DWORD returned;
    return DeviceIoControl(g_driver, code, input, inputBytes, output, outputBytes, &returned, NULL);
}

static ULONG g_driverNext;
static LONG volatile g_driverMessages, g_driverWrong;
static ULONG g_driverBytes;
static void WINAPI TakeDriverEvent(EVENT_ *event)
{
    const USHORT *number = (const USHORT *)&event->Header.Type;
    const BYTE *at = event->MofData;
    ULONG index;
    if (!IsMessage(event)) return;
    g_driverMessages++;
    if (event->MofLength != 4 + 16 + 8 + 8 + 4 + g_driverBytes || !SameGuid((const TEST_GUID *)(at + 4), &kDriverMessages) ||
        *(const ULONG *)(at + 36) != g_driverNext || number[0] != 700 + g_driverNext % 16) g_driverWrong++;
    else for (index = 0; index < g_driverBytes; index++) if (at[40 + index] != (BYTE)g_driverNext) { g_driverWrong++; break; }
    g_driverNext++;
}

static void PrintResults(const XPTRACE_RESULTS *results)
{
    ULONG index;
    for (index = 0; index < results->Count && index < XPTRACE_RESULTS_AT_MOST; index++) {
        Put("XPTRACE: KERNEL "); Put(results->Results[index].Name); Put(" ");
        PutHex(results->Results[index].Status); Put(" "); PutNumber(results->Results[index].Value); Put("\r\n");
        FlushLine();
    }
}

static const XPTRACE_RESULT *ResultOf(const XPTRACE_RESULTS *results, const char *name)
{
    static const XPTRACE_RESULT none = { "", 0xFFFFFFFFUL, 0xFFFFFFFFUL };
    ULONG index, at;
    for (index = 0; index < results->Count; index++) {
        for (at = 0; name[at] != 0 && results->Results[index].Name[at] == name[at]; at++) ;
        if (name[at] == 0 && results->Results[index].Name[at] == 0) return &results->Results[index];
    }
    return &none;
}

static void ExpectKernel(const XPTRACE_RESULTS *results, const char *name, ULONG status, ULONG value)
{
    const XPTRACE_RESULT *result = ResultOf(results, name);
    if (!Check(result->Status == status && result->Value == value, name, result->Value)) Info("... its status", result->Status);
}

/* What the session and its file say about the buffers: when messages are
   missing, whether they were lost on the way into the file or in reading it. */
#define TRACE_BUFFER_BYTES      0x4000u     /* of the driver's session            */
#define BUFFER_PROCESSOR_AT     0x28u       /* WMI_BUFFER_HEADER: UCHAR           */
#define BUFFER_USED_BYTES_AT    0x30u       /* ... ULONG, the header's included   */
static void ShowBuffers(const PROPERTIES_ *properties, const LOGFILE_ *logfile)
{
    static BYTE buffer[TRACE_BUFFER_BYTES];
    HANDLE file = CreateFileW(g_firstLog, GENERIC_READ_, 0, NULL, OPEN_EXISTING_, 0, NULL);
    DWORD bytesRead;
    if (file != INVALID_HANDLE_VALUE_) {
        while (ReadFile(file, buffer, sizeof(buffer), &bytesRead, NULL) && bytesRead == sizeof(buffer)) {
            Info("... a buffer's bytes", *(const ULONG *)(buffer + BUFFER_USED_BYTES_AT));
            Info("... of the processor", buffer[BUFFER_PROCESSOR_AT]);
        }
        CloseHandle(file);
    }
    Info("... buffers written, says the file", logfile->LogfileHeader.BuffersWritten);
    Info("... buffers written, says the session", properties->BuffersWritten);
    Info("... its buffers", properties->NumberOfBuffers);
    Info("... of them free", properties->FreeBuffers);
    Info("... events lost", properties->EventsLost);
    Info("... buffers lost", properties->LogBuffersLost);
}

static void TestDriverTracing(void)
{
    static PROPERTIES_ properties;
    static LOGFILE_ logfile;
    static XPTRACE_RESULTS results;
    XPTRACE_STATE state;
    XPTRACE_EMIT emit;
    TRACE_HANDLE session;
    ULONG index, written = 0, round;

    AskDriver(IOCTL_XPTRACE_STATE, NULL, 0, &state, sizeof(state));
    Same("driver-trace-provider", state.RegisterStatus, 0);
    Same("driver-data-provider", state.DataRegisterStatus, 0);
    session = StartSession(L"XPTRACE driver", g_firstLog, MODE_SEQUENTIAL_, 0, 16, 32, "start-driver-session");
    if (session == 0) return;
    /* Windows 2000's WMI service takes a provider in on a thread of its own. */
    for (index = 0; index < 100; index++) {
        ULONG error = EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kDriverControl, session);
        if (error != 0) Info("driver-enable-error", error);
        AskDriver(IOCTL_XPTRACE_STATE, NULL, 0, &state, sizeof(state));
        if (state.EnableCalls != 0) break;
        Sleep(200);
    }
    Check(state.EnableCalls != 0, "driver-enabled", state.EnableCalls);
    Same("driver-handle-status", state.HandleStatus, 0);
    Same("driver-handle-bytes", state.HandleBytes, 8);
    Same("driver-handle-of-id-5", state.HandleOfId, 5);
    Same("driver-handle", (USHORT)state.LoggerHandle, (USHORT)session);
    Same("driver-level-status", state.LevelStatus, 0);
    Same("driver-level", state.EnableLevel, ENABLE_LEVEL);
    Same("driver-flags-status", state.FlagsStatus, 0);
    Same("driver-flags", state.EnableFlags, ENABLE_FLAGS);

    /* the messages of all rounds have one length, their number starts again */
    g_driverBytes = 48;
    for (round = 0; round < 2; round++) {
        emit.Count = 1000;
        emit.FirstNumber = 700;
        emit.DataBytes = g_driverBytes;
        emit.AtDispatchLevel = round;
        AskDriver(IOCTL_XPTRACE_EMIT, &emit, sizeof(emit), &emit, sizeof(emit));
        Check(emit.Written == emit.Count, round == 0 ? "driver-messages-passive" : "driver-messages-dispatch", emit.Written);
        if (emit.Written != emit.Count) Info("... last failure", emit.LastFailure);
        written += emit.Written;
        if (round == 0) {
            AskDriver(IOCTL_XPTRACE_LOGGER, &session, sizeof(session), &results, sizeof(results));
            PrintResults(&results);
            ExpectKernel(&results, "WmiQueryTrace", 0, 0);
            ExpectKernel(&results, "WmiFlushTrace", 0, 0);
            ExpectKernel(&results, "WmiFlushTrace-wrote", 0, 1);
            ExpectKernel(&results, "WmiGetClock-system", 0, 1);
            ExpectKernel(&results, "WmiGetClock-counter", 0, 1);
        }
    }
    Same("driver-disable", EnableTrace(FALSE, 0, 0, &kDriverControl, session), 0);
    for (index = 0; index < 50; index++) {
        AskDriver(IOCTL_XPTRACE_STATE, NULL, 0, &state, sizeof(state));
        if (state.DisableCalls != 0) break;
        Sleep(100);
    }
    Check(state.DisableCalls != 0, "driver-disabled", state.DisableCalls);
    Same("driver-session-stop", StopSession(L"XPTRACE driver", &properties), 0);
    Same("driver-read", ReadLog(g_firstLog, 0, TakeDriverEvent, NULL, NULL, NULL, &logfile), 0);
    Same("driver-messages-found", (DWORD)g_driverMessages, written);
    ShowBuffers(&properties, &logfile);
    /* the second round's numbers count from 0 again */
    Info("driver-messages-wrong-if-one-round", (DWORD)g_driverWrong);
}

static LONG volatile g_notified, g_notifiedValue;
static void WINAPI TakeNotification(PVOID wnode, ULONG_PTR context)
{
    const ULONG *node = (const ULONG *)wnode;
    ULONG dataOffset = node[0x38 / 4];
    if (context != 0x1234) return;
    g_notifiedValue = (LONG)((const XPTRACE_DATA *)((const BYTE *)wnode + dataOffset))->Value;
    InterlockedIncrement(&g_notified);
}

static HANDLE g_eventBlock;
static ULONG g_receiveAnswer;
static DWORD WINAPI ReceiveOnce(PVOID parameter)
{
    (void)parameter;
    g_receiveAnswer = pWmiReceiveNotificationsW(1, &g_eventBlock, TakeNotification, 0x1234);
    return 0;
}

/* The names of the block's instances, as advapi32 gives them -- or, when it
   gives none, as WMI makes them. */
static void TakeInstanceNames(const BYTE *node, XPTRACE_INSTANCE_NAMES *names)
{
    ULONG offsetOfOffsets = ((const ULONG *)node)[0x38 / 4], index, at;
    Info("WmiQueryAllDataW-names", offsetOfOffsets != 0);
    for (index = 0; index < XPTRACE_INSTANCES; index++) {
        WCHAR *name = names->Names[index];
        name[0] = 0;
        if (offsetOfOffsets == 0) {
            Append(name, L"XpTraceProbe");
            at = Length(name);
            name[at] = (WCHAR)('0' + index);
            name[at + 1] = 0;
        } else {
            const USHORT *text = (const USHORT *)(node + ((const ULONG *)(node + offsetOfOffsets))[index]);
            for (at = 0; at < text[0] / 2u && at < XPTRACE_INSTANCE_NAME_CHARACTERS - 1; at++) name[at] = text[1 + at];
            name[at] = 0;
        }
        Put("XPTRACE: NAME ");
        for (at = 0; name[at] != 0; at++) { char one[2]; one[0] = (char)name[at]; one[1] = 0; Put(one); }
        Put("\r\n");
        FlushLine();
    }
}

/* The instance a data block has for a device: some block of the machine names
   one of the first disk (advapi32 says which, on both systems), and the
   kernel's two routines must give the same name. */
typedef ULONG (WINAPI *PFN_WmiEnumerateGuids)(TEST_GUID *guids, ULONG *count);
typedef ULONG (WINAPI *PFN_WmiFileHandleToInstanceNameW)(HANDLE block, HANDLE file, ULONG *characters, WCHAR *names);
static BOOL SameText(const WCHAR *first, const WCHAR *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}
static void PutName(const WCHAR *name)
{
    Put("XPTRACE: NAME ");
    for (; *name != 0; name++) { char one[2]; one[0] = (char)*name; one[1] = 0; Put(one); }
    Put("\r\n");
    FlushLine();
}
static void TestDeviceName(void)
{
    static TEST_GUID guids[2000];
    static WCHAR expected[XPTRACE_DEVICE_NAME_CHARACTERS];
    static XPTRACE_NAME question;
    HMODULE advapi32 = GetModuleHandleW(L"advapi32.dll");
    PFN_WmiEnumerateGuids enumerateGuids = (PFN_WmiEnumerateGuids)GetProcAddress(advapi32, "WmiEnumerateGuids");
    PFN_WmiFileHandleToInstanceNameW fileHandleToName =
        (PFN_WmiFileHandleToInstanceNameW)GetProcAddress(advapi32, "WmiFileHandleToInstanceNameW");
    HANDLE disk = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ_ | GENERIC_WRITE_, 3, NULL, OPEN_EXISTING_, 0, NULL), block;
    ULONG count = sizeof(guids) / sizeof(guids[0]), index, characters;
    if (!Worked(disk != INVALID_HANDLE_VALUE_, "disk-opened") || enumerateGuids == NULL || fileHandleToName == NULL) return;
    Same("WmiEnumerateGuids", enumerateGuids(guids, &count), 0);
    Info("WmiEnumerateGuids-guids", count);
    for (index = 0; index < count; index++) {
        ULONG error;
        if (WmiOpenBlock(&guids[index], 1, &block) != 0) continue;
        characters = XPTRACE_DEVICE_NAME_CHARACTERS;
        error = fileHandleToName(block, disk, &characters, expected);
        WmiCloseBlock(block);
        if (error == 0) break;
    }
    Info("a-block-names-the-disk", index < count);
    if (index < count) {
        PutName(expected);
        Clear(&question, sizeof(question));
        *(TEST_GUID *)question.BlockGuid = guids[index];
        question.FileHandle = (ULONG)(ULONG_PTR)disk;
        AskDriver(IOCTL_XPTRACE_NAME, &question, sizeof(question), &question, sizeof(question));
        Same("IoWMIHandleToInstanceName", question.HandleStatus, 0);
        Check(SameText(question.HandleName, expected), "IoWMIHandleToInstanceName-name", question.OpenStatus);
        if (!SameText(question.HandleName, expected)) PutName(question.HandleName);
        Same("IoWMIDeviceObjectToInstanceName", question.DeviceStatus, 0);
        Check(SameText(question.DeviceName, expected), "IoWMIDeviceObjectToInstanceName-name", question.OpenStatus);
    }
    /* a block without an instance for the disk */
    Clear(&question, sizeof(question));
    *(TEST_GUID *)question.BlockGuid = kDriverData;
    question.FileHandle = (ULONG)(ULONG_PTR)disk;
    AskDriver(IOCTL_XPTRACE_NAME, &question, sizeof(question), &question, sizeof(question));
    Same("IoWMIHandleToInstanceName-of-another", question.HandleStatus, 0xC0000296UL);
    Same("IoWMIDeviceObjectToInstanceName-of-another", question.DeviceStatus, 0xC0000296UL);
    CloseHandle(disk);
}

static void TestWmi(void)
{
    static XPTRACE_RESULTS results;
    static XPTRACE_INSTANCE_NAMES instanceNames;
    static BYTE buffer[4096];
    LPCWSTR names[2];
    HANDLE block = NULL, blocks[2], thread;
    ULONG size, error, number, index;

    /* Windows 2000's WMI service takes a provider in on a thread of its own. */
    for (index = 0; index < 100; index++) {
        error = WmiOpenBlock(&kDriverData, 0x13, &block);
        if (error == 0) break;
        Sleep(200);
    }
    Info("WmiOpenBlock-attempts", index + 1);
    if (!Same("WmiOpenBlock", error, 0)) return;
    size = sizeof(buffer);
    Same("WmiQueryAllDataW", WmiQueryAllDataW(block, &size, buffer), 0);
    Same("WmiQueryAllDataW-instances", ((ULONG *)buffer)[0x34 / 4], XPTRACE_INSTANCES);
    TakeInstanceNames(buffer, &instanceNames);

    if (!AskDriver(IOCTL_XPTRACE_CONSUME, &instanceNames, sizeof(instanceNames), &results, sizeof(results)))
        Info("driver-consume-error", GetLastError());
    PrintResults(&results);
    ExpectKernel(&results, "IoWMIOpenBlock", 0, 0);
    ExpectKernel(&results, "IoWMIQueryAllData-size", 0xC0000023UL, 1);
    ExpectKernel(&results, "IoWMIQueryAllData", 0, XPTRACE_INSTANCES);
    ExpectKernel(&results, "QuerySingleInstance-size", 0xC0000023UL, 1);
    ExpectKernel(&results, "QuerySingleInstance", 0, XPTRACE_FIRST_VALUE(1));
    ExpectKernel(&results, "QuerySingleInstance-unknown", 0xC0000296UL, 0);
    ExpectKernel(&results, "SetSingleInstance", 0, 0xABCD);
    ExpectKernel(&results, "SetSingleItem", 0, 0x77);
    ExpectKernel(&results, "SetSingleItem-unknown", 0xC0000297UL, 0x77);
    ExpectKernel(&results, "ExecuteMethod", 0, 43);
    ExpectKernel(&results, "ExecuteMethod-size", 0, sizeof(XPTRACE_METHOD));
    ExpectKernel(&results, "ExecuteMethod-small", 0xC0000023UL, 16);
    ExpectKernel(&results, "IoWMIOpenBlock-unknown", 0xC0000295UL, 0);
    ExpectKernel(&results, "QueryAllDataMultiple-nodes", 0, 2);
    ExpectKernel(&results, "QuerySingleMultiple-first", 0, 0x77);
    ExpectKernel(&results, "QuerySingleMultiple-second", 0, XPTRACE_FIRST_VALUE(1));

    blocks[0] = blocks[1] = block;
    size = sizeof(buffer);
    Same("WmiQueryAllDataMultipleW", pWmiQueryAllDataMultipleW(blocks, 2, &size, buffer), 0);
    Info("WmiQueryAllDataMultipleW-bytes", size);
    index = ((ULONG *)buffer)[3];
    Check(index != 0 && ((ULONG *)(buffer + index))[3] == 0 && ((ULONG *)(buffer + index))[0x34 / 4] == XPTRACE_INSTANCES,
          "WmiQueryAllDataMultipleW-linked", index);
    number = size;
    size = 0x50;
    Same("WmiQueryAllDataMultipleW-small", pWmiQueryAllDataMultipleW(blocks, 2, &size, buffer), 122);
    Check(size >= number - 16 && size <= number + 16, "WmiQueryAllDataMultipleW-needs", size);
    Same("WmiQueryAllDataMultipleW-none", pWmiQueryAllDataMultipleW(blocks, 0, &size, buffer), 87);
    size = sizeof(buffer);
    Same("WmiQueryAllDataMultipleA", pWmiQueryAllDataMultipleA(blocks, 2, &size, buffer), 0);
    names[0] = instanceNames.Names[0];
    names[1] = instanceNames.Names[1];
    size = sizeof(buffer);
    Same("WmiQuerySingleInstanceMultipleW", pWmiQuerySingleInstanceMultipleW(blocks, names, 2, &size, buffer), 0);
    index = ((ULONG *)buffer)[3];
    Check(index != 0, "WmiQuerySingleInstanceMultipleW-linked", index);
    if (index != 0) {
        const BYTE *second = buffer + index;
        Same("WmiQuerySingleInstanceMultipleW-first", *(const ULONG *)(buffer + ((ULONG *)buffer)[0x38 / 4]), 0);
        Same("WmiQuerySingleInstanceMultipleW-second", *(const ULONG *)(second + ((const ULONG *)second)[0x38 / 4]), 1);
    }
    Same("WmiCloseBlock", WmiCloseBlock(block), 0);
    Same("WmiOpenBlock-data-to-wait-for", WmiOpenBlock(&kDriverData, 0x00100013UL, &block), 0);
    Same("WmiCloseBlock-data-to-wait-for", WmiCloseBlock(block), 0);
    /* Windows XP opens a block for its data or its events: 87 for both at once */
    error = WmiOpenBlock(&kDriverData, 0x00000017UL, &block);
    Info("WmiOpenBlock-data-and-events", error);
    if (error == 0) WmiCloseBlock(block);
    Same("WmiOpenBlock-data-of-nobody", WmiOpenBlock(&kClass, 0x00000013UL, &block), 4200);
    Same("WmiOpenBlock-events-of-nobody", WmiOpenBlock(&kClass, 0x00100004UL, &block), 0);
    Same("WmiCloseBlock-events-of-nobody", WmiCloseBlock(block), 0);
    Same("WmiOpenBlock-no-guid", WmiOpenBlock(NULL, 0x00100004UL, &block), 87);
    Same("WmiCloseBlock-again", WmiCloseBlock(block), 6);

    /* the event: a thread waits for it, the driver writes it */
    error = WmiOpenBlock(&kDriverEvent, 0x00100004UL, &g_eventBlock);
    if (!Same("WmiOpenBlock-event", error, 0)) return;
    /* an event before anybody asks for it: it waits, and so does its handle */
    Same("WmiOpenBlock-event-nothing-waits", WaitForSingleObject(g_eventBlock, 0), 258);
    number = 0x4FF;
    AskDriver(IOCTL_XPTRACE_EVENT, &number, sizeof(number), NULL, 0);
    Same("WmiOpenBlock-event-handle", WaitForSingleObject(g_eventBlock, 20000), 0);
    ReceiveOnce(NULL);
    Same("WmiReceiveNotificationsW-at-once", g_receiveAnswer, 0);
    Check(g_notified == 1 && g_notifiedValue == 0x4FF, "WmiReceiveNotificationsW-earlier-event", (DWORD)g_notifiedValue);
    Same("WmiOpenBlock-event-none-left", WaitForSingleObject(g_eventBlock, 0), 258);
    g_notified = 0;

    /* a thread that waits for one */
    thread = CreateThread(NULL, 0, ReceiveOnce, NULL, 0, NULL);
    for (index = 0; index < 30 && g_notified == 0; index++) {
        Sleep(500);
        number = 0x500 + index;
        if (!AskDriver(IOCTL_XPTRACE_EVENT, &number, sizeof(number), NULL, 0)) Info("driver-event-error", GetLastError());
    }
    Same("WmiReceiveNotificationsW-returns", WaitForSingleObject(thread, 5000), 0);
    CloseHandle(thread);
    Same("WmiReceiveNotificationsW", g_receiveAnswer, 0);
    Check(g_notified >= 1 && g_notifiedValue >= 0x500, "WmiReceiveNotificationsW-event", (DWORD)g_notifiedValue);
    Info("WmiReceiveNotificationsW-events", (DWORD)g_notified);
    Same("WmiCloseBlock-event", WmiCloseBlock(g_eventBlock), 0);
}

/*===========================================================================
  kernel: processes, threads and images, from the kernel.
===========================================================================*/
static const TEST_GUID kEventLogger =  { 0x44608A51, 0x1851, 0x4456, { 0x98, 0xB2, 0xB3, 0x00, 0xE9, 0x31, 0xEE, 0x41 } };
static const TEST_GUID kProcessEvent = { 0x3D6FA8D0, 0xFE05, 0x11D0, { 0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C } };
static const TEST_GUID kThreadEvent =  { 0x3D6FA8D1, 0xFE05, 0x11D0, { 0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C } };
static const TEST_GUID kImageEvent =   { 0x2CB15D1D, 0x5FC1, 0x11D2, { 0xAB, 0xE1, 0x00, 0xA0, 0xC9, 0x11, 0xF5, 0x18 } };
#define KERNEL_SESSION          L"XPTRACE kernel events"
#define TYPE_START              1u
#define TYPE_END                2u
#define TYPE_LOAD               10u
#define EVENT_MODULE            L"mscms.dll"            /* one this program has no use for */
#define BURST_THREADS           4u
#define BURST_ROUNDS            40u

typedef struct { ULONG PageDirectory, ProcessId, ParentId, SessionId, ExitStatus; ULONG User[2]; BYTE Sid[1]; } PROCESS_DATA;
typedef struct {
    ULONG ProcessId, ThreadId, StackBase, StackLimit, UserStackBase, UserStackLimit, StartAddress, Win32StartAddress; BYTE WaitMode;
} THREAD_DATA;
typedef struct { ULONG ImageBase, ImageSize, ProcessId; WCHAR FileName[1]; } IMAGE_DATA;

/* What the test does and what it finds in the file. */
static struct {
    ULONG ChildId, ThreadId;
    ULONG volatile ChildStarts, ChildEnds, ThreadStarts, ThreadEnds, Modules;
    ULONG BurstStarts, BurstEnds, WrongLength;
    PROCESS_DATA Start, End;
    BYTE  StartSid[68], EndSid[68];
    char  StartName[17];
    THREAD_DATA Thread;
    ULONG ModuleBase, ModuleSize, ModuleBytes;
    BOOL  IsShown;                                      /* "/processes" */
} g_kernel;

/* The bytes of a process event's SID; its image name comes behind it. */
static ULONG SidBytes(const PROCESS_DATA *process) { return process->User[0] == 0 ? 0 : 8 + process->Sid[1] * 4u; }

static void TakeProcessEvent(const EVENT_ *event)
{
    const PROCESS_DATA *process = (const PROCESS_DATA *)event->MofData;
    ULONG sidBytes = SidBytes(process), index;
    const char *name = sidBytes != 0 ? (const char *)process->Sid + sidBytes : (const char *)&process->User[1];
    if (event->MofLength != (ULONG)(name + 16 - (const char *)process)) g_kernel.WrongLength++;
    if (g_kernel.IsShown) {
        Put("XPTRACE: INFO "); Put(event->Header.Type == TYPE_START ? "starts " : "ends ");
        PutNumber(process->ProcessId); Put(" of "); PutNumber(process->ParentId); Put(" ");
        for (index = 0; index < 16 && name[index] != 0; index++) { char one[2]; one[0] = name[index]; one[1] = 0; Put(one); }
        Put(" "); PutHex(process->ExitStatus); Put("\r\n");
        FlushLine();
    }
    if (process->ParentId == GetCurrentProcessId() && process->ProcessId != g_kernel.ChildId) {
        if (event->Header.Type == TYPE_START) g_kernel.BurstStarts++; else if (event->Header.Type == TYPE_END) g_kernel.BurstEnds++;
    }
    if (process->ProcessId != g_kernel.ChildId || sidBytes > sizeof(g_kernel.StartSid)) return;
    if (event->Header.Type == TYPE_START) {
        g_kernel.ChildStarts++;
        memcpy(&g_kernel.Start, process, sizeof(PROCESS_DATA));
        memcpy(g_kernel.StartSid, process->Sid, sidBytes);
        memcpy(g_kernel.StartName, name, 16);
    } else if (event->Header.Type == TYPE_END) {
        g_kernel.ChildEnds++;
        memcpy(&g_kernel.End, process, sizeof(PROCESS_DATA));
        memcpy(g_kernel.EndSid, process->Sid, sidBytes);
    }
}

static BOOL EndsWith(const WCHAR *text, const WCHAR *ending)
{
    ULONG length = Length(text), endingLength = Length(ending), index;
    if (length < endingLength) return FALSE;
    for (index = 0; index < endingLength; index++) if ((text[length - endingLength + index] | 0x20) != (ending[index] | 0x20)) return FALSE;
    return TRUE;
}

static void WINAPI TakeKernelEvent(EVENT_ *event)
{
    if (event->MofData == NULL) return;
    if (SameGuid(&event->Header.Guid, &kProcessEvent)) {
        TakeProcessEvent(event);
    } else if (SameGuid(&event->Header.Guid, &kThreadEvent)) {
        const THREAD_DATA *thread = (const THREAD_DATA *)event->MofData;
        if (thread->ProcessId != GetCurrentProcessId() || thread->ThreadId != g_kernel.ThreadId) return;
        if (event->Header.Type == TYPE_START) {
            g_kernel.ThreadStarts++;
            memcpy(&g_kernel.Thread, thread, sizeof(*thread));
            if (event->MofLength != 0x24) g_kernel.WrongLength++;
        } else if (event->Header.Type == TYPE_END) {
            g_kernel.ThreadEnds++;
            if (event->MofLength != 8) g_kernel.WrongLength++;
        }
    } else if (SameGuid(&event->Header.Guid, &kImageEvent) && event->Header.Type == TYPE_LOAD) {
        const IMAGE_DATA *image = (const IMAGE_DATA *)event->MofData;
        if (image->ProcessId != GetCurrentProcessId() || !EndsWith(image->FileName, EVENT_MODULE)) return;
        g_kernel.Modules++;
        g_kernel.ModuleBase = image->ImageBase;
        g_kernel.ModuleSize = image->ImageSize;
        g_kernel.ModuleBytes = event->MofLength - 12 - (Length(image->FileName) + 1) * sizeof(WCHAR);
    }
}

/* A session with the event logger's GUID and a file; the kernel needs nothing
   more to write its events there. */
static BOOL StartKernelSession(const WCHAR *logFile)
{
    static PROPERTIES_ properties;
    TRACE_HANDLE session = 0;
    StopSession(KERNEL_SESSION, &properties);
    PrepareProperties(&properties, logFile);
    properties.Guid = kEventLogger;
    properties.BufferSize = 64;
    properties.MinimumBuffers = 16;
    properties.MaximumBuffers = 64;
    properties.LogFileMode = MODE_SEQUENTIAL_;
    return Same("start-kernel-session", StartTraceW(&session, KERNEL_SESSION, &properties), 0);
}

/* This program once more, for a moment. */
static HANDLE StartShortProcess(const WCHAR *argument, DWORD *processId)
{
    WCHAR commandLine[PATH_CHARACTERS + 32];
    STARTUPINFOW_ startup;
    PROCESS_INFORMATION_ process;
    commandLine[0] = '"';
    commandLine[1 + GetModuleFileNameW(NULL, commandLine + 1, PATH_CHARACTERS)] = 0;
    Append(commandLine, argument);
    Clear(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    if (!CreateProcessW(NULL, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) return NULL;
    CloseHandle(process.hThread);
    *processId = process.dwProcessId;
    return process.hProcess;
}

typedef struct { ULONG Base, Limit; } OWN_STACK;
static DWORD WINAPI TellStack(PVOID parameter)          /* the thread's own TEB, right at its start */
{
    OWN_STACK *stack = (OWN_STACK *)parameter;
    __asm__ __volatile__("movl %%fs:4, %0" : "=r"(stack->Base));
    __asm__ __volatile__("movl %%fs:8, %0" : "=r"(stack->Limit));
    return 0;
}

/* Many at once: each round a process and a thread that end at once. */
static LONG volatile g_burstProcesses;
static DWORD WINAPI Nothing(PVOID parameter) { (void)parameter; return 0; }
static DWORD WINAPI BurstThread(PVOID parameter)
{
    ULONG round;
    (void)parameter;
    for (round = 0; round < BURST_ROUNDS; round++) {
        DWORD id;
        HANDLE process = StartShortProcess(L"\" /nothing", &id), thread = CreateThread(NULL, 0, Nothing, NULL, 0, &id);
        if (process != NULL) {
            InterlockedIncrement(&g_burstProcesses);
            WaitForSingleObject(process, INFINITE_);
            CloseHandle(process);
        }
        WaitForSingleObject(thread, INFINITE_);
        CloseHandle(thread);
    }
    return 0;
}

static void TestKernelEvents(void)
{
    static PROPERTIES_ properties;
    static WCHAR log[PATH_CHARACTERS];
    static ULONG user[64];                              /* TOKEN_USER and the SID */
    HANDLE process, thread, token = NULL, burst[BURST_THREADS];
    OWN_STACK stack = { 0, 0 };
    ULONG index, sidBytes;
    DWORD bytes = 0, session = 0;
    HMODULE module;
    const BYTE *sid, *header;
    BOOL isOwn;

    Clear(&g_kernel, sizeof(g_kernel));
    TemporaryFile(log, L"XPTRACE6.ETL");
    if (!StartKernelSession(log)) return;
    process = StartShortProcess(L"\" /wait", &g_kernel.ChildId);
    if (!Worked(process != NULL, "kernel-a-process")) return;
    ProcessIdToSessionId(g_kernel.ChildId, &session);
    TerminateProcess(process, 0x4711);
    WaitForSingleObject(process, INFINITE_);
    thread = CreateThread(NULL, 0, TellStack, &stack, 0, &g_kernel.ThreadId);
    WaitForSingleObject(thread, INFINITE_);
    module = LoadLibraryW(EVENT_MODULE);
    for (index = 0; index < BURST_THREADS; index++) burst[index] = CreateThread(NULL, 0, BurstThread, NULL, 0, NULL);
    for (index = 0; index < BURST_THREADS; index++) { WaitForSingleObject(burst[index], INFINITE_); CloseHandle(burst[index]); }
    CloseHandle(thread);                                /* held till now: no other gets their numbers */
    CloseHandle(process);
    Same("stop-kernel-session", StopSession(KERNEL_SESSION, &properties), 0);
    Same("kernel-events-lost", properties.EventsLost, 0);
    Same("kernel-read-file", ReadLog(log, 0, TakeKernelEvent, NULL, NULL, NULL, NULL), 0);
    DeleteFileW(log);

    Same("kernel-process-starts", g_kernel.ChildStarts, 1);
    Same("kernel-process-ends", g_kernel.ChildEnds, 1);
    Check(g_kernel.Start.PageDirectory != 0 && g_kernel.Start.PageDirectory == g_kernel.End.PageDirectory, "kernel-process-page-directory",
          g_kernel.Start.PageDirectory);
    Same("kernel-process-parent", g_kernel.Start.ParentId, GetCurrentProcessId());
    Same("kernel-process-session", g_kernel.Start.SessionId, session);
    Same("kernel-process-status-at-its-start", g_kernel.Start.ExitStatus, 0);
    Same("kernel-process-status-at-its-end", g_kernel.End.ExitStatus, 0x4711);
    if (OpenProcessToken(GetCurrentProcess(), 8 /* TOKEN_QUERY */, &token) && GetTokenInformation(token, 1, user, sizeof(user), &bytes)) {
        sid = *(const BYTE *const *)user;
        sidBytes = 8 + sid[1] * 4u;
        isOwn = SidBytes(&g_kernel.Start) == sidBytes && SidBytes(&g_kernel.End) == sidBytes;
        for (index = 0; isOwn && index < sidBytes; index++) isOwn = g_kernel.StartSid[index] == sid[index] && g_kernel.EndSid[index] == sid[index];
        Check(isOwn, "kernel-process-user", sidBytes);
        CloseHandle(token);
    }
    Check((g_kernel.StartName[0] | 0x20) == 'x' && (g_kernel.StartName[1] | 0x20) == 'p', "kernel-process-name", (BYTE)g_kernel.StartName[0]);

    Same("kernel-thread-starts", g_kernel.ThreadStarts, 1);
    Same("kernel-thread-ends", g_kernel.ThreadEnds, 1);
    Same("kernel-thread-user-stack-base", g_kernel.Thread.UserStackBase, stack.Base);
    Check(g_kernel.Thread.UserStackLimit >= stack.Limit && g_kernel.Thread.UserStackLimit < stack.Base, "kernel-thread-user-stack-limit",
          g_kernel.Thread.UserStackLimit);
    Check(g_kernel.Thread.StackLimit > 0x80000000UL && g_kernel.Thread.StackBase > g_kernel.Thread.StackLimit &&
          g_kernel.Thread.StackBase - g_kernel.Thread.StackLimit <= 0x10000, "kernel-thread-kernel-stack", g_kernel.Thread.StackBase - g_kernel.Thread.StackLimit);
    Same("kernel-thread-win32-start", g_kernel.Thread.Win32StartAddress, (ULONG)(ULONG_PTR)TellStack);
    Check(g_kernel.Thread.StartAddress != 0, "kernel-thread-start", g_kernel.Thread.StartAddress);
    Same("kernel-thread-wait-mode", g_kernel.Thread.WaitMode, 0xFF);

    header = (const BYTE *)module;
    Same("kernel-module-loaded", g_kernel.Modules, 1);
    Same("kernel-module-base", g_kernel.ModuleBase, (ULONG)(ULONG_PTR)module);
    if (module != NULL) Same("kernel-module-size", g_kernel.ModuleSize, *(const ULONG *)(header + *(const ULONG *)(header + 0x3C) + 0x50));
    Same("kernel-module-name-ends-it", g_kernel.ModuleBytes, 0);

    Same("kernel-many-processes", (DWORD)g_burstProcesses, BURST_THREADS * BURST_ROUNDS);
    Same("kernel-many-starts", g_kernel.BurstStarts, BURST_THREADS * BURST_ROUNDS);
    Same("kernel-many-ends", g_kernel.BurstEnds, BURST_THREADS * BURST_ROUNDS);
    Same("kernel-events-of-another-length", g_kernel.WrongLength, 0);
}

/* "/processes SECONDS" */
static void ShowProcesses(void)
{
    static PROPERTIES_ properties;
    static WCHAR log[PATH_CHARACTERS];
    const WCHAR *line = GetCommandLineW();
    ULONG seconds = 0, at;
    for (at = Length(line); at > 0 && line[at - 1] >= '0' && line[at - 1] <= '9'; at--) ;
    for (; line[at] != 0; at++) seconds = seconds * 10 + (line[at] - '0');
    Clear(&g_kernel, sizeof(g_kernel));
    g_kernel.IsShown = TRUE;
    TemporaryFile(log, L"XPTRACE7.ETL");
    if (!StartKernelSession(log)) return;
    Info("listens-for-seconds", seconds);
    Sleep(seconds * 1000);
    StopSession(KERNEL_SESSION, &properties);
    ReadLog(log, 0, TakeKernelEvent, NULL, NULL, NULL, NULL);
    DeleteFileW(log);
}

/*===========================================================================
  beginning: what StartTrace begins, and what the others need of a session.
===========================================================================*/
#define ERROR_INVALID_HANDLE_       6u
#define ERROR_BAD_LENGTH_           24u
#define ERROR_INVALID_PARAMETER_    87u
#define ERROR_INVALID_NAME_         123u
#define ERROR_BAD_PATHNAME_         161u
#define ERROR_ALREADY_EXISTS_       183u
#define ERROR_SESSION_NOT_FOUND_    4201u                   /* ERROR_WMI_INSTANCE_NOT_FOUND */

static const TEST_GUID kSystemTrace = { 0x9E814AAD, 0x3204, 0x11D2, { 0x9A, 0x82, 0x00, 0x60, 0x08, 0xA8, 0x69, 0x39 } };
static const WCHAR kBeginning[] = L"XPTRACE beginning";

static const struct { const char *Check; const WCHAR *Name, *File; ULONG Mode, Megabytes; BOOL HasKernelsGuid; ULONG Answer; } kRules[] = {
    { "a-file",                      kBeginning, L"XPTRACE6.ETL",    MODE_SEQUENTIAL_,                     0, FALSE, 0 },
    { "a-file-without-a-mode",       kBeginning, L"XPTRACE6.ETL",    0,                                    0, FALSE, 0 },
    { "a-circle",                    kBeginning, L"XPTRACE6.ETL",    MODE_CIRCULAR_,                       1, FALSE, 0 },
    { "real-time",                   kBeginning, NULL,               MODE_REAL_TIME_,                      0, FALSE, 0 },
    { "real-time-and-a-file",        kBeginning, L"XPTRACE6.ETL",    MODE_REAL_TIME_ | MODE_SEQUENTIAL_,   0, FALSE, 0 },
    { "neither",                     kBeginning, NULL,               0,                                    0, FALSE, ERROR_BAD_PATHNAME_ },
    { "an-empty-file-name",          kBeginning, L"",                MODE_SEQUENTIAL_,                     0, FALSE, ERROR_BAD_PATHNAME_ },
    { "an-empty-name",               L"",        L"XPTRACE6.ETL",    MODE_SEQUENTIAL_,                     0, FALSE, ERROR_INVALID_NAME_ },
    { "real-time-and-private",       kBeginning, L"XPTRACE6.ETL",    MODE_REAL_TIME_ | MODE_PRIVATE_,      0, FALSE, ERROR_INVALID_PARAMETER_ },
    { "append-and-a-circle",         kBeginning, L"XPTRACE6.ETL",    MODE_APPEND_ | MODE_CIRCULAR_,        1, FALSE, ERROR_INVALID_PARAMETER_ },
    { "append-and-real-time",        kBeginning, L"XPTRACE6.ETL",    MODE_APPEND_ | MODE_REAL_TIME_,       0, FALSE, ERROR_INVALID_PARAMETER_ },
    { "preallocate",                 kBeginning, L"XPTRACE6.ETL",    MODE_PREALLOCATE_ | MODE_SEQUENTIAL_, 1, FALSE, 0 },
    { "preallocate-without-a-size",  kBeginning, L"XPTRACE6.ETL",    MODE_PREALLOCATE_,                    0, FALSE, ERROR_INVALID_PARAMETER_ },
    { "preallocate-several-files",   kBeginning, L"XPTRACE6-%d.ETL", MODE_PREALLOCATE_ | MODE_NEW_FILES_,  1, FALSE, ERROR_INVALID_PARAMETER_ },
    { "relog-not-private",           kBeginning, L"XPTRACE6.ETL",    MODE_RELOG_,                          0, FALSE, ERROR_INVALID_PARAMETER_ },
    { "several-files",               kBeginning, L"XPTRACE6-%d.ETL", MODE_NEW_FILES_,                      1, FALSE, 0 },
    { "several-without-a-size",      kBeginning, L"XPTRACE6-%d.ETL", MODE_NEW_FILES_,                      0, FALSE, ERROR_INVALID_PARAMETER_ },
    { "several-in-a-circle",         kBeginning, L"XPTRACE6-%d.ETL", MODE_NEW_FILES_ | MODE_CIRCULAR_,     1, FALSE, ERROR_INVALID_PARAMETER_ },
    { "several-without-a-number",    kBeginning, L"XPTRACE6.ETL",    MODE_NEW_FILES_,                      1, FALSE, ERROR_INVALID_PARAMETER_ },
    { "the-kernels-guid-alone",      kBeginning, L"XPTRACE6.ETL",    MODE_SEQUENTIAL_,                     0, TRUE,  ERROR_INVALID_PARAMETER_ },
};

static const WCHAR *FileOf(const PROPERTIES_ *properties) { return (const WCHAR *)((const BYTE *)properties + properties->LogFileNameOffset); }

static ULONG QuerySession(const WCHAR *name, PROPERTIES_ *properties)
{
    PrepareProperties(properties, NULL);
    return ControlTraceW(0, name, properties, CONTROL_QUERY_);
}

static void DeleteTemporary(const WCHAR *name)
{
    WCHAR path[PATH_CHARACTERS];
    TemporaryFile(path, name);
    DeleteFileW(path);
}

static void TestRules(void)
{
    static PROPERTIES_ properties;
    WCHAR path[PATH_CHARACTERS];
    TRACE_HANDLE session;
    ULONG index;
    for (index = 0; index < sizeof(kRules) / sizeof(kRules[0]); index++) {
        StopSession(kBeginning, &properties);
        path[0] = 0;
        if (kRules[index].File != NULL && kRules[index].File[0] != 0) TemporaryFile(path, kRules[index].File);
        PrepareProperties(&properties, path);
        if (kRules[index].File == NULL) properties.LogFileNameOffset = 0;
        if (kRules[index].HasKernelsGuid) properties.Guid = kSystemTrace;
        properties.LogFileMode = kRules[index].Mode;
        properties.MaximumFileSize = kRules[index].Megabytes;
        Same(kRules[index].Check, StartTraceW(&session, kRules[index].Name, &properties), kRules[index].Answer);
        StopSession(kBeginning, &properties);
        DeleteTemporary(L"XPTRACE6.ETL");
        DeleteTemporary(L"XPTRACE6-1.ETL");
    }
    PrepareProperties(&properties, L"XPTRACE6.ETL");
    Same("no-place-for-the-handle", StartTraceW(NULL, kBeginning, &properties), ERROR_INVALID_PARAMETER_);
    Same("no-properties", StartTraceW(&session, kBeginning, NULL), ERROR_INVALID_PARAMETER_);
    Same("no-name", StartTraceW(&session, NULL, &properties), ERROR_INVALID_NAME_);
    properties.LogFileNameOffset = 8;
    Same("a-file-name-in-the-numbers", StartTraceW(&session, kBeginning, &properties), ERROR_INVALID_PARAMETER_);
    PrepareProperties(&properties, L"XPTRACE6.ETL");
    properties.WnodeBufferSize = properties.LogFileNameOffset = properties.LoggerNameOffset + 8;
    Same("too-short-for-the-names", StartTraceW(&session, kBeginning, &properties), ERROR_BAD_LENGTH_);
}

/* A session named without a folder, and what asks for it by its name or its handle alone. */
static void TestOneOfItsName(void)
{
    static PROPERTIES_ properties;
    static const char kNameInAnsi[] = "XPTRACE beginning", kFileInAnsi[] = "XPTRACE7.ETL";
    WCHAR path[PATH_CHARACTERS];
    TRACE_HANDLE session = 0, second;
    ULONG index;
    TemporaryFile(path, L"");
    SetCurrentDirectoryW(path);
    GetFullPathNameW(L"XPTRACE7.ETL", PATH_CHARACTERS, path, NULL);
    PrepareProperties(&properties, L"XPTRACE7.ETL");
    properties.LogFileMode = MODE_SEQUENTIAL_;
    if (!Same("begun", StartTraceW(&session, kBeginning, &properties), 0)) return;
    Check(SameText(FileOf(&properties), path), "its-file-has-the-whole-path", 0);
    Check(SameText((const WCHAR *)properties.Names, kBeginning), "its-name-is-there-too", 0);
    Same("found-by-its-name", QuerySession(kBeginning, &properties), 0);
    Check(SameText(FileOf(&properties), path), "the-system-has-the-whole-path", 0);
    PrepareProperties(&properties, L"XPTRACE8.ETL");
    Same("the-name-is-taken", StartTraceW(&second, kBeginning, &properties), ERROR_ALREADY_EXISTS_);
    PrepareProperties(&properties, NULL);
    for (index = 0; index < sizeof(kFileInAnsi); index++) ((char *)&properties)[properties.LogFileNameOffset + index] = kFileInAnsi[index];
    Same("taken-for-ansi-too", StartTraceA(&second, kNameInAnsi, &properties), ERROR_ALREADY_EXISTS_);
    PrepareProperties(&properties, NULL);
    properties.LogFileNameOffset = 0;
    properties.FlushTimer = 7;
    Same("changed-by-its-handle", ControlTraceW(session, NULL, &properties, CONTROL_UPDATE_), 0);
    Same("found-again", QuerySession(kBeginning, &properties), 0);
    Same("the-change", properties.FlushTimer, 7);
    /* everything as it has come, with one number changed */
    properties.Flags = TRACED_GUID_;
    properties.LogFileNameOffset = 0;
    properties.FlushTimer = 8;
    Same("given-back-with-a-change", ControlTraceW(0, kBeginning, &properties, CONTROL_UPDATE_), 0);
    Same("found-once-more", QuerySession(kBeginning, &properties), 0);
    Same("that-change", properties.FlushTimer, 8);
    Same("no-handle-at-all", ControlTraceW(0x0212F5C0, NULL, &properties, CONTROL_QUERY_), ERROR_INVALID_HANDLE_);
    g_enabled = 0;
    Same("the-provider-switched-on", EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kProvider, session), 0);
    for (index = 0; index < 100 && g_enabled == 0; index++) Sleep(50);
    Same("it-is-told", (DWORD)g_enabled, 1);
    Same("no-session-to-switch-on-for", EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kProvider, 0), ERROR_INVALID_HANDLE_);
    Same("no-handle-to-switch-on-for", EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kProvider, 0x0212F5C0), ERROR_INVALID_HANDLE_);
    Same("stopped", StopSession(kBeginning, &properties), 0);
    Info("switched-on-for-one-that-has-ended", EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kProvider, session));
    Sleep(500);
    Same("the-provider-is-not-told", (DWORD)g_enabled, 1);
    Check(DeleteFileW(path), "its-file-is-there", GetLastError());
    /* the same in ANSI */
    PrepareProperties(&properties, NULL);
    for (index = 0; index < sizeof(kFileInAnsi); index++) ((char *)&properties)[properties.LogFileNameOffset + index] = kFileInAnsi[index];
    properties.LogFileMode = MODE_SEQUENTIAL_;
    if (Same("begun-in-ansi", StartTraceA(&session, kNameInAnsi, &properties), 0)) {
        const char *file = (const char *)&properties + properties.LogFileNameOffset;
        for (index = 0; path[index] != 0 && (WCHAR)(UCHAR)file[index] == path[index]; index++) ;
        Check(path[index] == 0 && file[index] == 0, "the-whole-path-in-ansi", index);
        Same("stopped-in-ansi", StopSession(kBeginning, &properties), 0);
    }
    DeleteFileW(path);
}

/* UpdateTrace: a session goes on in another file, named without a folder like the first. */
static void TestAnotherFile(void)
{
    static const WCHAR *const kFiles[3] = { L"XPTRACE7.ETL", L"XPTRACE8.ETL", L"XPTRACE9.ETL" };
    static PROPERTIES_ properties;
    static WCHAR paths[3][PATH_CHARACTERS], longName[1500];
    TRACE_HANDLE session = 0;
    ULONG index;
    TemporaryFile(paths[0], L"");
    SetCurrentDirectoryW(paths[0]);
    for (index = 0; index < 3; index++) GetFullPathNameW(kFiles[index], PATH_CHARACTERS, paths[index], NULL);
    PrepareProperties(&properties, kFiles[0]);
    properties.LogFileMode = MODE_SEQUENTIAL_;
    if (!Same("one-for-three-files", StartTraceW(&session, kBeginning, &properties), 0)) return;
    PrepareProperties(&properties, kFiles[1]);
    properties.LogFileMode = MODE_SEQUENTIAL_;
    Same("another-file", ControlTraceW(session, NULL, &properties, CONTROL_UPDATE_), 0);
    Check(SameText(FileOf(&properties), paths[1]), "with-its-whole-path", 0);
    Check(SameText((const WCHAR *)properties.Names, kBeginning), "with-the-sessions-name", 0);
    Same("asked-again", QuerySession(kBeginning, &properties), 0);
    Check(SameText(FileOf(&properties), paths[1]), "it-writes-the-other-file", 0);
    /* the file's name directly behind the numbers, the session's behind it */
    PrepareProperties(&properties, NULL);
    properties.LogFileMode = MODE_SEQUENTIAL_;
    properties.LogFileNameOffset = properties.LoggerNameOffset;
    properties.LoggerNameOffset += 0x200;
    Append((WCHAR *)FileOf(&properties), kFiles[2]);
    Same("one-more-file", ControlTraceW(0, kBeginning, &properties, CONTROL_UPDATE_), 0);
    Same("asked-once-more", QuerySession(kBeginning, &properties), 0);
    Check(SameText(FileOf(&properties), paths[2]), "it-writes-that-one", 0);
    PrepareProperties(&properties, kFiles[0]);
    properties.Flags = 0;
    Same("without-the-flag", ControlTraceW(0, kBeginning, &properties, CONTROL_UPDATE_), ERROR_INVALID_PARAMETER_);
    for (index = 0; index < sizeof(longName) / sizeof(longName[0]) - 1; index++) longName[index] = 'n';
    Same("a-name-that-is-too-long", QuerySession(longName, &properties), ERROR_SESSION_NOT_FOUND_);
    Same("it-ends", StopSession(kBeginning, &properties), 0);
    for (index = 0; index < 3; index++) Check(DeleteFileW(paths[index]), "each-file-is-there", index);
}

/* "NT Kernel Logger" is enough. */
static void TestKernelsName(void)
{
    static const WCHAR kKernelLogger[] = L"NT Kernel Logger";
    static PROPERTIES_ properties;
    TRACE_HANDLE session;
    ULONG error = QuerySession(kKernelLogger, &properties);
    if (error == 0) { Info("the-kernels-session-runs-already", 0); return; }
    PrepareProperties(&properties, NULL);
    properties.LogFileNameOffset = 0;
    properties.LogFileMode = MODE_REAL_TIME_;
    properties.EnableFlags = 1;                             /* EVENT_TRACE_FLAG_PROCESS */
    if (!Same("the-kernels-session", StartTraceW(&session, kKernelLogger, &properties), 0)) return;
    Check(SameGuid(&properties.Guid, &kSystemTrace), "has-its-guid", 0);
    PrepareProperties(&properties, NULL);
    properties.Guid = kSystemTrace;
    Same("asked-for-by-another-name", ControlTraceW(0, kBeginning, &properties, CONTROL_QUERY_), ERROR_INVALID_PARAMETER_);
    PrepareProperties(&properties, NULL);
    properties.LogFileNameOffset = 0;
    properties.LogFileMode = MODE_REAL_TIME_;
    Same("once-more", StartTraceW(&session, kKernelLogger, &properties), ERROR_ALREADY_EXISTS_);
    Same("the-kernels-session-stopped", StopSession(kKernelLogger, &properties), 0);
}

/* A session with several files of a megabyte each. Windows XP SP3 makes them, but its own
   ProcessTrace reads none that is full: its kernel leaves the number of buffers in their
   headers at 0, and in the first buffer's header of each but the first file what stood in
   the memory before. On Windows 2000 they are complete, and every event is in them.
   The thread that writes stays on one processor: every processor fills a buffer of its own,
   and one that a moving thread left half full is written later, into a later file. */
#define PIECE_BYTES         4000u
#define PIECES              900u
#define PIECES_AT_ONCE      30u
#define FILES_AT_MOST       9u
static struct { ULONG Next; LONG volatile OutOfOrder; } g_pieces;

static void WINAPI TakePiece(EVENT_ *event)
{
    if (!SameGuid(&event->Header.Guid, &kClass) || event->MofLength < sizeof(ULONG)) return;
    if (*(const ULONG *)event->MofData != g_pieces.Next) g_pieces.OutOfOrder++;
    g_pieces.Next = *(const ULONG *)event->MofData + 1;
}

static void SeveralFilesName(WCHAR *name, ULONG number)
{
    WCHAR digit[2] = { (WCHAR)('0' + number), 0 };
    TemporaryFile(name, L"XPTRACE9-0");
    Append(name, digit);
    Append(name, L".ETL");
}

static ULONG SizeOf(const WCHAR *path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ_, 3, NULL, OPEN_EXISTING_, 0, NULL);
    ULONG size;
    if (file == INVALID_HANDLE_VALUE_) return 0;
    size = GetFileSize(file, NULL);
    CloseHandle(file);
    return size;
}

static void TestSeveralFiles(void)
{
    static PROPERTIES_ properties;
    static struct { EVENT_HEADER_ Header; ULONG Number; BYTE Rest[PIECE_BYTES]; } piece;
    static LOGFILE_ description;
    WCHAR path[PATH_CHARACTERS];
    TRACE_HANDLE session;
    ULONG number, files, failures = 0, lost;
    ULONG_PTR processorsBefore;
    BOOL canBeRead = (GetVersion() & 0xFFFF) != 0x0105;     /* not Windows XP */
    for (number = 1; number <= FILES_AT_MOST; number++) { SeveralFilesName(path, number); DeleteFileW(path); }
    TemporaryFile(path, L"XPTRACE9-%02d.ETL");
    PrepareProperties(&properties, path);
    properties.BufferSize = 64;
    properties.MinimumBuffers = properties.MaximumBuffers = 20;
    properties.LogFileMode = MODE_NEW_FILES_;
    properties.MaximumFileSize = 1;
    if (!Same("several-files", StartTraceW(&session, kBeginning, &properties), 0)) return;
    Check(SameText(FileOf(&properties), path), "what-they-are-called", 0);
    Same("the-first-one", QuerySession(kBeginning, &properties), 0);
    SeveralFilesName(path, 1);
    Check(SameText(FileOf(&properties), path), "has-its-name", 0);
    g_enabled = 0;
    Same("switched-on-for-them", EnableTrace(TRUE, ENABLE_FLAGS, ENABLE_LEVEL, &kProvider, session), 0);
    for (number = 0; number < 100 && g_enabled == 0; number++) Sleep(50);
    processorsBefore = SetThreadAffinityMask(GetCurrentThread(), 1);
    for (number = 0; number < PIECES; number++) {
        Clear(&piece.Header, sizeof(piece.Header));
        piece.Header.Size = sizeof(piece);
        piece.Header.Guid = kClass;
        piece.Header.UserTime = TRACED_GUID_;
        piece.Number = number;
        if (TraceEvent(session, &piece.Header) != 0) failures++;
        if (number % PIECES_AT_ONCE == PIECES_AT_ONCE - 1) Sleep(60);
    }
    if (processorsBefore != 0) SetThreadAffinityMask(GetCurrentThread(), processorsBefore);
    Same("written", failures, 0);
    Sleep(1000);
    Same("found", QuerySession(kBeginning, &properties), 0);
    lost = properties.EventsLost;
    for (files = 0; files < FILES_AT_MOST; files++) { SeveralFilesName(path, files + 1); if (SizeOf(path) == 0) break; }
    Check(files >= 2, "there-are-several", files);
    SeveralFilesName(path, files);
    Check(SameText(FileOf(&properties), path), "it-writes-the-last-one", 0);
    Same("they-end", StopSession(kBeginning, &properties), 0);
    Same("nothing-is-lost", lost, 0);
    g_pieces.Next = 0;
    g_pieces.OutOfOrder = 0;
    for (number = 1; number <= files; number++) {
        ULONG size;
        SeveralFilesName(path, number);
        size = SizeOf(path);
        if (number < files) Check(size >= 0x100000 - 0x10000 && size < 0x300000, "it-is-full", size); else Info("the-last-one", size);
        if (canBeRead) {
            Same("one-of-them-is-read", ReadLog(path, 0, TakePiece, NULL, NULL, NULL, &description), 0);
            Check(description.LogfileHeader.EndTime != 0, "it-is-complete", number);
            Same("its-buffers", description.LogfileHeader.BuffersWritten * description.LogfileHeader.BufferSize, size);
            Same("its-size-at-most", description.LogfileHeader.MaximumFileSize, 1);
        }
        DeleteFileW(path);
    }
    if (canBeRead) {
        Same("every-event-in-them", g_pieces.Next, PIECES);
        Same("in-order", (DWORD)g_pieces.OutOfOrder, 0);
    }
}

static void TestBeginning(void)
{
    TRACE_HANDLE registration = 0;
    TestRules();
    if (Same("a-provider", RegisterTraceGuidsW(ProviderControl, NULL, &kProvider, 2, g_classes, NULL, NULL, &registration), 0)) {
        TestOneOfItsName();
        TestAnotherFile();
        TestSeveralFiles();
        Same("the-provider-taken-back", UnregisterTraceGuids(registration), 0);
    }
    TestKernelsName();
}

/*===========================================================================
  Windows XP's names, and the program.
===========================================================================*/
static BOOL FindRoutines(void)
{
    HMODULE advapi32 = GetModuleHandleW(L"advapi32.dll"), ntdll = GetModuleHandleW(L"ntdll.dll");
    static const struct { FARPROC *Routine; const char *Name; } kRoutines[] = {
        { (FARPROC *)&pTraceMessage, "TraceMessage" }, { (FARPROC *)&pTraceMessageVa, "TraceMessageVa" },
        { (FARPROC *)&pFlushTraceW, "FlushTraceW" }, { (FARPROC *)&pWmiGetFirstTraceOffset, "WmiGetFirstTraceOffset" },
        { (FARPROC *)&pWmiGetTraceHeader, "WmiGetTraceHeader" }, { (FARPROC *)&pWmiParseTraceEvent, "WmiParseTraceEvent" },
        { (FARPROC *)&pWmiOpenTraceWithCursor, "WmiOpenTraceWithCursor" }, { (FARPROC *)&pWmiGetNextEvent, "WmiGetNextEvent" },
        { (FARPROC *)&pWmiConvertTimestamp, "WmiConvertTimestamp" }, { (FARPROC *)&pWmiCloseTraceWithCursor, "WmiCloseTraceWithCursor" },
        { (FARPROC *)&pWmiQueryAllDataMultipleW, "WmiQueryAllDataMultipleW" }, { (FARPROC *)&pWmiQueryAllDataMultipleA, "WmiQueryAllDataMultipleA" },
        { (FARPROC *)&pWmiQuerySingleInstanceMultipleW, "WmiQuerySingleInstanceMultipleW" },
        { (FARPROC *)&pWmiReceiveNotificationsW, "WmiReceiveNotificationsW" }
    };
    ULONG index;
    BOOL all = TRUE;
    pNtTraceEvent = (PFN_NtTraceEvent)GetProcAddress(ntdll, "NtTraceEvent");
    Check(pNtTraceEvent != NULL, "ntdll-NtTraceEvent", 0);
    for (index = 0; index < sizeof(kRoutines) / sizeof(kRoutines[0]); index++) {
        *kRoutines[index].Routine = GetProcAddress(advapi32, kRoutines[index].Name);
        if (!Check(*kRoutines[index].Routine != NULL, kRoutines[index].Name, 0)) all = FALSE;
    }
    return all;
}

static BOOL g_partsAreNamed;
static BOOL IsWanted(const WCHAR *part) { return !g_partsAreNamed || HasSwitch(part); }

void __stdcall start(void)
{
    if (HasSwitch(L"/consumer")) {                      /* the live part's second consumer */
        ConsumeLive(NULL);
        ExitProcess(ConsumerAnswer(g_live.Answer, (ULONG)g_live.Messages, (ULONG)g_live.Classics, (ULONG)g_live.Instances));
    }
    if (HasSwitch(L"/nothing")) ExitProcess(0);         /* processes the kernel tells of */
    if (HasSwitch(L"/wait")) { Sleep(60000); ExitProcess(0); }
    g_partsAreNamed = HasSwitch(L"/events") || HasSwitch(L"/reader") || HasSwitch(L"/beginning") || HasSwitch(L"/live") || HasSwitch(L"/stress") ||
                      HasSwitch(L"/driver") || HasSwitch(L"/wmi") || HasSwitch(L"/kernel") || HasSwitch(L"/processes");
    if (FindRoutines()) {
        if (IsWanted(L"/events") || IsWanted(L"/reader")) TestEvents();     /* its file is the reader's */
        if (IsWanted(L"/reader")) TestReader();
        if (IsWanted(L"/beginning")) TestBeginning();
        if (IsWanted(L"/live")) TestLive();
        if (IsWanted(L"/stress")) { TemporaryFile(g_firstLog, L"XPTRACE4.ETL"); TestStress(); DeleteFileW(g_firstLog); }
        if (IsWanted(L"/kernel")) TestKernelEvents();
        if (HasSwitch(L"/processes")) ShowProcesses();
        if (IsWanted(L"/driver") || IsWanted(L"/wmi")) {
            if (StartDriver()) {
                TemporaryFile(g_firstLog, L"XPTRACE5.ETL");
                if (IsWanted(L"/driver")) { TestDriverTracing(); DeleteFileW(g_firstLog); }
                if (IsWanted(L"/wmi")) { TestWmi(); TestDeviceName(); }
            }
            StopDriver();
        }
        TemporaryFile(g_firstLog, L"XPTRACE1.ETL");
        /* The rest of the reader comes last of all: after WmiCloseTraceWithCursor
           Windows XP brings this process no notification any more. */
        if (IsWanted(L"/reader")) {
            TestBuffersAndCursor(g_eventsInFirstLog);
            TestTwoFilesAndClock();                     /* writes the first log anew */
        }
        DeleteFileW(g_firstLog);
        DeleteFileW(g_secondLog);
    }
    Put("XPTRACE: RESULT pass="); PutNumber((DWORD)g_passed);
    Put(" fail="); PutNumber((DWORD)g_failed); Put("\r\n");
    FlushLine();
    ExitProcess((UINT)g_failed);
}
