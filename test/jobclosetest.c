/*===========================================================================
  jobclosetest.c -- JOBCLOSE.EXE: on-target test of Windows XP's
                    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, on Windows 2000 +
                    ExWrapper (ExKernel's SetInformationJobObject /
                    QueryInformationJobObject and the ExSvcHost service) and
                    on Windows XP SP3 (its own kernel). Both must give the
                    same answers.

  Chromium's sandbox (Steam's web helper) puts every sandboxed process in a
  job whose extended limits include the flag; Windows 2000's kernel refuses
  it. The checks, one "JOBCLOSE: PASS|FAIL <check> ..." line each (console
  and COM1), "JOBCLOSE: INFO ..." lines that only record, and
  "JOBCLOSE: RESULT pass=<n> fail=<m>" at the end (the exit code is the
  number of failures):

    set-flag              extended limits with the flag: accepted;
    query-extended        the extended limits report exactly the flag;
    query-basic           the basic limits report it too (XP returns the
                          job's whole LimitFlags for both classes);
    basic-set-keeps       a basic-limit set (ACTIVE_PROCESS) keeps it;
    extended-set-clears   an extended set without it clears it;
    basic-refuses-flag    the flag in the basic class: ERROR_INVALID_PARAMETER;
    invalid-flag          0x4000 with it: ERROR_INVALID_PARAMETER, and the job
                          is still not marked (the call changed nothing);
    invalid-flag-keeps    the same on a marked job: still marked;
    wrong-object          an event handle: ERROR_INVALID_HANDLE;
    closed-handle         a handle value already closed: ERROR_INVALID_HANDLE;
    no-set-access         a job handle with JOB_OBJECT_QUERY only:
                          ERROR_ACCESS_DENIED;
    kill-on-close         a member, and the process it started, end with exit
                          code 0 when the job's only handle is closed;
    other-handle-keeps    with a second handle open the member runs on; when
                          that one is closed too, it ends (exit code 0);
    no-flag-survives      without the flag the member runs on after the job's
                          last handle is closed;
    owner-ends            the process holding the job's only handle is ended
                          (TerminateProcess, as a crash would end it): the
                          member ends, exit code 0;
    own-job-query         a member asks about its own job (a NULL handle):
                          the flag is reported.

  The test starts copies of itself: "/member" waits for ever (with "/child"
  it first starts another member and writes that one's process id to its
  standard output), "/owner <event>" sets up a job and a member as the
  program under test would and ends itself when the event is set, and
  "/ownjob" queries its own job and exits with the LimitFlags it read.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Windows definitions.
---------------------------------------------------------------------------*/
typedef struct _TEST_STARTUPINFOW {
    DWORD  cb;
    WCHAR *lpReserved, *lpDesktop, *lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    USHORT wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} TEST_STARTUPINFOW;

typedef struct _TEST_PROCESS_INFORMATION {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} TEST_PROCESS_INFORMATION;

typedef struct _TEST_SECURITY_ATTRIBUTES {
    DWORD nLength;
    PVOID lpSecurityDescriptor;
    BOOL  bInheritHandle;
} TEST_SECURITY_ATTRIBUTES;

/* JOBOBJECT_BASIC_LIMIT_INFORMATION (48 bytes) and
   JOBOBJECT_EXTENDED_LIMIT_INFORMATION (112 bytes) of 32-bit Windows. */
typedef struct _TEST_BASIC_LIMITS {
    LARGE_INTEGER PerProcessUserTimeLimit, PerJobUserTimeLimit;
    DWORD         LimitFlags;
    SIZE_T        MinimumWorkingSetSize, MaximumWorkingSetSize;
    DWORD         ActiveProcessLimit;
    ULONG_PTR     Affinity;
    DWORD         PriorityClass, SchedulingClass;
} TEST_BASIC_LIMITS;

typedef struct _TEST_EXTENDED_LIMITS {
    TEST_BASIC_LIMITS BasicLimitInformation;
    ULONGLONG         IoInfo[6];
    SIZE_T            ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
} TEST_EXTENDED_LIMITS;

typedef char TestBasicLimitsSize[(sizeof(TEST_BASIC_LIMITS) == 48) ? 1 : -1];
typedef char TestExtendedLimitsSize[(sizeof(TEST_EXTENDED_LIMITS) == 112) ? 1 : -1];

#define JOB_BASIC_LIMITS_CLASS         2
#define JOB_EXTENDED_LIMITS_CLASS      9
#define LIMIT_ACTIVE_PROCESS           0x00000008UL
#define LIMIT_KILL_ON_JOB_CLOSE        0x00002000UL
#define LIMIT_UNKNOWN_TO_XP            0x00004000UL  /* XP's extended mask is 0x3FFF */
#define JOB_OBJECT_QUERY_              0x0004UL

#define ERROR_ACCESS_DENIED_           5UL
#define ERROR_INVALID_HANDLE_          6UL
#define ERROR_INVALID_PARAMETER_       87UL
#define WAIT_OBJECT_0_                 0UL
#define WAIT_TIMEOUT_                  258UL
#define INFINITE_                      0xFFFFFFFFUL
#define CREATE_SUSPENDED_              0x00000004UL
#define STARTF_USESTDHANDLES_          0x00000100UL
#define SYNCHRONIZE_                   0x00100000UL
#define PROCESS_QUERY_INFORMATION_     0x0400UL
#define PROCESS_TERMINATE_             0x0001UL
#define STILL_ACTIVE_                  259UL

#define MEMBER_END_WAIT_MS             5000UL  /* how long a member may take to end          */
#define MEMBER_LIVES_ON_MS             1500UL  /* how long a member must keep running       */
#define CHILD_REPORT_WAIT_MS           20000UL /* how long a copy may take to report its pid */
#define OWNER_EXIT_CODE                3UL

__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD  WINAPI GetTickCount(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD  WINAPI GetModuleFileNameW(HANDLE, LPWSTR, DWORD);
__declspec(dllimport) BOOL   WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                   TEST_STARTUPINFOW *, TEST_PROCESS_INFORMATION *);
__declspec(dllimport) DWORD  WINAPI ResumeThread(HANDLE);
__declspec(dllimport) BOOL   WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL   WINAPI GetExitCodeProcess(HANDLE, DWORD *);
__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL   WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL   WINAPI CreatePipe(HANDLE *, HANDLE *, TEST_SECURITY_ATTRIBUTES *, DWORD);
__declspec(dllimport) BOOL   WINAPI DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) HANDLE WINAPI CreateJobObjectW(PVOID, LPCWSTR);
__declspec(dllimport) BOOL   WINAPI SetInformationJobObject(HANDLE, int, PVOID, DWORD);
__declspec(dllimport) BOOL   WINAPI QueryInformationJobObject(HANDLE, int, PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL   WINAPI AssignProcessToJobObject(HANDLE, HANDLE);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void FormatDecimal(DWORD value, char *text)   /* text: 11 bytes */
{
    char reversed[11];
    int length = 0, i;
    do { reversed[length++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    for (i = 0; i < length; i++) text[i] = reversed[length - 1 - i];
    text[length] = 0;
}

static void EmitDecimal(DWORD value) { char text[11]; FormatDecimal(value, text); Emit(text); }

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitNamed(const char *name, DWORD value)    { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "JOBCLOSE: PASS " : "JOBCLOSE: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Job helpers.
---------------------------------------------------------------------------*/
static void ZeroBytes(void *buffer, DWORD size)
{
    BYTE *bytes = (BYTE *)buffer;
    while (size-- != 0) *bytes++ = 0;
}

/* Set the extended limits to `flags` (and the active-process limit, if
   asked). Returns the call's result; *error is its last error. */
static BOOL SetExtendedFlags(HANDLE job, DWORD flags, DWORD *error)
{
    TEST_EXTENDED_LIMITS limits;
    BOOL result;
    ZeroBytes(&limits, sizeof(limits));
    limits.BasicLimitInformation.LimitFlags = flags;
    if (flags & LIMIT_ACTIVE_PROCESS) limits.BasicLimitInformation.ActiveProcessLimit = 16;
    SetLastError(0);
    result = SetInformationJobObject(job, JOB_EXTENDED_LIMITS_CLASS, &limits, sizeof(limits));
    *error = result ? 0 : GetLastError();
    return result;
}

static BOOL SetBasicFlags(HANDLE job, DWORD flags, DWORD *error)
{
    TEST_BASIC_LIMITS limits;
    BOOL result;
    ZeroBytes(&limits, sizeof(limits));
    limits.LimitFlags = flags;
    if (flags & LIMIT_ACTIVE_PROCESS) limits.ActiveProcessLimit = 16;
    SetLastError(0);
    result = SetInformationJobObject(job, JOB_BASIC_LIMITS_CLASS, &limits, sizeof(limits));
    *error = result ? 0 : GetLastError();
    return result;
}

/* The LimitFlags a query of `informationClass` returns, or 0xFFFFFFFF. */
static DWORD QueryFlags(HANDLE job, int informationClass)
{
    TEST_EXTENDED_LIMITS limits;
    DWORD length = (informationClass == JOB_BASIC_LIMITS_CLASS) ? sizeof(TEST_BASIC_LIMITS)
                                                                : sizeof(TEST_EXTENDED_LIMITS);
    ZeroBytes(&limits, sizeof(limits));
    if (!QueryInformationJobObject(job, informationClass, &limits, length, NULL)) return 0xFFFFFFFFUL;
    return limits.BasicLimitInformation.LimitFlags;
}

/*---------------------------------------------------------------------------
  Copies of this program.
---------------------------------------------------------------------------*/
static WCHAR g_selfPath[520];

static void AppendWide(WCHAR *buffer, DWORD capacity, const WCHAR *text)
{
    DWORD length = 0;
    while (buffer[length] != 0) length++;
    while (*text != 0 && length + 1 < capacity) buffer[length++] = *text++;
    buffer[length] = 0;
}

static void AppendAsciiAsWide(WCHAR *buffer, DWORD capacity, const char *text)
{
    DWORD length = 0;
    while (buffer[length] != 0) length++;
    while (*text != 0 && length + 1 < capacity) buffer[length++] = (WCHAR)(BYTE)*text++;
    buffer[length] = 0;
}

/* Start a copy with `arguments` (ASCII), suspended, its standard output the
   given handle (inheritable), and -- when `job` is given -- in that job. */
static BOOL StartCopy(const char *arguments, HANDLE standardOutput, HANDLE job, TEST_PROCESS_INFORMATION *process)
{
    WCHAR commandLine[700];
    TEST_STARTUPINFOW startup;
    commandLine[0] = 0;
    AppendWide(commandLine, 700, L"\"");
    AppendWide(commandLine, 700, g_selfPath);
    AppendWide(commandLine, 700, L"\" ");
    AppendAsciiAsWide(commandLine, 700, arguments);

    ZeroBytes(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    if (standardOutput != NULL) {
        startup.dwFlags = STARTF_USESTDHANDLES_;
        startup.hStdInput = GetStdHandle((DWORD)-10);
        startup.hStdOutput = standardOutput;
        startup.hStdError = standardOutput;
    }
    if (!CreateProcessW(g_selfPath, commandLine, NULL, NULL, TRUE, CREATE_SUSPENDED_, NULL, NULL, &startup,
                        process))
        return FALSE;
    if (job != NULL && !AssignProcessToJobObject(job, process->hProcess)) {
        TerminateProcess(process->hProcess, 1);
        CloseHandle(process->hProcess); CloseHandle(process->hThread);
        return FALSE;
    }
    ResumeThread(process->hThread);
    CloseHandle(process->hThread);
    process->hThread = NULL;
    return TRUE;
}

/* An inheritable pipe: the read end stays here, the write end goes to a copy. */
static BOOL CreateReportPipe(HANDLE *readEnd, HANDLE *writeEnd)
{
    TEST_SECURITY_ATTRIBUTES inheritable;
    HANDLE readInheritable;
    inheritable.nLength = sizeof(inheritable);
    inheritable.lpSecurityDescriptor = NULL;
    inheritable.bInheritHandle = TRUE;
    if (!CreatePipe(&readInheritable, writeEnd, &inheritable, 0)) return FALSE;
    /* The read end must not be inherited (a copy holding it would keep the
       pipe open after every writer ended). */
    if (!DuplicateHandle(GetCurrentProcess(), readInheritable, GetCurrentProcess(), readEnd, 0, FALSE,
                         2 /* DUPLICATE_SAME_ACCESS */)) {
        CloseHandle(readInheritable); CloseHandle(*writeEnd);
        return FALSE;
    }
    CloseHandle(readInheritable);
    return TRUE;
}

/* Read the decimal number a copy writes as its report line. */
static BOOL ReadReportedNumber(HANDLE readEnd, DWORD *number)
{
    char text[16];
    DWORD got = 0, read, value = 0, i;
    while (got < sizeof(text) - 1) {
        if (!ReadFile(readEnd, text + got, 1, &read, NULL) || read == 0) return FALSE;
        if (text[got] == '\n') break;
        got++;
    }
    if (got == 0) return FALSE;
    for (i = 0; i < got; i++) {
        if (text[i] == '\r') continue;
        if (text[i] < '0' || text[i] > '9') return FALSE;
        value = value * 10 + (DWORD)(text[i] - '0');
    }
    *number = value;
    return TRUE;
}

/* Wait for a process to end; its exit code, or STILL_ACTIVE. */
static DWORD WaitForEnd(HANDLE process, DWORD milliseconds, DWORD *elapsed)
{
    DWORD started = GetTickCount(), exitCode = STILL_ACTIVE_;
    WaitForSingleObject(process, milliseconds);
    if (elapsed != NULL) *elapsed = GetTickCount() - started;
    if (!GetExitCodeProcess(process, &exitCode)) exitCode = 0xFFFFFFFFUL;
    return exitCode;
}

static BOOL StillRunning(HANDLE process, DWORD milliseconds)
{
    return WaitForSingleObject(process, milliseconds) == WAIT_TIMEOUT_;
}

static void EndProcess(HANDLE process)
{
    if (process != NULL) { TerminateProcess(process, 1); WaitForSingleObject(process, MEMBER_END_WAIT_MS); }
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckSetAndQuery(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    DWORD error = 0, flags;
    BOOL set;

    if (job == NULL) { Verdict(FALSE, "set-flag"); Emit(" (no job)\r\n"); return; }

    set = SetExtendedFlags(job, LIMIT_KILL_ON_JOB_CLOSE, &error);
    Verdict(set, "set-flag"); EmitNamed("error", error); Emit("\r\n");

    flags = QueryFlags(job, JOB_EXTENDED_LIMITS_CLASS);
    Verdict(flags == LIMIT_KILL_ON_JOB_CLOSE, "query-extended"); EmitNamedHex("flags", flags); Emit("\r\n");

    flags = QueryFlags(job, JOB_BASIC_LIMITS_CLASS);
    Verdict(flags == LIMIT_KILL_ON_JOB_CLOSE, "query-basic"); EmitNamedHex("flags", flags); Emit("\r\n");

    set = SetBasicFlags(job, LIMIT_ACTIVE_PROCESS, &error);
    flags = QueryFlags(job, JOB_EXTENDED_LIMITS_CLASS);
    Verdict(set && flags == (LIMIT_KILL_ON_JOB_CLOSE | LIMIT_ACTIVE_PROCESS), "basic-set-keeps");
    EmitNamed("set", (DWORD)set); EmitNamedHex("flags", flags); Emit("\r\n");

    set = SetExtendedFlags(job, LIMIT_KILL_ON_JOB_CLOSE, &error);
    set = SetExtendedFlags(job, 0, &error) && set;
    flags = QueryFlags(job, JOB_EXTENDED_LIMITS_CLASS);
    Verdict(set && flags == 0, "extended-set-clears"); EmitNamedHex("flags", flags); Emit("\r\n");

    set = SetBasicFlags(job, LIMIT_KILL_ON_JOB_CLOSE, &error);
    Verdict(!set && error == ERROR_INVALID_PARAMETER_, "basic-refuses-flag");
    EmitNamed("set", (DWORD)set); EmitNamed("error", error); Emit("\r\n");

    set = SetExtendedFlags(job, LIMIT_KILL_ON_JOB_CLOSE | LIMIT_UNKNOWN_TO_XP, &error);
    flags = QueryFlags(job, JOB_EXTENDED_LIMITS_CLASS);
    Verdict(!set && error == ERROR_INVALID_PARAMETER_ && flags == 0, "invalid-flag");
    EmitNamed("set", (DWORD)set); EmitNamed("error", error); EmitNamedHex("flags", flags); Emit("\r\n");

    SetExtendedFlags(job, LIMIT_KILL_ON_JOB_CLOSE, &error);
    set = SetExtendedFlags(job, LIMIT_KILL_ON_JOB_CLOSE | LIMIT_UNKNOWN_TO_XP, &error);
    flags = QueryFlags(job, JOB_EXTENDED_LIMITS_CLASS);
    Verdict(!set && error == ERROR_INVALID_PARAMETER_ && flags == LIMIT_KILL_ON_JOB_CLOSE, "invalid-flag-keeps");
    EmitNamed("set", (DWORD)set); EmitNamed("error", error); EmitNamedHex("flags", flags); Emit("\r\n");

    CloseHandle(job);
}

static void CheckWrongHandles(void)
{
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE job = CreateJobObjectW(NULL, NULL), queryOnly = NULL, closed = NULL;
    DWORD error = 0, flags;
    BOOL set;

    set = SetExtendedFlags(event, LIMIT_KILL_ON_JOB_CLOSE, &error);
    Verdict(!set && error == ERROR_INVALID_HANDLE_, "wrong-object");
    EmitNamed("set", (DWORD)set); EmitNamed("error", error); Emit("\r\n");

    if (DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(), &closed, 0, FALSE, 2)) CloseHandle(closed);
    set = SetExtendedFlags(closed, LIMIT_KILL_ON_JOB_CLOSE, &error);
    Verdict(!set && error == ERROR_INVALID_HANDLE_, "closed-handle");
    EmitNamed("set", (DWORD)set); EmitNamed("error", error); Emit("\r\n");

    DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(), &queryOnly, JOB_OBJECT_QUERY_, FALSE, 0);
    set = SetExtendedFlags(queryOnly, LIMIT_KILL_ON_JOB_CLOSE, &error);
    flags = QueryFlags(job, JOB_EXTENDED_LIMITS_CLASS);
    Verdict(!set && error == ERROR_ACCESS_DENIED_ && flags == 0, "no-set-access");
    EmitNamed("set", (DWORD)set); EmitNamed("error", error); EmitNamedHex("flags", flags); Emit("\r\n");

    if (queryOnly != NULL) CloseHandle(queryOnly);
    CloseHandle(job);
    CloseHandle(event);
}

/* A job (flag as given) with a member that has started a member of its own;
   returns the job, the member and the other member's process handle. */
static HANDLE StartJobWithMembers(DWORD flags, HANDLE *member, HANDLE *grandMember)
{
    HANDLE job = CreateJobObjectW(NULL, NULL), readEnd, writeEnd;
    TEST_PROCESS_INFORMATION process;
    DWORD error, grandMemberId = 0;

    *member = NULL; *grandMember = NULL;
    if (job == NULL) return NULL;
    if (flags != 0 && !SetExtendedFlags(job, flags, &error)) { CloseHandle(job); return NULL; }
    if (!CreateReportPipe(&readEnd, &writeEnd)) { CloseHandle(job); return NULL; }
    if (!StartCopy("/member /child", writeEnd, job, &process)) {
        CloseHandle(readEnd); CloseHandle(writeEnd); CloseHandle(job);
        return NULL;
    }
    CloseHandle(writeEnd);                                  /* only the copies write now */
    *member = process.hProcess;
    if (ReadReportedNumber(readEnd, &grandMemberId))
        *grandMember = OpenProcess(SYNCHRONIZE_ | PROCESS_QUERY_INFORMATION_ | PROCESS_TERMINATE_, FALSE,
                                   grandMemberId);
    CloseHandle(readEnd);
    return job;
}

static void CheckKillOnClose(void)
{
    HANDLE member, grandMember, job = StartJobWithMembers(LIMIT_KILL_ON_JOB_CLOSE, &member, &grandMember);
    DWORD memberEnd, grandMemberEnd, elapsed = 0;

    if (job == NULL || grandMember == NULL) {
        Verdict(FALSE, "kill-on-close"); Emit(" (could not start the members)\r\n");
        EndProcess(member); EndProcess(grandMember);
        if (job != NULL) CloseHandle(job);
        return;
    }
    CloseHandle(job);                                       /* the job's only handle */
    memberEnd = WaitForEnd(member, MEMBER_END_WAIT_MS, &elapsed);
    grandMemberEnd = WaitForEnd(grandMember, MEMBER_END_WAIT_MS, NULL);
    Verdict(memberEnd == 0 && grandMemberEnd == 0, "kill-on-close");
    EmitNamed("member", memberEnd); EmitNamed("started-member", grandMemberEnd); Emit("\r\n");
    Emit("JOBCLOSE: INFO kill-on-close"); EmitNamed("ended-after-ms", elapsed); Emit("\r\n");
    EndProcess(member); EndProcess(grandMember);
    CloseHandle(member); CloseHandle(grandMember);
}

static void CheckOtherHandleKeeps(void)
{
    HANDLE member, grandMember, job = StartJobWithMembers(LIMIT_KILL_ON_JOB_CLOSE, &member, &grandMember);
    HANDLE second = NULL;
    BOOL ranOn;
    DWORD memberEnd;

    if (job == NULL || member == NULL ||
        !DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(), &second, 0, FALSE, 2)) {
        Verdict(FALSE, "other-handle-keeps"); Emit(" (could not start the members)\r\n");
        EndProcess(member); EndProcess(grandMember);
        if (job != NULL) CloseHandle(job);
        return;
    }
    CloseHandle(job);
    ranOn = StillRunning(member, MEMBER_LIVES_ON_MS);
    CloseHandle(second);
    memberEnd = WaitForEnd(member, MEMBER_END_WAIT_MS, NULL);
    Verdict(ranOn && memberEnd == 0, "other-handle-keeps");
    EmitNamed("ran-on", (DWORD)ranOn); EmitNamed("member", memberEnd); Emit("\r\n");
    EndProcess(member); EndProcess(grandMember);
    CloseHandle(member);
    if (grandMember != NULL) CloseHandle(grandMember);
}

static void CheckNoFlagSurvives(void)
{
    HANDLE member, grandMember, job = StartJobWithMembers(LIMIT_ACTIVE_PROCESS, &member, &grandMember);
    BOOL ranOn;

    if (job == NULL || member == NULL) {
        Verdict(FALSE, "no-flag-survives"); Emit(" (could not start the members)\r\n");
        EndProcess(member); EndProcess(grandMember);
        if (job != NULL) CloseHandle(job);
        return;
    }
    CloseHandle(job);
    ranOn = StillRunning(member, MEMBER_LIVES_ON_MS);
    Verdict(ranOn, "no-flag-survives"); EmitNamed("ran-on", (DWORD)ranOn); Emit("\r\n");
    EndProcess(member); EndProcess(grandMember);
    CloseHandle(member);
    if (grandMember != NULL) CloseHandle(grandMember);
}

static void CheckOwnerEnds(void)
{
    TEST_SECURITY_ATTRIBUTES inheritable;
    TEST_PROCESS_INFORMATION owner;
    HANDLE go, readEnd, writeEnd, member = NULL;
    char arguments[40];
    DWORD memberId = 0, memberEnd = STILL_ACTIVE_, ownerEnd, elapsed = 0;

    inheritable.nLength = sizeof(inheritable);
    inheritable.lpSecurityDescriptor = NULL;
    inheritable.bInheritHandle = TRUE;
    go = CreateEventW(&inheritable, TRUE, FALSE, NULL);
    if (go == NULL || !CreateReportPipe(&readEnd, &writeEnd)) {
        Verdict(FALSE, "owner-ends"); Emit(" (no event or pipe)\r\n");
        return;
    }
    {   /* "/owner <event handle value>" */
        char number[11];
        int i = 0, j;
        const char *prefix = "/owner ";
        while (prefix[i] != 0) { arguments[i] = prefix[i]; i++; }
        FormatDecimal((DWORD)(ULONG_PTR)go, number);
        for (j = 0; number[j] != 0; j++) arguments[i++] = number[j];
        arguments[i] = 0;
    }
    if (!StartCopy(arguments, writeEnd, NULL, &owner)) {
        Verdict(FALSE, "owner-ends"); Emit(" (could not start the owner)\r\n");
        CloseHandle(readEnd); CloseHandle(writeEnd); CloseHandle(go);
        return;
    }
    CloseHandle(writeEnd);
    if (ReadReportedNumber(readEnd, &memberId))
        member = OpenProcess(SYNCHRONIZE_ | PROCESS_QUERY_INFORMATION_ | PROCESS_TERMINATE_, FALSE, memberId);
    CloseHandle(readEnd);

    SetEvent(go);                                           /* the owner ends itself now */
    ownerEnd = WaitForEnd(owner.hProcess, MEMBER_END_WAIT_MS, NULL);
    if (member != NULL) memberEnd = WaitForEnd(member, MEMBER_END_WAIT_MS, &elapsed);
    Verdict(ownerEnd == OWNER_EXIT_CODE && member != NULL && memberEnd == 0, "owner-ends");
    EmitNamed("owner", ownerEnd); EmitNamed("member", memberEnd); Emit("\r\n");
    Emit("JOBCLOSE: INFO owner-ends"); EmitNamed("ended-after-ms", elapsed); Emit("\r\n");
    EndProcess(owner.hProcess); EndProcess(member);
    CloseHandle(owner.hProcess);
    if (member != NULL) CloseHandle(member);
    CloseHandle(go);
}

static void CheckOwnJobQuery(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    TEST_PROCESS_INFORMATION copy;
    DWORD error = 0, reported;

    if (job == NULL || !SetExtendedFlags(job, LIMIT_KILL_ON_JOB_CLOSE, &error) ||
        !StartCopy("/ownjob", NULL, job, &copy)) {
        Verdict(FALSE, "own-job-query"); Emit(" (could not start the member)\r\n");
        if (job != NULL) CloseHandle(job);
        return;
    }
    reported = WaitForEnd(copy.hProcess, CHILD_REPORT_WAIT_MS, NULL);
    Verdict(reported == LIMIT_KILL_ON_JOB_CLOSE, "own-job-query"); EmitNamedHex("flags", reported); Emit("\r\n");
    EndProcess(copy.hProcess);
    CloseHandle(copy.hProcess);
    CloseHandle(job);
}

/*---------------------------------------------------------------------------
  The copies' roles.
---------------------------------------------------------------------------*/
static BOOL HasArgument(const WCHAR *commandLine, const WCHAR *argument)
{
    const WCHAR *p;
    for (p = commandLine; *p != 0; p++) {
        const WCHAR *a = argument, *q = p;
        while (*a != 0 && *q == *a) { a++; q++; }
        if (*a == 0 && (*q == 0 || *q == ' ')) return TRUE;
    }
    return FALSE;
}

static DWORD NumberAfter(const WCHAR *commandLine, const WCHAR *argument)
{
    const WCHAR *p;
    for (p = commandLine; *p != 0; p++) {
        const WCHAR *a = argument, *q = p;
        DWORD value = 0;
        while (*a != 0 && *q == *a) { a++; q++; }
        if (*a != 0) continue;
        while (*q == ' ') q++;
        while (*q >= '0' && *q <= '9') value = value * 10 + (DWORD)(*q++ - '0');
        return value;
    }
    return 0;
}

static void ReportNumber(DWORD value)
{
    char text[13];
    DWORD written, length;
    FormatDecimal(value, text);
    for (length = 0; text[length] != 0; length++) {}
    text[length++] = '\n';
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
}

static void RunMember(BOOL startAnother)
{
    if (startAnother) {
        TEST_PROCESS_INFORMATION process;
        /* Inherits this member's standard output and, being started from a
           member, joins the same job. */
        if (StartCopy("/member", GetStdHandle((DWORD)-11), NULL, &process)) {
            ReportNumber(process.dwProcessId);
            CloseHandle(process.hProcess);
        } else {
            ReportNumber(0);
        }
    }
    WaitForSingleObject(GetCurrentProcess(), INFINITE_);    /* runs until ended */
}

static void RunOwner(HANDLE go)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    TEST_PROCESS_INFORMATION member;
    DWORD error;
    if (job == NULL || !SetExtendedFlags(job, LIMIT_KILL_ON_JOB_CLOSE, &error) ||
        !StartCopy("/member", GetStdHandle((DWORD)-11), job, &member)) {
        ReportNumber(0);
        ExitProcess(1);
    }
    ReportNumber(member.dwProcessId);
    CloseHandle(member.hProcess);
    WaitForSingleObject(go, INFINITE_);
    TerminateProcess(GetCurrentProcess(), OWNER_EXIT_CODE); /* as a crash would end it */
}

static void RunOwnJobQuery(void)
{
    ExitProcess((UINT)QueryFlags(NULL, JOB_EXTENDED_LIMITS_CLASS));
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
void start(void)
{
    const WCHAR *commandLine = GetCommandLineW();
    GetModuleFileNameW(NULL, g_selfPath, sizeof(g_selfPath) / sizeof(g_selfPath[0]));

    if (HasArgument(commandLine, L"/member")) { RunMember(HasArgument(commandLine, L"/child")); ExitProcess(0); }
    if (HasArgument(commandLine, L"/owner"))  { RunOwner((HANDLE)(ULONG_PTR)NumberAfter(commandLine, L"/owner")); }
    if (HasArgument(commandLine, L"/ownjob")) { RunOwnJobQuery(); }

    CheckSetAndQuery();
    CheckWrongHandles();
    CheckKillOnClose();
    CheckOtherHandleKeeps();
    CheckNoFlagSurvives();
    CheckOwnerEnds();
    CheckOwnJobQuery();

    Emit("JOBCLOSE: RESULT"); EmitNamed("pass", (DWORD)g_passed); EmitNamed("fail", (DWORD)g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
