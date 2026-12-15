/*===========================================================================
  suspendprocesstest.c -- SUSPPROC.EXE: on-target test of Windows XP's
                          NtSuspendProcess / NtResumeProcess, on Windows 2000 +
                          ExWrapper (the augmented ntdll.dll forwards them to
                          ExNtdll, modules/exntdll/exntdll_suspendprocess.c)
                          and on Windows XP SP3 (its kernel's services). Both
                          must give the same answers.

  Google Chrome 49's crash handler takes NtSuspendProcess from ntdll with
  GetProcAddress and calls it unchecked. One
  "SUSPENDPROCESS: PASS|FAIL <check> ..." line per check (console and COM1)
  and "SUSPENDPROCESS: RESULT pass=<n> fail=<m>" at the end (the exit code is
  the number of failures).

    lookup              ntdll's NtSuspendProcess, NtResumeProcess,
                        ZwSuspendProcess, ZwResumeProcess (GetProcAddress);
    suspend             a child process -- a copy of this program, "/child
                        <mapping>", two threads counting in shared memory --
                        suspended (its full-access handle): STATUS_SUCCESS,
                        and neither counter moves;
    resume              resumed: STATUS_SUCCESS, both counters move again;
    nested              suspended twice, resumed once: still stopped; resumed
                        again: running (each thread's suspend count);
    zw-names            the Zw names do the same;
    explicit-access     a handle opened with PROCESS_SUSPEND_RESUME alone
                        suspends and resumes it;
    access-denied       a handle without PROCESS_SUSPEND_RESUME:
                        STATUS_ACCESS_DENIED, the child keeps running;
    type-mismatch       an event's handle: STATUS_OBJECT_TYPE_MISMATCH;
    invalid-handle      a handle value that is no handle: STATUS_INVALID_HANDLE;
    terminated          the child ended: STATUS_PROCESS_IS_TERMINATING.
===========================================================================*/
#include "excore.h"

typedef NTSTATUS (WINAPI *PFN_ProcessService)(HANDLE process);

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
    DWORD  nLength;
    PVOID  lpSecurityDescriptor;
    BOOL   bInheritHandle;
} TEST_SECURITY_ATTRIBUTES;

typedef DWORD (WINAPI *TEST_THREAD_ROUTINE)(PVOID parameter);

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE, TEST_SECURITY_ATTRIBUTES *, DWORD, DWORD, DWORD,
                                                        LPCWSTR);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, TEST_THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                    TEST_STARTUPINFOW *, TEST_PROCESS_INFORMATION *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);

#define PAGE_READWRITE_             0x04
#define FILE_MAP_ALL_ACCESS_        0x000F001FUL
#define PROCESS_QUERY_INFORMATION_  0x0400UL
#define PROCESS_SUSPEND_RESUME_     0x0800UL
#define STATUS_SUCCESS_             0x00000000UL
#define STATUS_INVALID_HANDLE_      0xC0000008UL
#define STATUS_ACCESS_DENIED_       0xC0000022UL
#define STATUS_OBJECT_TYPE_MISMATCH_ 0xC0000024UL
#define STATUS_PROCESS_IS_TERMINATING_ 0xC000010AUL
#define NOT_A_HANDLE                ((HANDLE)(ULONG_PTR)0x00FFFFF0)
#define CHILD_COUNTERS              2
#define SETTLE_MS                   200
#define OBSERVE_MS                  400
#define START_TIMEOUT_MS            15000

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held.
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

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitNamed(const char *name, DWORD value)    { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "SUSPENDPROCESS: PASS " : "SUSPENDPROCESS: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  The child: two threads counting in the shared memory it was given.
---------------------------------------------------------------------------*/
static DWORD WINAPI CountForever(PVOID counter)
{
    volatile DWORD *value = (volatile DWORD *)counter;
    for (;;) {
        (*value)++;
        Sleep(1);
    }
}

static DWORD ParseDecimal(const WCHAR *text)
{
    DWORD value = 0;
    while (*text == ' ') text++;
    while (*text >= '0' && *text <= '9') value = value * 10 + (DWORD)(*text++ - '0');
    return value;
}

static const WCHAR *FindArgument(const WCHAR *commandLine, const WCHAR *switchText)
{
    const WCHAR *at;
    for (at = commandLine; *at != 0; at++) {
        const WCHAR *a = at, *b = switchText;
        while (*b != 0 && *a == *b) { a++; b++; }
        if (*b == 0) return a;
    }
    return NULL;
}

static void RunChild(HANDLE mapping)
{
    volatile DWORD *counters = (volatile DWORD *)MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS_, 0, 0, 0);
    if (counters == NULL) ExitProcess(2);
    CreateThread(NULL, 0, CountForever, (PVOID)&counters[1], 0, NULL);
    CountForever((PVOID)&counters[0]);
}

/*---------------------------------------------------------------------------
  The parent.
---------------------------------------------------------------------------*/
static volatile DWORD *g_counters;

/* Did both of the child's counters move in a while? */
static BOOL ChildRunning(void)
{
    DWORD before[CHILD_COUNTERS], index;
    BOOL moved = TRUE;
    Sleep(SETTLE_MS);
    for (index = 0; index < CHILD_COUNTERS; index++) before[index] = g_counters[index];
    Sleep(OBSERVE_MS);
    for (index = 0; index < CHILD_COUNTERS; index++) if (g_counters[index] == before[index]) moved = FALSE;
    return moved;
}

/* Did neither counter move in a while? */
static BOOL ChildStopped(void)
{
    DWORD before[CHILD_COUNTERS], index;
    BOOL still = TRUE;
    Sleep(SETTLE_MS);
    for (index = 0; index < CHILD_COUNTERS; index++) before[index] = g_counters[index];
    Sleep(OBSERVE_MS);
    for (index = 0; index < CHILD_COUNTERS; index++) if (g_counters[index] != before[index]) still = FALSE;
    return still;
}

static BOOL StartChild(HANDLE mapping, TEST_PROCESS_INFORMATION *child)
{
    static const WCHAR childSwitch[] = { ' ','/','c','h','i','l','d',' ', 0 };
    WCHAR commandLine[600];
    TEST_STARTUPINFOW startup;
    DWORD length, index, value, start;
    BYTE *bytes = (BYTE *)&startup;
    char digits[12];
    int position;

    for (index = 0; index < sizeof(startup); index++) bytes[index] = 0;
    startup.cb = sizeof(startup);
    commandLine[0] = '"';
    length = 1 + GetModuleFileNameW(NULL, commandLine + 1, 500);
    commandLine[length++] = '"';
    for (index = 0; childSwitch[index] != 0; index++) commandLine[length++] = childSwitch[index];
    value = (DWORD)(ULONG_PTR)mapping;
    position = 11;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (digits[position] != 0) commandLine[length++] = (WCHAR)digits[position++];
    commandLine[length] = 0;
    if (!CreateProcessW(NULL, commandLine, NULL, NULL, TRUE, 0, NULL, NULL, &startup, child)) return FALSE;
    for (start = 0; start < START_TIMEOUT_MS; start += 50) {
        if (g_counters[0] != 0 && g_counters[1] != 0) return TRUE;
        Sleep(50);
    }
    return FALSE;
}

void start(void)
{
    static const char *const names[4] = { "NtSuspendProcess", "NtResumeProcess", "ZwSuspendProcess",
                                          "ZwResumeProcess" };
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR childArgument[] = { '/','c','h','i','l','d', 0 };
    TEST_SECURITY_ATTRIBUTES inheritable;
    TEST_PROCESS_INFORMATION child;
    PFN_ProcessService services[4];
    HANDLE mapping, limited, event;
    const WCHAR *argument = FindArgument(GetCommandLineW(), childArgument);
    DWORD suspended, resumed, status, index;
    BOOL ok, stopped, running;

    if (argument != NULL) RunChild((HANDLE)(ULONG_PTR)ParseDecimal(argument));

    Emit("SUSPENDPROCESS: START\r\n");
    ok = TRUE;
    for (index = 0; index < 4; index++) {
        services[index] = (PFN_ProcessService)GetProcAddress(GetModuleHandleW(ntdllName), names[index]);
        if (services[index] == NULL) ok = FALSE;
    }
    Verdict(ok, "lookup");
    for (index = 0; index < 4; index++) { Emit(" "); Emit(names[index]); Emit(services[index] ? "=found" : "=none"); }
    Emit("\r\n");
    if (!ok) goto done;

    inheritable.nLength = sizeof(inheritable);
    inheritable.lpSecurityDescriptor = NULL;
    inheritable.bInheritHandle = TRUE;
    mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, &inheritable, PAGE_READWRITE_, 0, 4096, NULL);
    g_counters = mapping != NULL ? (volatile DWORD *)MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS_, 0, 0, 0) : NULL;
    if (g_counters == NULL || !StartChild(mapping, &child)) {
        Verdict(FALSE, "child-start");
        Emit("\r\n");
        goto done;
    }

    /* suspend, resume */
    suspended = (DWORD)services[0](child.hProcess);
    stopped = ChildStopped();
    Verdict(suspended == STATUS_SUCCESS_ && stopped, "suspend");
    EmitNamedHex("status", suspended); EmitNamed("stopped", stopped); Emit("\r\n");
    resumed = (DWORD)services[1](child.hProcess);
    running = ChildRunning();
    Verdict(resumed == STATUS_SUCCESS_ && running, "resume");
    EmitNamedHex("status", resumed); EmitNamed("running", running); Emit("\r\n");

    /* suspend counts */
    services[0](child.hProcess);
    services[0](child.hProcess);
    services[1](child.hProcess);
    stopped = ChildStopped();
    services[1](child.hProcess);
    running = ChildRunning();
    Verdict(stopped && running, "nested");
    EmitNamed("stoppedAfterOneResume", stopped); EmitNamed("runningAfterTwo", running); Emit("\r\n");

    /* the Zw names */
    suspended = (DWORD)services[2](child.hProcess);
    stopped = ChildStopped();
    resumed = (DWORD)services[3](child.hProcess);
    running = ChildRunning();
    Verdict(suspended == STATUS_SUCCESS_ && stopped && resumed == STATUS_SUCCESS_ && running, "zw-names");
    EmitNamedHex("suspend", suspended); EmitNamedHex("resume", resumed); Emit("\r\n");

    /* a handle with PROCESS_SUSPEND_RESUME alone */
    limited = OpenProcess(PROCESS_SUSPEND_RESUME_, FALSE, child.dwProcessId);
    suspended = limited != NULL ? (DWORD)services[0](limited) : 0xFFFFFFFFUL;
    stopped = ChildStopped();
    resumed = limited != NULL ? (DWORD)services[1](limited) : 0xFFFFFFFFUL;
    running = ChildRunning();
    Verdict(limited != NULL && suspended == STATUS_SUCCESS_ && stopped && resumed == STATUS_SUCCESS_ && running,
            "explicit-access");
    EmitNamedHex("handle", (DWORD)(ULONG_PTR)limited); EmitNamedHex("suspend", suspended);
    EmitNamedHex("resume", resumed); Emit("\r\n");
    if (limited != NULL) CloseHandle(limited);

    /* a handle without it */
    limited = OpenProcess(PROCESS_QUERY_INFORMATION_, FALSE, child.dwProcessId);
    status = limited != NULL ? (DWORD)services[0](limited) : 0xFFFFFFFFUL;
    running = ChildRunning();
    Verdict(limited != NULL && status == STATUS_ACCESS_DENIED_ && running, "access-denied");
    EmitNamedHex("status", status); EmitNamed("running", running); Emit("\r\n");
    if (limited != NULL) CloseHandle(limited);

    /* not a process */
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    status = (DWORD)services[0](event);
    Verdict(status == STATUS_OBJECT_TYPE_MISMATCH_, "type-mismatch");
    EmitNamedHex("status", status); Emit("\r\n");
    CloseHandle(event);

    /* not a handle */
    status = (DWORD)services[0](NOT_A_HANDLE);
    Verdict(status == STATUS_INVALID_HANDLE_, "invalid-handle");
    EmitNamedHex("status", status); Emit("\r\n");

    /* the child ended */
    TerminateProcess(child.hProcess, 0);
    WaitForSingleObject(child.hProcess, 10000);
    status = (DWORD)services[0](child.hProcess);
    Verdict(status == STATUS_PROCESS_IS_TERMINATING_, "terminated");
    EmitNamedHex("status", status); Emit("\r\n");
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);

done:
    Emit("SUSPENDPROCESS: RESULT");
    EmitNamed("pass", (DWORD)g_passed);
    EmitNamed("fail", (DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
