/*===========================================================================
  waitalltest.c -- WAITALLT.EXE: on-target test of what a wait for ALL of
                   several objects answers once it is satisfied
                   (WaitForMultipleObjects / NtWaitForMultipleObjects with
                   bWaitAll / WaitAll), on Windows 2000 + ExWrapper (the
                   augmented ntdll reroutes NtWaitForMultipleObjects to a
                   routine, tools/sysdll_routines.py) and on Windows XP SP3
                   (its kernel). Both must give Windows XP's answers.

  Windows XP's kernel answers a satisfied WaitAll wait with STATUS_WAIT_0
  (WAIT_OBJECT_0), or STATUS_ABANDONED_WAIT_0 (WAIT_ABANDONED_0) when it
  acquired an abandoned mutex -- never an object's index. Windows 2000's
  kernel gives the same answer when every object is signalled before the
  wait, but once the waiting thread had to block it adds the index of the
  object whose signal completed the wait (KiWaitTest ORs that wait block's
  key into the thread's wait status). The checks:

    signalled-before        all objects signalled before the wait (manual-
                            and auto-reset events): WAIT_OBJECT_0
    blocked-last-<n>        the wait blocks; another thread signals the four
                            events one by one, event n last (n = 0, 1, 3):
                            WAIT_OBJECT_0 -- the case Windows 2000 answered
                            WAIT_OBJECT_0 + n
    auto-reset-acquired     after such a wait every auto-reset event is
                            reset again (the wait acquired all of them; the
                            same on both kernels -- shown is the number of
                            events still set)
    abandoned-before        a mutex abandoned (its owner ended) and an event
                            set before the wait: WAIT_ABANDONED_0, the mutex
                            owned afterwards
    abandoned-blocked       the same with the event set while the wait
                            blocks, after the mutex: WAIT_ABANDONED_0 --
                            Windows 2000 answered WAIT_ABANDONED_0 + 1
    wait-any                a wait for ANY of the objects keeps the index of
                            the signalled one (WAIT_OBJECT_0 + 2)
    timeout                 one object never signalled: WAIT_TIMEOUT
    io-completion           an alertable wait-all interrupted by a user APC:
                            WAIT_IO_COMPLETION
    invalid-handle          a closed handle in the array: WAIT_FAILED,
                            ERROR_INVALID_HANDLE
    native-wait-all         ntdll's NtWaitForMultipleObjects called directly
                            with WaitAll, blocked, the last object index 1:
                            STATUS_WAIT_0
    native-wait-any         ... with WaitAny: STATUS_WAIT_0 + the index
    msgwait-all             MsgWaitForMultipleObjects with fWaitAll, the
                            objects signalled and then a posted message
                            (the input the wait also asks for): WAIT_OBJECT_0
                            -- Windows 2000 answered WAIT_OBJECT_0 + 2, the
                            value that otherwise means "input arrived"

  One "WAITALL: PASS|FAIL <check> ..." line per check (console and COM1),
  then "WAITALL: RESULT pass=<n> fail=<m>" (the exit code is the number of
  failures). The blocked cases give the waiting thread SIGNAL_DELAY_MS to
  reach its wait before the first signal: a waiter that is late sees every
  object signalled already and gets WAIT_OBJECT_0 on both systems, so the
  delay can only make a check pass that should, never fail one.
===========================================================================*/
#include "excore.h"

typedef DWORD (WINAPI *TEST_THREAD_ROUTINE)(PVOID parameter);
typedef VOID  (WINAPI *TEST_APC_ROUTINE)(ULONG_PTR parameter);
typedef LONG  (WINAPI *PFN_NtWaitForMultipleObjects)(ULONG count, HANDLE *handles, ULONG waitType,
                                                       BOOLEAN alertable, LARGE_INTEGER *timeout);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateMutexW(PVOID, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI ReleaseMutex(HANDLE);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, TEST_THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjectsEx(DWORD, const HANDLE *, BOOL, DWORD, BOOL);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI QueueUserAPC(TEST_APC_ROUTINE, HANDLE, ULONG_PTR);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(PVOID message, PVOID window, UINT first, UINT last, UINT remove);
__declspec(dllimport) BOOL    WINAPI PostThreadMessageW(DWORD threadId, UINT message, ULONG_PTR wParam, LPARAM lParam);

#define WAIT_OBJECT_0_              0x00000000UL
#define WAIT_ABANDONED_0_           0x00000080UL
#define WAIT_IO_COMPLETION_         0x000000C0UL
#define WAIT_TIMEOUT_               0x00000102UL
#define WAIT_FAILED_                0xFFFFFFFFUL
#define STATUS_WAIT_0_              0x00000000UL
#define ERROR_INVALID_HANDLE_       6UL
#define WAIT_TYPE_WAIT_ALL          0           /* WAIT_TYPE: WaitAll = 0, WaitAny = 1 */
#define WAIT_TYPE_WAIT_ANY          1
#define QS_POSTMESSAGE_             0x0008UL
#define PM_NOREMOVE_                0x0000U
#define PM_REMOVE_                  0x0001U
#define WM_USER_                    0x0400U
#define DUPLICATE_SAME_ACCESS_      0x00000002UL

#define TEST_EVENTS                 4           /* objects of the blocked waits          */
#define SIGNAL_DELAY_MS             400         /* the waiter reaches its wait meanwhile  */
#define WAIT_LIMIT_MS               15000       /* a wait that never completes            */
#define SHORT_WAIT_MS               200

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
    int i = 11;
    text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + i);
}

/* One check's line: its verdict, what came back and what Windows XP answers. */
static void Verdict(BOOL ok, const char *check, DWORD answered, DWORD expected)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "WAITALL: PASS " : "WAITALL: FAIL ");
    Emit(check);
    Emit(" answered="); EmitHex(answered);
    Emit(" expected="); EmitHex(expected);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Helpers: a set of events, a thread that signals them in a given order.
---------------------------------------------------------------------------*/
typedef struct {
    HANDLE  objects[TEST_EVENTS];
    DWORD   order[TEST_EVENTS];     /* the indices, in the order they are signalled */
    DWORD   count;
    DWORD   messageThreadId;        /* when nonzero: a message posted to it, last     */
} SIGNAL_PLAN;

static DWORD WINAPI SignalInOrder(PVOID parameter)
{
    SIGNAL_PLAN *plan = (SIGNAL_PLAN *)parameter;
    DWORD i;
    Sleep(SIGNAL_DELAY_MS);
    for (i = 0; i < plan->count; i++) {
        SetEvent(plan->objects[plan->order[i]]);
        Sleep(SIGNAL_DELAY_MS / 4);
    }
    if (plan->messageThreadId != 0) PostThreadMessageW(plan->messageThreadId, WM_USER_, 0, 0);
    return 0;
}

static BOOL CreateEvents(HANDLE *events, DWORD count, BOOL manualReset, BOOL signalled)
{
    DWORD i;
    for (i = 0; i < count; i++) {
        events[i] = CreateEventW(NULL, manualReset, signalled, NULL);
        if (events[i] == NULL) return FALSE;
    }
    return TRUE;
}

static void CloseAll(HANDLE *handles, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++) if (handles[i] != NULL) CloseHandle(handles[i]);
}

/* Wait for all `count` events while another thread signals them, the event
   `lastIndex` last; returns the wait's answer (WAIT_FAILED when the test
   could not be set up). */
static DWORD WaitAllWhileSignalled(HANDLE *events, DWORD count, DWORD lastIndex)
{
    SIGNAL_PLAN plan;
    HANDLE signaller;
    DWORD i, slot = 0, answer;
    for (i = 0; i < count; i++) if (i != lastIndex) plan.order[slot++] = i;
    plan.order[slot] = lastIndex;
    for (i = 0; i < count; i++) plan.objects[i] = events[i];
    plan.count = count;
    plan.messageThreadId = 0;
    signaller = CreateThread(NULL, 0, SignalInOrder, &plan, 0, NULL);
    if (signaller == NULL) return WAIT_FAILED_;
    answer = WaitForMultipleObjects(count, events, TRUE, WAIT_LIMIT_MS);
    WaitForSingleObject(signaller, WAIT_LIMIT_MS);
    CloseHandle(signaller);
    return answer;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckSignalledBefore(void)
{
    HANDLE events[2] = { NULL, NULL };
    DWORD answer = WAIT_FAILED_;
    if (CreateEvents(events, 2, TRUE, TRUE)) answer = WaitForMultipleObjects(2, events, TRUE, WAIT_LIMIT_MS);
    CloseAll(events, 2);
    Verdict(answer == WAIT_OBJECT_0_, "signalled-before manual-reset", answer, WAIT_OBJECT_0_);
    events[0] = events[1] = NULL;
    answer = WAIT_FAILED_;
    if (CreateEvents(events, 2, FALSE, TRUE)) answer = WaitForMultipleObjects(2, events, TRUE, WAIT_LIMIT_MS);
    CloseAll(events, 2);
    Verdict(answer == WAIT_OBJECT_0_, "signalled-before auto-reset", answer, WAIT_OBJECT_0_);
}

static void CheckBlocked(void)
{
    static const DWORD lastIndices[] = { 0, 1, TEST_EVENTS - 1 };
    static const char *const names[] = { "blocked-last-0", "blocked-last-1", "blocked-last-3" };
    DWORD i, k, stillSet = 0;
    for (i = 0; i < sizeof(lastIndices) / sizeof(lastIndices[0]); i++) {
        HANDLE events[TEST_EVENTS] = { NULL, NULL, NULL, NULL };
        DWORD answer = WAIT_FAILED_;
        if (CreateEvents(events, TEST_EVENTS, FALSE, FALSE))
            answer = WaitAllWhileSignalled(events, TEST_EVENTS, lastIndices[i]);
        Verdict(answer == WAIT_OBJECT_0_, names[i], answer, WAIT_OBJECT_0_);
        /* The satisfied wait (whatever index Windows 2000 adds to its answer)
           acquired every auto-reset event: none is set any more. Both
           kernels do this alike; the answer is the check above. */
        if (i == sizeof(lastIndices) / sizeof(lastIndices[0]) - 1) {
            for (k = 0; k < TEST_EVENTS; k++)
                if (events[k] != NULL && WaitForSingleObject(events[k], 0) != WAIT_TIMEOUT_) stillSet++;
            Verdict(answer < WAIT_OBJECT_0_ + TEST_EVENTS && stillSet == 0, "auto-reset-acquired", stillSet, 0);
        }
        CloseAll(events, TEST_EVENTS);
    }
}

/* A mutex abandoned: created owned by a thread that ends without releasing
   it. */
static DWORD WINAPI OwnAndEnd(PVOID parameter)
{
    HANDLE mutex = (HANDLE)parameter;
    WaitForSingleObject(mutex, WAIT_LIMIT_MS);
    return 0;                                     /* ends owning it: abandoned */
}

static HANDLE CreateAbandonedMutex(void)
{
    HANDLE mutex = CreateMutexW(NULL, FALSE, NULL), owner;
    if (mutex == NULL) return NULL;
    owner = CreateThread(NULL, 0, OwnAndEnd, mutex, 0, NULL);
    if (owner == NULL) { CloseHandle(mutex); return NULL; }
    WaitForSingleObject(owner, WAIT_LIMIT_MS);
    CloseHandle(owner);
    return mutex;
}

static void CheckAbandoned(void)
{
    HANDLE objects[2] = { NULL, NULL };
    DWORD answer = WAIT_FAILED_;
    BOOL owned;

    /* Before the wait: the mutex abandoned, the event set. */
    objects[0] = CreateAbandonedMutex();
    objects[1] = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (objects[0] != NULL && objects[1] != NULL) answer = WaitForMultipleObjects(2, objects, TRUE, WAIT_LIMIT_MS);
    owned = objects[0] != NULL && ReleaseMutex(objects[0]);
    Verdict(answer == WAIT_ABANDONED_0_ && owned, "abandoned-before", answer, WAIT_ABANDONED_0_);
    CloseAll(objects, 2);

    /* Blocked: the mutex abandoned first, the event (index 1) set while the
       wait blocks -- the signal that completes it. */
    objects[0] = CreateAbandonedMutex();
    objects[1] = CreateEventW(NULL, TRUE, FALSE, NULL);
    answer = WAIT_FAILED_;
    if (objects[0] != NULL && objects[1] != NULL) {
        SIGNAL_PLAN plan;
        HANDLE signaller;
        plan.objects[0] = objects[1];
        plan.order[0] = 0;
        plan.count = 1;
            plan.messageThreadId = 0;
        signaller = CreateThread(NULL, 0, SignalInOrder, &plan, 0, NULL);
        if (signaller != NULL) {
            answer = WaitForMultipleObjects(2, objects, TRUE, WAIT_LIMIT_MS);
            WaitForSingleObject(signaller, WAIT_LIMIT_MS);
            CloseHandle(signaller);
        }
    }
    owned = objects[0] != NULL && ReleaseMutex(objects[0]);
    Verdict(answer == WAIT_ABANDONED_0_ && owned, "abandoned-blocked", answer, WAIT_ABANDONED_0_);
    CloseAll(objects, 2);
}

static void CheckWaitAny(void)
{
    HANDLE events[3] = { NULL, NULL, NULL };
    DWORD answer = WAIT_FAILED_;
    if (CreateEvents(events, 3, TRUE, FALSE) && SetEvent(events[2]))
        answer = WaitForMultipleObjects(3, events, FALSE, WAIT_LIMIT_MS);
    Verdict(answer == WAIT_OBJECT_0_ + 2, "wait-any", answer, WAIT_OBJECT_0_ + 2);
    CloseAll(events, 3);
}

static void CheckTimeout(void)
{
    HANDLE events[2] = { NULL, NULL };
    DWORD answer = WAIT_FAILED_;
    if (CreateEvents(events, 2, TRUE, FALSE) && SetEvent(events[0]))
        answer = WaitForMultipleObjects(2, events, TRUE, SHORT_WAIT_MS);
    Verdict(answer == WAIT_TIMEOUT_, "timeout", answer, WAIT_TIMEOUT_);
    CloseAll(events, 2);
}

static VOID WINAPI CountApc(ULONG_PTR parameter)
{
    (*(DWORD *)parameter)++;
}

static void CheckIoCompletion(void)
{
    HANDLE events[2] = { NULL, NULL }, self = NULL;
    DWORD answer = WAIT_FAILED_, apcs = 0;
    if (CreateEvents(events, 2, TRUE, FALSE) &&
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self, 0, FALSE,
                        DUPLICATE_SAME_ACCESS_) &&
        QueueUserAPC(CountApc, self, (ULONG_PTR)&apcs))
        answer = WaitForMultipleObjectsEx(2, events, TRUE, WAIT_LIMIT_MS, TRUE);
    Verdict(answer == WAIT_IO_COMPLETION_ && apcs == 1, "io-completion", answer, WAIT_IO_COMPLETION_);
    if (self != NULL) CloseHandle(self);
    CloseAll(events, 2);
}

static void CheckInvalidHandle(void)
{
    HANDLE events[2] = { NULL, NULL };
    DWORD answer = WAIT_OBJECT_0_, error = 0;
    if (CreateEvents(events, 2, TRUE, TRUE)) {
        CloseHandle(events[1]);                   /* now a handle of nothing */
        answer = WaitForMultipleObjects(2, events, TRUE, SHORT_WAIT_MS);
        error = GetLastError();
        events[1] = NULL;
    }
    Verdict(answer == WAIT_FAILED_ && error == ERROR_INVALID_HANDLE_, "invalid-handle", answer, WAIT_FAILED_);
    CloseAll(events, 2);
}

/* ntdll's own export, called the way programs using the native API call it. */
typedef struct {
    PFN_NtWaitForMultipleObjects wait;
    HANDLE                       events[2];
    ULONG                        waitType;
    LONG                         status;
} NATIVE_WAIT;

static void CheckNative(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    PFN_NtWaitForMultipleObjects wait =
        (PFN_NtWaitForMultipleObjects)GetProcAddress(GetModuleHandleW(ntdllName), "NtWaitForMultipleObjects");
    ULONG waitTypes[2] = { WAIT_TYPE_WAIT_ALL, WAIT_TYPE_WAIT_ANY };
    static const char *const names[2] = { "native-wait-all", "native-wait-any" };
    DWORD i;
    for (i = 0; i < 2; i++) {
        HANDLE events[2] = { NULL, NULL };
        LONG status = (LONG)WAIT_FAILED_;
        DWORD expected = (waitTypes[i] == WAIT_TYPE_WAIT_ALL) ? STATUS_WAIT_0_ : STATUS_WAIT_0_ + 1;
        if (wait != NULL && CreateEvents(events, 2, TRUE, FALSE)) {
            SIGNAL_PLAN plan;
            HANDLE signaller;
            LARGE_INTEGER timeout;
            timeout.QuadPart = -(LONGLONG)WAIT_LIMIT_MS * 10000;     /* relative, in 100 ns units */
            plan.objects[0] = events[0];
            plan.objects[1] = events[1];
            /* WaitAll: object 0, then object 1 completes it; WaitAny: object 1 alone. */
            plan.order[0] = (waitTypes[i] == WAIT_TYPE_WAIT_ALL) ? 0 : 1;
            plan.order[1] = 1;
            plan.count = (waitTypes[i] == WAIT_TYPE_WAIT_ALL) ? 2 : 1;
                    plan.messageThreadId = 0;
            signaller = CreateThread(NULL, 0, SignalInOrder, &plan, 0, NULL);
            if (signaller != NULL) {
                status = wait(2, events, waitTypes[i], FALSE, &timeout);
                WaitForSingleObject(signaller, WAIT_LIMIT_MS);
                CloseHandle(signaller);
            }
        }
        Verdict((DWORD)status == expected, names[i], (DWORD)status, expected);
        CloseAll(events, 2);
    }
}

/* MsgWaitForMultipleObjects waiting for all objects AND input: the objects
   are signalled, then a message posted to this thread completes the wait. */
static void CheckMessageWaitAll(void)
{
    HANDLE events[2] = { NULL, NULL };
    DWORD answer = WAIT_FAILED_;
    BYTE message[28];                             /* MSG */
    PeekMessageW(message, NULL, 0, 0, PM_NOREMOVE_);   /* this thread gets its message queue */
    if (CreateEvents(events, 2, TRUE, FALSE)) {
        SIGNAL_PLAN plan;
        HANDLE signaller;
        plan.objects[0] = events[0];
        plan.objects[1] = events[1];
        plan.order[0] = 0;
        plan.order[1] = 1;
        plan.count = 2;
            plan.messageThreadId = GetCurrentThreadId();
        signaller = CreateThread(NULL, 0, SignalInOrder, &plan, 0, NULL);
        if (signaller != NULL) {
            answer = MsgWaitForMultipleObjects(2, events, TRUE, WAIT_LIMIT_MS, QS_POSTMESSAGE_);
            WaitForSingleObject(signaller, WAIT_LIMIT_MS);
            CloseHandle(signaller);
        }
        while (PeekMessageW(message, NULL, 0, 0, PM_REMOVE_)) { }
    }
    Verdict(answer == WAIT_OBJECT_0_, "msgwait-all", answer, WAIT_OBJECT_0_);
    CloseAll(events, 2);
}

void __stdcall start(void)
{
    Emit("WAITALL: START\r\n");
    CheckSignalledBefore();
    CheckBlocked();
    CheckAbandoned();
    CheckWaitAny();
    CheckTimeout();
    CheckIoCompletion();
    CheckInvalidHandle();
    CheckNative();
    CheckMessageWaitAll();
    Emit("WAITALL: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
