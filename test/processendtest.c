/*===========================================================================
  processendtest.c -- PENDTEST.EXE and PENDTEST.DLL: a process ends, whatever
                      its other threads were doing (include/excore.h's
                      ExSpinLockAcquire and ExOnceBegin, ExCore's
                      ExCoreIsOnlyThread).

  ExitProcess ends every other thread where it stands, and the last one goes on
  into the DLLs' DLL_PROCESS_DETACH. When one of the others held a lock, and a
  DLL takes the same lock there, the process would hang for ever: no window, and
  still in the Task Manager. Windows' own critical sections do not wait any more
  then; ExWrapper's spin lock must not either, nor the wait for something that
  another thread was making once for the whole process.

  The program starts itself again ("/child"). The child loads PENDTEST.DLL; a
  thread of it takes the DLL's lock and keeps it, another one begins to make the
  DLL's one thing; the first thread calls ExitProcess, and the DLL takes the lock
  and wants the thing in its DLL_PROCESS_DETACH.

    only-thread     ExCoreIsOnlyThread: yes with one thread, no with two, yes
                    when the second one has ended
    lock-held       the thread has the lock, and another one that waits for it
                    gets it as soon as it is released
    made-once       one thread makes the thing, another one waits until it is
                    made and does not make it again
    ended           the child is gone, with the exit code it gave, after ROUNDS
                    times of it
  Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);

#ifdef PROCESSEND_DLL
/*---------------------------------------------------------------------------
  The DLL: a lock, held by a thread of the program, and a thing that is made once.
---------------------------------------------------------------------------*/
static LONG volatile g_lock, g_thingState;

VOID WINAPI PendTake(void)    { ExSpinLockAcquire(&g_lock); }
VOID WINAPI PendRelease(void) { ExSpinLockRelease(&g_lock); }

/* The thing that is made once: who makes it says so and takes its time. TRUE for the maker. */
BOOL WINAPI PendMake(HANDLE hasBegun, HANDLE mayEnd)
{
    if (!ExOnceBegin(&g_thingState)) return FALSE;
    SetEvent(hasBegun);
    WaitForSingleObject(mayEnd, 0xFFFFFFFFu);
    ExOnceEnd(&g_thingState);
    return TRUE;
}

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reserved;
    if (reason == 0) {                              /* DLL_PROCESS_DETACH */
        ExSpinLockAcquire(&g_lock);
        ExSpinLockRelease(&g_lock);
        if (ExOnceBegin(&g_thingState)) ExOnceEnd(&g_thingState);
    }
    return TRUE;
}

#else
/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
typedef struct { DWORD Size; LPWSTR Reserved, Desktop, Title; DWORD X, Y, XSize, YSize, XChars, YChars, Fill, Flags; WORD Show, ReservedSize; PVOID ReservedData; HANDLE Input, Output, Error; } STARTUP_;
typedef struct { HANDLE Process, Thread; DWORD ProcessId, ThreadId; } PROCESS_;
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR, STARTUP_ *, PROCESS_ *);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);

#define ROUNDS              20
#define CHILD_EXIT_CODE     77
#define FOREVER             0xFFFFFFFFu

static int g_passed, g_failed;
static VOID (WINAPI *g_take)(void);
static VOID (WINAPI *g_release)(void);
static BOOL (WINAPI *g_make)(HANDLE hasBegun, HANDLE mayEnd);
static HANDLE g_isTaken, g_mayRelease, g_isThrough, g_hasBegun, g_mayEnd, g_isMade;
static LONG volatile g_makers;

static void Emit(const char *text)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD length = 0, written;
    int attempt;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", 0x40000000UL, 0, NULL, 3, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) { WriteFile(port, text, length, &written, NULL); CloseHandle(port); }
}

static void Check(BOOL isRight, const char *passed, const char *failed)
{
    if (isRight) g_passed++; else g_failed++;
    Emit(isRight ? passed : failed);
}

static DWORD WINAPI WaitingThread(PVOID event)     { WaitForSingleObject((HANDLE)event, FOREVER); return 0; }
static DWORD WINAPI HoldingThread(PVOID unused)
{
    (void)unused;
    g_take();
    SetEvent(g_isTaken);
    WaitForSingleObject(g_mayRelease, FOREVER);
    g_release();
    return 0;
}
static DWORD WINAPI SecondThread(PVOID unused)
{
    (void)unused;
    g_take();
    g_release();
    SetEvent(g_isThrough);
    return 0;
}

static DWORD WINAPI MakingThread(PVOID isThrough)
{
    if (g_make(g_hasBegun, g_mayEnd)) InterlockedExchange(&g_makers, g_makers + 1);
    SetEvent((HANDLE)isThrough);
    return 0;
}

static BOOL LoadLock(void)
{
    HMODULE dll = LoadLibraryW(L"PENDTEST.DLL");
    if (dll == NULL) return FALSE;
    *(FARPROC *)&g_take = GetProcAddress(dll, "PendTake");
    *(FARPROC *)&g_release = GetProcAddress(dll, "PendRelease");
    *(FARPROC *)&g_make = GetProcAddress(dll, "PendMake");
    return g_take != NULL && g_release != NULL && g_make != NULL;
}

static BOOL IsChild(void)
{
    const WCHAR *text = GetCommandLineW();
    for (; *text != 0; text++)
        if (text[0] == '/' && text[1] == 'c' && text[2] == 'h') return TRUE;
    return FALSE;
}

/* The child ends with a thread that holds the lock and one that is making the thing. */
static void Child(void)
{
    if (!LoadLock()) ExitProcess(1);
    g_isTaken = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mayRelease = CreateEventW(NULL, TRUE, FALSE, NULL);           /* never set */
    g_hasBegun = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mayEnd = CreateEventW(NULL, TRUE, FALSE, NULL);               /* never set */
    CreateThread(NULL, 0, HoldingThread, NULL, 0, NULL);
    CreateThread(NULL, 0, MakingThread, g_mayEnd, 0, NULL);
    WaitForSingleObject(g_isTaken, FOREVER);
    WaitForSingleObject(g_hasBegun, FOREVER);
    ExitProcess(CHILD_EXIT_CODE);
}

static void TestOnlyThread(void)
{
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL), thread;
    BOOL before = ExCoreIsOnlyThread(), during, after;
    int i;
    thread = CreateThread(NULL, 0, WaitingThread, event, 0, NULL);
    during = ExCoreIsOnlyThread();
    SetEvent(event);
    WaitForSingleObject(thread, FOREVER);
    for (i = 0, after = FALSE; i < 200 && !after; i++) { after = ExCoreIsOnlyThread(); if (!after) Sleep(5); }
    CloseHandle(thread);
    CloseHandle(event);
    Check(before && !during && after, "PENDTEST: PASS only-thread\r\n", "PENDTEST: FAIL only-thread\r\n");
}

static void TestLock(void)
{
    HANDLE holder, second;
    BOOL waits, gets;
    g_isTaken = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mayRelease = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_isThrough = CreateEventW(NULL, TRUE, FALSE, NULL);
    holder = CreateThread(NULL, 0, HoldingThread, NULL, 0, NULL);
    WaitForSingleObject(g_isTaken, FOREVER);
    second = CreateThread(NULL, 0, SecondThread, NULL, 0, NULL);
    waits = WaitForSingleObject(g_isThrough, 700) != 0;
    SetEvent(g_mayRelease);
    gets = WaitForSingleObject(g_isThrough, 5000) == 0;
    WaitForSingleObject(holder, 5000);
    WaitForSingleObject(second, 5000);
    Check(waits && gets, "PENDTEST: PASS lock-held\r\n", "PENDTEST: FAIL lock-held\r\n");
}

static void TestOnce(void)
{
    HANDLE maker, second, makerIsThrough = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL waits, goesOn;
    g_hasBegun = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mayEnd = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_isMade = CreateEventW(NULL, TRUE, FALSE, NULL);
    maker = CreateThread(NULL, 0, MakingThread, makerIsThrough, 0, NULL);
    WaitForSingleObject(g_hasBegun, FOREVER);
    second = CreateThread(NULL, 0, MakingThread, g_isMade, 0, NULL);
    waits = WaitForSingleObject(g_isMade, 700) != 0;
    SetEvent(g_mayEnd);
    goesOn = WaitForSingleObject(g_isMade, 5000) == 0 && WaitForSingleObject(makerIsThrough, 5000) == 0;
    WaitForSingleObject(maker, 5000);
    WaitForSingleObject(second, 5000);
    Check(waits && goesOn && g_makers == 1, "PENDTEST: PASS made-once\r\n", "PENDTEST: FAIL made-once\r\n");
}

static void TestEnd(void)
{
    static WCHAR command[300];
    static const WCHAR argument[] = L"\" /child";
    STARTUP_ startup;
    PROCESS_ child;
    BYTE *bytes = (BYTE *)&startup;
    DWORD length, code = 0, i;
    int round, ended = 0;

    command[0] = '"';
    length = 1 + GetModuleFileNameW(NULL, command + 1, 280);
    for (i = 0; argument[i] != 0; i++) command[length + i] = argument[i];
    command[length + i] = 0;
    for (round = 0; round < ROUNDS; round++) {
        for (i = 0; i < sizeof(startup); i++) bytes[i] = 0;
        startup.Size = sizeof(startup);
        if (!CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child)) break;
        if (WaitForSingleObject(child.Process, 20000) == 0 && GetExitCodeProcess(child.Process, &code) && code == CHILD_EXIT_CODE) ended++;
        else TerminateProcess(child.Process, 99);
        CloseHandle(child.Process);
        CloseHandle(child.Thread);
        if (ended != round + 1) break;
    }
    Check(ended == ROUNDS, "PENDTEST: PASS ended\r\n", "PENDTEST: FAIL ended: the process stays\r\n");
}

void start(void)
{
    if (IsChild()) Child();
    TestOnlyThread();
    if (LoadLock()) {
        TestLock();
        TestOnce();
        TestEnd();
    } else Check(FALSE, "", "PENDTEST: FAIL no PENDTEST.DLL\r\n");
    Emit(g_failed == 0 ? "PENDTEST: RESULT every check passed\r\n" : "PENDTEST: RESULT checks failed\r\n");
    ExitProcess((UINT)g_failed);
}
#endif
