/*===========================================================================
  fibertest.c -- FIBERS.EXE: Windows XP's fiber conversion and IsGUIThread,
                 checked the same way on Windows XP and on Windows 2000.

  AnyDesk (9.8.5) imports two functions Windows 2000 lacks:
    * kernel32!ConvertFiberToThread -- which needs the per-thread state
      Windows XP keeps: the TEB byte HasFiberData (offset 0xF76), set by
      XP's ConvertThreadToFiber and read by XP's ConvertFiberToThread and
      DeleteFiber (ExKernel, modules/exkernel/exkernel_fiber.c; the augmented
      kernel32 repoints ConvertThreadToFiber and DeleteFiber there and
      forwards ConvertFiberToThread);
    * user32!IsGUIThread -- Windows XP's answer (ExUser, exuser.c).

  Every check below gives the same result on Windows XP SP3 as on Windows
  2000 with ExWrapper; a difference is a FAIL:
    never-converted-thread  ConvertFiberToThread on a thread that was never
                            converted: FALSE, ERROR_INVALID_PARAMETER (its
                            FiberData slot holds NtTib.Version, not NULL)
    convert-thread          ConvertThreadToFiber: the fiber, GetCurrentFiber,
                            GetFiberData and HasFiberData = 1
    fiber-record            the record: FiberData, ExceptionList, StackBase,
                            StackLimit
    switch-to-fiber         CreateFiber + SwitchToFiber there and back
    delete-other-fiber      DeleteFiber of another fiber releases its stack
    convert-back            ConvertFiberToThread: TRUE, FiberData NULL,
                            HasFiberData 0
    convert-back-twice      a second ConvertFiberToThread: FALSE,
                            ERROR_INVALID_PARAMETER
    convert-again           a thread converted back can be converted again
    fresh-thread            a new thread is not a fiber
    delete-current-fiber    DeleteFiber of the thread's own fiber ends the
                            thread with exit code 1
    isguithread             IsGUIThread(FALSE) and IsGUIThread(TRUE) on a
                            thread that never used the window manager: TRUE
                            both, and the thread is not converted by them
                            (Windows XP's code, see exuser.c)
  ConvertFiberToThread and IsGUIThread are looked up with GetProcAddress, so
  a system without them reports a FAIL instead of the loader's error box.
  "FIBERS: RESULT pass=<n> fail=<m>" ends the output (exit code: failures).
  Console and COM1, hand-formatted (no C runtime).
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) PVOID   WINAPI ConvertThreadToFiber(PVOID);
__declspec(dllimport) PVOID   WINAPI CreateFiber(SIZE_T, VOID (WINAPI *)(PVOID), PVOID);
__declspec(dllimport) VOID    WINAPI SwitchToFiber(PVOID);
__declspec(dllimport) VOID    WINAPI DeleteFiber(PVOID);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, PVOID, SIZE_T);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, PDWORD);

#define OPEN_EXISTING_            3UL
#define INFINITE_                 0xFFFFFFFFUL
#define ERROR_INVALID_PARAMETER_  87UL
#define MEM_FREE_                 0x10000UL

/* TEB fields (x86; the same offsets on Windows 2000 and Windows XP). */
#define TEB_EXCEPTION_LIST        0x00
#define TEB_STACK_BASE            0x04
#define TEB_STACK_LIMIT           0x08
#define TEB_FIBER_DATA            0x10
#define TEB_WIN32_THREAD_INFO     0x40
#define TEB_HAS_FIBER_DATA        0xF76   /* Windows XP's HasFiberData (BOOLEAN) */

/* The fiber record (the same on both systems), as DWORD indexes. */
#define FIBER_DATA_INDEX              0
#define FIBER_EXCEPTION_LIST_INDEX    1
#define FIBER_STACK_BASE_INDEX        2
#define FIBER_STACK_LIMIT_INDEX       3
#define FIBER_DEALLOCATION_STACK_INDEX 4

#define MAIN_FIBER_PARAMETER      ((PVOID)(ULONG_PTR)0x12345678)
#define SECOND_FIBER_PARAMETER    ((PVOID)(ULONG_PTR)0x2468ACE0)
#define CREATED_FIBER_PARAMETER   ((PVOID)(ULONG_PTR)0xCAFE0001)
#define WORKER_FIBER_PARAMETER    ((PVOID)(ULONG_PTR)0x0BADF00D)
#define DELETED_FIBER_EXIT_CODE   1UL

typedef BOOL (WINAPI *PFN_ConvertFiberToThread)(void);
typedef BOOL (WINAPI *PFN_IsGUIThread)(BOOL convert);

typedef struct {                  /* MEMORY_BASIC_INFORMATION (x86) */
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    DWORD  AllocationProtect;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
} MEMORY_REGION;

static PFN_ConvertFiberToThread g_convertFiberToThread;
static PFN_IsGUIThread          g_isGuiThread;

/*---------------------------------------------------------------------------
  The calling thread's TEB fields.
---------------------------------------------------------------------------*/
static BYTE *CurrentTeb(void)
{
    BYTE *teb;
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(teb));
    return teb;
}

static PVOID TebPointer(DWORD offset) { return *(PVOID *)(CurrentTeb() + offset); }
static BYTE  HasFiberData(void)       { return CurrentTeb()[TEB_HAS_FIBER_DATA]; }

/*---------------------------------------------------------------------------
  Output: console + COM1.
---------------------------------------------------------------------------*/
static char  g_line[400];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void FlushLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, 0x40000000 /* GENERIC_WRITE */, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void PutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    int shift;
    Put("0x");
    for (shift = 28; shift >= 0; shift -= 4) {
        char one[2];
        one[0] = digits[(value >> shift) & 15];
        one[1] = 0;
        Put(one);
    }
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void EndLine(void) { Put("\r\n"); FlushLine(); }

/* One check's verdict; the detail line says what was seen. */
static void Report(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Put(passed ? "FIBERS: PASS " : "FIBERS: FAIL ");
    Put(check);
}

/*---------------------------------------------------------------------------
  The fiber CreateFiber makes: records what it sees, then returns to the
  thread's main fiber (a fiber routine never returns).
---------------------------------------------------------------------------*/
static PVOID g_mainFiber;
static PVOID g_seenCurrentFiber, g_seenFiberData;
static BYTE  g_seenHasFiberData;

static VOID WINAPI CreatedFiberRoutine(PVOID parameter)
{
    (void)parameter;
    for (;;) {
        g_seenCurrentFiber = TebPointer(TEB_FIBER_DATA);
        g_seenFiberData    = *(PVOID *)g_seenCurrentFiber;
        g_seenHasFiberData = HasFiberData();
        SwitchToFiber(g_mainFiber);
    }
}

/*---------------------------------------------------------------------------
  Worker threads.
---------------------------------------------------------------------------*/
#define FRESH_THREAD_NOT_A_FIBER     0x600DUL
#define FRESH_THREAD_WRONG_ERROR     0xBAD1UL
#define FRESH_THREAD_CONVERTED       0xBAD2UL
#define CONVERSION_FAILED_EXIT_CODE  0xBAD3UL

static DWORD g_freshThreadLastError;

static DWORD WINAPI FreshThread(PVOID unused)
{
    (void)unused;
    SetLastError(0);
    if (g_convertFiberToThread()) return FRESH_THREAD_CONVERTED;
    g_freshThreadLastError = GetLastError();
    return g_freshThreadLastError == ERROR_INVALID_PARAMETER_ ? FRESH_THREAD_NOT_A_FIBER : FRESH_THREAD_WRONG_ERROR;
}

static DWORD WINAPI DeleteOwnFiberThread(PVOID unused)
{
    PVOID fiber;
    (void)unused;
    fiber = ConvertThreadToFiber(WORKER_FIBER_PARAMETER);
    if (fiber == NULL) return CONVERSION_FAILED_EXIT_CODE;
    DeleteFiber(fiber);                       /* ends this thread with exit code 1 */
    return 0;                                 /* never reached */
}

static PVOID g_guiInfoBefore, g_guiInfoAfterQuery, g_guiInfoAfterConvert;
static BOOL  g_guiAnswerQuery, g_guiAnswerConvert;

static DWORD WINAPI IsGuiThreadThread(PVOID unused)
{
    (void)unused;
    g_guiInfoBefore      = TebPointer(TEB_WIN32_THREAD_INFO);
    g_guiAnswerQuery     = g_isGuiThread(FALSE);
    g_guiInfoAfterQuery  = TebPointer(TEB_WIN32_THREAD_INFO);
    g_guiAnswerConvert   = g_isGuiThread(TRUE);
    g_guiInfoAfterConvert = TebPointer(TEB_WIN32_THREAD_INFO);
    return 0;
}

/* Runs a worker to its end; returns its exit code (0xFFFFFFFF if it could
   not be started). */
static DWORD RunThread(DWORD (WINAPI *routine)(PVOID))
{
    DWORD threadId, exitCode = 0xFFFFFFFFUL;
    HANDLE thread = CreateThread(NULL, 0, routine, NULL, 0, &threadId);
    if (thread == NULL) return exitCode;
    WaitForSingleObject(thread, INFINITE_);
    GetExitCodeThread(thread, &exitCode);
    CloseHandle(thread);
    return exitCode;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckFiberConversion(void)
{
    PVOID fiber, created, createdStack, versionSlot;
    PVOID exceptionListNow, stackBaseNow, stackLimitNow;
    MEMORY_REGION region;
    DWORD lastError;
    BOOL result;

    /* 1. A thread that was never converted. */
    versionSlot = TebPointer(TEB_FIBER_DATA);
    SetLastError(0);
    result = g_convertFiberToThread();
    lastError = GetLastError();
    Report(!result && lastError == ERROR_INVALID_PARAMETER_ && HasFiberData() == 0, "never-converted-thread");
    Put(" result="); PutHex((DWORD)result); Put(" error="); PutHex(lastError);
    Put(" FiberData slot="); PutHex((DWORD)(ULONG_PTR)versionSlot);
    EndLine();

    /* 2. ConvertThreadToFiber. */
    exceptionListNow = TebPointer(TEB_EXCEPTION_LIST);
    stackBaseNow     = TebPointer(TEB_STACK_BASE);
    stackLimitNow    = TebPointer(TEB_STACK_LIMIT);
    fiber = ConvertThreadToFiber(MAIN_FIBER_PARAMETER);
    Report(fiber != NULL && TebPointer(TEB_FIBER_DATA) == fiber && HasFiberData() == 1 &&
           *(PVOID *)fiber == MAIN_FIBER_PARAMETER, "convert-thread");
    Put(" fiber="); PutHex((DWORD)(ULONG_PTR)fiber);
    Put(" HasFiberData="); PutHex(HasFiberData());
    EndLine();
    if (fiber == NULL) return;
    g_mainFiber = fiber;

    /* 3. The record ConvertThreadToFiber filled. */
    Report(((PVOID *)fiber)[FIBER_DATA_INDEX] == MAIN_FIBER_PARAMETER &&
           ((PVOID *)fiber)[FIBER_EXCEPTION_LIST_INDEX] == exceptionListNow &&
           ((PVOID *)fiber)[FIBER_STACK_BASE_INDEX] == stackBaseNow &&
           ((PVOID *)fiber)[FIBER_STACK_LIMIT_INDEX] == stackLimitNow, "fiber-record");
    Put(" StackBase="); PutHex((DWORD)(ULONG_PTR)((PVOID *)fiber)[FIBER_STACK_BASE_INDEX]);
    Put(" StackLimit="); PutHex((DWORD)(ULONG_PTR)((PVOID *)fiber)[FIBER_STACK_LIMIT_INDEX]);
    EndLine();

    /* 4. A fiber of CreateFiber, there and back. */
    created = CreateFiber(0, CreatedFiberRoutine, CREATED_FIBER_PARAMETER);
    if (created != NULL) SwitchToFiber(created);
    Report(created != NULL && g_seenCurrentFiber == created && g_seenFiberData == CREATED_FIBER_PARAMETER &&
           g_seenHasFiberData == 1 && TebPointer(TEB_FIBER_DATA) == fiber, "switch-to-fiber");
    Put(" created="); PutHex((DWORD)(ULONG_PTR)created);
    Put(" seen="); PutHex((DWORD)(ULONG_PTR)g_seenCurrentFiber);
    EndLine();

    /* 5. DeleteFiber of another fiber releases its stack. */
    if (created != NULL) {
        createdStack = ((PVOID *)created)[FIBER_DEALLOCATION_STACK_INDEX];
        DeleteFiber(created);
        region.State = 0;
        VirtualQuery(createdStack, &region, sizeof(region));
        Report(region.State == MEM_FREE_ && TebPointer(TEB_FIBER_DATA) == fiber, "delete-other-fiber");
        Put(" stack="); PutHex((DWORD)(ULONG_PTR)createdStack);
        Put(" state="); PutHex(region.State);
        EndLine();
    } else {
        Report(FALSE, "delete-other-fiber");
        Put(" (no fiber was created)");
        EndLine();
    }

    /* 6. Back to a thread. */
    result = g_convertFiberToThread();
    Report(result && TebPointer(TEB_FIBER_DATA) == NULL && HasFiberData() == 0, "convert-back");
    Put(" result="); PutHex((DWORD)result);
    Put(" FiberData="); PutHex((DWORD)(ULONG_PTR)TebPointer(TEB_FIBER_DATA));
    EndLine();

    /* 7. Not a fiber any more. */
    SetLastError(0);
    result = g_convertFiberToThread();
    lastError = GetLastError();
    Report(!result && lastError == ERROR_INVALID_PARAMETER_, "convert-back-twice");
    Put(" result="); PutHex((DWORD)result); Put(" error="); PutHex(lastError);
    EndLine();

    /* 8. And a fiber again. */
    fiber = ConvertThreadToFiber(SECOND_FIBER_PARAMETER);
    Report(fiber != NULL && HasFiberData() == 1 && *(PVOID *)fiber == SECOND_FIBER_PARAMETER &&
           g_convertFiberToThread() && HasFiberData() == 0, "convert-again");
    Put(" fiber="); PutHex((DWORD)(ULONG_PTR)fiber);
    EndLine();
}

static void CheckThreads(void)
{
    DWORD exitCode;

    /* 9. A new thread is not a fiber (its FiberData slot holds NtTib.Version). */
    exitCode = RunThread(FreshThread);
    Report(exitCode == FRESH_THREAD_NOT_A_FIBER, "fresh-thread");
    Put(" exit="); PutHex(exitCode); Put(" error="); PutHex(g_freshThreadLastError);
    EndLine();

    /* 10. DeleteFiber of the thread's own fiber ends the thread. */
    exitCode = RunThread(DeleteOwnFiberThread);
    Report(exitCode == DELETED_FIBER_EXIT_CODE, "delete-current-fiber");
    Put(" exit="); PutHex(exitCode);
    EndLine();
}

static void CheckIsGuiThread(void)
{
    RunThread(IsGuiThreadThread);
    Report(g_guiAnswerQuery && g_guiAnswerConvert && g_guiInfoAfterQuery == g_guiInfoBefore &&
           g_guiInfoAfterConvert == g_guiInfoBefore, "isguithread");
    Put(" IsGUIThread(FALSE)="); PutHex((DWORD)g_guiAnswerQuery);
    Put(" IsGUIThread(TRUE)="); PutHex((DWORD)g_guiAnswerConvert);
    Put(" Win32ThreadInfo before="); PutHex((DWORD)(ULONG_PTR)g_guiInfoBefore);
    Put(" after="); PutHex((DWORD)(ULONG_PTR)g_guiInfoAfterConvert);
    EndLine();
}

void __stdcall start(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR user32Name[]   = { 'u','s','e','r','3','2','.','d','l','l', 0 };

    g_convertFiberToThread =
        (PFN_ConvertFiberToThread)GetProcAddress(LoadLibraryW(kernel32Name), "ConvertFiberToThread");
    g_isGuiThread = (PFN_IsGUIThread)GetProcAddress(LoadLibraryW(user32Name), "IsGUIThread");

    if (g_convertFiberToThread == NULL) {
        Report(FALSE, "kernel32-exports-ConvertFiberToThread");
        EndLine();
    } else {
        CheckFiberConversion();
        CheckThreads();
    }
    if (g_isGuiThread == NULL) {
        Report(FALSE, "user32-exports-IsGUIThread");
        EndLine();
    } else {
        CheckIsGuiThread();
    }

    Put("FIBERS: RESULT pass="); PutDecimal((DWORD)g_passed);
    Put(" fail="); PutDecimal((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
