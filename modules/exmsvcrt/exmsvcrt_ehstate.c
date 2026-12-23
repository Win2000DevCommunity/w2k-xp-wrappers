/*===========================================================================
  exmsvcrt_ehstate.c -- the per-thread state and the safeguards of
  ExMsvcrt's exception handlers (exmsvcrt_cxxeh.c, exmsvcrt_eh4.c).

  PER-THREAD STATE
  ----------------
  Windows Vista's C runtime keeps everything its C++ exception handler needs
  per thread in its _tiddata. Windows 2000's msvcrt has an older _tiddata
  (Visual C++ 6's) with part of those fields:

      +0x00  _tid            the thread's identifier
      +0x08  _terrno         what _errno() returns the address of
      +0x68  _terminate      set_terminate()
      +0x6C  _unexpected     set_unexpected()
      +0x70  _translator     _set_se_translator()
      +0x74  _curexception   the exception a catch block handles ("throw;")
      +0x78  _curcontext     and its context

  The handlers use the runtime's own _curexception / _curcontext, so a
  "throw;" inside a catch block is found whichever runtime's handler -- this
  module's for Visual C++ 2005 code, Windows 2000's __CxxFrameHandler for
  older code -- ran the catch block. The layout is not taken on trust: it is
  recognized once per process (RecognizeRuntimeThreadData) by finding the
  thread's identifier at +0x00 and the handlers set_terminate,
  set_unexpected and _set_se_translator install at +0x68, +0x6C and +0x70.
  An msvcrt with another layout gets the handlers' own fallback fields
  instead: everything still works, only "throw;" is not shared with the
  runtime's own handler.

  The fields Vista added are kept here, in a block per thread (a TLS slot
  allocated by the first thread that needs one, the block freed when its
  thread ends). A thread whose block cannot be allocated ends the process
  with the C runtime's own fatal error R6016 ("not enough space for thread
  data"), exactly as Vista's __getptd does.

  The translator is read through the runtime's own _set_se_translator, which
  needs no layout at all.

  GUARD COOKIE
  ------------
  The registrations ExMsvcrt links at fs:[0] for the duration of a catch
  block or a translator call carry a value XORed with their own address, as
  Vista's do with its __security_cookie. A registration that no longer
  carries it was overwritten (a stack overrun aiming at the exception chain),
  and the process is ended the way a /GS failure ends it: the exception
  STATUS_STACK_BUFFER_OVERRUN reported to the unhandled-exception filter,
  then TerminateProcess (Vista's __report_gsfailure).
===========================================================================*/
#include "excore.h"
#include "exmsvcrt_eh.h"

/*---------------------------------------------------------------------------
  Windows 2000 and the C runtime.
---------------------------------------------------------------------------*/
#define TLS_OUT_OF_INDEXES      ((DWORD)0xFFFFFFFF)
#define HEAP_ZERO_MEMORY        0x00000008
#define C_RUNTIME_THREAD_DATA_ERROR 16      /* _RT_THREAD: R6016 */

__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(volatile LONG *destination, LONG exchange,
                                                         LONG comparand);
__declspec(dllimport) DWORD WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL  WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) BOOL  WINAPI TlsFree(DWORD index);
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);
__declspec(dllimport) DWORD WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD WINAPI GetTickCount(void);
__declspec(dllimport) void  WINAPI GetSystemTimeAsFileTime(void *fileTime);
__declspec(dllimport) BOOL  WINAPI QueryPerformanceCounter(LONGLONG *counter);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL  WINAPI TerminateProcess(HANDLE process, UINT exitCode);
__declspec(dllimport) void *WINAPI SetUnhandledExceptionFilter(void *filter);
__declspec(dllimport) LONG  WINAPI UnhandledExceptionFilter(EX_EXCEPTION_POINTERS *pointers);

__declspec(dllimport) int * __cdecl _errno(void);
__declspec(dllimport) void  __cdecl _amsg_exit(int error);

/* The runtime's C++ handler setters and terminate() (C++ names). */
typedef void (__cdecl *EX_TERMINATE_HANDLER)(void);
__declspec(dllimport) EX_TERMINATE_HANDLER __cdecl RuntimeSetTerminate(EX_TERMINATE_HANDLER handler)
    __asm__("?set_terminate@@YAP6AXXZP6AXXZ@Z");
__declspec(dllimport) EX_TERMINATE_HANDLER __cdecl RuntimeSetUnexpected(EX_TERMINATE_HANDLER handler)
    __asm__("?set_unexpected@@YAP6AXXZP6AXXZ@Z");
__declspec(dllimport) EX_SE_TRANSLATOR __cdecl RuntimeSetSeTranslator(EX_SE_TRANSLATOR translator)
    __asm__("?_set_se_translator@@YAP6AXIPAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z");
__declspec(dllimport) __declspec(noreturn) void __cdecl RuntimeTerminate(void)
    __asm__("?terminate@@YAXXZ");

/*---------------------------------------------------------------------------
  The Windows 2000 runtime's per-thread data (see the header comment).
---------------------------------------------------------------------------*/
#define RUNTIME_THREAD_DATA_ERRNO           0x08    /* _terrno: _errno()'s address */
#define RUNTIME_THREAD_DATA_TERMINATE       0x68
#define RUNTIME_THREAD_DATA_UNEXPECTED      0x6C
#define RUNTIME_THREAD_DATA_TRANSLATOR      0x70
#define RUNTIME_THREAD_DATA_CURRENT_EXCEPTION 0x74
#define RUNTIME_THREAD_DATA_CURRENT_CONTEXT 0x78

#define LAYOUT_NOT_YET_RECOGNIZED   0
#define LAYOUT_WINDOWS_2000         1     /* the runtime's own fields are used */
#define LAYOUT_UNKNOWN              2     /* the fallback fields are used      */

static volatile LONG g_runtimeThreadDataLayout = LAYOUT_NOT_YET_RECOGNIZED;

/* The calling thread's _tiddata of the Windows 2000 runtime. */
static BYTE *RuntimeThreadData(void)
{
    return (BYTE *)_errno() - RUNTIME_THREAD_DATA_ERRNO;
}

/* Handlers installed for a moment only, to see where the runtime keeps
   them; never called. */
static void __cdecl ProbeTerminateHandler(void) { }
static void __cdecl ProbeUnexpectedHandler(void) { }
static void __cdecl ProbeTranslator(unsigned int code, EX_EXCEPTION_POINTERS *pointers)
{
    (void)code; (void)pointers;
}

/* Is the runtime's per-thread data the Windows 2000 layout? Each probe puts
   the thread's previous handler back at once. */
static LONG RecognizeRuntimeThreadData(void)
{
    BYTE *threadData = RuntimeThreadData();
    EX_TERMINATE_HANDLER previousHandler;
    EX_SE_TRANSLATOR previousTranslator;
    BOOL terminateFound, unexpectedFound, translatorFound;

    if (*(DWORD *)threadData != GetCurrentThreadId())
        return LAYOUT_UNKNOWN;

    previousHandler = RuntimeSetTerminate(ProbeTerminateHandler);
    terminateFound = *(void **)(threadData + RUNTIME_THREAD_DATA_TERMINATE) == (void *)ProbeTerminateHandler;
    RuntimeSetTerminate(previousHandler);

    previousHandler = RuntimeSetUnexpected(ProbeUnexpectedHandler);
    unexpectedFound = *(void **)(threadData + RUNTIME_THREAD_DATA_UNEXPECTED) == (void *)ProbeUnexpectedHandler;
    RuntimeSetUnexpected(previousHandler);

    previousTranslator = RuntimeSetSeTranslator(ProbeTranslator);
    translatorFound = *(void **)(threadData + RUNTIME_THREAD_DATA_TRANSLATOR) == (void *)ProbeTranslator;
    RuntimeSetSeTranslator(previousTranslator);

    return (terminateFound && unexpectedFound && translatorFound) ? LAYOUT_WINDOWS_2000 : LAYOUT_UNKNOWN;
}

static LONG RuntimeThreadDataLayout(void)
{
    LONG layout = g_runtimeThreadDataLayout;
    if (layout == LAYOUT_NOT_YET_RECOGNIZED) {
        layout = RecognizeRuntimeThreadData();       /* same answer on every thread */
        g_runtimeThreadDataLayout = layout;
    }
    return layout;
}

void **ExMsvcrtCurrentExceptionSlot(void)
{
    if (RuntimeThreadDataLayout() == LAYOUT_WINDOWS_2000)
        return (void **)(RuntimeThreadData() + RUNTIME_THREAD_DATA_CURRENT_EXCEPTION);
    return &ExMsvcrtEhThreadState()->currentExceptionFallback;
}

void **ExMsvcrtCurrentContextSlot(void)
{
    if (RuntimeThreadDataLayout() == LAYOUT_WINDOWS_2000)
        return (void **)(RuntimeThreadData() + RUNTIME_THREAD_DATA_CURRENT_CONTEXT);
    return &ExMsvcrtEhThreadState()->currentContextFallback;
}

/* The translator, through the runtime's setter: set none to learn the
   current one, then put it back (per thread, so nothing else can see the
   moment in between). */
EX_SE_TRANSLATOR ExMsvcrtCurrentTranslator(void)
{
    EX_SE_TRANSLATOR translator = RuntimeSetSeTranslator(NULL);
    RuntimeSetSeTranslator(translator);
    return translator;
}

/*---------------------------------------------------------------------------
  The fields Vista added, per thread.
---------------------------------------------------------------------------*/
/* The TLS slot of the per-thread blocks: allocated by the first thread that
   handles a C++ exception of new code, so a process that never does holds
   no slot (ExMsvcrt is loaded into nearly every process). */
static volatile LONG g_threadStateSlot = (LONG)TLS_OUT_OF_INDEXES;

static DWORD ThreadStateSlot(void)
{
    DWORD slot = (DWORD)g_threadStateSlot;
    if (slot == TLS_OUT_OF_INDEXES) {
        slot = TlsAlloc();
        if (slot != TLS_OUT_OF_INDEXES &&
            InterlockedCompareExchange(&g_threadStateSlot, (LONG)slot, (LONG)TLS_OUT_OF_INDEXES) !=
                (LONG)TLS_OUT_OF_INDEXES) {
            TlsFree(slot);                         /* another thread allocated one first */
        }
        slot = (DWORD)g_threadStateSlot;
    }
    return slot;
}

EX_EH_THREAD_STATE *ExMsvcrtEhThreadState(void)
{
    EX_EH_THREAD_STATE *state = NULL;
    DWORD slot = ThreadStateSlot();
    if (slot != TLS_OUT_OF_INDEXES) {
        state = (EX_EH_THREAD_STATE *)TlsGetValue(slot);
        if (state == NULL) {
            state = (EX_EH_THREAD_STATE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*state));
            if (state != NULL && !TlsSetValue(slot, state)) {
                HeapFree(GetProcessHeap(), 0, state);
                state = NULL;
            }
        }
    }
    if (state == NULL)
        _amsg_exit(C_RUNTIME_THREAD_DATA_ERROR);   /* does not return */
    return state;
}

/* The thread's block, freed as its thread ends. */
void ExMsvcrtEhThreadDetach(void)
{
    DWORD slot = (DWORD)g_threadStateSlot;
    EX_EH_THREAD_STATE *state;
    if (slot == TLS_OUT_OF_INDEXES)
        return;
    state = (EX_EH_THREAD_STATE *)TlsGetValue(slot);
    if (state != NULL) {
        TlsSetValue(slot, NULL);
        HeapFree(GetProcessHeap(), 0, state);
    }
}

void ExMsvcrtEhProcessDetach(void)
{
    DWORD slot = (DWORD)g_threadStateSlot;
    ExMsvcrtEhThreadDetach();                      /* the unloading thread's own */
    if (slot != TLS_OUT_OF_INDEXES) {
        g_threadStateSlot = (LONG)TLS_OUT_OF_INDEXES;
        TlsFree(slot);
    }
}

/*---------------------------------------------------------------------------
  The exception specification of an unexpected() call, for CallUnexpected
  (exmsvcrt_cxxeh.S): none may be pending when unexpected() is called, and
  its catch(...) block records the violated one for the rethrow to check.
---------------------------------------------------------------------------*/
void __cdecl ExMsvcrtBeginUnexpected(void)
{
    if (ExMsvcrtEhThreadState()->currentExceptionSpecification != NULL)
        ExMsvcrtInconsistency();
}

void __cdecl ExMsvcrtRecordExceptionSpecification(const EX_ES_TYPE_LIST *exceptionSpecification)
{
    ExMsvcrtEhThreadState()->currentExceptionSpecification = exceptionSpecification;
}

/*---------------------------------------------------------------------------
  The guard cookie (Visual C++ 2005's __security_init_cookie): the time,
  the process and thread, the tick count and the performance counter mixed;
  never the default value, never with a zero upper half.
---------------------------------------------------------------------------*/
#define DEFAULT_GUARD_COOKIE    0xBB40E64EUL

ULONG_PTR g_exMsvcrtGuardCookie = DEFAULT_GUARD_COOKIE;

static void InitializeGuardCookie(void)
{
    DWORD systemTime[2];
    LONGLONG performanceCounter = 0;
    ULONG_PTR cookie;

    GetSystemTimeAsFileTime(systemTime);
    cookie = systemTime[0] ^ systemTime[1];
    cookie ^= GetCurrentProcessId();
    cookie ^= GetCurrentThreadId();
    cookie ^= GetTickCount();
    QueryPerformanceCounter(&performanceCounter);
    cookie ^= (ULONG_PTR)(performanceCounter & 0xFFFFFFFF) ^ (ULONG_PTR)(performanceCounter >> 32);

    if (cookie == DEFAULT_GUARD_COOKIE)
        cookie = DEFAULT_GUARD_COOKIE + 1;
    else if ((cookie & 0xFFFF0000UL) == 0)
        cookie |= cookie << 16;
    g_exMsvcrtGuardCookie = cookie;
}

void ExMsvcrtEhProcessAttach(void)
{
    InitializeGuardCookie();
}

/*---------------------------------------------------------------------------
  A guard registration was overwritten (Vista's __report_gsfailure), found
  by ExMsvcrtCheckGuardCookie (exmsvcrt_cxxeh.S), which jumps here: the
  exception STATUS_STACK_BUFFER_OVERRUN, non-continuable, raised where the
  check was called from, is shown to the unhandled-exception filter
  (Dr. Watson or the debugger), then the process ends with that code. As in
  Vista's report, the registers say where, not why.
---------------------------------------------------------------------------*/
#define CONTEXT_I386_SIZE       0x2CC
#define CONTEXT_CONTROL_FLAGS   0x00010001UL    /* CONTEXT_i386 | CONTEXT_CONTROL */
#define CONTEXT_EBP_OFFSET      0xB4
#define CONTEXT_EIP_OFFSET      0xB8
#define CONTEXT_ESP_OFFSET      0xC4

typedef struct _EX_FAILURE_EXCEPTION_RECORD {
    DWORD code;
    DWORD flags;
    void *nestedRecord;
    void *address;
    DWORD parameterCount;
    ULONG_PTR parameters[15];
} EX_FAILURE_EXCEPTION_RECORD;

static EX_FAILURE_EXCEPTION_RECORD g_guardFailureRecord;
static DWORD g_guardFailureContext[CONTEXT_I386_SIZE / sizeof(DWORD)];

void __cdecl ExMsvcrtReportGuardFailure(void)
{
    EX_EXCEPTION_POINTERS pointers;
    BYTE *context = (BYTE *)g_guardFailureContext;
    void *failureAddress = __builtin_return_address(0);   /* after the check's call */

    g_guardFailureContext[0] = CONTEXT_CONTROL_FLAGS;
    *(void **)(context + CONTEXT_EIP_OFFSET) = failureAddress;
    *(void **)(context + CONTEXT_EBP_OFFSET) = __builtin_frame_address(0);
    *(void **)(context + CONTEXT_ESP_OFFSET) = __builtin_frame_address(0);
    g_guardFailureRecord.code = EX_STATUS_STACK_BUFFER_OVERRUN;
    g_guardFailureRecord.flags = EX_EXCEPTION_NONCONTINUABLE;
    g_guardFailureRecord.address = failureAddress;

    pointers.exceptionRecord = &g_guardFailureRecord;
    pointers.contextRecord = g_guardFailureContext;
    SetUnhandledExceptionFilter(NULL);        /* no filter of the program's in the way */
    UnhandledExceptionFilter(&pointers);
    TerminateProcess(GetCurrentProcess(), EX_STATUS_STACK_BUFFER_OVERRUN);
    for (;;) { }
}

/*---------------------------------------------------------------------------
  terminate() and _inconsistency.

  Windows 2000's terminate() calls the thread's terminate handler under an
  exception handler, then abort() -- Vista's does the same. Its
  _inconsistency calls an inconsistency hook first, which no Windows 2000
  program can set (__set_inconsistency is not exported), then terminate():
  so both come to terminate().
---------------------------------------------------------------------------*/
void __cdecl ExMsvcrtTerminate(void)
{
    RuntimeTerminate();
}

void __cdecl ExMsvcrtInconsistency(void)
{
    RuntimeTerminate();
}
