/*===========================================================================
  excore.h -- Shared declarations for the ExWrapper Windows 2000 API suite.

  ExWrapper brings Windows XP / Server 2003 era API functions to Windows 2000
  by implementing them with primitives that genuinely exist on Windows 2000
  (NT native calls, the Win32 functions W2K already ships, and the registry).
  Nothing here is a stub: every function is a working reimplementation.

  THE SUITE IS MODULAR
  --------------------
  One module per Windows system DLL we extend, over a single shared core:

      ExCore.dll     - this shared runtime (resolver, conversions, errors)
      ExKernel.dll   - the functions kernel32.dll gained after Windows 2000
      ExAdvapi.dll   - advapi32.dll additions        (future batch)
      ExNtdll.dll    - ntdll.dll additions           (future batch)
      ExUser.dll / ExGdi.dll / ExShell.dll / ...      (future batches)

  An application loads only the modules whose functions it actually calls, so
  a program that needs three kernel32 additions pulls in ExKernel + ExCore and
  nothing from the shell or GDI layers. Every module imports its shared
  plumbing from ExCore so that common behaviour is written and tested once.

  THIS HEADER
  -----------
  Because the cross-build is freestanding (no Windows SDK is available for the
  target), we declare the handful of Win32 types and native structures the
  suite needs ourselves. Keeping them in one shared header guarantees every
  module agrees on their layout. The declarations mirror the public Windows
  SDK exactly in size and field order.

  LOCALE / LANGUAGE INDEPENDENCE
  ------------------------------
  ExWrapper must behave identically on every localized Windows 2000 edition
  (English, Japanese, Russian, German, ...). The two rules that guarantee this
  live in ExCore and are used by all modules:

    1. Never hardcode a localized string or path; always obtain it from the
       OS (GetWindowsDirectory, the registry, ...), which returns the value in
       the machine's own language.
    2. Convert between ANSI and Unicode only through the system's active ANSI
       code page (CP_ACP) via ExCoreAnsiToWide / ExCoreWideToAnsi, never by
       assuming one byte equals one character. On a Japanese or Russian W2K
       the ANSI code page is a multi-byte or non-Latin encoding, and these
       helpers handle it correctly.
===========================================================================*/
#ifndef EXWRAPPER_EXCORE_H
#define EXWRAPPER_EXCORE_H

/*---------------------------------------------------------------------------
  Calling conventions and basic Win32 scalar types.
---------------------------------------------------------------------------*/
#define EXAPI    __declspec(dllimport)   /* symbols imported from ExCore.dll */
#define WINAPI   __stdcall               /* standard Win32 calling convention */

typedef void                 VOID;
typedef int                  BOOL;
typedef unsigned char        BYTE;
typedef unsigned char        BOOLEAN;
typedef unsigned char        UCHAR;
typedef unsigned short       WORD;
typedef unsigned short       WCHAR;       /* UTF-16 code unit */
typedef unsigned short       USHORT;
typedef short                SHORT;
typedef int                  INT;
typedef unsigned int         UINT;
typedef long                 LONG;        /* 32-bit on the i386 target */
typedef unsigned long        ULONG;
typedef unsigned long        DWORD;
typedef int                  NTSTATUS;    /* native status code */

typedef char                 CHAR;
typedef CHAR                *LPSTR;
typedef CHAR                *PSTR;
typedef const CHAR          *LPCSTR;
typedef const CHAR          *PCSTR;
typedef WCHAR               *LPWSTR;
typedef WCHAR               *PWSTR;
typedef const WCHAR         *LPCWSTR;
typedef const WCHAR         *PCWSTR;

typedef void                *PVOID;
typedef void                *LPVOID;
typedef const void          *LPCVOID;
typedef PVOID                HANDLE;
typedef HANDLE               HMODULE;     /* a loaded module's base address */
typedef HANDLE               HINSTANCE;

typedef BOOL                *PBOOL;
typedef DWORD               *PDWORD;
typedef DWORD               *LPDWORD;
typedef ULONG               *PULONG;
typedef UINT                *PUINT;

/* Pointer-sized integers (the target is strictly 32-bit). */
typedef unsigned long        ULONG_PTR;
typedef long                 LONG_PTR;
typedef ULONG_PTR            SIZE_T;

/* Message/callback parameter word and the callback calling convention. */
typedef LONG_PTR             LPARAM;
#define CALLBACK             __stdcall

/* 64-bit signed integer and the structures that carry 64-bit time values.
   LARGE_INTEGER mirrors the Win32 union exactly (low DWORD first on little
   endian), so .QuadPart and the split halves alias the same 8 bytes. */
typedef long long            LONGLONG;
typedef unsigned long long   ULONGLONG;
typedef union _LARGE_INTEGER {
    struct { DWORD LowPart; LONG HighPart; } u;
    LONGLONG QuadPart;
} LARGE_INTEGER;

typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME, *LPFILETIME;

/* Broken-down calendar time, and the time-zone description used to convert
   between local and universal time. Field layout matches the Win32 SDK. */
typedef struct _SYSTEMTIME {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
} SYSTEMTIME, *LPSYSTEMTIME;

typedef struct _TIME_ZONE_INFORMATION {
    LONG       Bias;            /* UTC = local + Bias (minutes)              */
    WCHAR      StandardName[32];
    SYSTEMTIME StandardDate;    /* when daylight time ends                   */
    LONG       StandardBias;    /* usually 0                                 */
    WCHAR      DaylightName[32];
    SYSTEMTIME DaylightDate;    /* when daylight time begins (wMonth 0 = none) */
    LONG       DaylightBias;    /* usually -60                               */
} TIME_ZONE_INFORMATION, *LPTIME_ZONE_INFORMATION;

/* Interlocked singly-linked list (SList). A node is just a forward link; the
   header packs the list head, element count and an ABA sequence number into
   eight bytes, 8-byte aligned, exactly as the Win32 SLIST_HEADER does on
   32-bit Windows. */
typedef struct _SLIST_ENTRY {
    struct _SLIST_ENTRY *Next;
} SLIST_ENTRY, *PSLIST_ENTRY;

typedef union _SLIST_HEADER {
    ULONGLONG Alignment;                 /* forces 8-byte size and alignment */
    struct {
        PSLIST_ENTRY Next;               /* first element (NULL when empty)   */
        WORD         Depth;              /* number of elements                */
        WORD         Sequence;           /* bumped on push, guards against ABA */
    } s;
} SLIST_HEADER, *PSLIST_HEADER;

/* A generic exported-function pointer, as returned by GetProcAddress. */
typedef INT (WINAPI *FARPROC)(void);

/*---------------------------------------------------------------------------
  Universal constants.
---------------------------------------------------------------------------*/
#define TRUE                 1
#define FALSE                0
#ifndef NULL
#  define NULL               ((void*)0)
#endif

#define MAX_PATH             260
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#define CP_ACP               0            /* the system's active ANSI code page */

/* A small selection of Win32 error codes the suite reports via SetLastError. */
#define ERROR_SUCCESS            0UL
#define ERROR_INVALID_PARAMETER  87UL
#define ERROR_INVALID_HANDLE     6UL
#define ERROR_MOD_NOT_FOUND      126UL
#define ERROR_INSUFFICIENT_BUFFER 122UL
#define ERROR_CALL_NOT_IMPLEMENTED 120UL

/*---------------------------------------------------------------------------
  Native structures we query through ntdll. Layout matches the Windows SDK /
  Windows 2000 kernel exactly; do not reorder fields.
---------------------------------------------------------------------------*/

/* Returned by GetSystemInfo / GetNativeSystemInfo. */
typedef struct _SYSTEM_INFO {
    WORD      wProcessorArchitecture;     /* PROCESSOR_ARCHITECTURE_INTEL == 0 */
    WORD      wReserved;
    DWORD     dwPageSize;
    LPVOID    lpMinimumApplicationAddress;
    LPVOID    lpMaximumApplicationAddress;
    ULONG_PTR dwActiveProcessorMask;
    DWORD     dwNumberOfProcessors;
    DWORD     dwProcessorType;
    DWORD     dwAllocationGranularity;
    WORD      wProcessorLevel;
    WORD      wProcessorRevision;
} SYSTEM_INFO, *LPSYSTEM_INFO;

/* Returned by VirtualQuery; used to map an address back to its module base. */
typedef struct _MEMORY_BASIC_INFORMATION {
    PVOID     BaseAddress;
    PVOID     AllocationBase;              /* module base for an image mapping */
    DWORD     AllocationProtect;
    SIZE_T    RegionSize;
    DWORD     State;
    DWORD     Protect;
    DWORD     Type;
} MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;

/*
 * PROCESS_BASIC_INFORMATION is what NtQueryInformationProcess returns for the
 * ProcessBasicInformation class. UniqueProcessId is the numeric PID; it is the
 * foundation of our GetProcessId implementation.
 */
typedef struct _PROCESS_BASIC_INFORMATION {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

/*
 * The subset of PROCESSINFOCLASS values the suite queries. These numeric
 * values are stable across NT versions, so they are valid on Windows 2000.
 */
#define ProcessBasicInformation   0    /* -> PROCESS_BASIC_INFORMATION       */
#define ProcessDebugPort          7    /* -> HANDLE (0 == no user debugger)  */
#define ProcessHandleCount        20   /* 0x14 -> ULONG open-handle count    */

/*
 * NtQueryInformationProcess, resolved from ntdll at run time. Declared here so
 * every module shares one signature. ReturnLength may be NULL.
 */
typedef NTSTATUS (WINAPI *PFN_NtQueryInformationProcess)(
    HANDLE   ProcessHandle,
    ULONG    ProcessInformationClass,
    PVOID    ProcessInformation,
    ULONG    ProcessInformationLength,
    PULONG   ReturnLength);

/*===========================================================================
  ExCore public API -- the shared services every module builds on.
  (Declared dllimport here; ExCore itself defines EXCORE_BUILD to export them.)
===========================================================================*/
/* When building ExCore the exports are published by excore.def with their
   plain, undecorated names (kernel32-style), so no dllexport decoration is
   applied here; other modules see them as dllimport. */
#ifdef EXCORE_BUILD
#  define EXCORE_API
#else
#  define EXCORE_API EXAPI
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * ExCoreInitialize
 *   Performs the suite's one-time, idempotent setup (locating ntdll). It is
 *   safe to call from any module at any time and is also triggered lazily by
 *   the other helpers, so modules rarely need to call it explicitly.
 *   Returns TRUE once the core is ready to serve requests.
 */
EXCORE_API BOOL WINAPI ExCoreInitialize(void);

/*
 * ExCoreGetNtRoutine
 *   Resolves an exported routine from ntdll.dll by name, e.g.
 *   "NtQueryInformationProcess". ntdll is always mapped into every process,
 *   so this never loads a new module. Returns NULL if the routine is absent
 *   on this build of Windows 2000 (the caller then reports a clean failure
 *   rather than crashing).
 */
EXCORE_API FARPROC WINAPI ExCoreGetNtRoutine(LPCSTR routineName);

/*
 * ExCoreAnsiToWide / ExCoreWideToAnsi
 *   Locale-correct conversion through the system ANSI code page (CP_ACP).
 *   These are the ONLY sanctioned way for a module to move between ANSI and
 *   Unicode, which is what makes ExWrapper work on every localized W2K.
 *
 *   sourceLength may be -1 to mean "the source is NUL-terminated; convert it
 *   and append a terminator". Otherwise exactly sourceLength units are
 *   converted and no terminator is added.
 *
 *   Returns the number of units written to the destination, or 0 on failure
 *   (GetLastError gives the reason, e.g. ERROR_INSUFFICIENT_BUFFER). Passing a
 *   NULL destination with destCapacity 0 returns the required size, exactly
 *   like the underlying Win32 conversion functions.
 */
EXCORE_API INT WINAPI ExCoreAnsiToWide(LPCSTR  source, INT sourceLength,
                                       LPWSTR  destination, INT destCapacity);
EXCORE_API INT WINAPI ExCoreWideToAnsi(LPCWSTR source, INT sourceLength,
                                       LPSTR   destination, INT destCapacity);

/*
 * ExCoreSetLastErrorFromNtStatus
 *   Translates a native NTSTATUS into the matching Win32 error code (via
 *   ntdll!RtlNtStatusToDosError), records it with SetLastError, and returns
 *   it. Modules call this on every native-call failure so that callers see
 *   the same GetLastError value the real XP function would have set.
 */
EXCORE_API DWORD WINAPI ExCoreSetLastErrorFromNtStatus(NTSTATUS status);

/*
 * ExCoreGuardedCall
 *   Runs routine(argument) with an exception handler around it, the way a
 *   __try { ... } __except (EXCEPTION_EXECUTE_HANDLER) block of Microsoft's
 *   compiler does in the Windows XP code the modules port: returns 0 when the
 *   routine returned, or the code of the exception that ended it -- the stack,
 *   EBP and the callee-saved registers are then as they were before the call.
 *   For code that reads or writes a caller's memory as XP's does inside
 *   __try (a bad pointer answers with the exception's code, typically turned
 *   into ERROR_NOACCESS) rather than ending the process.
 */
typedef void (__cdecl *EXCORE_GUARDED_ROUTINE)(void *argument);
EXCORE_API ULONG WINAPI ExCoreGuardedCall(EXCORE_GUARDED_ROUTINE routine, void *argument);

/*
 * ExCoreGuardedCallFiltered
 *   ExCoreGuardedCall with the exception filter of a
 *   __try { ... } __except (filter(GetExceptionCode())) block: the filter sees
 *   each exception's code first and answers as a Microsoft compiler's filter
 *   expression does --
 *       EXCORE_EXCEPTION_EXECUTE_HANDLER (1)     handled: the routine is
 *                                                abandoned and the code returned
 *       EXCORE_EXCEPTION_CONTINUE_SEARCH (0)     not ours: the exception goes on
 *                                                to the handlers further out
 *       EXCORE_EXCEPTION_CONTINUE_EXECUTION (-1) resumed where it was raised.
 *   For Windows XP code guarded by a filter -- the RPC runtime's
 *   RpcTryExcept (I_RpcExceptionFilter lets the fatal exceptions, an access
 *   violation or a stack overflow, reach the process's own handlers).
 */
#define EXCORE_EXCEPTION_EXECUTE_HANDLER       1
#define EXCORE_EXCEPTION_CONTINUE_SEARCH       0
#define EXCORE_EXCEPTION_CONTINUE_EXECUTION  (-1)
typedef LONG (WINAPI *EXCORE_EXCEPTION_FILTER)(ULONG exceptionCode);
EXCORE_API ULONG WINAPI ExCoreGuardedCallFiltered(EXCORE_GUARDED_ROUTINE routine, void *argument,
                                                  EXCORE_EXCEPTION_FILTER filter);

/*
 * ExCoreFormatA / ExCoreFormatW
 *   The shared printf-style formatting engine (see core/exformat.c). Each
 *   formats 'format' with the i386 argument block 'args' (a va_list cursor),
 *   writing up to 'limit' characters into 'buffer' (which may be NULL to only
 *   measure) and returning the full length the output would have. Every
 *   printf-family shim across the suite is a thin wrapper over these.
 */
EXCORE_API INT WINAPI ExCoreFormatA(CHAR  *buffer, INT limit, LPCSTR  format, CHAR *args);
EXCORE_API INT WINAPI ExCoreFormatW(WCHAR *buffer, INT limit, LPCWSTR format, CHAR *args);

/*
 * ExCoreFindImportSlot / ExCoreRedirectImport
 *   In-memory import redirection -- the one mechanism every module uses to
 *   route a single call site of a loaded image to an ExWrapper implementation
 *   without touching any file on disk.
 *
 *   ExCoreFindImportSlot returns the address of `module`'s import-address-table
 *   slot through which it calls `importedDllName`!`functionName` (module names
 *   compare case-insensitively; by-ordinal imports are never matched), or NULL.
 *
 *   ExCoreRedirectImport points that slot at `replacement` (atomically, so a
 *   concurrent caller sees either the old or the new target, both valid) and
 *   stores the previous target in *original -- before the slot leads to the
 *   replacement, which will need it. It is idempotent: when the slot already
 *   holds `replacement` it returns TRUE and leaves *original alone, so a repeated
 *   installation never records itself as "the original". Several threads may do
 *   it at once.
 */
EXCORE_API PVOID * WINAPI ExCoreFindImportSlot(HMODULE module, LPCSTR importedDllName,
                                               LPCSTR functionName);
EXCORE_API BOOL WINAPI ExCoreRedirectImport(HMODULE module, LPCSTR importedDllName,
                                            LPCSTR functionName, PVOID replacement,
                                            PVOID *original);

/*
 * ExCoreAskService
 *   Asks a part of the ExSvcHost service, which has the named pipe `pipeName`:
 *   one request, one answer of exactly `answerBytes` (core/exaskservice.c). 0 when
 *   the answer has come; ERROR_SERVICE_NOT_ACTIVE when nobody serves the pipe;
 *   otherwise what went wrong on the way. What the service thinks of the request
 *   is in the answer. `waitMilliseconds` is for a pipe that others keep busy; the
 *   service takes its time for the answer. The service sees the calling thread's
 *   identity, an impersonated one, too.
 */
EXCORE_API DWORD WINAPI ExCoreAskService(LPCWSTR pipeName, const void *request, DWORD requestBytes, void *answer,
                                         DWORD answerBytes, DWORD waitMilliseconds);

/*
 * ExCoreGetProcessImagePath
 *   The running executable's full Win32 path, as CreateProcess recorded it in
 *   PEB->ProcessParameters->ImagePathName. Returns a pointer into the process
 *   parameters (valid, read-only, for the life of the process; NOT necessarily
 *   NUL-terminated) and its length in characters, or NULL. It takes no lock, so
 *   unlike GetModuleFileNameW(NULL, ...) it is safe inside DllMain and inside
 *   the loader's own call paths.
 */
EXCORE_API LPCWSTR WINAPI ExCoreGetProcessImagePath(DWORD *lengthInCharacters);

/*
 * ExCoreIsOnlyThread
 *   Is the calling thread the only one the process has (left)? So it is for the
 *   thread that runs the DLLs' DLL_PROCESS_DETACH when the process ends.
 */
EXCORE_API BOOL WINAPI ExCoreIsOnlyThread(void);

/*
 * ExCorePinModuleForProcessLifetime
 *   Keeps a module mapped until the process ends (its loader entry's count
 *   becomes 0xFFFF, as Windows XP's LdrAddRefDll(LDR_ADDREF_DLL_PIN) sets
 *   it). For the modules that hold process-wide state -- ExCore, ExNtdll,
 *   ExKernel -- from their DllMain at process attach (see core/excore.c).
 */
EXCORE_API VOID WINAPI ExCorePinModuleForProcessLifetime(HMODULE module);

/*
 * ExCoreReportSessionChange / ExCoreWatchSessionChanges
 *   The record of Windows XP's session-change events -- logon, logoff, lock,
 *   unlock -- on Windows 2000 (include/exsession.h, core/exsession.c).
 *
 *   ExCoreReportSessionChange records one event (eventType: WTS_SESSION_LOGON
 *   and the other WTS_* codes; sessionId: the session it happened in). Only
 *   ExWinlogon, ExWrapper's winlogon notification package, reports. Returns
 *   TRUE once the event is recorded.
 *
 *   ExCoreWatchSessionChanges calls `callback` for every event recorded after
 *   the call, in order, on one watcher thread per process (started by the
 *   first call; every subscriber is called from it). Up to eight subscribers
 *   per process. Returns FALSE when the subscription could not be made.
 */
typedef VOID (WINAPI *EXCORE_SESSION_CHANGE_CALLBACK)(DWORD eventType, DWORD sessionId, PVOID context);
EXCORE_API BOOL WINAPI ExCoreReportSessionChange(DWORD eventType, DWORD sessionId);
EXCORE_API BOOL WINAPI ExCoreWatchSessionChanges(EXCORE_SESSION_CHANGE_CALLBACK callback, PVOID context);

/*
 * ExCoreRecordSessionUser / ExCoreReadSessionUser
 *   Who is logged on to a session, as Windows XP's terminal server keeps it
 *   from winlogon's logon and logoff (include/exsession.h, "THE USER OF EACH
 *   SESSION").
 *
 *   ExCoreRecordSessionUser records a logon (userName and domainName: the
 *   user as winlogon names them; the session becomes WTSActive) or, with
 *   userName NULL, the logoff (the session is back at the logon prompt:
 *   WTSConnected, no user). Only ExWinlogon records. Returns TRUE once
 *   recorded.
 *
 *   ExCoreReadSessionUser fills *user with the session's record; with no
 *   record -- nobody has logged on to the session since the machine started
 *   -- the session waits at the logon prompt (WTSConnected, empty names).
 *   Returns FALSE only when the record could not be read at all (the
 *   registry services missing); *user then holds the logon-prompt answer too.
 *   The type is EXSESSION_USER (include/exsession.h).
 */
struct _EXSESSION_USER;
EXCORE_API BOOL WINAPI ExCoreRecordSessionUser(DWORD sessionId, LPCWSTR userName, LPCWSTR domainName);
EXCORE_API BOOL WINAPI ExCoreReadSessionUser(DWORD sessionId, struct _EXSESSION_USER *user);

/*---------------------------------------------------------------------------
  ExSpinLockAcquire / ExSpinLockRelease -- a lock word for a few instructions
  of shared state, that cannot starve the thread holding it.

  A bare test-and-set loop ("while (InterlockedExchange(&lock, 1)) {}") is
  wrong on Windows 2000: on a one-processor machine a waiter of higher
  priority than the holder spins away its whole time slice while the holder
  cannot run, and Sleep(0) does not help (it yields only to threads of equal
  or higher priority) -- the waiter can spin until the balance-set manager
  boosts the starved holder, about four seconds later. This lock spins a few
  times with the processor's spin-wait hint (pause), which is all a contended
  lock ever needs on a multiprocessor; then gives its processor to any ready
  thread (SwitchToThread); and every sixteenth round sleeps one millisecond,
  which lets a holder of lower priority run.

  THE END OF A PROCESS. ExitProcess ends all other threads wherever they are,
  and the last one goes on into the DLLs' DLL_PROCESS_DETACH. A lock one of them
  held stays taken: who waited for it there would wait for ever, and the process
  would never be gone -- its window closed, still in the Task Manager. Windows'
  own critical sections do not wait any more then, and neither does this lock:
  the only thread left takes it over.

  ExSpinWait -- one round of such a wait, for anything another thread does in a
  few instructions. *rounds counts them and is 0 before the first. FALSE: this is
  the only thread left, and who was to end the wait is gone.

  ExOnceBegin / ExOnceEnd -- something a process makes once, on first use:

      static LONG volatile g_tableState;          (EX_ONCE_NOT_MADE)
      if (ExOnceBegin(&g_tableState)) {
          ... make the table ...
          ExOnceEnd(&g_tableState);
      }
      ... use the table ...

  One thread makes it, the others wait until it is made, by the rules above. When
  its maker was ended half way, the only thread left makes it again. Who only wants
  to use the thing if it is there asks ExOnceIsMade: what is read after a TRUE answer
  is what its maker wrote.
---------------------------------------------------------------------------*/
#ifndef EXWRAPPER_KERNEL_MODE
__declspec(dllimport) LONG __stdcall InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG __stdcall InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);
__declspec(dllimport) BOOL __stdcall SwitchToThread(void);
__declspec(dllimport) VOID __stdcall Sleep(DWORD milliseconds);

#define EX_SPIN_LOCK_SPINS_BEFORE_YIELD  64
#define EX_SPIN_LOCK_YIELDS_BEFORE_SLEEP 16

static __inline BOOL ExSpinWait(ULONG *rounds)
{
    ULONG round = ++*rounds;
    if (round < EX_SPIN_LOCK_SPINS_BEFORE_YIELD) {
        __asm__ __volatile__("pause");
    } else if ((round - EX_SPIN_LOCK_SPINS_BEFORE_YIELD) % EX_SPIN_LOCK_YIELDS_BEFORE_SLEEP ==
               EX_SPIN_LOCK_YIELDS_BEFORE_SLEEP - 1) {
        if (ExCoreIsOnlyThread()) return FALSE;
        Sleep(1);
    } else {
        SwitchToThread();
    }
    return TRUE;
}

static __inline void ExSpinLockAcquire(LONG volatile *lock)
{
    ULONG rounds = 0;
    while (InterlockedExchange(lock, 1) != 0)
        if (!ExSpinWait(&rounds)) return;               /* its holder is gone, and the word says "taken": by us */
}

static __inline void ExSpinLockRelease(LONG volatile *lock)
{
    InterlockedExchange(lock, 0);
}

#define EX_ONCE_NOT_MADE      0
#define EX_ONCE_IN_THE_MAKING 1
#define EX_ONCE_MADE          2

static __inline BOOL ExOnceBegin(LONG volatile *state)
{
    ULONG rounds = 0;
    for (;;) {
        LONG seen = InterlockedCompareExchange(state, EX_ONCE_IN_THE_MAKING, EX_ONCE_NOT_MADE);
        if (seen == EX_ONCE_NOT_MADE) return TRUE;
        if (seen == EX_ONCE_MADE) return FALSE;
        if (!ExSpinWait(&rounds)) return TRUE;
    }
}

static __inline void ExOnceEnd(LONG volatile *state)
{
    InterlockedExchange(state, EX_ONCE_MADE);           /* published after everything it stands for */
}

static __inline BOOL ExOnceIsMade(LONG volatile *state)
{
    return __atomic_load_n(state, __ATOMIC_ACQUIRE) == EX_ONCE_MADE;
}
#endif /* !EXWRAPPER_KERNEL_MODE */

#ifdef __cplusplus
}
#endif

#endif /* EXWRAPPER_EXCORE_H */
