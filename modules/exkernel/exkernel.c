/*===========================================================================
  exkernel.c -- ExKernel.dll, the kernel32.dll extension module of ExWrapper.

  This module implements the process-, module- and system-information
  functions that kernel32.dll gained after the Windows 2000 release, so that
  software written against Windows XP / Server 2003 can run on Windows 2000.
  Every function is a genuine reimplementation built from primitives that
  Windows 2000 already provides -- there are no stubs and no fake successes.

  Batch 1 (this file) covers nine kernel32 additions:

      GetProcessId                     GetModuleHandleExW
      GetProcessHandleCount            GetModuleHandleExA
      CheckRemoteDebuggerPresent       GetNativeSystemInfo
      IsWow64Process                   GetSystemWindowsDirectoryW
                                       GetSystemWindowsDirectoryA

  The exported names (see exkernel.def) are the exact, undecorated Win32 names
  so that an application resolves them with GetProcAddress, or has its import
  table redirected to this module, with no source changes.

  Shared plumbing -- resolving ntdll routines, converting ANSI<->Unicode
  through the system code page, and translating NTSTATUS to Win32 errors --
  comes from ExCore.dll, which this module imports. That keeps locale handling
  and native-call conventions identical across the whole suite.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 primitives this module builds on. All of them exist on the original
  Windows 2000 release.
---------------------------------------------------------------------------*/
__declspec(dllimport) VOID    WINAPI GetSystemInfo(LPSYSTEM_INFO lpSystemInfo);
__declspec(dllimport) UINT    WINAPI GetSystemWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize);
__declspec(dllimport) UINT    WINAPI GetSystemWindowsDirectoryA(LPSTR lpBuffer, UINT uSize);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR lpModuleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI SystemTimeToFileTime(const SYSTEMTIME *lpSystemTime, LPFILETIME lpFileTime);
__declspec(dllimport) BOOL    WINAPI FileTimeToSystemTime(const FILETIME *lpFileTime, LPSYSTEMTIME lpSystemTime);
__declspec(dllimport) DWORD   WINAPI GetTimeZoneInformation(LPTIME_ZONE_INFORMATION lpTimeZoneInformation);
__declspec(dllimport) VOID    WINAPI GlobalMemoryStatus(PVOID lpBuffer);

#define ERROR_NOT_SUPPORTED 50

/* MEMORYSTATUS for GlobalMemoryStatus (32-bit layout). */
typedef struct _MEMORYSTATUS {
    DWORD  dwLength;
    DWORD  dwMemoryLoad;
    SIZE_T dwTotalPhys;
    SIZE_T dwAvailPhys;
    SIZE_T dwTotalPageFile;
    SIZE_T dwAvailPageFile;
    SIZE_T dwTotalVirtual;
    SIZE_T dwAvailVirtual;
} MEMORYSTATUS;

/*---------------------------------------------------------------------------
  Flags accepted by GetModuleHandleEx. Values match the Windows SDK.
---------------------------------------------------------------------------*/
#define GET_MODULE_HANDLE_EX_FLAG_PIN                (0x00000001)
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT (0x00000002)
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS       (0x00000004)

/*===========================================================================
  Freestanding memory primitives (not exported). Provided in case the compiler
  emits implicit memcpy/memset calls for local aggregates.
===========================================================================*/
void *memcpy(void *dst, const void *src, unsigned int n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int value, unsigned int n)
{
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)value;
    return dst;
}

/*===========================================================================
  Small helper: resolve NtQueryInformationProcess once per call through
  ExCore. Three of our functions need it; centralising keeps them readable.
  Returns NULL (and leaves it to the caller to report the error) if the native
  routine is somehow unavailable.
===========================================================================*/
static PFN_NtQueryInformationProcess GetQueryProcessRoutine(void)
{
    return (PFN_NtQueryInformationProcess)
        ExCoreGetNtRoutine("NtQueryInformationProcess");
}

/*===========================================================================
  GetProcessId -- numeric process identifier of an open process handle.

  Implemented via ProcessBasicInformation, whose UniqueProcessId field is the
  PID. This is exactly how kernel32 implements it on later Windows versions.
===========================================================================*/
DWORD WINAPI ExKernelGetProcessId(HANDLE Process)
{
    PFN_NtQueryInformationProcess query = GetQueryProcessRoutine();
    PROCESS_BASIC_INFORMATION basicInfo;
    ULONG returnLength = 0;
    NTSTATUS status;

    if (query == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }

    status = query(Process, ProcessBasicInformation,
                   &basicInfo, sizeof(basicInfo), &returnLength);
    if (status < 0) {                 /* a negative NTSTATUS indicates failure */
        ExCoreSetLastErrorFromNtStatus(status);
        return 0;
    }
    return (DWORD)basicInfo.UniqueProcessId;
}

/*===========================================================================
  GetProcessHandleCount -- number of open handles owned by a process.

  Windows XP SP3's kernel32 (0x7C86210A), exactly: ProcessHandleCount (20)
  into a local, then the count through the caller's pointer -- which XP does
  not test (a NULL pointer faults there as on XP). A failed query leaves the
  pointer untouched and sets the error from the NTSTATUS.
===========================================================================*/
BOOL WINAPI ExKernelGetProcessHandleCount(HANDLE Process, PDWORD HandleCount)
{
    PFN_NtQueryInformationProcess query = GetQueryProcessRoutine();
    ULONG count = 0;
    NTSTATUS status;

    status = query(Process, ProcessHandleCount, &count, sizeof(count), NULL);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    *HandleCount = (DWORD)count;
    return TRUE;
}

/*===========================================================================
  CheckRemoteDebuggerPresent -- is a user-mode debugger attached to a process?

  Windows XP SP3's kernel32 (0x7C85AA22), exactly: a NULL process handle or
  a NULL result pointer is ERROR_INVALID_PARAMETER (the handle is tested
  before the kernel sees it); otherwise ProcessDebugPort (7) -- a non-zero
  port while a debugger is attached -- and TRUE.
===========================================================================*/
BOOL WINAPI ExKernelCheckRemoteDebuggerPresent(HANDLE Process, PBOOL DebuggerPresent)
{
    PFN_NtQueryInformationProcess query = GetQueryProcessRoutine();
    ULONG_PTR debugPort = 0;          /* pointer-sized: the port is a handle */
    NTSTATUS status;

    if (Process == NULL || DebuggerPresent == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    status = query(Process, ProcessDebugPort, &debugPort, sizeof(debugPort), NULL);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    *DebuggerPresent = (debugPort != 0) ? TRUE : FALSE;
    return TRUE;
}

/*===========================================================================
  GetModuleHandleExW -- obtain a module handle by name or by address, with
  explicit control over the module's reference count.
===========================================================================*/
BOOL WINAPI ExKernelGetModuleHandleExW(DWORD Flags, LPCWSTR ModuleName, HMODULE *Module)
{
    const DWORD validFlags = GET_MODULE_HANDLE_EX_FLAG_PIN
                           | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
                           | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS;
    HMODULE moduleHandle = NULL;

    /* Validate arguments exactly as the native function does. */
    if (Module == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *Module = NULL;
    if (Flags & ~validFlags) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* PIN and UNCHANGED_REFCOUNT are contradictory and may not be combined. */
    if ((Flags & GET_MODULE_HANDLE_EX_FLAG_PIN) &&
        (Flags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (Flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        /* ModuleName is an address inside a mapped module. VirtualQuery's
           AllocationBase is that module's base, i.e. its HMODULE. */
        MEMORY_BASIC_INFORMATION region;
        if (VirtualQuery((LPCVOID)ModuleName, &region, sizeof(region)) == 0 ||
            region.AllocationBase == NULL) {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
        moduleHandle = (HMODULE)region.AllocationBase;
    } else {
        /* Look up by name; a NULL name means the process's own image. */
        moduleHandle = GetModuleHandleW(ModuleName);
        if (moduleHandle == NULL) {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
    }

    /*
     * Reference-count handling:
     *   UNCHANGED_REFCOUNT -> return the handle, touch nothing.
     *   (default)          -> take one reference the caller later releases with
     *                         FreeLibrary, as documented.
     *   PIN                -> keep the module resident for the life of the
     *                         process. Windows 2000 has no pinning API, so we
     *                         emulate it with a reference that is never
     *                         released -- which gives the same guarantee.
     * A reference is taken by re-opening the module via LoadLibraryW, which
     * returns the identical base address and increments the load count.
     */
    if (!(Flags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) {
        WCHAR modulePath[MAX_PATH];
        if (GetModuleFileNameW(moduleHandle, modulePath, MAX_PATH) > 0) {
            HMODULE referenced = LoadLibraryW(modulePath);
            if (referenced != NULL)
                moduleHandle = referenced;
        }
        /* If the path cannot be retrieved we still return the located handle:
           the lookup succeeded, matching the native best-effort behaviour. */
    }

    *Module = moduleHandle;
    return TRUE;
}

/*===========================================================================
  GetModuleHandleExA -- ANSI wrapper over GetModuleHandleExW.

  The ANSI module name is converted to Unicode through the system code page so
  that a localized name resolves correctly on any language of Windows 2000.
===========================================================================*/
BOOL WINAPI ExKernelGetModuleHandleExA(DWORD Flags, LPCSTR ModuleName, HMODULE *Module)
{
    WCHAR wideName[MAX_PATH];

    /* With FROM_ADDRESS the "name" is actually an address, not text, so it is
       passed through untouched -- converting it would corrupt the pointer. */
    if (Flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)
        return ExKernelGetModuleHandleExW(Flags, (LPCWSTR)ModuleName, Module);

    if (Module == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* A NULL name keeps its meaning of "the calling process image". */
    if (ModuleName == NULL)
        return ExKernelGetModuleHandleExW(Flags, NULL, Module);

    if (ExCoreAnsiToWide(ModuleName, -1, wideName, MAX_PATH) == 0) {
        *Module = NULL;
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    return ExKernelGetModuleHandleExW(Flags, wideName, Module);
}

/*===========================================================================
  GetNativeSystemInfo -- hardware information unaffected by any emulation layer.

  Windows 2000 has no 64-bit edition and no WOW64 layer, so the native system
  information is identical to the ordinary system information.
===========================================================================*/
VOID WINAPI ExKernelGetNativeSystemInfo(LPSYSTEM_INFO SystemInfo)
{
    if (SystemInfo != NULL)
        GetSystemInfo(SystemInfo);
}

/*===========================================================================
  IsWow64Process -- is a process running under the WOW64 32-bit emulation?

  There is no 64-bit Windows 2000 and therefore no WOW64, so the answer is
  always FALSE. The function still validates its output pointer and reports
  success, exactly as the native function does on a 32-bit OS.
===========================================================================*/
BOOL WINAPI ExKernelIsWow64Process(HANDLE Process, PBOOL Wow64Process)
{
    (void)Process;
    if (Wow64Process == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *Wow64Process = FALSE;
    return TRUE;
}

/*===========================================================================
  GetSystemWindowsDirectoryW / ...A -- the shared Windows directory.

  The "system" Windows directory differs from the ordinary Windows directory
  under Terminal Services, where GetWindowsDirectory reports each user's
  private Windows folder. Windows 2000's kernel32 already exports both forms
  (they read the shared directory the kernel recorded at boot), so the
  augmented kernel32 keeps its own and these exports -- for callers that bind
  to ExKernel directly -- delegate to it rather than approximating it.
===========================================================================*/
UINT WINAPI ExKernelGetSystemWindowsDirectoryW(LPWSTR Buffer, UINT Size)
{
    return GetSystemWindowsDirectoryW(Buffer, Size);
}

UINT WINAPI ExKernelGetSystemWindowsDirectoryA(LPSTR Buffer, UINT Size)
{
    return GetSystemWindowsDirectoryA(Buffer, Size);
}

/*===========================================================================
  BATCH 2 -- runtime pointer encoding and system timing.
===========================================================================*/

/*---------------------------------------------------------------------------
  Pointer encoding: EncodePointer / DecodePointer and EncodeSystemPointer /
  DecodeSystemPointer are not ExKernel's. Windows XP's kernel32 forwards all
  four to ntdll (RtlEncodePointer, RtlDecodePointer, RtlEncodeSystemPointer,
  RtlDecodeSystemPointer), so a pointer encoded through either DLL's name
  decodes through the other's; ExWrapper keeps that: the augmented kernel32
  forwards the System names to ntdll, ExKernel's EncodePointer /
  DecodePointer exports (where an earlier augmented kernel32 points) forward
  to ntdll as well (exkernel.def), and the augmented ntdll forwards the four
  to ExNtdll -- one cookie per process, and the machine's cookie
  (SharedUserData->Cookie, set by ExNtos.sys) for the System forms
  (modules/exntdll/exntdll.c, "Pointer obfuscation").
---------------------------------------------------------------------------*/

/*---------------------------------------------------------------------------
  GetSystemTimes -- total idle, kernel and user time across all processors.

  Windows XP SP3's kernel32 (0x7C861EA6), exactly: one SYSTEM_PROCESSOR_
  PERFORMANCE_INFORMATION record (0x30 bytes) per processor the system has,
  in a buffer from the process heap; an answer of another length than asked
  for is STATUS_INTERNAL_ERROR; the three totals are each optional. (The
  version before this one summed into a static buffer that two threads
  calling at once would share.) As documented, kernel time includes idle.
---------------------------------------------------------------------------*/
#define SystemProcessorPerformanceInformation 8
#define EX_STATUS_NO_MEMORY                   ((NTSTATUS)0xC0000017L)
#define EX_STATUS_INTERNAL_ERROR              ((NTSTATUS)0xC00000E5L)

__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);

typedef struct _SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION {
    LARGE_INTEGER IdleTime;
    LARGE_INTEGER KernelTime;      /* includes IdleTime */
    LARGE_INTEGER UserTime;
    LARGE_INTEGER DpcTime;
    LARGE_INTEGER InterruptTime;
    ULONG         InterruptCount;
} SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION;

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(
    ULONG SystemInformationClass, PVOID SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength);

/* Store a 64-bit tick count into a FILETIME (both are 100-nanosecond units). */
static void StoreAsFileTime(LPFILETIME destination, LONGLONG ticks)
{
    if (destination != NULL) {
        destination->dwLowDateTime  = (DWORD)(ULONGLONG)ticks;
        destination->dwHighDateTime = (DWORD)((ULONGLONG)ticks >> 32);
    }
}

BOOL WINAPI ExKernelGetSystemTimes(LPFILETIME lpIdleTime,
                                   LPFILETIME lpKernelTime,
                                   LPFILETIME lpUserTime)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION *perProcessor;
    SYSTEM_INFO systemInfo;
    LONGLONG idleTotal = 0, kernelTotal = 0, userTotal = 0;
    ULONG processors, bufferSize, returnLength = 0, i;
    NTSTATUS status;

    /* One record per processor the system has, in a buffer of this call's
       own (XP: the process heap), so concurrent callers never share one. */
    GetSystemInfo(&systemInfo);
    processors = systemInfo.dwNumberOfProcessors;
    bufferSize = processors * (ULONG)sizeof(SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION);
    perProcessor = (SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION *)
        HeapAlloc(GetProcessHeap(), 0, bufferSize);
    if (perProcessor == NULL) {
        ExCoreSetLastErrorFromNtStatus(EX_STATUS_NO_MEMORY);
        return FALSE;
    }
    status = query(SystemProcessorPerformanceInformation, perProcessor, bufferSize, &returnLength);
    if (status >= 0 && returnLength != bufferSize)
        status = EX_STATUS_INTERNAL_ERROR;      /* XP: a short answer is an error */
    if (status >= 0) {
        for (i = 0; i < processors; i++) {
            idleTotal   += perProcessor[i].IdleTime.QuadPart;
            kernelTotal += perProcessor[i].KernelTime.QuadPart;   /* includes idle */
            userTotal   += perProcessor[i].UserTime.QuadPart;
        }
        /* Each result is optional. */
        StoreAsFileTime(lpIdleTime,   idleTotal);
        StoreAsFileTime(lpKernelTime, kernelTotal);
        StoreAsFileTime(lpUserTime,   userTotal);
    }
    HeapFree(GetProcessHeap(), 0, perProcessor);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  GetSystemRegistryQuota -- report the registry quota (the cap on the total
  size of the registry hives, and how much of it is currently used).

  Windows XP SP3's kernel32 (5.1.2600.5512, 7C862200), exactly:
  NtQuerySystemInformation(SystemRegistryQuotaInformation, &quota, 12, NULL);
  a failure is the status's Win32 error; on success each output whose pointer
  is not NULL gets its figure, and the answer is TRUE. The registry quota is
  Windows 2000's own kernel concept (class 37 is Windows 2000's too), so the
  figures are the machine's.
---------------------------------------------------------------------------*/
#define SystemRegistryQuotaInformation 37

typedef struct _SYSTEM_REGISTRY_QUOTA_INFORMATION {
    ULONG     RegistryQuotaAllowed;   /* the configured ceiling, in bytes   */
    ULONG     RegistryQuotaUsed;      /* how much of it is in use, in bytes  */
    ULONG_PTR PagedPoolSize;          /* paged-pool size backing the hives   */
} SYSTEM_REGISTRY_QUOTA_INFORMATION;

#define EXK_STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007AL)

BOOL WINAPI ExKernelGetSystemRegistryQuota(PDWORD pdwQuotaAllowed, PDWORD pdwQuotaUsed)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    SYSTEM_REGISTRY_QUOTA_INFORMATION quota;
    NTSTATUS status;

    if (query == NULL) {                      /* no ntdll service at all (cannot happen on Windows 2000) */
        ExCoreSetLastErrorFromNtStatus(EXK_STATUS_PROCEDURE_NOT_FOUND);
        return FALSE;
    }
    status = query(SystemRegistryQuotaInformation, &quota, sizeof(quota), NULL);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    if (pdwQuotaAllowed != NULL) *pdwQuotaAllowed = quota.RegistryQuotaAllowed;
    if (pdwQuotaUsed    != NULL) *pdwQuotaUsed    = quota.RegistryQuotaUsed;
    return TRUE;
}

/*---------------------------------------------------------------------------
  WTSGetActiveConsoleSessionId -- the session attached to the physical console.

  Windows 2000 has no Terminal Services fast-user-switching sessions in the
  Windows XP sense; all interactive work happens in the single console
  session, whose identifier is 0.
---------------------------------------------------------------------------*/
DWORD WINAPI ExKernelWTSGetActiveConsoleSessionId(void)
{
    return 0;
}

/*===========================================================================
  BATCH 3 -- the interlocked singly-linked list (SList).

  SList is a thread-safe LIFO stack whose head fits in eight bytes. Native
  Windows keeps it lock-free with a 64-bit compare-and-swap plus a kernel-
  assisted handler that absorbs the rare fault of a pop racing a free.

  Here we make the operations thread-safe with a lightweight global spinlock
  instead. The result is fully correct and, because the list is never read
  while another thread could be freeing a node, it has none of the lock-free
  design's pop-time fault window -- a good trade for a compatibility shim,
  where robustness matters more than lock-free throughput. Each operation holds
  the lock only for a few non-blocking instructions.
---------------------------------------------------------------------------*/
static LONG volatile g_slistSpinLock = 0;

/* Acquire/release a simple test-and-set spinlock. InterlockedExchange returns
   the previous value, so a returned 0 means we won ownership. */
static void SListAcquire(void)
{
    while (InterlockedExchange(&g_slistSpinLock, 1) != 0) {
        /* Spin. The lock is only ever held across a handful of instructions,
           none of which block, so the wait is always brief. */
    }
}
static void SListRelease(void)
{
    InterlockedExchange(&g_slistSpinLock, 0);
}

/* Reset a list head to empty. */
VOID WINAPI ExKernelInitializeSListHead(PSLIST_HEADER ListHead)
{
    if (ListHead != NULL)
        ListHead->Alignment = 0;          /* Next=NULL, Depth=0, Sequence=0 */
}

/* Push one element onto the front. Returns the previous first element (NULL if
   the list was empty), as documented. */
PSLIST_ENTRY WINAPI ExKernelInterlockedPushEntrySList(PSLIST_HEADER ListHead,
                                                      PSLIST_ENTRY ListEntry)
{
    PSLIST_ENTRY previousFirst;
    if (ListHead == NULL || ListEntry == NULL)
        return NULL;

    SListAcquire();
    previousFirst       = ListHead->s.Next;
    ListEntry->Next     = previousFirst;
    ListHead->s.Next    = ListEntry;
    ListHead->s.Depth   = (WORD)(ListHead->s.Depth + 1);
    ListHead->s.Sequence = (WORD)(ListHead->s.Sequence + 1);
    SListRelease();
    return previousFirst;
}

/* Pop the front element. Returns NULL when the list is empty. */
PSLIST_ENTRY WINAPI ExKernelInterlockedPopEntrySList(PSLIST_HEADER ListHead)
{
    PSLIST_ENTRY first;
    if (ListHead == NULL)
        return NULL;

    SListAcquire();
    first = ListHead->s.Next;
    if (first != NULL) {
        ListHead->s.Next  = first->Next;
        ListHead->s.Depth = (WORD)(ListHead->s.Depth - 1);
    }
    SListRelease();
    return first;
}

/* Remove every element at once and return the former head of the chain. */
PSLIST_ENTRY WINAPI ExKernelInterlockedFlushSList(PSLIST_HEADER ListHead)
{
    PSLIST_ENTRY first;
    if (ListHead == NULL)
        return NULL;

    SListAcquire();
    first             = ListHead->s.Next;
    ListHead->s.Next  = NULL;
    ListHead->s.Depth = 0;
    SListRelease();
    return first;
}

/* Current element count. */
WORD WINAPI ExKernelQueryDepthSList(PSLIST_HEADER ListHead)
{
    if (ListHead == NULL)
        return 0;
    return ListHead->s.Depth;
}

/*===========================================================================
  BATCH 4 -- thread, process and path queries.
===========================================================================*/

/*---------------------------------------------------------------------------
  GetThreadIOPendingFlag -- does a thread have an I/O request in flight?

  Answered by the native ThreadIsIoPending information class.
---------------------------------------------------------------------------*/
#define ThreadIsIoPending 16   /* 0x10 */

typedef NTSTATUS (WINAPI *PFN_NtQueryInformationThread)(
    HANDLE ThreadHandle, ULONG ThreadInformationClass,
    PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength);

BOOL WINAPI ExKernelGetThreadIOPendingFlag(HANDLE hThread, PBOOL lpIOIsPending)
{
    PFN_NtQueryInformationThread query =
        (PFN_NtQueryInformationThread)ExCoreGetNtRoutine("NtQueryInformationThread");
    ULONG pending = 0;
    NTSTATUS status;

    if (lpIOIsPending == NULL || query == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    status = query(hThread, ThreadIsIoPending, &pending, sizeof(pending), NULL);
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    *lpIOIsPending = (pending != 0) ? TRUE : FALSE;
    return TRUE;
}

/*
 * NOTE: IsProcessInJob is intentionally NOT provided. Its only primitive,
 * NtIsProcessInJob, was introduced in Windows XP; Windows 2000's kernel has
 * neither the ntdll export nor the underlying system service, and job
 * membership cannot be determined by any other documented means on W2K.
 * Rather than return a fabricated "not in a job" answer (which would be a
 * stub), the function is omitted, so that an application probing for it with
 * GetProcAddress correctly discovers it is unavailable -- exactly as it would
 * on a stock Windows 2000 -- and takes its own fallback path.
 */

/*---------------------------------------------------------------------------
  GetSystemWow64DirectoryW / ...A -- the 32-bit-on-64-bit system directory.

  Windows 2000 is a 32-bit operating system with no WOW64 layer, so there is
  no such directory. This is not a stub: it is exactly what the native
  function does when called on a 32-bit edition of Windows -- it fails with
  ERROR_CALL_NOT_IMPLEMENTED and returns zero.
---------------------------------------------------------------------------*/
UINT WINAPI ExKernelGetSystemWow64DirectoryW(LPWSTR lpBuffer, UINT uSize)
{
    (void)lpBuffer; (void)uSize;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
}
UINT WINAPI ExKernelGetSystemWow64DirectoryA(LPSTR lpBuffer, UINT uSize)
{
    (void)lpBuffer; (void)uSize;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
}

/*---------------------------------------------------------------------------
  CheckNameLegalDOS8Dot3W / ...A -- is a name a legal MS-DOS 8.3 name, and
  what is its OEM form?

  Windows XP SP3's kernel32 (5.1.2600.5512, CheckNameLegalDOS8Dot3W 7C861719,
  CheckNameLegalDOS8Dot3A 7C861959), exactly:
    * lpName or pbNameLegal NULL, lpOemName NULL with a non-zero OemNameSize,
      or OemNameSize above 0xFFFF: FALSE, ERROR_INVALID_PARAMETER;
    * the judgement is ntdll's: RtlIsNameLegalDOS8Dot3(name, the OEM form into
      a 12-byte buffer when lpOemName is given, &spacesFound) -- the file
      systems' own rule, in the machine's OEM code page;
    * a legal name: its OEM form (when asked for) copied to lpOemName with a
      NUL -- a buffer of fewer than Length + 1 bytes is FALSE with
      ERROR_INSUFFICIENT_BUFFER, before anything else is written -- and
      *pbNameContainsSpaces (when given) set;
    * *pbNameLegal set (TRUE or FALSE) and TRUE returned; for a name that is
      not legal *pbNameContainsSpaces is left as it was;
    * the A form converts the name as every kernel32 file function does --
      through the code page of the file functions (ANSI, or OEM after
      SetFileApisToOEM) into the thread's static Unicode string, a name too
      long for it failing with ERROR_FILENAME_EXCED_RANGE -- after the same
      argument checks, then is the W form.
  RtlIsNameLegalDOS8Dot3 is Windows 2000's own ntdll function: the rule is
  the machine's, in every language's OEM code page.
---------------------------------------------------------------------------*/
#define EXK_DOS83_OEM_BUFFER_BYTES   12          /* "FILENAME.EXT": 8 + 1 + 3     */
#define EXK_MAXIMUM_OEM_NAME_SIZE    0xFFFFu     /* a counted string's limit      */
#define EXK_TEB_STATIC_UNICODE       0xBF8       /* TEB.StaticUnicodeString       */
#define EXK_STATUS_BUFFER_OVERFLOW   ((NTSTATUS)0x80000005L)
#define ERROR_INSUFFICIENT_BUFFER_   122
#define ERROR_FILENAME_EXCED_RANGE_  206

typedef struct _EXK_COUNTED_STRING {             /* UNICODE_STRING / OEM_STRING / ANSI_STRING */
    USHORT Length;
    USHORT MaximumLength;
    PVOID  Buffer;
} EXK_COUNTED_STRING;

typedef VOID    (WINAPI *PFN_RtlInitCountedString)(EXK_COUNTED_STRING *destination, LPCVOID source);
typedef BOOLEAN (WINAPI *PFN_RtlIsNameLegalDOS8Dot3)(EXK_COUNTED_STRING *name, EXK_COUNTED_STRING *oemName,
                                                     BOOLEAN *nameContainsSpaces);
typedef NTSTATUS (WINAPI *PFN_Rtl8BitStringToUnicodeString)(EXK_COUNTED_STRING *destination,
                                                            EXK_COUNTED_STRING *source, BOOLEAN allocate);

__declspec(dllimport) BOOL WINAPI AreFileApisANSI(void);

/* Windows XP's Basep8BitStringToStaticUnicodeString (kernel32 7C80E104): a
   file name through the file functions' code page (ANSI, or OEM after
   SetFileApisToOEM) into the thread's static Unicode string. NULL, with the
   last error set, when it does not fit (ERROR_FILENAME_EXCED_RANGE) or cannot
   be converted. */
static EXK_COUNTED_STRING *ConvertFileNameToStaticUnicode(LPCSTR name)
{
    PFN_RtlInitCountedString initAnsi = (PFN_RtlInitCountedString)ExCoreGetNtRoutine("RtlInitAnsiString");
    PFN_Rtl8BitStringToUnicodeString toUnicode = (PFN_Rtl8BitStringToUnicodeString)ExCoreGetNtRoutine(
        AreFileApisANSI() ? "RtlAnsiStringToUnicodeString" : "RtlOemStringToUnicodeString");
    EXK_COUNTED_STRING narrow, *staticUnicode;
    NTSTATUS status;
    BYTE *teb;

    if (initAnsi == NULL || toUnicode == NULL) {
        ExCoreSetLastErrorFromNtStatus(EXK_STATUS_PROCEDURE_NOT_FOUND);
        return NULL;
    }
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(teb));
    staticUnicode = (EXK_COUNTED_STRING *)(teb + EXK_TEB_STATIC_UNICODE);
    initAnsi(&narrow, name);
    status = toUnicode(staticUnicode, &narrow, FALSE);
    if (status < 0) {
        if (status == EXK_STATUS_BUFFER_OVERFLOW) SetLastError(ERROR_FILENAME_EXCED_RANGE_);
        else ExCoreSetLastErrorFromNtStatus(status);
        return NULL;
    }
    return staticUnicode;
}

/* The argument checks both forms make first. */
static BOOL CheckNameLegalArgumentsValid(LPCVOID name, LPSTR oemName, DWORD oemNameSize, PBOOL nameLegal)
{
    if (name == NULL || nameLegal == NULL) return FALSE;
    if (oemName == NULL && oemNameSize != 0) return FALSE;
    return oemNameSize <= EXK_MAXIMUM_OEM_NAME_SIZE;
}

BOOL WINAPI ExKernelCheckNameLegalDOS8Dot3W(LPCWSTR lpName, LPSTR lpOemName,
                                            DWORD OemNameSize,
                                            PBOOL pbNameContainsSpaces,
                                            PBOOL pbNameLegal)
{
    PFN_RtlInitCountedString initUnicode = (PFN_RtlInitCountedString)ExCoreGetNtRoutine("RtlInitUnicodeString");
    PFN_RtlIsNameLegalDOS8Dot3 isNameLegal = (PFN_RtlIsNameLegalDOS8Dot3)ExCoreGetNtRoutine("RtlIsNameLegalDOS8Dot3");
    EXK_COUNTED_STRING unicodeName, oemForm, *oemFormWanted = NULL;
    CHAR oemBuffer[EXK_DOS83_OEM_BUFFER_BYTES];
    BOOLEAN spacesFound = FALSE, legal;

    if (!CheckNameLegalArgumentsValid(lpName, lpOemName, OemNameSize, pbNameLegal)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (initUnicode == NULL || isNameLegal == NULL) {
        ExCoreSetLastErrorFromNtStatus(EXK_STATUS_PROCEDURE_NOT_FOUND);
        return FALSE;
    }
    if (lpOemName != NULL) {                  /* the OEM form only when it is wanted */
        oemForm.Length = 0;
        oemForm.MaximumLength = EXK_DOS83_OEM_BUFFER_BYTES;
        oemForm.Buffer = oemBuffer;
        oemFormWanted = &oemForm;
    }
    initUnicode(&unicodeName, lpName);
    legal = isNameLegal(&unicodeName, oemFormWanted, &spacesFound);
    if (legal) {
        if (oemFormWanted != NULL) {
            USHORT length = oemForm.Length, i;
            if (OemNameSize < (DWORD)length + 1) {   /* room for the name and its NUL */
                SetLastError(ERROR_INSUFFICIENT_BUFFER_);
                return FALSE;
            }
            for (i = 0; i < length; i++) lpOemName[i] = oemBuffer[i];
            lpOemName[length] = 0;
        }
        if (pbNameContainsSpaces != NULL) *pbNameContainsSpaces = spacesFound;
    }
    *pbNameLegal = legal;
    return TRUE;
}

BOOL WINAPI ExKernelCheckNameLegalDOS8Dot3A(LPCSTR lpName, LPSTR lpOemName,
                                            DWORD OemNameSize,
                                            PBOOL pbNameContainsSpaces,
                                            PBOOL pbNameLegal)
{
    EXK_COUNTED_STRING *unicodeName;

    if (!CheckNameLegalArgumentsValid(lpName, lpOemName, OemNameSize, pbNameLegal)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    unicodeName = ConvertFileNameToStaticUnicode(lpName);
    if (unicodeName == NULL) return FALSE;    /* the last error says why */
    return ExKernelCheckNameLegalDOS8Dot3W((LPCWSTR)unicodeName->Buffer, lpOemName, OemNameSize,
                                           pbNameContainsSpaces, pbNameLegal);
}

/*===========================================================================
  BATCH 5 -- time-zone conversion.

  TzSpecificLocalTimeToSystemTime converts a wall-clock (local) time in a given
  time zone to the corresponding universal time (UTC). The hard part is
  deciding whether the supplied local time falls in daylight-saving time, which
  means turning the zone's recurring transition rules ("the first Sunday of
  April", "the last Sunday of October") into concrete dates for that year.
  Everything here is computed directly; nothing is approximated.
===========================================================================*/

/* Days in a month, accounting for leap years. */
static int DaysInMonth(int month, int year)
{
    static const int base[] = { 31,28,31,30,31,30,31,31,30,31,30,31 };
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0))
        return 29;
    return base[month - 1];
}

/* Day of week for a date (0 = Sunday), by Sakamoto's method. */
static int DayOfWeek(int year, int month, int day)
{
    static const int monthTerm[] = { 0,3,2,5,0,3,5,1,4,6,2,4 };
    if (month < 3) year -= 1;
    return (year + year/4 - year/100 + year/400 + monthTerm[month - 1] + day) % 7;
}

/*
 * Resolve a TIME_ZONE transition SYSTEMTIME to the concrete day-of-month in a
 * particular year. The rule is "the wDay-th wDayOfWeek of wMonth", where wDay
 * 1-4 selects that occurrence and 5 means the last occurrence in the month.
 * Returns 0 when the rule is unused (wMonth == 0, i.e. the zone has no DST).
 */
static int ResolveTransitionDay(const SYSTEMTIME *rule, int year)
{
    int firstDayOfWeek, day, lastDayOfMonth;

    if (rule->wMonth == 0)
        return 0;

    firstDayOfWeek = DayOfWeek(year, rule->wMonth, 1);
    /* First date in the month whose weekday is wDayOfWeek. */
    day = 1 + ((rule->wDayOfWeek - firstDayOfWeek + 7) % 7);
    /* Advance to the requested occurrence. */
    day += (rule->wDay - 1) * 7;
    /* "Last occurrence" (wDay == 5) may run past the month end; step back. */
    lastDayOfMonth = DaysInMonth(rule->wMonth, year);
    while (day > lastDayOfMonth)
        day -= 7;
    return day;
}

/* Order two points in the same year as (month, day, hour, minute) tuples.
   Returns <0, 0 or >0 like a comparison. */
static long CompareMonthDayTime(int m1, int d1, int h1, int min1,
                                int m2, int d2, int h2, int min2)
{
    if (m1 != m2) return m1 - m2;
    if (d1 != d2) return d1 - d2;
    if (h1 != h2) return h1 - h2;
    return min1 - min2;
}

/* Decide whether a local time falls within daylight-saving time for a zone. */
static BOOL IsLocalTimeInDaylight(const TIME_ZONE_INFORMATION *tz,
                                  const SYSTEMTIME *local)
{
    int year = local->wYear;
    int daylightDay, standardDay;
    long afterDaylightStart, beforeStandardStart;

    /* No daylight rule -> always standard time. */
    if (tz->DaylightDate.wMonth == 0 || tz->StandardDate.wMonth == 0)
        return FALSE;

    daylightDay = ResolveTransitionDay(&tz->DaylightDate, year);
    standardDay = ResolveTransitionDay(&tz->StandardDate, year);

    /* Is local at or after the daylight start, and before the standard start? */
    afterDaylightStart = CompareMonthDayTime(
        local->wMonth, local->wDay, local->wHour, local->wMinute,
        tz->DaylightDate.wMonth, daylightDay,
        tz->DaylightDate.wHour, tz->DaylightDate.wMinute);
    beforeStandardStart = CompareMonthDayTime(
        local->wMonth, local->wDay, local->wHour, local->wMinute,
        tz->StandardDate.wMonth, standardDay,
        tz->StandardDate.wHour, tz->StandardDate.wMinute);

    if (tz->DaylightDate.wMonth < tz->StandardDate.wMonth) {
        /* Northern hemisphere: daylight is the interval between the two. */
        return (afterDaylightStart >= 0 && beforeStandardStart < 0) ? TRUE : FALSE;
    } else {
        /* Southern hemisphere: daylight wraps across the new year. */
        return (afterDaylightStart >= 0 || beforeStandardStart < 0) ? TRUE : FALSE;
    }
}

BOOL WINAPI ExKernelTzSpecificLocalTimeToSystemTime(
    const TIME_ZONE_INFORMATION *lpTimeZoneInformation,
    const SYSTEMTIME *lpLocalTime, LPSYSTEMTIME lpUniversalTime)
{
    TIME_ZONE_INFORMATION currentZone;
    const TIME_ZONE_INFORMATION *tz;
    FILETIME localFileTime;
    LONGLONG ticks;
    LONG totalBiasMinutes;

    if (lpLocalTime == NULL || lpUniversalTime == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* A NULL zone means "use the machine's current time zone". */
    if (lpTimeZoneInformation != NULL) {
        tz = lpTimeZoneInformation;
    } else {
        GetTimeZoneInformation(&currentZone);
        tz = &currentZone;
    }

    /* UTC = local + Bias + (daylight ? DaylightBias : StandardBias). */
    totalBiasMinutes = tz->Bias;
    if (IsLocalTimeInDaylight(tz, lpLocalTime))
        totalBiasMinutes += tz->DaylightBias;
    else
        totalBiasMinutes += tz->StandardBias;

    if (!SystemTimeToFileTime(lpLocalTime, &localFileTime)) {
        /* SystemTimeToFileTime already set a sensible last-error. */
        return FALSE;
    }

    /* FILETIME counts 100-nanosecond ticks; add the bias (minutes -> ticks). */
    ticks = (LONGLONG)((ULONGLONG)localFileTime.dwLowDateTime |
                       ((ULONGLONG)localFileTime.dwHighDateTime << 32));
    ticks += (LONGLONG)totalBiasMinutes * 60 * 10000000;

    localFileTime.dwLowDateTime  = (DWORD)(ULONGLONG)ticks;
    localFileTime.dwHighDateTime = (DWORD)((ULONGLONG)ticks >> 32);

    return FileTimeToSystemTime(&localFileTime, lpUniversalTime);
}

/*===========================================================================
  BATCH 6 -- NUMA topology, Data Execution Prevention, remote debug break.

  Windows 2000 is a single-node (non-NUMA) operating system without Data
  Execution Prevention. The NUMA and DEP functions below return the answers
  that are *correct* for such a machine -- identical to what the same functions
  report on a non-NUMA, DEP-incapable Windows XP -- rather than failing. They
  are real implementations of the documented contract, not stubs.
===========================================================================*/

/*---------------------------------------------------------------------------
  NUMA topology now lives in exkernel_numa.c. The earlier draft here returned
  success for out-of-range node/processor arguments; the RE of XP's kernel32
  showed the native functions fail those with ERROR_INVALID_PARAMETER, so the
  faithful versions (which also back GetNumaProcessorMap / GetNumaAvailableMemory)
  were moved there and this draft removed to avoid a duplicate, less-accurate
  definition.
---------------------------------------------------------------------------*/

/* Data Execution Prevention: Windows XP SP3's functions in exkernel_dep.c. */

/*---------------------------------------------------------------------------
  DebugBreakProcess -- break into the debugger of another process.

  Windows XP SP3's kernel32 (5.1.2600.5512, 7C85B07E), exactly: ntdll's
  DbgUiIssueRemoteBreakin(Process); a failure is the status's Win32 error and
  FALSE, success TRUE. DbgUiIssueRemoteBreakin starts ntdll's
  DbgUiRemoteBreakin as a thread in the process (RtlCreateUserThread): it
  breaks into the debugger only when the process is being debugged or a
  kernel debugger is connected -- a process no debugger watches is left
  running, unharmed -- swallows the breakpoint when no debugger takes it after
  all, and ends itself (modules/exntdll/exntdll_debugbreak.c and
  tools/sysdll_routines.py, REMOTE_BREAKIN). Reached through the machine's
  ntdll, which the augmented ntdll gives both names.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *PFN_DbgUiIssueRemoteBreakin)(HANDLE Process);

BOOL WINAPI ExKernelDebugBreakProcess(HANDLE Process)
{
    PFN_DbgUiIssueRemoteBreakin issueRemoteBreakin =
        (PFN_DbgUiIssueRemoteBreakin)ExCoreGetNtRoutine("DbgUiIssueRemoteBreakin");
    NTSTATUS status = (issueRemoteBreakin != NULL) ? issueRemoteBreakin(Process)
                                                   : EXK_STATUS_PROCEDURE_NOT_FOUND;
    if (status < 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    return TRUE;
}

/* GetUserGeoID / SetUserGeoID (Windows XP's, over its geographical data) live
   in exkernel_geo.c with the rest of the geographical-location functions.
   RestoreLastError is not ExKernel's: Windows XP's kernel32 forwards it to
   ntdll's RtlRestoreLastWin32Error, and so does the augmented kernel32. */

/* NOTE: ConvertFiberToThread (Windows XP) lives in exkernel_fiber.c, with
   the thread state it relies on. Windows XP marks a converted thread with
   the TEB byte HasFiberData (offset 0xF76), which its ConvertThreadToFiber
   sets; NT_TIB.FiberData alone cannot tell, because a thread that was never
   converted holds NtTib.Version (0x1E00) in that union slot. The augmented
   kernel32 therefore repoints ConvertThreadToFiber (and DeleteFiber) at
   ExKernel as well, so the byte is kept exactly as Windows XP keeps it. */

/*===========================================================================
  DllEntry -- module entry point. ExCore does its own lazy initialisation on
  first use; at process attach, under the loader lock, ExKernel pins itself
  for the life of the process and looks up Terminal Services' object-name
  formatting (exkernel_createex.c), which Windows 2000's kernel32 resolves at
  start-up too.
===========================================================================*/
#define EXKERNEL_DLL_PROCESS_ATTACH 1
extern void ExKernelCreateExProcessAttach(void);

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == EXKERNEL_DLL_PROCESS_ATTACH) {
        /* kernel32's loader calls go through ExKernel once the Side-by-Side
           layer has started: mapped until the process ends
           (core/excore.c, ExCorePinModuleForProcessLifetime). */
        ExCorePinModuleForProcessLifetime((HMODULE)instance);
        ExKernelCreateExProcessAttach();
    }
    return TRUE;
}
