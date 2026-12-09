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
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI SystemTimeToFileTime(const SYSTEMTIME *lpSystemTime, LPFILETIME lpFileTime);
__declspec(dllimport) BOOL    WINAPI FileTimeToSystemTime(const FILETIME *lpFileTime, LPSYSTEMTIME lpSystemTime);
__declspec(dllimport) DWORD   WINAPI GetTimeZoneInformation(LPTIME_ZONE_INFORMATION lpTimeZoneInformation);
__declspec(dllimport) VOID    WINAPI GlobalMemoryStatus(PVOID lpBuffer);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR lpModuleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
__declspec(dllimport) HANDLE  WINAPI CreateRemoteThread(HANDLE hProcess, PVOID lpThreadAttributes, SIZE_T dwStackSize, PVOID lpStartAddress, PVOID lpParameter, DWORD dwCreationFlags, PDWORD lpThreadId);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE hObject);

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
  Pointer encoding (EncodePointer / DecodePointer and their System variants).

  These obfuscate a pointer so that, for example, a function pointer stored in
  writable memory cannot be trivially overwritten with a useful value by an
  attacker. The only behavioural contract is:
     DecodePointer(EncodePointer(p)) == p
  together with the encoded form not being equal to the plain pointer. Native
  Windows XOR-rotates the pointer with a secret "cookie"; we reproduce exactly
  that algorithm.

  The per-process cookie is generated once from values that vary between
  process instances. The system cookie is a fixed constant so that every
  ExWrapper process agrees on it -- which is what lets EncodeSystemPointer in
  one process round-trip through DecodeSystemPointer in another. (Native
  Windows keeps the system cookie in SharedUserData, which Windows 2000 does
  not expose, so a shared constant is the faithful stand-in here.)
---------------------------------------------------------------------------*/
#define EXW_SYSTEM_COOKIE  0x5A3C96E1UL

static ULONG g_processCookie    = 0;
static BOOL  g_processCookieSet  = FALSE;

/* 32-bit rotates. The shift count is taken modulo 32; a count of 0 is returned
   unchanged (shifting a 32-bit value by 32 is undefined in C). */
static ULONG RotateRight32(ULONG value, ULONG count)
{
    count &= 31u;
    if (count == 0) return value;
    return (value >> count) | (value << (32 - count));
}
static ULONG RotateLeft32(ULONG value, ULONG count)
{
    count &= 31u;
    if (count == 0) return value;
    return (value << count) | (value >> (32 - count));
}

/* Build (once) a non-zero per-process cookie from process-specific values. */
static ULONG GetProcessCookie(void)
{
    if (!g_processCookieSet) {
        ULONG cookie = GetCurrentProcessId();
        cookie ^= GetTickCount();
        cookie = RotateLeft32(cookie, 13) ^ 0x9E3779B9UL;  /* golden-ratio mix */
        if (cookie == 0) cookie = 0xA5A5A5A5UL;            /* never zero       */
        g_processCookie = cookie;
        g_processCookieSet = TRUE;
    }
    return g_processCookie;
}

PVOID WINAPI ExKernelEncodePointer(PVOID pointer)
{
    ULONG cookie = GetProcessCookie();
    return (PVOID)(ULONG_PTR)RotateRight32(cookie ^ (ULONG)(ULONG_PTR)pointer, cookie);
}
PVOID WINAPI ExKernelDecodePointer(PVOID pointer)
{
    ULONG cookie = GetProcessCookie();
    return (PVOID)(ULONG_PTR)(RotateLeft32((ULONG)(ULONG_PTR)pointer, cookie) ^ cookie);
}
PVOID WINAPI ExKernelEncodeSystemPointer(PVOID pointer)
{
    return (PVOID)(ULONG_PTR)RotateRight32(
        EXW_SYSTEM_COOKIE ^ (ULONG)(ULONG_PTR)pointer, EXW_SYSTEM_COOKIE);
}
PVOID WINAPI ExKernelDecodeSystemPointer(PVOID pointer)
{
    return (PVOID)(ULONG_PTR)(
        RotateLeft32((ULONG)(ULONG_PTR)pointer, EXW_SYSTEM_COOKIE) ^ EXW_SYSTEM_COOKIE);
}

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

  The figures come straight from the kernel through
  NtQuerySystemInformation(SystemRegistryQuotaInformation); the registry quota
  is a genuine kernel concept on Windows 2000, so this is a faithful pass-through
  rather than an approximation. Either output pointer may be NULL.
---------------------------------------------------------------------------*/
#define SystemRegistryQuotaInformation 37

typedef struct _SYSTEM_REGISTRY_QUOTA_INFORMATION {
    ULONG     RegistryQuotaAllowed;   /* the configured ceiling, in bytes   */
    ULONG     RegistryQuotaUsed;      /* how much of it is in use, in bytes  */
    ULONG_PTR PagedPoolSize;          /* paged-pool size backing the hives   */
} SYSTEM_REGISTRY_QUOTA_INFORMATION;

BOOL WINAPI ExKernelGetSystemRegistryQuota(PDWORD pdwQuotaAllowed, PDWORD pdwQuotaUsed)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    SYSTEM_REGISTRY_QUOTA_INFORMATION quota;
    ULONG returnLength = 0;
    NTSTATUS status;

    if (query == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    quota.RegistryQuotaAllowed = 0;
    quota.RegistryQuotaUsed    = 0;
    quota.PagedPoolSize        = 0;
    status = query(SystemRegistryQuotaInformation, &quota, sizeof(quota), &returnLength);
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
  CheckNameLegalDOS8Dot3W / ...A -- is a name a valid classic 8.3 filename?

  A legal 8.3 name has a 1-8 character base, an optional '.' plus a 0-3
  character extension, and none of the characters DOS reserves. The function
  itself succeeds (returns TRUE) for any well-formed arguments; whether the
  name is legal is reported through pbNameLegal, and whether it contains
  spaces through pbNameContainsSpaces.
---------------------------------------------------------------------------*/
static BOOL IsIllegalDos83Char(WCHAR c)
{
    if (c < 0x20)                     /* control characters */
        return TRUE;
    switch (c) {
        case '"': case '*': case '+': case ',': case '/': case ':':
        case ';': case '<': case '=': case '>': case '?': case '[':
        case '\\': case ']': case '|':
            return TRUE;
        default:
            return FALSE;
    }
}

BOOL WINAPI ExKernelCheckNameLegalDOS8Dot3W(LPCWSTR lpName, LPSTR lpOemName,
                                            DWORD OemNameSize,
                                            PBOOL pbNameContainsSpaces,
                                            PBOOL pbNameLegal)
{
    const WCHAR *p;
    int baseLength = 0, extLength = 0;
    BOOL inExtension = FALSE, containsSpaces = FALSE, legal = TRUE;

    if (pbNameLegal == NULL || lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *pbNameLegal = FALSE;
    if (pbNameContainsSpaces != NULL)
        *pbNameContainsSpaces = FALSE;

    if (lpName[0] == 0)               /* empty name: well-formed call, not legal */
        return TRUE;

    for (p = lpName; *p != 0; p++) {
        WCHAR c = *p;
        if (IsIllegalDos83Char(c)) { legal = FALSE; break; }
        if (c == ' ') containsSpaces = TRUE;
        if (c == '.') {
            if (inExtension) { legal = FALSE; break; }   /* a second '.' */
            inExtension = TRUE;
            continue;
        }
        if (!inExtension) {
            if (++baseLength > 8) { legal = FALSE; break; }
        } else {
            if (++extLength > 3) { legal = FALSE; break; }
        }
    }
    if (legal && baseLength == 0)      /* e.g. a leading '.', no base */
        legal = FALSE;

    if (pbNameContainsSpaces != NULL)
        *pbNameContainsSpaces = containsSpaces;
    *pbNameLegal = legal;

    /* Optionally hand back the OEM (ANSI) form of a legal name. */
    if (lpOemName != NULL && OemNameSize > 0 && legal)
        ExCoreWideToAnsi(lpName, -1, lpOemName, (INT)OemNameSize);

    return TRUE;
}

BOOL WINAPI ExKernelCheckNameLegalDOS8Dot3A(LPCSTR lpName, LPSTR lpOemName,
                                            DWORD OemNameSize,
                                            PBOOL pbNameContainsSpaces,
                                            PBOOL pbNameLegal)
{
    WCHAR wideName[16];               /* a legal 8.3 name needs at most 13 */

    if (pbNameLegal == NULL || lpName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* A name too long to be 8.3 cannot be legal; convert only what fits and
       let the W validator reject anything oversized. */
    if (ExCoreAnsiToWide(lpName, -1, wideName, 16) == 0) {
        /* Conversion overflow means the name is longer than any legal 8.3
           name, so it is simply not legal (the call still succeeds). */
        *pbNameLegal = FALSE;
        if (pbNameContainsSpaces != NULL) *pbNameContainsSpaces = FALSE;
        return TRUE;
    }
    return ExKernelCheckNameLegalDOS8Dot3W(wideName, lpOemName, OemNameSize,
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

/*---------------------------------------------------------------------------
  Data Execution Prevention. Windows 2000 has none; it is permanently off.
---------------------------------------------------------------------------*/
BOOL WINAPI ExKernelGetProcessDEPPolicy(HANDLE hProcess, PDWORD lpFlags, PBOOL lpPermanent)
{
    (void)hProcess;
    if (lpFlags != NULL)    *lpFlags = 0;       /* no PROCESS_DEP_ENABLE */
    if (lpPermanent != NULL) *lpPermanent = TRUE; /* cannot be turned on  */
    return TRUE;
}

DWORD WINAPI ExKernelGetSystemDEPPolicy(void)
{
    return 0;                                   /* AlwaysOff */
}

BOOL WINAPI ExKernelSetProcessDEPPolicy(DWORD dwFlags)
{
    (void)dwFlags;
    SetLastError(ERROR_NOT_SUPPORTED);          /* DEP cannot be enabled on W2K */
    return FALSE;
}

/*---------------------------------------------------------------------------
  DebugBreakProcess -- raise a breakpoint inside another process.

  Implemented by running kernel32!DebugBreak as a remote thread in the target,
  which is exactly the effect the native function produces, using only the
  CreateRemoteThread primitive Windows 2000 already provides. (This needs no
  debug-object kernel service, unlike DebugActiveProcessStop, which is deferred.)
---------------------------------------------------------------------------*/
BOOL WINAPI ExKernelDebugBreakProcess(HANDLE Process)
{
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    FARPROC debugBreak = (kernel32 != NULL) ? GetProcAddress(kernel32, "DebugBreak") : NULL;
    HANDLE remoteThread;

    if (debugBreak == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    remoteThread = CreateRemoteThread(Process, NULL, 0, (PVOID)debugBreak, NULL, 0, NULL);
    if (remoteThread == NULL)
        return FALSE;                           /* CreateRemoteThread set the error */
    CloseHandle(remoteThread);
    return TRUE;
}

/*===========================================================================
  GetUserGeoID / SetUserGeoID -- the user's geographical-location (nation) id.

  Windows XP added these; the value lives in the registry at
  HKCU\Control Panel\International\Geo\Nation as a decimal string. Reading and
  writing that value is all these functions do, so they are built directly on
  the registry API Windows 2000 already provides.
===========================================================================*/
typedef HANDLE HKEY;

__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HKEY hKey, LPCWSTR subKey, DWORD options,
                               DWORD samDesired, HKEY *result);
__declspec(dllimport) LONG WINAPI RegCreateKeyExW(HKEY hKey, LPCWSTR subKey, DWORD reserved,
                               LPWSTR cls, DWORD options, DWORD samDesired, PVOID securityAttrs,
                               HKEY *result, PDWORD disposition);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HKEY hKey, LPCWSTR valueName, PDWORD reserved,
                               PDWORD type, BYTE *data, PDWORD dataSize);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HKEY hKey, LPCWSTR valueName, DWORD reserved,
                               DWORD type, const BYTE *data, DWORD dataSize);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY hKey);

#define HKEY_CURRENT_USER   ((HKEY)(ULONG_PTR)0x80000001)
#define KEY_QUERY_VALUE     0x0001
#define KEY_SET_VALUE       0x0002
#define REG_SZ              1
#define GEOCLASS_NATION     16
#define GEOID_NOT_AVAILABLE (-1)

/* HKCU subkey path and value name, assembled without wide string literals. */
static const WCHAR kGeoPath[] =
    {'C','o','n','t','r','o','l',' ','P','a','n','e','l','\\',
     'I','n','t','e','r','n','a','t','i','o','n','a','l','\\','G','e','o',0};
static const WCHAR kGeoValue[] = {'N','a','t','i','o','n',0};

INT WINAPI ExKernelGetUserGeoID(DWORD GeoClass)
{
    HKEY key;
    WCHAR data[32];
    DWORD type = 0, size = sizeof(data);
    INT value = GEOID_NOT_AVAILABLE;

    if (GeoClass != GEOCLASS_NATION)        /* only the nation class is stored here */
        return GEOID_NOT_AVAILABLE;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kGeoPath, 0, KEY_QUERY_VALUE, &key) != 0)
        return GEOID_NOT_AVAILABLE;

    if (RegQueryValueExW(key, kGeoValue, NULL, &type, (BYTE *)data, &size) == 0 && type == REG_SZ) {
        INT i = 0, parsed = 0;
        BOOL any = FALSE;
        while (data[i] >= L'0' && data[i] <= L'9') { parsed = parsed * 10 + (data[i] - L'0'); i++; any = TRUE; }
        if (any) value = parsed;
    }
    RegCloseKey(key);
    return value;
}

BOOL WINAPI ExKernelSetUserGeoID(INT GeoId)
{
    HKEY key;
    DWORD disposition;
    WCHAR text[16], reversed[16];
    INT n = 0, i;
    unsigned magnitude = (GeoId < 0) ? (unsigned)(-GeoId) : (unsigned)GeoId;

    /* Format the id as a decimal string. */
    if (magnitude == 0) reversed[n++] = L'0';
    else while (magnitude) { reversed[n++] = (WCHAR)(L'0' + magnitude % 10); magnitude /= 10; }
    if (GeoId < 0) reversed[n++] = L'-';
    for (i = 0; i < n; i++) text[i] = reversed[n - 1 - i];
    text[n] = 0;

    if (RegCreateKeyExW(HKEY_CURRENT_USER, kGeoPath, 0, NULL, 0,
                        KEY_SET_VALUE, NULL, &key, &disposition) != 0)
        return FALSE;
    {
        LONG status = RegSetValueExW(key, kGeoValue, 0, REG_SZ,
                                     (const BYTE *)text, (DWORD)((n + 1) * sizeof(WCHAR)));
        RegCloseKey(key);
        return status == 0;
    }
}

/*===========================================================================
  RestoreLastError -- set the calling thread's last-error code.

  Windows XP added this kernel32 alias of SetLastError so that a function which
  wants to leave the last-error value untouched can save and restore it cheaply
  and expressively. On Windows 2000 it is simply SetLastError.
===========================================================================*/
VOID WINAPI ExKernelRestoreLastError(DWORD dwErrCode)
{
    SetLastError(dwErrCode);
}

/* NOTE: ConvertFiberToThread (Windows XP) was investigated here and
   deliberately NOT shipped. Reverse engineering showed it cannot be faithfully
   reimplemented on Windows 2000 as a standalone function -- see the detailed
   finding under "Investigated and deferred" in DEFERRED_LOWLEVEL.md. In short:
   Windows XP tracks "this thread is a fiber" with a HasFiberData flag byte in
   the TEB (offset 0xF76) that Windows 2000's ConvertThreadToFiber never sets;
   the only Windows 2000 record is NT_TIB.FiberData (fs:[0x10]), which is
   ambiguous because a non-fiber thread leaves NtTib.Version (observed 0x1E00)
   in that same union. A comparative test confirmed the hazard -- keying off
   fs:[0x10] made the shim treat a normal thread as a fiber and attempt to free
   a bogus pointer -- so a correct implementation would require also overriding
   the (non-gap) ConvertThreadToFiber to record state, which the drop-in gap
   model does not do. Shipping a HeapValidate-style guess instead would be a
   workaround, not a genuine implementation, so the function is left out. */

/*===========================================================================
  DllEntry -- module entry point. No per-load work is required; ExCore does
  its own lazy initialisation on first use.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
