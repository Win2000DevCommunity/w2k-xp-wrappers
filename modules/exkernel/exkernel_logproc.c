/*============================================================================
 * exkernel_logproc.c -- logical-processor and NUMA virtual-address queries
 *                       for Windows 2000 (kernel32 additions)
 *
 * Windows XP added two kernel32 exports that Windows 2000 lacks entirely
 * (confirmed absent from W2K kernel32's export table by RE):
 *
 *   GetLogicalProcessorInformation -- the processor core/package/NUMA/cache map.
 *   NumaVirtualQueryNode           -- for a set of virtual-address ranges, which
 *                                     resident pages they cover and the NUMA node
 *                                     each page lives on.
 *
 * Both are thin layers over services that already exist in the ntdll foundation:
 *
 *   - GetLogicalProcessorInformation calls NtQuerySystemInformation with the
 *     SystemLogicalProcessorInformation class (0x49). The genuine Windows 2000
 *     ntdll does not implement that class, so this wrapper routes through
 *     ExNtdll -- our shim ntdll -- whose NtQuerySystemInformation DOES implement
 *     it (exntdll_sysinfo.c). This is the exact XP architecture: the kernel32
 *     wrapper is a shell, and the real work is done once, at the ntdll layer.
 *
 *   - NumaVirtualQueryNode walks the process working set via
 *     NtQueryVirtualMemory(MemoryWorkingSetInformation), a class the Windows 2000
 *     kernel has supported since NT 4. It needs no new kernel service, only the
 *     NUMA-node bits XP added to each working-set entry (which read back as node 0
 *     on the single-node machines Windows 2000 runs on -- the correct answer).
 *
 * Every byte returned is derived live from the running system, so a direct caller
 * and native XP produce identical results on the same hardware.
 *============================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 / ntdll primitives this module builds on. All exist on the original
  Windows 2000 release.
---------------------------------------------------------------------------*/
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR lpModuleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, PVOID lpMem);

/* Win32 error codes used here (values match the Windows SDK). */
#define ERROR_INVALID_PARAMETER_    87u
#define ERROR_NOT_ENOUGH_MEMORY_    8u

/* NTSTATUS values. */
#define STATUS_INFO_LENGTH_MISMATCH_    ((NTSTATUS)0xC0000004)
#define STATUS_BUFFER_TOO_SMALL_        ((NTSTATUS)0xC0000023)

/* SystemInformationClass for the logical-processor map. */
#define SystemLogicalProcessorInformation_  0x49

/* MemoryInformationClass for the working-set snapshot. */
#define MemoryWorkingSetInformation_        1

/* The pseudo-handle for the current process (NtXxx take a real/pseudo handle). */
#define EX_CURRENT_PROCESS  ((HANDLE)(ULONG_PTR)0xFFFFFFFFu)

/*
 * Layout of one working-set entry on x86 (MEMORY_WORKING_SET_BLOCK, packed into
 * one ULONG_PTR). XP widened the old "reserved" field into a 3-bit NUMA node:
 *   bits  0.. 4  Protection
 *   bits  5.. 7  ShareCount
 *   bit      8   Shared
 *   bits  9..11  Node          (NUMA node; 0 on single-node machines)
 *   bits 12..31  VirtualPage   (page number; << 12 gives the byte address)
 * so (entry & ~0xFFF) is the page's virtual address and (entry >> 9) & 7 is its
 * node. NumaVirtualQueryNode returns the two OR'd together per page.
 */
#define EX_WS_PAGE_MASK     (~(ULONG_PTR)0xFFF)
#define EX_WS_NODE_SHIFT    9
#define EX_WS_NODE_MASK     7u

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG,
                                                    PVOID, SIZE_T, SIZE_T *);

/* A [start, end] virtual-address range, as NumaVirtualQueryNode receives them. */
typedef struct _EX_NUMA_VAD_RANGE {
    ULONG_PTR StartingAddress;
    ULONG_PTR EndingAddress;
} EX_NUMA_VAD_RANGE;

/*===========================================================================
  Resolve (and cache) ExNtdll's NtQuerySystemInformation -- the shim ntdll whose
  implementation carries the W2K-absent information classes. This is deliberately
  NOT ExCoreGetNtRoutine(): that returns the GENUINE Windows 2000 ntdll routine,
  which does not implement class 0x49. Routing through ExNtdll keeps a single
  implementation of the class (in exntdll_sysinfo.c) rather than duplicating it.
===========================================================================*/
static PFN_NtQuerySystemInformation GetFoundationQuerySystem(void)
{
    static const WCHAR exNtdllName[] =
        { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
    static PFN_NtQuerySystemInformation cached = NULL;

    if (cached == NULL) {
        HMODULE exNtdll = GetModuleHandleW(exNtdllName);
        if (exNtdll == NULL)
            exNtdll = LoadLibraryW(exNtdllName);   /* take a reference if needed */
        if (exNtdll != NULL)
            cached = (PFN_NtQuerySystemInformation)
                     GetProcAddress(exNtdll, "NtQuerySystemInformation");
    }
    return cached;
}

/*===========================================================================
  GetLogicalProcessorInformation

  A faithful reproduction of XP's kernel32 wrapper: validate the length pointer,
  forward to NtQuerySystemInformation(SystemLogicalProcessorInformation), remap
  the "buffer too small" status XP's wrapper remaps, and translate any genuine
  failure into a Win32 error. The information class itself is implemented in the
  ntdll foundation (ExNtdll), exactly as on XP.
===========================================================================*/
BOOL WINAPI ExKernelGetLogicalProcessorInformation(PVOID Buffer, PDWORD ReturnedLength)
{
    PFN_NtQuerySystemInformation query;
    NTSTATUS status;

    if (ReturnedLength == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    query = GetFoundationQuerySystem();
    if (query == NULL) {
        /* The shim ntdll should always be present; fail cleanly if it is not. */
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    status = query(SystemLogicalProcessorInformation_, Buffer,
                   *ReturnedLength, (PULONG)ReturnedLength);

    /* XP's wrapper reports a short buffer as STATUS_BUFFER_TOO_SMALL, which maps
       to ERROR_INSUFFICIENT_BUFFER, having already stored the required size. */
    if (status == STATUS_INFO_LENGTH_MISMATCH_)
        status = STATUS_BUFFER_TOO_SMALL_;

    if (status >= 0)
        return TRUE;

    ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;
}

/*===========================================================================
  Working-set helpers for NumaVirtualQueryNode.
===========================================================================*/

/* The page-address sort key of a working-set entry. */
static ULONG_PTR ExWsPageKey(ULONG_PTR entry)
{
    return entry & EX_WS_PAGE_MASK;
}

/* Restore the max-heap property at 'root' over the first 'count' elements. */
static void ExWsSiftDown(ULONG_PTR *entries, ULONG root, ULONG count)
{
    for (;;) {
        ULONG child = root * 2u + 1u;
        ULONG largest = root;
        if (child < count &&
            ExWsPageKey(entries[largest]) < ExWsPageKey(entries[child]))
            largest = child;
        if (child + 1u < count &&
            ExWsPageKey(entries[largest]) < ExWsPageKey(entries[child + 1u]))
            largest = child + 1u;
        if (largest == root)
            return;
        { ULONG_PTR tmp = entries[root]; entries[root] = entries[largest];
          entries[largest] = tmp; }
        root = largest;
    }
}

/*
 * Sort the matched entries ascending by page address. XP builds 64-entry heaps
 * and k-way-merges them to this same ascending order; an in-place heap sort
 * reaches the identical ordering in O(n log n) with no auxiliary allocation.
 */
static void ExWsSortByPage(ULONG_PTR *entries, ULONG count)
{
    ULONG i;
    if (count < 2)
        return;
    for (i = count / 2u; i-- > 0u; )
        ExWsSiftDown(entries, i, count);
    for (i = count; i-- > 1u; ) {
        ULONG_PTR tmp = entries[0]; entries[0] = entries[i]; entries[i] = tmp;
        ExWsSiftDown(entries, 0u, i);
    }
}

/*===========================================================================
  NumaVirtualQueryNode

  For each page resident in the process working set that falls inside one of the
  caller's virtual-address ranges, emit (pageAddress | nodeNumber) into Output,
  sorted ascending by address, up to Output's capacity. The return value is the
  number of entries produced (64-bit; the high half counts a >4-billion-entry
  overflow that cannot occur in practice and is therefore always zero).

  Parameters mirror the native export:
    NumberOfRanges      count of [start,end] pairs in Ranges
    Ranges              array of NumberOfRanges virtual-address ranges
    Output              receives one ULONG_PTR (pageAddress | node) per page
    OutputLengthInBytes capacity of Output, in bytes
===========================================================================*/
ULONGLONG WINAPI ExKernelNumaVirtualQueryNode(ULONG NumberOfRanges,
                                              const EX_NUMA_VAD_RANGE *Ranges,
                                              ULONG_PTR *Output,
                                              ULONG OutputLengthInBytes)
{
    PFN_NtQueryVirtualMemory queryVm =
        (PFN_NtQueryVirtualMemory)ExCoreGetNtRoutine("NtQueryVirtualMemory");
    HANDLE    heap        = GetProcessHeap();
    ULONG_PTR lowestPage  = (ULONG_PTR)~(ULONG_PTR)0;   /* min range start */
    ULONG_PTR highestPage = 0;                          /* max range end   */
    ULONG_PTR *workingSet = NULL;                       /* [count][entries...] */
    ULONG_PTR *matched    = NULL;
    ULONG_PTR entryCount  = 0;
    ULONG     matchCount  = 0;
    ULONG     capacity, writeCount, i;
    ULONG_PTR k;
    SIZE_T    returnLen   = 0;
    SIZE_T    workingSetBytes;
    NTSTATUS  status;
    int       attempt;

    SetLastError(0);

    if (queryVm == NULL || heap == NULL || Ranges == NULL || NumberOfRanges == 0)
        return 0;

    /* Union of the requested ranges, page-aligned down. */
    for (i = 0; i < NumberOfRanges; i++) {
        if (Ranges[i].StartingAddress < lowestPage)  lowestPage  = Ranges[i].StartingAddress;
        if (Ranges[i].EndingAddress   > highestPage) highestPage = Ranges[i].EndingAddress;
    }
    lowestPage  &= EX_WS_PAGE_MASK;
    highestPage &= EX_WS_PAGE_MASK;
    if (highestPage < lowestPage)
        return 0;   /* ranges describe nothing */

    /*
     * Snapshot the working set. A buffer is allocated and NtQueryVirtualMemory is
     * asked to fill it; if it reports the buffer too small it is grown (to the
     * size the kernel reports when it provides one, otherwise by doubling) and the
     * query is retried. Starting generously means the common case completes in a
     * single call. This is deliberately independent of the exact value a too-small
     * first call leaves in the buffer, which is not uniform across OS versions.
     */
    workingSetBytes = 0x10000;              /* 64 KB: ~16k entries to start */
    for (attempt = 0; attempt < 8; attempt++) {
        workingSet = (ULONG_PTR *)HeapAlloc(heap, 0, workingSetBytes);
        if (workingSet == NULL) {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
            return 0;
        }

        status = queryVm(EX_CURRENT_PROCESS, NULL, MemoryWorkingSetInformation_,
                         workingSet, workingSetBytes, &returnLen);
        if (status >= 0)
            break;                          /* success: workingSet[0] = entry count */

        HeapFree(heap, 0, workingSet);
        workingSet = NULL;
        if (status != STATUS_INFO_LENGTH_MISMATCH_) {
            ExCoreSetLastErrorFromNtStatus(status);
            return 0;                       /* a genuine failure */
        }
        /* Buffer too small: grow and try again. */
        if (returnLen > workingSetBytes)
            workingSetBytes = returnLen + 0x1000;
        else
            workingSetBytes *= 2u;
    }
    if (workingSet == NULL)
        return 0;                           /* working set larger than the cap */

    /* Collect entries whose page overlaps at least one requested range. */
    entryCount = workingSet[0];
    matched = (ULONG_PTR *)HeapAlloc(heap, 0,
                  (SIZE_T)(entryCount ? entryCount : 1) * sizeof(ULONG_PTR));
    if (matched == NULL) {
        HeapFree(heap, 0, workingSet);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
        return 0;
    }

    for (k = 0; k < entryCount; k++) {
        ULONG_PTR entry = workingSet[1 + k];
        ULONG_PTR page  = entry & EX_WS_PAGE_MASK;
        if (page < lowestPage || page > highestPage)
            continue;
        for (i = 0; i < NumberOfRanges; i++) {
            /* Page [page, page+0xFFF] overlaps range [start, end]. */
            if (Ranges[i].StartingAddress <= (page | 0xFFFu) &&
                page <= Ranges[i].EndingAddress) {
                matched[matchCount++] = entry;
                break;
            }
        }
    }
    HeapFree(heap, 0, workingSet);
    workingSet = NULL;

    /* Native returns the pages in ascending address order. */
    ExWsSortByPage(matched, matchCount);

    /* Emit (pageAddress | node) up to the caller's capacity. */
    capacity   = OutputLengthInBytes / (ULONG)sizeof(ULONG_PTR);
    writeCount = (matchCount <= capacity) ? matchCount : capacity;
    if (Output != NULL) {
        for (i = 0; i < writeCount; i++) {
            ULONG_PTR entry = matched[i];
            ULONG_PTR page  = entry & EX_WS_PAGE_MASK;
            ULONG_PTR node  = (entry >> EX_WS_NODE_SHIFT) & EX_WS_NODE_MASK;
            Output[i] = page | node;
        }
    }
    HeapFree(heap, 0, matched);

    return (ULONGLONG)writeCount;
}
