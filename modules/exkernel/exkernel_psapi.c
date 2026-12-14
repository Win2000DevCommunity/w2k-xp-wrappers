/*===========================================================================
  exkernel_psapi.c -- Windows XP's GetPerformanceInfo (psapi.dll) for
                      Windows 2000.

  Windows XP added GetPerformanceInfo to psapi; Windows 2000's psapi does not
  have it. Chromium Embedded (Steam's web helper) looks it up at run time for
  its memory statistics. The augmented psapi.dll forwards the name here.

  Windows XP's function (psapi 5.1.2600.5512, reverse engineered) reads four
  system information classes that Windows 2000's kernel serves the same way,
  and so does this one, step for step:
    * a size below sizeof(PERFORMANCE_INFORMATION) (56 bytes):
      STATUS_INFO_LENGTH_MISMATCH as the last error (ERROR_BAD_LENGTH), FALSE;
    * SystemBasicInformation (44 bytes): the page size, the physical pages;
    * SystemPerformanceInformation (312 bytes): the available, committed,
      commit-limit and peak-commit pages, the paged and nonpaged pool pages;
    * SystemFileCacheInformation (36 bytes): the system cache's pages
      including transition pages;
    * SystemProcessInformation, in a LocalAlloc'd buffer that starts at 4 KB
      and grows to the size the kernel asks for (or by 4 KB) while the answer
      is STATUS_INFO_LENGTH_MISMATCH: the processes, their threads and handles
      are counted entry by entry -- an entry is counted while at least 185
      bytes of the returned length remain, and the walk ends at an entry with
      no next one or whose next one lies beyond what remains (Windows XP's own
      bounds, kept);
    * a failure of any query: its status as the last error, FALSE; a buffer
      that cannot be allocated: STATUS_INSUFFICIENT_RESOURCES;
    * on success the structure is filled (cb = 56; every count in pages,
      except the handle, process and thread counts) and TRUE returned.
===========================================================================*/
#include "excore.h"

#define STATUS_INFO_LENGTH_MISMATCH_     ((NTSTATUS)0xC0000004)
#define STATUS_INSUFFICIENT_RESOURCES_   ((NTSTATUS)0xC000009A)

#define SYSTEM_BASIC_INFORMATION_CLASS        0
#define SYSTEM_PERFORMANCE_INFORMATION_CLASS  2
#define SYSTEM_PROCESS_INFORMATION_CLASS      5
#define SYSTEM_FILECACHE_INFORMATION_CLASS    21

#define BASIC_INFORMATION_BYTES        0x2C
#define PERFORMANCE_INFORMATION_BYTES  0x138
#define FILECACHE_INFORMATION_BYTES    0x24
#define PROCESS_LIST_FIRST_BYTES       0x1000
#define PROCESS_LIST_GROWTH_BYTES      0x1000
#define PROCESS_ENTRY_MINIMUM_BYTES    0xB9     /* Windows XP's bound for counting an entry */

/* PERFORMANCE_INFORMATION (psapi.h) */
typedef struct {
    DWORD  cb;
    SIZE_T CommitTotal;
    SIZE_T CommitLimit;
    SIZE_T CommitPeak;
    SIZE_T PhysicalTotal;
    SIZE_T PhysicalAvailable;
    SIZE_T SystemCache;
    SIZE_T KernelTotal;
    SIZE_T KernelPaged;
    SIZE_T KernelNonpaged;
    SIZE_T PageSize;
    DWORD  HandleCount;
    DWORD  ProcessCount;
    DWORD  ThreadCount;
} EX_PERFORMANCE_INFORMATION;

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                        ULONG informationBytes, PULONG returnedBytes);

__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID memory);

static ULONG FieldAt(const BYTE *information, ULONG offset)
{
    return *(const ULONG *)(information + offset);
}

static BOOL FailWith(NTSTATUS status)
{
    ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;
}

BOOL WINAPI ExKernelGetPerformanceInfo(EX_PERFORMANCE_INFORMATION *information, DWORD size)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    BYTE basic[BASIC_INFORMATION_BYTES];
    BYTE performance[PERFORMANCE_INFORMATION_BYTES];
    BYTE fileCache[FILECACHE_INFORMATION_BYTES];
    ULONG listBytes = PROCESS_LIST_FIRST_BYTES, returnedBytes = 0;
    DWORD processes = 0, threads = 0, handles = 0;
    BYTE *list, *entry;
    NTSTATUS status;

    if (size < sizeof(EX_PERFORMANCE_INFORMATION)) return FailWith(STATUS_INFO_LENGTH_MISMATCH_);
    if (query == NULL) return FailWith(STATUS_INSUFFICIENT_RESOURCES_);    /* every Windows 2000 ntdll has it */
    status = query(SYSTEM_BASIC_INFORMATION_CLASS, basic, sizeof(basic), NULL);
    if (status >= 0) status = query(SYSTEM_PERFORMANCE_INFORMATION_CLASS, performance, sizeof(performance), NULL);
    if (status >= 0) status = query(SYSTEM_FILECACHE_INFORMATION_CLASS, fileCache, sizeof(fileCache), NULL);
    if (status < 0) return FailWith(status);

    /* the process list, in a buffer grown until it fits */
    for (;;) {
        list = (BYTE *)LocalAlloc(0, listBytes);
        if (list == NULL) return FailWith(STATUS_INSUFFICIENT_RESOURCES_);
        status = query(SYSTEM_PROCESS_INFORMATION_CLASS, list, listBytes, &returnedBytes);
        if (status >= 0) break;
        LocalFree(list);
        if (status != STATUS_INFO_LENGTH_MISMATCH_) return FailWith(status);
        listBytes = (listBytes < returnedBytes) ? returnedBytes : listBytes + PROCESS_LIST_GROWTH_BYTES;
    }

    /* count the processes, their threads and handles (Windows XP's walk) */
    entry = list;
    while (returnedBytes >= PROCESS_ENTRY_MINIMUM_BYTES) {
        ULONG nextOffset = FieldAt(entry, 0x00);        /* NextEntryOffset */
        processes++;
        threads += FieldAt(entry, 0x04);                /* NumberOfThreads */
        handles += FieldAt(entry, 0x4C);                /* HandleCount     */
        if (nextOffset == 0 || returnedBytes < nextOffset) break;
        returnedBytes -= nextOffset;
        entry += nextOffset;
    }
    LocalFree(list);

    information->CommitTotal       = FieldAt(performance, 0x30);   /* CommittedPages     */
    information->CommitLimit       = FieldAt(performance, 0x34);   /* CommitLimit        */
    information->CommitPeak        = FieldAt(performance, 0x38);   /* PeakCommitment     */
    information->PhysicalTotal     = FieldAt(basic, 0x0C);         /* NumberOfPhysicalPages */
    information->PhysicalAvailable = FieldAt(performance, 0x2C);   /* AvailablePages     */
    information->SystemCache       = FieldAt(fileCache, 0x14);     /* CurrentSizeIncludingTransitionInPages */
    information->KernelNonpaged    = FieldAt(performance, 0x74);   /* NonPagedPoolPages  */
    information->PageSize          = FieldAt(basic, 0x08);         /* PageSize           */
    information->cb                = sizeof(EX_PERFORMANCE_INFORMATION);
    information->KernelTotal       = FieldAt(performance, 0x70) + FieldAt(performance, 0x74);
    information->KernelPaged       = FieldAt(performance, 0x70);   /* PagedPoolPages     */
    information->HandleCount       = handles;
    information->ProcessCount      = processes;
    information->ThreadCount       = threads;
    return TRUE;
}
