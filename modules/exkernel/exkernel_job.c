/*============================================================================
 * exkernel_job.c -- IsProcessInJob for Windows 2000.
 *
 * Windows XP added IsProcessInJob(ProcessHandle, JobHandle, Result): is the
 * process a member of the given job object -- or, with JobHandle NULL, of any
 * job? Office 2010's MSO.DLL imports it by name (and asks about its own
 * process), so without it no Office 2010 application can load MSO.DLL.
 *
 * XP's kernel32 (reverse-engineered) is a thin wrapper over the XP-only
 * NtIsProcessInJob: success yields *Result = (status != STATUS_PROCESS_NOT_IN_JOB)
 * and TRUE; a failure status becomes the last error and FALSE. Windows 2000 has
 * job objects but no NtIsProcessInJob, so the same answers are derived from what
 * Windows 2000 does provide:
 *
 *   * JobHandle given: the job's member list (QueryInformationJobObject,
 *     JobObjectBasicProcessIdList -- which, like NtIsProcessInJob, requires
 *     JOB_OBJECT_QUERY access) is searched for the process's id (the process
 *     handle needs PROCESS_QUERY_INFORMATION, as on XP);
 *   * JobHandle NULL, the process is the caller itself: Windows 2000's
 *     QueryInformationJobObject documents NULL as "the job of the calling
 *     process", and succeeds exactly when the caller belongs to one;
 *   * JobHandle NULL for another process: Windows 2000 keeps a process's job only
 *     in the kernel and offers no user-mode query of it, so that one question
 *     cannot be answered from user mode: FALSE with ERROR_NOT_SUPPORTED, never a
 *     guessed answer. (Every XP-era caller we know of, Office included, asks
 *     about its own process.)
 *============================================================================*/
#include "excore.h"

#define EXK_ERROR_NOT_ENOUGH_MEMORY  8u
#define EXK_ERROR_INVALID_PARAMETER  87u
#define EXK_ERROR_MORE_DATA          234u
#define EXK_ERROR_NOT_SUPPORTED      50u
#define EXK_JOB_BASIC_ACCOUNTING     1      /* JobObjectBasicAccountingInformation */
#define EXK_JOB_BASIC_PROCESS_LIST   3      /* JobObjectBasicProcessIdList         */

/* GetProcessId (exkernel.c): the id behind a process handle, last error set on failure. */
DWORD WINAPI ExKernelGetProcessId(HANDLE Process);

__declspec(dllimport) BOOL   WINAPI QueryInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                                              DWORD length, DWORD *returnLength);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);

/* JOBOBJECT_BASIC_ACCOUNTING_INFORMATION (winnt.h), 48 bytes. */
typedef struct { LARGE_INTEGER times[4]; DWORD counters[4]; } EXK_JOB_ACCOUNTING;

/* Is `processId` in the job's JOBOBJECT_BASIC_PROCESS_ID_LIST? */
static BOOL ExKernelJobListsProcess(HANDLE job, ULONG_PTR processId, BOOL *member)
{
    /* JOBOBJECT_BASIC_PROCESS_ID_LIST: DWORD assigned, DWORD listed, ULONG_PTR ids[]. */
    DWORD capacity = 64;
    for (;;) {
        DWORD bytes = 8 + capacity * sizeof(ULONG_PTR), i;
        BYTE *list = (BYTE *)HeapAlloc(GetProcessHeap(), 0, bytes);
        BOOL ok;
        if (list == NULL) { SetLastError(EXK_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        ok = QueryInformationJobObject(job, EXK_JOB_BASIC_PROCESS_LIST, list, bytes, NULL);
        if (ok || GetLastError() == EXK_ERROR_MORE_DATA) {
            DWORD assigned = ((DWORD *)list)[0], listed = ((DWORD *)list)[1];
            if (ok || listed >= assigned) {
                *member = FALSE;
                for (i = 0; i < listed && i < capacity; i++)
                    if (((ULONG_PTR *)(list + 8))[i] == processId) { *member = TRUE; break; }
                HeapFree(GetProcessHeap(), 0, list);
                return TRUE;
            }
            HeapFree(GetProcessHeap(), 0, list);
            if (assigned > 0x100000u) { SetLastError(EXK_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            capacity = assigned + 16;                    /* members joined meanwhile: room to spare */
            continue;
        }
        HeapFree(GetProcessHeap(), 0, list);
        return FALSE;                                    /* access denied, invalid handle, ... */
    }
}

BOOL WINAPI ExKernelIsProcessInJob(HANDLE ProcessHandle, HANDLE JobHandle, PBOOL Result)
{
    ULONG_PTR processId = ExKernelGetProcessId(ProcessHandle);
    BOOL member = FALSE;

    if (processId == 0) return FALSE;                    /* the handle's own error stands */
    if (JobHandle != NULL) {
        if (!ExKernelJobListsProcess(JobHandle, processId, &member)) return FALSE;
    } else if (processId == (ULONG_PTR)GetCurrentProcessId()) {
        EXK_JOB_ACCOUNTING accounting;
        DWORD savedError = GetLastError();
        member = QueryInformationJobObject(NULL, EXK_JOB_BASIC_ACCOUNTING, &accounting,
                                           sizeof(accounting), NULL);
        SetLastError(savedError);
    } else {
        SetLastError(EXK_ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    if (Result == NULL) { SetLastError(EXK_ERROR_INVALID_PARAMETER); return FALSE; }
    *Result = member;
    return TRUE;
}
