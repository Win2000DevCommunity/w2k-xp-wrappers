/*============================================================================
 * exsvchost_jobclose.c -- Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
 *                         kept by the ExSvcHost service (see
 *                         include/exjobclose.h for the whole design).
 *
 * Windows XP's kernel ends every process of a job whose limits include
 * JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE when the job's last handle is closed
 * (PspJobClose -> PspTerminateAllProcessesInJob(job, STATUS_SUCCESS)).
 * Windows 2000's kernel has no such step, and refuses the flag. ExKernel's
 * SetInformationJobObject (modules/exkernel/exkernel_jobclose.c) lets Windows
 * 2000's kernel keep the other limits and asks this service -- which runs as
 * LocalSystem for the life of the system -- to keep the job-close behaviour:
 *
 *   GUARD    the service takes its own handle to the job (JOB_OBJECT_QUERY |
 *            JOB_OBJECT_TERMINATE) and remembers the process that asked;
 *   UNGUARD  it lets the job go (the program set the extended limits again
 *            without the flag);
 *   QUERY    it says whether it guards the job (ExKernel's
 *            QueryInformationJobObject then reports the flag, as XP does).
 *
 * The watch: the service's handle is counted in the job's handle count, so
 * when that count is down to 1, every handle of the programs' has been
 * closed -- the moment XP's PspJobClose runs. The service then ends the job's
 * processes with exit code 0 (TerminateJobObject(job, 0)) and closes its
 * handle, which lets the job go as XP's last close does. It looks at once when
 * a process that asked for a guard ends -- the usual way a job's last handle
 * goes away: the program (a browser, Steam's web helper) ended or crashed --
 * and every EXJOBCLOSE_POLL_MILLISECONDS while it guards any job, which
 * catches a handle closed by a program that goes on running.
 *
 * Jobs are told apart by the job object's kernel address, read from the
 * system handle table (NtQuerySystemInformation(SystemHandleInformation),
 * the service's own handle's entry): two handles, in one process or in two,
 * name one job when they lead to one object.
 *
 * Threads: the pipe thread answers requests one at a time (each is a few
 * microseconds of work); the watch thread waits and ends jobs. The table is
 * shared under a critical section, and only the watch thread ever closes a
 * handle the table holds -- the handles it waits on cannot be closed under it:
 * the pipe thread marks an entry retired and wakes it instead. Both end with
 * the service's stop event, and the service waits for them
 * (ExsStopJobCloseGuardian) before it closes that event.
 *
 * The pipe thread's OVERLAPPED is made ready before every operation, offset
 * zero included (ExsPrepareOverlapped explains acceptance run #61, where an
 * offset left as the stack had it made the guardian drop every client).
 *
 * Security (also in exjobclose.h): the client's process is opened while
 * impersonating the client, so a request can only name a process the client
 * could open for PROCESS_DUP_HANDLE itself; the job handle must carry the
 * access the kernel requires (JOB_OBJECT_SET_ATTRIBUTES to guard or unguard,
 * JOB_OBJECT_QUERY to ask) and be a handle to a job (ERROR_INVALID_HANDLE
 * otherwise, the kernel's own answer for a wrong object type). Network
 * clients are refused by the pipe's DACL.
 *
 * When the service stops, it lets every job go without ending any process:
 * the programs keep running, as they would if ExWrapper were removed.
 *============================================================================*/
#include "excore.h"
#include "exjobclose.h"

/*---------------------------------------------------------------------------
  Windows definitions (winnt.h, winbase.h, winerror.h, ntddk.h).
---------------------------------------------------------------------------*/
typedef struct _EXS_SECURITY_ATTRIBUTES {
    DWORD nLength;
    PVOID lpSecurityDescriptor;
    BOOL  bInheritHandle;
} EXS_SECURITY_ATTRIBUTES;

typedef struct _EXS_SID_IDENTIFIER_AUTHORITY { BYTE Value[6]; } EXS_SID_IDENTIFIER_AUTHORITY;

typedef struct _EXS_OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD     Offset;
    DWORD     OffsetHigh;
    HANDLE    hEvent;
} EXS_OVERLAPPED;

/* CRITICAL_SECTION is 24 bytes on 32-bit Windows; only kernel32 looks inside. */
typedef struct _EXS_CRITICAL_SECTION { DWORD opaque[6]; } EXS_CRITICAL_SECTION;

#define EXS_WAIT_OBJECT_0              0u
#define EXS_WAIT_TIMEOUT               258u
#define EXS_WAIT_FAILED                0xFFFFFFFFu
#define EXS_STOP_WAIT_MILLISECONDS     5000u   /* both threads end at once on the stop event */
#define EXS_INFINITE                   0xFFFFFFFFu
#define EXS_MAXIMUM_WAIT_OBJECTS       64u

#define EXS_ERROR_SUCCESS              0u
#define EXS_ERROR_INVALID_FUNCTION     1u
#define EXS_ERROR_ACCESS_DENIED        5u
#define EXS_ERROR_INVALID_HANDLE       6u
#define EXS_ERROR_NOT_ENOUGH_MEMORY    8u
#define EXS_ERROR_INVALID_DATA         13u
#define EXS_ERROR_NO_DATA              232u    /* a client connected and left before ConnectNamedPipe */
#define EXS_ERROR_MORE_DATA            234u
#define EXS_ERROR_IO_PENDING           997u
#define EXS_ERROR_PIPE_CONNECTED       535u

#define EXS_SYNCHRONIZE                0x00100000u
#define EXS_PROCESS_DUP_HANDLE         0x0040u
#define EXS_PROCESS_QUERY_INFORMATION  0x0400u
#define EXS_DUPLICATE_SAME_ACCESS      0x00000002u

#define EXS_JOB_OBJECT_SET_ATTRIBUTES  0x0002u
#define EXS_JOB_OBJECT_QUERY           0x0004u
#define EXS_JOB_OBJECT_TERMINATE       0x0008u
#define EXS_JOB_BASIC_PROCESS_ID_LIST  3       /* JobObjectBasicProcessIdList */
#define EXS_KILL_ON_CLOSE_EXIT_CODE    0u      /* STATUS_SUCCESS, as XP's PspJobClose */

#define EXS_PIPE_ACCESS_DUPLEX         0x00000003u
#define EXS_FILE_FLAG_OVERLAPPED       0x40000000u
#define EXS_FILE_FLAG_FIRST_PIPE_INSTANCE 0x00080000u
#define EXS_PIPE_TYPE_MESSAGE          0x00000004u
#define EXS_PIPE_READMODE_MESSAGE      0x00000002u
#define EXS_PIPE_WAIT                  0x00000000u
#define EXS_PIPE_UNLIMITED_INSTANCES   255u
#define EXS_PIPE_RETRY_MILLISECONDS    5000u   /* the pipe could not be created, or could not
                                                  listen: try again after this pause        */

/* Pipe access for clients: read and write messages, set the read mode,
   wait -- but never create a pipe instance (FILE_CREATE_PIPE_INSTANCE, 0x4). */
#define EXS_PIPE_CLIENT_ACCESS         0x00120183u  /* FILE_READ_DATA | FILE_WRITE_DATA |
                                                       FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                                                       READ_CONTROL | SYNCHRONIZE                 */
#define EXS_FILE_ALL_ACCESS            0x001F01FFu
#define EXS_ACL_REVISION               2u
#define EXS_SECURITY_DESCRIPTOR_REVISION 1u
#define EXS_SECURITY_WORLD_RID         0u
#define EXS_SECURITY_NETWORK_RID       2u
#define EXS_SECURITY_LOCAL_SYSTEM_RID  18u
#define EXS_SECURITY_BUILTIN_DOMAIN_RID 32u
#define EXS_DOMAIN_ALIAS_RID_ADMINS    544u

/* Native information classes and structures (Windows 2000 and XP alike). */
#define EXS_SYSTEM_HANDLE_INFORMATION_CLASS 16
#define EXS_OBJECT_BASIC_INFORMATION_CLASS  0
#define EXS_OBJECT_TYPE_INFORMATION_CLASS   2
#define EXS_STATUS_INFO_LENGTH_MISMATCH     ((NTSTATUS)0xC0000004L)
#define EXS_HANDLE_TABLE_FIRST_BYTES        (256u * 1024u)
#define EXS_HANDLE_TABLE_MOST_BYTES         (64u * 1024u * 1024u)

typedef struct _EXS_SYSTEM_HANDLE_ENTRY {      /* SYSTEM_HANDLE_TABLE_ENTRY_INFO, 16 bytes */
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR  ObjectTypeIndex;
    UCHAR  HandleAttributes;
    USHORT HandleValue;
    PVOID  Object;
    ULONG  GrantedAccess;
} EXS_SYSTEM_HANDLE_ENTRY;

typedef struct _EXS_SYSTEM_HANDLE_INFORMATION {
    ULONG                   NumberOfHandles;
    EXS_SYSTEM_HANDLE_ENTRY Handles[1];
} EXS_SYSTEM_HANDLE_INFORMATION;

typedef struct _EXS_OBJECT_BASIC_INFORMATION { /* 56 bytes; Windows 2000 wants exactly that */
    ULONG         Attributes;
    ULONG         GrantedAccess;
    ULONG         HandleCount;
    ULONG         PointerCount;
    ULONG         PagedPoolCharge;
    ULONG         NonPagedPoolCharge;
    ULONG         Reserved[3];
    ULONG         NameInfoSize;
    ULONG         TypeInfoSize;
    ULONG         SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} EXS_OBJECT_BASIC_INFORMATION;

typedef struct _EXS_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXS_UNICODE_STRING;

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                         ULONG informationLength, ULONG *returnLength);
typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE handle, ULONG informationClass, PVOID information,
                                              ULONG informationLength, ULONG *returnLength);

__declspec(dllimport) HANDLE  WINAPI CreateEventW(void *sa, BOOL manualReset, BOOL initial, const WCHAR *name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll,
                                                            DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(void *sa, SIZE_T stack, void *start, void *parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL    WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess,
                                                     HANDLE *target, DWORD access, BOOL inherit, DWORD options);
__declspec(dllimport) BOOL    WINAPI TerminateJobObject(HANDLE job, UINT exitCode);
__declspec(dllimport) BOOL    WINAPI QueryInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                                               DWORD length, DWORD *returnLength);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(EXS_CRITICAL_SECTION *section);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, const char *name);
__declspec(dllimport) HANDLE  WINAPI CreateNamedPipeW(const WCHAR *name, DWORD openMode, DWORD pipeMode,
                                                      DWORD maxInstances, DWORD outBufferSize,
                                                      DWORD inBufferSize, DWORD defaultTimeout, void *sa);
__declspec(dllimport) BOOL    WINAPI ConnectNamedPipe(HANDLE pipe, EXS_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI DisconnectNamedPipe(HANDLE pipe);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, void *buffer, DWORD size, DWORD *read,
                                              EXS_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE file, const void *buffer, DWORD size, DWORD *written,
                                               EXS_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE file, EXS_OVERLAPPED *overlapped, DWORD *bytes,
                                                         BOOL wait);
__declspec(dllimport) BOOL    WINAPI CancelIo(HANDLE file);
__declspec(dllimport) BOOL    WINAPI ImpersonateNamedPipeClient(HANDLE pipe);
__declspec(dllimport) BOOL    WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL    WINAPI InitializeSecurityDescriptor(PVOID descriptor, DWORD revision);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorDacl(PVOID descriptor, BOOL present, PVOID dacl,
                                                               BOOL defaulted);
__declspec(dllimport) BOOL    WINAPI InitializeAcl(PVOID acl, DWORD length, DWORD revision);
__declspec(dllimport) BOOL    WINAPI AddAccessAllowedAce(PVOID acl, DWORD revision, DWORD mask, PVOID sid);
__declspec(dllimport) BOOL    WINAPI AddAccessDeniedAce(PVOID acl, DWORD revision, DWORD mask, PVOID sid);
__declspec(dllimport) BOOL    WINAPI AllocateAndInitializeSid(EXS_SID_IDENTIFIER_AUTHORITY *authority,
                                                              BYTE count, DWORD a0, DWORD a1, DWORD a2,
                                                              DWORD a3, DWORD a4, DWORD a5, DWORD a6,
                                                              DWORD a7, PVOID *sid);
__declspec(dllimport) PVOID   WINAPI FreeSid(PVOID sid);

/*---------------------------------------------------------------------------
  The guarded jobs.
---------------------------------------------------------------------------*/
#define EXS_MOST_GUARDED_JOBS 1024u

typedef struct _EXS_GUARDED_JOB {
    PVOID  jobObject;          /* the job's kernel address: one job, however many handles  */
    HANDLE serviceHandle;      /* the service's own handle (JOB_OBJECT_QUERY | _TERMINATE) */
    HANDLE guardingProcess;    /* SYNCHRONIZE handle of the process that asked, NULL once
                                  it has ended (its end is when the job is looked at first) */
    BOOL   retired;            /* UNGUARD: the watch thread closes its handles and drops it */
} EXS_GUARDED_JOB;

static EXS_CRITICAL_SECTION g_tableLock;
static EXS_GUARDED_JOB      g_guardedJobs[EXS_MOST_GUARDED_JOBS];
static DWORD                g_guardedJobCount;
static HANDLE               g_tableChanged;        /* auto-reset: wakes the watch thread        */
static HANDLE               g_serviceStop;         /* the service's stop event (manual reset)   */
static EXS_SYSTEM_HANDLE_INFORMATION *g_handleTable;   /* last system handle snapshot          */
static ULONG                g_handleTableBytes;
static PFN_NtQuerySystemInformation g_NtQuerySystemInformation;
static PFN_NtQueryObject            g_NtQueryObject;

/*---------------------------------------------------------------------------
  Facts about one of the service's own handles.
---------------------------------------------------------------------------*/

/* Is the handle a job object's? (The object type is named "Job" on every
   language edition: type names are the kernel's, never translated.) */
static BOOL ExsIsJobHandle(HANDLE handle)
{
    ULONG typeInformation[64];                 /* OBJECT_TYPE_INFORMATION + its name, aligned */
    const EXS_UNICODE_STRING *typeName = (const EXS_UNICODE_STRING *)typeInformation;
    ULONG returned = 0;
    if (g_NtQueryObject(handle, EXS_OBJECT_TYPE_INFORMATION_CLASS, typeInformation,
                        sizeof(typeInformation), &returned) < 0)
        return FALSE;
    return typeName->Length == 3 * sizeof(WCHAR) && typeName->Buffer != NULL &&
           typeName->Buffer[0] == L'J' && typeName->Buffer[1] == L'o' && typeName->Buffer[2] == L'b';
}

/* The handle's granted access and its object's handle count. */
static BOOL ExsHandleBasics(HANDLE handle, ULONG *grantedAccess, ULONG *handleCount)
{
    EXS_OBJECT_BASIC_INFORMATION basic;
    ULONG returned = 0;
    if (g_NtQueryObject(handle, EXS_OBJECT_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), &returned) < 0)
        return FALSE;
    if (grantedAccess != NULL) *grantedAccess = basic.GrantedAccess;
    if (handleCount != NULL)   *handleCount   = basic.HandleCount;
    return TRUE;
}

/* The kernel address of the object behind one of the service's own handles,
   from a fresh snapshot of the system handle table. Called under the table
   lock (the snapshot buffer is shared). */
static PVOID ExsObjectOfOwnHandle(HANDLE handle)
{
    USHORT ownProcessId = (USHORT)GetCurrentProcessId();
    USHORT handleValue  = (USHORT)(ULONG_PTR)handle;
    NTSTATUS status;
    ULONG i;

    if ((ULONG_PTR)handle > 0xFFFFu) return NULL;     /* beyond the table's 16-bit field */
    for (;;) {
        if (g_handleTable == NULL) {
            g_handleTableBytes = EXS_HANDLE_TABLE_FIRST_BYTES;
            g_handleTable = (EXS_SYSTEM_HANDLE_INFORMATION *)HeapAlloc(GetProcessHeap(), 0, g_handleTableBytes);
            if (g_handleTable == NULL) return NULL;
        }
        status = g_NtQuerySystemInformation(EXS_SYSTEM_HANDLE_INFORMATION_CLASS, g_handleTable,
                                            g_handleTableBytes, NULL);
        if (status != EXS_STATUS_INFO_LENGTH_MISMATCH) break;
        /* Windows 2000 does not say how much it needs: double, within reason. */
        HeapFree(GetProcessHeap(), 0, g_handleTable);
        g_handleTable = NULL;
        if (g_handleTableBytes >= EXS_HANDLE_TABLE_MOST_BYTES) return NULL;
        g_handleTableBytes *= 2;
        g_handleTable = (EXS_SYSTEM_HANDLE_INFORMATION *)HeapAlloc(GetProcessHeap(), 0, g_handleTableBytes);
        if (g_handleTable == NULL) return NULL;
    }
    if (status < 0) return NULL;

    for (i = 0; i < g_handleTable->NumberOfHandles; i++) {
        const EXS_SYSTEM_HANDLE_ENTRY *entry = &g_handleTable->Handles[i];
        if (entry->UniqueProcessId == ownProcessId && entry->HandleValue == handleValue)
            return entry->Object;
    }
    return NULL;
}

/* The table entry (not retired) for a job object, or -1. */
static int ExsFindGuardedJob(PVOID jobObject)
{
    DWORD i;
    for (i = 0; i < g_guardedJobCount; i++)
        if (!g_guardedJobs[i].retired && g_guardedJobs[i].jobObject == jobObject) return (int)i;
    return -1;
}

/* Does the job (the service's handle) have the process among its members? */
static BOOL ExsJobHasProcess(HANDLE job, DWORD processId)
{
    /* JOBOBJECT_BASIC_PROCESS_ID_LIST: DWORD assigned, DWORD listed, ULONG_PTR ids[]. */
    DWORD capacity = 64;
    for (;;) {
        DWORD bytes = 8 + capacity * sizeof(ULONG_PTR), i;
        BYTE *list = (BYTE *)HeapAlloc(GetProcessHeap(), 0, bytes);
        BOOL complete, member = FALSE;
        DWORD assigned, listed;
        if (list == NULL) return FALSE;
        complete = QueryInformationJobObject(job, EXS_JOB_BASIC_PROCESS_ID_LIST, list, bytes, NULL);
        if (!complete && GetLastError() != EXS_ERROR_MORE_DATA) { HeapFree(GetProcessHeap(), 0, list); return FALSE; }
        assigned = ((DWORD *)list)[0];
        listed   = ((DWORD *)list)[1];
        for (i = 0; i < listed && i < capacity; i++)
            if (((ULONG_PTR *)(list + 8))[i] == processId) { member = TRUE; break; }
        HeapFree(GetProcessHeap(), 0, list);
        if (member || complete || listed >= assigned) return member;
        if (assigned > 0x100000u) return FALSE;
        capacity = assigned + 16;                 /* members joined meanwhile: room to spare */
    }
}

/*---------------------------------------------------------------------------
  The requests.
---------------------------------------------------------------------------*/

/* A probe handle of the service's to the client's job handle, with the same
   access as the client's, checked as the kernel checks: a job handle
   (ERROR_INVALID_HANDLE otherwise) carrying `requiredAccess`
   (ERROR_ACCESS_DENIED otherwise). */
static DWORD ExsTakeClientJobHandle(HANDLE client, unsigned long clientHandleValue, ULONG requiredAccess,
                                    HANDLE *probe)
{
    ULONG grantedAccess = 0;
    *probe = NULL;
    if (clientHandleValue == 0 ||
        !DuplicateHandle(client, (HANDLE)(ULONG_PTR)clientHandleValue, GetCurrentProcess(), probe, 0, FALSE,
                         EXS_DUPLICATE_SAME_ACCESS)) {
        *probe = NULL;
        return EXS_ERROR_INVALID_HANDLE;
    }
    if (!ExsIsJobHandle(*probe)) {
        CloseHandle(*probe); *probe = NULL;
        return EXS_ERROR_INVALID_HANDLE;           /* STATUS_OBJECT_TYPE_MISMATCH, as from the kernel */
    }
    if (!ExsHandleBasics(*probe, &grantedAccess, NULL) || (grantedAccess & requiredAccess) != requiredAccess) {
        CloseHandle(*probe); *probe = NULL;
        return EXS_ERROR_ACCESS_DENIED;
    }
    return EXS_ERROR_SUCCESS;
}

static void ExsGuardJob(HANDLE client, unsigned long clientHandleValue, EXJOBCLOSE_REPLY *reply)
{
    HANDLE probe, serviceHandle = NULL, guardingProcess = NULL;
    ULONG grantedAccess = 0;
    PVOID jobObject;
    int existing;

    reply->Error = ExsTakeClientJobHandle(client, clientHandleValue, EXS_JOB_OBJECT_SET_ATTRIBUTES, &probe);
    if (reply->Error != EXS_ERROR_SUCCESS) return;

    EnterCriticalSection(&g_tableLock);
    jobObject = ExsObjectOfOwnHandle(probe);
    existing = (jobObject != NULL) ? ExsFindGuardedJob(jobObject) : -1;
    if (jobObject == NULL) {
        reply->Error = EXS_ERROR_NOT_ENOUGH_MEMORY;     /* the handle table could not be read */
    } else if (existing >= 0) {
        reply->WasGuarded = 1;                          /* guarded already: nothing to add     */
    } else if (g_guardedJobCount == EXS_MOST_GUARDED_JOBS) {
        reply->Error = EXS_ERROR_NOT_ENOUGH_MEMORY;
    } else {
        /* The service's own handle must be able to end the job's processes,
           whatever access the program's handle carries -- XP's kernel needs
           no access to do so. */
        if (!DuplicateHandle(GetCurrentProcess(), probe, GetCurrentProcess(), &serviceHandle,
                             EXS_JOB_OBJECT_QUERY | EXS_JOB_OBJECT_TERMINATE, FALSE, 0)) {
            serviceHandle = NULL;
            if (ExsHandleBasics(probe, &grantedAccess, NULL) &&
                (grantedAccess & (EXS_JOB_OBJECT_QUERY | EXS_JOB_OBJECT_TERMINATE)) ==
                    (EXS_JOB_OBJECT_QUERY | EXS_JOB_OBJECT_TERMINATE)) {
                serviceHandle = probe;                  /* the program's own access will do */
                probe = NULL;
            }
        }
        if (serviceHandle == NULL) {
            reply->Error = EXS_ERROR_ACCESS_DENIED;
        } else {
            if (!DuplicateHandle(GetCurrentProcess(), client, GetCurrentProcess(), &guardingProcess,
                                 EXS_SYNCHRONIZE, FALSE, 0))
                guardingProcess = NULL;                 /* watched by the poll alone        */
            g_guardedJobs[g_guardedJobCount].jobObject       = jobObject;
            g_guardedJobs[g_guardedJobCount].serviceHandle   = serviceHandle;
            g_guardedJobs[g_guardedJobCount].guardingProcess = guardingProcess;
            g_guardedJobs[g_guardedJobCount].retired         = FALSE;
            g_guardedJobCount++;
            SetEvent(g_tableChanged);
        }
    }
    LeaveCriticalSection(&g_tableLock);
    if (probe != NULL) CloseHandle(probe);
}

static void ExsUnguardJob(HANDLE client, unsigned long clientHandleValue, EXJOBCLOSE_REPLY *reply)
{
    HANDLE probe;
    PVOID jobObject;
    int existing;

    reply->Error = ExsTakeClientJobHandle(client, clientHandleValue, EXS_JOB_OBJECT_SET_ATTRIBUTES, &probe);
    if (reply->Error != EXS_ERROR_SUCCESS) return;

    EnterCriticalSection(&g_tableLock);
    jobObject = ExsObjectOfOwnHandle(probe);
    existing = (jobObject != NULL) ? ExsFindGuardedJob(jobObject) : -1;
    if (existing >= 0) {
        g_guardedJobs[existing].retired = TRUE;         /* the watch thread lets it go */
        reply->WasGuarded = 1;
        SetEvent(g_tableChanged);
    }
    LeaveCriticalSection(&g_tableLock);
    CloseHandle(probe);
}

static void ExsQueryJob(HANDLE client, DWORD clientProcessId, unsigned long clientHandleValue,
                        EXJOBCLOSE_REPLY *reply)
{
    HANDLE probe;
    PVOID jobObject;
    DWORD i;

    if (clientHandleValue == 0) {
        /* No handle: the job the client process itself belongs to. */
        EnterCriticalSection(&g_tableLock);
        for (i = 0; i < g_guardedJobCount; i++) {
            if (!g_guardedJobs[i].retired && ExsJobHasProcess(g_guardedJobs[i].serviceHandle, clientProcessId)) {
                reply->IsGuarded = 1;
                break;
            }
        }
        LeaveCriticalSection(&g_tableLock);
        return;
    }

    reply->Error = ExsTakeClientJobHandle(client, clientHandleValue, EXS_JOB_OBJECT_QUERY, &probe);
    if (reply->Error != EXS_ERROR_SUCCESS) return;
    EnterCriticalSection(&g_tableLock);
    jobObject = ExsObjectOfOwnHandle(probe);
    reply->IsGuarded = (jobObject != NULL && ExsFindGuardedJob(jobObject) >= 0) ? 1 : 0;
    LeaveCriticalSection(&g_tableLock);
    CloseHandle(probe);
}

/* One request: the client's process is opened as the client, then the
   operation runs as the service. */
static void ExsAnswerRequest(HANDLE pipe, const EXJOBCLOSE_REQUEST *request, EXJOBCLOSE_REPLY *reply)
{
    HANDLE client;
    DWORD openError;

    reply->Version = EXJOBCLOSE_PROTOCOL_VERSION;
    reply->Error = EXS_ERROR_SUCCESS;
    reply->WasGuarded = 0;
    reply->IsGuarded = 0;
    if (request->Version != EXJOBCLOSE_PROTOCOL_VERSION) {
        reply->Error = EXS_ERROR_INVALID_DATA;
        return;
    }

    if (!ImpersonateNamedPipeClient(pipe)) {
        reply->Error = EXS_ERROR_ACCESS_DENIED;
        return;
    }
    client = OpenProcess(EXS_PROCESS_DUP_HANDLE | EXS_PROCESS_QUERY_INFORMATION | EXS_SYNCHRONIZE, FALSE,
                         request->ProcessId);
    openError = GetLastError();
    RevertToSelf();
    if (client == NULL) {
        reply->Error = openError != EXS_ERROR_SUCCESS ? openError : EXS_ERROR_ACCESS_DENIED;
        return;
    }

    switch (request->Operation) {
    case EXJOBCLOSE_GUARD:   ExsGuardJob(client, request->JobHandle, reply);                      break;
    case EXJOBCLOSE_UNGUARD: ExsUnguardJob(client, request->JobHandle, reply);                    break;
    case EXJOBCLOSE_QUERY:   ExsQueryJob(client, request->ProcessId, request->JobHandle, reply);  break;
    default:                 reply->Error = EXS_ERROR_INVALID_FUNCTION;                           break;
    }
    CloseHandle(client);
}

/*---------------------------------------------------------------------------
  The pipe thread.
---------------------------------------------------------------------------*/

/* Make the OVERLAPPED ready for the next operation on the pipe: no status, no
   byte count, an offset of zero -- what Win32 requires for a device that does
   not seek, such as a pipe -- and its event not signalled.

   The offset is not a formality. ReadFile and WriteFile hand it to
   NtReadFile / NtWriteFile, which refuse a negative one with
   ERROR_INVALID_PARAMETER before the pipe file system sees the request;
   ConnectNamedPipe takes none. Left as the stack had it, this thread's
   offset depended on what the DLL_THREAD_ATTACH calls run at the thread's
   start had written there, which changes with the order in which the
   service's threads and its DLL loads happen. In one boot of seven
   (acceptance run #61) it was negative: the guardian accepted every client
   and failed every first read, and each client saw ERROR_PIPE_NOT_CONNECTED.
   test/pipeoffsetprobe.c shows the refusal on Windows 2000 and Windows XP
   alike. */
static void ExsPrepareOverlapped(EXS_OVERLAPPED *overlapped)
{
    overlapped->Internal     = 0;
    overlapped->InternalHigh = 0;
    overlapped->Offset       = 0;
    overlapped->OffsetHigh   = 0;
    ResetEvent(overlapped->hEvent);
}

/* Wait for one overlapped operation, the service's stop, or the time limit.
   Returns TRUE when the operation completed (its byte count in *bytes). */
static BOOL ExsAwaitPipeIo(HANDLE pipe, EXS_OVERLAPPED *overlapped, DWORD milliseconds, DWORD *bytes)
{
    HANDLE waits[2];
    DWORD result;
    waits[0] = overlapped->hEvent;
    waits[1] = g_serviceStop;
    result = WaitForMultipleObjects(2, waits, FALSE, milliseconds);
    if (result == EXS_WAIT_OBJECT_0)
        return GetOverlappedResult(pipe, overlapped, bytes, FALSE);
    CancelIo(pipe);                                        /* stop, or the client is too slow */
    GetOverlappedResult(pipe, overlapped, bytes, TRUE);    /* the cancelled I/O has ended     */
    return FALSE;
}

/* Start an overlapped read or write and wait for it. */
static BOOL ExsPipeTransfer(HANDLE pipe, BOOL write, void *buffer, DWORD size, EXS_OVERLAPPED *overlapped,
                            DWORD *bytes)
{
    BOOL started;
    ExsPrepareOverlapped(overlapped);
    *bytes = 0;
    started = write ? WriteFile(pipe, buffer, size, NULL, overlapped)
                    : ReadFile(pipe, buffer, size, NULL, overlapped);
    if (!started && GetLastError() != EXS_ERROR_IO_PENDING) return FALSE;
    return ExsAwaitPipeIo(pipe, overlapped, EXJOBCLOSE_SERVER_IO_MILLISECONDS, bytes);
}

/* The pipe's DACL: NETWORK denied (no remote client), LocalSystem and
   Administrators in full, Everyone may connect and exchange messages. */
static BOOL ExsBuildPipeSecurity(DWORD *descriptor, DWORD *acl, DWORD aclBytes)
{
    EXS_SID_IDENTIFIER_AUTHORITY worldAuthority = { { 0, 0, 0, 0, 0, 1 } };
    EXS_SID_IDENTIFIER_AUTHORITY ntAuthority    = { { 0, 0, 0, 0, 0, 5 } };
    PVOID everyone = NULL, network = NULL, localSystem = NULL, administrators = NULL;
    BOOL built = FALSE;

    if (AllocateAndInitializeSid(&worldAuthority, 1, EXS_SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone) &&
        AllocateAndInitializeSid(&ntAuthority, 1, EXS_SECURITY_NETWORK_RID, 0, 0, 0, 0, 0, 0, 0, &network) &&
        AllocateAndInitializeSid(&ntAuthority, 1, EXS_SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0,
                                 &localSystem) &&
        AllocateAndInitializeSid(&ntAuthority, 2, EXS_SECURITY_BUILTIN_DOMAIN_RID, EXS_DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &administrators) &&
        InitializeAcl(acl, aclBytes, EXS_ACL_REVISION) &&
        AddAccessDeniedAce(acl, EXS_ACL_REVISION, EXS_FILE_ALL_ACCESS, network) &&
        AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_FILE_ALL_ACCESS, localSystem) &&
        AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_FILE_ALL_ACCESS, administrators) &&
        AddAccessAllowedAce(acl, EXS_ACL_REVISION, EXS_PIPE_CLIENT_ACCESS, everyone) &&
        InitializeSecurityDescriptor(descriptor, EXS_SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(descriptor, TRUE, acl, FALSE))
        built = TRUE;

    if (everyone != NULL)       FreeSid(everyone);
    if (network != NULL)        FreeSid(network);
    if (localSystem != NULL)    FreeSid(localSystem);
    if (administrators != NULL) FreeSid(administrators);
    return built;
}

static DWORD WINAPI ExsJobGuardianPipeThread(void *unused)
{
    DWORD descriptor[16];                         /* SECURITY_DESCRIPTOR (20 bytes), aligned */
    DWORD acl[96];                                /* room for the four ACEs                  */
    EXS_SECURITY_ATTRIBUTES attributes;
    EXS_OVERLAPPED overlapped;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    (void)unused;

    if (!ExsBuildPipeSecurity(descriptor, acl, sizeof(acl))) return 1;
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    attributes.bInheritHandle = FALSE;
    overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (overlapped.hEvent == NULL) return 1;
    ExsPrepareOverlapped(&overlapped);           /* every field defined from the start */

    while (WaitForSingleObject(g_serviceStop, 0) != EXS_WAIT_OBJECT_0) {
        EXJOBCLOSE_REQUEST request;
        EXJOBCLOSE_REPLY reply;
        DWORD bytes = 0;
        BOOL connected;

        /* One instance, created once (FIRST_PIPE_INSTANCE: no other program
           can have taken the name first) and reused for every client. */
        if (pipe == INVALID_HANDLE_VALUE) {
            pipe = CreateNamedPipeW(EXJOBCLOSE_PIPE_NAME,
                                    EXS_PIPE_ACCESS_DUPLEX | EXS_FILE_FLAG_OVERLAPPED |
                                    EXS_FILE_FLAG_FIRST_PIPE_INSTANCE,
                                    EXS_PIPE_TYPE_MESSAGE | EXS_PIPE_READMODE_MESSAGE | EXS_PIPE_WAIT,
                                    1, sizeof(EXJOBCLOSE_REPLY), sizeof(EXJOBCLOSE_REQUEST), 0, &attributes);
            if (pipe == INVALID_HANDLE_VALUE) {
                WaitForSingleObject(g_serviceStop, EXS_PIPE_RETRY_MILLISECONDS);
                continue;
            }
        }

        /* Wait for a client. */
        ExsPrepareOverlapped(&overlapped);
        connected = ConnectNamedPipe(pipe, &overlapped);
        if (!connected) {
            DWORD error = GetLastError();
            if (error == EXS_ERROR_PIPE_CONNECTED) {
                connected = TRUE;                  /* the client came first       */
            } else if (error == EXS_ERROR_IO_PENDING) {
                connected = ExsAwaitPipeIo(pipe, &overlapped, EXS_INFINITE, &bytes);
            } else if (error != EXS_ERROR_NO_DATA) {
                /* Not an answer this service's own instance should give (a
                   client that came and went is ERROR_NO_DATA): ask again after
                   a pause, never in a loop that would hold the processor. */
                WaitForSingleObject(g_serviceStop, EXS_PIPE_RETRY_MILLISECONDS);
            }
        }
        if (!connected) {
            DisconnectNamedPipe(pipe);
            continue;
        }

        /* One request, one reply; then wait (briefly) for the client to close
           its end, so that the reply is never thrown away by the disconnect. */
        if (ExsPipeTransfer(pipe, FALSE, &request, sizeof(request), &overlapped, &bytes) &&
            bytes == sizeof(request)) {
            ExsAnswerRequest(pipe, &request, &reply);
            if (ExsPipeTransfer(pipe, TRUE, &reply, sizeof(reply), &overlapped, &bytes)) {
                BYTE afterReply;
                ExsPipeTransfer(pipe, FALSE, &afterReply, sizeof(afterReply), &overlapped, &bytes);
            }
        }
        DisconnectNamedPipe(pipe);
    }

    if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
    CloseHandle(overlapped.hEvent);
    return 0;
}

/*---------------------------------------------------------------------------
  The watch thread.
---------------------------------------------------------------------------*/

/* Drop the entry at `index` (its handles closed by the caller). */
static void ExsRemoveGuardedJob(DWORD index)
{
    g_guardedJobCount--;
    if (index != g_guardedJobCount) g_guardedJobs[index] = g_guardedJobs[g_guardedJobCount];
}

/* One look at every guarded job: end those whose last program handle has
   been closed. Retired entries go first, so that a job guarded again after
   an UNGUARD is counted without the old handle. */
static void ExsEndJobsWhoseLastHandleClosed(void)
{
    DWORD i;
    EnterCriticalSection(&g_tableLock);

    for (i = 0; i < g_guardedJobCount; ) {
        if (g_guardedJobs[i].retired) {
            CloseHandle(g_guardedJobs[i].serviceHandle);
            if (g_guardedJobs[i].guardingProcess != NULL) CloseHandle(g_guardedJobs[i].guardingProcess);
            ExsRemoveGuardedJob(i);
        } else {
            i++;
        }
    }

    for (i = 0; i < g_guardedJobCount; ) {
        EXS_GUARDED_JOB *job = &g_guardedJobs[i];
        ULONG handleCount = 0;

        /* The process that asked has ended: no need to wait on it again. */
        if (job->guardingProcess != NULL && WaitForSingleObject(job->guardingProcess, 0) == EXS_WAIT_OBJECT_0) {
            CloseHandle(job->guardingProcess);
            job->guardingProcess = NULL;
        }

        /* Only the service's handle left: the program's last handle has been
           closed -- XP's PspJobClose ends every process of the job, exit code
           0, then the job goes with the service's handle. */
        if (ExsHandleBasics(job->serviceHandle, NULL, &handleCount) && handleCount <= 1) {
            TerminateJobObject(job->serviceHandle, EXS_KILL_ON_CLOSE_EXIT_CODE);
            CloseHandle(job->serviceHandle);
            if (job->guardingProcess != NULL) CloseHandle(job->guardingProcess);
            ExsRemoveGuardedJob(i);
            continue;
        }
        i++;
    }

    LeaveCriticalSection(&g_tableLock);
}

static DWORD WINAPI ExsJobGuardianWatchThread(void *unused)
{
    HANDLE waits[EXS_MAXIMUM_WAIT_OBJECTS];
    DWORD i;
    (void)unused;

    for (;;) {
        DWORD waitCount = 0, timeout, result;
        waits[waitCount++] = g_serviceStop;
        waits[waitCount++] = g_tableChanged;

        /* The handles waited on stay open until this thread closes them. */
        EnterCriticalSection(&g_tableLock);
        for (i = 0; i < g_guardedJobCount && waitCount < EXS_MAXIMUM_WAIT_OBJECTS; i++)
            if (g_guardedJobs[i].guardingProcess != NULL) waits[waitCount++] = g_guardedJobs[i].guardingProcess;
        timeout = (g_guardedJobCount != 0) ? EXJOBCLOSE_POLL_MILLISECONDS : EXS_INFINITE;
        LeaveCriticalSection(&g_tableLock);

        result = WaitForMultipleObjects(waitCount, waits, FALSE, timeout);
        if (result == EXS_WAIT_OBJECT_0) break;
        if (result == EXS_WAIT_FAILED) {
            /* Only a handle closed under this thread makes the wait fail;
               keep watching by the poll alone, never in a loop that does not
               sleep. */
            Sleep(EXJOBCLOSE_POLL_MILLISECONDS);
        }
        ExsEndJobsWhoseLastHandleClosed();
    }

    /* The service stops: let every job go, ending no process. */
    EnterCriticalSection(&g_tableLock);
    for (i = 0; i < g_guardedJobCount; i++) {
        CloseHandle(g_guardedJobs[i].serviceHandle);
        if (g_guardedJobs[i].guardingProcess != NULL) CloseHandle(g_guardedJobs[i].guardingProcess);
    }
    g_guardedJobCount = 0;
    LeaveCriticalSection(&g_tableLock);
    return 0;
}

/* The two threads, kept so that the service's stop can wait for them. */
static HANDLE g_watchThread;
static HANDLE g_pipeThread;

/*
 * Start the job guardian: the pipe thread and the watch thread, both ending
 * with the service's stop event. Best effort, like the memory conditions:
 * without it the service still hosts its accounts, and ExKernel's
 * SetInformationJobObject refuses the flag with ERROR_SERVICE_NOT_ACTIVE.
 */
void ExsStartJobCloseGuardian(HANDLE stopEvent)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(ntdllName);

    if (ntdll == NULL) return;
    g_NtQuerySystemInformation = (PFN_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    g_NtQueryObject = (PFN_NtQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    if (g_NtQuerySystemInformation == NULL || g_NtQueryObject == NULL) return;

    g_serviceStop = stopEvent;
    InitializeCriticalSection(&g_tableLock);
    g_tableChanged = CreateEventW(NULL, FALSE /* auto-reset */, FALSE, NULL);
    if (g_tableChanged == NULL) return;

    g_watchThread = CreateThread(NULL, 0, (void *)ExsJobGuardianWatchThread, NULL, 0, NULL);
    if (g_watchThread == NULL) return;
    g_pipeThread = CreateThread(NULL, 0, (void *)ExsJobGuardianPipeThread, NULL, 0, NULL);
}

/*
 * The service stops (its stop event is set): wait for both threads to end --
 * the pipe thread cancels what it waits for and closes the pipe, the watch
 * thread lets every job go -- so that the stop event they wait on outlives
 * those waits (the service closes it next), and release them.
 */
void ExsStopJobCloseGuardian(void)
{
    HANDLE threads[2];
    DWORD count = 0;

    if (g_pipeThread != NULL)  threads[count++] = g_pipeThread;
    if (g_watchThread != NULL) threads[count++] = g_watchThread;
    if (count != 0)
        WaitForMultipleObjects(count, threads, TRUE, EXS_STOP_WAIT_MILLISECONDS);
    if (g_pipeThread != NULL)  { CloseHandle(g_pipeThread);  g_pipeThread = NULL; }
    if (g_watchThread != NULL) { CloseHandle(g_watchThread); g_watchThread = NULL; }
}
