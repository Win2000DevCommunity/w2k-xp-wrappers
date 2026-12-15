/*============================================================================
 * exkernel_jobclose.c -- SetInformationJobObject / QueryInformationJobObject
 *                        with Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
 *                        for every program on Windows 2000.
 *
 * WHY
 * ---
 * Chromium's sandbox -- Steam's web helper (bin\cef\cef.winxp, Chromium
 * Embedded 3.2623) and every Chromium-based browser that runs on Windows XP --
 * puts each sandboxed process (the page renderers) in a job object whose
 * extended limits include JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (Chromium's
 * sandbox::Job::Init: JOB_LOCKDOWN = DIE_ON_UNHANDLED_EXCEPTION |
 * ACTIVE_PROCESS | KILL_ON_JOB_CLOSE, LimitFlags 0x2408). Windows 2000's
 * kernel refuses the flag: SetInformationJobObject fails with
 * ERROR_INVALID_PARAMETER, the sandbox cannot create the renderer ("Failed
 * to launch child process" in the web helper's log), and Steam's store,
 * community and sign-up pages stay black. Traced on Windows 2000 with LTRACE
 * and gdb: with the flag taken out of that one call, the sandboxed renderer
 * starts and draws the page.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, reverse-engineered; see
 * include/exjobclose.h for the whole picture)
 * ---------------------------------------------------------------------
 *   NtSetInformationJobObject: the extended limit class accepts the flags
 *     0x3FFF (Windows 2000: 0x1FFF -- the only difference is
 *     KILL_ON_JOB_CLOSE, 0x2000); the basic class accepts 0xFF and keeps the
 *     job's extended flags; the extended class replaces all of them. The
 *     handle needs JOB_OBJECT_SET_ATTRIBUTES; the kernel references the handle
 *     before it validates the flags.
 *   NtQueryInformationJobObject: the basic and the extended class both return
 *     the job's whole LimitFlags, KILL_ON_JOB_CLOSE included.
 *   PspJobClose: when the job's LAST handle is closed and the flag is set,
 *     every process in the job ends with exit code 0.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The augmented kernel32 forwards SetInformationJobObject and
 * QueryInformationJobObject here (tools/augment_sysrepl_office.py,
 * KERNEL32_REDIRECTS); the genuine routines stay at kernel32's ordinal-only
 * aliases 1137 and 1138 (exkernel_native.c). Windows 2000's kernel keeps
 * every limit but this one; the ExSvcHost service keeps the job-close
 * behaviour (exsvchost_jobclose.c), and this file asks it to, over the pipe
 * of include/exjobclose.h:
 *
 *   SetInformationJobObject(job, JobObjectExtendedLimitInformation, ...)
 *     with the flag:    1. the service GUARDS the job -- it checks the handle
 *                          as the kernel would (a job handle with
 *                          JOB_OBJECT_SET_ATTRIBUTES: ERROR_INVALID_HANDLE or
 *                          ERROR_ACCESS_DENIED otherwise, as on XP);
 *                       2. Windows 2000's routine sets the other limits, from
 *                          a copy without the flag;
 *                       3. if it fails (another invalid flag, a bad
 *                          working-set size, ...), the job is put back the way
 *                          it was -- unguarded unless it was guarded before --
 *                          and its error returned: the call changes nothing,
 *                          as on XP.
 *     without the flag: Windows 2000's routine; on success the service stops
 *                       guarding the job (an extended set replaces every
 *                       extended flag, on XP as here).
 *   Every other class, length or buffer: Windows 2000's routine, untouched
 *   (the basic class refuses the flag on XP as on Windows 2000).
 *
 *   QueryInformationJobObject(job, JobObjectBasicLimitInformation or
 *   JobObjectExtendedLimitInformation, ...): Windows 2000's routine, then the
 *   flag is added to LimitFlags if the service guards the job (a NULL handle
 *   is the caller's own job, as Windows 2000 and XP read it).
 *
 * If the service cannot be reached (ExWrapper being removed, the service
 * stopped), a request for the flag fails with ERROR_SERVICE_NOT_ACTIVE and
 * changes nothing: the job is never set up without the behaviour the caller
 * asked for. Queries then report what Windows 2000 holds.
 *
 * The calls into the service are made with the process's own identity: a
 * thread that impersonates has its token set aside for the request and put
 * back after it (the service opens the calling process as its client, and
 * the job handle belongs to the process, not to the impersonated user).
 * The caller's last-error value is left as it was on success, as kernel32's
 * own routines leave it.
 *============================================================================*/
#include "excore.h"
#include "exkernel_native.h"
#include "exjobclose.h"

/*---------------------------------------------------------------------------
  Windows definitions (winnt.h / winbase.h / winerror.h).
---------------------------------------------------------------------------*/
#define EXK_JOB_BASIC_LIMIT_CLASS          2   /* JobObjectBasicLimitInformation    */
#define EXK_JOB_EXTENDED_LIMIT_CLASS       9   /* JobObjectExtendedLimitInformation */

#define EXK_ERROR_SUCCESS                  0u
#define EXK_ERROR_FILE_NOT_FOUND           2u
#define EXK_ERROR_PATH_NOT_FOUND           3u
#define EXK_ERROR_PROC_NOT_FOUND           127u
#define EXK_ERROR_BROKEN_PIPE              109u
#define EXK_ERROR_PIPE_BUSY                231u
#define EXK_ERROR_NO_DATA                  232u
#define EXK_ERROR_PIPE_NOT_CONNECTED       233u
#define EXK_ERROR_INVALID_DATA             13u
#define EXK_ERROR_NO_TOKEN                 1008u
#define EXK_ERROR_SERVICE_NOT_ACTIVE       1062u

#define EXK_FILE_READ_DATA                 0x0001u
#define EXK_FILE_WRITE_DATA                0x0002u
#define EXK_FILE_WRITE_ATTRIBUTES          0x0100u
#define EXK_SYNCHRONIZE                    0x00100000u
#define EXK_OPEN_EXISTING                  3u
#define EXK_SECURITY_SQOS_PRESENT          0x00100000u
#define EXK_SECURITY_IMPERSONATION         0x00020000u   /* SecurityImpersonation << 16 */
#define EXK_PIPE_READMODE_MESSAGE          0x00000002u
#define EXK_TOKEN_IMPERSONATE              0x0004u
#define EXK_PIPE_OPEN_ATTEMPTS             3     /* connecting while the pipe is busy    */
#define EXK_GUARDIAN_EXCHANGE_ATTEMPTS     3     /* sending a request the service dropped */

/* JOBOBJECT_BASIC_LIMIT_INFORMATION and JOBOBJECT_EXTENDED_LIMIT_INFORMATION
   as the 32-bit Windows lays them out (48 and 112 bytes; LimitFlags at 16). */
typedef struct _EXK_JOB_BASIC_LIMITS {
    LARGE_INTEGER PerProcessUserTimeLimit;
    LARGE_INTEGER PerJobUserTimeLimit;
    DWORD         LimitFlags;
    SIZE_T        MinimumWorkingSetSize;
    SIZE_T        MaximumWorkingSetSize;
    DWORD         ActiveProcessLimit;
    ULONG_PTR     Affinity;
    DWORD         PriorityClass;
    DWORD         SchedulingClass;
} EXK_JOB_BASIC_LIMITS;

typedef struct _EXK_IO_COUNTERS {
    ULONGLONG ReadOperationCount, WriteOperationCount, OtherOperationCount;
    ULONGLONG ReadTransferCount,  WriteTransferCount,  OtherTransferCount;
} EXK_IO_COUNTERS;

typedef struct _EXK_JOB_EXTENDED_LIMITS {
    EXK_JOB_BASIC_LIMITS BasicLimitInformation;
    EXK_IO_COUNTERS      IoInfo;
    SIZE_T               ProcessMemoryLimit;
    SIZE_T               JobMemoryLimit;
    SIZE_T               PeakProcessMemoryUsed;
    SIZE_T               PeakJobMemoryUsed;
} EXK_JOB_EXTENDED_LIMITS;

/* The layouts must be Windows' own: fail the build otherwise. */
typedef char ExkBasicLimitsAreWindowsSize[(sizeof(EXK_JOB_BASIC_LIMITS) == 48) ? 1 : -1];
typedef char ExkExtendedLimitsAreWindowsSize[(sizeof(EXK_JOB_EXTENDED_LIMITS) == 112) ? 1 : -1];

typedef BOOL (WINAPI *PFN_SetInformationJobObject)(HANDLE job, int informationClass, PVOID information,
                                                   DWORD informationLength);
typedef BOOL (WINAPI *PFN_QueryInformationJobObject)(HANDLE job, int informationClass, PVOID information,
                                                     DWORD informationLength, DWORD *returnLength);

__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL   WINAPI ReadProcessMemory(HANDLE process, const void *address, void *buffer,
                                                      SIZE_T size, SIZE_T *bytesRead);
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR *name, DWORD access, DWORD shareMode,
                                                void *securityAttributes, DWORD creation,
                                                DWORD flagsAndAttributes, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI WaitNamedPipeW(const WCHAR *name, DWORD timeout);
__declspec(dllimport) BOOL   WINAPI SetNamedPipeHandleState(HANDLE pipe, DWORD *mode, DWORD *maxCollection,
                                                            DWORD *collectTimeout);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE file, const void *buffer, DWORD size, DWORD *written,
                                              void *overlapped);
__declspec(dllimport) BOOL   WINAPI ReadFile(HANDLE file, void *buffer, DWORD size, DWORD *read, void *overlapped);
__declspec(dllimport) BOOL   WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf,
                                                    HANDLE *token);
__declspec(dllimport) BOOL   WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL   WINAPI SetThreadToken(HANDLE *thread, HANDLE token);

BOOL WINAPI ExKernelSetInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                            DWORD informationLength);
BOOL WINAPI ExKernelQueryInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                              DWORD informationLength, DWORD *returnLength);

/*---------------------------------------------------------------------------
  The calling thread's impersonation, set aside around a request to the
  service and put back after it.
---------------------------------------------------------------------------*/
typedef struct _EXK_SET_ASIDE_IMPERSONATION {
    HANDLE token;        /* the thread's impersonation token, or NULL if it had none */
} EXK_SET_ASIDE_IMPERSONATION;

static void ExkSetImpersonationAside(EXK_SET_ASIDE_IMPERSONATION *setAside)
{
    setAside->token = NULL;
    /* OpenAsSelf: the token is opened with the process's identity, which can
       always open its own thread's token for TOKEN_IMPERSONATE. */
    if (OpenThreadToken(GetCurrentThread(), EXK_TOKEN_IMPERSONATE, TRUE, &setAside->token)) {
        if (!RevertToSelf()) {
            /* Cannot drop the impersonation: go on with it (the service then
               judges the request by the impersonated user's rights). */
            CloseHandle(setAside->token);
            setAside->token = NULL;
        }
    } else {
        setAside->token = NULL;          /* ERROR_NO_TOKEN: not impersonating */
    }
}

static void ExkPutImpersonationBack(EXK_SET_ASIDE_IMPERSONATION *setAside)
{
    if (setAside->token != NULL) {
        SetThreadToken(NULL, setAside->token);
        CloseHandle(setAside->token);
        setAside->token = NULL;
    }
}

/*---------------------------------------------------------------------------
  One exchange with the ExSvcHost service: connect, send the request, read
  the answer. Returns the service's Win32 answer (ERROR_SUCCESS with *reply
  filled in), or ERROR_SERVICE_NOT_ACTIVE when the service cannot be
  reached, or the transport's error. *requestSent tells whether the request
  reached the pipe at all.

  The request and the answer are written and read separately (not with
  TransactNamedPipe) for that one fact: the service drops a client that has
  not sent its request within its time limit (EXJOBCLOSE_SERVER_IO_
  MILLISECONDS -- one slow client must not hold the guardian's single pipe
  instance), and a client held up that long between connecting and writing
  (paged out on a machine short of memory, say) finds its write refused with
  the pipe disconnected. Such a request never reached the service, which has
  not acted on it, so it can be sent again on a new connection.
---------------------------------------------------------------------------*/
static DWORD ExkExchangeWithGuardian(const EXJOBCLOSE_REQUEST *request, EXJOBCLOSE_REPLY *reply,
                                     BOOL *requestSent)
{
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD readMode = EXK_PIPE_READMODE_MESSAGE;
    DWORD bytes = 0;
    DWORD result;
    int attempt;

    *requestSent = FALSE;
    for (attempt = 0; attempt < EXK_PIPE_OPEN_ATTEMPTS; attempt++) {
        pipe = CreateFileW(EXJOBCLOSE_PIPE_NAME,
                           EXK_FILE_READ_DATA | EXK_FILE_WRITE_DATA | EXK_FILE_WRITE_ATTRIBUTES | EXK_SYNCHRONIZE,
                           0, NULL, EXK_OPEN_EXISTING,
                           EXK_SECURITY_SQOS_PRESENT | EXK_SECURITY_IMPERSONATION, NULL);
        if (pipe != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != EXK_ERROR_PIPE_BUSY) break;          /* no service listening */
        if (!WaitNamedPipeW(EXJOBCLOSE_PIPE_NAME, EXJOBCLOSE_CLIENT_WAIT_MILLISECONDS)) break;
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        DWORD openError = GetLastError();
        return (openError == EXK_ERROR_FILE_NOT_FOUND || openError == EXK_ERROR_PATH_NOT_FOUND ||
                openError == EXK_ERROR_PIPE_BUSY) ? EXK_ERROR_SERVICE_NOT_ACTIVE : openError;
    }

    if (!SetNamedPipeHandleState(pipe, &readMode, NULL, NULL)) {
        result = GetLastError();
    } else if (!WriteFile(pipe, request, sizeof(*request), &bytes, NULL)) {
        result = GetLastError();                                  /* the request was not sent */
    } else {
        *requestSent = TRUE;
        if (!ReadFile(pipe, reply, sizeof(*reply), &bytes, NULL))
            result = GetLastError();
        else if (bytes != sizeof(*reply) || reply->Version != EXJOBCLOSE_PROTOCOL_VERSION)
            result = EXK_ERROR_INVALID_DATA;                      /* not our service's answer */
        else
            result = reply->Error;
    }
    CloseHandle(pipe);
    return result;
}

/*---------------------------------------------------------------------------
  One request to the ExSvcHost service, sent again (at most
  EXK_GUARDIAN_EXCHANGE_ATTEMPTS times in all) when the service dropped the
  connection before the request reached it. Every request is answered from
  the job's state when the service acts on it, so a request the service has
  seen is never sent twice.
---------------------------------------------------------------------------*/
static DWORD ExkAskJobGuardian(DWORD operation, HANDLE job, EXJOBCLOSE_REPLY *reply)
{
    EXJOBCLOSE_REQUEST request;
    EXK_SET_ASIDE_IMPERSONATION setAside;
    DWORD result = EXK_ERROR_SERVICE_NOT_ACTIVE;
    BOOL requestSent = FALSE;
    int exchange;

    request.Version   = EXJOBCLOSE_PROTOCOL_VERSION;
    request.Operation = operation;
    request.ProcessId = GetCurrentProcessId();
    request.JobHandle = (unsigned long)(ULONG_PTR)job;
    reply->Version = 0; reply->Error = 0; reply->WasGuarded = 0; reply->IsGuarded = 0;

    ExkSetImpersonationAside(&setAside);
    for (exchange = 0; exchange < EXK_GUARDIAN_EXCHANGE_ATTEMPTS; exchange++) {
        result = ExkExchangeWithGuardian(&request, reply, &requestSent);
        if (requestSent ||
            (result != EXK_ERROR_PIPE_NOT_CONNECTED && result != EXK_ERROR_BROKEN_PIPE &&
             result != EXK_ERROR_NO_DATA))
            break;
    }
    ExkPutImpersonationBack(&setAside);
    return result;
}

/*===========================================================================
  SetInformationJobObject -- Windows XP's contract.
===========================================================================*/
BOOL WINAPI ExKernelSetInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                            DWORD informationLength)
{
    PFN_SetInformationJobObject nativeSet =
        (PFN_SetInformationJobObject)ExKernelNativeKernel32Routine(ExNativeSetInformationJobObject);
    DWORD callerLastError = GetLastError();
    EXK_JOB_EXTENDED_LIMITS limits;
    EXJOBCLOSE_REPLY reply;
    SIZE_T bytesCopied = 0;
    DWORD guardError;

    if (nativeSet == NULL) {
        SetLastError(EXK_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    /* Only the extended limits carry the flag; everything else -- and an
       extended set the kernel will refuse for its length or its buffer -- is
       Windows 2000's routine as it stands (its answers are XP's). */
    if (informationClass != EXK_JOB_EXTENDED_LIMIT_CLASS || information == NULL ||
        informationLength != sizeof(EXK_JOB_EXTENDED_LIMITS))
        return nativeSet(job, informationClass, information, informationLength);

    /* Read the caller's limits the way the kernel does -- a copy, never a
       fault in the caller's process. An unreadable buffer goes to the kernel
       unchanged, which reports it as XP does (ERROR_NOACCESS). */
    if (!ReadProcessMemory(GetCurrentProcess(), information, &limits, sizeof(limits), &bytesCopied) ||
        bytesCopied != sizeof(limits))
        return nativeSet(job, informationClass, information, informationLength);

    if ((limits.BasicLimitInformation.LimitFlags & EXJOBCLOSE_KILL_ON_JOB_CLOSE) == 0) {
        /* Without the flag: Windows 2000 does it all; a successful extended set
           replaces every extended flag, so the job is no longer guarded. With
           no service reachable no job is guarded, and there is nothing to undo. */
        if (!nativeSet(job, informationClass, information, informationLength)) return FALSE;
        ExkAskJobGuardian(EXJOBCLOSE_UNGUARD, job, &reply);
        SetLastError(callerLastError);
        return TRUE;
    }

    /* With the flag: the service guards the job first -- it answers for the
       handle as the kernel would -- then Windows 2000 sets the other limits. */
    guardError = ExkAskJobGuardian(EXJOBCLOSE_GUARD, job, &reply);
    if (guardError != EXK_ERROR_SUCCESS) {
        SetLastError(guardError);
        return FALSE;
    }

    limits.BasicLimitInformation.LimitFlags &= ~EXJOBCLOSE_KILL_ON_JOB_CLOSE;
    if (!nativeSet(job, informationClass, &limits, sizeof(limits))) {
        /* Windows 2000 refused the other limits (as XP would have): the call
           changes nothing, so a job that was not guarded before is not now. */
        DWORD nativeError = GetLastError();
        EXJOBCLOSE_REPLY undoReply;
        if (!reply.WasGuarded) ExkAskJobGuardian(EXJOBCLOSE_UNGUARD, job, &undoReply);
        SetLastError(nativeError);
        return FALSE;
    }

    SetLastError(callerLastError);
    return TRUE;
}

/*===========================================================================
  QueryInformationJobObject -- the limit classes report the flag as XP does.
===========================================================================*/
BOOL WINAPI ExKernelQueryInformationJobObject(HANDLE job, int informationClass, PVOID information,
                                              DWORD informationLength, DWORD *returnLength)
{
    PFN_QueryInformationJobObject nativeQuery =
        (PFN_QueryInformationJobObject)ExKernelNativeKernel32Routine(ExNativeQueryInformationJobObject);
    DWORD callerLastError;
    EXJOBCLOSE_REPLY reply;

    if (nativeQuery == NULL) {
        SetLastError(EXK_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    if (!nativeQuery(job, informationClass, information, informationLength, returnLength)) return FALSE;

    if (informationClass != EXK_JOB_BASIC_LIMIT_CLASS && informationClass != EXK_JOB_EXTENDED_LIMIT_CLASS)
        return TRUE;

    /* The kernel has just filled at least the class's structure (both begin
       with JOBOBJECT_BASIC_LIMIT_INFORMATION), so LimitFlags is writable. */
    callerLastError = GetLastError();
    if (ExkAskJobGuardian(EXJOBCLOSE_QUERY, job, &reply) == EXK_ERROR_SUCCESS && reply.IsGuarded)
        ((EXK_JOB_BASIC_LIMITS *)information)->LimitFlags |= EXJOBCLOSE_KILL_ON_JOB_CLOSE;
    SetLastError(callerLastError);
    return TRUE;
}
