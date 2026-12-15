/*===========================================================================
  exntdll_suspendprocess.c -- Windows XP's NtSuspendProcess / NtResumeProcess
                              (and their Zw names) on Windows 2000.

  WHAT WINDOWS XP DOES (ntoskrnl.exe 5.1.2600.5512, reverse engineered with
  its symbols). Both are system services:
    NtSuspendProcess(ProcessHandle) / NtResumeProcess(ProcessHandle):
        ObReferenceObjectByHandle(ProcessHandle, PROCESS_SUSPEND_RESUME,
                                  PsProcessType, PreviousMode)
          -> STATUS_INVALID_HANDLE / STATUS_OBJECT_TYPE_MISMATCH /
             STATUS_ACCESS_DENIED as it finds;
        PsSuspendProcess / PsResumeProcess:
          - the process's rundown protection cannot be had (the process is
            exiting or gone): STATUS_PROCESS_IS_TERMINATING;
          - otherwise every thread of the process (PsGetNextProcessThread),
            the calling thread included, is suspended (PsSuspendThread: the
            suspend count up by one; a terminating thread is skipped) or
            resumed (KeResumeThread: the count down by one), each thread's own
            result ignored, and the answer is STATUS_SUCCESS.
  A thread that suspends its own process is itself suspended on its way out of
  the service, after all the others.

  WHAT WINDOWS 2000 DOES: it has neither service, and its ntdll neither name.
  Google Chrome 49's crash handler (Crashpad) takes NtSuspendProcess from ntdll
  with GetProcAddress and calls it without a check, to hold the crashed
  process still while it writes the dump: on Windows 2000 it called address 0
  and died, and the crash was never written.

  WHAT EXWRAPPER DOES. The augmented ntdll.dll forwards the four names here,
  where Windows XP's two steps are done with Windows 2000's own services:
    * the handle, as ObReferenceObjectByHandle checks it -- NtQueryObject
      tells whether it is a handle at all (STATUS_INVALID_HANDLE), its object
      type (anything but a process: STATUS_OBJECT_TYPE_MISMATCH) and the
      access it was opened with (without PROCESS_SUSPEND_RESUME, 0x0800 --
      which Windows 2000 grants as part of PROCESS_ALL_ACCESS and of an
      explicit request, though it gives it no meaning: STATUS_ACCESS_DENIED);
      NtCurrentProcess() has every access, as in Windows XP;
    * the threads: NtQueryInformationProcess gives the process's id and
      whether it is exiting (an exit status other than STATUS_PENDING:
      STATUS_PROCESS_IS_TERMINATING), the process list
      (NtQuerySystemInformation, SystemProcessInformation) its threads, and
      each is opened by its id (NtOpenThread, THREAD_SUSPEND_RESUME) and
      suspended or resumed (NtSuspendThread / NtResumeThread), its own result
      ignored; the calling thread, when its own process is suspended, last.

  WHERE IT DIFFERS FROM WINDOWS XP:
    * Each thread is reached through its own handle, so its own access rights
      apply as well (Windows XP's kernel needs only the process handle's): a
      thread the caller may not open is left running.
    * A process handle without PROCESS_QUERY_INFORMATION is first duplicated
      with it, so the process's security must grant that too.
    * The threads are those of one snapshot of the process list: a thread
      created while the call runs may be left out -- as with Windows XP, which
      walks the live list once.
===========================================================================*/
#include "excore.h"

typedef struct _EXNT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXNT_UNICODE_STRING;

typedef struct _EXNT_OBJECT_ATTRIBUTES {
    ULONG                Length;
    HANDLE               RootDirectory;
    EXNT_UNICODE_STRING *ObjectName;
    ULONG                Attributes;
    PVOID                SecurityDescriptor;
    PVOID                SecurityQualityOfService;
} EXNT_OBJECT_ATTRIBUTES;

typedef struct _EXNT_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} EXNT_CLIENT_ID;

/* OBJECT_BASIC_INFORMATION (NtQueryObject class 0): the fields used here
   lead the structure. */
typedef struct _EXNT_OBJECT_BASIC_INFORMATION {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG Reserved[10];
} EXNT_OBJECT_BASIC_INFORMATION;

typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE handle, ULONG informationClass, PVOID information,
                                             ULONG length, PULONG returnLength);
typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                        ULONG length, PULONG returnLength);
typedef NTSTATUS (WINAPI *PFN_NtOpenThread)(HANDLE *thread, ULONG desiredAccess,
                                            EXNT_OBJECT_ATTRIBUTES *attributes, EXNT_CLIENT_ID *clientId);
typedef NTSTATUS (WINAPI *PFN_NtSuspendResumeThread)(HANDLE thread, PULONG previousSuspendCount);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);
typedef NTSTATUS (WINAPI *PFN_NtDuplicateObject)(HANDLE sourceProcess, HANDLE sourceHandle, HANDLE targetProcess,
                                                 HANDLE *targetHandle, ULONG desiredAccess, ULONG attributes,
                                                 ULONG options);

__declspec(dllimport) DWORD  WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID block);

#define STATUS_SUCCESS_                  ((NTSTATUS)0x00000000)
#define STATUS_PENDING_                  ((NTSTATUS)0x00000103)
#define STATUS_INFO_LENGTH_MISMATCH_     ((NTSTATUS)0xC0000004)
#define STATUS_ACCESS_DENIED_            ((NTSTATUS)0xC0000022)
#define STATUS_OBJECT_TYPE_MISMATCH_     ((NTSTATUS)0xC0000024)
#define STATUS_NO_MEMORY_                ((NTSTATUS)0xC0000017)
#define STATUS_PROCESS_IS_TERMINATING_   ((NTSTATUS)0xC000010A)
#define STATUS_PROCEDURE_NOT_FOUND_      ((NTSTATUS)0xC000007A)
#define NT_SUCCESS_(status)              ((NTSTATUS)(status) >= 0)

#define PROCESS_SUSPEND_RESUME_          0x00000800UL
#define PROCESS_QUERY_INFORMATION_       0x00000400UL
#define THREAD_SUSPEND_RESUME_           0x00000002UL
#define OBJECT_BASIC_INFORMATION_CLASS   0
#define OBJECT_TYPE_INFORMATION_CLASS    2
#define SYSTEM_PROCESS_INFORMATION_CLASS 5
#define CURRENT_PROCESS_PSEUDO_HANDLE    ((HANDLE)(LONG_PTR)-1)
#define CURRENT_THREAD_PSEUDO_HANDLE     ((HANDLE)(LONG_PTR)-2)

/* SYSTEM_PROCESS_INFORMATION and SYSTEM_THREAD_INFORMATION (class 5), at
   their x86 offsets on Windows 2000 (and XP): each process entry, its
   threads right after the process part. */
#define PROCESS_ENTRY_NEXT_OFFSET        0x00
#define PROCESS_ENTRY_THREAD_COUNT       0x04
#define PROCESS_ENTRY_PROCESS_ID         0x44
#define PROCESS_ENTRY_THREADS            0xB8
#define THREAD_ENTRY_SIZE                0x40
#define THREAD_ENTRY_PROCESS_ID          0x20     /* CLIENT_ID.UniqueProcess */
#define THREAD_ENTRY_THREAD_ID           0x24     /* CLIENT_ID.UniqueThread */

/* The process list is read whole: the buffer grows until it fits, up to a
   size no real system reaches. */
#define PROCESS_LIST_FIRST_SIZE          0x10000UL
#define PROCESS_LIST_LARGEST_SIZE        0x4000000UL

/* The object type name of a process: "Process". */
static const WCHAR kProcessTypeName[] = { 'P','r','o','c','e','s','s', 0 };
#define PROCESS_TYPE_NAME_BYTES          (7 * sizeof(WCHAR))

typedef struct _NATIVE_ROUTINES {
    PFN_NtQueryObject             queryObject;
    PFN_NtQueryInformationProcess queryInformationProcess;
    PFN_NtQuerySystemInformation  querySystemInformation;
    PFN_NtOpenThread              openThread;
    PFN_NtSuspendResumeThread     suspendThread;
    PFN_NtSuspendResumeThread     resumeThread;
    PFN_NtClose                   close;
    PFN_NtDuplicateObject         duplicateObject;
} NATIVE_ROUTINES;

/* Windows 2000's ntdll services used here (all of them are there). */
static BOOL FindNativeRoutines(NATIVE_ROUTINES *routines)
{
    routines->queryObject = (PFN_NtQueryObject)ExCoreGetNtRoutine("NtQueryObject");
    routines->queryInformationProcess =
        (PFN_NtQueryInformationProcess)ExCoreGetNtRoutine("NtQueryInformationProcess");
    routines->querySystemInformation = (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    routines->openThread = (PFN_NtOpenThread)ExCoreGetNtRoutine("NtOpenThread");
    routines->suspendThread = (PFN_NtSuspendResumeThread)ExCoreGetNtRoutine("NtSuspendThread");
    routines->resumeThread = (PFN_NtSuspendResumeThread)ExCoreGetNtRoutine("NtResumeThread");
    routines->close = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    routines->duplicateObject = (PFN_NtDuplicateObject)ExCoreGetNtRoutine("NtDuplicateObject");
    return routines->queryObject != NULL && routines->queryInformationProcess != NULL &&
           routines->querySystemInformation != NULL && routines->openThread != NULL &&
           routines->suspendThread != NULL && routines->resumeThread != NULL && routines->close != NULL &&
           routines->duplicateObject != NULL;
}

static ULONG UlongAt(const BYTE *at)
{
    return (ULONG)at[0] | ((ULONG)at[1] << 8) | ((ULONG)at[2] << 16) | ((ULONG)at[3] << 24);
}

/*---------------------------------------------------------------------------
  Windows XP's ObReferenceObjectByHandle(ProcessHandle, PROCESS_SUSPEND_RESUME,
  PsProcessType): a handle, of a process, opened with that access.
---------------------------------------------------------------------------*/
static NTSTATUS CheckProcessHandle(const NATIVE_ROUTINES *routines, HANDLE process)
{
    EXNT_OBJECT_BASIC_INFORMATION basic;
    union {
        EXNT_UNICODE_STRING name;               /* OBJECT_TYPE_INFORMATION starts with its name */
        BYTE                bytes[512];
    } type;
    NTSTATUS status;
    ULONG index;

    if (process == CURRENT_PROCESS_PSEUDO_HANDLE) return STATUS_SUCCESS_;
    status = routines->queryObject(process, OBJECT_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), NULL);
    if (!NT_SUCCESS_(status)) return status;
    status = routines->queryObject(process, OBJECT_TYPE_INFORMATION_CLASS, &type, sizeof(type), NULL);
    if (!NT_SUCCESS_(status)) return status;
    if (type.name.Length != PROCESS_TYPE_NAME_BYTES || type.name.Buffer == NULL) return STATUS_OBJECT_TYPE_MISMATCH_;
    for (index = 0; index < PROCESS_TYPE_NAME_BYTES / sizeof(WCHAR); index++)
        if (type.name.Buffer[index] != kProcessTypeName[index]) return STATUS_OBJECT_TYPE_MISMATCH_;
    if (!(basic.GrantedAccess & PROCESS_SUSPEND_RESUME_)) return STATUS_ACCESS_DENIED_;
    return STATUS_SUCCESS_;
}

/* The process's id, and whether it is exiting -- through a duplicate with
   PROCESS_QUERY_INFORMATION when the handle lacks that access. */
static NTSTATUS QueryProcess(const NATIVE_ROUTINES *routines, HANDLE process, ULONG_PTR *processId)
{
    PROCESS_BASIC_INFORMATION information;
    HANDLE queryHandle = NULL;
    NTSTATUS status;

    status = routines->queryInformationProcess(process, ProcessBasicInformation, &information,
                                               sizeof(information), NULL);
    if (status == STATUS_ACCESS_DENIED_) {
        status = routines->duplicateObject(CURRENT_PROCESS_PSEUDO_HANDLE, process, CURRENT_PROCESS_PSEUDO_HANDLE,
                                           &queryHandle, PROCESS_QUERY_INFORMATION_, 0, 0);
        if (NT_SUCCESS_(status)) {
            status = routines->queryInformationProcess(queryHandle, ProcessBasicInformation, &information,
                                                       sizeof(information), NULL);
            routines->close(queryHandle);
        }
    }
    if (!NT_SUCCESS_(status)) return status;
    if (information.ExitStatus != STATUS_PENDING_) return STATUS_PROCESS_IS_TERMINATING_;   /* no rundown */
    *processId = information.UniqueProcessId;
    return STATUS_SUCCESS_;
}

/* The whole process list (the caller frees it), or NULL. */
static BYTE *ReadProcessList(const NATIVE_ROUTINES *routines, NTSTATUS *status)
{
    ULONG size = PROCESS_LIST_FIRST_SIZE;
    for (;;) {
        BYTE *buffer = (BYTE *)HeapAlloc(GetProcessHeap(), 0, size);
        if (buffer == NULL) { *status = STATUS_NO_MEMORY_; return NULL; }
        *status = routines->querySystemInformation(SYSTEM_PROCESS_INFORMATION_CLASS, buffer, size, NULL);
        if (NT_SUCCESS_(*status)) return buffer;
        HeapFree(GetProcessHeap(), 0, buffer);
        if (*status != STATUS_INFO_LENGTH_MISMATCH_ || size >= PROCESS_LIST_LARGEST_SIZE) return NULL;
        size *= 2;
    }
}

/* Windows XP's PsSuspendProcess / PsResumeProcess over Windows 2000's thread
   services: every thread of the process, each result ignored. */
static NTSTATUS SuspendOrResumeThreads(const NATIVE_ROUTINES *routines, ULONG_PTR processId, BOOL suspend)
{
    PFN_NtSuspendResumeThread operation = suspend ? routines->suspendThread : routines->resumeThread;
    ULONG_PTR currentThreadId = GetCurrentThreadId();
    BOOL callerIsAmongThem = FALSE;
    NTSTATUS status;
    BYTE *list = ReadProcessList(routines, &status);
    BYTE *entry = list;

    if (list == NULL) return status;
    for (;;) {
        if ((ULONG_PTR)UlongAt(entry + PROCESS_ENTRY_PROCESS_ID) == processId) {
            ULONG threadCount = UlongAt(entry + PROCESS_ENTRY_THREAD_COUNT), index;
            for (index = 0; index < threadCount; index++) {
                const BYTE *thread = entry + PROCESS_ENTRY_THREADS + index * THREAD_ENTRY_SIZE;
                EXNT_CLIENT_ID clientId;
                EXNT_OBJECT_ATTRIBUTES attributes;
                HANDLE handle;
                /* each thread entry names its own process: a layout this code
                   does not know stops here rather than touch another thread */
                if ((ULONG_PTR)UlongAt(thread + THREAD_ENTRY_PROCESS_ID) != processId) break;
                clientId.UniqueProcess = (HANDLE)processId;
                clientId.UniqueThread = (HANDLE)(ULONG_PTR)UlongAt(thread + THREAD_ENTRY_THREAD_ID);
                if ((ULONG_PTR)clientId.UniqueThread == currentThreadId) {
                    callerIsAmongThem = TRUE;          /* the caller's own thread goes last */
                    continue;
                }
                attributes.Length = sizeof(attributes);
                attributes.RootDirectory = NULL;
                attributes.ObjectName = NULL;
                attributes.Attributes = 0;
                attributes.SecurityDescriptor = NULL;
                attributes.SecurityQualityOfService = NULL;
                if (NT_SUCCESS_(routines->openThread(&handle, THREAD_SUSPEND_RESUME_, &attributes, &clientId))) {
                    operation(handle, NULL);
                    routines->close(handle);
                }
            }
            break;
        }
        if (UlongAt(entry + PROCESS_ENTRY_NEXT_OFFSET) == 0) break;
        entry += UlongAt(entry + PROCESS_ENTRY_NEXT_OFFSET);
    }
    HeapFree(GetProcessHeap(), 0, list);
    /* a thread suspending its own process: Windows XP suspends it on its way
       out of the service, after the others; resuming it changes nothing (it
       runs) */
    if (callerIsAmongThem && suspend) operation(CURRENT_THREAD_PSEUDO_HANDLE, NULL);
    return STATUS_SUCCESS_;
}

static NTSTATUS SuspendOrResumeProcess(HANDLE process, BOOL suspend)
{
    NATIVE_ROUTINES routines;
    ULONG_PTR processId = 0;
    NTSTATUS status;
    if (!FindNativeRoutines(&routines)) return STATUS_PROCEDURE_NOT_FOUND_;
    status = CheckProcessHandle(&routines, process);
    if (!NT_SUCCESS_(status)) return status;
    status = QueryProcess(&routines, process, &processId);
    if (!NT_SUCCESS_(status)) return status;
    return SuspendOrResumeThreads(&routines, processId, suspend);
}

NTSTATUS WINAPI ExNtdllNtSuspendProcess(HANDLE ProcessHandle)
{
    return SuspendOrResumeProcess(ProcessHandle, TRUE);
}

NTSTATUS WINAPI ExNtdllNtResumeProcess(HANDLE ProcessHandle)
{
    return SuspendOrResumeProcess(ProcessHandle, FALSE);
}
