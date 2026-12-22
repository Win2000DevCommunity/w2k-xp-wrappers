/*===========================================================================
  exntdll_unhandled.c -- Windows XP's RtlUnhandledExceptionFilter and
                         RtlUnhandledExceptionFilter2: the exception filter
                         Windows XP's system components put on their own
                         __except blocks.

  Windows XP's Text Services Framework (msctf.dll 5.1.2600.5512, which WPF's
  text input loads on every WPF thread once a text service is registered --
  Office 2010 registers one) imports RtlUnhandledExceptionFilter; Windows
  2000's ntdll does not have it, so the DLL could not load there.

  WHAT WINDOWS XP DOES (ntdll.dll 5.1.2600.5512, read with its symbols):

      LONG RtlUnhandledExceptionFilter(EXCEPTION_POINTERS *Exception) 7C9659AF
          return RtlUnhandledExceptionFilter2(Exception, "");

      LONG RtlUnhandledExceptionFilter2(EXCEPTION_POINTERS *Exception,
                                        const char *Description)  7C965029
      A debugger present -- the process's own (PEB->BeingDebugged) or the
      kernel debugger (NtQuerySystemInformation, class
      SystemKernelDebuggerInformation) -- is told what happened, in the
      process whose command line is quoted, and the debugger is entered:
          an access violation: the instruction, read or write, the address
              (or "a NULL pointer");
          an in-page error: the instruction, the address, the I/O status and
              what it means for the three statuses it names;
          STATUS_POSSIBLE_DEADLOCK (a critical section or a resource whose
              wait timed out, ExceptionInformation[0]): which, read inside a
              __try -- a resource is a critical section whose debug
              information is of type RTL_RESOURCE_TYPE -- and who owns it;
          STATUS_STACK_BUFFER_OVERRUN: what a /GS failure means;
          any other exception: its code;
      then the debugger commands to look at the record (and the context but
      for a /GS failure) and DbgBreakPoint.
      The answer: EXCEPTION_CONTINUE_EXECUTION for STATUS_POSSIBLE_DEADLOCK
      (the wait restarts; the debugger is told), EXCEPTION_CONTINUE_SEARCH
      for every other exception -- after handing a /GS failure to kernel32's
      UnhandledExceptionFilter (RtlCallKernel32UnhandledExceptionFilter,
      7C964EBF: kernel32 found by its full path, SharedUserData->NtSystemRoot
      + "\system32\kernel32.dll", with LdrGetDllHandle under the loader lock
      taken TRY_ONLY; SetUnhandledExceptionFilter(NULL), then
      UnhandledExceptionFilter(Exception); its answer is not used).

  WHAT EXWRAPPER DOES: this file is that code, over Windows 2000's ntdll
  (DbgPrint, DbgBreakPoint, NtQuerySystemInformation, LdrGetDllHandle,
  LdrGetProcedureAddress, read from the machine's ntdll by name with
  ExCoreGetNtRoutine) and ExNtdll's Windows XP loader lock
  (exntdll_loaderlock.c). The messages are Windows XP's, word for word.

  One difference, in what is never reached by a working program: ExWrapper
  is built without a C runtime, so no compiler __try; where Windows XP reads
  the timed-out lock inside __try, the fields are probed with kernel32's
  IsBadReadPtr first (which holds exactly such a handler), so a lock that
  cannot be read prints nothing about its owner -- Windows XP's outcome.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) BOOL WINAPI IsBadReadPtr(const void *address, ULONG_PTR size);

/* Exception codes the filter tells apart (ntstatus.h). */
#define EXNT_STATUS_ACCESS_VIOLATION        ((NTSTATUS)0xC0000005L)
#define EXNT_STATUS_IN_PAGE_ERROR           ((NTSTATUS)0xC0000006L)
#define EXNT_STATUS_POSSIBLE_DEADLOCK       ((NTSTATUS)0xC0000194L)
#define EXNT_STATUS_STACK_BUFFER_OVERRUN    ((NTSTATUS)0xC0000409L)
/* The I/O statuses an in-page error names (ExceptionInformation[2]). */
#define EXNT_STATUS_INSUFFICIENT_RESOURCES  ((NTSTATUS)0xC000009AL)
#define EXNT_STATUS_DEVICE_DATA_ERROR       ((NTSTATUS)0xC000009CL)
#define EXNT_STATUS_DISK_OPERATION_FAILED   ((NTSTATUS)0xC000016AL)
#define EXNT_STATUS_IO_DEVICE_ERROR         ((NTSTATUS)0xC0000185L)

#define EXNT_EXCEPTION_CONTINUE_SEARCH      0
#define EXNT_EXCEPTION_CONTINUE_EXECUTION   (-1)

#define EXNT_SYSTEM_KERNEL_DEBUGGER_INFORMATION  0x23   /* SYSTEM_INFORMATION_CLASS */
#define EXNT_LDR_LOCK_TRY_ONLY              2u     /* LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY */
#define EXNT_LDR_LOCK_ACQUIRED              1u     /* LDR_LOCK_LOADER_LOCK_DISPOSITION_LOCK_ACQUIRED */
#define EXNT_RTL_RESOURCE_TYPE              1u     /* RTL_CRITICAL_SECTION_DEBUG.Type of a resource */

/* SharedUserData->NtSystemRoot: the Windows folder, as the kernel knows it. */
#define EXNT_SHARED_USER_DATA_NT_SYSTEM_ROOT ((const WCHAR *)0x7FFE0030)

/* EXCEPTION_RECORD / EXCEPTION_POINTERS (winnt.h). */
typedef struct _EXNT_EXCEPTION_RECORD {
    NTSTATUS                        ExceptionCode;
    ULONG                           ExceptionFlags;
    struct _EXNT_EXCEPTION_RECORD  *ExceptionRecord;
    PVOID                           ExceptionAddress;
    ULONG                           NumberParameters;
    ULONG_PTR                       ExceptionInformation[15];
} EXNT_EXCEPTION_RECORD;

typedef struct _EXNT_EXCEPTION_POINTERS {
    EXNT_EXCEPTION_RECORD *ExceptionRecord;
    PVOID                  ContextRecord;
} EXNT_EXCEPTION_POINTERS;

/* The parts of a critical section and of a resource the filter reads
   (RTL_CRITICAL_SECTION, RTL_CRITICAL_SECTION_DEBUG, RTL_RESOURCE: the same
   layout on Windows 2000 and Windows XP). */
typedef struct _EXNT_CRITICAL_SECTION_DEBUG {
    USHORT Type;                         /* RTL_CRITSECT_TYPE 0, RTL_RESOURCE_TYPE 1 */
} EXNT_CRITICAL_SECTION_DEBUG;

typedef struct _EXNT_CRITICAL_SECTION {
    EXNT_CRITICAL_SECTION_DEBUG *DebugInfo;          /* 0x00 */
    LONG                         LockCount;          /* 0x04 */
    LONG                         RecursionCount;     /* 0x08 */
    HANDLE                       OwningThread;       /* 0x0C */
    HANDLE                       LockSemaphore;      /* 0x10 */
    ULONG_PTR                    SpinCount;          /* 0x14 */
} EXNT_CRITICAL_SECTION;

typedef struct _EXNT_RESOURCE {
    EXNT_CRITICAL_SECTION CriticalSection;           /* 0x00 */
    HANDLE                SharedSemaphore;           /* 0x18 */
    ULONG                 NumberOfWaitingShared;     /* 0x1C */
    HANDLE                ExclusiveSemaphore;        /* 0x20 */
    ULONG                 NumberOfWaitingExclusive;  /* 0x24 */
    LONG                  NumberOfActive;            /* 0x28: < 0 exclusive, > 0 shared */
    HANDLE                ExclusiveOwnerThread;      /* 0x2C */
} EXNT_RESOURCE;

/* SYSTEM_KERNEL_DEBUGGER_INFORMATION */
typedef struct _EXNT_KERNEL_DEBUGGER_INFORMATION {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
} EXNT_KERNEL_DEBUGGER_INFORMATION;

typedef struct _EXNT_UNICODE_STRING { USHORT Length, MaximumLength; WCHAR *Buffer; } EXNT_UNICODE_STRING;
typedef struct _EXNT_ANSI_STRING    { USHORT Length, MaximumLength; char  *Buffer; } EXNT_ANSI_STRING;

typedef ULONG    (__cdecl *EXNT_PFN_DbgPrint)(const char *format, ...);
typedef VOID     (WINAPI *EXNT_PFN_DbgBreakPoint)(void);
typedef NTSTATUS (WINAPI *EXNT_PFN_NtQuerySystemInformation)(ULONG informationClass, PVOID information,
                                                             ULONG length, ULONG *returnLength);
typedef NTSTATUS (WINAPI *EXNT_PFN_LdrGetDllHandle)(const WCHAR *path, ULONG *characteristics,
                                                    const EXNT_UNICODE_STRING *name, PVOID *module);
typedef NTSTATUS (WINAPI *EXNT_PFN_LdrGetProcedureAddress)(PVOID module, const EXNT_ANSI_STRING *name,
                                                           ULONG ordinal, PVOID *address);
typedef LONG  (WINAPI *EXNT_PFN_UnhandledExceptionFilter)(EXNT_EXCEPTION_POINTERS *exception);
typedef PVOID (WINAPI *EXNT_PFN_SetUnhandledExceptionFilter)(PVOID filter);

/* ExNtdll's Windows XP loader lock (exntdll_loaderlock.c). */
NTSTATUS WINAPI ExNtdllLdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie);
NTSTATUS WINAPI ExNtdllLdrUnlockLoaderLock(ULONG flags, ULONG cookie);

/* The command line of the process, from its parameters
   (PEB->ProcessParameters->CommandLine.Buffer, offsets 0x30 / 0x10 / 0x44,
   the same in Windows 2000 and Windows XP). */
static const WCHAR *ExntProcessCommandLine(void)
{
    const unsigned char *peb, *parameters;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    parameters = *(const unsigned char *const *)(peb + 0x10);
    return *(const WCHAR *const *)(parameters + 0x44);
}

static BOOLEAN ExntProcessBeingDebugged(void)
{
    const unsigned char *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb[2];                                       /* PEB->BeingDebugged */
}

/*---------------------------------------------------------------------------
  RtlCallKernel32UnhandledExceptionFilter: a /GS failure handed to kernel32's
  UnhandledExceptionFilter, kernel32 found without waiting for the loader.
---------------------------------------------------------------------------*/
static LONG ExntCallKernel32UnhandledExceptionFilter(EXNT_EXCEPTION_POINTERS *exception)
{
    static const WCHAR kernel32Tail[] = L"\\system32\\kernel32.dll";
    static char unhandledName[] = "UnhandledExceptionFilter";
    static char setUnhandledName[] = "SetUnhandledExceptionFilter";
    EXNT_PFN_LdrGetDllHandle getDllHandle = (EXNT_PFN_LdrGetDllHandle)ExCoreGetNtRoutine("LdrGetDllHandle");
    EXNT_PFN_LdrGetProcedureAddress getProcedureAddress =
        (EXNT_PFN_LdrGetProcedureAddress)ExCoreGetNtRoutine("LdrGetProcedureAddress");
    WCHAR pathBuffer[128];                              /* XP's 0x100-byte buffer */
    EXNT_UNICODE_STRING path;
    EXNT_ANSI_STRING procedureName;
    const WCHAR *systemRoot = EXNT_SHARED_USER_DATA_NT_SYSTEM_ROOT;
    PVOID kernel32 = NULL, unhandledFilter = NULL, setUnhandledFilter = NULL;
    ULONG disposition = 0, cookie = 0, length = 0, i;
    NTSTATUS status = (NTSTATUS)0xC0000001L;

    if (getDllHandle == NULL || getProcedureAddress == NULL) return 0;

    /* The full path, as XP builds it: NtSystemRoot, then the tail -- what
       does not fit the buffer is left out, which fails the lookup. */
    while (systemRoot[length] != 0 && length < 127) { pathBuffer[length] = systemRoot[length]; length++; }
    if (systemRoot[length] == 0) {
        for (i = 0; kernel32Tail[i] != 0 && length < 127; i++) pathBuffer[length++] = kernel32Tail[i];
        if (kernel32Tail[i] == 0) status = 0;
    }
    pathBuffer[length] = 0;
    path.Buffer = pathBuffer;
    path.Length = (USHORT)(length * sizeof(WCHAR));
    path.MaximumLength = sizeof(pathBuffer);
    if (status < 0) return 0;

    ExNtdllLdrLockLoaderLock(EXNT_LDR_LOCK_TRY_ONLY, &disposition, &cookie);
    if (disposition == EXNT_LDR_LOCK_ACQUIRED) {
        status = getDllHandle(NULL, NULL, &path, &kernel32);
        ExNtdllLdrUnlockLoaderLock(0, cookie);
    }
    if (status < 0 || kernel32 == NULL) return 0;

    procedureName.Buffer = unhandledName;
    procedureName.Length = sizeof(unhandledName) - 1;
    procedureName.MaximumLength = sizeof(unhandledName);
    if (getProcedureAddress(kernel32, &procedureName, 0, &unhandledFilter) < 0) return 0;
    procedureName.Buffer = setUnhandledName;
    procedureName.Length = sizeof(setUnhandledName) - 1;
    procedureName.MaximumLength = sizeof(setUnhandledName);
    if (getProcedureAddress(kernel32, &procedureName, 0, &setUnhandledFilter) < 0) return 0;

    ((EXNT_PFN_SetUnhandledExceptionFilter)setUnhandledFilter)(NULL);
    return ((EXNT_PFN_UnhandledExceptionFilter)unhandledFilter)(exception);
}

/*---------------------------------------------------------------------------
  What Windows XP tells the debugger about a timed-out critical section or
  resource (ExceptionInformation[0]).
---------------------------------------------------------------------------*/
static void ExntDescribeTimedOutLock(EXNT_PFN_DbgPrint debugPrint, const EXNT_CRITICAL_SECTION *lock,
                                     const WCHAR *commandLine, const char *description)
{
    const EXNT_CRITICAL_SECTION_DEBUG *debugInfo;
    if (lock == NULL || IsBadReadPtr(lock, sizeof(*lock))) return;
    debugInfo = lock->DebugInfo;
    if (debugInfo != NULL && !IsBadReadPtr(debugInfo, sizeof(*debugInfo)) &&
        debugInfo->Type == EXNT_RTL_RESOURCE_TYPE) {
        const EXNT_RESOURCE *resource = (const EXNT_RESOURCE *)lock;
        debugPrint("\n\n *** Resource timeout (%p) in %ws:%s\n\n", lock, commandLine, description);
        if (IsBadReadPtr(resource, sizeof(*resource))) return;
        if (resource->NumberOfActive < 0)
            debugPrint("The resource is owned exclusively by thread %x\n", resource->ExclusiveOwnerThread);
        else if (resource->NumberOfActive > 0)
            debugPrint("The resource is owned shared by %d threads\n", resource->NumberOfActive);
        else
            debugPrint("The resource is unowned.  This usually implies a slow-moving machine due to "
                       "memory pressure\n\n");
        return;
    }
    debugPrint("\n\n *** Critical Section Timeout (%p) in %ws:%s\n\n", lock, commandLine, description);
    if (lock->OwningThread != NULL) {
        debugPrint("The critical section is owned by thread %x.\n", lock->OwningThread);
        debugPrint("Go determine why that thread has not released the critical section.\n\n");
    } else {
        debugPrint("The critical section is unowned.  This usually implies a slow-moving machine due to "
                   "memory pressure\n\n");
    }
}

/*---------------------------------------------------------------------------
  RtlUnhandledExceptionFilter2 / RtlUnhandledExceptionFilter.
---------------------------------------------------------------------------*/
LONG WINAPI ExNtdllRtlUnhandledExceptionFilter2(EXNT_EXCEPTION_POINTERS *exception, const char *description)
{
    EXNT_PFN_DbgPrint debugPrint = (EXNT_PFN_DbgPrint)ExCoreGetNtRoutine("DbgPrint");
    EXNT_PFN_DbgBreakPoint breakPoint = (EXNT_PFN_DbgBreakPoint)ExCoreGetNtRoutine("DbgBreakPoint");
    const WCHAR *commandLine = ExntProcessCommandLine();
    const EXNT_EXCEPTION_RECORD *record = exception->ExceptionRecord;
    BOOLEAN debuggerPresent = ExntProcessBeingDebugged();
    NTSTATUS code;

    if (!debuggerPresent) {
        EXNT_PFN_NtQuerySystemInformation querySystemInformation =
            (EXNT_PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
        EXNT_KERNEL_DEBUGGER_INFORMATION kernelDebugger;
        kernelDebugger.KernelDebuggerEnabled = FALSE;
        kernelDebugger.KernelDebuggerNotPresent = FALSE;
        if (querySystemInformation != NULL)
            querySystemInformation(EXNT_SYSTEM_KERNEL_DEBUGGER_INFORMATION, &kernelDebugger,
                                   sizeof(kernelDebugger), NULL);
        debuggerPresent = kernelDebugger.KernelDebuggerEnabled;
    }

    code = record->ExceptionCode;
    if (debuggerPresent && debugPrint != NULL) {
        switch (code) {
        case EXNT_STATUS_ACCESS_VIOLATION:
            debugPrint("\n\n *** An Access Violation occurred in %ws:%s\n\n", commandLine, description);
            debugPrint("The instruction at %p tried to %s ", record->ExceptionAddress,
                       record->ExceptionInformation[0] != 0 ? "write to" : "read from");
            if (record->ExceptionInformation[1] != 0)
                debugPrint("an invalid address, %p\n\n", record->ExceptionInformation[1]);
            else
                debugPrint("a NULL pointer\n\n");
            break;
        case EXNT_STATUS_IN_PAGE_ERROR:
            debugPrint("\n\n *** Inpage error in %ws:%s\n\n", commandLine, description);
            debugPrint("The instruction at %p referenced memory at %p.\n", record->ExceptionAddress,
                       record->ExceptionInformation[1]);
            debugPrint("This failed because of error %x.\n\n", record->ExceptionInformation[2]);
            switch ((NTSTATUS)record->ExceptionInformation[2]) {
            case EXNT_STATUS_INSUFFICIENT_RESOURCES:
                debugPrint("This means the machine is out of memory.  Use !vm to see where all the memory "
                           "is being used.\n\n");
                break;
            case EXNT_STATUS_DEVICE_DATA_ERROR:
            case EXNT_STATUS_DISK_OPERATION_FAILED:
                debugPrint("This means the data could not be read, typically because of a bad block on the "
                           "disk.  Check your hardware.\n\n");
                break;
            case EXNT_STATUS_IO_DEVICE_ERROR:
                debugPrint("This means that the I/O device reported an I/O error.  Check your hardware.");
                break;
            default:
                break;
            }
            break;
        case EXNT_STATUS_POSSIBLE_DEADLOCK:
            ExntDescribeTimedOutLock(debugPrint, (const EXNT_CRITICAL_SECTION *)record->ExceptionInformation[0],
                                     commandLine, description);
            break;
        case EXNT_STATUS_STACK_BUFFER_OVERRUN:
            debugPrint("\n\n *** A stack buffer overrun occurred in %ws:%s\n\n", commandLine, description);
            debugPrint("This is usually the result of a memory copy to a local buffer or structure where "
                       "the size is not properly calculated/checked.\n");
            debugPrint("If this bug ends up in the shipping product, it could be a severe security hole.\n");
            debugPrint("The stack trace should show the guilty function (the function directly above "
                       "__report_gsfailure).\n");
            break;
        default:
            debugPrint("\n\n *** Unhandled exception 0x%08lx, hit in %ws:%s\n\n", code, commandLine, description);
            break;
        }
        debugPrint(" *** enter .exr %p for the exception record\n", exception->ExceptionRecord);
        if (code != EXNT_STATUS_STACK_BUFFER_OVERRUN)
            debugPrint(" ***  enter .cxr %p for the context\n", exception->ContextRecord);
        debugPrint(" *** then kb to get the faulting stack\n\n");
        if (breakPoint != NULL) breakPoint();
    }

    if (code == EXNT_STATUS_POSSIBLE_DEADLOCK) {
        if (debuggerPresent && debugPrint != NULL)
            debugPrint(" *** Restarting wait on critsec or resource at %p (in %ws:%s)\n\n",
                       record->ExceptionInformation[0], commandLine, description);
        return EXNT_EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXNT_STATUS_STACK_BUFFER_OVERRUN)
        ExntCallKernel32UnhandledExceptionFilter(exception);        /* XP does not use its answer */
    return EXNT_EXCEPTION_CONTINUE_SEARCH;
}

LONG WINAPI ExNtdllRtlUnhandledExceptionFilter(EXNT_EXCEPTION_POINTERS *exception)
{
    return ExNtdllRtlUnhandledExceptionFilter2(exception, "");
}
