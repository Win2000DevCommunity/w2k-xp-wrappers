/*===========================================================================
  exntdll_debugbreak.c -- Windows XP's DbgUiIssueRemoteBreakin: break into a
                          process's debugger from outside the process, what
                          kernel32's DebugBreakProcess does (ExKernel).

  WHAT WINDOWS XP DOES (ntdll.dll 5.1.2600.5512, read with its symbols):

      NTSTATUS DbgUiIssueRemoteBreakin(HANDLE Process)            7C950041
      {
          status = RtlCreateUserThread(Process,
                                       NULL,      no security descriptor
                                       FALSE,     not suspended
                                       0,         stack zero bits
                                       0, 0,      the stack sizes of the
                                                  target's image
                                       DbgUiRemoteBreakin,
                                       NULL,      no parameter
                                       &thread, &clientId);
          if (NT_SUCCESS(status)) NtClose(thread);
          return status;
      }

  The thread it starts, ntdll!DbgUiRemoteBreakin, breaks into the debugger
  when the target is being debugged (or a kernel debugger is connected) and
  then ends itself; the caller keeps no handle to it. A failure is
  RtlCreateUserThread's: STATUS_INVALID_HANDLE, STATUS_ACCESS_DENIED (a
  handle without PROCESS_CREATE_THREAD and the virtual-memory rights the
  thread's stack needs), STATUS_PROCESS_IS_TERMINATING, ...

  WHAT WINDOWS 2000 DOES: its ntdll has RtlCreateUserThread with exactly
  these parameters, and neither DbgUiIssueRemoteBreakin nor
  DbgUiRemoteBreakin.

  WHAT EXWRAPPER DOES: this file is Windows XP's function, over Windows
  2000's RtlCreateUserThread and NtClose. DbgUiRemoteBreakin is the routine
  the augmented ntdll carries (tools/sysdll_routines.py, REMOTE_BREAKIN):
  code INSIDE ntdll, because the thread runs in another process, which may
  have no ExWrapper module loaded -- and ntdll lies at the same address in
  every process, so the address read here from this process's ntdll is the
  thread's start address in the target as well. It is read from the machine's
  own ntdll by name (ExCoreGetNtRoutine), like every ntdll routine ExWrapper
  calls; an ntdll without it (a damaged installation) gives
  STATUS_PROCEDURE_NOT_FOUND and starts nothing.
===========================================================================*/
#include "excore.h"

#define EXNT_STATUS_PROCEDURE_NOT_FOUND  ((NTSTATUS)0xC000007AL)

/* CLIENT_ID: the new thread's process and thread ids (ntdef.h). */
typedef struct _EXNT_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} EXNT_CLIENT_ID;

/* The thread routine RtlCreateUserThread starts: one pointer-sized
   parameter, stdcall (PUSER_THREAD_START_ROUTINE). */
typedef NTSTATUS (WINAPI *PFN_ThreadStartRoutine)(PVOID Parameter);

typedef NTSTATUS (WINAPI *PFN_RtlCreateUserThread)(HANDLE Process, PVOID ThreadSecurityDescriptor,
                                                   BOOLEAN CreateSuspended, ULONG ZeroBits,
                                                   SIZE_T MaximumStackSize, SIZE_T CommittedStackSize,
                                                   PFN_ThreadStartRoutine StartAddress, PVOID Parameter,
                                                   HANDLE *Thread, EXNT_CLIENT_ID *ClientId);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE Handle);

NTSTATUS WINAPI ExNtdllDbgUiIssueRemoteBreakin(HANDLE Process)
{
    PFN_RtlCreateUserThread createUserThread =
        (PFN_RtlCreateUserThread)ExCoreGetNtRoutine("RtlCreateUserThread");
    PFN_NtClose closeHandle = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    /* ntdll's own DbgUiRemoteBreakin: valid in the target process too. */
    PFN_ThreadStartRoutine remoteBreakin =
        (PFN_ThreadStartRoutine)ExCoreGetNtRoutine("DbgUiRemoteBreakin");
    HANDLE breakinThread = NULL;
    EXNT_CLIENT_ID clientId;
    NTSTATUS status;

    if (createUserThread == NULL || closeHandle == NULL || remoteBreakin == NULL)
        return EXNT_STATUS_PROCEDURE_NOT_FOUND;

    status = createUserThread(Process, NULL, FALSE, 0, 0, 0, remoteBreakin, NULL,
                              &breakinThread, &clientId);
    if (status >= 0)                          /* NT_SUCCESS */
        closeHandle(breakinThread);           /* the thread runs and ends on its own */
    return status;
}
