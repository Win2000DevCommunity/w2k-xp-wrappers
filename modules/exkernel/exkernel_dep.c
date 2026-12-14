/*===========================================================================
  exkernel_dep.c -- Data Execution Prevention: Windows XP SP3's
                    GetSystemDEPPolicy, GetProcessDEPPolicy and
                    SetProcessDEPPolicy, over a kernel that has no DEP.

  Chromium's sandbox (Steam's web helper among others) looks these up at run
  time and applies the DEP setting when it can.

  Windows XP SP3's functions (kernel32 5.1.2600.5512, reverse engineered,
  with the kernel's side, ntoskrnl's MmGetExecuteOptions /
  MmSetExecuteOptions):

    GetSystemDEPPolicy   the system policy is SharedUserData's
                         NXSupportPolicy byte (0x7FFE02D5): 0 AlwaysOff,
                         1 AlwaysOn, 2 OptIn, 3 OptOut (another value: the
                         register's contents, which no system holds);
    GetProcessDEPPolicy  NtQueryInformationProcess(ProcessExecuteFlags, 4
                         bytes) -- which Windows XP's kernel answers with the
                         calling process's execute options whatever handle it
                         is given --; *lpFlags is PROCESS_DEP_ENABLE unless
                         execution is enabled, with
                         PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION when thunk
                         emulation is disabled; *lpPermanent the options'
                         Permanent bit; on a failed query, the status as the
                         last error and FALSE;
    SetProcessDEPPolicy  flags beyond PROCESS_DEP_ENABLE (1) and
                         PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION (2):
                         STATUS_INVALID_PARAMETER; the second without the
                         first: STATUS_INVALID_PARAMETER_MIX; 0: execute
                         options "execution enabled" (2); 1: "execution
                         disabled, permanent" (9); 3: the same without thunk
                         emulation (13) -- given to
                         NtSetInformationProcess(ProcessExecuteFlags), which
                         refuses with STATUS_ACCESS_DENIED when the process's
                         options are permanent. A failure becomes the last
                         error (ERROR_INVALID_PARAMETER for both parameter
                         errors, ERROR_ACCESS_DENIED for a permanent setting)
                         and FALSE.

  Windows 2000's kernel has no execute options and no information class for
  them: every process runs with execution allowed everywhere, and nothing can
  change that -- what Windows XP's kernel gives every process under the
  AlwaysOff policy (execution enabled, permanent). Windows 2000's
  SharedUserData ends at KdDebuggerEnabled (0x2D4), before NXSupportPolicy,
  so the policy byte reads 0: AlwaysOff -- read here as Windows XP reads it.
  The functions below are Windows XP's, with the kernel's AlwaysOff answers in
  place of the information class Windows 2000 does not have. (Under AlwaysOff,
  Windows XP's own SetProcessDEPPolicy fails with ERROR_ACCESS_DENIED, which
  Chromium's sandbox expects and accepts.)
===========================================================================*/
#include "excore.h"

#define STATUS_INVALID_PARAMETER_      ((NTSTATUS)0xC000000D)
#define STATUS_INVALID_PARAMETER_MIX_  ((NTSTATUS)0xC0000030)
#define STATUS_ACCESS_DENIED_          ((NTSTATUS)0xC0000022)

#define PROCESS_DEP_ENABLE_                       0x00000001
#define PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION_  0x00000002

/* Execute options (KPROCESS flags, ProcessExecuteFlags). */
#define MEM_EXECUTE_OPTION_DISABLE_                0x01
#define MEM_EXECUTE_OPTION_ENABLE_                 0x02
#define MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION_ 0x04
#define MEM_EXECUTE_OPTION_PERMANENT_              0x08

/* SharedUserData->NXSupportPolicy (Windows XP SP2 and later). */
#define NX_SUPPORT_POLICY_ADDRESS  ((const volatile BYTE *)0x7FFE02D5)

/* DEP_SYSTEM_POLICY_TYPE */
#define DEP_POLICY_ALWAYS_OFF  0
#define DEP_POLICY_ALWAYS_ON   1
#define DEP_POLICY_OPT_IN      2
#define DEP_POLICY_OPT_OUT     3

/* The execute options of every Windows 2000 process: execution is allowed
   everywhere and cannot be changed (Windows XP's AlwaysOff options). */
static ULONG ProcessExecuteOptions(void)
{
    return MEM_EXECUTE_OPTION_ENABLE_ | MEM_EXECUTE_OPTION_PERMANENT_;
}

DWORD WINAPI ExKernelGetSystemDEPPolicy(void)
{
    switch (*NX_SUPPORT_POLICY_ADDRESS) {
    case 0:  return DEP_POLICY_ALWAYS_OFF;
    case 1:  return DEP_POLICY_ALWAYS_ON;
    case 2:  return DEP_POLICY_OPT_IN;
    case 3:  return DEP_POLICY_OPT_OUT;
    default: return DEP_POLICY_ALWAYS_OFF;    /* Windows XP returns a stale register; no system has such a byte */
    }
}

BOOL WINAPI ExKernelGetProcessDEPPolicy(HANDLE hProcess, PDWORD lpFlags, PBOOL lpPermanent)
{
    /* Windows XP's kernel answers ProcessExecuteFlags for the calling
       process, whatever handle is given; so does this. */
    ULONG options = ProcessExecuteOptions();
    DWORD flags = 0;
    (void)hProcess;
    if ((options & MEM_EXECUTE_OPTION_ENABLE_) == 0) {
        flags = PROCESS_DEP_ENABLE_;
        if (options & MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION_)
            flags |= PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION_;
    }
    *lpFlags = flags;
    *lpPermanent = (options & MEM_EXECUTE_OPTION_PERMANENT_) ? TRUE : FALSE;
    return TRUE;
}

BOOL WINAPI ExKernelSetProcessDEPPolicy(DWORD dwFlags)
{
    NTSTATUS status;
    if ((dwFlags & ~(DWORD)(PROCESS_DEP_ENABLE_ | PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION_)) != 0)
        status = STATUS_INVALID_PARAMETER_;
    else if (!(dwFlags & PROCESS_DEP_ENABLE_) && (dwFlags & PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION_))
        status = STATUS_INVALID_PARAMETER_MIX_;
    else if (ProcessExecuteOptions() & MEM_EXECUTE_OPTION_PERMANENT_)
        status = STATUS_ACCESS_DENIED_;          /* MmSetExecuteOptions: the options are permanent */
    else
        return TRUE;                             /* (no Windows 2000 process gets here) */
    ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;
}
