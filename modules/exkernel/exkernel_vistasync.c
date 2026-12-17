/*============================================================================
 * exkernel_vistasync.c -- kernel32's halves of Windows Vista's condition
 *                         variables and one-time initialization, for
 *                         Windows 2000
 *
 * Windows Vista's kernel32 exports its slim reader/writer locks, condition
 * variables and one-time initialization mostly as forwarders to ntdll:
 * InitializeSRWLock, AcquireSRWLockExclusive / Shared, ReleaseSRWLockExclusive
 * / Shared, InitializeConditionVariable, WakeConditionVariable,
 * WakeAllConditionVariable and InitOnceInitialize are NTDLL.Rtl* (and Windows
 * 7's TryAcquireSRWLockExclusive / Shared likewise). The augmented kernel32
 * forwards them the same way (tools/augment_sysrepl_office.py), and the
 * augmented ntdll forwards those to ExNtdll's port of Vista's code
 * (modules/exntdll/exntdll_vistasync.c).
 *
 * Five have code of their own in kernel32 -- a Win32 timeout in
 * milliseconds, a BOOL and the last error around the ntdll call -- and are
 * here, reverse-engineered from Windows Vista SP2's kernel32.dll
 * 6.0.6002.18005 with Microsoft's symbols:
 *
 *   SleepConditionVariableCS(conditionVariable, criticalSection, ms)  77E867B9
 *   SleepConditionVariableSRW(conditionVariable, srwLock, ms, flags)  77E867FB
 *       BaseFormatTimeOut: INFINITE waits without a timeout, any other count
 *       becomes -(ms x 10,000), a relative interval in 100 ns units;
 *       status = RtlSleepConditionVariableCS / SRW(...);
 *       BaseSetLastNTError(status) EVERY time -- the last error is 0 after a
 *       wake, ERROR_TIMEOUT after a timeout (Vista's status table, see
 *       SetLastErrorFromStatus);
 *       TRUE when status >= 0 and status != STATUS_TIMEOUT.
 *   InitOnceBeginInitialize(initOnce, flags, pending, context)        77E86869
 *       status = RtlRunOnceBeginInitialize(initOnce, flags, context);
 *       below 0: BaseSetLastNTError, FALSE;
 *       otherwise *pending = (status == STATUS_PENDING), TRUE.
 *   InitOnceComplete(initOnce, flags, context)                        77E868A6
 *       status = RtlRunOnceComplete(...); below 0: BaseSetLastNTError,
 *       FALSE; otherwise TRUE.
 *   InitOnceExecuteOnce(initOnce, initFunction, parameter, context)   77E86840
 *       TRUE when RtlRunOnceExecuteOnce(...) >= 0; the last error is not
 *       touched (an initialization function that fails sets its own).
 *
 * The Rtl* routines are ExNtdll's, imported from ExNtdll.dll as Vista's
 * kernel32 imports them from ntdll: no lookup at the time of the call, so a
 * first wait never takes the loader lock.
 *============================================================================*/
#include "excore.h"

/* ExNtdll's Vista routines (exntdll_vistasync.c), by their ntdll names. */
__declspec(dllimport) NTSTATUS WINAPI RtlSleepConditionVariableCS(PVOID conditionVariable,
                                                                  PVOID criticalSection,
                                                                  LARGE_INTEGER *timeout);
__declspec(dllimport) NTSTATUS WINAPI RtlSleepConditionVariableSRW(PVOID conditionVariable, PVOID srwLock,
                                                                   LARGE_INTEGER *timeout, ULONG flags);
__declspec(dllimport) NTSTATUS WINAPI RtlRunOnceBeginInitialize(PVOID runOnce, ULONG flags, PVOID *context);
__declspec(dllimport) NTSTATUS WINAPI RtlRunOnceComplete(PVOID runOnce, ULONG flags, PVOID context);
__declspec(dllimport) NTSTATUS WINAPI RtlRunOnceExecuteOnce(PVOID runOnce, PVOID initFunction,
                                                            PVOID parameter, PVOID *context);

__declspec(dllimport) VOID WINAPI SetLastError(DWORD error);

#define EXK_INFINITE                 0xFFFFFFFFu
#define EXK_STATUS_TIMEOUT           ((NTSTATUS)0x00000102L)
#define EXK_STATUS_PENDING           ((NTSTATUS)0x00000103L)
#define EXK_ERROR_TIMEOUT            1460u
#define EXK_HUNDRED_NS_PER_MS        10000u

/* BaseSetLastNTError as Vista's kernel32 does it, through Vista's
   RtlNtStatusToDosError table: it maps STATUS_TIMEOUT to ERROR_TIMEOUT
   (1460), the error Vista's documentation gives for a sleep that timed out;
   Windows 2000's table has no entry for it (ERROR_MR_MID_NOT_FOUND, 317).
   Every other status these functions return maps alike on both. */
static void SetLastErrorFromStatus(NTSTATUS status)
{
    if (status == EXK_STATUS_TIMEOUT) SetLastError(EXK_ERROR_TIMEOUT);
    else ExCoreSetLastErrorFromNtStatus(status);
}

/* BaseFormatTimeOut: a Win32 timeout as the native wait takes it. */
static LARGE_INTEGER *FormatTimeout(LARGE_INTEGER *timeout, DWORD milliseconds)
{
    if (milliseconds == EXK_INFINITE) return NULL;
    timeout->QuadPart = -(LONGLONG)((ULONGLONG)milliseconds * EXK_HUNDRED_NS_PER_MS);
    return timeout;
}

BOOL WINAPI ExKernelSleepConditionVariableCS(PVOID conditionVariable, PVOID criticalSection,
                                             DWORD milliseconds)
{
    LARGE_INTEGER timeout;
    NTSTATUS status = RtlSleepConditionVariableCS(conditionVariable, criticalSection,
                                                  FormatTimeout(&timeout, milliseconds));
    SetLastErrorFromStatus(status);
    return status >= 0 && status != EXK_STATUS_TIMEOUT;
}

BOOL WINAPI ExKernelSleepConditionVariableSRW(PVOID conditionVariable, PVOID srwLock,
                                              DWORD milliseconds, ULONG flags)
{
    LARGE_INTEGER timeout;
    NTSTATUS status = RtlSleepConditionVariableSRW(conditionVariable, srwLock,
                                                   FormatTimeout(&timeout, milliseconds), flags);
    SetLastErrorFromStatus(status);
    return status >= 0 && status != EXK_STATUS_TIMEOUT;
}

BOOL WINAPI ExKernelInitOnceBeginInitialize(PVOID initOnce, DWORD flags, PBOOL pending, PVOID *context)
{
    NTSTATUS status = RtlRunOnceBeginInitialize(initOnce, flags, context);
    if (status < 0) {
        SetLastErrorFromStatus(status);
        return FALSE;
    }
    *pending = (status == EXK_STATUS_PENDING);
    return TRUE;
}

BOOL WINAPI ExKernelInitOnceComplete(PVOID initOnce, DWORD flags, PVOID context)
{
    NTSTATUS status = RtlRunOnceComplete(initOnce, flags, context);
    if (status < 0) {
        SetLastErrorFromStatus(status);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI ExKernelInitOnceExecuteOnce(PVOID initOnce, PVOID initFunction, PVOID parameter, PVOID *context)
{
    return RtlRunOnceExecuteOnce(initOnce, initFunction, parameter, context) >= 0;
}
