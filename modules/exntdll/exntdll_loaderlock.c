/*============================================================================
 * exntdll_loaderlock.c -- LdrLockLoaderLock and LdrUnlockLoaderLock, the way
 * Windows XP's ntdll lets a system component hold the loader lock. Windows
 * 2000's ntdll has the lock but exports neither function; Windows XP's error
 * reporting (faultrep.dll) imports both.
 *
 * THE LOCK IS WINDOWS 2000'S OWN: the critical section the process environment
 * block points at (PEB->LoaderLock, offset 0xA0), which Windows 2000's loader
 * holds around every DLL load, unload and DllMain call. These functions take
 * and release exactly that, as XP's do (ntdll.dll 5.1.2600.5512:
 * LdrLockLoaderLock 0x7c912c43, LdrUnlockLoaderLock 0x7c912cf9):
 *
 *   NTSTATUS LdrLockLoaderLock(ULONG Flags, ULONG *Disposition, ULONG *Cookie)
 *     Flags        LDR_LOCK_LOADER_LOCK_FLAG_RAISE_ON_ERRORS (1): an invalid
 *                  argument is raised (RtlRaiseStatus) instead of returned;
 *                  LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY (2): do not wait.
 *     Disposition  out: 1 acquired, 2 not acquired (TRY_ONLY and another
 *                  thread holds the lock), 0 nothing done. Optional, except
 *                  with TRY_ONLY.
 *     Cookie       out, required: what LdrUnlockLoaderLock takes -- the low 12
 *                  bits of the thread id in bits 16..27, a process-wide count
 *                  of acquisitions in bits 0..15.
 *     Returns STATUS_SUCCESS (also when TRY_ONLY did not acquire), or
 *     STATUS_INVALID_PARAMETER_1 (unknown flags), _2 (TRY_ONLY without a
 *     Disposition), _3 (no Cookie). While the process is in loader shutdown
 *     nothing is taken and success is returned with Disposition and Cookie 0,
 *     as on XP: the thread running the detach routines holds the lock.
 *
 *   NTSTATUS LdrUnlockLoaderLock(ULONG Flags, ULONG Cookie)
 *     Flags   RAISE_ON_ERRORS (1) only.
 *     Cookie  as LdrLockLoaderLock returned it; 0 releases nothing.
 *     Returns STATUS_SUCCESS, STATUS_INVALID_PARAMETER_1 (unknown flags) or
 *     STATUS_INVALID_PARAMETER_2 (a cookie from another thread, or malformed).
 *
 * Neither function ever enters the loader, as on XP -- a TRY_ONLY call must
 * not wait, and a thread holding the loader lock may be waiting for the very
 * thread that calls. Windows 2000's GetProcAddress takes the loader lock, so
 * the critical-section routines are found once through ExCoreGetNtRoutine,
 * which reads ntdll's export directory without the loader (core/excore.c).
 *
 * One difference, in a path that does not occur: without RAISE_ON_ERRORS, XP
 * runs the critical-section call inside an exception frame and returns the
 * code of an exception it raises (only a corrupted lock, or a configured
 * critical-section timeout, makes it raise); here such an exception travels
 * to the caller's own handlers.
 *============================================================================*/
#include "excore.h"

typedef struct _EXNT_CRITICAL_SECTION EXNT_CRITICAL_SECTION;      /* opaque here */
typedef VOID    (WINAPI *EXNT_PFN_RtlEnterCriticalSection)(EXNT_CRITICAL_SECTION *section);
typedef BOOLEAN (WINAPI *EXNT_PFN_RtlTryEnterCriticalSection)(EXNT_CRITICAL_SECTION *section);
typedef VOID    (WINAPI *EXNT_PFN_RtlLeaveCriticalSection)(EXNT_CRITICAL_SECTION *section);
typedef VOID    (WINAPI *EXNT_PFN_RtlRaiseStatus)(NTSTATUS status);

__declspec(dllimport) LONG WINAPI InterlockedIncrement(LONG volatile *addend);

#define EXNT_STATUS_SUCCESS                0x00000000
#define EXNT_STATUS_INVALID_PARAMETER_1    ((NTSTATUS)0xC00000EF)
#define EXNT_STATUS_INVALID_PARAMETER_2    ((NTSTATUS)0xC00000F0)
#define EXNT_STATUS_INVALID_PARAMETER_3    ((NTSTATUS)0xC00000F1)

#define EXNT_LOCK_FLAG_RAISE_ON_ERRORS     0x00000001u
#define EXNT_LOCK_FLAG_TRY_ONLY            0x00000002u
#define EXNT_DISPOSITION_INVALID           0u
#define EXNT_DISPOSITION_ACQUIRED          1u
#define EXNT_DISPOSITION_NOT_ACQUIRED      2u

#define EXNT_COOKIE_THREAD_BITS            0x00000FFFu   /* thread id bits kept */
#define EXNT_COOKIE_COUNT_BITS             0x0000FFFFu   /* acquisition count   */
#define EXNT_COOKIE_RESERVED_BITS          0xF0000000u

/* Set when loader shutdown begins (exntdll_rtlmisc.c). */
extern volatile LONG g_exNtdllShutdownInProgress;

/* XP's LdrpLoaderLockAcquisitionCount: one count for the process. */
static LONG volatile g_loaderLockAcquisitionCount;

/* Windows 2000's critical-section routines and RtlRaiseStatus, found once
   without entering the loader. Two threads finding them at once store the
   same addresses. */
static EXNT_PFN_RtlEnterCriticalSection    g_enterCriticalSection;
static EXNT_PFN_RtlTryEnterCriticalSection g_tryEnterCriticalSection;
static EXNT_PFN_RtlLeaveCriticalSection    g_leaveCriticalSection;
static EXNT_PFN_RtlRaiseStatus             g_raiseStatus;

static void FindNtdllRoutines(void)
{
    if (g_leaveCriticalSection != NULL) return;
    g_enterCriticalSection = (EXNT_PFN_RtlEnterCriticalSection)ExCoreGetNtRoutine("RtlEnterCriticalSection");
    g_tryEnterCriticalSection = (EXNT_PFN_RtlTryEnterCriticalSection)ExCoreGetNtRoutine("RtlTryEnterCriticalSection");
    g_raiseStatus = (EXNT_PFN_RtlRaiseStatus)ExCoreGetNtRoutine("RtlRaiseStatus");
    g_leaveCriticalSection = (EXNT_PFN_RtlLeaveCriticalSection)ExCoreGetNtRoutine("RtlLeaveCriticalSection");
}

/* The loader lock: PEB->LoaderLock. */
static EXNT_CRITICAL_SECTION *LoaderLock(void)
{
    BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return *(EXNT_CRITICAL_SECTION **)(peb + 0xA0);
}

/* This thread's id (TEB->ClientId.UniqueThread). */
static ULONG CurrentThreadIdFromTeb(void)
{
    ULONG threadId;
    __asm__ volatile ("movl %%fs:0x24, %0" : "=r"(threadId));
    return threadId;
}

/* An invalid argument: raised with RAISE_ON_ERRORS, returned otherwise. */
static NTSTATUS Fail(ULONG flags, NTSTATUS status)
{
    if (flags & EXNT_LOCK_FLAG_RAISE_ON_ERRORS) {
        FindNtdllRoutines();
        if (g_raiseStatus) g_raiseStatus(status);
    }
    return status;
}

/* The cookie of an acquisition by this thread. */
static ULONG NewCookie(void)
{
    ULONG count = (ULONG)InterlockedIncrement(&g_loaderLockAcquisitionCount);
    return (count & EXNT_COOKIE_COUNT_BITS) | ((CurrentThreadIdFromTeb() & EXNT_COOKIE_THREAD_BITS) << 16);
}

NTSTATUS WINAPI ExNtdllLdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie)
{
    BOOL shuttingDown = g_exNtdllShutdownInProgress != 0;

    if (disposition) *disposition = EXNT_DISPOSITION_INVALID;
    if (cookie) *cookie = 0;
    if (flags & ~(EXNT_LOCK_FLAG_RAISE_ON_ERRORS | EXNT_LOCK_FLAG_TRY_ONLY))
        return Fail(flags, EXNT_STATUS_INVALID_PARAMETER_1);
    if (cookie == NULL)
        return Fail(flags, EXNT_STATUS_INVALID_PARAMETER_3);
    if ((flags & EXNT_LOCK_FLAG_TRY_ONLY) && disposition == NULL)
        return Fail(flags, EXNT_STATUS_INVALID_PARAMETER_2);
    if (shuttingDown)
        return EXNT_STATUS_SUCCESS;

    FindNtdllRoutines();
    if (flags & EXNT_LOCK_FLAG_TRY_ONLY) {
        if (!g_tryEnterCriticalSection(LoaderLock())) {
            *disposition = EXNT_DISPOSITION_NOT_ACQUIRED;
            return EXNT_STATUS_SUCCESS;
        }
    } else {
        g_enterCriticalSection(LoaderLock());
    }
    if (disposition) *disposition = EXNT_DISPOSITION_ACQUIRED;
    *cookie = NewCookie();
    return EXNT_STATUS_SUCCESS;
}

NTSTATUS WINAPI ExNtdllLdrUnlockLoaderLock(ULONG flags, ULONG cookie)
{
    if (flags & ~EXNT_LOCK_FLAG_RAISE_ON_ERRORS)
        return Fail(flags, EXNT_STATUS_INVALID_PARAMETER_1);
    if (cookie == 0)
        return EXNT_STATUS_SUCCESS;
    if ((cookie & EXNT_COOKIE_RESERVED_BITS) ||
        (((cookie >> 16) ^ CurrentThreadIdFromTeb()) & EXNT_COOKIE_THREAD_BITS))
        return Fail(flags, EXNT_STATUS_INVALID_PARAMETER_2);
    FindNtdllRoutines();
    g_leaveCriticalSection(LoaderLock());
    return EXNT_STATUS_SUCCESS;
}
