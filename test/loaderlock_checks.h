/*===========================================================================
  loaderlock_checks.h -- the contract checks of ntdll's LdrLockLoaderLock and
  LdrUnlockLoaderLock, shared by the comparative harness (comptest.c, check
  100) and the on-target error-reporting test (faultreptest.c).

  Windows XP's error reporting (faultrep.dll) holds the loader lock with these
  two functions; Windows 2000's ntdll has neither, and ExNtdll supplies them
  (modules/exntdll/exntdll_loaderlock.c). Every verdict depends only on XP's
  contract, so a correct implementation gives the same answer on Windows XP
  (natively) and on Windows 2000 + ExWrapper:
    * acquiring answers disposition 1 and a cookie of this thread: the low 12
      bits of its id in bits 16..27, a process-wide acquisition count in bits
      0..15 that counts one more for each acquisition;
    * a cookie with another thread's bits or reserved bits (28..31) is refused
      with STATUS_INVALID_PARAMETER_2 and releases nothing; unknown flags are
      STATUS_INVALID_PARAMETER_1; a zero cookie gives back nothing;
    * the argument checks come in XP's order -- flags, then a missing cookie
      (STATUS_INVALID_PARAMETER_3), then TRY_ONLY without a disposition
      (STATUS_INVALID_PARAMETER_2) -- and the outputs are zeroed first;
    * TRY_ONLY on a free lock acquires it; while another thread holds the
      lock it answers success with disposition 2 and cookie 0;
    * the lock is the process's real loader lock (PEB->LoaderLock): while the
      worker holds it, TryEnterCriticalSection on it fails.
  The include file needs excore.h's types first. While the worker thread holds
  the loader lock, the checking thread does nothing that enters the loader:
  every function it calls is resolved beforehand.
===========================================================================*/
#ifndef LOADERLOCK_CHECKS_H
#define LOADERLOCK_CHECKS_H

typedef NTSTATUS (WINAPI *PFN_LdrLockLoaderLock)(ULONG flags, ULONG *disposition, ULONG *cookie);
typedef NTSTATUS (WINAPI *PFN_LdrUnlockLoaderLock)(ULONG flags, ULONG cookie);

__declspec(dllimport) HANDLE WINAPI CreateEventW(LPVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL   WINAPI SetEvent(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL   WINAPI TryEnterCriticalSection(PVOID);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(PVOID);

#define LLC_STATUS_INVALID_PARAMETER_1  ((NTSTATUS)0xC00000EF)
#define LLC_STATUS_INVALID_PARAMETER_2  ((NTSTATUS)0xC00000F0)
#define LLC_STATUS_INVALID_PARAMETER_3  ((NTSTATUS)0xC00000F1)
#define LLC_FLAG_TRY_ONLY               2u
#define LLC_UNSET                       0xAAAAAAAAu      /* written before each call */
#define LLC_WAIT_MILLISECONDS           10000u

/* The check's failure bits (a mask of these is its result). */
#define LLC_FAIL_ACQUIRE         (1u << 0)
#define LLC_FAIL_RECURSIVE       (1u << 1)
#define LLC_FAIL_FOREIGN_COOKIE  (1u << 2)
#define LLC_FAIL_ARGUMENT_ORDER  (1u << 3)
#define LLC_FAIL_ZERO_COOKIE     (1u << 4)
#define LLC_FAIL_TRY_FREE        (1u << 5)
#define LLC_FAIL_HELD_ELSEWHERE  (1u << 6)
#define LLC_FAIL_NOT_LOADER_LOCK (1u << 7)
#define LLC_FAIL_HOLDERS_COOKIE  (1u << 8)

typedef struct {
    PFN_LdrLockLoaderLock   lock;
    PFN_LdrUnlockLoaderLock unlock;
    HANDLE   held;           /* set by the worker once it holds the lock */
    HANDLE   release;        /* set by the checking thread: give it back */
    NTSTATUS lockStatus, unlockStatus;
    ULONG    disposition, cookie;
    DWORD    releaseWait;    /* the worker's wait for "release" */
} LOADERLOCK_HOLDER;

/* What the "another thread holds the lock" part saw, for a failure report. */
typedef struct {
    NTSTATUS holderLockStatus, holderUnlockStatus, tryStatus;
    ULONG    holderDisposition, holderCookie, tryDisposition, tryCookie;
    DWORD    heldWait, releaseWait, exitWait;   /* WaitForSingleObject results */
    BOOL     enteredWhileHeld, enteredAfter;    /* TryEnterCriticalSection(PEB->LoaderLock) */
} LOADERLOCK_DETAILS;

/* The worker: take the loader lock, say so, hold it until told, give it back. */
static DWORD WINAPI LoaderLockHolderThread(LPVOID parameter)
{
    LOADERLOCK_HOLDER *holder = (LOADERLOCK_HOLDER *)parameter;
    holder->lockStatus = holder->lock(0, &holder->disposition, &holder->cookie);
    SetEvent(holder->held);
    holder->releaseWait = WaitForSingleObject(holder->release, LLC_WAIT_MILLISECONDS);
    holder->unlockStatus = holder->unlock(0, holder->cookie);
    return 0;
}

/* The process's loader lock (PEB->LoaderLock, offset 0xA0 on both systems). */
static PVOID ProcessLoaderLock(void)
{
    BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return *(PVOID *)(peb + 0xA0);
}

/* Run every check; returns the mask of failed ones (0: all passed). details,
   when given, receives what the "another thread holds the lock" part saw. */
static unsigned RunLoaderLockChecks(PFN_LdrLockLoaderLock lock, PFN_LdrUnlockLoaderLock unlock,
                                    LOADERLOCK_DETAILS *details)
{
    static LOADERLOCK_DETAILS unused;
    unsigned fail = 0;
    ULONG    disposition, cookie, second;
    ULONG    threadBits = (GetCurrentThreadId() & 0xFFFu) << 16;
    PVOID    loaderLock = ProcessLoaderLock();

    if (details == NULL) details = &unused;
    details->holderLockStatus = details->holderUnlockStatus = details->tryStatus = (NTSTATUS)LLC_UNSET;
    details->holderDisposition = details->holderCookie = details->tryDisposition = details->tryCookie = LLC_UNSET;
    details->heldWait = details->releaseWait = details->exitWait = LLC_UNSET;
    details->enteredWhileHeld = details->enteredAfter = FALSE;

    /* acquire and release: disposition 1, a cookie of this thread */
    disposition = cookie = LLC_UNSET;
    if (lock(0, &disposition, &cookie) != 0 || disposition != 1 || (cookie & 0xFFFF0000u) != threadBits) {
        fail |= LLC_FAIL_ACQUIRE;
    } else {
        /* recursive: the next acquisition counts one more */
        second = LLC_UNSET;
        if (lock(0, (ULONG *)0, &second) != 0 || (second & 0xFFFF0000u) != threadBits ||
            (second & 0xFFFFu) != ((cookie + 1) & 0xFFFFu))
            fail |= LLC_FAIL_RECURSIVE;
        else if (unlock(0, second) != 0)
            fail |= LLC_FAIL_RECURSIVE;
        /* another thread's bits, reserved bits, unknown flags: refused, nothing
           released; then the right cookie gives the lock back */
        if (unlock(0, cookie ^ 0x00010000u) != LLC_STATUS_INVALID_PARAMETER_2) fail |= LLC_FAIL_FOREIGN_COOKIE;
        if (unlock(0, cookie | 0x10000000u) != LLC_STATUS_INVALID_PARAMETER_2) fail |= LLC_FAIL_FOREIGN_COOKIE;
        if (unlock(2, cookie) != LLC_STATUS_INVALID_PARAMETER_1)               fail |= LLC_FAIL_FOREIGN_COOKIE;
        if (unlock(0, cookie) != 0)                                            fail |= LLC_FAIL_FOREIGN_COOKIE;
    }

    /* argument checks, in XP's order; the outputs are zeroed first */
    disposition = cookie = LLC_UNSET;
    if (lock(4, &disposition, &cookie) != LLC_STATUS_INVALID_PARAMETER_1 || disposition || cookie)
        fail |= LLC_FAIL_ARGUMENT_ORDER;
    disposition = LLC_UNSET;
    if (lock(4, &disposition, (ULONG *)0) != LLC_STATUS_INVALID_PARAMETER_1 || disposition)
        fail |= LLC_FAIL_ARGUMENT_ORDER;
    disposition = LLC_UNSET;
    if (lock(0, &disposition, (ULONG *)0) != LLC_STATUS_INVALID_PARAMETER_3 || disposition)
        fail |= LLC_FAIL_ARGUMENT_ORDER;
    if (lock(LLC_FLAG_TRY_ONLY, (ULONG *)0, (ULONG *)0) != LLC_STATUS_INVALID_PARAMETER_3)
        fail |= LLC_FAIL_ARGUMENT_ORDER;
    cookie = LLC_UNSET;
    if (lock(LLC_FLAG_TRY_ONLY, (ULONG *)0, &cookie) != LLC_STATUS_INVALID_PARAMETER_2 || cookie)
        fail |= LLC_FAIL_ARGUMENT_ORDER;

    /* a zero cookie gives back nothing, successfully */
    if (unlock(0, 0) != 0) fail |= LLC_FAIL_ZERO_COOKIE;

    /* TRY_ONLY on a free lock acquires it */
    disposition = cookie = LLC_UNSET;
    if (lock(LLC_FLAG_TRY_ONLY, &disposition, &cookie) != 0 || disposition != 1 ||
        (cookie & 0xFFFF0000u) != threadBits || unlock(0, cookie) != 0)
        fail |= LLC_FAIL_TRY_FREE;

    /* another thread holds it: TRY_ONLY answers "not acquired"; it is the
       real loader lock; the holder's cookie is not this thread's to give back */
    {
        LOADERLOCK_HOLDER holder;
        HANDLE thread;
        holder.lock = lock;
        holder.unlock = unlock;
        holder.held = CreateEventW((LPVOID)0, TRUE, FALSE, (LPCWSTR)0);
        holder.release = CreateEventW((LPVOID)0, TRUE, FALSE, (LPCWSTR)0);
        holder.lockStatus = holder.unlockStatus = (NTSTATUS)LLC_UNSET;
        holder.disposition = holder.cookie = holder.releaseWait = LLC_UNSET;
        thread = (holder.held && holder.release)
            ? CreateThread((PVOID)0, 0, LoaderLockHolderThread, &holder, 0, (PDWORD)0) : (HANDLE)0;
        details->heldWait = thread ? WaitForSingleObject(holder.held, LLC_WAIT_MILLISECONDS) : LLC_UNSET;
        if (!thread || details->heldWait != 0) {
            fail |= LLC_FAIL_HELD_ELSEWHERE;
        } else {
            NTSTATUS tryStatus;
            details->holderLockStatus = holder.lockStatus;
            details->holderDisposition = holder.disposition;
            details->holderCookie = holder.cookie;
            if (holder.lockStatus != 0 || holder.disposition != 1) fail |= LLC_FAIL_HELD_ELSEWHERE;
            disposition = cookie = LLC_UNSET;
            tryStatus = lock(LLC_FLAG_TRY_ONLY, &disposition, &cookie);
            details->tryStatus = tryStatus;
            details->tryDisposition = disposition;
            details->tryCookie = cookie;
            if (tryStatus != 0 || disposition != 2 || cookie != 0)
                fail |= LLC_FAIL_HELD_ELSEWHERE;
            if (tryStatus == 0 && disposition == 1)
                unlock(0, cookie);                   /* taken after all: give it back */
            if (TryEnterCriticalSection(loaderLock)) {
                LeaveCriticalSection(loaderLock);
                details->enteredWhileHeld = TRUE;
                fail |= LLC_FAIL_NOT_LOADER_LOCK;
            }
            if (((holder.cookie >> 16) & 0xFFFu) != (GetCurrentThreadId() & 0xFFFu) &&
                unlock(0, holder.cookie) != LLC_STATUS_INVALID_PARAMETER_2)
                fail |= LLC_FAIL_HOLDERS_COOKIE;
            SetEvent(holder.release);
            details->exitWait = WaitForSingleObject(thread, LLC_WAIT_MILLISECONDS);
            details->releaseWait = holder.releaseWait;
            details->holderUnlockStatus = holder.unlockStatus;
            if (details->exitWait != 0 || holder.unlockStatus != 0) {
                fail |= LLC_FAIL_HELD_ELSEWHERE;
            } else if (!TryEnterCriticalSection(loaderLock)) {
                fail |= LLC_FAIL_NOT_LOADER_LOCK;
            } else {
                LeaveCriticalSection(loaderLock);
                details->enteredAfter = TRUE;
            }
        }
        if (thread) CloseHandle(thread);
        if (holder.held) CloseHandle(holder.held);
        if (holder.release) CloseHandle(holder.release);
    }
    return fail;
}

#endif /* LOADERLOCK_CHECKS_H */
