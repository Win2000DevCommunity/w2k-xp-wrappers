/*============================================================================
 * exntos_cookie.c -- SharedUserData->Cookie: the machine's pointer-encoding
 *                    cookie, set as Windows XP SP2's and Windows Vista's
 *                    kernels set it.
 *
 * WHAT IT IS
 * ----------
 * Windows XP SP2 added pointer encoding to ntdll. RtlEncodePointer mixes a
 * pointer with a cookie of its own process; RtlEncodeSystemPointer mixes it
 * with a cookie that is the same in every process of the machine:
 * KUSER_SHARED_DATA.Cookie, read-only at 0x7FFE0330 in every process and
 * writable by the kernel at 0xFFDF0330. A pointer encoded with the system
 * cookie can be decoded in another process. Windows Vista's kernel32 depends
 * on that: it keeps a program's application-recovery callback encoded with
 * RtlEncodeSystemPointer in the block its PEB points to, and
 * GetApplicationRecoveryCallback, given ANOTHER process's handle, reads that
 * block and decodes the callback with its own view of the same cookie
 * (ExKernel's exkernel_apprecovery.c is the port).
 *
 * WHERE IT COMES FROM
 * -------------------
 * Both kernels set the word once, when it is first needed, from a mix of
 * clocks and per-processor counters; an interlocked compare-exchange from
 * zero makes processors that race agree on one value, and the word never
 * changes again before the next restart. Reverse engineered with Microsoft's
 * symbols:
 *   Windows XP SP3 (ntoskrnl 5.1.2600.5512, the ProcessCookie path of
 *   NtQueryInformationProcess, 0x4E7AB8): KeQuerySystemTime's two halves,
 *   two counters of the current processor's KPRCB and the address of the
 *   time on the stack, XORed, then CMPXCHG into 0xFFDF0330;
 *   Windows Vista SP2 (ntoskrnl 6.0.6002.18005, 0x617AFF): the same with the
 *   processor's time-stamp counter (RDTSC) and three KPRCB counters, LOCK
 *   CMPXCHG, repeated while the word is still zero.
 * Windows 2000's kernel has no Cookie: its KUSER_SHARED_DATA ends before
 * offset 0x330, and none of its kernels, win32k, ntdll, kernel32 or the
 * other system DLLs reads or writes that word (checked in SP4's and Update
 * Rollup 1's binaries, uniprocessor and multiprocessor).
 *
 * WHAT THIS DRIVER DOES
 * ---------------------
 * At load -- system start, before the session manager starts the first
 * user-mode program -- ExnInitializeSystemCookie mixes what the same kinds
 * of sources give on Windows 2000: the system time, the interrupt time, the
 * tick count, the time-stamp counter where the processor has one
 * (ProcessorFeatures[PF_RDTSC_INSTRUCTION_AVAILABLE], set by Windows 2000's
 * own kernel), the current thread and process objects and a stack address;
 * it stores the result with a compare-exchange from zero, again until the
 * word is not zero, as Vista does. A word already set (the driver started
 * a second time without a restart) is kept.
 *
 * ExNtdll takes the cookie when it loads into a process
 * (modules/exntdll/exntdll.c) and serves RtlEncodeSystemPointer /
 * RtlDecodeSystemPointer with it.
 *
 * Stopping the driver leaves the word as it is: values encoded with it live
 * on in the running processes, and on Windows XP and Vista the cookie never
 * changes before the next restart either.
 *============================================================================*/
#include "exntos.h"

/* KUSER_SHARED_DATA, writable by the kernel at 0xFFDF0000 (read-only at
   0x7FFE0000 in every process). */
#define KERNEL_SHARED_USER_DATA             0xFFDF0000UL
#define SHARED_DATA_PROCESSOR_FEATURES      0x274         /* BOOLEAN ProcessorFeatures[64] */
#define SHARED_DATA_COOKIE                  0x330         /* ULONG Cookie (XP SP2, Vista)  */
#define PF_RDTSC_INSTRUCTION_AVAILABLE      8

/* The kernel's clocks (ntoskrnl exports, build/ntoskrnl.def). */
__declspec(dllimport) void      __stdcall KeQuerySystemTime(LONGLONG *currentTime);
__declspec(dllimport) LONGLONG  __stdcall KeQueryInterruptTime(void);
__declspec(dllimport) void      __stdcall KeQueryTickCount(LONGLONG *tickCount);

static volatile ULONG *SharedCookieWord(void)
{
    return (volatile ULONG *)(KERNEL_SHARED_USER_DATA + SHARED_DATA_COOKIE);
}

/* The time-stamp counter's low half, where Windows 2000's kernel found the
   instruction (it reports RDTSC in ProcessorFeatures, as XP and Vista do). */
static ULONG TimeStampCounterLow(void)
{
    const volatile UCHAR *features = (const volatile UCHAR *)(KERNEL_SHARED_USER_DATA + SHARED_DATA_PROCESSOR_FEATURES);
    ULONG low = 0, high = 0;
    if (features[PF_RDTSC_INSTRUCTION_AVAILABLE] == 0) return 0;
    __asm__ __volatile__("rdtsc" : "=a"(low), "=d"(high));
    return low ^ high;
}

/* One candidate cookie: the sources XORed, as both kernels combine theirs. */
static ULONG MixCookieSources(void)
{
    LONGLONG systemTime = 0, tickCount = 0, interruptTime;
    ULONG mixed;

    KeQuerySystemTime(&systemTime);
    KeQueryTickCount(&tickCount);
    interruptTime = KeQueryInterruptTime();
    mixed  = (ULONG)systemTime ^ (ULONG)(systemTime >> 32);
    mixed ^= (ULONG)interruptTime ^ (ULONG)(interruptTime >> 32);
    mixed ^= (ULONG)tickCount;
    mixed ^= TimeStampCounterLow();
    mixed ^= (ULONG)(ULONG_PTR)KeGetCurrentThread();
    mixed ^= (ULONG)(ULONG_PTR)IoGetCurrentProcess();
    mixed ^= (ULONG)(ULONG_PTR)&systemTime;              /* a stack address, as both kernels mix in */
    return mixed;
}

void ExnInitializeSystemCookie(void)
{
    volatile ULONG *cookie = SharedCookieWord();
    while (*cookie == 0) {
        ULONG candidate = MixCookieSources();
        if (candidate == 0) continue;                    /* zero means "not set": draw again */
        /* LOCK CMPXCHG from zero: a value another processor stored first wins. */
        (void)__sync_val_compare_and_swap(cookie, 0UL, candidate);
    }
}
