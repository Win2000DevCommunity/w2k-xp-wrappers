/*============================================================================
 * exntos_xpkernel.c -- smaller Windows XP kernel routines for Windows 2000,
 *                      published in the kernel's export table by
 *                      exntos_exports.c:
 *                        KeFlushQueuedDpcs
 *                        KeGetRecommendedSharedDataAlignment
 *                        PsChargeProcessPoolQuota
 *                        ExfInterlockedCompareExchange64
 *                        InterlockedPushEntrySList
 *                        _aulldvrm
 *
 * Each is Windows XP SP3's (ntoskrnl.exe / ntkrnlmp.exe 5.1.2600.5512,
 * reverse engineered with their public symbols), over what Windows 2000's
 * kernel exports.
 *
 * KeFlushQueuedDpcs -- returns once every DPC queued on any processor before
 * the call has run. Windows XP's multiprocessor kernel raises the calling
 * thread to priority 31 (HIGH_PRIORITY) and makes it run, by its affinity, on
 * every other active processor in turn: a processor dispatches a thread only
 * with its DPC queue drained, so having run there proves that processor's
 * DPCs ran; the caller's own processor drained its queue when the caller's
 * IRQL went below DISPATCH_LEVEL. Then the affinity and priority are put
 * back. (Windows XP's uniprocessor kernel exports an empty routine: there is
 * no other processor. The loop below finds none to visit on such a machine.)
 *
 * KeGetRecommendedSharedDataAlignment -- Windows XP's KeLargestCacheLine: 64
 * bytes unless a processor reports larger lines, worked out by Windows XP's
 * KiGetCacheInformation on every processor while the kernel starts. Here the
 * same rules run on every processor when the driver starts:
 *   - Intel (CPUID leaf 2): a descriptor byte of 0x22..0x29 (third-level
 *     caches) or 0x79..0x7C (sectored second-level caches) means 128-byte
 *     lines; the leaf is read as many times as its first byte asks, each
 *     register only when its bit 31 is clear, its bytes from the lowest
 *     (the very first byte -- the count -- skipped);
 *   - AMD (CPUID 0x80000006): the second-level cache's line size (ECX bits
 *     0..7);
 *   - other processors: 64.
 * The largest of the candidates and 64 is the answer.
 *
 * PsChargeProcessPoolQuota -- Windows XP's charge of pool quota to a process
 * that RETURNS its failure (STATUS_QUOTA_EXCEEDED) where PsChargePoolQuota
 * raises it; Windows XP's PsChargePoolQuota is in fact
 * "status = PsChargeProcessPoolQuota(...); if it failed, ExRaiseStatus".
 * Windows 2000's PsChargePoolQuota charges exactly what Windows XP's
 * PsChargeProcessPoolQuota charges -- the process's quota block (raising its
 * limit through the memory manager when it may), the process's usage and
 * peak, nothing for the System process -- and raises the same status, so the
 * routine is Windows 2000's charge with its exception caught and returned.
 *
 * ExfInterlockedCompareExchange64 -- the 64-bit compare-exchange (CMPXCHG8B)
 * with the exchange and comperand passed by address: fastcall, ECX the
 * destination, EDX the exchange value's address, the comperand's address on
 * the stack; the old value in EDX:EAX.
 *
 * InterlockedPushEntrySList -- Windows XP's push onto an SLIST_HEADER without
 * a lock argument: fastcall (ECX the list, EDX the entry), the old first
 * entry returned. The list header is Windows 2000's own format (Next, Depth,
 * Sequence), so a list pushed here and popped by Windows 2000's
 * ExInterlockedPopEntrySList -- which is also Windows XP's
 * InterlockedPopEntrySList, exntos_exports.c -- is one list. (Windows XP's
 * ExInterlockedPushEntrySList drops its lock argument and falls into this
 * very code; Windows 2000's keeps the argument on its stack frame, so the
 * routine cannot be a second name of it.)
 *
 * _aulldvrm -- the C compiler's helper for an unsigned 64-bit division that
 * needs both the quotient and the remainder: the dividend and the divisor on
 * the stack (callee pops 16 bytes), the quotient in EDX:EAX, the remainder in
 * EBX:ECX. Windows XP's kernel exports its copy of the C runtime's routine;
 * the code below is that routine.
 *
 * _alldvrm -- the same for a signed division: the operands made positive,
 * the unsigned division done, the quotient negated when exactly one operand
 * was negative and the remainder when the dividend was (Windows XP's
 * kernel's copy of the C runtime's routine, instruction for instruction).
 *
 * _alloca_probe -- the C compiler's stack probe (Windows XP's kernel exports
 * it, and _chkstk, at one address): EAX bytes are to be taken from the stack;
 * each page between the stack pointer and the new top is touched in order,
 * top-down, so that the guard page logic -- or, in kernel mode, a stack
 * overflow -- is met page by page, then ESP moves and the routine returns
 * through the return address it found.
 *
 * ExGetCurrentProcessorCpuUsage / ExGetCurrentProcessorCounts -- Windows
 * XP's view of the calling processor's time: from the processor's control
 * block, the idle thread's kernel time (in clock ticks) and the processor's
 * kernel and user time; the usage is 100 - idle * 100 / (kernel + user), the
 * counts are those three numbers (the idle time, kernel plus user, the
 * processor's number). Windows 2000 keeps the same counters in its KPRCB --
 * at other offsets: KernelTime +0x444, UserTime +0x448 (XP: +0x4A8, +0x4AC),
 * the idle thread's KTHREAD.KernelTime +0x138 (XP: +0x144), the number at
 * +0x10 on both -- read from its NtQuerySystemInformation's
 * SystemProcessorPerformanceInformation, which reports exactly them (times
 * the clock increment). At the start the offsets are checked against that
 * very query on processor 0; the two names are withheld when they do not
 * agree.
 *============================================================================*/
#include "exntos.h"

#define HIGH_PRIORITY               31
#define DEFAULT_LARGEST_CACHE_LINE  0x40     /* Windows XP's KeLargestCacheLine to start with */
#define SECTORED_CACHE_LINE         0x80

/*----------------------------------------------------------------------------
 * KeFlushQueuedDpcs.
 *--------------------------------------------------------------------------*/
static ULONG CurrentProcessorNumber(void)
{
    UCHAR number;
    __asm__ __volatile__("movb %%fs:0x51, %0" : "=q"(number));   /* KPCR.Number */
    return number;
}

void __stdcall ExnFlushQueuedDpcs(void)
{
    PVOID thread = KeGetCurrentThread();
    LONG oldPriority = KeSetPriorityThread(thread, HIGH_PRIORITY);
    KAFFINITY othersToVisit = KeQueryActiveProcessors() & ~((KAFFINITY)1 << CurrentProcessorNumber());

    if (othersToVisit != 0) {
        do {
            /* The scheduler moves this thread to one of them. */
            KeSetSystemAffinityThread(othersToVisit);
            othersToVisit &= ~((KAFFINITY)1 << CurrentProcessorNumber());
        } while (othersToVisit != 0);
        KeRevertToUserAffinityThread();
    }
    KeSetPriorityThread(thread, oldPriority);
}

/*----------------------------------------------------------------------------
 * KeGetRecommendedSharedDataAlignment and the cache line it reports.
 *--------------------------------------------------------------------------*/
static ULONG g_largestCacheLine = DEFAULT_LARGEST_CACHE_LINE;

typedef enum _CPU_VENDOR { CPU_VENDOR_OTHER, CPU_VENDOR_INTEL, CPU_VENDOR_AMD } CPU_VENDOR;

typedef struct _CPUID_REGISTERS { ULONG Eax, Ebx, Ecx, Edx; } CPUID_REGISTERS;

static BOOLEAN ProcessorHasCpuidInstruction(void)
{
    ULONG before, after;
    __asm__ __volatile__("pushfl\n\tpopl %0\n\tmovl %0, %1\n\txorl $0x200000, %1\n\t"
                         "pushl %1\n\tpopfl\n\tpushfl\n\tpopl %1\n\tpushl %0\n\tpopfl"
                         : "=&r"(before), "=&r"(after));
    return ((before ^ after) & 0x200000) != 0;          /* EFLAGS.ID can be toggled */
}

static void Cpuid(ULONG leaf, CPUID_REGISTERS *registers)
{
    __asm__ __volatile__("cpuid"
                         : "=a"(registers->Eax), "=b"(registers->Ebx), "=c"(registers->Ecx), "=d"(registers->Edx)
                         : "a"(leaf), "c"(0));
}

/* CPUID leaf 0's vendor string, compared as Windows XP's KiGetCpuVendor
   compares it. */
static CPU_VENDOR ThisProcessorsVendor(void)
{
    CPUID_REGISTERS registers;
    if (!ProcessorHasCpuidInstruction()) return CPU_VENDOR_OTHER;
    Cpuid(0, &registers);
    /* "GenuineIntel": EBX "Genu", EDX "ineI", ECX "ntel". */
    if (registers.Ebx == 0x756E6547UL && registers.Edx == 0x49656E69UL && registers.Ecx == 0x6C65746EUL)
        return CPU_VENDOR_INTEL;
    /* "AuthenticAMD": EBX "Auth", EDX "enti", ECX "cAMD". */
    if (registers.Ebx == 0x68747541UL && registers.Edx == 0x69746E65UL && registers.Ecx == 0x444D4163UL)
        return CPU_VENDOR_AMD;
    return CPU_VENDOR_OTHER;
}

/* Does an Intel cache descriptor byte (CPUID leaf 2) stand for 128-byte
   lines, by Windows XP's table? */
static BOOLEAN IntelDescriptorHasSectoredLines(UCHAR descriptor)
{
    return (descriptor >= 0x22 && descriptor <= 0x29) || (descriptor >= 0x79 && descriptor <= 0x7C);
}

/* Windows XP's KiGetCacheInformation, the part that decides the largest
   cache line, for the processor this thread runs on. */
static ULONG ThisProcessorsLargestCacheLine(void)
{
    ULONG largest = DEFAULT_LARGEST_CACHE_LINE;
    CPUID_REGISTERS registers;

    switch (ThisProcessorsVendor()) {
    case CPU_VENDOR_INTEL: {
        ULONG passes = 1, pass, registerIndex;
        BOOLEAN firstPass = TRUE;
        Cpuid(0, &registers);
        if (registers.Eax < 2) break;
        for (pass = 0; pass < passes; pass++) {
            ULONG values[4];
            Cpuid(2, &registers);
            values[0] = registers.Eax; values[1] = registers.Ebx;
            values[2] = registers.Ecx; values[3] = registers.Edx;
            if (firstPass) {
                passes = values[0] & 0xFF;          /* how many times the leaf is to be read */
                values[0] &= ~0xFFUL;               /* that byte is no descriptor           */
                firstPass = FALSE;
            }
            for (registerIndex = 0; registerIndex < 4; registerIndex++) {
                ULONG value = values[registerIndex];
                if (value & 0x80000000UL) continue;  /* bit 31: the register holds no descriptors */
                for (; value != 0; value >>= 8)
                    if (IntelDescriptorHasSectoredLines((UCHAR)(value & 0xFF)) && largest < SECTORED_CACHE_LINE)
                        largest = SECTORED_CACHE_LINE;
            }
        }
        break;
    }
    case CPU_VENDOR_AMD:
        Cpuid(0x80000000UL, &registers);
        if (registers.Eax >= 0x80000006UL) {
            Cpuid(0x80000006UL, &registers);
            largest = registers.Ecx & 0xFF;     /* the second-level cache's line size */
        }
        break;
    default:
        break;
    }
    return largest;
}

void ExnLearnLargestCacheLine(void)
{
    KAFFINITY active = KeQueryActiveProcessors(), processor;
    for (processor = 1; processor != 0; processor <<= 1) {
        ULONG candidate;
        if ((active & processor) == 0) continue;
        KeSetSystemAffinityThread(processor);
        candidate = ThisProcessorsLargestCacheLine();
        if (candidate > g_largestCacheLine) g_largestCacheLine = candidate;
    }
    KeRevertToUserAffinityThread();
}

ULONG __stdcall ExnGetRecommendedSharedDataAlignment(void)
{
    return g_largestCacheLine;
}

/*----------------------------------------------------------------------------
 * PsChargeProcessPoolQuota.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnChargeProcessPoolQuota(PVOID process, int poolType, ULONG_PTR amount)
{
    NTSTATUS status = STATUS_SUCCESS;
    __try {
        PsChargePoolQuota(process, poolType, amount);
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    return status;
}

/*----------------------------------------------------------------------------
 * ExfInterlockedCompareExchange64, InterlockedPushEntrySList, _aulldvrm:
 * register conventions no C compiler produces, so the routines are written
 * as Windows XP's are, in assembly.
 *--------------------------------------------------------------------------*/
__asm__(
    ".text\n"

    /* LONGLONG FASTCALL ExfInterlockedCompareExchange64(LONGLONG volatile *Destination,  ECX
                                                         PLONGLONG Exchange,              EDX
                                                         PLONGLONG Comperand)             [esp+4] */
    ".globl @ExnInterlockedCompareExchange64@12\n"
    "@ExnInterlockedCompareExchange64@12:\n"
    "    pushl  %ebx\n"
    "    pushl  %ebp\n"
    "    movl   %ecx, %ebp\n"               /* the destination                          */
    "    movl   (%edx), %ebx\n"             /* ECX:EBX = the exchange value             */
    "    movl   4(%edx), %ecx\n"
    "    movl   12(%esp), %edx\n"           /* EDX:EAX = the comperand                   */
    "    movl   (%edx), %eax\n"
    "    movl   4(%edx), %edx\n"
    "    lock cmpxchg8b (%ebp)\n"           /* EDX:EAX = the old value either way        */
    "    popl   %ebp\n"
    "    popl   %ebx\n"
    "    ret    $4\n"

    /* PSINGLE_LIST_ENTRY FASTCALL InterlockedPushEntrySList(PSLIST_HEADER ListHead,       ECX
                                                             PSINGLE_LIST_ENTRY ListEntry)  EDX */
    ".globl @ExnInterlockedPushEntrySList@8\n"
    "@ExnInterlockedPushEntrySList@8:\n"
    "    pushl  %ebx\n"
    "    pushl  %ebp\n"
    "    movl   %ecx, %ebp\n"               /* the list header                           */
    "    movl   %edx, %ebx\n"               /* the new first entry                       */
    "    movl   4(%ebp), %edx\n"            /* EDX:EAX = the header as it is now         */
    "    movl   (%ebp), %eax\n"
    "1:  movl   %eax, (%ebx)\n"             /* the entry points at the old first one     */
    "    leal   0x10001(%edx), %ecx\n"      /* depth + 1, sequence + 1                   */
    "    lock cmpxchg8b (%ebp)\n"           /* header = entry, if nobody changed it      */
    "    jnz    1b\n"                       /* else EDX:EAX is the new header: again     */
    "    popl   %ebp\n"
    "    popl   %ebx\n"
    "    ret\n"                             /* EAX: the old first entry                  */

    /* unsigned __int64 _aulldvrm(unsigned __int64 dividend, unsigned __int64 divisor):
       quotient in EDX:EAX, remainder in EBX:ECX, 16 bytes of arguments popped.
       [esp+8] dividend low, [esp+0xC] dividend high, [esp+0x10] divisor low,
       [esp+0x14] divisor high (after the push of ESI). */
    ".globl _ExnUnsignedDivideWithRemainder64\n"
    "_ExnUnsignedDivideWithRemainder64:\n"
    "    pushl  %esi\n"
    "    movl   0x14(%esp), %eax\n"         /* divisor high                              */
    "    orl    %eax, %eax\n"
    "    jnz    2f\n"
    /* The divisor fits in 32 bits: two divisions. */
    "    movl   0x10(%esp), %ecx\n"         /* divisor low                               */
    "    movl   0xC(%esp), %eax\n"          /* dividend high                             */
    "    xorl   %edx, %edx\n"
    "    divl   %ecx\n"                     /* EAX = quotient high, EDX = carry           */
    "    movl   %eax, %ebx\n"
    "    movl   8(%esp), %eax\n"            /* dividend low                              */
    "    divl   %ecx\n"                     /* EAX = quotient low                        */
    "    movl   %eax, %esi\n"
    /* The remainder as dividend - quotient * divisor, like the general case. */
    "    movl   %ebx, %eax\n"
    "    mull   0x10(%esp)\n"
    "    movl   %eax, %ecx\n"
    "    movl   %esi, %eax\n"
    "    mull   0x10(%esp)\n"
    "    addl   %ecx, %edx\n"
    "    jmp    4f\n"
    /* A 64-bit divisor: shift both until the divisor fits, divide, correct
       the estimate by one if it was too large. */
    "2:  movl   %eax, %ecx\n"               /* ECX:EBX = divisor                         */
    "    movl   0x10(%esp), %ebx\n"
    "    movl   0xC(%esp), %edx\n"          /* EDX:EAX = dividend                        */
    "    movl   8(%esp), %eax\n"
    "3:  shrl   $1, %ecx\n"
    "    rcrl   $1, %ebx\n"
    "    shrl   $1, %edx\n"
    "    rcrl   $1, %eax\n"
    "    orl    %ecx, %ecx\n"
    "    jnz    3b\n"
    "    divl   %ebx\n"
    "    movl   %eax, %esi\n"               /* the quotient estimate                     */
    "    mull   0x14(%esp)\n"               /* estimate * divisor high                   */
    "    movl   %eax, %ecx\n"
    "    movl   0x10(%esp), %eax\n"
    "    mull   %esi\n"                     /* estimate * divisor low                    */
    "    addl   %ecx, %edx\n"               /* EDX:EAX = estimate * divisor              */
    "    jc     5f\n"                       /* overflowed: the estimate is one too large */
    "    cmpl   0xC(%esp), %edx\n"
    "    ja     5f\n"
    "    jb     6f\n"
    "    cmpl   8(%esp), %eax\n"
    "    jbe    6f\n"
    "5:  decl   %esi\n"
    "    subl   0x10(%esp), %eax\n"         /* product -= divisor                        */
    "    sbbl   0x14(%esp), %edx\n"
    "6:  xorl   %ebx, %ebx\n"               /* the quotient fits in 32 bits              */
    /* EDX:EAX = quotient * divisor; remainder = dividend - that. */
    "4:  subl   8(%esp), %eax\n"
    "    sbbl   0xC(%esp), %edx\n"
    "    negl   %edx\n"
    "    negl   %eax\n"
    "    sbbl   $0, %edx\n"
    "    movl   %edx, %ecx\n"               /* EBX:ECX = remainder, EDX:EAX = quotient   */
    "    movl   %ebx, %edx\n"
    "    movl   %ecx, %ebx\n"
    "    movl   %eax, %ecx\n"
    "    movl   %esi, %eax\n"
    "    popl   %esi\n"
    "    ret    $16\n"
);


/*----------------------------------------------------------------------------
 * _alldvrm: Windows XP's (the C runtime's lldvrm.asm). [esp+0x10] dividend
 * low, [esp+0x14] dividend high, [esp+0x18] divisor low, [esp+0x1C]
 * divisor high after the three pushes; EDI counts the negative operands
 * (for the quotient's sign), EBP the dividend's (for the remainder's).
 *--------------------------------------------------------------------------*/
__asm__(
    ".text\n"
    ".globl _ExnSignedDivideWithRemainder64\n"
    "_ExnSignedDivideWithRemainder64:\n"
    "    pushl  %edi\n"
    "    pushl  %esi\n"
    "    pushl  %ebp\n"
    "    xorl   %edi, %edi\n"
    "    xorl   %ebp, %ebp\n"
    "    movl   0x14(%esp), %eax\n"         /* dividend high                              */
    "    orl    %eax, %eax\n"
    "    jge    1f\n"
    "    incl   %edi\n"
    "    incl   %ebp\n"
    "    movl   0x10(%esp), %edx\n"
    "    negl   %eax\n"                     /* the dividend made positive                 */
    "    negl   %edx\n"
    "    sbbl   $0, %eax\n"
    "    movl   %eax, 0x14(%esp)\n"
    "    movl   %edx, 0x10(%esp)\n"
    "1:  movl   0x1C(%esp), %eax\n"         /* divisor high                               */
    "    orl    %eax, %eax\n"
    "    jge    2f\n"
    "    incl   %edi\n"
    "    movl   0x18(%esp), %edx\n"
    "    negl   %eax\n"                     /* the divisor made positive                  */
    "    negl   %edx\n"
    "    sbbl   $0, %eax\n"
    "    movl   %eax, 0x1C(%esp)\n"
    "    movl   %edx, 0x18(%esp)\n"
    "2:  orl    %eax, %eax\n"
    "    jnz    3f\n"
    /* A 32-bit divisor: two divisions; the product rebuilt for the remainder. */
    "    movl   0x18(%esp), %ecx\n"
    "    movl   0x14(%esp), %eax\n"
    "    xorl   %edx, %edx\n"
    "    divl   %ecx\n"
    "    movl   %eax, %ebx\n"
    "    movl   0x10(%esp), %eax\n"
    "    divl   %ecx\n"
    "    movl   %eax, %esi\n"
    "    movl   %ebx, %eax\n"
    "    mull   0x18(%esp)\n"
    "    movl   %eax, %ecx\n"
    "    movl   %esi, %eax\n"
    "    mull   0x18(%esp)\n"
    "    addl   %ecx, %edx\n"
    "    jmp    6f\n"
    /* A 64-bit divisor: shift until it fits, divide, correct the estimate. */
    "3:  movl   %eax, %ebx\n"
    "    movl   0x18(%esp), %ecx\n"
    "    movl   0x14(%esp), %edx\n"
    "    movl   0x10(%esp), %eax\n"
    "4:  shrl   $1, %ebx\n"
    "    rcrl   $1, %ecx\n"
    "    shrl   $1, %edx\n"
    "    rcrl   $1, %eax\n"
    "    orl    %ebx, %ebx\n"
    "    jnz    4b\n"
    "    divl   %ecx\n"
    "    movl   %eax, %esi\n"
    "    mull   0x1C(%esp)\n"
    "    movl   %eax, %ecx\n"
    "    movl   0x18(%esp), %eax\n"
    "    mull   %esi\n"
    "    addl   %ecx, %edx\n"
    "    jc     5f\n"
    "    cmpl   0x14(%esp), %edx\n"
    "    ja     5f\n"
    "    jb     7f\n"
    "    cmpl   0x10(%esp), %eax\n"
    "    jbe    7f\n"
    "5:  decl   %esi\n"
    "    subl   0x18(%esp), %eax\n"
    "    sbbl   0x1C(%esp), %edx\n"
    "7:  xorl   %ebx, %ebx\n"
    /* EDX:EAX = quotient * divisor; the remainder is dividend - that. */
    "6:  subl   0x10(%esp), %eax\n"
    "    sbbl   0x14(%esp), %edx\n"
    "    decl   %ebp\n"
    "    jns    8f\n"
    "    negl   %edx\n"                     /* the remainder takes the dividend's sign   */
    "    negl   %eax\n"
    "    sbbl   $0, %edx\n"
    "8:  movl   %edx, %ecx\n"
    "    movl   %ebx, %edx\n"
    "    movl   %ecx, %ebx\n"
    "    movl   %eax, %ecx\n"
    "    movl   %esi, %eax\n"
    "    decl   %edi\n"
    "    jnz    9f\n"
    "    negl   %edx\n"                     /* exactly one operand negative: the quotient */
    "    negl   %eax\n"
    "    sbbl   $0, %edx\n"
    "9:  popl   %ebp\n"
    "    popl   %esi\n"
    "    popl   %edi\n"
    "    ret    $16\n"
);

/*----------------------------------------------------------------------------
 * _alloca_probe: Windows XP's (the C runtime's chkstk.asm). EAX = the bytes
 * wanted; the return address is at [esp].
 *--------------------------------------------------------------------------*/
__asm__(
    ".text\n"
    ".globl _ExnAllocaProbe\n"
    "_ExnAllocaProbe:\n"
    "    cmpl   $0x1000, %eax\n"
    "    jae    1f\n"
    /* Less than a page: one probe. */
    "    negl   %eax\n"
    "    addl   %esp, %eax\n"
    "    addl   $4, %eax\n"                 /* the new top, the return address excluded   */
    "    testl  %eax, (%eax)\n"             /* touch it                                   */
    "    xchgl  %esp, %eax\n"               /* ESP = new top, EAX = the old ESP           */
    "    movl   (%eax), %eax\n"             /* the return address                         */
    "    pushl  %eax\n"
    "    ret\n"
    /* A page or more: every page from the top down. */
    "1:  pushl  %ecx\n"
    "    leal   8(%esp), %ecx\n"            /* the caller's stack pointer                 */
    "2:  subl   $0x1000, %ecx\n"
    "    subl   $0x1000, %eax\n"
    "    testl  %eax, (%ecx)\n"             /* touch the next page down                   */
    "    cmpl   $0x1000, %eax\n"
    "    jae    2b\n"
    "    subl   %eax, %ecx\n"
    "    movl   %esp, %eax\n"
    "    testl  %eax, (%ecx)\n"             /* and the new top                            */
    "    movl   %ecx, %esp\n"
    "    movl   (%eax), %ecx\n"             /* the saved ECX                              */
    "    movl   4(%eax), %eax\n"            /* the return address                         */
    "    pushl  %eax\n"
    "    ret\n"
);

/*----------------------------------------------------------------------------
 * ExGetCurrentProcessorCpuUsage / ExGetCurrentProcessorCounts.
 *--------------------------------------------------------------------------*/
#define KPCR_PRCB_POINTER                   0x20    /* fs:[0x20] in kernel mode        */
#define KPRCB_IDLE_THREAD_POINTER           0x0C
#define KPRCB_NUMBER                        0x10    /* CCHAR                           */
#define WINDOWS_2000_KPRCB_KERNEL_TIME      0x444
#define WINDOWS_2000_KPRCB_USER_TIME        0x448
#define WINDOWS_2000_KTHREAD_KERNEL_TIME    0x138
#define SYSTEM_PROCESSOR_PERFORMANCE_CLASS  8
#define PROCESSOR_TIMES_TOLERANCE_TICKS     8       /* ticks that may pass between the two reads */
#define PROCESSOR_TIMES_POOL_TAG            0x74507845UL    /* "ExPt" */

/* SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION (one per processor). */
typedef struct _EXN_PROCESSOR_PERFORMANCE {
    LONGLONG IdleTime;
    LONGLONG KernelTime;
    LONGLONG UserTime;
    LONGLONG DpcTime;
    LONGLONG InterruptTime;
    ULONG    InterruptCount;
} EXN_PROCESSOR_PERFORMANCE;

__declspec(dllimport) ULONG __stdcall KeQueryTimeIncrement(void);

static BOOLEAN g_processorCountsVerified;

static UCHAR *CurrentProcessorBlock(void)
{
    UCHAR *prcb;
    __asm__ __volatile__("movl %%fs:%c1, %0" : "=r"(prcb) : "i"(KPCR_PRCB_POINTER));
    return prcb;
}

static ULONG ProcessorIdleTicks(const UCHAR *prcb)
{
    return *(const ULONG *)(*(const UCHAR *const *)(prcb + KPRCB_IDLE_THREAD_POINTER) +
                            WINDOWS_2000_KTHREAD_KERNEL_TIME);
}

/* Whether ticks counted from the query (in 100 ns) and from the block agree
   within the tolerance; the block's are read after the query's. */
static BOOLEAN TicksAgree(LONGLONG queried100ns, ULONG increment, ULONG blockTicks)
{
    ULONG queriedTicks = (ULONG)(queried100ns / increment);
    return blockTicks >= queriedTicks && blockTicks - queriedTicks <= PROCESSOR_TIMES_TOLERANCE_TICKS;
}

void ExnStartProcessorCounts(void)
{
    ULONG processors = 0, bytes, increment = KeQueryTimeIncrement();
    KAFFINITY active = KeQueryActiveProcessors();
    EXN_PROCESSOR_PERFORMANCE *performance;
    const UCHAR *prcb;
    ULONG kernelTicks, userTicks, idleTicks;
    KIRQL oldIrql;

    for (bytes = 0; bytes < 32; bytes++) if (active & ((KAFFINITY)1 << bytes)) processors++;
    if (increment == 0 || (active & 1) == 0) return;
    bytes = processors * sizeof(EXN_PROCESSOR_PERFORMANCE);
    performance = (EXN_PROCESSOR_PERFORMANCE *)ExAllocatePoolWithTag(NONPAGED_POOL, bytes, PROCESSOR_TIMES_POOL_TAG);
    if (performance == NULL) return;

    KeSetSystemAffinityThread(1);                       /* processor 0, the query's first entry */
    if (NT_SUCCESS(ZwQuerySystemInformation(SYSTEM_PROCESSOR_PERFORMANCE_CLASS, performance, bytes, NULL))) {
        oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
        prcb = CurrentProcessorBlock();
        kernelTicks = *(const ULONG *)(prcb + WINDOWS_2000_KPRCB_KERNEL_TIME);
        userTicks = *(const ULONG *)(prcb + WINDOWS_2000_KPRCB_USER_TIME);
        idleTicks = ProcessorIdleTicks(prcb);
        KfLowerIrql(oldIrql);
        g_processorCountsVerified = prcb[KPRCB_NUMBER] == 0 &&
                                    TicksAgree(performance[0].KernelTime, increment, kernelTicks) &&
                                    TicksAgree(performance[0].UserTime, increment, userTicks) &&
                                    TicksAgree(performance[0].IdleTime, increment, idleTicks);
    }
    KeRevertToUserAffinityThread();
    ExFreePool(performance);
}

BOOLEAN ExnProcessorCountsAvailable(void)
{
    return g_processorCountsVerified;
}

void __stdcall ExnExGetCurrentProcessorCpuUsage(ULONG *cpuUsage)
{
    const UCHAR *prcb = CurrentProcessorBlock();
    ULONG busyAndIdle = *(const ULONG *)(prcb + WINDOWS_2000_KPRCB_KERNEL_TIME) +
                        *(const ULONG *)(prcb + WINDOWS_2000_KPRCB_USER_TIME);
    ULONGLONG idleTimes100 = (ULONGLONG)ProcessorIdleTicks(prcb) * 100;
    /* Windows XP divides without a check: the counters are never both zero
       once the clock has ticked, which it has before any driver runs. */
    *cpuUsage = busyAndIdle == 0 ? 0 : 100 - (ULONG)(idleTimes100 / busyAndIdle);
}

void __stdcall ExnExGetCurrentProcessorCounts(ULONG *idleCount, ULONG *kernelAndUser, ULONG *index)
{
    const UCHAR *prcb = CurrentProcessorBlock();
    *idleCount = ProcessorIdleTicks(prcb);
    *kernelAndUser = *(const ULONG *)(prcb + WINDOWS_2000_KPRCB_USER_TIME) +
                     *(const ULONG *)(prcb + WINDOWS_2000_KPRCB_KERNEL_TIME);
    *index = (ULONG)(LONG)(CHAR)prcb[KPRCB_NUMBER];
}
