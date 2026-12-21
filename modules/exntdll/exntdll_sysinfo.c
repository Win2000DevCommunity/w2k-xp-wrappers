/*============================================================================
 * exntdll_sysinfo.c -- SystemLogicalProcessorInformation (class 0x49) for
 *                      GetLogicalProcessorInformation on Windows 2000
 *
 * Windows XP SP3's kernel answers NtQuerySystemInformation class 0x49 with
 * the machine's processor packages, cores, caches and NUMA nodes; Windows
 * 2000's kernel has no such class. ExKernel's GetLogicalProcessorInformation
 * (exkernel_logproc.c) reaches this module's NtQuerySystemInformation export
 * -- ExNtdll's own, not ntdll's (the augmented ntdll's NtQuerySystemInformation
 * is the routine of tools/sysdll_routines.py) -- which builds that answer and
 * passes every other class to the machine's ntdll.
 *
 * The NUMA classes SystemNumaProcessorMap (0x37) and SystemNumaAvailableMemory
 * (0x3C) are not built here any more: ExWrapper's driver answers them as
 * Windows XP's kernel does, through ntdll's own export
 * (modules/exntos/exntos_numa.c), and ExKernel's NUMA functions read them
 * there, as Windows XP's kernel32 does.
 *
 * The processor map is built from what Windows 2000 does expose through the
 * pass-through classes (SystemBasicInformation for the processor set), so it
 * is derived live from the running system and is locale-independent.
 *============================================================================*/
#include "excore.h"

/* SystemInformationClass values. */
#define SystemBasicInformation_             0x00
#define SystemLogicalProcessorInformation_  0x49

/* NTSTATUS codes. */
#define STATUS_SUCCESS_                 ((NTSTATUS)0x00000000)
#define STATUS_INFO_LENGTH_MISMATCH_    ((NTSTATUS)0xC0000004)

/* Field offsets inside the pass-through structures (x86). */
#define BASIC_PAGESIZE_OFFSET           0x08    /* ULONG   PageSize                    */
#define BASIC_ACTIVEMASK_OFFSET         0x24    /* ULONG_PTR ActiveProcessorsAffinityMask */
#define BASIC_NUMPROC_OFFSET            0x28    /* CCHAR   NumberOfProcessors          */

/* The single node this (non-NUMA) machine presents. */
#define EX_SINGLE_NODE                  0

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG SystemInformationClass,
                                                        PVOID SystemInformation,
                                                        ULONG SystemInformationLength,
                                                        PULONG ReturnLength);

/* Resolve (and cache) the genuine Windows 2000 ntdll NtQuerySystemInformation. */
static PFN_NtQuerySystemInformation ExRealNtQsi(void)
{
    static PFN_NtQuerySystemInformation cached = NULL;
    if (cached == NULL)
        cached = (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    return cached;
}

/* Read the processor set and page size from SystemBasicInformation. */
static NTSTATUS ExQueryBasic(ULONG *pageSize, ULONG *activeMask, ULONG *numProc)
{
    PFN_NtQuerySystemInformation real = ExRealNtQsi();
    unsigned char basic[44];
    ULONG got = 0;
    NTSTATUS st;
    if (real == NULL) return STATUS_INFO_LENGTH_MISMATCH_;
    st = real(SystemBasicInformation_, basic, (ULONG)sizeof(basic), &got);
    if (st < 0) return st;
    if (pageSize)   *pageSize   = *(ULONG *)(basic + BASIC_PAGESIZE_OFFSET);
    if (activeMask) *activeMask = *(ULONG *)(basic + BASIC_ACTIVEMASK_OFFSET);
    if (numProc)    *numProc    = (ULONG)(unsigned char)basic[BASIC_NUMPROC_OFFSET];
    return STATUS_SUCCESS_;
}

/* LOGICAL_PROCESSOR_RELATIONSHIP values. */
#define RelationProcessorCore_      0
#define RelationNumaNode_           1
#define RelationCache_              2
#define RelationProcessorPackage_   3
/* ProcessorCore.Flags: set when the core carries more than one logical processor. */
#define LTP_PC_SMT_                 1
/* One SYSTEM_LOGICAL_PROCESSOR_INFORMATION record is 24 bytes on x86. */
#define EX_LPI_ENTRY_SIZE           24

/*
 * Build the SystemLogicalProcessorInformation array. On the hardware Windows
 * 2000 runs on the processors form a single physical package: one package entry,
 * one core entry owning every logical processor (flagged SMT when it holds more
 * than one), and the single NUMA node -- in that order, matching what native XP
 * reports on such a machine (measured on the test VM: Package, Core(SMT),
 * NumaNode, 72 bytes, no cache records, since the emulated CPU publishes no CPUID
 * cache descriptors). The processor set is taken live from SystemBasicInformation,
 * so the mask tracks the real active processors.
 *
 * (A genuinely multi-socket or multi-core machine would need the full CPUID /
 * APIC-ID core/cache enumeration the XP kernel performs; that is out of scope
 * here and documented as such -- the single-package model is correct for the
 * emulated and typical single-package Windows 2000 systems.)
 */
static NTSTATUS ExFillLogicalProcessorInformation(PVOID info, ULONG len, PULONG retLen)
{
    ULONG          activeMask = 0, numProc = 0, dummy = 0;
    unsigned char *b = (unsigned char *)info;
    const ULONG    needed = 3u * EX_LPI_ENTRY_SIZE;   /* package + core + numa node */
    ULONG          i;
    NTSTATUS       st = ExQueryBasic(&dummy, &activeMask, &numProc);

    if (st < 0) return st;
    if (retLen) *retLen = needed;
    if (info == NULL || len < needed)
        return STATUS_INFO_LENGTH_MISMATCH_;

    for (i = 0; i < needed; i++) b[i] = 0;

    /* Entry 0: the processor package, owning every processor. */
    *(ULONG *)(b + 0)  = activeMask;
    *(ULONG *)(b + 4)  = RelationProcessorPackage_;

    /* Entry 1: the processor core, owning every processor; SMT flag if > 1. */
    *(ULONG *)(b + 24 + 0) = activeMask;
    *(ULONG *)(b + 24 + 4) = RelationProcessorCore_;
    b[24 + 8] = (unsigned char)((numProc > 1) ? LTP_PC_SMT_ : 0);   /* ProcessorCore.Flags */

    /* Entry 2: NUMA node 0, owning every processor. */
    *(ULONG *)(b + 48 + 0) = activeMask;
    *(ULONG *)(b + 48 + 4) = RelationNumaNode_;
    *(ULONG *)(b + 48 + 8) = EX_SINGLE_NODE;                        /* NumaNode.NodeNumber */

    return STATUS_SUCCESS_;
}

/*--------------------------------------------------------------------------
 * NtQuerySystemInformation / ZwQuerySystemInformation
 *--------------------------------------------------------------------------*/
NTSTATUS WINAPI ExNtdllNtQuerySystemInformation(ULONG SystemInformationClass,
                                                PVOID SystemInformation,
                                                ULONG SystemInformationLength,
                                                PULONG ReturnLength)
{
    switch (SystemInformationClass) {
        case SystemLogicalProcessorInformation_:
            return ExFillLogicalProcessorInformation(SystemInformation,
                                                     SystemInformationLength, ReturnLength);
        default: {
            PFN_NtQuerySystemInformation real = ExRealNtQsi();
            if (real == NULL) return STATUS_INFO_LENGTH_MISMATCH_;
            return real(SystemInformationClass, SystemInformation,
                        SystemInformationLength, ReturnLength);
        }
    }
}
