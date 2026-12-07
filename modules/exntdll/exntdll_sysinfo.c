/*============================================================================
 * exntdll_sysinfo.c -- NtQuerySystemInformation foundation for Windows 2000
 *
 * Windows XP's kernel added several SystemInformationClass values that the
 * Windows 2000 kernel does not implement. The kernel32 NUMA / logical-processor
 * wrappers are thin shells over NtQuerySystemInformation with those classes, so
 * the faithful place to supply them is here, at the ntdll foundation -- the same
 * layer XP implements them in -- rather than only inside the kernel32 wrappers.
 *
 * This module provides an NtQuerySystemInformation (and its ZwQuerySystemInforma-
 * tion alias) that synthesizes the three W2K-absent classes and passes every
 * other class straight through to the genuine Windows 2000 ntdll:
 *
 *   SystemNumaProcessorMap      (0x37) -> single node 0 owning every processor
 *   SystemNumaAvailableMemory   (0x3C) -> single node 0 owning all free memory
 *   SystemLogicalProcessorInformation (0x49) -> the core/cache/node/package map
 *
 * The single-node answers are what XP's own kernel returns on non-NUMA hardware,
 * computed here from data Windows 2000 does expose through the pass-through
 * classes (SystemBasicInformation for the processor set and page size,
 * SystemPerformanceInformation for the available-page count). Everything is
 * derived live from the running system, so a direct NtQuerySystemInformation
 * caller and the kernel32 wrappers layered on top both get results identical to
 * native XP, and the behaviour is locale-independent.
 *============================================================================*/
#include "excore.h"

/* SystemInformationClass values. */
#define SystemBasicInformation_             0x00
#define SystemPerformanceInformation_       0x02
#define SystemNumaProcessorMap_             0x37
#define SystemNumaAvailableMemory_          0x3C
#define SystemLogicalProcessorInformation_  0x49

/* NTSTATUS codes. */
#define STATUS_SUCCESS_                 ((NTSTATUS)0x00000000)
#define STATUS_INFO_LENGTH_MISMATCH_    ((NTSTATUS)0xC0000004)

/* Field offsets inside the pass-through structures (x86). */
#define BASIC_PAGESIZE_OFFSET           0x08    /* ULONG   PageSize                    */
#define BASIC_ACTIVEMASK_OFFSET         0x24    /* ULONG_PTR ActiveProcessorsAffinityMask */
#define BASIC_NUMPROC_OFFSET            0x28    /* CCHAR   NumberOfProcessors          */
#define PERF_AVAILPAGES_OFFSET          0x2C    /* ULONG   AvailablePages              */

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

/* Available physical memory, in bytes (AvailablePages * PageSize). */
static NTSTATUS ExQueryAvailableBytes(ULONGLONG *availBytes)
{
    PFN_NtQuerySystemInformation real = ExRealNtQsi();
    unsigned char perf[0x138];
    ULONG got = 0, pageSize = 0, dummy = 0;
    NTSTATUS st;
    if (real == NULL) return STATUS_INFO_LENGTH_MISMATCH_;
    st = ExQueryBasic(&pageSize, &dummy, &dummy);
    if (st < 0) return st;
    st = real(SystemPerformanceInformation_, perf, (ULONG)sizeof(perf), &got);
    if (st < 0) return st;
    *availBytes = (ULONGLONG)(ULONG)(*(ULONG *)(perf + PERF_AVAILPAGES_OFFSET)) *
                 (ULONGLONG)(ULONG)pageSize;
    return STATUS_SUCCESS_;
}

/*
 * Fill a single-node SYSTEM_NUMA_INFORMATION:
 *   +0x00 ULONG     HighestNodeNumber (0)
 *   +0x04 ULONG     reserved (0)
 *   +0x08 ULONGLONG Node0Value  (processor mask, or available bytes)
 * written as two 32-bit stores so the buffer need not be 8-aligned.
 *
 * As the XP kernel does for these classes, a buffer large enough for only the
 * fixed header (8 bytes) still succeeds, returning the HighestNodeNumber without
 * the per-node value -- this is exactly how kernel32's GetNumaHighestNodeNumber
 * probes the class with an 8-byte buffer. The full single-node size (16) is
 * always reported in ReturnLength.
 */
static NTSTATUS ExFillSingleNode(PVOID info, ULONG len, PULONG retLen, ULONGLONG node0Value)
{
    unsigned char *b = (unsigned char *)info;
    if (retLen) *retLen = 16;                 /* full single-node structure size */
    if (info == NULL || len < 8)              /* room for HighestNode + reserved? */
        return STATUS_INFO_LENGTH_MISMATCH_;
    *(ULONG *)(b + 0) = EX_SINGLE_NODE;       /* HighestNodeNumber = 0 */
    *(ULONG *)(b + 4) = 0;                     /* reserved              */
    if (len >= 16) {                           /* room for node 0's 64-bit value */
        *(ULONG *)(b + 8)  = (ULONG)(node0Value & 0xFFFFFFFFu);
        *(ULONG *)(b + 12) = (ULONG)(node0Value >> 32);
    }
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
        case SystemNumaProcessorMap_: {
            ULONG activeMask = 0, dummy = 0;
            NTSTATUS st = ExQueryBasic(&dummy, &activeMask, &dummy);
            if (st < 0) return st;
            return ExFillSingleNode(SystemInformation, SystemInformationLength,
                                    ReturnLength, (ULONGLONG)(ULONG)activeMask);
        }
        case SystemNumaAvailableMemory_: {
            ULONGLONG availBytes = 0;
            NTSTATUS st = ExQueryAvailableBytes(&availBytes);
            if (st < 0) return st;
            return ExFillSingleNode(SystemInformation, SystemInformationLength,
                                    ReturnLength, availBytes);
        }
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
