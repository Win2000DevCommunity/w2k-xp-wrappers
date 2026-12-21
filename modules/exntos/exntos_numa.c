/*============================================================================
 * exntos_numa.c -- Windows XP's NUMA classes of NtQuerySystemInformation:
 *                  SystemNumaProcessorMap (55) and SystemNumaAvailableMemory
 *                  (60), answered through \Device\ExNtos as Windows XP's
 *                  kernel answers them (DEFERRED_LOWLEVEL.md, A18).
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols):
 * NtQuerySystemInformation (004A4C36), for a caller in user mode, probes the
 * buffer for writing at a 4-byte alignment and ReturnLength (when given),
 * sets *ReturnLength to 0, and hands both classes to a helper with the
 * buffer, its length and a local length, then copies the local length into
 * *ReturnLength -- the whole of it inside the service's exception handler (a
 * buffer that faults: the exception's code). The helpers,
 * ExpQueryNumaProcessorMap (0056F3A8) and ExpQueryNumaAvailableMemory
 * (0056F419), fill a SYSTEM_NUMA_INFORMATION:
 *     +0  ULONG      HighestNodeNumber
 *     +4  ULONG      Reserved                (not written)
 *     +8  ULONGLONG  ActiveProcessorsAffinityMask[] / AvailableMemory[],
 *                    one per node
 * as follows:
 *   * a length below 4: STATUS_INFO_LENGTH_MISMATCH (the local length 0);
 *   * HighestNodeNumber = KeNumberNodes - 1;
 *   * the nodes that fit, at most KeNumberNodes: (length - 8) / 8 of them,
 *     counted unsigned -- when the length is at least 8 and one fits, each
 *     node's value and the local length 8 + 8 x nodes; otherwise the local
 *     length 4 (HighestNodeNumber alone);
 *   * STATUS_SUCCESS.
 * A node's value is the processors it holds (KeNodeBlock[n]->ProcessorMask;
 * the one node of a machine without NUMA holds every active processor, which
 * the uniprocessor kernel writes as the constant 1) or the memory free in it
 * (MmAvailablePages << PAGE_SHIFT, the one node holding all of it).
 *
 * WHAT WINDOWS 2000 DOES: its kernel has no node structures and neither class
 * (STATUS_INVALID_INFO_CLASS). It runs only on machines it treats as one
 * node: KeNumberNodes is 1 for Windows XP on the same machines, and that one
 * node's processors and free memory are Windows 2000's own -- its active
 * processors (KeQueryActiveProcessors) and its free pages (the AvailablePages
 * of its own SystemPerformanceInformation, MmAvailablePages).
 *
 * The ntdll routine (tools/sysdll_routines.py, QUERY_SYSTEM_INFORMATION)
 * sends both classes here; Windows XP's kernel32 NUMA functions
 * (GetNumaHighestNodeNumber, GetNumaNodeProcessorMask, GetNumaProcessorNode,
 * GetNumaAvailableMemoryNode, GetNumaProcessorMap, GetNumaAvailableMemory;
 * ExKernel's exkernel_numa.c) are built on them, as on Windows XP.
 *============================================================================*/
#include "exntos.h"

#define SYSTEM_PERFORMANCE_INFORMATION_CLASS   2
#define PERFORMANCE_INFORMATION_BYTES          0x138   /* Windows 2000's SYSTEM_PERFORMANCE_INFORMATION */
#define PERFORMANCE_AVAILABLE_PAGES            0x2C    /* ULONG AvailablePages                          */
#define NUMA_NODE_COUNT                        1       /* KeNumberNodes on the machines Windows 2000 runs on */
#define NUMA_HEADER_BYTES                      8       /* HighestNodeNumber and Reserved                */
#define NUMA_NODE_VALUE_BYTES                  8       /* one ULONGLONG per node                         */
#define NUMA_HIGHEST_NODE_ONLY_BYTES           4       /* the answer when no node's value fits          */
#define EXN_PAGE_SHIFT                         12

/* The one node's value: its processors, or its free memory in bytes. */
static NTSTATUS NodeValue(ULONG informationClass, ULONGLONG *value)
{
    if (informationClass == SYSTEM_NUMA_PROCESSOR_MAP_CLASS) {
        *value = (ULONGLONG)KeQueryActiveProcessors();
        return STATUS_SUCCESS;
    } else {
        UCHAR performance[PERFORMANCE_INFORMATION_BYTES];
        ULONG used = 0;
        NTSTATUS status = ZwQuerySystemInformation(SYSTEM_PERFORMANCE_INFORMATION_CLASS, performance,
                                                   sizeof(performance), &used);
        if (!NT_SUCCESS(status)) return status;
        *value = (ULONGLONG)*(ULONG *)(performance + PERFORMANCE_AVAILABLE_PAGES) << EXN_PAGE_SHIFT;
        return STATUS_SUCCESS;
    }
}

NTSTATUS ExnQueryNumaInformation(const EXNTOS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller)
{
    UCHAR *answer = (UCHAR *)request->SystemInformation;
    ULONG length = request->SystemInformationLength, answerLength = 0, nodesThatFit;
    ULONGLONG nodeValue = 0;
    NTSTATUS status;

    /* The node's value, taken before anything of the caller's is touched. */
    status = NodeValue(request->SystemInformationClass, &nodeValue);
    if (!NT_SUCCESS(status)) return STATUS_INVALID_INFO_CLASS;   /* Windows 2000's own answer */

    __try {
        if (caller->RequestorMode != KERNEL_MODE) {
            ProbeForWrite(answer, length, sizeof(ULONG));
            if (request->ReturnLength != NULL) ProbeForWrite(request->ReturnLength, sizeof(ULONG), sizeof(UCHAR));
        }
        if (request->ReturnLength != NULL) *request->ReturnLength = 0;

        if (length < NUMA_HIGHEST_NODE_ONLY_BYTES) {
            status = STATUS_INFO_LENGTH_MISMATCH;
        } else {
            *(ULONG *)answer = NUMA_NODE_COUNT - 1;              /* HighestNodeNumber */
            nodesThatFit = (length - NUMA_HEADER_BYTES) / NUMA_NODE_VALUE_BYTES;   /* unsigned, as XP counts */
            if (nodesThatFit > NUMA_NODE_COUNT) nodesThatFit = NUMA_NODE_COUNT;
            if (length >= NUMA_HEADER_BYTES && nodesThatFit != 0) {
                *(ULONG *)(answer + NUMA_HEADER_BYTES) = (ULONG)nodeValue;
                *(ULONG *)(answer + NUMA_HEADER_BYTES + 4) = (ULONG)(nodeValue >> 32);
                answerLength = NUMA_HEADER_BYTES + NUMA_NODE_VALUE_BYTES * nodesThatFit;
            } else {
                answerLength = NUMA_HIGHEST_NODE_ONLY_BYTES;
            }
            status = STATUS_SUCCESS;
        }
        if (request->ReturnLength != NULL) *request->ReturnLength = answerLength;
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    return status;
}
