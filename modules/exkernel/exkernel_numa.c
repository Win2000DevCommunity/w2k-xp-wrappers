/*============================================================================
 * exkernel_numa.c -- Windows XP's NUMA topology functions for Windows 2000:
 *                    GetNumaHighestNodeNumber, GetNumaProcessorNode,
 *                    GetNumaNodeProcessorMask, GetNumaAvailableMemoryNode,
 *                    GetNumaProcessorMap and GetNumaAvailableMemory.
 *
 * WHAT WINDOWS XP DOES (kernel32 5.1.2600.5512, read with its symbols): each
 * is a thin layer over ntdll's NtQuerySystemInformation with one of two
 * classes, both a SYSTEM_NUMA_INFORMATION (HighestNodeNumber at +0, one
 * ULONGLONG per node from +8):
 *     SystemNumaProcessorMap     (55)  each node's processors
 *     SystemNumaAvailableMemory  (60)  each node's free memory, in bytes
 *   GetNumaHighestNodeNumber (7C860D49): class 55 into 8 bytes; an answer
 *     shorter than 4 bytes is ERROR_INVALID_PARAMETER; else HighestNodeNumber.
 *   GetNumaProcessorNode (7C860D94): a processor number of 32 or more is
 *     ERROR_INVALID_PARAMETER; class 55 into 0x88 bytes (16 nodes); the first
 *     node, from 0 to HighestNodeNumber, whose mask has the processor's bit --
 *     the bit as a 32-bit value sign-extended to 64 bits (processor 31 thus
 *     also matches bits 32..63) -- else ERROR_INVALID_PARAMETER.
 *   GetNumaNodeProcessorMask (7C860E21) / GetNumaAvailableMemoryNode
 *     (7C860F12): class 55 / 60 into 0x88 bytes; a node above
 *     HighestNodeNumber is ERROR_INVALID_PARAMETER; else the node's value.
 *   GetNumaProcessorMap (7C860E86) / GetNumaAvailableMemory (7C860ECC): the
 *     caller's buffer zeroed, then class 55 / 60 straight into it.
 *   A failing query is the status's Win32 error; success TRUE.
 *
 * WHAT IS WINDOWS 2000'S HERE: its kernel has neither class. ExWrapper's
 * driver answers both as Windows XP's kernel does -- one node, holding every
 * active processor and all free memory, the machine's own -- through ntdll's
 * NtQuerySystemInformation (modules/exntos/exntos_numa.c, reached through
 * the augmented ntdll's routine, tools/sysdll_routines.py,
 * QUERY_SYSTEM_INFORMATION). These functions are Windows XP's code over that
 * ntdll export, the one every program that queries the classes itself
 * reaches too. Without the driver the classes are Windows 2000's own answer
 * (STATUS_INVALID_INFO_CLASS), and the functions fail with its error.
 *============================================================================*/
#include "excore.h"

__declspec(dllimport) VOID WINAPI SetLastError(DWORD dwErrCode);

#define ERROR_INVALID_PARAMETER_      87u
#define EXK_STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007AL)

/* The two classes (Windows XP's SYSTEM_INFORMATION_CLASS). */
#define SYSTEM_NUMA_PROCESSOR_MAP     55
#define SYSTEM_NUMA_AVAILABLE_MEMORY  60

/* SYSTEM_NUMA_INFORMATION as Windows XP's kernel32 reads it: the header and
 * 16 nodes (0x88 bytes, its stack buffer). */
#define NUMA_MAXIMUM_NODES            16
typedef struct _EXK_NUMA_INFORMATION {
    ULONG     HighestNodeNumber;
    ULONG     Reserved;
    ULONGLONG NodeValue[NUMA_MAXIMUM_NODES];   /* processor mask or free bytes, per node */
} EXK_NUMA_INFORMATION;

/* A processor's number must be below this (GetNumaProcessorNode). */
#define NUMA_PROCESSOR_LIMIT          32

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG SystemInformationClass,
                                                        PVOID SystemInformation,
                                                        ULONG SystemInformationLength,
                                                        PULONG ReturnLength);

/* ntdll's NtQuerySystemInformation, as Windows XP's kernel32 calls it; the
   status of a query that cannot even be made otherwise. */
static NTSTATUS QueryNuma(ULONG informationClass, PVOID buffer, ULONG length, PULONG returnLength)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");
    if (query == NULL) return EXK_STATUS_PROCEDURE_NOT_FOUND;
    return query(informationClass, buffer, length, returnLength);
}

BOOL WINAPI ExKernelGetNumaHighestNodeNumber(PULONG HighestNodeNumber)
{
    ULONG header[2];                          /* HighestNodeNumber, Reserved */
    ULONG returnLength = 0;
    NTSTATUS status = QueryNuma(SYSTEM_NUMA_PROCESSOR_MAP, header, sizeof(header), &returnLength);

    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    if (returnLength < sizeof(ULONG)) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    *HighestNodeNumber = header[0];
    return TRUE;
}

BOOL WINAPI ExKernelGetNumaProcessorNode(UCHAR Processor, UCHAR *NodeNumber)
{
    EXK_NUMA_INFORMATION map;
    ULONG returnLength = 0, bitLow, bitHigh;
    UCHAR node = 0;
    NTSTATUS status;

    if (Processor >= NUMA_PROCESSOR_LIMIT) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    status = QueryNuma(SYSTEM_NUMA_PROCESSOR_MAP, &map, sizeof(map), &returnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }

    /* The processor's bit, sign-extended to 64 bits as Windows XP builds it
       (1 << n in EAX, then CDQ into EDX). */
    bitLow = 1u << Processor;
    bitHigh = (bitLow & 0x80000000u) ? 0xFFFFFFFFu : 0;
    do {
        ULONG maskLow = (ULONG)map.NodeValue[node], maskHigh = (ULONG)(map.NodeValue[node] >> 32);
        if ((maskLow & bitLow) | (maskHigh & bitHigh)) {
            *NodeNumber = node;
            return TRUE;
        }
        node++;
    } while ((ULONG)node <= map.HighestNodeNumber && node < NUMA_MAXIMUM_NODES);
    SetLastError(ERROR_INVALID_PARAMETER_);   /* the processor is in no node */
    return FALSE;
}

/* GetNumaNodeProcessorMask / GetNumaAvailableMemoryNode: one node's value of
   class 55 / 60. */
static BOOL QueryNodeValue(ULONG informationClass, UCHAR Node, ULONGLONG *value)
{
    EXK_NUMA_INFORMATION map;
    ULONG returnLength = 0;
    NTSTATUS status = QueryNuma(informationClass, &map, sizeof(map), &returnLength);

    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    if ((ULONG)Node > map.HighestNodeNumber || Node >= NUMA_MAXIMUM_NODES) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    *value = map.NodeValue[Node];
    return TRUE;
}

BOOL WINAPI ExKernelGetNumaNodeProcessorMask(UCHAR Node, ULONGLONG *ProcessorMask)
{
    return QueryNodeValue(SYSTEM_NUMA_PROCESSOR_MAP, Node, ProcessorMask);
}

BOOL WINAPI ExKernelGetNumaAvailableMemoryNode(UCHAR Node, ULONGLONG *AvailableBytes)
{
    return QueryNodeValue(SYSTEM_NUMA_AVAILABLE_MEMORY, Node, AvailableBytes);
}

/* GetNumaProcessorMap / GetNumaAvailableMemory: the caller's buffer zeroed,
   then the class straight into it. */
static BOOL QueryWholeMap(ULONG informationClass, PVOID Buffer, ULONG BufferLength, PULONG ReturnLength)
{
    UCHAR *bytes = (UCHAR *)Buffer;
    ULONG i;
    NTSTATUS status;

    for (i = 0; i < BufferLength; i++) bytes[i] = 0;
    status = QueryNuma(informationClass, Buffer, BufferLength, ReturnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    return TRUE;
}

BOOL WINAPI ExKernelGetNumaProcessorMap(PVOID Buffer, ULONG BufferLength, PULONG ReturnLength)
{
    return QueryWholeMap(SYSTEM_NUMA_PROCESSOR_MAP, Buffer, BufferLength, ReturnLength);
}

BOOL WINAPI ExKernelGetNumaAvailableMemory(PVOID Buffer, ULONG BufferLength, PULONG ReturnLength)
{
    return QueryWholeMap(SYSTEM_NUMA_AVAILABLE_MEMORY, Buffer, BufferLength, ReturnLength);
}
