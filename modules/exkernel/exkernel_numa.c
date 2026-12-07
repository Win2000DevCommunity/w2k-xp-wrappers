/*============================================================================
 * exkernel_numa.c -- NUMA topology query functions for Windows 2000
 *
 * Windows XP added the NUMA (Non-Uniform Memory Access) query API to kernel32.
 * Every one of those functions is a thin wrapper over NtQuerySystemInformation
 * with an XP-only information class (confirmed by RE):
 *     SystemNumaProcessorMap   (0x37) -> node -> processor-affinity map
 *     SystemNumaAvailableMemory(0x3C) -> node -> available-memory map
 * Windows 2000's kernel implements neither class.
 *
 * ExWrapper supplies those classes at the ntdll layer XP implements them in --
 * the ExNtdll NtQuerySystemInformation foundation (exntdll_sysinfo.c), which
 * computes the single-node reality (node 0 owns every processor and all free
 * memory) from data W2K does expose. These kernel32 wrappers are therefore the
 * genuine XP wrappers, reproduced from the RE: each forwards to that foundation
 * and parses the returned SYSTEM_NUMA_INFORMATION exactly as native XP's
 * kernel32 does -- so the whole NUMA surface flows through the one foundation,
 * the faithful XP architecture, rather than computing the answer a second time.
 *
 * On the hardware Windows 2000 runs on the result is a single node, which is
 * exactly what XP's own kernel returns for these classes on a non-NUMA machine;
 * invalid node/processor arguments fail with ERROR_INVALID_PARAMETER just as the
 * native functions do. The logic is independent of locale.
 *============================================================================*/
#include "excore.h"

__declspec(dllimport) VOID    WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR lpModuleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);

#define ERROR_INVALID_PARAMETER_   87u

/* The single node this (non-NUMA) machine presents. */
#define EX_NUMA_SINGLE_NODE        0

/* SYSTEM_NUMA_INFORMATION field offsets (x86): HighestNodeNumber at 0, then the
 * per-node 64-bit values (processor mask or available bytes) packed from +8. */
#define NUMA_HIGHEST_NODE_OFFSET   0
#define NUMA_NODE_VALUES_OFFSET    8

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG SystemInformationClass,
                                                        PVOID SystemInformation,
                                                        ULONG SystemInformationLength,
                                                        PULONG ReturnLength);

/* SystemInformationClass values the NUMA wrappers use. */
#define SystemNumaProcessorMap_      0x37
#define SystemNumaAvailableMemory_   0x3C

/*===========================================================================
  Resolve (and cache) the ExNtdll NtQuerySystemInformation foundation -- the
  shim ntdll whose implementation carries the W2K-absent NUMA classes. (Not
  ExCoreGetNtRoutine, which would return the genuine W2K ntdll that lacks them.)
===========================================================================*/
static PFN_NtQuerySystemInformation ExNumaFoundationQuerySystem(void)
{
    static const WCHAR exNtdllName[] =
        { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
    static PFN_NtQuerySystemInformation cached = NULL;

    if (cached == NULL) {
        HMODULE exNtdll = GetModuleHandleW(exNtdllName);
        if (exNtdll == NULL)
            exNtdll = LoadLibraryW(exNtdllName);
        if (exNtdll != NULL)
            cached = (PFN_NtQuerySystemInformation)
                     GetProcAddress(exNtdll, "NtQuerySystemInformation");
    }
    return cached;
}

/* Read the 64-bit per-node value at node 'node' from a SYSTEM_NUMA_INFORMATION. */
static ULONGLONG ExNumaReadNodeValue(const unsigned char *buf, ULONG node)
{
    const unsigned char *v = buf + NUMA_NODE_VALUES_OFFSET + (SIZE_T)node * 8;
    return (ULONGLONG)(*(ULONG *)v) | ((ULONGLONG)(*(ULONG *)(v + 4)) << 32);
}

/*--------------------------------------------------------------------------
 * GetNumaHighestNodeNumber -- the highest node number present. Probes the
 * SystemNumaProcessorMap class with an 8-byte (header-only) buffer, exactly as
 * native XP's kernel32 does, and returns HighestNodeNumber (0 here).
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelGetNumaHighestNodeNumber(PULONG HighestNodeNumber)
{
    PFN_NtQuerySystemInformation query = ExNumaFoundationQuerySystem();
    ULONG    buf[2];                       /* HighestNodeNumber + reserved */
    ULONG    returnLength = 0;
    NTSTATUS status;

    if (query == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    status = query(SystemNumaProcessorMap_, buf, (ULONG)sizeof(buf), &returnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    if (returnLength > 3) {
        *HighestNodeNumber = buf[NUMA_HIGHEST_NODE_OFFSET];
        return TRUE;
    }
    SetLastError(ERROR_INVALID_PARAMETER_);
    return FALSE;
}

/*--------------------------------------------------------------------------
 * GetNumaNodeProcessorMask -- the processor affinity mask of a node. Node 0
 * owns every processor; any node above HighestNodeNumber is invalid.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelGetNumaNodeProcessorMask(UCHAR Node, ULONGLONG *ProcessorMask)
{
    PFN_NtQuerySystemInformation query = ExNumaFoundationQuerySystem();
    unsigned char buf[0x88];
    ULONG    returnLength = 0;
    NTSTATUS status;

    if (query == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    status = query(SystemNumaProcessorMap_, buf, (ULONG)sizeof(buf), &returnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    if ((ULONG)Node <= *(ULONG *)(buf + NUMA_HIGHEST_NODE_OFFSET)) {
        *ProcessorMask = ExNumaReadNodeValue(buf, (ULONG)Node);
        return TRUE;
    }
    SetLastError(ERROR_INVALID_PARAMETER_);
    return FALSE;
}

/*--------------------------------------------------------------------------
 * GetNumaProcessorNode -- the node a processor belongs to. Scans each node's
 * mask for the processor's bit; a processor index >= 32, or one in no node's
 * mask, is invalid (matching the native behaviour).
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelGetNumaProcessorNode(UCHAR Processor, UCHAR *NodeNumber)
{
    PFN_NtQuerySystemInformation query;
    unsigned char buf[0x88];
    ULONG    returnLength = 0, highest, node, bit;
    NTSTATUS status;

    if (Processor >= 0x20) {               /* native rejects >= 32 up front */
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    query = ExNumaFoundationQuerySystem();
    if (query == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    status = query(SystemNumaProcessorMap_, buf, (ULONG)sizeof(buf), &returnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }

    bit     = 1u << (Processor & 0x1f);
    highest = *(ULONG *)(buf + NUMA_HIGHEST_NODE_OFFSET);
    for (node = 0; node <= highest; node++) {
        if ((ULONG)(ExNumaReadNodeValue(buf, node) & 0xFFFFFFFFu) & bit) {
            *NodeNumber = (UCHAR)node;
            return TRUE;
        }
    }
    SetLastError(ERROR_INVALID_PARAMETER_);
    return FALSE;
}

/*--------------------------------------------------------------------------
 * GetNumaAvailableMemoryNode -- available memory of a node. Node 0 holds all of
 * physical memory; any node above HighestNodeNumber is invalid.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelGetNumaAvailableMemoryNode(UCHAR Node, ULONGLONG *AvailableBytes)
{
    PFN_NtQuerySystemInformation query = ExNumaFoundationQuerySystem();
    unsigned char buf[0x88];
    ULONG    returnLength = 0;
    NTSTATUS status;

    if (query == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    status = query(SystemNumaAvailableMemory_, buf, (ULONG)sizeof(buf), &returnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    if ((ULONG)Node <= *(ULONG *)(buf + NUMA_HIGHEST_NODE_OFFSET)) {
        *AvailableBytes = ExNumaReadNodeValue(buf, (ULONG)Node);
        return TRUE;
    }
    SetLastError(ERROR_INVALID_PARAMETER_);
    return FALSE;
}

/*--------------------------------------------------------------------------
 * GetNumaProcessorMap -- raw per-node processor-affinity map. The caller's
 * buffer is zeroed, then filled by the SystemNumaProcessorMap class, exactly as
 * native XP's kernel32 wrapper does.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelGetNumaProcessorMap(PVOID Buffer, ULONG BufferLength, PULONG ReturnLength)
{
    PFN_NtQuerySystemInformation query = ExNumaFoundationQuerySystem();
    unsigned char *b = (unsigned char *)Buffer;
    ULONG    i;
    NTSTATUS status;

    for (i = 0; i < BufferLength; i++) b[i] = 0;
    if (query == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    status = query(SystemNumaProcessorMap_, Buffer, BufferLength, ReturnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    return TRUE;
}

/*--------------------------------------------------------------------------
 * GetNumaAvailableMemory -- raw per-node available-memory map. As above, via
 * the SystemNumaAvailableMemory class.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelGetNumaAvailableMemory(PVOID Buffer, ULONG BufferLength, PULONG ReturnLength)
{
    PFN_NtQuerySystemInformation query = ExNumaFoundationQuerySystem();
    unsigned char *b = (unsigned char *)Buffer;
    ULONG    i;
    NTSTATUS status;

    for (i = 0; i < BufferLength; i++) b[i] = 0;
    if (query == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    status = query(SystemNumaAvailableMemory_, Buffer, BufferLength, ReturnLength);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    return TRUE;
}
