/*============================================================================
 * exkernel_fiber.c -- Windows XP's fiber conversion: ConvertThreadToFiber,
 *                     ConvertFiberToThread and DeleteFiber, keeping the
 *                     per-thread "this thread was converted" state Windows
 *                     XP keeps.
 *
 * WHO NEEDS IT
 * ------------
 * ConvertFiberToThread is a Windows XP export; Windows 2000's kernel32 has
 * ConvertThreadToFiber, CreateFiber(Ex), SwitchToFiber and DeleteFiber, but
 * not its inverse. Programs import it statically: AnyDesk (9.8.5, its
 * unpacked image's kernel32 imports) stops at start-up with "Unresolved
 * Symbol: ConvertFiberToThread KERNEL32.dll" on Windows 2000.
 *
 * WHAT WINDOWS XP DOES (kernel32 5.1.2600.5512, read with its symbols)
 * --------------------------------------------------------------------
 * The fiber record (0x2E4 bytes, from the process heap) is the same on both
 * systems: FiberData, the thread's ExceptionList, StackBase, StackLimit and
 * DeallocationStack, the CONTEXT SwitchToFiber saves, and a last pointer
 * left NULL. XP adds one piece of thread state, a byte of the TEB
 * (TEB+0xF76, "HasFiberData"; Windows 2000's TEB has the byte too and leaves
 * it 0 -- nothing in Windows 2000's ntoskrnl, ntdll or kernel32 reads or
 * writes it):
 *   ConvertThreadToFiber(Parameter)                         @ 0x7c82ff06
 *     the record allocated and filled as Windows 2000's own does (byte for
 *     byte the same code), NtTib.FiberData pointed at it -- and HasFiberData
 *     set to 1. No check of an earlier conversion.
 *   ConvertFiberToThread()                                  @ 0x7c82fec7
 *     HasFiberData clear: ERROR_INVALID_PARAMETER, FALSE. Otherwise
 *     HasFiberData cleared, NtTib.FiberData taken and set to NULL, the
 *     record (when not NULL) freed to the process heap, TRUE. The fiber the
 *     thread runs at that moment is the one freed -- after SwitchToFiber to
 *     a fiber of CreateFiber, that fiber's record (its stack stays, as on XP).
 *   DeleteFiber(Fiber)                                      @ 0x7c82fe74
 *     another fiber: its stack released (NtFreeVirtualMemory of the record's
 *     DeallocationStack, MEM_RELEASE) and its record freed. The thread's
 *     current fiber: its record freed when HasFiberData is set and the
 *     record is not NULL, then ExitThread(1). (Windows 2000's DeleteFiber
 *     ends the thread without freeing it.)
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The augmented kernel32 repoints ConvertThreadToFiber and DeleteFiber here
 * (their originals at ordinal-only aliases, exkernel_native.c) and forwards
 * ConvertFiberToThread here:
 *   ConvertThreadToFiber calls Windows 2000's own -- the very code XP has --
 *     and sets HasFiberData when it succeeded;
 *   ConvertFiberToThread and DeleteFiber are XP's code above.
 * The state lives where XP keeps it, so a thread's fiber state is the same
 * whichever of these functions a program calls, on either system.
 *============================================================================*/
#include "excore.h"
#include "exkernel_native.h"

/* TEB fields (x86; the same offsets on Windows 2000 and Windows XP). */
#define TEB_SELF_OFFSET                0x18    /* NT_TIB.Self                       */
#define TEB_FIBER_DATA_OFFSET          0x10    /* NT_TIB.FiberData (union: Version) */
#define TEB_PEB_OFFSET                 0x30
#define TEB_HAS_FIBER_DATA_OFFSET      0xF76   /* XP's HasFiberData (a BOOLEAN)     */
#define PEB_PROCESS_HEAP_OFFSET        0x18

/* The fiber record's fields the conversion functions touch (x86). */
#define FIBER_DEALLOCATION_STACK_OFFSET 0x10   /* the stack DeleteFiber releases    */

#define ERROR_INVALID_PARAMETER_       87UL
#define MEM_RELEASE_                   0x8000UL
#define DELETED_FIBER_THREAD_EXIT_CODE 1UL     /* DeleteFiber of the current fiber  */

typedef PVOID (WINAPI *PFN_ConvertThreadToFiber)(PVOID parameter);
typedef VOID  (WINAPI *PFN_DeleteFiber)(PVOID fiber);
/* ntdll's routines (stdcall, as every native routine). */
typedef BOOLEAN  (WINAPI *PFN_RtlFreeHeap)(PVOID heap, ULONG flags, PVOID block);
typedef NTSTATUS (WINAPI *PFN_NtFreeVirtualMemory)(HANDLE process, PVOID *baseAddress, SIZE_T *regionSize,
                                                   ULONG freeType);

__declspec(dllimport) VOID WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) VOID WINAPI ExitThread(DWORD exitCode);

#define CURRENT_PROCESS_HANDLE         ((HANDLE)(LONG_PTR)-1)

static BYTE *CurrentTeb(void)
{
    BYTE *teb;
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(teb));
    return teb;
}

static PVOID ProcessHeap(BYTE *teb)
{
    BYTE *peb = *(BYTE **)(teb + TEB_PEB_OFFSET);
    return *(PVOID *)(peb + PEB_PROCESS_HEAP_OFFSET);
}

/* XP frees fiber records with ntdll's RtlFreeHeap on the process heap, the
   heap and function Windows 2000's ConvertThreadToFiber / CreateFiber
   allocate them with. */
static void FreeFiberRecord(BYTE *teb, PVOID record)
{
    static PFN_RtlFreeHeap freeHeap;
    if (freeHeap == NULL) freeHeap = (PFN_RtlFreeHeap)ExCoreGetNtRoutine("RtlFreeHeap");
    if (freeHeap != NULL) freeHeap(ProcessHeap(teb), 0, record);
}

/*--------------------------------------------------------------------------
 * ConvertThreadToFiber: Windows 2000's own (the code XP has), then XP's
 * HasFiberData.
 *--------------------------------------------------------------------------*/
PVOID WINAPI ExKernelConvertThreadToFiber(PVOID parameter)
{
    PFN_ConvertThreadToFiber original =
        (PFN_ConvertThreadToFiber)ExKernelNativeKernel32Routine(ExNativeConvertThreadToFiber);
    PVOID fiber;

    if (original == NULL) {
        /* A kernel32 that forwards the name here without keeping its
           original: nothing can be converted safely. */
        SetLastError(ERROR_INVALID_PARAMETER_);
        return NULL;
    }
    fiber = original(parameter);                  /* sets the last error itself on failure */
    if (fiber != NULL) CurrentTeb()[TEB_HAS_FIBER_DATA_OFFSET] = 1;
    return fiber;
}

/*--------------------------------------------------------------------------
 * ConvertFiberToThread: Windows XP's.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExKernelConvertFiberToThread(void)
{
    BYTE *teb = CurrentTeb();
    PVOID record;

    if (teb[TEB_HAS_FIBER_DATA_OFFSET] == 0) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    teb[TEB_HAS_FIBER_DATA_OFFSET] = 0;
    record = *(PVOID *)(teb + TEB_FIBER_DATA_OFFSET);
    *(PVOID *)(teb + TEB_FIBER_DATA_OFFSET) = NULL;
    if (record != NULL) FreeFiberRecord(teb, record);
    return TRUE;
}

/*--------------------------------------------------------------------------
 * DeleteFiber: Windows XP's.
 *--------------------------------------------------------------------------*/
VOID WINAPI ExKernelDeleteFiber(PVOID fiber)
{
    static PFN_NtFreeVirtualMemory freeVirtualMemory;
    BYTE *teb = CurrentTeb();
    PVOID currentFiber = *(PVOID *)(teb + TEB_FIBER_DATA_OFFSET);

    if (currentFiber != fiber) {
        /* Another fiber: its stack, then its record. */
        SIZE_T regionSize = 0;
        if (freeVirtualMemory == NULL)
            freeVirtualMemory = (PFN_NtFreeVirtualMemory)ExCoreGetNtRoutine("NtFreeVirtualMemory");
        if (freeVirtualMemory != NULL)
            freeVirtualMemory(CURRENT_PROCESS_HANDLE, (PVOID *)((BYTE *)fiber + FIBER_DEALLOCATION_STACK_OFFSET),
                              &regionSize, MEM_RELEASE_);
        FreeFiberRecord(teb, fiber);
        return;
    }
    /* The thread's own fiber: its record, then the thread. */
    if (teb[TEB_HAS_FIBER_DATA_OFFSET] != 0 && currentFiber != NULL) FreeFiberRecord(teb, currentFiber);
    ExitThread(DELETED_FIBER_THREAD_EXIT_CODE);
}
