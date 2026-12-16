/*============================================================================
 * exntdll_stacktrace.c -- RtlCaptureStackBackTrace and RtlWalkFrameChain as
 * Windows XP's ntdll gives them: the return addresses on the calling thread's
 * stack, found through the frame-pointer chain, never reading outside the
 * thread's own stack.
 *
 * WHO NEEDS IT
 * ------------
 * kernel32's RtlCaptureStackBackTrace (what CaptureStackBackTrace is) is a
 * Windows XP export; ExWrapper's kernel32 forwards it here. Chromium-based
 * browsers call it all the time (base::debug::StackTrace, the allocator's
 * and the task runners' traces): Supermium 150 died on Windows 2000 within
 * seconds, in the first trace it took -- an access violation reading
 * 0xBAADF011 here, in the frame walk ExWrapper had, which followed the frame
 * chain wherever it led. ntdll's own RtlCaptureStackBackTrace and
 * RtlWalkFrameChain (Windows 2000 has both) are repointed here too
 * (tools/augment_sysrepl_office.py): Windows 2000's RtlCaptureStackBackTrace
 * writes the hash through BackTraceHash without testing it for NULL, and
 * every caller that passes NULL -- most do -- faults there.
 *
 * WHAT WINDOWS XP DOES (ntdll 5.1.2600.5512 with its symbols)
 * -----------------------------------------------------------
 *   USHORT RtlCaptureStackBackTrace(FramesToSkip, FramesToCapture, BackTrace,
 *                                   BackTraceHash)          @ 0x7c95ea69
 *     Its own frame is one more to skip. If FramesToSkip + 1 +
 *     FramesToCapture is 64 or more, 0. It walks that many frames with
 *     RtlWalkFrameChain into a 64-entry buffer on its stack; if no more than
 *     the frames to skip were found, 0. Otherwise it copies the frames after
 *     the skipped ones, up to FramesToCapture, adds them up as the hash,
 *     stores the hash only when BackTraceHash is not NULL, clears its buffer
 *     and returns the number copied. (Its "fuzzy" walk, for frames without a
 *     frame pointer, runs only when the global RtlpFuzzyStackTracesEnabled is
 *     set -- nothing in ntdll sets it -- so it is not part of the contract.)
 *
 *   ULONG RtlWalkFrameChain(Callers, Count, Flags)         @ 0x7c95e7f2
 *     From its own frame pointer: the stack's start is that frame, its end
 *     the thread's StackBase (RtlpCaptureStackLimits: TEB->NtTib.StackBase).
 *     While fewer than Count were found and the frame lies below the end with
 *     at least 8 bytes (saved frame pointer, return address) before it:
 *       - the next frame is invalid if it is not above this one or not below
 *         the end;
 *       - a return address inside the stack ends the walk;
 *       - a return address outside every loaded module's range ends the walk
 *         (RtlpStkIsPointerInDllRange);
 *       - otherwise the address is stored -- also when the next frame is
 *         invalid, after which the walk ends.
 *     It returns the number stored; an exception while walking (its __try)
 *     makes it 0.
 *
 *   RtlpStkIsPointerInDllRange(Address)                     @ 0x7c95e7c4
 *     One bit per megabyte of the low 2 GB (index (Address >> 20) & 0x7FF) in
 *     RtlpStkDllRanges, which the loader sets for every module it maps
 *     (RtlpStkMarkDllRange, from LdrpInitializeProcess, LdrpLoadDll and
 *     LdrpLoadImportModule: DllBase rounded down to a megabyte, to DllBase +
 *     SizeOfImage rounded up) and never clears.
 *
 * HOW IT IS DONE HERE
 * -------------------
 * The two functions are XP's, step for step. Windows 2000's loader keeps no
 * such ranges, so the megabytes are marked from the loader's own module list
 * -- PEB->Ldr's load-order list, the entries XP's loader marks -- when an
 * address is not found among those already marked: every module loaded since
 * the last look is then marked, exactly as XP's loader would have marked it
 * when it loaded it. The look takes the loader lock only if it is free
 * (RtlTryEnterCriticalSection): a thread that takes a stack trace may hold a
 * lock the loader's owner is waiting for, and must not wait for the loader in
 * turn. When the lock is busy, the megabyte the address names (XP's index:
 * the low 2 GB, so an address past 2 GB names the megabyte 2 GB below it) is
 * looked up in the memory map instead (NtQueryVirtualMemory, region by
 * region): every image mapping found in that megabyte -- one the address lies
 * in, or one that merely touches the megabyte, before or past the address --
 * marks that image's megabytes, all of the image, as the loader marked them
 * when it mapped it. The answer is then XP's for every address. The marks are
 * bytes, set to 1 and never cleared, so that threads marking at once cannot
 * undo each other's marks.
 *
 * Two departures remain, both about modules XP's loader saw and this code
 * cannot: a module loaded and unloaded again between two looks (XP's mark
 * stays after FreeLibrary; this code never saw the module), and, while the
 * loader lock is busy, an image mapped by other means than the loader
 * (NtMapViewOfSection of an image section), which XP's loader never marked
 * and the memory map shows like any other. A return address into either is
 * not a frame a running thread can return to.
 *
 * Every read of the walk lies between this function's own frame and the
 * thread's StackBase -- stack the thread has already used, so committed
 * memory -- which is why the walk needs no exception handler to be safe
 * (ExWrapper's modules are built without a C runtime, which on Windows 2000
 * is where __try's handler lives). XP's handler exists for a frame chain on a
 * stack the TEB does not describe; here the walk does not start unless its
 * own frame lies within the thread's stack (StackLimit to StackBase), and
 * returns 0 then, as XP's handler would on the fault such a walk risks.
 *============================================================================*/
#include "excore.h"

/* XP's limits: a 64-entry buffer; at most 2 GB of address space, a bit (here
   a byte) per megabyte. */
#define STACK_TRACE_BUFFER_ENTRIES        64
#define MEGABYTE_SHIFT                    20
#define MEGABYTE_MASK                     0xFFF00000UL
#define MEGABYTE_REGION_COUNT             2048          /* 2 GB / 1 MB */
#define MEGABYTE_REGION_INDEX_MASK        0x7FFU
#define FRAME_RECORD_BYTES                8             /* saved frame pointer + return address */
#define MAXIMUM_MODULES_WALKED            4096          /* far more than a process loads */
#define MAXIMUM_IMAGE_REGIONS             256           /* far more than an image's sections */
#define MAXIMUM_MEGABYTE_REGIONS          256           /* a megabyte's pages: a region is a page or more */

/* TEB and PEB fields (x86, the same on Windows 2000 and XP). */
#define TEB_STACK_BASE_OFFSET             0x04          /* NtTib.StackBase  */
#define TEB_STACK_LIMIT_OFFSET            0x08          /* NtTib.StackLimit */
#define TEB_PEB_OFFSET                    0x30
#define PEB_LDR_OFFSET                    0x0C          /* PEB_LDR_DATA *   */
#define PEB_LOADER_LOCK_OFFSET            0xA0          /* RTL_CRITICAL_SECTION * */
#define LDR_DATA_IN_LOAD_ORDER_LIST       0x0C          /* LIST_ENTRY       */
#define LDR_ENTRY_DLL_BASE                0x18
#define LDR_ENTRY_SIZE_OF_IMAGE           0x20

/* NtQueryVirtualMemory's MemoryBasicInformation. */
#define MEMORY_BASIC_INFORMATION_CLASS    0
#define MEMORY_TYPE_IMAGE                 0x01000000UL  /* MEM_IMAGE */
#define CURRENT_PROCESS_HANDLE            ((HANDLE)(LONG_PTR)-1)

typedef struct _EXNT_LIST_ENTRY {
    struct _EXNT_LIST_ENTRY *Flink;
    struct _EXNT_LIST_ENTRY *Blink;
} EXNT_LIST_ENTRY;

typedef struct {
    PVOID     BaseAddress;
    PVOID     AllocationBase;
    ULONG     AllocationProtect;
    ULONG_PTR RegionSize;
    ULONG     State;
    ULONG     Protect;
    ULONG     Type;
} EXNT_MEMORY_BASIC_INFORMATION;

typedef BOOLEAN  (WINAPI *EXNT_PFN_RtlTryEnterCriticalSection)(PVOID section);
typedef VOID     (WINAPI *EXNT_PFN_RtlLeaveCriticalSection)(PVOID section);
typedef NTSTATUS (WINAPI *EXNT_PFN_NtQueryVirtualMemory)(HANDLE process, PVOID address, ULONG informationClass,
                                                        PVOID information, ULONG_PTR length,
                                                        ULONG_PTR *returnLength);

/* One byte per megabyte, 1 once a module has been seen there (XP's
   RtlpStkDllRanges). */
static volatile UCHAR g_moduleMegabytes[MEGABYTE_REGION_COUNT];

/* The load-order list's last entry at the last look: a module loaded since
   is appended after it (the loader inserts at the tail). */
static EXNT_LIST_ENTRY *volatile g_lastSeenModuleListTail;

/* Windows 2000's own routines, found once without entering the loader
   (ExCoreGetNtRoutine reads ntdll's export directory directly). Two threads
   finding them at once store the same addresses. */
static EXNT_PFN_RtlTryEnterCriticalSection g_tryEnterCriticalSection;
static EXNT_PFN_RtlLeaveCriticalSection    g_leaveCriticalSection;
static EXNT_PFN_NtQueryVirtualMemory       g_queryVirtualMemory;

static BOOL FindNtRoutines(void)
{
    if (g_tryEnterCriticalSection == NULL || g_leaveCriticalSection == NULL || g_queryVirtualMemory == NULL) {
        g_queryVirtualMemory = (EXNT_PFN_NtQueryVirtualMemory)ExCoreGetNtRoutine("NtQueryVirtualMemory");
        g_leaveCriticalSection = (EXNT_PFN_RtlLeaveCriticalSection)ExCoreGetNtRoutine("RtlLeaveCriticalSection");
        g_tryEnterCriticalSection =
            (EXNT_PFN_RtlTryEnterCriticalSection)ExCoreGetNtRoutine("RtlTryEnterCriticalSection");
    }
    return g_tryEnterCriticalSection != NULL && g_leaveCriticalSection != NULL && g_queryVirtualMemory != NULL;
}

static ULONG_PTR ReadThreadBlock(ULONG offset)
{
    ULONG_PTR value;
    __asm__ volatile ("movl %%fs:(%1), %0" : "=r"(value) : "r"(offset));
    return value;
}

/* XP's RtlpStkMarkDllRange: every megabyte the module touches. */
static void MarkModuleMegabytes(ULONG_PTR moduleBase, ULONG_PTR moduleBytes)
{
    ULONG_PTR region = moduleBase & MEGABYTE_MASK;
    ULONG_PTR regionsEnd = (moduleBase + moduleBytes + (~MEGABYTE_MASK)) & MEGABYTE_MASK;
    for (; region < regionsEnd; region += ((ULONG_PTR)1 << MEGABYTE_SHIFT))
        g_moduleMegabytes[(region >> MEGABYTE_SHIFT) & MEGABYTE_REGION_INDEX_MASK] = 1;
}

/* Marks the modules loaded since the last look, if the loader lock is free.
   FALSE when it is not (nothing looked at). */
static BOOL MarkLoadedModules(void)
{
    const UCHAR *processBlock = (const UCHAR *)ReadThreadBlock(TEB_PEB_OFFSET);
    PVOID loaderLock = *(PVOID const *)(processBlock + PEB_LOADER_LOCK_OFFSET);
    const UCHAR *loaderData = *(const UCHAR *const *)(processBlock + PEB_LDR_OFFSET);
    EXNT_LIST_ENTRY *listHead, *entry;
    ULONG walked = 0;

    if (loaderData == NULL || loaderLock == NULL || !g_tryEnterCriticalSection(loaderLock))
        return FALSE;
    listHead = (EXNT_LIST_ENTRY *)(loaderData + LDR_DATA_IN_LOAD_ORDER_LIST);
    if (listHead->Blink != g_lastSeenModuleListTail) {
        for (entry = listHead->Flink; entry != listHead && walked < MAXIMUM_MODULES_WALKED;
             entry = entry->Flink, walked++) {
            const UCHAR *module = (const UCHAR *)entry;            /* InLoadOrderLinks is the first member */
            MarkModuleMegabytes(*(ULONG_PTR const *)(module + LDR_ENTRY_DLL_BASE),
                                *(ULONG const *)(module + LDR_ENTRY_SIZE_OF_IMAGE));
        }
        g_lastSeenModuleListTail = listHead->Blink;
    }
    g_leaveCriticalSection(loaderLock);
    return TRUE;
}

/* Marks the whole image one of whose regions the memory map has just shown:
   every region from the image's allocation base on that shares that base,
   as the loader marked the module when it mapped it. Returns the address
   just past the image's last region. */
static ULONG_PTR MarkWholeImage(const EXNT_MEMORY_BASIC_INFORMATION *imageRegion)
{
    EXNT_MEMORY_BASIC_INFORMATION region;
    ULONG_PTR imageBase = (ULONG_PTR)imageRegion->AllocationBase;
    ULONG_PTR imageEnd = (ULONG_PTR)imageRegion->BaseAddress + imageRegion->RegionSize;
    ULONG regionsWalked = 0;

    while (regionsWalked++ < MAXIMUM_IMAGE_REGIONS &&
           g_queryVirtualMemory(CURRENT_PROCESS_HANDLE, (PVOID)imageEnd, MEMORY_BASIC_INFORMATION_CLASS,
                                &region, sizeof(region), NULL) >= 0 &&
           (ULONG_PTR)region.AllocationBase == imageBase && region.RegionSize != 0)
        imageEnd = (ULONG_PTR)region.BaseAddress + region.RegionSize;
    MarkModuleMegabytes(imageBase, imageEnd - imageBase);
    return imageEnd;
}

/* For the loader lock busy on another thread: does a module's image touch
   the megabyte XP's index names? (The index keeps 11 bits, so it always
   names a megabyte of the low 2 GB: an address past 2 GB names the one 2 GB
   below it, as on XP.) XP's loader marked every megabyte an image touches
   when it mapped the module, and the memory map shows the same thing: the
   megabyte's regions, read one after the other with NtQueryVirtualMemory
   (the map only, never the memory), include an image mapping exactly when a
   mapped image touches the megabyte -- whether the address itself lies in the
   image, in the megabyte past its end, or in the megabyte before its start.
   Every image found there is marked whole. */
static BOOL MarkImagesInMegabyte(ULONG regionIndex)
{
    EXNT_MEMORY_BASIC_INFORMATION region;
    ULONG_PTR megabyteStart = (ULONG_PTR)regionIndex << MEGABYTE_SHIFT;
    ULONG_PTR megabyteEnd = megabyteStart + ((ULONG_PTR)1 << MEGABYTE_SHIFT);
    ULONG_PTR queriedAddress = megabyteStart;
    ULONG regionsWalked = 0;

    while (queriedAddress < megabyteEnd && regionsWalked++ < MAXIMUM_MEGABYTE_REGIONS) {
        ULONG_PTR regionEnd;

        /* Past the highest user address (the last megabyte of 2 GB holds the
           system's no-access pages) the query fails: nothing more to find. */
        if (g_queryVirtualMemory(CURRENT_PROCESS_HANDLE, (PVOID)queriedAddress, MEMORY_BASIC_INFORMATION_CLASS,
                                 &region, sizeof(region), NULL) < 0 || region.RegionSize == 0)
            break;
        regionEnd = (ULONG_PTR)region.BaseAddress + region.RegionSize;
        if (region.Type == MEMORY_TYPE_IMAGE)
            regionEnd = MarkWholeImage(&region);
        if (regionEnd <= queriedAddress)                    /* a map that does not move on */
            break;
        queriedAddress = regionEnd;
    }
    return g_moduleMegabytes[regionIndex] != 0;
}

/* XP's RtlpStkIsPointerInDllRange, with the marks made as described above. */
static BOOL IsAddressInModuleMegabytes(ULONG_PTR address)
{
    ULONG regionIndex = (ULONG)(address >> MEGABYTE_SHIFT) & MEGABYTE_REGION_INDEX_MASK;

    if (g_moduleMegabytes[regionIndex])
        return TRUE;
    if (!FindNtRoutines())
        return FALSE;
    if (MarkLoadedModules())
        return g_moduleMegabytes[regionIndex] != 0;
    return MarkImagesInMegabyte(regionIndex);
}

/*----------------------------------------------------------------------------
 * RtlWalkFrameChain (Windows XP's, @ 0x7c95e7f2). Flags is the kernel's
 * request to walk a user-mode stack from kernel mode; in user mode the walk
 * is of this thread's stack whatever it says (Windows XP's user-mode ntdll
 * takes no limits then and walks against an uninitialised end).
 *--------------------------------------------------------------------------*/
__attribute__((noinline)) ULONG WINAPI ExNtdllRtlWalkFrameChain(PVOID *Callers, ULONG Count, ULONG Flags)
{
    ULONG_PTR framePointer = (ULONG_PTR)__builtin_frame_address(0);     /* this function's frame */
    ULONG_PTR stackStart = framePointer;
    ULONG_PTR stackEnd = ReadThreadBlock(TEB_STACK_BASE_OFFSET);
    ULONG_PTR stackLimit = ReadThreadBlock(TEB_STACK_LIMIT_OFFSET);
    ULONG found = 0;
    BOOL nextFrameInvalid = FALSE;
    (void)Flags;

    /* A frame outside the stack the TEB describes: the walk could leave the
       stack (XP's exception handler would then make the answer 0). */
    if (framePointer < stackLimit || framePointer >= stackEnd)
        return 0;

    while (found < Count && framePointer < stackEnd && stackEnd - framePointer >= FRAME_RECORD_BYTES) {
        ULONG_PTR nextFramePointer = ((ULONG_PTR const *)framePointer)[0];
        ULONG_PTR returnAddress = ((ULONG_PTR const *)framePointer)[1];

        if (nextFramePointer <= framePointer || nextFramePointer >= stackEnd)
            nextFrameInvalid = TRUE;
        if (stackStart < returnAddress && returnAddress < stackEnd)
            break;                                  /* a "return address" on the stack */
        if (!IsAddressInModuleMegabytes(returnAddress))
            break;                                  /* not code of a loaded module */
        Callers[found++] = (PVOID)returnAddress;
        if (nextFrameInvalid)
            break;
        framePointer = nextFramePointer;
    }
    return found;
}

/*----------------------------------------------------------------------------
 * RtlCaptureStackBackTrace (Windows XP's, @ 0x7c95ea69).
 *--------------------------------------------------------------------------*/
WORD WINAPI ExNtdllRtlCaptureStackBackTrace(ULONG FramesToSkip, ULONG FramesToCapture, PVOID *BackTrace,
                                            PULONG BackTraceHash)
{
    PVOID trace[STACK_TRACE_BUFFER_ENTRIES];
    volatile PVOID *traceToClear = trace;
    /* This function keeps a frame of its own (asking for its address makes
       the compiler build one): the walk goes from RtlWalkFrameChain's frame
       through this one to the caller's, and this frame is the one skipped. */
    volatile ULONG_PTR ownFrame = (ULONG_PTR)__builtin_frame_address(0);
    ULONG framesToSkip = FramesToSkip + 1;          /* this function's own frame */
    ULONG framesToWalk = FramesToCapture + framesToSkip;
    ULONG framesFound, copied = 0, hash = 0, index;

    (void)ownFrame;
    if (framesToWalk >= STACK_TRACE_BUFFER_ENTRIES)
        return 0;
    framesFound = ExNtdllRtlWalkFrameChain(trace, framesToWalk, 0);
    if (framesFound <= framesToSkip)
        return 0;
    for (index = framesToSkip; copied < FramesToCapture && index < framesFound; index++) {
        BackTrace[copied++] = trace[index];
        hash += (ULONG)(ULONG_PTR)trace[index];
    }
    if (BackTraceHash != NULL)
        *BackTraceHash = hash;
    for (index = 0; index < STACK_TRACE_BUFFER_ENTRIES; index++)
        traceToClear[index] = NULL;                 /* as XP clears its buffer */
    return (WORD)copied;
}
