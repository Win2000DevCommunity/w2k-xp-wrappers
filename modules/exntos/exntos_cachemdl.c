/*============================================================================
 * exntos_cachemdl.c -- Windows XP's CcMdlWriteAbort for drivers built for
 *                      Windows XP.
 *
 * WHY
 * ---
 * A file system or a network file server that writes through the cache
 * manager's MDLs asks for the cache pages with CcPrepareMdlWrite, fills them
 * (by DMA, from the network), and hands them back with CcMdlWriteComplete,
 * which marks the range dirty for the lazy writer. Windows XP added the way
 * back for a write that failed half-way: CcMdlWriteAbort gives the pages
 * back WITHOUT marking anything dirty. Drivers built for Windows XP import it
 * from ntoskrnl.exe.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 *   SharedCacheMap = FileObject->SectionObjectPointer->SharedCacheMap;
 *   locked = the first MDL has MDL_PAGES_LOCKED;
 *   every MDL of the chain: MmUnlockPages when locked, IoFreeMdl;
 *   when locked, under the cache manager's master lock (the queued spin
 *   lock LockQueueMasterLock; raising to DISPATCH_LEVEL on a uniprocessor
 *   kernel):
 *       SharedCacheMap->OpenCount -= 1;   (CcPrepareMdlWrite counted it)
 *       when it reaches 0, the map has no write queued (WRITE_QUEUED) and
 *       no dirty pages: the map moves to the tail of CcDirtySharedCacheMapList
 *       -- where the lazy writer finds maps to close -- LazyWriter.OtherWork
 *       is set, and a lazy-write scan is scheduled unless one is active
 *       (CcScheduleLazyWriteScan).
 * That second half is exactly the end of CcMdlWriteComplete's own worker
 * (CcMdlWriteComplete2), without the dirtying in between.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same code, with Windows 2000's cache manager: the end of its
 * CcMdlWriteComplete2 (which the exported CcMdlWriteComplete calls last) is
 * the code above, instruction for instruction --
 *       (master lock taken: mov cl, 2 / call [KfRaiseIrql] on a
 *        uniprocessor kernel; push 5 / pop ecx / call
 *        [KeAcquireQueuedSpinLock] on a multiprocessor one)
 *       dec  dword ptr [esi+4]            OpenCount
 *       ...  test byte ptr [esi+68h], 20h  Flags & WRITE_QUEUED
 *       ...  cmp  [esi+70h], edi           DirtyPages
 *       ...  [esi+60h] / [esi+64h]         SharedCacheMapLinks
 *       mov  ecx, [CcDirtySharedCacheMapList.SharedCacheMapLinks.Blink]
 *       mov  dword ptr [eax], CcDirtySharedCacheMapList.SharedCacheMapLinks
 *       ...  cmp byte ptr [LazyWriter.ScanActive], 0
 *       ...  mov byte ptr [LazyWriter.OtherWork], 1
 *       ...  call CcScheduleLazyWriteScan
 * -- in Update Rollup 1's four kernels and the SP4 kernel. The list, the two
 * flags, the scan routine and the master lock's kind are read out of that
 * code when the driver starts; the shared cache map's field offsets are the
 * ones it uses (and that the match requires). When the code is not found in
 * that shape the export is withheld.
 *============================================================================*/
#include "exntos.h"

/* FILE_OBJECT / SECTION_OBJECT_POINTERS / MDL (x86, Windows 2000 and XP). */
#define FILE_OBJECT_SECTION_OBJECT_POINTER  0x14
#define SECTION_POINTERS_SHARED_CACHE_MAP   0x04
#define MDL_NEXT                            0x00
#define MDL_FLAGS                           0x06    /* CSHORT MdlFlags */
#define MDL_PAGES_LOCKED                    0x0002

/* Windows 2000's SHARED_CACHE_MAP, as CcMdlWriteComplete2 uses it. */
#define SHARED_CACHE_MAP_OPEN_COUNT         0x04
#define SHARED_CACHE_MAP_LINKS              0x60    /* LIST_ENTRY SharedCacheMapLinks */
#define SHARED_CACHE_MAP_FLAGS              0x68
#define SHARED_CACHE_MAP_DIRTY_PAGES        0x70
#define SHARED_CACHE_MAP_WRITE_QUEUED       0x20

typedef struct _EXN_CACHE_MANAGER {
    LIST_ENTRY    *DirtySharedCacheMapLinks;    /* CcDirtySharedCacheMapList.SharedCacheMapLinks */
    volatile UCHAR *LazyWriterScanActive;       /* LazyWriter.ScanActive                         */
    volatile UCHAR *LazyWriterOtherWork;        /* LazyWriter.OtherWork                          */
    void (__stdcall *ScheduleLazyWriteScan)(void);
    UCHAR          MasterLockQueue;             /* the queued lock's number, multiprocessor only */
    BOOLEAN        Multiprocessor;
} EXN_CACHE_MANAGER;

static EXN_CACHE_MANAGER g_cache;
static BOOLEAN           g_cacheKnown;

/* The HAL's queued spin locks (multiprocessor kernels' master lock). */
typedef KIRQL (__fastcall *KE_ACQUIRE_QUEUED_SPIN_LOCK)(ULONG number);
typedef void  (__fastcall *KE_RELEASE_QUEUED_SPIN_LOCK)(ULONG number, KIRQL oldIrql);
static KE_ACQUIRE_QUEUED_SPIN_LOCK g_acquireQueuedSpinLock;
static KE_RELEASE_QUEUED_SPIN_LOCK g_releaseQueuedSpinLock;

__declspec(dllimport) void __stdcall IoFreeMdl(PVOID mdl);
__declspec(dllimport) void __stdcall MmUnlockPages(PVOID memoryDescriptorList);

/*----------------------------------------------------------------------------
 * Reading CcMdlWriteComplete2's end (see ON WINDOWS 2000). `?` bytes of the
 * pattern are taken from the code (addresses, a branch's distance).
 *--------------------------------------------------------------------------*/
static const UCHAR kTailPattern[] = {
    0xFF, 0x4E, 0x04,                   /* dec  dword ptr [esi+4]              */
    0x33, 0xFF,                         /* xor  edi, edi                       */
    0x39, 0x7E, 0x04,                   /* cmp  [esi+4], edi                   */
    0x8A, 0xD8,                         /* mov  bl, al                         */
    0x75, 0x44,                         /* jne  done                           */
    0xF6, 0x46, 0x68, 0x20,             /* test byte ptr [esi+68h], 20h        */
    0x75, 0x3E,                         /* jne  done                           */
    0x39, 0x7E, 0x70,                   /* cmp  [esi+70h], edi                 */
    0x75, 0x39,                         /* jne  done                           */
    0x8B, 0x56, 0x64,                   /* mov  edx, [esi+64h]                 */
    0x8B, 0x4E, 0x60,                   /* mov  ecx, [esi+60h]                 */
    0x8D, 0x46, 0x60,                   /* lea  eax, [esi+60h]                 */
    0x89, 0x0A,                         /* mov  [edx], ecx                     */
    0x89, 0x51, 0x04,                   /* mov  [ecx+4], edx                   */
    0x8B, 0x0D                          /* mov  ecx, [list.Blink]  (address follows) */
};
#define TAIL_LIST_BLINK_ADDRESS     (sizeof(kTailPattern))          /* imm32 */
#define TAIL_STORE_FLINK            (TAIL_LIST_BLINK_ADDRESS + 4)   /* C7 00 <list>          */
#define TAIL_STORE_BLINK            (TAIL_STORE_FLINK + 6)          /* 89 4E 64 / 89 01      */
#define TAIL_SCAN_ACTIVE_TEST       (TAIL_STORE_BLINK + 5)          /* 80 3D <scan> 00       */
#define TAIL_LIST_BLINK_STORE       (TAIL_SCAN_ACTIVE_TEST + 7)     /* A3 <list.Blink>       */
#define TAIL_OTHER_WORK_STORE       (TAIL_LIST_BLINK_STORE + 5)     /* C6 05 <other> 01      */
#define TAIL_SCHEDULE_BRANCH        (TAIL_OTHER_WORK_STORE + 7)     /* 75 05 E8 <rel32>      */
#define TAIL_BYTES                  (TAIL_SCHEDULE_BRANCH + 7)

static BOOLEAN BytesMatch(const UCHAR *code, const UCHAR *pattern, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++)
        if (code[index] != pattern[index]) return FALSE;
    return TRUE;
}

static BOOLEAN ImportSlotNames(const UCHAR *slotAddressField, PVOID routine)
{
    PVOID *slot = *(PVOID *const *)slotAddressField;
    return routine != NULL && MmIsAddressValid(slot) && *slot == routine;
}

/* `tail` points at kTailPattern's first byte; `lockCode` is what precedes
   it (the master lock's acquisition). */
static BOOLEAN ReadTail(const UCHAR *tail, PVOID raiseIrql, PVOID acquireQueued)
{
    ULONG listBlinkAddress, listAddress;
    const UCHAR *scheduleCall;

    /* The master lock: uniprocessor (mov cl, 2 / call [KfRaiseIrql]) or
       multiprocessor (push n / pop ecx / call [KeAcquireQueuedSpinLock]). */
    if (tail[-8] == 0xB1 && tail[-7] == 0x02 && tail[-6] == 0xFF && tail[-5] == 0x15 &&
        ImportSlotNames(tail - 4, raiseIrql)) {
        g_cache.Multiprocessor = FALSE;
    } else if (tail[-9] == 0x6A && tail[-7] == 0x59 && tail[-6] == 0xFF && tail[-5] == 0x15 &&
               ImportSlotNames(tail - 4, acquireQueued)) {
        g_cache.Multiprocessor = TRUE;
        g_cache.MasterLockQueue = tail[-8];
    } else {
        return FALSE;
    }

    listBlinkAddress = *(const ULONG *)(tail + TAIL_LIST_BLINK_ADDRESS);
    if (tail[TAIL_STORE_FLINK] != 0xC7 || tail[TAIL_STORE_FLINK + 1] != 0x00) return FALSE;
    listAddress = *(const ULONG *)(tail + TAIL_STORE_FLINK + 2);
    if (listBlinkAddress != listAddress + 4) return FALSE;
    if (!BytesMatch(tail + TAIL_STORE_BLINK, (const UCHAR *)"\x89\x4E\x64\x89\x01", 5)) return FALSE;
    if (tail[TAIL_SCAN_ACTIVE_TEST] != 0x80 || tail[TAIL_SCAN_ACTIVE_TEST + 1] != 0x3D ||
        tail[TAIL_SCAN_ACTIVE_TEST + 6] != 0x00)
        return FALSE;
    if (tail[TAIL_LIST_BLINK_STORE] != 0xA3 || *(const ULONG *)(tail + TAIL_LIST_BLINK_STORE + 1) != listBlinkAddress)
        return FALSE;
    if (tail[TAIL_OTHER_WORK_STORE] != 0xC6 || tail[TAIL_OTHER_WORK_STORE + 1] != 0x05 ||
        tail[TAIL_OTHER_WORK_STORE + 6] != 0x01)
        return FALSE;
    if (tail[TAIL_SCHEDULE_BRANCH] != 0x75 || tail[TAIL_SCHEDULE_BRANCH + 2] != 0xE8) return FALSE;
    scheduleCall = tail + TAIL_SCHEDULE_BRANCH + 2;

    g_cache.DirtySharedCacheMapLinks = (LIST_ENTRY *)listAddress;
    g_cache.LazyWriterScanActive = (volatile UCHAR *)*(const ULONG *)(tail + TAIL_SCAN_ACTIVE_TEST + 2);
    g_cache.LazyWriterOtherWork = (volatile UCHAR *)*(const ULONG *)(tail + TAIL_OTHER_WORK_STORE + 2);
    g_cache.ScheduleLazyWriteScan = (void (__stdcall *)(void))(scheduleCall + 5 + *(const LONG *)(scheduleCall + 1));
    /* The two flags lie next to each other in LAZY_WRITER (ScanActive,
       OtherWork), the scan routine in the kernel's code. */
    return g_cache.LazyWriterOtherWork == g_cache.LazyWriterScanActive + 1 &&
           MmIsAddressValid(g_cache.DirtySharedCacheMapLinks) && MmIsAddressValid((PVOID)g_cache.LazyWriterOtherWork) &&
           MmIsAddressValid((PVOID)g_cache.ScheduleLazyWriteScan);
}

#define COMPLETE_SCAN_BYTES     0x60    /* CcMdlWriteComplete: to its last call    */
#define WORKER_SCAN_BYTES       0x140   /* CcMdlWriteComplete2: to the tail        */
void ExnStartCacheMdlAbort(void)
{
    UNICODE_STRING name;
    const UCHAR *complete, *worker = NULL;
    PVOID raiseIrql, acquireQueued;
    ULONG offset;

    RtlInitUnicodeString(&name, L"CcMdlWriteComplete");
    complete = (const UCHAR *)MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"KfRaiseIrql");
    raiseIrql = MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"KeAcquireQueuedSpinLock");
    acquireQueued = MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"KeReleaseQueuedSpinLock");
    g_releaseQueuedSpinLock = (KE_RELEASE_QUEUED_SPIN_LOCK)MmGetSystemRoutineAddress(&name);
    g_acquireQueuedSpinLock = (KE_ACQUIRE_QUEUED_SPIN_LOCK)acquireQueued;
    if (complete == NULL) return;

    /* CcMdlWriteComplete ends by calling its worker: the last direct call
       before its ret 0Ch. */
    for (offset = 0; offset + 5 <= COMPLETE_SCAN_BYTES; offset++) {
        if (complete[offset] == 0xE8) worker = complete + offset + 5 + *(const LONG *)(complete + offset + 1);
        if (complete[offset] == 0xC2 && complete[offset + 1] == 0x0C && complete[offset + 2] == 0x00) break;
    }
    if (worker == NULL || !MmIsAddressValid((PVOID)worker)) return;

    for (offset = 9; offset + TAIL_BYTES <= WORKER_SCAN_BYTES; offset++) {
        if (BytesMatch(worker + offset, kTailPattern, sizeof(kTailPattern))) {
            g_cacheKnown = ReadTail(worker + offset, raiseIrql, acquireQueued) &&
                           (!g_cache.Multiprocessor || g_releaseQueuedSpinLock != NULL);
            return;
        }
    }
}

BOOLEAN ExnCacheMdlAbortAvailable(void)
{
    return g_cacheKnown;
}

/*----------------------------------------------------------------------------
 * The export.
 *--------------------------------------------------------------------------*/
void __stdcall ExnCcMdlWriteAbort(PVOID fileObject, PVOID mdlChain)
{
    UCHAR *sectionPointers = *(UCHAR **)((UCHAR *)fileObject + FILE_OBJECT_SECTION_OBJECT_POINTER);
    UCHAR *sharedCacheMap = *(UCHAR **)(sectionPointers + SECTION_POINTERS_SHARED_CACHE_MAP);
    BOOLEAN locked = (*(USHORT *)((UCHAR *)mdlChain + MDL_FLAGS) & MDL_PAGES_LOCKED) != 0;
    PVOID mdl = mdlChain;
    KIRQL oldIrql;

    do {
        PVOID next = *(PVOID *)((UCHAR *)mdl + MDL_NEXT);
        if (locked) MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        mdl = next;
    } while (mdl != NULL);

    if (!locked) return;
    if (g_cache.Multiprocessor) oldIrql = g_acquireQueuedSpinLock(g_cache.MasterLockQueue);
    else oldIrql = KfRaiseIrql(DISPATCH_LEVEL);

    *(volatile LONG *)(sharedCacheMap + SHARED_CACHE_MAP_OPEN_COUNT) -= 1;
    if (*(volatile LONG *)(sharedCacheMap + SHARED_CACHE_MAP_OPEN_COUNT) == 0 &&
        (*(UCHAR *)(sharedCacheMap + SHARED_CACHE_MAP_FLAGS) & SHARED_CACHE_MAP_WRITE_QUEUED) == 0 &&
        *(ULONG *)(sharedCacheMap + SHARED_CACHE_MAP_DIRTY_PAGES) == 0) {
        LIST_ENTRY *links = (LIST_ENTRY *)(sharedCacheMap + SHARED_CACHE_MAP_LINKS);
        LIST_ENTRY *head = g_cache.DirtySharedCacheMapLinks;
        /* RemoveEntryList, then InsertTailList on the dirty list. */
        links->Blink->Flink = links->Flink;
        links->Flink->Blink = links->Blink;
        links->Flink = head;
        links->Blink = head->Blink;
        head->Blink->Flink = links;
        head->Blink = links;
        *g_cache.LazyWriterOtherWork = TRUE;
        if (!*g_cache.LazyWriterScanActive) g_cache.ScheduleLazyWriteScan();
    }

    if (g_cache.Multiprocessor) g_releaseQueuedSpinLock(g_cache.MasterLockQueue, oldIrql);
    else KfLowerIrql(oldIrql);
}
