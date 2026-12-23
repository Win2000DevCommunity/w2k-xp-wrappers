/*============================================================================
 * exntos_xpmemory.c -- Windows XP's memory-manager routines for MDLs, for
 *                      drivers built for Windows XP: MmProtectMdlSystemAddress
 *                      and MmAdvanceMdl.
 *
 * WHY
 * ---
 * Windows XP gave drivers two operations on the memory descriptor lists
 * (MDLs) they build and map:
 *   MmProtectMdlSystemAddress  changes the protection of an MDL's system-
 *                              space mapping -- typically to map a read-only
 *                              page writable, or to keep a buffer read-only;
 *   MmAdvanceMdl               moves the start of a locked MDL forward by a
 *                              byte count, giving up the pages it no longer
 *                              describes -- what a network filter does after
 *                              consuming the head of a received buffer.
 * Kaspersky Anti-Virus's file system filter (klif) and its hooking driver
 * (klhk) import the first, its TDI filter (kltdf) the second; none of them
 * loads on a kernel without the names.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * MmProtectMdlSystemAddress(Mdl, NewProtect):
 *   * STATUS_NOT_MAPPED_VIEW unless the MDL is mapped to system space
 *     (MDL_MAPPED_TO_SYSTEM_VA);
 *   * NewProtect made into the memory manager's protection code
 *     (MiMakeProtectionMask); STATUS_INVALID_PAGE_PROTECTION for an invalid
 *     one and for the write-copy, guard-page and no-cache-only codes;
 *   * for each page of the mapping (MappedSystemVa, ByteCount): the page's
 *     PTE rewritten -- the frame and the caching bits kept, the valid kernel
 *     bits, writable only for a read-write protection (with the dirty bit),
 *     or, for PAGE_NOACCESS, made invalid: a transition PTE of protection
 *     MM_NOACCESS that still holds the frame (an invalid PTE met there must
 *     already be one, else the system stops with MEMORY_MANAGEMENT 0x1235);
 *     the translation buffer flushed for the pages that were valid;
 *   * the range recorded in MmProtectedPteList (removed again by a
 *     read-write protection), which only the page-fault handler consults;
 *   * STATUS_SUCCESS. The caller must make the mapping read-write again
 *     before unmapping it.
 * MmAdvanceMdl(Mdl, NumberOfBytes):
 *   * STATUS_INVALID_PARAMETER_2 when NumberOfBytes is not less than
 *     ByteCount;
 *   * ByteOffset, StartVa, ByteCount (and MappedSystemVa when mapped)
 *     moved forward by NumberOfBytes;
 *   * for every whole page given up, when the pages are locked
 *     (MDL_PAGES_LOCKED, not MDL_IO_SPACE): its lock released as
 *     MmUnlockPages releases it (the page marked dirty and its paging-file
 *     space released for a write operation, its reference dropped), and the
 *     owning process's locked-page count lowered;
 *   * the remaining frames moved to the front of the frame array; for a
 *     mapped MDL, the count of system PTEs given up recorded after them
 *     (MDL_FREE_EXTRA_PTES), for MmUnmapLockedPages to free with the rest.
 *
 * ON WINDOWS 2000
 * ---------------
 * MmProtectMdlSystemAddress: the same PTE edit, in Windows 2000's page
 * tables -- 4-byte PTEs at 0xC0000000 (the standard kernel) or 8-byte ones
 * at the same address (the PAE kernel, CR4.PAE), the low word of each holding
 * every bit edited here -- followed by a flush of the translation buffers of
 * every processor (KeFlushEntireTb), and the same statuses. Windows 2000's
 * fault handler has no MmProtectedPteList to consult, so that diagnostic
 * record is not kept: a write to a read-only mapping stops the system with
 * ATTEMPTED_WRITE_TO_READONLY_MEMORY, as Windows XP does for every write its
 * list does not cover.
 *
 * MmAdvanceMdl: the same field arithmetic. The pages given up are released
 * by Windows 2000's own MmUnlockPages -- the very per-page work XP's
 * MmAdvanceMdl repeats inline -- through MDLs on the stack that describe
 * exactly those pages (their frames, the original's process, write
 * operation and mapping), sixteen pages at a time. For a mapped MDL that MDL also carries the given-up
 * part of the mapping, so MmUnlockPages unmaps it and frees its system PTEs
 * there and then: Windows 2000's MmUnmapLockedPages frees only the PTEs an
 * MDL describes when it is called (it knows no MDL_FREE_EXTRA_PTES), and the
 * PTEs given up would otherwise never be freed. The remaining mapping is
 * untouched and freed later by the caller's own unmap, as on Windows XP.
 *============================================================================*/
#include "exntos.h"

#define STATUS_NOT_MAPPED_VIEW_VALUE            ((NTSTATUS)0xC0000019L)
#define STATUS_INVALID_PAGE_PROTECTION_VALUE    ((NTSTATUS)0xC0000045L)
#define STATUS_INVALID_PARAMETER_2_VALUE        ((NTSTATUS)0xC00000F0L)

/* The MDL (wdm.h, x86; Windows 2000 and XP alike). */
typedef struct _EXN_MDL {
    struct _EXN_MDL *Next;
    short            Size;
    short            MdlFlags;
    PVOID            Process;
    PVOID            MappedSystemVa;
    PVOID            StartVa;
    ULONG            ByteCount;
    ULONG            ByteOffset;
    /* followed by the frame numbers (PFN_NUMBER, ULONG on x86) */
} EXN_MDL;

#define MDL_MAPPED_TO_SYSTEM_VA         0x0001
#define MDL_PAGES_LOCKED                0x0002
#define MDL_SOURCE_IS_NONPAGED_POOL     0x0004
#define MDL_WRITE_OPERATION             0x0080
#define MDL_IO_SPACE                    0x0800

#define PAGE_SIZE_BYTES                 0x1000UL
#define PAGE_OFFSET_MASK                0x0FFFUL
#define PAGE_SHIFT_BITS                 12
#define RELEASE_CHUNK_PAGES             16      /* pages released per MmUnlockPages call */

static ULONG *FramesOf(EXN_MDL *mdl)
{
    return (ULONG *)(mdl + 1);
}

/* The pages an MDL's buffer spans (ADDRESS_AND_SIZE_TO_SPAN_PAGES). */
static ULONG PagesSpanned(ULONG startVa, ULONG byteOffset, ULONG byteCount)
{
    return (((startVa + byteOffset) & PAGE_OFFSET_MASK) + byteCount + PAGE_OFFSET_MASK) >> PAGE_SHIFT_BITS;
}

__declspec(dllimport) void   __stdcall MmUnlockPages(EXN_MDL *mdl);
__declspec(dllimport) void   __stdcall KeBugCheckEx(ULONG bugCheckCode, ULONG_PTR parameter1, ULONG_PTR parameter2,
                                                   ULONG_PTR parameter3, ULONG_PTR parameter4);
__declspec(dllimport) void   __stdcall KeFlushEntireTb(BOOLEAN invalid, BOOLEAN allProcessors);

/*----------------------------------------------------------------------------
 * Protections: Windows' PAGE_* values and the memory manager's codes
 * (MiMakeProtectionMask).
 *--------------------------------------------------------------------------*/
#define PAGE_NOACCESS_VALUE             0x01
#define PAGE_READONLY_VALUE             0x02
#define PAGE_READWRITE_VALUE            0x04
#define PAGE_WRITECOPY_VALUE            0x08
#define PAGE_EXECUTE_VALUE              0x10
#define PAGE_EXECUTE_READ_VALUE         0x20
#define PAGE_EXECUTE_READWRITE_VALUE    0x40
#define PAGE_EXECUTE_WRITECOPY_VALUE    0x80
#define PAGE_GUARD_VALUE                0x100
#define PAGE_NOCACHE_VALUE              0x200

#define MM_READONLY                     1
#define MM_EXECUTE                      2
#define MM_EXECUTE_READ                 3
#define MM_READWRITE                    4
#define MM_WRITECOPY                    5
#define MM_EXECUTE_READWRITE            6
#define MM_EXECUTE_WRITECOPY            7
#define MM_NOCACHE                      0x08
#define MM_GUARD_PAGE                   0x10
#define MM_NOACCESS                     0x18
#define MM_INVALID_PROTECTION           0xFFFFFFFFUL

/* Windows XP's MiMakeProtectionMask for the protections a driver passes. */
static ULONG MakeProtectionCode(ULONG newProtect)
{
    ULONG baseCode, modifiers = newProtect & ~0xFFUL;
    switch (newProtect & 0xFF) {
    case PAGE_NOACCESS_VALUE:          baseCode = MM_NOACCESS; break;
    case PAGE_READONLY_VALUE:          baseCode = MM_READONLY; break;
    case PAGE_READWRITE_VALUE:         baseCode = MM_READWRITE; break;
    case PAGE_WRITECOPY_VALUE:         baseCode = MM_WRITECOPY; break;
    case PAGE_EXECUTE_VALUE:           baseCode = MM_EXECUTE; break;
    case PAGE_EXECUTE_READ_VALUE:      baseCode = MM_EXECUTE_READ; break;
    case PAGE_EXECUTE_READWRITE_VALUE: baseCode = MM_EXECUTE_READWRITE; break;
    case PAGE_EXECUTE_WRITECOPY_VALUE: baseCode = MM_EXECUTE_WRITECOPY; break;
    default:                           return MM_INVALID_PROTECTION;
    }
    if (modifiers & ~(PAGE_GUARD_VALUE | PAGE_NOCACHE_VALUE)) return MM_INVALID_PROTECTION;
    if (modifiers != 0 && baseCode == MM_NOACCESS) return MM_INVALID_PROTECTION;
    if (modifiers & PAGE_GUARD_VALUE) baseCode |= MM_GUARD_PAGE;
    if (modifiers & PAGE_NOCACHE_VALUE) baseCode |= MM_NOCACHE;
    if ((modifiers & PAGE_GUARD_VALUE) && (modifiers & PAGE_NOCACHE_VALUE)) return MM_INVALID_PROTECTION;
    return baseCode;
}

/*----------------------------------------------------------------------------
 * The page tables (x86): the PTE of a virtual address, and the bits edited.
 *--------------------------------------------------------------------------*/
#define PTE_BASE_ADDRESS                0xC0000000UL
#define CR4_PAE                         0x00000020UL
#define PTE_VALID                       0x001UL
#define PTE_WRITE                       0x002UL
#define PTE_OWNER                       0x004UL
#define PTE_CACHE_BITS                  0x018UL      /* write-through, cache-disable */
#define PTE_ACCESSED                    0x020UL
#define PTE_DIRTY                       0x040UL
#define PTE_GLOBAL                      0x100UL
#define PTE_FRAME_MASK                  0xFFFFF000UL
/* An invalid PTE that keeps its frame: transition, protection MM_NOACCESS
   (Protection is bits 5..9), the caching bits kept two places lower. */
#define PTE_TRANSITION                  0x800UL
#define PTE_PROTECTION_SHIFT            5
#define PTE_PROTECTION_MASK             (0x1FUL << PTE_PROTECTION_SHIFT)
#define PTE_INVALID_CACHE_SHIFT         2

static ULONG ReadCr4Register(void)
{
    ULONG value;
    __asm__ __volatile__("movl %%cr4, %0" : "=r"(value));
    return value;
}

/* The low word of the PTE that maps `virtualAddress` (the PAE kernel's PTEs
   are 8 bytes; every bit edited here is in their low word). */
static volatile ULONG *PteOf(ULONG virtualAddress, BOOLEAN pae)
{
    if (pae) return (volatile ULONG *)(PTE_BASE_ADDRESS + (virtualAddress >> PAGE_SHIFT_BITS) * 8);
    return (volatile ULONG *)(PTE_BASE_ADDRESS + (virtualAddress >> PAGE_SHIFT_BITS) * 4);
}

/* The valid kernel bits the memory manager gives its system mappings, as a
   valid kernel PTE has them (KUSER_SHARED_DATA's kernel mapping). */
static ULONG ValidKernelPteBits(BOOLEAN pae)
{
    return *PteOf(0xFFDF0000UL, pae) & (PTE_VALID | PTE_ACCESSED | PTE_GLOBAL);
}

/*============================================================================
 * The exports.
 *==========================================================================*/

NTSTATUS __stdcall ExnMmProtectMdlSystemAddress(EXN_MDL *mdl, ULONG newProtect)
{
    BOOLEAN pae = (ReadCr4Register() & CR4_PAE) != 0;
    ULONG protection, virtualAddress, pages, page, validBits;
    BOOLEAN anyWasValid = FALSE;

    if ((mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA) == 0) return STATUS_NOT_MAPPED_VIEW_VALUE;
    protection = MakeProtectionCode(newProtect);
    if (protection == MM_INVALID_PROTECTION || protection == MM_GUARD_PAGE || protection == MM_NOCACHE ||
        protection == MM_WRITECOPY || protection == MM_EXECUTE_WRITECOPY)
        return STATUS_INVALID_PAGE_PROTECTION_VALUE;

    virtualAddress = (ULONG)(ULONG_PTR)mdl->MappedSystemVa;
    pages = ((virtualAddress & PAGE_OFFSET_MASK) + mdl->ByteCount + PAGE_OFFSET_MASK) >> PAGE_SHIFT_BITS;
    virtualAddress &= ~PAGE_OFFSET_MASK;
    validBits = ValidKernelPteBits(pae);

    for (page = 0; page < pages; page++, virtualAddress += PAGE_SIZE_BYTES) {
        volatile ULONG *pte = PteOf(virtualAddress, pae);
        ULONG oldPte = *pte, cacheBits, newPte;
        if (oldPte & PTE_VALID) {
            cacheBits = oldPte & PTE_CACHE_BITS;
            anyWasValid = TRUE;
        } else {
            /* Only a no-access PTE of this routine's making may be met here. */
            if ((oldPte & PTE_TRANSITION) == 0 ||
                (oldPte & PTE_PROTECTION_MASK) != ((ULONG)MM_NOACCESS << PTE_PROTECTION_SHIFT))
                KeBugCheckEx(0x1A /* MEMORY_MANAGEMENT */, 0x1235, (ULONG_PTR)mdl, (ULONG_PTR)pte, oldPte);
            cacheBits = (oldPte << PTE_INVALID_CACHE_SHIFT) & PTE_CACHE_BITS;
        }
        if (protection == MM_NOACCESS) {
            newPte = (oldPte & PTE_FRAME_MASK) | PTE_TRANSITION |
                     ((ULONG)MM_NOACCESS << PTE_PROTECTION_SHIFT) | (cacheBits >> PTE_INVALID_CACHE_SHIFT);
        } else {
            newPte = (oldPte & PTE_FRAME_MASK) | validBits | cacheBits;
            if ((protection & 7) == MM_READWRITE || (protection & 7) == MM_EXECUTE_READWRITE) newPte |= PTE_WRITE;
            if (protection & MM_READWRITE) newPte |= PTE_DIRTY;
        }
        *pte = newPte;
    }
    if (anyWasValid) KeFlushEntireTb(TRUE, TRUE);
    return STATUS_SUCCESS;
}

NTSTATUS __stdcall ExnMmAdvanceMdl(EXN_MDL *mdl, ULONG numberOfBytes)
{
    ULONG originalStart = (ULONG)(ULONG_PTR)mdl->StartVa;
    ULONG originalOffset = mdl->ByteOffset;
    ULONG originalCount = mdl->ByteCount;
    ULONG originalMapped = (ULONG)(ULONG_PTR)mdl->MappedSystemVa;
    ULONG originalPages = PagesSpanned(originalStart, originalOffset, originalCount);
    ULONG bytesLeft = numberOfBytes, pagesGivenUp = 0, index;
    ULONG *frames = FramesOf(mdl);
    short flags = mdl->MdlFlags;

    if (numberOfBytes >= mdl->ByteCount) return STATUS_INVALID_PARAMETER_2_VALUE;

    /* The fields, as Windows XP moves them: first to the end of a partly
       used first page, then by whole pages and the rest. */
    if (mdl->ByteOffset != 0) {
        ULONG restOfFirstPage = PAGE_SIZE_BYTES - mdl->ByteOffset;
        if (bytesLeft < restOfFirstPage) {
            mdl->ByteCount -= bytesLeft;
            mdl->ByteOffset += bytesLeft;
            if (flags & MDL_MAPPED_TO_SYSTEM_VA)
                mdl->MappedSystemVa = (PVOID)((UCHAR *)mdl->MappedSystemVa + bytesLeft);
            return STATUS_SUCCESS;                  /* still within the first page */
        }
        mdl->ByteOffset = 0;
        bytesLeft -= restOfFirstPage;
        mdl->StartVa = (PVOID)((UCHAR *)mdl->StartVa + PAGE_SIZE_BYTES);
        mdl->ByteCount -= restOfFirstPage;
        if (flags & MDL_MAPPED_TO_SYSTEM_VA)
            mdl->MappedSystemVa = (PVOID)((UCHAR *)mdl->MappedSystemVa + restOfFirstPage);
        pagesGivenUp = 1;
    }
    if (bytesLeft != 0) {
        mdl->ByteCount -= bytesLeft;
        mdl->StartVa = (PVOID)((UCHAR *)mdl->StartVa + (bytesLeft & ~PAGE_OFFSET_MASK));
        pagesGivenUp += bytesLeft >> PAGE_SHIFT_BITS;
        mdl->ByteOffset = bytesLeft & PAGE_OFFSET_MASK;
        if (flags & MDL_MAPPED_TO_SYSTEM_VA)
            mdl->MappedSystemVa = (PVOID)((UCHAR *)mdl->MappedSystemVa + bytesLeft);
    }
    if (pagesGivenUp == 0) return STATUS_SUCCESS;

    /* The pages given up: their locks (and their part of the mapping)
       released by Windows 2000's own MmUnlockPages, through an MDL on this
       stack that describes exactly them -- a few pages at a time, so that no
       allocation can fail here. */
    if ((flags & MDL_PAGES_LOCKED) && !(flags & MDL_IO_SPACE)) {
        ULONG first;
        for (first = 0; first < pagesGivenUp; first += RELEASE_CHUNK_PAGES) {
            struct {
                EXN_MDL Header;
                ULONG   Frames[RELEASE_CHUNK_PAGES];
            } givenUp;
            ULONG count = pagesGivenUp - first < RELEASE_CHUNK_PAGES ? pagesGivenUp - first : RELEASE_CHUNK_PAGES;
            givenUp.Header.Next = NULL;
            givenUp.Header.Size = (short)(sizeof(EXN_MDL) + count * sizeof(ULONG));
            givenUp.Header.MdlFlags = (short)(MDL_PAGES_LOCKED | (flags & MDL_WRITE_OPERATION));
            givenUp.Header.Process = mdl->Process;
            givenUp.Header.StartVa = (PVOID)((originalStart & ~PAGE_OFFSET_MASK) + (first << PAGE_SHIFT_BITS));
            givenUp.Header.ByteOffset = 0;
            givenUp.Header.ByteCount = count << PAGE_SHIFT_BITS;
            givenUp.Header.MappedSystemVa = NULL;
            if (flags & MDL_MAPPED_TO_SYSTEM_VA) {
                givenUp.Header.MappedSystemVa =
                    (PVOID)((originalMapped & ~PAGE_OFFSET_MASK) + (first << PAGE_SHIFT_BITS));
                givenUp.Header.MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
            }
            for (index = 0; index < count; index++) givenUp.Frames[index] = frames[first + index];
            MmUnlockPages(&givenUp.Header);
        }
    }

    /* The remaining frames to the front, as Windows XP moves them (up to the
       original page count, stopping at an end marker). */
    for (index = pagesGivenUp; index < originalPages && frames[index] != 0xFFFFFFFFUL; index++)
        frames[index - pagesGivenUp] = frames[index];
    return STATUS_SUCCESS;
}
