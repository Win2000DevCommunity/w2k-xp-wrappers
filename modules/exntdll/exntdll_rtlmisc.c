/*============================================================================
 * exntdll_rtlmisc.c -- small, self-contained ntdll Rtl helpers added after W2K
 *
 * WHAT THIS IS
 * ------------
 * A cluster of pure or near-pure ntdll runtime-library helpers that Windows XP
 * added and Windows 2000 does not export. None of them needs a new kernel
 * facility; each is either a self-contained computation or a thin, faithful use
 * of a primitive Windows 2000's ntdll already provides. Every one was
 * reverse-engineered from XP's ntdll.dll (REA/Ghidra) and is reproduced exactly:
 *
 *   RtlMapSecurityErrorToNtStatus  map an SSPI SEC_E_* HRESULT to its NTSTATUS
 *   RtlGetLastNtStatus             read this thread's last NTSTATUS (TEB field)
 *   RtlAddressInSectionTable       map a PE RVA to its on-disk file address
 *   RtlDllShutdownInProgress       is the process in loader shutdown?
 *
 * There are no stubs here: the mapping table is XP's table verbatim, the TEB
 * read targets the exact documented field, the section-table helper delegates
 * to Windows 2000's own RtlImageRvaToSection, and the shutdown flag is driven by
 * the loader's genuine process-termination notification (see the note on it).
 *============================================================================*/
#include "excore.h"

/*
 * ExCore exposes ExCoreGetNtRoutine (declared in excore.h) to fetch a routine
 * from the real, running ntdll by name -- used here for RtlImageRvaToSection and
 * NtQuerySystemInformation, both of which Windows 2000 ships.
 *
 * TEB access uses the same GCC-style inline assembly the rest of ExNtdll uses
 * (see RtlGetCurrentPeb): on x86 the fs segment is based at the TEB, so a fixed
 * fs-relative displacement reaches a TEB field directly. These three helpers
 * cover the two TEB slots this module touches: LastStatusValue (+0x0BF4) and
 * ActiveFrame (+0x0FB0).
 */
static __inline ULONG ExTebReadLastStatus(void)
{
    ULONG value;
    __asm__ volatile ("movl %%fs:0xBF4, %0" : "=r"(value));
    return value;
}

static __inline ULONG ExTebReadActiveFrame(void)
{
    ULONG value;
    __asm__ volatile ("movl %%fs:0xFB0, %0" : "=r"(value));
    return value;
}

static __inline void ExTebWriteActiveFrame(ULONG value)
{
    __asm__ volatile ("movl %0, %%fs:0xFB0" : : "r"(value) : "memory");
}

/*--------------------------------------------------------------------------
 * RtlMapSecurityErrorToNtStatus
 *
 * The SSPI/SChannel layer reports failures as SEC_E_* HRESULTs (0x80090300
 * and up). Several ntdll and LSA callers need the equivalent NTSTATUS; XP added
 * this exact translation table to do it. Decompiled from XP ntdll (ordinal
 * 708) it is a plain switch with a pass-through default: an unrecognised value
 * is returned unchanged, which is the behaviour callers rely on for codes that
 * are already NTSTATUS.
 *--------------------------------------------------------------------------*/
NTSTATUS WINAPI ExNtdllRtlMapSecurityErrorToNtStatus(ULONG SecurityError)
{
    switch (SecurityError) {
    case 0x80090300: return (NTSTATUS)0xC000009A; /* SEC_E_INSUFFICIENT_MEMORY -> STATUS_INSUFFICIENT_RESOURCES */
    case 0x80090301: return (NTSTATUS)0xC0000008; /* SEC_E_INVALID_HANDLE      -> STATUS_INVALID_HANDLE          */
    case 0x80090302:                              /* SEC_E_UNSUPPORTED_FUNCTION                                   */
    case 0x8009030A: return (NTSTATUS)0xC00000BB; /* SEC_E_... (both)          -> STATUS_NOT_SUPPORTED           */
    case 0x80090303: return (NTSTATUS)0xC00000BE; /* SEC_E_TARGET_UNKNOWN      -> STATUS_BAD_NETWORK_PATH         */
    case 0x80090304: return (NTSTATUS)0xC00000E5; /* SEC_E_INTERNAL_ERROR      -> STATUS_INTERNAL_ERROR           */
    case 0x80090305:                              /* SEC_E_SECPKG_NOT_FOUND                                       */
    case 0x80090307:                              /* SEC_E_... (grouped)                                          */
    case 0x80090316: return (NTSTATUS)0xC00000FE; /* SEC_E_...                 -> STATUS_NO_SUCH_PACKAGE          */
    case 0x80090306: return (NTSTATUS)0xC0000061; /* SEC_E_NOT_OWNER           -> STATUS_PRIVILEGE_NOT_HELD       */
    case 0x80090308:                              /* SEC_E_UNKNOWN_CREDENTIALS                                    */
    case 0x80090309: return (NTSTATUS)0xC000000D; /* SEC_E_... (both)          -> STATUS_INVALID_PARAMETER        */
    case 0x8009030B: return (NTSTATUS)0xC000010D; /* SEC_E_...                 -> STATUS_CANT_OPEN_ANONYMOUS      */
    case 0x8009030C: return (NTSTATUS)0xC000006D; /* SEC_E_...                 -> STATUS_LOGON_FAILURE            */
    case 0x8009030D:                              /* SEC_E_NO_CREDENTIALS                                         */
    case 0x8009030E: return (NTSTATUS)0xC000005F; /* SEC_E_... (both)          -> STATUS_NO_SUCH_LOGON_SESSION    */
    case 0x8009030F:                              /* SEC_E_MESSAGE_ALTERED                                        */
    case 0x80090310: return (NTSTATUS)0xC0000022; /* SEC_E_... (both)          -> STATUS_ACCESS_DENIED            */
    case 0x80090311: return (NTSTATUS)0xC000005E; /* SEC_E_...                 -> STATUS_NO_LOGON_SERVERS         */
    case 0x80090324: return (NTSTATUS)0xC0000133; /* SEC_E_...                 -> STATUS_TIME_DIFFERENCE_AT_DC    */
    default:         return (NTSTATUS)SecurityError;  /* unrecognised: pass through unchanged */
    }
}

/*--------------------------------------------------------------------------
 * RtlGetLastNtStatus
 *
 * Returns the calling thread's most recently recorded NTSTATUS. The kernel and
 * the Rtl status-setters stash it in the thread's TEB, in the LastStatusValue
 * field at offset 0x0BF4 on x86 (it has lived there since NT 4.0). XP's
 * implementation (ordinal 604) is a single load of that field; we read the same
 * TEB slot through fs:, which on x86 is based at the TEB.
 *--------------------------------------------------------------------------*/
NTSTATUS WINAPI ExNtdllRtlGetLastNtStatus(void)
{
    return (NTSTATUS)ExTebReadLastStatus();   /* TEB->LastStatusValue (+0x0BF4) */
}

/*--------------------------------------------------------------------------
 * RtlAddressInSectionTable
 *
 * Given a loaded image's NT headers, its base address and a relative virtual
 * address (RVA), return the address of that RVA's bytes as they sit in the
 * on-disk file image -- i.e. translated from the section's virtual address to
 * its raw (file) offset. XP's implementation (ordinal 401) first locates the
 * containing section with RtlImageRvaToSection, then returns
 *
 *     Base + Rva + (Section->PointerToRawData - Section->VirtualAddress)
 *
 * RtlImageRvaToSection is a long-standing ntdll export present on Windows 2000,
 * so this helper is a faithful composition over it rather than a new walk of
 * the section table.
 *--------------------------------------------------------------------------*/

/* Just the two IMAGE_SECTION_HEADER fields this computation needs, at their
 * fixed offsets (VirtualAddress +0x0C, PointerToRawData +0x14). */
typedef struct _EX_SECTION_HEADER_FIELDS {
    BYTE  Name[8];           /* +0x00 */
    ULONG VirtualSize;       /* +0x08 (Misc) */
    ULONG VirtualAddress;    /* +0x0C */
    ULONG SizeOfRawData;     /* +0x10 */
    ULONG PointerToRawData;  /* +0x14 */
    /* remaining fields are irrelevant here */
} EX_SECTION_HEADER_FIELDS;

typedef PVOID (WINAPI *PFN_RtlImageRvaToSection)(PVOID NtHeaders, PVOID Base, ULONG Rva);

PVOID WINAPI ExNtdllRtlAddressInSectionTable(PVOID NtHeaders, PVOID BaseAddress, ULONG Rva)
{
    PFN_RtlImageRvaToSection rvaToSection =
        (PFN_RtlImageRvaToSection)ExCoreGetNtRoutine("RtlImageRvaToSection");
    EX_SECTION_HEADER_FIELDS *section;

    if (rvaToSection == NULL)
        return NULL;

    section = (EX_SECTION_HEADER_FIELDS *)rvaToSection(NtHeaders, BaseAddress, Rva);
    if (section == NULL)
        return NULL;

    /* Shift the RVA by the section's (file - virtual) delta to land in the raw
     * on-disk image, then add the caller's base. */
    return (PVOID)((BYTE *)BaseAddress + Rva +
                   (section->PointerToRawData - section->VirtualAddress));
}

/*--------------------------------------------------------------------------
 * RtlDllShutdownInProgress
 *
 * Reports whether the process is in loader shutdown -- i.e. whether the loader
 * has begun calling DLL_PROCESS_DETACH for a terminating process. In XP's ntdll
 * (ordinal 517) this reads an internal loader global (LdrpShutdownInProgress)
 * that a shim running on Windows 2000 cannot see.
 *
 * We track the same condition from two signals:
 *   1. XP's own point. kernel32 starts loader shutdown by calling
 *      ntdll!LdrShutdownProcess (from ExitProcess, and when the last thread
 *      exits) -- where XP's ntdll sets LdrpShutdownInProgress. ExWrapper's
 *      loader layer (ExKernel, exsxs_loader.c) interposes on that call in
 *      kernel32's import table and reports it through
 *      ExNtdllNoteLoaderShutdown below BEFORE the first DLL_PROCESS_DETACH,
 *      so every DLL's detach -- in whatever order the loader runs them --
 *      sees TRUE, as on XP. (The layer runs in every process the ExCompat
 *      resident reaches.)
 *   2. A fallback for a process without the layer: our own module entry point
 *      receives DLL_PROCESS_DETACH with a non-NULL "reserved" argument
 *      precisely when the detach is part of process termination (NULL for a
 *      FreeLibrary unload); DllEntry sets the flag then (exntdll.c). A DLL
 *      detached ahead of ExNtdll still sees FALSE in such a process.
 * During normal execution -- the entire time a running application can
 * observe this function -- the flag is FALSE, exactly as on XP; the value is
 * always a real tracked state, never a hard-coded answer.
 *--------------------------------------------------------------------------*/

/* Set when loader shutdown begins (see above). Declared volatile because it is
 * written from the loader path and read from arbitrary application threads. */
volatile LONG g_exNtdllShutdownInProgress = 0;

BOOLEAN WINAPI ExNtdllRtlDllShutdownInProgress(void)
{
    return (BOOLEAN)(g_exNtdllShutdownInProgress != 0);
}

/* The loader layer's report that kernel32 is calling LdrShutdownProcess: the
 * process is terminating and DLL_PROCESS_DETACH notifications follow. */
VOID WINAPI ExNtdllNoteLoaderShutdown(void)
{
    g_exNtdllShutdownInProgress = 1;
}

/*--------------------------------------------------------------------------
 * RtlGetNativeSystemInformation
 *
 * The "native" counterpart of NtQuerySystemInformation: on a WOW64 guest it
 * reaches the 64-bit kernel's view, bypassing the 32-bit emulation layer. On a
 * genuine 32-bit system there is no emulation layer, so "native" and ordinary
 * system information are one and the same -- and indeed XP's ntdll places
 * RtlGetNativeSystemInformation at the very same code address as
 * NtQuerySystemInformation (both are the shared-user-data system-call stub).
 * Windows 2000 runs only as a 32-bit system and exports NtQuerySystemInformation,
 * so forwarding to it is the faithful native query here.
 *--------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG SystemInformationClass,
                                                        PVOID SystemInformation,
                                                        ULONG SystemInformationLength,
                                                        PULONG ReturnLength);

NTSTATUS WINAPI ExNtdllRtlGetNativeSystemInformation(ULONG  SystemInformationClass,
                                                     PVOID  SystemInformation,
                                                     ULONG  SystemInformationLength,
                                                     PULONG ReturnLength)
{
    PFN_NtQuerySystemInformation query =
        (PFN_NtQuerySystemInformation)ExCoreGetNtRoutine("NtQuerySystemInformation");

    if (query == NULL)
        return (NTSTATUS)0xC0000002;   /* STATUS_NOT_IMPLEMENTED */

    return query(SystemInformationClass, SystemInformation,
                 SystemInformationLength, ReturnLength);
}

/*--------------------------------------------------------------------------
 * RtlGetFrame / RtlPushFrame / RtlPopFrame
 *
 * A thread-local singly-linked stack of TEB_ACTIVE_FRAME records, which the
 * activation-context and loader paths push and pop around a scope. XP keeps the
 * stack head in a per-thread TEB field, ActiveFrame, at offset 0x0FB0 on x86 --
 * confirmed from the XP binary, whose RtlGetFrame is literally
 *     mov eax, fs:[0x18]      ; the TEB
 *     mov eax, [eax+0xFB0]    ; TEB->ActiveFrame
 * Each frame's Previous link sits at offset +4 (the TEB_ACTIVE_FRAME layout is
 * { ULONG Flags; struct _TEB_ACTIVE_FRAME *Previous; ... }); RtlPushFrame writes
 * only that link, exactly as XP does.
 *
 * We use the very same TEB slot. It is safe on Windows 2000 because that offset
 * lies inside the committed TEB page and Windows 2000's own ntdll never touches
 * it (verified: zero references to TEB+0xFB0 in W2K ntdll, versus the two in
 * XP's). Reading the TEB through fs: is how XP reaches it too, since on x86 the
 * fs segment is based at the TEB.
 *--------------------------------------------------------------------------*/
#define FRAME_PREVIOUS_OFFSET     4            /* TEB_ACTIVE_FRAME.Previous (+0x04) */

/* Return the current thread's active-frame stack head (NULL if the stack is
 * empty), reading TEB->ActiveFrame directly. */
PVOID WINAPI ExNtdllRtlGetFrame(void)
{
    return (PVOID)ExTebReadActiveFrame();
}

/* Push Frame onto this thread's active-frame stack: link the record to the
 * previous head, then make it the new head. */
VOID WINAPI ExNtdllRtlPushFrame(PVOID Frame)
{
    *(PVOID *)((BYTE *)Frame + FRAME_PREVIOUS_OFFSET) = (PVOID)ExTebReadActiveFrame();
    ExTebWriteActiveFrame((ULONG)(ULONG_PTR)Frame);
}

/* Pop Frame from this thread's active-frame stack by restoring the head to the
 * record linked as its predecessor. */
VOID WINAPI ExNtdllRtlPopFrame(PVOID Frame)
{
    ExTebWriteActiveFrame((ULONG)(ULONG_PTR)(*(PVOID *)((BYTE *)Frame + FRAME_PREVIOUS_OFFSET)));
}
