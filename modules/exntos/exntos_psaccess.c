/*============================================================================
 * exntos_psaccess.c -- Windows XP's process and thread accessors
 *                      (PsGetProcess*, PsGetThread*), its session, attach
 *                      and APC queries, its token releases, the removal of
 *                      image-load and thread-creation notify routines, and
 *                      SeTokenObjectType -- for drivers built for Windows XP.
 *
 * WHY
 * ---
 * Windows 2000's drivers read the executive's process and thread objects
 * through a handful of exports or not at all. Windows XP turned the objects
 * into opaque types and gave drivers an accessor for each field they may
 * read (PsGetProcessPeb, PsGetThreadId, ...), routines for questions the
 * fields answer (KeIsAttachedProcess, KeAreApcsDisabled,
 * PsGetCurrentProcessSessionId), the releases of what PsReferencePrimaryToken
 * and PsReferenceImpersonationToken hand out, and the removal of the notify
 * routines Windows 2000 can only add (PsRemoveLoadImageNotifyRoutine,
 * PsRemoveCreateThreadNotifyRoutine). Drivers built for Windows XP import
 * them by name -- Kaspersky Anti-Virus's file system filter (klif) alone
 * imports two dozen -- and do not load at all on a kernel without them.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 *   PsGetProcessPeb, ...SectionBaseAddress, ...Win32Process,
 *   ...CreateTimeQuadPart, ...InheritedFromUniqueProcessId, ...ExitStatus
 *                          return the EPROCESS field of that name
 *   PsGetProcessSessionId  MmGetSessionId(Process): the session the process
 *                          belongs to
 *   PsGetCurrentProcessSessionId
 *                          the same for the process the calling thread runs
 *                          in -- its ApcState.Process, the attached one while
 *                          attached (what IoGetCurrentProcess returns)
 *   PsGetThreadId, ...ProcessId, ...Teb, ...Win32Thread, ...Process
 *                          return the ETHREAD / KTHREAD field (the thread's
 *                          client id, TEB, win32k thread, owning process)
 *   PsGetThreadSessionId   the session of the thread's process
 *   PsGetProcessSecurityPort / PsSetProcessSecurityPort
 *                          read / store EPROCESS.SecurityPort (the caller
 *                          passes a referenced object; the kernel
 *                          dereferences it when the process exits); the
 *                          store answers STATUS_SUCCESS
 *   PsGetCurrentThreadStackBase / StackLimit
 *                          the calling thread's kernel stack bounds
 *   PsIsSystemThread       one routine with IoIsSystemThread
 *   PsGetCurrentThreadPreviousMode
 *                          the calling thread's previous mode
 *                          (KeGetPreviousMode, ExGetPreviousMode)
 *   KeIsAttachedProcess    KTHREAD.ApcStateIndex == AttachedApcEnvironment
 *   KeAreApcsDisabled      KTHREAD.KernelApcDisable != 0
 *   PsDereferencePrimaryToken      ObDereferenceObject(Token)
 *   PsDereferenceImpersonationToken  the same, when Token is not NULL
 *   PsRemoveLoadImageNotifyRoutine, PsRemoveCreateThreadNotifyRoutine
 *                          take the routine out of the kernel's array of
 *                          eight, count one less, and return
 *                          STATUS_PROCEDURE_NOT_FOUND for a routine that is
 *                          not in it
 *   SeTokenObjectType      the exported variable holding the object type of
 *                          access tokens
 *
 * ON WINDOWS 2000
 * ---------------
 * The same answers, from the same fields of Windows 2000's objects
 * (exntos_layout.h, each offset read from Windows 2000's own code) -- after
 * every field this file reads has been checked once more against the system
 * process and the thread that runs DriverEntry (ExnStartProcessAccessors).
 * The routines whose answer is the same routine as an export Windows 2000
 * already has (PsIsSystemThread, PsGetThreadProcess,
 * PsGetCurrentThreadPreviousMode) are published as second names of that
 * export by exntos_exports.c.
 *
 * Windows 2000 keeps the image-load and thread-creation notify routines in
 * arrays of eight plain pointers (PspLoadImageNotifyRoutine,
 * PspCreateThreadNotifyRoutine) with a count each; its
 * PsSetLoadImageNotifyRoutine and PsSetCreateThreadNotifyRoutine are the only
 * code that knows where. The arrays and counts are read out of those two
 * routines' code -- `mov edx, <array>` ... `cmp edx, <array end>` ...
 * `inc dword ptr [<count>]` / `mov [ecx*4 + <array>], eax`, the one shape
 * every Windows 2000 kernel has -- and the removal takes the routine out with
 * one compare-exchange of its slot, then counts one less. Windows XP's
 * arrays hold reference-counted callback blocks and its removal waits until
 * no processor is still in the routine; Windows 2000 calls the routines
 * straight from the array, without any reference, so -- as with its own
 * PsSetCreateProcessNotifyRoutine(..., TRUE) -- a call already under way on
 * another processor can still be running when the removal returns.
 *
 * SeTokenObjectType is a variable of this driver, set at start to the object
 * type of the system process's own primary token.
 *
 * EPROCESS.SecurityPort is Windows 2000's field too (+0x22C): its
 * PspExitProcess dereferences a port found there and clears the field, as
 * Windows XP's does (Windows XP leaves the value 1 behind instead of NULL, so
 * that a later store is told the process is gone: once a process has
 * exited, PsGetProcessSecurityPort answers NULL on Windows 2000 and 1 on
 * Windows XP). Windows 2000 itself never stores a port there.
 *============================================================================*/
#include "exntos.h"
#include "exntos_layout.h"

#define STATUS_PENDING_VALUE            ((NTSTATUS)0x00000103L)
#define STATUS_PROCEDURE_NOT_FOUND      ((NTSTATUS)0xC000007AL)

/* The notify arrays' length on every Windows 2000 and XP kernel. */
#define NOTIFY_ROUTINE_SLOTS            8

/* Windows 2000's kernel exports this file uses beyond exntos.h's
   (PsSetLoadImageNotifyRoutine is declared there: exntos_exports.c
   registers a routine of its own). */
__declspec(dllimport) PVOID  __stdcall PsReferencePrimaryToken(PVOID process);
__declspec(dllimport) NTSTATUS __stdcall PsSetCreateThreadNotifyRoutine(PVOID notifyRoutine);

/*----------------------------------------------------------------------------
 * What the start found.
 *--------------------------------------------------------------------------*/
static BOOLEAN g_accessorLayoutVerified;          /* the fields read below were checked */

typedef struct _EXN_NOTIFY_ARRAY {
    PVOID volatile *Slots;                        /* the kernel's array of eight      */
    volatile LONG  *Count;                        /* the routines registered in it    */
} EXN_NOTIFY_ARRAY;

static EXN_NOTIFY_ARRAY g_loadImageNotify;        /* PspLoadImageNotifyRoutine        */
static EXN_NOTIFY_ARRAY g_createThreadNotify;     /* PspCreateThreadNotifyRoutine     */

/* SeTokenObjectType: the variable drivers import (its address is the
   export). */
PVOID ExnSeTokenObjectType;

static ULONG ReadField(const void *object, ULONG offset)
{
    return *(const ULONG *)((const UCHAR *)object + offset);
}

static PVOID ReadPointerField(const void *object, ULONG offset)
{
    return *(PVOID const *)((const UCHAR *)object + offset);
}

/*----------------------------------------------------------------------------
 * The checks: each field this file reads, against what Windows 2000 itself
 * says about the system process and the thread running DriverEntry (a system
 * thread of the system process, not attached anywhere).
 *--------------------------------------------------------------------------*/
static BOOLEAN AccessorFieldsCheck(void)
{
    static const char systemImageName[] = "System";
    const UCHAR *process = (const UCHAR *)IoGetCurrentProcess();
    const UCHAR *thread = (const UCHAR *)KeGetCurrentThread();
    PVOID token;
    ULONG apcDisableBefore, apcDisableInside, index;
    BOOLEAN tokenMatches;

    if (!ExnKernelLayoutVerified()) return FALSE;
    if (process != (const UCHAR *)PsInitialSystemProcess) return FALSE;

    /* The system process: its name, no PEB, no image, no win32k process, no
       parent, still running, in session 0. */
    for (index = 0; index < sizeof(systemImageName); index++)
        if (process[EPROCESS_IMAGE_FILE_NAME + index] != (UCHAR)systemImageName[index]) return FALSE;
    if (ReadPointerField(process, EPROCESS_PEB) != NULL ||
        ReadPointerField(process, EPROCESS_SECTION_BASE_ADDRESS) != NULL ||
        ReadPointerField(process, EPROCESS_WIN32_PROCESS) != NULL ||
        ReadField(process, EPROCESS_INHERITED_FROM_PROCESS_ID) != 0 ||
        ReadField(process, EPROCESS_EXIT_STATUS) != (ULONG)STATUS_PENDING_VALUE ||
        ReadField(process, EPROCESS_SESSION_ID) != 0)
        return FALSE;

    /* Its primary token, as Windows 2000 hands it out. */
    token = PsReferencePrimaryToken((PVOID)process);
    if (token == NULL) return FALSE;
    tokenMatches = ReadPointerField(process, EPROCESS_TOKEN) == token;
    ObfDereferenceObject(token);
    if (!tokenMatches) return FALSE;

    /* This thread: a system thread (no TEB, no win32k thread) of the system
       process, not attached, and its kernel-APC disable count as
       KeEnterCriticalRegion changes it. */
    if (ReadPointerField(thread, KTHREAD_TEB) != NULL ||
        ReadPointerField(thread, KTHREAD_WIN32_THREAD) != NULL ||
        ReadPointerField(thread, ETHREAD_THREADS_PROCESS) != (PVOID)process ||
        thread[KTHREAD_APC_STATE_INDEX] != 0)
        return FALSE;
    apcDisableBefore = ReadField(thread, KTHREAD_KERNEL_APC_DISABLE);
    KeEnterCriticalRegion();
    apcDisableInside = ReadField(thread, KTHREAD_KERNEL_APC_DISABLE);
    KeLeaveCriticalRegion();
    return apcDisableInside == apcDisableBefore - 1 &&
           ReadField(thread, KTHREAD_KERNEL_APC_DISABLE) == apcDisableBefore;
}

/*----------------------------------------------------------------------------
 * The notify arrays, read out of Windows 2000's own registration routines:
 *
 *     b8 9a 00 00 c0        mov  eax, STATUS_INSUFFICIENT_RESOURCES
 *     33 c9                 xor  ecx, ecx
 *     ba <array>            mov  edx, <array>
 *     83 3a 00              cmp  dword ptr [edx], 0
 *     74 <free>             je   <free>
 *     83 c2 04              add  edx, 4
 *     41                    inc  ecx
 *     81 fa <array + 32>    cmp  edx, <array end>
 *     72 ef                 jb   <the compare>
 *   ...
 *   <free>:
 *     8b 44 24 04           mov  eax, [esp + 4]
 *     ff 05 <count>         inc  dword ptr [<count>]
 *     89 04 8d <array>      mov  [ecx*4 + <array>], eax
 *
 * (the free-slot code follows the loop in one kernel and comes after the
 * routine's return in another; the jump is followed either way).
 *--------------------------------------------------------------------------*/
static BOOLEAN BytesAre(const UCHAR *code, const UCHAR *expected, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++)
        if (code[index] != expected[index]) return FALSE;
    return TRUE;
}

static BOOLEAN FindNotifyArray(const UCHAR *registration, EXN_NOTIFY_ARRAY *found)
{
    static const UCHAR kLoopStart[] = { 0xB8, 0x9A, 0x00, 0x00, 0xC0, 0x33, 0xC9, 0xBA };
    static const UCHAR kLoopBody[]  = { 0x83, 0x3A, 0x00, 0x74 };
    static const UCHAR kLoopStep[]  = { 0x83, 0xC2, 0x04, 0x41, 0x81, 0xFA };
    static const UCHAR kFreeSlot[]  = { 0x8B, 0x44, 0x24, 0x04, 0xFF, 0x05 };
    static const UCHAR kStoreSlot[] = { 0x89, 0x04, 0x8D };
    const UCHAR *code = registration, *freeSlot;
    ULONG arrayStart, arrayEnd, count, storedArray;

    if (!BytesAre(code, kLoopStart, sizeof(kLoopStart))) return FALSE;
    arrayStart = *(const ULONG *)(code + 8);
    code += 12;
    if (!BytesAre(code, kLoopBody, sizeof(kLoopBody))) return FALSE;
    freeSlot = code + 5 + (signed char)code[4];
    code += 5;
    if (!BytesAre(code, kLoopStep, sizeof(kLoopStep))) return FALSE;
    arrayEnd = *(const ULONG *)(code + 6);
    if (arrayEnd != arrayStart + NOTIFY_ROUTINE_SLOTS * sizeof(PVOID)) return FALSE;
    if (!BytesAre(freeSlot, kFreeSlot, sizeof(kFreeSlot))) return FALSE;
    count = *(const ULONG *)(freeSlot + 6);
    if (!BytesAre(freeSlot + 10, kStoreSlot, sizeof(kStoreSlot))) return FALSE;
    storedArray = *(const ULONG *)(freeSlot + 13);
    if (storedArray != arrayStart) return FALSE;
    /* Both in the kernel's data, in system space. */
    if (arrayStart < 0x80000000UL || count < 0x80000000UL) return FALSE;
    found->Slots = (PVOID volatile *)arrayStart;
    found->Count = (volatile LONG *)count;
    return TRUE;
}

/* Take `routine` out of `array`: STATUS_PROCEDURE_NOT_FOUND when it is not
   there, as on Windows XP. */
static NTSTATUS RemoveNotifyRoutine(EXN_NOTIFY_ARRAY *array, PVOID routine)
{
    ULONG slot;
    if (array->Slots == NULL || routine == NULL) return STATUS_PROCEDURE_NOT_FOUND;
    for (slot = 0; slot < NOTIFY_ROUTINE_SLOTS; slot++) {
        if (InterlockedCompareExchange((volatile LONG *)&array->Slots[slot], 0, (LONG)(ULONG_PTR)routine) ==
            (LONG)(ULONG_PTR)routine) {
            InterlockedDecrement(array->Count);
            return STATUS_SUCCESS;
        }
    }
    return STATUS_PROCEDURE_NOT_FOUND;
}

/*----------------------------------------------------------------------------
 * The start, from DriverEntry before the exports are published.
 *--------------------------------------------------------------------------*/
void ExnStartProcessAccessors(void)
{
    PVOID token;

    g_accessorLayoutVerified = AccessorFieldsCheck();
    if (!FindNotifyArray((const UCHAR *)PsSetLoadImageNotifyRoutine, &g_loadImageNotify))
        g_loadImageNotify.Slots = NULL;
    if (!FindNotifyArray((const UCHAR *)PsSetCreateThreadNotifyRoutine, &g_createThreadNotify))
        g_createThreadNotify.Slots = NULL;

    /* The token type, from a token Windows 2000 itself made. */
    token = PsReferencePrimaryToken(PsInitialSystemProcess);
    if (token != NULL) {
        ExnSeTokenObjectType = ExnObjectTypeOf(token);
        ObfDereferenceObject(token);
    }
}

BOOLEAN ExnProcessAccessorsAvailable(void)
{
    return g_accessorLayoutVerified;
}

BOOLEAN ExnLoadImageNotifyRemovalAvailable(void)
{
    return g_loadImageNotify.Slots != NULL;
}

BOOLEAN ExnCreateThreadNotifyRemovalAvailable(void)
{
    return g_createThreadNotify.Slots != NULL;
}

BOOLEAN ExnTokenObjectTypeAvailable(void)
{
    return ExnSeTokenObjectType != NULL;
}

/*============================================================================
 * The exports.
 *==========================================================================*/

/* The process's fields. */
PVOID __stdcall ExnPsGetProcessPeb(PVOID process)
{
    return ReadPointerField(process, EPROCESS_PEB);
}

PVOID __stdcall ExnPsGetProcessSectionBaseAddress(PVOID process)
{
    return ReadPointerField(process, EPROCESS_SECTION_BASE_ADDRESS);
}

PVOID __stdcall ExnPsGetProcessWin32Process(PVOID process)
{
    return ReadPointerField(process, EPROCESS_WIN32_PROCESS);
}

LONGLONG __stdcall ExnPsGetProcessCreateTimeQuadPart(PVOID process)
{
    return *(const LONGLONG *)((const UCHAR *)process + EPROCESS_CREATE_TIME);
}

HANDLE __stdcall ExnPsGetProcessInheritedFromUniqueProcessId(PVOID process)
{
    return ReadPointerField(process, EPROCESS_INHERITED_FROM_PROCESS_ID);
}

NTSTATUS __stdcall ExnPsGetProcessExitStatus(PVOID process)
{
    return (NTSTATUS)ReadField(process, EPROCESS_EXIT_STATUS);
}

ULONG __stdcall ExnPsGetProcessSessionId(PVOID process)
{
    return ReadField(process, EPROCESS_SESSION_ID);
}

ULONG __stdcall ExnPsGetCurrentProcessSessionId(void)
{
    return ReadField(IoGetCurrentProcess(), EPROCESS_SESSION_ID);
}

PVOID __stdcall ExnPsGetProcessSecurityPort(PVOID process)
{
    return ReadPointerField(process, EPROCESS_SECURITY_PORT);
}

NTSTATUS __stdcall ExnPsSetProcessSecurityPort(PVOID process, PVOID port)
{
    *(PVOID volatile *)((UCHAR *)process + EPROCESS_SECURITY_PORT) = port;
    return STATUS_SUCCESS;
}

/* The thread's fields. */
HANDLE __stdcall ExnPsGetThreadId(PVOID thread)
{
    return ReadPointerField(thread, ETHREAD_CID_THREAD);
}

HANDLE __stdcall ExnPsGetThreadProcessId(PVOID thread)
{
    return ReadPointerField(thread, ETHREAD_CID_PROCESS);
}

PVOID __stdcall ExnPsGetThreadTeb(PVOID thread)
{
    return ReadPointerField(thread, KTHREAD_TEB);
}

PVOID __stdcall ExnPsGetThreadWin32Thread(PVOID thread)
{
    return ReadPointerField(thread, KTHREAD_WIN32_THREAD);
}

ULONG __stdcall ExnPsGetThreadSessionId(PVOID thread)
{
    return ReadField(ReadPointerField(thread, ETHREAD_THREADS_PROCESS), EPROCESS_SESSION_ID);
}

PVOID __stdcall ExnPsGetCurrentThreadStackBase(void)
{
    return ReadPointerField(KeGetCurrentThread(), KTHREAD_STACK_BASE);
}

PVOID __stdcall ExnPsGetCurrentThreadStackLimit(void)
{
    return ReadPointerField(KeGetCurrentThread(), KTHREAD_STACK_LIMIT);
}

/* The calling thread's state. */
BOOLEAN __stdcall ExnKeIsAttachedProcess(void)
{
    return ((const UCHAR *)KeGetCurrentThread())[KTHREAD_APC_STATE_INDEX] == ATTACHED_APC_ENVIRONMENT;
}

BOOLEAN __stdcall ExnKeAreApcsDisabled(void)
{
    return ReadField(KeGetCurrentThread(), KTHREAD_KERNEL_APC_DISABLE) != 0;
}

/* The releases of PsReferencePrimaryToken's and
   PsReferenceImpersonationToken's references. */
void __stdcall ExnPsDereferencePrimaryToken(PVOID primaryToken)
{
    ObfDereferenceObject(primaryToken);
}

void __stdcall ExnPsDereferenceImpersonationToken(PVOID impersonationToken)
{
    if (impersonationToken != NULL) ObfDereferenceObject(impersonationToken);
}

/* The notify routines' removal. */
NTSTATUS __stdcall ExnPsRemoveLoadImageNotifyRoutine(PVOID notifyRoutine)
{
    return RemoveNotifyRoutine(&g_loadImageNotify, notifyRoutine);
}

NTSTATUS __stdcall ExnPsRemoveCreateThreadNotifyRoutine(PVOID notifyRoutine)
{
    return RemoveNotifyRoutine(&g_createThreadNotify, notifyRoutine);
}
