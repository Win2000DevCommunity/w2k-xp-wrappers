/*============================================================================
 * exntos_threadctx.c -- Windows XP's PsGetContextThread and PsSetContextThread
 *                       (a thread's register context, read or written, by
 *                       thread object) for drivers built for Windows XP.
 *
 * WHY
 * ---
 * Windows XP gave drivers PsGetContextThread / PsSetContextThread; Kaspersky
 * Anti-Virus's file system filter (klif) imports both. Windows 2000 has the
 * operation only as the system services NtGetContextThread /
 * NtSetContextThread, by handle -- and those cannot serve a kernel caller:
 * Windows 2000's NtGetContextThread reads the caller's ContextFlags with
 * ProbeAndReadUlong whatever the previous mode, so a CONTEXT in kernel memory
 * is refused with STATUS_ACCESS_VIOLATION.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * PsGetContextThread(Thread, ThreadContext, Mode)
 *   - a user-mode request (Mode != KernelMode): ThreadContext aligned to four
 *     bytes (else STATUS_DATATYPE_MISALIGNMENT) and below the user probe
 *     address (else STATUS_ACCESS_VIOLATION);
 *   - ContextFlags read from ThreadContext; the bytes that travel are 0x2CC
 *     (the whole CONTEXT) when the flags ask for CONTEXT_EXTENDED_REGISTERS,
 *     0xCC otherwise;
 *   - a GETSETCONTEXT on the stack -- a kernel APC, the mode, a notification
 *     event, the CONTEXT with those flags -- and PspGetSetContextSpecialApc
 *     run in the target thread: called directly at APC_LEVEL for the calling
 *     thread, queued as a special kernel APC (KernelMode, SystemArgument1 = 0
 *     for "get", SystemArgument2 = the thread, priority increment 2) to any
 *     other thread and waited for (STATUS_UNSUCCESSFUL when the thread takes
 *     no more APCs);
 *   - PspGetSetContextSpecialApc: the trap frame is the thread's current one
 *     (KTHREAD.TrapFrame) for a kernel-mode request when it has one, else the
 *     thread's base trap frame -- the user-mode frame at the top of its kernel
 *     stack (InitialStack minus the NPX save area and the frame); the context
 *     is taken from it (PspGetContext -> KeContextFromKframes) or written to
 *     it (PspSetContext -> KeContextToKframes with the context's flags and
 *     the request's mode, which decides how the values are sanitized); the
 *     event is set;
 *   - the context copied back to ThreadContext, any fault being the status.
 * PsSetContextThread(Thread, ThreadContext, Mode): the same, the context
 *   copied in first, SystemArgument1 = 1.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same, with Windows 2000's own conversion between a trap frame and a
 * CONTEXT: its PspGetContext / PspSetContext (around KeContextFromKframes /
 * KeContextToKframes, which flush the live floating-point state, handle V86
 * and edited frames, the debug and extended registers). Neither is exported;
 * both are found inside Windows 2000's own PspGetSetContextSpecialApc, which
 * is found inside NtGetContextThread (the routine address NtGetContextThread
 * pushes for KeInitializeApc), each step checked against Windows 2000's
 * exact instructions; the size of the base trap frame area comes from the
 * same routine (its "sub eax, 29Ch"). NtGetContextThread is reached through
 * its service number, which is read from ntdll.dll on first need
 * (exntos_services.c: the driver starts before the boot volume can be
 * read), so the two routines are found on first need too -- by the first
 * call, at the latest by the driver's reinitialization routine (exntos.c); a
 * call that comes before they can be found fails with STATUS_UNSUCCESSFUL.
 * The KTHREAD.TrapFrame offset comes from the exported KeRaiseUserException
 * when the driver starts; when it is not found as expected the two routines
 * are not published (exntos_exports.c lists them in "WithheldExports").
 * Windows 2000's PspGetSetContextSpecialApc itself always takes the base
 * frame; the routine here takes Windows XP's choice.
 *============================================================================*/
#include "exntos.h"
#include "exntos_layout.h"

/* The thread access rights and CONTEXT layout (winnt.h, i386). */
#define CONTEXT_BYTES                       0x2CC
#define CONTEXT_BYTES_WITHOUT_EXTENDED      0xCC
#define CONTEXT_EXTENDED_REGISTERS          0x00010020UL    /* CONTEXT_i386 | 0x20 */

typedef struct _EXN_THREAD_CONTEXT {
    ULONG ContextFlags;
    UCHAR Rest[CONTEXT_BYTES - sizeof(ULONG)];
} EXN_THREAD_CONTEXT;

/* A kernel APC (KAPC, 48 bytes on x86), used only through these routines. */
typedef struct _KAPC { ULONG Opaque[12]; } KAPC;
typedef void (__stdcall *KKERNEL_ROUTINE)(KAPC *apc, PVOID *normalRoutine, PVOID *normalContext,
                                          PVOID *systemArgument1, PVOID *systemArgument2);
__declspec(dllimport) void    __stdcall KeInitializeApc(KAPC *apc, PVOID thread, int environment,
                                                        KKERNEL_ROUTINE kernelRoutine, PVOID rundownRoutine,
                                                        PVOID normalRoutine, CHAR processorMode, PVOID normalContext);
__declspec(dllimport) BOOLEAN __stdcall KeInsertQueueApc(KAPC *apc, PVOID systemArgument1, PVOID systemArgument2,
                                                         LONG increment);
__declspec(dllimport) void    __stdcall KeRaiseUserException(NTSTATUS exceptionCode);

#define ORIGINAL_APC_ENVIRONMENT            0
#define APC_LEVEL                           1
#define CONTEXT_PRIORITY_INCREMENT          2
#define NOTIFICATION_EVENT                  0

/* Windows XP's GETSETCONTEXT: the APC first (the APC routine finds the rest
   from it), the request's mode, the completion, the context. */
typedef struct _EXN_GET_SET_CONTEXT {
    KAPC               Apc;
    CHAR               Mode;
    KEVENT             OperationComplete;
    EXN_THREAD_CONTEXT Context;
} EXN_GET_SET_CONTEXT;

/* Windows 2000's own conversions (stdcall): PspGetContext(TrapFrame,
   ExceptionFrame, Context) and PspSetContext(TrapFrame, ExceptionFrame,
   Context, Mode); x86 has no exception frame (NULL). */
typedef void (__stdcall *PSP_GET_CONTEXT)(PVOID trapFrame, PVOID exceptionFrame, EXN_THREAD_CONTEXT *context);
typedef void (__stdcall *PSP_SET_CONTEXT)(PVOID trapFrame, PVOID exceptionFrame, EXN_THREAD_CONTEXT *context,
                                          CHAR mode);

/* Found on first need (see ON WINDOWS 2000); g_pspGetContext is stored
   last, so whoever finds it set finds the other two set. */
static PSP_GET_CONTEXT volatile g_pspGetContext;
static PSP_SET_CONTEXT volatile g_pspSetContext;
static ULONG volatile           g_baseTrapFrameDistance;    /* InitialStack - this = the base trap frame */
static ULONG                    g_threadTrapFrameOffset;    /* KTHREAD.TrapFrame (DriverEntry)           */
static BOOLEAN                  g_trapFrameOffsetKnown;

/*----------------------------------------------------------------------------
 * Finding Windows 2000's routines.
 *--------------------------------------------------------------------------*/

/* exntos_services.c: NtGetContextThread's entry in the service table. */
PVOID ExnNtGetContextThreadEntry(void);

static BOOLEAN BytesMatch(const UCHAR *code, const UCHAR *expected, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++) if (code[index] != expected[index]) return FALSE;
    return TRUE;
}

static const UCHAR *RelativeCallTarget(const UCHAR *callInstruction)
{
    return callInstruction + 5 + *(const LONG *)(callInstruction + 1);
}

/* Windows 2000's PspGetSetContextSpecialApc, in both forms its SP4 kernels
   have:
       push esi / mov esi,[esp+8] / push edi / xor edi,edi
       mov eax,[esi+28h]            ; SystemArgument2: the thread
       mov eax,[eax+18h]            ; its InitialStack
       sub eax, <distance>          ; the base trap frame
       cmp [esi+24h], edi           ; SystemArgument1: set?
   then either "je get" with the set call inline, or "jne set" (the set call
   in a chunk of its own) with the get call inline:
       set: mov cl,[esi+30h] / push ecx / lea ecx,[esi+44h] / push ecx /
            push edi / push eax / call PspSetContext
       get: lea ecx,[esi+44h] / push ecx / push edi / push eax /
            call PspGetContext                                              */
static const UCHAR kApcRoutineHead[] = { 0x56, 0x8B, 0x74, 0x24, 0x08, 0x57, 0x33, 0xFF, 0x8B, 0x46, 0x28,
                                         0x8B, 0x40, 0x18, 0x2D };
static const UCHAR kSetOperationTest[] = { 0x39, 0x7E, 0x24 };
static const UCHAR kSetCall[] = { 0x8A, 0x4E, 0x30, 0x51, 0x8D, 0x4E, 0x44, 0x51, 0x57, 0x50, 0xE8 };
static const UCHAR kGetCall[] = { 0x8D, 0x4E, 0x44, 0x51, 0x57, 0x50, 0xE8 };
#define APC_ROUTINE_DISTANCE_AT     sizeof(kApcRoutineHead)
#define APC_ROUTINE_TEST_AT         (sizeof(kApcRoutineHead) + 4)
#define APC_ROUTINE_BRANCH_AT       (APC_ROUTINE_TEST_AT + sizeof(kSetOperationTest))

static BOOLEAN ReadApcRoutine(const UCHAR *routine)
{
    const UCHAR *branch = routine + APC_ROUTINE_BRANCH_AT;
    const UCHAR *setCall, *getCall;
    PSP_GET_CONTEXT getRoutine;

    if (!BytesMatch(routine, kApcRoutineHead, sizeof(kApcRoutineHead)) ||
        !BytesMatch(routine + APC_ROUTINE_TEST_AT, kSetOperationTest, sizeof(kSetOperationTest)))
        return FALSE;
    if (branch[0] == 0x74) {                                    /* je get: set inline       */
        setCall = branch + 2;
        getCall = branch + 2 + (CHAR)branch[1];
    } else if (branch[0] == 0x0F && branch[1] == 0x85) {        /* jne set: get inline      */
        getCall = branch + 6;
        setCall = branch + 6 + *(const LONG *)(branch + 2);
    } else {
        return FALSE;
    }
    if (!BytesMatch(setCall, kSetCall, sizeof(kSetCall)) || !BytesMatch(getCall, kGetCall, sizeof(kGetCall)))
        return FALSE;
    g_baseTrapFrameDistance = *(const ULONG *)(routine + APC_ROUTINE_DISTANCE_AT);
    g_pspSetContext = (PSP_SET_CONTEXT)RelativeCallTarget(setCall + sizeof(kSetCall) - 1);
    getRoutine = (PSP_GET_CONTEXT)RelativeCallTarget(getCall + sizeof(kGetCall) - 1);
    InterlockedExchange((volatile LONG *)&g_pspGetContext, (LONG)(ULONG_PTR)getRoutine);   /* last */
    return TRUE;
}

/* NtGetContextThread pushes PspGetSetContextSpecialApc's address for
   KeInitializeApc: the first "push imm32" in it whose target reads as that
   routine. */
#define NT_GET_CONTEXT_SCAN_BYTES   0x300
static BOOLEAN FindContextRoutines(void)
{
    const UCHAR *service = (const UCHAR *)ExnNtGetContextThreadEntry();
    ULONG offset;
    if (service == NULL) return FALSE;
    for (offset = 0; offset + 5 <= NT_GET_CONTEXT_SCAN_BYTES; offset++) {
        const UCHAR *pushed;
        if (service[offset] != 0x68) continue;                  /* push imm32               */
        pushed = *(const UCHAR *const *)(service + offset + 1);
        if ((ULONG_PTR)pushed < (ULONG_PTR)service - 0x100000 || (ULONG_PTR)pushed > (ULONG_PTR)service + 0x100000)
            continue;                                            /* not near: not code here  */
        if (ReadApcRoutine(pushed)) return TRUE;
    }
    return FALSE;
}

/* KTHREAD.TrapFrame, from the exported KeRaiseUserException:
       mov eax, fs:[124h]          ; the current thread
       ...
       mov ecx, [eax+<TrapFrame>]
       test ecx, ecx                                                        */
#define RAISE_SCAN_BYTES            0x60
static BOOLEAN FindTrapFrameOffset(void)
{
    static const UCHAR kCurrentThread[] = { 0x64, 0xA1, 0x24, 0x01, 0x00, 0x00 };
    const UCHAR *code = (const UCHAR *)KeRaiseUserException;
    ULONG offset;
    BOOLEAN haveThread = FALSE;
    for (offset = 0; offset + 8 <= RAISE_SCAN_BYTES; offset++) {
        if (BytesMatch(code + offset, kCurrentThread, sizeof(kCurrentThread))) haveThread = TRUE;
        if (haveThread && code[offset] == 0x8B && code[offset + 1] == 0x88 &&
            code[offset + 6] == 0x85 && code[offset + 7] == 0xC9) {
            g_threadTrapFrameOffset = *(const ULONG *)(code + offset + 2);
            return g_threadTrapFrameOffset == KTHREAD_TRAP_FRAME;
        }
    }
    return FALSE;
}

/* From DriverEntry: what memory alone can tell. */
void ExnStartThreadContexts(void)
{
    g_trapFrameOffsetKnown = FindTrapFrameOffset();
}

/* Whether the two routines can be published (the rest is found on first
   need). */
BOOLEAN ExnThreadContextAvailable(void)
{
    return g_trapFrameOffsetKnown;
}

/* The trap frame of the system call the running thread is in; NULL when
   KTHREAD.TrapFrame was not found. */
PVOID ExnCurrentTrapFrame(void)
{
    if (!g_trapFrameOffsetKnown) return NULL;
    return *(PVOID *)((UCHAR *)KeGetCurrentThread() + g_threadTrapFrameOffset);
}

/* Whether Windows 2000's context routines are known, finding them now if
   they are not (the search only reads the kernel's code; two threads that
   search at once find and store the same addresses). FALSE before
   NtGetContextThread's number can be read, or when the code is not Windows
   2000's as expected. */
BOOLEAN ExnEnsureThreadContextRoutines(void)
{
    if (g_pspGetContext != NULL) return TRUE;
    if (!g_trapFrameOffsetKnown) return FALSE;
    return FindContextRoutines();
}

/*----------------------------------------------------------------------------
 * Windows XP's PspGetSetContextSpecialApc, in the target thread at APC_LEVEL.
 *--------------------------------------------------------------------------*/
static void __stdcall GetSetContextSpecialApc(KAPC *apc, PVOID *normalRoutine, PVOID *normalContext,
                                              PVOID *systemArgument1, PVOID *systemArgument2)
{
    EXN_GET_SET_CONTEXT *operation = (EXN_GET_SET_CONTEXT *)apc;
    UCHAR *thread = (UCHAR *)*systemArgument2;
    PVOID trapFrame = NULL;
    (void)normalRoutine;
    (void)normalContext;

    if (operation->Mode == KERNEL_MODE) trapFrame = *(PVOID *)(thread + g_threadTrapFrameOffset);
    if (trapFrame == NULL) trapFrame = *(UCHAR **)(thread + KTHREAD_INITIAL_STACK) - g_baseTrapFrameDistance;
    if (*systemArgument1 == NULL) g_pspGetContext(trapFrame, NULL, &operation->Context);
    else g_pspSetContext(trapFrame, NULL, &operation->Context, operation->Mode);
    KeSetEvent(&operation->OperationComplete, 0, FALSE);
}

/* The operation run in the thread: directly for the calling thread, as a
   special kernel APC for another. */
static NTSTATUS RunInThread(PVOID thread, EXN_GET_SET_CONTEXT *operation, BOOLEAN setContext)
{
    PVOID operationKind = (PVOID)(ULONG_PTR)(setContext ? 1 : 0);
    if (thread == KeGetCurrentThread()) {
        PVOID target = thread;
        KIRQL previousIrql = KfRaiseIrql(APC_LEVEL);
        GetSetContextSpecialApc(&operation->Apc, NULL, NULL, &operationKind, &target);
        KfLowerIrql(previousIrql);
        return STATUS_SUCCESS;
    }
    KeInitializeApc(&operation->Apc, thread, ORIGINAL_APC_ENVIRONMENT, GetSetContextSpecialApc, NULL, NULL,
                    KERNEL_MODE, NULL);
    if (!KeInsertQueueApc(&operation->Apc, operationKind, thread, CONTEXT_PRIORITY_INCREMENT))
        return STATUS_UNSUCCESSFUL;
    KeWaitForSingleObject(&operation->OperationComplete, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The exports.
 *--------------------------------------------------------------------------*/

/* How many bytes of a CONTEXT with these flags travel (Windows XP's rule). */
static ULONG ContextBytesFor(ULONG contextFlags)
{
    return (contextFlags & CONTEXT_EXTENDED_REGISTERS) == CONTEXT_EXTENDED_REGISTERS
               ? CONTEXT_BYTES : CONTEXT_BYTES_WITHOUT_EXTENDED;
}

/* Windows XP's checks of a user-mode request's CONTEXT address. */
static NTSTATUS CheckUserContextAddress(const EXN_THREAD_CONTEXT *threadContext)
{
    if (((ULONG_PTR)threadContext & 3) != 0) return STATUS_DATATYPE_MISALIGNMENT;
    if ((ULONG_PTR)threadContext >= (ULONG_PTR)MmUserProbeAddress) return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

static void CopyBytes(void *destination, const void *source, ULONG count)
{
    UCHAR *to = (UCHAR *)destination;
    const UCHAR *from = (const UCHAR *)source;
    while (count-- != 0) *to++ = *from++;
}

static void PrepareOperation(EXN_GET_SET_CONTEXT *operation, CHAR mode)
{
    memset(operation, 0, sizeof(*operation));
    KeInitializeEvent(&operation->OperationComplete, NOTIFICATION_EVENT, FALSE);
    operation->Mode = mode;
}

NTSTATUS __stdcall ExnPsGetContextThread(PVOID thread, EXN_THREAD_CONTEXT *threadContext, CHAR mode)
{
    EXN_GET_SET_CONTEXT operation;
    ULONG volatile contextFlags = 0;
    NTSTATUS volatile status = STATUS_SUCCESS;

    if (mode != KERNEL_MODE) {
        status = CheckUserContextAddress(threadContext);
        if (!NT_SUCCESS(status)) return status;
    }
    __try {
        contextFlags = threadContext->ContextFlags;
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    if (!NT_SUCCESS(status)) return status;
    if (!ExnEnsureThreadContextRoutines()) return STATUS_UNSUCCESSFUL;

    PrepareOperation(&operation, mode);
    operation.Context.ContextFlags = contextFlags;
    status = RunInThread(thread, &operation, FALSE);
    if (!NT_SUCCESS(status)) return status;

    __try {
        CopyBytes(threadContext, &operation.Context, ContextBytesFor(contextFlags));
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    return status;
}

NTSTATUS __stdcall ExnPsSetContextThread(PVOID thread, EXN_THREAD_CONTEXT *threadContext, CHAR mode)
{
    EXN_GET_SET_CONTEXT operation;
    NTSTATUS volatile status = STATUS_SUCCESS;

    if (mode != KERNEL_MODE) {
        status = CheckUserContextAddress(threadContext);
        if (!NT_SUCCESS(status)) return status;
    }
    PrepareOperation(&operation, mode);
    __try {
        ULONG contextFlags = threadContext->ContextFlags;
        CopyBytes(&operation.Context, threadContext, ContextBytesFor(contextFlags));
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    if (!NT_SUCCESS(status)) return status;
    if (!ExnEnsureThreadContextRoutines()) return STATUS_UNSUCCESSFUL;
    return RunInThread(thread, &operation, TRUE);
}
