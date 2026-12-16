/*============================================================================
 * exntos_handleinfo.c -- Windows XP's SystemExtendedHandleInformation
 *                        (NtQuerySystemInformation class 64) on Windows 2000,
 *                        served by ExNtos.sys (DEFERRED_LOWLEVEL.md, A12).
 *
 * WHAT WINDOWS XP ANSWERS
 * -----------------------
 * ntoskrnl 5.1.2600.5512, reverse-engineered with its symbols
 * (ExpGetHandleInformationEx, ObGetHandleInformationEx,
 * ExSnapShotHandleTablesEx, ObpCaptureHandleInformationEx):
 *   - the answer is NumberOfHandles and a Reserved field the kernel does not
 *     write, then 28 bytes per handle of every handle table: Object (the
 *     object's body), UniqueProcessId and HandleValue (full width),
 *     GrantedAccess, CreatorBackTraceIndex (16 bits: 0 unless the kernel keeps
 *     creation stack traces), ObjectTypeIndex (16 bits: the object type's
 *     index), HandleAttributes (OBJ_PROTECT_CLOSE, OBJ_INHERIT,
 *     OBJ_AUDIT_OBJECT_CLOSE) and another Reserved field the kernel does not
 *     write;
 *   - a buffer shorter than the 8-byte header: STATUS_INFO_LENGTH_MISMATCH,
 *     ReturnLength 0, nothing written;
 *   - otherwise every handle is counted in NumberOfHandles and those that fit
 *     are written; ReturnLength is the size of the whole answer, and the
 *     status STATUS_INFO_LENGTH_MISMATCH when it did not fit;
 *   - the buffer is probed for writing (4-byte aligned), ReturnLength at any
 *     alignment.
 * Windows 2000's kernel has class 16 (SystemHandleInformation) only: the same
 * handles with 16-bit process ids, handle values and type indexes, which
 * cannot say which process or handle they mean once either passes 0xFFFF.
 * Chrome 49's crash handler (Crashpad's ProcessInfo::Handles) reads the
 * crashed process's handles with class 64 for the dump's handle list.
 *
 * HOW IT IS ANSWERED HERE
 * -----------------------
 * The augmented ntdll's NtQuerySystemInformation routine sends class 64 to
 * \Device\ExNtos (exntos_procinfo.c dispatches it here). Each process's
 * handle table is walked the way Windows 2000's own ObFindHandleForObject
 * walks one:
 *   - holding the kernel's kill mutant (ObpInitKillMutant), which a dying
 *     process's ObKillProcess holds while it destroys its handle table, and
 *     NtDuplicateObject and NtQueryInformationProcess take before they touch
 *     another process's table;
 *   - the table from EPROCESS.ObjectTable (+0x128), only while it is still on
 *     the kernel's list of handle tables (HANDLE_TABLE.HandleTableList, +0x54);
 *   - enumerated with ExEnumHandleTable, which takes the table's lock and
 *     each entry's lock around the callback.
 * The processes are those of one SystemProcessInformation snapshot, each
 * found again by its id with the snapshot's creation time and referenced
 * before the mutant is taken -- in the order class 5 lists them, which is the
 * order XP walks its handle tables in (both are creation order).
 * Each entry gives what Windows 2000's own class 16 capture
 * (ObpCaptureHandleInformation) reads, at full width:
 *   Object               the entry's object header (its low three bits are
 *                        the attributes) + 0x18, OBJECT_HEADER.Body
 *   UniqueProcessId      HANDLE_TABLE.UniqueProcessId (+0x10)
 *   HandleValue          the handle ExEnumHandleTable reports
 *   GrantedAccess        the entry's second ULONG
 *   CreatorBackTraceIndex 0 -- Windows 2000's entries keep no creation trace
 *                        (its own class 16 reports 0 too)
 *   ObjectTypeIndex      OBJECT_TYPE.Index (+0x4C) of OBJECT_HEADER.Type (+0x08)
 *   HandleAttributes     the entry's low three bits
 * The Reserved fields are not written, as on XP. The handle the routine opened
 * to the device for this very query -- one a caller on Windows XP never has --
 * is not listed.
 *
 * ONE HANDLE OF ANOTHER PROCESS
 * -----------------------------
 * ExnReferenceProcessHandleObject looks one handle up the same way, the walk
 * stopping at it: what ObReferenceObjectByHandle does in the current
 * process's table, in any process's table, without attaching to the process.
 * exntos_imagename.c finds a process's image section by it
 * (EPROCESS.SectionHandle, a handle in the process's own table).
 *
 * The kill mutant is not exported: its address is read from
 * ObFindHandleForObject's own code -- the object it waits for with
 * KeWaitForSingleObject -- and accepted only as a mutant inside the kernel's
 * image. Then the whole mechanism is checked end to end before class 64 is
 * served: a handle to the running process is opened, and walking the running
 * process's table must find it once, with its object, access, attributes and
 * type index (ExnStartHandleInformation). On any other kernel class 64 keeps
 * Windows 2000's answer (STATUS_INVALID_INFO_CLASS).
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * Class 64's layout (x86).
 *--------------------------------------------------------------------------*/
#define EXTENDED_HANDLE_HEADER_BYTES        8
#define EXTENDED_HANDLE_NUMBER_OF_HANDLES   0x00
#define EXTENDED_HANDLE_ENTRY_BYTES         28
#define ENTRY_OBJECT                        0x00
#define ENTRY_UNIQUE_PROCESS_ID             0x04
#define ENTRY_HANDLE_VALUE                  0x08
#define ENTRY_GRANTED_ACCESS                0x0C
#define ENTRY_CREATOR_BACK_TRACE_INDEX      0x10    /* USHORT */
#define ENTRY_OBJECT_TYPE_INDEX             0x12    /* USHORT */
#define ENTRY_HANDLE_ATTRIBUTES             0x14
                                                    /* 0x18: Reserved, never written */

/*----------------------------------------------------------------------------
 * Windows 2000's kernel structures (5.0.2195), as its own code reads them.
 *--------------------------------------------------------------------------*/
#define EPROCESS_OBJECT_TABLE               0x128   /* ObFindHandleForObject     */
#define HANDLE_TABLE_UNIQUE_PROCESS_ID      0x010   /* ExSnapShotHandleTables     */
#define HANDLE_TABLE_LIST                   0x054   /* HandleTableList            */
#define HANDLE_ENTRY_OBJECT                 0       /* the header | attributes    */
#define HANDLE_ENTRY_GRANTED_ACCESS         1       /* (ULONG index)              */
#define HANDLE_ENTRY_ATTRIBUTES_MASK        0x7UL   /* OBJ_PROTECT_CLOSE | OBJ_INHERIT | OBJ_AUDIT_OBJECT_CLOSE */
#define HANDLE_VALUE_TAG_BITS               0x3UL   /* the two low bits of a handle value, which the
                                                       kernel ignores (EXHANDLE.TagBits) */

/* The kill mutant: a KMUTANT's DISPATCHER_HEADER (Type, Size in ULONGs). */
#define DISPATCHER_TYPE_MUTANT              2
#define DISPATCHER_SIZE_MUTANT              8       /* sizeof(KMUTANT) / 4        */
#define EXECUTIVE_WAIT_REASON               0       /* KWAIT_REASON Executive     */

/* Where ObFindHandleForObject's code is searched for the mutant it waits for. */
#define FIND_HANDLE_CODE_BYTES              0x40
#define X86_MOV_ESI_IMM32                   0xBE
#define X86_PUSH_EBX                        0x53
#define X86_PUSH_ESI                        0x56
#define X86_PUSH_IMM32                      0x68
#define X86_CALL_REL32                      0xE8

/* The process information class 5 snapshot's fields this file reads. */
#define PROCESS_ENTRY_BYTES                 0xB8
#define PROCESS_NEXT_ENTRY_OFFSET           0x00
#define PROCESS_CREATE_TIME                 0x20
#define PROCESS_UNIQUE_PROCESS_ID           0x44
#define PROCESS_HANDLE_COUNT                0x4C
#define EPROCESS_CREATE_TIME                0x088
#define EPROCESS_UNIQUE_PROCESS_ID          0x09C

/* SystemModuleInformation (class 11): where the kernel's image lies. */
#define SYSTEM_MODULE_INFORMATION_CLASS     11
#define MODULE_LIST_FIRST_ENTRY             4       /* after NumberOfModules      */
#define MODULE_ENTRY_IMAGE_BASE             0x08
#define MODULE_ENTRY_IMAGE_SIZE             0x0C
#define MODULE_LIST_FIRST_BYTES             0x4000
#define MODULE_LIST_MAXIMUM_BYTES           0x100000

#define PROCESS_QUERY_INFORMATION           0x00000400UL
#define EXNTOS_HANDLE_POOL_TAG              0x684E7845UL  /* 'ExNh' */
#define CAPTURE_ATTEMPTS                    4       /* handles may keep appearing */

static PVOID g_killMutant;                /* ObpInitKillMutant, or NULL: class 64 not served */

static ULONG ReadUlong(const UCHAR *base, ULONG offset) { return *(const ULONG *)(base + offset); }
static LONGLONG ReadLonglong(const UCHAR *base, ULONG offset) { return *(const LONGLONG *)(base + offset); }
static void WriteUlong(UCHAR *base, ULONG offset, ULONG value) { *(ULONG *)(base + offset) = value; }
static void WriteUshort(UCHAR *base, ULONG offset, USHORT value) { *(USHORT *)(base + offset) = value; }

/*----------------------------------------------------------------------------
 * One handle as class 64 gives it, from a locked Windows 2000 entry.
 *--------------------------------------------------------------------------*/
static void CaptureEntry(UCHAR *answerEntry, const ULONG *handleEntry, ULONG processId, ULONG handleValue)
{
    const UCHAR *header = (const UCHAR *)(handleEntry[HANDLE_ENTRY_OBJECT] & ~HANDLE_ENTRY_ATTRIBUTES_MASK);
    const UCHAR *type = *(const UCHAR *const *)(header + OBJECT_HEADER_TYPE);
    WriteUlong(answerEntry, ENTRY_OBJECT, (ULONG)(ULONG_PTR)(header + OBJECT_HEADER_BODY));
    WriteUlong(answerEntry, ENTRY_UNIQUE_PROCESS_ID, processId);
    WriteUlong(answerEntry, ENTRY_HANDLE_VALUE, handleValue);
    WriteUlong(answerEntry, ENTRY_GRANTED_ACCESS, handleEntry[HANDLE_ENTRY_GRANTED_ACCESS]);
    WriteUshort(answerEntry, ENTRY_CREATOR_BACK_TRACE_INDEX, 0);
    WriteUshort(answerEntry, ENTRY_OBJECT_TYPE_INDEX, (USHORT)ReadUlong(type, OBJECT_TYPE_INDEX));
    WriteUlong(answerEntry, ENTRY_HANDLE_ATTRIBUTES, handleEntry[HANDLE_ENTRY_OBJECT] & HANDLE_ENTRY_ATTRIBUTES_MASK);
}

/* What ExEnumHandleTable's callback fills: every handle counted, the first
   `Capacity` captured. */
typedef struct _CAPTURE_CONTEXT {
    UCHAR  *Entries;
    ULONG   Capacity;
    ULONG   Count;
    ULONG   ProcessId;                    /* the table's */
    ULONG   SkippedObject;                /* the query's own device file object, not listed */
} CAPTURE_CONTEXT;

/* EX_ENUMERATE_HANDLE_ROUTINE: called with the table and the entry locked.
   FALSE: go on with the next handle. */
static BOOLEAN __stdcall CaptureHandle(PVOID handleTableEntry, HANDLE handle, PVOID parameter)
{
    CAPTURE_CONTEXT *context = (CAPTURE_CONTEXT *)parameter;
    ULONG header = ((const ULONG *)handleTableEntry)[HANDLE_ENTRY_OBJECT] & ~HANDLE_ENTRY_ATTRIBUTES_MASK;
    if (context->SkippedObject != 0 && header + OBJECT_HEADER_BODY == context->SkippedObject)
        return FALSE;                                     /* the routine's handle to the device */
    if (context->Count < context->Capacity)
        CaptureEntry(context->Entries + context->Count * EXTENDED_HANDLE_ENTRY_BYTES,
                     (const ULONG *)handleTableEntry, context->ProcessId, (ULONG)(ULONG_PTR)handle);
    context->Count++;
    return FALSE;
}

/* A process's handles into `context`, as ObFindHandleForObject reaches a
   process's table. The caller holds the kill mutant. */
static void CaptureProcessHandles(const UCHAR *process, CAPTURE_CONTEXT *context)
{
    const UCHAR *table = *(const UCHAR *const *)(process + EPROCESS_OBJECT_TABLE);
    const UCHAR *list;
    if (table == NULL) return;                            /* the process has ended   */
    list = table + HANDLE_TABLE_LIST;
    if (*(const UCHAR *const *)list == list) return;      /* the table is being destroyed */
    context->ProcessId = ReadUlong(table, HANDLE_TABLE_UNIQUE_PROCESS_ID);
    ExEnumHandleTable((PVOID)table, CaptureHandle, context, NULL);
}

static void AcquireKillMutant(void)
{
    KeEnterCriticalRegion();
    KeWaitForSingleObject(g_killMutant, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
}

static void ReleaseKillMutant(void)
{
    KeReleaseMutant(g_killMutant, 0, FALSE, FALSE);
    KeLeaveCriticalRegion();
}

/*----------------------------------------------------------------------------
 * One handle of another process -- what Windows 2000's own
 * ObReferenceObjectByHandle finds in the current process's table, found in
 * any process's table without attaching to it (exntos_imagename.c looks up
 * a process's EPROCESS.SectionHandle this way).
 *--------------------------------------------------------------------------*/
/* What ExEnumHandleTable's callback looks for. */
typedef struct _HANDLE_LOOKUP_CONTEXT {
    ULONG   HandleValue;                  /* the handle sought, without tag bits */
    PVOID   ObjectType;                   /* the type its object must have       */
    PVOID   Object;                       /* found: its body, referenced; or NULL */
} HANDLE_LOOKUP_CONTEXT;

/* EX_ENUMERATE_HANDLE_ROUTINE: called with the table and the entry locked,
   handle values in increasing order. TRUE stops the walk -- at the handle
   sought, or past it when the process has no such handle. */
static BOOLEAN __stdcall LookUpHandle(PVOID handleTableEntry, HANDLE handle, PVOID parameter)
{
    HANDLE_LOOKUP_CONTEXT *context = (HANDLE_LOOKUP_CONTEXT *)parameter;
    ULONG handleValue = (ULONG)(ULONG_PTR)handle;
    if (handleValue < context->HandleValue) return FALSE;
    if (handleValue == context->HandleValue) {
        const UCHAR *header = (const UCHAR *)(((const ULONG *)handleTableEntry)[HANDLE_ENTRY_OBJECT] &
                                              ~HANDLE_ENTRY_ATTRIBUTES_MASK);
        if (*(PVOID const *)(header + OBJECT_HEADER_TYPE) == context->ObjectType) {
            context->Object = (PVOID)(header + OBJECT_HEADER_BODY);
            ObfReferenceObject(context->Object);            /* while the locked entry still holds it */
        }
    }
    return TRUE;
}

PVOID ExnReferenceProcessHandleObject(PVOID process, HANDLE handle, PVOID objectType)
{
    HANDLE_LOOKUP_CONTEXT context;
    const UCHAR *table, *list;
    if (g_killMutant == NULL || objectType == NULL ||
        ((ULONG)(ULONG_PTR)handle & ~HANDLE_VALUE_TAG_BITS) == 0)
        return NULL;
    context.HandleValue = (ULONG)(ULONG_PTR)handle & ~HANDLE_VALUE_TAG_BITS;
    context.ObjectType = objectType;
    context.Object = NULL;
    /* As CaptureProcessHandles reaches a table: under the kill mutant, so
       that a dying process cannot destroy it meanwhile. */
    AcquireKillMutant();
    table = *(const UCHAR *const *)((const UCHAR *)process + EPROCESS_OBJECT_TABLE);
    if (table != NULL) {
        list = table + HANDLE_TABLE_LIST;
        if (*(const UCHAR *const *)list != list)
            ExEnumHandleTable((PVOID)table, LookUpHandle, &context, NULL);
    }
    ReleaseKillMutant();
    return context.Object;
}

/*----------------------------------------------------------------------------
 * Finding and checking the kill mutant.
 *--------------------------------------------------------------------------*/
/* Is `address` inside the kernel's own image (the first module of
   SystemModuleInformation)? */
static BOOLEAN InsideKernelImage(ULONG_PTR address)
{
    ULONG size = MODULE_LIST_FIRST_BYTES;
    while (size <= MODULE_LIST_MAXIMUM_BYTES) {
        UCHAR *modules = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, size, EXNTOS_HANDLE_POOL_TAG);
        ULONG used = 0;
        NTSTATUS status;
        BOOLEAN inside;
        if (modules == NULL) return FALSE;
        status = ZwQuerySystemInformation(SYSTEM_MODULE_INFORMATION_CLASS, modules, size, &used);
        if (NT_SUCCESS(status)) {
            ULONG base = ReadUlong(modules, MODULE_LIST_FIRST_ENTRY + MODULE_ENTRY_IMAGE_BASE);
            ULONG imageSize = ReadUlong(modules, MODULE_LIST_FIRST_ENTRY + MODULE_ENTRY_IMAGE_SIZE);
            inside = ReadUlong(modules, 0) != 0 && address >= base && address - base < imageSize;
            ExFreePool(modules);
            return inside;
        }
        ExFreePool(modules);
        if (status != STATUS_INFO_LENGTH_MISMATCH) return FALSE;
        size *= 2;
    }
    return FALSE;
}

/* The mutant ObFindHandleForObject waits for: "mov esi, MUTANT / push ebx /
   push esi / call KeWaitForSingleObject" (Windows 2000's code), or
   "push MUTANT / call KeWaitForSingleObject". NULL when neither is there. */
static PVOID FindKillMutant(void)
{
    const UCHAR *code = (const UCHAR *)ObFindHandleForObject;
    const UCHAR *wait = (const UCHAR *)KeWaitForSingleObject;
    ULONG offset;
    for (offset = 0; offset + 13 <= FIND_HANDLE_CODE_BYTES; offset++) {
        const UCHAR *call = NULL;
        ULONG mutant = 0;
        if (code[offset] == X86_MOV_ESI_IMM32 && code[offset + 5] == X86_PUSH_EBX &&
            code[offset + 6] == X86_PUSH_ESI && code[offset + 7] == X86_CALL_REL32) {
            mutant = ReadUlong(code, offset + 1);
            call = code + offset + 7;
        } else if (code[offset] == X86_PUSH_IMM32 && code[offset + 5] == X86_CALL_REL32) {
            mutant = ReadUlong(code, offset + 1);
            call = code + offset + 5;
        }
        if (call != NULL && call + 5 + (LONG)ReadUlong(call, 1) == wait)
            return (PVOID)(ULONG_PTR)mutant;
    }
    return NULL;
}

/* A KMUTANT inside the kernel's image? */
static BOOLEAN IsKernelMutant(const UCHAR *candidate)
{
    return candidate != NULL && InsideKernelImage((ULONG_PTR)candidate) &&
           candidate[0] == DISPATCHER_TYPE_MUTANT && candidate[2] == DISPATCHER_SIZE_MUTANT;
}

/* The object type `type` named `name` (a NUL-terminated wide string)? */
BOOLEAN ExnObjectTypeNamed(const UCHAR *type, const WCHAR *name)
{
    const UNICODE_STRING *typeName;
    ULONG index, length = 0;
    if (type == NULL) return FALSE;
    typeName = (const UNICODE_STRING *)(type + OBJECT_TYPE_NAME);
    while (name[length] != 0) length++;
    if (typeName->Buffer == NULL || typeName->Length != length * sizeof(WCHAR)) return FALSE;
    for (index = 0; index < length; index++)
        if (typeName->Buffer[index] != name[index]) return FALSE;
    return TRUE;
}

/* End to end: a handle opened to the running process must be found once by
   walking the running process's table, with its object, its access, no
   attributes and the process type's index. */
static BOOLEAN HandleWalkVerified(void)
{
    static const WCHAR processTypeName[] = { 'P','r','o','c','e','s','s', 0 };
    UCHAR *process = (UCHAR *)IoGetCurrentProcess();
    const UCHAR *processType = (const UCHAR *)PsProcessType;
    const UCHAR *table = *(const UCHAR *const *)(process + EPROCESS_OBJECT_TABLE);
    UCHAR *entries;
    CAPTURE_CONTEXT context;
    HANDLE handle = NULL;
    ULONG index, found = 0, capacity;
    BOOLEAN verified = FALSE;

    if (table == NULL || !ExnObjectTypeNamed(processType, processTypeName) ||
        ExnObjectTypeOf(process) != (PVOID)processType ||
        ReadUlong(table, HANDLE_TABLE_UNIQUE_PROCESS_ID) != (ULONG)(ULONG_PTR)PsGetCurrentProcessId())
        return FALSE;
    if (!NT_SUCCESS(ObOpenObjectByPointer(process, 0, NULL, PROCESS_QUERY_INFORMATION, (PVOID)processType,
                                          KERNEL_MODE, &handle)))
        return FALSE;

    /* Count the running process's handles, then capture them with room for
       more. */
    AcquireKillMutant();
    context.Entries = NULL;
    context.Capacity = 0;
    context.Count = 0;
    context.SkippedObject = 0;
    CaptureProcessHandles(process, &context);
    ReleaseKillMutant();
    capacity = context.Count + 64;
    entries = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, capacity * EXTENDED_HANDLE_ENTRY_BYTES,
                                             EXNTOS_HANDLE_POOL_TAG);
    if (entries != NULL) {
        context.Entries = entries;
        context.Capacity = capacity;
        context.Count = 0;
        AcquireKillMutant();
        CaptureProcessHandles(process, &context);
        ReleaseKillMutant();
        for (index = 0; index < context.Count && index < capacity; index++) {
            const UCHAR *entry = entries + index * EXTENDED_HANDLE_ENTRY_BYTES;
            if (ReadUlong(entry, ENTRY_HANDLE_VALUE) != (ULONG)(ULONG_PTR)handle) continue;
            found++;
            verified = ReadUlong(entry, ENTRY_OBJECT) == (ULONG)(ULONG_PTR)process &&
                       ReadUlong(entry, ENTRY_UNIQUE_PROCESS_ID) == (ULONG)(ULONG_PTR)PsGetCurrentProcessId() &&
                       ReadUlong(entry, ENTRY_GRANTED_ACCESS) == PROCESS_QUERY_INFORMATION &&
                       ReadUlong(entry, ENTRY_HANDLE_ATTRIBUTES) == 0 &&
                       *(const USHORT *)(entry + ENTRY_OBJECT_TYPE_INDEX) ==
                           (USHORT)ReadUlong(processType, OBJECT_TYPE_INDEX);
        }
        ExFreePool(entries);
    }
    ZwClose(handle);
    return verified && found == 1;
}

BOOLEAN ExnHandleInformationAvailable(void)
{
    return g_killMutant != NULL;
}

void ExnStartHandleInformation(void)
{
    PVOID mutant = FindKillMutant();
    if (!IsKernelMutant((const UCHAR *)mutant)) return;
    g_killMutant = mutant;
    if (!HandleWalkVerified())
        g_killMutant = NULL;                              /* class 64 keeps Windows 2000's answer */
}

/*----------------------------------------------------------------------------
 * The processes of one class 5 snapshot, each referenced (NULL where it has
 * ended or its id was reused). Returns how many entries `processes` has, and
 * in *handleEstimate the handles they held; 0 when the snapshot cannot be had.
 *--------------------------------------------------------------------------*/
static ULONG ReferenceSnapshotProcesses(PVOID **processes, ULONG *handleEstimate)
{
    ULONG snapshotBytes = 0, offset, count = 0, index;
    UCHAR *snapshot = ExnTakeProcessSnapshot(&snapshotBytes);
    PVOID *referenced;

    *processes = NULL;
    *handleEstimate = 0;
    if (snapshot == NULL) return 0;
    if (!ExnProcessSnapshotReadable(snapshot, snapshotBytes)) {
        ExFreePool(snapshot);
        return 0;
    }
    for (offset = 0;; ) {                                 /* count the entries */
        count++;
        if (ReadUlong(snapshot + offset, PROCESS_NEXT_ENTRY_OFFSET) == 0) break;
        offset += ReadUlong(snapshot + offset, PROCESS_NEXT_ENTRY_OFFSET);
    }
    referenced = (PVOID *)ExAllocatePoolWithTag(PAGED_POOL, count * sizeof(PVOID), EXNTOS_HANDLE_POOL_TAG);
    if (referenced == NULL) {
        ExFreePool(snapshot);
        return 0;
    }
    for (offset = 0, index = 0; index < count; index++) {
        const UCHAR *entry = snapshot + offset;
        ULONG processId = ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID);
        PVOID object = NULL;
        referenced[index] = NULL;
        *handleEstimate += ReadUlong(entry, PROCESS_HANDLE_COUNT);
        if (processId != 0 && NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &object))) {
            const UCHAR *process = (const UCHAR *)object;
            if (ReadUlong(process, EPROCESS_UNIQUE_PROCESS_ID) == processId &&
                ReadLonglong(process, EPROCESS_CREATE_TIME) == ReadLonglong(entry, PROCESS_CREATE_TIME))
                referenced[index] = object;
            else
                ObfDereferenceObject(object);
        }
        offset += ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
    }
    ExFreePool(snapshot);
    *processes = referenced;
    return count;
}

static void DereferenceProcesses(PVOID *processes, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++)
        if (processes[index] != NULL) ObfDereferenceObject(processes[index]);
    ExFreePool(processes);
}

/*----------------------------------------------------------------------------
 * The query, as Windows XP's NtQuerySystemInformation answers class 64 for a
 * caller in `requestorMode`.
 *--------------------------------------------------------------------------*/
NTSTATUS ExnQueryExtendedHandleInformation(const EXNTOS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller)
{
    UCHAR *answer = (UCHAR *)request->SystemInformation;
    ULONG length = request->SystemInformationLength, capacity, room, processCount, estimate, index, stored;
    ULONG required;
    PVOID *processes;
    CAPTURE_CONTEXT context;
    NTSTATUS status;
    int attempt;

    if (g_killMutant == NULL) return STATUS_INVALID_INFO_CLASS;   /* Windows 2000's own answer */

    if (caller->RequestorMode != KERNEL_MODE) {
        __try {
            ProbeForWrite(answer, length, sizeof(ULONG));
            if (request->ReturnLength != NULL) ProbeForWrite(request->ReturnLength, sizeof(ULONG), sizeof(UCHAR));
        } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
            return (NTSTATUS)_exception_code();
        }
    }

    /* Not even the header: nothing counted, nothing written. */
    if (length < EXTENDED_HANDLE_HEADER_BYTES) {
        status = STATUS_INFO_LENGTH_MISMATCH;
        if (request->ReturnLength != NULL) {
            __try {
                *request->ReturnLength = 0;
            } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
                status = (NTSTATUS)_exception_code();
            }
        }
        return status;
    }

    processCount = ReferenceSnapshotProcesses(&processes, &estimate);
    if (processCount == 0) return STATUS_INSUFFICIENT_RESOURCES;

    /* Capture into kernel memory first (the caller's buffer is written only
       once every lock is released): room for what the caller's buffer holds,
       but no more than the handles there are and some to spare. */
    capacity = (length - EXTENDED_HANDLE_HEADER_BYTES) / EXTENDED_HANDLE_ENTRY_BYTES;
    room = estimate + estimate / 4 + 64;
    context.Entries = NULL;
    context.Count = 0;
    context.SkippedObject = (ULONG)(ULONG_PTR)caller->DeviceFileObject;
    status = STATUS_SUCCESS;
    for (attempt = 0; attempt < CAPTURE_ATTEMPTS; attempt++) {
        context.Capacity = capacity < room ? capacity : room;
        context.Entries = context.Capacity != 0
            ? (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, context.Capacity * EXTENDED_HANDLE_ENTRY_BYTES,
                                             EXNTOS_HANDLE_POOL_TAG)
            : NULL;
        if (context.Capacity != 0 && context.Entries == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        context.Count = 0;
        AcquireKillMutant();
        for (index = 0; index < processCount; index++)
            if (processes[index] != NULL) CaptureProcessHandles((const UCHAR *)processes[index], &context);
        ReleaseKillMutant();
        /* Everything that fits the caller's buffer captured: done. Otherwise
           more handles appeared than estimated -- again, with room for them. */
        if (context.Count <= context.Capacity || context.Capacity == capacity) break;
        if (context.Entries != NULL) ExFreePool(context.Entries);
        context.Entries = NULL;
        room = context.Count + context.Count / 4 + 64;
    }
    DereferenceProcesses(processes, processCount);
    if (status != STATUS_SUCCESS || (context.Count > context.Capacity && context.Capacity != capacity)) {
        if (context.Entries != NULL) ExFreePool(context.Entries);
        return status != STATUS_SUCCESS ? status : STATUS_INSUFFICIENT_RESOURCES;
    }

    /* The answer: every handle counted, those that fit written field by field
       (the Reserved fields keep the caller's bytes, as on XP). */
    stored = context.Count < context.Capacity ? context.Count : context.Capacity;
    required = EXTENDED_HANDLE_HEADER_BYTES + context.Count * EXTENDED_HANDLE_ENTRY_BYTES;
    status = required > length ? STATUS_INFO_LENGTH_MISMATCH : STATUS_SUCCESS;
    __try {
        WriteUlong(answer, EXTENDED_HANDLE_NUMBER_OF_HANDLES, context.Count);
        for (index = 0; index < stored; index++) {
            const UCHAR *source = context.Entries + index * EXTENDED_HANDLE_ENTRY_BYTES;
            UCHAR *target = answer + EXTENDED_HANDLE_HEADER_BYTES + index * EXTENDED_HANDLE_ENTRY_BYTES;
            WriteUlong(target, ENTRY_OBJECT, ReadUlong(source, ENTRY_OBJECT));
            WriteUlong(target, ENTRY_UNIQUE_PROCESS_ID, ReadUlong(source, ENTRY_UNIQUE_PROCESS_ID));
            WriteUlong(target, ENTRY_HANDLE_VALUE, ReadUlong(source, ENTRY_HANDLE_VALUE));
            WriteUlong(target, ENTRY_GRANTED_ACCESS, ReadUlong(source, ENTRY_GRANTED_ACCESS));
            WriteUshort(target, ENTRY_CREATOR_BACK_TRACE_INDEX,
                        *(const USHORT *)(source + ENTRY_CREATOR_BACK_TRACE_INDEX));
            WriteUshort(target, ENTRY_OBJECT_TYPE_INDEX, *(const USHORT *)(source + ENTRY_OBJECT_TYPE_INDEX));
            WriteUlong(target, ENTRY_HANDLE_ATTRIBUTES, ReadUlong(source, ENTRY_HANDLE_ATTRIBUTES));
        }
        if (request->ReturnLength != NULL) *request->ReturnLength = required;
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    if (context.Entries != NULL) ExFreePool(context.Entries);
    return status;
}
