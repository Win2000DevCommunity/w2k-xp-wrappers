/*============================================================================
 * exntos_xpio.c -- Windows XP's I/O manager exports for drivers built for
 *                  Windows XP: IoSetCompletionRoutineEx,
 *                  IoFreeErrorLogEntry and IoQueryFileDosDeviceName.
 *
 * WHY
 * ---
 * Three routines Windows XP's kernel added for drivers, which drivers built
 * for it import by name:
 *   IoSetCompletionRoutineEx  a completion routine that cannot run after its
 *                             driver unloaded (the driver's device object is
 *                             kept referenced while the routine runs);
 *   IoFreeErrorLogEntry       gives back an error log entry a driver
 *                             allocated (IoAllocateErrorLogEntry) and then
 *                             decided not to write;
 *   IoQueryFileDosDeviceName  a file object's name as a program sees it
 *                             ("C:\dir\file", "\\server\share\file") rather
 *                             than the kernel's ("\Device\HarddiskVolume1\
 *                             dir\file") -- what virus scanners and backup
 *                             filters log.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * IoSetCompletionRoutineEx(DeviceObject, Irp, Routine, Context, OnSuccess,
 *   OnError, OnCancel) allocates a 12-byte block from nonpaged pool (tag
 *   'IoUs') holding the device object, the context and the routine, and sets
 *   the IRP's next stack location as IoSetCompletionRoutine does -- with
 *   IopUnloadSafeCompletion as the routine and the block as its context, the
 *   control byte SL_INVOKE_ON_SUCCESS / _ON_ERROR / _ON_CANCEL from the three
 *   booleans. STATUS_INSUFFICIENT_RESOURCES when the block cannot be had.
 *   IopUnloadSafeCompletion(DeviceObject, Irp, Block): references the block's
 *   device object, calls Block->Routine(DeviceObject, Irp, Block->Context),
 *   dereferences the device object, frees the block, returns the routine's
 *   answer.
 *
 * IoFreeErrorLogEntry(Entry): the I/O manager's header lies 0x20 bytes in
 *   front of the packet (ERROR_LOG_ENTRY: Type, Size, ListEntry, DeviceObject
 *   at +0x0C, DriverObject at +0x10, TimeStamp); the routine dereferences the
 *   device object and the driver object when set, takes the entry's Size
 *   back from the kernel's count of error log memory in use
 *   (IopErrorLogAllocation), and frees the entry.
 *
 * IoQueryFileDosDeviceName(FileObject, &NameInformation) allocates a paged
 *   buffer (tag 'IoDn', 200 bytes to start with, larger while the name does
 *   not fit) and fills it through IopQueryNameInternal with the DOS name:
 *     - the volume's part: "\" for a network file system's file object (its
 *       device of type FILE_DEVICE_NETWORK_FILE_SYSTEM), otherwise
 *       IoVolumeDeviceToDosName ("C:"), and when that fails the device's own
 *       name (ObQueryNameString of the device object);
 *     - the file's part: the file system's FileNameInformation -- through
 *       IoQueryFileInformation for a file object opened for asynchronous
 *       I/O, through IopGetFileInformation (an IRP sent without taking the
 *       file object's lock, which the caller may hold) for a synchronous one;
 *       a file system that does not answer the class (invalid parameter,
 *       invalid device request, not implemented, invalid class) gives "\";
 *       a name that does not start with "\" is STATUS_OBJECT_PATH_INVALID;
 *     - OBJECT_NAME_INFORMATION with the name right behind it, terminated,
 *       MaximumLength counting the terminator.
 *   The caller frees the buffer (ExFreePool).
 *
 * ON WINDOWS 2000
 * ---------------
 * IoSetCompletionRoutineEx: the same code; Windows 2000's IRP and stack
 * location are XP's.
 *
 * IoFreeErrorLogEntry: Windows 2000's error log entries are XP's (its
 * IopAllocateErrorLogEntry builds the same header and references the device
 * and driver objects), but Windows 2000 changes its count of error log memory
 * under a spin lock, IopErrorLogAllocationLock, on a multiprocessor kernel
 * and at DISPATCH_LEVEL on a uniprocessor one -- where Windows XP uses an
 * interlocked add. The count and the lock are read out of Windows 2000's own
 * IopAllocateErrorLogEntry, which IoAllocateErrorLogEntry calls:
 *     uniprocessor    call [KeRaiseIrqlToDpcLevel]
 *                     ...
 *                     cmp  dword ptr [IopErrorLogAllocation], 1000h
 *                     ...
 *                     add  dword ptr [IopErrorLogAllocation], esi
 *     multiprocessor  mov  ecx, IopErrorLogAllocationLock
 *                     call [KfAcquireSpinLock]
 *                     (the same compare and add)
 * (Update Rollup 1's kernels, all four, and the SP4 kernel), and the entry's
 * size is taken back the same way: under that lock, or at DISPATCH_LEVEL.
 * When the code is not found in that shape, the export is withheld.
 *
 * IoQueryFileDosDeviceName: Windows XP's code. IoVolumeDeviceToDosName is
 * Windows 2000's own export (it asks the mount manager, as on XP). Windows
 * 2000's IopQueryName is XP's IopQueryNameInternal without the DOS part, and
 * its IopGetFileName is XP's IopGetFileInformation for FileNameInformation:
 * the same IRP (IRP_SYNCHRONOUS_API | IRP_OB_QUERY_NAME | IRP_BUFFERED_IO,
 * the caller's buffer as the system buffer, queued to the calling thread),
 * which Windows 2000's completion handles as it handles its own. The IRP is
 * queued to the thread with Windows 2000's exported IoQueueThreadIrp.
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * The I/O manager's structures, at their x86 offsets (Windows 2000 and
 * Windows XP alike).
 *--------------------------------------------------------------------------*/
/* IRP */
#define IRP_FLAGS                       0x08
#define IRP_TAIL_THREAD                 0x50    /* Tail.Overlay.Thread                */
#define IRP_USER_IOSB                   0x28
#define IRP_USER_EVENT                  0x2C
#define IRP_USER_APC_ROUTINE            0x30    /* Overlay.AsynchronousParameters     */
#define IRP_ORIGINAL_FILE_OBJECT        0x64    /* Tail.Overlay.OriginalFileObject    */
#define IRP_SYNCHRONOUS_API             0x00000004UL
#define IRP_BUFFERED_IO                 0x00000010UL
#define IRP_OB_QUERY_NAME               0x00001000UL

/* IO_STACK_LOCATION: 0x24 bytes; the next location is the one below the
   current. */
#define STACK_LOCATION_BYTES            0x24
#define STACK_MAJOR_FUNCTION            0x00
#define STACK_CONTROL_BYTE              0x03
#define STACK_QUERY_FILE_LENGTH         0x04    /* Parameters.QueryFile.Length               */
#define STACK_QUERY_FILE_CLASS          0x08    /* Parameters.QueryFile.FileInformationClass */
#define STACK_COMPLETION_ROUTINE        0x1C
#define STACK_COMPLETION_CONTEXT        0x20
#define SL_INVOKE_ON_CANCEL             0x20
#define SL_INVOKE_ON_SUCCESS            0x40
#define SL_INVOKE_ON_ERROR              0x80
#define IRP_MJ_QUERY_INFORMATION        0x05

/* FILE_OBJECT and DEVICE_OBJECT */
#define FILE_OBJECT_DEVICE_OBJECT       0x04
#define FILE_OBJECT_FLAGS               0x2C
#define FO_SYNCHRONOUS_IO               0x00000002UL
#define DEVICE_OBJECT_DEVICE_TYPE       0x2C
#define DEVICE_OBJECT_STACK_SIZE        0x30    /* CCHAR */
#define FILE_DEVICE_NETWORK_FILE_SYSTEM 0x00000014UL

/* ERROR_LOG_ENTRY, 0x20 bytes in front of the packet a driver fills. */
#define ERROR_LOG_ENTRY_BYTES           0x20
#define ERROR_LOG_ENTRY_SIZE            0x02    /* USHORT: header and packet  */
#define ERROR_LOG_ENTRY_DEVICE_OBJECT   0x0C
#define ERROR_LOG_ENTRY_DRIVER_OBJECT   0x10
#define ERROR_LOG_ALLOCATION_LIMIT      0x1000  /* what IopAllocateErrorLogEntry compares with */

/* Status values beyond exntos.h's. */
#define STATUS_PENDING_VALUE            ((NTSTATUS)0x00000103L)
#define STATUS_BUFFER_OVERFLOW_VALUE    ((NTSTATUS)0x80000005L)
#define STATUS_NOT_IMPLEMENTED_VALUE    ((NTSTATUS)0xC0000002L)
#define STATUS_OBJECT_PATH_INVALID_VALUE ((NTSTATUS)0xC0000039L)

#define FILE_NAME_INFORMATION_CLASS     9       /* FILE_INFORMATION_CLASS FileNameInformation */
#define FILE_NAME_INFORMATION_HEADER    4       /* ULONG FileNameLength before the name */

#define UNLOAD_SAFE_COMPLETION_TAG      0x73556F49UL    /* "IoUs" */
#define DOS_DEVICE_NAME_TAG             0x6E446F49UL    /* "IoDn" */
#define QUERY_NAME_TAG                  0x20206F49UL    /* "Io  " */
#define DOS_DEVICE_NAME_FIRST_GUESS     200             /* bytes: Windows XP's first buffer */

typedef NTSTATUS (__stdcall *IO_COMPLETION_ROUTINE)(PVOID deviceObject, PVOID irp, PVOID context);

/* Windows 2000's kernel exports this file uses beyond exntos.h's. */
__declspec(dllimport) NTSTATUS __stdcall IoVolumeDeviceToDosName(PVOID volumeDeviceObject, UNICODE_STRING *dosName);
__declspec(dllimport) NTSTATUS __stdcall IoQueryFileInformation(PVOID fileObject, ULONG fileInformationClass,
                                                                ULONG length, PVOID fileInformation,
                                                                ULONG *returnedLength);
__declspec(dllimport) PVOID    __stdcall IoGetRelatedDeviceObject(PVOID fileObject);
__declspec(dllimport) PVOID    __stdcall IoAllocateIrp(CHAR stackSize, BOOLEAN chargeQuota);
__declspec(dllimport) void     __stdcall IoQueueThreadIrp(PVOID irp);
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PVOID deviceObject, PVOID irp);

static UCHAR *NextStackLocation(PVOID irp)
{
    return *(UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION) - STACK_LOCATION_BYTES;
}

/*============================================================================
 * IoSetCompletionRoutineEx.
 *==========================================================================*/
typedef struct _EXN_UNLOAD_SAFE_COMPLETION {
    PVOID                 DeviceObject;         /* kept referenced while the routine runs */
    PVOID                 Context;              /* the driver's own context               */
    IO_COMPLETION_ROUTINE CompletionRoutine;    /* the driver's routine                   */
} EXN_UNLOAD_SAFE_COMPLETION;

/* Windows XP's IopUnloadSafeCompletion: the routine the I/O manager calls. */
static NTSTATUS __stdcall UnloadSafeCompletion(PVOID deviceObject, PVOID irp, PVOID context)
{
    EXN_UNLOAD_SAFE_COMPLETION *block = (EXN_UNLOAD_SAFE_COMPLETION *)context;
    NTSTATUS status;
    ObfReferenceObject(block->DeviceObject);
    status = block->CompletionRoutine(deviceObject, irp, block->Context);
    ObfDereferenceObject(block->DeviceObject);
    ExFreePool(block);
    return status;
}

NTSTATUS __stdcall ExnIoSetCompletionRoutineEx(PVOID deviceObject, PVOID irp, PVOID completionRoutine, PVOID context,
                                               BOOLEAN invokeOnSuccess, BOOLEAN invokeOnError,
                                               BOOLEAN invokeOnCancel)
{
    EXN_UNLOAD_SAFE_COMPLETION *block;
    UCHAR *nextLocation, control;

    block = (EXN_UNLOAD_SAFE_COMPLETION *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*block),
                                                                UNLOAD_SAFE_COMPLETION_TAG);
    if (block == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    block->DeviceObject = deviceObject;
    block->Context = context;
    block->CompletionRoutine = (IO_COMPLETION_ROUTINE)completionRoutine;

    /* IoSetCompletionRoutine, with Windows XP's routine and the block. */
    nextLocation = NextStackLocation(irp);
    *(PVOID *)(nextLocation + STACK_COMPLETION_ROUTINE) = (PVOID)UnloadSafeCompletion;
    *(PVOID *)(nextLocation + STACK_COMPLETION_CONTEXT) = block;
    control = 0;
    if (invokeOnSuccess) control = SL_INVOKE_ON_SUCCESS;
    if (invokeOnError) control |= SL_INVOKE_ON_ERROR;
    if (invokeOnCancel) control |= SL_INVOKE_ON_CANCEL;
    nextLocation[STACK_CONTROL_BYTE] = control;
    return STATUS_SUCCESS;
}

/*============================================================================
 * IoFreeErrorLogEntry.
 *==========================================================================*/
static volatile LONG *g_errorLogAllocation;     /* IopErrorLogAllocation              */
static KSPIN_LOCK    *g_errorLogAllocationLock; /* its lock (multiprocessor kernels) */

/* Read the count and the lock out of IopAllocateErrorLogEntry (see the top of
   the file). `allocate` is the kernel's exported IoAllocateErrorLogEntry. */
#define CODE_SCAN_BYTES                 0x120
static void LearnErrorLogAllocation(const UCHAR *allocate)
{
    UNICODE_STRING name;
    PVOID raiseToDpc, acquireSpinLock;
    const UCHAR *internal = NULL, *code;
    ULONG offset, lockAddress = 0, counterAddress = 0;
    BOOLEAN sawLevelChange = FALSE;

    if (allocate == NULL) return;
    RtlInitUnicodeString(&name, L"KeRaiseIrqlToDpcLevel");
    raiseToDpc = MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"KfAcquireSpinLock");
    acquireSpinLock = MmGetSystemRoutineAddress(&name);

    /* IoAllocateErrorLogEntry: the first direct call is to the allocator. */
    for (offset = 0; offset < 0x40; offset++) {
        if (allocate[offset] == 0xE8) {                                 /* call rel32 */
            internal = allocate + offset + 5 + *(const LONG *)(allocate + offset + 1);
            break;
        }
        if (allocate[offset] == 0xC2 || allocate[offset] == 0xC3) break; /* ret: no call */
    }
    if (internal == NULL || !MmIsAddressValid((PVOID)internal)) return;

    code = internal;
    for (offset = 0; offset + 18 <= CODE_SCAN_BYTES; offset++) {
        /* call dword ptr [import slot] -- KeRaiseIrqlToDpcLevel, or
           KfAcquireSpinLock with the lock in ECX just before it. The slot
           is read only once it is known to be there: these bytes may also
           lie inside another instruction. */
        if (code[offset] == 0xFF && code[offset + 1] == 0x15 && !sawLevelChange) {
            PVOID *slot = *(PVOID *const *)(code + offset + 2);
            PVOID target;
            if (!MmIsAddressValid(slot)) continue;
            target = *slot;
            if (target != NULL && target == raiseToDpc) {
                sawLevelChange = TRUE;
            } else if (target != NULL && target == acquireSpinLock && offset >= 5 && code[offset - 5] == 0xB9) {
                lockAddress = *(const ULONG *)(code + offset - 4);      /* mov ecx, imm32 */
                sawLevelChange = TRUE;
            }
            continue;
        }
        /* cmp dword ptr [counter], 1000h */
        if (sawLevelChange && code[offset] == 0x81 && code[offset + 1] == 0x3D &&
            *(const ULONG *)(code + offset + 6) == ERROR_LOG_ALLOCATION_LIMIT) {
            counterAddress = *(const ULONG *)(code + offset + 2);
            /* and the add that follows names the same counter:
               ja short ; add dword ptr [counter], reg */
            if (code[offset + 10] == 0x77 && code[offset + 12] == 0x01 && (code[offset + 13] & 0xC7) == 0x05 &&
                *(const ULONG *)(code + offset + 14) == counterAddress)
                break;
            counterAddress = 0;
        }
    }
    if (counterAddress == 0 || !MmIsAddressValid((PVOID)counterAddress)) return;
    if (lockAddress != 0 && !MmIsAddressValid((PVOID)lockAddress)) return;
    g_errorLogAllocationLock = (KSPIN_LOCK *)lockAddress;
    g_errorLogAllocation = (volatile LONG *)counterAddress;
}

void __stdcall ExnIoFreeErrorLogEntry(PVOID elEntry)
{
    UCHAR *entry = (UCHAR *)elEntry - ERROR_LOG_ENTRY_BYTES;
    PVOID deviceObject = *(PVOID *)(entry + ERROR_LOG_ENTRY_DEVICE_OBJECT);
    PVOID driverObject = *(PVOID *)(entry + ERROR_LOG_ENTRY_DRIVER_OBJECT);
    KIRQL oldIrql;

    if (deviceObject != NULL) ObfDereferenceObject(deviceObject);
    if (driverObject != NULL) ObfDereferenceObject(driverObject);

    /* The size back, as Windows 2000 changes the count. */
    if (g_errorLogAllocationLock != NULL) oldIrql = KfAcquireSpinLock(g_errorLogAllocationLock);
    else oldIrql = KfRaiseIrql(DISPATCH_LEVEL);
    *g_errorLogAllocation -= (LONG)*(USHORT *)(entry + ERROR_LOG_ENTRY_SIZE);
    if (g_errorLogAllocationLock != NULL) KfReleaseSpinLock(g_errorLogAllocationLock, oldIrql);
    else KfLowerIrql(oldIrql);

    ExFreePool(entry);
}

BOOLEAN ExnFreeErrorLogEntryAvailable(void)
{
    return g_errorLogAllocation != NULL;
}

/*============================================================================
 * IoQueryFileDosDeviceName.
 *==========================================================================*/

/* Windows 2000's IopGetFileName -- Windows XP's IopGetFileInformation for
   FileNameInformation: the file system asked directly with an IRP, without
   the file object's lock. */
static NTSTATUS QueryFileNameWithoutLock(PVOID fileObject, ULONG length, PVOID buffer, ULONG *returnedLength)
{
    KEVENT event;
    IO_STATUS_BLOCK ioStatus;
    PVOID deviceObject, irp;
    UCHAR *irpBytes, *nextLocation;
    NTSTATUS status;

    ObfReferenceObject(fileObject);                 /* the completion dereferences it */
    KeInitializeEvent(&event, SYNCHRONIZATION_EVENT, FALSE);
    deviceObject = IoGetRelatedDeviceObject(fileObject);
    irp = IoAllocateIrp(*((CHAR *)deviceObject + DEVICE_OBJECT_STACK_SIZE), FALSE);
    if (irp == NULL) {
        ObfDereferenceObject(fileObject);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    irpBytes = (UCHAR *)irp;
    *(PVOID *)(irpBytes + IRP_ORIGINAL_FILE_OBJECT) = fileObject;
    *(PVOID *)(irpBytes + IRP_TAIL_THREAD) = KeGetCurrentThread();
    *(PVOID *)(irpBytes + IRP_USER_EVENT) = &event;
    irpBytes[IRP_REQUESTOR_MODE] = KERNEL_MODE;
    *(PVOID *)(irpBytes + IRP_USER_IOSB) = &ioStatus;
    *(ULONG *)(irpBytes + IRP_FLAGS) = IRP_SYNCHRONOUS_API | IRP_OB_QUERY_NAME;
    *(PVOID *)(irpBytes + IRP_USER_APC_ROUTINE) = NULL;

    nextLocation = NextStackLocation(irp);
    nextLocation[STACK_MAJOR_FUNCTION] = IRP_MJ_QUERY_INFORMATION;
    *(PVOID *)(nextLocation + STACK_FILE_OBJECT) = fileObject;
    *(ULONG *)(irpBytes + IRP_FLAGS) |= IRP_BUFFERED_IO;
    *(PVOID *)(irpBytes + IRP_SYSTEM_BUFFER) = buffer;
    *(ULONG *)(nextLocation + STACK_QUERY_FILE_CLASS) = FILE_NAME_INFORMATION_CLASS;
    *(ULONG *)(nextLocation + STACK_QUERY_FILE_LENGTH) = length;

    IoQueueThreadIrp(irp);
    status = IofCallDriver(deviceObject, irp);
    if (status == STATUS_PENDING_VALUE) {
        KeWaitForSingleObject(&event, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL);
        status = ioStatus.Status;
    }
    *returnedLength = (ULONG)ioStatus.Information;
    return status;
}

/* Windows XP's IopQueryNameInternal with UseDosDeviceName set, into the
   caller's `nameInformation` of `length` bytes; *returnLength gets the size
   the whole name needs. */
static NTSTATUS QueryDosNameInternal(PVOID fileObject, OBJECT_NAME_INFORMATION *nameInformation, ULONG length,
                                     ULONG *returnLength)
{
    PVOID deviceObject = *(PVOID *)((UCHAR *)fileObject + FILE_OBJECT_DEVICE_OBJECT);
    BOOLEAN networkFileSystem =
        *(ULONG *)((UCHAR *)deviceObject + DEVICE_OBJECT_DEVICE_TYPE) == FILE_DEVICE_NETWORK_FILE_SYSTEM;
    OBJECT_NAME_INFORMATION *work;          /* the volume's name, then the file's name */
    ULONG lengthNeeded = 0, remaining, nameBytes, copyBytes, fileNameLength;
    UCHAR *nameStart, *cursor;
    BOOLEAN dosNameFound = FALSE, overflow;
    NTSTATUS status, fileStatus;

    if (length < sizeof(OBJECT_NAME_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    work = (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, length, QUERY_NAME_TAG);
    if (work == NULL) return STATUS_INSUFFICIENT_RESOURCES;

    /* The volume's part. */
    if (networkFileSystem) {
        lengthNeeded = sizeof(UNICODE_STRING) + 2 * sizeof(WCHAR);
        status = length < lengthNeeded ? STATUS_BUFFER_OVERFLOW_VALUE : STATUS_SUCCESS;
        work->Name.Length = sizeof(WCHAR);
        work->Name.MaximumLength = sizeof(WCHAR);
        *(WCHAR *)(work + 1) = '\\';
        work->Name.Buffer = (WCHAR *)(work + 1);
    } else {
        status = IoVolumeDeviceToDosName(deviceObject, &work->Name);
        lengthNeeded = work->Name.Length + sizeof(UNICODE_STRING) + sizeof(WCHAR);
    }
    if (NT_SUCCESS(status)) dosNameFound = TRUE;
    else status = ObQueryNameString(deviceObject, work, length, &lengthNeeded);
    if (!NT_SUCCESS(status) && status != STATUS_INFO_LENGTH_MISMATCH) {
        ExFreePool(work);
        return status;
    }

    /* The volume's name into the caller's buffer. */
    nameStart = (UCHAR *)(nameInformation + 1);
    if (!dosNameFound) {
        copyBytes = lengthNeeded < length ? lengthNeeded : length;
        memcpy(nameInformation, work, copyBytes);
    } else {
        copyBytes = lengthNeeded <= length ? work->Name.Length : length - sizeof(UNICODE_STRING);
        nameInformation->Name = work->Name;
        memcpy(nameStart, work->Name.Buffer, copyBytes);
        if (!networkFileSystem) ExFreePool(work->Name.Buffer);  /* IoVolumeDeviceToDosName's buffer */
    }
    nameInformation->Name.Buffer = (WCHAR *)nameStart;
    cursor = nameStart + work->Name.Length;

    overflow = length < lengthNeeded;
    if (overflow) {
        *returnLength = lengthNeeded;
        remaining = length;
    } else {
        remaining = length + FILE_NAME_INFORMATION_HEADER - lengthNeeded;
    }

    /* The file's part. */
    if ((*(ULONG *)((UCHAR *)fileObject + FILE_OBJECT_FLAGS) & FO_SYNCHRONOUS_IO) == 0)
        fileStatus = IoQueryFileInformation(fileObject, FILE_NAME_INFORMATION_CLASS, remaining, work, &nameBytes);
    else
        fileStatus = QueryFileNameWithoutLock(fileObject, remaining, work, &nameBytes);
    if ((ULONG)fileStatus >= 0xC0000000UL) {
        if (fileStatus != STATUS_INVALID_PARAMETER && fileStatus != STATUS_INVALID_DEVICE_REQUEST &&
            fileStatus != STATUS_NOT_IMPLEMENTED_VALUE && fileStatus != STATUS_INVALID_INFO_CLASS) {
            ExFreePool(work);
            return fileStatus;
        }
        /* Windows XP's answer for a file system that names nothing: an
           empty name that passes the check below -- the volume's part
           alone. */
        nameBytes = FILE_NAME_INFORMATION_HEADER;
        *(ULONG *)work = 0;
        *(WCHAR *)((UCHAR *)work + FILE_NAME_INFORMATION_HEADER) = '\\';
        fileStatus = STATUS_SUCCESS;
    }
    fileNameLength = *(ULONG *)work;

    if (overflow) {
        *returnLength += fileNameLength;
        ExFreePool(work);
        return STATUS_BUFFER_OVERFLOW_VALUE;
    }
    if (*(WCHAR *)((UCHAR *)work + FILE_NAME_INFORMATION_HEADER) != '\\') {
        ExFreePool(work);
        return STATUS_OBJECT_PATH_INVALID_VALUE;
    }
    nameBytes -= FILE_NAME_INFORMATION_HEADER;
    memcpy(cursor, (UCHAR *)work + FILE_NAME_INFORMATION_HEADER, nameBytes);
    *(WCHAR *)(cursor + nameBytes) = 0;
    *returnLength = (ULONG)((cursor + fileNameLength) - (UCHAR *)nameInformation) + sizeof(WCHAR);
    nameInformation->Name.Length = (USHORT)((cursor + nameBytes) - nameStart);
    nameInformation->Name.MaximumLength = (USHORT)(nameInformation->Name.Length + sizeof(WCHAR));
    ExFreePool(work);
    return fileStatus;
}

NTSTATUS __stdcall ExnIoQueryFileDosDeviceName(PVOID fileObject, OBJECT_NAME_INFORMATION **objectNameInformation)
{
    ULONG length = DOS_DEVICE_NAME_FIRST_GUESS;
    OBJECT_NAME_INFORMATION *buffer;
    NTSTATUS status;

    for (;;) {
        buffer = (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, length, DOS_DEVICE_NAME_TAG);
        if (buffer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        status = QueryDosNameInternal(fileObject, buffer, length, &length);
        if (status == STATUS_SUCCESS) break;
        ExFreePool(buffer);
        if (status != STATUS_BUFFER_OVERFLOW_VALUE) return status;
    }
    *objectNameInformation = buffer;
    return STATUS_SUCCESS;
}

/*============================================================================
 * The start: what IoFreeErrorLogEntry needs.
 *==========================================================================*/
void ExnStartXpIoRoutines(void)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"IoAllocateErrorLogEntry");
    LearnErrorLogAllocation((const UCHAR *)MmGetSystemRoutineAddress(&name));
}
