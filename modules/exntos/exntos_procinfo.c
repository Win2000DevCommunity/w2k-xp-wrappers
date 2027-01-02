/*============================================================================
 * exntos_procinfo.c -- Windows XP's process information answers of
 *                      NtQuerySystemInformation on Windows 2000, served by
 *                      ExNtos.sys (DEFERRED_LOWLEVEL.md, A8, A13):
 *                        * SystemExtendedProcessInformation (class 57), which
 *                          Windows 2000's kernel does not have;
 *                        * SystemProcessInformation (class 5) as XP gives it:
 *                          ReturnLength filled in when the buffer is too
 *                          small, every image name whole
 *                          (exntos_imagename.c);
 *                      and NtQueryInformationProcess's ProcessImageFileName
 *                      (class 27, A14), which Windows 2000's kernel does not
 *                      have.
 *
 * WHAT WINDOWS XP ANSWERS
 * -----------------------
 * Both classes come from one routine of XP's kernel (ntoskrnl 5.1.2600.5512,
 * reverse-engineered with its symbols: ExpGetProcessInformation,
 * ExpCopyProcessInfo, ExpCopyThreadInfo). It walks every process and thread,
 * copying the entries that fit, and keeps counting when one does not: a
 * buffer too small gives STATUS_INFO_LENGTH_MISMATCH and, in ReturnLength,
 * the whole size the answer needs. The buffer is probed for writing (4-byte
 * aligned), and so is ReturnLength (at any alignment).
 *
 * Class 5: every process entry 0xB8 bytes, a 0x40-byte entry per thread after
 * it, then the image name. Windows 2000's kernel (5.0.2195) lays class 5 out
 * the same way but stops at the first entry that does not fit, and reports 0:
 * a caller that sizes its buffer from ReturnLength never gets the answer.
 * Chrome 49's crash handler (Crashpad's ProcessReaderWin) is one -- 16 KB
 * first, then the size reported plus 4 KB, twenty tries: on Windows 2000 it
 * stays at 4 KB, never finds the crashed process's threads and writes no
 * dump.
 *
 * Class 57 is class 5 with more kernel data:
 *   - every process entry has the frame number of the process's page
 *     directory at +0x54 (MmGetDirectoryFrameFromProcess);
 *   - every thread entry grows from 0x40 to 0x60 bytes: +0x40 the thread's
 *     kernel stack base (KTHREAD.StackBase), +0x44 its stack limit
 *     (KTHREAD.StackLimit), +0x48 its Win32 start address -- 0 while
 *     LpcReceivedMsgIdValid says the field holds an LPC message id --, and
 *     +0x4C..+0x5F zero.
 * Windows 2000's kernel has no class 57 (STATUS_INVALID_INFO_CLASS, or
 * STATUS_INFO_LENGTH_MISMATCH with a length too small for class 5).
 *
 * Windows 2000's image names are the first 15 characters of the image file
 * name, each cut to its low byte; XP's are the whole file name
 * (exntos_imagename.c tells both stories).
 *
 * HOW IT IS ANSWERED HERE
 * -----------------------
 * The augmented ntdll reroutes NtQuerySystemInformation and
 * ZwQuerySystemInformation to a routine (tools/sysdll_routines.py,
 * QUERY_SYSTEM_INFORMATION). Classes 5 and 57 go to this driver through the
 * device \Device\ExNtos (and so does class 64, which exntos_handleinfo.c
 * answers); every other class is Windows 2000's alone. The request
 * (IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION) is the caller's four arguments as
 * they are; it runs in the caller's thread and process (the device has no
 * driver above it), so the caller's addresses are the ones the driver writes
 * to, probed and guarded as the kernel's own services guard them. The handle
 * the routine opened to the device for the query -- one a caller on Windows
 * XP never has -- is not counted in the caller's own HandleCount.
 *
 * A query the driver cannot answer here -- a kernel it did not verify, no
 * memory for the snapshot -- it hands back with STATUS_INVALID_INFO_CLASS
 * (EXNTOS_NOT_SERVED_HERE): the routine then asks Windows 2000's own service,
 * which answers as Windows 2000 always did (class 5 with its own names and no
 * ReturnLength; classes 57 and 64 unknown). Windows 2000 knows class 5, so
 * that status is never one of its class 5 answers.
 *
 * Both answers are built FROM WINDOWS 2000'S OWN CLASS 5: one snapshot
 * (ZwQuerySystemInformation into a kernel buffer that grows until the answer
 * fits, taken under the kernel's process list mutex) gives every process and
 * thread with every field Windows 2000 computes. Class 5 is that snapshot
 * with each process's image name as XP gives it (exntos_imagename.c; an
 * entry whose XP name cannot be had keeps Windows 2000's, as on XP), name
 * pointers moved into the caller's buffer -- and the whole size the answer
 * needs in ReturnLength, also when the caller's buffer is too small. Class 57
 * lays it out as XP's class 57, with the same names, and adds the kernel
 * fields class 5 does not carry, read from each thread and process object:
 *   KTHREAD.StackBase   +0x15C (Windows 2000; XP's is at +0x168)
 *   KTHREAD.StackLimit  +0x1C
 *   ETHREAD.Win32StartAddress +0x234, LpcReceivedMsgIdValid +0x23A
 *   KPROCESS.DirectoryTableBase[0] +0x18 (the frame is its page number)
 * -- found in Windows 2000's own code (KeInitializeThread, MmGrowKernelStack,
 * NtQueryInformationThread, NtReplyWaitReceivePort). Each thread and process
 * is found again by its id (PsLookupThreadByThreadId,
 * PsLookupProcessByProcessId) and accepted only when its creation time is
 * the snapshot's: one that ended in between -- or whose id was reused --
 * keeps zeros there, as it no longer exists. The idle process's threads (id
 * 0, one per processor, in processor order as Windows 2000 creates them) are
 * each processor's idle thread (KPRCB.IdleThread).
 *
 * The offsets are Windows 2000's, the same in every build of 5.0.2195
 * (uniprocessor or multiprocessor, with or without PAE). Before the device
 * serves classes 5 and 57 they are checked against the running thread and
 * process themselves (ExnKernelLayoutVerified); on any other kernel both
 * classes keep Windows 2000's answers.
 *
 * WHAT STAYS WINDOWS 2000'S
 * -------------------------
 * A buffer too small is left as it is (XP fills the entries that fit before
 * it stops -- an answer no caller can use with that status).
 *============================================================================*/
#include "exntos.h"
#include "exntos_brightness.h"
#include "expointer.h"
#include "exntos_layout.h"
#include "exwmibridge.h"
#include "extrace.h"

/*----------------------------------------------------------------------------
 * The device and its one request (tools/sysdll_routines.py sends it from the
 * routine; EXNTOS_QUERY_REQUEST is in exntos.h).
 *--------------------------------------------------------------------------*/
#define EXNTOS_DEVICE_NAME          L"\\Device\\ExNtos"
/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS):
   NtQuerySystemInformation's four arguments (EXNTOS_QUERY_REQUEST). */
#define IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION  0x00222000UL
/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS):
   NtQueryInformationProcess's five (EXNTOS_PROCESS_QUERY_REQUEST, A14). */
#define IOCTL_EXNTOS_QUERY_INFORMATION_PROCESS 0x00222004UL
/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802 / 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS):
   NtQueryDebugFilterState's and NtSetDebugFilterState's arguments
   (EXNTOS_DEBUG_FILTER_REQUEST; exntos_debugfilter.c, ExNtdll's
   exntdll_dbgprint.c). */
#define IOCTL_EXNTOS_QUERY_DEBUG_FILTER_STATE  0x00222008UL
#define IOCTL_EXNTOS_SET_DEBUG_FILTER_STATE    0x0022200CUL
/* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS):
   IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS, the Known DLLs a new process's
   activation contexts redirect (include/exknowndlls.h, exntos_knowndlls.c). */
/* The copy of a request too large for the stack (pool tag "KxRq"). */
#define EXNTOS_REQUEST_POOL_TAG                0x7152784BUL
typedef struct _EXNTOS_DEBUG_FILTER_REQUEST { ULONG ComponentId; ULONG Level; ULONG State; } EXNTOS_DEBUG_FILTER_REQUEST;

/* NtQueryInformationProcess class 27 (ProcessImageFileName, A14): a
   UNICODE_STRING, then the characters and their NUL. */
#define PROCESS_IMAGE_FILE_NAME_CLASS       27
#define PROCESS_QUERY_INFORMATION           0x00000400UL
#define UNICODE_STRING_BYTES                8

#define SYSTEM_PROCESS_INFORMATION_CLASS            5
#define SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS  57
#define SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS   64

/* The request's status that hands a query back to the routine, which then
   asks Windows 2000's own service (see HOW IT IS ANSWERED HERE). */
#define EXNTOS_NOT_SERVED_HERE              STATUS_INVALID_INFO_CLASS

/*----------------------------------------------------------------------------
 * Class 5's and class 57's layouts (x86; the same on Windows 2000 and XP).
 *--------------------------------------------------------------------------*/
#define PROCESS_ENTRY_BYTES                 0xB8
#define PROCESS_NEXT_ENTRY_OFFSET           0x00
#define PROCESS_NUMBER_OF_THREADS           0x04
#define PROCESS_CREATE_TIME                 0x20
#define PROCESS_IMAGE_NAME                  0x38    /* UNICODE_STRING           */
#define PROCESS_UNIQUE_PROCESS_ID           0x44
#define PROCESS_HANDLE_COUNT                0x4C
#define PROCESS_PAGE_DIRECTORY_FRAME        0x54    /* class 57 only            */

#define THREAD_ENTRY_BYTES                  0x40    /* class 5                  */
#define EXTENDED_THREAD_ENTRY_BYTES         0x60    /* class 57                 */
#define THREAD_CREATE_TIME                  0x10
#define THREAD_CLIENT_ID_PROCESS            0x20
#define THREAD_CLIENT_ID_THREAD             0x24
#define EXTENDED_THREAD_STACK_BASE          0x40
#define EXTENDED_THREAD_STACK_LIMIT         0x44
#define EXTENDED_THREAD_WIN32_START_ADDRESS 0x48

#define ENTRY_ALIGNMENT                     8       /* entries hold LARGE_INTEGERs */

/*----------------------------------------------------------------------------
 * Windows 2000's kernel objects: exntos_layout.h (class 5 gives the thread's
 * creation time shifted back by ETHREAD_CREATE_TIME_SHIFT).
 *--------------------------------------------------------------------------*/
#define PAGE_SHIFT                          12

/*----------------------------------------------------------------------------
 * The snapshot of class 5.
 *--------------------------------------------------------------------------*/
#define EXNTOS_POOL_TAG                     0x734E7845UL  /* 'ExNs' */
#define SNAPSHOT_FIRST_BYTES                0x10000
#define SNAPSHOT_MAXIMUM_BYTES              0x01000000    /* 16 MB: far beyond any machine's */
#define MAXIMUM_PROCESSORS                  32

static PVOID   g_device;                  /* \Device\ExNtos, or NULL */
static BOOLEAN g_processLayoutVerified;   /* classes 5 and 57 served */

static ULONG ReadUlong(const UCHAR *base, ULONG offset) { return *(const ULONG *)(base + offset); }
static void  WriteUlong(UCHAR *base, ULONG offset, ULONG value) { *(ULONG *)(base + offset) = value; }
static LONGLONG ReadLonglong(const UCHAR *base, ULONG offset) { return *(const LONGLONG *)(base + offset); }
static ULONG AlignUp(ULONG value, ULONG alignment) { return (value + alignment - 1) & ~(alignment - 1); }

static ULONG ReadCr3(void)
{
    ULONG value;
    __asm__ __volatile__("movl %%cr3, %0" : "=r"(value));
    return value;
}

/* The running processor's idle thread (KPCR.Prcb->IdleThread). */
static PVOID ThisProcessorIdleThread(void)
{
    UCHAR *prcb;
    __asm__ __volatile__("movl %%fs:%c1, %0" : "=r"(prcb) : "i"(KPCR_PRCB));
    return *(PVOID *)(prcb + KPRCB_IDLE_THREAD);
}

/*----------------------------------------------------------------------------
 * The kernel's layout, checked before anything relies on it.
 *--------------------------------------------------------------------------*/
BOOLEAN ExnKernelLayoutVerified(void)
{
    ULONG major = 0, minor = 0, build = 0;
    const UCHAR *thread = (const UCHAR *)KeGetCurrentThread();
    const UCHAR *process = (const UCHAR *)IoGetCurrentProcess();
    ULONG here = (ULONG)(ULONG_PTR)&major;                 /* an address on this stack */
    ULONG stackBase, stackLimit;

    PsGetVersion(&major, &minor, &build, NULL);
    if (major != WINDOWS_2000_MAJOR || minor != WINDOWS_2000_MINOR || (build & 0x3FFF) != WINDOWS_2000_BUILD)
        return FALSE;
    /* The thread: its ids, and this very stack between its limit and base. */
    if (ReadUlong(thread, ETHREAD_CID_THREAD) != (ULONG)(ULONG_PTR)PsGetCurrentThreadId() ||
        ReadUlong(thread, ETHREAD_CID_PROCESS) != (ULONG)(ULONG_PTR)PsGetCurrentProcessId())
        return FALSE;
    stackBase = ReadUlong(thread, KTHREAD_STACK_BASE);
    stackLimit = ReadUlong(thread, KTHREAD_STACK_LIMIT);
    if (!(stackLimit < here && here < stackBase && ReadUlong(thread, KTHREAD_INITIAL_STACK) <= stackBase))
        return FALSE;
    /* The process: its id, and the page directory this processor runs on. */
    if (ReadUlong(process, EPROCESS_UNIQUE_PROCESS_ID) != (ULONG)(ULONG_PTR)PsGetCurrentProcessId() ||
        ReadUlong(process, KPROCESS_DIRECTORY_TABLE_BASE) != ReadCr3() ||
        ReadUlong(thread, KTHREAD_APC_STATE_PROCESS) != (ULONG)(ULONG_PTR)process)
        return FALSE;
    return TRUE;
}

/*----------------------------------------------------------------------------
 * Windows 2000's class 5, the whole of it, in paged pool (the caller frees
 * it). Windows 2000 gives no needed size when the buffer is too small, so
 * the buffer doubles until the answer fits. NULL when it cannot be had.
 *--------------------------------------------------------------------------*/
UCHAR *ExnTakeProcessSnapshot(ULONG *snapshotBytes)
{
    ULONG size = SNAPSHOT_FIRST_BYTES;
    while (size <= SNAPSHOT_MAXIMUM_BYTES) {
        UCHAR *snapshot = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, size, EXNTOS_POOL_TAG);
        ULONG used = 0;
        NTSTATUS status;
        if (snapshot == NULL) return NULL;
        status = ZwQuerySystemInformation(SYSTEM_PROCESS_INFORMATION_CLASS, snapshot, size, &used);
        if (NT_SUCCESS(status) && used <= size) {
            *snapshotBytes = used;
            return snapshot;
        }
        ExFreePool(snapshot);
        if (status != STATUS_INFO_LENGTH_MISMATCH) return NULL;
        size *= 2;
    }
    return NULL;
}

/* A thread entry's bytes in each answer. */
static ULONG ThreadEntryBytes(BOOLEAN extended)
{
    return extended ? EXTENDED_THREAD_ENTRY_BYTES : THREAD_ENTRY_BYTES;
}

/* XP's MaximumLength of an image name of `length` bytes (always even): room
   for its NUL, rounded up to the entries' alignment -- (Length + 8) & ~7, as
   XP's ExpGetProcessInformation computes it (Windows 2000's names follow the
   same rule). The name takes that many bytes of the entry. */
static ULONG ImageNameMaximumLength(ULONG length)
{
    return (length + ENTRY_ALIGNMENT) & ~(ENTRY_ALIGNMENT - 1);
}

/* The XP name of the snapshot's entry number `index`, or NULL where the
   entry keeps the name Windows 2000 gave it. */
static const EXNTOS_IMAGE_NAME *XpImageName(const EXNTOS_IMAGE_NAMES *names, ULONG index)
{
    if (names == NULL || index >= names->Count || names->Names[index].Length == 0) return NULL;
    return &names->Names[index];
}

/* The bytes `entry` (whose own class-5 bytes have been checked to lie in the
   snapshot) takes in an answer with `threadEntryBytes` per thread: the
   entry, its threads, its image name -- `xpName`, or else the one Windows
   2000 gave it. For class 5 with Windows 2000's name this is the very size
   Windows 2000 gave the entry. */
static ULONG EntryBytes(const UCHAR *entry, ULONG threadEntryBytes, const EXNTOS_IMAGE_NAME *xpName)
{
    const UNICODE_STRING *name = (const UNICODE_STRING *)(entry + PROCESS_IMAGE_NAME);
    ULONG nameBytes;
    if (xpName != NULL)
        nameBytes = ImageNameMaximumLength(xpName->Length);
    else
        nameBytes = name->Buffer != NULL ? AlignUp(name->MaximumLength, ENTRY_ALIGNMENT) : 0;
    return PROCESS_ENTRY_BYTES + ReadUlong(entry, PROCESS_NUMBER_OF_THREADS) * threadEntryBytes + nameBytes;
}

/* Walk the snapshot's entries, checking each lies within it (the snapshot
   is Windows 2000's own answer; the checks keep a damaged one from being
   read beyond its end). Returns the bytes the answer with `threadEntryBytes`
   per thread and the image names `names` (NULL: Windows 2000's) needs, or 0
   when an entry does not fit. */
static ULONG AnswerBytesNeeded(const UCHAR *snapshot, ULONG snapshotBytes, ULONG threadEntryBytes,
                               const EXNTOS_IMAGE_NAMES *names)
{
    ULONG offset = 0, needed = 0, index;
    for (index = 0;; index++) {
        const UCHAR *entry = snapshot + offset;
        const UNICODE_STRING *name;
        ULONG threads, next, nameStart;
        if (snapshotBytes - offset < PROCESS_ENTRY_BYTES) return 0;
        threads = ReadUlong(entry, PROCESS_NUMBER_OF_THREADS);
        if (threads > (snapshotBytes - offset - PROCESS_ENTRY_BYTES) / THREAD_ENTRY_BYTES) return 0;
        name = (const UNICODE_STRING *)(entry + PROCESS_IMAGE_NAME);
        if (name->Buffer != NULL) {
            nameStart = (ULONG)((const UCHAR *)name->Buffer - snapshot);
            if ((const UCHAR *)name->Buffer < snapshot || nameStart > snapshotBytes ||
                name->MaximumLength > snapshotBytes - nameStart || name->Length > name->MaximumLength)
                return 0;
        }
        needed += EntryBytes(entry, threadEntryBytes, XpImageName(names, index));
        next = ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
        if (next == 0) return needed;
        if (next < PROCESS_ENTRY_BYTES + threads * THREAD_ENTRY_BYTES || next > snapshotBytes - offset) return 0;
        offset += next;
    }
}

/* Every entry of a snapshot within it, adding up to its size (class 5 laid
   out as this file reads it). */
BOOLEAN ExnProcessSnapshotReadable(const UCHAR *snapshot, ULONG snapshotBytes)
{
    return AnswerBytesNeeded(snapshot, snapshotBytes, THREAD_ENTRY_BYTES, NULL) == snapshotBytes;
}

/*----------------------------------------------------------------------------
 * The kernel fields class 5 does not carry.
 *--------------------------------------------------------------------------*/
/* A thread's three fields, from its KTHREAD / ETHREAD. */
static void CopyThreadKernelFields(UCHAR *extendedEntry, const UCHAR *thread)
{
    WriteUlong(extendedEntry, EXTENDED_THREAD_STACK_BASE, ReadUlong(thread, KTHREAD_STACK_BASE));
    WriteUlong(extendedEntry, EXTENDED_THREAD_STACK_LIMIT, ReadUlong(thread, KTHREAD_STACK_LIMIT));
    WriteUlong(extendedEntry, EXTENDED_THREAD_WIN32_START_ADDRESS,
               thread[ETHREAD_LPC_RECEIVED_MSGID_VALID] != 0 ? 0 : ReadUlong(thread, ETHREAD_WIN32_START_ADDRESS));
}

/* A thread of a process other than the idle process: found again by its id,
   taken only when it is the snapshot's (the same process, the same creation
   time). Otherwise it has ended: its fields stay zero. */
static void FillThreadKernelFields(UCHAR *extendedEntry, const UCHAR *threadEntry)
{
    ULONG threadId = ReadUlong(threadEntry, THREAD_CLIENT_ID_THREAD);
    PVOID object = NULL;
    if (!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)threadId, &object))) return;
    {
        const UCHAR *thread = (const UCHAR *)object;
        if (ReadUlong(thread, ETHREAD_CID_THREAD) == threadId &&
            ReadUlong(thread, ETHREAD_CID_PROCESS) == ReadUlong(threadEntry, THREAD_CLIENT_ID_PROCESS) &&
            (ReadLonglong(thread, ETHREAD_CREATE_TIME) >> ETHREAD_CREATE_TIME_SHIFT) ==
                ReadLonglong(threadEntry, THREAD_CREATE_TIME))
            CopyThreadKernelFields(extendedEntry, thread);
    }
    ObfDereferenceObject(object);
}

/* Windows XP's MmGetDirectoryFrameFromProcess: the page directory CR3 points
   to when the process runs. On a PAE kernel CR3 points to the entries of four
   directories instead, and the last is meant, the one of the system's half
   (ntkrpamp.exe 5.1.2600.5512, 004D9018). */
#define PAGE_DIRECTORY_POINTERS             4
#define PAGE_FRAME_MASK                     0x03FFFFFFUL
__declspec(dllimport) PVOID __stdcall MmMapIoSpace(ULONGLONG physicalAddress, ULONG bytes, int cacheType);
__declspec(dllimport) void  __stdcall MmUnmapIoSpace(PVOID address, ULONG bytes);
#define MM_CACHED                           1

ULONG ExnPageDirectoryFrame(const UCHAR *process)
{
    ULONG tableBase = ReadUlong(process, KPROCESS_DIRECTORY_TABLE_BASE), frame;
    const ULONGLONG *directories;
    if ((ExnReadCr4() & CR4_PAE) == 0) return tableBase >> PAGE_SHIFT;
    directories = (const ULONGLONG *)MmMapIoSpace(tableBase, PAGE_DIRECTORY_POINTERS * sizeof(ULONGLONG), MM_CACHED);
    if (directories == NULL) return 0;
    frame = (ULONG)(directories[PAGE_DIRECTORY_POINTERS - 1] >> PAGE_SHIFT) & PAGE_FRAME_MASK;
    MmUnmapIoSpace((PVOID)directories, PAGE_DIRECTORY_POINTERS * sizeof(ULONGLONG));
    return frame;
}

/* A process's page directory frame, found again by its id with the same
   creation time; 0 when it has ended. */
static ULONG ProcessPageDirectoryFrame(const UCHAR *processEntry)
{
    ULONG processId = ReadUlong(processEntry, PROCESS_UNIQUE_PROCESS_ID), frame = 0;
    PVOID object = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &object))) return 0;
    {
        const UCHAR *process = (const UCHAR *)object;
        if (ReadUlong(process, EPROCESS_UNIQUE_PROCESS_ID) == processId &&
            ReadLonglong(process, EPROCESS_CREATE_TIME) == ReadLonglong(processEntry, PROCESS_CREATE_TIME))
            frame = ExnPageDirectoryFrame(process);
    }
    ObfDereferenceObject(object);
    return frame;
}

/* The idle process's page directory frame: its threads' process. */
static ULONG IdleProcessPageDirectoryFrame(const UCHAR *const *idleThreads, ULONG idleCount)
{
    const UCHAR *idleProcess;
    if (idleCount == 0) return 0;
    idleProcess = *(const UCHAR *const *)(idleThreads[0] + KTHREAD_APC_STATE_PROCESS);
    return ExnPageDirectoryFrame(idleProcess);
}

/* Each active processor's idle thread, in processor order -- the order of
   the idle process's thread list, as Windows 2000 starts the processors.
   Returns how many. */
static ULONG CollectIdleThreads(const UCHAR **idleThreads)
{
    KAFFINITY active = KeQueryActiveProcessors(), processor;
    ULONG count = 0;
    for (processor = 1; processor != 0 && count < MAXIMUM_PROCESSORS; processor <<= 1) {
        if ((active & processor) == 0) continue;
        KeSetSystemAffinityThread(processor);             /* run on that processor */
        idleThreads[count++] = (const UCHAR *)ThisProcessorIdleThread();
    }
    KeRevertToUserAffinityThread();
    return count;
}

/*----------------------------------------------------------------------------
 * The answer from the snapshot, into `output` (`needed` bytes, from
 * AnswerBytesNeeded with the same `names`): class 5, or class 57
 * (`extended`) with its larger thread entries and kernel fields, each image
 * name XP's where `names` has it and Windows 2000's otherwise. Image name
 * pointers are made to point where the names will be in the caller's buffer,
 * `callerBuffer`; the caller's own entry does not count the handle the
 * routine opened to this device for the query.
 *--------------------------------------------------------------------------*/
static void BuildAnswer(const UCHAR *snapshot, UCHAR *output, ULONG needed, ULONG_PTR callerBuffer,
                        BOOLEAN extended, ULONG callerProcessId, const EXNTOS_IMAGE_NAMES *names)
{
    const UCHAR *idleThreads[MAXIMUM_PROCESSORS];
    ULONG idleCount = extended ? CollectIdleThreads(idleThreads) : 0;
    ULONG threadEntryBytes = ThreadEntryBytes(extended);
    ULONG inputOffset = 0, outputOffset = 0, entryIndex;

    memset(output, 0, needed);                            /* the NULs and padding after the names too */
    for (entryIndex = 0;; entryIndex++) {
        const UCHAR *entry = snapshot + inputOffset;
        UCHAR *answerEntry = output + outputOffset;
        const UNICODE_STRING *name = (const UNICODE_STRING *)(entry + PROCESS_IMAGE_NAME);
        UNICODE_STRING *answerName = (UNICODE_STRING *)(answerEntry + PROCESS_IMAGE_NAME);
        const EXNTOS_IMAGE_NAME *xpName = XpImageName(names, entryIndex);
        ULONG threads = ReadUlong(entry, PROCESS_NUMBER_OF_THREADS);
        ULONG entryBytes = EntryBytes(entry, threadEntryBytes, xpName);
        ULONG nameOffset = outputOffset + PROCESS_ENTRY_BYTES + threads * threadEntryBytes;
        ULONG next = ReadUlong(entry, PROCESS_NEXT_ENTRY_OFFSET);
        BOOLEAN isIdleProcess = ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID) == 0;
        ULONG index;

        memcpy(answerEntry, entry, PROCESS_ENTRY_BYTES);
        WriteUlong(answerEntry, PROCESS_NEXT_ENTRY_OFFSET, next != 0 ? entryBytes : 0);
        if (ReadUlong(entry, PROCESS_UNIQUE_PROCESS_ID) == callerProcessId &&
            ReadUlong(entry, PROCESS_HANDLE_COUNT) != 0)
            WriteUlong(answerEntry, PROCESS_HANDLE_COUNT, ReadUlong(entry, PROCESS_HANDLE_COUNT) - 1);
        for (index = 0; index < threads; index++) {
            const UCHAR *threadEntry = entry + PROCESS_ENTRY_BYTES + index * THREAD_ENTRY_BYTES;
            UCHAR *answerThread = answerEntry + PROCESS_ENTRY_BYTES + index * threadEntryBytes;
            memcpy(answerThread, threadEntry, THREAD_ENTRY_BYTES);     /* class 57's rest stays zero */
            if (!extended)
                continue;
            if (!isIdleProcess)
                FillThreadKernelFields(answerThread, threadEntry);
            else if (index < idleCount)
                CopyThreadKernelFields(answerThread, idleThreads[index]);
        }
        if (xpName != NULL) {
            /* XP's name: Length, MaximumLength (Length + 8) & ~7, the NUL
               after the characters (the output is zeroed). */
            memcpy(output + nameOffset, xpName->Buffer, xpName->Length);
            answerName->Length = xpName->Length;
            answerName->MaximumLength = (USHORT)ImageNameMaximumLength(xpName->Length);
            answerName->Buffer = (WCHAR *)(callerBuffer + nameOffset);
        } else if (name->Buffer != NULL) {
            /* Windows 2000's name as it gave it (Length, MaximumLength, the
               characters and their NUL). */
            memcpy(output + nameOffset, name->Buffer, name->MaximumLength);
            answerName->Buffer = (WCHAR *)(callerBuffer + nameOffset);
        }
        if (extended)
            WriteUlong(answerEntry, PROCESS_PAGE_DIRECTORY_FRAME,
                       isIdleProcess ? IdleProcessPageDirectoryFrame(idleThreads, idleCount)
                                     : ProcessPageDirectoryFrame(entry));
        if (next == 0) return;
        inputOffset += next;
        outputOffset += entryBytes;
    }
}

/*----------------------------------------------------------------------------
 * The query, as Windows XP's NtQuerySystemInformation answers class 5 or 57
 * for a caller in `requestorMode`.
 *--------------------------------------------------------------------------*/
static NTSTATUS QueryProcessInformation(const EXNTOS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller)
{
    UCHAR *snapshot, *output;
    ULONG snapshotBytes = 0, needed;
    NTSTATUS status = STATUS_SUCCESS, unavailable;
    EXNTOS_IMAGE_NAMES *names;
    BOOLEAN extended;

    /* When no answer can be built here (no memory for the snapshot): class 5
       goes back to Windows 2000's own service, which can still answer it
       straight into the caller's buffer; class 57 fails as XP's does without
       memory. */
    switch (request->SystemInformationClass) {
    case SYSTEM_PROCESS_INFORMATION_CLASS:
        extended = FALSE;
        unavailable = EXNTOS_NOT_SERVED_HERE;
        break;
    case SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS:
        extended = TRUE;
        unavailable = STATUS_INSUFFICIENT_RESOURCES;
        break;
    default:
        return EXNTOS_NOT_SERVED_HERE;
    }
    /* A kernel whose thread and process offsets were not verified: Windows
       2000's own answers (class 5 as it gives it, class 57 unknown). */
    if (!g_processLayoutVerified)
        return EXNTOS_NOT_SERVED_HERE;

    /* The caller's buffer and ReturnLength, probed for writing first: the
       buffer 4-byte aligned, ReturnLength at any address (Windows XP's
       ProbeForWriteUlong checks the range, not the alignment). */
    if (caller->RequestorMode != KERNEL_MODE) {
        __try {
            ProbeForWrite(request->SystemInformation, request->SystemInformationLength, sizeof(ULONG));
            if (request->ReturnLength != NULL) ProbeForWrite(request->ReturnLength, sizeof(ULONG), sizeof(UCHAR));
        } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
            return (NTSTATUS)_exception_code();
        }
    }

    snapshot = ExnTakeProcessSnapshot(&snapshotBytes);
    if (snapshot == NULL) return unavailable;
    /* Not a snapshot this file can read: its entries must lie within it and
       add up to the size Windows 2000 itself gave it. */
    if (!ExnProcessSnapshotReadable(snapshot, snapshotBytes)) {
        ExFreePool(snapshot);
        return unavailable;
    }
    /* XP's image names (NULL: none could be had -- Windows 2000's stay, as
       XP's own fallback), then the size of the whole answer with them. */
    names = ExnLocateImageNames(snapshot);
    needed = AnswerBytesNeeded(snapshot, snapshotBytes, ThreadEntryBytes(extended), names);
    if (needed == 0) {
        ExnFreeImageNames(names);
        ExFreePool(snapshot);
        return unavailable;
    }

    if (request->SystemInformationLength < needed) {
        status = STATUS_INFO_LENGTH_MISMATCH;
    } else {
        output = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, needed, EXNTOS_POOL_TAG);
        if (output == NULL) {
            status = unavailable;
        } else {
            BuildAnswer(snapshot, output, needed, (ULONG_PTR)request->SystemInformation, extended,
                        caller->ProcessId, names);
            __try {
                memcpy(request->SystemInformation, output, needed);
            } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
                status = (NTSTATUS)_exception_code();
            }
            ExFreePool(output);
        }
    }
    ExnFreeImageNames(names);
    ExFreePool(snapshot);

    /* ReturnLength: the size the whole answer needs, also when it did not fit. */
    if ((status == STATUS_SUCCESS || status == STATUS_INFO_LENGTH_MISMATCH) && request->ReturnLength != NULL) {
        __try {
            *request->ReturnLength = needed;
        } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
            status = (NTSTATUS)_exception_code();
        }
    }
    return status;
}

/*----------------------------------------------------------------------------
 * NtQueryInformationProcess class 27, ProcessImageFileName (A14), as Windows
 * XP answers it (ntoskrnl 5.1.2600.5512): the buffer and ReturnLength probed
 * first (as for every class); the process referenced by its handle for
 * PROCESS_QUERY_INFORMATION, in the caller's mode; its whole image file name
 * (SeLocateProcessImageName -- exntos_imagename.c) copied out as a
 * UNICODE_STRING whose Buffer points right after it, MaximumLength the
 * characters and their NUL; ReturnLength MaximumLength + 8, written also when
 * the buffer is too small (STATUS_INFO_LENGTH_MISMATCH). A process without a
 * name answers XP's status (STATUS_UNSUCCESSFUL, or the file system's).
 *--------------------------------------------------------------------------*/
static NTSTATUS QueryProcessImageFileName(const EXNTOS_PROCESS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller)
{
    UCHAR *answer = (UCHAR *)request->ProcessInformation;
    EXNTOS_IMAGE_NAME fileName;
    PVOID process = NULL;
    ULONG maximumLength, required;
    NTSTATUS status;

    /* A kernel whose offsets were not verified: Windows 2000's own answer
       (it has no class 27). */
    if (!g_processLayoutVerified) return EXNTOS_NOT_SERVED_HERE;
    if (caller->RequestorMode != KERNEL_MODE) {
        __try {
            ProbeForWrite(answer, request->ProcessInformationLength, sizeof(ULONG));
            if (request->ReturnLength != NULL) ProbeForWrite(request->ReturnLength, sizeof(ULONG), sizeof(UCHAR));
        } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
            return (NTSTATUS)_exception_code();
        }
    }
    status = ObReferenceObjectByHandle(request->ProcessHandle, PROCESS_QUERY_INFORMATION, PsProcessType,
                                       caller->RequestorMode, &process, NULL);
    if (!NT_SUCCESS(status)) return status;
    status = ExnHoldProcessImageFileName(process, &fileName);
    ObfDereferenceObject(process);
    if (status == STATUS_INVALID_INFO_CLASS) return EXNTOS_NOT_SERVED_HERE;
    if (!NT_SUCCESS(status)) return status;

    maximumLength = fileName.Length + sizeof(WCHAR);
    required = UNICODE_STRING_BYTES + maximumLength;
    __try {
        if (request->ReturnLength != NULL) *request->ReturnLength = required;
        if (request->ProcessInformationLength < required) {
            status = STATUS_INFO_LENGTH_MISMATCH;
        } else {
            UNICODE_STRING *string = (UNICODE_STRING *)answer;
            string->Length = fileName.Length;
            string->MaximumLength = (USHORT)maximumLength;
            string->Buffer = (WCHAR *)(answer + UNICODE_STRING_BYTES);
            memcpy(answer + UNICODE_STRING_BYTES, fileName.Buffer, fileName.Length);
            *(WCHAR *)(answer + UNICODE_STRING_BYTES + fileName.Length) = 0;
            status = STATUS_SUCCESS;
        }
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        status = (NTSTATUS)_exception_code();
    }
    ExnReleaseImageName(&fileName);
    return status;
}

/*----------------------------------------------------------------------------
 * The answers, for the device's requests and for the kernel's own service
 * entries (exntos_queryservices.c): each class Windows XP's kernel answers
 * that this driver answers; EXNTOS_NOT_SERVED_HERE for the rest.
 *--------------------------------------------------------------------------*/
NTSTATUS ExnAnswerSystemInformation(const EXNTOS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller)
{
    switch (request->SystemInformationClass) {
    case SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS:
        return ExnQueryExtendedHandleInformation(request, caller);
    case SYSTEM_NUMA_PROCESSOR_MAP_CLASS:
    case SYSTEM_NUMA_AVAILABLE_MEMORY_CLASS:
        return ExnQueryNumaInformation(request, caller);
    default:
        return QueryProcessInformation(request, caller);
    }
}

NTSTATUS ExnAnswerProcessInformation(const EXNTOS_PROCESS_QUERY_REQUEST *request, const EXNTOS_CALLER *caller)
{
    if (request->ProcessInformationClass != PROCESS_IMAGE_FILE_NAME_CLASS) return EXNTOS_NOT_SERVED_HERE;
    return QueryProcessImageFileName(request, caller);
}

/*----------------------------------------------------------------------------
 * The device: open, close, and the requests.
 *--------------------------------------------------------------------------*/
static NTSTATUS CompleteRequest(PVOID irp, NTSTATUS status)
{
    WriteUlong((UCHAR *)irp, IRP_IO_STATUS_STATUS, (ULONG)status);
    WriteUlong((UCHAR *)irp, IRP_IO_STATUS_INFORMATION, 0);
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* The same, with the number of bytes returned in the output buffer. */
static NTSTATUS CompleteRequestWithInformation(PVOID irp, NTSTATUS status, ULONG information)
{
    WriteUlong((UCHAR *)irp, IRP_IO_STATUS_STATUS, (ULONG)status);
    WriteUlong((UCHAR *)irp, IRP_IO_STATUS_INFORMATION, information);
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* The driver object's dispatch routines get the requests of every device it
   made: this one's, those of a notebook's panel (exntos_brightness.c) and
   those of the filters above the machine's mice (exntos_pointer.c). */
static NTSTATUS DispatchOfOtherDevice(PVOID deviceObject, PVOID irp)
{
    return ExnIsPanelDevice(deviceObject) ? ExnPanelDeviceRequest(irp) : ExnPointerFilterRequest(deviceObject, irp);
}

static NTSTATUS __stdcall DispatchCreateClose(PVOID deviceObject, PVOID irp)
{
    if (deviceObject != g_device) return DispatchOfOtherDevice(deviceObject, irp);
    return CompleteRequest(irp, STATUS_SUCCESS);
}

/* The last handle of a file object on the device closed: the WMI bridge
   (exntos_wmi.c) ends if it was the bridge's, a listener to the mice stops
   listening. */
static NTSTATUS __stdcall DispatchCleanup(PVOID deviceObject, PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    if (deviceObject != g_device) return DispatchOfOtherDevice(deviceObject, irp);
    ExnWmiBridgeFileClosed(*(PVOID *)(stack + STACK_FILE_OBJECT));
    ExnPointerFileClosed(*(PVOID *)(stack + STACK_FILE_OBJECT));
    return CompleteRequest(irp, STATUS_SUCCESS);
}

/* What \Device\ExNtos does not serve ends as the I/O manager ends a request a
   driver has no routine for; for a filter it goes on to the mouse. */
static NTSTATUS __stdcall DispatchOther(PVOID deviceObject, PVOID irp)
{
    if (deviceObject != g_device) return DispatchOfOtherDevice(deviceObject, irp);
    return CompleteRequest(irp, STATUS_INVALID_DEVICE_REQUEST);
}

static NTSTATUS __stdcall DispatchDeviceControl(PVOID deviceObject, PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    const PVOID systemBuffer = *(PVOID *)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
    ULONG inputLength = ReadUlong(stack, STACK_INPUT_BUFFER_LENGTH);
    EXNTOS_CALLER caller;
    if (deviceObject != g_device) return DispatchOfOtherDevice(deviceObject, irp);
    caller.RequestorMode = *((CHAR *)irp + IRP_REQUESTOR_MODE);
    caller.ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();      /* the caller's context */
    caller.DeviceFileObject = *(PVOID *)(stack + STACK_FILE_OBJECT);

    /* METHOD_BUFFERED: the I/O manager copied the caller's request into the
       system buffer. */
    switch (ReadUlong(stack, STACK_IO_CONTROL_CODE)) {
    case IOCTL_EXWMIBRIDGE_NEXT:
    case IOCTL_EXWMIBRIDGE_ANSWER:
    case IOCTL_EXWMIBRIDGE_EVENT:
    case IOCTL_EXWMIBRIDGE_INPUT:
        /* The WMI bridge's requests (exntos_wmi.c completes them, or leaves
           a NEXT pending). */
        return ExnWmiBridgeDeviceControl(irp, ReadUlong(stack, STACK_IO_CONTROL_CODE), systemBuffer, inputLength,
                                         ReadUlong(stack, STACK_OUTPUT_BUFFER_LENGTH), caller.DeviceFileObject,
                                         caller.RequestorMode);
    case IOCTL_EXPOINTER_START:
    case IOCTL_EXPOINTER_READ:
    case IOCTL_EXPOINTER_NAME: {
        /* Windows XP's raw mouse input (exntos_pointer.c). */
        ULONG returned;
        NTSTATUS status = ExnPointerDeviceControl(ReadUlong(stack, STACK_IO_CONTROL_CODE), systemBuffer, inputLength,
                                                  ReadUlong(stack, STACK_OUTPUT_BUFFER_LENGTH), caller.DeviceFileObject,
                                                  &returned);
        return CompleteRequestWithInformation(irp, status, returned);
    }
    case IOCTL_EXTRACE_MESSAGE:
    case IOCTL_EXTRACE_EVENT:
        /* Windows XP's event tracing, and the flush of a trace session
           (exntos_trace.c). The events come through FastDeviceControl, but for
           a caller the I/O manager gave a request packet all the same. */
        return CompleteRequest(irp, ExnTraceProgramEvent(ReadUlong(stack, STACK_IO_CONTROL_CODE),
                                                         *(const PVOID *)(stack + STACK_TYPE3_INPUT_BUFFER), inputLength));
    case IOCTL_EXTRACE_FLUSH:
        return CompleteRequest(irp, ExnFlushUserTrace(systemBuffer, inputLength));
    case IOCTL_EXNTOS_QUERY_SYSTEM_INFORMATION: {
        EXNTOS_QUERY_REQUEST request;
        if (inputLength != sizeof(request)) return CompleteRequest(irp, STATUS_INVALID_PARAMETER);
        memcpy(&request, systemBuffer, sizeof(request));
        return CompleteRequest(irp, ExnAnswerSystemInformation(&request, &caller));
    }
    case IOCTL_EXNTOS_QUERY_INFORMATION_PROCESS: {
        EXNTOS_PROCESS_QUERY_REQUEST request;
        if (inputLength != sizeof(request)) return CompleteRequest(irp, STATUS_INVALID_PARAMETER);
        memcpy(&request, systemBuffer, sizeof(request));
        return CompleteRequest(irp, ExnAnswerProcessInformation(&request, &caller));
    }
    case IOCTL_EXNTOS_QUERY_DEBUG_FILTER_STATE: {
        EXNTOS_DEBUG_FILTER_REQUEST request;
        ULONG answer = 0;
        NTSTATUS status;
        if (inputLength != sizeof(request) || ReadUlong(stack, STACK_OUTPUT_BUFFER_LENGTH) < sizeof(answer))
            return CompleteRequest(irp, STATUS_INVALID_PARAMETER);
        memcpy(&request, systemBuffer, sizeof(request));
        status = ExnQueryDebugFilterState(request.ComponentId, request.Level, &answer);
        if (!NT_SUCCESS(status)) return CompleteRequest(irp, status);
        memcpy(systemBuffer, &answer, sizeof(answer));
        return CompleteRequestWithInformation(irp, STATUS_SUCCESS, sizeof(answer));
    }
    case IOCTL_EXNTOS_SET_DEBUG_FILTER_STATE: {
        EXNTOS_DEBUG_FILTER_REQUEST request;
        if (inputLength != sizeof(request)) return CompleteRequest(irp, STATUS_INVALID_PARAMETER);
        memcpy(&request, systemBuffer, sizeof(request));
        return CompleteRequest(irp, ExnSetDebugFilterState(request.ComponentId, request.Level, request.State,
                                                           caller.RequestorMode));
    }
    case IOCTL_EXNTOS_UNLOAD_KEY: {
        /* Windows XP's NtUnloadKeyEx (exntos_unloadkey.c); its status is the output. */
        EXNTOS_UNLOAD_KEY_REQUEST request;
        NTSTATUS answer;
        if (inputLength != sizeof(request) || ReadUlong(stack, STACK_OUTPUT_BUFFER_LENGTH) < sizeof(answer))
            return CompleteRequest(irp, STATUS_INVALID_PARAMETER);
        memcpy(&request, systemBuffer, sizeof(request));
        answer = ExnUnloadKeyEx(&request, caller.RequestorMode);
        memcpy(systemBuffer, &answer, sizeof(answer));
        return CompleteRequestWithInformation(irp, STATUS_SUCCESS, sizeof(answer));
    }
    case IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS: {
        /* A creating process names the Known DLLs its new process's
           activation contexts redirect (exntos_knowndlls.c). The request is
           about 1 KB: copied out of the system buffer onto the pool, not the
           stack. */
        EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST *request;
        NTSTATUS status;
        if (inputLength != sizeof(*request)) return CompleteRequest(irp, STATUS_INVALID_PARAMETER);
        request = (EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(*request),
                                                                               EXNTOS_REQUEST_POOL_TAG);
        if (request == NULL) return CompleteRequest(irp, STATUS_INSUFFICIENT_RESOURCES);
        memcpy(request, systemBuffer, sizeof(*request));
        status = ExnSetKnownDllRedirections(request, caller.RequestorMode);
        ExFreePool(request);
        return CompleteRequest(irp, status);
    }
    default:
        return CompleteRequest(irp, STATUS_INVALID_DEVICE_REQUEST);
    }
}

/*----------------------------------------------------------------------------
 * Fast I/O: the I/O manager asks a driver's FastIoDeviceControl before it
 * makes a request packet, on the caller's thread and with the caller's own
 * addresses. A traced program sends an event for every step it logs, and each
 * is over at once, so they are served here -- as Windows 2000's WMI device
 * serves its own. FALSE: the request takes the usual way.
 *--------------------------------------------------------------------------*/
typedef BOOLEAN (__stdcall *EXN_FAST_DEVICE_CONTROL)(PVOID fileObject, BOOLEAN wait, PVOID input, ULONG inputLength,
                                                     PVOID output, ULONG outputLength, ULONG ioControlCode,
                                                     IO_STATUS_BLOCK *ioStatus, PVOID deviceObject);
typedef struct _EXN_FAST_IO_DISPATCH {                      /* FAST_IO_DISPATCH                */
    ULONG                   SizeOfFastIoDispatch;
    PVOID                   Before[9];                      /* FastIoCheckIfPossible to
                                                               FastIoUnlockAllByKey            */
    EXN_FAST_DEVICE_CONTROL FastIoDeviceControl;
    PVOID                   Behind[17];                     /* AcquireFileForNtCreateSection to
                                                               ReleaseForCcFlush               */
} EXN_FAST_IO_DISPATCH;
typedef char AssertFastIoDispatchSize[sizeof(EXN_FAST_IO_DISPATCH) == 0x70 ? 1 : -1];

static BOOLEAN __stdcall FastDeviceControl(PVOID fileObject, BOOLEAN wait, PVOID input, ULONG inputLength, PVOID output,
                                           ULONG outputLength, ULONG ioControlCode, IO_STATUS_BLOCK *ioStatus,
                                           PVOID deviceObject)
{
    (void)fileObject; (void)wait; (void)output; (void)outputLength;
    if (deviceObject != g_device || (ioControlCode != IOCTL_EXTRACE_MESSAGE && ioControlCode != IOCTL_EXTRACE_EVENT))
        return FALSE;
    ioStatus->Status = ExnTraceProgramEvent(ioControlCode, input, inputLength);
    ioStatus->Information = 0;
    return TRUE;
}

static EXN_FAST_IO_DISPATCH g_fastIoDispatch;               /* read for as long as the driver is there */

void ExnStartInformationDevice(PVOID driverObject)
{
    static const WCHAR deviceName[] = EXNTOS_DEVICE_NAME;
    DRIVER_DISPATCH *majorFunctions = (DRIVER_DISPATCH *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    UNICODE_STRING name;
    ULONG majorFunction;

    /* What this kernel lets the device serve. The NUMA classes always (they
       need nothing of the kernel's private structures); the process classes
       on a verified kernel, class 64 when its handle walk is possible --
       otherwise those answer "not served here" and Windows 2000's own service
       answers them. XP's image names need both a verified kernel and class
       64's handle walk. */
    g_processLayoutVerified = ExnKernelLayoutVerified();
    ExnStartHandleInformation();
    if (g_processLayoutVerified) ExnStartImageNames();
    name.Buffer = (WCHAR *)deviceName;
    name.Length = (USHORT)(sizeof(deviceName) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(deviceName);
    if (!NT_SUCCESS(IoCreateDevice(driverObject, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_device))) {
        g_device = NULL;
        return;
    }
    for (majorFunction = 0; majorFunction <= IRP_MJ_MAXIMUM_FUNCTION; majorFunction++)
        majorFunctions[majorFunction] = DispatchOther;
    majorFunctions[IRP_MJ_CREATE] = DispatchCreateClose;
    majorFunctions[IRP_MJ_CLEANUP] = DispatchCleanup;
    majorFunctions[IRP_MJ_CLOSE] = DispatchCreateClose;
    majorFunctions[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    g_fastIoDispatch.SizeOfFastIoDispatch = sizeof(g_fastIoDispatch);
    g_fastIoDispatch.FastIoDeviceControl = FastDeviceControl;
    *(EXN_FAST_IO_DISPATCH **)((UCHAR *)driverObject + DRIVER_OBJECT_FAST_IO_DISPATCH) = &g_fastIoDispatch;
}

void ExnStopInformationDevice(void)
{
    if (g_device != NULL) {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
    ExnStopImageNames();                                  /* no query is left: the device is gone */
}
