/*============================================================================
 * exntos_eventlogger.c -- Windows XP's event logger: the kernel's own events
 *                         -- processes and threads that start and end, images
 *                         that are loaded -- for a trace session beside the
 *                         kernel logger's.
 *
 * WHAT WINDOWS XP ADDED (ntkrnlmp 5.1.2600.5512, read with its public symbols)
 * ---------------------------------------------------------------------------
 * Windows 2000 writes the kernel's events into one session alone, the kernel
 * logger's, which a measuring program (perfmon, tracelog) takes for itself and
 * sets up as it needs it. Windows XP has a second one for WMI: whoever starts
 * a session with the GUID below (WmiEventLoggerGuid, 004F2928) gets these
 * events as well, with nothing more to ask for (WmipStartLogger notes the
 * session in WmipEventLogger and switches the three kinds on). WMI's provider
 * of Win32_ProcessStartTrace and its relatives (krnlprov.dll) lives on it.
 *
 *     process   type 1 it starts, 2 it has ended          (WmiTraceProcess 004B6AFA)
 *         ULONG page directory (a page's number), process, parent, terminal
 *               session, exit status (0 at the start)
 *         TOKEN_USER and the SID, or a ULONG 0            whose process it is
 *         CHAR  the image's file name [16]
 *     thread    type 1 it starts                          (WmiTraceThread 004991D8)
 *         ULONG process, thread, kernel stack's base and limit, user stack's
 *               base and limit, start address, Win32 start address
 *         CHAR  wait mode (-1: none)
 *     thread    type 2 it has ended
 *         ULONG process, thread
 *     image     type 10 it is loaded                      (WmipTraceLoadImage 005711F8)
 *         ULONG base, size, process
 *         WCHAR the file's name, with its NUL
 *
 * ON WINDOWS 2000
 * ---------------
 * Windows XP writes them at the places where the kernel calls the routines
 * drivers have registered for such news (PsSetCreateProcessNotifyRoutine and
 * its two relatives), and Windows 2000 calls these at the same places: for a
 * process when its first thread is made and when its last one ends, for a
 * thread before it runs for the first time and as it ends, for an image when it
 * is mapped. So the driver registers three, for good, and each looks for the
 * session first: as long as WMI has none, that is all that happens.
 *
 * What the kernel does not tell is read where Windows XP reads it:
 *   - a thread at its start is not found by its id yet (PsLookupThreadByThreadId
 *     takes only those that a handle has been given for): it is the last one in
 *     its process's list, into which the caller has just entered it and which
 *     the caller still has locked;
 *   - the user stack is the one the thread's TEB was made with (MmCreateTeb
 *     copies the same INITIAL_TEB Windows XP's event is taken from).
 *
 * The events go through the driver's writer for classic events
 * (ExnTraceDriverEvent), so any consumer can read them: they carry the GUIDs
 * Windows XP's consumer side gives the kernel's events.
 *
 * IRQL: PASSIVE_LEVEL, in the thread that makes, ends or loads.
 *============================================================================*/
#include "exntos.h"
#include "exntos_layout.h"

/* An event of the kernel's, in the form a driver hands one to IoWMIWriteEvent:
   its header, then where the parts of its data lie (WNODE_FLAG_USE_MOF_PTR). */
typedef struct _EVENT_PART {                        /* MOF_FIELD */
    ULONG Address, AddressHigh;
    ULONG Length;
    ULONG DataType;
} EVENT_PART;
#define EVENT_PARTS_AT_MOST     4u

typedef struct _KERNEL_EVENT {
    ULONG      Size;                                /* the header and the parts in use     */
    UCHAR      Type, Level;
    USHORT     Version;
    ULONG      Session, SessionHigh;                /* the trace handle: the session's id  */
    ULONG      Time[2];                             /* filled in by the writer             */
    ULONG      Class[4];                            /* the GUID of the kind of event       */
    ULONG      ClientContext;
    ULONG      Flags;
    EVENT_PART Parts[EVENT_PARTS_AT_MOST];
} KERNEL_EVENT;
#define EVENT_HEADER_BYTES      0x30u
#define EVENT_IS_TRACED         0x00020000UL        /* WNODE_FLAG_TRACED_GUID              */
#define EVENT_HAS_PARTS         0x00100000UL        /* WNODE_FLAG_USE_MOF_PTR              */
#define EVENT_VERSION           1u

#define EVENT_TYPE_START        1u                  /* EVENT_TRACE_TYPE_START              */
#define EVENT_TYPE_END          2u                  /* EVENT_TRACE_TYPE_END                */
#define EVENT_TYPE_LOAD         10u                 /* EVENT_TRACE_TYPE_LOAD               */

/* {44608A51-1851-4456-98B2-B300E931EE41}: the session's (WmiEventLoggerGuid). */
static const ULONG kEventLoggerGuid[4] = { 0x44608A51UL, 0x44561851UL, 0x00B3B298UL, 0x41EE31E9UL };
/* {3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}, {3D6FA8D1-...}: ProcessGuid, ThreadGuid. */
static const ULONG kProcessClass[4] = { 0x3D6FA8D0UL, 0x11D0FE05UL, 0xC000DA9DUL, 0x7CBAD74FUL };
static const ULONG kThreadClass[4] =  { 0x3D6FA8D1UL, 0x11D0FE05UL, 0xC000DA9DUL, 0x7CBAD74FUL };
/* {2CB15D1D-5FC1-11D2-ABE1-00A0C911F518}: ImageLoadGuid. */
static const ULONG kImageClass[4] =   { 0x2CB15D1DUL, 0x11D25FC1UL, 0xA000E1ABUL, 0x18F511C9UL };

#define TOKEN_USER_CLASS        1                   /* TokenUser                           */
#define TOKEN_USER_BYTES        8u                  /* the SID's address and attributes    */
#define SID_SUBAUTHORITY_COUNT  1u                  /* SID: UCHAR SubAuthorityCount        */
#define SID_FIXED_BYTES         8u
#define NO_WAIT_MODE            0xFFu
#define TEB_STACK_BASE          0x04u               /* NT_TIB, the same in every NT        */
#define TEB_STACK_LIMIT         0x08u
#define TEB_STACK_BYTES_READ    0x0Cu
#define IMAGE_NAME_BYTES_MOST   0xFFF5u             /* what Windows XP still writes        */

typedef void (__stdcall *CREATE_THREAD_NOTIFY_ROUTINE)(HANDLE processId, HANDLE threadId, BOOLEAN isStart);
__declspec(dllimport) NTSTATUS __stdcall PsSetCreateThreadNotifyRoutine(CREATE_THREAD_NOTIFY_ROUTINE notifyRoutine);
__declspec(dllimport) PVOID    __stdcall PsReferencePrimaryToken(PVOID process);
__declspec(dllimport) NTSTATUS __stdcall SeQueryInformationToken(PVOID token, int informationClass, PVOID *information);

/* Whether the kernel's structures and its trace sessions are the known ones. */
static BOOLEAN g_mayLog;

static ULONG FieldOf(const UCHAR *object, ULONG offset) { return *(const ULONG *)(object + offset); }

/*----------------------------------------------------------------------------
 * Writing one.
 *--------------------------------------------------------------------------*/
static void BeginEvent(KERNEL_EVENT *event, ULONG session, const ULONG *eventClass, UCHAR type)
{
    memset(event, 0, sizeof(*event));
    event->Size = EVENT_HEADER_BYTES;
    event->Type = type;
    event->Version = EVENT_VERSION;
    event->Session = session;
    memcpy(event->Class, eventClass, sizeof(event->Class));
    event->Flags = EVENT_IS_TRACED | EVENT_HAS_PARTS;
}

static void AddPart(KERNEL_EVENT *event, const void *data, ULONG bytes)
{
    EVENT_PART *part = &event->Parts[(event->Size - EVENT_HEADER_BYTES) / sizeof(EVENT_PART)];
    part->Address = (ULONG)(ULONG_PTR)data;
    part->Length = bytes;
    event->Size += sizeof(EVENT_PART);
}

/*----------------------------------------------------------------------------
 * Processes.
 *--------------------------------------------------------------------------*/
/* The user a process belongs to: TOKEN_USER, the caller's to free, or NULL. */
static PVOID UserOf(PVOID process)
{
    PVOID token = PsReferencePrimaryToken(process), user = NULL;
    if (token == NULL) return NULL;
    if (!NT_SUCCESS(SeQueryInformationToken(token, TOKEN_USER_CLASS, &user))) user = NULL;
    ObfDereferenceObject(token);
    return user;
}

static void LogProcess(ULONG session, const UCHAR *process, HANDLE parentId, HANDLE processId, BOOLEAN isStart)
{
    static const ULONG kNoUser = 0;
    PVOID user = UserOf((PVOID)process);
    KERNEL_EVENT event;
    ULONG numbers[5];

    numbers[0] = ExnPageDirectoryFrame(process);
    numbers[1] = (ULONG)(ULONG_PTR)processId;
    numbers[2] = (ULONG)(ULONG_PTR)parentId;
    numbers[3] = FieldOf(process, EPROCESS_SESSION_ID);
    numbers[4] = isStart ? 0 : FieldOf(process, EPROCESS_EXIT_STATUS);
    BeginEvent(&event, session, kProcessClass, isStart ? EVENT_TYPE_START : EVENT_TYPE_END);
    AddPart(&event, numbers, sizeof(numbers));
    if (user != NULL) {
        const UCHAR *sid = *(const UCHAR *const *)user;
        AddPart(&event, user, TOKEN_USER_BYTES);
        AddPart(&event, sid, SID_FIXED_BYTES + sid[SID_SUBAUTHORITY_COUNT] * sizeof(ULONG));
    } else {
        AddPart(&event, &kNoUser, sizeof(kNoUser));
    }
    AddPart(&event, process + EPROCESS_IMAGE_FILE_NAME, IMAGE_FILE_NAME_BYTES);
    ExnTraceDriverEvent(&event);
    if (user != NULL) ExFreePool(user);
}

static void __stdcall ProcessStartsOrEnds(HANDLE parentId, HANDLE processId, BOOLEAN isStart)
{
    ULONG session = ExnAcquireSessionOfGuid(kEventLoggerGuid);
    PVOID process = NULL;
    if (session == 0) return;
    if (isStart) {
        /* Its maker's thread runs here. */
        if (NT_SUCCESS(PsLookupProcessByProcessId(processId, &process))) {
            LogProcess(session, (const UCHAR *)process, parentId, processId, TRUE);
            ObfDereferenceObject(process);
        }
    } else {
        /* Its own last thread does. A process that ends otherwise never had one,
           and its start was not told either. */
        process = IoGetCurrentProcess();
        if (PsGetCurrentProcessId() == processId)
            LogProcess(session, (const UCHAR *)process, parentId, processId, FALSE);
    }
    ExnReleaseSession(session);
}

/*----------------------------------------------------------------------------
 * Threads.
 *--------------------------------------------------------------------------*/
typedef struct _THREAD_START {                      /* the event's data */
    ULONG ProcessId, ThreadId;
    ULONG StackBase, StackLimit;
    ULONG UserStackBase, UserStackLimit;
    ULONG StartAddress, Win32StartAddress;
    ULONG WaitMode;                                 /* a CHAR, and what fills it up to a ULONG */
} THREAD_START;

/* The thread its process's list has got last, when it is the one meant. */
static const UCHAR *NewestThread(const UCHAR *process, HANDLE threadId)
{
    const LIST_ENTRY *head = (const LIST_ENTRY *)(process + EPROCESS_THREAD_LIST_HEAD), *last = head->Blink;
    const UCHAR *thread = (const UCHAR *)last - ETHREAD_THREAD_LIST_ENTRY;
    if (last == head || last->Flink != head) return NULL;
    return FieldOf(thread, ETHREAD_CID_THREAD) == (ULONG)(ULONG_PTR)threadId &&
           FieldOf(thread, ETHREAD_THREADS_PROCESS) == (ULONG)(ULONG_PTR)process ? thread : NULL;
}

/* The stack a program's thread gets, from its TEB in its process's own memory. */
static void ReadUserStack(PVOID process, const UCHAR *thread, THREAD_START *start)
{
    const UCHAR *teb = (const UCHAR *)(ULONG_PTR)FieldOf(thread, KTHREAD_TEB);
    BOOLEAN isElsewhere = process != IoGetCurrentProcess();
    KAPC_STATE apcState;
    if (teb == NULL) return;                        /* a thread of the system's */
    if (isElsewhere) KeStackAttachProcess(process, &apcState);
    __try {
        if (teb + TEB_STACK_BYTES_READ <= (const UCHAR *)MmUserProbeAddress) {
            start->UserStackBase = FieldOf(teb, TEB_STACK_BASE);
            start->UserStackLimit = FieldOf(teb, TEB_STACK_LIMIT);
        }
    } __except (1) {
        start->UserStackBase = start->UserStackLimit = 0;
    }
    if (isElsewhere) KeUnstackDetachProcess(&apcState);
}

static void LogThreadStart(ULONG session, PVOID process, HANDLE processId, HANDLE threadId)
{
    const UCHAR *thread = NewestThread((const UCHAR *)process, threadId);
    THREAD_START start;
    KERNEL_EVENT event;
    if (thread == NULL) return;
    memset(&start, 0, sizeof(start));
    start.ProcessId = (ULONG)(ULONG_PTR)processId;
    start.ThreadId = (ULONG)(ULONG_PTR)threadId;
    start.StackBase = FieldOf(thread, KTHREAD_STACK_BASE);
    start.StackLimit = FieldOf(thread, KTHREAD_STACK_LIMIT);
    ReadUserStack(process, thread, &start);
    start.StartAddress = FieldOf(thread, ETHREAD_START_ADDRESS);
    start.Win32StartAddress = FieldOf(thread, ETHREAD_WIN32_START_ADDRESS);
    start.WaitMode = NO_WAIT_MODE;
    BeginEvent(&event, session, kThreadClass, EVENT_TYPE_START);
    AddPart(&event, &start, sizeof(start));
    ExnTraceDriverEvent(&event);
}

static void __stdcall ThreadStartsOrEnds(HANDLE processId, HANDLE threadId, BOOLEAN isStart)
{
    ULONG session = ExnAcquireSessionOfGuid(kEventLoggerGuid);
    if (session == 0) return;
    if (isStart) {
        PVOID process = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(processId, &process))) {
            LogThreadStart(session, process, processId, threadId);
            ObfDereferenceObject(process);
        }
    } else {
        HANDLE ids[2];
        KERNEL_EVENT event;
        ids[0] = processId;
        ids[1] = threadId;
        BeginEvent(&event, session, kThreadClass, EVENT_TYPE_END);
        AddPart(&event, ids, sizeof(ids));
        ExnTraceDriverEvent(&event);
    }
    ExnReleaseSession(session);
}

/*----------------------------------------------------------------------------
 * Images: a program's and the system's (exntos_exports.c's routine, which the
 * kernel calls for every one, calls this).
 *--------------------------------------------------------------------------*/
void ExnEventLoggerImageLoaded(const UNICODE_STRING *fileName, HANDLE processId, const EXN_IMAGE_INFO *image)
{
    static const WCHAR kEndOfName = 0;
    ULONG session, numbers[3];
    KERNEL_EVENT event;
    if (!g_mayLog || image == NULL || fileName == NULL || fileName->Buffer == NULL || fileName->Length == 0 ||
        fileName->Length > IMAGE_NAME_BYTES_MOST) return;
    session = ExnAcquireSessionOfGuid(kEventLoggerGuid);
    if (session == 0) return;
    numbers[0] = (ULONG)(ULONG_PTR)image->ImageBase;
    numbers[1] = image->ImageSize;
    numbers[2] = (ULONG)(ULONG_PTR)processId;
    BeginEvent(&event, session, kImageClass, EVENT_TYPE_LOAD);
    AddPart(&event, numbers, sizeof(numbers));
    AddPart(&event, fileName->Buffer, fileName->Length);
    AddPart(&event, &kEndOfName, sizeof(kEndOfName));
    ExnTraceDriverEvent(&event);
    ExnReleaseSession(session);
}

/*----------------------------------------------------------------------------
 * The start: DriverEntry, once.
 *--------------------------------------------------------------------------*/
void ExnStartEventLogger(void)
{
    if (!ExnTraceLoggerAvailable() || !ExnKernelLayoutVerified()) return;
    g_mayLog = TRUE;
    /* Windows 2000 has room for eight routines of each kind. Without a free
       place such events are not told; the others are. A thread's routine cannot
       be taken back. */
    if (NT_SUCCESS(PsSetCreateProcessNotifyRoutine(ProcessStartsOrEnds, FALSE))) ExnKeepLoadedUntilRestart();
    if (NT_SUCCESS(PsSetCreateThreadNotifyRoutine(ThreadStartsOrEnds))) ExnKeepLoadedUntilRestart();
}
