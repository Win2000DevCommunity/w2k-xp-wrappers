/*============================================================================
 * exntos_trace.c -- Windows XP's event tracing exports for Windows 2000's
 *                   kernel, over Windows 2000's own trace sessions:
 *                     WmiTraceMessage, WmiTraceMessageVa   message events
 *                     WmiQueryTraceInformation              about a session's handle
 *                     WmiStartTrace, WmiStopTrace, WmiQueryTrace,
 *                     WmiUpdateTrace, WmiFlushTrace         a session, from a driver
 *                     WmiGetClock                           the trace clocks
 *                     NtTraceEvent                          the system service's routine,
 *                                                           classic events with it
 *                   and what user mode's NtTraceEvent and FlushTrace need of
 *                   the kernel (include/extrace.h).
 *
 * WHAT WINDOWS XP ADDED (ntoskrnl 5.1.2600.5512, read with its public symbols)
 * ---------------------------------------------------------------------------
 * A trace session collects events in buffers and writes them to a file or to
 * a program that listens. Windows 2000 knows the classic event: an
 * EVENT_TRACE_HEADER of 48 bytes, then data. Windows XP's drivers and services
 * log with WPP software tracing, whose event is the message event:
 *
 *     USHORT Size; USHORT 0x9000;          the marker TRACE_HEADER_FLAG | TRACE_MESSAGE
 *     USHORT MessageNumber; USHORT Flags;  which of the parts below follow
 *     ULONG  Sequence                      TRACE_MESSAGE_SEQUENCE
 *     GUID   Message or ULONG Component    TRACE_MESSAGE_GUID / _COMPONENTID
 *     LARGE_INTEGER Time                   _TIMESTAMP (the system's time) or
 *                                          _PERFORMANCE_TIMESTAMP
 *     ULONG  Thread, Process               TRACE_MESSAGE_SYSTEMINFO
 *     the arguments
 *
 * The classic event got one more field: the header's 64 bits for the thread
 * became the thread and the process. A program that reads a trace on Windows XP
 * asks for Header.ProcessId and gets it from every event. And an event may
 * bring a time of its own (WNODE_FLAG_USE_TIMESTAMP).
 *
 * WmiTraceMessageVa writes one: the logger's reference count is raised, the
 * session looked up, room for the event reserved in the processor's current
 * buffer (WmipReserveTraceBuffer), the event filled in, the buffer's and the
 * logger's reference counts lowered again.
 *
 * ON WINDOWS 2000
 * ---------------
 * The sessions, their buffers and the thread that writes them are Windows
 * 2000's, and so is the reservation: the same WmipReserveTraceBuffer, which
 * counts references the same way but takes the logger's id. Windows 2000's
 * kernel exports none of it, but it exports IoWMIWriteEvent, and that
 * routine's code leads to everything needed (LearnTraceLogger):
 *
 *   IoWMIWriteEvent      reads the WMI device object (its extension holds the
 *                        sessions) and calls WmiTraceFastEvent, which
 *   WmiTraceFastEvent    raises WmipRefCount[logger id] and calls
 *   WmipReserveTraceBuffer, whose code shows where a session keeps what is
 *                        used here, and which calls WmipSwitchBuffer.
 *
 * Every field and routine is confirmed by the instructions that use it; on a
 * kernel whose code reads otherwise nothing is used, and the names are not
 * published (ExnTraceLoggerAvailable). All eight kernels of Service Pack 4
 * and its Update Rollup 1 -- one or more processors, with or without PAE --
 * have the same instructions (test/host/exntos_trace_hosttest.py).
 *
 * The session controls go to Windows 2000's own through \Device\WMIDataDevice,
 * as advapi32's StartTrace and ControlTrace do, with Windows XP's description
 * of a session (WMI_LOGGER_INFORMATION, 0xA8 bytes) turned into Windows
 * 2000's (0x88 bytes) and back.
 *
 * Flushing is new in Windows XP: a session's writer empties the buffers when
 * they are full or when its timer runs out, and Windows 2000 has no request
 * that asks for it. FlushLogger does what the writer does when the timer runs
 * out -- each processor's buffer is exchanged for an empty one and the full
 * ones are counted into the writer's semaphore -- and waits until they are
 * written.
 *
 * IRQL: message events may be logged at DISPATCH_LEVEL and below, as on
 * Windows XP; above it Windows 2000's reservation gives no buffer once the
 * current one is full. Windows 2000 keeps its tracing code resident while any
 * session runs. Everything else is for PASSIVE_LEVEL.
 *============================================================================*/
#include "exntos.h"
#include "extrace.h"
#include "exntos_ctlcodes.h"

#define STATUS_INFO_LENGTH_MISMATCH_VALUE   ((NTSTATUS)0xC0000004L)
#define STATUS_NO_MEMORY                    ((NTSTATUS)0xC0000017L)
#define STATUS_INVALID_PARAMETER_MIX        ((NTSTATUS)0xC0000030L)
#define STATUS_NOT_IMPLEMENTED              ((NTSTATUS)0xC0000002L)
#define STATUS_INVALID_BUFFER_SIZE          ((NTSTATUS)0xC0000206L)
#define STATUS_NOT_FOUND                    ((NTSTATUS)0xC0000225L)
#define STATUS_MORE_ENTRIES                 ((NTSTATUS)0x00000105L)
#define STATUS_WMI_INSTANCE_NOT_FOUND       ((NTSTATUS)0xC0000296L)

/* Windows 2000's trace sessions: 32 loggers; id 0 is the kernel logger's,
   which its handle shows as 0xFFFF, id 1 the global logger's. */
#define LOGGER_COUNT                        32u
#define GLOBAL_LOGGER_ID                    1u
#define KERNEL_LOGGER_HANDLE_ID             0xFFFFu

/* The WMI device's extension: a pointer to each session, at its logger id;
   the extension's own address marks an id that is being set up. */
#define DEVICE_OBJECT_EXTENSION             0x28
#define EXTENSION_LOGGERS                   0x50

/* A session (WMI_LOGGER_CONTEXT, Windows 2000 SP4 and its Update Rollup 1). */
#define LOGGER_SEMAPHORE                    0x14    /* KSEMAPHORE: buffers for the writer        */
#define LOGGER_ID                           0x40
#define LOGGER_FLUSH_LIST                   0x50    /* LIST_ENTRY: buffers for the writer        */
#define LOGGER_PROCESSOR_BUFFERS            0x5C    /* a buffer for each processor               */
#define LOGGER_COLLECTING                   0x74    /* ULONG: the session runs                   */
#define LOGGER_MODE                         0x88    /* ULONG: EVENT_TRACE_xxx_MODE               */
#define LOGGER_BUFFER_SIZE                  0xB0    /* ULONG, bytes                              */
#define LOGGER_EVENTS_LOST                  0xC0
#define LOGGER_BUFFERS_WRITTEN              0xC4
#define LOGGER_GUID                         0xD4    /* GUID: who started it named the session so */

/* A trace buffer's header (WMI_BUFFER_HEADER). */
#define BUFFER_REFERENCES                   0x00
#define BUFFER_CURRENT_OFFSET               0x08
#define BUFFER_PROCESSOR                    0x28    /* UCHAR                                     */
#define BUFFER_STATE                        0x2C
#define BUFFER_STATE_FULL                   2u
#define BUFFER_HEADER_BYTES                 0x48

/* Session modes only Windows XP numbers messages for (evntrace.h). */
#define EVENT_TRACE_USE_GLOBAL_SEQUENCE     0x00004000UL
#define EVENT_TRACE_USE_LOCAL_SEQUENCE      0x00008000UL

/* KPROCESS and KTHREAD times in clock ticks, ULONG (x86, Windows 2000;
   exntos_layout.h's checks cover them). */
#define KPROCESS_KERNEL_TIME                0x38
#define KPROCESS_USER_TIME                  0x3C
#define KTHREAD_KERNEL_TIME                 0x138
#define KTHREAD_USER_TIME                   0x13C

/* The message event. */
#define MESSAGE_HEADER_BYTES                8u
#define MESSAGE_EVENT_MARKER                0x9000u /* TRACE_HEADER_FLAG | TRACE_MESSAGE, high word */

typedef int (__stdcall *RESERVE_TRACE_BUFFER)(ULONG loggerId, ULONG requiredSize, UCHAR **bufferHeader);
typedef UCHAR *(__stdcall *SWITCH_BUFFER)(UCHAR *logger, UCHAR *bufferHeader, ULONG processor);

/* What LearnTraceLogger found; Reserve is NULL when the kernel's code is not
   the one described above. */
static struct {
    PVOID                *DeviceObject;         /* WmipServiceDeviceObject                   */
    volatile LONG        *References;           /* WmipRefCount, one for each logger id      */
    RESERVE_TRACE_BUFFER  Reserve;              /* WmipReserveTraceBuffer                    */
    SWITCH_BUFFER         SwitchBuffer;         /* WmipSwitchBuffer                          */
} g_trace;

/* The numbers of the messages of sessions that ask for them. */
static volatile LONG g_globalSequence;
static volatile LONG g_loggerSequence[LOGGER_COUNT];

/* ntoskrnl.exe and hal.dll exports only this file uses. */
__declspec(dllimport) LONGLONG  __stdcall KeQueryPerformanceCounter(LONGLONG *performanceFrequency);
__declspec(dllimport) LONG      __stdcall KeReleaseSemaphore(PVOID semaphore, LONG increment, LONG adjustment, BOOLEAN wait);
__declspec(dllimport) extern CHAR KeNumberProcessors;       /* the kernel's variable itself (a CCHAR) */
__declspec(dllimport) void      __stdcall ExRaiseAccessViolation(void);
__declspec(dllimport) NTSTATUS  __stdcall ZwDeviceIoControlFile(HANDLE fileHandle, HANDLE event, PVOID apcRoutine,
                                                                PVOID apcContext, IO_STATUS_BLOCK *ioStatus,
                                                                ULONG ioControlCode, PVOID inputBuffer, ULONG inputLength,
                                                                PVOID outputBuffer, ULONG outputLength);

/*----------------------------------------------------------------------------
 * Finding the logger in the running kernel's code.
 *--------------------------------------------------------------------------*/
#define WRITE_EVENT_CODE_BYTES      0x80    /* IoWMIWriteEvent: to its call of WmiTraceFastEvent      */
#define FAST_EVENT_CODE_BYTES       0x80    /* WmiTraceFastEvent: to its call of the reservation     */
#define RESERVE_CODE_BYTES          0x1C0   /* WmipReserveTraceBuffer, whole                          */

static const USHORT kReadDeviceObject[] = {             /* mov eax, [WmipServiceDeviceObject]         */
    0xA1, EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE };
static const USHORT kReadExtension[] = {                /* mov ecx, [eax + DeviceExtension]           */
    0x8B, 0x48, DEVICE_OBJECT_EXTENSION };
static const USHORT kReadLoggerOfEvent[] = {            /* cmp dword ptr [ecx + edx*4 + loggers], 0   */
    0x83, 0x7C, 0x91, EXTENSION_LOGGERS, 0x00 };
static const USHORT kCallFastEvent[] = {                /* mov edx, edi; call WmiTraceFastEvent       */
    0x8B, 0xD7, 0xE8 };
static const USHORT kReferenceLogger[] = {              /* lea reg, [edx*4 + WmipRefCount]            */
    0x8D, EXN_ANY_BYTE, 0x95, EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE };
static const USHORT kCallReserve[] = {                  /* push eax; push size; push id; call Reserve */
    0x50, EXN_ANY_BYTE, EXN_ANY_BYTE, 0xE8 };
static const USHORT kReserveLoggerLimit[] = {           /* cmp ecx, 20h                               */
    0x83, 0xF9, LOGGER_COUNT };
static const USHORT kReserveReadLogger[] = {            /* mov edi, [eax + ecx*4 + loggers]           */
    0x8B, 0x7C, 0x88, EXTENSION_LOGGERS };
static const USHORT kReserveIsCollecting[] = {          /* cmp dword ptr [edi + collecting], 0        */
    0x83, 0x7F, LOGGER_COLLECTING, 0x00 };
static const USHORT kReserveProcessorBuffers[] = {      /* mov ecx, [edi + processor buffers]         */
    0x8B, 0x4F, LOGGER_PROCESSOR_BUFFERS };
static const USHORT kReserveCurrentOffset[] = {         /* lea eax, [esi + current offset]            */
    0x8D, 0x46, BUFFER_CURRENT_OFFSET };
static const USHORT kReserveBufferSize[] = {            /* cmp eax, [edi + buffer size]               */
    0x3B, 0x87, LOGGER_BUFFER_SIZE, 0x00, 0x00, 0x00 };
static const USHORT kReserveBufferFull[] = {            /* mov dword ptr [esi + state], 2             */
    0xC7, 0x46, BUFFER_STATE, BUFFER_STATE_FULL, 0x00, 0x00, 0x00 };
static const USHORT kReserveSemaphore[] = {             /* lea esi, [edi + semaphore]                 */
    0x8D, 0x77, LOGGER_SEMAPHORE };
static const USHORT kReserveProcessorNumber[] = {       /* mov [edx + processor], bl                  */
    0x88, 0x5A, BUFFER_PROCESSOR };
static const USHORT kReserveEventLost[] = {             /* inc dword ptr [edi + events lost]          */
    0xFF, 0x87, LOGGER_EVENTS_LOST, 0x00, 0x00, 0x00 };

/* The kernel image a routine lies in. */
static BOOLEAN FindKernelImage(const void *routine, EXN_CODE_IMAGE *image)
{
    EXN_SYSTEM_MODULES *list = ExnTakeSystemModules(0x72547845UL /* "ExTr" */);
    BOOLEAN found = FALSE;
    ULONG index;
    if (list == NULL) return FALSE;
    for (index = 0; index < list->NumberOfModules && !found; index++) {
        const UCHAR *base = (const UCHAR *)list->Modules[index].ImageBase;
        if ((const UCHAR *)routine < base || (const UCHAR *)routine >= base + list->Modules[index].ImageSize) continue;
        image->Base = base;
        image->Size = list->Modules[index].ImageSize;
        found = TRUE;
    }
    ExFreePool(list);
    return found;
}

/* The routine called right behind a sequence that ends with the call's
   opcode; NULL when the sequence is not there. */
static const UCHAR *RoutineCalledAfter(const EXN_CODE_IMAGE *image, const UCHAR *code, ULONG length,
                                       const USHORT *sequence, ULONG sequenceLength)
{
    LONG offset = ExnFindSequence(image, code, length, sequence, sequenceLength);
    if (offset == EXN_SEQUENCE_NOT_FOUND) return NULL;
    return ExnCallTarget(image, code + offset + sequenceLength - 1);
}

static BOOLEAN ReservationIsAsKnown(const EXN_CODE_IMAGE *image, const UCHAR *reserve)
{
    return ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveLoggerLimit)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveReadLogger)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveIsCollecting)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveProcessorBuffers)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveCurrentOffset)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveBufferSize)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveSemaphore)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveProcessorNumber)) &&
           ExnHasSequence(image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveEventLost));
}

/* DriverEntry, once. */
void ExnLearnTraceLogger(void)
{
    const UCHAR *writeEvent = (const UCHAR *)IoWMIWriteEvent, *fastEvent, *reserve, *switchBuffer = NULL;
    EXN_CODE_IMAGE image;
    UCHAR *deviceObject, *references;
    LONG bufferFull;
    ULONG offset;

    if (!FindKernelImage(writeEvent, &image)) return;
    deviceObject = ExnAddressInSequence(&image, writeEvent, WRITE_EVENT_CODE_BYTES, EXN_SEQUENCE(kReadDeviceObject), 1);
    if (deviceObject == NULL || !ExnHasSequence(&image, writeEvent, WRITE_EVENT_CODE_BYTES, EXN_SEQUENCE(kReadExtension)) ||
        !ExnHasSequence(&image, writeEvent, WRITE_EVENT_CODE_BYTES, EXN_SEQUENCE(kReadLoggerOfEvent))) return;
    fastEvent = RoutineCalledAfter(&image, writeEvent, WRITE_EVENT_CODE_BYTES, EXN_SEQUENCE(kCallFastEvent));
    if (fastEvent == NULL) return;
    references = ExnAddressInSequence(&image, fastEvent, FAST_EVENT_CODE_BYTES, EXN_SEQUENCE(kReferenceLogger), 3);
    reserve = RoutineCalledAfter(&image, fastEvent, FAST_EVENT_CODE_BYTES, EXN_SEQUENCE(kCallReserve));
    if (references == NULL || reserve == NULL || !ReservationIsAsKnown(&image, reserve)) return;

    /* WmipSwitchBuffer: the first call after the buffer is marked full. */
    bufferFull = ExnFindSequence(&image, reserve, RESERVE_CODE_BYTES, EXN_SEQUENCE(kReserveBufferFull));
    if (bufferFull == EXN_SEQUENCE_NOT_FOUND) return;
    for (offset = (ULONG)bufferFull + sizeof(kReserveBufferFull) / sizeof(USHORT);
         offset < (ULONG)bufferFull + 0x20 && switchBuffer == NULL; offset++)
        if (reserve[offset] == 0xE8) switchBuffer = ExnCallTarget(&image, reserve + offset);
    if (switchBuffer == NULL) return;

    g_trace.DeviceObject = (PVOID *)deviceObject;
    g_trace.References = (volatile LONG *)references;
    g_trace.SwitchBuffer = (SWITCH_BUFFER)switchBuffer;
    g_trace.Reserve = (RESERVE_TRACE_BUFFER)reserve;
}

BOOLEAN ExnTraceLoggerAvailable(void)
{
    return g_trace.Reserve != NULL;
}

/* \Device\WMIServiceDevice, from the variable the logger's code reads. */
PVOID ExnWmiServiceDevice(void)
{
    return g_trace.DeviceObject != NULL ? *g_trace.DeviceObject : NULL;
}

/*----------------------------------------------------------------------------
 * A session by its logger id, held by its reference count while it is used.
 *--------------------------------------------------------------------------*/
/* The logger id of a trace handle: its low word. */
static ULONG LoggerIdOfHandle(ULONGLONG loggerHandle) { return (USHORT)loggerHandle; }

/* The session of `loggerId`, its reference count raised -- NULL, with the
   count as it was, when there is none, or it is not the one in use yet. */
static UCHAR *AcquireLogger(ULONG loggerId)
{
    const UCHAR *extension;
    UCHAR *const volatile *slot, *logger;
    if (g_trace.Reserve == NULL || loggerId >= LOGGER_COUNT || *g_trace.DeviceObject == NULL) return NULL;
    extension = *(const UCHAR **)((const UCHAR *)*g_trace.DeviceObject + DEVICE_OBJECT_EXTENSION);
    if (extension == NULL) return NULL;
    slot = (UCHAR *const volatile *)(extension + EXTENSION_LOGGERS + loggerId * sizeof(PVOID));
    if (*slot == NULL) return NULL;                         /* no session: nothing to hold */
    InterlockedIncrement(&g_trace.References[loggerId]);
    logger = *slot;
    if (logger == NULL || logger == extension || *(const volatile ULONG *)(logger + LOGGER_COLLECTING) == 0) {
        InterlockedDecrement(&g_trace.References[loggerId]);
        return NULL;
    }
    return logger;
}

static void ReleaseLogger(ULONG loggerId) { InterlockedDecrement(&g_trace.References[loggerId]); }

/* The running session that was started with `guid`: its logger id, the session
   held by its reference count until ExnReleaseSession; 0 when there is none
   (the kernel logger's id, which its own GUID stands for). */
ULONG ExnAcquireSessionOfGuid(const void *guid)
{
    const ULONG *wanted = (const ULONG *)guid;
    ULONG loggerId;
    for (loggerId = GLOBAL_LOGGER_ID; loggerId < LOGGER_COUNT; loggerId++) {
        const UCHAR *logger = AcquireLogger(loggerId);
        const ULONG *own;
        if (logger == NULL) continue;
        own = (const ULONG *)(logger + LOGGER_GUID);
        if (own[0] == wanted[0] && own[1] == wanted[1] && own[2] == wanted[2] && own[3] == wanted[3]) return loggerId;
        ReleaseLogger(loggerId);
    }
    return 0;
}

void ExnReleaseSession(ULONG loggerId) { ReleaseLogger(loggerId); }

/*----------------------------------------------------------------------------
 * Message events.
 *--------------------------------------------------------------------------*/
/* The bytes of an event's parts, but for its arguments. Windows XP's own sum
   (WmiTraceMessageVa 0046E7F9), which counts more than it writes for two odd
   choices of flags: a GUID beside a component number, of which only the number
   is written, and a performance counter's stamp without the flag for a stamp,
   for which nothing is. The bytes left over stand behind the arguments. */
static ULONG MessagePartsBytes(ULONG messageFlags)
{
    ULONG bytes = MESSAGE_HEADER_BYTES;
    if (messageFlags & EXTRACE_MESSAGE_SEQUENCE) bytes += sizeof(ULONG);
    if (messageFlags & EXTRACE_MESSAGE_COMPONENTID) bytes += sizeof(ULONG);
    if (messageFlags & EXTRACE_MESSAGE_GUID) bytes += 16;
    if (messageFlags & (EXTRACE_MESSAGE_TIMESTAMP | EXTRACE_MESSAGE_PERFORMANCE_TIMESTAMP)) bytes += sizeof(LONGLONG);
    if (messageFlags & EXTRACE_MESSAGE_SYSTEMINFO) bytes += 2 * sizeof(ULONG);
    return bytes;
}

/* The message number a session gives out: Windows XP counts for the sessions
   that ask for it, over all of them or for each one. */
static ULONG NextSequenceNumber(const UCHAR *logger, ULONG loggerId)
{
    ULONG mode = *(const ULONG *)(logger + LOGGER_MODE);
    if (mode & EVENT_TRACE_USE_GLOBAL_SEQUENCE) return (ULONG)InterlockedIncrement(&g_globalSequence);
    if (mode & EVENT_TRACE_USE_LOCAL_SEQUENCE) return (ULONG)InterlockedIncrement(&g_loggerSequence[loggerId]);
    return 0;
}

static UCHAR *AppendUlong(UCHAR *at, ULONG value) { memcpy(at, &value, sizeof(value)); return at + sizeof(value); }

/* Everything of the event up to its arguments; returns where they begin. */
static UCHAR *WriteMessageParts(UCHAR *event, ULONG eventBytes, ULONG messageFlags, const void *messageGuid,
                                USHORT messageNumber, ULONG sequence)
{
    UCHAR *at = AppendUlong(event, eventBytes | (MESSAGE_EVENT_MARKER << 16));
    at = AppendUlong(at, messageNumber | ((messageFlags & EXTRACE_MESSAGE_FLAG_MASK) << 16));
    if (messageFlags & EXTRACE_MESSAGE_SEQUENCE) at = AppendUlong(at, sequence);
    if (messageFlags & EXTRACE_MESSAGE_COMPONENTID) {
        at = AppendUlong(at, *(const ULONG *)messageGuid);
    } else if (messageFlags & EXTRACE_MESSAGE_GUID) {
        memcpy(at, messageGuid, 16);
        at += 16;
    }
    if (messageFlags & EXTRACE_MESSAGE_TIMESTAMP) {
        LONGLONG time;
        if (messageFlags & EXTRACE_MESSAGE_PERFORMANCE_TIMESTAMP) time = KeQueryPerformanceCounter(NULL);
        else KeQuerySystemTime(&time);
        memcpy(at, &time, sizeof(time));
        at += sizeof(time);
    }
    if (messageFlags & EXTRACE_MESSAGE_SYSTEMINFO) {
        at = AppendUlong(at, (ULONG)(ULONG_PTR)PsGetCurrentThreadId());
        at = AppendUlong(at, (ULONG)(ULONG_PTR)PsGetCurrentProcessId());
    }
    return at;
}

/* The arguments of a message: pairs of an address and a length, a NULL
   address ends them; a length of 0 or less is no argument. */
typedef __builtin_va_list EXN_ARGUMENT_LIST;

static ULONG ArgumentBytes(EXN_ARGUMENT_LIST arguments)
{
    ULONG bytes = 0;
    while (__builtin_va_arg(arguments, PVOID) != NULL) {
        LONG length = __builtin_va_arg(arguments, LONG);
        if (length > 0) bytes += (ULONG)length;
    }
    return bytes;
}

NTSTATUS __stdcall ExnWmiTraceMessageVa(ULONGLONG loggerHandle, ULONG messageFlags, const void *messageGuid,
                                        USHORT messageNumber, EXN_ARGUMENT_LIST arguments)
{
    ULONG loggerId = LoggerIdOfHandle(loggerHandle), dataBytes, eventBytes;
    UCHAR *logger, *bufferHeader = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    /* The kernel logger's id, 0, is not one messages go to. */
    if (loggerId == 0 || loggerId >= LOGGER_COUNT) return STATUS_INVALID_HANDLE;
    logger = AcquireLogger(loggerId);
    if (logger == NULL) return STATUS_INVALID_HANDLE;
    __try {
        dataBytes = ArgumentBytes(arguments);
        eventBytes = MessagePartsBytes(messageFlags) + dataBytes;
        if (dataBytes > EXTRACE_MESSAGE_MAXIMUM_SIZE ||
            eventBytes > *(const ULONG *)(logger + LOGGER_BUFFER_SIZE) - BUFFER_HEADER_BYTES) {
            /* No buffer of this session is large enough: an event lost. */
            InterlockedIncrement((volatile LONG *)(logger + LOGGER_EVENTS_LOST));
            status = STATUS_BUFFER_OVERFLOW;
        } else {
            UCHAR *event = (UCHAR *)(ULONG_PTR)g_trace.Reserve(loggerId, eventBytes, &bufferHeader);
            if (event == NULL) {
                status = STATUS_NO_MEMORY;
            } else {
                UCHAR *at = WriteMessageParts(event, eventBytes, messageFlags, messageGuid, messageNumber,
                                              NextSequenceNumber(logger, loggerId));
                const void *argument;
                ULONG room = dataBytes;
                while ((argument = __builtin_va_arg(arguments, const void *)) != NULL) {
                    LONG length = __builtin_va_arg(arguments, LONG);
                    if (length <= 0) continue;
                    if ((ULONG)length > room) break;            /* the list changed since it was added up */
                    memcpy(at, argument, (ULONG)length);
                    at += length;
                    room -= (ULONG)length;
                }
                /* What the sum counted and nothing filled: zeros, not what an
                   earlier event left in the buffer. */
                memset(at, 0, (ULONG)(event + eventBytes - at));
            }
        }
    } __except (1) {                                            /* an argument that cannot be read       */
        status = STATUS_ACCESS_VIOLATION;
    }
    if (bufferHeader != NULL) InterlockedDecrement((volatile LONG *)(bufferHeader + BUFFER_REFERENCES));
    ReleaseLogger(loggerId);
    return status;
}

NTSTATUS __cdecl ExnWmiTraceMessage(ULONGLONG loggerHandle, ULONG messageFlags, const void *messageGuid,
                                    ULONG messageNumber, ...)
{
    EXN_ARGUMENT_LIST arguments;
    NTSTATUS status;
    __builtin_va_start(arguments, messageNumber);
    status = ExnWmiTraceMessageVa(loggerHandle, messageFlags, messageGuid, (USHORT)messageNumber, arguments);
    __builtin_va_end(arguments);
    return status;
}

/* What a program hands in must lie in its own half of the memory. */
static void CheckUserMemory(const void *address, ULONG bytes)
{
    const UCHAR *begin = (const UCHAR *)address, *end = begin + bytes;
    if (end < begin || end > (const UCHAR *)MmUserProbeAddress) ExRaiseAccessViolation();
}

/* A program's message, its arguments already in one piece: MESSAGE_TRACE_USER
   in the caller's own memory, which may change while it is read -- every field
   is read once. */
static NTSTATUS TraceUserMessage(const EXTRACE_MESSAGE *message, ULONG fieldSize, const HANDLE *traceHandle)
{
    NTSTATUS status;
    if (fieldSize < EXTRACE_MESSAGE_SMALLEST_BYTES) return STATUS_UNSUCCESSFUL;
    __try {
        ULONG dataBytes;
        ULONGLONG loggerHandle;
        CheckUserMemory(message, fieldSize);
        dataBytes = *(const volatile ULONG *)&message->DataSize;
        if (dataBytes > fieldSize - sizeof(*message) || dataBytes > EXTRACE_MESSAGE_MAXIMUM_SIZE)
            return STATUS_INVALID_PARAMETER;
        /* Windows XP's service takes the session from its argument, sign-
           extended to a TRACEHANDLE; its advapi32 puts it into the message. */
        if (traceHandle != NULL) loggerHandle = (ULONGLONG)(LONGLONG)(LONG)(ULONG_PTR)*traceHandle;
        else memcpy(&loggerHandle, message->LoggerHandle, sizeof(loggerHandle));
        status = ExnWmiTraceMessage(loggerHandle, *(const volatile ULONG *)&message->MessageFlags, message->MessageGuid,
                                    message->MessageNumber, (PVOID)(message + 1), (LONG)dataBytes, (PVOID)NULL, 0L);
    } __except (1) {
        status = STATUS_ACCESS_VIOLATION;
    }
    return status;
}

/*----------------------------------------------------------------------------
 * Classic events: an EVENT_TRACE_HEADER and its data (WmiTraceEvent 0046E1D3;
 * Windows 2000's 0053CBDE does the same without the process).
 *--------------------------------------------------------------------------*/
/* What a provider hands in: a WNODE_HEADER with the session's handle in it,
   which the writer turns into the EVENT_TRACE_HEADER of the file. */
#define EVENT_SIZE                  0x00            /* USHORT, or ULONG without a header type        */
#define EVENT_SESSION_ID            0x08            /* the low word of the session's handle ...      */
#define EVENT_THREAD_ID             0x08            /* ... and in the file the thread ...            */
#define EVENT_PROCESS_ID            0x0C            /* ... and the process                           */
#define EVENT_TIME                  0x10
#define EVENT_GUID                  0x18            /* with EVENT_FLAG_GUID_POINTER its address      */
#define EVENT_KERNEL_TIME           0x28
#define EVENT_USER_TIME             0x2C            /* in the file; handed in: the flags             */
#define EVENT_FLAGS                 0x2C
#define EVENT_TYPED_HEADER          0x80000000UL    /* TRACE_HEADER_FLAG: the header has a type      */
#define EVENT_HEADER_TYPE_MASK      0x00FF0000UL
#define EVENT_HEADER_TYPE_INSTANCE  0x000B0000UL    /* EVENT_INSTANCE_HEADER, eight bytes longer     */
#define EVENT_INSTANCE_HEADER_BYTES 0x38u
#define EVENT_FLAG_USE_TIME         0x00000200UL    /* WNODE_FLAG_USE_TIMESTAMP: the caller's time   */
#define EVENT_FLAG_TRACED_GUID      0x00020000UL    /* WNODE_FLAG_TRACED_GUID                        */
#define EVENT_FLAG_LOG_NODE         0x00040000UL    /* WNODE_FLAG_LOG_WNODE                          */
#define EVENT_FLAG_GUID_POINTER     0x00080000UL    /* WNODE_FLAG_USE_GUID_PTR                       */
#define EVENT_FLAG_FIELDS           0x00100000UL    /* WNODE_FLAG_USE_MOF_PTR: MOF_FIELDs follow     */
#define STATUS_ARRAY_BOUNDS         ((NTSTATUS)0xC000008CL)
#define STATUS_WARNING_ALONE        ((NTSTATUS)0x00000002L) /* both systems' answer to no event at all */
/* A trace buffer's clock: 0 the system's time, else the performance counter
   (Windows 2000's WMI_BUFFER_HEADER, copied from the session). */
#define BUFFER_USES_PERFORMANCE_CLOCK 0x0C

typedef struct _EVENT_FIELD {                       /* MOF_FIELD                                     */
    ULONG DataAddress, DataAddressHigh;
    ULONG Length;
    ULONG DataType;
} EVENT_FIELD;
#define EVENT_FIELDS_AT_MOST        16u

/* An event on its way into the buffers. */
typedef struct _CLASSIC_EVENT {
    const UCHAR *Node;                              /* the caller's header                           */
    BOOLEAN      IsFromProgram;                     /* the caller's memory is a program's            */
    ULONG        Flags;
    ULONG        FirstWord;
    ULONG        HeaderBytes;
    ULONG        EventBytes;                        /* what it takes in the buffer                   */
    ULONG        FieldCount;
    EVENT_FIELD  Fields[EVENT_FIELDS_AT_MOST];
} CLASSIC_EVENT;

static void CopyFromCaller(UCHAR *destination, const void *source, ULONG bytes, BOOLEAN isFromProgram)
{
    if (isFromProgram) CheckUserMemory(source, bytes);
    memcpy(destination, source, bytes);
}

/* The size of the event, and the fields its data is gathered from. */
static NTSTATUS MeasureEvent(CLASSIC_EVENT *event, ULONG room)
{
    ULONG givenBytes = event->FirstWord & EVENT_TYPED_HEADER ? (USHORT)event->FirstWord : event->FirstWord, index;
    if (givenBytes < event->HeaderBytes) return STATUS_INVALID_PARAMETER;
    event->FieldCount = 0;
    event->EventBytes = givenBytes;
    if ((event->Flags & EVENT_FLAG_FIELDS) == 0) return STATUS_SUCCESS;
    givenBytes -= event->HeaderBytes;
    if (givenBytes > sizeof(event->Fields)) return STATUS_ARRAY_BOUNDS;
    CopyFromCaller((UCHAR *)event->Fields, event->Node + event->HeaderBytes, givenBytes, event->IsFromProgram);
    event->FieldCount = givenBytes / sizeof(EVENT_FIELD);
    event->EventBytes = event->HeaderBytes;
    for (index = 0; index < event->FieldCount; index++) {
        if (event->EventBytes >= room || event->Fields[index].Length >= room - event->EventBytes) return STATUS_BUFFER_OVERFLOW;
        event->EventBytes += event->Fields[index].Length;
    }
    return STATUS_SUCCESS;
}

/* The event as it stands in the file. */
static void WriteClassicEvent(UCHAR *target, const CLASSIC_EVENT *event, const UCHAR *bufferHeader)
{
    ULONG index;
    if (event->Flags & EVENT_FLAG_FIELDS) {
        UCHAR *at = target + event->HeaderBytes;
        CopyFromCaller(target, event->Node, event->HeaderBytes, event->IsFromProgram);
        *(USHORT *)(target + EVENT_SIZE) = (USHORT)event->EventBytes;
        for (index = 0; index < event->FieldCount; index++) {
            const EVENT_FIELD *field = &event->Fields[index];
            if (field->DataAddress == 0 || field->Length == 0) continue;
            CopyFromCaller(at, (const void *)(ULONG_PTR)field->DataAddress, field->Length, event->IsFromProgram);
            at += field->Length;
        }
        /* The room of a field without an address: zeros. */
        memset(at, 0, (ULONG)(target + event->EventBytes - at));
    } else {
        CopyFromCaller(target, event->Node, event->EventBytes, event->IsFromProgram);
    }
    if (event->Flags & EVENT_FLAG_GUID_POINTER)
        CopyFromCaller(target + EVENT_GUID, *(const void **)(event->Node + EVENT_GUID), 16, event->IsFromProgram);
    if (event->FirstWord & EVENT_TYPED_HEADER) {
        const UCHAR *thread = (const UCHAR *)KeGetCurrentThread();
        if ((event->Flags & EVENT_FLAG_USE_TIME) == 0) {
            LONGLONG time;
            if (*(const ULONG *)(bufferHeader + BUFFER_USES_PERFORMANCE_CLOCK) != 0) time = KeQueryPerformanceCounter(NULL);
            else KeQuerySystemTime(&time);
            memcpy(target + EVENT_TIME, &time, sizeof(time));
        }
        AppendUlong(target + EVENT_THREAD_ID, (ULONG)(ULONG_PTR)PsGetCurrentThreadId());
        AppendUlong(target + EVENT_PROCESS_ID, (ULONG)(ULONG_PTR)PsGetCurrentProcessId());
        AppendUlong(target + EVENT_KERNEL_TIME, *(const ULONG *)(thread + KTHREAD_KERNEL_TIME));
        AppendUlong(target + EVENT_USER_TIME, *(const ULONG *)(thread + KTHREAD_USER_TIME));
    }
}

static NTSTATUS TraceClassicEvent(const void *node, BOOLEAN isFromProgram)
{
    CLASSIC_EVENT event;
    UCHAR *logger, *bufferHeader = NULL, *target;
    ULONG loggerId, room;
    NTSTATUS status;

    if (node == NULL) return STATUS_WARNING_ALONE;
    event.Node = (const UCHAR *)node;
    event.IsFromProgram = isFromProgram;
    __try {
        if (isFromProgram) CheckUserMemory(node, EXTRACE_EVENT_HEADER_BYTES);
        event.FirstWord = *(const volatile ULONG *)(event.Node + EVENT_SIZE);
        event.Flags = *(const volatile ULONG *)(event.Node + EVENT_FLAGS);
        loggerId = *(const volatile USHORT *)(event.Node + EVENT_SESSION_ID);
    } __except (1) {
        return STATUS_ACCESS_VIOLATION;
    }
    if ((event.Flags & (EVENT_FLAG_TRACED_GUID | EVENT_FLAG_LOG_NODE)) == 0) return STATUS_UNSUCCESSFUL;
    if (loggerId == 0 || loggerId >= LOGGER_COUNT) return STATUS_INVALID_HANDLE;
    event.HeaderBytes = (event.FirstWord & EVENT_TYPED_HEADER) != 0 &&
                        (event.FirstWord & EVENT_HEADER_TYPE_MASK) == EVENT_HEADER_TYPE_INSTANCE
                        ? EVENT_INSTANCE_HEADER_BYTES : EXTRACE_EVENT_HEADER_BYTES;
    logger = AcquireLogger(loggerId);
    if (logger == NULL) return STATUS_INVALID_HANDLE;
    __try {
        room = *(const ULONG *)(logger + LOGGER_BUFFER_SIZE) - BUFFER_HEADER_BYTES;
        status = MeasureEvent(&event, room);
        if (NT_SUCCESS(status) &&
            (event.EventBytes > room || ((event.Flags & EVENT_FLAG_TRACED_GUID) != 0 && event.EventBytes >= 0x10000))) {
            InterlockedIncrement((volatile LONG *)(logger + LOGGER_EVENTS_LOST));
            status = STATUS_BUFFER_OVERFLOW;
        }
        if (NT_SUCCESS(status)) {
            target = (UCHAR *)(ULONG_PTR)g_trace.Reserve(loggerId, event.EventBytes, &bufferHeader);
            if (target == NULL) status = STATUS_NO_MEMORY;
            else WriteClassicEvent(target, &event, bufferHeader);
        }
    } __except (1) {                                            /* data that cannot be read              */
        status = STATUS_ACCESS_VIOLATION;
    }
    if (bufferHeader != NULL) InterlockedDecrement((volatile LONG *)(bufferHeader + BUFFER_REFERENCES));
    ReleaseLogger(loggerId);
    return status;
}

/* A driver's event for a session: IoWMIWriteEvent with WNODE_FLAG_TRACED_GUID.
   The WNODE's size becomes the header's size and type while it is written. */
#define EVENT_HEADER_TYPE_EVENT     0xC00A0000UL    /* TRACE_HEADER_FLAG, _TYPE_FULL_HEADER32 ...    */
NTSTATUS ExnTraceDriverEvent(void *node)
{
    volatile ULONG *bufferSize = (volatile ULONG *)node;
    ULONG givenSize = *bufferSize;
    NTSTATUS status;
    if (givenSize < EXTRACE_EVENT_HEADER_BYTES) return STATUS_BUFFER_TOO_SMALL;
    if (givenSize > 0xFFFF) return STATUS_BUFFER_OVERFLOW;
    *bufferSize = givenSize | EVENT_HEADER_TYPE_EVENT;
    status = TraceClassicEvent(node, FALSE);
    *bufferSize = givenSize;
    return status;
}

/* IOCTL_EXTRACE_MESSAGE, IOCTL_EXTRACE_EVENT: a program's event, on its own
   thread, `input` in its own memory. */
NTSTATUS ExnTraceProgramEvent(ULONG ioControlCode, const void *input, ULONG inputLength)
{
    if (!ExnTraceLoggerAvailable()) return STATUS_INVALID_DEVICE_REQUEST;
    if (ioControlCode == IOCTL_EXTRACE_MESSAGE) return TraceUserMessage((const EXTRACE_MESSAGE *)input, inputLength, NULL);
    return inputLength < EXTRACE_EVENT_HEADER_BYTES ? STATUS_UNSUCCESSFUL : TraceClassicEvent(input, TRUE);
}

/*----------------------------------------------------------------------------
 * NtTraceEvent(TraceHandle, Flags, FieldSize, Fields).
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnNtTraceEvent(HANDLE traceHandle, ULONG flags, ULONG fieldSize, PVOID fields)
{
    /* The session's handle is in the event itself. */
    if (flags & EXTRACE_NT_FLAG_HEADER) return TraceClassicEvent(fields, ExGetPreviousMode() != KERNEL_MODE);
    if ((flags & EXTRACE_NT_FLAG_MESSAGE) == 0) return STATUS_INVALID_PARAMETER;
    /* Windows XP takes a message's fields from user mode's memory alone,
       whoever calls. */
    return TraceUserMessage((const EXTRACE_MESSAGE *)fields, fieldSize, &traceHandle);
}

/*----------------------------------------------------------------------------
 * WmiGetClock(ClockType, Context): WMICLOCKTYPE's clocks.
 *--------------------------------------------------------------------------*/
#define CLOCK_DEFAULT                   0
#define CLOCK_SYSTEM_TIME               1
#define CLOCK_PERFORMANCE_COUNTER       2
#define CLOCK_PROCESS                   3       /* Context: a process, NULL the current one          */
#define CLOCK_THREAD                    4       /* Context: a thread, NULL the current one           */
#define CLOCK_CPU                       5       /* the processor's time stamp counter                */


/* WmiGetClock's answer for a process and a thread: the clock ticks it spent
   in user mode in the low half, those in kernel mode in the high half. */
static LONGLONG TimesOf(const UCHAR *object, ULONG kernelTime, ULONG userTime)
{
    ULONG kernelTicks = *(const ULONG *)(object + kernelTime), userTicks = *(const ULONG *)(object + userTime);
    return (LONGLONG)(((ULONGLONG)kernelTicks << 32) | userTicks);
}

LONGLONG __fastcall ExnWmiGetClock(int clockType, PVOID context)
{
    LONGLONG time;
    switch (clockType) {
    case CLOCK_PERFORMANCE_COUNTER:
        return KeQueryPerformanceCounter(NULL);
    case CLOCK_PROCESS:
        return TimesOf((const UCHAR *)(context != NULL ? context : IoGetCurrentProcess()), KPROCESS_KERNEL_TIME,
                       KPROCESS_USER_TIME);
    case CLOCK_THREAD:
        return TimesOf((const UCHAR *)(context != NULL ? context : KeGetCurrentThread()), KTHREAD_KERNEL_TIME,
                       KTHREAD_USER_TIME);
    case CLOCK_CPU:
        return (LONGLONG)__builtin_ia32_rdtsc();
    case CLOCK_DEFAULT:                                     /* the clock Windows 2000's sessions use  */
    case CLOCK_SYSTEM_TIME:
    default:
        KeQuerySystemTime(&time);
        return time;
    }
}

/*----------------------------------------------------------------------------
 * The session controls. Windows XP describes a session in 0xA8 bytes,
 * Windows 2000 in 0x88: the same fields, but handles, addresses and names
 * have the room of a 64-bit system in Windows XP's.
 *--------------------------------------------------------------------------*/
typedef struct _WNODE_HEADER_FIELDS {               /* WNODE_HEADER                              */
    ULONG BufferSize;
    ULONG ProviderId;
    ULONG HistoricalContext[2];                     /* the session's handle                      */
    ULONG TimeStamp[2];
    ULONG Guid[4];
    ULONG ClientContext;
    ULONG Flags;
} WNODE_HEADER_FIELDS;

typedef struct _LOGGER_SETTINGS {                   /* the same in both, right behind the header */
    ULONG BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer, EnableFlags;
    LONG  AgeLimit;
} LOGGER_SETTINGS;

typedef struct _LOGGER_COUNTERS {                   /* the same in both                          */
    ULONG NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost;
} LOGGER_COUNTERS;

typedef struct _W2K_LOGGER_INFORMATION {
    WNODE_HEADER_FIELDS Wnode;
    LOGGER_SETTINGS     Settings;                   /* 0x30 */
    HANDLE              LogFileHandle;              /* 0x50 */
    LOGGER_COUNTERS     Counters;                   /* 0x54 */
    HANDLE              LoggerThreadId;             /* 0x6C */
    UNICODE_STRING      LogFileName;                /* 0x70 */
    UNICODE_STRING      LoggerName;                 /* 0x78 */
    PVOID               Checksum;                   /* 0x80 */
    PVOID               LoggerExtension;            /* 0x84 */
} W2K_LOGGER_INFORMATION;

typedef struct _XP_LOGGER_INFORMATION {
    WNODE_HEADER_FIELDS Wnode;
    LOGGER_SETTINGS     Settings;                   /* 0x30 */
    HANDLE              LogFileHandle;              /* 0x50 */
    ULONG               LogFileHandleHigh;
    LOGGER_COUNTERS     Counters;                   /* 0x58 */
    HANDLE              LoggerThreadId;             /* 0x70 */
    ULONG               LoggerThreadIdHigh;
    UNICODE_STRING      LogFileName;                /* 0x78 */
    ULONG               LogFileNameHigh[2];
    UNICODE_STRING      LoggerName;                 /* 0x88 */
    ULONG               LoggerNameHigh[2];
    PVOID               Checksum;                   /* 0x98 */
    ULONG               ChecksumHigh;
    PVOID               LoggerExtension;            /* 0xA0 */
    ULONG               LoggerExtensionHigh;
} XP_LOGGER_INFORMATION;

typedef char AssertW2kLoggerInformationSize[sizeof(W2K_LOGGER_INFORMATION) == 0x88 ? 1 : -1];
typedef char AssertXpLoggerInformationSize[sizeof(XP_LOGGER_INFORMATION) == 0xA8 ? 1 : -1];

#define WNODE_FLAG_TRACED_GUID          0x00020000UL
#define WMI_DATA_DEVICE_NAME            L"\\Device\\WMIDataDevice"
/* \Device\WMIDataDevice's logger requests (CTL_CODE(FILE_DEVICE_UNKNOWN,
   0x20 / 0x21 / 0x22 / 0x24, METHOD_BUFFERED, FILE_ANY_ACCESS)). */
#define IOCTL_WMI_START_LOGGER          0x00220080UL
#define IOCTL_WMI_STOP_LOGGER           0x00220084UL
#define IOCTL_WMI_QUERY_LOGGER          0x00220088UL
#define IOCTL_WMI_UPDATE_LOGGER         0x00220090UL

/* A request to Windows 2000's logger, as a kernel-mode caller's (Zw: the
   names may lie in the kernel's memory). */
static NTSTATUS AskLogger(ULONG ioControlCode, W2K_LOGGER_INFORMATION *information)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING deviceName;
    IO_STATUS_BLOCK ioStatus;
    HANDLE device;
    NTSTATUS status;

    RtlInitUnicodeString(&deviceName, WMI_DATA_DEVICE_NAME);
    ExnInitializeAttributes(&attributes, &deviceName, NULL);
    status = ZwCreateFile(&device, GENERIC_READ | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(status)) return status;
    status = ZwDeviceIoControlFile(device, NULL, NULL, NULL, &ioStatus, ioControlCode, information, sizeof(*information),
                                   information, sizeof(*information));
    ZwClose(device);
    return status;
}

/* Windows XP's own check of a description (WmipVerifyLoggerInfo). */
static NTSTATUS CheckLoggerInformation(const XP_LOGGER_INFORMATION *information)
{
    if (information == NULL) return STATUS_INVALID_PARAMETER;
    if (information->Wnode.BufferSize < sizeof(*information)) return STATUS_INVALID_BUFFER_SIZE;
    if ((information->Wnode.Flags & WNODE_FLAG_TRACED_GUID) == 0) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

/* One control: Windows XP's description in, the session's state out. */
static NTSTATUS ControlLogger(ULONG ioControlCode, XP_LOGGER_INFORMATION *xp)
{
    W2K_LOGGER_INFORMATION w2k;
    NTSTATUS status = CheckLoggerInformation(xp);
    if (!NT_SUCCESS(status)) return status;

    memset(&w2k, 0, sizeof(w2k));
    w2k.Wnode = xp->Wnode;
    w2k.Wnode.BufferSize = sizeof(w2k);
    w2k.Settings = xp->Settings;
    w2k.LogFileHandle = xp->LogFileHandle;
    w2k.LogFileName = xp->LogFileName;
    w2k.LoggerName = xp->LoggerName;
    w2k.Checksum = xp->Checksum;
    w2k.LoggerExtension = xp->LoggerExtension;
    status = AskLogger(ioControlCode, &w2k);
    if (!NT_SUCCESS(status)) return status;

    w2k.Wnode.BufferSize = xp->Wnode.BufferSize;
    xp->Wnode = w2k.Wnode;
    xp->Settings = w2k.Settings;
    xp->Counters = w2k.Counters;
    xp->LoggerThreadId = w2k.LoggerThreadId;
    xp->LoggerThreadIdHigh = 0;
    xp->LogFileName = w2k.LogFileName;
    xp->LoggerName = w2k.LoggerName;
    return STATUS_SUCCESS;
}

NTSTATUS __stdcall ExnWmiStartTrace(PVOID loggerInformation)
{
    return ControlLogger(IOCTL_WMI_START_LOGGER, (XP_LOGGER_INFORMATION *)loggerInformation);
}
NTSTATUS __stdcall ExnWmiStopTrace(PVOID loggerInformation)
{
    return ControlLogger(IOCTL_WMI_STOP_LOGGER, (XP_LOGGER_INFORMATION *)loggerInformation);
}
NTSTATUS __stdcall ExnWmiQueryTrace(PVOID loggerInformation)
{
    return ControlLogger(IOCTL_WMI_QUERY_LOGGER, (XP_LOGGER_INFORMATION *)loggerInformation);
}
NTSTATUS __stdcall ExnWmiUpdateTrace(PVOID loggerInformation)
{
    return ControlLogger(IOCTL_WMI_UPDATE_LOGGER, (XP_LOGGER_INFORMATION *)loggerInformation);
}

/*----------------------------------------------------------------------------
 * Flushing a session.
 *--------------------------------------------------------------------------*/
#define FLUSH_POLL_INTERVAL             (-10LL * 10 * 1000)     /* 10 milliseconds                   */
#define FLUSH_POLLS                     1000u                   /* ten seconds: a disk that sleeps   */

/* Every processor's buffer with an event in it goes to the session's writer,
   as when the writer's own timer runs out. Returns how many went; `left` gets
   how many could not, because no empty buffer was there to take their place. */
static ULONG HandBuffersOnce(UCHAR *logger, ULONG *left)
{
    UCHAR **processorBuffers = *(UCHAR ***)(logger + LOGGER_PROCESSOR_BUFFERS);
    ULONG processor, handedOver = 0;
    *left = 0;
    for (processor = 0; processor < (ULONG)KeNumberProcessors; processor++) {
        UCHAR *buffer = processorBuffers[processor], *emptyBuffer;
        if (buffer == NULL || *(volatile ULONG *)(buffer + BUFFER_CURRENT_OFFSET) == BUFFER_HEADER_BYTES) continue;
        *(volatile ULONG *)(buffer + BUFFER_STATE) = BUFFER_STATE_FULL;
        emptyBuffer = g_trace.SwitchBuffer(logger, buffer, processor);
        /* NULL: no empty buffer, and the full one stays the processor's.
           Another one than the buffer given: a writer of events exchanged it
           first. */
        if (emptyBuffer == NULL) {
            (*left)++;
            continue;
        }
        *(emptyBuffer + BUFFER_PROCESSOR) = (UCHAR)processor;
        if (emptyBuffer != buffer) handedOver++;
    }
    if (handedOver != 0) KeReleaseSemaphore(logger + LOGGER_SEMAPHORE, 0, (LONG)handedOver, FALSE);
    return handedOver;
}

/* All of them. After many events at once every buffer may be on its way to the
   file; as the writer finishes one after another, it is empty again and takes
   the place of one that had to wait. */
static ULONG HandBuffersToWriter(UCHAR *logger)
{
    LONGLONG interval = FLUSH_POLL_INTERVAL;
    ULONG handedOver = 0, left, poll;
    for (poll = 0; poll < FLUSH_POLLS; poll++) {
        handedOver += HandBuffersOnce(logger, &left);
        if (left == 0 || *(volatile ULONG *)(logger + LOGGER_COLLECTING) == 0) break;
        KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
    }
    return handedOver;
}

/* Ends when the writer has written the buffers. A session without a file (one
   a program listens to) delivers them. */
static NTSTATUS FlushLogger(ULONG loggerId)
{
    UCHAR *logger = AcquireLogger(loggerId);
    ULONG handedOver, writtenBefore, poll;
    LONGLONG interval = FLUSH_POLL_INTERVAL;

    if (logger == NULL) return STATUS_WMI_INSTANCE_NOT_FOUND;
    writtenBefore = *(volatile ULONG *)(logger + LOGGER_BUFFERS_WRITTEN);
    handedOver = HandBuffersToWriter(logger);
    for (poll = 0; poll < FLUSH_POLLS && *(volatile ULONG *)(logger + LOGGER_COLLECTING) != 0 &&
                   *(volatile ULONG *)(logger + LOGGER_BUFFERS_WRITTEN) - writtenBefore < handedOver; poll++)
        KeDelayExecutionThread(KERNEL_MODE, FALSE, &interval);
    ReleaseLogger(loggerId);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The end of a session (IOCTL_WMI_STOP_LOGGER, whoever sends it).
 *
 * Told to end, a session's writer takes what is left in the processors' buffers,
 * one after another. Windows 2000's ends at the first that is empty -- its
 * WmipFlushBuffer answers 0x80000022 for one, an error to its last loop --, and
 * the events in the buffers behind it are lost: on a machine with several
 * processors the last events of every session that the first processor did not
 * write to. Windows XP's writer goes on. So the buffers that have events go to
 * the writer before the session ends; it writes those first.
 *--------------------------------------------------------------------------*/
static NTSTATUS EndLogger(EXN_CONTROL_REQUEST *request)
{
    W2K_LOGGER_INFORMATION session;
    ULONG loggerId;
    UCHAR *logger;

    if (KeNumberProcessors == 1 || request->InputLength < sizeof(session)) return EXN_LEFT_TO_THE_DRIVER;
    memcpy(&session, request->Buffer, sizeof(session));
    if (!NT_SUCCESS(ExnAskDevice(request, IOCTL_WMI_QUERY_LOGGER, &session, sizeof(session), &session, sizeof(session), NULL)))
        return EXN_LEFT_TO_THE_DRIVER;                  /* it says what is wrong */
    loggerId = (USHORT)session.Wnode.HistoricalContext[0];
    if (loggerId == KERNEL_LOGGER_HANDLE_ID) loggerId = 0;
    logger = AcquireLogger(loggerId);
    if (logger != NULL) {
        HandBuffersToWriter(logger);
        ReleaseLogger(loggerId);
    }
    return EXN_LEFT_TO_THE_DRIVER;
}

const EXN_CONTROL_CODE g_exnTraceControlCodes[] = {
    { IOCTL_WMI_STOP_LOGGER, EndLogger },
    { 0, NULL }
};

/* WmiFlushTrace: the session named by its handle or its name, flushed, and
   its state. */
NTSTATUS __stdcall ExnWmiFlushTrace(PVOID loggerInformation)
{
    XP_LOGGER_INFORMATION *information = (XP_LOGGER_INFORMATION *)loggerInformation;
    ULONG loggerId;
    NTSTATUS status = ExnWmiQueryTrace(information);        /* finds it, and checks the caller's right */
    if (!NT_SUCCESS(status)) return status;
    loggerId = (USHORT)information->Wnode.HistoricalContext[0];
    if (loggerId == KERNEL_LOGGER_HANDLE_ID) loggerId = 0;
    status = FlushLogger(loggerId);
    if (!NT_SUCCESS(status)) return status;
    information->Wnode.Flags |= WNODE_FLAG_TRACED_GUID;     /* an answer comes back without it */
    return ExnWmiQueryTrace(information);
}

/* IOCTL_EXTRACE_FLUSH: advapi32's FlushTrace, which has queried the session
   -- the right to do so checked by Windows 2000 -- and knows its logger id. */
NTSTATUS ExnFlushUserTrace(const void *input, ULONG inputLength)
{
    ULONG loggerId;
    if (inputLength != sizeof(loggerId)) return STATUS_INVALID_PARAMETER;
    memcpy(&loggerId, input, sizeof(loggerId));
    if (loggerId == KERNEL_LOGGER_HANDLE_ID) loggerId = 0;
    if (loggerId >= LOGGER_COUNT) return STATUS_INVALID_HANDLE;
    return FlushLogger(loggerId);
}

/*----------------------------------------------------------------------------
 * WmiQueryTraceInformation.
 *--------------------------------------------------------------------------*/
#define TRACE_ID_CLASS                  0u
#define TRACE_HANDLE_CLASS              1u
#define TRACE_ENABLE_FLAGS_CLASS        2u
#define TRACE_ENABLE_LEVEL_CLASS        3u
#define GLOBAL_LOGGER_HANDLE_CLASS      4u
#define EVENT_LOGGER_HANDLE_CLASS       5u
#define ALL_LOGGER_HANDLES_CLASS        6u
#define TRACE_HANDLE_BY_NAME_CLASS      7u

/* A logger handle: TRACE_ENABLE_CONTEXT -- the id, the level, the flags. */
typedef struct _TRACE_ENABLE_CONTEXT {
    USHORT LoggerId;
    UCHAR  Level;
    UCHAR  InternalFlag;
    ULONG  EnableFlags;
} TRACE_ENABLE_CONTEXT;

/* The handle in the buffer the classes 0, 2 and 3 are asked with: the
   WNODE_HEADER a provider was enabled with. */
static NTSTATUS ReadEnabledHandle(const void *buffer, TRACE_ENABLE_CONTEXT *handle)
{
    ULONGLONG value;
    if (buffer == NULL) return STATUS_INVALID_PARAMETER_MIX;
    memcpy(&value, ((const WNODE_HEADER_FIELDS *)buffer)->HistoricalContext, sizeof(value));
    if (value == 0 || value == 0xFFFFFFFFULL) return STATUS_INVALID_HANDLE;
    memcpy(handle, &value, sizeof(*handle));
    return STATUS_SUCCESS;
}

/* The answer of a class: its bytes to the caller, its length. */
static void ReturnAnswer(PVOID information, const void *answer, ULONG bytes, ULONG *returnLength)
{
    if (information != NULL) memcpy(information, answer, bytes);
    if (returnLength != NULL) *returnLength = bytes;
}

static NTSTATUS QueryAllHandles(PVOID information, ULONG length, ULONG *returnLength)
{
    ULONGLONG handles[LOGGER_COUNT];
    ULONG loggerId, count = 0, bytes;
    if (length < sizeof(handles[0])) return STATUS_INFO_LENGTH_MISMATCH_VALUE;
    for (loggerId = GLOBAL_LOGGER_ID; loggerId < LOGGER_COUNT; loggerId++) {
        if (AcquireLogger(loggerId) == NULL) continue;
        ReleaseLogger(loggerId);
        handles[count++] = loggerId;
    }
    bytes = count * sizeof(handles[0]);
    if (information != NULL) memcpy(information, handles, bytes < length ? bytes : length);
    if (returnLength != NULL) *returnLength = bytes;
    return information != NULL && bytes > length ? STATUS_MORE_ENTRIES : STATUS_SUCCESS;
}

static NTSTATUS QueryHandleByName(PVOID information, ULONG length, ULONG *returnLength, const UNICODE_STRING *name)
{
    XP_LOGGER_INFORMATION session;
    if (length != sizeof(ULONGLONG)) return STATUS_INFO_LENGTH_MISMATCH_VALUE;
    if (name == NULL || name->Buffer == NULL || name->Length == 0) return STATUS_INVALID_PARAMETER;
    memset(&session, 0, sizeof(session));
    session.Wnode.BufferSize = sizeof(session);
    session.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    RtlInitUnicodeString(&session.LoggerName, name->Buffer);
    if (!NT_SUCCESS(ExnWmiQueryTrace(&session))) return STATUS_NOT_FOUND;
    ReturnAnswer(information, session.Wnode.HistoricalContext, sizeof(ULONGLONG), returnLength);
    return STATUS_SUCCESS;
}

NTSTATUS __stdcall ExnWmiQueryTraceInformation(ULONG informationClass, PVOID information, ULONG length,
                                               ULONG *returnLength, PVOID buffer)
{
    TRACE_ENABLE_CONTEXT handle;
    NTSTATUS status;
    ULONG number;
    ULONGLONG wideNumber = 0;

    __try {
        if (returnLength != NULL) *returnLength = 0;
        switch (informationClass) {
        case TRACE_ID_CLASS:
            if (length != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH_VALUE;
            status = ReadEnabledHandle(buffer, &handle);
            if (!NT_SUCCESS(status)) return status;
            number = handle.LoggerId;
            if (number > 0x40) return STATUS_INVALID_HANDLE;        /* Windows XP's largest id          */
            ReturnAnswer(information, &number, sizeof(number), returnLength);
            return STATUS_SUCCESS;
        case TRACE_HANDLE_CLASS:
            if (length != sizeof(ULONGLONG)) return STATUS_INFO_LENGTH_MISMATCH_VALUE;
            if (buffer == NULL) return STATUS_INVALID_PARAMETER_MIX;
            number = *(const ULONG *)buffer;                        /* a logger id                      */
            wideNumber = number == 0 ? KERNEL_LOGGER_HANDLE_ID : (USHORT)number;
            ReturnAnswer(information, &wideNumber, sizeof(wideNumber), returnLength);
            return STATUS_SUCCESS;
        case TRACE_ENABLE_FLAGS_CLASS:
        case TRACE_ENABLE_LEVEL_CLASS:
            if (length < sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH_VALUE;
            status = ReadEnabledHandle(buffer, &handle);
            if (!NT_SUCCESS(status)) return status;
            number = informationClass == TRACE_ENABLE_FLAGS_CLASS ? handle.EnableFlags : handle.Level;
            ReturnAnswer(information, &number, sizeof(number), returnLength);
            return STATUS_SUCCESS;
        case GLOBAL_LOGGER_HANDLE_CLASS:
            if (length != sizeof(ULONGLONG)) return STATUS_INFO_LENGTH_MISMATCH_VALUE;
            status = STATUS_NOT_FOUND;
            if (AcquireLogger(GLOBAL_LOGGER_ID) != NULL) {
                ReleaseLogger(GLOBAL_LOGGER_ID);
                wideNumber = GLOBAL_LOGGER_ID;
                status = STATUS_SUCCESS;
            }
            ReturnAnswer(information, &wideNumber, sizeof(wideNumber), returnLength);
            return status;
        case EVENT_LOGGER_HANDLE_CLASS:
            /* Windows XP's session of the event log's service; Windows 2000
               runs none. */
            if (length != sizeof(ULONGLONG)) return STATUS_INFO_LENGTH_MISMATCH_VALUE;
            ReturnAnswer(information, &wideNumber, sizeof(wideNumber), returnLength);
            return STATUS_NOT_FOUND;
        case ALL_LOGGER_HANDLES_CLASS:
            return QueryAllHandles(information, length, returnLength);
        case TRACE_HANDLE_BY_NAME_CLASS:
            return QueryHandleByName(information, length, returnLength, (const UNICODE_STRING *)buffer);
        default:
            return STATUS_INVALID_INFO_CLASS;
        }
    } __except (1) {
        return STATUS_ACCESS_VIOLATION;
    }
}
