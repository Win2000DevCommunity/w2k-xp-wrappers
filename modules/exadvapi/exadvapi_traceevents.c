/*============================================================================
 * exadvapi_traceevents.c -- Windows XP's reader of event traces on Windows
 *                           2000: a trace buffer taken apart into its events.
 *                           (The whole reader: exadvapi_tracereader.h.)
 *
 * A trace buffer is a WMI_BUFFER_HEADER (72 bytes) and the events behind it,
 * each at a multiple of the header's alignment; 0xFFFFFFFF ends them. The
 * first four bytes of an event tell its kind:
 *
 *   C0 kk ssss   bit 31 and 30: kind kk and size ssss, where the kinds are
 *                  1, 2    the kernel's own events, 32 bytes of header; the
 *                          size is in the second four bytes
 *                  10      EVENT_TRACE_HEADER, from TraceEvent
 *                  11      EVENT_INSTANCE_HEADER, from TraceEventInstance
 *                  16, 17  Windows XP's kernel's events, 16 bytes of header
 *   B0 00 ssss   a time stamp and an event id
 *   A0 00 ssss   one number
 *   90 00 ssss   a message of WPP software tracing
 *   0s ss ssss   a WNODE of WMI's
 *
 * Windows 2000's reader stops at the kinds 16 and 17 and at messages.
 *
 * TIME STAMPS
 * -----------
 * A session stamps its events with the system time, the performance counter or
 * the processor's cycle counter; the file's header (or the live session's
 * properties) has the frequency and the pair of times the session began with.
 * Windows XP computes the system time in floating point, and so does this
 * file, in the same order of operations: the results are the same to the last
 * bit.
 *============================================================================*/
#include "exadvapi_tracereader.h"

__declspec(dllimport) VOID WINAPI SetLastError(DWORD error);

/* The linker's sign that a module uses floating point; the C runtime would
   define it. */
int _fltused = 0;

/*----------------------------------------------------------------------------
 * The kernel's event groups and the GUIDs a consumer knows them by.
 *----------------------------------------------------------------------------*/
typedef struct _EXTR_EVENT_GROUP {
    USHORT    GroupAndType;     /* the group's number in the high byte; the type only for ImageLoad */
    EXTR_GUID Guid;
} EXTR_EVENT_GROUP;

#define GROUP_PROCESS_TYPE_IMAGE_LOAD       0x030Au     /* a type of the process group, its own GUID */

const EXTR_GUID kExtrEventTraceGuid =
    { 0x68FDD900, 0x4A3E, 0x11D1, { 0x84, 0xF4, 0x00, 0x00, 0xF8, 0x04, 0x64, 0xE3 } };

static const EXTR_EVENT_GROUP kEventGroups[] = {
    { 0x0000, { 0x68FDD900, 0x4A3E, 0x11D1, { 0x84, 0xF4, 0x00, 0x00, 0xF8, 0x04, 0x64, 0xE3 } } },  /* EventTrace */
    { 0x0100, { 0x3D6FA8D4, 0xFE05, 0x11D0, { 0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C } } },  /* DiskIo */
    { 0x0200, { 0x3D6FA8D3, 0xFE05, 0x11D0, { 0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C } } },  /* PageFault */
    { 0x0300, { 0x3D6FA8D0, 0xFE05, 0x11D0, { 0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C } } },  /* Process */
    { 0x030A, { 0x2CB15D1D, 0x5FC1, 0x11D2, { 0xAB, 0xE1, 0x00, 0xA0, 0xC9, 0x11, 0xF5, 0x18 } } },  /* ImageLoad */
    { 0x0400, { 0x90CBDC39, 0x4A3E, 0x11D1, { 0x84, 0xF4, 0x00, 0x00, 0xF8, 0x04, 0x64, 0xE3 } } },  /* FileIo */
    { 0x0500, { 0x3D6FA8D1, 0xFE05, 0x11D0, { 0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C } } },  /* Thread */
    { 0x0600, { 0x9A280AC0, 0xC8E0, 0x11D1, { 0x84, 0xE2, 0x00, 0xC0, 0x4F, 0xB9, 0x98, 0xA2 } } },  /* TcpIp */
    { 0x0800, { 0xBF3A50C5, 0xA9C9, 0x4988, { 0xA0, 0x05, 0x2D, 0xF0, 0xB7, 0xC8, 0x0F, 0x80 } } },  /* UdpIp */
    { 0x0900, { 0xAE53722E, 0xC863, 0x11D2, { 0x86, 0x59, 0x00, 0xC0, 0x4F, 0xA3, 0x21, 0xA1 } } },  /* Registry */
    { 0x0A00, { 0x13976D09, 0xA327, 0x438C, { 0x95, 0x0B, 0x7F, 0x03, 0x19, 0x28, 0x15, 0xC7 } } },  /* DbgPrint */
    { 0x0B00, { 0x01853A65, 0x418F, 0x4F36, { 0xAE, 0xFC, 0xDC, 0x0F, 0x1D, 0x2F, 0xD2, 0x35 } } },  /* EventTraceConfig */
    { 0x0E00, { 0x0268A8B6, 0x74FD, 0x4302, { 0x9D, 0xD0, 0x6E, 0x8F, 0x17, 0x95, 0xC0, 0xCF } } },  /* Pool */
    { 0x0F00, { 0xCE1DBFB4, 0x137E, 0x4DA6, { 0x87, 0xB0, 0x3F, 0x59, 0xAA, 0x10, 0x2C, 0xBC } } },  /* PerfInfo */
    { 0x1000, { 0x222962AB, 0x6180, 0x4B88, { 0xA8, 0x25, 0x34, 0x6B, 0x75, 0xF2, 0xA2, 0x4A } } },  /* Heap */
    { 0x1100, { 0x89497F50, 0xEFFE, 0x4440, { 0x8C, 0xF2, 0xCE, 0x6B, 0x1C, 0xDC, 0xAC, 0xA7 } } },  /* Object */
    { 0x1200, { 0xE43445E0, 0x0903, 0x48C3, { 0xB8, 0x78, 0xFF, 0x0F, 0xCC, 0xEB, 0xDD, 0x04 } } },  /* Power */
    { 0x1300, { 0xA9152F00, 0x3F58, 0x4BEE, { 0x92, 0xA1, 0x70, 0xC7, 0xD0, 0x79, 0xD5, 0xDD } } },  /* ModBound */
    { 0x1500, { 0xB2D14872, 0x7C5B, 0x463D, { 0x84, 0x19, 0xEE, 0x9B, 0xF7, 0xD2, 0x3E, 0x04 } } },  /* Dpc */
    { 0x1700, { 0x3AC66736, 0xCC59, 0x4CFF, { 0x81, 0x15, 0x8D, 0xF5, 0x0E, 0x39, 0x81, 0x6B } } },  /* CritSec */
};

/*----------------------------------------------------------------------------
 * The events as they stand in a buffer.
 *----------------------------------------------------------------------------*/
typedef struct _KERNEL_EVENT {              /* SYSTEM_TRACE_HEADER                       */
    USHORT    Version;
    UCHAR     Kind;
    UCHAR     Flags;
    USHORT    Size;
    UCHAR     Type;
    UCHAR     Group;
    ULONG     ThreadId;
    ULONG     ProcessId;
    ULONGLONG TimeStamp;
    ULONG     KernelTime;
    ULONG     UserTime;
} KERNEL_EVENT;

typedef struct _KERNEL_SHORT_EVENT {        /* PERFINFO_TRACE_HEADER                     */
    USHORT    Version;
    UCHAR     Kind;
    UCHAR     Flags;
    USHORT    Size;
    UCHAR     Type;
    UCHAR     Group;
    ULONGLONG TimeStamp;
} KERNEL_SHORT_EVENT;

typedef struct _INSTANCE_EVENT {            /* EVENT_INSTANCE_HEADER                     */
    USHORT    Size;
    USHORT    FieldTypeFlags;
    UCHAR     Type;
    UCHAR     Level;
    USHORT    Version;
    ULONG     ThreadId;
    ULONG     ProcessId;
    ULONGLONG TimeStamp;
    ULONGLONG RegistrationHandle;
    ULONG     InstanceId;
    ULONG     ParentInstanceId;
    ULONG     KernelTime;
    ULONG     UserTime;
    ULONGLONG ParentRegistrationHandle;
} INSTANCE_EVENT;

typedef struct _TIMED_EVENT {               /* TIMED_TRACE_HEADER                        */
    USHORT    Size;
    USHORT    Marker;
    ULONG     EventId;
    ULONGLONG TimeStamp;
} TIMED_EVENT;

typedef struct _MESSAGE_EVENT {             /* MESSAGE_TRACE_HEADER                      */
    USHORT    Size;
    USHORT    Marker;
    USHORT    MessageNumber;
    USHORT    OptionFlags;
} MESSAGE_EVENT;

#define MARKER_HEADER               0x80000000u     /* not a WNODE                        */
#define MARKER_KIND_IN_THIRD_BYTE   0x40000000u
#define MARKER_TIMED_EVENT          0xB0000000u
#define MARKER_ULONG_EVENT          0xA0000000u
#define MARKER_MESSAGE_EVENT        0x10000000u
#define KIND_SYSTEM32               1u
#define KIND_SYSTEM64               2u
#define KIND_FULL                   10u
#define KIND_INSTANCE               11u
#define KIND_PERFINFO32             16u
#define KIND_PERFINFO64             17u
#define UNKNOWN_THREAD_OR_PROCESS   0xFFFFFFFFu

/*----------------------------------------------------------------------------
 * Helpers.
 *----------------------------------------------------------------------------*/
BOOL ExtrSameGuid(const EXTR_GUID *first, const EXTR_GUID *second)
{
    const ULONG *left = (const ULONG *)first, *right = (const ULONG *)second;
    return left[0] == right[0] && left[1] == right[1] && left[2] == right[2] && left[3] == right[3];
}

void ExtrClear(void *memory, ULONG bytes)
{
    BYTE volatile *target = (BYTE volatile *)memory;
    while (bytes-- != 0) *target++ = 0;
}

void ExtrCopy(void *target, const void *source, ULONG bytes)
{
    ULONG *targetWord = (ULONG *)target;
    const ULONG *sourceWord = (const ULONG *)source;
    BYTE volatile *targetByte;
    const BYTE *sourceByte;
    for (; bytes >= sizeof(ULONG); bytes -= sizeof(ULONG)) *(ULONG volatile *)targetWord++ = *sourceWord++;
    targetByte = (BYTE volatile *)targetWord;
    sourceByte = (const BYTE *)sourceWord;
    while (bytes-- != 0) *targetByte++ = *sourceByte++;
}

static const EXTR_GUID *GuidOfGroup(UCHAR group, UCHAR type)
{
    USHORT groupAndType = (USHORT)(group << 8);
    ULONG index;
    if ((USHORT)(groupAndType | type) == GROUP_PROCESS_TYPE_IMAGE_LOAD) groupAndType = GROUP_PROCESS_TYPE_IMAGE_LOAD;
    for (index = 0; index < sizeof(kEventGroups) / sizeof(kEventGroups[0]); index++)
        if (kEventGroups[index].GroupAndType == groupAndType) return &kEventGroups[index].Guid;
    return NULL;
}

/* counted from `StartCounter` in units of `unitsPerTick` of the system time
   (100 ns), before or after `StartTime`. Windows XP's floating point: the
   difference times the quotient, cut off. */
static ULONGLONG CounterToTime(const EXTR_CLOCK *clock, ULONGLONG counter, double unitsPerTick)
{
    if (counter > clock->StartCounter)
        return clock->StartTime + (ULONGLONG)(LONGLONG)((double)(LONGLONG)(counter - clock->StartCounter) * unitsPerTick);
    return clock->StartTime - (ULONGLONG)(LONGLONG)((double)(LONGLONG)(clock->StartCounter - counter) * unitsPerTick);
}

ULONGLONG ExtrConvertTime(const EXTR_TRACE *trace, ULONGLONG timeStamp)
{
    if (trace == NULL || (trace->ConversionFlags & EXTR_GET_RAW_EVENT)) return timeStamp;
    if (trace->Clock.Type == EXTR_CLOCK_PERFORMANCE_COUNTER && trace->Clock.CounterFrequency != 0)
        return CounterToTime(&trace->Clock, timeStamp, 10000000.0 / (double)(LONGLONG)trace->Clock.CounterFrequency);
    /* Windows XP takes any other clock but the system time for the cycles. */
    if (trace->Clock.Type >= EXTR_CLOCK_CPU_CYCLES && trace->Clock.CpuSpeedInMHz != 0)
        return CounterToTime(&trace->Clock, timeStamp, 10.0 / (double)(LONGLONG)trace->Clock.CpuSpeedInMHz);
    return timeStamp;
}

/*----------------------------------------------------------------------------
 * The next event of a buffer (Windows XP's WmipGetNextEventOffsetType).
 *----------------------------------------------------------------------------*/
static EXTR_EVENT_KIND KindOfEvent(const ULONG *event, ULONG *size)
{
    ULONG marker = event[0];
    *size = (USHORT)marker;
    if ((marker & MARKER_HEADER) == 0) return ExtrWnodeEvent;
    if (marker & MARKER_KIND_IN_THIRD_BYTE) {
        switch ((UCHAR)(marker >> 16)) {
        case KIND_SYSTEM32:   *size = (USHORT)event[1]; return ExtrSystem32Event;
        case KIND_SYSTEM64:   *size = (USHORT)event[1]; return ExtrSystem64Event;
        case KIND_PERFINFO32: *size = (USHORT)event[1]; return ExtrPerfInfo32Event;
        case KIND_PERFINFO64: *size = (USHORT)event[1]; return ExtrPerfInfo64Event;
        case KIND_FULL:       return ExtrFullEvent;
        case KIND_INSTANCE:   return ExtrInstanceEvent;
        default:              return ExtrNoEvent;
        }
    }
    if ((marker & MARKER_TIMED_EVENT) == MARKER_TIMED_EVENT) return ExtrTimedEvent;
    if ((marker & MARKER_ULONG_EVENT) == MARKER_ULONG_EVENT) return ExtrUlongEvent;
    return (marker & MARKER_MESSAGE_EVENT) ? ExtrMessageEvent : ExtrNoEvent;
}

EXTR_EVENT_KIND ExtrFindEvent(const EXTR_BUFFER_HEADER *buffer, ULONG offset, ULONG *eventSize)
{
    EXTR_EVENT_KIND kind;
    ULONG size, alignment = buffer->Alignment;
    *eventSize = 0;
    /* Every event has eight bytes at least; behind the last there are four. */
    if (buffer->BufferSize < 2 * sizeof(ULONG) || offset > buffer->BufferSize - 2 * sizeof(ULONG)) return ExtrNoEvent;
    if (*(const ULONG *)((const BYTE *)buffer + offset) == EXTR_END_OF_EVENTS) return ExtrNoEvent;
    kind = KindOfEvent((const ULONG *)((const BYTE *)buffer + offset), &size);
    if (kind == ExtrNoEvent || size == 0 || size > buffer->BufferSize - offset) return ExtrNoEvent;
    if (alignment != 0) size = (size + alignment - 1) & ~(alignment - 1);
    *eventSize = size;
    return kind;
}

/*----------------------------------------------------------------------------
 * One event for a consumer (Windows XP's WmipParseTraceEvent and
 * WmipCopyCurrentEvent). With EXTR_GET_RAW_EVENT the data is the whole event
 * as it stands in the buffer, its header included.
 *----------------------------------------------------------------------------*/
static void SetEventData(EXTR_EVENT *event, BOOL raw, BYTE *inBuffer, ULONG size, ULONG headerBytes)
{
    if (raw) {
        event->MofData = inBuffer;
        event->MofLength = size;
    } else if (size > headerBytes) {
        event->MofData = inBuffer + headerBytes;
        event->MofLength = size - headerBytes;
    }
}

static void ParseKernelEvent(EXTR_TRACE *trace, BOOL raw, KERNEL_EVENT *source, EXTR_EVENT *event)
{
    const EXTR_GUID *guid = GuidOfGroup(source->Group, source->Type);
    if (guid != NULL) event->Header.Guid = *guid;
    event->Header.Size = source->Size;
    event->Header.Type = source->Type;
    event->Header.Version = source->Version;
    event->Header.ThreadId = source->ThreadId;
    event->Header.ProcessId = source->ProcessId;
    event->Header.KernelTime = source->KernelTime;
    event->Header.UserTime = source->UserTime;
    event->Header.TimeStamp = ExtrConvertTime(trace, source->TimeStamp);
    SetEventData(event, raw, (BYTE *)source, source->Size, sizeof(*source));
}

static void ParseShortKernelEvent(EXTR_TRACE *trace, BOOL raw, const EXTR_BUFFER_HEADER *buffer,
                                  KERNEL_SHORT_EVENT *source, EXTR_EVENT *event)
{
    const EXTR_GUID *guid = GuidOfGroup(source->Group, source->Type);
    if (guid != NULL) event->Header.Guid = *guid;
    event->Header.Size = source->Size;
    event->Header.Type = source->Type;
    event->Header.Version = source->Version;
    event->Header.TimeStamp = ExtrConvertTime(trace, source->TimeStamp);
    if (buffer->Flags & EXTR_BUFFER_OF_ONE_THREAD) {
        event->Header.ThreadId = buffer->CurrentOffset;
    } else {
        event->Header.ThreadId = UNKNOWN_THREAD_OR_PROCESS;
        event->Header.ProcessId = UNKNOWN_THREAD_OR_PROCESS;
    }
    event->Header.FieldTypeFlags = EXTR_FIELD_NO_CPU_TIME;
    SetEventData(event, raw, (BYTE *)source, source->Size, sizeof(*source));
}

static USHORT TimesOfTrace(const EXTR_TRACE *trace)
{
    return trace != NULL && (trace->Logfile.LogFileMode & EXTR_MODE_PRIVATE_LOGGER) ? EXTR_FIELD_PROCESSOR_TIME : 0;
}

static void ParseFullEvent(EXTR_TRACE *trace, BOOL raw, EXTR_EVENT_HEADER *source, EXTR_EVENT *event)
{
    event->Header = *source;
    event->Header.TimeStamp = ExtrConvertTime(trace, source->TimeStamp);
    event->Header.FieldTypeFlags = TimesOfTrace(trace);
    SetEventData(event, raw, (BYTE *)source, source->Size, sizeof(*source));
}

static void ParseInstanceEvent(EXTR_TRACE *trace, BOOL raw, INSTANCE_EVENT *source, EXTR_EVENT *event)
{
    const EXTR_GUID *guid;
    event->Header.Size = source->Size;
    event->Header.FieldTypeFlags = TimesOfTrace(trace);
    event->Header.Type = source->Type;
    event->Header.Level = source->Level;
    event->Header.Version = source->Version;
    event->Header.ThreadId = source->ThreadId;
    event->Header.ProcessId = source->ProcessId;
    event->Header.TimeStamp = ExtrConvertTime(trace, source->TimeStamp);
    event->Header.KernelTime = source->KernelTime;
    event->Header.UserTime = source->UserTime;
    event->InstanceId = source->InstanceId;
    event->ParentInstanceId = source->ParentInstanceId;
    if (trace != NULL) {
        guid = ExtrGuidOfHandle(trace, source->RegistrationHandle);
        if (guid != NULL) event->Header.Guid = *guid;
        if (source->ParentRegistrationHandle != 0) {
            guid = ExtrGuidOfHandle(trace, source->ParentRegistrationHandle);
            if (guid != NULL) event->ParentGuid = *guid;
        }
    }
    SetEventData(event, raw, (BYTE *)source, source->Size, sizeof(*source));
}

static void ParseTimedEvent(EXTR_TRACE *trace, BOOL raw, TIMED_EVENT *source, EXTR_EVENT *event)
{
    event->Header.Size = source->Size;
    *(ULONG *)&event->Header.Type = source->EventId;    /* the header's Class.Version       */
    event->Header.TimeStamp = ExtrConvertTime(trace, source->TimeStamp);
    event->Header.ThreadId = UNKNOWN_THREAD_OR_PROCESS;
    event->Header.ProcessId = UNKNOWN_THREAD_OR_PROCESS;
    event->Header.FieldTypeFlags = EXTR_FIELD_NO_CPU_TIME;
    SetEventData(event, raw, (BYTE *)source, source->Size, sizeof(*source));
}

ULONG ExtrParseEvent(EXTR_TRACE *trace, EXTR_BUFFER_HEADER *buffer, ULONG offset, EXTR_EVENT_KIND kind, EXTR_EVENT *event)
{
    BYTE *inBuffer = (BYTE *)buffer + offset;
    BOOL raw = trace != NULL && (trace->ConversionFlags & EXTR_GET_RAW_EVENT) != 0;
    ULONG room = buffer->BufferSize - offset;

    ExtrClear(event, sizeof(*event));
    switch (kind) {
    case ExtrSystem32Event:
    case ExtrSystem64Event:
        if (room < sizeof(KERNEL_EVENT)) return EXTR_ERROR_INVALID_DATA;
        ParseKernelEvent(trace, raw, (KERNEL_EVENT *)inBuffer, event);
        break;
    case ExtrPerfInfo32Event:
    case ExtrPerfInfo64Event:
        if (room < sizeof(KERNEL_SHORT_EVENT)) return EXTR_ERROR_INVALID_DATA;
        ParseShortKernelEvent(trace, raw, buffer, (KERNEL_SHORT_EVENT *)inBuffer, event);
        break;
    case ExtrFullEvent:
        if (room < sizeof(EXTR_EVENT_HEADER)) return EXTR_ERROR_INVALID_DATA;
        ParseFullEvent(trace, raw, (EXTR_EVENT_HEADER *)inBuffer, event);
        break;
    case ExtrInstanceEvent:
        if (room < sizeof(INSTANCE_EVENT)) return EXTR_ERROR_INVALID_DATA;
        ParseInstanceEvent(trace, raw, (INSTANCE_EVENT *)inBuffer, event);
        break;
    case ExtrTimedEvent:
        if (room < sizeof(TIMED_EVENT)) return EXTR_ERROR_INVALID_DATA;
        ParseTimedEvent(trace, raw, (TIMED_EVENT *)inBuffer, event);
        break;
    case ExtrWnodeEvent:                                /* the block itself is the data      */
        if (room < sizeof(EXTR_EVENT_HEADER)) return EXTR_ERROR_INVALID_DATA;
        event->Header = *(EXTR_EVENT_HEADER *)inBuffer;
        event->MofData = inBuffer;
        event->MofLength = *(ULONG *)inBuffer;
        break;
    case ExtrMessageEvent:                              /* number and options in Class.Version */
        ((ULONG *)&event->Header)[0] = ((ULONG *)inBuffer)[0];
        ((ULONG *)&event->Header)[1] = ((ULONG *)inBuffer)[1];
        SetEventData(event, raw, inBuffer, ((MESSAGE_EVENT *)inBuffer)->Size, sizeof(MESSAGE_EVENT));
        break;
    default:                                            /* one number: nothing for a consumer */
        break;
    }
    event->ClientContext = *(ULONG *)&buffer->ProcessorNumber;
    return EXTR_ERROR_SUCCESS;
}

/*============================================================================
 * The exported functions over a buffer the caller has: Windows XP's names for
 * its own tools (a file's buffers mapped into memory, buffers out of a dump).
 *============================================================================*/

/* Where a buffer comes from (Windows XP's WMI_BUFFER_SOURCE), and with it
   where its last event ends. */
#define BUFFER_FROM_CURRENT_LIST    0u
#define BUFFER_FROM_FLUSH_LIST      1u
#define BUFFER_FROM_TRANSFER_LIST   2u
#define BUFFER_FROM_LOG_FILE        3u
#define BUFFER_FROM_LIVE_SESSION    4u

typedef struct _EXTR_BUFFER_DESCRIPTION {   /* WMIBUFFERINFO                             */
    ULONG  Source;
    ULONG  BufferSize;
    ULONG  Reserved;
    ULONG  Alignment;
    EXTR_BUFFER_HEADER *Buffer;
} EXTR_BUFFER_DESCRIPTION;

/* Completes the header of a buffer that the logger did not (one out of a
   memory dump) and gives the offset of its first event. */
ULONG WINAPI ExAdvapiWmiGetFirstTraceOffset(EXTR_BUFFER_DESCRIPTION *BufferInfo)
{
    EXTR_BUFFER_HEADER *buffer;
    if (BufferInfo == NULL || BufferInfo->Buffer == NULL) return 0;
    buffer = BufferInfo->Buffer;
    switch (BufferInfo->Source) {
    case BUFFER_FROM_CURRENT_LIST:
        if (buffer->SavedOffset != 0) buffer->Filled = buffer->SavedOffset;
        buffer->BufferSize = BufferInfo->BufferSize;
        break;
    case BUFFER_FROM_FLUSH_LIST:
        buffer->Filled = buffer->SavedOffset != 0 ? buffer->SavedOffset : buffer->CurrentOffset;
        if (buffer->Filled == 0) buffer->Filled = sizeof(EXTR_BUFFER_HEADER);
        buffer->BufferSize = BufferInfo->BufferSize;
        break;
    case BUFFER_FROM_TRANSFER_LIST:
        if (buffer->SavedOffset != 0) buffer->Filled = buffer->SavedOffset;
        break;
    case BUFFER_FROM_LOG_FILE:
        buffer->BufferSize = BufferInfo->BufferSize;
        buffer->Alignment = (UCHAR)BufferInfo->Alignment;
        buffer->Filled = buffer->CurrentOffset;
        break;
    default:
        break;
    }
    if (BufferInfo->Source != BUFFER_FROM_LIVE_SESSION && buffer->Filled <= BufferInfo->BufferSize - sizeof(ULONG))
        *(ULONG *)((BYTE *)buffer + buffer->Filled) = EXTR_END_OF_EVENTS;
    return sizeof(EXTR_BUFFER_HEADER);
}

ULONG WINAPI ExAdvapiWmiGetTraceHeader(const EXTR_BUFFER_HEADER *LogBuffer, ULONG Offset, ULONG *EventSize)
{
    return (ULONG)ExtrFindEvent(LogBuffer, Offset, EventSize);
}

ULONG WINAPI ExAdvapiWmiParseTraceEvent(EXTR_BUFFER_HEADER *LogBuffer, ULONG Offset, ULONG HeaderType, EXTR_EVENT *EventInfo,
                                        ULONG EventInfoSize)
{
    EXTR_EVENT event;
    ULONG error;
    if (LogBuffer == NULL || EventInfo == NULL || EventInfoSize < sizeof(EXTR_EVENT_HEADER)) return EXTR_ERROR_INVALID_PARAMETER;
    error = ExtrParseEvent(NULL, LogBuffer, Offset, (EXTR_EVENT_KIND)HeaderType, &event);
    /* Windows XP writes a whole EVENT_TRACE whatever the size says; with less
       room the caller gets what fits. */
    ExtrCopy(EventInfo, &event, EventInfoSize < sizeof(event) ? EventInfoSize : sizeof(event));
    return error;
}
