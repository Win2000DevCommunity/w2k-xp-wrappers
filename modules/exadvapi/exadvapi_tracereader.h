/*============================================================================
 * exadvapi_tracereader.h -- Windows XP's reader of event traces on Windows
 *                           2000: what its parts share.
 *
 *   exadvapi_traceevents.c    a trace buffer taken apart into events, the
 *                             three clocks a time stamp can come from;
 *                             WmiGetFirstTraceOffset, WmiGetTraceHeader,
 *                             WmiParseTraceEvent
 *   exadvapi_traceconsumer.c  OpenTrace, ProcessTrace, CloseTrace,
 *                             SetTraceCallback, RemoveTraceCallback: the
 *                             events of files and of live sessions in the
 *                             order of their time stamps
 *   exadvapi_tracecursor.c    WmiOpenTraceWithCursor and its companions: the
 *                             events of one file, one at a time
 *   exadvapi_traceguids.c     (its own subject is EnumerateTraceGuids) the map
 *                             from registration handles to GUIDs, from
 *                             Windows 2000's WMI service
 *
 * and with the control of the sessions: exadvapi_tracestart.c (StartTrace,
 * EnableTrace), exadvapi_etw.c (ControlTrace, QueryAllTraces) and
 * exadvapi_tracefiles.c (a session's several files).
 *
 * WHY A READER OF OUR OWN
 * -----------------------
 * Windows 2000's advapi32 has OpenTrace, ProcessTrace and CloseTrace, but its
 * reader knows only the events Windows 2000's logger writes: at the first
 * message event of WPP software tracing (exadvapi_tracemessage.c) or the first
 * event with Windows XP's short "perfinfo" header it takes the rest of the
 * buffer for empty. It handles one ProcessTrace per process, and the cursor
 * functions are missing. Windows XP's reader (advapi32 5.1.2600.5512, read
 * with Microsoft's symbols) reads what Windows 2000 writes as well -- the
 * buffers of both systems have the same form -- so ExAdvapi has all of it, and
 * the augmented advapi32 sends Windows 2000's own five names here
 * (tools/augment_sysrepl_office.py, ADVAPI32_TRACE_REDIRECTS).
 *============================================================================*/
#ifndef EXADVAPI_TRACEREADER_H
#define EXADVAPI_TRACEREADER_H

#include "excore.h"

/*----------------------------------------------------------------------------
 * The structures of evntrace.h.
 *----------------------------------------------------------------------------*/
typedef struct _EXTR_GUID { ULONG Data1; USHORT Data2; USHORT Data3; UCHAR Data4[8]; } EXTR_GUID;

/* EVENT_TRACE_HEADER: an event's header as a consumer sees it, and as
   TraceEvent takes and the buffers hold it. */
typedef struct _EXTR_EVENT_HEADER {
    USHORT    Size;
    USHORT    FieldTypeFlags;               /* EXTR_FIELD_xxx for a consumer             */
    UCHAR     Type;                         /* EVENT_TRACE_TYPE_xxx                      */
    UCHAR     Level;
    USHORT    Version;
    ULONG     ThreadId;
    ULONG     ProcessId;
    ULONGLONG TimeStamp;
    EXTR_GUID Guid;
    ULONG     KernelTime;
    ULONG     UserTime;
} EXTR_EVENT_HEADER;

/* What of ThreadId, ProcessId and the times an event has (Windows XP's
   EVENT_TRACE_USE_xxx). */
#define EXTR_FIELD_PROCESSOR_TIME           0x0001u  /* one time for both: a private session */
#define EXTR_FIELD_NO_CPU_TIME              0x0002u  /* a short header without them         */

/* EVENT_TRACE: one event for a consumer. */
typedef struct _EXTR_EVENT {
    EXTR_EVENT_HEADER Header;
    ULONG     InstanceId;
    ULONG     ParentInstanceId;
    EXTR_GUID ParentGuid;
    BYTE     *MofData;
    ULONG     MofLength;
    ULONG     ClientContext;                /* the buffer's: processor, alignment, logger */
} EXTR_EVENT;

/* TRACE_LOGFILE_HEADER: the data of a trace file's first event. */
typedef struct _EXTR_LOGFILE_HEADER {
    ULONG     BufferSize;
    ULONG     Version;
    ULONG     ProviderVersion;
    ULONG     NumberOfProcessors;
    ULONGLONG EndTime;                      /* 0 while the session still writes the file */
    ULONG     TimerResolution;
    ULONG     MaximumFileSize;              /* megabytes                                 */
    ULONG     LogFileMode;                  /* EXTR_MODE_xxx                             */
    ULONG     BuffersWritten;
    union {
        EXTR_GUID LogInstanceGuid;
        struct {
            ULONG StartBuffers;
            ULONG PointerSize;
            ULONG EventsLost;
            ULONG CpuSpeedInMHz;
        } Counts;
    } Instance;
    WCHAR    *LoggerName;
    WCHAR    *LogFileName;
    BYTE      TimeZone[0xAC];
    ULONGLONG BootTime;
    ULONGLONG PerfFreq;
    ULONGLONG StartTime;
    ULONG     ReservedFlags;                /* EXTR_CLOCK_xxx; from a caller EXTR_GET_RAW_EVENT */
    ULONG     BuffersLost;
} EXTR_LOGFILE_HEADER;

#define EXTR_MODE_FILE_CIRCULAR             0x00000002u
#define EXTR_MODE_FILE_APPEND               0x00000004u
#define EXTR_MODE_FILE_NEWFILE              0x00000008u  /* a file with the next number when one is full */
#define EXTR_MODE_FILE_PREALLOCATE          0x00000020u
#define EXTR_MODE_REAL_TIME                 0x00000100u
#define EXTR_MODE_PRIVATE_LOGGER            0x00000800u
#define EXTR_MODE_RELOG                     0x00010000u

#define EXTR_CLOCK_RAW                      0u       /* as it is                          */
#define EXTR_CLOCK_PERFORMANCE_COUNTER      1u
#define EXTR_CLOCK_SYSTEM_TIME              2u
#define EXTR_CLOCK_CPU_CYCLES               3u

#define EXTR_GET_RAW_EVENT                  0x00000100u /* events as they stand in the buffer */

/* EVENT_TRACE_LOGFILE: a file or a live session a consumer opens. */
typedef struct _EXTR_LOGFILE EXTR_LOGFILE;
typedef ULONG (WINAPI *EXTR_BUFFER_CALLBACK)(EXTR_LOGFILE *logfile);
typedef void (WINAPI *EXTR_EVENT_CALLBACK)(EXTR_EVENT *event);
struct _EXTR_LOGFILE {
    WCHAR    *LogFileName;
    WCHAR    *LoggerName;
    ULONGLONG CurrentTime;
    ULONG     BuffersRead;
    ULONG     LogFileMode;
    EXTR_EVENT          CurrentEvent;
    EXTR_LOGFILE_HEADER LogfileHeader;
    EXTR_BUFFER_CALLBACK BufferCallback;    /* FALSE from it ends ProcessTrace           */
    ULONG     BufferSize;
    ULONG     Filled;
    ULONG     EventsLost;
    EXTR_EVENT_CALLBACK EventCallback;
    ULONG     IsKernelTrace;
    PVOID     Context;
};

/* EVENT_TRACE_PROPERTIES: a session. Its two names stand behind it, where the last two
   fields say. */
typedef struct _EXTR_SESSION_PROPERTIES {
    ULONG     WnodeBufferSize;              /* the names with it                         */
    ULONG     ProviderId;
    ULONGLONG LoggerHandle;                 /* its low word is the logger's id           */
    ULONGLONG TimeStamp;
    EXTR_GUID Guid;
    ULONG     ClockType;                    /* EXTR_CLOCK_xxx                            */
    ULONG     WnodeFlags;
    ULONG     BufferSizeInKilobytes;
    ULONG     MinimumBuffers;
    ULONG     MaximumBuffers;
    ULONG     MaximumFileSize;              /* megabytes                                 */
    ULONG     LogFileMode;                  /* EXTR_MODE_xxx                             */
    ULONG     FlushTimer;
    ULONG     EnableFlags;
    LONG      AgeLimit;
    ULONG     NumberOfBuffers;
    ULONG     FreeBuffers;
    ULONG     EventsLost;
    ULONG     BuffersWritten;
    ULONG     LogBuffersLost;
    ULONG     RealTimeBuffersLost;
    HANDLE    LoggerThreadId;
    ULONG     LogFileNameOffset;
    ULONG     LoggerNameOffset;
    ULONG     Padding;
} EXTR_SESSION_PROPERTIES;

#define EXTR_WNODE_TRACED_GUID              0x00020000u /* of WnodeFlags: UPDATE is refused without it */

/*----------------------------------------------------------------------------
 * A trace buffer (Windows 2000's and Windows XP's kernel: WMI_BUFFER_HEADER),
 * as a file and a live session deliver it. The first 0x30 bytes are a
 * WNODE_HEADER.
 *----------------------------------------------------------------------------*/
typedef struct _EXTR_BUFFER_HEADER {
    ULONG     BufferSize;
    ULONG     SavedOffset;
    ULONG     CurrentOffset;
    ULONG     UsePerfClock;
    ULONGLONG TimeStamp;
    EXTR_GUID Guid;
    UCHAR     ProcessorNumber;
    UCHAR     Alignment;                    /* events begin at multiples of it           */
    USHORT    LoggerId;
    ULONG     Flags;                        /* EXTR_BUFFER_xxx                           */
    ULONG     Filled;                       /* where its last event ends                 */
    ULONG     EventsLost;
    BYTE      LoggerInstance[0x10];
} EXTR_BUFFER_HEADER;

#define EXTR_BUFFER_OF_ONE_THREAD           0x00800000u /* CurrentOffset is the thread's id */
#define EXTR_END_OF_EVENTS                  0xFFFFFFFFu /* behind the last event            */

/* The kinds of events in a buffer (Windows XP's WMI_HEADER_TYPE). */
typedef enum _EXTR_EVENT_KIND {
    ExtrNoEvent = 0,
    ExtrUnknownEvent,
    ExtrSystem32Event,                      /* the kernel's own, 32-bit                  */
    ExtrSystem64Event,
    ExtrFullEvent,                          /* EVENT_TRACE_HEADER                        */
    ExtrInstanceEvent,                      /* EVENT_INSTANCE_HEADER                     */
    ExtrTimedEvent,
    ExtrUlongEvent,
    ExtrWnodeEvent,
    ExtrMessageEvent,                       /* WPP software tracing                      */
    ExtrPerfInfo32Event,                    /* the kernel's own with a short header      */
    ExtrPerfInfo64Event
} EXTR_EVENT_KIND;

/*----------------------------------------------------------------------------
 * One opened trace (Windows XP's TRACELOG_CONTEXT). ProcessTrace gives the
 * callbacks its Logfile, whose Context points back at the trace.
 *----------------------------------------------------------------------------*/
typedef struct _EXTR_GUID_MAP {             /* a registration handle and its GUID        */
    struct _EXTR_GUID_MAP *Next;
    ULONGLONG RegistrationHandle;
    EXTR_GUID Guid;
} EXTR_GUID_MAP;

/* The clock the events' time stamps come from. */
typedef struct _EXTR_CLOCK {
    ULONG     Type;                         /* EXTR_CLOCK_xxx                            */
    ULONG     CpuSpeedInMHz;
    ULONGLONG CounterFrequency;
    ULONGLONG StartTime;                    /* the system time ...                       */
    ULONGLONG StartCounter;                 /* ... when the counter had this value       */
} EXTR_CLOCK;

typedef struct _EXTR_FILE_BUFFER EXTR_FILE_BUFFER;      /* exadvapi_traceconsumer.c */
typedef struct _EXTR_LIVE_SESSION EXTR_LIVE_SESSION;    /* exadvapi_traceconsumer.c */
#define EXTR_BUFFERS_IN_MEMORY              29u     /* of a file, as Windows XP keeps    */

typedef struct _EXTR_TRACE {
    struct _EXTR_TRACE *Next;               /* the opened traces, by their handles       */
    ULONGLONG Handle;
    BOOLEAN   IsBeingProcessed;
    BOOLEAN   IsAtEnd;                      /* no event is waiting to be delivered       */
    EXTR_LOGFILE Logfile;
    ULONG     ConversionFlags;              /* EXTR_GET_RAW_EVENT                        */
    EXTR_CLOCK Clock;
    EXTR_GUID_MAP *GuidMaps, *LastGuidMap;
    WCHAR    *OpenedNames, *ProcessedNames; /* the names in the file's header, as OpenTrace
                                               and as ProcessTrace found them            */
    /* a file */
    HANDLE    File;
    ULONG     BufferSize;
    ULONG     BufferCount;
    ULONG     FirstDataBuffer;              /* behind the header and the GUID maps       */
    EXTR_FILE_BUFFER *Buffers;              /* one entry for each buffer of the file     */
    EXTR_FILE_BUFFER *NextInTime;           /* the buffers by their next event's time    */
    BYTE     *BufferMemory;                 /* room for EXTR_BUFFERS_IN_MEMORY of them   */
    ULONG     BufferInMemory[EXTR_BUFFERS_IN_MEMORY];   /* which one each part holds     */
    /* a live session */
    EXTR_LIVE_SESSION *Live;
} EXTR_TRACE;

/*----------------------------------------------------------------------------
 * Win32 errors.
 *----------------------------------------------------------------------------*/
#define EXTR_ERROR_SUCCESS                  0u
#define EXTR_ERROR_PATH_NOT_FOUND           3u
#define EXTR_ERROR_ACCESS_DENIED            5u
#define EXTR_ERROR_INVALID_HANDLE           6u
#define EXTR_ERROR_BAD_FORMAT               11u
#define EXTR_ERROR_INVALID_DATA             13u
#define EXTR_ERROR_OUTOFMEMORY              14u
#define EXTR_ERROR_BAD_LENGTH               24u
#define EXTR_ERROR_INVALID_PARAMETER        87u
#define EXTR_ERROR_INVALID_NAME             123u
#define EXTR_ERROR_BAD_PATHNAME             161u
#define EXTR_ERROR_BUSY                     170u
#define EXTR_ERROR_ALREADY_EXISTS           183u
#define EXTR_ERROR_CANCELLED                1223u
#define EXTR_ERROR_FILE_CORRUPT             1392u
#define EXTR_ERROR_INVALID_TIME             1901u
#define EXTR_ERROR_WMI_INSTANCE_NOT_FOUND   4201u
#define EXTR_ERROR_WMI_GUID_NOT_FOUND       4200u

#define EXTR_EVENT_TYPE_GUIDMAP             10u     /* of EventTraceGuid                  */

/*----------------------------------------------------------------------------
 * exadvapi_traceevents.c
 *----------------------------------------------------------------------------*/
extern const EXTR_GUID kExtrEventTraceGuid;
BOOL ExtrSameGuid(const EXTR_GUID *first, const EXTR_GUID *second);
void ExtrClear(void *memory, ULONG bytes);
void ExtrCopy(void *target, const void *source, ULONG bytes);

/* The kind and the aligned size of the event at an offset of a buffer. The
   event lies inside the buffer whole, or there is none (ExtrNoEvent). */
EXTR_EVENT_KIND ExtrFindEvent(const EXTR_BUFFER_HEADER *buffer, ULONG offset, ULONG *eventSize);
/* That event for a consumer. `trace` gives the clock, the GUID maps and the
   conversion flags; NULL for none of them. */
ULONG ExtrParseEvent(EXTR_TRACE *trace, EXTR_BUFFER_HEADER *buffer, ULONG offset, EXTR_EVENT_KIND kind,
                     EXTR_EVENT *event);
/* A time stamp as system time. */
ULONGLONG ExtrConvertTime(const EXTR_TRACE *trace, ULONGLONG timeStamp);

/*----------------------------------------------------------------------------
 * exadvapi_traceconsumer.c
 *----------------------------------------------------------------------------*/
ULONG ExtrRememberGuidMap(EXTR_TRACE *trace, ULONGLONG registrationHandle, const EXTR_GUID *guid);
const EXTR_GUID *ExtrGuidOfHandle(EXTR_TRACE *trace, ULONGLONG registrationHandle);
/* A new trace for a caller's description (its names in Unicode when
   `unicode`), not yet read; ExtrCloseHandle takes it back. */
ULONG ExtrOpenDescription(const EXTR_LOGFILE *description, BOOL unicode, EXTR_TRACE **trace);
ULONG ExtrCloseHandle(ULONGLONG handle);
/* The file's header into `logfile` (the trace's own, or the caller's), and
   with `keepOpen` into the trace, which then has the file open. */
ULONG ExtrReadFileHeader(EXTR_TRACE *trace, EXTR_LOGFILE *logfile, BOOL keepOpen);

/*----------------------------------------------------------------------------
 * exadvapi_etw.c: Windows 2000's own routine behind a name that leads here.
 * The augmented advapi32 keeps the originals at ordinal-only aliases, the
 * first at EXTR_FIRST_ALIAS_ORDINAL, in the order of ADVAPI32_TRACE_REDIRECTS
 * (tools/augment_sysrepl_office.py): never reorder, append only. Over an
 * advapi32 without the aliases the plain name is the original, unless it is
 * `ownRoutine`, this module's: then there is none (NULL).
 *----------------------------------------------------------------------------*/
#define EXTR_FIRST_ALIAS_ORDINAL            1180
#define EXTR_ALIAS_CONTROL_TRACE_W          (EXTR_FIRST_ALIAS_ORDINAL + 0)
#define EXTR_ALIAS_CONTROL_TRACE_A          (EXTR_FIRST_ALIAS_ORDINAL + 1)
#define EXTR_ALIAS_WMI_OPEN_BLOCK           (EXTR_FIRST_ALIAS_ORDINAL + 8)
#define EXTR_ALIAS_WMI_CLOSE_BLOCK          (EXTR_FIRST_ALIAS_ORDINAL + 9)
#define EXTR_ALIAS_TRACE_EVENT              (EXTR_FIRST_ALIAS_ORDINAL + 10)
#define EXTR_ALIAS_TRACE_EVENT_INSTANCE     (EXTR_FIRST_ALIAS_ORDINAL + 11)
#define EXTR_ALIAS_QUERY_ALL_TRACES_W       (EXTR_FIRST_ALIAS_ORDINAL + 12)
#define EXTR_ALIAS_QUERY_ALL_TRACES_A       (EXTR_FIRST_ALIAS_ORDINAL + 13)
#define EXTR_ALIAS_START_TRACE_W            (EXTR_FIRST_ALIAS_ORDINAL + 14)
#define EXTR_ALIAS_START_TRACE_A            (EXTR_FIRST_ALIAS_ORDINAL + 15)
#define EXTR_ALIAS_ENABLE_TRACE             (EXTR_FIRST_ALIAS_ORDINAL + 16)
FARPROC ExtrNativeRoutine(ULONG aliasOrdinal, const char *name, FARPROC ownRoutine);

/* EVENT_TRACE_CONTROL_xxx, and Windows 2000's own ControlTraceW, which knows the first three. */
#define EXTR_CONTROL_QUERY                  0u
#define EXTR_CONTROL_STOP                   1u
#define EXTR_CONTROL_UPDATE                 2u
#define EXTR_CONTROL_FLUSH                  3u
ULONG ExtrNativeControlTraceW(ULONGLONG sessionHandle, LPCWSTR sessionName, EXTR_SESSION_PROPERTIES *session, ULONG controlCode);

/*----------------------------------------------------------------------------
 * exadvapi_tracestart.c: the kernel's own session has a name and a GUID that
 * belong together. A session with one of them gets the other, and FALSE says
 * that it has the GUID and another name.
 *----------------------------------------------------------------------------*/
BOOL ExtrMatchKernelLogger(EXTR_SESSION_PROPERTIES *session, BOOL hasItsName, BOOL hasAnotherName);
BOOL ExtrIsKernelLoggerW(LPCWSTR sessionName);
BOOL ExtrIsKernelLoggerA(LPCSTR sessionName);
extern const EXTR_GUID kExtrSystemTraceControlGuid;
/* No session has such a name, and Windows 2000's ControlTrace has no room for it. */
BOOL ExtrIsNameTooLong(BOOL unicode, const void *sessionName);
/* A handle can be one of the kernel's session, one inside a program, or none at all. */
BOOL ExtrIsHandle(ULONGLONG sessionHandle);
BOOL ExtrIsOfPrivateSession(ULONGLONG sessionHandle);
/* UPDATE. */
ULONG ExtrUpdateSession(BOOL unicode, ULONGLONG sessionHandle, const void *sessionName, EXTR_SESSION_PROPERTIES *session);
/* STOP for a session with several files: whether it is one, and the whole call. */
BOOL  ExtrHasSeveralFiles(BOOL unicode, ULONGLONG sessionHandle, const void *sessionName);
ULONG ExtrStopSeveralFiles(BOOL unicode, ULONGLONG sessionHandle, const void *sessionName, EXTR_SESSION_PROPERTIES *session);

/*----------------------------------------------------------------------------
 * exadvapi_tracefiles.c: `session` as it was when the file was finished.
 *----------------------------------------------------------------------------*/
void ExTraceCompleteHeader(LPCWSTR file, const EXTR_SESSION_PROPERTIES *session);

/*----------------------------------------------------------------------------
 * exadvapi_traceguids.c
 *----------------------------------------------------------------------------*/
typedef struct _EXTR_SERVICE_GUID_MAP {     /* TRACEGUIDMAP, as the service sends it     */
    ULONGLONG RegistrationHandle;
    EXTR_GUID Guid;
    ULONGLONG SystemTime;
} EXTR_SERVICE_GUID_MAP;
/* The registration handles of the machine's trace providers and their GUIDs;
   the caller frees *entries with HeapFree. */
ULONG ExtrQueryServiceGuidMaps(EXTR_SERVICE_GUID_MAP **entries, ULONG *count);

#endif /* EXADVAPI_TRACEREADER_H */
