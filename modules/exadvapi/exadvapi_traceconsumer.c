/*============================================================================
 * exadvapi_traceconsumer.c -- Windows XP's reader of event traces on Windows
 *                             2000: OpenTrace, ProcessTrace, CloseTrace,
 *                             SetTraceCallback and RemoveTraceCallback.
 *                             (The whole reader: exadvapi_tracereader.h.)
 *
 * WHAT PROCESSTRACE DOES (advapi32 5.1.2600.5512, 77E28E5C)
 * ---------------------------------------------------------
 * It takes up to 63 opened traces, all of them files or all of them live
 * sessions, and gives their events to the callbacks in the order of their time
 * stamps, those of one file's buffers -- each processor fills its own --
 * merged as well.
 *
 * A file: its first event tells the size of the buffers, their number, the
 * clock and the session (TRACE_LOGFILE_HEADER); while the session still
 * writes, the number comes from the file's size or from the session. Behind
 * the header, and behind the data, stand the GUID maps: which GUID a
 * registration handle in an event of TraceEventInstance means. Then every
 * buffer's first event is read into a table, the table sorted by time, and the
 * earliest event delivered and replaced by the next one of its buffer until
 * none is left. EXTR_BUFFERS_IN_MEMORY buffers are kept in memory.
 *
 * A live session: Windows 2000's WMI service delivers its full buffers to a
 * notification callback; up to 1024 of them wait here for their turn. When
 * none has come for ten seconds and no session runs any more, ProcessTrace
 * ends.
 *
 * WHERE THIS FILE GOES ITS OWN WAY
 * --------------------------------
 *   - Windows 2000's advapi32 takes one registration of a callback for a GUID
 *     in a process, so the traces of one session share it.
 *   - The buffers a file's header announces are not more than the file has.
 *   - LogfileHeader.LoggerName and .LogFileName point at the names in the
 *     file's header until CloseTrace, as on Windows 2000 (Windows XP leaves
 *     whatever the file has there); BuffersRead counts the buffers read and
 *     LogfileHeader.BuffersLost a live session's lost ones, as there.
 *   - Traces that ProcessTrace took before it refused a later handle can be
 *     used again.
 *============================================================================*/
#include "exadvapi_tracereader.h"

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPVOID security,
                                                 DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, LPVOID buffer, DWORD bytes, DWORD *read, LPVOID overlapped);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE file, LONG distance, LONG *distanceHigh, DWORD method);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE file, DWORD *sizeHigh);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(LPVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL all, DWORD milliseconds);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR text, int bytes, LPWSTR wide,
                                                         int wideLength);
__declspec(dllimport) BOOL    WINAPI QueryPerformanceCounter(LONGLONG *counter);
__declspec(dllimport) BOOL    WINAPI QueryPerformanceFrequency(LONGLONG *frequency);
__declspec(dllimport) VOID    WINAPI GetSystemTimeAsFileTime(ULONGLONG *systemTime);
/* Windows 2000's advapi32: a session's full buffers for a callback. */
typedef ULONG (WINAPI *WMI_NOTIFICATION_CALLBACK)(EXTR_BUFFER_HEADER *wnode, ULONG_PTR context);
__declspec(dllimport) ULONG   WINAPI WmiNotificationRegistrationW(const EXTR_GUID *guid, BOOLEAN enable,
                                                                  WMI_NOTIFICATION_CALLBACK callback, ULONG_PTR context,
                                                                  ULONG flags);
/* exadvapi_etw.c */
ULONG WINAPI ExAdvapiQueryTraceW(ULONGLONG TraceHandle, LPCWSTR InstanceName, PVOID Properties);

#define TC_HEAP_ZERO_MEMORY             0x00000008u
#define TC_CP_ACP                       0u
#define TC_GENERIC_READ                 0x80000000u
#define TC_FILE_SHARE_READ_WRITE        0x00000003u
#define TC_OPEN_EXISTING                3u
#define TC_FILE_ATTRIBUTE_NORMAL        0x00000080u
#define TC_INVALID_HANDLE               ((HANDLE)(LONG_PTR)-1)
#define TC_INVALID_FILE_POSITION        0xFFFFFFFFu
#define TC_WAIT_TIMEOUT                 258u
#define TC_WAIT_FAILED                  0xFFFFFFFFu
#define TC_NOTIFICATION_CALLBACK_DIRECT 4u

#define INVALID_PROCESSTRACE_HANDLE     (~0ull)
#define TRACES_AT_ONCE                  63u         /* MAXIMUM_WAIT_OBJECTS - 1          */
#define WAIT_FOR_BUFFERS_MS             10000u
#define FIRST_READ_BYTES                0x4000u
#define SMALLEST_BUFFER_BYTES           1024u       /* every size is a multiple of it    */
#define LARGEST_BUFFER_BYTES            0x00800000u /* eight times what a session can have */
#define NO_BUFFER                       0xFFFFFFFFu
#define MAP_REFRESH_INTERVAL_MS         1000u

static void *Allocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), TC_HEAP_ZERO_MEMORY, bytes); }
static void Release(void *memory) { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }

static ULONG TextLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

/*============================================================================
 * The opened traces, sorted by their handles (small numbers from 1 up), and
 * the callbacks for one GUID. One lock guards both lists, the notification
 * registrations and the arrival of live buffers.
 *============================================================================*/
typedef struct _GUID_CALLBACK {
    struct _GUID_CALLBACK *Next;
    EXTR_GUID           Guid;
    EXTR_EVENT_CALLBACK Callback;
} GUID_CALLBACK;

static LONG volatile  g_traceLock;
static EXTR_TRACE    *g_openedTraces;
static GUID_CALLBACK *g_guidCallbacks;
static BOOL           g_guidCallbackWasSet;
/* Held around advapi32's registration calls, which take a while; the lock's
   waiters sleep. */
static LONG volatile  g_registrationLock;

static void AddTrace(EXTR_TRACE *trace)
{
    EXTR_TRACE **link = &g_openedTraces;
    ULONGLONG handle = 1;
    ExSpinLockAcquire(&g_traceLock);
    while (*link != NULL && (*link)->Handle == handle) {
        link = &(*link)->Next;
        handle++;
    }
    trace->Handle = handle;
    trace->Next = *link;
    *link = trace;
    ExSpinLockRelease(&g_traceLock);
}

/* With the lock held: the link that points at the trace, or NULL. */
static EXTR_TRACE **FindTrace(ULONGLONG handle)
{
    EXTR_TRACE **link;
    for (link = &g_openedTraces; *link != NULL; link = &(*link)->Next)
        if ((*link)->Handle == handle) return link;
    return NULL;
}

/* The trace, taken for one ProcessTrace; NULL when there is no such trace or
   another ProcessTrace has it. */
static EXTR_TRACE *TakeTrace(ULONGLONG handle)
{
    EXTR_TRACE **link, *trace = NULL;
    ExSpinLockAcquire(&g_traceLock);
    link = FindTrace(handle);
    if (link != NULL && !(*link)->IsBeingProcessed) {
        trace = *link;
        trace->IsBeingProcessed = TRUE;
    }
    ExSpinLockRelease(&g_traceLock);
    return trace;
}

static void GiveTraceBack(EXTR_TRACE *trace)
{
    ExSpinLockAcquire(&g_traceLock);
    trace->IsBeingProcessed = FALSE;
    ExSpinLockRelease(&g_traceLock);
}

ULONG ExtrCloseHandle(ULONGLONG handle)
{
    EXTR_TRACE **link, *trace = NULL;
    ULONG error = EXTR_ERROR_INVALID_HANDLE;
    ExSpinLockAcquire(&g_traceLock);
    link = FindTrace(handle);
    if (link != NULL) {
        if ((*link)->IsBeingProcessed) {
            error = EXTR_ERROR_BUSY;
        } else {
            trace = *link;
            *link = trace->Next;
            error = EXTR_ERROR_SUCCESS;
        }
    }
    ExSpinLockRelease(&g_traceLock);
    if (trace != NULL) {
        Release(trace->Logfile.LogFileName);
        Release(trace->Logfile.LoggerName);
        Release(trace->OpenedNames);
        Release(trace->ProcessedNames);
        Release(trace);
    }
    return error;
}

/* A caller's name as Unicode of our own; TRUE unless memory is short. */
static BOOL CopyName(WCHAR **copy, const void *name, BOOL unicode)
{
    int characters;
    *copy = NULL;
    if (name == NULL) return TRUE;
    characters = unicode ? (int)TextLength((const WCHAR *)name) + 1
                         : MultiByteToWideChar(TC_CP_ACP, 0, (LPCSTR)name, -1, NULL, 0);
    if (characters <= 0) characters = 1;                /* text the code page cannot have: an empty name */
    *copy = (WCHAR *)Allocate((SIZE_T)characters * sizeof(WCHAR));
    if (*copy == NULL) return FALSE;
    if (unicode) ExtrCopy(*copy, name, (ULONG)characters * sizeof(WCHAR));
    else MultiByteToWideChar(TC_CP_ACP, 0, (LPCSTR)name, -1, *copy, characters);
    return TRUE;
}

ULONG ExtrOpenDescription(const EXTR_LOGFILE *description, BOOL unicode, EXTR_TRACE **newTrace)
{
    EXTR_TRACE *trace = (EXTR_TRACE *)Allocate(sizeof(*trace));
    *newTrace = NULL;
    if (trace == NULL) return EXTR_ERROR_OUTOFMEMORY;
    trace->Logfile = *description;
    trace->Logfile.LogFileName = NULL;
    trace->Logfile.LoggerName = NULL;
    if (!CopyName(&trace->Logfile.LogFileName, description->LogFileName, unicode) ||
        !CopyName(&trace->Logfile.LoggerName, description->LoggerName, unicode)) {
        Release(trace->Logfile.LogFileName);
        Release(trace);
        return EXTR_ERROR_OUTOFMEMORY;
    }
    AddTrace(trace);
    *newTrace = trace;
    return EXTR_ERROR_SUCCESS;
}

/*============================================================================
 * GUID maps: a registration handle and its GUID.
 *============================================================================*/
ULONG ExtrRememberGuidMap(EXTR_TRACE *trace, ULONGLONG registrationHandle, const EXTR_GUID *guid)
{
    EXTR_GUID_MAP *map = (EXTR_GUID_MAP *)Allocate(sizeof(*map));
    if (map == NULL) return EXTR_ERROR_OUTOFMEMORY;
    map->RegistrationHandle = registrationHandle;
    map->Guid = *guid;
    if (trace->GuidMaps == NULL) trace->GuidMaps = map;
    else trace->LastGuidMap->Next = map;                /* the first map of a handle counts */
    trace->LastGuidMap = map;
    return EXTR_ERROR_SUCCESS;
}

static const EXTR_GUID *FindGuidMap(const EXTR_TRACE *trace, ULONGLONG registrationHandle)
{
    const EXTR_GUID_MAP *map;
    for (map = trace->GuidMaps; map != NULL; map = map->Next)
        if (map->RegistrationHandle == registrationHandle) return &map->Guid;
    return NULL;
}

static void ForgetGuidMaps(EXTR_TRACE *trace)
{
    while (trace->GuidMaps != NULL) {
        EXTR_GUID_MAP *map = trace->GuidMaps;
        trace->GuidMaps = map->Next;
        Release(map);
    }
}

/*============================================================================
 * Delivery.
 *============================================================================*/

/* To the trace's callback and to the one for the event's GUID. */
static void DeliverEvent(EXTR_TRACE *trace, EXTR_EVENT *event)
{
    EXTR_EVENT_CALLBACK guidCallback = NULL;
    const GUID_CALLBACK *entry;
    trace->Logfile.CurrentEvent = *event;
    if (trace->Logfile.EventCallback != NULL) trace->Logfile.EventCallback(event);
    ExSpinLockAcquire(&g_traceLock);
    for (entry = g_guidCallbacks; entry != NULL; entry = entry->Next)
        if (ExtrSameGuid(&entry->Guid, &event->Header.Guid)) { guidCallback = entry->Callback; break; }
    ExSpinLockRelease(&g_traceLock);
    if (guidCallback != NULL) guidCallback(event);
    trace->Logfile.CurrentTime = event->Header.TimeStamp;
}

typedef struct _BUFFER_CALLBACK_CALL { EXTR_LOGFILE *Logfile; ULONG Continue; } BUFFER_CALLBACK_CALL;
static void __cdecl CallBufferCallback(void *argument)
{
    BUFFER_CALLBACK_CALL *call = (BUFFER_CALLBACK_CALL *)argument;
    call->Continue = call->Logfile->BufferCallback(call->Logfile);
}

/* A buffer's last event is delivered: the caller's callback decides whether
   ProcessTrace goes on. An exception in it ends this trace, as on Windows XP. */
static ULONG BufferIsDone(EXTR_TRACE *trace, const EXTR_BUFFER_HEADER *buffer)
{
    BUFFER_CALLBACK_CALL call;
    ULONG exceptionCode;
    trace->Logfile.BuffersRead++;
    trace->Logfile.BufferSize = buffer->BufferSize;
    trace->Logfile.Filled = buffer->Filled;
    trace->Logfile.EventsLost = buffer->EventsLost;
    if (trace->Logfile.BufferCallback == NULL) return EXTR_ERROR_SUCCESS;
    call.Logfile = &trace->Logfile;
    call.Continue = FALSE;
    exceptionCode = ExCoreGuardedCall(CallBufferCallback, &call);
    if (exceptionCode != 0) {
        trace->IsAtEnd = TRUE;
        return ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    }
    return call.Continue ? EXTR_ERROR_SUCCESS : EXTR_ERROR_CANCELLED;
}

/*============================================================================
 * Trace files.
 *============================================================================*/

/* One buffer of a file and its next event (Windows XP's
   TRACE_BUFFER_LIST_ENTRY). */
struct _EXTR_FILE_BUFFER {
    EXTR_FILE_BUFFER *Next;                 /* by the time of the next event             */
    ULONG           Number;
    EXTR_EVENT_KIND EventKind;
    ULONG           EventOffset;
    ULONG           EventSize;
    EXTR_EVENT      Event;
};

static BOOL ReadAt(HANDLE file, ULONGLONG position, void *buffer, ULONG bytes, ULONG *read)
{
    LONG positionHigh = (LONG)(position >> 32);
    *read = 0;
    if (SetFilePointer(file, (LONG)(ULONG)position, &positionHigh, 0) == TC_INVALID_FILE_POSITION &&
        positionHigh == (LONG)TC_INVALID_FILE_POSITION) return FALSE;
    return ReadFile(file, buffer, bytes, read, NULL) && *read != 0;
}

/* Buffer `number` of the file into `target`; the rest of a buffer the file
   has only a part of is cleared. */
static BOOL ReadFileBuffer(const EXTR_TRACE *trace, ULONG number, EXTR_BUFFER_HEADER *target)
{
    ULONG read;
    if (!ReadAt(trace->File, (ULONGLONG)number * trace->BufferSize, target, trace->BufferSize, &read)) return FALSE;
    if (read < trace->BufferSize) ExtrClear((BYTE *)target + read, trace->BufferSize - read);
    /* A header that says another size would lead out of our memory. */
    if (target->BufferSize == 0 || target->BufferSize > trace->BufferSize) target->BufferSize = trace->BufferSize;
    return TRUE;
}

/* The file's size in buffers, a part of one counted as one. Counted in
   kilobytes, which a buffer has a whole number of: 32 bits are enough for a
   file of four terabytes. */
static ULONG BuffersOfFile(HANDLE file, ULONG bufferSize)
{
    ULONG sizeHigh = 0, sizeLow = GetFileSize(file, &sizeHigh);
    ULONGLONG kilobytes = (((ULONGLONG)sizeHigh << 32 | sizeLow) + bufferSize - 1) >> 10;
    if (kilobytes > 0xFFFFFFFFu) kilobytes = 0xFFFFFFFFu;
    return (ULONG)kilobytes / (bufferSize >> 10);
}

/* EVENT_TRACE_PROPERTIES with room for the two names behind it. */
#define SESSION_NAME_BYTES              0x800u
typedef struct _SESSION_PROPERTIES {
    ULONG     WnodeBufferSize;
    ULONG     ProviderId;
    ULONGLONG LoggerHandle;                 /* its low word is the logger's id           */
    ULONGLONG TimeStamp;
    EXTR_GUID Guid;
    ULONG     ClockType;                    /* EXTR_CLOCK_xxx                            */
    ULONG     WnodeFlags;
    ULONG     BufferSizeInKilobytes;
    ULONG     MinimumBuffers;
    ULONG     MaximumBuffers;
    ULONG     MaximumFileSize;
    ULONG     LogFileMode;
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
    BYTE      Names[2 * SESSION_NAME_BYTES];
} SESSION_PROPERTIES;

/* A session's present properties; the caller frees them. */
static ULONG QuerySession(const WCHAR *loggerName, SESSION_PROPERTIES **properties)
{
    ULONG error;
    *properties = (SESSION_PROPERTIES *)Allocate(sizeof(**properties));
    if (*properties == NULL) return EXTR_ERROR_OUTOFMEMORY;
    (*properties)->WnodeBufferSize = sizeof(**properties);
    error = ExAdvapiQueryTraceW(0, loggerName, *properties);
    if (error != EXTR_ERROR_SUCCESS) {
        Release(*properties);
        *properties = NULL;
    }
    return error;
}

/* The buffers a file has while its session still writes it. */
static ULONG BuffersWrittenSoFar(HANDLE file, const EXTR_LOGFILE_HEADER *header)
{
    ULONG buffers = 0;
    if (header->LogFileMode & EXTR_MODE_FILE_PREALLOCATE) {     /* the file has its full size from the start */
        SESSION_PROPERTIES *properties;
        if (header->LoggerName != NULL && QuerySession(header->LoggerName, &properties) == EXTR_ERROR_SUCCESS) {
            buffers = properties->BuffersWritten;
            Release(properties);
        }
    } else {
        buffers = BuffersOfFile(file, header->BufferSize);
    }
    return buffers != 0 ? buffers : header->BuffersWritten;
}

/* TRACE_LOGFILE_HEADER as a 32-bit or a 64-bit system wrote it: the two name
   pointers in its middle have the size it names. Windows 2000's reader does
   not look at that size, so any other value counts as its own, four. */
#define LOGFILE_HEADER_BYTES_BEFORE_NAMES   0x38u
#define LOGFILE_HEADER_BYTES_BEHIND_NAMES   0xD0u
static BOOL TakeFileHeader(const EXTR_EVENT *event, EXTR_LOGFILE_HEADER *header, const WCHAR **names, ULONG *nameBytes)
{
    const BYTE *data = event->MofData;
    ULONG pointerSize, behindNames;
    if (data == NULL || event->MofLength < sizeof(*header)) return FALSE;
    pointerSize = ((const EXTR_LOGFILE_HEADER *)data)->Instance.Counts.PointerSize == 8 ? 8 : 4;
    behindNames = LOGFILE_HEADER_BYTES_BEFORE_NAMES + 2 * pointerSize;
    if (event->MofLength < behindNames + LOGFILE_HEADER_BYTES_BEHIND_NAMES) return FALSE;
    ExtrCopy(header, data, LOGFILE_HEADER_BYTES_BEFORE_NAMES);
    header->LoggerName = NULL;
    header->LogFileName = NULL;
    ExtrCopy(header->TimeZone, data + behindNames, LOGFILE_HEADER_BYTES_BEHIND_NAMES);
    *names = (const WCHAR *)(data + behindNames + LOGFILE_HEADER_BYTES_BEHIND_NAMES);
    *nameBytes = event->MofLength - behindNames - LOGFILE_HEADER_BYTES_BEHIND_NAMES;
    return TRUE;
}

/* The session's name and the file's, one behind the other, kept with the
   trace: those the caller's structure points at from OpenTrace on, and those
   of ProcessTrace's own reading. */
static BOOL KeepNames(WCHAR **kept, const WCHAR *names, ULONG nameBytes, EXTR_LOGFILE_HEADER *header)
{
    WCHAR *text = (WCHAR *)Allocate(nameBytes + 2 * sizeof(WCHAR));     /* always two ends */
    if (text == NULL) return FALSE;
    ExtrCopy(text, names, nameBytes);
    Release(*kept);
    *kept = text;
    header->LoggerName = text;
    header->LogFileName = text + TextLength(text) + 1;
    if ((BYTE *)header->LogFileName > (BYTE *)text + nameBytes) header->LogFileName = text + TextLength(text);
    return TRUE;
}

static BOOL SameText(const WCHAR *first, const WCHAR *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* The beginning of the file's first buffer, enough for the header event with
   its names. */
static EXTR_BUFFER_HEADER *ReadFirstBuffer(HANDLE file)
{
    EXTR_BUFFER_HEADER *buffer = (EXTR_BUFFER_HEADER *)Allocate(FIRST_READ_BYTES);
    ULONG read;
    if (buffer == NULL) return NULL;
    if (!ReadAt(file, 0, buffer, FIRST_READ_BYTES, &read)) read = 0;
    if (buffer->BufferSize > read) buffer->BufferSize = read;       /* events end where the bytes do */
    return buffer;
}

static ULONG TakeFileDescription(EXTR_LOGFILE *logfile, WCHAR **keptNames, EXTR_BUFFER_HEADER *firstBuffer,
                                 EXTR_EVENT *headerEvent)
{
    static const WCHAR kKernelLoggerName[] = { 'N','T',' ','K','e','r','n','e','l',' ','L','o','g','g','e','r', 0 };
    EXTR_LOGFILE_HEADER *header = &logfile->LogfileHeader;
    EXTR_EVENT_KIND kind;
    ULONG eventSize, nameBytes;
    const WCHAR *names;

    kind = ExtrFindEvent(firstBuffer, sizeof(EXTR_BUFFER_HEADER), &eventSize);
    if (kind == ExtrNoEvent || kind == ExtrWnodeEvent ||
        ExtrParseEvent(NULL, firstBuffer, sizeof(EXTR_BUFFER_HEADER), kind, headerEvent) != EXTR_ERROR_SUCCESS ||
        !TakeFileHeader(headerEvent, header, &names, &nameBytes)) return EXTR_ERROR_FILE_CORRUPT;
    if (header->BufferSize < SMALLEST_BUFFER_BYTES || header->BufferSize % SMALLEST_BUFFER_BYTES != 0 ||
        header->BufferSize > LARGEST_BUFFER_BYTES) return EXTR_ERROR_FILE_CORRUPT;
    if (!KeepNames(keptNames, names, nameBytes, header)) return EXTR_ERROR_OUTOFMEMORY;
    logfile->IsKernelTrace = SameText(header->LoggerName, kKernelLoggerName);
    logfile->LogFileMode = header->LogFileMode & ~EXTR_MODE_REAL_TIME;
    return EXTR_ERROR_SUCCESS;
}

/* The clock of the file's events, and the time of its first one. */
static void SetFileClock(EXTR_TRACE *trace, ULONG conversionFlags, ULONGLONG firstTimeStamp)
{
    const EXTR_LOGFILE_HEADER *header = &trace->Logfile.LogfileHeader;
    EXTR_CLOCK *clock = &trace->Clock;
    trace->ConversionFlags = conversionFlags;
    /* A caller that asks for the system time gets the stamps as they are. */
    clock->Type = conversionFlags == EXTR_CLOCK_SYSTEM_TIME ? EXTR_CLOCK_RAW : header->ReservedFlags;
    clock->CpuSpeedInMHz = header->Instance.Counts.CpuSpeedInMHz;
    clock->CounterFrequency = header->PerfFreq;
    clock->StartTime = header->StartTime;
    if (clock->Type == EXTR_CLOCK_PERFORMANCE_COUNTER || clock->Type == EXTR_CLOCK_CPU_CYCLES) {
        clock->StartCounter = firstTimeStamp;
        trace->Logfile.CurrentTime = clock->StartTime;
    } else {
        trace->Logfile.CurrentTime = firstTimeStamp;
    }
}

ULONG ExtrReadFileHeader(EXTR_TRACE *trace, EXTR_LOGFILE *logfile, BOOL keepOpen)
{
    ULONG conversionFlags = trace->Logfile.LogfileHeader.ReservedFlags;     /* the caller's, before the file's */
    EXTR_BUFFER_HEADER *firstBuffer;
    EXTR_EVENT headerEvent;
    ULONG error;
    HANDLE file = CreateFileW(trace->Logfile.LogFileName, TC_GENERIC_READ, TC_FILE_SHARE_READ_WRITE, NULL,
                              TC_OPEN_EXISTING, TC_FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == TC_INVALID_HANDLE) return EXTR_ERROR_BAD_PATHNAME;
    firstBuffer = ReadFirstBuffer(file);
    error = firstBuffer == NULL ? EXTR_ERROR_OUTOFMEMORY
            : TakeFileDescription(logfile, keepOpen ? &trace->ProcessedNames : &trace->OpenedNames, firstBuffer, &headerEvent);
    if (error == EXTR_ERROR_SUCCESS && keepOpen) {
        EXTR_LOGFILE_HEADER *header = &trace->Logfile.LogfileHeader;
        ULONG buffersInFile = BuffersOfFile(file, header->BufferSize);
        if (header->EndTime == 0) header->BuffersWritten = BuffersWrittenSoFar(file, header);
        trace->BufferSize = header->BufferSize;
        trace->BufferCount = header->BuffersWritten < buffersInFile ? header->BuffersWritten : buffersInFile;
        trace->FirstDataBuffer = 0;
        SetFileClock(trace, conversionFlags, headerEvent.Header.TimeStamp);
        trace->File = file;
        file = NULL;
    }
    Release(firstBuffer);
    if (file != NULL) CloseHandle(file);
    return error;
}

/*----------------------------------------------------------------------------
 * The GUID maps of a file: events of EventTraceGuid, type 10.
 *----------------------------------------------------------------------------*/
typedef struct _GUID_MAP_DATA { ULONGLONG RegistrationHandle; EXTR_GUID Guid; } GUID_MAP_DATA;

/* The maps of one buffer. In the file's first one the other events -- the
   header -- are delivered; elsewhere the first other event tells that the
   maps are over (FALSE). */
static BOOL TakeGuidMaps(EXTR_TRACE *trace, EXTR_BUFFER_HEADER *buffer, BOOL isFirstBuffer)
{
    ULONG offset = sizeof(EXTR_BUFFER_HEADER), eventSize;
    EXTR_EVENT_KIND kind;
    EXTR_EVENT event;
    for (; (kind = ExtrFindEvent(buffer, offset, &eventSize)) != ExtrNoEvent && kind != ExtrWnodeEvent; offset += eventSize) {
        BOOL isMap;
        /* Without the trace, and so with the map itself as the event's data
           whatever the caller wants of its events. */
        if (ExtrParseEvent(NULL, buffer, offset, kind, &event) != EXTR_ERROR_SUCCESS) break;
        isMap = event.Header.Type == EXTR_EVENT_TYPE_GUIDMAP && ExtrSameGuid(&event.Header.Guid, &kExtrEventTraceGuid);
        if (isMap && event.MofLength >= sizeof(GUID_MAP_DATA))
            ExtrRememberGuidMap(trace, ((const GUID_MAP_DATA *)event.MofData)->RegistrationHandle,
                                &((const GUID_MAP_DATA *)event.MofData)->Guid);
        if (!isMap && !isFirstBuffer) return FALSE;
        if (isFirstBuffer && (!isMap || (trace->ConversionFlags & EXTR_GET_RAW_EVENT)) &&
            ExtrParseEvent(trace, buffer, offset, kind, &event) == EXTR_ERROR_SUCCESS) DeliverEvent(trace, &event);
    }
    return TRUE;
}

/* The maps behind the data, then those behind the header; the data begins
   where these end. */
static ULONG ReadGuidMaps(EXTR_TRACE *trace)
{
    const EXTR_LOGFILE_HEADER *header = &trace->Logfile.LogfileHeader;
    EXTR_BUFFER_HEADER *buffer = (EXTR_BUFFER_HEADER *)Allocate(trace->BufferSize);
    ULONG number = header->BuffersWritten, largestNumber;
    if (buffer == NULL) return EXTR_ERROR_OUTOFMEMORY;
    if ((header->LogFileMode & EXTR_MODE_FILE_CIRCULAR) && header->MaximumFileSize != 0) {
        largestNumber = header->MaximumFileSize * 1024 / (trace->BufferSize >> 10);
        if (number > largestNumber) number = largestNumber;
    }
    for (; ReadFileBuffer(trace, number, buffer) && TakeGuidMaps(trace, buffer, FALSE); number++) ;
    for (number = 0; ReadFileBuffer(trace, number, buffer) && TakeGuidMaps(trace, buffer, number == 0); number++) ;
    trace->FirstDataBuffer = number;
    Release(buffer);
    return EXTR_ERROR_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The buffers of a file in the order of their next events.
 *----------------------------------------------------------------------------*/

/* Buffer `number` in memory. *wasRead tells that it was not there: whatever
   pointed into its former place is stale. */
static EXTR_BUFFER_HEADER *BufferInMemory(EXTR_TRACE *trace, ULONG number, BOOL *wasRead)
{
    ULONG part = number % EXTR_BUFFERS_IN_MEMORY;
    EXTR_BUFFER_HEADER *buffer = (EXTR_BUFFER_HEADER *)(trace->BufferMemory + (SIZE_T)part * trace->BufferSize);
    *wasRead = trace->BufferInMemory[part] != number;
    if (*wasRead) {
        trace->BufferInMemory[part] = NO_BUFFER;
        if (!ReadFileBuffer(trace, number, buffer)) return NULL;
        trace->BufferInMemory[part] = number;
    }
    return buffer;
}

/* In the order of the time stamps; of two events at the same time the one of
   the earlier buffer comes first. */
static void InsertByTime(EXTR_TRACE *trace, EXTR_FILE_BUFFER *entry)
{
    EXTR_FILE_BUFFER **link = &trace->NextInTime;
    ULONGLONG time = entry->Event.Header.TimeStamp;
    while (*link != NULL && ((*link)->Event.Header.TimeStamp < time ||
                             ((*link)->Event.Header.TimeStamp == time && (*link)->Number < entry->Number)))
        link = &(*link)->Next;
    entry->Next = *link;
    *link = entry;
}

/* The event at an offset of the entry's buffer becomes its next one; FALSE
   when there is none. */
static BOOL TakeEvent(EXTR_TRACE *trace, EXTR_FILE_BUFFER *entry, EXTR_BUFFER_HEADER *buffer, ULONG offset)
{
    entry->EventKind = ExtrFindEvent(buffer, offset, &entry->EventSize);
    if (entry->EventKind == ExtrNoEvent) return FALSE;
    entry->EventOffset = offset;
    return ExtrParseEvent(trace, buffer, offset, entry->EventKind, &entry->Event) == EXTR_ERROR_SUCCESS;
}

static ULONG PrepareFileBuffers(EXTR_TRACE *trace)
{
    ULONG number, count, index;
    BOOL wasRead;
    if (trace->BufferCount <= trace->FirstDataBuffer) { trace->IsAtEnd = TRUE; return EXTR_ERROR_SUCCESS; }
    count = trace->BufferCount - trace->FirstDataBuffer;
    if (count > 0x7FFFFFFFu / sizeof(EXTR_FILE_BUFFER)) return EXTR_ERROR_OUTOFMEMORY;
    trace->Buffers = (EXTR_FILE_BUFFER *)Allocate((SIZE_T)count * sizeof(EXTR_FILE_BUFFER));
    trace->BufferMemory = (BYTE *)Allocate((SIZE_T)EXTR_BUFFERS_IN_MEMORY * trace->BufferSize);
    if (trace->Buffers == NULL || trace->BufferMemory == NULL) return EXTR_ERROR_OUTOFMEMORY;
    for (index = 0; index < EXTR_BUFFERS_IN_MEMORY; index++) trace->BufferInMemory[index] = NO_BUFFER;
    for (number = trace->FirstDataBuffer; number < trace->BufferCount; number++) {
        EXTR_FILE_BUFFER *entry = &trace->Buffers[number - trace->FirstDataBuffer];
        EXTR_BUFFER_HEADER *buffer = BufferInMemory(trace, number, &wasRead);
        if (buffer == NULL) break;                              /* the file ends earlier than it says */
        entry->Number = number;
        if (TakeEvent(trace, entry, buffer, sizeof(EXTR_BUFFER_HEADER)) && entry->EventKind != ExtrWnodeEvent)
            InsertByTime(trace, entry);
    }
    trace->IsAtEnd = trace->NextInTime == NULL;
    if (!trace->IsAtEnd) trace->Logfile.CurrentTime = trace->NextInTime->Event.Header.TimeStamp;
    return EXTR_ERROR_SUCCESS;
}

/* The earliest event of the file: delivered if it is wanted, and the next one
   of its buffer put in its place. */
static ULONG AdvanceInFile(EXTR_TRACE *trace, BOOL deliver)
{
    EXTR_FILE_BUFFER *entry = trace->NextInTime;
    EXTR_BUFFER_HEADER *buffer;
    ULONG error = EXTR_ERROR_SUCCESS;
    BOOL wasRead;

    trace->NextInTime = entry->Next;
    buffer = BufferInMemory(trace, entry->Number, &wasRead);
    if (buffer != NULL && (!wasRead || TakeEvent(trace, entry, buffer, entry->EventOffset))) {
        if (deliver) DeliverEvent(trace, &entry->Event);
        if (TakeEvent(trace, entry, buffer, entry->EventOffset + entry->EventSize)) InsertByTime(trace, entry);
        else error = BufferIsDone(trace, buffer);
    }
    if (trace->NextInTime == NULL) trace->IsAtEnd = TRUE;
    else trace->Logfile.CurrentTime = trace->NextInTime->Event.Header.TimeStamp;
    return error;
}

/*============================================================================
 * Live sessions.
 *============================================================================*/
#define LIVE_BUFFERS                    1024u       /* that can wait; a power of two     */

struct _EXTR_LIVE_SESSION {
    EXTR_GUID  LoggerGuid;                  /* the session's buffers carry it            */
    HANDLE     BufferArrived;               /* an event, reset by the wait               */
    ULONG      Arrived;                     /* buffers put into Waiting so far           */
    ULONG      Taken;                       /* and taken out                             */
    ULONG      Lost;                        /* for want of room                          */
    BOOL       MapsWereAsked;               /* of the WMI service ...                    */
    ULONG      MapsAskedAt;                 /* ... at this time (GetTickCount)           */
    EXTR_BUFFER_HEADER *Waiting[LIVE_BUFFERS];
    EXTR_BUFFER_HEADER *Current;            /* the buffer being delivered                */
    ULONG      EventOffset;
    ULONG      EventSize;
    EXTR_EVENT Event;                       /* its next event                            */
};

/* A session's full buffer, on one of advapi32's notification threads: a copy
   for each trace that reads this session. */
static ULONG WINAPI LiveBufferArrived(EXTR_BUFFER_HEADER *wnode, ULONG_PTR context)
{
    ULONGLONG lastHandle = 0;
    (void)context;
    for (;;) {
        EXTR_BUFFER_HEADER *copy = (EXTR_BUFFER_HEADER *)Allocate(wnode->BufferSize);
        EXTR_TRACE *trace;
        BOOL taken = FALSE;
        if (copy != NULL) ExtrCopy(copy, wnode, wnode->BufferSize);
        ExSpinLockAcquire(&g_traceLock);
        for (trace = g_openedTraces; trace != NULL; trace = trace->Next)
            if (trace->Handle > lastHandle && trace->Live != NULL && ExtrSameGuid(&trace->Live->LoggerGuid, &wnode->Guid)) break;
        if (trace != NULL) {
            EXTR_LIVE_SESSION *live = trace->Live;
            lastHandle = trace->Handle;
            if (copy != NULL && live->Arrived - live->Taken < LIVE_BUFFERS) {
                live->Waiting[live->Arrived++ % LIVE_BUFFERS] = copy;
                taken = TRUE;
            } else {
                live->Lost++;
            }
            SetEvent(live->BufferArrived);
        }
        ExSpinLockRelease(&g_traceLock);
        if (!taken) Release(copy);
        if (trace == NULL) return EXTR_ERROR_SUCCESS;
    }
}

/* How many of this process's traces read the session with the GUID. */
static ULONG LiveReaders(const EXTR_GUID *loggerGuid)
{
    const EXTR_TRACE *trace;
    ULONG readers = 0;
    ExSpinLockAcquire(&g_traceLock);
    for (trace = g_openedTraces; trace != NULL; trace = trace->Next)
        if (trace->Live != NULL && ExtrSameGuid(&trace->Live->LoggerGuid, loggerGuid)) readers++;
    ExSpinLockRelease(&g_traceLock);
    return readers;
}

/* ProcessTrace has the session's properties in the trace's Logfile already. */
static ULONG ConnectToSession(EXTR_TRACE *trace)
{
    EXTR_LIVE_SESSION *live = (EXTR_LIVE_SESSION *)Allocate(sizeof(*live));
    ULONG error = EXTR_ERROR_SUCCESS;
    if (live == NULL) return EXTR_ERROR_OUTOFMEMORY;
    live->LoggerGuid = trace->Logfile.LogfileHeader.Instance.LogInstanceGuid;
    live->BufferArrived = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (live->BufferArrived == NULL) { Release(live); return EXTR_ERROR_OUTOFMEMORY; }

    /* The stamps of the performance counter count from this moment. */
    trace->ConversionFlags = 0;
    trace->Clock.Type = trace->Logfile.LogfileHeader.ReservedFlags == EXTR_CLOCK_SYSTEM_TIME ? EXTR_CLOCK_RAW
                                                                          : trace->Logfile.LogfileHeader.ReservedFlags;
    trace->Clock.CpuSpeedInMHz = 0;
    QueryPerformanceCounter((LONGLONG *)&trace->Clock.StartCounter);
    QueryPerformanceFrequency((LONGLONG *)&trace->Clock.CounterFrequency);
    GetSystemTimeAsFileTime(&trace->Clock.StartTime);

    trace->IsAtEnd = TRUE;                              /* until the first buffer is here */
    ExSpinLockAcquire(&g_registrationLock);
    ExSpinLockAcquire(&g_traceLock);
    trace->Live = live;
    ExSpinLockRelease(&g_traceLock);
    if (LiveReaders(&live->LoggerGuid) == 1)
        error = WmiNotificationRegistrationW(&live->LoggerGuid, TRUE, LiveBufferArrived, 0, TC_NOTIFICATION_CALLBACK_DIRECT);
    ExSpinLockRelease(&g_registrationLock);
    return error;
}

static void DisconnectFromSession(EXTR_TRACE *trace)
{
    EXTR_LIVE_SESSION *live = trace->Live;
    if (live == NULL) return;
    ExSpinLockAcquire(&g_registrationLock);
    if (LiveReaders(&live->LoggerGuid) == 1)
        WmiNotificationRegistrationW(&live->LoggerGuid, FALSE, LiveBufferArrived, 0, TC_NOTIFICATION_CALLBACK_DIRECT);
    ExSpinLockAcquire(&g_traceLock);                    /* no callback sees it from here on */
    trace->Live = NULL;
    ExSpinLockRelease(&g_traceLock);
    ExSpinLockRelease(&g_registrationLock);
    for (; live->Taken != live->Arrived; live->Taken++) Release(live->Waiting[live->Taken % LIVE_BUFFERS]);
    Release(live->Current);
    CloseHandle(live->BufferArrived);
    Release(live);
}

static BOOL TakeLiveEvent(EXTR_TRACE *trace, ULONG offset)
{
    EXTR_LIVE_SESSION *live = trace->Live;
    EXTR_EVENT_KIND kind = ExtrFindEvent(live->Current, offset, &live->EventSize);
    if (kind == ExtrNoEvent || ExtrParseEvent(trace, live->Current, offset, kind, &live->Event) != EXTR_ERROR_SUCCESS)
        return FALSE;
    live->EventOffset = offset;
    trace->IsAtEnd = FALSE;
    trace->Logfile.CurrentTime = live->Event.Header.TimeStamp;
    return TRUE;
}

/* The next event of the session, if one has arrived. */
static ULONG AdvanceInSession(EXTR_TRACE *trace)
{
    EXTR_LIVE_SESSION *live = trace->Live;
    if (live->Current != NULL && TakeLiveEvent(trace, live->EventOffset + live->EventSize)) return EXTR_ERROR_SUCCESS;
    trace->IsAtEnd = TRUE;
    for (;;) {
        if (live->Current != NULL) {
            ULONG error;
            trace->Logfile.LogfileHeader.BuffersLost = live->Lost;
            error = BufferIsDone(trace, live->Current);
            Release(live->Current);
            live->Current = NULL;
            if (error != EXTR_ERROR_SUCCESS) return error;
        }
        ExSpinLockAcquire(&g_traceLock);
        if (live->Taken != live->Arrived) live->Current = live->Waiting[live->Taken++ % LIVE_BUFFERS];
        ExSpinLockRelease(&g_traceLock);
        if (live->Current == NULL) return EXTR_ERROR_SUCCESS;
        if (TakeLiveEvent(trace, sizeof(EXTR_BUFFER_HEADER))) return EXTR_ERROR_SUCCESS;
    }
}

const EXTR_GUID *ExtrGuidOfHandle(EXTR_TRACE *trace, ULONGLONG registrationHandle)
{
    const EXTR_GUID *guid = FindGuidMap(trace, registrationHandle);
    EXTR_SERVICE_GUID_MAP *entries;
    ULONG count, index, now;
    if (guid != NULL || trace->Live == NULL) return guid;
    /* A live session's maps are Windows 2000's WMI service's: asked again when
       a handle is new, but not for every event of a provider that is gone. */
    now = GetTickCount();
    if (trace->Live->MapsWereAsked && now - trace->Live->MapsAskedAt < MAP_REFRESH_INTERVAL_MS) return NULL;
    trace->Live->MapsWereAsked = TRUE;
    trace->Live->MapsAskedAt = now;
    if (ExtrQueryServiceGuidMaps(&entries, &count) != EXTR_ERROR_SUCCESS) return NULL;
    ForgetGuidMaps(trace);
    for (index = 0; index < count; index++)
        ExtrRememberGuidMap(trace, entries[index].RegistrationHandle, &entries[index].Guid);
    HeapFree(GetProcessHeap(), 0, entries);
    return FindGuidMap(trace, registrationHandle);
}

/* Whether one of the sessions still runs with live delivery. */
static BOOL AnySessionRuns(EXTR_TRACE *const *traces, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++) {
        SESSION_PROPERTIES *properties;
        BOOL runs;
        if (QuerySession(traces[index]->Logfile.LoggerName, &properties) != EXTR_ERROR_SUCCESS) continue;
        runs = (properties->LogFileMode & EXTR_MODE_REAL_TIME) != 0;
        Release(properties);
        if (runs) return TRUE;
    }
    return FALSE;
}

/*============================================================================
 * ProcessTrace.
 *============================================================================*/
typedef struct _TIME_WINDOW { ULONGLONG Start, End; } TIME_WINDOW;    /* 0: open */

static BOOL IsWanted(const TIME_WINDOW *window, ULONGLONG time)
{
    return (window->Start == 0 || (LONGLONG)time >= (LONGLONG)window->Start) &&
           (window->End == 0 || (LONGLONG)time <= (LONGLONG)window->End);
}

/* The trace with the earliest event; NULL when none has one. */
static EXTR_TRACE *EarliestTrace(EXTR_TRACE *const *traces, ULONG count)
{
    EXTR_TRACE *earliest = NULL;
    ULONG index;
    for (index = 0; index < count; index++)
        if (!traces[index]->IsAtEnd && (earliest == NULL || (LONGLONG)traces[index]->Logfile.CurrentTime <
                                                            (LONGLONG)earliest->Logfile.CurrentTime))
            earliest = traces[index];
    return earliest;
}

static ULONG ProcessFiles(EXTR_TRACE *const *traces, ULONG count, const TIME_WINDOW *window)
{
    EXTR_TRACE *trace;
    ULONG index, error = EXTR_ERROR_SUCCESS;
    for (index = 0; index < count && error == EXTR_ERROR_SUCCESS; index++)
        error = ExtrReadFileHeader(traces[index], &traces[index]->Logfile, TRUE);
    for (index = 0; index < count && error == EXTR_ERROR_SUCCESS; index++)
        if (!traces[index]->Logfile.IsKernelTrace) error = ReadGuidMaps(traces[index]);
    for (index = 0; index < count && error == EXTR_ERROR_SUCCESS; index++) error = PrepareFileBuffers(traces[index]);
    if (error != EXTR_ERROR_SUCCESS) return error;
    while ((trace = EarliestTrace(traces, count)) != NULL) {
        error = AdvanceInFile(trace, IsWanted(window, trace->Logfile.CurrentTime));
        if (error == EXTR_ERROR_CANCELLED) break;
    }
    return error;
}

static ULONG ProcessSessions(EXTR_TRACE *const *traces, ULONG count, const TIME_WINDOW *window)
{
    HANDLE arrivals[TRACES_AT_ONCE];
    ULONG index, error;
    for (index = 0; index < count; index++) {
        error = ConnectToSession(traces[index]);
        if (error != EXTR_ERROR_SUCCESS) return error;
        arrivals[index] = traces[index]->Live->BufferArrived;
    }
    for (;;) {
        EXTR_TRACE *trace;
        for (index = 0; index < count; index++)
            if (traces[index]->IsAtEnd && AdvanceInSession(traces[index]) == EXTR_ERROR_CANCELLED) return EXTR_ERROR_CANCELLED;
        trace = EarliestTrace(traces, count);
        if (trace != NULL) {
            if (IsWanted(window, trace->Logfile.CurrentTime)) DeliverEvent(trace, &trace->Live->Event);
            if (AdvanceInSession(trace) == EXTR_ERROR_CANCELLED) return EXTR_ERROR_CANCELLED;
            continue;
        }
        switch (WaitForMultipleObjects(count, arrivals, FALSE, WAIT_FOR_BUFFERS_MS)) {
        case TC_WAIT_FAILED:
            return GetLastError();
        case TC_WAIT_TIMEOUT:
            if (!AnySessionRuns(traces, count)) return EXTR_ERROR_SUCCESS;
            break;
        default:
            break;
        }
    }
}

/* What ProcessTrace left in a trace; it can be processed again. */
static void CleanTrace(EXTR_TRACE *trace)
{
    DisconnectFromSession(trace);
    if (trace->File != NULL) CloseHandle(trace->File);
    Release(trace->Buffers);
    Release(trace->BufferMemory);
    ForgetGuidMaps(trace);
    trace->File = NULL;
    trace->Buffers = NULL;
    trace->BufferMemory = NULL;
    trace->NextInTime = NULL;
    trace->IsAtEnd = FALSE;
}

/* A live session's properties into its trace, as LogfileHeader has them. */
static ULONG DescribeSession(EXTR_TRACE *trace)
{
    static const EXTR_GUID kSystemTraceControlGuid =
        { 0x9E814AAD, 0x3204, 0x11D2, { 0x9A, 0x82, 0x00, 0x60, 0x08, 0xA8, 0x69, 0x39 } };
    EXTR_LOGFILE *logfile = &trace->Logfile;
    SESSION_PROPERTIES *properties;
    ULONG error;
    if (logfile->LoggerName == NULL) return EXTR_ERROR_INVALID_NAME;
    error = QuerySession(logfile->LoggerName, &properties);
    if (error != EXTR_ERROR_SUCCESS) return error;
    if ((properties->LogFileMode & EXTR_MODE_REAL_TIME) == 0) {
        error = EXTR_ERROR_WMI_INSTANCE_NOT_FOUND;
    } else {
        logfile->IsKernelTrace = ExtrSameGuid(&properties->Guid, &kSystemTraceControlGuid);
        logfile->LogfileHeader.Instance.LogInstanceGuid = properties->Guid;
        logfile->LogfileHeader.ReservedFlags = properties->ClockType;
        logfile->BufferSize = properties->BufferSizeInKilobytes << 10;
    }
    Release(properties);
    return error;
}

/* All of them files, or all of them live sessions. */
static ULONG DescribeTraces(EXTR_TRACE *const *traces, ULONG count, BOOL *areLive)
{
    ULONG index, error = EXTR_ERROR_SUCCESS, liveCount = 0;
    for (index = 0; index < count && error == EXTR_ERROR_SUCCESS; index++) {
        const EXTR_LOGFILE *logfile = &traces[index]->Logfile;
        if (logfile->LogFileMode & EXTR_MODE_REAL_TIME) {
            liveCount++;
            error = DescribeSession(traces[index]);
        } else if (logfile->LogFileName == NULL || logfile->LogFileName[0] == 0) {
            error = EXTR_ERROR_BAD_PATHNAME;
        }
        if (error == EXTR_ERROR_SUCCESS && liveCount != 0 && liveCount != index + 1) error = EXTR_ERROR_INVALID_PARAMETER;
    }
    *areLive = liveCount != 0;
    return error;
}

typedef struct _PROCESS_ARGUMENTS {
    const ULONGLONG *HandleArray;
    ULONG            HandleCount;
    const ULONGLONG *StartTime, *EndTime;
    ULONGLONG        Handles[TRACES_AT_ONCE];
    TIME_WINDOW      Window;
} PROCESS_ARGUMENTS;

static void __cdecl ReadArguments(void *argument)
{
    PROCESS_ARGUMENTS *arguments = (PROCESS_ARGUMENTS *)argument;
    ULONG index;
    for (index = 0; index < arguments->HandleCount; index++) arguments->Handles[index] = arguments->HandleArray[index];
    if (arguments->StartTime != NULL) arguments->Window.Start = *arguments->StartTime;
    if (arguments->EndTime != NULL) arguments->Window.End = *arguments->EndTime;
}

static ULONG ProcessTraces(ULONGLONG *HandleArray, ULONG HandleCount, ULONGLONG *StartTime, ULONGLONG *EndTime)
{
    PROCESS_ARGUMENTS arguments;
    EXTR_TRACE *traces[TRACES_AT_ONCE];
    ULONG error = EXTR_ERROR_SUCCESS, index, taken, exceptionCode;
    BOOL areLive = FALSE;

    if (HandleCount == 0 || HandleCount > TRACES_AT_ONCE) return EXTR_ERROR_BAD_LENGTH;
    if (HandleArray == NULL) return EXTR_ERROR_INVALID_PARAMETER;
    arguments.HandleArray = HandleArray;
    arguments.HandleCount = HandleCount;
    arguments.StartTime = StartTime;
    arguments.EndTime = EndTime;
    arguments.Window.Start = arguments.Window.End = 0;
    exceptionCode = ExCoreGuardedCall(ReadArguments, &arguments);
    if (exceptionCode != 0) return ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    if (arguments.Window.End != 0 && (LONGLONG)arguments.Window.Start > (LONGLONG)arguments.Window.End)
        return EXTR_ERROR_INVALID_TIME;

    for (taken = 0; taken < HandleCount; taken++) {
        traces[taken] = arguments.Handles[taken] == INVALID_PROCESSTRACE_HANDLE ? NULL : TakeTrace(arguments.Handles[taken]);
        if (traces[taken] == NULL) { error = EXTR_ERROR_INVALID_HANDLE; break; }
    }
    if (error == EXTR_ERROR_SUCCESS) error = DescribeTraces(traces, HandleCount, &areLive);
    if (error == EXTR_ERROR_SUCCESS)
        error = areLive ? ProcessSessions(traces, HandleCount, &arguments.Window)
                        : ProcessFiles(traces, HandleCount, &arguments.Window);
    for (index = 0; index < taken; index++) {
        CleanTrace(traces[index]);
        GiveTraceBack(traces[index]);
    }
    return error;
}

ULONG WINAPI ExAdvapiProcessTrace(ULONGLONG *HandleArray, ULONG HandleCount, ULONGLONG *StartTime, ULONGLONG *EndTime)
{
    ULONG error = ProcessTraces(HandleArray, HandleCount, StartTime, EndTime);
    SetLastError(error);
    return error;
}

/*============================================================================
 * OpenTrace, CloseTrace.
 *============================================================================*/
typedef struct _OPEN_CALL { EXTR_LOGFILE *Logfile; BOOL Unicode; EXTR_TRACE *Trace; ULONG Error; } OPEN_CALL;

/* The description is copied; of a file the header is read as well, into the
   caller's structure, so that a wrong file is refused here. */
static void __cdecl OpenDescribedTrace(void *argument)
{
    OPEN_CALL *call = (OPEN_CALL *)argument;
    call->Error = ExtrOpenDescription(call->Logfile, call->Unicode, &call->Trace);
    if (call->Error != EXTR_ERROR_SUCCESS || (call->Logfile->LogFileMode & EXTR_MODE_REAL_TIME)) return;
    if (call->Trace->Logfile.LogFileName == NULL) call->Error = EXTR_ERROR_BAD_PATHNAME;
    else call->Error = ExtrReadFileHeader(call->Trace, call->Logfile, FALSE);
}

static ULONGLONG OpenTrace(EXTR_LOGFILE *logfile, BOOL unicode)
{
    OPEN_CALL call;
    ULONG exceptionCode;
    call.Logfile = logfile;
    call.Unicode = unicode;
    call.Trace = NULL;
    call.Error = EXTR_ERROR_INVALID_PARAMETER;
    if (logfile != NULL) {
        exceptionCode = ExCoreGuardedCall(OpenDescribedTrace, &call);
        if (exceptionCode != 0) call.Error = ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    }
    if (call.Error != EXTR_ERROR_SUCCESS && call.Trace != NULL) ExtrCloseHandle(call.Trace->Handle);
    SetLastError(call.Error);
    return call.Error == EXTR_ERROR_SUCCESS ? call.Trace->Handle : INVALID_PROCESSTRACE_HANDLE;
}

ULONGLONG WINAPI ExAdvapiOpenTraceW(EXTR_LOGFILE *Logfile) { return OpenTrace(Logfile, TRUE); }
ULONGLONG WINAPI ExAdvapiOpenTraceA(EXTR_LOGFILE *Logfile) { return OpenTrace(Logfile, FALSE); }

ULONG WINAPI ExAdvapiCloseTrace(ULONGLONG TraceHandle)
{
    if (TraceHandle == 0 || TraceHandle == INVALID_PROCESSTRACE_HANDLE) return EXTR_ERROR_INVALID_HANDLE;
    return ExtrCloseHandle(TraceHandle);
}

/*============================================================================
 * SetTraceCallback, RemoveTraceCallback: a callback for the events of one
 * GUID, whatever trace of the process they come from.
 *============================================================================*/
typedef struct _GUID_READ { const EXTR_GUID *Source; EXTR_GUID Guid; } GUID_READ;
static void __cdecl ReadGuid(void *argument) { ((GUID_READ *)argument)->Guid = *((GUID_READ *)argument)->Source; }

/* With the lock held. */
static GUID_CALLBACK **FindGuidCallback(const EXTR_GUID *guid)
{
    GUID_CALLBACK **link;
    for (link = &g_guidCallbacks; *link != NULL; link = &(*link)->Next)
        if (ExtrSameGuid(&(*link)->Guid, guid)) break;
    return link;
}

static ULONG SetCallback(const EXTR_GUID *guidOfCaller, EXTR_EVENT_CALLBACK callback)
{
    GUID_READ read;
    GUID_CALLBACK *entry, **link;
    ULONG exceptionCode;
    if (guidOfCaller == NULL || callback == NULL || (LONG_PTR)callback == -1) return EXTR_ERROR_INVALID_PARAMETER;
    read.Source = guidOfCaller;
    exceptionCode = ExCoreGuardedCall(ReadGuid, &read);
    if (exceptionCode != 0) return ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    entry = (GUID_CALLBACK *)Allocate(sizeof(*entry));
    if (entry == NULL) return EXTR_ERROR_OUTOFMEMORY;
    entry->Guid = read.Guid;
    entry->Callback = callback;
    ExSpinLockAcquire(&g_traceLock);
    link = FindGuidCallback(&read.Guid);
    if (*link == NULL) {
        *link = entry;
        entry = NULL;
        g_guidCallbackWasSet = TRUE;
    } else {
        (*link)->Callback = callback;
    }
    ExSpinLockRelease(&g_traceLock);
    Release(entry);
    return EXTR_ERROR_SUCCESS;
}

ULONG WINAPI ExAdvapiSetTraceCallback(const EXTR_GUID *pGuid, EXTR_EVENT_CALLBACK EventCallback)
{
    ULONG error = SetCallback(pGuid, EventCallback);
    SetLastError(error);
    return error;
}

static ULONG RemoveCallback(const EXTR_GUID *guidOfCaller)
{
    GUID_READ read;
    GUID_CALLBACK *entry, **link;
    ULONG exceptionCode;
    if (guidOfCaller == NULL || !g_guidCallbackWasSet) return EXTR_ERROR_INVALID_PARAMETER;
    read.Source = guidOfCaller;
    exceptionCode = ExCoreGuardedCall(ReadGuid, &read);
    if (exceptionCode != 0) return ExCoreSetLastErrorFromNtStatus((NTSTATUS)exceptionCode);
    ExSpinLockAcquire(&g_traceLock);
    link = FindGuidCallback(&read.Guid);
    entry = *link;
    if (entry != NULL) *link = entry->Next;
    ExSpinLockRelease(&g_traceLock);
    if (entry == NULL) return EXTR_ERROR_WMI_GUID_NOT_FOUND;
    Release(entry);
    return EXTR_ERROR_SUCCESS;
}

ULONG WINAPI ExAdvapiRemoveTraceCallback(const EXTR_GUID *pGuid)
{
    ULONG error = RemoveCallback(pGuid);
    SetLastError(error);
    return error;
}
