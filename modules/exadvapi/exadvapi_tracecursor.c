/*============================================================================
 * exadvapi_tracecursor.c -- Windows XP's reader of event traces on Windows
 *                           2000: a trace file's events one at a time, without
 *                           callbacks. (The whole reader:
 *                           exadvapi_tracereader.h.)
 *
 * WHAT WINDOWS XP HAS (advapi32 5.1.2600.5512)
 * --------------------------------------------
 *   WmiOpenTraceWithCursor(cursor)   opens cursor->Logfile.LogFileName, maps
 *       the file and takes every processor's first event; the caller cleared
 *       the structure before. Only a "relogged" file will do
 *       (EVENT_TRACE_RELOG_MODE: each processor's buffers are in the order of
 *       their time); any other is ERROR_BAD_FORMAT.
 *   WmiGetNextEvent(cursor)          replaces the current processor's event by
 *       its next one and makes the processor with the earliest event the
 *       current one: cursor->Processors[cursor->CurrentProcessor].CurrentEvent.
 *       FALSE when no event is left.
 *   WmiConvertTimestamp(to, from, cursor)   a raw time stamp of the file as
 *       system time.
 *   WmiCloseTraceWithCursor(cursor)  unmaps the file.
 * They are undocumented; Windows XP's performance tools use them.
 *
 * Here WmiCloseTraceWithCursor also closes the file and frees what
 * WmiOpenTraceWithCursor allocated (Windows XP keeps both until the process
 * ends), and a file whose header announces more than it has is read as far as
 * it goes.
 *============================================================================*/
#include "exadvapi_tracereader.h"

__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE file, DWORD *sizeHigh);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE file, LPVOID security, DWORD protection, DWORD sizeHigh,
                                                        DWORD sizeLow, LPCWSTR name);
__declspec(dllimport) LPVOID  WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD offsetHigh, DWORD offsetLow,
                                                   SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI UnmapViewOfFile(LPCVOID base);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);

#define CURSOR_PAGE_READONLY        0x02u
#define CURSOR_FILE_MAP_READ        0x04u
#define CURSOR_PROCESSORS           32u

typedef struct _EXTR_PROCESSOR_CURSOR {
    EXTR_BUFFER_HEADER *Buffer;
    ULONGLONG  BufferOffset;                /* in the file                               */
    ULONG      EventOffset;                 /* behind CurrentEvent, in the buffer        */
    EXTR_EVENT CurrentEvent;
    BOOLEAN    NoMoreEvents;
} EXTR_PROCESSOR_CURSOR;

typedef struct _EXTR_CURSOR {               /* TRACE_LOG_CURSOR                          */
    ULONG  Flags;
    HANDLE FileMapping;
    BYTE  *FileInMemory;
    ULONG  CurrentProcessor;
    EXTR_PROCESSOR_CURSOR Processors[CURSOR_PROCESSORS];
    EXTR_LOGFILE Logfile;                   /* Context: the EXTR_TRACE                   */
} EXTR_CURSOR;

/* The processor's next buffer from its BufferOffset on; FALSE and NoMoreEvents
   when the file has none. */
static BOOL FindBufferOfProcessor(EXTR_CURSOR *cursor, ULONG processor)
{
    const EXTR_TRACE *trace = (const EXTR_TRACE *)cursor->Logfile.Context;
    EXTR_PROCESSOR_CURSOR *position = &cursor->Processors[processor];
    ULONGLONG endOfBuffers = (ULONGLONG)trace->BufferCount * trace->BufferSize;
    for (; position->BufferOffset < endOfBuffers; position->BufferOffset += trace->BufferSize) {
        EXTR_BUFFER_HEADER *buffer = (EXTR_BUFFER_HEADER *)(cursor->FileInMemory + (SIZE_T)position->BufferOffset);
        if (buffer->ProcessorNumber != processor || buffer->BufferSize != trace->BufferSize) continue;
        position->Buffer = buffer;
        position->EventOffset = sizeof(EXTR_BUFFER_HEADER);
        return TRUE;
    }
    position->NoMoreEvents = TRUE;
    return FALSE;
}

/* The processor's next event, from this buffer or a later one. */
static BOOL TakeNextEvent(EXTR_CURSOR *cursor, ULONG processor)
{
    EXTR_TRACE *trace = (EXTR_TRACE *)cursor->Logfile.Context;
    EXTR_PROCESSOR_CURSOR *position = &cursor->Processors[processor];
    while (!position->NoMoreEvents) {
        ULONG eventSize;
        EXTR_EVENT_KIND kind = ExtrFindEvent(position->Buffer, position->EventOffset, &eventSize);
        if (kind != ExtrNoEvent &&
            ExtrParseEvent(trace, position->Buffer, position->EventOffset, kind, &position->CurrentEvent) == EXTR_ERROR_SUCCESS) {
            position->EventOffset += eventSize;
            return TRUE;
        }
        position->BufferOffset += trace->BufferSize;
        FindBufferOfProcessor(cursor, processor);
    }
    return FALSE;
}

/* The processor with the earliest event becomes the current one. */
static BOOL ChooseProcessor(EXTR_CURSOR *cursor)
{
    ULONG processor, processors = cursor->Logfile.LogfileHeader.NumberOfProcessors;
    BOOL found = FALSE;
    for (processor = 0; processor < processors; processor++) {
        const EXTR_PROCESSOR_CURSOR *position = &cursor->Processors[processor];
        if (position->NoMoreEvents) continue;
        if (!found || (LONGLONG)position->CurrentEvent.Header.TimeStamp <
                      (LONGLONG)cursor->Processors[cursor->CurrentProcessor].CurrentEvent.Header.TimeStamp)
            cursor->CurrentProcessor = processor;
        found = TRUE;
    }
    return found;
}

static ULONG MapTraceFile(EXTR_CURSOR *cursor)
{
    EXTR_TRACE *trace = (EXTR_TRACE *)cursor->Logfile.Context;
    ULONG sizeHigh = 0, wholeBuffers = (GetFileSize(trace->File, &sizeHigh) >> 10) / (trace->BufferSize >> 10);
    /* A view cannot have more than the address space; a larger file fails in
       MapViewOfFile. */
    if (sizeHigh == 0 && trace->BufferCount > wholeBuffers) trace->BufferCount = wholeBuffers;
    cursor->FileMapping = CreateFileMappingW(trace->File, NULL, CURSOR_PAGE_READONLY, 0, 0, NULL);
    if (cursor->FileMapping == NULL) return GetLastError();
    cursor->FileInMemory = (BYTE *)MapViewOfFile(cursor->FileMapping, CURSOR_FILE_MAP_READ, 0, 0, 0);
    if (cursor->FileInMemory == NULL) {
        ULONG error = GetLastError();
        CloseHandle(cursor->FileMapping);
        cursor->FileMapping = NULL;
        return error;
    }
    return EXTR_ERROR_SUCCESS;
}

static void CloseCursorTrace(EXTR_CURSOR *cursor)
{
    EXTR_TRACE *trace = (EXTR_TRACE *)cursor->Logfile.Context;
    if (trace == NULL) return;
    if (trace->File != NULL) CloseHandle(trace->File);
    trace->File = NULL;
    ExtrCloseHandle(trace->Handle);
    cursor->Logfile.Context = NULL;
}

static ULONG OpenCursor(EXTR_CURSOR *cursor)
{
    EXTR_TRACE *trace;
    ULONG error, processor;
    if (cursor == NULL) return EXTR_ERROR_INVALID_PARAMETER;
    cursor->FileInMemory = NULL;
    cursor->FileMapping = NULL;
    cursor->Flags = 1;
    error = ExtrOpenDescription(&cursor->Logfile, TRUE, &trace);
    if (error != EXTR_ERROR_SUCCESS) return error;
    cursor->Logfile.Context = trace;
    if (trace->Logfile.LogFileName == NULL) error = EXTR_ERROR_BAD_PATHNAME;
    if (error == EXTR_ERROR_SUCCESS) error = ExtrReadFileHeader(trace, &trace->Logfile, TRUE);
    if (error == EXTR_ERROR_SUCCESS) {
        cursor->Logfile.LogfileHeader = trace->Logfile.LogfileHeader;
        cursor->Logfile.LogFileMode = trace->Logfile.LogFileMode;
        cursor->Logfile.IsKernelTrace = trace->Logfile.IsKernelTrace;
        cursor->Logfile.CurrentTime = trace->Logfile.CurrentTime;
        if ((trace->Logfile.LogFileMode & EXTR_MODE_RELOG) == 0 ||
            trace->Logfile.LogfileHeader.NumberOfProcessors > CURSOR_PROCESSORS) error = EXTR_ERROR_BAD_FORMAT;
    }
    if (error == EXTR_ERROR_SUCCESS) error = MapTraceFile(cursor);
    if (error != EXTR_ERROR_SUCCESS) { CloseCursorTrace(cursor); return error; }
    cursor->CurrentProcessor = 0;
    for (processor = 0; processor < cursor->Logfile.LogfileHeader.NumberOfProcessors; processor++)
        if (FindBufferOfProcessor(cursor, processor)) TakeNextEvent(cursor, processor);
    ChooseProcessor(cursor);
    return EXTR_ERROR_SUCCESS;
}

ULONG WINAPI ExAdvapiWmiOpenTraceWithCursor(EXTR_CURSOR *LogCursor)
{
    ULONG error = OpenCursor(LogCursor);
    SetLastError(error);
    return error;
}

BOOLEAN WINAPI ExAdvapiWmiGetNextEvent(EXTR_CURSOR *LogCursor)
{
    TakeNextEvent(LogCursor, LogCursor->CurrentProcessor);
    return (BOOLEAN)ChooseProcessor(LogCursor);
}

VOID WINAPI ExAdvapiWmiConvertTimestamp(ULONGLONG *DestTime, const ULONGLONG *SrcTime, const EXTR_CURSOR *LogCursor)
{
    *DestTime = ExtrConvertTime((const EXTR_TRACE *)LogCursor->Logfile.Context, *SrcTime);
}

ULONG WINAPI ExAdvapiWmiCloseTraceWithCursor(EXTR_CURSOR *LogCursor)
{
    ULONG error = EXTR_ERROR_SUCCESS;
    if (LogCursor == NULL || LogCursor->FileInMemory == NULL || LogCursor->FileMapping == NULL)
        return EXTR_ERROR_INVALID_PARAMETER;
    if (!UnmapViewOfFile(LogCursor->FileInMemory)) return GetLastError();
    LogCursor->FileInMemory = NULL;
    if (!CloseHandle(LogCursor->FileMapping)) error = GetLastError();
    LogCursor->FileMapping = NULL;
    CloseCursorTrace(LogCursor);
    return error;
}
