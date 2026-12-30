/*===========================================================================
  exncobjapi_source.c -- a program's connection to WMI: the events that wait to be
                         sent, the thread that sends them through the pipe, and what
                         the program is told about those who listen.

  WHAT WINDOWS XP DOES (ncobjapi.dll 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
  The library works without COM in the program. WmiEventSourceConnect always succeeds
  and starts a thread that waits until WMI has loaded the provider ncprov.dll for the
  program's registration; then the two are joined by a pipe. WMI loads the provider
  when somebody listens. As long as WMI has not started, every event counts as wanted
  and stays in the buffer (128 KB when the program names no size); what does not fit is
  refused. Afterwards the provider sends the queries, with the names of the classes
  each is about, and the library
      - knows which event objects are active;
      - calls the program back: ESM_START_SENDING_EVENTS, ESM_NEW_QUERY,
        ESM_CANCEL_QUERY, ESM_STOP_SENDING_EVENTS; and before a query that is new
        ESM_ACCESS_CHECK: an error from the program, and he who has asked it may not
        listen. (Who it is the program learns only of the maker of a permanent
        subscription.)
  Events go into the pipe at once, or, when the program wants that ("batched"), as
  soon as the buffer is full or the first of them has waited long enough (1 second
  when the program names no time).

  HOW IT IS DONE HERE
  -------------------
  The same; at the other end of the pipe is ExWrapper's provider host (include/
  exwmipipe.h, modules/exwmiprv/exwmiprv_pipes.c). It says of each class of the
  program's whether somebody listens to it, so that the program need not know which
  class is derived from which.
  Before the provider comes for the first time: a listener who is always there has it
  loaded right after WMI's start. When WMI has run for a while without it, nobody
  listens, and what was kept is forgotten (exncobjapi_wmi.c).
  The thread is the only one that uses the pipe. While it writes it goes on reading, so
  that the two ends never wait for each other.
===========================================================================*/
#include "excore.h"
#include "exncobjapi.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
typedef struct { ULONG_PTR Status, Bytes; DWORD Place, PlaceHigh; HANDLE Done; } OVERLAPPED_;           /* OVERLAPPED */
typedef struct { DWORD Bytes; PVOID Descriptor; BOOL IsInherited; } SECURITY_ATTRIBUTES_;
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) HANDLE  WINAPI OpenEventW(DWORD access, BOOL inherit, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL all, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID attributes, SIZE_T stackSize, THREAD_ROUTINE routine, PVOID parameter,
                                                  DWORD flags, PDWORD threadId);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID security, DWORD disposition, DWORD flags,
                                                 HANDLE template);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, PVOID buffer, DWORD bytes, PDWORD read, OVERLAPPED_ *overlapped);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE file, const void *buffer, DWORD bytes, PDWORD written, OVERLAPPED_ *overlapped);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE file, OVERLAPPED_ *overlapped, PDWORD bytes, BOOL wait);
__declspec(dllimport) BOOL    WINAPI CancelIo(HANDLE file);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD size);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) void    WINAPI FreeLibraryAndExitThread(HMODULE module, DWORD exitCode);
__declspec(dllimport) BOOL    WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision, PVOID *descriptor,
                                                                                          PDWORD bytes);

#define INVALID_HANDLE_VALUE_           ((HANDLE)(LONG_PTR)-1)
#define INFINITE_                       0xFFFFFFFFu
#define WAIT_OBJECT_0_                  0u
#define WAIT_TIMEOUT_                   258u
#define ERROR_IO_PENDING_               997u
#define ERROR_ACCESS_DENIED_            5u
#define ERROR_PIPE_BUSY_                231u
#define SYNCHRONIZE_                    0x00100000u
#define SDDL_REVISION_1_                1u
#define GENERIC_READ_AND_WRITE          0xC0000000u
#define OPEN_EXISTING_                  3u
/* FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION: whoever has the
   other end may ask who the program is, but not act for it */
#define PIPE_OPEN_FLAGS                 0x40110000u

#define USUAL_BUFFER_BYTES              0x20000u        /* Windows XP's */
#define USUAL_LATENCY_MS                1000u
#define LISTENERS_COME_WITHIN_MS        60000u          /* those who always listen, of WMI's start */
#define LOOK_AGAIN_MS                   1000u           /* whether WMI runs */
#define FIRST_PAUSE_MS                  100u            /* before the pipe is tried again, each time twice as long ... */
#define LAST_PAUSE_MS                   5000u           /* ... up to this when the host is not there ... */
#define LAST_PAUSE_REFUSED_MS           60000u          /* ... and up to this when it does not want the program */
#define BUSY_PAUSE_MS                   50u             /* another program takes the pipe's free end just now */
#define BUSY_TRIES                      40u
#define SHORT_CONNECTION_MS             1000u           /* one that has not lasted this long counts as none */
#define CLOSE_WAIT_MS                   30000u          /* for the last events */
#define LAST_WRITE_MS                   10000u          /* the longest one of them may take */
#define READ_BYTES                      4096u
#define GATHERED_BYTES                  0x8000u         /* events written at once */

/*---------------------------------------------------------------------------
  A source.
---------------------------------------------------------------------------*/
struct _EVENT_CLASS {
    EVENT_CLASS  *Next;                         /* the newest is first; none ever goes: the event objects point to them */
    DWORD         Number;
    BOOL volatile IsWanted;                     /* when the source is connected                          */
    WCHAR         Name[1];
};

typedef struct _QUERY { struct _QUERY *Next; DWORD Id; } QUERY;         /* somebody listens */

struct _SOURCE {
    LONG volatile         References;           /* the program's, its event objects', the thread's       */
    CRITICAL_SECTION_     Lock;                 /* for the queue, the classes, and whether listeners may come */
    /* what the program has said */
    WCHAR                 PipeName[EVENT_NAME_CHARACTERS], ReadyName[EVENT_NAME_CHARACTERS];
    BOOL                  IsBatched;
    DWORD                 BufferBytes, Latency;
    PVOID                 User;
    EVENT_SOURCE_CALLBACK Callback;
    /* the queue */
    WAITING_EVENT        *First, *Last;
    DWORD                 QueuedBytes;
    HANDLE                Filled;               /* there are events, or there is a new class             */
    HANDLE                Crowded;              /* somebody waits for room                               */
    HANDLE                HasRoom;              /* stays set while there is some                         */
    /* the classes */
    EVENT_CLASS          *Classes;
    DWORD                 ClassCount;
    /* before the provider is there: whether it may come */
    BOOL                  HasLooked, WasWmiLoaded, MayCome;
    DWORD                 LookedAt, WmiLoadedAt;
    /* the thread */
    HANDLE                Thread, Stop;
    HANDLE                Finished;             /* the thread has nothing more to do but to leave        */
    DWORD volatile        TellingThreadId;      /* one that is in the program's callback                 */
    BOOL volatile         IsConnected, IsClosed;
    HANDLE                Ready;                /* the provider is there (EVENT_READY_NAME)              */
    /* the thread's own */
    HANDLE                Pipe;
    OVERLAPPED_           Reading, Writing;
    BOOL                  IsReading, IsWriting, HasTriedLast;
    DWORD                 ClassesTold;          /* the first ones: the host knows them                   */
    QUERY                *Asked;
    BYTE                 *Arrived;              /* what the host has said and nobody has looked at yet   */
    DWORD                 ArrivedBytes, ArrivedRoom;
    BYTE                 *Gathered;             /* events that are written together                      */
    DWORD                 GatheredBytes;
    BYTE                  ReadBuffer[READ_BYTES];
};

static void ForgetEvents(WAITING_EVENT *event)
{
    while (event != NULL) {
        WAITING_EVENT *next = event->Next;
        Give(event);
        event = next;
    }
}

void HoldSource(SOURCE *source) { InterlockedIncrement(&source->References); }

void LetSourceGo(SOURCE *source)
{
    HANDLE handles[] = { source->Filled, source->Crowded, source->HasRoom, source->Stop, source->Finished, source->Thread, source->Ready,
                         source->Reading.Done, source->Writing.Done };
    EVENT_CLASS *eventClass, *nextClass;
    DWORD index;
    if (InterlockedDecrement(&source->References) != 0) return;
    for (eventClass = source->Classes; eventClass != NULL; eventClass = nextClass) {
        nextClass = eventClass->Next;
        Give(eventClass);
    }
    ForgetEvents(source->First);
    for (index = 0; index < sizeof(handles) / sizeof(handles[0]); index++) if (handles[index] != NULL) CloseHandle(handles[index]);
    DeleteCriticalSection(source->Lock);
    Give(source);
}

/* The program is told or asked something, always by the source's thread: one thing after the
   other. What it says to it; one without a callback says nothing against it. */
static HRESULT Tell(SOURCE *source, EVENT_SOURCE_MSG message, PVOID data)
{
    HRESULT answer;
    if (source->Callback == NULL) return S_OK_;
    source->TellingThreadId = GetCurrentThreadId();
    answer = source->Callback(source, message, source->User, data);
    source->TellingThreadId = 0;
    return answer;
}

/*---------------------------------------------------------------------------
  Before the provider is there.
---------------------------------------------------------------------------*/
/* With the source's lock held. */
static void ForgetQueue(SOURCE *source)
{
    ForgetEvents(source->First);
    source->First = source->Last = NULL;
    source->QueuedBytes = 0;
    ResetEvent(source->Crowded);
    SetEvent(source->HasRoom);
}

/* Whether somebody who always listens may still come: WMI has not started, or just now. With
   the source's lock held. */
static BOOL MayListenersCome(SOURCE *source)
{
    DWORD now = GetTickCount();
    BOOL isLoaded, couldCome = source->MayCome;
    if (source->HasLooked && now - source->LookedAt < LOOK_AGAIN_MS) return source->MayCome;
    isLoaded = IsWmiLoaded();
    if (isLoaded && !source->WasWmiLoaded) source->WmiLoadedAt = now - AgeOfWmi();
    /* once nobody has come, nobody comes any more until WMI starts anew */
    source->MayCome = !isLoaded || ((couldCome || !source->WasWmiLoaded) && now - source->WmiLoadedAt < LISTENERS_COME_WITHIN_MS);
    if (source->HasLooked && couldCome != source->MayCome) ForgetQueue(source);
    source->HasLooked = TRUE;
    source->LookedAt = now;
    source->WasWmiLoaded = isLoaded;
    return source->MayCome;
}

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
EVENT_CLASS *ClassOfSource(SOURCE *source, LPCWSTR className)
{
    EVENT_CLASS *eventClass;
    EnterCriticalSection(source->Lock);
    for (eventClass = source->Classes; eventClass != NULL && !ExWmiSameName(eventClass->Name, className); eventClass = eventClass->Next) { }
    if (eventClass == NULL && (eventClass = (EVENT_CLASS *)Take(sizeof(*eventClass) + TextBytes(className))) != NULL) {
        CopyBytes(eventClass->Name, className, TextBytes(className));
        eventClass->IsWanted = TRUE;                            /* until the host has looked */
        eventClass->Number = source->ClassCount++;
        eventClass->Next = source->Classes;
        source->Classes = eventClass;
        SetEvent(source->Filled);
    }
    LeaveCriticalSection(source->Lock);
    return eventClass;
}

BOOL IsClassWanted(SOURCE *source, const EVENT_CLASS *eventClass)
{
    BOOL mayCome;
    if (source->IsClosed) return FALSE;
    if (source->IsConnected) return eventClass->IsWanted;
    EnterCriticalSection(source->Lock);
    mayCome = MayListenersCome(source);
    LeaveCriticalSection(source->Lock);
    return mayCome;
}

/* The class of that number, or NULL. With the source's lock held. */
static EVENT_CLASS *ClassOfNumber(const SOURCE *source, DWORD number)
{
    EVENT_CLASS *eventClass;
    for (eventClass = source->Classes; eventClass != NULL && eventClass->Number != number; eventClass = eventClass->Next) { }
    return eventClass;
}

/*---------------------------------------------------------------------------
  The pipe. An operation is begun, and an event says when it is done.
---------------------------------------------------------------------------*/
static BOOL HasBegun(BOOL isDone) { return isDone || GetLastError() == ERROR_IO_PENDING_; }

static BOOL BeginReading(SOURCE *source)
{
    source->IsReading = HasBegun(ReadFile(source->Pipe, source->ReadBuffer, READ_BYTES, NULL, &source->Reading));
    return source->IsReading;
}

/* What has been read is put behind the rest that has arrived, and the next reading begins.
   FALSE: the pipe has ended. */
static BOOL TakeWhatWasRead(SOURCE *source)
{
    DWORD bytes = 0;
    source->IsReading = FALSE;
    if (!GetOverlappedResult(source->Pipe, &source->Reading, &bytes, FALSE)) return FALSE;
    if (source->ArrivedBytes + bytes > source->ArrivedRoom) {
        DWORD room = (source->ArrivedBytes + bytes) * 2;
        BYTE *larger = room <= 2 * PIPE_MESSAGE_BYTES_AT_MOST ? (BYTE *)Take(room) : NULL;
        if (larger == NULL) return FALSE;
        CopyBytes(larger, source->Arrived, source->ArrivedBytes);
        Give(source->Arrived);
        source->Arrived = larger;
        source->ArrivedRoom = room;
    }
    CopyBytes(source->Arrived + source->ArrivedBytes, source->ReadBuffer, bytes);
    source->ArrivedBytes += bytes;
    return BeginReading(source);
}

/* FALSE: the pipe has ended -- or the program has closed the source, and the host takes
   nothing any more. */
static BOOL Write(SOURCE *source, const void *bytes, DWORD count)
{
    HANDLE any[3] = { source->Writing.Done, source->Reading.Done, source->Stop };
    DWORD written = 0, event;
    source->IsWriting = HasBegun(WriteFile(source->Pipe, bytes, count, NULL, &source->Writing));
    if (!source->IsWriting) return FALSE;
    do {
        BOOL isClosed = source->IsClosed;
        event = WaitForMultipleObjects(isClosed ? 2 : 3, any, FALSE, isClosed ? LAST_WRITE_MS : INFINITE_);
        if (event == WAIT_OBJECT_0_ + 1 && !TakeWhatWasRead(source)) return FALSE;
        if (event == WAIT_TIMEOUT_) return FALSE;
    } while (event != WAIT_OBJECT_0_);
    source->IsWriting = FALSE;
    return GetOverlappedResult(source->Pipe, &source->Writing, &written, FALSE) && written == count;
}

static BOOL WriteNumbers(SOURCE *source, DWORD kind, DWORD number, DWORD more)
{
    PIPE_NUMBER message = { { sizeof(message), kind }, number, more };
    return Write(source, &message, sizeof(message));
}
static BOOL WriteNumber(SOURCE *source, DWORD kind, DWORD number) { return WriteNumbers(source, kind, number, 0); }

/* Events are written together, as many as there are and fit. */
static BOOL WriteGathered(SOURCE *source)
{
    DWORD bytes = source->GatheredBytes;
    source->GatheredBytes = 0;
    return bytes == 0 || Write(source, source->Gathered, bytes);
}

static BOOL WriteEvent(SOURCE *source, const WAITING_EVENT *event)
{
    DWORD bytes = event->Message.Head.Bytes;
    if (source->GatheredBytes + bytes > GATHERED_BYTES && !WriteGathered(source)) return FALSE;
    if (bytes > GATHERED_BYTES) return Write(source, &event->Message, bytes);
    CopyBytes(source->Gathered + source->GatheredBytes, &event->Message, bytes);
    source->GatheredBytes += bytes;
    return TRUE;
}

/* The classes the host does not know yet. */
static BOOL WriteClasses(SOURCE *source)
{
    for (;;) {
        EVENT_CLASS *eventClass;
        PIPE_HEAD *message;
        DWORD bytes;
        BOOL isWritten;
        EnterCriticalSection(source->Lock);
        eventClass = ClassOfNumber(source, source->ClassesTold);
        LeaveCriticalSection(source->Lock);
        if (eventClass == NULL) return TRUE;
        bytes = PIPE_ALIGNED(sizeof(*message) + TextBytes(eventClass->Name));
        message = (PIPE_HEAD *)Take(bytes);
        if (message == NULL) return FALSE;
        message->Bytes = bytes;
        message->Kind = PIPE_CLASS;
        CopyBytes(message + 1, eventClass->Name, TextBytes(eventClass->Name));
        isWritten = Write(source, message, bytes);
        Give(message);
        if (!isWritten) return FALSE;
        source->ClassesTold++;
    }
}

/* The events that wait, behind their classes. */
static BOOL WriteQueue(SOURCE *source)
{
    WAITING_EVENT *events, *event;
    BOOL isWritten;
    EnterCriticalSection(source->Lock);
    events = source->First;
    source->First = source->Last = NULL;
    source->QueuedBytes = 0;
    ResetEvent(source->Crowded);
    SetEvent(source->HasRoom);
    LeaveCriticalSection(source->Lock);
    isWritten = WriteClasses(source);
    for (event = events; isWritten && event != NULL; event = event->Next) isWritten = WriteEvent(source, event);
    ForgetEvents(events);
    return isWritten && WriteGathered(source);
}

/*---------------------------------------------------------------------------
  What the host says. It is the system; but the pipe could have been made by another
  program, so everything is looked at before it is used.
---------------------------------------------------------------------------*/
/* From here on the host decides what is wanted. */
static void BeConnected(SOURCE *source)
{
    if (source->IsConnected) return;
    EnterCriticalSection(source->Lock);
    if (!MayListenersCome(source)) ForgetQueue(source);         /* older than the question */
    source->IsConnected = TRUE;
    if (source->First != NULL) SetEvent(source->Filled);
    LeaveCriticalSection(source->Lock);
}

/* The place of a query in the list, with NULL in it when there is none of that number. */
static QUERY **PlaceOfQuery(SOURCE *source, DWORD id)
{
    QUERY **place;
    for (place = &source->Asked; *place != NULL && (*place)->Id != id; place = &(*place)->Next) { }
    return place;
}

/* The message has a zero behind it. */
static BOOL TakeQuery(SOURCE *source, const PIPE_QUERY_MESSAGE *message)
{
    LPCWSTR text = (LPCWSTR)((const BYTE *)message + message->TextPlace);
    ES_NEW_QUERY told = { message->Id, message->Language, text };
    BOOL isFirst = source->Asked == NULL;
    QUERY **place;
    if (message->TextPlace < __builtin_offsetof(PIPE_QUERY_MESSAGE, Language) || message->TextPlace >= message->Head.Bytes ||
        (message->TextPlace & 1) != 0) return FALSE;
    BeConnected(source);                                        /* before the program hears of it: it may send at once */
    place = PlaceOfQuery(source, message->Id);
    if (*place == NULL) {
        *place = (QUERY *)Take(sizeof(**place));
        if (*place == NULL) return FALSE;
        (*place)->Id = message->Id;
    }
    if (isFirst) Tell(source, ESM_START_SENDING_EVENTS, NULL);
    Tell(source, ESM_NEW_QUERY, &told);
    return TRUE;
}

static BOOL AnswerQuestion(SOURCE *source, const PIPE_QUESTION_MESSAGE *question)
{
    const BYTE *bytes = (const BYTE *)question;
    ES_ACCESS_CHECK asked = { question->Language, (LPCWSTR)(bytes + question->TextPlace), question->SidBytes,
                              question->SidBytes != 0 ? bytes + question->SidPlace : NULL };
    DWORD room = question->Head.Bytes;
    if (question->TextPlace < __builtin_offsetof(PIPE_QUESTION_MESSAGE, Language) || question->TextPlace >= room || (question->TextPlace & 1) != 0 ||
        question->SidPlace > room || question->SidBytes > room - question->SidPlace) return FALSE;
    return WriteNumbers(source, PIPE_ANSWER, question->Number, (DWORD)Tell(source, ESM_ACCESS_CHECK, &asked));
}

static void EndQuery(SOURCE *source, DWORD id)
{
    QUERY **place = PlaceOfQuery(source, id), *query = *place;
    ES_CANCEL_QUERY told = { id };
    if (query == NULL) return;
    *place = query->Next;
    Give(query);
    Tell(source, ESM_CANCEL_QUERY, &told);
    if (source->Asked == NULL) Tell(source, ESM_STOP_SENDING_EVENTS, NULL);
}

static BOOL SetClassState(SOURCE *source, DWORD number, BOOL isWanted)
{
    EVENT_CLASS *eventClass;
    EnterCriticalSection(source->Lock);
    eventClass = ClassOfNumber(source, number);
    if (eventClass != NULL) eventClass->IsWanted = isWanted;
    LeaveCriticalSection(source->Lock);
    return eventClass != NULL;
}

/* FALSE: no host says this. */
static BOOL TakeMessage(SOURCE *source, const PIPE_HEAD *head)
{
    const PIPE_NUMBER *number = (const PIPE_NUMBER *)head;
    if (head->Kind == PIPE_QUERY)
        return head->Bytes > __builtin_offsetof(PIPE_QUERY_MESSAGE, Language) && TakeQuery(source, (const PIPE_QUERY_MESSAGE *)head);
    if (head->Kind == PIPE_MAY_LISTEN)
        return head->Bytes > __builtin_offsetof(PIPE_QUESTION_MESSAGE, Language) && AnswerQuestion(source, (const PIPE_QUESTION_MESSAGE *)head);
    if (head->Bytes < sizeof(*number)) return FALSE;
    switch (head->Kind) {
    case PIPE_CLASS_STATE: return SetClassState(source, number->Number, number->More != 0);
    case PIPE_QUERY_ENDS:  EndQuery(source, number->Number); return TRUE;
    case PIPE_MARK:        BeConnected(source); return WriteNumber(source, PIPE_HEARD, number->Number);
    default:               return FALSE;
    }
}

/* One message after the other, each taken out first: more may arrive while one is worked on. */
static BOOL TakeMessages(SOURCE *source)
{
    while (source->ArrivedBytes >= sizeof(PIPE_HEAD)) {
        DWORD bytes = ((const PIPE_HEAD *)source->Arrived)->Bytes;
        PIPE_HEAD *message;
        BOOL isGood;
        if (bytes < sizeof(PIPE_HEAD) || bytes > PIPE_MESSAGE_BYTES_AT_MOST) return FALSE;
        if (bytes > source->ArrivedBytes) return TRUE;          /* the rest is on its way */
        message = (PIPE_HEAD *)Take(bytes + sizeof(WCHAR));
        if (message == NULL) return FALSE;
        CopyBytes(message, source->Arrived, bytes);
        source->ArrivedBytes -= bytes;
        CopyBytes(source->Arrived, source->Arrived + bytes, source->ArrivedBytes);
        isGood = TakeMessage(source, message);
        Give(message);
        if (!isGood) return FALSE;
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  The thread.
---------------------------------------------------------------------------*/
static BOOL Connect(SOURCE *source)
{
    DWORD tries;
    for (tries = 0; tries < BUSY_TRIES; tries++) {
        source->Pipe = CreateFileW(source->PipeName, GENERIC_READ_AND_WRITE, 0, NULL, OPEN_EXISTING_, PIPE_OPEN_FLAGS, NULL);
        if (source->Pipe != INVALID_HANDLE_VALUE_) break;
        if (GetLastError() != ERROR_PIPE_BUSY_) return FALSE;
        Sleep(BUSY_PAUSE_MS);
    }
    if (source->Pipe == INVALID_HANDLE_VALUE_) return FALSE;
    source->Gathered = (BYTE *)Take(GATHERED_BYTES);
    source->GatheredBytes = source->ArrivedBytes = source->ClassesTold = 0;
    return source->Gathered != NULL && BeginReading(source) && WriteNumber(source, PIPE_HELLO, PIPE_VERSION) && WriteClasses(source);
}

/* Until the pipe has ended, or the program closes the source: then the last events go. */
static void Work(SOURCE *source)
{
    BOOL isCollecting = FALSE;                                  /* there are events, and more may join them */
    DWORD begun = 0;
    while (TakeMessages(source)) {
        HANDLE any[3] = { source->Stop, source->Reading.Done, isCollecting ? source->Crowded : source->Filled };
        DWORD waited = GetTickCount() - begun;
        DWORD event = WaitForMultipleObjects(3, any, FALSE, !isCollecting ? INFINITE_ : waited < source->Latency ? source->Latency - waited : 0);
        if (event == WAIT_OBJECT_0_ + 1) {
            if (!TakeWhatWasRead(source)) return;
        } else if (event == WAIT_OBJECT_0_ + 2 && !isCollecting && source->IsBatched) {
            isCollecting = TRUE;
            begun = GetTickCount();
            if (!WriteClasses(source)) return;
        } else {
            isCollecting = FALSE;
            if (!WriteQueue(source) || event == WAIT_OBJECT_0_) return;
        }
    }
}

/* Nothing of the connection is left, and nobody is known to listen. */
static void Disconnect(SOURCE *source)
{
    EVENT_CLASS *eventClass;
    BOOL wasAsked = source->Asked != NULL;
    DWORD bytes;
    if (source->Pipe == INVALID_HANDLE_VALUE_) return;
    CancelIo(source->Pipe);
    if (source->IsReading) GetOverlappedResult(source->Pipe, &source->Reading, &bytes, TRUE);
    if (source->IsWriting) GetOverlappedResult(source->Pipe, &source->Writing, &bytes, TRUE);
    source->IsReading = source->IsWriting = FALSE;
    CloseHandle(source->Pipe);
    source->Pipe = INVALID_HANDLE_VALUE_;
    Give(source->Gathered);
    Give(source->Arrived);
    source->Gathered = source->Arrived = NULL;
    source->ArrivedBytes = source->ArrivedRoom = 0;
    while (source->Asked != NULL) {
        QUERY *query = source->Asked;
        source->Asked = query->Next;
        Give(query);
    }
    EnterCriticalSection(source->Lock);
    if (source->IsConnected) ForgetQueue(source);
    source->IsConnected = FALSE;
    source->HasLooked = FALSE;
    for (eventClass = source->Classes; eventClass != NULL; eventClass = eventClass->Next) eventClass->IsWanted = TRUE;
    LeaveCriticalSection(source->Lock);
    if (wasAsked && !source->IsClosed) Tell(source, ESM_STOP_SENDING_EVENTS, NULL);
}

/* The event that says that the provider is there: whoever needs it first makes it. */
static HANDLE OpenReadyEvent(LPCWSTR name)
{
    SECURITY_ATTRIBUTES_ security = { sizeof(security), NULL, FALSE };
    HANDLE ready = OpenEventW(SYNCHRONIZE_, FALSE, name);
    if (ready != NULL || !ConvertStringSecurityDescriptorToSecurityDescriptorW(EVENT_READY_SECURITY, SDDL_REVISION_1_, &security.Descriptor, NULL)) return ready;
    ready = CreateEventW(&security, TRUE, FALSE, name);
    if (ready == NULL) ready = OpenEventW(SYNCHRONIZE_, FALSE, name);           /* another program was faster */
    LocalFree(security.Descriptor);
    return ready;
}

/* The program has closed the source, maybe before the thread came to anything: when there are
   events and somebody to have them, they still go. */
static BOOL IsOneTryLeft(SOURCE *source)
{
    BOOL isLeft = !source->HasTriedLast && source->First != NULL && source->Ready != NULL &&
                  WaitForSingleObject(source->Ready, 0) == WAIT_OBJECT_0_;
    source->HasTriedLast = TRUE;
    return isLeft;
}

/* Until the provider is there; FALSE: the source is closed. During a pause the program has no
   handle to the event: the host counts them to know for how many programs to wait. */
static BOOL AwaitProvider(SOURCE *source, DWORD pause)
{
    HANDLE either[2] = { source->Stop, NULL };
    if (pause != 0) {
        if (source->Ready != NULL) CloseHandle(source->Ready);
        source->Ready = NULL;
        if (WaitForSingleObject(source->Stop, pause) == WAIT_OBJECT_0_) return FALSE;
    }
    while (source->Ready == NULL && (source->Ready = OpenReadyEvent(source->ReadyName)) == NULL)
        if (WaitForSingleObject(source->Stop, LAST_PAUSE_MS) == WAIT_OBJECT_0_) return FALSE;
    either[1] = source->Ready;
    return WaitForMultipleObjects(2, either, FALSE, INFINITE_) == WAIT_OBJECT_0_ + 1 || IsOneTryLeft(source);
}

static DWORD WINAPI ServeSource(PVOID parameter)
{
    SOURCE *source = (SOURCE *)parameter;
    DWORD pause = 0;
    HMODULE module;
    while (AwaitProvider(source, pause)) {
        DWORD longest = LAST_PAUSE_MS, begun = GetTickCount();
        BOOL hasWorked = FALSE;
        if (Connect(source)) {
            Work(source);
            hasWorked = source->IsConnected && GetTickCount() - begun >= SHORT_CONNECTION_MS;
            longest = LAST_PAUSE_REFUSED_MS;                    /* the host has ended it at once */
        } else if (GetLastError() == ERROR_ACCESS_DENIED_) {
            longest = LAST_PAUSE_REFUSED_MS;
        }
        Disconnect(source);
        pause = hasWorked ? 0 : pause == 0 ? FIRST_PAUSE_MS : pause * 2 < longest ? pause * 2 : longest;
    }
    module = g_module;
    SetEvent(source->Finished);
    LetSourceGo(source);
    FreeLibraryAndExitThread(module, 0);                        /* the reference StartThread has taken */
    return 0;
}

/* The thread has a reference to this library, which the program may give up before the
   thread has ended. */
static BOOL StartThread(SOURCE *source)
{
    WCHAR path[MAX_PATH + 1];
    HMODULE module;
    DWORD threadId, length = GetModuleFileNameW(g_module, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return FALSE;
    path[length] = 0;
    module = LoadLibraryW(path);
    if (module == NULL) return FALSE;
    HoldSource(source);
    source->Thread = CreateThread(NULL, 0, ServeSource, source, 0, &threadId);
    if (source->Thread != NULL) return TRUE;
    LetSourceGo(source);
    FreeLibrary(module);
    return FALSE;
}

/*---------------------------------------------------------------------------
  For the program's calls.
---------------------------------------------------------------------------*/
SOURCE *OpenSource(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user,
                   EVENT_SOURCE_CALLBACK callback)
{
    SOURCE *source = (SOURCE *)Take(sizeof(*source));
    if (source == NULL) return NULL;
    source->References = 1;
    InitializeCriticalSection(source->Lock);
    MakeEventName(source->PipeName, EVENT_PIPE_NAME, namespaceName, provider);
    MakeEventName(source->ReadyName, EVENT_READY_NAME, namespaceName, provider);
    source->IsBatched = isBatched;
    source->BufferBytes = isBatched && bufferBytes != 0 ? bufferBytes : USUAL_BUFFER_BYTES;
    source->Latency = latency != 0 ? latency : USUAL_LATENCY_MS;
    source->User = user;
    source->Callback = callback;
    source->Pipe = INVALID_HANDLE_VALUE_;
    source->Ready = OpenReadyEvent(source->ReadyName);          /* from now on the host counts on the program */
    source->Filled = CreateEventW(NULL, FALSE, FALSE, NULL);
    source->Crowded = CreateEventW(NULL, TRUE, FALSE, NULL);
    source->HasRoom = CreateEventW(NULL, TRUE, TRUE, NULL);
    source->Stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    source->Finished = CreateEventW(NULL, TRUE, FALSE, NULL);
    source->Reading.Done = CreateEventW(NULL, TRUE, FALSE, NULL);
    source->Writing.Done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (source->Filled != NULL && source->Crowded != NULL && source->HasRoom != NULL && source->Stop != NULL && source->Finished != NULL &&
        source->Reading.Done != NULL && source->Writing.Done != NULL && StartThread(source)) return source;
    LetSourceGo(source);
    return NULL;
}

/* From the callback it is only begun: the thread cannot end before that has returned. A DLL
   may close its source while it is unloaded: the thread cannot leave before that is done,
   and when the program ends Windows has ended the thread already. */
void CloseSource(SOURCE *source)
{
    HANDLE either[2] = { source->Finished, source->Thread };
    source->IsClosed = TRUE;                                    /* its event objects are not active any more */
    SetEvent(source->HasRoom);
    SetEvent(source->Stop);
    if (GetCurrentThreadId() != source->TellingThreadId) WaitForMultipleObjects(2, either, FALSE, CLOSE_WAIT_MS);
}

WAITING_EVENT *MakeWaitingEvent(const EVENT_CLASS *eventClass, DWORD dataBytes)
{
    WAITING_EVENT *event;
    if (dataBytes > PIPE_MESSAGE_BYTES_AT_MOST - PIPE_EVENT_BYTES) return NULL;
    event = (WAITING_EVENT *)Take(__builtin_offsetof(WAITING_EVENT, Message) + PIPE_EVENT_BYTES + dataBytes);
    if (event == NULL) return NULL;
    event->Message.Head.Bytes = PIPE_EVENT_BYTES + dataBytes;
    event->Message.Head.Kind = PIPE_EVENT;
    event->Message.ClassNumber = eventClass->Number;
    return event;
}

BOOL SendWaitingEvent(SOURCE *source, WAITING_EVENT *event)
{
    DWORD bytes = event->Message.Head.Bytes;
    BOOL isTaken = FALSE, isRefused = bytes > source->BufferBytes;
    while (!isTaken && !isRefused) {
        EnterCriticalSection(source->Lock);
        if (source->IsClosed) {
            isRefused = TRUE;
        } else if (bytes <= source->BufferBytes - source->QueuedBytes) {
            if (source->Last != NULL) source->Last->Next = event;
            else source->First = event;
            source->Last = event;
            source->QueuedBytes += bytes;
            SetEvent(source->Filled);
            isTaken = TRUE;
        } else if (!source->IsConnected) {
            isRefused = TRUE;                                   /* nobody knows for how long */
        } else {
            ResetEvent(source->HasRoom);
            SetEvent(source->Crowded);
        }
        LeaveCriticalSection(source->Lock);
        if (!isTaken && !isRefused) WaitForSingleObject(source->HasRoom, INFINITE_);
    }
    if (isRefused) Give(event);
    return isTaken;
}
