/*===========================================================================
  exwmiprv_pipes.c -- the pipe through which programs without COM give their WMI events
                      (ncobjapi.dll, modules/exncobjapi; include/exwmipipe.h).

  WHAT WINDOWS XP DOES (ncprov.dll 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
  The provider of every registration that says "Decoupled:NonCOM". When the service
  starts it, because somebody listens, it makes a pipe with the registration's name and
  sets an event the programs wait for. Each program that connects gets the queries, with
  the names of all classes derived from theirs; the events it sends are blocks of values,
  of which the provider makes the objects. The pipe lets in the system and the two
  service accounts.

  HOW IT IS DONE HERE
  -------------------
  The same in the provider host, with a thread for each program (exwmiprv_listeners.c).
  A program says which classes it has events of, and is told of each whether somebody
  listens to it.
  Who may connect is, as for the programs with COM, what the registration's
  SecurityDescriptor says, and without one also the administrators: on Windows 2000
  programs run as one of these. Nobody may from another computer.
  What a program sends is looked at before it is used (exwmiprv_eventdata.c); one that
  sends something else is let go.
  Whether somebody may listen the program is asked, too, as by Windows XP's provider: it
  learns the query and the SID of a permanent subscription's maker (exwmiprv_admission.c).
  One that connects later is not asked about those who listen already, there neither. Its
  events can say who may get them (SECURITY_DESCRIPTOR, a property like any other for it).
===========================================================================*/
#include "exwmiprv_listeners.h"
#include "exwmiclient.h"
#include "../exwbem/exwbem_wider.h"

typedef struct { ULONG_PTR Status, Bytes; DWORD Place, PlaceHigh; HANDLE Done; } OVERLAPPED_;           /* OVERLAPPED */
typedef struct { DWORD Bytes; PVOID Descriptor; BOOL IsInherited; } SECURITY_ATTRIBUTES_;
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter, DWORD flags,
                                                  PDWORD threadId);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL all, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) HANDLE  WINAPI CreateNamedPipeW(LPCWSTR name, DWORD openMode, DWORD pipeMode, DWORD instances, DWORD outBytes,
                                                      DWORD inBytes, DWORD timeOut, PVOID security);
__declspec(dllimport) BOOL    WINAPI ConnectNamedPipe(HANDLE pipe, OVERLAPPED_ *overlapped);
__declspec(dllimport) BOOL    WINAPI ImpersonateNamedPipeClient(HANDLE pipe);
__declspec(dllimport) BOOL    WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, PVOID buffer, DWORD bytes, PDWORD read, OVERLAPPED_ *overlapped);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE file, const void *buffer, DWORD bytes, PDWORD written, OVERLAPPED_ *overlapped);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE file, OVERLAPPED_ *overlapped, PDWORD bytes, BOOL wait);
__declspec(dllimport) BOOL    WINAPI CancelIo(HANDLE file);
__declspec(dllimport) BOOL    WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision, PVOID *descriptor,
                                                                                          PDWORD bytes);
__declspec(dllimport) LONG    WINAPI NtQueryObject(HANDLE object, DWORD informationClass, PVOID information, DWORD bytes, PDWORD needed);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD model);
__declspec(dllimport) void    WINAPI CoUninitialize(void);

#define INVALID_HANDLE_VALUE_           ((HANDLE)(LONG_PTR)-1)
#define INFINITE_                       0xFFFFFFFFUL
#define WAIT_OBJECT_0_                  0u
#define ERROR_IO_PENDING_               997u
#define ERROR_PIPE_CONNECTED_           535u
#define SDDL_REVISION_1_                1u
#define COINIT_MULTITHREADED_           0x0u
#define PIPE_OPEN_MODE                  0x40000003u     /* PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED */
#define PIPE_UNLIMITED_INSTANCES_       255u
#define PIPE_QUOTA_BYTES                0x10000u        /* in each direction */
#define READ_BYTES                      0x10000u
#define CLASSES_AT_MOST                 0x10000u        /* of one program */
#define PIPE_RETRY_MS                   1000u           /* when no pipe can be made */
#define OPENING_WAIT_MS                 3000u           /* for a new query's events to be let through */
#define OPENING_LOOK_MS                 20u

/* Everybody of this computer may try; who may stay is looked at when he is there. */
static const WCHAR kPipeSecurity[] = L"D:(D;;GA;;;NU)(A;;GA;;;SY)(A;;GRGW;;;WD)";
static const EXWMI_GUID kIidEventSink = EXWMI_IID_WBEM_EVENT_SINK;

static PVOID Take(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static void  Give(PVOID memory) { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }

/*---------------------------------------------------------------------------
  A program.
---------------------------------------------------------------------------*/
typedef struct {                                /* a class it has events of                             */
    BSTR             Name;
    WBEM_OBJECT     *Definition;                /* NULL as long as WMI does not know it                 */
    WBEM_EVENT_SINK *Sink;                      /* for its events; NULL as long                         */
    BOOL             IsWanted, IsToldOf;        /* what the program has been told, if it has            */
} PROGRAM_CLASS;

typedef struct {
    EVENT_LINK     Link;                        /* the first thing (StartLink)                          */
    HANDLE         Pipe;
    OVERLAPPED_    Reading, Writing;
    BOOL           IsReading, IsWriting;
    BOOL           IsAdmitted;                  /* it has said HELLO, and may stay                      */
    BOOL           HasNews;                     /* a change came while something was written            */
    PROGRAM_CLASS *Classes;
    DWORD          ClassCount, ClassRoom;
    QUESTION      *Asked;                       /* the questions it has yet to answer                   */
    DWORD          QuestionCount;               /* their numbers                                        */
    BYTE          *Arrived;                     /* what it has sent and nobody has looked at yet        */
    DWORD          ArrivedBytes, ArrivedRoom;
    BYTE           ReadBuffer[READ_BYTES];
} PIPE_PROGRAM;

static BOOL HasBegun(BOOL isDone) { return isDone || GetLastError() == ERROR_IO_PENDING_; }

static BOOL BeginReading(PIPE_PROGRAM *program)
{
    program->IsReading = HasBegun(ReadFile(program->Pipe, program->ReadBuffer, READ_BYTES, NULL, &program->Reading));
    return program->IsReading;
}

/* What has been read is put behind the rest that has arrived, and the next reading begins.
   FALSE: the pipe has ended. */
static BOOL TakeWhatWasRead(PIPE_PROGRAM *program)
{
    DWORD bytes = 0;
    program->IsReading = FALSE;
    if (!GetOverlappedResult(program->Pipe, &program->Reading, &bytes, FALSE)) return FALSE;
    if (program->ArrivedBytes + bytes > program->ArrivedRoom) {
        DWORD room = (program->ArrivedBytes + bytes) * 2;
        BYTE *larger = (BYTE *)Take(room);
        if (larger == NULL) return FALSE;
        if (program->Arrived != NULL) ExWmiCopyBytes(larger, program->Arrived, program->ArrivedBytes);
        Give(program->Arrived);
        program->Arrived = larger;
        program->ArrivedRoom = room;
    }
    ExWmiCopyBytes(program->Arrived + program->ArrivedBytes, program->ReadBuffer, bytes);
    program->ArrivedBytes += bytes;
    return BeginReading(program);
}

/* The program reads on whatever it does, but it may hang: the end of the listeners ends the
   writing, too. FALSE: there is nothing more to do for the program. */
static BOOL Write(PIPE_PROGRAM *program, const void *bytes, DWORD count)
{
    HANDLE either[2] = { program->Writing.Done, program->Link.Changed };
    DWORD written = 0;
    program->IsWriting = HasBegun(WriteFile(program->Pipe, bytes, count, NULL, &program->Writing));
    if (!program->IsWriting) return FALSE;
    while (WaitForMultipleObjects(2, either, FALSE, INFINITE_) != WAIT_OBJECT_0_) {
        if (program->Link.IsOver) return FALSE;
        program->HasNews = TRUE;
    }
    program->IsWriting = FALSE;
    return GetOverlappedResult(program->Pipe, &program->Writing, &written, FALSE) && written == count;
}

static BOOL WriteNumber(PIPE_PROGRAM *program, DWORD kind, DWORD number, DWORD more)
{
    PIPE_NUMBER message = { { sizeof(message), kind }, number, more };
    return Write(program, &message, sizeof(message));
}

static DWORD TextBytes(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return (length + 1) * sizeof(WCHAR);
}

static BOOL WriteQuery(PIPE_PROGRAM *program, DWORD id, LPCWSTR language, LPCWSTR text)
{
    DWORD textPlace = __builtin_offsetof(PIPE_QUERY_MESSAGE, Language) + TextBytes(language);
    DWORD bytes = PIPE_ALIGNED(textPlace + TextBytes(text));
    PIPE_QUERY_MESSAGE *message = (PIPE_QUERY_MESSAGE *)Take(bytes);
    BOOL isWritten;
    if (message == NULL) return FALSE;
    message->Head.Bytes = bytes;
    message->Head.Kind = PIPE_QUERY;
    message->Id = id;
    message->TextPlace = textPlace;
    ExWmiCopyBytes(message->Language, language, TextBytes(language));
    ExWmiCopyBytes((BYTE *)message + textPlace, text, TextBytes(text));
    isWritten = Write(program, message, bytes);
    Give(message);
    return isWritten;
}

/*---------------------------------------------------------------------------
  Who may listen.
---------------------------------------------------------------------------*/
static BOOL WriteQuestion(PIPE_PROGRAM *program, const QUESTION *question)
{
    DWORD textPlace = __builtin_offsetof(PIPE_QUESTION_MESSAGE, Language) + TextBytes(question->Language);
    DWORD sidPlace = PIPE_ALIGNED(textPlace + TextBytes(question->Text));
    DWORD bytes = PIPE_ALIGNED(sidPlace + (DWORD)question->User.SidBytes);
    PIPE_QUESTION_MESSAGE *message = (PIPE_QUESTION_MESSAGE *)Take(bytes);
    BOOL isWritten;
    if (message == NULL) return FALSE;
    message->Head.Bytes = bytes;
    message->Head.Kind = PIPE_MAY_LISTEN;
    message->Number = question->Number;
    message->TextPlace = textPlace;
    message->SidPlace = sidPlace;
    message->SidBytes = (DWORD)question->User.SidBytes;
    ExWmiCopyBytes(message->Language, question->Language, TextBytes(question->Language));
    ExWmiCopyBytes((BYTE *)message + textPlace, question->Text, TextBytes(question->Text));
    ExWmiCopyBytes((BYTE *)message + sidPlace, question->User.Sid, message->SidBytes);
    isWritten = Write(program, message, bytes);
    Give(message);
    return isWritten;
}

static BOOL AskQuestions(PIPE_PROGRAM *program)
{
    QUESTION *question;
    while ((question = TakeQuestion(&program->Link)) != NULL) {
        question->Number = ++program->QuestionCount;
        question->Next = program->Asked;
        program->Asked = question;
        if (!WriteQuestion(program, question)) return FALSE;
    }
    return TRUE;
}

/* FALSE: nobody has asked that. */
static BOOL TakeAnswer(PIPE_PROGRAM *program, DWORD number, HRESULT answer)
{
    QUESTION **at, *question;
    for (at = &program->Asked; *at != NULL && (*at)->Number != number; at = &(*at)->Next) { }
    question = *at;
    if (question == NULL) return FALSE;
    *at = question->Next;
    AnswerQuestion(question, answer);
    return TRUE;
}

/*---------------------------------------------------------------------------
  Its classes.
---------------------------------------------------------------------------*/
/* The sink for the events of one class. */
static WBEM_EVENT_SINK *SinkForClass(LISTENERS *listeners, LPCWSTR className)
{
    static const WCHAR beginning[] = L"SELECT * FROM ";
    DWORD beginningBytes = sizeof(beginning) - sizeof(WCHAR);
    WCHAR *query = (WCHAR *)Take(beginningBytes + TextBytes(className));
    WBEM_OBJECT_SINK *ofTheService = SinkOfTheService(listeners);
    WBEM_EVENT_SINK *eventSink = NULL, *sink = NULL;
    LPCWSTR queries[1] = { query };
    if (query != NULL && ofTheService != NULL &&
        EXWMI_SUCCEEDED(ofTheService->Methods->QueryInterface(ofTheService, &kIidEventSink, (PVOID *)&eventSink))) {
        ExWmiCopyBytes(query, beginning, beginningBytes);
        ExWmiCopyBytes((BYTE *)query + beginningBytes, className, TextBytes(className));
        if (EXWMI_FAILED(eventSink->Methods->GetRestrictedSink(eventSink, 1, queries, NULL, &sink))) sink = NULL;
        eventSink->Methods->Release(eventSink);
    }
    if (ofTheService != NULL) ofTheService->Methods->Release(ofTheService);
    Give(query);
    return sink;
}

/* What WMI knows of the class, and its sink. For one that WMI does not know (yet) the next
   event tries again. */
static void PrepareClass(LISTENERS *listeners, PROGRAM_CLASS *programClass)
{
    if (programClass->Definition == NULL) {
        if (EXWMI_FAILED(TakeDefinition(listeners->Namespace, programClass->Name, &programClass->Definition))) programClass->Definition = NULL;
        else ExwbemCompleteEventClass(programClass->Definition);
    }
    if (programClass->Sink == NULL) programClass->Sink = SinkForClass(listeners, programClass->Name);
}

/* The program is told of a class when that is new, or has changed. */
static BOOL TellOfClass(PIPE_PROGRAM *program, DWORD number)
{
    PROGRAM_CLASS *programClass = &program->Classes[number];
    BOOL isWanted;
    PrepareClass(program->Link.Listeners, programClass);
    isWanted = IsListenedTo(program->Link.Listeners, programClass->Name, programClass->Definition);
    if (programClass->IsToldOf && isWanted == programClass->IsWanted) return TRUE;
    programClass->IsWanted = isWanted;
    programClass->IsToldOf = TRUE;
    return WriteNumber(program, PIPE_CLASS_STATE, number, (DWORD)isWanted);
}

/* `name` ends within the message. */
static BOOL AddClass(PIPE_PROGRAM *program, LPCWSTR name)
{
    if (program->ClassCount == program->ClassRoom) {
        DWORD room = program->ClassRoom != 0 ? program->ClassRoom * 2 : 16;
        PROGRAM_CLASS *larger = room <= CLASSES_AT_MOST ? (PROGRAM_CLASS *)Take(room * sizeof(*larger)) : NULL;
        if (larger == NULL) return FALSE;
        if (program->Classes != NULL) ExWmiCopyBytes(larger, program->Classes, program->ClassCount * sizeof(*larger));
        Give(program->Classes);
        program->Classes = larger;
        program->ClassRoom = room;
    }
    program->Classes[program->ClassCount].Name = SysAllocString(name);
    if (program->Classes[program->ClassCount].Name == NULL) return FALSE;
    program->ClassCount++;
    return TellOfClass(program, program->ClassCount - 1);
}

/* Something has changed. The classes come first: with a query the program may send at once.
   The mark comes back when the program has taken in all of it. */
static BOOL TellNews(PIPE_PROGRAM *program)
{
    DWORD changes = ChangesOf(program->Link.Listeners), number;
    QUERY_NEWS news;
    BOOL isWritten = TRUE;
    program->HasNews = FALSE;
    if (!AskQuestions(program)) return FALSE;
    for (number = 0; number < program->ClassCount; number++) if (!TellOfClass(program, number)) return FALSE;
    while (isWritten && NextToTell(&program->Link, &news)) {
        isWritten = news.Text != NULL && news.Language != NULL ? WriteQuery(program, news.Id, news.Language, news.Text)
                                                               : WriteNumber(program, PIPE_QUERY_ENDS, news.Id, 0);
        ForgetNews(&news);
    }
    return isWritten && WriteNumber(program, PIPE_MARK, changes, 0);
}

/*---------------------------------------------------------------------------
  What it sends.
---------------------------------------------------------------------------*/
/* Whether the one who has the other end may give the provider's events. Known only after the
   first bytes have been read. */
static BOOL MayStay(PIPE_PROGRAM *program)
{
    HANDLE token = NULL;
    BOOL mayStay;
    if (program->Link.Listeners->Registration == NULL || !ImpersonateNamedPipeClient(program->Pipe)) return FALSE;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token)) token = NULL;
    RevertToSelf();
    if (token == NULL) return FALSE;
    mayStay = EXWMI_SUCCEEDED(CheckRightToProvide(program->Link.Listeners->Registration, token));
    CloseHandle(token);
    return mayStay;
}

/* A new query's events are let through a moment after the program has heard of it. */
static void AwaitOpening(const PIPE_PROGRAM *program, const PROGRAM_CLASS *programClass)
{
    const LISTENERS *listeners = program->Link.Listeners;
    while (GetTickCount() - listeners->LastQueryTime < OPENING_WAIT_MS && !program->Link.IsOver &&
           programClass->Sink->Methods->IsActive(programClass->Sink) != S_OK_) WaitForSingleObject(program->Writing.Done, OPENING_LOOK_MS);
}

/* An event nobody can have is lost, as on Windows XP: the program has been told that it is
   sent. FALSE: it is none. */
static BOOL TakeEvent(PIPE_PROGRAM *program, const PIPE_EVENT_MESSAGE *message)
{
    PROGRAM_CLASS *programClass;
    WBEM_OBJECT *event;
    if (message->Head.Bytes < PIPE_EVENT_BYTES || message->ClassNumber >= program->ClassCount ||
        !IsEventData(&message->Data, message->Head.Bytes - PIPE_EVENT_BYTES)) return FALSE;
    programClass = &program->Classes[message->ClassNumber];
    PrepareClass(program->Link.Listeners, programClass);
    if (programClass->Definition == NULL || programClass->Sink == NULL) return TRUE;
    if (EXWMI_FAILED(MakeEventObject(program->Link.Listeners->Namespace, programClass->Definition, &message->Data, &event))) return TRUE;
    AwaitOpening(program, programClass);
    programClass->Sink->Methods->Indicate(programClass->Sink, 1, &event);
    event->Methods->Release(event);
    return TRUE;
}

/* The message has a zero behind it. FALSE: the program does not keep to the rules, or may
   not be here. */
static BOOL TakeMessage(PIPE_PROGRAM *program, const PIPE_HEAD *head)
{
    const PIPE_NUMBER *number = (const PIPE_NUMBER *)head;
    if (!program->IsAdmitted) {
        program->IsAdmitted = head->Kind == PIPE_HELLO && head->Bytes >= sizeof(*number) && number->Number == PIPE_VERSION && MayStay(program);
        return program->IsAdmitted && TellNews(program);
    }
    switch (head->Kind) {
    case PIPE_CLASS: return AddClass(program, (LPCWSTR)(head + 1));
    case PIPE_EVENT: return TakeEvent(program, (const PIPE_EVENT_MESSAGE *)head);
    case PIPE_HEARD:
        if (head->Bytes < sizeof(*number)) return FALSE;
        LinkKnows(&program->Link, number->Number);
        return TRUE;
    case PIPE_ANSWER: return head->Bytes >= sizeof(*number) && TakeAnswer(program, number->Number, (HRESULT)number->More);
    default: return FALSE;
    }
}

/* One message after the other, each taken out first. */
static BOOL TakeMessages(PIPE_PROGRAM *program)
{
    DWORD place = 0;
    BOOL isGood = TRUE;
    while (isGood && program->ArrivedBytes - place >= sizeof(PIPE_HEAD)) {
        DWORD bytes = ((const PIPE_HEAD *)(program->Arrived + place))->Bytes;
        PIPE_HEAD *message;
        if (bytes < sizeof(PIPE_HEAD) || bytes > PIPE_MESSAGE_BYTES_AT_MOST || (bytes & 7) != 0) return FALSE;
        if (bytes > program->ArrivedBytes - place) break;       /* the rest is on its way */
        message = (PIPE_HEAD *)Take(bytes + sizeof(WCHAR));
        if (message == NULL) return FALSE;
        ExWmiCopyBytes(message, program->Arrived + place, bytes);
        place += bytes;
        isGood = TakeMessage(program, message) && !program->Link.IsOver;
        if (isGood && program->HasNews) isGood = TellNews(program);
        Give(message);
    }
    if (place != 0) {
        program->ArrivedBytes -= place;
        ExWmiCopyBytes(program->Arrived, program->Arrived + place, program->ArrivedBytes);
    }
    return isGood;
}

static void ReleaseProgram(PIPE_PROGRAM *program)
{
    DWORD number, bytes;
    while (program->Asked != NULL) TakeAnswer(program, program->Asked->Number, PROGRAM_IS_GONE);
    CancelIo(program->Pipe);
    if (program->IsReading) GetOverlappedResult(program->Pipe, &program->Reading, &bytes, TRUE);
    if (program->IsWriting) GetOverlappedResult(program->Pipe, &program->Writing, &bytes, TRUE);
    CloseHandle(program->Pipe);
    if (program->Reading.Done != NULL) CloseHandle(program->Reading.Done);
    if (program->Writing.Done != NULL) CloseHandle(program->Writing.Done);
    for (number = 0; number < program->ClassCount; number++) {
        PROGRAM_CLASS *programClass = &program->Classes[number];
        if (programClass->Sink != NULL) programClass->Sink->Methods->Release(programClass->Sink);
        if (programClass->Definition != NULL) programClass->Definition->Methods->Release(programClass->Definition);
        SysFreeString(programClass->Name);
    }
    Give(program->Classes);
    Give(program->Arrived);
}

static DWORD WINAPI WorkWithPipe(PVOID parameter)
{
    PIPE_PROGRAM *program = (PIPE_PROGRAM *)parameter;
    HANDLE either[2] = { program->Link.Changed, program->Reading.Done };
    BOOL goesOn;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    goesOn = BeginReading(program);
    while (goesOn) {
        if (WaitForMultipleObjects(2, either, FALSE, INFINITE_) != WAIT_OBJECT_0_) goesOn = TakeWhatWasRead(program) & TakeMessages(program);
        else goesOn = !program->Link.IsOver && (!program->IsAdmitted || TellNews(program));
    }
    ReleaseProgram(program);
    EndLink(&program->Link);                                    /* frees it */
    CoUninitialize();
    InterlockedDecrement(&g_programsAtWork);
    return 0;
}

/*---------------------------------------------------------------------------
  The pipe.
---------------------------------------------------------------------------*/
struct _PIPE_SERVER {
    LISTENERS *Listeners;                       /* which it is a part of                                */
    WCHAR      PipeName[EVENT_NAME_CHARACTERS];
    HANDLE     Ready;                           /* the event the programs wait for                      */
    HANDLE     Stop, Thread;
};

static HANDLE MakeNamedEvent(LPCWSTR name)
{
    SECURITY_ATTRIBUTES_ security = { sizeof(security), NULL, FALSE };
    HANDLE event;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(EVENT_READY_SECURITY, SDDL_REVISION_1_, &security.Descriptor, NULL)) return NULL;
    event = CreateEventW(&security, TRUE, FALSE, name);         /* a program may have made it already */
    LocalFree(security.Descriptor);
    return event;
}

static HANDLE MakePipe(LPCWSTR name)
{
    SECURITY_ATTRIBUTES_ security = { sizeof(security), NULL, FALSE };
    HANDLE pipe;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(kPipeSecurity, SDDL_REVISION_1_, &security.Descriptor, NULL)) return INVALID_HANDLE_VALUE_;
    pipe = CreateNamedPipeW(name, PIPE_OPEN_MODE, 0, PIPE_UNLIMITED_INSTANCES_, PIPE_QUOTA_BYTES, PIPE_QUOTA_BYTES, 0, &security);
    LocalFree(security.Descriptor);
    return pipe;
}

/* A program has connected: it gets a thread, which has the pipe from now on. */
static void Welcome(LISTENERS *listeners, HANDLE pipe)
{
    PIPE_PROGRAM *program = (PIPE_PROGRAM *)Take(sizeof(*program));
    if (program == NULL) {
        CloseHandle(pipe);
        return;
    }
    program->Pipe = pipe;
    program->Reading.Done = CreateEventW(NULL, TRUE, FALSE, NULL);
    program->Writing.Done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (program->Reading.Done != NULL && program->Writing.Done != NULL && StartLink(listeners, &program->Link, WorkWithPipe)) return;
    ReleaseProgram(program);
    Give(program);
}

/* The next pipe is there before the program that has connected is looked at: another one finds
   it. */
static DWORD WINAPI AwaitPrograms(PVOID parameter)
{
    PIPE_SERVER *server = (PIPE_SERVER *)parameter;
    OVERLAPPED_ connecting = { .Done = CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE either[2] = { server->Stop, connecting.Done };
    HANDLE pipe = INVALID_HANDLE_VALUE_;
    DWORD bytes;
    while (connecting.Done != NULL) {
        HANDLE connected = INVALID_HANDLE_VALUE_;
        if (pipe != INVALID_HANDLE_VALUE_) {
            BOOL isConnected = ConnectNamedPipe(pipe, &connecting);
            DWORD error = isConnected ? 0 : GetLastError();
            if (error == ERROR_IO_PENDING_) {
                if (WaitForMultipleObjects(2, either, FALSE, INFINITE_) == WAIT_OBJECT_0_) {
                    CancelIo(pipe);
                    GetOverlappedResult(pipe, &connecting, &bytes, TRUE);
                    break;
                }
                isConnected = GetOverlappedResult(pipe, &connecting, &bytes, FALSE);
            }
            if (isConnected || error == ERROR_PIPE_CONNECTED_) connected = pipe;
            else CloseHandle(pipe);                             /* it has gone away again */
        }
        pipe = MakePipe(server->PipeName);
        if (connected != INVALID_HANDLE_VALUE_) Welcome(server->Listeners, connected);
        if (WaitForSingleObject(server->Stop, pipe != INVALID_HANDLE_VALUE_ ? 0 : PIPE_RETRY_MS) == WAIT_OBJECT_0_) break;
        SetEvent(server->Ready);
    }
    if (pipe != INVALID_HANDLE_VALUE_) CloseHandle(pipe);
    if (connecting.Done != NULL) CloseHandle(connecting.Done);
    return 0;
}

PIPE_SERVER *StartPipeServer(LISTENERS *listeners)
{
    WCHAR readyName[EVENT_NAME_CHARACTERS];
    PIPE_SERVER *server = (PIPE_SERVER *)Take(sizeof(*server));
    if (server == NULL) return NULL;
    server->Listeners = listeners;
    MakeEventName(server->PipeName, EVENT_PIPE_NAME, listeners->Scope, listeners->Provider);
    MakeEventName(readyName, EVENT_READY_NAME, listeners->Scope, listeners->Provider);
    server->Ready = MakeNamedEvent(readyName);
    server->Stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (server->Ready != NULL && server->Stop != NULL) server->Thread = CreateThread(NULL, 0, AwaitPrograms, server, 0, NULL);
    if (server->Thread != NULL) return server;
    ReleasePipeServer(server);
    return NULL;
}

void EndPipeServer(PIPE_SERVER *server, BOOL isLast)
{
    if (isLast) ResetEvent(server->Ready);                      /* first: a program that loses its pipe waits for it again */
    SetEvent(server->Stop);
    WaitForSingleObject(server->Thread, INFINITE_);
    if (isLast) ResetEvent(server->Ready);                      /* the thread may just have set it */
}

void ReleasePipeServer(PIPE_SERVER *server)
{
    if (server == NULL) return;
    if (server->Thread != NULL) CloseHandle(server->Thread);
    if (server->Stop != NULL) CloseHandle(server->Stop);
    if (server->Ready != NULL) CloseHandle(server->Ready);
    Give(server);
}

/* Each program has a handle to the event, this server another one. */
DWORD ProgramsOf(const PIPE_SERVER *server)
{
    struct { DWORD Attributes, Access, HandleCount, PointerCount, Reserved[10]; } basic;        /* OBJECT_BASIC_INFORMATION */
    if (NtQueryObject(server->Ready, 0, &basic, sizeof(basic), NULL) < 0 || basic.HandleCount == 0) return 0;
    return basic.HandleCount - 1;
}
