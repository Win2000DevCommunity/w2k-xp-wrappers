/*===========================================================================
  exncobjapi_source.c -- a program's connection to WMI: the events that wait to be
                         sent, the thread that sends them, and what the program is
                         told about those who listen.

  WHAT WINDOWS XP DOES (ncobjapi.dll 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
  The library works without COM in the program. WmiEventSourceConnect always succeeds
  and starts a thread that waits until WMI has loaded the provider ncprov.dll for the
  program's registration; then the two are joined by a pipe. Until then every event
  counts as wanted and stays in the buffer (128 KB when the program names no size);
  what does not fit is refused. Afterwards the provider sends the queries, with the
  names of the classes each is about, and the library
      - knows which event objects are active;
      - calls the program back: ESM_START_SENDING_EVENTS, ESM_NEW_QUERY,
        ESM_CANCEL_QUERY, ESM_STOP_SENDING_EVENTS.
  Events go into the pipe at once, or, when the program wants that ("batched"), as
  soon as the buffer is full or the first of them has waited long enough (1 second
  when the program names no time).

  HOW IT IS DONE HERE
  -------------------
  The same for the program, over ExWrapper's support for programs with a provider of
  their own (modules/exwbem/exwbem_registrar.c): the source's thread, and only that,
  uses COM. It registers an event provider, IWbemDecoupledBasicEventProvider, and
  makes and hands over the WMI objects. The program's own threads never do -- they
  may belong to any apartment or none.
  A class is wanted when it, or one it is derived from, is what a query names behind
  FROM; Windows XP's provider sends the names of all these classes.
  The service says that there is a query before it lets the query's events through. A
  program may send its first event as soon as it hears of the query: the thread waits a
  moment then, until the class's sink says that it is open.
  The registration is tried again and again when WMI does not have it yet: a program
  may run before its classes are installed.
===========================================================================*/
#include "excore.h"
#include "exncobjapi.h"
#include "exwmidecoupled.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL all, DWORD milliseconds);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID attributes, SIZE_T stackSize, THREAD_ROUTINE routine, PVOID parameter,
                                                  DWORD flags, PDWORD threadId);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR fileName, DWORD size);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) void    WINAPI FreeLibraryAndExitThread(HMODULE module, DWORD exitCode);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);
__declspec(dllimport) void    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);

#define COINIT_MULTITHREADED_           0x0u
#define CLSCTX_INPROC_SERVER_           1u
#define INFINITE_                       0xFFFFFFFFu
#define WAIT_OBJECT_0_                  0u
#define USUAL_BUFFER_BYTES              0x20000u        /* Windows XP's */
#define USUAL_LATENCY_MS                1000u
#define FIRST_RETRY_MS                  1000u           /* the registration, each time twice as long ... */
#define LAST_RETRY_MS                   60000u          /* ... up to this                                */
#define CLOSE_WAIT_MS                   30000u          /* for the last events and the end of the registration */
#define OPENING_WAIT_MS                 3000u           /* for a new query's events to be let through */
#define OPENING_LOOK_MS                 20u

/*---------------------------------------------------------------------------
  Windows XP's IWbemDecoupledBasicEventProvider.
---------------------------------------------------------------------------*/
typedef struct _EVENT_REGISTRAR EVENT_REGISTRAR;
typedef struct {
    EXWMI_UNKNOWN_METHODS(EVENT_REGISTRAR);
    HRESULT (WINAPI *Register)(EVENT_REGISTRAR *self, LONG flags, PVOID context, LPCWSTR user, LPCWSTR locale, LPCWSTR scope,
                               LPCWSTR registration, PVOID provider);
    HRESULT (WINAPI *UnRegister)(EVENT_REGISTRAR *self);
    HRESULT (WINAPI *GetSink)(EVENT_REGISTRAR *self, LONG flags, PVOID context, WBEM_OBJECT_SINK **sink);
    HRESULT (WINAPI *GetService)(EVENT_REGISTRAR *self, LONG flags, PVOID context, WBEM_SERVICES **services);
} EVENT_REGISTRAR_METHODS;
struct _EVENT_REGISTRAR { const EVENT_REGISTRAR_METHODS *Methods; };

static const EXWMI_GUID kRegistrarClass =     { 0xF5F75737, 0x2843, 0x4F22, { 0x93, 0x3D, 0xC7, 0x6A, 0x97, 0xCD, 0xA6, 0x2F } };
static const EXWMI_GUID kRegistrarInterface = { 0x86336D20, 0xCA11, 0x4786, { 0x9E, 0xF1, 0xBC, 0x8A, 0x94, 0x6B, 0x42, 0xFC } };
static const EXWMI_GUID kIidUnknown =         EXWMI_IID_UNKNOWN;
static const EXWMI_GUID kIidEventProvider =   EXWMI_IID_EVENT_PROVIDER;
static const EXWMI_GUID kIidQuerySink =       EXWMI_IID_EVENT_QUERY_SINK;
static const EXWMI_GUID kIidEventSink =       EXWMI_IID_WBEM_EVENT_SINK;

/*---------------------------------------------------------------------------
  A source.
---------------------------------------------------------------------------*/
struct _EVENT_CLASS {
    EVENT_CLASS     *Next;
    BOOL             IsWanted;
    WBEM_OBJECT     *Definition;                /* the thread's: NULL as long as WMI does not know it    */
    WBEM_EVENT_SINK *Sink;                      /* ... for events of this class; NULL as long            */
    WCHAR            Name[1];
};

typedef struct _QUERY {                         /* somebody listens */
    struct _QUERY *Next;
    DWORD          Id;
    WCHAR          ClassName[1];                /* what stands behind FROM */
} QUERY;

struct _SOURCE {
    WBEM_EVENT_PROVIDER   Events;               /* what the registrar gets                               */
    WBEM_QUERY_SINK       Queries;
    LONG volatile         References;           /* the program's, its event objects', the thread's, COM's */
    CRITICAL_SECTION_     Lock;
    /* what the program has said */
    BSTR                  Namespace, Provider;
    BOOL                  IsBatched;
    DWORD                 BufferBytes, Latency;
    PVOID                 User;
    EVENT_SOURCE_CALLBACK Callback;
    /* the queue */
    EVENT_DATA           *First, *Last;
    DWORD                 QueuedBytes;
    HANDLE                Filled;               /* there are events                                      */
    HANDLE                Crowded;              /* somebody waits for room                               */
    HANDLE                HasRoom;              /* stays set while there is some                         */
    /* the thread */
    HANDLE                Thread, Stop;
    DWORD volatile        TellingThreadId;      /* one that is in the program's callback                */
    BOOL volatile         IsConnected, IsClosed;
    EVENT_REGISTRAR      *Registrar;
    WBEM_EVENT_SINK      *Sink;
    WBEM_SERVICES        *Services;
    /* what is asked for */
    EVENT_CLASS          *Classes;              /* none ever goes: the event objects point to them       */
    QUERY                *Asked;
    DWORD volatile        LastQueryTime;        /* of the newest one                                     */
};
#define SOURCE_OF(field, self) ((SOURCE *)((BYTE *)(self) - __builtin_offsetof(SOURCE, field)))

void HoldSource(SOURCE *source) { InterlockedIncrement(&source->References); }

void LetSourceGo(SOURCE *source)
{
    EVENT_CLASS *eventClass, *nextClass;
    EVENT_DATA *data, *nextData;
    QUERY *query, *nextQuery;
    if (InterlockedDecrement(&source->References) != 0) return;
    for (eventClass = source->Classes; eventClass != NULL; eventClass = nextClass) {
        nextClass = eventClass->Next;
        Give(eventClass);                                       /* the thread has released its objects */
    }
    for (data = source->First; data != NULL; data = nextData) {
        nextData = data->Next;
        ReleaseEventData(data);
    }
    for (query = source->Asked; query != NULL; query = nextQuery) {
        nextQuery = query->Next;
        Give(query);
    }
    if (source->Filled != NULL) CloseHandle(source->Filled);
    if (source->Crowded != NULL) CloseHandle(source->Crowded);
    if (source->HasRoom != NULL) CloseHandle(source->HasRoom);
    if (source->Stop != NULL) CloseHandle(source->Stop);
    if (source->Thread != NULL) CloseHandle(source->Thread);
    SysFreeString(source->Namespace);
    SysFreeString(source->Provider);
    DeleteCriticalSection(source->Lock);
    Give(source);
}

/* The program is told something. The host has one thread for each program: it is told one
   thing after the other. */
static void Tell(SOURCE *source, EVENT_SOURCE_MSG message, PVOID data)
{
    if (source->Callback == NULL) return;
    source->TellingThreadId = GetCurrentThreadId();
    source->Callback(source, message, source->User, data);
    source->TellingThreadId = 0;
}

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
/* The source's lock is held. */
static void LookWhetherWanted(const SOURCE *source, EVENT_CLASS *eventClass)
{
    const QUERY *query;
    for (query = source->Asked; query != NULL; query = query->Next) {
        if (lstrcmpiW(query->ClassName, eventClass->Name) == 0) break;
        if (eventClass->Definition != NULL && eventClass->Definition->Methods->InheritsFrom(eventClass->Definition, query->ClassName) == S_OK_) break;
    }
    eventClass->IsWanted = query != NULL;
}

/* The queries have changed. */
static void LookAtClasses(SOURCE *source)
{
    EVENT_CLASS *eventClass;
    EnterCriticalSection(source->Lock);
    for (eventClass = source->Classes; eventClass != NULL; eventClass = eventClass->Next) LookWhetherWanted(source, eventClass);
    LeaveCriticalSection(source->Lock);
}

/* The sink for the events of one class. */
static WBEM_EVENT_SINK *SinkForClass(SOURCE *source, LPCWSTR className)
{
    static const WCHAR beginning[] = L"SELECT * FROM ";
    DWORD beginningBytes = sizeof(beginning) - sizeof(WCHAR);
    WCHAR *query = (WCHAR *)Take(beginningBytes + TextBytes(className));
    WBEM_EVENT_SINK *sink = NULL;
    LPCWSTR queries[1];
    if (query == NULL) return NULL;
    CopyBytes(query, beginning, beginningBytes);
    CopyBytes((BYTE *)query + beginningBytes, className, TextBytes(className));
    queries[0] = query;
    if (EXWMI_FAILED(source->Sink->Methods->GetRestrictedSink(source->Sink, 1, queries, NULL, &sink))) sink = NULL;
    Give(query);
    return sink;
}

/* The thread's part of a class: what WMI knows of it, and its sink. For one that WMI does
   not know (yet) the next event tries again. */
static void PrepareClass(SOURCE *source, EVENT_CLASS *eventClass)
{
    WBEM_OBJECT *definition = NULL;
    if (eventClass->Definition != NULL && eventClass->Sink != NULL) return;
    if (eventClass->Definition == NULL && EXWMI_FAILED(TakeDefinition(source->Services, eventClass->Name, &definition))) definition = NULL;
    if (eventClass->Sink == NULL) eventClass->Sink = SinkForClass(source, eventClass->Name);
    EnterCriticalSection(source->Lock);
    if (definition != NULL) eventClass->Definition = definition;
    LookWhetherWanted(source, eventClass);
    LeaveCriticalSection(source->Lock);
}

static void PrepareClasses(SOURCE *source)
{
    EVENT_CLASS *eventClass;
    EnterCriticalSection(source->Lock);                         /* others are put in front: the rest of the list stays */
    eventClass = source->Classes;
    LeaveCriticalSection(source->Lock);
    for (; eventClass != NULL; eventClass = eventClass->Next) PrepareClass(source, eventClass);
}

EVENT_CLASS *ClassOfSource(SOURCE *source, LPCWSTR className)
{
    EVENT_CLASS *eventClass;
    EnterCriticalSection(source->Lock);
    for (eventClass = source->Classes; eventClass != NULL && lstrcmpiW(eventClass->Name, className) != 0; eventClass = eventClass->Next) { }
    if (eventClass == NULL && (eventClass = (EVENT_CLASS *)Take(sizeof(*eventClass) + TextBytes(className))) != NULL) {
        CopyBytes(eventClass->Name, className, TextBytes(className));
        eventClass->IsWanted = TRUE;                            /* until the thread has looked */
        eventClass->Next = source->Classes;
        source->Classes = eventClass;
        SetEvent(source->Filled);
    }
    LeaveCriticalSection(source->Lock);
    return eventClass;
}

BOOL IsClassWanted(SOURCE *source, const EVENT_CLASS *eventClass)
{
    return !source->IsClosed && (!source->IsConnected || eventClass->IsWanted);
}

/*---------------------------------------------------------------------------
  The provider: what the listeners want.
---------------------------------------------------------------------------*/
static HRESULT SourceInterface(SOURCE *source, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidEventProvider)) *object = &source->Events;
    else if (ExWmiSameGuid(interfaceId, &kIidQuerySink)) *object = &source->Queries;
    else return E_NOINTERFACE_;
    HoldSource(source);
    return S_OK_;
}

static HRESULT WINAPI EventsQueryInterface(WBEM_EVENT_PROVIDER *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return SourceInterface(SOURCE_OF(Events, self), interfaceId, object);
}
static HRESULT WINAPI QueriesQueryInterface(WBEM_QUERY_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return SourceInterface(SOURCE_OF(Queries, self), interfaceId, object);
}
static ULONG WINAPI EventsAddRef(WBEM_EVENT_PROVIDER *self) { return (ULONG)InterlockedIncrement(&SOURCE_OF(Events, self)->References); }
static ULONG WINAPI QueriesAddRef(WBEM_QUERY_SINK *self)    { return (ULONG)InterlockedIncrement(&SOURCE_OF(Queries, self)->References); }
static ULONG WINAPI EventsRelease(WBEM_EVENT_PROVIDER *self) { LetSourceGo(SOURCE_OF(Events, self)); return 0; }
static ULONG WINAPI QueriesRelease(WBEM_QUERY_SINK *self)    { LetSourceGo(SOURCE_OF(Queries, self)); return 0; }

/* The registrar's own sink gets the events. */
static HRESULT WINAPI EventsProvideEvents(WBEM_EVENT_PROVIDER *self, WBEM_OBJECT_SINK *sink, LONG flags)
{
    (void)sink; (void)flags;
    LookAtClasses(SOURCE_OF(Events, self));
    return S_OK_;
}

static BOOL IsBlank(WCHAR character)
{
    return character == ' ' || character == '\t' || character == '\r' || character == '\n';
}

/* The class a query names, "... FROM Class ...", as a query of its own; NULL without memory. */
static QUERY *TakeQuery(DWORD id, LPCWSTR text)
{
    static const WCHAR from[] = L"FROM";
    DWORD length = 0, matched = 0;
    BOOL isWordsBeginning = TRUE;
    QUERY *query;
    for (; *text != 0; text++) {
        if (matched == 4 && IsBlank(*text)) break;
        if (matched < 4 && (matched != 0 || isWordsBeginning) && (*text & ~0x20) == from[matched]) matched++;
        else matched = 0;
        isWordsBeginning = IsBlank(*text) || *text == ',';
    }
    while (IsBlank(*text)) text++;
    while (text[length] != 0 && !IsBlank(text[length])) length++;
    query = (QUERY *)Take(sizeof(*query) + length * sizeof(WCHAR));
    if (query == NULL) return NULL;
    query->Id = id;
    CopyBytes(query->ClassName, text, length * sizeof(WCHAR));  /* Take gives zeros: the end is there */
    return query;
}

/* The place of a query in the list, with NULL in it when there is none of that number. */
static QUERY **PlaceOfQuery(SOURCE *source, DWORD id)
{
    QUERY **place;
    for (place = &source->Asked; *place != NULL && (*place)->Id != id; place = &(*place)->Next) { }
    return place;
}

static HRESULT WINAPI QueriesNewQuery(WBEM_QUERY_SINK *self, DWORD id, LPWSTR language, LPWSTR text)
{
    SOURCE *source = SOURCE_OF(Queries, self);
    ES_NEW_QUERY told = { id, language, text };
    QUERY *query = TakeQuery(id, text), **place;
    BOOL isFirst;
    if (query == NULL) return WBEM_E_OUT_OF_MEMORY_;
    EnterCriticalSection(source->Lock);
    isFirst = source->Asked == NULL;
    place = PlaceOfQuery(source, id);
    if (*place == NULL) {
        *place = query;
        query = NULL;
    }
    source->LastQueryTime = GetTickCount();
    LeaveCriticalSection(source->Lock);
    Give(query);                                                /* the service has said it again */
    LookAtClasses(source);                                      /* before the program hears of it: it may send at once */
    if (isFirst) Tell(source, ESM_START_SENDING_EVENTS, NULL);
    Tell(source, ESM_NEW_QUERY, &told);
    return S_OK_;
}

static HRESULT WINAPI QueriesCancelQuery(WBEM_QUERY_SINK *self, DWORD id)
{
    SOURCE *source = SOURCE_OF(Queries, self);
    ES_CANCEL_QUERY told = { id };
    QUERY **place, *query;
    BOOL isLast;
    EnterCriticalSection(source->Lock);
    place = PlaceOfQuery(source, id);
    query = *place;
    if (query != NULL) *place = query->Next;
    isLast = source->Asked == NULL;
    LeaveCriticalSection(source->Lock);
    if (query == NULL) return S_OK_;
    Give(query);
    LookAtClasses(source);
    Tell(source, ESM_CANCEL_QUERY, &told);
    if (isLast) Tell(source, ESM_STOP_SENDING_EVENTS, NULL);
    return S_OK_;
}

static const WBEM_EVENT_PROVIDER_METHODS kEventsMethods = { EventsQueryInterface, EventsAddRef, EventsRelease, EventsProvideEvents };
static const WBEM_QUERY_SINK_METHODS kQueriesMethods = {
    QueriesQueryInterface, QueriesAddRef, QueriesRelease, QueriesNewQuery, QueriesCancelQuery
};

/*---------------------------------------------------------------------------
  The thread.
---------------------------------------------------------------------------*/
static HRESULT Connect(SOURCE *source)
{
    WBEM_OBJECT_SINK *sink = NULL;
    HRESULT result = CoCreateInstance(&kRegistrarClass, NULL, CLSCTX_INPROC_SERVER_, &kRegistrarInterface, (PVOID *)&source->Registrar);
    if (EXWMI_FAILED(result)) {
        source->Registrar = NULL;
        return result;
    }
    result = source->Registrar->Methods->Register(source->Registrar, 0, NULL, NULL, NULL, source->Namespace, source->Provider, &source->Events);
    if (EXWMI_SUCCEEDED(result)) {
        result = source->Registrar->Methods->GetSink(source->Registrar, 0, NULL, &sink);
        if (EXWMI_SUCCEEDED(result)) result = sink->Methods->QueryInterface(sink, &kIidEventSink, (PVOID *)&source->Sink);
        if (EXWMI_SUCCEEDED(result)) result = source->Registrar->Methods->GetService(source->Registrar, 0, NULL, &source->Services);
        ReleaseUnknown(sink);
        if (EXWMI_FAILED(result)) source->Registrar->Methods->UnRegister(source->Registrar);
    }
    if (EXWMI_FAILED(result)) {
        ReleaseUnknown(source->Services);
        ReleaseUnknown(source->Sink);
        ReleaseUnknown(source->Registrar);
        source->Services = NULL;
        source->Sink = NULL;
        source->Registrar = NULL;
        return result;
    }
    PrepareClasses(source);
    source->IsConnected = TRUE;
    return S_OK_;
}

static void Disconnect(SOURCE *source)
{
    EVENT_CLASS *eventClass;
    if (source->Registrar == NULL) return;
    source->Registrar->Methods->UnRegister(source->Registrar);
    EnterCriticalSection(source->Lock);
    for (eventClass = source->Classes; eventClass != NULL; eventClass = eventClass->Next) {
        ReleaseUnknown(eventClass->Sink);
        ReleaseUnknown(eventClass->Definition);
        eventClass->Sink = NULL;
        eventClass->Definition = NULL;
    }
    LeaveCriticalSection(source->Lock);
    ReleaseUnknown(source->Services);
    ReleaseUnknown(source->Sink);
    ReleaseUnknown(source->Registrar);
    source->Services = NULL;
    source->Sink = NULL;
    source->Registrar = NULL;
}

/* A new query's events are let through a moment after the source has heard of it. */
static void AwaitOpening(const SOURCE *source, const EVENT_CLASS *eventClass)
{
    while (eventClass->IsWanted && GetTickCount() - source->LastQueryTime < OPENING_WAIT_MS &&
           eventClass->Sink->Methods->IsActive(eventClass->Sink) != S_OK_)
        if (WaitForSingleObject(source->Stop, OPENING_LOOK_MS) == WAIT_OBJECT_0_) return;
}

/* An event nobody can have is lost, as on Windows XP: the program has been told that it is
   sent. */
static void SendNow(SOURCE *source, const EVENT_DATA *data)
{
    EVENT_CLASS *eventClass = ClassOfSource(source, ClassOfData(data));
    WBEM_OBJECT *event;
    if (eventClass == NULL) return;
    PrepareClass(source, eventClass);
    if (eventClass->Definition == NULL || eventClass->Sink == NULL) return;
    if (EXWMI_FAILED(MakeInstance(source->Services, eventClass->Definition, data, &event))) return;
    AwaitOpening(source, eventClass);
    eventClass->Sink->Methods->Indicate(eventClass->Sink, 1, &event);
    event->Methods->Release(event);
}

static void SendQueue(SOURCE *source)
{
    EVENT_DATA *data, *next;
    EnterCriticalSection(source->Lock);
    data = source->First;
    source->First = source->Last = NULL;
    source->QueuedBytes = 0;
    ResetEvent(source->Crowded);
    SetEvent(source->HasRoom);
    LeaveCriticalSection(source->Lock);
    for (; data != NULL; data = next) {
        next = data->Next;
        SendNow(source, data);
        ReleaseEventData(data);
    }
}

/* Until there is something to do; FALSE: the source is closed. */
static BOOL AwaitEvents(SOURCE *source)
{
    HANDLE work[2] = { source->Stop, source->Filled }, collected[2] = { source->Stop, source->Crowded };
    if (WaitForMultipleObjects(2, work, FALSE, INFINITE_) == WAIT_OBJECT_0_) return FALSE;
    if (source->IsBatched) WaitForMultipleObjects(2, collected, FALSE, source->Latency);        /* some more may come */
    return TRUE;
}

static DWORD WINAPI ServeSource(PVOID parameter)
{
    SOURCE *source = (SOURCE *)parameter;
    HRESULT apartment = CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    DWORD pause = 0;
    HMODULE module;
    while (EXWMI_SUCCEEDED(apartment) && !source->IsConnected && WaitForSingleObject(source->Stop, pause) != WAIT_OBJECT_0_) {
        if (EXWMI_SUCCEEDED(Connect(source))) break;
        pause = pause == 0 ? FIRST_RETRY_MS : pause * 2 < LAST_RETRY_MS ? pause * 2 : LAST_RETRY_MS;
    }
    if (source->IsConnected) {
        while (AwaitEvents(source)) {
            PrepareClasses(source);
            SendQueue(source);
        }
        SendQueue(source);                                      /* what the program has sent before it closed the source */
        Disconnect(source);
    }
    if (EXWMI_SUCCEEDED(apartment)) CoUninitialize();
    module = g_module;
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
    source->Events.Methods = &kEventsMethods;
    source->Queries.Methods = &kQueriesMethods;
    source->References = 1;
    InitializeCriticalSection(source->Lock);
    source->Namespace = SysAllocString(namespaceName);
    source->Provider = SysAllocString(provider);
    source->IsBatched = isBatched;
    source->BufferBytes = isBatched && bufferBytes != 0 ? bufferBytes : USUAL_BUFFER_BYTES;
    source->Latency = latency != 0 ? latency : USUAL_LATENCY_MS;
    source->User = user;
    source->Callback = callback;
    source->Filled = CreateEventW(NULL, FALSE, FALSE, NULL);
    source->Crowded = CreateEventW(NULL, TRUE, FALSE, NULL);
    source->HasRoom = CreateEventW(NULL, TRUE, TRUE, NULL);
    source->Stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (source->Namespace != NULL && source->Provider != NULL && source->Filled != NULL && source->Crowded != NULL &&
        source->HasRoom != NULL && source->Stop != NULL && StartThread(source)) return source;
    LetSourceGo(source);
    return NULL;
}

/* From the callback it is only begun: the provider cannot be taken back before that has
   returned. */
void CloseSource(SOURCE *source)
{
    source->IsClosed = TRUE;                                    /* its event objects are not active any more */
    SetEvent(source->HasRoom);
    SetEvent(source->Stop);
    if (GetCurrentThreadId() != source->TellingThreadId) WaitForSingleObject(source->Thread, CLOSE_WAIT_MS);
}

BOOL SendEventData(SOURCE *source, EVENT_DATA *data)
{
    BOOL isTaken = FALSE, isRefused = data->Bytes > source->BufferBytes;
    while (!isTaken && !isRefused) {
        EnterCriticalSection(source->Lock);
        if (source->IsClosed) {
            isRefused = TRUE;
        } else if (data->Bytes <= source->BufferBytes - source->QueuedBytes) {
            if (source->Last != NULL) source->Last->Next = data;
            else source->First = data;
            source->Last = data;
            source->QueuedBytes += data->Bytes;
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
    if (isRefused) ReleaseEventData(data);
    return isTaken;
}
