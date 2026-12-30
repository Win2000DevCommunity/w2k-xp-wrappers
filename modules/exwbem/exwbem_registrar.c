/*===========================================================================
  exwbem_registrar.c -- Windows XP's classes with which a program registers a WMI
                        provider of its own ("decoupled"):
                            {4CFC7932-0F9D-4BEF-9C32-8EA2A6B56FCB}
                                IWbemDecoupledRegistrar
                            {F5F75737-2843-4F22-933D-C76A97CDA62F}
                                IWbemDecoupledBasicEventProvider, for a program
                                that has only events to give

  WHY
  ---
  The .NET Framework (System.Management.Instrumentation, WCF) and programs written
  for Windows XP show their state and their events in WMI with them. Windows 2000 has
  neither the classes nor anything behind them.

  WHAT WINDOWS XP DOES (wmidcprv.dll 5.1.2600.5512, read with its symbols, and its
  answers to test/xpwmiclassestest_decoupled.c)
  -----------------------------------------------------------------------
      Register      looks for the provider's registration in the namespace, puts an
                    object of its own in front of the program's, writes a reference to
                    it (CoMarshalInterface, MSHLFLAGS_TABLESTRONG) and hands that to
                    the WMI service, which starts the provider before the call
                    returns.
      UnRegister    takes it back.
      GetSink       the sink for the program's events. It is there from the start: an
                    event nobody listens for is a success and goes nowhere, and the
                    sink says that it is not active. The program may restrict it as it
                    may every sink of Windows XP's (IWbemEventSink).
      GetService    the connection to the provider's namespace.
  Two calls to one object wait for each other, two minutes at most. A program that
  lets the object go without UnRegister keeps its provider, until it ends.

  HOW IT IS DONE HERE
  -------------------
  The same, with ExWrapper's provider host behind it (include/exwmidecoupled.h;
  modules/exwmiprv/exwmiprv_clients.c). The object in front of the program's is the
  host's own for its providers (exwmiprv_provider.c, _answers.c, _events.c): an event
  provider gets Windows XP's sink from it, and it knows the queries.

  The reference is written in the apartment of the thread that calls Register, so the
  provider is called there: one that belongs to a thread with windows by that thread,
  while it waits for its messages. The provider's connection is made there, too.

  A program that ends without UnRegister: the host sees that its process is gone.
===========================================================================*/
#include "exwbem.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"
#include "../exwmiprv/exwmiprv.h"

__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID attributes, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) HANDLE  WINAPI CreateMutexW(PVOID attributes, BOOL initialOwner, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI ReleaseMutex(HANDLE mutex);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI GlobalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) LPVOID  WINAPI GlobalLock(HANDLE memory);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HANDLE memory);
__declspec(dllimport) HANDLE  WINAPI GlobalFree(HANDLE memory);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoWaitForMultipleHandles(DWORD flags, DWORD milliseconds, ULONG count, const HANDLE *handles,
                                                              PDWORD index);
__declspec(dllimport) HRESULT WINAPI CreateStreamOnHGlobal(HANDLE memory, BOOL freeAtRelease, PVOID *stream);
__declspec(dllimport) HRESULT WINAPI CoGetMarshalSizeMax(ULONG *bytes, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                                         PVOID reserved, DWORD flags);
__declspec(dllimport) HRESULT WINAPI CoMarshalInterface(PVOID stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                                        PVOID reserved, DWORD flags);
__declspec(dllimport) HRESULT WINAPI CoReleaseMarshalData(PVOID stream);
__declspec(dllimport) HRESULT WINAPI CoDisconnectObject(PVOID object, DWORD reserved);

#define CLSCTX_INPROC_SERVER_           1u
#define GMEM_MOVEABLE_ZEROED_           0x0042u
#define MSHCTX_LOCAL_                   0u
#define MSHLFLAGS_TABLESTRONG_          1u
#define COWAIT_WAITALL_                 1u              /* as Windows XP waits for its lock */
#define LOCK_WAIT_MS                    120000u
#define PROVIDER_START_MS               90000u          /* for the provider to say that it is ready */
#define WBEM_E_PROVIDER_LOAD_FAILURE_   ((HRESULT)0x80041013L)
#define WBEM_E_PROVIDER_NOT_CAPABLE_    ((HRESULT)0x80041024L)
#define WBEM_E_SHUTTING_DOWN_           ((HRESULT)0x80041033L)
#define WBEM_S_INITIALIZED_             0L              /* IWbemProviderInitSink::SetStatus */

static const EXWMI_GUID kIidRegistrar =     EXWMI_IID_DECOUPLED_REGISTRAR;
static const EXWMI_GUID kIidBasicProvider = EXWMI_IID_DECOUPLED_EVENTS;
static const EXWMI_GUID kIidProviderInit =  EXWMI_IID_PROVIDER_INIT;
static const EXWMI_GUID kIidInitSink =      EXWMI_IID_PROVIDER_INIT_SINK;
static const EXWMI_GUID kIidEventProvider = EXWMI_IID_EVENT_PROVIDER;
static const EXWMI_GUID kIidQuerySink =     EXWMI_IID_EVENT_QUERY_SINK;
static const EXWMI_GUID kIidEventSecurity = EXWMI_IID_EVENT_SECURITY;
static const EXWMI_GUID kIidObjectSink =    EXWMI_IID_WBEM_OBJECT_SINK;
static const EXWMI_GUID kIidEventSink =     EXWMI_IID_WBEM_EVENT_SINK;

static PVOID Take(SIZE_T bytes) { return ExwbemAllocateEmpty(bytes); }
static void  Give(PVOID memory) { HeapFree(GetProcessHeap(), 0, memory); }

static void ReleaseUnknown(PVOID object)
{
    if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object);
}

/* The provider's object calls the namespace itself, as the program would
   (exwmiprv_provider.c asks for these two). */
HRESULT GiveNamespace(WBEM_SERVICES *ofTheService, BOOL isInsideWmi, WBEM_SERVICES **given)
{
    (void)isInsideWmi;
    ofTheService->Methods->AddRef(ofTheService);
    *given = ofTheService;
    return S_OK_;
}

void EndNamespace(WBEM_SERVICES *given) { given->Methods->Release(given); }

/*---------------------------------------------------------------------------
  The start of the program's provider.
---------------------------------------------------------------------------*/
typedef struct {                                /* what it tells that it is ready */
    INIT_SINK     Sink;
    LONG volatile References;
    HANDLE        IsKnown;
    HRESULT       Status;
} START;

static HRESULT WINAPI StartQueryInterface(INIT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidInitSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((START *)self)->References);
    return S_OK_;
}

static ULONG WINAPI StartAddRef(INIT_SINK *self) { return (ULONG)InterlockedIncrement(&((START *)self)->References); }

static ULONG WINAPI StartRelease(INIT_SINK *self)
{
    START *start = (START *)self;
    LONG remaining = InterlockedDecrement(&start->References);
    if (remaining == 0) {
        CloseHandle(start->IsKnown);
        Give(start);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI StartSetStatus(INIT_SINK *self, LONG status, LONG flags)
{
    START *start = (START *)self;
    (void)flags;
    start->Status = status;
    SetEvent(start->IsKnown);
    return S_OK_;
}

static const INIT_SINK_METHODS kStartMethods = { StartQueryInterface, StartAddRef, StartRelease, StartSetStatus };

/* The host's call IWbemProviderInit::Initialize to the object in front of the
   provider (HOSTED_PROVIDER.Start). As on Windows XP the provider gets a context, though
   an empty one: WCF's refuses to start without. */
static HRESULT StartHere(HOSTED_PROVIDER *hosted, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale)
{
    static const EXWMI_GUID contextClass = EXWMI_CLSID_WBEM_CONTEXT, contextInterface = EXWMI_IID_WBEM_CONTEXT;
    PROVIDER_INIT *init = hosted->ProviderInit;
    WBEM_CONTEXT *context = NULL;
    START *start;
    DWORD index;
    HRESULT result = CoCreateInstance(&contextClass, NULL, CLSCTX_INPROC_SERVER_, &contextInterface, (PVOID *)&context);
    if (EXWMI_FAILED(result)) return result;
    start = (START *)Take(sizeof(*start));
    if (start == NULL) {
        ReleaseUnknown(context);
        return WBEM_E_OUT_OF_MEMORY_;
    }
    start->Sink.Methods = &kStartMethods;
    start->References = 1;
    start->IsKnown = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (start->IsKnown == NULL) {
        Give(start);
        ReleaseUnknown(context);
        return WBEM_E_OUT_OF_MEMORY_;
    }
    InterlockedIncrement(&g_liveObjects);
    result = init->Methods->Initialize(init, user, flags, namespaceName, locale, hosted->Namespace, context, &start->Sink);
    if (EXWMI_SUCCEEDED(result)) {
        if (EXWMI_FAILED(CoWaitForMultipleHandles(0, PROVIDER_START_MS, 1, &start->IsKnown, &index))) result = WBEM_E_PROVIDER_FAILURE_;
        else if (EXWMI_FAILED(start->Status)) result = start->Status;
    }
    StartRelease(&start->Sink);
    ReleaseUnknown(context);
    return result;
}

/*---------------------------------------------------------------------------
  A registration.
---------------------------------------------------------------------------*/
typedef struct {
    COM_UNKNOWN  *InFront;                      /* what the host calls            */
    BYTE         *Reference;                    /* ... and how it is reached      */
    ULONG         ReferenceBytes;
    BSTR          Id;                           /* the host's name for it         */
} REGISTRATION;

/* A stream with these bytes; COM frees them with it. */
static HRESULT MakeStream(const BYTE *bytes, DWORD count, HANDLE *memory, PVOID *stream)
{
    PVOID place;
    HRESULT result;
    *memory = GlobalAlloc(GMEM_MOVEABLE_ZEROED_, count);
    if (*memory == NULL) return E_OUTOFMEMORY_;
    if (bytes != NULL && (place = GlobalLock(*memory)) != NULL) {
        ExWmiCopyBytes(place, bytes, count);
        GlobalUnlock(*memory);
    }
    result = CreateStreamOnHGlobal(*memory, TRUE, stream);
    if (EXWMI_FAILED(result)) GlobalFree(*memory);
    return result;
}

/* A reference another process can follow, until EndReference. */
static HRESULT WriteReference(REGISTRATION *registration)
{
    HANDLE memory;
    PVOID stream, place;
    HRESULT result = CoGetMarshalSizeMax(&registration->ReferenceBytes, &kIidUnknown, registration->InFront, MSHCTX_LOCAL_, NULL,
                                         MSHLFLAGS_TABLESTRONG_);
    if (EXWMI_SUCCEEDED(result)) result = MakeStream(NULL, registration->ReferenceBytes, &memory, &stream);
    if (EXWMI_FAILED(result)) return result;
    registration->Reference = (BYTE *)Take(registration->ReferenceBytes);
    result = registration->Reference == NULL ? WBEM_E_OUT_OF_MEMORY_
           : CoMarshalInterface(stream, &kIidUnknown, registration->InFront, MSHCTX_LOCAL_, NULL, MSHLFLAGS_TABLESTRONG_);
    if (EXWMI_SUCCEEDED(result) && (place = GlobalLock(memory)) != NULL) {
        ExWmiCopyBytes(registration->Reference, place, registration->ReferenceBytes);
        GlobalUnlock(memory);
    } else if (registration->Reference != NULL) {
        Give(registration->Reference);
        registration->Reference = NULL;
    }
    ReleaseUnknown(stream);
    return result;
}

static void EndReference(REGISTRATION *registration)
{
    HANDLE memory;
    PVOID stream;
    if (registration->Reference != NULL &&
        EXWMI_SUCCEEDED(MakeStream(registration->Reference, registration->ReferenceBytes, &memory, &stream))) {
        CoReleaseMarshalData(stream);
        ReleaseUnknown(stream);
    }
    if (registration->Reference != NULL) Give(registration->Reference);
    registration->Reference = NULL;
    if (registration->InFront != NULL) {
        CoDisconnectObject(registration->InFront, 0);           /* whatever the host still has */
        ReleaseUnknown(registration->InFront);
    }
    registration->InFront = NULL;
}

/* The object in front of the program's, with a connection to its namespace. */
static HRESULT PutInFront(REGISTRATION *registration, LPCWSTR scope, COM_UNKNOWN *object)
{
    WBEM_SERVICES *services;
    HRESULT result = ExWmiConnect(scope, &services);
    if (EXWMI_FAILED(result)) return result;
    result = WrapProvider(object, &kIidUnknown, (PVOID *)&registration->InFront);
    if (EXWMI_SUCCEEDED(result)) {
        HOSTED_PROVIDER *hosted = (HOSTED_PROVIDER *)registration->InFront;
        hosted->Namespace = services;                           /* released with it */
        hosted->Start = StartHere;
        hosted->Before = PutRequesterInCall;
        hosted->After = TakeRequesterOut;
        hosted->MayListen = AskWhetherHeMayListen;
        if (hosted->ProviderInit == NULL) result = WBEM_E_PROVIDER_LOAD_FAILURE_;
    } else {
        registration->InFront = NULL;
        services->Methods->Release(services);
    }
    return result;
}

static HRESULT PutTextIfAny(WBEM_OBJECT *input, LPCWSTR name, LPCWSTR text)
{
    return text != NULL ? ExWmiPutText(input, name, text) : S_OK_;
}

/* The host's method Register. */
static HRESULT TellHost(REGISTRATION *registration, LPCWSTR user, LPCWSTR locale, LPCWSTR scope, LPCWSTR provider)
{
    WBEM_SERVICES *services;
    WBEM_OBJECT *input = NULL, *output = NULL;
    HRESULT result = ExWmiConnect(DECOUPLED_NAMESPACE, &services);
    if (EXWMI_FAILED(result)) return result;
    result = ExWmiMethodInput(services, DECOUPLED_CLASS, DECOUPLED_REGISTER, &input);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutText(input, L"Scope", scope);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutText(input, L"Provider", provider);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutNumber(input, L"ProcessId", GetCurrentProcessId());
    if (EXWMI_SUCCEEDED(result)) result = PutTextIfAny(input, L"User", user);
    if (EXWMI_SUCCEEDED(result)) result = PutTextIfAny(input, L"Locale", locale);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutBytes(input, L"Reference", registration->Reference, registration->ReferenceBytes);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiCall(services, DECOUPLED_CLASS, DECOUPLED_REGISTER, input, &output);
    if (EXWMI_SUCCEEDED(result)) {
        registration->Id = output != NULL ? ExWmiText(output, L"Id") : NULL;
        if (registration->Id == NULL) result = WBEM_E_PROVIDER_FAILURE_;
    }
    ReleaseUnknown(output);
    ReleaseUnknown(input);
    services->Methods->Release(services);
    return result;
}

/* The host's method Unregister. */
static HRESULT TellHostOfEnd(const REGISTRATION *registration)
{
    WBEM_SERVICES *services;
    WBEM_OBJECT *input = NULL;
    HRESULT result = ExWmiConnect(DECOUPLED_NAMESPACE, &services);
    if (EXWMI_FAILED(result)) return result;
    result = ExWmiMethodInput(services, DECOUPLED_CLASS, DECOUPLED_UNREGISTER, &input);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutText(input, L"Id", registration->Id);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiCall(services, DECOUPLED_CLASS, DECOUPLED_UNREGISTER, input, NULL);
    ReleaseUnknown(input);
    services->Methods->Release(services);
    return result == WBEM_E_NOT_REGISTERED_ ? S_OK_ : result;   /* the host has forgotten it itself */
}

static HRESULT MakeRegistration(LPCWSTR user, LPCWSTR locale, LPCWSTR scope, LPCWSTR provider, COM_UNKNOWN *object, REGISTRATION **made)
{
    REGISTRATION *registration = (REGISTRATION *)Take(sizeof(*registration));
    HRESULT result;
    *made = NULL;
    if (registration == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = PutInFront(registration, scope, object);
    if (EXWMI_SUCCEEDED(result)) result = WriteReference(registration);
    if (EXWMI_SUCCEEDED(result)) result = TellHost(registration, user, locale, scope, provider);
    if (EXWMI_SUCCEEDED(result)) {
        *made = registration;
    } else {
        EndReference(registration);
        Give(registration);
    }
    return result;
}

/* A failure leaves it registered, as on Windows XP. */
static HRESULT TakeBack(REGISTRATION *registration)
{
    HRESULT result = TellHostOfEnd(registration);
    if (EXWMI_FAILED(result)) return result;
    EndReference(registration);
    SysFreeString(registration->Id);
    Give(registration);
    return result;
}

/* The registrar is let go without UnRegister. The reference stays valid and holds the
   object in front of the provider, for as long as the apartment lasts. */
static void Leave(REGISTRATION *registration)
{
    ReleaseUnknown(registration->InFront);
    Give(registration->Reference);
    SysFreeString(registration->Id);
    Give(registration);
}

/*---------------------------------------------------------------------------
  The sink of a program with events only. It outlives those of the host, of which
  there is one at a time or none; a part of it, restricted to some queries, is
  restricted anew in each.
---------------------------------------------------------------------------*/
typedef struct _PROGRAM_SINK {
    WBEM_EVENT_SINK       Sink;
    LONG volatile         References;
    struct _PROGRAM_SINK *Whole;                /* itself, or the sink it is a part of (held)      */
    WBEM_EVENT_SINK      *Target;               /* where its events go; NULL: nobody listens       */
    SINK_SECURITY         Security;             /* who may get them, whatever target there is      */
    /* the whole's */
    CRITICAL_SECTION_     Lock;                 /* for the targets and the list                    */
    struct _PROGRAM_SINK *Parts;                /* each takes itself out at its end                */
    DWORD                 TargetNumber;         /* changes with the target                         */
    BOOL                  IsOver;               /* the provider is taken back                      */
    /* a part's */
    struct _PROGRAM_SINK *Next;
    COM_UNKNOWN          *Callback;
    LONG                  QueryCount;
    BSTR                  Queries[1];           /* QueryCount of them */
} PROGRAM_SINK;

static HRESULT WINAPI ProgramSinkQueryInterface(WBEM_EVENT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectSink) &&
        !ExWmiSameGuid(interfaceId, &kIidEventSink)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((PROGRAM_SINK *)self)->References);
    return S_OK_;
}

static ULONG WINAPI ProgramSinkAddRef(WBEM_EVENT_SINK *self) { return (ULONG)InterlockedIncrement(&((PROGRAM_SINK *)self)->References); }

static ULONG WINAPI ProgramSinkRelease(WBEM_EVENT_SINK *self)
{
    PROGRAM_SINK *sink = (PROGRAM_SINK *)self, *whole = sink->Whole, **link;
    LONG remaining;
    if (sink != whole) EnterCriticalSection(whole->Lock);       /* nobody finds it in the list with its last reference gone */
    remaining = InterlockedDecrement(&sink->References);
    if (sink != whole) {
        for (link = &whole->Parts; remaining == 0 && *link != NULL; link = &(*link)->Next) {
            if (*link != sink) continue;
            *link = sink->Next;
            break;
        }
        LeaveCriticalSection(whole->Lock);
    }
    if (remaining != 0) return (ULONG)remaining;
    ReleaseUnknown(sink->Target);
    ReleaseUnknown(sink->Callback);
    while (sink->QueryCount != 0) SysFreeString(sink->Queries[--sink->QueryCount]);
    if (sink != whole) whole->Sink.Methods->Release(&whole->Sink);
    else DeleteCriticalSection(sink->Lock);
    EndSinkSecurity(&sink->Security);
    Give(sink);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

/* Where the sink's events go now, held for the caller. NULL: nowhere, and `answer`
   says how that ends. */
static WBEM_EVENT_SINK *TargetOf(PROGRAM_SINK *sink, HRESULT *answer)
{
    PROGRAM_SINK *whole = sink->Whole;
    WBEM_EVENT_SINK *target;
    EnterCriticalSection(whole->Lock);
    target = sink->Target;
    if (target != NULL) target->Methods->AddRef(target);
    *answer = whole->IsOver ? WBEM_E_SHUTTING_DOWN_ : S_OK_;
    LeaveCriticalSection(whole->Lock);
    return target;
}

/* `call` with the target, if there is one. */
#define TO_TARGET(self, call) \
    HRESULT result; \
    WBEM_EVENT_SINK *target = TargetOf((PROGRAM_SINK *)(self), &result); \
    if (target != NULL) { \
        result = target->Methods->call; \
        target->Methods->Release(target); \
    } \
    return result

static HRESULT WINAPI ProgramSinkIndicate(WBEM_EVENT_SINK *self, LONG count, WBEM_OBJECT **events)
{
    HRESULT result;
    WBEM_EVENT_SINK *target = TargetOf((PROGRAM_SINK *)self, &result);
    if (target == NULL) return result;
    result = IndicateSecurely(&((PROGRAM_SINK *)self)->Security, (WBEM_OBJECT_SINK *)target, count, events);
    target->Methods->Release(target);
    return result;
}
static HRESULT WINAPI ProgramSinkSetSecurity(WBEM_EVENT_SINK *self, LONG bytes, BYTE *descriptor)
{
    PROGRAM_SINK *sink = (PROGRAM_SINK *)self;
    return SetSinkDescriptor(&sink->Security, bytes, descriptor);
}
static HRESULT WINAPI ProgramSinkSetStatus(WBEM_EVENT_SINK *self, LONG flags, HRESULT status, BSTR text, WBEM_OBJECT *object)
{
    TO_TARGET(self, SetStatus(target, flags, status, text, object));
}
static HRESULT WINAPI ProgramSinkIsActive(WBEM_EVENT_SINK *self)
{
    HRESULT result;
    WBEM_EVENT_SINK *target = TargetOf((PROGRAM_SINK *)self, &result);
    if (target == NULL) return EXWMI_FAILED(result) ? result : WBEM_S_FALSE_;
    result = target->Methods->IsActive(target);
    target->Methods->Release(target);
    return result;
}

/* A part gets its own target from the whole's. That may change meanwhile: then once more. */
static HRESULT RestrictAnew(PROGRAM_SINK *part)
{
    PROGRAM_SINK *whole = part->Whole;
    HRESULT result;
    BOOL isPresent;
    do {
        WBEM_EVENT_SINK *target, *restricted = NULL, *former = NULL;
        DWORD number;
        EnterCriticalSection(whole->Lock);
        target = whole->Target;
        if (target != NULL) target->Methods->AddRef(target);
        number = whole->TargetNumber;
        LeaveCriticalSection(whole->Lock);
        result = target == NULL ? S_OK_
               : target->Methods->GetRestrictedSink(target, part->QueryCount, (const LPCWSTR *)part->Queries, part->Callback, &restricted);
        ReleaseUnknown(target);
        EnterCriticalSection(whole->Lock);
        isPresent = whole->TargetNumber == number;
        if (isPresent) {
            former = part->Target;
            part->Target = restricted;
        } else {
            former = restricted;
        }
        LeaveCriticalSection(whole->Lock);
        ReleaseUnknown(former);
    } while (!isPresent);
    return result;
}

/* The host has a sink for the program's events, or (NULL) nobody listens any more. */
static void SetTarget(PROGRAM_SINK *whole, WBEM_EVENT_SINK *target, BOOL isOver)
{
    WBEM_EVENT_SINK *former;
    PROGRAM_SINK *part, *next;
    if (target != NULL) target->Methods->AddRef(target);
    EnterCriticalSection(whole->Lock);
    former = whole->Target;
    whole->Target = target;
    whole->TargetNumber++;
    if (isOver) whole->IsOver = TRUE;
    part = whole->Parts;
    if (part != NULL) part->Sink.Methods->AddRef(&part->Sink);
    LeaveCriticalSection(whole->Lock);
    ReleaseUnknown(former);
    while (part != NULL) {                                      /* one after the other, each held: it stays in the list */
        RestrictAnew(part);
        EnterCriticalSection(whole->Lock);
        next = part->Next;
        if (next != NULL) next->Sink.Methods->AddRef(&next->Sink);
        LeaveCriticalSection(whole->Lock);
        part->Sink.Methods->Release(&part->Sink);
        part = next;
    }
}

static const WBEM_EVENT_SINK_METHODS kProgramSinkMethods;

static PROGRAM_SINK *MakeProgramSink(PROGRAM_SINK *whole, LONG queryCount)
{
    PROGRAM_SINK *sink = (PROGRAM_SINK *)Take(sizeof(*sink) + (SIZE_T)queryCount * sizeof(sink->Queries[0]));
    if (sink == NULL) return NULL;
    sink->Sink.Methods = &kProgramSinkMethods;
    sink->References = 1;
    sink->Whole = whole != NULL ? whole : sink;
    if (whole != NULL) whole->Sink.Methods->AddRef(&whole->Sink);
    else InitializeCriticalSection(sink->Lock);
    BeginSinkSecurity(&sink->Security);
    InterlockedIncrement(&g_liveObjects);
    return sink;
}

static HRESULT WINAPI ProgramSinkGetRestricted(WBEM_EVENT_SINK *self, LONG count, const LPCWSTR *queries, COM_UNKNOWN *callback,
                                               WBEM_EVENT_SINK **restricted)
{
    PROGRAM_SINK *whole = ((PROGRAM_SINK *)self)->Whole, *part;
    HRESULT result;
    BOOL isOver;
    if (restricted == NULL || queries == NULL || count < 1) return WBEM_E_INVALID_PARAMETER_;
    *restricted = NULL;
    part = MakeProgramSink(whole, count);
    if (part == NULL) return WBEM_E_OUT_OF_MEMORY_;
    part->Callback = callback;
    if (callback != NULL) callback->Methods->AddRef(callback);
    for (; part->QueryCount < count; part->QueryCount++) {
        BSTR query = queries[part->QueryCount] != NULL ? SysAllocString(queries[part->QueryCount]) : NULL;
        if (query == NULL) {
            result = queries[part->QueryCount] != NULL ? WBEM_E_OUT_OF_MEMORY_ : WBEM_E_INVALID_PARAMETER_;
            ProgramSinkRelease(&part->Sink);
            return result;
        }
        part->Queries[part->QueryCount] = query;
    }
    EnterCriticalSection(whole->Lock);
    isOver = whole->IsOver;
    part->Next = whole->Parts;
    whole->Parts = part;
    LeaveCriticalSection(whole->Lock);
    result = isOver ? WBEM_E_SHUTTING_DOWN_ : RestrictAnew(part);
    if (EXWMI_FAILED(result)) ProgramSinkRelease(&part->Sink);
    else *restricted = &part->Sink;
    return result;
}

static const WBEM_EVENT_SINK_METHODS kProgramSinkMethods = {
    ProgramSinkQueryInterface, ProgramSinkAddRef, ProgramSinkRelease, ProgramSinkIndicate, ProgramSinkSetStatus,
    ProgramSinkSetSecurity, ProgramSinkIsActive, ProgramSinkGetRestricted, SinkSetBatching        /* exwmiprv_events.c: alike for every sink */
};

/*---------------------------------------------------------------------------
  ... and its provider: the sink's other side. An object the program has given with
  it is asked, too, as by Windows XP.
---------------------------------------------------------------------------*/
typedef struct {
    PROVIDER_INIT        Init;
    WBEM_EVENT_PROVIDER  Events;
    WBEM_QUERY_SINK      Queries;
    EVENT_SECURITY       Security;
    LONG volatile        References;
    PROGRAM_SINK        *Sink;
    WBEM_EVENT_PROVIDER *ProgramEvents;         /* the program's object's, or NULL */
    WBEM_QUERY_SINK     *ProgramQueries;
    EVENT_SECURITY      *ProgramSecurity;
} EVENT_SOURCE;
#define SOURCE_OF(field, self) ((EVENT_SOURCE *)((BYTE *)(self) - __builtin_offsetof(EVENT_SOURCE, field)))

static HRESULT SourceInterface(EVENT_SOURCE *source, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidProviderInit)) *object = &source->Init;
    else if (ExWmiSameGuid(interfaceId, &kIidEventProvider)) *object = &source->Events;
    else if (source->ProgramQueries != NULL && ExWmiSameGuid(interfaceId, &kIidQuerySink)) *object = &source->Queries;
    else if (source->ProgramSecurity != NULL && ExWmiSameGuid(interfaceId, &kIidEventSecurity)) *object = &source->Security;
    else return E_NOINTERFACE_;
    InterlockedIncrement(&source->References);
    return S_OK_;
}

static ULONG LetSourceGo(EVENT_SOURCE *source)
{
    LONG remaining = InterlockedDecrement(&source->References);
    if (remaining == 0) {
        ReleaseUnknown(source->ProgramEvents);
        ReleaseUnknown(source->ProgramQueries);
        ReleaseUnknown(source->ProgramSecurity);
        source->Sink->Sink.Methods->Release(&source->Sink->Sink);
        Give(source);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

#define UNKNOWN_OF_SOURCE(type, field) \
static HRESULT WINAPI Source##field##QueryInterface(type *self, const EXWMI_GUID *interfaceId, PVOID *object) \
{ \
    return SourceInterface(SOURCE_OF(field, self), interfaceId, object); \
} \
static ULONG WINAPI Source##field##AddRef(type *self) { return (ULONG)InterlockedIncrement(&SOURCE_OF(field, self)->References); } \
static ULONG WINAPI Source##field##Release(type *self) { return LetSourceGo(SOURCE_OF(field, self)); }
UNKNOWN_OF_SOURCE(PROVIDER_INIT, Init)
UNKNOWN_OF_SOURCE(WBEM_EVENT_PROVIDER, Events)
UNKNOWN_OF_SOURCE(WBEM_QUERY_SINK, Queries)
UNKNOWN_OF_SOURCE(EVENT_SECURITY, Security)

static HRESULT WINAPI SourceInitialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                       WBEM_SERVICES *services, PVOID context, INIT_SINK *sink)
{
    (void)self; (void)user; (void)flags; (void)namespaceName; (void)locale; (void)services; (void)context;
    return sink->Methods->SetStatus(sink, WBEM_S_INITIALIZED_, 0);
}

static HRESULT WINAPI SourceProvideEvents(WBEM_EVENT_PROVIDER *self, WBEM_OBJECT_SINK *sink, LONG flags)
{
    EVENT_SOURCE *source = SOURCE_OF(Events, self);
    WBEM_EVENT_SINK *target = NULL;
    HRESULT result = sink != NULL ? sink->Methods->QueryInterface(sink, &kIidEventSink, (PVOID *)&target) : S_OK_;
    if (EXWMI_FAILED(result)) return result;
    SetTarget(source->Sink, target, FALSE);
    ReleaseUnknown(target);
    return source->ProgramEvents != NULL ? source->ProgramEvents->Methods->ProvideEvents(source->ProgramEvents, sink, flags) : S_OK_;
}

static HRESULT WINAPI SourceNewQuery(WBEM_QUERY_SINK *self, DWORD id, LPWSTR language, LPWSTR query)
{
    WBEM_QUERY_SINK *queries = SOURCE_OF(Queries, self)->ProgramQueries;
    return queries->Methods->NewQuery(queries, id, language, query);
}

static HRESULT WINAPI SourceCancelQuery(WBEM_QUERY_SINK *self, DWORD id)
{
    WBEM_QUERY_SINK *queries = SOURCE_OF(Queries, self)->ProgramQueries;
    return queries->Methods->CancelQuery(queries, id);
}

static HRESULT WINAPI SourceAccessCheck(EVENT_SECURITY *self, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid)
{
    EVENT_SECURITY *security = SOURCE_OF(Security, self)->ProgramSecurity;
    return security->Methods->AccessCheck(security, language, query, sidBytes, sid);
}

static const PROVIDER_INIT_METHODS kSourceInitMethods = {
    SourceInitQueryInterface, SourceInitAddRef, SourceInitRelease, SourceInitialize
};
static const WBEM_EVENT_PROVIDER_METHODS kSourceEventsMethods = {
    SourceEventsQueryInterface, SourceEventsAddRef, SourceEventsRelease, SourceProvideEvents
};
static const WBEM_QUERY_SINK_METHODS kSourceQueriesMethods = {
    SourceQueriesQueryInterface, SourceQueriesAddRef, SourceQueriesRelease, SourceNewQuery, SourceCancelQuery
};
static const EVENT_SECURITY_METHODS kSourceSecurityMethods = {
    SourceSecurityQueryInterface, SourceSecurityAddRef, SourceSecurityRelease, SourceAccessCheck
};

/* An interface of an object, or NULL. */
static PVOID InterfaceOf(COM_UNKNOWN *object, const EXWMI_GUID *interfaceId)
{
    PVOID found = NULL;
    return object != NULL && EXWMI_SUCCEEDED(object->Methods->QueryInterface(object, interfaceId, &found)) ? found : NULL;
}

/* `object`: the program's own, or NULL. */
static EVENT_SOURCE *MakeEventSource(PROGRAM_SINK *sink, COM_UNKNOWN *object)
{
    EVENT_SOURCE *source = (EVENT_SOURCE *)Take(sizeof(*source));
    if (source == NULL) return NULL;
    source->Init.Methods = &kSourceInitMethods;
    source->Events.Methods = &kSourceEventsMethods;
    source->Queries.Methods = &kSourceQueriesMethods;
    source->Security.Methods = &kSourceSecurityMethods;
    source->References = 1;
    source->Sink = sink;
    sink->Sink.Methods->AddRef(&sink->Sink);
    source->ProgramEvents = (WBEM_EVENT_PROVIDER *)InterfaceOf(object, &kIidEventProvider);
    source->ProgramQueries = (WBEM_QUERY_SINK *)InterfaceOf(object, &kIidQuerySink);
    source->ProgramSecurity = (EVENT_SECURITY *)InterfaceOf(object, &kIidEventSecurity);
    InterlockedIncrement(&g_liveObjects);
    return source;
}

/*---------------------------------------------------------------------------
  The registrar: both classes, which differ in what they register.
---------------------------------------------------------------------------*/
typedef struct {
    DECOUPLED_EVENTS         Interface;
    LONG volatile            References;
    HANDLE                   Lock;              /* a mutex: a thread with windows waits for it, too */
    BOOL                     IsForEvents;       /* the second class */
    REGISTRATION            *Registration;      /* NULL: nothing is registered */
    PROGRAM_SINK            *Sink;              /* the second class's, as the next one */
    WBEM_SERVICES           *Namespace;
} REGISTRAR;

static HRESULT Lock(const REGISTRAR *registrar)
{
    DWORD index;
    return CoWaitForMultipleHandles(COWAIT_WAITALL_, LOCK_WAIT_MS, 1, &registrar->Lock, &index);
}

static HRESULT WINAPI RegistrarQueryInterface(DECOUPLED_EVENTS *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    REGISTRAR *registrar = (REGISTRAR *)self;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidRegistrar) &&
        !(registrar->IsForEvents && ExWmiSameGuid(interfaceId, &kIidBasicProvider))) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&registrar->References);
    return S_OK_;
}

static ULONG WINAPI RegistrarAddRef(DECOUPLED_EVENTS *self) { return (ULONG)InterlockedIncrement(&((REGISTRAR *)self)->References); }

/* What the second class has besides the registration. The sink goes on for whoever
   else has it: the program, and the object behind it. */
static void ReleaseEvents(REGISTRAR *registrar)
{
    if (registrar->Sink != NULL) registrar->Sink->Sink.Methods->Release(&registrar->Sink->Sink);
    registrar->Sink = NULL;
    ReleaseUnknown(registrar->Namespace);
    registrar->Namespace = NULL;
}

/* The provider is taken back: the sink leads nowhere any more. */
static void EndEvents(REGISTRAR *registrar)
{
    if (registrar->Sink != NULL) SetTarget(registrar->Sink, NULL, TRUE);
    ReleaseEvents(registrar);
}

static ULONG WINAPI RegistrarRelease(DECOUPLED_EVENTS *self)
{
    REGISTRAR *registrar = (REGISTRAR *)self;
    LONG remaining = InterlockedDecrement(&registrar->References);
    if (remaining == 0) {
        if (registrar->Registration != NULL) Leave(registrar->Registration);
        ReleaseEvents(registrar);
        CloseHandle(registrar->Lock);
        Give(registrar);
        InterlockedDecrement(&g_liveObjects);
    }
    return (ULONG)remaining;
}

/* The second class's Register: first the connection for the program, the sink and the
   object behind it. */
static HRESULT RegisterEvents(REGISTRAR *registrar, LPCWSTR user, LPCWSTR locale, LPCWSTR scope, LPCWSTR provider, COM_UNKNOWN *object)
{
    EVENT_SOURCE *source;
    HRESULT result = ExWmiConnect(scope, &registrar->Namespace);
    if (EXWMI_FAILED(result)) {
        registrar->Namespace = NULL;
        return result;
    }
    registrar->Sink = MakeProgramSink(NULL, 0);
    source = registrar->Sink != NULL ? MakeEventSource(registrar->Sink, object) : NULL;
    result = source != NULL ? MakeRegistration(user, locale, scope, provider, (COM_UNKNOWN *)&source->Init, &registrar->Registration)
                            : WBEM_E_OUT_OF_MEMORY_;
    if (source != NULL) LetSourceGo(source);
    if (EXWMI_FAILED(result)) EndEvents(registrar);
    return result;
}

static HRESULT WINAPI RegistrarRegister(DECOUPLED_EVENTS *self, LONG flags, PVOID context, LPCWSTR user, LPCWSTR locale, LPCWSTR scope,
                                        LPCWSTR registration, COM_UNKNOWN *provider)
{
    REGISTRAR *registrar = (REGISTRAR *)self;
    HRESULT result;
    (void)flags; (void)context;                                 /* as Windows XP's */
    if (scope == NULL || registration == NULL || (provider == NULL && !registrar->IsForEvents)) return WBEM_E_INVALID_PARAMETER_;
    result = Lock(registrar);
    if (EXWMI_FAILED(result)) return result;
    if (registrar->Registration != NULL) result = registrar->IsForEvents ? WBEM_E_FAILED_ : WBEM_E_ALREADY_REGISTERED_;
    else if (registrar->IsForEvents) result = RegisterEvents(registrar, user, locale, scope, registration, provider);
    else result = MakeRegistration(user, locale, scope, registration, provider, &registrar->Registration);
    ReleaseMutex(registrar->Lock);
    return result;
}

static HRESULT WINAPI RegistrarUnRegister(DECOUPLED_EVENTS *self)
{
    REGISTRAR *registrar = (REGISTRAR *)self;
    HRESULT result = Lock(registrar);
    if (EXWMI_FAILED(result)) return result;
    if (registrar->Registration == NULL) result = WBEM_E_NOT_REGISTERED_;
    else {
        result = TakeBack(registrar->Registration);
        if (EXWMI_SUCCEEDED(result)) {
            registrar->Registration = NULL;
            EndEvents(registrar);
        }
    }
    ReleaseMutex(registrar->Lock);
    return result;
}

/* The second class: one of the objects it has while it is registered. */
static HRESULT HandOut(REGISTRAR *registrar, BOOL isSink, PVOID *object)
{
    COM_UNKNOWN *held;
    HRESULT result = Lock(registrar);
    if (EXWMI_FAILED(result)) return result;
    if (registrar->Registration == NULL) result = WBEM_E_NOT_REGISTERED_;
    else if (object == NULL) result = WBEM_E_INVALID_PARAMETER_;
    else {
        held = isSink ? (COM_UNKNOWN *)&registrar->Sink->Sink : (COM_UNKNOWN *)registrar->Namespace;
        held->Methods->AddRef(held);
        *object = held;
    }
    ReleaseMutex(registrar->Lock);
    return result;
}

static HRESULT WINAPI RegistrarGetSink(DECOUPLED_EVENTS *self, LONG flags, PVOID context, WBEM_OBJECT_SINK **sink)
{
    (void)flags; (void)context;
    return HandOut((REGISTRAR *)self, TRUE, (PVOID *)sink);
}

static HRESULT WINAPI RegistrarGetService(DECOUPLED_EVENTS *self, LONG flags, PVOID context, WBEM_SERVICES **services)
{
    (void)flags; (void)context;
    return HandOut((REGISTRAR *)self, FALSE, (PVOID *)services);
}

static const DECOUPLED_EVENTS_METHODS kRegistrarMethods = {
    RegistrarQueryInterface, RegistrarAddRef, RegistrarRelease, RegistrarRegister, RegistrarUnRegister, RegistrarGetSink,
    RegistrarGetService
};

BOOL volatile g_hasOwnProvider;

static HRESULT MakeRegistrarFor(BOOL isForEvents, const EXWMI_GUID *interfaceId, PVOID *object)
{
    REGISTRAR *registrar = (REGISTRAR *)Take(sizeof(*registrar));
    HRESULT result;
    g_hasOwnProvider = TRUE;
    if (registrar == NULL) return E_OUTOFMEMORY_;
    registrar->Interface.Methods = &kRegistrarMethods;
    registrar->References = 1;
    registrar->IsForEvents = isForEvents;
    registrar->Lock = CreateMutexW(NULL, FALSE, NULL);
    if (registrar->Lock == NULL) {
        Give(registrar);
        return E_OUTOFMEMORY_;
    }
    InterlockedIncrement(&g_liveObjects);
    result = RegistrarQueryInterface(&registrar->Interface, interfaceId, object);
    RegistrarRelease(&registrar->Interface);
    return result;
}

HRESULT ExwbemMakeRegistrar(const EXWMI_GUID *interfaceId, PVOID *object) { return MakeRegistrarFor(FALSE, interfaceId, object); }
HRESULT ExwbemMakeEventProvider(const EXWMI_GUID *interfaceId, PVOID *object) { return MakeRegistrarFor(TRUE, interfaceId, object); }
