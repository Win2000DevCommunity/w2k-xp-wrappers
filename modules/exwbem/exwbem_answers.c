/*===========================================================================
  exwbem_answers.c -- the answers to a query with LIKE, and the filters of permanent
                      subscriptions, on their way from the WMI service to the program:
                      through an enumerator or a sink of this module's.

  WHY
  ---
  The service has been asked for more than the program wants (exwbem_query.c). Somebody has
  to look at each answer before the program gets it. And a filter has two properties more for
  the program than for the service (exwbem_filterobjects.c), whichever way it comes.

  HOW IT IS DONE HERE
  -------------------
    ExecQuery, ExecNotificationQuery: the program gets an enumerator with the service's
      behind it. Next goes on asking until there are as many answers as the program wants,
      the time is over or the service has no more.
        - A program sets the security of the enumerator's calls (CoSetProxyBlanket), which
          is only possible for a proxy. So it has an IClientSecurity, too, that does it with
          the service's enumerator.
        - NextAsync: a thread fetches the answers and gives them to the program's sink. (The
          service holds a lock while it calls a sink; a sink that asks for more meanwhile
          would wait for ever.)
    ExecQueryAsync, ExecNotificationQueryAsync: the service gets a sink with the program's
      behind it.
        - When the program's sink is in another process -- UNSECAPP.EXE, which takes calls
          from everybody for a program that does not -- this one goes there as well.
        - CancelAsyncCall names the program's sink; ExwbemCancelLikeQueries names to the
          service what that has.

  IN THE SERVICE ITSELF
  ---------------------
  A query with LIKE from another computer arrives there as it was written (exwbem_calls.c),
  and the same enumerator and the same sink are made in the service. The program's sink is a
  proxy then, and the service's core does with it what it does with each: it sets the
  security of its calls (IClientSecurity), lowers it when the program does not let it in, and
  asks for a second stub that tells it whether the program is still there
  (IWbemCreateSecondaryStub). So the sink in front has both, too, and passes them on.
===========================================================================*/
#include "exwbem_query.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *value, LONG newValue);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stackBytes, THREAD_ROUTINE routine, PVOID parameter, DWORD flags,
                                                  PDWORD threadId);
__declspec(dllimport) void    WINAPI FreeLibraryAndExitThread(HMODULE module, DWORD exitCode);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR path);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD characters);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD apartment);
__declspec(dllimport) void    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoQueryProxyBlanket(PVOID proxy, PDWORD authentication, PDWORD authorization, LPWSTR *principal,
                                                         PDWORD level, PDWORD impersonation, PVOID *identity, PDWORD capabilities);
__declspec(dllimport) HRESULT WINAPI CoSetProxyBlanket(PVOID proxy, DWORD authentication, DWORD authorization, LPWSTR principal, DWORD level,
                                                       DWORD impersonation, PVOID identity, DWORD capabilities);
__declspec(dllimport) HRESULT WINAPI CoCopyProxy(PVOID proxy, PVOID *copy);
__declspec(dllimport) void    WINAPI CoTaskMemFree(PVOID memory);
__declspec(dllimport) HRESULT WINAPI CoMarshalInterThreadInterfaceInStream(const EXWMI_GUID *interfaceId, PVOID object, PVOID *stream);
__declspec(dllimport) HRESULT WINAPI CoGetInterfaceAndReleaseStream(PVOID stream, const EXWMI_GUID *interfaceId, PVOID *object);

#define E_INVALIDARG_                 ((HRESULT)0x80070057L)
#define WBEM_S_TIMEDOUT_              ((HRESULT)0x00040004L)
#define WBEM_E_CALL_CANCELLED_        ((HRESULT)0x80041032L)
#define WBEM_INFINITE_                (-1)
#define WBEM_STATUS_COMPLETE_         0
#define CLSCTX_LOCAL_SERVER_          0x4u
#define COINIT_MULTITHREADED_         0x0u
#define LOOK_AROUND_MS                1000              /* how long NextAsync's thread waits before it looks whether it is still wanted */

static const EXWMI_GUID kIidEnumerator =      { 0x027947E1, 0xD731, 0x11CE, { 0xA3, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };
static const EXWMI_GUID kIidObjectSink =      EXWMI_IID_WBEM_OBJECT_SINK;
static const EXWMI_GUID kIidSecondaryStub =   { 0x6468FE15, 0x412D, 0x11D3, { 0xB3, 0x50, 0x00, 0x10, 0x4B, 0xCC, 0x4B, 0x4A } };
static const EXWMI_GUID kIidClientSecurity =  { 0x0000013D, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const EXWMI_GUID kClsidUnsecuredApartment = { 0x49BD2028, 0x1523, 0x11D1, { 0xAD, 0x79, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const EXWMI_GUID kIidUnsecuredApartment =   { 0x1CFABA8C, 0x1523, 0x11D1, { 0xAD, 0x79, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };

typedef struct _UNSECURED_APARTMENT UNSECURED_APARTMENT;                /* IUnsecuredApartment */
typedef struct {
    EXWMI_UNKNOWN_METHODS(UNSECURED_APARTMENT);
    HRESULT (WINAPI *CreateObjectStub)(UNSECURED_APARTMENT *self, PVOID object, COM_UNKNOWN **stub);
} UNSECURED_APARTMENT_METHODS;
struct _UNSECURED_APARTMENT { const UNSECURED_APARTMENT_METHODS *Methods; };

typedef struct _CLIENT_SECURITY CLIENT_SECURITY;                        /* IClientSecurity */
typedef struct {
    EXWMI_UNKNOWN_METHODS(CLIENT_SECURITY);
    HRESULT (WINAPI *QueryBlanket)(CLIENT_SECURITY *self, PVOID proxy, PDWORD authentication, PDWORD authorization, LPWSTR *principal,
                                   PDWORD level, PDWORD impersonation, PVOID *identity, PDWORD capabilities);
    HRESULT (WINAPI *SetBlanket)(CLIENT_SECURITY *self, PVOID proxy, DWORD authentication, DWORD authorization, LPWSTR principal,
                                 DWORD level, DWORD impersonation, PVOID identity, DWORD capabilities);
    HRESULT (WINAPI *CopyProxy)(CLIENT_SECURITY *self, PVOID proxy, PVOID *copy);
} CLIENT_SECURITY_METHODS;
struct _CLIENT_SECURITY { const CLIENT_SECURITY_METHODS *Methods; };

/* The security of an object in front of a proxy: it is the proxy's. */
typedef struct _FRONT_SECURITY {
    CLIENT_SECURITY Security;
    COM_UNKNOWN    *Front;                      /* the object in front, which has this in it         */
    PVOID           Proxy;                      /* the one behind it                                 */
    HRESULT       (*PutInFrontOfCopy)(struct _FRONT_SECURITY *security, PVOID *copy);   /* the same object for a copy of the proxy */
} FRONT_SECURITY;

static HRESULT WINAPI SecurityQueryInterface(CLIENT_SECURITY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *front = ((FRONT_SECURITY *)self)->Front;
    return front->Methods->QueryInterface(front, interfaceId, object);
}
static ULONG WINAPI SecurityAddRef(CLIENT_SECURITY *self)
{
    COM_UNKNOWN *front = ((FRONT_SECURITY *)self)->Front;
    return front->Methods->AddRef(front);
}
static ULONG WINAPI SecurityRelease(CLIENT_SECURITY *self)
{
    COM_UNKNOWN *front = ((FRONT_SECURITY *)self)->Front;
    return front->Methods->Release(front);
}

static HRESULT WINAPI SecurityQueryBlanket(CLIENT_SECURITY *self, PVOID proxy, PDWORD authentication, PDWORD authorization, LPWSTR *principal,
                                           PDWORD level, PDWORD impersonation, PVOID *identity, PDWORD capabilities)
{
    FRONT_SECURITY *security = (FRONT_SECURITY *)self;
    if (proxy != security->Front) return E_INVALIDARG_;
    return CoQueryProxyBlanket(security->Proxy, authentication, authorization, principal, level, impersonation, identity, capabilities);
}

static HRESULT WINAPI SecuritySetBlanket(CLIENT_SECURITY *self, PVOID proxy, DWORD authentication, DWORD authorization, LPWSTR principal,
                                         DWORD level, DWORD impersonation, PVOID identity, DWORD capabilities)
{
    FRONT_SECURITY *security = (FRONT_SECURITY *)self;
    if (proxy != security->Front) return E_INVALIDARG_;
    return CoSetProxyBlanket(security->Proxy, authentication, authorization, principal, level, impersonation, identity, capabilities);
}

static HRESULT WINAPI SecurityCopyProxy(CLIENT_SECURITY *self, PVOID proxy, PVOID *copy)
{
    FRONT_SECURITY *security = (FRONT_SECURITY *)self;
    HRESULT result;
    if (proxy != security->Front) return E_INVALIDARG_;
    result = CoCopyProxy(security->Proxy, copy);
    return EXWMI_SUCCEEDED(result) ? security->PutInFrontOfCopy(security, copy) : result;
}

static const CLIENT_SECURITY_METHODS kSecurityMethods = {
    SecurityQueryInterface, SecurityAddRef, SecurityRelease, SecurityQueryBlanket, SecuritySetBlanket, SecurityCopyProxy
};

static void PrepareSecurity(FRONT_SECURITY *security, PVOID front, PVOID proxy, HRESULT (*putInFrontOfCopy)(FRONT_SECURITY *, PVOID *))
{
    security->Security.Methods = &kSecurityMethods;
    security->Front = (COM_UNKNOWN *)front;
    security->Proxy = proxy;
    security->PutInFrontOfCopy = putInFrontOfCopy;
}

/*---------------------------------------------------------------------------
  Objects.
---------------------------------------------------------------------------*/

/* What the program gets for an object, with a reference; NULL: it is no answer. */
static WBEM_OBJECT *AnswerFrom(const LIKE_QUERY *query, WBEM_OBJECT *object)
{
    WBEM_OBJECT *filter = query->AreFilters ? ExwbemShowFilter(object) : NULL, *seen = filter != NULL ? filter : object, *answer;
    answer = IsAnswer(query, seen) ? SelectAsked(query, seen) : NULL;
    if (filter != NULL) filter->Methods->Release(filter);
    return answer;
}

/* The answers among `count` objects of this module's own, at the front; the rest is let go. */
static ULONG KeepAnswers(const LIKE_QUERY *query, WBEM_OBJECT **objects, ULONG count)
{
    ULONG index, kept = 0;
    for (index = 0; index < count; index++) {
        WBEM_OBJECT *object = objects[index], *answer = AnswerFrom(query, object);
        objects[index] = NULL;
        object->Methods->Release(object);
        if (answer != NULL) objects[kept++] = answer;
    }
    return kept;
}

/*---------------------------------------------------------------------------
  The enumerator.
---------------------------------------------------------------------------*/

/* Whether the program still has the enumerator, for the threads of its NextAsync. */
typedef struct { LONG volatile References, IsGone; } OWNER;

static void ReleaseOwner(OWNER *owner) { if (InterlockedDecrement(&owner->References) == 0) ExwbemFree(owner); }

typedef struct {
    WBEM_ENUMERATOR  Enumerator;                /* what the program has                                      */
    FRONT_SECURITY   Security;
    LONG volatile    References;
    WBEM_ENUMERATOR *Services;                  /* the proxy of the service's                                */
    LIKE_QUERY      *Query;
    LONG volatile    Failure;                   /* an error that came behind answers: the next call's result */
    OWNER           *Owner;
} LIKE_ENUMERATOR;

static HRESULT PutInFront(WBEM_ENUMERATOR **services, LIKE_QUERY *query);

static ULONG WINAPI EnumeratorAddRef(WBEM_ENUMERATOR *self) { return (ULONG)InterlockedIncrement(&((LIKE_ENUMERATOR *)self)->References); }

static ULONG WINAPI EnumeratorRelease(WBEM_ENUMERATOR *self)
{
    LIKE_ENUMERATOR *enumerator = (LIKE_ENUMERATOR *)self;
    LONG remaining = InterlockedDecrement(&enumerator->References);
    if (remaining != 0) return (ULONG)remaining;
    enumerator->Owner->IsGone = TRUE;
    ReleaseOwner(enumerator->Owner);
    enumerator->Services->Methods->Release(enumerator->Services);
    ReleaseLikeQuery(enumerator->Query);
    ExwbemFree(enumerator);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

static HRESULT WINAPI EnumeratorQueryInterface(WBEM_ENUMERATOR *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidEnumerator)) *object = self;
    else if (ExWmiSameGuid(interfaceId, &kIidClientSecurity)) *object = &((LIKE_ENUMERATOR *)self)->Security.Security;
    else *object = NULL;
    if (*object == NULL) return E_NOINTERFACE_;
    EnumeratorAddRef(self);
    return S_OK_;
}

static HRESULT WINAPI EnumeratorReset(WBEM_ENUMERATOR *self)
{
    LIKE_ENUMERATOR *enumerator = (LIKE_ENUMERATOR *)self;
    InterlockedExchange(&enumerator->Failure, S_OK_);
    return enumerator->Services->Methods->Reset(enumerator->Services);
}

/* What is left of `milliseconds` since `begun`. */
static LONG TimeLeft(LONG milliseconds, DWORD begun)
{
    DWORD passed = GetTickCount() - begun;
    if (milliseconds < 0) return WBEM_INFINITE_;
    return passed < (DWORD)milliseconds ? milliseconds - (LONG)passed : 0;
}

static HRESULT WINAPI EnumeratorNext(WBEM_ENUMERATOR *self, LONG milliseconds, ULONG count, WBEM_OBJECT **objects, ULONG *returned)
{
    LIKE_ENUMERATOR *enumerator = (LIKE_ENUMERATOR *)self;
    WBEM_ENUMERATOR *services = enumerator->Services;
    HRESULT result = InterlockedExchange(&enumerator->Failure, S_OK_);
    DWORD begun = GetTickCount();
    ULONG found = 0;
    if (count == 0 || objects == NULL || returned == NULL) return services->Methods->Next(services, milliseconds, count, objects, returned);
    while (result == S_OK_ && found < count) {
        ULONG some = 0;
        result = services->Methods->Next(services, TimeLeft(milliseconds, begun), count - found, objects + found, &some);
        found += KeepAnswers(enumerator->Query, objects + found, some);
    }
    *returned = found;
    if (EXWMI_FAILED(result) && found != 0) {                   /* first the answers, then the error */
        InterlockedExchange(&enumerator->Failure, result);
        result = WBEM_S_TIMEDOUT_;                              /* "there may be more" */
    }
    return found == count ? S_OK_ : result;
}

static HRESULT WINAPI EnumeratorSkip(WBEM_ENUMERATOR *self, LONG milliseconds, ULONG count)
{
    DWORD begun = GetTickCount();
    HRESULT result = S_OK_;
    for (; result == S_OK_ && count != 0; count--) {
        WBEM_OBJECT *object = NULL;
        ULONG returned = 0;
        result = EnumeratorNext(self, TimeLeft(milliseconds, begun), 1, &object, &returned);
        if (returned != 0) object->Methods->Release(object);
    }
    return result;
}

static HRESULT WINAPI EnumeratorClone(WBEM_ENUMERATOR *self, WBEM_ENUMERATOR **copy)
{
    LIKE_ENUMERATOR *enumerator = (LIKE_ENUMERATOR *)self;
    HRESULT result = enumerator->Services->Methods->Clone(enumerator->Services, copy);
    return EXWMI_SUCCEEDED(result) && copy != NULL ? PutInFront(copy, enumerator->Query) : result;
}

/* The security a program has given a proxy. */
typedef struct {
    BOOL   IsKnown;
    DWORD  Authentication, Authorization, Level, Impersonation, Capabilities;
    LPWSTR Principal;                           /* COM's memory */
    PVOID  Identity;                            /* the program's, which keeps it as long as the proxy */
} BLANKET;

/* NextAsync: the answers fetched by a thread of its own, one after the other. */
typedef struct {
    HMODULE     Module;                         /* the thread's reference to this DLL */
    PVOID       ServicesStream, SinkStream;     /* the two objects on their way to it */
    BLANKET     Blanket;                        /* the way there takes it from the proxy */
    LIKE_QUERY *Query;
    OWNER      *Owner;
    ULONG       Count;
} FETCH;

static void LookAtBlanket(PVOID proxy, BLANKET *blanket)
{
    blanket->Principal = NULL;
    blanket->IsKnown = EXWMI_SUCCEEDED(CoQueryProxyBlanket(proxy, &blanket->Authentication, &blanket->Authorization, &blanket->Principal,
                                                           &blanket->Level, &blanket->Impersonation, &blanket->Identity, &blanket->Capabilities));
}

static void PutBlanket(PVOID proxy, const BLANKET *blanket)
{
    if (blanket->IsKnown) CoSetProxyBlanket(proxy, blanket->Authentication, blanket->Authorization, blanket->Principal, blanket->Level,
                                            blanket->Impersonation, blanket->Identity, blanket->Capabilities);
}

static void EndFetch(FETCH *fetch)
{
    if (fetch->Blanket.Principal != NULL) CoTaskMemFree(fetch->Blanket.Principal);
    ReleaseLikeQuery(fetch->Query);
    ReleaseOwner(fetch->Owner);
    ExwbemFree(fetch);
}

static HRESULT FetchAnswers(const FETCH *fetch, WBEM_ENUMERATOR *services, WBEM_OBJECT_SINK *sink)
{
    ULONG found = 0;
    while (found < fetch->Count) {
        WBEM_OBJECT *object = NULL;
        ULONG returned = 0;
        HRESULT result = services->Methods->Next(services, LOOK_AROUND_MS, 1, &object, &returned);
        if (KeepAnswers(fetch->Query, &object, returned) != 0) {
            sink->Methods->Indicate(sink, 1, &object);
            object->Methods->Release(object);
            found++;
        }
        if (fetch->Owner->IsGone) return WBEM_E_CALL_CANCELLED_;
        if (result != S_OK_ && result != WBEM_S_TIMEDOUT_) return result;
    }
    return S_OK_;
}

static DWORD WINAPI FetchThread(PVOID parameter)
{
    FETCH *fetch = (FETCH *)parameter;
    HMODULE module = fetch->Module;
    WBEM_ENUMERATOR *services = NULL;
    WBEM_OBJECT_SINK *sink = NULL;
    HRESULT result, sinkResult;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    result = CoGetInterfaceAndReleaseStream(fetch->ServicesStream, &kIidEnumerator, (PVOID *)&services);
    sinkResult = CoGetInterfaceAndReleaseStream(fetch->SinkStream, &kIidObjectSink, (PVOID *)&sink);
    if (EXWMI_SUCCEEDED(sinkResult)) {
        if (EXWMI_SUCCEEDED(result)) {
            PutBlanket(services, &fetch->Blanket);
            result = FetchAnswers(fetch, services, sink);
        }
        sink->Methods->SetStatus(sink, WBEM_STATUS_COMPLETE_, result, NULL, NULL);
        sink->Methods->Release(sink);
    }
    if (services != NULL) services->Methods->Release(services);
    EndFetch(fetch);
    CoUninitialize();
    FreeLibraryAndExitThread(module, 0);
    return 0;
}

/* A stream nobody will read: what it holds must be let go. */
static void LetStreamGo(PVOID stream, const EXWMI_GUID *interfaceId)
{
    COM_UNKNOWN *object = NULL;
    if (EXWMI_SUCCEEDED(CoGetInterfaceAndReleaseStream(stream, interfaceId, (PVOID *)&object))) object->Methods->Release(object);
}

static HRESULT WINAPI EnumeratorNextAsync(WBEM_ENUMERATOR *self, ULONG count, PVOID sink)
{
    LIKE_ENUMERATOR *enumerator = (LIKE_ENUMERATOR *)self;
    WCHAR path[MAX_PATH + 1];
    FETCH *fetch;
    HRESULT result;
    HANDLE thread = NULL;
    DWORD threadId;
    if (count == 0 || sink == NULL) return enumerator->Services->Methods->NextAsync(enumerator->Services, count, sink);
    fetch = (FETCH *)ExwbemAllocate(sizeof(*fetch));
    if (fetch == NULL) return WBEM_E_OUT_OF_MEMORY_;
    fetch->Count = count;
    fetch->Query = enumerator->Query;
    fetch->Owner = enumerator->Owner;
    InterlockedIncrement(&fetch->Query->References);
    InterlockedIncrement(&fetch->Owner->References);
    LookAtBlanket(enumerator->Services, &fetch->Blanket);
    result = CoMarshalInterThreadInterfaceInStream(&kIidEnumerator, enumerator->Services, &fetch->ServicesStream);
    if (EXWMI_SUCCEEDED(result)) {
        result = CoMarshalInterThreadInterfaceInStream(&kIidObjectSink, sink, &fetch->SinkStream);
        if (EXWMI_SUCCEEDED(result)) {
            fetch->Module = GetModuleFileNameW(g_module, path, MAX_PATH + 1) != 0 ? LoadLibraryW(path) : NULL;
            if (fetch->Module != NULL) thread = CreateThread(NULL, 0, FetchThread, fetch, 0, &threadId);
            if (thread != NULL) {
                CloseHandle(thread);
                return S_OK_;
            }
            if (fetch->Module != NULL) FreeLibrary(fetch->Module);
            result = WBEM_E_OUT_OF_MEMORY_;
            LetStreamGo(fetch->SinkStream, &kIidObjectSink);
        }
        LetStreamGo(fetch->ServicesStream, &kIidEnumerator);
    }
    EndFetch(fetch);
    return result;
}

static const WBEM_ENUMERATOR_METHODS kEnumeratorMethods = {
    EnumeratorQueryInterface, EnumeratorAddRef, EnumeratorRelease,
    EnumeratorReset, EnumeratorNext, EnumeratorNextAsync, EnumeratorClone, EnumeratorSkip
};

static HRESULT PutInFrontOfEnumeratorsCopy(FRONT_SECURITY *security, PVOID *copy)
{
    return PutInFront((WBEM_ENUMERATOR **)copy, ((LIKE_ENUMERATOR *)security->Front)->Query);
}

/* The service's enumerator, for one of this module's with it behind. Without memory it is
   let go: the program must not get what it has not asked for. */
static HRESULT PutInFront(WBEM_ENUMERATOR **services, LIKE_QUERY *query)
{
    LIKE_ENUMERATOR *enumerator = (LIKE_ENUMERATOR *)ExwbemAllocate(sizeof(*enumerator));
    OWNER *owner = (OWNER *)ExwbemAllocate(sizeof(*owner));
    if (enumerator == NULL || owner == NULL) {
        if (enumerator != NULL) ExwbemFree(enumerator);
        if (owner != NULL) ExwbemFree(owner);
        (*services)->Methods->Release(*services);
        *services = NULL;
        return WBEM_E_OUT_OF_MEMORY_;
    }
    owner->References = 1;
    owner->IsGone = FALSE;
    enumerator->Enumerator.Methods = &kEnumeratorMethods;
    PrepareSecurity(&enumerator->Security, enumerator, *services, PutInFrontOfEnumeratorsCopy);
    enumerator->References = 1;
    enumerator->Services = *services;
    enumerator->Query = query;
    enumerator->Failure = S_OK_;
    enumerator->Owner = owner;
    InterlockedIncrement(&query->References);
    InterlockedIncrement(&g_liveObjects);
    *services = &enumerator->Enumerator;
    return S_OK_;
}

/*---------------------------------------------------------------------------
  The sink.
---------------------------------------------------------------------------*/
typedef struct _LIKE_SINK {
    WBEM_OBJECT_SINK   Sink;                    /* what the service has, itself ...                          */
    FRONT_SECURITY     Security;                /* the program's, when this one is in the service            */
    BOOL               IsInService;
    LONG volatile      References;
    COM_UNKNOWN       *Stub;                    /* ... or behind this one in UNSECAPP.EXE; until the end     */
    WBEM_OBJECT_SINK  *Programs;                /* the program's                                             */
    COM_UNKNOWN       *Identity;                /* ... as COM compares objects; not counted                  */
    LIKE_QUERY        *Query;
    BOOL               IsGoingOn;               /* the query: it is in the list, and can be cancelled        */
    struct _LIKE_SINK *Next;
} LIKE_SINK;

static DWORD      g_lock[6];                    /* CRITICAL_SECTION: the list, and what the sinks in it say  */
static LIKE_SINK *g_sinks;

void ExwbemPrepareAnswers(void) { InitializeCriticalSection(g_lock); }

/* The query is over. Called with the lock; the result is to be let go without it. */
static COM_UNKNOWN *TakeFromList(LIKE_SINK *sink)
{
    COM_UNKNOWN *stub = sink->Stub;
    LIKE_SINK **place;
    if (sink->IsGoingOn) {
        for (place = &g_sinks; *place != sink; place = &(*place)->Next) { }
        *place = sink->Next;
        sink->IsGoingOn = FALSE;
    }
    sink->Stub = NULL;
    return stub;
}

static ULONG WINAPI SinkAddRef(WBEM_OBJECT_SINK *self) { return (ULONG)InterlockedIncrement(&((LIKE_SINK *)self)->References); }

static ULONG WINAPI SinkRelease(WBEM_OBJECT_SINK *self)
{
    LIKE_SINK *sink = (LIKE_SINK *)self;
    COM_UNKNOWN *stub = NULL;
    LONG remaining;
    EnterCriticalSection(g_lock);               /* nobody may find it in the list while it goes */
    remaining = InterlockedDecrement(&sink->References);
    if (remaining == 0) stub = TakeFromList(sink);
    LeaveCriticalSection(g_lock);
    if (remaining != 0) return (ULONG)remaining;
    if (stub != NULL) stub->Methods->Release(stub);
    sink->Programs->Methods->Release(sink->Programs);
    ReleaseLikeQuery(sink->Query);
    ExwbemFree(sink);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

static void EndSink(LIKE_SINK *sink)
{
    COM_UNKNOWN *stub;
    EnterCriticalSection(g_lock);
    stub = TakeFromList(sink);
    LeaveCriticalSection(g_lock);
    if (stub != NULL) stub->Methods->Release(stub);
}

static HRESULT WINAPI SinkQueryInterface(WBEM_OBJECT_SINK *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    LIKE_SINK *sink = (LIKE_SINK *)self;
    *object = NULL;
    if (sink->IsInService && ExWmiSameGuid(interfaceId, &kIidSecondaryStub))
        return sink->Programs->Methods->QueryInterface(sink->Programs, interfaceId, object);
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidObjectSink)) *object = self;
    else if (sink->IsInService && ExWmiSameGuid(interfaceId, &kIidClientSecurity)) *object = &sink->Security.Security;
    if (*object == NULL) return E_NOINTERFACE_;
    SinkAddRef(self);
    return S_OK_;
}

static HRESULT WINAPI SinkIndicate(WBEM_OBJECT_SINK *self, LONG count, WBEM_OBJECT **objects)
{
    LIKE_SINK *sink = (LIKE_SINK *)self;
    WBEM_OBJECT **answers;
    HRESULT result = S_OK_;
    LONG index, found = 0;
    if (count <= 0 || objects == NULL) return sink->Programs->Methods->Indicate(sink->Programs, count, objects);
    answers = (WBEM_OBJECT **)ExwbemAllocate((SIZE_T)count * sizeof(*answers));
    if (answers == NULL) return WBEM_E_OUT_OF_MEMORY_;
    for (index = 0; index < count; index++) {
        answers[found] = AnswerFrom(sink->Query, objects[index]);
        if (answers[found] != NULL) found++;
    }
    if (found != 0) result = sink->Programs->Methods->Indicate(sink->Programs, found, answers);
    for (index = 0; index < found; index++) answers[index]->Methods->Release(answers[index]);
    ExwbemFree(answers);
    return result;
}

static HRESULT WINAPI SinkSetStatus(WBEM_OBJECT_SINK *self, LONG flags, HRESULT status, BSTR text, WBEM_OBJECT *object)
{
    LIKE_SINK *sink = (LIKE_SINK *)self;
    HRESULT result;
    SinkAddRef(self);
    if (flags == WBEM_STATUS_COMPLETE_) EndSink(sink);
    result = sink->Programs->Methods->SetStatus(sink->Programs, flags, status, text, object);
    SinkRelease(self);
    return result;
}

static const WBEM_OBJECT_SINK_METHODS kSinkMethods = { SinkQueryInterface, SinkAddRef, SinkRelease, SinkIndicate, SinkSetStatus };

/* The object's identity: the one pointer COM gives for it whoever asks. */
static COM_UNKNOWN *IdentityOf(PVOID object)
{
    COM_UNKNOWN *identity = NULL;
    if (EXWMI_SUCCEEDED(((COM_UNKNOWN *)object)->Methods->QueryInterface((COM_UNKNOWN *)object, &kIidUnknown, (PVOID *)&identity)))
        identity->Methods->Release(identity);                   /* the caller has the object */
    return identity;
}

static BOOL IsInAnotherProcess(PVOID sink)
{
    COM_UNKNOWN *security;
    if (EXWMI_FAILED(((COM_UNKNOWN *)sink)->Methods->QueryInterface((COM_UNKNOWN *)sink, &kIidClientSecurity, (PVOID *)&security))) return FALSE;
    security->Methods->Release(security);                       /* only a proxy has it */
    return TRUE;
}

/* The sink behind one in UNSECAPP.EXE; NULL: without it. */
static COM_UNKNOWN *MakeStub(LIKE_SINK *sink)
{
    UNSECURED_APARTMENT *apartment;
    COM_UNKNOWN *stub = NULL;
    if (EXWMI_FAILED(CoCreateInstance(&kClsidUnsecuredApartment, NULL, CLSCTX_LOCAL_SERVER_, &kIidUnsecuredApartment, (PVOID *)&apartment)))
        return NULL;
    if (EXWMI_FAILED(apartment->Methods->CreateObjectStub(apartment, sink, &stub))) stub = NULL;
    apartment->Methods->Release(apartment);
    return stub;
}

static HRESULT PutInFrontOfSinksCopy(FRONT_SECURITY *security, PVOID *copy);

/* Not in the list. NULL: there is no memory. */
static LIKE_SINK *NewSink(PVOID programs, LIKE_QUERY *query, BOOL isInService)
{
    LIKE_SINK *sink = (LIKE_SINK *)ExwbemAllocate(sizeof(*sink));
    if (sink == NULL) return NULL;
    sink->Sink.Methods = &kSinkMethods;
    sink->References = 1;
    sink->Programs = (WBEM_OBJECT_SINK *)programs;
    sink->Programs->Methods->AddRef(sink->Programs);
    sink->Identity = IdentityOf(programs);
    PrepareSecurity(&sink->Security, sink, programs, PutInFrontOfSinksCopy);
    sink->IsInService = isInService && IsInAnotherProcess(programs);    /* one of the service's own has no security of its own */
    sink->Query = query;
    InterlockedIncrement(&query->References);
    InterlockedIncrement(&g_liveObjects);
    sink->Stub = NULL;
    sink->IsGoingOn = FALSE;
    return sink;
}

/* The copy is not in the list: a query is cancelled by the sink it has been asked with. */
static HRESULT PutInFrontOfSinksCopy(FRONT_SECURITY *security, PVOID *copy)
{
    COM_UNKNOWN *proxy = (COM_UNKNOWN *)*copy;
    LIKE_SINK *sink = NewSink(proxy, ((LIKE_SINK *)security->Front)->Query, TRUE);
    proxy->Methods->Release(proxy);
    *copy = sink;
    return sink != NULL ? S_OK_ : WBEM_E_OUT_OF_MEMORY_;
}

static LIKE_SINK *MakeSink(PVOID programs, LIKE_QUERY *query, BOOL isInService)
{
    LIKE_SINK *sink = NewSink(programs, query, isInService);
    if (sink == NULL) return NULL;
    if (!isInService && IsInAnotherProcess(programs)) sink->Stub = MakeStub(sink);
    sink->IsGoingOn = TRUE;
    EnterCriticalSection(g_lock);
    sink->Next = g_sinks;
    g_sinks = sink;
    LeaveCriticalSection(g_lock);
    return sink;
}

/*---------------------------------------------------------------------------
  What the proxy of a namespace calls.
---------------------------------------------------------------------------*/
/* The program's sink behind one of this module's, when the request has one. */
static HRESULT PrepareSink(QUERY_CALL *call, PVOID sink, BOOL isInService)
{
    LIKE_SINK *own;
    if (sink == NULL) return S_OK_;
    own = MakeSink(sink, call->Query, isInService);
    if (own == NULL) return WBEM_E_OUT_OF_MEMORY_;
    call->Sink = own;
    call->Passed = own->Stub != NULL ? (PVOID)own->Stub : (PVOID)own;
    ((COM_UNKNOWN *)call->Passed)->Methods->AddRef((COM_UNKNOWN *)call->Passed);
    return S_OK_;
}

/* A request without a LIKE. */
static HRESULT PrepareRequest(QUERY_CALL *call, BOOL areFilters, PVOID sink)
{
    HRESULT result;
    call->Query = NULL;
    call->Sink = NULL;
    call->Passed = sink;
    if (!areFilters) return S_OK_;
    call->Query = NewQueryForFilters();
    if (call->Query == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = PrepareSink(call, sink, FALSE);
    if (EXWMI_FAILED(result)) ReleaseLikeQuery(call->Query);
    return result;
}

HRESULT ExwbemBeforeRequest(QUERY_CALL *call, LPCWSTR text, PVOID sink) { return PrepareRequest(call, ExwbemNamesFilters(text), sink); }

HRESULT ExwbemBeforeQuery(QUERY_CALL *call, LPCWSTR language, BSTR *text, LONG flags, PVOID sink)
{
    BSTR forTheService;
    BOOL namesFilters = *text != NULL && ExwbemNamesFilters(*text);
    HRESULT result = ReadLikeQuery(language, *text, flags, &call->Query, &forTheService);
    call->Sink = NULL;
    call->Passed = sink;
    if (EXWMI_FAILED(result)) return result;
    /* A filter with some of its properties has only those, for the program, too. */
    if (forTheService == NULL) return PrepareRequest(call, namesFilters && !AsksForSome(*text), sink);
    if (call->Query != NULL) {
        call->Query->AreFilters = namesFilters && (call->Query->Asked == NULL || call->Query->HasAll);
        result = PrepareSink(call, sink, FALSE);
        if (EXWMI_FAILED(result)) {
            ReleaseLikeQuery(call->Query);
            SysFreeString(forTheService);
            return result;
        }
    }
    SysFreeString(*text);
    *text = forTheService;
    return S_OK_;
}

HRESULT ExwbemBeforeCalledQuery(QUERY_CALL *call, LPCWSTR language, LPCWSTR text, LONG flags, PVOID sink, BSTR *forTheService)
{
    HRESULT result = ReadLikeQuery(language, text, flags, &call->Query, forTheService);
    call->Sink = NULL;
    call->Passed = sink;
    if (EXWMI_FAILED(result) || *forTheService == NULL || call->Query == NULL) return EXWMI_FAILED(result) ? result : S_OK_;
    result = PrepareSink(call, sink, TRUE);
    if (EXWMI_FAILED(result)) {
        ReleaseLikeQuery(call->Query);
        SysFreeString(*forTheService);
    }
    return result;
}

HRESULT ExwbemAfterQuery(QUERY_CALL *call, HRESULT result, PVOID *enumerator)
{
    LIKE_SINK *own = (LIKE_SINK *)call->Sink;
    if (call->Query == NULL) return result;
    if (enumerator != NULL && EXWMI_SUCCEEDED(result) && *enumerator != NULL) result = PutInFront((WBEM_ENUMERATOR **)enumerator, call->Query);
    if (own != NULL) {
        if (EXWMI_FAILED(result)) EndSink(own);                 /* nobody will call it */
        ((COM_UNKNOWN *)call->Passed)->Methods->Release((COM_UNKNOWN *)call->Passed);
        SinkRelease(&own->Sink);
    }
    ReleaseLikeQuery(call->Query);
    return result;
}

/* A program that cancels names its own sink, for all its queries with it. */
HRESULT ExwbemCancelLikeQueries(WBEM_SERVICES *services, PVOID programs, HRESULT result)
{
    COM_UNKNOWN *identity = programs != NULL ? IdentityOf(programs) : NULL;
    LIKE_SINK *sink;
    if (identity == NULL) return result;
    do {
        COM_UNKNOWN *stub = NULL;
        HRESULT cancelled;
        EnterCriticalSection(g_lock);
        for (sink = g_sinks; sink != NULL && sink->Identity != identity; sink = sink->Next) { }
        if (sink != NULL) {
            SinkAddRef(&sink->Sink);
            stub = TakeFromList(sink);
        }
        LeaveCriticalSection(g_lock);
        if (sink == NULL) break;
        cancelled = services->Methods->CancelAsyncCall(services, stub != NULL ? (PVOID)stub : (PVOID)&sink->Sink);
        if (EXWMI_SUCCEEDED(cancelled)) result = cancelled;
        if (stub != NULL) stub->Methods->Release(stub);
        SinkRelease(&sink->Sink);
    } while (TRUE);
    return result;
}
