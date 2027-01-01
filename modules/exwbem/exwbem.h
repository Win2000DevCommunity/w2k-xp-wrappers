/*===========================================================================
  exwbem.h -- what the source files of ExWbem.dll share:
                exwbem.c              WMI's locator, the module, its registration
                exwbem_proxy.c        what this module's COM proxies have in common
                exwbem_namespace.c    Windows XP's proxy of a WMI namespace
                exwbem_query.c        ... and its queries with LIKE; with it come
                                      exwbem_condition.c, _select.c and _answers.c
                exwbem_sinks.c        ... and the service's sinks a provider has
                exwbem_wider.c        an object with more properties than its class (exwbem_wider.h,
                                      also for ExWmiPrv.exe); with it:
                exwbem_eventclasses.c   an event with those of Windows XP's __Event
                exwbem_writtenclass.c   ... and a class made from one, for the service
                exwbem_filterobjects.c  the filter of a permanent subscription, in programs
                exwbem_eventsystem.c  LIKE inside the service's event system; with it come
                                      exwbem_farevents.c, filters for the events of another
                                      namespace, and exwbem_eventtime.c, an event's time
                exwbem_loading.c      the service asks COM for a provider; with it come
                                      exwbem_loaded.c, what it gets,
                                      exwbem_aboutproviders.c, the classes that show it,
                                      exwbem_providerevents.c and exwbem_selfevents.c,
                                      WMI's events about itself
                exwbem_requestqueue.c a request the service's core puts into its queue twice
                exwbem_subsystem.c    who begins and who ends to listen to events; with it
                                      comes exwbem_calls.c, the calls of programs as they
                                      arrive in the service
                exwbem_filters.c      the event system's proxy of a provider's process
                exwbem_logfolder.c    the folder of WMI's logs, as Windows XP's programs read it
                exwbem_performance.c  when the formatted performance classes are made
                exwbem_text.c         Windows XP's WMI objects as text
                exwbem_registrar.c    a program's own provider ("decoupled"); with it
                                      come exwmiprv_provider.c, _answers.c and
                                      _events.c of modules/exwmiprv
                exwbem_requester.c    ... and who asks such a provider
===========================================================================*/
#ifndef EXWBEM_H
#define EXWBEM_H

#include "exwmi.h"
#include "exwbem_wider.h"

typedef HANDLE HKEY;

#define SELFREG_E_CLASS_              ((HRESULT)0x80040201L)

#define HKEY_LOCAL_MACHINE_           ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_              0x0001u
#define KEY_SET_VALUE_                0x0002u
#define KEY_CREATE_SUB_KEY_           0x0004u
#define REG_OPTION_NON_VOLATILE_      0u
#define REG_SZ_                       1u
#define REG_EXPAND_SZ_                2u

__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options,
                                                     DWORD access, PVOID security, HKEY *result, PDWORD disposition);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR valueName, PDWORD reserved, PDWORD type,
                                                      BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR valueName, DWORD reserved, DWORD type,
                                                    const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR valueName);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

/* exwbem.c */
extern HMODULE         g_module;
extern LONG volatile   g_liveObjects;           /* what DllCanUnloadNow looks at ... */
extern LONG volatile   g_providersAlive;        /* ... with exwmiprv_provider.c's objects */
extern const EXWMI_GUID kIidUnknown;
BOOL ExwbemWriteString(HKEY key, LPCWSTR valueName, LPCWSTR text);
BOOL ExwbemWriteStringIn(LPCWSTR keyName, LPCWSTR valueName, LPCWSTR text);     /* the key is made when it is missing */
/* A string value into `text` (MAX_PATH + 1 characters), a REG_EXPAND_SZ expanded;
   FALSE when it is missing, empty, of another type or too long. */
BOOL ExwbemReadString(HKEY key, LPCWSTR valueName, LPWSTR text);
/* `first` + `second` + `third` in `text` (MAX_PATH + 1 characters). */
LPCWSTR ExwbemJoin(LPWSTR text, LPCWSTR first, LPCWSTR second, LPCWSTR third);
/* A class of this module's: its key with the name and the server, and the end of it. */
BOOL ExwbemRegisterClass(LPCWSTR classText, LPCWSTR name, LPCWSTR modulePath);
void ExwbemUnregisterClass(LPCWSTR classText);

static __inline PVOID ExwbemAllocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), 0, bytes); }
static __inline PVOID ExwbemAllocateEmpty(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), 0x8 /* HEAP_ZERO_MEMORY */, bytes); }
static __inline VOID  ExwbemFree(PVOID memory)     { HeapFree(GetProcessHeap(), 0, memory); }

/* exwbem_proxy.c: an interface whose proxy has one of this module's in front. */
typedef struct _FRONTED_INTERFACE {
    EXWMI_GUID  InterfaceId, ClassId;           /* ... and the class that makes the proxy */
    const void *Methods;                        /* the interface's table; its first three are the ones below */
    LPCWSTR     InterfaceText, ClassText, ClassName;
} FRONTED_INTERFACE;
extern const FRONTED_INTERFACE g_frontedNamespace;                      /* exwbem_namespace.c */
extern const FRONTED_INTERFACE g_frontedFilters;                        /* exwbem_filters.c   */

typedef struct _PROXY_BUFFER PROXY_BUFFER;                              /* IRpcProxyBuffer */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROXY_BUFFER);
    HRESULT (WINAPI *Connect)(PROXY_BUFFER *self, PVOID channel);
    void    (WINAPI *Disconnect)(PROXY_BUFFER *self);
} PROXY_BUFFER_METHODS;
struct _PROXY_BUFFER { const PROXY_BUFFER_METHODS *Methods; };

typedef struct _FRONT_PROXY {
    PROXY_BUFFER   Buffer;              /* what COM's proxy manager holds                                */
    const void    *Methods;             /* what the program calls: a pointer to this is its interface    */
    const FRONTED_INTERFACE *Interface;
    LONG volatile  References;          /* of Buffer; the program's are the manager's                    */
    COM_UNKNOWN   *Manager;             /* COM's proxy manager, the identity of the whole; not counted   */
    PROXY_BUFFER  *GeneratedBuffer;     /* the generated proxy behind this one, while connected          */
    PVOID          Generated;           /* its interface; lives as long as GeneratedBuffer               */
    BOOL volatile  IsProcessGone;       /* exwbem_filters.c                                              */
} FRONT_PROXY;

FRONT_PROXY *ExwbemProxyOf(PVOID interfacePointer);
HRESULT WINAPI ExwbemProxyQueryInterface(PVOID self, const EXWMI_GUID *interfaceId, PVOID *object);
ULONG   WINAPI ExwbemProxyAddRef(PVOID self);
ULONG   WINAPI ExwbemProxyRelease(PVOID self);
/* The object of one of the proxy classes; FALSE when `classId` is none of them. */
BOOL    ExwbemGetProxyFactory(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object, HRESULT *result);
BOOL    ExwbemRegisterProxies(LPCWSTR modulePath);
BOOL    ExwbemUnregisterProxies(void);

/* exwbem_sinks.c: a sink that goes to another process with a call. */
void  ExwbemPrepareSinks(void);
/* What the call is to pass instead of the service's sink (or of another program's, which
   is passed as it is), with a reference that ExwbemSinkIsOut takes back. */
PVOID ExwbemHandOutSink(FRONT_PROXY *proxy, PVOID servicesSink);
/* The call has come back with `result`. */
void  ExwbemSinkIsOut(PVOID handedOut, PVOID servicesSink, HRESULT result);
/* What an earlier call has passed for this sink, with a reference; NULL when there is no
   such request any more. */
PVOID ExwbemFindHandedOut(FRONT_PROXY *proxy, PVOID servicesSink);

/* exwbem_answers.c: around a call with a query. */
typedef struct {
    struct _LIKE_QUERY *Query;                  /* NULL: the answers may go to the program as they are */
    PVOID               Sink;                   /* this module's sink in front of the program's */
    PVOID               Passed;                 /* what the call is to pass for a sink */
} QUERY_CALL;
void    ExwbemPrepareAnswers(void);
/* `text` is changed when there is a LIKE in it. `sink`: NULL for a call that returns an
   enumerator. After a failure the call is not made, nor the one below. */
HRESULT ExwbemBeforeQuery(QUERY_CALL *call, LPCWSTR language, BSTR *text, LONG flags, PVOID sink);
/* The same in WMI's service, for a query that has come there with a LIKE in it: `forTheService`,
   the caller's to free, is what to ask instead, NULL: the query as it is. `sink` is the
   program's, in another process. */
HRESULT ExwbemBeforeCalledQuery(QUERY_CALL *call, LPCWSTR language, LPCWSTR text, LONG flags, PVOID sink, BSTR *forTheService);
/* The same for a call that names a class or an object. */
HRESULT ExwbemBeforeRequest(QUERY_CALL *call, LPCWSTR text, PVOID sink);
/* The call has come back with `result`, and `enumerator` with it; returns what the program
   gets. */
HRESULT ExwbemAfterQuery(QUERY_CALL *call, HRESULT result, PVOID *enumerator);
/* CancelAsyncCall with the program's sink has come back with `result`: the same for its
   queries with LIKE. */
HRESULT ExwbemCancelLikeQueries(WBEM_SERVICES *services, PVOID sink, HRESULT result);

/* exwbem_filterobjects.c. Whether a query, a path or a class's name may give filters of
   permanent subscriptions, or their class. */
BOOL         ExwbemNamesFilters(LPCWSTR text);
/* The filter, or its class, as the program is to see it, with a reference; NULL: as it is. */
WBEM_OBJECT *ExwbemShowFilter(WBEM_OBJECT *object);
/* What the service is to store for an object of the program's; S_FALSE_: the object itself. */
HRESULT      ExwbemStoredFilter(WBEM_SERVICES *services, WBEM_OBJECT *object, WBEM_OBJECT **stored);

/* exwbem_writtenclass.c: the same for a class of events, when the program has one from us that
   has more properties than the service's. */
HRESULT      ExwbemStoredClass(WBEM_SERVICES *services, WBEM_OBJECT *class, WBEM_OBJECT **stored);
/* exwbem_select.c: whether an object is one of wbemcomn.dll's, as all are on Windows 2000. */
BOOL         ExwbemIsOfTheLibrary(const WBEM_OBJECT *object);

/* exwbem_eventsystem.c: Windows 2000's event system has been loaded (`module`) and has not
   made anything yet. */
void ExwbemPrepareEventSystem(HMODULE module);
/* exwbem_subsystem.c: the event system that has been made for the core gets an object of this
   module's in front of it. */
void ExwbemPutInFrontOfEventSystem(const EXWMI_GUID *interfaceId, PVOID *object);

/* exwbem_calls.c: what the stub of a namespace is to call in the place of `server`, with a
   reference; NULL: `server` itself. */
COM_UNKNOWN *ExwbemServerForStub(COM_UNKNOWN *server);
/* The event system has refused a query, and `reason` is what its program is to know.
   `context`: what the core has passed to the event system with it. */
void ExwbemListenerIsRefused(PVOID context, HRESULT reason);

/* exwbem_loading.c: the same. */
void ExwbemPrepareLoading(HMODULE eventSystem);
/* exwbem_requestqueue.c: at the same time; the queue has nothing in it yet. */
void ExwbemPrepareRequestQueue(void);
/* exwbem_logfolder.c: at the start of the service. */
void ExwbemWriteLogFolder(void);
/* Once, when this module is loaded: exwbem_loaded.c, exwbem_providerevents.c, exwbem_selfevents.c,
   exwbem_subsystem.c, exwbem_calls.c. */
void ExwbemPrepareLoaded(void);
void ExwbemPrepareProviderEvents(void);
void ExwbemPrepareSelfEvents(void);
void ExwbemPrepareListeners(void);
void ExwbemPrepareCalls(void);
/* exwbem_aboutproviders.c: the provider "Msft_ProviderSubSystem". */
HRESULT ExwbemMakeAboutProviders(const EXWMI_GUID *interfaceId, PVOID *object);

/* exwbem_text.c */
HRESULT ExwbemMakeObjectText(const EXWMI_GUID *interfaceId, PVOID *object);
HRESULT ExwbemMakeObjectFactory(const EXWMI_GUID *interfaceId, PVOID *object);

/* exwbem_registrar.c */
HRESULT ExwbemMakeRegistrar(const EXWMI_GUID *interfaceId, PVOID *object);
HRESULT ExwbemMakeEventProvider(const EXWMI_GUID *interfaceId, PVOID *object);
extern BOOL volatile g_hasOwnProvider;          /* the program has once wanted to register one */

/* exwbem_requester.c: around a request to the program's provider. `put` goes from one to
   the other. */
HRESULT PutRequesterInCall(PVOID requestsContext, PVOID *put);
void    TakeRequesterOut(PVOID put);
/* The host asks the program's provider whether somebody may listen to its events: he is the
   client of the call then (HOSTED_PROVIDER.MayListen). */
struct _HOSTED_PROVIDER;
HRESULT AskWhetherHeMayListen(struct _HOSTED_PROVIDER *hosted, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid);

/* exwbem_performance.c: what the proxy tells it, each after a call that has
   succeeded. They do nothing but in the program that writes the performance
   classes. */
void ExwbemClassIsWritten(PVOID classObject);
void ExwbemClassIsDeleted(LPCWSTR className);
void ExwbemInstanceIsWritten(PVOID instance);

#endif /* EXWBEM_H */
