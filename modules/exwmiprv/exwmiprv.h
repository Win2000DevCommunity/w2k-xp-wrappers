/*===========================================================================
  exwmiprv.h -- what the source files of ExWmiPrv.exe share:
                  exwmiprv.c            the program, the list of providers, their
                                        class factories
                  exwmiprv_desktop.c    the desktop the host runs on
                  exwmiprv_provider.c   a provider as the WMI service sees it
                  exwmiprv_namespace.c  the namespace as the provider sees it
                  exwmiprv_answers.c    the sink a provider's answers go to
                  exwmiprv_events.c     the same for an event provider and the
                                        sink its events go to
                  exwmiprv_sinksecurity.c ... who may get the events of such a sink
                  exwmiprv_filterproxy.c ... and the way of the events to the service
                  exwmiprv_objects.c    lists written into an object by a handle, and an
                                        object's parts
                  exwmiprv_objectblock.c ... looked through before WMI reads them
                  exwmiprv_imports.c    what a provider's DLL gets in place of a
                                        function of Windows 2000's
                  exwmiprv_insidewmi.c  ... of COM's, for those that Windows XP runs in
                                        WMI's service itself
                  exwmiprv_received.c   ... for the objects in messages from other
                                        computers
                  exwmiprv_printers.c   the printer library's commands
                  exwmiprv_own.c        the host's own providers as COM objects
                  exwmiprv_ownclasses.c ... and the classes they are made from
                  exwmiprv_drivers.c    one of them, for drivers' methods
                  exwmiprv_clients.c    ... for the programs that have a provider of
                                        their own ("decoupled")
                  exwmiprv_decoupled.c  ... for such a provider: its programs are asked
                  exwmiprv_listeners.c  ... those who listen to its events, and the
                                        programs that give them
                  exwmiprv_admission.c  ... whether they may
                  exwmiprv_pipes.c      ... programs without COM, through a pipe
                  exwmiprv_eventdata.c  ... and their events
                  exwmiprv_register.c   the classes put into WMI's database, and
                                        taken out of it
                  exwmiprv_revive.c     the event providers of a host that was ended,
                                        loaded again
===========================================================================*/
#ifndef EXWMIPRV_H
#define EXWMIPRV_H

#include "exwmi.h"

__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) INT     WINAPI lstrcmpW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI DeleteCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) BSTR    WINAPI SysAllocStringLen(LPCWSTR text, UINT characters);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define HEAP_ZERO_MEMORY_               0x00000008UL
#define TOKEN_IMPERSONATE_              0x0004UL
#define TOKEN_QUERY_                    0x0008UL
#define TOKEN_ADJUST_PRIVILEGES_        0x0020UL

typedef HANDLE HKEY;
#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)

typedef ULONG_PTR CRITICAL_SECTION_[8];         /* CRITICAL_SECTION is 24 bytes */

/*---------------------------------------------------------------------------
  A provider in the host.
---------------------------------------------------------------------------*/
/* The programs that listen to an event provider (exwmiprv_events.c). */
typedef struct _AUDIENCE AUDIENCE;

/* The provider as the service sees it. */
typedef struct _HOSTED_PROVIDER {
    COM_UNKNOWN          Identity;              /* what the service calls ...                          */
    PROVIDER_INIT        Init;
    WBEM_EVENT_PROVIDER  Events;
    WBEM_QUERY_SINK      Queries;
    EVENT_SECURITY       Security;
    WBEM_SERVICES        Requests;
    LONG volatile        References;
    COM_UNKNOWN         *Provider;              /* ... and the provider's own object behind it         */
    PROVIDER_INIT       *ProviderInit;          /* NULL, as the next four: it has no such interface    */
    WBEM_EVENT_PROVIDER *ProviderEvents;
    WBEM_QUERY_SINK     *ProviderQueries;
    EVENT_SECURITY      *ProviderSecurity;
    WBEM_SERVICES       *ProviderServices;
    WBEM_SERVICES       *Namespace;             /* what it was given at its start; NULL before         */
    AUDIENCE            *Audience;              /* an event provider's                                 */
    /* In a program with a provider of its own (modules/exwbem/exwbem_registrar.c): how
       the provider is started; it is asked for nothing but the interfaces above. NULL in
       the host. */
    HRESULT            (*Start)(struct _HOSTED_PROVIDER *hosted, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale);
    /* ... and what is done there before each request and after it (exwbem_requester.c):
       the call gets the identity of the one who asks. */
    HRESULT            (*Before)(PVOID context, PVOID *state);
    void               (*After)(PVOID state);
    /* ... and how the provider is asked whether somebody may listen, for the same reason.
       (In the host it is asked directly.) */
    HRESULT            (*MayListen)(struct _HOSTED_PROVIDER *hosted, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid);
    /* In the host (exwmiprv_service.c): told when nobody has it any more; its place in the
       list of all; and whether it has been taken back from the service. NULL and nothing
       in a program with a provider of its own. */
    void               (*Gone)(struct _HOSTED_PROVIDER *hosted);
    struct _HOSTED_PROVIDER *Next;
    BOOL                 IsTakenBack;
    BOOL                 IsInsideWmi;           /* in the host: Windows XP runs it in WMI's service
                                                   (exwmiprv_insidewmi.c)                            */
} HOSTED_PROVIDER;

/* The hosted provider one of whose stand-ins is called. */
#define HOSTED_OF(field, self) ((HOSTED_PROVIDER *)((BYTE *)(self) - __builtin_offsetof(HOSTED_PROVIDER, field)))

/* exwmiprv.c */
extern const EXWMI_GUID kIidUnknown;
extern const WCHAR g_providersKey[];            /* HKLM: the providers Setup has entered */

/* exwmiprv_desktop.c: the process COM starts starts the host, which first is where
   the WMI service is and then on the user's desktop. */
#define SERVE_SWITCH                    L"/serve"
BOOL StartHost(void);
void MeetTheService(LPCWSTR arguments);
void LeaveTheService(void);
void TellTheStarter(void);

/* exwmiprv_service.c: the process of the WMI service, the caller's to close; NULL: it does
   not run. And the providers it has been given, to be taken back when it has ended:
   TakeProvidersBack returns when they are gone, or have had time enough. Before that:
   whether the next service was so quick that it has been given one here. */
HANDLE ProcessOfTheService(void);
void   PrepareGivenProviders(void);             /* once, before the first provider */
void   RememberGiven(HOSTED_PROVIDER *hosted);
BOOL   HasNextServiceAsked(void);
void   TakeProvidersBack(void);

/* exwmiprv_provider.c: the object handed to the WMI service for a provider's own
   (which it keeps a reference to), and how many of them there are. Its IUnknown is the
   HOSTED_PROVIDER itself. */
HRESULT WrapProvider(COM_UNKNOWN *provider, const EXWMI_GUID *interfaceId, PVOID *object);
extern LONG volatile g_providersAlive;

/* exwmiprv_namespace.c: what a provider is given in place of the service's
   namespace, the caller's to release with EndNamespace: from then on it answers
   WBEM_E_SHUTTING_DOWN to a provider that still has it. `isInsideWmi`: HOSTED_PROVIDER's. */
HRESULT GiveNamespace(WBEM_SERVICES *ofTheService, BOOL isInsideWmi, WBEM_SERVICES **given);
void    EndNamespace(WBEM_SERVICES *given);
/* Whether others may act with the identity the thread has taken, or only ask who it is;
   FALSE without one. */
BOOL    MayActWithIdentity(void);

/* exwmiprv_answers.c: IWbemServices of a hosted provider. */
extern const WBEM_SERVICES_METHODS g_requestMethods;

/* exwmiprv_events.c: what the service asks an event provider for. */
AUDIENCE *MakeAudience(void);
void      ReleaseAudience(AUDIENCE *audience);
HRESULT   StartEvents(HOSTED_PROVIDER *hosted, WBEM_OBJECT_SINK *sink, LONG flags);
HRESULT   AddQuery(HOSTED_PROVIDER *hosted, DWORD id, LPWSTR language, LPWSTR text);
HRESULT   RemoveQuery(HOSTED_PROVIDER *hosted, DWORD id);
/* Set as long as the service may have queries from the time of a former host, which it has
   not told this one of (exwmiprv.c). And: whether there may be any query nobody here knows. */
extern BOOL volatile g_formerQueriesMayExist;
BOOL      MayMissQueries(void);
/* IWbemEventSink::SetBatchingParameters, alike for every sink. */
HRESULT WINAPI SinkSetBatching(WBEM_EVENT_SINK *self, LONG flags, DWORD maximumBytes, DWORD maximumMilliseconds);

/* exwmiprv_sinksecurity.c: who may get the events of a sink. Its provider sets it
   (IWbemEventSink::SetSinkSecurity), and the events go to `sink` with it. */
typedef struct _SINK_DESCRIPTOR SINK_DESCRIPTOR;
typedef struct {
    CRITICAL_SECTION_ Lock;
    SINK_DESCRIPTOR  *Descriptor;               /* NULL: everybody, or whom each event names itself */
} SINK_SECURITY;
void    BeginSinkSecurity(SINK_SECURITY *security);
void    EndSinkSecurity(SINK_SECURITY *security);
HRESULT SetSinkDescriptor(SINK_SECURITY *security, LONG bytes, const BYTE *descriptor);
HRESULT IndicateSecurely(SINK_SECURITY *security, WBEM_OBJECT_SINK *sink, LONG count, WBEM_OBJECT **events);

/* exwmiprv_filterproxy.c: once, before the first provider. */
void PrepareFilterProxies(void);

/* exwmiprv_objects.c: once, before the first provider; and for each class a
   provider is given. */
void PrepareToTeachObjects(void);
void TeachObjects(WBEM_OBJECT *object);

/* exwmiprv_imports.c: for each DLL of Windows XP's, after it is loaded, and what it is. */
#define LIBRARY_OF_A_PROVIDER           1u
#define LIBRARY_INSIDE_WMI              2u      /* its providers Windows XP runs in WMI's service      */
#define LIBRARY_OF_MESSAGES             4u      /* wmimsg.dll                                          */
void PrepareLibrary(HMODULE module, DWORD kind);

/* exwmiprv_insidewmi.c: CoImpersonateClient and CoCreateInstance for these providers.
   exwmiprv.c: a provider of Setup's list as an object of this process, REGDB_E_CLASSNOTREG
   when the class is none of them. */
HRESULT WINAPI ImpersonateInsideWmi(void);
HRESULT WINAPI CreateInsideWmi(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId, PVOID *object);
HRESULT MakeProviderHere(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object);
/* exwmiprv_received.c: CoCreateInstance for wmimsg.dll. */
HRESULT WINAPI CreateForMessages(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId, PVOID *object);
#define REGDB_E_CLASSNOTREG_            ((HRESULT)0x80040154L)

/* exwmiprv_printers.c: PrintUIEntryW, as Windows XP's provider calls it. */
DWORD WINAPI PrinterCommand(HANDLE window, HMODULE instance, LPCWSTR commandLine, UINT show);

/* exwmiprv_own.c: a provider of this program's own ... */
typedef struct _OWN_PROVIDER_KIND OWN_PROVIDER_KIND;
typedef struct _OWN_PROVIDER {
    PROVIDER_INIT            Init;
    WBEM_SERVICES            Requests;
    WBEM_EVENT_PROVIDER      Events;
    WBEM_QUERY_SINK          Queries;
    EVENT_SECURITY           Security;
    PROVIDER_IDENTITY        Identity;
    LONG volatile            References;
    const OWN_PROVIDER_KIND *Kind;
    WBEM_SERVICES           *Namespace;         /* what it was given at its start, and the name of it */
    BSTR                     NamespaceName;
    /* StateBytes of the provider's own follow (OwnState), zeros at first */
} OWN_PROVIDER;
static __inline PVOID OwnState(OWN_PROVIDER *provider) { return provider + 1; }

/* ... and what it does. A routine that is missing is a request it refuses. Each
   answers before it returns, `sink` takes the objects; its result ends the request. */
struct _OWN_PROVIDER_KIND {
    HRESULT (*GetObject)(OWN_PROVIDER *provider, BSTR path, PVOID context, WBEM_OBJECT_SINK *sink);
    HRESULT (*Enumerate)(OWN_PROVIDER *provider, BSTR className, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink);
    HRESULT (*Query)(OWN_PROVIDER *provider, BSTR language, BSTR query, PVOID context, WBEM_OBJECT_SINK *sink);
    HRESULT (*PutInstance)(OWN_PROVIDER *provider, WBEM_OBJECT *instance, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink);
    HRESULT (*DeleteInstance)(OWN_PROVIDER *provider, BSTR path, PVOID context, WBEM_OBJECT_SINK *sink);
    HRESULT (*CallMethod)(OWN_PROVIDER *provider, BSTR path, BSTR method, PVOID context, WBEM_OBJECT *input,
                          WBEM_OBJECT_SINK *sink);
    /* an event provider has all three */
    HRESULT (*ProvideEvents)(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink, LONG flags);
    HRESULT (*NewQuery)(OWN_PROVIDER *provider, DWORD id, BSTR language, BSTR query);
    HRESULT (*CancelQuery)(OWN_PROVIDER *provider, DWORD id);
    /* ... and may have this one: whether somebody may ask the query (EVENT_SECURITY) */
    HRESULT (*MayListen)(OWN_PROVIDER *provider, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid);
    /* the instance of __Win32Provider it is made for, which the service tells event providers */
    HRESULT (*TakeRegistration)(OWN_PROVIDER *provider, WBEM_OBJECT *registration);
    SIZE_T  StateBytes;
    void    (*Begin)(OWN_PROVIDER *provider);
    void    (*End)(OWN_PROVIDER *provider);
};
HRESULT MakeOwnProvider(const OWN_PROVIDER_KIND *kind, const EXWMI_GUID *interfaceId, PVOID *object);
/* exwmiprv_ownclasses.c: the class object of such a provider, as a provider's DLL
   gives it (DllGetClassObject). */
HRESULT WINAPI GetOwnProviderClass(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object);

extern const OWN_PROVIDER_KIND g_driverMethods;                         /* exwmiprv_drivers.c   */
extern const OWN_PROVIDER_KIND g_clientRegistry;                        /* exwmiprv_clients.c   */
extern const OWN_PROVIDER_KIND g_decoupledProvider;                     /* exwmiprv_decoupled.c */

/* exwmiprv_clients.c: a program with a provider of its own. */
#define CLIENT_ID_CHARACTERS            40
#define CLIENTS_AT_MOST                 64              /* of one provider */
typedef enum {                                          /* whose identity a request has there    */
    PROGRAM_ITSELF,                                     /* nobody's: the service does not say    */
    REQUESTER_TO_BE_KNOWN,                              /* the program may ask who it is, ...    */
    REQUESTER_TO_ACT_FOR                                /* ... and act for him                   */
} REQUEST_IDENTITY;
typedef struct _CLIENT {
    LONG volatile    References;
    WCHAR            Id[CLIENT_ID_CHARACTERS];          /* its registration's number             */
    HANDLE           Process;
    BOOL             IsHere;                            /* the provider is in this process       */
    HANDLE           Identity;                          /* the process's, for calls to it        */
    REQUEST_IDENTITY Requests;
    COM_UNKNOWN     *Provider;                          /* the provider's object there ...       */
    WBEM_SERVICES   *Services;                          /* ... and what takes requests, or NULL  */
} CLIENT;
void    HoldClient(CLIENT *client);
void    ReleaseClient(CLIENT *client);
BOOL    IsClientGone(const CLIENT *client);             /* its process has ended */
BOOL    IsClientRegistered(const CLIENT *client);       /* it runs and has not taken the provider back */
/* The programs that have registered a provider: those that are not among `clients` are
   put behind them, each held for the caller; how many there are then. */
DWORD   AddNewClients(LPCWSTR scope, LPCWSTR provider, CLIENT **clients, DWORD count);
/* The program has ended, or taken its provider back. */
void    ForgetClient(LPCWSTR id);
/* Whether the one whose token this is may give the data of the registration's provider. */
HRESULT CheckRightToProvide(WBEM_OBJECT *registration, HANDLE caller);
/* An interface of the provider there. Every call to the program, the release of such an
   interface too, stands between BeginCallTo and EndCallTo, which give the thread the
   program's own identity for it. */
HRESULT ClientInterface(CLIENT *client, const EXWMI_GUID *interfaceId, PVOID *object);
typedef struct { HANDLE PutDown; } CLIENT_CALL;
void    BeginCallTo(const CLIENT *client, CLIENT_CALL *call);
void    EndCallTo(CLIENT_CALL *call);
/* Whether the call the thread works on may be the program's: it is its user's. A provider
   in this process calls without COM: the thread may be at work on anybody's request then. */
BOOL    IsCallOf(const CLIENT *client);

/* exwmiprv_requester.c: the context a request goes to the program with, made from the one
   it came with (or NULL): in it the program finds who asks. EndTelling when the program
   has answered. */
typedef struct { WBEM_CONTEXT *Context; HANDLE Token; } TOLD_REQUEST;
HRESULT TellWhoAsks(const CLIENT *client, PVOID context, TOLD_REQUEST *told);
void    EndTelling(const CLIENT *client, TOLD_REQUEST *told);
/* The same by hand. The token of the one whose request this thread works on, the caller's to
   close; NULL: he lets nobody know who he is. A handle in the program to a copy of it, with
   which the program may act for him or only ask who he is; NULL: the program has ended. */
HANDLE  TokenOfRequester(void);
HANDLE  HandOverToken(const CLIENT *client, HANDLE token, BOOL mayAct);
void    TakeTokenBack(const CLIENT *client, HANDLE there);

/* exwmiprv_listeners.c: a program has registered a provider, or taken it back: whoever
   listens to its events learns of it before these return. */
void    TellListeners(LPCWSTR scope, LPCWSTR provider);
void    TellListenersOfEnd(LPCWSTR clientId);
void    TellProgramsAnew(void);                         /* g_formerQueriesMayExist has changed */
void    PrepareDecoupledProviders(void);                /* once, before the first provider */
extern LONG volatile g_programsAtWork;                  /* programs this host has yet to finish with */

/* exwmiprv_events.c: the class behind FROM, the caller's to free; NULL without one. */
BSTR    ClassNameIn(LPCWSTR query);

/* exwmiprv_restart.c: the libraries WMI's service gets from COM for itself, noted before they
   are registered anew; the service started again when they are others now. */
#define CLASSES_OF_THE_SERVICE  2
typedef struct { WCHAR Path[CLASSES_OF_THE_SERVICE][MAX_PATH]; } SERVICE_LIBRARIES;
void    NoteServiceLibraries(SERVICE_LIBRARIES *libraries);
void    RestartServiceWithOtherLibraries(const SERVICE_LIBRARIES *before);

/* exwmiprv_register.c: "/register" and "/unregister". */
HRESULT RegisterClasses(void);
HRESULT UnregisterClasses(void);
/* Is a provider's class ("{...}") one this program serves? */
BOOL    IsOurProvider(LPCWSTR classText);
/* exwmiprv_revive.c: "/revive"; and the same for one provider in its namespace. */
HRESULT ReviveEventProviders(void);
HRESULT ReviveProvider(WBEM_SERVICES *services, LPCWSTR provider);

#endif /* EXWMIPRV_H */
