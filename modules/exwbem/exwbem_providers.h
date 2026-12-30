/*===========================================================================
  exwbem_providers.h -- the providers Windows 2000's WMI service has loaded, as the files
                        below share them. They work in the service's process.
      exwbem_loading.c      the service asks COM for a provider, and COM is asked here
      exwbem_loaded.c       what the service holds in a provider's place: requests are
                            counted, and it can be suspended, unloaded and loaded again
      exwbem_admission.c    a provider is asked who may listen to its events
      exwbem_aboutproviders.c  Windows XP's classes about them, Msft_Providers and
                            Msft_WmiProvider_Counters
      exwbem_providerevents.c  ... and the events: a provider is loaded, a request goes to it
      exwbem_selfevents.c   how these events come to who listens
===========================================================================*/
#ifndef EXWBEM_PROVIDERS_H
#define EXWBEM_PROVIDERS_H

#include "exwbem.h"
#include "../exwmiprv/exwmiprv.h"

#define WBEM_E_PROVIDER_SUSPENDED_      ((HRESULT)0x80041081L)
#define WBEM_E_PROVIDER_DISABLED_       ((HRESULT)0x8004108AL)
/* HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE): the process that has the object is gone. */
#define RPC_E_SERVER_UNAVAILABLE_       ((HRESULT)0x800706BAL)

/* The interfaces the service asks a provider for besides those of exwmi.h. What is only
   passed on is a PVOID. */
typedef struct _PERFORMANCE_PROVIDER PERFORMANCE_PROVIDER;              /* IWbemHiPerfProvider */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PERFORMANCE_PROVIDER);
    HRESULT (WINAPI *QueryInstances)(PERFORMANCE_PROVIDER *self, PVOID services, LPWSTR className, LONG flags, PVOID context, PVOID sink);
    HRESULT (WINAPI *CreateRefresher)(PERFORMANCE_PROVIDER *self, PVOID services, LONG flags, PVOID *refresher);
    HRESULT (WINAPI *CreateRefreshableObject)(PERFORMANCE_PROVIDER *self, PVOID services, PVOID model, PVOID refresher, LONG flags,
                                              PVOID context, PVOID *object, LONG *id);
    HRESULT (WINAPI *StopRefreshing)(PERFORMANCE_PROVIDER *self, PVOID refresher, LONG id, LONG flags);
    HRESULT (WINAPI *CreateRefreshableEnum)(PERFORMANCE_PROVIDER *self, PVOID services, LPCWSTR className, PVOID refresher, LONG flags,
                                            PVOID context, PVOID enumerator, LONG *id);
    HRESULT (WINAPI *GetObjects)(PERFORMANCE_PROVIDER *self, PVOID services, LONG count, PVOID *objects, LONG flags, PVOID context);
} PERFORMANCE_PROVIDER_METHODS;
struct _PERFORMANCE_PROVIDER { const PERFORMANCE_PROVIDER_METHODS *Methods; };

typedef struct _PROPERTY_PROVIDER PROPERTY_PROVIDER;                    /* IWbemPropertyProvider */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROPERTY_PROVIDER);
    HRESULT (WINAPI *GetProperty)(PROPERTY_PROVIDER *self, LONG flags, BSTR locale, BSTR classContext, BSTR instanceContext,
                                  BSTR propertyContext, WMI_VALUE *value);
    HRESULT (WINAPI *PutProperty)(PROPERTY_PROVIDER *self, LONG flags, BSTR locale, BSTR classContext, BSTR instanceContext,
                                  BSTR propertyContext, const WMI_VALUE *value);
} PROPERTY_PROVIDER_METHODS;
struct _PROPERTY_PROVIDER { const PROPERTY_PROVIDER_METHODS *Methods; };

typedef struct _CONSUMER_PROVIDER CONSUMER_PROVIDER;                    /* IWbemEventConsumerProvider */
typedef struct {
    EXWMI_UNKNOWN_METHODS(CONSUMER_PROVIDER);
    HRESULT (WINAPI *FindConsumer)(CONSUMER_PROVIDER *self, WBEM_OBJECT *consumer, PVOID *sink);
} CONSUMER_PROVIDER_METHODS;
struct _CONSUMER_PROVIDER { const CONSUMER_PROVIDER_METHODS *Methods; };

typedef struct _CONSUMER_SINK CONSUMER_SINK;                            /* IWbemUnboundObjectSink */
typedef struct {
    EXWMI_UNKNOWN_METHODS(CONSUMER_SINK);
    HRESULT (WINAPI *IndicateToConsumer)(CONSUMER_SINK *self, WBEM_OBJECT *consumer, LONG count, WBEM_OBJECT **events);
} CONSUMER_SINK_METHODS;
struct _CONSUMER_SINK { const CONSUMER_SINK_METHODS *Methods; };

/* The requests that are counted: ProviderOperation_... in Windows XP's classes
   (kCounters in exwbem_aboutproviders.c has the names in this order). */
typedef enum {
    REQUEST_GET_OBJECT, REQUEST_PUT_CLASS, REQUEST_DELETE_CLASS, REQUEST_ENUMERATE_CLASSES, REQUEST_PUT_INSTANCE,
    REQUEST_DELETE_INSTANCE, REQUEST_ENUMERATE_INSTANCES, REQUEST_QUERY, REQUEST_CALL_METHOD, REQUEST_QUERY_INSTANCES,
    REQUEST_CREATE_REFRESHER, REQUEST_CREATE_REFRESHED_OBJECT, REQUEST_STOP_REFRESHING, REQUEST_CREATE_REFRESHED_LIST,
    REQUEST_GET_OBJECTS, REQUEST_GET_PROPERTY, REQUEST_PUT_PROPERTY, REQUEST_PROVIDE_EVENTS, REQUEST_NEW_QUERY,
    REQUEST_CANCEL_QUERY, REQUEST_ACCESS_CHECK, REQUEST_SET_REGISTRATION, REQUEST_FIND_CONSUMER,
    REQUEST_KINDS,
    REQUEST_NOT_COUNTED = REQUEST_KINDS
} REQUEST_KIND;

/* The interfaces of a loaded provider. */
typedef enum {
    INTERFACE_INIT, INTERFACE_SERVICES, INTERFACE_PROPERTIES, INTERFACE_PERFORMANCE, INTERFACE_EVENTS, INTERFACE_QUERIES,
    INTERFACE_SECURITY, INTERFACE_IDENTITY, INTERFACE_CONSUMERS, INTERFACE_CONSUMER_SINK,
    PROVIDER_INTERFACES
} PROVIDER_INTERFACE;

typedef enum { PROVIDER_IN_USE, PROVIDER_SUSPENDED, PROVIDER_UNLOADED } PROVIDER_STATE;

/* A permanent consumer, for whom a provider of consumers works. */
typedef struct {
    BSTR NamespaceName, Path, PathThere;                /* its __PATH and its __RELPATH; NULL: not known */
    BSTR Machine;                                       /* where its provider is to run; NULL: here */
} PERMANENT_CONSUMER;

typedef struct _LOADED_PROVIDER LOADED_PROVIDER;
/* One of its interfaces: the service calls a pointer to this. `Copy` is NULL but for a copy
   that the service has made for a request in somebody's name (exwbem_loaded.c). */
typedef struct {
    const void              *Methods;
    LOADED_PROVIDER         *Provider;
    struct _INTERFACE_COPY  *Copy;
} LOADED_INTERFACE;

struct _LOADED_PROVIDER {
    COM_UNKNOWN      Identity;                          /* what the service holds */
    LOADED_INTERFACE Interfaces[PROVIDER_INTERFACES];
    LOADED_INTERFACE Security;                          /* IClientSecurity, for a provider in another process */
    LONG volatile    References;
    LOADED_PROVIDER *Next;                              /* in the list of all */
    EXWMI_GUID       ClassId;
    DWORD            ClassContext;                      /* CLSCTX_..., as the service has asked for the class */
    const void      *Record;                            /* until the start: where the service has the name; else NULL */
    BOOL             IsForEvents;                       /* the event system has it, as a provider of events */
    BOOL             IsConsumersSink;                   /* no provider: what one has made to take the events of its Consumer */
    LONG volatile    IsConsumerKnown;                   /* a provider of consumers: it is in use, ... */
    PERMANENT_CONSUMER Consumer;                        /* ... for this one first */
    LONG volatile    Requests[REQUEST_KINDS];
    /* Under Lock from here on. */
    CRITICAL_SECTION_ Lock;
    PROVIDER_STATE   State;
    COM_UNKNOWN     *Provider;                          /* the provider's own object; NULL while it is unloaded */
    PVOID            Own[PROVIDER_INTERFACES];          /* ... and its interfaces, as far as somebody has asked for them */
    DWORD            TimesLoaded;                       /* anew, behind this object */
    struct _INTERFACE_COPY *Copies;
    BOOL             IsStarted;                         /* it has been initialized, or needs no such thing */
    /* What it was started with, for the next time. */
    BSTR             Name, NamespaceName, User, Locale; /* NULL: none, or not known */
    LONG             InitFlags;
    WBEM_SERVICES   *Namespace;
};

/* exwbem_loaded.c */
/* The provider's object that COM has given the service becomes a loaded provider's; `name`
   is NULL when it is not known. NULL without memory: the service then gets the object
   itself. `provider` is the new one's from then on. */
LOADED_PROVIDER *ExwbemMakeLoadedProvider(COM_UNKNOWN *provider, const EXWMI_GUID *classId, DWORD classContext, LPCWSTR name);
HRESULT ExwbemLoadedInterface(LOADED_PROVIDER *provider, const EXWMI_GUID *interfaceId, PVOID *object);
void    ExwbemHoldLoaded(LOADED_PROVIDER *provider);
ULONG   ExwbemReleaseLoaded(LOADED_PROVIDER *provider);
/* Those that are started and not unloaded, at most `room` of them and each with a
   reference; returns how many there are. */
DWORD   ExwbemListLoaded(LOADED_PROVIDER **providers, DWORD room);
/* All requests since the service has begun. */
extern LONG volatile g_requestsOfAll[REQUEST_KINDS];
/* Windows XP's methods of Msft_Providers. */
HRESULT ExwbemSuspendProvider(LOADED_PROVIDER *provider);
HRESULT ExwbemResumeProvider(LOADED_PROVIDER *provider);
HRESULT ExwbemUnloadProvider(LOADED_PROVIDER *provider);
/* One that was unloaded, or was not loaded yet; WBEM_E_NOT_FOUND_: there is none of that name. */
HRESULT ExwbemLoadProvider(LPCWSTR namespaceName, LPCWSTR name);

/* exwbem_loading.c */
/* A new object of a provider's class, from COM, by any interface of its. */
HRESULT ExwbemCreateProvider(const EXWMI_GUID *classId, DWORD classContext, const EXWMI_GUID *interfaceId, COM_UNKNOWN **provider);
/* Whether what was read from the service's record can be the provider's name: the record
   has the namespace, too, with which the provider is now started. TRUE without a record. */
BOOL    ExwbemIsNameRight(const void *record, LPCWSTR namespaceName);

/* exwbem_aboutproviders.c */
typedef enum {                                          /* HostingSpecification: Windows XP's numbers       */
    IN_THE_SERVICE = 1,                                 /* "WmiCore"                                        */
    IN_ITS_OWN_PROCESS = 3,                             /* "SelfHost"                                       */
    IN_PROGRAMS = 4,                                    /* "Decoupled:Com"                                  */
    IN_THE_HOST = 5,                                    /* "LocalSystemHost"                                */
    IN_PROGRAMS_WITHOUT_COM = 10                        /* "Decoupled:NonCom"                               */
} HOSTING;
typedef struct {                                        /* what COM knows of a provider's class             */
    HOSTING Hosting;
    BSTR    ClassText, Name, Module, Program;           /* "{...}", the class's name, its DLL, or its program */
    DWORD   ThreadingModel;                             /* 0 "Apartment", 1 "Both", 2 "Free", 3 "Neutral", 4: not known */
} SERVER;
void    ExwbemFindServer(const EXWMI_GUID *classId, SERVER *server);
void    ExwbemForgetServer(SERVER *server);
/* A new object of a class, to be filled in. */
HRESULT ExwbemNewObject(WBEM_SERVICES *namespace, LPCWSTR className, WBEM_OBJECT **object);

/* exwbem_selfevents.c: an event of WMI's about itself is begun, gets its values and is given.
   Nothing of it waits, and nothing is done when nobody listens: ExwbemBeginEvent returns NULL
   then, which the others take. The names are constants; texts and objects are copied. */
typedef struct _SELF_EVENT SELF_EVENT;
BOOL        ExwbemIsEventWanted(LPCWSTR className);
SELF_EVENT *ExwbemBeginEvent(LPCWSTR className);
void        ExwbemPutText(SELF_EVENT *event, LPCWSTR property, LPCWSTR text);            /* NULL: it stays without a value */
void        ExwbemPutNamespace(SELF_EVENT *event, LPCWSTR namespaceName);                /* ... "Namespace", as the event system's own events have it */
void        ExwbemPutNumber(SELF_EVENT *event, LPCWSTR property, DWORD number);
void        ExwbemPutTruth(SELF_EVENT *event, LPCWSTR property, BOOL isTrue);
void        ExwbemPutObject(SELF_EVENT *event, LPCWSTR property, WBEM_OBJECT *object);
void        ExwbemPutBytes(SELF_EVENT *event, LPCWSTR property, const BYTE *bytes, DWORD count);
void        ExwbemGiveEvent(SELF_EVENT *event);
void        ExwbemGiveEventWith(SELF_EVENT *event, LPCWSTR namespaceName, LPCWSTR path); /* ... if this object is there (NULL: in any case) */
void        ExwbemForgetEvent(SELF_EVENT *event);                                        /* it is not given after all */
void        ExwbemPutAddress(SELF_EVENT *event, LPCWSTR property, const void *address);  /* as a number of 64 bits */
/* One of which is not known yet whether it has really happened: it waits until that is said for
   what it is about, `of`, or a second. */
void        ExwbemGiveUncertainEvent(SELF_EVENT *event, const void *of);
void        ExwbemSettleEvent(const void *of, BOOL hasHappened);
/* ... and the provider that gives them: its state and its routines. The event system tells
   the queries before it gives the sink. */
#define LISTENED_CLASS_CHARACTERS       64
#define LISTENED_QUERIES_AT_MOST        64u
typedef struct {
    DWORD Id;
    WCHAR ClassName[LISTENED_CLASS_CHARACTERS];         /* the class it asks for; empty: not known */
} LISTENED_QUERY;
typedef struct {
    WBEM_OBJECT_SINK *Sink;                             /* the event system's; NULL: this object gives no events */
    DWORD             QueryCount;
    LISTENED_QUERY    Queries[LISTENED_QUERIES_AT_MOST];
} SELF_EVENT_LISTENER;
HRESULT ExwbemProvideSelfEvents(OWN_PROVIDER *provider, WBEM_OBJECT_SINK *sink, LONG flags);
HRESULT ExwbemNewSelfEventQuery(OWN_PROVIDER *provider, DWORD id, BSTR language, BSTR query);
HRESULT ExwbemCancelSelfEventQuery(OWN_PROVIDER *provider, DWORD id);
void    ExwbemEndSelfEvents(OWN_PROVIDER *provider);

/* exwbem_providerevents.c: what has happened, for who listens. They return at once. */
void    ExwbemTellOfFailedClass(const EXWMI_GUID *classId, LPCWSTR namespaceName, LPCWSTR name, HRESULT result);     /* NULL: not known */
void    ExwbemTellOfStart(const LOADED_PROVIDER *provider, HRESULT result);
void    ExwbemTellOfEnd(const LOADED_PROVIDER *provider);
/* A provider of consumers is used, for this one first; and what it has made for one. Both later
   not any more. */
void    ExwbemTellOfConsumers(const LOADED_PROVIDER *provider, BOOL isLoaded);
void    ExwbemTellOfConsumersSink(const LOADED_PROVIDER *provider, const PERMANENT_CONSUMER *consumer, BOOL isLoaded);
/* What a request is about: what of it a kind has. */
typedef struct {
    LPCWSTR      First, Second;                         /* the path, the class or the query's language; the method or the query */
    WBEM_OBJECT *Object;                                /* what is written, or the method's parameters */
    LONG         Flags;
    DWORD        QueryId;
    const BYTE  *Sid;
    DWORD        SidBytes;
} REQUEST_DETAILS;
typedef struct _WATCHED_REQUEST WATCHED_REQUEST;
/* Before a request. NULL: nobody wants to know of its end. Otherwise the call has to be
   followed by ExwbemRequestHasComeBack, and `sink`, when the request has one, is now the one
   to be passed. */
WATCHED_REQUEST *ExwbemTellOfRequest(const LOADED_PROVIDER *provider, REQUEST_KIND kind, const REQUEST_DETAILS *details, PVOID *sink);
void    ExwbemRequestHasComeBack(WATCHED_REQUEST *request, HRESULT result);
/* The one an earlier request has got for this sink of the service's, with a reference, or NULL. */
PVOID   ExwbemFindToldSink(PVOID servicesSink);

/*---------------------------------------------------------------------------
  exwbem_admission.c: the event system's question whether somebody may listen (`isInPrograms`:
  the provider is one of programs' own), and the query that comes next (`isAsked`: the provider
  wants to be asked).
---------------------------------------------------------------------------*/
#define WBEM_E_PROVIDER_NOT_CAPABLE_    ((HRESULT)0x80041024L)
#define WBEM_E_ACCESS_DENIED_           ((HRESULT)0x80041003L)
HRESULT ExwbemMayListen(EVENT_SECURITY *provider, BOOL isInPrograms, LPCWSTR language, LPCWSTR query, LONG sidBytes, const BYTE *sid);
HRESULT ExwbemTellQuery(WBEM_QUERY_SINK *provider, BOOL isAsked, DWORD id, LPWSTR language, LPWSTR query);

#endif /* EXWBEM_PROVIDERS_H */
