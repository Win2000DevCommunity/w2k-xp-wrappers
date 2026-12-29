/*===========================================================================
  exwmiprv_listeners.h -- what the source files for the events of programs share:
                            exwmiprv_listeners.c  those who listen to a provider's
                                                  events, and the programs that give
                                                  them, each with a thread here
                            exwmiprv_pipes.c      the programs without COM: they come
                                                  through a pipe
                            exwmiprv_eventdata.c  ... and what comes through it
===========================================================================*/
#ifndef EXWMIPRV_LISTENERS_H
#define EXWMIPRV_LISTENERS_H

#include "exwmiprv.h"
#include "exwmipipe.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);

typedef struct _LISTENED_QUERY {                /* what somebody listens for                            */
    struct _LISTENED_QUERY *Next;
    DWORD Id;                                   /* the service's number for it                          */
    BSTR  Language, Text;
    BSTR  ClassName;                            /* the one behind FROM; NULL: there is none             */
} LISTENED_QUERY;

typedef struct _TOLD_QUERY { struct _TOLD_QUERY *Next; DWORD Id; } TOLD_QUERY;

typedef struct _LISTENERS LISTENERS;
typedef struct _PIPE_SERVER PIPE_SERVER;
typedef struct _EVENT_LINK EVENT_LINK;

/* The way to the service's sink: the programs with COM have this one. */
typedef struct {
    WBEM_OBJECT_SINK Sink;
    LISTENERS       *Listeners;
} EVENT_GATE;

struct _LISTENERS {
    EVENT_GATE        Gate;
    LONG volatile     References;               /* the provider, each program's thread, the gate's holders */
    struct _LISTENERS *Next;                    /* in the host's list                                      */
    BSTR              Scope, Provider;          /* the registration's namespace and name                   */
    WBEM_OBJECT      *Registration;             /* ... and the registration, or NULL                       */
    WBEM_SERVICES    *Namespace;                /* where the classes of the events are                     */
    PIPE_SERVER      *Server;                   /* NULL: the programs of this provider have COM            */
    CRITICAL_SECTION_ Lock;                     /* for all that follows                                    */
    WBEM_OBJECT_SINK *OfTheService;             /* NULL before ProvideEvents and after the end             */
    LONG              Flags;
    LISTENED_QUERY   *Queries;
    DWORD             LastQueryTime;            /* of the newest one                                       */
    DWORD             Changes;                  /* how often something of this has changed                 */
    EVENT_LINK       *Links;
    BOOL              IsOver;
};

struct _EVENT_LINK {                            /* a program, and the thread that works with it            */
    EVENT_LINK   *Next;
    LISTENERS    *Listeners;                    /* held                                                    */
    CLIENT       *Client;                       /* NULL: it has come through a pipe                        */
    HANDLE        Changed;                      /* there is something to tell, or it is over               */
    BOOL volatile IsOver;
    DWORD         Known;                        /* so many of the listeners' changes the program knows of  */
    BOOL          IsLate;                       /* it has not answered in time once, and not since: nobody
                                                   waits for it any more                                   */
    TOLD_QUERY   *Told;                         /* the queries it knows                                    */
};

/*---------------------------------------------------------------------------
  exwmiprv_listeners.c.
---------------------------------------------------------------------------*/
/* Those who listen to one event provider. The registration and the namespace are held. */
LISTENERS *MakeListeners(LPCWSTR scope, LPCWSTR provider, WBEM_OBJECT *registration, WBEM_SERVICES *services);
/* Nobody listens any more: the service's sink is let go, whatever a program still has. */
void       EndListeners(LISTENERS *listeners);
/* What the service calls an event provider for. */
HRESULT    ListenersTakeSink(LISTENERS *listeners, WBEM_OBJECT_SINK *sink, LONG flags);
HRESULT    ListenersAddQuery(LISTENERS *listeners, DWORD id, BSTR language, BSTR text);
HRESULT    ListenersRemoveQuery(LISTENERS *listeners, DWORD id);

/* For a program's thread. The link is the first thing in what is given to `routine`; the
   thread ends it with EndLink and takes itself out of g_programsAtWork at its own end.
   FALSE: there is no thread, nothing of the link is kept. */
BOOL       StartLink(LISTENERS *listeners, EVENT_LINK *link, THREAD_ROUTINE routine);
void       EndLink(EVENT_LINK *link);
/* The next thing the program does not know yet: a query that has come (its texts are the
   caller's to free) or one that is over (`*text` NULL); FALSE when there is nothing more. */
BOOL       NextToTell(EVENT_LINK *link, DWORD *id, BSTR *language, BSTR *text);
/* How many changes there have been; and: the program knows of so many. */
DWORD      ChangesOf(LISTENERS *listeners);
void       LinkKnows(EVENT_LINK *link, DWORD changes);
/* The service's sink, held for the caller, or NULL. */
WBEM_OBJECT_SINK *SinkOfTheService(LISTENERS *listeners);
/* Whether a query is, or may be, about this class or one it is derived from. */
BOOL       IsListenedTo(LISTENERS *listeners, LPCWSTR className, WBEM_OBJECT *definition);

/*---------------------------------------------------------------------------
  exwmiprv_pipes.c: the pipe for the programs of a provider without COM.
---------------------------------------------------------------------------*/
PIPE_SERVER *StartPipeServer(LISTENERS *listeners);
/* No program can connect any more. `isLast`: no other provider here has the same registration. */
void         EndPipeServer(PIPE_SERVER *server, BOOL isLast);
void         ReleasePipeServer(PIPE_SERVER *server);
/* How many programs have the provider, connected or about to be. */
DWORD        ProgramsOf(const PIPE_SERVER *server);

/*---------------------------------------------------------------------------
  exwmiprv_eventdata.c.
---------------------------------------------------------------------------*/
/* Whether so many bytes from a program are an event, whole and with nothing wrong in it. */
BOOL    IsEventData(const EVENT_DATA *data, DWORD room);
/* The object an event is: an instance of `definition` with the event's values. A property the
   class does not have, or not for such a value, is left out (Windows XP lets the whole event
   go). `services`: for the classes of objects in it. */
HRESULT MakeEventObject(WBEM_SERVICES *services, WBEM_OBJECT *definition, const EVENT_DATA *data, WBEM_OBJECT **instance);
HRESULT TakeDefinition(WBEM_SERVICES *services, LPCWSTR className, WBEM_OBJECT **definition);

#endif /* EXWMIPRV_LISTENERS_H */
