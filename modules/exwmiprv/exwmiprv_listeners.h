/*===========================================================================
  exwmiprv_listeners.h -- what the source files for the events of programs share:
                            exwmiprv_listeners.c  those who listen to a provider's
                                                  events, and the programs that give
                                                  them, each with a thread here
                            exwmiprv_admission.c  whether somebody may listen
                            exwmiprv_pipes.c      the programs without COM: they come
                                                  through a pipe
                            exwmiprv_eventdata.c  ... and what comes through it
===========================================================================*/
#ifndef EXWMIPRV_LISTENERS_H
#define EXWMIPRV_LISTENERS_H

#include "exwmiprv.h"
#include "exwmipipe.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);

/* Who listens: the maker of a permanent subscription is named by his SID, anybody else by a
   token that says who he is. Neither: nobody knows. */
typedef struct { HANDLE Token; LONG SidBytes; BYTE Sid[SID_BYTES_AT_MOST]; } LISTENING_USER;

typedef struct _LISTENED_QUERY {                /* what somebody listens for                            */
    struct _LISTENED_QUERY *Next;
    DWORD Id;                                   /* the service's number for it                          */
    BSTR  Language, Text;
    BSTR  ClassName;                            /* the one behind FROM; NULL: there is none             */
    LISTENING_USER User;
    DWORD Asked;                                /* the moment (LISTENERS.Moment) when the programs were
                                                   asked whether he may; those that have come since have
                                                   not been                                             */
} LISTENED_QUERY;

typedef struct _TOLD_QUERY { struct _TOLD_QUERY *Next; DWORD Id; } TOLD_QUERY;

typedef struct _QUESTION {                      /* may he listen? To one program.                       */
    struct _QUESTION *Next;                     /* in the list of the program's thread                  */
    struct _QUESTION *NextAsked;                /* in the list of the one who asks                      */
    LONG volatile     References;               /* those two                                            */
    BSTR              Language, Text;
    LISTENING_USER    User;
    const struct _EVENT_LINK *Link;             /* the program, only to be known again                  */
    DWORD             LongestWait;              /* milliseconds                                         */
    DWORD             Number;                   /* for a program that answers through a pipe            */
    HANDLE            IsAnswered;
    HRESULT           Answer;
} QUESTION;

typedef struct _LISTENERS LISTENERS;
typedef struct _PIPE_SERVER PIPE_SERVER;
typedef struct _EVENT_LINK EVENT_LINK;

struct _LISTENERS {
    LONG volatile     References;               /* the provider, each program's thread, each gate          */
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
    DWORD             Absent;                   /* so many programs without COM have not come in time       */
    DWORD             Moment;                   /* counts what has to be told apart by time                */
    BSTR              AskedText;                /* the query the service has asked about last ...          */
    LISTENING_USER    AskedUser;                /* ... for whom, and when: it comes next                   */
    DWORD             AskedMoment;
};

struct _EVENT_LINK {                            /* a program, and the thread that works with it            */
    EVENT_LINK   *Next;
    LISTENERS    *Listeners;                    /* held                                                    */
    CLIENT       *Client;                       /* NULL: it has come through a pipe                        */
    HANDLE        Changed;                      /* there is something to tell, or it is over               */
    BOOL volatile IsOver;
    DWORD         Known;                        /* so many of the listeners' changes the program knows of  */
    BOOL          IsLate;                       /* it has not answered in time once, and not since: nobody
                                                   waits for it any more, and nobody new may listen        */
    TOLD_QUERY   *Told;                         /* the queries it knows                                    */
    DWORD         Begun;                        /* the moment it came                                      */
    QUESTION     *Questions;                    /* those it has yet to answer                              */
};

/* What a program does not know yet (NextToTell): a query that has come, or (Text NULL) one that
   is over. What is in it is the caller's: ForgetNews. */
typedef struct {
    DWORD Id;
    BSTR  Language, Text;
    BOOL  IsUnasked;                            /* the program came later than the one who listens */
    LISTENING_USER User;
} QUERY_NEWS;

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
/* The next thing the program does not know yet; FALSE when there is nothing more. */
BOOL       NextToTell(EVENT_LINK *link, QUERY_NEWS *news);
void       ForgetNews(QUERY_NEWS *news);
/* The programs that have registered the provider and have no thread here yet get one; those
   without COM come by themselves. */
void       MeetPrograms(LISTENERS *listeners);
/* Until all of them have come, for a while: one may have no right to. */
void       AwaitConnections(LISTENERS *listeners);
/* How many changes there have been; and: the program knows of so many. */
DWORD      ChangesOf(LISTENERS *listeners);
void       LinkKnows(EVENT_LINK *link, DWORD changes);
/* The service's sink, held for the caller, or NULL. */
WBEM_OBJECT_SINK *SinkOfTheService(LISTENERS *listeners);
/* Whether a query is, or may be, about this class or one it is derived from. */
BOOL       IsListenedTo(LISTENERS *listeners, LPCWSTR className, WBEM_OBJECT *definition);

/*---------------------------------------------------------------------------
  exwmiprv_admission.c: whether somebody may listen (EVENT_SECURITY).
---------------------------------------------------------------------------*/
#define PROGRAM_IS_GONE                 ((HRESULT)0xA0000001L)  /* an answer of nobody's: the program has ended */
#define WBEM_E_PROVIDER_NOT_CAPABLE_    ((HRESULT)0x80041024L)
/* The service asks: every program is. */
HRESULT    MayListen(LISTENERS *listeners, LPCWSTR language, LPCWSTR text, LONG sidBytes, const BYTE *sid);
/* The query it has asked about has come, or another one: who listens. With the listeners locked. */
void       TakeAskedUser(LISTENERS *listeners, LISTENED_QUERY *query);
/* For a program's thread: the next question, which it has to answer; NULL: there is none. */
QUESTION  *TakeQuestion(EVENT_LINK *link);
void       AnswerQuestion(QUESTION *question, HRESULT answer);
/* The program is asked; `security` NULL: it does not mind. */
HRESULT    AskProgram(CLIENT *client, EVENT_SECURITY *security, LPCWSTR language, LPCWSTR text, const LISTENING_USER *user);
BOOL       IsRefusal(HRESULT answer);
/* A program that has come later refuses one who listens already. The service asks all of them
   anew, about everybody. */
void       HaveServiceAskAnew(LISTENERS *listeners);
BOOL       CopyUser(LISTENING_USER *copy, const LISTENING_USER *user);
void       ForgetUser(LISTENING_USER *user);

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
