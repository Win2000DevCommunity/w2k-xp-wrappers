/*===========================================================================
  exwbem_eventsystem.h -- what stands between the filters of Windows 2000's event system and
                          their events, inside WMI's service, as four source files share it:
      exwbem_eventsystem.c    gets in between: queries with LIKE, and who gets whose events
      exwbem_filternotes.c    what is kept of each filter: what it asks for, who has asked, what
                              the providers have said of him, whether it is on
      exwbem_keptevents.c     its events while a provider has still to be asked about him
      exwbem_farevents.c      a filter that waits for the events of another namespace
      exwbem_eventtime.c      an event with the time it happened at
      exwbem_eventaccess.c    an event that not everybody may get, and a filter that does not
                              take everybody's
      exwbem_maker.c          what the maker of a permanent subscription may get
      exwbem_subsystem.c      in between the service's core and the event system: who begins to
                              listen, and whose listening is ended for him
  (Whether somebody may listen at all: exwbem_admission.c, at the providers' side.)
===========================================================================*/
#ifndef EXWBEM_EVENTSYSTEM_H
#define EXWBEM_EVENTSYSTEM_H

#include "exwbem.h"
#include "exwbem_query.h"

/* exwbem_eventsystem.c. A filter is held while it gets events; FALSE: it is on its way out,
   and there is nothing to let go. */
BOOL    ExwbemHoldFilter(PVOID filter);
void    ExwbemLetFilterGo(PVOID filter);
/* Events that have met its query, to be passed on; the second one leaves out those that do not
   meet the query with LIKE, and those who asks may not get. */
HRESULT ExwbemGiveToFilter(PVOID filter, LONG count, WBEM_OBJECT **events);
HRESULT ExwbemPassOn(PVOID filter, LONG count, WBEM_OBJECT **events);
/* What the event system knows of it: whether it belongs to a permanent subscription; the call a
   program has asked with it (NULL: nobody knows, or it is a permanent one); the identity behind
   that call, the caller's to close (NULL: that cannot be said); its name as Windows XP tells it,
   to be freed with SysFreeString (NULL: not known). */
BOOL    ExwbemIsPermanent(PVOID filter);
PVOID   ExwbemCallOfFilter(PVOID filter);
HANDLE  ExwbemIdentityBehind(PVOID filter);
BSTR    ExwbemNameOfFilter(PVOID filter);
/* Whether it is this service itself that asks with this query, for a permanent subscription in
   another namespace. */
BOOL    ExwbemIsForSubscription(LPCWSTR query);

/*---------------------------------------------------------------------------
  exwbem_filternotes.c
---------------------------------------------------------------------------*/
/* What a filter's text says, and what else there is to know when it is switched on. */
typedef struct {
    BSTR        Text;                           /* the query as the event system and the providers get it */
    BSTR        Asked;                          /* ... and as it was asked */
    BSTR        FarNamespace;                   /* where its events come from, when it lies in another one; else NULL */
    LIKE_QUERY *Query;                          /* the filter's own; NULL: one without LIKE */
    BOOL        WantsAll;                       /* "SELECT *": the others' properties are taken out by their
                                                   places in the class behind this module */
    BOOL        TakesNobodys;                   /* what it says about whose events it takes is nothing: it gets none */
    BOOL        IsSubscriptions;                /* this service itself listens with it, for a permanent subscription in
                                                   another namespace: nobody else is to hear of that */
    PVOID       Access;                         /* whose events it takes; NULL: everybody's (LocalFree) */
    PVOID       Maker;                          /* the SID of a permanent subscription's; NULL: a program's (LocalFree) */
} FILTER_FACTS;
void    ExwbemNoFacts(FILTER_FACTS *facts);
void    ExwbemFreeFacts(FILTER_FACTS *facts);

/* FALSE: there is no memory. */
BOOL    ExwbemPrepareFilterNotes(void);
/* What counts for the filter from now on. FALSE: no memory, and the facts are still the
   caller's. */
BOOL    ExwbemNoteFilter(PVOID filter, const FILTER_FACTS *facts);
void    ExwbemForgetFilter(PVOID filter);
/* The filter's query with LIKE, with a reference, or NULL; whether it asks for all properties. */
LIKE_QUERY *ExwbemQueryOfFilter(PVOID filter, BOOL *wantsAll);
BOOL    ExwbemWantsAll(PVOID filter);
/* Whether the filter is to get events at all, after what the providers have said; those of the
   one whose call this is; and this one. */
BOOL    ExwbemIsAdmitted(PVOID filter);
BOOL    ExwbemTakesThese(PVOID filter);
BOOL    ExwbemMayGet(PVOID filter, WBEM_OBJECT *event);
/* The event system switches it on; that has failed; it switches it off. */
void    ExwbemFilterIsOn(PVOID filter);
void    ExwbemFilterHasFailed(PVOID filter);
void    ExwbemFilterIsOff(PVOID filter);

/* The service's core has something for the event system to do (exwbem_subsystem.c): what the
   thread does until it leaves is about this namespace, and, with a sink, for somebody who
   begins to listen; the event system makes his filter meanwhile. */
typedef struct _LISTENING_PLACE {
    LPCWSTR                  NamespaceName;
    WBEM_OBJECT_SINK        *Sink;              /* NULL: nobody begins to listen */
    PVOID                    Filter;
    struct _LISTENING_PLACE *Former;
} LISTENING_PLACE;
void    ExwbemEnterPlace(LISTENING_PLACE *place);
void    ExwbemLeavePlace(LISTENING_PLACE *place, BOOL listens);

/* The event system is going to ask a provider about this filter, in the same thread. */
void    ExwbemProviderIsAsked(PVOID filter);
/* For exwbem_admission.c. The filter a provider is asked about just now, or NULL, when it is a
   permanent one, whose maker the event system names itself. It is there as long as the
   question. */
PVOID   ExwbemFilterInQuestion(void);
/* The maker of the permanent subscription such a filter is for, which lies in another
   namespace; the length of his SID, or 0. */
LONG    ExwbemMakerOf(PVOID filter, BYTE sid[SID_BYTES_AT_MOST]);
/* What a provider has said counts for the filters with this query that are of this maker's, or
   (NULL) of the program's whose call this is; and one that is not asked leaves it to each
   event. */
void    ExwbemNoteAdmission(LPCWSTR query, PVOID callContext, const void *maker, HRESULT answer);
void    ExwbemNoteUnaskedProvider(LPCWSTR query);
/* A program that has come later refuses the one with this filter: when he listens already, that
   is ended for him. */
void    ExwbemRefuseListener(PVOID filter, HRESULT answer);

/* What the program with this sink listens to; FALSE: no program with it does. The texts are the
   caller's to free. */
BOOL    ExwbemQueryOfSink(const WBEM_OBJECT_SINK *sink, BSTR *namespaceName, BSTR *query);

/*---------------------------------------------------------------------------
  exwbem_keptevents.c
---------------------------------------------------------------------------*/
void    ExwbemPrepareKeptEvents(void);
/* For a filter that can be switched on from now on; FALSE: there is no memory. Until it goes. */
BOOL    ExwbemPrepareToKeep(PVOID filter);
void    ExwbemForgetKeptEvents(PVOID filter);
/* A provider is going to be asked about the filter; it has been, and has said yes: with the
   last one, what has been kept goes on, in this thread. FALSE: that is not counted here. */
BOOL    ExwbemQuestionBegins(PVOID filter);
BOOL    ExwbemQuestionEnds(PVOID filter);
/* TRUE: these wait until all have been asked. */
BOOL    ExwbemKeepEvents(PVOID filter, LONG count, WBEM_OBJECT **events);
/* The filter is switched off: nobody gets what has been kept. */
void    ExwbemDropKeptEvents(PVOID filter);

/* exwbem_subsystem.c. The one with this sink does not listen any more, and learns it. The
   reference is gone then. */
void    ExwbemEndListening(WBEM_OBJECT_SINK *sink);

/* exwbem_farevents.c. */
void    ExwbemPrepareFarEvents(void);
/* The filter is switched on with `text`, its query and what is kept with it
   (exwbem_subscription.h); `maker`: the SID of who has made it, or NULL. S_FALSE_: there is no
   other namespace in it. */
HRESULT ExwbemListenFar(PVOID filter, LPCWSTR text, PVOID maker);
/* It is switched off, or the event system lets it go. */
void    ExwbemForgetFarFilter(PVOID filter);

/* exwbem_eventtime.c. */
void    ExwbemPrepareEventTime(void);
/* An event on its way to `filter`, with Windows XP's two properties of every event; the event
   itself when it has them already or there is no memory. With a reference. */
WBEM_OBJECT *ExwbemTimeEvent(PVOID filter, WBEM_OBJECT *event);

/* exwbem_eventaccess.c. A filter's EventAccess as a security descriptor, to be freed with
   LocalFree; S_FALSE_: it is none. And, while an event is on its way: whether the filter
   takes events from the one who sends it. */
HRESULT ExwbemReadAccess(LPCWSTR text, PVOID *access);
BOOL    ExwbemMaySend(PVOID access);
/* Whose call this has been (IServerSecurity), as a token, the caller's
   to close; without a call the service's own. NULL: it is not known. */
HANDLE  ExwbemIdentityOfCall(PVOID callContext);
BOOL    ExwbemIsCallOfSystem(PVOID callContext);
extern const BYTE g_systemSid[12];
/* The event says who may get it, with `descriptor`, the caller's to clear in any case ... */
BOOL    ExwbemIsProtected(WBEM_OBJECT *event, WMI_VALUE *descriptor);
/* ... and whether that user is one of them. */
BOOL    ExwbemIsAllowed(const WMI_VALUE *descriptor, HANDLE identity);

/* exwbem_maker.c. The user with this SID, as a token, the caller's to close. It can take a
   while: the groups he is in are asked for. NULL: they could not be found out. */
HANDLE  ExwbemIdentityOfMaker(PVOID maker);

#endif /* EXWBEM_EVENTSYSTEM_H */
