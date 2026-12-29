/*===========================================================================
  exwbem_eventsystem.h -- what stands between the filters of Windows 2000's event system and
                          their events, inside WMI's service, as four source files share it:
      exwbem_eventsystem.c    gets in between: queries with LIKE, and who gets whose events
      exwbem_farevents.c      a filter that waits for the events of another namespace
      exwbem_eventtime.c      an event with the time it happened at
      exwbem_eventaccess.c    an event that not everybody may get, and a filter that does not
                              take everybody's
===========================================================================*/
#ifndef EXWBEM_EVENTSYSTEM_H
#define EXWBEM_EVENTSYSTEM_H

#include "exwbem.h"

/* exwbem_eventsystem.c. A filter is held while it gets events; FALSE: it is on its way out,
   and there is nothing to let go. */
BOOL    ExwbemHoldFilter(PVOID filter);
void    ExwbemLetFilterGo(PVOID filter);
/* Events that have met its query, to be passed on. */
HRESULT ExwbemGiveToFilter(PVOID filter, LONG count, WBEM_OBJECT **events);

/* exwbem_farevents.c. */
void    ExwbemPrepareFarEvents(void);
/* The filter is switched on with `text`, its query and what is kept with it
   (exwbem_subscription.h). S_FALSE_: there is no other namespace in it. */
HRESULT ExwbemListenFar(PVOID filter, LPCWSTR text);
/* The event system lets the filter go. */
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
/* The event says who may get it, with `descriptor`, the caller's to clear in any case ... */
BOOL    ExwbemIsProtected(WBEM_OBJECT *event, WMI_VALUE *descriptor);
/* ... and whether that user is one of them. */
BOOL    ExwbemIsAllowed(const WMI_VALUE *descriptor, HANDLE identity);

#endif /* EXWBEM_EVENTSYSTEM_H */
