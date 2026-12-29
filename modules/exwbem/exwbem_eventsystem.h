/*===========================================================================
  exwbem_eventsystem.h -- what stands between the filters of Windows 2000's event system and
                          their events, inside WMI's service, as three source files share it:
      exwbem_eventsystem.c    gets in between: queries with LIKE, and who gets an event
      exwbem_farevents.c      a filter that waits for the events of another namespace
      exwbem_eventtime.c      an event with the time it happened at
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
/* The filter is switched on with `text`. S_FALSE_: no other namespace stands in front of its
   query (exwbem_subscription.h). */
HRESULT ExwbemListenFar(PVOID filter, LPCWSTR text);
/* The event system lets the filter go. */
void    ExwbemForgetFarFilter(PVOID filter);

/* exwbem_eventtime.c. */
void    ExwbemPrepareEventTime(void);
/* An event on its way to `filter`, with Windows XP's two properties of every event; the event
   itself when it has them already or there is no memory. With a reference. */
WBEM_OBJECT *ExwbemTimeEvent(PVOID filter, WBEM_OBJECT *event);

#endif /* EXWBEM_EVENTSYSTEM_H */
