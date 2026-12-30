/*===========================================================================
  exwbem_subscription.h -- where Windows XP's two additional properties of a permanent
                           subscription's filter are kept (__EventFilter.EventNamespace and
                           EventAccess).

  Windows XP keeps permanent subscriptions in root\subscription, and each filter says in
  which namespace the events happen, and whose events it takes. Windows 2000's class
  __EventFilter has neither property, and its service lets nobody change the class. So both
  are kept where there is room for a text, in front of the query:
      [EventAccess="O:BAG:BAD:(A;;0x80;;;BA)"] [EventNamespace="root\cimv2"] SELECT * FROM ...
  Each may be missing. No query begins like that; a service without ExWrapper says that it is
  none. When the namespace is the one the filter lies in, it is not written; a few blanks
  behind the query say that the filter names it.
      exwbem_filterobjects.c   in programs: a filter has the properties, and the query is
                               without this
      exwbem_eventsystem.c     in the service: such a filter gets no other events
                               (exwbem_eventaccess.c)
      exwbem_farevents.c       ... and those of the other namespace
===========================================================================*/
#ifndef EXWBEM_SUBSCRIPTION_H
#define EXWBEM_SUBSCRIPTION_H

#include "exwbem.h"

#define ACCESS_BEGIN                    L"[EventAccess=\""
#define FAR_QUERY_BEGIN                 L"[EventNamespace=\""
#define KEPT_PROPERTY_END               L"\"] "
#define NEAR_QUERY_END                  L" \t "
/* This is never kept: with it exwbem_farevents.c says in the other namespace that the query is
   for a subscription, and whose (nothing: nobody knows). From anybody else it is no query. */
#define MAKER_BEGIN                     L"[Maker=\""

/* The property that begins with `beginning`: where its value stands in the text, and where
   the text goes on behind it. FALSE: it is not there. */
static __inline BOOL ExwbemSplitKeptProperty(LPCWSTR text, LPCWSTR beginning, DWORD *valueBegin, DWORD *valueLength, DWORD *rest)
{
    static const WCHAR end[] = KEPT_PROPERTY_END;
    DWORD at, index;
    for (at = 0; beginning[at] != 0; at++) if (text[at] != beginning[at]) return FALSE;
    *valueBegin = at;
    while (text[at] != 0 && text[at] != '"') at++;
    *valueLength = at - *valueBegin;
    for (index = 0; end[index] != 0; index++, at++) if (text[at] != end[index]) return FALSE;
    *rest = at;
    return TRUE;
}

/* Whose events the filter takes; before the namespace. */
static __inline BOOL ExwbemSplitAccess(LPCWSTR text, DWORD *accessBegin, DWORD *accessLength, DWORD *rest)
{
    return ExwbemSplitKeptProperty(text, ACCESS_BEGIN, accessBegin, accessLength, rest);
}

/* The subscription's maker, as the text of a SID; after EventAccess. */
static __inline BOOL ExwbemSplitMaker(LPCWSTR text, DWORD *makerBegin, DWORD *makerLength, DWORD *rest)
{
    return ExwbemSplitKeptProperty(text, MAKER_BEGIN, makerBegin, makerLength, rest);
}

/* The namespace of its events, when it is another one. */
static __inline BOOL ExwbemSplitFarQuery(LPCWSTR text, DWORD *namespaceBegin, DWORD *namespaceLength, DWORD *queryBegin)
{
    return ExwbemSplitKeptProperty(text, FAR_QUERY_BEGIN, namespaceBegin, namespaceLength, queryBegin) && *namespaceLength != 0;
}

/* Whether the filter names its own namespace; `length` is that of the query then. */
static __inline BOOL ExwbemIsNearQuery(LPCWSTR text, DWORD *length)
{
    static const WCHAR end[] = NEAR_QUERY_END;
    DWORD count = 0, of = sizeof(end) / sizeof(end[0]) - 1, index;
    while (text[count] != 0) count++;
    if (count <= of) return FALSE;
    for (index = 0; index < of; index++) if (text[count - of + index] != end[index]) return FALSE;
    *length = count - of;
    return TRUE;
}

#endif /* EXWBEM_SUBSCRIPTION_H */
