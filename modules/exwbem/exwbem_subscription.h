/*===========================================================================
  exwbem_subscription.h -- a permanent subscription whose events come from another namespace
                           (Windows XP's __EventFilter.EventNamespace).

  Windows XP keeps permanent subscriptions in root\subscription, and each filter says in
  which namespace the events happen. Windows 2000's class __EventFilter has no such
  property, and its service lets nobody change the class. So the namespace is kept where
  there is room for a text, in front of the query:
      [EventNamespace="root\cimv2"] SELECT * FROM __InstanceCreationEvent ...
  No query begins like that; a service without ExWrapper says that it is none. When it is
  the namespace the filter lies in, the query stays an ordinary one, which any service can
  work with, and a few blanks behind it say that the filter names its namespace.
      exwbem_filterobjects.c   in programs: a filter has the property, and the query is
                               without this
      exwbem_farevents.c       in the service: such a filter gets the events of that namespace
===========================================================================*/
#ifndef EXWBEM_SUBSCRIPTION_H
#define EXWBEM_SUBSCRIPTION_H

#include "exwbem.h"

#define FAR_QUERY_BEGIN                 L"[EventNamespace=\""
#define FAR_QUERY_MIDDLE                L"\"] "
#define NEAR_QUERY_END                  L" \t "

/* Where the namespace stands in a filter's text, and where the query begins. FALSE: it is an
   ordinary query. */
static __inline BOOL ExwbemSplitFarQuery(LPCWSTR text, DWORD *namespaceBegin, DWORD *namespaceLength, DWORD *queryBegin)
{
    static const WCHAR begin[] = FAR_QUERY_BEGIN, middle[] = FAR_QUERY_MIDDLE;
    DWORD at, index;
    for (at = 0; begin[at] != 0; at++) if (text[at] != begin[at]) return FALSE;
    *namespaceBegin = at;
    while (text[at] != 0 && text[at] != '"') at++;
    *namespaceLength = at - *namespaceBegin;
    for (index = 0; middle[index] != 0; index++, at++) if (text[at] != middle[index]) return FALSE;
    *queryBegin = at;
    return *namespaceLength != 0;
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
