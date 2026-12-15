/*===========================================================================
  exwsock_nsquery.h -- what the NS_NLA name space provider (exwsock_nla.c)
                       and WSANSPIoctl over Windows 2000's lookup objects
                       (exwsock_nsquery.c) share.

  Windows XP's ws2_32 marks its lookup object when the program asks the
  lookup's name space provider for a change notification, and from then on
  goes back to that provider whenever the lookup has reported everything, so
  that the next WSALookupServiceNext reports what changed. Windows 2000's
  lookup object has no such mark, and its WSALookupServiceNext may not be
  replaced (ws2_32 checks at every WSAStartup that the export is its own
  function; see exwsock_nsquery.c). The provider's lookup, which lives
  exactly as long as the Windows 2000 lookup that owns it, therefore keeps
  the mark and what is needed to act on it: the binding below, filled in by
  WSANSPIoctl and used by the provider whenever its WSALookupServiceNext
  fails -- the one moment it runs while Windows 2000 is about to give up on it.
===========================================================================*/
#ifndef EXWRAPPER_EXWSOCK_NSQUERY_H
#define EXWRAPPER_EXWSOCK_NSQUERY_H

/* A provider lookup's link to the Windows 2000 lookup that owns it. Opaque
   to exwsock_nla.c; zero until the program asks for a change notification. */
typedef struct _EXWS_NSQUERY_BINDING {
    PVOID Query;               /* the Windows 2000 lookup object (NSQUERY)          */
    PVOID ProviderState;       /* its provider state (NSPROVIDERSTATE) for this
                                  provider                                         */
    PVOID ResumeState[4];      /* a second provider state for the same provider
                                  lookup, never on the lookup's list (16 bytes)     */
} EXWS_NSQUERY_BINDING;

/* exwsock_nsquery.c: called by the provider with its lookup locked. */
void ExWsockNsQueryKeepProvider(EXWS_NSQUERY_BINDING *binding);  /* Next is failing    */
void ExWsockNsQueryRelease(EXWS_NSQUERY_BINDING *binding);       /* the lookup ends    */

/* exwsock_nla.c: WSANSPIoctl's SIO_NSP_NOTIFY_CHANGE succeeded or is pending
   on this provider lookup, owned by that Windows 2000 lookup and state. */
void ExWsockNlaNoteChangeNotification(HANDLE providerLookup, PVOID query, PVOID providerState);

#endif
