/*===========================================================================
  exadvapi_serviceaccounts.h -- the accounts LocalService and NetworkService in
                                the functions for services
                                (exadvapi_serviceaccounts.c, which says why).
===========================================================================*/
#ifndef EXADVAPI_SERVICEACCOUNTS_H
#define EXADVAPI_SERVICEACCOUNTS_H
#include "excore.h"

/* exadvapi_sid.c: which of the two a name with an authority means ("NT AUTHORITY\NetworkService",
   "NT AUTHORITY\NETWORK SERVICE", or with the authority's name in this Windows' language):
   19, 20, or 0 for none of them. */
ULONG ExServiceAccountOfQualifiedName(const WCHAR *accountName);

/* Exported under the names of advapi32's functions, which lead here. */
HANDLE WINAPI ExAdvapiCreateServiceW(HANDLE manager, const WCHAR *serviceName, const WCHAR *displayName, DWORD access, DWORD type,
                                     DWORD startType, DWORD errorControl, const WCHAR *program, const WCHAR *group, DWORD *tag,
                                     const WCHAR *dependencies, const WCHAR *accountName, const WCHAR *password);
HANDLE WINAPI ExAdvapiCreateServiceA(HANDLE manager, const char *serviceName, const char *displayName, DWORD access, DWORD type,
                                     DWORD startType, DWORD errorControl, const char *program, const char *group, DWORD *tag,
                                     const char *dependencies, const char *accountName, const char *password);
BOOL   WINAPI ExAdvapiChangeServiceConfigW(HANDLE service, DWORD type, DWORD startType, DWORD errorControl, const WCHAR *program,
                                           const WCHAR *group, DWORD *tag, const WCHAR *dependencies, const WCHAR *accountName,
                                           const WCHAR *password, const WCHAR *displayName);
BOOL   WINAPI ExAdvapiChangeServiceConfigA(HANDLE service, DWORD type, DWORD startType, DWORD errorControl, const char *program,
                                           const char *group, DWORD *tag, const char *dependencies, const char *accountName,
                                           const char *password, const char *displayName);
BOOL   WINAPI ExAdvapiQueryServiceConfigW(HANDLE service, void *config, DWORD bytes, DWORD *needed);
BOOL   WINAPI ExAdvapiQueryServiceConfigA(HANDLE service, void *config, DWORD bytes, DWORD *needed);
BOOL   WINAPI ExAdvapiStartServiceW(HANDLE service, DWORD argumentCount, const WCHAR **arguments);
BOOL   WINAPI ExAdvapiStartServiceA(HANDLE service, DWORD argumentCount, const char **arguments);

/* Exported for ExSvcHost and the tests: one pass over all services, and a pass after every change. */
ULONG  WINAPI ExRewriteAccountServicesToDotForm(void);
VOID   WINAPI ExWatchServiceAccountNames(void);

#endif
