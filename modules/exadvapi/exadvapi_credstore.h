/*===========================================================================
  exadvapi_credstore.h -- ExAdvapi: where the stored credentials are
                          (exadvapi_credstore.c).
===========================================================================*/
#ifndef EXADVAPI_CREDSTORE_H
#define EXADVAPI_CREDSTORE_H

#include "excore.h"

/* A credential is known by its target's name and its type; `data` is whatever the caller wants to
   find again. All of these answer with a Win32 error code; ERROR_NOT_FOUND for a credential that is
   not there. */

/* Whether there are credentials of that type: Windows XP's four, and those Windows Vista added. */
BOOL  ExCredStoreHasType(DWORD type);

/* `persist` is CRED_PERSIST_...: it says how long the credential stays. One that was there
   before is replaced, however long that was to stay. */
DWORD ExCredStorePut(DWORD persist, DWORD type, LPCWSTR targetName, const BYTE *data, DWORD dataBytes);

/* `*data` is LocalAlloc'ed. */
DWORD ExCredStoreGet(DWORD type, LPCWSTR targetName, BYTE **data, DWORD *dataBytes);

DWORD ExCredStoreDelete(DWORD type, LPCWSTR targetName);

/* Every credential of the user's, those of this logon session first; an error the routine answers
   with ends it. */
typedef DWORD (*EX_CRED_VISITOR)(void *context, DWORD type, LPCWSTR targetName, const BYTE *data, DWORD dataBytes);
DWORD ExCredStoreVisit(EX_CRED_VISITOR visitor, void *context);

/* How long the caller's credentials of that type can stay: CRED_PERSIST_..., 0 when there can be
   none. */
DWORD ExCredStoreLongestPersistence(DWORD type);

#endif /* EXADVAPI_CREDSTORE_H */
