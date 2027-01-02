/*===========================================================================
  exadvapi_credname.h -- ExAdvapi: Windows XP's rules for the names in stored
                         credentials (exadvapi_credname.c).
===========================================================================*/
#ifndef EXADVAPI_CREDNAME_H
#define EXADVAPI_CREDNAME_H

#include "excore.h"

/* wincred.h */
#define CRED_TYPE_GENERIC_                  1u
#define CRED_TYPE_DOMAIN_PASSWORD_          2u
#define CRED_TYPE_DOMAIN_CERTIFICATE_       3u
#define CRED_TYPE_DOMAIN_VISIBLE_PASSWORD_  4u
#define CRED_PERSIST_SESSION_               1u
#define CRED_PERSIST_LOCAL_MACHINE_         2u
#define CRED_PERSIST_ENTERPRISE_            3u

/* CredpValidateTargetName's `targetNameType`: is the target a user's own name
   (CRED_FLAGS_USERNAME_TARGET), is it none, or may it be either? */
#define CREDP_IS_USER_NAME_TARGET           0u
#define CREDP_IS_NO_USER_NAME_TARGET        1u
#define CREDP_MAY_BE_USER_NAME_TARGET       2u

/* What kind of target a name is. */
#define CREDP_TARGET_DFS_SHARE              0u  /* server\share                          */
#define CREDP_TARGET_SERVER                 1u  /* a server, or any generic name         */
#define CREDP_TARGET_SERVERS_OF_DNS_DOMAIN  2u  /* *.domain                              */
#define CREDP_TARGET_DOMAIN                 3u  /* domain\*                              */
#define CREDP_TARGET_SESSION                4u  /* *Session                              */
#define CREDP_TARGET_EVERYTHING             5u  /* *                                     */
#define CREDP_TARGET_USER_NAME              6u  /* domain\user or user@domain            */

typedef struct _CREDP_COUNTED_STRING {          /* UNICODE_STRING                        */
    USHORT Length;
    USHORT MaximumLength;
    LPWSTR Buffer;
} CREDP_COUNTED_STRING;

/* `targetName` is brought into its one true form in place, which is never longer.
   `*targetNameBytes` includes the NUL. The name without its wildcard is LocalAlloc'ed. */
NTSTATUS WINAPI ExAdvapiCredpValidateTargetName(LPWSTR targetName, ULONG type, ULONG targetNameType, LPWSTR *userName,
                                                const ULONG *persist, ULONG *targetNameBytes, ULONG *targetKind,
                                                CREDP_COUNTED_STRING *nameWithoutWildcard);

/* STATUS_INVALID_ACCOUNT_NAME, or the name in its one true form, LocalAlloc'ed. */
NTSTATUS ExCredCanonicalUserName(LPCWSTR userName, ULONG type, LPWSTR *canonicalName);

/* A text of 1 to `mostCharacters` characters, or none at all where it may be missing. Its bytes
   include the NUL; 0 when it is missing. */
BOOL ExCredIsText(LPCWSTR text, ULONG mostCharacters, BOOL mayBeMissing, ULONG *bytes);

#endif /* EXADVAPI_CREDNAME_H */
