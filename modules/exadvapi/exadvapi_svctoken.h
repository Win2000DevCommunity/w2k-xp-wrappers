/*============================================================================
 * exadvapi_svctoken.h -- shared contract for the LocalService / NetworkService
 *                        token factory (exadvapi_svctoken.c).
 *
 * Declares the account selector, the introspection layout returned by
 * ExQueryServiceAccountTokenLayout (so a host, or the test harness, can verify
 * the token composition without holding SeCreateTokenPrivilege), and the two
 * entry points.
 *============================================================================*/
#ifndef EXADVAPI_SVCTOKEN_H
#define EXADVAPI_SVCTOKEN_H

#include "excore.h"

#ifndef ACCESS_MASK
typedef DWORD ACCESS_MASK;
#endif

/* Which built-in service account to build a token for. */
#define EX_SERVICE_ACCOUNT_LOCAL     1    /* LocalService   -> S-1-5-19 */
#define EX_SERVICE_ACCOUNT_NETWORK   2    /* NetworkService -> S-1-5-20 */

/* Upper bounds for the introspection arrays (the real sets are smaller). */
#define EX_SVC_TOKEN_MAX_GROUPS      8
#define EX_SVC_TOKEN_MAX_PRIVILEGES  8
#define EX_SVC_TOKEN_SID_BYTES       20   /* widest SID built here: the 3-subauthority
                                              logon SID S-1-5-5-0-<luid> = 8 + 3*4 bytes */

/*
 * The planned composition of a service-account token: the user SID, the logon
 * session LUID, the group SIDs with their attributes, and the privilege LUIDs
 * with their attributes. SIDs are padded to EX_SVC_TOKEN_SID_BYTES; a SID's real
 * length is 8 + 4 * SubAuthorityCount (byte offset 1).
 */
typedef struct {
    unsigned char userSid[12];                                  /* S-1-5-19 / S-1-5-20 */
    ULONG         authenticationIdLow;                          /* logon session LUID  */
    LONG          authenticationIdHigh;
    DWORD         groupCount;
    unsigned char groupSids[EX_SVC_TOKEN_MAX_GROUPS][EX_SVC_TOKEN_SID_BYTES];
    DWORD         groupAttributes[EX_SVC_TOKEN_MAX_GROUPS];
    DWORD         privilegeCount;
    ULONG         privilegeLuidLow[EX_SVC_TOKEN_MAX_PRIVILEGES];
    LONG          privilegeLuidHigh[EX_SVC_TOKEN_MAX_PRIVILEGES];
    DWORD         privilegeAttributes[EX_SVC_TOKEN_MAX_PRIVILEGES];
} EX_SVC_TOKEN_LAYOUT;

/* Report the token composition (needs no privilege). */
BOOL WINAPI ExQueryServiceAccountTokenLayout(int which, EX_SVC_TOKEN_LAYOUT *layout);

/* Create the primary token (needs SeCreateTokenPrivilege, as LSA does).
   DesiredAccess 0 means TOKEN_ALL_ACCESS. */
NTSTATUS WINAPI ExCreateServiceAccountToken(int which, ACCESS_MASK DesiredAccess, HANDLE *TokenHandle);

#endif /* EXADVAPI_SVCTOKEN_H */
