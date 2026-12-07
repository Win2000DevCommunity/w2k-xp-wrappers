/*============================================================================
 * exadvapi_tokentrust.c -- IsTokenUntrusted for Windows 2000
 *
 * Windows XP added advapi32!IsTokenUntrusted, used by the Software Restriction
 * Policy machinery to decide whether an access token has been stripped down to
 * an "untrusted" state (for example a token carrying deny-only or restricting
 * SIDs that can no longer reach an object its own user owns). Windows 2000 has
 * no such export, yet every primitive XP's implementation relies on already
 * ships in Windows 2000's advapi32.
 *
 * The method (recovered by RE, reproduced here exactly) is a self-access test:
 *
 *   1. Read the token's user SID.
 *   2. Build a security descriptor whose owner, group and DACL all name that
 *      very SID, the DACL granting it access.
 *   3. Impersonate the token, open the resulting thread token, and run an
 *      AccessCheck of that thread token against the descriptor.
 *   4. If access is denied (or anything in the sequence fails), the token is
 *      reported untrusted; if the self-owned object grants access, it is not.
 *
 * All of GetTokenInformation, the security-descriptor/ACL builders,
 * ImpersonateLoggedOnUser, OpenThreadToken, AccessCheck and RevertToSelf are
 * Windows 2000 advapi32 exports, so this is a faithful reconstruction rather
 * than an approximation, and it is independent of locale.
 *============================================================================*/
#include "excore.h"

/* TOKEN_INFORMATION_CLASS */
#define TokenUser_                     1
/* LocalAlloc flags: LMEM_FIXED | LMEM_ZEROINIT */
#define LPTR_                          0x0040
/* revisions */
#define SECURITY_DESCRIPTOR_REVISION_  1
#define ACL_REVISION_                  2
/* token access for the impersonation thread token */
#define TOKEN_QUERY_                   0x0008

typedef PVOID PSID_;
typedef PVOID PACL_;
typedef PVOID PSECDESC_;
typedef PVOID HLOCAL_;

/* GENERIC_MAPPING: how generic rights map to specific rights for this check. */
typedef struct _GENERIC_MAPPING_ {
    DWORD GenericRead;
    DWORD GenericWrite;
    DWORD GenericExecute;
    DWORD GenericAll;
} GENERIC_MAPPING_;

/* A single-entry PRIVILEGE_SET is 20 bytes: count + control + one
 * LUID_AND_ATTRIBUTES (LUID is 8 bytes, Attributes 4). AccessCheck fills it. */
#define PRIVILEGE_SET_BYTES  20

/* ---- advapi32 (Windows 2000) security primitives --------------------------*/
__declspec(dllimport) BOOL  WINAPI GetTokenInformation(HANDLE, int, LPVOID, DWORD, LPDWORD);
__declspec(dllimport) BOOL  WINAPI InitializeSecurityDescriptor(PSECDESC_, DWORD);
__declspec(dllimport) DWORD WINAPI GetLengthSid(PSID_);
__declspec(dllimport) BOOL  WINAPI InitializeAcl(PACL_, DWORD, DWORD);
__declspec(dllimport) BOOL  WINAPI AddAccessAllowedAce(PACL_, DWORD, DWORD, PSID_);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorDacl(PSECDESC_, BOOL, PACL_, BOOL);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorGroup(PSECDESC_, PSID_, BOOL);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorOwner(PSECDESC_, PSID_, BOOL);
__declspec(dllimport) BOOL  WINAPI ImpersonateLoggedOnUser(HANDLE);
__declspec(dllimport) BOOL  WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL  WINAPI OpenThreadToken(HANDLE, DWORD, BOOL, HANDLE*);
__declspec(dllimport) BOOL  WINAPI AccessCheck(PSECDESC_, HANDLE, DWORD, GENERIC_MAPPING_*,
                                               LPVOID, LPDWORD, LPDWORD, BOOL*);

/* ---- kernel32 (Windows 2000) helpers --------------------------------------*/
__declspec(dllimport) HLOCAL_ WINAPI LocalAlloc(DWORD, SIZE_T);
__declspec(dllimport) HLOCAL_ WINAPI LocalFree(HLOCAL_);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);

/*--------------------------------------------------------------------------
 * IsTokenUntrusted
 *
 * Returns TRUE if TokenHandle is an untrusted token (or if the self-access
 * test cannot be completed), FALSE if the token can reach an object its own
 * user owns and grants it. The default-on-failure-is-untrusted behaviour
 * matches the native implementation.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiIsTokenUntrusted(HANDLE TokenHandle)
{
    GENERIC_MAPPING_ mapping;
    unsigned char    privilegeSet[PRIVILEGE_SET_BYTES];
    DWORD            privilegeSetLength = PRIVILEGE_SET_BYTES;
    DWORD            grantedAccess = 0;
    BOOL             accessStatus = FALSE;      /* TRUE == access granted       */
    DWORD            userInfoLength = 0;
    PVOID            userInfo = NULL;           /* TOKEN_USER: first field = SID */
    PSECDESC_        securityDescriptor = NULL;
    PACL_            dacl = NULL;
    HANDLE           threadToken = NULL;
    PSID_            userSid;
    DWORD            sidLength;
    int              i;

    mapping.GenericRead = 0; mapping.GenericWrite = 0;
    mapping.GenericExecute = 0; mapping.GenericAll = 0;
    for (i = 0; i < PRIVILEGE_SET_BYTES; i++) privilegeSet[i] = 0;

    /* Size, then fetch, the token's TOKEN_USER (its first member is the SID). */
    if (!GetTokenInformation(TokenHandle, TokenUser_, NULL, 0, &userInfoLength) &&
        (userInfo = LocalAlloc(LPTR_, userInfoLength)) != NULL) {

        if (GetTokenInformation(TokenHandle, TokenUser_, userInfo, userInfoLength, &userInfoLength) &&
            (securityDescriptor = LocalAlloc(LPTR_, 20)) != NULL) {

            if (InitializeSecurityDescriptor(securityDescriptor, SECURITY_DESCRIPTOR_REVISION_)) {
                userSid   = *(PSID_ *)userInfo;
                sidLength = GetLengthSid(userSid);
                dacl      = LocalAlloc(LPTR_, sidLength + 0x10);

                if (dacl != NULL) {
                    if (InitializeAcl(dacl, sidLength + 0x10, ACL_REVISION_) &&
                        AddAccessAllowedAce(dacl, ACL_REVISION_, 3, userSid) &&
                        SetSecurityDescriptorDacl(securityDescriptor, TRUE, dacl, FALSE)) {

                        SetSecurityDescriptorGroup(securityDescriptor, userSid, FALSE);
                        SetSecurityDescriptorOwner(securityDescriptor, userSid, FALSE);

                        mapping.GenericRead    = 1;
                        mapping.GenericWrite   = 2;
                        mapping.GenericExecute = 0;
                        mapping.GenericAll     = 3;

                        if (ImpersonateLoggedOnUser(TokenHandle)) {
                            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, FALSE, &threadToken)) {
                                if (!AccessCheck(securityDescriptor, threadToken, 1, &mapping,
                                                 privilegeSet, &privilegeSetLength,
                                                 &grantedAccess, &accessStatus)) {
                                    accessStatus = FALSE;       /* check failed -> treat as denied */
                                }
                                CloseHandle(threadToken);
                            }
                        }
                    }
                    LocalFree(dacl);
                }
            }
            LocalFree(securityDescriptor);
        }
        LocalFree(userInfo);
    }

    /* Always drop impersonation, whether or not it was established. */
    RevertToSelf();

    /* Untrusted == the self-owned, self-granting object denied this token. */
    return (accessStatus == FALSE);
}
