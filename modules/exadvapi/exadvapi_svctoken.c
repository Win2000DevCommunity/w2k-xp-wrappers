/*============================================================================
 * exadvapi_svctoken.c -- build LocalService / NetworkService access tokens on
 *                        Windows 2000 (the LSA-equivalent token factory).
 *
 * This is the "deeper layer" under the LocalService (S-1-5-19) and
 * NetworkService (S-1-5-20) accounts: to actually run code under one of those
 * identities a process needs a primary token whose *user* SID is the account.
 * Windows creates such a token in exactly one place -- LSA (lsass), which holds
 * SeCreateTokenPrivilege and calls the native NtCreateToken. Windows XP's
 * service host obtains these tokens from LSA at boot; a fresh Windows 2000 LSA
 * has no notion of these accounts, so there is no way to get the token.
 *
 * Windows 2000's ntdll *does* export NtCreateToken, so the token can be built
 * the same way LSA builds it, from user mode, by any host that holds
 * SeCreateTokenPrivilege (the service host / a privileged installer -- the same
 * requirement LSA itself satisfies; it is a Windows invariant, not a shim
 * limitation). ExCreateServiceAccountToken assembles the exact token contents
 * XP gives these accounts and calls NtCreateToken:
 *
 *   User            S-1-5-19 / S-1-5-20
 *   AuthenticationId the well-known service logon LUID (0x3e5 / 0x3e4)
 *   Groups          Everyone, BUILTIN\Users, NT AUTHORITY\SERVICE,
 *                   Authenticated Users, LOCAL, and the logon SID
 *   Privileges      the XP service-account set (SeChangeNotify / SeImpersonate /
 *                   SeCreateGlobal enabled; SeAssignPrimaryToken / SeAudit present)
 *   Owner / PrimGrp BUILTIN\Administrators
 *   DefaultDacl     grants SYSTEM and the account full control
 *   Source          "Service"
 *
 * Everything is expressed as SIDs, LUIDs and programmatic privilege *names*,
 * none of which are localized, so the token is identical on every language of
 * Windows 2000. ExQueryServiceAccountTokenLayout exposes the composition for
 * inspection/validation without needing the privilege.
 *
 * (Granting these tokens their standard LSA account rights -- SeServiceLogon-
 * Right etc. in the SECURITY hive -- and wiring the SCM to hand them to services
 * is the layer above this one; this module supplies the token itself.)
 *============================================================================*/
#include "excore.h"
#include "exadvapi_svctoken.h"

/*---------------------------------------------------------------------------
  Minimal NT/Win32 security structures (as declared in winnt.h / ntdef.h).
---------------------------------------------------------------------------*/
typedef PVOID PSID;
typedef PVOID PACL;

typedef struct { ULONG LowPart; LONG HighPart; } EX_LUID;
typedef struct { ULONG LowPart; LONG HighPart; } EX_LARGE_INTEGER;

typedef struct { PSID    Sid;  DWORD   Attributes; } EX_SID_AND_ATTRIBUTES;
typedef struct { EX_LUID Luid; DWORD   Attributes; } EX_LUID_AND_ATTRIBUTES;

typedef struct { EX_SID_AND_ATTRIBUTES User; } EX_TOKEN_USER;
typedef struct { DWORD GroupCount;     EX_SID_AND_ATTRIBUTES  Groups[1];     } EX_TOKEN_GROUPS;
typedef struct { DWORD PrivilegeCount; EX_LUID_AND_ATTRIBUTES Privileges[1]; } EX_TOKEN_PRIVILEGES;
typedef struct { PSID  Owner;        } EX_TOKEN_OWNER;
typedef struct { PSID  PrimaryGroup; } EX_TOKEN_PRIMARY_GROUP;
typedef struct { PACL  DefaultDacl;  } EX_TOKEN_DEFAULT_DACL;
typedef struct { CHAR  SourceName[8]; EX_LUID SourceIdentifier; } EX_TOKEN_SOURCE;

typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    PVOID  ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} EX_OBJECT_ATTRIBUTES;

#define EX_TokenPrimary            1
#define EX_TOKEN_ALL_ACCESS        0x000F01FFu

/* SID_AND_ATTRIBUTES group attributes. */
#define EX_SE_GROUP_MANDATORY            0x00000001u
#define EX_SE_GROUP_ENABLED_BY_DEFAULT   0x00000002u
#define EX_SE_GROUP_ENABLED              0x00000004u
#define EX_SE_GROUP_LOGON_ID             0xC0000000u
#define EX_GROUP_STD (EX_SE_GROUP_MANDATORY | EX_SE_GROUP_ENABLED_BY_DEFAULT | EX_SE_GROUP_ENABLED)

/* LUID_AND_ATTRIBUTES privilege attributes. */
#define EX_SE_PRIVILEGE_ENABLED_BY_DEFAULT 0x00000001u
#define EX_SE_PRIVILEGE_ENABLED            0x00000002u

/* ACE / ACL bits for the default DACL. */
#define EX_ACL_REVISION      2
#define EX_GENERIC_ALL       0x10000000u

/* NTSTATUS. */
#define EX_STATUS_SUCCESS           ((NTSTATUS)0x00000000)
#define EX_STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define EX_STATUS_NO_MEMORY         ((NTSTATUS)0xC0000017)

/* The well-known service logon session LUIDs (winnt.h). */
#define EX_LOCALSERVICE_LUID_LOW    0x3e5u
#define EX_NETWORKSERVICE_LUID_LOW  0x3e4u

typedef NTSTATUS (WINAPI *PFN_NtCreateToken)(
    HANDLE *TokenHandle, ACCESS_MASK DesiredAccess, EX_OBJECT_ATTRIBUTES *ObjectAttributes,
    int TokenType, EX_LUID *AuthenticationId, EX_LARGE_INTEGER *ExpirationTime,
    EX_TOKEN_USER *User, EX_TOKEN_GROUPS *Groups, EX_TOKEN_PRIVILEGES *Privileges,
    EX_TOKEN_OWNER *Owner, EX_TOKEN_PRIMARY_GROUP *PrimaryGroup,
    EX_TOKEN_DEFAULT_DACL *DefaultDacl, EX_TOKEN_SOURCE *Source);
typedef NTSTATUS (WINAPI *PFN_NtAllocateLocallyUniqueId)(EX_LUID *Luid);

__declspec(dllimport) BOOL WINAPI LookupPrivilegeValueW(const WCHAR *sys, const WCHAR *name, EX_LUID *luid);
__declspec(dllimport) BOOL WINAPI InitializeAcl(PACL acl, DWORD len, DWORD rev);
__declspec(dllimport) BOOL WINAPI AddAccessAllowedAce(PACL acl, DWORD rev, DWORD mask, PSID sid);
__declspec(dllimport) VOID WINAPI SetLastError(DWORD err);

/*---------------------------------------------------------------------------
  SID construction. Well-known SIDs have identifier authority 5 (NT) except
  Everyone (1) and LOCAL (2); each fixed sub-authority list is laid down here.
---------------------------------------------------------------------------*/
static void ExBuildSid(unsigned char *sid, BYTE authority, BYTE subCount, const ULONG *subs)
{
    ULONG i;
    sid[0] = 1;                     /* Revision                       */
    sid[1] = subCount;              /* SubAuthorityCount              */
    sid[2] = 0; sid[3] = 0; sid[4] = 0; sid[5] = 0; sid[6] = 0;
    sid[7] = authority;             /* IdentifierAuthority[5]         */
    for (i = 0; i < subCount; i++)
        *(ULONG *)(sid + 8 + i * 4) = subs[i];
}
/*
 * A member of the token's group array: a fixed well-known SID plus attributes.
 * The logon SID (S-1-5-5-0-<luid low>) is produced from the account's logon LUID.
 */
typedef struct {
    BYTE  authority;
    BYTE  subCount;
    ULONG subs[3];
    DWORD attributes;
} EX_TOKEN_GROUP_SPEC;

/* The service-account group set (identical for LocalService and NetworkService,
   apart from the logon SID's trailing RID, which is filled in per account).
   The logon SID is the standard three-subauthority form S-1-5-5-<luid.high>-
   <luid.low>; the placeholder below carries a zero low part that the per-account
   code replaces with the real logon LUID. */
static const EX_TOKEN_GROUP_SPEC g_serviceGroups[] = {
    { 1, 1, { 0,  0, 0 }, EX_GROUP_STD },                        /* S-1-1-0  Everyone              */
    { 5, 2, { 32, 545, 0 }, EX_GROUP_STD },                      /* S-1-5-32-545 BUILTIN\Users     */
    { 5, 1, { 6,  0, 0 }, EX_GROUP_STD },                        /* S-1-5-6  NT AUTHORITY\SERVICE  */
    { 5, 1, { 11, 0, 0 }, EX_GROUP_STD },                        /* S-1-5-11 Authenticated Users   */
    { 2, 1, { 0,  0, 0 }, EX_GROUP_STD },                        /* S-1-2-0  LOCAL                 */
    { 5, 3, { 5,  0, 0 }, EX_GROUP_STD | EX_SE_GROUP_LOGON_ID }  /* S-1-5-5-0-<luid>  Logon SID    */
};
#define EX_SERVICE_GROUP_COUNT  (sizeof(g_serviceGroups) / sizeof(g_serviceGroups[0]))

/*
 * The XP service-account privilege set. Names (never localized) are resolved to
 * LUIDs at run time via LookupPrivilegeValue. SeChangeNotify / SeImpersonate /
 * SeCreateGlobal are enabled; SeAssignPrimaryToken / SeAudit are present but
 * disabled -- matching the default LocalService/NetworkService token on XP.
 */
typedef struct { const char *name; DWORD attributes; } EX_PRIV_SPEC;
static const EX_PRIV_SPEC g_servicePrivileges[] = {
    { "SeChangeNotifyPrivilege",        EX_SE_PRIVILEGE_ENABLED_BY_DEFAULT | EX_SE_PRIVILEGE_ENABLED },
    { "SeImpersonatePrivilege",         EX_SE_PRIVILEGE_ENABLED_BY_DEFAULT | EX_SE_PRIVILEGE_ENABLED },
    { "SeCreateGlobalPrivilege",        EX_SE_PRIVILEGE_ENABLED_BY_DEFAULT | EX_SE_PRIVILEGE_ENABLED },
    { "SeAssignPrimaryTokenPrivilege",  0 },
    { "SeAuditPrivilege",               0 }
};
#define EX_SERVICE_PRIV_COUNT  (sizeof(g_servicePrivileges) / sizeof(g_servicePrivileges[0]))

/* Map a which-account selector to its user RID and logon-session LUID low part. */
static int ExServiceAccountParams(int which, ULONG *userRid, ULONG *logonLuidLow)
{
    if (which == EX_SERVICE_ACCOUNT_LOCAL)   { *userRid = 19; *logonLuidLow = EX_LOCALSERVICE_LUID_LOW;   return 1; }
    if (which == EX_SERVICE_ACCOUNT_NETWORK) { *userRid = 20; *logonLuidLow = EX_NETWORKSERVICE_LUID_LOW; return 1; }
    return 0;
}

/* Widen an ASCII privilege name for LookupPrivilegeValueW. */
static void ExWidenAscii(const char *src, WCHAR *out)
{
    ULONG n = 0;
    while (src[n]) { out[n] = (WCHAR)(unsigned char)src[n]; n++; }
    out[n] = 0;
}

/*===========================================================================
  ExQueryServiceAccountTokenLayout -- report the user SID, group SIDs/attributes,
  privilege LUIDs/attributes and logon LUID the factory would use. Pure
  composition; needs no privilege, so a caller (or the test harness) can verify
  the token design without being able to create it.
===========================================================================*/
BOOL WINAPI ExQueryServiceAccountTokenLayout(int which, EX_SVC_TOKEN_LAYOUT *layout)
{
    ULONG userRid = 0, logonLow = 0, i;

    if (layout == NULL || !ExServiceAccountParams(which, &userRid, &logonLow)) {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return FALSE;
    }
    for (i = 0; i < sizeof(*layout); i++) ((unsigned char *)layout)[i] = 0;

    /* User: S-1-5-<userRid>. */
    { ULONG sub[1]; sub[0] = userRid; ExBuildSid(layout->userSid, 5, 1, sub); }

    /* Logon session LUID (and, below, the matching logon SID). */
    layout->authenticationIdLow  = logonLow;
    layout->authenticationIdHigh = 0;

    /* Groups. */
    layout->groupCount = (DWORD)EX_SERVICE_GROUP_COUNT;
    for (i = 0; i < EX_SERVICE_GROUP_COUNT; i++) {
        const EX_TOKEN_GROUP_SPEC *g = &g_serviceGroups[i];
        ULONG subs[3]; subs[0] = g->subs[0]; subs[1] = g->subs[1]; subs[2] = g->subs[2];
        BYTE  count = g->subCount;
        if (g->attributes & EX_SE_GROUP_LOGON_ID) {   /* S-1-5-5-<luid.high>-<luid.low> */
            subs[0] = 5; subs[1] = 0; subs[2] = logonLow; count = 3;
        }
        ExBuildSid(layout->groupSids[i], g->authority, count, subs);
        layout->groupAttributes[i] = g->attributes;
    }

    /* Privileges. */
    layout->privilegeCount = 0;
    for (i = 0; i < EX_SERVICE_PRIV_COUNT; i++) {
        WCHAR nameW[64];
        EX_LUID luid;
        ExWidenAscii(g_servicePrivileges[i].name, nameW);
        if (LookupPrivilegeValueW(NULL, nameW, &luid)) {
            layout->privilegeLuidLow[layout->privilegeCount]  = luid.LowPart;
            layout->privilegeLuidHigh[layout->privilegeCount] = luid.HighPart;
            layout->privilegeAttributes[layout->privilegeCount] = g_servicePrivileges[i].attributes;
            layout->privilegeCount++;
        }
    }
    return TRUE;
}

/*===========================================================================
  ExCreateServiceAccountToken -- create a primary token for LocalService or
  NetworkService and return it in *TokenHandle.

  Requires the caller to hold SeCreateTokenPrivilege (as LSA does). Without it
  NtCreateToken returns STATUS_PRIVILEGE_NOT_HELD, which is surfaced unchanged.
  'DesiredAccess' of 0 means TOKEN_ALL_ACCESS.
===========================================================================*/
NTSTATUS WINAPI ExCreateServiceAccountToken(int which, ACCESS_MASK DesiredAccess, HANDLE *TokenHandle)
{
    static PFN_NtCreateToken             pNtCreateToken = NULL;
    static PFN_NtAllocateLocallyUniqueId pNtAllocLuid   = NULL;

    ULONG userRid = 0, logonLow = 0, i;
    /* SID storage: user + every group + owner/primary (Administrators). */
    unsigned char userSidBuf[12];
    unsigned char groupSidBuf[EX_SERVICE_GROUP_COUNT][EX_SVC_TOKEN_SID_BYTES];
    /* Token structures (room for the full group / privilege arrays). */
    unsigned char groupsBuf[sizeof(EX_TOKEN_GROUPS) + EX_SERVICE_GROUP_COUNT * sizeof(EX_SID_AND_ATTRIBUTES)];
    unsigned char privsBuf[sizeof(EX_TOKEN_PRIVILEGES) + EX_SERVICE_PRIV_COUNT * sizeof(EX_LUID_AND_ATTRIBUTES)];
    unsigned char daclBuf[256];
    EX_TOKEN_USER          tokenUser;
    EX_TOKEN_GROUPS       *tokenGroups = (EX_TOKEN_GROUPS *)groupsBuf;
    EX_TOKEN_PRIVILEGES   *tokenPrivs  = (EX_TOKEN_PRIVILEGES *)privsBuf;
    EX_TOKEN_OWNER         tokenOwner;
    EX_TOKEN_PRIMARY_GROUP tokenPrimary;
    EX_TOKEN_DEFAULT_DACL  tokenDacl;
    EX_TOKEN_SOURCE        tokenSource;
    EX_OBJECT_ATTRIBUTES   objAttr;
    EX_LUID                authId;
    EX_LARGE_INTEGER       expiration;
    static const char      sourceName[8] = { 'S','e','r','v','i','c','e', 0 };

    if (TokenHandle == NULL || !ExServiceAccountParams(which, &userRid, &logonLow))
        return EX_STATUS_INVALID_PARAMETER;
    *TokenHandle = NULL;

    if (pNtCreateToken == NULL)
        pNtCreateToken = (PFN_NtCreateToken)ExCoreGetNtRoutine("NtCreateToken");
    if (pNtAllocLuid == NULL)
        pNtAllocLuid = (PFN_NtAllocateLocallyUniqueId)ExCoreGetNtRoutine("NtAllocateLocallyUniqueId");
    if (pNtCreateToken == NULL)
        return EX_STATUS_INVALID_PARAMETER;

    /* User SID: S-1-5-<userRid>. */
    { ULONG sub[1]; sub[0] = userRid; ExBuildSid(userSidBuf, 5, 1, sub); }
    tokenUser.User.Sid = userSidBuf;
    tokenUser.User.Attributes = 0;

    /* Groups. */
    tokenGroups->GroupCount = (DWORD)EX_SERVICE_GROUP_COUNT;
    for (i = 0; i < EX_SERVICE_GROUP_COUNT; i++) {
        const EX_TOKEN_GROUP_SPEC *g = &g_serviceGroups[i];
        ULONG subs[3]; BYTE count = g->subCount;
        subs[0] = g->subs[0]; subs[1] = g->subs[1]; subs[2] = g->subs[2];
        if (g->attributes & EX_SE_GROUP_LOGON_ID) { subs[0] = 5; subs[1] = 0; subs[2] = logonLow; count = 3; }
        ExBuildSid(groupSidBuf[i], g->authority, count, subs);
        tokenGroups->Groups[i].Sid        = groupSidBuf[i];
        tokenGroups->Groups[i].Attributes = g->attributes;
    }

    /* Privileges (names -> LUIDs; language-independent). */
    tokenPrivs->PrivilegeCount = 0;
    for (i = 0; i < EX_SERVICE_PRIV_COUNT; i++) {
        WCHAR nameW[64];
        EX_LUID luid;
        ExWidenAscii(g_servicePrivileges[i].name, nameW);
        if (LookupPrivilegeValueW(NULL, nameW, &luid)) {
            DWORD n = tokenPrivs->PrivilegeCount;
            tokenPrivs->Privileges[n].Luid       = luid;
            tokenPrivs->Privileges[n].Attributes = g_servicePrivileges[i].attributes;
            tokenPrivs->PrivilegeCount = n + 1;
        }
    }

    /* Owner and primary group: the account itself. NtCreateToken requires the
       owner to be the user or a group bearing SE_GROUP_OWNER, and the primary
       group to be present in the token; the account SID satisfies both, so
       objects the account creates are owned by it. */
    tokenOwner.Owner          = userSidBuf;
    tokenPrimary.PrimaryGroup = userSidBuf;

    /* Default DACL: SYSTEM and the account get full control. */
    {
        unsigned char systemSid[12];
        ULONG sub[1]; sub[0] = 18; ExBuildSid(systemSid, 5, 1, sub);   /* S-1-5-18 */
        if (!InitializeAcl((PACL)daclBuf, (DWORD)sizeof(daclBuf), EX_ACL_REVISION) ||
            !AddAccessAllowedAce((PACL)daclBuf, EX_ACL_REVISION, EX_GENERIC_ALL, systemSid) ||
            !AddAccessAllowedAce((PACL)daclBuf, EX_ACL_REVISION, EX_GENERIC_ALL, userSidBuf))
            return EX_STATUS_NO_MEMORY;
        tokenDacl.DefaultDacl = (PACL)daclBuf;
    }

    /* Token source (identifier is a fresh locally-unique id when available). */
    for (i = 0; i < 8; i++) tokenSource.SourceName[i] = sourceName[i];
    tokenSource.SourceIdentifier.LowPart  = 0;
    tokenSource.SourceIdentifier.HighPart = 0;
    if (pNtAllocLuid != NULL) pNtAllocLuid(&tokenSource.SourceIdentifier);

    /*
     * Well-known service logon session id; token never expires. NtCreateToken
     * requires this AuthenticationId to name a logon session that already
     * exists -- the LocalService / NetworkService session that LSA establishes
     * (via LsaLogonUser) when those accounts first log on. Until that session
     * exists NtCreateToken returns STATUS_NO_SUCH_LOGON_SESSION; once it does
     * (and the caller holds SeCreateTokenPrivilege), this builds the account's
     * exact primary token. Both prerequisites are LSA-level, matching how the
     * token is minted on real Windows -- establishing the logon session is the
     * one remaining layer above this factory.
     */
    authId.LowPart = logonLow; authId.HighPart = 0;
    expiration.LowPart = 0xFFFFFFFFu; expiration.HighPart = 0x7FFFFFFF;

    for (i = 0; i < sizeof(objAttr); i++) ((unsigned char *)&objAttr)[i] = 0;
    objAttr.Length = (ULONG)sizeof(objAttr);

    return pNtCreateToken(TokenHandle, DesiredAccess ? DesiredAccess : EX_TOKEN_ALL_ACCESS,
                          &objAttr, EX_TokenPrimary, &authId, &expiration,
                          &tokenUser, tokenGroups, tokenPrivs,
                          &tokenOwner, &tokenPrimary, &tokenDacl, &tokenSource);
}
