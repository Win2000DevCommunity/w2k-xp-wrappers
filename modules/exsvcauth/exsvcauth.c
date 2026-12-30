/*============================================================================
 * exsvcauth.c -- ExW2kSvc, the Windows 2000 LSA authentication package for the
 *                LocalService (S-1-5-19) and NetworkService (S-1-5-20) accounts.
 *
 * This is the lsass-side half of the feature: the four entry points the LSA
 * authentication-package contract defines (LsaApInitializePackage,
 * LsaApLogonUser, LsaApCallPackage, LsaApLogonTerminated). lsass loads this DLL
 * at boot and calls them; the caller-side helpers that register the package and
 * drive LsaLogonUser live in exsvcauth_client.c.
 *
 * Stability is the overriding concern here, because any fault, leak, or stray
 * write inside this code happens inside lsass and takes down the whole machine.
 * The rules this file holds to, top to bottom:
 *
 *   - Every OUT parameter of every entry point is written to a safe default
 *     before any other work, so a caller never reads uninitialized memory even
 *     on the earliest validation failure.
 *   - Every pointer and length handed in is validated before use; the caller's
 *     credential blob is only ever read within its validated length.
 *   - Every LSA-heap allocation is tracked in the structure being built and is
 *     released on every error path by a single cleanup routine whose free walk
 *     is identical to the one LSA performs on the success path.
 *   - No routine here re-enters LSA (no LookupPrivilegeValue, no policy LPC).
 *     The token is assembled entirely from fixed well-known SIDs and privilege
 *     LUIDs. Those constants are byte-for-byte identical on every localized
 *     build of Windows, so the package is inherently language-independent. The
 *     one thing that is not, what this Windows calls "NT AUTHORITY", is asked of
 *     lsasrv.dll once, by the direct calls its own packages make.
 *============================================================================*/
#include "exsvcauth.h"

/* Group SID attribute sets (winnt.h SE_GROUP_* flags). */
#define EXS_SE_GROUP_MANDATORY          0x00000001u
#define EXS_SE_GROUP_ENABLED_BY_DEFAULT 0x00000002u
#define EXS_SE_GROUP_ENABLED            0x00000004u
#define EXS_SE_GROUP_LOGON_ID           0xC0000000u
#define EXS_GROUP_DEFAULT  (EXS_SE_GROUP_MANDATORY | EXS_SE_GROUP_ENABLED_BY_DEFAULT | EXS_SE_GROUP_ENABLED)
#define EXS_GROUP_LOGON    (EXS_GROUP_DEFAULT | EXS_SE_GROUP_LOGON_ID)

/* Privilege attribute sets (winnt.h SE_PRIVILEGE_* flags). */
#define EXS_SE_PRIVILEGE_ENABLED_BY_DEFAULT 0x00000001u
#define EXS_SE_PRIVILEGE_ENABLED            0x00000002u
#define EXS_PRIVILEGE_ON  (EXS_SE_PRIVILEGE_ENABLED_BY_DEFAULT | EXS_SE_PRIVILEGE_ENABLED)
#define EXS_PRIVILEGE_OFF 0x00000000u

#define EXS_GROUP_COUNT  6
#define EXS_PRIV_COUNT   4

/*---------------------------------------------------------------------------
  The default privilege set of the service accounts, expressed as fixed LUIDs.
  These privilege values are compile-time constants of the OS (winnt.h
  SE_*_PRIVILEGE values), identical on every Windows language and build, so we
  can name them directly and must NOT call LookupPrivilegeValue -- that would
  LPC back into the very LSA we are running inside.

  CRITICAL: every value here must be a privilege that EXISTS on Windows 2000.
  Windows 2000's highest well-known privilege is SeEnableDelegationPrivilege
  (27); SeImpersonatePrivilege (29) and SeCreateGlobalPrivilege (30) were only
  introduced in Windows XP / Server 2003 and must NOT appear here -- handing the
  kernel's token-creation path an out-of-range privilege LUID is both wrong for
  Windows 2000 and can stall lsass as it builds the token. (On Windows 2000 a
  service may impersonate its clients without holding any special privilege --
  SeImpersonatePrivilege is the later, XP-era restriction -- so dropping it
  costs these accounts nothing here.) The set below is the Windows 2000-correct
  equivalent of what XP grants LocalService / NetworkService:

    SeChangeNotifyPrivilege       (23) enabled  -- bypass traverse checking
    SeAuditPrivilege              (21) present  -- generate security audits
    SeAssignPrimaryTokenPrivilege ( 3) present  -- replace a process token
    SeIncreaseQuotaPrivilege      ( 5) present  -- adjust process memory quotas
---------------------------------------------------------------------------*/
static const DWORD g_servicePrivilegeRids[EXS_PRIV_COUNT]  = { 23, 21, 3, 5 };
static const DWORD g_servicePrivilegeAttrs[EXS_PRIV_COUNT] = {
    EXS_PRIVILEGE_ON, EXS_PRIVILEGE_OFF, EXS_PRIVILEGE_OFF, EXS_PRIVILEGE_OFF
};

/*---------------------------------------------------------------------------
  Package-wide state, captured from LSA at initialization. g_dispatch is our
  own copy of the dispatch table (LSA does not promise the table it passes
  stays mapped), so the callbacks we use remain valid for the life of lsass.
---------------------------------------------------------------------------*/
static EXS_LSA_DISPATCH_TABLE g_dispatch;
static ULONG                  g_packageId;
static int                    g_initialized = 0;

/*===========================================================================
  Small building blocks.
===========================================================================*/

/* Zero a buffer without pulling in a CRT memset (we build -fno-builtin). */
static void ExsZero(void *base, ULONG length)
{
    unsigned char *p = (unsigned char *)base;
    ULONG i;
    for (i = 0; i < length; i++) p[i] = 0;
}

/*
 * Serialize a SID into a caller-provided buffer.
 *   authority  - the low byte of the 6-byte IdentifierAuthority (the high five
 *                bytes are zero for every well-known authority we emit: 1=WORLD,
 *                2=LOCAL, 5=NT AUTHORITY).
 *   subCount   - number of 32-bit sub-authorities that follow.
 *   subs       - the sub-authorities, stored little-endian as native DWORDs.
 * The on-disk SID layout is: Revision(1) SubAuthorityCount(1)
 * IdentifierAuthority(6, big-endian) SubAuthority[subCount](4 each, little-endian).
 */
static void ExsWriteSid(unsigned char *p, unsigned char authority,
                        unsigned char subCount, const DWORD *subs)
{
    unsigned char i;
    p[0] = 1;            /* Revision                                   */
    p[1] = subCount;     /* SubAuthorityCount                          */
    p[2] = 0; p[3] = 0;  /* IdentifierAuthority, high five bytes = 0   */
    p[4] = 0; p[5] = 0;
    p[6] = 0;
    p[7] = authority;    /* IdentifierAuthority, low byte              */
    for (i = 0; i < subCount; i++) {
        DWORD v = subs[i];
        p[8 + i * 4 + 0] = (unsigned char)(v & 0xFF);
        p[8 + i * 4 + 1] = (unsigned char)((v >> 8) & 0xFF);
        p[8 + i * 4 + 2] = (unsigned char)((v >> 16) & 0xFF);
        p[8 + i * 4 + 3] = (unsigned char)((v >> 24) & 0xFF);
    }
}

/* Allocate an LSA-heap UNICODE_STRING holding a copy of `src`. Used for the
   informational OUT strings (AccountName / AuthenticatingAuthority / MachineName)
   that a real MSV1_0 logon returns and that LSA then owns and frees. NULL on OOM. */
static EXS_UNICODE_STRING *ExsAllocLsaUStr(const WCHAR *src)
{
    EXS_UNICODE_STRING *u;
    ULONG len = 0, i;
    while (src[len]) len++;
    u = (EXS_UNICODE_STRING *)g_dispatch.AllocateLsaHeap((ULONG)sizeof(EXS_UNICODE_STRING));
    if (u == NULL) return NULL;
    u->Buffer = (WCHAR *)g_dispatch.AllocateLsaHeap((len + 1) * (ULONG)sizeof(WCHAR));
    if (u->Buffer == NULL) { g_dispatch.FreeLsaHeap(u); return NULL; }
    for (i = 0; i < len; i++) u->Buffer[i] = src[i];
    u->Buffer[len] = 0;
    u->Length        = (USHORT)(len * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    return u;
}

/* Allocate a SID from the LSA heap and serialize it. Returns NULL on OOM. */
static PSID ExsAllocSid(unsigned char authority, unsigned char subCount, const DWORD *subs)
{
    ULONG cb = 8u + (ULONG)subCount * 4u;
    unsigned char *p = (unsigned char *)g_dispatch.AllocateLsaHeap(cb);
    if (p == NULL) return NULL;
    ExsWriteSid(p, authority, subCount, subs);
    return (PSID)p;
}

/* Store a little-endian 16-/32-bit value as raw bytes (no alignment assumption,
   so it is safe to build packed ACL/ACE records). */
static void ExsPut16(unsigned char *p, USHORT v) { p[0]=(unsigned char)(v&0xFF); p[1]=(unsigned char)((v>>8)&0xFF); }
static void ExsPut32(unsigned char *p, DWORD  v) { p[0]=(unsigned char)(v&0xFF); p[1]=(unsigned char)((v>>8)&0xFF); p[2]=(unsigned char)((v>>16)&0xFF); p[3]=(unsigned char)((v>>24)&0xFF); }

/*
 * Build the token's default DACL from the LSA heap. Every token needs one: it
 * is the ACL the account's processes stamp onto objects they create with no
 * explicit security, and -- importantly here -- LSA dereferences it while
 * turning the token information into a token, so a NULL default DACL faults the
 * logon. We grant full control to the account itself (S-1-5-<userRid>), to
 * LocalSystem (S-1-5-18) -- the XP service-account default-DACL shape -- and to
 * Everyone (S-1-1-0).
 *
 * The Everyone entry is what makes a local RPC/LPC endpoint this account's
 * services open with NO explicit security descriptor reachable by its clients on
 * Windows 2000. The RPC runtime passes that NULL descriptor straight through to
 * NtCreatePort (verified by disassembly: the server SD argument of
 * RpcServerUseProtseqEp becomes OBJECT_ATTRIBUTES.SecurityDescriptor), so the
 * kernel stamps the port with the creator's token default DACL. Without a
 * permissive entry here, Office's osppsvc -- running as NetworkService and
 * opening its SPP port "OSPPCTransportEndpoint-00001" with no descriptor --
 * produces a port that refuses the very local clients (the setup custom action,
 * osppc-hosted callers) it exists to serve, failing SLOpen with ACCESS_DENIED.
 * Passing an explicit descriptor to RpcServerUseProtseqEp instead is not an
 * option on Windows 2000: that path returns RPC_S_DUPLICATE_ENDPOINT and the
 * service fails to start. Granting Everyone at the transport restores the
 * XP-equivalent reachability; access past the transport is still decided by the
 * server's own per-connect interface security callback, so the service's real
 * authorization check is preserved, not bypassed.
 *
 * Layout (packed, as the kernel expects): ACL header (8 bytes) followed by three
 * ACCESS_ALLOWED_ACEs, each an 8-byte ACE header+mask then an inline 12-byte SID
 * (every principal here has a single sub-authority).
 */
#define EXS_ACL_REVISION            2u
#define EXS_ACCESS_ALLOWED_ACE_TYPE 0u
#define EXS_GENERIC_ALL             0x10000000u

static PACL ExsAllocDefaultDacl(ULONG userRid)
{
    /* Principals granted full control, each a single-sub-authority SID: the
       service account and LocalSystem (the XP shape), plus Everyone so that this
       account's no-descriptor local RPC/LPC ports are reachable by their clients
       (see the function comment above). identifierAuthority differs -- 5 for the
       NT accounts, 1 for the World SID -- so it is carried per principal. */
    struct { unsigned char authority; DWORD sub; } principals[] = {
        { 5u, userRid },   /* the service account  S-1-5-<userRid> */
        { 5u, 18u },       /* LocalSystem          S-1-5-18        */
        { 1u, 0u },        /* Everyone             S-1-1-0         */
    };
    const ULONG nAces = (ULONG)(sizeof(principals) / sizeof(principals[0]));
    const ULONG sidBytes = 12u;                     /* 1 sub-authority : 12 bytes   */
    const ULONG aceBytes = 8u + sidBytes;           /* ACE header+mask + inline SID */
    const ULONG aclBytes = 8u + aceBytes * nAces;   /* ACL header + the ACEs        */
    unsigned char *acl = (unsigned char *)g_dispatch.AllocateLsaHeap(aclBytes);
    unsigned char *ace;
    ULONG i;

    if (acl == NULL) return NULL;
    ExsZero(acl, aclBytes);

    /* ACL header: ACL_REVISION, Sbz1, AclSize, AceCount, Sbz2. */
    acl[0] = EXS_ACL_REVISION;
    acl[1] = 0;
    ExsPut16(acl + 2, (USHORT)aclBytes);
    ExsPut16(acl + 4, (USHORT)nAces);            /* AceCount                    */
    ExsPut16(acl + 6, 0);

    ace = acl + 8;
    for (i = 0; i < nAces; i++) {
        DWORD sub[1];
        ace[0] = EXS_ACCESS_ALLOWED_ACE_TYPE;    /* AceType                     */
        ace[1] = 0;                              /* AceFlags                    */
        ExsPut16(ace + 2, (USHORT)aceBytes);     /* AceSize                     */
        ExsPut32(ace + 4, EXS_GENERIC_ALL);      /* ACCESS_MASK                 */
        sub[0] = principals[i].sub;
        ExsWriteSid(ace + 8, principals[i].authority, 1, sub);  /* inline SID    */
        ace += aceBytes;
    }
    return (PACL)acl;
}

/*
 * Release an LSA_TOKEN_INFORMATION_V1 and everything hanging off it. The free
 * walk here is deliberately identical to the one LSA performs after it has
 * consumed the structure on the success path, so the ownership contract is the
 * same whether LSA frees it or we do (on an error path). Safe against partially
 * built structures because the builder zeroes each block before publishing it.
 */
static void ExsFreeTokenInfo(EXS_LSA_TOKEN_INFORMATION_V1 *v1)
{
    ULONG i;
    if (v1 == NULL) return;

    if (v1->User.User.Sid != NULL)
        g_dispatch.FreeLsaHeap(v1->User.User.Sid);

    if (v1->Groups != NULL) {
        for (i = 0; i < v1->Groups->GroupCount; i++)
            if (v1->Groups->Groups[i].Sid != NULL)
                g_dispatch.FreeLsaHeap(v1->Groups->Groups[i].Sid);
        g_dispatch.FreeLsaHeap(v1->Groups);
    }

    if (v1->Privileges != NULL)
        g_dispatch.FreeLsaHeap(v1->Privileges);
    if (v1->PrimaryGroup.PrimaryGroup != NULL)
        g_dispatch.FreeLsaHeap(v1->PrimaryGroup.PrimaryGroup);
    if (v1->Owner.Owner != NULL)
        g_dispatch.FreeLsaHeap(v1->Owner.Owner);
    if (v1->DefaultDacl.DefaultDacl != NULL)
        g_dispatch.FreeLsaHeap(v1->DefaultDacl.DefaultDacl);

    g_dispatch.FreeLsaHeap(v1);
}

/*
 * Build the LSA_TOKEN_INFORMATION_V1 for a service account from the LSA heap.
 *   userRid  - 19 for LocalService, 20 for NetworkService (SID S-1-5-<userRid>).
 *   logonLow - the account's well-known logon LUID low part (0x3E5 / 0x3E4),
 *              embedded in its logon SID (S-1-5-5-0-<logonLow>).
 * On success *ppV1 receives a fully built structure the caller passes to LSA.
 * On any failure everything allocated so far is released and *ppV1 is NULL.
 */
static NTSTATUS ExsBuildTokenInfo(ULONG userRid, ULONG logonLow,
                                  EXS_LSA_TOKEN_INFORMATION_V1 **ppV1)
{
    EXS_LSA_TOKEN_INFORMATION_V1 *v1;
    EXS_TOKEN_GROUPS     *groups;
    EXS_TOKEN_PRIVILEGES *privileges;
    ULONG groupBytes, privBytes, i;
    DWORD userSub[1];

    /* Group descriptors, built at runtime because the logon SID embeds the
       account's logon LUID. Index order matches the Groups[] array produced. */
    unsigned char groupAuthority[EXS_GROUP_COUNT];
    unsigned char groupSubCount[EXS_GROUP_COUNT];
    DWORD         groupSub[EXS_GROUP_COUNT][3];
    DWORD         groupAttr[EXS_GROUP_COUNT];

    *ppV1 = NULL;

    /* Top-level structure first, zeroed, so every later failure can hand it to
       ExsFreeTokenInfo and have all the unpopulated members read as NULL. */
    v1 = (EXS_LSA_TOKEN_INFORMATION_V1 *)g_dispatch.AllocateLsaHeap((ULONG)sizeof(*v1));
    if (v1 == NULL) return EXS_STATUS_NO_MEMORY;
    ExsZero(v1, (ULONG)sizeof(*v1));

    /* Service tokens never expire. */
    v1->ExpirationTime.LowPart  = 0xFFFFFFFF;
    v1->ExpirationTime.HighPart = 0x7FFFFFFF;

    /* --- User: S-1-5-<userRid> --- */
    userSub[0] = userRid;
    v1->User.User.Sid = ExsAllocSid(5, 1, userSub);
    if (v1->User.User.Sid == NULL) { ExsFreeTokenInfo(v1); return EXS_STATUS_NO_MEMORY; }
    v1->User.User.Attributes = 0;

    /* --- Groups: the fixed membership of a service logon --- */
    /* [0] Everyone                 S-1-1-0            */
    groupAuthority[0] = 1; groupSubCount[0] = 1; groupSub[0][0] = 0;
    groupAttr[0] = EXS_GROUP_DEFAULT;
    /* [1] BUILTIN\Users            S-1-5-32-545       */
    groupAuthority[1] = 5; groupSubCount[1] = 2; groupSub[1][0] = 32; groupSub[1][1] = 545;
    groupAttr[1] = EXS_GROUP_DEFAULT;
    /* [2] NT AUTHORITY\SERVICE     S-1-5-6            */
    groupAuthority[2] = 5; groupSubCount[2] = 1; groupSub[2][0] = 6;
    groupAttr[2] = EXS_GROUP_DEFAULT;
    /* [3] Authenticated Users      S-1-5-11           */
    groupAuthority[3] = 5; groupSubCount[3] = 1; groupSub[3][0] = 11;
    groupAttr[3] = EXS_GROUP_DEFAULT;
    /* [4] LOCAL                    S-1-2-0            */
    groupAuthority[4] = 2; groupSubCount[4] = 1; groupSub[4][0] = 0;
    groupAttr[4] = EXS_GROUP_DEFAULT;
    /* [5] Logon SID                S-1-5-5-0-<logonLow>  (flagged as the logon id) */
    groupAuthority[5] = 5; groupSubCount[5] = 3;
    groupSub[5][0] = 5; groupSub[5][1] = 0; groupSub[5][2] = logonLow;
    groupAttr[5] = EXS_GROUP_LOGON;

    groupBytes = (ULONG)sizeof(EXS_TOKEN_GROUPS)
               + (ULONG)(EXS_GROUP_COUNT - 1) * (ULONG)sizeof(EXS_SID_AND_ATTRIBUTES);
    groups = (EXS_TOKEN_GROUPS *)g_dispatch.AllocateLsaHeap(groupBytes);
    if (groups == NULL) { ExsFreeTokenInfo(v1); return EXS_STATUS_NO_MEMORY; }
    ExsZero(groups, groupBytes);
    groups->GroupCount = EXS_GROUP_COUNT;
    v1->Groups = groups;   /* publish before sub-allocation so cleanup can find it */
    for (i = 0; i < EXS_GROUP_COUNT; i++) {
        groups->Groups[i].Sid = ExsAllocSid(groupAuthority[i], groupSubCount[i], groupSub[i]);
        if (groups->Groups[i].Sid == NULL) { ExsFreeTokenInfo(v1); return EXS_STATUS_NO_MEMORY; }
        groups->Groups[i].Attributes = groupAttr[i];
    }

    /* --- Privileges: fixed LUIDs, no re-entry into LSA --- */
    privBytes = (ULONG)sizeof(EXS_TOKEN_PRIVILEGES)
              + (ULONG)(EXS_PRIV_COUNT - 1) * (ULONG)sizeof(EXS_LUID_AND_ATTRIBUTES);
    privileges = (EXS_TOKEN_PRIVILEGES *)g_dispatch.AllocateLsaHeap(privBytes);
    if (privileges == NULL) { ExsFreeTokenInfo(v1); return EXS_STATUS_NO_MEMORY; }
    ExsZero(privileges, privBytes);
    privileges->PrivilegeCount = EXS_PRIV_COUNT;
    for (i = 0; i < EXS_PRIV_COUNT; i++) {
        privileges->Privileges[i].Luid.LowPart  = g_servicePrivilegeRids[i];
        privileges->Privileges[i].Luid.HighPart = 0;
        privileges->Privileges[i].Attributes    = g_servicePrivilegeAttrs[i];
    }
    v1->Privileges = privileges;

    /* --- PrimaryGroup and Owner: the account's own SID ---
       The owner must be the token user or a group carrying SE_GROUP_OWNER;
       the account's own SID satisfies that and matches how XP builds these. */
    v1->PrimaryGroup.PrimaryGroup = ExsAllocSid(5, 1, userSub);
    if (v1->PrimaryGroup.PrimaryGroup == NULL) { ExsFreeTokenInfo(v1); return EXS_STATUS_NO_MEMORY; }
    v1->Owner.Owner = ExsAllocSid(5, 1, userSub);
    if (v1->Owner.Owner == NULL) { ExsFreeTokenInfo(v1); return EXS_STATUS_NO_MEMORY; }

    /* DefaultDacl: a token must carry one -- LSA dereferences it when it builds
       the token, so a NULL here faults the logon. Grant the account and
       LocalSystem full control (the XP service-account shape). */
    v1->DefaultDacl.DefaultDacl = ExsAllocDefaultDacl(userRid);
    if (v1->DefaultDacl.DefaultDacl == NULL) { ExsFreeTokenInfo(v1); return EXS_STATUS_NO_MEMORY; }

    *ppV1 = v1;
    return EXS_STATUS_SUCCESS;
}

/*===========================================================================
  The accounts' names, which the LSA keeps with their logon session.

  GetUserName gives them to every process of the session (LsarGetUserName).
  Windows XP takes them from its table of the well-known accounts
  (NegpIsLocalOrNetworkService), so GetUserName and LookupAccountSid say the
  same. Here, too: the accounts' names are those of modules/exadvapi/exadvapi_sid.c,
  and the authority is what this Windows calls it, the domain of S-1-5-18
  ("NT-AUTORITÄT" on a German one).
===========================================================================*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

#define EXS_AUTHORITY_CHARACTERS    64
static WCHAR g_authorityName[EXS_AUTHORITY_CHARACTERS];     /* empty until lsasrv.dll has given it */

/* lsasrv.dll's functions for its own packages, and their structures (lsarpc's LSAPR_...). */
typedef struct { ULONG Entries; PSID *Sids; } EXS_LSAPR_SIDS;
typedef struct { ULONG Entries; PVOID Names; } EXS_LSAPR_NAMES;
typedef struct { ULONG Entries; struct { EXS_UNICODE_STRING Name; PSID Sid; } *Domains; ULONG MaximumEntries; } EXS_LSAPR_DOMAINS;
typedef NTSTATUS (WINAPI *PEXS_OPEN_POLICY_TRUSTED)(PVOID *policy);
typedef NTSTATUS (WINAPI *PEXS_LOOKUP_SIDS)(PVOID policy, EXS_LSAPR_SIDS *sids, EXS_LSAPR_DOMAINS **domains, EXS_LSAPR_NAMES *names, ULONG level, ULONG *found);
typedef NTSTATUS (WINAPI *PEXS_CLOSE)(PVOID *policy);
typedef VOID     (WINAPI *PEXS_FREE)(PVOID memory);
#define EXS_LOOKUP_WORKSTATION      1u                      /* LsapLookupWksta: all this machine knows */

static VOID ExsAskForAuthorityName(void)
{
    static const WCHAR lsaServer[] = { 'l','s','a','s','r','v','.','d','l','l', 0 };
    static const DWORD localSystem = 18;
    HMODULE lsa = GetModuleHandleW(lsaServer);
    PEXS_OPEN_POLICY_TRUSTED openPolicy = lsa != NULL ? (PEXS_OPEN_POLICY_TRUSTED)GetProcAddress(lsa, "LsaIOpenPolicyTrusted") : NULL;
    PEXS_LOOKUP_SIDS lookupSids = lsa != NULL ? (PEXS_LOOKUP_SIDS)GetProcAddress(lsa, "LsarLookupSids") : NULL;
    PEXS_CLOSE close = lsa != NULL ? (PEXS_CLOSE)GetProcAddress(lsa, "LsarClose") : NULL;
    PEXS_FREE freeDomains = lsa != NULL ? (PEXS_FREE)GetProcAddress(lsa, "LsaIFree_LSAPR_REFERENCED_DOMAIN_LIST") : NULL;
    PEXS_FREE freeNames = lsa != NULL ? (PEXS_FREE)GetProcAddress(lsa, "LsaIFree_LSAPR_TRANSLATED_NAMES") : NULL;
    unsigned char sidBytes[8 + 4];
    PSID sid = (PSID)sidBytes;
    EXS_LSAPR_SIDS sids = { 1, &sid };
    EXS_LSAPR_DOMAINS *domains = NULL;
    EXS_LSAPR_NAMES names = { 0, NULL };
    PVOID policy = NULL;
    ULONG found = 0, index, characters;
    if (openPolicy == NULL || lookupSids == NULL || close == NULL || freeDomains == NULL || freeNames == NULL) return;
    ExsWriteSid(sidBytes, 5, 1, &localSystem);
    if (!EXS_NT_SUCCESS(openPolicy(&policy))) return;
    if (EXS_NT_SUCCESS(lookupSids(policy, &sids, &domains, &names, EXS_LOOKUP_WORKSTATION, &found)) && found == 1 && domains != NULL && domains->Entries != 0) {
        const EXS_UNICODE_STRING *name = &domains->Domains[0].Name;
        characters = name->Length / sizeof(WCHAR);
        if (characters < EXS_AUTHORITY_CHARACTERS) {
            for (index = 0; index < characters; index++) g_authorityName[index] = name->Buffer[index];
            g_authorityName[characters] = 0;
        }
    }
    freeDomains(domains);
    freeNames(&names);
    close(&policy);
}

static VOID ExsGiveNames(ULONG userRid, EXS_UNICODE_STRING **AccountName, EXS_UNICODE_STRING **AuthenticatingAuthority)
{
    static const WCHAR localService[]   = { 'L','O','C','A','L',' ','S','E','R','V','I','C','E', 0 };
    static const WCHAR networkService[] = { 'N','E','T','W','O','R','K',' ','S','E','R','V','I','C','E', 0 };
    static const WCHAR ntAuthority[]    = { 'N','T',' ','A','U','T','H','O','R','I','T','Y', 0 };
    if (AccountName != NULL)             *AccountName = ExsAllocLsaUStr(userRid == 19 ? localService : networkService);
    if (AuthenticatingAuthority != NULL) *AuthenticatingAuthority = ExsAllocLsaUStr(g_authorityName[0] != 0 ? g_authorityName : ntAuthority);
}

/*===========================================================================
  The logon sessions of the two accounts.

  All processes of LocalService belong to one logon session, all of
  NetworkService to another; their identifiers, 0x3E5 and 0x3E4, are the same on
  every machine. Windows XP's LSA makes such a session when an account logs on
  and looks for it first (NegpMakeServiceToken), and some service of both always
  runs. Here the first logon of an account makes the session, and a token this
  package keeps open holds it until Windows is shut down.

  That is because of what Windows 2000 does with a session that is there already
  (lsasrv.dll 5.0.2195.6695, read with its symbols, and .7011, seen):
    - LsapCreateLogonSession puts its own record into a table first, which takes
      each identifier once (ShtAddHandle), and answers STATUS_UNSUCCESSFUL for a
      second one -- it never comes to ask the kernel, whose
      STATUS_LOGON_SESSION_EXISTS would say what is the matter. The second
      service of an account did not start while another one ran:
      ERROR_SERVICE_LOGON_FAILED, "A device attached to the system is not
      functioning".
    - The call that was refused has counted the record up all the same. When the
      account's last process had ended and the kernel had let the session go, the
      record was still there, and the account could not log on at all any more
      until Windows was started again.
  With the token there is nothing to make a second time, and nothing goes away.

  Two more things Windows XP's LSA does itself:
    - A logon that fails after the package's answer -- the account has not got
      the right for this kind of logon -- ends with LsapDeleteLogonSession. The
      token keeps the kernel's session; the LSA's record, which has the names, is
      counted down. LsaApLogonTerminated, which the LSA calls just before, counts
      it up again, with the refused call from above. For a logon through msv1_0.dll
      the LSA calls that DLL instead; the session has counts to spare for those.
    - The names of a logon go into the record after the package's answer, and those
      that were there are freed without a lock (LsapSetLogonSessionAccountInfo;
      Windows XP's keeps names that are the same). Two threads there for one session
      could free the same memory twice: the service controller makes one logon after
      the other, but a program's LogonUser may come at any time. So a logon waits
      until the one before it has had time to end. Between two of the service
      controller's a process starts, which takes about as long.
===========================================================================*/
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(EXS_CRITICAL_SECTION *);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(EXS_CRITICAL_SECTION *);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(EXS_CRITICAL_SECTION *);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

#define EXS_DLL_PROCESS_ATTACH      1u
#define EXS_LOCAL_SERVICE_SESSION   0x3E5u
#define EXS_NETWORK_SERVICE_SESSION 0x3E4u
#define EXS_RECORD_SPARES           64          /* 128 bytes of the LSA's memory each, once */
#define EXS_LOGON_ENDS_WITHIN_MS    100u        /* after the package's answer; the LSA needs a few milliseconds */

typedef struct {
    EXS_CRITICAL_SECTION Lock;                  /* DllEntry makes it ready */
    HANDLE volatile      Holder;                /* a token of the account's */
    DWORD                LastLogon;             /* when the last one was answered */
} EXS_SESSION;
static EXS_SESSION g_sessions[2];               /* LocalService's, and NetworkService's */

static NTSTATUS ExsMakeSessionHolder(EXS_LUID *logonId, EXS_LSA_TOKEN_INFORMATION_V1 *v1, HANDLE *holder)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    EXS_TOKEN_SOURCE source = { { 'E','x','W','2','k','S','v','c' }, { 0, 0 } };
    PEXS_NT_CREATE_TOKEN createToken = (PEXS_NT_CREATE_TOKEN)GetProcAddress(GetModuleHandleW(ntdllName), "NtCreateToken");
    if (createToken == NULL) return EXS_STATUS_NOT_SUPPORTED;
    return createToken(holder, EXS_TOKEN_QUERY, NULL, EXS_TOKEN_PRIMARY, logonId, &v1->ExpirationTime, &v1->User, v1->Groups,
                       v1->Privileges, &v1->Owner, &v1->PrimaryGroup, &v1->DefaultDacl, &source);
}

/* The account's first logon makes its session. */
static NTSTATUS ExsMakeSession(EXS_SESSION *session, EXS_LUID *logonId, EXS_LSA_TOKEN_INFORMATION_V1 *v1)
{
    NTSTATUS status = g_dispatch.CreateLogonSession(logonId);
    HANDLE holder = NULL;
    ULONG spare;
    if (!EXS_NT_SUCCESS(status) && status != EXS_STATUS_LOGON_SESSION_EXISTS) return status;
    status = ExsMakeSessionHolder(logonId, v1, &holder);
    if (!EXS_NT_SUCCESS(status)) {
        g_dispatch.DeleteLogonSession(logonId);
        return status;
    }
    for (spare = 0; spare < EXS_RECORD_SPARES; spare++) g_dispatch.CreateLogonSession(logonId);
    session->Holder = holder;
    return EXS_STATUS_SUCCESS;
}

/* The account's session is there when this returns a success, and stays; the names can be given. */
static NTSTATUS ExsEnterSession(ULONG userRid, EXS_LUID *logonId, EXS_LSA_TOKEN_INFORMATION_V1 *v1)
{
    EXS_SESSION *session = &g_sessions[userRid == 20 ? 1 : 0];
    NTSTATUS status = EXS_STATUS_SUCCESS;
    if (g_dispatch.CreateLogonSession == NULL || g_dispatch.DeleteLogonSession == NULL) return EXS_STATUS_NOT_SUPPORTED;
    EnterCriticalSection(&session->Lock);
    if (g_authorityName[0] == 0) ExsAskForAuthorityName();
    if (session->Holder == NULL) {
        status = ExsMakeSession(session, logonId, v1);
    } else {
        DWORD since = GetTickCount() - session->LastLogon;
        if (since < EXS_LOGON_ENDS_WITHIN_MS) Sleep(EXS_LOGON_ENDS_WITHIN_MS - since);
    }
    session->LastLogon = GetTickCount();
    LeaveCriticalSection(&session->Lock);
    return status;
}

/*===========================================================================
  The LSA authentication-package entry points.
===========================================================================*/

/*
 * LsaApInitializePackage -- called once when LSA loads the package. We capture
 * a private copy of the dispatch table and return the package name (from the
 * LSA heap; LSA takes ownership of the buffer and frees it).
 */
NTSTATUS WINAPI LsaApInitializePackage(ULONG AuthenticationPackageId,
                                       EXS_LSA_DISPATCH_TABLE *LsaDispatchTable,
                                       EXS_LSA_STRING *Database,
                                       EXS_LSA_STRING *Confidentiality,
                                       EXS_LSA_STRING **AuthenticationPackageName)
{
    static const char *src = EXS_PACKAGE_NAME;
    EXS_LSA_STRING *name;
    ULONG len, i;

    (void)Database;          /* unused: this package keeps no on-disk database */
    (void)Confidentiality;

    if (LsaDispatchTable == NULL || AuthenticationPackageName == NULL)
        return EXS_STATUS_INVALID_PARAMETER;
    if (LsaDispatchTable->AllocateLsaHeap == NULL || LsaDispatchTable->FreeLsaHeap == NULL)
        return EXS_STATUS_INVALID_PARAMETER;

    g_dispatch    = *LsaDispatchTable;   /* private copy -- see note on g_dispatch */
    g_packageId   = AuthenticationPackageId;
    g_initialized = 1;

    for (len = 0; src[len] != '\0'; len++) { }

    name = (EXS_LSA_STRING *)g_dispatch.AllocateLsaHeap((ULONG)sizeof(EXS_LSA_STRING));
    if (name == NULL) return EXS_STATUS_NO_MEMORY;
    name->Buffer = (CHAR *)g_dispatch.AllocateLsaHeap(len + 1);
    if (name->Buffer == NULL) { g_dispatch.FreeLsaHeap(name); return EXS_STATUS_NO_MEMORY; }
    for (i = 0; i <= len; i++) name->Buffer[i] = src[i];   /* copy incl. the NUL */
    name->Length        = (USHORT)len;
    name->MaximumLength = (USHORT)(len + 1);

    *AuthenticationPackageName = name;
    return EXS_STATUS_SUCCESS;
}

/*
 * LsaApLogonUser -- called when a trusted caller invokes LsaLogonUser for this
 * package. We recognize our own fixed selector blob, build the token contents
 * for the requested service account, and register the account's logon session.
 * LSA then mints the actual token from what we return.
 */
NTSTATUS WINAPI LsaApLogonUser(PVOID ClientRequest,
                               ULONG LogonType,
                               PVOID AuthenticationInformation,
                               PVOID ClientAuthenticationBase,
                               ULONG AuthenticationInformationLength,
                               PVOID *ProfileBuffer,
                               ULONG *ProfileBufferLength,
                               EXS_LUID *LogonId,
                               NTSTATUS *SubStatus,
                               ULONG *TokenInformationType,
                               PVOID *TokenInformation,
                               EXS_UNICODE_STRING **AccountName,
                               EXS_UNICODE_STRING **AuthenticatingAuthority)
{
    EXS_LOGON_INFO info;
    EXS_LSA_TOKEN_INFORMATION_V1 *v1;
    const unsigned char *src;
    unsigned char *dst;
    ULONG userRid, logonLow, i;
    NTSTATUS status;

    /* Normalize every OUT parameter first -- no caller ever reads uninitialized
       memory, even on the earliest validation failure below. */
    if (ProfileBuffer != NULL)           *ProfileBuffer = NULL;
    if (ProfileBufferLength != NULL)     *ProfileBufferLength = 0;
    if (SubStatus != NULL)               *SubStatus = EXS_STATUS_SUCCESS;
    if (TokenInformationType != NULL)    *TokenInformationType = EXS_LsaTokenInformationNull;
    if (TokenInformation != NULL)        *TokenInformation = NULL;
    if (AccountName != NULL)             *AccountName = NULL;
    if (AuthenticatingAuthority != NULL) *AuthenticatingAuthority = NULL;

    (void)ClientRequest;              /* no client address space to read back from */
    (void)ClientAuthenticationBase;
    (void)LogonType;                  /* any logon type is accepted for these accounts */

    /* State and required OUT pointers. */
    if (!g_initialized)
        return EXS_STATUS_UNSUCCESSFUL;
    if (LogonId == NULL || TokenInformationType == NULL || TokenInformation == NULL)
        return EXS_STATUS_INVALID_PARAMETER;

    /* The credential blob must be at least our selector; read only within it. */
    if (AuthenticationInformation == NULL ||
        AuthenticationInformationLength < (ULONG)sizeof(EXS_LOGON_INFO))
        return EXS_STATUS_INVALID_PARAMETER;

    src = (const unsigned char *)AuthenticationInformation;
    dst = (unsigned char *)&info;
    for (i = 0; i < (ULONG)sizeof(EXS_LOGON_INFO); i++) dst[i] = src[i];

    if (info.Signature != EXS_LOGON_INFO_SIGNATURE)
        return EXS_STATUS_INVALID_PARAMETER;    /* not a blob meant for this package */

    if (info.WhichAccount == EXS_ACCOUNT_LOCALSERVICE)       { userRid = 19; logonLow = EXS_LOCAL_SERVICE_SESSION; }
    else if (info.WhichAccount == EXS_ACCOUNT_NETWORKSERVICE) { userRid = 20; logonLow = EXS_NETWORK_SERVICE_SESSION; }
    else return EXS_STATUS_NO_SUCH_USER;

    /* Build the token contents from the LSA heap. */
    status = ExsBuildTokenInfo(userRid, logonLow, &v1);
    if (!EXS_NT_SUCCESS(status))
        return status;

    /* The account's logon session, which all its processes share. A failure
       undoes the token allocation so nothing leaks. */
    LogonId->LowPart  = logonLow;
    LogonId->HighPart = 0;
    status = ExsEnterSession(userRid, LogonId, v1);
    if (!EXS_NT_SUCCESS(status)) {
        ExsFreeTokenInfo(v1);
        return status;
    }
    ExsGiveNames(userRid, AccountName, AuthenticatingAuthority);

    /* Success. LSA now owns the structure and frees it (member-by-member, the
       same walk as ExsFreeTokenInfo) once it has minted the token. */
    *TokenInformation     = v1;
    *TokenInformationType = EXS_LsaTokenInformationV1;

    return EXS_STATUS_SUCCESS;
}

/*
 * LsaApCallPackage -- the RPC-style "call a function in the package" entry.
 * This package exposes no such sub-functions, so we report that cleanly: the
 * call mechanism itself succeeds (STATUS_SUCCESS return) while the protocol
 * result reports "not supported". OUT buffers are zeroed first.
 */
NTSTATUS WINAPI LsaApCallPackage(PVOID ClientRequest,
                                 PVOID ProtocolSubmitBuffer,
                                 PVOID ClientBufferBase,
                                 ULONG SubmitBufferLength,
                                 PVOID *ProtocolReturnBuffer,
                                 ULONG *ReturnBufferLength,
                                 NTSTATUS *ProtocolStatus)
{
    (void)ClientRequest;
    (void)ProtocolSubmitBuffer;
    (void)ClientBufferBase;
    (void)SubmitBufferLength;

    if (ProtocolReturnBuffer != NULL) *ProtocolReturnBuffer = NULL;
    if (ReturnBufferLength != NULL)   *ReturnBufferLength = 0;
    if (ProtocolStatus != NULL)       *ProtocolStatus = EXS_STATUS_NOT_SUPPORTED;
    return EXS_STATUS_SUCCESS;
}

/*
 * LsaApLogonTerminated -- called when a logon session created by this package is
 * being torn down. For the service accounts that can only be a logon which the LSA
 * has refused after the package's answer: their sessions stay (ExsEnterSession).
 * The LSA counts its record of the session down next; so it is counted up here. No
 * lock: a thread that holds it may wait for the very logon that ends here.
 */
VOID WINAPI LsaApLogonTerminated(EXS_LUID *LogonId)
{
    const EXS_SESSION *session;
    if (LogonId == NULL || LogonId->HighPart != 0) return;
    if (LogonId->LowPart == EXS_LOCAL_SERVICE_SESSION) session = &g_sessions[0];
    else if (LogonId->LowPart == EXS_NETWORK_SERVICE_SESSION) session = &g_sessions[1];
    else return;
    if (session->Holder != NULL) g_dispatch.CreateLogonSession(LogonId);
}

/*===========================================================================
  MSV1_0 service-account logon augmentation.

  Windows 2000's services.exe starts a non-LocalSystem service by asking lsass
  to log the account on through the MSV1_0 authentication package -- the SCM has
  no passwordless-logon code of its own (RE of the image's services.exe shows it
  names MICROSOFT_AUTHENTICATION_PACKAGE_V1_0 and holds no LocalService /
  NetworkService / LogonUser logic). W2K's MSV1_0 has no entry for the built-in
  service accounts LocalService (S-1-5-19) / NetworkService (S-1-5-20), so that
  logon fails with STATUS_NO_SUCH_USER and StartService returns
  ERROR_SERVICE_LOGON_FAILED (1069). XP's LSA logs these accounts on natively;
  this brings the same behaviour to W2K at the exact layer XP uses, without
  touching services.exe and without mapping the service to LocalSystem.

  The build redirects the system msv1_0.dll's two LSA entry points to the two
  wrappers below and preserves the originals as ordinal-only aliases so the
  wrappers can still reach the genuine MSV1_0 code:

      LsaApInitializePackage  -> ExMsvInitializePackage   (original at ordinal 1001)
      LsaApLogonUserEx2       -> ExMsvLogonUserEx2         (original at ordinal 1002)

  Because lsass resolves those names with GetProcAddress (which follows PE export
  forwarders), lsass transparently calls these wrappers. ExMsvInitializePackage
  captures LSA's dispatch table (the same table ExsBuildTokenInfo needs) and then
  chains to the original MSV1_0 initializer so MSV1_0 comes up exactly as before.
  ExMsvLogonUserEx2 recognizes a passwordless service logon of LocalService /
  NetworkService -- parsing the MSV1_0 submit buffer exactly as MSV1_0 does
  (RE-confirmed relocation: a UNICODE_STRING Buffer is client-relative and is
  fixed up as ProtocolSubmitBuffer + (Buffer - ClientBufferBase), then bounds-
  checked against the submit size) -- and mints the account token through the
  shared ExsBuildTokenInfo path. Every other logon is forwarded verbatim to the
  original MSV1_0, so all ordinary authentication is completely unaffected.

  This runs inside lsass, so it keeps the same discipline as the package above:
  every OUT parameter normalized before use, every pointer and length validated,
  no fabricated data, and a safe fall-through (forward to the genuine MSV1_0)
  whenever the submit buffer is not exactly a service-account logon we recognize.
===========================================================================*/

/* Fixed ordinals at which the augmented msv1_0.dll republishes the preserved
   original entry points (no name, so MSV1_0's export name table -- and every
   import hint into it -- stays byte-for-byte unchanged). Must match the ordinals
   in tools/augment_msv1_0.py. */
#define EX_MSV_ORIG_INIT_ORDINAL      1001
#define EX_MSV_ORIG_LOGONEX2_ORDINAL  1002

/* SECURITY_LOGON_TYPE values treated as a service-style logon. services.exe uses
   Service (5); Interactive (2) is accepted too because MSV1_0's own service path
   shares the interactive submit-buffer shape. */
#define EX_MSV_LOGON_INTERACTIVE  2
#define EX_MSV_LOGON_SERVICE      5

/* MSV1_0_INTERACTIVE_LOGON field offsets within the submit buffer (x86):
   MessageType(ULONG)@0, then UNICODE_STRING LogonDomainName@4, UserName@0xC,
   Password@0x14. A UNICODE_STRING is {USHORT Length; USHORT MaximumLength;
   WCHAR *Buffer;} = 8 bytes. MsV1_0InteractiveLogon == 2. */
#define EX_MSV_MSGTYPE_INTERACTIVE   2
#define EX_MSV_OFF_MESSAGETYPE       0x00
#define EX_MSV_OFF_DOMAIN            0x04
#define EX_MSV_OFF_USERNAME          0x0C
#define EX_MSV_INTERACTIVE_MIN_SIZE  0x1C

/* --------------------------------------------------------------------------
   Diagnostic trace -- a compile-time switch that is OFF in every shipped build.

   ExMsvLogonUserEx2 sees every MSV1_0 logon on the machine (interactive,
   service and network ones alike), and the trace records each logon's type and
   account name. A shipped build must therefore never carry it: the file would
   grow with every logon and tell any reader who logged on. Build ExW2kSvc.dll
   with -DEX_MSV_DEBUG=1 for a lab run only. Each wrapper invocation then
   appends one line to "<Windows folder>\Debug\ExW2kSvc.log" -- the folder
   where Windows 2000 keeps its own component logs (netlogon.log, userenv.log),
   found with GetWindowsDirectoryA, so it is right whatever the system drive
   and Windows folder are called -- showing that the wrapper is reached, what
   it classified and the token-build status. lsass runs as SYSTEM and can
   write there; every call ignores failures, so it can never fault or disturb
   a logon.
   -------------------------------------------------------------------------- */
#ifndef EX_MSV_DEBUG
#define EX_MSV_DEBUG 0
#endif
#if EX_MSV_DEBUG
__declspec(dllimport) HANDLE WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE,LONG,LONG*,DWORD);
__declspec(dllimport) UINT   WINAPI GetWindowsDirectoryA(LPSTR,UINT);
#define EX_MSV_LOG_PATH_CAPACITY 300
static void ExMsvLogRaw(const char *s)
{
    static const char logFileName[] = "\\Debug\\ExW2kSvc.log";
    char  logPath[EX_MSV_LOG_PATH_CAPACITY];
    UINT  windowsFolderLength, nameIndex;
    HANDLE h;

    windowsFolderLength = GetWindowsDirectoryA(logPath, EX_MSV_LOG_PATH_CAPACITY);
    if (windowsFolderLength == 0 ||
        windowsFolderLength + sizeof(logFileName) > EX_MSV_LOG_PATH_CAPACITY)
        return;
    for (nameIndex = 0; nameIndex < sizeof(logFileName); nameIndex++)
        logPath[windowsFolderLength + nameIndex] = logFileName[nameIndex];

    h = CreateFileA(logPath, 0x40000000u /*GENERIC_WRITE*/,
                    1u|2u /*share RW*/, 0, 4u /*OPEN_ALWAYS*/, 0x80u, 0);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0, n = 0;
        while (s[n] != '\0') n++;
        SetFilePointer(h, 0, 0, 2u /*FILE_END*/);
        WriteFile(h, s, n, &written, 0);
        CloseHandle(h);
    }
}
/* Append "<tag>=<value> " as unsigned decimal; keeps the log one line per call. */
static void ExMsvLogU(const char *tag, ULONG v)
{
    char buf[48]; ULONG i = 0, j; char t[12]; ULONG k = 0;
    while (tag[i] && i < 32) { buf[i] = tag[i]; i++; }
    buf[i++] = '=';
    if (v == 0) t[k++] = '0';
    else while (v) { t[k++] = (char)('0' + v % 10); v /= 10; }
    for (j = 0; j < k; j++) buf[i++] = t[k - 1 - j];
    buf[i++] = ' '; buf[i] = '\0';
    ExMsvLogRaw(buf);
}
/* Append "<tag>=<wide-as-ascii> " so a trace can show the submit buffer's
   account/domain strings exactly as the SCM passed them. */
static void ExMsvLogWStr(const char *tag, const WCHAR *w, ULONG cch)
{
    char buf[96]; ULONG i = 0, n = 0;
    while (tag[n] && n < 20) { buf[i++] = tag[n]; n++; }
    buf[i++] = '=';
    if (cch == 0) { buf[i++] = '('; buf[i++] = ')'; }
    for (n = 0; n < cch && i < 90; n++)
        buf[i++] = (w[n] >= 0x20 && w[n] < 0x7F) ? (char)w[n] : '?';
    buf[i++] = ' '; buf[i] = '\0';
    ExMsvLogRaw(buf);
}
#else
#define ExMsvLogWStr(t,w,c) ((void)0)
#define ExMsvLogRaw(s)   ((void)0)
#define ExMsvLogU(t,v)   ((void)0)
#endif

typedef NTSTATUS (WINAPI *PFN_MSV_INIT)(ULONG, EXS_LSA_DISPATCH_TABLE *,
                                        EXS_LSA_STRING *, EXS_LSA_STRING *,
                                        EXS_LSA_STRING **);
typedef NTSTATUS (WINAPI *PFN_MSV_LOGONEX2)(PVOID, ULONG, PVOID, PVOID, ULONG,
                                            PVOID *, ULONG *, EXS_LUID *, NTSTATUS *,
                                            ULONG *, PVOID *, EXS_UNICODE_STRING **,
                                            EXS_UNICODE_STRING **, EXS_UNICODE_STRING **,
                                            PVOID, PVOID *);

static const WCHAR kMsvModule[] = { 'm','s','v','1','_','0','.','d','l','l', 0 };
static const WCHAR kKernel32[]  = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };

typedef BOOL (WINAPI *PFN_GetComputerNameW)(WCHAR *, DWORD *);

/* The local machine's NetBIOS name, resolved once from the running system (so
   this is correct on every machine without hardcoding). When the Service
   Control Manager logs a service on under an account written as ".\Account", it
   canonicalizes the "." to this machine name before building the MSV1_0 submit
   buffer; recognizing it lets the service-account classifier accept that form
   as a local logon, exactly as it accepts the "NT AUTHORITY" and "." domains.
   GetComputerNameW is resolved dynamically (kernel32 is always mapped in lsass),
   so this adds no static import. */
static const WCHAR *ExMsvLocalMachineName(void)
{
    static WCHAR name[16 + 1];       /* MAX_COMPUTERNAME_LENGTH (15) + NUL */
    static int   resolved = 0;
    if (!resolved) {
        HMODULE k = GetModuleHandleW(kKernel32);
        PFN_GetComputerNameW get = k ? (PFN_GetComputerNameW)GetProcAddress(k, "GetComputerNameW") : 0;
        DWORD cch = 16 + 1;
        if (!(get && get(name, &cch))) name[0] = 0;
        resolved = 1;
    }
    return name[0] ? name : NULL;
}

/* Resolve a preserved-original MSV1_0 entry point by its fixed ordinal. The
   augmented msv1_0.dll is already mapped (lsass loaded it to reach us), so this
   never triggers a module load. */
static FARPROC ExMsvResolveOriginal(ULONG ordinal)
{
    HMODULE msv = GetModuleHandleW(kMsvModule);
    if (msv == NULL) return NULL;
    return GetProcAddress(msv, (const char *)(ULONG_PTR)ordinal);
}

/* ASCII case-insensitive compare of a counted wide string against a NUL-
   terminated wide literal. The service-account and authority names are invariant
   ASCII on every localized Windows (they are the accounts' canonical names, the
   form the installer writes into the service's ObjectName, not display names),
   so ASCII case folding is correct and locale-independent. */
static int ExMsvEqualWideAsciiCI(const WCHAR *s, ULONG cch, const WCHAR *lit)
{
    ULONG i;
    for (i = 0; i < cch; i++) {
        WCHAR a = s[i], b = lit[i];
        if (b == 0) return 0;                 /* literal shorter than the string */
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + 32);
        if (a != b) return 0;
    }
    return lit[cch] == 0;                      /* and the literal ends exactly here */
}

/*
 * Extract one UNICODE_STRING from the MSV1_0 submit buffer at field offset
 * fieldOff, relocating its client-relative Buffer into the local submit copy and
 * validating that the entire string lies within the submit buffer. On success
 * *ppChars / *pCch describe the (local) wide characters. Returns 0 on any
 * inconsistency, so a malformed buffer can never cause an out-of-bounds read.
 */
static int ExMsvGetSubmitString(const unsigned char *submit, ULONG submitSize,
                                const unsigned char *clientBase, ULONG fieldOff,
                                const WCHAR **ppChars, ULONG *pCch)
{
    USHORT length;
    const unsigned char *bufClient;
    ULONG byteOffset;

    *ppChars = NULL; *pCch = 0;
    if (fieldOff + 8u > submitSize) return 0;               /* US header within range */

    length    = *(const USHORT *)(submit + fieldOff + 0);
    bufClient = *(const unsigned char * const *)(submit + fieldOff + 4);
    if (length == 0 || (length & 1)) return 0;              /* must be whole WCHARs */
    if (bufClient < clientBase) return 0;

    byteOffset = (ULONG)(bufClient - clientBase);
    if (byteOffset > submitSize) return 0;
    if (byteOffset + (ULONG)length > submitSize) return 0;  /* whole string in range */

    *ppChars = (const WCHAR *)(submit + byteOffset);
    *pCch    = (ULONG)(length / sizeof(WCHAR));
    return 1;
}

/*
 * Classify an MSV1_0 submit buffer: if it is a well-formed interactive/service
 * logon naming LocalService or NetworkService (under the NT AUTHORITY domain, or
 * no/"." domain), return the account's user RID (19 / 20) and its logon-LUID low
 * part; otherwise return 0 (forward to the genuine MSV1_0).
 */
static ULONG ExMsvClassifyServiceAccount(ULONG logonType, const unsigned char *submit,
                                         ULONG submitSize, const unsigned char *clientBase,
                                         ULONG *pLogonLow)
{
    static const WCHAR kLocalService[]   = { 'L','o','c','a','l','S','e','r','v','i','c','e', 0 };
    static const WCHAR kNetworkService[] = { 'N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
    static const WCHAR kNtAuthority[]    = { 'N','T',' ','A','U','T','H','O','R','I','T','Y', 0 };
    const WCHAR *user;   ULONG userCch;
    const WCHAR *domain; ULONG domainCch;

    *pLogonLow = 0;
    if (logonType != EX_MSV_LOGON_SERVICE && logonType != EX_MSV_LOGON_INTERACTIVE)
        return 0;
    if (submit == NULL || clientBase == NULL || submitSize < EX_MSV_INTERACTIVE_MIN_SIZE)
        return 0;
    if (*(const ULONG *)(submit + EX_MSV_OFF_MESSAGETYPE) != EX_MSV_MSGTYPE_INTERACTIVE)
        return 0;

    if (!ExMsvGetSubmitString(submit, submitSize, clientBase, EX_MSV_OFF_USERNAME, &user, &userCch))
        return 0;

    /* The username carries the decision; the domain, when present, must name the
       local system -- the invariant "NT AUTHORITY", the "." local-machine alias,
       empty, or this machine's own name (the form the SCM produces from a
       ".\Account" ObjectName) -- never a real/remote machine or AD domain. */
    if (ExMsvGetSubmitString(submit, submitSize, clientBase, EX_MSV_OFF_DOMAIN, &domain, &domainCch)) {
        const WCHAR *machine = ExMsvLocalMachineName();
        int domainOk = ExMsvEqualWideAsciiCI(domain, domainCch, kNtAuthority)
                    || (domainCch == 1 && domain[0] == '.')
                    || (machine != NULL && ExMsvEqualWideAsciiCI(domain, domainCch, machine));
        ExMsvLogWStr("dom", domain, domainCch);
        if (!domainOk) return 0;
    } else {
        ExMsvLogWStr("dom", (const WCHAR *)0, 0);
    }
    ExMsvLogWStr("usr", user, userCch);

    if (ExMsvEqualWideAsciiCI(user, userCch, kLocalService))   { *pLogonLow = EXS_LOCAL_SERVICE_SESSION; return 19; }
    if (ExMsvEqualWideAsciiCI(user, userCch, kNetworkService)) { *pLogonLow = EXS_NETWORK_SERVICE_SESSION; return 20; }
    return 0;
}

/*
 * ExMsvInitializePackage -- the augmented msv1_0.dll's LsaApInitializePackage
 * forwards here. Capture LSA's dispatch table (so the logon wrapper can mint
 * tokens through ExsBuildTokenInfo), then chain to the original MSV1_0
 * initializer so MSV1_0 initializes and returns its own package name exactly as
 * it normally would.
 */
NTSTATUS WINAPI ExMsvInitializePackage(ULONG AuthenticationPackageId,
                                       EXS_LSA_DISPATCH_TABLE *LsaDispatchTable,
                                       EXS_LSA_STRING *Database,
                                       EXS_LSA_STRING *Confidentiality,
                                       EXS_LSA_STRING **AuthenticationPackageName)
{
    PFN_MSV_INIT original;

    if (LsaDispatchTable != NULL &&
        LsaDispatchTable->AllocateLsaHeap != NULL &&
        LsaDispatchTable->FreeLsaHeap != NULL) {
        g_dispatch    = *LsaDispatchTable;     /* same state ExsBuildTokenInfo uses */
        g_packageId   = AuthenticationPackageId;
        g_initialized = 1;
    }
    ExMsvLogRaw("\r\nMSV-INIT ");
    ExMsvLogU("init", (ULONG)g_initialized);

    original = (PFN_MSV_INIT)ExMsvResolveOriginal(EX_MSV_ORIG_INIT_ORDINAL);
    ExMsvLogU("origInit", (ULONG)(ULONG_PTR)(original != 0));
    if (original != NULL)
        return original(AuthenticationPackageId, LsaDispatchTable, Database,
                        Confidentiality, AuthenticationPackageName);

    /* MSV1_0 must be present for the system to authenticate anyone; if its
       original entry cannot be reached, do not claim a package name we cannot
       own -- report initialization failure rather than mislead LSA. */
    if (AuthenticationPackageName != NULL) *AuthenticationPackageName = NULL;
    return EXS_STATUS_UNSUCCESSFUL;
}

/*
 * ExMsvAllocServiceProfile -- return a valid, empty MSV1_0_INTERACTIVE_PROFILE to
 * the logon caller in ITS OWN address space.
 *
 * After a successful service logon the Service Control Manager copies the
 * profile's path strings (ProfilePath, HomeDirectory, ...) straight out of the
 * buffer LsaLogonUser handed back. If that buffer is NULL the SCM dereferences a
 * null pointer and faults -- and because services.exe is a critical process the
 * machine bugchecks and reboots. A genuine MSV1_0 logon always returns this
 * profile; so must we. A built-in service account owns no roaming profile or
 * logon script, so every embedded string is left empty (Length 0, Buffer NULL)
 * and the SCM's copy reads a zero length and copies nothing.
 *
 * The buffer must live in the client, so it is reserved with AllocateClientBuffer
 * and filled with CopyToClientBuffer. On success *ClientProfile / *ProfileSize
 * receive the client pointer and length; on failure both are cleared and nothing
 * stays allocated.
 */
static NTSTATUS ExMsvAllocServiceProfile(PVOID ClientRequest,
                                         PVOID *ClientProfile, ULONG *ProfileSize)
{
    EXS_MSV1_0_INTERACTIVE_PROFILE profile;
    PVOID    clientBuffer = NULL;
    NTSTATUS status;

    *ClientProfile = NULL;
    *ProfileSize   = 0;

    if (g_dispatch.AllocateClientBuffer == NULL || g_dispatch.CopyToClientBuffer == NULL)
        return EXS_STATUS_UNSUCCESSFUL;      /* cannot place a buffer in the client */

    ExsZero(&profile, (ULONG)sizeof(profile));
    profile.MessageType = EXS_MSV1_0_INTERACTIVE_PROFILE_TYPE;   /* all strings empty */

    status = g_dispatch.AllocateClientBuffer(ClientRequest, (ULONG)sizeof(profile), &clientBuffer);
    if (!EXS_NT_SUCCESS(status)) return status;
    if (clientBuffer == NULL)    return EXS_STATUS_NO_MEMORY;

    status = g_dispatch.CopyToClientBuffer(ClientRequest, (ULONG)sizeof(profile), clientBuffer, &profile);
    if (!EXS_NT_SUCCESS(status)) {
        if (g_dispatch.FreeClientBuffer != NULL)
            g_dispatch.FreeClientBuffer(ClientRequest, clientBuffer);
        return status;
    }

    *ClientProfile = clientBuffer;
    *ProfileSize   = (ULONG)sizeof(profile);
    return EXS_STATUS_SUCCESS;
}

/*
 * ExMsvLogonUserEx2 -- the augmented msv1_0.dll's LsaApLogonUserEx2 forwards
 * here (16-parameter __stdcall, RE-confirmed by its RET 0x40 epilogue). For a
 * passwordless service logon of LocalService / NetworkService, mint the account
 * token (the same contents XP's LSA produces, via ExsBuildTokenInfo); for every
 * other logon, forward verbatim to the genuine MSV1_0 so normal authentication
 * is completely unaffected.
 */
NTSTATUS WINAPI ExMsvLogonUserEx2(PVOID ClientRequest, ULONG LogonType,
                                  PVOID ProtocolSubmitBuffer, PVOID ClientBufferBase,
                                  ULONG SubmitBufferSize, PVOID *ProfileBuffer,
                                  ULONG *ProfileBufferSize, EXS_LUID *LogonId,
                                  NTSTATUS *SubStatus, ULONG *TokenInformationType,
                                  PVOID *TokenInformation, EXS_UNICODE_STRING **AccountName,
                                  EXS_UNICODE_STRING **AuthenticatingAuthority,
                                  EXS_UNICODE_STRING **MachineName,
                                  PVOID PrimaryCredentials,
                                  PVOID *SupplementalCredentials)
{
    EXS_LSA_TOKEN_INFORMATION_V1 *v1;
    NTSTATUS status;
    ULONG userRid, logonLow = 0;
    PVOID clientProfile = NULL;
    ULONG profileSize = 0;

    ExMsvLogRaw("\r\nLOGON ");
    ExMsvLogU("t", LogonType);
    ExMsvLogU("sz", SubmitBufferSize);
    ExMsvLogU("ginit", (ULONG)g_initialized);

    userRid = g_initialized
            ? ExMsvClassifyServiceAccount(LogonType, (const unsigned char *)ProtocolSubmitBuffer,
                                          SubmitBufferSize, (const unsigned char *)ClientBufferBase,
                                          &logonLow)
            : 0;
    ExMsvLogU("rid", userRid);

    if (userRid == 0) {
        /* Not one of our service accounts: forward verbatim to the genuine
           MSV1_0, which handles every ordinary logon exactly as before. */
        PFN_MSV_LOGONEX2 original =
            (PFN_MSV_LOGONEX2)ExMsvResolveOriginal(EX_MSV_ORIG_LOGONEX2_ORDINAL);
        ExMsvLogRaw("FWD ");
        if (original != NULL)
            return original(ClientRequest, LogonType, ProtocolSubmitBuffer, ClientBufferBase,
                            SubmitBufferSize, ProfileBuffer, ProfileBufferSize, LogonId, SubStatus,
                            TokenInformationType, TokenInformation, AccountName,
                            AuthenticatingAuthority, MachineName, PrimaryCredentials,
                            SupplementalCredentials);
        if (SubStatus != NULL) *SubStatus = EXS_STATUS_UNSUCCESSFUL;
        return EXS_STATUS_UNSUCCESSFUL;      /* MSV1_0 unreachable: fail cleanly */
    }

    /* One of our service accounts. Normalize every OUT parameter we own, mint the
       token contents, and register the account's well-known logon session; LSA
       mints the actual token from what we return. */
    if (ProfileBuffer != NULL)           *ProfileBuffer = NULL;
    if (ProfileBufferSize != NULL)       *ProfileBufferSize = 0;
    if (SubStatus != NULL)               *SubStatus = EXS_STATUS_SUCCESS;
    if (TokenInformationType != NULL)    *TokenInformationType = EXS_LsaTokenInformationNull;
    if (TokenInformation != NULL)        *TokenInformation = NULL;
    if (AccountName != NULL)             *AccountName = NULL;
    if (AuthenticatingAuthority != NULL) *AuthenticatingAuthority = NULL;
    if (MachineName != NULL)             *MachineName = NULL;
    if (SupplementalCredentials != NULL) *SupplementalCredentials = NULL;
    (void)ClientRequest; (void)PrimaryCredentials;

    if (LogonId == NULL || TokenInformationType == NULL || TokenInformation == NULL)
        return EXS_STATUS_INVALID_PARAMETER;

    status = ExsBuildTokenInfo(userRid, logonLow, &v1);
    ExMsvLogU("build", (ULONG)status);
    if (!EXS_NT_SUCCESS(status)) {
        if (SubStatus != NULL) *SubStatus = status;
        return status;
    }

    /* Reserve and fill the client-side logon profile the SCM will read. Built
       before the logon session so a failure here unwinds with only the token to
       free. Mandatory: without it the SCM faults on a null profile pointer. */
    status = ExMsvAllocServiceProfile(ClientRequest, &clientProfile, &profileSize);
    ExMsvLogU("profile", (ULONG)status);
    if (!EXS_NT_SUCCESS(status)) {
        ExsFreeTokenInfo(v1);
        if (SubStatus != NULL) *SubStatus = status;
        return status;
    }

    LogonId->LowPart  = logonLow;
    LogonId->HighPart = 0;
    status = ExsEnterSession(userRid, LogonId, v1);
    ExMsvLogU("session", (ULONG)status);
    if (!EXS_NT_SUCCESS(status)) {
        if (g_dispatch.FreeClientBuffer != NULL)
            g_dispatch.FreeClientBuffer(ClientRequest, clientProfile);
        ExsFreeTokenInfo(v1);
        if (SubStatus != NULL) *SubStatus = status;
        return status;
    }

    /* Provide the informational OUT strings a genuine MSV1_0 logon returns:
       the account's name, the authenticating authority, and the workstation's
       name. LSA's post-logon processing (the token's source, the
       logon-session account record, and auditing) reads these, so returning
       them -- rather than leaving them NULL -- keeps that processing from
       dereferencing a null and faulting the whole logon. LSA takes ownership of
       each and frees it from the LSA heap. */
    ExsGiveNames(userRid, AccountName, AuthenticatingAuthority);
    {
        const WCHAR *machine = ExMsvLocalMachineName();
        if (MachineName != NULL && machine != NULL) *MachineName = ExsAllocLsaUStr(machine);
    }

    /* Hand back the client-side profile the SCM reads after the logon. */
    if (ProfileBuffer != NULL)     *ProfileBuffer = clientProfile;
    if (ProfileBufferSize != NULL) *ProfileBufferSize = profileSize;

    *TokenInformation     = v1;
    *TokenInformationType = EXS_LsaTokenInformationV1;
    ExMsvLogRaw("MINTED-OK ");
    return EXS_STATUS_SUCCESS;
}

/*===========================================================================
  DllEntry -- the module entry point. Only the locks of the accounts' sessions
  have to be made ready; everything else comes with LsaApInitializePackage.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reserved;
    if (reason == EXS_DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_sessions[0].Lock);
        InitializeCriticalSection(&g_sessions[1].Lock);
    }
    return TRUE;
}
