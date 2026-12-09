/*============================================================================
 * exadvapi_sid.c -- well-known SID construction for Windows 2000.
 *
 * Windows 2000's advapi32 exports CreateWellKnownSid / IsWellKnownSid, but it
 * only knows the WELL_KNOWN_SID_TYPE values that existed in Windows 2000. The
 * service-account SIDs Windows XP introduced --
 *     WinLocalServiceSid   (23) -> S-1-5-19  (NT AUTHORITY\LOCAL SERVICE)
 *     WinNetworkServiceSid (24) -> S-1-5-20  (NT AUTHORITY\NETWORK SERVICE)
 * -- are rejected by the Windows 2000 implementation (ERROR_INVALID_PARAMETER),
 * which is the first thing that blocks running services under those identities.
 *
 * This module implements the full Windows XP WELL_KNOWN_SID_TYPE set directly
 * from the published, fixed well-known-SID definitions -- no delegation to the
 * Windows 2000 original, so the XP-era additions work and the result is
 * byte-for-byte identical to what native XP produces (well-known SIDs are fixed
 * by specification, so a faithful table must match). The error and buffer-sizing
 * contract matches XP's advapi32 (reverse-engineered): cbSid is always set to
 * the required length; a short buffer fails with ERROR_INSUFFICIENT_BUFFER; an
 * unknown type or invalid domain SID fails with ERROR_INVALID_PARAMETER.
 *
 * The output is a pure function of the inputs, so it is identical on every CPU
 * and every language of Windows.
 *============================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  SID shape (as declared in winnt.h). A SID is a variable-length structure:
      BYTE  Revision                 (always 1)
      BYTE  SubAuthorityCount        (0..15)
      BYTE  IdentifierAuthority[6]   (big-endian; well-known ones use only [5])
      DWORD SubAuthority[SubAuthorityCount]
  so its length is 8 + 4 * SubAuthorityCount bytes.
---------------------------------------------------------------------------*/
typedef PVOID PSID;

#define EX_SID_REVISION            1
#define EX_SID_MAX_SUB_AUTHORITIES 15
#define EX_SID_HEADER_BYTES        8
#define EX_SID_LEN(subCount)       (EX_SID_HEADER_BYTES + (DWORD)(subCount) * 4u)

/* Identifier-authority values that appear in well-known SIDs (the 6th, least-
   significant byte; the upper five bytes are always zero for these). */
#define EX_AUTH_NULL     0   /* S-1-0 */
#define EX_AUTH_WORLD    1   /* S-1-1 */
#define EX_AUTH_LOCAL    2   /* S-1-2 */
#define EX_AUTH_CREATOR  3   /* S-1-3 */
#define EX_AUTH_NT       5   /* S-1-5 */

/* Win32 error codes (SDK values). */
#define EX_ERROR_INVALID_PARAMETER   87u
#define EX_ERROR_INSUFFICIENT_BUFFER 122u

__declspec(dllimport) VOID  WINAPI SetLastError(DWORD err);
/* Windows 2000 advapi32 SID helpers used for domain-relative builds / compares. */
__declspec(dllimport) BOOL  WINAPI IsValidSid(PSID pSid);
__declspec(dllimport) DWORD WINAPI GetLengthSid(PSID pSid);
__declspec(dllimport) BOOL  WINAPI CopySid(DWORD cbDest, PSID dest, PSID src);
__declspec(dllimport) BOOL  WINAPI EqualSid(PSID a, PSID b);
__declspec(dllimport) UCHAR * WINAPI GetSidSubAuthorityCount(PSID pSid);
__declspec(dllimport) PDWORD  WINAPI GetSidSubAuthority(PSID pSid, DWORD index);

/*---------------------------------------------------------------------------
  The well-known SID table. 'domainRelative' entries are formed by appending a
  single RID (held in subs[0]) to the caller's DomainSid; all others are the
  fixed SID given by (authority, subs[0..subCount-1]).
---------------------------------------------------------------------------*/
typedef struct {
    int   type;             /* WELL_KNOWN_SID_TYPE value         */
    BYTE  authority;        /* identifier-authority low byte      */
    BYTE  subCount;         /* fixed sub-authorities, or 1 (RID)  */
    BYTE  domainRelative;   /* 1 => append subs[0] as a RID       */
    ULONG subs[3];
} EX_WELLKNOWN_SID;

/* WELL_KNOWN_SID_TYPE values (winnt.h, Windows XP / Server 2003 range). */
enum {
    ExWinNullSid = 0,  ExWinWorldSid, ExWinLocalSid, ExWinCreatorOwnerSid,
    ExWinCreatorGroupSid, ExWinCreatorOwnerServerSid, ExWinCreatorGroupServerSid,
    ExWinNtAuthoritySid, ExWinDialupSid, ExWinNetworkSid, ExWinBatchSid,
    ExWinInteractiveSid, ExWinServiceSid, ExWinAnonymousSid, ExWinProxySid,
    ExWinEnterpriseControllersSid, ExWinSelfSid, ExWinAuthenticatedUserSid,
    ExWinRestrictedCodeSid, ExWinTerminalServerSid, ExWinRemoteLogonIdSid,
    ExWinLogonIdsSid, ExWinLocalSystemSid, ExWinLocalServiceSid,
    ExWinNetworkServiceSid, ExWinBuiltinDomainSid, ExWinBuiltinAdministratorsSid,
    ExWinBuiltinUsersSid, ExWinBuiltinGuestsSid, ExWinBuiltinPowerUsersSid,
    ExWinBuiltinAccountOperatorsSid, ExWinBuiltinSystemOperatorsSid,
    ExWinBuiltinPrintOperatorsSid, ExWinBuiltinBackupOperatorsSid,
    ExWinBuiltinReplicatorSid, ExWinBuiltinPreWindows2000CompatibleAccessSid,
    ExWinBuiltinRemoteDesktopUsersSid, ExWinBuiltinNetworkConfigurationOperatorsSid,
    ExWinAccountAdministratorSid, ExWinAccountGuestSid, ExWinAccountKrbtgtSid,
    ExWinAccountDomainAdminsSid, ExWinAccountDomainUsersSid,
    ExWinAccountDomainGuestsSid, ExWinAccountComputersSid,
    ExWinAccountControllersSid, ExWinAccountCertAdminsSid,
    ExWinAccountSchemaAdminsSid, ExWinAccountEnterpriseAdminsSid,
    ExWinAccountPolicyAdminsSid, ExWinAccountRasAndIasServersSid,
    ExWinNTLMAuthenticationSid, ExWinDigestAuthenticationSid,
    ExWinSChannelAuthenticationSid, ExWinThisOrganizationSid,
    ExWinOtherOrganizationSid
};

static const EX_WELLKNOWN_SID g_wellKnownSids[] = {
    /* type                                        auth          sub dr  subs          */
    { ExWinNullSid,                                EX_AUTH_NULL,    1, 0, { 0 } },           /* S-1-0-0  */
    { ExWinWorldSid,                               EX_AUTH_WORLD,   1, 0, { 0 } },           /* S-1-1-0  */
    { ExWinLocalSid,                               EX_AUTH_LOCAL,   1, 0, { 0 } },           /* S-1-2-0  */
    { ExWinCreatorOwnerSid,                        EX_AUTH_CREATOR, 1, 0, { 0 } },           /* S-1-3-0  */
    { ExWinCreatorGroupSid,                        EX_AUTH_CREATOR, 1, 0, { 1 } },           /* S-1-3-1  */
    { ExWinCreatorOwnerServerSid,                  EX_AUTH_CREATOR, 1, 0, { 2 } },           /* S-1-3-2  */
    { ExWinCreatorGroupServerSid,                  EX_AUTH_CREATOR, 1, 0, { 3 } },           /* S-1-3-3  */
    { ExWinNtAuthoritySid,                         EX_AUTH_NT,      0, 0, { 0 } },           /* S-1-5    */
    { ExWinDialupSid,                              EX_AUTH_NT,      1, 0, { 1 } },           /* S-1-5-1  */
    { ExWinNetworkSid,                             EX_AUTH_NT,      1, 0, { 2 } },           /* S-1-5-2  */
    { ExWinBatchSid,                               EX_AUTH_NT,      1, 0, { 3 } },           /* S-1-5-3  */
    { ExWinInteractiveSid,                         EX_AUTH_NT,      1, 0, { 4 } },           /* S-1-5-4  */
    { ExWinServiceSid,                             EX_AUTH_NT,      1, 0, { 6 } },           /* S-1-5-6  */
    { ExWinAnonymousSid,                           EX_AUTH_NT,      1, 0, { 7 } },           /* S-1-5-7  */
    { ExWinProxySid,                               EX_AUTH_NT,      1, 0, { 8 } },           /* S-1-5-8  */
    { ExWinEnterpriseControllersSid,               EX_AUTH_NT,      1, 0, { 9 } },           /* S-1-5-9  */
    { ExWinSelfSid,                                EX_AUTH_NT,      1, 0, { 10 } },          /* S-1-5-10 */
    { ExWinAuthenticatedUserSid,                   EX_AUTH_NT,      1, 0, { 11 } },          /* S-1-5-11 */
    { ExWinRestrictedCodeSid,                      EX_AUTH_NT,      1, 0, { 12 } },          /* S-1-5-12 */
    { ExWinTerminalServerSid,                      EX_AUTH_NT,      1, 0, { 13 } },          /* S-1-5-13 */
    { ExWinRemoteLogonIdSid,                       EX_AUTH_NT,      1, 0, { 14 } },          /* S-1-5-14 */
    { ExWinLocalSystemSid,                         EX_AUTH_NT,      1, 0, { 18 } },          /* S-1-5-18 */
    { ExWinLocalServiceSid,                        EX_AUTH_NT,      1, 0, { 19 } },          /* S-1-5-19 */
    { ExWinNetworkServiceSid,                      EX_AUTH_NT,      1, 0, { 20 } },          /* S-1-5-20 */
    { ExWinBuiltinDomainSid,                       EX_AUTH_NT,      1, 0, { 32 } },          /* S-1-5-32 */
    { ExWinBuiltinAdministratorsSid,               EX_AUTH_NT,      2, 0, { 32, 544 } },     /* S-1-5-32-544 */
    { ExWinBuiltinUsersSid,                        EX_AUTH_NT,      2, 0, { 32, 545 } },
    { ExWinBuiltinGuestsSid,                       EX_AUTH_NT,      2, 0, { 32, 546 } },
    { ExWinBuiltinPowerUsersSid,                   EX_AUTH_NT,      2, 0, { 32, 547 } },
    { ExWinBuiltinAccountOperatorsSid,             EX_AUTH_NT,      2, 0, { 32, 548 } },
    { ExWinBuiltinSystemOperatorsSid,              EX_AUTH_NT,      2, 0, { 32, 549 } },
    { ExWinBuiltinPrintOperatorsSid,               EX_AUTH_NT,      2, 0, { 32, 550 } },
    { ExWinBuiltinBackupOperatorsSid,              EX_AUTH_NT,      2, 0, { 32, 551 } },
    { ExWinBuiltinReplicatorSid,                   EX_AUTH_NT,      2, 0, { 32, 552 } },
    { ExWinBuiltinPreWindows2000CompatibleAccessSid, EX_AUTH_NT,    2, 0, { 32, 554 } },
    { ExWinBuiltinRemoteDesktopUsersSid,           EX_AUTH_NT,      2, 0, { 32, 555 } },
    { ExWinBuiltinNetworkConfigurationOperatorsSid, EX_AUTH_NT,     2, 0, { 32, 556 } },
    { ExWinAccountAdministratorSid,                EX_AUTH_NT,      1, 1, { 500 } },         /* <domain>-500 */
    { ExWinAccountGuestSid,                        EX_AUTH_NT,      1, 1, { 501 } },
    { ExWinAccountKrbtgtSid,                       EX_AUTH_NT,      1, 1, { 502 } },
    { ExWinAccountDomainAdminsSid,                 EX_AUTH_NT,      1, 1, { 512 } },
    { ExWinAccountDomainUsersSid,                  EX_AUTH_NT,      1, 1, { 513 } },
    { ExWinAccountDomainGuestsSid,                 EX_AUTH_NT,      1, 1, { 514 } },
    { ExWinAccountComputersSid,                    EX_AUTH_NT,      1, 1, { 515 } },
    { ExWinAccountControllersSid,                  EX_AUTH_NT,      1, 1, { 516 } },
    { ExWinAccountCertAdminsSid,                   EX_AUTH_NT,      1, 1, { 517 } },
    { ExWinAccountSchemaAdminsSid,                 EX_AUTH_NT,      1, 1, { 518 } },
    { ExWinAccountEnterpriseAdminsSid,             EX_AUTH_NT,      1, 1, { 519 } },
    { ExWinAccountPolicyAdminsSid,                 EX_AUTH_NT,      1, 1, { 520 } },
    { ExWinAccountRasAndIasServersSid,             EX_AUTH_NT,      1, 1, { 553 } },
    { ExWinNTLMAuthenticationSid,                  EX_AUTH_NT,      2, 0, { 64, 10 } },      /* S-1-5-64-10 */
    { ExWinDigestAuthenticationSid,                EX_AUTH_NT,      2, 0, { 64, 21 } },      /* S-1-5-64-21 */
    { ExWinSChannelAuthenticationSid,              EX_AUTH_NT,      2, 0, { 64, 14 } },      /* S-1-5-64-14 */
    { ExWinThisOrganizationSid,                    EX_AUTH_NT,      1, 0, { 15 } },          /* S-1-5-15 */
    { ExWinOtherOrganizationSid,                   EX_AUTH_NT,      1, 0, { 1000 } },        /* S-1-5-1000 */
};

static const EX_WELLKNOWN_SID *ExFindWellKnownSid(int type)
{
    ULONG i;
    for (i = 0; i < sizeof(g_wellKnownSids) / sizeof(g_wellKnownSids[0]); i++)
        if (g_wellKnownSids[i].type == type)
            return &g_wellKnownSids[i];
    return NULL;
}

/* Lay down a fixed SID (revision, count, authority, sub-authorities). */
static void ExWriteFixedSid(unsigned char *sid, BYTE authority,
                            BYTE subCount, const ULONG *subs)
{
    ULONG i;
    sid[0] = EX_SID_REVISION;
    sid[1] = subCount;
    sid[2] = 0; sid[3] = 0; sid[4] = 0; sid[5] = 0; sid[6] = 0;
    sid[7] = authority;                         /* IdentifierAuthority[5] */
    for (i = 0; i < subCount; i++)
        *(ULONG *)(sid + EX_SID_HEADER_BYTES + i * 4) = subs[i];
}

/*===========================================================================
  CreateWellKnownSid -- build the SID for a WELL_KNOWN_SID_TYPE.

    type      the well-known SID to build
    DomainSid the account domain (required only for domain-relative types)
    pSid      receives the SID
    cbSid     in: size of pSid; out: the required size (always written)
===========================================================================*/
BOOL WINAPI ExAdvapiCreateWellKnownSid(int type, PSID DomainSid, PSID pSid, DWORD *cbSid)
{
    const EX_WELLKNOWN_SID *e;
    DWORD required, provided;

    if (DomainSid != NULL && !IsValidSid(DomainSid)) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (cbSid == NULL)                               { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }

    e = ExFindWellKnownSid(type);
    if (e == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }

    if (e->domainRelative) {
        DWORD domSubCount;
        if (DomainSid == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
        domSubCount = *GetSidSubAuthorityCount(DomainSid);
        if (domSubCount >= EX_SID_MAX_SUB_AUTHORITIES) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
        required = GetLengthSid(DomainSid) + 4u;    /* one extra RID */

        provided = *cbSid;
        *cbSid = required;
        if (pSid == NULL || provided < required) { SetLastError(EX_ERROR_INSUFFICIENT_BUFFER); return FALSE; }

        /* Copy the domain SID, then append the account RID. */
        if (!CopySid(required, pSid, DomainSid)) return FALSE;
        (*GetSidSubAuthorityCount(pSid))++;
        *GetSidSubAuthority(pSid, domSubCount) = e->subs[0];
        return TRUE;
    }

    required = EX_SID_LEN(e->subCount);
    provided = *cbSid;
    *cbSid = required;
    if (pSid == NULL || provided < required) { SetLastError(EX_ERROR_INSUFFICIENT_BUFFER); return FALSE; }

    ExWriteFixedSid((unsigned char *)pSid, e->authority, e->subCount, e->subs);
    return TRUE;
}

/*===========================================================================
  IsWellKnownSid -- does pSid equal the well-known SID of the given type?

  Fixed types are decided by building the canonical SID and comparing. Domain-
  relative account types (which carry no domain here) are matched the way XP
  does: an NT-authority SID whose terminal RID equals the type's RID.
===========================================================================*/
BOOL WINAPI ExAdvapiIsWellKnownSid(PSID pSid, int type)
{
    const EX_WELLKNOWN_SID *e;

    if (pSid == NULL || !IsValidSid(pSid)) return FALSE;
    e = ExFindWellKnownSid(type);
    if (e == NULL) return FALSE;

    if (e->domainRelative) {
        /* Match the terminal RID under the NT authority, domain aside. */
        unsigned char *sid = (unsigned char *)pSid;
        DWORD subCount = *GetSidSubAuthorityCount(pSid);
        if (sid[7] != EX_AUTH_NT || subCount < 1) return FALSE;
        return (*GetSidSubAuthority(pSid, subCount - 1) == e->subs[0]) ? TRUE : FALSE;
    }

    {
        unsigned char built[EX_SID_HEADER_BYTES + 3 * 4];
        ExWriteFixedSid(built, e->authority, e->subCount, e->subs);
        return EqualSid(pSid, (PSID)built) ? TRUE : FALSE;
    }
}

/*===========================================================================
  Account name <-> SID resolution for the XP service accounts.

  Windows 2000's LSA does not know S-1-5-19 / S-1-5-20, so its LookupAccountSid
  / LookupAccountName return "no mapping" for them. These wrappers answer the
  two well-known service accounts directly -- with the same names, domain and
  SID_NAME_USE that native XP returns -- and forward every other account to the
  real advapi32, so ordinary lookups are unaffected.
===========================================================================*/
#define EX_SidTypeWellKnownGroup   5          /* SID_NAME_USE value              */
#define EX_ERROR_NONE_MAPPED       1332u      /* ERROR_NONE_MAPPED               */

/* Native advapi32 forms, used for every account other than the two service SIDs. */
__declspec(dllimport) BOOL WINAPI LookupAccountSidW(const WCHAR *sys, PSID sid, WCHAR *name,
                                                    DWORD *cchName, WCHAR *dom, DWORD *cchDom, DWORD *use);
__declspec(dllimport) BOOL WINAPI LookupAccountSidA(const char *sys, PSID sid, char *name,
                                                    DWORD *cchName, char *dom, DWORD *cchDom, DWORD *use);
__declspec(dllimport) BOOL WINAPI LookupAccountNameW(const WCHAR *sys, const WCHAR *name, PSID sid,
                                                     DWORD *cbSid, WCHAR *dom, DWORD *cchDom, DWORD *use);
__declspec(dllimport) BOOL WINAPI LookupAccountNameA(const char *sys, const char *name, PSID sid,
                                                     DWORD *cbSid, char *dom, DWORD *cchDom, DWORD *use);

static const WCHAR kLocalServiceW[]   = { 'L','O','C','A','L',' ','S','E','R','V','I','C','E', 0 };
static const WCHAR kNetworkServiceW[] = { 'N','E','T','W','O','R','K',' ','S','E','R','V','I','C','E', 0 };
static const WCHAR kNtAuthorityW[]    = { 'N','T',' ','A','U','T','H','O','R','I','T','Y', 0 };
static const char  kLocalServiceA[]   = "LOCAL SERVICE";
static const char  kNetworkServiceA[] = "NETWORK SERVICE";
static const char  kNtAuthorityA[]    = "NT AUTHORITY";

/* Which service account is this SID -- 19, 20, or 0 for "not one of them". */
static int ExServiceSidKind(PSID sid)
{
    unsigned char s19[12], s20[12];
    ULONG only19[1], only20[1];
    only19[0] = 19; only20[0] = 20;
    if (sid == NULL) return 0;
    ExWriteFixedSid(s19, EX_AUTH_NT, 1, only19);
    ExWriteFixedSid(s20, EX_AUTH_NT, 1, only20);
    if (EqualSid(sid, (PSID)s19)) return 19;
    if (EqualSid(sid, (PSID)s20)) return 20;
    return 0;
}

static ULONG ExAsciiLen(const char *s) { ULONG n = 0; while (s[n]) n++; return n; }

/* Case-insensitive compare of a candidate account name against a bare name
   ("LOCAL SERVICE") or its "NT AUTHORITY\<name>" qualified form (ASCII). */
static int ExAccountNameMatchesA(const char *cand, const char *bare)
{
    const char *p = cand;
    ULONG i;
    /* Skip an optional "NT AUTHORITY\" prefix. */
    for (i = 0; kNtAuthorityA[i]; i++) {
        char a = p[i], b = kNtAuthorityA[i];
        if (a >= 'a' && a <= 'z') a = (char)(a - 32);
        if (a != b) { i = 0; break; }
    }
    if (i != 0 && p[i] == '\\') p += i + 1;
    for (i = 0; bare[i]; i++) {
        char a = p[i], b = bare[i];
        if (a >= 'a' && a <= 'z') a = (char)(a - 32);
        if (a != b) return 0;
    }
    return p[i] == '\0';
}

/*
 * The "NT AUTHORITY" domain name as the running system spells it. Derived once
 * from a SID Windows 2000 already resolves -- S-1-5-18 (SYSTEM) lives in the
 * same authority -- so the domain comes back in the OS's own language (e.g.
 * "NT-AUTORITÄT" on German), making the result correct on every W2K language.
 * Falls back to the English literal if the lookup fails.
 *
 * (The account display names "LOCAL SERVICE" / "NETWORK SERVICE" are localized
 * resources that live only in XP's lsasrv.dll, which W2K lacks; with no
 * on-system source for the translated forms they are returned in English. The
 * table is structured so per-language strings can be dropped in later.)
 */
/* Non-static: also used by the LogonUser foundation in exadvapi_logon.c to
   recognize the service accounts when named with the localized authority. */
const WCHAR *ExNtAuthorityDomainW(void)
{
    static WCHAR cached[64];
    static int   resolved = 0;
    if (!resolved) {
        unsigned char systemSid[12];
        ULONG rid[1];
        WCHAR  nameTmp[64];
        DWORD  cchName = 64, cchDom = 64, use = 0;
        rid[0] = 18;
        ExWriteFixedSid(systemSid, EX_AUTH_NT, 1, rid);          /* S-1-5-18 */
        if (!LookupAccountSidW(NULL, (PSID)systemSid, nameTmp, &cchName,
                               cached, &cchDom, &use) || cached[0] == 0) {
            ULONG i;
            for (i = 0; i <= 12; i++) cached[i] = kNtAuthorityW[i];  /* fallback */
        }
        resolved = 1;
    }
    return cached;
}

/* Fill name/domain output buffers for a resolved service account (wide). */
static BOOL ExReturnServiceName(const WCHAR *name, WCHAR *outName, DWORD *cchName,
                                WCHAR *outDom, DWORD *cchDom, DWORD *use)
{
    const WCHAR *domain = ExNtAuthorityDomainW();
    ULONG nameLen = 0, domLen = 0, i;
    while (name[nameLen]) nameLen++;
    while (domain[domLen]) domLen++;

    if (cchName == NULL || cchDom == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (*cchName <= nameLen || *cchDom <= domLen) {
        *cchName = nameLen + 1;
        *cchDom  = domLen + 1;
        SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (i = 0; i <= nameLen; i++) outName[i] = name[i];
    for (i = 0; i <= domLen; i++)  outDom[i]  = domain[i];
    *cchName = nameLen;
    *cchDom  = domLen;
    if (use) *use = EX_SidTypeWellKnownGroup;
    return TRUE;
}

BOOL WINAPI ExAdvapiLookupAccountSidW(const WCHAR *sys, PSID sid, WCHAR *name, DWORD *cchName,
                                      WCHAR *dom, DWORD *cchDom, DWORD *use)
{
    int kind = ExServiceSidKind(sid);
    if (kind == 0)
        return LookupAccountSidW(sys, sid, name, cchName, dom, cchDom, use);
    return ExReturnServiceName(kind == 19 ? kLocalServiceW : kNetworkServiceW,
                               name, cchName, dom, cchDom, use);
}

BOOL WINAPI ExAdvapiLookupAccountSidA(const char *sys, PSID sid, char *name, DWORD *cchName,
                                      char *dom, DWORD *cchDom, DWORD *use)
{
    int kind = ExServiceSidKind(sid);
    const char *nm;
    ULONG nameLen, domLen, i;

    if (kind == 0)
        return LookupAccountSidA(sys, sid, name, cchName, dom, cchDom, use);

    nm = (kind == 19) ? kLocalServiceA : kNetworkServiceA;
    nameLen = ExAsciiLen(nm);
    domLen  = ExAsciiLen(kNtAuthorityA);
    if (cchName == NULL || cchDom == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (*cchName <= nameLen || *cchDom <= domLen) {
        *cchName = nameLen + 1;
        *cchDom  = domLen + 1;
        SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (i = 0; i <= nameLen; i++) name[i] = nm[i];
    for (i = 0; i <= domLen; i++)  dom[i]  = kNtAuthorityA[i];
    *cchName = nameLen;
    *cchDom  = domLen;
    if (use) *use = EX_SidTypeWellKnownGroup;
    return TRUE;
}

/* Build the SID for a resolved service account into the caller's buffer. */
static BOOL ExReturnServiceSidA(int kind, PSID sid, DWORD *cbSid, char *dom, DWORD *cchDom, DWORD *use)
{
    ULONG domLen = ExAsciiLen(kNtAuthorityA), i;
    unsigned char built[12];
    ULONG rid[1];
    rid[0] = (kind == 19) ? 19 : 20;
    ExWriteFixedSid(built, EX_AUTH_NT, 1, rid);

    if (cbSid == NULL || cchDom == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (*cbSid < 12 || *cchDom <= domLen) {
        *cbSid  = 12;
        *cchDom = domLen + 1;
        SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (i = 0; i < 12; i++) ((unsigned char *)sid)[i] = built[i];
    for (i = 0; i <= domLen; i++) dom[i] = kNtAuthorityA[i];
    *cbSid  = 12;
    *cchDom = domLen;
    if (use) *use = EX_SidTypeWellKnownGroup;
    return TRUE;
}

BOOL WINAPI ExAdvapiLookupAccountNameA(const char *sys, const char *name, PSID sid, DWORD *cbSid,
                                       char *dom, DWORD *cchDom, DWORD *use)
{
    if (name != NULL) {
        if (ExAccountNameMatchesA(name, kLocalServiceA))   return ExReturnServiceSidA(19, sid, cbSid, dom, cchDom, use);
        if (ExAccountNameMatchesA(name, kNetworkServiceA)) return ExReturnServiceSidA(20, sid, cbSid, dom, cchDom, use);
    }
    return LookupAccountNameA(sys, name, sid, cbSid, dom, cchDom, use);
}

BOOL WINAPI ExAdvapiLookupAccountNameW(const WCHAR *sys, const WCHAR *name, PSID sid, DWORD *cbSid,
                                       WCHAR *dom, DWORD *cchDom, DWORD *use)
{
    /* Narrow the (short, ASCII) account name and reuse the ANSI matcher. */
    char narrow[128];
    ULONG i = 0;
    if (name != NULL) {
        while (name[i] && i + 1 < sizeof(narrow)) { narrow[i] = (char)name[i]; i++; }
        narrow[i] = 0;
        if (ExAccountNameMatchesA(narrow, kLocalServiceA) ||
            ExAccountNameMatchesA(narrow, kNetworkServiceA)) {
            int kind = ExAccountNameMatchesA(narrow, kLocalServiceA) ? 19 : 20;
            ULONG domLen = 0, j;
            unsigned char built[12];
            ULONG rid[1];
            while (kNtAuthorityW[domLen]) domLen++;
            rid[0] = (kind == 19) ? 19 : 20;
            ExWriteFixedSid(built, EX_AUTH_NT, 1, rid);
            if (cbSid == NULL || cchDom == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
            if (*cbSid < 12 || *cchDom <= domLen) {
                *cbSid = 12; *cchDom = domLen + 1;
                SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
                return FALSE;
            }
            for (j = 0; j < 12; j++) ((unsigned char *)sid)[j] = built[j];
            for (j = 0; j <= domLen; j++) dom[j] = kNtAuthorityW[j];
            *cbSid = 12; *cchDom = domLen;
            if (use) *use = EX_SidTypeWellKnownGroup;
            return TRUE;
        }
    }
    return LookupAccountNameW(sys, name, sid, cbSid, dom, cchDom, use);
}

/*===========================================================================
  LSA policy name/SID resolution for the XP service accounts.

  The functions above (LookupAccountName/Sid) are the high-level Win32 account
  resolvers. The Windows 2000 Service Control Manager (services.exe), however,
  resolves a service's start-name account with the *lower-level* LSA policy call
  LsaLookupNames -- reverse-engineered: ScLookupServiceAccount calls
  advapi32!LsaLookupNames, and a "no mapping" result makes CreateService fail
  with ERROR_INVALID_SERVICE_ACCOUNT (0x421), which an MSI reports as error 1923.
  Because Windows 2000's LSA does not know S-1-5-19 / S-1-5-20, installing any
  service that runs as LocalService / NetworkService (e.g. Office's osppsvc)
  fails there.

  These wrappers answer the two service accounts at exactly that LSA layer -- so
  the stock, unmodified services.exe recognizes the real accounts -- and forward
  every other name/SID to the genuine advapi32 implementation. They are surfaced
  by redirecting advapi32's LsaLookupNames / LsaLookupSids exports to this module
  (the "ExReal_*" aliases below reach the untouched originals, so the forward
  does not recurse). Everything is keyed on the fixed SIDs and the invariant
  "NT AUTHORITY" authority, so the behaviour is identical on all 25 Windows 2000
  languages.

  The result buffers follow the LSA contract exactly: LsaLookupNames /
  LsaLookupSids return a LSA_REFERENCED_DOMAIN_LIST and a translated array that
  the caller releases with LsaFreeMemory. On Windows 2000 LsaFreeMemory is a
  thin wrapper over LocalFree (reverse-engineered), so each returned block is a
  single LocalAlloc allocation with its internal pointers aimed inside itself --
  one LocalFree releases the whole block, exactly as the genuine LSA returns it.
===========================================================================*/

/* --- LSA policy lookup structures (ntsecapi.h layout) ------------------- */
typedef struct _EX_LSA_UNICODE_STRING {
    USHORT Length;          /* bytes, excluding any terminator          */
    USHORT MaximumLength;   /* bytes of the Buffer allocation            */
    WCHAR *Buffer;
} EX_LSA_UNICODE_STRING;

typedef struct _EX_LSA_TRUST_INFORMATION {
    EX_LSA_UNICODE_STRING Name;   /* domain name ("NT AUTHORITY")        */
    PSID                  Sid;    /* domain SID (S-1-5 for NT AUTHORITY) */
} EX_LSA_TRUST_INFORMATION;

typedef struct _EX_LSA_REFERENCED_DOMAIN_LIST {
    ULONG                     Entries;
    EX_LSA_TRUST_INFORMATION *Domains;
} EX_LSA_REFERENCED_DOMAIN_LIST;

/* SID_NAME_USE translation result for a name->SID lookup. */
typedef struct _EX_LSA_TRANSLATED_SID {
    DWORD Use;              /* SID_NAME_USE (SidTypeWellKnownGroup == 5)  */
    ULONG RelativeId;       /* RID relative to Domains[DomainIndex].Sid   */
    LONG  DomainIndex;      /* index into the referenced-domain list      */
} EX_LSA_TRANSLATED_SID;

/* SID_NAME_USE translation result for a SID->name lookup. */
typedef struct _EX_LSA_TRANSLATED_NAME {
    DWORD                 Use;
    EX_LSA_UNICODE_STRING Name;    /* the account name ("NETWORK SERVICE")*/
    LONG                  DomainIndex;
} EX_LSA_TRANSLATED_NAME;

typedef PVOID EX_LSA_HANDLE;

/* NTSTATUS results these functions return (ntstatus.h). */
#define EX_STATUS_SUCCESS          ((NTSTATUS)0x00000000L)
#define EX_STATUS_SOME_NOT_MAPPED  ((NTSTATUS)0x00000107L)   /* warning (>= 0) */
#define EX_STATUS_NONE_MAPPED      ((NTSTATUS)0xC0000073L)    /* error   (< 0)  */

/* SID_NAME_USE values used here. */
#define EX_SidTypeUnknown          8

/* --- primitives (all present on Windows 2000) -------------------------- */
__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE mod, const char *name);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID mem);
__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(PVOID buffer);
#define EX_LPTR 0x0040   /* LMEM_FIXED | LMEM_ZEROINIT */

typedef NTSTATUS (WINAPI *PFN_LsaLookupNames)(EX_LSA_HANDLE, ULONG, EX_LSA_UNICODE_STRING *,
                                              EX_LSA_REFERENCED_DOMAIN_LIST **, EX_LSA_TRANSLATED_SID **);
typedef NTSTATUS (WINAPI *PFN_LsaLookupSids)(EX_LSA_HANDLE, ULONG, PSID *,
                                             EX_LSA_REFERENCED_DOMAIN_LIST **, EX_LSA_TRANSLATED_NAME **);

/*
 * Fixed ordinal under which the augmented advapi32 republishes the UNTOUCHED
 * original LsaLookupNames (see tools/augment_advapi32.py). The alias is ordinal-
 * only -- it adds no export-name-table entry -- precisely so that augmenting
 * advapi32 does not shift the name-table index of any existing export and thus
 * does not invalidate the compiled-in import hints that the Windows 2000 loader
 * trusts when it snaps services.exe's advapi32 imports. The value must match
 * REAL_LSALOOKUPNAMES_ORDINAL in tools/augment_advapi32.py and is identical on
 * every W2K language and service pack.
 */
#define EX_ADVAPI_REAL_LSALOOKUPNAMES_ORDINAL  1000

/*
 * Resolve the genuine advapi32 LsaLookupNames. The augmented advapi32 keeps the
 * untouched original reachable at the ordinal above, so forwarding a non-service
 * lookup back to Windows 2000's own LSA never recurses into this module. If the
 * ordinal alias is absent (this module loaded over an un-augmented advapi32), the
 * plain name is used -- correct, because without the export redirect this wrapper
 * is not in the call path and so cannot recurse.
 */
static PFN_LsaLookupNames ExRealLsaLookupNames(void)
{
    static PFN_LsaLookupNames cached = NULL;
    if (cached == NULL) {
        HANDLE adv = GetModuleHandleW(L"advapi32.dll");
        if (adv != NULL) {
            /* Resolve by ordinal: GetProcAddress takes the ordinal in the low
               WORD of the name pointer (MAKEINTRESOURCE) for a by-ordinal lookup. */
            FARPROC fn = GetProcAddress(adv, (const char *)(ULONG_PTR)EX_ADVAPI_REAL_LSALOOKUPNAMES_ORDINAL);
            if (fn == NULL) fn = GetProcAddress(adv, "LsaLookupNames");   /* un-augmented fallback */
            cached = (PFN_LsaLookupNames)fn;
        }
    }
    return cached;
}

/*
 * Classify one LSA name string as LocalService (RID 19), NetworkService (RID 20)
 * or neither (0).
 *
 * The recognition is delegated to ExAdvapiIsServiceAccountNameW (exadvapi_logon.c,
 * same module), the project's single, locale-aware account recognizer. It is the
 * right matcher here because the Service Control Manager passes the account by its
 * ObjectName *moniker* -- "NT AUTHORITY\NetworkService", with no space and mixed
 * case -- whereas the plain display form is "NETWORK SERVICE"; that recognizer
 * accepts the moniker, the display form, the "NT AUTHORITY\" prefix (invariant or
 * the running system's localized authority) and an optional surrounding quote,
 * so this wrapper matches exactly what services.exe asks to resolve, on every
 * Windows 2000 language. Its return values are EX_SERVICE_ACCOUNT_LOCAL (1) and
 * EX_SERVICE_ACCOUNT_NETWORK (2); we map them to the SID relative ids 19 / 20.
 *
 * The LSA_UNICODE_STRING is counted (not necessarily NUL-terminated), so it is
 * copied into a bounded, terminated wide buffer first; a name too long to be one
 * of the (short) service monikers cannot be one of them.
 */
int WINAPI ExAdvapiIsServiceAccountNameW(const WCHAR *user, const WCHAR *domain);
#define EX_LSA_ACCOUNT_LOCAL    1    /* == EX_SERVICE_ACCOUNT_LOCAL   */
#define EX_LSA_ACCOUNT_NETWORK  2    /* == EX_SERVICE_ACCOUNT_NETWORK */

static int ExLsaNameKind(const EX_LSA_UNICODE_STRING *s)
{
    WCHAR buf[160];
    ULONG chars = (s->Buffer && s->Length) ? (ULONG)(s->Length / sizeof(WCHAR)) : 0;
    ULONG i;
    int which;
    if (chars == 0 || chars >= (ULONG)(sizeof(buf) / sizeof(buf[0]))) return 0;
    for (i = 0; i < chars; i++) buf[i] = s->Buffer[i];
    buf[chars] = 0;
    which = ExAdvapiIsServiceAccountNameW(buf, NULL);
    return (which == EX_LSA_ACCOUNT_LOCAL)   ? 19
         : (which == EX_LSA_ACCOUNT_NETWORK) ? 20 : 0;
}

/* Length in bytes of a fixed well-known SID (header + subCount*4). */
static ULONG ExFixedSidLen(BYTE subCount) { return EX_SID_HEADER_BYTES + (ULONG)subCount * 4u; }

/*
 * Build a one-allocation LSA_REFERENCED_DOMAIN_LIST holding exactly one domain,
 * "NT AUTHORITY" (S-1-5), which is the referenced domain for both service
 * accounts. Layout inside the single LocalAlloc block:
 *     [LSA_REFERENCED_DOMAIN_LIST][LSA_TRUST_INFORMATION][domain SID][name WCHARs]
 * with Domains, the trust entry's Sid and Name.Buffer all pointing inside it, so
 * one LsaFreeMemory (LocalFree) releases the whole block -- the genuine LSA
 * return shape. Returns NULL on allocation failure.
 */
static EX_LSA_REFERENCED_DOMAIN_LIST *ExBuildNtAuthorityDomainList(void)
{
    const WCHAR *domName = ExNtAuthorityDomainW();
    ULONG nameChars = 0;
    ULONG sidLen = ExFixedSidLen(0);               /* S-1-5: no sub-authorities */
    ULONG hdr, trust, nameBytes, off, i;
    unsigned char *blk;
    EX_LSA_REFERENCED_DOMAIN_LIST *list;

    while (domName[nameChars]) nameChars++;
    nameBytes = (nameChars + 1) * sizeof(WCHAR);   /* include the terminator   */

    hdr   = sizeof(EX_LSA_REFERENCED_DOMAIN_LIST);
    trust = sizeof(EX_LSA_TRUST_INFORMATION);
    blk = (unsigned char *)LocalAlloc(EX_LPTR, hdr + trust + sidLen + nameBytes);
    if (blk == NULL) return NULL;

    list = (EX_LSA_REFERENCED_DOMAIN_LIST *)blk;
    list->Entries = 1;
    list->Domains = (EX_LSA_TRUST_INFORMATION *)(blk + hdr);

    off = hdr + trust;                             /* domain SID goes here      */
    ExWriteFixedSid(blk + off, EX_AUTH_NT, 0, NULL);   /* S-1-5                 */
    list->Domains[0].Sid = (PSID)(blk + off);
    off += sidLen;

    for (i = 0; i <= nameChars; i++)               /* copy name + terminator    */
        *(WCHAR *)(blk + off + i * sizeof(WCHAR)) = domName[i];
    list->Domains[0].Name.Buffer        = (WCHAR *)(blk + off);
    list->Domains[0].Name.Length        = (USHORT)(nameChars * sizeof(WCHAR));
    list->Domains[0].Name.MaximumLength = (USHORT)nameBytes;
    return list;
}

#ifdef EX_LSA_DEBUG
/*---------------------------------------------------------------------------
  Temporary diagnostic trace (compiled only with -DEX_LSA_DEBUG; never in a
  production build). Appends one line per LsaLookupNames call to ExLsaHit.log
  in the calling process's temporary folder (GetTempPathA: the user's TEMP, or
  the Windows folder's TEMP for services running as SYSTEM -- never a fixed
  drive): the calling process id, the requested-name count, the first name's text, how
  this wrapper classified it, and the status returned. This proves whether the
  stock Windows 2000 services.exe actually routes its service-account lookup
  through the augmented advapi32 and into this wrapper, and -- if it does --
  exactly what name it passes and what it gets back.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileA(const char *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, PVOID);
__declspec(dllimport) DWORD  WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD  WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD  WINAPI GetTempPathA(DWORD, char *);

static char *ExDbgStr(char *d, const char *s) { while (*s) *d++ = *s++; return d; }
static char *ExDbgHex(char *d, ULONG v)
{
    static const char H[] = "0123456789abcdef";
    int i; *d++ = '0'; *d++ = 'x';
    for (i = 28; i >= 0; i -= 4) *d++ = H[(v >> i) & 0xF];
    return d;
}
static void ExLsaTrace(const EX_LSA_UNICODE_STRING *name0, ULONG count, int which, NTSTATUS st)
{
    char line[320], *p = line;
    HANDLE h; DWORD w; ULONG i, nchars;
    p = ExDbgStr(p, "pid=");    p = ExDbgHex(p, GetCurrentProcessId());
    p = ExDbgStr(p, " count="); p = ExDbgHex(p, count);
    p = ExDbgStr(p, " name0='");
    nchars = (name0 && name0->Buffer && name0->Length) ? (ULONG)(name0->Length / sizeof(WCHAR)) : 0;
    for (i = 0; i < nchars && (ULONG)(p - line) < 260; i++) {
        WCHAR c = name0->Buffer[i];
        *p++ = (c >= 32 && c < 127) ? (char)c : '?';
    }
    p = ExDbgStr(p, "' which="); p = ExDbgHex(p, (ULONG)which);
    p = ExDbgStr(p, " st=");     p = ExDbgHex(p, (ULONG)st);
    p = ExDbgStr(p, "\r\n");
    {
        char  logPath[300];
        DWORD folderLength = GetTempPathA(sizeof(logPath) - 16, logPath);
        if (folderLength == 0 || folderLength >= sizeof(logPath) - 16)
            return;
        ExDbgStr(logPath + folderLength, "ExLsaHit.log")[0] = '\0';
        h = CreateFileA(logPath, 0x40000000u, 0x3u, 0, 4u /*OPEN_ALWAYS*/, 0x80u, 0);
    }
    if (h != (HANDLE)(ULONG_PTR)-1) {
        SetFilePointer(h, 0, 0, 2u /*FILE_END*/);
        WriteFile(h, line, (DWORD)(p - line), &w, 0);
        CloseHandle(h);
    }
}
#else
#define ExLsaTrace(n, c, w, s) ((void)0)
#endif

/*
 * LsaLookupNames replacement.
 *
 * Fast path: if none of the requested names is a service account, forward the
 * whole call to the genuine advapi32 LsaLookupNames unchanged -- zero added work
 * for the overwhelmingly common case, so ordinary lookups are unaffected.
 *
 * Otherwise answer the service-account names directly: the referenced-domain
 * list is "NT AUTHORITY" (index 0), and each service name translates to that
 * domain with RID 19 (LocalService) or 20 (NetworkService) and
 * SidTypeWellKnownGroup -- i.e. S-1-5-19 / S-1-5-20. Any non-service names in
 * the same batch are left marked unknown (DomainIndex -1), and the status is
 * SOME_NOT_MAPPED in that mixed case, exactly as the real LSA reports a partial
 * result. The common Service Control Manager path looks up a single account, so
 * it takes the all-mapped STATUS_SUCCESS result.
 */
NTSTATUS WINAPI ExAdvapiLsaLookupNames(EX_LSA_HANDLE Policy, ULONG Count,
                                       EX_LSA_UNICODE_STRING *Names,
                                       EX_LSA_REFERENCED_DOMAIN_LIST **Domains,
                                       EX_LSA_TRANSLATED_SID **Sids)
{
    PFN_LsaLookupNames real = ExRealLsaLookupNames();
    ULONG i, svc = 0, mapped = 0;
    EX_LSA_REFERENCED_DOMAIN_LIST *domList;
    EX_LSA_TRANSLATED_SID *sidArr;

    if (Domains) *Domains = NULL;
    if (Sids)    *Sids    = NULL;
    if (Count == 0 || Names == NULL || Domains == NULL || Sids == NULL) {
        NTSTATUS st = real ? real(Policy, Count, Names, Domains, Sids) : EX_STATUS_NONE_MAPPED;
        ExLsaTrace((Count && Names) ? &Names[0] : NULL, Count, -1, st);
        return st;
    }

    for (i = 0; i < Count; i++)
        if (ExLsaNameKind(&Names[i])) svc++;

    if (svc == 0) {                                 /* no service account: forward */
        NTSTATUS st = real ? real(Policy, Count, Names, Domains, Sids) : EX_STATUS_NONE_MAPPED;
        ExLsaTrace(&Names[0], Count, ExLsaNameKind(&Names[0]), st);
        return st;
    }

    /* At least one service account -- answer directly. The referenced domain is
       the single "NT AUTHORITY" entry; the translated-SID array is one entry per
       requested name. Both are single LocalAlloc blocks freed by LsaFreeMemory. */
    domList = ExBuildNtAuthorityDomainList();
    sidArr  = (EX_LSA_TRANSLATED_SID *)LocalAlloc(EX_LPTR, Count * sizeof(EX_LSA_TRANSLATED_SID));
    if (domList == NULL || sidArr == NULL) {
        if (domList) LocalFree(domList);
        if (sidArr)  LocalFree(sidArr);
        ExLsaTrace(&Names[0], Count, ExLsaNameKind(&Names[0]), EX_STATUS_NONE_MAPPED);
        return EX_STATUS_NONE_MAPPED;
    }

    for (i = 0; i < Count; i++) {
        int kind = ExLsaNameKind(&Names[i]);
        if (kind) {
            sidArr[i].Use        = EX_SidTypeWellKnownGroup;
            sidArr[i].RelativeId = (ULONG)kind;     /* 19 or 20 under S-1-5     */
            sidArr[i].DomainIndex = 0;              /* the NT AUTHORITY entry   */
            mapped++;
        } else {
            sidArr[i].Use        = EX_SidTypeUnknown;
            sidArr[i].RelativeId = 0;
            sidArr[i].DomainIndex = -1;             /* not resolved here        */
        }
    }

    *Domains = domList;
    *Sids    = sidArr;
    {
        NTSTATUS st = (mapped == Count) ? EX_STATUS_SUCCESS : EX_STATUS_SOME_NOT_MAPPED;
        ExLsaTrace(&Names[0], Count, ExLsaNameKind(&Names[0]), st);
        return st;
    }
}
