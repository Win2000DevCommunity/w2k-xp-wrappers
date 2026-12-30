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
  Account name <-> SID resolution for the Windows XP service accounts.

  Windows XP's LSA knows LocalService (S-1-5-19) and NetworkService
  (S-1-5-20). Their names are entries of its well-known SID table
  (lsasrv!WellKnownSids: the display names "LOCAL SERVICE" and "NETWORK
  SERVICE" in the domain "NT AUTHORITY", SidTypeWellKnownGroup), and the
  isolated short names "LocalService", "NetworkService" and "SYSTEM" are
  found through a hard-coded list it checks before that table
  (lsasrv!LsapDbLookupIndexWellKnownName -> LsapHardcodedNameLookupList,
  5.1.2600.5512). Windows 2000's LSA has neither, so every road from a name
  to these SIDs, and back, answered "no mapping".

  The augmented advapi32 hands its exported LookupAccountNameW/A,
  LookupAccountSidW/A, LsaLookupNames and LsaLookupSids to this module (the
  originals stay reachable at ordinal-only aliases, below), so every caller
  in a process reaches the functions here -- Windows 2000's RPC runtime among
  them: a client that asks for mutual authentication of a local (ncalrpc)
  server names the server's account in RpcBindingSetAuthInfoEx, and rpcrt4
  turns the name into the SID the kernel must find in the server's token
  with LookupAccountNameW (then NtSecureConnectPort with RequiredServerSid --
  Windows 2000's runtime does exactly what Windows XP's does). WPF 4's font
  cache client (wpftxt_v0400.dll) names "LocalService" this way; with the
  name unknown its connection failed with ERROR_NONE_MAPPED and every WPF 4
  program stopped with COMException 0x80070534 in
  MediaSystem.ConnectTransport.

  The two accounts are answered here as Windows XP answers them -- names,
  domain, SID_NAME_USE, the buffer sizes in and out and the error codes,
  measured on Windows XP SP3 by test/acctnametest.c -- and every other name
  and SID goes to Windows 2000's own routine unchanged.

  Language: the authority's name is the running system's own, the domain
  Windows 2000 gives S-1-5-18 (e.g. "NT-AUTORITÄT" on German Windows 2000),
  in Unicode and, for the ANSI functions, in the system's ANSI code page. The
  account display names exist only as localized resources of Windows XP's
  lsasrv.dll, which Windows 2000 does not have, so they are answered in
  English on every language edition.
===========================================================================*/
#define EX_SidTypeWellKnownGroup   5          /* SID_NAME_USE values            */
#define EX_SidTypeInvalid          7
#define EX_SidTypeUnknown          8
#define EX_ERROR_PROC_NOT_FOUND    127u       /* ERROR_PROC_NOT_FOUND           */
#define EX_CP_ACP                  0u         /* the system's ANSI code page    */

/* Relative identifiers of the service accounts under S-1-5. */
#define EX_RID_LOCAL_SYSTEM        18u
#define EX_RID_LOCAL_SERVICE       19u
#define EX_RID_NETWORK_SERVICE     20u
#define EX_SERVICE_SID_BYTES       12u        /* S-1-5-x: one sub-authority     */

/* The longest account name the service-account matcher needs to look at:
   the authority (at most 63 characters in any language) and a separator
   before the longest display name. A longer name is none of them. */
#define EX_ACCOUNT_NAME_LIMIT      128u

__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, const char *multiByte,
                                                         int multiByteLength, WCHAR *wide, int wideLength);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, const WCHAR *wide,
                                                         int wideLength, char *multiByte, int multiByteLength,
                                                         const char *defaultChar, BOOL *usedDefaultChar);
#define EX_LPTR 0x0040   /* LMEM_FIXED | LMEM_ZEROINIT */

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
#define EX_STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#define EX_STATUS_SOME_NOT_MAPPED    ((NTSTATUS)0x00000107L)   /* warning (>= 0) */
#define EX_STATUS_NONE_MAPPED        ((NTSTATUS)0xC0000073L)   /* error   (< 0)  */
#define EX_STATUS_NO_MEMORY          ((NTSTATUS)0xC0000017L)
#define EX_STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007AL)

__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(PVOID buffer);

/*---------------------------------------------------------------------------
  Windows 2000's own routines.

  The augmented advapi32 repoints the exported names at this module and keeps
  each original at an ordinal-only alias: LsaLookupNames at
  EX_ADVAPI_REAL_LSALOOKUPNAMES_ORDINAL (tools/augment_advapi32.py), the
  others at EX_ADVAPI_ACCOUNT_FIRST_ALIAS_ORDINAL + N, N being the position in
  ADVAPI32_ACCOUNT_REDIRECTS (tools/augment_sysrepl_office.py) -- the ORDER
  of EX_NATIVE_ACCOUNT_ROUTINE is that contract: never reorder, append only.
  The aliases add no export names, so augmenting advapi32 shifts no name-table
  index and no compiled-in import hint of a Windows 2000 program.

  Over an advapi32 without the aliases (this module loaded on a system whose
  advapi32 is not augmented) the plain name is the original -- unless it
  resolves back into this module, in which case the original is unreachable
  and the routine reports it rather than recurse.
---------------------------------------------------------------------------*/
#define EX_ADVAPI_REAL_LSALOOKUPNAMES_ORDINAL   1000
#define EX_ADVAPI_ACCOUNT_FIRST_ALIAS_ORDINAL   1170

typedef enum {
    ExNativeLookupAccountNameW = 0,     /* ADVAPI32_ACCOUNT_REDIRECTS index 0 */
    ExNativeLookupAccountNameA,         /* index 1 */
    ExNativeLookupAccountSidW,          /* index 2 */
    ExNativeLookupAccountSidA,          /* index 3 */
    ExNativeLsaLookupSids,              /* index 4 */
    ExNativeLsaLookupNames,             /* the separate alias of augment_advapi32.py */
    ExNativeAccountRoutineCount
} EX_NATIVE_ACCOUNT_ROUTINE;

typedef BOOL (WINAPI *EX_PFN_LookupAccountNameW)(const WCHAR *, const WCHAR *, PSID, DWORD *, WCHAR *,
                                                 DWORD *, DWORD *);
typedef BOOL (WINAPI *EX_PFN_LookupAccountNameA)(const char *, const char *, PSID, DWORD *, char *,
                                                 DWORD *, DWORD *);
typedef BOOL (WINAPI *EX_PFN_LookupAccountSidW)(const WCHAR *, PSID, WCHAR *, DWORD *, WCHAR *, DWORD *,
                                                DWORD *);
typedef BOOL (WINAPI *EX_PFN_LookupAccountSidA)(const char *, PSID, char *, DWORD *, char *, DWORD *,
                                                DWORD *);
typedef NTSTATUS (WINAPI *EX_PFN_LsaLookupNames)(EX_LSA_HANDLE, ULONG, EX_LSA_UNICODE_STRING *,
                                                 EX_LSA_REFERENCED_DOMAIN_LIST **, EX_LSA_TRANSLATED_SID **);
typedef NTSTATUS (WINAPI *EX_PFN_LsaLookupSids)(EX_LSA_HANDLE, ULONG, PSID *,
                                                EX_LSA_REFERENCED_DOMAIN_LIST **, EX_LSA_TRANSLATED_NAME **);

BOOL WINAPI ExAdvapiLookupAccountNameW(const WCHAR *systemName, const WCHAR *accountName, PSID sid,
                                       DWORD *sidLength, WCHAR *domainName, DWORD *domainLength,
                                       DWORD *use);
BOOL WINAPI ExAdvapiLookupAccountNameA(const char *systemName, const char *accountName, PSID sid,
                                       DWORD *sidLength, char *domainName, DWORD *domainLength,
                                       DWORD *use);
BOOL WINAPI ExAdvapiLookupAccountSidW(const WCHAR *systemName, PSID sid, WCHAR *name, DWORD *nameLength,
                                      WCHAR *domainName, DWORD *domainLength, DWORD *use);
BOOL WINAPI ExAdvapiLookupAccountSidA(const char *systemName, PSID sid, char *name, DWORD *nameLength,
                                      char *domainName, DWORD *domainLength, DWORD *use);
NTSTATUS WINAPI ExAdvapiLsaLookupSids(EX_LSA_HANDLE policy, ULONG count, PSID *sids,
                                      EX_LSA_REFERENCED_DOMAIN_LIST **domains,
                                      EX_LSA_TRANSLATED_NAME **names);
NTSTATUS WINAPI ExAdvapiLsaLookupNames(EX_LSA_HANDLE policy, ULONG count, EX_LSA_UNICODE_STRING *names,
                                       EX_LSA_REFERENCED_DOMAIN_LIST **domains,
                                       EX_LSA_TRANSLATED_SID **sids);

static const struct {
    ULONG       AliasOrdinal;      /* where the augmented advapi32 keeps the original */
    const char *Name;              /* the exported name                               */
    const void *OwnEntryPoint;     /* what that name resolves to when it is repointed  */
} kExNativeAccountRoutines[ExNativeAccountRoutineCount] = {
    { EX_ADVAPI_ACCOUNT_FIRST_ALIAS_ORDINAL + 0, "LookupAccountNameW", (const void *)ExAdvapiLookupAccountNameW },
    { EX_ADVAPI_ACCOUNT_FIRST_ALIAS_ORDINAL + 1, "LookupAccountNameA", (const void *)ExAdvapiLookupAccountNameA },
    { EX_ADVAPI_ACCOUNT_FIRST_ALIAS_ORDINAL + 2, "LookupAccountSidW",  (const void *)ExAdvapiLookupAccountSidW },
    { EX_ADVAPI_ACCOUNT_FIRST_ALIAS_ORDINAL + 3, "LookupAccountSidA",  (const void *)ExAdvapiLookupAccountSidA },
    { EX_ADVAPI_ACCOUNT_FIRST_ALIAS_ORDINAL + 4, "LsaLookupSids",      (const void *)ExAdvapiLsaLookupSids },
    { EX_ADVAPI_REAL_LSALOOKUPNAMES_ORDINAL,     "LsaLookupNames",     (const void *)ExAdvapiLsaLookupNames },
};

static void *volatile g_exNativeAccountRoutines[ExNativeAccountRoutineCount];

/* Windows 2000's routine, or NULL when it cannot be reached safely. */
static void *ExNativeAccountRoutine(EX_NATIVE_ACCOUNT_ROUTINE routine)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    void  *found = g_exNativeAccountRoutines[routine];
    HANDLE advapi;
    if (found != NULL) return found;
    advapi = GetModuleHandleW(advapiName);
    if (advapi == NULL) return NULL;
    /* GetProcAddress takes an ordinal in the low WORD of the name pointer. */
    found = (void *)GetProcAddress(advapi, (const char *)(ULONG_PTR)kExNativeAccountRoutines[routine].AliasOrdinal);
    if (found == NULL) {
        found = (void *)GetProcAddress(advapi, kExNativeAccountRoutines[routine].Name);
        if (found == kExNativeAccountRoutines[routine].OwnEntryPoint) found = NULL;
    }
    if (found != NULL)
        InterlockedExchange((LONG volatile *)&g_exNativeAccountRoutines[routine], (LONG)(ULONG_PTR)found);
    return found;
}

/*---------------------------------------------------------------------------
  Counted-string comparison as the LSA compares names: ntdll's
  RtlEqualUnicodeString, case-insensitive (the system's upper-case table,
  the same on every language), resolved at run time from ntdll (always
  loaded). Without it -- which cannot happen on a working system -- an
  ASCII case-insensitive comparison stands in.
---------------------------------------------------------------------------*/
typedef BOOLEAN (WINAPI *EX_PFN_RtlEqualUnicodeString)(const EX_LSA_UNICODE_STRING *,
                                                       const EX_LSA_UNICODE_STRING *, BOOLEAN);

static BOOL ExNamesEqualNoCase(const WCHAR *left, ULONG leftLength, const WCHAR *right, ULONG rightLength)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    static EX_PFN_RtlEqualUnicodeString equalUnicodeString;
    ULONG i;
    if (equalUnicodeString == NULL) {
        HANDLE ntdll = GetModuleHandleW(ntdllName);
        if (ntdll != NULL)
            equalUnicodeString = (EX_PFN_RtlEqualUnicodeString)GetProcAddress(ntdll, "RtlEqualUnicodeString");
    }
    if (equalUnicodeString != NULL) {
        EX_LSA_UNICODE_STRING leftString, rightString;
        if (leftLength > 0x7FFF || rightLength > 0x7FFF) return FALSE;
        leftString.Buffer = (WCHAR *)left;   leftString.Length = (USHORT)(leftLength * sizeof(WCHAR));
        rightString.Buffer = (WCHAR *)right; rightString.Length = (USHORT)(rightLength * sizeof(WCHAR));
        leftString.MaximumLength = leftString.Length;
        rightString.MaximumLength = rightString.Length;
        return equalUnicodeString(&leftString, &rightString, TRUE) ? TRUE : FALSE;
    }
    if (leftLength != rightLength) return FALSE;
    for (i = 0; i < leftLength; i++) {
        WCHAR a = left[i], b = right[i];
        if (a >= L'a' && a <= L'z') a = (WCHAR)(a - L'a' + L'A');
        if (b >= L'a' && b <= L'z') b = (WCHAR)(b - L'a' + L'A');
        if (a != b) return FALSE;
    }
    return TRUE;
}

static ULONG ExWideLength(const WCHAR *text) { ULONG n = 0; while (text[n] != 0) n++; return n; }

/*---------------------------------------------------------------------------
  The service accounts' names and SIDs.
---------------------------------------------------------------------------*/
static const WCHAR kLocalServiceDisplayName[]   = { 'L','O','C','A','L',' ','S','E','R','V','I','C','E', 0 };
static const WCHAR kNetworkServiceDisplayName[] = { 'N','E','T','W','O','R','K',' ','S','E','R','V','I','C','E', 0 };
static const WCHAR kLocalServiceShortName[]     = { 'L','o','c','a','l','S','e','r','v','i','c','e', 0 };
static const WCHAR kNetworkServiceShortName[]   = { 'N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kNtAuthorityInvariantName[]  = { 'N','T',' ','A','U','T','H','O','R','I','T','Y', 0 };

/* The display name of a service account by its relative identifier. */
static const WCHAR *ExServiceDisplayName(ULONG relativeId)
{
    return (relativeId == EX_RID_LOCAL_SERVICE) ? kLocalServiceDisplayName : kNetworkServiceDisplayName;
}

/* Which service account is this SID: 19, 20, or 0 for neither (and for a
   pointer that is no valid SID, which Windows 2000's routine then judges). */
static ULONG ExServiceSidKind(PSID sid)
{
    const unsigned char *bytes = (const unsigned char *)sid;
    ULONG relativeId;
    if (sid == NULL || !IsValidSid(sid)) return 0;
    if (bytes[0] != EX_SID_REVISION || bytes[1] != 1) return 0;
    if (bytes[2] | bytes[3] | bytes[4] | bytes[5] | bytes[6]) return 0;
    if (bytes[7] != EX_AUTH_NT) return 0;
    relativeId = *(const ULONG *)(bytes + EX_SID_HEADER_BYTES);
    return (relativeId == EX_RID_LOCAL_SERVICE || relativeId == EX_RID_NETWORK_SERVICE) ? relativeId : 0;
}

/*
 * The "NT AUTHORITY" domain name as the running system spells it. Derived once
 * from a SID Windows 2000 already resolves -- S-1-5-18 (SYSTEM) lives in the
 * same authority -- so the domain comes back in the system's own language (e.g.
 * "NT-AUTORITÄT" on German), which makes the answers right on every Windows
 * 2000 language. Falls back to the invariant spelling if the lookup fails.
 * Non-static: the LogonUser foundation (exadvapi_logon.c) recognizes the service
 * accounts by it too.
 */
const WCHAR *ExNtAuthorityDomainW(void)
{
    static WCHAR resolvedName[64];
    static LONG volatile resolved;
    if (!resolved) {
        EX_PFN_LookupAccountSidW lookupSid =
            (EX_PFN_LookupAccountSidW)ExNativeAccountRoutine(ExNativeLookupAccountSidW);
        unsigned char systemSid[EX_SERVICE_SID_BYTES];
        WCHAR  systemName[64];
        WCHAR  domainName[64];
        DWORD  nameLength = 64, domainLength = 64, use = 0;
        ULONG  relativeId = EX_RID_LOCAL_SYSTEM, i;
        ExWriteFixedSid(systemSid, EX_AUTH_NT, 1, &relativeId);              /* S-1-5-18 */
        if (lookupSid == NULL ||
            !lookupSid(NULL, (PSID)systemSid, systemName, &nameLength, domainName, &domainLength, &use) ||
            domainName[0] == 0) {
            for (i = 0; i <= 12; i++) domainName[i] = kNtAuthorityInvariantName[i];
        }
        for (i = 0; i < 63 && domainName[i] != 0; i++) resolvedName[i] = domainName[i];
        resolvedName[i] = 0;
        InterlockedExchange(&resolved, 1);
    }
    return resolvedName;
}

/* The same name in the system's ANSI code page, as Windows XP's ANSI lookup
   functions convert it (RtlUnicodeStringToAnsiString: CP_ACP). */
static const char *ExNtAuthorityDomainA(void)
{
    static char resolvedName[128];
    static LONG volatile resolved;
    if (!resolved) {
        int bytes = WideCharToMultiByte(EX_CP_ACP, 0, ExNtAuthorityDomainW(), -1, resolvedName,
                                        (int)sizeof(resolvedName), NULL, NULL);
        if (bytes <= 0) {
            ULONG i;
            for (i = 0; i <= 12; i++) resolvedName[i] = (char)kNtAuthorityInvariantName[i];
        }
        InterlockedExchange(&resolved, 1);
    }
    return resolvedName;
}

static ULONG ExAnsiLength(const char *text) { ULONG n = 0; while (text[n] != 0) n++; return n; }

/* Is the counted string the service accounts' authority: "NT AUTHORITY" in
   its invariant spelling or in the running system's own? */
static BOOL ExIsNtAuthorityName(const WCHAR *name, ULONG length)
{
    const WCHAR *systemAuthority;
    if (ExNamesEqualNoCase(name, length, kNtAuthorityInvariantName, 12)) return TRUE;
    systemAuthority = ExNtAuthorityDomainW();
    return ExNamesEqualNoCase(name, length, systemAuthority, ExWideLength(systemAuthority));
}

/*
 * Which service account an account name given to LookupAccountName denotes:
 * 19 (LocalService), 20 (NetworkService) or 0 (neither).
 *
 * Windows XP's LSA accepts, compared case-insensitively, the display names
 * "LOCAL SERVICE" / "NETWORK SERVICE" (its well-known SID table) and the short
 * names "LocalService" / "NetworkService" (its hard-coded list), each alone
 * or after the authority and a backslash ("NT AUTHORITY\LocalService") --
 * measured on Windows XP SP3. Any other domain, an empty one ("\LocalService")
 * or surrounding quotes make it no service account; Windows 2000's routine
 * then answers as it always has.
 */
static ULONG ExLookupNameServiceKind(const WCHAR *accountName)
{
    const WCHAR *account = accountName;
    ULONG length = 0, separator = 0, accountLength;
    BOOL  qualified = FALSE;
    if (accountName == NULL) return 0;
    while (accountName[length] != 0) {
        if (accountName[length] == L'\\' && !qualified) { qualified = TRUE; separator = length; }
        if (++length > EX_ACCOUNT_NAME_LIMIT) return 0;
    }
    if (qualified) {
        account = accountName + separator + 1;
        accountLength = length - separator - 1;
    } else {
        accountLength = length;
    }
    /* The account part first: it decides cheaply for almost every name. */
    if (ExNamesEqualNoCase(account, accountLength, kLocalServiceShortName, 12) ||
        ExNamesEqualNoCase(account, accountLength, kLocalServiceDisplayName, 13)) {
        if (qualified && (separator == 0 || !ExIsNtAuthorityName(accountName, separator))) return 0;
        return EX_RID_LOCAL_SERVICE;
    }
    if (ExNamesEqualNoCase(account, accountLength, kNetworkServiceShortName, 14) ||
        ExNamesEqualNoCase(account, accountLength, kNetworkServiceDisplayName, 15)) {
        if (qualified && (separator == 0 || !ExIsNtAuthorityName(accountName, separator))) return 0;
        return EX_RID_NETWORK_SERVICE;
    }
    return 0;
}

/* The same for the account of a service (exadvapi_serviceaccounts.c). Its name always has the
   authority: a bare one the service controller refuses before anybody looks for it. */
ULONG ExServiceAccountOfQualifiedName(const WCHAR *accountName)
{
    const WCHAR *character;
    for (character = accountName; *character != 0; character++)
        if (*character == L'\\') return ExLookupNameServiceKind(accountName);
    return 0;
}

/*---------------------------------------------------------------------------
  LookupAccountNameW / LookupAccountNameA.

  Windows XP's answer for a service account: the SID S-1-5-19 / S-1-5-20, the
  authority as the domain (its length without the terminator in
  *domainLength) and SidTypeWellKnownGroup -- the caller's *sidLength left as
  it was. Buffers too small for either: ERROR_INSUFFICIENT_BUFFER with the
  SID's 12 bytes and the domain's length plus its terminator. Measured on
  Windows XP SP3 (test/acctnametest.c).
---------------------------------------------------------------------------*/
static BOOL ExReturnServiceSidW(ULONG relativeId, PSID sid, DWORD *sidLength, WCHAR *domainName,
                                DWORD *domainLength, DWORD *use)
{
    const WCHAR *authority = ExNtAuthorityDomainW();
    ULONG authorityLength = ExWideLength(authority), i;
    if (sidLength == NULL || domainLength == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (*sidLength < EX_SERVICE_SID_BYTES || *domainLength <= authorityLength) {
        *sidLength    = EX_SERVICE_SID_BYTES;
        *domainLength = authorityLength + 1;
        SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (sid == NULL || domainName == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    ExWriteFixedSid((unsigned char *)sid, EX_AUTH_NT, 1, &relativeId);
    for (i = 0; i <= authorityLength; i++) domainName[i] = authority[i];
    *domainLength = authorityLength;
    if (use != NULL) *use = EX_SidTypeWellKnownGroup;
    return TRUE;
}

static BOOL ExReturnServiceSidA(ULONG relativeId, PSID sid, DWORD *sidLength, char *domainName,
                                DWORD *domainLength, DWORD *use)
{
    const char *authority = ExNtAuthorityDomainA();
    ULONG authorityLength = ExAnsiLength(authority), i;
    if (sidLength == NULL || domainLength == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (*sidLength < EX_SERVICE_SID_BYTES || *domainLength <= authorityLength) {
        *sidLength    = EX_SERVICE_SID_BYTES;
        *domainLength = authorityLength + 1;
        SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (sid == NULL || domainName == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    ExWriteFixedSid((unsigned char *)sid, EX_AUTH_NT, 1, &relativeId);
    for (i = 0; i <= authorityLength; i++) domainName[i] = authority[i];
    *domainLength = authorityLength;
    if (use != NULL) *use = EX_SidTypeWellKnownGroup;
    return TRUE;
}

BOOL WINAPI ExAdvapiLookupAccountNameW(const WCHAR *systemName, const WCHAR *accountName, PSID sid,
                                       DWORD *sidLength, WCHAR *domainName, DWORD *domainLength,
                                       DWORD *use)
{
    ULONG relativeId = ExLookupNameServiceKind(accountName);
    if (relativeId == 0) {
        EX_PFN_LookupAccountNameW native =
            (EX_PFN_LookupAccountNameW)ExNativeAccountRoutine(ExNativeLookupAccountNameW);
        if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
        return native(systemName, accountName, sid, sidLength, domainName, domainLength, use);
    }
    return ExReturnServiceSidW(relativeId, sid, sidLength, domainName, domainLength, use);
}

BOOL WINAPI ExAdvapiLookupAccountNameA(const char *systemName, const char *accountName, PSID sid,
                                       DWORD *sidLength, char *domainName, DWORD *domainLength,
                                       DWORD *use)
{
    /* Windows XP's ANSI function converts the name with the system's ANSI code
       page and looks it up as Unicode; the matcher sees the same text here. */
    WCHAR wideName[EX_ACCOUNT_NAME_LIMIT + 2];
    ULONG relativeId = 0;
    if (accountName != NULL) {
        int characters = MultiByteToWideChar(EX_CP_ACP, 0, accountName, -1, wideName,
                                             (int)(sizeof(wideName) / sizeof(wideName[0])));
        if (characters > 0) relativeId = ExLookupNameServiceKind(wideName);
    }
    if (relativeId == 0) {
        EX_PFN_LookupAccountNameA native =
            (EX_PFN_LookupAccountNameA)ExNativeAccountRoutine(ExNativeLookupAccountNameA);
        if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
        return native(systemName, accountName, sid, sidLength, domainName, domainLength, use);
    }
    return ExReturnServiceSidA(relativeId, sid, sidLength, domainName, domainLength, use);
}

/*---------------------------------------------------------------------------
  LookupAccountSidW / LookupAccountSidA.

  Windows XP's answer for S-1-5-19 / S-1-5-20: "LOCAL SERVICE" / "NETWORK
  SERVICE" in the authority, SidTypeWellKnownGroup, both lengths without the
  terminator; buffers too small for either: ERROR_INSUFFICIENT_BUFFER with
  both lengths plus their terminators.
---------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiLookupAccountSidW(const WCHAR *systemName, PSID sid, WCHAR *name, DWORD *nameLength,
                                      WCHAR *domainName, DWORD *domainLength, DWORD *use)
{
    ULONG relativeId = ExServiceSidKind(sid);
    const WCHAR *accountName, *authority;
    ULONG accountLength, authorityLength, i;
    if (relativeId == 0) {
        EX_PFN_LookupAccountSidW native =
            (EX_PFN_LookupAccountSidW)ExNativeAccountRoutine(ExNativeLookupAccountSidW);
        if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
        return native(systemName, sid, name, nameLength, domainName, domainLength, use);
    }
    accountName = ExServiceDisplayName(relativeId);
    authority = ExNtAuthorityDomainW();
    accountLength = ExWideLength(accountName);
    authorityLength = ExWideLength(authority);
    if (nameLength == NULL || domainLength == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (*nameLength <= accountLength || *domainLength <= authorityLength) {
        *nameLength   = accountLength + 1;
        *domainLength = authorityLength + 1;
        SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (name == NULL || domainName == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i <= accountLength; i++)   name[i] = accountName[i];
    for (i = 0; i <= authorityLength; i++) domainName[i] = authority[i];
    *nameLength   = accountLength;
    *domainLength = authorityLength;
    if (use != NULL) *use = EX_SidTypeWellKnownGroup;
    return TRUE;
}

BOOL WINAPI ExAdvapiLookupAccountSidA(const char *systemName, PSID sid, char *name, DWORD *nameLength,
                                      char *domainName, DWORD *domainLength, DWORD *use)
{
    ULONG relativeId = ExServiceSidKind(sid);
    const WCHAR *accountName;
    const char *authority;
    ULONG accountLength, authorityLength, i;
    if (relativeId == 0) {
        EX_PFN_LookupAccountSidA native =
            (EX_PFN_LookupAccountSidA)ExNativeAccountRoutine(ExNativeLookupAccountSidA);
        if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
        return native(systemName, sid, name, nameLength, domainName, domainLength, use);
    }
    accountName = ExServiceDisplayName(relativeId);     /* ASCII: the same in every code page */
    authority = ExNtAuthorityDomainA();
    accountLength = ExWideLength(accountName);
    authorityLength = ExAnsiLength(authority);
    if (nameLength == NULL || domainLength == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    if (*nameLength <= accountLength || *domainLength <= authorityLength) {
        *nameLength   = accountLength + 1;
        *domainLength = authorityLength + 1;
        SetLastError(EX_ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (name == NULL || domainName == NULL) { SetLastError(EX_ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i <= accountLength; i++)   name[i] = (char)accountName[i];
    for (i = 0; i <= authorityLength; i++) domainName[i] = authority[i];
    *nameLength   = accountLength;
    *domainLength = authorityLength;
    if (use != NULL) *use = EX_SidTypeWellKnownGroup;
    return TRUE;
}

/*===========================================================================
  LSA policy name/SID resolution for the service accounts.

  LookupAccountName/Sid above are the high-level resolvers; LsaLookupNames and
  LsaLookupSids are the LSA policy interface under them, which programs call
  too. The Windows 2000 Service Control Manager (services.exe) resolves a
  service's start-name account with LsaLookupNames -- reverse-engineered:
  ScLookupServiceAccount calls advapi32!LsaLookupNames, and a "no mapping"
  result makes CreateService fail with ERROR_INVALID_SERVICE_ACCOUNT (0x421),
  which an MSI reports as error 1923 -- so installing any service that runs as
  LocalService / NetworkService (Office's osppsvc, WPF's font cache) needs it.

  A batch is looked up by Windows 2000's own LSA first, unchanged; the service
  accounts in it are then given their translations, and the "NT AUTHORITY"
  domain (S-1-5) they refer to is added to the referenced-domain list if the
  LSA's answer does not already hold it -- so a batch mixing service accounts
  with other accounts gets every account resolved, and the status counts
  them all (STATUS_SUCCESS, STATUS_SOME_NOT_MAPPED), as Windows XP's LSA
  answers. A batch without a service account goes to Windows 2000's routine
  untouched. A failure of the lookup itself (an invalid policy handle, access
  denied) is returned as it is.

  The result buffers follow the LSA contract: the caller releases each with
  LsaFreeMemory, which on Windows 2000 is LocalFree (reverse-engineered), so a
  block built here is a single LocalAlloc allocation with its internal
  pointers aimed inside itself -- one LsaFreeMemory releases it whole, as the
  genuine LSA's [allocate(all_nodes)] answers are released.
===========================================================================*/

/*
 * Classify one LSA name string as LocalService (RID 19), NetworkService (RID 20)
 * or neither (0).
 *
 * The recognition is delegated to ExAdvapiIsServiceAccountNameW (exadvapi_logon.c,
 * same module), the project's locale-aware account recognizer, which accepts
 * everything ExLookupNameServiceKind accepts and also the forms Windows 2000's
 * Service Control Manager passes for a service's account: its ObjectName
 * moniker ("NT AUTHORITY\NetworkService") possibly within quotes, and the
 * local-machine domain ".". The LSA_UNICODE_STRING is counted (not necessarily
 * NUL-terminated), so it is copied into a bounded, terminated buffer first; a
 * name too long to be one of the (short) service monikers cannot be one.
 */
int WINAPI ExAdvapiIsServiceAccountNameW(const WCHAR *user, const WCHAR *domain);
#define EX_LSA_ACCOUNT_LOCAL    1    /* == EX_SERVICE_ACCOUNT_LOCAL   */
#define EX_LSA_ACCOUNT_NETWORK  2    /* == EX_SERVICE_ACCOUNT_NETWORK */

static ULONG ExLsaNameKind(const EX_LSA_UNICODE_STRING *name)
{
    WCHAR buffer[160];
    ULONG characters = (name->Buffer && name->Length) ? (ULONG)(name->Length / sizeof(WCHAR)) : 0;
    ULONG i;
    int which;
    if (characters == 0 || characters >= (ULONG)(sizeof(buffer) / sizeof(buffer[0]))) return 0;
    for (i = 0; i < characters; i++) buffer[i] = name->Buffer[i];
    buffer[characters] = 0;
    which = ExAdvapiIsServiceAccountNameW(buffer, NULL);
    return (which == EX_LSA_ACCOUNT_LOCAL)   ? EX_RID_LOCAL_SERVICE
         : (which == EX_LSA_ACCOUNT_NETWORK) ? EX_RID_NETWORK_SERVICE : 0;
}

/* Round a block offset up to the next multiple of four (SIDs hold DWORDs). */
static ULONG ExAlignUp4(ULONG offset) { return (offset + 3u) & ~3u; }

/*
 * The referenced-domain list of a merged answer: the genuine list itself when
 * it already holds the "NT AUTHORITY" domain (S-1-5) -- an answer for SYSTEM
 * in the same batch names it --, else a copy of it with that domain appended,
 * as one LocalAlloc block. *ntAuthorityIndex receives the domain's index.
 * Returns NULL when the block cannot be allocated.
 */
static EX_LSA_REFERENCED_DOMAIN_LIST *ExMergeNtAuthorityDomain(EX_LSA_REFERENCED_DOMAIN_LIST *genuine,
                                                               LONG *ntAuthorityIndex)
{
    const WCHAR *authority = ExNtAuthorityDomainW();
    ULONG authorityLength = ExWideLength(authority);
    ULONG existing = (genuine != NULL) ? genuine->Entries : 0;
    ULONG index, size, offset;
    unsigned char ntAuthoritySid[EX_SID_HEADER_BYTES];
    unsigned char *block;
    EX_LSA_REFERENCED_DOMAIN_LIST *merged;

    ExWriteFixedSid(ntAuthoritySid, EX_AUTH_NT, 0, NULL);                     /* S-1-5 */
    for (index = 0; index < existing; index++) {
        PSID domainSid = genuine->Domains[index].Sid;
        if (domainSid != NULL && IsValidSid(domainSid) && EqualSid(domainSid, (PSID)ntAuthoritySid)) {
            *ntAuthorityIndex = (LONG)index;
            return genuine;
        }
    }

    /* Size: the list, the trust entries, then each domain's SID and name. */
    size = sizeof(EX_LSA_REFERENCED_DOMAIN_LIST) + (existing + 1) * sizeof(EX_LSA_TRUST_INFORMATION);
    for (index = 0; index < existing; index++) {
        const EX_LSA_TRUST_INFORMATION *domain = &genuine->Domains[index];
        if (domain->Sid != NULL) size = ExAlignUp4(size) + GetLengthSid(domain->Sid);
        size = ExAlignUp4(size) + domain->Name.Length + sizeof(WCHAR);
    }
    size = ExAlignUp4(size) + sizeof(ntAuthoritySid);
    size = ExAlignUp4(size) + (authorityLength + 1) * sizeof(WCHAR);

    block = (unsigned char *)LocalAlloc(EX_LPTR, size);
    if (block == NULL) return NULL;
    merged = (EX_LSA_REFERENCED_DOMAIN_LIST *)block;
    merged->Entries = existing + 1;
    merged->Domains = (EX_LSA_TRUST_INFORMATION *)(block + sizeof(EX_LSA_REFERENCED_DOMAIN_LIST));
    offset = sizeof(EX_LSA_REFERENCED_DOMAIN_LIST) + (existing + 1) * sizeof(EX_LSA_TRUST_INFORMATION);

    for (index = 0; index < existing; index++) {
        const EX_LSA_TRUST_INFORMATION *source = &genuine->Domains[index];
        EX_LSA_TRUST_INFORMATION *target = &merged->Domains[index];
        ULONG characters = source->Name.Length / sizeof(WCHAR), k;
        if (source->Sid != NULL) {
            DWORD sidBytes = GetLengthSid(source->Sid);
            offset = ExAlignUp4(offset);
            CopySid(sidBytes, (PSID)(block + offset), source->Sid);
            target->Sid = (PSID)(block + offset);
            offset += sidBytes;
        }
        offset = ExAlignUp4(offset);
        target->Name.Buffer = (WCHAR *)(block + offset);
        for (k = 0; k < characters; k++) target->Name.Buffer[k] = source->Name.Buffer[k];
        target->Name.Buffer[characters] = 0;
        target->Name.Length = (USHORT)(characters * sizeof(WCHAR));
        target->Name.MaximumLength = (USHORT)((characters + 1) * sizeof(WCHAR));
        offset += (characters + 1) * sizeof(WCHAR);
    }

    offset = ExAlignUp4(offset);
    for (index = 0; index < sizeof(ntAuthoritySid); index++) block[offset + index] = ntAuthoritySid[index];
    merged->Domains[existing].Sid = (PSID)(block + offset);
    offset += sizeof(ntAuthoritySid);
    offset = ExAlignUp4(offset);
    merged->Domains[existing].Name.Buffer = (WCHAR *)(block + offset);
    for (index = 0; index <= authorityLength; index++) merged->Domains[existing].Name.Buffer[index] = authority[index];
    merged->Domains[existing].Name.Length = (USHORT)(authorityLength * sizeof(WCHAR));
    merged->Domains[existing].Name.MaximumLength = (USHORT)((authorityLength + 1) * sizeof(WCHAR));

    *ntAuthorityIndex = (LONG)existing;
    return merged;
}

/* An entry the LSA resolved: anything but SidTypeInvalid / SidTypeUnknown. */
static BOOL ExUseIsMapped(DWORD use) { return use != EX_SidTypeInvalid && use != EX_SidTypeUnknown; }

/*
 * LsaLookupNames: Windows 2000's own answer with the service accounts filled in.
 */
NTSTATUS WINAPI ExAdvapiLsaLookupNames(EX_LSA_HANDLE policy, ULONG count, EX_LSA_UNICODE_STRING *names,
                                       EX_LSA_REFERENCED_DOMAIN_LIST **domains,
                                       EX_LSA_TRANSLATED_SID **sids)
{
    EX_PFN_LsaLookupNames native = (EX_PFN_LsaLookupNames)ExNativeAccountRoutine(ExNativeLsaLookupNames);
    EX_LSA_REFERENCED_DOMAIN_LIST *genuineDomains = NULL, *mergedDomains;
    EX_LSA_TRANSLATED_SID *translated = NULL;
    ULONG index, serviceNames = 0, mapped = 0;
    LONG ntAuthorityIndex = -1;
    NTSTATUS status;

    if (native == NULL) return EX_STATUS_PROCEDURE_NOT_FOUND;
    if (count != 0 && names != NULL && domains != NULL && sids != NULL)
        for (index = 0; index < count; index++)
            if (ExLsaNameKind(&names[index]) != 0) serviceNames++;
    if (serviceNames == 0)                       /* no service account: Windows 2000's answer */
        return native(policy, count, names, domains, sids);

    status = native(policy, count, names, &genuineDomains, &translated);
    if (status < 0 && status != EX_STATUS_NONE_MAPPED) {     /* the lookup itself failed */
        *domains = genuineDomains;
        *sids = translated;
        return status;
    }

    mergedDomains = ExMergeNtAuthorityDomain(genuineDomains, &ntAuthorityIndex);
    if (translated == NULL) {
        /* No per-name answer came back: every name starts out unknown. */
        translated = (EX_LSA_TRANSLATED_SID *)LocalAlloc(EX_LPTR, count * sizeof(EX_LSA_TRANSLATED_SID));
        if (translated != NULL)
            for (index = 0; index < count; index++) {
                translated[index].Use = EX_SidTypeUnknown;
                translated[index].DomainIndex = -1;
            }
    }
    if (mergedDomains == NULL || translated == NULL) {
        if (translated != NULL) LsaFreeMemory(translated);
        if (genuineDomains != NULL) LsaFreeMemory(genuineDomains);
        if (mergedDomains != NULL && mergedDomains != genuineDomains) LocalFree(mergedDomains);
        *domains = NULL;
        *sids = NULL;
        return EX_STATUS_NO_MEMORY;
    }
    if (mergedDomains != genuineDomains && genuineDomains != NULL) LsaFreeMemory(genuineDomains);

    /* The translated array holds no pointers: the service accounts are
       answered in place. */
    for (index = 0; index < count; index++) {
        ULONG relativeId = ExLsaNameKind(&names[index]);
        if (relativeId != 0) {
            translated[index].Use         = EX_SidTypeWellKnownGroup;
            translated[index].RelativeId  = relativeId;
            translated[index].DomainIndex = ntAuthorityIndex;
        }
        if (ExUseIsMapped(translated[index].Use)) mapped++;
    }
    *domains = mergedDomains;
    *sids = translated;
    return (mapped == count) ? EX_STATUS_SUCCESS : EX_STATUS_SOME_NOT_MAPPED;
}

/*
 * LsaLookupSids: Windows 2000's own answer with the service accounts' names
 * filled in. The translated names point at their text, so the answer is
 * rebuilt as one block: the entries, then every name with its terminator.
 */
NTSTATUS WINAPI ExAdvapiLsaLookupSids(EX_LSA_HANDLE policy, ULONG count, PSID *sids,
                                      EX_LSA_REFERENCED_DOMAIN_LIST **domains,
                                      EX_LSA_TRANSLATED_NAME **names)
{
    EX_PFN_LsaLookupSids native = (EX_PFN_LsaLookupSids)ExNativeAccountRoutine(ExNativeLsaLookupSids);
    EX_LSA_REFERENCED_DOMAIN_LIST *genuineDomains = NULL, *mergedDomains;
    EX_LSA_TRANSLATED_NAME *genuineNames = NULL, *rebuilt;
    ULONG index, serviceSids = 0, mapped = 0, size, offset;
    LONG ntAuthorityIndex = -1;
    NTSTATUS status;

    if (native == NULL) return EX_STATUS_PROCEDURE_NOT_FOUND;
    if (count != 0 && sids != NULL && domains != NULL && names != NULL)
        for (index = 0; index < count; index++)
            if (ExServiceSidKind(sids[index]) != 0) serviceSids++;
    if (serviceSids == 0)                        /* no service account: Windows 2000's answer */
        return native(policy, count, sids, domains, names);

    status = native(policy, count, sids, &genuineDomains, &genuineNames);
    if (status < 0 && status != EX_STATUS_NONE_MAPPED) {     /* the lookup itself failed */
        *domains = genuineDomains;
        *names = genuineNames;
        return status;
    }

    /* One block: the entries, then each name's text and terminator. */
    size = count * sizeof(EX_LSA_TRANSLATED_NAME);
    for (index = 0; index < count; index++) {
        ULONG relativeId = ExServiceSidKind(sids[index]);
        ULONG characters = (relativeId != 0) ? ExWideLength(ExServiceDisplayName(relativeId))
                         : (genuineNames != NULL) ? (ULONG)(genuineNames[index].Name.Length / sizeof(WCHAR)) : 0;
        size += (characters + 1) * sizeof(WCHAR);
    }
    rebuilt = (EX_LSA_TRANSLATED_NAME *)LocalAlloc(EX_LPTR, size);
    mergedDomains = ExMergeNtAuthorityDomain(genuineDomains, &ntAuthorityIndex);
    if (rebuilt == NULL || mergedDomains == NULL) {
        if (rebuilt != NULL) LocalFree(rebuilt);
        if (mergedDomains != NULL && mergedDomains != genuineDomains) LocalFree(mergedDomains);
        if (genuineDomains != NULL) LsaFreeMemory(genuineDomains);
        if (genuineNames != NULL) LsaFreeMemory(genuineNames);
        *domains = NULL;
        *names = NULL;
        return EX_STATUS_NO_MEMORY;
    }

    offset = count * sizeof(EX_LSA_TRANSLATED_NAME);
    for (index = 0; index < count; index++) {
        ULONG relativeId = ExServiceSidKind(sids[index]);
        const WCHAR *text;
        ULONG characters, k;
        if (relativeId != 0) {
            text = ExServiceDisplayName(relativeId);
            characters = ExWideLength(text);
            rebuilt[index].Use         = EX_SidTypeWellKnownGroup;
            rebuilt[index].DomainIndex = ntAuthorityIndex;
        } else if (genuineNames != NULL) {
            text = genuineNames[index].Name.Buffer;
            characters = genuineNames[index].Name.Length / sizeof(WCHAR);
            rebuilt[index].Use         = genuineNames[index].Use;
            rebuilt[index].DomainIndex = genuineNames[index].DomainIndex;
        } else {
            text = NULL;
            characters = 0;
            rebuilt[index].Use         = EX_SidTypeUnknown;
            rebuilt[index].DomainIndex = -1;
        }
        rebuilt[index].Name.Buffer = (WCHAR *)((unsigned char *)rebuilt + offset);
        for (k = 0; k < characters; k++) rebuilt[index].Name.Buffer[k] = text[k];
        rebuilt[index].Name.Buffer[characters] = 0;
        rebuilt[index].Name.Length = (USHORT)(characters * sizeof(WCHAR));
        rebuilt[index].Name.MaximumLength = (USHORT)((characters + 1) * sizeof(WCHAR));
        offset += (characters + 1) * sizeof(WCHAR);
        if (ExUseIsMapped(rebuilt[index].Use)) mapped++;
    }
    if (genuineNames != NULL) LsaFreeMemory(genuineNames);
    if (mergedDomains != genuineDomains && genuineDomains != NULL) LsaFreeMemory(genuineDomains);
    *domains = mergedDomains;
    *names = rebuilt;
    return (mapped == count) ? EX_STATUS_SUCCESS : EX_STATUS_SOME_NOT_MAPPED;
}
