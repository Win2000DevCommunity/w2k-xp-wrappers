/*===========================================================================
  exadvapi_safertoken.c -- Windows XP's SaferComputeTokenFromLevel (and its
                           engine name ComputeAccessTokenFromCodeAuthzLevel):
                           the access token a Software Restriction Policy
                           level gives, for Windows 2000.

  WHY
  ---
  Windows Installer 4.5 -- which ExWrapper installs, and whose msiexec runs
  with Windows XP SP3's version -- starts every EXE custom action with a token
  it computes first: SaferCreateLevel(SAFER_SCOPEID_MACHINE,
  SAFER_LEVELID_FULLYTRUSTED), then SaferComputeTokenFromLevel(level, token,
  &new, SAFER_TOKEN_MAKE_INERT), then CreateProcessAsUser with the new token
  (msi.dll 4.5, read with capstone). Windows 2000's advapi32 has no such
  function, so msi.dll's lookup failed ("SaferComputeTokenFromLevel failed
  with last error = 1") and every EXE custom action ended with error 1721
  without running -- the .NET Framework 3.0 Workflow Foundation's
  PerformanceCounterInstaller.exe among them, so WF 3.0's runtime then failed
  ("The requested Performance Counter is not a custom counter").

  WHAT WINDOWS XP DOES (advapi32.dll 5.1.2600.5512, reverse engineered with
  its symbols)
  ----------------------------------------------------------------------
  SaferComputeTokenFromLevel(LevelHandle, InAccessToken, OutAccessToken,
  dwFlags, lpReserved):
    * no handle: ERROR_INVALID_HANDLE; Safer disabled -- the machine started
      in Safe Mode (HKLM\System\CurrentControlSet\Control\SafeBoot\Option,
      OptionValue a DWORD above 0) -- the token is duplicated as it is (or
      NULL with SAFER_TOKEN_NULL_IF_EQUAL);
    * the handle's level object, by its level id (ERROR_INVALID_HANDLE for a
      handle that is not a live level);
    * SAFER_TOKEN_COMPARE_ONLY: an inert token (TokenSandBoxInert) answers 1
      in *lpReserved; otherwise __CodeAuthzpCompareCodeAuthzLevelWithToken
      answers 1 (the token is at most what the level allows) or -1 (the level
      would take something away from it);
    * otherwise __CodeAuthzpComputeAccessTokenFromCodeAuthzObject, below;
    * a disallowed level: ERROR_ACCESS_DISABLED_BY_POLICY; another failure:
      the status as a Win32 error (BaseSetLastNTError).
  The level objects are Windows XP's five, whatever the policy in the
  registry says: SaferpEnforceDefaultLevelDefinitions writes their token
  definitions into every level object it loads (and refuses any other level
  id), so the definitions below are all there is:
    FULLYTRUSTED  nothing taken away;
    NORMALUSER    privileges: all but SeChangeNotifyPrivilege
                  (DISABLE_MAX_PRIVILEGE); deny-only: Administrators, Power
                  Users and, in any domain, Domain Admins, Cert Publishers,
                  Schema Admins, Enterprise Admins, Group Policy Creator
                  Owners (S-1-5-21-*-512/517/518/519/520); owner: the user;
    CONSTRAINED   NORMALUSER's, and restricting SIDs: every group of the
                  token but those seven (and the user), plus RESTRICTED
                  (S-1-5-12); Safer flags 0x04000000;
    UNTRUSTED     privileges as NORMALUSER; deny-only: every group but
                  Everyone, INTERACTIVE, the user, Authenticated Users and
                  Users; restricting SIDs: RESTRICTED, Everyone, INTERACTIVE,
                  Authenticated Users, Users; Safer flags 0x03000000;
    DISALLOWED    no token at all (ERROR_ACCESS_DISABLED_BY_POLICY).
  __CodeAuthzpComputeAccessTokenFromCodeAuthzObject:
    * no InAccessToken: the thread's token, else the process's (READ_CONTROL
      | TOKEN_QUERY | TOKEN_DUPLICATE);
    * the Safer flags reported with SAFER_TOKEN_WANT_FLAGS: the level's, with
      SAFER_POLICY_SANDBOX_INERT (0x20000) when SAFER_TOKEN_MAKE_INERT asks
      for an inert token -- which also adds SANDBOX_INERT to the filter flags;
    * a token that is inert already: duplicated as it is (owner: its user),
      or NULL with SAFER_TOKEN_NULL_IF_EQUAL -- no level applied;
    * the SIDs to make deny-only and the restricting SIDs, from the token's
      groups and the level's lists (CodeAuthzpExpandWildcardList,
      CodeAuthzpInvertAndAddSids: a list entry matches a SID exactly, or a
      domain SID by its first numbers and its last -- S-1-5-21-*-512; the
      principal-self SID S-1-5-10 stands for the token's user);
    * the token of the system or of a service (IsSystemProcessOrService:
      LocalSystem or SERVICE among its enabled groups) gets no restriction;
      nor does a token for which the level has none to make -- then
      SAFER_TOKEN_NULL_IF_EQUAL answers NULL;
    * CreateRestrictedToken; with SAFER_TOKEN_NULL_IF_EQUAL (and no inert
      token asked for) NtCompareTokens: an equal token answers NULL;
    * the new token, duplicated as a primary token (OBJ_INHERIT, owner its
      user; again without the owner if the kernel refuses it), gets two ACEs
      in its default DACL -- GENERIC_ALL for its user and, for a level below
      NORMALUSER, for RESTRICTED (CodeAuthzpModifyTokenPermissions) -- and
      its user as owner (CodeAuthzpModifyTokenOwner).
  The system's or a service's token, with no level restrictions, is
  duplicated and given its user as owner.

  ON WINDOWS 2000
  ---------------
  The same code over Windows 2000's own services: CreateRestrictedToken
  (Windows 2000's, which passes its flags to NtFilterToken), NtDuplicateToken,
  NtSetInformationToken, and NtCompareTokens -- Windows XP's, which ExNtdll
  brings (exntdll_comparetokens.c). Two things the Windows 2000 kernel does
  not have:
    * a token's inert mark (TokenSandBoxInert): Windows 2000's
      NtQueryInformationToken does not know the class, so -- as Windows XP's
      code treats a failed query -- no token is inert here, and every level's
      restrictions apply as they do to an unmarked token on Windows XP;
      COMPARE_ONLY, which Windows XP fails when the query fails, takes the
      same view. (ExAdvapi's GetTokenInformation answers TokenSandBoxInert with
      1 for every token -- exadvapi_token.c: whether Software Restriction
      Policy is applied to the token, which on Windows 2000 it never is. Safer
      itself asks the kernel for the token's own mark, as Windows XP's does.)
    * SANDBOX_INERT among NtFilterToken's flags: Windows 2000's kernel
      ignores it (it acts on DISABLE_MAX_PRIVILEGE only), so an inert token
      asked for is the same token without the mark nothing on Windows 2000
      would read.
  Three places where Windows XP's code goes wrong are not copied:
    * it dereferences a token's default DACL without checking it, so a token
      with none ends the program there; here that token's computation fails
      with STATUS_UNSUCCESSFUL;
    * with no OutAccessToken it fails with STATUS_ACCESS_VIOLATION -- and
      closes the caller's InAccessToken handle on its way out; here the
      caller's handle is left alone;
    * where it fails with the duplicated system token still in
      *OutAccessToken (its owner could not be set), that token is closed
      here and *OutAccessToken cleared.

  Every SID is built from fixed numbers, so the definitions are the same on
  every language of Windows 2000.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Win32 and native declarations.
---------------------------------------------------------------------------*/
typedef struct _EXS_SID_AND_ATTRIBUTES {
    PVOID Sid;
    DWORD Attributes;
} EXS_SID_AND_ATTRIBUTES;

typedef struct _EXS_TOKEN_GROUPS {             /* TOKEN_GROUPS, TokenRestrictedSids */
    DWORD                  GroupCount;
    EXS_SID_AND_ATTRIBUTES Groups[1];
} EXS_TOKEN_GROUPS;

typedef struct _EXS_ACL {                      /* the ACL header */
    BYTE AclRevision;
    BYTE Sbz1;
    WORD AclSize;
    WORD AceCount;
    WORD Sbz2;
} EXS_ACL;

typedef struct _EXS_SECURITY_DESCRIPTOR {      /* an absolute security descriptor */
    BYTE  Revision;
    BYTE  Sbz1;
    WORD  Control;
    PVOID Owner;
    PVOID Group;
    PVOID Sacl;
    PVOID Dacl;
} EXS_SECURITY_DESCRIPTOR;

typedef struct _EXS_SECURITY_QUALITY_OF_SERVICE {
    DWORD Length;
    DWORD ImpersonationLevel;
    BYTE  ContextTrackingMode;
    BYTE  EffectiveOnly;
    WORD  Padding;
} EXS_SECURITY_QUALITY_OF_SERVICE;

typedef struct _EXS_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXS_UNICODE_STRING;

typedef struct _EXS_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXS_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXS_OBJECT_ATTRIBUTES;

typedef struct _EXS_KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    BYTE  Data[4];
} EXS_KEY_VALUE_PARTIAL_INFORMATION;

__declspec(dllimport) BOOL   WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, LPVOID information,
                                                        DWORD length, PDWORD returnLength);
__declspec(dllimport) BOOL   WINAPI DuplicateToken(HANDLE token, DWORD impersonationLevel, HANDLE *newToken);
__declspec(dllimport) BOOL   WINAPI CheckTokenMembership(HANDLE token, PVOID sid, PBOOL isMember);
__declspec(dllimport) BOOL   WINAPI CreateRestrictedToken(HANDLE existingToken, DWORD flags, DWORD disableSidCount,
                                                          EXS_SID_AND_ATTRIBUTES *sidsToDisable,
                                                          DWORD deletePrivilegeCount, PVOID privilegesToDelete,
                                                          DWORD restrictedSidCount,
                                                          EXS_SID_AND_ATTRIBUTES *sidsToRestrict, HANDLE *newToken);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID block);

typedef NTSTATUS (WINAPI *PFN_NtQueryInformationToken)(HANDLE token, ULONG informationClass, PVOID information,
                                                       ULONG length, PULONG returnLength);
typedef NTSTATUS (WINAPI *PFN_NtSetInformationToken)(HANDLE token, ULONG informationClass, PVOID information,
                                                     ULONG length);
typedef NTSTATUS (WINAPI *PFN_NtDuplicateToken)(HANDLE existingToken, ULONG desiredAccess,
                                                EXS_OBJECT_ATTRIBUTES *objectAttributes, BOOLEAN effectiveOnly,
                                                ULONG tokenType, HANDLE *newToken);
typedef NTSTATUS (WINAPI *PFN_NtOpenThreadToken)(HANDLE thread, ULONG desiredAccess, BOOLEAN openAsSelf,
                                                 HANDLE *token);
typedef NTSTATUS (WINAPI *PFN_NtOpenProcessToken)(HANDLE process, ULONG desiredAccess, HANDLE *token);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);
typedef NTSTATUS (WINAPI *PFN_NtCompareTokens)(HANDLE firstToken, HANDLE secondToken, BOOLEAN *equal);
typedef NTSTATUS (WINAPI *PFN_NtOpenKey)(HANDLE *key, ULONG desiredAccess, EXS_OBJECT_ATTRIBUTES *objectAttributes);
typedef NTSTATUS (WINAPI *PFN_NtQueryValueKey)(HANDLE key, EXS_UNICODE_STRING *valueName, ULONG informationClass,
                                               PVOID information, ULONG length, PULONG resultLength);
typedef BOOLEAN  (WINAPI *PFN_RtlEqualSid)(PVOID firstSid, PVOID secondSid);
typedef ULONG    (WINAPI *PFN_RtlLengthSid)(PVOID sid);
typedef NTSTATUS (WINAPI *PFN_RtlCreateSecurityDescriptor)(EXS_SECURITY_DESCRIPTOR *descriptor, ULONG revision);
typedef NTSTATUS (WINAPI *PFN_RtlSetOwnerSecurityDescriptor)(EXS_SECURITY_DESCRIPTOR *descriptor, PVOID owner,
                                                             BOOLEAN ownerDefaulted);
typedef NTSTATUS (WINAPI *PFN_RtlAddAccessAllowedAceEx)(EXS_ACL *acl, ULONG aceRevision, ULONG aceFlags,
                                                        ULONG accessMask, PVOID sid);

/* The native routines, resolved once (ExCore reads them from ntdll). */
typedef struct _EXS_NATIVE {
    PFN_NtQueryInformationToken       QueryInformationToken;
    PFN_NtSetInformationToken         SetInformationToken;
    PFN_NtDuplicateToken              DuplicateToken;
    PFN_NtOpenThreadToken             OpenThreadToken;
    PFN_NtOpenProcessToken            OpenProcessToken;
    PFN_NtClose                       Close;
    PFN_NtCompareTokens               CompareTokens;
    PFN_NtOpenKey                     OpenKey;
    PFN_NtQueryValueKey               QueryValueKey;
    PFN_RtlEqualSid                   EqualSid;
    PFN_RtlLengthSid                  LengthSid;
    PFN_RtlCreateSecurityDescriptor   CreateSecurityDescriptor;
    PFN_RtlSetOwnerSecurityDescriptor SetOwnerSecurityDescriptor;
    PFN_RtlAddAccessAllowedAceEx      AddAccessAllowedAceEx;
} EXS_NATIVE;

/*---------------------------------------------------------------------------
  Constants (winnt.h, winsafer.h, ntstatus.h), by their documented values.
---------------------------------------------------------------------------*/
#define STATUS_SUCCESS_                 ((NTSTATUS)0x00000000)
#define STATUS_UNSUCCESSFUL_            ((NTSTATUS)0xC0000001)
#define STATUS_INVALID_INFO_CLASS_      ((NTSTATUS)0xC0000003)
#define STATUS_ACCESS_VIOLATION_        ((NTSTATUS)0xC0000005)
#define STATUS_INVALID_HANDLE_          ((NTSTATUS)0xC0000008)
#define STATUS_NO_MEMORY_               ((NTSTATUS)0xC0000017)
#define STATUS_BUFFER_TOO_SMALL_        ((NTSTATUS)0xC0000023)
#define STATUS_INVALID_OWNER_           ((NTSTATUS)0xC000005A)
#define STATUS_PROCEDURE_NOT_FOUND_     ((NTSTATUS)0xC000007A)
#define NT_SUCCESS_(status)             ((NTSTATUS)(status) >= 0)
/* Windows XP's engine reports a disallowed level with this value, which
   SaferComputeTokenFromLevel turns into ERROR_ACCESS_DISABLED_BY_POLICY. */
#define EXS_STATUS_LEVEL_DISALLOWED     ((NTSTATUS)0xFFFFFFFF)
#define ERROR_ACCESS_DISABLED_BY_POLICY_ 1260u

/* SaferComputeTokenFromLevel's flags. */
#define SAFER_TOKEN_NULL_IF_EQUAL_      0x00000001u
#define SAFER_TOKEN_COMPARE_ONLY_       0x00000002u
#define SAFER_TOKEN_MAKE_INERT_         0x00000004u
#define SAFER_TOKEN_WANT_FLAGS_         0x00000008u
/* The Safer flag of an inert token, reported with SAFER_TOKEN_WANT_FLAGS. */
#define SAFER_POLICY_SANDBOX_INERT_     0x00020000u

/* The levels. */
#define SAFER_LEVELID_DISALLOWED_       0x00000u
#define SAFER_LEVELID_UNTRUSTED_        0x01000u
#define SAFER_LEVELID_CONSTRAINED_      0x10000u
#define SAFER_LEVELID_NORMALUSER_       0x20000u
#define SAFER_LEVELID_FULLYTRUSTED_     0x40000u

/* CreateRestrictedToken's flags. */
#define DISABLE_MAX_PRIVILEGE_          0x00000001u
#define SANDBOX_INERT_                  0x00000002u

/* Tokens. */
#define TOKEN_ALL_ACCESS_               0x000F01FFu
#define TOKEN_OPEN_ACCESS               0x0002000Au  /* READ_CONTROL | TOKEN_QUERY | TOKEN_DUPLICATE */
#define TOKEN_PRIMARY_                  1u
#define TOKEN_IMPERSONATION_            2u
#define SECURITY_ANONYMOUS_             0u
#define SECURITY_IMPERSONATION_         2u
#define SECURITY_DYNAMIC_TRACKING_      1u
#define OBJ_INHERIT_                    0x00000002u
#define SECURITY_DESCRIPTOR_REVISION_   1u
#define ACL_REVISION_                   2u
#define INHERITABLE_ACE_FLAGS           0x03u        /* OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE */
#define GENERIC_ALL_                    0x10000000u
#define SE_GROUP_ENABLED_               0x00000004u
#define CURRENT_PROCESS_PSEUDO_HANDLE   ((HANDLE)(LONG_PTR)-1)
#define CURRENT_THREAD_PSEUDO_HANDLE    ((HANDLE)(LONG_PTR)-2)

/* TOKEN_INFORMATION_CLASS values. */
#define TOKEN_USER_CLASS                1
#define TOKEN_GROUPS_CLASS              2
#define TOKEN_PRIVILEGES_CLASS          3
#define TOKEN_OWNER_CLASS               4
#define TOKEN_DEFAULT_DACL_CLASS        6
#define TOKEN_TYPE_CLASS                8
#define TOKEN_RESTRICTED_SIDS_CLASS     11
#define TOKEN_SANDBOX_INERT_CLASS       15

#define KEY_VALUE_PARTIAL_INFORMATION_CLASS 2
#define REG_DWORD_                      4u
/* KEY_QUERY_VALUE | KEY_SET_VALUE: the access Windows XP opens the Safe Mode
   key with, so a caller who may not change the key reads Safer as enabled,
   as on Windows XP. */
#define EXS_SAFEBOOT_KEY_ACCESS         0x0003u

/* A token query starts with Windows XP's 128 bytes and grows as asked. */
#define TOKEN_QUERY_FIRST_SIZE          0x80u

/*---------------------------------------------------------------------------
  The SIDs of the definitions: built from fixed numbers, never allocated.
---------------------------------------------------------------------------*/
typedef struct _EXS_FIXED_SID {               /* a SID of up to two sub-authorities */
    BYTE  Revision;
    BYTE  SubAuthorityCount;
    BYTE  IdentifierAuthority[6];
    DWORD SubAuthority[2];
} EXS_FIXED_SID;

#define EXS_WORLD_AUTHORITY  { 0, 0, 0, 0, 0, 1 }
#define EXS_NT_AUTHORITY     { 0, 0, 0, 0, 0, 5 }

static const EXS_FIXED_SID kSidEveryone            = { 1, 1, EXS_WORLD_AUTHORITY, { 0, 0 } };    /* S-1-1-0 */
static const EXS_FIXED_SID kSidInteractive         = { 1, 1, EXS_NT_AUTHORITY, { 4, 0 } };       /* S-1-5-4 */
static const EXS_FIXED_SID kSidService             = { 1, 1, EXS_NT_AUTHORITY, { 6, 0 } };       /* S-1-5-6 */
static const EXS_FIXED_SID kSidPrincipalSelf       = { 1, 1, EXS_NT_AUTHORITY, { 10, 0 } };      /* S-1-5-10 */
static const EXS_FIXED_SID kSidAuthenticatedUsers  = { 1, 1, EXS_NT_AUTHORITY, { 11, 0 } };      /* S-1-5-11 */
static const EXS_FIXED_SID kSidRestrictedCode      = { 1, 1, EXS_NT_AUTHORITY, { 12, 0 } };      /* S-1-5-12 */
static const EXS_FIXED_SID kSidLocalSystem         = { 1, 1, EXS_NT_AUTHORITY, { 18, 0 } };      /* S-1-5-18 */
static const EXS_FIXED_SID kSidAdministrators      = { 1, 2, EXS_NT_AUTHORITY, { 32, 544 } };    /* S-1-5-32-544 */
static const EXS_FIXED_SID kSidUsers               = { 1, 2, EXS_NT_AUTHORITY, { 32, 545 } };    /* S-1-5-32-545 */
static const EXS_FIXED_SID kSidPowerUsers          = { 1, 2, EXS_NT_AUTHORITY, { 32, 547 } };    /* S-1-5-32-547 */
/* Domain groups, by their relative ids: S-1-5-21-<any domain>-<rid>. */
static const EXS_FIXED_SID kSidDomainAdmins        = { 1, 2, EXS_NT_AUTHORITY, { 21, 512 } };
static const EXS_FIXED_SID kSidCertPublishers      = { 1, 2, EXS_NT_AUTHORITY, { 21, 517 } };
static const EXS_FIXED_SID kSidSchemaAdmins        = { 1, 2, EXS_NT_AUTHORITY, { 21, 518 } };
static const EXS_FIXED_SID kSidEnterpriseAdmins    = { 1, 2, EXS_NT_AUTHORITY, { 21, 519 } };
static const EXS_FIXED_SID kSidPolicyCreatorOwners = { 1, 2, EXS_NT_AUTHORITY, { 21, 520 } };

/* An entry of a level's SID list: a SID matched exactly, or a domain SID
   matched by its first `wildcardPosition` sub-authorities and its last ones
   (AUTHZ_WILDCARD_SID). */
#define EXS_EXACT_SID  0xFFFFFFFFu
typedef struct _EXS_WILDCARD_SID {
    const EXS_FIXED_SID *sid;
    DWORD                wildcardPosition;
} EXS_WILDCARD_SID;

/* NORMALUSER's and CONSTRAINED's SIDs made deny-only. */
static const EXS_WILDCARD_SID kAdministrativeGroups[] = {
    { &kSidAdministrators, EXS_EXACT_SID }, { &kSidPowerUsers, EXS_EXACT_SID },
    { &kSidDomainAdmins, 1 }, { &kSidCertPublishers, 1 }, { &kSidSchemaAdmins, 1 },
    { &kSidEnterpriseAdmins, 1 }, { &kSidPolicyCreatorOwners, 1 },
};
/* CONSTRAINED's groups left out of the restricting SIDs. */
static const EXS_WILDCARD_SID kConstrainedUnrestrictedGroups[] = {
    { &kSidPrincipalSelf, EXS_EXACT_SID }, { &kSidAdministrators, EXS_EXACT_SID },
    { &kSidPowerUsers, EXS_EXACT_SID }, { &kSidDomainAdmins, 1 }, { &kSidCertPublishers, 1 },
    { &kSidSchemaAdmins, 1 }, { &kSidEnterpriseAdmins, 1 }, { &kSidPolicyCreatorOwners, 1 },
};
static EXS_SID_AND_ATTRIBUTES kConstrainedAddedRestrictingSids[] = {
    { (PVOID)&kSidRestrictedCode, 0 },
};
/* UNTRUSTED's groups that stay usable; every other group is made deny-only. */
static const EXS_WILDCARD_SID kUntrustedKeptGroups[] = {
    { &kSidEveryone, EXS_EXACT_SID }, { &kSidInteractive, EXS_EXACT_SID }, { &kSidPrincipalSelf, EXS_EXACT_SID },
    { &kSidAuthenticatedUsers, EXS_EXACT_SID }, { &kSidUsers, EXS_EXACT_SID },
};
static EXS_SID_AND_ATTRIBUTES kUntrustedRestrictingSids[] = {
    { (PVOID)&kSidRestrictedCode, 0 }, { (PVOID)&kSidEveryone, 0 }, { (PVOID)&kSidInteractive, 0 },
    { (PVOID)&kSidAuthenticatedUsers, 0 }, { (PVOID)&kSidUsers, 0 },
};

#define EXS_COUNT(array) (sizeof(array) / sizeof((array)[0]))

/* One level's token definition: the fields of Windows XP's level object that
   SaferpEnforceDefaultLevelDefinitions writes (no level of Windows XP's
   five has privileges of its own to delete or invert). */
typedef struct _EXS_LEVEL_DEFINITION {
    DWORD                         levelId;
    BOOL                          disallowed;
    BOOL                          disableMaxPrivilege;
    const EXS_FIXED_SID          *defaultOwner;           /* principal self: the token's user */
    DWORD                         saferFlags;
    BOOL                          invertDisabledSids;     /* disable every group the list does NOT name */
    ULONG                         disabledSidCount;
    const EXS_WILDCARD_SID       *disabledSids;
    ULONG                         unrestrictedGroupCount; /* restricting: every group but these ... */
    const EXS_WILDCARD_SID       *unrestrictedGroups;
    ULONG                         addedRestrictingSidCount; /* ... plus these (or these alone) */
    EXS_SID_AND_ATTRIBUTES       *addedRestrictingSids;
} EXS_LEVEL_DEFINITION;

static const EXS_LEVEL_DEFINITION kLevelDefinitions[] = {
    { SAFER_LEVELID_FULLYTRUSTED_, FALSE, FALSE, NULL, 0,
      FALSE, 0, NULL, 0, NULL, 0, NULL },
    { SAFER_LEVELID_NORMALUSER_, FALSE, TRUE, &kSidPrincipalSelf, 0,
      FALSE, EXS_COUNT(kAdministrativeGroups), kAdministrativeGroups, 0, NULL, 0, NULL },
    { SAFER_LEVELID_CONSTRAINED_, FALSE, TRUE, &kSidPrincipalSelf, 0x04000000u,
      FALSE, EXS_COUNT(kAdministrativeGroups), kAdministrativeGroups,
      EXS_COUNT(kConstrainedUnrestrictedGroups), kConstrainedUnrestrictedGroups,
      EXS_COUNT(kConstrainedAddedRestrictingSids), kConstrainedAddedRestrictingSids },
    { SAFER_LEVELID_UNTRUSTED_, FALSE, TRUE, &kSidPrincipalSelf, 0x03000000u,
      TRUE, EXS_COUNT(kUntrustedKeptGroups), kUntrustedKeptGroups,
      0, NULL, EXS_COUNT(kUntrustedRestrictingSids), kUntrustedRestrictingSids },
    { SAFER_LEVELID_DISALLOWED_, TRUE, FALSE, NULL, 0,
      FALSE, 0, NULL, 0, NULL, 0, NULL },
};

/* From exadvapi_safer.c: the level a live handle was created for. */
BOOL ExAdvapiSaferLevelOfHandle(HANDLE hLevelHandle, DWORD *levelId);

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static BOOL ExsResolveNative(EXS_NATIVE *native)
{
    native->QueryInformationToken      = (PFN_NtQueryInformationToken)ExCoreGetNtRoutine("NtQueryInformationToken");
    native->SetInformationToken        = (PFN_NtSetInformationToken)ExCoreGetNtRoutine("NtSetInformationToken");
    native->DuplicateToken             = (PFN_NtDuplicateToken)ExCoreGetNtRoutine("NtDuplicateToken");
    native->OpenThreadToken            = (PFN_NtOpenThreadToken)ExCoreGetNtRoutine("NtOpenThreadToken");
    native->OpenProcessToken           = (PFN_NtOpenProcessToken)ExCoreGetNtRoutine("NtOpenProcessToken");
    native->Close                      = (PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    native->CompareTokens              = (PFN_NtCompareTokens)ExCoreGetNtRoutine("NtCompareTokens");
    native->OpenKey                    = (PFN_NtOpenKey)ExCoreGetNtRoutine("NtOpenKey");
    native->QueryValueKey              = (PFN_NtQueryValueKey)ExCoreGetNtRoutine("NtQueryValueKey");
    native->EqualSid                   = (PFN_RtlEqualSid)ExCoreGetNtRoutine("RtlEqualSid");
    native->LengthSid                  = (PFN_RtlLengthSid)ExCoreGetNtRoutine("RtlLengthSid");
    native->CreateSecurityDescriptor   = (PFN_RtlCreateSecurityDescriptor)ExCoreGetNtRoutine("RtlCreateSecurityDescriptor");
    native->SetOwnerSecurityDescriptor = (PFN_RtlSetOwnerSecurityDescriptor)ExCoreGetNtRoutine("RtlSetOwnerSecurityDescriptor");
    native->AddAccessAllowedAceEx      = (PFN_RtlAddAccessAllowedAceEx)ExCoreGetNtRoutine("RtlAddAccessAllowedAceEx");
    /* NtCompareTokens is checked where it is needed: everything else is in
       every Windows 2000 ntdll */
    return native->QueryInformationToken != NULL && native->SetInformationToken != NULL &&
           native->DuplicateToken != NULL && native->OpenThreadToken != NULL && native->OpenProcessToken != NULL &&
           native->Close != NULL && native->OpenKey != NULL && native->QueryValueKey != NULL &&
           native->EqualSid != NULL && native->LengthSid != NULL && native->CreateSecurityDescriptor != NULL &&
           native->SetOwnerSecurityDescriptor != NULL && native->AddAccessAllowedAceEx != NULL;
}

static PVOID ExsAllocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), 0, bytes); }
static void  ExsFree(PVOID block)      { if (block != NULL) HeapFree(GetProcessHeap(), 0, block); }

static void ExsCopyBytes(BYTE *target, const BYTE *source, ULONG count)
{
    ULONG i;
    for (i = 0; i < count; i++) target[i] = source[i];
}

/* CodeAuthzpGetTokenInformation: one class of a token, in a heap block the
   caller frees; NULL on any failure. */
static PVOID ExsGetTokenInformation(const EXS_NATIVE *native, HANDLE token, ULONG informationClass)
{
    ULONG    needed = 0;
    NTSTATUS status;
    PVOID    information;

    if (token == NULL) return NULL;
    information = ExsAllocate(TOKEN_QUERY_FIRST_SIZE);
    if (information == NULL) return NULL;
    status = native->QueryInformationToken(token, informationClass, information, TOKEN_QUERY_FIRST_SIZE, &needed);
    if (status == STATUS_BUFFER_TOO_SMALL_) {
        ExsFree(information);
        information = ExsAllocate(needed);
        if (information == NULL) return NULL;
        status = native->QueryInformationToken(token, informationClass, information, needed, &needed);
    }
    if (!NT_SUCCESS_(status)) {
        ExsFree(information);
        return NULL;
    }
    return information;
}

/* Whether the kernel has marked the token inert. Windows 2000's kernel keeps
   no such mark (the class is unknown to it): not inert. Any other failure is
   the query's failure. */
static NTSTATUS ExsTokenIsInert(const EXS_NATIVE *native, HANDLE token, BOOL *inert)
{
    ULONG    value = 0, returned = 0;
    NTSTATUS status;

    *inert = FALSE;
    if (token == NULL) return STATUS_INVALID_HANDLE_;
    status = native->QueryInformationToken(token, TOKEN_SANDBOX_INERT_CLASS, &value, sizeof(value), &returned);
    if (status == STATUS_INVALID_INFO_CLASS_) return STATUS_SUCCESS_;
    if (!NT_SUCCESS_(status)) return status;
    *inert = (value != 0);
    return status;
}

/* IsSystemProcessOrService: LocalSystem, or SERVICE, among the token's
   enabled groups (an impersonation copy of a primary token is checked). */
static BOOL ExsIsSystemProcessOrService(const EXS_NATIVE *native, HANDLE token)
{
    DWORD  tokenType = 0, returned = 0;
    HANDLE checked = token, duplicate = NULL;
    BOOL   isMember = FALSE, answer;

    if (!GetTokenInformation(token, TOKEN_TYPE_CLASS, &tokenType, sizeof(tokenType), &returned)) return FALSE;
    if (tokenType != TOKEN_IMPERSONATION_) {
        if (!DuplicateToken(token, SECURITY_IMPERSONATION_, &duplicate)) return FALSE;
        checked = duplicate;
    }
    if (CheckTokenMembership(checked, (PVOID)&kSidLocalSystem, &isMember) && isMember == TRUE) {
        answer = TRUE;
    } else if (CheckTokenMembership(checked, (PVOID)&kSidService, &isMember)) {
        answer = isMember;
    } else {
        answer = FALSE;
    }
    if (duplicate != NULL) native->Close(duplicate);
    return answer;
}

/* CodeAuthzpCompareWildcardSidWithSid. */
static BOOL ExsWildcardMatches(const EXS_NATIVE *native, const EXS_WILDCARD_SID *entry, PVOID sid)
{
    const BYTE  *pattern = (const BYTE *)entry->sid;
    const BYTE  *candidate = (const BYTE *)sid;
    const DWORD *patternSubs = entry->sid->SubAuthority;
    const DWORD *candidateSubs = (const DWORD *)(candidate + 8);
    ULONG        patternCount, candidateCount, offset, i;

    if (entry->wildcardPosition == EXS_EXACT_SID) return native->EqualSid((PVOID)entry->sid, sid);
    if (pattern[0] != candidate[0]) return FALSE;                       /* revision */
    for (i = 2; i < 8; i++)
        if (pattern[i] != candidate[i]) return FALSE;                   /* identifier authority */
    patternCount = pattern[1];
    candidateCount = candidate[1];
    if (candidateCount < patternCount) return FALSE;
    for (i = 0; i < entry->wildcardPosition && i < patternCount; i++)   /* the leading numbers */
        if (patternSubs[i] != candidateSubs[i]) return FALSE;
    offset = candidateCount - patternCount;                             /* the trailing ones */
    for (i = entry->wildcardPosition; i < patternCount; i++)
        if (patternSubs[i] != candidateSubs[i + offset]) return FALSE;
    return TRUE;
}

/* CodeAuthzpSidInWildcardList: the principal-self SID stands for the user. */
static BOOL ExsSidInWildcardList(const EXS_NATIVE *native, const EXS_WILDCARD_SID *list, ULONG count,
                                 PVOID userSid, PVOID sid)
{
    PVOID self = (PVOID)&kSidPrincipalSelf;
    ULONG i;

    if (list == NULL || count == 0) return FALSE;
    if (userSid != NULL && native->EqualSid(self, sid)) sid = userSid;
    for (i = 0; i < count; i++) {
        if (userSid != NULL && list[i].wildcardPosition == EXS_EXACT_SID &&
            native->EqualSid(self, (PVOID)list[i].sid)) {
            if (native->EqualSid(userSid, sid)) return TRUE;
            continue;
        }
        if (ExsWildcardMatches(native, &list[i], sid)) return TRUE;
    }
    return FALSE;
}

/* CodeAuthzpSidInSidAndAttributes: the principal-self SID stands for the
   user on both sides; with onlyEnabled, a group that is not enabled is not
   counted. */
static BOOL ExsSidInSidAndAttributes(const EXS_NATIVE *native, const EXS_SID_AND_ATTRIBUTES *array, ULONG count,
                                     PVOID userSid, PVOID sid, BOOL onlyEnabled)
{
    PVOID self = (PVOID)&kSidPrincipalSelf;
    ULONG i, sidLength;

    if (array == NULL) return FALSE;
    if (userSid != NULL && native->EqualSid(self, sid)) sid = userSid;
    sidLength = 8 + 4 * (ULONG)((const BYTE *)sid)[1];
    for (i = 0; i < count; i++) {
        PVOID entrySid = array[i].Sid;
        if (onlyEnabled && (array[i].Attributes & SE_GROUP_ENABLED_) == 0) continue;
        if (userSid != NULL && native->EqualSid(self, entrySid)) entrySid = userSid;
        if (((const BYTE *)sid)[0] == ((const BYTE *)entrySid)[0] &&
            8 + 4 * (ULONG)((const BYTE *)entrySid)[1] == sidLength) {
            const BYTE *left = (const BYTE *)sid, *right = (const BYTE *)entrySid;
            ULONG k;
            for (k = 0; k < sidLength && left[k] == right[k]; k++) { }
            if (k == sidLength) return TRUE;
        }
    }
    return FALSE;
}

/* The token's groups that a list names (keepMatches) or does not name
   (!keepMatches -- CodeAuthzpInvertAndAddSids), followed by `addCount` more
   SIDs, as one heap block: the SID_AND_ATTRIBUTES array (attributes 0), then
   copies of the SIDs. CodeAuthzpExpandWildcardList is keepMatches with
   nothing added. */
static BOOL ExsSelectGroups(const EXS_NATIVE *native, HANDLE token, PVOID userSid,
                            const EXS_WILDCARD_SID *list, ULONG listCount, BOOL keepMatches,
                            const EXS_SID_AND_ATTRIBUTES *added, ULONG addCount,
                            ULONG *resultCount, EXS_SID_AND_ATTRIBUTES **result)
{
    EXS_TOKEN_GROUPS       *groups;
    EXS_SID_AND_ATTRIBUTES *block;
    BYTE                   *sidArea;
    ULONG                   kept = 0, size = 0, i, entry;

    groups = (EXS_TOKEN_GROUPS *)ExsGetTokenInformation(native, token, TOKEN_GROUPS_CLASS);
    if (groups == NULL) return FALSE;

    /* first pass: which groups stay, and the room they need */
    for (i = 0; i < groups->GroupCount; i++) {
        BOOL named = ExsSidInWildcardList(native, list, listCount, userSid, groups->Groups[i].Sid);
        if (named == keepMatches) {
            groups->Groups[kept++] = groups->Groups[i];               /* compact, as Windows XP's memmove does */
            size += 8 + native->LengthSid(groups->Groups[i].Sid);
        }
    }
    for (i = 0; i < addCount; i++) size += 8 + native->LengthSid(added[i].Sid);

    block = (EXS_SID_AND_ATTRIBUTES *)ExsAllocate(size);
    if (block == NULL) {
        ExsFree(groups);
        return FALSE;
    }
    sidArea = (BYTE *)(block + kept + addCount);
    for (entry = 0; entry < kept + addCount; entry++) {
        PVOID sid = entry < kept ? groups->Groups[entry].Sid : added[entry - kept].Sid;
        ULONG length = native->LengthSid(sid);
        ExsCopyBytes(sidArea, (const BYTE *)sid, length);
        block[entry].Sid = sidArea;
        block[entry].Attributes = 0;
        sidArea += length;
    }
    ExsFree(groups);
    *resultCount = kept + addCount;
    *result = block;
    return TRUE;
}

/* The SIDs a level makes deny-only. */
static BOOL ExsDisabledSids(const EXS_NATIVE *native, const EXS_LEVEL_DEFINITION *level, HANDLE token,
                            PVOID userSid, ULONG *count, EXS_SID_AND_ATTRIBUTES **sids, BOOL *owned)
{
    *count = 0;
    *sids = NULL;
    *owned = FALSE;
    if (level->invertDisabledSids) {
        if (!ExsSelectGroups(native, token, userSid, level->disabledSids, level->disabledSidCount, FALSE,
                             NULL, 0, count, sids))
            return FALSE;
        *owned = TRUE;
    } else if (level->disabledSidCount != 0 && level->disabledSids != NULL) {
        if (!ExsSelectGroups(native, token, userSid, level->disabledSids, level->disabledSidCount, TRUE,
                             NULL, 0, count, sids))
            return FALSE;
        *owned = TRUE;
    }
    return TRUE;
}

/* The restricting SIDs a level gives. */
static BOOL ExsRestrictingSids(const EXS_NATIVE *native, const EXS_LEVEL_DEFINITION *level, HANDLE token,
                               PVOID userSid, ULONG *count, EXS_SID_AND_ATTRIBUTES **sids, BOOL *owned)
{
    *owned = FALSE;
    if (level->unrestrictedGroupCount != 0) {
        if (!ExsSelectGroups(native, token, userSid, level->unrestrictedGroups, level->unrestrictedGroupCount,
                             FALSE, level->addedRestrictingSids, level->addedRestrictingSidCount, count, sids))
            return FALSE;
        *owned = TRUE;
        return TRUE;
    }
    *count = level->addedRestrictingSidCount;
    *sids = level->addedRestrictingSids;
    return TRUE;
}

/* A primary copy of a token whose owner is `owner` (OBJ_INHERIT, as Windows
   XP's); again without the owner when the kernel refuses it, if asked. */
static NTSTATUS ExsDuplicatePrimary(const EXS_NATIVE *native, HANDLE token, PVOID owner, BOOL retryWithoutOwner,
                                    HANDLE *duplicate)
{
    EXS_SECURITY_DESCRIPTOR         descriptor;
    EXS_SECURITY_QUALITY_OF_SERVICE quality;
    EXS_OBJECT_ATTRIBUTES           attributes;
    NTSTATUS                        status;

    status = native->CreateSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION_);
    if (!NT_SUCCESS_(status)) return status;
    status = native->SetOwnerSecurityDescriptor(&descriptor, owner, FALSE);
    if (!NT_SUCCESS_(status)) return status;
    quality.Length = 12;
    quality.ImpersonationLevel = SECURITY_ANONYMOUS_;
    quality.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING_;
    quality.EffectiveOnly = FALSE;
    quality.Padding = 0;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = NULL;
    attributes.Attributes = OBJ_INHERIT_;
    attributes.SecurityDescriptor = &descriptor;
    attributes.SecurityQualityOfService = &quality;
    status = native->DuplicateToken(token, TOKEN_ALL_ACCESS_, &attributes, FALSE, TOKEN_PRIMARY_, duplicate);
    if (status == STATUS_INVALID_OWNER_ && retryWithoutOwner) {
        attributes.SecurityDescriptor = NULL;
        status = native->DuplicateToken(token, TOKEN_ALL_ACCESS_, &attributes, FALSE, TOKEN_PRIMARY_, duplicate);
    }
    return status;
}

/* CodeAuthzpModifyTokenOwner. */
static NTSTATUS ExsSetTokenOwner(const EXS_NATIVE *native, HANDLE token, PVOID owner)
{
    if (token == NULL || owner == NULL) return (NTSTATUS)0xC000000D;    /* STATUS_INVALID_PARAMETER */
    return native->SetInformationToken(token, TOKEN_OWNER_CLASS, &owner, sizeof(owner));
}

/* CodeAuthzpModifyTokenPermissions: the token's default DACL with an
   inheritable ACE allowing `firstMask` to `firstSid` and, if given,
   `secondMask` to `secondSid`, appended. */
static NTSTATUS ExsAddDefaultDaclAces(const EXS_NATIVE *native, HANDLE token, PVOID firstSid, ULONG firstMask,
                                      PVOID secondSid, ULONG secondMask)
{
    PVOID    defaultDacl = NULL;     /* TOKEN_DEFAULT_DACL: one ACL pointer */
    EXS_ACL *oldAcl, *newAcl = NULL;
    ULONG    needed = 0, newSize;
    NTSTATUS status;

    status = native->QueryInformationToken(token, TOKEN_DEFAULT_DACL_CLASS, NULL, 0, &needed);
    if (status != STATUS_BUFFER_TOO_SMALL_) return NT_SUCCESS_(status) ? STATUS_UNSUCCESSFUL_ : status;
    defaultDacl = ExsAllocate(needed);
    if (defaultDacl == NULL) return STATUS_NO_MEMORY_;
    status = native->QueryInformationToken(token, TOKEN_DEFAULT_DACL_CLASS, defaultDacl, needed, &needed);
    if (!NT_SUCCESS_(status)) goto done;
    oldAcl = *(EXS_ACL **)defaultDacl;
    if (oldAcl == NULL) {               /* Windows XP dereferences it regardless */
        status = STATUS_UNSUCCESSFUL_;
        goto done;
    }
    newSize = oldAcl->AclSize + native->LengthSid(firstSid) + 8;
    if (secondSid != NULL) newSize += native->LengthSid(secondSid) + 8;
    newAcl = (EXS_ACL *)ExsAllocate(newSize);
    if (newAcl == NULL) {
        status = STATUS_NO_MEMORY_;
        goto done;
    }
    ExsCopyBytes((BYTE *)newAcl, (const BYTE *)oldAcl, oldAcl->AclSize);
    newAcl->AclSize = (WORD)newSize;
    status = native->AddAccessAllowedAceEx(newAcl, ACL_REVISION_, INHERITABLE_ACE_FLAGS, firstMask, firstSid);
    if (NT_SUCCESS_(status) && secondSid != NULL)
        status = native->AddAccessAllowedAceEx(newAcl, ACL_REVISION_, INHERITABLE_ACE_FLAGS, secondMask, secondSid);
    if (NT_SUCCESS_(status)) {
        PVOID newDefault = newAcl;
        status = native->SetInformationToken(token, TOKEN_DEFAULT_DACL_CLASS, &newDefault, sizeof(newDefault));
        if (NT_SUCCESS_(status)) status = STATUS_SUCCESS_;
    }
done:
    ExsFree(newAcl);
    ExsFree(defaultDacl);
    return status;
}

/* IsSaferDisabled: Safer is off when the machine started in Safe Mode. The
   answer is kept for the life of the process, as Windows XP keeps it. */
static BOOL ExsSaferIsDisabled(const EXS_NATIVE *native)
{
    static const WCHAR keyPath[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','A','C','H','I','N','E','\\',
        'S','y','s','t','e','m','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t','\\',
        'C','o','n','t','r','o','l','\\','S','a','f','e','B','o','o','t','\\','O','p','t','i','o','n', 0 };
    static const WCHAR valueName[] = { 'O','p','t','i','o','n','V','a','l','u','e', 0 };
    static LONG volatile answer = -1;            /* -1: not looked at yet */
    EXS_UNICODE_STRING  keyName, value;
    EXS_OBJECT_ATTRIBUTES attributes;
    ULONG               information[(sizeof(EXS_KEY_VALUE_PARTIAL_INFORMATION) + 3) / 4 + 1];
    EXS_KEY_VALUE_PARTIAL_INFORMATION *partial = (EXS_KEY_VALUE_PARTIAL_INFORMATION *)information;
    HANDLE              key = NULL;
    ULONG               returned = 0;
    LONG                disabled = 0;
    NTSTATUS            status;

    if (answer >= 0) return answer != 0;
    keyName.Buffer = (PWSTR)keyPath;
    keyName.Length = (USHORT)(sizeof(keyPath) - sizeof(WCHAR));
    keyName.MaximumLength = (USHORT)sizeof(keyPath);
    value.Buffer = (PWSTR)valueName;
    value.Length = (USHORT)(sizeof(valueName) - sizeof(WCHAR));
    value.MaximumLength = (USHORT)sizeof(valueName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = 0x40;                /* OBJ_CASE_INSENSITIVE */
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (NT_SUCCESS_(native->OpenKey(&key, EXS_SAFEBOOT_KEY_ACCESS, &attributes))) {
        status = native->QueryValueKey(key, &value, KEY_VALUE_PARTIAL_INFORMATION_CLASS, partial,
                                       sizeof(information), &returned);
        native->Close(key);
        if (NT_SUCCESS_(status) && partial->Type == REG_DWORD_ && partial->DataLength == sizeof(DWORD) &&
            *(const DWORD *)partial->Data > 0)
            disabled = 1;
    }
    answer = disabled;
    return disabled != 0;
}

/*---------------------------------------------------------------------------
  __CodeAuthzpComputeAccessTokenFromCodeAuthzObject.
---------------------------------------------------------------------------*/
static NTSTATUS ExsComputeToken(const EXS_NATIVE *native, const EXS_LEVEL_DEFINITION *level, HANDLE inToken,
                                HANDLE *outToken, DWORD flags, DWORD *reportedFlags, DWORD handleSaferFlags)
{
    HANDLE                  token = inToken, restricted = NULL, finished = NULL;
    BOOL                    openedToken = FALSE, isSystem, alreadyInert = FALSE, inertRequested;
    PVOID                  *tokenUser = NULL;        /* TOKEN_USER: its SID first */
    PVOID                   userSid;
    EXS_SID_AND_ATTRIBUTES *disabled = NULL, *restricting = NULL;
    ULONG                   disabledCount = 0, restrictingCount = 0;
    BOOL                    disabledOwned = FALSE, restrictingOwned = FALSE;
    DWORD                   filterFlags, saferFlags;
    NTSTATUS                status;

    if (outToken == NULL) return STATUS_ACCESS_VIOLATION_;
    if (token == NULL) {
        status = native->OpenThreadToken(CURRENT_THREAD_PSEUDO_HANDLE, TOKEN_OPEN_ACCESS, TRUE, &token);
        if (!NT_SUCCESS_(status)) {
            status = native->OpenProcessToken(CURRENT_PROCESS_PSEUDO_HANDLE, TOKEN_OPEN_ACCESS, &token);
            if (!NT_SUCCESS_(status)) return status;
        }
        openedToken = TRUE;
    }

    filterFlags = level->disableMaxPrivilege ? DISABLE_MAX_PRIVILEGE_ : 0;
    saferFlags = level->saferFlags;
    if ((handleSaferFlags & 0xFF000000u) != 0) saferFlags &= 0x00FFFFFFu;
    saferFlags |= handleSaferFlags;
    if ((flags & SAFER_TOKEN_MAKE_INERT_) != 0 || (saferFlags & SAFER_POLICY_SANDBOX_INERT_) != 0) {
        saferFlags |= SAFER_POLICY_SANDBOX_INERT_;
        filterFlags |= SANDBOX_INERT_;
    }
    isSystem = ExsIsSystemProcessOrService(native, token);

    tokenUser = (PVOID *)ExsGetTokenInformation(native, token, TOKEN_USER_CLASS);
    if (tokenUser == NULL) {
        status = STATUS_UNSUCCESSFUL_;
        goto cleanup;
    }
    userSid = tokenUser[0];

    /* a token that is inert already: as it is */
    if (NT_SUCCESS_(ExsTokenIsInert(native, token, &alreadyInert)) && alreadyInert) {
        if ((flags & SAFER_TOKEN_NULL_IF_EQUAL_) != 0) {
            *outToken = NULL;
            status = STATUS_SUCCESS_;
        } else {
            status = ExsDuplicatePrimary(native, token, userSid, FALSE, outToken);
        }
        goto cleanup;
    }
    inertRequested = (filterFlags & SANDBOX_INERT_) != 0;

    if (level->disallowed) {
        status = EXS_STATUS_LEVEL_DISALLOWED;
        goto cleanup;
    }
    if (!ExsDisabledSids(native, level, token, userSid, &disabledCount, &disabled, &disabledOwned) ||
        !ExsRestrictingSids(native, level, token, userSid, &restrictingCount, &restricting, &restrictingOwned)) {
        status = STATUS_UNSUCCESSFUL_;
        goto cleanup;
    }

    if (isSystem ||
        (!inertRequested && disabledCount == 0 && restrictingCount == 0 &&
         (filterFlags & DISABLE_MAX_PRIVILEGE_) == 0)) {
        /* nothing to take away */
        if ((flags & SAFER_TOKEN_NULL_IF_EQUAL_) != 0) {
            *outToken = NULL;
            status = STATUS_SUCCESS_;
            goto cleanup;
        }
        if (isSystem) {
            status = ExsDuplicatePrimary(native, token, userSid, TRUE, outToken);
            if (NT_SUCCESS_(status)) {
                status = ExsSetTokenOwner(native, *outToken, userSid);
                if (!NT_SUCCESS_(status)) {      /* Windows XP leaves the token behind */
                    native->Close(*outToken);
                    *outToken = NULL;
                }
            }
            goto cleanup;
        }
    }

    /* the restricted token */
    if (!CreateRestrictedToken(token, filterFlags, disabledCount, disabled, 0, NULL, restrictingCount, restricting,
                               &restricted)) {
        status = STATUS_UNSUCCESSFUL_;
        goto cleanup;
    }
    if ((flags & SAFER_TOKEN_NULL_IF_EQUAL_) != 0 && !inertRequested) {
        BOOLEAN equal = FALSE;
        if (native->CompareTokens == NULL) {
            status = STATUS_PROCEDURE_NOT_FOUND_;
            goto cleanup;
        }
        status = native->CompareTokens(token, restricted, &equal);
        if (!NT_SUCCESS_(status)) goto cleanup;
        if (equal) {
            *outToken = NULL;
            status = STATUS_SUCCESS_;
            goto cleanup;
        }
    }

    /* the primary token handed out: its default DACL and owner */
    status = ExsDuplicatePrimary(native, restricted, userSid, TRUE, &finished);
    if (!NT_SUCCESS_(status)) goto cleanup;
    native->Close(restricted);
    restricted = finished;
    finished = NULL;
    {
        PVOID owner = (PVOID)level->defaultOwner;
        if (owner != NULL && native->EqualSid(owner, (PVOID)&kSidPrincipalSelf)) owner = userSid;
        status = ExsAddDefaultDaclAces(native, restricted, userSid, GENERIC_ALL_,
                                       level->levelId < SAFER_LEVELID_NORMALUSER_ ? (PVOID)&kSidRestrictedCode : NULL,
                                       GENERIC_ALL_);
        if (NT_SUCCESS_(status) && owner != NULL) status = ExsSetTokenOwner(native, restricted, owner);
    }
    if (NT_SUCCESS_(status)) {
        *outToken = restricted;
        restricted = NULL;
        status = STATUS_SUCCESS_;
    }

cleanup:
    if (restricted != NULL) native->Close(restricted);
    ExsFree(tokenUser);
    if (disabledOwned) ExsFree(disabled);
    if (restrictingOwned) ExsFree(restricting);
    if (status == STATUS_SUCCESS_ && (flags & SAFER_TOKEN_WANT_FLAGS_) != 0 && reportedFlags != NULL)
        *reportedFlags = saferFlags;
    if (openedToken) native->Close(token);
    return status;
}

/*---------------------------------------------------------------------------
  __CodeAuthzpCompareCodeAuthzLevelWithToken: 1 when the level would take
  nothing from the token, -1 when it would.
---------------------------------------------------------------------------*/
static NTSTATUS ExsCompareTokenWithLevel(const EXS_NATIVE *native, const EXS_LEVEL_DEFINITION *level,
                                         HANDLE inToken, LONG *result)
{
    HANDLE                  token = inToken;
    BOOL                    openedToken = FALSE, disabledOwned = FALSE, restrictingOwned = FALSE;
    PVOID                   privileges = NULL;
    PVOID                  *tokenUser = NULL;
    EXS_TOKEN_GROUPS       *groups = NULL, *tokenRestricted = NULL;
    EXS_SID_AND_ATTRIBUTES *disabled = NULL, *restricting = NULL;
    ULONG                   disabledCount = 0, restrictingCount = 0, i;
    NTSTATUS                status = STATUS_SUCCESS_;

    if (result == NULL) return STATUS_ACCESS_VIOLATION_;
    if (token == NULL) {
        status = native->OpenThreadToken(CURRENT_THREAD_PSEUDO_HANDLE, TOKEN_OPEN_ACCESS, TRUE, &token);
        if (!NT_SUCCESS_(status)) {
            status = native->OpenProcessToken(CURRENT_PROCESS_PSEUDO_HANDLE, TOKEN_OPEN_ACCESS, &token);
            if (!NT_SUCCESS_(status)) return status;
        }
        openedToken = TRUE;
        status = STATUS_SUCCESS_;
    }

    if (ExsIsSystemProcessOrService(native, token)) { *result = 1; goto done; }
    if (level->disallowed)                           { *result = -1; goto done; }

    /* the level's own privileges to delete: none of Windows XP's five has
       any, so the token's privileges are only read, as Windows XP reads them */
    privileges = ExsGetTokenInformation(native, token, TOKEN_PRIVILEGES_CLASS);
    tokenUser = (PVOID *)ExsGetTokenInformation(native, token, TOKEN_USER_CLASS);
    if (privileges == NULL || tokenUser == NULL) { status = STATUS_UNSUCCESSFUL_; goto done; }

    /* a group the level would make deny-only, enabled in the token */
    if (!ExsDisabledSids(native, level, token, tokenUser[0], &disabledCount, &disabled, &disabledOwned)) {
        status = STATUS_UNSUCCESSFUL_;
        goto done;
    }
    groups = (EXS_TOKEN_GROUPS *)ExsGetTokenInformation(native, token, TOKEN_GROUPS_CLASS);
    if (groups == NULL) { status = STATUS_UNSUCCESSFUL_; goto done; }
    for (i = 0; i < disabledCount; i++) {
        if (ExsSidInSidAndAttributes(native, groups->Groups, groups->GroupCount, tokenUser[0], disabled[i].Sid, TRUE)) {
            *result = -1;
            goto done;
        }
    }

    /* the restricting SIDs: the token's must all be among the level's */
    if (!ExsRestrictingSids(native, level, token, tokenUser[0], &restrictingCount, &restricting, &restrictingOwned)) {
        status = STATUS_UNSUCCESSFUL_;
        goto done;
    }
    tokenRestricted = (EXS_TOKEN_GROUPS *)ExsGetTokenInformation(native, token, TOKEN_RESTRICTED_SIDS_CLASS);
    if (tokenRestricted == NULL) { status = STATUS_UNSUCCESSFUL_; goto done; }
    if (tokenRestricted->GroupCount == 0) {
        *result = restrictingCount != 0 ? -1 : 1;
        goto done;
    }
    for (i = 0; i < tokenRestricted->GroupCount; i++) {
        if (!ExsSidInSidAndAttributes(native, restricting, restrictingCount, tokenUser[0],
                                      tokenRestricted->Groups[i].Sid, FALSE)) {
            *result = -1;
            goto done;
        }
    }
    *result = 1;

done:
    ExsFree(tokenRestricted);
    ExsFree(groups);
    ExsFree(privileges);
    ExsFree(tokenUser);
    if (disabledOwned) ExsFree(disabled);
    if (restrictingOwned) ExsFree(restricting);
    if (openedToken) native->Close(token);
    return status;
}

/*---------------------------------------------------------------------------
  SaferComputeTokenFromLevel / ComputeAccessTokenFromCodeAuthzLevel.
---------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiSaferComputeTokenFromLevel(HANDLE levelHandle, HANDLE inAccessToken, HANDLE *outAccessToken,
                                               DWORD flags, LPVOID reserved)
{
    EXS_NATIVE                  native;
    const EXS_LEVEL_DEFINITION *level = NULL;
    DWORD                       levelId = 0;
    ULONG                       i;
    NTSTATUS                    status;

    if (!ExsResolveNative(&native)) {
        status = STATUS_PROCEDURE_NOT_FOUND_;
        goto failed;
    }
    if (levelHandle == NULL) {
        status = STATUS_INVALID_HANDLE_;
        goto failed;
    }

    if (ExsSaferIsDisabled(&native)) {
        /* Safe Mode: the token as it is */
        PVOID *tokenUser;
        if ((flags & SAFER_TOKEN_NULL_IF_EQUAL_) != 0) {
            *outAccessToken = NULL;
            return TRUE;
        }
        tokenUser = (PVOID *)ExsGetTokenInformation(&native, inAccessToken, TOKEN_USER_CLASS);
        if (tokenUser == NULL) {
            status = STATUS_UNSUCCESSFUL_;
            goto failed;
        }
        status = ExsDuplicatePrimary(&native, inAccessToken, tokenUser[0], FALSE, outAccessToken);
        ExsFree(tokenUser);
        if (!NT_SUCCESS_(status)) goto failed;
        return TRUE;
    }

    if (ExAdvapiSaferLevelOfHandle(levelHandle, &levelId)) {
        for (i = 0; i < EXS_COUNT(kLevelDefinitions); i++)
            if (kLevelDefinitions[i].levelId == levelId) level = &kLevelDefinitions[i];
    }
    if (level == NULL) {
        status = STATUS_INVALID_HANDLE_;
        goto failed;
    }

    if ((flags & SAFER_TOKEN_COMPARE_ONLY_) != 0) {
        BOOL inert = FALSE;
        status = ExsTokenIsInert(&native, inAccessToken, &inert);
        if (!NT_SUCCESS_(status)) {
            status = STATUS_UNSUCCESSFUL_;
        } else if (inert) {
            if (reserved == NULL) { status = STATUS_ACCESS_VIOLATION_; goto failed; }
            *(LONG *)reserved = 1;
        } else {
            status = ExsCompareTokenWithLevel(&native, level, inAccessToken, (LONG *)reserved);
        }
    } else {
        /* a handle from SaferCreateLevel carries no Safer flags of its own */
        status = ExsComputeToken(&native, level, inAccessToken, outAccessToken, flags, (DWORD *)reserved, 0);
    }
    if (NT_SUCCESS_(status)) return TRUE;

failed:
    if (status == EXS_STATUS_LEVEL_DISALLOWED) SetLastError(ERROR_ACCESS_DISABLED_BY_POLICY_);
    else                                       ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;
}
