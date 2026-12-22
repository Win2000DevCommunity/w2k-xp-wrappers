/*============================================================================
 * exadvapi_logon.c -- the LogonUser foundation that brings XP's LocalService /
 *                     NetworkService logon behaviour to Windows 2000.
 *
 * Reverse engineering of the two service control managers (see
 * DEFERRED_LOWLEVEL.md) showed exactly where XP added support for the built-in
 * service accounts: XP's services.exe logs them on with a *passwordless*
 * LogonUserExW service logon (the "LogonUserExW" and "NT AUTHORITY" strings and
 * the account-classification routine are all present in XP services.exe), and
 * XP's LSA recognizes "NT AUTHORITY\LocalService" / "NetworkService" and issues
 * a token without a password. Windows 2000's LSA does not, so the same
 * LogonUser call fails on W2K.
 *
 * This file supplies that missing behaviour at the layer XP uses -- LogonUser.
 * ExAdvapi's LogonUserW / LogonUserA / LogonUserExW / LogonUserExA recognize the
 * two service accounts and satisfy the logon through the ExW2kSvc LSA
 * authentication package (which performs the supported passwordless logon and
 * lets LSA mint the token); every other account is forwarded unchanged to the
 * real advapi32. A program that calls LogonUser the XP way therefore gets the
 * XP result on Windows 2000 -- the foundation on which a service host or bridge
 * can run work under these identities without the SCM's cooperation.
 *
 * Nothing here is faked: when the package is not installed, or the caller lacks
 * the privileges a real service logon needs, the genuine failure is returned,
 * and no token is produced unless the package actually issued one.
 *
 * Locale: the account monikers "LocalService" / "NetworkService" are invariant
 * (the SCM stores and logs on the English forms on every localized Windows),
 * so they are matched literally; the authority *domain* may be localized, so it
 * is matched against the live system's own NT-authority name as well as the
 * invariant "NT AUTHORITY". The recognizer is therefore correct on every W2K
 * language.
 *============================================================================*/
#include "excore.h"
#include "exadvapi_svctoken.h"   /* EX_SERVICE_ACCOUNT_LOCAL / _NETWORK (1 / 2) */

#ifndef PSID
typedef PVOID PSID;              /* a SID is an opaque pointer here */
#endif

/*---------------------------------------------------------------------------
  Real advapi32 entry points. ExAdvapi.dll is not named advapi32.dll, so these
  imports bind to the genuine advapi32 at load time; calling them forwards to
  the real implementation (the same dual import/export the SID wrappers use).
---------------------------------------------------------------------------*/
/* Only LogonUserW / LogonUserA exist on Windows 2000; LogonUserExW / LogonUserExA
   were added by XP and are Windows XP's code below (published by the augmented
   advapi32). */
__declspec(dllimport) BOOL WINAPI LogonUserW(const WCHAR *user, const WCHAR *domain,
                                             const WCHAR *password, DWORD logonType,
                                             DWORD logonProvider, HANDLE *token);
__declspec(dllimport) BOOL WINAPI LogonUserA(const char *user, const char *domain,
                                             const char *password, DWORD logonType,
                                             DWORD logonProvider, HANDLE *token);

/*---------------------------------------------------------------------------
  kernel32 helpers.
---------------------------------------------------------------------------*/
typedef PVOID EXL_HMODULE;
__declspec(dllimport) EXL_HMODULE WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) EXL_HMODULE WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC     WINAPI GetProcAddress(EXL_HMODULE mod, const char *proc);
__declspec(dllimport) int         WINAPI lstrcmpiW(const WCHAR *a, const WCHAR *b);
__declspec(dllimport) VOID        WINAPI SetLastError(DWORD err);
__declspec(dllimport) int         WINAPI MultiByteToWideChar(UINT codePage, DWORD flags,
                                                             const char *mb, int cbMb,
                                                             WCHAR *wc, int cchWc);

/* Signature of ExW2kSvc.dll's ExLogonServiceAccount (resolved at run time). */
typedef NTSTATUS (WINAPI *PFN_ExLogonServiceAccount)(int whichAccount, HANDLE *token);

#define EXL_CP_ACP              0u
#define EXL_ERROR_NONE_MAPPED   1332u    /* ERROR_NONE_MAPPED: no such account  */
#define EXL_STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)

/* Declared non-static in exadvapi_sid.c: the live system's NT-authority domain
   name, in the OS's own language (e.g. "NT-AUTORITÄT" on German W2K). */
extern const WCHAR *ExNtAuthorityDomainW(void);

/*===========================================================================
  Account recognition.
===========================================================================*/

/* Case-insensitive comparison of a wide string against an ASCII literal. Used
   only for the invariant monikers, whose characters are all ASCII. */
static int ExlEqualAsciiNoCase(const WCHAR *s, const char *ascii)
{
    ULONG i = 0;
    for (;;) {
        WCHAR a = s[i];
        WCHAR b = (WCHAR)(unsigned char)ascii[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
        if (a != b) return 0;
        if (a == 0) return 1;
        i++;
    }
}

/* Is 'domain' an acceptable spelling of the service accounts' authority?
   Accepts the absent / "." / invariant "NT AUTHORITY" forms, plus the live
   system's localized authority name so the recognizer works on every W2K
   language. */
static int ExlDomainIsNtAuthority(const WCHAR *domain)
{
    const WCHAR *systemAuthority;
    if (domain == NULL || domain[0] == 0) return 1;      /* no domain given     */
    if (ExlEqualAsciiNoCase(domain, "."))           return 1;   /* local machine */
    if (ExlEqualAsciiNoCase(domain, "NT AUTHORITY")) return 1;  /* invariant     */
    systemAuthority = ExNtAuthorityDomainW();
    if (systemAuthority != NULL && lstrcmpiW(domain, systemAuthority) == 0) return 1;
    return 0;
}

/* Match the (invariant) account moniker. Accepts both the SCM ObjectName form
   ("LocalService") and the display form ("LOCAL SERVICE"). */
static int ExlMatchServiceMoniker(const WCHAR *account)
{
    if (ExlEqualAsciiNoCase(account, "LocalService") ||
        ExlEqualAsciiNoCase(account, "LOCAL SERVICE"))
        return EX_SERVICE_ACCOUNT_LOCAL;
    if (ExlEqualAsciiNoCase(account, "NetworkService") ||
        ExlEqualAsciiNoCase(account, "NETWORK SERVICE"))
        return EX_SERVICE_ACCOUNT_NETWORK;
    return 0;
}

/*
 * ExAdvapiIsServiceAccountNameW -- classify a (user, domain) pair.
 * Returns EX_SERVICE_ACCOUNT_LOCAL (1), EX_SERVICE_ACCOUNT_NETWORK (2), or 0.
 *
 * Handles the account being passed either split across the two parameters
 * ("LocalService" + "NT AUTHORITY"), as a single qualified string in the user
 * parameter ("NT AUTHORITY\\LocalService"), or bare ("LocalService"), with an
 * optional surrounding quote as the SCM sometimes stores. Needs no privilege
 * and has no side effects, so a caller (or the test harness) can probe it
 * freely. This is also exported as ExIsServiceAccountNameW.
 */
int WINAPI ExAdvapiIsServiceAccountNameW(const WCHAR *user, const WCHAR *domain)
{
    WCHAR  work[160];
    const WCHAR *account;
    const WCHAR *effectiveDomain;
    ULONG  i, n;
    int    backslash = -1;

    if (user == NULL) return 0;

    /* Copy the user string into a bounded buffer, dropping a single pair of
       surrounding double quotes, and note the first backslash (DOMAIN\User). */
    i = 0;
    if (user[0] == L'"') i = 1;              /* skip a leading quote            */
    n = 0;
    while (user[i] != 0 && n + 1 < (ULONG)(sizeof(work) / sizeof(work[0]))) {
        WCHAR c = user[i];
        if (c == L'"' && user[i + 1] == 0) break;   /* drop a trailing quote    */
        if (c == L'\\' && backslash < 0) backslash = (int)n;
        work[n++] = c;
        i++;
    }
    work[n] = 0;

    if (backslash >= 0) {
        /* Qualified name: split into domain (before '\\') and account (after). */
        work[backslash] = 0;
        account = &work[backslash + 1];
        effectiveDomain = &work[0];
    } else {
        account = &work[0];
        effectiveDomain = domain;           /* use the separate domain argument */
    }

    { int which = ExlMatchServiceMoniker(account);
      if (which == 0) return 0;
      if (!ExlDomainIsNtAuthority(effectiveDomain)) return 0;
      return which; }
}

/*===========================================================================
  Logon through the ExW2kSvc authentication package.
===========================================================================*/

/*
 * Obtain the service-account token via ExW2kSvc.dll's ExLogonServiceAccount,
 * resolved lazily so ExAdvapi carries no hard dependency on the package DLL.
 * Returns the logon NTSTATUS, or EXL_STATUS_NOT_SUPPORTED if the package DLL or
 * its export is not present (so the caller can fall back to the real advapi32).
 */
static NTSTATUS ExlPackageLogon(int whichAccount, HANDLE *token)
{
    static PFN_ExLogonServiceAccount cached = (PFN_ExLogonServiceAccount)0;
    static int                       resolved = 0;

    *token = (HANDLE)0;
    if (!resolved) {
        EXL_HMODULE pkg = LoadLibraryW(L"ExW2kSvc.dll");
        if (pkg != (EXL_HMODULE)0)
            cached = (PFN_ExLogonServiceAccount)GetProcAddress(pkg, "ExLogonServiceAccount");
        resolved = 1;              /* cache the outcome either way (incl. absent) */
    }
    if (cached == (PFN_ExLogonServiceAccount)0)
        return EXL_STATUS_NOT_SUPPORTED;
    return cached(whichAccount, token);
}

/*===========================================================================
  The LogonUser entry points. Recognized service accounts go through the
  package; everything else is forwarded verbatim to the real advapi32.
===========================================================================*/

BOOL WINAPI ExAdvapiLogonUserW(const WCHAR *user, const WCHAR *domain, const WCHAR *password,
                               DWORD logonType, DWORD logonProvider, HANDLE *token)
{
    int which = ExAdvapiIsServiceAccountNameW(user, domain);
    if (which != 0) {
        HANDLE tok = (HANDLE)0;
        NTSTATUS status;
        if (token == NULL) { SetLastError(87 /* ERROR_INVALID_PARAMETER */); return FALSE; }
        (void)password;                         /* service accounts take no password */
        (void)logonType; (void)logonProvider;
        status = ExlPackageLogon(which, &tok);
        if (status == EXL_STATUS_NOT_SUPPORTED)
            goto forward;                       /* package absent: let advapi32 try */
        if (((LONG)status) < 0) {               /* genuine logon failure            */
            ExCoreSetLastErrorFromNtStatus(status);
            return FALSE;
        }
        *token = tok;
        return TRUE;
    }
forward:
    return LogonUserW(user, domain, password, logonType, logonProvider, token);
}

/*===========================================================================
  LogonUserExW / LogonUserExA -- Windows XP's (advapi32 5.1.2600.5512).

  XP's LogonUserExW (77DF4583) and LogonUserExA (77E10FCF) are
  LogonUserCommonW (77DF45B6) and LogonUserCommonA (77E10EB6) asked for the
  extra results; the logon itself is one LsaLogonUser call made by
  L32pLogonUser (77DF4762). Ported here as XP has it:

    provider   LOGON32_PROVIDER_DEFAULT becomes WINNT50 (Negotiate), or WINNT40
               (MSV1_0) for a user name with neither a domain nor an '@' (a UPN
               needs Negotiate); a provider above WINNT50 is refused
    type       interactive, network, batch, service, unlock, network clear text
               and new credentials -- each its SECURITY_LOGON_TYPE; any other
               (proxy among them) is refused
    the LSA    one untrusted connection for the process (LsaConnectUntrusted),
               MSV1_0's and Negotiate's package numbers, looked up once under a
               lock (L32pInitLsa)
    arguments  an empty user name is refused; the token, the logon SID and the
               profile are cleared first; a profile buffer without its length
               (or the reverse) is refused; the caller's quota block is zeroed
    domain "." the machine's account domain (L32GetDefaultDomainName, kept for
               the process)
    groups     the logon SID and LOCAL given to the LSA as Windows 2000's own
               LogonUser gives them (Windows XP's LSA adds both itself; Windows
               2000's only what the caller names)
    the logon  a network logon sends MSV1_0's MsV1_0NetworkLogon with the
               password in clear (case-sensitive, and in upper-case OEM when it
               has at most 14 characters) and the computer's name; every other
               type an interactive logon block; the token source "Advapi  " with
               a fresh LUID, the origin "LogonUser API"; the block, password and
               all, wiped and freed after the call; the network providers told of
               a logon that is neither a network nor a service logon (mpr.dll's
               WNetLogonNotify, L32pNotifyMpr)
    results    the profile buffer and its length (freed when not asked for), the
               logon SID (the token's SE_GROUP_LOGON_ID group, a LocalAlloc copy
               -- L32FindLogonSid), the quota limits; the token closed when the
               caller passed none; STATUS_ACCOUNT_RESTRICTION answered with the
               sub-status, as XP does

  Windows 2000's LSA asks more of the caller than Windows XP's: its
  LsaLogonUser serves only a client that holds the TCB privilege
  (LsapAuApiDispatchLogonUser, lsasrv 5.0.2195: STATUS_ACCESS_DENIED
  otherwise), where Windows XP's serves any client with valid credentials.
  The code below is XP's; the LSA's verdict is the machine's.

  The service accounts (NT AUTHORITY\LocalService, NetworkService), which
  Windows 2000's LSA cannot log on, are logged on through ExW2kSvc's package
  as LogonUserW does above; their logon SID is read from the token as XP
  reads it, and they carry no profile buffer.
===========================================================================*/
typedef struct EXL_UNICODE_STRING { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } EXL_UNICODE_STRING;
typedef struct EXL_ANSI_STRING    { USHORT Length; USHORT MaximumLength; char  *Buffer; } EXL_ANSI_STRING;
typedef struct EXL_LUID           { DWORD LowPart; LONG HighPart; } EXL_LUID;
typedef struct EXL_TOKEN_SOURCE   { char SourceName[8]; EXL_LUID SourceIdentifier; } EXL_TOKEN_SOURCE;

/* QUOTA_LIMITS (winnt.h): five sizes and a LARGE_INTEGER time limit, which
   the i386 ABI aligns to 8 (the block is 20h bytes, as XP clears it). */
typedef struct EXL_QUOTA_LIMITS {
    SIZE_T PagedPoolLimit, NonPagedPoolLimit, MinimumWorkingSetSize, MaximumWorkingSetSize, PagefileLimit;
    long long TimeLimit;
} EXL_QUOTA_LIMITS;

/* MSV1_0_INTERACTIVE_LOGON and MSV1_0_LM20_LOGON (ntsecapi.h). */
typedef struct EXL_MSV1_0_INTERACTIVE_LOGON {
    ULONG              MessageType;                  /* MsV1_0InteractiveLogon (2) */
    EXL_UNICODE_STRING LogonDomainName;
    EXL_UNICODE_STRING UserName;
    EXL_UNICODE_STRING Password;
} EXL_MSV1_0_INTERACTIVE_LOGON;

typedef struct EXL_MSV1_0_LM20_LOGON {
    ULONG              MessageType;                  /* MsV1_0NetworkLogon (4) */
    EXL_UNICODE_STRING LogonDomainName;
    EXL_UNICODE_STRING UserName;
    EXL_UNICODE_STRING Workstation;
    UCHAR              ChallengeToClient[8];
    EXL_ANSI_STRING    CaseSensitiveChallengeResponse;
    EXL_ANSI_STRING    CaseInsensitiveChallengeResponse;
    ULONG              ParameterControl;
} EXL_MSV1_0_LM20_LOGON;

typedef char EXL_QUOTA_LIMITS_IS_20H[sizeof(EXL_QUOTA_LIMITS) == 0x20 ? 1 : -1];
typedef char EXL_INTERACTIVE_LOGON_IS_1CH[sizeof(EXL_MSV1_0_INTERACTIVE_LOGON) == 0x1C ? 1 : -1];
typedef char EXL_LM20_LOGON_IS_38H[sizeof(EXL_MSV1_0_LM20_LOGON) == 0x38 ? 1 : -1];

#define EXL_LOGON32_PROVIDER_DEFAULT      0u
#define EXL_LOGON32_PROVIDER_WINNT40      2u
#define EXL_LOGON32_PROVIDER_WINNT50      3u
#define EXL_SECURITY_LOGON_INTERACTIVE    2u   /* SECURITY_LOGON_TYPE, and LOGON32_LOGON_* alike */
#define EXL_SECURITY_LOGON_NETWORK        3u
#define EXL_SECURITY_LOGON_BATCH          4u
#define EXL_SECURITY_LOGON_SERVICE        5u
#define EXL_SECURITY_LOGON_UNLOCK         7u
#define EXL_SECURITY_LOGON_NETWORK_CLEARTEXT 8u
#define EXL_SECURITY_LOGON_NEW_CREDENTIALS   9u
#define EXL_MSV1_0_INTERACTIVE_LOGON_TYPE 2u   /* MsV1_0InteractiveLogon */
#define EXL_MSV1_0_NETWORK_LOGON_TYPE     4u   /* MsV1_0NetworkLogon     */
#define EXL_MSV1_0_NETWORK_PARAMETERS     0x4822u /* clear-text password supplied and allowed,
                                                    server and workstation trust accounts */
#define EXL_LM_PASSWORD_MAXIMUM_CHARACTERS 14u
#define EXL_COMPUTER_NAME_CAPACITY        16u   /* MAX_COMPUTERNAME_LENGTH + 1 */
#define EXL_DOMAIN_NAME_CAPACITY          256u
#define EXL_TOKEN_GROUPS_CLASS            2u    /* TokenGroups */
#define EXL_SE_GROUP_LOGON_ID             0xC0000000u
#define EXL_ERROR_INSUFFICIENT_BUFFER     122u
#define EXL_HEAP_ZERO_MEMORY              0x00000008u
#define EXL_LMEM_FIXED                    0u
#define EXL_POLICY_ACCOUNT_DOMAIN_INFORMATION 5u
#define EXL_POLICY_OPEN_ACCESS            0x00020801u   /* as XP opens it */
#define EXL_STATUS_INVALID_PARAMETER      ((NTSTATUS)0xC000000DL)
#define EXL_STATUS_ACCOUNT_RESTRICTION    ((NTSTATUS)0xC000006EL)
#define EXL_UNINITIALIZED_PACKAGE         0xFFFFFFFFu
#define EXL_LOCAL_SERVICE_LUID            0x3E5u
#define EXL_NETWORK_SERVICE_LUID          0x3E4u

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) PVOID  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID  WINAPI LocalFree(PVOID memory);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) BOOL   WINAPI GetComputerNameW(WCHAR *buffer, DWORD *size);
__declspec(dllimport) EXL_HMODULE WINAPI LoadLibraryA(const char *name);
__declspec(dllimport) VOID   WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) LONG   WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);
__declspec(dllimport) BOOL   WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information,
                                                        DWORD length, DWORD *returnLength);
__declspec(dllimport) BOOL   WINAPI IsValidSid(PSID sid);
__declspec(dllimport) DWORD  WINAPI GetLengthSid(PSID sid);
__declspec(dllimport) BOOL   WINAPI CopySid(DWORD length, PSID destination, PSID source);
__declspec(dllimport) NTSTATUS WINAPI LsaOpenPolicy(PVOID systemName, PVOID objectAttributes, DWORD access,
                                                    HANDLE *policy);
__declspec(dllimport) NTSTATUS WINAPI LsaQueryInformationPolicy(HANDLE policy, DWORD informationClass,
                                                                PVOID *buffer);
__declspec(dllimport) NTSTATUS WINAPI LsaClose(HANDLE object);
__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(PVOID buffer);

/* secur32's LSA client (XP's advapi32 delay-loads it), and ntdll's helpers. */
typedef NTSTATUS (WINAPI *PFN_LsaConnectUntrusted)(HANDLE *lsaHandle);
typedef NTSTATUS (WINAPI *PFN_LsaLookupAuthenticationPackage)(HANDLE lsaHandle, EXL_ANSI_STRING *packageName,
                                                              ULONG *package);
typedef NTSTATUS (WINAPI *PFN_LsaLogonUser)(HANDLE lsaHandle, EXL_ANSI_STRING *originName, DWORD logonType,
                                            ULONG package, PVOID authenticationInformation,
                                            ULONG authenticationInformationLength, PVOID localGroups,
                                            EXL_TOKEN_SOURCE *source, PVOID *profileBuffer, ULONG *profileLength,
                                            EXL_LUID *logonId, HANDLE *token, EXL_QUOTA_LIMITS *quotas,
                                            NTSTATUS *subStatus);
typedef NTSTATUS (WINAPI *PFN_LsaFreeReturnBuffer)(PVOID buffer);
typedef NTSTATUS (WINAPI *PFN_LsaDeregisterLogonProcess)(HANDLE lsaHandle);
typedef NTSTATUS (WINAPI *PFN_NtAllocateLocallyUniqueId)(EXL_LUID *luid);
typedef NTSTATUS (WINAPI *PFN_RtlUpcaseUnicodeStringToOemString)(EXL_ANSI_STRING *destination,
                                                                 const EXL_UNICODE_STRING *source,
                                                                 BOOLEAN allocateDestination);
typedef DWORD    (WINAPI *PFN_WNetLogonNotify)(const WCHAR *primaryAuthenticator, EXL_LUID *logonId,
                                               const WCHAR *authentInfoType, PVOID authentInfo,
                                               const WCHAR *previousAuthentInfoType, PVOID previousAuthentInfo,
                                               WCHAR *stationName, PVOID stationHandle, WCHAR **logonScripts);

/* XP's process-wide logon state (Logon32Lock, Logon32LsaHandle, ...). */
static struct {
    PVOID    LockStorage[6];                       /* the CRITICAL_SECTION */
    LONG volatile LockState;                       /* 0 none, 1 being made, 2 ready */
    HANDLE   LsaHandle;
    ULONG    MsvPackage;                           /* EXL_UNINITIALIZED_PACKAGE until looked up */
    ULONG    NegotiatePackage;
    EXL_QUOTA_LIMITS ScratchQuotas;                /* Logon32QuotaLimits: quotas nobody asked for */
    EXL_HMODULE MprModule;
    PFN_WNetLogonNotify LogonNotify;
    WCHAR    DefaultDomain[EXL_DOMAIN_NAME_CAPACITY];
    PFN_LsaConnectUntrusted            LsaConnectUntrusted;
    PFN_LsaLookupAuthenticationPackage LsaLookupAuthenticationPackage;
    PFN_LsaLogonUser                   LsaLogonUser;
    PFN_LsaFreeReturnBuffer            LsaFreeReturnBuffer;
    PFN_LsaDeregisterLogonProcess      LsaDeregisterLogonProcess;
} g_logon = { { 0 }, 0, (HANDLE)0, EXL_UNINITIALIZED_PACKAGE, EXL_UNINITIALIZED_PACKAGE, { 0 }, NULL, NULL,
               { 0 }, NULL, NULL, NULL, NULL, NULL };

static void AcquireLogonLock(void)
{
    if (InterlockedCompareExchange(&g_logon.LockState, 0, 0) != 2) {
        if (InterlockedCompareExchange(&g_logon.LockState, 1, 0) == 0) {
            InitializeCriticalSection(g_logon.LockStorage);
            InterlockedCompareExchange(&g_logon.LockState, 2, 1);   /* publishes the lock */
        } else {
            while (InterlockedCompareExchange(&g_logon.LockState, 0, 0) != 2) Sleep(0);
        }
    }
    EnterCriticalSection(g_logon.LockStorage);
}

static void ReleaseLogonLock(void) { LeaveCriticalSection(g_logon.LockStorage); }

static void InitUnicodeString(EXL_UNICODE_STRING *target, const WCHAR *source)
{
    USHORT characters = 0;
    if (source != NULL) while (source[characters] != 0) characters++;
    target->Buffer = (WCHAR *)source;
    target->Length = (USHORT)(characters * sizeof(WCHAR));
    target->MaximumLength = source != NULL ? (USHORT)(target->Length + sizeof(WCHAR)) : 0;
}

static void InitAnsiString(EXL_ANSI_STRING *target, const char *source)
{
    USHORT characters = 0;
    if (source != NULL) while (source[characters] != 0) characters++;
    target->Buffer = (char *)source;
    target->Length = characters;
    target->MaximumLength = source != NULL ? (USHORT)(characters + 1) : 0;
}

static void CopyBytes(PVOID destination, const void *source, SIZE_T count)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

/* Wipes a buffer that held a password; the stores are not optimized away. */
static void WipeBytes(PVOID memory, SIZE_T count)
{
    volatile BYTE *bytes = (volatile BYTE *)memory;
    while (count-- != 0) *bytes++ = 0;
}

/* L32pInitLsa (77DF146E): the untrusted connection and the two package
   numbers. Called under the logon lock. */
static BOOL L32pInitLsa(void)
{
    EXL_ANSI_STRING packageName;
    ULONG msvPackage, negotiatePackage;
    NTSTATUS status;

    if (g_logon.LsaConnectUntrusted == NULL) {
        EXL_HMODULE secur32 = LoadLibraryW(L"secur32.dll");
        if (secur32 == NULL) return FALSE;                  /* LoadLibrary's own error */
        g_logon.LsaLookupAuthenticationPackage =
            (PFN_LsaLookupAuthenticationPackage)GetProcAddress(secur32, "LsaLookupAuthenticationPackage");
        g_logon.LsaLogonUser              = (PFN_LsaLogonUser)GetProcAddress(secur32, "LsaLogonUser");
        g_logon.LsaFreeReturnBuffer       = (PFN_LsaFreeReturnBuffer)GetProcAddress(secur32, "LsaFreeReturnBuffer");
        g_logon.LsaDeregisterLogonProcess =
            (PFN_LsaDeregisterLogonProcess)GetProcAddress(secur32, "LsaDeregisterLogonProcess");
        if (g_logon.LsaLookupAuthenticationPackage == NULL || g_logon.LsaLogonUser == NULL ||
            g_logon.LsaFreeReturnBuffer == NULL || g_logon.LsaDeregisterLogonProcess == NULL) {
            SetLastError(127 /* ERROR_PROC_NOT_FOUND */);
            return FALSE;
        }
        g_logon.LsaConnectUntrusted = (PFN_LsaConnectUntrusted)GetProcAddress(secur32, "LsaConnectUntrusted");
        if (g_logon.LsaConnectUntrusted == NULL) { SetLastError(127); return FALSE; }
    }

    status = g_logon.LsaConnectUntrusted(&g_logon.LsaHandle);
    if (status < 0) {
        g_logon.LsaHandle = (HANDLE)0;
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    InitAnsiString(&packageName, "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0");
    status = g_logon.LsaLookupAuthenticationPackage(g_logon.LsaHandle, &packageName, &msvPackage);
    if (status >= 0) {
        InitAnsiString(&packageName, "Negotiate");
        status = g_logon.LsaLookupAuthenticationPackage(g_logon.LsaHandle, &packageName, &negotiatePackage);
    }
    if (status < 0) {
        g_logon.LsaDeregisterLogonProcess(g_logon.LsaHandle);
        g_logon.LsaHandle = (HANDLE)0;
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    g_logon.NegotiatePackage = negotiatePackage;
    g_logon.MsvPackage = msvPackage;
    return TRUE;
}

/* L32GetDefaultDomainName (77E0FE93): the account domain's name, asked of the
   LSA's policy once and kept for the process. */
static BOOL L32GetDefaultDomainName(EXL_UNICODE_STRING *domain)
{
    struct { DWORD Length; HANDLE RootDirectory; PVOID ObjectName; DWORD Attributes;
             PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } attributes;
    struct { EXL_UNICODE_STRING DomainName; PSID DomainSid; } *accountDomain = NULL;
    HANDLE policy = (HANDLE)0;
    NTSTATUS status;
    USHORT characters;

    if (g_logon.DefaultDomain[0] == 0) {
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = NULL;
        attributes.ObjectName = NULL;
        attributes.Attributes = 0;
        attributes.SecurityDescriptor = NULL;
        attributes.SecurityQualityOfService = NULL;
        status = LsaOpenPolicy(NULL, &attributes, EXL_POLICY_OPEN_ACCESS, &policy);
        if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
        status = LsaQueryInformationPolicy(policy, EXL_POLICY_ACCOUNT_DOMAIN_INFORMATION, (PVOID *)&accountDomain);
        if (status < 0) {
            ExCoreSetLastErrorFromNtStatus(status);
            LsaClose(policy);
            return FALSE;
        }
        LsaClose(policy);
        characters = (USHORT)(accountDomain->DomainName.Length / sizeof(WCHAR));
        if (characters >= EXL_DOMAIN_NAME_CAPACITY) characters = EXL_DOMAIN_NAME_CAPACITY - 1;
        CopyBytes(g_logon.DefaultDomain, accountDomain->DomainName.Buffer, characters * sizeof(WCHAR));
        g_logon.DefaultDomain[characters] = 0;
        LsaFreeMemory(accountDomain);
    }
    InitUnicodeString(domain, g_logon.DefaultDomain);
    return TRUE;
}

/* L32FindLogonSid (77DF44E6): a LocalAlloc copy of the token's logon SID (the
   group marked SE_GROUP_LOGON_ID), or NULL. */
static PSID L32FindLogonSid(HANDLE token)
{
    struct { DWORD GroupCount; struct { PSID Sid; DWORD Attributes; } Groups[63]; } inlineGroups;
    BYTE *groups = (BYTE *)&inlineGroups;
    BYTE *allocated = NULL;
    DWORD returned = sizeof(inlineGroups), index, count;
    PSID copy = NULL;

    if (!GetTokenInformation(token, EXL_TOKEN_GROUPS_CLASS, groups, sizeof(inlineGroups), &returned)) {
        if (GetLastError() != EXL_ERROR_INSUFFICIENT_BUFFER) return NULL;
        allocated = (BYTE *)LocalAlloc(EXL_LMEM_FIXED, returned);
        if (allocated == NULL) return NULL;
        groups = allocated;
        if (!GetTokenInformation(token, EXL_TOKEN_GROUPS_CLASS, groups, returned, &returned)) {
            LocalFree(allocated);
            return NULL;
        }
    }
    count = *(DWORD *)groups;
    for (index = 0; index < count; index++) {
        PSID sid = *(PSID *)(groups + 4 + index * 8);
        DWORD groupAttributes = *(DWORD *)(groups + 8 + index * 8);
        if ((groupAttributes & EXL_SE_GROUP_LOGON_ID) != 0) {
            if (IsValidSid(sid)) {
                DWORD length = GetLengthSid(sid);
                copy = LocalAlloc(EXL_LMEM_FIXED, length);
                if (copy != NULL) CopySid(length, copy, sid);
            }
            break;
        }
    }
    if (allocated != NULL) LocalFree(allocated);
    return copy;
}

/* L32pNotifyMpr (77E0FF6E): the network providers told of the new logon
   (not for LocalService's and NetworkService's logon sessions). */
static void L32pNotifyMpr(EXL_MSV1_0_INTERACTIVE_LOGON *logon, EXL_LUID *logonId)
{
    EXL_MSV1_0_INTERACTIVE_LOGON previous;
    WCHAR *logonScripts = NULL;
    static WCHAR kStation[] = L"SvcCtl";

    if (logonId->HighPart == 0 &&
        (logonId->LowPart == EXL_LOCAL_SERVICE_LUID || logonId->LowPart == EXL_NETWORK_SERVICE_LUID))
        return;
    if (g_logon.MprModule == NULL) {
        AcquireLogonLock();
        if (g_logon.MprModule == NULL) {
            g_logon.MprModule = LoadLibraryA("mpr.dll");
            if (g_logon.MprModule != NULL)
                g_logon.LogonNotify = (PFN_WNetLogonNotify)GetProcAddress(g_logon.MprModule, "WNetLogonNotify");
        }
        ReleaseLogonLock();
    }
    if (g_logon.LogonNotify == NULL) return;
    previous = *logon;
    if (g_logon.LogonNotify(L"Windows NT Network Provider", logonId, L"MSV1_0:Interactive", logon,
                            L"MSV1_0:Interactive", &previous, kStation, NULL, &logonScripts) == 0 &&
        logonScripts != NULL)
        LocalFree(logonScripts);
}

/* The groups Windows 2000's LSA expects LogonUser's caller to add to the
   token. Windows XP's LSA puts a logon SID and LOCAL into every token it makes
   for LogonUser by itself; Windows 2000's adds only what the caller names in
   LocalGroups, and Windows 2000's own L32pLogonUser names them: a logon SID made
   from a fresh LUID (L32CreateLogonSid: S-1-5-5-<high>-<low>) with
   SE_GROUP_LOGON_ID, mandatory and enabled, and LOCAL (S-1-2-0), mandatory and
   enabled. Named here the same way, the token is the one Windows XP's
   LogonUser gets -- with the logon SID L32FindLogonSid then finds. */
#define EXL_SE_GROUP_MANDATORY_ENABLED    0x00000007u   /* mandatory, enabled by default, enabled */
#define EXL_SECURITY_LOGON_IDS_RID        5u

typedef struct EXL_LOGON_SESSION_SID {
    BYTE  Revision;                       /* 1 */
    BYTE  SubAuthorityCount;              /* 3 */
    BYTE  IdentifierAuthority[6];         /* SECURITY_NT_AUTHORITY: 0,0,0,0,0,5 */
    DWORD SubAuthority[3];                /* SECURITY_LOGON_IDS_RID, the LUID's high and low parts */
} EXL_LOGON_SESSION_SID;

typedef struct EXL_LOGON_LOCAL_GROUPS {
    DWORD GroupCount;
    struct { PSID Sid; DWORD Attributes; } Groups[2];
} EXL_LOGON_LOCAL_GROUPS;

static const BYTE kLocalGroupSid[12] = { 1, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0 };   /* S-1-2-0 */

/* L32pLogonUser (77DF4762): the authentication block for the logon type and
   one LsaLogonUser call. */
static NTSTATUS L32pLogonUser(HANDLE lsaHandle, ULONG package, DWORD logonType, const EXL_UNICODE_STRING *user,
                              const EXL_UNICODE_STRING *domain, const EXL_UNICODE_STRING *password,
                              EXL_LUID *logonId, HANDLE *token, EXL_QUOTA_LIMITS *quotas, PVOID *profile,
                              ULONG *profileLength, NTSTATUS *subStatus)
{
    PFN_NtAllocateLocallyUniqueId allocateLuid =
        (PFN_NtAllocateLocallyUniqueId)ExCoreGetNtRoutine("NtAllocateLocallyUniqueId");
    PFN_RtlUpcaseUnicodeStringToOemString upcaseToOem =
        (PFN_RtlUpcaseUnicodeStringToOemString)ExCoreGetNtRoutine("RtlUpcaseUnicodeStringToOemString");
    EXL_TOKEN_SOURCE source;
    EXL_ANSI_STRING originName;
    EXL_LOGON_SESSION_SID logonSessionSid;
    EXL_LOGON_LOCAL_GROUPS localGroups;
    EXL_LUID logonSidLuid;
    BYTE *block;
    ULONG blockLength;
    NTSTATUS status;

    CopyBytes(source.SourceName, "Advapi  ", 8);
    status = allocateLuid(&source.SourceIdentifier);
    if (status < 0) return status;
    InitAnsiString(&originName, "LogonUser API");

    /* the logon SID and LOCAL, as Windows 2000's own LogonUser names them */
    status = allocateLuid(&logonSidLuid);
    if (status < 0) return status;
    logonSessionSid.Revision = 1;
    logonSessionSid.SubAuthorityCount = 3;
    CopyBytes(logonSessionSid.IdentifierAuthority, "\0\0\0\0\0\5", 6);
    logonSessionSid.SubAuthority[0] = EXL_SECURITY_LOGON_IDS_RID;
    logonSessionSid.SubAuthority[1] = (DWORD)logonSidLuid.HighPart;
    logonSessionSid.SubAuthority[2] = logonSidLuid.LowPart;
    localGroups.GroupCount = 2;
    localGroups.Groups[0].Sid = &logonSessionSid;
    localGroups.Groups[0].Attributes = EXL_SE_GROUP_LOGON_ID | EXL_SE_GROUP_MANDATORY_ENABLED;
    localGroups.Groups[1].Sid = (PSID)kLocalGroupSid;
    localGroups.Groups[1].Attributes = EXL_SE_GROUP_MANDATORY_ENABLED;

    if (logonType == EXL_SECURITY_LOGON_NETWORK) {
        WCHAR computerName[EXL_COMPUTER_NAME_CAPACITY];
        DWORD computerCharacters = EXL_COMPUTER_NAME_CAPACITY;
        EXL_MSV1_0_LM20_LOGON *network;
        BYTE *next;
        if (!GetComputerNameW(computerName, &computerCharacters)) return (NTSTATUS)0xC0000001L; /* as XP: unsuccessful */
        blockLength = sizeof(EXL_MSV1_0_LM20_LOGON) + user->Length + domain->Length +
                      computerCharacters * sizeof(WCHAR) + sizeof(WCHAR) + password->Length +
                      EXL_LM_PASSWORD_MAXIMUM_CHARACTERS + 1;
        block = (BYTE *)HeapAlloc(GetProcessHeap(), EXL_HEAP_ZERO_MEMORY, blockLength);
        if (block == NULL) return (NTSTATUS)0xC0000017L;           /* STATUS_NO_MEMORY */
        network = (EXL_MSV1_0_LM20_LOGON *)block;
        network->MessageType = EXL_MSV1_0_NETWORK_LOGON_TYPE;
        next = block + sizeof(EXL_MSV1_0_LM20_LOGON);
        network->UserName.Length = network->UserName.MaximumLength = user->Length;
        network->UserName.Buffer = (WCHAR *)next;
        CopyBytes(next, user->Buffer, user->Length);
        next += user->Length;
        network->LogonDomainName.Length = network->LogonDomainName.MaximumLength = domain->Length;
        network->LogonDomainName.Buffer = (WCHAR *)next;
        CopyBytes(next, domain->Buffer, domain->Length);
        next += domain->Length;
        network->Workstation.Length = (USHORT)(computerCharacters * sizeof(WCHAR));
        network->Workstation.MaximumLength = (USHORT)(network->Workstation.Length + sizeof(WCHAR));
        network->Workstation.Buffer = (WCHAR *)next;
        CopyBytes(next, computerName, network->Workstation.MaximumLength);   /* with its NUL */
        next += network->Workstation.MaximumLength;
        network->CaseSensitiveChallengeResponse.Length = network->CaseSensitiveChallengeResponse.MaximumLength =
            password->Length;
        network->CaseSensitiveChallengeResponse.Buffer = (char *)next;
        CopyBytes(next, password->Buffer, password->Length);
        next += password->Length;
        network->CaseInsensitiveChallengeResponse.Buffer = NULL;
        if ((password->Length & ~1u) <= EXL_LM_PASSWORD_MAXIMUM_CHARACTERS * sizeof(WCHAR)) {
            network->CaseInsensitiveChallengeResponse.Buffer = (char *)next;
            network->CaseInsensitiveChallengeResponse.Length = EXL_LM_PASSWORD_MAXIMUM_CHARACTERS;
            network->CaseInsensitiveChallengeResponse.MaximumLength = EXL_LM_PASSWORD_MAXIMUM_CHARACTERS + 1;
            if (upcaseToOem(&network->CaseInsensitiveChallengeResponse, password, FALSE) < 0)
                network->CaseInsensitiveChallengeResponse.Buffer = NULL;
        }
        if (network->CaseInsensitiveChallengeResponse.Buffer == NULL) {
            network->CaseInsensitiveChallengeResponse.Length = 0;
            network->CaseInsensitiveChallengeResponse.MaximumLength = 0;
        }
        network->ParameterControl = EXL_MSV1_0_NETWORK_PARAMETERS;
    } else {
        EXL_MSV1_0_INTERACTIVE_LOGON *interactive;
        BYTE *next;
        blockLength = sizeof(EXL_MSV1_0_INTERACTIVE_LOGON) + user->Length + domain->Length + password->Length;
        block = (BYTE *)HeapAlloc(GetProcessHeap(), EXL_HEAP_ZERO_MEMORY, blockLength);
        if (block == NULL) return (NTSTATUS)0xC0000017L;
        interactive = (EXL_MSV1_0_INTERACTIVE_LOGON *)block;
        interactive->MessageType = EXL_MSV1_0_INTERACTIVE_LOGON_TYPE;
        next = block + sizeof(EXL_MSV1_0_INTERACTIVE_LOGON);
        interactive->UserName.Length = interactive->UserName.MaximumLength = user->Length;
        interactive->UserName.Buffer = (WCHAR *)next;
        CopyBytes(next, user->Buffer, user->Length);
        next += user->Length;
        interactive->LogonDomainName.Length = interactive->LogonDomainName.MaximumLength = domain->Length;
        interactive->LogonDomainName.Buffer = (WCHAR *)next;
        CopyBytes(next, domain->Buffer, domain->Length);
        next += domain->Length;
        interactive->Password.Length = interactive->Password.MaximumLength = password->Length;
        interactive->Password.Buffer = (WCHAR *)next;
        CopyBytes(next, password->Buffer, password->Length);
    }

    status = g_logon.LsaLogonUser(lsaHandle, &originName, logonType, package, block, blockLength, &localGroups,
                                  &source, profile, profileLength, logonId, token, quotas, subStatus);
    if (status >= 0 && logonType != EXL_SECURITY_LOGON_NETWORK && logonType != EXL_SECURITY_LOGON_SERVICE)
        L32pNotifyMpr((EXL_MSV1_0_INTERACTIVE_LOGON *)block, logonId);
    WipeBytes(block, blockLength);                    /* the password goes */
    HeapFree(GetProcessHeap(), 0, block);
    return status;
}

/* LogonUserCommonW (77DF45B6), the extended form (XP's LogonUserExW). */
static BOOL LogonUserCommonExW(const WCHAR *user, const WCHAR *domain, const WCHAR *password, DWORD logonType,
                               DWORD provider, HANDLE *token, PSID *logonSid, PVOID *profileBuffer,
                               DWORD *profileLength, EXL_QUOTA_LIMITS *quotaLimits)
{
    EXL_UNICODE_STRING userString, domainString, passwordString;
    EXL_LUID logonId;
    HANDLE localToken = (HANDLE)0, *tokenTarget;
    PVOID profile = NULL;
    ULONG profileBytes = 0;
    NTSTATUS status, subStatus = 0;
    ULONG package;

    /* the provider */
    if (provider == EXL_LOGON32_PROVIDER_DEFAULT) {
        provider = EXL_LOGON32_PROVIDER_WINNT50;
        if (user != NULL && (domain == NULL || domain[0] == 0)) {
            const WCHAR *scan = user;
            while (*scan != 0 && *scan != L'@') scan++;
            if (*scan == 0) provider = EXL_LOGON32_PROVIDER_WINNT40;   /* no UPN: MSV1_0 */
        }
    } else if (provider > EXL_LOGON32_PROVIDER_WINNT50) {
        goto invalid;
    }

    /* the logon type: LOGON32_LOGON_* are the SECURITY_LOGON_TYPE values */
    switch (logonType) {
    case EXL_SECURITY_LOGON_INTERACTIVE: case EXL_SECURITY_LOGON_NETWORK: case EXL_SECURITY_LOGON_BATCH:
    case EXL_SECURITY_LOGON_SERVICE: case EXL_SECURITY_LOGON_UNLOCK: case EXL_SECURITY_LOGON_NETWORK_CLEARTEXT:
    case EXL_SECURITY_LOGON_NEW_CREDENTIALS:
        break;
    default:
        goto invalid;
    }

    /* the LSA connection, made once */
    if (g_logon.MsvPackage == EXL_UNINITIALIZED_PACKAGE || g_logon.NegotiatePackage == EXL_UNINITIALIZED_PACKAGE) {
        AcquireLogonLock();
        if ((g_logon.MsvPackage == EXL_UNINITIALIZED_PACKAGE ||
             g_logon.NegotiatePackage == EXL_UNINITIALIZED_PACKAGE) && !L32pInitLsa()) {
            ReleaseLogonLock();
            return FALSE;
        }
        ReleaseLogonLock();
    }

    InitUnicodeString(&userString, user);
    if (userString.Length == 0) goto invalid;

    /* the results cleared first */
    tokenTarget = token != NULL ? token : &localToken;
    if (token != NULL) *token = (HANDLE)0;
    if (logonSid != NULL) *logonSid = NULL;
    if ((profileBuffer != NULL) != (profileLength != NULL)) goto invalid;
    if (profileBuffer != NULL) { *profileBuffer = NULL; *profileLength = 0; }
    if (quotaLimits != NULL) {
        EXL_QUOTA_LIMITS cleared = { 0 };
        *quotaLimits = cleared;
    }

    /* "." is the machine's account domain */
    if (domain != NULL && domain[0] == L'.' && domain[1] == 0) {
        if (!L32GetDefaultDomainName(&domainString)) return FALSE;
    } else {
        InitUnicodeString(&domainString, domain);
    }
    InitUnicodeString(&passwordString, password);
    if (quotaLimits == NULL) quotaLimits = &g_logon.ScratchQuotas;
    package = provider != EXL_LOGON32_PROVIDER_WINNT50 ? g_logon.MsvPackage : g_logon.NegotiatePackage;

    status = L32pLogonUser(g_logon.LsaHandle, package, logonType, &userString, &domainString, &passwordString,
                           &logonId, tokenTarget, quotaLimits, &profile, &profileBytes, &subStatus);
    if (status >= 0) {
        if (profileBuffer == NULL) {
            if (profile != NULL) g_logon.LsaFreeReturnBuffer(profile);
        } else if (profile != NULL) {
            *profileBuffer = profile;
            *profileLength = profileBytes;
        }
        if (logonSid != NULL) *logonSid = L32FindLogonSid(*tokenTarget);
        if (token == NULL) CloseHandle(*tokenTarget);
        return TRUE;
    }
    if (status == EXL_STATUS_ACCOUNT_RESTRICTION) status = subStatus;
    ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;

invalid:
    ExCoreSetLastErrorFromNtStatus(EXL_STATUS_INVALID_PARAMETER);
    return FALSE;
}

BOOL WINAPI ExAdvapiLogonUserExW(const WCHAR *user, const WCHAR *domain, const WCHAR *password,
                                 DWORD logonType, DWORD logonProvider, HANDLE *token,
                                 PSID *logonSid, PVOID *profileBuffer, DWORD *profileLength,
                                 PVOID quotaLimits)
{
    int which = ExAdvapiIsServiceAccountNameW(user, domain);
    if (which != 0) {
        /* LocalService / NetworkService: ExW2kSvc's package logs them on (Windows
           2000's LSA cannot); XP's argument rules and results otherwise. */
        HANDLE serviceToken = (HANDLE)0;
        NTSTATUS status;
        if ((profileBuffer != NULL) != (profileLength != NULL)) {
            ExCoreSetLastErrorFromNtStatus(EXL_STATUS_INVALID_PARAMETER);
            return FALSE;
        }
        if (token != NULL) *token = (HANDLE)0;
        if (logonSid != NULL) *logonSid = NULL;
        if (profileBuffer != NULL) { *profileBuffer = NULL; *profileLength = 0; }
        if (quotaLimits != NULL) {
            EXL_QUOTA_LIMITS cleared = { 0 };
            *(EXL_QUOTA_LIMITS *)quotaLimits = cleared;
        }
        status = ExlPackageLogon(which, &serviceToken);
        if (status != EXL_STATUS_NOT_SUPPORTED) {
            if (status < 0) {
                ExCoreSetLastErrorFromNtStatus(status);
                return FALSE;
            }
            if (logonSid != NULL) *logonSid = L32FindLogonSid(serviceToken);
            if (token != NULL) *token = serviceToken;
            else CloseHandle(serviceToken);
            return TRUE;
        }
        /* the package is not installed: the LSA is asked, as XP asks it */
    }
    return LogonUserCommonExW(user, domain, password, logonType, logonProvider, token, logonSid, profileBuffer,
                              profileLength, (EXL_QUOTA_LIMITS *)quotaLimits);
}

/* Widen an ANSI account/domain string into a bounded wide buffer (CP_ACP, so a
   localized domain converts correctly). Returns a pointer to 'out', or NULL for
   a NULL input so the distinction survives. */
static const WCHAR *ExlWidenAcct(const char *src, WCHAR *out, int outChars)
{
    if (src == NULL) return (const WCHAR *)0;
    if (MultiByteToWideChar(EXL_CP_ACP, 0, src, -1, out, outChars) == 0)
        out[0] = 0;                              /* conversion failed: empty string */
    return out;
}

BOOL WINAPI ExAdvapiLogonUserA(const char *user, const char *domain, const char *password,
                               DWORD logonType, DWORD logonProvider, HANDLE *token)
{
    WCHAR userW[160], domainW[160];
    const WCHAR *uW = ExlWidenAcct(user, userW, 160);
    const WCHAR *dW = ExlWidenAcct(domain, domainW, 160);
    if (ExAdvapiIsServiceAccountNameW(uW, dW) != 0)
        return ExAdvapiLogonUserW(uW, dW, (const WCHAR *)0, logonType, logonProvider, token);
    return LogonUserA(user, domain, password, logonType, logonProvider, token);
}

/* LogonUserCommonA (77E10EB6), the extended form (XP's LogonUserExA): each
   string converted to Unicode in the ANSI code page (RtlAnsiStringToUnicodeString,
   so a localized account converts as the system's code page has it), the
   wide function called, and the converted password wiped before it is freed. */
typedef NTSTATUS (WINAPI *PFN_RtlAnsiStringToUnicodeString)(EXL_UNICODE_STRING *destination,
                                                            EXL_ANSI_STRING *source, BOOLEAN allocate);
typedef VOID     (WINAPI *PFN_RtlFreeUnicodeString)(EXL_UNICODE_STRING *string);

BOOL WINAPI ExAdvapiLogonUserExA(const char *user, const char *domain, const char *password,
                                 DWORD logonType, DWORD logonProvider, HANDLE *token,
                                 PSID *logonSid, PVOID *profileBuffer, DWORD *profileLength,
                                 PVOID quotaLimits)
{
    PFN_RtlAnsiStringToUnicodeString toUnicode =
        (PFN_RtlAnsiStringToUnicodeString)ExCoreGetNtRoutine("RtlAnsiStringToUnicodeString");
    PFN_RtlFreeUnicodeString freeString = (PFN_RtlFreeUnicodeString)ExCoreGetNtRoutine("RtlFreeUnicodeString");
    EXL_ANSI_STRING ansi;
    EXL_UNICODE_STRING userW = { 0, 0, NULL }, domainW = { 0, 0, NULL }, passwordW = { 0, 0, NULL };
    NTSTATUS status;
    BOOL result = FALSE;

    InitAnsiString(&ansi, user);
    status = toUnicode(&userW, &ansi, TRUE);
    if (status >= 0) {
        InitAnsiString(&ansi, domain);
        status = toUnicode(&domainW, &ansi, TRUE);
        if (status >= 0) {
            InitAnsiString(&ansi, password);
            status = toUnicode(&passwordW, &ansi, TRUE);
            if (status >= 0)
                result = ExAdvapiLogonUserExW(userW.Buffer, domainW.Buffer, passwordW.Buffer, logonType,
                                              logonProvider, token, logonSid, profileBuffer, profileLength,
                                              quotaLimits);
        }
    }
    if (status < 0) ExCoreSetLastErrorFromNtStatus(status);
    if (userW.Buffer != NULL) freeString(&userW);
    if (domainW.Buffer != NULL) freeString(&domainW);
    if (passwordW.Buffer != NULL) {
        WipeBytes(passwordW.Buffer, passwordW.Length);
        freeString(&passwordW);
    }
    return result;
}
