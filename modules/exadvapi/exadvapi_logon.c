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
   were added by XP. Importing the Ex variants statically would make ExAdvapi.dll
   fail to load on W2K (and pop a blocking "entry point not found" dialog), so the
   base pair is imported statically (present on every target) and the Ex pair is
   resolved dynamically below, with a W2K emulation when the OS lacks them. */
__declspec(dllimport) BOOL WINAPI LogonUserW(const WCHAR *user, const WCHAR *domain,
                                             const WCHAR *password, DWORD logonType,
                                             DWORD logonProvider, HANDLE *token);
__declspec(dllimport) BOOL WINAPI LogonUserA(const char *user, const char *domain,
                                             const char *password, DWORD logonType,
                                             DWORD logonProvider, HANDLE *token);

/* Signatures of the XP-only Ex variants, for dynamic resolution. */
typedef BOOL (WINAPI *PFN_LogonUserExW)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD,
                                        HANDLE *, PSID *, PVOID *, DWORD *, PVOID);
typedef BOOL (WINAPI *PFN_LogonUserExA)(const char *, const char *, const char *, DWORD, DWORD,
                                        HANDLE *, PSID *, PVOID *, DWORD *, PVOID);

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

/* Resolve the XP-only real LogonUserExW / LogonUserExA once. Returns NULL on
   Windows 2000, whose advapi32 does not export them. */
static PFN_LogonUserExW ExlRealLogonUserExW(void)
{
    static PFN_LogonUserExW fn = (PFN_LogonUserExW)0;
    static int              done = 0;
    if (!done) {
        EXL_HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
        if (advapi == (EXL_HMODULE)0) advapi = LoadLibraryW(L"advapi32.dll");
        if (advapi != (EXL_HMODULE)0) fn = (PFN_LogonUserExW)GetProcAddress(advapi, "LogonUserExW");
        done = 1;
    }
    return fn;
}
static PFN_LogonUserExA ExlRealLogonUserExA(void)
{
    static PFN_LogonUserExA fn = (PFN_LogonUserExA)0;
    static int              done = 0;
    if (!done) {
        EXL_HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
        if (advapi == (EXL_HMODULE)0) advapi = LoadLibraryW(L"advapi32.dll");
        if (advapi != (EXL_HMODULE)0) fn = (PFN_LogonUserExA)GetProcAddress(advapi, "LogonUserExA");
        done = 1;
    }
    return fn;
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

/* LogonUserExW / LogonUserExA: NOT Windows XP's yet, and so not exported by
   the augmented advapi32 (DEFERRED_LOWLEVEL.md E2, OPEN). Windows XP's
   (LogonUserCommonW, advapi32 77DF45B6, and L32pLogonUser) give the caller
   LsaLogonUser's profile buffer, the logon SID (S-1-5-5-x-y, from the logon's
   LUID) and the quota limits; on Windows 2000 the account path below calls
   LogonUserW and returns none of them. XP's code is to be ported before the
   names are published; ExAdvapi's service-account logons use these entry
   points internally meanwhile. */
BOOL WINAPI ExAdvapiLogonUserExW(const WCHAR *user, const WCHAR *domain, const WCHAR *password,
                                 DWORD logonType, DWORD logonProvider, HANDLE *token,
                                 PSID *logonSid, PVOID *profileBuffer, DWORD *profileLength,
                                 PVOID quotaLimits)
{
    int which = ExAdvapiIsServiceAccountNameW(user, domain);
    if (which != 0) {
        HANDLE tok = (HANDLE)0;
        NTSTATUS status;
        if (token == NULL) { SetLastError(87); return FALSE; }
        (void)password; (void)logonType; (void)logonProvider;
        /* Normalize the extra OUT parameters so the caller never frees or reads
           an uninitialized value; the package path returns only the token. */
        if (logonSid != NULL)       *logonSid = (PSID)0;
        if (profileBuffer != NULL)  *profileBuffer = (PVOID)0;
        if (profileLength != NULL)  *profileLength = 0;
        (void)quotaLimits;          /* caller-owned buffer; left untouched        */
        status = ExlPackageLogon(which, &tok);
        if (status == EXL_STATUS_NOT_SUPPORTED)
            goto forwardEx;
        if (((LONG)status) < 0) {
            ExCoreSetLastErrorFromNtStatus(status);
            return FALSE;
        }
        *token = tok;
        return TRUE;
    }
forwardEx:
    {
        PFN_LogonUserExW realEx = ExlRealLogonUserExW();
        if (realEx != (PFN_LogonUserExW)0)
            return realEx(user, domain, password, logonType, logonProvider, token,
                          logonSid, profileBuffer, profileLength, quotaLimits);
        /* Windows 2000 has no LogonUserExW: emulate it with LogonUserW, returning
           just the token and zeroing the Ex-only outputs. */
        if (logonSid != NULL)      *logonSid = (PSID)0;
        if (profileBuffer != NULL) *profileBuffer = (PVOID)0;
        if (profileLength != NULL) *profileLength = 0;
        return LogonUserW(user, domain, password, logonType, logonProvider, token);
    }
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

BOOL WINAPI ExAdvapiLogonUserExA(const char *user, const char *domain, const char *password,
                                 DWORD logonType, DWORD logonProvider, HANDLE *token,
                                 PSID *logonSid, PVOID *profileBuffer, DWORD *profileLength,
                                 PVOID quotaLimits)
{
    WCHAR userW[160], domainW[160];
    const WCHAR *uW = ExlWidenAcct(user, userW, 160);
    const WCHAR *dW = ExlWidenAcct(domain, domainW, 160);
    if (ExAdvapiIsServiceAccountNameW(uW, dW) != 0)
        return ExAdvapiLogonUserExW(uW, dW, (const WCHAR *)0, logonType, logonProvider,
                                    token, logonSid, profileBuffer, profileLength, quotaLimits);
    {
        PFN_LogonUserExA realEx = ExlRealLogonUserExA();
        if (realEx != (PFN_LogonUserExA)0)
            return realEx(user, domain, password, logonType, logonProvider, token,
                          logonSid, profileBuffer, profileLength, quotaLimits);
        /* Windows 2000 has no LogonUserExA: emulate it with LogonUserA. */
        if (logonSid != NULL)      *logonSid = (PSID)0;
        if (profileBuffer != NULL) *profileBuffer = (PVOID)0;
        if (profileLength != NULL) *profileLength = 0;
        return LogonUserA(user, domain, password, logonType, logonProvider, token);
    }
}
