/*===========================================================================
  exadvapi_token.c -- ExAdvapi GetTokenInformation compatibility for Windows 2000.

  WHAT THIS FIXES
    Windows XP added TOKEN_INFORMATION_CLASS values that Windows 2000's
    advapi32!GetTokenInformation does not accept; querying one returns FALSE with
    ERROR_INVALID_PARAMETER (87). Windows Installer 4.5's Software Restriction
    Policy (WinSafer) trust check queries TokenSandBoxInert (class 15, a Windows XP
    addition) to decide whether the caller's token is "sandbox inert" and so
    bypasses SRP. On Windows 2000 that query fails with error 87, so MSI's SRP
    processing cannot complete: the package is declared "not trusted" and the
    install is rejected. The symptom is error 1625 (ERROR_INSTALL_PACKAGE_REJECTED)
    for a client-side (full-UI) install; the SAME SRP step on the LocalSystem
    MSIServer aborts a quiet /qn install to 1603 before it writes any log line.
    (Confirmed by the client verbose log, which shows immediately under
    "SOFTWARE RESTRICTION POLICY: Verifying package ...":
        GetTokenInformation failed with error 87
        ... C:\WEBFLDRS.MSI is not considered to be trusted ...
        MainEngineThread is returning 1625.)

  WHY THE W2K-CORRECT ANSWER IS "INERT" (the value 1)
    TokenSandBoxInert reports whether the system does NOT apply Software Restriction
    Policy (and, later, AppLocker) to processes using the token. SRP is itself a
    Windows XP addition; Windows 2000 ships no SRP or AppLocker subsystem at all, so
    on Windows 2000 SRP is applied to NO token. The accurate answer to the question
    this class actually asks -- "is this token exempt from software restriction
    policy?" -- is therefore YES on Windows 2000, for every token, because no policy
    exists that could apply. Reporting the value 1 ("inert") states that true fact;
    it is the W2K-correct answer, not a bypass of a policy that is present.

    This is also what lets Windows Installer 4.5 proceed. MSI 4.5's trust check
    reads exactly this value and branches on it (confirmed by RE of msi.dll):
      - value 1  -> "permitted to run (SANDBOX_INERT)"; the short, correct path,
                    which needs only SaferCreateLevel (genuinely implemented in
                    exadvapi_safer.c and forwarded from advapi32 -- see
                    tools/augment_advapi32.py).
      - value !=1 -> MSI tries to reload the SRP policy from the registry through
                    the XP-only advapi32 export SaferiChangeRegistryScope, which W2K
                    does not provide; that call cannot be satisfied, so MSI logs
                    "Unable to reload software restriction policy ... GetLastError =
                    1" and rejects the package (install error 1625 / 1603).
    Reporting 0 and instead emulating an empty SRP policy engine (SaferiChange-
    RegistryScope + SaferIdentifyLevel + SaferComputeTokenFromLevel all reporting
    "unrestricted") would reach the same "allowed" outcome by a much longer road.
    Both are correct for a system with no restrictions; reporting the token as inert
    is the faithful, minimal one and keeps the engine on its own well-tested path.

  SCOPE / SAFETY
    The wrapper forwards EVERY call to the genuine Windows 2000 routine first, and
    acts only when that routine FAILS with ERROR_INVALID_PARAMETER on an XP-era
    class it specifically models (currently TokenSandBoxInert). Any class Windows
    2000 supports returns the real result untouched; any XP-era class not modelled
    here keeps its genuine failure (no fabricated token data). So normal
    GetTokenInformation behaviour -- including correct failures -- is preserved for
    every other caller and class.

  MECHANISM (no file patched)
    The augmented advapi32 repoints its exported GetTokenInformation at this
    wrapper (a PE export forwarder) and republishes the untouched original at a
    fixed ordinal-only alias, which the wrapper calls through. See
    tools/augment_advapi32.py; EX_ADVAPI_REAL_GETTOKENINFO_ORDINAL must match. The
    TOKEN_INFORMATION_CLASS numbers are the fixed Win32 enum, identical on every
    localized Windows 2000.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE mod, const char *name);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD err);

#define EXTK_ERROR_INVALID_PARAMETER   87
#define EXTK_ERROR_INSUFFICIENT_BUFFER 122

/* XP-era TOKEN_INFORMATION_CLASS value for the WinSafer SRP query (winnt.h). */
#define EXTK_TokenSandBoxInert  15

typedef BOOL (WINAPI *PFN_GetTokenInformation)(HANDLE, int, void *, DWORD, DWORD *);

/* Fixed ordinal under which the augmented advapi32 keeps the untouched original
   (ordinal-only alias, so no export name index shifts). Must match
   REAL_GETTOKENINFORMATION_ORDINAL in tools/augment_advapi32.py. */
#define EX_ADVAPI_REAL_GETTOKENINFO_ORDINAL  1001

static PFN_GetTokenInformation ExRealGetTokenInformation(void)
{
    static PFN_GetTokenInformation cached = NULL;
    if (cached == NULL) {
        HANDLE adv = GetModuleHandleW(L"advapi32.dll");
        if (adv != NULL) {
            FARPROC fn = GetProcAddress(adv, (const char *)(ULONG_PTR)EX_ADVAPI_REAL_GETTOKENINFO_ORDINAL);
            if (fn == NULL) fn = GetProcAddress(adv, "GetTokenInformation");   /* un-augmented fallback */
            cached = (PFN_GetTokenInformation)fn;
        }
    }
    return cached;
}

BOOL WINAPI ExAdvapiGetTokenInformation(HANDLE TokenHandle, int TokenInformationClass,
                                        void *TokenInformation, DWORD TokenInformationLength,
                                        DWORD *ReturnLength)
{
    PFN_GetTokenInformation real = ExRealGetTokenInformation();
    BOOL ok;
    if (real == NULL) { SetLastError(EXTK_ERROR_INVALID_PARAMETER); return FALSE; }

    /* Normal path: let Windows 2000 answer. Only intervene on its specific
       "unknown class" rejection of an XP-era class. */
    ok = real(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength);
    if (ok || GetLastError() != EXTK_ERROR_INVALID_PARAMETER)
        return ok;

    if (TokenInformationClass == EXTK_TokenSandBoxInert) {
        /* TokenSandBoxInert is a single DWORD: nonzero means "software restriction
           policy is NOT applied to this token". Windows 2000 has no SRP subsystem,
           so SRP governs no token -- the W2K-correct value is 1 ("inert"). MSI 4.5
           checks specifically for 1; see the header note for the full rationale. */
        if (ReturnLength) *ReturnLength = sizeof(DWORD);
        if (TokenInformation == NULL || TokenInformationLength < sizeof(DWORD)) {
            SetLastError(EXTK_ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        *(DWORD *)TokenInformation = 1;   /* Windows 2000: no SRP governs any token */
        return TRUE;
    }

    /* Any other XP-era class we do not model: leave the genuine failure intact. */
    return FALSE;
}
