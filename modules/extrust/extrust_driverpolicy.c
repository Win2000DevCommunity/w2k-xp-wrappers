/*===========================================================================
  extrust_driverpolicy.c -- a package made for the Windows its setup program
                            was given is as good there as one for Windows 2000.

  WHAT THE POLICY ASKS
  --------------------
  Setup (setupapi) and Windows File Protection ask WinVerifyTrust about a file
  of a signed package with the policy for drivers, DRIVER_ACTION_VERIFY. Its
  last step, wintrust's DriverFinalPolicy, looks at the Windows versions the
  package's catalog was signed for -- the attribute OSAttr of the member or of
  the catalog: "2:5.0" is Windows 2000, "2:5.1" Windows XP, and there are ranges
  and lists ("2:4.x,2:5.0", "2:5.1-") -- and answers ERROR_APP_WRONG_OS when the
  Windows it runs on is none of them. Windows XP's wintrust (5.131.2600.5512)
  has the same step and the same answer.

  WHAT WAS WRONG
  --------------
  wintrust is a part of Windows and sees the version that runs, 5.0, in every
  program (modules/exversion/exversion_answer.c, answer 1a). A setup program
  that was given Windows XP so brought packages signed for Windows XP alone, and
  each of them was refused as if nobody had signed it. Found with Windows Media
  Player 10, whose setup installs seven such packages ("exception packages"):
  for every one Windows asked about a missing digital signature, and with the
  answer "no", or in a silent installation, setup failed with 0x800B0003.

  WHAT IS DONE
  ------------
  The augmented wintrust leads DriverFinalPolicy, which WinVerifyTrust finds by
  its exported name (the registration of trust providers in the registry names
  it), to this function. Windows 2000's own policy answers first. Only when it
  finds fault with nothing but the Windows version, and the program sees another
  Windows than the one that runs, is it asked once more, now for the version the
  program sees: the caller's own way to name a version, DRIVER_VER_INFO. The
  signature, its chain and the file's hash have been checked by then and are
  asked about again like the first time; no package that is not signed passes.

  A package is so accepted for Windows 2000 and for the program's Windows: the
  setup programs made for both keep working, and so do setupapi's checks of
  Windows 2000's own files in the same program. In a program that sees Windows
  2000 -- winlogon with Windows File Protection, the service controller, Explorer
  -- only the catalogs are asked about a second time that such a setup program has
  installed, for the version it saw (extrust_catalogversion.c). A caller that
  names a version itself gets the answer for that version, as before.
===========================================================================*/
#include "extrust_private.h"

/* This caller's answer to "for which Windows?" (softpub.h). */
typedef struct _EXT_WINDOWS_VERSION {             /* DRIVER_VER_MAJORMINOR */
    DWORD dwMajor;
    DWORD dwMinor;
} EXT_WINDOWS_VERSION;

typedef struct _EXT_DRIVER_VERSION_REQUEST {      /* DRIVER_VER_INFO */
    DWORD               cbStruct;
    ULONG_PTR           dwReserved1;
    ULONG_PTR           dwReserved2;
    DWORD               dwPlatform;               /* in: VER_PLATFORM_WIN32_NT                     */
    DWORD               dwVersion;                /* in: not used with the two versions below      */
    WCHAR               wszVersion[MAX_PATH];     /* out: the versions the catalog names           */
    WCHAR               wszSignedBy[MAX_PATH];    /* out: who signed                               */
    const VOID         *pcSignerCertContext;      /* out: the signer's certificate, ours to release */
    EXT_WINDOWS_VERSION sOSVersionLow;            /* in: Windows 2000 takes one version, so both   */
    EXT_WINDOWS_VERSION sOSVersionHigh;           /*     have to be the same                       */
} EXT_DRIVER_VERSION_REQUEST;

__declspec(dllimport) BOOL WINAPI CertFreeCertificateContext(const VOID *certificateContext);

#define ERROR_APP_WRONG_OS_  1151

typedef LONG (WINAPI *PFN_FINAL_POLICY)(EXT_PROVIDER_DATA *providerData);

static PFN_FINAL_POLICY GenuineDriverFinalPolicy(void)
{
    static PFN_FINAL_POLICY volatile genuine;
    PFN_FINAL_POLICY found = genuine;

    if (found == NULL) {
        found = (PFN_FINAL_POLICY)ExTrustGenuineRoutine(ExTrustAliasDriverFinalPolicy, "DriverFinalPolicy",
                                                        (FARPROC)ExTrustDriverFinalPolicy);
        genuine = found;                          /* the same address in every thread */
    }
    return found;
}

/* The policy's answer for `version` in place of the Windows that runs. */
static LONG AnswerForVersion(PFN_FINAL_POLICY genuine, EXT_PROVIDER_DATA *providerData, const EX_PROGRAM_VERSION *version)
{
    EXT_TRUST_DATA *trustData = providerData->pWintrustData;
    EXT_DRIVER_VERSION_REQUEST request;
    LONG answer;
    ULONG i;

    for (i = 0; i < sizeof(request) / sizeof(DWORD); i++) ((volatile DWORD *)&request)[i] = 0;
    request.cbStruct = sizeof(request);
    request.dwPlatform = version->PlatformId;
    request.sOSVersionLow.dwMajor = request.sOSVersionHigh.dwMajor = version->Major;
    request.sOSVersionLow.dwMinor = request.sOSVersionHigh.dwMinor = version->Minor;

    trustData->pPolicyCallbackData = &request;
    answer = genuine(providerData);
    trustData->pPolicyCallbackData = NULL;
    if (request.pcSignerCertContext != NULL) CertFreeCertificateContext(request.pcSignerCertContext);
    return answer;
}

LONG WINAPI ExTrustDriverFinalPolicy(EXT_PROVIDER_DATA *providerData)
{
    PFN_FINAL_POLICY genuine = GenuineDriverFinalPolicy();
    EX_PROGRAM_VERSION version;
    const EXT_TRUST_DATA *trustData;
    LONG answer;

    if (genuine == NULL) return ERROR_PROC_NOT_FOUND_;
    answer = genuine(providerData);
    if (answer != ERROR_APP_WRONG_OS_) return answer;
    trustData = providerData->pWintrustData;
    if (trustData->pPolicyCallbackData != NULL) return answer;         /* the caller has named a version itself */

    if (ExProgramSeesAnotherWindows(&version)) answer = AnswerForVersion(genuine, providerData, &version);
    if (answer == ERROR_APP_WRONG_OS_ && trustData->dwUnionChoice == EXT_CHOICE_CATALOG && trustData->pCatalog != NULL &&
        trustData->pCatalog->pcwszCatalogFilePath != NULL &&
        ExTrustCatalogVersion(trustData->pCatalog->pcwszCatalogFilePath, &version))
        answer = AnswerForVersion(genuine, providerData, &version);
    return answer;
}
