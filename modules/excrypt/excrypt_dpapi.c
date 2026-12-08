/*===========================================================================
  excrypt_dpapi.c -- CryptProtectData (Data Protection API) with Windows XP's
                     optional description, for every program on Windows 2000.

  CryptProtectData encrypts a block of data for the current user (or, with
  CRYPTPROTECT_LOCAL_MACHINE, for the computer) and returns an opaque blob
  that only CryptUnprotectData, run by the same user, turns back into the
  data. The caller may attach a readable description, which is stored in the
  blob and handed back by CryptUnprotectData.

  WHAT WINDOWS XP CHANGED
  -----------------------
  Reverse-engineered from the two crypt32s:

    Windows 2000 SP4 Rollup 1, crypt32 5.131.2195.6926 -- CryptProtectData
    (0x7c744955) begins with
        if (dataOut == NULL || dataIn == NULL || dataIn->pbData == NULL ||
            description == NULL)
            fail with ERROR_INVALID_PARAMETER;
    so the description is REQUIRED (Microsoft's documentation says the same:
    "Windows 2000: This parameter is required and cannot be set to NULL").

    Windows XP SP3, crypt32 5.131.2600.5512 -- CryptProtectData (0x77a8b942)
    begins with
        if (description == NULL) description = L"";      (0x77a8b975..b97c,
                                                           the string at
                                                           0x77a842b8)
        if (dataOut == NULL || dataIn == NULL || dataIn->pbData == NULL)
            fail with ERROR_INVALID_PARAMETER;
    and then does what Windows 2000 does: it binds to the DPAPI server in the
    LSA, sends the data, the description, the entropy and the flags across,
    and returns the server's blob (the description travels inside it).

  So on XP a NULL description protects the data with an EMPTY description,
  and CryptUnprotectData later hands back L"" for it. Programs written for XP
  pass NULL freely. Office 2010's SharePoint Workspace (GROOVE.EXE) protects
  its new account's secrets with
      CryptProtectData(&secret, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &blob)
  (GROOVE.EXE 0x2e1a3b11), turns Windows 2000's ERROR_INVALID_PARAMETER into
  an E_INVALIDARG error and stops its first-run wizard with "Account Creation
  Failure -- An account could not be created." (traced with gdb on Windows
  2000: harness/capture_licensetrace.py). Many other Office components call
  CryptProtectData (Outlook's OLMAPI32.DLL, MSO.DLL, CSI.DLL, the Social
  Connector, ...).

  HOW XP'S CONTRACT IS GIVEN HERE
  -------------------------------
  Exactly as XP does it: a NULL description becomes L"" and everything else
  -- the parameter checks, the server call, the blob, the errors -- is the
  genuine Windows 2000 routine's (kept at crypt32 ordinal 1100). With the
  description supplied, Windows 2000's checks give the same answers as XP's
  (XP's three remaining checks are Windows 2000's first three, with the same
  error), and the blob carries the same empty description XP's would.
===========================================================================*/
#include "excrypt_private.h"

#define ERROR_PROC_NOT_FOUND  127UL

__declspec(dllimport) VOID WINAPI SetLastError(DWORD error);

/* The description Windows XP stores when the caller gives none (XP crypt32
   0x77a842b8: an empty string). */
static const WCHAR NoDescription[] = { 0 };

/*===========================================================================
  CryptProtectData -- same signature and contract as Windows XP's.
===========================================================================*/
BOOL WINAPI ExCryptProtectData(DATA_BLOB *dataIn, LPCWSTR description, DATA_BLOB *optionalEntropy,
                               PVOID reserved, CRYPTPROTECT_PROMPTSTRUCT *promptStruct, DWORD flags,
                               DATA_BLOB *dataOut)
{
    PFN_CryptProtectData genuineCryptProtectData =
        (PFN_CryptProtectData)ExCryptNativeRoutine(ExNativeCryptProtectData);

    if (genuineCryptProtectData == NULL) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    if (description == NULL) description = NoDescription;     /* XP 0x77a8b975 */
    return genuineCryptProtectData(dataIn, description, optionalEntropy, reserved, promptStruct, flags,
                                   dataOut);
}
