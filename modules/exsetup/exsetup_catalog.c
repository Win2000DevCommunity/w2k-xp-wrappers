/*===========================================================================
  exsetup_catalog.c -- Windows XP SP3's driver-catalog verification and
                       installation (setupapi 5.1.2600.5512).

  pSetupVerifyCatalogFile and pSetupInstallCatalog are the functions Windows
  XP's Package Installer (update.exe) and driver installers use to check a
  catalog's signature and to add it to the system's catalog database. Windows
  2000's setupapi has the same pair under its older names (VerifyCatalogFile,
  InstallCatalog -- untouched: programs written for Windows 2000 keep them);
  Windows XP's versions differ:

    * both obey setupapi's global flags first: PSPGF_MINIMAL_EMBEDDED (an
      embedded system without signature checks) answers success at once, and
      PSPGF_AUTOFAIL_VERIFIES fails every check with TRUST_E_FAIL;
    * pSetupVerifyCatalogFile hands WinVerifyTrust Windows XP's WINTRUST_DATA
      (12 fields; wintrust reads the 11 it knows);
    * pSetupInstallCatalog treats ERROR_ALREADY_EXISTS from the catalog
      database as success -- the catalog is installed -- and then reports
      where the installed catalog is, and copies that path with a bound.

  Both work on the driver subsystem's catalogs (DRIVER_ACTION_VERIFY), with
  Windows 2000's own wintrust doing the cryptography and the database work.
===========================================================================*/
#include "exsetup_private.h"

/*
 * pSetupVerifyCatalogFile -- verify a catalog file's signature under the
 * driver-signing policy provider. Returns NO_ERROR or the trust result
 * (an HRESULT such as TRUST_E_NOSIGNATURE), as WinVerifyTrust gives it.
 *
 * Windows XP's code (7797307C): the global flags, then WinVerifyTrust(NULL,
 * DRIVER_ACTION_VERIFY, data) with no user interface, no revocation checks,
 * the catalog named as a file.
 */
DWORD WINAPI ExSetuppSetupVerifyCatalogFile(PCWSTR catalogFullPath)
{
    EXS_WINTRUST_DATA trustData;
    EXS_WINTRUST_FILE_INFO fileInfo;
    DWORD globalFlags = pSetupGetGlobalFlags();
    BYTE *clear;
    DWORD i;

    if (globalFlags & PSPGF_MINIMAL_EMBEDDED) return EXS_NO_ERROR;
    if (globalFlags & PSPGF_AUTOFAIL_VERIFIES) return EXS_TRUST_E_FAIL;

    clear = (BYTE *)&trustData;
    for (i = 0; i < sizeof(trustData); i++) clear[i] = 0;
    clear = (BYTE *)&fileInfo;
    for (i = 0; i < sizeof(fileInfo); i++) clear[i] = 0;

    trustData.cbStruct = sizeof(trustData);                    /* 0x30, Windows XP's size */
    trustData.dwUIChoice = EXS_WTD_UI_NONE;
    trustData.fdwRevocationChecks = EXS_WTD_REVOKE_NONE;
    trustData.dwUnionChoice = EXS_WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwProvFlags = EXS_WTD_REVOCATION_CHECK_NONE;
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = catalogFullPath;

    return (DWORD)WinVerifyTrust(NULL, (EXS_GUID *)&g_exsDriverVerifyGuid, &trustData);
}

/*
 * The full path of the driver-subsystem catalog `baseName` in the catalog
 * store. Windows XP asks wintrust (CryptCATAdminResolveCatalogPath, wintrust
 * 5.131.2600.5512 76C4DC41, which joins the catalog administrator's directory
 * and the name, failing with ERROR_NOT_ENOUGH_MEMORY past MAX_PATH). Windows
 * 2000's wintrust has no such export; it builds that directory as
 * <system directory>\CatRoot\<subsystem GUID>\ (wintrust 5.131.2195
 * 76949BD8, from GetSystemDirectory), so the same path is joined here from
 * the same parts. Returns FALSE (last error set) when it does not fit.
 */
static BOOL ResolveDriverCatalogPath(PCWSTR baseName, WCHAR fullPath[EXS_MAX_PATH])
{
    static const WCHAR kCatalogRootFolder[] = L"\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\";
    UINT systemLength = GetSystemDirectoryW(fullPath, EXS_MAX_PATH);
    INT folderLength = (INT)(sizeof(kCatalogRootFolder) / sizeof(WCHAR)) - 1;
    INT nameLength = lstrlenW(baseName);
    INT i;

    if (systemLength == 0 || systemLength >= EXS_MAX_PATH) return FALSE;     /* last error: the system's */
    if (systemLength > 0 && fullPath[systemLength - 1] == L'\\') systemLength--;   /* a root directory */
    if ((INT)systemLength + folderLength + nameLength + 1 > EXS_MAX_PATH) {
        SetLastError(EXS_ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (i = 0; i < folderLength; i++) fullPath[systemLength + i] = kCatalogRootFolder[i];
    for (i = 0; i <= nameLength; i++) fullPath[systemLength + folderLength + i] = baseName[i];
    return TRUE;
}

/*
 * pSetupInstallCatalog -- add the catalog `catalogFullPath` to the driver
 * subsystem's catalog database, under `newBaseName` when given; when
 * `newCatalogFullPath` is given (MAX_PATH characters) it receives the path
 * of the installed catalog. Returns NO_ERROR or a Win32 error.
 *
 * Windows XP's code (77972E61):
 *   - PSPGF_MINIMAL_EMBEDDED: nothing is installed; NO_ERROR, or
 *     ERROR_INVALID_PARAMETER when a path was asked for (there is none);
 *     PSPGF_AUTOFAIL_VERIFIES: TRUST_E_FAIL;
 *   - CryptCATAdminAcquireContext for DRIVER_ACTION_VERIFY, the two names
 *     copied with setupapi's allocator, CryptCATAdminAddCatalog;
 *   - added: the installed catalog's path from CryptCATCatalogInfoFromContext;
 *     ERROR_ALREADY_EXISTS: success -- with the path resolved from the base
 *     name when one is wanted (without a base name there is no name to
 *     resolve, and the error stands);
 *   - any failure without a last error is reported as ERROR_INVALID_DATA.
 */
DWORD WINAPI ExSetuppSetupInstallCatalog(PCWSTR catalogFullPath, PCWSTR newBaseName, PWSTR newCatalogFullPath)
{
    EXS_CATALOG_INFO catalogInfo;
    EXS_HCATADMIN catalogAdmin = NULL;
    EXS_HCATINFO catalogContext;
    PWSTR catalogPathCopy = NULL;
    PWSTR baseNameCopy = NULL;
    DWORD globalFlags = pSetupGetGlobalFlags();
    DWORD result = EXS_NO_ERROR;

    if (globalFlags & PSPGF_MINIMAL_EMBEDDED)
        return newCatalogFullPath != NULL ? EXS_ERROR_INVALID_PARAMETER : EXS_NO_ERROR;
    if (globalFlags & PSPGF_AUTOFAIL_VERIFIES)
        return EXS_TRUST_E_FAIL;

    if (!CryptCATAdminAcquireContext(&catalogAdmin, &g_exsDriverVerifyGuid, 0)) {
        result = GetLastError();
        return result != EXS_NO_ERROR ? result : EXS_ERROR_INVALID_DATA;
    }

    catalogPathCopy = DuplicateString(catalogFullPath);
    if (catalogPathCopy == NULL) {
        result = EXS_ERROR_NOT_ENOUGH_MEMORY;
    } else if (newBaseName != NULL && (baseNameCopy = DuplicateString(newBaseName)) == NULL) {
        result = EXS_ERROR_NOT_ENOUGH_MEMORY;
    } else {
        catalogContext = CryptCATAdminAddCatalog(catalogAdmin, catalogPathCopy, baseNameCopy, 0);
        if (catalogContext == NULL) {
            result = GetLastError();
            if (result == EXS_NO_ERROR) result = EXS_ERROR_INVALID_DATA;
            if (result == EXS_ERROR_ALREADY_EXISTS) {
                /* Installed already: success. Where it is can only be told
                   from the name it was installed under. */
                if (newCatalogFullPath == NULL) {
                    result = EXS_NO_ERROR;
                } else if (baseNameCopy != NULL) {
                    catalogInfo.cbStruct = sizeof(catalogInfo);
                    if (ResolveDriverCatalogPath(baseNameCopy, catalogInfo.wszCatalogFile))
                        result = EXS_NO_ERROR;
                }
            }
        } else {
            if (newCatalogFullPath != NULL) {
                catalogInfo.cbStruct = sizeof(catalogInfo);
                if (!CryptCATCatalogInfoFromContext(catalogContext, &catalogInfo, 0)) {
                    result = GetLastError();
                    if (result == EXS_NO_ERROR) result = EXS_ERROR_INVALID_DATA;
                }
            }
            CryptCATAdminReleaseCatalogContext(catalogAdmin, catalogContext, 0);
        }
        if (result == EXS_NO_ERROR && newCatalogFullPath != NULL)
            lstrcpynW(newCatalogFullPath, catalogInfo.wszCatalogFile, EXS_MAX_PATH);
    }

    CryptCATAdminReleaseContext(catalogAdmin, 0);
    if (catalogPathCopy != NULL) MyFree(catalogPathCopy);
    if (baseNameCopy != NULL) MyFree(baseNameCopy);
    return result;
}
