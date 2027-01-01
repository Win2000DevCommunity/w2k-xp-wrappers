/*===========================================================================
  extrust_private.h -- declarations shared by the ExTrust module
                       (wintrust.dll additions for Windows 2000).

  ExTrust brings to Windows 2000 the wintrust functions Windows XP added
  (wintrust 5.131.2600.5512, reverse engineered); the augmented wintrust.dll
  that ExWrapper installs (tools/augment_sysrepl_office.py, "WINTRUST.DLL")
  forwards their names here, so programs reach them statically, through a
  delay-load table or with GetProcAddress.

  Contents:
    * extrust.c          -- the module and its entry point;
    * extrust_catadmin.c -- CryptCATAdminRemoveCatalog and
                            CryptCATAdminResolveCatalogPath over Windows
                            2000's own catalog store, and Windows XP's rule
                            for the catalogs CryptCATAdminEnumCatalogFromHash
                            returns (a redirect of Windows 2000's own);
    * extrust_driverpolicy.c -- the policy for drivers and a program that was
                            given another Windows version (a redirect of
                            Windows 2000's own DriverFinalPolicy);
    * extrust_catalogversion.c -- the version such a program's packages were
                            brought for, kept with their catalogs (a redirect
                            of Windows 2000's own CryptCATAdminAddCatalog).
===========================================================================*/
#ifndef EXTRUST_PRIVATE_H
#define EXTRUST_PRIVATE_H

#include "excore.h"
#include "exprogramversion.h"

/*---------------------------------------------------------------------------
  Catalog administrator types (mscat.h).
---------------------------------------------------------------------------*/
typedef HANDLE HCATADMIN;   /* a catalog administrator context (CryptCATAdminAcquireContext) */

/* CryptCATCatalogInfoFromContext / CryptCATAdminResolveCatalogPath output. */
typedef struct _CATALOG_INFO {
    DWORD cbStruct;                      /* sizeof(CATALOG_INFO), 0x20C */
    WCHAR wszCatalogFile[MAX_PATH];      /* the catalog's full path */
} CATALOG_INFO;

/*---------------------------------------------------------------------------
  Trust provider types (wintrust.h), the members used here.
---------------------------------------------------------------------------*/
typedef struct _EXT_CATALOG_MEMBER {     /* WINTRUST_CATALOG_INFO: a file and the catalog it is looked up in */
    DWORD   cbStruct;
    DWORD   dwCatalogVersion;
    LPCWSTR pcwszCatalogFilePath;
} EXT_CATALOG_MEMBER;

typedef struct _EXT_TRUST_DATA {         /* WINTRUST_DATA: what WinVerifyTrust is asked */
    DWORD  cbStruct;
    LPVOID pPolicyCallbackData;          /* the policy's own question; for drivers a DRIVER_VER_INFO */
    LPVOID pSIPClientData;
    DWORD  dwUIChoice;
    DWORD  fdwRevocationChecks;
    DWORD  dwUnionChoice;                /* what the next member is: */
    const EXT_CATALOG_MEMBER *pCatalog;  /* with EXT_CHOICE_CATALOG */
} EXT_TRUST_DATA;
#define EXT_CHOICE_CATALOG  2u           /* WTD_CHOICE_CATALOG */

typedef struct _EXT_PROVIDER_DATA {      /* CRYPT_PROVIDER_DATA: one check on its way through the provider's steps */
    DWORD cbStruct;
    EXT_TRUST_DATA *pWintrustData;
} EXT_PROVIDER_DATA;

/*---------------------------------------------------------------------------
  Errors more than one unit returns.
---------------------------------------------------------------------------*/
#define ERROR_PROC_NOT_FOUND_  127

/*---------------------------------------------------------------------------
  Windows 2000's own routines whose names the augmented wintrust leads here:
  each stays reachable at an ordinal without a name (WINTRUST_REDIRECTS in
  tools/augment_sysrepl_office.py, in this order).
---------------------------------------------------------------------------*/
typedef enum _EXT_GENUINE_ROUTINE {
    ExTrustAliasEnumCatalogFromHash = 1100,
    ExTrustAliasDriverFinalPolicy   = 1101,
    ExTrustAliasAddCatalog          = 1102
} EXT_GENUINE_ROUTINE;

/* The genuine routine behind `name`, which leads to this module's `own` in an
   augmented wintrust; NULL when there is none. wintrust is in the process: a
   call reaches this module through it. */
FARPROC ExTrustGenuineRoutine(EXT_GENUINE_ROUTINE alias, LPCSTR name, FARPROC own);

/*---------------------------------------------------------------------------
  The Windows XP functions this module gives Windows 2000 (exported by the
  augmented wintrust.dll under these names, without the "ExTrust" prefix).
---------------------------------------------------------------------------*/
BOOL WINAPI ExTrustCryptCATAdminRemoveCatalog(HCATADMIN catalogAdministrator, LPCWSTR catalogFile,
                                              DWORD flags);
BOOL WINAPI ExTrustCryptCATAdminResolveCatalogPath(HCATADMIN catalogAdministrator, WCHAR *catalogFile,
                                                   CATALOG_INFO *catalogInfo, DWORD flags);

/* Windows 2000's own CryptCATAdminEnumCatalogFromHash, repointed by the
   augmented wintrust so that, as on Windows XP, a catalog whose file is gone
   is never returned. */
HANDLE WINAPI ExTrustCryptCATAdminEnumCatalogFromHash(HCATADMIN catalogAdministrator, BYTE *hash, DWORD hashSize,
                                                      DWORD flags, HANDLE *previousCatalog);

/* Windows 2000's own DriverFinalPolicy, repointed so that a program that was
   given another Windows version can install the packages made for it. */
LONG WINAPI ExTrustDriverFinalPolicy(EXT_PROVIDER_DATA *providerData);

/* Windows 2000's own CryptCATAdminAddCatalog, repointed so that the version
   the adding program sees is kept with the catalog. */
HANDLE WINAPI ExTrustCryptCATAdminAddCatalog(HCATADMIN catalogAdministrator, LPWSTR catalogFile, LPWSTR selectBaseName,
                                             DWORD flags);

/*---------------------------------------------------------------------------
  The version an installed catalog was brought for (extrust_catalogversion.c);
  `catalogPath` is its path in the catalog store.
---------------------------------------------------------------------------*/
/* FALSE: none was noted -- the catalog is for Windows 2000, or was there before. */
BOOL ExTrustCatalogVersion(LPCWSTR catalogPath, EX_PROGRAM_VERSION *version);
VOID ExTrustForgetCatalogVersion(LPCWSTR catalogPath);

/* wintrust: a catalog context's file (Windows 2000's own export). */
__declspec(dllimport) BOOL WINAPI CryptCATCatalogInfoFromContext(HANDLE catalogContext, CATALOG_INFO *catalogInfo,
                                                                 DWORD flags);

#endif /* EXTRUST_PRIVATE_H */
