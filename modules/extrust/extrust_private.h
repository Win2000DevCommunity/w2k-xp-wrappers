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
                            returns (a redirect of Windows 2000's own).
===========================================================================*/
#ifndef EXTRUST_PRIVATE_H
#define EXTRUST_PRIVATE_H

#include "excore.h"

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
  The Windows XP functions this module gives Windows 2000 (exported by the
  augmented wintrust.dll under these names, without the "ExTrust" prefix).
---------------------------------------------------------------------------*/
BOOL WINAPI ExTrustCryptCATAdminRemoveCatalog(HCATADMIN catalogAdministrator, LPCWSTR catalogFile,
                                              DWORD flags);
BOOL WINAPI ExTrustCryptCATAdminResolveCatalogPath(HCATADMIN catalogAdministrator, WCHAR *catalogFile,
                                                   CATALOG_INFO *catalogInfo, DWORD flags);

/* Windows 2000's own CryptCATAdminEnumCatalogFromHash, repointed by the
   augmented wintrust (the genuine routine at its ordinal-only alias 1100)
   so that, as on Windows XP, a catalog whose file is gone is never returned. */
HANDLE WINAPI ExTrustCryptCATAdminEnumCatalogFromHash(HCATADMIN catalogAdministrator, BYTE *hash, DWORD hashSize,
                                                      DWORD flags, HANDLE *previousCatalog);

#endif /* EXTRUST_PRIVATE_H */
