/*===========================================================================
  extrust.c -- ExTrust.dll, the wintrust.dll extension module of ExWrapper:
  the wintrust functions Windows XP added that programs written for XP use.

  Windows XP's wintrust (5.131.2600.5512) exports seven names Windows 2000's
  (5.131.2195.6824, Update Rollup 1) lacks. The augmented system wintrust.dll
  forwards those this module implements to it (tools/augment_sysrepl_office.py,
  "WINTRUST.DLL"; wintrust.dll joins the set):

    * CryptCATAdminRemoveCatalog, CryptCATAdminResolveCatalogPath -- the
      catalog administrator's removal of an installed catalog and its path
      resolution, over Windows 2000's own catalog store
      (extrust_catadmin.c). Windows XP's package installer, update.exe,
      removes the catalog it installed to trust its own INF with
      CryptCATAdminRemoveCatalog; without it the Windows Imaging Component,
      and with it the .NET Framework 3.0, failed to install.
    * CryptCATAdminEnumCatalogFromHash -- Windows 2000's own, repointed
      here by the augmented wintrust: as on Windows XP, a catalog whose file
      is gone is not returned (extrust_catadmin.c).

  The other five are Windows XP's own business or not yet given:
  I_CryptCatAdminMigrateToNewCatDB moves Windows 2000's catalog store into
  Windows XP's service database during an upgrade to XP -- there is no such
  database on Windows 2000; CryptCATAdminPauseServiceForBackup pauses that
  service; OpenPersonalTrustDBDialogEx, WTHelperCertCheckValidSignature and
  WTHelperGetFileHash are OPEN (DEFERRED_LOWLEVEL.md).

  The functions keep no state between calls but the address of Windows
  2000's own CryptCATAdminEnumCatalogFromHash, found on first use, so the
  entry point has nothing to set up. The module imports wintrust.dll itself (its catalog-store
  compaction); it is only ever loaded through wintrust's forwarders, so
  wintrust is already in the process when it is.
===========================================================================*/
#include "extrust_private.h"

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
