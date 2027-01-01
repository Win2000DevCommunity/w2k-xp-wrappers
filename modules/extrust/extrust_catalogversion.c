/*===========================================================================
  extrust_catalogversion.c -- the Windows version an installed catalog was
                              brought for.

  A setup program that was given Windows XP installs packages that are signed
  for Windows XP (extrust_driverpolicy.c): setupapi adds the package's catalog
  to the catalog store (CryptCATAdminAddCatalog) and copies its files. From then
  on others ask about these files -- Windows File Protection, in winlogon, when
  one of them takes the place of a protected file of Windows 2000; the signature
  check of a driver that Plug and Play installs later. They see Windows 2000,
  which the catalog does not name, and the files would be unknown to them:
  Windows File Protection would put back the old file, or ask for the Windows CD
  ("Files that are required for Windows to run properly have been replaced by
  unrecognized versions"). On Windows XP the same package is known to everyone.

  So the version the setup program saw is kept with the catalog, in the registry:
      HKLM\SOFTWARE\ExWrapper\CatalogVersions
          "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\WMP10.cat" = 0x00050001
  -- the catalog's place in the catalog store, and major and minor version in the
  two halves of the number -- and the policy for drivers asks for that version
  too when such a catalog is refused for Windows 2000. Only an administrator can
  write there, as only an administrator can add a catalog. A catalog that a
  program without another version puts in the same place, and one that is removed,
  lose the note.
===========================================================================*/
#include "extrust_private.h"

__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *opened);
__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(HANDLE key, LPCWSTR subKey, DWORD reserved, LPWSTR keyClass,
                                                   DWORD options, DWORD access, LPVOID security, HANDLE *created,
                                                   DWORD *disposition);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data,
                                                    DWORD *dataBytes);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HANDLE key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data,
                                                  DWORD dataBytes);
__declspec(dllimport) LONG  WINAPI RegDeleteValueW(HANDLE key, LPCWSTR name);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD error);

#define HKEY_LOCAL_MACHINE_     ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_QUERY_VALUE_        0x0001u
#define KEY_SET_VALUE_          0x0002u
#define REG_DWORD_              4u
#define ERROR_SUCCESS_          0
#define VER_PLATFORM_WIN32_NT_  2u

static const WCHAR kCatalogVersionsKey[] = L"SOFTWARE\\ExWrapper\\CatalogVersions";

/* A catalog's place in the catalog store, "{subsystem}\name": the last two parts of its path. */
static LPCWSTR PlaceInStore(LPCWSTR catalogPath)
{
    LPCWSTR scan, last = catalogPath, lastButOne = catalogPath;

    for (scan = catalogPath; *scan != 0; scan++) {
        if (*scan != L'\\') continue;
        lastButOne = last;
        last = scan + 1;
    }
    return lastButOne;
}

static VOID NoteVersion(LPCWSTR catalogPath, const EX_PROGRAM_VERSION *version)
{
    DWORD number = (version->Major << 16) | (version->Minor & 0xFFFFu);
    HANDLE key;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, kCatalogVersionsKey, 0, NULL, 0, KEY_SET_VALUE_, NULL, &key, NULL) !=
        ERROR_SUCCESS_)
        return;                                   /* the package is installed; others will see it as Windows 2000 does */
    RegSetValueExW(key, PlaceInStore(catalogPath), 0, REG_DWORD_, (const BYTE *)&number, sizeof(number));
    RegCloseKey(key);
}

VOID ExTrustForgetCatalogVersion(LPCWSTR catalogPath)
{
    HANDLE key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kCatalogVersionsKey, 0, KEY_SET_VALUE_, &key) != ERROR_SUCCESS_) return;
    RegDeleteValueW(key, PlaceInStore(catalogPath));
    RegCloseKey(key);
}

BOOL ExTrustCatalogVersion(LPCWSTR catalogPath, EX_PROGRAM_VERSION *version)
{
    DWORD number = 0, numberBytes = sizeof(number), type = 0;
    HANDLE key;
    LONG answer;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kCatalogVersionsKey, 0, KEY_QUERY_VALUE_, &key) != ERROR_SUCCESS_) return FALSE;
    answer = RegQueryValueExW(key, PlaceInStore(catalogPath), NULL, &type, (BYTE *)&number, &numberBytes);
    RegCloseKey(key);
    if (answer != ERROR_SUCCESS_ || type != REG_DWORD_ || numberBytes != sizeof(number)) return FALSE;
    version->Major = number >> 16;
    version->Minor = number & 0xFFFFu;
    version->PlatformId = VER_PLATFORM_WIN32_NT_;
    return TRUE;
}

/*---------------------------------------------------------------------------
  CryptCATAdminAddCatalog -- Windows 2000's own, which copies the catalog into
  the store and enters its members in the index; then the note.
---------------------------------------------------------------------------*/
typedef HANDLE (WINAPI *PFN_ADD_CATALOG)(HCATADMIN catalogAdministrator, LPWSTR catalogFile, LPWSTR selectBaseName,
                                         DWORD flags);

static PFN_ADD_CATALOG GenuineAddCatalog(void)
{
    static PFN_ADD_CATALOG volatile genuine;
    PFN_ADD_CATALOG found = genuine;

    if (found == NULL) {
        found = (PFN_ADD_CATALOG)ExTrustGenuineRoutine(ExTrustAliasAddCatalog, "CryptCATAdminAddCatalog",
                                                       (FARPROC)ExTrustCryptCATAdminAddCatalog);
        genuine = found;                          /* the same address in every thread */
    }
    return found;
}

HANDLE WINAPI ExTrustCryptCATAdminAddCatalog(HCATADMIN catalogAdministrator, LPWSTR catalogFile, LPWSTR selectBaseName,
                                             DWORD flags)
{
    PFN_ADD_CATALOG genuine = GenuineAddCatalog();
    EX_PROGRAM_VERSION seen;
    CATALOG_INFO added;
    HANDLE catalog;
    DWORD lastError;

    if (genuine == NULL) {
        SetLastError(ERROR_PROC_NOT_FOUND_);
        return NULL;
    }
    catalog = genuine(catalogAdministrator, catalogFile, selectBaseName, flags);
    if (catalog == NULL) return NULL;

    lastError = GetLastError();
    added.cbStruct = sizeof(added);
    if (CryptCATCatalogInfoFromContext(catalog, &added, 0)) {
        if (ExProgramSeesAnotherWindows(&seen)) NoteVersion(added.wszCatalogFile, &seen);
        else ExTrustForgetCatalogVersion(added.wszCatalogFile);
    }
    SetLastError(lastError);
    return catalog;
}
