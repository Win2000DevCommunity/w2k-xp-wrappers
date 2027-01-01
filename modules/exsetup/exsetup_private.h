/*===========================================================================
  exsetup_private.h -- declarations shared by ExSetup.dll's source files.

  ExSetup.dll holds the setupapi functions of Windows XP SP3 whose CODE Windows
  XP changed or added; the augmented setupapi.dll forwards each of them here
  (tools/augment_sysrepl_office.py, FORWARDERS["SETUPAPI.DLL"]). The functions
  Windows XP merely RENAMED (StringTableInitialize became
  pSetupStringTableInitialize, MyMalloc pSetupMalloc, ...) are not here at all:
  the augmented setupapi exports Windows XP's name as a second name of Windows
  2000's own function (the recipe's "synonym"), as on Windows XP where both
  names are one function.

  What ExSetup's functions share is Windows 2000's setupapi itself: its global
  flags word (read through setupapi's own pSetupGetGlobalFlags, written
  through its original pSetupSetGlobalFlags; every setupapi function consults
  it -- so a flag ExSetup sets changes how Windows 2000's setupapi behaves, as
  on Windows XP), and its allocator (DuplicateString / MyFree / MyMalloc, the
  functions Windows XP calls pSetupDuplicateString / pSetupFree /
  pSetupMalloc).

  Layouts follow the Windows XP SDK/DDK headers (wintrust.h, mscat.h) and the
  private setupapi header's flag names; the system headers are not used (the
  project builds without them).
===========================================================================*/
#ifndef EXSETUP_PRIVATE_H
#define EXSETUP_PRIVATE_H

#include "excore.h"

/*---------------------------------------------------------------------------
  Basic types not in excore.h.
---------------------------------------------------------------------------*/
typedef HANDLE EXS_HKEY;                       /* a registry key handle        */
#define EXS_HKEY_LOCAL_MACHINE ((EXS_HKEY)(ULONG_PTR)0x80000002UL)

typedef struct _EXS_GUID {                     /* GUID                         */
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} EXS_GUID;

#define EXS_MAX_PATH 260

/* Win32 errors and HRESULTs the functions return. */
#define EXS_NO_ERROR                 0u
#define EXS_ERROR_FILE_NOT_FOUND     2u
#define EXS_ERROR_NOT_ENOUGH_MEMORY  8u
#define EXS_ERROR_PROC_NOT_FOUND     127u     /* 0x7F                         */
#define EXS_ERROR_INVALID_DATA       13u      /* 0xD                          */
#define EXS_ERROR_INVALID_PARAMETER  87u      /* 0x57                         */
#define EXS_ERROR_ALREADY_EXISTS     183u     /* 0xB7                         */
#define EXS_TRUST_E_FAIL             0x800B010Bu

/*---------------------------------------------------------------------------
  setupapi's global flags (PSPGF_*): one process-wide word Windows 2000's
  setupapi keeps and consults (bit values as Windows XP's private setupapi
  header names them; Windows 2000's setupapi already honours NO_RUNONCE,
  NO_BACKUP, NONINTERACTIVE and NO_VERIFY_INF).
---------------------------------------------------------------------------*/
#define PSPGF_NO_RUNONCE          0x00000001u  /* inhibit RunOnce processing   */
#define PSPGF_NO_BACKUP           0x00000002u  /* inhibit automatic backup     */
#define PSPGF_NONINTERACTIVE      0x00000004u  /* inhibit all user interface   */
#define PSPGF_SERVER_SIDE_RUNONCE 0x00000008u  /* batch RunOnce for the server */
#define PSPGF_NO_VERIFY_INF       0x00000010u  /* do not verify INF signatures */
#define PSPGF_UNATTENDED_SETUP    0x00000020u  /* a full unattended setup      */
#define PSPGF_MINIMAL_EMBEDDED    0x00000040u  /* embedded: minimal footprint  */
#define PSPGF_NO_SCE_EMBEDDED     0x00000080u  /* embedded: no SCE             */
#define PSPGF_AUTOFAIL_VERIFIES   0x00000100u  /* fail every signature check   */

/* The bits no caller can change: Windows XP's setupapi starts its
   GlobalSetupFlagsOverride at PSPGF_MINIMAL_EMBEDDED | PSPGF_NO_SCE_EMBEDDED
   (0xC0, setupapi 5.1.2600.5512 .data) -- only an embedded system sets them,
   while loading. */
#define EXS_PINNED_GLOBAL_FLAGS   (PSPGF_MINIMAL_EMBEDDED | PSPGF_NO_SCE_EMBEDDED)

/* setupapi's pSetupSetGlobalFlags is repointed at ExSetup (which applies the
   pins); Windows 2000's original stays reachable at this ordinal-only alias of
   the augmented setupapi -- a contract with SETUPAPI_FIRST_ALIAS and the order
   of SETUPAPI_REDIRECTS in tools/augment_sysrepl_office.py. */
#define EXSETUP_FIRST_ALIAS_ORDINAL            1100u
#define EXSETUP_ORIGINAL_SET_GLOBAL_FLAGS      (EXSETUP_FIRST_ALIAS_ORDINAL + 0u)
/* SetupInstallFromInfSectionW / A, repointed at ExSetup for Windows XP's
   flags (exsetup_infsection.c); their originals stay at the next aliases. */
#define EXSETUP_ORIGINAL_INSTALL_FROM_INF_SECTION_W (EXSETUP_FIRST_ALIAS_ORDINAL + 1u)
#define EXSETUP_ORIGINAL_INSTALL_FROM_INF_SECTION_A (EXSETUP_FIRST_ALIAS_ORDINAL + 2u)
/* The functions behind which setupapi searches for drivers, repointed at ExSetup so that
   it is there when INFs are read (exsetup_infview.c); their originals. */
#define EXSETUP_ORIGINAL_BUILD_DRIVER_INFO_LIST (EXSETUP_FIRST_ALIAS_ORDINAL + 3u)
#define EXSETUP_ORIGINAL_CALL_CLASS_INSTALLER   (EXSETUP_FIRST_ALIAS_ORDINAL + 4u)
#define EXSETUP_ORIGINAL_SELECT_DEVICE          (EXSETUP_FIRST_ALIAS_ORDINAL + 5u)
#define EXSETUP_ORIGINAL_SELECT_OEM_DRIVER      (EXSETUP_FIRST_ALIAS_ORDINAL + 6u)
#define EXSETUP_ORIGINAL_GET_WIZARD_PAGE        (EXSETUP_FIRST_ALIAS_ORDINAL + 7u)
/* setupapi's own callback, repointed at ExSetup for Windows XP's notices about the modules
   that are registered (exsetup_registration.c); its originals. */
#define EXSETUP_ORIGINAL_DEFAULT_CALLBACK_W     (EXSETUP_FIRST_ALIAS_ORDINAL + 8u)
#define EXSETUP_ORIGINAL_DEFAULT_CALLBACK_A     (EXSETUP_FIRST_ALIAS_ORDINAL + 9u)

/* Windows 2000's setupapi's own exports ExSetup builds on (build/setupapi.def). */
__declspec(dllimport) DWORD WINAPI pSetupGetGlobalFlags(void);
__declspec(dllimport) PWSTR WINAPI DuplicateString(PCWSTR source);      /* Windows XP: pSetupDuplicateString */
__declspec(dllimport) VOID  WINAPI MyFree(PVOID block);                 /* Windows XP: pSetupFree            */
__declspec(dllimport) PVOID WINAPI MyMalloc(DWORD size);                /* Windows XP: pSetupMalloc          */

/* Store setupapi's global flags word through Windows 2000's own
   pSetupSetGlobalFlags (the original, not the repointed name; exsetup.c). */
VOID ExSetupStoreGlobalFlags(DWORD flags);

/* kernel32's loader functions, and Windows 2000's original of a setupapi name
   the augmented setupapi repoints at ExSetup -- at its ordinal-only alias, or
   the name itself in a setupapi that was not augmented; never `ownEntry`
   (exsetup.c). */
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(PCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, PCSTR procedureName);
FARPROC ExSetupOriginalRoutine(FARPROC volatile *cache, ULONG aliasOrdinal, PCSTR name, FARPROC ownEntry);

/*---------------------------------------------------------------------------
  INF files: Windows 2000's setupapi exports both INF files of the module
  build on (exsetup_oeminf.c, exsetup_infsection.c). Windows XP renamed the
  helpers pSetupGetFileTitle, pSetupCaptureAndConvertAnsiArg and
  pSetupInfIsFromOemLocation.
---------------------------------------------------------------------------*/
#define EXS_ERROR_INVALID_HANDLE            6u          /* 0x6              */
#define EXS_ERROR_INSUFFICIENT_BUFFER       122u        /* 0x7A             */
#define EXS_ERROR_INVALID_FLAGS             1004u       /* 0x3EC            */
#define EXS_INFINFO_INF_SPEC_IS_HINF        1u

__declspec(dllimport) PCWSTR WINAPI MyGetFileTitle(PCWSTR filePath);
__declspec(dllimport) DWORD  WINAPI CaptureAndConvertAnsiArg(PCSTR ansiString, PWSTR *unicodeString);
__declspec(dllimport) BOOL   WINAPI InfIsFromOemLocation(PCWSTR infFileName, BOOL infDirectoryOnly);
__declspec(dllimport) BOOL   WINAPI SetupGetInfInformationW(const VOID *infSpec, DWORD searchControl,
                                                           PVOID returnBuffer, DWORD returnBufferSize,
                                                           DWORD *requiredSize);
__declspec(dllimport) BOOL   WINAPI SetupQueryInfFileInformationW(PVOID infInformation, UINT infIndex,
                                                                 PWSTR returnBuffer, DWORD returnBufferSize,
                                                                 DWORD *requiredSize);
__declspec(dllimport) DWORD  WINAPI GetFullPathNameW(PCWSTR fileName, DWORD bufferLength, PWSTR buffer,
                                                    PWSTR *filePart);

/* Make setupapi read every INF with the models section meant for this Windows, in this
   process (exsetup_infview.c). */
VOID ExSetupReadInfsForThisWindows(void);

/* SP_ALTPLATFORM_INFO (setupapi.h, version 1): another system than the running one. Windows
   XP's version 2 goes on with the first version of Windows whose signatures count. */
typedef struct _EXS_ALTPLATFORM_INFO {
    DWORD cbSize;
    DWORD Platform;                            /* VER_PLATFORM_...             */
    DWORD MajorVersion;
    DWORD MinorVersion;
    WORD  ProcessorArchitecture;               /* PROCESSOR_ARCHITECTURE_...   */
    WORD  Reserved;
} EXS_ALTPLATFORM_INFO;
#define EXS_ALTPLATFORM_INFO_SIZE_1         sizeof(EXS_ALTPLATFORM_INFO)
#define EXS_ALTPLATFORM_INFO_SIZE_2         (sizeof(EXS_ALTPLATFORM_INFO) + 2u * sizeof(DWORD))

/* An SP_INF_INFORMATION for `infSpec` (a name to search for, or an open
   INF's handle), in setupapi's own allocation (MyFree); NULL with the last
   error set (exsetup_oeminf.c). */
PVOID ExSetupInfInformationFor(const VOID *infSpec, DWORD searchControl);

/*---------------------------------------------------------------------------
  wintrust (build/wintrust.def): Authenticode policy and the catalog database.
---------------------------------------------------------------------------*/
typedef struct _EXS_WINTRUST_FILE_INFO {       /* WINTRUST_FILE_INFO           */
    DWORD           cbStruct;
    PCWSTR          pcwszFilePath;
    HANDLE          hFile;
    const EXS_GUID *pgKnownSubject;
} EXS_WINTRUST_FILE_INFO;

typedef struct _EXS_WINTRUST_DATA {            /* WINTRUST_DATA (Windows XP's) */
    DWORD  cbStruct;
    PVOID  pPolicyCallbackData;
    PVOID  pSIPClientData;
    DWORD  dwUIChoice;
    DWORD  fdwRevocationChecks;
    DWORD  dwUnionChoice;
    EXS_WINTRUST_FILE_INFO *pFile;
    DWORD  dwStateAction;
    HANDLE hWVTStateData;
    PWSTR  pwszURLReference;
    DWORD  dwProvFlags;
    DWORD  dwUIContext;                        /* the field Windows XP added   */
} EXS_WINTRUST_DATA;

#define EXS_WTD_UI_NONE                 2u
#define EXS_WTD_REVOKE_NONE             0u
#define EXS_WTD_CHOICE_FILE             1u
#define EXS_WTD_REVOCATION_CHECK_NONE   0x00000010u

typedef struct _EXS_CATALOG_INFO {             /* CATALOG_INFO                 */
    DWORD cbStruct;
    WCHAR wszCatalogFile[EXS_MAX_PATH];
} EXS_CATALOG_INFO;

typedef HANDLE EXS_HCATADMIN;
typedef HANDLE EXS_HCATINFO;

__declspec(dllimport) LONG WINAPI WinVerifyTrust(HANDLE window, EXS_GUID *action, PVOID data);
__declspec(dllimport) BOOL WINAPI CryptCATAdminAcquireContext(EXS_HCATADMIN *catAdmin,
                                                              const EXS_GUID *subsystem, DWORD flags);
__declspec(dllimport) EXS_HCATINFO WINAPI CryptCATAdminAddCatalog(EXS_HCATADMIN catAdmin, PWSTR catalogFile,
                                                                 PWSTR selectBaseName, DWORD flags);
__declspec(dllimport) BOOL WINAPI CryptCATAdminReleaseCatalogContext(EXS_HCATADMIN catAdmin,
                                                                     EXS_HCATINFO catInfo, DWORD flags);
__declspec(dllimport) BOOL WINAPI CryptCATAdminReleaseContext(EXS_HCATADMIN catAdmin, DWORD flags);
__declspec(dllimport) BOOL WINAPI CryptCATCatalogInfoFromContext(EXS_HCATINFO catInfo,
                                                                 EXS_CATALOG_INFO *info, DWORD flags);

/* DRIVER_ACTION_VERIFY: the driver-signing policy provider, and the subsystem
   of the driver catalogs ({F750E6C3-38EE-11D1-85E5-00C04FC295EE}). */
extern const EXS_GUID g_exsDriverVerifyGuid;

/*---------------------------------------------------------------------------
  kernel32 / advapi32 (the module links both).
---------------------------------------------------------------------------*/
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD error);
__declspec(dllimport) VOID  WINAPI GetSystemTime(SYSTEMTIME *systemTime);
__declspec(dllimport) UINT  WINAPI GetSystemDirectoryW(PWSTR buffer, UINT size);
__declspec(dllimport) PWSTR WINAPI lstrcpynW(PWSTR destination, PCWSTR source, INT maximum);
__declspec(dllimport) PWSTR WINAPI lstrcpyW(PWSTR destination, PCWSTR source);
__declspec(dllimport) INT   WINAPI lstrlenW(PCWSTR string);

__declspec(dllimport) LONG WINAPI RegOpenKeyExW(EXS_HKEY key, PCWSTR subKey, DWORD options, DWORD access,
                                                EXS_HKEY *result);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(EXS_HKEY key, PCWSTR valueName, DWORD *reserved,
                                                   DWORD *type, BYTE *data, DWORD *dataSize);
__declspec(dllimport) LONG WINAPI RegSetValueExW(EXS_HKEY key, PCWSTR valueName, DWORD reserved, DWORD type,
                                                 const BYTE *data, DWORD dataSize);
__declspec(dllimport) LONG WINAPI RegCloseKey(EXS_HKEY key);

#define EXS_KEY_READ        0x00020019u        /* KEY_READ                     */
#define EXS_KEY_READ_WRITE  0x0002001Fu        /* KEY_READ | KEY_WRITE         */
#define EXS_REG_BINARY      3u
#define EXS_REG_DWORD       4u

#endif /* EXSETUP_PRIVATE_H */
