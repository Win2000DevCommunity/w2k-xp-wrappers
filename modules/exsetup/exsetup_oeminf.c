/*===========================================================================
  exsetup_oeminf.c -- Windows XP SP3's SetupUninstallOEMInfW / A
                      (setupapi 5.1.2600.5512, reverse engineered with REA's
                      Ghidra and its symbols).

  Windows XP added SetupUninstallOEMInf: it removes a third-party INF that
  SetupCopyOEMInf put into the system's INF folder (as oem<N>.inf) together
  with its precompiled form (.pnf) and the catalog installed with it
  (oem<N>.cat). Kaspersky Anti-Virus 2019's driver installers (drvins32.dll,
  drvinst.dll) and its network configuration tool (netcfg.exe) import it; a
  module importing a name setupapi lacks does not load at all.

  WINDOWS XP'S CODE, STEP FOR STEP
  ---------------------------------
  SetupUninstallOEMInfW(InfFileName, Flags, Reserved)
    * a flag other than SUOI_FORCEDELETE (1): ERROR_INVALID_FLAGS, FALSE;
    * Reserved not NULL: ERROR_INVALID_PARAMETER, FALSE;
    * within an exception frame (a fault on the caller's string becomes
      ERROR_INVALID_PARAMETER; ExCoreGuardedCall here):
        - InfFileName must be a bare file name (its file title is itself),
          else ERROR_INVALID_PARAMETER;
        - the INF folder (<the system's Windows folder>\INF) and the name
          joined (MAX_PATH characters at most);
        - the file must exist (FindFirstFile with critical-error boxes off;
          its error otherwise);
        - pSetupUninstallOEMInf below;
    * the error becomes the last error, and TRUE when it is NO_ERROR.
  pSetupUninstallOEMInf(InfFullPath, Flags, &Error)
    * without SUOI_FORCEDELETE: when any device's driver key names this INF
      as its InfPath (pAnyDeviceUsingInf below), the error is GetLastError()
      at that moment -- on Windows XP SP3 that is the device enumeration's
      own end, ERROR_NO_MORE_ITEMS (Windows Vista introduced
      ERROR_INF_IN_USE_BY_DEVICES for this) -- and nothing is removed;
    * a name without an extension: nothing is removed, success;
    * the catalog of the same name (<name>.CAT) removed from the driver
      catalog database (pSetupUninstallCatalog below; its failure is logged
      only), the .PNF deleted (its failure ignored), the .INF deleted (its
      failure is the error).
  pAnyDeviceUsingInf(InfFullPath)
    * every device of every class (SetupDiGetClassDevs, DIGCF_ALLCLASSES):
      its driver key (DIREG_DRV, KEY_READ) opened and its InfPath value
      compared with the INF's file title (case ignored); TRUE when one
      matches, and when the device list cannot be made (Windows XP's
      ERROR_OUTOFMEMORY case), FALSE otherwise -- every device is looked at
      either way.
  pSetupUninstallCatalog(CatalogName)
    * setupapi's global flags first: PSPGF_MINIMAL_EMBEDDED, nothing to do;
      PSPGF_AUTOFAIL_VERIFIES, TRUST_E_FAIL;
    * CryptCATAdminAcquireContext on the driver subsystem
      (DRIVER_ACTION_VERIFY), CryptCATAdminRemoveCatalog, the context
      released; a failure without a last error is ERROR_INVALID_DATA.
  SetupUninstallOEMInfA: the name converted to Unicode (the system's ANSI
    code page; a conversion failure is the error and FALSE), the W form, its
    last error kept.

  ON WINDOWS 2000
  ---------------
  The same, over Windows 2000's own setupapi -- the device enumeration and
  driver keys, and the very helpers Windows XP calls under the names it gave
  them (pSetupGetFileTitle, pSetupConcatenatePaths, pSetupFileExists,
  pSetupCaptureAndConvertAnsiArg are Windows 2000's MyGetFileTitle,
  ConcatenatePaths, FileExists, CaptureAndConvertAnsiArg) -- and wintrust
  (the catalog database; CryptCATAdminRemoveCatalog is Windows XP's, from
  ExTrust, which the augmented wintrust forwards to).
  What is not reproduced: the entries Windows XP writes to setupapi.log
  (its logging is internal to setupapi), and two leaks -- Windows XP never
  destroys the device list pAnyDeviceUsingInf makes; here it is destroyed.
  The INF folder is the system's Windows folder as Windows names it
  (GetSystemWindowsDirectoryW), whatever its name and drive.
===========================================================================*/
#include "exsetup_private.h"

#define EXS_SUOI_FORCEDELETE        0x00000001u
#define EXS_ERROR_INVALID_FLAGS     1004u       /* 0x3EC                        */
#define EXS_ERROR_OUTOFMEMORY       14u         /* 0xE                          */
#define EXS_DIGCF_ALLCLASSES        0x00000004u
#define EXS_DICS_FLAG_GLOBAL        0x00000001u
#define EXS_DIREG_DRV               0x00000002u
#define EXS_REG_SZ                  1u
#define EXS_INVALID_HANDLE          ((HANDLE)(LONG_PTR)-1)

/* SP_DEVINFO_DATA (setupapi.h). */
typedef struct _EXS_DEVINFO_DATA {
    DWORD    cbSize;
    EXS_GUID ClassGuid;
    DWORD    DevInst;
    ULONG_PTR Reserved;
} EXS_DEVINFO_DATA;

/* Windows 2000's setupapi (build/setupapi.def): the helpers Windows XP
   renamed pSetupGetFileTitle, pSetupConcatenatePaths, pSetupFileExists and
   pSetupCaptureAndConvertAnsiArg, and the device enumeration. */
__declspec(dllimport) PCWSTR WINAPI MyGetFileTitle(PCWSTR filePath);
__declspec(dllimport) BOOL   WINAPI ConcatenatePaths(PWSTR target, PCWSTR path, UINT targetBufferSize,
                                                    UINT *requiredSize);
__declspec(dllimport) BOOL   WINAPI FileExists(PCWSTR fileName, PVOID findData);
__declspec(dllimport) DWORD  WINAPI CaptureAndConvertAnsiArg(PCSTR ansiString, PWSTR *unicodeString);
__declspec(dllimport) HANDLE WINAPI SetupDiGetClassDevsW(const EXS_GUID *classGuid, PCWSTR enumerator,
                                                        HANDLE parentWindow, DWORD flags);
__declspec(dllimport) BOOL   WINAPI SetupDiEnumDeviceInfo(HANDLE deviceInfoSet, DWORD memberIndex,
                                                         EXS_DEVINFO_DATA *deviceInfoData);
__declspec(dllimport) EXS_HKEY WINAPI SetupDiOpenDevRegKey(HANDLE deviceInfoSet, EXS_DEVINFO_DATA *deviceInfoData,
                                                          DWORD scope, DWORD hardwareProfile, DWORD keyType,
                                                          DWORD desiredAccess);
__declspec(dllimport) BOOL   WINAPI SetupDiDestroyDeviceInfoList(HANDLE deviceInfoSet);
/* wintrust: Windows XP's catalog removal, CryptCATAdminRemoveCatalog --
   ExTrust's, behind the augmented wintrust. Looked up when first needed, never
   imported: ExSetup must load against any wintrust, Windows 2000's own one
   (which lacks the name) included -- between an upgrade of ExWrapper and the
   restart that puts its augmented system DLLs in place, this new ExSetup runs
   with the earlier augmentation, and a missing import would keep the module,
   and every program that reaches setupapi's forwarders to it, from loading. */
typedef BOOL (WINAPI *PFN_CRYPT_CAT_ADMIN_REMOVE_CATALOG)(EXS_HCATADMIN catAdmin, PCWSTR catalogFile, DWORD flags);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(PCWSTR moduleName);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(PCWSTR fileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, PCSTR procedureName);
/* kernel32. */
__declspec(dllimport) UINT   WINAPI GetSystemWindowsDirectoryW(PWSTR buffer, UINT size);
__declspec(dllimport) BOOL   WINAPI DeleteFileW(PCWSTR fileName);
__declspec(dllimport) INT    WINAPI lstrcmpiW(PCWSTR left, PCWSTR right);

/* The last '.' of a NUL-terminated string (wcsrchr). */
static PWSTR LastDot(PWSTR text)
{
    PWSTR dot = NULL;
    for (; *text != 0; text++)
        if (*text == L'.') dot = text;
    return dot;
}

static void ReplaceExtension(PWSTR dot, PCWSTR extension)
{
    while (*extension != 0) *dot++ = *extension++;
    *dot = 0;
}

/*---------------------------------------------------------------------------
  pAnyDeviceUsingInf (setupapi 5.1.2600.5512, 77973174).
---------------------------------------------------------------------------*/
static BOOL AnyDeviceUsingInf(PCWSTR infFullPath)
{
    static const WCHAR kInfPathValue[] = L"InfPath";
    PCWSTR infTitle;
    HANDLE deviceList;
    EXS_DEVINFO_DATA device;
    DWORD memberIndex = 0, result = EXS_NO_ERROR;

    if (infFullPath == NULL || *infFullPath == 0) return FALSE;
    infTitle = MyGetFileTitle(infFullPath);
    deviceList = SetupDiGetClassDevsW(NULL, NULL, NULL, EXS_DIGCF_ALLCLASSES);
    if (deviceList == EXS_INVALID_HANDLE) return TRUE;               /* XP: ERROR_OUTOFMEMORY, "in use" */
    device.cbSize = sizeof(device);
    while (SetupDiEnumDeviceInfo(deviceList, memberIndex, &device)) {
        EXS_HKEY driverKey;
        memberIndex++;
        driverKey = SetupDiOpenDevRegKey(deviceList, &device, EXS_DICS_FLAG_GLOBAL, 0, EXS_DIREG_DRV, EXS_KEY_READ);
        if (driverKey != (EXS_HKEY)EXS_INVALID_HANDLE) {
            WCHAR infPath[EXS_MAX_PATH];
            DWORD type = EXS_REG_SZ, bytes = sizeof(infPath);
            if (RegQueryValueExW(driverKey, kInfPathValue, NULL, &type, (BYTE *)infPath, &bytes) == 0 &&
                lstrcmpiW(infPath, infTitle) == 0)
                result = 0x20;                                       /* XP's "in use" mark */
            RegCloseKey(driverKey);
        }
    }
    /* The enumeration's end (ERROR_NO_MORE_ITEMS) stays the last error, as on
       Windows XP SP3; the list is destroyed without changing it. */
    {
        DWORD lastError = GetLastError();
        SetupDiDestroyDeviceInfoList(deviceList);
        SetLastError(lastError);
    }
    return result != EXS_NO_ERROR;
}

/* wintrust's CryptCATAdminRemoveCatalog, or -- with an augmentation that does
   not have it yet -- ExTrust's own, which it forwards to; NULL when neither
   is there. */
static PFN_CRYPT_CAT_ADMIN_REMOVE_CATALOG CatalogRemover(void)
{
    static const char procedureName[] = "CryptCATAdminRemoveCatalog";
    static PFN_CRYPT_CAT_ADMIN_REMOVE_CATALOG volatile cached;
    PFN_CRYPT_CAT_ADMIN_REMOVE_CATALOG found = cached;
    HMODULE module;

    if (found != NULL) return found;
    module = GetModuleHandleW(L"wintrust.dll");        /* loaded: ExSetup imports it */
    if (module != NULL) found = (PFN_CRYPT_CAT_ADMIN_REMOVE_CATALOG)GetProcAddress(module, procedureName);
    if (found == NULL) {
        module = LoadLibraryW(L"ExTrust.dll");          /* kept loaded: the answer is cached */
        if (module != NULL) found = (PFN_CRYPT_CAT_ADMIN_REMOVE_CATALOG)GetProcAddress(module, procedureName);
    }
    cached = found;
    return found;
}

/*---------------------------------------------------------------------------
  pSetupUninstallCatalog (setupapi 5.1.2600.5512, 779730F8).
---------------------------------------------------------------------------*/
static DWORD UninstallCatalog(PCWSTR catalogName)
{
    DWORD globalFlags = pSetupGetGlobalFlags(), error = EXS_NO_ERROR;
    PFN_CRYPT_CAT_ADMIN_REMOVE_CATALOG removeCatalog = CatalogRemover();
    EXS_HCATADMIN catalogAdmin;

    if (globalFlags & PSPGF_MINIMAL_EMBEDDED) return EXS_NO_ERROR;
    if (globalFlags & PSPGF_AUTOFAIL_VERIFIES) return EXS_TRUST_E_FAIL;
    if (removeCatalog == NULL) return EXS_ERROR_PROC_NOT_FOUND;
    if (!CryptCATAdminAcquireContext(&catalogAdmin, &g_exsDriverVerifyGuid, 0)) {
        error = GetLastError();
        return error != EXS_NO_ERROR ? error : EXS_ERROR_INVALID_DATA;
    }
    if (!removeCatalog(catalogAdmin, catalogName, 0)) {
        error = GetLastError();
        if (error == EXS_NO_ERROR) error = EXS_ERROR_INVALID_DATA;
    }
    CryptCATAdminReleaseContext(catalogAdmin, 0);
    return error;
}

/*---------------------------------------------------------------------------
  pSetupUninstallOEMInf (setupapi 5.1.2600.5512, 77973324).
---------------------------------------------------------------------------*/
static DWORD UninstallOemInf(PCWSTR infFullPath, DWORD flags)
{
    WCHAR fileName[EXS_MAX_PATH + 4];
    PWSTR dot;

    if ((flags & EXS_SUOI_FORCEDELETE) == 0 && AnyDeviceUsingInf(infFullPath)) return GetLastError();
    lstrcpynW(fileName, infFullPath, EXS_MAX_PATH + 4);
    dot = LastDot(fileName);
    if (dot == NULL) return EXS_NO_ERROR;
    ReplaceExtension(dot, L".CAT");
    UninstallCatalog(MyGetFileTitle(fileName));                      /* XP only logs its failure */
    ReplaceExtension(LastDot(fileName), L".PNF");
    DeleteFileW(fileName);
    ReplaceExtension(LastDot(fileName), L".INF");
    if (!DeleteFileW(fileName)) return GetLastError();
    return EXS_NO_ERROR;
}

/*---------------------------------------------------------------------------
  The exports.
---------------------------------------------------------------------------*/
/* SetupUninstallOEMInfW's request, for the part Windows XP runs within its
   exception frame (ExCoreGuardedCall here: ExWrapper is built without a C
   runtime, so without compiler-generated __try). */
typedef struct _EXS_UNINSTALL_REQUEST {
    PCWSTR InfFileName;
    DWORD  Flags;
    DWORD  Error;
} EXS_UNINSTALL_REQUEST;

static void __cdecl UninstallNamedOemInf(void *argument)
{
    EXS_UNINSTALL_REQUEST *request = (EXS_UNINSTALL_REQUEST *)argument;
    WCHAR infFullPath[EXS_MAX_PATH];
    UINT folderLength;

    if (MyGetFileTitle(request->InfFileName) != request->InfFileName) {
        request->Error = EXS_ERROR_INVALID_PARAMETER;                /* a path, not a file name */
        return;
    }
    folderLength = GetSystemWindowsDirectoryW(infFullPath, EXS_MAX_PATH);
    if (folderLength == 0 || folderLength >= EXS_MAX_PATH) infFullPath[0] = 0;
    ConcatenatePaths(infFullPath, L"INF", EXS_MAX_PATH, NULL);       /* setupapi's InfDirectory */
    ConcatenatePaths(infFullPath, request->InfFileName, EXS_MAX_PATH, NULL);
    if (!FileExists(infFullPath, NULL)) request->Error = GetLastError();
    else request->Error = UninstallOemInf(infFullPath, request->Flags);
}

BOOL WINAPI ExSetupSetupUninstallOEMInfW(PCWSTR infFileName, DWORD flags, PVOID reserved)
{
    EXS_UNINSTALL_REQUEST request;

    if (flags & ~EXS_SUOI_FORCEDELETE) {
        SetLastError(EXS_ERROR_INVALID_FLAGS);
        return FALSE;
    }
    if (reserved != NULL) {
        SetLastError(EXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    request.InfFileName = infFileName;
    request.Flags = flags;
    request.Error = EXS_NO_ERROR;
    if (ExCoreGuardedCall(UninstallNamedOemInf, &request) != 0) request.Error = EXS_ERROR_INVALID_PARAMETER;
    SetLastError(request.Error);
    return request.Error == EXS_NO_ERROR;
}

BOOL WINAPI ExSetupSetupUninstallOEMInfA(PCSTR infFileName, DWORD flags, PVOID reserved)
{
    PWSTR wideName = NULL;
    DWORD error;
    BOOL answer = FALSE;

    error = CaptureAndConvertAnsiArg(infFileName, &wideName);
    if (error == EXS_NO_ERROR) {
        answer = ExSetupSetupUninstallOEMInfW(wideName, flags, reserved);
        error = GetLastError();
        MyFree(wideName);
    }
    SetLastError(error);
    return answer;
}

/*===========================================================================
  SetupVerifyInfFileW / SetupVerifyInfFileA (setupapi 5.1.2600.5512,
  7798579F / 77986D81).

  Windows XP added SetupVerifyInfFile: is an INF signed for driver
  installation, by which catalog, and by whom. Kaspersky Anti-Virus 2019's
  driver installer (drvinst.dll) asks it of each of its INFs before
  installing (it logs the answer; a failure is what Windows XP itself answers
  for a driver package signed by its publisher rather than by Windows
  Hardware Quality Labs).

  WINDOWS XP'S CODE, STEP FOR STEP
  ---------------------------------
  SetupVerifyInfFileW(InfName, AltPlatformInfo, InfSignerInfo)
    * within an exception frame (an exception: ERROR_INVALID_DATA, FALSE):
        - InfName and InfSignerInfo present and InfSignerInfo->cbSize that
          of SP_INF_SIGNER_INFO_W (0x61C), else ERROR_INVALID_PARAMETER;
        - a bare file name is looked for along the INF search path
          (SearchForInfFile, INFINFO_INF_PATH_LIST_SEARCH: the directories of
          DevicePath, the INF folder among them); a path is made full
          (GetFullPathNameW; MAX_PATH or more characters:
          ERROR_BUFFER_OVERFLOW) and must exist;
        - the INF loaded (INF_STYLE_WIN4; its error otherwise);
        - CatalogFile, DigitalSigner and DigitalSignerVersion emptied;
        - unless setupapi's global flags say PSPGF_MINIMAL_EMBEDDED,
          VerifyDeviceInfFile below; its failure is the error;
    * the error becomes the last error; TRUE when it is NO_ERROR.
  VerifyDeviceInfFile(InfPath, Inf, AltPlatformInfo, ...)
    * PSPGF_AUTOFAIL_VERIFIES: TRUST_E_FAIL;
    * the INF's original name (recorded when SetupCopyOEMInf copied it in as
      oem<N>.inf) and its catalog (the [Version] section's CatalogFile entry,
      decorated for the platform);
    * an INF in the INF folder: with an original name its catalog is the
      installed <same name>.CAT, the member it is looked up by the original
      name; without one (one of Windows's own INFs) every catalog of the
      driver database whose hashes hold it is considered, the member its
      own name;
    * an INF elsewhere: it must name a catalog
      (ERROR_NO_CATALOG_FOR_OEM_INF), which lies beside it;
    * the INF verified against that catalog under the driver-signing policy
      (VerifyFile: the INF's hash, the catalog's membership,
      WinVerifyTrust(DRIVER_ACTION_VERIFY) -- with the platform asked for, or
      the running system's), the catalog used and its signer's name and
      version (DRIVER_VER_INFO) given back.
  SetupVerifyInfFileA (77986D81), as Windows XP SP3 has it -- one variable
    holds both the error and the W form's answer, so the A form answers the
    opposite of the W form:
    * InfName and InfSignerInfo present and cbSize that of
      SP_INF_SIGNER_INFO_A (0x310), else ERROR_INVALID_PARAMETER is set --
      and overwritten by the final SetLastError of the variable, still 0:
      TRUE, last error 0;
    * the name converted (pSetupCaptureAndConvertAnsiArg; its error);
    * the variable = SetupVerifyInfFileW(name, AltPlatformInfo, Unicode
      block) -- the BOOL itself:
        - TRUE (verified): the strings are not converted, the variable is 1:
          FALSE, last error 1 (ERROR_INVALID_FUNCTION), the caller's block
          untouched;
        - FALSE (not verified): the Unicode block's three strings converted
          into the caller's block (CP_ACP, MAX_PATH bytes each; a failure:
          GetLastError) -- with every conversion done the variable is still
          0: TRUE, last error 0;
    * an exception in the frame: ERROR_INVALID_PARAMETER, FALSE.
    Measured on Windows XP SP3 (KAVUTEST): machine.inf, which the W form
    verifies, answers FALSE with last error 1 through the A form. The Unicode
    block is Windows XP's uninitialized stack; here it starts zeroed, so a
    failure the W form reports before it empties the strings converts empty
    strings rather than whatever the stack held.

  ON WINDOWS 2000
  ---------------
  The same, over Windows 2000's own setupapi: the INF search path
  (SetupGetInfInformationW with INFINFO_INF_PATH_LIST_SEARCH, which runs the
  same SearchForInfFile), the INF (SetupOpenInfFileW), its original name and
  catalog (SetupQueryInfOriginalFileInformationW, which reads what Windows
  XP's routine reads), the location test (InfIsFromOemLocation, which Windows
  XP renamed pSetupInfIsFromOemLocation); the verification is Windows XP's
  _VerifyFile (779734E4) as VerifyDeviceInfFile calls it, ported over
  wintrust's catalog database (VerifyInfLikeWindowsXp below). Windows 2000's
  own VerifyFile is not used: it always ends, when the catalogs do not
  verify the file, by verifying the file's own embedded signature -- for an
  INF, TRUST_E_SUBJECT_FORM_UNKNOWN -- where Windows XP's call passes
  VERIFY_FILE_IGNORE_SELFSIGNED and answers the catalogs' error
  (ERROR_NOT_FOUND when no catalog holds the INF); and Windows 2000's
  exported VerifyFile considers the catalogs copied in with OEM INFs where
  Windows XP's call, without VERIFY_FILE_USE_OEM_CATALOGS, does not.
  Windows 2000's wintrust takes its own WINTRUST_DATA (0x2C bytes) and
  DRIVER_VER_INFO (0x438 bytes) and knows no WTD_USE_DEFAULT_OSVER_CHECK:
  without a platform from the caller the running system's version is given
  explicitly, the check Windows XP's flag asks for.
  Not reproduced: when the caller gives no platform, Windows XP works out the
  operating-system version range an INF with decorated models sections is
  for (IsInfForDeviceInstall) and validates against it; here such an INF is
  validated for the running system, as every other.
===========================================================================*/
#define EXS_INF_STYLE_WIN4                  0x00000002u
#define EXS_INFINFO_INF_SPEC_IS_HINF        1u
#define EXS_INFINFO_INF_PATH_LIST_SEARCH    5u
#define EXS_ERROR_BUFFER_OVERFLOW           111u        /* 0x6F             */
#define EXS_ERROR_INSUFFICIENT_BUFFER       122u        /* 0x7A             */
#define EXS_ERROR_NO_CATALOG_FOR_OEM_INF    0xE000022Fu
#define EXS_GENERIC_READ                    0x80000000u
#define EXS_FILE_SHARE_READ                 0x00000001u
#define EXS_OPEN_EXISTING                   3u
#define EXS_WTD_CHOICE_CATALOG              2u
#define EXS_WTD_STATEACTION_AUTO_CACHE      3u
#define EXS_WTD_STATEACTION_AUTO_CACHE_FLUSH 4u
#define EXS_WINTRUST_DATA_W2K_BYTES         0x2Cu       /* Windows 2000's WINTRUST_DATA */
#define EXS_INF_SIGNER_INFO_W_BYTES         0x61Cu
#define EXS_INF_SIGNER_INFO_A_BYTES         0x310u
#define EXS_INITIAL_HASH_BYTES              100u        /* Windows 2000's VerifyFile starts there */

/* SP_INF_SIGNER_INFO_W / _A (setupapi.h). */
typedef struct _EXS_INF_SIGNER_INFO_W {
    DWORD cbSize;
    WCHAR CatalogFile[EXS_MAX_PATH];
    WCHAR DigitalSigner[EXS_MAX_PATH];
    WCHAR DigitalSignerVersion[EXS_MAX_PATH];
} EXS_INF_SIGNER_INFO_W;

typedef struct _EXS_INF_SIGNER_INFO_A {
    DWORD cbSize;
    CHAR  CatalogFile[EXS_MAX_PATH];
    CHAR  DigitalSigner[EXS_MAX_PATH];
    CHAR  DigitalSignerVersion[EXS_MAX_PATH];
} EXS_INF_SIGNER_INFO_A;

/* SP_ALTPLATFORM_INFO (setupapi.h, version 1). */
typedef struct _EXS_ALTPLATFORM_INFO {
    DWORD cbSize;
    DWORD Platform;
    DWORD MajorVersion;
    DWORD MinorVersion;
    WORD  ProcessorArchitecture;
    WORD  Reserved;
} EXS_ALTPLATFORM_INFO;

/* SP_ORIGINAL_FILE_INFO_W (setupapi.h). */
typedef struct _EXS_ORIGINAL_FILE_INFO {
    DWORD cbSize;
    WCHAR OriginalInfName[EXS_MAX_PATH];
    WCHAR OriginalCatalogName[EXS_MAX_PATH];
} EXS_ORIGINAL_FILE_INFO;

/* WINTRUST_CATALOG_INFO (wintrust.h). */
typedef struct _EXS_WINTRUST_CATALOG_INFO {
    DWORD  cbStruct;
    DWORD  dwCatalogVersion;
    PCWSTR pcwszCatalogFilePath;
    PCWSTR pcwszMemberTag;
    PCWSTR pcwszMemberFilePath;
    HANDLE hMemberFile;
    BYTE  *pbCalculatedFileHash;
    DWORD  cbCalculatedFileHash;
    PVOID  pcCatalogContext;
} EXS_WINTRUST_CATALOG_INFO;

/* DRIVER_VER_INFO in Windows 2000's size (0x438, as its own setupapi fills
   it): Windows XP's lacks only the two build numbers at the end. */
typedef struct _EXS_DRIVER_VER_INFO {
    DWORD  cbStruct;
    DWORD  dwReserved1;
    DWORD  dwReserved2;
    DWORD  dwPlatform;
    DWORD  dwVersion;
    WCHAR  wszVersion[EXS_MAX_PATH];
    WCHAR  wszSignedBy[EXS_MAX_PATH];
    PVOID  pcSignerCertContext;             /* PCCERT_CONTEXT, freed after the call */
    DWORD  sOSVersionLowMajor;
    DWORD  sOSVersionLowMinor;
    DWORD  sOSVersionHighMajor;
    DWORD  sOSVersionHighMinor;
} EXS_DRIVER_VER_INFO;

/* OSVERSIONINFOW (winnt.h). */
typedef struct _EXS_OS_VERSION_INFO {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];
} EXS_OS_VERSION_INFO;

/* Windows 2000's setupapi. */
__declspec(dllimport) HANDLE WINAPI SetupOpenInfFileW(PCWSTR fileName, PCWSTR infClass, DWORD infStyle,
                                                     UINT *errorLine);
__declspec(dllimport) VOID   WINAPI SetupCloseInfFile(HANDLE inf);
__declspec(dllimport) BOOL   WINAPI SetupGetInfInformationW(const VOID *infSpec, DWORD searchControl,
                                                           PVOID returnBuffer, DWORD returnBufferSize,
                                                           DWORD *requiredSize);
__declspec(dllimport) BOOL   WINAPI SetupQueryInfFileInformationW(PVOID infInformation, UINT infIndex,
                                                                 PWSTR returnBuffer, DWORD returnBufferSize,
                                                                 DWORD *requiredSize);
__declspec(dllimport) BOOL   WINAPI SetupQueryInfOriginalFileInformationW(PVOID infInformation, UINT infIndex,
                                                                         const EXS_ALTPLATFORM_INFO *altPlatform,
                                                                         EXS_ORIGINAL_FILE_INFO *originalFileInfo);
__declspec(dllimport) BOOL   WINAPI InfIsFromOemLocation(PCWSTR infFileName, BOOL infDirectoryOnly);
/* The catalog file's own signature under the driver-signing policy
   (WinVerifyTrust, the file as subject) -- Windows XP's routine of the same
   name, which it also exports as pSetupVerifyCatalogFile, does the same. */
__declspec(dllimport) DWORD  WINAPI VerifyCatalogFile(PCWSTR catalogFullPath);
/* wintrust and crypt32. */
__declspec(dllimport) EXS_HCATINFO WINAPI CryptCATAdminEnumCatalogFromHash(EXS_HCATADMIN catAdmin, BYTE *hash,
                                                                          DWORD hashBytes, DWORD flags,
                                                                          EXS_HCATINFO *previousCatalog);
__declspec(dllimport) BOOL   WINAPI CryptCATAdminCalcHashFromFileHandle(HANDLE file, DWORD *hashBytes, BYTE *hash,
                                                                       DWORD flags);
__declspec(dllimport) BOOL   WINAPI CertFreeCertificateContext(PVOID certificateContext);
/* kernel32. */
__declspec(dllimport) BOOL   WINAPI GetVersionExW(EXS_OS_VERSION_INFO *versionInformation);
__declspec(dllimport) DWORD  WINAPI GetFullPathNameW(PCWSTR fileName, DWORD bufferLength, PWSTR buffer,
                                                    PWSTR *filePart);
__declspec(dllimport) HANDLE WINAPI CreateFileW(PCWSTR fileName, DWORD access, DWORD share, PVOID security,
                                               DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) PWSTR  WINAPI CharLowerW(PWSTR text);
__declspec(dllimport) PWSTR  WINAPI CharNextW(PCWSTR text);
__declspec(dllimport) PWSTR  WINAPI lstrcpyW(PWSTR destination, PCWSTR source);

/* An SP_INF_INFORMATION for `infSpec` (a name to search for, or an open
   INF's handle), in setupapi's own allocation; NULL with the last error set. */
static PVOID InfInformationFor(const VOID *infSpec, DWORD searchControl)
{
    DWORD requiredBytes = 0;
    PVOID information;
    if (!SetupGetInfInformationW(infSpec, searchControl, NULL, 0, &requiredBytes) &&
        GetLastError() != EXS_ERROR_INSUFFICIENT_BUFFER)
        return NULL;
    information = MyMalloc(requiredBytes);
    if (information == NULL) {
        SetLastError(EXS_ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    if (!SetupGetInfInformationW(infSpec, searchControl, information, requiredBytes, NULL)) {
        DWORD error = GetLastError();
        MyFree(information);
        SetLastError(error);
        return NULL;
    }
    return information;
}

/* A bare INF name along the INF search path, as Windows XP's
   SearchForInfFile(INFINFO_INF_PATH_LIST_SEARCH): its full path. */
static DWORD FindInfOnSearchPath(PCWSTR infName, PWSTR infPath)
{
    PVOID information = InfInformationFor(infName, EXS_INFINFO_INF_PATH_LIST_SEARCH);
    DWORD error = EXS_NO_ERROR;
    if (information == NULL) return GetLastError();
    if (!SetupQueryInfFileInformationW(information, 0, infPath, EXS_MAX_PATH, NULL)) error = GetLastError();
    MyFree(information);
    return error;
}

/* An installed catalog copied in with an OEM INF ("oem<digits>.cat"):
   Windows XP's IsInstalledCatalogFromOem (77972DE0), character for
   character -- the name's first character and the two after it are taken as
   "oem", and the digits run up to the extension. */
static BOOL IsInstalledCatalogFromOem(PCWSTR catalogTitle)
{
    static const WCHAR oemPrefix[] = { 'o', 'e', 'm' };
    PCWSTR character;
    WCHAR value;
    ULONG index;
    /* _wcsnicmp(title, L"oem", 3): the prefix is ASCII, so folding A-Z is
       the C runtime's comparison for it. */
    for (index = 0; index < 3; index++) {
        value = catalogTitle[index];
        if (value >= 'A' && value <= 'Z') value = (WCHAR)(value + ('a' - 'A'));
        if (value != oemPrefix[index]) return FALSE;
    }
    character = CharNextW(CharNextW(catalogTitle));
    for (;;) {
        character = CharNextW(character);
        value = *character;
        if (value == 0 || value == '.') return lstrcmpiW(character, L".cat") == 0;
        if (value < '0' || value > '9') return FALSE;
    }
}

/* The verification's state, kept out of VerifyInfLikeWindowsXp's frame (the
   module links no C runtime to probe a frame past 4 KB with). */
typedef struct _EXS_XP_VERIFY_STATE {
    EXS_DRIVER_VER_INFO       VersionInfo;     /* the policy's answer: the signer */
    EXS_WINTRUST_DATA         TrustData;
    EXS_WINTRUST_CATALOG_INFO CatalogInfo;
    EXS_CATALOG_INFO          Catalog;         /* each catalog the database names */
    WCHAR                     MemberTag[EXS_MAX_PATH];
} EXS_XP_VERIFY_STATE;

/* One WinVerifyTrust of the INF as a member of `catalogFullPath`; on success
   the signer's name and version given back, as Windows XP gives them. */
static DWORD VerifyMemberOfCatalog(EXS_XP_VERIFY_STATE *state, PCWSTR catalogFullPath,
                                   EXS_INF_SIGNER_INFO_W *signerInfo)
{
    DWORD error;
    state->CatalogInfo.pcwszCatalogFilePath = catalogFullPath;
    error = (DWORD)WinVerifyTrust(NULL, (EXS_GUID *)&g_exsDriverVerifyGuid, &state->TrustData);
    if (error == EXS_NO_ERROR) {
        lstrcpynW(signerInfo->DigitalSigner, state->VersionInfo.wszSignedBy, EXS_MAX_PATH);
        lstrcpynW(signerInfo->DigitalSignerVersion, state->VersionInfo.wszVersion, EXS_MAX_PATH);
    }
    if (state->VersionInfo.pcSignerCertContext != NULL) {
        CertFreeCertificateContext(state->VersionInfo.pcSignerCertContext);
        state->VersionInfo.pcSignerCertContext = NULL;
    }
    return error;
}

/*---------------------------------------------------------------------------
  Windows XP's _VerifyFile (setupapi 5.1.2600.5512, 779734E4) as
  VerifyDeviceInfFile calls it: no log context, no catalog image, the catalog
  not verified yet, and VERIFY_FILE_IGNORE_SELFSIGNED |
  VERIFY_FILE_NO_DRIVERBLOCKED_CHECK (0x11). Step for step:
    * the catalog used emptied;
    * a catalog-database context for the driver catalogs
      (CryptCATAdminAcquireContext with DRIVER_ACTION_VERIFY; a failure: its
      error, 0 taken as ERROR_INVALID_DATA);
    * the file opened for reading (its error);
    * the policy's data: no UI, no revocation, WTD_STATEACTION_AUTO_CACHE,
      WTD_REVOCATION_CHECK_NONE, a DRIVER_VER_INFO for the platform asked
      for (Platform, MajorVersion, the version range up to MinorVersion) or
      the running system;
    * the file's hash (CryptCATAdminCalcHashFromFileHandle, from 100 bytes,
      again while ERROR_INSUFFICIENT_BUFFER; another failure: its error, 0
      taken as ERROR_INVALID_DATA);
    * the member: the key in lower case, with the hash;
    * no catalog, or a catalog's bare name: each catalog the database holds
      the hash in (CryptCATAdminEnumCatalogFromHash), by its name --
      without a name every catalog but those copied in with OEM INFs, with
      one the catalog of that name -- is asked (WinVerifyTrust,
      DRIVER_ACTION_VERIFY): the first that verifies it is the catalog used;
      a named catalog that does not is the error (and the catalog used);
      when the list ends: its error (ERROR_NOT_FOUND), 0 taken as
      ERROR_INVALID_DATA;
    * a catalog's path: the policy's cache flushed for it (one call with
      WTD_STATEACTION_AUTO_CACHE_FLUSH, its answer not looked at), the
      catalog's own signature verified (VerifyCatalogFile; its error), the
      catalog used, then the INF as its member;
    * the file's own signature is never tried (VERIFY_FILE_IGNORE_SELFSIGNED).
  NO_ERROR, or the error.
---------------------------------------------------------------------------*/
static __attribute__((noinline)) DWORD VerifyInfLikeWindowsXp(PCWSTR catalog, PCWSTR key, PCWSTR fileFullPath,
                                                             const EXS_ALTPLATFORM_INFO *altPlatform,
                                                             EXS_INF_SIGNER_INFO_W *signerInfo)
{
    EXS_XP_VERIFY_STATE *state;
    EXS_HCATADMIN catalogAdmin = NULL;
    EXS_HCATINFO catalogContext, previousCatalog = NULL;
    HANDLE file;
    BYTE *hash = NULL, *clear;
    DWORD hashBytes = EXS_INITIAL_HASH_BYTES, error = EXS_NO_ERROR, index;
    BOOL catalogIsName = catalog == NULL || MyGetFileTitle(catalog) == catalog;

    signerInfo->CatalogFile[0] = 0;
    if (!CryptCATAdminAcquireContext(&catalogAdmin, &g_exsDriverVerifyGuid, 0)) {
        error = GetLastError();
        return error != EXS_NO_ERROR ? error : EXS_ERROR_INVALID_DATA;
    }
    file = CreateFileW(fileFullPath, EXS_GENERIC_READ, EXS_FILE_SHARE_READ, NULL, EXS_OPEN_EXISTING, 0, NULL);
    if (file == EXS_INVALID_HANDLE) {
        error = GetLastError();
        CryptCATAdminReleaseContext(catalogAdmin, 0);
        return error;
    }
    state = (EXS_XP_VERIFY_STATE *)MyMalloc(sizeof(*state));
    if (state == NULL) {
        CloseHandle(file);
        CryptCATAdminReleaseContext(catalogAdmin, 0);
        return EXS_ERROR_NOT_ENOUGH_MEMORY;
    }
    clear = (BYTE *)state;
    for (index = 0; index < sizeof(*state); index++) clear[index] = 0;

    /* The driver-signing policy's data. */
    state->VersionInfo.cbStruct = sizeof(state->VersionInfo);
    if (altPlatform != NULL) {
        state->VersionInfo.dwPlatform = altPlatform->Platform;
        state->VersionInfo.dwVersion = altPlatform->MajorVersion;
        state->VersionInfo.sOSVersionLowMajor = state->VersionInfo.sOSVersionHighMajor = altPlatform->MajorVersion;
        state->VersionInfo.sOSVersionLowMinor = state->VersionInfo.sOSVersionHighMinor = altPlatform->MinorVersion;
    } else {
        EXS_OS_VERSION_INFO osVersion;
        clear = (BYTE *)&osVersion;
        for (index = 0; index < sizeof(osVersion); index++) clear[index] = 0;
        osVersion.dwOSVersionInfoSize = sizeof(osVersion);
        if (GetVersionExW(&osVersion)) {
            state->VersionInfo.dwPlatform = osVersion.dwPlatformId;
            state->VersionInfo.dwVersion = osVersion.dwMajorVersion;
            state->VersionInfo.sOSVersionLowMajor = state->VersionInfo.sOSVersionHighMajor = osVersion.dwMajorVersion;
            state->VersionInfo.sOSVersionLowMinor = state->VersionInfo.sOSVersionHighMinor = osVersion.dwMinorVersion;
        }
    }
    state->TrustData.cbStruct = EXS_WINTRUST_DATA_W2K_BYTES;
    state->TrustData.pPolicyCallbackData = &state->VersionInfo;
    state->TrustData.dwUIChoice = EXS_WTD_UI_NONE;
    state->TrustData.fdwRevocationChecks = EXS_WTD_REVOKE_NONE;
    state->TrustData.dwStateAction = EXS_WTD_STATEACTION_AUTO_CACHE;
    state->TrustData.dwProvFlags = EXS_WTD_REVOCATION_CHECK_NONE;

    /* The file's hash, as the catalog database computes it. */
    for (;;) {
        hash = (BYTE *)MyMalloc(hashBytes);
        if (hash == NULL) { error = EXS_ERROR_NOT_ENOUGH_MEMORY; break; }
        if (CryptCATAdminCalcHashFromFileHandle(file, &hashBytes, hash, 0)) { error = EXS_NO_ERROR; break; }
        error = GetLastError();
        if (error == EXS_NO_ERROR) error = EXS_ERROR_INVALID_DATA;
        MyFree(hash);
        hash = NULL;
        if (error != EXS_ERROR_INSUFFICIENT_BUFFER) break;
    }

    if (error == EXS_NO_ERROR) {
        lstrcpynW(state->MemberTag, key, EXS_MAX_PATH);
        CharLowerW(state->MemberTag);                        /* catalogs name their members in lower case */
        state->CatalogInfo.cbStruct = sizeof(state->CatalogInfo);
        state->CatalogInfo.pcwszMemberTag = state->MemberTag;
        state->CatalogInfo.pbCalculatedFileHash = hash;
        state->CatalogInfo.cbCalculatedFileHash = hashBytes;
        state->TrustData.dwUnionChoice = EXS_WTD_CHOICE_CATALOG;
        state->TrustData.pFile = (EXS_WINTRUST_FILE_INFO *)&state->CatalogInfo;

        if (catalogIsName) {
            BOOL decided = FALSE;
            while ((catalogContext = CryptCATAdminEnumCatalogFromHash(catalogAdmin, hash, hashBytes, 0,
                                                                      &previousCatalog)) != NULL) {
                PCWSTR title;
                BOOL considered;
                state->Catalog.cbStruct = sizeof(state->Catalog);
                if (!CryptCATCatalogInfoFromContext(catalogContext, &state->Catalog, 0)) {
                    previousCatalog = catalogContext;    /* the enumeration releases it */
                    continue;
                }
                title = MyGetFileTitle(state->Catalog.wszCatalogFile);
                considered = catalog == NULL ? !IsInstalledCatalogFromOem(title)
                                             : lstrcmpiW(title, catalog) == 0;
                if (considered) {
                    error = VerifyMemberOfCatalog(state, state->Catalog.wszCatalogFile, signerInfo);
                    if (error == EXS_NO_ERROR || catalog != NULL) {
                        lstrcpynW(signerInfo->CatalogFile, state->Catalog.wszCatalogFile, EXS_MAX_PATH);
                        CryptCATAdminReleaseCatalogContext(catalogAdmin, catalogContext, 0);
                        decided = TRUE;
                        break;
                    }
                }
                previousCatalog = catalogContext;
            }
            if (!decided) {
                error = GetLastError();
                if (error == EXS_NO_ERROR) error = EXS_ERROR_INVALID_DATA;
            }
        } else {
            state->TrustData.dwStateAction = EXS_WTD_STATEACTION_AUTO_CACHE_FLUSH;
            VerifyMemberOfCatalog(state, catalog, signerInfo);     /* flushes the policy's cache only */
            signerInfo->DigitalSigner[0] = signerInfo->DigitalSignerVersion[0] = 0;
            state->TrustData.dwStateAction = EXS_WTD_STATEACTION_AUTO_CACHE;
            error = VerifyCatalogFile(catalog);
            if (error == EXS_NO_ERROR) {
                lstrcpynW(signerInfo->CatalogFile, catalog, EXS_MAX_PATH);
                error = VerifyMemberOfCatalog(state, catalog, signerInfo);
            }
        }
    }

    if (hash != NULL) MyFree(hash);
    MyFree(state);
    CloseHandle(file);
    CryptCATAdminReleaseContext(catalogAdmin, 0);
    return error;
}

/* VerifyDeviceInfFile (setupapi 5.1.2600.5512, 7797549C): TRUE, or FALSE
   with the last error set. */
static __attribute__((noinline)) BOOL VerifyDeviceInf(PCWSTR infPath, HANDLE inf, const EXS_ALTPLATFORM_INFO *altPlatform,
                            EXS_INF_SIGNER_INFO_W *signerInfo)
{
    DWORD globalFlags = pSetupGetGlobalFlags(), error;
    EXS_ORIGINAL_FILE_INFO original;
    WCHAR catalog[EXS_MAX_PATH], key[EXS_MAX_PATH];
    PCWSTR infTitle = MyGetFileTitle(infPath);
    BOOL hasOriginalName;
    PVOID information;

    if (globalFlags & PSPGF_MINIMAL_EMBEDDED) return TRUE;
    if (globalFlags & PSPGF_AUTOFAIL_VERIFIES) {
        SetLastError(EXS_TRUST_E_FAIL);
        return FALSE;
    }
    /* The original name and the catalog (pGetInfOriginalNameAndCatalogFile). */
    information = InfInformationFor(inf, EXS_INFINFO_INF_SPEC_IS_HINF);
    if (information == NULL) return FALSE;
    original.cbSize = sizeof(original);
    if (!SetupQueryInfOriginalFileInformationW(information, 0, altPlatform, &original)) {
        error = GetLastError();
        MyFree(information);
        SetLastError(error);
        return FALSE;
    }
    MyFree(information);
    hasOriginalName = original.OriginalInfName[0] != 0 && lstrcmpiW(original.OriginalInfName, infTitle) != 0;

    catalog[0] = 0;
    if (!InfIsFromOemLocation(infPath, TRUE)) {                      /* in the INF folder */
        if (hasOriginalName) {
            PWSTR dot;
            lstrcpynW(catalog, infTitle, EXS_MAX_PATH);              /* oem<N>.CAT, installed with it */
            dot = LastDot(catalog);
            if (dot != NULL && (dot - catalog) + 5 <= EXS_MAX_PATH) ReplaceExtension(dot, L".CAT");
        }
    } else {                                                         /* beside its own catalog */
        if (original.OriginalCatalogName[0] == 0) {
            SetLastError(EXS_ERROR_NO_CATALOG_FOR_OEM_INF);
            return FALSE;
        }
        lstrcpynW(catalog, infPath, EXS_MAX_PATH);
        catalog[MyGetFileTitle(catalog) - catalog] = 0;
        if (!ConcatenatePaths(catalog, original.OriginalCatalogName, EXS_MAX_PATH, NULL)) {
            SetLastError(EXS_ERROR_BUFFER_OVERFLOW);
            return FALSE;
        }
    }
    lstrcpynW(key, hasOriginalName ? original.OriginalInfName : infTitle, EXS_MAX_PATH);

    error = VerifyInfLikeWindowsXp(catalog[0] != 0 ? catalog : NULL, key, infPath, altPlatform, signerInfo);
    if (error != EXS_NO_ERROR) {
        SetLastError(error);
        return FALSE;
    }
    return TRUE;
}

/* SetupVerifyInfFileW's request, for the part Windows XP runs within its
   exception frame (ExCoreGuardedCall, as above). */
typedef struct _EXS_VERIFY_REQUEST {
    PCWSTR                      InfName;
    const EXS_ALTPLATFORM_INFO *AltPlatformInfo;
    EXS_INF_SIGNER_INFO_W      *SignerInfo;
    HANDLE                      Inf;            /* closed by the caller, whatever happened */
    DWORD                       Error;
} EXS_VERIFY_REQUEST;

static void __cdecl VerifyNamedInf(void *argument)
{
    EXS_VERIFY_REQUEST *request = (EXS_VERIFY_REQUEST *)argument;
    WCHAR infPath[EXS_MAX_PATH];

    /* The parameters are checked within the frame, as Windows XP checks them. */
    if (request->InfName == NULL || request->SignerInfo == NULL ||
        request->SignerInfo->cbSize != EXS_INF_SIGNER_INFO_W_BYTES) {
        request->Error = EXS_ERROR_INVALID_PARAMETER;
        return;
    }
    if (MyGetFileTitle(request->InfName) == request->InfName) {
        request->Error = FindInfOnSearchPath(request->InfName, infPath);
    } else {
        PWSTR filePart = NULL;
        DWORD length = GetFullPathNameW(request->InfName, EXS_MAX_PATH, infPath, &filePart);
        if (length == 0) request->Error = GetLastError();
        else if (length >= EXS_MAX_PATH) request->Error = EXS_ERROR_BUFFER_OVERFLOW;
        else if (!FileExists(infPath, NULL)) request->Error = GetLastError();
    }
    if (request->Error != EXS_NO_ERROR) return;
    request->Inf = SetupOpenInfFileW(infPath, NULL, EXS_INF_STYLE_WIN4, NULL);
    if (request->Inf == EXS_INVALID_HANDLE) {
        request->Error = GetLastError();
        return;
    }
    request->SignerInfo->CatalogFile[0] = 0;
    request->SignerInfo->DigitalSigner[0] = 0;
    request->SignerInfo->DigitalSignerVersion[0] = 0;
    if (!VerifyDeviceInf(infPath, request->Inf, request->AltPlatformInfo, request->SignerInfo))
        request->Error = GetLastError();
}

BOOL WINAPI ExSetupSetupVerifyInfFileW(PCWSTR infName, const EXS_ALTPLATFORM_INFO *altPlatformInfo,
                                       EXS_INF_SIGNER_INFO_W *infSignerInfo)
{
    EXS_VERIFY_REQUEST request;

    request.InfName = infName;
    request.AltPlatformInfo = altPlatformInfo;
    request.SignerInfo = infSignerInfo;
    request.Inf = EXS_INVALID_HANDLE;
    request.Error = EXS_NO_ERROR;
    /* An exception in the frame: Windows XP answers ERROR_INVALID_DATA. */
    if (ExCoreGuardedCall(VerifyNamedInf, &request) != 0) request.Error = EXS_ERROR_INVALID_DATA;
    if (request.Inf != EXS_INVALID_HANDLE) SetupCloseInfFile(request.Inf);
    SetLastError(request.Error);
    return request.Error == EXS_NO_ERROR;
}

/* SetupVerifyInfFileA's request: the part Windows XP runs within its
   exception frame. Result is Windows XP's one variable -- an error code, or
   the W form's BOOL (see the description above). */
typedef struct {
    PCSTR                       InfName;
    const EXS_ALTPLATFORM_INFO *AltPlatformInfo;
    EXS_INF_SIGNER_INFO_A      *SignerInfo;
    PWSTR                       WideName;          /* freed by the caller of the frame */
    DWORD                       Result;
} EXS_VERIFY_ANSI_REQUEST;

static void __cdecl VerifyNamedInfAnsi(void *argument)
{
    EXS_VERIFY_ANSI_REQUEST *request = (EXS_VERIFY_ANSI_REQUEST *)argument;
    EXS_INF_SIGNER_INFO_W wideSignerInfo;
    ULONG i;

    if (request->InfName == NULL || request->SignerInfo == NULL ||
        request->SignerInfo->cbSize != EXS_INF_SIGNER_INFO_A_BYTES) {
        /* Windows XP sets ERROR_INVALID_PARAMETER here and then, at its
           end, the variable it never changed: TRUE with last error 0. */
        SetLastError(EXS_ERROR_INVALID_PARAMETER);
        return;
    }
    request->Result = CaptureAndConvertAnsiArg(request->InfName, &request->WideName);
    if (request->Result != EXS_NO_ERROR) return;
    for (i = 0; i < EXS_MAX_PATH; i++) {           /* Windows XP's block is uninitialized stack */
        wideSignerInfo.CatalogFile[i] = 0;
        wideSignerInfo.DigitalSigner[i] = 0;
        wideSignerInfo.DigitalSignerVersion[i] = 0;
    }
    wideSignerInfo.cbSize = EXS_INF_SIGNER_INFO_W_BYTES;
    /* Windows XP stores the W form's BOOL in its error variable. */
    request->Result = (DWORD)ExSetupSetupVerifyInfFileW(request->WideName, request->AltPlatformInfo,
                                                        &wideSignerInfo);
    if (request->Result != 0) return;              /* verified: 1, nothing converted */
    if (ExCoreWideToAnsi(wideSignerInfo.CatalogFile, -1, request->SignerInfo->CatalogFile, EXS_MAX_PATH) == 0 ||
        ExCoreWideToAnsi(wideSignerInfo.DigitalSigner, -1, request->SignerInfo->DigitalSigner, EXS_MAX_PATH) == 0 ||
        ExCoreWideToAnsi(wideSignerInfo.DigitalSignerVersion, -1, request->SignerInfo->DigitalSignerVersion,
                         EXS_MAX_PATH) == 0)
        request->Result = GetLastError();
}

BOOL WINAPI ExSetupSetupVerifyInfFileA(PCSTR infName, const EXS_ALTPLATFORM_INFO *altPlatformInfo,
                                       EXS_INF_SIGNER_INFO_A *infSignerInfo)
{
    EXS_VERIFY_ANSI_REQUEST request;

    request.InfName = infName;
    request.AltPlatformInfo = altPlatformInfo;
    request.SignerInfo = infSignerInfo;
    request.WideName = NULL;
    request.Result = EXS_NO_ERROR;
    /* An exception in the frame: Windows XP's A form answers
       ERROR_INVALID_PARAMETER. */
    if (ExCoreGuardedCall(VerifyNamedInfAnsi, &request) != 0) request.Result = EXS_ERROR_INVALID_PARAMETER;
    if (request.WideName != NULL) MyFree(request.WideName);
    SetLastError(request.Result);
    return request.Result == EXS_NO_ERROR;
}
