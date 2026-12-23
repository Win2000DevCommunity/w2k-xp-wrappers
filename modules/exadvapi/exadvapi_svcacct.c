/*============================================================================
 * exadvapi_svcacct.c -- register the XP service accounts in the Windows 2000
 *                       registry so they appear (and have profiles) like on XP.
 *
 * Windows XP ships two built-in low-privilege service identities that Windows
 * 2000 lacks: LocalService (S-1-5-19) and NetworkService (S-1-5-20). On XP they
 * are visible in the registry under
 *     HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>
 * each with a ProfileImagePath pointing at a per-account profile directory. A
 * fresh Windows 2000 install has only LocalSystem (S-1-5-18) there.
 *
 * ExRegisterServiceAccounts() reproduces XP's footprint on Windows 2000: it
 * creates the two ProfileList keys with a REG_EXPAND_SZ ProfileImagePath of the
 * same form XP uses -- the system's own profiles directory (the ProfileList
 * "ProfilesDirectory" value, unexpanded) followed by the account's folder name --
 * records each account's binary SID and the standard Flags/State values, and
 * mounts the accounts' hives; the profile folders, their security, the hives'
 * security and the per-user classes hives are made as Windows XP's userenv
 * makes them (exadvapi_svcprofile.c). After it runs, the two accounts are present
 * in the registry exactly as on XP.
 *
 * The profiles directory is read from the running system, never assumed: its
 * name is localized on some language editions of Windows 2000 and it can be
 * relocated, and the hive mounted below lives in that same directory, so the
 * registered ProfileImagePath and the actual profile always agree.
 *
 * Idempotent: existing keys are opened and their values refreshed, so running
 * it again (or on a system that already has the accounts) changes nothing.
 *
 * Measured ProfileImagePath values (native English XP, REG_EXPAND_SZ) -- what
 * this code produces on an English Windows 2000, whose ProfilesDirectory is
 * "%SystemDrive%\Documents and Settings":
 *     S-1-5-19  %SystemDrive%\Documents and Settings\LocalService    (100 bytes)
 *     S-1-5-20  %SystemDrive%\Documents and Settings\NetworkService   (104 bytes)
 *============================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Registry + environment + directory primitives (all present on Windows 2000).
---------------------------------------------------------------------------*/
__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(HANDLE hKey, const WCHAR *subKey, DWORD reserved,
                                                   WCHAR *cls, DWORD options, DWORD samDesired,
                                                   void *sa, HANDLE *result, DWORD *disposition);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HANDLE hKey, const WCHAR *name, DWORD reserved,
                                                  DWORD type, const BYTE *data, DWORD cbData);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HANDLE hKey);
__declspec(dllimport) DWORD WINAPI ExpandEnvironmentStringsW(const WCHAR *src, WCHAR *dst, DWORD n);
__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HANDLE hKey, const WCHAR *subKey, DWORD options,
                                                 DWORD samDesired, HANDLE *result);
__declspec(dllimport) LONG  WINAPI RegEnumKeyExW(HANDLE hKey, DWORD index, WCHAR *name, DWORD *nameLen,
                                                 DWORD *reserved, WCHAR *cls, DWORD *clsLen, void *lastWrite);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HANDLE hKey, const WCHAR *name, DWORD *reserved,
                                                    DWORD *type, BYTE *data, DWORD *cbData);
__declspec(dllimport) LONG  WINAPI RegNotifyChangeKeyValue(HANDLE hKey, BOOL watchSubtree, DWORD filter,
                                                           HANDLE event, BOOL async);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) HANDLE WINAPI CreateEventW(void *security, BOOL manualReset, BOOL initialState,
                                                const WCHAR *name);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) int    WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, const char *source,
                                                       int sourceLength, WCHAR *target, int targetLength);
__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) VOID   WINAPI GetSystemTimeAsFileTime(FILETIME *time);
__declspec(dllimport) DWORD  WINAPI GetFileAttributesW(const WCHAR *path);

#define EX_INVALID_FILE_ATTRIBUTES  0xFFFFFFFFu
/* A profile folder's path and its files' (MAX_PATH, as userenv's). */
#define EX_PROFILE_PATH_CHARS       260

#define EX_HKEY_LOCAL_MACHINE  ((HANDLE)(ULONG_PTR)0x80000002u)
#define EX_KEY_WRITE           0x20006u          /* STANDARD_RIGHTS_WRITE|SET_VALUE|CREATE_SUB_KEY */
#define EX_REG_SZ_VALUE        1u
#define EX_REG_EXPAND_SZ       2u
#define EX_REG_BINARY          3u
#define EX_REG_DWORD           4u
#define EX_ERROR_SUCCESS       0u

/* One built-in service account to register. */
typedef struct {
    const char   *profileListSubKey;   /* ...\ProfileList\<SID>                 */
    const char   *profileFolderName;   /* folder under the profiles directory   */
    unsigned char sid[12];             /* the account's binary SID (S-1-5-x)    */
} EX_SERVICE_ACCOUNT;

static const EX_SERVICE_ACCOUNT g_serviceAccounts[2] = {
    {
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-19",
        "LocalService",                                /* invariant on every locale */
        { 1,1,0,0,0,0,0,5, 19,0,0,0 }                  /* S-1-5-19 LocalService   */
    },
    {
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-20",
        "NetworkService",                              /* invariant on every locale */
        { 1,1,0,0,0,0,0,5, 20,0,0,0 }                  /* S-1-5-20 NetworkService */
    }
};

/* Value names, as UTF-16 (avoiding wide string-literal portability questions). */
static const WCHAR kProfileImagePath[] =
    { 'P','r','o','f','i','l','e','I','m','a','g','e','P','a','t','h', 0 };
static const WCHAR kSid[]   = { 'S','i','d', 0 };
static const WCHAR kFlags[] = { 'F','l','a','g','s', 0 };
static const WCHAR kState[] = { 'S','t','a','t','e', 0 };
/* The values userenv keeps for a LOADED profile (see ExRecordServiceProfileLoad). */
static const WCHAR kCentralProfile[] =
    { 'C','e','n','t','r','a','l','P','r','o','f','i','l','e', 0 };
static const WCHAR kRefCount[] = { 'R','e','f','C','o','u','n','t', 0 };
static const WCHAR kProfileLoadTimeLow[] =
    { 'P','r','o','f','i','l','e','L','o','a','d','T','i','m','e','L','o','w', 0 };
static const WCHAR kProfileLoadTimeHigh[] =
    { 'P','r','o','f','i','l','e','L','o','a','d','T','i','m','e','H','i','g','h', 0 };

/* Widen an ASCII string into 'out' (UTF-16, NUL-terminated); returns char count. */
static ULONG ExWidenAscii(const char *src, WCHAR *out, ULONG outChars)
{
    ULONG n = 0;
    while (src[n] != '\0' && n + 1 < outChars) {
        out[n] = (WCHAR)(unsigned char)src[n];
        n++;
    }
    out[n] = 0;
    return n;
}

/* Byte length (including the terminator) of a UTF-16 string. */
static ULONG ExWideBytes(const WCHAR *w)
{
    ULONG n = 0;
    while (w[n]) n++;
    return (n + 1) * (ULONG)sizeof(WCHAR);
}


/*---------------------------------------------------------------------------
  Grant the service-logon right to the two accounts.

  The Service Control Manager refuses to start a service under an account that
  does not hold SeServiceLogonRight (it fails with ERROR_SERVICE_LOGON_FAILED),
  so -- exactly as Windows XP does for its built-in service accounts -- we grant
  that right to LocalService (S-1-5-19) and NetworkService (S-1-5-20). The three
  LSA policy calls are resolved from the stock advapi32 at run time rather than
  imported, so this module needs no extra import library and fails cleanly if
  they are somehow unavailable. Granting a right an account already holds
  succeeds, so this is idempotent. "SeServiceLogonRight" is an invariant constant
  on every localized Windows, so the grant is language-neutral.
---------------------------------------------------------------------------*/
typedef PVOID EX_LSA_HANDLE;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } EX_LSA_UNICODE_STRING;
typedef struct { ULONG Length; PVOID RootDirectory, ObjectName; ULONG Attributes;
                 PVOID SecurityDescriptor, SecurityQualityOfService; } EX_LSA_OBJECT_ATTRIBUTES;
typedef struct { BYTE Revision, SubAuthorityCount; BYTE IdentifierAuthority[6]; DWORD SubAuthority[1]; } EX_NT_SID;

typedef LONG (WINAPI *PFN_ExLsaOpenPolicy)(PVOID, EX_LSA_OBJECT_ATTRIBUTES *, ULONG, EX_LSA_HANDLE *);
typedef LONG (WINAPI *PFN_ExLsaAddAccountRights)(EX_LSA_HANDLE, PVOID, EX_LSA_UNICODE_STRING *, ULONG);
typedef LONG (WINAPI *PFN_ExLsaClose)(EX_LSA_HANDLE);

#define EX_POLICY_CREATE_ACCOUNT  0x00000010UL
#define EX_POLICY_LOOKUP_NAMES    0x00000800UL

static const WCHAR kAdvapi32[] =
    { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };

static BOOL ExGrantServiceLogonRight(void)
{
    static const WCHAR kRight[] =
        { 'S','e','S','e','r','v','i','c','e','L','o','g','o','n','R','i','g','h','t', 0 };
    HANDLE advapi = GetModuleHandleW(kAdvapi32);
    PFN_ExLsaOpenPolicy       openPolicy;
    PFN_ExLsaAddAccountRights addRights;
    PFN_ExLsaClose            closePolicy;
    EX_LSA_OBJECT_ATTRIBUTES  oa;
    EX_LSA_UNICODE_STRING     right;
    EX_LSA_HANDLE             policy = NULL;
    unsigned char            *z;
    ULONG rid, rightBytes;
    BOOL  allOk = TRUE;

    if (advapi == NULL) return FALSE;
    openPolicy  = (PFN_ExLsaOpenPolicy)      GetProcAddress(advapi, "LsaOpenPolicy");
    addRights   = (PFN_ExLsaAddAccountRights)GetProcAddress(advapi, "LsaAddAccountRights");
    closePolicy = (PFN_ExLsaClose)           GetProcAddress(advapi, "LsaClose");
    if (openPolicy == NULL || addRights == NULL) return FALSE;

    for (z = (unsigned char *)&oa; z < (unsigned char *)&oa + sizeof(oa); z++) *z = 0;
    oa.Length = (ULONG)sizeof(oa);
    if (openPolicy(NULL, &oa, EX_POLICY_CREATE_ACCOUNT | EX_POLICY_LOOKUP_NAMES, &policy) != 0 ||
        policy == NULL)
        return FALSE;

    rightBytes          = ExWideBytes(kRight);                 /* includes the terminator */
    right.Buffer        = (WCHAR *)kRight;
    right.Length        = (USHORT)(rightBytes - sizeof(WCHAR));
    right.MaximumLength = (USHORT)rightBytes;

    for (rid = 19; rid <= 20; rid++) {
        EX_NT_SID sid;
        ULONG i;
        sid.Revision = 1; sid.SubAuthorityCount = 1;
        for (i = 0; i < 6; i++) sid.IdentifierAuthority[i] = 0;
        sid.IdentifierAuthority[5] = 5;        /* SECURITY_NT_AUTHORITY */
        sid.SubAuthority[0] = rid;
        if (addRights(policy, &sid, &right, 1) != 0)   /* non-zero NTSTATUS = failure */
            allOk = FALSE;
    }

    if (closePolicy != NULL) closePolicy(policy);
    return allOk;
}

/*===========================================================================
  Service-account user-hive mounting.

  Windows XP mounts the LocalService (S-1-5-19) and NetworkService (S-1-5-20)
  user hives under HKEY_USERS at boot; Windows 2000 does neither, and its
  registry refuses to create any key directly under HKEY_USERS that is not a
  mounted hive -- RegCreateKeyExW returns ERROR_INVALID_PARAMETER (proven on the
  target). Office 2010's licensing init (osppcext!SLInitialize, run by setup's
  CAInitSPPTokenStore custom action) stores NetworkService per-user policy at
      HKEY_USERS\S-1-5-20\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform\...
  so without the hive that custom action fails and the whole install rolls back
  (1603); osppsvc, running as NetworkService, likewise expects that hive as its
  HKCU at run time.

  ExMountServiceAccountHives reproduces XP's arrangement: for each account it
  ensures a hive file exists in the account's profile directory and mounts it at
  HKEY_USERS\<SID>. RegLoadKey needs SeRestorePrivilege and creating the hive
  file needs SeBackupPrivilege; both are held by the Administrators token this
  runs under but are disabled by default, so they are enabled first. Idempotent:
  an account whose hive is already mounted is left untouched, and an existing
  hive file is reused.
===========================================================================*/
#define EX_HKEY_USERS              ((HANDLE)(ULONG_PTR)0x80000003u)
#define EX_TOKEN_ADJUST_PRIVILEGES 0x00000020u
#define EX_TOKEN_QUERY             0x00000008u
#define EX_SE_PRIVILEGE_ENABLED    0x00000002u
#define EX_KEY_READ_MIN            0x00020019u     /* enough to test for existence */

typedef struct { DWORD LowPart; LONG HighPart; }            EX_LUID;
typedef struct { DWORD Count; EX_LUID Luid; DWORD Attrs; }  EX_TOKEN_PRIV1;

typedef LONG (WINAPI *PFN_RegSaveKeyW)(HANDLE, const WCHAR *, void *);
typedef LONG (WINAPI *PFN_RegLoadKeyW)(HANDLE, const WCHAR *, const WCHAR *);
typedef BOOL (WINAPI *PFN_OpenProcessToken)(HANDLE, DWORD, HANDLE *);
typedef BOOL (WINAPI *PFN_LookupPrivilegeValueW)(const WCHAR *, const WCHAR *, EX_LUID *);
typedef BOOL (WINAPI *PFN_AdjustTokenPrivileges)(HANDLE, BOOL, EX_TOKEN_PRIV1 *, DWORD, void *, void *);
typedef BOOL (WINAPI *PFN_CopyFileW)(const WCHAR *, const WCHAR *, BOOL);

static const WCHAR kKernel32Dll[] =
    { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };

/* The profiles root and the Default User template folder are read from the
   running system (HKLM\...\CurrentVersion\ProfileList) rather than hard-coded, so
   a relocated profiles directory or a differently named/localized one is honored.
   On a stock Windows 2000 these resolve to "%SystemDrive%\Documents and Settings"
   and "Default User"; those are the fallbacks if a value is somehow absent. */
static const WCHAR kProfileListKey[] =
    { 'S','O','F','T','W','A','R','E','\\','M','i','c','r','o','s','o','f','t','\\',
      'W','i','n','d','o','w','s',' ','N','T','\\','C','u','r','r','e','n','t',
      'V','e','r','s','i','o','n','\\','P','r','o','f','i','l','e','L','i','s','t', 0 };
static const WCHAR kProfilesDirectoryVal[] =
    { 'P','r','o','f','i','l','e','s','D','i','r','e','c','t','o','r','y', 0 };
static const WCHAR kDefaultUserProfileVal[] =
    { 'D','e','f','a','u','l','t','U','s','e','r','P','r','o','f','i','l','e', 0 };
static const WCHAR kProfilesDirFallback[] =
    { '%','S','y','s','t','e','m','D','r','i','v','e','%','\\',
      'D','o','c','u','m','e','n','t','s',' ','a','n','d',' ','S','e','t','t','i','n','g','s', 0 };
static const WCHAR kDefaultUserFallback[] =
    { 'D','e','f','a','u','l','t',' ','U','s','e','r', 0 };

/* SID strings naming the HKEY_USERS mount points (index-aligned with
   g_serviceAccounts: [0] = LocalService, [1] = NetworkService). */
static const WCHAR kSidLocalService[]   = { 'S','-','1','-','5','-','1','9', 0 };
static const WCHAR kSidNetworkService[] = { 'S','-','1','-','5','-','2','0', 0 };
static const WCHAR kNtUserDatSuffix[]   = { '\\','N','T','U','S','E','R','.','D','A','T', 0 };
static const WCHAR kPathSep[]           = { '\\', 0 };
/* A throwaway key whose (empty) contents RegSaveKey serializes into a fresh,
   valid hive file; lives under ExWrapper's own key so it disturbs nothing. */
static const WCHAR kHiveTemplateKey[] =
    { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\',
      'H','i','v','e','T','e','m','p','l','a','t','e', 0 };
static const WCHAR kSeBackupPriv[] =
    { 'S','e','B','a','c','k','u','p','P','r','i','v','i','l','e','g','e', 0 };
static const WCHAR kSeRestorePriv[] =
    { 'S','e','R','e','s','t','o','r','e','P','r','i','v','i','l','e','g','e', 0 };

/* The service accounts' profiles as Windows XP's userenv makes and loads them
   (exadvapi_svcprofile.c): the folder and its system folders before the hive
   is mounted, the hive's security after, the per-user classes hive last. */
void ExSvcProfileMakeImage(PVOID accountSid, const WCHAR *profileFolder, const WCHAR *defaultUserFolder);
void ExSvcProfileSetupHive(PVOID accountSid, const WCHAR *sidString, BOOL newHive);
void ExSvcProfileLoadClasses(PVOID accountSid, const WCHAR *sidString, const WCHAR *profileFolder,
                             const WCHAR *defaultUserFolder, BOOL earlierHive);

/* Append a NUL-terminated wide string onto another whose buffer holds `cap`
   characters (terminator included). Returns FALSE when `src` does not fit,
   leaving `dst` cut at the buffer's end, still terminated. */
static BOOL ExWideConcat(WCHAR *dst, const WCHAR *src, ULONG cap)
{
    ULONG n = 0;
    while (n < cap && dst[n] != 0) n++;
    if (n >= cap) return FALSE;                     /* dst not terminated within cap */
    while (*src != 0) {
        if (n + 1 >= cap) { dst[n] = 0; return FALSE; }
        dst[n++] = *src++;
    }
    dst[n] = 0;
    return TRUE;
}

/* Bounded wide copy (always NUL-terminates within cap). */
static void ExWideCopy(WCHAR *dst, const WCHAR *src, ULONG cap)
{
    ULONG i = 0;
    if (cap == 0) return;
    while (src[i] != 0 && i + 1 < cap) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}

/* Read a string value from HKLM\...\CurrentVersion\ProfileList into out (not
   environment-expanded). Returns FALSE if the key or value is absent. */
static BOOL ExReadProfileListValue(const WCHAR *valueName, WCHAR *out, ULONG outChars)
{
    HANDLE key = NULL;
    DWORD  type = 0, cb = outChars * sizeof(WCHAR);
    LONG   rc;
    if (RegOpenKeyExW(EX_HKEY_LOCAL_MACHINE, kProfileListKey, 0, EX_KEY_READ_MIN, &key)
            != EX_ERROR_SUCCESS)
        return FALSE;
    rc = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)out, &cb);
    RegCloseKey(key);
    if (rc != EX_ERROR_SUCCESS) return FALSE;
    out[(cb / sizeof(WCHAR)) < outChars ? (cb / sizeof(WCHAR)) : outChars - 1] = 0;
    return TRUE;
}

/* The profiles root as an absolute path (ProfilesDirectory, env-expanded), from
   the registry, with the stock Windows 2000 location as fallback. */
static void ExGetProfilesDir(WCHAR *expanded, ULONG cap)
{
    WCHAR raw[320];
    const WCHAR *src = kProfilesDirFallback;
    if (ExReadProfileListValue(kProfilesDirectoryVal, raw, 320)) src = raw;
    if (ExpandEnvironmentStringsW(src, expanded, cap) == 0)
        ExWideCopy(expanded, src, cap);
}

/* The Default User template folder name (DefaultUserProfile), with fallback. */
static void ExGetDefaultUserFolder(WCHAR *out, ULONG cap)
{
    if (!ExReadProfileListValue(kDefaultUserProfileVal, out, cap))
        ExWideCopy(out, kDefaultUserFallback, cap);
}

/* An account's ProfileImagePath in the REG_EXPAND_SZ form XP uses: the system's
   profiles directory exactly as ProfileList\ProfilesDirectory holds it (normally
   "%SystemDrive%\<localized folder>", left unexpanded so it follows the system
   drive) + "\" + the account's folder name. */
static BOOL ExBuildProfileImagePath(const EX_SERVICE_ACCOUNT *account, WCHAR *out, ULONG cap)
{
    WCHAR folderW[96];
    ULONG length = 0;
    if (!ExReadProfileListValue(kProfilesDirectoryVal, out, cap))
        ExWideCopy(out, kProfilesDirFallback, cap);
    ExWidenAscii(account->profileFolderName, folderW, 96);
    while (out[length] != 0) length++;
    if ((length == 0 || out[length - 1] != '\\') &&      /* tolerate a trailing separator */
        !ExWideConcat(out, kPathSep, cap))
        return FALSE;
    return ExWideConcat(out, folderW, cap);
}

/* Enable one named privilege in this process's token (best effort). */
static void ExEnablePrivilege(PFN_OpenProcessToken openTok, PFN_LookupPrivilegeValueW lookup,
                              PFN_AdjustTokenPrivileges adjust, const WCHAR *name)
{
    HANDLE token = NULL;
    EX_TOKEN_PRIV1 tp;
    EX_LUID luid;
    if (openTok == NULL || lookup == NULL || adjust == NULL) return;
    if (!openTok(GetCurrentProcess(), EX_TOKEN_ADJUST_PRIVILEGES | EX_TOKEN_QUERY, &token))
        return;
    if (lookup(NULL, name, &luid)) {
        tp.Count = 1; tp.Luid = luid; tp.Attrs = EX_SE_PRIVILEGE_ENABLED;
        adjust(token, FALSE, &tp, 0, NULL, NULL);     /* ignore result: best effort */
    }
    CloseHandle(token);
}

/*
 * ExRecordServiceProfileLoad -- write the ProfileList bookkeeping userenv keeps
 * for a loaded profile, after this module has loaded an account's hive itself.
 *
 * Why: the Service Control Manager loads the account's profile
 * (LoadUserProfileW) every time it starts a service as LocalService or
 * NetworkService. Windows 2000's userenv finds the hive already mounted (by
 * ExMountServiceAccountHives) and takes its "already loaded" path, which reads
 * the profile's CentralProfile value and increments RefCount. A ProfileList key
 * without CentralProfile makes that read fail, LoadUserProfile fails, and the
 * SCM logs event 7005 ("The LoadUserProfile call failed ... The system cannot
 * find the file specified") for every such service start.
 *
 * What: exactly what userenv records when IT loads a local profile -- and what
 * Windows XP's ProfileList shows for these two accounts once the system has
 * loaded them at boot: CentralProfile = "" (REG_SZ: a local, non-roaming
 * profile), RefCount = 1 (this module's load, which keeps the hive mounted for
 * as long as the system runs, so the SCM's load/unload pairs never take the
 * count to zero and unload it from under a running service) and
 * ProfileLoadTimeLow/High (the load time as a FILETIME). Written only when the
 * hive was loaded here, i.e. once per boot.
 */
static void ExRecordServiceProfileLoad(const EX_SERVICE_ACCOUNT *account)
{
    static const WCHAR kEmpty[] = { 0 };
    WCHAR subKey[256];
    HANDLE key = NULL;
    FILETIME loadTime;
    DWORD one = 1;

    ExWidenAscii(account->profileListSubKey, subKey, 256);
    if (RegCreateKeyExW(EX_HKEY_LOCAL_MACHINE, subKey, 0, NULL, 0, EX_KEY_WRITE, NULL, &key, NULL)
        != EX_ERROR_SUCCESS)
        return;
    GetSystemTimeAsFileTime(&loadTime);
    RegSetValueExW(key, kCentralProfile, 0, EX_REG_SZ_VALUE, (const BYTE *)kEmpty, sizeof(kEmpty));
    RegSetValueExW(key, kRefCount, 0, EX_REG_DWORD, (const BYTE *)&one, 4);
    RegSetValueExW(key, kProfileLoadTimeLow, 0, EX_REG_DWORD, (const BYTE *)&loadTime.dwLowDateTime, 4);
    RegSetValueExW(key, kProfileLoadTimeHigh, 0, EX_REG_DWORD, (const BYTE *)&loadTime.dwHighDateTime, 4);
    RegCloseKey(key);
}

/*
 * Mount the two service accounts' user hives under HKEY_USERS, creating a hive
 * file in each account's profile directory when one does not yet exist. Returns
 * TRUE if, for every account, HKEY_USERS\<SID> is mounted on return (whether it
 * was already mounted or mounted here).
 */
BOOL WINAPI ExMountServiceAccountHives(void)
{
    static const WCHAR *const sidStr[2] = { kSidLocalService, kSidNetworkService };
    HANDLE advapi = GetModuleHandleW(kAdvapi32);
    HANDLE kernel = GetModuleHandleW(kKernel32Dll);
    PFN_RegSaveKeyW          regSaveKey;
    PFN_RegLoadKeyW          regLoadKey;
    PFN_OpenProcessToken     openTok;
    PFN_LookupPrivilegeValueW lookup;
    PFN_AdjustTokenPrivileges adjust;
    PFN_CopyFileW            copyFile;
    WCHAR profilesRoot[320], defUser[96], defaultUserPath[EX_PROFILE_PATH_CHARS], templatePath[EX_PROFILE_PATH_CHARS];
    BOOL  allOk = TRUE;
    ULONG i;

    if (advapi == NULL) return FALSE;
    regSaveKey = (PFN_RegSaveKeyW)          GetProcAddress(advapi, "RegSaveKeyW");
    regLoadKey = (PFN_RegLoadKeyW)          GetProcAddress(advapi, "RegLoadKeyW");
    openTok    = (PFN_OpenProcessToken)     GetProcAddress(advapi, "OpenProcessToken");
    lookup     = (PFN_LookupPrivilegeValueW)GetProcAddress(advapi, "LookupPrivilegeValueW");
    adjust     = (PFN_AdjustTokenPrivileges)GetProcAddress(advapi, "AdjustTokenPrivileges");
    copyFile   = (PFN_CopyFileW)(kernel ? GetProcAddress(kernel, "CopyFileW") : NULL);
    if (regLoadKey == NULL || regSaveKey == NULL) return FALSE;

    ExEnablePrivilege(openTok, lookup, adjust, kSeBackupPriv);
    ExEnablePrivilege(openTok, lookup, adjust, kSeRestorePriv);

    /* Resolve the profiles root and Default User template folder from the running
       system, and build the template hive path
       <profilesRoot>\<DefaultUser>\NTUSER.DAT. */
    ExGetProfilesDir(profilesRoot, 320);
    ExGetDefaultUserFolder(defUser, 96);
    ExWideCopy(defaultUserPath, profilesRoot, EX_PROFILE_PATH_CHARS);
    ExWideCopy(templatePath, profilesRoot, EX_PROFILE_PATH_CHARS);
    if (!ExWideConcat(defaultUserPath, kPathSep, EX_PROFILE_PATH_CHARS) ||
        !ExWideConcat(defaultUserPath, defUser, EX_PROFILE_PATH_CHARS) ||
        !ExWideConcat(templatePath, kPathSep, EX_PROFILE_PATH_CHARS) ||
        !ExWideConcat(templatePath, defUser, EX_PROFILE_PATH_CHARS) ||
        !ExWideConcat(templatePath, kNtUserDatSuffix, EX_PROFILE_PATH_CHARS)) {
        /* A Default User path longer than MAX_PATH (userenv's limit too):
           no template -- the hive is seeded empty below, and no folders are
           copied (ExSvcProfileMakeImage needs an existing folder). */
        defaultUserPath[0] = 0;
        templatePath[0] = 0;
    }

    for (i = 0; i < 2; i++) {
        WCHAR  folderW[96], profilePath[EX_PROFILE_PATH_CHARS], hivePath[EX_PROFILE_PATH_CHARS];
        HANDLE existing = NULL, tmpKey = NULL;
        BOOL   newHive;

        /* The account's profile folder is <profilesRoot>\<folder> (the account
           folder name -- "LocalService"/"NetworkService" -- is locale-invariant),
           made as Windows XP's userenv makes it before the hive is loaded: its
           own DACL and Default User's system folders. Its hive is
           <that>\NTUSER.DAT. */
        ExWidenAscii(g_serviceAccounts[i].profileFolderName, folderW, 96);
        ExWideCopy(profilePath, profilesRoot, EX_PROFILE_PATH_CHARS);
        ExWideCopy(hivePath, profilesRoot, EX_PROFILE_PATH_CHARS);
        if (!ExWideConcat(profilePath, kPathSep, EX_PROFILE_PATH_CHARS) ||
            !ExWideConcat(profilePath, folderW, EX_PROFILE_PATH_CHARS) ||
            !ExWideConcat(hivePath, kPathSep, EX_PROFILE_PATH_CHARS) ||
            !ExWideConcat(hivePath, folderW, EX_PROFILE_PATH_CHARS) ||
            !ExWideConcat(hivePath, kNtUserDatSuffix, EX_PROFILE_PATH_CHARS)) {
            allOk = FALSE;                     /* a profile path past MAX_PATH: not usable */
            continue;
        }
        ExSvcProfileMakeImage((PVOID)g_serviceAccounts[i].sid, profilePath, defaultUserPath);

        /* Already mounted (a real logon, or a previous call)? Then only what
           Windows XP's userenv also does for a loaded profile: the hive's
           security if an earlier ExWrapper mounted it without it, and the
           per-user classes hive. */
        if (RegOpenKeyExW(EX_HKEY_USERS, sidStr[i], 0, EX_KEY_READ_MIN, &existing) == EX_ERROR_SUCCESS) {
            RegCloseKey(existing);
            ExSvcProfileSetupHive((PVOID)g_serviceAccounts[i].sid, sidStr[i], FALSE);
            ExSvcProfileLoadClasses((PVOID)g_serviceAccounts[i].sid, sidStr[i], profilePath, defaultUserPath, TRUE);
            continue;
        }

        /* Seed the hive from the Default User profile template, exactly as a real
           new user profile is created, so it carries the standard per-user
           structure Office licensing and its dependencies require -- an empty
           hive is not sufficient (osppcext stalls on one). CopyFileW with
           bFailIfExists=TRUE leaves any pre-existing hive (carrying real
           licensing state) untouched; a hive made here is a new hive. */
        newHive = GetFileAttributesW(hivePath) == EX_INVALID_FILE_ATTRIBUTES;
        if (copyFile != NULL && templatePath[0] != 0)
            copyFile(templatePath, hivePath, TRUE);

        if (regLoadKey(EX_HKEY_USERS, sidStr[i], hivePath) != EX_ERROR_SUCCESS) {
            /* No hive file could be seeded (template missing and none present):
               fall back to a minimal, valid, empty hive so the mount still
               succeeds, then retry. */
            if (RegCreateKeyExW(EX_HKEY_LOCAL_MACHINE, kHiveTemplateKey, 0, NULL, 0,
                                EX_KEY_WRITE, NULL, &tmpKey, NULL) == EX_ERROR_SUCCESS) {
                regSaveKey(tmpKey, hivePath, NULL);
                RegCloseKey(tmpKey);
            }
            if (regLoadKey(EX_HKEY_USERS, sidStr[i], hivePath) != EX_ERROR_SUCCESS) {
                allOk = FALSE;
                continue;
            }
        }
        ExRecordServiceProfileLoad(&g_serviceAccounts[i]);    /* loaded here: userenv's footprint */

        /* Windows XP's SetupNewHive for a new hive (and the same security for a
           hive an earlier ExWrapper made), then LoadUserClasses. */
        ExSvcProfileSetupHive((PVOID)g_serviceAccounts[i].sid, sidStr[i], newHive);
        ExSvcProfileLoadClasses((PVOID)g_serviceAccounts[i].sid, sidStr[i], profilePath, defaultUserPath, !newHive);
    }
    return allOk;
}

/*===========================================================================
  ExRegisterServiceAccounts -- make LocalService (S-1-5-19) and NetworkService
  (S-1-5-20) present and usable exactly as on Windows XP: create their
  ProfileList keys (and profile directories), grant them SeServiceLogonRight so
  the Service Control Manager will start services under them, and mount their
  per-user hives under HKEY_USERS so per-user writes (such as Office licensing's
  NetworkService policy) succeed.

  Returns TRUE if both accounts' ProfileList keys were written and the logon
  right was granted; FALSE if any key could not be created (e.g. insufficient
  privilege -- HKLM\SOFTWARE requires administrative rights) or the grant failed.
===========================================================================*/
BOOL WINAPI ExRegisterServiceAccounts(void)
{
    BOOL  allOk = TRUE;
    ULONG i;

    for (i = 0; i < 2; i++) {
        const EX_SERVICE_ACCOUNT *acct = &g_serviceAccounts[i];
        WCHAR   subKeyW[256], pathW[320];
        HANDLE  hKey = NULL;
        DWORD   disposition = 0, zero = 0;

        ExWidenAscii(acct->profileListSubKey, subKeyW, 256);
        if (!ExBuildProfileImagePath(acct, pathW, 320)) {
            allOk = FALSE;                     /* a profiles directory too long to name */
            continue;
        }

        if (RegCreateKeyExW(EX_HKEY_LOCAL_MACHINE, subKeyW, 0, NULL, 0,
                            EX_KEY_WRITE, NULL, &hKey, &disposition) != EX_ERROR_SUCCESS) {
            allOk = FALSE;
            continue;
        }

        /* ProfileImagePath is REG_EXPAND_SZ so %SystemDrive% expands at use. */
        RegSetValueExW(hKey, kProfileImagePath, 0, EX_REG_EXPAND_SZ,
                       (const BYTE *)pathW, ExWideBytes(pathW));
        RegSetValueExW(hKey, kSid,   0, EX_REG_BINARY, acct->sid, (DWORD)sizeof(acct->sid));
        RegSetValueExW(hKey, kFlags, 0, EX_REG_DWORD, (const BYTE *)&zero, 4);
        RegSetValueExW(hKey, kState, 0, EX_REG_DWORD, (const BYTE *)&zero, 4);
        RegCloseKey(hKey);
        /* The profile folder itself is made by the hive step below, with the
           security Windows XP's userenv gives it (ExSvcProfileMakeImage). */
    }

    /* Grant the accounts the service-logon right so the SCM will start services
       under them. Done after registration so the ProfileList footprint exists
       first; its outcome is folded into the overall result. */
    if (!ExGrantServiceLogonRight())
        allOk = FALSE;

    /* Mount the accounts' user hives under HKEY_USERS. Done last, after the
       ProfileList footprint; the hive step makes each profile folder (as
       Windows XP's userenv does, before the hive is loaded into it). Without this,
       per-user registry writes under HKEY_USERS\<SID> -- which Windows 2000
       permits only for a mounted hive -- fail, and Office 2010's licensing init
       (and thus the whole install) fails with them. */
    if (!ExMountServiceAccountHives())
        allOk = FALSE;

    return allOk;
}

/*===========================================================================
  ObjectName normalization -- convert account-service ObjectNames to ".\" form.
===========================================================================*/

/* Registry access rights, value type and notify filters used below. */
#define EX_KEY_READ            0x20019u    /* STANDARD_READ|QUERY_VALUE|ENUM_SUB_KEYS|NOTIFY */
#define EX_KEY_QUERY_SET       0x00003u    /* KEY_QUERY_VALUE | KEY_SET_VALUE                 */
#define EX_REG_SZ              1u
#define EX_REG_NOTIFY_NAME     0x00000001u /* REG_NOTIFY_CHANGE_NAME                           */
#define EX_REG_NOTIFY_LAST_SET 0x00000004u /* REG_NOTIFY_CHANGE_LAST_SET                       */
#define EX_ERROR_NO_MORE_ITEMS 259

/* HKLM\SYSTEM\CurrentControlSet\Services -- the service database. */
static const WCHAR kServicesKey[] = {
    'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l',
    'S','e','t','\\','S','e','r','v','i','c','e','s', 0 };
static const WCHAR kObjectNameVal[] = { 'O','b','j','e','c','t','N','a','m','e', 0 };

/* The full account monikers Office (and others) register, and the ".\" local
   forms we convert them to. These strings are invariant on every localized
   Windows, so the conversion is language-neutral. */
static const WCHAR kNtAuthNetwork[] = {
    'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kNtAuthLocal[] = {
    'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'L','o','c','a','l','S','e','r','v','i','c','e', 0 };
static const WCHAR kDotNetwork[] = { '.','\\','N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kDotLocal[]   = { '.','\\','L','o','c','a','l','S','e','r','v','i','c','e', 0 };

/* ASCII-case-insensitive comparison of two UTF-16 strings. The operands here are
   fixed ASCII monikers, so folding only the A-Z range is sufficient and correct. */
static WCHAR ExToLowerAscii(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c; }

static BOOL ExWideEqualCI(const WCHAR *a, const WCHAR *b)
{
    ULONG i = 0;
    for (;;) {
        WCHAR ca = ExToLowerAscii(a[i]), cb = ExToLowerAscii(b[i]);
        if (ca != cb) return FALSE;
        if (ca == 0)  return TRUE;
        i++;
    }
}

/*===========================================================================
  ExRewriteAccountServicesToDotForm -- one pass over the service database that
  rewrites any service whose ObjectName is the full "NT AUTHORITY\NetworkService"
  / "NT AUTHORITY\LocalService" form into the ".\NetworkService" / ".\LocalService"
  local form.

  Why: the W2K SCM injects an implicit dependency on "Net Logon" for any service
  whose ObjectName is not "LocalSystem" -- unless the ObjectName begins with
  ".\", which it treats as a local machine account and leaves alone. Net Logon
  cannot start on a non-domain machine, so a service registered as the full
  "NT AUTHORITY\NetworkService" form (as Office's osppsvc is) fails to start with
  ERROR_DEPENDENCY_FAIL. Rewriting to ".\NetworkService" -- the same
  NetworkService identity, which the SCM maps to the local machine account --
  makes the SCM skip the Net Logon injection, touching neither services.exe nor
  the Net Logon service.

  CreateService itself rejects a ".\" account (ERROR_INVALID_SERVICE_ACCOUNT), so
  the value is written straight to the registry here, after the service exists;
  the SCM re-reads ObjectName from the registry at StartService, so it takes
  effect on the next start. Idempotent: services already local, or not account
  services, are left untouched. Returns the number rewritten.
===========================================================================*/
/* The ".\" local form of a full account moniker, or NULL when the name is
   neither "NT AUTHORITY\NetworkService" nor "NT AUTHORITY\LocalService". */
static const WCHAR *DotFormOfAccount(const WCHAR *account)
{
    if (ExWideEqualCI(account, kNtAuthNetwork)) return kDotNetwork;
    if (ExWideEqualCI(account, kNtAuthLocal))   return kDotLocal;
    return NULL;
}

/* Normalize one service of the service database: when its ObjectName is a
   full account moniker, write the ".\" form over it. TRUE when it rewrote. */
static BOOL NormalizeAccountService(HANDLE servicesKey, const WCHAR *serviceName)
{
    HANDLE serviceKey = NULL;
    WCHAR  objectName[128];
    DWORD  objectNameBytes = (DWORD)sizeof(objectName) - (DWORD)sizeof(WCHAR);   /* room for a terminator */
    DWORD  type = 0;
    const WCHAR *dotForm = NULL;
    BOOL   rewritten = FALSE;

    if (RegOpenKeyExW(servicesKey, serviceName, 0, EX_KEY_QUERY_SET, &serviceKey) != EX_ERROR_SUCCESS)
        return FALSE;                          /* no access / not a service key */
    if (RegQueryValueExW(serviceKey, kObjectNameVal, NULL, &type, (BYTE *)objectName,
                         &objectNameBytes) == EX_ERROR_SUCCESS &&
        type == EX_REG_SZ && objectNameBytes >= (DWORD)sizeof(WCHAR)) {
        objectName[objectNameBytes / sizeof(WCHAR)] = 0;           /* guarantee termination */
        dotForm = DotFormOfAccount(objectName);
        if (dotForm != NULL)
            rewritten = RegSetValueExW(serviceKey, kObjectNameVal, 0, EX_REG_SZ,
                                       (const BYTE *)dotForm, ExWideBytes(dotForm)) == EX_ERROR_SUCCESS;
    }
    RegCloseKey(serviceKey);
    return rewritten;
}

ULONG WINAPI ExRewriteAccountServicesToDotForm(void)
{
    HANDLE hServices = NULL;
    ULONG  index = 0, rewritten = 0;

    if (RegOpenKeyExW(EX_HKEY_LOCAL_MACHINE, kServicesKey, 0, EX_KEY_READ, &hServices) != EX_ERROR_SUCCESS)
        return 0;

    for (;;) {
        WCHAR  svcName[256];
        DWORD  nameLen = 256;
        LONG   e = RegEnumKeyExW(hServices, index, svcName, &nameLen, NULL, NULL, NULL, NULL);
        if (e != EX_ERROR_SUCCESS)           /* ERROR_NO_MORE_ITEMS or any error: stop */
            break;
        index++;
        if (NormalizeAccountService(hServices, svcName))
            rewritten++;
    }

    RegCloseKey(hServices);
    return rewritten;
}

/* Normalize the one service named (the key name CreateService was given). */
static void NormalizeNamedAccountService(const WCHAR *serviceName)
{
    HANDLE hServices = NULL;
    if (serviceName == NULL || serviceName[0] == 0) return;
    if (RegOpenKeyExW(EX_HKEY_LOCAL_MACHINE, kServicesKey, 0, EX_KEY_READ, &hServices) != EX_ERROR_SUCCESS)
        return;
    NormalizeAccountService(hServices, serviceName);
    RegCloseKey(hServices);
}

/*===========================================================================
  ExWatchServiceAccountNames -- run the ObjectName normalization continuously.

  A one-shot pass cannot catch a service installed later (Office registers
  osppsvc during setup and starts it moments afterward). This watches the
  service database and re-normalizes on each change, so a NetworkService /
  LocalService service is converted to the ".\" form before it is started; a
  host simply calls this on a dedicated thread. It returns only if the
  service database can no longer be watched.

  The notification is armed BEFORE each pass (asynchronously, signalling an
  event) and waited for after it: CreateService writes a new service's
  values one after the other, and a pass that runs on the first of them may
  come before the ObjectName is written -- a change made after the pass and
  before a re-armed synchronous wait would go unseen until the next change
  anywhere in the database (a service started in that window failed with
  ERROR_SERVICE_DEPENDENCY_FAIL). Armed first, every change after the arming
  signals the event, and the pass sees every change before it.
===========================================================================*/
VOID WINAPI ExWatchServiceAccountNames(void)
{
    HANDLE hServices = NULL, changed;

    if (RegOpenKeyExW(EX_HKEY_LOCAL_MACHINE, kServicesKey, 0, EX_KEY_READ, &hServices) != EX_ERROR_SUCCESS) {
        ExRewriteAccountServicesToDotForm();      /* at least what is there now */
        return;
    }
    changed = CreateEventW(NULL, FALSE, FALSE, NULL);    /* auto-reset */
    if (changed == NULL) {
        ExRewriteAccountServicesToDotForm();
        RegCloseKey(hServices);
        return;
    }

    for (;;) {
        /* Arm (any service added or removed, any value set in the subtree),
           then normalize, then wait for a change since the arming. */
        if (RegNotifyChangeKeyValue(hServices, TRUE,
                EX_REG_NOTIFY_NAME | EX_REG_NOTIFY_LAST_SET, changed, TRUE) != EX_ERROR_SUCCESS)
            break;
        ExRewriteAccountServicesToDotForm();
        if (WaitForSingleObject(changed, 0xFFFFFFFFu /* INFINITE */) != 0 /* WAIT_OBJECT_0 */)
            break;
    }

    CloseHandle(changed);
    RegCloseKey(hServices);
}

/*===========================================================================
  CreateService, ChangeServiceConfig and StartService: the account monikers
  normalized before the service controller can start the service.

  Windows 2000's service controller decides about Net Logon at the FIRST
  start, and for good (services.exe 5.0.2195.6700, symbols mapped through the
  .DBG's OMAP): RStartServiceW -> ScStartServiceAndDependencies ->
  ScSetServiceStartRequest marks the service and walks its start dependencies,
  then calls ScCheckNetLogonDepend, which reads ObjectName from the registry
  and -- for any account other than "LocalSystem" not written in the ".\"
  form -- creates a DEPEND_RECORD of type 0x80 (a service dependency) on the
  NetLogon service record and links it into the service's start-dependency
  list in memory. ScDependenciesStarted then finds NetLogon stopped and the
  start fails with ERROR_SERVICE_DEPENDENCY_FAIL. The record stays: a later
  start, with the ObjectName rewritten meanwhile, walks the same list and
  fails the same way until the service controller restarts (only
  ScDeleteStartDependencies, run when the dependencies are reconfigured,
  removes it).

  So the ".\" form must be in the registry before the first StartService, and
  a watcher of the service database alone cannot promise that: a program that
  creates a service and starts it at once (the acceptance test's service, an
  installer's) can reach StartService before the watcher's pass reaches the
  new key. Windows XP's service controller takes "NT AUTHORITY\LocalService"
  and "NT AUTHORITY\NetworkService" as they are; here advapi32's own
  CreateServiceW/A, ChangeServiceConfigW/A and StartServiceW/A are repointed
  at ExAdvapi (ADVAPI32_SERVICE_REDIRECTS in tools/augment_sysrepl_office.py)
  and write the ".\" form synchronously -- CreateService for the service it
  made, before it returns the handle; ChangeServiceConfig, which knows its
  service only by handle, and StartService, for services registered by any
  other means (a .reg import, a setup that writes the key itself), with one
  pass over the service database before the call. The watcher stays for the
  services whose start never comes through advapi32 (an automatic start at
  the next boot).

  Every name and SID involved is invariant on every localized Windows, and the
  calls about any other account go to the originals untouched. The caller's
  last-error value is the original's: the normalization keeps it.
===========================================================================*/
typedef HANDLE EXSC_HANDLE;

/* The originals: Windows 2000's routines, kept at ordinal-only aliases of the
   augmented advapi32 (ADVAPI32_SERVICE_FIRST_ALIAS + index; the order is the
   contract, shared with exadvapi_svcsession.c's first three). */
#define EXSVCACCT_FIRST_ALIAS_ORDINAL 1160

typedef enum {
    NativeCreateServiceW = 3,                      /* ADVAPI32_SERVICE_REDIRECTS index 3 */
    NativeCreateServiceA,                          /* index 4 */
    NativeChangeServiceConfigW,                    /* index 5 */
    NativeChangeServiceConfigA,                    /* index 6 */
    NativeStartServiceW,                           /* index 7 */
    NativeStartServiceA,                           /* index 8 */
    NativeAccountServiceRoutineEnd
} EXSVCACCT_NATIVE_ROUTINE;

#define EXSVCACCT_FIRST_ROUTINE  NativeCreateServiceW
#define EXSVCACCT_ROUTINE_COUNT  (NativeAccountServiceRoutineEnd - EXSVCACCT_FIRST_ROUTINE)

typedef EXSC_HANDLE (WINAPI *PFN_CREATE_SERVICE_W)(EXSC_HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD,
                                                   DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *,
                                                   const WCHAR *, const WCHAR *, const WCHAR *);
typedef EXSC_HANDLE (WINAPI *PFN_CREATE_SERVICE_A)(EXSC_HANDLE, const char *, const char *, DWORD, DWORD,
                                                   DWORD, DWORD, const char *, const char *, DWORD *,
                                                   const char *, const char *, const char *);
typedef BOOL (WINAPI *PFN_CHANGE_SERVICE_CONFIG_W)(EXSC_HANDLE, DWORD, DWORD, DWORD, const WCHAR *,
                                                   const WCHAR *, DWORD *, const WCHAR *, const WCHAR *,
                                                   const WCHAR *, const WCHAR *);
typedef BOOL (WINAPI *PFN_CHANGE_SERVICE_CONFIG_A)(EXSC_HANDLE, DWORD, DWORD, DWORD, const char *,
                                                   const char *, DWORD *, const char *, const char *,
                                                   const char *, const char *);
typedef BOOL (WINAPI *PFN_START_SERVICE_W)(EXSC_HANDLE, DWORD, const WCHAR **);
typedef BOOL (WINAPI *PFN_START_SERVICE_A)(EXSC_HANDLE, DWORD, const char **);

EXSC_HANDLE WINAPI ExAdvapiCreateServiceW(EXSC_HANDLE manager, const WCHAR *serviceName,
                                          const WCHAR *displayName, DWORD desiredAccess, DWORD serviceType,
                                          DWORD startType, DWORD errorControl, const WCHAR *binaryPathName,
                                          const WCHAR *loadOrderGroup, DWORD *tagId,
                                          const WCHAR *dependencies, const WCHAR *serviceStartName,
                                          const WCHAR *password);
EXSC_HANDLE WINAPI ExAdvapiCreateServiceA(EXSC_HANDLE manager, const char *serviceName, const char *displayName,
                                          DWORD desiredAccess, DWORD serviceType, DWORD startType,
                                          DWORD errorControl, const char *binaryPathName,
                                          const char *loadOrderGroup, DWORD *tagId, const char *dependencies,
                                          const char *serviceStartName, const char *password);
BOOL WINAPI ExAdvapiChangeServiceConfigW(EXSC_HANDLE service, DWORD serviceType, DWORD startType,
                                         DWORD errorControl, const WCHAR *binaryPathName,
                                         const WCHAR *loadOrderGroup, DWORD *tagId, const WCHAR *dependencies,
                                         const WCHAR *serviceStartName, const WCHAR *password,
                                         const WCHAR *displayName);
BOOL WINAPI ExAdvapiChangeServiceConfigA(EXSC_HANDLE service, DWORD serviceType, DWORD startType,
                                         DWORD errorControl, const char *binaryPathName,
                                         const char *loadOrderGroup, DWORD *tagId, const char *dependencies,
                                         const char *serviceStartName, const char *password,
                                         const char *displayName);
BOOL WINAPI ExAdvapiStartServiceW(EXSC_HANDLE service, DWORD argumentCount, const WCHAR **arguments);
BOOL WINAPI ExAdvapiStartServiceA(EXSC_HANDLE service, DWORD argumentCount, const char **arguments);

static const struct {
    const char *name;
    const void *ownEntryPoint;     /* what the name resolves to when advapi32 forwards it here */
} kNativeAccountServiceRoutines[EXSVCACCT_ROUTINE_COUNT] = {
    { "CreateServiceW",       (const void *)ExAdvapiCreateServiceW },
    { "CreateServiceA",       (const void *)ExAdvapiCreateServiceA },
    { "ChangeServiceConfigW", (const void *)ExAdvapiChangeServiceConfigW },
    { "ChangeServiceConfigA", (const void *)ExAdvapiChangeServiceConfigA },
    { "StartServiceW",        (const void *)ExAdvapiStartServiceW },
    { "StartServiceA",        (const void *)ExAdvapiStartServiceA },
};

static void *volatile g_nativeAccountServiceRoutines[EXSVCACCT_ROUTINE_COUNT];

/* The genuine routine, or NULL when it cannot be reached safely (an advapi32
   that forwards the name here without keeping its original). */
static void *NativeAccountServiceRoutine(EXSVCACCT_NATIVE_ROUTINE routine)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    ULONG slot = (ULONG)(routine - EXSVCACCT_FIRST_ROUTINE);
    void *found = g_nativeAccountServiceRoutines[slot];
    HANDLE advapi;

    if (found != NULL) return found;
    advapi = GetModuleHandleW(advapiName);
    if (advapi == NULL) return NULL;
    found = (void *)GetProcAddress(advapi, (const char *)(ULONG_PTR)(EXSVCACCT_FIRST_ALIAS_ORDINAL + routine));
    if (found == NULL) {                           /* a plain advapi32: its name is the original */
        found = (void *)GetProcAddress(advapi, kNativeAccountServiceRoutines[slot].name);
        if (found == kNativeAccountServiceRoutines[slot].ownEntryPoint) found = NULL;
    }
    if (found != NULL)
        InterlockedExchange((LONG volatile *)&g_nativeAccountServiceRoutines[slot], (LONG)(ULONG_PTR)found);
    return found;
}

#define EX_ERROR_PROC_NOT_FOUND  127UL
#define EX_CP_ACP                0u
#define EX_SERVICE_NAME_CHARS    257               /* winsvc.h: a service name is at most 256 characters */

/* The ANSI form of a full account moniker: the monikers are ASCII, so the
   comparison folds A-Z only, as ExWideEqualCI does. */
static BOOL AnsiNamesFullAccount(const char *account)
{
    const WCHAR *monikers[2] = { kNtAuthNetwork, kNtAuthLocal };
    ULONG which, i;
    if (account == NULL) return FALSE;
    for (which = 0; which < 2; which++) {
        for (i = 0; ; i++) {
            WCHAR fromAnsi = ExToLowerAscii((WCHAR)(unsigned char)account[i]);
            WCHAR expected = ExToLowerAscii(monikers[which][i]);
            if (fromAnsi != expected) break;
            if (expected == 0) return TRUE;
        }
    }
    return FALSE;
}

EXSC_HANDLE WINAPI ExAdvapiCreateServiceW(EXSC_HANDLE manager, const WCHAR *serviceName,
                                          const WCHAR *displayName, DWORD desiredAccess, DWORD serviceType,
                                          DWORD startType, DWORD errorControl, const WCHAR *binaryPathName,
                                          const WCHAR *loadOrderGroup, DWORD *tagId,
                                          const WCHAR *dependencies, const WCHAR *serviceStartName,
                                          const WCHAR *password)
{
    PFN_CREATE_SERVICE_W native = (PFN_CREATE_SERVICE_W)NativeAccountServiceRoutine(NativeCreateServiceW);
    EXSC_HANDLE service;
    DWORD error;

    if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return NULL; }
    service = native(manager, serviceName, displayName, desiredAccess, serviceType, startType, errorControl,
                     binaryPathName, loadOrderGroup, tagId, dependencies, serviceStartName, password);
    if (service != NULL && serviceStartName != NULL && DotFormOfAccount(serviceStartName) != NULL) {
        error = GetLastError();
        NormalizeNamedAccountService(serviceName);
        SetLastError(error);
    }
    return service;
}

EXSC_HANDLE WINAPI ExAdvapiCreateServiceA(EXSC_HANDLE manager, const char *serviceName, const char *displayName,
                                          DWORD desiredAccess, DWORD serviceType, DWORD startType,
                                          DWORD errorControl, const char *binaryPathName,
                                          const char *loadOrderGroup, DWORD *tagId, const char *dependencies,
                                          const char *serviceStartName, const char *password)
{
    PFN_CREATE_SERVICE_A native = (PFN_CREATE_SERVICE_A)NativeAccountServiceRoutine(NativeCreateServiceA);
    EXSC_HANDLE service;
    WCHAR serviceNameWide[EX_SERVICE_NAME_CHARS];
    DWORD error;

    if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return NULL; }
    service = native(manager, serviceName, displayName, desiredAccess, serviceType, startType, errorControl,
                     binaryPathName, loadOrderGroup, tagId, dependencies, serviceStartName, password);
    if (service != NULL && serviceName != NULL && AnsiNamesFullAccount(serviceStartName)) {
        error = GetLastError();
        /* The service controller keeps the name in the system's ANSI code
           page's Unicode form, which is what this conversion gives. */
        if (MultiByteToWideChar(EX_CP_ACP, 0, serviceName, -1, serviceNameWide, EX_SERVICE_NAME_CHARS) > 0)
            NormalizeNamedAccountService(serviceNameWide);
        else
            ExRewriteAccountServicesToDotForm();
        SetLastError(error);
    }
    return service;
}

BOOL WINAPI ExAdvapiChangeServiceConfigW(EXSC_HANDLE service, DWORD serviceType, DWORD startType,
                                         DWORD errorControl, const WCHAR *binaryPathName,
                                         const WCHAR *loadOrderGroup, DWORD *tagId, const WCHAR *dependencies,
                                         const WCHAR *serviceStartName, const WCHAR *password,
                                         const WCHAR *displayName)
{
    PFN_CHANGE_SERVICE_CONFIG_W native =
        (PFN_CHANGE_SERVICE_CONFIG_W)NativeAccountServiceRoutine(NativeChangeServiceConfigW);
    BOOL changed;
    DWORD error;

    if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
    changed = native(service, serviceType, startType, errorControl, binaryPathName, loadOrderGroup, tagId,
                     dependencies, serviceStartName, password, displayName);
    if (changed && serviceStartName != NULL && DotFormOfAccount(serviceStartName) != NULL) {
        error = GetLastError();
        ExRewriteAccountServicesToDotForm();       /* the handle does not name the key: one pass */
        SetLastError(error);
    }
    return changed;
}

BOOL WINAPI ExAdvapiChangeServiceConfigA(EXSC_HANDLE service, DWORD serviceType, DWORD startType,
                                         DWORD errorControl, const char *binaryPathName,
                                         const char *loadOrderGroup, DWORD *tagId, const char *dependencies,
                                         const char *serviceStartName, const char *password,
                                         const char *displayName)
{
    PFN_CHANGE_SERVICE_CONFIG_A native =
        (PFN_CHANGE_SERVICE_CONFIG_A)NativeAccountServiceRoutine(NativeChangeServiceConfigA);
    BOOL changed;
    DWORD error;

    if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
    changed = native(service, serviceType, startType, errorControl, binaryPathName, loadOrderGroup, tagId,
                     dependencies, serviceStartName, password, displayName);
    if (changed && AnsiNamesFullAccount(serviceStartName)) {
        error = GetLastError();
        ExRewriteAccountServicesToDotForm();
        SetLastError(error);
    }
    return changed;
}

BOOL WINAPI ExAdvapiStartServiceW(EXSC_HANDLE service, DWORD argumentCount, const WCHAR **arguments)
{
    PFN_START_SERVICE_W native = (PFN_START_SERVICE_W)NativeAccountServiceRoutine(NativeStartServiceW);
    if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
    ExRewriteAccountServicesToDotForm();           /* before the controller reads ObjectName */
    return native(service, argumentCount, arguments);
}

BOOL WINAPI ExAdvapiStartServiceA(EXSC_HANDLE service, DWORD argumentCount, const char **arguments)
{
    PFN_START_SERVICE_A native = (PFN_START_SERVICE_A)NativeAccountServiceRoutine(NativeStartServiceA);
    if (native == NULL) { SetLastError(EX_ERROR_PROC_NOT_FOUND); return FALSE; }
    ExRewriteAccountServicesToDotForm();
    return native(service, argumentCount, arguments);
}
