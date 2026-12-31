/*===========================================================================
  exurlmon_feature.c -- Internet Explorer's feature control, as Windows XP
  SP2/SP3's urlmon.dll (6.0.2900.5512) has it:

      CoInternetSetFeatureEnabled(feature, flags, enable)
      CoInternetIsFeatureEnabled(feature, flags)
      CoInternetIsFeatureEnabledForUrl(feature, flags, url, securityManager)
      CoInternetIsFeatureZoneElevationEnabled(fromUrl, toUrl, securityManager, flags)
      CoInternetFeatureSettingsChanged()

  WHAT A "FEATURE" IS. Internet Explorer 6 SP2 introduced nineteen security
  features (FEATURE_OBJECT_CACHING .. FEATURE_GET_URL_DOM_FILEPATH_UNENCODED,
  the INTERNETFEATURELIST values 0..18) that a program can switch on or off
  for itself: per process, per thread, or per thread and security zone. The
  settings live in three places:

    * the PROCESS settings: one on/off value per feature, loaded from the
      registry on first need (below) and changed by
      CoInternetSetFeatureEnabled(..., SET_FEATURE_ON_PROCESS, ...);
    * each THREAD's settings: one bit per feature (bits 0..18), copied from
      the process settings when the thread starts (and on the thread that
      loads them), changed by SET_FEATURE_ON_THREAD;
    * each thread's ZONE switches: five bits (31..27, local machine, intranet,
      trusted, Internet, restricted) set by SET_FEATURE_ON_THREAD_<zone> --
      one switch per zone, shared by every feature, exactly as XP keeps them.
      They are FEATURE_PROTOCOL_LOCKDOWN's per-zone settings: a thread's
      settings, copied from the process's, start with all five on when
      protocol lockdown is on for the process, all five off otherwise.

  THE REGISTRY. For each feature, its subkey (named like the feature, e.g.
  "FEATURE_ZONE_ELEVATION") is looked up under four FeatureControl keys, the
  first that answers winning:

      1. HKLM\Software\Policies\Microsoft\Internet Explorer\Main\FeatureControl
      2. HKCU\Software\Policies\Microsoft\Internet Explorer\Main\FeatureControl
      3. HKCU\Software\Microsoft\Internet Explorer\Main\FeatureControl
      4. HKLM\Software\Microsoft\Internet Explorer\Main\FeatureControl

  The two HKCU keys are skipped when HKLM\Software\Policies\Microsoft\Windows\
  CurrentVersion\Internet Settings\Security_HKLM_only is the REG_DWORD 1. In a
  feature's subkey the value named like the program ("outlook.exe") is read
  first, then the value "*" (every program). The policy keys hold REG_SZ "0" or
  "1" (as Group Policy writes them); the other two REG_DWORD 0 or 1. Anything
  else is no answer. A feature no key answers for keeps Internet Explorer's
  default in Internet Explorer's own processes (iexplore.exe, explorer.exe)
  and takes the other default everywhere else (the table below). Every value
  is read with SHRegGetValueW (ExShlwap's, which is XP's), with the very
  arguments XP's readers pass, so what counts as an answer -- an unterminated
  "1", a REG_EXPAND_SZ, a value too long for the buffer -- is decided exactly
  as on XP.

  WHAT THE SETTINGS DO ON WINDOWS 2000. On Windows XP, urlmon.dll and
  mshtml.dll consult these settings in their own code. Windows 2000's
  Internet Explorer predates them and consults none, so on Windows 2000 the
  settings are exactly what a program reads back through this API -- which is
  what Office 2010 does with them (Outlook's Social Connector switches a
  feature for its own process). CoInternetIsFeatureEnabledForUrl asks the
  machine's own security manager about the feature's URL action; Internet
  Explorer 5.01 and 6 SP1 do not know the three URL actions IE 6 SP2 added for
  features (0x2100-0x2102), so for those it answers with the feature's default,
  as XP does whenever the security manager fails.

  XP'S BOUNDARIES, KEPT. Features 0..18 only: CoInternetSetFeatureEnabled
  refuses FEATURE_TABBED_BROWSING (19) and later -- the features Internet
  Explorer 7 added -- with E_FAIL, as XP SP3 with Internet Explorer 6 does
  (Outlook's Social Connector asks for one of them and expects exactly that).
  Unknown flags are accepted and do nothing. Reverse engineered from XP SP3's
  urlmon.dll: CoInternetSetFeatureEnabled 0x7e20ff3d,
  CoInternetIsFeatureEnabled 0x7e1e27c0, CoInternetIsFeatureEnabledForUrl
  0x7e1ebb5e, CoInternetIsFeatureZoneElevationEnabled 0x7e20fddf, the loader 0x7e1e18d0 and its two registry readers 0x7e20d31d
  (policy keys) and 0x7e1e6b17 (the others), the feature table 0x7e1e6c45.

  LOADING, as XP does it: the first call (from any entry point, or a thread
  starting) loads the settings from the registry; CoInternetFeatureSettings-
  Changed makes the next one load them again. Loading takes no lock -- XP's
  loader takes none, and it runs inside DLL_THREAD_ATTACH, under the loader
  lock, where a lock of ours could deadlock against a thread holding it while
  waiting for the loader lock (GetModuleFileName takes it). Two threads
  loading at once compute the same settings; each publishes them whole.

  A THREAD'S SETTINGS, as XP keeps them: a thread gets the process settings
  when it starts (DLL_THREAD_ATTACH) and whenever it is the thread that
  (re)loads them. A thread that was already running when the module was
  loaded, and has not loaded the settings itself, has none -- every feature
  off where the thread's settings are asked for -- exactly as on XP, whose
  urlmon.dll gives the thread that loads it no settings either.
===========================================================================*/
#include "exurlmon_private.h"

/*---------------------------------------------------------------------------
  Windows 2000 functions used here.
---------------------------------------------------------------------------*/
typedef HANDLE HKEY;

__declspec(dllimport) DWORD WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL  WINAPI TlsFree(DWORD index);
__declspec(dllimport) PVOID WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL  WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                               LONG comparand);
__declspec(dllimport) DWORD WINAPI GetModuleFileNameW(HMODULE module, WCHAR *path, DWORD size);
__declspec(dllimport) int   WINAPI lstrcmpiW(const WCHAR *first, const WCHAR *second);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HKEY key, const WCHAR *subKey, DWORD options,
                                                 DWORD access, HKEY *result);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HKEY key);

/* SHRegGetValueW, imported from ExShlwap.dll itself (exshlwap.lib) rather
   than through shlwapi.dll's forwarder, so feature control never depends on
   the state of the augmented shlwapi.dll. Windows XP's urlmon.dll reads the
   feature settings with it (modules/exshlwap/exshlwap_regget.c). */
__declspec(dllimport) LONG  WINAPI SHRegGetValueW(HKEY key, const WCHAR *subKey, const WCHAR *valueName,
                                                  DWORD flags, DWORD *type, void *data, DWORD *size);

#define EXU_HKEY_CURRENT_USER    ((HKEY)(ULONG_PTR)0x80000001u)
#define EXU_HKEY_LOCAL_MACHINE   ((HKEY)(ULONG_PTR)0x80000002u)
#define EXU_KEY_QUERY_VALUE      0x0001u
#define EXU_SRRF_RT_REG_SZ       0x00000002u     /* SHRegGetValue: accept REG_SZ (and expanded REG_EXPAND_SZ) */
#define EXU_SRRF_RT_REG_DWORD    0x00000010u     /* SHRegGetValue: accept REG_DWORD */
#define EXU_TLS_OUT_OF_INDEXES   0xFFFFFFFFu
#define EXU_MODULE_PATH_LENGTH   260u           /* MAX_PATH, as XP reads it */

/*---------------------------------------------------------------------------
  The flags (urlmon.h). The GET_FEATURE_FROM_* flags have the same values.
---------------------------------------------------------------------------*/
#define EXU_SET_FEATURE_ON_THREAD              0x00000001u
#define EXU_SET_FEATURE_ON_PROCESS             0x00000002u
#define EXU_SET_FEATURE_ON_THREAD_LOCALMACHINE 0x00000008u
#define EXU_SET_FEATURE_ON_THREAD_INTRANET     0x00000010u
#define EXU_SET_FEATURE_ON_THREAD_TRUSTED      0x00000020u
#define EXU_SET_FEATURE_ON_THREAD_INTERNET     0x00000040u
#define EXU_SET_FEATURE_ON_THREAD_RESTRICTED   0x00000080u

#define EXU_URLPOLICY_ALLOW     0x00u
#define EXU_URLPOLICY_QUERY     0x01u
#define EXU_URLPOLICY_MASK      0x0Fu
#define EXU_URLPOLICY_DISALLOW  0x03u
#define EXU_PUAF_NOUI           0x00000001u

/*---------------------------------------------------------------------------
  The feature table: the registry name, Internet Explorer's default (used in
  iexplore.exe and explorer.exe), the default in every other program, and the
  URL action CoInternetIsFeatureEnabledForUrl asks the security manager about
  (0: none). Windows XP SP3's urlmon.dll, its table at 0x7e2560d0 and the URL
  actions at 0x7e256078.
---------------------------------------------------------------------------*/
typedef struct _EXU_FEATURE {
    const WCHAR *registryName;
    BYTE         internetExplorerDefault;
    BYTE         otherProgramDefault;
    DWORD        urlAction;
} EXU_FEATURE;

#define EXU_URLACTION_BEHAVIOR_RUN                  0x00002000u
#define EXU_URLACTION_FEATURE_MIME_SNIFFING         0x00002100u
#define EXU_URLACTION_FEATURE_ZONE_ELEVATION        0x00002101u
#define EXU_URLACTION_FEATURE_WINDOW_RESTRICTIONS   0x00002102u

static const EXU_FEATURE kFeatures[] = {
    { L"FEATURE_OBJECT_CACHING",                 1, 0, 0 },
    { L"FEATURE_ZONE_ELEVATION",                 1, 0, EXU_URLACTION_FEATURE_ZONE_ELEVATION },
    { L"FEATURE_MIME_HANDLING",                  1, 0, 0 },
    { L"FEATURE_MIME_SNIFFING",                  1, 0, EXU_URLACTION_FEATURE_MIME_SNIFFING },
    { L"FEATURE_WINDOW_RESTRICTIONS",            1, 0, EXU_URLACTION_FEATURE_WINDOW_RESTRICTIONS },
    { L"FEATURE_WEBOC_POPUPMANAGEMENT",          1, 0, 0 },
    { L"FEATURE_BEHAVIORS",                      1, 1, EXU_URLACTION_BEHAVIOR_RUN },
    { L"FEATURE_DISABLE_MK_PROTOCOL",            1, 1, 0 },
    { L"FEATURE_LOCALMACHINE_LOCKDOWN",          1, 0, 0 },
    { L"FEATURE_SECURITYBAND",                   1, 0, 0 },
    { L"FEATURE_RESTRICT_ACTIVEXINSTALL",        1, 0, 0 },
    { L"FEATURE_VALIDATE_NAVIGATE_URL",          1, 0, 0 },
    { L"FEATURE_RESTRICT_FILEDOWNLOAD",          1, 0, 0 },
    { L"FEATURE_ADDON_MANAGEMENT",               1, 0, 0 },
    { L"FEATURE_PROTOCOL_LOCKDOWN",              0, 0, 0 },
    { L"FEATURE_HTTP_USERNAME_PASSWORD_DISABLE", 1, 0, 0 },
    { L"FEATURE_SAFE_BINDTOOBJECT",              1, 0, 0 },
    { L"FEATURE_UNC_SAVEDFILECHECK",             1, 0, 0 },
    { L"FEATURE_GET_URL_DOM_FILEPATH_UNENCODED", 1, 1, 0 },
};
#define EXU_FEATURE_COUNT ((DWORD)(sizeof(kFeatures) / sizeof(kFeatures[0])))   /* 19 */
#define EXU_FEATURE_ZONE_ELEVATION    1u
#define EXU_FEATURE_PROTOCOL_LOCKDOWN 14u

/* The per-thread word: bits 0..18 the features, bits 31..27 the zone
   switches. */
#define EXU_THREAD_ZONE_BIT(zoneIndex)  (0x80000000u >> (zoneIndex))
#define EXU_THREAD_ALL_ZONE_BITS        0xF8000000u

/*---------------------------------------------------------------------------
  Process state.
---------------------------------------------------------------------------*/
static DWORD                 g_threadSlot = EXU_TLS_OUT_OF_INDEXES;
static LONG volatile         g_settingsLoaded;                 /* 0 until loaded (again) */
static DWORD volatile        g_processSettings[EXU_FEATURE_COUNT];   /* 0 / 1 each       */
static EXU_SECURITY_MANAGER * volatile g_defaultSecurityManager;     /* made on first need */

/* The zone a SET_FEATURE_ON_THREAD_<zone> flag names (0 local machine ..
   4 restricted); FALSE for any other flag. */
static BOOL ZoneOfFlag(DWORD flags, DWORD *zoneIndex)
{
    switch (flags) {
    case EXU_SET_FEATURE_ON_THREAD_LOCALMACHINE: *zoneIndex = 0; return TRUE;
    case EXU_SET_FEATURE_ON_THREAD_INTRANET:     *zoneIndex = 1; return TRUE;
    case EXU_SET_FEATURE_ON_THREAD_TRUSTED:      *zoneIndex = 2; return TRUE;
    case EXU_SET_FEATURE_ON_THREAD_INTERNET:     *zoneIndex = 3; return TRUE;
    case EXU_SET_FEATURE_ON_THREAD_RESTRICTED:   *zoneIndex = 4; return TRUE;
    default:                                     return FALSE;
    }
}

static BOOL IsKnownFeature(DWORD feature)
{
    return (LONG)feature >= 0 && feature < EXU_FEATURE_COUNT;
}

/* The process settings as a per-thread word: a bit per feature, and the five
   zone switches all on when protocol lockdown is on for the process (XP's
   loader, 0x7e1e18d0). */
static DWORD SettingsWord(const DWORD *settings);
static DWORD ProcessSettingsWord(void)
{
    DWORD settings[EXU_FEATURE_COUNT], feature;
    for (feature = 0; feature < EXU_FEATURE_COUNT; feature++) settings[feature] = g_processSettings[feature];
    return SettingsWord(settings);
}

/* The calling thread's settings (see the file header). Without a thread-local
   slot -- none was left when the module loaded, where XP's urlmon.dll would
   fail to load -- the process settings stand in for every thread's. */
static void StoreThreadWord(DWORD word)
{
    if (g_threadSlot != EXU_TLS_OUT_OF_INDEXES) TlsSetValue(g_threadSlot, (PVOID)(ULONG_PTR)word);
}

static DWORD CurrentThreadWord(void)
{
    if (g_threadSlot == EXU_TLS_OUT_OF_INDEXES) return ProcessSettingsWord();
    return (DWORD)(ULONG_PTR)TlsGetValue(g_threadSlot);
}

/*---------------------------------------------------------------------------
  The registry.
---------------------------------------------------------------------------*/

/* The program's file name within its path: past the last '\', '/' or ':'
   that is followed by something other than a separator (PathFindFileNameW). */
static const WCHAR *FileNamePart(const WCHAR *path)
{
    const WCHAR *name = path, *scan;
    for (scan = path; *scan; scan++) {
        if ((scan[0] == L'\\' || scan[0] == L'/' || scan[0] == L':') &&
            scan[1] != 0 && scan[1] != L'\\' && scan[1] != L'/')
            name = scan + 1;
    }
    return name;
}

/* HKLM\...\Internet Settings\Security_HKLM_only == REG_DWORD 1: users' own
   FeatureControl keys are ignored. Read as XP's loader reads it. (A
   REG_DWORD shorter than four bytes leaves part of XP's variable as it was --
   uninitialised; here it is no answer.) */
static BOOL OnlyMachineSettingsCount(void)
{
    static const WCHAR kInternetSettingsPolicy[] =
        L"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    DWORD value = 0, size = sizeof(value);
    return SHRegGetValueW(EXU_HKEY_LOCAL_MACHINE, kInternetSettingsPolicy, L"Security_HKLM_only",
                          EXU_SRRF_RT_REG_DWORD, NULL, &value, &size) == 0 &&
           size == sizeof(value) && value == 1;
}

/* One value of a policy key: the REG_SZ "0" or "1", read as XP's reader
   (0x7e20d31d) reads it -- into room for one character and its terminator,
   with SRRF_RT_REG_SZ -- and judged by its first character. TRUE when it
   answers, with the setting in *enabled. */
static BOOL ReadPolicyValue(HKEY featureKey, const WCHAR *valueName, BOOL *enabled)
{
    WCHAR text[2];
    DWORD size = sizeof(text);
    if (SHRegGetValueW(featureKey, NULL, valueName, EXU_SRRF_RT_REG_SZ, NULL, text, &size) != 0) return FALSE;
    if (text[0] == L'0') { *enabled = FALSE; return TRUE; }
    if (text[0] == L'1') { *enabled = TRUE;  return TRUE; }
    return FALSE;
}

/* One value of the other two keys: the REG_DWORD 0 or 1, read as XP's reader
   (0x7e1e6b17) reads it. XP reads into a variable that still holds the
   feature name's address, so data shorter than four bytes is never 0 or 1
   there; here such data is no answer either. */
static BOOL ReadDwordValue(HKEY featureKey, const WCHAR *valueName, BOOL *enabled)
{
    DWORD value = 0, size = sizeof(value);
    if (SHRegGetValueW(featureKey, NULL, valueName, EXU_SRRF_RT_REG_DWORD, NULL, &value, &size) != 0)
        return FALSE;
    if (size != sizeof(value) || value > 1) return FALSE;
    *enabled = (value == 1);
    return TRUE;
}

/* A feature's setting in one FeatureControl key: its subkey's value for this
   program, else its value "*". TRUE when the key answers. */
static BOOL ReadFeatureSetting(HKEY featureControlKey, const WCHAR *featureName, const WCHAR *programName,
                               BOOL policyKey, BOOL *enabled)
{
    HKEY featureKey;
    BOOL answered;
    if (featureControlKey == NULL) return FALSE;
    if (RegOpenKeyExW(featureControlKey, featureName, 0, EXU_KEY_QUERY_VALUE, &featureKey) != 0) return FALSE;
    if (policyKey)
        answered = ReadPolicyValue(featureKey, programName, enabled) ||
                   ReadPolicyValue(featureKey, L"*", enabled);
    else
        answered = ReadDwordValue(featureKey, programName, enabled) ||
                   ReadDwordValue(featureKey, L"*", enabled);
    RegCloseKey(featureKey);
    return answered;
}

static HKEY OpenFeatureControlKey(HKEY root, const WCHAR *path)
{
    HKEY key;
    return RegOpenKeyExW(root, path, 0, EXU_KEY_QUERY_VALUE, &key) == 0 ? key : NULL;
}

/* The per-thread word a settings table gives (see ProcessSettingsWord). */
static DWORD SettingsWord(const DWORD *settings)
{
    DWORD word = 0, feature;
    for (feature = 0; feature < EXU_FEATURE_COUNT; feature++)
        if (settings[feature] != 0) word |= 1u << feature;
    if (settings[EXU_FEATURE_PROTOCOL_LOCKDOWN] != 0) word |= EXU_THREAD_ALL_ZONE_BITS;
    return word;
}

/* (Re)load the process settings from the registry and give the calling
   thread the result, as XP's loader (0x7e1e18d0) does. The settings are
   worked out in a table of their own and then published whole, so a
   concurrent load (see the file header) only ever publishes the same
   values. */
static void LoadFeatureSettings(void)
{
    static const WCHAR kPolicyFeatureControl[] =
        L"Software\\Policies\\Microsoft\\Internet Explorer\\Main\\FeatureControl";
    static const WCHAR kFeatureControl[] =
        L"Software\\Microsoft\\Internet Explorer\\Main\\FeatureControl";
    WCHAR modulePath[EXU_MODULE_PATH_LENGTH];
    const WCHAR *programName = NULL;
    DWORD settings[EXU_FEATURE_COUNT];
    DWORD feature;

    /* Every feature starts at Internet Explorer's default. */
    for (feature = 0; feature < EXU_FEATURE_COUNT; feature++)
        settings[feature] = kFeatures[feature].internetExplorerDefault;

    modulePath[0] = 0;
    if (GetModuleFileNameW(NULL, modulePath, EXU_MODULE_PATH_LENGTH) != 0) {
        modulePath[EXU_MODULE_PATH_LENGTH - 1] = 0;
        programName = FileNamePart(modulePath);
        if (programName[0] == 0) programName = NULL;
    }

    if (programName != NULL) {
        BOOL internetExplorer = lstrcmpiW(programName, L"iexplore.exe") == 0 ||
                                lstrcmpiW(programName, L"explorer.exe") == 0;
        BOOL onlyMachine = OnlyMachineSettingsCount();
        HKEY machinePolicy   = OpenFeatureControlKey(EXU_HKEY_LOCAL_MACHINE, kPolicyFeatureControl);
        HKEY userPolicy      = onlyMachine ? NULL
                                           : OpenFeatureControlKey(EXU_HKEY_CURRENT_USER, kPolicyFeatureControl);
        HKEY machineSettings = OpenFeatureControlKey(EXU_HKEY_LOCAL_MACHINE, kFeatureControl);
        HKEY userSettings    = onlyMachine ? NULL : OpenFeatureControlKey(EXU_HKEY_CURRENT_USER, kFeatureControl);

        for (feature = 0; feature < EXU_FEATURE_COUNT; feature++) {
            const WCHAR *name = kFeatures[feature].registryName;
            BOOL enabled = FALSE;
            if (ReadFeatureSetting(machinePolicy,   name, programName, TRUE,  &enabled) ||
                ReadFeatureSetting(userPolicy,      name, programName, TRUE,  &enabled) ||
                ReadFeatureSetting(userSettings,    name, programName, FALSE, &enabled) ||
                ReadFeatureSetting(machineSettings, name, programName, FALSE, &enabled))
                settings[feature] = enabled ? 1u : 0u;
            else if (!internetExplorer)
                settings[feature] = kFeatures[feature].otherProgramDefault;
        }

        if (machinePolicy)   RegCloseKey(machinePolicy);
        if (userPolicy)      RegCloseKey(userPolicy);
        if (machineSettings) RegCloseKey(machineSettings);
        if (userSettings)    RegCloseKey(userSettings);
    }

    for (feature = 0; feature < EXU_FEATURE_COUNT; feature++)
        g_processSettings[feature] = settings[feature];

    /* Without the program's name nothing is looked up: the defaults stand,
       and the calling thread's settings are left as they are, as XP leaves
       them. */
    if (programName != NULL) StoreThreadWord(SettingsWord(settings));
    g_settingsLoaded = 1;
}

/* Load the settings unless they are loaded (every entry point starts here). */
static void EnsureFeatureSettingsLoaded(void)
{
    if (!g_settingsLoaded) LoadFeatureSettings();
}

/*---------------------------------------------------------------------------
  Module entry-point hooks (exurlmon.c).
---------------------------------------------------------------------------*/
BOOL ExUrlmonFeatureProcessAttach(void)
{
    g_threadSlot = TlsAlloc();          /* out of slots: settings are then per process */
    return TRUE;
}

/* A thread starting gets the process settings, loaded first if they are not
   loaded: XP's DLL_THREAD_ATTACH calls its loader with 1, which does exactly
   this. (The registry is read under the loader lock then, as on XP.) */
void ExUrlmonFeatureThreadAttach(void)
{
    if (g_settingsLoaded)
        StoreThreadWord(ProcessSettingsWord());
    else
        LoadFeatureSettings();
}

/* FreeLibrary only. The default security manager is deliberately not released
   (urlmon.dll, whose object it is, may already be on its way out), as XP's
   urlmon.dll never releases its own. */
void ExUrlmonFeatureProcessDetach(void)
{
    if (g_threadSlot != EXU_TLS_OUT_OF_INDEXES) TlsFree(g_threadSlot);
    g_threadSlot = EXU_TLS_OUT_OF_INDEXES;
}

/*===========================================================================
  CoInternetSetFeatureEnabled -- switch a feature on or off for this process,
  for this thread, or (SET_FEATURE_ON_THREAD_<zone>) the thread's switch for a
  zone. E_FAIL for a feature outside 0..18; S_OK otherwise, including for flags
  it does not act on (SET_FEATURE_IN_REGISTRY among them), as on XP.
===========================================================================*/
HRESULT WINAPI ExUrlmonCoInternetSetFeatureEnabled(DWORD feature, DWORD flags, BOOL enable)
{
    DWORD word, bit, zoneIndex;

    EnsureFeatureSettingsLoaded();
    if (!IsKnownFeature(feature)) return EXU_E_FAIL;

    if (flags == EXU_SET_FEATURE_ON_PROCESS) {
        g_processSettings[feature] = (enable != 0) ? 1u : 0u;
        return EXU_S_OK;
    }
    if (flags == EXU_SET_FEATURE_ON_THREAD)
        bit = 1u << feature;
    else if (ZoneOfFlag(flags, &zoneIndex))
        bit = EXU_THREAD_ZONE_BIT(zoneIndex);
    else
        return EXU_S_OK;

    word = CurrentThreadWord();
    word = enable ? (word | bit) : (word & ~bit);
    StoreThreadWord(word);
    return EXU_S_OK;
}

/*===========================================================================
  CoInternetIsFeatureEnabled -- S_OK when the feature is on where the flags
  look (the process, the thread, or the thread's switch for a zone), S_FALSE
  when it is off; E_FAIL for a feature outside 0..18. Any other flags
  (GET_FEATURE_FROM_REGISTRY among them) answer with the feature's Internet
  Explorer default, as on XP.
===========================================================================*/
HRESULT WINAPI ExUrlmonCoInternetIsFeatureEnabled(DWORD feature, DWORD flags)
{
    DWORD zoneIndex;
    BOOL enabled;

    EnsureFeatureSettingsLoaded();
    if (!IsKnownFeature(feature)) return EXU_E_FAIL;

    if (flags == EXU_SET_FEATURE_ON_THREAD)
        enabled = (CurrentThreadWord() & (1u << feature)) != 0;
    else if (flags == EXU_SET_FEATURE_ON_PROCESS)
        enabled = g_processSettings[feature] != 0;
    else if (ZoneOfFlag(flags, &zoneIndex))
        enabled = (CurrentThreadWord() & EXU_THREAD_ZONE_BIT(zoneIndex)) != 0;
    else
        enabled = kFeatures[feature].internetExplorerDefault != 0;
    return enabled ? EXU_S_OK : EXU_S_FALSE;
}

/* The security manager CoInternetIsFeatureEnabledForUrl uses when the caller
   passes none: one per process, made on first need. NULL when urlmon cannot
   make one. */
static EXU_SECURITY_MANAGER *DefaultSecurityManager(void)
{
    if (g_defaultSecurityManager == NULL) {
        EXU_PFN_CoInternetCreateSecurityManager create = ExUrlmonGenuineCoInternetCreateSecurityManager();
        EXU_SECURITY_MANAGER *made = NULL;
        if (create == NULL || EXU_FAILED(create(NULL, &made, 0)) || made == NULL) return NULL;
        /* Two threads may race to make one: the first stays, the other goes. */
        if (InterlockedCompareExchange((LONG volatile *)&g_defaultSecurityManager, (LONG)(ULONG_PTR)made, 0) != 0)
            made->lpVtbl->Release(made);
    }
    return g_defaultSecurityManager;
}

/* The policy a feature has for a URL, in *policy (XP's 0x7e1ebbb1): a feature
   that is off has URLPOLICY_ALLOW; one that is on but has no URL action, or
   no URL was given, URLPOLICY_DISALLOW; otherwise the security manager
   decides. The result is E_FAIL when the security manager fails (or none can
   be made), else XP's own 0 / 1 (1: the policy is not URLPOLICY_ALLOW) --
   which the caller does not distinguish; only *policy counts. Without a
   security manager the default one is used, and *securityManager says so. */
static HRESULT FeaturePolicyForUrl(DWORD feature, DWORD flags, const WCHAR *url,
                                   EXU_SECURITY_MANAGER **securityManager, DWORD *policy)
{
    HRESULT enabled;
    DWORD action;

    *policy = EXU_URLPOLICY_DISALLOW;
    enabled = ExUrlmonCoInternetIsFeatureEnabled(feature, flags);
    if (EXU_FAILED(enabled)) return enabled;
    if (enabled == EXU_S_FALSE) {
        *policy = EXU_URLPOLICY_ALLOW;
        return EXU_S_OK;
    }
    action = kFeatures[feature].urlAction;
    if (action == 0 || url == NULL) return EXU_S_FALSE;

    if (*securityManager == NULL) *securityManager = DefaultSecurityManager();
    if (*securityManager == NULL ||
        EXU_FAILED((*securityManager)->lpVtbl->ProcessUrlAction(*securityManager, url, action, (BYTE *)policy,
                                                                sizeof(*policy), NULL, 0, EXU_PUAF_NOUI, 0))) {
        *policy = EXU_URLPOLICY_DISALLOW;
        return EXU_E_FAIL;
    }
    return (*policy != EXU_URLPOLICY_ALLOW) ? EXU_S_FALSE : EXU_S_OK;
}

/*===========================================================================
  CoInternetIsFeatureEnabledForUrl -- is the feature on (S_OK) or off
  (S_FALSE) for this URL: off when it is off where the flags look, on when it
  has no URL action or no URL is given, and otherwise on unless the URL's zone
  allows the action (the given security manager, or a default one, decides,
  without UI). When the security manager fails, the feature's Internet
  Explorer default answers. E_FAIL for a feature outside 0..18.
===========================================================================*/
HRESULT WINAPI ExUrlmonCoInternetIsFeatureEnabledForUrl(DWORD feature, DWORD flags, const WCHAR *url,
                                                         EXU_SECURITY_MANAGER *securityManager)
{
    DWORD policy = EXU_URLPOLICY_DISALLOW;
    if (!IsKnownFeature(feature)) return EXU_E_FAIL;
    if (EXU_FAILED(FeaturePolicyForUrl(feature, flags, url, &securityManager, &policy)))
        return kFeatures[feature].internetExplorerDefault ? EXU_S_OK : EXU_S_FALSE;
    return (policy & EXU_URLPOLICY_MASK) != EXU_URLPOLICY_ALLOW ? EXU_S_OK : EXU_S_FALSE;
}

/*===========================================================================
  CoInternetIsFeatureZoneElevationEnabled -- a page wants to open one from a
  zone with fewer restrictions: S_OK when that is blocked, S_FALSE when it may.
  FEATURE_ZONE_ELEVATION's policy for the page to be opened decides, as in
  CoInternetIsFeatureEnabledForUrl; when it is "ask", the user does -- over the
  window of the security manager's site, which can forbid it with the window
  -1: then it is blocked. Without both addresses "ask" blocks, too.
===========================================================================*/
#define EXU_NO_USER_INTERFACE ((HWND)(LONG_PTR)-1)

static BOOL AskOverTheSitesWindow(EXU_SECURITY_MANAGER *securityManager, const WCHAR *fromUrl, const WCHAR *toUrl)
{
    EXU_SECURITY_SITE *site = NULL;
    HWND    owner = NULL;
    HRESULT result;
    BOOL    mayAsk = TRUE, isAllowed;

    securityManager->lpVtbl->GetSecuritySite(securityManager, &site);
    if (site != NULL) {
        result = site->lpVtbl->GetWindow(site, &owner);
        if (result == EXU_S_FALSE && owner == EXU_NO_USER_INTERFACE) mayAsk = FALSE;
        if (EXU_FAILED(result)) owner = NULL;
        site->lpVtbl->EnableModeless(site, FALSE);
    }
    isAllowed = mayAsk && ExUrlmonUserAllowsElevation(owner, fromUrl, toUrl);
    if (site != NULL) {
        site->lpVtbl->EnableModeless(site, TRUE);
        site->lpVtbl->Release(site);
    }
    return isAllowed;
}

HRESULT WINAPI ExUrlmonCoInternetIsFeatureZoneElevationEnabled(const WCHAR *fromUrl, const WCHAR *toUrl,
                                                                EXU_SECURITY_MANAGER *securityManager, DWORD flags)
{
    DWORD policy = EXU_URLPOLICY_DISALLOW;
    if (EXU_FAILED(FeaturePolicyForUrl(EXU_FEATURE_ZONE_ELEVATION, flags, toUrl, &securityManager, &policy)))
        return kFeatures[EXU_FEATURE_ZONE_ELEVATION].internetExplorerDefault ? EXU_S_OK : EXU_S_FALSE;
    policy &= EXU_URLPOLICY_MASK;
    if (policy == EXU_URLPOLICY_QUERY && fromUrl != NULL && toUrl != NULL && AskOverTheSitesWindow(securityManager, fromUrl, toUrl))
        policy = EXU_URLPOLICY_ALLOW;
    return policy != EXU_URLPOLICY_ALLOW ? EXU_S_OK : EXU_S_FALSE;
}

/*===========================================================================
  CoInternetFeatureSettingsChanged -- the registry settings changed: the next
  call reloads them (and with them the process settings and the calling
  thread's). XP also bumps a counter shared with the other processes' urlmon
  instances; Windows 2000's urlmon.dll has no such counter and nothing that
  would read it.
===========================================================================*/
HRESULT WINAPI ExUrlmonCoInternetFeatureSettingsChanged(void)
{
    g_settingsLoaded = 0;
    return EXU_S_OK;
}
