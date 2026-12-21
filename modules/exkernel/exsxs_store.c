/*===========================================================================
  exsxs_store.c -- assembly resolution for the Side-by-Side layer, as Windows
                   XP's sxs.dll performs it.

  A manifest names its dependencies by identity -- for example
      name="Microsoft.VC90.CRT" version="9.0.30729.1" processorArchitecture="x86"
      publicKeyToken="1fc8b3b9a1e18e3b"
  -- and XP turns that identity into the directory holding the assembly's files:

  1. Publisher policy. If the store holds a policy for the assembly's
     major.minor version (WinSxS\Policies\x86_policy.9.0.Microsoft.VC90.CRT_
     <token>_x-ww_<hash>\<version>.policy -- the newest .policy file wins), its
     <bindingRedirect oldVersion="a-b" newVersion="c"/> moves a requested version
     inside [a, b] to c. This is how one serviced runtime satisfies every
     program built against an older 9.0 build.
  2. Shared assemblies (they carry a publicKeyToken) live in the store:
     WinSxS\<arch>_<name>_<token>_<version>_<language>_<hash>\, with the
     assembly's manifest at WinSxS\Manifests\<same name>.manifest. Language
     "x-ww" is the neutral language. The <hash> suffix is a function of the
     identity that the store already encodes, so the directory is found by its
     identity prefix and confirmed by its manifest.
  3. Private assemblies (no publicKeyToken) live beside the application:
     <appdir>\<name>.dll (manifest in resource 1), <appdir>\<name>.manifest,
     <appdir>\<name>\<name>.dll, <appdir>\<name>\<name>.manifest.

  The store root is XP's "%SystemRoot%\WinSxS" (XP SP3 sxs.dll): the shared
  Windows directory of the running system (GetSystemWindowsDirectoryW, which
  Windows 2000 exports) -- correct whatever the Windows folder is called and
  whichever drive it is on, and machine-wide under Terminal Services, where
  GetWindowsDirectory would name a user's private Windows folder instead. Results -- found or not -- are cached per process,
  because the loader integration resolves the same few runtimes for every DLL
  that declares them.

  Every identity field is validated before it becomes part of a path (letters,
  digits, '.', '-' and '_' only), so a hostile manifest cannot steer the
  resolver outside the store with "..\" or wildcards.
===========================================================================*/
#include "exsxs_private.h"

__declspec(dllimport) LONG   WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HANDLE WINAPI FindFirstFileW(LPCWSTR pattern, PVOID findData);
__declspec(dllimport) BOOL   WINAPI FindNextFileW(HANDLE find, PVOID findData);
__declspec(dllimport) BOOL   WINAPI FindClose(HANDLE find);

/* WIN32_FIND_DATAW (winbase.h). */
typedef struct EXSXS_FIND_DATA {
    DWORD dwFileAttributes;
    DWORD ftCreationTime[2];
    DWORD ftLastAccessTime[2];
    DWORD ftLastWriteTime[2];
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    WCHAR cFileName[260];
    WCHAR cAlternateFileName[14];
} EXSXS_FIND_DATA;

static const WCHAR kBackslash[]       = { '\\', 0 };
static const WCHAR kUnderscore[]      = { '_', 0 };
static const WCHAR kWildcard[]        = { '*', 0 };
static const WCHAR kWinSxS[]          = { '\\','W','i','n','S','x','S', 0 };
static const WCHAR kPoliciesFolder[]  = { '\\','P','o','l','i','c','i','e','s', 0 };
static const WCHAR kManifestsFolder[] = { '\\','M','a','n','i','f','e','s','t','s','\\', 0 };
static const WCHAR kManifestSuffix[]  = { '.','m','a','n','i','f','e','s','t', 0 };
static const WCHAR kPolicySuffix[]    = { '.','p','o','l','i','c','y', 0 };
static const WCHAR kDllSuffix[]       = { '.','d','l','l', 0 };

/*---------------------------------------------------------------------------
  Identity helpers.
---------------------------------------------------------------------------*/

/* An identity field that may safely become part of a path. */
static BOOL ExSxsIsSafeToken(const WCHAR *text)
{
    if (text == NULL || *text == 0) return FALSE;
    for (; *text != 0; text++) {
        WCHAR c = *text;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == '_'))
            return FALSE;
    }
    return TRUE;
}

BOOL ExSxsIsPlatformAssembly(const EXSXS_IDENTITY *identity)
{
    static const WCHAR kPlatformPrefix[] =
        { 'M','i','c','r','o','s','o','f','t','.','W','i','n','d','o','w','s','.', 0 };
    return identity != NULL && identity->name != NULL &&
           ExSxsWcsNICmp(identity->name, kPlatformPrefix, ExSxsWcsLen(kPlatformPrefix)) == 0;
}

/* The store's architecture token: "x86" for x86 or "*" (Windows 2000 is x86). */
static BOOL ExSxsArchitectureToken(const EXSXS_IDENTITY *identity, WCHAR *token, SIZE_T capacity)
{
    static const WCHAR kX86[]  = { 'x','8','6', 0 };
    static const WCHAR kAny[]  = { '*', 0 };
    const WCHAR *architecture = identity->processorArchitecture;
    if (architecture == NULL || ExSxsWcsICmp(architecture, kAny) == 0 ||
        ExSxsWcsICmp(architecture, kX86) == 0)
        return ExSxsWcsCopy(token, capacity, kX86);
    return FALSE;                     /* amd64/ia64/msil assemblies never load here */
}

/* The store's language token: "x-ww" for neutral ("*", "neutral", absent). */
static BOOL ExSxsLanguageToken(const EXSXS_IDENTITY *identity, WCHAR *token, SIZE_T capacity)
{
    static const WCHAR kNeutralToken[] = { 'x','-','w','w', 0 };
    static const WCHAR kAny[]          = { '*', 0 };
    static const WCHAR kNeutral[]      = { 'n','e','u','t','r','a','l', 0 };
    const WCHAR *language = identity->language;
    SIZE_T i;
    if (language == NULL || *language == 0 || ExSxsWcsICmp(language, kAny) == 0 ||
        ExSxsWcsICmp(language, kNeutral) == 0)
        return ExSxsWcsCopy(token, capacity, kNeutralToken);
    if (!ExSxsIsSafeToken(language) || !ExSxsWcsCopy(token, capacity, language)) return FALSE;
    for (i = 0; token[i] != 0; i++)                         /* store names are lower case */
        if (token[i] >= 'A' && token[i] <= 'Z') token[i] = (WCHAR)(token[i] + ('a' - 'A'));
    return TRUE;
}

/* <shared Windows directory>\WinSxS */
static BOOL ExSxsStoreRoot(WCHAR *root, SIZE_T capacity)
{
    UINT length = GetSystemWindowsDirectoryW(root, (UINT)capacity);
    if (length == 0 || length >= capacity) return FALSE;
    if (root[length - 1] == '\\') root[length - 1] = 0;     /* a root drive "C:\" */
    return ExSxsWcsAppend(root, capacity, kWinSxS);
}

/*---------------------------------------------------------------------------
  Publisher policy.
---------------------------------------------------------------------------*/

/* The version a request for `requested` is bound to by the store's publisher
   policy for this assembly, or `requested` itself when no policy applies. */
/* Working storage of one policy lookup (heap: the layer keeps its stack small,
   because it runs inside LoadLibrary on whatever thread calls it). */
typedef struct EXSXS_POLICY_SCRATCH {
    WCHAR           pattern[EXSXS_PATH_CHARS];
    WCHAR           policyDirectory[EXSXS_PATH_CHARS];
    WCHAR           bestPolicy[EXSXS_PATH_CHARS];
    EXSXS_FIND_DATA directoryFound;
    EXSXS_FIND_DATA policyFound;
} EXSXS_POLICY_SCRATCH;

static void ExSxsApplyPublisherPolicy(const WCHAR *storeRoot, const WCHAR *architecture,
                                      const EXSXS_IDENTITY *identity, const WCHAR *language,
                                      const EXSXS_VERSION *requested, EXSXS_VERSION *effective)
{
    EXSXS_POLICY_SCRATCH *scratch;
    WCHAR *pattern, *policyDirectory, *bestPolicy;
    WCHAR majorMinor[32];
    EXSXS_VERSION majorMinorVersion, bestVersion = { 0, 0, 0, 0 };
    EXSXS_FIND_DATA *found;
    HANDLE directoryFind;
    BOOL haveBest = FALSE;

    *effective = *requested;
    scratch = (EXSXS_POLICY_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_POLICY_SCRATCH));
    if (scratch == NULL) return;
    pattern         = scratch->pattern;
    policyDirectory = scratch->policyDirectory;
    bestPolicy      = scratch->bestPolicy;
    found           = &scratch->directoryFound;

    /* <root>\Policies\<arch>_policy.<major>.<minor>.<name>_<token>_<language>_* */
    majorMinorVersion = *requested;
    ExSxsFormatVersion(&majorMinorVersion, majorMinor, 32);
    {   /* keep only "major.minor" */
        SIZE_T i, dots = 0;
        for (i = 0; majorMinor[i] != 0; i++)
            if (majorMinor[i] == '.' && ++dots == 2) { majorMinor[i] = 0; break; }
    }
    pattern[0] = 0;
    if (!ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, storeRoot) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kPoliciesFolder) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kBackslash) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, architecture) ||
        !ExSxsWcsAppendAscii(pattern, EXSXS_PATH_CHARS, "_policy.") ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, majorMinor) ||
        !ExSxsWcsAppendAscii(pattern, EXSXS_PATH_CHARS, ".") ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, identity->name) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kUnderscore) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, identity->publicKeyToken) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kUnderscore) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, language) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kUnderscore) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kWildcard)) {
        ExSxsFree(scratch);
        return;
    }

    directoryFind = FindFirstFileW(pattern, found);
    if (directoryFind == EXSXS_INVALID_HANDLE_VALUE) { ExSxsFree(scratch); return; }
    do {
        HANDLE policyFind;
        if ((found->dwFileAttributes & EXSXS_FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        policyDirectory[0] = 0;
        if (!ExSxsWcsAppend(policyDirectory, EXSXS_PATH_CHARS, storeRoot) ||
            !ExSxsWcsAppend(policyDirectory, EXSXS_PATH_CHARS, kPoliciesFolder) ||
            !ExSxsWcsAppend(policyDirectory, EXSXS_PATH_CHARS, kBackslash) ||
            !ExSxsWcsAppend(policyDirectory, EXSXS_PATH_CHARS, found->cFileName))
            continue;
        if (!ExSxsWcsCopy(pattern, EXSXS_PATH_CHARS, policyDirectory) ||
            !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kBackslash) ||
            !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kWildcard) ||
            !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kPolicySuffix))
            continue;
        /* the newest "<version>.policy" file in this policy directory */
        {
            EXSXS_FIND_DATA *policyFound = &scratch->policyFound;
            policyFind = FindFirstFileW(pattern, policyFound);
            if (policyFind != EXSXS_INVALID_HANDLE_VALUE) {
                do {
                    WCHAR versionText[64];
                    SIZE_T nameLength = ExSxsWcsLen(policyFound->cFileName);
                    SIZE_T suffixLength = ExSxsWcsLen(kPolicySuffix);
                    EXSXS_VERSION policyVersion;
                    if (nameLength <= suffixLength || nameLength - suffixLength >= 64) continue;
                    ExSxsWcsCopy(versionText, 64, policyFound->cFileName);
                    versionText[nameLength - suffixLength] = 0;
                    if (!ExSxsParseVersion(versionText, &policyVersion)) continue;
                    if (!haveBest || ExSxsCompareVersions(&policyVersion, &bestVersion) > 0) {
                        if (ExSxsWcsCopy(bestPolicy, EXSXS_PATH_CHARS, policyDirectory) &&
                            ExSxsWcsAppend(bestPolicy, EXSXS_PATH_CHARS, kBackslash) &&
                            ExSxsWcsAppend(bestPolicy, EXSXS_PATH_CHARS, policyFound->cFileName)) {
                            bestVersion = policyVersion;
                            haveBest = TRUE;
                        }
                    }
                } while (FindNextFileW(policyFind, policyFound));
                FindClose(policyFind);
            }
        }
    } while (FindNextFileW(directoryFind, found));
    FindClose(directoryFind);

    if (haveBest) {
        EXSXS_MANIFEST *policy = ExSxsParseManifestFile(bestPolicy);
        if (policy != NULL) {
            const EXSXS_BINDING_REDIRECT *redirect;
            for (redirect = policy->redirects; redirect != NULL; redirect = redirect->next) {
                if (ExSxsWcsICmp(redirect->assemblyName, identity->name) == 0 &&
                    ExSxsCompareVersions(requested, &redirect->oldLowest) >= 0 &&
                    ExSxsCompareVersions(requested, &redirect->oldHighest) <= 0) {
                    *effective = redirect->newVersion;
                    break;
                }
            }
            ExSxsFreeManifest(policy);
        }
    }
    ExSxsFree(scratch);
}

/*---------------------------------------------------------------------------
  The shared store.
---------------------------------------------------------------------------*/

/* Find WinSxS\<arch>_<name>_<token>_<version>_<language>_* confirmed by its
   WinSxS\Manifests\<directory>.manifest. On success `directory` receives the
   assembly directory and the parsed manifest is returned.

   An assembly that carries no files has no directory in the store at all --
   only its WinSxS\Manifests entry. Windows XP's system default assembly,
   Microsoft.Windows.SystemCompatible, is such a manifest-only assembly (it
   merely names the assemblies every process may use: GDI+ and, optionally, the
   RTC networking components); XP's sxs.dll resolves it from the manifest alone.
   For one of these, `directory` receives the name the assembly's directory
   would have (nothing is ever redirected into it, since there are no files). */
typedef struct EXSXS_STORE_SCRATCH {
    WCHAR           pattern[EXSXS_PATH_CHARS];
    WCHAR           manifestPath[EXSXS_PATH_CHARS];
    EXSXS_FIND_DATA found;
} EXSXS_STORE_SCRATCH;

/* Build "<arch>_<name>_<token>_<version>_<language>_*" onto `buffer`. */
static BOOL ExSxsAppendStoreNamePattern(WCHAR *buffer, const WCHAR *architecture,
                                        const EXSXS_IDENTITY *identity, const WCHAR *version,
                                        const WCHAR *language)
{
    return ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, architecture) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, kUnderscore) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, identity->name) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, kUnderscore) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, identity->publicKeyToken) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, kUnderscore) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, version) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, kUnderscore) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, language) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, kUnderscore) &&
           ExSxsWcsAppend(buffer, EXSXS_PATH_CHARS, kWildcard);
}

/* The manifest-only form: WinSxS\Manifests\<arch>_..._<language>_*.manifest
   whose manifest names the assembly and lists no files. */
static EXSXS_MANIFEST *ExSxsFindManifestOnlyInStore(EXSXS_STORE_SCRATCH *scratch, const WCHAR *storeRoot,
                                                    const WCHAR *architecture,
                                                    const EXSXS_IDENTITY *identity, const WCHAR *version,
                                                    const WCHAR *language, WCHAR *directory,
                                                    SIZE_T capacity)
{
    WCHAR *pattern = scratch->pattern, *manifestPath = scratch->manifestPath;
    EXSXS_FIND_DATA *found = &scratch->found;
    EXSXS_MANIFEST *manifest = NULL;
    HANDLE find;

    pattern[0] = 0;
    if (!ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, storeRoot) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kManifestsFolder) ||
        !ExSxsAppendStoreNamePattern(pattern, architecture, identity, version, language) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kManifestSuffix))
        return NULL;

    find = FindFirstFileW(pattern, found);
    if (find == EXSXS_INVALID_HANDLE_VALUE) return NULL;
    do {
        SIZE_T nameLength = ExSxsWcsLen(found->cFileName), suffixLength = ExSxsWcsLen(kManifestSuffix);
        if (found->dwFileAttributes & EXSXS_FILE_ATTRIBUTE_DIRECTORY) continue;
        if (nameLength <= suffixLength) continue;
        manifestPath[0] = 0;
        if (!ExSxsWcsAppend(manifestPath, EXSXS_PATH_CHARS, storeRoot) ||
            !ExSxsWcsAppend(manifestPath, EXSXS_PATH_CHARS, kManifestsFolder) ||
            !ExSxsWcsAppend(manifestPath, EXSXS_PATH_CHARS, found->cFileName))
            continue;
        manifest = ExSxsParseManifestFile(manifestPath);
        /* The manifest must name this assembly and carry nothing that would need
           files (a <file> element is what every DLL, COM or window-class entry
           comes from); an assembly with files is installed only together with
           its directory. */
        if (manifest != NULL && manifest->identity.name != NULL &&
            ExSxsWcsICmp(manifest->identity.name, identity->name) == 0 && manifest->entries == NULL) {
            directory[0] = 0;
            if (ExSxsWcsAppend(directory, capacity, storeRoot) &&
                ExSxsWcsAppend(directory, capacity, kBackslash) &&
                nameLength - suffixLength + ExSxsWcsLen(directory) < capacity) {
                SIZE_T used = ExSxsWcsLen(directory), i;
                for (i = 0; i < nameLength - suffixLength; i++) directory[used + i] = found->cFileName[i];
                directory[used + nameLength - suffixLength] = 0;
                break;                                              /* found */
            }
        }
        ExSxsFreeManifest(manifest);
        manifest = NULL;
    } while (FindNextFileW(find, found));
    FindClose(find);
    return manifest;
}

static EXSXS_MANIFEST *ExSxsFindInStore(const WCHAR *storeRoot, const WCHAR *architecture,
                                        const EXSXS_IDENTITY *identity, const WCHAR *version,
                                        const WCHAR *language, WCHAR *directory, SIZE_T capacity)
{
    EXSXS_STORE_SCRATCH *scratch = (EXSXS_STORE_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_STORE_SCRATCH));
    WCHAR *pattern, *manifestPath;
    EXSXS_FIND_DATA *found;
    EXSXS_MANIFEST *manifest = NULL;
    HANDLE find;

    if (scratch == NULL) return NULL;
    pattern = scratch->pattern;
    manifestPath = scratch->manifestPath;
    found = &scratch->found;

    pattern[0] = 0;
    if (!ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, storeRoot) ||
        !ExSxsWcsAppend(pattern, EXSXS_PATH_CHARS, kBackslash) ||
        !ExSxsAppendStoreNamePattern(pattern, architecture, identity, version, language)) {
        ExSxsFree(scratch);
        return NULL;
    }

    find = FindFirstFileW(pattern, found);
    if (find != EXSXS_INVALID_HANDLE_VALUE) {
        do {
            if ((found->dwFileAttributes & EXSXS_FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
            manifestPath[0] = 0;
            if (!ExSxsWcsAppend(manifestPath, EXSXS_PATH_CHARS, storeRoot) ||
                !ExSxsWcsAppend(manifestPath, EXSXS_PATH_CHARS, kManifestsFolder) ||
                !ExSxsWcsAppend(manifestPath, EXSXS_PATH_CHARS, found->cFileName) ||
                !ExSxsWcsAppend(manifestPath, EXSXS_PATH_CHARS, kManifestSuffix))
                continue;
            manifest = ExSxsParseManifestFile(manifestPath);
            if (manifest != NULL && manifest->identity.name != NULL &&
                ExSxsWcsICmp(manifest->identity.name, identity->name) == 0) {
                directory[0] = 0;
                if (ExSxsWcsAppend(directory, capacity, storeRoot) &&
                    ExSxsWcsAppend(directory, capacity, kBackslash) &&
                    ExSxsWcsAppend(directory, capacity, found->cFileName))
                    break;                                      /* found */
            }
            ExSxsFreeManifest(manifest);
            manifest = NULL;
        } while (FindNextFileW(find, found));
        FindClose(find);
    }
    if (manifest == NULL)
        manifest = ExSxsFindManifestOnlyInStore(scratch, storeRoot, architecture, identity, version,
                                                language, directory, capacity);
    ExSxsFree(scratch);
    return manifest;
}

/*---------------------------------------------------------------------------
  Private assemblies.
---------------------------------------------------------------------------*/
static EXSXS_MANIFEST *ExSxsTryPrivateCandidate(const WCHAR *candidate, BOOL isImage,
                                                const EXSXS_IDENTITY *identity)
{
    EXSXS_MANIFEST *manifest = NULL;
    if (GetFileAttributesW(candidate) == EXSXS_INVALID_FILE_ATTRIBUTES) return NULL;
    if (isImage) {
        EXSXS_IMAGE_FILE image;
        const BYTE *bytes;
        ULONG size;
        if (ExSxsOpenImageFile(candidate, &image)) {
            if (ExSxsImageFindManifest(&image, 1, &bytes, &size))
                manifest = ExSxsParseManifestBytes(bytes, size);
            ExSxsCloseImageFile(&image);
        }
    } else {
        manifest = ExSxsParseManifestFile(candidate);
    }
    if (manifest != NULL &&
        (manifest->identity.name == NULL || ExSxsWcsICmp(manifest->identity.name, identity->name) != 0)) {
        ExSxsFreeManifest(manifest);                            /* a different assembly */
        manifest = NULL;
    }
    return manifest;
}

typedef struct EXSXS_PRIVATE_SCRATCH {
    WCHAR base[EXSXS_PATH_CHARS];
    WCHAR candidate[EXSXS_PATH_CHARS];
} EXSXS_PRIVATE_SCRATCH;

static EXSXS_MANIFEST *ExSxsFindPrivateIn(EXSXS_PRIVATE_SCRATCH *scratch, const WCHAR *probeDirectory,
                                          const EXSXS_IDENTITY *identity, WCHAR *directory, SIZE_T capacity)
{
    WCHAR *base = scratch->base, *candidate = scratch->candidate;
    ULONG attempt;
    for (attempt = 0; attempt < 4; attempt++) {
        BOOL inSubdirectory = (attempt >= 2), isImage = ((attempt & 1) == 0);
        EXSXS_MANIFEST *manifest;
        /* <probe>[\<name>] */
        if (!ExSxsWcsCopy(base, EXSXS_PATH_CHARS, probeDirectory)) return NULL;
        if (inSubdirectory &&
            (!ExSxsWcsAppend(base, EXSXS_PATH_CHARS, kBackslash) ||
             !ExSxsWcsAppend(base, EXSXS_PATH_CHARS, identity->name)))
            return NULL;
        /* ...\<name>.dll or ...\<name>.manifest */
        if (!ExSxsWcsCopy(candidate, EXSXS_PATH_CHARS, base) ||
            !ExSxsWcsAppend(candidate, EXSXS_PATH_CHARS, kBackslash) ||
            !ExSxsWcsAppend(candidate, EXSXS_PATH_CHARS, identity->name) ||
            !ExSxsWcsAppend(candidate, EXSXS_PATH_CHARS, isImage ? kDllSuffix : kManifestSuffix))
            return NULL;
        manifest = ExSxsTryPrivateCandidate(candidate, isImage, identity);
        if (manifest != NULL) {
            if (ExSxsWcsCopy(directory, capacity, base)) return manifest;
            ExSxsFreeManifest(manifest);
            return NULL;
        }
    }
    return NULL;
}

static EXSXS_MANIFEST *ExSxsFindPrivate(const WCHAR *probeDirectory, const EXSXS_IDENTITY *identity,
                                        WCHAR *directory, SIZE_T capacity)
{
    EXSXS_PRIVATE_SCRATCH *scratch;
    EXSXS_MANIFEST *manifest;
    if (probeDirectory == NULL) return NULL;
    scratch = (EXSXS_PRIVATE_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_PRIVATE_SCRATCH));
    if (scratch == NULL) return NULL;
    manifest = ExSxsFindPrivateIn(scratch, probeDirectory, identity, directory, capacity);
    ExSxsFree(scratch);
    return manifest;
}

/*---------------------------------------------------------------------------
  The per-process resolution cache. Lookups and insertions hold a short spin
  lock; the (slow) file-system work of a resolution runs outside it, and a
  resolution that loses an insertion race simply adopts the winner's entry.
---------------------------------------------------------------------------*/
static EXSXS_RESOLVED_ASSEMBLY *g_resolvedAssemblies;
static LONG volatile            g_resolvedAssembliesLock;

static void ExSxsCacheLock(void)
{
    ExSpinLockAcquire(&g_resolvedAssembliesLock);       /* excore.h: never starves the holder */
}
static void ExSxsCacheUnlock(void)
{
    InterlockedExchange(&g_resolvedAssembliesLock, 0);
}

static EXSXS_RESOLVED_ASSEMBLY *ExSxsCacheFind(const WCHAR *key)
{
    EXSXS_RESOLVED_ASSEMBLY *entry;
    for (entry = g_resolvedAssemblies; entry != NULL; entry = entry->next)
        if (ExSxsWcsICmp(entry->cacheKey, key) == 0) return entry;
    return NULL;
}

/*---------------------------------------------------------------------------
  The resolver.
---------------------------------------------------------------------------*/
typedef struct EXSXS_RESOLVE_SCRATCH {
    WCHAR key[EXSXS_PATH_CHARS];
    WCHAR directory[EXSXS_PATH_CHARS];
    WCHAR storeRoot[EXSXS_PATH_CHARS];
} EXSXS_RESOLVE_SCRATCH;

static const EXSXS_RESOLVED_ASSEMBLY *ExSxsResolveWith(EXSXS_RESOLVE_SCRATCH *scratch,
                                                       const EXSXS_IDENTITY *identity,
                                                       const WCHAR *privateProbeDirectory)
{
    static const WCHAR kSeparator[] = { '|', 0 };
    static const WCHAR kWin32[]     = { 'w','i','n','3','2', 0 };
    WCHAR architecture[16], language[32];
    WCHAR *key = scratch->key, *directory = scratch->directory;
    EXSXS_RESOLVED_ASSEMBLY *entry, *existing;
    EXSXS_MANIFEST *manifest = NULL;
    EXSXS_VERSION requested;
    BOOL shared;

    if (identity == NULL || !ExSxsIsSafeToken(identity->name)) return NULL;
    if (identity->type != NULL && ExSxsWcsICmp(identity->type, kWin32) != 0) return NULL;
    if (!ExSxsArchitectureToken(identity, architecture, 16) ||
        !ExSxsLanguageToken(identity, language, 32))
        return NULL;
    shared = (identity->publicKeyToken != NULL);
    if (shared && (!ExSxsIsSafeToken(identity->publicKeyToken) ||
                   !ExSxsParseVersion(identity->version, &requested)))
        return NULL;

    /* cache key: the requested identity (+ the probe directory for private ones) */
    key[0] = 0;
    ExSxsWcsAppend(key, EXSXS_PATH_CHARS, architecture);              ExSxsWcsAppend(key, EXSXS_PATH_CHARS, kSeparator);
    ExSxsWcsAppend(key, EXSXS_PATH_CHARS, identity->name);            ExSxsWcsAppend(key, EXSXS_PATH_CHARS, kSeparator);
    if (shared) {
        ExSxsWcsAppend(key, EXSXS_PATH_CHARS, identity->publicKeyToken); ExSxsWcsAppend(key, EXSXS_PATH_CHARS, kSeparator);
        ExSxsWcsAppend(key, EXSXS_PATH_CHARS, identity->version);        ExSxsWcsAppend(key, EXSXS_PATH_CHARS, kSeparator);
    }
    ExSxsWcsAppend(key, EXSXS_PATH_CHARS, language);
    if (!shared) {
        if (privateProbeDirectory == NULL) return NULL;
        ExSxsWcsAppend(key, EXSXS_PATH_CHARS, kSeparator);
        if (!ExSxsWcsAppend(key, EXSXS_PATH_CHARS, privateProbeDirectory)) return NULL;
    }

    ExSxsCacheLock();
    existing = ExSxsCacheFind(key);
    ExSxsCacheUnlock();
    if (existing != NULL) return existing->directory != NULL ? existing : NULL;

    /* resolve (outside the lock) */
    directory[0] = 0;
    if (shared) {
        WCHAR *storeRoot = scratch->storeRoot, versionText[32];
        EXSXS_VERSION effective;
        if (ExSxsStoreRoot(storeRoot, EXSXS_PATH_CHARS)) {
            ExSxsApplyPublisherPolicy(storeRoot, architecture, identity, language, &requested, &effective);
            ExSxsFormatVersion(&effective, versionText, 32);
            manifest = ExSxsFindInStore(storeRoot, architecture, identity, versionText, language,
                                        directory, EXSXS_PATH_CHARS);
        }
    } else {
        manifest = ExSxsFindPrivate(privateProbeDirectory, identity, directory, EXSXS_PATH_CHARS);
    }

    entry = (EXSXS_RESOLVED_ASSEMBLY *)ExSxsAlloc(sizeof(EXSXS_RESOLVED_ASSEMBLY));
    if (entry == NULL) { ExSxsFreeManifest(manifest); return NULL; }
    entry->cacheKey  = ExSxsWcsDup(key);
    entry->manifest  = manifest;
    entry->directory = (manifest != NULL) ? ExSxsWcsDup(directory) : NULL;
    if (entry->cacheKey == NULL || (manifest != NULL && entry->directory == NULL)) {
        ExSxsFree(entry->cacheKey); ExSxsFree(entry->directory);
        ExSxsFreeManifest(manifest); ExSxsFree(entry);
        return NULL;
    }

    ExSxsCacheLock();
    existing = ExSxsCacheFind(key);
    if (existing == NULL) {
        entry->next = g_resolvedAssemblies;
        g_resolvedAssemblies = entry;
    }
    ExSxsCacheUnlock();
    if (existing != NULL) {                                     /* lost the race */
        ExSxsFree(entry->cacheKey); ExSxsFree(entry->directory);
        ExSxsFreeManifest(entry->manifest); ExSxsFree(entry);
        entry = existing;
    }
    return entry->directory != NULL ? entry : NULL;
}

const EXSXS_RESOLVED_ASSEMBLY *ExSxsResolveAssembly(const EXSXS_IDENTITY *identity,
                                                    const WCHAR *privateProbeDirectory)
{
    EXSXS_RESOLVE_SCRATCH *scratch = (EXSXS_RESOLVE_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_RESOLVE_SCRATCH));
    const EXSXS_RESOLVED_ASSEMBLY *assembly;
    if (scratch == NULL) return NULL;
    assembly = ExSxsResolveWith(scratch, identity, privateProbeDirectory);
    ExSxsFree(scratch);
    return assembly;
}

