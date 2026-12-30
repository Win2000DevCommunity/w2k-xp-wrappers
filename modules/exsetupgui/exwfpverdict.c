/*===========================================================================
  exwfpverdict.c -- does Windows File Protection accept this file?
                    (exwfpverdict.h says what for.)

  Windows 2000's Windows File Protection, sfc.dll's SfcValidateFileSignature:
    1. the file's hash (CryptCATAdminCalcHashFromFileHandle);
    2. each installed catalog that lists this hash
       (CryptCATAdminEnumCatalogFromHash), until WinVerifyTrust accepts one,
       with the policy for drivers and the file's name in lower case as the
       member's tag;
    3. otherwise the file's own signature -- also of a file that has no such
       hash, a catalog itself for instance.
  Nothing is shown and no revocation list is asked for.

  wintrust.dll is part of every Windows 2000. Its functions are looked up when
  the first question comes, so that a program with this file in it also starts
  where the library is damaged; the verdict is then the loader's error.

  Freestanding C (no C runtime), like the rest of the installer.
===========================================================================*/
#include "exwfpverdict.h"

typedef struct _GUID { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID;

__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR path, DWORD access, DWORD share, void *security,
                                                DWORD disposition, DWORD attributes, HANDLE pattern);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) HANDLE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) void  *WINAPI GetProcAddress(HANDLE library, const char *name);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);

#ifndef GENERIC_READ
#define GENERIC_READ          0x80000000u
#define FILE_SHARE_READ       0x00000001u
#define FILE_SHARE_WRITE      0x00000002u
#define FILE_SHARE_DELETE     0x00000004u
#define OPEN_EXISTING         3u
#define FILE_ATTRIBUTE_NORMAL 0x00000080u
#endif

#define VERDICT_HASH_BYTES        64u             /* a SHA-1 needs 20 of them */

/* WINTRUST_CATALOG_INFO, WINTRUST_FILE_INFO, WINTRUST_DATA and CATALOG_INFO as Windows 2000 has them. */
typedef struct _VERDICT_CATALOG {
    DWORD       StructureBytes;
    DWORD       CatalogVersion;
    LPCWSTR     CatalogPath;
    LPCWSTR     MemberTag;
    LPCWSTR     MemberPath;
    HANDLE      MemberFile;
    BYTE       *MemberHash;
    DWORD       MemberHashBytes;
    const void *CatalogContext;
} VERDICT_CATALOG;

typedef struct _VERDICT_FILE {
    DWORD       StructureBytes;
    LPCWSTR     Path;
    HANDLE      File;
    const GUID *KnownSubject;
} VERDICT_FILE;

typedef struct _VERDICT_QUESTION {
    DWORD       StructureBytes;
    void       *PolicyData;
    void       *SubjectData;
    DWORD       UserInterface;
    DWORD       RevocationChecks;
    DWORD       Choice;
    void       *Subject;                           /* a VERDICT_CATALOG or a VERDICT_FILE */
    DWORD       StateAction;
    HANDLE      StateData;
    WCHAR      *UrlReference;
    DWORD       ProviderFlags;
} VERDICT_QUESTION;

typedef struct _VERDICT_CATALOG_NAME {
    DWORD       StructureBytes;
    WCHAR       Path[MAX_PATH];
} VERDICT_CATALOG_NAME;

#define QUESTION_NO_USER_INTERFACE   2u            /* WTD_UI_NONE */
#define QUESTION_ABOUT_A_FILE        1u            /* WTD_CHOICE_FILE */
#define QUESTION_ABOUT_A_CATALOG     2u            /* WTD_CHOICE_CATALOG */
#define QUESTION_KEEP_THE_CATALOG    3u            /* WTD_STATEACTION_AUTO_CACHE */
#define QUESTION_FORGET_THE_CATALOG  4u            /* WTD_STATEACTION_AUTO_CACHE_FLUSH */
#define QUESTION_NO_REVOCATION_CHECK 0x10u         /* WTD_REVOCATION_CHECK_NONE */

/* DRIVER_ACTION_VERIFY: the policy, and the part of the catalog store Windows' own catalogs are in. */
static GUID kDriverPolicy = { 0xF750E6C3, 0x38EE, 0x11D1, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

typedef BOOL   (WINAPI *PFN_ACQUIRE_CONTEXT)(HANDLE *context, const GUID *subsystem, DWORD flags);
typedef BOOL   (WINAPI *PFN_RELEASE_CONTEXT)(HANDLE context, DWORD flags);
typedef BOOL   (WINAPI *PFN_FILE_HASH)(HANDLE file, DWORD *hashBytes, BYTE *hash, DWORD flags);
typedef HANDLE (WINAPI *PFN_NEXT_CATALOG)(HANDLE context, BYTE *hash, DWORD hashBytes, DWORD flags, HANDLE *previous);
typedef BOOL   (WINAPI *PFN_CATALOG_NAME)(HANDLE catalog, VERDICT_CATALOG_NAME *name, DWORD flags);
typedef BOOL   (WINAPI *PFN_RELEASE_CATALOG)(HANDLE context, HANDLE catalog, DWORD flags);
typedef LONG   (WINAPI *PFN_VERIFY_TRUST)(HANDLE window, GUID *policy, void *question);

static struct {
    BOOL                IsLoaded;
    PFN_ACQUIRE_CONTEXT AcquireContext;
    PFN_RELEASE_CONTEXT ReleaseContext;
    PFN_FILE_HASH       FileHash;
    PFN_NEXT_CATALOG    NextCatalog;
    PFN_CATALOG_NAME    CatalogName;
    PFN_RELEASE_CATALOG ReleaseCatalog;
    PFN_VERIFY_TRUST    VerifyTrust;
} g_trust;

static BOOL LoadTrustLibrary(void)
{
    HANDLE library;
    if (g_trust.IsLoaded) return TRUE;
    library = LoadLibraryW(L"wintrust.dll");
    if (library == 0) return FALSE;
    g_trust.AcquireContext = (PFN_ACQUIRE_CONTEXT)GetProcAddress(library, "CryptCATAdminAcquireContext");
    g_trust.ReleaseContext = (PFN_RELEASE_CONTEXT)GetProcAddress(library, "CryptCATAdminReleaseContext");
    g_trust.FileHash       = (PFN_FILE_HASH)GetProcAddress(library, "CryptCATAdminCalcHashFromFileHandle");
    g_trust.NextCatalog    = (PFN_NEXT_CATALOG)GetProcAddress(library, "CryptCATAdminEnumCatalogFromHash");
    g_trust.CatalogName    = (PFN_CATALOG_NAME)GetProcAddress(library, "CryptCATCatalogInfoFromContext");
    g_trust.ReleaseCatalog = (PFN_RELEASE_CATALOG)GetProcAddress(library, "CryptCATAdminReleaseCatalogContext");
    g_trust.VerifyTrust    = (PFN_VERIFY_TRUST)GetProcAddress(library, "WinVerifyTrust");
    g_trust.IsLoaded = g_trust.AcquireContext && g_trust.ReleaseContext && g_trust.FileHash && g_trust.NextCatalog &&
                       g_trust.CatalogName && g_trust.ReleaseCatalog && g_trust.VerifyTrust;
    return g_trust.IsLoaded;                       /* the library stays loaded */
}

/* GetLastError as a verdict: an HRESULT as it is, a Win32 error as one. */
static LONG LastErrorVerdict(void)
{
    DWORD error = GetLastError();
    return (LONG)(error & 0x80000000u ? error : 0x80070000u | (error & 0xFFFFu));
}

static void ClearBytes(void *structure, DWORD count)
{
    BYTE *bytes = (BYTE *)structure;
    while (count--) *bytes++ = 0;
}

/* The question every step has in common. */
static void BeginQuestion(VERDICT_QUESTION *question, DWORD choice, void *subject)
{
    ClearBytes(question, sizeof(*question));
    question->StructureBytes = sizeof(*question);
    question->UserInterface = QUESTION_NO_USER_INTERFACE;
    question->Choice = choice;
    question->Subject = subject;
    question->StateAction = QUESTION_KEEP_THE_CATALOG;
    question->ProviderFlags = QUESTION_NO_REVOCATION_CHECK;
}

/* Ask the installed catalogs that list this hash, one after the other, until one is accepted. FALSE when no
   catalog lists it; otherwise *verdict is 0, or the reason the last of them is refused. */
static BOOL AskTheCatalogs(BYTE *hash, DWORD hashBytes, const WCHAR *memberTag, LONG *verdict)
{
    VERDICT_CATALOG_NAME name;
    VERDICT_CATALOG catalog;
    VERDICT_QUESTION question;
    HANDLE context = 0, entry, previous = 0;
    BOOL isListed = FALSE;

    if (!g_trust.AcquireContext(&context, &kDriverPolicy, 0)) return FALSE;
    while ((entry = g_trust.NextCatalog(context, hash, hashBytes, 0, &previous)) != 0) {
        previous = entry;                          /* the next call lets go of it */
        ClearBytes(&name, sizeof(name));
        name.StructureBytes = sizeof(name);
        if (!g_trust.CatalogName(entry, &name, 0)) continue;
        ClearBytes(&catalog, sizeof(catalog));
        catalog.StructureBytes = sizeof(catalog);
        catalog.CatalogPath = name.Path;
        catalog.MemberTag = memberTag;
        catalog.MemberHash = hash;
        catalog.MemberHashBytes = hashBytes;
        BeginQuestion(&question, QUESTION_ABOUT_A_CATALOG, &catalog);
        *verdict = g_trust.VerifyTrust(0, &kDriverPolicy, &question);
        isListed = TRUE;
        if (*verdict == 0) {
            g_trust.ReleaseCatalog(context, entry, 0);
            break;
        }
    }
    g_trust.ReleaseContext(context, 0);
    return isListed;
}

/* The last chance of a file no catalog vouches for: a signature of its own. */
static LONG AskAboutTheFile(const WCHAR *path, HANDLE file)
{
    VERDICT_FILE itself;
    VERDICT_QUESTION question;
    ClearBytes(&itself, sizeof(itself));
    itself.StructureBytes = sizeof(itself);
    itself.Path = path;
    itself.File = file;
    BeginQuestion(&question, QUESTION_ABOUT_A_FILE, &itself);
    return g_trust.VerifyTrust(0, &kDriverPolicy, &question);
}

LONG ExWfpVerdict(const WCHAR *path, const WCHAR *protectedName)
{
    WCHAR memberTag[MAX_PATH];
    BYTE hash[VERDICT_HASH_BYTES];
    DWORD hashBytes = sizeof(hash), length;
    LONG verdict = 0;
    BOOL isListed;
    HANDLE file;

    if (!LoadTrustLibrary()) return LastErrorVerdict();
    for (length = 0; protectedName[length] && length + 1 < MAX_PATH; length++) {
        WCHAR letter = protectedName[length];
        memberTag[length] = letter >= L'A' && letter <= L'Z' ? (WCHAR)(letter + (L'a' - L'A')) : letter;
    }
    memberTag[length] = 0;

    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return LastErrorVerdict();
    isListed = g_trust.FileHash(file, &hashBytes, hash, 0) && AskTheCatalogs(hash, hashBytes, memberTag, &verdict);
    if (!isListed || verdict != 0) {
        /* What is wrong with the catalog of a listed file says more than that it has no signature itself. */
        LONG ownVerdict = AskAboutTheFile(path, file);
        if (ownVerdict == 0 || !isListed) verdict = ownVerdict;
    }
    CloseHandle(file);
    return verdict;
}

void ExWfpForgetCatalog(void)
{
    VERDICT_QUESTION question;
    if (!g_trust.IsLoaded) return;
    BeginQuestion(&question, QUESTION_ABOUT_A_CATALOG, 0);
    question.StateAction = QUESTION_FORGET_THE_CATALOG;
    g_trust.VerifyTrust(0, &kDriverPolicy, &question);
}
