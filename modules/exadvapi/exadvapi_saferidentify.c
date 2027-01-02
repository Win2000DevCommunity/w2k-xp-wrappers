/*===========================================================================
  exadvapi_saferidentify.c -- ExAdvapi: SaferIdentifyLevel (and its engine name
                              IdentifyCodeAuthzLevelW), Windows XP's question
                              what the administrator's software restriction policy
                              lets a file do.

  THE ANSWER (advapi32.dll 5.1.2600.5755, IdentifyCodeAuthzLevelW and
  CodeAuthzp...Rules, read with its symbols)
      - administrators get "unrestricted" when the policy says that it is not for
        them; a question about nothing gets the default level;
      - of several files the one with the most restricted level counts;
      - for one file, whichever the caller wants looked at (dwCheckFlags), in this
        order:
          its publisher   a trusted one: "unrestricted"; a distrusted one:
                          "disallowed"
          its hash        the MD5 of the whole file (or the hash the caller has), and
                          its size. Of several rules the most restrictive
          its path        the rule that names the file exactly; otherwise the one that
                          fits the most parts of the path; of those that fit equally
                          the most restrictive
          its zone        the one the caller says. It counts when no path rule names the
                          file exactly and none that fits is as restrictive
          the default level.

  PATHS. A rule's path is compared part by part, in any case: "*" stands for any
  characters of a part, "?" for one or none but a dot. A rule that ends before the
  path does is for everything below it. A rule without "\" is for files of that
  name anywhere. One in a REG_EXPAND_SZ value may have environment variables, and
  may begin with a value of the registry, "%HKEY_LOCAL_MACHINE\key\value%rest". The
  file's own path is the long one, on the drive it is really on (SUBST).

  PUBLISHERS. Windows XP's WinVerifyTrust looks for the signer in the stores
  "Trusted Publishers" and "Untrusted Certificates" when it is asked for a policy
  (WTD_SAFER_FLAG). Windows 2000's does not know that flag: it says whether the
  signature is good, and who signed, and the two stores (crypt32's, which Windows
  2000 has under the same names as soon as somebody uses them) are looked into
  here.
===========================================================================*/
#include "exadvapi_safer.h"
#include "excrypto.h"

/*---------------------------------------------------------------------------
  Windows definitions.
---------------------------------------------------------------------------*/

/* dwCheckFlags (winsafer.h) */
#define SAFER_CRITERIA_IMAGEPATH        0x00001u
#define SAFER_CRITERIA_IMAGEHASH        0x00004u
#define SAFER_CRITERIA_AUTHENTICODE     0x00008u
#define SAFER_CRITERIA_URLZONE          0x00010u
#define SAFER_CRITERIA_IMAGEPATH_NT     0x01000u

typedef struct _SAFER_CODE_PROPERTIES {
    DWORD     cbSize;
    DWORD     dwCheckFlags;
    LPCWSTR   ImagePath;
    HANDLE    hImageFileHandle;
    DWORD     UrlZoneId;
    BYTE      ImageHash[SAFER_MAX_HASH_SIZE];
    DWORD     dwImageHashSize;
    ULONGLONG ImageSize;
    DWORD     HashAlgorithm;
    BYTE     *pByteBlock;
    HANDLE    hWndParent;
    DWORD     dwWVTUIChoice;
} SAFER_CODE_PROPERTIES;
typedef char CodePropertiesAreWindowsSize[sizeof(SAFER_CODE_PROPERTIES) == 0x70 ? 1 : -1];

typedef struct _SAFER_COUNTED_STRING { USHORT Length, MaximumLength; LPWSTR Buffer; } SAFER_COUNTED_STRING;
typedef struct _SAFER_IO_STATUS { NTSTATUS Status; ULONG_PTR Information; } SAFER_IO_STATUS;
typedef struct _SAFER_SID_AUTHORITY { BYTE Value[6]; } SAFER_SID_AUTHORITY;

#define STATUS_INFO_LENGTH_MISMATCH_    ((NTSTATUS)0xC0000004L)
#define STATUS_ACCESS_VIOLATION_        ((NTSTATUS)0xC0000005L)
#define STATUS_INVALID_PARAMETER_       ((NTSTATUS)0xC000000DL)
#define STATUS_NO_MEMORY_               ((NTSTATUS)0xC0000017L)
#define STATUS_NOT_FOUND_               ((NTSTATUS)0xC0000225L)

#define GENERIC_READ_                   0x80000000u
#define FILE_SHARE_READ_                1u
#define OPEN_EXISTING_                  3u
#define FILE_ATTRIBUTE_NORMAL_          0x80u
#define PAGE_READONLY_                  2u
#define FILE_MAP_READ_                  4u
#define KEY_READ_                       0x00020019u
#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002u)
#define FILE_NAME_INFORMATION_CLASS     9
#define FILE_FS_DEVICE_INFORMATION_CLASS 4
#define FILE_REMOTE_DEVICE_             0x10u
#define CALG_MD5_                       0x8003u

#define PATH_CHARACTERS                 260             /* MAX_PATH, Windows XP's room for a path       */
#define DRIVE_LINKS                     10              /* SUBST of a SUBST ...: so many at most        */
#define HASHED_AT_ONCE                  (4u * 1024 * 1024)

/* wintrust.h, softpub.h, wincrypt.h */
#define WTD_UI_NONE_                    2u
#define WTD_CHOICE_FILE_                1u
#define WTD_STATEACTION_VERIFY_         1u
#define WTD_STATEACTION_CLOSE_          2u
#define TRUST_E_SUBJECT_NOT_TRUSTED_    0x800B0004u
#define TRUST_E_EXPLICIT_DISTRUST_      0x800B0111u
#define ENCODING_X509_PKCS7_            0x00010001u
#define CERT_STORE_PROV_SYSTEM_W_       ((LPCSTR)10)
#define CERT_STORE_OF_USER_READ_ONLY_   0x0001C000u     /* CURRENT_USER | READONLY | OPEN_EXISTING      */
#define CERT_FIND_EXISTING_             0x000D0000u

typedef struct _TRUST_FILE { DWORD cbStruct; LPCWSTR pcwszFilePath; HANDLE hFile; PVOID pgKnownSubject; } TRUST_FILE;
typedef struct _TRUST_DATA {
    DWORD       cbStruct;
    PVOID       pPolicyCallbackData, pSIPClientData;
    DWORD       dwUIChoice, fdwRevocationChecks, dwUnionChoice;
    TRUST_FILE *pFile;
    DWORD       dwStateAction;
    HANDLE      hWVTStateData;
    LPWSTR      pwszURLReference;
    DWORD       dwProvFlags, dwUIContext;
} TRUST_DATA;

typedef HANDLE HKEY;
typedef HANDLE HCERTSTORE;
typedef LONG   (WINAPI *PFN_WinVerifyTrust)(HANDLE window, SAFER_GUID *action, TRUST_DATA *data);
typedef PVOID  (WINAPI *PFN_WTHelperProvDataFromStateData)(HANDLE stateData);
typedef PVOID  (WINAPI *PFN_WTHelperGetProvSignerFromChain)(PVOID providerData, DWORD signer, BOOL isCounterSigner, DWORD counterSigner);
typedef struct _TRUST_CERTIFICATE { DWORD cbStruct; PVOID pCert; } TRUST_CERTIFICATE;       /* CRYPT_PROVIDER_CERT's beginning */
typedef TRUST_CERTIFICATE *(WINAPI *PFN_WTHelperGetProvCertFromChain)(PVOID signer, DWORD certificate);
typedef HCERTSTORE (WINAPI *PFN_CertOpenStore)(LPCSTR provider, DWORD encoding, ULONG_PTR cryptProvider, DWORD flags, const void *parameter);
typedef PVOID  (WINAPI *PFN_CertFindCertificateInStore)(HCERTSTORE store, DWORD encoding, DWORD flags, DWORD type, const void *parameter,
                                                        PVOID previous);
typedef BOOL   (WINAPI *PFN_CertFreeCertificateContext)(PVOID certificate);
typedef BOOL   (WINAPI *PFN_CertCloseStore)(HCERTSTORE store, DWORD flags);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID attributes, DWORD creation, DWORD flags,
                                                 HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE file, DWORD *high);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE file, PVOID attributes, DWORD protection, DWORD high, DWORD low, LPCWSTR name);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD high, DWORD low, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI UnmapViewOfFile(const void *view);
__declspec(dllimport) DWORD   WINAPI GetFullPathNameW(LPCWSTR name, DWORD characters, LPWSTR path, LPWSTR *filePart);
__declspec(dllimport) DWORD   WINAPI GetLongPathNameW(LPCWSTR path, LPWSTR longPath, DWORD characters);
__declspec(dllimport) DWORD   WINAPI QueryDosDeviceW(LPCWSTR device, LPWSTR target, DWORD characters);
__declspec(dllimport) DWORD   WINAPI ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR target, DWORD characters);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR path, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG    WINAPI RegOpenCurrentUser(DWORD access, HKEY *result);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) BOOL    WINAPI AllocateAndInitializeSid(SAFER_SID_AUTHORITY *authority, BYTE count, DWORD first, DWORD second,
                                                              DWORD third, DWORD fourth, DWORD fifth, DWORD sixth, DWORD seventh,
                                                              DWORD eighth, PVOID *sid);
__declspec(dllimport) PVOID   WINAPI FreeSid(PVOID sid);
__declspec(dllimport) BOOL    WINAPI CheckTokenMembership(HANDLE token, PVOID sid, BOOL *isMember);

const SAFER_GUID kSaferDefaultRule   = { 0x11015445, 0xD282, 0x4F86, { 0x96, 0xA2, 0x9E, 0x48, 0x5F, 0x59, 0x33, 0x02 } };
const SAFER_GUID kSaferPublisherRule = { 0xC59E7B5A, 0xAF71, 0x4595, { 0xB8, 0xDB, 0x46, 0xB4, 0x91, 0xE8, 0x90, 0x07 } };

/* One file in question. */
typedef struct _SAFER_IMAGE {
    const SAFER_CODE_PROPERTIES *Properties;
    DWORD     CheckFlags;
    HANDLE    File;                         /* NULL: it cannot be opened                                */
    BOOL      IsFileOurs;
    BOOL      IsPathKnown;
    WCHAR     Path[PATH_CHARACTERS];        /* long, and with its real drive                            */
    BOOL      IsHashKnown;
    BYTE      Hash[SAFER_MAX_HASH_SIZE];
    DWORD     HashBytes;
    DWORD     HashAlgorithm;                /* 0: the caller's hash, of whatever algorithm              */
    ULONGLONG Bytes;
} SAFER_IMAGE;

/*---------------------------------------------------------------------------
  Text.
---------------------------------------------------------------------------*/

static DWORD Characters(LPCWSTR text)
{
    DWORD count = 0;
    while (text[count] != 0) count++;
    return count;
}

static LPCWSTR FindLast(LPCWSTR text, WCHAR character)
{
    LPCWSTR last = NULL;
    for (; *text != 0; text++) if (*text == character) last = text;
    return last;
}

static BOOL Contains(LPCWSTR text, WCHAR character)
{
    while (*text != 0 && *text != character) text++;
    return *text != 0;
}

/* FALSE when there is no room. */
static BOOL CopyText(LPWSTR target, DWORD room, LPCWSTR source)
{
    DWORD count = Characters(source) + 1, index;
    if (count > room) return FALSE;
    for (index = 0; index < count; index++) target[index] = source[index];
    return TRUE;
}

static BOOL BeginsWith(LPCWSTR text, const char *beginning)
{
    while (*beginning != 0 && *text == (WCHAR)(BYTE)*beginning) { text++; beginning++; }
    return *beginning == 0;
}

static WCHAR UpperCase(WCHAR character)
{
    typedef WCHAR (WINAPI *PFN_RtlUpcaseUnicodeChar)(WCHAR character);
    static PFN_RtlUpcaseUnicodeChar upcase;
    if (upcase == NULL) upcase = (PFN_RtlUpcaseUnicodeChar)ExCoreGetNtRoutine("RtlUpcaseUnicodeChar");
    return upcase != NULL ? upcase(character) : character;
}

static BOOL IsDriveLetter(WCHAR character)
{
    character = UpperCase(character);
    return character >= 'A' && character <= 'Z';
}

static BOOL IsSeparator(WCHAR character) { return character == '\\' || character == '/'; }

/*---------------------------------------------------------------------------
  A rule's path against a file's (CodeAuthzpCompareImagePath).
---------------------------------------------------------------------------*/
typedef enum { PartDiffers, PartFits, PartIsSame } PART_MATCH;

/* One part of a path: the rule's text against the file's. PartIsSame without any wildcard. What
   stands between two "*" is looked for from the left: the first place leaves most for the rest. */
static PART_MATCH ComparePart(LPCWSTR rule, DWORD ruleCharacters, LPCWSTR part, DWORD partCharacters)
{
    DWORD ruleIndex = 0, partIndex = 0, afterStar = 0, starEnd = 0;
    BOOL hasStar = FALSE, hasWildcard = FALSE;

    for (;;) {
        WCHAR expected = ruleIndex < ruleCharacters ? rule[ruleIndex] : 0;
        if (expected == '*') {
            hasStar = hasWildcard = TRUE;
            afterStar = ++ruleIndex;
            starEnd = partIndex;
        } else if (expected == '?') {
            hasWildcard = TRUE;
            ruleIndex++;
            if (partIndex < partCharacters && part[partIndex] != '.') partIndex++;
        } else if (expected != 0 && partIndex < partCharacters &&
                   (expected == part[partIndex] || UpperCase(expected) == UpperCase(part[partIndex]))) {
            ruleIndex++;
            partIndex++;
        } else if (expected == 0 && partIndex == partCharacters) {
            return hasWildcard ? PartFits : PartIsSame;
        } else {
            if (!hasStar || starEnd == partCharacters) return PartDiffers;
            ruleIndex = afterStar;                  /* the last "*" takes one character more */
            partIndex = ++starEnd;
        }
    }
}

static DWORD PartCharacters(LPCWSTR text)
{
    DWORD count = 0;
    while (text[count] != 0 && !IsSeparator(text[count])) count++;
    return count;
}

#define PATH_IS_NAMED_EXACTLY   (-1)

/* How many parts of the path the rule fits: 0, it is not for this file. */
static int CompareWholePath(LPCWSTR rule, LPCWSTR path)
{
    BOOL isExact = TRUE;
    int parts = 0;

    while (*rule != 0) {
        if (IsSeparator(*rule)) {
            if (!IsSeparator(*path)) return 0;
            while (IsSeparator(*rule)) rule++;
            while (IsSeparator(*path)) path++;
        } else {
            DWORD ruleCharacters = PartCharacters(rule), pathCharacters = PartCharacters(path);
            PART_MATCH match = ComparePart(rule, ruleCharacters, path, pathCharacters);
            if (match == PartDiffers) return 0;
            if (match != PartIsSame) isExact = FALSE;
            rule += ruleCharacters;
            path += pathCharacters;
            parts++;
        }
    }
    if (*path != 0) return parts;                   /* a folder above the file */
    return isExact ? PATH_IS_NAMED_EXACTLY : parts + 1;
}

/* All parts of a path. */
static int CountParts(LPCWSTR path)
{
    int parts = 0;
    while (*path == '\\') path++;
    while (*path != 0) {
        parts++;
        while (*path != 0 && *path != '\\') path++;
        while (*path == '\\') path++;
    }
    return parts;
}

static int ComparePath(LPCWSTR rule, LPCWSTR path)
{
    LPCWSTR name;
    int parts = CompareWholePath(rule, path);

    if (parts != 0 || Contains(rule, '\\')) return parts;
    /* "*.vbs": the file's name alone, wherever it is. */
    name = FindLast(path, '\\');
    name = name != NULL ? name + 1 : path;
    return ComparePart(rule, Characters(rule), name, Characters(name)) != PartDiffers ? CountParts(path) : 0;
}

/*---------------------------------------------------------------------------
  The path in a rule.
---------------------------------------------------------------------------*/

/* "%HKEY_LOCAL_MACHINE\key\value%rest": the value, and the rest behind it. The text is changed. FALSE:
   the registry has no such value. */
static BOOL ReadPathFromRegistry(LPWSTR text, BOOL isUsers, LPWSTR path)
{
    LPWSTR name = (LPWSTR)FindLast(text, '\\'), rest;
    DWORD type, bytes = (PATH_CHARACTERS - 1) * sizeof(WCHAR), length;
    HKEY hive = HKEY_LOCAL_MACHINE_, key;
    BOOL isRead;

    if (name == NULL) return FALSE;
    *name++ = 0;
    rest = (LPWSTR)FindLast(name, '%');
    if (rest == NULL) return FALSE;
    *rest++ = 0;
    if (isUsers && RegOpenCurrentUser(KEY_READ_, &hive) != 0) return FALSE;
    isRead = RegOpenKeyExW(hive, text, 0, KEY_READ_, &key) == 0;
    if (isUsers) RegCloseKey(hive);
    if (!isRead) return FALSE;
    isRead = RegQueryValueExW(key, name, NULL, &type, (BYTE *)path, &bytes) == 0;
    RegCloseKey(key);
    if (!isRead) return FALSE;
    path[bytes / sizeof(WCHAR)] = 0;
    length = Characters(path);
    if (*rest == 0) return TRUE;
    if (length != 0 && path[length - 1] != '\\' && length < PATH_CHARACTERS - 1) path[length++] = '\\';
    return CopyText(path + length, PATH_CHARACTERS - length, rest);
}

/* The path of a rule as it is compared; FALSE: the rule is for nothing now. */
static BOOL PathOfRule(const SAFER_RULE *rule, LPWSTR path)
{
    static const char kOfUser[] = "%HKEY_CURRENT_USER\\", kOfComputer[] = "%HKEY_LOCAL_MACHINE\\";
    WCHAR longPath[PATH_CHARACTERS];
    DWORD characters;

    if (rule->IsPatternToBeExpanded) {
        WCHAR text[PATH_CHARACTERS];
        BOOL isUsers = BeginsWith(rule->Pattern, kOfUser);
        if (isUsers || BeginsWith(rule->Pattern, kOfComputer)) {
            DWORD rootCharacters = isUsers ? sizeof(kOfUser) - 1 : sizeof(kOfComputer) - 1, count = Characters(rule->Pattern) + 1;
            LPWSTR copy = (LPWSTR)LocalAlloc(0, count * sizeof(WCHAR));
            BOOL isRead;
            if (copy == NULL) return FALSE;
            CopyText(copy, count, rule->Pattern);
            isRead = ReadPathFromRegistry(copy + rootCharacters, isUsers, text);
            LocalFree(copy);
            if (!isRead) return FALSE;
        } else if (!CopyText(text, PATH_CHARACTERS, rule->Pattern)) {
            return FALSE;
        }
        characters = ExpandEnvironmentStringsW(text, path, PATH_CHARACTERS);
        if (characters == 0 || characters > PATH_CHARACTERS) return FALSE;
    } else if (!CopyText(path, PATH_CHARACTERS, rule->Pattern)) {
        return FALSE;
    }
    if (Contains(path, '~')) {                      /* short names: the file's own path has none */
        characters = GetLongPathNameW(path, longPath, PATH_CHARACTERS);
        if (characters == 0 || characters >= PATH_CHARACTERS) return FALSE;
        CopyText(path, PATH_CHARACTERS, longPath);
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  The path of a file (CodeAuthzFullyQualifyFilename).
---------------------------------------------------------------------------*/

/* The drive a file is really on: that of its name, or the one SUBST has made it from. 0: none. */
static WCHAR RealDrive(WCHAR drive)
{
    WCHAR device[3], target[PATH_CHARACTERS];
    int links;

    for (links = 0; links < DRIVE_LINKS && IsDriveLetter(drive); links++) {
        device[0] = drive;
        device[1] = ':';
        device[2] = 0;
        if (QueryDosDeviceW(device, target, PATH_CHARACTERS) == 0) return 0;
        if (!BeginsWith(target, "\\??\\") || target[4] == 0 || target[5] != ':')
            return BeginsWith(target, "\\Device\\") ? UpperCase(drive) : 0;
        drive = target[4];
    }
    return 0;
}

static BOOL IsOnNetwork(HANDLE file)
{
    typedef NTSTATUS (WINAPI *PFN_NtQueryVolumeInformationFile)(HANDLE file, SAFER_IO_STATUS *ioStatus, PVOID information, ULONG bytes,
                                                                ULONG informationClass);
    PFN_NtQueryVolumeInformationFile queryVolume =
        (PFN_NtQueryVolumeInformationFile)ExCoreGetNtRoutine("NtQueryVolumeInformationFile");
    struct { ULONG DeviceType, Characteristics; } device;
    SAFER_IO_STATUS ioStatus;
    return queryVolume != NULL && queryVolume(file, &ioStatus, &device, sizeof(device), FILE_FS_DEVICE_INFORMATION_CLASS) >= 0 &&
           (device.Characteristics & FILE_REMOTE_DEVICE_) != 0;
}

/* The path an open file tells: "\folder\file" of its volume, or "\server\share\file". */
static BOOL PathOfOpenFile(HANDLE file, LPCWSTR fullName, LPWSTR path)
{
    typedef NTSTATUS (WINAPI *PFN_NtQueryInformationFile)(HANDLE file, SAFER_IO_STATUS *ioStatus, PVOID information, ULONG bytes,
                                                          ULONG informationClass);
    PFN_NtQueryInformationFile queryFile = (PFN_NtQueryInformationFile)ExCoreGetNtRoutine("NtQueryInformationFile");
    struct { ULONG Length; WCHAR Name[PATH_CHARACTERS]; } name;
    SAFER_IO_STATUS ioStatus;
    DWORD beginning, characters, index;
    WCHAR drive = 0;

    if (queryFile == NULL || queryFile(file, &ioStatus, &name, sizeof(name), FILE_NAME_INFORMATION_CLASS) < 0) return FALSE;
    if (IsOnNetwork(file)) {
        path[0] = '\\';
        beginning = 1;
    } else {
        if (fullName[0] != 0 && fullName[1] == ':') drive = RealDrive(fullName[0]);
        if (drive == 0) return FALSE;
        path[0] = drive;
        path[1] = ':';
        beginning = 2;
    }
    characters = name.Length / sizeof(WCHAR);
    if (beginning + characters >= PATH_CHARACTERS) return FALSE;
    for (index = 0; index < characters; index++) path[beginning + index] = name.Name[index];
    path[beginning + characters] = 0;
    return TRUE;
}

/* A file's whole, long path, by the name the caller has for it. */
static BOOL FindPath(SAFER_IMAGE *image)
{
    WCHAR fullName[PATH_CHARACTERS], path[PATH_CHARACTERS];
    LPCWSTR name = image->Properties->ImagePath;
    DWORD characters;

    if (name == NULL) return FALSE;
    if ((image->CheckFlags & SAFER_CRITERIA_IMAGEPATH_NT) != 0) {
        if (!BeginsWith(name, "\\??\\") || !IsDriveLetter(name[4]) || name[5] != ':' || name[6] != '\\') return FALSE;
        if (!CopyText(fullName, PATH_CHARACTERS, name + 4)) return FALSE;
    } else {
        characters = GetFullPathNameW(name, PATH_CHARACTERS, fullName, NULL);
        if (characters == 0 || characters >= PATH_CHARACTERS) return FALSE;
    }
    if (image->File == NULL || !PathOfOpenFile(image->File, fullName, path)) CopyText(path, PATH_CHARACTERS, fullName);
    characters = GetLongPathNameW(path, image->Path, PATH_CHARACTERS);
    if (characters == 0 || characters >= PATH_CHARACTERS) CopyText(image->Path, PATH_CHARACTERS, path);
    return TRUE;
}

static HANDLE OpenImage(const SAFER_IMAGE *image)
{
    LPCWSTR name = image->Properties->ImagePath;
    HANDLE file;
    if (name == NULL) return NULL;
    /* "\??\C:\...", the kernel's name for it, is one that the program's own functions take as
       "\\?\C:\...", but not on every Windows: without the beginning it is an ordinary one. */
    if ((image->CheckFlags & SAFER_CRITERIA_IMAGEPATH_NT) != 0) {
        if (!BeginsWith(name, "\\??\\")) return NULL;
        name += 4;
    }
    file = CreateFileW(name, GENERIC_READ_, FILE_SHARE_READ_, NULL, OPEN_EXISTING_, FILE_ATTRIBUTE_NORMAL_, NULL);
    return file != INVALID_HANDLE_VALUE ? file : NULL;
}

/*---------------------------------------------------------------------------
  The hash of a file.
---------------------------------------------------------------------------*/
typedef struct _HASHED_MEMORY { EXCRYPTO_HASH *Hash; const void *Memory; DWORD Bytes; } HASHED_MEMORY;

static void __cdecl HashMemory(void *argument)
{
    HASHED_MEMORY *memory = (HASHED_MEMORY *)argument;
    ExCryptoHashAppend(memory->Hash, memory->Memory, memory->Bytes);
}

/* A file on the network may go while it is read: that ends the question, not the program. */
static BOOL AppendToHash(EXCRYPTO_HASH *hash, const void *memory, DWORD bytes)
{
    HASHED_MEMORY hashed;
    hashed.Hash = hash;
    hashed.Memory = memory;
    hashed.Bytes = bytes;
    return ExCoreGuardedCall(HashMemory, &hashed) == 0;
}

/* Through views of the file and not by reading it: the caller's handle keeps its position. */
static BOOL AppendFileToHash(EXCRYPTO_HASH *hash, HANDLE file, ULONGLONG fileBytes)
{
    HANDLE mapping = CreateFileMappingW(file, NULL, PAGE_READONLY_, 0, 0, NULL);
    ULONGLONG offset = 0;
    BOOL isRead = mapping != NULL;

    while (isRead && offset < fileBytes) {
        DWORD bytes = fileBytes - offset < HASHED_AT_ONCE ? (DWORD)(fileBytes - offset) : HASHED_AT_ONCE;
        PVOID view = MapViewOfFile(mapping, FILE_MAP_READ_, (DWORD)(offset >> 32), (DWORD)offset, bytes);
        isRead = view != NULL && AppendToHash(hash, view, bytes);
        if (view != NULL) UnmapViewOfFile(view);
        offset += bytes;
    }
    if (mapping != NULL) CloseHandle(mapping);
    return isRead;
}

/* The image's size, when the caller has not said it. */
static BOOL FindSize(SAFER_IMAGE *image)
{
    DWORD high = 0, low;
    if (image->Bytes != 0) return TRUE;
    if (image->File == NULL) return FALSE;
    low = GetFileSize(image->File, &high);
    if (low == 0xFFFFFFFFu && GetLastError() != 0) return FALSE;
    image->Bytes = ((ULONGLONG)high << 32) | low;
    return image->Bytes != 0;
}

static BOOL FindHash(SAFER_IMAGE *image)
{
    const SAFER_CODE_PROPERTIES *properties = image->Properties;
    EXCRYPTO_HASH hash;
    BOOL isRead;

    if (image->IsHashKnown) return TRUE;
    ExCryptoHashBegin(&hash, ExCryptoHashMd5);
    /* The image may be in the caller's memory. */
    if (properties->ImageSize != 0 && properties->ImageSize <= 0x7FFFFFFF && properties->pByteBlock != NULL)
        isRead = AppendToHash(&hash, properties->pByteBlock, (DWORD)properties->ImageSize);
    else
        isRead = image->File != NULL && AppendFileToHash(&hash, image->File, image->Bytes);
    if (!isRead) return FALSE;
    ExCryptoHashFinish(&hash, image->Hash);
    image->HashBytes = hash.digestBytes;
    image->HashAlgorithm = CALG_MD5_;
    image->IsHashKnown = TRUE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The publisher of a file.
---------------------------------------------------------------------------*/

static BOOL IsInStore(HMODULE crypt32, LPCWSTR storeName, PVOID certificate)
{
    PFN_CertOpenStore openStore = (PFN_CertOpenStore)GetProcAddress(crypt32, "CertOpenStore");
    PFN_CertFindCertificateInStore findCertificate =
        (PFN_CertFindCertificateInStore)GetProcAddress(crypt32, "CertFindCertificateInStore");
    PFN_CertFreeCertificateContext freeCertificate =
        (PFN_CertFreeCertificateContext)GetProcAddress(crypt32, "CertFreeCertificateContext");
    PFN_CertCloseStore closeStore = (PFN_CertCloseStore)GetProcAddress(crypt32, "CertCloseStore");
    HCERTSTORE store;
    PVOID found;

    if (openStore == NULL || findCertificate == NULL || freeCertificate == NULL || closeStore == NULL) return FALSE;
    /* The user's store shows the computer's and the group policies' certificates, too. */
    store = openStore(CERT_STORE_PROV_SYSTEM_W_, 0, 0, CERT_STORE_OF_USER_READ_ONLY_, storeName);
    if (store == NULL) return FALSE;
    found = findCertificate(store, ENCODING_X509_PKCS7_, 0, CERT_FIND_EXISTING_, certificate, NULL);
    if (found != NULL) freeCertificate(found);
    closeStore(store, 0);
    return found != NULL;
}

/* The rule about publishers: TRUE, and the level, when it is for this file. */
static BOOL FindPublisherRule(SAFER_IMAGE *image, SAFER_VERDICT *verdict)
{
    static const WCHAR kWintrust[] = { 'w','i','n','t','r','u','s','t','.','d','l','l', 0 };
    static const WCHAR kCrypt32[] = { 'c','r','y','p','t','3','2','.','d','l','l', 0 };
    static const WCHAR kTrusted[] = { 'T','r','u','s','t','e','d','P','u','b','l','i','s','h','e','r', 0 };
    static const WCHAR kDistrusted[] = { 'D','i','s','a','l','l','o','w','e','d', 0 };
    SAFER_GUID verifyAction = { 0x00AAC56B, 0xCD44, 0x11D0, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    static HMODULE wintrust, crypt32;               /* loaded with the first such question */
    PFN_WinVerifyTrust verifyTrust;
    PFN_WTHelperProvDataFromStateData providerDataOf;
    PFN_WTHelperGetProvSignerFromChain signerOf;
    PFN_WTHelperGetProvCertFromChain certificateOf;
    TRUST_CERTIFICATE *publisher = NULL;
    PVOID providerData, signer = NULL;
    BOOL isFound = FALSE;
    TRUST_FILE file;
    TRUST_DATA data;
    LONG trust;

    if (wintrust == NULL) wintrust = LoadLibraryW(kWintrust);
    if (crypt32 == NULL) crypt32 = LoadLibraryW(kCrypt32);
    if (wintrust == NULL || crypt32 == NULL) return FALSE;
    verifyTrust    = (PFN_WinVerifyTrust)GetProcAddress(wintrust, "WinVerifyTrust");
    providerDataOf = (PFN_WTHelperProvDataFromStateData)GetProcAddress(wintrust, "WTHelperProvDataFromStateData");
    signerOf       = (PFN_WTHelperGetProvSignerFromChain)GetProcAddress(wintrust, "WTHelperGetProvSignerFromChain");
    certificateOf  = (PFN_WTHelperGetProvCertFromChain)GetProcAddress(wintrust, "WTHelperGetProvCertFromChain");
    if (verifyTrust == NULL || providerDataOf == NULL || signerOf == NULL || certificateOf == NULL) return FALSE;

    file.cbStruct = sizeof(file);
    file.pcwszFilePath = image->Path;
    file.hFile = image->File;
    file.pgKnownSubject = NULL;
    data.cbStruct = sizeof(data);
    data.pPolicyCallbackData = data.pSIPClientData = NULL;
    data.dwUIChoice = WTD_UI_NONE_;
    data.fdwRevocationChecks = 0;
    data.dwUnionChoice = WTD_CHOICE_FILE_;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY_;
    data.hWVTStateData = NULL;
    data.pwszURLReference = NULL;
    data.dwProvFlags = data.dwUIContext = 0;
    trust = verifyTrust(image->Properties->hWndParent, &verifyAction, &data);
    verdict->ExtendedError = trust != 0 ? (DWORD)trust : 0;

    providerData = data.hWVTStateData != NULL ? providerDataOf(data.hWVTStateData) : NULL;
    if (providerData != NULL) signer = signerOf(providerData, 0, FALSE, 0);
    if (signer != NULL) publisher = certificateOf(signer, 0);
    if (publisher != NULL && publisher->pCert != NULL) {
        if (IsInStore(crypt32, kDistrusted, publisher->pCert)) {
            verdict->Level = SAFER_LEVELID_DISALLOWED;
            verdict->ExtendedError = TRUST_E_EXPLICIT_DISTRUST_;
            isFound = TRUE;
        } else if (trust == 0) {
            isFound = IsInStore(crypt32, kTrusted, publisher->pCert);
            if (isFound) verdict->Level = SAFER_LEVELID_FULLYTRUSTED;
            else         verdict->ExtendedError = TRUST_E_SUBJECT_NOT_TRUSTED_;
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE_;
    verifyTrust(image->Properties->hWndParent, &verifyAction, &data);
    if (isFound) {
        verdict->Scope = SAFER_SCOPEID_MACHINE;
        verdict->FoundBy = SAFER_BY_CERTIFICATE;
        verdict->Rule = kSaferPublisherRule;
        verdict->RuleFlags = 0;
    }
    return isFound;
}

/*---------------------------------------------------------------------------
  The rules for a file.
---------------------------------------------------------------------------*/

static const SAFER_RULE *FindHashRule(const SAFER_POLICY *policy, SAFER_IMAGE *image)
{
    const SAFER_RULE *rule, *found = NULL;
    DWORD index;

    for (rule = policy->Rules; rule != NULL; rule = rule->Next) {
        if (rule->Type != SAFER_BY_HASH) continue;
        /* A hash of the caller's counts also without a size. */
        if (!image->IsHashKnown || image->Bytes != 0) {
            if (!FindSize(image)) return NULL;
            if (rule->ImageBytes != image->Bytes) continue;
        }
        if (!FindHash(image)) return NULL;
        if ((image->HashAlgorithm != 0 && image->HashAlgorithm != rule->HashAlgorithm) || image->HashBytes != rule->HashBytes)
            continue;
        for (index = 0; index < rule->HashBytes && image->Hash[index] == rule->Hash[index]; index++) { }
        if (index == rule->HashBytes && (found == NULL || rule->Level < found->Level)) found = rule;
    }
    return found;
}

static const SAFER_RULE *FindPathRule(const SAFER_POLICY *policy, const SAFER_IMAGE *image, BOOL *isExact)
{
    const SAFER_RULE *rule, *found = NULL;
    WCHAR path[PATH_CHARACTERS];
    int parts, foundParts = 0;

    for (rule = policy->Rules; rule != NULL; rule = rule->Next) {
        if (rule->Type != SAFER_BY_PATH || !PathOfRule(rule, path)) continue;
        parts = ComparePath(path, image->Path);
        if (parts == 0) continue;
        if (found == NULL || (parts == foundParts && rule->Level < found->Level) ||
            (foundParts != PATH_IS_NAMED_EXACTLY && (parts == PATH_IS_NAMED_EXACTLY || parts > foundParts))) {
            found = rule;
            foundParts = parts;
        }
    }
    *isExact = foundParts == PATH_IS_NAMED_EXACTLY;
    return found;
}

static const SAFER_RULE *FindZoneRule(const SAFER_POLICY *policy, DWORD zone)
{
    const SAFER_RULE *rule, *found = NULL;
    for (rule = policy->Rules; rule != NULL; rule = rule->Next)
        if (rule->Type == SAFER_BY_ZONE && rule->Zone == zone && (found == NULL || rule->Level < found->Level)) found = rule;
    return found;
}

static void UseDefaultLevel(const SAFER_POLICY *policy, SAFER_VERDICT *verdict)
{
    verdict->Scope = policy->DefaultScope;
    verdict->Level = policy->DefaultLevel;
    verdict->FoundBy = SAFER_BY_DEFAULT;
    verdict->Rule = kSaferDefaultRule;
    verdict->RuleFlags = 0;
}

static void IdentifyImage(const SAFER_POLICY *policy, SAFER_IMAGE *image, SAFER_VERDICT *verdict)
{
    const SAFER_RULE *rule = NULL, *zoneRule;
    BOOL isExact = FALSE;

    if (image->IsPathKnown && (image->CheckFlags & SAFER_CRITERIA_AUTHENTICODE) != 0 && FindPublisherRule(image, verdict)) return;
    if ((image->CheckFlags & SAFER_CRITERIA_IMAGEHASH) != 0) rule = FindHashRule(policy, image);
    if (rule == NULL) {
        if (image->IsPathKnown && (image->CheckFlags & SAFER_CRITERIA_IMAGEPATH) != 0) rule = FindPathRule(policy, image, &isExact);
        if (!isExact && (image->CheckFlags & SAFER_CRITERIA_URLZONE) != 0) {
            zoneRule = FindZoneRule(policy, image->Properties->UrlZoneId);
            if (zoneRule != NULL && (rule == NULL || zoneRule->Level < rule->Level)) rule = zoneRule;
        }
    }
    if (rule == NULL) {
        UseDefaultLevel(policy, verdict);
    } else {
        verdict->Scope = rule->Scope;
        verdict->Level = rule->Level;
        verdict->FoundBy = rule->Type;
        verdict->Rule = rule->Identifier;
        verdict->RuleFlags = rule->Flags;
    }
}

/* One element of the caller's array. */
static NTSTATUS IdentifyOne(const SAFER_POLICY *policy, const SAFER_CODE_PROPERTIES *properties, SAFER_VERDICT *verdict)
{
    SAFER_IMAGE *image;
    DWORD index;

    if (properties->cbSize != sizeof(*properties)) return STATUS_INFO_LENGTH_MISMATCH_;
    image = (SAFER_IMAGE *)LocalAlloc(0x0040 /* LPTR */, sizeof(*image));
    if (image == NULL) return STATUS_NO_MEMORY_;
    image->Properties = properties;
    image->CheckFlags = properties->dwCheckFlags;
    image->Bytes = properties->ImageSize;
    if (properties->ImageSize != 0 && properties->dwImageHashSize != 0 && properties->dwImageHashSize <= SAFER_MAX_HASH_SIZE) {
        for (index = 0; index < properties->dwImageHashSize; index++) image->Hash[index] = properties->ImageHash[index];
        image->HashBytes = properties->dwImageHashSize;
        image->IsHashKnown = TRUE;
    }
    if (properties->hImageFileHandle != NULL && properties->hImageFileHandle != INVALID_HANDLE_VALUE) {
        image->File = properties->hImageFileHandle;
    } else {
        image->File = OpenImage(image);
        image->IsFileOurs = image->File != NULL;
    }
    image->IsPathKnown = FindPath(image);
    IdentifyImage(policy, image, verdict);
    if (image->IsFileOurs) CloseHandle(image->File);
    LocalFree(image);
    return 0;
}

static BOOL IsAdministrator(void)
{
    SAFER_SID_AUTHORITY ntAuthority = { { 0, 0, 0, 0, 0, 5 } };
    PVOID administrators;
    BOOL isMember = FALSE;
    if (!AllocateAndInitializeSid(&ntAuthority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &administrators)) return FALSE;
    if (!CheckTokenMembership(NULL, administrators, &isMember)) isMember = FALSE;
    FreeSid(administrators);
    return isMember;
}

static NTSTATUS Identify(DWORD count, const SAFER_CODE_PROPERTIES *properties, SAFER_VERDICT *verdict)
{
    SAFER_POLICY policy;
    SAFER_VERDICT one;
    DWORD index, extendedError = 0;
    BOOL isFound = FALSE;
    NTSTATUS status;

    if (properties == NULL) count = 0;
    for (index = 0; index < count; index++)
        if (properties[index].hImageFileHandle != NULL && properties[index].hImageFileHandle != INVALID_HANDLE_VALUE &&
            properties[index].ImagePath == NULL)
            return STATUS_INVALID_PARAMETER_;           /* a handle alone does not tell the drive */

    status = ExSaferReadPolicy(&policy);
    if (status != 0) return status;
    UseDefaultLevel(&policy, verdict);
    if (IsAdministrator() && ExSaferAreAdministratorsExempt()) {
        verdict->Level = SAFER_LEVELID_FULLYTRUSTED;
        count = 0;
    }
    for (index = 0; index < count && status == 0; index++) {
        one.ExtendedError = extendedError;              /* the last check's counts */
        status = IdentifyOne(&policy, &properties[index], &one);
        if (status != 0) break;
        extendedError = one.ExtendedError;
        if (!isFound || one.Level < verdict->Level) *verdict = one;
        isFound = TRUE;
    }
    verdict->ExtendedError = extendedError;
    ExSaferReleasePolicy(&policy);
    return status;
}

/* BOOL SaferIdentifyLevel(DWORD dwNumProperties, PSAFER_CODE_PROPERTIES pCodeProperties,
                           SAFER_LEVEL_HANDLE *pLevelHandle, LPVOID lpReserved) */
BOOL WINAPI ExAdvapiSaferIdentifyLevel(DWORD count, const SAFER_CODE_PROPERTIES *properties, HANDLE *levelHandle, LPVOID reserved)
{
    SAFER_VERDICT verdict;
    NTSTATUS status;
    (void)reserved;

    status = levelHandle == NULL ? STATUS_ACCESS_VIOLATION_ : Identify(count, properties, &verdict);
    if (status == 0) status = ExSaferOpenLevel(&verdict, levelHandle);
    if (status != 0) {
        ExCoreSetLastErrorFromNtStatus(status);
        return FALSE;
    }
    ExSaferLogVerdict(&verdict, count != 0 && properties != NULL ? properties[0].ImagePath : NULL);
    return TRUE;
}
