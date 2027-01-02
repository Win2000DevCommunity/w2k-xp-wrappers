/*===========================================================================
  exadvapi_credstore.c -- ExAdvapi: where the stored credentials are.

  Windows XP's lsass.exe keeps three sets for a user: the credentials of a logon
  session (CRED_PERSIST_SESSION), which end with it, those that stay on this
  computer and those that go with a roaming profile. The latter two are files in
  the user's profile, read when the profile has been loaded (CredProfileLoaded).
  A credential is in one of the sets at a time.

  HERE the sets are in the user's registry hive, which is part of the profile:
      Software\ExWrapper\CredentialStore\<type>
                              what stays
      Software\ExWrapper\CredentialStore\Session\<logon session>\<type>
                              what ends with the session: volatile keys, which
                              Windows never writes to the disk and which go with
                              the hive when the user has logged off. Another logon
                              session of the same user ("Run as") has its own
  One REG_BINARY value is one credential and its name the target's: the registry
  compares names without case, as the store does. What is in it is sealed with
  the user's key (crypt32's CryptProtectData), so nobody reads a password in the
  registry, and on a copied disk only who knows the user's password.

  Whose hive it is depends on who asks: a thread that impersonates somebody has
  that user's credentials, as on Windows XP. While a user's profile is not loaded,
  there is no place for any of the credentials: Windows XP would have those of the
  session already.

  The policy DisableDomainCreds (Control\Lsa: "Do not allow storage of credentials
  for network authentication") hides the credentials for domains, and none can be
  stored.
===========================================================================*/
#include "exadvapi_credstore.h"
#include "exadvapi_credname.h"

#define ERROR_FILE_NOT_FOUND_           2u
#define ERROR_NOT_ENOUGH_MEMORY_        8u
#define ERROR_NOT_SUPPORTED_            50u
#define ERROR_MORE_DATA_                234u
#define ERROR_NOT_FOUND_                1168u
#define ERROR_NO_SUCH_LOGON_SESSION_    1312u

#define HKEY_USERS_                     ((HKEY)(ULONG_PTR)0x80000003u)
#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002u)
#define KEY_READ_                       0x00020019u
#define KEY_ALL_ACCESS_                 0x000F003Fu
#define REG_BINARY_                     3u
#define REG_DWORD_                      4u
#define REG_OPTION_VOLATILE_            1u
#define TOKEN_QUERY_                    0x0008u
#define TOKEN_STATISTICS_CLASS          10
#define CRYPTPROTECT_UI_FORBIDDEN_      1u

/* The types a credential can have: Windows XP has four, newer Windows seven. */
#define FIRST_TYPE                      1u
#define LAST_TYPE                       7u
#define VALUE_NAME_CHARACTERS           16384u      /* the registry's longest, with its NUL */
#define KEY_PATH_CHARACTERS             96
#define USER_ID_CHARACTERS              200         /* a SID's text has 184 at most         */

typedef HANDLE HKEY;
typedef struct _DATA_BLOB_ { DWORD cbData; BYTE *pbData; } DATA_BLOB_;
typedef struct _TOKEN_STATISTICS_ {
    DWORD TokenIdLow;
    LONG  TokenIdHigh;
    DWORD LogonSessionLow;
    LONG  LogonSessionHigh;
    DWORD Rest[10];
} TOKEN_STATISTICS_;

typedef BOOL (WINAPI *PFN_CryptProtectData)(DATA_BLOB_ *, LPCWSTR, DATA_BLOB_ *, PVOID, PVOID, DWORD, DATA_BLOB_ *);
typedef BOOL (WINAPI *PFN_CryptUnprotectData)(DATA_BLOB_ *, LPWSTR *, DATA_BLOB_ *, PVOID, PVOID, DWORD, DATA_BLOB_ *);

__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR path, DWORD reserved, LPWSTR keyClass, DWORD options,
                                                     DWORD access, PVOID attributes, HKEY *result, DWORD *disposition);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR path, DWORD options, DWORD access, HKEY *result);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR name);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HKEY key, DWORD index, LPWSTR name, DWORD *nameCharacters, DWORD *reserved,
                                                   DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD bytes,
                                                         DWORD *returned);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

/*---------------------------------------------------------------------------
  The seal.
---------------------------------------------------------------------------*/
static PFN_CryptProtectData   g_protectData;
static PFN_CryptUnprotectData g_unprotectData;

/* crypt32.dll is loaded with the first credential, not with every program. */
static BOOL CanSeal(void)
{
    static const WCHAR kCrypt32[] = { 'c','r','y','p','t','3','2','.','d','l','l', 0 };
    if (g_protectData == NULL || g_unprotectData == NULL) {
        HMODULE crypt32 = LoadLibraryW(kCrypt32);
        if (crypt32 == NULL) return FALSE;
        g_unprotectData = (PFN_CryptUnprotectData)GetProcAddress(crypt32, "CryptUnprotectData");
        g_protectData = (PFN_CryptProtectData)GetProcAddress(crypt32, "CryptProtectData");
    }
    return g_protectData != NULL && g_unprotectData != NULL;
}

/* Windows 2000's CryptProtectData, unlike Windows XP's, wants a description. */
static DWORD Seal(const BYTE *data, DWORD dataBytes, DATA_BLOB_ *sealed)
{
    static const WCHAR kDescription[] =
        { 'E','x','W','r','a','p','p','e','r',' ','C','r','e','d','e','n','t','i','a','l', 0 };
    DATA_BLOB_ plain;
    if (!CanSeal()) return ERROR_NOT_SUPPORTED_;
    plain.cbData = dataBytes;
    plain.pbData = (BYTE *)data;
    return g_protectData(&plain, kDescription, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN_, sealed) ? 0 : GetLastError();
}

static DWORD Unseal(BYTE *sealedData, DWORD sealedBytes, BYTE **data, DWORD *dataBytes)
{
    DATA_BLOB_ sealed, plain;
    if (!CanSeal()) return ERROR_NOT_SUPPORTED_;
    sealed.cbData = sealedBytes;
    sealed.pbData = sealedData;
    plain.cbData = 0;
    plain.pbData = NULL;
    if (!g_unprotectData(&sealed, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN_, &plain)) return GetLastError();
    *data = plain.pbData;
    *dataBytes = plain.cbData;
    return 0;
}

/*---------------------------------------------------------------------------
  Whose credentials, and where.
---------------------------------------------------------------------------*/

/* The caller's hive below HKEY_USERS: the impersonated user's for a thread that impersonates. The
   system's own is ".DEFAULT". */
static DWORD OpenUsersHive(HKEY *hive)
{
    typedef struct { USHORT Length, MaximumLength; LPWSTR Buffer; } COUNTED_STRING;
    typedef NTSTATUS (WINAPI *PFN_RtlFormatCurrentUserKeyPath)(COUNTED_STRING *path);
    typedef VOID (WINAPI *PFN_RtlFreeUnicodeString)(COUNTED_STRING *string);
    static const WCHAR kSystem[] = { 'S','-','1','-','5','-','1','8', 0 }, kDefault[] = { '.','D','E','F','A','U','L','T', 0 };
    PFN_RtlFormatCurrentUserKeyPath formatPath =
        (PFN_RtlFormatCurrentUserKeyPath)ExCoreGetNtRoutine("RtlFormatCurrentUserKeyPath");
    PFN_RtlFreeUnicodeString freeString = (PFN_RtlFreeUnicodeString)ExCoreGetNtRoutine("RtlFreeUnicodeString");
    WCHAR userId[USER_ID_CHARACTERS];
    COUNTED_STRING path;
    DWORD first = 0, characters, index;

    if (formatPath == NULL || freeString == NULL || formatPath(&path) < 0) return ERROR_NO_SUCH_LOGON_SESSION_;
    characters = path.Length / sizeof(WCHAR);                       /* "\REGISTRY\USER\S-1-5-..." */
    for (index = 0; index < characters; index++) if (path.Buffer[index] == '\\') first = index + 1;
    for (index = 0; first + index < characters && index < USER_ID_CHARACTERS - 1; index++)
        userId[index] = path.Buffer[first + index];
    userId[index] = 0;
    freeString(&path);
    if (RegOpenKeyExW(HKEY_USERS_, userId, 0, KEY_READ_, hive) == 0) return 0;
    for (index = 0; kSystem[index] != 0 && userId[index] == kSystem[index]; index++) { }
    if (kSystem[index] == 0 && userId[index] == 0 && RegOpenKeyExW(HKEY_USERS_, kDefault, 0, KEY_READ_, hive) == 0) return 0;
    return ERROR_NO_SUCH_LOGON_SESSION_;
}

static LPWSTR AppendText(LPWSTR end, const char *text)
{
    while (*text != 0) *end++ = (WCHAR)(BYTE)*text++;
    *end = 0;
    return end;
}

static LPWSTR AppendHexadecimal(LPWSTR end, DWORD number)
{
    int shift;
    for (shift = 28; shift >= 0; shift -= 4) *end++ = (WCHAR)"0123456789abcdef"[(number >> shift) & 15];
    *end = 0;
    return end;
}

/* The number of the caller's logon session (an LUID) as text. */
static BOOL AppendLogonSession(LPWSTR *end)
{
    TOKEN_STATISTICS_ statistics;
    DWORD returned;
    HANDLE token;
    BOOL isKnown;

    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token) &&
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token))
        return FALSE;
    isKnown = GetTokenInformation(token, TOKEN_STATISTICS_CLASS, &statistics, sizeof(statistics), &returned);
    CloseHandle(token);
    if (isKnown) *end = AppendHexadecimal(AppendHexadecimal(*end, (DWORD)statistics.LogonSessionHigh), statistics.LogonSessionLow);
    return isKnown;
}

/* The key of one type's credentials in one of the two sets. Without `isToBeMade`
   ERROR_FILE_NOT_FOUND when there are none. */
static DWORD OpenSet(BOOL isOfSession, DWORD type, BOOL isToBeMade, HKEY *key)
{
    WCHAR path[KEY_PATH_CHARACTERS];
    DWORD error, disposition;
    LPWSTR end;
    HKEY hive, parent;

    end = AppendText(path, "Software\\ExWrapper\\CredentialStore");
    if (isOfSession) end = AppendText(end, "\\Session");
    error = OpenUsersHive(&hive);
    if (error != 0) return error;
    if (isToBeMade) {
        /* What a volatile key is made in must not be volatile itself. */
        error = (DWORD)RegCreateKeyExW(hive, path, 0, NULL, 0, KEY_READ_, NULL, &parent, &disposition);
        if (error == 0) RegCloseKey(parent);
    }
    if (error == 0 && isOfSession) {
        *end++ = '\\';
        if (!AppendLogonSession(&end)) error = GetLastError();
    }
    if (error == 0) {
        *end++ = '\\';
        *end++ = (WCHAR)('0' + type);
        *end = 0;
        error = isToBeMade ? (DWORD)RegCreateKeyExW(hive, path, 0, NULL, isOfSession ? REG_OPTION_VOLATILE_ : 0, KEY_ALL_ACCESS_,
                                                    NULL, key, &disposition)
                           : (DWORD)RegOpenKeyExW(hive, path, 0, KEY_ALL_ACCESS_, key);
    }
    RegCloseKey(hive);
    return error;
}

/* The policy is a number below Control\Lsa; anything but 0 switches them off. */
static BOOL AreDomainCredentialsDisabled(void)
{
    static const WCHAR kLsa[] = { 'S','y','s','t','e','m','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t',
                                  '\\','C','o','n','t','r','o','l','\\','L','s','a', 0 };
    static const WCHAR kPolicy[] = { 'D','i','s','a','b','l','e','D','o','m','a','i','n','C','r','e','d','s', 0 };
    DWORD type = 0, isDisabled = 0, bytes = sizeof(isDisabled);
    HKEY lsa;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kLsa, 0, KEY_READ_, &lsa) != 0) return FALSE;
    if (RegQueryValueExW(lsa, kPolicy, NULL, &type, (BYTE *)&isDisabled, &bytes) != 0 || type != REG_DWORD_) isDisabled = 0;
    RegCloseKey(lsa);
    return isDisabled != 0;
}

static BOOL IsForDomain(DWORD type)
{
    return type == CRED_TYPE_DOMAIN_PASSWORD_ || type == CRED_TYPE_DOMAIN_CERTIFICATE_ || type == CRED_TYPE_DOMAIN_VISIBLE_PASSWORD_;
}

BOOL ExCredStoreHasType(DWORD type) { return type >= FIRST_TYPE && type <= LAST_TYPE; }

static BOOL IsTypeUsable(DWORD type)
{
    return ExCredStoreHasType(type) && !(IsForDomain(type) && AreDomainCredentialsDisabled());
}

/*---------------------------------------------------------------------------
  The credentials.
---------------------------------------------------------------------------*/

static DWORD DeleteFromSet(BOOL isOfSession, DWORD type, LPCWSTR targetName)
{
    HKEY set;
    DWORD error = OpenSet(isOfSession, type, FALSE, &set);
    if (error != 0) return error == ERROR_FILE_NOT_FOUND_ ? ERROR_NOT_FOUND_ : error;
    error = (DWORD)RegDeleteValueW(set, targetName);
    RegCloseKey(set);
    return error == ERROR_FILE_NOT_FOUND_ ? ERROR_NOT_FOUND_ : error;
}

/* One value, unsealed. */
static DWORD ReadFromSet(HKEY set, LPCWSTR targetName, BYTE **data, DWORD *dataBytes)
{
    DWORD type = 0, bytes = 0, error;
    BYTE *sealed = NULL;

    error = (DWORD)RegQueryValueExW(set, targetName, NULL, &type, NULL, &bytes);
    while (error == 0 || error == ERROR_MORE_DATA_) {           /* it may grow between the two questions */
        if (sealed != NULL) LocalFree(sealed);
        sealed = (BYTE *)LocalAlloc(0, bytes != 0 ? bytes : 1);
        if (sealed == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
        error = (DWORD)RegQueryValueExW(set, targetName, NULL, &type, sealed, &bytes);
        if (error == 0) {
            error = Unseal(sealed, bytes, data, dataBytes);
            break;
        }
    }
    if (sealed != NULL) LocalFree(sealed);
    return error == ERROR_FILE_NOT_FOUND_ ? ERROR_NOT_FOUND_ : error;
}

DWORD ExCredStorePut(DWORD persist, DWORD type, LPCWSTR targetName, const BYTE *data, DWORD dataBytes)
{
    BOOL isOfSession = persist == CRED_PERSIST_SESSION_;
    DATA_BLOB_ sealed;
    DWORD error;
    HKEY set;

    if (!IsTypeUsable(type)) return ERROR_NO_SUCH_LOGON_SESSION_;
    error = OpenSet(isOfSession, type, TRUE, &set);
    if (error != 0) return error;
    sealed.cbData = 0;
    sealed.pbData = NULL;
    error = Seal(data, dataBytes, &sealed);
    if (error == 0) {
        error = (DWORD)RegSetValueExW(set, targetName, 0, REG_BINARY_, sealed.pbData, sealed.cbData);
        LocalFree(sealed.pbData);
    }
    RegCloseKey(set);
    if (error == 0) DeleteFromSet(!isOfSession, type, targetName);      /* it is in one set only */
    return error;
}

DWORD ExCredStoreGet(DWORD type, LPCWSTR targetName, BYTE **data, DWORD *dataBytes)
{
    DWORD error = ERROR_NOT_FOUND_;
    int set;

    if (!IsTypeUsable(type)) return ERROR_NOT_FOUND_;
    for (set = 0; set < 2 && error == ERROR_NOT_FOUND_; set++) {
        HKEY key;
        error = OpenSet(set == 0, type, FALSE, &key);
        if (error != 0) { error = ERROR_NOT_FOUND_; continue; }
        error = ReadFromSet(key, targetName, data, dataBytes);
        RegCloseKey(key);
    }
    return error;
}

DWORD ExCredStoreDelete(DWORD type, LPCWSTR targetName)
{
    DWORD error;
    if (!IsTypeUsable(type)) return ERROR_NOT_FOUND_;
    error = DeleteFromSet(TRUE, type, targetName);
    return error == ERROR_NOT_FOUND_ ? DeleteFromSet(FALSE, type, targetName) : error;
}

DWORD ExCredStoreVisit(EX_CRED_VISITOR visitor, void *context)
{
    LPWSTR targetName = (LPWSTR)LocalAlloc(0, VALUE_NAME_CHARACTERS * sizeof(WCHAR));
    DWORD error = 0, type, index;
    int set;

    if (targetName == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    for (set = 0; set < 2; set++) {
        for (type = FIRST_TYPE; type <= LAST_TYPE && error == 0; type++) {
            HKEY key;
            if (!IsTypeUsable(type) || OpenSet(set == 0, type, FALSE, &key) != 0) continue;
            for (index = 0; error == 0; index++) {
                DWORD characters = VALUE_NAME_CHARACTERS, dataBytes;
                BYTE *data;
                if (RegEnumValueW(key, index, targetName, &characters, NULL, NULL, NULL, NULL) != 0) break;
                if (ReadFromSet(key, targetName, &data, &dataBytes) != 0) continue;     /* somebody else's seal */
                error = visitor(context, type, targetName, data, dataBytes);
                LocalFree(data);
            }
            RegCloseKey(key);
        }
    }
    LocalFree(targetName);
    return error;
}

DWORD ExCredStoreLongestPersistence(DWORD type)
{
    HKEY hive;
    if (type < CRED_TYPE_GENERIC_ || type > CRED_TYPE_DOMAIN_VISIBLE_PASSWORD_ || !IsTypeUsable(type) ||
        OpenUsersHive(&hive) != 0)
        return 0;
    RegCloseKey(hive);
    return CRED_PERSIST_ENTERPRISE_;
}
