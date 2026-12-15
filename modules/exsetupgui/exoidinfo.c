/*===========================================================================
  exoidinfo.c -- Windows XP SP3's algorithm table entries that Windows 2000's
                 crypt32 lacks, registered through crypt32's own
                 CryptRegisterOIDInfo (see exoidinfo.h for the why).

  THE TEN ENTRIES
  ---------------
  Windows XP SP3's crypt32 (5.131.2600.5512) and Windows 2000 SP4 Rollup 1's
  (5.131.2195.6926) were compared table against table (every CRYPT_OID_INFO
  of the two DLLs). XP SP3 has exactly these ten more, and nothing else
  differs:

    group                  OID                       name           ALG_ID        ExtraInfo
    hash (1)               2.16.840.1.101.3.4.2.1    sha256         CALG_SHA_256  -
                           2.16.840.1.101.3.4.2.2    sha384         CALG_SHA_384  -
                           2.16.840.1.101.3.4.2.3    sha512         CALG_SHA_512  -
    signature (4)          2.16.840.1.101.3.4.2.1    sha256NoSign   CALG_SHA_256  CALG_NO_SIGN
                           2.16.840.1.101.3.4.2.2    sha384NoSign   CALG_SHA_384  CALG_NO_SIGN
                           2.16.840.1.101.3.4.2.3    sha512NoSign   CALG_SHA_512  CALG_NO_SIGN
                           1.2.840.113549.1.1.11     sha256RSA      CALG_SHA_256  CALG_RSA_SIGN, 0, PROV_RSA_AES
                           1.2.840.113549.1.1.12     sha384RSA      CALG_SHA_384  CALG_RSA_SIGN, 0, PROV_RSA_AES
                           1.2.840.113549.1.1.13     sha512RSA      CALG_SHA_512  CALG_RSA_SIGN, 0, PROV_RSA_AES
    RDN attribute (5)      2.5.4.5                   SERIALNUMBER   -             CERT_RDN_PRINTABLE_STRING, 0

  A signature algorithm's ExtraInfo is: the public key ALG_ID, flags, and the
  CryptoAPI provider type to verify with. Windows 2000's
  CryptVerifyCertificateSignatureEx already reads all three exactly as XP
  SP3's does (the two routines are the same code): with no provider given it
  acquires a CRYPT_VERIFYCONTEXT of the entry's provider type --
  PROV_RSA_AES, the only type with SHA-2 (ExAdvapi's on Windows 2000) -- and
  hashes and verifies there. The chain engine calls it that way for every
  certificate it links, so CertGetCertificateChain gains SHA-2 with it.
  SERIALNUMBER is the subject attribute of every Extended Validation
  certificate; CertNameToStr and CertStrToName know it by that name.

  WHERE crypt32 PUTS THEM
  -----------------------
  CryptFindOIDInfo searches, in order: the registered entries flagged
  CRYPT_INSTALL_OID_INFO_BEFORE_FLAG, the compiled-in table (group by group
  for a search across all groups), then the other registered entries -- each
  list in registry order, which is the order of the key names. No key of the
  ten can match a Windows 2000 entry (their OIDs, names, ALG_IDs and
  ALG_ID pairs are all new), so only their order among themselves matters,
  and XP SP3's lookups are reproduced by registering:
    * the hashes and the NoSign entries BEFORE the table: a search by
      CALG_SHA_256 across all groups (group 0) then finds "sha256" (XP: the
      hash group is searched first) and in the signature group
      "sha256NoSign" (XP: it precedes sha256RSA there), and a search by the
      OID 2.16.840.1.101.3.4.2.1 across all groups finds the hash
      ("...2.1!1" sorts before "...2.1!4"; CertAlgIdToOID and CertOIDToAlgId
      search group by group and find XP's entries either way);
    * the RSA signatures and SERIALNUMBER after it.

  Freestanding C (no C runtime), like the rest of the installer. crypt32 is
  loaded by name from the system folder, as Windows 2000 has it.
===========================================================================*/
#include "excore.h"
#include "exoidinfo.h"

typedef HANDLE       HKEY;
typedef unsigned int ALG_ID;

__declspec(dllimport) HANDLE  WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, LPCSTR name);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HANDLE module);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                      BYTE *data, DWORD *dataBytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

#define HKEY_LOCAL_MACHINE   ((HKEY)(ULONG_PTR)0x80000002u)
#define KEY_READ             0x00020019u
#define REG_SZ               1u
#define REG_BINARY           3u
#define REG_DWORD            4u
#define ERROR_FILE_NOT_FOUND 2L

/*---------------------------------------------------------------------------
  wincrypt.h
---------------------------------------------------------------------------*/
#define CRYPT_HASH_ALG_OID_GROUP_ID          1u
#define CRYPT_SIGN_ALG_OID_GROUP_ID          4u
#define CRYPT_RDN_ATTR_OID_GROUP_ID          5u
#define CRYPT_INSTALL_OID_INFO_BEFORE_FLAG   1u

#define CALG_SHA_256                         0x0000800Cu
#define CALG_SHA_384                         0x0000800Du
#define CALG_SHA_512                         0x0000800Eu
#define CALG_RSA_SIGN                        0x00002400u
#define CALG_NO_SIGN                         0x00002000u
#define PROV_RSA_AES                         24u
#define CERT_RDN_PRINTABLE_STRING            4u

typedef struct _EXOID_DATA_BLOB {
    DWORD cbData;
    BYTE *pbData;
} EXOID_DATA_BLOB;

typedef struct _CRYPT_OID_INFO {          /* the Windows 2000 / XP layout, 28 bytes */
    DWORD           cbSize;
    LPCSTR          pszOID;
    LPCWSTR         pwszName;
    DWORD           dwGroupId;
    DWORD           dwValue;              /* union: Algid, dwLength */
    EXOID_DATA_BLOB ExtraInfo;
} CRYPT_OID_INFO;

typedef BOOL (WINAPI *PFN_CryptRegisterOIDInfo)(const CRYPT_OID_INFO *info, DWORD flags);
typedef BOOL (WINAPI *PFN_CryptUnregisterOIDInfo)(const CRYPT_OID_INFO *info);

/* Where CryptRegisterOIDInfo files the entries (crypt32 writes there itself,
   through CryptSetOIDFunctionValue; only read here, to see what is there). */
static const WCHAR kFindOidInfoKey[] =
    L"SOFTWARE\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptDllFindOIDInfo\\";

/*---------------------------------------------------------------------------
  Windows XP SP3's ten entries (see the table above).
---------------------------------------------------------------------------*/
/* ExtraInfo of the RSA signatures: public key RSA, no flags, verified
   through a PROV_RSA_AES context. */
static const DWORD kRsaSignatureThroughAesProvider[3] = { CALG_RSA_SIGN, 0, PROV_RSA_AES };
/* ExtraInfo of the "NoSign" entries: a bare hash, no public key algorithm. */
static const DWORD kNoSignature[1] = { CALG_NO_SIGN };
/* ExtraInfo of SERIALNUMBER: the value types it takes, 0-terminated. */
static const DWORD kPrintableStringOnly[2] = { CERT_RDN_PRINTABLE_STRING, 0 };

typedef struct _EXOID_ENTRY {
    const char  *oid;
    DWORD        groupId;
    const WCHAR *name;
    const char  *displayName;             /* the same, for the ASCII setup log */
    DWORD        algorithm;               /* ALG_ID, 0 for none                */
    const DWORD *extraInfo;               /* NULL for none                     */
    DWORD        extraInfoBytes;
    DWORD        registerFlags;           /* CRYPT_INSTALL_OID_INFO_BEFORE_FLAG or 0 */
} EXOID_ENTRY;

static const EXOID_ENTRY kXpEntries[EXOID_ENTRY_COUNT] = {
    { "2.16.840.1.101.3.4.2.1", CRYPT_HASH_ALG_OID_GROUP_ID, L"sha256", "sha256", CALG_SHA_256,
      NULL, 0, CRYPT_INSTALL_OID_INFO_BEFORE_FLAG },
    { "2.16.840.1.101.3.4.2.2", CRYPT_HASH_ALG_OID_GROUP_ID, L"sha384", "sha384", CALG_SHA_384,
      NULL, 0, CRYPT_INSTALL_OID_INFO_BEFORE_FLAG },
    { "2.16.840.1.101.3.4.2.3", CRYPT_HASH_ALG_OID_GROUP_ID, L"sha512", "sha512", CALG_SHA_512,
      NULL, 0, CRYPT_INSTALL_OID_INFO_BEFORE_FLAG },
    { "2.16.840.1.101.3.4.2.1", CRYPT_SIGN_ALG_OID_GROUP_ID, L"sha256NoSign", "sha256NoSign", CALG_SHA_256,
      kNoSignature, sizeof(kNoSignature), CRYPT_INSTALL_OID_INFO_BEFORE_FLAG },
    { "2.16.840.1.101.3.4.2.2", CRYPT_SIGN_ALG_OID_GROUP_ID, L"sha384NoSign", "sha384NoSign", CALG_SHA_384,
      kNoSignature, sizeof(kNoSignature), CRYPT_INSTALL_OID_INFO_BEFORE_FLAG },
    { "2.16.840.1.101.3.4.2.3", CRYPT_SIGN_ALG_OID_GROUP_ID, L"sha512NoSign", "sha512NoSign", CALG_SHA_512,
      kNoSignature, sizeof(kNoSignature), CRYPT_INSTALL_OID_INFO_BEFORE_FLAG },
    { "1.2.840.113549.1.1.11", CRYPT_SIGN_ALG_OID_GROUP_ID, L"sha256RSA", "sha256RSA", CALG_SHA_256,
      kRsaSignatureThroughAesProvider, sizeof(kRsaSignatureThroughAesProvider), 0 },
    { "1.2.840.113549.1.1.12", CRYPT_SIGN_ALG_OID_GROUP_ID, L"sha384RSA", "sha384RSA", CALG_SHA_384,
      kRsaSignatureThroughAesProvider, sizeof(kRsaSignatureThroughAesProvider), 0 },
    { "1.2.840.113549.1.1.13", CRYPT_SIGN_ALG_OID_GROUP_ID, L"sha512RSA", "sha512RSA", CALG_SHA_512,
      kRsaSignatureThroughAesProvider, sizeof(kRsaSignatureThroughAesProvider), 0 },
    { "2.5.4.5", CRYPT_RDN_ATTR_OID_GROUP_ID, L"SERIALNUMBER", "SERIALNUMBER", 0,
      kPrintableStringOnly, sizeof(kPrintableStringOnly), 0 },
};

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static const EXOID_ENTRY *EntryAt(unsigned int index)
{
    return index < EXOID_ENTRY_COUNT ? &kXpEntries[index] : NULL;
}

static BOOL SameBytes(const BYTE *first, const BYTE *second, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++) if (first[i] != second[i]) return FALSE;
    return TRUE;
}

static void FillOidInfo(const EXOID_ENTRY *entry, CRYPT_OID_INFO *info)
{
    info->cbSize = sizeof(*info);
    info->pszOID = entry->oid;
    info->pwszName = entry->name;
    info->dwGroupId = entry->groupId;
    info->dwValue = entry->algorithm;
    info->ExtraInfo.cbData = entry->extraInfoBytes;
    info->ExtraInfo.pbData = (BYTE *)entry->extraInfo;
}

BOOL ExOidEntryKeyName(unsigned int index, WCHAR *keyName, unsigned int capacity)
{
    const EXOID_ENTRY *entry = EntryAt(index);
    char group[12];
    unsigned int length = 0, i, digits = 0;
    DWORD value;

    if (entry == NULL || keyName == NULL || capacity == 0) return FALSE;
    for (i = 0; entry->oid[i] != 0; i++) {
        if (length + 1 >= capacity) return FALSE;
        keyName[length++] = (WCHAR)entry->oid[i];
    }
    value = entry->groupId;                       /* crypt32 writes it with _ltoa(..., 10) */
    do { group[digits++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    if (length + 1 + digits + 1 > capacity) return FALSE;
    keyName[length++] = L'!';
    while (digits != 0) keyName[length++] = (WCHAR)group[--digits];
    keyName[length] = 0;
    return TRUE;
}

const char *ExOidEntryDisplayName(unsigned int index)
{
    const EXOID_ENTRY *entry = EntryAt(index);
    return entry != NULL ? entry->displayName : NULL;
}

/* Open the entry's registration key for reading; FALSE when there is none. */
static BOOL OpenEntryKey(unsigned int index, HKEY *key)
{
    static WCHAR path[sizeof(kFindOidInfoKey) / sizeof(WCHAR) + EXOID_KEY_NAME_CAPACITY];
    unsigned int length = 0, i;
    for (i = 0; kFindOidInfoKey[i] != 0; i++) path[length++] = kFindOidInfoKey[i];
    if (!ExOidEntryKeyName(index, path + length, EXOID_KEY_NAME_CAPACITY)) return FALSE;
    return RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, key) == 0;
}

BOOL ExOidEntryIsRegistered(unsigned int index)
{
    HKEY key;
    if (!OpenEntryKey(index, &key)) return FALSE;
    RegCloseKey(key);
    return TRUE;
}

/* TRUE when the value is absent and `expectedBytes` is 0, or present with
   exactly that type and those bytes. CryptRegisterOIDInfo writes no value
   for a missing name, a zero ALG_ID, empty ExtraInfo or zero flags. */
static BOOL ValueIs(HKEY key, const WCHAR *name, DWORD expectedType, const BYTE *expected, DWORD expectedBytes)
{
    BYTE data[64];
    DWORD type = 0, bytes = sizeof(data);
    LONG status = RegQueryValueExW(key, name, NULL, &type, data, &bytes);
    if (expectedBytes == 0) return status == ERROR_FILE_NOT_FOUND;
    return status == 0 && type == expectedType && bytes == expectedBytes && SameBytes(data, expected, bytes);
}

BOOL ExOidEntryIsXps(unsigned int index)
{
    const EXOID_ENTRY *entry = EntryAt(index);
    HKEY key;
    DWORD nameBytes = 0;
    BOOL same;

    if (entry == NULL || !OpenEntryKey(index, &key)) return FALSE;
    while (entry->name[nameBytes / sizeof(WCHAR)] != 0) nameBytes += sizeof(WCHAR);
    nameBytes += sizeof(WCHAR);                   /* with its NUL, as written */
    same = ValueIs(key, L"Name", REG_SZ, (const BYTE *)entry->name, nameBytes) &&
           ValueIs(key, L"Algid", REG_DWORD, (const BYTE *)&entry->algorithm,
                   entry->algorithm != 0 ? sizeof(DWORD) : 0) &&
           ValueIs(key, L"ExtraInfo", REG_BINARY, (const BYTE *)entry->extraInfo, entry->extraInfoBytes) &&
           ValueIs(key, L"Flags", REG_DWORD, (const BYTE *)&entry->registerFlags,
                   entry->registerFlags != 0 ? sizeof(DWORD) : 0);
    RegCloseKey(key);
    return same;
}

BOOL ExOidEntryRegister(unsigned int index)
{
    const EXOID_ENTRY *entry = EntryAt(index);
    CRYPT_OID_INFO info;
    PFN_CryptRegisterOIDInfo registerOidInfo;
    PFN_CryptUnregisterOIDInfo unregisterOidInfo;
    HANDLE crypt32;
    BOOL registered = FALSE;

    if (entry == NULL) return FALSE;
    crypt32 = LoadLibraryW(L"crypt32.dll");
    if (crypt32 == NULL) return FALSE;
    registerOidInfo = (PFN_CryptRegisterOIDInfo)GetProcAddress(crypt32, "CryptRegisterOIDInfo");
    unregisterOidInfo = (PFN_CryptUnregisterOIDInfo)GetProcAddress(crypt32, "CryptUnregisterOIDInfo");
    if (registerOidInfo != NULL && unregisterOidInfo != NULL) {
        FillOidInfo(entry, &info);
        /* CryptRegisterOIDInfo writes values into the key and leaves any
           other value there, so an earlier registration goes first: what is
           left is exactly XP's entry. */
        if (ExOidEntryIsRegistered(index)) unregisterOidInfo(&info);
        registered = registerOidInfo(&info, entry->registerFlags);
    }
    FreeLibrary(crypt32);
    return registered && ExOidEntryIsXps(index);
}

BOOL ExOidEntryUnregister(unsigned int index)
{
    const EXOID_ENTRY *entry = EntryAt(index);
    CRYPT_OID_INFO info;
    PFN_CryptUnregisterOIDInfo unregisterOidInfo;
    HANDLE crypt32;

    if (entry == NULL) return FALSE;
    if (!ExOidEntryIsRegistered(index)) return TRUE;
    crypt32 = LoadLibraryW(L"crypt32.dll");
    if (crypt32 == NULL) return FALSE;
    unregisterOidInfo = (PFN_CryptUnregisterOIDInfo)GetProcAddress(crypt32, "CryptUnregisterOIDInfo");
    if (unregisterOidInfo != NULL) {
        FillOidInfo(entry, &info);
        unregisterOidInfo(&info);
    }
    FreeLibrary(crypt32);
    return !ExOidEntryIsRegistered(index);
}
