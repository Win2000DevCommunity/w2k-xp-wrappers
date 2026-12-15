/*===========================================================================
  certsha2test.c -- on-target test of Windows XP SP3's SHA-2 certificate
                    signatures in crypt32 (CERTSHA2.EXE).

  Windows XP SP3 taught crypt32 the SHA-2 family: the signature algorithms
  sha256RSA, sha384RSA and sha512RSA (1.2.840.113549.1.1.11 to .13) and the
  hashes sha256, sha384 and sha512 (2.16.840.1.101.3.4.2.1 to .3). Every
  certificate a web site serves today is signed that way, and programs check
  them through crypt32: Chromium -- Steam's web browser -- builds the chain
  with CertGetCertificateChain and judges it with
  CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL). Windows 2000's
  crypt32 knows the SHA-1 family only, so on it every such chain has
  CERT_TRUST_IS_NOT_SIGNATURE_VALID and no secure page opens. Its signature
  code is XP SP3's; what it lacks is ten entries of XP SP3's algorithm table,
  which ExWrapper's installer registers with crypt32
  (modules/exsetupgui/exoidinfo.c) -- crypt32 then verifies through the
  PROV_RSA_AES provider of the augmented advapi32 (ExAdvapi).

  This program checks crypt32 as a program sees it, by name, for SHA-1 (the
  control, which Windows 2000 always verified) and for each SHA-2 hash:
    * the OID table: CryptFindOIDInfo finds the signature algorithm by OID,
      by its two ALG_IDs and the hash algorithm by OID, by ALG_ID and by
      name, with Windows XP's names and ALG_IDs -- and, where several entries
      share a key, the one XP finds: by ALG_ID across all groups the hash
      (CertAlgIdToOID's answer), by ALG_ID in the signature group XP's first
      (sha1RSA for SHA-1, the "NoSign" entry for SHA-2), by the hash OID
      across all groups the hash; CertOIDToAlgId gives the signature's hash;
      and the X.500 SERIALNUMBER attribute (Extended Validation
      certificates' subjects) is known by that name, both ways;
    * one signature: CryptVerifyCertificateSignature and
      CryptVerifyCertificateSignatureEx accept the server certificate signed
      by its root, and the self-signed root; a damaged signature and the
      wrong key are refused with NTE_BAD_SIGNATURE, as on XP, so nothing is
      waved through;
    * the hashes: CryptHashCertificate with the hash's ALG_ID and
      CryptHashToBeSigned (which takes the hash from the signature
      algorithm) give the right digest through a PROV_RSA_AES context; with
      no context crypt32 uses its default PROV_RSA_FULL one, which has no
      SHA-2, so there XP SP3 itself refuses the SHA-2 hashes with
      NTE_BAD_ALGID -- and so must Windows 2000 (SHA-1 works both ways);
    * a whole chain: CertGetCertificateChain builds server certificate ->
      root with no error but the untrusted root (the test root is not
      installed anywhere), and the SSL policy accepts it once an unknown root
      is allowed, refuses it without that, and refuses another server name.

  The certificates are in certsha2_data.h, made by
  test/host/make_sha2_test_certs.py (public data only). The chain is judged
  at a fixed time inside their validity, and never fetches anything from
  the network (CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL), so the result does not
  depend on the machine's clock, network or language edition.

  Results go to the console and to COM1, one "CERTSHA2: PASS|FAIL <check>"
  line each (with what crypt32 returned when it fails), a few
  "CERTSHA2: INFO" lines with the OID table entries as found, then
  "CERTSHA2: RESULT pass=<n> fail=<m>". The exit code is the number of
  failures.
===========================================================================*/
#include "excore.h"
#include "certsha2_data.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

#define GENERIC_WRITE                0x40000000UL
#define OPEN_EXISTING                3UL

/*---------------------------------------------------------------------------
  wincrypt.h, as far as this test needs it (the Windows 2000 / XP layouts).
---------------------------------------------------------------------------*/
typedef unsigned int ALG_ID;
typedef PVOID        HCERTSTORE;

#define X509_ASN_ENCODING                         0x00000001UL
#define PKCS_7_ASN_ENCODING                       0x00010000UL
#define CERT_STORE_PROV_MEMORY                    ((LPCSTR)(ULONG_PTR)2)
#define CERT_STORE_ADD_ALWAYS                     4UL

#define CRYPT_OID_INFO_OID_KEY                    1UL
#define CRYPT_OID_INFO_NAME_KEY                   2UL
#define CRYPT_OID_INFO_ALGID_KEY                  3UL
#define CRYPT_OID_INFO_SIGN_KEY                   4UL
#define CRYPT_HASH_ALG_OID_GROUP_ID               1UL
#define CRYPT_SIGN_ALG_OID_GROUP_ID               4UL
#define CRYPT_RDN_ATTR_OID_GROUP_ID               5UL
#define CERT_X500_NAME_STR                        3UL
#define CERT_RDN_PRINTABLE_STRING                 4UL

#define CALG_SHA1                                 0x8004U
#define CALG_SHA_256                              0x800CU
#define CALG_SHA_384                              0x800DU
#define CALG_SHA_512                              0x800EU
#define CALG_RSA_SIGN                             0x2400U

#define CRYPT_VERIFY_CERT_SIGN_SUBJECT_BLOB       1UL
#define CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT       2UL
#define CRYPT_VERIFY_CERT_SIGN_ISSUER_PUBKEY      1UL
#define CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT        2UL

#define CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL       0x80000000UL
#define CERT_TRUST_IS_NOT_SIGNATURE_VALID         0x00000008UL
#define CERT_TRUST_IS_UNTRUSTED_ROOT              0x00000020UL
#define USAGE_MATCH_TYPE_AND                      0UL
#define CERT_CHAIN_POLICY_SSL                     ((LPCSTR)(ULONG_PTR)4)
#define CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG   0x00000010UL
#define AUTHTYPE_SERVER                           2UL

#define PROV_RSA_AES                              24UL
#define CRYPT_VERIFYCONTEXT                       0xF0000000UL

#define NTE_BAD_ALGID                             0x80090008UL
#define NTE_BAD_SIGNATURE                         0x80090006UL
#define CERT_E_UNTRUSTEDROOT                      0x800B0109UL
#define CERT_E_CN_NO_MATCH                        0x800B010FUL

typedef struct _CRYPTOAPI_BLOB {
    DWORD cbData;
    BYTE *pbData;
} CRYPT_DATA_BLOB, CRYPT_INTEGER_BLOB, CERT_NAME_BLOB, CRYPT_OBJID_BLOB;

typedef struct _CRYPT_BIT_BLOB {
    DWORD cbData;
    BYTE *pbData;
    DWORD cUnusedBits;
} CRYPT_BIT_BLOB;

typedef struct _CRYPT_ALGORITHM_IDENTIFIER {
    LPSTR            pszObjId;
    CRYPT_OBJID_BLOB Parameters;
} CRYPT_ALGORITHM_IDENTIFIER;

typedef struct _CERT_PUBLIC_KEY_INFO {
    CRYPT_ALGORITHM_IDENTIFIER Algorithm;
    CRYPT_BIT_BLOB             PublicKey;
} CERT_PUBLIC_KEY_INFO;

typedef struct _CERT_INFO {
    DWORD                      dwVersion;
    CRYPT_INTEGER_BLOB         SerialNumber;
    CRYPT_ALGORITHM_IDENTIFIER SignatureAlgorithm;
    CERT_NAME_BLOB             Issuer;
    FILETIME                   NotBefore;
    FILETIME                   NotAfter;
    CERT_NAME_BLOB             Subject;
    CERT_PUBLIC_KEY_INFO       SubjectPublicKeyInfo;
    CRYPT_BIT_BLOB             IssuerUniqueId;
    CRYPT_BIT_BLOB             SubjectUniqueId;
    DWORD                      cExtension;
    PVOID                      rgExtension;
} CERT_INFO;

typedef struct _CERT_CONTEXT {
    DWORD      dwCertEncodingType;
    BYTE      *pbCertEncoded;
    DWORD      cbCertEncoded;
    CERT_INFO *pCertInfo;
    HCERTSTORE hCertStore;
} CERT_CONTEXT;
typedef const CERT_CONTEXT *PCCERT_CONTEXT;

typedef struct _CRYPT_OID_INFO {
    DWORD           cbSize;
    LPCSTR          pszOID;
    LPCWSTR         pwszName;
    DWORD           dwGroupId;
    ALG_ID          Algid;               /* union with dwValue and dwLength */
    CRYPT_DATA_BLOB ExtraInfo;
} CRYPT_OID_INFO;
typedef const CRYPT_OID_INFO *PCCRYPT_OID_INFO;

typedef struct _CERT_TRUST_STATUS {
    DWORD dwErrorStatus;
    DWORD dwInfoStatus;
} CERT_TRUST_STATUS;

typedef struct _CERT_CHAIN_ELEMENT {
    DWORD             cbSize;
    PCCERT_CONTEXT    pCertContext;
    CERT_TRUST_STATUS TrustStatus;
    PVOID             pRevocationInfo;
    PVOID             pIssuanceUsage;
    PVOID             pApplicationUsage;
    LPCWSTR           pwszExtendedErrorInfo;
} CERT_CHAIN_ELEMENT;

typedef struct _CERT_SIMPLE_CHAIN {
    DWORD                cbSize;
    CERT_TRUST_STATUS    TrustStatus;
    DWORD                cElement;
    CERT_CHAIN_ELEMENT **rgpElement;
    PVOID                pTrustListInfo;
    BOOL                 fHasRevocationFreshnessTime;
    DWORD                dwRevocationFreshnessTime;
} CERT_SIMPLE_CHAIN;

typedef struct _CERT_CHAIN_CONTEXT {
    DWORD               cbSize;
    CERT_TRUST_STATUS   TrustStatus;
    DWORD               cChain;
    CERT_SIMPLE_CHAIN **rgpChain;
    DWORD               cLowerQualityChainContext;
    PVOID               rgpLowerQualityChainContext;
    BOOL                fHasRevocationFreshnessTime;
    DWORD               dwRevocationFreshnessTime;
} CERT_CHAIN_CONTEXT;
typedef const CERT_CHAIN_CONTEXT *PCCERT_CHAIN_CONTEXT;

typedef struct _CERT_ENHKEY_USAGE {
    DWORD  cUsageIdentifier;
    LPSTR *rgpszUsageIdentifier;
} CERT_ENHKEY_USAGE;

typedef struct _CERT_USAGE_MATCH {
    DWORD             dwType;
    CERT_ENHKEY_USAGE Usage;
} CERT_USAGE_MATCH;

typedef struct _CERT_CHAIN_PARA {         /* the Windows 2000 layout, which XP accepts */
    DWORD            cbSize;
    CERT_USAGE_MATCH RequestedUsage;
} CERT_CHAIN_PARA;

typedef struct _CERT_CHAIN_POLICY_PARA {
    DWORD cbSize;
    DWORD dwFlags;
    PVOID pvExtraPolicyPara;
} CERT_CHAIN_POLICY_PARA;

typedef struct _CERT_CHAIN_POLICY_STATUS {
    DWORD cbSize;
    DWORD dwError;
    LONG  lChainIndex;
    LONG  lElementIndex;
    PVOID pvExtraPolicyStatus;
} CERT_CHAIN_POLICY_STATUS;

typedef struct _SSL_EXTRA_CERT_CHAIN_POLICY_PARA {
    DWORD  cbSize;
    DWORD  dwAuthType;
    DWORD  fdwChecks;
    LPWSTR pwszServerName;
} SSL_EXTRA_CERT_CHAIN_POLICY_PARA;

typedef PCCRYPT_OID_INFO (WINAPI *PFN_CryptFindOIDInfo)(DWORD keyType, PVOID key, DWORD groupId);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertCreateCertificateContext)(DWORD encodingType, const BYTE *encoded,
                                                                   DWORD encodedSize);
typedef BOOL (WINAPI *PFN_CertFreeCertificateContext)(PCCERT_CONTEXT certificate);
typedef LPCSTR (WINAPI *PFN_CertAlgIdToOID)(DWORD algorithm);
typedef DWORD (WINAPI *PFN_CertOIDToAlgId)(LPCSTR oid);
typedef BOOL (WINAPI *PFN_CertStrToNameW)(DWORD encodingType, LPCWSTR text, DWORD stringType, PVOID reserved,
                                          BYTE *encoded, DWORD *encodedSize, LPCWSTR *errorAt);
typedef DWORD (WINAPI *PFN_CertNameToStrW)(DWORD encodingType, CERT_NAME_BLOB *name, DWORD stringType,
                                           LPWSTR text, DWORD textCapacity);
typedef BOOL (WINAPI *PFN_CryptVerifyCertificateSignature)(ULONG_PTR provider, DWORD encodingType,
                                                           const BYTE *encoded, DWORD encodedSize,
                                                           CERT_PUBLIC_KEY_INFO *publicKey);
typedef BOOL (WINAPI *PFN_CryptVerifyCertificateSignatureEx)(ULONG_PTR provider, DWORD encodingType,
                                                             DWORD subjectType, PVOID subject,
                                                             DWORD issuerType, PVOID issuer,
                                                             DWORD flags, PVOID reserved);
typedef BOOL (WINAPI *PFN_CryptHashCertificate)(ULONG_PTR provider, ALG_ID algorithm, DWORD flags,
                                                const BYTE *encoded, DWORD encodedSize,
                                                BYTE *hash, DWORD *hashSize);
typedef BOOL (WINAPI *PFN_CryptHashToBeSigned)(ULONG_PTR provider, DWORD encodingType,
                                               const BYTE *encoded, DWORD encodedSize,
                                               BYTE *hash, DWORD *hashSize);
typedef HCERTSTORE (WINAPI *PFN_CertOpenStore)(LPCSTR provider, DWORD encodingType, ULONG_PTR cryptProvider,
                                               DWORD flags, const void *parameter);
typedef BOOL (WINAPI *PFN_CertCloseStore)(HCERTSTORE store, DWORD flags);
typedef BOOL (WINAPI *PFN_CertAddEncodedCertificateToStore)(HCERTSTORE store, DWORD encodingType,
                                                            const BYTE *encoded, DWORD encodedSize,
                                                            DWORD disposition, PCCERT_CONTEXT *added);
typedef BOOL (WINAPI *PFN_CertGetCertificateChain)(PVOID engine, PCCERT_CONTEXT certificate, FILETIME *time,
                                                   HCERTSTORE additionalStore, CERT_CHAIN_PARA *parameters,
                                                   DWORD flags, PVOID reserved, PCCERT_CHAIN_CONTEXT *chain);
typedef VOID (WINAPI *PFN_CertFreeCertificateChain)(PCCERT_CHAIN_CONTEXT chain);
typedef BOOL (WINAPI *PFN_CertVerifyCertificateChainPolicy)(LPCSTR policy, PCCERT_CHAIN_CONTEXT chain,
                                                            CERT_CHAIN_POLICY_PARA *parameters,
                                                            CERT_CHAIN_POLICY_STATUS *status);

typedef BOOL (WINAPI *PFN_CryptAcquireContextW)(ULONG_PTR *provider, LPCWSTR container, LPCWSTR providerName,
                                                DWORD providerType, DWORD flags);
typedef BOOL (WINAPI *PFN_CryptReleaseContext)(ULONG_PTR provider, DWORD flags);

/* The crypt32 routines this test calls, looked up by name. */
typedef struct _CRYPT32_ROUTINES {
    PFN_CryptFindOIDInfo                  findOidInfo;
    PFN_CertAlgIdToOID                    algIdToOid;
    PFN_CertOIDToAlgId                    oidToAlgId;
    PFN_CertStrToNameW                    stringToName;
    PFN_CertNameToStrW                    nameToString;
    PFN_CertCreateCertificateContext      createCertificate;
    PFN_CertFreeCertificateContext        freeCertificate;
    PFN_CryptVerifyCertificateSignature   verifySignature;
    PFN_CryptVerifyCertificateSignatureEx verifySignatureEx;
    PFN_CryptHashCertificate              hashCertificate;
    PFN_CryptHashToBeSigned               hashToBeSigned;
    PFN_CertOpenStore                     openStore;
    PFN_CertCloseStore                    closeStore;
    PFN_CertAddEncodedCertificateToStore  addEncodedCertificate;
    PFN_CertGetCertificateChain           getChain;
    PFN_CertFreeCertificateChain          freeChain;
    PFN_CertVerifyCertificateChainPolicy  verifyChainPolicy;
    ULONG_PTR                             aesProvider;   /* a PROV_RSA_AES verification context, or 0 */
} CRYPT32_ROUTINES;

/*---------------------------------------------------------------------------
  What Windows XP SP3's crypt32 has for each hash this test covers.
---------------------------------------------------------------------------*/
typedef struct _HASH_EXPECTATION {
    const char  *hashName;              /* as in certsha2_data.h */
    const char  *signatureOid;          /* <hash>RSA */
    const WCHAR *signatureName;
    const char  *hashOid;
    const WCHAR *hashOidName;
    ALG_ID       hashAlgorithm;
    const char  *firstSignatureOid;     /* the signature group's first entry with this hash ALG_ID */
    const WCHAR *firstSignatureName;
} HASH_EXPECTATION;

static const WCHAR kNameSha1Rsa[]   = { 's','h','a','1','R','S','A', 0 };
static const WCHAR kNameSha256Rsa[] = { 's','h','a','2','5','6','R','S','A', 0 };
static const WCHAR kNameSha384Rsa[] = { 's','h','a','3','8','4','R','S','A', 0 };
static const WCHAR kNameSha512Rsa[] = { 's','h','a','5','1','2','R','S','A', 0 };
static const WCHAR kNameSha1[]      = { 's','h','a','1', 0 };
static const WCHAR kNameSha256[]    = { 's','h','a','2','5','6', 0 };
static const WCHAR kNameSha384[]    = { 's','h','a','3','8','4', 0 };
static const WCHAR kNameSha512[]    = { 's','h','a','5','1','2', 0 };
static const WCHAR kNameSha256NoSign[] = { 's','h','a','2','5','6','N','o','S','i','g','n', 0 };
static const WCHAR kNameSha384NoSign[] = { 's','h','a','3','8','4','N','o','S','i','g','n', 0 };
static const WCHAR kNameSha512NoSign[] = { 's','h','a','5','1','2','N','o','S','i','g','n', 0 };

static const HASH_EXPECTATION kExpectations[] = {
    { "sha1",   "1.2.840.113549.1.1.5",  kNameSha1Rsa,   "1.3.14.3.2.26",          kNameSha1,   CALG_SHA1,
      "1.2.840.113549.1.1.5",   kNameSha1Rsa },
    { "sha256", "1.2.840.113549.1.1.11", kNameSha256Rsa, "2.16.840.1.101.3.4.2.1", kNameSha256, CALG_SHA_256,
      "2.16.840.1.101.3.4.2.1", kNameSha256NoSign },
    { "sha384", "1.2.840.113549.1.1.12", kNameSha384Rsa, "2.16.840.1.101.3.4.2.2", kNameSha384, CALG_SHA_384,
      "2.16.840.1.101.3.4.2.2", kNameSha384NoSign },
    { "sha512", "1.2.840.113549.1.1.13", kNameSha512Rsa, "2.16.840.1.101.3.4.2.3", kNameSha512, CALG_SHA_512,
      "2.16.840.1.101.3.4.2.3", kNameSha512NoSign },
};
#define HASH_COUNT (sizeof(kExpectations) / sizeof(kExpectations[0]))

/* The moment the chains are judged at: 2025-01-01 00:00 UTC, inside the
   test certificates' 2020-2045 validity. */
#define CHAIN_TIME_LOW   0x19BA4000UL
#define CHAIN_TIME_HIGH  0x01DB5BE0UL

/* The extended key usage a web browser asks for: server authentication. */
static char g_serverAuthUsage[] = "1.3.6.1.5.5.7.3.1";

static WCHAR g_serverName[] = { 's','t','o','r','e','.','e','x','a','m','p','l','e','.','t','e','s','t', 0 };
static WCHAR g_otherServerName[] = { 'o','t','h','e','r','.','e','x','a','m','p','l','e','.','t','e','s','t', 0 };

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

/* Writes a short wide text (an OID name, ASCII in every language edition). */
static void EmitWide(const WCHAR *text)
{
    char narrow[64];
    int i = 0;
    if (text == NULL) { Emit("(none)"); return; }
    while (text[i] != 0 && i < (int)sizeof(narrow) - 1) { narrow[i] = (char)(text[i] < 0x80 ? text[i] : '?'); i++; }
    narrow[i] = 0;
    Emit(narrow);
}

/* "CERTSHA2: PASS|FAIL <check>-<hash>"; the caller adds any detail and the
   line end with EndVerdict. */
static void Verdict(BOOL passed, const char *check, const char *hashName)
{
    Emit(passed ? "CERTSHA2: PASS " : "CERTSHA2: FAIL ");
    Emit(check);
    if (hashName != NULL) { Emit("-"); Emit(hashName); }
    if (passed) g_passed++; else g_failed++;
}

static void EndVerdict(void)
{
    Emit("\r\n");
}

/* A whole verdict line; a failure also shows GetLastError's value. */
static void Report(BOOL passed, const char *check, const char *hashName, DWORD lastError)
{
    Verdict(passed, check, hashName);
    if (!passed) { Emit(" lasterror="); EmitHex(lastError); }
    EndVerdict();
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static BOOL SameBytes(const BYTE *first, const BYTE *second, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++) if (first[i] != second[i]) return FALSE;
    return TRUE;
}

static BOOL SameText(const char *first, const char *second)
{
    DWORD i = 0;
    if (first == NULL || second == NULL) return FALSE;
    while (first[i] != 0 && first[i] == second[i]) i++;
    return first[i] == second[i];
}

static BOOL SameWideText(const WCHAR *first, const WCHAR *second)
{
    DWORD i = 0;
    if (first == NULL || second == NULL) return FALSE;
    while (first[i] != 0 && first[i] == second[i]) i++;
    return first[i] == second[i];
}

static void CopyBytes(BYTE *destination, const BYTE *source, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++) destination[i] = source[i];
}

/* One "CERTSHA2: INFO" line with an OID table entry as crypt32 has it. */
static void ShowOidInfo(const char *what, PCCRYPT_OID_INFO info)
{
    DWORD extraWords, i;
    Emit("CERTSHA2: INFO ");
    Emit(what);
    if (info == NULL) { Emit(" not found\r\n"); return; }
    Emit(" oid=");
    Emit(info->pszOID != NULL ? info->pszOID : "(none)");
    Emit(" name=");
    EmitWide(info->pwszName);
    Emit(" algid=");
    EmitHex(info->Algid);
    Emit(" extra=");
    extraWords = info->ExtraInfo.pbData != NULL ? info->ExtraInfo.cbData / sizeof(DWORD) : 0;
    EmitDecimal(info->ExtraInfo.cbData);
    for (i = 0; i < extraWords && i < 4; i++) {
        Emit(i == 0 ? ":" : ",");
        EmitHex(((const DWORD *)info->ExtraInfo.pbData)[i]);
    }
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  The OID table.
---------------------------------------------------------------------------*/
static void CheckOidTable(const CRYPT32_ROUTINES *crypt32, const HASH_EXPECTATION *expected)
{
    PCCRYPT_OID_INFO info;
    ALG_ID algorithms[2];
    char what[40];
    DWORD i, length;
    BOOL ok;

    /* The signature algorithm by OID: XP's name, the hash ALG_ID, and an
       RSA signature key (ExtraInfo DWORD 0). */
    info = crypt32->findOidInfo(CRYPT_OID_INFO_OID_KEY, (PVOID)expected->signatureOid, CRYPT_SIGN_ALG_OID_GROUP_ID);
    for (length = 0; expected->hashName[length] != 0 && length < 20; length++) what[length] = expected->hashName[length];
    for (i = 0; "RSA-signature"[i] != 0; i++) what[length + i] = "RSA-signature"[i];
    what[length + i] = 0;
    ShowOidInfo(what, info);
    Verdict(info != NULL && SameText(info->pszOID, expected->signatureOid) &&
            SameWideText(info->pwszName, expected->signatureName) && info->Algid == expected->hashAlgorithm &&
            info->ExtraInfo.cbData >= sizeof(DWORD) && info->ExtraInfo.pbData != NULL &&
            ((const DWORD *)info->ExtraInfo.pbData)[0] == CALG_RSA_SIGN,
            "oid-signature-algorithm", expected->hashName);
    EndVerdict();

    /* ... and by its two ALG_IDs (hash, public key), as CryptSignCertificate
       and the message functions look it up. */
    algorithms[0] = expected->hashAlgorithm;
    algorithms[1] = CALG_RSA_SIGN;
    info = crypt32->findOidInfo(CRYPT_OID_INFO_SIGN_KEY, algorithms, CRYPT_SIGN_ALG_OID_GROUP_ID);
    Verdict(info != NULL && SameText(info->pszOID, expected->signatureOid), "oid-signature-by-algids",
            expected->hashName);
    if (info != NULL && !SameText(info->pszOID, expected->signatureOid)) { Emit(" found="); Emit(info->pszOID); }
    EndVerdict();

    /* The hash algorithm by OID, by ALG_ID and by name. */
    info = crypt32->findOidInfo(CRYPT_OID_INFO_OID_KEY, (PVOID)expected->hashOid, CRYPT_HASH_ALG_OID_GROUP_ID);
    for (i = 0; "-hash"[i] != 0; i++) what[length + i] = "-hash"[i];
    what[length + i] = 0;
    ShowOidInfo(what, info);
    Report(info != NULL && SameWideText(info->pwszName, expected->hashOidName) &&
           info->Algid == expected->hashAlgorithm, "oid-hash-algorithm", expected->hashName, 0);

    algorithms[0] = expected->hashAlgorithm;
    info = crypt32->findOidInfo(CRYPT_OID_INFO_ALGID_KEY, algorithms, CRYPT_HASH_ALG_OID_GROUP_ID);
    Verdict(info != NULL && SameText(info->pszOID, expected->hashOid), "oid-hash-by-algid", expected->hashName);
    if (info != NULL && !SameText(info->pszOID, expected->hashOid)) { Emit(" found="); Emit(info->pszOID); }
    EndVerdict();

    info = crypt32->findOidInfo(CRYPT_OID_INFO_NAME_KEY, (PVOID)expected->hashOidName, CRYPT_HASH_ALG_OID_GROUP_ID);
    Report(info != NULL && SameText(info->pszOID, expected->hashOid), "oid-hash-by-name", expected->hashName, 0);

    /* Where several entries share a key, the one Windows XP finds. By the
       hash ALG_ID across all groups: the hash (XP searches the hash group
       first). */
    algorithms[0] = expected->hashAlgorithm;
    info = crypt32->findOidInfo(CRYPT_OID_INFO_ALGID_KEY, algorithms, 0);
    ok = info != NULL && SameText(info->pszOID, expected->hashOid) && info->dwGroupId == CRYPT_HASH_ALG_OID_GROUP_ID;
    Verdict(ok, "oid-any-group-by-algid", expected->hashName);
    if (!ok && info != NULL) { Emit(" found="); Emit(info->pszOID); Emit(" group="); EmitDecimal(info->dwGroupId); }
    EndVerdict();

    /* By the hash ALG_ID in the signature group: XP's first such entry. */
    info = crypt32->findOidInfo(CRYPT_OID_INFO_ALGID_KEY, algorithms, CRYPT_SIGN_ALG_OID_GROUP_ID);
    ok = info != NULL && SameText(info->pszOID, expected->firstSignatureOid) &&
         SameWideText(info->pwszName, expected->firstSignatureName);
    Verdict(ok, "oid-signature-group-by-algid", expected->hashName);
    if (!ok && info != NULL) { Emit(" found="); Emit(info->pszOID); Emit(" name="); EmitWide(info->pwszName); }
    EndVerdict();

    /* By the hash OID across all groups: the hash. */
    info = crypt32->findOidInfo(CRYPT_OID_INFO_OID_KEY, (PVOID)expected->hashOid, 0);
    ok = info != NULL && info->dwGroupId == CRYPT_HASH_ALG_OID_GROUP_ID &&
         SameWideText(info->pwszName, expected->hashOidName);
    Verdict(ok, "oid-any-group-by-oid", expected->hashName);
    if (!ok && info != NULL) { Emit(" group="); EmitDecimal(info->dwGroupId); Emit(" name="); EmitWide(info->pwszName); }
    EndVerdict();

    /* The two conversions programs use (both search groups 1 to 4 in turn). */
    {
        LPCSTR oid = crypt32->algIdToOid(expected->hashAlgorithm);
        Verdict(oid != NULL && SameText(oid, expected->hashOid), "cert-algid-to-oid", expected->hashName);
        if (oid != NULL && !SameText(oid, expected->hashOid)) { Emit(" found="); Emit(oid); }
        EndVerdict();
        Report(crypt32->oidToAlgId(expected->signatureOid) == expected->hashAlgorithm, "cert-oid-to-algid",
               expected->hashName, 0);
    }
}

/* The X.500 SERIALNUMBER attribute (2.5.4.5), which Extended Validation
   certificates carry in their subject: its entry, and a name written with it
   encoded and written back (CertStrToNameW refuses a key it does not know). */
static void CheckSerialNumberAttribute(const CRYPT32_ROUTINES *crypt32)
{
    static const WCHAR nameText[] = { 'S','E','R','I','A','L','N','U','M','B','E','R','=','0','1','2','3','4','5',
                                      '6','7','8','9',',',' ','C','N','=','s','t','o','r','e','.','e','x','a','m',
                                      'p','l','e','.','t','e','s','t', 0 };
    static const WCHAR attributeName[] = { 'S','E','R','I','A','L','N','U','M','B','E','R', 0 };
    PCCRYPT_OID_INFO info;
    BYTE encoded[256];
    WCHAR text[128];
    CERT_NAME_BLOB name;
    DWORD encodedSize = sizeof(encoded), error;
    BOOL ok;

    info = crypt32->findOidInfo(CRYPT_OID_INFO_OID_KEY, (PVOID)"2.5.4.5", CRYPT_RDN_ATTR_OID_GROUP_ID);
    ShowOidInfo("SERIALNUMBER-attribute", info);
    Report(info != NULL && SameWideText(info->pwszName, attributeName) && info->ExtraInfo.cbData == 2 * sizeof(DWORD) &&
           info->ExtraInfo.pbData != NULL && ((const DWORD *)info->ExtraInfo.pbData)[0] == CERT_RDN_PRINTABLE_STRING &&
           ((const DWORD *)info->ExtraInfo.pbData)[1] == 0, "oid-serialnumber-attribute", NULL, 0);

    SetLastError(0);
    ok = crypt32->stringToName(X509_ASN_ENCODING, nameText, CERT_X500_NAME_STR, NULL, encoded, &encodedSize, NULL);
    error = GetLastError();
    Report(ok, "name-string-serialnumber-encodes", NULL, error);
    if (ok) {
        name.cbData = encodedSize;
        name.pbData = encoded;
        text[0] = 0;
        crypt32->nameToString(X509_ASN_ENCODING, &name, CERT_X500_NAME_STR, text, sizeof(text) / sizeof(text[0]));
        Verdict(SameWideText(text, nameText), "name-string-serialnumber-decodes", NULL);
        if (!SameWideText(text, nameText)) { Emit(" text="); EmitWide(text); }
        EndVerdict();
    }
}

/*---------------------------------------------------------------------------
  One signature, the hashes, and a whole chain, for one certificate pair.
---------------------------------------------------------------------------*/
#define LARGEST_CERTIFICATE  2048
#define LARGEST_HASH         64

/* The ALG_ID of the hash a certificate pair is signed with. */
static ALG_ID HashAlgorithmOf(const CERTSHA2_PAIR *pair)
{
    DWORD index;
    for (index = 0; index < HASH_COUNT; index++)
        if (SameText(kExpectations[index].hashName, pair->hashName)) return kExpectations[index].hashAlgorithm;
    return 0;
}

/* Hashes the server certificate -- whole (CryptHashCertificate, with the
   pair's hash ALG_ID) or its to-be-signed body (CryptHashToBeSigned, which
   takes the hash from the signature algorithm) -- through `provider`, 0 being
   crypt32's default context. Through a PROV_RSA_AES context every hash gives
   its digest. Through the default context (PROV_RSA_FULL) SHA-1 is hashed by
   crypt32 itself and gives its digest, while a SHA-2 hash is refused with
   NTE_BAD_ALGID: that provider type has no SHA-2, on Windows XP SP3 as well. */
static void CheckHash(const CRYPT32_ROUTINES *crypt32, const CERTSHA2_PAIR *pair, BOOL useAesProvider,
                      BOOL wholeCertificate, const char *check)
{
    BYTE hash[LARGEST_HASH];
    DWORD hashSize = sizeof(hash), error;
    const BYTE *expected = wholeCertificate ? pair->leafHash : pair->leafTbsHash;
    ULONG_PTR provider = useAesProvider ? crypt32->aesProvider : 0;
    BOOL ok, passed, refusalExpected;

    if (useAesProvider && provider == 0) {          /* no PROV_RSA_AES on this machine */
        Verdict(FALSE, check, pair->hashName);
        Emit(" (no PROV_RSA_AES context)");
        EndVerdict();
        return;
    }
    refusalExpected = !useAesProvider && HashAlgorithmOf(pair) != CALG_SHA1;
    SetLastError(0);
    if (wholeCertificate)
        ok = crypt32->hashCertificate(provider, HashAlgorithmOf(pair), 0, pair->leaf, pair->leafSize, hash, &hashSize);
    else
        ok = crypt32->hashToBeSigned(provider, X509_ASN_ENCODING, pair->leaf, pair->leafSize, hash, &hashSize);
    error = GetLastError();
    if (refusalExpected)
        passed = !ok && error == NTE_BAD_ALGID;
    else
        passed = ok && hashSize == pair->hashSize && SameBytes(hash, expected, pair->hashSize);
    Verdict(passed, check, pair->hashName);
    if (!passed) {
        Emit(" ok="); EmitDecimal((DWORD)ok);
        Emit(" size="); EmitDecimal(hashSize);
        Emit(" lasterror="); EmitHex(error);
    }
    EndVerdict();
}

static void CheckSignatures(const CRYPT32_ROUTINES *crypt32, const CERTSHA2_PAIR *pair,
                            PCCERT_CONTEXT root, PCCERT_CONTEXT leaf)
{
    static BYTE damaged[LARGEST_CERTIFICATE];
    DWORD error;
    BOOL ok;

    /* The server certificate, signed by the root. */
    SetLastError(0);
    ok = crypt32->verifySignature(0, X509_ASN_ENCODING, pair->leaf, pair->leafSize,
                                  &root->pCertInfo->SubjectPublicKeyInfo);
    Report(ok, "verify-signature", pair->hashName, GetLastError());

    /* The root, signed by itself. */
    SetLastError(0);
    ok = crypt32->verifySignature(0, X509_ASN_ENCODING, pair->root, pair->rootSize,
                                  &root->pCertInfo->SubjectPublicKeyInfo);
    Report(ok, "verify-self-signed-root", pair->hashName, GetLastError());

    /* The Ex form, certificate against certificate (the chain engine's way)... */
    SetLastError(0);
    ok = crypt32->verifySignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (PVOID)leaf,
                                    CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (PVOID)root, 0, NULL);
    Report(ok, "verify-signature-ex-certificates", pair->hashName, GetLastError());

    /* ... and encoded blob against public key. */
    {
        CRYPT_DATA_BLOB subject;
        subject.cbData = pair->leafSize;
        subject.pbData = (BYTE *)pair->leaf;
        SetLastError(0);
        ok = crypt32->verifySignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_BLOB, &subject,
                                        CRYPT_VERIFY_CERT_SIGN_ISSUER_PUBKEY,
                                        &root->pCertInfo->SubjectPublicKeyInfo, 0, NULL);
        Report(ok, "verify-signature-ex-blob-and-key", pair->hashName, GetLastError());
    }

    /* A damaged signature (its last byte changed) is refused... */
    if (pair->leafSize <= sizeof(damaged)) {
        CopyBytes(damaged, pair->leaf, pair->leafSize);
        damaged[pair->leafSize - 1] ^= 0x01;
        SetLastError(0);
        ok = crypt32->verifySignature(0, X509_ASN_ENCODING, damaged, pair->leafSize,
                                      &root->pCertInfo->SubjectPublicKeyInfo);
        error = GetLastError();
        Report(!ok && error == NTE_BAD_SIGNATURE, "damaged-signature-refused", pair->hashName, error);
    }

    /* ... and so is the wrong key (the server certificate's own). */
    SetLastError(0);
    ok = crypt32->verifySignature(0, X509_ASN_ENCODING, pair->leaf, pair->leafSize,
                                  &leaf->pCertInfo->SubjectPublicKeyInfo);
    error = GetLastError();
    Report(!ok && error == NTE_BAD_SIGNATURE, "wrong-key-refused", pair->hashName, error);

    /* The whole certificate and its to-be-signed body, hashed through the
       PROV_RSA_AES context and through crypt32's default context. */
    CheckHash(crypt32, pair, TRUE, TRUE, "hash-certificate-aes-provider");
    CheckHash(crypt32, pair, TRUE, FALSE, "hash-to-be-signed-aes-provider");
    CheckHash(crypt32, pair, FALSE, TRUE, "hash-certificate-default-provider");
    CheckHash(crypt32, pair, FALSE, FALSE, "hash-to-be-signed-default-provider");
}

/* Judges `chain` with the SSL policy for `serverName`; returns dwError. */
static DWORD SslPolicyError(const CRYPT32_ROUTINES *crypt32, PCCERT_CHAIN_CONTEXT chain, WCHAR *serverName,
                            BOOL allowUnknownRoot)
{
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl;
    CERT_CHAIN_POLICY_PARA parameters;
    CERT_CHAIN_POLICY_STATUS status;

    ssl.cbSize = sizeof(ssl);
    ssl.dwAuthType = AUTHTYPE_SERVER;
    ssl.fdwChecks = 0;
    ssl.pwszServerName = serverName;
    parameters.cbSize = sizeof(parameters);
    parameters.dwFlags = allowUnknownRoot ? CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG : 0;
    parameters.pvExtraPolicyPara = &ssl;
    status.cbSize = sizeof(status);
    status.dwError = 0xFFFFFFFFUL;
    status.lChainIndex = -1;
    status.lElementIndex = -1;
    status.pvExtraPolicyStatus = NULL;
    if (!crypt32->verifyChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &parameters, &status)) return GetLastError();
    return status.dwError;
}

static void CheckChain(const CRYPT32_ROUTINES *crypt32, const CERTSHA2_PAIR *pair, PCCERT_CONTEXT leaf)
{
    HCERTSTORE otherCertificates;
    CERT_CHAIN_PARA parameters;
    LPSTR usages[1];
    FILETIME when;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    DWORD error, elements = 0, chainErrors = 0, leafErrors = 0;
    BOOL ok;

    /* The root reaches the chain engine as the "additional store" a TLS
       client passes with the certificates the server sent. */
    otherCertificates = crypt32->openStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (otherCertificates == NULL ||
        !crypt32->addEncodedCertificate(otherCertificates, X509_ASN_ENCODING, pair->root, pair->rootSize,
                                        CERT_STORE_ADD_ALWAYS, NULL)) {
        Report(FALSE, "chain", pair->hashName, GetLastError());
        if (otherCertificates != NULL) crypt32->closeStore(otherCertificates, 0);
        return;
    }

    usages[0] = g_serverAuthUsage;
    parameters.cbSize = sizeof(parameters);
    parameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    parameters.RequestedUsage.Usage.cUsageIdentifier = 1;
    parameters.RequestedUsage.Usage.rgpszUsageIdentifier = usages;
    when.dwLowDateTime = CHAIN_TIME_LOW;
    when.dwHighDateTime = CHAIN_TIME_HIGH;

    SetLastError(0);
    ok = crypt32->getChain(NULL, leaf, &when, otherCertificates, &parameters, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
                           NULL, &chain);
    error = GetLastError();
    if (ok && chain != NULL && chain->cChain == 1) {
        elements = chain->rgpChain[0]->cElement;
        chainErrors = chain->TrustStatus.dwErrorStatus;
        if (elements != 0) leafErrors = chain->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus;
    }

    /* Server certificate -> root, every signature valid: the only error is
       that the test root is not a trusted one. */
    Verdict(ok && elements == 2 && chainErrors == CERT_TRUST_IS_UNTRUSTED_ROOT && leafErrors == 0,
            "chain-signatures-valid", pair->hashName);
    if (!(ok && elements == 2 && chainErrors == CERT_TRUST_IS_UNTRUSTED_ROOT && leafErrors == 0)) {
        Emit(" ok="); EmitDecimal((DWORD)ok);
        Emit(" elements="); EmitDecimal(elements);
        Emit(" errors="); EmitHex(chainErrors);
        Emit(" leaf="); EmitHex(leafErrors);
        if (!ok) { Emit(" lasterror="); EmitHex(error); }
    }
    EndVerdict();

    if (ok && chain != NULL) {
        /* The SSL policy, as a browser asks it. */
        error = SslPolicyError(crypt32, chain, g_serverName, TRUE);
        Verdict(error == 0, "ssl-policy-accepts", pair->hashName);
        if (error != 0) { Emit(" error="); EmitHex(error); }
        EndVerdict();

        error = SslPolicyError(crypt32, chain, g_serverName, FALSE);
        Verdict(error == CERT_E_UNTRUSTEDROOT, "ssl-policy-untrusted-root", pair->hashName);
        if (error != CERT_E_UNTRUSTEDROOT) { Emit(" error="); EmitHex(error); }
        EndVerdict();

        error = SslPolicyError(crypt32, chain, g_otherServerName, TRUE);
        Verdict(error == CERT_E_CN_NO_MATCH, "ssl-policy-other-name", pair->hashName);
        if (error != CERT_E_CN_NO_MATCH) { Emit(" error="); EmitHex(error); }
        EndVerdict();

        crypt32->freeChain(chain);
    }
    crypt32->closeStore(otherCertificates, 0);
}

static void CheckPair(const CRYPT32_ROUTINES *crypt32, const CERTSHA2_PAIR *pair)
{
    PCCERT_CONTEXT root, leaf;

    SetLastError(0);
    root = crypt32->createCertificate(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, pair->root, pair->rootSize);
    leaf = crypt32->createCertificate(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, pair->leaf, pair->leafSize);
    Report(root != NULL && leaf != NULL, "certificates-decode", pair->hashName, GetLastError());
    if (root != NULL && leaf != NULL) {
        CheckSignatures(crypt32, pair, root, leaf);
        CheckChain(crypt32, pair, leaf);
    }
    if (leaf != NULL) crypt32->freeCertificate(leaf);
    if (root != NULL) crypt32->freeCertificate(root);
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
static BOOL LoadCrypt32(CRYPT32_ROUTINES *crypt32)
{
    static const WCHAR crypt32Name[] = { 'c','r','y','p','t','3','2','.','d','l','l', 0 };
    HMODULE module = LoadLibraryW(crypt32Name);
    if (module == NULL) return FALSE;
    crypt32->findOidInfo           = (PFN_CryptFindOIDInfo)GetProcAddress(module, "CryptFindOIDInfo");
    crypt32->algIdToOid            = (PFN_CertAlgIdToOID)GetProcAddress(module, "CertAlgIdToOID");
    crypt32->oidToAlgId            = (PFN_CertOIDToAlgId)GetProcAddress(module, "CertOIDToAlgId");
    crypt32->stringToName          = (PFN_CertStrToNameW)GetProcAddress(module, "CertStrToNameW");
    crypt32->nameToString          = (PFN_CertNameToStrW)GetProcAddress(module, "CertNameToStrW");
    crypt32->createCertificate     = (PFN_CertCreateCertificateContext)GetProcAddress(module, "CertCreateCertificateContext");
    crypt32->freeCertificate       = (PFN_CertFreeCertificateContext)GetProcAddress(module, "CertFreeCertificateContext");
    crypt32->verifySignature       = (PFN_CryptVerifyCertificateSignature)GetProcAddress(module, "CryptVerifyCertificateSignature");
    crypt32->verifySignatureEx     = (PFN_CryptVerifyCertificateSignatureEx)GetProcAddress(module, "CryptVerifyCertificateSignatureEx");
    crypt32->hashCertificate       = (PFN_CryptHashCertificate)GetProcAddress(module, "CryptHashCertificate");
    crypt32->hashToBeSigned        = (PFN_CryptHashToBeSigned)GetProcAddress(module, "CryptHashToBeSigned");
    crypt32->openStore             = (PFN_CertOpenStore)GetProcAddress(module, "CertOpenStore");
    crypt32->closeStore            = (PFN_CertCloseStore)GetProcAddress(module, "CertCloseStore");
    crypt32->addEncodedCertificate = (PFN_CertAddEncodedCertificateToStore)GetProcAddress(module, "CertAddEncodedCertificateToStore");
    crypt32->getChain              = (PFN_CertGetCertificateChain)GetProcAddress(module, "CertGetCertificateChain");
    crypt32->freeChain             = (PFN_CertFreeCertificateChain)GetProcAddress(module, "CertFreeCertificateChain");
    crypt32->verifyChainPolicy     = (PFN_CertVerifyCertificateChainPolicy)GetProcAddress(module, "CertVerifyCertificateChainPolicy");
    return crypt32->findOidInfo != NULL && crypt32->algIdToOid != NULL && crypt32->oidToAlgId != NULL &&
           crypt32->stringToName != NULL && crypt32->nameToString != NULL &&
           crypt32->createCertificate != NULL && crypt32->freeCertificate != NULL &&
           crypt32->verifySignature != NULL && crypt32->verifySignatureEx != NULL && crypt32->hashCertificate != NULL &&
           crypt32->hashToBeSigned != NULL && crypt32->openStore != NULL && crypt32->closeStore != NULL &&
           crypt32->addEncodedCertificate != NULL && crypt32->getChain != NULL && crypt32->freeChain != NULL &&
           crypt32->verifyChainPolicy != NULL;
}

void start(void)
{
    static const WCHAR advapi32Name[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    CRYPT32_ROUTINES crypt32;
    PFN_CryptAcquireContextW acquireContext = NULL;
    PFN_CryptReleaseContext releaseContext = NULL;
    HMODULE advapi32;
    DWORD index;

    Emit("CERTSHA2: START Windows XP SP3's SHA-2 certificate signatures through crypt32\r\n");

    /* A PROV_RSA_AES verification context for the hashes (Windows XP's
       "Microsoft Enhanced RSA and AES Cryptographic Provider"; ExAdvapi's on
       Windows 2000 + ExWrapper). */
    crypt32.aesProvider = 0;
    advapi32 = LoadLibraryW(advapi32Name);
    if (advapi32 != NULL) {
        acquireContext = (PFN_CryptAcquireContextW)GetProcAddress(advapi32, "CryptAcquireContextW");
        releaseContext = (PFN_CryptReleaseContext)GetProcAddress(advapi32, "CryptReleaseContext");
    }
    if (acquireContext == NULL || releaseContext == NULL ||
        !acquireContext(&crypt32.aesProvider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        crypt32.aesProvider = 0;

    if (!LoadCrypt32(&crypt32)) {
        Report(FALSE, "load-crypt32", NULL, GetLastError());
    } else {
        for (index = 0; index < HASH_COUNT; index++) CheckOidTable(&crypt32, &kExpectations[index]);
        CheckSerialNumberAttribute(&crypt32);
        for (index = 0; index < sizeof(kCertPairs) / sizeof(kCertPairs[0]); index++)
            CheckPair(&crypt32, &kCertPairs[index]);
    }
    if (crypt32.aesProvider != 0) releaseContext(crypt32.aesProvider, 0);

    Emit("CERTSHA2: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
