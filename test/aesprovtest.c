/*===========================================================================
  aesprovtest.c -- on-target known-answer test of ExAdvapi's PROV_RSA_AES
                   CryptoAPI provider, run ON WINDOWS 2000.

  The host suites (test/host, run with python3) already prove the provider's logic against
  reference implementations. This program proves the same on the real
  operating system: the installed ExAdvapi.dll, the real Windows 2000 loader,
  heap, critical sections, random-number source and native CryptoAPI. Every
  expected value comes from aesprovtest_vectors.h (in this directory), made with
  Python's "cryptography" package (test/host/gen_aesprov_vectors.py).

  It also checks the routing contract on the real native providers: a
  PROV_RSA_FULL context still comes from Windows 2000 itself, and its SHA-1
  agrees with the new provider's SHA-1.

  And it checks that the provider is a system-wide one, as on Windows XP SP3:
  through the SYSTEM advapi32 (whose CryptoAPI exports the installed,
  augmented advapi32 forwards to ExAdvapi), Office 2010's own acquisition --
  CryptAcquireContextA(NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), the
  call MSO.DLL's licensing client makes -- succeeds and hashes correctly;
  CryptDeriveKey yields the expected AES key; and crypt32, which hands a
  caller's provider handle on to advapi32, works with a PROV_RSA_AES handle
  (CryptHashCertificate with SHA-256).

  Results go to the console and to COM1 (the VM test host's serial log), one
  "AESPROV: PASS|FAIL <check>" line each, then a final
  "AESPROV: RESULT pass=<n> fail=<m>" line. The exit code is the failure count.
===========================================================================*/
#include "excore.h"
#include "aesprovtest_vectors.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

typedef ULONG_PTR HCRYPTPROV, HCRYPTKEY, HCRYPTHASH;
typedef unsigned int ALG_ID;

#define PROV_RSA_FULL        1
#define PROV_RSA_AES         24
#define CRYPT_VERIFYCONTEXT  0xF0000000UL
#define CRYPT_EXPORTABLE     1
#define CRYPT_OAEP           0x40
#define CALG_SHA1            0x8004
#define CALG_SHA_256         0x800c
#define CALG_SHA_512         0x800e
#define CALG_AES_128         0x660e
#define CALG_AES_256         0x6610
#define HP_HASHVAL           2
#define AT_KEYEXCHANGE       1
#define SIMPLEBLOB           1
#define PLAINTEXTKEYBLOB     8
#define NTE_BAD_SIGNATURE    0x80090006UL

/* The provider entry points, resolved from ExAdvapi.dll at run time. */
typedef BOOL (WINAPI *PFN_AcquireContextW)(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_ReleaseContext)(HCRYPTPROV, DWORD);
typedef BOOL (WINAPI *PFN_CreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
typedef BOOL (WINAPI *PFN_HashData)(HCRYPTHASH, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_GetHashParam)(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_DestroyHash)(HCRYPTHASH);
typedef BOOL (WINAPI *PFN_GenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_ImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_ExportKey)(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_DestroyKey)(HCRYPTKEY);
typedef BOOL (WINAPI *PFN_Encrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *PFN_Decrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_SignHashA)(HCRYPTHASH, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *PFN_VerifySignatureA)(HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCSTR, DWORD);

/* The same CryptoAPI, resolved from the SYSTEM advapi32 / crypt32 by name. */
typedef BOOL (WINAPI *PFN_AcquireContextA)(HCRYPTPROV *, LPCSTR, LPCSTR, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_DeriveKey)(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *PFN_HashCertificate)(HCRYPTPROV, ALG_ID, DWORD, const BYTE *, DWORD, BYTE *, DWORD *);

static PFN_AcquireContextW  AcquireContext;
static PFN_ReleaseContext   ReleaseContext;
static PFN_CreateHash       CreateHash;
static PFN_HashData         HashData;
static PFN_GetHashParam     GetHashParam;
static PFN_DestroyHash      DestroyHash;
static PFN_GenKey           GenKey;
static PFN_ImportKey        ImportKey;
static PFN_ExportKey        ExportKey;
static PFN_DestroyKey       DestroyKey;
static PFN_Encrypt          Encrypt;
static PFN_Decrypt          Decrypt;
static PFN_SignHashA        SignHash;
static PFN_VerifySignatureA VerifySignature;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).

  Text goes to the console as it is produced and is collected per line for
  COM1. The serial port is opened for each complete line and closed again,
  never held: a serial port admits one open handle at a time, and the
  diagnostic build of ExAdvapi (-DEXADVAPI_CRYPTO_TRACE) writes its own
  "EXAES[...]" lines to the same port from inside this process. Holding the
  port would lose those lines and stall every one of them in its open-retry
  loop, which also distorts the timing this test reports.
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, 0x40000000UL /*GENERIC_WRITE*/, 0, NULL, 3 /*OPEN_EXISTING*/, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);              /* another writer has the port */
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
    static const char digits[] = "0123456789abcdef";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 15];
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

static void Report(BOOL passed, const char *check, DWORD detail)
{
    Emit(passed ? "AESPROV: PASS " : "AESPROV: FAIL ");
    Emit(check);
    if (!passed) { Emit(" lasterror="); EmitHex(detail); }
    Emit("\r\n");
    if (passed) g_passed++; else g_failed++;
}

static BOOL SameBytes(const BYTE *first, const BYTE *second, DWORD length)
{
    DWORD i;
    for (i = 0; i < length; i++) if (first[i] != second[i]) return FALSE;
    return TRUE;
}

static void CopyBytes(BYTE *to, const BYTE *from, DWORD length)
{
    while (length-- != 0) *to++ = *from++;
}

/*---------------------------------------------------------------------------
  Checks.
---------------------------------------------------------------------------*/
static BOOL DigestOf(HCRYPTPROV provider, ALG_ID algorithm, BYTE *digest, DWORD *digestLength)
{
    HCRYPTHASH hash = 0;
    BOOL ok = CreateHash(provider, algorithm, 0, 0, &hash) &&
              HashData(hash, VectorMessage, VECTORMESSAGE_LENGTH, 0) &&
              GetHashParam(hash, HP_HASHVAL, digest, digestLength, 0);
    if (hash != 0) DestroyHash(hash);
    return ok;
}

static void CheckHashesAndRouting(HCRYPTPROV aes)
{
    HCRYPTPROV native = 0;
    BYTE digest[64], nativeDigest[64];
    DWORD length = sizeof(digest), nativeLength = sizeof(nativeDigest);

    Report(DigestOf(aes, CALG_SHA_256, digest, &length) && length == 32 &&
           SameBytes(digest, VectorSha256Digest, 32), "sha256-known-answer", GetLastError());
    length = sizeof(digest);
    Report(DigestOf(aes, CALG_SHA_512, digest, &length) && length == 64 &&
           SameBytes(digest, VectorSha512Digest, 64), "sha512-known-answer", GetLastError());

    /* The native Windows 2000 provider still serves PROV_RSA_FULL, and its
       SHA-1 agrees with the new provider's SHA-1. */
    length = sizeof(digest);
    Report(AcquireContext(&native, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) &&
           DigestOf(native, CALG_SHA1, nativeDigest, &nativeLength) &&
           DigestOf(aes, CALG_SHA1, digest, &length) && length == 20 && nativeLength == 20 &&
           SameBytes(digest, nativeDigest, 20), "native-rsa-full-routing-and-sha1-agreement", GetLastError());
    if (native != 0) ReleaseContext(native, 0);
}

static void CheckSignatures(HCRYPTPROV aes)
{
    HCRYPTHASH hash = 0;
    HCRYPTKEY publicKey = 0, privateKey = 0;
    BYTE signature[256], tampered[256];
    DWORD length = sizeof(signature), started;
    BOOL ok;

    ok = ImportKey(aes, VectorPublicKeyBlob, VECTORPUBLICKEYBLOB_LENGTH, 0, CRYPT_OAEP, &publicKey);
    Report(ok, "import-publickeyblob", GetLastError());

    ok = CreateHash(aes, CALG_SHA1, 0, 0, &hash) && HashData(hash, VectorMessage, VECTORMESSAGE_LENGTH, 0) &&
         VerifySignature(hash, VectorSignatureSha1, VECTORSIGNATURESHA1_LENGTH, publicKey, NULL, 0);
    Report(ok, "verify-rsa-sha1-xmldsig", GetLastError());
    if (hash) { DestroyHash(hash); hash = 0; }

    ok = CreateHash(aes, CALG_SHA_256, 0, 0, &hash) && HashData(hash, VectorMessage, VECTORMESSAGE_LENGTH, 0) &&
         VerifySignature(hash, VectorSignatureSha256, VECTORSIGNATURESHA256_LENGTH, publicKey, NULL, 0);
    Report(ok, "verify-rsa-sha256-xmldsig", GetLastError());
    if (hash) { DestroyHash(hash); hash = 0; }

    CopyBytes(tampered, VectorSignatureSha256, 256);
    tampered[100] ^= 0x01;
    ok = CreateHash(aes, CALG_SHA_256, 0, 0, &hash) && HashData(hash, VectorMessage, VECTORMESSAGE_LENGTH, 0) &&
         !VerifySignature(hash, tampered, 256, publicKey, NULL, 0) && GetLastError() == NTE_BAD_SIGNATURE;
    Report(ok, "reject-tampered-signature", GetLastError());
    if (hash) { DestroyHash(hash); hash = 0; }

    /* Signing with an imported private key as AT_KEYEXCHANGE; PKCS#1 v1.5
       is deterministic, so the signature must equal the reference bytes. */
    ok = ImportKey(aes, VectorPrivateKeyBlob, VECTORPRIVATEKEYBLOB_LENGTH, 0, CRYPT_OAEP, &privateKey) &&
         CreateHash(aes, CALG_SHA_256, 0, 0, &hash) && HashData(hash, VectorMessage, VECTORMESSAGE_LENGTH, 0);
    started = GetTickCount();
    ok = ok && SignHash(hash, AT_KEYEXCHANGE, NULL, 0, signature, &length);
    Report(ok && length == 256 && SameBytes(signature, VectorSignatureSha256, 256),
           "sign-rsa2048-sha256-matches-reference", GetLastError());
    Emit("AESPROV: INFO rsa2048 private-key operation took ");
    EmitDecimal(GetTickCount() - started);
    Emit(" ms\r\n");
    if (hash) DestroyHash(hash);
    if (privateKey) DestroyKey(privateKey);
    if (publicKey) DestroyKey(publicKey);
}

/* XML Encryption as osppsvc does it: unwrap the RSA-OAEP EncryptedKey into an
   AES-256 key (SIMPLEBLOB + CRYPT_OAEP), then CryptDecrypt IV||ciphertext and
   drop the first block. */
static void CheckXmlEncryption(HCRYPTPROV aes)
{
    static BYTE simpleBlob[12 + 256];
    static BYTE buffer[VECTORIVANDCIPHERTEXT_LENGTH];
    HCRYPTKEY privateKey = 0, sessionKey = 0;
    DWORD length = VECTORIVANDCIPHERTEXT_LENGTH;
    BOOL ok;

    simpleBlob[0] = SIMPLEBLOB; simpleBlob[1] = 2; simpleBlob[2] = 0; simpleBlob[3] = 0;
    simpleBlob[4] = (BYTE)CALG_AES_256; simpleBlob[5] = (BYTE)(CALG_AES_256 >> 8); simpleBlob[6] = 0; simpleBlob[7] = 0;
    simpleBlob[8] = 0x00; simpleBlob[9] = 0xa4; simpleBlob[10] = 0; simpleBlob[11] = 0;   /* CALG_RSA_KEYX */
    CopyBytes(simpleBlob + 12, VectorWrappedAes256Key, 256);
    CopyBytes(buffer, VectorIvAndCiphertext, VECTORIVANDCIPHERTEXT_LENGTH);

    ok = ImportKey(aes, VectorPrivateKeyBlob, VECTORPRIVATEKEYBLOB_LENGTH, 0, CRYPT_OAEP, &privateKey) &&
         ImportKey(aes, simpleBlob, sizeof(simpleBlob), privateKey, CRYPT_OAEP, &sessionKey);
    Report(ok, "unwrap-rsa-oaep-simpleblob-aes256", GetLastError());
    ok = ok && Decrypt(sessionKey, 0, TRUE, 0, buffer, &length);
    Report(ok && length == 16 + VECTORPLAINTEXT_LENGTH &&
           SameBytes(buffer + 16, VectorPlaintext, VECTORPLAINTEXT_LENGTH),
           "xmlenc-aes256-cbc-decrypt", GetLastError());
    if (sessionKey) DestroyKey(sessionKey);
    if (privateKey) DestroyKey(privateKey);
}

static void CheckSessionKeys(HCRYPTPROV aes)
{
    static BYTE plainBlob[12 + 16];
    static BYTE buffer[VECTORAES128CIPHERTEXT_LENGTH + 32];
    static BYTE exported[12 + 256];
    static BYTE roundTrip[64];
    HCRYPTKEY aesKey = 0, generated = 0, publicKey = 0, privateKey = 0, reimported = 0;
    DWORD length = VECTORMESSAGE_LENGTH, exportedLength = sizeof(exported), roundLength = 48;
    BOOL ok;
    DWORD i;

    /* PLAINTEXTKEYBLOB AES-128, CryptoAPI default zero IV and PKCS#5. */
    plainBlob[0] = PLAINTEXTKEYBLOB; plainBlob[1] = 2;
    plainBlob[4] = (BYTE)CALG_AES_128; plainBlob[5] = (BYTE)(CALG_AES_128 >> 8);
    plainBlob[8] = 16;
    CopyBytes(plainBlob + 12, VectorAes128Key, 16);
    CopyBytes(buffer, VectorMessage, VECTORMESSAGE_LENGTH);
    ok = ImportKey(aes, plainBlob, sizeof(plainBlob), 0, 0, &aesKey) &&
         Encrypt(aesKey, 0, TRUE, 0, buffer, &length, sizeof(buffer));
    Report(ok && length == VECTORAES128CIPHERTEXT_LENGTH &&
           SameBytes(buffer, VectorAes128Ciphertext, length), "aes128-cbc-encrypt-known-answer", GetLastError());
    ok = ok && Decrypt(aesKey, 0, TRUE, 0, buffer, &length);
    Report(ok && length == VECTORMESSAGE_LENGTH && SameBytes(buffer, VectorMessage, length),
           "aes128-cbc-decrypt-round-trip", GetLastError());

    /* CryptGenKey + SIMPLEBLOB(OAEP) export + re-import under the private key. */
    for (i = 0; i < 32; i++) roundTrip[i] = (BYTE)(i * 7);
    length = 32;
    ok = GenKey(aes, CALG_AES_256, CRYPT_EXPORTABLE, &generated) &&
         ImportKey(aes, VectorPublicKeyBlob, VECTORPUBLICKEYBLOB_LENGTH, 0, CRYPT_OAEP, &publicKey) &&
         ExportKey(generated, publicKey, SIMPLEBLOB, CRYPT_OAEP, exported, &exportedLength) &&
         ImportKey(aes, VectorPrivateKeyBlob, VECTORPRIVATEKEYBLOB_LENGTH, 0, CRYPT_OAEP, &privateKey) &&
         ImportKey(aes, exported, exportedLength, privateKey, CRYPT_OAEP, &reimported) &&
         Encrypt(generated, 0, TRUE, 0, roundTrip, &length, sizeof(roundTrip)) &&
         Decrypt(reimported, 0, TRUE, 0, roundTrip, &length);
    for (i = 0; ok && i < 32; i++) if (roundTrip[i] != (BYTE)(i * 7)) ok = FALSE;
    Report(ok && length == 32 && exportedLength == 12 + 256, "genkey-export-oaep-reimport-round-trip", GetLastError());
    (void)roundLength;
    if (reimported) DestroyKey(reimported);
    if (privateKey) DestroyKey(privateKey);
    if (publicKey) DestroyKey(publicKey);
    if (generated) DestroyKey(generated);
    if (aesKey) DestroyKey(aesKey);
}

/* The provider through the system DLLs, the way every program reaches it. */
static void CheckSystemWide(void)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    static const WCHAR cryptName[]  = { 'c','r','y','p','t','3','2','.','d','l','l', 0 };
    HMODULE advapi = LoadLibraryW(advapiName), crypt = LoadLibraryW(cryptName);
    PFN_AcquireContextA systemAcquire = NULL;
    PFN_CreateHash systemCreateHash = NULL;
    PFN_HashData systemHashData = NULL;
    PFN_GetHashParam systemGetHashParam = NULL;
    PFN_DestroyHash systemDestroyHash = NULL;
    PFN_DeriveKey systemDeriveKey = NULL;
    PFN_Encrypt systemEncrypt = NULL;
    PFN_DestroyKey systemDestroyKey = NULL;
    PFN_ReleaseContext systemRelease = NULL;
    PFN_HashCertificate hashCertificate = NULL;
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    HCRYPTKEY derived = 0;
    BYTE digest[64], buffer[VECTORDERIVEDAES128CIPHERTEXT_LENGTH];
    DWORD length = sizeof(digest), i;
    BOOL ok;

    if (advapi != NULL) {
        systemAcquire      = (PFN_AcquireContextA)GetProcAddress(advapi, "CryptAcquireContextA");
        systemCreateHash   = (PFN_CreateHash)GetProcAddress(advapi, "CryptCreateHash");
        systemHashData     = (PFN_HashData)GetProcAddress(advapi, "CryptHashData");
        systemGetHashParam = (PFN_GetHashParam)GetProcAddress(advapi, "CryptGetHashParam");
        systemDestroyHash  = (PFN_DestroyHash)GetProcAddress(advapi, "CryptDestroyHash");
        systemDeriveKey    = (PFN_DeriveKey)GetProcAddress(advapi, "CryptDeriveKey");
        systemEncrypt      = (PFN_Encrypt)GetProcAddress(advapi, "CryptEncrypt");
        systemDestroyKey   = (PFN_DestroyKey)GetProcAddress(advapi, "CryptDestroyKey");
        systemRelease      = (PFN_ReleaseContext)GetProcAddress(advapi, "CryptReleaseContext");
    }
    if (crypt != NULL) hashCertificate = (PFN_HashCertificate)GetProcAddress(crypt, "CryptHashCertificate");
    if (!systemAcquire || !systemCreateHash || !systemHashData || !systemGetHashParam || !systemDestroyHash ||
        !systemDeriveKey || !systemEncrypt || !systemDestroyKey || !systemRelease) {
        Report(FALSE, "system-advapi32-resolve", GetLastError());
        return;
    }

    /* MSO.DLL's own call (Office 2010 applications' licensing client). */
    ok = systemAcquire(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    Report(ok, "system-advapi32-acquire-prov-rsa-aes-ansi", GetLastError());
    if (!ok) return;

    ok = systemCreateHash(provider, CALG_SHA_256, 0, 0, &hash) &&
         systemHashData(hash, VectorMessage, VECTORMESSAGE_LENGTH, 0) &&
         systemGetHashParam(hash, HP_HASHVAL, digest, &length, 0) && length == 32 &&
         SameBytes(digest, VectorSha256Digest, 32);
    Report(ok, "system-advapi32-sha256-known-answer", GetLastError());
    if (hash) { systemDestroyHash(hash); hash = 0; }

    /* CryptDeriveKey: SHA-1 -> AES-128 (stretched, as MSDN specifies). */
    length = VECTORPLAINTEXT_LENGTH;
    CopyBytes(buffer, VectorPlaintext, VECTORPLAINTEXT_LENGTH);
    ok = systemCreateHash(provider, CALG_SHA1, 0, 0, &hash) &&
         systemHashData(hash, VectorMessage, VECTORMESSAGE_LENGTH, 0) &&
         systemDeriveKey(provider, CALG_AES_128, hash, 0, &derived) &&
         systemEncrypt(derived, 0, TRUE, 0, buffer, &length, sizeof(buffer)) &&
         length == VECTORDERIVEDAES128CIPHERTEXT_LENGTH &&
         SameBytes(buffer, VectorDerivedAes128Ciphertext, length);
    Report(ok, "system-advapi32-derive-aes128-known-answer", GetLastError());
    if (derived) systemDestroyKey(derived);
    if (hash) systemDestroyHash(hash);

    /* crypt32 passes our handle on to advapi32's CryptCreateHash & co. */
    if (hashCertificate != NULL) {
        length = sizeof(digest);
        for (i = 0; i < sizeof(digest); i++) digest[i] = 0;
        ok = hashCertificate(provider, CALG_SHA_256, 0, VectorMessage, VECTORMESSAGE_LENGTH, digest, &length) &&
             length == 32 && SameBytes(digest, VectorSha256Digest, 32);
        Report(ok, "system-crypt32-hashcertificate-sha256-with-aes-provider", GetLastError());
    }
    Report(systemRelease(provider, 0), "system-advapi32-release-context", GetLastError());
}

static BOOL ResolveEntryPoints(void)
{
    static const WCHAR moduleName[] = { 'E','x','A','d','v','a','p','i','.','d','l','l', 0 };
    HMODULE module = LoadLibraryW(moduleName);
    if (module == NULL) return FALSE;
    AcquireContext  = (PFN_AcquireContextW)GetProcAddress(module, "ExAdvapiCryptAcquireContextW");
    ReleaseContext  = (PFN_ReleaseContext)GetProcAddress(module, "ExAdvapiCryptReleaseContext");
    CreateHash      = (PFN_CreateHash)GetProcAddress(module, "ExAdvapiCryptCreateHash");
    HashData        = (PFN_HashData)GetProcAddress(module, "ExAdvapiCryptHashData");
    GetHashParam    = (PFN_GetHashParam)GetProcAddress(module, "ExAdvapiCryptGetHashParam");
    DestroyHash     = (PFN_DestroyHash)GetProcAddress(module, "ExAdvapiCryptDestroyHash");
    GenKey          = (PFN_GenKey)GetProcAddress(module, "ExAdvapiCryptGenKey");
    ImportKey       = (PFN_ImportKey)GetProcAddress(module, "ExAdvapiCryptImportKey");
    ExportKey       = (PFN_ExportKey)GetProcAddress(module, "ExAdvapiCryptExportKey");
    DestroyKey      = (PFN_DestroyKey)GetProcAddress(module, "ExAdvapiCryptDestroyKey");
    Encrypt         = (PFN_Encrypt)GetProcAddress(module, "ExAdvapiCryptEncrypt");
    Decrypt         = (PFN_Decrypt)GetProcAddress(module, "ExAdvapiCryptDecrypt");
    SignHash        = (PFN_SignHashA)GetProcAddress(module, "ExAdvapiCryptSignHashA");
    VerifySignature = (PFN_VerifySignatureA)GetProcAddress(module, "ExAdvapiCryptVerifySignatureA");
    return AcquireContext && ReleaseContext && CreateHash && HashData && GetHashParam && DestroyHash &&
           GenKey && ImportKey && ExportKey && DestroyKey && Encrypt && Decrypt && SignHash && VerifySignature;
}

static int RunTests(void)
{
    HCRYPTPROV aes = 0;
    Emit("AESPROV: START\r\n");
    if (!ResolveEntryPoints()) {
        Report(FALSE, "resolve-exadvapi-entry-points", GetLastError());
    } else if (!AcquireContext(&aes, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        Report(FALSE, "acquire-prov-rsa-aes-verifycontext", GetLastError());
    } else {
        Report(TRUE, "acquire-prov-rsa-aes-verifycontext", 0);
        CheckHashesAndRouting(aes);
        CheckSignatures(aes);
        CheckXmlEncryption(aes);
        CheckSessionKeys(aes);
        Report(ReleaseContext(aes, 0), "release-context", GetLastError());
    }
    CheckSystemWide();
    Emit("AESPROV: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    if (g_serialLineLength != 0) WriteSerialLine();   /* an unterminated last line */
    return g_failed;
}

void __stdcall start(void) { ExitProcess((UINT)RunTests()); }
