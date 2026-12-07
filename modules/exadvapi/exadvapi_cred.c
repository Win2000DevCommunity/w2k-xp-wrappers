/*============================================================================
 * exadvapi_cred.c -- Windows XP Credential Manager (Cred*) for Windows 2000
 *
 * WHAT THIS IS
 * ------------
 * Windows XP added the Credential Manager API to advapi32.dll -- the family of
 * Cred* functions that store, retrieve, enumerate and delete a user's saved
 * credentials (the "Stored User Names and Passwords" vault). Windows 2000
 * exports none of them, so an XP-era binary that imports, say, CredReadW by
 * name fails to load on Windows 2000. This module supplies the core cluster:
 *
 *     CredWriteW / CredWriteA         store (or replace) a credential
 *     CredReadW  / CredReadA          retrieve one credential by target+type
 *     CredEnumerateW / CredEnumerateA list credentials matching a filter
 *     CredDeleteW / CredDeleteA       remove a credential
 *     CredFree                        release any Cred*-returned buffer
 *
 * The signatures, the single-allocation return model and the error codes were
 * reverse-engineered from XP's advapi32.dll with Ghidra (REA): CredReadW etc.
 * are BOOL functions that SetLastError and return a single buffer the caller
 * frees with CredFree, which is literally LocalFree; CredpConvertCredential
 * returns ERROR_INVALID_PARAMETER (0x57) for a NULL credential and
 * ERROR_NOT_ENOUGH_MEMORY (8) on allocation failure; and the credential blob is
 * encrypted at rest (XP uses SystemFunction040 / RtlEncryptMemory over an
 * lsass-side store reached by RPC).
 *
 * HOW IT IS IMPLEMENTED (genuinely, no stubs)
 * -------------------------------------------
 * XP's real transport is RPC to lsass, which owns the vault. That transport is
 * not the contract an application depends on -- the contract is "a credential I
 * write can be read, enumerated and deleted, and its secret is not stored in
 * clear text." This module honours that contract entirely on primitives
 * Windows 2000 already ships:
 *
 *   * Storage: a per-user registry subtree under
 *       HKCU\Software\ExWrapper\CredentialStore\<type>\<target>
 *     one REG_BINARY value per credential (value name = the target name, which
 *     makes lookup and the case-insensitive matching the vault uses fall out of
 *     the registry's own case-insensitive value-name semantics). A credential
 *     is keyed by (TargetName, Type), exactly as the real vault keys it, so the
 *     type lives in the subkey path.
 *   * Encryption at rest: the serialized credential is sealed with Windows
 *     2000's own DPAPI (crypt32!CryptProtectData, resolved on demand so the
 *     module carries no static crypt32 dependency) under the current user, and
 *     unsealed with CryptUnprotectData on read. DPAPI shipped in Windows 2000,
 *     so the secret is genuinely protected, as on XP -- not stored in clear.
 *
 * SCOPE (stated honestly): this is the core read/write/enumerate/delete/free
 * cluster that applications actually use. The marshalling helpers
 * (CredMarshal/Unmarshal/Cred*DomainCredentials/CredGetTargetInfo/CredRename)
 * are a separate follow-on and are tracked in DEFERRED_LOWLEVEL.md, not stubbed
 * here. The at-rest format is this module's own (DPAPI-sealed); it is not the
 * byte-compatible XP vault format, because no application reads another
 * machine's raw vault -- the API round-trip is the contract, and that is what
 * the comparative test validates identically on W2K (shim) and XP (native).
 *==========================================================================*/

#include "excore.h"

/*----------------------------------------------------------------------------
 * Block copy/clear are defined once in exadvapi.c (same DLL); declare, don't
 * redefine, so there is exactly one definition in the module.
 *--------------------------------------------------------------------------*/
void *memcpy(void *dst, const void *src, unsigned int n);
void *memset(void *dst, int value, unsigned int n);

/*----------------------------------------------------------------------------
 * Win32 error codes, registry constants and DPAPI flags used below (the
 * freestanding excore.h does not declare them).
 *--------------------------------------------------------------------------*/
#define ERROR_SUCCESS_              0L
#define ERROR_FILE_NOT_FOUND_       2L
#define ERROR_NOT_ENOUGH_MEMORY_    8L
#define ERROR_INVALID_PARAMETER_    87L
#define ERROR_INVALID_FLAGS_        1004L
#define ERROR_NOT_FOUND_            1168L     /* the Cred "no such credential" code */
#define ERROR_NO_MORE_ITEMS_        259L
#define ERROR_MORE_DATA_            234L
#define ERROR_NOT_SUPPORTED_        50L

#define HKEY_CURRENT_USER_          ((HANDLE)(ULONG_PTR)0x80000001u)
#define KEY_ALL_ACCESS_             0x000F003Fu
#define REG_BINARY_                 3u
#define CRYPTPROTECT_UI_FORBIDDEN_  0x1u

/* Credential types span 1..CRED_TYPE_MAXIMUM; enumerate covers them all. */
#define CRED_TYPE_MINIMUM_          1u
#define CRED_TYPE_MAXIMUM_          7u

/* CRED_ENUMERATE_ALL_CREDENTIALS: Filter must then be NULL. */
#define CRED_ENUMERATE_ALL_         0x1u

/* Serialized-blob magic/version, so a corrupt or foreign value is rejected. */
#define CRED_FLAT_MAGIC_            0x43784557u   /* 'WExC' */
#define CRED_FLAT_VERSION_          1u

#define ALIGN4_(n)                  (((n) + 3u) & ~3u)

/*----------------------------------------------------------------------------
 * The public CREDENTIAL structures (wincred.h), unchanged since Windows XP.
 * The comparative test's XP-native round-trip exercises these exact offsets,
 * so a wrong layout would fail against native XP, not merely against the shim.
 *--------------------------------------------------------------------------*/
typedef struct _CREDENTIAL_ATTRIBUTEW {
    LPWSTR Keyword;
    DWORD  Flags;
    DWORD  ValueSize;
    BYTE  *Value;
} CREDENTIAL_ATTRIBUTEW;

typedef struct _CREDENTIALW {
    DWORD                  Flags;
    DWORD                  Type;
    LPWSTR                 TargetName;
    LPWSTR                 Comment;
    FILETIME               LastWritten;
    DWORD                  CredentialBlobSize;
    BYTE                  *CredentialBlob;
    DWORD                  Persist;
    DWORD                  AttributeCount;
    CREDENTIAL_ATTRIBUTEW *Attributes;
    LPWSTR                 TargetAlias;
    LPWSTR                 UserName;
} CREDENTIALW;

typedef struct _CREDENTIAL_ATTRIBUTEA {
    LPSTR  Keyword;
    DWORD  Flags;
    DWORD  ValueSize;
    BYTE  *Value;
} CREDENTIAL_ATTRIBUTEA;

typedef struct _CREDENTIALA {
    DWORD                  Flags;
    DWORD                  Type;
    LPSTR                  TargetName;
    LPSTR                  Comment;
    FILETIME               LastWritten;
    DWORD                  CredentialBlobSize;
    BYTE                  *CredentialBlob;
    DWORD                  Persist;
    DWORD                  AttributeCount;
    CREDENTIAL_ATTRIBUTEA *Attributes;
    LPSTR                  TargetAlias;
    LPSTR                  UserName;
} CREDENTIALA;

/* The serialized header written to the store (packed: 13 DWORDs = 52 bytes). */
typedef struct _CRED_FLAT_HDR {
    DWORD magic, version, flags, type;
    DWORD lastLow, lastHigh;          /* FILETIME, stamped at write time       */
    DWORD persist, blobSize, attrCount;
    DWORD tnChars, cmtChars, taChars, unChars;   /* string lengths incl. NUL;  */
                                                 /* 0 means the field is absent */
} CRED_FLAT_HDR;

/* DPAPI plaintext/ciphertext descriptor. */
typedef struct _DATA_BLOB { DWORD cbData; BYTE *pbData; } DATA_BLOB;

/*----------------------------------------------------------------------------
 * Imports. Registry + heap + time come from Windows 2000 directly; DPAPI is
 * resolved on demand (crypt32 is not in the module's static link set).
 *--------------------------------------------------------------------------*/
__declspec(dllimport) LONG  WINAPI RegCreateKeyExW(HANDLE,LPCWSTR,DWORD,LPWSTR,DWORD,DWORD,PVOID,HANDLE*,PDWORD);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HANDLE,LPCWSTR,DWORD,DWORD,HANDLE*);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HANDLE,LPCWSTR,DWORD,DWORD,const BYTE*,DWORD);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HANDLE,LPCWSTR,PDWORD,PDWORD,BYTE*,PDWORD);
__declspec(dllimport) LONG  WINAPI RegDeleteValueW(HANDLE,LPCWSTR);
__declspec(dllimport) LONG  WINAPI RegEnumValueW(HANDLE,DWORD,LPWSTR,PDWORD,PDWORD,PDWORD,BYTE*,PDWORD);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HANDLE);

__declspec(dllimport) HANDLE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE,LPCSTR);
__declspec(dllimport) PVOID  WINAPI LocalAlloc(UINT,SIZE_T);
__declspec(dllimport) PVOID  WINAPI LocalFree(PVOID);
__declspec(dllimport) VOID   WINAPI GetSystemTimeAsFileTime(LPFILETIME);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);

#define LMEM_FIXED_ 0x0000u

/* ExCore's locale-correct ANSI<->Unicode conversion (for the A variants). */
EXCORE_API INT WINAPI ExCoreAnsiToWide(LPCSTR, INT, LPWSTR, INT);
EXCORE_API INT WINAPI ExCoreWideToAnsi(LPCWSTR, INT, LPSTR, INT);

/*============================================================================
 * SECTION 1 -- small helpers
 *==========================================================================*/

/* Length of a NUL-terminated wide string, in characters (excluding the NUL). */
static DWORD WStrLen(LPCWSTR s)
{
    DWORD n = 0;
    if (s) while (s[n]) n++;
    return n;
}

/* Append the decimal spelling of a small credential type to a wide buffer that
   already holds the store path and a trailing backslash. Type is 1..7, so one
   or two digits; the buffer must have room. */
static void AppendTypeDigits(LPWSTR buffer, DWORD type)
{
    WCHAR tmp[12];
    int   i = 0, j;
    DWORD end = WStrLen(buffer);
    if (type == 0) { tmp[i++] = '0'; }
    else while (type) { tmp[i++] = (WCHAR)('0' + (type % 10u)); type /= 10u; }
    for (j = 0; j < i; j++) buffer[end + j] = tmp[i - 1 - j];   /* reverse */
    buffer[end + i] = 0;
}

/* Build HKCU\Software\ExWrapper\CredentialStore\<type> into 'pathOut' and open
   (or, when create is TRUE, create) it. Returns a Win32 error code. */
static DWORD OpenStoreKey(DWORD type, BOOL create, HANDLE *keyOut)
{
    /* Built element-by-element so the module needs no wide string-literal data
       section (deterministic across the freestanding build). */
    static const WCHAR base[] = {
        'S','o','f','t','w','a','r','e','\\','E','x','W','r','a','p','p','e','r',
        '\\','C','r','e','d','e','n','t','i','a','l','S','t','o','r','e','\\', 0 };
    WCHAR  path[64];
    DWORD  i = 0, disposition = 0;
    LONG   rc;

    for (i = 0; base[i]; i++) path[i] = base[i];
    path[i] = 0;
    AppendTypeDigits(path, type);          /* ...CredentialStore\<type> */

    if (create)
        rc = RegCreateKeyExW(HKEY_CURRENT_USER_, path, 0, NULL, 0,
                             KEY_ALL_ACCESS_, NULL, keyOut, &disposition);
    else
        rc = RegOpenKeyExW(HKEY_CURRENT_USER_, path, 0, KEY_ALL_ACCESS_, keyOut);
    return (DWORD)rc;
}

/*---- DPAPI, resolved on demand ---------------------------------------------*/
typedef BOOL (WINAPI *PFN_CryptProtectData)(DATA_BLOB*, LPCWSTR, DATA_BLOB*, PVOID, PVOID, DWORD, DATA_BLOB*);
typedef BOOL (WINAPI *PFN_CryptUnprotectData)(DATA_BLOB*, LPWSTR*, DATA_BLOB*, PVOID, PVOID, DWORD, DATA_BLOB*);
static PFN_CryptProtectData   g_protect;
static PFN_CryptUnprotectData g_unprotect;

static BOOL EnsureDpapi(void)
{
    HANDLE crypt32;
    if (g_protect && g_unprotect) return TRUE;
    crypt32 = LoadLibraryA("crypt32.dll");
    if (!crypt32) return FALSE;
    g_protect   = (PFN_CryptProtectData)   GetProcAddress(crypt32, "CryptProtectData");
    g_unprotect = (PFN_CryptUnprotectData) GetProcAddress(crypt32, "CryptUnprotectData");
    return (g_protect && g_unprotect) ? TRUE : FALSE;
}

/* A non-NULL data description. Windows 2000's early DPAPI (unlike XP+) rejects
   a NULL szDataDescr from CryptProtectData with ERROR_INVALID_PARAMETER, so one
   is always supplied. Built element-by-element (no wide string-literal section). */
static const WCHAR g_credDescr[] = {
    'E','x','W','r','a','p','p','e','r',' ','C','r','e','d','e','n','t','i','a','l', 0 };

/* Seal 'in' with the current user's DPAPI key. On success *out points at a
   DPAPI-allocated (LocalAlloc) buffer the caller must LocalFree. */
static DWORD ProtectBuffer(const BYTE *in, DWORD inLen, BYTE **out, DWORD *outLen)
{
    DATA_BLOB plain, sealed;
    if (!EnsureDpapi()) return ERROR_NOT_SUPPORTED_;
    plain.cbData = inLen; plain.pbData = (BYTE *)in;
    sealed.cbData = 0;    sealed.pbData = NULL;
    if (!g_protect(&plain, g_credDescr, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN_, &sealed))
        return GetLastError();
    *out = sealed.pbData; *outLen = sealed.cbData;
    return 0;
}

/* Unseal; *out is a DPAPI-allocated (LocalAlloc) buffer the caller LocalFrees. */
static DWORD UnprotectBuffer(const BYTE *in, DWORD inLen, BYTE **out, DWORD *outLen)
{
    DATA_BLOB sealed, plain;
    if (!EnsureDpapi()) return ERROR_NOT_SUPPORTED_;
    sealed.cbData = inLen; sealed.pbData = (BYTE *)in;
    plain.cbData = 0;      plain.pbData = NULL;
    if (!g_unprotect(&sealed, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN_, &plain))
        return GetLastError();
    *out = plain.pbData; *outLen = plain.cbData;
    return 0;
}

/*============================================================================
 * SECTION 2 -- serialization (CREDENTIALW <-> flat blob)
 *==========================================================================*/

/*
 * SerializeCredential -- flatten a CREDENTIALW into a self-describing buffer
 * (LocalAlloc'd, returned via *flatOut). The caller then seals and stores it.
 * The system owns LastWritten, so it is stamped here with the current time.
 * Returns a Win32 error code (0 on success).
 */
static DWORD SerializeCredential(const CREDENTIALW *c, BYTE **flatOut, DWORD *flatLenOut)
{
    DWORD tn, cmt, ta, un, i, size;
    BYTE *buf, *p;
    CRED_FLAT_HDR *h;
    FILETIME now;

    if (!c || !c->TargetName) return ERROR_INVALID_PARAMETER_;

    tn  = WStrLen(c->TargetName) + 1;                 /* required, incl. NUL   */
    cmt = c->Comment     ? WStrLen(c->Comment) + 1     : 0;
    ta  = c->TargetAlias ? WStrLen(c->TargetAlias) + 1 : 0;
    un  = c->UserName    ? WStrLen(c->UserName) + 1    : 0;

    size = sizeof(CRED_FLAT_HDR);
    size += (tn + cmt + ta + un) * (DWORD)sizeof(WCHAR) + c->CredentialBlobSize;
    for (i = 0; i < c->AttributeCount; i++) {
        const CREDENTIAL_ATTRIBUTEW *a = &c->Attributes[i];
        size += 3u * (DWORD)sizeof(DWORD);                       /* kwChars,Flags,ValueSize */
        size += (WStrLen(a->Keyword) + 1) * (DWORD)sizeof(WCHAR) + a->ValueSize;
    }

    buf = (BYTE *)LocalAlloc(LMEM_FIXED_, size);
    if (!buf) return ERROR_NOT_ENOUGH_MEMORY_;

    h = (CRED_FLAT_HDR *)buf;
    h->magic = CRED_FLAT_MAGIC_; h->version = CRED_FLAT_VERSION_;
    h->flags = c->Flags; h->type = c->Type;
    GetSystemTimeAsFileTime(&now);
    h->lastLow = now.dwLowDateTime; h->lastHigh = now.dwHighDateTime;
    h->persist = c->Persist; h->blobSize = c->CredentialBlobSize;
    h->attrCount = c->AttributeCount;
    h->tnChars = tn; h->cmtChars = cmt; h->taChars = ta; h->unChars = un;

    p = buf + sizeof(CRED_FLAT_HDR);
    memcpy(p, c->TargetName, tn * sizeof(WCHAR));           p += tn * sizeof(WCHAR);
    if (cmt) { memcpy(p, c->Comment,     cmt * sizeof(WCHAR)); p += cmt * sizeof(WCHAR); }
    if (ta)  { memcpy(p, c->TargetAlias, ta  * sizeof(WCHAR)); p += ta  * sizeof(WCHAR); }
    if (un)  { memcpy(p, c->UserName,    un  * sizeof(WCHAR)); p += un  * sizeof(WCHAR); }
    if (c->CredentialBlobSize) {
        memcpy(p, c->CredentialBlob, c->CredentialBlobSize);
        p += c->CredentialBlobSize;
    }
    for (i = 0; i < c->AttributeCount; i++) {
        const CREDENTIAL_ATTRIBUTEW *a = &c->Attributes[i];
        DWORD kw = WStrLen(a->Keyword) + 1;
        *(DWORD *)p = kw;           p += sizeof(DWORD);
        *(DWORD *)p = a->Flags;     p += sizeof(DWORD);
        *(DWORD *)p = a->ValueSize; p += sizeof(DWORD);
        memcpy(p, a->Keyword, kw * sizeof(WCHAR)); p += kw * sizeof(WCHAR);
        if (a->ValueSize) { memcpy(p, a->Value, a->ValueSize); p += a->ValueSize; }
    }

    *flatOut = buf; *flatLenOut = size;
    return 0;
}

/*
 * MaterializeCredential -- turn a flat blob back into a CREDENTIALW held in ONE
 * allocation (so CredFree / LocalFree releases the whole thing). Two modes:
 *   dst == NULL : return the number of bytes the single allocation will need.
 *   dst != NULL : lay the CREDENTIALW and all its referenced data into dst.
 * Returns the (4-aligned) byte count, or 0 if the blob is malformed. The size
 * pass and the fill pass share one body so they can never disagree.
 */
static DWORD MaterializeCredential(BYTE *dst, const BYTE *flat, DWORD flatLen)
{
    const CRED_FLAT_HDR *h = (const CRED_FLAT_HDR *)flat;
    const BYTE  *p;
    const WCHAR *tn, *cmt, *ta, *un;
    const BYTE  *blob, *attrStart;
    DWORD        need, attrArrOff = 0, i;

    if (flatLen < sizeof(CRED_FLAT_HDR) ||
        h->magic != CRED_FLAT_MAGIC_ || h->version != CRED_FLAT_VERSION_ ||
        h->tnChars == 0)
        return 0;

    /* Locate each payload region inside the flat buffer (read-only walk). */
    p   = flat + sizeof(CRED_FLAT_HDR);
    tn  = (const WCHAR *)p; p += h->tnChars  * sizeof(WCHAR);
    cmt = NULL; if (h->cmtChars) { cmt = (const WCHAR *)p; p += h->cmtChars * sizeof(WCHAR); }
    ta  = NULL; if (h->taChars)  { ta  = (const WCHAR *)p; p += h->taChars  * sizeof(WCHAR); }
    un  = NULL; if (h->unChars)  { un  = (const WCHAR *)p; p += h->unChars  * sizeof(WCHAR); }
    blob = NULL; if (h->blobSize) { blob = p; p += h->blobSize; }
    attrStart = p;

    /* Size the single output allocation. */
    need  = (DWORD)sizeof(CREDENTIALW);
    need += (h->tnChars + h->cmtChars + h->taChars + h->unChars) * (DWORD)sizeof(WCHAR);
    need += h->blobSize;
    if (h->attrCount) {
        const BYTE *q = attrStart;
        need = ALIGN4_(need);
        attrArrOff = need;
        need += h->attrCount * (DWORD)sizeof(CREDENTIAL_ATTRIBUTEW);
        for (i = 0; i < h->attrCount; i++) {
            DWORD kw = *(const DWORD *)q, vs = *(const DWORD *)(q + 8);
            q += 3u * sizeof(DWORD) + kw * sizeof(WCHAR) + vs;
            need += kw * (DWORD)sizeof(WCHAR) + vs;
        }
    }
    need = ALIGN4_(need);
    if (!dst) return need;

    /* Fill. All pointer fields are made to point inside dst. */
    {
        CREDENTIALW *c = (CREDENTIALW *)dst;
        BYTE *o = dst + sizeof(CREDENTIALW);
        memset(c, 0, sizeof(CREDENTIALW));
        c->Flags = h->flags; c->Type = h->type; c->Persist = h->persist;
        c->LastWritten.dwLowDateTime  = h->lastLow;
        c->LastWritten.dwHighDateTime = h->lastHigh;

        memcpy(o, tn, h->tnChars * sizeof(WCHAR)); c->TargetName = (LPWSTR)o;
        o += h->tnChars * sizeof(WCHAR);
        if (cmt) { memcpy(o, cmt, h->cmtChars * sizeof(WCHAR)); c->Comment     = (LPWSTR)o; o += h->cmtChars * sizeof(WCHAR); }
        if (ta)  { memcpy(o, ta,  h->taChars  * sizeof(WCHAR)); c->TargetAlias = (LPWSTR)o; o += h->taChars  * sizeof(WCHAR); }
        if (un)  { memcpy(o, un,  h->unChars  * sizeof(WCHAR)); c->UserName    = (LPWSTR)o; o += h->unChars  * sizeof(WCHAR); }
        if (blob) {
            memcpy(o, blob, h->blobSize);
            c->CredentialBlob = o; c->CredentialBlobSize = h->blobSize;
            o += h->blobSize;
        }
        if (h->attrCount) {
            const BYTE *q = attrStart;
            CREDENTIAL_ATTRIBUTEW *arr = (CREDENTIAL_ATTRIBUTEW *)(dst + attrArrOff);
            BYTE *ao = (BYTE *)arr + h->attrCount * sizeof(CREDENTIAL_ATTRIBUTEW);
            c->Attributes = arr; c->AttributeCount = h->attrCount;
            for (i = 0; i < h->attrCount; i++) {
                DWORD kw = *(const DWORD *)q;
                DWORD af = *(const DWORD *)(q + 4);
                DWORD vs = *(const DWORD *)(q + 8);
                const WCHAR *kwp = (const WCHAR *)(q + 12);
                const BYTE  *vp  = (const BYTE *)(q + 12) + kw * sizeof(WCHAR);
                q = vp + vs;
                memcpy(ao, kwp, kw * sizeof(WCHAR)); arr[i].Keyword = (LPWSTR)ao; ao += kw * sizeof(WCHAR);
                arr[i].Flags = af; arr[i].ValueSize = vs;
                if (vs) { memcpy(ao, vp, vs); arr[i].Value = ao; ao += vs; }
                else      arr[i].Value = NULL;
            }
        }
    }
    return need;
}

/*============================================================================
 * SECTION 3 -- the store (registry + DPAPI)
 *==========================================================================*/

/* Store a sealed credential value under (type, targetName). */
static DWORD StorePut(DWORD type, LPCWSTR targetName, const BYTE *sealed, DWORD sealedLen)
{
    HANDLE key;
    DWORD  e = OpenStoreKey(type, TRUE, &key);
    if (e) return e;
    e = (DWORD)RegSetValueExW(key, targetName, 0, REG_BINARY_, sealed, sealedLen);
    RegCloseKey(key);
    return e;
}

/*
 * StoreGet -- read and unseal the credential under (type, targetName). On
 * success *flatOut is a DPAPI-allocated (LocalAlloc) plaintext the caller
 * LocalFrees. Missing credential -> ERROR_NOT_FOUND.
 */
static DWORD StoreGet(DWORD type, LPCWSTR targetName, BYTE **flatOut, DWORD *flatLenOut)
{
    HANDLE key;
    DWORD  e, valType = 0, sealedLen = 0;
    BYTE  *sealed;
    LONG   rc;

    e = OpenStoreKey(type, FALSE, &key);
    if (e) return ERROR_NOT_FOUND_;                 /* no subkey for this type */

    rc = RegQueryValueExW(key, targetName, NULL, &valType, NULL, &sealedLen);
    if (rc != 0 || sealedLen == 0) { RegCloseKey(key); return ERROR_NOT_FOUND_; }

    sealed = (BYTE *)LocalAlloc(LMEM_FIXED_, sealedLen);
    if (!sealed) { RegCloseKey(key); return ERROR_NOT_ENOUGH_MEMORY_; }

    rc = RegQueryValueExW(key, targetName, NULL, &valType, sealed, &sealedLen);
    RegCloseKey(key);
    if (rc != 0) { LocalFree(sealed); return ERROR_NOT_FOUND_; }

    e = UnprotectBuffer(sealed, sealedLen, flatOut, flatLenOut);
    LocalFree(sealed);
    return e;
}

/*============================================================================
 * SECTION 4 -- the exported Cred* functions (wide)
 *==========================================================================*/

/* BOOL CredWriteW(PCREDENTIALW Credential, DWORD Flags) */
BOOL WINAPI ExAdvapiCredWriteW(CREDENTIALW *credential, DWORD flags)
{
    BYTE *flat = NULL, *sealed = NULL;
    DWORD flatLen = 0, sealedLen = 0, e;
    (void)flags;                                   /* reserved; honoured as 0 */

    e = SerializeCredential(credential, &flat, &flatLen);
    if (e) { SetLastError(e); return FALSE; }

    e = ProtectBuffer(flat, flatLen, &sealed, &sealedLen);
    LocalFree(flat);
    if (e) { SetLastError(e); return FALSE; }

    e = StorePut(credential->Type, credential->TargetName, sealed, sealedLen);
    LocalFree(sealed);                             /* DPAPI-allocated          */
    if (e) { SetLastError(e); return FALSE; }
    return TRUE;
}

/* BOOL CredReadW(LPCWSTR TargetName, DWORD Type, DWORD Flags, PCREDENTIALW *Credential) */
BOOL WINAPI ExAdvapiCredReadW(LPCWSTR targetName, DWORD type, DWORD flags, CREDENTIALW **credential)
{
    BYTE *flat = NULL, *out;
    DWORD flatLen = 0, size, e;
    (void)flags;

    if (!targetName || !credential) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    *credential = NULL;

    e = StoreGet(type, targetName, &flat, &flatLen);
    if (e) { SetLastError(e); return FALSE; }

    size = MaterializeCredential(NULL, flat, flatLen);
    if (!size) { LocalFree(flat); SetLastError(ERROR_NOT_FOUND_); return FALSE; }

    out = (BYTE *)LocalAlloc(LMEM_FIXED_, size);
    if (!out) { LocalFree(flat); SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }

    MaterializeCredential(out, flat, flatLen);
    LocalFree(flat);
    *credential = (CREDENTIALW *)out;
    return TRUE;
}

/* BOOL CredDeleteW(LPCWSTR TargetName, DWORD Type, DWORD Flags) */
BOOL WINAPI ExAdvapiCredDeleteW(LPCWSTR targetName, DWORD type, DWORD flags)
{
    HANDLE key;
    DWORD  e;
    LONG   rc;
    (void)flags;

    if (!targetName) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }

    e = OpenStoreKey(type, FALSE, &key);
    if (e) { SetLastError(ERROR_NOT_FOUND_); return FALSE; }
    rc = RegDeleteValueW(key, targetName);
    RegCloseKey(key);
    if (rc != 0) { SetLastError(ERROR_NOT_FOUND_); return FALSE; }
    return TRUE;
}

/* Case-insensitive test of whether 'target' starts with 'prefix' (prefixLen
   chars). A NULL prefix matches everything; this is the vault's filter rule. */
static BOOL TargetMatchesFilter(LPCWSTR target, LPCWSTR prefix, DWORD prefixLen)
{
    DWORD i;
    WCHAR a, b;
    if (!prefix) return TRUE;
    for (i = 0; i < prefixLen; i++) {
        a = target[i]; b = prefix[i];
        if (a == 0) return FALSE;
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);     /* ASCII fold; targets */
        if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + 32);     /* are case-insensitive */
        if (a != b) return FALSE;
    }
    return TRUE;
}

/*
 * BOOL CredEnumerateW(LPCWSTR Filter, DWORD Flags, DWORD *Count, PCREDENTIALW **Credentials)
 *
 * Walks every credential type, matching each target against the filter (a name
 * prefix, optionally ending in '*'). The matches are returned in ONE allocation
 * -- an array of Count pointers followed by the credentials they point at --
 * so CredFree releases the whole result. No match -> ERROR_NOT_FOUND.
 */
#define CRED_ENUM_NAME_CHARS 1024u          /* value-name buffer (heap, reused) */

BOOL WINAPI ExAdvapiCredEnumerateW(LPCWSTR filter, DWORD flags, DWORD *count, CREDENTIALW ***credentials)
{
    LPCWSTR prefix = NULL;                   /* match directly against the filter */
    DWORD   prefixLen = 0, type, total, found = 0, i;
    BYTE   *block, *writePtr;
    CREDENTIALW **array;
    WCHAR  *nameBuf;

    if (!count || !credentials) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    *count = 0; *credentials = NULL;

    /* CRED_ENUMERATE_ALL_CREDENTIALS requires a NULL filter. */
    if ((flags & CRED_ENUMERATE_ALL_) && filter != NULL) {
        SetLastError(ERROR_INVALID_FLAGS_);
        return FALSE;
    }
    if (filter) {                            /* prefix = filter minus a trailing '*' */
        prefixLen = WStrLen(filter);
        if (prefixLen && filter[prefixLen - 1] == '*') prefixLen--;
        prefix = filter;
    }

    /* One reusable heap buffer for enumerated value names (keeps the stack
       frame small -- large stack arrays would need the unlinkable __chkstk). */
    nameBuf = (WCHAR *)LocalAlloc(LMEM_FIXED_, CRED_ENUM_NAME_CHARS * sizeof(WCHAR));
    if (!nameBuf) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }

    /* Pass 1: count matches and sum the single-allocation size they need. */
    total = 0;
    for (type = CRED_TYPE_MINIMUM_; type <= CRED_TYPE_MAXIMUM_; type++) {
        HANDLE key; DWORD idx = 0;
        if (OpenStoreKey(type, FALSE, &key) != 0) continue;
        for (;;) {
            DWORD nameLen = CRED_ENUM_NAME_CHARS;
            LONG  rc = RegEnumValueW(key, idx, nameBuf, &nameLen, NULL, NULL, NULL, NULL);
            if (rc == ERROR_NO_MORE_ITEMS_) break;
            idx++;
            if (rc != 0) continue;                   /* skip oversized/odd names */
            if (!TargetMatchesFilter(nameBuf, prefix, prefixLen)) continue;
            {
                BYTE *flat = NULL; DWORD flatLen = 0, size;
                if (StoreGet(type, nameBuf, &flat, &flatLen) != 0) continue;
                size = MaterializeCredential(NULL, flat, flatLen);
                LocalFree(flat);
                if (!size) continue;
                total += (DWORD)sizeof(CREDENTIALW *) + size;
                found++;
            }
        }
        RegCloseKey(key);
    }

    if (found == 0) { LocalFree(nameBuf); SetLastError(ERROR_NOT_FOUND_); return FALSE; }

    block = (BYTE *)LocalAlloc(LMEM_FIXED_, total);
    if (!block) { LocalFree(nameBuf); SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }
    array    = (CREDENTIALW **)block;                      /* the pointer array */
    writePtr = block + found * (DWORD)sizeof(CREDENTIALW *);

    /* Pass 2: re-walk, materialize each match into the block (stop at 'found'
       so a concurrent writer cannot overflow the allocation). */
    i = 0;
    for (type = CRED_TYPE_MINIMUM_; type <= CRED_TYPE_MAXIMUM_ && i < found; type++) {
        HANDLE key; DWORD idx = 0;
        if (OpenStoreKey(type, FALSE, &key) != 0) continue;
        for (; i < found;) {
            DWORD nameLen = CRED_ENUM_NAME_CHARS;
            LONG  rc = RegEnumValueW(key, idx, nameBuf, &nameLen, NULL, NULL, NULL, NULL);
            if (rc == ERROR_NO_MORE_ITEMS_) break;
            idx++;
            if (rc != 0) continue;
            if (!TargetMatchesFilter(nameBuf, prefix, prefixLen)) continue;
            {
                BYTE *flat = NULL; DWORD flatLen = 0, size;
                if (StoreGet(type, nameBuf, &flat, &flatLen) != 0) continue;
                size = MaterializeCredential(writePtr, flat, flatLen);
                LocalFree(flat);
                if (!size) continue;
                array[i] = (CREDENTIALW *)writePtr;
                writePtr += size;
                i++;
            }
        }
        RegCloseKey(key);
    }

    LocalFree(nameBuf);
    *count = i;
    *credentials = array;
    return TRUE;
}

/* void CredFree(PVOID Buffer) -- XP's CredFree is LocalFree; match it exactly. */
VOID WINAPI ExAdvapiCredFree(PVOID buffer)
{
    if (buffer) LocalFree(buffer);
}

static LPWSTR WidenDup(LPCSTR s);   /* defined with the ANSI variants below */

/*
 * BOOL CredRenameW(OldTargetName, NewTargetName, Type, Flags) -- move a stored
 * credential to a new target name. Implemented on this module's own store: read
 * the existing credential, re-point its TargetName, write it under the new name,
 * then delete the old entry. A missing source yields ERROR_NOT_FOUND (from the
 * read); the credential's secret and attributes are preserved by the round-trip.
 */
BOOL WINAPI ExAdvapiCredRenameW(LPCWSTR oldTarget, LPCWSTR newTarget, DWORD type, DWORD flags)
{
    CREDENTIALW *cred = NULL;
    BOOL ok;
    (void)flags;
    if (oldTarget == NULL || newTarget == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }

    if (!ExAdvapiCredReadW(oldTarget, type, 0, &cred)) return FALSE;   /* sets last error */
    cred->TargetName = (LPWSTR)newTarget;                             /* the rename */
    ok = ExAdvapiCredWriteW(cred, 0);
    ExAdvapiCredFree(cred);
    if (ok) ExAdvapiCredDeleteW(oldTarget, type, 0);                 /* drop the old entry */
    return ok;
}

/* BOOL CredRenameA(...) -- widen both names through CP_ACP and forward. */
BOOL WINAPI ExAdvapiCredRenameA(LPCSTR oldTarget, LPCSTR newTarget, DWORD type, DWORD flags)
{
    LPWSTR wo, wn;
    BOOL   ok;
    if (oldTarget == NULL || newTarget == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    wo = WidenDup(oldTarget);
    wn = WidenDup(newTarget);
    if (wo == NULL || wn == NULL) {
        if (wo) LocalFree(wo); if (wn) LocalFree(wn);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE;
    }
    ok = ExAdvapiCredRenameW(wo, wn, type, flags);
    LocalFree(wo); LocalFree(wn);
    return ok;
}

/*============================================================================
 * SECTION 5 -- the ANSI variants
 *
 * Each converts its string fields through CP_ACP (ExCore) and reuses the wide
 * implementation. Credential blobs and attribute values are opaque bytes and
 * are passed through unchanged, exactly as the real A functions do.
 *==========================================================================*/

/* Widen an optional ANSI string into a freshly LocalAlloc'd wide string
   (NULL stays NULL). Returns NULL on NULL input or on allocation failure; the
   caller treats a conversion failure as a NULL field. */
static LPWSTR WidenDup(LPCSTR s)
{
    INT chars;
    LPWSTR w;
    if (!s) return NULL;
    chars = ExCoreAnsiToWide(s, -1, NULL, 0);          /* includes NUL */
    if (chars <= 0) return NULL;
    w = (LPWSTR)LocalAlloc(LMEM_FIXED_, (DWORD)chars * sizeof(WCHAR));
    if (!w) return NULL;
    ExCoreAnsiToWide(s, -1, w, chars);
    return w;
}

/* BOOL CredWriteA(PCREDENTIALA Credential, DWORD Flags) */
BOOL WINAPI ExAdvapiCredWriteA(CREDENTIALA *credential, DWORD flags)
{
    CREDENTIALW cw;
    CREDENTIAL_ATTRIBUTEW *wattrs = NULL;
    BOOL ok;
    DWORD i;

    if (!credential || !credential->TargetName) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }

    memset(&cw, 0, sizeof(cw));
    cw.Flags = credential->Flags; cw.Type = credential->Type; cw.Persist = credential->Persist;
    cw.CredentialBlob = credential->CredentialBlob;           /* opaque bytes */
    cw.CredentialBlobSize = credential->CredentialBlobSize;
    cw.TargetName  = WidenDup(credential->TargetName);
    cw.Comment     = WidenDup(credential->Comment);
    cw.TargetAlias = WidenDup(credential->TargetAlias);
    cw.UserName    = WidenDup(credential->UserName);

    if (credential->AttributeCount && credential->Attributes) {
        wattrs = (CREDENTIAL_ATTRIBUTEW *)LocalAlloc(LMEM_FIXED_,
                   credential->AttributeCount * (DWORD)sizeof(CREDENTIAL_ATTRIBUTEW));
        if (wattrs) {
            cw.Attributes = wattrs; cw.AttributeCount = credential->AttributeCount;
            for (i = 0; i < credential->AttributeCount; i++) {
                wattrs[i].Keyword   = WidenDup(credential->Attributes[i].Keyword);
                wattrs[i].Flags     = credential->Attributes[i].Flags;
                wattrs[i].ValueSize = credential->Attributes[i].ValueSize;
                wattrs[i].Value     = credential->Attributes[i].Value;   /* opaque */
            }
        }
    }

    if (!cw.TargetName) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); ok = FALSE; }
    else ok = ExAdvapiCredWriteW(&cw, flags);

    /* Release the temporary wide strings. */
    if (cw.TargetName)  LocalFree(cw.TargetName);
    if (cw.Comment)     LocalFree(cw.Comment);
    if (cw.TargetAlias) LocalFree(cw.TargetAlias);
    if (cw.UserName)    LocalFree(cw.UserName);
    if (wattrs) {
        for (i = 0; i < cw.AttributeCount; i++)
            if (wattrs[i].Keyword) LocalFree(wattrs[i].Keyword);
        LocalFree(wattrs);
    }
    return ok;
}

/* Narrow an optional wide string into the output buffer 'o', returning the
   LPSTR (inside 'o') or NULL; advances *o past the written bytes. */
static LPSTR NarrowInto(BYTE **o, LPCWSTR s)
{
    INT bytes;
    LPSTR dst;
    if (!s) return NULL;
    bytes = ExCoreWideToAnsi(s, -1, NULL, 0);          /* includes NUL */
    if (bytes <= 0) return NULL;
    dst = (LPSTR)*o;
    ExCoreWideToAnsi(s, -1, dst, bytes);
    *o += bytes;
    return dst;
}

/* Measure the ANSI byte-length (incl. NUL) an optional wide string needs. */
static DWORD NarrowSize(LPCWSTR s)
{
    INT bytes;
    if (!s) return 0;
    bytes = ExCoreWideToAnsi(s, -1, NULL, 0);
    return (bytes > 0) ? (DWORD)bytes : 0;
}

/*
 * AnsiCredBuild -- the ANSI twin of MaterializeCredential. Two modes:
 *   dst == NULL : return the single-allocation byte count a CREDENTIALA needs.
 *   dst != NULL : lay a CREDENTIALA (with all its narrowed strings, the opaque
 *                 blob and the attributes) into dst.
 * Returns the 4-aligned byte count. One body, so measure and fill agree.
 */
static DWORD AnsiCredBuild(BYTE *dst, const CREDENTIALW *cw)
{
    DWORD need, i, attrOff = 0;

    need  = (DWORD)sizeof(CREDENTIALA);
    need += NarrowSize(cw->TargetName) + NarrowSize(cw->Comment)
          + NarrowSize(cw->TargetAlias) + NarrowSize(cw->UserName)
          + cw->CredentialBlobSize;
    if (cw->AttributeCount) {
        need = ALIGN4_(need);
        attrOff = need;
        need += cw->AttributeCount * (DWORD)sizeof(CREDENTIAL_ATTRIBUTEA);
        for (i = 0; i < cw->AttributeCount; i++)
            need += NarrowSize(cw->Attributes[i].Keyword) + cw->Attributes[i].ValueSize;
    }
    need = ALIGN4_(need);
    if (!dst) return need;

    {
        CREDENTIALA *ca = (CREDENTIALA *)dst;
        BYTE *o = dst + sizeof(CREDENTIALA);
        memset(ca, 0, sizeof(CREDENTIALA));
        ca->Flags = cw->Flags; ca->Type = cw->Type; ca->Persist = cw->Persist;
        ca->LastWritten = cw->LastWritten;
        ca->TargetName  = NarrowInto(&o, cw->TargetName);
        ca->Comment     = NarrowInto(&o, cw->Comment);
        ca->TargetAlias = NarrowInto(&o, cw->TargetAlias);
        ca->UserName    = NarrowInto(&o, cw->UserName);
        if (cw->CredentialBlobSize) {
            memcpy(o, cw->CredentialBlob, cw->CredentialBlobSize);
            ca->CredentialBlob = o; ca->CredentialBlobSize = cw->CredentialBlobSize;
            o += cw->CredentialBlobSize;
        }
        if (cw->AttributeCount) {
            CREDENTIAL_ATTRIBUTEA *arr = (CREDENTIAL_ATTRIBUTEA *)(dst + attrOff);
            BYTE *ao = (BYTE *)arr + cw->AttributeCount * sizeof(CREDENTIAL_ATTRIBUTEA);
            ca->Attributes = arr; ca->AttributeCount = cw->AttributeCount;
            for (i = 0; i < cw->AttributeCount; i++) {
                arr[i].Keyword   = NarrowInto(&ao, cw->Attributes[i].Keyword);
                arr[i].Flags     = cw->Attributes[i].Flags;
                arr[i].ValueSize = cw->Attributes[i].ValueSize;
                if (cw->Attributes[i].ValueSize) {
                    memcpy(ao, cw->Attributes[i].Value, cw->Attributes[i].ValueSize);
                    arr[i].Value = ao; ao += cw->Attributes[i].ValueSize;
                } else arr[i].Value = NULL;
            }
        }
    }
    return need;
}

/* Convert one wide CREDENTIALW into a standalone single-allocation CREDENTIALA
   (returned via *out, freed by CredFree). Returns a Win32 error code. */
static DWORD WideCredToAnsiAlloc(const CREDENTIALW *cw, CREDENTIALA **out)
{
    DWORD size  = AnsiCredBuild(NULL, cw);
    BYTE *block = (BYTE *)LocalAlloc(LMEM_FIXED_, size);
    if (!block) return ERROR_NOT_ENOUGH_MEMORY_;
    AnsiCredBuild(block, cw);
    *out = (CREDENTIALA *)block;
    return 0;
}

/* BOOL CredReadA(LPCSTR TargetName, DWORD Type, DWORD Flags, PCREDENTIALA *Credential) */
BOOL WINAPI ExAdvapiCredReadA(LPCSTR targetName, DWORD type, DWORD flags, CREDENTIALA **credential)
{
    LPWSTR wtarget;
    CREDENTIALW *cw = NULL;
    CREDENTIALA *ca = NULL;
    DWORD e;

    if (!targetName || !credential) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    *credential = NULL;

    wtarget = WidenDup(targetName);
    if (!wtarget) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }

    if (!ExAdvapiCredReadW(wtarget, type, flags, &cw)) { LocalFree(wtarget); return FALSE; }
    LocalFree(wtarget);

    e = WideCredToAnsiAlloc(cw, &ca);
    ExAdvapiCredFree(cw);
    if (e) { SetLastError(e); return FALSE; }
    *credential = ca;
    return TRUE;
}

/* BOOL CredDeleteA(LPCSTR TargetName, DWORD Type, DWORD Flags) */
BOOL WINAPI ExAdvapiCredDeleteA(LPCSTR targetName, DWORD type, DWORD flags)
{
    LPWSTR wtarget;
    BOOL   ok;
    if (!targetName) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    wtarget = WidenDup(targetName);
    if (!wtarget) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }
    ok = ExAdvapiCredDeleteW(wtarget, type, flags);
    LocalFree(wtarget);
    return ok;
}

/* BOOL CredEnumerateA(LPCSTR Filter, DWORD Flags, DWORD *Count, PCREDENTIALA **Credentials) */
BOOL WINAPI ExAdvapiCredEnumerateA(LPCSTR filter, DWORD flags, DWORD *count, CREDENTIALA ***credentials)
{
    LPWSTR  wfilter = NULL;
    CREDENTIALW **wlist = NULL;
    DWORD   wcount = 0, i, total;
    BYTE   *block, *writePtr;
    CREDENTIALA **array;

    if (!count || !credentials) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    *count = 0; *credentials = NULL;

    if (filter) { wfilter = WidenDup(filter); if (!wfilter) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; } }

    if (!ExAdvapiCredEnumerateW(wfilter, flags, &wcount, &wlist)) {
        if (wfilter) LocalFree(wfilter);
        return FALSE;                                /* last error already set */
    }
    if (wfilter) LocalFree(wfilter);

    /* Size one ANSI result block: an array of wcount pointers + each ANSI cred
       (measured with the same two-pass builder used to fill them). */
    total = wcount * (DWORD)sizeof(CREDENTIALA *);
    for (i = 0; i < wcount; i++)
        total += AnsiCredBuild(NULL, wlist[i]);

    block = (BYTE *)LocalAlloc(LMEM_FIXED_, total);
    if (!block) { ExAdvapiCredFree(wlist); SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }
    array    = (CREDENTIALA **)block;
    writePtr = block + wcount * (DWORD)sizeof(CREDENTIALA *);

    for (i = 0; i < wcount; i++) {
        DWORD per = AnsiCredBuild(writePtr, wlist[i]);   /* materialize into the block */
        array[i] = (CREDENTIALA *)writePtr;
        writePtr += per;
    }

    ExAdvapiCredFree(wlist);
    *count = wcount;
    *credentials = array;
    return TRUE;
}
