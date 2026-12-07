/*============================================================================
 * exadvapi_credmarshal.c -- Credential marshaling (Cred*MarshalCredential)
 *
 * WHAT THIS IS
 * ------------
 * Windows XP added the credential-marshaling helpers to advapi32:
 *
 *     CredMarshalCredentialW   / CredMarshalCredentialA
 *     CredUnmarshalCredentialW / CredUnmarshalCredentialA
 *     CredIsMarshaledCredentialW / CredIsMarshaledCredentialA
 *
 * They convert a credential (a certificate hash, a target user name, or an
 * opaque binary blob) to and from a printable text form that can travel in a
 * target-name string. Windows 2000 exports none of them. These are pure codec
 * routines -- no kernel facility, no RPC -- so the shim reproduces the exact
 * wire format and is fully round-trippable.
 *
 * THE FORMAT (reverse-engineered from XP advapi32)
 * ------------------------------------------------
 * A marshaled credential is the two characters "@@", then one type character,
 * then the payload in a padless Base64 variant:
 *
 *     type character  = 'A' + CredMarshalType
 *                       CertCredential(1)            -> 'B'
 *                       UsernameTargetCredential(2)  -> 'C'
 *                       BinaryBlobCredential(3)      -> 'D'
 *     Base64 alphabet = A..Z a..z 0..9 '#' '-'   (indices 0..63)
 *     grouping        = little-endian, 3 bytes -> 4 chars; a 1- or 2-byte tail
 *                       emits 2 or 3 chars (no '=' padding)
 *
 * Payload per type (each chunk Base64-encoded independently, matching XP):
 *     Cert     : the 20-byte certificate hash.
 *     Username : the 4-byte byte-length of the user name, then the user-name
 *                UTF-16 bytes.
 *     Binary   : the 4-byte blob length, then the blob bytes.
 *
 * The whole marshaled string is pure ASCII, so the wide and ANSI forms differ
 * only in the width of the returned string and, for a user name, in widening
 * the caller's ANSI name to UTF-16 before encoding (so a value marshaled by one
 * form unmarshals cleanly through the other, exactly as on XP).
 *
 * The returned string / structure is a single LocalAlloc block the caller
 * releases with CredFree (== LocalFree), matching the native contract.
 *============================================================================*/
#include "excore.h"

typedef BYTE *LPBYTE;   /* excore.h does not define this Win32 alias */

#define ERROR_INVALID_PARAMETER_ 87
#define LMEM_FIXED_              0x0000
#define CERT_HASH_LENGTH_       20

/* CredMarshalType values. */
#define CertCredential_            1
#define UsernameTargetCredential_  2
#define BinaryBlobCredential_      3

/* Credential input structures (as declared in wincred.h). */
typedef struct _EX_CERT_CREDENTIAL_INFO {
    ULONG cbSize;
    UCHAR rgbHashOfCert[CERT_HASH_LENGTH_];
} EX_CERT_CREDENTIAL_INFO;
typedef struct _EX_USERNAME_TARGET_CREDENTIAL_INFO {
    LPWSTR UserName;
} EX_USERNAME_TARGET_CREDENTIAL_INFO;
typedef struct _EX_BINARY_BLOB_CREDENTIAL_INFO {
    ULONG  cbBlob;
    LPBYTE pbBlob;
} EX_BINARY_BLOB_CREDENTIAL_INFO;

__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT uFlags, SIZE_T uBytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID hMem);
__declspec(dllimport) VOID  WINAPI SetLastError(DWORD dwErrCode);

/* CredFree lives in exadvapi_cred.c (== LocalFree); the unmarshalled structure
 * is freed with it. */
VOID WINAPI ExAdvapiCredFree(PVOID buffer);

/*--------------------------------------------------------------------------
 * Base64 codec (padless, alphabet A..Z a..z 0..9 '#' '-'). Encoding and
 * decoding both work in little-endian 3-byte / 4-char groups.
 *--------------------------------------------------------------------------*/
static const char kCredB64Alphabet[64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789#-";

/* Map a Base64 character back to its 0..63 value, or -1 if it is not one. */
static int ExCredB64Value(unsigned ch)
{
    if (ch >= 'A' && ch <= 'Z') return (int)(ch - 'A');
    if (ch >= 'a' && ch <= 'z') return (int)(ch - 'a') + 26;
    if (ch >= '0' && ch <= '9') return (int)(ch - '0') + 52;
    if (ch == '#') return 62;
    if (ch == '-') return 63;
    return -1;
}

/* Append the padless Base64 of `len` bytes to the ASCII buffer *pOut advances
 * it past what was written. */
static void ExCredB64Encode(char **pOut, const BYTE *data, int len)
{
    char *out = *pOut;
    int   i;
    for (i = 0; i < len; i += 3) {
        int      n = (len - i) < 3 ? (len - i) : 3;
        unsigned group = data[i];
        if (n > 1) group |= (unsigned)data[i + 1] << 8;
        if (n > 2) group |= (unsigned)data[i + 2] << 16;
        *out++ = kCredB64Alphabet[group & 0x3f];
        *out++ = kCredB64Alphabet[(group >> 6) & 0x3f];
        if (n > 1) *out++ = kCredB64Alphabet[(group >> 12) & 0x3f];
        if (n > 2) *out++ = kCredB64Alphabet[(group >> 18) & 0x3f];
    }
    *pOut = out;
}

/* Decode exactly `outLen` bytes from the character stream [*pp, end) into out,
 * advancing *pp. Returns FALSE on a bad or short stream. */
static BOOL ExCredB64Decode(const WCHAR **pp, const WCHAR *end, BYTE *out, int outLen)
{
    const WCHAR *p = *pp;
    int o;
    for (o = 0; o < outLen; ) {
        int      n = (outLen - o) < 3 ? (outLen - o) : 3;   /* bytes this group */
        int      nchars = (n == 1) ? 2 : (n == 2) ? 3 : 4;  /* chars this group */
        unsigned group = 0;
        int k;
        for (k = 0; k < nchars; k++) {
            int v;
            if (p >= end) return FALSE;
            v = ExCredB64Value((unsigned)*p++);
            if (v < 0) return FALSE;
            group |= (unsigned)v << (6 * k);
        }
        out[o++] = (BYTE)(group & 0xff);
        if (n > 1) out[o++] = (BYTE)((group >> 8) & 0xff);
        if (n > 2) out[o++] = (BYTE)((group >> 16) & 0xff);
    }
    *pp = p;
    return TRUE;
}

/* Number of Base64 characters a `len`-byte chunk expands to (padless). */
static int ExCredB64CharCount(int len)
{
    int full = (len / 3) * 4;
    int rem  = len % 3;
    return full + (rem == 1 ? 2 : rem == 2 ? 3 : 0);
}

static int ExWStrLen(LPCWSTR s) { int n = 0; while (s[n]) n++; return n; }
static int ExAStrLen(LPCSTR s)  { int n = 0; while (s[n]) n++; return n; }

/*--------------------------------------------------------------------------
 * Build the ASCII marshaled string for a credential whose payload is already
 * assembled, returning a LocalAlloc'd ASCII buffer, or NULL on bad input /
 * allocation failure (last error set). `payload` is the already-serialized
 * bytes for Username/Binary (length prefix + data), or the 20-byte hash for a
 * Cert; chunk1Len/chunk2 split lets each chunk be encoded independently as XP
 * does (chunk2Len == 0 means a single chunk).
 *--------------------------------------------------------------------------*/
static char *ExCredBuildAscii(DWORD type,
                              const BYTE *chunk1, int chunk1Len,
                              const BYTE *chunk2, int chunk2Len)
{
    int   chars = ExCredB64CharCount(chunk1Len) + (chunk2Len ? ExCredB64CharCount(chunk2Len) : 0);
    int   total = 3 + chars + 1;                       /* "@@" + type + chars + NUL */
    char *buf   = (char *)LocalAlloc(LMEM_FIXED_, (SIZE_T)total);
    char *w;
    if (buf == NULL) { SetLastError(8 /*ERROR_NOT_ENOUGH_MEMORY*/); return NULL; }
    w = buf;
    *w++ = '@';
    *w++ = '@';
    *w++ = kCredB64Alphabet[type];                     /* 'B'/'C'/'D' for 1/2/3 */
    ExCredB64Encode(&w, chunk1, chunk1Len);
    if (chunk2Len) ExCredB64Encode(&w, chunk2, chunk2Len);
    *w = '\0';
    return buf;
}

/*--------------------------------------------------------------------------
 * CredMarshalCredentialW
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredMarshalCredentialW(DWORD CredType, PVOID Credential, LPWSTR *MarshaledCredential)
{
    char *ascii = NULL;

    if (Credential == NULL || MarshaledCredential == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    if (CredType == CertCredential_) {
        EX_CERT_CREDENTIAL_INFO *cert = (EX_CERT_CREDENTIAL_INFO *)Credential;
        if (cert->cbSize < sizeof(EX_CERT_CREDENTIAL_INFO)) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
        ascii = ExCredBuildAscii(CredType, cert->rgbHashOfCert, CERT_HASH_LENGTH_, NULL, 0);
    } else if (CredType == UsernameTargetCredential_) {
        EX_USERNAME_TARGET_CREDENTIAL_INFO *u = (EX_USERNAME_TARGET_CREDENTIAL_INFO *)Credential;
        ULONG byteLen;
        if (u->UserName == NULL || u->UserName[0] == 0) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
        byteLen = (ULONG)(ExWStrLen(u->UserName) * (int)sizeof(WCHAR));
        ascii = ExCredBuildAscii(CredType, (const BYTE *)&byteLen, 4, (const BYTE *)u->UserName, (int)byteLen);
    } else if (CredType == BinaryBlobCredential_) {
        EX_BINARY_BLOB_CREDENTIAL_INFO *b = (EX_BINARY_BLOB_CREDENTIAL_INFO *)Credential;
        if (b->pbBlob == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
        ascii = ExCredBuildAscii(CredType, (const BYTE *)&b->cbBlob, 4, b->pbBlob, (int)b->cbBlob);
    } else {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    if (ascii == NULL) return FALSE;                   /* allocation failed */

    /* Widen the pure-ASCII marshaled string into the caller-owned result. */
    {
        int    n = 0;
        LPWSTR out;
        while (ascii[n]) n++;
        out = (LPWSTR)LocalAlloc(LMEM_FIXED_, (SIZE_T)(n + 1) * sizeof(WCHAR));
        if (out == NULL) { LocalFree(ascii); SetLastError(8); return FALSE; }
        { int i; for (i = 0; i <= n; i++) out[i] = (WCHAR)(UCHAR)ascii[i]; }
        LocalFree(ascii);
        *MarshaledCredential = out;
    }
    return TRUE;
}

/*--------------------------------------------------------------------------
 * CredMarshalCredentialA -- identical codec; the ANSI user name is widened to
 * UTF-16 before encoding so the wire form matches the wide variant.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredMarshalCredentialA(DWORD CredType, PVOID Credential, LPSTR *MarshaledCredential)
{
    char *ascii = NULL;

    if (Credential == NULL || MarshaledCredential == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    if (CredType == CertCredential_) {
        EX_CERT_CREDENTIAL_INFO *cert = (EX_CERT_CREDENTIAL_INFO *)Credential;
        if (cert->cbSize < sizeof(EX_CERT_CREDENTIAL_INFO)) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
        ascii = ExCredBuildAscii(CredType, cert->rgbHashOfCert, CERT_HASH_LENGTH_, NULL, 0);
    } else if (CredType == UsernameTargetCredential_) {
        /* Widen the ANSI user name to UTF-16, then encode exactly as the W form. */
        struct { LPSTR UserName; } *u = (void *)Credential;
        int    alen, i;
        WCHAR *wide;
        ULONG  byteLen;
        if (u->UserName == NULL || u->UserName[0] == 0) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
        alen = ExAStrLen(u->UserName);
        wide = (WCHAR *)LocalAlloc(LMEM_FIXED_, (SIZE_T)(alen + 1) * sizeof(WCHAR));
        if (wide == NULL) { SetLastError(8); return FALSE; }
        for (i = 0; i < alen; i++) wide[i] = (WCHAR)(UCHAR)u->UserName[i];
        wide[alen] = 0;
        byteLen = (ULONG)(alen * (int)sizeof(WCHAR));
        ascii = ExCredBuildAscii(CredType, (const BYTE *)&byteLen, 4, (const BYTE *)wide, (int)byteLen);
        LocalFree(wide);
    } else if (CredType == BinaryBlobCredential_) {
        EX_BINARY_BLOB_CREDENTIAL_INFO *b = (EX_BINARY_BLOB_CREDENTIAL_INFO *)Credential;
        if (b->pbBlob == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
        ascii = ExCredBuildAscii(CredType, (const BYTE *)&b->cbBlob, 4, b->pbBlob, (int)b->cbBlob);
    } else {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    if (ascii == NULL) return FALSE;
    *MarshaledCredential = ascii;                      /* already ASCII, caller owns it */
    return TRUE;
}

/*--------------------------------------------------------------------------
 * CredUnmarshalCredentialW
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredUnmarshalCredentialW(LPCWSTR MarshaledCredential, DWORD *CredType, PVOID *Credential)
{
    const WCHAR *p, *end;
    int          typeVal;
    int          len;

    if (MarshaledCredential == NULL || CredType == NULL || Credential == NULL ||
        MarshaledCredential[0] != '@' || MarshaledCredential[1] != '@') {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    len  = ExWStrLen(MarshaledCredential);
    end  = MarshaledCredential + len;
    p    = MarshaledCredential + 2;
    typeVal = ExCredB64Value((unsigned)*p++);          /* 'B'/'C'/'D' -> 1/2/3 */

    if (typeVal == CertCredential_) {
        EX_CERT_CREDENTIAL_INFO *cert =
            (EX_CERT_CREDENTIAL_INFO *)LocalAlloc(LMEM_FIXED_, sizeof(EX_CERT_CREDENTIAL_INFO));
        if (cert == NULL) { SetLastError(8); return FALSE; }
        cert->cbSize = sizeof(EX_CERT_CREDENTIAL_INFO);
        if (!ExCredB64Decode(&p, end, cert->rgbHashOfCert, CERT_HASH_LENGTH_) || p != end) {
            LocalFree(cert); SetLastError(ERROR_INVALID_PARAMETER_); return FALSE;
        }
        *CredType = CertCredential_;
        *Credential = cert;
        return TRUE;
    } else if (typeVal == UsernameTargetCredential_) {
        ULONG byteLen = 0;
        EX_USERNAME_TARGET_CREDENTIAL_INFO *u;
        if (!ExCredB64Decode(&p, end, (BYTE *)&byteLen, 4) || (byteLen & 1) != 0) {
            SetLastError(ERROR_INVALID_PARAMETER_); return FALSE;
        }
        /* One allocation holds the struct and the NUL-terminated name after it. */
        u = (EX_USERNAME_TARGET_CREDENTIAL_INFO *)
            LocalAlloc(LMEM_FIXED_, sizeof(EX_USERNAME_TARGET_CREDENTIAL_INFO) + byteLen + sizeof(WCHAR));
        if (u == NULL) { SetLastError(8); return FALSE; }
        u->UserName = (LPWSTR)((BYTE *)u + sizeof(EX_USERNAME_TARGET_CREDENTIAL_INFO));
        if (!ExCredB64Decode(&p, end, (BYTE *)u->UserName, (int)byteLen) || p != end) {
            LocalFree(u); SetLastError(ERROR_INVALID_PARAMETER_); return FALSE;
        }
        u->UserName[byteLen / sizeof(WCHAR)] = 0;
        *CredType = UsernameTargetCredential_;
        *Credential = u;
        return TRUE;
    } else if (typeVal == BinaryBlobCredential_) {
        ULONG cbBlob = 0;
        EX_BINARY_BLOB_CREDENTIAL_INFO *b;
        if (!ExCredB64Decode(&p, end, (BYTE *)&cbBlob, 4)) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
        b = (EX_BINARY_BLOB_CREDENTIAL_INFO *)
            LocalAlloc(LMEM_FIXED_, sizeof(EX_BINARY_BLOB_CREDENTIAL_INFO) + cbBlob);
        if (b == NULL) { SetLastError(8); return FALSE; }
        b->pbBlob = (LPBYTE)((BYTE *)b + sizeof(EX_BINARY_BLOB_CREDENTIAL_INFO));
        b->cbBlob = cbBlob;
        if (!ExCredB64Decode(&p, end, b->pbBlob, (int)cbBlob) || p != end) {
            LocalFree(b); SetLastError(ERROR_INVALID_PARAMETER_); return FALSE;
        }
        *CredType = BinaryBlobCredential_;
        *Credential = b;
        return TRUE;
    }

    SetLastError(ERROR_INVALID_PARAMETER_);
    return FALSE;
}

/*--------------------------------------------------------------------------
 * CredUnmarshalCredentialA -- unmarshal through the wide form, then narrow a
 * user name back to ANSI. Cert and Binary payloads are byte-identical to W.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredUnmarshalCredentialA(LPCSTR MarshaledCredential, DWORD *CredType, PVOID *Credential)
{
    int    alen, i;
    WCHAR *wide;
    BOOL   ok;

    if (MarshaledCredential == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }
    alen = ExAStrLen(MarshaledCredential);
    wide = (WCHAR *)LocalAlloc(LMEM_FIXED_, (SIZE_T)(alen + 1) * sizeof(WCHAR));
    if (wide == NULL) { SetLastError(8); return FALSE; }
    for (i = 0; i < alen; i++) wide[i] = (WCHAR)(UCHAR)MarshaledCredential[i];
    wide[alen] = 0;

    ok = ExAdvapiCredUnmarshalCredentialW(wide, CredType, Credential);
    LocalFree(wide);
    if (!ok) return FALSE;

    /* For a user-name credential, narrow the decoded UTF-16 name to ANSI in
     * place so the ANSI caller receives a char* name. */
    if (*CredType == UsernameTargetCredential_) {
        EX_USERNAME_TARGET_CREDENTIAL_INFO *u = (EX_USERNAME_TARGET_CREDENTIAL_INFO *)*Credential;
        LPSTR  a = (LPSTR)u->UserName;                 /* narrow in place (ANSI <= WIDE length) */
        LPWSTR w = u->UserName;
        int    k = 0;
        while (w[k]) { a[k] = (CHAR)w[k]; k++; }
        a[k] = 0;
    }
    return TRUE;
}

/*--------------------------------------------------------------------------
 * CredIsMarshaledCredential{W,A} -- TRUE iff the string unmarshals cleanly.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiCredIsMarshaledCredentialW(LPCWSTR MarshaledCredential)
{
    DWORD type;
    PVOID cred = NULL;
    if (ExAdvapiCredUnmarshalCredentialW(MarshaledCredential, &type, &cred)) {
        ExAdvapiCredFree(cred);
        return TRUE;
    }
    return FALSE;
}

BOOL WINAPI ExAdvapiCredIsMarshaledCredentialA(LPCSTR MarshaledCredential)
{
    DWORD type;
    PVOID cred = NULL;
    if (ExAdvapiCredUnmarshalCredentialA(MarshaledCredential, &type, &cred)) {
        ExAdvapiCredFree(cred);
        return TRUE;
    }
    return FALSE;
}
