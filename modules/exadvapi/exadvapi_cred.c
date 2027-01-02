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
 *     CredRenameW / CredRenameA       give one another target
 *     CredFree                        release any Cred*-returned buffer
 *     CredGetSessionTypes             how long each type of them can stay
 *     CredProfileLoaded               the user's profile is there now
 *
 * The signatures, the single-allocation return model and the error codes were
 * reverse-engineered from XP's advapi32.dll and lsasrv.dll with Ghidra (REA):
 * CredReadW etc. are BOOL functions that SetLastError and return a single buffer
 * the caller frees with CredFree, which is literally LocalFree. What may be
 * written is lsass's rule (CredpValidateCredential, CrediWrite), and the error for
 * what may not is made of its status as CredpNtStatusToWinStatus makes it:
 *   - flags a function does not know: ERROR_INVALID_FLAGS;
 *   - a user's name that a credential for a domain cannot have:
 *     ERROR_BAD_USERNAME;
 *   - a target's name, a text or a number of attributes that is too long, a
 *     persistence there is not: ERROR_INVALID_PARAMETER;
 *   - no profile for what is to stay, or the policy against credentials for
 *     domains: ERROR_NO_SUCH_LOGON_SESSION.
 *
 * HOW IT IS IMPLEMENTED
 * ---------------------
 * XP's transport is RPC to lsass, which owns the vault. Here each process reads
 * and writes the vault itself: exadvapi_credstore.c has where it is, how it is
 * sealed, and which part of it ends with the logon session;
 * exadvapi_credname.c has the rules for the names. What is stored is this
 * module's own flat form of a credential; it is not the format of XP's vault
 * files, which no application reads.
 *
 * WHERE IT DIFFERS FROM WINDOWS XP
 * --------------------------------
 *   - XP takes secrets of up to 512 bytes, newer Windows of 2560, and only four
 *     types. Programs written for newer Windows use both: what Windows XP does
 *     not know is kept as it comes.
 *   - CredEnumerate knows Windows Vista's CRED_ENUMERATE_ALL_CREDENTIALS.
 *==========================================================================*/

#include "exadvapi_credname.h"
#include "exadvapi_credstore.h"

/*----------------------------------------------------------------------------
 * Block copy/clear are defined once in exadvapi.c (same DLL); declare, don't
 * redefine, so there is exactly one definition in the module.
 *--------------------------------------------------------------------------*/
void *memcpy(void *dst, const void *src, unsigned int n);
void *memset(void *dst, int value, unsigned int n);

/*----------------------------------------------------------------------------
 * Win32 error codes and limits used below (the freestanding excore.h does not
 * declare them).
 *--------------------------------------------------------------------------*/
#define ERROR_NOT_ENOUGH_MEMORY_    8L
#define ERROR_INVALID_PARAMETER_    87L
#define ERROR_ALREADY_EXISTS_       183L
#define ERROR_INVALID_FLAGS_        1004L
#define ERROR_NOT_FOUND_            1168L     /* the Cred "no such credential" code */
#define ERROR_BAD_USERNAME_         2202L

/* wincred.h */
#define CRED_PRESERVE_CREDENTIAL_BLOB_ 0x1u   /* CredWrite: the secret stays as it is      */
#define CRED_ENUMERATE_ALL_         0x1u      /* CredEnumerate: Filter must then be NULL   */
#define CRED_FLAGS_KNOWN_           0xFu      /* of a credential                           */
#define CRED_FLAGS_USERNAME_TARGET_ 0x4u
#define CRED_MAX_STRING_LENGTH_     256u
#define CRED_MAX_USERNAME_LENGTH_   513u
#define CRED_MAX_ATTRIBUTES_        64u
#define CRED_MAX_VALUE_SIZE_        256u
#define CRED_MOST_SESSION_TYPES_    1005u     /* CredGetSessionTypes                       */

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

/*----------------------------------------------------------------------------
 * Imports.
 *--------------------------------------------------------------------------*/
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
 * SECTION 3 -- what may be stored
 *==========================================================================*/

/* lsass's status as the error a Cred* function sets (CredpNtStatusToWinStatus). */
static DWORD ErrorOfStatus(NTSTATUS status)
{
    typedef ULONG (WINAPI *PFN_RtlNtStatusToDosError)(NTSTATUS);
    PFN_RtlNtStatusToDosError toDosError = (PFN_RtlNtStatusToDosError)ExCoreGetNtRoutine("RtlNtStatusToDosError");
    if (status == 0) return 0;
    if (status == (NTSTATUS)0xC0000062L /* STATUS_INVALID_ACCOUNT_NAME */) return ERROR_BAD_USERNAME_;
    return toDosError != NULL ? toDosError(status) : ERROR_INVALID_PARAMETER_;
}

static BOOL IsTypeOfXp(DWORD type) { return type >= CRED_TYPE_GENERIC_ && type <= CRED_TYPE_DOMAIN_VISIBLE_PASSWORD_; }

/* A target's name as it is stored, LocalAlloc'ed: its one true form for the types Windows XP
   knows, and a name as it comes for newer ones. */
static DWORD CanonicalTarget(LPCWSTR targetName, DWORD type, ULONG targetNameType, LPWSTR *userName, const ULONG *persist,
                             LPWSTR *canonicalTarget, ULONG *targetKind)
{
    DWORD  characters, error;
    ULONG  bytes;
    LPWSTR copy;

    if (targetName == NULL || !ExCredStoreHasType(type)) return ERROR_INVALID_PARAMETER_;
    characters = WStrLen(targetName) + 1;
    copy = (LPWSTR)LocalAlloc(LMEM_FIXED_, characters * sizeof(WCHAR));
    if (copy == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    memcpy(copy, targetName, characters * sizeof(WCHAR));
    if (IsTypeOfXp(type)) error = ErrorOfStatus(ExAdvapiCredpValidateTargetName(copy, type, targetNameType, userName, persist, &bytes,
                                                                                targetKind, NULL));
    else                  error = characters > 1 ? 0 : ERROR_INVALID_PARAMETER_;
    if (error != 0) { LocalFree(copy); return error; }
    *canonicalTarget = copy;
    return 0;
}

static BOOL IsSameText(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static BOOL AreAttributesValid(const CREDENTIALW *credential)
{
    DWORD i;
    ULONG bytes;
    if (credential->AttributeCount > CRED_MAX_ATTRIBUTES_) return FALSE;
    if (credential->AttributeCount != 0 && credential->Attributes == NULL) return FALSE;
    for (i = 0; i < credential->AttributeCount; i++) {
        const CREDENTIAL_ATTRIBUTEW *attribute = &credential->Attributes[i];
        if (!ExCredIsText(attribute->Keyword, CRED_MAX_STRING_LENGTH_, FALSE, &bytes) ||
            attribute->ValueSize > CRED_MAX_VALUE_SIZE_ || (attribute->ValueSize != 0 && attribute->Value == NULL))
            return FALSE;
    }
    return TRUE;
}

/* The credential as it is to be stored: a copy of the caller's with names in their one true form.
   Its TargetName is LocalAlloc'ed, and so is *userName when it is not NULL. */
static DWORD CheckCredential(const CREDENTIALW *given, CREDENTIALW *checked, LPWSTR *userName)
{
    ULONG bytes, targetKind = CREDP_TARGET_SERVER;
    BOOL isUserNameTarget;
    DWORD error;

    *userName = NULL;
    if (given == NULL || (given->Flags & ~CRED_FLAGS_KNOWN_) != 0) return ERROR_INVALID_PARAMETER_;
    memcpy(checked, given, sizeof(*checked));
    checked->Flags &= CRED_FLAGS_USERNAME_TARGET_;              /* the others are for the store to set */
    isUserNameTarget = checked->Flags != 0;
    if (isUserNameTarget && (!IsTypeOfXp(given->Type) || given->Type == CRED_TYPE_GENERIC_)) return ERROR_INVALID_PARAMETER_;
    if (given->Persist < CRED_PERSIST_SESSION_ || given->Persist > CRED_PERSIST_ENTERPRISE_ ||
        !ExCredIsText(given->Comment, CRED_MAX_STRING_LENGTH_, TRUE, &bytes) ||
        !ExCredIsText(given->TargetAlias, CRED_MAX_STRING_LENGTH_, TRUE, &bytes) ||
        !ExCredIsText(given->UserName, CRED_MAX_USERNAME_LENGTH_, TRUE, &bytes) ||
        (given->CredentialBlobSize != 0 && given->CredentialBlob == NULL) || !AreAttributesValid(given))
        return ERROR_INVALID_PARAMETER_;
    error = CanonicalTarget(given->TargetName, given->Type, isUserNameTarget ? CREDP_IS_USER_NAME_TARGET : CREDP_IS_NO_USER_NAME_TARGET,
                            (LPWSTR *)&given->UserName, &given->Persist, &checked->TargetName, &targetKind);
    if (error != 0) return error;
    /* An alias that says the same as the target says nothing. */
    if (checked->TargetAlias != NULL && targetKind == CREDP_TARGET_SERVER && IsSameText(checked->TargetAlias, checked->TargetName))
        checked->TargetAlias = NULL;
    if (IsTypeOfXp(given->Type) && given->Type != CRED_TYPE_GENERIC_) {
        error = (given->CredentialBlobSize & 1) != 0 ? ERROR_INVALID_PARAMETER_             /* a password is text */
                                                     : ErrorOfStatus(ExCredCanonicalUserName(given->UserName, given->Type, userName));
        if (error != 0) { LocalFree(checked->TargetName); return error; }
        checked->UserName = *userName;
    }
    return 0;
}

/*============================================================================
 * SECTION 4 -- the exported Cred* functions (wide)
 *==========================================================================*/

static BOOL Succeed(DWORD error)
{
    if (error != 0) SetLastError(error);
    return error == 0;
}

/* One stored credential, in one LocalAlloc'ed block. */
static DWORD ReadStored(LPCWSTR targetName, DWORD type, CREDENTIALW **credential)
{
    BYTE *flat, *block;
    DWORD flatLen, size, error = ExCredStoreGet(type, targetName, &flat, &flatLen);

    if (error != 0) return error;
    size = MaterializeCredential(NULL, flat, flatLen);
    block = size != 0 ? (BYTE *)LocalAlloc(LMEM_FIXED_, size) : NULL;
    if (block != NULL) MaterializeCredential(block, flat, flatLen);
    LocalFree(flat);
    if (block == NULL) return size != 0 ? ERROR_NOT_ENOUGH_MEMORY_ : ERROR_NOT_FOUND_;
    *credential = (CREDENTIALW *)block;
    return 0;
}

static DWORD WriteChecked(const CREDENTIALW *credential)
{
    BYTE *flat;
    DWORD flatLen, error = SerializeCredential(credential, &flat, &flatLen);
    if (error != 0) return error;
    error = ExCredStorePut(credential->Persist, credential->Type, credential->TargetName, flat, flatLen);
    LocalFree(flat);
    return error;
}

/* BOOL CredWriteW(PCREDENTIALW Credential, DWORD Flags) */
BOOL WINAPI ExAdvapiCredWriteW(CREDENTIALW *credential, DWORD flags)
{
    CREDENTIALW checked, *stored = NULL;
    LPWSTR userName;
    DWORD error;

    if ((flags & ~CRED_PRESERVE_CREDENTIAL_BLOB_) != 0) return Succeed(ERROR_INVALID_FLAGS_);
    error = CheckCredential(credential, &checked, &userName);
    if (error != 0) return Succeed(error);
    if (flags == CRED_PRESERVE_CREDENTIAL_BLOB_) {
        error = checked.CredentialBlobSize != 0 ? ERROR_INVALID_PARAMETER_ : ReadStored(checked.TargetName, checked.Type, &stored);
        if (error == 0) {
            checked.CredentialBlob = stored->CredentialBlob;
            checked.CredentialBlobSize = stored->CredentialBlobSize;
        }
    }
    if (error == 0) error = WriteChecked(&checked);
    if (stored != NULL) LocalFree(stored);
    if (userName != NULL) LocalFree(userName);
    LocalFree(checked.TargetName);
    return Succeed(error);
}

/* BOOL CredReadW(LPCWSTR TargetName, DWORD Type, DWORD Flags, PCREDENTIALW *Credential) */
BOOL WINAPI ExAdvapiCredReadW(LPCWSTR targetName, DWORD type, DWORD flags, CREDENTIALW **credential)
{
    LPWSTR canonicalTarget;
    DWORD error;

    if (targetName == NULL || credential == NULL) return Succeed(ERROR_INVALID_PARAMETER_);
    *credential = NULL;
    if (flags != 0) return Succeed(ERROR_INVALID_FLAGS_);
    error = CanonicalTarget(targetName, type, CREDP_MAY_BE_USER_NAME_TARGET, NULL, NULL, &canonicalTarget, NULL);
    if (error == 0) {
        error = ReadStored(canonicalTarget, type, credential);
        LocalFree(canonicalTarget);
    }
    return Succeed(error);
}

/* BOOL CredDeleteW(LPCWSTR TargetName, DWORD Type, DWORD Flags) */
BOOL WINAPI ExAdvapiCredDeleteW(LPCWSTR targetName, DWORD type, DWORD flags)
{
    LPWSTR canonicalTarget;
    DWORD error;

    if (flags != 0) return Succeed(targetName != NULL ? ERROR_INVALID_FLAGS_ : ERROR_INVALID_PARAMETER_);
    error = CanonicalTarget(targetName, type, CREDP_MAY_BE_USER_NAME_TARGET, NULL, NULL, &canonicalTarget, NULL);
    if (error == 0) {
        error = ExCredStoreDelete(type, canonicalTarget);
        LocalFree(canonicalTarget);
    }
    return Succeed(error);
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

/* The credentials CredEnumerate has found so far, each in its flat form. */
typedef struct _FOUND_CREDENTIAL {
    struct _FOUND_CREDENTIAL *Next;
    DWORD                     Bytes;            /* as a CREDENTIALW with all it points at */
    DWORD                     FlatBytes;
    BYTE                      Flat[1];
} FOUND_CREDENTIAL;

typedef struct _CREDENTIAL_SEARCH {
    LPCWSTR            Prefix;
    DWORD              PrefixCharacters;
    FOUND_CREDENTIAL  *First;
    FOUND_CREDENTIAL **End;
    DWORD              Count;
    DWORD              TotalBytes;
} CREDENTIAL_SEARCH;

static DWORD CollectMatching(void *context, DWORD type, LPCWSTR targetName, const BYTE *data, DWORD dataBytes)
{
    CREDENTIAL_SEARCH *search = (CREDENTIAL_SEARCH *)context;
    FOUND_CREDENTIAL *found;
    DWORD bytes;
    (void)type;

    if (!TargetMatchesFilter(targetName, search->Prefix, search->PrefixCharacters)) return 0;
    bytes = MaterializeCredential(NULL, data, dataBytes);
    if (bytes == 0) return 0;                                   /* not one of ours */
    found = (FOUND_CREDENTIAL *)LocalAlloc(LMEM_FIXED_, sizeof(*found) + dataBytes);
    if (found == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    found->Next = NULL;
    found->Bytes = bytes;
    found->FlatBytes = dataBytes;
    memcpy(found->Flat, data, dataBytes);
    *search->End = found;
    search->End = &found->Next;
    search->Count++;
    search->TotalBytes += bytes;
    return 0;
}

/*
 * BOOL CredEnumerateW(LPCWSTR Filter, DWORD Flags, DWORD *Count, PCREDENTIALW **Credentials)
 *
 * Every credential whose target matches the filter (a name prefix, optionally ending in '*').
 * They are returned in ONE allocation -- an array of Count pointers followed by the credentials
 * they point at -- so CredFree releases the whole result. No match -> ERROR_NOT_FOUND.
 */
BOOL WINAPI ExAdvapiCredEnumerateW(LPCWSTR filter, DWORD flags, DWORD *count, CREDENTIALW ***credentials)
{
    CREDENTIAL_SEARCH search;
    FOUND_CREDENTIAL *found;
    CREDENTIALW **array = NULL;
    BYTE *end;
    DWORD error, index = 0;

    if (!count || !credentials) return Succeed(ERROR_INVALID_PARAMETER_);
    *count = 0; *credentials = NULL;
    if ((flags & ~CRED_ENUMERATE_ALL_) != 0 || (flags != 0 && filter != NULL)) return Succeed(ERROR_INVALID_FLAGS_);

    memset(&search, 0, sizeof(search));
    search.End = &search.First;
    if (filter != NULL) {                    /* prefix = filter minus a trailing '*' */
        search.Prefix = filter;
        search.PrefixCharacters = WStrLen(filter);
        if (search.PrefixCharacters != 0 && filter[search.PrefixCharacters - 1] == '*') search.PrefixCharacters--;
    }
    error = ExCredStoreVisit(CollectMatching, &search);
    if (error == 0 && search.Count == 0) error = ERROR_NOT_FOUND_;
    if (error == 0) {
        array = (CREDENTIALW **)LocalAlloc(LMEM_FIXED_, search.Count * (DWORD)sizeof(CREDENTIALW *) + search.TotalBytes);
        if (array == NULL) error = ERROR_NOT_ENOUGH_MEMORY_;
    }
    end = (BYTE *)(array + search.Count);
    while ((found = search.First) != NULL) {
        if (error == 0) {
            array[index++] = (CREDENTIALW *)end;
            MaterializeCredential(end, found->Flat, found->FlatBytes);
            end += found->Bytes;
        }
        search.First = found->Next;
        LocalFree(found);
    }
    if (error == 0) {
        *count = search.Count;
        *credentials = array;
    }
    return Succeed(error);
}

/* BOOL CredGetSessionTypes(DWORD MaximumPersistCount, LPDWORD MaximumPersist): for each type --
   the array's index -- how long a credential of it can stay at most. Types there are not: 0. */
BOOL WINAPI ExAdvapiCredGetSessionTypes(DWORD maximumPersistCount, DWORD *maximumPersist)
{
    DWORD type;
    if ((maximumPersistCount != 0 && maximumPersist == NULL) || maximumPersistCount > CRED_MOST_SESSION_TYPES_)
        return Succeed(ERROR_INVALID_PARAMETER_);
    for (type = 0; type < maximumPersistCount; type++) maximumPersist[type] = ExCredStoreLongestPersistence(type);
    return TRUE;
}

/* BOOL CredProfileLoaded(void): on Windows XP, userenv.dll tells lsass that the caller's profile
   has been loaded, and lsass reads what is stored there. Here nothing has to be read before
   somebody asks for it: the user's hive is there, and the credentials with it. */
BOOL WINAPI ExAdvapiCredProfileLoaded(void)
{
    return TRUE;
}

/* void CredFree(PVOID Buffer) -- XP's CredFree is LocalFree; match it exactly. */
VOID WINAPI ExAdvapiCredFree(PVOID buffer)
{
    if (buffer) LocalFree(buffer);
}

static LPWSTR WidenDup(LPCSTR s);   /* defined with the ANSI variants below */

/*
 * BOOL CredRenameW(OldTargetName, NewTargetName, Type, Flags) -- give a stored credential another
 * target. It keeps its secret, its attributes and how long it stays. There must be none for the new
 * target yet: ERROR_ALREADY_EXISTS.
 */
BOOL WINAPI ExAdvapiCredRenameW(LPCWSTR oldTarget, LPCWSTR newTarget, DWORD type, DWORD flags)
{
    LPWSTR canonicalOldTarget = NULL, canonicalNewTarget = NULL;
    CREDENTIALW *credential = NULL, *existing = NULL;
    ULONG targetKind = CREDP_TARGET_SERVER;
    DWORD error;

    if (oldTarget == NULL || newTarget == NULL) return Succeed(ERROR_INVALID_PARAMETER_);
    if (flags != 0) return Succeed(ERROR_INVALID_FLAGS_);
    error = CanonicalTarget(oldTarget, type, CREDP_MAY_BE_USER_NAME_TARGET, NULL, NULL, &canonicalOldTarget, &targetKind);
    if (error == 0) error = ReadStored(canonicalOldTarget, type, &credential);
    if (error == 0 && targetKind == CREDP_TARGET_SESSION) error = ERROR_INVALID_PARAMETER_;
    if (error == 0)
        error = CanonicalTarget(newTarget, type,
                                (credential->Flags & CRED_FLAGS_USERNAME_TARGET_) != 0 ? CREDP_IS_USER_NAME_TARGET
                                                                                       : CREDP_IS_NO_USER_NAME_TARGET,
                                &credential->UserName, &credential->Persist, &canonicalNewTarget, NULL);
    if (error == 0 && ReadStored(canonicalNewTarget, type, &existing) == 0) error = ERROR_ALREADY_EXISTS_;
    if (error == 0) {
        credential->TargetName = canonicalNewTarget;
        error = WriteChecked(credential);
        if (error == 0) ExCredStoreDelete(type, canonicalOldTarget);
    }
    if (existing != NULL) LocalFree(existing);
    if (credential != NULL) LocalFree(credential);
    if (canonicalNewTarget != NULL) LocalFree(canonicalNewTarget);
    if (canonicalOldTarget != NULL) LocalFree(canonicalOldTarget);
    return Succeed(error);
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
