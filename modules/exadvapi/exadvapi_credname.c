/*===========================================================================
  exadvapi_credname.c -- ExAdvapi: Windows XP's rules for the names in stored
                         credentials: netapi32's CredpValidateTargetName, which
                         is also what CredWrite, CredRead and CredDelete ask
                         first.

  Windows XP's netapi32.dll exports the function (its first ordinal) for
  keymgr.dll, the control panel's "Stored User Names and Passwords"; lsass.exe has
  the same code for the store. Reverse-engineered from netapi32.dll 5.1.2600.5694
  and lsasrv.dll of Windows XP SP3.

  WHAT A TARGET MAY BE CALLED
  ---------------------------
  A generic credential: anything of 1 to 32767 characters. One for a domain, up to
  337 characters:
      server                  a DNS or NetBIOS name
      server\share            a DFS root
      *.domain                every server of a DNS domain
      domain\*                every server of a domain
      *Session                whatever this logon session reaches; only kept as
                              long as the session
      *                       everything
      domain\user, user@domain
                              what the user's own name stands for, up to 513
                              characters. The credential's user must have the same
                              name
  A DNS name's final dot is taken away: the name is changed in the caller's buffer.

  WHAT A USER MAY BE CALLED, in a credential for a domain: domain\user or
  user@domain; for a certificate the marshalled form of it (CredMarshalCredential).

  Names of computers and users follow the rules of Windows 2000's own netapi32
  (I_NetNameCanonicalize) and dnsapi (DnsValidateName): both are asked here as
  Windows XP's netapi32 asks its own.
===========================================================================*/
#include "exadvapi_credname.h"

#define STATUS_INVALID_PARAMETER_       ((NTSTATUS)0xC000000DL)
#define STATUS_NO_MEMORY_               ((NTSTATUS)0xC0000017L)
#define STATUS_INVALID_ACCOUNT_NAME_    ((NTSTATUS)0xC0000062L)
#define STATUS_UNSUCCESSFUL_            ((NTSTATUS)0xC0000001L)

#define ERROR_INVALID_PARAMETER_        87u
#define ERROR_NOT_ENOUGH_MEMORY_        8u
#define DNS_ERROR_NON_RFC_NAME_         9556u
#define DNS_ERROR_NUMERIC_NAME_         9561u

/* DnsValidateName's formats (windns.h). */
#define DNS_NAME_DOMAIN_                0
#define DNS_NAME_HOSTNAME_FULL_         2
#define DNS_NAME_WILDCARD_              4

/* I_NetNameCanonicalize's kinds of names (icanon.h), and the room each needs. */
#define NAMETYPE_USER_                  1
#define NAMETYPE_DOMAIN_                6
#define NAMETYPE_SHARE_                 9
#define NET_NAME_LARGEST_CHARACTERS     260

#define GENERIC_TARGET_CHARACTERS       32767u  /* CRED_MAX_GENERIC_TARGET_NAME_LENGTH           */
#define DOMAIN_TARGET_CHARACTERS        337u    /* CRED_MAX_DOMAIN_TARGET_NAME_LENGTH            */
#define USER_NAME_CHARACTERS            513u    /* CRED_MAX_USERNAME_LENGTH                      */
#define DNS_NAME_CHARACTERS             255u
#define CERTIFICATE_CREDENTIAL          1u      /* CRED_MARSHAL_TYPE: CertCredential             */

typedef DWORD (WINAPI *PFN_DnsValidateName_W)(LPCWSTR name, int format);
typedef DWORD (WINAPI *PFN_I_NetNameCanonicalize)(LPWSTR server, LPCWSTR name, LPWSTR canonicalName, DWORD bytes, DWORD kind,
                                                  DWORD flags);

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

BOOL WINAPI ExAdvapiCredUnmarshalCredentialW(LPCWSTR marshaledCredential, DWORD *type, PVOID *credential);

/*---------------------------------------------------------------------------
  Text.
---------------------------------------------------------------------------*/

static ULONG Characters(LPCWSTR text)
{
    ULONG count = 0;
    while (text[count] != 0) count++;
    return count;
}

/* `target` may lie before `source` in the same buffer. */
static void CopyCharacters(LPWSTR target, LPCWSTR source, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++) target[index] = source[index];
}

static LPWSTR DuplicateText(LPCWSTR text)
{
    ULONG count = Characters(text) + 1;
    LPWSTR copy = (LPWSTR)LocalAlloc(0, count * sizeof(WCHAR));
    if (copy != NULL) CopyCharacters(copy, text, count);
    return copy;
}

static LPWSTR LastOf(LPWSTR text, WCHAR character)
{
    LPWSTR last = NULL;
    for (; *text != 0; text++) if (*text == character) last = text;
    return last;
}

static LPWSTR FirstOf(LPWSTR text, WCHAR character)
{
    while (*text != 0 && *text != character) text++;
    return *text != 0 ? text : NULL;
}

/* The ASCII letters of a fixed text, in any case. */
static BOOL IsFixedText(LPCWSTR text, const char *fixedText)
{
    for (; *fixedText != 0; text++, fixedText++) {
        WCHAR character = *text;
        if (character >= 'A' && character <= 'Z') character = (WCHAR)(character - 'A' + 'a');
        if (character != (WCHAR)*fixedText) return FALSE;
    }
    return *text == 0;
}

BOOL ExCredIsText(LPCWSTR text, ULONG mostCharacters, BOOL mayBeMissing, ULONG *bytes)
{
    ULONG count;
    if (text == NULL || *text == 0) {
        *bytes = 0;
        return mayBeMissing;
    }
    count = Characters(text);
    if (count > mostCharacters) return FALSE;
    *bytes = (count + 1) * sizeof(WCHAR);
    return TRUE;
}

/*---------------------------------------------------------------------------
  Names of the network's.
---------------------------------------------------------------------------*/

/* A DNS name; its final dot goes. *characters: how many are left. */
static BOOL CheckDnsName(LPWSTR name, int format, ULONG *characters)
{
    static const WCHAR kDnsapi[] = { 'd','n','s','a','p','i','.','d','l','l', 0 };
    static PFN_DnsValidateName_W validateName;
    ULONG count = Characters(name);
    DWORD answer;

    if (count != 0 && name[count - 1] == '.') {
        count--;
        if (count != 0 && name[count - 1] == '.') return FALSE;
    }
    if (count == 0) return FALSE;
    if (validateName == NULL) {
        HMODULE dnsapi = LoadLibraryW(kDnsapi);
        if (dnsapi != NULL) validateName = (PFN_DnsValidateName_W)GetProcAddress(dnsapi, "DnsValidateName_W");
        if (validateName == NULL) return FALSE;
    }
    answer = validateName(name, format);
    if (answer != 0 && answer != DNS_ERROR_NON_RFC_NAME_ &&
        !(format == DNS_NAME_HOSTNAME_FULL_ && answer == DNS_ERROR_NUMERIC_NAME_))
        return FALSE;
    if (count > DNS_NAME_CHARACTERS) return FALSE;
    name[count] = 0;
    *characters = count;
    return TRUE;
}

/* A NetBIOS domain or computer, a user, or a share. `mostCharacters` is Windows XP's room for it. */
static BOOL IsNetName(LPCWSTR name, DWORD kind, ULONG mostCharacters)
{
    static const WCHAR kNetapi32[] = { 'n','e','t','a','p','i','3','2','.','d','l','l', 0 };
    static PFN_I_NetNameCanonicalize canonicalizeName;
    WCHAR canonicalName[NET_NAME_LARGEST_CHARACTERS];

    if (*name == 0) return FALSE;
    if (canonicalizeName == NULL) {
        HMODULE netapi32 = LoadLibraryW(kNetapi32);
        if (netapi32 != NULL)
            canonicalizeName = (PFN_I_NetNameCanonicalize)GetProcAddress(netapi32, "I_NetNameCanonicalize");
        if (canonicalizeName == NULL) return FALSE;
    }
    return canonicalizeName(NULL, name, canonicalName, mostCharacters * sizeof(WCHAR), kind, 0) == 0;
}

static BOOL IsNetDomain(LPCWSTR name) { return IsNetName(name, NAMETYPE_DOMAIN_, 16); }
static BOOL IsNetUser(LPCWSTR name)   { return IsNetName(name, NAMETYPE_USER_, 257); }
static BOOL IsNetShare(LPCWSTR name)  { return IsNetName(name, NAMETYPE_SHARE_, 81); }

/* A server or a domain before something else ("domain\..."): a DNS name loses its final dot.
   *characters: how many are left. */
static BOOL CheckDomain(LPWSTR name, ULONG *characters)
{
    if (CheckDnsName(name, DNS_NAME_DOMAIN_, characters)) return TRUE;
    *characters = Characters(name);
    return IsNetDomain(name);
}

/*---------------------------------------------------------------------------
  A user's name.
---------------------------------------------------------------------------*/

/* domain\user, or user@domain; changed in place. */
static BOOL CheckDomainUser(LPWSTR userName)
{
    LPWSTR separator = LastOf(userName, '\\'), domain;
    ULONG domainCharacters, characters;

    if (separator != NULL) {
        *separator = 0;
        if (!CheckDomain(userName, &domainCharacters) || !IsNetUser(separator + 1)) return FALSE;
        *separator = '\\';
        CopyCharacters(userName + domainCharacters, separator, Characters(separator) + 1);
        return TRUE;
    }
    separator = LastOf(userName, '@');
    if (separator == NULL || separator == userName) return FALSE;
    domain = separator + 1;
    return CheckDnsName(domain, DNS_NAME_DOMAIN_, &characters) || CheckDnsName(domain, DNS_NAME_HOSTNAME_FULL_, &characters);
}

static NTSTATUS CheckMarshaledCertificate(LPCWSTR userName)
{
    DWORD marshalType = 0, error;
    PVOID credential = NULL;

    if (ExAdvapiCredUnmarshalCredentialW(userName, &marshalType, &credential)) {
        LocalFree(credential);
        return marshalType == CERTIFICATE_CREDENTIAL ? 0 : STATUS_INVALID_ACCOUNT_NAME_;
    }
    error = GetLastError();
    return error == ERROR_INVALID_PARAMETER_ ? STATUS_INVALID_ACCOUNT_NAME_
         : error == ERROR_NOT_ENOUGH_MEMORY_ ? STATUS_NO_MEMORY_ : STATUS_UNSUCCESSFUL_;
}

NTSTATUS ExCredCanonicalUserName(LPCWSTR userName, ULONG type, LPWSTR *canonicalName)
{
    NTSTATUS status = 0;
    LPWSTR copy;
    ULONG bytes;

    if (!ExCredIsText(userName, USER_NAME_CHARACTERS, FALSE, &bytes)) return STATUS_INVALID_ACCOUNT_NAME_;
    copy = DuplicateText(userName);
    if (copy == NULL) return STATUS_NO_MEMORY_;
    if (type == CRED_TYPE_DOMAIN_CERTIFICATE_) {
        status = CheckMarshaledCertificate(copy);
    } else if ((type == CRED_TYPE_DOMAIN_PASSWORD_ || type == CRED_TYPE_DOMAIN_VISIBLE_PASSWORD_) && !CheckDomainUser(copy)) {
        status = STATUS_INVALID_ACCOUNT_NAME_;
    }
    if (status != 0) { LocalFree(copy); return status; }
    *canonicalName = copy;
    return 0;
}

/*---------------------------------------------------------------------------
  A target's name.
---------------------------------------------------------------------------*/

/* Two users' names, as Windows compares names: with the system's own upper case. */
static BOOL IsSameName(LPCWSTR first, LPCWSTR second)
{
    typedef BOOLEAN (WINAPI *PFN_RtlEqualUnicodeString)(const CREDP_COUNTED_STRING *, const CREDP_COUNTED_STRING *, BOOLEAN);
    PFN_RtlEqualUnicodeString equalStrings = (PFN_RtlEqualUnicodeString)ExCoreGetNtRoutine("RtlEqualUnicodeString");
    CREDP_COUNTED_STRING firstName, secondName;
    firstName.Buffer = (LPWSTR)first;
    firstName.Length = firstName.MaximumLength = (USHORT)(Characters(first) * sizeof(WCHAR));
    secondName.Buffer = (LPWSTR)second;
    secondName.Length = secondName.MaximumLength = (USHORT)(Characters(second) * sizeof(WCHAR));
    return equalStrings != NULL && equalStrings(&firstName, &secondName, TRUE);
}

/* "domain\*" and "server\share": the name before the '\' loses its final dot, in the target, too.
   Afterwards `name`, a copy of the target, is that name alone. */
static BOOL CheckNameBefore(LPWSTR target, LPWSTR name, ULONG separatorIndex)
{
    ULONG characters;
    name[separatorIndex] = 0;
    if (!CheckDomain(name, &characters)) return FALSE;
    CopyCharacters(target + characters, target + separatorIndex, Characters(target + separatorIndex) + 1);
    return TRUE;
}

/* What kind of a domain credential's target it is. `name` is a copy of the target: what a server
   must be or end in, afterwards. STATUS_INVALID_PARAMETER: none that Windows knows. */
static NTSTATUS RecognizeTarget(LPWSTR target, LPWSTR name, const ULONG *persist, ULONG *kind)
{
    ULONG count = Characters(target), characters;
    LPWSTR separator;

    if (count >= 3 && target[count - 1] == '*' && target[count - 2] == '\\') {
        *kind = CREDP_TARGET_DOMAIN;
        return CheckNameBefore(target, name, count - 2) ? 0 : STATUS_INVALID_PARAMETER_;
    }
    if (count == 1 && target[0] == '*') {
        *kind = CREDP_TARGET_EVERYTHING;
        return 0;
    }
    if (CheckDnsName(target, DNS_NAME_WILDCARD_, &characters)) {
        *kind = CREDP_TARGET_SERVERS_OF_DNS_DOMAIN;
        CopyCharacters(name, target + 1, characters);           /* ".domain", with the NUL */
        return 0;
    }
    if (IsFixedText(target, "*session")) {
        *kind = CREDP_TARGET_SESSION;
        return persist != NULL && *persist != CRED_PERSIST_SESSION_ ? STATUS_INVALID_PARAMETER_ : 0;
    }
    if (CheckDnsName(target, DNS_NAME_HOSTNAME_FULL_, &characters) || IsNetDomain(target)) {
        *kind = CREDP_TARGET_SERVER;
        CopyCharacters(name, target, Characters(target) + 1);
        return 0;
    }
    separator = FirstOf(target, '\\');
    *kind = CREDP_TARGET_DFS_SHARE;
    return separator != NULL && IsNetShare(separator + 1) && CheckNameBefore(target, name, (ULONG)(separator - target))
         ? 0 : STATUS_INVALID_PARAMETER_;
}

NTSTATUS WINAPI ExAdvapiCredpValidateTargetName(LPWSTR targetName, ULONG type, ULONG targetNameType, LPWSTR *userName,
                                                const ULONG *persist, ULONG *targetNameBytes, ULONG *targetKind,
                                                CREDP_COUNTED_STRING *nameWithoutWildcard)
{
    LPWSTR targetAsUser = NULL, credentialsUser = NULL, name = NULL;
    ULONG mostCharacters = GENERIC_TARGET_CHARACTERS, kind = CREDP_TARGET_SERVER;
    NTSTATUS status = 0;

    if (nameWithoutWildcard != NULL) {
        nameWithoutWildcard->Length = nameWithoutWildcard->MaximumLength = 0;
        nameWithoutWildcard->Buffer = NULL;
    }
    if (type == CRED_TYPE_GENERIC_) {
        if (targetNameType == CREDP_IS_USER_NAME_TARGET) return STATUS_INVALID_PARAMETER_;
    } else if (type == CRED_TYPE_DOMAIN_PASSWORD_ || type == CRED_TYPE_DOMAIN_CERTIFICATE_ ||
               type == CRED_TYPE_DOMAIN_VISIBLE_PASSWORD_) {
        mostCharacters = DOMAIN_TARGET_CHARACTERS;
        if (targetNameType == CREDP_IS_USER_NAME_TARGET || targetNameType == CREDP_MAY_BE_USER_NAME_TARGET) {
            if (ExCredCanonicalUserName(targetName, type, &targetAsUser) == 0) {
                mostCharacters = USER_NAME_CHARACTERS;
                /* The credential's own user, when it is known, is the one the target names. */
                if (userName != NULL) {
                    status = ExCredCanonicalUserName(*userName, type, &credentialsUser);
                    if (status == 0 && !IsSameName(targetAsUser, credentialsUser)) {
                        LocalFree(targetAsUser);
                        targetAsUser = NULL;
                        mostCharacters = DOMAIN_TARGET_CHARACTERS;
                    }
                }
            }
            if (status == 0 && targetNameType == CREDP_IS_USER_NAME_TARGET && targetAsUser == NULL)
                status = STATUS_INVALID_PARAMETER_;
        }
    } else {
        return STATUS_INVALID_PARAMETER_;
    }

    if (status == 0 && !ExCredIsText(targetName, mostCharacters, FALSE, targetNameBytes)) status = STATUS_INVALID_PARAMETER_;
    if (status == 0) {
        name = DuplicateText(targetName);
        if (name == NULL) status = STATUS_NO_MEMORY_;
    }
    if (status == 0 && type != CRED_TYPE_GENERIC_) {
        if (targetNameType != CREDP_IS_USER_NAME_TARGET) status = RecognizeTarget(targetName, name, persist, &kind);
        /* A user's name is asked for, or nothing else would fit. */
        if (targetAsUser != NULL &&
            (targetNameType == CREDP_IS_USER_NAME_TARGET || (status != 0 && kind == CREDP_TARGET_DFS_SHARE))) {
            kind = CREDP_TARGET_USER_NAME;
            status = 0;
            CopyCharacters(targetName, targetAsUser, Characters(targetAsUser) + 1);
            CopyCharacters(name, targetAsUser, Characters(targetAsUser) + 1);
        }
        *targetNameBytes = (Characters(targetName) + 1) * sizeof(WCHAR);
    }
    if (status == 0) {
        if (targetKind != NULL) *targetKind = kind;
        if (nameWithoutWildcard != NULL) {
            nameWithoutWildcard->Buffer = name;
            nameWithoutWildcard->MaximumLength = (USHORT)((Characters(name) + 1) * sizeof(WCHAR));
            nameWithoutWildcard->Length = (USHORT)(nameWithoutWildcard->MaximumLength - sizeof(WCHAR));
            name = NULL;
        }
    }
    if (name != NULL) LocalFree(name);
    if (credentialsUser != NULL) LocalFree(credentialsUser);
    if (targetAsUser != NULL) LocalFree(targetAsUser);
    return status;
}
