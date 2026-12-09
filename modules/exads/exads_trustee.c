/*===========================================================================
  exads_trustee.c -- trustee names and SIDs, as Windows XP's activeds.dll
  turns one into the other on its Active Directory path (the path both
  exports take: fNTDS = TRUE).

    ExaTrusteeToSid   XP 0x77CD4903 (with 0x77CD4804, 0x77CD48AD)
    ExaSidToTrustee   XP 0x77CD5FB6 (the owner and the group)
    ExaGuidToBstr     XP 0x77CC3FE4

  Each function follows XP's order of attempts exactly, retries included:
  which controller answers, and when, decides which name or SID comes
  back, so the sequence is part of the result.
===========================================================================*/
#include "exads_private.h"

/*---------------------------------------------------------------------------
  The built-in names XP compares a trustee's parts with.

  XP's activeds reads them from its own string table, IDs 500000..500006 --
  which user32 reads as the 16-bit IDs 41248..41254 (LoadStringW takes the
  low word: XP SP3's user32 0x7E419DA6 "movzx eax, si"), where both
  systems' activeds.dll keep them. ExAds reads them from the machine's
  activeds.dll, so a German Windows 2000 compares with "VORDEFINIERT" as a
  German XP does; the English texts are XP's own fallbacks for a missing
  string. They are loaded once per process (XP: a critical section around
  a "loaded" flag; here a claim flag, see ExaLoadBuiltinNames).
---------------------------------------------------------------------------*/
typedef enum _EXA_BUILTIN_NAME {
    ExaBuiltinDomain = 0,          /* "BUILTIN" */
    ExaNtAuthority,                /* "NT AUTHORITY" */
    ExaAccountOperators,
    ExaPrintOperators,
    ExaBackupOperators,
    ExaServerOperators,
    ExaPreWindows2000Access,       /* "Pre-Windows 2000 Compatible Access" */
    ExaBuiltinNameCount
} EXA_BUILTIN_NAME;

#define EXA_FIRST_BUILTIN_STRING_ID 500000
#define EXA_BUILTIN_NAME_CAPACITY   100          /* characters, XP's buffers */

static const WCHAR *const kBuiltinNameFallbacks[ExaBuiltinNameCount] = {
    L"BUILTIN", L"NT AUTHORITY", L"Account Operators", L"Print Operators",
    L"Backup Operators", L"Server Operators", L"Pre-Windows 2000 Compatible Access"
};

static WCHAR g_builtinNames[ExaBuiltinNameCount][EXA_BUILTIN_NAME_CAPACITY];

#define EXA_NAMES_NOT_LOADED 0
#define EXA_NAMES_LOADING    1
#define EXA_NAMES_LOADED     2
static volatile LONG g_builtinNamesState = EXA_NAMES_NOT_LOADED;

static void ExaLoadBuiltinNames(void)
{
    HMODULE activeds;
    int index;

    if (g_builtinNamesState == EXA_NAMES_LOADED)
        return;
    if (InterlockedCompareExchange(&g_builtinNamesState, EXA_NAMES_LOADING,
                                   EXA_NAMES_NOT_LOADED) != EXA_NAMES_NOT_LOADED) {
        /* Another thread is loading them: a few string copies, wait. */
        while (g_builtinNamesState != EXA_NAMES_LOADED)
            Sleep(0);
        return;
    }
    /* activeds.dll is loaded: ExAds is reached through its forwarders. */
    activeds = GetModuleHandleW(L"activeds.dll");
    for (index = 0; index < ExaBuiltinNameCount; index++) {
        if (activeds == NULL ||
            LoadStringW(activeds, EXA_FIRST_BUILTIN_STRING_ID + index,
                        g_builtinNames[index], EXA_BUILTIN_NAME_CAPACITY) == 0)
            wcscpy(g_builtinNames[index], kBuiltinNameFallbacks[index]);
    }
    InterlockedExchange(&g_builtinNamesState, EXA_NAMES_LOADED);
}

static BOOL ExaIsBuiltinName(const WCHAR *text, EXA_BUILTIN_NAME name)
{
    return _wcsicmp(text, g_builtinNames[name]) == 0;
}

/* The groups XP looks up through the machine's own domain controller when
   they are named "BUILTIN\<group>": the BUILTIN aliases that exist only on
   domain controllers. */
static BOOL ExaIsDomainControllerOnlyGroup(const WCHAR *account)
{
    return ExaIsBuiltinName(account, ExaAccountOperators) ||
           ExaIsBuiltinName(account, ExaPrintOperators) ||
           ExaIsBuiltinName(account, ExaBackupOperators) ||
           ExaIsBuiltinName(account, ExaServerOperators) ||
           ExaIsBuiltinName(account, ExaPreWindows2000Access);
}

/*---------------------------------------------------------------------------
  "DOMAIN\account" into its two parts (XP 0x77CD4804): the text before the
  first backslash and the text after it; without a backslash no domain and
  the whole text as the account. Both from ADSI's allocator.
---------------------------------------------------------------------------*/
static HRESULT ExaSplitTrustee(const WCHAR *trustee, WCHAR **domain, WCHAR **account)
{
    const WCHAR *cursor;
    SIZE_T domainLength = 0;
    WCHAR *domainCopy = NULL;
    WCHAR *accountCopy;

    if (trustee == NULL)
        return EXA_E_FAIL;
    for (cursor = trustee; *cursor != L'\0'; cursor++, domainLength++) {
        if (*cursor == L'\\') {
            /* AllocADsMem zero-fills, which terminates the copy. */
            domainCopy = (WCHAR *)AllocADsMem((DWORD)(domainLength * sizeof(WCHAR) + sizeof(WCHAR)));
            if (domainCopy == NULL)
                return EXA_E_OUTOFMEMORY;
            wcsncpy(domainCopy, trustee, domainLength);
            accountCopy = AllocADsStr(cursor + 1);
            if (accountCopy == NULL) {
                FreeADsMem(domainCopy);
                return EXA_E_OUTOFMEMORY;
            }
            *domain = domainCopy;
            *account = accountCopy;
            return EXA_S_OK;
        }
    }
    accountCopy = AllocADsStr(trustee);
    if (accountCopy == NULL)
        return EXA_E_OUTOFMEMORY;
    *domain = NULL;
    *account = accountCopy;
    return EXA_S_OK;
}

/*---------------------------------------------------------------------------
  A trustee written as a SID ("S-1-5-32-544"), XP 0x77CD48AD: the SID from
  ConvertStringSidToSidW (LocalAlloc'ed), refused unless IsValidSid.
---------------------------------------------------------------------------*/
static HRESULT ExaStringSidToSid(const WCHAR *trustee, PSID *sid, DWORD *sidLength)
{
    if (ConvertStringSidToSidW(trustee, sid)) {
        if (IsValidSid(*sid)) {
            *sidLength = GetLengthSid(*sid);
            return EXA_S_OK;
        }
        if (*sid != NULL) {
            LocalFree(*sid);
            *sid = NULL;
        }
    }
    return EXA_E_INVALID_SID;
}

/* LookupAccountNameW into the caller's buffers, its result as XP keeps it:
   on success the SID's real length, on failure the error as an HRESULT. */
static HRESULT ExaLookupName(LPCWSTR systemName, LPCWSTR trustee, BYTE *sidBuffer, DWORD *sidLength,
                             WCHAR *domainBuffer, DWORD *domainLength)
{
    EXA_SID_NAME_USE use;
    DWORD length;

    if (!LookupAccountNameW(systemName, trustee, sidBuffer, sidLength, domainBuffer, domainLength, &use))
        return EXA_HRESULT_FROM_ERROR(GetLastError());
    SetLastError(0);
    length = GetLengthSid(sidBuffer);
    if (GetLastError() == 0)
        *sidLength = length;
    return EXA_S_OK;
}

/*---------------------------------------------------------------------------
  ExaTrusteeToSid -- XP 0x77CD4903, the Active Directory branch.

  The whole trustee text is what LookupAccountNameW is given; its parts only
  choose WHERE it is looked up first:
    * no domain part, "BUILTIN\..." or "NT AUTHORITY\..." -- on this
      machine (the well-known and built-in accounts);
    * "BUILTIN\<a group only domain controllers have>" -- on a controller
      of the machine's own domain;
    * any other "DOMAIN\..." -- on a controller of that domain.
  A controller comes from GetDomainDNSNameForDomain; when none is found the
  lookup runs on this machine. When the lookup fails, XP widens the search
  in this order (XP 0x77CD4C87..0x77CD4D80):
    1. the server the caller named, once;
    2. a controller of the machine's own domain, if that was not the place
       just tried;
    3. when a controller could not be reached (RPC_S_SERVER_UNAVAILABLE),
       a freshly discovered one, once;
    4. the text as a string SID ("S-1-5-32-544").
  The SID and domain buffer lengths carry over from one attempt to the next,
  as in XP (LookupAccountNameW updates them on ERROR_INSUFFICIENT_BUFFER).
---------------------------------------------------------------------------*/
HRESULT ExaTrusteeToSid(LPCWSTR serverName, LPCWSTR trustee, PSID *sid, DWORD *sidLength)
{
    BYTE    sidBuffer[EXA_MAX_PATH];             /* XP's 260-byte SID buffer      */
    WCHAR   controllerName[EXA_MAX_PATH];        /* the controller the locator found */
    WCHAR   domainBuffer[EXA_MAX_PATH];          /* the locator's and the lookup's domain name */
    DWORD   foundSidLength = EXA_MAX_PATH;
    DWORD   domainLength = EXA_MAX_PATH;
    WCHAR  *domainPart = NULL;
    WCHAR  *accountPart = NULL;
    LPCWSTR namedServer = serverName;            /* the caller's server, until it fails */
    LPCWSTR systemName = NULL;                   /* where the current lookup runs */
    BOOL    lookUpOnController;                  /* find a controller before looking up */
    BOOL    searchOwnDomain = FALSE;             /* the machine's domain, not the one named */
    BOOL    rediscovered = FALSE;                /* the locator was asked for a fresh controller */
    PSID    stringSid = NULL;
    void   *copy;
    DWORD   error;
    HRESULT status;

    ExaLoadBuiltinNames();

    status = ExaSplitTrustee(trustee, &domainPart, &accountPart);
    if (status < 0)
        goto done;

    /* Where to look first. */
    if (ExaIsDomainControllerOnlyGroup(accountPart) &&
        domainPart != NULL && ExaIsBuiltinName(domainPart, ExaBuiltinDomain)) {
        searchOwnDomain = TRUE;
        lookUpOnController = TRUE;
    } else {
        lookUpOnController = !(domainPart == NULL ||
                               ExaIsBuiltinName(domainPart, ExaBuiltinDomain) ||
                               ExaIsBuiltinName(domainPart, ExaNtAuthority));
    }

    for (;;) {
        if (lookUpOnController) {
            status = EXA_S_OK;
            systemName = GetDomainDNSNameForDomain(searchOwnDomain ? NULL : domainPart, rediscovered,
                                                   FALSE, controllerName, domainBuffer) == EXA_S_OK
                         ? controllerName : NULL;
        }
        {
            HRESULT lookup = ExaLookupName(systemName, trustee, sidBuffer, &foundSidLength,
                                           domainBuffer, &domainLength);
            if (lookup < 0)
                status = lookup;
        }
        if (status >= 0)
            goto copySid;

        if (status != EXA_E_SERVER_UNAVAILABLE) {
            /* 1. The server the caller named. */
            if (namedServer != NULL) {
                EXA_SID_NAME_USE use;
                status = EXA_S_OK;
                if (!LookupAccountNameW(namedServer, trustee, sidBuffer, &foundSidLength,
                                        domainBuffer, &domainLength, &use)) {
                    status = EXA_HRESULT_FROM_ERROR(GetLastError());
                    namedServer = NULL;          /* not asked again */
                } else {
                    DWORD length;
                    SetLastError(0);
                    length = GetLengthSid(sidBuffer);
                    if (GetLastError() == 0)
                        foundSidLength = length;
                    goto copySid;
                }
            }
            /* 2. The machine's own domain. */
            if (!searchOwnDomain) {
                searchOwnDomain = TRUE;
                lookUpOnController = TRUE;
                continue;
            }
            if (status != EXA_E_SERVER_UNAVAILABLE)
                break;                           /* 4. */
        }
        /* 3. The controller did not answer: once, a fresh one. */
        if (rediscovered)
            break;                               /* 4. */
        rediscovered = TRUE;
        lookUpOnController = TRUE;
    }

    /* 4. The trustee written as a SID. */
    status = ExaStringSidToSid(trustee, &stringSid, &foundSidLength);
    if (status < 0)
        goto done;
    ExaCopyBytes(sidBuffer, stringSid, foundSidLength);
    LocalFree(stringSid);

copySid:
    SetLastError(0);
    foundSidLength = GetLengthSid(sidBuffer);
    error = GetLastError();
    if (error != 0)
        status = EXA_HRESULT_FROM_ERROR(error);
    if (status < 0)
        goto done;
    copy = AllocADsMem(foundSidLength);
    if (copy == NULL) {
        status = EXA_E_OUTOFMEMORY;
        goto done;
    }
    ExaCopyBytes(copy, sidBuffer, foundSidLength);
    *sidLength = foundSidLength;
    *sid = copy;

done:
    if (domainPart != NULL)
        FreeADsStr(domainPart);
    if (accountPart != NULL)
        FreeADsStr(accountPart);
    return status;
}

/*---------------------------------------------------------------------------
  ExaSidToTrustee -- XP 0x77CD5FB6, the Active Directory branch: the name
  of a security descriptor's owner or group.

  Looked up with LookupAccountSidW, first on the server the caller named or
  else on a controller of the machine's own domain (once more on a freshly
  discovered one if the first could not be reached), then on this machine.
  The name is "DOMAIN\account", or the account alone when the domain is
  empty (Everyone, CREATOR OWNER), or empty when the account name is.
  A SID no one can name becomes its "S-1-..." text.

  XP tells LookupAccountSidW that its 260-character buffers hold 520
  (0x208) characters; the buffers here do hold the 520 it is told, so the
  answers are XP's without XP's overrun for a name that long.
---------------------------------------------------------------------------*/
#define EXA_LOOKUP_NAME_CAPACITY 0x208

HRESULT ExaSidToTrustee(LPCWSTR serverName, PSID sid, LPWSTR *name)
{
    WCHAR accountName[EXA_LOOKUP_NAME_CAPACITY];
    WCHAR domainName[EXA_LOOKUP_NAME_CAPACITY];
    WCHAR controllerName[EXA_MAX_PATH];
    WCHAR sidText[EXA_MAX_PATH];
    DWORD accountLength = EXA_LOOKUP_NAME_CAPACITY;
    DWORD domainLength = EXA_LOOKUP_NAME_CAPACITY;
    EXA_SID_NAME_USE use;
    BOOL  found = FALSE;
    WCHAR *text;
    HRESULT status;

    accountName[0] = L'\0';
    domainName[0] = L'\0';
    if (serverName != NULL) {
        found = LookupAccountSidW(serverName, sid, accountName, &accountLength, domainName,
                                  &domainLength, &use);
    } else if (GetDomainDNSNameForDomain(NULL, FALSE, FALSE, controllerName, domainName) == EXA_S_OK) {
        found = LookupAccountSidW(controllerName, sid, accountName, &accountLength, domainName,
                                  &domainLength, &use);
        if (!found && GetLastError() == EXA_ERROR_RPC_SERVER_UNAVAILABLE &&
            GetDomainDNSNameForDomain(NULL, TRUE, FALSE, controllerName, domainName) == EXA_S_OK)
            found = LookupAccountSidW(controllerName, sid, accountName, &accountLength, domainName,
                                      &domainLength, &use);
    }
    if (!found) {
        accountLength = EXA_LOOKUP_NAME_CAPACITY;
        domainLength = EXA_LOOKUP_NAME_CAPACITY;
        if (!LookupAccountSidW(NULL, sid, accountName, &accountLength, domainName, &domainLength, &use)) {
            status = EXA_HRESULT_FROM_ERROR(GetLastError());
            goto sidAsText;
        }
    }

    /* "DOMAIN\account" (AllocADsMem zero-fills: an empty account name
       leaves an empty text). */
    text = (WCHAR *)AllocADsMem((DWORD)((wcslen(accountName) + wcslen(domainName) + 2) * sizeof(WCHAR)));
    if (text == NULL)
        return EXA_E_OUTOFMEMORY;
    if (domainName[0] != L'\0') {
        if (accountName[0] != L'\0')
            wsprintfW(text, L"%s\\%s", domainName, accountName);
    } else if (accountName[0] != L'\0') {
        wsprintfW(text, L"%s", accountName);
    }
    *name = text;
    return EXA_S_OK;

sidAsText:
    status = ConvertSidToString(sid, sidText);
    if (status < 0)
        return status;
    text = AllocADsStr(sidText);
    if (text == NULL)
        return EXA_E_OUTOFMEMORY;
    *name = text;
    return status;
}

/*---------------------------------------------------------------------------
  ExaGuidToBstr -- XP 0x77CC3FE4: StringFromGUID2's "{...}" text in a new
  BSTR (XP's ADsAllocString, 0x77CE135D: E_OUTOFMEMORY when SysAllocString
  fails). A GUID's text always fits the 260 characters XP gives it.
---------------------------------------------------------------------------*/
HRESULT ExaGuidToBstr(const EXA_GUID *guid, BSTR *text)
{
    WCHAR guidText[EXA_MAX_PATH];

    if (StringFromGUID2(guid, guidText, EXA_MAX_PATH) == 0)
        return EXA_S_OK;                       /* XP returns its untouched S_OK */
    *text = SysAllocString(guidText);
    return *text != NULL ? EXA_S_OK : EXA_E_OUTOFMEMORY;
}
