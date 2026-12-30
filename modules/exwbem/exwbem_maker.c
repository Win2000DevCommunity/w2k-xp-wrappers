/*===========================================================================
  exwbem_maker.c -- in WMI's service: what the user who has made a permanent subscription
                    may get, found out from his SID alone.

  WHAT WINDOWS XP DOES (wbemess.dll and esscli.dll 5.1.2600.5512, read with their symbols:
  CEventFilter::CheckFilterAccessToEvent, CWmiAuthz::GetToken)
  ---------------------------------------------------------------------------------------
  An event can say who may get it (exwbem_eventaccess.c). A program that listens is asked
  about with the identity of its call. The maker of a permanent subscription is not there; WMI
  only keeps his SID. Windows XP's authz.dll finds out which groups he is in, and asks with him
  and them (AuthzInitializeContextFromSid). When that fails, he gets no such event, and it is
  tried again after a minute.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000 has no authz.dll. But its kernel makes a token without a logon, for whoever has
  the privilege to create tokens, and that the service has, as the system. The token gets the
  maker's SID and those of the groups a logon would give him:
    - Everyone and Authenticated Users;
    - the global groups of his account's domain, which a domain controller tells;
    - the groups of this computer he is in, himself or by one of the others.
  The groups that say how somebody has logged on (interactively, over the network) are not
  among them, as on Windows XP. The token is good for a question only
  (SecurityIdentification), and has no privileges: nobody can act with it.
  The names of groups are what the system says they are, in whatever language.
===========================================================================*/
#include "exwbem_eventsystem.h"
#include "exwmiclient.h"

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *thread, HANDLE token);
__declspec(dllimport) BOOL    WINAPI ImpersonateSelf(DWORD level);
__declspec(dllimport) BOOL    WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disableAll, PVOID newState, DWORD length, PVOID former,
                                                           PDWORD returned);
__declspec(dllimport) DWORD   WINAPI GetLengthSid(PVOID sid);
__declspec(dllimport) BOOL    WINAPI EqualSid(PVOID one, PVOID other);
__declspec(dllimport) BOOL    WINAPI LookupAccountSidW(LPCWSTR system, PVOID sid, LPWSTR name, PDWORD nameLength, LPWSTR domain,
                                                       PDWORD domainLength, DWORD *use);
__declspec(dllimport) BOOL    WINAPI LookupAccountNameW(LPCWSTR system, LPCWSTR name, PVOID sid, PDWORD sidBytes, LPWSTR domain,
                                                        PDWORD domainLength, DWORD *use);
__declspec(dllimport) BOOL    WINAPI GetComputerNameW(LPWSTR name, PDWORD length);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR text);

#define SECURITY_IDENTIFICATION_        1u
#define SECURITY_IMPERSONATION_         2u
#define TOKEN_IMPERSONATE_              0x0004u
#define TOKEN_QUERY_                    0x0008u
#define TOKEN_ADJUST_PRIVILEGES_        0x0020u
#define SE_CREATE_TOKEN_PRIVILEGE_      2u
#define SE_PRIVILEGE_ENABLED_           2u
#define SE_GROUP_ALWAYS_ON              7u              /* SE_GROUP_MANDATORY | _ENABLED_BY_DEFAULT | _ENABLED */
#define TOKEN_TYPE_IMPERSONATION_       2u
#define SYSTEM_LOGON_SESSION            0x3E7u          /* SYSTEM_LUID; a token has to belong to one there is */
#define LG_INCLUDE_INDIRECT_            1u
#define MAX_PREFERRED_LENGTH_           0xFFFFFFFFu
#define NAME_CHARACTERS                 260             /* of an account's name or a domain's, with the NUL */
#define GROUPS_AT_MOST                  1000            /* more than a logon can have (1023 with everything else) */

/*---------------------------------------------------------------------------
  The structures of a token (ntseapi).
---------------------------------------------------------------------------*/
typedef struct { PVOID Sid; DWORD Attributes; } SID_AND_ATTRIBUTES_;
typedef struct { DWORD Count; SID_AND_ATTRIBUTES_ Group[1]; } TOKEN_GROUPS_;
typedef struct { DWORD Low, High; } LUID_;
typedef struct { DWORD Count; LUID_ Privilege; DWORD Attributes; } ONE_PRIVILEGE;
typedef struct { CHAR Name[8]; LUID_ Identifier; } TOKEN_SOURCE_;
typedef struct { DWORD Length, Level; BYTE IsDynamic, IsEffectiveOnly; } QUALITY_OF_SERVICE;
typedef struct { ULONG Length; HANDLE Root; PVOID Name; ULONG Attributes; PVOID Descriptor; QUALITY_OF_SERVICE *Quality; } OBJECT_ATTRIBUTES_;
typedef LONG (WINAPI *CREATE_TOKEN)(HANDLE *token, DWORD access, OBJECT_ATTRIBUTES_ *attributes, DWORD type, const LUID_ *logonSession,
                                    const LUID_ *expires, const SID_AND_ATTRIBUTES_ *user, const TOKEN_GROUPS_ *groups,
                                    const ONE_PRIVILEGE *privileges, const PVOID *owner, const PVOID *primaryGroup, const PVOID *defaultAccess,
                                    const TOKEN_SOURCE_ *source);

/*---------------------------------------------------------------------------
  The groups.
---------------------------------------------------------------------------*/
typedef struct { BYTE Bytes[SID_BYTES_AT_MOST]; } SID_ROOM;
typedef struct {
    DWORD     Count, Room;
    SID_ROOM *Sid;                              /* NULL: there was no memory */
} GROUP_LIST;

static void AddGroup(GROUP_LIST *groups, const void *sid)
{
    DWORD index, bytes = GetLengthSid((PVOID)sid);
    for (index = 0; index < groups->Count; index++) if (EqualSid(groups->Sid[index].Bytes, (PVOID)sid)) return;
    if (groups->Count == groups->Room || bytes > SID_BYTES_AT_MOST) return;
    ExWmiCopyBytes(groups->Sid[groups->Count++].Bytes, sid, bytes);
}

/* "DOMAIN\name"; just the name without a domain. */
static BOOL JoinName(WCHAR joined[2 * NAME_CHARACTERS], LPCWSTR domain, LPCWSTR name)
{
    DWORD length = 0, index;
    if (lstrlenW(domain) >= NAME_CHARACTERS || lstrlenW(name) >= NAME_CHARACTERS) return FALSE;
    for (index = 0; domain[index] != 0; index++) joined[length++] = domain[index];
    if (length != 0) joined[length++] = '\\';
    for (index = 0; (joined[length] = name[index]) != 0; index++) length++;
    return TRUE;
}

/* A group by its name, which `domain` (a domain's or a computer's name) knows. */
static void AddGroupByName(GROUP_LIST *groups, LPCWSTR domain, LPCWSTR name)
{
    WCHAR whole[2 * NAME_CHARACTERS], itsDomain[NAME_CHARACTERS];
    BYTE sid[SID_BYTES_AT_MOST];
    DWORD bytes = sizeof(sid), length = NAME_CHARACTERS, use;
    if (JoinName(whole, domain, name) && LookupAccountNameW(NULL, whole, sid, &bytes, itsDomain, &length, &use)) AddGroup(groups, sid);
}

/* netapi32.dll's functions about accounts; only the service needs them, and seldom. */
typedef struct { LPWSTR DomainControllerName; } DOMAIN_CONTROLLER;                      /* DOMAIN_CONTROLLER_INFOW begins with it */
typedef DWORD (WINAPI *FIND_CONTROLLER)(LPCWSTR computer, LPCWSTR domain, PVOID domainId, LPCWSTR site, ULONG flags, DOMAIN_CONTROLLER **found);
typedef DWORD (WINAPI *USER_GET_GROUPS)(LPCWSTR server, LPCWSTR user, DWORD level, LPWSTR **names, DWORD room, DWORD *count, DWORD *total);
typedef DWORD (WINAPI *USER_GET_LOCAL_GROUPS)(LPCWSTR server, LPCWSTR user, DWORD level, DWORD flags, LPWSTR **names, DWORD room, DWORD *count,
                                              DWORD *total);
typedef DWORD (WINAPI *FREE_BUFFER)(PVOID buffer);
typedef struct {
    FIND_CONTROLLER       FindController;
    USER_GET_GROUPS       GetGroups;
    USER_GET_LOCAL_GROUPS GetLocalGroups;
    FREE_BUFFER           Free;
} NETWORK_API;

static BOOL FindNetworkApi(NETWORK_API *api)
{
    HMODULE library = LoadLibraryW(L"netapi32.dll");            /* it stays */
    if (library == NULL) return FALSE;
    api->FindController = (FIND_CONTROLLER)GetProcAddress(library, "DsGetDcNameW");
    api->GetGroups = (USER_GET_GROUPS)GetProcAddress(library, "NetUserGetGroups");
    api->GetLocalGroups = (USER_GET_LOCAL_GROUPS)GetProcAddress(library, "NetUserGetLocalGroups");
    api->Free = (FREE_BUFFER)GetProcAddress(library, "NetApiBufferFree");
    return api->FindController != NULL && api->GetGroups != NULL && api->GetLocalGroups != NULL && api->Free != NULL;
}

/* The groups of the account's domain, or of this computer's own accounts. FALSE: nobody can
   tell now. */
static BOOL AddGlobalGroups(const NETWORK_API *api, GROUP_LIST *groups, LPCWSTR domain, LPCWSTR user, BOOL isOfThisComputer)
{
    DOMAIN_CONTROLLER *controller = NULL;
    LPWSTR *names = NULL;
    DWORD count = 0, total, index, error;
    if (!isOfThisComputer && api->FindController(NULL, domain, NULL, NULL, 0, &controller) != 0) return FALSE;
    error = api->GetGroups(controller != NULL ? controller->DomainControllerName : NULL, user, 0, &names, MAX_PREFERRED_LENGTH_, &count, &total);
    for (index = 0; error == 0 && index < count; index++) AddGroupByName(groups, domain, names[index]);
    if (names != NULL) api->Free(names);
    if (controller != NULL) api->Free(controller);
    return error == 0;
}

/* The groups of this computer: a name of one of them is known by itself. */
static BOOL AddLocalGroups(const NETWORK_API *api, GROUP_LIST *groups, LPCWSTR domain, LPCWSTR user, BOOL isOfThisComputer)
{
    WCHAR whole[2 * NAME_CHARACTERS];
    LPWSTR *names = NULL;
    DWORD count = 0, total, index, error;
    if (!JoinName(whole, isOfThisComputer ? L"" : domain, user)) return FALSE;
    error = api->GetLocalGroups(NULL, whole, 0, LG_INCLUDE_INDIRECT_, &names, MAX_PREFERRED_LENGTH_, &count, &total);
    for (index = 0; error == 0 && index < count; index++) AddGroupByName(groups, L"", names[index]);
    if (names != NULL) api->Free(names);
    return error == 0;
}

static BOOL FindGroups(PVOID maker, GROUP_LIST *groups)
{
    static const BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };                    /* S-1-1-0  */
    static const BYTE authenticatedUsers[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0 };         /* S-1-5-11 */
    WCHAR user[NAME_CHARACTERS], domain[NAME_CHARACTERS], computer[NAME_CHARACTERS];
    DWORD userLength = NAME_CHARACTERS, domainLength = NAME_CHARACTERS, computerLength = NAME_CHARACTERS, use;
    NETWORK_API api;
    BOOL isOfThisComputer;
    if (!LookupAccountSidW(NULL, maker, user, &userLength, domain, &domainLength, &use) || !GetComputerNameW(computer, &computerLength) ||
        !FindNetworkApi(&api)) return FALSE;
    isOfThisComputer = ExWmiSameName(domain, computer);
    AddGroup(groups, everyone);
    AddGroup(groups, authenticatedUsers);
    return AddGlobalGroups(&api, groups, domain, user, isOfThisComputer) && AddLocalGroups(&api, groups, domain, user, isOfThisComputer);
}

/*---------------------------------------------------------------------------
  The token.
---------------------------------------------------------------------------*/
/* The service has the privilege, but it is switched off. It is switched on for this thread
   alone, which gets a copy of the service's identity; `former` is what it had, or NULL. */
static BOOL TakePrivilege(HANDLE *former)
{
    ONE_PRIVILEGE privilege = { 1, { SE_CREATE_TOKEN_PRIVILEGE_, 0 }, SE_PRIVILEGE_ENABLED_ };
    HANDLE token;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_IMPERSONATE_, TRUE, former)) *former = NULL;
    if (!ImpersonateSelf(SECURITY_IMPERSONATION_)) return FALSE;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES_ | TOKEN_QUERY_, TRUE, &token)) return FALSE;
    AdjustTokenPrivileges(token, FALSE, &privilege, 0, NULL, NULL);
    CloseHandle(token);
    return TRUE;
}

static void GivePrivilegeBack(HANDLE former)
{
    SetThreadToken(NULL, former);
    if (former != NULL) CloseHandle(former);
}

static HANDLE MakeToken(PVOID maker, const TOKEN_GROUPS_ *groups)
{
    static const LUID_ session = { SYSTEM_LOGON_SESSION, 0 }, never = { 0xFFFFFFFFu, 0x7FFFFFFFu };
    static const TOKEN_SOURCE_ source = { { 'E', 'x', 'W', 'b', 'e', 'm', 0, 0 }, { 0, 0 } };
    static const ONE_PRIVILEGE none;
    CREATE_TOKEN create = (CREATE_TOKEN)ExCoreGetNtRoutine("NtCreateToken");
    QUALITY_OF_SERVICE quality = { sizeof(quality), SECURITY_IDENTIFICATION_, FALSE, FALSE };
    OBJECT_ATTRIBUTES_ attributes = { sizeof(attributes), NULL, NULL, 0, NULL, &quality };
    SID_AND_ATTRIBUTES_ user = { maker, 0 };
    PVOID noList = NULL;
    HANDLE token = NULL, former;
    if (create == NULL) return NULL;
    if (!TakePrivilege(&former) ||
        create(&token, TOKEN_QUERY_, &attributes, TOKEN_TYPE_IMPERSONATION_, &session, &never, &user, groups, &none, &maker, &maker, &noList,
               &source) < 0) token = NULL;
    GivePrivilegeBack(former);
    return token;
}

HANDLE ExwbemIdentityOfMaker(PVOID maker)
{
    GROUP_LIST groups = { 0, GROUPS_AT_MOST, NULL };
    TOKEN_GROUPS_ *inToken;
    HANDLE token = NULL;
    DWORD index;
    if (EqualSid(maker, (PVOID)g_systemSid)) return ExwbemIdentityOfCall(NULL);                 /* the service itself */
    groups.Sid = (SID_ROOM *)ExwbemAllocate(GROUPS_AT_MOST * sizeof(*groups.Sid));
    inToken = (TOKEN_GROUPS_ *)ExwbemAllocate(sizeof(*inToken) + GROUPS_AT_MOST * sizeof(inToken->Group[0]));
    if (groups.Sid != NULL && inToken != NULL && FindGroups(maker, &groups)) {
        inToken->Count = groups.Count;
        for (index = 0; index < groups.Count; index++) {
            inToken->Group[index].Sid = groups.Sid[index].Bytes;
            inToken->Group[index].Attributes = SE_GROUP_ALWAYS_ON;
        }
        token = MakeToken(maker, inToken);
    }
    if (inToken != NULL) ExwbemFree(inToken);
    if (groups.Sid != NULL) ExwbemFree(groups.Sid);
    return token;
}
