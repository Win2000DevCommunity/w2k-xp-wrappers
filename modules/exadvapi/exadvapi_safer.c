/*============================================================================
 * exadvapi_safer.c -- Software Restriction Policy ("Safer") level objects
 *                     for Windows 2000
 *
 * Windows XP introduced Software Restriction Policies, exposed through the
 * advapi32 "Safer" API. A program gets a *level object* -- it asks for a trust
 * level (for example NORMALUSER or FULLYTRUSTED) within a scope, per-machine or
 * per-user, or it asks which level the administrator's policy has for a file --,
 * queries its attributes, and derives a restricted access token from it. Windows
 * 2000 shipped neither the Safer API nor the policy engine behind it.
 *
 * Every Safer entry point is exported twice by XP advapi32: once under its
 * public "Safer*" name and once under the engine's internal "*CodeAuthz*" name,
 * both pointing at one implementation (confirmed by RE: SaferCloseLevel and
 * CloseCodeAuthzLevel share a single address). This module mirrors that: each
 * function below backs both export names.
 *
 * Here are the level objects: made, asked and released. The policy, the
 * question about a file, the events and the token are in files of their own
 * (exadvapi_safer.h). The attributes that are texts in Windows XP's own
 * resources (a level's friendly name and description) and those of levels an
 * administrator has defined himself are not served: SaferGetLevelInformation
 * answers ERROR_INVALID_PARAMETER for them rather than inventing data.
 *
 * Level handles are managed in a small fixed table claimed with a lock-free
 * compare-and-exchange, so no DllEntry-time initialization or critical section
 * is required. A handle is the table slot index (1-based) OR-ed with the 0x74
 * tag byte that XP's own Safer handles carry, which also keeps a valid handle
 * from ever being NULL.
 *============================================================================*/
#include "exadvapi_safer.h"

/* SAFER_OBJECT_INFO_CLASS values served here. */
#define SAFER_OBJECT_LEVEL_ID                1u
#define SAFER_OBJECT_SCOPE_ID                2u
#define SAFER_OBJECT_BUILTIN                 5u     /* not one that an administrator has defined: TRUE */
#define SAFER_OBJECT_ALL_IDENTIFICATION_GUIDS 14u   /* the rules of this level and scope               */
#define SAFER_OBJECT_SINGLE_IDENTIFICATION   15u    /* one rule: by default the one that has led here  */
#define SAFER_OBJECT_EXTENDED_ERROR          16u    /* what the check of the signature said            */

#define STATUS_NOT_IMPLEMENTED_         ((NTSTATUS)0xC0000002L)
#define STATUS_INVALID_INFO_CLASS_      ((NTSTATUS)0xC0000003L)
#define STATUS_ACCESS_VIOLATION_        ((NTSTATUS)0xC0000005L)
#define STATUS_INVALID_HANDLE_          ((NTSTATUS)0xC0000008L)
#define STATUS_INVALID_PARAMETER_       ((NTSTATUS)0xC000000DL)
#define STATUS_NO_MEMORY_               ((NTSTATUS)0xC0000017L)
#define STATUS_BUFFER_TOO_SMALL_        ((NTSTATUS)0xC0000023L)
#define STATUS_INVALID_PARAMETER_MIX_   ((NTSTATUS)0xC0000030L)
#define STATUS_INSUFFICIENT_RESOURCES_  ((NTSTATUS)0xC000009AL)
#define STATUS_NOT_FOUND_               ((NTSTATUS)0xC0000225L)

/* SaferCreateLevel's OpenFlags: SAFER_LEVEL_OPEN is 1; these would make or delete a level. */
#define SAFER_LEVEL_CREATE_OR_DELETE    6u

/* 0x74 high byte marks a Safer level handle (matches native XP handles) and
 * guarantees a non-NULL handle value for any valid slot. */
#define EX_SAFER_HANDLE_TAG             0x74000000u
#define EX_SAFER_MAX_LEVELS             1024

/* ---- winsafer.h: what SAFER_OBJECT_SINGLE_IDENTIFICATION gives ------------*/
typedef struct _SAFER_IDENTIFICATION_HEADER {
    DWORD      dwIdentificationType;
    DWORD      cbStructSize;
    SAFER_GUID IdentificationGuid;
    FILETIME   lastModified;
} SAFER_IDENTIFICATION_HEADER;

typedef struct _SAFER_PATHNAME_IDENTIFICATION {
    SAFER_IDENTIFICATION_HEADER header;
    WCHAR  Description[SAFER_MAX_DESCRIPTION_SIZE];
    LPWSTR ImageName;                   /* behind the structure, in the same buffer */
    DWORD  dwSaferFlags;
} SAFER_PATHNAME_IDENTIFICATION;

typedef struct _SAFER_HASH_IDENTIFICATION {
    SAFER_IDENTIFICATION_HEADER header;
    WCHAR     Description[SAFER_MAX_DESCRIPTION_SIZE];
    WCHAR     FriendlyName[SAFER_MAX_DESCRIPTION_SIZE];
    DWORD     HashSize;
    BYTE      ImageHash[SAFER_MAX_HASH_SIZE];
    DWORD     HashAlgorithm;
    ULONGLONG ImageSize;
    DWORD     dwSaferFlags;
} SAFER_HASH_IDENTIFICATION;
typedef char HashIdentificationIsWindowsSize[sizeof(SAFER_HASH_IDENTIFICATION) == 0x478 ? 1 : -1];

typedef struct _SAFER_URLZONE_IDENTIFICATION {
    SAFER_IDENTIFICATION_HEADER header;
    DWORD UrlZoneId;
    DWORD dwSaferFlags;
} SAFER_URLZONE_IDENTIFICATION;

/* ---- Windows 2000 primitives this module builds on ------------------------*/
__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(LONG volatile *Dest, LONG Exch, LONG Comp);
__declspec(dllimport) LONG  WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);
__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID memory);

typedef struct _EX_SAFER_LEVEL {
    volatile LONG inUse;      /* 0 = free, 1 = claimed, 2 = its verdict can be read */
    SAFER_VERDICT verdict;
} EX_SAFER_LEVEL;

#define EX_SAFER_LEVEL_FREE             0
#define EX_SAFER_LEVEL_CLAIMED          1
#define EX_SAFER_LEVEL_LIVE             2

static EX_SAFER_LEVEL g_exSaferLevels[EX_SAFER_MAX_LEVELS];

BOOL ExSaferIsLevel(DWORD level)
{
    switch (level) {
        case SAFER_LEVELID_DISALLOWED:
        case SAFER_LEVELID_UNTRUSTED:
        case SAFER_LEVELID_CONSTRAINED:
        case SAFER_LEVELID_NORMALUSER:
        case SAFER_LEVELID_FULLYTRUSTED:
            return TRUE;
        default:
            return FALSE;
    }
}

static BOOL Answer(NTSTATUS status)
{
    if (status != 0) ExCoreSetLastErrorFromNtStatus(status);
    return status == 0;
}

/*--------------------------------------------------------------------------
 * ExSaferResolve -- map an opaque level handle back to its table slot, or
 * return NULL if the handle is not a live Safer level. Validates the tag
 * byte, the slot range, and the in-use flag.
 *--------------------------------------------------------------------------*/
static EX_SAFER_LEVEL *ExSaferResolve(HANDLE handle)
{
    DWORD value = (DWORD)(ULONG_PTR)handle;
    DWORD index = value & 0x00FFFFFFu;

    if ((value & 0xFF000000u) != EX_SAFER_HANDLE_TAG || index == 0 || index > EX_SAFER_MAX_LEVELS ||
        g_exSaferLevels[index - 1].inUse != EX_SAFER_LEVEL_LIVE)            /* handles are 1-based */
        return NULL;
    return &g_exSaferLevels[index - 1];
}

NTSTATUS ExSaferOpenLevel(const SAFER_VERDICT *verdict, HANDLE *levelHandle)
{
    int i;

    for (i = 0; i < EX_SAFER_MAX_LEVELS; i++) {
        EX_SAFER_LEVEL *level = &g_exSaferLevels[i];
        /* Claim the first free slot atomically; the winner proceeds to fill it. */
        if (level->inUse != EX_SAFER_LEVEL_FREE ||
            InterlockedCompareExchange(&level->inUse, EX_SAFER_LEVEL_CLAIMED, EX_SAFER_LEVEL_FREE) != EX_SAFER_LEVEL_FREE)
            continue;
        level->verdict = *verdict;
        InterlockedExchange(&level->inUse, EX_SAFER_LEVEL_LIVE);
        *levelHandle = (HANDLE)(ULONG_PTR)(EX_SAFER_HANDLE_TAG | (DWORD)(i + 1));
        return 0;
    }
    return STATUS_INSUFFICIENT_RESOURCES_;
}

BOOL ExSaferReadLevel(HANDLE levelHandle, SAFER_VERDICT *verdict)
{
    const EX_SAFER_LEVEL *level = ExSaferResolve(levelHandle);

    if (level == NULL) return FALSE;
    *verdict = level->verdict;
    return TRUE;
}

/*--------------------------------------------------------------------------
 * SaferCreateLevel / CreateCodeAuthzLevel
 *
 * A level object for (dwScopeId, dwLevelId), its handle in *pLevelHandle. As on
 * Windows XP: ERROR_INVALID_PARAMETER for a scope there is not, ERROR_NOT_FOUND
 * for such a level, ERROR_INVALID_FUNCTION for the flags that would create or
 * delete one, ERROR_NOACCESS without a place for the handle.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiSaferCreateLevel(DWORD dwScopeId, DWORD dwLevelId, DWORD OpenFlags,
                                     HANDLE *pLevelHandle, LPVOID lpReserved)
{
    static const SAFER_GUID kNoRule;
    SAFER_VERDICT verdict;

    (void)lpReserved;                   /* reserved; must be ignored */
    if (pLevelHandle == NULL) return Answer(STATUS_ACCESS_VIOLATION_);
    if (dwScopeId != SAFER_SCOPEID_MACHINE && dwScopeId != SAFER_SCOPEID_USER) return Answer(STATUS_INVALID_PARAMETER_MIX_);
    if ((OpenFlags & SAFER_LEVEL_CREATE_OR_DELETE) != 0) return Answer(STATUS_NOT_IMPLEMENTED_);
    if (!ExSaferIsLevel(dwLevelId)) return Answer(STATUS_NOT_FOUND_);
    verdict.Scope = dwScopeId;
    verdict.Level = dwLevelId;
    verdict.FoundBy = SAFER_BY_DEFAULT;
    verdict.Rule = kNoRule;
    verdict.RuleFlags = 0;
    verdict.ExtendedError = 0;
    return Answer(ExSaferOpenLevel(&verdict, pLevelHandle));
}

/*--------------------------------------------------------------------------
 * SaferCloseLevel / CloseCodeAuthzLevel
 *
 * Release a level handle. A handle that is not a live level (already closed, or
 * never valid) fails with ERROR_INVALID_HANDLE.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiSaferCloseLevel(HANDLE hLevelHandle)
{
    EX_SAFER_LEVEL *level = ExSaferResolve(hLevelHandle);

    /* Of two threads that close it, one is right. */
    return Answer(level != NULL && InterlockedCompareExchange(&level->inUse, EX_SAFER_LEVEL_FREE, EX_SAFER_LEVEL_LIVE) ==
                                       EX_SAFER_LEVEL_LIVE
                  ? 0 : STATUS_INVALID_HANDLE_);
}

/*---------------------------------------------------------------------------
  The rules behind a level (CodeAuthzpFetchIdentsForLevel,
  CodeAuthzpQuerySingleIdentification).
---------------------------------------------------------------------------*/

/* Their identifiers: as many as fit are written, and all counted. */
static NTSTATUS ListRules(const SAFER_POLICY *policy, const SAFER_VERDICT *verdict, SAFER_GUID *buffer, DWORD bufferBytes,
                          DWORD *neededBytes)
{
    const SAFER_RULE *rule;
    DWORD count = 0;

    for (rule = policy->Rules; rule != NULL; rule = rule->Next) {
        if (rule->Level != verdict->Level || rule->Scope != verdict->Scope) continue;
        count++;
        if (buffer != NULL && count * sizeof(SAFER_GUID) <= bufferBytes) buffer[count - 1] = rule->Identifier;
    }
    *neededBytes = count * sizeof(SAFER_GUID);
    if (count == 0) return STATUS_NOT_FOUND_;
    return buffer != NULL && bufferBytes >= *neededBytes ? 0 : STATUS_BUFFER_TOO_SMALL_;
}

static void FillHeader(const SAFER_RULE *rule, DWORD bytes, const FILETIME *lastModified, SAFER_IDENTIFICATION_HEADER *header)
{
    header->dwIdentificationType = rule->Type;
    header->cbStructSize = bytes;
    header->IdentificationGuid = rule->Identifier;
    header->lastModified = *lastModified;
}

static DWORD TextCharacters(LPCWSTR text)
{
    DWORD count = 0;
    while (text[count] != 0) count++;
    return count;
}

/* One rule into the caller's buffer, which has room for the header already. */
static NTSTATUS DescribeRule(const SAFER_RULE *rule, SAFER_IDENTIFICATION_HEADER *buffer, DWORD bufferBytes, DWORD *neededBytes)
{
    LPWSTR description, friendlyName;
    FILETIME lastModified;
    DWORD characters = rule->Type == SAFER_BY_PATH ? TextCharacters(rule->Pattern) + 1 : 0, index;

    *neededBytes = rule->Type == SAFER_BY_PATH ? sizeof(SAFER_PATHNAME_IDENTIFICATION) + characters * sizeof(WCHAR)
                 : rule->Type == SAFER_BY_HASH ? sizeof(SAFER_HASH_IDENTIFICATION)
                 :                               sizeof(SAFER_URLZONE_IDENTIFICATION);
    if (bufferBytes < *neededBytes) return STATUS_BUFFER_TOO_SMALL_;

    description = (LPWSTR)LocalAlloc(0, 2 * SAFER_MAX_DESCRIPTION_SIZE * sizeof(WCHAR));
    if (description == NULL) return STATUS_NO_MEMORY_;
    friendlyName = description + SAFER_MAX_DESCRIPTION_SIZE;
    ExSaferReadRuleTexts(rule, description, friendlyName, &lastModified);
    FillHeader(rule, *neededBytes, &lastModified, buffer);
    if (rule->Type == SAFER_BY_PATH) {
        SAFER_PATHNAME_IDENTIFICATION *path = (SAFER_PATHNAME_IDENTIFICATION *)buffer;
        path->ImageName = (LPWSTR)(path + 1);
        for (index = 0; index < characters; index++) path->ImageName[index] = rule->Pattern[index];
        for (index = 0; index < SAFER_MAX_DESCRIPTION_SIZE; index++) path->Description[index] = description[index];
        path->dwSaferFlags = rule->Flags;
    } else if (rule->Type == SAFER_BY_HASH) {
        SAFER_HASH_IDENTIFICATION *hash = (SAFER_HASH_IDENTIFICATION *)buffer;
        for (index = 0; index < SAFER_MAX_DESCRIPTION_SIZE; index++) {
            hash->Description[index] = description[index];
            hash->FriendlyName[index] = friendlyName[index];
        }
        hash->HashSize = rule->HashBytes;
        for (index = 0; index < SAFER_MAX_HASH_SIZE; index++) hash->ImageHash[index] = rule->Hash[index];
        hash->HashAlgorithm = rule->HashAlgorithm;
        hash->ImageSize = rule->ImageBytes;
        hash->dwSaferFlags = rule->Flags;
    } else {
        ((SAFER_URLZONE_IDENTIFICATION *)buffer)->UrlZoneId = rule->Zone;
        ((SAFER_URLZONE_IDENTIFICATION *)buffer)->dwSaferFlags = rule->Flags;
    }
    LocalFree(description);
    return 0;
}

/* The rule the caller names in the buffer, or, when it names none, the one the level was found
   by. That may be none of the registry's: then there is a header and nothing else. */
static NTSTATUS FindIdentification(const SAFER_POLICY *policy, const SAFER_VERDICT *verdict, SAFER_IDENTIFICATION_HEADER *buffer,
                                   DWORD bufferBytes, DWORD *neededBytes)
{
    static const SAFER_GUID kNoRule;
    static const FILETIME kNoTime;
    const SAFER_RULE *rule;
    SAFER_GUID identifier;
    BOOL isNamed;

    *neededBytes = sizeof(*buffer);
    if (buffer == NULL || bufferBytes < sizeof(*buffer) || buffer->cbStructSize < sizeof(*buffer)) return STATUS_BUFFER_TOO_SMALL_;
    identifier = buffer->IdentificationGuid;
    isNamed = !ExSaferIsSameRule(&identifier, &kNoRule);
    if (!isNamed) identifier = verdict->Rule;
    if (ExSaferIsSameRule(&identifier, &kNoRule)) return STATUS_NOT_FOUND_;
    for (rule = policy->Rules; rule != NULL && !ExSaferIsSameRule(&rule->Identifier, &identifier); rule = rule->Next) { }
    if (rule != NULL)
        return rule->Level == verdict->Level && rule->Scope == verdict->Scope ? DescribeRule(rule, buffer, bufferBytes, neededBytes)
                                                                              : STATUS_NOT_FOUND_;
    if (isNamed) return STATUS_NOT_FOUND_;
    buffer->dwIdentificationType = SAFER_BY_DEFAULT;
    buffer->cbStructSize = sizeof(*buffer);
    buffer->IdentificationGuid = identifier;
    buffer->lastModified = kNoTime;
    return 0;
}

/*--------------------------------------------------------------------------
 * SaferGetLevelInformation / GetInformationCodeAuthzLevelW
 *
 * *neededBytes gets the size an attribute needs, also when the buffer is too
 * small for it (ERROR_INSUFFICIENT_BUFFER): the size-probe contract of Windows
 * XP's.
 *--------------------------------------------------------------------------*/
static NTSTATUS DescribeLevel(HANDLE levelHandle, DWORD informationClass, LPVOID buffer, DWORD bufferBytes, DWORD *neededBytes)
{
    SAFER_VERDICT verdict;
    SAFER_POLICY policy;
    NTSTATUS status;
    DWORD value;

    if (neededBytes == NULL) return STATUS_INVALID_PARAMETER_;
    if (!ExSaferReadLevel(levelHandle, &verdict)) return STATUS_INVALID_HANDLE_;
    *neededBytes = 0;
    switch (informationClass) {
    case SAFER_OBJECT_LEVEL_ID:       value = verdict.Level;         break;
    case SAFER_OBJECT_SCOPE_ID:       value = verdict.Scope;         break;
    case SAFER_OBJECT_BUILTIN:        value = TRUE;                  break;
    case SAFER_OBJECT_EXTENDED_ERROR: value = verdict.ExtendedError; break;
    case SAFER_OBJECT_ALL_IDENTIFICATION_GUIDS:
    case SAFER_OBJECT_SINGLE_IDENTIFICATION:
        status = ExSaferReadPolicy(&policy);
        if (status != 0) return status;
        status = informationClass == SAFER_OBJECT_SINGLE_IDENTIFICATION
               ? FindIdentification(&policy, &verdict, (SAFER_IDENTIFICATION_HEADER *)buffer, bufferBytes, neededBytes)
               : ListRules(&policy, &verdict, (SAFER_GUID *)buffer, bufferBytes, neededBytes);
        ExSaferReleasePolicy(&policy);
        return status;
    default:
        return STATUS_INVALID_INFO_CLASS_;
    }
    *neededBytes = sizeof(DWORD);
    if (buffer == NULL || bufferBytes < sizeof(DWORD)) return STATUS_BUFFER_TOO_SMALL_;
    *(DWORD *)buffer = value;
    return 0;
}

BOOL WINAPI ExAdvapiSaferGetLevelInformation(HANDLE hLevelHandle, DWORD dwInfoType, LPVOID lpQueryBuffer, DWORD dwInBufferSize,
                                             LPDWORD lpdwOutBufferSize)
{
    return Answer(DescribeLevel(hLevelHandle, dwInfoType, lpQueryBuffer, dwInBufferSize, lpdwOutBufferSize));
}
