/*============================================================================
 * exadvapi_safer.c -- Software Restriction Policy ("Safer") level objects
 *                     for Windows 2000
 *
 * Windows XP introduced Software Restriction Policies, exposed through the
 * advapi32 "Safer" API. A caller creates a *level object* that names a trust
 * level (for example NORMALUSER or FULLYTRUSTED) within a scope (per-machine or
 * per-user), queries attributes of that object, and -- elsewhere -- derives a
 * restricted access token from it. Windows 2000 shipped neither the Safer API
 * nor the policy engine behind it.
 *
 * Every Safer entry point is exported twice by XP advapi32: once under its
 * public "Safer*" name and once under the engine's internal "*CodeAuthz*" name,
 * both pointing at one implementation (confirmed by RE: SaferCloseLevel and
 * CloseCodeAuthzLevel share a single address). This module mirrors that: each
 * function below backs both export names.
 *
 * Scope of this module: the level-object lifetime and its programmatic,
 * locale-independent attributes -- create a level, release it, and read back
 * its level and scope identifiers. These operations are self-contained and do
 * not consult the registry policy database, so they behave identically on every
 * language edition of Windows 2000. The attributes that DO depend on the absent
 * policy engine (localized friendly name and description, built-in rule sets)
 * are intentionally not served here; SaferGetLevelInformation reports the
 * unsupported info classes with ERROR_INVALID_PARAMETER rather than inventing
 * data. The token a level gives -- SaferComputeTokenFromLevel, which Windows
 * Installer 4.5 calls for every EXE custom action -- is Windows XP's code in
 * exadvapi_safertoken.c, which reads a handle's level through
 * ExAdvapiSaferLevelOfHandle below.
 *
 * Level handles are managed in a small fixed table claimed with a lock-free
 * compare-and-exchange, so no DllEntry-time initialization or critical section
 * is required. A handle is the table slot index (1-based) OR-ed with the 0x74
 * tag byte that XP's own Safer handles carry, which also keeps a valid handle
 * from ever being NULL.
 *============================================================================*/
#include "excore.h"

/* ---- winsafer.h constants -------------------------------------------------*/
#define SAFER_SCOPEID_MACHINE        1u
#define SAFER_SCOPEID_USER           2u

#define SAFER_LEVELID_DISALLOWED     0x00000u
#define SAFER_LEVELID_UNTRUSTED      0x01000u
#define SAFER_LEVELID_CONSTRAINED    0x10000u
#define SAFER_LEVELID_NORMALUSER     0x20000u
#define SAFER_LEVELID_FULLYTRUSTED   0x40000u

/* SAFER_OBJECT_INFO_CLASS values served here (others are policy-engine data). */
#define SAFER_OBJECT_LEVEL_ID        1u
#define SAFER_OBJECT_SCOPE_ID        2u

/* ---- Win32 error codes ----------------------------------------------------*/
#define ERROR_INVALID_PARAMETER_     87u
#define ERROR_NOT_ENOUGH_MEMORY_     8u
#define ERROR_INSUFFICIENT_BUFFER_   122u

/* ---- Windows 2000 primitives this module builds on ------------------------*/
__declspec(dllimport) VOID WINAPI SetLastError(DWORD dwErrCode);
__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *Dest, LONG Exch, LONG Comp);
__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);

/* 0x74 high byte marks a Safer level handle (matches native XP handles) and
 * guarantees a non-NULL handle value for any valid slot. */
#define EX_SAFER_HANDLE_TAG   0x74000000u
#define EX_SAFER_MAX_LEVELS   64

typedef struct _EX_SAFER_LEVEL {
    volatile LONG inUse;      /* 0 = free, 1 = allocated (claimed via CAS)      */
    DWORD         dwScopeId;  /* SAFER_SCOPEID_MACHINE / _USER                  */
    DWORD         dwLevelId;  /* SAFER_LEVELID_*                                */
    DWORD         dwOpenFlags;/* OpenFlags passed to SaferCreateLevel           */
} EX_SAFER_LEVEL;

static EX_SAFER_LEVEL g_exSaferLevels[EX_SAFER_MAX_LEVELS];

/*--------------------------------------------------------------------------
 * ExSaferValidLevel -- accept only the five documented level identifiers
 * paired with a documented scope. XP's level allocator performs the same
 * scope/level validation before handing back a handle.
 *--------------------------------------------------------------------------*/
static int ExSaferValidLevel(DWORD scope, DWORD level)
{
    if (scope != SAFER_SCOPEID_MACHINE && scope != SAFER_SCOPEID_USER)
        return 0;

    switch (level) {
        case SAFER_LEVELID_DISALLOWED:
        case SAFER_LEVELID_UNTRUSTED:
        case SAFER_LEVELID_CONSTRAINED:
        case SAFER_LEVELID_NORMALUSER:
        case SAFER_LEVELID_FULLYTRUSTED:
            return 1;
        default:
            return 0;
    }
}

/*--------------------------------------------------------------------------
 * ExSaferResolve -- map an opaque level handle back to its table slot, or
 * return NULL if the handle is not a live Safer level. Validates the tag
 * byte, the slot range, and the in-use flag.
 *--------------------------------------------------------------------------*/
static EX_SAFER_LEVEL *ExSaferResolve(HANDLE handle)
{
    DWORD value = (DWORD)(ULONG_PTR)handle;
    DWORD index;

    if ((value & 0xFF000000u) != EX_SAFER_HANDLE_TAG)
        return NULL;

    index = value & 0x00FFFFFFu;
    if (index == 0 || index > EX_SAFER_MAX_LEVELS)
        return NULL;

    index -= 1;                         /* handles are 1-based */
    if (g_exSaferLevels[index].inUse == 0)
        return NULL;

    return &g_exSaferLevels[index];
}

/*--------------------------------------------------------------------------
 * ExAdvapiSaferLevelOfHandle -- the SAFER_LEVELID_* a live level handle was
 * created for, for SaferComputeTokenFromLevel (exadvapi_safertoken.c), which
 * works from the level's definition as Windows XP's engine looks its level
 * object up by the handle's level identifier. FALSE for a handle that is not
 * a live level.
 *--------------------------------------------------------------------------*/
BOOL ExAdvapiSaferLevelOfHandle(HANDLE hLevelHandle, DWORD *levelId)
{
    EX_SAFER_LEVEL *level = ExSaferResolve(hLevelHandle);

    if (level == NULL) return FALSE;
    *levelId = level->dwLevelId;
    return TRUE;
}

/*--------------------------------------------------------------------------
 * SaferCreateLevel / CreateCodeAuthzLevel
 *
 * Allocate a level object for (dwScopeId, dwLevelId) and return its handle in
 * *pLevelHandle. OpenFlags is recorded but not otherwise interpreted (XP stores
 * it in the level structure without validating it). Fails with
 * ERROR_INVALID_PARAMETER for a bad scope/level or a NULL out pointer, and with
 * ERROR_NOT_ENOUGH_MEMORY if the level table is exhausted.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiSaferCreateLevel(DWORD dwScopeId, DWORD dwLevelId, DWORD OpenFlags,
                                     HANDLE *pLevelHandle, LPVOID lpReserved)
{
    int i;

    (void)lpReserved;                   /* reserved; must be ignored */

    if (pLevelHandle == NULL || !ExSaferValidLevel(dwScopeId, dwLevelId)) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    for (i = 0; i < EX_SAFER_MAX_LEVELS; i++) {
        /* Claim the first free slot atomically; the winner proceeds to fill it. */
        if (InterlockedCompareExchange(&g_exSaferLevels[i].inUse, 1, 0) == 0) {
            g_exSaferLevels[i].dwScopeId   = dwScopeId;
            g_exSaferLevels[i].dwLevelId   = dwLevelId;
            g_exSaferLevels[i].dwOpenFlags = OpenFlags;
            *pLevelHandle = (HANDLE)(ULONG_PTR)(EX_SAFER_HANDLE_TAG | (DWORD)(i + 1));
            return TRUE;
        }
    }

    SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
    return FALSE;
}

/*--------------------------------------------------------------------------
 * SaferCloseLevel / CloseCodeAuthzLevel
 *
 * Release a level handle obtained from SaferCreateLevel. A handle that is not a
 * live level (already closed, or never valid) fails with
 * ERROR_INVALID_PARAMETER, matching the native rejection of a stale handle.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiSaferCloseLevel(HANDLE hLevelHandle)
{
    EX_SAFER_LEVEL *level = ExSaferResolve(hLevelHandle);

    if (level == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    level->dwScopeId   = 0;
    level->dwLevelId   = 0;
    level->dwOpenFlags = 0;
    InterlockedExchange(&level->inUse, 0);   /* retire the slot last */
    return TRUE;
}

/*--------------------------------------------------------------------------
 * SaferGetLevelInformation / GetInformationCodeAuthzLevelW
 *
 * Return a scalar attribute of a level object. Two info classes are served, both
 * yielding a DWORD:
 *     SAFER_OBJECT_LEVEL_ID (1)  -> the SAFER_LEVELID_* the level was created for
 *     SAFER_OBJECT_SCOPE_ID (2)  -> the SAFER_SCOPEID_* the level was created for
 *
 * On entry *lpdwOutBufferSize is set to the number of bytes the attribute needs
 * (4). If lpQueryBuffer is NULL or dwInBufferSize is too small, the function
 * fails with ERROR_INSUFFICIENT_BUFFER after reporting that required size, so
 * callers can query the size first -- the native size-probe contract. Info
 * classes that depend on the registry policy engine (friendly name, description,
 * built-in definition, group identification) are reported as
 * ERROR_INVALID_PARAMETER rather than fabricated.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExAdvapiSaferGetLevelInformation(HANDLE hLevelHandle, DWORD dwInfoType,
                                             LPVOID lpQueryBuffer, DWORD dwInBufferSize,
                                             LPDWORD lpdwOutBufferSize)
{
    EX_SAFER_LEVEL *level = ExSaferResolve(hLevelHandle);
    DWORD value;

    if (level == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    switch (dwInfoType) {
        case SAFER_OBJECT_LEVEL_ID: value = level->dwLevelId; break;
        case SAFER_OBJECT_SCOPE_ID: value = level->dwScopeId; break;
        default:
            SetLastError(ERROR_INVALID_PARAMETER_);
            return FALSE;
    }

    if (lpdwOutBufferSize != NULL)
        *lpdwOutBufferSize = (DWORD)sizeof(DWORD);

    if (lpQueryBuffer == NULL || dwInBufferSize < (DWORD)sizeof(DWORD)) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }

    *(DWORD *)lpQueryBuffer = value;
    return TRUE;
}
