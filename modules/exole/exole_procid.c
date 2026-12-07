/*============================================================================
 * exole_procid.c -- CoGetProcessIdentifier for Windows 2000
 *
 * Windows XP's ole32 added CoGetProcessIdentifier, which returns a GUID that is
 * stable for the lifetime of the calling process and distinct from the value
 * any other process would report -- a lightweight per-process identity used by
 * parts of COM to tell process instances apart. Windows 2000's ole32 has no
 * such export.
 *
 * Native ole32 computes the value once and hands out that cached copy on every
 * later call (confirmed by RE: the function merely copies four cached dwords
 * into the caller's GUID, or returns E_INVALIDARG for a NULL pointer). This
 * reconstruction matches that contract: the first caller mints a GUID with the
 * system's own generator (CoCreateGuid), stores it, and all callers -- this one
 * included -- receive that single cached value. Generation happens exactly once
 * even under concurrent first calls, guarded by an interlocked state flag.
 *============================================================================*/
#include "excore.h"

/* A GUID is 16 bytes; treat it as four dwords for copying. */
typedef struct { DWORD dw[4]; } EX_GUID16;

#define E_INVALIDARG_   ((LONG)0x80070057)
#define S_OK_           ((LONG)0x00000000)

/* Lazy-initialization state: 0 = not yet made, 1 = being made, 2 = ready. */
static volatile LONG g_processIdState = 0;
static EX_GUID16     g_processId;

__declspec(dllimport) LONG WINAPI CoCreateGuid(EX_GUID16 *pguid);
__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *Dest, LONG Exch, LONG Comp);
__declspec(dllimport) VOID WINAPI Sleep(DWORD dwMilliseconds);

/*--------------------------------------------------------------------------
 * CoGetProcessIdentifier
 *
 * Copy this process's stable identifier GUID into *pProcessId. Returns S_OK on
 * success, or E_INVALIDARG when pProcessId is NULL.
 *--------------------------------------------------------------------------*/
LONG WINAPI ExOleCoGetProcessIdentifier(EX_GUID16 *pProcessId)
{
    if (pProcessId == NULL)
        return E_INVALIDARG_;

    /* Mint the identifier on first use; later callers reuse the cached value. */
    if (g_processIdState != 2) {
        if (InterlockedCompareExchange(&g_processIdState, 1, 0) == 0) {
            CoCreateGuid(&g_processId);
            g_processIdState = 2;               /* publish the completed value */
        } else {
            while (g_processIdState != 2)        /* another thread is minting it */
                Sleep(0);
        }
    }

    pProcessId->dw[0] = g_processId.dw[0];
    pProcessId->dw[1] = g_processId.dw[1];
    pProcessId->dw[2] = g_processId.dw[2];
    pProcessId->dw[3] = g_processId.dw[3];
    return S_OK_;
}
