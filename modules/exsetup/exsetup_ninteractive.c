/*============================================================================
 * exsetup_ninteractive.c -- Setup{Get,Set}NonInteractiveMode for Windows 2000
 *
 * Windows XP's setupapi added a process-wide "non-interactive mode" switch:
 * while it is on, setup operations that would otherwise put up UI (progress
 * dialogs, error prompts) proceed silently instead. Windows 2000's setupapi has
 * no such switch.
 *
 * Native setupapi stores the state as one bit of a process-global flags word --
 * RE shows SetupGetNonInteractiveMode returns bit 2 (mask 0x4) of that word and
 * SetupSetNonInteractiveMode sets or clears the same bit. This module keeps an
 * equivalent process-global flags word and manipulates the identical bit, so the
 * observable get/set behaviour matches natively and is locale-independent.
 *============================================================================*/
#include "excore.h"

/* Bit 2 (0x4) of the setup flags word is the non-interactive switch. */
#define EX_SETUP_NONINTERACTIVE_BIT   0x00000004

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *Dest, LONG Exch, LONG Comp);

static volatile LONG g_exSetupFlags = 0;

/*--------------------------------------------------------------------------
 * SetupGetNonInteractiveMode -- TRUE if non-interactive mode is currently on.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExSetupSetupGetNonInteractiveMode(void)
{
    return (BOOL)((g_exSetupFlags >> 2) & 1);
}

/*--------------------------------------------------------------------------
 * SetupSetNonInteractiveMode -- turn non-interactive mode on or off; returns
 * the previous state. The flag bit is updated with an interlocked compare-and-
 * exchange so concurrent setup threads cannot lose an update.
 *--------------------------------------------------------------------------*/
BOOL WINAPI ExSetupSetupSetNonInteractiveMode(BOOL NonInteractiveFlag)
{
    LONG oldFlags, newFlags;

    do {
        oldFlags = g_exSetupFlags;
        if (NonInteractiveFlag)
            newFlags = oldFlags | EX_SETUP_NONINTERACTIVE_BIT;
        else
            newFlags = oldFlags & ~EX_SETUP_NONINTERACTIVE_BIT;
    } while (InterlockedCompareExchange(&g_exSetupFlags, newFlags, oldFlags) != oldFlags);

    return (BOOL)((oldFlags >> 2) & 1);
}
