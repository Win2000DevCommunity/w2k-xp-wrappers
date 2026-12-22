/*===========================================================================
  exuser_windowstate.c -- IsWindowInDestroy, Windows XP's question "is this
                          window being destroyed right now?".

      BOOL IsWindowInDestroy(HWND hwnd);

  WHO NEEDS IT. Windows XP's Text Services Framework (msctf.dll
  5.1.2600.5512) imports it from user32: the thread manager asks it before it
  touches a window it is told about -- a focus change, a window it
  subclassed -- so that it leaves alone a window DestroyWindow is already
  taking apart. WPF (.NET Framework 3.0 and 4) loads msctf.dll on every WPF
  thread once a text service is registered (Office 2010 registers one), and
  Windows 2000's user32.dll does not export the function, so the DLL could
  not load there.

  WINDOWS XP'S CODE (user32.dll 5.1.2600.5512, read with its symbols):

      IsWindowInDestroy                                         7E42B126
          pwnd = ValidateHwnd(hwnd);        the client-side window
          if (pwnd == NULL) return FALSE;   (the last error set as for
                                             every invalid window handle)
          return pwnd->state2 & 0x80;       WFINDESTROY: the byte at offset
                                            0x18 of the window structure,
                                            ANDed with 0x80 -- the answer is
                                            0x80, not 1, while it is set

  win32k's xxxDestroyWindow sets the bit when the destruction starts (it is
  never cleared: the window goes away at the end of it). Windows 2000's
  win32k does the same, with the same bit at the same place: its
  xxxDestroyWindow sets byte 0x18 of the window, bit 0x80, at the very same
  point of the same code (win32k.sys 5.0.2195, compared with Windows XP's).

  WHAT EXWRAPPER DOES. The client-side window structure is reached the way
  Windows XP's own user32 reaches its first fields for 16-bit programs:
  Windows 2000's GetWindowLongW(hwnd, GWL_WOWWORDS (-1)) -- the original,
  which the augmented user32 keeps at an alias (exuser_native.h) -- answers
  the address of the window's
  state word (&pwnd->state, offset 0x14) through ValidateHwnd -- in Windows
  2000's user32 exactly as in Windows XP's (GetWindowData: pwnd + 0x14) --
  and state2 is the word after it. A handle that is no window gives 0 with
  ERROR_INVALID_WINDOW_HANDLE, ValidateHwnd's answer, as in Windows XP.
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"

typedef HANDLE HWND;
typedef LONG (WINAPI *EXU_PFN_GetWindowLongW)(HWND window, int index);

/* GetWindowLong's private index for the window's "WOW words": the address
   of the client-side window structure's state word (WND.state, 0x14). */
#define EXU_GWL_WOWWORDS                (-1)
/* WND.state2 follows WND.state; WFINDESTROY is its bit 0x80 (byte 0). */
#define EXU_STATE2_OFFSET_FROM_STATE    4
#define EXU_WFINDESTROY                 0x80

BOOL WINAPI ExUserIsWindowInDestroy(HWND window)
{
    /* Windows 2000's own GetWindowLongW: the augmented user32 repoints the
       name at ExUser (exuser_composited.c), whose answer for this private
       index is Windows 2000's anyway -- the original is called directly. */
    EXU_PFN_GetWindowLongW getWindowLong = (EXU_PFN_GetWindowLongW)ExUserNativeRoutine(ExNativeGetWindowLongW);
    const BYTE *windowState;
    if (getWindowLong == NULL)
        return FALSE;
    windowState = (const BYTE *)(ULONG_PTR)getWindowLong(window, EXU_GWL_WOWWORDS);
    if (windowState == NULL)
        return FALSE;                     /* not a window: ValidateHwnd's last error is set */
    return windowState[EXU_STATE2_OFFSET_FROM_STATE] & EXU_WFINDESTROY;
}
