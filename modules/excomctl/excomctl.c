/*===========================================================================
  excomctl.c -- ExComctl.dll, the comctl32.dll extension module of ExWrapper.

  ExComctl adds no code: its exports (excomctl.def) are forwarders to Windows
  2000's own comctl32.dll -- the DPA and DSA dynamic arrays, Str_SetPtrW, the
  window subclassing functions and the MRU lists, by the ordinals comctl32
  has always exported them under.

  WHY THERE IS NOTHING TO IMPLEMENT
  ---------------------------------
  Windows 2000's comctl32.dll (5.81: 3502.6601 with Update Rollup 1, 4916.400
  with Internet Explorer 6 SP1) contains every one of these functions -- the
  same 179 exports, at the same ordinals, as Windows XP's system comctl32.dll
  (5.82.2900.5512). What Windows XP added is NAMES: it exports 25 of them by
  name (SetWindowSubclass is ordinal 410 on both systems), and programs
  written for XP look them up by name -- Office 2010's MSO.DLL calls
  GetProcAddress(comctl32, "SetWindowSubclass") for every window it subclasses.
  ExWrapper's augmented comctl32.dll exports those names itself, pointing at
  its own functions (tools/augment_sysrepl_office.py ORDINAL_NAMES), exactly as
  Windows XP's DLL is laid out; test/xpnamestest.c gives the same answers on
  both systems.

  An earlier ExComctl carried its own implementations of these functions,
  written on the belief that Windows 2000's comctl32 lacked them. It does not
  lack them, and a second implementation in a process is a hazard: a window
  subclassed through one SetWindowSubclass and passed on with the other's
  DefSubclassProc, a DPA created by one and sorted by the other, would break.
  So ExComctl now forwards every name to comctl32 itself; a program that loads
  ExComctl by name reaches Windows' own code, the same functions every other
  caller in the process uses. (GetWindowSubclass, ordinal 411, is forwarded
  too: Windows XP's system comctl32 leaves that one unnamed, so the augmented
  comctl32 does as well.)

  The module is kept, rather than dropped from the package, so an upgrade
  over an earlier ExWrapper and the uninstaller treat it as before.
===========================================================================*/
#include "excore.h"

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
