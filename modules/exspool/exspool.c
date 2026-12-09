/*===========================================================================
  exspool.c -- ExSpool.dll, the winspool.drv extension module of ExWrapper:
  the module entry point.

  What ExSpool provides, and why, is described in exspool_private.h: Windows
  XP's IsValidDevmodeW / IsValidDevmodeA (exspool_devmode.c), which Office
  2010 looks up in winspool.drv and Windows 2000's winspool.drv does not have.
  The augmented system winspool.drv forwards both names here.

  The functions keep no state, so the entry point has nothing to set up.
===========================================================================*/
#include "exspool_private.h"

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
