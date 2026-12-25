/*===========================================================================
  versionedclassdll.c -- VCLSDLL.DLL, the isolation-aware DLL of VCLSMIX.EXE
                         (test/versionedclasstest.c, check "module-context").

  The DLL carries the manifest naming Common Controls 6.0 as its RT_MANIFEST
  resource 2 (ISOLATIONAWARE_MANIFEST_RESOURCE_ID), as mso.dll and every other
  Office 2010 DLL carry theirs, and has no code but its entry point: what is
  tested is what the loader keeps for it -- Windows XP's loader builds a
  module's own activation context from that resource, and QueryActCtxW's
  IS_HMODULE / IS_ADDRESS forms return it (ExNtdll's exntdll_sxsmodule.c on
  Windows 2000).
===========================================================================*/
#include "excore.h"

/* The DLL's entry point: nothing to set up. */
BOOL WINAPI DllEntry(HANDLE module, DWORD reason, LPVOID reserved)
{
    (void)module; (void)reason; (void)reserved;
    return TRUE;
}

/* An address inside the DLL's code for VCLSMIX's IS_ADDRESS question
   (__cdecl: exported under its plain name). */
__declspec(dllexport) const void *__cdecl VClsDllCodeAddress(void)
{
    return (const void *)VClsDllCodeAddress;
}
