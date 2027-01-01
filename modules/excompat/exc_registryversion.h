/*===========================================================================
  exc_registryversion.h -- ExCompat: what the registry says of the Windows
                           version, as the Windows a presented process is
                           shown has it.

  A process ExCompat or ExSpoof presents with a newer Windows (Windows XP SP3
  for the installers ExWrapper's users run) reads that version from its PEB
  (GetVersion, GetVersionEx, RtlGetVersion, VerifyVersionInfo) and the versions
  of kernel32.dll and the kernel image as the presented Windows' files have
  them (exc_systemfiles.c). Installers ask the registry, too:

      HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Windows
          CSDVersion   REG_DWORD   (major << 8) | minor

  (Microsoft's package installer, update.exe 6.3, which refuses a package whose
  update.inf allows only older service packs), and

      HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
          CurrentVersion, CurrentBuildNumber, CSDVersion, ProductName

  (Windows Media Player 10's setup, which leaves out what is for Windows XP
  where the build is 2195). exc_registryversion.c makes these values part of the
  same presentation, in the presented process only; the full story is in its
  header comment.

  Used by excompat.c (DllEntry) and nothing else.
===========================================================================*/
#ifndef EXC_REGISTRYVERSION_H
#define EXC_REGISTRYVERSION_H

#include "excore.h"
#include "exc_systemfiles.h"            /* EXC_PRESENTED_WINDOWS */

/*
 * Arm the presentation in this process: from now on ntdll's NtQueryValueKey
 * and NtEnumerateValueKey give the values above as the presented Windows has
 * them -- the first one as serviceRecord, the presented PEB's OSCSDVersion,
 * (service pack major << 8) | minor -- and everything else as it is. Call once,
 * from DllEntry, and only in a process whose PEB reports a newer Windows than
 * the running system. Returns TRUE when armed; FALSE (and the process left
 * exactly as it was) when ntdll's two routines are not system-service stubs this
 * file knows, or neither key can be opened.
 */
BOOL ExcPresentRegistryVersion(const EXC_PRESENTED_WINDOWS *presented, USHORT serviceRecord);

#endif /* EXC_REGISTRYVERSION_H */
