/*===========================================================================
  exc_registryversion.h -- ExCompat: the kernel's record of its service pack
                           in the registry, as the Windows a presented process
                           is shown keeps it.

  A process ExCompat or ExSpoof presents with a newer Windows (Windows XP SP3
  for the installers ExWrapper's users run) reads that version from its PEB
  (GetVersion, GetVersionEx, RtlGetVersion, VerifyVersionInfo) and the kernel
  image's version as the presented Windows' kernel image (exc_kernelimage.c).
  Microsoft's package installer, update.exe 6.3, asks a third way: it reads
  the service pack from the registry value the kernel itself starts from,

      HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Windows
          CSDVersion   REG_DWORD   (major << 8) | minor

  and refuses a package whose update.inf allows only older service packs.
  exc_registryversion.c makes that value part of the same presentation, in
  the presented process only; the full story is in its header comment.

  Used by excompat.c (DllEntry) and nothing else.
===========================================================================*/
#ifndef EXC_REGISTRYVERSION_H
#define EXC_REGISTRYVERSION_H

#include "excore.h"

/*
 * Arm the presentation in this process: from now on ntdll's NtQueryValueKey
 * and NtEnumerateValueKey give the value CSDVersion of the current control
 * set's Control\Windows key as presentedCsdVersion -- the presented PEB's
 * OSCSDVersion, (service pack major << 8) | minor -- and everything else as
 * it is. Call once, from DllEntry, and only in a process whose PEB reports a
 * newer Windows than the running system. Returns TRUE when armed; FALSE (and
 * the process left exactly as it was) when ntdll's two routines are not
 * system-service stubs this file knows, or the key cannot be opened.
 */
BOOL ExcPresentServicePackRecord(USHORT presentedCsdVersion);

#endif /* EXC_REGISTRYVERSION_H */
