/*===========================================================================
  exc_kernelimage.h -- ExCompat: the version of the kernel image, as the
                       Windows a presented process is shown reports it.

  A process ExCompat or ExSpoof presents with a newer Windows (Windows XP SP3
  for the installers ExWrapper's users run) reads that version from its PEB:
  GetVersion, GetVersionEx, RtlGetVersion and VerifyVersionInfo all answer
  from there. Microsoft's package installer (update.exe) identifies Windows a
  second way as well -- by the version resource of the kernel image,
  %SystemRoot%\system32\ntoskrnl.exe, which it maps and reads with
  FindResource / LoadResource -- and picks a Windows 2000 payload when that
  file is older than 5.1. exc_kernelimage.c makes the kernel image's
  version part of the same presentation, in the presented process only; the
  full story is in its header comment.

  Used by excompat.c (DllEntry) and nothing else.
===========================================================================*/
#ifndef EXC_KERNELIMAGE_H
#define EXC_KERNELIMAGE_H

#include "excore.h"

/* The Windows a process is presented as: the four numbers of its PEB. */
typedef struct _EXC_PRESENTED_WINDOWS {
    ULONG  major;            /* PEB.OSMajorVersion                              */
    ULONG  minor;            /* PEB.OSMinorVersion                              */
    USHORT build;            /* PEB.OSBuildNumber                               */
    USHORT servicePack;      /* high byte of PEB.OSCSDVersion (0 = none)        */
} EXC_PRESENTED_WINDOWS;

/*
 * The fourth number of the kernel image's file version that the presented
 * Windows shipped with its service pack (Windows XP SP3: 5512, so its kernel
 * image is 5.1.2600.5512), or 0 for a version this table does not know.
 * Pure computation (no Win32 calls), so the target test can share it.
 */
USHORT ExcKernelImageRevision(const EXC_PRESENTED_WINDOWS *presented);

/*
 * Arm the presentation in this process: from now on, kernel32's LoadResource
 * gives the kernel image's version resource, read from a view of the kernel
 * image itself, with the presented Windows' kernel image version in its
 * VS_FIXEDFILEINFO -- so version.dll's GetFileVersionInfo and update.exe's own
 * reading of the mapped file both see it. Call once, from DllEntry, and only
 * in a process whose PEB reports a newer Windows than the running system.
 * Returns TRUE when the presentation is armed; FALSE (and the process left
 * exactly as it was) when kernel32's LoadResource is not the verified
 * Windows 2000 build, or the kernel image cannot be read.
 */
BOOL ExcPresentKernelImageVersion(const EXC_PRESENTED_WINDOWS *presented);

#endif /* EXC_KERNELIMAGE_H */
