/*===========================================================================
  exc_systemfiles.h -- ExCompat: the version of Windows' own files, as the
                       Windows a presented process is shown has them.

  A process ExCompat or ExSpoof presents with a newer Windows (Windows XP SP3
  for the installers ExWrapper's users run) reads that version from its PEB:
  GetVersion, GetVersionEx, RtlGetVersion and VerifyVersionInfo all answer
  from there. Some programs identify Windows a second way, by the version of
  one of its files: IExpress packages by kernel32.dll's (Windows Media Player
  10's setup refuses to run where it is not 5.1), Microsoft's package installer
  update.exe by ntoskrnl.exe's. exc_systemfiles.c makes the versions of these
  two files part of the same presentation, in the presented process only; the
  full story is in its header comment.

  Used by excompat.c (DllEntry) and nothing else.
===========================================================================*/
#ifndef EXC_SYSTEMFILES_H
#define EXC_SYSTEMFILES_H

#include "excore.h"

/* The Windows a process is presented as: the four numbers of its PEB. */
typedef struct _EXC_PRESENTED_WINDOWS {
    ULONG  major;            /* PEB.OSMajorVersion                              */
    ULONG  minor;            /* PEB.OSMinorVersion                              */
    USHORT build;            /* PEB.OSBuildNumber                               */
    USHORT servicePack;      /* high byte of PEB.OSCSDVersion (0 = none)        */
} EXC_PRESENTED_WINDOWS;

/*
 * The fourth number of the file version that the files of the presented Windows
 * have with its service pack (Windows XP SP3: 5512, so its kernel32.dll and its
 * kernel image are 5.1.2600.5512), or 0 for a version this table does not know.
 * Pure computation (no Win32 calls), so the target test can share it.
 */
USHORT ExcSystemFileRevision(const EXC_PRESENTED_WINDOWS *presented);

/*
 * Arm the presentation in this process: from now on, kernel32's LoadResource
 * gives the version resources of the system directory's ntoskrnl.exe and
 * kernel32.dll, read from a view of these very files, with the presented
 * Windows' version in their VS_FIXEDFILEINFO -- so version.dll's
 * GetFileVersionInfo and update.exe's own reading of the mapped file both see
 * it. Call once, from DllEntry, and only in a process whose PEB reports a newer
 * Windows than the running system. Returns TRUE when the presentation is armed;
 * FALSE (and the process left exactly as it was) when kernel32's LoadResource is
 * not the verified Windows 2000 build, or neither file can be read.
 */
BOOL ExcPresentSystemFileVersions(const EXC_PRESENTED_WINDOWS *presented);

#endif /* EXC_SYSTEMFILES_H */
