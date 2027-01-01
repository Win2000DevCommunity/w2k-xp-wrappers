/*===========================================================================
  exprogramversion.h -- the Windows version this program sees, when it was
                        given another one than the Windows that runs it.

  ExCompat (for a program with an entry of its own) and ExSpoof ("Run as newer
  NT") write the version they give a program into its process environment
  block, where GetVersion and the functions like it read it. The kernel keeps
  the version of the Windows that runs in the page it shares with every
  process (KUSER_SHARED_DATA), which no program can change. A part of Windows
  lies in the system directory and is told the running version by these
  functions (modules/exversion/exversion_answer.c); one that has to know what
  the program around it sees asks here.

  Freestanding; no function of Windows is called.
===========================================================================*/
#ifndef EXWRAPPER_EXPROGRAMVERSION_H
#define EXWRAPPER_EXPROGRAMVERSION_H

#include "excore.h"

/* KUSER_SHARED_DATA, at the same address in every process of Windows 2000 and
   Windows XP. */
#define EX_SHARED_NT_MAJOR_VERSION    (*(const volatile ULONG *)0x7FFE026Cu)
#define EX_SHARED_NT_MINOR_VERSION    (*(const volatile ULONG *)0x7FFE0270u)

/* The process environment block, the same in both. */
#define EX_PEB_OS_MAJOR_VERSION       0x0A4u
#define EX_PEB_OS_MINOR_VERSION       0x0A8u
#define EX_PEB_OS_PLATFORM_ID         0x0B0u

typedef struct _EX_PROGRAM_VERSION {
    ULONG Major;
    ULONG Minor;
    ULONG PlatformId;                 /* VER_PLATFORM_WIN32_NT: 2 */
} EX_PROGRAM_VERSION;

/* The version this program sees; TRUE when that is not the one that runs. */
static __inline BOOL ExProgramSeesAnotherWindows(EX_PROGRAM_VERSION *seen)
{
    const BYTE *processEnvironmentBlock;

    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(processEnvironmentBlock));     /* TEB.ProcessEnvironmentBlock */
    seen->Major      = *(const volatile ULONG *)(processEnvironmentBlock + EX_PEB_OS_MAJOR_VERSION);
    seen->Minor      = *(const volatile ULONG *)(processEnvironmentBlock + EX_PEB_OS_MINOR_VERSION);
    seen->PlatformId = *(const volatile ULONG *)(processEnvironmentBlock + EX_PEB_OS_PLATFORM_ID);
    return seen->Major != EX_SHARED_NT_MAJOR_VERSION || seen->Minor != EX_SHARED_NT_MINOR_VERSION;
}

#endif /* EXWRAPPER_EXPROGRAMVERSION_H */
