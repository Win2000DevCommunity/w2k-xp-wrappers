/*===========================================================================
  exuser_textservices.c -- ImmDisableTextFrameService, Windows XP's switch
                           that keeps the Text Services Framework off for a
                           thread or for a whole process.

      BOOL ImmDisableTextFrameService(DWORD idThread);

  WHO NEEDS IT. Google Chrome (chrome.dll, which delay-loads it from
  imm32.dll) calls ImmDisableTextFrameService((DWORD)-1) while its browser
  process starts, on every Windows before Vista: with "Cicero Unaware
  Application Support" on, Windows XP would load Office 2003's handwriting
  modules into the browser, and they crash it (crbug.com/160914). Windows
  2000's imm32.dll has no such export, so the delay-load fails and the browser
  process ends before its first window. The augmented imm32.dll forwards the
  name here.

  WINDOWS XP'S CODE (imm32.dll 5.1.2600.5512, reverse engineered with its
  symbols). Windows XP integrates the Text Services Framework ("Cicero") into
  every program: when a thread's input method is activated, imm32's
  CtfImmTIMActivate may load msctf.dll and create a TSF thread manager for
  the thread -- Cicero Unaware Application Support (CUAS), which the
  "Extend support of advanced text services to all programs" option turns
  on. ImmDisableTextFrameService keeps that from happening:
    * idThread == (DWORD)-1 (the whole process): the process flag
      g_disable_CUAS_flag is set, and CtfImmTIMActivate stops at it for
      every thread from then on;
    * idThread == 0 (the calling thread), or the process flag set: the
      calling thread's "text frame service disabled" bit (bit 0x400 of its
      CLIENTINFO flags) is set; any other thread id changes nothing;
    * when the calling thread already runs the thread manager CUAS created
      for it (CUAS on in the system, Cicero started in the thread), that
      thread manager is destroyed and the thread's COM initialisation undone;
    * the result is TRUE, or FALSE when destroying the thread manager failed.
  The flags have one reader: imm32's own CUAS activation.

  ON WINDOWS 2000. imm32.dll 5.0 has no CUAS: the system never creates a
  text-services thread manager for a program (Windows 2000 knows the Text
  Services Framework only as a library -- msctf.dll, which Office XP brings --
  that a program uses of its own accord, and ImmDisableTextFrameService never
  touches such a program-created manager on Windows XP either). So:
    * there is never a CUAS thread manager to destroy -- Windows XP's
      destroying branch runs only for a thread CUAS started Cicero in;
    * the state the flags request -- no text services started for the
      program by the system -- is the only state Windows 2000 has, for every
      thread, before and after the call, and nothing on Windows 2000 reads
      such a flag (Windows 2000's CLIENTINFO, owned by user32 and win32k,
      gives bit 0x400 another meaning, so it is not touched);
    * the result is Windows XP's for a thread without a CUAS thread manager:
      TRUE, for any idThread, with the last error untouched.
  This is the complete behaviour of the function on this system, as for
  DisableProcessWindowsGhosting (exuser.c): the guarantee the caller asks
  for already holds.
===========================================================================*/
#include "excore.h"

BOOL WINAPI ExUserImmDisableTextFrameService(DWORD idThread)
{
    (void)idThread;     /* the whole process, the calling thread, or another: all already without CUAS */
    return TRUE;
}
