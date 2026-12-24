/*===========================================================================
  exshell_native.h -- Windows 2000's own shell32 routines behind the exports
                      the augmented shell32.dll repoints at ExShell.

  WHY. A few shell32 exports are REDIRECTED to ExShell (tools/
  augment_sysrepl_office.py, SHELL32_REDIRECTS): the name in shell32's export
  table becomes a forwarder to the ExShell function of the same name, so that
  every program reaches Windows XP's behaviour. ExShell then cannot ask
  shell32 for those names to call Windows 2000's routine (they lead back
  here), so the augmented shell32 keeps each original at an ORDINAL-ONLY
  alias: shell32 ordinal EX_NATIVE_SHELL32_FIRST_ALIAS_ORDINAL + n holds the
  original of entry n of EX_NATIVE_SHELL32_ROUTINE.

  CONTRACT. The order of EX_NATIVE_SHELL32_ROUTINE is the order of
  SHELL32_REDIRECTS in tools/augment_sysrepl_office.py and of the names in
  exshell_native.c (kShell32RoutineNames, which a compile-time check holds to
  this enumeration's length). Never reorder; append only, in all three
  places.
===========================================================================*/
#ifndef EXSHELL_NATIVE_H
#define EXSHELL_NATIVE_H

#include "excore.h"

#define EX_NATIVE_SHELL32_FIRST_ALIAS_ORDINAL 1100

typedef enum _EX_NATIVE_SHELL32_ROUTINE {
    ExNativeSHGetDesktopFolder = 0,           /* exshell_attributes.c */
    ExNativeSHBindToParent,
    ExNativeShell32RoutineCount
} EX_NATIVE_SHELL32_ROUTINE;

/* Windows 2000's own routine for `which`: shell32's alias when shell32 is
   augmented, else the export of that name (a shell32 that does not redirect
   it). NULL when shell32 is not mapped or has neither. */
FARPROC ExShellNativeRoutine(EX_NATIVE_SHELL32_ROUTINE which);

/* This module (exshell.c sets it at process attach). */
extern HINSTANCE g_exShellInstance;

#endif /* EXSHELL_NATIVE_H */
