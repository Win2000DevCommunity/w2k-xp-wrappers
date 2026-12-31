/*===========================================================================
  exspoof_choice.h -- the Windows a program or package gets when the choice is
                      left to ExSpoof (exspoof_choice.c).
===========================================================================*/
#ifndef EXSPOOF_CHOICE_H
#define EXSPOOF_CHOICE_H

#include "exspoof_needs.h"
#include "exverpresets.h"

typedef struct _EXS_CHOICE {
    int               PresetIndex;       /* the Windows it is to see, an index of kExVerPresets */
    EXS_PROGRAM_NEEDS Needs;             /* what it needs, and why; of a package the kind alone  */
} EXS_CHOICE;

/* Choose for the program or package (.msi) at `path`: the oldest Windows that
   is enough for it, and none older than the preset `atLeast` -- except for a
   package that takes older ones alone. */
void ExsChooseWindows(const WCHAR *path, int atLeast, EXS_CHOICE *choice);

#endif /* EXSPOOF_CHOICE_H */
