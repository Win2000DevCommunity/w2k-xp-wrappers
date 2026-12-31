/*===========================================================================
  exspoofgui_newer.h -- "Run as newer NT" (exspoofgui_newer.c).
===========================================================================*/
#ifndef EXSPOOFGUI_NEWER_H
#define EXSPOOFGUI_NEWER_H

#include "excore.h"

/* What it may have to say, in the user's language (include/exlang.h). */
typedef struct _EXG_NEWER_TEXTS {
    const WCHAR *Refused;                /* EX_STR_GUI_REFUSED      */
    const WCHAR *NoLauncher;             /* EX_STR_GUI_MSG_NOSPOOF  */
    UINT         ReadingOrder;           /* flags for MessageBox: from right to left, or 0 */
} EXG_NEWER_TEXTS;

/* Start a program or package with the Windows it needs, and with a newer one
   when it refuses that. `target` is its command line: the path, in quotation
   marks if there are spaces in it, then its arguments. Returns when the program
   has ended or runs well. */
void ExgRunAsNewer(const WCHAR *target, const EXG_NEWER_TEXTS *texts);

#endif /* EXSPOOFGUI_NEWER_H */
