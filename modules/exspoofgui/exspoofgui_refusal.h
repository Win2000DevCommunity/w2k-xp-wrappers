/*===========================================================================
  exspoofgui_refusal.h -- whether a program's message says that it wants a
                          newer Windows, and which (exspoofgui_refusal.c).
===========================================================================*/
#ifndef EXSPOOFGUI_REFUSAL_H
#define EXSPOOFGUI_REFUSAL_H

#include "excore.h"

/* Read a message of a program that sees the Windows `told`, an index of
   kExVerPresets. Returns the index of the Windows to give it instead, or -1:
   the message says nothing that a newer version could change. */
int ExgWindowsToTryNext(const WCHAR *message, int told);

#endif /* EXSPOOFGUI_REFUSAL_H */
