/*===========================================================================
  exspoofgui_watch.h -- whether a program that was just started refuses the
                        Windows it sees (exspoofgui_watch.c).
===========================================================================*/
#ifndef EXSPOOFGUI_WATCH_H
#define EXSPOOFGUI_WATCH_H

#include "exspoofgui_tree.h"

/* Watch the program that ExSpoof has started: `launcher` is ExSpoof's process,
   `program` the program's, `told` the Windows it sees (an index of
   kExVerPresets). Returns when the program and all it has started have ended, or
   have been running for a while: the Windows to start it with instead, or -1. */
int ExgWatchForRefusal(const EXG_PROCESS *launcher, const EXG_PROCESS *program, int told);

#endif /* EXSPOOFGUI_WATCH_H */
