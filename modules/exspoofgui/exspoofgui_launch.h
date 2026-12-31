/*===========================================================================
  exspoofgui_launch.h -- start a program by ExSpoof.exe and hear what became of
                         it (exspoofgui_launch.c).
===========================================================================*/
#ifndef EXSPOOFGUI_LAUNCH_H
#define EXSPOOFGUI_LAUNCH_H

#include "excore.h"
#include "exspoof_report.h"

/* ExSpoof's process: it waits for the program and ends when that does. */
typedef struct _EXG_LAUNCHER {
    HANDLE    Process;                   /* to be closed with CloseHandle */
    DWORD     ProcessId;
    ULONGLONG Created;                   /* when, in Windows' units of 100 ns */
} EXG_LAUNCHER;

/* Start `target`, a command line, with ExSpoof's `options` ("/newer:xpsp3"), and
   wait until it is started. FALSE: ExSpoof itself could not be. *report is what
   ExSpoof says about the program. */
BOOL ExgStartTarget(const char *options, const WCHAR *target, EXS_REPORT *report, EXG_LAUNCHER *launcher);

/* Tell the user why the program at `path` could not be started, as Windows says
   it. readingOrder: flags for MessageBox, from right to left, or 0. */
void ExgShowStartError(HANDLE owner, const WCHAR *path, DWORD error, UINT readingOrder);

#endif /* EXSPOOFGUI_LAUNCH_H */
