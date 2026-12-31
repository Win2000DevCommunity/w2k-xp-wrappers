/*===========================================================================
  exspoof_report.h -- what ExSpoof.exe tells the program that has started it.

  ExSpoof.exe is a console program and waits for the program it launches; its
  exit code is that program's. Who starts it from a window (ExSpoofGui) wants to
  know more, and earlier: whether the program could be started, why not, and
  which Windows it sees. So ExSpoof takes the option

      /report:HANDLE       a decimal number, the handle of a file mapping that
                           ExSpoof inherits, with an EXS_REPORT in it

  and fills the structure in. State is written last.
===========================================================================*/
#ifndef EXSPOOF_REPORT_H
#define EXSPOOF_REPORT_H

#include "excore.h"

typedef enum _EXS_REPORT_STATE {
    ExsReportPending = 0,                /* (what a new file mapping holds) */
    ExsReportStarted,                    /* the program runs, or has run    */
    ExsReportFailed                      /* it could not be started: Error  */
} EXS_REPORT_STATE;

typedef struct _EXS_REPORT {
    LONG volatile State;                 /* EXS_REPORT_STATE                                  */
    DWORD         Error;                 /* a Windows error code, for ExsReportFailed         */
    DWORD         ProcessId;             /* the program's process, for ExsReportStarted, and  */
    ULONGLONG     ProcessCreated;        /* when it was created: the number alone may be given
                                            to another process soon                            */
    int           PresetIndex;           /* the Windows the program sees, of kExVerPresets;
                                            -1: one that is not in the table, or the running one */
} EXS_REPORT;

#endif /* EXSPOOF_REPORT_H */
