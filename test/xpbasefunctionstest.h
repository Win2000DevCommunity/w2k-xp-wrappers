/*===========================================================================
  xpbasefunctionstest.h -- what XPBASEFN.EXE and its CALLOUT.DLL share.
===========================================================================*/
#ifndef XPBASEFUNCTIONSTEST_H
#define XPBASEFUNCTIONSTEST_H

#define CALLOUT_PROCESS_DETACH  0               /* DLL_PROCESS_DETACH ...  */
#define CALLOUT_PROCESS_ATTACH  1
#define CALLOUT_THREAD_ATTACH   2
#define CALLOUT_THREAD_DETACH   3
#define CALLOUT_REASONS         4

#define CALLOUT_INSIDE_EVENT    L"ExWCalloutInside"
#define CALLOUT_GO_ON_EVENT     L"ExWCalloutGoOn"
#define EVENT_ALL               0x001F0003UL

typedef struct CALLOUT_ANSWERS {                /* by the reason of the call */
    ULONG Calls[CALLOUT_REASONS];
    ULONG WithinCallout[CALLOUT_REASONS];
    ULONG ShuttingDown[CALLOUT_REASONS];
    ULONG AfterNestedLoad, AfterNestedFree;
} CALLOUT_ANSWERS;

typedef CALLOUT_ANSWERS *(WINAPI *CALLOUT_ANSWERS_ROUTINE)(CALLOUT_ANSWERS *otherPlace);

#endif /* XPBASEFUNCTIONSTEST_H */
