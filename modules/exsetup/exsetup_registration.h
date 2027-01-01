/*===========================================================================
  exsetup_registration.h -- Windows XP's registration of the modules an INF
                            names (exsetup_registration.c), for the install
                            section that asks to be told about it
                            (exsetup_infsection.c).
===========================================================================*/
#ifndef EXSETUP_REGISTRATION_H
#define EXSETUP_REGISTRATION_H

#include "excore.h"

/* The notices (setupapi.h, SPFILENOTIFY_...); the first two are Windows XP's. */
#define EXS_NOTICE_START_REGISTRATION   0x19u
#define EXS_NOTICE_END_REGISTRATION     0x20u
#define EXS_NOTICE_END_DELETE           0x06u

/* A callback's answers. */
#define EXS_FILEOP_ABORT                0u
#define EXS_FILEOP_DOIT                 1u
#define EXS_FILEOP_SKIP                 2u

/* The callback of an installation that asked for the notices (SPINST_REGISTERCALLBACKAWARE). */
typedef struct _EXS_REGISTRATION_CALLBACK {
    UINT (WINAPI *Routine)(PVOID context, UINT notification, ULONG_PTR first, ULONG_PTR second);
    PVOID Context;
    BOOL  IsAnsi;
} EXS_REGISTRATION_CALLBACK;

/* Tell `callback` of the modules this thread's setupapi registers from now on; NULL: nobody.
   The return value is who was told before, to be put back. */
const EXS_REGISTRATION_CALLBACK *ExSetupTellOfRegistrations(const EXS_REGISTRATION_CALLBACK *callback);

/* Have setupapi register modules by Windows XP's rules in this process. */
VOID ExSetupRegisterModulesAsWindowsXp(void);

#endif /* EXSETUP_REGISTRATION_H */
