/*===========================================================================
  exuser_native.h -- Windows 2000's own user32 routines behind the exports
                     the augmented user32.dll repoints at ExUser.

  WHY. A few user32 exports are REDIRECTED to ExUser (tools/
  augment_sysrepl_office.py, USER32_REDIRECTS): the name in user32's export
  table becomes a forwarder to the ExUser function of the same name, so that
  every program -- and every other system DLL -- reaches Windows XP's
  behaviour. ExUser then cannot import those names to call Windows 2000's
  routine (they lead back here), so the augmented user32 keeps each original
  at an ORDINAL-ONLY alias: user32 ordinal
  EX_NATIVE_USER32_FIRST_ALIAS_ORDINAL + n holds the original of entry n of
  EX_NATIVE_USER32_ROUTINE.

  CONTRACT. The order of EX_NATIVE_USER32_ROUTINE is the order of
  USER32_REDIRECTS in tools/augment_sysrepl_office.py and of the names in
  exuser_native.c (kUser32RoutineNames, which a compile-time check holds to
  this enumeration's length). Never reorder; append only, in all three
  places.
===========================================================================*/
#ifndef EXUSER_NATIVE_H
#define EXUSER_NATIVE_H

#include "excore.h"

#define EX_NATIVE_USER32_FIRST_ALIAS_ORDINAL 1100

typedef enum _EX_NATIVE_USER32_ROUTINE {
    ExNativeSetLayeredWindowAttributes = 0,   /* exuser_layered.c    */
    ExNativeCreateWindowExW,                  /* exuser_composited.c */
    ExNativeCreateWindowExA,
    ExNativeGetWindowLongW,
    ExNativeGetWindowLongA,
    ExNativeSetWindowLongW,
    ExNativeSetWindowLongA,
    ExNativeGetWindowInfo,
    ExNativeSetParent,
    ExNativeRegisterClassW,                   /* exuser_dropshadow.c */
    ExNativeRegisterClassA,
    ExNativeRegisterClassExW,
    ExNativeRegisterClassExA,
    ExNativeUnregisterClassW,
    ExNativeUnregisterClassA,
    ExNativeGetClassInfoW,
    ExNativeGetClassInfoA,
    ExNativeGetClassInfoExW,
    ExNativeGetClassInfoExA,
    ExNativeGetClassLongW,
    ExNativeGetClassLongA,
    ExNativeSetClassLongW,
    ExNativeSetClassLongA,
    ExNativeSystemParametersInfoW,            /* exuser_sysparams.c  */
    ExNativeSystemParametersInfoA,
    ExNativeCreateIconIndirect,               /* exuser_alphaicon.c  */
    ExNativeGetClassNameW,                    /* exuser_versionedclass.c */
    ExNativeGetClassNameA,
    ExNativeRealGetWindowClassW,
    ExNativeRealGetWindowClassA,
    ExNativeRealGetWindowClass,
    ExNativeGetClassWord,
    ExNativeFindWindowW,
    ExNativeFindWindowA,
    ExNativeFindWindowExW,
    ExNativeFindWindowExA,
    ExNativeCreateDialogParamW,               /* exuser_dialogtemplate.c */
    ExNativeCreateDialogParamA,
    ExNativeCreateDialogIndirectParamW,
    ExNativeCreateDialogIndirectParamA,
    ExNativeCreateDialogIndirectParamAorW,
    ExNativeDialogBoxParamW,
    ExNativeDialogBoxParamA,
    ExNativeDialogBoxIndirectParamW,
    ExNativeDialogBoxIndirectParamA,
    ExNativeDialogBoxIndirectParamAorW,
    ExNativeGetQueueStatus,                   /* exuser_rawqueue.c   */
    ExNativePeekMessageW,
    ExNativePeekMessageA,
    ExNativeMsgWaitForMultipleObjects,
    ExNativeMsgWaitForMultipleObjectsEx,
    ExNativeSetWindowsHookExW,                /* exuser_keyhook.c    */
    ExNativeSetWindowsHookExA,
    ExNativeUnhookWindowsHookEx,
    ExNativeUnhookWindowsHook,
    ExNativePrivateExtractIconsW,             /* exuser_shellicons.c */
    ExNativePrivateExtractIconExW,
    ExNativePrivateExtractIconsA,
    ExNativePrivateExtractIconExA,
    ExNativeUser32RoutineCount
} EX_NATIVE_USER32_ROUTINE;

/* Windows 2000's own routine for `which`: the alias ordinal of an augmented
   user32; on a user32 that does not repoint the name (a plain Windows 2000,
   a host test) the name itself. NULL when neither leads to Windows 2000's
   routine -- a user32 whose name leads here but has no alias -- so that a
   caller answers ERROR_PROC_NOT_FOUND instead of calling itself forever. The
   address found is kept: it is the same in every thread. */
FARPROC ExUserNativeRoutine(EX_NATIVE_USER32_ROUTINE which);

#endif /* EXUSER_NATIVE_H */
