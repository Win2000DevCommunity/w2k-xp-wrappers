/*===========================================================================
  exspoofgui_package.h -- which Windows a Windows Installer package asks for
                          (exspoofgui_package.c).
===========================================================================*/
#ifndef EXSPOOFGUI_PACKAGE_H
#define EXSPOOFGUI_PACKAGE_H

#include "excore.h"

/* Whether a file's name says that it is a package (".msi"). */
BOOL ExgPathIsPackage(const WCHAR *path);

typedef enum _EXG_PACKAGE_ANSWER {
    ExgPackageUnreadable,                /* no package, or Windows Installer cannot open it */
    ExgPackageForOtherProcessor,         /* a 64-bit package                                 */
    ExgPackageTakesWindows2000,          /* or it asks for nothing a version could help with */
    ExgPackageAsksForNewer               /* *presetIndex says which Windows it takes         */
} EXG_PACKAGE_ANSWER;

/* Ask a package's launch conditions. *presetIndex is an index of the table in
   exverpresets.h, set for ExgPackageAsksForNewer alone. */
EXG_PACKAGE_ANSWER ExgAnalyzePackage(const WCHAR *path, int *presetIndex);

#endif /* EXSPOOFGUI_PACKAGE_H */
