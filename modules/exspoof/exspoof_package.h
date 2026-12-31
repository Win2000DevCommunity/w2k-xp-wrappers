/*===========================================================================
  exspoof_package.h -- which Windows a Windows Installer package asks for
                       (exspoof_package.c).
===========================================================================*/
#ifndef EXSPOOF_PACKAGE_H
#define EXSPOOF_PACKAGE_H

#include "excore.h"

/* Whether a file's name says that it is a package (".msi"). */
BOOL ExsPathIsPackage(const WCHAR *path);

typedef enum _EXS_PACKAGE_ANSWER {
    ExsPackageUnreadable,                /* no package, or Windows Installer cannot open it */
    ExsPackageForOtherProcessor,         /* a 64-bit package                                 */
    ExsPackageTakesWindows2000,          /* or it asks for nothing a version could help with */
    ExsPackageAsksForNewer               /* *presetIndex says which Windows it takes         */
} EXS_PACKAGE_ANSWER;

/* Ask a package's launch conditions. *presetIndex, an index of the table in
   exverpresets.h, is set for the last two answers: the first Windows of the
   table that the package takes and that is not older than the preset `atLeast`;
   when it takes none of those, the first one it takes at all. */
EXS_PACKAGE_ANSWER ExsAnalyzePackage(const WCHAR *path, int atLeast, int *presetIndex);

#endif /* EXSPOOF_PACKAGE_H */
