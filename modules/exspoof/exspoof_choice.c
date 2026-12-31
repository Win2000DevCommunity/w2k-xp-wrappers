/*===========================================================================
  exspoof_choice.c -- the Windows a program or package gets when the choice is
                      left to ExSpoof: "Run as newer NT", ExSpoof /newer.

  The oldest Windows that is enough is the best one: a program that hears of a
  newer Windows than it needs uses what only that Windows has, and little of
  that is here. What is enough, the file says:
      a program    by its header, its imports and its own libraries
                   (exspoof_needs.c)
      a package    by its launch conditions (exspoof_package.c)
  Who asks for a newer Windows than the one that runs gets Windows XP SP3 at
  least, which ExWrapper stands in for: that a file asks for nothing newer than
  Windows 2000 is often just what its setup program was linked with.
===========================================================================*/
#include "exspoof_choice.h"
#include "exspoof_package.h"

void ExsChooseWindows(const WCHAR *path, int atLeast, EXS_CHOICE *choice)
{
    choice->PresetIndex = atLeast;
    if (ExsPathIsPackage(path)) {
        EXS_PACKAGE_ANSWER answer = ExsAnalyzePackage(path, atLeast, &choice->PresetIndex);
        choice->Needs.Kind = answer == ExsPackageUnreadable        ? ExsProgramUnreadable :
                             answer == ExsPackageForOtherProcessor ? ExsProgramForOtherProcessor : ExsProgramForWindows;
        choice->Needs.HeaderMajor = choice->Needs.HeaderMinor = 0;
        choice->Needs.Major = kExVerPresets[choice->PresetIndex].major;
        choice->Needs.Minor = kExVerPresets[choice->PresetIndex].minor;
        choice->Needs.Library[0] = choice->Needs.Function[0] = 0;
        return;
    }
    ExsAnalyzeProgram(path, &choice->Needs);
    if (choice->Needs.Kind == ExsProgramForWindows) {
        int needed = ExVerRecommendIndex(choice->Needs.Major, choice->Needs.Minor);
        if (ExVerIsOlder(atLeast, needed)) choice->PresetIndex = needed;
    }
}
