/*===========================================================================
  exspoof_needs.h -- the oldest Windows a program can run on
                     (exspoof_needs.c).
===========================================================================*/
#ifndef EXSPOOF_NEEDS_H
#define EXSPOOF_NEEDS_H

#include "excore.h"

typedef enum _EXS_PROGRAM_KIND {
    ExsProgramUnreadable,                /* cannot be opened, or is no program                  */
    ExsProgramForDos,                    /* for DOS or 16-bit Windows, which know no such thing */
    ExsProgramForOtherProcessor,         /* a 64-bit program, or one for another processor      */
    ExsProgramForWindows                 /* a 32-bit program for Windows on x86                 */
} EXS_PROGRAM_KIND;

#define EXS_NAME_CAPACITY  128u          /* a library's or a function's name with its NUL */

typedef struct _EXS_PROGRAM_NEEDS {
    EXS_PROGRAM_KIND Kind;
    /* Of a program for Windows: */
    ULONG HeaderMajor, HeaderMinor;      /* the Windows its file header names                       */
    ULONG Major, Minor;                  /* the oldest Windows it can run on: the header's, or the
                                            one that brought what it imports                        */
    char  Library[EXS_NAME_CAPACITY];    /* the library that says so; empty: the header does        */
    char  Function[EXS_NAME_CAPACITY];   /* the function of it; empty: the library itself is new    */
} EXS_PROGRAM_NEEDS;

/* Look at a program's file and at the libraries beside it. Nothing of it is run. */
void ExsAnalyzeProgram(const WCHAR *path, EXS_PROGRAM_NEEDS *needs);

/*---------------------------------------------------------------------------
  exspoof_newerfunctions.c: what came with a Windows newer than XP SP3.
---------------------------------------------------------------------------*/
typedef struct _EXS_NEWER_NAMES {
    const char   *Library;               /* in small letters; empty: Names are libraries            */
    unsigned char Major, Minor;          /* the Windows that brought them                           */
    const char   *Names;                 /* one after another, a space after each; NULL ends a table */
} EXS_NEWER_NAMES;
extern const EXS_NEWER_NAMES kExsNewerLibraries[];
extern const EXS_NEWER_NAMES kExsNewerFunctions[];

#endif /* EXSPOOF_NEEDS_H */
