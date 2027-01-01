/*===========================================================================
  exsetup_infmodels.h -- the models section of a driver's INF that is meant for
                         this Windows, chosen as Windows XP chooses it.

  THE DIFFERENCE
  --------------
  An INF names, for each manufacturer, the section with its devices:

      [Manufacturer]
      %Maker% = Models, NTx86.5.1, NTamd64

  Windows 2000 reads the first name, and [Models] with it. Windows XP goes on: what
  follows are the systems the INF has sections of their own for (TargetOSVersion),
  and for the best of them it reads [Models.NTx86.5.1]. Since Windows XP most INFs
  are written that way, and have no [Models] at all, or an empty one: every INF of
  Microsoft's User-Mode Driver Framework, of WinUSB and of the later driver kits.
  On Windows 2000 such an INF has no devices, and setup says that it holds no
  driver for the device.

  WINDOWS XP'S CHOICE (setupapi 5.1.2600.5512, GetDecoratedModelsSection, 779669AA)
  ---------------------------------------------------------------------------------
      NT[x86][.major[.minor[.product type[.suites]]]]
  Any other processor's name is not for this machine. A number is decimal, or
  hexadecimal behind "0x"; an empty one counts as 0, and 0 stands for any. The system
  has to be at least major.minor, to have exactly that product type and all of those
  suites. Of the entries that fit, the greatest version wins, then the most exact
  one (the processor named, then the product type, then the suites), then the last.

  WHAT IS DONE HERE
  -----------------
  The name of the chosen section is put in the place of the first one, in the
  image of the file that setupapi reads -- never in the file, whose signature stays
  good:
      %Maker% = Models.NTx86.5.1
  An INF's text keeps its length; the compiled form setupapi keeps beside an INF of
  the INF folder (.PNF) has the names by number, so there a number changes.

  A driver for Windows 2000 comes first: an INF whose [Models] has devices is left
  as it is. Otherwise the systems given are tried in their order -- the running
  Windows 2000, then Windows XP --, and a section without devices counts as
  missing.

  Pure computation, also built into test/host/infmodels_hosttest.py.
===========================================================================*/
#ifndef EXSETUP_INFMODELS_H
#define EXSETUP_INFMODELS_H

#include "excore.h"

/* A system whose drivers are looked for. */
typedef struct _EXS_DRIVER_SYSTEM {
    DWORD MajorVersion;
    DWORD MinorVersion;
    DWORD ProductType;          /* VER_NT_WORKSTATION 1, VER_NT_DOMAIN_CONTROLLER 2, VER_NT_SERVER 3 */
    DWORD SuiteMask;            /* VER_SUITE_... */
} EXS_DRIVER_SYSTEM;

/* The systems, in the order they are tried. */
typedef struct _EXS_DRIVER_SYSTEMS {
    const EXS_DRIVER_SYSTEM *Systems;
    ULONG                    Count;
} EXS_DRIVER_SYSTEMS;

/* How the characters of an INF's text are stored. */
typedef struct _EXS_TEXT_ENCODING {
    BOOL        IsUnicode;      /* UTF-16, else the system's ANSI code page         */
    const BYTE *LeadBytes;      /* 256 flags: that code page's first bytes of two-byte
                                   characters; NULL where it has none               */
} EXS_TEXT_ENCODING;

/*
 * The text of an INF: `text` is its first character (behind a byte order mark) and
 * `byteCount` its size. Answers whether a manufacturer's models section has to be
 * another one than the first; with `apply` the names are put in place as well.
 */
BOOL ExsChooseModelsInText(BYTE *text, DWORD byteCount, const EXS_TEXT_ENCODING *encoding,
                           const EXS_DRIVER_SYSTEMS *systems, BOOL apply);

/* The same for a compiled INF (.PNF) as Windows 2000's setupapi writes it. */
BOOL ExsChooseModelsInCompiledInf(BYTE *file, DWORD byteCount, const EXS_DRIVER_SYSTEMS *systems, BOOL apply);

/* Whether a file starts as a compiled INF does. */
BOOL ExsIsCompiledInf(const BYTE *file, DWORD byteCount);

#endif /* EXSETUP_INFMODELS_H */
