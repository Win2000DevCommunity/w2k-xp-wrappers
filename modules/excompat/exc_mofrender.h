/*===========================================================================
  exc_mofrender.h -- the Windows 2000 rendering of a WMI MOF file: find every
                     "HostingModel = <string>;" assignment inside an
                     "instance of __Win32Provider" block and produce the same
                     text without them.

  Windows XP added HostingModel to the __Win32Provider system class (decoupled
  provider hosting); Windows 2000's WMI schema has no such property and cannot
  be extended, so mofcomp fails to store a registration that sets it. Windows
  2000 hosts every provider in-process, which is exactly what the registration
  means once the host selector is gone. ExCompat applies this rendering inside
  mofcomp.exe only (see the rendering section of excompat.c).

  This unit is pure computation -- no Win32 calls, no allocation -- so the same
  source is built into ExCompat.dll and into the host unit test
  (test/host/mofrender_hosttest.py).
===========================================================================*/
#ifndef EXC_MOFRENDER_H
#define EXC_MOFRENDER_H

#include "excore.h"

/* At most this many assignments are removed from one file; a file with more is
   left exactly as it is (the scanner never produces a partial rendering). */
#define EXC_MOF_MAX_REMOVALS  64
/* Brace nesting the scanner tracks; a deeper file is left as it is. */
#define EXC_MOF_MAX_NESTING   64

/* The text being scanned: either UTF-16LE (2-byte code units, with or without
   the byte-order mark Office's MOFs start with) or 8-bit text (ANSI / UTF-8;
   every MOF keyword and the property name are ASCII). */
typedef struct _EXC_MOF_TEXT {
    const BYTE *bytes;          /* the file content                            */
    ULONG       units;          /* its length in code units                    */
    BOOL        wide;           /* TRUE: UTF-16LE; FALSE: 8-bit                */
} EXC_MOF_TEXT;

/* One assignment to remove: code units [first, end), the end just past ';'. */
typedef struct _EXC_MOF_SPAN {
    ULONG first;
    ULONG end;
} EXC_MOF_SPAN;

/* Describe 'size' bytes of MOF content (detects UTF-16LE by its byte-order mark). */
void  ExcMofDescribe(EXC_MOF_TEXT *text, const BYTE *bytes, ULONG size);

/* Store the HostingModel assignments of __Win32Provider instances in 'spans'
   (room for EXC_MOF_MAX_REMOVALS) and return how many; 0 = leave the file. */
ULONG ExcMofFindHostingModelAssignments(const EXC_MOF_TEXT *text, EXC_MOF_SPAN *spans);

/* Write the text without the spans to 'output' (at least as large as the input),
   keeping every line break inside a removed span so line numbers do not move.
   Returns the rendering's size in bytes. */
ULONG ExcMofRender(const EXC_MOF_TEXT *text, const EXC_MOF_SPAN *spans, ULONG spanCount, BYTE *output);

#endif /* EXC_MOFRENDER_H */
