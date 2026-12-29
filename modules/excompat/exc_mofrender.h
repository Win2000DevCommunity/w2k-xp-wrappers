/*===========================================================================
  exc_mofrender.h -- the Windows 2000 rendering of a WMI class file (MOF): the
                     registrations of providers without what Windows 2000's WMI
                     does not know.

  Windows XP added properties to the system classes with which a provider is
  registered: HostingModel, SecurityDescriptor and others to __Win32Provider, some
  to the registrations of what it provides. Windows 2000's service does not let its
  system classes be changed, so its compiler refuses an instance that sets one of
  them, and with it the whole file. The rendering is the same text
      * without those assignments, when the provider is one that WMI starts itself:
        they say in which process, and Windows 2000 has only one way;
      * with an instance of a class derived from __Win32Provider that has the
        properties, when the provider runs in a program of its own (HostingModel
        "Decoupled:..."): ExWrapper's provider host needs them (modules/exwmiprv/
        exwmiprv_clients.c). The .NET Framework's class files have such a class
        themselves. The instance also gets the class of the provider host: those
        written for Windows XP have none, or another one that Windows XP's WMI does
        not look at.
  Every line keeps its number. ExCompat applies this inside mofcomp.exe only (see the
  rendering section of excompat.c).

  This unit is pure computation -- no Win32 calls, no allocation -- so the same
  source is built into ExCompat.dll and into the host unit test
  (test/host/mofrender_hosttest.py).
===========================================================================*/
#ifndef EXC_MOFRENDER_H
#define EXC_MOFRENDER_H

#include "excore.h"

/* At most this many changes in one file; a file with more is left exactly as it is
   (the scanner never produces a partial rendering). */
#define EXC_MOF_MAX_EDITS     128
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

/* One change: the code units [first, end) go, but for their line breaks, and
   `insert` comes in their place (NULL: nothing). */
typedef struct _EXC_MOF_EDIT {
    ULONG       first;
    ULONG       end;
    const char *insert;
} EXC_MOF_EDIT;

/* Describe 'size' bytes of MOF content (detects UTF-16LE by its byte-order mark). */
void  ExcMofDescribe(EXC_MOF_TEXT *text, const BYTE *bytes, ULONG size);

/* Store the changes the text needs in 'edits' (room for EXC_MOF_MAX_EDITS), in the
   order of the text, and return how many; 0 = leave the file. */
ULONG ExcMofFindEdits(const EXC_MOF_TEXT *text, EXC_MOF_EDIT *edits);

/* The size of the changed text in bytes at most, and the text itself written to
   'output'; returns its size in bytes. */
ULONG ExcMofRenderingBytes(const EXC_MOF_TEXT *text, const EXC_MOF_EDIT *edits, ULONG editCount);
ULONG ExcMofRender(const EXC_MOF_TEXT *text, const EXC_MOF_EDIT *edits, ULONG editCount, BYTE *output);

#endif /* EXC_MOFRENDER_H */
