/*===========================================================================
  exwfpverdict.h -- does Windows File Protection accept this file?

  When a protected system file changes, Windows File Protection (sfc.dll in
  winlogon) looks whether the new one is a file it knows. If so, it takes it
  into its cache; if not, it puts the one from the cache back, or asks for the
  Windows CD. ExWrapper replaces protected files (the augmented system DLLs,
  Windows Installer 4.5, MSXML 3.0, ...), so Windows File Protection has to
  know them: by the catalog this installation makes (exlocaltrust.h).

  This asks Windows the question Windows File Protection itself asks, call by
  call (sfc.dll 5.0.2195.6673, SfcValidateFileSignature). The installer asks it
  about every file before it puts one in place, and test/filetrusttest.c about
  every protected file of a machine.
===========================================================================*/
#ifndef EXWFPVERDICT_H
#define EXWFPVERDICT_H

#include "excore.h"

/* Windows File Protection's verdict on the bytes of the file at `path`, as the
   protected file `protectedName` (a file name without its folder): 0 when it
   accepts them, otherwise why not -- the trust library's error for the catalog
   that lists the file, or for a file no catalog lists; a file that cannot be
   read gives the Win32 error as an HRESULT. */
LONG ExWfpVerdict(const WCHAR *path, const WCHAR *protectedName);

/* The trust library keeps the catalog it read last. Let it go: before the first
   question after a catalog has changed, and after the last one, so that the
   catalog's file is not in use. */
void ExWfpForgetCatalog(void);

#endif /* EXWFPVERDICT_H */
