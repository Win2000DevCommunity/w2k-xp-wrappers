/*===========================================================================
  exkernel_filename.h -- the file names of the ANSI functions.
===========================================================================*/
#ifndef EXKERNEL_FILENAME_H
#define EXKERNEL_FILENAME_H

#include "excore.h"

/* Windows XP's Basep8BitStringToStaticUnicodeString (kernel32 7C80E104): a file
   name through the code page of the file functions (ANSI, or OEM after
   SetFileApisToOEM) into the thread's static Unicode string, which the next such
   name takes. NULL, with the last error set, when it does not fit
   (ERROR_FILENAME_EXCED_RANGE) or cannot be converted. (exkernel.c) */
LPCWSTR ExKernelWideFileName(LPCSTR name);

#endif /* EXKERNEL_FILENAME_H */
