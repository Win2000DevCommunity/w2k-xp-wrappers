/*===========================================================================
  exmsvcrt_internal.h -- helpers the source files of ExMsvcrt.dll share. Not
  a public header: ExMsvcrt's API is its export table.
===========================================================================*/
#ifndef EXMSVCRT_INTERNAL_H
#define EXMSVCRT_INTERNAL_H

/* dividend / base (2..36) and the remainder, without the C runtime's 64-bit
   division helpers, which a module with no C runtime does not have
   (exmsvcrt.c). */
ULONGLONG ExMsvcrtDivideByBase(ULONGLONG dividend, unsigned base, unsigned *remainder);

#endif /* EXMSVCRT_INTERNAL_H */
