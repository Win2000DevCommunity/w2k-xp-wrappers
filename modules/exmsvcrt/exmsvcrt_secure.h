/*===========================================================================
  exmsvcrt_secure.h -- what ExMsvcrt's Windows Vista "secure" C runtime
  functions share (exmsvcrt_secure.c, exmsvcrt_secureprintf.c): the error
  codes, _TRUNCATE, and _invalid_parameter. Not a public header: ExMsvcrt's
  API is its export table.
===========================================================================*/
#ifndef EXMSVCRT_SECURE_H
#define EXMSVCRT_SECURE_H

/* errno values (errno.h) and the bounds-checked functions' own. */
#define EX_EINVAL     22
#define EX_ERANGE     34
#define EX_EILSEQ     42
#define EX_STRUNCATE  80

/* _TRUNCATE: a count that means "copy what fits, then truncate". */
#define EX_TRUNCATE   ((SIZE_T)-1)

/* Windows Vista's _invalid_parameter (exmsvcrt_secure.c): reports to the
   debugger and returns. */
void __cdecl ExMsvcrt_invalid_parameter(const WCHAR *expression, const WCHAR *function, const WCHAR *file,
                                        unsigned int line, ULONG_PTR reserved);

/* Vista's wcsncpy_s, which _wsplitpath_s copies the parts with. */
int __cdecl ExMsvcrt_wcsncpy_s(WCHAR *destination, SIZE_T destinationSize, const WCHAR *source, SIZE_T count);

#endif /* EXMSVCRT_SECURE_H */
