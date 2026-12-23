/*===========================================================================
  exmsvcrt_floatcvt.h -- the floating-point text of ExMsvcrt's Windows Vista
  printf engine (exmsvcrt_floatcvt.c). Not a public header.
===========================================================================*/
#ifndef EXMSVCRT_FLOATCVT_H
#define EXMSVCRT_FLOATCVT_H

/* The flags Vista's engine passes with the type (its "capexp" argument):
   upper-case letters ('E' or 'G' was asked for), and the '#' flag. */
#define EX_FLOAT_CAPITALS   0x01
#define EX_FLOAT_ALTERNATE  0x80

/* What Windows Vista's __safecrt_cfltcvt leaves in buffer (bufferSize bytes)
   for the double: the text of "%[#].<precision><type>" by Vista's _snprintf,
   or an empty string when it does not end inside the buffer. type is 'e',
   'f' or 'g'. */
void ExMsvcrtFloatText(double value, char *buffer, SIZE_T bufferSize, char type, int precision, int flags);

#endif /* EXMSVCRT_FLOATCVT_H */
