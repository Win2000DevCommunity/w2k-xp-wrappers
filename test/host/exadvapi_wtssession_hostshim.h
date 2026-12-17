/* exadvapi_wtssession_hostshim.h -- force-included (gcc -include) into the
   host build of modules/exadvapi/exadvapi_wtssession.c and its driver: the
   module's SharedUserData suite-mask read goes to the driver's variable
   instead of the fixed address 0x7FFE02D0, which a host process does not
   map. */
extern unsigned long g_suiteMask;
#define EXWTS_SUITE_MASK g_suiteMask
