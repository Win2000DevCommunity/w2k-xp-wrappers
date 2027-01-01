/*===========================================================================
  xpwmiclassestest_again.h -- what the part "/again" of XPWMIC.EXE and its provider, which fails
                              every second time (XPWMICF.DLL), share.
===========================================================================*/
#ifndef XPWMICLASSESTEST_AGAIN_H
#define XPWMICLASSESTEST_AGAIN_H
#include "exwmi.h"

#define FAILING_LIBRARY                 L"XPWMICF.DLL"
#define FAILING_CLASS                   L"XPWMIC_Again"
#define ANSWERS_OF_THE_FAILING          3
#define FAILING_PROVIDER_CLSID          { 0x4F5A2D5E, 0x1B0C, 0x4F3E, { 0x9C, 0x55, 0x0E, 0x8B, 0x6B, 0x7A, 0x9C, 0x02 } }
#define FAILING_PROVIDER_CLSID_TEXT     "{4F5A2D5E-1B0C-4F3E-9C55-0E8B6B7A9C02}"        /* the same */

#endif /* XPWMICLASSESTEST_AGAIN_H */
