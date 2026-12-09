/*===========================================================================
  exspool_private.h -- ExSpool.dll, the winspool.drv extension module of
                       ExWrapper: shared declarations.

  WHAT EXSPOOL PROVIDES
  ---------------------
  Windows XP's IsValidDevmodeW / IsValidDevmodeA (winspool.drv 5.1.2600.5512,
  exports 260 / 259): the check a program makes before it hands a printer
  DEVMODE it did not build itself -- one stored in a document, say -- to a
  printer driver. Windows 2000's winspool.drv has neither function. Office
  2010's MSO.DLL looks IsValidDevmodeW up by name (Word, Excel, PowerPoint,
  Publisher) and, when its "ValidatePrinters" setting asks for it, calls it on
  every DEVMODE it takes from a document. The augmented system winspool.drv
  forwards both names here (exspool_devmode.c has the reverse engineering).

  ExSpool imports kernel32 alone.
===========================================================================*/
#ifndef EXSPOOL_PRIVATE_H
#define EXSPOOL_PRIVATE_H

#include "excore.h"

typedef long HRESULT_;

/* The printer DEVMODE as Windows XP's wingdi.h declares it (220 bytes in its
   Unicode form, 156 in its ANSI form): only the layout matters here -- every
   check is about which members a given dmSize still covers. */
#define EXS_CCHDEVICENAME 32
#define EXS_CCHFORMNAME   32

typedef struct _EXS_POINTL { LONG x, y; } EXS_POINTL;

#define EXS_DEVMODE_BODY(CHARACTER)                                           \
    CHARACTER dmDeviceName[EXS_CCHDEVICENAME];                                \
    WORD      dmSpecVersion;                                                  \
    WORD      dmDriverVersion;                                                \
    WORD      dmSize;              /* bytes of the public part              */\
    WORD      dmDriverExtra;       /* bytes of driver data after it         */\
    DWORD     dmFields;            /* DM_* bits: which members are set      */\
    union {                                                                   \
        struct {                   /* printers                              */\
            SHORT dmOrientation;                                              \
            SHORT dmPaperSize;                                                \
            SHORT dmPaperLength;                                              \
            SHORT dmPaperWidth;                                               \
            SHORT dmScale;                                                    \
            SHORT dmCopies;                                                   \
            SHORT dmDefaultSource;                                            \
            SHORT dmPrintQuality;                                             \
        } printer;                                                            \
        struct {                   /* displays                              */\
            EXS_POINTL dmPosition;                                            \
            DWORD      dmDisplayOrientation;                                  \
            DWORD      dmDisplayFixedOutput;                                  \
        } display;                                                            \
    } u1;                                                                     \
    SHORT     dmColor;                                                        \
    SHORT     dmDuplex;                                                       \
    SHORT     dmYResolution;                                                  \
    SHORT     dmTTOption;                                                     \
    SHORT     dmCollate;                                                      \
    CHARACTER dmFormName[EXS_CCHFORMNAME];                                    \
    WORD      dmLogPixels;                                                    \
    DWORD     dmBitsPerPel;                                                   \
    DWORD     dmPelsWidth;                                                    \
    DWORD     dmPelsHeight;                                                   \
    union { DWORD dmDisplayFlags; DWORD dmNup; } u2;                          \
    DWORD     dmDisplayFrequency;                                             \
    DWORD     dmICMMethod;                                                    \
    DWORD     dmICMIntent;                                                    \
    DWORD     dmMediaType;                                                    \
    DWORD     dmDitherType;                                                   \
    DWORD     dmReserved1;                                                    \
    DWORD     dmReserved2;                                                    \
    DWORD     dmPanningWidth;                                                 \
    DWORD     dmPanningHeight;

typedef struct _EXS_DEVMODEW { EXS_DEVMODE_BODY(WCHAR) } EXS_DEVMODEW;
typedef struct _EXS_DEVMODEA { EXS_DEVMODE_BODY(CHAR) } EXS_DEVMODEA;

/* The exports (exspool_devmode.c). */
BOOL WINAPI ExSpoolIsValidDevmodeW(EXS_DEVMODEW *devmode, SIZE_T devmodeSize);
BOOL WINAPI ExSpoolIsValidDevmodeA(EXS_DEVMODEA *devmode, SIZE_T devmodeSize);

#endif /* EXSPOOL_PRIVATE_H */
