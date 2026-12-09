/*===========================================================================
  exspool_devmode.c -- Windows XP's IsValidDevmodeW / IsValidDevmodeA for
                       Windows 2000 (ExSpool.dll; the augmented winspool.drv
                       forwards both names here).

  WHAT THE FUNCTIONS ARE FOR
  --------------------------
  A printer DEVMODE travels with documents: Word, Excel, PowerPoint and
  Publisher store the one a document was set up with and hand it back to the
  printer driver when the document is printed. A DEVMODE from a file can be
  damaged or crafted, so Windows XP added a check a program can make first:

      BOOL IsValidDevmodeW(PDEVMODEW pDevmode, size_t DevmodeSize);
      BOOL IsValidDevmodeA(PDEVMODEA pDevmode, size_t DevmodeSize);

  TRUE when the DEVMODE is consistent with the size of the buffer it came in,
  FALSE with GetLastError() = ERROR_INVALID_DATA when it is not. Windows 2000's
  winspool.drv has neither. Office 2010's MSO.DLL looks IsValidDevmodeW up by
  name in winspool.drv (seen failing in Word, Excel, PowerPoint and Publisher
  during the acceptance runs) and, when its "ValidatePrinters" option asks for
  it, calls it on every DEVMODE it takes from a document (MSO.DLL 0x3956A762:
  the length check dmSize + dmDriverExtra <= size, then IsValidDevmodeW, then
  Office's own checks of the members).

  WINDOWS XP'S CODE (winspool.drv 5.1.2600.5512; IsValidDevmodeW 0x73006847,
  IsValidDevmodeA 0x730151CB), reproduced here step for step:

    IsValidDevmode(devmode, size)
        result = CheckDevmode(devmode, size);              HRESULT
        error  = the Win32 error inside result (0 for success);
        if (error) SetLastError(error);                    (success: untouched)
        return error == 0;

    CheckDevmode (0x73006805 W / 0x7301E919 A)
        result = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        if (devmode != NULL
            && size >= the fixed header (0x4C W / 0x2C A: up to dmFields)
            && size >= dmSize + dmDriverExtra)              read OUTSIDE any guard
            result = ValidateDevmode(devmode);
        return result;

    ValidateDevmode (0x730051CC W / 0x7301E729 A; one SEH frame)
        invalid = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); result = invalid;
        if devmode is NULL or (ULONG_PTR)-1           -> invalid
        if dmSize < the fixed header                  -> invalid
        result = S_OK;
        if dmDriverExtra != 0 and dmSize is not a multiple of 4 -> invalid
        for each (DM_* field, minimum dmSize) of XP's table -- in XP's order,
            stopping at the first invalid result:
            if the field is in dmFields: result = dmSize < minimum ? invalid : S_OK
        if result is S_OK, inside __try:
            if dmDeviceName (32 characters) has no NUL, its last character
                becomes one;
            if DM_FORMNAME is in dmFields and dmFormName has no NUL, its last
                character becomes one;
          __except (EXECUTE_HANDLER): result = the exception code
        return result;

  The minimum dmSize of each field is where that member ENDS (dmSize is the
  size of the public part the caller filled in): a DEVMODE may claim a field
  only if its dmSize covers it. The NUL search runs from the last character
  back to the first, as XP's does (0x730068F0 W / 0x7301E6EF A).

  The fix-up writes into the caller's DEVMODE, as Windows XP's does.

  CALLER MEMORY THAT CANNOT BE READ OR WRITTEN
  --------------------------------------------
  Windows XP guards only the name scans and fix-ups with __try; its handler
  makes the exception code the result, so a DEVMODE whose names cannot be read
  (or, when they need a NUL, written) gives FALSE with GetLastError() =
  STATUS_ACCESS_VIOLATION (0xC0000005). Every earlier read -- dmSize,
  dmDriverExtra, dmFields -- is unguarded on XP, and an unreadable header
  faults in the caller there as it does here. ExWrapper is built without a C
  runtime (no compiler-generated __try: on Windows 2000 only msvcrt exports the
  handler it needs), so the guarded reads and the write ask kernel32's
  IsBadReadPtr / IsBadWritePtr first -- character by character in XP's order,
  so a scan that finds its NUL before reaching an unreadable character
  succeeds exactly as on XP -- and answer with STATUS_ACCESS_VIOLATION where
  XP's handler would have caught one. (XP's handler catches any exception; an
  unreadable or read-only page is the one these reads and writes can meet.)
===========================================================================*/
#include "exspool_private.h"

__declspec(dllimport) VOID WINAPI SetLastError(DWORD);
__declspec(dllimport) BOOL WINAPI IsBadReadPtr(const void *, ULONG_PTR);
__declspec(dllimport) BOOL WINAPI IsBadWritePtr(void *, ULONG_PTR);

#define EXS_S_OK                       0L
#define EXS_ERROR_INVALID_DATA         13UL
#define EXS_STATUS_ACCESS_VIOLATION    ((HRESULT_)0xC0000005L)
#define EXS_FACILITY_WIN32_MASK        0x1FFF0000UL      /* XP's test: facility bits */
#define EXS_FACILITY_WIN32_VALUE       0x00070000UL
#define EXS_FAILED(result)             ((result) < 0)

/* The DM_* field bits (wingdi.h). */
#define DM_ORIENTATION_                0x00000001UL
#define DM_PAPERSIZE_                  0x00000002UL
#define DM_PAPERLENGTH_                0x00000004UL
#define DM_PAPERWIDTH_                 0x00000008UL
#define DM_SCALE_                      0x00000010UL
#define DM_POSITION_                   0x00000020UL
#define DM_NUP_                        0x00000040UL
#define DM_DISPLAYORIENTATION_         0x00000080UL
#define DM_COPIES_                     0x00000100UL
#define DM_DEFAULTSOURCE_              0x00000200UL
#define DM_PRINTQUALITY_               0x00000400UL
#define DM_COLOR_                      0x00000800UL
#define DM_DUPLEX_                     0x00001000UL
#define DM_YRESOLUTION_                0x00002000UL
#define DM_TTOPTION_                   0x00004000UL
#define DM_COLLATE_                    0x00008000UL
#define DM_FORMNAME_                   0x00010000UL
#define DM_LOGPIXELS_                  0x00020000UL
#define DM_BITSPERPEL_                 0x00040000UL
#define DM_PELSWIDTH_                  0x00080000UL
#define DM_PELSHEIGHT_                 0x00100000UL
#define DM_DISPLAYFLAGS_               0x00200000UL
#define DM_DISPLAYFREQUENCY_           0x00400000UL
#define DM_ICMMETHOD_                  0x00800000UL
#define DM_ICMINTENT_                  0x01000000UL
#define DM_MEDIATYPE_                  0x02000000UL
#define DM_DITHERTYPE_                 0x04000000UL
#define DM_PANNINGWIDTH_               0x08000000UL
#define DM_PANNINGHEIGHT_              0x10000000UL
#define DM_DISPLAYFIXEDOUTPUT_         0x20000000UL

/* Where a DEVMODE member ends: the smallest dmSize that includes it. */
#define EXS_MEMBER_END(type, member)   ((DWORD)__builtin_offsetof(type, member) + \
                                        (DWORD)sizeof(((type *)0)->member))

/* One entry of XP's table: a field, and the dmSize a DEVMODE needs to claim it. */
typedef struct _EXS_FIELD_EXTENT {
    DWORD field;
    DWORD minimumSize;
} EXS_FIELD_EXTENT;

/* Windows XP's tables (winspool.drv 0x73006150 W, 0x7301E800 A), in XP's
   order, ending with a zero field. Each minimum is where its member ends; the
   host test (test/host/exspool_hosttest.py) checks both against XP's bytes. */
#define EXS_FIELD_TABLE(type)                                                              \
    { DM_PANNINGHEIGHT_,       EXS_MEMBER_END(type, dmPanningHeight) },                    \
    { DM_PANNINGWIDTH_,        EXS_MEMBER_END(type, dmPanningWidth) },                     \
    { DM_DITHERTYPE_,          EXS_MEMBER_END(type, dmDitherType) },                       \
    { DM_MEDIATYPE_,           EXS_MEMBER_END(type, dmMediaType) },                        \
    { DM_ICMINTENT_,           EXS_MEMBER_END(type, dmICMIntent) },                        \
    { DM_ICMMETHOD_,           EXS_MEMBER_END(type, dmICMMethod) },                        \
    { DM_DISPLAYFREQUENCY_,    EXS_MEMBER_END(type, dmDisplayFrequency) },                 \
    { DM_DISPLAYFLAGS_,        EXS_MEMBER_END(type, u2.dmDisplayFlags) },                  \
    { DM_NUP_,                 EXS_MEMBER_END(type, u2.dmNup) },                           \
    { DM_PELSHEIGHT_,          EXS_MEMBER_END(type, dmPelsHeight) },                       \
    { DM_PELSWIDTH_,           EXS_MEMBER_END(type, dmPelsWidth) },                        \
    { DM_BITSPERPEL_,          EXS_MEMBER_END(type, dmBitsPerPel) },                       \
    { DM_LOGPIXELS_,           EXS_MEMBER_END(type, dmLogPixels) },                        \
    { DM_FORMNAME_,            EXS_MEMBER_END(type, dmFormName) },                         \
    { DM_COLLATE_,             EXS_MEMBER_END(type, dmCollate) },                          \
    { DM_TTOPTION_,            EXS_MEMBER_END(type, dmTTOption) },                         \
    { DM_YRESOLUTION_,         EXS_MEMBER_END(type, dmYResolution) },                      \
    { DM_DUPLEX_,              EXS_MEMBER_END(type, dmDuplex) },                           \
    { DM_COLOR_,               EXS_MEMBER_END(type, dmColor) },                            \
    { DM_DISPLAYFIXEDOUTPUT_,  EXS_MEMBER_END(type, u1.display.dmDisplayFixedOutput) },    \
    { DM_DISPLAYORIENTATION_,  EXS_MEMBER_END(type, u1.display.dmDisplayOrientation) },    \
    { DM_POSITION_,            EXS_MEMBER_END(type, u1.display.dmPosition) },              \
    { DM_PRINTQUALITY_,        EXS_MEMBER_END(type, u1.printer.dmPrintQuality) },          \
    { DM_DEFAULTSOURCE_,       EXS_MEMBER_END(type, u1.printer.dmDefaultSource) },         \
    { DM_COPIES_,              EXS_MEMBER_END(type, u1.printer.dmCopies) },                \
    { DM_SCALE_,               EXS_MEMBER_END(type, u1.printer.dmScale) },                 \
    { DM_PAPERWIDTH_,          EXS_MEMBER_END(type, u1.printer.dmPaperWidth) },            \
    { DM_PAPERLENGTH_,         EXS_MEMBER_END(type, u1.printer.dmPaperLength) },           \
    { DM_PAPERSIZE_,           EXS_MEMBER_END(type, u1.printer.dmPaperSize) },             \
    { DM_ORIENTATION_,         EXS_MEMBER_END(type, u1.printer.dmOrientation) },           \
    { 0, 0 }

static const EXS_FIELD_EXTENT kFieldExtentsW[] = { EXS_FIELD_TABLE(EXS_DEVMODEW) };
static const EXS_FIELD_EXTENT kFieldExtentsA[] = { EXS_FIELD_TABLE(EXS_DEVMODEA) };

/* The fixed header both functions need before they read anything else: the
   members up to and including dmFields (0x4C Unicode, 0x2C ANSI). */
#define EXS_HEADER_SIZE_W              EXS_MEMBER_END(EXS_DEVMODEW, dmFields)
#define EXS_HEADER_SIZE_A              EXS_MEMBER_END(EXS_DEVMODEA, dmFields)

/*---------------------------------------------------------------------------
  Result conversions, as XP's winspool.drv makes them.
---------------------------------------------------------------------------*/
/* XP 0x73005040: a positive Win32 error becomes its HRESULT; anything else
   (0, or an HRESULT or exception code already negative) stays as it is. */
static HRESULT_ ResultFromError(DWORD error)
{
    if ((LONG)error > 0)
        return (HRESULT_)((error & 0xFFFFUL) | 0x80070000UL);
    return (HRESULT_)error;
}

/* XP 0x7300688F: the Win32 error a result stands for -- 0 for success, the
   code of a FACILITY_WIN32 HRESULT, any other failure as it is. */
static DWORD ErrorFromResult(HRESULT_ result)
{
    if (!EXS_FAILED(result))
        return 0;
    if (((DWORD)result & EXS_FACILITY_WIN32_MASK) == EXS_FACILITY_WIN32_VALUE)
        return (DWORD)result & 0xFFFFUL;
    return (DWORD)result;
}

/* XP 0x73006866: the BOOL answer, with the error recorded on failure only. */
static BOOL BoolFromResult(HRESULT_ result)
{
    DWORD error = ErrorFromResult(result);
    if (error != 0)
        SetLastError(error);
    return error == 0;
}

/*---------------------------------------------------------------------------
  The guarded part: a name that must end in a NUL within its 32 characters.
  XP searches from the last character back to the first; if none is a NUL,
  the last one becomes one. Unreadable or unwritable memory gives the
  exception code XP's handler would have returned (see the header).
---------------------------------------------------------------------------*/
static HRESULT_ TerminateWideName(WCHAR *name, int characters)
{
    int index;
    for (index = characters - 1; index >= 0; index--) {
        if (IsBadReadPtr(&name[index], sizeof(WCHAR)))
            return EXS_STATUS_ACCESS_VIOLATION;
        if (name[index] == 0)
            return EXS_S_OK;
    }
    if (IsBadWritePtr(&name[characters - 1], sizeof(WCHAR)))
        return EXS_STATUS_ACCESS_VIOLATION;
    name[characters - 1] = 0;
    return EXS_S_OK;
}

static HRESULT_ TerminateAnsiName(CHAR *name, int characters)
{
    int index;
    for (index = characters - 1; index >= 0; index--) {
        if (IsBadReadPtr(&name[index], sizeof(CHAR)))
            return EXS_STATUS_ACCESS_VIOLATION;
        if (name[index] == 0)
            return EXS_S_OK;
    }
    if (IsBadWritePtr(&name[characters - 1], sizeof(CHAR)))
        return EXS_STATUS_ACCESS_VIOLATION;
    name[characters - 1] = 0;
    return EXS_S_OK;
}

/*---------------------------------------------------------------------------
  The size rules of XP's ValidateDevmode, common to both character sets:
  driver data needs a DWORD-aligned public part, and every field claimed in
  dmFields must lie inside dmSize. `fields` points at the DEVMODE's dmFields,
  read again for each entry as XP reads it.
---------------------------------------------------------------------------*/
static HRESULT_ CheckFieldExtents(WORD publicSize, WORD driverExtra, const DWORD *fields,
                                  const EXS_FIELD_EXTENT *extents)
{
    HRESULT_ invalid = ResultFromError(EXS_ERROR_INVALID_DATA);
    HRESULT_ result = EXS_S_OK;
    const EXS_FIELD_EXTENT *entry;

    if (driverExtra != 0 && (publicSize & 3) != 0)
        result = invalid;
    for (entry = extents; entry->field != 0; entry++) {
        if (EXS_FAILED(result))
            return result;
        if ((entry->field & *fields) != 0)
            result = (DWORD)publicSize < entry->minimumSize ? invalid : EXS_S_OK;
    }
    return result;
}

/*---------------------------------------------------------------------------
  Unicode (XP 0x73006805 -> 0x730051CC).
---------------------------------------------------------------------------*/
static HRESULT_ ValidateDevmodeW(EXS_DEVMODEW *devmode)
{
    HRESULT_ result = ResultFromError(EXS_ERROR_INVALID_DATA);

    if (devmode == NULL || devmode == (EXS_DEVMODEW *)(ULONG_PTR)-1)
        return result;
    if (devmode->dmSize < EXS_HEADER_SIZE_W)
        return result;
    result = CheckFieldExtents(devmode->dmSize, devmode->dmDriverExtra, &devmode->dmFields, kFieldExtentsW);
    if (EXS_FAILED(result))
        return result;

    /* XP's __try block. */
    result = TerminateWideName(devmode->dmDeviceName, EXS_CCHDEVICENAME);
    if (!EXS_FAILED(result) && (devmode->dmFields & DM_FORMNAME_) != 0)
        result = TerminateWideName(devmode->dmFormName, EXS_CCHFORMNAME);
    return result;
}

static HRESULT_ CheckDevmodeW(EXS_DEVMODEW *devmode, SIZE_T devmodeSize)
{
    HRESULT_ result = ResultFromError(EXS_ERROR_INVALID_DATA);
    if (devmode != NULL && devmodeSize >= EXS_HEADER_SIZE_W &&
        devmodeSize >= (SIZE_T)devmode->dmDriverExtra + devmode->dmSize)
        result = ValidateDevmodeW(devmode);
    return result;
}

BOOL WINAPI ExSpoolIsValidDevmodeW(EXS_DEVMODEW *devmode, SIZE_T devmodeSize)
{
    return BoolFromResult(CheckDevmodeW(devmode, devmodeSize));
}

/*---------------------------------------------------------------------------
  ANSI (XP 0x7301E919 -> 0x7301E729): the same rules over DEVMODEA.
---------------------------------------------------------------------------*/
static HRESULT_ ValidateDevmodeA(EXS_DEVMODEA *devmode)
{
    HRESULT_ result = ResultFromError(EXS_ERROR_INVALID_DATA);

    if (devmode == NULL || devmode == (EXS_DEVMODEA *)(ULONG_PTR)-1)
        return result;
    if (devmode->dmSize < EXS_HEADER_SIZE_A)
        return result;
    result = CheckFieldExtents(devmode->dmSize, devmode->dmDriverExtra, &devmode->dmFields, kFieldExtentsA);
    if (EXS_FAILED(result))
        return result;

    /* XP's __try block. */
    result = TerminateAnsiName(devmode->dmDeviceName, EXS_CCHDEVICENAME);
    if (!EXS_FAILED(result) && (devmode->dmFields & DM_FORMNAME_) != 0)
        result = TerminateAnsiName(devmode->dmFormName, EXS_CCHFORMNAME);
    return result;
}

static HRESULT_ CheckDevmodeA(EXS_DEVMODEA *devmode, SIZE_T devmodeSize)
{
    HRESULT_ result = ResultFromError(EXS_ERROR_INVALID_DATA);
    if (devmode != NULL && devmodeSize >= EXS_HEADER_SIZE_A &&
        devmodeSize >= (SIZE_T)devmode->dmDriverExtra + devmode->dmSize)
        result = ValidateDevmodeA(devmode);
    return result;
}

BOOL WINAPI ExSpoolIsValidDevmodeA(EXS_DEVMODEA *devmode, SIZE_T devmodeSize)
{
    return BoolFromResult(CheckDevmodeA(devmode, devmodeSize));
}
