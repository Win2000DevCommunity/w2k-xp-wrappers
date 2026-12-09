/*===========================================================================
  exversion_verify.c -- Windows XP's rules for answering a version question
                        (see exversion_verify.h for what and why).

  REVERSE ENGINEERING NOTES (Windows XP SP3, 5.1.2600.5512)
  ---------------------------------------------------------
  ntdll!RtlVerifyVersionInfo (export 872, 0x7C934AC7; its blocks are spread
  over 0x7C92CF4B..0x7C94D89B by the linker's basic-block ordering):
    1. A zero type mask is STATUS_INVALID_PARAMETER, before anything is read.
    2. RtlGetVersion fills a zeroed OSVERSIONINFOEXW (size 0x11C) -- "current".
    3. Suite: only when the type mask has VER_SUITENAME and the request's
       wSuiteMask is not 0. For each of the 16 suite bits the request sets,
       the condition (the marked mask's VER_SUITENAME condition, or the
       unmarked mask's low byte) must be VER_AND -- the bit must be in
       current's suite, else STATUS_REVISION_MISMATCH -- or VER_OR -- a bit
       present is remembered; any other condition is STATUS_INVALID_PARAMETER.
       Afterwards, when the VER_SUITENAME condition read in the marked form
       (whatever the mask's form) is VER_OR and no requested bit was present,
       STATUS_REVISION_MISMATCH.
    4. The version proper, most significant part first: major, minor,
       service-pack major, service-pack minor. The condition starts as
       VER_EQUAL; the major version reads its own; each later part reads its
       own only while the condition in hand is still VER_EQUAL, otherwise it
       is compared with the condition handed down. After each comparison an
       "equal" flag (requested == current) decides: a failed comparison of
       parts that are not equal is STATUS_REVISION_MISMATCH; a part that is
       not equal (comparison passed) settles the version, and the remaining
       parts are skipped; equal parts go on to the next part. The
       service-pack minor number is the last: a failed comparison there is
       STATUS_REVISION_MISMATCH whatever the flag.
    5. Then, independently, each with its own condition: build number,
       platform id, product type -- any failed comparison is
       STATUS_REVISION_MISMATCH. Otherwise STATUS_SUCCESS.
  The comparison helper (0x7C92E27A; Windows 2000's 0x77FAB75F is the same)
  takes the condition, the requested value, the current value, the address of
  the equal flag and a flag word whose bit 0 asks for a TEXT comparison:
  both values are printed with sprintf("%d") and compared like strcmp(current
  text, requested text), giving -1, 0 or 1, which is then compared with 0.
  RtlVerifyVersionInfo asks for the text comparison for the minor version and
  the service-pack minor number only (so a minor version reads as the digits
  after a decimal point: 2 is above 10). Every comparison is of signed 32-bit
  values: VER_EQUAL ==, VER_GREATER >, VER_GREATER_EQUAL >=, VER_LESS <,
  VER_LESS_EQUAL <= (current against requested); any other condition fails.
  The condition of type bit 2^i in a marked mask is (mask >> 3*i) & 7
  (0x7C934BA1). In an unmarked mask (bit 63 clear) Windows XP reads, as the
  whole low byte of the shifted mask: suite (mask & 0xFF), major
  ((mask >> 4) & 0xFF), minor ((mask >> 2) & 0xFF), service-pack major
  (mask & 0xFF), build ((mask >> 16) & 0xFF), product type (mask & 0xFF);
  and 0 -- a condition that never passes -- for the service-pack minor
  number and the platform id (Windows 2000 reads mask & 0xFF for those two).

  kernel32!VerifyVersionInfoW (export 878, 0x7C81FB0E):
  STATUS_INVALID_PARAMETER -> SetLastError(ERROR_BAD_ARGUMENTS), FALSE;
  STATUS_REVISION_MISMATCH -> SetLastError(ERROR_OLD_WIN_VERSION), FALSE;
  any other status -> TRUE. Windows 2000's is the same.

  ntdll!RtlGetVersion (export 621, 0x7C91964B), for an OSVERSIONINFOEXW: the
  suite mask comes from the shared user data, and when RtlGetNtProductType
  reports VER_NT_WORKSTATION, VER_SUITE_TERMINAL (0x10) is cleared from it.

  kernel32!GetVersion (export 478, 0x7C81126A) reads the PEB's OSMajorVersion,
  OSMinorVersion, OSBuildNumber and OSPlatformId and packs them as
  ExvPackVersion does; Windows 2000's (0x7C590D1D) is the same code.
===========================================================================*/
#include "exversion_verify.h"

/* The flag VerSetConditionMask sets in every mask it builds: bit 63. */
#define EXV_CONDITION_MASK_MARKED  0x8000000000000000ull

/* "-2147483648" and its terminator: the longest text sprintf("%d") makes of a
   32-bit value. */
#define EXV_DECIMAL_TEXT_CHARS     12

/*---------------------------------------------------------------------------
  Conditions.
---------------------------------------------------------------------------*/

/* The condition a marked mask holds for one type bit: 3 bits at 3 * (the
   index of the type bit's highest set bit). 0 for a type mask of 0. */
static ULONG ExvMarkedCondition(ULONGLONG conditionMask, ULONG typeBit)
{
    ULONG bitCount = 0;
    if (typeBit == 0) return 0;
    while (typeBit != 0) {
        typeBit >>= 1;
        bitCount++;
    }
    return (ULONG)(conditionMask >> (bitCount * 3 - 3)) & 7u;
}

/* The condition Windows XP reads for one type bit from an unmarked mask (see
   the notes above for where these come from). */
static ULONG ExvUnmarkedCondition(ULONGLONG conditionMask, ULONG typeBit)
{
    switch (typeBit) {
        case EXV_VER_MAJORVERSION:     return (ULONG)(conditionMask >> 4) & 0xFFu;
        case EXV_VER_MINORVERSION:     return (ULONG)(conditionMask >> 2) & 0xFFu;
        case EXV_VER_BUILDNUMBER:      return (ULONG)(conditionMask >> 16) & 0xFFu;
        case EXV_VER_SERVICEPACKMAJOR:
        case EXV_VER_SUITENAME:
        case EXV_VER_PRODUCT_TYPE:     return (ULONG)conditionMask & 0xFFu;
        case EXV_VER_SERVICEPACKMINOR:
        case EXV_VER_PLATFORMID:
        default:                       return 0;
    }
}

/* The condition a request's mask gives one type bit, in whichever form it is. */
static ULONG ExvConditionFor(ULONGLONG conditionMask, ULONG typeBit)
{
    if (conditionMask & EXV_CONDITION_MASK_MARKED)
        return ExvMarkedCondition(conditionMask, typeBit);
    return ExvUnmarkedCondition(conditionMask, typeBit);
}

/*---------------------------------------------------------------------------
  The comparison.
---------------------------------------------------------------------------*/

/* The text sprintf("%d", value) makes: an optional '-' and the decimal digits
   without leading zeros ("0" for zero). */
static void ExvFormatDecimal(LONG value, char text[EXV_DECIMAL_TEXT_CHARS])
{
    char  reversed[EXV_DECIMAL_TEXT_CHARS];
    ULONG magnitude = (value < 0) ? (ULONG)0 - (ULONG)value : (ULONG)value;
    int   digits = 0, position = 0;

    do {
        reversed[digits++] = (char)('0' + magnitude % 10u);
        magnitude /= 10u;
    } while (magnitude != 0);
    if (value < 0) text[position++] = '-';
    while (digits > 0) text[position++] = reversed[--digits];
    text[position] = 0;
}

/* strcmp(left, right) as RtlVerifyVersionInfo's helper computes it: -1 when
   left sorts first, 1 when right does, 0 when the texts are the same (bytes
   compared as unsigned values, up to the first difference). */
static LONG ExvCompareText(const char *left, const char *right)
{
    for (;;) {
        unsigned char leftByte = (unsigned char)*left, rightByte = (unsigned char)*right;
        if (leftByte != rightByte) return (leftByte < rightByte) ? -1 : 1;
        if (leftByte == 0) return 0;
        left++;
        right++;
    }
}

/*
 * Windows XP's comparison helper: compares current against requested under
 * `condition`, sets *equal to whether they are equal, and returns whether the
 * comparison holds. With compareAsDecimalText the two values are compared as
 * the decimal texts that represent them instead of as numbers.
 */
static BOOLEAN ExvCompare(ULONG condition, DWORD requestedValue, DWORD currentValue,
                          BOOLEAN *equal, BOOL compareAsDecimalText)
{
    LONG requested = (LONG)requestedValue;
    LONG current   = (LONG)currentValue;

    if (compareAsDecimalText) {
        char requestedText[EXV_DECIMAL_TEXT_CHARS], currentText[EXV_DECIMAL_TEXT_CHARS];
        ExvFormatDecimal(requested, requestedText);
        ExvFormatDecimal(current, currentText);
        current   = ExvCompareText(currentText, requestedText);
        requested = 0;
    }

    *equal = (BOOLEAN)(requested == current);
    switch (condition) {
        case EXV_VER_EQUAL:         return (BOOLEAN)(current == requested);
        case EXV_VER_GREATER:       return (BOOLEAN)(current >  requested);
        case EXV_VER_GREATER_EQUAL: return (BOOLEAN)(current >= requested);
        case EXV_VER_LESS:          return (BOOLEAN)(current <  requested);
        case EXV_VER_LESS_EQUAL:    return (BOOLEAN)(current <= requested);
        default:                    return FALSE;
    }
}

/*---------------------------------------------------------------------------
  RtlVerifyVersionInfo.
---------------------------------------------------------------------------*/

/* Step 3 of the notes: the suite mask. */
static NTSTATUS ExvVerifySuite(const EXV_OSVERSIONINFOEXW *requested, ULONGLONG conditionMask,
                               const EXV_OSVERSIONINFOEXW *current)
{
    BOOLEAN anyRequestedSuitePresent = FALSE;
    ULONG   bitIndex;

    for (bitIndex = 0; bitIndex < 16; bitIndex++) {
        ULONG suiteBit = 1u << bitIndex;
        ULONG condition;

        if ((requested->wSuiteMask & suiteBit) == 0) continue;
        condition = ExvConditionFor(conditionMask, EXV_VER_SUITENAME);
        if (condition == EXV_VER_AND) {
            if ((current->wSuiteMask & suiteBit) == 0) return EXV_STATUS_REVISION_MISMATCH;
        } else if (condition == EXV_VER_OR) {
            if ((current->wSuiteMask & suiteBit) != 0) anyRequestedSuitePresent = TRUE;
        } else {
            return EXV_STATUS_INVALID_PARAMETER;
        }
    }
    /* Windows XP reads this condition in the marked form whatever the mask's. */
    if (ExvMarkedCondition(conditionMask, EXV_VER_SUITENAME) == EXV_VER_OR &&
        !anyRequestedSuitePresent)
        return EXV_STATUS_REVISION_MISMATCH;
    return EXV_STATUS_SUCCESS;
}

NTSTATUS ExvVerifyVersionInfo(const EXV_OSVERSIONINFOEXW *requested, ULONG typeMask,
                              ULONGLONG conditionMask, const EXV_OSVERSIONINFOEXW *current)
{
    ULONG   condition;
    BOOLEAN equal;
    BOOLEAN holds;

    if (typeMask == 0) return EXV_STATUS_INVALID_PARAMETER;

    if ((typeMask & EXV_VER_SUITENAME) && requested->wSuiteMask != 0) {
        NTSTATUS suiteStatus = ExvVerifySuite(requested, conditionMask, current);
        if (suiteStatus != EXV_STATUS_SUCCESS) return suiteStatus;
    }

    /* Step 4: the version, most significant part first. A part that differs
       settles the comparison (the rest are skipped); equal parts pass the
       decision on to the next part. */
    condition = EXV_VER_EQUAL;
    equal     = TRUE;

    if (typeMask & EXV_VER_MAJORVERSION) {
        condition = ExvConditionFor(conditionMask, EXV_VER_MAJORVERSION);
        holds = ExvCompare(condition, requested->dwMajorVersion, current->dwMajorVersion, &equal, FALSE);
        if (!holds && !equal) return EXV_STATUS_REVISION_MISMATCH;
        if (!equal) goto independentMembers;
    }

    if (typeMask & EXV_VER_MINORVERSION) {
        if (condition == EXV_VER_EQUAL)
            condition = ExvConditionFor(conditionMask, EXV_VER_MINORVERSION);
        holds = ExvCompare(condition, requested->dwMinorVersion, current->dwMinorVersion, &equal, TRUE);
        if (!holds && !equal) return EXV_STATUS_REVISION_MISMATCH;
    }
    if (!equal) goto independentMembers;

    if (typeMask & EXV_VER_SERVICEPACKMAJOR) {
        if (condition == EXV_VER_EQUAL)
            condition = ExvConditionFor(conditionMask, EXV_VER_SERVICEPACKMAJOR);
        holds = ExvCompare(condition, requested->wServicePackMajor, current->wServicePackMajor, &equal, FALSE);
        if (!holds && !equal) return EXV_STATUS_REVISION_MISMATCH;
    }
    if (!equal) goto independentMembers;

    if (typeMask & EXV_VER_SERVICEPACKMINOR) {
        if (condition == EXV_VER_EQUAL)
            condition = ExvConditionFor(conditionMask, EXV_VER_SERVICEPACKMINOR);
        if (!ExvCompare(condition, requested->wServicePackMinor, current->wServicePackMinor, &equal, TRUE))
            return EXV_STATUS_REVISION_MISMATCH;
    }

independentMembers:
    /* Step 5: build number, platform id and product type, each on its own. */
    if (typeMask & EXV_VER_BUILDNUMBER) {
        condition = ExvConditionFor(conditionMask, EXV_VER_BUILDNUMBER);
        if (!ExvCompare(condition, requested->dwBuildNumber, current->dwBuildNumber, &equal, FALSE))
            return EXV_STATUS_REVISION_MISMATCH;
    }
    if (typeMask & EXV_VER_PLATFORMID) {
        condition = ExvConditionFor(conditionMask, EXV_VER_PLATFORMID);
        if (!ExvCompare(condition, requested->dwPlatformId, current->dwPlatformId, &equal, FALSE))
            return EXV_STATUS_REVISION_MISMATCH;
    }
    if (typeMask & EXV_VER_PRODUCT_TYPE) {
        condition = ExvConditionFor(conditionMask, EXV_VER_PRODUCT_TYPE);
        if (!ExvCompare(condition, requested->wProductType, current->wProductType, &equal, FALSE))
            return EXV_STATUS_REVISION_MISMATCH;
    }
    return EXV_STATUS_SUCCESS;
}

/*---------------------------------------------------------------------------
  The kernel32 side and RtlGetVersion's rule.
---------------------------------------------------------------------------*/

BOOL ExvVerifyResult(NTSTATUS status, DWORD *errorToSet)
{
    *errorToSet = 0;
    if (status == EXV_STATUS_INVALID_PARAMETER) {
        *errorToSet = EXV_ERROR_BAD_ARGUMENTS;
        return FALSE;
    }
    if (status == EXV_STATUS_REVISION_MISMATCH) {
        *errorToSet = EXV_ERROR_OLD_WIN_VERSION;
        return FALSE;
    }
    return TRUE;
}

void ExvHideTerminalSuiteOnWorkstation(EXV_OSVERSIONINFOEXW *version)
{
    if (version->wProductType == EXV_VER_NT_WORKSTATION)
        version->wSuiteMask = (WORD)(version->wSuiteMask & ~EXV_VER_SUITE_TERMINAL);
}

DWORD ExvPackVersion(DWORD majorVersion, DWORD minorVersion, WORD buildNumber, DWORD platformId)
{
    DWORD packed = (platformId ^ 0xFFFFFFFEu) << 14;
    packed = (packed | buildNumber) << 8;
    packed = (packed | minorVersion) << 8;
    return packed | majorVersion;
}
