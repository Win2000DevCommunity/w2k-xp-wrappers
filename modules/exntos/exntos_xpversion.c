/*============================================================================
 * exntos_xpversion.c -- Windows XP's RtlVerifyVersionInfo and
 *                       VerSetConditionMask for drivers: is this Windows new
 *                       enough?
 *
 * WHO ASKS
 * --------
 * Windows 2000's ntdll has both routines, its kernel has neither; Windows XP's
 * kernel exports them to drivers. Microsoft's User-Mode Driver Framework asks
 * in both of its drivers: the platform driver WudfPf.sys starts on a Windows
 * from 5.1 with Service Pack 2 up to 5.x and nowhere else, and both choose how
 * they work by it -- from 6.0 on a driver host has a service account of its
 * own, before that it is Local Service.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512)
 * ---------------------------------------------
 *   VerSetConditionMask   @ 0x430502   the same code as ntdll's: the condition
 *       (three bits) of a type bit 2^i at bit 3*i of the mask, and the mask's top
 *       bit, which marks it as built this way; 0 for no type bit at all.
 *   RtlVerifyVersionInfo  @ 0x430571   ntdll's rules too, held against what the
 *       kernel's RtlGetVersion says (exntos_xprtl.c). They are written out once,
 *       for programs and drivers (modules/exversion/exversion_verify.c).
 *
 * WHICH WINDOWS THE ANSWER IS ABOUT
 * ---------------------------------
 * A driver that imports the routine by name can only ever be loaded by a
 * Windows XP or later: Windows 2000 refuses a driver with an import its kernel
 * does not have. Such a driver has no path for Windows 2000 -- it asks whether
 * this Windows XP is the right one, and it stands on Windows XP's kernel
 * interface, which this driver gives it. It is answered as Windows XP SP3
 * (5.1.2600, Service Pack 3): a driver built for Windows XP that imports
 * RtlVerifyVersionInfo is bound to that answer when it is loaded
 * (ExnBindXpVersionCheck, called from exntos_imports.c).
 *
 * A driver that runs on Windows 2000 as well looks the routine up at run time
 * (MmGetSystemRoutineAddress) -- the Kernel-Mode Driver Framework does -- and is
 * told the truth, Windows 2000 and its service pack, like every driver that
 * asks RtlGetVersion: it has a path for Windows 2000 and must take it.
 *============================================================================*/
#include "exntos.h"

#define OSVERSIONINFOEXW_SIZE       0x11C
/* Windows XP SP3, as its own RtlGetVersion gives it. */
#define WINDOWS_XP_MAJOR_VERSION    5
#define WINDOWS_XP_MINOR_VERSION    1
#define WINDOWS_XP_BUILD_NUMBER     2600
#define WINDOWS_XP_SERVICE_PACK     3

/* The mark of a condition mask built by VerSetConditionMask: its top bit. */
#define CONDITION_MASK_IS_MARKED    0x8000000000000000ULL
#define CONDITION_BITS              3
#define CONDITION_VALUES            0x07

/* modules/exversion/exversion_verify.c, built into this driver too: Windows XP's
   rules, held against the version `current`. */
NTSTATUS ExvVerifyVersionInfo(const EXN_OSVERSIONINFOEXW *requested, ULONG typeMask, ULONGLONG conditionMask,
                              const EXN_OSVERSIONINFOEXW *current);

/*----------------------------------------------------------------------------
 * The exports.
 *--------------------------------------------------------------------------*/
ULONGLONG __stdcall ExnVerSetConditionMask(ULONGLONG conditionMask, ULONG typeMask, UCHAR condition)
{
    ULONG shift = 0;

    if (typeMask == 0) return 0;
    while ((typeMask >>= 1) != 0) shift += CONDITION_BITS;      /* the place of the highest type bit */
    return conditionMask | (ULONGLONG)(LONGLONG)(LONG)((ULONG)(condition & CONDITION_VALUES) << (shift & 31)) |
           CONDITION_MASK_IS_MARKED;
}

/* The running Windows, for the comparison. */
static NTSTATUS DescribeRunningWindows(EXN_OSVERSIONINFOEXW *version)
{
    ULONG index;
    for (index = 0; index < sizeof(*version) / sizeof(ULONG); index++) ((volatile ULONG *)version)[index] = 0;
    version->dwOSVersionInfoSize = OSVERSIONINFOEXW_SIZE;
    return ExnRtlGetVersion(version);
}

NTSTATUS __stdcall ExnRtlVerifyVersionInfo(const EXN_OSVERSIONINFOEXW *versionInformation, ULONG typeMask,
                                           ULONGLONG conditionMask)
{
    EXN_OSVERSIONINFOEXW current;
    NTSTATUS             status;

    if (typeMask == 0) return STATUS_INVALID_PARAMETER;
    status = DescribeRunningWindows(&current);
    return status != STATUS_SUCCESS ? status : ExvVerifyVersionInfo(versionInformation, typeMask, conditionMask, &current);
}

/*----------------------------------------------------------------------------
 * The drivers that exist for Windows XP only.
 *--------------------------------------------------------------------------*/
/* The same question, from a driver built for Windows XP that imports it. */
static NTSTATUS __stdcall RtlVerifyVersionInfoOfWindowsXp(const EXN_OSVERSIONINFOEXW *versionInformation, ULONG typeMask,
                                                          ULONGLONG conditionMask)
{
    EXN_OSVERSIONINFOEXW current;
    NTSTATUS             status;

    if (typeMask == 0) return STATUS_INVALID_PARAMETER;
    status = DescribeRunningWindows(&current);          /* the edition is the machine's own */
    if (status != STATUS_SUCCESS) return status;
    current.dwMajorVersion    = WINDOWS_XP_MAJOR_VERSION;
    current.dwMinorVersion    = WINDOWS_XP_MINOR_VERSION;
    current.dwBuildNumber     = WINDOWS_XP_BUILD_NUMBER;
    current.wServicePackMajor = WINDOWS_XP_SERVICE_PACK;
    current.wServicePackMinor = 0;
    return ExvVerifyVersionInfo(versionInformation, typeMask, conditionMask, &current);
}

ULONG ExnBindXpVersionCheck(PVOID imageBase, ULONG imageSize)
{
    static const EXN_IMPORT_BINDING kVersionCheck = {
        (PVOID)ExnRtlVerifyVersionInfo, (PVOID)RtlVerifyVersionInfoOfWindowsXp
    };
    return ExnReplaceImports(imageBase, imageSize, &kVersionCheck, 1);
}
