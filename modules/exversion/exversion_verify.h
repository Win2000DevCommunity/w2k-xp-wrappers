/*===========================================================================
  exversion_verify.h -- Windows XP's rules for answering a version question,
                        as pure computation.

  WHAT IS HERE
  ------------
  The parts of Windows XP SP3's version functions that decide an answer from
  numbers alone, ported from Windows XP's own code (ntdll.dll and kernel32.dll
  5.1.2600.5512):
    * ExvVerifyVersionInfo   -- ntdll!RtlVerifyVersionInfo: does the running
                                Windows satisfy a VerifyVersionInfo request?
    * ExvVerifyResult        -- how kernel32!VerifyVersionInfoW turns that
                                NTSTATUS into its BOOL and last error;
    * ExvHideTerminalSuiteOnWorkstation -- the one rule ntdll!RtlGetVersion
                                adds to the numbers it reads: a workstation
                                does not report the Terminal Server suite;
    * ExvPackVersion         -- kernel32!GetVersion's packed DWORD.
  The caller supplies "the running Windows" (the OSVERSIONINFOEXW the caller
  of the version function is to see), so the same rules serve ExVersion.dll,
  which answers XP-era modules Windows XP's version on Windows 2000,
  ExCompat.dll, which raises the version one whole program sees, and the driver
  ExNtos.sys, which gives drivers the kernel's RtlVerifyVersionInfo (Windows
  XP's kernel has the same code as its ntdll).

  WHY WINDOWS XP'S RULES AND NOT WINDOWS 2000'S
  ---------------------------------------------
  Windows 2000 SP4's RtlVerifyVersionInfo is a near relative, but answers some
  requests differently, and a program written for Windows XP was tested
  against Windows XP's answers:
    * Windows 2000 compares the suite mask whenever the request carries one,
      even when the type mask does not ask about the suite (VER_SUITENAME);
      a request whose suite member was left uninitialised then fails there
      with ERROR_BAD_ARGUMENTS, while Windows XP ignores it;
    * for a condition mask in the unmarked form (see below) the two differ
      in the conditions they read for the service-pack minor number and the
      platform id.
  Everything else -- the order of the comparisons, the conditions a major
  version's comparison hands down to the minor version and the service pack,
  and the comparison of the minor version and the service-pack minor number
  as decimal text -- is the same in both, and is reproduced here exactly.

  THE CONDITION MASK
  ------------------
  VerSetConditionMask (identical in Windows 2000 SP4 and Windows XP) stores the
  3-bit condition for a type bit 2^i at bit 3*i of the 64-bit mask and always
  sets the top bit (bit 63): a "marked" mask. RtlVerifyVersionInfo still
  accepts a mask without that bit, from programs built before
  VerSetConditionMask existed, and reads each field's condition from fixed
  places in it; ExvVerifyVersionInfo reads those exactly as Windows XP does.

  This unit makes no Win32 call and allocates nothing: it is compiled into
  ExVersion.dll, ExCompat.dll and ExNtos.sys, and natively into the host test
  test/host/exversion_hosttest.py, which holds it to Windows XP's ntdll.dll
  run in an emulator.
===========================================================================*/
#ifndef EXVERSION_VERIFY_H
#define EXVERSION_VERIFY_H

#include "excore.h"

/* OSVERSIONINFOEXW, as Windows XP's winnt.h declares it (284 bytes). Its first
   five members alone are OSVERSIONINFOW (276 bytes). */
typedef struct _EXV_OSVERSIONINFOEXW {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];      /* the service-pack text, e.g. "Service Pack 3" */
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} EXV_OSVERSIONINFOEXW;

#define EXV_OSVERSIONINFOW_SIZE      276u   /* sizeof(OSVERSIONINFOW),   0x114 */
#define EXV_OSVERSIONINFOEXW_SIZE    284u   /* sizeof(OSVERSIONINFOEXW), 0x11C */

/* The type bits of a VerifyVersionInfo request: which members to compare. */
#define EXV_VER_MINORVERSION       0x00000001u
#define EXV_VER_MAJORVERSION       0x00000002u
#define EXV_VER_BUILDNUMBER        0x00000004u
#define EXV_VER_PLATFORMID         0x00000008u
#define EXV_VER_SERVICEPACKMINOR   0x00000010u
#define EXV_VER_SERVICEPACKMAJOR   0x00000020u
#define EXV_VER_SUITENAME          0x00000040u
#define EXV_VER_PRODUCT_TYPE       0x00000080u

/* The conditions a condition mask holds (3 bits each). */
#define EXV_VER_EQUAL              1u
#define EXV_VER_GREATER            2u
#define EXV_VER_GREATER_EQUAL      3u
#define EXV_VER_LESS               4u
#define EXV_VER_LESS_EQUAL         5u
#define EXV_VER_AND                6u      /* suite: every requested suite present */
#define EXV_VER_OR                 7u      /* suite: at least one present          */

#define EXV_VER_NT_WORKSTATION     1u      /* wProductType of a workstation        */
#define EXV_VER_SUITE_TERMINAL     0x0010u /* wSuiteMask: Terminal Server          */
#define EXV_VER_PLATFORM_WIN32_NT  2u

/* The NTSTATUS values RtlVerifyVersionInfo answers with. */
#define EXV_STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#define EXV_STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000DL)
#define EXV_STATUS_REVISION_MISMATCH  ((NTSTATUS)0xC0000059L)

/* The Win32 errors kernel32!VerifyVersionInfoW sets for them. */
#define EXV_ERROR_BAD_ARGUMENTS       160u    /* 0xA0  */
#define EXV_ERROR_OLD_WIN_VERSION     1150u   /* 0x47E */

/*
 * Windows XP's ntdll!RtlVerifyVersionInfo, judged against `current` -- the
 * version the asking module is to see -- instead of the one it reads itself.
 * Returns EXV_STATUS_SUCCESS when `current` satisfies the request,
 * EXV_STATUS_REVISION_MISMATCH when it does not, and
 * EXV_STATUS_INVALID_PARAMETER for an empty type mask or a suite condition
 * other than VER_AND / VER_OR. Only the members the type mask names are read
 * from `requested` (its size member is not checked, as on Windows XP).
 */
NTSTATUS ExvVerifyVersionInfo(const EXV_OSVERSIONINFOEXW *requested, ULONG typeMask,
                              ULONGLONG conditionMask, const EXV_OSVERSIONINFOEXW *current);

/*
 * Windows XP's kernel32!VerifyVersionInfoW after RtlVerifyVersionInfo: the BOOL
 * it returns for `status`, and in *errorToSet the Win32 error it sets first
 * (0 when it sets none): STATUS_INVALID_PARAMETER -> FALSE, ERROR_BAD_ARGUMENTS;
 * STATUS_REVISION_MISMATCH -> FALSE, ERROR_OLD_WIN_VERSION; anything else ->
 * TRUE, no error.
 */
BOOL ExvVerifyResult(NTSTATUS status, DWORD *errorToSet);

/*
 * The rule Windows XP's ntdll!RtlGetVersion applies to the suite mask it reads
 * from the shared user data: on a workstation (wProductType ==
 * VER_NT_WORKSTATION) VER_SUITE_TERMINAL is cleared. Windows 2000's
 * RtlGetVersion has no such rule. Applies to an OSVERSIONINFOEXW.
 */
void ExvHideTerminalSuiteOnWorkstation(EXV_OSVERSIONINFOEXW *version);

/*
 * kernel32!GetVersion's packed answer, with the same arithmetic as Windows 2000
 * and Windows XP: (((((platformId ^ ~1) << 14) | build) << 8 | minor) << 8) |
 * major. That is the major version in bits 0-7, the minor in bits 8-15, the
 * build number from bit 16 up, and in bits 30-31 the platform: 0 for
 * VER_PLATFORM_WIN32_NT (so Windows XP SP3 gives 0x0A280105).
 */
DWORD ExvPackVersion(DWORD majorVersion, DWORD minorVersion, WORD buildNumber, DWORD platformId);

#endif /* EXVERSION_VERIFY_H */
