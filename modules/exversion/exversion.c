/*===========================================================================
  exversion.c -- ExVersion.dll: the Windows version, as Windows XP reports it,
                 for the modules built for Windows XP.

  WHY
  ---
  Office 2010's modules check the Windows version when they load and stop on
  anything older than Windows XP: MSO.DLL -- the library every Office program
  and component uses -- fails its DllMain unless GetVersionExW reports at
  least 5.1, and SharePoint Workspace's shell extension GROOVEEX.DLL fails its
  own below Windows XP SP3. ExCompat raises the version a whole program sees
  -- each Office program's -- through the version fields of its PEB, which
  every version function reads. But Office's modules are also loaded by
  programs that are not Office: Explorer loads GROOVEEX.DLL for SharePoint
  Workspace's folders, and every program that sends mail through Simple MAPI
  (Explorer's "Send To > Mail Recipient" among them) loads Outlook's
  OLMAPI32.DLL, which loads MSO.DLL. Raising Explorer's version would hand
  Windows XP's version to the shell itself and to every other shell
  extension; leaving it, those modules fail to load -- GROOVEEX.DLL with
  STATUS_DLL_INIT_FAILED, MSO.DLL with ERROR_DLL_INIT_FAILED (1114), which
  OLMAPI32.DLL's delay-load turns into the exception 0xC06D007E that ends the
  program sending the mail.

  WHAT
  ----
  The augmented kernel32 forwards its five version functions -- GetVersion,
  GetVersionExA, GetVersionExW, VerifyVersionInfoA, VerifyVersionInfoW -- here
  and keeps the originals at ordinal-only aliases (exversion_native.c). Each
  call is answered according to who asks (exversion_answer.c):
    * a program that was given another version (ExCompat's AppCompat entry
      for it, or ExSpoof's launch) keeps that version for every one of its
      modules, answered with Windows XP's rules -- except the Direct3D
      runtime (d3d9.dll, d3d8.dll), which drives the kernel by the version it
      is told and so is answered the running system's own version
      (exversion_system.c), with Windows XP's rules;
    * otherwise, a module that the module policy names -- the AppCompat entry
      "*", "5.1.2600.3 product=14,49,6.0.5824" for the Office 2010 family,
      Google Chrome 49 and the XPS Essentials Pack (exversion_policy.c) --
      sees the policy's version with Windows XP's rules, while every other
      module of the same program sees Windows 2000;
    * everyone else gets Windows 2000's own functions, unchanged.
  The module asking is the image the call returns to, and the module policy
  decides by that image's own product version, exactly as ExCompat's entries
  decide by a program's.

  "Windows XP's rules" are Windows XP SP3's own code for these functions:
    GetVersionExW    -- the size check (OSVERSIONINFOW or OSVERSIONINFOEXW,
                        else ERROR_INSUFFICIENT_BUFFER), RtlGetVersion's
                        numbers and service-pack text (an empty text when
                        the system has none -- Windows 2000 leaves the
                        caller's buffer as it was), and RtlGetVersion's rule
                        that a workstation does not report the Terminal
                        Server suite; the reserved byte comes from kernel32,
                        as on both systems. Windows 2000's GetVersionExW
                        reads the same PEB fields and is used for them.
    GetVersionExA    -- the size check (OSVERSIONINFOA or OSVERSIONINFOEXA),
                        GetVersionExW, the members copied, and the text
                        converted with RtlUnicodeStringToAnsiString into the
                        128-byte buffer; TRUE when the conversion succeeds.
    GetVersion       -- the packed DWORD (exversion_verify.c).
    VerifyVersionInfoW / VerifyVersionInfoA -- RtlVerifyVersionInfo against
                        what RtlGetVersion reports, and kernel32's mapping of
                        its status (exversion_verify.c); the ANSI form copies
                        the members, not the text, and asks the wide form.
  With the module policy, the numbers -- major, minor, build, service pack --
  are the policy's, and for the Direct3D runtime in a program given another
  version they are the running system's own; the service-pack text is then
  "Service Pack N", which Windows stores untranslated on every language; the
  platform id, suite mask and product type remain the machine's own.

  SAFETY
  ------
  kernel32's version functions are imported by advapi32, msvcrt and most of
  Windows, so ExVersion is loaded into winlogon, lsass, the service
  controller and nearly every program. It therefore:
    * imports kernel32 alone, and none of the five functions it serves (an
      import of one would call ExVersion itself);
    * keeps no state but the routine addresses, the policy, the running
      system's version and the two folders of Windows' own modules, each
      resolved once and published atomically, and does nothing in DllMain
      but resolve the routines, find the folders (one question to the memory
      manager) and read the running system's version (two registry reads);
    * reads a module's version resource only through ranges confirmed
      readable, never allocates, and uses under 2 KB of stack;
    * reads the registry with ntdll's own routines and keeps no answer it
      could not read.
===========================================================================*/
#include "exversion_private.h"

__declspec(dllimport) BOOL WINAPI DisableThreadLibraryCalls(HMODULE module);
__declspec(dllimport) void WINAPI SetLastError(DWORD errorCode);

#define DLL_PROCESS_ATTACH_REASON  1

/* The Windows 2000 routines' signatures. */
typedef DWORD (WINAPI *EXV_GET_VERSION)(void);
typedef BOOL  (WINAPI *EXV_GET_VERSION_EX_W)(EXV_OSVERSIONINFOEXW *information);
typedef BOOL  (WINAPI *EXV_GET_VERSION_EX_A)(EXV_OSVERSIONINFOEXA *information);
typedef BOOL  (WINAPI *EXV_VERIFY_VERSION_INFO_W)(EXV_OSVERSIONINFOEXW *requested, DWORD typeMask,
                                                  ULONGLONG conditionMask);
typedef BOOL  (WINAPI *EXV_VERIFY_VERSION_INFO_A)(EXV_OSVERSIONINFOEXA *requested, DWORD typeMask,
                                                  ULONGLONG conditionMask);

/*===========================================================================
  Windows XP's version, as the asking module is to see it.
===========================================================================*/

/* "Service Pack <n>" (the text Windows stores, untranslated, on every
   language), or an empty text for no service pack. */
static void ExvServicePackText(USHORT servicePack, WCHAR text[128])
{
    static const WCHAR prefix[] = { 'S','e','r','v','i','c','e',' ','P','a','c','k',' ', 0 };
    WCHAR reversed[6];
    int   position = 0, digits = 0;
    ULONG value = servicePack;

    if (servicePack == 0) {
        text[0] = 0;
        return;
    }
    while (prefix[position] != 0) {
        text[position] = prefix[position];
        position++;
    }
    do {
        reversed[digits++] = (WCHAR)('0' + value % 10u);
        value /= 10u;
    } while (value != 0);
    while (digits > 0) text[position++] = reversed[--digits];
    text[position] = 0;
}

/* Give an OSVERSIONINFO(EX)W the answer's version -- the module policy's or
   the running system's: its numbers and service-pack text (the platform,
   suite and product type stay the machine's). */
static void ExvApplyGivenVersion(const EXC_VERSION *version, EXV_OSVERSIONINFOEXW *information,
                                 BOOL extended)
{
    information->dwMajorVersion = version->major;
    information->dwMinorVersion = version->minor;
    information->dwBuildNumber  = version->build;
    ExvServicePackText(version->servicePack, information->szCSDVersion);
    if (extended) {
        information->wServicePackMajor = version->servicePack;
        information->wServicePackMinor = 0;
    }
}

/* Windows XP's GetVersionExW, for an answer that is not Windows 2000's. */
static BOOL ExvXpGetVersionExW(const EXV_ANSWER *answer, EXV_OSVERSIONINFOEXW *information)
{
    EXV_GET_VERSION_EX_W windows2000GetVersionExW;
    DWORD                size = information->dwOSVersionInfoSize;
    BOOL                 extended = (size == EXV_OSVERSIONINFOEXW_SIZE);
    /* The caller's service-pack text buffer as it came: Windows XP writes only
       its text and the terminator into it, and the given text must land on
       these bytes, not on the ones Windows 2000's function copied from the
       PEB (a shorter text would leave theirs behind its terminator). */
    WCHAR                callersText[sizeof(information->szCSDVersion) / sizeof(WCHAR)];
    ULONG                i;

    if (size != EXV_OSVERSIONINFOEXW_SIZE && size != EXV_OSVERSIONINFOW_SIZE) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    windows2000GetVersionExW = (EXV_GET_VERSION_EX_W)ExvNative(ExvNativeGetVersionExW);
    if (windows2000GetVersionExW == NULL) {
        SetLastError(EXV_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    for (i = 0; i < sizeof(callersText) / sizeof(WCHAR); i++) callersText[i] = information->szCSDVersion[i];
    /* Windows XP writes an empty text when the system has none; Windows 2000
       copies a text only when there is one. */
    information->szCSDVersion[0] = 0;
    if (!windows2000GetVersionExW(information)) return FALSE;

    if (ExvAnswerGivesItsVersion(answer)) {
        for (i = 0; i < sizeof(callersText) / sizeof(WCHAR); i++) information->szCSDVersion[i] = callersText[i];
        ExvApplyGivenVersion(&answer->givenVersion, information, extended);
    }
    if (extended) ExvHideTerminalSuiteOnWorkstation(information);
    return TRUE;
}

/* Windows XP's GetVersionExA, for an answer that is not Windows 2000's. */
static BOOL ExvXpGetVersionExA(const EXV_ANSWER *answer, EXV_OSVERSIONINFOEXA *information)
{
    const EXV_NTDLL_ROUTINES *ntdll = ExvNtdll();
    EXV_OSVERSIONINFOEXW      wide;
    EXV_UNICODE_STRING        wideText;
    EXV_ANSI_STRING           ansiText;
    DWORD                     size = information->dwOSVersionInfoSize;

    if (size != EXV_OSVERSIONINFOEXA_SIZE && size != EXV_OSVERSIONINFOA_SIZE) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (ntdll->RtlInitUnicodeString == NULL || ntdll->RtlUnicodeStringToAnsiString == NULL) {
        SetLastError(EXV_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    wide.dwOSVersionInfoSize = EXV_OSVERSIONINFOEXW_SIZE;
    if (!ExvXpGetVersionExW(answer, &wide)) return FALSE;

    information->dwMajorVersion = wide.dwMajorVersion;
    information->dwMinorVersion = wide.dwMinorVersion;
    information->dwBuildNumber  = wide.dwBuildNumber;
    information->dwPlatformId   = wide.dwPlatformId;
    if (size == EXV_OSVERSIONINFOEXA_SIZE) {
        information->wServicePackMajor = wide.wServicePackMajor;
        information->wServicePackMinor = wide.wServicePackMinor;
        information->wSuiteMask        = wide.wSuiteMask;
        information->wProductType      = wide.wProductType;
        information->wReserved         = wide.wReserved;
    }

    ansiText.Length        = 0;
    ansiText.MaximumLength = (USHORT)sizeof(information->szCSDVersion);
    ansiText.Buffer        = information->szCSDVersion;
    ntdll->RtlInitUnicodeString(&wideText, wide.szCSDVersion);
    return ntdll->RtlUnicodeStringToAnsiString(&ansiText, &wideText, FALSE) >= 0;
}

/* The version a VerifyVersionInfo request is judged against, as Windows XP's
   RtlGetVersion reports it to RtlVerifyVersionInfo. */
static NTSTATUS ExvVersionToVerifyAgainst(const EXV_ANSWER *answer, EXV_OSVERSIONINFOEXW *current)
{
    const EXV_NTDLL_ROUTINES *ntdll = ExvNtdll();
    NTSTATUS status;
    ULONG    i;

    for (i = 0; i < sizeof(*current); i++) ((BYTE *)current)[i] = 0;
    current->dwOSVersionInfoSize = EXV_OSVERSIONINFOEXW_SIZE;
    status = ntdll->RtlGetVersion(current);
    if (status != EXV_STATUS_SUCCESS) return status;

    if (ExvAnswerGivesItsVersion(answer))
        ExvApplyGivenVersion(&answer->givenVersion, current, TRUE);
    ExvHideTerminalSuiteOnWorkstation(current);
    return EXV_STATUS_SUCCESS;
}

/* Windows XP's VerifyVersionInfoW, for an answer that is not Windows 2000's. */
static BOOL ExvXpVerifyVersionInfoW(const EXV_ANSWER *answer, EXV_OSVERSIONINFOEXW *requested,
                                    DWORD typeMask, ULONGLONG conditionMask)
{
    EXV_OSVERSIONINFOEXW current;
    NTSTATUS             status;
    DWORD                errorToSet;
    BOOL                 result;

    if (ExvNtdll()->RtlGetVersion == NULL) {
        /* cannot happen (Windows 2000's ntdll exports it): answer as Windows 2000 */
        EXV_VERIFY_VERSION_INFO_W windows2000Verify =
            (EXV_VERIFY_VERSION_INFO_W)ExvNative(ExvNativeVerifyVersionInfoW);
        if (windows2000Verify == NULL) {
            SetLastError(EXV_ERROR_PROC_NOT_FOUND);
            return FALSE;
        }
        return windows2000Verify(requested, typeMask, conditionMask);
    }

    /* RtlVerifyVersionInfo refuses an empty type mask before it reads the
       version, and answers with RtlGetVersion's status should that fail. */
    if (typeMask == 0) {
        status = EXV_STATUS_INVALID_PARAMETER;
    } else {
        status = ExvVersionToVerifyAgainst(answer, &current);
        if (status == EXV_STATUS_SUCCESS)
            status = ExvVerifyVersionInfo(requested, typeMask, conditionMask, &current);
    }
    result = ExvVerifyResult(status, &errorToSet);
    if (errorToSet != 0) SetLastError(errorToSet);
    return result;
}

/*===========================================================================
  The five functions kernel32 forwards here. Each first decides, from the
  address its call returns to, how the call is answered.
===========================================================================*/

DWORD WINAPI ExVersionGetVersion(void)
{
    EXV_ANSWER      answer;
    EXV_GET_VERSION windows2000GetVersion;

    ExvDecideAnswer(__builtin_return_address(0), &answer);
    if (ExvAnswerGivesItsVersion(&answer))
        return ExvPackVersion(answer.givenVersion.major, answer.givenVersion.minor,
                              answer.givenVersion.build, ExvProgramPlatformId());

    /* Windows 2000's GetVersion and Windows XP's pack the same PEB fields the
       same way, so a program given another version gets it from either. */
    windows2000GetVersion = (EXV_GET_VERSION)ExvNative(ExvNativeGetVersion);
    if (windows2000GetVersion != NULL) return windows2000GetVersion();
    return ExvProgramPackedVersion();
}

BOOL WINAPI ExVersionGetVersionExW(EXV_OSVERSIONINFOEXW *information)
{
    EXV_ANSWER answer;

    ExvDecideAnswer(__builtin_return_address(0), &answer);
    if (answer.kind == ExvAnswerWindows2000) {
        EXV_GET_VERSION_EX_W windows2000GetVersionExW =
            (EXV_GET_VERSION_EX_W)ExvNative(ExvNativeGetVersionExW);
        if (windows2000GetVersionExW == NULL) {
            SetLastError(EXV_ERROR_PROC_NOT_FOUND);
            return FALSE;
        }
        return windows2000GetVersionExW(information);
    }
    return ExvXpGetVersionExW(&answer, information);
}

BOOL WINAPI ExVersionGetVersionExA(EXV_OSVERSIONINFOEXA *information)
{
    EXV_ANSWER answer;

    ExvDecideAnswer(__builtin_return_address(0), &answer);
    if (answer.kind == ExvAnswerWindows2000) {
        EXV_GET_VERSION_EX_A windows2000GetVersionExA =
            (EXV_GET_VERSION_EX_A)ExvNative(ExvNativeGetVersionExA);
        if (windows2000GetVersionExA == NULL) {
            SetLastError(EXV_ERROR_PROC_NOT_FOUND);
            return FALSE;
        }
        return windows2000GetVersionExA(information);
    }
    return ExvXpGetVersionExA(&answer, information);
}

BOOL WINAPI ExVersionVerifyVersionInfoW(EXV_OSVERSIONINFOEXW *requested, DWORD typeMask,
                                        ULONGLONG conditionMask)
{
    EXV_ANSWER answer;

    ExvDecideAnswer(__builtin_return_address(0), &answer);
    if (answer.kind == ExvAnswerWindows2000) {
        EXV_VERIFY_VERSION_INFO_W windows2000Verify =
            (EXV_VERIFY_VERSION_INFO_W)ExvNative(ExvNativeVerifyVersionInfoW);
        if (windows2000Verify == NULL) {
            SetLastError(EXV_ERROR_PROC_NOT_FOUND);
            return FALSE;
        }
        return windows2000Verify(requested, typeMask, conditionMask);
    }
    return ExvXpVerifyVersionInfoW(&answer, requested, typeMask, conditionMask);
}

BOOL WINAPI ExVersionVerifyVersionInfoA(EXV_OSVERSIONINFOEXA *requested, DWORD typeMask,
                                        ULONGLONG conditionMask)
{
    EXV_ANSWER           answer;
    EXV_OSVERSIONINFOEXW wide;

    ExvDecideAnswer(__builtin_return_address(0), &answer);
    if (answer.kind == ExvAnswerWindows2000) {
        EXV_VERIFY_VERSION_INFO_A windows2000Verify =
            (EXV_VERIFY_VERSION_INFO_A)ExvNative(ExvNativeVerifyVersionInfoA);
        if (windows2000Verify == NULL) {
            SetLastError(EXV_ERROR_PROC_NOT_FOUND);
            return FALSE;
        }
        return windows2000Verify(requested, typeMask, conditionMask);
    }

    /* Windows XP copies the members -- not the text -- into an
       OSVERSIONINFOEXW and asks VerifyVersionInfoW. */
    wide.dwOSVersionInfoSize = EXV_OSVERSIONINFOEXW_SIZE;
    wide.dwMajorVersion      = requested->dwMajorVersion;
    wide.dwMinorVersion      = requested->dwMinorVersion;
    wide.dwBuildNumber       = requested->dwBuildNumber;
    wide.dwPlatformId        = requested->dwPlatformId;
    wide.szCSDVersion[0]     = 0;
    wide.wServicePackMajor   = requested->wServicePackMajor;
    wide.wServicePackMinor   = requested->wServicePackMinor;
    wide.wSuiteMask          = requested->wSuiteMask;
    wide.wProductType        = requested->wProductType;
    wide.wReserved           = requested->wReserved;
    return ExvXpVerifyVersionInfoW(&answer, &wide, typeMask, conditionMask);
}

/*===========================================================================
  Module entry point: look the Windows 2000 routines up once, under the
  loader lock; nothing else (and no per-thread work).
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH_REASON) {
        DisableThreadLibraryCalls((HMODULE)instance);
        ExvResolveNativeRoutines();
        ExvFindWindowsFolders();        /* the system directory and the side-by-side store */
        /* The running system's version, read and kept now: ExVersion
           initialises before ExCompat in every process (ExCompat imports
           kernel32's version functions, which load ExVersion first), and in
           a presented process ExCompat later presents the registry's record
           of the service pack, which a later read would get (exc_registry
           version.c). */
        {
            EXC_VERSION runningSystem;
            (void)ExvRunningSystemVersion(&runningSystem);
        }
    }
    return TRUE;
}
