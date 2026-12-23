/*===========================================================================
  exsetup_infsection.c -- Windows XP's SetupInstallFromInfSectionW / A: an
                          INF install section's operations with Windows XP's
                          flags.

  WHY
  ---
  Windows XP added two flags to SetupInstallFromInfSection and made
  SPINST_ALL include the first:
    SPINST_COPYINF (0x200)               the section's CopyINF directives:
                                         each INF named is copied into the
                                         system's INF folder;
    SPINST_REGISTERCALLBACKAWARE (0x80000)
                                         the caller's callback is told about
                                         each RegisterDlls / UnregisterDlls
                                         entry.
  A program built with Windows XP's headers passes SPINST_ALL as 0x3FF;
  Windows 2000's setupapi (5.0.2195.6622, the routine at 778C2B98) accepts
  only 0x1FF and refuses the call with ERROR_INVALID_FLAGS, having done
  nothing. Kaspersky Anti-Virus 2019's driver installer (drvins32.dll, its
  reg_inf step) installs klif.inf's DefaultInstall section so --
  SetupInstallFromInfSectionW(NULL, inf, section, 0x3FF, HKEY_CLASSES_ROOT,
  path, SP_COPY_NEWER, callback, ...) -- and the product's installation
  stopped there (kl-install log: "SetupInstallFromInfSection() failed with
  error 0x3ec", MSI error 1603).

  WHAT WINDOWS XP DOES (setupapi 5.1.2600.5512, _SetupInstallFromInfSection
  7797F709, read with REA's Ghidra)
  ---------------------------------
  The flags are refused (ERROR_INVALID_FLAGS) when a bit outside 0x3FF |
  SPINST_SINGLESECTION | SPINST_LOGCONFIG_IS_FORCED |
  SPINST_LOGCONFIGS_ARE_OVERRIDES | SPINST_REGISTERCALLBACKAWARE is set
  (mask 0xFFF0FC00), when SPINST_SINGLESECTION comes with anything but
  SPINST_LOGCONFIG, or when both log-configuration modes are asked for. Then,
  in this order: the log configurations, the INI files, the registry and the
  bit-registry entries, INI-to-registry, the DLL registration and
  unregistration (callback-aware when the flag says so), the profile items,
  the CopyINF directives (SPINST_COPYINF: pSetupCopyRelatedInfs 77951221) --
  and last the files. Windows 2000 does the same operations in the same
  order, without the CopyINF step.

  pSetupCopyRelatedInfs(Inf, NULL, Section, SPOST_PATH, NULL): for an INF
  that does not lie in a folder of the INF search path
  (pSetupInfIsFromOemLocation), every field of every CopyINF line of the
  section names an INF next to it -- the field put in place of the INF's own
  file name, made a full path -- copied in with SetupCopyOEMInfW(path, NULL,
  SPOST_PATH, 0, NULL, 0, NULL, NULL). A copy that fails is written to
  setupapi.log and does not fail the section; the step answers NO_ERROR
  (ERROR_INVALID_PARAMETER without an INF or a section name,
  ERROR_INVALID_HANDLE when the INF cannot be locked).

  HOW
  ---
  The augmented setupapi repoints both names at ExSetup and keeps Windows
  2000's originals at ordinal-only aliases (EXSETUP_ORIGINAL_INSTALL_FROM_
  INF_SECTION_W / _A). Flags Windows 2000 itself accepts go to the original as
  they are, and so do flags Windows XP refuses: Windows 2000 refuses them too,
  with the same error, and logs the section as Windows XP does. With
  SPINST_COPYINF the section is installed in Windows XP's order: the original
  is asked for every operation before the files, then the CopyINF directives
  are copied in, then the original installs the files -- the same calls
  Windows 2000's routine makes, two of them instead of one. The CopyINF step
  is Windows XP's, over Windows 2000's public INF functions and its own
  InfIsFromOemLocation (the routine Windows XP renamed
  pSetupInfIsFromOemLocation, the same test).

  SPINST_REGISTERCALLBACKAWARE alone changes nothing in Windows XP either and
  is taken out. With the DLL registration or unregistration it asks for
  Windows XP's callback-aware registration (pSetupProcessRegSvrSection: the
  callback told of each entry before and after, its answer obeyed), which is
  not ported: the call then gets Windows 2000's answer, ERROR_INVALID_FLAGS
  (DEFERRED_LOWLEVEL.md B34).

  Not reproduced: the setupapi.log lines of the CopyINF step (Windows XP's
  logging is internal to setupapi; ExSetup writes none, as in
  exsetup_oeminf.c).
===========================================================================*/
#include "exsetup_private.h"

/* SetupInstallFromInfSection's flags (setupapi.h, Windows XP's values). */
#define EXS_SPINST_LOGCONFIG                0x00000001u
#define EXS_SPINST_FILES                    0x00000010u
#define EXS_SPINST_REGSVR                   0x00000040u
#define EXS_SPINST_UNREGSVR                 0x00000080u
#define EXS_SPINST_COPYINF                  0x00000200u
#define EXS_SPINST_ALL_XP                   0x000003FFu
#define EXS_SPINST_SINGLESECTION            0x00010000u
#define EXS_SPINST_LOGCONFIG_IS_FORCED      0x00020000u
#define EXS_SPINST_LOGCONFIGS_ARE_OVERRIDES 0x00040000u
#define EXS_SPINST_REGISTERCALLBACKAWARE    0x00080000u
/* What Windows XP refuses (_SetupInstallFromInfSection's first test). */
#define EXS_SPINST_INVALID_XP               0xFFF0FC00u
/* The flags only Windows XP knows; Windows 2000 refuses each. */
#define EXS_SPINST_XP_ONLY                  (EXS_SPINST_COPYINF | EXS_SPINST_REGISTERCALLBACKAWARE)

#define EXS_SPOST_PATH                      1u          /* SetupCopyOEMInf's media type */

/* INFCONTEXT (setupapi.h). */
typedef struct _EXS_INF_CONTEXT {
    PVOID Inf;
    PVOID CurrentInf;
    UINT  Section;
    UINT  Line;
} EXS_INF_CONTEXT;

typedef BOOL (WINAPI *EXS_INSTALL_FROM_INF_SECTION_W)(HANDLE owner, PVOID inf, PCWSTR sectionName, UINT flags,
                                                      EXS_HKEY relativeKeyRoot, PCWSTR sourceRootPath,
                                                      UINT copyFlags, PVOID msgHandler, PVOID context,
                                                      HANDLE deviceInfoSet, PVOID deviceInfoData);
typedef BOOL (WINAPI *EXS_INSTALL_FROM_INF_SECTION_A)(HANDLE owner, PVOID inf, PCSTR sectionName, UINT flags,
                                                      EXS_HKEY relativeKeyRoot, PCSTR sourceRootPath,
                                                      UINT copyFlags, PVOID msgHandler, PVOID context,
                                                      HANDLE deviceInfoSet, PVOID deviceInfoData);

/* Windows 2000's setupapi (build/setupapi.def). */
__declspec(dllimport) BOOL WINAPI SetupFindFirstLineW(PVOID inf, PCWSTR section, PCWSTR key,
                                                     EXS_INF_CONTEXT *context);
__declspec(dllimport) BOOL WINAPI SetupFindNextMatchLineW(EXS_INF_CONTEXT *contextIn, PCWSTR key,
                                                         EXS_INF_CONTEXT *contextOut);
__declspec(dllimport) DWORD WINAPI SetupGetFieldCount(EXS_INF_CONTEXT *context);
__declspec(dllimport) BOOL WINAPI SetupGetStringFieldW(EXS_INF_CONTEXT *context, DWORD fieldIndex,
                                                      PWSTR returnBuffer, DWORD returnBufferSize,
                                                      DWORD *requiredSize);
__declspec(dllimport) BOOL WINAPI SetupCopyOEMInfW(PCWSTR sourceInfFileName, PCWSTR oemSourceMediaLocation,
                                                  DWORD oemSourceMediaType, DWORD copyStyle,
                                                  PWSTR destinationInfFileName, DWORD destinationInfFileNameSize,
                                                  DWORD *requiredSize, PWSTR *destinationInfFileNameComponent);

BOOL WINAPI ExSetupSetupInstallFromInfSectionW(HANDLE owner, PVOID inf, PCWSTR sectionName, UINT flags,
                                               EXS_HKEY relativeKeyRoot, PCWSTR sourceRootPath, UINT copyFlags,
                                               PVOID msgHandler, PVOID context, HANDLE deviceInfoSet,
                                               PVOID deviceInfoData);
BOOL WINAPI ExSetupSetupInstallFromInfSectionA(HANDLE owner, PVOID inf, PCSTR sectionName, UINT flags,
                                               EXS_HKEY relativeKeyRoot, PCSTR sourceRootPath, UINT copyFlags,
                                               PVOID msgHandler, PVOID context, HANDLE deviceInfoSet,
                                               PVOID deviceInfoData);

/*---------------------------------------------------------------------------
  Windows 2000's originals (exsetup.c, ExSetupOriginalRoutine).
---------------------------------------------------------------------------*/
static EXS_INSTALL_FROM_INF_SECTION_W OriginalInstallFromInfSectionW(void)
{
    static FARPROC volatile cache;
    return (EXS_INSTALL_FROM_INF_SECTION_W)ExSetupOriginalRoutine(
        &cache, EXSETUP_ORIGINAL_INSTALL_FROM_INF_SECTION_W, "SetupInstallFromInfSectionW",
        (FARPROC)ExSetupSetupInstallFromInfSectionW);
}

static EXS_INSTALL_FROM_INF_SECTION_A OriginalInstallFromInfSectionA(void)
{
    static FARPROC volatile cache;
    return (EXS_INSTALL_FROM_INF_SECTION_A)ExSetupOriginalRoutine(
        &cache, EXSETUP_ORIGINAL_INSTALL_FROM_INF_SECTION_A, "SetupInstallFromInfSectionA",
        (FARPROC)ExSetupSetupInstallFromInfSectionA);
}

/*---------------------------------------------------------------------------
  Windows XP's rules.
---------------------------------------------------------------------------*/
/* Whether Windows XP accepts `flags` (_SetupInstallFromInfSection's tests). */
static BOOL FlagsWindowsXpAccepts(UINT flags)
{
    if (flags & EXS_SPINST_INVALID_XP) return FALSE;
    if ((flags & EXS_SPINST_SINGLESECTION) && (flags & EXS_SPINST_ALL_XP) != EXS_SPINST_LOGCONFIG) return FALSE;
    if ((flags & (EXS_SPINST_LOGCONFIG_IS_FORCED | EXS_SPINST_LOGCONFIGS_ARE_OVERRIDES)) ==
        (EXS_SPINST_LOGCONFIG_IS_FORCED | EXS_SPINST_LOGCONFIGS_ARE_OVERRIDES))
        return FALSE;
    return TRUE;
}

/* Whether Windows 2000's routine is the whole answer for `flags`: it accepts
   them, or Windows XP refuses them as well (the same error, the section
   logged the same way), or they ask for the callback-aware registration this
   module does not port (Windows 2000's answer, see the file's comment). */
static BOOL OriginalAnswersAlone(UINT flags)
{
    if ((flags & EXS_SPINST_XP_ONLY) == 0) return TRUE;
    if (!FlagsWindowsXpAccepts(flags)) return TRUE;
    if ((flags & EXS_SPINST_REGISTERCALLBACKAWARE) && (flags & (EXS_SPINST_REGSVR | EXS_SPINST_UNREGSVR)))
        return TRUE;
    return FALSE;
}

/* Windows XP's pSetupCopyRelatedInfs(inf, NULL, section, SPOST_PATH, NULL):
   the INFs the section's CopyINF directives name, copied into the INF
   folder. NO_ERROR, or the error that kept the step from starting. */
static DWORD CopyRelatedInfs(PVOID inf, PCWSTR sectionName)
{
    static const WCHAR copyInfKey[] = L"CopyINF";
    WCHAR infPath[EXS_MAX_PATH], relatedPath[EXS_MAX_PATH];
    EXS_INF_CONTEXT line;
    PVOID information;
    PWSTR title;
    DWORD fieldCount, field, titleCapacity;

    if (inf == NULL || sectionName == NULL) return EXS_ERROR_INVALID_PARAMETER;

    /* The INF's own path: Windows XP reads it from the loaded INF; the
       public way is its INF information, file 0. */
    information = ExSetupInfInformationFor(inf, EXS_INFINFO_INF_SPEC_IS_HINF);
    if (information == NULL) return EXS_ERROR_INVALID_HANDLE;
    if (!SetupQueryInfFileInformationW(information, 0, infPath, EXS_MAX_PATH, NULL)) {
        MyFree(information);
        return EXS_ERROR_INVALID_HANDLE;
    }
    MyFree(information);

    /* Only an INF from outside the INF search path brings INFs along. */
    if (!InfIsFromOemLocation(infPath, FALSE)) return EXS_NO_ERROR;
    title = (PWSTR)MyGetFileTitle(infPath);
    if (title == NULL) return EXS_NO_ERROR;
    titleCapacity = EXS_MAX_PATH - (DWORD)(title - infPath);

    if (!SetupFindFirstLineW(inf, sectionName, copyInfKey, &line)) return EXS_NO_ERROR;
    do {
        fieldCount = SetupGetFieldCount(&line);
        for (field = 1; field <= fieldCount; field++) {
            /* The field in place of the INF's own file name, made a full path. */
            if (!SetupGetStringFieldW(&line, field, title, titleCapacity, NULL)) continue;
            if (GetFullPathNameW(infPath, EXS_MAX_PATH, relatedPath, NULL) == 0) continue;
            /* A failed copy is only logged by Windows XP; the section goes on. */
            SetupCopyOEMInfW(relatedPath, NULL, EXS_SPOST_PATH, 0, NULL, 0, NULL, NULL);
        }
    } while (SetupFindNextMatchLineW(&line, copyInfKey, &line));
    return EXS_NO_ERROR;
}

/*---------------------------------------------------------------------------
  The two forms.
---------------------------------------------------------------------------*/
BOOL WINAPI ExSetupSetupInstallFromInfSectionW(HANDLE owner, PVOID inf, PCWSTR sectionName, UINT flags,
                                               EXS_HKEY relativeKeyRoot, PCWSTR sourceRootPath, UINT copyFlags,
                                               PVOID msgHandler, PVOID context, HANDLE deviceInfoSet,
                                               PVOID deviceInfoData)
{
    EXS_INSTALL_FROM_INF_SECTION_W original = OriginalInstallFromInfSectionW();
    UINT operations = flags & ~EXS_SPINST_XP_ONLY;
    DWORD error;

    if (original == NULL) {
        SetLastError(EXS_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    if (OriginalAnswersAlone(flags))
        return original(owner, inf, sectionName, flags, relativeKeyRoot, sourceRootPath, copyFlags, msgHandler,
                        context, deviceInfoSet, deviceInfoData);

    /* Windows XP's order: every operation before the files, the CopyINF
       directives, the files. */
    if ((operations & ~EXS_SPINST_FILES) != 0 &&
        !original(owner, inf, sectionName, operations & ~EXS_SPINST_FILES, relativeKeyRoot, sourceRootPath,
                  copyFlags, msgHandler, context, deviceInfoSet, deviceInfoData))
        return FALSE;
    if (flags & EXS_SPINST_COPYINF) {
        error = CopyRelatedInfs(inf, sectionName);
        if (error != EXS_NO_ERROR) {
            SetLastError(error);
            return FALSE;
        }
    }
    if (operations & EXS_SPINST_FILES)
        return original(owner, inf, sectionName, EXS_SPINST_FILES, relativeKeyRoot, sourceRootPath, copyFlags,
                        msgHandler, context, deviceInfoSet, deviceInfoData);
    SetLastError(EXS_NO_ERROR);
    return TRUE;
}

BOOL WINAPI ExSetupSetupInstallFromInfSectionA(HANDLE owner, PVOID inf, PCSTR sectionName, UINT flags,
                                               EXS_HKEY relativeKeyRoot, PCSTR sourceRootPath, UINT copyFlags,
                                               PVOID msgHandler, PVOID context, HANDLE deviceInfoSet,
                                               PVOID deviceInfoData)
{
    EXS_INSTALL_FROM_INF_SECTION_A original = OriginalInstallFromInfSectionA();
    UINT operations = flags & ~EXS_SPINST_XP_ONLY;
    PWSTR wideSectionName = NULL;
    DWORD error;

    if (original == NULL) {
        SetLastError(EXS_ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    if (OriginalAnswersAlone(flags))
        return original(owner, inf, sectionName, flags, relativeKeyRoot, sourceRootPath, copyFlags, msgHandler,
                        context, deviceInfoSet, deviceInfoData);

    /* Windows XP converts the ANSI section name once, up front
       (pSetupCaptureAndConvertAnsiArg, the system's ANSI code page), and the
       ANSI callback is thunked inside Windows 2000's routine, as before. */
    if (sectionName != NULL) {
        error = CaptureAndConvertAnsiArg(sectionName, &wideSectionName);
        if (error != EXS_NO_ERROR) {
            SetLastError(error);
            return FALSE;
        }
    }
    if ((operations & ~EXS_SPINST_FILES) != 0 &&
        !original(owner, inf, sectionName, operations & ~EXS_SPINST_FILES, relativeKeyRoot, sourceRootPath,
                  copyFlags, msgHandler, context, deviceInfoSet, deviceInfoData)) {
        error = GetLastError();
        if (wideSectionName != NULL) MyFree(wideSectionName);
        SetLastError(error);
        return FALSE;
    }
    if (flags & EXS_SPINST_COPYINF) {
        error = CopyRelatedInfs(inf, wideSectionName);
        if (error != EXS_NO_ERROR) {
            if (wideSectionName != NULL) MyFree(wideSectionName);
            SetLastError(error);
            return FALSE;
        }
    }
    if (wideSectionName != NULL) MyFree(wideSectionName);
    if (operations & EXS_SPINST_FILES)
        return original(owner, inf, sectionName, EXS_SPINST_FILES, relativeKeyRoot, sourceRootPath, copyFlags,
                        msgHandler, context, deviceInfoSet, deviceInfoData);
    SetLastError(EXS_NO_ERROR);
    return TRUE;
}
