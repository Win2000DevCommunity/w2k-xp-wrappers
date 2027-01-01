/*===========================================================================
  exsetup.c -- ExSetup.dll, the setupapi.dll extension module of ExWrapper.

  Windows XP SP3's setupapi (5.1.2600.5512) exports about ninety functions
  Windows 2000's (5.0.2195.6622) does not. Most of them are not new:
  Windows XP renamed some fifty of Windows 2000's private exports with a
  "pSetup" prefix (StringTableInitialize -> pSetupStringTableInitialize,
  MyMalloc -> pSetupMalloc, MyGetFileTitle -> pSetupGetFileTitle, ...). Each
  such pair was compared function by function against Windows XP's code (read
  with Microsoft's symbols): the same calls, constants, data layouts and
  argument bytes, only the compiler differs. The augmented setupapi therefore
  exports Windows XP's name as a second name of Windows 2000's own function
  ("synonym" in the system DLL recipe; tools/augment_sysrepl_office.py,
  SYNONYMS) -- nothing of it lives here, and the family stays one allocator
  and one string table implementation, as on Windows XP.

  This module holds the functions whose CODE Windows XP changed or added,
  each brought from Windows XP SP3's setupapi (addresses are that build's):

    exsetup.c          pSetupModifyGlobalFlags (7792F4D8), pSetupSetGlobalFlags
                       on it (7792F4C0: setupapi's own name, repointed here --
                       Windows XP pins the embedded bits) and the
                       non-interactive switch, SetupGetNonInteractiveMode
                       (77967780) / SetupSetNonInteractiveMode (779677F5);
                       pSetupIsUserAdmin (7792F59A), the administrator test by
                       access check;
    exsetup_catalog.c  pSetupVerifyCatalogFile (7797307C) and
                       pSetupInstallCatalog (77972E61): the driver-catalog
                       verification and installation that obey setupapi's
                       global flags;
    exsetup_policy.c   pSetupGetRealSystemTime (779890B1): Windows XP's
                       driver-signing policy channel;
    exsetup_actualsection.c
                       SetupDiGetActualSectionToInstallExW / A (7794B3CD,
                       7794EC92): an install section's form for a system;
    exsetup_infmodels.c, exsetup_infview.c
                       Windows XP's choice of a manufacturer's models section
                       (GetDecoratedModelsSection, 779669AA), for the search for
                       drivers of Windows 2000's setupapi;
    exsetup_registration.c
                       pSetupInstallRegisterUnregisterDlls (7797DB2D): the
                       modules an install section registers and unregisters, and
                       the notices about them;
    exsetup_oeminf.c, exsetup_infsection.c, exsetup_computertype.c
                       (their own headers).

  They work on Windows 2000's setupapi itself: its global flags word (read
  through its own pSetupGetGlobalFlags and stored through its original
  pSetupSetGlobalFlags; every Windows 2000 setupapi function consults that
  word, so a flag set here changes how Windows 2000's setupapi behaves) and
  its allocator. Nothing depends on the system's
  language: no text is compared, no path is assumed (system folders come from
  the system).
===========================================================================*/
#include "exsetup_private.h"
#include "exsetup_registration.h"

/* DRIVER_ACTION_VERIFY {F750E6C3-38EE-11D1-85E5-00C04FC295EE} (Windows XP's
   setupapi: DriverVerifyGuid, 7799EA30). */
const EXS_GUID g_exsDriverVerifyGuid =
    { 0xF750E6C3, 0x38EE, 0x11D1, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

/*===========================================================================
  Windows 2000's originals of the names the augmented setupapi repoints here.
===========================================================================*/
/*
 * The augmented setupapi repoints some of its own names at ExSetup and keeps
 * each original at an ordinal-only alias (EXSETUP_FIRST_ALIAS_ORDINAL + N); a
 * setupapi without the alias was not augmented, and its name is then the
 * original itself. The name leads back to ExSetup only in a setupapi
 * repointed without its alias, which the installer never writes: ExSetup
 * never calls itself (NULL then). Resolved once into *cache (every thread
 * finds the same address).
 */
FARPROC ExSetupOriginalRoutine(FARPROC volatile *cache, ULONG aliasOrdinal, PCSTR name, FARPROC ownEntry)
{
    static const WCHAR setupapiName[] = L"setupapi.dll";
    FARPROC routine = *cache;
    HMODULE setupapi;
    if (routine != NULL) return routine;
    setupapi = GetModuleHandleW(setupapiName);                  /* loaded: ExSetup imports it */
    routine = GetProcAddress(setupapi, (PCSTR)(ULONG_PTR)aliasOrdinal);
    if (routine == NULL) routine = GetProcAddress(setupapi, name);
    if (routine == ownEntry) routine = NULL;
    if (routine != NULL) *cache = routine;
    return routine;
}

/*===========================================================================
  setupapi's global flags.
===========================================================================*/
typedef VOID (WINAPI *EXS_SET_GLOBAL_FLAGS)(DWORD flags);

VOID WINAPI ExSetuppSetupSetGlobalFlags(DWORD flags);

/* Store the flags word through Windows 2000's own pSetupSetGlobalFlags, the
   original the augmented setupapi keeps at EXSETUP_ORIGINAL_SET_GLOBAL_FLAGS. */
VOID ExSetupStoreGlobalFlags(DWORD flags)
{
    static FARPROC volatile originalSetGlobalFlags;
    EXS_SET_GLOBAL_FLAGS routine = (EXS_SET_GLOBAL_FLAGS)ExSetupOriginalRoutine(
        &originalSetGlobalFlags, EXSETUP_ORIGINAL_SET_GLOBAL_FLAGS, "pSetupSetGlobalFlags",
        (FARPROC)ExSetuppSetupSetGlobalFlags);
    if (routine != NULL) routine(flags);
}

/*
 * pSetupModifyGlobalFlags -- set the bits of `flagsToChange` in setupapi's
 * global flags word to their values in `newValues`; the other bits stay.
 *
 * Windows XP's code: the bits its process pins are taken out of the mask
 * first (GlobalSetupFlagsOverride: the embedded bits from the start, see
 * EXS_PINNED_GLOBAL_FLAGS; NONINTERACTIVE as well in a process without an
 * interactive window station, and UNATTENDED_SETUP while driver prompts are
 * suppressed, both pinned ON when setupapi loads); when INF verification is
 * switched back on it reads the driver-signing policy seed again; then
 *     flags = (flags & ~mask) | (newValues & mask).
 * On Windows 2000 the embedded bits are pinned the same way. The two pins
 * Windows XP adds while loading have no counterpart: Windows 2000's setupapi
 * turns neither bit on when it loads, so there is no state to keep. ExSetup's
 * policy channel reads the seed at each request (exsetup_policy.c).
 */
VOID WINAPI ExSetuppSetupModifyGlobalFlags(DWORD flagsToChange, DWORD newValues)
{
    DWORD currentFlags = pSetupGetGlobalFlags();
    flagsToChange &= ~EXS_PINNED_GLOBAL_FLAGS;
    ExSetupStoreGlobalFlags((currentFlags & ~flagsToChange) | (newValues & flagsToChange));
}

/*
 * pSetupSetGlobalFlags -- replace setupapi's global flags word. Windows XP's
 * is pSetupModifyGlobalFlags(every bit, flags) (7792F4C0): the pinned bits
 * keep their value. The augmented setupapi repoints its name here.
 */
VOID WINAPI ExSetuppSetupSetGlobalFlags(DWORD flags)
{
    ExSetuppSetupModifyGlobalFlags(0xFFFFFFFFu, flags);
}

/*
 * SetupGetNonInteractiveMode -- TRUE while setupapi runs without user
 * interface (PSPGF_NONINTERACTIVE). Windows XP: (GlobalSetupFlags >> 2) & 1.
 * Windows 2000's setupapi already suppresses its dialogs on that very bit,
 * so the answer is the state setupapi acts on.
 */
BOOL WINAPI ExSetupSetupGetNonInteractiveMode(void)
{
    return (BOOL)((pSetupGetGlobalFlags() >> 2) & 1);
}

/*
 * SetupSetNonInteractiveMode -- turn setupapi's non-interactive mode on or
 * off; returns the previous state. Windows XP's code: the old state read
 * first, then pSetupModifyGlobalFlags(PSPGF_NONINTERACTIVE, flag ? it : 0).
 */
BOOL WINAPI ExSetupSetupSetNonInteractiveMode(BOOL nonInteractive)
{
    BOOL previousState = (BOOL)((pSetupGetGlobalFlags() >> 2) & 1);
    ExSetuppSetupModifyGlobalFlags(PSPGF_NONINTERACTIVE, nonInteractive ? PSPGF_NONINTERACTIVE : 0);
    return previousState;
}

/*===========================================================================
  pSetupIsUserAdmin -- is the caller a member of the local Administrators?

  Windows XP's code (Windows 2000's IsUserAdmin walked the token's groups
  with EqualSid; Windows XP asks the security reference monitor instead, so
  a group that is present only for deny -- a restricted token -- does not
  count): a security descriptor whose DACL grants ACCESS_READ | ACCESS_WRITE
  to BUILTIN\Administrators alone (owner and group the same SID), and an
  AccessCheck for ACCESS_READ with the process's own token, taken through
  ImpersonateSelf / OpenThreadToken. As in Windows XP, the thread's
  impersonation is ended on the way out (RevertToSelf), whatever it was.
===========================================================================*/
typedef struct _EXS_SID_IDENTIFIER_AUTHORITY { BYTE Value[6]; } EXS_SID_IDENTIFIER_AUTHORITY;
typedef struct _EXS_GENERIC_MAPPING {
    DWORD GenericRead, GenericWrite, GenericExecute, GenericAll;
} EXS_GENERIC_MAPPING;
typedef struct _EXS_PRIVILEGE_SET {                 /* PRIVILEGE_SET with one entry: 20 bytes */
    DWORD PrivilegeCount;
    DWORD Control;
    DWORD Privilege[3];                             /* LUID_AND_ATTRIBUTES                    */
} EXS_PRIVILEGE_SET;

#define EXS_SECURITY_BUILTIN_DOMAIN_RID   0x00000020u
#define EXS_DOMAIN_ALIAS_RID_ADMINS       0x00000220u
#define EXS_SECURITY_DESCRIPTOR_MIN_LENGTH 20u      /* SECURITY_DESCRIPTOR_MIN_LENGTH (x86)   */
#define EXS_SECURITY_DESCRIPTOR_REVISION  1u
#define EXS_ACL_REVISION                  2u
#define EXS_ACL_HEADER_AND_ACE_BYTES      16u       /* sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE)
                                                       - sizeof(DWORD)                        */
#define EXS_ADMIN_ACCESS_READ             1u        /* the test's private access rights        */
#define EXS_ADMIN_ACCESS_WRITE            2u
#define EXS_SECURITY_IMPERSONATION        2u        /* SecurityImpersonation                   */
#define EXS_TOKEN_QUERY                   0x0008u

__declspec(dllimport) BOOL  WINAPI AllocateAndInitializeSid(EXS_SID_IDENTIFIER_AUTHORITY *authority,
                                   BYTE subAuthorityCount, DWORD rid0, DWORD rid1, DWORD rid2, DWORD rid3,
                                   DWORD rid4, DWORD rid5, DWORD rid6, DWORD rid7, PVOID *sid);
__declspec(dllimport) PVOID WINAPI FreeSid(PVOID sid);
__declspec(dllimport) DWORD WINAPI GetLengthSid(PVOID sid);
__declspec(dllimport) BOOL  WINAPI InitializeSecurityDescriptor(PVOID descriptor, DWORD revision);
__declspec(dllimport) BOOL  WINAPI InitializeAcl(PVOID acl, DWORD aclLength, DWORD revision);
__declspec(dllimport) BOOL  WINAPI AddAccessAllowedAce(PVOID acl, DWORD revision, DWORD accessMask, PVOID sid);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorDacl(PVOID descriptor, BOOL daclPresent, PVOID dacl,
                                                             BOOL daclDefaulted);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorGroup(PVOID descriptor, PVOID group, BOOL defaulted);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorOwner(PVOID descriptor, PVOID owner, BOOL defaulted);
__declspec(dllimport) BOOL  WINAPI ImpersonateSelf(DWORD impersonationLevel);
__declspec(dllimport) BOOL  WINAPI RevertToSelf(void);
__declspec(dllimport) BOOL  WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL  WINAPI AccessCheck(PVOID descriptor, HANDLE clientToken, DWORD desiredAccess,
                                               EXS_GENERIC_MAPPING *mapping, EXS_PRIVILEGE_SET *privileges,
                                               DWORD *privilegesLength, DWORD *grantedAccess,
                                               BOOL *accessStatus);
__declspec(dllimport) HANDLE WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL  WINAPI CloseHandle(HANDLE handle);

BOOL WINAPI ExSetuppSetupIsUserAdmin(void)
{
    EXS_SID_IDENTIFIER_AUTHORITY ntAuthority = { { 0, 0, 0, 0, 0, 5 } };   /* SECURITY_NT_AUTHORITY */
    EXS_PRIVILEGE_SET privilegeSet;
    EXS_GENERIC_MAPPING accessMapping;
    DWORD privilegeSetLength = sizeof(privilegeSet);
    DWORD grantedAccess = 0;
    BOOL isAdministrator = FALSE;
    HANDLE threadToken = NULL;
    PVOID administratorsSid = NULL;
    PVOID descriptor;
    PVOID dacl;
    DWORD daclLength;
    BYTE *clear;
    DWORD i;

    clear = (BYTE *)&privilegeSet;
    for (i = 0; i < sizeof(privilegeSet); i++) clear[i] = 0;
    accessMapping.GenericRead = accessMapping.GenericWrite = 0;
    accessMapping.GenericExecute = accessMapping.GenericAll = 0;

    if (AllocateAndInitializeSid(&ntAuthority, 2, EXS_SECURITY_BUILTIN_DOMAIN_RID, EXS_DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &administratorsSid)) {
        descriptor = MyMalloc(EXS_SECURITY_DESCRIPTOR_MIN_LENGTH);
        if (descriptor != NULL) {
            if (InitializeSecurityDescriptor(descriptor, EXS_SECURITY_DESCRIPTOR_REVISION)) {
                daclLength = GetLengthSid(administratorsSid) + EXS_ACL_HEADER_AND_ACE_BYTES;
                dacl = MyMalloc(daclLength);
                if (dacl != NULL) {
                    if (InitializeAcl(dacl, daclLength, EXS_ACL_REVISION) &&
                        AddAccessAllowedAce(dacl, EXS_ACL_REVISION,
                                            EXS_ADMIN_ACCESS_READ | EXS_ADMIN_ACCESS_WRITE, administratorsSid) &&
                        SetSecurityDescriptorDacl(descriptor, TRUE, dacl, FALSE)) {
                        SetSecurityDescriptorGroup(descriptor, administratorsSid, FALSE);
                        SetSecurityDescriptorOwner(descriptor, administratorsSid, FALSE);
                        accessMapping.GenericRead = EXS_ADMIN_ACCESS_READ;
                        accessMapping.GenericWrite = EXS_ADMIN_ACCESS_WRITE;
                        accessMapping.GenericExecute = 0;
                        accessMapping.GenericAll = EXS_ADMIN_ACCESS_READ | EXS_ADMIN_ACCESS_WRITE;
                        ImpersonateSelf(EXS_SECURITY_IMPERSONATION);
                        if (OpenThreadToken(GetCurrentThread(), EXS_TOKEN_QUERY, FALSE, &threadToken)) {
                            if (!AccessCheck(descriptor, threadToken, EXS_ADMIN_ACCESS_READ, &accessMapping,
                                             &privilegeSet, &privilegeSetLength, &grantedAccess,
                                             &isAdministrator))
                                isAdministrator = FALSE;
                            CloseHandle(threadToken);
                        }
                    }
                    MyFree(dacl);
                }
            }
            MyFree(descriptor);
        }
        FreeSid(administratorsSid);
    }
    RevertToSelf();
    return isAdministrator;
}

/*===========================================================================
  DllEntry.

  setupapi calls into ExSetup from now on (exsetup_infview.c), so ExSetup stays for
  the life of the process, and setupapi, which it imports, with it.
===========================================================================*/
#define EXS_DLL_PROCESS_ATTACH 1u
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == EXS_DLL_PROCESS_ATTACH) {
        ExCorePinModuleForProcessLifetime((HMODULE)instance);
        ExSetupReadInfsForThisWindows();
        ExSetupRegisterModulesAsWindowsXp();
    }
    return TRUE;
}
