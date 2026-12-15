/*===========================================================================
  exadvapi_registry.c -- Windows XP's rule for the registry-view bits
                         KEY_WOW64_64KEY (0x0100) and KEY_WOW64_32KEY (0x0200)
                         in the access a program asks a key for.

  WHAT WINDOWS XP DOES. 64-bit Windows keeps two registry views and lets a
  program pick one with these two bits of the access mask. 32-bit Windows XP
  has one view, and its kernel takes the bits out of the mask first thing in
  NtOpenKey and NtCreateKey (ntoskrnl 5.1.2600.5512, reverse engineered with
  its symbols: DesiredAccess &= ~KEY_WOW64_RES, before anything else is
  looked at): a program asking for either view -- or both -- gets the only
  view there is. Every other bit is checked as before, so an undefined right
  (0x0400, 0x0800, ...) is refused with ERROR_ACCESS_DENIED. Programs written
  for 32-bit and 64-bit Windows alike pass the bits unconditionally: Google
  Chrome's installer opens and creates Google Update's ClientState keys with
  KEY_WOW64_32KEY.

  WHAT WINDOWS 2000 DOES. Its kernel predates the bits: to it they are two
  undefined specific rights of a key, which no access-control entry grants,
  so the open or create fails with ERROR_ACCESS_DENIED. Chrome 49's installer
  could therefore create none of its keys ("Failed to create Software") and
  rolled the whole installation back.

  WHAT EXWRAPPER DOES. The augmented advapi32 repoints its registry functions
  that take an access mask -- RegOpenKeyExW/A, RegCreateKeyExW/A,
  RegOpenCurrentUser and RegOpenUserClassesRoot -- here, and keeps each
  original at an ordinal-only alias (advapi32 ordinals 1140.., the order of
  ExaRegistryRoutine below; tools/augment_sysrepl_office.py,
  ADVAPI32_REGISTRY_REDIRECTS). Each function takes the two bits out of the
  mask, as Windows XP's kernel does, and calls Windows 2000's own routine
  with everything else unchanged. These are all the registry functions
  through which a Win32 program states an access mask (the shell's SHReg*
  functions reach the registry through them too).

  Where it differs from Windows XP: a program that calls ntdll's NtOpenKey or
  NtCreateKey itself with the bits still meets Windows 2000's kernel -- ntdll's
  system-call stubs are reached by native programs (smss, csrss), which must
  not depend on an ExWrapper module. And RegOpenKeyEx on a predefined key with
  no subkey name and one of the bits gives back the predefined handle itself
  (Windows 2000's answer, and Windows XP's without the bits), where Windows XP
  opens a second handle to the same key; both name the same key and are closed
  the same way.

  REACHING THE GENUINE ROUTINES. ExAdvapi cannot import these names from
  advapi32 to call the originals: in the augmented advapi32 the names ARE the
  forwarders to this file (ExAdvapi's own imports of them -- the credential
  and service-account code -- come here too, and pass through). The resolver
  looks each original up by its alias ordinal; on an advapi32 that does not
  repoint the function (a plain Windows 2000, a host test) the name itself is
  the original. The unsafe mix -- the name leads here but there is no alias --
  is detected (the name resolves to our own entry point) and answered with
  ERROR_PROC_NOT_FOUND instead of recursing.
===========================================================================*/
#include "excore.h"

typedef HANDLE HKEY;

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* The two registry-view bits (winnt.h's KEY_WOW64_RES). */
#define EXA_KEY_WOW64_64KEY      0x0100
#define EXA_KEY_WOW64_32KEY      0x0200
#define EXA_KEY_WOW64_RES        (EXA_KEY_WOW64_64KEY | EXA_KEY_WOW64_32KEY)

#define EXA_ERROR_PROC_NOT_FOUND 127L

/* Windows XP's kernel rule: the access a key is asked for, without the
   registry-view bits. */
static DWORD ExaAccessWithoutViewBits(DWORD desiredAccess)
{
    return desiredAccess & ~(DWORD)EXA_KEY_WOW64_RES;
}

/*---------------------------------------------------------------------------
  The genuine Windows 2000 routines.
---------------------------------------------------------------------------*/
typedef LONG (WINAPI *EXA_PFN_RegOpenKeyExW)(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result);
typedef LONG (WINAPI *EXA_PFN_RegOpenKeyExA)(HKEY key, LPCSTR subKey, DWORD options, DWORD access, HKEY *result);
typedef LONG (WINAPI *EXA_PFN_RegCreateKeyExW)(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR keyClass,
                                               DWORD options, DWORD access, void *securityAttributes,
                                               HKEY *result, DWORD *disposition);
typedef LONG (WINAPI *EXA_PFN_RegCreateKeyExA)(HKEY key, LPCSTR subKey, DWORD reserved, LPSTR keyClass,
                                               DWORD options, DWORD access, void *securityAttributes,
                                               HKEY *result, DWORD *disposition);
typedef LONG (WINAPI *EXA_PFN_RegOpenCurrentUser)(DWORD access, HKEY *result);
typedef LONG (WINAPI *EXA_PFN_RegOpenUserClassesRoot)(HANDLE token, DWORD options, DWORD access, HKEY *result);

/* The order is the alias order of ADVAPI32_REGISTRY_REDIRECTS in
   tools/augment_sysrepl_office.py: the original of entry N is advapi32
   ordinal EXA_REGISTRY_FIRST_ALIAS_ORDINAL + N. Append only. */
typedef enum _EXA_REGISTRY_ROUTINE {
    ExaRegOpenKeyExW = 0,
    ExaRegOpenKeyExA,
    ExaRegCreateKeyExW,
    ExaRegCreateKeyExA,
    ExaRegOpenCurrentUser,
    ExaRegOpenUserClassesRoot,
    ExaRegistryRoutineCount
} EXA_REGISTRY_ROUTINE;
#define EXA_REGISTRY_FIRST_ALIAS_ORDINAL 1140

LONG WINAPI ExAdvapiRegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
LONG WINAPI ExAdvapiRegOpenKeyExA(HKEY, LPCSTR, DWORD, DWORD, HKEY *);
LONG WINAPI ExAdvapiRegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HKEY *, DWORD *);
LONG WINAPI ExAdvapiRegCreateKeyExA(HKEY, LPCSTR, DWORD, LPSTR, DWORD, DWORD, void *, HKEY *, DWORD *);
LONG WINAPI ExAdvapiRegOpenCurrentUser(DWORD, HKEY *);
LONG WINAPI ExAdvapiRegOpenUserClassesRoot(HANDLE, DWORD, DWORD, HKEY *);

static const struct {
    const char *name;               /* advapi32's name, used where it does not lead here */
    const void *ourEntryPoint;      /* what the name resolves to when it does lead here */
} kRegistryRoutines[ExaRegistryRoutineCount] = {
    { "RegOpenKeyExW",          (const void *)ExAdvapiRegOpenKeyExW },
    { "RegOpenKeyExA",          (const void *)ExAdvapiRegOpenKeyExA },
    { "RegCreateKeyExW",        (const void *)ExAdvapiRegCreateKeyExW },
    { "RegCreateKeyExA",        (const void *)ExAdvapiRegCreateKeyExA },
    { "RegOpenCurrentUser",     (const void *)ExAdvapiRegOpenCurrentUser },
    { "RegOpenUserClassesRoot", (const void *)ExAdvapiRegOpenUserClassesRoot },
};

/* The resolved addresses, published once each; a race between two threads
   resolving the same routine stores the same address twice. */
static void *volatile g_registryRoutine[ExaRegistryRoutineCount];

static void *ExaGenuineRegistryRoutine(EXA_REGISTRY_ROUTINE routine)
{
    static const WCHAR kAdvapiDll[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    HMODULE advapi;
    void   *found = g_registryRoutine[routine];

    if (found != NULL) return found;
    /* advapi32 is loaded whenever this runs: the call came through its
       forwarders, and ExAdvapi imports it. */
    advapi = GetModuleHandleW(kAdvapiDll);
    if (advapi == NULL) return NULL;
    /* 1. The ordinal-only alias of the untouched original (augmented advapi32). */
    found = (void *)GetProcAddress(advapi, (LPCSTR)(ULONG_PTR)(EXA_REGISTRY_FIRST_ALIAS_ORDINAL + routine));
    /* 2. No alias: a plain advapi32, whose name is the original -- unless the
          name leads back here, which must never be called as the original. */
    if (found == NULL) {
        found = (void *)GetProcAddress(advapi, kRegistryRoutines[routine].name);
        if (found == kRegistryRoutines[routine].ourEntryPoint) found = NULL;
    }
    if (found != NULL) InterlockedExchange((LONG volatile *)&g_registryRoutine[routine], (LONG)(ULONG_PTR)found);
    return found;
}

/*===========================================================================
  The repointed functions. Each passes its arguments on unchanged but for the
  access mask, as Windows XP's kernel sees it.
===========================================================================*/
LONG WINAPI ExAdvapiRegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *result)
{
    EXA_PFN_RegOpenKeyExW genuine = (EXA_PFN_RegOpenKeyExW)ExaGenuineRegistryRoutine(ExaRegOpenKeyExW);
    if (genuine == NULL) return EXA_ERROR_PROC_NOT_FOUND;
    return genuine(key, subKey, options, ExaAccessWithoutViewBits(access), result);
}

LONG WINAPI ExAdvapiRegOpenKeyExA(HKEY key, LPCSTR subKey, DWORD options, DWORD access, HKEY *result)
{
    EXA_PFN_RegOpenKeyExA genuine = (EXA_PFN_RegOpenKeyExA)ExaGenuineRegistryRoutine(ExaRegOpenKeyExA);
    if (genuine == NULL) return EXA_ERROR_PROC_NOT_FOUND;
    return genuine(key, subKey, options, ExaAccessWithoutViewBits(access), result);
}

LONG WINAPI ExAdvapiRegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR keyClass, DWORD options,
                                    DWORD access, void *securityAttributes, HKEY *result, DWORD *disposition)
{
    EXA_PFN_RegCreateKeyExW genuine = (EXA_PFN_RegCreateKeyExW)ExaGenuineRegistryRoutine(ExaRegCreateKeyExW);
    if (genuine == NULL) return EXA_ERROR_PROC_NOT_FOUND;
    return genuine(key, subKey, reserved, keyClass, options, ExaAccessWithoutViewBits(access),
                   securityAttributes, result, disposition);
}

LONG WINAPI ExAdvapiRegCreateKeyExA(HKEY key, LPCSTR subKey, DWORD reserved, LPSTR keyClass, DWORD options,
                                    DWORD access, void *securityAttributes, HKEY *result, DWORD *disposition)
{
    EXA_PFN_RegCreateKeyExA genuine = (EXA_PFN_RegCreateKeyExA)ExaGenuineRegistryRoutine(ExaRegCreateKeyExA);
    if (genuine == NULL) return EXA_ERROR_PROC_NOT_FOUND;
    return genuine(key, subKey, reserved, keyClass, options, ExaAccessWithoutViewBits(access),
                   securityAttributes, result, disposition);
}

LONG WINAPI ExAdvapiRegOpenCurrentUser(DWORD access, HKEY *result)
{
    EXA_PFN_RegOpenCurrentUser genuine = (EXA_PFN_RegOpenCurrentUser)ExaGenuineRegistryRoutine(ExaRegOpenCurrentUser);
    if (genuine == NULL) return EXA_ERROR_PROC_NOT_FOUND;
    return genuine(ExaAccessWithoutViewBits(access), result);
}

LONG WINAPI ExAdvapiRegOpenUserClassesRoot(HANDLE token, DWORD options, DWORD access, HKEY *result)
{
    EXA_PFN_RegOpenUserClassesRoot genuine =
        (EXA_PFN_RegOpenUserClassesRoot)ExaGenuineRegistryRoutine(ExaRegOpenUserClassesRoot);
    if (genuine == NULL) return EXA_ERROR_PROC_NOT_FOUND;
    return genuine(token, options, ExaAccessWithoutViewBits(access), result);
}
