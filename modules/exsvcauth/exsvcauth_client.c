/*============================================================================
 * exsvcauth_client.c -- caller-side helpers for the ExW2kSvc package.
 *
 * These run in an ordinary (privileged) process, not inside lsass. They are the
 * two things a caller needs around the package:
 *
 *   ExRegisterServiceAuthPackage() -- add "ExW2kSvc" to the LSA list of
 *       authentication packages (HKLM\SYSTEM\CurrentControlSet\Control\Lsa,
 *       value "Authentication Packages", REG_MULTI_SZ) so lsass loads the
 *       package at the next boot. Idempotent.
 *
 *   ExUnregisterServiceAuthPackage() -- the exact inverse, for the uninstall:
 *       take "ExW2kSvc" out of that list again, every other package kept in
 *       its place. Idempotent.
 *
 *   ExLogonServiceAccount() -- drive LsaLogonUser through the package to obtain
 *       a real primary token for LocalService / NetworkService. This is the
 *       supported path: LSA (holding SeCreateTokenPrivilege) mints the token
 *       from what the package returns. The caller must hold SeTcbPrivilege to
 *       establish the trusted LSA connection; that requirement is real and is
 *       surfaced as the genuine NTSTATUS rather than masked.
 *
 * The LSA client functions (LsaRegisterLogonProcess, LsaLookupAuthentication-
 * Package, LsaLogonUser, ...) live in secur32.dll on both Windows 2000 and XP.
 * They are resolved at runtime with GetProcAddress so this module needs no
 * extra import library, and so a missing secur32 degrades to a clean error
 * instead of a load failure.
 *============================================================================*/
#include "exsvcauth.h"

/*---------------------------------------------------------------------------
  Registry + loader primitives (advapi32 / kernel32, both already linked).
  Declared in the same house style as the sibling exadvapi modules.
---------------------------------------------------------------------------*/
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

__declspec(dllimport) HANDLE  WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);

/* Process launching for ExRunAsServiceAccount. CreateProcessAsUserW lives in
   advapi32.dll on Windows 2000 / XP (it only moved to kernel32 on later
   releases), so this adds no dependency beyond the advapi32 we already use. */
struct _EXC_STARTUPINFOW;
struct _EXC_PROCESS_INFORMATION;
__declspec(dllimport) BOOL WINAPI CreateProcessAsUserW(
    HANDLE hToken, LPCWSTR applicationName, LPWSTR commandLine,
    void *processAttributes, void *threadAttributes, BOOL inheritHandles,
    DWORD creationFlags, void *environment, LPCWSTR currentDirectory,
    struct _EXC_STARTUPINFOW *startupInfo, struct _EXC_PROCESS_INFORMATION *processInfo);

#define EXC_HKEY_LOCAL_MACHINE  ((HANDLE)(ULONG_PTR)0x80000002u)
#define EXC_KEY_READWRITE       0x2001Fu       /* KEY_READ | KEY_WRITE            */
#define EXC_REG_MULTI_SZ        7u
#define EXC_ERROR_SUCCESS       0L
#define EXC_ERROR_MORE_DATA     234L

/*---------------------------------------------------------------------------
  LSA client-side types (secur32). Layout-compatible with the SDK; local names
  avoid clashing with the package-side definitions in exsvcauth.h.
---------------------------------------------------------------------------*/
typedef ULONG EXC_LSA_OPERATIONAL_MODE;

typedef struct _EXC_TOKEN_SOURCE {
    CHAR     SourceName[8];
    EXS_LUID SourceIdentifier;
} EXC_TOKEN_SOURCE;

typedef struct _EXC_QUOTA_LIMITS {       /* OUT buffer for LsaLogonUser        */
    ULONG PagedPoolLimit;
    ULONG NonPagedPoolLimit;
    ULONG MinimumWorkingSetSize;
    ULONG MaximumWorkingSetSize;
    ULONG PagefileLimit;
    EXS_LARGE_INTEGER TimeLimit;
} EXC_QUOTA_LIMITS;

typedef NTSTATUS (WINAPI *PFN_LsaRegisterLogonProcess)(
    EXS_LSA_STRING *LogonProcessName, HANDLE *LsaHandle, EXC_LSA_OPERATIONAL_MODE *SecurityMode);
typedef NTSTATUS (WINAPI *PFN_LsaLookupAuthenticationPackage)(
    HANDLE LsaHandle, EXS_LSA_STRING *PackageName, ULONG *AuthenticationPackage);
typedef NTSTATUS (WINAPI *PFN_LsaLogonUser)(
    HANDLE LsaHandle, EXS_LSA_STRING *OriginName, ULONG LogonType, ULONG AuthenticationPackage,
    PVOID AuthenticationInformation, ULONG AuthenticationInformationLength, PVOID LocalGroups,
    EXC_TOKEN_SOURCE *SourceContext, PVOID *ProfileBuffer, ULONG *ProfileBufferLength,
    EXS_LUID *LogonId, HANDLE *Token, EXC_QUOTA_LIMITS *Quotas, NTSTATUS *SubStatus);
typedef NTSTATUS (WINAPI *PFN_LsaDeregisterLogonProcess)(HANDLE LsaHandle);
typedef NTSTATUS (WINAPI *PFN_LsaFreeReturnBuffer)(PVOID Buffer);

/* The DLL base name registered in the LSA package list (loaded as <name>.dll). */
#define EXS_PACKAGE_DLL_NAME  L"ExW2kSvc"

/* Zero a buffer without pulling in a CRT memset (we build -fno-builtin). */
static void ExcZero(void *base, ULONG length)
{
    unsigned char *p = (unsigned char *)base;
    ULONG i;
    for (i = 0; i < length; i++) p[i] = 0;
}

/*===========================================================================
  Registration.
===========================================================================*/

/* Case-insensitive (ASCII) comparison of two wide, NUL-terminated strings. */
static int ExcWideEqualNoCase(const WCHAR *a, const WCHAR *b)
{
    for (;;) {
        WCHAR ca = *a, cb = *b;
        if (ca >= L'A' && ca <= L'Z') ca = (WCHAR)(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = (WCHAR)(cb - L'A' + L'a');
        if (ca != cb) return 0;
        if (ca == 0)  return 1;
        a++; b++;
    }
}

/* Copy a wide string including its terminating NUL into dst; return new index. */
static ULONG ExcCopyWideZ(WCHAR *dst, ULONG at, const WCHAR *src)
{
    ULONG i = 0;
    do { dst[at + i] = src[i]; } while (src[i++] != 0);
    return at + i;
}

/*
 * Append "ExW2kSvc" to the LSA "Authentication Packages" REG_MULTI_SZ value if
 * it is not already listed. Returns ERROR_SUCCESS (0) on success -- including
 * the case where it was already present -- or a Win32 registry error code.
 *
 * The package list is always small (a handful of short names); we parse it in a
 * fixed stack buffer and fail cleanly if a pathologically large value would not
 * fit, rather than risk a heap dependency in this security-sensitive path.
 */
LONG WINAPI ExRegisterServiceAuthPackage(void)
{
    static const WCHAR lsaKeyPath[]  = L"SYSTEM\\CurrentControlSet\\Control\\Lsa";
    static const WCHAR valueName[]   = L"Authentication Packages";
    static const WCHAR packageName[] = EXS_PACKAGE_DLL_NAME;

    /* 512 WCHARs dwarfs any real Authentication Packages list (a handful of
       short names), and keeps this frame well under one page so the compiler
       emits no __chkstk stack probe (there is no CRT to supply one). */
    WCHAR  current[512];
    WCHAR  updated[512 + 16];
    HANDLE lsaKey = (HANDLE)0;
    DWORD  type = 0;
    DWORD  cbData = (DWORD)sizeof(current) - 2u * (DWORD)sizeof(WCHAR); /* room to re-terminate */
    DWORD  cchData, i;
    ULONG  w;
    LONG   rc;

    rc = RegOpenKeyExW(EXC_HKEY_LOCAL_MACHINE, lsaKeyPath, 0, EXC_KEY_READWRITE, &lsaKey);
    if (rc != EXC_ERROR_SUCCESS)
        return rc;

    rc = RegQueryValueExW(lsaKey, valueName, 0, &type, (BYTE *)current, &cbData);
    if (rc == EXC_ERROR_MORE_DATA) {           /* list larger than our buffer   */
        RegCloseKey(lsaKey);
        return rc;
    }
    if (rc != EXC_ERROR_SUCCESS) {
        cbData = 0;                            /* no value yet: start empty      */
        type = EXC_REG_MULTI_SZ;
    }

    /* Normalize to a parseable list regardless of how the stored value was (or
       was not) terminated: two NULs after the data end the last entry AND the
       list, even when the stored value carried no terminator at all. */
    cchData = cbData / (DWORD)sizeof(WCHAR);
    current[cchData]     = 0;
    current[cchData + 1] = 0;

    /* Walk existing entries: if we are already listed, there is nothing to do. */
    w = 0;
    while (current[w] != 0) {
        if (ExcWideEqualNoCase(&current[w], packageName)) {
            RegCloseKey(lsaKey);
            return EXC_ERROR_SUCCESS;          /* already registered            */
        }
        while (current[w] != 0) w++;           /* skip to this entry's NUL      */
        w++;                                   /* step over it to the next entry */
    }

    /* Rebuild the list = existing entries + our entry + final terminator. */
    w = 0;
    i = 0;
    while (current[i] != 0) {
        w = ExcCopyWideZ(updated, w, &current[i]);
        while (current[i] != 0) i++;
        i++;
    }
    w = ExcCopyWideZ(updated, w, packageName); /* append "ExW2kSvc\0"          */
    updated[w++] = 0;                          /* final list terminator         */

    rc = RegSetValueExW(lsaKey, valueName, 0, EXC_REG_MULTI_SZ,
                        (const BYTE *)updated, (DWORD)(w * sizeof(WCHAR)));
    RegCloseKey(lsaKey);
    return rc;
}

/*
 * Take "ExW2kSvc" out of the LSA "Authentication Packages" REG_MULTI_SZ value
 * again -- the exact inverse of ExRegisterServiceAuthPackage, run by the
 * uninstall (ExUninstallServiceAccountHost). Every other package stays listed,
 * in its original order; the comparison ignores case, as lsass's own does.
 *
 * lsass loads every package this value names at each boot. Once the uninstall
 * has deleted ExW2kSvc.dll, a name still listed here would be a registration
 * pointing at a file that no longer exists, so it must go with the file.
 *
 * Returns ERROR_SUCCESS (0) once the package is no longer listed -- including
 * when it never was, or the value does not exist at all -- or a Win32 registry
 * error code (the list is then left exactly as it was).
 *
 * When ExW2kSvc was the ONLY entry, the value is deleted rather than written
 * back empty: ExRegisterServiceAuthPackage creates the value holding only our
 * name when it finds none, so deleting it restores exactly that earlier state.
 * (A real Windows 2000 list always holds msv1_0 as well, so this is the edge
 * case, not the rule.)
 *
 * Same fixed-buffer discipline as the registration, for the same reasons.
 */
LONG WINAPI ExUnregisterServiceAuthPackage(void)
{
    static const WCHAR lsaKeyPath[]  = L"SYSTEM\\CurrentControlSet\\Control\\Lsa";
    static const WCHAR valueName[]   = L"Authentication Packages";
    static const WCHAR packageName[] = EXS_PACKAGE_DLL_NAME;

    WCHAR  current[512];
    WCHAR  kept[512];
    HANDLE lsaKey = (HANDLE)0;
    DWORD  type = 0;
    DWORD  cbData = (DWORD)sizeof(current) - 2u * (DWORD)sizeof(WCHAR); /* room to re-terminate */
    DWORD  cchData;
    ULONG  readAt, keptLength = 0, entriesKept = 0;
    int    removedAny = 0;
    LONG   rc;

    rc = RegOpenKeyExW(EXC_HKEY_LOCAL_MACHINE, lsaKeyPath, 0, EXC_KEY_READWRITE, &lsaKey);
    if (rc != EXC_ERROR_SUCCESS)
        return rc;

    rc = RegQueryValueExW(lsaKey, valueName, 0, &type, (BYTE *)current, &cbData);
    if (rc != EXC_ERROR_SUCCESS || type != EXC_REG_MULTI_SZ) {
        /* No list (or not a list we wrote): nothing of ours to take out. A list
           too large for the buffer (ERROR_MORE_DATA) is reported, not guessed. */
        RegCloseKey(lsaKey);
        return (rc == EXC_ERROR_MORE_DATA) ? rc : EXC_ERROR_SUCCESS;
    }

    /* Two NULs after the data make any stored form -- properly double-NUL
       terminated or not -- parse as a finished list. */
    cchData = cbData / (DWORD)sizeof(WCHAR);
    current[cchData]     = 0;
    current[cchData + 1] = 0;

    /* Copy every entry except ours into kept[], each with its own NUL. */
    readAt = 0;
    while (readAt < cchData && current[readAt] != 0) {
        if (ExcWideEqualNoCase(&current[readAt], packageName)) {
            removedAny = 1;                         /* drop this entry              */
        } else {
            keptLength = ExcCopyWideZ(kept, keptLength, &current[readAt]);
            entriesKept++;
        }
        while (current[readAt] != 0) readAt++;      /* skip to this entry's NUL     */
        readAt++;                                   /* and over it                  */
    }

    if (!removedAny) {                              /* not listed: nothing to do    */
        RegCloseKey(lsaKey);
        return EXC_ERROR_SUCCESS;
    }

    if (entriesKept == 0) {
        rc = RegDeleteValueW(lsaKey, valueName);    /* we were the whole list       */
    } else {
        kept[keptLength++] = 0;                     /* final list terminator        */
        rc = RegSetValueExW(lsaKey, valueName, 0, EXC_REG_MULTI_SZ,
                            (const BYTE *)kept, (DWORD)(keptLength * sizeof(WCHAR)));
    }
    RegCloseKey(lsaKey);
    return rc;
}

/*===========================================================================
  Logon driver.
===========================================================================*/

/* Fill an LSA_STRING to describe a static ASCII literal (no allocation). */
static void ExcInitLsaString(EXS_LSA_STRING *s, CHAR *literal)
{
    USHORT len = 0;
    while (literal[len] != 0) len++;
    s->Length        = len;
    s->MaximumLength = (USHORT)(len + 1);
    s->Buffer        = literal;
}

/*
 * Obtain a primary token for a built-in service account through the package.
 *   whichAccount - EXS_ACCOUNT_LOCALSERVICE or EXS_ACCOUNT_NETWORKSERVICE.
 *   phToken      - receives the token handle on success.
 * Returns an NTSTATUS. Requires the caller to hold SeTcbPrivilege (needed for
 * the trusted LSA connection); absent it, LsaRegisterLogonProcess fails and
 * that genuine status is returned -- nothing is faked.
 */
NTSTATUS WINAPI ExLogonServiceAccount(int whichAccount, HANDLE *phToken)
{
    static CHAR logonProcName[] = "ExW2kSvcLogon";
    static CHAR originNameStr[] = "ExW2kSvc";
    static CHAR pkgNameStr[]    = EXS_PACKAGE_NAME;   /* "ExW2kServiceAuthentication" */

    HANDLE secur32 = (HANDLE)0;
    PFN_LsaRegisterLogonProcess        pfnRegister   = (PFN_LsaRegisterLogonProcess)0;
    PFN_LsaLookupAuthenticationPackage pfnLookup     = (PFN_LsaLookupAuthenticationPackage)0;
    PFN_LsaLogonUser                   pfnLogon      = (PFN_LsaLogonUser)0;
    PFN_LsaDeregisterLogonProcess      pfnDeregister = (PFN_LsaDeregisterLogonProcess)0;
    PFN_LsaFreeReturnBuffer            pfnFreeBuf    = (PFN_LsaFreeReturnBuffer)0;

    HANDLE                   lsaHandle = (HANDLE)0;
    EXC_LSA_OPERATIONAL_MODE securityMode = 0;
    EXS_LSA_STRING           logonProcName_s, originName_s, pkgName_s;
    EXS_LOGON_INFO           logonInfo;
    EXC_TOKEN_SOURCE         source;
    EXC_QUOTA_LIMITS         quotas;
    PVOID                    profileBuffer = (PVOID)0;
    ULONG                    profileLength = 0;
    EXS_LUID                 logonId;
    NTSTATUS                 subStatus = EXS_STATUS_SUCCESS;
    ULONG                    packageId = 0;
    NTSTATUS                 status;
    int                      k;

    if (phToken == NULL)
        return EXS_STATUS_INVALID_PARAMETER;
    *phToken = (HANDLE)0;

    if (whichAccount != EXS_ACCOUNT_LOCALSERVICE && whichAccount != EXS_ACCOUNT_NETWORKSERVICE)
        return EXS_STATUS_INVALID_PARAMETER;

    secur32 = LoadLibraryW(L"secur32.dll");
    if (secur32 == (HANDLE)0)
        return EXS_STATUS_NOT_SUPPORTED;      /* no LSA client runtime present */

    pfnRegister   = (PFN_LsaRegisterLogonProcess)        GetProcAddress(secur32, "LsaRegisterLogonProcess");
    pfnLookup     = (PFN_LsaLookupAuthenticationPackage) GetProcAddress(secur32, "LsaLookupAuthenticationPackage");
    pfnLogon      = (PFN_LsaLogonUser)                   GetProcAddress(secur32, "LsaLogonUser");
    pfnDeregister = (PFN_LsaDeregisterLogonProcess)      GetProcAddress(secur32, "LsaDeregisterLogonProcess");
    pfnFreeBuf    = (PFN_LsaFreeReturnBuffer)            GetProcAddress(secur32, "LsaFreeReturnBuffer");
    if (pfnRegister == 0 || pfnLookup == 0 || pfnLogon == 0 || pfnDeregister == 0) {
        FreeLibrary(secur32);
        return EXS_STATUS_NOT_SUPPORTED;
    }

    /* Establish a trusted LSA connection (requires SeTcbPrivilege). */
    ExcInitLsaString(&logonProcName_s, logonProcName);
    status = pfnRegister(&logonProcName_s, &lsaHandle, &securityMode);
    if (!EXS_NT_SUCCESS(status)) { FreeLibrary(secur32); return status; }

    /* Resolve our package by the name it reported from LsaApInitializePackage. */
    ExcInitLsaString(&pkgName_s, pkgNameStr);
    status = pfnLookup(lsaHandle, &pkgName_s, &packageId);
    if (!EXS_NT_SUCCESS(status)) { pfnDeregister(lsaHandle); FreeLibrary(secur32); return status; }

    /* Fixed, language-neutral selector naming which account to log on. */
    logonInfo.Signature    = EXS_LOGON_INFO_SIGNATURE;
    logonInfo.WhichAccount = (ULONG)whichAccount;

    /* Token source tag (CHAR[8], not NUL-terminated). */
    { static const char tag[8] = { 'E','x','S','v','c','A','t','h' };
      for (k = 0; k < 8; k++) source.SourceName[k] = tag[k]; }
    source.SourceIdentifier.LowPart  = 0;
    source.SourceIdentifier.HighPart = 0;

    ExcInitLsaString(&originName_s, originNameStr);
    ExcZero(&quotas, (ULONG)sizeof(quotas));
    logonId.LowPart = 0; logonId.HighPart = 0;

    status = pfnLogon(lsaHandle, &originName_s,
                      EXS_SERVICE_LOGON, packageId,
                      &logonInfo, (ULONG)sizeof(logonInfo),
                      (PVOID)0,                 /* no additional local groups   */
                      &source,
                      &profileBuffer, &profileLength,
                      &logonId, phToken, &quotas, &subStatus);

    /* The profile buffer (if any) is ours once returned; release it. */
    if (profileBuffer != (PVOID)0 && pfnFreeBuf != 0)
        pfnFreeBuf(profileBuffer);

    /* On failure, prefer the package-level sub-status when it carries detail. */
    if (!EXS_NT_SUCCESS(status)) {
        *phToken = (HANDLE)0;
        if (!EXS_NT_SUCCESS(subStatus))
            status = subStatus;
    }

    pfnDeregister(lsaHandle);
    FreeLibrary(secur32);
    return status;
}

/*===========================================================================
  Launch a process under a service account.
===========================================================================*/

/* STARTUPINFOW / PROCESS_INFORMATION, layout-compatible with the SDK. The
   struct tags match the forward declarations used by the CreateProcessAsUserW
   prototype above. */
typedef struct _EXC_STARTUPINFOW {
    DWORD   cb;
    WCHAR  *lpReserved;
    WCHAR  *lpDesktop;
    WCHAR  *lpTitle;
    DWORD   dwX;
    DWORD   dwY;
    DWORD   dwXSize;
    DWORD   dwYSize;
    DWORD   dwXCountChars;
    DWORD   dwYCountChars;
    DWORD   dwFillAttribute;
    DWORD   dwFlags;
    USHORT  wShowWindow;
    USHORT  cbReserved2;
    BYTE   *lpReserved2;
    HANDLE  hStdInput;
    HANDLE  hStdOutput;
    HANDLE  hStdError;
} EXC_STARTUPINFOW;

typedef struct _EXC_PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} EXC_PROCESS_INFORMATION;

#define EXC_CREATE_UNICODE_ENVIRONMENT 0x00000400u

/*
 * ExRunAsServiceAccount -- start a program under the LocalService or
 * NetworkService identity.
 *
 * This is the user-mode bridge that lets code run as one of the built-in
 * service accounts WITHOUT the Service Control Manager's cooperation. The
 * Windows 2000 SCM has no knowledge of these accounts at all -- reverse
 * engineering of w2k services.exe shows it recognizes only LocalSystem and
 * password-backed accounts, with none of the "NT AUTHORITY\" recognition or
 * the passwordless LogonUserExW service logon that XP's services.exe added
 * (see DEFERRED_LOWLEVEL.md). The supported way to run work under these
 * identities on W2K is therefore a LocalSystem helper -- which the W2K SCM
 * CAN start -- that obtains the account token through the ExW2kSvc LSA
 * authentication package and launches the target under it, exactly what this
 * routine does.
 *
 *   whichAccount - EXS_ACCOUNT_LOCALSERVICE or EXS_ACCOUNT_NETWORKSERVICE.
 *   commandLine  - the command line to run (CreateProcessAsUserW may modify
 *                  the buffer in place, so it must be writable; may not be NULL).
 *   processInformation - receives the process/thread handles on success; the
 *                  caller owns and must close them.
 *
 * Returns an NTSTATUS. The caller must hold the privileges the SCM itself holds
 * for this: SeTcbPrivilege (for the trusted LSA connection inside
 * ExLogonServiceAccount) and SeAssignPrimaryTokenPrivilege / SeIncreaseQuota-
 * Privilege (for CreateProcessAsUserW). Those requirements are real and are
 * surfaced as genuine failures -- nothing is faked, and no process is reported
 * started unless CreateProcessAsUserW actually succeeded.
 */
NTSTATUS WINAPI ExRunAsServiceAccount(int whichAccount, WCHAR *commandLine,
                                      EXC_PROCESS_INFORMATION *processInformation)
{
    HANDLE                  token = (HANDLE)0;
    NTSTATUS                status;
    EXC_STARTUPINFOW        startup;
    EXC_PROCESS_INFORMATION info;
    ULONG                   i;
    BOOL                    ok;

    if (commandLine == NULL || processInformation == NULL)
        return EXS_STATUS_INVALID_PARAMETER;
    /* zero the caller's OUT structure up-front */
    { unsigned char *p = (unsigned char *)processInformation;
      for (i = 0; i < (ULONG)sizeof(*processInformation); i++) p[i] = 0; }

    if (whichAccount != EXS_ACCOUNT_LOCALSERVICE && whichAccount != EXS_ACCOUNT_NETWORKSERVICE)
        return EXS_STATUS_INVALID_PARAMETER;

    /* Obtain the account's primary token through the LSA authentication
       package (the supported path; LSA mints the token). Any failure here --
       package not installed, SeTcbPrivilege not held -- is returned unchanged. */
    status = ExLogonServiceAccount(whichAccount, &token);
    if (!EXS_NT_SUCCESS(status))
        return status;

    /* Minimal, well-defined startup state: just the structure size. The child
       inherits this process's environment and (NULL desktop) its window
       station; a richer launcher could load the account profile and build a
       per-account environment block, which is noted as an enhancement. */
    { unsigned char *p = (unsigned char *)&startup;
      for (i = 0; i < (ULONG)sizeof(startup); i++) p[i] = 0; }
    startup.cb = (DWORD)sizeof(startup);

    { unsigned char *p = (unsigned char *)&info;
      for (i = 0; i < (ULONG)sizeof(info); i++) p[i] = 0; }

    ok = CreateProcessAsUserW(token,
                              NULL,            /* application taken from commandLine */
                              commandLine,
                              NULL, NULL,      /* default process/thread security   */
                              FALSE,           /* do not inherit handles             */
                              0,               /* default creation flags             */
                              NULL,            /* inherit this process's environment */
                              NULL,            /* inherit current directory          */
                              &startup, &info);

    if (!ok) {
        /* Map the Win32 launch failure to an NTSTATUS so the whole routine has
           one status domain; the token is released regardless. */
        status = EXS_STATUS_UNSUCCESSFUL;
    } else {
        processInformation->hProcess     = info.hProcess;
        processInformation->hThread      = info.hThread;
        processInformation->dwProcessId  = info.dwProcessId;
        processInformation->dwThreadId   = info.dwThreadId;
        status = EXS_STATUS_SUCCESS;
    }

    CloseHandle(token);
    return status;
}
