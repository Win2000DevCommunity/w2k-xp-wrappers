/*===========================================================================
  exwinlogon_startup.c -- what winlogon waits for before the first logon, as
                          on Windows XP: not for the network on a machine
                          outside a domain, for a service no longer than the
                          service takes, and not for the sound system.

  WHAT WINDOWS 2000 DOES
  ----------------------
  Before winlogon shows its first logon window -- or logs on by itself -- its
  main thread runs WaitForServices (read with symbols in 5.0.2195.6714, the
  same in Update Rollup 1): WaitForServiceToStart for SamSs, NETLOGON and
  RpcSs, then WaitForMUP and, on a domain controller, the directory service.
  Nobody sees more than an empty screen in the meantime.

    WaitForServiceToStart  opens the service and looks at its state every 500
                           ms.
    WaitForMUP             waits for the event "wkssvc:  MUP finished
                           initializing event", which the Workstation service
                           sets at the end of its start. That start sits in
                           the redirector (mrxsmb.sys) until every network card
                           has its address: until the DHCP server has answered.
                           While the event does not exist yet, WaitForMUP looks
                           for it every 500 ms, twenty times.

  In machine time (QEMU counting instructions, a processor of a thousand
  million instructions a second, DHCP answering at once) every service had
  been started 1.1 seconds after winlogon, the logon began after 9.7; with a
  network cable and nobody at its end it began after 11.4.

  Behind these waits hides a third one. winlogon loads winmm.dll as soon as it
  starts, and there winmm registers for the arrival of sound devices
  (WndProcPnpNotify in winmm 5.0.2161.1) -- with the Plug and Play service,
  which the service controller has not started yet. The registration fails and
  is tried again after 3 seconds. Until it succeeds, PlaySound does not return
  (it waits for winmm's own event, up to 30 seconds), and winlogon's main
  thread is the one that plays the sounds of all windows, the "open" sound of
  its own first window included -- with or without a sound for it, with or
  without a sound card.

  In Safe Mode winlogon waits for SamSs for as long as 120 seconds -- in vain:
  the service controller starts only what the registry lists for Safe Mode
  (Control\SafeBoot\Minimal or \Network), and SamSs is not listed. Windows
  2000's controller skips the service without a trace (ScStartService returns
  success), so its status goes on saying "never started", the one state
  WaitForServiceToStart waits in.

  WHAT WINDOWS XP DOES
  --------------------
  Windows XP SP3's WaitForServices (winlogon 5.1.2600.5512 @ 0x0103CE23) looks
  at a service every 50 ms. It waits for SamSs and RpcSs, and for NETLOGON, the
  redirector and the directory service only when both of these hold:
    * the machine is a member of a domain (WsInAWorkgroup: the primary domain
      in the LSA policy has no SID outside a domain), or the administrator
      asks for the wait with WaitForNetwork (REG_DWORD, not 0) under
      HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon;
    * the computer's group policy is applied in the foreground
      (userenv!IsSyncForegroundPolicyRefresh).
  Its other services go on starting while the user logs on. Its winmm.dll does
  not register with Plug and Play at all: the audio service does
  (audiosrv.dll), which starts after it. In Safe Mode its service controller
  gives a service it leaves out the exit code ERROR_NOT_SAFEBOOT_SERVICE, and
  winlogon goes on at once. (That SamSs itself
  is not started late is the service controller's part, Windows XP's load order
  group for it: modules/exsetupgui/exwrapsetup.c, Section 10o.)

  WHAT EXWRAPPER DOES
  -------------------
  The same decisions inside Windows 2000's winlogon. A member of a domain keeps
  Windows 2000's wait for the network: Windows 2000's userenv always applies
  the computer's group policy in the foreground, before the logon -- the case
  in which Windows XP waits, too. Every other machine logs on once SamSs and
  RpcSs run.

  ExWinlogonStartup points five of winlogon.exe's own imports, in memory, at the
  routines below; everything they are not meant for they pass on:
    OpenEventW    WaitForMUP tries again only for ERROR_FILE_NOT_FOUND ("the
                  Workstation service has not come that far"); any other error
                  ends the wait. That one event name is answered with
                  ERROR_NO_NETWORK when Windows XP would not wait. The event
                  itself stays as it is: the Workstation service creates and
                  sets it when it is ready, for whoever else looks for it.
    OpenServiceW  tells when WaitForServiceToStart begins to wait for one of its
                  three services, and answers ERROR_NOT_SAFEBOOT_SERVICE for
                  one the service controller leaves out of this Safe Mode:
                  there is nothing to wait for; and
    Sleep         makes its pause of 500 ms Windows XP's 50. Its time limits
                  (15 and 120 seconds) are measured with the clock and stay.
                  winlogon's other pauses of 500 ms count the times they were
                  made, so they are left alone.
    LoadLibraryA  loads winmm.dll; the timer behind its 3 seconds (SetTimer) is
                  then set to 50 ms for the first 3 seconds, so that the
                  registration succeeds as soon as the Plug and Play service is
                  there. On a machine without that service winmm goes back to
                  its own interval.
    GetProcAddress  finds winmm's functions. Two of them would hold winlogon's
                  main thread up until the sound card is ready; in their place
                  it gets routines that leave the work to other threads
                  (exwinlogon_sound.c), as Windows XP's winlogon does.
  No file is changed; Windows 2000's own Safe Mode rule (no wait for the
  network at all) is not touched.

  WHEN IT IS INSTALLED
  --------------------
  winlogon loads its notification packages only for the first event, which is
  after the wait, so that is too late. ExCompat, which is in winlogon from the
  start (AppInit_DLLs, loaded with user32), loads this DLL there and calls
  ExWinlogonStartup before winlogon's own code runs, on the thread that becomes
  winlogon's main thread.
===========================================================================*/
#include "excore.h"
#include "exwinlogon.h"

/* LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING and POLICY_PRIMARY_DOMAIN_INFO
   (ntsecapi.h). */
typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    PVOID  ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} LSA_OBJECT_ATTRIBUTES_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} LSA_UNICODE_STRING_;

typedef struct {
    LSA_UNICODE_STRING_ Name;          /* the domain's or the workgroup's */
    PVOID               Sid;           /* NULL: a workgroup               */
} POLICY_PRIMARY_DOMAIN_INFO_;

__declspec(dllimport) HMODULE  WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HMODULE  WINAPI LoadLibraryA(LPCSTR fileName);
__declspec(dllimport) FARPROC  WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD    WINAPI GetLastError(void);
__declspec(dllimport) void     WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD    WINAPI GetCurrentThreadId(void);
__declspec(dllimport) VOID     WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HANDLE   WINAPI OpenEventW(DWORD access, BOOL inheritHandle, LPCWSTR name);
__declspec(dllimport) HANDLE   WINAPI OpenServiceW(HANDLE manager, LPCWSTR name, DWORD access);
__declspec(dllimport) ULONG_PTR WINAPI SetTimer(HANDLE window, ULONG_PTR timerId, UINT milliseconds, PVOID routine);
__declspec(dllimport) LONG     WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access,
                                                    HANDLE *result);
__declspec(dllimport) LONG     WINAPI RegQueryValueExW(HANDLE key, LPCWSTR valueName, DWORD *reserved, DWORD *type,
                                                       BYTE *data, DWORD *dataBytes);
__declspec(dllimport) LONG     WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) NTSTATUS WINAPI LsaOpenPolicy(PVOID systemName, LSA_OBJECT_ATTRIBUTES_ *attributes,
                                                    ULONG access, PVOID *policy);
__declspec(dllimport) NTSTATUS WINAPI LsaQueryInformationPolicy(PVOID policy, ULONG informationClass,
                                                                PVOID *information);
__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(PVOID memory);
__declspec(dllimport) NTSTATUS WINAPI LsaClose(PVOID policy);
/* Windows XP's, from ExNtdll. */
__declspec(dllimport) NTSTATUS WINAPI LdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie);
__declspec(dllimport) NTSTATUS WINAPI LdrUnlockLoaderLock(ULONG flags, ULONG cookie);

#define HKEY_LOCAL_MACHINE_                   ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_READ_                             0x00020019UL
#define REG_DWORD_                            4
#define ERROR_FILE_NOT_FOUND_                 2L
#define ERROR_NOT_SAFEBOOT_SERVICE_           1084L      /* this service cannot be started in Safe Mode */
#define ERROR_NO_NETWORK_                     1222L      /* the network is not present or not started */
#define POLICY_VIEW_LOCAL_INFORMATION_        0x00000001UL
#define POLICY_PRIMARY_DOMAIN_INFORMATION     3

/* How often WaitForServiceToStart looks at a service, in milliseconds. */
#define SERVICE_LOOK_INTERVAL_2000            500
#define SERVICE_LOOK_INTERVAL_XP              50

/* How long winmm.dll pauses before it registers for device arrivals again, in
   milliseconds; and the shorter pauses that take the place of the first one. */
#define DEVICE_REGISTRATION_PAUSE_2000        3000
#define DEVICE_REGISTRATION_PAUSE             50
#define DEVICE_REGISTRATION_SHORT_PAUSES      (DEVICE_REGISTRATION_PAUSE_2000 / DEVICE_REGISTRATION_PAUSE)

/* The event the Workstation service sets once the redirector and the multiple
   UNC provider are up (two blanks, as wkssvc.dll writes it). An object name,
   the same in every language of Windows. */
static const WCHAR kNetworkReadyEventName[] = L"wkssvc:  MUP finished initializing event";

/* The services WaitForServices waits for, as winlogon spells them. */
static const LPCWSTR kServicesWaitedFor[] = { L"SamSs", L"NETLOGON", L"RpcSs" };

/* What winlogon's imports pointed at before. */
static HANDLE (WINAPI *g_winlogonOpenEventW)(DWORD access, BOOL inheritHandle, LPCWSTR name) = OpenEventW;
static HANDLE (WINAPI *g_winlogonOpenServiceW)(HANDLE manager, LPCWSTR name, DWORD access) = OpenServiceW;
static VOID   (WINAPI *g_winlogonSleep)(DWORD milliseconds) = Sleep;
static HMODULE (WINAPI *g_winlogonLoadLibraryA)(LPCSTR fileName) = LoadLibraryA;
static FARPROC (WINAPI *g_winlogonGetProcAddress)(HMODULE module, LPCSTR name) = GetProcAddress;
/* ... and winmm.dll's. */
static ULONG_PTR (WINAPI *g_winmmSetTimer)(HANDLE window, ULONG_PTR timerId, UINT milliseconds,
                                            PVOID routine) = SetTimer;

static DWORD g_mainThreadId;           /* winlogon's main thread runs WaitForServices */
static BOOL  g_waitingForAService;     /* touched by the main thread alone            */
static ULONG g_shortPausesMade;        /* touched by winmm's notification thread alone */

static BOOL SameName(LPCWSTR first, LPCWSTR second)
{
    while (*first == *second) {
        if (*first == 0) return TRUE;
        first++;
        second++;
    }
    return FALSE;
}

/* WaitForNetwork under winlogon's key: the administrator wants the wait on a
   machine outside a domain, too (Windows XP's setting; Windows 2000 knows
   nothing of it). */
static BOOL AdministratorAsksForTheWait(void)
{
    HANDLE winlogonKey;
    DWORD  waitForNetwork = 0, type = 0, bytes = sizeof(waitForNetwork);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0,
                      KEY_READ_, &winlogonKey) != 0)
        return FALSE;
    if (RegQueryValueExW(winlogonKey, L"WaitForNetwork", NULL, &type, (BYTE *)&waitForNetwork, &bytes) != 0 ||
        type != REG_DWORD_)
        waitForNetwork = 0;
    RegCloseKey(winlogonKey);
    return waitForNetwork != 0;
}

/* Windows XP's WsInAWorkgroup: the primary domain of the local security policy
   has a SID only on a member of a domain. A policy that cannot be read counts
   as a domain -- the wait stays. */
static BOOL MachineIsInAWorkgroup(void)
{
    LSA_OBJECT_ATTRIBUTES_ attributes = { sizeof(attributes), NULL, NULL, 0, NULL, NULL };
    POLICY_PRIMARY_DOMAIN_INFO_ *primaryDomain = NULL;
    PVOID policy;
    BOOL  inAWorkgroup = FALSE;

    if (LsaOpenPolicy(NULL, &attributes, POLICY_VIEW_LOCAL_INFORMATION_, &policy) < 0) return FALSE;
    if (LsaQueryInformationPolicy(policy, POLICY_PRIMARY_DOMAIN_INFORMATION, (PVOID *)&primaryDomain) >= 0 &&
        primaryDomain != NULL)
        inAWorkgroup = primaryDomain->Sid == NULL;
    if (primaryDomain != NULL) LsaFreeMemory(primaryDomain);
    LsaClose(policy);
    return inAWorkgroup;
}

/* The kernel's own record of a Safe Mode start (a volatile key), and the two
   lists of what is started in it. */
#define SAFE_BOOT_KEY                         L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot"
#define SAFE_BOOT_MINIMAL                     1
#define SAFE_BOOT_NETWORK                     2

/* Does the service controller leave this service out of the present start? Its
   own rule (ScStartService): in Safe Mode, minimal or with networking, a
   service needs a key of its name in the list. Anything unclear is a no: the
   wait stays. */
static BOOL LeftOutOfSafeMode(LPCWSTR serviceName)
{
    HANDLE option, list, entry;
    DWORD  mode = 0, type = 0, bytes = sizeof(mode);
    LONG   result;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, SAFE_BOOT_KEY L"\\Option", 0, KEY_READ_, &option) != 0) return FALSE;
    result = RegQueryValueExW(option, L"OptionValue", NULL, &type, (BYTE *)&mode, &bytes);
    RegCloseKey(option);
    if (result != 0 || type != REG_DWORD_ || (mode != SAFE_BOOT_MINIMAL && mode != SAFE_BOOT_NETWORK)) return FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, mode == SAFE_BOOT_MINIMAL ? SAFE_BOOT_KEY L"\\Minimal"
                                                                     : SAFE_BOOT_KEY L"\\Network",
                      0, KEY_READ_, &list) != 0)
        return FALSE;
    result = RegOpenKeyExW(list, serviceName, 0, KEY_READ_, &entry);
    if (result == 0) RegCloseKey(entry);
    RegCloseKey(list);
    return result == ERROR_FILE_NOT_FOUND_;
}

/* winlogon.exe's OpenServiceW: the service its main thread opened last is the
   one the pauses that follow belong to. */
static HANDLE WINAPI StartupOpenServiceW(HANDLE manager, LPCWSTR name, DWORD access)
{
    if (GetCurrentThreadId() == g_mainThreadId) {
        ULONG index;
        g_waitingForAService = FALSE;
        for (index = 0; index < sizeof(kServicesWaitedFor) / sizeof(kServicesWaitedFor[0]); index++)
            if (name != NULL && SameName(name, kServicesWaitedFor[index])) g_waitingForAService = TRUE;
        if (g_waitingForAService && LeftOutOfSafeMode(name)) {
            g_waitingForAService = FALSE;
            SetLastError(ERROR_NOT_SAFEBOOT_SERVICE_);
            return NULL;
        }
    }
    return g_winlogonOpenServiceW(manager, name, access);
}

/* winlogon.exe's Sleep. */
static VOID WINAPI StartupSleep(DWORD milliseconds)
{
    if (milliseconds == SERVICE_LOOK_INTERVAL_2000 && GetCurrentThreadId() == g_mainThreadId && g_waitingForAService)
        milliseconds = SERVICE_LOOK_INTERVAL_XP;
    g_winlogonSleep(milliseconds);
}

/* winmm.dll's SetTimer, in winlogon: the pause before the next registration for
   device arrivals (its only timer without a number and a routine). */
static ULONG_PTR WINAPI StartupSetTimer(HANDLE window, ULONG_PTR timerId, UINT milliseconds, PVOID routine)
{
    if (milliseconds == DEVICE_REGISTRATION_PAUSE_2000 && timerId == 0 && routine == NULL &&
        g_shortPausesMade < DEVICE_REGISTRATION_SHORT_PAUSES) {
        g_shortPausesMade++;
        milliseconds = DEVICE_REGISTRATION_PAUSE;
    }
    return g_winmmSetTimer(window, timerId, milliseconds, routine);
}

/* TRUE when a file name is winmm.dll's, in any letter case. */
static BOOL IsWinmm(LPCSTR fileName)
{
    static const char winmmName[] = "winmm.dll";
    ULONG index;
    for (index = 0; index < sizeof(winmmName); index++) {
        char character = fileName[index];
        if (character >= 'A' && character <= 'Z') character = (char)(character + ('a' - 'A'));
        if (character != winmmName[index]) return FALSE;
    }
    return TRUE;
}

/* winlogon.exe's LoadLibraryA: how its delay-load code gets winmm.dll. winmm
   creates its notification thread while it is being loaded, and winlogon loads
   it on a thread of the lowest priority: the new thread would have asked the
   Plug and Play service and set its timer before this routine got the processor
   back. A new thread starts by taking the loader lock, so holding that lock
   until the timer's import is redirected decides the order on any number of
   processors. */
static HMODULE WINAPI StartupLoadLibraryA(LPCSTR fileName)
{
    HMODULE module;
    ULONG   cookie = 0;
    DWORD   error;

    if (fileName == NULL || !IsWinmm(fileName)) return g_winlogonLoadLibraryA(fileName);
    LdrLockLoaderLock(0, NULL, &cookie);
    module = g_winlogonLoadLibraryA(fileName);
    error = GetLastError();
    if (module != NULL)
        ExCoreRedirectImport(module, "user32.dll", "SetTimer", (PVOID)StartupSetTimer, (PVOID *)&g_winmmSetTimer);
    LdrUnlockLoaderLock(0, cookie);                      /* a cookie of 0 releases nothing */
    SetLastError(error);
    return module;
}

/* winlogon.exe's GetProcAddress: its delay-load code finds winmm's functions
   with it, once each, and keeps the answers. A name below 65536 is no name but
   an ordinal; no function of winmm's is asked for that way. */
static FARPROC WINAPI StartupGetProcAddress(HMODULE module, LPCSTR name)
{
    FARPROC address = g_winlogonGetProcAddress(module, name);
    if (address != NULL && (ULONG_PTR)name >= 0x10000) address = (FARPROC)ExWinlogonSoundRoutine(name, (PVOID)address);
    return address;
}

/* winlogon.exe's OpenEventW. Asked for the Workstation service's event by a
   machine that need not wait for the network, it says so; everything else goes
   to Windows. winlogon asks once SamSs runs, so the LSA answers here. */
static HANDLE WINAPI StartupOpenEventW(DWORD access, BOOL inheritHandle, LPCWSTR name)
{
    if (name != NULL && SameName(name, kNetworkReadyEventName)) {
        g_waitingForAService = FALSE;                    /* WaitForMUP counts its pauses */
        if (MachineIsInAWorkgroup() && !AdministratorAsksForTheWait()) {
            SetLastError(ERROR_NO_NETWORK_);
            return NULL;
        }
    }
    return g_winlogonOpenEventW(access, inheritHandle, name);
}

void WINAPI ExWinlogonStartup(void)
{
    HMODULE winlogon = GetModuleHandleW(NULL);
    /* A winlogon without one of these imports (none is known) keeps its own
       behaviour there. */
    g_mainThreadId = GetCurrentThreadId();
    ExWinlogonPrepareSounds();
    ExCoreRedirectImport(winlogon, "advapi32.dll", "OpenServiceW", (PVOID)StartupOpenServiceW,
                         (PVOID *)&g_winlogonOpenServiceW);
    ExCoreRedirectImport(winlogon, "kernel32.dll", "Sleep", (PVOID)StartupSleep, (PVOID *)&g_winlogonSleep);
    ExCoreRedirectImport(winlogon, "kernel32.dll", "OpenEventW", (PVOID)StartupOpenEventW,
                         (PVOID *)&g_winlogonOpenEventW);
    ExCoreRedirectImport(winlogon, "kernel32.dll", "LoadLibraryA", (PVOID)StartupLoadLibraryA,
                         (PVOID *)&g_winlogonLoadLibraryA);
    ExCoreRedirectImport(winlogon, "kernel32.dll", "GetProcAddress", (PVOID)StartupGetProcAddress,
                         (PVOID *)&g_winlogonGetProcAddress);
}
