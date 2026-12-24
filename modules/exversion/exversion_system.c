/*===========================================================================
  exversion_system.c -- the running system's own version, for the modules
                        that must see it in a program given another.

  WHY
  ---
  ExCompat and ExSpoof give a program another Windows version by rewriting
  the version fields of its PEB, which every version function reads; they
  keep no copy of what was there. Every module of such a program then sees
  the version the program was given (exversion_answer.c) -- except a module
  that drives the kernel by the version it is told, the Direct3D runtime: it
  must see the kernel it actually runs on. This unit reads that version from
  what the running system itself keeps, never from the PEB:

    * major and minor: KUSER_SHARED_DATA.NtMajorVersion / NtMinorVersion,
      which the kernel fills for every process;
    * the build: the file version of the ntdll.dll mapped in this process --
      its third part, 2195 on every Windows 2000 -- the build ntdll and the
      kernel were made in (ExNtdll's RtlGetNtVersionNumbers reads it the same
      way, modules/exntdll/exntdll.c);
    * the service pack: HKLM\SYSTEM\CurrentControlSet\Control\Windows,
      CSDVersion -- the REG_DWORD (major << 8 | minor) the kernel reads at
      boot and writes into the PEB of every process it creates
      (OSCSDVersion). Without that value, or with one that is not a DWORD,
      the kernel reports no service pack, and so does this unit. The minor
      number is not carried (EXC_VERSION holds the major only): it is 0 in
      every Windows 2000 service pack.

  Nothing of it depends on the system's language or on where Windows is
  installed.

  READING IT
  ----------
  Once per process, in ExVersion's DllMain -- before ExCompat, which
  initialises after ExVersion in every process (its imports of kernel32's
  version functions load ExVersion first), can arm its presentation of the
  service pack's registry record in a presented process (exc_registry
  version.c: there the value reads as the presented Windows keeps it, 0x300
  for Windows XP SP3, and a later read would get that) -- or, should that
  read fail, at the first call that needs it. The answer is kept (it cannot
  change while the system runs) and published with the same claim as the
  module policy (exversion_policy.c): the thread that moves the state from
  UNREAD to STORING writes the kept copy, then moves it to STORED. A read
  that fails for another reason than the value's absence -- a thread
  impersonating a client that may not read the key -- is not kept: that call
  is answered with the program's version, and the next call reads again.
===========================================================================*/
#include "exversion_private.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);

/* KUSER_SHARED_DATA, mapped read-only at the same address in every process:
   the version of the running system (the same fields exversion_answer.c
   compares a program's PEB with). */
#define EXV_SHARED_NT_MAJOR_VERSION  ((const volatile ULONG *)0x7FFE026Cu)
#define EXV_SHARED_NT_MINOR_VERSION  ((const volatile ULONG *)0x7FFE0270u)

static const WCHAR kNtdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };

/* HKLM\SYSTEM\CurrentControlSet\Control\Windows, value CSDVersion. */
static const WCHAR kWindowsControlKeyPath[] = {
    '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\',
    'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t','\\',
    'C','o','n','t','r','o','l','\\','W','i','n','d','o','w','s', 0 };
static const WCHAR kCsdVersionValueName[] = { 'C','S','D','V','e','r','s','i','o','n', 0 };

/* The build ntdll was made in: the third part of its file version. */
static BOOL ExvNtdllBuild(USHORT *build)
{
    HMODULE           ntdll = GetModuleHandleW(kNtdllName);
    EXC_FIXED_VERSION fixed;

    if (ntdll == NULL || !ExcImageFixedVersion(ExvReadLoadedModule, NULL, (const BYTE *)ntdll, &fixed))
        return FALSE;
    *build = (USHORT)(fixed.fileVersionLS >> 16);
    return TRUE;
}

/* The service pack's major number as the kernel read it at boot. */
static EXV_REGISTRY_READING ExvKernelServicePack(USHORT *servicePackMajor)
{
    /* ULONG-aligned room for the header and a DWORD */
    ULONG information[(sizeof(EXV_KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)) / sizeof(ULONG) + 1];
    EXV_KEY_VALUE_PARTIAL_INFORMATION *value = (EXV_KEY_VALUE_PARTIAL_INFORMATION *)information;
    EXV_REGISTRY_READING reading;

    *servicePackMajor = 0;
    reading = ExvReadRegistryValue(kWindowsControlKeyPath, kCsdVersionValueName, value, sizeof(information));
    if (reading == ExvRegistryNotRead) return ExvRegistryNotRead;
    if (reading == ExvRegistryFound && value->Type == EXV_REG_DWORD && value->DataLength == sizeof(ULONG))
        *servicePackMajor = value->Data[1];           /* (major << 8) | minor, little-endian */
    return ExvRegistryFound;                          /* no such DWORD: the kernel saw no service pack */
}

#define SYSTEM_VERSION_UNREAD   0
#define SYSTEM_VERSION_STORING  1
#define SYSTEM_VERSION_STORED   2

static LONG volatile g_systemVersionState = SYSTEM_VERSION_UNREAD;
static EXC_VERSION   g_systemVersion;

BOOL ExvRunningSystemVersion(EXC_VERSION *version)
{
    EXC_VERSION read;
    USHORT      build, servicePack;

    if (g_systemVersionState == SYSTEM_VERSION_STORED) {
        /* the kept copy was complete before the state became STORED; keep the
           compiler from reading it before the state */
        __asm__ __volatile__("" : : : "memory");
        *version = g_systemVersion;
        return TRUE;
    }

    if (!ExvNtdllBuild(&build)) return FALSE;                          /* never seen: no ntdll version */
    if (ExvKernelServicePack(&servicePack) != ExvRegistryFound) return FALSE;
    read.major       = *EXV_SHARED_NT_MAJOR_VERSION;
    read.minor       = *EXV_SHARED_NT_MINOR_VERSION;
    read.build       = build;
    read.servicePack = servicePack;

    if (InterlockedCompareExchange(&g_systemVersionState, SYSTEM_VERSION_STORING,
                                   SYSTEM_VERSION_UNREAD) == SYSTEM_VERSION_UNREAD) {
        g_systemVersion = read;
        InterlockedExchange(&g_systemVersionState, SYSTEM_VERSION_STORED);
    }
    *version = read;
    return TRUE;
}
