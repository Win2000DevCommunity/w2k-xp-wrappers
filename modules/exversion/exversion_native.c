/*===========================================================================
  exversion_native.c -- the Windows 2000 routines ExVersion builds on.

  The augmented kernel32 forwards GetVersion, GetVersionExA, GetVersionExW,
  VerifyVersionInfoA and VerifyVersionInfoW by name to ExVersion and keeps
  each original reachable at an ordinal-only alias (EXV_FIRST_ALIAS_ORDINAL +
  its EXV_NATIVE_ROUTINE index). Every call ExVersion does not answer with
  Windows XP's rules goes to that original unchanged. From ntdll it needs
  RtlGetVersion (what VerifyVersionInfo compares against, as on Windows XP),
  the two string routines GetVersionExA converts its text with, and the three
  registry routines the module policy and the running system's service pack
  are read with (ExvReadRegistryValue, below).

  Resolution happens once per process: in DllMain (DLL_PROCESS_ATTACH runs
  under the loader lock, where GetProcAddress is always safe and kernel32 --
  ExVersion's only dependency -- is already initialised), or, should a version
  call reach ExVersion before its DllMain has run (a DLL initialised earlier
  that asks for the version in its own DllMain), by that first call.
  Resolution is idempotent: concurrent resolvers compute identical addresses,
  and the "resolved" state is published with an interlocked exchange after
  every address has been stored, so a thread that sees it reads complete data.
===========================================================================*/
#include "exversion_private.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procName);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* Our own image (the linker defines __ImageBase at its first byte, the DOS
   header): a name lookup that resolves INTO this image is kernel32's forwarder
   coming back here, never the genuine routine. */
extern const BYTE __ImageBase[];

/* The kernel32 name of each routine, in EXV_NATIVE_ROUTINE order (used only
   with a kernel32 that does not carry the aliases, such as Windows XP's own
   when the host or comparative tests load ExVersion there). */
static const char *const g_nativeRoutineNames[ExvNativeRoutineCount] = {
    "GetVersion", "GetVersionExA", "GetVersionExW", "VerifyVersionInfoA", "VerifyVersionInfoW",
};

#define RESOLUTION_PENDING 0
#define RESOLUTION_DONE    2

static void *g_nativeRoutine[ExvNativeRoutineCount];
static EXV_NTDLL_ROUTINES g_ntdllRoutines;
static LONG volatile g_resolutionState = RESOLUTION_PENDING;

/* TRUE when address lies inside this module's image. */
static BOOL IsInsideThisModule(const void *address)
{
    const BYTE *imageBase = __ImageBase;
    LONG  peHeaderOffset = *(const LONG *)(imageBase + 0x3C);               /* IMAGE_DOS_HEADER.e_lfanew         */
    DWORD imageSize = *(const DWORD *)(imageBase + peHeaderOffset + 0x50);  /* IMAGE_OPTIONAL_HEADER.SizeOfImage */
    return (const BYTE *)address >= imageBase && (const BYTE *)address < imageBase + imageSize;
}

void ExvResolveNativeRoutines(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR ntdllName[]    = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE kernel32, ntdll;
    int routine;

    if (g_resolutionState == RESOLUTION_DONE) return;

    kernel32 = GetModuleHandleW(kernel32Name);
    if (kernel32 != NULL) {
        for (routine = 0; routine < ExvNativeRoutineCount; routine++) {
            /* 1. The ordinal-only alias of the untouched original. */
            void *address = (void *)GetProcAddress(kernel32,
                                                   (LPCSTR)(ULONG_PTR)(EXV_FIRST_ALIAS_ORDINAL + routine));
            /* 2. No alias: a kernel32 that does not forward the name, whose name
                  IS the original -- unless it leads back here (a forwarding
                  kernel32 without its aliases, which must never be called). */
            if (address == NULL) {
                address = (void *)GetProcAddress(kernel32, g_nativeRoutineNames[routine]);
                if (address != NULL && IsInsideThisModule(address)) address = NULL;
            }
            g_nativeRoutine[routine] = address;
        }
    }

    ntdll = GetModuleHandleW(ntdllName);
    if (ntdll != NULL) {
        *(FARPROC *)&g_ntdllRoutines.RtlGetVersion        = GetProcAddress(ntdll, "RtlGetVersion");
        *(FARPROC *)&g_ntdllRoutines.RtlInitUnicodeString = GetProcAddress(ntdll, "RtlInitUnicodeString");
        *(FARPROC *)&g_ntdllRoutines.RtlUnicodeStringToAnsiString =
            GetProcAddress(ntdll, "RtlUnicodeStringToAnsiString");
        *(FARPROC *)&g_ntdllRoutines.NtOpenKey            = GetProcAddress(ntdll, "NtOpenKey");
        *(FARPROC *)&g_ntdllRoutines.NtQueryValueKey      = GetProcAddress(ntdll, "NtQueryValueKey");
        *(FARPROC *)&g_ntdllRoutines.NtClose              = GetProcAddress(ntdll, "NtClose");
        *(FARPROC *)&g_ntdllRoutines.NtQueryVirtualMemory = GetProcAddress(ntdll, "NtQueryVirtualMemory");
        *(FARPROC *)&g_ntdllRoutines.RtlPrefixUnicodeString =
            GetProcAddress(ntdll, "RtlPrefixUnicodeString");
    }

    InterlockedExchange(&g_resolutionState, RESOLUTION_DONE);
}

void *ExvNative(EXV_NATIVE_ROUTINE routine)
{
    if (g_resolutionState != RESOLUTION_DONE) ExvResolveNativeRoutines();
    return g_nativeRoutine[routine];
}

const EXV_NTDLL_ROUTINES *ExvNtdll(void)
{
    if (g_resolutionState != RESOLUTION_DONE) ExvResolveNativeRoutines();
    return &g_ntdllRoutines;
}

/*===========================================================================
  One registry value, read with ntdll's own routines: ExVersion runs in
  winlogon and lsass and adds no dependency to them (no advapi32).
===========================================================================*/
#define EXV_OBJ_CASE_INSENSITIVE                 0x00000040u
#define EXV_KEY_QUERY_VALUE                      0x00000001u
#define EXV_KEY_VALUE_PARTIAL_INFORMATION_CLASS  2u        /* KeyValuePartialInformation */

#define EXV_STATUS_OBJECT_NAME_NOT_FOUND   ((NTSTATUS)0xC0000034L)  /* no such key or value   */
#define EXV_STATUS_OBJECT_PATH_NOT_FOUND   ((NTSTATUS)0xC000003AL)  /* a parent key is missing */
#define EXV_STATUS_BUFFER_OVERFLOW         ((NTSTATUS)0x80000005L)  /* the value is too long  */
#define EXV_STATUS_BUFFER_TOO_SMALL        ((NTSTATUS)0xC0000023L)

/* A counted string over a NUL-terminated constant (RtlInitUnicodeString's work). */
static void ExvCountedString(EXV_UNICODE_STRING *counted, const WCHAR *text)
{
    USHORT characters = 0;
    while (text[characters] != 0) characters++;
    counted->Length        = (USHORT)(characters * sizeof(WCHAR));
    counted->MaximumLength = (USHORT)((characters + 1) * sizeof(WCHAR));
    counted->Buffer        = (PWSTR)text;
}

EXV_REGISTRY_READING ExvReadRegistryValue(const WCHAR *keyPath, const WCHAR *valueName,
                                          EXV_KEY_VALUE_PARTIAL_INFORMATION *value, ULONG valueBytes)
{
    const EXV_NTDLL_ROUTINES *ntdll = ExvNtdll();
    EXV_UNICODE_STRING    keyName, valueNameString;
    EXV_OBJECT_ATTRIBUTES attributes;
    HANDLE                key = NULL;
    NTSTATUS              status;
    ULONG                 resultLength = 0;

    if (ntdll->NtOpenKey == NULL || ntdll->NtQueryValueKey == NULL || ntdll->NtClose == NULL)
        return ExvRegistryNotRead;

    ExvCountedString(&keyName, keyPath);
    ExvCountedString(&valueNameString, valueName);
    attributes.Length                   = sizeof(attributes);
    attributes.RootDirectory            = NULL;
    attributes.ObjectName               = &keyName;
    attributes.Attributes               = EXV_OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor       = NULL;
    attributes.SecurityQualityOfService = NULL;

    status = ntdll->NtOpenKey(&key, EXV_KEY_QUERY_VALUE, &attributes);
    if (status == EXV_STATUS_OBJECT_NAME_NOT_FOUND || status == EXV_STATUS_OBJECT_PATH_NOT_FOUND)
        return ExvRegistryAbsent;
    if (status != 0 || key == NULL) return ExvRegistryNotRead;

    status = ntdll->NtQueryValueKey(key, &valueNameString, EXV_KEY_VALUE_PARTIAL_INFORMATION_CLASS,
                                    value, valueBytes, &resultLength);
    ntdll->NtClose(key);
    if (status == EXV_STATUS_OBJECT_NAME_NOT_FOUND) return ExvRegistryAbsent;
    /* longer than the caller's buffer: not a value of the kind the caller reads */
    if (status == EXV_STATUS_BUFFER_OVERFLOW || status == EXV_STATUS_BUFFER_TOO_SMALL) return ExvRegistryAbsent;
    if (status != 0) return ExvRegistryNotRead;
    return ExvRegistryFound;
}
