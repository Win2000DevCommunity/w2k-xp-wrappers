/*===========================================================================
  exnls_native.c -- the genuine Windows 2000 routines behind kernel32's
                    redirected locale exports.

  The augmented kernel32 forwards each locale function by name to ExNls and
  keeps the original code reachable at an ordinal-only alias (ordinals 1102..
  in the order of EXNLS_NATIVE_ROUTINE; tools/augment_sysrepl_office.py). Every
  request that is not about the invariant locale is passed to that original
  untouched, so the routines must be known before the first call.

  Resolution happens once per process: in DllMain (DLL_PROCESS_ATTACH runs
  under the loader lock, where GetProcAddress is always safe and kernel32 --
  our only dependency -- is already initialised), or, should a locale call
  reach us before our DllMain has run (a DLL initialised earlier that calls a
  locale function from its own DllMain), by that first call. Resolution is
  idempotent: concurrent resolvers compute identical addresses, and the
  "resolved" state is published with an interlocked exchange after every
  address has been stored, so a thread that sees it reads complete data.
===========================================================================*/
#include "exnls_private.h"

/* Our own image (the linker defines __ImageBase at its first byte, the DOS
   header): a name lookup that resolves INTO this image is kernel32's
   forwarder coming back here, never the genuine routine. */
extern const BYTE __ImageBase[];

/* The kernel32 name of each routine, in EXNLS_NATIVE_ROUTINE order (used
   only with a kernel32 that does not carry the aliases). */
static const char *const g_nativeRoutineNames[ExNlsNativeRoutineCount] = {
    "CompareStringW",     "CompareStringA",     "LCMapStringW",        "LCMapStringA",
    "GetLocaleInfoW",     "GetLocaleInfoA",     "IsValidLocale",       "GetStringTypeExA",
    "GetStringTypeA",     "GetNumberFormatW",   "GetNumberFormatA",    "GetCurrencyFormatW",
    "GetCurrencyFormatA", "GetDateFormatW",     "GetDateFormatA",      "GetTimeFormatW",
    "GetTimeFormatA",     "GetCalendarInfoW",   "GetCalendarInfoA",    "EnumDateFormatsW",
    "EnumDateFormatsA",   "EnumDateFormatsExW", "EnumDateFormatsExA",  "EnumTimeFormatsW",
    "EnumTimeFormatsA",   "EnumCalendarInfoW",  "EnumCalendarInfoA",   "EnumCalendarInfoExW",
    "EnumCalendarInfoExA", "GetStringTypeExW",
};

#define RESOLUTION_PENDING 0
#define RESOLUTION_DONE    2

static void *g_nativeRoutine[ExNlsNativeRoutineCount];
static EXNLS_NTDLL_ROUTINES g_ntdllRoutines;
static LONG volatile g_resolutionState = RESOLUTION_PENDING;

__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* TRUE when address lies inside this module's image. */
static BOOL IsInsideThisModule(const void *address)
{
    const BYTE *imageBase = __ImageBase;
    LONG peHeaderOffset = *(const LONG *)(imageBase + 0x3C);                 /* IMAGE_DOS_HEADER.e_lfanew          */
    DWORD imageSize = *(const DWORD *)(imageBase + peHeaderOffset + 0x50);   /* IMAGE_OPTIONAL_HEADER.SizeOfImage  */
    return (const BYTE *)address >= imageBase && (const BYTE *)address < imageBase + imageSize;
}

void ExNlsResolveNativeRoutines(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR ntdllName[]    = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE kernel32, ntdll;
    int routine;

    if (g_resolutionState == RESOLUTION_DONE) return;

    kernel32 = GetModuleHandleW(kernel32Name);
    if (kernel32 != NULL) {
        for (routine = 0; routine < ExNlsNativeRoutineCount; routine++) {
            /* 1. The ordinal-only alias of the untouched original. */
            void *address = (void *)GetProcAddress(kernel32,
                                                   (LPCSTR)(ULONG_PTR)(EXNLS_FIRST_ALIAS_ORDINAL + routine));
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
        *(FARPROC *)&g_ntdllRoutines.NtOpenKey            = GetProcAddress(ntdll, "NtOpenKey");
        *(FARPROC *)&g_ntdllRoutines.NtQueryValueKey      = GetProcAddress(ntdll, "NtQueryValueKey");
        *(FARPROC *)&g_ntdllRoutines.NtEnumerateValueKey  = GetProcAddress(ntdll, "NtEnumerateValueKey");
        *(FARPROC *)&g_ntdllRoutines.NtOpenThreadToken    = GetProcAddress(ntdll, "NtOpenThreadToken");
        *(FARPROC *)&g_ntdllRoutines.NtOpenSection        = GetProcAddress(ntdll, "NtOpenSection");
        *(FARPROC *)&g_ntdllRoutines.NtMapViewOfSection   = GetProcAddress(ntdll, "NtMapViewOfSection");
        *(FARPROC *)&g_ntdllRoutines.NtUnmapViewOfSection = GetProcAddress(ntdll, "NtUnmapViewOfSection");
        *(FARPROC *)&g_ntdllRoutines.NtClose              = GetProcAddress(ntdll, "NtClose");
        *(FARPROC *)&g_ntdllRoutines.RtlUpcaseUnicodeChar = GetProcAddress(ntdll, "RtlUpcaseUnicodeChar");
    }

    InterlockedExchange(&g_resolutionState, RESOLUTION_DONE);
}

void *ExNlsNative(EXNLS_NATIVE_ROUTINE routine)
{
    void *address;
    if (g_resolutionState != RESOLUTION_DONE) ExNlsResolveNativeRoutines();
    address = g_nativeRoutine[routine];
    if (address == NULL) SetLastError(EXNLS_ERROR_PROC_NOT_FOUND);
    return address;
}

const EXNLS_NTDLL_ROUTINES *ExNlsNtdllRoutines(void)
{
    if (g_resolutionState != RESOLUTION_DONE) ExNlsResolveNativeRoutines();
    return &g_ntdllRoutines;
}

void ExNlsInitCountedString(NLS_UNICODE_STRING *name, const WCHAR *text)
{
    int length = ExNlsWideLength(text);
    name->Buffer = (PWSTR)text;
    name->Length = (USHORT)(length * sizeof(WCHAR));
    name->MaximumLength = (USHORT)((length + 1) * sizeof(WCHAR));
}

void ExNlsInitObjectAttributes(NLS_OBJECT_ATTRIBUTES *attributes, NLS_UNICODE_STRING *name,
                               const WCHAR *path)
{
    ExNlsInitCountedString(name, path);
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = name;
    attributes->Attributes = NLS_OBJ_CASE_INSENSITIVE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}
