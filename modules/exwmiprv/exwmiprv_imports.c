/*===========================================================================
  exwmiprv_imports.c -- what the DLL of a provider gets in place of a function of
                        Windows 2000's.

  Windows XP's providers count on Windows XP's DLLs. Where a function is missing on
  Windows 2000 the system's own DLLs have it from ExWrapper; where one is there and
  does something else, it has to go on doing that for the programs of Windows 2000.
  So the difference is made here, in the import table of the provider's DLL as it
  stands in this process's memory (kReplacements):

    GetProcAddress        gives PrintUIEntryW of printui.dll as Windows XP's
                          provider calls it (exwmiprv_printers.c).

    CM_Open_DevNode_Key   of setupapi.dll. A device's "software key" is the one
                          of its driver in the registry. For a device that has no
                          driver Windows 2000 makes one, writes its name into the
                          device's settings and opens it, also when it was asked for
                          an existing one only (RegDisposition_OpenExisting); Windows
                          XP answers CR_NO_SUCH_REGISTRY_KEY. Windows XP's provider
                          of Win32_PnPSignedDriver asks for the key of every device:
                          a query must not leave driver keys behind for the devices
                          without a driver.

    CoCreateInstance, CoImpersonateClient
                          for the few providers that Windows XP runs in WMI's own
                          process (exwmiprv_insidewmi.c), and the first one for the
                          library one of them has its messages from
                          (exwmiprv_received.c).
===========================================================================*/
#include "exwmiprv.h"

__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, PDWORD oldProtection);

#define PAGE_READWRITE_                 0x04u

static BOOL IsText(LPCSTR first, LPCSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/*---------------------------------------------------------------------------
  The functions.
---------------------------------------------------------------------------*/
static FARPROC WINAPI FindForProvider(HMODULE module, LPCSTR name)
{
    FARPROC found = GetProcAddress(module, name);
    BOOL isNumber = (ULONG_PTR)name <= 0xFFFF;
    return found != NULL && !isNumber && IsText(name, "PrintUIEntryW") ? (FARPROC)PrinterCommand : found;
}

typedef DWORD (WINAPI *OPEN_DEVICE_KEY)(DWORD device, DWORD access, ULONG hardwareProfile, ULONG disposition, HKEY *key, ULONG kind);
typedef DWORD (WINAPI *GET_DEVICE_PROPERTY)(DWORD device, ULONG property, ULONG *type, PVOID buffer, ULONG *bytes, ULONG flags);
#define CR_FAILURE_                     0x13u
#define CR_NO_SUCH_VALUE_               0x25u
#define CR_NO_SUCH_REGISTRY_KEY_        0x2Eu
#define CM_DRP_DRIVER_                  0x0Au   /* the name of the driver's key                    */
#define CM_REGISTRY_SOFTWARE_           1u      /* ... which is the kind of key asked for          */
#define OPEN_EXISTING_KEY               1u      /* RegDisposition_OpenExisting                      */

static DWORD WINAPI OpenDeviceKey(DWORD device, DWORD access, ULONG hardwareProfile, ULONG disposition, HKEY *key, ULONG kind)
{
    HMODULE setupLibrary = GetModuleHandleW(L"setupapi.dll");               /* the provider has it loaded */
    OPEN_DEVICE_KEY open = (OPEN_DEVICE_KEY)GetProcAddress(setupLibrary, "CM_Open_DevNode_Key");
    GET_DEVICE_PROPERTY getProperty = (GET_DEVICE_PROPERTY)GetProcAddress(setupLibrary, "CM_Get_DevNode_Registry_PropertyW");
    ULONG bytes = 0;
    if (open == NULL || getProperty == NULL) return CR_FAILURE_;
    if (kind == CM_REGISTRY_SOFTWARE_ && disposition == OPEN_EXISTING_KEY &&
        getProperty(device, CM_DRP_DRIVER_, NULL, NULL, &bytes, 0) == CR_NO_SUCH_VALUE_) return CR_NO_SUCH_REGISTRY_KEY_;
    return open(device, access, hardwareProfile, disposition, key, kind);
}

/*---------------------------------------------------------------------------
  The import table.
---------------------------------------------------------------------------*/
static const struct { LPCSTR Name; FARPROC Replacement; DWORD For; } kReplacements[] = {
    { "GetProcAddress",      (FARPROC)FindForProvider,      LIBRARY_OF_A_PROVIDER | LIBRARY_INSIDE_WMI },
    { "CM_Open_DevNode_Key", (FARPROC)OpenDeviceKey,        LIBRARY_OF_A_PROVIDER | LIBRARY_INSIDE_WMI },
    { "CoCreateInstance",    (FARPROC)CreateInsideWmi,      LIBRARY_INSIDE_WMI },
    { "CoImpersonateClient", (FARPROC)ImpersonateInsideWmi, LIBRARY_INSIDE_WMI },
    { "CoCreateInstance",    (FARPROC)CreateForMessages,    LIBRARY_OF_MESSAGES },
};
#define REPLACEMENTS (sizeof(kReplacements) / sizeof(kReplacements[0]))

typedef struct { WORD Magic, Unused[29]; LONG NewHeader; } DOS_HEADER;
typedef struct { DWORD Names, Stamp, Chain, Library, Addresses; } IMPORTED_LIBRARY;
#define IMPORT_DIRECTORY_AT             (24u + 96u + 8u)        /* from "PE\0\0": the second directory */
#define IS_IMPORTED_BY_NUMBER           0x80000000u

static void Replace(FARPROC *address, LPCSTR name, DWORD kind)
{
    DWORD index, protection;
    for (index = 0; index < REPLACEMENTS; index++) {
        if ((kReplacements[index].For & kind) == 0 || !IsText(name, kReplacements[index].Name)) continue;
        if (!VirtualProtect(address, sizeof(*address), PAGE_READWRITE_, &protection)) return;
        *address = kReplacements[index].Replacement;
        VirtualProtect(address, sizeof(*address), protection, &protection);
        return;
    }
}

void PrepareLibrary(HMODULE module, DWORD kind)
{
    BYTE *image = (BYTE *)module;
    DWORD directory = *(DWORD *)(image + ((DOS_HEADER *)image)->NewHeader + IMPORT_DIRECTORY_AT);
    IMPORTED_LIBRARY *library;

    if (directory == 0) return;
    for (library = (IMPORTED_LIBRARY *)(image + directory); library->Library != 0; library++) {
        const DWORD *names = (const DWORD *)(image + library->Names);
        FARPROC *addresses = (FARPROC *)(image + library->Addresses);
        if (library->Names == 0) continue;
        for (; *names != 0; names++, addresses++)
            if ((*names & IS_IMPORTED_BY_NUMBER) == 0) Replace(addresses, (LPCSTR)(image + *names + 2), kind);
    }
}
