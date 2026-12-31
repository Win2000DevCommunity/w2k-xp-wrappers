/*===========================================================================
  exmsi_startup.c -- ExMsi's part of the programs msi.dll is in.

  Windows Installer's engine is a DLL, msi.dll, and runs in
      msiexec.exe /V                the service, which installs
      a program that installs       "msiexec.exe /i package", a setup program,
                                    Add/Remove Programs: there it shows the
                                    package's dialogs and then asks the service
      msiexec.exe -Embedding ...    a custom action server of the service; no
                                    engine is started in it
  The first two get this part (exmsi_private.h says what it does).

  ExKernel, which sees every DLL a program loads, calls ExMsiEngineStartup in a
  program that has msi.dll (modules/exkernel/exkernel_moduleparts.c) -- after
  each DLL, since a program can let go of msi.dll and load it again. msi.dll's
  imports are bound then, and nobody has asked it for anything yet.
===========================================================================*/
#include "exmsi_private.h"
#include "exlayers.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR path);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR path, UINT capacity);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD capacity);

/* The compiler copies larger structures with this one; there is no C runtime
   here. */
void *memcpy(void *target, const void *source, unsigned int bytes)
{
    unsigned int i;
    for (i = 0; i < bytes; i++) ((volatile BYTE *)target)[i] = ((const BYTE *)source)[i];
    return target;
}

/* Stands in for StgOpenStorage in msi.dll, which opens packages and transforms
   with it: the thread's engine is told about its package soon after. */
typedef LONG (WINAPI *PFN_StgOpenStorage)(LPCWSTR path, void *priority, DWORD mode, void *exclude, DWORD reserved,
                                          void **storage);
static PFN_StgOpenStorage g_openStorage;
static LONG WINAPI ExmStgOpenStorage(LPCWSTR path, void *priority, DWORD mode, void *exclude, DWORD reserved, void **storage)
{
    LONG result = g_openStorage(path, priority, mode, exclude, reserved, storage);
    if (result >= 0) ExmNoteOpenedFile(path);
    return result;
}

/*
 * Stands in for GetProcAddress in msi.dll. It looks up by name what not every
 * Windows has, among it the database of application compatibility, and what it
 * does not always need: OLE's compound files, a program's environment.
 */
static FARPROC WINAPI ExmGetProcAddress(HMODULE module, LPCSTR name)
{
    FARPROC replacement = NULL;

    if (module != NULL && (ULONG_PTR)name > 0xFFFFu) {                     /* (below that it is a number) */
        if (module == GetModuleHandleW(L"sdbapiu.dll")) {
            replacement = ExmCompatibilityFunction(module, name);
        } else if (module == GetModuleHandleW(L"kernel32.dll")) {
            if (ExmIsNamed(name, "GetEnvironmentStringsW"))  replacement = (FARPROC)ExmGetEnvironmentStringsW;
            if (ExmIsNamed(name, "FreeEnvironmentStringsW")) replacement = (FARPROC)ExmFreeEnvironmentStringsW;
        } else if (module == GetModuleHandleW(L"ole32.dll") && ExmIsNamed(name, "StgOpenStorage")) {
            g_openStorage = (PFN_StgOpenStorage)GetProcAddress(module, name);
            if (g_openStorage != NULL) replacement = (FARPROC)ExmStgOpenStorage;
        }
    }
    return replacement != NULL ? replacement : GetProcAddress(module, name);
}

/*
 * Stands in for LoadLibraryW in msi.dll. The database of application
 * compatibility is SDBAPIU.DLL's on Windows 2000 and APPHELP.DLL's on Windows
 * XP, where the functions have the same names. msi.dll goes by the version it
 * sees: in a program that was given Windows XP it asks for a library that is
 * not there, <system directory>\APPHELP. It gets the one that is.
 */
static HMODULE WINAPI ExmLoadLibraryW(LPCWSTR path)
{
    static const char kWindowsXp[] = "apphelp", kWindows2000[] = "sdbapiu";        /* (of one length) */
    HMODULE library = LoadLibraryW(path);
    WCHAR   other[MAX_PATH];
    ULONG   length, name = 0, i;

    if (library != NULL || path == NULL) return library;
    for (length = 0; path[length] != 0; length++) {
        if (length + 1 >= MAX_PATH) return NULL;
        other[length] = path[length];
        if (path[length] == '\\') name = length + 1;
    }
    other[length] = 0;
    for (i = 0; kWindowsXp[i] != 0; i++) {
        WCHAR letter = other[name + i];
        if (letter >= 'A' && letter <= 'Z') letter = (WCHAR)(letter - 'A' + 'a');
        if (letter != (WCHAR)kWindowsXp[i]) return NULL;
        other[name + i] = (WCHAR)kWindows2000[i];
    }
    return other[name + i] == 0 || other[name + i] == '.' ? LoadLibraryW(other) : NULL;
}

/* Whether one of the program's arguments is "/option" or "-option", in either
   case. */
static BOOL ExmHasOption(const WCHAR *commandLine, const char *option)
{
    ULONG i, k;
    BOOL  isQuoted = FALSE;

    for (i = 0; commandLine[i] != 0; i++) {
        if (commandLine[i] == '"') isQuoted = !isQuoted;
        if (isQuoted || (commandLine[i] != '/' && commandLine[i] != '-')) continue;
        if (i != 0 && commandLine[i - 1] != ' ' && commandLine[i - 1] != '\t') continue;
        for (k = 0; option[k] != 0; k++) {
            WCHAR character = commandLine[i + 1 + k];
            if (character >= 'A' && character <= 'Z') character = (WCHAR)(character - 'A' + 'a');
            if (character != (WCHAR)option[k]) break;
        }
        if (option[k] == 0 && (commandLine[i + 1 + k] == 0 || commandLine[i + 1 + k] == ' ' ||
                               commandLine[i + 1 + k] == '\t'))
            return TRUE;
    }
    return FALSE;
}

/* Whether the program of this process is Windows Installer's own. */
static BOOL ExmIsWindowsInstaller(void)
{
    WCHAR program[MAX_PATH], systemDirectory[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, program, MAX_PATH);

    if (length == 0 || length >= MAX_PATH) return FALSE;
    length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    return length != 0 && length < MAX_PATH && ExLayerPathIsWindowsInstaller(program, systemDirectory);
}

void WINAPI ExMsiEngineStartup(HMODULE installerEngine)
{
    static const struct { const char *Library, *Function; PVOID Replacement; } imports[] = {
        { "KERNEL32.dll", "CreateThread",         (PVOID)ExmCreateThread },
        { "KERNEL32.dll", "CreateProcessW",       (PVOID)ExmCreateProcessW },
        { "ADVAPI32.dll", "CreateProcessAsUserW", (PVOID)ExmCreateProcessAsUserW },
        { "KERNEL32.dll", "LoadLibraryW",         (PVOID)ExmLoadLibraryW },
        { "KERNEL32.dll", "GetProcAddress",       (PVOID)ExmGetProcAddress }
    };
    PVOID *slot = ExCoreFindImportSlot(installerEngine, imports[0].Library, imports[0].Function), original;
    BOOL   isWindowsInstaller;
    ULONG  i;

    if (slot == NULL || *slot == imports[0].Replacement) return;           /* no engine, or done before */
    isWindowsInstaller = ExmIsWindowsInstaller();
    if (isWindowsInstaller && ExmHasOption(GetCommandLineW(), "embedding")) return;
    if (!ExmFollowingStart(installerEngine, isWindowsInstaller && ExmHasOption(GetCommandLineW(), "v"))) return;

    /* Each of them stands for itself: without one, msi.dll does that part as
       Windows 2000 does. */
    for (i = 0; i < sizeof(imports) / sizeof(imports[0]); i++)
        ExCoreRedirectImport(installerEngine, imports[i].Library, imports[i].Function,
                             imports[i].Replacement, &original);
}
