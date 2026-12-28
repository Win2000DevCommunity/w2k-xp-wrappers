/*===========================================================================
  exwmiprv_printers.c -- the printer commands of Windows XP's provider, for the
                         printer library of Windows 2000.

  WHY
  ---
  Windows XP's provider of Win32_Printer and Win32_PrinterDriver (cimwin32.dll)
  has the system's printer library do the larger tasks: it gives a command line
  to PrintUIEntryW of printui.dll, which adds or deletes a driver or a printer and
  prints the test page. Windows XP's printui.dll has learnt switches Windows
  2000's does not have, and Windows 2000's refuses a command with one of them
  (error 1). The provider writes

      /K        /h and /v (a driver's platform and version) are given as
                programs name them, "Windows NT x86" and "3", not in the words of
                the system's language
      /Gw       no questions about a driver without a signature
      /Y        the printer gets the name asked for or none; without it a name
                that is taken becomes "... (Copy 2)"
      /f ""     the system's own list of drivers, ntprint.inf

  HOW
  ---
  The provider finds PrintUIEntryW with GetProcAddress at each command. In this
  process its import of GetProcAddress leads to FindForProvider, which gives it
  PrinterCommand below for that name and the true answer for every other. The
  command is written anew with Windows 2000's switches:
    - The platform and the version go into the words of the system's language,
      which are texts in printui.dll's own resources. (W2K 75395BC0 has the list
      with the texts' numbers; XP 74BC6CA8 has both names side by side.)
    - Questions are switched off where printui.dll itself does so on Windows XP:
      in setupapi.dll, for the time of the command.
    - Whether a name is taken is looked up first.
===========================================================================*/
#include "exwmiprv.h"

__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) UINT    WINAPI GetSystemWindowsDirectoryW(LPWSTR path, UINT characters);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, PDWORD oldProtection);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) INT     WINAPI LoadStringW(HMODULE module, UINT id, LPWSTR text, INT characters);

#define ERROR_BAD_ENVIRONMENT_          10u
#define ERROR_NOT_ENOUGH_MEMORY_        8u
#define ERROR_INVALID_PARAMETER_        87u
#define ERROR_PRINTER_ALREADY_EXISTS_   1802u
#define PAGE_READWRITE_                 0x04u

#define NAME_CHARACTERS                 260     /* a printer's name is 220 at most  */
#define WORD_CHARACTERS                 64      /* a platform's name, or a version's */
#define ADDED_CHARACTERS                (NAME_CHARACTERS + 2 * WORD_CHARACTERS + 32)

typedef DWORD (WINAPI *PRINT_UI_ENTRY)(HANDLE window, HMODULE instance, LPCWSTR commandLine, UINT show);
typedef BOOL  (WINAPI *SET_NON_INTERACTIVE_MODE)(BOOL nonInteractive);
typedef BOOL  (WINAPI *OPEN_PRINTER)(LPCWSTR name, HANDLE *printer, PVOID defaults);
typedef BOOL  (WINAPI *CLOSE_PRINTER)(HANDLE printer);

/*---------------------------------------------------------------------------
  The names of platforms and versions.
---------------------------------------------------------------------------*/
#define TEXT_INTEL                      0x3EA8u         /* printui.dll's texts: "Intel"    */
#define TEXT_ALPHA                      0x3EAAu         /* "Alpha"                         */
#define TEXT_WINDOWS_95                 0x3EB2u         /* "Windows 95 or 98"              */
#define TEXT_WINDOWS_NT_4               0x3EB6u         /* "Windows NT 4.0"                */
#define TEXT_WINDOWS_NT_4_OR_2000       0x3EB7u         /* "Windows NT 4.0 or 2000"        */
#define TEXT_WINDOWS_2000               0x3EB8u         /* "Windows 2000"                  */

#define THIS_PLATFORM                   L"Windows NT x86"
#define THIS_VERSION                    L"3"
static const struct { LPCWSTR Platform, Version; WORD PlatformText, VersionText; } kDriverKinds[] = {
    { THIS_PLATFORM,             THIS_VERSION, TEXT_INTEL, TEXT_WINDOWS_2000 },
    { THIS_PLATFORM,             L"2",         TEXT_INTEL, TEXT_WINDOWS_NT_4_OR_2000 },
    { L"Windows 4.0",            L"0",         TEXT_INTEL, TEXT_WINDOWS_95 },
    { L"Windows NT Alpha_AXP",   L"2",         TEXT_ALPHA, TEXT_WINDOWS_NT_4 },
};
#define DRIVER_KINDS (sizeof(kDriverKinds) / sizeof(kDriverKinds[0]))

/*---------------------------------------------------------------------------
  The command.
---------------------------------------------------------------------------*/
static BOOL IsSpace(WCHAR character) { return character == ' ' || character == '\t'; }

static LPWSTR Append(LPWSTR at, LPCWSTR text)
{
    while (*text != 0) *at++ = *text++;
    *at = 0;
    return at;
}

/* The argument at `text`, as printui.dll reads it (StringToArgv: a quotation mark
   begins and ends a part in which spaces count; one with a backslash before it is
   a character like others). Its value goes to `value`; returns its end. */
static LPCWSTR ReadArgument(LPCWSTR text, WCHAR *value, DWORD characters)
{
    BOOL isQuoted = FALSE;
    DWORD length = 0, backslashes;

    while (*text != 0 && (isQuoted || !IsSpace(*text))) {
        for (backslashes = 0; *text == '\\'; text++) backslashes++;
        if (*text == '"') {
            BOOL isCharacter = (backslashes & 1) != 0;
            backslashes /= 2;
            while (backslashes-- != 0) if (length + 1 < characters) value[length++] = '\\';
            if (!isCharacter) {
                isQuoted = !isQuoted;
                text++;
                continue;
            }
        } else {
            while (backslashes-- != 0) if (length + 1 < characters) value[length++] = '\\';
            if (*text == 0 || (!isQuoted && IsSpace(*text))) break;
        }
        if (length + 1 < characters) value[length++] = *text;
        text++;
    }
    value[length] = 0;
    return text;
}

static LPCWSTR SkipSpaces(LPCWSTR text) { while (IsSpace(*text)) text++; return text; }

/* What the provider's command comes to. */
typedef struct {
    BOOL  HasDriverKind;                        /* /K: Platform and Version are names for programs */
    BOOL  AsksNothing;                          /* /Gw                                             */
    BOOL  NameIsFinal;                          /* /Y                                              */
    WCHAR Platform[WORD_CHARACTERS], Version[WORD_CHARACTERS];
    WCHAR Printer[NAME_CHARACTERS];             /* /b                                              */
} PRINTER_COMMAND;

/* Takes Windows XP's switches out of `commandLine`; the rest is copied to `at` as it
   is written. The provider writes one switch to an argument, and its value as the
   next one. Returns the copy's end. */
static LPWSTR TakeSwitches(LPCWSTR commandLine, PRINTER_COMMAND *command, LPWSTR at)
{
    WCHAR argument[NAME_CHARACTERS];
    LPCWSTR text = SkipSpaces(commandLine), end;

    while (*text != 0) {
        end = ReadArgument(text, argument, NAME_CHARACTERS);
        if (lstrcmpW(argument, L"/K") == 0) {
            command->HasDriverKind = TRUE;
        } else if (lstrcmpW(argument, L"/Gw") == 0) {
            command->AsksNothing = TRUE;
        } else if (lstrcmpW(argument, L"/Y") == 0) {
            command->NameIsFinal = TRUE;
        } else if (lstrcmpW(argument, L"/h") == 0) {
            end = ReadArgument(SkipSpaces(end), command->Platform, WORD_CHARACTERS);
        } else if (lstrcmpW(argument, L"/v") == 0) {
            end = ReadArgument(SkipSpaces(end), command->Version, WORD_CHARACTERS);
        } else {
            BOOL isListOfDrivers = lstrcmpW(argument, L"/f") == 0, isPrinter = lstrcmpW(argument, L"/b") == 0;
            while (text < end) *at++ = *text++;
            *at++ = ' ';
            if (isListOfDrivers || isPrinter) {
                text = SkipSpaces(end);
                end = ReadArgument(text, argument, NAME_CHARACTERS);
                if (isPrinter) Append(command->Printer, argument);
                if (isListOfDrivers && argument[0] == 0 && GetSystemWindowsDirectoryW(argument, NAME_CHARACTERS) != 0) {
                    *at++ = '"';
                    at = Append(Append(at, argument), L"\\inf\\ntprint.inf\"");
                } else {
                    while (text < end) *at++ = *text++;
                }
                *at++ = ' ';
            }
        }
        text = SkipSpaces(end);
    }
    *at = 0;
    return at;
}

/* Writes the platform and the version in the words of the system's language. */
static BOOL AppendDriverKind(HMODULE printerLibrary, const PRINTER_COMMAND *command, LPWSTR at)
{
    WCHAR platform[WORD_CHARACTERS], version[WORD_CHARACTERS];
    BOOL isThisSystem = command->Platform[0] == 0 || command->Version[0] == 0;
    DWORD kind;

    for (kind = 0; kind < DRIVER_KINDS; kind++)
        if (isThisSystem || (lstrcmpiW(kDriverKinds[kind].Platform, command->Platform) == 0 &&
                             lstrcmpiW(kDriverKinds[kind].Version, command->Version) == 0)) break;
    if (kind == DRIVER_KINDS ||
        LoadStringW(printerLibrary, kDriverKinds[kind].PlatformText, platform, WORD_CHARACTERS) == 0 ||
        LoadStringW(printerLibrary, kDriverKinds[kind].VersionText, version, WORD_CHARACTERS) == 0) return FALSE;
    at = Append(Append(Append(at, L"/h \""), platform), L"\" ");
    Append(Append(Append(at, L"/v \""), version), L"\" ");
    return TRUE;
}

static BOOL PrinterExists(LPCWSTR name)
{
    HMODULE spooler = LoadLibraryW(L"winspool.drv");
    OPEN_PRINTER openPrinter = spooler != NULL ? (OPEN_PRINTER)GetProcAddress(spooler, "OpenPrinterW") : NULL;
    CLOSE_PRINTER closePrinter = spooler != NULL ? (CLOSE_PRINTER)GetProcAddress(spooler, "ClosePrinter") : NULL;
    HANDLE printer = NULL;
    BOOL exists = openPrinter != NULL && closePrinter != NULL && openPrinter(name, &printer, NULL);
    if (exists) closePrinter(printer);
    if (spooler != NULL) FreeLibrary(spooler);
    return exists;
}

/* PrintUIEntryW, as the provider calls it. Returns 0 or the error. */
static DWORD WINAPI PrinterCommand(HANDLE window, HMODULE instance, LPCWSTR commandLine, UINT show)
{
    PRINTER_COMMAND *command = NULL;
    HMODULE printerLibrary = LoadLibraryW(L"printui.dll"), setupLibrary = NULL;
    PRINT_UI_ENTRY printUiEntry = printerLibrary != NULL ? (PRINT_UI_ENTRY)GetProcAddress(printerLibrary, "PrintUIEntryW") : NULL;
    SET_NON_INTERACTIVE_MODE setNonInteractiveMode = NULL;
    BOOL wasNonInteractive = FALSE;
    LPWSTR written = NULL, end;
    DWORD result;

    if (printUiEntry == NULL) {
        result = GetLastError();
    } else if (commandLine == NULL) {
        result = ERROR_INVALID_PARAMETER_;
    } else {
        command = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*command));
        written = HeapAlloc(GetProcessHeap(), 0, ((SIZE_T)lstrlenW(commandLine) * 2 + ADDED_CHARACTERS) * sizeof(WCHAR));
        if (command == NULL || written == NULL) {
            result = ERROR_NOT_ENOUGH_MEMORY_;
        } else {
            end = TakeSwitches(commandLine, command, written);
            if (command->HasDriverKind && !AppendDriverKind(printerLibrary, command, end)) {
                result = ERROR_BAD_ENVIRONMENT_;
            } else if (command->NameIsFinal && PrinterExists(command->Printer)) {
                result = ERROR_PRINTER_ALREADY_EXISTS_;
            } else {
                if (command->AsksNothing && (setupLibrary = LoadLibraryW(L"setupapi.dll")) != NULL)
                    setNonInteractiveMode = (SET_NON_INTERACTIVE_MODE)GetProcAddress(setupLibrary, "SetupSetNonInteractiveMode");
                if (setNonInteractiveMode != NULL) wasNonInteractive = setNonInteractiveMode(TRUE);
                result = printUiEntry(window, instance, written, show);
                if (setNonInteractiveMode != NULL) setNonInteractiveMode(wasNonInteractive);
            }
        }
    }
    if (written != NULL) HeapFree(GetProcessHeap(), 0, written);
    if (command != NULL) HeapFree(GetProcessHeap(), 0, command);
    if (setupLibrary != NULL) FreeLibrary(setupLibrary);
    if (printerLibrary != NULL) FreeLibrary(printerLibrary);
    return result;
}

/*---------------------------------------------------------------------------
  The way to it.
---------------------------------------------------------------------------*/
static BOOL IsText(LPCSTR first, LPCSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* GetProcAddress, as a provider calls it. */
static FARPROC WINAPI FindForProvider(HMODULE module, LPCSTR name)
{
    FARPROC found = GetProcAddress(module, name);
    BOOL isNumber = (ULONG_PTR)name <= 0xFFFF;
    return found != NULL && !isNumber && IsText(name, "PrintUIEntryW") ? (FARPROC)PrinterCommand : found;
}

typedef struct { WORD Magic, Unused[29]; LONG NewHeader; } DOS_HEADER;
typedef struct { DWORD Names, Stamp, Chain, Library, Addresses; } IMPORTED_LIBRARY;
#define IMPORT_DIRECTORY_AT             (24u + 96u + 8u)        /* from "PE\0\0": the second directory */

/* Has a provider's import of GetProcAddress lead to FindForProvider. */
void PrepareProviderModule(HMODULE module)
{
    BYTE *image = (BYTE *)module;
    DWORD directory = *(DWORD *)(image + ((DOS_HEADER *)image)->NewHeader + IMPORT_DIRECTORY_AT);
    IMPORTED_LIBRARY *library;

    if (directory == 0) return;
    for (library = (IMPORTED_LIBRARY *)(image + directory); library->Library != 0; library++) {
        const DWORD *names = (const DWORD *)(image + library->Names);
        FARPROC *addresses = (FARPROC *)(image + library->Addresses);
        if (library->Names == 0) continue;
        for (; *names != 0; names++, addresses++) {
            DWORD protection;
            if ((*names & 0x80000000u) != 0 || !IsText((LPCSTR)(image + *names + 2), "GetProcAddress") ||
                !VirtualProtect(addresses, sizeof(*addresses), PAGE_READWRITE_, &protection)) continue;
            *addresses = (FARPROC)FindForProvider;
            VirtualProtect(addresses, sizeof(*addresses), protection, &protection);
        }
    }
}
