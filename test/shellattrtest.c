/*===========================================================================
  shellattrtest.c -- SHATTR.EXE: on-target test of Windows XP's SFGAO_STREAM
                     -- a folder of the file system is not a stream -- on
                     Windows 2000 + ExWrapper (the augmented shell32.dll:
                     SHGetDesktopFolder and SHBindToParent -> ExShell,
                     modules/exshell/exshell_attributes.c) and on Windows XP
                     SP3 (its own shell32). Both must give the same answers.

  Windows 2000's shell sets bit 0x00400000 (its SFGAO_CANMONIKER) on every
  file-system item, folders included; Windows XP calls the bit SFGAO_STREAM
  and sets it on files only. Adobe Bridge CS4 took every folder for a file
  and stopped at startup. One "SHELLATTR: PASS|FAIL <check> ..." line per
  check (console and COM1), and "SHELLATTR: RESULT pass=<n> fail=<m>" at the
  end (the exit code is the number of failures). Every item is named from
  the running system (its Windows directory, its system directory, this
  program's own file), never by a fixed path.

    exports (Windows 2000 + ExWrapper)
                    shell32's SHGetDesktopFolder and SHBindToParent lead to
                    ExShell.dll, its aliases #1100 and #1101 to shell32's own
                    code;
    folder          the Windows directory, asked through SHBindToParent's
                    folder for SFGAO_FOLDER | SFGAO_STREAM: FOLDER, not STREAM;
    file            this program's own file: STREAM, not FOLDER;
    drive-root      the root of the Windows directory's drive (asked through
                    My Computer): FOLDER, not STREAM;
    bound-child     the system directory, asked through the Windows
                    directory's own folder object (BindToObject, then its
                    ParseDisplayName): FOLDER, not STREAM;
    desktop-child   My Computer, asked through the desktop: FOLDER, not STREAM.
===========================================================================*/
#include "excore.h"

typedef LONG HRESULT;

typedef struct _TEST_GUID {
    DWORD Data1;
    WORD  Data2, Data3;
    BYTE  Data4[8];
} TEST_GUID;

typedef struct _TEST_SHELLFOLDER TEST_SHELLFOLDER;
typedef struct _TEST_SHELLFOLDER_VTBL {
    HRESULT (WINAPI *QueryInterface)(TEST_SHELLFOLDER *This, const TEST_GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(TEST_SHELLFOLDER *This);
    ULONG   (WINAPI *Release)(TEST_SHELLFOLDER *This);
    HRESULT (WINAPI *ParseDisplayName)(TEST_SHELLFOLDER *This, HANDLE hwnd, void *pbc, LPWSTR name,
                                       ULONG *eaten, void **ppidl, ULONG *attributes);
    HRESULT (WINAPI *EnumObjects)(TEST_SHELLFOLDER *This, HANDLE hwnd, DWORD flags, void **ppenum);
    HRESULT (WINAPI *BindToObject)(TEST_SHELLFOLDER *This, const void *pidl, void *pbc,
                                   const TEST_GUID *riid, void **ppv);
    HRESULT (WINAPI *BindToStorage)(TEST_SHELLFOLDER *This, const void *pidl, void *pbc,
                                    const TEST_GUID *riid, void **ppv);
    HRESULT (WINAPI *CompareIDs)(TEST_SHELLFOLDER *This, LPARAM lParam, const void *pidl1, const void *pidl2);
    HRESULT (WINAPI *CreateViewObject)(TEST_SHELLFOLDER *This, HANDLE hwndOwner, const TEST_GUID *riid,
                                       void **ppv);
    HRESULT (WINAPI *GetAttributesOf)(TEST_SHELLFOLDER *This, UINT cidl, const void **apidl, ULONG *inOut);
} TEST_SHELLFOLDER_VTBL;
struct _TEST_SHELLFOLDER { const TEST_SHELLFOLDER_VTBL *lpVtbl; };

/* shell32's routines, found by name at run time (GetProcAddress follows the
   augmented shell32's forwarders as the loader does): this test links no
   shell32 import library. */
typedef HRESULT (WINAPI *PFN_SHGetDesktopFolder)(TEST_SHELLFOLDER **desktop);
typedef HRESULT (WINAPI *PFN_SHBindToParent)(const void *pidl, const TEST_GUID *riid, void **ppv,
                                            const void **last);
static PFN_SHGetDesktopFolder g_SHGetDesktopFolder;
static PFN_SHBindToParent     g_SHBindToParent;
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) VOID    WINAPI CoTaskMemFree(PVOID memory);
__declspec(dllimport) HRESULT WINAPI CoInitialize(PVOID reserved);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) UINT    WINAPI GetSystemWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);

#define SFGAO_STREAM_      0x00400000UL
#define SFGAO_FOLDER_      0x20000000UL
#define TEST_MAX_PATH      260

/* shell32's first ordinal-only alias (modules/exshell/exshell_native.h). */
#define SHELL32_FIRST_ALIAS_ORDINAL 1100

/* The running system's own version, from the shared user data the kernel
   fills (no compatibility entry changes it): Windows 2000 is 5.0. */
#define SHARED_USER_DATA_NT_MAJOR  ((volatile ULONG *)0x7FFE026CUL)
#define SHARED_USER_DATA_NT_MINOR  ((volatile ULONG *)0x7FFE0270UL)

static const TEST_GUID kIID_IShellFolder = { 0x000214E6, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held.
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   400
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(LONG value)
{
    char text[13];
    int position = 12;
    DWORD magnitude = value < 0 ? (DWORD)-value : (DWORD)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Emit(text + position);
}

/* A path, its non-ASCII characters as '?' (the line is for the log). */
static void EmitPath(const WCHAR *path)
{
    char text[TEST_MAX_PATH + 1];
    int i;
    for (i = 0; path[i] != 0 && i < TEST_MAX_PATH; i++) text[i] = path[i] < 0x80 ? (char)path[i] : '?';
    text[i] = 0;
    Emit(text);
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "SHELLATTR: PASS " : "SHELLATTR: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Asking.
---------------------------------------------------------------------------*/

/* The attributes of an absolute PIDL, asked through SHBindToParent's folder
   for SFGAO_FOLDER | SFGAO_STREAM. FALSE when the shell could not answer. */
static BOOL AttributesThroughParent(const void *pidl, ULONG *attributes, HRESULT *failure)
{
    TEST_SHELLFOLDER *parent = NULL;
    const void *child = NULL;
    HRESULT result = g_SHBindToParent(pidl, &kIID_IShellFolder, (void **)&parent, &child);
    if (result < 0 || parent == NULL) { *failure = result; return FALSE; }
    *attributes = SFGAO_FOLDER_ | SFGAO_STREAM_;
    result = parent->lpVtbl->GetAttributesOf(parent, 1, &child, attributes);
    parent->lpVtbl->Release(parent);
    *failure = result;
    return result >= 0;
}

/* The absolute PIDL of a display name (the desktop parses it). */
static void *Parse(TEST_SHELLFOLDER *folder, WCHAR *name, HRESULT *failure)
{
    void *pidl = NULL;
    ULONG eaten = 0;
    *failure = folder->lpVtbl->ParseDisplayName(folder, NULL, NULL, name, &eaten, &pidl, NULL);
    return *failure >= 0 ? pidl : NULL;
}

static void CheckItem(TEST_SHELLFOLDER *desktop, const char *check, WCHAR *path, BOOL expectFolder)
{
    HRESULT failure = 0;
    ULONG attributes = 0;
    void *pidl = Parse(desktop, path, &failure);
    BOOL answered = pidl != NULL && AttributesThroughParent(pidl, &attributes, &failure);
    BOOL right = answered && (expectFolder ? ((attributes & SFGAO_FOLDER_) != 0 && (attributes & SFGAO_STREAM_) == 0)
                                           : ((attributes & SFGAO_FOLDER_) == 0 && (attributes & SFGAO_STREAM_) != 0));
    Verdict(right, check);
    Emit(" "); EmitPath(path);
    if (!answered) { Emit(" not answered, hr="); EmitHex((DWORD)failure); }
    else { Emit(" attributes="); EmitHex(attributes); Emit(expectFolder ? " (want FOLDER, no STREAM)" : " (want STREAM, no FOLDER)"); }
    Emit("\r\n");
    if (pidl != NULL) CoTaskMemFree(pidl);
}

/* The system directory, asked through the Windows directory's own folder
   object: the shell's class for a file-system folder answering for its child. */
static void CheckBoundChild(TEST_SHELLFOLDER *desktop, WCHAR *windowsDirectory, const WCHAR *systemDirectory)
{
    HRESULT failure = 0;
    TEST_SHELLFOLDER *windowsFolder = NULL;
    WCHAR childName[TEST_MAX_PATH];
    void *windowsPidl = Parse(desktop, windowsDirectory, &failure);
    void *childPidl = NULL;
    ULONG attributes = 0;
    int i, last = -1;
    BOOL answered = FALSE;

    for (i = 0; systemDirectory[i] != 0; i++) if (systemDirectory[i] == L'\\') last = i;
    for (i = 0; systemDirectory[last + 1 + i] != 0 && i < TEST_MAX_PATH - 1; i++)
        childName[i] = systemDirectory[last + 1 + i];
    childName[i] = 0;

    if (windowsPidl != NULL &&
        desktop->lpVtbl->BindToObject(desktop, windowsPidl, NULL, &kIID_IShellFolder, (void **)&windowsFolder) >= 0 &&
        windowsFolder != NULL) {
        childPidl = Parse(windowsFolder, childName, &failure);
        if (childPidl != NULL) {
            const void *child = childPidl;
            attributes = SFGAO_FOLDER_ | SFGAO_STREAM_;
            failure = windowsFolder->lpVtbl->GetAttributesOf(windowsFolder, 1, &child, &attributes);
            answered = failure >= 0;
            CoTaskMemFree(childPidl);
        }
        windowsFolder->lpVtbl->Release(windowsFolder);
    }
    Verdict(answered && (attributes & SFGAO_FOLDER_) != 0 && (attributes & SFGAO_STREAM_) == 0, "bound-child");
    Emit(" "); EmitPath(childName); Emit(" in "); EmitPath(windowsDirectory);
    if (!answered) { Emit(" not answered, hr="); EmitHex((DWORD)failure); }
    else { Emit(" attributes="); EmitHex(attributes); }
    Emit("\r\n");
    if (windowsPidl != NULL) CoTaskMemFree(windowsPidl);
}

/* My Computer, asked through the desktop itself. */
static void CheckDesktopChild(TEST_SHELLFOLDER *desktop)
{
    static WCHAR myComputer[] = { ':',':','{','2','0','D','0','4','F','E','0','-','3','A','E','A','-','1','0','6','9','-',
                                  'A','2','D','8','-','0','8','0','0','2','B','3','0','3','0','9','D','}', 0 };
    HRESULT failure = 0;
    ULONG attributes = 0;
    void *pidl = Parse(desktop, myComputer, &failure);
    BOOL answered = FALSE;
    if (pidl != NULL) {
        const void *child = pidl;              /* a direct child of the desktop: one item */
        attributes = SFGAO_FOLDER_ | SFGAO_STREAM_;
        failure = desktop->lpVtbl->GetAttributesOf(desktop, 1, &child, &attributes);
        answered = failure >= 0;
        CoTaskMemFree(pidl);
    }
    Verdict(answered && (attributes & SFGAO_FOLDER_) != 0 && (attributes & SFGAO_STREAM_) == 0, "desktop-child");
    Emit(" My Computer");
    if (!answered) { Emit(" not answered, hr="); EmitHex((DWORD)failure); }
    else { Emit(" attributes="); EmitHex(attributes); }
    Emit("\r\n");
}

static HMODULE ModuleOf(const void *address)
{
    MEMORY_BASIC_INFORMATION region;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) != sizeof(region)) return NULL;
    return (HMODULE)region.AllocationBase;
}

static void CheckExports(void)
{
    static const WCHAR shell32Name[] = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
    static const WCHAR exshellName[] = { 'E','x','S','h','e','l','l','.','d','l','l', 0 };
    static const char *const kNames[] = { "SHGetDesktopFolder", "SHBindToParent" };
    HMODULE shell32 = GetModuleHandleW(shell32Name);
    HMODULE exshell = GetModuleHandleW(exshellName);
    BOOL namesToExShell = exshell != NULL, aliasesNative = shell32 != NULL;
    int i;
    for (i = 0; i < 2 && shell32 != NULL; i++) {
        FARPROC named = GetProcAddress(shell32, kNames[i]);
        FARPROC alias = GetProcAddress(shell32, (LPCSTR)(ULONG_PTR)(SHELL32_FIRST_ALIAS_ORDINAL + i));
        if (exshell == NULL || ModuleOf((const void *)named) != exshell) namesToExShell = FALSE;
        if (alias == NULL || ModuleOf((const void *)alias) != shell32) aliasesNative = FALSE;
    }
    Verdict(namesToExShell && aliasesNative, "exports");
    Emit(namesToExShell ? " SHGetDesktopFolder and SHBindToParent lead to ExShell.dll"
                        : " SHGetDesktopFolder and SHBindToParent do not both lead to ExShell.dll");
    Emit(aliasesNative ? ", Windows 2000's own at shell32 #1100 and #1101" : ", shell32 #1100 / #1101 are not shell32's own");
    Emit("\r\n");
}

void start(void)
{
    BOOL windows2000 = *SHARED_USER_DATA_NT_MAJOR == 5 && *SHARED_USER_DATA_NT_MINOR == 0;
    TEST_SHELLFOLDER *desktop = NULL;
    WCHAR windowsDirectory[TEST_MAX_PATH], systemDirectory[TEST_MAX_PATH];
    WCHAR programFile[TEST_MAX_PATH], driveRoot[4];
    UINT length;

    Emit("SHELLATTR: START");
    Emit(windows2000 ? " Windows 2000" : " Windows XP or later");
    Emit("\r\n");
    CoInitialize(NULL);

    length = GetSystemWindowsDirectoryW(windowsDirectory, TEST_MAX_PATH);
    if (length == 0 || length >= TEST_MAX_PATH) windowsDirectory[0] = 0;
    length = GetSystemDirectoryW(systemDirectory, TEST_MAX_PATH);
    if (length == 0 || length >= TEST_MAX_PATH) systemDirectory[0] = 0;
    length = GetModuleFileNameW(NULL, programFile, TEST_MAX_PATH);
    if (length == 0 || length >= TEST_MAX_PATH) programFile[0] = 0;
    driveRoot[0] = windowsDirectory[0]; driveRoot[1] = ':'; driveRoot[2] = '\\'; driveRoot[3] = 0;

    {
        static const WCHAR shell32Name[] = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
        HMODULE shell32 = LoadLibraryW(shell32Name);
        g_SHGetDesktopFolder = shell32 ? (PFN_SHGetDesktopFolder)GetProcAddress(shell32, "SHGetDesktopFolder") : NULL;
        g_SHBindToParent = shell32 ? (PFN_SHBindToParent)GetProcAddress(shell32, "SHBindToParent") : NULL;
    }
    if (g_SHGetDesktopFolder == NULL || g_SHBindToParent == NULL ||
        g_SHGetDesktopFolder(&desktop) < 0 || desktop == NULL) {
        Verdict(FALSE, "desktop");
        Emit(" shell32's SHGetDesktopFolder / SHBindToParent failed\r\n");
    } else {
        if (windows2000) CheckExports();
        CheckItem(desktop, "folder", windowsDirectory, TRUE);
        CheckItem(desktop, "file", programFile, FALSE);
        CheckItem(desktop, "drive-root", driveRoot, TRUE);
        CheckBoundChild(desktop, windowsDirectory, systemDirectory);
        CheckDesktopChild(desktop);
        desktop->lpVtbl->Release(desktop);
    }

    CoUninitialize();
    Emit("SHELLATTR: RESULT pass=");
    EmitDecimal(g_passed);
    Emit(" fail=");
    EmitDecimal(g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
