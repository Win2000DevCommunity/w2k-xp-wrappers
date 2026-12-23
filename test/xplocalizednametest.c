/*===========================================================================
  xplocalizednametest.c -- XPLOCNT.EXE: on-target test of Windows XP's
                           SHSetLocalizedName (shell32), which the augmented
                           shell32 publishes from ExShell
                           (modules/exshell/exshell_localizedname.c).

  The function is looked up in shell32 by name. The resource module the test
  names is the test program itself: its string table holds the localized
  names (xplocalizednametest.rc, IDs 101 and 102). Everything happens in a
  folder of its own under %TEMP%, removed at the end. Each check states
  Windows XP SP3's own answer, so the same verdicts print on Windows XP (the
  function is its own) and on Windows 2000 + ExWrapper:

    locname-export       shell32 exports SHSetLocalizedName;
    locname-file         a file: S_OK; its folder's desktop.ini, created
                         hidden and system, holds [LocalizedFileNames]
                         <file name>=@<module's short path>,-101; the folder
                         becomes a system folder (read-only or system
                         attribute, PathMakeSystemFolderW);
    locname-folder       a folder: S_OK; its own desktop.ini holds
                         [.ShellClassInfo] LocalizedResourceName=@...,-102,
                         and it becomes a system folder;
    locname-again        the file again with ID 102: the existing desktop.ini
                         is kept and its value replaced;
    locname-noload       an ID the module does not have, for the file that is
                         already localized: S_OK -- the name becomes the
                         file's per-user name, in HKCU\Software\Microsoft\
                         Windows\Shell\LocalizedResourceName under the
                         file's resource name (its desktop.ini value, which
                         stays); the test removes that value again;
    locname-unlocalized  the same ID for a file with no localized name:
                         E_FAIL, nothing stored, the file keeps its name;
    locname-missing      a path that does not exist: the parse's
                         HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    locname-rename       ID 0 with a module that does not exist (a name with
                         no path): the name cannot be loaded and its index is
                         0, so the item is renamed to the text before the
                         comma -- "renameme" becomes "@nomodule.dll" (a file
                         with no extension, so the Explorer setting that hides
                         extensions changes nothing);
    locname-rename-ext   the same for "doc.txt" with "nomodule2.dll": the new
                         name keeps the extension the shell hides -- with
                         Explorer's "hide extensions for known file types",
                         "@nomodule2.dll.txt", else "@nomodule2.dll";
    locname-badrename    the same with a module path that holds '\' and ':':
                         the rename to that text is cancelled -- no message
                         box, as there is no window -- and the file stays.

  Results go to the console and to COM1, one "XPLOCN: PASS|FAIL <check>" line
  each, "XPLOCN: INFO" lines with values that may differ between systems,
  then "XPLOCN: RESULT pass=<n> fail=<m>"; the exit code is the number of
  failures. Every name is ASCII and the folder is %TEMP%'s: nothing depends on
  the language of the system, the Windows directory or the system drive.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CreateDirectoryW(LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI RemoveDirectoryW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetShortPathNameW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetPrivateProfileStringW(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

/*---------------------------------------------------------------------------
  advapi32: the per-user name's registry value.
---------------------------------------------------------------------------*/
typedef HANDLE HKEY;
__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HKEY, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG WINAPI RegDeleteValueW(HKEY, LPCWSTR);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY);

typedef LONG HRESULT;
typedef HRESULT (WINAPI *PFN_SHSetLocalizedName)(LPCWSTR path, LPCWSTR resourceModule, int resourceId);
typedef VOID    (WINAPI *PFN_SHGetSettings)(DWORD *flagState, DWORD mask);

/*---------------------------------------------------------------------------
  Constants (winnt.h, winbase.h, winerror.h)
---------------------------------------------------------------------------*/
#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define CREATE_ALWAYS_              2UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES_    0xFFFFFFFFUL
#define FILE_ATTRIBUTE_READONLY_    0x00000001UL
#define FILE_ATTRIBUTE_HIDDEN_      0x00000002UL
#define FILE_ATTRIBUTE_SYSTEM_      0x00000004UL
#define FILE_ATTRIBUTE_NORMAL_      0x00000080UL

#define HKEY_CURRENT_USER_          ((HKEY)(ULONG_PTR)0x80000001UL)
#define KEY_ALL_ACCESS_             0xF003FUL
#define REG_SZ_                     1UL
#define ERROR_SUCCESS_              0L

/* SHGetSettings: SHELLFLAGSTATE's fShowExtensions is its second bit. */
#define SSF_SHOWEXTENSIONS_         0x00000002UL
#define SHELLFLAGSTATE_SHOW_EXTENSIONS 0x00000002UL

#define S_OK_                       ((HRESULT)0x00000000L)
#define E_FAIL_                     ((HRESULT)0x80004005L)
#define HRESULT_FILE_NOT_FOUND      ((HRESULT)0x80070002L)

/* The string table of this program (xplocalizednametest.rc). */
#define ID_FILE_NAME                101
#define ID_FOLDER_NAME              102
#define ID_NOT_IN_TABLE             9999

#define PATH_CHARACTERS             520
#define VALUE_CHARACTERS            600

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other XP tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15u]; value >>= 4; }
    Emit(text);
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Verdict(BOOL passed, const char *check)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "XPLOCN: PASS " : "XPLOCN: FAIL ");
    Emit(check);
}

static void VerdictValue(BOOL passed, const char *check, const char *name, DWORD value)
{
    Verdict(passed, check);
    Emit(" "); Emit(name); Emit("="); EmitHex(value); Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("XPLOCN: INFO "); Emit(what); Emit("="); EmitHex(value); Emit("\n");
}

/*---------------------------------------------------------------------------
  Wide-string helpers (no C runtime).
---------------------------------------------------------------------------*/
static DWORD WideLength(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static void WideCopy(LPWSTR destination, LPCWSTR source)
{
    while ((*destination++ = *source++) != 0) {}
}

static void WideAppend(LPWSTR destination, LPCWSTR source)
{
    WideCopy(destination + WideLength(destination), source);
}

static void WideAppendAscii(LPWSTR destination, const char *source)
{
    destination += WideLength(destination);
    while ((*destination++ = (WCHAR)(BYTE)*source++) != 0) {}
}

static void WideAppendDecimal(LPWSTR destination, DWORD value)
{
    WCHAR digits[11];
    int position = 10;
    digits[position] = 0;
    do { digits[--position] = (WCHAR)('0' + value % 10); value /= 10; } while (value != 0);
    WideAppend(destination, digits + position);
}

static BOOL WideEqual(LPCWSTR left, LPCWSTR right)
{
    while (*left != 0 && *left == *right) { left++; right++; }
    return *left == *right;
}

/* <folder>\<ASCII name> */
static void JoinPath(LPWSTR result, LPCWSTR folder, const char *name)
{
    WideCopy(result, folder);
    if (result[0] != 0 && result[WideLength(result) - 1] != L'\\')
        WideAppendAscii(result, "\\");
    WideAppendAscii(result, name);
}

/*---------------------------------------------------------------------------
  The name Windows XP's SHSetLocalizedName builds: "@" + the module's short
  path when GetShortPathNameW gives one (an empty one when it does not fit
  the long path's room, as XP's zero-filled buffer leaves it) + "," + -ID.
---------------------------------------------------------------------------*/
static void ExpectedLocalizedName(LPWSTR result, LPCWSTR modulePath, DWORD resourceId)
{
    WCHAR shortPath[PATH_CHARACTERS];
    DWORD room = WideLength(modulePath) + 1, answer;
    DWORD index;

    for (index = 0; index < PATH_CHARACTERS; index++)
        shortPath[index] = 0;
    answer = GetShortPathNameW(modulePath, shortPath, room);
    result[0] = L'@';
    result[1] = 0;
    if (answer != 0) {
        if (answer < room)
            WideAppend(result, shortPath);   /* else: XP's buffer stayed empty */
    } else {
        WideAppend(result, modulePath);
    }
    WideAppendAscii(result, ",-");
    WideAppendDecimal(result, resourceId);
}

static BOOL ReadIniValue(LPCWSTR iniPath, const char *section, LPCWSTR key, LPWSTR value)
{
    WCHAR wideSection[64];
    static const WCHAR missing[] = { '<','m','i','s','s','i','n','g','>', 0 };
    wideSection[0] = 0;
    WideAppendAscii(wideSection, section);
    GetPrivateProfileStringW(wideSection, key, missing, value, VALUE_CHARACTERS, iniPath);
    return !WideEqual(value, missing);
}

static BOOL CreateEmptyFile(LPCWSTR path)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, FILE_ATTRIBUTE_NORMAL_, NULL);
    if (file == INVALID_HANDLE_VALUE_)
        return FALSE;
    CloseHandle(file);
    return TRUE;
}

static BOOL IsSystemFolder(LPCWSTR path)
{
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES_ &&
           (attributes & (FILE_ATTRIBUTE_READONLY_ | FILE_ATTRIBUTE_SYSTEM_)) != 0;
}

static BOOL IsHiddenSystemFile(LPCWSTR path)
{
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES_ &&
           (attributes & (FILE_ATTRIBUTE_HIDDEN_ | FILE_ATTRIBUTE_SYSTEM_)) ==
               (FILE_ATTRIBUTE_HIDDEN_ | FILE_ATTRIBUTE_SYSTEM_);
}

/* The per-user name Windows XP keeps for a localized item: HKCU\Software\
   Microsoft\Windows\Shell\LocalizedResourceName, value = the item's
   resource name. Reads it into value (VALUE_CHARACTERS); with removeIt, the
   value is deleted afterwards. Returns whether it was there. */
static BOOL ReadPerUserName(LPCWSTR resourceName, LPWSTR value, BOOL removeIt)
{
    static const WCHAR keyPath[] = { 'S','o','f','t','w','a','r','e','\\','M','i','c','r','o','s','o','f','t',
        '\\','W','i','n','d','o','w','s','\\','S','h','e','l','l','\\',
        'L','o','c','a','l','i','z','e','d','R','e','s','o','u','r','c','e','N','a','m','e', 0 };
    HKEY key;
    DWORD type = 0, bytes = VALUE_CHARACTERS * sizeof(WCHAR);
    LONG status;

    value[0] = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, keyPath, 0, KEY_ALL_ACCESS_, &key) != ERROR_SUCCESS_)
        return FALSE;
    status = RegQueryValueExW(key, resourceName, NULL, &type, (BYTE *)value, &bytes);
    if (removeIt)
        RegDeleteValueW(key, resourceName);
    RegCloseKey(key);
    return status == ERROR_SUCCESS_ && type == REG_SZ_;
}

static void RemoveFile(LPCWSTR path)
{
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL_);
    DeleteFileW(path);
}

static void RemoveFolder(LPCWSTR path)
{
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL_);
    RemoveDirectoryW(path);
}

/*===========================================================================
  The checks.
===========================================================================*/
void __stdcall start(void)
{
    static const WCHAR shell32Name[] = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
    /* static: together the buffers pass the 4 KB a frame may hold without the
       C runtime's stack probe, and the test runs on one thread */
    static WCHAR temporary[PATH_CHARACTERS], base[PATH_CHARACTERS], modulePath[PATH_CHARACTERS];
    static WCHAR itemFile[PATH_CHARACTERS], itemFolder[PATH_CHARACTERS], baseIni[PATH_CHARACTERS];
    static WCHAR folderIni[PATH_CHARACTERS], missingPath[PATH_CHARACTERS], renameSource[PATH_CHARACTERS];
    static WCHAR renameTarget[PATH_CHARACTERS], badRenameFile[PATH_CHARACTERS], badModule[PATH_CHARACTERS];
    static WCHAR plainFile[PATH_CHARACTERS], extensionSource[PATH_CHARACTERS], extensionTarget[PATH_CHARACTERS];
    static WCHAR expected[VALUE_CHARACTERS], value[VALUE_CHARACTERS], folderName[64];
    static WCHAR resourceName[VALUE_CHARACTERS], perUserName[VALUE_CHARACTERS];
    static const WCHAR itemFileName[] = { 'i','t','e','m','.','t','x','t', 0 };
    static const WCHAR localizedResourceName[] =
        { 'L','o','c','a','l','i','z','e','d','R','e','s','o','u','r','c','e','N','a','m','e', 0 };
    static const WCHAR noModuleName[] = { 'n','o','m','o','d','u','l','e','.','d','l','l', 0 };
    static const WCHAR noModuleName2[] = { 'n','o','m','o','d','u','l','e','2','.','d','l','l', 0 };
    static const WCHAR plainFileName[] = { 'p','l','a','i','n','.','t','x','t', 0 };
    PFN_SHSetLocalizedName setLocalizedName;
    PFN_SHGetSettings getSettings;
    DWORD shellFlags = 0;
    BOOL extensionsHidden;
    HMODULE shell32;
    HRESULT result;
    BOOL stored;

    shell32 = LoadLibraryW(shell32Name);
    setLocalizedName = shell32 ? (PFN_SHSetLocalizedName)GetProcAddress(shell32, "SHSetLocalizedName") : NULL;
    Verdict(setLocalizedName != NULL, "locname-export\n");
    if (setLocalizedName == NULL)
        goto done;

    /* The test's folder: %TEMP%\XPLOCN<tick count>, its files and folder. */
    temporary[0] = 0;
    GetTempPathW(PATH_CHARACTERS, temporary);
    folderName[0] = 0;
    WideAppendAscii(folderName, "XPLOCN");
    WideAppendDecimal(folderName, GetTickCount());
    WideCopy(base, temporary);
    WideAppend(base, folderName);
    CreateDirectoryW(base, NULL);
    JoinPath(itemFile, base, "item.txt");
    JoinPath(itemFolder, base, "sub");
    JoinPath(baseIni, base, "desktop.ini");
    JoinPath(folderIni, itemFolder, "desktop.ini");
    JoinPath(missingPath, base, "nosuch.txt");
    JoinPath(renameSource, base, "renameme");
    JoinPath(renameTarget, base, "@nomodule.dll");
    JoinPath(badRenameFile, base, "staying");
    JoinPath(badModule, base, "nomodule.dll");      /* '\' and ':' in the text, no such file */
    JoinPath(plainFile, base, "plain.txt");
    JoinPath(extensionSource, base, "doc.txt");
    CreateEmptyFile(itemFile);
    CreateDirectoryW(itemFolder, NULL);
    CreateEmptyFile(renameSource);
    CreateEmptyFile(badRenameFile);
    CreateEmptyFile(plainFile);
    CreateEmptyFile(extensionSource);
    modulePath[0] = 0;
    GetModuleFileNameW(NULL, modulePath, PATH_CHARACTERS);

    /* locname-file */
    result = setLocalizedName(itemFile, modulePath, ID_FILE_NAME);
    ExpectedLocalizedName(expected, modulePath, ID_FILE_NAME);
    stored = ReadIniValue(baseIni, "LocalizedFileNames", itemFileName, value) && WideEqual(value, expected);
    VerdictValue(result == S_OK_, "locname-file-result", "hr", (DWORD)result);
    Verdict(stored, "locname-file-stored\n");
    Verdict(IsHiddenSystemFile(baseIni), "locname-file-ini-hidden-system\n");
    Verdict(IsSystemFolder(base), "locname-file-system-folder\n");

    /* locname-folder */
    result = setLocalizedName(itemFolder, modulePath, ID_FOLDER_NAME);
    ExpectedLocalizedName(expected, modulePath, ID_FOLDER_NAME);
    stored = ReadIniValue(folderIni, ".ShellClassInfo", localizedResourceName, value) && WideEqual(value, expected);
    VerdictValue(result == S_OK_, "locname-folder-result", "hr", (DWORD)result);
    Verdict(stored, "locname-folder-stored\n");
    Verdict(IsHiddenSystemFile(folderIni), "locname-folder-ini-hidden-system\n");
    Verdict(IsSystemFolder(itemFolder), "locname-folder-system-folder\n");

    /* locname-again: the existing desktop.ini, the value replaced */
    result = setLocalizedName(itemFile, modulePath, ID_FOLDER_NAME);
    ExpectedLocalizedName(expected, modulePath, ID_FOLDER_NAME);
    stored = ReadIniValue(baseIni, "LocalizedFileNames", itemFileName, value) && WideEqual(value, expected);
    VerdictValue(result == S_OK_ && stored, "locname-again", "hr", (DWORD)result);

    /* locname-noload: the file is localized (its resource name is the ID 102
       name stored above), so the name that does not load becomes its per-user
       name; desktop.ini keeps the resource name. */
    WideCopy(resourceName, expected);
    result = setLocalizedName(itemFile, modulePath, ID_NOT_IN_TABLE);
    stored = ReadIniValue(baseIni, "LocalizedFileNames", itemFileName, value) && WideEqual(value, resourceName);
    ExpectedLocalizedName(expected, modulePath, ID_NOT_IN_TABLE);
    VerdictValue(result == S_OK_ && stored && GetFileAttributesW(itemFile) != INVALID_FILE_ATTRIBUTES_,
                 "locname-noload", "hr", (DWORD)result);
    Verdict(ReadPerUserName(resourceName, perUserName, TRUE) && WideEqual(perUserName, expected),
            "locname-noload-per-user-name\n");

    /* locname-unlocalized: no resource name, so E_FAIL and nothing stored */
    result = setLocalizedName(plainFile, modulePath, ID_NOT_IN_TABLE);
    stored = ReadIniValue(baseIni, "LocalizedFileNames", plainFileName, value);
    VerdictValue(result == E_FAIL_ && !stored && GetFileAttributesW(plainFile) != INVALID_FILE_ATTRIBUTES_,
                 "locname-unlocalized", "hr", (DWORD)result);

    /* locname-missing */
    result = setLocalizedName(missingPath, modulePath, ID_FILE_NAME);
    VerdictValue(result == HRESULT_FILE_NOT_FOUND, "locname-missing", "hr", (DWORD)result);

    /* locname-rename: index 0, a name that does not load -> renamed to "@nomodule.dll" */
    result = setLocalizedName(renameSource, noModuleName, 0);
    VerdictValue(result == S_OK_ && GetFileAttributesW(renameTarget) != INVALID_FILE_ATTRIBUTES_ &&
                     GetFileAttributesW(renameSource) == INVALID_FILE_ATTRIBUTES_,
                 "locname-rename", "hr", (DWORD)result);

    /* locname-rename-ext: the extension the shell hides is kept */
    getSettings = (PFN_SHGetSettings)GetProcAddress(shell32, "SHGetSettings");
    if (getSettings != NULL)
        getSettings(&shellFlags, SSF_SHOWEXTENSIONS_);
    extensionsHidden = (shellFlags & SHELLFLAGSTATE_SHOW_EXTENSIONS) == 0;
    Info("extensions-hidden", (DWORD)extensionsHidden);
    JoinPath(extensionTarget, base, extensionsHidden ? "@nomodule2.dll.txt" : "@nomodule2.dll");
    result = setLocalizedName(extensionSource, noModuleName2, 0);
    VerdictValue(result == S_OK_ && GetFileAttributesW(extensionTarget) != INVALID_FILE_ATTRIBUTES_ &&
                     GetFileAttributesW(extensionSource) == INVALID_FILE_ATTRIBUTES_,
                 "locname-rename-ext", "hr", (DWORD)result);

    /* locname-badrename: index 0, a module path that cannot be a file name */
    result = setLocalizedName(badRenameFile, badModule, 0);
    VerdictValue(result < 0 && GetFileAttributesW(badRenameFile) != INVALID_FILE_ATTRIBUTES_,
                 "locname-badrename", "hr", (DWORD)result);
    Info("badrename-hr", (DWORD)result);

    /* Remove everything the test made. */
    RemoveFile(folderIni);
    RemoveFolder(itemFolder);
    RemoveFile(baseIni);
    RemoveFile(itemFile);
    RemoveFile(renameSource);
    RemoveFile(renameTarget);
    RemoveFile(badRenameFile);
    RemoveFile(plainFile);
    RemoveFile(extensionSource);
    RemoveFile(extensionTarget);
    RemoveFolder(base);
    Verdict(GetFileAttributesW(base) == INVALID_FILE_ATTRIBUTES_, "locname-cleanup\n");

done:
    Emit("XPLOCN: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
