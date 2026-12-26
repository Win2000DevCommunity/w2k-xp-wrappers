/*===========================================================================
  xpprogramstest.c -- XPPROGT.EXE: MSConfig and the games of Windows XP that
               Windows 2000 does not have, as the ExWrapper installer sets
               them up from the user's own Windows XP SP3 media
               (tools/xp_programs_payload.py, Section 10n of
               modules/exsetupgui/exwrapsetup.c).

  WHY
  ---
  Windows XP has the System Configuration Utility, MSConfig, and seven games
  Windows 2000 lacks: Hearts, Spider Solitaire and five games played over the
  Internet. They run on Windows 2000 + ExWrapper as they are
  (DEFERRED_LOWLEVEL.md B46). This test checks the installed whole -- every
  file where Windows XP's setup puts it, the names Start -> Run knows, the
  games' shortcuts, the registered client of the Internet games -- and then
  starts every program and looks at what it shows.

  WHAT IS TESTED
  --------------
  One report line per check, "XPPROGRAMS: ...":
    files <program>      all files of MSConfig, of each card game, of the
                         Internet games' client and of each of the five games
                         are in place;
    run-name <program>   App Paths leads from the program's name to its file
                         (MSConfig and the five Internet games);
    shortcuts            the seven shortcuts the ExWrapper install record names
                         lead to the games, each with a tip and a working
                         folder (INFO on a machine without the record);
    client-registered    the class "Zone.ClientM" is served by the installed
                         zClientm.exe;
    msconfig-pages       MSConfig, started by its name as from Start -> Run,
                         shows its seven pages, "Tools" among them;
    msconfig-page <n>    each page opens; the ones with a list show entries:
                         BOOT.INI's lines, the services, the tools;
    hearts, spider       the game opens, starts (its first dialog is answered)
                         and draws its cards;
    <Internet game>      the game's start window opens, with its buttons;
    <program>-ends       the program ends when its window is closed.
  Windows and their contents are recognised by their classes, control
  identifiers and counts, never by their texts, so the test works with the
  programs of any language. Nothing is changed: MSConfig is left with Cancel,
  the games are not saved, and the Internet games are left before they look
  for a server.

  Output: console + COM1 (the acceptance run reads the serial log).
  Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

#define REPORT_PREFIX               "XPPROGRAMS: "
#define SERIAL_LINE_CAPACITY        240
#define SERIAL_OPEN_ATTEMPTS        25
#define SERIAL_RETRY_DELAY_MS       4
#define GENERIC_WRITE_ACCESS        0x40000000UL
#define OPEN_EXISTING_DISPOSITION   3UL
#define PATH_CAPACITY               520

#define WINDOW_WAIT_MS              20000       /* for a program's window to appear   */
#define PROCESS_END_WAIT_MS         15000       /* for a program to end once closed   */
#define MESSAGE_WAIT_MS             5000        /* for a window to answer a message   */
#define POLL_MS                     100
#define DRAWING_SETTLE_MS           2500        /* for a game to deal its cards       */

typedef LONG      HRESULT;
typedef HANDLE    HWND;
typedef HANDLE    HDC;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR  LRESULT;
typedef BOOL (CALLBACK *WINDOW_ENUMERATOR)(HWND, LPARAM);

#define HKEY_CLASSES_ROOT_          ((HANDLE)(ULONG_PTR)0x80000000)
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002)
#define KEY_READ_                   0x00020019
#define REG_SZ_                     1
#define REG_DWORD_                  4
#define TH32CS_SNAPPROCESS_         0x00000002
#define CLSCTX_INPROC_SERVER_       1
#define PROCESS_TERMINATE_          0x0001
#define PROCESS_SYNCHRONIZE_        0x00100000
#define WAIT_OBJECT_0_              0
#define SMTO_ABORTIFHUNG_           0x0002
#define SEE_MASK_NOCLOSEPROCESS_    0x00000040
#define SEE_MASK_FLAG_NO_UI_        0x00000400
#define SW_SHOWNORMAL_              1
#define CSIDL_PROGRAM_FILES_        0x0026
#define SRCCOPY_                    0x00CC0020UL
#define WM_CLOSE_                   0x0010
#define WM_SETTEXT_                 0x000C
#define WM_COMMAND_                 0x0111
#define IDOK_                       1
#define IDCANCEL_                   2
#define IDNO_                       7
#define BM_CLICK_                   0x00F5
#define GWL_ID_                     (-12)
#define LB_GETCOUNT_                0x018B
#define LVM_GETITEMCOUNT_           0x1004
#define TCM_GETITEMCOUNT_           0x1304
#define PSM_SETCURSEL_              0x0465      /* WM_USER + 101 */
#define PSM_GETCURRENTPAGEHWND_     0x0476      /* WM_USER + 118 */

/* MSConfig's pages, in their order (CMSConfigApp::ShowPropertySheet), and the
   least number of entries the ones with a list must show. */
#define MSCONFIG_PAGE_COUNT         7
#define MSCONFIG_PAGE_BOOT_INI      3
#define MSCONFIG_PAGE_SERVICES      4
#define MSCONFIG_PAGE_TOOLS         6
#define BOOT_INI_LEAST_LINES        5           /* two section names, timeout, default, a system */
#define SERVICES_LEAST_ENTRIES      20
#define TOOLS_LEAST_ENTRIES         10          /* Windows XP SP3 lists 13 */

/* Of a game's window, the least share (in thousandths) of points that are not
   its background once the cards are dealt. */
#define CARDS_LEAST_PER_MILLE       50

typedef struct TEST_GUID { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
static const TEST_GUID kShellLinkClass =
    { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const TEST_GUID kShellLinkInterface =
    { 0x000214F9, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const TEST_GUID kPersistFileInterface =
    { 0x0000010B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* IShellLinkW and IPersistFile: the members used are typed, the others hold
   their place (shlobj.h, objidl.h). */
typedef struct TEST_SHELL_LINK TEST_SHELL_LINK;
typedef struct TEST_SHELL_LINK_VTABLE {
    HRESULT (WINAPI *QueryInterface)(TEST_SHELL_LINK *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_SHELL_LINK *);
    ULONG   (WINAPI *Release)(TEST_SHELL_LINK *);
    HRESULT (WINAPI *GetPath)(TEST_SHELL_LINK *, LPWSTR, int, PVOID, DWORD);
    PVOID   GetIDList, SetIDList;
    HRESULT (WINAPI *GetDescription)(TEST_SHELL_LINK *, LPWSTR, int);
    PVOID   SetDescription;
    HRESULT (WINAPI *GetWorkingDirectory)(TEST_SHELL_LINK *, LPWSTR, int);
} TEST_SHELL_LINK_VTABLE;
struct TEST_SHELL_LINK { const TEST_SHELL_LINK_VTABLE *Vtbl; };

typedef struct TEST_PERSIST_FILE TEST_PERSIST_FILE;
typedef struct TEST_PERSIST_FILE_VTABLE {
    HRESULT (WINAPI *QueryInterface)(TEST_PERSIST_FILE *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_PERSIST_FILE *);
    ULONG   (WINAPI *Release)(TEST_PERSIST_FILE *);
    PVOID   GetClassID, IsDirty;
    HRESULT (WINAPI *Load)(TEST_PERSIST_FILE *, LPCWSTR, DWORD);
} TEST_PERSIST_FILE_VTABLE;
struct TEST_PERSIST_FILE { const TEST_PERSIST_FILE_VTABLE *Vtbl; };

typedef struct {
    DWORD size, usage, processId; ULONG_PTR defaultHeapId; DWORD moduleId, threads, parentProcessId;
    LONG priorityClassBase; DWORD flags; WCHAR exeFile[260];
} TEST_PROCESS_ENTRY;
typedef struct { LONG left, top, right, bottom; } TEST_RECT;
typedef struct {
    DWORD size, mask; HWND window; LPCWSTR verb, file, parameters, directory; int show; HANDLE instance;
    PVOID idList; LPCWSTR className; HANDLE classKey; DWORD hotKey; HANDLE icon, process;
} TEST_SHELL_EXECUTE;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI Process32FirstW(HANDLE, TEST_PROCESS_ENTRY *);
__declspec(dllimport) BOOL    WINAPI Process32NextW(HANDLE, TEST_PROCESS_ENTRY *);
__declspec(dllimport) DWORD   WINAPI GetLongPathNameW(LPCWSTR, LPWSTR, DWORD);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);
__declspec(dllimport) HRESULT WINAPI CoInitialize(PVOID);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const TEST_GUID *, PVOID, DWORD, const TEST_GUID *, void **);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI EnumWindows(WINDOW_ENUMERATOR, LPARAM);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HWND, WINDOW_ENUMERATOR, LPARAM);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND, PDWORD);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HWND);
__declspec(dllimport) BOOL    WINAPI IsWindowEnabled(HWND);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, LPWSTR, int);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND, int);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) LRESULT WINAPI SendMessageTimeoutW(HWND, UINT, WPARAM, LPARAM, UINT, UINT, ULONG_PTR *);
__declspec(dllimport) BOOL    WINAPI SetForegroundWindow(HWND);
__declspec(dllimport) BOOL    WINAPI GetClientRect(HWND, TEST_RECT *);
__declspec(dllimport) HDC     WINAPI GetDC(HWND);
__declspec(dllimport) int     WINAPI ReleaseDC(HWND, HDC);
__declspec(dllimport) DWORD   WINAPI GetPixel(HDC, int, int);

/* shell32's functions, looked up at run time (the build has no import library
   for shell32). */
static BOOL (WINAPI *g_shellExecuteEx)(TEST_SHELL_EXECUTE *);
static BOOL (WINAPI *g_getSpecialFolderPath)(HWND, LPWSTR, int, BOOL);

static int   g_passed, g_failed;
static char  g_serialLine[SERIAL_LINE_CAPACITY + 2];
static ULONG g_serialLineLength;
static WCHAR g_systemFolder[PATH_CAPACITY], g_helpFolder[PATH_CAPACITY];
static WCHAR g_helpCenterFolder[PATH_CAPACITY], g_gamingZoneFolder[PATH_CAPACITY];

/*---------------------------------------------------------------------------
  Output: the console and COM1, without the C runtime.
---------------------------------------------------------------------------*/
static void WriteSerialLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_ACCESS, 0, NULL, OPEN_EXISTING_DISPOSITION, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Print(const char *text)
{
    DWORD length = 0, written, index;
    while (text[length]) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (index = 0; index < length; index++) {
        g_serialLine[g_serialLineLength++] = text[index];
        if (text[index] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static char *AppendText(char *to, const char *text)
{
    while (*text) *to++ = *text++;
    *to = 0;
    return to;
}

static char *AppendDecimal(char *to, ULONG value)
{
    char digits[12];
    int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    while (count > 0) *to++ = digits[--count];
    *to = 0;
    return to;
}

/* A wide text for the report, at most capacity characters: those outside
   ASCII become '?'. */
static char *AppendWide(char *to, const WCHAR *text, ULONG capacity)
{
    ULONG index;
    for (index = 0; text[index] && index + 1 < capacity; index++)
        *to++ = text[index] < 0x80 ? (char)text[index] : '?';
    *to = 0;
    return to;
}

/* One report line: "XPPROGRAMS: PASS|FAIL|INFO <check> <detail>". */
static void Report(const char *verdict, const char *check, const char *detail)
{
    char line[SERIAL_LINE_CAPACITY + 80], *end = line;
    end = AppendText(end, REPORT_PREFIX);
    end = AppendText(end, verdict);
    end = AppendText(end, " ");
    end = AppendText(end, check);
    if (detail != NULL && detail[0]) {
        end = AppendText(end, " ");
        end = AppendText(end, detail);
    }
    AppendText(end, "\r\n");
    Print(line);
}

static BOOL Check(BOOL passed, const char *check, const char *detail)
{
    if (passed) g_passed++; else g_failed++;
    Report(passed ? "PASS" : "FAIL", check, detail);
    return passed;
}

/* "<name>: <number>" for a check's detail. */
static const char *CountDetail(char *buffer, const char *name, ULONG number)
{
    AppendDecimal(AppendText(AppendText(buffer, name), ": "), number);
    return buffer;
}

static void PrintResult(void)
{
    char line[64], *end = line;
    end = AppendText(end, REPORT_PREFIX "RESULT pass=");
    end = AppendDecimal(end, (ULONG)g_passed);
    end = AppendText(end, " fail=");
    end = AppendDecimal(end, (ULONG)g_failed);
    AppendText(end, "\r\n");
    Print(line);
}

/*---------------------------------------------------------------------------
  Paths and the registry.
---------------------------------------------------------------------------*/
static ULONG WideLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length]) length++;
    return length;
}

static void WideCopy(WCHAR *to, const WCHAR *text)
{
    while ((*to++ = *text++) != 0) { }
}

/* folder + "\" + name. */
static void JoinPath(WCHAR *path, const WCHAR *folder, const WCHAR *name)
{
    ULONG length = WideLength(folder), index;
    for (index = 0; index < length; index++) path[index] = folder[index];
    if (length > 0 && path[length - 1] != L'\\') path[length++] = L'\\';
    WideCopy(path + length, name);
}

/* Same file name, letter case (A-Z) aside. */
static BOOL SameName(const WCHAR *first, const WCHAR *second)
{
    for (;; first++, second++) {
        WCHAR a = *first, b = *second;
        if (a >= L'a' && a <= L'z') a = (WCHAR)(a - L'a' + L'A');
        if (b >= L'a' && b <= L'z') b = (WCHAR)(b - L'a' + L'A');
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

static BOOL FileIsThere(const WCHAR *path)
{
    DWORD attributes = GetFileAttributesW(path);
    return attributes != 0xFFFFFFFFUL && !(attributes & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */);
}

/* The file name at the end of a path. */
static const WCHAR *FileNameOf(const WCHAR *path)
{
    const WCHAR *name = path;
    for (; *path; path++)
        if (*path == L'\\') name = path + 1;
    return name;
}

/* A text value of a key (valueName L"": the default value). */
static BOOL ReadText(HANDLE root, const WCHAR *keyPath, const WCHAR *valueName, WCHAR *text, DWORD capacity)
{
    HANDLE key;
    DWORD type = 0, size = (capacity - 1) * sizeof(WCHAR);
    LONG status;
    text[0] = 0;
    if (RegOpenKeyExW(root, keyPath, 0, KEY_READ_, &key) != 0) return FALSE;
    status = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)text, &size);
    RegCloseKey(key);
    if (status != 0 || type != REG_SZ_) { text[0] = 0; return FALSE; }
    text[size / sizeof(WCHAR)] = 0;
    return text[0] != 0;
}

/* The folders Windows XP's setup puts the programs in, on this machine. */
static void FindFolders(void)
{
    static WCHAR windowsFolder[PATH_CAPACITY], programFiles[PATH_CAPACITY];
    GetSystemDirectoryW(g_systemFolder, PATH_CAPACITY);
    GetWindowsDirectoryW(windowsFolder, PATH_CAPACITY);
    programFiles[0] = 0;
    if (g_getSpecialFolderPath != NULL) g_getSpecialFolderPath(NULL, programFiles, CSIDL_PROGRAM_FILES_, FALSE);
    JoinPath(g_helpFolder, windowsFolder, L"Help");
    JoinPath(g_helpCenterFolder, windowsFolder, L"PCHealth\\HelpCtr\\Binaries");
    JoinPath(g_gamingZoneFolder, programFiles, L"MSN Gaming Zone\\Windows");
}

/*---------------------------------------------------------------------------
  The installed files, names, shortcuts and the registered client.
---------------------------------------------------------------------------*/
typedef struct PROGRAM_FILES {
    const char  *Program;
    const WCHAR *Folder;                         /* of the files that are not help files */
    const WCHAR *Names[10];                      /* a ".chm" file is in the Help folder  */
} PROGRAM_FILES;

static const PROGRAM_FILES kProgramFiles[] = {
    { "msconfig",      g_helpCenterFolder, { L"msconfig.exe", L"msconfig.chm" } },
    { "msconfig-texts", g_systemFolder,    { L"xpsp3res.dll" } },
    { "hearts",        g_systemFolder,     { L"mshearts.exe", L"mshearts.chm" } },
    { "spider",        g_systemFolder,     { L"spider.exe", L"spider.chm" } },
    { "zone-client",   g_gamingZoneFolder, { L"zClientm.exe", L"ZNetM.dll", L"Cmnclim.dll", L"zoneclim.dll",
                                             L"Cmnresm.dll", L"ZCorem.dll", L"zonelibM.dll", L"UniAnsi.dll",
                                             L"zeeverm.dll" } },
    { "backgammon",    g_gamingZoneFolder, { L"bckg.dll", L"bckgres.dll", L"bckgzm.exe", L"bckg.chm" } },
    { "checkers",      g_gamingZoneFolder, { L"chkr.dll", L"chkrres.dll", L"chkrzm.exe", L"chkr.chm" } },
    { "net-hearts",    g_gamingZoneFolder, { L"hrtz.dll", L"hrtzres.dll", L"hrtzzm.exe", L"hrtz.chm" } },
    { "reversi",       g_gamingZoneFolder, { L"rvse.dll", L"rvseres.dll", L"rvsezm.exe", L"rvse.chm" } },
    { "spades",        g_gamingZoneFolder, { L"shvl.dll", L"shvlres.dll", L"shvlzm.exe", L"shvl.chm" } },
};

static BOOL IsHelpFile(const WCHAR *name)
{
    ULONG length = WideLength(name);
    return length > 4 && SameName(name + length - 4, L".chm");
}

static void CheckFiles(void)
{
    static WCHAR path[PATH_CAPACITY];
    char check[64], detail[SERIAL_LINE_CAPACITY], *end;
    unsigned program, index;
    for (program = 0; program < sizeof(kProgramFiles) / sizeof(kProgramFiles[0]); program++) {
        const PROGRAM_FILES *files = &kProgramFiles[program];
        ULONG missing = 0, count = 0;
        end = detail;
        for (index = 0; index < 10 && files->Names[index] != NULL; index++, count++) {
            JoinPath(path, IsHelpFile(files->Names[index]) ? g_helpFolder : files->Folder, files->Names[index]);
            if (FileIsThere(path)) continue;
            missing++;
            end = AppendWide(AppendText(end, " missing: "), files->Names[index], 40);
        }
        if (missing == 0) CountDetail(detail, "in place", count);
        AppendText(AppendText(check, "files "), files->Program);
        Check(missing == 0, check, detail);
    }
}

/* Start -> Run finds a program by its name through App Paths. */
static void CheckRunName(const WCHAR *name, const WCHAR *folder)
{
    static WCHAR key[PATH_CAPACITY], path[PATH_CAPACITY], expected[PATH_CAPACITY];
    char check[64], detail[SERIAL_LINE_CAPACITY];
    JoinPath(key, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", name);
    JoinPath(expected, folder, name);
    ReadText(HKEY_LOCAL_MACHINE_, key, L"", path, PATH_CAPACITY);
    AppendWide(AppendText(check, "run-name "), name, 40);
    AppendWide(detail, path[0] ? path : L"(no entry)", 160);
    Check(SameName(path, expected) && FileIsThere(path), check, detail);
}

/* The program, tip and working folder of a shortcut. */
static BOOL ReadShortcut(const WCHAR *shortcutPath, WCHAR *program, WCHAR *tip, WCHAR *workingFolder)
{
    TEST_SHELL_LINK *link = NULL;
    TEST_PERSIST_FILE *file = NULL;
    BOOL read = FALSE;
    program[0] = tip[0] = workingFolder[0] = 0;
    if (CoCreateInstance(&kShellLinkClass, NULL, CLSCTX_INPROC_SERVER_, &kShellLinkInterface, (void **)&link) < 0)
        return FALSE;
    if (link->Vtbl->QueryInterface(link, &kPersistFileInterface, (void **)&file) >= 0) {
        read = file->Vtbl->Load(file, shortcutPath, 0) >= 0 &&
               link->Vtbl->GetPath(link, program, PATH_CAPACITY, NULL, 0) >= 0 &&
               link->Vtbl->GetDescription(link, tip, PATH_CAPACITY) >= 0 &&
               link->Vtbl->GetWorkingDirectory(link, workingFolder, PATH_CAPACITY) >= 0;
        file->Vtbl->Release(file);
    }
    link->Vtbl->Release(link);
    return read;
}

/* The shortcuts the install record names (XpProgramShortcut<i>). */
static void CheckShortcuts(void)
{
    static const WCHAR *const kGames[] = { L"mshearts.exe", L"spider.exe", L"bckgzm.exe", L"chkrzm.exe",
                                           L"hrtzzm.exe", L"rvsezm.exe", L"shvlzm.exe" };
#define GAME_COUNT (sizeof(kGames) / sizeof(kGames[0]))
    static WCHAR shortcut[PATH_CAPACITY], program[PATH_CAPACITY], tip[PATH_CAPACITY], folder[PATH_CAPACITY];
    static WCHAR valueName[] = L"XpProgramShortcut0";
    BOOL gameHasShortcut[GAME_COUNT];
    char detail[SERIAL_LINE_CAPACITY], *end = detail;
    ULONG good = 0;
    unsigned index, game;
    if (!ReadText(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper", L"XpProgramShortcut0", shortcut, PATH_CAPACITY)) {
        Report("INFO", "shortcuts", "no ExWrapper install record names any: not checked");
        return;
    }
    for (game = 0; game < GAME_COUNT; game++) gameHasShortcut[game] = FALSE;
    for (index = 0; index < GAME_COUNT; index++) {
        valueName[(sizeof(valueName) / sizeof(valueName[0])) - 2] = (WCHAR)(L'0' + index);
        if (!ReadText(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper", valueName, shortcut, PATH_CAPACITY)) break;
        if (!ReadShortcut(shortcut, program, tip, folder) || !FileIsThere(program) || !tip[0] || !folder[0]) {
            end = AppendWide(AppendText(end, " bad: "), FileNameOf(shortcut), 40);
            continue;
        }
        for (game = 0; game < GAME_COUNT; game++)
            if (SameName(FileNameOf(program), kGames[game])) gameHasShortcut[game] = TRUE;
    }
    for (game = 0; game < GAME_COUNT; game++) {
        if (gameHasShortcut[game]) good++;
        else end = AppendWide(AppendText(end, " none for: "), kGames[game], 24);
    }
    if (good == GAME_COUNT) CountDetail(detail, "leading to their games", good);
    Check(good == GAME_COUNT, "shortcuts", detail);
#undef GAME_COUNT
}

/* The class the Internet games' starters ask for is served by the installed
   client. (Its registrar may write a short path: both are made long.) */
static void CheckClientRegistered(void)
{
    static WCHAR classId[80], key[PATH_CAPACITY], server[PATH_CAPACITY], longServer[PATH_CAPACITY];
    static WCHAR client[PATH_CAPACITY], longClient[PATH_CAPACITY];
    char detail[SERIAL_LINE_CAPACITY];
    ULONG length;
    JoinPath(client, g_gamingZoneFolder, L"zClientm.exe");
    longServer[0] = longClient[0] = 0;
    if (ReadText(HKEY_CLASSES_ROOT_, L"Zone.ClientM\\CLSID", L"", classId, 80) ||
        ReadText(HKEY_CLASSES_ROOT_, L"Zone.ClientM.1\\CLSID", L"", classId, 80)) {
        JoinPath(key, L"CLSID", classId);
        length = WideLength(key);
        WideCopy(key + length, L"\\LocalServer32");
        if (ReadText(HKEY_CLASSES_ROOT_, key, L"", server, PATH_CAPACITY)) {
            GetLongPathNameW(server, longServer, PATH_CAPACITY);
            GetLongPathNameW(client, longClient, PATH_CAPACITY);
        }
    }
    AppendWide(detail, longServer[0] ? longServer : L"(not registered)", 160);
    Check(longServer[0] && SameName(longServer, longClient), "client-registered", detail);
}

/*---------------------------------------------------------------------------
  Running programs and their windows.
---------------------------------------------------------------------------*/
/* The process running the program `name`, or 0. */
static DWORD ProcessOf(const WCHAR *name)
{
    TEST_PROCESS_ENTRY entry;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS_, 0);
    DWORD processId = 0;
    BOOL more;
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    entry.size = sizeof(entry);
    for (more = Process32FirstW(snapshot, &entry); more && !processId; more = Process32NextW(snapshot, &entry))
        if (SameName(FileNameOf(entry.exeFile), name)) processId = entry.processId;
    CloseHandle(snapshot);
    return processId;
}

/* A search for a window: a visible one of a process, of a class (NULL: any),
   with a control identifier (0: any). */
typedef struct WINDOW_SEARCH {
    DWORD        ProcessId;
    const WCHAR *ClassName;
    LONG         ControlId;
    BOOL         MustBeEnabled;                  /* not behind a dialog of its own */
    HWND         Except;                         /* not this one                   */
    HWND         Found;
    ULONG        Count;
} WINDOW_SEARCH;

static BOOL CALLBACK MatchWindow(HWND window, LPARAM parameter)
{
    WINDOW_SEARCH *search = (WINDOW_SEARCH *)parameter;
    WCHAR className[64];
    DWORD processId = 0;
    if (search->ProcessId != 0) {
        GetWindowThreadProcessId(window, &processId);
        if (processId != search->ProcessId) return TRUE;
    }
    if (window == search->Except || !IsWindowVisible(window)) return TRUE;
    if (search->MustBeEnabled && !IsWindowEnabled(window)) return TRUE;
    if (search->ClassName != NULL &&
        (GetClassNameW(window, className, 64) == 0 || !SameName(className, search->ClassName)))
        return TRUE;
    if (search->ControlId != 0 && GetWindowLongW(window, GWL_ID_) != search->ControlId) return TRUE;
    if (search->Found == NULL) search->Found = window;
    search->Count++;
    return TRUE;
}

/* The first top-level window of the program `name` that shows and takes input,
   of className (NULL: any) and not `except`; waits for it. */
static HWND WaitForWindow(const WCHAR *name, const WCHAR *className, HWND except)
{
    DWORD start = GetTickCount();
    do {
        WINDOW_SEARCH search = { 0, NULL, 0, TRUE, NULL, NULL, 0 };
        search.ProcessId = ProcessOf(name);
        search.ClassName = className;
        search.Except = except;
        if (search.ProcessId != 0) EnumWindows(MatchWindow, (LPARAM)&search);
        if (search.Found != NULL) return search.Found;
        Sleep(POLL_MS);
    } while (GetTickCount() - start < WINDOW_WAIT_MS);
    return NULL;
}

/* The visible child windows (at any depth) of a class and with a control
   identifier (0: any): the first, and how many. */
static HWND FindChild(HWND parent, const WCHAR *className, LONG controlId, ULONG *count)
{
    WINDOW_SEARCH search = { 0, NULL, 0, FALSE, NULL, NULL, 0 };
    search.ClassName = className;
    search.ControlId = controlId;
    EnumChildWindows(parent, MatchWindow, (LPARAM)&search);
    if (count != NULL) *count = search.Count;
    return search.Found;
}

/* A message's answer; 0 when the window does not answer in time. */
static ULONG_PTR Ask(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    ULONG_PTR answer = 0;
    if (!SendMessageTimeoutW(window, message, wParam, lParam, SMTO_ABORTIFHUNG_, MESSAGE_WAIT_MS, &answer)) return 0;
    return answer;
}

/* Start a program as Start -> Run does: by its name or path. */
static BOOL StartProgram(const WCHAR *file)
{
    TEST_SHELL_EXECUTE execute;
    BYTE *bytes = (BYTE *)&execute;
    ULONG index;
    for (index = 0; index < sizeof(execute); index++) bytes[index] = 0;
    execute.size = sizeof(execute);
    execute.mask = SEE_MASK_FLAG_NO_UI_;
    execute.file = file;
    execute.show = SW_SHOWNORMAL_;
    return g_shellExecuteEx != NULL && g_shellExecuteEx(&execute);
}

/* The program ends by itself now; one that does not is ended, and fails. */
static void CheckEnds(const WCHAR *name, const char *check)
{
    DWORD processId = ProcessOf(name);
    HANDLE process;
    BOOL ended;
    if (processId == 0) { Check(TRUE, check, NULL); return; }
    process = OpenProcess(PROCESS_TERMINATE_ | PROCESS_SYNCHRONIZE_, FALSE, processId);
    if (process == NULL) {                                     /* it ended just now, or it is not ours */
        ended = ProcessOf(name) == 0;
        Check(ended, check, ended ? NULL : "the process cannot be opened");
        return;
    }
    ended = WaitForSingleObject(process, PROCESS_END_WAIT_MS) == WAIT_OBJECT_0_;
    if (!ended) TerminateProcess(process, 1);
    CloseHandle(process);
    Check(ended, check, ended ? NULL : "still running: ended by the test");
}

/* Of a window's client area, the thousandths of its points (a grid of them is
   looked at) that are not of the colour most of its edge has -- the table. */
static ULONG DrawnPerMille(HWND window)
{
    TEST_RECT client;
    HDC dc;
    DWORD table;
    ULONG points = 0, drawn = 0;
    int x, y;
    if (!GetClientRect(window, &client) || client.right < 40 || client.bottom < 40) return 0;
    dc = GetDC(window);
    if (dc == NULL) return 0;
    table = GetPixel(dc, 3, client.bottom / 2);
    for (y = 2; y < client.bottom; y += 6)
        for (x = 2; x < client.right; x += 6) {
            DWORD colour = GetPixel(dc, x, y);
            if (colour == 0xFFFFFFFFUL) continue;              /* covered or outside */
            points++;
            if (colour != table) drawn++;
        }
    ReleaseDC(window, dc);
    return points ? drawn * 1000 / points : 0;
}

/*---------------------------------------------------------------------------
  MSConfig.
---------------------------------------------------------------------------*/
/* The entries of the list on a page: a list view's or a list box's. */
static ULONG PageListEntries(HWND page)
{
    HWND list = FindChild(page, L"SysListView32", 0, NULL);
    if (list != NULL) return (ULONG)Ask(list, LVM_GETITEMCOUNT_, 0, 0);
    list = FindChild(page, L"ListBox", 0, NULL);
    return list != NULL ? (ULONG)Ask(list, LB_GETCOUNT_, 0, 0) : 0;
}

/* A message box of the program in front of its window `owner` (which is then
   disabled), or NULL. */
static HWND MessageOf(const WCHAR *program, HWND owner)
{
    WINDOW_SEARCH search = { 0, NULL, 0, TRUE, NULL, NULL, 0 };
    if (IsWindowEnabled(owner)) return NULL;
    search.ProcessId = ProcessOf(program);
    search.ClassName = L"#32770";
    search.Except = owner;
    if (search.ProcessId != 0) EnumWindows(MatchWindow, (LPARAM)&search);
    return search.Found;
}

static void CheckMsConfig(void)
{
    static const WCHAR kProgram[] = L"msconfig.exe";
    HWND sheet, tabs, page, message;
    ULONG pageCount, index, entries, least;
    char check[40], detail[80];
    if (!StartProgram(kProgram)) { Check(FALSE, "msconfig-pages", "Start -> Run does not find it"); return; }
    sheet = WaitForWindow(kProgram, L"#32770", NULL);
    tabs = sheet != NULL ? FindChild(sheet, L"SysTabControl32", 0, NULL) : NULL;
    if (tabs == NULL) {
        Check(FALSE, "msconfig-pages", sheet != NULL ? "its window has no pages" : "no window");
    } else {
        pageCount = (ULONG)Ask(tabs, TCM_GETITEMCOUNT_, 0, 0);
        Check(pageCount == MSCONFIG_PAGE_COUNT, "msconfig-pages", CountDetail(detail, "pages", pageCount));
        for (index = 0; index < pageCount; index++) {
            PostMessageW(sheet, PSM_SETCURSEL_, index, 0);     /* posted: a page may open a message */
            Sleep(1000);
            AppendDecimal(AppendText(check, "msconfig-page "), index + 1);
            message = MessageOf(kProgram, sheet);
            if (message != NULL) {
                Check(FALSE, check, "opens with an error message");
                PostMessageW(message, WM_COMMAND_, IDOK_, 0);
                Sleep(500);
                continue;
            }
            page = (HWND)Ask(sheet, PSM_GETCURRENTPAGEHWND_, 0, 0);
            if (page == NULL || !IsWindowVisible(page)) { Check(FALSE, check, "does not open"); continue; }
            least = index == MSCONFIG_PAGE_BOOT_INI ? BOOT_INI_LEAST_LINES :
                    index == MSCONFIG_PAGE_SERVICES ? SERVICES_LEAST_ENTRIES :
                    index == MSCONFIG_PAGE_TOOLS    ? TOOLS_LEAST_ENTRIES : 0;
            entries = least != 0 ? PageListEntries(page) : 0;
            Check(entries >= least, check, least != 0 ? CountDetail(detail, "entries", entries) : NULL);
        }
    }
    if (sheet != NULL) PostMessageW(sheet, WM_COMMAND_, IDCANCEL_, 0);
    CheckEnds(kProgram, "msconfig-ends");
}

/*---------------------------------------------------------------------------
  Hearts and Spider Solitaire.
---------------------------------------------------------------------------*/
/* Start a card game, answer its first dialog with OK -- the name of the player
   (Hearts), the difficulty (Spider Solitaire) --, look at the cards it deals
   and leave it without saving. */
static void CheckCardGame(const WCHAR *program, const char *check, const char *endsCheck)
{
    HWND game, dialog, nameField;
    ULONG drawn = 0;
    char detail[80];
    if (!StartProgram(program)) { Check(FALSE, check, "does not start"); return; }
    dialog = WaitForWindow(program, L"#32770", NULL);
    if (dialog != NULL) {
        nameField = FindChild(dialog, L"Edit", 0, NULL);
        if (nameField != NULL) Ask(nameField, WM_SETTEXT_, 0, (LPARAM)L"Tester");
        PostMessageW(dialog, WM_COMMAND_, IDOK_, 0);
    }
    Sleep(DRAWING_SETTLE_MS);
    game = WaitForWindow(program, NULL, dialog);
    if (game != NULL) {
        SetForegroundWindow(game);
        Sleep(POLL_MS * 5);
        drawn = DrawnPerMille(game);
    }
    Check(dialog != NULL && game != NULL && drawn >= CARDS_LEAST_PER_MILLE, check,
          dialog == NULL ? "its first dialog does not open" : game == NULL ? "no window" :
          CountDetail(detail, "drawn, per mille", drawn));
    if (game != NULL) {
        PostMessageW(game, WM_CLOSE_, 0, 0);
        Sleep(POLL_MS * 10);
        dialog = ProcessOf(program) != 0 ? WaitForWindow(program, L"#32770", NULL) : NULL;
        if (dialog != NULL) PostMessageW(dialog, WM_COMMAND_, IDNO_, 0);      /* "save this game?" */
    }
    CheckEnds(program, endsCheck);
}

/*---------------------------------------------------------------------------
  The Internet games.
---------------------------------------------------------------------------*/
/* Start an Internet game: its starter has the client (a process of its own)
   show the start window with "Play", "Quit" and "Help"; it is left with Quit
   (whose identifier is Cancel's). */
static void CheckInternetGame(const WCHAR *program, const char *check, const char *endsCheck)
{
    static const WCHAR kClient[] = L"zClientm.exe";
    WCHAR className[64];
    HWND window, quitButton;
    ULONG buttons = 0;
    char detail[SERIAL_LINE_CAPACITY], *end;
    if (!StartProgram(program)) { Check(FALSE, check, "Start -> Run does not find it"); return; }
    window = WaitForWindow(kClient, NULL, NULL);
    end = AppendText(detail, "its start window does not open");
    if (window != NULL) {
        FindChild(window, L"Button", 0, &buttons);
        if (GetClassNameW(window, className, 64) == 0) className[0] = 0;
        CountDetail(detail, "buttons", buttons);
        for (end = detail; *end; end++) { }
        AppendWide(AppendText(end, ", window class "), className, 64);
    }
    Check(window != NULL && buttons >= 3, check, detail);
    /* The buttons are in a dialog of their own inside the window. */
    quitButton = window != NULL ? FindChild(window, L"Button", IDCANCEL_, NULL) : NULL;
    if (quitButton != NULL) PostMessageW(quitButton, BM_CLICK_, 0, 0);
    CheckEnds(program, endsCheck);
    CheckEnds(kClient, "zone-client-ends");
}

void start(void)
{
    static const struct { const WCHAR *Program; const char *Check, *EndsCheck; } kInternetGames[] = {
        { L"bckgzm.exe", "backgammon", "backgammon-ends" },
        { L"chkrzm.exe", "checkers",   "checkers-ends" },
        { L"hrtzzm.exe", "net-hearts", "net-hearts-ends" },
        { L"rvsezm.exe", "reversi",    "reversi-ends" },
        { L"shvlzm.exe", "spades",     "spades-ends" },
    };
    HMODULE shell = LoadLibraryA("shell32.dll");
    unsigned index;
    g_shellExecuteEx = (BOOL (WINAPI *)(TEST_SHELL_EXECUTE *))GetProcAddress(shell, "ShellExecuteExW");
    g_getSpecialFolderPath = (BOOL (WINAPI *)(HWND, LPWSTR, int, BOOL))GetProcAddress(shell, "SHGetSpecialFolderPathW");
    FindFolders();
    CheckFiles();
    CheckRunName(L"msconfig.exe", g_helpCenterFolder);
    for (index = 0; index < sizeof(kInternetGames) / sizeof(kInternetGames[0]); index++)
        CheckRunName(kInternetGames[index].Program, g_gamingZoneFolder);
    CoInitialize(NULL);
    CheckShortcuts();
    CheckClientRegistered();
    CheckMsConfig();
    CheckCardGame(L"mshearts.exe", "hearts", "hearts-ends");
    CheckCardGame(L"spider.exe", "spider", "spider-ends");
    for (index = 0; index < sizeof(kInternetGames) / sizeof(kInternetGames[0]); index++)
        CheckInternetGame(kInternetGames[index].Program, kInternetGames[index].Check, kInternetGames[index].EndsCheck);
    CoUninitialize();
    PrintResult();
    ExitProcess((UINT)g_failed);
}
