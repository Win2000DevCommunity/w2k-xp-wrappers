/*===========================================================================
  exspoofgui.c -- ExSpoofGui.exe: a friendly, classic Windows front-end for the
  ExWrapper OS-version spoofer.

  It makes the two existing command-line tools approachable:

      ExSpoof.exe      launches a program once, spoofed to a chosen Windows
                       version (its /osver: and /sp: options).
      ExCompatCfg.exe  remembers a per-application version in the registry so the
                       ExCompat resident applies it every time the program runs,
                       and registers/unregisters that resident.

  The GUI never re-implements their logic: every action simply runs the matching
  tool. Its own, added value is the *intelligence*: it looks at the program the
  user picked and says which Windows that needs (modules/exspoof/exspoof_needs.c;
  a Windows Installer package is asked for its launch conditions,
  exspoof_package.c). The first entry of its list is "the Windows it needs", so
  the user only has to press "Go". The friendly-name <-> version-number table
  lives in the shared header exverpresets.h, so the GUI and ExCompatCfg can never
  disagree.

  Started as
      ExSpoofGui.exe /newer "program" [arguments]
  it shows no window of its own and does what that first entry does. This is
  "Run as newer NT" in Windows Explorer's menu (exspoofgui_newer.c).

  Design notes honouring the project rules:
    * No hardcoded paths. The helper tools are found next to this executable
      (via GetModuleFileNameW), trying both their build names (ExSpoof.exe,
      ExCompatCfg.exe) and their short on-image names (EXSPOOF.EXE, EXCCFG.EXE);
      the registry is read under HKLM with no assumption about the Windows or
      system drive.
    * Locale independent. Everything is wide (UTF-16) Win32; no ANSI round-trip,
      no hardcoded localized text beyond this tool's own English UI strings.
    * Freestanding, no CRT: the entry point is start(), and only the Win32 APIs
      actually used are imported.

  Links user32 (dialog), comdlg32 (file picker), kernel32 (process/file) and
  advapi32 (read the saved list for display). It does not need ExCore.
===========================================================================*/
#include "excore.h"          /* basic Win32 scalar/handle types, WINAPI, ...   */
#include "exlang.h"          /* OS-language-aware UI strings (all W2K locales)  */
#include "exverpresets.h"    /* the shared version-preset table                */
#include "exspoof_needs.h"   /* which Windows a program needs ...              */
#include "exspoof_package.h" /* ... and a package                              */
#include "exspoofgui_common.h"
#include "exspoofgui_launch.h"
#include "exspoofgui_newer.h"
#include "resource.h"        /* dialog + control identifiers                   */

/*---------------------------------------------------------------------------
  Win32 types this freestanding build must declare itself (no <windows.h>).
---------------------------------------------------------------------------*/
typedef ULONG_PTR    UINT_PTR;
typedef ULONG_PTR    WPARAM;
typedef LONG_PTR     INT_PTR;
typedef LONG_PTR     LRESULT;
typedef HANDLE       HWND;
typedef HANDLE       HKEY;
typedef const WCHAR *LPCWSTR;

/* Dialog procedure signature. */
typedef INT_PTR (CALLBACK *DLGPROC)(HWND, UINT, WPARAM, LPARAM);

/* Process-creation structures (fields we do not set are zeroed). */
typedef struct {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD  dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;

typedef struct {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} PROCESS_INFORMATION;

/* Common-dialog file-open parameters (Unicode). The layout and size match the
   Windows 2000 OPENFILENAMEW, including the three fields added in Windows 2000,
   so lStructSize = sizeof(OPENFILENAMEW) is accepted. */
typedef struct {
    DWORD        lStructSize;
    HWND         hwndOwner;
    HANDLE       hInstance;
    LPCWSTR      lpstrFilter;
    LPWSTR       lpstrCustomFilter;
    DWORD        nMaxCustFilter, nFilterIndex;
    LPWSTR       lpstrFile;
    DWORD        nMaxFile;
    LPWSTR       lpstrFileTitle;
    DWORD        nMaxFileTitle;
    LPCWSTR      lpstrInitialDir, lpstrTitle;
    DWORD        Flags;
    WORD         nFileOffset, nFileExtension;
    LPCWSTR      lpstrDefExt;
    LPARAM       lCustData;
    void        *lpfnHook;
    LPCWSTR      lpTemplateName;
    void        *pvReserved;
    DWORD        dwReserved, FlagsEx;
} OPENFILENAMEW;

/*---------------------------------------------------------------------------
  Win32 message / flag constants (documented numeric values).
---------------------------------------------------------------------------*/
#define WM_INITDIALOG        0x0110u
#define WM_COMMAND           0x0111u
#define WM_CLOSE             0x0010u
#define WM_ANALYZE_PATH      0x8001u    /* the dialog's own (WM_APP + 1): look at the program in the path box */
#define BN_CLICKED           0u
#define EN_KILLFOCUS         0x0200u
#define LBN_DBLCLK           2u
#define BST_CHECKED          1u
#define BST_UNCHECKED        0u
#define CB_ADDSTRING         0x0143u
#define CB_SETCURSEL         0x014Eu
#define CB_GETCURSEL         0x0147u
#define CB_SETITEMDATA       0x0151u
#define CB_GETITEMDATA       0x0150u
#define LB_ADDSTRING         0x0180u
#define LB_RESETCONTENT      0x0184u
#define LB_GETCURSEL         0x0188u
#define LB_GETTEXT           0x0189u
#define LB_SETTABSTOPS       0x0192u
#define MB_OK                0x0000u
#define MB_ICONINFORMATION   0x0040u
#define MB_ICONWARNING       0x0030u
#define MB_ICONERROR         0x0010u
#define MB_YESNO             0x0004u
#define MB_ICONQUESTION      0x0020u
#define MB_RIGHT             0x00080000u
#define MB_RTLREADING        0x00100000u
#define IDYES                6
#define GWL_EXSTYLE          (-20)
#define WS_EX_RIGHT          0x00001000u
#define WS_EX_RTLREADING     0x00002000u
#define WS_EX_LAYOUTRTL      0x00400000u
#define RT_DIALOG            5u

#define CREATE_NO_WINDOW     0x08000000u
#define INFINITE             0xFFFFFFFFu
#define OFN_HIDEREADONLY     0x00000004u
#define OFN_PATHMUSTEXIST    0x00000800u
#define OFN_FILEMUSTEXIST    0x00001000u
#define OFN_EXPLORER         0x00080000u
#define HKEY_LOCAL_MACHINE   ((HKEY)(ULONG_PTR)0x80000002u)
#define KEY_READ             0x00020019u
#define REG_SZ               1u

/*---------------------------------------------------------------------------
  Imported Win32 functions (only those actually used).
---------------------------------------------------------------------------*/
__declspec(dllimport) INT_PTR WINAPI DialogBoxIndirectParamW(HANDLE hInst, const void *templ, HWND parent, DLGPROC proc,
                                                             LPARAM init);
__declspec(dllimport) BOOL    WINAPI EndDialog(HWND dlg, INT_PTR result);
__declspec(dllimport) HWND    WINAPI GetDlgItem(HWND dlg, int id);
__declspec(dllimport) UINT    WINAPI GetDlgItemTextW(HWND dlg, int id, LPWSTR buf, int cch);
__declspec(dllimport) BOOL    WINAPI SetDlgItemTextW(HWND dlg, int id, LPCWSTR str);
__declspec(dllimport) BOOL    WINAPI SetWindowTextW(HWND wnd, LPCWSTR str);
__declspec(dllimport) LRESULT WINAPI SendDlgItemMessageW(HWND dlg, int id, UINT msg, WPARAM wp, LPARAM lp);
__declspec(dllimport) LRESULT WINAPI SendMessageW(HWND wnd, UINT msg, WPARAM wp, LPARAM lp);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND wnd, UINT msg, WPARAM wp, LPARAM lp);
__declspec(dllimport) BOOL    WINAPI CheckDlgButton(HWND dlg, int id, UINT check);
__declspec(dllimport) UINT    WINAPI IsDlgButtonChecked(HWND dlg, int id);
__declspec(dllimport) BOOL    WINAPI CheckRadioButton(HWND dlg, int first, int last, int check);
__declspec(dllimport) BOOL    WINAPI EnableWindow(HWND wnd, BOOL enable);
__declspec(dllimport) HWND    WINAPI SetFocus(HWND wnd);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND wnd, int index);
__declspec(dllimport) LONG    WINAPI SetWindowLongW(HWND wnd, int index, LONG value);
__declspec(dllimport) int     WINAPI MessageBoxW(HWND parent, LPCWSTR text, LPCWSTR caption, UINT type);

__declspec(dllimport) BOOL    WINAPI GetOpenFileNameW(OPENFILENAMEW *ofn);

__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HANDLE  WINAPI FindResourceW(HANDLE module, LPCWSTR name, LPCWSTR type);
__declspec(dllimport) HANDLE  WINAPI LoadResource(HANDLE module, HANDLE resource);
__declspec(dllimport) PVOID   WINAPI LockResource(HANDLE resource);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HANDLE module, HANDLE resource);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HANDLE mod, LPWSTR buf, DWORD cch);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR app, LPWSTR cmd, void *pa, void *ta, BOOL inherit,
                                                    DWORD flags, void *env, LPCWSTR dir,
                                                    STARTUPINFOW *si, PROCESS_INFORMATION *pi);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE h, DWORD ms);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE h, DWORD *code);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT code);

__declspec(dllimport) LONG WINAPI RegOpenKeyExW(HKEY key, LPCWSTR sub, DWORD opt, DWORD sam, HKEY *out);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *res, DWORD *type, BYTE *data, DWORD *cb);
__declspec(dllimport) LONG WINAPI RegEnumValueW(HKEY key, DWORD i, LPWSTR name, DWORD *cchName, DWORD *res, DWORD *type, BYTE *data, DWORD *cb);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY key);

/* Arabic is read from right to left: the window and its message boxes are laid
   out that way. */
static BOOL IsRightToLeft(void)
{
    return g_exLang == EX_LANG_AR;
}

static UINT ReadingOrder(void)
{
    return IsRightToLeft() ? MB_RIGHT | MB_RTLREADING : 0;
}

static int ShowBox(HWND dlg, const WCHAR *text, UINT type)
{
    return MessageBoxW(dlg, text, L"ExSpoof", type | ReadingOrder());
}

/*===========================================================================
  Run a helper tool and (optionally) wait for it. Returns its exit code, or
  (DWORD)-1 if it could not be started. The console tools are launched with no
  console window so the GUI user never sees a flash.
===========================================================================*/
static DWORD RunTool(const WCHAR *appPath, WCHAR *cmdLine, BOOL wait)
{
    STARTUPINFOW        si;
    PROCESS_INFORMATION pi;
    DWORD               code = 0;
    ULONG               i;
    BYTE               *p;

    for (p = (BYTE *)&si, i = 0; i < sizeof(si); i++) p[i] = 0;
    for (p = (BYTE *)&pi, i = 0; i < sizeof(pi); i++) p[i] = 0;
    si.cb = sizeof(si);

    if (!CreateProcessW(appPath, cmdLine, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return (DWORD)-1;

    if (wait) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

/* Run ExCompatCfg <args...> and wait (config operations are quick). argN may be
   NULL to omit. Returns ExCompatCfg's exit code. */
static DWORD RunCfg(const WCHAR *verb, const WCHAR *arg1, const char *arg2)
{
    WCHAR tool[EXG_PATH_CAPACITY], cmd[EXG_PATH_CAPACITY + 600];
    ULONG pos = 0;
    ExgFindTool(ExgToolConfigure, tool);

    cmd[pos++] = '"'; ExgAppend(cmd, &pos, tool); cmd[pos++] = '"';
    cmd[pos++] = ' '; ExgAppend(cmd, &pos, verb);
    if (arg1) { cmd[pos++] = ' '; cmd[pos++] = '"'; ExgAppend(cmd, &pos, arg1); cmd[pos++] = '"'; }
    if (arg2) { cmd[pos++] = ' '; ExgAppendAscii(cmd, &pos, arg2); }
    cmd[pos] = 0;
    return RunTool(tool, cmd, TRUE);
}

/*===========================================================================
  Intelligent analysis: what the chosen program needs, as text and as the
  Windows to give it.
===========================================================================*/

/*
 * Friendly Windows name for a subsystem (OS) version major.minor -- the
 * oldest Windows the program's header says it runs on. Windows product names
 * are the same in every language, so the names need no translation; a version
 * no Windows carried is shown as plain "Windows" (its number follows).
 */
static const char *WindowsNameFor(unsigned major, unsigned minor)
{
    if (major == 3 && minor == 10) return "Windows NT 3.1";
    if (major == 3 && minor == 50) return "Windows NT 3.5";
    if (major == 3 && minor == 51) return "Windows NT 3.51";
    if (major == 4 && minor == 0)  return "Windows NT 4.0 / Windows 95";
    if (major == 4 && minor == 10) return "Windows 98";
    if (major == 4 && minor == 90) return "Windows Me";
    if (major == 5 && minor == 0)  return "Windows 2000";
    if (major == 5 && minor == 1)  return "Windows XP";
    if (major == 5 && minor == 2)  return "Windows XP x64 / Server 2003";
    if (major == 6 && minor == 0)  return "Windows Vista";
    if (major == 6 && minor == 1)  return "Windows 7";
    if (major == 6 && minor == 2)  return "Windows 8";
    if (major == 6 && minor == 3)  return "Windows 8.1";
    if (major == 10 && minor == 0) return "Windows 10 / 11";
    return "Windows";
}

/* The first entry of the list of Windows versions, "the Windows it needs": it
   stands for no preset, but for ExSpoof's own choice. What that is as far as the
   program's file says it, is kept here -- a remembered program needs a version
   that is written down. */
#define AUTOMATIC_CHOICE   EX_VER_PRESET_COUNT
static int g_neededPreset = EX_VER_PRESET_DEFAULT;

/* A package runs in Windows Installer's program, not in one of its own that
   could be remembered -- and its product keeps the Windows it was installed
   for by itself. So it is always "running it now". */
static void OfferRemembering(HWND dlg, BOOL offer)
{
    EnableWindow(GetDlgItem(dlg, IDC_RAD_SAVE), offer);
    if (!offer) CheckRadioButton(dlg, IDC_RAD_RUN, IDC_RAD_SAVE, IDC_RAD_RUN);
}

/*
 * Say what a program or package needs, and choose "the Windows it needs":
 * `major`.`minor` is the Windows it was made for -- `library` and `function`
 * say so when its own header does not --, `presetIndex` what will be presented
 * to it, or -1 when it takes the Windows that runs.
 */
static void ShowNeeds(HWND dlg, unsigned major, unsigned minor, const char *library, const char *function,
                      int presetIndex)
{
    WCHAR message[600 + 2 * EXS_NAME_CAPACITY];
    ULONG position = 0;

    /* Neutral first line: the Windows name it was built for, the numeric version,
       and the function that needs it. Windows product names are the same in every
       locale, so this line needs no translation. */
    ExgAppendAscii(message, &position, WindowsNameFor(major, minor));
    ExgAppendAscii(message, &position, " (");
    ExgAppendNumber(message, &position, major); message[position++] = '.';
    ExgAppendNumber(message, &position, minor);
    ExgAppendAscii(message, &position, ")");
    if (library[0] != 0) {
        ExgAppendAscii(message, &position, "  -  ");
        ExgAppendAscii(message, &position, library);
        if (function[0] != 0) {
            ExgAppendAscii(message, &position, ": ");
            ExgAppendAscii(message, &position, function);
        }
    }
    ExgAppendAscii(message, &position, "\r\n");

    g_neededPreset = presetIndex >= 0 ? presetIndex : EX_VER_PRESET_DEFAULT;
    SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_SETCURSEL, 0, 0);
    if (presetIndex >= 0) {
        /* The localized verdict ends with "...pretend to be ", then the
           preset's (brand) name, which is the same in every language. */
        CheckDlgButton(dlg, IDC_CHK_RELAX, BST_CHECKED);
        ExgAppend(message, &position, ExLangGet(EX_STR_GUI_A_NEEDS_SPOOF));
        ExgAppendAscii(message, &position, kExVerPresets[presetIndex].displayName);
        message[position++] = '.'; message[position] = 0;
    } else {
        CheckDlgButton(dlg, IDC_CHK_RELAX, BST_UNCHECKED);
        ExgAppend(message, &position, ExLangGet(EX_STR_GUI_A_NATIVE));
    }
    SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, message);
}

/* The same for a package, by its launch conditions. */
static void RefreshPackageAnalysis(HWND dlg, const WCHAR *path)
{
    int presetIndex = EX_VER_PRESET_DEFAULT;

    switch (ExsAnalyzePackage(path, EX_VER_PRESET_DEFAULT, &presetIndex)) {
    case ExsPackageUnreadable:
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_UNREADABLE));
        break;
    case ExsPackageForOtherProcessor:
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_NOT_X86));
        break;
    case ExsPackageTakesWindows2000:
        ShowNeeds(dlg, 5, 0, "", "", -1);
        break;
    case ExsPackageAsksForNewer:
        ShowNeeds(dlg, kExVerPresets[presetIndex].major, kExVerPresets[presetIndex].minor, "", "", presetIndex);
        break;
    }
}

/* The program that was looked at last. What the user has chosen for it since
   then is not changed again until there is another one in the path box. */
static WCHAR g_analyzedPath[600];
static BOOL  g_isAnalyzed;

/*
 * Run the analysis for the program that is in the path box, unless it has been
 * run for it, and update the recommendation text + pre-select the matching
 * preset/options.
 *
 * Windows Installer dispatches window messages while it reads a package. So
 * this must not run inside another message -- a click on "Go" that takes the
 * focus from the path box would be lost: leaving the box posts WM_ANALYZE_PATH.
 */
static void RefreshAnalysis(HWND dlg)
{
    static EXS_PROGRAM_NEEDS needs;
    WCHAR path[600];
    ULONG i;

    GetDlgItemTextW(dlg, IDC_EDIT_PATH, path, 600);
    for (i = 0; path[i] != 0 && path[i] == g_analyzedPath[i]; i++) { }
    if (g_isAnalyzed && path[i] == g_analyzedPath[i]) return;
    for (i = 0; path[i] != 0; i++) g_analyzedPath[i] = path[i];
    g_analyzedPath[i] = 0;
    g_isAnalyzed = TRUE;

    OfferRemembering(dlg, !ExsPathIsPackage(path));
    if (path[0] == 0) {
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_ANALYZE_PROMPT));
        return;
    }
    if (ExsPathIsPackage(path)) {
        RefreshPackageAnalysis(dlg, path);
        return;
    }

    ExsAnalyzeProgram(path, &needs);
    switch (needs.Kind) {
    case ExsProgramUnreadable:
    case ExsProgramForDos:
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_UNREADABLE));
        break;
    case ExsProgramForOtherProcessor:
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_NOT_X86));
        break;
    case ExsProgramForWindows:
        /* Windows 2000 is 5.0; a program that wants a newer one needs a spoof. */
        ShowNeeds(dlg, needs.Major, needs.Minor, needs.Library, needs.Function,
                  needs.Major * 100 + needs.Minor > 500 ? ExVerRecommendIndex(needs.Major, needs.Minor) : -1);
        break;
    }
}

/*===========================================================================
  The "Remembered programs" list + resident state, read straight from the
  registry for display (writes still go through ExCompatCfg).
===========================================================================*/
static const WCHAR kAppCompatKey[] =
    { 'S','O','F','T','W','A','R','E','\\','E','x','W','r','a','p','p','e','r','\\','A','p','p','C','o','m','p','a','t', 0 };
static const WCHAR kWindowsKey[] =
    { 'S','O','F','T','W','A','R','E','\\','M','i','c','r','o','s','o','f','t','\\','W','i','n','d','o','w','s',' ',
      'N','T','\\','C','u','r','r','e','n','t','V','e','r','s','i','o','n','\\','W','i','n','d','o','w','s', 0 };
static const WCHAR kAppInitValue[] = { 'A','p','p','I','n','i','t','_','D','L','L','s', 0 };
static const WCHAR kResidentDll[]  = { 'e','x','c','o','m','p','a','t','.','d','l','l', 0 };

/* Case-insensitive search for "excompat.dll" within the AppInit_DLLs list. */
static BOOL AppInitHasResident(const WCHAR *list)
{
    ULONG i = 0, m = 0;
    for (;;) {
        WCHAR c = list[i];
        WCHAR lc = (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c;
        if (c == ' ' || c == ',' || c == '\t' || c == 0) {
            if (m == ExgLength(kResidentDll)) return TRUE;           /* full token matched */
            m = 0;
            if (c == 0) return FALSE;
        } else {
            if (m != (ULONG)-1 && m < ExgLength(kResidentDll) && lc == kResidentDll[m]) m++;
            else m = (ULONG)-1;                                 /* token diverged */
        }
        i++;
    }
}

/* TRUE when the resident is registered in AppInit_DLLs. */
static BOOL ResidentEnabled(void)
{
    HKEY  key;
    WCHAR cur[1024];
    DWORD type = 0, cb = sizeof(cur);
    BOOL  enabled = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWindowsKey, 0, KEY_READ, &key) == 0) {
        if (RegQueryValueExW(key, kAppInitValue, NULL, &type, (BYTE *)cur, &cb) == 0 && type == REG_SZ) {
            cur[(cb / sizeof(WCHAR)) < 1024 ? (cb / sizeof(WCHAR)) : 1023] = 0;
            enabled = AppInitHasResident(cur);
        }
        RegCloseKey(key);
    }
    return enabled;
}

/* Reload the resident label/checkbox and the list of saved applications. */
static void RefreshState(HWND dlg)
{
    HKEY  key;
    DWORD index = 0;
    BOOL  enabled = ResidentEnabled();

    SetDlgItemTextW(dlg, IDC_TXT_RESIDENT,
        ExLangGet(enabled ? EX_STR_GUI_RESIDENT_ON : EX_STR_GUI_RESIDENT_OFF));
    CheckDlgButton(dlg, IDC_CHK_ENABLE, enabled ? BST_CHECKED : BST_UNCHECKED);

    SendDlgItemMessageW(dlg, IDC_LIST_SAVED, LB_RESETCONTENT, 0, 0);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kAppCompatKey, 0, KEY_READ, &key) != 0) {
        SendDlgItemMessageW(dlg, IDC_LIST_SAVED, LB_ADDSTRING, 0, (LPARAM)ExLangGet(EX_STR_GUI_SAVED_EMPTY));
        return;
    }
    for (;;) {
        WCHAR name[260], data[64], line[360];
        DWORD cchName = 260, type = 0, cbData = sizeof(data);
        ULONG pos = 0;
        LONG  rc = RegEnumValueW(key, index, name, &cchName, NULL, &type, (BYTE *)data, &cbData);
        if (rc != 0) break;
        data[(cbData / sizeof(WCHAR)) < 64 ? (cbData / sizeof(WCHAR)) : 63] = 0;
        ExgAppend(line, &pos, name);
        line[pos++] = '\t';                                     /* tab-aligned column */
        ExgAppend(line, &pos, data);
        SendDlgItemMessageW(dlg, IDC_LIST_SAVED, LB_ADDSTRING, 0, (LPARAM)line);
        index++;
    }
    if (index == 0)
        SendDlgItemMessageW(dlg, IDC_LIST_SAVED, LB_ADDSTRING, 0, (LPARAM)ExLangGet(EX_STR_GUI_SAVED_EMPTY));
    RegCloseKey(key);
}

/*===========================================================================
  Read the current dialog choices.
===========================================================================*/
/* The Windows that is chosen: a preset, or AUTOMATIC_CHOICE. */
static int CurrentPresetIndex(HWND dlg)
{
    LRESULT sel = SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_GETCURSEL, 0, 0);
    if (sel < 0 || sel > EX_VER_PRESET_COUNT) return AUTOMATIC_CHOICE;
    return (int)SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_GETITEMDATA, (WPARAM)sel, 0);
}

/*===========================================================================
  Actions behind the "Go" button.
===========================================================================*/

/* The program's command line: its path in quotation marks, then whatever the
   user typed as arguments, verbatim -- a program that needs options (Office
   setup wanting "/config D:\OCONFIG.XML", say) receives them unchanged. */
static void TargetCommandLine(HWND dlg, const WCHAR *path, WCHAR target[1300])
{
    WCHAR args[600];
    ULONG pos = 0;

    target[pos++] = '"'; ExgAppend(target, &pos, path); target[pos++] = '"';
    GetDlgItemTextW(dlg, IDC_EDIT_ARGS, args, 600);
    if (args[0] != 0) {
        target[pos++] = ' ';
        ExgAppend(target, &pos, args);
    }
    target[pos] = 0;
}

/* "The Windows it needs": a second ExSpoofGui does that, without a window, so
   that this one can be closed while the program runs. */
static void ActionRunAsNewer(HWND dlg, const WCHAR *target)
{
    WCHAR self[EXG_PATH_CAPACITY], cmd[EXG_PATH_CAPACITY + 1400];
    ULONG pos = 0;

    self[GetModuleFileNameW(NULL, self, EXG_PATH_CAPACITY - 1)] = 0;
    cmd[pos++] = '"'; ExgAppend(cmd, &pos, self); cmd[pos++] = '"';
    ExgAppendAscii(cmd, &pos, " /newer ");
    ExgAppend(cmd, &pos, target);
    if (RunTool(self, cmd, FALSE) == (DWORD)-1)
        ShowBox(dlg, ExLangGet(EX_STR_GUI_MSG_NOSPOOF), MB_OK | MB_ICONERROR);
}

/* Run the program once, spoofed, via ExSpoof /osver: /sp:. */
static void ActionRunNow(HWND dlg, const WCHAR *path, int presetIdx)
{
    static const char *const kParts[] = { "/osver:", ".", ".", " /sp:" };
    const EX_VER_PRESET *p = &kExVerPresets[presetIdx];
    EXG_LAUNCHER launcher;
    EXS_REPORT   report;
    WCHAR    target[1300];
    char     options[64];
    unsigned numbers[4];
    ULONG    length = 0, part, i;

    TargetCommandLine(dlg, path, target);
    if (presetIdx == AUTOMATIC_CHOICE) {
        ActionRunAsNewer(dlg, target);
        return;
    }
    numbers[0] = p->major; numbers[1] = p->minor; numbers[2] = p->build; numbers[3] = p->servicePack;
    for (part = 0; part < 4; part++) {
        char  digits[10];
        ULONG count = 0;
        for (i = 0; kParts[part][i] != 0; i++) options[length++] = kParts[part][i];
        do { digits[count++] = (char)('0' + numbers[part] % 10); numbers[part] /= 10; } while (numbers[part] != 0);
        while (count != 0) options[length++] = digits[--count];
    }
    options[length] = 0;

    if (!ExgStartTarget(options, target, &report, &launcher)) {
        ShowBox(dlg, ExLangGet(EX_STR_GUI_MSG_NOSPOOF), MB_OK | MB_ICONERROR);
        return;
    }
    CloseHandle(launcher.Process);
    if (report.State == ExsReportFailed)
        ExgShowStartError(dlg, path, report.Error, ReadingOrder());
    else
        ShowBox(dlg, ExLangGet(EX_STR_GUI_MSG_LAUNCHED), MB_OK | MB_ICONINFORMATION);
}

/* Remember the program's compatibility via ExCompatCfg (set + optional relax),
   then apply the resident-enable choice. */
static void ActionRemember(HWND dlg, const WCHAR *path, int presetIdx)
{
    const WCHAR *image = ExgBaseName(path);
    static const WCHAR kSet[]     = { '/','s','e','t', 0 };
    static const WCHAR kRelax[]   = { '/','r','e','l','a','x', 0 };
    static const WCHAR kEnable[]  = { '/','e','n','a','b','l','e', 0 };
    static const WCHAR kDisable[] = { '/','d','i','s','a','b','l','e', 0 };

    /* (What is remembered is a version: of "the Windows it needs", the one its
       file asks for.) */
    if (RunCfg(kSet, image, kExVerPresets[presetIdx == AUTOMATIC_CHOICE ? g_neededPreset : presetIdx].token) ==
        (DWORD)-1) {
        ShowBox(dlg, ExLangGet(EX_STR_GUI_MSG_NOCFG), MB_OK | MB_ICONERROR);
        return;
    }
    if (IsDlgButtonChecked(dlg, IDC_CHK_RELAX) == BST_CHECKED)
        RunCfg(kRelax, image, NULL);

    /* Apply the resident-enable choice so remembered entries actually take hold. */
    RunCfg(IsDlgButtonChecked(dlg, IDC_CHK_ENABLE) == BST_CHECKED ? kEnable : kDisable, NULL, NULL);

    RefreshState(dlg);

    /* Who remembers a program mostly wants to use it: offer to start it. */
    {
        WCHAR question[600];
        ULONG pos = 0;
        ExgAppend(question, &pos, ExLangGet(EX_STR_GUI_MSG_REMEMBERED));
        ExgAppendAscii(question, &pos, "\r\n\r\n");
        ExgAppend(question, &pos, ExLangGet(EX_STR_GUI_MSG_START_NOW));
        if (ShowBox(dlg, question, MB_YESNO | MB_ICONQUESTION) == IDYES)
            ActionRunNow(dlg, path, presetIdx);
    }
}

/* "Go": dispatch to run-now or remember based on the selected radio. */
static void ActionGo(HWND dlg)
{
    WCHAR path[600];
    int   presetIdx;
    RefreshAnalysis(dlg);                  /* of a path that was typed just now */
    presetIdx = CurrentPresetIndex(dlg);
    GetDlgItemTextW(dlg, IDC_EDIT_PATH, path, 600);
    if (path[0] == 0) {
        ShowBox(dlg, ExLangGet(EX_STR_GUI_MSG_PICKFIRST), MB_OK | MB_ICONWARNING);
        SetFocus(GetDlgItem(dlg, IDC_EDIT_PATH));
        return;
    }
    if (IsDlgButtonChecked(dlg, IDC_RAD_SAVE) == BST_CHECKED)
        ActionRemember(dlg, path, presetIdx);
    else
        ActionRunNow(dlg, path, presetIdx);
}

/* Remove the selected remembered program (ExCompatCfg /del + /unrelax). */
static void ActionRemove(HWND dlg)
{
    WCHAR   line[360], image[260];
    LRESULT sel = SendDlgItemMessageW(dlg, IDC_LIST_SAVED, LB_GETCURSEL, 0, 0);
    ULONG   i;
    static const WCHAR kDel[]     = { '/','d','e','l', 0 };
    static const WCHAR kUnrelax[] = { '/','u','n','r','e','l','a','x', 0 };

    if (sel < 0) { ShowBox(dlg, ExLangGet(EX_STR_GUI_MSG_PICKREMOVE), MB_OK | MB_ICONWARNING); return; }
    SendDlgItemMessageW(dlg, IDC_LIST_SAVED, LB_GETTEXT, (WPARAM)sel, (LPARAM)line);

    /* The image name is the text up to the tab separator. A real entry always
       has a tab ("IMAGE.EXE\tversion"); the "(nothing remembered yet)" row has
       none, so the absence of a tab identifies the placeholder in any language. */
    for (i = 0; line[i] && line[i] != '\t'; i++) image[i] = line[i];
    image[i] = 0;
    if (image[0] == 0 || line[i] != '\t') return;              /* the placeholder row */

    RunCfg(kDel, image, NULL);
    RunCfg(kUnrelax, image, NULL);
    RefreshState(dlg);
}

/* Browse for a program and analyze it. */
static void ActionBrowse(HWND dlg)
{
    /* The common-dialog filter is a packed, double-NUL-terminated list of
       (label, pattern) pairs. Build it at run time from the localized labels so
       the picker is in the running Windows' language; the patterns stay literal. */
    static const WCHAR kPatExe[] = { '*','.','e','x','e',';','*','.','m','s','i', 0 };
    static const WCHAR kPatAll[] = { '*','.','*', 0 };
    WCHAR          filter[256];
    WCHAR          file[600];
    OPENFILENAMEW  ofn;
    ULONG          i, fp = 0;
    BYTE          *p;

    ExgAppend(filter, &fp, ExLangGet(EX_STR_GUI_FILTER_PROGRAMS)); fp++;  /* label + NUL */
    ExgAppend(filter, &fp, kPatExe);                               fp++;  /* pattern + NUL */
    ExgAppend(filter, &fp, ExLangGet(EX_STR_GUI_FILTER_ALL));      fp++;
    ExgAppend(filter, &fp, kPatAll);                               fp++;
    filter[fp] = 0;                                                    /* final terminator */

    file[0] = 0;
    for (p = (BYTE *)&ofn, i = 0; i < sizeof(ofn); i++) p[i] = 0;
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = dlg;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile   = file;
    ofn.nMaxFile    = 600;
    ofn.lpstrTitle  = ExLangGet(EX_STR_GUI_BROWSE_TITLE);
    ofn.Flags       = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;

    if (GetOpenFileNameW(&ofn)) {
        SetDlgItemTextW(dlg, IDC_EDIT_PATH, file);
        g_isAnalyzed = FALSE;              /* picked again: perhaps another disc */
        RefreshAnalysis(dlg);
    }
}

/*===========================================================================
  Localization: put every static caption, group box and button into the running
  Windows' UI language. The dynamic texts (analysis, resident state, saved list)
  are localized where they are produced (RefreshAnalysis / RefreshState).
===========================================================================*/
static void LocalizeDialog(HWND dlg)
{
    /* What stays as it is in every language: paths, options, names of files. */
    static const int leftToRight[] = { IDC_EDIT_PATH, IDC_EDIT_ARGS };
    int i;

    for (i = 0; IsRightToLeft() && i < (int)(sizeof(leftToRight) / sizeof(leftToRight[0])); i++) {
        HWND control = GetDlgItem(dlg, leftToRight[i]);
        SetWindowLongW(control, GWL_EXSTYLE, GetWindowLongW(control, GWL_EXSTYLE) & ~(LONG)(WS_EX_RIGHT | WS_EX_RTLREADING));
    }
    SetWindowTextW(dlg,                    ExLangGet(EX_STR_GUI_TITLE));
    SetDlgItemTextW(dlg, IDC_GRP_APP,      ExLangGet(EX_STR_GUI_GRP_APP));
    SetDlgItemTextW(dlg, IDC_LBL_PROGRAM,  ExLangGet(EX_STR_GUI_PROGRAM));
    SetDlgItemTextW(dlg, IDC_BTN_BROWSE,   ExLangGet(EX_STR_GUI_BROWSE));
    SetDlgItemTextW(dlg, IDC_LBL_ARGS,     ExLangGet(EX_STR_GUI_ARGS));
    SetDlgItemTextW(dlg, IDC_GRP_ANALYSIS, ExLangGet(EX_STR_GUI_GRP_ANALYSIS));
    SetDlgItemTextW(dlg, IDC_GRP_COMPAT,   ExLangGet(EX_STR_GUI_GRP_COMPAT));
    SetDlgItemTextW(dlg, IDC_LBL_PRETEND,  ExLangGet(EX_STR_GUI_PRETEND));
    SetDlgItemTextW(dlg, IDC_CHK_RELAX,    ExLangGet(EX_STR_GUI_RELAX));
    SetDlgItemTextW(dlg, IDC_LBL_APPLYBY,  ExLangGet(EX_STR_GUI_APPLYBY));
    SetDlgItemTextW(dlg, IDC_RAD_RUN,      ExLangGet(EX_STR_GUI_RUNNOW));
    SetDlgItemTextW(dlg, IDC_RAD_SAVE,     ExLangGet(EX_STR_GUI_REMEMBER));
    SetDlgItemTextW(dlg, IDC_CHK_ENABLE,   ExLangGet(EX_STR_GUI_ENABLE));
    SetDlgItemTextW(dlg, IDOK,             ExLangGet(EX_STR_GUI_GO));
    SetDlgItemTextW(dlg, IDCANCEL,         ExLangGet(EX_STR_GUI_EXIT));
    SetDlgItemTextW(dlg, IDC_GRP_SAVED,    ExLangGet(EX_STR_GUI_GRP_SAVED));
    SetDlgItemTextW(dlg, IDC_LBL_RESIDENT, ExLangGet(EX_STR_GUI_RESIDENT));
    SetDlgItemTextW(dlg, IDC_BTN_REMOVE,   ExLangGet(EX_STR_GUI_REMOVE));
    SetDlgItemTextW(dlg, IDC_BTN_REFRESH,  ExLangGet(EX_STR_GUI_REFRESH));
}

/*===========================================================================
  Dialog procedure.
===========================================================================*/
static INT_PTR CALLBACK DlgProc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_INITDIALOG: {
        int i;
        /* Put every caption into the running Windows' language first. */
        LocalizeDialog(dlg);
        /* Fill the version combo: "the Windows it needs" first, then the shared
           preset table. Each item's preset index is in its item-data, so the
           selection maps back exactly. */
        for (i = -1; i < EX_VER_PRESET_COUNT; i++) {
            WCHAR label[160];
            ULONG pos = 0;
            LRESULT at;
            if (i < 0) {
                ExgAppend(label, &pos, ExLangGet(EX_STR_GUI_AUTOMATIC));
                ExgAppend(label, &pos, ExLangGet(EX_STR_GUI_RECOMMENDED));
            } else {
                ExgAppendAscii(label, &pos, kExVerPresets[i].displayName);
            }
            at = SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_ADDSTRING, 0, (LPARAM)label);
            SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_SETITEMDATA, (WPARAM)at,
                                (LPARAM)(i < 0 ? AUTOMATIC_CHOICE : i));
        }
        SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_SETCURSEL, 0, 0);
        CheckDlgButton(dlg, IDC_CHK_RELAX, BST_CHECKED);
        CheckRadioButton(dlg, IDC_RAD_RUN, IDC_RAD_SAVE, IDC_RAD_RUN);
        RefreshState(dlg);                 /* resident state + saved list        */
        /* A program path may be passed on the command line ("Open with", a
           dropped file, or our own test harness): pre-fill and analyze it. */
        if (lp != 0) SetDlgItemTextW(dlg, IDC_EDIT_PATH, (LPCWSTR)lp);
        RefreshAnalysis(dlg);              /* without one: what to do first      */
        return TRUE;                       /* let the dialog set the focus       */
    }

    case WM_COMMAND: {
        int  id   = (int)(wp & 0xFFFF);
        int  code = (int)((wp >> 16) & 0xFFFF);
        switch (id) {
        case IDC_BTN_BROWSE:  if (code == BN_CLICKED) ActionBrowse(dlg);  return TRUE;
        case IDC_EDIT_PATH:   if (code == EN_KILLFOCUS) PostMessageW(dlg, WM_ANALYZE_PATH, 0, 0); return TRUE;
        case IDC_CHK_ENABLE:
            if (code == BN_CLICKED) {
                static const WCHAR kEnable[]  = { '/','e','n','a','b','l','e', 0 };
                static const WCHAR kDisable[] = { '/','d','i','s','a','b','l','e', 0 };
                RunCfg(IsDlgButtonChecked(dlg, IDC_CHK_ENABLE) == BST_CHECKED ? kEnable : kDisable, NULL, NULL);
                RefreshState(dlg);
            }
            return TRUE;
        case IDC_BTN_REMOVE:  if (code == BN_CLICKED) ActionRemove(dlg);  return TRUE;
        case IDC_BTN_REFRESH: if (code == BN_CLICKED) RefreshState(dlg);  return TRUE;
        case IDOK:            ActionGo(dlg);     return TRUE;
        case IDCANCEL:        EndDialog(dlg, 0); return TRUE;
        }
        return FALSE;
    }

    case WM_ANALYZE_PATH:
        RefreshAnalysis(dlg);
        return TRUE;

    case WM_CLOSE:
        EndDialog(dlg, 0);
        return TRUE;
    }
    return FALSE;
}

/*===========================================================================
  Entry point. The dialog is the whole application: DialogBoxIndirectParamW runs its own
  modal message loop and returns when the user closes it.
===========================================================================*/
/* What follows the program's name on the command line. */
static const WCHAR *Arguments(void)
{
    const WCHAR *text = GetCommandLineW();
    BOOL inQuote = FALSE;

    while (*text == ' ' || *text == '\t') text++;
    for (; *text != 0 && (inQuote || (*text != ' ' && *text != '\t')); text++)
        if (*text == '"') inQuote = !inQuote;
    while (*text == ' ' || *text == '\t') text++;
    return text;
}

/* If a command line begins with the option /newer: the program (or package) and
   its arguments that follow it. NULL: another option, or nothing follows. */
static const WCHAR *AfterNewerOption(const WCHAR *text)
{
    static const char kOption[] = "/newer";
    ULONG i;
    for (i = 0; kOption[i] != 0; i++) {
        WCHAR c = text[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c - 'A' + 'a');
        if (c != (WCHAR)kOption[i]) return NULL;
    }
    if (text[i] != ' ' && text[i] != '\t') return NULL;
    while (text[i] == ' ' || text[i] == '\t') i++;
    return text[i] != 0 ? &text[i] : NULL;
}

/*
 * Copy the first argument into out, without the double-quotes around it. This
 * lets the GUI be launched with a program to analyze already selected (e.g. from
 * "Open with", a dropped file, or a test harness).
 */
static BOOL FirstArgument(const WCHAR *s, WCHAR *out, int outCch)
{
    int i = 0;
    if (*s == '"') {
        s++;
        while (*s && *s != '"' && i < outCch - 1) out[i++] = *s++;
    } else {
        while (*s && *s != ' ' && *s != '\t' && i < outCch - 1) out[i++] = *s++;
    }
    out[i] = 0;
    return i > 0;
}

/* The window, until the user closes it. That it is laid out from right to left
   says a flag of its template -- of a copy: a program's resources cannot be
   written to. */
static void ShowDialog(LPARAM programPath)
{
    HANDLE module = GetModuleHandleW(NULL);
    HANDLE resource = FindResourceW(module, (LPCWSTR)(ULONG_PTR)IDD_MAIN, (LPCWSTR)(ULONG_PTR)RT_DIALOG);
    const DWORD *original = (const DWORD *)LockResource(LoadResource(module, resource));
    DWORD bytes = SizeofResource(module, resource), i;
    DWORD *copy;

    if (original == NULL) return;                          /* (it is linked into this very file) */
    copy = (DWORD *)HeapAlloc(GetProcessHeap(), 0, bytes + sizeof(DWORD));
    if (copy == NULL) return;
    for (i = 0; i < (bytes + sizeof(DWORD) - 1) / sizeof(DWORD); i++) copy[i] = original[i];
    if (IsRightToLeft()) copy[2] |= WS_EX_LAYOUTRTL;       /* DLGTEMPLATEEX.exStyle */
    DialogBoxIndirectParamW(module, copy, NULL, DlgProc, programPath);
    HeapFree(GetProcessHeap(), 0, copy);
}

void start(void)
{
    static WCHAR arg[600];
    const WCHAR *arguments = Arguments(), *target = AfterNewerOption(arguments);
    LPARAM init;

    ExLangInit();                      /* pick the running Windows' UI language  */
    if (target != NULL) {
        EXG_NEWER_TEXTS texts;
        texts.Refused    = ExLangGet(EX_STR_GUI_REFUSED);
        texts.NoLauncher = ExLangGet(EX_STR_GUI_MSG_NOSPOOF);
        texts.ReadingOrder = ReadingOrder();
        ExgRunAsNewer(target, &texts);
        ExitProcess(0);
    }
    /* (An option without a program: the window, empty.) */
    init = arguments[0] != '/' && FirstArgument(arguments, arg, 600) ? (LPARAM)(ULONG_PTR)arg : 0;
    ShowDialog(init);
    ExitProcess(0);
}
