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
  tool. Its own, added value is the *intelligence* -- it reads the program the
  user picked, works out which Windows it was built for, and pre-selects the
  right spoof so that, for a typical XP-era program, the user only has to press
  "Go". A Windows Installer package can be picked, too: it is asked for its
  launch conditions (exspoofgui_package.c). The friendly-name <-> version-number table lives in the shared header
  exverpresets.h, so the GUI and ExCompatCfg can never disagree.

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
#include "exspoofgui_package.h" /* which Windows a package asks for            */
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
#define IDYES                6

#define GENERIC_READ         0x80000000u
#define FILE_SHARE_READ      0x00000001u
#define OPEN_EXISTING        3u
#define CREATE_NO_WINDOW     0x08000000u
#define INFINITE             0xFFFFFFFFu
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu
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
__declspec(dllimport) INT_PTR WINAPI DialogBoxParamW(HANDLE hInst, LPCWSTR templ, HWND parent, DLGPROC proc, LPARAM init);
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
__declspec(dllimport) int     WINAPI MessageBoxW(HWND parent, LPCWSTR text, LPCWSTR caption, UINT type);

__declspec(dllimport) BOOL    WINAPI GetOpenFileNameW(OPENFILENAMEW *ofn);

__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HANDLE mod, LPWSTR buf, DWORD cch);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, void *sa, DWORD disp, DWORD flags, HANDLE templ);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE h, void *buf, DWORD n, DWORD *read, void *ov);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR name);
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

/*===========================================================================
  Small wide-string helpers (no CRT).
===========================================================================*/
static ULONG WLen(const WCHAR *s) { ULONG n = 0; while (s[n]) n++; return n; }

/* Append src to dst at *pos (advancing *pos); dst must have room. */
static void WAppend(WCHAR *dst, ULONG *pos, const WCHAR *src)
{
    ULONG i = 0;
    while (src[i]) dst[(*pos)++] = src[i++];
    dst[*pos] = 0;
}

/* Append an ASCII literal to a wide buffer at *pos. */
static void WAppendAscii(WCHAR *dst, ULONG *pos, const char *src)
{
    ULONG i = 0;
    while (src[i]) dst[(*pos)++] = (WCHAR)(unsigned char)src[i++];
    dst[*pos] = 0;
}

/* Append the decimal form of v to a wide buffer at *pos. */
static void WAppendUInt(WCHAR *dst, ULONG *pos, unsigned v)
{
    char tmp[12];
    int  n = 0;
    do { tmp[n++] = (char)('0' + (v % 10)); v /= 10; } while (v != 0);
    while (n > 0) dst[(*pos)++] = (WCHAR)tmp[--n];
    dst[*pos] = 0;
}

/* Widen a NUL-terminated ASCII string into dst. */
static void Widen(WCHAR *dst, const char *src)
{
    ULONG i = 0;
    while (src[i]) { dst[i] = (WCHAR)(unsigned char)src[i]; i++; }
    dst[i] = 0;
}

/* Return a pointer to the file name within a full path (after the last \ or /). */
static const WCHAR *BaseName(const WCHAR *path)
{
    const WCHAR *base = path;
    ULONG i;
    for (i = 0; path[i]; i++)
        if (path[i] == '\\' || path[i] == '/') base = &path[i + 1];
    return base;
}

/*===========================================================================
  Locate a helper tool (ExSpoof / ExCompatCfg) next to this executable.

  The GUI ships alongside the tools, so we take this module's own directory and
  try each candidate file name there. We never hardcode a drive or folder. If
  none is found next to us, we fall back to the first candidate name alone and
  let CreateProcessW's own search (application directory, PATH) find it.
===========================================================================*/
static void FindTool(const WCHAR *const *candidates, int count, WCHAR *out, int outCch)
{
    WCHAR self[600];
    DWORD selfLen = GetModuleFileNameW(NULL, self, 600);
    ULONG dirLen = 0, i;
    int   c;

    (void)outCch;
    /* Directory of this executable, including the trailing backslash. */
    for (i = 0; i < selfLen; i++)
        if (self[i] == '\\' || self[i] == '/') dirLen = i + 1;

    for (c = 0; c < count; c++) {
        ULONG pos = 0;
        for (i = 0; i < dirLen; i++) out[pos++] = self[i];
        WAppend(out, &pos, candidates[c]);
        if (GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES)
            return;                                  /* found next to us        */
    }
    /* Fallback: the bare first candidate (CreateProcessW will search for it). */
    { ULONG pos = 0; WAppend(out, &pos, candidates[0]); }
}

/* Candidate names: build-time name first, short on-image (8.3) name second. */
static const WCHAR kExSpoofBuild[]  = { 'E','x','S','p','o','o','f','.','e','x','e', 0 };
static const WCHAR kExSpoofImage[]  = { 'E','X','S','P','O','O','F','.','E','X','E', 0 };
static const WCHAR kExCfgBuild[]    = { 'E','x','C','o','m','p','a','t','C','f','g','.','e','x','e', 0 };
static const WCHAR kExCfgImage[]    = { 'E','X','C','C','F','G','.','E','X','E', 0 };

static const WCHAR *const kExSpoofNames[] = { kExSpoofBuild, kExSpoofImage };
static const WCHAR *const kExCfgNames[]   = { kExCfgBuild,   kExCfgImage   };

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
static DWORD RunCfg(const WCHAR *verb, const WCHAR *arg1, const WCHAR *arg2)
{
    WCHAR tool[600], cmd[800];
    ULONG pos = 0;
    FindTool(kExCfgNames, 2, tool, 600);

    cmd[pos++] = '"'; WAppend(cmd, &pos, tool); cmd[pos++] = '"';
    cmd[pos++] = ' '; WAppend(cmd, &pos, verb);
    if (arg1) { cmd[pos++] = ' '; cmd[pos++] = '"'; WAppend(cmd, &pos, arg1); cmd[pos++] = '"'; }
    if (arg2) { cmd[pos++] = ' '; WAppend(cmd, &pos, arg2); }
    cmd[pos] = 0;
    return RunTool(tool, cmd, TRUE);
}

/*===========================================================================
  Intelligent analysis: read the chosen program's PE headers and report what it
  needs. Fills the recommendation into the dialog controls.
===========================================================================*/
typedef struct {
    BOOL     readable;    /* the file opened and parsed as a PE                */
    BOOL     isI386;      /* a 32-bit x86 image Windows 2000 could run         */
    BOOL     isGui;       /* IMAGE_SUBSYSTEM_WINDOWS_GUI                       */
    BOOL     isConsole;   /* IMAGE_SUBSYSTEM_WINDOWS_CUI                       */
    unsigned subMajor;    /* required subsystem (OS) major version             */
    unsigned subMinor;    /* required subsystem (OS) minor version             */
} PROGRAM_INFO;

static unsigned ReadU16(const BYTE *p) { return (unsigned)p[0] | ((unsigned)p[1] << 8); }
static DWORD    ReadU32(const BYTE *p) { return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24); }

static void AnalyzeProgram(const WCHAR *path, PROGRAM_INFO *out)
{
    BYTE   buf[1024];
    DWORD  got = 0, e, oh;
    HANDLE h;
    ULONG  i;
    BYTE  *p;

    for (p = (BYTE *)out, i = 0; i < sizeof(*out); i++) p[i] = 0;

    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    ReadFile(h, buf, sizeof(buf), &got, NULL);
    CloseHandle(h);

    if (got < 0x40 || buf[0] != 'M' || buf[1] != 'Z') return;     /* no MZ      */
    e = ReadU32(buf + 0x3C);                                       /* e_lfanew   */
    if (e + 0x50 > got) return;                                   /* header cut */
    if (buf[e] != 'P' || buf[e + 1] != 'E' || buf[e + 2] != 0 || buf[e + 3] != 0) return;

    out->isI386 = (ReadU16(buf + e + 4) == 0x014C);               /* Machine    */
    oh = e + 24;                                                 /* OptionalHeader */
    if (ReadU16(buf + oh) != 0x010B) { out->readable = TRUE; return; } /* not PE32 (e.g. 64-bit) */
    out->subMajor  = ReadU16(buf + oh + 48);                      /* MajorSubsystemVersion */
    out->subMinor  = ReadU16(buf + oh + 50);                      /* MinorSubsystemVersion */
    {
        unsigned subsystem = ReadU16(buf + oh + 68);              /* Subsystem  */
        out->isGui     = (subsystem == 2);
        out->isConsole = (subsystem == 3);
    }
    out->readable = TRUE;
}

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

/* Set the combo's current selection to the preset at index 'idx'. */
static void SelectPreset(HWND dlg, int idx)
{
    SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_SETCURSEL, (WPARAM)idx, 0);
}

/* The preset index whose token is 'tok' (used to select "2000" = no spoof). */
static int PresetIndexByToken(const char *tok)
{
    int i, j;
    for (i = 0; i < EX_VER_PRESET_COUNT; i++) {
        const char *a = kExVerPresets[i].token, *b = tok;
        for (j = 0; a[j] && a[j] == b[j]; j++) { }
        if (a[j] == b[j]) return i;
    }
    return EX_VER_PRESET_DEFAULT;
}

/* A package runs in Windows Installer's program, not in one of its own that
   could be remembered -- and its product keeps the Windows it was installed
   for by itself. So it is always "running it now". */
static void OfferRemembering(HWND dlg, BOOL offer)
{
    EnableWindow(GetDlgItem(dlg, IDC_RAD_SAVE), offer);
    if (!offer) CheckRadioButton(dlg, IDC_RAD_RUN, IDC_RAD_SAVE, IDC_RAD_RUN);
}

/*
 * Say what a program or package needs, and choose it: `major`.`minor` is the
 * Windows it was made for, `presetIndex` what to present to it, or -1 when it
 * takes the Windows that runs.
 */
static void ShowNeeds(HWND dlg, unsigned major, unsigned minor, int presetIndex)
{
    WCHAR message[600];
    ULONG position = 0;

    /* Neutral first line: the Windows name it was built for and the numeric
       version. Windows product names are the same in every locale, so this line
       needs no translation. */
    WAppendAscii(message, &position, WindowsNameFor(major, minor));
    WAppendAscii(message, &position, " (");
    WAppendUInt(message, &position, major); message[position++] = '.';
    WAppendUInt(message, &position, minor);
    WAppendAscii(message, &position, ")\r\n");

    if (presetIndex >= 0) {
        /* The localized verdict ends with "...pretend to be ", then the
           preset's (brand) name, which is the same in every language. */
        SelectPreset(dlg, presetIndex);
        CheckDlgButton(dlg, IDC_CHK_RELAX, BST_CHECKED);
        WAppend(message, &position, ExLangGet(EX_STR_GUI_A_NEEDS_SPOOF));
        WAppendAscii(message, &position, kExVerPresets[presetIndex].displayName);
        message[position++] = '.'; message[position] = 0;
    } else {
        SelectPreset(dlg, PresetIndexByToken("2000"));
        CheckDlgButton(dlg, IDC_CHK_RELAX, BST_UNCHECKED);
        WAppend(message, &position, ExLangGet(EX_STR_GUI_A_NATIVE));
    }
    SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, message);
}

/* The same for a package, by its launch conditions. */
static void RefreshPackageAnalysis(HWND dlg, const WCHAR *path)
{
    int presetIndex = -1;

    switch (ExgAnalyzePackage(path, &presetIndex)) {
    case ExgPackageUnreadable:
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_UNREADABLE));
        break;
    case ExgPackageForOtherProcessor:
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_NOT_X86));
        break;
    case ExgPackageTakesWindows2000:
        ShowNeeds(dlg, 5, 0, -1);
        break;
    case ExgPackageAsksForNewer:
        ShowNeeds(dlg, kExVerPresets[presetIndex].major, kExVerPresets[presetIndex].minor, presetIndex);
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
    WCHAR        path[600];
    PROGRAM_INFO info;
    ULONG        i;

    GetDlgItemTextW(dlg, IDC_EDIT_PATH, path, 600);
    for (i = 0; path[i] != 0 && path[i] == g_analyzedPath[i]; i++) { }
    if (g_isAnalyzed && path[i] == g_analyzedPath[i]) return;
    for (i = 0; path[i] != 0; i++) g_analyzedPath[i] = path[i];
    g_analyzedPath[i] = 0;
    g_isAnalyzed = TRUE;

    OfferRemembering(dlg, !ExgPathIsPackage(path));
    if (path[0] == 0) {
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_ANALYZE_PROMPT));
        return;
    }
    if (ExgPathIsPackage(path)) {
        RefreshPackageAnalysis(dlg, path);
        return;
    }

    AnalyzeProgram(path, &info);
    if (!info.readable) {
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_UNREADABLE));
    } else if (!info.isI386) {
        SetDlgItemTextW(dlg, IDC_TXT_ANALYSIS, ExLangGet(EX_STR_GUI_A_NOT_X86));
    } else {
        /* Windows 2000 is 5.0; a program that wants a newer one needs a spoof. */
        ShowNeeds(dlg, info.subMajor, info.subMinor,
                  info.subMajor * 100 + info.subMinor > 500 ? ExVerRecommendIndex(info.subMajor, info.subMinor) : -1);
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
            if (m == WLen(kResidentDll)) return TRUE;           /* full token matched */
            m = 0;
            if (c == 0) return FALSE;
        } else {
            if (m != (ULONG)-1 && m < WLen(kResidentDll) && lc == kResidentDll[m]) m++;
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
        WAppend(line, &pos, name);
        line[pos++] = '\t';                                     /* tab-aligned column */
        WAppend(line, &pos, data);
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
static int CurrentPresetIndex(HWND dlg)
{
    LRESULT sel = SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_GETCURSEL, 0, 0);
    if (sel < 0 || sel >= EX_VER_PRESET_COUNT) return EX_VER_PRESET_DEFAULT;
    return (int)SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_GETITEMDATA, (WPARAM)sel, 0);
}

/*===========================================================================
  Actions behind the "Go" button.
===========================================================================*/

/* Run the program once, spoofed, via ExSpoof /osver: /sp:. */
static void ActionRunNow(HWND dlg, const WCHAR *path, int presetIdx)
{
    const EX_VER_PRESET *p = &kExVerPresets[presetIdx];
    WCHAR tool[600], cmd[2048], args[600];
    ULONG pos = 0;
    FindTool(kExSpoofNames, 2, tool, 600);

    cmd[pos++] = '"'; WAppend(cmd, &pos, tool); cmd[pos++] = '"';
    WAppendAscii(cmd, &pos, " /osver:");
    WAppendUInt(cmd, &pos, p->major); cmd[pos++] = '.';
    WAppendUInt(cmd, &pos, p->minor); cmd[pos++] = '.';
    WAppendUInt(cmd, &pos, p->build);
    WAppendAscii(cmd, &pos, " /sp:");
    WAppendUInt(cmd, &pos, p->servicePack);
    WAppendAscii(cmd, &pos, " \"");
    WAppend(cmd, &pos, path);
    cmd[pos++] = '"';

    /* Append any command-line arguments the user typed, verbatim, after the
       target's quoted path. ExSpoof.exe forwards everything past the program
       name straight to the target, so a program that needs options -- Office
       setup wanting "/config D:\OCONFIG.XML", say -- receives them unchanged.
       The field is optional: an empty box appends nothing and the program is
       launched with no arguments, exactly as before. */
    GetDlgItemTextW(dlg, IDC_EDIT_ARGS, args, 600);
    if (args[0] != 0) {
        cmd[pos++] = ' ';
        WAppend(cmd, &pos, args);
    }
    cmd[pos] = 0;

    if (RunTool(tool, cmd, FALSE) == (DWORD)-1)
        MessageBoxW(dlg, ExLangGet(EX_STR_GUI_MSG_NOSPOOF), L"ExSpoof", MB_OK | MB_ICONERROR);
    else
        MessageBoxW(dlg, ExLangGet(EX_STR_GUI_MSG_LAUNCHED), L"ExSpoof", MB_OK | MB_ICONINFORMATION);
}

/* Remember the program's compatibility via ExCompatCfg (set + optional relax),
   then apply the resident-enable choice. */
static void ActionRemember(HWND dlg, const WCHAR *path, int presetIdx)
{
    const WCHAR *image = BaseName(path);
    WCHAR        token[16];
    static const WCHAR kSet[]     = { '/','s','e','t', 0 };
    static const WCHAR kRelax[]   = { '/','r','e','l','a','x', 0 };
    static const WCHAR kEnable[]  = { '/','e','n','a','b','l','e', 0 };
    static const WCHAR kDisable[] = { '/','d','i','s','a','b','l','e', 0 };

    Widen(token, kExVerPresets[presetIdx].token);

    if (RunCfg(kSet, image, token) == (DWORD)-1) {
        MessageBoxW(dlg, ExLangGet(EX_STR_GUI_MSG_NOCFG), L"ExSpoof", MB_OK | MB_ICONERROR);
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
        WAppend(question, &pos, ExLangGet(EX_STR_GUI_MSG_REMEMBERED));
        WAppendAscii(question, &pos, "\r\n\r\n");
        WAppend(question, &pos, ExLangGet(EX_STR_GUI_MSG_START_NOW));
        if (MessageBoxW(dlg, question, L"ExSpoof", MB_YESNO | MB_ICONQUESTION) == IDYES)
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
        MessageBoxW(dlg, ExLangGet(EX_STR_GUI_MSG_PICKFIRST), L"ExSpoof", MB_OK | MB_ICONWARNING);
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

    if (sel < 0) { MessageBoxW(dlg, ExLangGet(EX_STR_GUI_MSG_PICKREMOVE), L"ExSpoof", MB_OK | MB_ICONWARNING); return; }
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

    WAppend(filter, &fp, ExLangGet(EX_STR_GUI_FILTER_PROGRAMS)); fp++;  /* label + NUL */
    WAppend(filter, &fp, kPatExe);                               fp++;  /* pattern + NUL */
    WAppend(filter, &fp, ExLangGet(EX_STR_GUI_FILTER_ALL));      fp++;
    WAppend(filter, &fp, kPatAll);                               fp++;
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
        /* Fill the version combo from the shared preset table; keep each item's
           preset index in its item-data so the selection maps back exactly. */
        for (i = 0; i < EX_VER_PRESET_COUNT; i++) {
            WCHAR label[80];
            LRESULT at;
            Widen(label, kExVerPresets[i].displayName);
            if (i == EX_VER_PRESET_DEFAULT) {
                ULONG pos = WLen(label);
                WAppend(label, &pos, ExLangGet(EX_STR_GUI_RECOMMENDED));
            }
            at = SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_ADDSTRING, 0, (LPARAM)label);
            SendDlgItemMessageW(dlg, IDC_CMB_VERSION, CB_SETITEMDATA, (WPARAM)at, (LPARAM)i);
        }
        SelectPreset(dlg, EX_VER_PRESET_DEFAULT);
        CheckDlgButton(dlg, IDC_CHK_RELAX, BST_CHECKED);
        CheckRadioButton(dlg, IDC_RAD_RUN, IDC_RAD_SAVE, IDC_RAD_RUN);
        RefreshState(dlg);                 /* resident state + saved list        */
        /* A program path may be passed on the command line ("Open with", a
           dropped file, or our own test harness): pre-fill and analyze it. */
        if (lp != 0) {
            SetDlgItemTextW(dlg, IDC_EDIT_PATH, (LPCWSTR)lp);
            RefreshAnalysis(dlg);
        }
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
  Entry point. The dialog is the whole application: DialogBoxParamW runs its own
  modal message loop and returns when the user closes it.
===========================================================================*/
/*
 * Copy the first command-line argument (the token after the program name) into
 * out, honouring double-quotes around either token. Returns TRUE when an
 * argument was present. This lets the GUI be launched with a program to analyze
 * already selected (e.g. from "Open with", a dropped file, or a test harness).
 */
static BOOL FirstArg(WCHAR *out, int outCch)
{
    const WCHAR *s = GetCommandLineW();
    int  i = 0;
    BOOL inQuote = FALSE;

    while (*s == ' ' || *s == '\t') s++;            /* leading spaces           */
    while (*s) {                                     /* skip the program name    */
        if (*s == '"') inQuote = !inQuote;
        else if (!inQuote && (*s == ' ' || *s == '\t')) break;
        s++;
    }
    while (*s == ' ' || *s == '\t') s++;            /* spaces before arg 1      */
    if (*s == 0) { out[0] = 0; return FALSE; }

    if (*s == '"') {
        s++;
        while (*s && *s != '"' && i < outCch - 1) out[i++] = *s++;
    } else {
        while (*s && *s != ' ' && *s != '\t' && i < outCch - 1) out[i++] = *s++;
    }
    out[i] = 0;
    return i > 0;
}

void start(void)
{
    static WCHAR arg[600];
    HANDLE self = GetModuleHandleW(NULL);
    LPARAM init;
    ExLangInit();                      /* pick the running Windows' UI language  */
    init = FirstArg(arg, 600) ? (LPARAM)(ULONG_PTR)arg : 0;
    DialogBoxParamW(self, (LPCWSTR)(ULONG_PTR)IDD_MAIN, NULL, DlgProc, init);
    ExitProcess(0);
}
