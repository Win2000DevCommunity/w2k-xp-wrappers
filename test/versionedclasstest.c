/*===========================================================================
  versionedclasstest.c -- VCLSTEST.EXE, VCLSMIX.EXE and VCLSLAZY.EXE: Windows XP's
                          versioned window classes on Windows 2000
                          (ExUser's exuser_versionedclass.c and
                          exuser_dialogtemplate.c behind the augmented
                          user32.dll, the window-class records of ExKernel's
                          and ExNtdll's activation contexts).

  WHAT IS TESTED
  --------------
  On Windows XP the window classes of a side-by-side assembly are registered
  under version-specific names ("6.0.2600.5512!Button") and every class name
  a program uses is mapped through the activation context active in its
  thread; names read back (GetClassName, GCW_ATOM) are the plain ones, and
  FindWindow compares plain names. So Common Controls 6.0 and Windows'
  own comctl32.dll can be loaded in one process, each with its own classes --
  the situation of Windows Explorer with Internet Explorer 6's isolation-aware
  browseui.dll, whose toolbars showed no icons and whose file list stayed
  empty while two comctl32 versions fought over one set of class names.

  VCLSTEST.EXE carries the manifest naming Common Controls 6.0 (resource 1:
  its process default context names 6.0); VCLSMIX.EXE carries the same
  manifest as resource 123, which no loader reads (Windows XP's loader
  applies resource 2 to a module's own static imports, an executable's
  included): it starts with Windows' own comctl32.dll and builds the 6.0
  context itself, as Internet Explorer 6's browseui.dll does from its
  resource 123. One report line per check:

  VCLSTEST
    version           the loaded comctl32.dll is 6.0;
    record            FindActCtxSectionStringW (window-class section) for
                      "Button": a version-specific name "<version>!Button"
                      and a DLL named comctl32.dll;
    button            CreateWindowExW("Button"): 6.0's window procedure;
    classname         GetClassNameW / GetClassNameA / RealGetWindowClassW:
                      "Button";
    atom              GetClassWord / GetClassLong(GCW_ATOM): the atom of
                      "Button" (RegisterClipboardFormatW's, which names it);
    classinfo         GetClassInfoExW(NULL, "Button"): the plain atom, the
                      caller's own name pointer, 6.0's procedure;
    findwindow        FindWindowExW / FindWindowExA(parent, "Button"): the
                      button; the version-specific name finds no window;
    dialog-indirect   CreateDialogIndirectParamW, controls named by ordinal
                      and by string: every one 6.0's; "Button" read back;
                      the combo box's 3-D edge as Windows XP gives it;
    dialog-resource   CreateDialogParamW of the program's own template: 6.0's
                      controls.
  VCLSMIX
    version           the statically loaded comctl32.dll is Windows' 5.8x;
    context           CreateActCtxW from resource 123, and comctl32.dll loaded
                      under it: a second module, 6.0;
    under-context     CreateWindowExW("SysListView32" / "ToolbarWindow32" /
                      "Button") with the context active: 6.0's;
    outside-context   the same without it: 5.8x's list view and toolbar,
                      user32's button -- both kinds alive together;
    classname         GetClassNameW of 6.0's list view: "SysListView32";
    findwindow        FindWindowExW(parent, "SysListView32") walks to both
                      list views;
    dialog            CreateDialogIndirectParamW under the context: 6.0's
                      controls; without it: Windows' own;
    unload            6.0 unloaded by FreeLibrary with its windows gone: its
                      classes go with it (GetClassInfoExW under the context
                      fails), 5.8x's stay; loaded again: 6.0's list view
                      again;
    module-context    the activation context the loader keeps for each module
                      (Windows XP: the module's loader entry), which an
                      isolation-aware DLL such as Office 2010's mso.dll asks
                      for with QueryActCtxW(IS_ADDRESS | NO_ADDREF, an address
                      of its own): VCLSDLL.DLL, whose manifest is resource 2,
                      has a context (IS_HMODULE and IS_ADDRESS give the same
                      one) under which "Button" is Common Controls 6.0's; the
                      executable, which has no default context and no
                      resource 2, has none; a handle that is no module's fails
                      with ERROR_MOD_NOT_FOUND; without NO_ADDREF the caller
                      gets a reference it releases.
  Windows XP SP3 gives the same answers.
  VCLSLAZY (VCLSMIX's manifest; run once without an argument, once with
  "/dialog")
    version           the statically loaded comctl32.dll is Windows' 5.8x;
    on-demand-window  CreateWindowExW("COMBOBOX") under the context before 6.0
                      is loaded -- EXCEL.EXE's combo box at an automation
                      start: created, 6.0's (the class's DLL loaded at that
                      first use);
    on-demand-dialog  the same through CreateDialogIndirectParamW: the combo
                      box, button and list view 6.0's;
    outside-context   CreateWindowExW("COMBOBOX") without the context: user32's.
  Windows XP SP3 answers ERROR_CLASS_DOES_NOT_EXIST to the first two (there
  the program's own code loads 6.0 first: Office 2010's mso.dll does, after
  FindActCtxSectionStringW, a name Windows 2000's kernel32 must not export),
  so where kernel32 exports that name they are shown, not judged.

  When the store holds no Common Controls 6.0 the 6.0 checks are reported as
  INFO. Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

#if defined(VERSIONEDCLASS_LAZY)
#define REPORT_PREFIX "VCLSLAZY: "
#elif defined(VERSIONEDCLASS_MIXED)
#define REPORT_PREFIX "VCLSMIX: "
#else
#define REPORT_PREFIX "VCLSTEST: "
#endif

/*---------------------------------------------------------------------------
  Declarations (no SDK headers in this build).
---------------------------------------------------------------------------*/
typedef HANDLE HWND;
typedef HANDLE HMENU;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HBRUSH;
typedef LONG   LRESULT;
typedef UINT   WPARAM;
typedef WORD   ATOM;
typedef LONG_PTR INT_PTR;

typedef struct _TEST_DLLVERSIONINFO {
    DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID;
} TEST_DLLVERSIONINFO;

typedef struct _TEST_INITCOMMONCONTROLSEX { DWORD dwSize, dwICC; } TEST_INITCOMMONCONTROLSEX;

typedef LRESULT (CALLBACK *TEST_WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef INT_PTR (CALLBACK *TEST_DLGPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct _TEST_WNDCLASSEXW {
    UINT cbSize, style; TEST_WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra; HINSTANCE hInstance;
    HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground; LPCWSTR lpszMenuName, lpszClassName; HICON hIconSm;
} TEST_WNDCLASSEXW;

typedef struct _TEST_ACTCTXW {
    ULONG cbSize; DWORD dwFlags; LPCWSTR lpSource; USHORT wProcessorArchitecture; USHORT wLangId;
    LPCWSTR lpAssemblyDirectory; LPCWSTR lpResourceName; LPCWSTR lpApplicationName; HMODULE hModule;
} TEST_ACTCTXW;

typedef struct _TEST_ACTCTX_SECTION_KEYED_DATA {
    ULONG cbSize, ulDataFormatVersion; PVOID lpData; ULONG ulLength; PVOID lpSectionGlobalData;
    ULONG ulSectionGlobalDataLength; PVOID lpSectionBase; ULONG ulSectionTotalLength; HANDLE hActCtx;
    ULONG ulAssemblyRosterIndex; ULONG ulFlags; BYTE assemblyMetadata[0x14];
} TEST_ACTCTX_SECTION_KEYED_DATA;

typedef struct _TEST_WINDOW_CLASS_RECORD {
    ULONG size, flags, versionedNameLength, versionedNameOffset, dllNameLength, dllNameOffset;
} TEST_WINDOW_CLASS_RECORD;

__declspec(dllimport) BOOL    WINAPI InitCommonControlsEx(const TEST_INITCOMMONCONTROLSEX *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int,
                                                     HWND, HMENU, HINSTANCE, LPVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) ATOM    WINAPI RegisterClassExW(const TEST_WNDCLASSEXW *);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, LPWSTR, int);
__declspec(dllimport) int     WINAPI GetClassNameA(HWND, LPSTR, int);
__declspec(dllimport) UINT    WINAPI RealGetWindowClassW(HWND, LPWSTR, UINT);
__declspec(dllimport) WORD    WINAPI GetClassWord(HWND, int);
__declspec(dllimport) DWORD   WINAPI GetClassLongW(HWND, int);
__declspec(dllimport) BOOL    WINAPI GetClassInfoExW(HINSTANCE, LPCWSTR, TEST_WNDCLASSEXW *);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND, int);
__declspec(dllimport) HWND    WINAPI FindWindowExW(HWND, HWND, LPCWSTR, LPCWSTR);
__declspec(dllimport) HWND    WINAPI FindWindowExA(HWND, HWND, LPCSTR, LPCSTR);
__declspec(dllimport) UINT    WINAPI RegisterClipboardFormatW(LPCWSTR);
__declspec(dllimport) int     WINAPI GetClipboardFormatNameW(UINT, LPWSTR, int);
__declspec(dllimport) HWND    WINAPI CreateDialogIndirectParamW(HINSTANCE, LPCVOID, HWND, TEST_DLGPROC, LPARAM);
__declspec(dllimport) HWND    WINAPI CreateDialogParamW(HINSTANCE, LPCWSTR, HWND, TEST_DLGPROC, LPARAM);
__declspec(dllimport) HWND    WINAPI GetDlgItem(HWND, int);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) HANDLE  WINAPI CreateActCtxW(const TEST_ACTCTXW *);
__declspec(dllimport) BOOL    WINAPI ActivateActCtx(HANDLE, ULONG_PTR *);
__declspec(dllimport) BOOL    WINAPI DeactivateActCtx(DWORD, ULONG_PTR);
__declspec(dllimport) VOID    WINAPI ReleaseActCtx(HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);

typedef LONG (WINAPI *PFN_DllGetVersion)(TEST_DLLVERSIONINFO *);
typedef BOOL (WINAPI *PFN_FindActCtxSectionStringW)(DWORD, const void *, ULONG, LPCWSTR,
                                                    TEST_ACTCTX_SECTION_KEYED_DATA *);
typedef BOOL (WINAPI *PFN_InitCommonControlsEx)(const TEST_INITCOMMONCONTROLSEX *);
typedef struct _TEST_ACTCTX_BASIC_INFORMATION { HANDLE hActCtx; DWORD dwFlags; } TEST_ACTCTX_BASIC_INFORMATION;
typedef BOOL (WINAPI *PFN_QueryActCtxW)(DWORD, HANDLE, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
typedef const void *(__cdecl *PFN_VClsDllCodeAddress)(void);

#define ICC_LISTVIEW_CLASSES_   0x00000001UL
#define ICC_BAR_CLASSES_        0x00000004UL
#define ICC_STANDARD_CLASSES_   0x00004000UL
#define WS_CHILD_               0x40000000UL
#define WS_VISIBLE_             0x10000000UL
#define WS_POPUP_               0x80000000UL
#define WS_BORDER_              0x00800000UL
#define WS_VSCROLL_             0x00200000UL
#define WS_TABSTOP_             0x00010000UL
#define WS_EX_CLIENTEDGE_       0x00000200UL
#define DS_SETFONT_             0x00000040UL
#define CBS_DROPDOWNLIST_       0x0003UL
#define GWL_WNDPROC_            (-4)
#define GWL_STYLE_              (-16)
#define GWL_EXSTYLE_            (-20)
#define GCW_ATOM_               (-32)
#define WINDOW_CLASS_SECTION    3       /* ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION */
#define ACTCTX_FLAG_RESOURCE_NAME_VALID_ 0x00000008UL
#define ACTCTX_FLAG_HMODULE_VALID_       0x00000080UL
#define DIALOG_RESOURCE_ID      100
#define MIXED_MANIFEST_RESOURCE_ID 123  /* versionedclassmix.rc: read by the program alone */
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE_ 0x00000008UL
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS_ 0x00000010UL
#define QUERY_ACTCTX_FLAG_NO_ADDREF_         0x80000000UL
#define ACTIVATION_CONTEXT_BASIC_INFORMATION_ 1
#define ERROR_MOD_NOT_FOUND_    126UL
#define PATH_CAPACITY           260

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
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

#ifndef VERSIONEDCLASS_LAZY
static void EmitWide(const WCHAR *text, int length)
{
    char piece[2] = { 0, 0 };
    int i;
    for (i = 0; (length < 0 ? text[i] != 0 : i < length); i++) {
        piece[0] = (text[i] >= 0x20 && text[i] < 0x7F) ? (char)text[i] : '?';
        Emit(piece);
    }
}
#endif

#ifndef VERSIONEDCLASS_MIXED
static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789abcdef";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (i = 0; i < 8; i++) text[9 - i] = digits[(value >> (4 * i)) & 0xF];
    Emit(text);
}
#endif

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

typedef enum _VERDICT { VERDICT_FAIL, VERDICT_PASS, VERDICT_INFO } VERDICT;

static void Verdict(VERDICT verdict, const char *check)
{
    Emit(REPORT_PREFIX);
    Emit(verdict == VERDICT_PASS ? "PASS " : verdict == VERDICT_FAIL ? "FAIL " : "INFO ");
    Emit(check);
    if (verdict == VERDICT_PASS) g_passed++;
    else if (verdict == VERDICT_FAIL) g_failed++;
}

static VERDICT PassIf(BOOL condition) { return condition ? VERDICT_PASS : VERDICT_FAIL; }

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
static const WCHAR kComctl32[]      = { 'c','o','m','c','t','l','3','2','.','d','l','l', 0 };
static const WCHAR kUser32[]        = { 'u','s','e','r','3','2','.','d','l','l', 0 };
static const WCHAR kButton[]        = { 'B','u','t','t','o','n', 0 };
static const WCHAR kListView[]      = { 'S','y','s','L','i','s','t','V','i','e','w','3','2', 0 };
static const WCHAR kEdit[]          = { 'E','d','i','t', 0 };
#if defined(VERSIONEDCLASS_MIXED) && !defined(VERSIONEDCLASS_LAZY)
static const char  kListViewAnsi[]  = "SysListView32";
static const WCHAR kToolbar[]       = { 'T','o','o','l','b','a','r','W','i','n','d','o','w','3','2', 0 };
#elif !defined(VERSIONEDCLASS_MIXED)
static const char  kButtonAnsi[]    = "Button";
#endif
#ifndef VERSIONEDCLASS_LAZY
static const WCHAR kParentClass[]   = { 'V','C','l','s','T','e','s','t','P','a','r','e','n','t', 0 };
#endif

/* The module an address lies in (its allocation base), or NULL. */
static HMODULE ModuleOf(const void *address)
{
    MEMORY_BASIC_INFORMATION information;
    if (address == NULL || VirtualQuery(address, &information, sizeof(information)) != sizeof(information))
        return NULL;
    return (HMODULE)information.AllocationBase;
}

/* The module of `window`'s window procedure. */
static HMODULE ProcedureModule(HWND window)
{
    return window ? ModuleOf((const void *)(ULONG_PTR)GetWindowLongW(window, GWL_WNDPROC_)) : NULL;
}

static DWORD ComctlMajorVersion(HMODULE module)
{
    TEST_DLLVERSIONINFO version;
    PFN_DllGetVersion getVersion = module ? (PFN_DllGetVersion)GetProcAddress(module, "DllGetVersion") : NULL;
    version.cbSize = sizeof(version);
    version.dwMajorVersion = 0;
    if (getVersion != NULL) getVersion(&version);
    return version.dwMajorVersion;
}

#ifndef VERSIONEDCLASS_LAZY
static BOOL SameWide(const WCHAR *first, int firstLength, const WCHAR *second)
{
    int i;
    for (i = 0; i < firstLength; i++) if (second[i] == 0 || first[i] != second[i]) return FALSE;
    return second[firstLength] == 0;
}
#endif

#ifndef VERSIONEDCLASS_MIXED
static BOOL SameAnsi(const char *first, int firstLength, const char *second)
{
    int i;
    for (i = 0; i < firstLength; i++) if (second[i] == 0 || first[i] != second[i]) return FALSE;
    return second[firstLength] == 0;
}
#endif

#ifndef VERSIONEDCLASS_LAZY
static void EmitModule(const char *label, HMODULE module, HMODULE comctl6, HMODULE comctl5)
{
    Emit(" "); Emit(label); Emit("=");
    Emit(module == NULL ? "none" : module == comctl6 ? "comctl32-6" : module == comctl5 ? "comctl32-5" :
         module == GetModuleHandleW(kUser32) ? "user32" : "other");
}
#endif

#ifndef VERSIONEDCLASS_LAZY
static LRESULT CALLBACK ParentProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    return DefWindowProcW(window, message, wParam, lParam);
}
#endif

#ifndef VERSIONEDCLASS_LAZY
static HWND MakeParent(void)
{
    TEST_WNDCLASSEXW windowClass;
    BYTE *bytes = (BYTE *)&windowClass;
    DWORD i;
    for (i = 0; i < sizeof(windowClass); i++) bytes[i] = 0;
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = ParentProcedure;
    windowClass.hInstance = GetModuleHandleW(NULL);
    windowClass.lpszClassName = kParentClass;
    RegisterClassExW(&windowClass);
    return CreateWindowExW(0, kParentClass, kParentClass, WS_POPUP_, 0, 0, 300, 200, NULL, NULL,
                           GetModuleHandleW(NULL), NULL);
}
#endif

#ifndef VERSIONEDCLASS_LAZY
static HWND MakeChild(HWND parent, const WCHAR *className, DWORD style)
{
    return CreateWindowExW(0, className, NULL, WS_CHILD_ | style, 0, 0, 100, 60, parent, NULL,
                           GetModuleHandleW(NULL), NULL);
}
#endif

static INT_PTR CALLBACK DialogProcedure(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam)
{
    (void)dialog; (void)message; (void)wParam; (void)lParam;
    return 0;
}

/*---------------------------------------------------------------------------
  An in-memory DLGTEMPLATE: controls named by ordinal and by string.
    101  ordinal 0x80 (Button)       push button
    102  "Button"                    push button
    103  "Edit"                      edit with WS_BORDER
    104  ordinal 0x85 (ComboBox)     drop-down list
    105  "SysListView32"             list view
---------------------------------------------------------------------------*/
static WORD  g_template[256];
static DWORD g_templateWords;

static void PutWord(WORD value) { g_template[g_templateWords++] = value; }
static void PutDword(DWORD value) { PutWord((WORD)(value & 0xFFFF)); PutWord((WORD)(value >> 16)); }
static void PutString(const WCHAR *text) { do { PutWord(*text); } while (*text++ != 0); }
static void AlignDword(void) { if (g_templateWords & 1) PutWord(0); }

static void PutItem(DWORD style, DWORD exStyle, WORD id, WORD classOrdinal, const WCHAR *className)
{
    AlignDword();
    PutDword(style); PutDword(exStyle);
    PutWord(4); PutWord((WORD)(4 + 16 * (id - 101))); PutWord(80); PutWord(14);   /* x, y, cx, cy */
    PutWord(id);
    if (className == NULL) { PutWord(0xFFFF); PutWord(classOrdinal); } else PutString(className);
    PutWord(0);                                                                    /* no title */
    PutWord(0);                                                                    /* no creation data */
}

static const void *BuildTemplate(void)
{
    g_templateWords = 0;
    PutDword(WS_POPUP_);          /* style */
    PutDword(0);                  /* extended style */
    PutWord(5);                   /* items */
    PutWord(0); PutWord(0); PutWord(100); PutWord(100);
    PutWord(0);                   /* no menu */
    PutWord(0);                   /* the dialog class */
    PutWord(0);                   /* no title */
    PutItem(WS_CHILD_ | WS_VISIBLE_ | WS_TABSTOP_, 0, 101, 0x80, NULL);
    PutItem(WS_CHILD_ | WS_VISIBLE_ | WS_TABSTOP_, 0, 102, 0, kButton);
    PutItem(WS_CHILD_ | WS_VISIBLE_ | WS_BORDER_, 0, 103, 0, kEdit);
    PutItem(WS_CHILD_ | WS_VISIBLE_ | WS_VSCROLL_ | CBS_DROPDOWNLIST_, 0, 104, 0x85, NULL);
    PutItem(WS_CHILD_ | WS_VISIBLE_, 0, 105, 0, kListView);
    return g_template;
}

/* The controls of a dialog made from the template: whose they are. */
#ifndef VERSIONEDCLASS_LAZY
static void ReportDialogControls(const char *check, HWND dialog, HMODULE expected, HMODULE expectedUser,
                                 HMODULE comctl6, HMODULE comctl5, BOOL judge)
{
    HMODULE ordinalButton = ProcedureModule(GetDlgItem(dialog, 101));
    HMODULE stringButton = ProcedureModule(GetDlgItem(dialog, 102));
    HMODULE edit = ProcedureModule(GetDlgItem(dialog, 103));
    HMODULE combo = ProcedureModule(GetDlgItem(dialog, 104));
    HMODULE listView = ProcedureModule(GetDlgItem(dialog, 105));
    WCHAR name[64];
    int length = GetClassNameW(GetDlgItem(dialog, 101), name, 64);
    BOOL ok = dialog != NULL && ordinalButton == expectedUser && stringButton == expectedUser &&
              edit == expectedUser && combo == expectedUser && listView == expected &&
              length == 6 && SameWide(name, length, kButton);
    Verdict(judge ? PassIf(ok) : VERDICT_INFO, check);
    EmitModule("button#", ordinalButton, comctl6, comctl5);
    EmitModule("button", stringButton, comctl6, comctl5);
    EmitModule("edit", edit, comctl6, comctl5);
    EmitModule("combo#", combo, comctl6, comctl5);
    EmitModule("listview", listView, comctl6, comctl5);
    Emit(" name="); if (length > 0) EmitWide(name, length);
    Emit("\r\n");
}
#endif

/* kernel32's FindActCtxSectionStringW, Windows XP's; on Windows 2000 the
   augmented kernel32.dll deliberately does not export the name (the Visual
   C++ 2005/2008 runtimes take it for Side-by-Side and refuse to start from
   system32), and ExKernel.dll, which implements it, does. */
#ifndef VERSIONEDCLASS_LAZY
static BOOL FindWindowClassRecord(LPCWSTR className, TEST_ACTCTX_SECTION_KEYED_DATA *found)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR exKernelName[] = { 'E','x','K','e','r','n','e','l','.','d','l','l', 0 };
    PFN_FindActCtxSectionStringW find =
        (PFN_FindActCtxSectionStringW)GetProcAddress(GetModuleHandleW(kernel32Name), "FindActCtxSectionStringW");
    BYTE *bytes = (BYTE *)found;
    int i;
    if (find == NULL) {
        HMODULE exKernel = LoadLibraryW(exKernelName);
        if (exKernel != NULL) find = (PFN_FindActCtxSectionStringW)GetProcAddress(exKernel, "FindActCtxSectionStringW");
    }
    for (i = 0; i < (int)sizeof(*found); i++) bytes[i] = 0;
    found->cbSize = sizeof(*found);
    return find != NULL && find(0, NULL, WINDOW_CLASS_SECTION, className, found) && found->lpData != NULL;
}
#endif
#ifndef VERSIONEDCLASS_MIXED
/*===========================================================================
  VCLSTEST: the process default context names Common Controls 6.0.
===========================================================================*/

void start(void)
{
    HMODULE comctl = GetModuleHandleW(kComctl32);
    HMODULE user32 = GetModuleHandleW(kUser32);
    BOOL have6 = ComctlMajorVersion(comctl) == 6;
    TEST_INITCOMMONCONTROLSEX init;
    TEST_ACTCTX_SECTION_KEYED_DATA found;
    TEST_WNDCLASSEXW information;
    WCHAR wideName[64];
    char ansiName[64];
    HWND parent, button, dialog;
    UINT plainAtom;
    int length, i;
    BYTE *bytes;

    Emit(REPORT_PREFIX); Emit("START\r\n");
    init.dwSize = sizeof(init);
    init.dwICC = ICC_LISTVIEW_CLASSES_ | ICC_BAR_CLASSES_ | ICC_STANDARD_CLASSES_;
    InitCommonControlsEx(&init);

    Verdict(have6 ? VERDICT_PASS : VERDICT_INFO, "version");
    Emit(" major="); EmitDecimal((LONG)ComctlMajorVersion(comctl));
    if (!have6) Emit(" (no Common Controls 6.0 in the side-by-side store: the checks are shown, not judged)");
    Emit("\r\n");

    /* the window-class record of "Button" in the process default context */
    if (FindWindowClassRecord(kButton, &found)) {
        const TEST_WINDOW_CLASS_RECORD *record = (const TEST_WINDOW_CLASS_RECORD *)found.lpData;
        const WCHAR *versioned = (const WCHAR *)((const BYTE *)record + record->versionedNameOffset);
        const WCHAR *dll = (const WCHAR *)((const BYTE *)found.lpSectionBase + record->dllNameOffset);
        int versionedLength = (int)(record->versionedNameLength / sizeof(WCHAR));
        int dllLength = (int)(record->dllNameLength / sizeof(WCHAR));
        static const WCHAR bangButton[] = { '!','B','u','t','t','o','n', 0 };
        BOOL nameOk = versionedLength > 7 && versioned[0] >= '0' && versioned[0] <= '9' &&
                      SameWide(versioned + versionedLength - 7, 7, bangButton);
        BOOL dllOk = dllLength >= 12;
        static const WCHAR tail[] = { 'c','o','m','c','t','l','3','2','.','d','l','l', 0 };
        for (i = 0; dllOk && i < 12; i++) {
            WCHAR c = dll[dllLength - 12 + i];
            if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
            if (c != tail[i]) dllOk = FALSE;
        }
        Verdict(have6 ? PassIf(found.ulDataFormatVersion == 1 && nameOk && dllOk) : VERDICT_INFO, "record");
        Emit(" name="); EmitWide(versioned, versionedLength);
        Emit(" dll-ends-comctl32="); EmitDecimal(dllOk);
    } else {
        Verdict(have6 ? VERDICT_FAIL : VERDICT_INFO, "record");
        Emit(" error="); EmitDecimal((LONG)GetLastError());
    }
    Emit("\r\n");

    parent = MakeParent();
    button = MakeChild(parent, kButton, 0);
    Verdict(have6 ? PassIf(ProcedureModule(button) == comctl) : VERDICT_INFO, "button");
    EmitModule("procedure", ProcedureModule(button), comctl, NULL);
    Emit("\r\n");

    {
        int wideLength = GetClassNameW(button, wideName, 64);
        int ansiLength = GetClassNameA(button, ansiName, 64);
        int realLength = (int)RealGetWindowClassW(button, wideName + 32, 32);
        BOOL ok = wideLength == 6 && SameWide(wideName, 6, kButton) && ansiLength == 6 &&
                  SameAnsi(ansiName, 6, kButtonAnsi) && realLength == 6 && SameWide(wideName + 32, 6, kButton);
        Verdict(PassIf(ok), "classname");
        Emit(" wide="); if (wideLength > 0) EmitWide(wideName, wideLength);
        Emit(" ansi="); if (ansiLength > 0) Emit(ansiName);
        Emit(" real="); if (realLength > 0) EmitWide(wideName + 32, realLength);
        Emit("\r\n");
    }

    plainAtom = RegisterClipboardFormatW(kButton);
    {
        WORD wordAtom = GetClassWord(button, GCW_ATOM_);
        DWORD longAtom = GetClassLongW(button, GCW_ATOM_);
        length = GetClipboardFormatNameW(wordAtom, wideName, 64);
        Verdict(PassIf(wordAtom != 0 && wordAtom == (WORD)plainAtom && longAtom == plainAtom &&
                       length == 6 && SameWide(wideName, 6, kButton)), "atom");
        Emit(" word="); EmitHex(wordAtom); Emit(" long="); EmitHex(longAtom);
        Emit(" plain="); EmitHex(plainAtom); Emit(" name="); if (length > 0) EmitWide(wideName, length);
        Emit("\r\n");
    }

    {
        ATOM atom;
        bytes = (BYTE *)&information;
        for (i = 0; i < (int)sizeof(information); i++) bytes[i] = 0;
        information.cbSize = sizeof(information);
        atom = (ATOM)GetClassInfoExW(NULL, kButton, &information);
        Verdict(have6 ? PassIf(atom == (ATOM)plainAtom && information.lpszClassName == kButton &&
                               ModuleOf((const void *)information.lpfnWndProc) == comctl) : VERDICT_INFO,
                "classinfo");
        Emit(" atom="); EmitHex(atom);
        Emit(" own-name-pointer="); EmitDecimal(information.lpszClassName == kButton);
        EmitModule("procedure", ModuleOf((const void *)information.lpfnWndProc), comctl, NULL);
        Emit("\r\n");
    }

    {
        HWND byWide = FindWindowExW(parent, NULL, kButton, NULL);
        HWND byAnsi = FindWindowExA(parent, NULL, kButtonAnsi, NULL);
        HWND byVersioned = NULL;
        WCHAR versionedName[64];
        /* the version-specific name, from the record above */
        versionedName[0] = 0;
        if (FindWindowClassRecord(kButton, &found)) {
            const TEST_WINDOW_CLASS_RECORD *record = (const TEST_WINDOW_CLASS_RECORD *)found.lpData;
            const WCHAR *versioned = (const WCHAR *)((const BYTE *)record + record->versionedNameOffset);
            int versionedLength = (int)(record->versionedNameLength / sizeof(WCHAR));
            for (i = 0; i < versionedLength && i < 63; i++) versionedName[i] = versioned[i];
            versionedName[i] = 0;
            byVersioned = FindWindowExW(parent, NULL, versionedName, NULL);
        }
        Verdict(PassIf(byWide == button && byAnsi == button && byVersioned == NULL), "findwindow");
        Emit(" wide="); EmitDecimal(byWide == button);
        Emit(" ansi="); EmitDecimal(byAnsi == button);
        Emit(" versioned-found="); EmitDecimal(byVersioned != NULL);
        Emit("\r\n");
    }

    dialog = CreateDialogIndirectParamW(GetModuleHandleW(NULL), BuildTemplate(), parent, DialogProcedure, 0);
    ReportDialogControls("dialog-indirect", dialog, comctl, comctl, comctl, NULL, have6);
    if (dialog != NULL) {
        HWND combo = GetDlgItem(dialog, 104);
        DWORD style = (DWORD)GetWindowLongW(combo, GWL_STYLE_), exStyle = (DWORD)GetWindowLongW(combo, GWL_EXSTYLE_);
        Verdict(VERDICT_INFO, "dialog-combo-edge");
        Emit(" style="); EmitHex(style); Emit(" exstyle="); EmitHex(exStyle);
        Emit("\r\n");
        DestroyWindow(dialog);
    }

    dialog = CreateDialogParamW(GetModuleHandleW(NULL), (LPCWSTR)(ULONG_PTR)DIALOG_RESOURCE_ID, parent,
                                DialogProcedure, 0);
    ReportDialogControls("dialog-resource", dialog, comctl, comctl, comctl, NULL, have6);
    if (dialog != NULL) DestroyWindow(dialog);

    (void)user32;
    DestroyWindow(button);
    DestroyWindow(parent);
    Emit(REPORT_PREFIX); Emit("RESULT pass="); EmitDecimal(g_passed); Emit(" fail="); EmitDecimal(g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}

#else
/*===========================================================================
  VCLSMIX: Windows' comctl32.dll from the start, Common Controls 6.0 under a
  context the program builds -- an isolation-aware DLL's situation.
===========================================================================*/
static HANDLE BuildContext(void)
{
    TEST_ACTCTXW context;
    WCHAR path[PATH_CAPACITY];
    BYTE *bytes = (BYTE *)&context;
    DWORD i;
    for (i = 0; i < sizeof(context); i++) bytes[i] = 0;
    GetModuleFileNameW(NULL, path, PATH_CAPACITY);
    context.cbSize = sizeof(context);
    context.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID_ | ACTCTX_FLAG_HMODULE_VALID_;
    context.lpSource = path;
    context.lpResourceName = (LPCWSTR)(ULONG_PTR)MIXED_MANIFEST_RESOURCE_ID;
    context.hModule = GetModuleHandleW(NULL);
    return CreateActCtxW(&context);
}

#ifdef VERSIONEDCLASS_LAZY
/*===========================================================================
  VCLSLAZY: a Common Controls 6.0 class used under a context before 6.0 is
  loaded -- Office 2010's situation on Windows 2000: EXCEL.EXE creates its
  combo boxes and scroll bars under the context of its resource-3 manifest,
  and on Windows XP mso.dll has loaded 6.0 under its own context by then (it
  asks FindActCtxSectionStringW whether its context names comctl32.dll, a name
  Windows 2000's kernel32 must not export). On Windows 2000 + ExWrapper the
  class's DLL is loaded at that first use and registers its classes
  (ExUser's ExUserEnsureVersionedClassRegistered). Windows XP SP3 itself
  answers ERROR_CLASS_DOES_NOT_EXIST there (its program code loads 6.0 first),
  so on a system whose kernel32 exports FindActCtxSectionStringW the checks
  are shown, not judged. Run twice, one path per process (6.0, once loaded,
  stays): without an argument the window path (CreateWindowExW), with
  "/dialog" the dialog path (CreateDialogIndirectParamW, controls named by
  ordinal and by string).
===========================================================================*/
static BOOL ArgumentGiven(const char *argument)
{
    const WCHAR *line = GetCommandLineW();
    int i, k;
    for (i = 0; line[i] != 0; i++) {
        for (k = 0; argument[k] != 0 && line[i + k] != 0 &&
                    (line[i + k] | 0x20) == (argument[k] | 0x20); k++) { }
        if (argument[k] == 0) return TRUE;
    }
    return FALSE;
}

void start(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR comboBoxUpper[] = { 'C','O','M','B','O','B','O','X', 0 };
    HMODULE comctl5 = GetModuleHandleW(kComctl32), user32 = GetModuleHandleW(kUser32), procedureModule;
    BOOL programLoadsItself = GetProcAddress(GetModuleHandleW(kernel32Name), "FindActCtxSectionStringW") != NULL;
    TEST_INITCOMMONCONTROLSEX init;
    HANDLE context;
    ULONG_PTR cookie = 0;
    HWND window = NULL, outside;
    DWORD error = 0;

    Emit(REPORT_PREFIX); Emit("START\r\n");
    init.dwSize = sizeof(init);
    init.dwICC = ICC_LISTVIEW_CLASSES_ | ICC_BAR_CLASSES_;
    InitCommonControlsEx(&init);                                   /* Windows' own comctl32.dll */
    Verdict(PassIf(ComctlMajorVersion(comctl5) == 5), "version");
    Emit(" major="); EmitDecimal((LONG)ComctlMajorVersion(comctl5)); Emit("\r\n");

    context = BuildContext();
    if (!ArgumentGiven("/dialog")) {
        if (context != INVALID_HANDLE_VALUE && ActivateActCtx(context, &cookie)) {
            window = CreateWindowExW(0, comboBoxUpper, NULL, WS_POPUP_ | WS_VSCROLL_ | CBS_DROPDOWNLIST_,
                                     0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
            error = GetLastError();
            DeactivateActCtx(0, cookie);
        }
        procedureModule = ProcedureModule(window);
        Verdict(programLoadsItself ? VERDICT_INFO
                                   : PassIf(window != NULL && procedureModule != comctl5 &&
                                            ComctlMajorVersion(procedureModule) == 6), "on-demand-window");
        Emit(" created="); EmitDecimal(window != NULL);
        Emit(" error="); EmitDecimal(window != NULL ? 0 : (LONG)error);
        Emit(" procedure-major="); EmitDecimal((LONG)ComctlMajorVersion(procedureModule));
        if (programLoadsItself) Emit(" (Windows XP: the program loads 6.0 itself first)");
        Emit("\r\n");
        if (window != NULL) DestroyWindow(window);
    } else {
        HWND dialog = NULL;
        HMODULE comboModule = NULL, buttonModule = NULL, listModule = NULL;
        if (context != INVALID_HANDLE_VALUE && ActivateActCtx(context, &cookie)) {
            dialog = CreateDialogIndirectParamW(GetModuleHandleW(NULL), BuildTemplate(), NULL, DialogProcedure, 0);
            error = GetLastError();
            DeactivateActCtx(0, cookie);
        }
        if (dialog != NULL) {
            comboModule = ProcedureModule(GetDlgItem(dialog, 104));
            buttonModule = ProcedureModule(GetDlgItem(dialog, 101));
            listModule = ProcedureModule(GetDlgItem(dialog, 105));
        }
        Verdict(programLoadsItself ? VERDICT_INFO
                                   : PassIf(dialog != NULL && ComctlMajorVersion(comboModule) == 6 &&
                                            ComctlMajorVersion(buttonModule) == 6 &&
                                            ComctlMajorVersion(listModule) == 6 && comboModule != comctl5),
                "on-demand-dialog");
        Emit(" created="); EmitDecimal(dialog != NULL);
        Emit(" error="); EmitDecimal(dialog != NULL ? 0 : (LONG)error);
        Emit(" combo#-major="); EmitDecimal((LONG)ComctlMajorVersion(comboModule));
        Emit(" button#-major="); EmitDecimal((LONG)ComctlMajorVersion(buttonModule));
        Emit(" listview-major="); EmitDecimal((LONG)ComctlMajorVersion(listModule));
        if (programLoadsItself) Emit(" (Windows XP: the program loads 6.0 itself first)");
        Emit("\r\n");
        if (dialog != NULL) DestroyWindow(dialog);
    }

    /* outside the context the plain class is still Windows' own */
    outside = CreateWindowExW(0, comboBoxUpper, NULL, WS_POPUP_ | WS_VSCROLL_ | CBS_DROPDOWNLIST_,
                              0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    Verdict(PassIf(outside != NULL && ProcedureModule(outside) == user32), "outside-context");
    Emit(" created="); EmitDecimal(outside != NULL);
    Emit(" procedure-in-user32="); EmitDecimal(ProcedureModule(outside) == user32);
    Emit("\r\n");
    if (outside != NULL) DestroyWindow(outside);

    if (context != INVALID_HANDLE_VALUE) ReleaseActCtx(context);
    Emit(REPORT_PREFIX); Emit("RESULT pass="); EmitDecimal(g_passed); Emit(" fail="); EmitDecimal(g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}

#else
/* "module-context": the context the loader keeps for a module, read the way
   an isolation-aware DLL reads its own (kernel32's QueryActCtxW, found at run
   time as the Windows SDK's isolation-aware code finds it). */
static void ReportModuleContexts(BOOL have6)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR dllName[] = { 'V','C','L','S','D','L','L','.','D','L','L', 0 };
    static const BYTE notAModule[64];             /* data of this program: no module's base */
    PFN_QueryActCtxW query = (PFN_QueryActCtxW)GetProcAddress(GetModuleHandleW(kernel32Name), "QueryActCtxW");
    TEST_ACTCTX_BASIC_INFORMATION byModule, byAddress, ofProgram, referenced;
    TEST_ACTCTX_SECTION_KEYED_DATA record;
    WCHAR path[PATH_CAPACITY];
    SIZE_T written = 0;
    HMODULE dll = NULL;
    PFN_VClsDllCodeAddress codeAddress = NULL;
    BOOL moduleOk = FALSE, addressOk = FALSE, programOk = FALSE, invalidOk = FALSE, referenceOk = FALSE;
    BOOL buttonIs6 = FALSE;
    DWORD invalidError = 0;
    ULONG_PTR cookie = 0;
    int length, slash = -1, i;

    /* VCLSDLL.DLL from this program's own folder */
    length = (int)GetModuleFileNameW(NULL, path, PATH_CAPACITY);
    for (i = 0; i < length; i++) if (path[i] == '\\') slash = i;
    if (slash >= 0 && slash + 1 + 12 < PATH_CAPACITY) {
        for (i = 0; dllName[i] != 0; i++) path[slash + 1 + i] = dllName[i];
        path[slash + 1 + i] = 0;
        dll = LoadLibraryW(path);
    }
    if (dll != NULL) codeAddress = (PFN_VClsDllCodeAddress)GetProcAddress(dll, "VClsDllCodeAddress");

    byModule.hActCtx = byAddress.hActCtx = ofProgram.hActCtx = referenced.hActCtx = (HANDLE)1;
    if (query != NULL && dll != NULL && codeAddress != NULL) {
        moduleOk = query(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE_ | QUERY_ACTCTX_FLAG_NO_ADDREF_, (HANDLE)dll, NULL,
                         ACTIVATION_CONTEXT_BASIC_INFORMATION_, &byModule, sizeof(byModule), &written) &&
                   byModule.hActCtx != NULL;
        addressOk = query(QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS_ | QUERY_ACTCTX_FLAG_NO_ADDREF_,
                          (HANDLE)codeAddress(), NULL, ACTIVATION_CONTEXT_BASIC_INFORMATION_,
                          &byAddress, sizeof(byAddress), &written) &&
                    byAddress.hActCtx == byModule.hActCtx;
        if (moduleOk && ActivateActCtx(byModule.hActCtx, &cookie)) {
            static const WCHAR versionPrefix[] = { '6','.','0','.' };
            if (FindWindowClassRecord(kButton, &record)) {
                const TEST_WINDOW_CLASS_RECORD *data = (const TEST_WINDOW_CLASS_RECORD *)record.lpData;
                const WCHAR *versioned = (const WCHAR *)((const BYTE *)data + data->versionedNameOffset);
                buttonIs6 = data->versionedNameLength >= sizeof(versionPrefix) &&
                            versioned[0] == versionPrefix[0] && versioned[1] == versionPrefix[1] &&
                            versioned[2] == versionPrefix[2] && versioned[3] == versionPrefix[3];
            }
            DeactivateActCtx(0, cookie);
        }
        /* without NO_ADDREF: the same context, referenced for the caller */
        referenceOk = query(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE_, (HANDLE)dll, NULL,
                            ACTIVATION_CONTEXT_BASIC_INFORMATION_, &referenced, sizeof(referenced), &written) &&
                      referenced.hActCtx == byModule.hActCtx;
        if (referenced.hActCtx != NULL && referenced.hActCtx != (HANDLE)1) ReleaseActCtx(referenced.hActCtx);
    }
    if (query != NULL) {
        programOk = query(QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS_ | QUERY_ACTCTX_FLAG_NO_ADDREF_,
                          (HANDLE)(const void *)ReportModuleContexts, NULL, ACTIVATION_CONTEXT_BASIC_INFORMATION_,
                          &ofProgram, sizeof(ofProgram), &written) &&
                    ofProgram.hActCtx == NULL;
        invalidOk = !query(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE_ | QUERY_ACTCTX_FLAG_NO_ADDREF_,
                           (HANDLE)notAModule, NULL, ACTIVATION_CONTEXT_BASIC_INFORMATION_,
                           &referenced, sizeof(referenced), &written);
        invalidError = GetLastError();
        invalidOk = invalidOk && invalidError == ERROR_MOD_NOT_FOUND_;
    }
    if (have6)
        Verdict(PassIf(moduleOk && addressOk && buttonIs6 && referenceOk && programOk && invalidOk),
                "module-context");
    else
        Verdict(PassIf(programOk && invalidOk), "module-context");
    Emit(" dll="); EmitDecimal(dll != NULL);
    Emit(" by-module="); EmitDecimal(moduleOk);
    Emit(" by-address="); EmitDecimal(addressOk);
    Emit(" button-6.0="); EmitDecimal(buttonIs6);
    Emit(" referenced="); EmitDecimal(referenceOk);
    Emit(" program-none="); EmitDecimal(programOk);
    Emit(" not-a-module-error="); EmitDecimal((LONG)invalidError);
    Emit("\r\n");
    if (dll != NULL) FreeLibrary(dll);
}

void start(void)
{
    HMODULE comctl5 = GetModuleHandleW(kComctl32), comctl6 = NULL;
    HMODULE user32 = GetModuleHandleW(kUser32);
    TEST_INITCOMMONCONTROLSEX init;
    TEST_WNDCLASSEXW information;
    HANDLE context;
    ULONG_PTR cookie = 0;
    HWND parent, list6 = NULL, toolbar6 = NULL, button6 = NULL, list5, toolbar5, button5, dialog;
    BOOL have6;
    WCHAR name[64];
    int length, i;
    BYTE *bytes;

    Emit(REPORT_PREFIX); Emit("START\r\n");
    init.dwSize = sizeof(init);
    init.dwICC = ICC_LISTVIEW_CLASSES_ | ICC_BAR_CLASSES_;
    InitCommonControlsEx(&init);                                   /* Windows' own comctl32.dll */
    Verdict(PassIf(ComctlMajorVersion(comctl5) == 5), "version");
    Emit(" major="); EmitDecimal((LONG)ComctlMajorVersion(comctl5)); Emit("\r\n");

    context = BuildContext();

    if (context != INVALID_HANDLE_VALUE && ActivateActCtx(context, &cookie)) {
        comctl6 = LoadLibraryW(kComctl32);
        if (comctl6 != NULL) {
            PFN_InitCommonControlsEx init6 = (PFN_InitCommonControlsEx)GetProcAddress(comctl6, "InitCommonControlsEx");
            if (init6 != NULL) init6(&init);
        }
        DeactivateActCtx(0, cookie);
    }
    have6 = comctl6 != NULL && comctl6 != comctl5 && ComctlMajorVersion(comctl6) == 6;
    Verdict(have6 ? VERDICT_PASS : VERDICT_INFO, "context");
    Emit(" context="); EmitDecimal(context != INVALID_HANDLE_VALUE);
    Emit(" second-module="); EmitDecimal(comctl6 != NULL && comctl6 != comctl5);
    Emit(" major="); EmitDecimal((LONG)ComctlMajorVersion(comctl6));
    if (!have6) Emit(" (no Common Controls 6.0: the checks are shown, not judged)");
    Emit("\r\n");

    parent = MakeParent();
    if (context != INVALID_HANDLE_VALUE && ActivateActCtx(context, &cookie)) {
        list6 = MakeChild(parent, kListView, 0);
        toolbar6 = MakeChild(parent, kToolbar, 0);
        button6 = MakeChild(parent, kButton, 0);
        DeactivateActCtx(0, cookie);
    }
    Verdict(have6 ? PassIf(ProcedureModule(list6) == comctl6 && ProcedureModule(toolbar6) == comctl6 &&
                           ProcedureModule(button6) == comctl6) : VERDICT_INFO, "under-context");
    EmitModule("listview", ProcedureModule(list6), comctl6, comctl5);
    EmitModule("toolbar", ProcedureModule(toolbar6), comctl6, comctl5);
    EmitModule("button", ProcedureModule(button6), comctl6, comctl5);
    Emit("\r\n");

    list5 = MakeChild(parent, kListView, 0);
    toolbar5 = MakeChild(parent, kToolbar, 0);
    button5 = MakeChild(parent, kButton, 0);
    Verdict(PassIf(ProcedureModule(list5) == comctl5 && ProcedureModule(toolbar5) == comctl5 &&
                   ProcedureModule(button5) == user32), "outside-context");
    EmitModule("listview", ProcedureModule(list5), comctl6, comctl5);
    EmitModule("toolbar", ProcedureModule(toolbar5), comctl6, comctl5);
    EmitModule("button", ProcedureModule(button5), comctl6, comctl5);
    Emit("\r\n");

    length = list6 ? GetClassNameW(list6, name, 64) : 0;
    Verdict(have6 ? PassIf(length == 13 && SameWide(name, length, kListView)) : VERDICT_INFO, "classname");
    Emit(" name="); if (length > 0) EmitWide(name, length);
    Emit("\r\n");

    {
        int found = 0, foundAnsi = 0;
        HWND walk = NULL;
        while ((walk = FindWindowExW(parent, walk, kListView, NULL)) != NULL && found < 10) found++;
        walk = NULL;
        while ((walk = FindWindowExA(parent, walk, kListViewAnsi, NULL)) != NULL && foundAnsi < 10) foundAnsi++;
        Verdict(have6 ? PassIf(found == 2 && foundAnsi == 2) : VERDICT_INFO, "findwindow");
        Emit(" wide="); EmitDecimal(found); Emit(" ansi="); EmitDecimal(foundAnsi);
        Emit("\r\n");
    }

    dialog = NULL;
    if (context != INVALID_HANDLE_VALUE && ActivateActCtx(context, &cookie)) {
        dialog = CreateDialogIndirectParamW(GetModuleHandleW(NULL), BuildTemplate(), parent, DialogProcedure, 0);
        DeactivateActCtx(0, cookie);
    }
    ReportDialogControls("dialog-under-context", dialog, comctl6, comctl6, comctl6, comctl5, have6);
    if (dialog != NULL) DestroyWindow(dialog);
    dialog = CreateDialogIndirectParamW(GetModuleHandleW(NULL), BuildTemplate(), parent, DialogProcedure, 0);
    ReportDialogControls("dialog-outside-context", dialog, comctl5, user32, comctl6, comctl5, TRUE);
    if (dialog != NULL) DestroyWindow(dialog);

    /* 6.0 unloaded with its windows gone: its classes go with it */
    if (have6) {
        WCHAR modulePath[PATH_CAPACITY];
        BOOL classGone = FALSE, ownStays, reloaded = FALSE;
        HMODULE again = NULL;
        HWND list6Again = NULL;
        modulePath[0] = 0;
        GetModuleFileNameW(comctl6, modulePath, PATH_CAPACITY);
        DestroyWindow(list6); DestroyWindow(toolbar6); DestroyWindow(button6);
        FreeLibrary(comctl6);
        bytes = (BYTE *)&information;
        for (i = 0; i < (int)sizeof(information); i++) bytes[i] = 0;
        information.cbSize = sizeof(information);
        if (ActivateActCtx(context, &cookie)) {
            classGone = !GetClassInfoExW(NULL, kListView, &information);
            again = LoadLibraryW(kComctl32);
            if (again != NULL) {
                PFN_InitCommonControlsEx init6 = (PFN_InitCommonControlsEx)GetProcAddress(again, "InitCommonControlsEx");
                if (init6 != NULL) init6(&init);
                list6Again = MakeChild(parent, kListView, 0);
                reloaded = ProcedureModule(list6Again) == again && again != comctl5;
            }
            DeactivateActCtx(0, cookie);
        }
        information.cbSize = sizeof(information);
        ownStays = GetClassInfoExW(NULL, kListView, &information) &&
                   ModuleOf((const void *)information.lpfnWndProc) == comctl5;
        Verdict(PassIf(classGone && ownStays && reloaded), "unload");
        Emit(" class-gone="); EmitDecimal(classGone);
        Emit(" own-stays="); EmitDecimal(ownStays);
        Emit(" reloaded="); EmitDecimal(reloaded);
        Emit(" still-loaded="); EmitDecimal(GetModuleHandleW(modulePath) != NULL);
        Emit("\r\n");
        if (list6Again != NULL) DestroyWindow(list6Again);
    } else {
        Verdict(VERDICT_INFO, "unload");
        Emit("\r\n");
    }

    ReportModuleContexts(have6);

    DestroyWindow(list5); DestroyWindow(toolbar5); DestroyWindow(button5);
    DestroyWindow(parent);
    if (context != INVALID_HANDLE_VALUE) ReleaseActCtx(context);
    Emit(REPORT_PREFIX); Emit("RESULT pass="); EmitDecimal(g_passed); Emit(" fail="); EmitDecimal(g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
#endif /* VERSIONEDCLASS_LAZY */
#endif
