/*===========================================================================
  cc6test.c -- CC6TEST.EXE and CC5TEST.EXE: Windows XP's Common Controls 6.0
               for a program whose manifest asks for it, on Windows 2000
               (ExKernel's Side-by-Side, modules/exkernel/exsxs*.c, and the
               Common Controls 6.0 assembly the installer puts in the WinSxS
               store, tools/xp_winsxs_payload.py).

  WHAT IS TESTED
  --------------
  On Windows XP a program gets Common Controls 6.0 -- a comctl32.dll of its
  own in the side-by-side store, not the system folder's 5.82 -- when its
  manifest names Microsoft.Windows.Common-Controls 6.0.0.0; any other program
  keeps the system's comctl32.dll. The two are different implementations, and
  a program written against 6.0 meets 6.0's behaviour: its tree view draws
  its plus/minus buttons when it paints, where 5.8x asks the parent for its
  background brush (WM_CTLCOLOREDIT) already when it gets its font -- Adobe's
  ExtendScript Toolkit CS4 is not ready for that message then and stops.

  CC6TEST.EXE carries exactly the manifest such programs carry (resource 1,
  RT_MANIFEST: test/cc6test.manifest); CC5TEST.EXE is the same program built
  without it. One report line per check, "CC6TEST: ..." or "CC5TEST: ...":
    version           comctl32's DllGetVersion: 6.0 for CC6TEST, 5.8x for
                      CC5TEST;
    store             the loaded comctl32.dll: in <Windows>\WinSxS, in the
                      Common Controls 6.0 assembly's folder, for CC6TEST; in
                      the system folder for CC5TEST;
    syslink           InitCommonControlsEx(ICC_LINK_CLASS) and a SysLink
                      control, which only 6.0 has: both succeed for CC6TEST,
                      both are refused for CC5TEST;
    treeview-setfont  a tree view with buttons given its font right after it
                      was made: no WM_CTLCOLOREDIT / WM_CTLCOLORSTATIC to its
                      parent for CC6TEST; what 5.8x sends is shown (INFO) for
                      CC5TEST;
    treeview-paint    the same tree view with an item painted: its parent was
                      asked for the background brush, for CC6TEST (shown for
                      CC5TEST);
    classname         GetClassNameW of the tree view: "SysTreeView32", not a
                      versioned name;
    button-procedure  the window procedure of a "Button" window: in the loaded
                      comctl32.dll for CC6TEST (6.0 implements the user
                      controls for its programs), in user32.dll for CC5TEST.
  Windows XP SP3 gives the same answers to both programs (its 5.82 for
  CC5TEST).

  When the store holds no Common Controls 6.0 (a package built without the
  user's XP SP3 media), CC6TEST gets Windows 2000's comctl32.dll, as every
  program did before: its 6.0 checks are then reported as INFO, not failed --
  the system is as Windows 2000 has it.

  Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  The variant: CC6TEST (with the manifest) unless built without it.
---------------------------------------------------------------------------*/
#ifdef CC6TEST_WITHOUT_MANIFEST
#define REPORT_PREFIX       "CC5TEST: "
#define EXPECTS_COMMON_CONTROLS_6   FALSE
#else
#define REPORT_PREFIX       "CC6TEST: "
#define EXPECTS_COMMON_CONTROLS_6   TRUE
#endif

/*---------------------------------------------------------------------------
  Declarations (no SDK headers in this build).
---------------------------------------------------------------------------*/
typedef HANDLE HWND;
typedef HANDLE HMENU;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HBRUSH;
typedef HANDLE HGDIOBJ;
typedef LONG   LRESULT;
typedef UINT   WPARAM;
typedef WORD   ATOM;

typedef struct _TEST_DLLVERSIONINFO {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformID;
} TEST_DLLVERSIONINFO;

typedef struct _TEST_INITCOMMONCONTROLSEX {
    DWORD dwSize;
    DWORD dwICC;
} TEST_INITCOMMONCONTROLSEX;

typedef LRESULT (CALLBACK *TEST_WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct _TEST_WNDCLASSW {
    UINT         style;
    TEST_WNDPROC lpfnWndProc;
    int          cbClsExtra;
    int          cbWndExtra;
    HINSTANCE    hInstance;
    HICON        hIcon;
    HCURSOR      hCursor;
    HBRUSH       hbrBackground;
    LPCWSTR      lpszMenuName;
    LPCWSTR      lpszClassName;
} TEST_WNDCLASSW;

typedef struct _TEST_MSG {
    HWND   hwnd;
    UINT   message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD  time;
    LONG   x, y;
} TEST_MSG;

/* TVINSERTSTRUCTW with its TVITEMW (commctrl.h, x86 layout). */
typedef struct _TEST_TVITEMW {
    UINT    mask;
    PVOID   hItem;
    UINT    state;
    UINT    stateMask;
    LPWSTR  pszText;
    int     cchTextMax;
    int     iImage;
    int     iSelectedImage;
    int     cChildren;
    LPARAM  lParam;
} TEST_TVITEMW;

typedef struct _TEST_TVINSERTSTRUCTW {
    PVOID        hParent;
    PVOID        hInsertAfter;
    TEST_TVITEMW item;
    BYTE         reserved[8];          /* TVITEMEXW's extra fields: room enough */
} TEST_TVINSERTSTRUCTW;

__declspec(dllimport) BOOL    WINAPI InitCommonControlsEx(const TEST_INITCOMMONCONTROLSEX *);
__declspec(dllimport) ATOM    WINAPI RegisterClassW(const TEST_WNDCLASSW *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int,
                                                     HWND, HMENU, HINSTANCE, LPVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) LRESULT WINAPI SendMessageW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL    WINAPI ShowWindow(HWND, int);
__declspec(dllimport) BOOL    WINAPI UpdateWindow(HWND);
__declspec(dllimport) BOOL    WINAPI InvalidateRect(HWND, const void *, BOOL);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(TEST_MSG *, HWND, UINT, UINT, UINT);
__declspec(dllimport) BOOL    WINAPI TranslateMessage(const TEST_MSG *);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const TEST_MSG *);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, LPWSTR, int);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND, int);
__declspec(dllimport) HGDIOBJ WINAPI GetStockObject(int);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) UINT    WINAPI GetSystemWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) int     WINAPI CompareStringW(DWORD, DWORD, LPCWSTR, int, LPCWSTR, int);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);

typedef LONG (WINAPI *PFN_DllGetVersion)(TEST_DLLVERSIONINFO *);   /* returns an HRESULT */

#define ICC_TREEVIEW_CLASSES_   0x00000002UL
#define ICC_LINK_CLASS_         0x00008000UL
#define WS_CHILD_               0x40000000UL
#define WS_VISIBLE_             0x10000000UL
#define WS_POPUP_               0x80000000UL
#define WS_BORDER_              0x00800000UL
#define TVS_HASBUTTONS_         0x0001UL
#define TVS_HASLINES_           0x0002UL
#define TVS_LINESATROOT_        0x0004UL
#define TVM_INSERTITEMW_        0x1132
#define TVIF_TEXT_              0x0001
#define TVIF_CHILDREN_          0x0040
#define TVI_ROOT_               ((PVOID)(ULONG_PTR)0xFFFF0000UL)
#define TVI_LAST_               ((PVOID)(ULONG_PTR)0xFFFF0002UL)
#define WM_SETFONT_             0x0030
#define WM_CTLCOLOREDIT_        0x0133
#define WM_CTLCOLORSTATIC_      0x0138
#define WM_CREATE_              0x0001
#define DEFAULT_GUI_FONT_       17
#define GWL_WNDPROC_            (-4)
#define SW_SHOWNOACTIVATE_      4
#define PM_REMOVE_              0x0001
#define LOCALE_SYSTEM_DEFAULT_  0x0800
#define NORM_IGNORECASE_        0x00000001
#define CSTR_EQUAL_             2
#define PATH_CAPACITY           260     /* MAX_PATH: the store's deepest file fits */

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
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

/* A wide string as plain ASCII (the paths and names here are ASCII; any
   other character shows as '?'). */
static void EmitWide(const WCHAR *text)
{
    char piece[2] = { 0, 0 };
    while (*text != 0) {
        piece[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(piece);
        text++;
    }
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

static void EmitNamed(const char *name, LONG value) { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }

/* PASS / FAIL, or INFO where the check does not apply to this program or
   this system (counted neither way). */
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
  Where code and modules live.
---------------------------------------------------------------------------*/

/* The module an address lies in (its allocation base), or NULL. */
static HMODULE ModuleOf(const void *address)
{
    MEMORY_BASIC_INFORMATION information;
    if (VirtualQuery(address, &information, sizeof(information)) != sizeof(information)) return NULL;
    return (HMODULE)information.AllocationBase;
}

/* Does `path` start with `directory` followed by a backslash (compared as the
   system compares file names: case-insensitively, in any language)? */
static BOOL PathIsInside(const WCHAR *path, const WCHAR *directory)
{
    int directoryLength = 0, pathLength = 0;
    while (directory[directoryLength] != 0) directoryLength++;
    while (path[pathLength] != 0) pathLength++;
    if (directoryLength == 0 || pathLength <= directoryLength || path[directoryLength] != '\\') return FALSE;
    return CompareStringW(LOCALE_SYSTEM_DEFAULT_, NORM_IGNORECASE_, path, directoryLength,
                          directory, directoryLength) == CSTR_EQUAL_;
}

/* Does `text` contain `part` (ASCII case folded)? */
static BOOL ContainsAscii(const WCHAR *text, const char *part)
{
    for (; *text != 0; text++) {
        int i = 0;
        for (;;) {
            WCHAR a, b;
            if (part[i] == 0) return TRUE;
            a = text[i]; b = (WCHAR)(BYTE)part[i];
            if (a == 0) return FALSE;
            if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + 32);
            if (a != b) break;
            i++;
        }
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  The parent window: counts the background-brush requests its children send.
---------------------------------------------------------------------------*/
static const WCHAR kParentClass[] = { 'C','C','6','T','e','s','t','P','a','r','e','n','t', 0 };
static volatile LONG g_brushRequests;

static LRESULT CALLBACK ParentProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_CTLCOLOREDIT_ || message == WM_CTLCOLORSTATIC_) g_brushRequests++;
    return DefWindowProcW(window, message, wParam, lParam);
}

/* Let the window's pending messages (its paint) run. */
static void PumpMessages(HWND window)
{
    TEST_MSG message;
    int round;
    for (round = 0; round < 50; round++) {
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        if (window != NULL) UpdateWindow(window);
        Sleep(10);
    }
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static HMODULE g_comctl32;
static BOOL    g_haveCommonControls6;   /* the loaded comctl32 is 6.0 */

static void CheckVersion(void)
{
    static const WCHAR comctl32Name[] = { 'c','o','m','c','t','l','3','2','.','d','l','l', 0 };
    TEST_DLLVERSIONINFO version;
    PFN_DllGetVersion getVersion;
    version.cbSize = sizeof(version);
    version.dwMajorVersion = version.dwMinorVersion = version.dwBuildNumber = version.dwPlatformID = 0;
    g_comctl32 = GetModuleHandleW(comctl32Name);
    getVersion = g_comctl32 ? (PFN_DllGetVersion)GetProcAddress(g_comctl32, "DllGetVersion") : NULL;
    if (getVersion != NULL) getVersion(&version);
    g_haveCommonControls6 = version.dwMajorVersion == 6;

    if (EXPECTS_COMMON_CONTROLS_6)
        Verdict(g_haveCommonControls6 ? VERDICT_PASS : VERDICT_INFO, "version");
    else
        Verdict(PassIf(version.dwMajorVersion == 5), "version");
    EmitNamed("major", (LONG)version.dwMajorVersion);
    EmitNamed("minor", (LONG)version.dwMinorVersion);
    EmitNamed("build", (LONG)version.dwBuildNumber);
    if (EXPECTS_COMMON_CONTROLS_6 && !g_haveCommonControls6)
        Emit(" (no Common Controls 6.0 in the side-by-side store: the 6.0 checks are shown, not judged)");
    Emit("\r\n");
}

static void CheckStore(void)
{
    WCHAR modulePath[PATH_CAPACITY], systemDirectory[PATH_CAPACITY], windowsDirectory[PATH_CAPACITY];
    WCHAR storeDirectory[PATH_CAPACITY + 8];
    BOOL inSystem, inStore;
    int length;
    modulePath[0] = systemDirectory[0] = windowsDirectory[0] = 0;
    if (g_comctl32 != NULL) GetModuleFileNameW(g_comctl32, modulePath, PATH_CAPACITY);
    GetSystemDirectoryW(systemDirectory, PATH_CAPACITY);
    GetSystemWindowsDirectoryW(windowsDirectory, PATH_CAPACITY);
    /* <shared Windows directory>\WinSxS: the store, wherever Windows lives. */
    for (length = 0; windowsDirectory[length] != 0 && length < PATH_CAPACITY; length++)
        storeDirectory[length] = windowsDirectory[length];
    if (length > 0 && storeDirectory[length - 1] == '\\') length--;
    storeDirectory[length++] = '\\';
    storeDirectory[length++] = 'W'; storeDirectory[length++] = 'i'; storeDirectory[length++] = 'n';
    storeDirectory[length++] = 'S'; storeDirectory[length++] = 'x'; storeDirectory[length++] = 'S';
    storeDirectory[length] = 0;
    inSystem = PathIsInside(modulePath, systemDirectory);
    inStore = PathIsInside(modulePath, storeDirectory) && ContainsAscii(modulePath, "Common-Controls");

    if (EXPECTS_COMMON_CONTROLS_6)
        Verdict(g_haveCommonControls6 ? PassIf(inStore) : VERDICT_INFO, "store");
    else
        Verdict(PassIf(inSystem), "store");
    Emit(" comctl32=");
    EmitWide(modulePath);
    Emit("\r\n");
}

static void CheckSysLink(void)
{
    static const WCHAR linkClass[] = { 'S','y','s','L','i','n','k', 0 };
    static const WCHAR linkText[] = { '<','a','>','X','P','<','/','a','>', 0 };
    TEST_INITCOMMONCONTROLSEX init;
    BOOL initialized;
    HWND link;
    init.dwSize = sizeof(init);
    init.dwICC = ICC_LINK_CLASS_;
    initialized = InitCommonControlsEx(&init);
    link = CreateWindowExW(0, linkClass, linkText, WS_POPUP_, 0, 0, 40, 20, NULL, NULL,
                           GetModuleHandleW(NULL), NULL);
    if (EXPECTS_COMMON_CONTROLS_6)
        Verdict(g_haveCommonControls6 ? PassIf(initialized && link != NULL) : VERDICT_INFO, "syslink");
    else
        Verdict(PassIf(!initialized && link == NULL), "syslink");
    EmitNamed("initialized", initialized ? 1 : 0);
    EmitNamed("created", link != NULL ? 1 : 0);
    Emit("\r\n");
    if (link != NULL) DestroyWindow(link);
}

static void CheckTreeViewAndButton(void)
{
    static const WCHAR treeClass[] = { 'S','y','s','T','r','e','e','V','i','e','w','3','2', 0 };
    static const WCHAR buttonClass[] = { 'B','u','t','t','o','n', 0 };
    static const WCHAR itemText[] = { 'W','i','n','d','o','w','s',' ','2','0','0','0', 0 };
    static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
    TEST_WNDCLASSW parentClass;
    TEST_INITCOMMONCONTROLSEX init;
    TEST_TVINSERTSTRUCTW insert;
    WCHAR className[64];
    HWND parent, tree, button;
    LONG requestsAtFont, requestsAtPaint;
    HMODULE buttonModule;
    int nameLength;
    BYTE *bytes;
    DWORD i;

    init.dwSize = sizeof(init);
    init.dwICC = ICC_TREEVIEW_CLASSES_;
    InitCommonControlsEx(&init);

    bytes = (BYTE *)&parentClass;
    for (i = 0; i < sizeof(parentClass); i++) bytes[i] = 0;
    parentClass.lpfnWndProc = ParentProcedure;
    parentClass.hInstance = GetModuleHandleW(NULL);
    parentClass.lpszClassName = kParentClass;
    parentClass.hbrBackground = (HBRUSH)(ULONG_PTR)(5 + 1);     /* COLOR_WINDOW + 1 */
    RegisterClassW(&parentClass);
    parent = CreateWindowExW(0, kParentClass, kParentClass, WS_POPUP_ | WS_BORDER_, 0, 0, 200, 150, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    tree = parent ? CreateWindowExW(0, treeClass, NULL,
                                    WS_CHILD_ | WS_VISIBLE_ | TVS_HASBUTTONS_ | TVS_HASLINES_ | TVS_LINESATROOT_,
                                    0, 0, 200, 150, parent, NULL, GetModuleHandleW(NULL), NULL) : NULL;
    if (tree == NULL) {
        Verdict(VERDICT_FAIL, "treeview-setfont");
        Emit(" (no tree view was made)\r\n");
        if (parent != NULL) DestroyWindow(parent);
        return;
    }

    /* The font, right after the window was made -- what ScriptUI does. */
    g_brushRequests = 0;
    SendMessageW(tree, WM_SETFONT_, (WPARAM)GetStockObject(DEFAULT_GUI_FONT_), FALSE);
    requestsAtFont = g_brushRequests;
    if (EXPECTS_COMMON_CONTROLS_6)
        Verdict(g_haveCommonControls6 ? PassIf(requestsAtFont == 0) : VERDICT_INFO, "treeview-setfont");
    else
        Verdict(VERDICT_INFO, "treeview-setfont");
    EmitNamed("brush-requests", requestsAtFont);
    Emit("\r\n");

    /* An item with children (so that it has a button), then a paint. */
    bytes = (BYTE *)&insert;
    for (i = 0; i < sizeof(insert); i++) bytes[i] = 0;
    insert.hParent = TVI_ROOT_;
    insert.hInsertAfter = TVI_LAST_;
    insert.item.mask = TVIF_TEXT_ | TVIF_CHILDREN_;
    insert.item.pszText = (LPWSTR)itemText;
    insert.item.cChildren = 1;
    SendMessageW(tree, TVM_INSERTITEMW_, 0, (LPARAM)&insert);
    g_brushRequests = 0;
    ShowWindow(parent, SW_SHOWNOACTIVATE_);
    InvalidateRect(tree, NULL, TRUE);
    PumpMessages(tree);
    requestsAtPaint = g_brushRequests;
    if (EXPECTS_COMMON_CONTROLS_6)
        Verdict(g_haveCommonControls6 ? PassIf(requestsAtPaint > 0) : VERDICT_INFO, "treeview-paint");
    else
        Verdict(VERDICT_INFO, "treeview-paint");
    EmitNamed("brush-requests", requestsAtPaint);
    Emit("\r\n");

    /* The class name: Windows XP's GetClassName names the class as the
       program wrote it, never with the assembly's version. */
    nameLength = GetClassNameW(tree, className, 64);
    {
        BOOL same = nameLength == 13;
        for (i = 0; same && i < 13; i++) if (className[i] != treeClass[i]) same = FALSE;
        Verdict(PassIf(same), "classname");
        Emit(" name=");
        if (nameLength > 0) EmitWide(className);
        Emit("\r\n");
    }

    /* Whose "Button" this program's buttons are. */
    button = CreateWindowExW(0, buttonClass, buttonClass, WS_CHILD_, 0, 0, 60, 20, parent, NULL,
                             GetModuleHandleW(NULL), NULL);
    buttonModule = button ? ModuleOf((const void *)(ULONG_PTR)GetWindowLongW(button, GWL_WNDPROC_)) : NULL;
    if (EXPECTS_COMMON_CONTROLS_6)
        Verdict(g_haveCommonControls6 ? PassIf(buttonModule != NULL && buttonModule == g_comctl32) : VERDICT_INFO,
                "button-procedure");
    else
        Verdict(PassIf(buttonModule != NULL && buttonModule == GetModuleHandleW(user32Name)), "button-procedure");
    Emit(buttonModule == g_comctl32 ? " in=comctl32" :
         buttonModule == GetModuleHandleW(user32Name) ? " in=user32" : " in=other");
    Emit("\r\n");

    if (button != NULL) DestroyWindow(button);
    DestroyWindow(tree);
    DestroyWindow(parent);
}

void start(void)
{
    Emit(REPORT_PREFIX);
    Emit("START\r\n");
    CheckVersion();
    CheckStore();
    CheckSysLink();
    CheckTreeViewAndButton();
    Emit(REPORT_PREFIX);
    Emit("RESULT");
    EmitNamed("pass", g_passed);
    EmitNamed("fail", g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
