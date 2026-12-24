/*===========================================================================
  uxthemetest.c -- on-target test of uxtheme.dll in the Windows Classic
                   state: Windows XP SP3's own (with its Themes service
                   stopped) and ExWrapper's (ExUxTheme) on Windows 2000.

  ExUxTheme is Windows XP SP3's uxtheme as it runs with no visual style
  loaded (modules/exuxtheme/exuxtheme.c). This program asks the installed
  uxtheme.dll every question a program can ask it in that state and checks
  each answer against Windows XP's -- the same verdicts on Windows XP SP3
  once "net stop themes" has turned its visual style off:

    export     every named export of XP's uxtheme, and the ordinal-only #61
               (OpenThemeDataEx) and #43..#46 (the Classic* functions); the
               shared functions (GetThemeColor / GetThemeEnumValue /
               GetThemeInt, GetThemeFilename / GetThemeString) are one
               address; names XP does not export (OpenThemeDataEx by name,
               DrawThemeTextEx and later functions) are missing; the line
               names the file that answers;
    state      IsThemeActive / IsAppThemed FALSE with last error 0, the
               application's theme properties 3 by default and settable;
    open       OpenThemeData / #61 NULL with HRESULT_FROM_WIN32(ERROR_NOT_
               FOUND) and the window's theme property removed, E_HANDLE /
               E_POINTER for a dead window / no class list; CloseThemeData
               and GetWindowTheme;
    settings   SetWindowTheme's two window properties (atoms of the strings,
               "$" for an empty one) and its WM_THEMECHANGED(-1, 3);
               EnableThemeDialogTexture / IsThemeDialogTextureEnabled;
    parent     DrawThemeParentBackground: the parent's WM_ERASEBKGND and
               WM_PRINTCLIENT(PRF_CLIENT) with the child's DC and its
               viewport moved to the parent's coordinates, S_FALSE when the
               parent says it painted, the clip region put back;
    handles    the functions that take a theme handle: their argument checks
               (E_POINTER, a NULL DC, an empty rectangle's S_FALSE) and then
               E_HANDLE; DrawThemeIcon's E_HANDLE where Common Controls 6.0
               can be loaded (Windows XP, and Windows 2000 with the assembly
               in its store), E_FAIL on Windows 2000 without it
               (exuxtheme.c);
    sys        GetThemeSysColor / ColorBrush / Size / Bool / Font with no
               theme: the system's classic values; GetThemeSysInt / String
               E_HANDLE; the Classic* ordinals give user32's answers;
    name       GetCurrentThemeName: HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
    enable     EnableTheming(FALSE / TRUE) writes the user's ThemeActive
               choice ("1" only when a visual style is named in DllName);
               the user's settings are put back afterwards;
    doc        GetThemeDocumentationProperty on UXTTHEME.MSS (next to this
               program: a theme file built from test/uxthemetest_theme.rc) --
               properties from its string table and from its themes_ini
               text, a short buffer, a missing property, a missing file and a
               file that is not a theme.

  Results go to the console and to COM1, one "UXTHEME: PASS|FAIL <check>"
  line each, then "UXTHEME: RESULT pass=<n> fail=<m>". The exit code is the
  number of failures.
===========================================================================*/
#include "excore.h"

typedef LONG     HRESULT;
typedef HANDLE   HWND;
typedef HANDLE   HDC;
typedef HANDLE   HRGN;
typedef HANDLE   HKEY;
typedef HANDLE   HTHEME;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR LRESULT;
typedef WORD     ATOM;
typedef DWORD    COLORREF;
typedef LRESULT (CALLBACK *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);

typedef struct { LONG left, top, right, bottom; } TEST_RECT;
typedef struct { LONG x, y; } TEST_POINT;
typedef struct {
    UINT style; WNDPROC_ lpfnWndProc; int cbClsExtra, cbWndExtra; HINSTANCE hInstance;
    HANDLE hIcon, hCursor, hbrBackground; LPCWSTR lpszMenuName, lpszClassName;
} TEST_WNDCLASSW;
typedef struct {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
} TEST_LOGFONTW;
typedef struct {
    UINT cbSize; int iBorderWidth, iScrollWidth, iScrollHeight, iCaptionWidth, iCaptionHeight;
    TEST_LOGFONTW lfCaptionFont; int iSmCaptionWidth, iSmCaptionHeight; TEST_LOGFONTW lfSmCaptionFont;
    int iMenuWidth, iMenuHeight; TEST_LOGFONTW lfMenuFont, lfStatusFont, lfMessageFont;
} TEST_NONCLIENTMETRICSW;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) UINT    WINAPI GetAtomNameW(ATOM, LPWSTR, int);

__declspec(dllimport) ATOM    WINAPI RegisterClassW(const TEST_WNDCLASSW *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND,
                                                     HANDLE, HINSTANCE, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) HDC     WINAPI GetDC(HWND);
__declspec(dllimport) int     WINAPI ReleaseDC(HWND, HDC);
__declspec(dllimport) HANDLE  WINAPI GetPropW(HWND, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetPropW(HWND, LPCWSTR, HANDLE);
__declspec(dllimport) HANDLE  WINAPI RemovePropW(HWND, LPCWSTR);
__declspec(dllimport) COLORREF WINAPI GetSysColor(int);
__declspec(dllimport) HANDLE  WINAPI GetSysColorBrush(int);
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);
__declspec(dllimport) BOOL    WINAPI SystemParametersInfoW(UINT, UINT, PVOID, UINT);
__declspec(dllimport) BOOL    WINAPI AdjustWindowRectEx(TEST_RECT *, DWORD, BOOL, DWORD);

__declspec(dllimport) BOOL    WINAPI GetViewportOrgEx(HDC, TEST_POINT *);
__declspec(dllimport) BOOL    WINAPI SetViewportOrgEx(HDC, int, int, TEST_POINT *);
__declspec(dllimport) HRGN    WINAPI CreateRectRgn(int, int, int, int);
__declspec(dllimport) int     WINAPI GetClipRgn(HDC, HRGN);
__declspec(dllimport) int     WINAPI SelectClipRgn(HDC, HRGN);
__declspec(dllimport) int     WINAPI GetRgnBox(HRGN, TEST_RECT *);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HANDLE);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HKEY *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY);

#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define HKEY_CURRENT_USER_      ((HKEY)(ULONG_PTR)0x80000001UL)
#define KEY_READ_WRITE_         0x0002001FUL
#define REG_OPENED_EXISTING_    2UL
#define LAST_ERROR_MARK         0x5EEDUL

#define S_OK_                   0x00000000L
#define S_FALSE_                0x00000001L
#define E_POINTER_              ((HRESULT)0x80004003L)
#define E_FAIL_                 ((HRESULT)0x80004005L)
#define E_HANDLE_               ((HRESULT)0x80070006L)
#define E_INVALIDARG_           ((HRESULT)0x80070057L)
#define E_NOT_FOUND_            ((HRESULT)0x80070490L)    /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND)    */
#define E_BAD_FORMAT_           ((HRESULT)0x8007000BL)    /* HRESULT_FROM_WIN32(ERROR_BAD_FORMAT)   */
#define E_FILE_NOT_FOUND_       ((HRESULT)0x80070002L)    /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
#define E_INVALID_WINDOW_       ((HRESULT)0x80070578L)    /* HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) */

#define WM_ERASEBKGND_          0x0014u
#define WM_PRINTCLIENT_         0x0318u
#define WM_THEMECHANGED_        0x031Au
#define PRF_CLIENT_             0x00000004u
#define WS_CHILD_               0x40000000UL
#define WS_OVERLAPPEDWINDOW_    0x00CF0000UL
#define SPI_GETNONCLIENTMETRICS_ 0x0029u
#define SPI_GETICONTITLELOGFONT_ 0x001Fu
#define SPI_GETFLATMENU_        0x1022u

#define PROP_SUBIDLIST          ((LPCWSTR)(ULONG_PTR)0xA910)
#define PROP_SUBAPPNAME         ((LPCWSTR)(ULONG_PTR)0xA911)
#define PROP_THEME              ((LPCWSTR)(ULONG_PTR)0xA912)
#define PROP_PARENTBKGND        ((LPCWSTR)(ULONG_PTR)0xA916)
#define PROP_DLGTEXTURE         ((LPCWSTR)(ULONG_PTR)0xA917)

#define CHILD_X                 13
#define CHILD_Y                 17

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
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

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

/* One verdict line: "UXTHEME: PASS|FAIL <check>" -- the caller may add
   detail before ending the line with EndLine(). */
static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "UXTHEME: PASS " : "UXTHEME: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void EndLine(void)
{
    Emit("\r\n");
}

/* A verdict on an HRESULT and the last error together. */
static void CheckAnswer(const char *check, HRESULT result, HRESULT expected, DWORD lastError, DWORD expectedLastError)
{
    Verdict(result == expected && lastError == expectedLastError, check);
    Emit(" hr="); EmitHex((DWORD)result); Emit(" error="); EmitHex(lastError);
    EndLine();
}

static BOOL SameMemory(const void *a, const void *b, DWORD bytes)
{
    const BYTE *left = (const BYTE *)a, *right = (const BYTE *)b;
    DWORD i;
    for (i = 0; i < bytes; i++)
        if (left[i] != right[i]) return FALSE;
    return TRUE;
}

static BOOL SameText(const WCHAR *a, const WCHAR *b)
{
    for (; *a != 0 && *a == *b; a++, b++) {}
    return *a == *b;
}

static void FillMemoryWith(void *target, BYTE value, DWORD bytes)
{
    BYTE *out = (BYTE *)target;
    DWORD i;
    for (i = 0; i < bytes; i++) out[i] = value;
}

/*---------------------------------------------------------------------------
  The uxtheme functions, looked up by name (or ordinal) so a missing one is
  a failed check, not a program that cannot start.
---------------------------------------------------------------------------*/
typedef BOOL    (WINAPI *PFN_BOOL_VOID)(void);
typedef DWORD   (WINAPI *PFN_GetThemeAppProperties)(void);
typedef void    (WINAPI *PFN_SetThemeAppProperties)(DWORD);
typedef HTHEME  (WINAPI *PFN_OpenThemeData)(HWND, LPCWSTR);
typedef HTHEME  (WINAPI *PFN_OpenThemeDataEx)(HWND, LPCWSTR, DWORD);
typedef HRESULT (WINAPI *PFN_CloseThemeData)(HTHEME);
typedef HTHEME  (WINAPI *PFN_GetWindowTheme)(HWND);
typedef HRESULT (WINAPI *PFN_SetWindowTheme)(HWND, LPCWSTR, LPCWSTR);
typedef HRESULT (WINAPI *PFN_EnableThemeDialogTexture)(HWND, DWORD);
typedef BOOL    (WINAPI *PFN_IsThemeDialogTextureEnabled)(HWND);
typedef HRESULT (WINAPI *PFN_DrawThemeParentBackground)(HWND, HDC, TEST_RECT *);
typedef HRESULT (WINAPI *PFN_DrawThemeBackground)(HTHEME, HDC, int, int, const TEST_RECT *, const TEST_RECT *);
typedef HRESULT (WINAPI *PFN_DrawThemeText)(HTHEME, HDC, int, int, LPCWSTR, int, DWORD, DWORD, const TEST_RECT *);
typedef HRESULT (WINAPI *PFN_DrawThemeIcon)(HTHEME, HDC, int, int, const TEST_RECT *, HANDLE, int);
typedef HRESULT (WINAPI *PFN_GetThemeColor)(HTHEME, int, int, int, COLORREF *);
typedef HRESULT (WINAPI *PFN_GetThemeBackgroundRegion)(HTHEME, HDC, int, int, const TEST_RECT *, HRGN *);
typedef BOOL    (WINAPI *PFN_IsThemePartDefined)(HTHEME, int, int);
typedef HRESULT (WINAPI *PFN_GetThemeSysInt)(HTHEME, int, int *);
typedef HRESULT (WINAPI *PFN_GetThemeSysString)(HTHEME, int, LPWSTR, int);
typedef COLORREF (WINAPI *PFN_GetThemeSysColor)(HTHEME, int);
typedef HANDLE  (WINAPI *PFN_GetThemeSysColorBrush)(HTHEME, int);
typedef int     (WINAPI *PFN_GetThemeSysSize)(HTHEME, int);
typedef BOOL    (WINAPI *PFN_GetThemeSysBool)(HTHEME, int);
typedef HRESULT (WINAPI *PFN_GetThemeSysFont)(HTHEME, int, TEST_LOGFONTW *);
typedef HRESULT (WINAPI *PFN_GetCurrentThemeName)(LPWSTR, int, LPWSTR, int, LPWSTR, int);
typedef HRESULT (WINAPI *PFN_EnableTheming)(BOOL);
typedef HRESULT (WINAPI *PFN_GetThemeDocumentationProperty)(LPCWSTR, LPCWSTR, LPWSTR, int);
typedef int     (WINAPI *PFN_ClassicGetSystemMetrics)(int);
typedef BOOL    (WINAPI *PFN_ClassicSystemParametersInfoW)(UINT, UINT, PVOID, UINT);
typedef BOOL    (WINAPI *PFN_ClassicAdjustWindowRectEx)(TEST_RECT *, DWORD, BOOL, DWORD);
typedef void    (WINAPI *PFN_RtlGetNtVersionNumbers)(DWORD *, DWORD *, DWORD *);

static HMODULE g_uxtheme;

static FARPROC Uxtheme(const char *name)
{
    return GetProcAddress(g_uxtheme, name);
}

static FARPROC UxthemeOrdinal(WORD ordinal)
{
    return GetProcAddress(g_uxtheme, (LPCSTR)(ULONG_PTR)ordinal);
}

/*---------------------------------------------------------------------------
  The windows: a hidden parent with a child at (CHILD_X, CHILD_Y) in its
  client area. The parent records the background messages
  DrawThemeParentBackground sends it, the child the WM_THEMECHANGED
  SetWindowTheme sends it.
---------------------------------------------------------------------------*/
static HWND       g_parent, g_child, g_deadWindow;
static HDC        g_eraseDc, g_printDc;
static DWORD      g_eraseCount, g_printCount, g_printFlags;
static TEST_POINT g_eraseOrigin, g_printOrigin;
static BOOL       g_parentClaimsPainting;
static DWORD      g_themeChangedCount;
static WPARAM     g_themeChangedWParam;
static LPARAM     g_themeChangedLParam;

static LRESULT CALLBACK ParentProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_ERASEBKGND_) {
        g_eraseCount++;
        g_eraseDc = (HDC)wParam;
        GetViewportOrgEx((HDC)wParam, &g_eraseOrigin);
        return 1;
    }
    if (message == WM_PRINTCLIENT_) {
        g_printCount++;
        g_printDc = (HDC)wParam;
        g_printFlags = (DWORD)lParam;
        GetViewportOrgEx((HDC)wParam, &g_printOrigin);
        if (g_parentClaimsPainting)
            SetPropW(window, PROP_PARENTBKGND, (HANDLE)(ULONG_PTR)2);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static LRESULT CALLBACK ChildProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_THEMECHANGED_) {
        g_themeChangedCount++;
        g_themeChangedWParam = wParam;
        g_themeChangedLParam = lParam;
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static BOOL CreateTestWindows(void)
{
    static const WCHAR parentClass[] = { 'U','x','t','T','e','s','t','P','a','r','e','n','t', 0 };
    static const WCHAR childClass[] = { 'U','x','t','T','e','s','t','C','h','i','l','d', 0 };
    TEST_WNDCLASSW windowClass;
    HINSTANCE instance = GetModuleHandleW(NULL);
    FillMemoryWith(&windowClass, 0, sizeof(windowClass));
    windowClass.lpfnWndProc = ParentProcedure;
    windowClass.hInstance = instance;
    windowClass.lpszClassName = parentClass;
    RegisterClassW(&windowClass);
    windowClass.lpfnWndProc = ChildProcedure;
    windowClass.lpszClassName = childClass;
    RegisterClassW(&windowClass);
    g_parent = CreateWindowExW(0, parentClass, parentClass, WS_OVERLAPPEDWINDOW_, 0, 0, 300, 200, NULL, NULL,
                               instance, NULL);
    g_child = CreateWindowExW(0, childClass, childClass, WS_CHILD_, CHILD_X, CHILD_Y, 80, 24, g_parent, NULL,
                              instance, NULL);
    g_deadWindow = CreateWindowExW(0, childClass, childClass, 0, 0, 0, 10, 10, NULL, NULL, instance, NULL);
    DestroyWindow(g_deadWindow);           /* a handle that no longer names a window */
    return g_parent != NULL && g_child != NULL;
}

/*---------------------------------------------------------------------------
  export
---------------------------------------------------------------------------*/
static const char *const kNamedExports[] = {
    "CloseThemeData", "DrawThemeBackground", "DrawThemeEdge", "DrawThemeIcon", "DrawThemeParentBackground",
    "DrawThemeText", "EnableThemeDialogTexture", "EnableTheming", "GetCurrentThemeName", "DrawThemeBackgroundEx",
    "GetThemeAppProperties", "GetThemeBackgroundContentRect", "GetThemeBackgroundExtent",
    "GetThemeBackgroundRegion", "GetThemeBool", "GetThemeColor", "GetThemeDocumentationProperty",
    "GetThemeEnumValue", "GetThemeFilename", "GetThemeFont", "GetThemeInt", "GetThemeIntList", "GetThemeMargins",
    "GetThemeMetric", "GetThemePartSize", "GetThemePosition", "GetThemePropertyOrigin", "GetThemeRect",
    "GetThemeString", "GetThemeSysBool", "GetThemeSysColor", "GetThemeSysColorBrush", "GetThemeSysFont",
    "GetThemeSysInt", "GetThemeSysSize", "GetThemeSysString", "GetThemeTextExtent", "GetThemeTextMetrics",
    "GetWindowTheme", "HitTestThemeBackground", "IsAppThemed", "IsThemeActive",
    "IsThemeBackgroundPartiallyTransparent", "IsThemeDialogTextureEnabled", "IsThemePartDefined",
    "OpenThemeData", "SetThemeAppProperties", "SetWindowTheme" };
static const char *const kNotWindowsXpExports[] = {
    "OpenThemeDataEx", "DrawThemeTextEx", "BeginPanningFeedback", "UpdatePanningFeedback", "EndPanningFeedback",
    "BufferedPaintInit", "IsCompositionActive", "GetThemeTransitionDuration" };

static void CheckExports(void)
{
    static const WORD ordinalOnly[] = { 43, 44, 45, 46, 61 };
    WCHAR path[260];
    DWORD missing = 0, unexpected = 0, i;
    for (i = 0; i < sizeof(kNamedExports) / sizeof(kNamedExports[0]); i++)
        if (Uxtheme(kNamedExports[i]) == NULL) {
            if (missing == 0) { Emit("UXTHEME: missing "); }
            Emit(kNamedExports[i]); Emit(" ");
            missing++;
        }
    if (missing != 0) EndLine();
    for (i = 0; i < sizeof(ordinalOnly) / sizeof(ordinalOnly[0]); i++)
        if (UxthemeOrdinal(ordinalOnly[i]) == NULL) missing++;
    for (i = 0; i < sizeof(kNotWindowsXpExports) / sizeof(kNotWindowsXpExports[0]); i++)
        if (Uxtheme(kNotWindowsXpExports[i]) != NULL) {
            Emit("UXTHEME: not XP's but exported: "); Emit(kNotWindowsXpExports[i]); EndLine();
            unexpected++;
        }
    path[0] = 0;
    GetModuleFileNameW(g_uxtheme, path, 260);
    Verdict(missing == 0 && unexpected == 0, "export");
    Emit(" missing="); EmitDecimal(missing); Emit(" unexpected="); EmitDecimal(unexpected);
    Emit(" from "); EmitWide(path); EndLine();
    Verdict(Uxtheme("GetThemeColor") == Uxtheme("GetThemeInt") && Uxtheme("GetThemeColor") == Uxtheme("GetThemeEnumValue") &&
            Uxtheme("GetThemeFilename") == Uxtheme("GetThemeString") && UxthemeOrdinal(92) == Uxtheme("OpenThemeData"),
            "export-shared-functions");
    EndLine();
}

/*---------------------------------------------------------------------------
  state
---------------------------------------------------------------------------*/
static void CheckState(void)
{
    PFN_BOOL_VOID isThemeActive = (PFN_BOOL_VOID)Uxtheme("IsThemeActive");
    PFN_BOOL_VOID isAppThemed = (PFN_BOOL_VOID)Uxtheme("IsAppThemed");
    PFN_GetThemeAppProperties getProperties = (PFN_GetThemeAppProperties)Uxtheme("GetThemeAppProperties");
    PFN_SetThemeAppProperties setProperties = (PFN_SetThemeAppProperties)Uxtheme("SetThemeAppProperties");
    BOOL answer;
    DWORD flags, error;
    if (isThemeActive == NULL || isAppThemed == NULL || getProperties == NULL || setProperties == NULL) return;

    SetLastError(LAST_ERROR_MARK);
    answer = isThemeActive();
    error = GetLastError();
    Verdict(!answer && error == 0, "state-theme-active"); Emit(" answer="); EmitDecimal((DWORD)answer);
    Emit(" error="); EmitHex(error); EndLine();
    SetLastError(LAST_ERROR_MARK);
    answer = isAppThemed();
    error = GetLastError();
    Verdict(!answer && error == 0, "state-app-themed"); Emit(" answer="); EmitDecimal((DWORD)answer);
    Emit(" error="); EmitHex(error); EndLine();
    SetLastError(LAST_ERROR_MARK);
    flags = getProperties();
    error = GetLastError();
    Verdict(flags == 3 && error == 0, "state-app-properties-default"); Emit(" flags="); EmitDecimal(flags); EndLine();
    SetLastError(LAST_ERROR_MARK);
    setProperties(1);
    error = GetLastError();
    flags = getProperties();
    Verdict(flags == 1 && error == 0, "state-app-properties-set"); Emit(" flags="); EmitDecimal(flags); EndLine();
    setProperties(3);
}

/*---------------------------------------------------------------------------
  open
---------------------------------------------------------------------------*/
static void CheckOpen(void)
{
    static const WCHAR button[] = { 'B','u','t','t','o','n', 0 };
    PFN_OpenThemeData openThemeData = (PFN_OpenThemeData)Uxtheme("OpenThemeData");
    PFN_OpenThemeDataEx openThemeDataEx = (PFN_OpenThemeDataEx)UxthemeOrdinal(61);
    PFN_CloseThemeData closeThemeData = (PFN_CloseThemeData)Uxtheme("CloseThemeData");
    PFN_GetWindowTheme getWindowTheme = (PFN_GetWindowTheme)Uxtheme("GetWindowTheme");
    HTHEME theme;
    DWORD error;
    if (openThemeData == NULL || openThemeDataEx == NULL || closeThemeData == NULL || getWindowTheme == NULL) return;

    SetPropW(g_child, PROP_THEME, (HANDLE)(ULONG_PTR)0x00010001);  /* as if a handle had been given before */
    SetLastError(LAST_ERROR_MARK);
    theme = openThemeData(g_child, button);
    error = GetLastError();
    Verdict(theme == NULL && error == (DWORD)E_NOT_FOUND_ && GetPropW(g_child, PROP_THEME) == NULL, "open-window");
    Emit(" theme="); EmitHex((DWORD)(ULONG_PTR)theme); Emit(" error="); EmitHex(error); EndLine();

    SetLastError(LAST_ERROR_MARK);
    theme = openThemeData(NULL, button);
    CheckAnswer("open-no-window", (HRESULT)(ULONG_PTR)theme, 0, GetLastError(), (DWORD)E_NOT_FOUND_);
    SetLastError(LAST_ERROR_MARK);
    theme = openThemeData(g_deadWindow, button);
    CheckAnswer("open-dead-window", (HRESULT)(ULONG_PTR)theme, 0, GetLastError(), (DWORD)E_HANDLE_);
    SetLastError(LAST_ERROR_MARK);
    theme = openThemeData(g_child, NULL);
    CheckAnswer("open-no-class-list", (HRESULT)(ULONG_PTR)theme, 0, GetLastError(), (DWORD)E_POINTER_);
    SetLastError(LAST_ERROR_MARK);
    theme = openThemeDataEx(g_child, button, 2);
    CheckAnswer("open-ex-61", (HRESULT)(ULONG_PTR)theme, 0, GetLastError(), (DWORD)E_NOT_FOUND_);
    SetLastError(LAST_ERROR_MARK);
    theme = openThemeDataEx(g_deadWindow, button, 0);
    CheckAnswer("open-ex-61-dead-window", (HRESULT)(ULONG_PTR)theme, 0, GetLastError(), (DWORD)E_HANDLE_);

    SetLastError(LAST_ERROR_MARK);
    CheckAnswer("close-null", closeThemeData(NULL), E_HANDLE_, GetLastError(), LAST_ERROR_MARK);
    SetLastError(LAST_ERROR_MARK);
    CheckAnswer("close-unknown", closeThemeData((HTHEME)(ULONG_PTR)0x00010001), E_HANDLE_, GetLastError(),
                LAST_ERROR_MARK);
    SetLastError(LAST_ERROR_MARK);
    theme = getWindowTheme(g_child);
    CheckAnswer("window-theme", (HRESULT)(ULONG_PTR)theme, 0, GetLastError(), LAST_ERROR_MARK);
    SetLastError(LAST_ERROR_MARK);
    theme = getWindowTheme(g_deadWindow);
    CheckAnswer("window-theme-dead", (HRESULT)(ULONG_PTR)theme, 0, GetLastError(), (DWORD)E_HANDLE_);
}

/*---------------------------------------------------------------------------
  settings
---------------------------------------------------------------------------*/
static BOOL PropertyAtomNamed(HWND window, LPCWSTR property, const WCHAR *expected)
{
    WCHAR name[64];
    ATOM atom = (ATOM)(ULONG_PTR)GetPropW(window, property);
    if (atom == 0) return FALSE;
    name[0] = 0;
    if (GetAtomNameW(atom, name, 64) == 0) return FALSE;
    return SameText(name, expected);
}

static void CheckSettings(void)
{
    static const WCHAR explorer[] = { 'E','x','p','l','o','r','e','r', 0 };
    static const WCHAR empty[] = { 0 };
    static const WCHAR noThemeMark[] = { '$', 0 };
    PFN_SetWindowTheme setWindowTheme = (PFN_SetWindowTheme)Uxtheme("SetWindowTheme");
    PFN_EnableThemeDialogTexture enableTexture = (PFN_EnableThemeDialogTexture)Uxtheme("EnableThemeDialogTexture");
    PFN_IsThemeDialogTextureEnabled textureEnabled =
        (PFN_IsThemeDialogTextureEnabled)Uxtheme("IsThemeDialogTextureEnabled");
    HRESULT result;
    BOOL enabled;
    DWORD error;
    if (setWindowTheme == NULL || enableTexture == NULL || textureEnabled == NULL) return;

    g_themeChangedCount = 0;
    result = setWindowTheme(g_child, explorer, empty);
    Verdict(result == S_OK_ && PropertyAtomNamed(g_child, PROP_SUBAPPNAME, explorer) &&
            PropertyAtomNamed(g_child, PROP_SUBIDLIST, noThemeMark) && g_themeChangedCount == 1 &&
            g_themeChangedWParam == (WPARAM)-1 && g_themeChangedLParam == 3, "settings-window-theme");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" themechanged="); EmitDecimal(g_themeChangedCount);
    Emit("/"); EmitHex((DWORD)g_themeChangedWParam); Emit("/"); EmitDecimal((DWORD)g_themeChangedLParam); EndLine();
    result = setWindowTheme(g_child, NULL, NULL);
    Verdict(result == S_OK_ && GetPropW(g_child, PROP_SUBAPPNAME) == NULL && GetPropW(g_child, PROP_SUBIDLIST) == NULL &&
            g_themeChangedCount == 2, "settings-window-theme-cleared");
    Emit(" hr="); EmitHex((DWORD)result); EndLine();
    CheckAnswer("settings-window-theme-dead", setWindowTheme(g_deadWindow, explorer, NULL), E_HANDLE_, 0, 0);
    CheckAnswer("settings-window-theme-bad-string", setWindowTheme(g_child, (LPCWSTR)(ULONG_PTR)1, NULL), E_POINTER_,
                0, 0);

    result = enableTexture(g_child, 2);                          /* ETDT_ENABLE */
    SetLastError(LAST_ERROR_MARK);
    enabled = textureEnabled(g_child);
    error = GetLastError();
    Verdict(result == S_OK_ && enabled && error == 0 && GetPropW(g_child, PROP_DLGTEXTURE) == (HANDLE)2,
            "settings-dialog-texture-enable");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" flags="); EmitDecimal((DWORD)(ULONG_PTR)GetPropW(g_child, PROP_DLGTEXTURE));
    EndLine();
    result = enableTexture(g_child, 4);                          /* ETDT_USETABTEXTURE */
    Verdict(result == S_OK_ && GetPropW(g_child, PROP_DLGTEXTURE) == (HANDLE)6, "settings-dialog-texture-tab");
    EndLine();
    result = enableTexture(g_child, 1 | 2);                      /* ETDT_DISABLE wins */
    enabled = textureEnabled(g_child);
    Verdict(result == S_OK_ && !enabled && GetPropW(g_child, PROP_DLGTEXTURE) == NULL, "settings-dialog-texture-disable");
    EndLine();
    CheckAnswer("settings-dialog-texture-dead", enableTexture(g_deadWindow, 2), E_INVALID_WINDOW_, 0, 0);
}

/*---------------------------------------------------------------------------
  parent
---------------------------------------------------------------------------*/
static void CheckParentBackground(void)
{
    PFN_DrawThemeParentBackground drawParent = (PFN_DrawThemeParentBackground)Uxtheme("DrawThemeParentBackground");
    HDC dc;
    HRESULT result;
    TEST_POINT origin;
    TEST_RECT area = { 5, 5, 30, 15 }, box;
    HRGN clip, readBack;
    int clipState;
    if (drawParent == NULL) return;
    dc = GetDC(g_child);

    g_eraseCount = g_printCount = 0;
    g_parentClaimsPainting = FALSE;
    result = drawParent(g_child, dc, NULL);
    GetViewportOrgEx(dc, &origin);
    Verdict(result == S_OK_ && g_eraseCount == 1 && g_printCount == 1 && g_eraseDc == dc && g_printDc == dc &&
            g_printFlags == PRF_CLIENT_ && g_eraseOrigin.x == -CHILD_X && g_eraseOrigin.y == -CHILD_Y &&
            g_printOrigin.x == -CHILD_X && g_printOrigin.y == -CHILD_Y && origin.x == 0 && origin.y == 0 &&
            GetPropW(g_parent, PROP_PARENTBKGND) == NULL, "parent-background");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" messages="); EmitDecimal(g_eraseCount); Emit("+"); EmitDecimal(g_printCount);
    Emit(" origin="); EmitDecimal((DWORD)-g_eraseOrigin.x); Emit(","); EmitDecimal((DWORD)-g_eraseOrigin.y); EndLine();

    g_parentClaimsPainting = TRUE;
    result = drawParent(g_child, dc, NULL);
    g_parentClaimsPainting = FALSE;
    Verdict(result == S_FALSE_ && GetPropW(g_parent, PROP_PARENTBKGND) == NULL, "parent-background-painted");
    Emit(" hr="); EmitHex((DWORD)result); EndLine();

    clip = CreateRectRgn(2, 2, 50, 20);
    SelectClipRgn(dc, clip);
    result = drawParent(g_child, dc, &area);
    readBack = CreateRectRgn(0, 0, 1, 1);
    clipState = GetClipRgn(dc, readBack);
    GetRgnBox(readBack, &box);
    Verdict(result == S_OK_ && clipState == 1 && box.left == 2 && box.top == 2 && box.right == 50 && box.bottom == 20,
            "parent-background-clip-kept");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" clip="); EmitDecimal((DWORD)clipState); EndLine();
    SelectClipRgn(dc, NULL);
    result = drawParent(g_child, dc, &area);
    clipState = GetClipRgn(dc, readBack);
    Verdict(result == S_OK_ && clipState == 0, "parent-background-no-clip-kept");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" clip="); EmitDecimal((DWORD)clipState); EndLine();
    DeleteObject(clip);
    DeleteObject(readBack);

    CheckAnswer("parent-background-dead-window", drawParent(g_deadWindow, dc, NULL), E_HANDLE_, 0, 0);
    CheckAnswer("parent-background-no-dc", drawParent(g_child, NULL, NULL), E_HANDLE_, 0, 0);
    CheckAnswer("parent-background-bad-rect", drawParent(g_child, dc, (TEST_RECT *)(ULONG_PTR)4), E_POINTER_, 0, 0);
    ReleaseDC(g_child, dc);
}

/*---------------------------------------------------------------------------
  handles
---------------------------------------------------------------------------*/
static BOOL RunningOnWindowsXp(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    PFN_RtlGetNtVersionNumbers versionNumbers =
        (PFN_RtlGetNtVersionNumbers)GetProcAddress(GetModuleHandleW(ntdllName), "RtlGetNtVersionNumbers");
    DWORD major = 0, minor = 0, build = 0;
    if (versionNumbers == NULL) return FALSE;
    versionNumbers(&major, &minor, &build);
    return major == 5 && minor == 1;
}

/* TRUE when Common Controls 6.0 can be loaded the way uxtheme.dll loads it:
   through an activation context made from uxtheme's own manifest (resource 1
   of ExWrapper's uxtheme.dll, which asks for Microsoft.Windows.Common-
   Controls 6.0), in which comctl32.dll then has DrawShadowText -- 6.0's,
   which 5.81 lacks. Windows XP always can; Windows 2000 can once the
   assembly is in its side-by-side store (from the user's XP media). */
typedef struct TEST_ACTCTXW {
    ULONG cbSize; DWORD dwFlags; LPCWSTR lpSource; USHORT wProcessorArchitecture; WORD wLangId;
    LPCWSTR lpAssemblyDirectory; LPCWSTR lpResourceName; LPCWSTR lpApplicationName; HMODULE hModule;
} TEST_ACTCTXW;
typedef HANDLE (WINAPI *PFN_CreateActCtxW)(const TEST_ACTCTXW *);
typedef BOOL   (WINAPI *PFN_ActivateActCtx)(HANDLE, ULONG_PTR *);
typedef BOOL   (WINAPI *PFN_DeactivateActCtx)(DWORD, ULONG_PTR);
typedef VOID   (WINAPI *PFN_ReleaseActCtx)(HANDLE);
#define TEST_ACTCTX_FLAG_RESOURCE_NAME_VALID  0x00000008UL
#define TEST_INVALID_HANDLE                   ((HANDLE)(LONG_PTR)-1)

static BOOL CommonControls6CanLoad(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR commonControlsName[] = { 'c','o','m','c','t','l','3','2','.','d','l','l', 0 };
    HMODULE kernel32 = GetModuleHandleW(kernel32Name), commonControls;
    PFN_CreateActCtxW createContext = (PFN_CreateActCtxW)GetProcAddress(kernel32, "CreateActCtxW");
    PFN_ActivateActCtx activateContext = (PFN_ActivateActCtx)GetProcAddress(kernel32, "ActivateActCtx");
    PFN_DeactivateActCtx deactivateContext = (PFN_DeactivateActCtx)GetProcAddress(kernel32, "DeactivateActCtx");
    PFN_ReleaseActCtx releaseContext = (PFN_ReleaseActCtx)GetProcAddress(kernel32, "ReleaseActCtx");
    WCHAR uxthemePath[MAX_PATH];
    TEST_ACTCTXW request;
    HANDLE context;
    ULONG_PTR cookie = 0;
    BOOL canLoad = FALSE;
    BYTE *requestBytes = (BYTE *)&request;
    ULONG i;

    if (createContext == NULL || activateContext == NULL || deactivateContext == NULL || releaseContext == NULL ||
        GetModuleFileNameW(g_uxtheme, uxthemePath, MAX_PATH) == 0)
        return FALSE;
    for (i = 0; i < sizeof(request); i++) requestBytes[i] = 0;
    request.cbSize = sizeof(request);
    request.dwFlags = TEST_ACTCTX_FLAG_RESOURCE_NAME_VALID;
    request.lpSource = uxthemePath;
    request.lpResourceName = (LPCWSTR)(ULONG_PTR)1;
    context = createContext(&request);
    if (context == TEST_INVALID_HANDLE) return FALSE;
    if (activateContext(context, &cookie)) {
        commonControls = LoadLibraryW(commonControlsName);
        canLoad = commonControls != NULL && GetProcAddress(commonControls, "DrawShadowText") != NULL;
        deactivateContext(0, cookie);
    }
    releaseContext(context);
    return canLoad;
}

static void CheckHandles(void)
{
    static const WCHAR text[] = { 'x', 0 };
    PFN_DrawThemeBackground drawBackground = (PFN_DrawThemeBackground)Uxtheme("DrawThemeBackground");
    PFN_DrawThemeText drawText = (PFN_DrawThemeText)Uxtheme("DrawThemeText");
    PFN_DrawThemeIcon drawIcon = (PFN_DrawThemeIcon)Uxtheme("DrawThemeIcon");
    PFN_GetThemeColor getColor = (PFN_GetThemeColor)Uxtheme("GetThemeColor");
    PFN_GetThemeBackgroundRegion getRegion = (PFN_GetThemeBackgroundRegion)Uxtheme("GetThemeBackgroundRegion");
    PFN_IsThemePartDefined partDefined = (PFN_IsThemePartDefined)Uxtheme("IsThemePartDefined");
    TEST_RECT rect = { 0, 0, 16, 16 }, empty = { 4, 4, 4, 9 };
    COLORREF color = 0x00ABCDEF;
    HRGN region = (HRGN)(ULONG_PTR)0x1234;
    HDC dc;
    BOOL defined;
    DWORD error;
    HRESULT result, expectedIconAnswer;
    if (drawBackground == NULL || drawText == NULL || drawIcon == NULL || getColor == NULL || getRegion == NULL ||
        partDefined == NULL) return;
    dc = GetDC(g_child);

    CheckAnswer("handle-draw-background", drawBackground(NULL, dc, 1, 1, &rect, NULL), E_HANDLE_, 0, 0);
    CheckAnswer("handle-draw-text-no-dc", drawText(NULL, NULL, 1, 1, text, -1, 0, 0, &rect), E_HANDLE_, 0, 0);
    CheckAnswer("handle-draw-text-no-rect", drawText(NULL, dc, 1, 1, text, -1, 0, 0, NULL), E_POINTER_, 0, 0);
    CheckAnswer("handle-draw-text", drawText(NULL, dc, 1, 1, text, -1, 0, 0, &rect), E_HANDLE_, 0, 0);
    CheckAnswer("handle-color-no-output", getColor(NULL, 1, 1, 3801, NULL), E_POINTER_, 0, 0);
    /* Each call is made before its outputs are looked at (an argument list
       has no evaluation order). */
    result = getColor(NULL, 1, 1, 3801, &color);
    CheckAnswer("handle-color", result, E_HANDLE_, color, 0x00ABCDEF);           /* the colour untouched */
    result = getRegion(NULL, dc, 1, 1, &empty, &region);
    CheckAnswer("handle-region-empty", result, S_FALSE_, (DWORD)(ULONG_PTR)region, 0);   /* no region */
    CheckAnswer("handle-region", getRegion(NULL, dc, 1, 1, &rect, &region), E_HANDLE_, 0, 0);
    SetLastError(LAST_ERROR_MARK);
    defined = partDefined(NULL, 1, 0);
    error = GetLastError();
    CheckAnswer("handle-part-defined", (HRESULT)defined, 0, error, (DWORD)E_HANDLE_);
    /* XP draws theme icons with Common Controls 6.0 and checks it can load
       them before the handle: where 6.0 cannot be loaded -- Windows 2000
       without the assembly in its store, 5.81 only -- that check fails. */
    expectedIconAnswer = (RunningOnWindowsXp() || CommonControls6CanLoad()) ? E_HANDLE_ : E_FAIL_;
    CheckAnswer("handle-draw-icon", drawIcon(NULL, dc, 1, 1, &rect, (HANDLE)(ULONG_PTR)1, 0), expectedIconAnswer, 0, 0);
    CheckAnswer("handle-draw-icon-no-list", drawIcon(NULL, dc, 1, 1, &rect, NULL, 0), E_HANDLE_, 0, 0);
    ReleaseDC(g_child, dc);
}

/*---------------------------------------------------------------------------
  sys
---------------------------------------------------------------------------*/
static void CheckSystemValues(void)
{
    PFN_GetThemeSysColor sysColor = (PFN_GetThemeSysColor)Uxtheme("GetThemeSysColor");
    PFN_GetThemeSysColorBrush sysBrush = (PFN_GetThemeSysColorBrush)Uxtheme("GetThemeSysColorBrush");
    PFN_GetThemeSysSize sysSize = (PFN_GetThemeSysSize)Uxtheme("GetThemeSysSize");
    PFN_GetThemeSysBool sysBool = (PFN_GetThemeSysBool)Uxtheme("GetThemeSysBool");
    PFN_GetThemeSysFont sysFont = (PFN_GetThemeSysFont)Uxtheme("GetThemeSysFont");
    PFN_GetThemeSysInt sysInt = (PFN_GetThemeSysInt)Uxtheme("GetThemeSysInt");
    PFN_GetThemeSysString sysString = (PFN_GetThemeSysString)Uxtheme("GetThemeSysString");
    PFN_ClassicGetSystemMetrics classicMetrics = (PFN_ClassicGetSystemMetrics)UxthemeOrdinal(43);
    PFN_ClassicSystemParametersInfoW classicParameters = (PFN_ClassicSystemParametersInfoW)UxthemeOrdinal(45);
    PFN_ClassicAdjustWindowRectEx classicAdjust = (PFN_ClassicAdjustWindowRectEx)UxthemeOrdinal(46);
    TEST_NONCLIENTMETRICSW metrics;
    TEST_LOGFONTW font, expectedFont;
    TEST_RECT adjusted = { 10, 20, 110, 220 }, expectedRect = { 10, 20, 110, 220 };
    WCHAR text[16];
    int value = 7;
    DWORD error;
    BOOL flag, flatMenusOn;
    HRESULT result;
    if (sysColor == NULL || sysBrush == NULL || sysSize == NULL || sysBool == NULL || sysFont == NULL ||
        sysInt == NULL || sysString == NULL || classicMetrics == NULL || classicParameters == NULL ||
        classicAdjust == NULL) return;

    SetLastError(LAST_ERROR_MARK);
    Verdict(sysColor(NULL, 5) == GetSysColor(5) && GetLastError() == 0, "sys-color"); EndLine();
    Verdict(sysBrush(NULL, 5) == GetSysColorBrush(5), "sys-color-brush"); EndLine();
    SetLastError(LAST_ERROR_MARK);
    Verdict(sysSize(NULL, 2) == GetSystemMetrics(2) && GetLastError() == 0, "sys-size"); EndLine();
    /* TMT_FLATMENUS is the system's flat-menu setting (SPI_GETFLATMENU):
       Windows XP's own value (on while a visual style was loaded this
       session); on Windows 2000, whose user32 has no such setting and draws
       the classic menus, FALSE -- XP's answer with the setting off. */
    flatMenusOn = FALSE;
    if (!SystemParametersInfoW(SPI_GETFLATMENU_, 0, &flatMenusOn, 0))
        flatMenusOn = FALSE;
    SetLastError(LAST_ERROR_MARK);
    flag = sysBool(NULL, 1001);
    error = GetLastError();
    Verdict(flag == flatMenusOn && error == 0, "sys-bool-flat-menus"); Emit(" answer="); EmitDecimal((DWORD)flag);
    Emit(" system="); EmitDecimal((DWORD)flatMenusOn); Emit(" error="); EmitHex(error); EndLine();
    SetLastError(LAST_ERROR_MARK);
    Verdict(!sysBool(NULL, 1000) && GetLastError() == 0, "sys-bool-other"); EndLine();

    FillMemoryWith(&metrics, 0, sizeof(metrics));
    metrics.cbSize = sizeof(metrics);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS_, sizeof(metrics), &metrics, 0);
    FillMemoryWith(&font, 0xCC, sizeof(font));
    result = sysFont(NULL, 805, &font);                         /* TMT_MSGBOXFONT */
    Verdict(result == S_OK_ && SameMemory(&font, &metrics.lfMessageFont, sizeof(font)), "sys-font-message");
    Emit(" hr="); EmitHex((DWORD)result); EndLine();
    result = sysFont(NULL, 801, &font);                         /* TMT_CAPTIONFONT */
    Verdict(result == S_OK_ && SameMemory(&font, &metrics.lfCaptionFont, sizeof(font)), "sys-font-caption");
    EndLine();
    SystemParametersInfoW(SPI_GETICONTITLELOGFONT_, sizeof(expectedFont), &expectedFont, 0);
    result = sysFont(NULL, 806, &font);                         /* TMT_ICONTITLEFONT */
    Verdict(result == S_OK_ && SameMemory(&font, &expectedFont, sizeof(font)), "sys-font-icon-title"); EndLine();
    CheckAnswer("sys-font-unknown", sysFont(NULL, 800, &font), E_INVALIDARG_, 0, 0);
    CheckAnswer("sys-font-no-output", sysFont(NULL, 801, NULL), E_POINTER_, 0, 0);
    result = sysInt(NULL, 1301, &value);
    CheckAnswer("sys-int", result, E_HANDLE_, (DWORD)value, 7);                  /* the output untouched */
    CheckAnswer("sys-string", sysString(NULL, 1401, text, 16), E_HANDLE_, 0, 0);

    SetLastError(LAST_ERROR_MARK);
    Verdict(classicMetrics(0) == GetSystemMetrics(0) && GetLastError() == 0, "classic-43-metrics"); EndLine();
    FillMemoryWith(&font, 0xCC, sizeof(font));
    Verdict(classicParameters(SPI_GETICONTITLELOGFONT_, sizeof(font), &font, 0) &&
            SameMemory(&font, &expectedFont, sizeof(font)), "classic-45-parameters"); EndLine();
    AdjustWindowRectEx(&expectedRect, WS_OVERLAPPEDWINDOW_, TRUE, 0);
    Verdict(classicAdjust(&adjusted, WS_OVERLAPPEDWINDOW_, TRUE, 0) && SameMemory(&adjusted, &expectedRect, sizeof(adjusted)),
            "classic-46-adjust-window-rect"); EndLine();
}

/*---------------------------------------------------------------------------
  name
---------------------------------------------------------------------------*/
static void CheckCurrentThemeName(void)
{
    PFN_GetCurrentThemeName currentName = (PFN_GetCurrentThemeName)Uxtheme("GetCurrentThemeName");
    WCHAR name[260];
    HRESULT result;
    if (currentName == NULL) return;
    name[0] = 'Q';
    result = currentName(name, 260, NULL, 0, NULL, 0);
    Verdict(result == E_NOT_FOUND_ && name[0] == 'Q', "name"); Emit(" hr="); EmitHex((DWORD)result); EndLine();
    CheckAnswer("name-bad-buffer", currentName((LPWSTR)(ULONG_PTR)4, 260, NULL, 0, NULL, 0), E_POINTER_, 0, 0);
}

/*---------------------------------------------------------------------------
  enable -- the user's ThemeManager settings are saved first and put back.
---------------------------------------------------------------------------*/
static const WCHAR kThemeManagerKey[] = {
    'S','o','f','t','w','a','r','e','\\','M','i','c','r','o','s','o','f','t','\\','W','i','n','d','o','w','s',
    '\\','C','u','r','r','e','n','t','V','e','r','s','i','o','n','\\','T','h','e','m','e','M','a','n','a','g',
    'e','r', 0 };
static const WCHAR kThemeActive[] = { 'T','h','e','m','e','A','c','t','i','v','e', 0 };
static const WCHAR kDllName[] = { 'D','l','l','N','a','m','e', 0 };

/* A REG_SZ value of the ThemeManager key into 'text' (empty when absent). */
static BOOL ReadThemeManagerString(const WCHAR *name, WCHAR *text, DWORD capacity)
{
    HKEY key;
    DWORD type = 0, bytes = (capacity - 1) * sizeof(WCHAR);
    BOOL found = FALSE;
    text[0] = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, kThemeManagerKey, 0, 1 /* KEY_QUERY_VALUE */, &key) == 0) {
        if (RegQueryValueExW(key, name, NULL, &type, (BYTE *)text, &bytes) == 0) {
            text[bytes / sizeof(WCHAR)] = 0;
            found = TRUE;
        }
        RegCloseKey(key);
    }
    return found;
}

static void CheckEnableTheming(void)
{
    PFN_EnableTheming enableTheming = (PFN_EnableTheming)Uxtheme("EnableTheming");
    WCHAR savedActive[32], styleName[260], active[32];
    BOOL keyExisted, hadActive;
    HKEY key;
    DWORD disposition = 0;
    HRESULT result;
    if (enableTheming == NULL) return;

    keyExisted = RegOpenKeyExW(HKEY_CURRENT_USER_, kThemeManagerKey, 0, 1, &key) == 0;
    if (keyExisted) RegCloseKey(key);
    hadActive = ReadThemeManagerString(kThemeActive, savedActive, 32);
    ReadThemeManagerString(kDllName, styleName, 260);

    result = enableTheming(FALSE);
    ReadThemeManagerString(kThemeActive, active, 32);
    Verdict(result == S_OK_ && active[0] == '0' && active[1] == 0, "enable-off");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" ThemeActive="); EmitWide(active); EndLine();
    result = enableTheming(TRUE);
    ReadThemeManagerString(kThemeActive, active, 32);
    Verdict(result == S_OK_ && active[0] == (styleName[0] != 0 ? '1' : '0') && active[1] == 0, "enable-on");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" ThemeActive="); EmitWide(active);
    Emit(styleName[0] != 0 ? " (a visual style is named)" : " (no visual style named)"); EndLine();

    /* Put the user's settings back as they were. */
    if (RegCreateKeyExW(HKEY_CURRENT_USER_, kThemeManagerKey, 0, NULL, 0, KEY_READ_WRITE_, NULL, &key, &disposition) == 0) {
        if (hadActive) {
            DWORD length = 0;
            while (savedActive[length] != 0) length++;
            RegSetValueExW(key, kThemeActive, 0, 1 /* REG_SZ */, (const BYTE *)savedActive, (length + 1) * sizeof(WCHAR));
        } else {
            RegDeleteValueW(key, kThemeActive);
        }
        RegCloseKey(key);
    }
    if (!keyExisted)
        RegDeleteKeyW(HKEY_CURRENT_USER_, kThemeManagerKey);
}

/*---------------------------------------------------------------------------
  doc -- UXTTHEME.MSS, next to this program (test/uxthemetest_theme.rc).
---------------------------------------------------------------------------*/
static void SiblingPath(WCHAR *path, DWORD capacity, const WCHAR *fileName)
{
    DWORD length = GetModuleFileNameW(NULL, path, capacity), cut = 0, i;
    for (i = 0; i < length; i++)
        if (path[i] == '\\') cut = i + 1;
    for (i = 0; fileName[i] != 0 && cut + i + 1 < capacity; i++)
        path[cut + i] = fileName[i];
    path[cut + i] = 0;
}

static void CheckDocumentation(void)
{
    static const WCHAR themeFile[] = { 'U','X','T','T','H','E','M','E','.','M','S','S', 0 };
    static const WCHAR missingFile[] = { 'U','X','T','N','O','N','E','.','M','S','S', 0 };
    static const WCHAR displayName[] = { 'D','i','s','p','l','a','y','N','a','m','e', 0 };
    static const WCHAR author[] = { 'a','u','t','h','o','r', 0 };
    static const WCHAR company[] = { 'C','o','m','p','a','n','y', 0 };
    static const WCHAR description[] = { 'D','e','s','c','r','i','p','t','i','o','n', 0 };
    static const WCHAR url[] = { 'U','R','L', 0 };
    static const WCHAR unknown[] = { 'U','n','k','n','o','w','n', 0 };
    static const WCHAR expectedDisplay[] = { 'E','x','W','r','a','p','p','e','r',' ','T','e','s','t',' ','T','h','e','m','e', 0 };
    static const WCHAR expectedAuthor[] = { 'W','i','n','2','0','0','0',' ','D','e','v',' ','C','o','m','m','u','n','i','t','y', 0 };
    static const WCHAR expectedCompany[] = { 'E','x','W','r','a','p','p','e','r', 0 };
    static const WCHAR expectedShort[] = { 'A',' ','t','h','e', 0 };
    PFN_GetThemeDocumentationProperty documentation =
        (PFN_GetThemeDocumentationProperty)Uxtheme("GetThemeDocumentationProperty");
    WCHAR path[260], value[64];
    HRESULT result;
    if (documentation == NULL) return;
    SiblingPath(path, 260, themeFile);

    result = documentation(path, displayName, value, 64);
    Verdict(result == S_OK_ && SameText(value, expectedDisplay), "doc-string-table");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" value="); EmitWide(value); EndLine();
    result = documentation(path, author, value, 64);
    Verdict(result == S_OK_ && SameText(value, expectedAuthor), "doc-string-table-any-case");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" value="); EmitWide(value); EndLine();
    result = documentation(path, company, value, 64);
    Verdict(result == S_OK_ && SameText(value, expectedCompany), "doc-themes-ini");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" value="); EmitWide(value); EndLine();
    result = documentation(path, description, value, 6);
    Verdict(result == S_OK_ && SameText(value, expectedShort), "doc-short-buffer");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" value="); EmitWide(value); EndLine();
    CheckAnswer("doc-missing-property", documentation(path, url, value, 64), E_NOT_FOUND_, 0, 0);
    CheckAnswer("doc-unknown-property", documentation(path, unknown, value, 64), E_NOT_FOUND_, 0, 0);
    SiblingPath(path, 260, missingFile);
    CheckAnswer("doc-missing-file", documentation(path, displayName, value, 64), E_FILE_NOT_FOUND_, 0, 0);
    GetModuleFileNameW(NULL, path, 260);                         /* this program: not a theme */
    CheckAnswer("doc-not-a-theme", documentation(path, displayName, value, 64), E_BAD_FORMAT_, 0, 0);
}

void start(void)
{
    static const WCHAR uxthemeName[] = { 'u','x','t','h','e','m','e','.','d','l','l', 0 };
    Emit("UXTHEME: START\r\n");
    g_uxtheme = LoadLibraryW(uxthemeName);
    if (g_uxtheme == NULL || !CreateTestWindows()) {
        Verdict(FALSE, "load"); Emit(" uxtheme.dll or the test windows unavailable"); EndLine();
    } else {
        CheckExports();
        CheckState();
        CheckOpen();
        CheckSettings();
        CheckParentBackground();
        CheckHandles();
        CheckSystemValues();
        CheckCurrentThemeName();
        CheckEnableTheming();
        CheckDocumentation();
        DestroyWindow(g_child);
        DestroyWindow(g_parent);
    }
    Emit("UXTHEME: RESULT pass="); EmitDecimal((DWORD)g_passed); Emit(" fail="); EmitDecimal((DWORD)g_failed); EndLine();
    ExitProcess((UINT)g_failed);
}
