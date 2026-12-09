/*===========================================================================
  exuxtheme.c -- ExUxTheme: uxtheme.dll for Windows 2000, Windows XP's
  uxtheme as it runs with the Windows Classic style.

  uxtheme.dll is Windows XP's visual-styles ("Luna") engine. Windows 2000 has
  no such DLL and draws everything in its classic style. XP-era programs load
  it all the same -- Office 2010's setup.exe builds a table of its functions
  and calls through it without a NULL test, Media Player Classic imports its
  ordinal 61, pywin32 imports IsThemeDialogTextureEnabled -- and a program
  that imports one of its functions does not start without it. ExUxTheme is
  that DLL.

  WHAT IT IS. Windows XP SP3's uxtheme.dll (6.0.2900.5512) in the state XP
  itself is in when the Windows Classic style is in effect: the Themes
  service not running, no visual style loaded. Every function was reverse
  engineered from XP's own code (Ghidra with XP SP3's symbol file; lab only)
  and follows it step for step on that path: the same checks in the same
  order, the same HRESULTs, the same thread last error, the same window
  properties, messages and registry values. Windows 2000's classic look is
  therefore not imitated: it is the look XP's engine itself leaves alone when
  no visual style is active. It is the default and stays the default --
  nothing in ExWrapper loads a visual style.

  In that state:
    * no theme handle exists. XP hands out theme handles only for a loaded
      visual style, so its list of render objects is empty, and every
      function that takes a handle ends with E_HANDLE once it reaches the
      handle -- after the argument checks XP makes BEFORE that (a bad output
      pointer is E_POINTER, a NULL device context E_HANDLE, an empty rectangle
      S_FALSE, ...), which are kept exactly;
    * IsThemeActive / IsAppThemed are FALSE; OpenThemeData / OpenThemeDataEx
      return NULL with HRESULT_FROM_WIN32(ERROR_NOT_FOUND) as the last error,
      after removing the window's theme property as XP does;
    * what does not need a visual style works as on XP: the application's
      theme properties (GetThemeAppProperties / SetThemeAppProperties, 3 by
      default), the dialog-texture flags (EnableThemeDialogTexture /
      IsThemeDialogTextureEnabled), SetWindowTheme's window properties and its
      WM_THEMECHANGED, GetWindowTheme, DrawThemeParentBackground (the parent
      paints the child's background through WM_ERASEBKGND and WM_PRINTCLIENT),
      the system metrics through a NULL theme (GetThemeSysColor / ColorBrush /
      Size / Bool / Font: the classic values), GetThemeDocumentationProperty
      on a visual-style file named by path, and EnableTheming, which records
      the user's choice in the user's ThemeManager settings and applies the
      visual-style policy to them, then finds no Themes service to load a
      style (XP's answer with that service stopped).

  THE EXPORT TABLE is XP's: the 48 named exports at XP's ordinals, and the
  ordinal-only exports a program can reach -- #61 OpenThemeDataEx and the
  Classic* system functions #43-#46. XP's other ordinal-only exports serve
  its theme control panel and its Themes service (OpenThemeFile, ApplyTheme,
  SetSystemVisualStyle, ...): they load and apply visual styles, which this
  DLL deliberately never does, so they are not exported. The four later
  functions an earlier ExUxTheme carried (DrawThemeTextEx and the three
  panning-feedback functions) are gone: Windows XP has none of them, and a
  program finding them would take this for a newer Windows.

  THE WINDOW PROPERTIES. XP keeps its per-window state in window properties
  named by fixed integer atoms (values below 0xC000 need no registration).
  ExUxTheme uses the same ones, so a window prepared by one module reads the
  same in another:
      0xA910  SetWindowTheme's sub-id list (a string atom)
      0xA911  SetWindowTheme's sub-application name (a string atom)
      0xA912  the window's theme handle (GetWindowTheme)
      0xA916  DrawThemeParentBackground's "the parent painted it" handshake
      0xA917  the dialog texture flags (EnableThemeDialogTexture)

  THREE PLACES WHERE WINDOWS 2000 ANSWERS DIFFERENTLY, and why:
    * DrawThemeIcon checks, before the handle, that the Common Controls 6.0
      it would draw with can be loaded (EnsureUxCtrlLoaded). Windows XP always
      has Common Controls 6.0; Windows 2000 has 5.81, so there DrawThemeIcon
      fails with E_FAIL where XP fails with E_HANDLE (no icon is drawn either
      way). With a Common Controls 6.0 assembly in WinSxS the answer is XP's.
    * GetThemeSysBool(NULL, TMT_FLATMENUS) asks user32 for Windows XP's
      flat-menu setting (SPI_GETFLATMENU), which Windows 2000's user32 does
      not know; its menus are XP's non-flat ones, so the answer is XP's with
      the setting off: FALSE, last error 0.
    * EnableTheming under the visual-style policy: XP would also schedule its
      visual-style installer (themeui.dll /InstallVS) for the next logon.
      Windows 2000 has no themeui.dll and ExWrapper installs no visual style,
      so that is not scheduled (see UxtInitUserTheme).

  Nothing here depends on the system's language or on where Windows is
  installed: strings come from the caller, the theme file or the registry,
  paths from the caller, metrics and fonts from the running system.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Types (kept local, like the other modules).
---------------------------------------------------------------------------*/
typedef LONG     HRESULT;
typedef HANDLE   HTHEME;
typedef HANDLE   HWND;
typedef HANDLE   HDC;
typedef HANDLE   HBRUSH;
typedef HANDLE   HRGN;
typedef HANDLE   HIMAGELIST;
typedef HANDLE   HGDIOBJ;
typedef HANDLE   HKEY;
typedef DWORD    COLORREF;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR LRESULT;
typedef WORD     ATOM;

typedef struct { LONG left, top, right, bottom; } UXT_RECT;
typedef struct { LONG cx, cy; }                   UXT_SIZE;
typedef struct { LONG x, y; }                     UXT_POINT;

/* LOGFONTW: 92 bytes (0x5C). */
typedef struct {
    LONG  lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE  lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision,
          lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
} UXT_LOGFONTW;

/* NONCLIENTMETRICSW as Windows 2000 and XP know it: 500 bytes (0x1F4). */
typedef struct {
    UINT         cbSize;
    int          iBorderWidth, iScrollWidth, iScrollHeight, iCaptionWidth, iCaptionHeight;
    UXT_LOGFONTW lfCaptionFont;
    int          iSmCaptionWidth, iSmCaptionHeight;
    UXT_LOGFONTW lfSmCaptionFont;
    int          iMenuWidth, iMenuHeight;
    UXT_LOGFONTW lfMenuFont, lfStatusFont, lfMessageFont;
} UXT_NONCLIENTMETRICSW;

/* ACTCTXW, 32 bytes (Windows XP's activation contexts). */
typedef struct {
    ULONG   cbSize;
    DWORD   dwFlags;
    LPCWSTR lpSource;
    USHORT  wProcessorArchitecture;
    WORD    wLangId;
    LPCWSTR lpAssemblyDirectory;
    LPCWSTR lpResourceName;
    LPCWSTR lpApplicationName;
    HMODULE hModule;
} UXT_ACTCTXW;

/* RTL_CRITICAL_SECTION, 24 bytes. */
typedef struct {
    PVOID     DebugInfo;
    LONG      LockCount;
    LONG      RecursionCount;
    HANDLE    OwningThread;
    HANDLE    LockSemaphore;
    ULONG_PTR SpinCount;
} UXT_CRITICAL_SECTION;

/*---------------------------------------------------------------------------
  HRESULTs and Win32 values (winerror.h, winuser.h, uxtheme.h, tmschema.h).
---------------------------------------------------------------------------*/
#define UXT_S_OK                     ((HRESULT)0x00000000L)
#define UXT_S_FALSE                  ((HRESULT)0x00000001L)
#define UXT_E_POINTER                ((HRESULT)0x80004003L)
#define UXT_E_FAIL                   ((HRESULT)0x80004005L)
#define UXT_E_HANDLE                 ((HRESULT)0x80070006L)
#define UXT_E_OUTOFMEMORY            ((HRESULT)0x8007000EL)
#define UXT_E_INVALIDARG             ((HRESULT)0x80070057L)
#define UXT_E_BAD_FORMAT             ((HRESULT)0x8007000BL)   /* HRESULT_FROM_WIN32(ERROR_BAD_FORMAT)  */
#define UXT_E_NOT_FOUND              ((HRESULT)0x80070490L)   /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND)   */
#define UXT_E_PARSE_ERROR            ((HRESULT)0x80070648L)   /* what XP's theme parser reports        */
#define UXT_E_INSUFFICIENT_BUFFER    ((HRESULT)0x8007007AL)   /* STRSAFE_E_INSUFFICIENT_BUFFER         */

#define UXT_ERROR_INSUFFICIENT_BUFFER 122L
#define UXT_ERROR_INVALID_PARAMETER  87u

/* XP's fixed integer atoms for its window properties (see the header). */
#define UXT_PROP_SUBIDLIST           ((LPCWSTR)(ULONG_PTR)0xA910)
#define UXT_PROP_SUBAPPNAME          ((LPCWSTR)(ULONG_PTR)0xA911)
#define UXT_PROP_HTHEME              ((LPCWSTR)(ULONG_PTR)0xA912)
#define UXT_PROP_PARENTBKGND         ((LPCWSTR)(ULONG_PTR)0xA916)
#define UXT_PROP_DLGTEXTURE          ((LPCWSTR)(ULONG_PTR)0xA917)
#define UXT_PARENTBKGND_ASKED        ((HANDLE)(ULONG_PTR)1)
#define UXT_PARENTBKGND_PAINTED      ((HANDLE)(ULONG_PTR)2)

#define UXT_ETDT_DISABLE             0x00000001u
#define UXT_ETDT_FLAG_BITS           0x00000006u   /* ETDT_ENABLE | ETDT_USETABTEXTURE */

#define UXT_WM_ERASEBKGND            0x0014u
#define UXT_WM_PRINTCLIENT           0x0318u
#define UXT_WM_THEMECHANGED          0x031Au
#define UXT_PRF_CLIENT               0x00000004u
#define UXT_WTA_ALL_CHANGED          3            /* SetWindowTheme's WM_THEMECHANGED lParam */

#define UXT_STAP_DEFAULT             3u           /* STAP_ALLOW_NONCLIENT | STAP_ALLOW_CONTROLS */

#define UXT_SM_REMOTESESSION         0x1000
#define UXT_SPI_GETNONCLIENTMETRICS  0x0029u
#define UXT_SPI_GETICONTITLELOGFONT  0x001Fu
#define UXT_SPI_GETFLATMENU          0x1022u

#define UXT_TMT_FLATMENUS            1001
#define UXT_TMT_FIRSTFONT            801          /* TMT_CAPTIONFONT   */
#define UXT_TMT_LASTFONT             806          /* TMT_ICONTITLEFONT */

#define UXT_MAX_PATH                 260
#define UXT_CLASSLIST_CHARS          0x104        /* how far XP reads a class list       */
#define UXT_THEMENAME_CHARS          0x105        /* ... a theme file name               */
#define UXT_PROPNAME_CHARS           0x104        /* ... a documentation property name   */
#define UXT_SETWINDOWTHEME_CHARS     0xFF         /* ... SetWindowTheme's two strings    */
#define UXT_TEXT_CHARS               0x7FFF       /* ... a NUL-terminated text (-1 count) */
#define UXT_REGISTRY_NUMBER_BYTES    0x20A        /* the buffer XP reads a number's text into */

#define UXT_KEY_QUERY_VALUE          0x00000001u
#define UXT_KEY_SET_VALUE            0x00000002u
#define UXT_KEY_SET_AND_CREATE       0x00020006u  /* how XP opens the user's hive to delete a value */
#define UXT_KEY_READ_WRITE           0x0002001Fu  /* ... and to read or write (KEY_READ|KEY_WRITE)   */
#define UXT_REG_SZ                   1u
#define UXT_REG_EXPAND_SZ            2u
#define UXT_LOAD_LIBRARY_AS_DATAFILE 0x00000002u
#define UXT_ACTCTX_FLAG_RESOURCE_NAME_VALID 0x00000008u
#define UXT_INVALID_HANDLE           ((HANDLE)(LONG_PTR)-1)
#define UXT_INVALID_FILE_ATTRIBUTES  0xFFFFFFFFu
#define UXT_CT_CTYPE1                1u
#define UXT_C1_SPACE                 0x0008u
#define UXT_PEB_SESSION_ID           0x1D4        /* PEB.SessionId, the same on Windows 2000 and XP */

/*---------------------------------------------------------------------------
  The Windows 2000 functions XP's code calls.
---------------------------------------------------------------------------*/
__declspec(dllimport) VOID     WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD    WINAPI GetLastError(void);
__declspec(dllimport) BOOL     WINAPI IsBadReadPtr(const void *p, ULONG_PTR bytes);
__declspec(dllimport) BOOL     WINAPI IsBadWritePtr(void *p, ULONG_PTR bytes);
__declspec(dllimport) BOOL     WINAPI IsBadStringPtrW(LPCWSTR s, ULONG_PTR chars);
__declspec(dllimport) ATOM     WINAPI AddAtomW(LPCWSTR text);
__declspec(dllimport) ATOM     WINAPI DeleteAtom(ATOM atom);
__declspec(dllimport) HMODULE  WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) HMODULE  WINAPI LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags);
__declspec(dllimport) BOOL     WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC  WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HMODULE  WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) DWORD    WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD chars);
__declspec(dllimport) HANDLE   WINAPI FindResourceW(HMODULE module, LPCWSTR name, LPCWSTR type);
__declspec(dllimport) DWORD    WINAPI SizeofResource(HMODULE module, HANDLE info);
__declspec(dllimport) HANDLE   WINAPI LoadResource(HMODULE module, HANDLE info);
__declspec(dllimport) PVOID    WINAPI LockResource(HANDLE data);
__declspec(dllimport) HANDLE   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID    WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL     WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID block);
__declspec(dllimport) int      WINAPI lstrcmpiW(LPCWSTR a, LPCWSTR b);
__declspec(dllimport) int      WINAPI lstrcmpW(LPCWSTR a, LPCWSTR b);
__declspec(dllimport) int      WINAPI lstrlenW(LPCWSTR s);
__declspec(dllimport) BOOL     WINAPI GetStringTypeW(DWORD infoType, LPCWSTR s, int chars, WORD *types);
__declspec(dllimport) DWORD    WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) DWORD    WINAPI GetFullPathNameW(LPCWSTR path, DWORD chars, LPWSTR buffer, LPWSTR *filePart);
__declspec(dllimport) DWORD    WINAPI ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR destination, DWORD chars);
__declspec(dllimport) VOID     WINAPI InitializeCriticalSection(UXT_CRITICAL_SECTION *section);
__declspec(dllimport) VOID     WINAPI EnterCriticalSection(UXT_CRITICAL_SECTION *section);
__declspec(dllimport) VOID     WINAPI LeaveCriticalSection(UXT_CRITICAL_SECTION *section);
__declspec(dllimport) VOID     WINAPI DeleteCriticalSection(UXT_CRITICAL_SECTION *section);

__declspec(dllimport) BOOL     WINAPI IsWindow(HWND window);
__declspec(dllimport) HANDLE   WINAPI GetPropW(HWND window, LPCWSTR name);
__declspec(dllimport) BOOL     WINAPI SetPropW(HWND window, LPCWSTR name, HANDLE value);
__declspec(dllimport) HANDLE   WINAPI RemovePropW(HWND window, LPCWSTR name);
__declspec(dllimport) LRESULT  WINAPI SendMessageW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) HWND     WINAPI GetParent(HWND window);
__declspec(dllimport) BOOL     WINAPI GetClientRect(HWND window, UXT_RECT *rect);
__declspec(dllimport) int      WINAPI MapWindowPoints(HWND from, HWND to, UXT_POINT *points, UINT count);
__declspec(dllimport) BOOL     WINAPI IsRectEmpty(const UXT_RECT *rect);
__declspec(dllimport) COLORREF WINAPI GetSysColor(int index);
__declspec(dllimport) HBRUSH   WINAPI GetSysColorBrush(int index);
__declspec(dllimport) int      WINAPI GetSystemMetrics(int index);
__declspec(dllimport) BOOL     WINAPI SystemParametersInfoW(UINT action, UINT uiParam, PVOID pvParam, UINT winIni);
__declspec(dllimport) BOOL     WINAPI SystemParametersInfoA(UINT action, UINT uiParam, PVOID pvParam, UINT winIni);
__declspec(dllimport) BOOL     WINAPI AdjustWindowRectEx(UXT_RECT *rect, DWORD style, BOOL menu, DWORD exStyle);
__declspec(dllimport) int      WINAPI LoadStringW(HMODULE module, UINT id, LPWSTR buffer, int chars);
__declspec(dllimport) BOOL     WINAPI IsCharAlphaNumericW(WCHAR c);

__declspec(dllimport) BOOL     WINAPI GetViewportOrgEx(HDC dc, UXT_POINT *origin);
__declspec(dllimport) BOOL     WINAPI SetViewportOrgEx(HDC dc, int x, int y, UXT_POINT *previous);
__declspec(dllimport) HRGN     WINAPI CreateRectRgn(int left, int top, int right, int bottom);
__declspec(dllimport) int      WINAPI GetClipRgn(HDC dc, HRGN region);
__declspec(dllimport) int      WINAPI SelectClipRgn(HDC dc, HRGN region);
__declspec(dllimport) int      WINAPI IntersectClipRect(HDC dc, int left, int top, int right, int bottom);
__declspec(dllimport) BOOL     WINAPI DeleteObject(HGDIOBJ object);

__declspec(dllimport) LONG     WINAPI RegOpenCurrentUser(DWORD access, HKEY *result);
__declspec(dllimport) LONG     WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR cls,
                                                       DWORD options, DWORD access, PVOID security,
                                                       HKEY *result, DWORD *disposition);
__declspec(dllimport) LONG     WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access,
                                                     HKEY *result);
__declspec(dllimport) LONG     WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                        BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG     WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type,
                                                      const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG     WINAPI RegDeleteValueW(HKEY key, LPCWSTR name);
__declspec(dllimport) LONG     WINAPI RegCloseKey(HKEY key);

/*===========================================================================
  Shared pieces of XP's code.
===========================================================================*/

/* MakeError32 (XP 0x5AD7157D): a positive Win32 error becomes its HRESULT;
   an HRESULT (negative) or S_OK is kept. */
static HRESULT UxtMakeError32(LONG value)
{
    return value > 0 ? (HRESULT)(((ULONG)value & 0xFFFFu) | 0x80070000u) : (HRESULT)value;
}

/* MakeErrorLast (XP 0x5AD9DDC4): the thread's last error as an HRESULT. */
static HRESULT UxtMakeErrorLast(void)
{
    return UxtMakeError32((LONG)GetLastError());
}

/* CThemeApiHelper::OpenHandle -> CRenderList::OpenThemeHandle (XP
   0x5AD722A6): a handle is valid only if it names a live entry of the
   process's render list -- (handle & 0xFFFF) below the list's count, with a
   matching sequence number in the high word. Render objects are created only
   for a loaded visual style; with none the list is empty, so every handle,
   NULL included, is MakeError32(E_HANDLE). */
static HRESULT UxtOpenThemeHandle(HTHEME theme)
{
    (void)theme;
    return UxtMakeError32(UXT_E_HANDLE);
}

/* Bytes in 'chars' UTF-16 characters, computed as XP's code does: an int
   doubled with 32-bit wrap-around, so a negative count asks IsBadWritePtr
   about an impossible range, as on XP. */
static ULONG_PTR UxtCharBytes(int chars)
{
    return (ULONG_PTR)((ULONG)chars * 2u);
}

/* The process environment block (TEB+0x30 through fs:, as XP's code reaches
   it), and its SessionId -- the Terminal Services session of this process. */
static ULONG UxtCurrentSessionId(void)
{
    const BYTE *peb;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return *(const volatile ULONG *)(peb + UXT_PEB_SESSION_ID);
}

/*===========================================================================
  The application's state (XP's CAppInfo, one per process).
===========================================================================*/
static volatile DWORD g_appProperties = UXT_STAP_DEFAULT;   /* CAppInfo +0x24, set in its constructor */

/* IsThemeActive (XP #88, 0x5AD78B85): CAppInfo::IsSystemThemeActive asks the
   Themes service for the global theme (CThemeServices::GetGlobalTheme) and
   finds no service to ask -- no visual style is active. */
BOOL WINAPI ExUxtIsThemeActive(void)
{
    SetLastError(0);
    return FALSE;
}

/* IsAppThemed (XP #87, 0x5AD78B4D): TRUE only while uxtheme's window hooks
   are installed (g_eThemeHookState == HS_INITIALIZED), which only loading a
   visual style does. */
BOOL WINAPI ExUxtIsAppThemed(void)
{
    SetLastError(0);
    return FALSE;
}

/* GetThemeAppProperties (XP #49, 0x5AD8C261) / SetThemeAppProperties (XP #93,
   0x5AD9D335): the process's STAP_* flags, STAP_ALLOW_NONCLIENT |
   STAP_ALLOW_CONTROLS until the program sets others. (XP guards the field
   with a critical section; an aligned DWORD is read and written whole.) */
DWORD WINAPI ExUxtGetThemeAppProperties(void)
{
    SetLastError(0);
    return g_appProperties;
}

void WINAPI ExUxtSetThemeAppProperties(DWORD dwFlags)
{
    SetLastError(0);
    g_appProperties = dwFlags;
}

/*===========================================================================
  Opening and closing theme data.
===========================================================================*/

/* _OpenThemeData (XP 0x5AD76ADD) on the path with no visual style: the
   window's theme property is removed (a window keeps no handle from before),
   and with the application not themed the answer is NULL with
   HRESULT_FROM_WIN32(ERROR_NOT_FOUND) as the last error. */
static HTHEME UxtOpenThemeDataCommon(HWND hwnd, LPCWSTR pszClassList, DWORD dwFlags)
{
    (void)pszClassList; (void)dwFlags;
    SetLastError(0);
    if (hwnd != NULL)
        RemovePropW(hwnd, UXT_PROP_HTHEME);
    SetLastError((DWORD)UxtMakeError32(UXT_E_NOT_FOUND));
    return NULL;
}

/* OpenThemeDataEx (XP #61, ordinal-only, 0x5AD8F307) and OpenThemeData (XP
   #92, 0x5AD773B8, the same with no flags): a window that is given must be a
   window (E_HANDLE as the last error), the class list a readable string of
   up to 260 characters (E_POINTER). */
HTHEME WINAPI ExUxtOpenThemeDataEx(HWND hwnd, LPCWSTR pszClassList, DWORD dwFlags)
{
    if (hwnd != NULL && !IsWindow(hwnd)) {
        SetLastError((DWORD)UXT_E_HANDLE);
        return NULL;
    }
    if (IsBadStringPtrW(pszClassList, UXT_CLASSLIST_CHARS)) {
        SetLastError((DWORD)UXT_E_POINTER);
        return NULL;
    }
    return UxtOpenThemeDataCommon(hwnd, pszClassList, dwFlags);
}

HTHEME WINAPI ExUxtOpenThemeData(HWND hwnd, LPCWSTR pszClassList)
{
    if (hwnd != NULL && !IsWindow(hwnd)) {
        SetLastError((DWORD)UXT_E_HANDLE);
        return NULL;
    }
    if (IsBadStringPtrW(pszClassList, UXT_CLASSLIST_CHARS)) {
        SetLastError((DWORD)UXT_E_POINTER);
        return NULL;
    }
    return UxtOpenThemeDataCommon(hwnd, pszClassList, 0);
}

/* CloseThemeData (XP #5, 0x5AD74773): CRenderList::CloseRenderObject finds
   no such object -- NULL included -- and answers E_HANDLE. */
HRESULT WINAPI ExUxtCloseThemeData(HTHEME hTheme)
{
    return UxtOpenThemeHandle(hTheme);
}

/* GetWindowTheme (XP #85, 0x5AD9D0D4): the window's theme property. */
HTHEME WINAPI ExUxtGetWindowTheme(HWND hwnd)
{
    if (!IsWindow(hwnd)) {
        SetLastError((DWORD)UXT_E_HANDLE);
        return NULL;
    }
    return GetPropW(hwnd, UXT_PROP_HTHEME);
}

/*===========================================================================
  Window settings that do not need a visual style.
===========================================================================*/

/* ApplyStringProp (XP 0x5AD74BF2): the property holds an atom of the string;
   the previous atom is deleted, an empty string is kept as "$" (XP's mark for
   "no theme for this window"), NULL removes the setting. */
static void UxtApplyStringProp(HWND hwnd, LPCWSTR text, LPCWSTR property)
{
    static const WCHAR kNoThemeMark[] = { '$', 0 };
    ATOM previousAtom, newAtom;
    if (hwnd == NULL)
        return;
    previousAtom = (ATOM)(ULONG_PTR)GetPropW(hwnd, property);
    if (previousAtom != 0) {
        DeleteAtom(previousAtom);
        RemovePropW(hwnd, property);
    }
    if (text != NULL) {
        if (text[0] == 0)
            text = kNoThemeMark;
        newAtom = AddAtomW(text);
        if (newAtom != 0)
            SetPropW(hwnd, property, (HANDLE)(ULONG_PTR)newAtom);
    }
}

/* SetWindowTheme (XP #94, 0x5AD7B39E): a window (E_HANDLE), readable strings
   of up to 255 characters where given (E_POINTER), then both properties and
   WM_THEMECHANGED(-1, WTA_ALL_CHANGED) to the window. */
HRESULT WINAPI ExUxtSetWindowTheme(HWND hwnd, LPCWSTR pszSubAppName, LPCWSTR pszSubIdList)
{
    if (!IsWindow(hwnd))
        return UxtMakeError32(UXT_E_HANDLE);
    if (pszSubAppName != NULL && IsBadStringPtrW(pszSubAppName, UXT_SETWINDOWTHEME_CHARS))
        return UxtMakeError32(UXT_E_POINTER);
    if (pszSubIdList != NULL && IsBadStringPtrW(pszSubIdList, UXT_SETWINDOWTHEME_CHARS))
        return UxtMakeError32(UXT_E_POINTER);
    UxtApplyStringProp(hwnd, pszSubAppName, UXT_PROP_SUBAPPNAME);
    UxtApplyStringProp(hwnd, pszSubIdList, UXT_PROP_SUBIDLIST);
    SendMessageW(hwnd, UXT_WM_THEMECHANGED, (WPARAM)-1, UXT_WTA_ALL_CHANGED);
    return UXT_S_OK;
}

/* EnableThemeDialogTexture (XP #40, 0x5AD7B45B): ETDT_DISABLE removes the
   window's texture flags; otherwise ETDT_ENABLE / ETDT_USETABTEXTURE are
   added to them. A failed SetPropW is reported as its last error's HRESULT
   (E_FAIL when there is none). No window check but SetPropW's own. */
HRESULT WINAPI ExUxtEnableThemeDialogTexture(HWND hwnd, DWORD dwFlags)
{
    HRESULT result = UXT_S_OK;
    if ((dwFlags & UXT_ETDT_DISABLE) == 0) {
        ULONG_PTR textureFlags = (ULONG_PTR)GetPropW(hwnd, UXT_PROP_DLGTEXTURE) | (dwFlags & UXT_ETDT_FLAG_BITS);
        if (!SetPropW(hwnd, UXT_PROP_DLGTEXTURE, (HANDLE)textureFlags)) {
            DWORD error = GetLastError();
            result = error == 0 ? UXT_E_FAIL : UxtMakeError32((LONG)error);
        }
    } else {
        RemovePropW(hwnd, UXT_PROP_DLGTEXTURE);
    }
    return result;
}

/* IsThemeDialogTextureEnabled (XP #90, 0x5AD9D124): whether the window has
   texture flags. */
BOOL WINAPI ExUxtIsThemeDialogTextureEnabled(HWND hwnd)
{
    SetLastError(0);
    return GetPropW(hwnd, UXT_PROP_DLGTEXTURE) != NULL;
}

/*===========================================================================
  DrawThemeParentBackground (XP #38, 0x5AD8AF7D) -- independent of any
  visual style: the parent paints, into the child's DC, the part of itself
  the child covers. The DC's viewport is moved so the parent's coordinates
  line up, the parent gets WM_ERASEBKGND and WM_PRINTCLIENT(PRF_CLIENT) with
  that DC, and its property 0xA916 tells whether it painted: XP sets it to 1
  first, and a parent that sets it to 2 makes the answer S_FALSE. With a
  rectangle, painting is clipped to it and the DC's clip region is put back
  afterwards (CSaveClipRegion::Save / Restore, XP 0x5AD8B143 / 0x5AD8B0A3).
===========================================================================*/
HRESULT WINAPI ExUxtDrawThemeParentBackground(HWND hwnd, HDC hdc, UXT_RECT *prc)
{
    HRGN savedClipRegion = NULL;   /* CSaveClipRegion: the copy of the DC's clip region, ... */
    BOOL clipRegionSaved = FALSE;  /* ... and whether Save succeeded (Restore selects it back) */
    HRESULT result = UXT_S_OK;
    UXT_RECT childArea;
    UXT_POINT viewportOrigin;
    HWND parent;

    if (!IsWindow(hwnd) || hdc == NULL)
        return UxtMakeError32(UXT_E_HANDLE);
    if (prc != NULL && IsBadReadPtr(prc, sizeof(UXT_RECT)))
        return UxtMakeError32(UXT_E_POINTER);

    parent = GetParent(hwnd);
    if (prc != NULL) {
        /* CSaveClipRegion::Save: a one-pixel region receives the DC's clip
           region; GetClipRgn's 0 means the DC has none, which Restore puts
           back as SelectClipRgn(NULL). */
        int clipState = -1;
        savedClipRegion = CreateRectRgn(0, 0, 1, 1);
        if (savedClipRegion != NULL)
            clipState = GetClipRgn(hdc, savedClipRegion);
        if (clipState == -1) {
            result = UxtMakeErrorLast();
        } else {
            if (clipState == 0) {
                DeleteObject(savedClipRegion);
                savedClipRegion = NULL;
            }
            clipRegionSaved = TRUE;
            IntersectClipRect(hdc, prc->left, prc->top, prc->right, prc->bottom);
        }
    }
    if (result >= 0) {
        GetClientRect(hwnd, &childArea);
        MapWindowPoints(hwnd, parent, (UXT_POINT *)&childArea, 2);
        SetPropW(parent, UXT_PROP_PARENTBKGND, UXT_PARENTBKGND_ASKED);
        GetViewportOrgEx(hdc, &viewportOrigin);
        SetViewportOrgEx(hdc, viewportOrigin.x - childArea.left, viewportOrigin.y - childArea.top, &viewportOrigin);
        SendMessageW(parent, UXT_WM_ERASEBKGND, (WPARAM)hdc, 0);
        SendMessageW(parent, UXT_WM_PRINTCLIENT, (WPARAM)hdc, UXT_PRF_CLIENT);
        SetViewportOrgEx(hdc, viewportOrigin.x, viewportOrigin.y, NULL);
        if (GetPropW(parent, UXT_PROP_PARENTBKGND) == UXT_PARENTBKGND_PAINTED)
            result = UXT_S_FALSE;
    }
    RemovePropW(parent, UXT_PROP_PARENTBKGND);
    if (clipRegionSaved)
        SelectClipRgn(hdc, savedClipRegion);
    if (savedClipRegion != NULL)
        DeleteObject(savedClipRegion);            /* ~CSaveClipRegion */
    return result;
}

/*===========================================================================
  Drawing and measuring with a theme handle. Each keeps XP's checks that
  come before the handle; the handle then ends the call (UxtOpenThemeHandle).
  Output buffers are not touched, as on XP.
===========================================================================*/

/* XP #6, 0x5AD72BEF: the handle first. */
HRESULT WINAPI ExUxtDrawThemeBackground(HTHEME hTheme, HDC hdc, int iPartId, int iStateId,
                                        const UXT_RECT *pRect, const UXT_RECT *pClipRect)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)pRect; (void)pClipRect;
    return UxtOpenThemeHandle(hTheme);
}

/* XP #47, 0x5AD75458: the handle first. */
HRESULT WINAPI ExUxtDrawThemeBackgroundEx(HTHEME hTheme, HDC hdc, int iPartId, int iStateId,
                                          const UXT_RECT *pRect, const void *pOptions)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)pRect; (void)pOptions;
    return UxtOpenThemeHandle(hTheme);
}

/* XP #12, 0x5AD8CFD4: a DC (E_HANDLE), the destination readable and the
   content rectangle writable where given (E_POINTER), then the handle. */
HRESULT WINAPI ExUxtDrawThemeEdge(HTHEME hTheme, HDC hdc, int iPartId, int iStateId,
                                  const UXT_RECT *pDestRect, UINT uEdge, UINT uFlags, UXT_RECT *pContentRect)
{
    (void)iPartId; (void)iStateId; (void)uEdge; (void)uFlags;
    if (hdc == NULL)
        return UxtMakeError32(UXT_E_HANDLE);
    if (IsBadReadPtr(pDestRect, sizeof(UXT_RECT)) ||
        (pContentRect != NULL && IsBadWritePtr(pContentRect, sizeof(UXT_RECT))))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* The text check of DrawThemeText and GetThemeTextExtent: a terminated
   string of up to 0x7FFF characters for a count of -1, else 'count'
   readable characters. */
static BOOL UxtBadText(LPCWSTR text, int count)
{
    return count == -1 ? IsBadStringPtrW(text, UXT_TEXT_CHARS) : IsBadReadPtr(text, UxtCharBytes(count));
}

/* XP #39, 0x5AD72FF8: a DC, readable text and rectangle, then the handle. */
HRESULT WINAPI ExUxtDrawThemeText(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, LPCWSTR pszText,
                                  int cchText, DWORD dwTextFlags, DWORD dwTextFlags2, const UXT_RECT *pRect)
{
    (void)iPartId; (void)iStateId; (void)dwTextFlags; (void)dwTextFlags2;
    if (hdc == NULL)
        return UxtMakeError32(UXT_E_HANDLE);
    if (UxtBadText(pszText, cchText) || IsBadReadPtr(pRect, sizeof(UXT_RECT)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/*---------------------------------------------------------------------------
  EnsureUxCtrlLoaded (XP 0x5AD7B1F7): Common Controls 6.0, loaded once for
  the process through this DLL's own manifest (resource 1, see
  exuxtheme.rc), with the four functions uxtheme draws icons and shadowed
  text with. The answer is S_OK once ImageList_DrawIndirect and
  DrawShadowText are known; Common Controls 5.81 -- Windows 2000's -- has no
  DrawShadowText, so E_FAIL. A failed load is tried again on the next call;
  a loaded library is kept (XP never frees it). XP serialises this with its
  utilities lock (_csUtils), and so does this.

  The activation-context functions are looked up in kernel32 when needed:
  Windows 2000's own kernel32 has none, ExWrapper's augmented one has them,
  and this DLL must load either way. Without them comctl32.dll is loaded
  without a context -- the same Common Controls that a failed context gives.
---------------------------------------------------------------------------*/
typedef HANDLE (WINAPI *UXT_PFN_CREATE_ACTCTXW)(const UXT_ACTCTXW *context);
typedef BOOL   (WINAPI *UXT_PFN_ACTIVATE_ACTCTX)(HANDLE context, ULONG_PTR *cookie);
typedef BOOL   (WINAPI *UXT_PFN_DEACTIVATE_ACTCTX)(DWORD flags, ULONG_PTR cookie);
typedef VOID   (WINAPI *UXT_PFN_RELEASE_ACTCTX)(HANDLE context);

static UXT_CRITICAL_SECTION g_utilitiesLock;          /* XP's _csUtils (UtilsStartUp)  */
static BOOL                 g_utilitiesLockReady;     /* initialised by DllEntry        */
static HMODULE              g_commonControls;         /* XP's hinstUxCtrl               */
static FARPROC              g_imageListDrawIndirect;  /* XP's ImageList_DrawProc        */
static FARPROC              g_imageListLoadImage;     /* XP's ImageList_LoadProc        */
static FARPROC              g_imageListDestroy;       /* XP's ImageList_DestroyProc     */
static FARPROC              g_drawShadowText;         /* XP's CCDrawShadowText          */

static HMODULE UxtLoadCommonControlsThroughManifest(void)
{
    static const WCHAR kThisDll[] = { 'U','x','T','h','e','m','e','.','d','l','l', 0 };
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    static const WCHAR kCommonControls[] = { 'c','o','m','c','t','l','3','2','.','d','l','l', 0 };
    HMODULE kernel32 = GetModuleHandleW(kKernel32);
    UXT_PFN_CREATE_ACTCTXW createContext = (UXT_PFN_CREATE_ACTCTXW)GetProcAddress(kernel32, "CreateActCtxW");
    UXT_PFN_ACTIVATE_ACTCTX activateContext = (UXT_PFN_ACTIVATE_ACTCTX)GetProcAddress(kernel32, "ActivateActCtx");
    UXT_PFN_DEACTIVATE_ACTCTX deactivateContext =
        (UXT_PFN_DEACTIVATE_ACTCTX)GetProcAddress(kernel32, "DeactivateActCtx");
    UXT_PFN_RELEASE_ACTCTX releaseContext = (UXT_PFN_RELEASE_ACTCTX)GetProcAddress(kernel32, "ReleaseActCtx");
    HANDLE activationContext = UXT_INVALID_HANDLE;
    ULONG_PTR activationCookie = 0;
    WCHAR thisDllPath[UXT_MAX_PATH];
    UXT_ACTCTXW contextRequest;
    HMODULE commonControls;
    BYTE *requestBytes = (BYTE *)&contextRequest;
    ULONG i;

    thisDllPath[0] = 0;
    GetModuleFileNameW(GetModuleHandleW(kThisDll), thisDllPath, UXT_MAX_PATH);
    for (i = 0; i < sizeof(contextRequest); i++)
        requestBytes[i] = 0;
    contextRequest.cbSize = sizeof(contextRequest);                     /* 0x20 */
    contextRequest.dwFlags = UXT_ACTCTX_FLAG_RESOURCE_NAME_VALID;
    contextRequest.lpSource = thisDllPath;
    contextRequest.lpResourceName = (LPCWSTR)(ULONG_PTR)1;

    if (createContext != NULL && activateContext != NULL && deactivateContext != NULL && releaseContext != NULL) {
        activationContext = createContext(&contextRequest);
        if (activationContext != UXT_INVALID_HANDLE)
            activateContext(activationContext, &activationCookie);
    }
    commonControls = LoadLibraryW(kCommonControls);
    if (activationCookie != 0)
        deactivateContext(0, activationCookie);
    if (activationContext != UXT_INVALID_HANDLE)
        releaseContext(activationContext);
    return commonControls;
}

static HRESULT UxtEnsureCommonControlsLoaded(void)
{
    HRESULT result;
    if (g_utilitiesLockReady)
        EnterCriticalSection(&g_utilitiesLock);
    if (g_commonControls == NULL)
        g_commonControls = UxtLoadCommonControlsThroughManifest();
    if (g_commonControls != NULL && g_imageListDrawIndirect == NULL) {
        g_imageListDrawIndirect = GetProcAddress(g_commonControls, "ImageList_DrawIndirect");
        g_imageListLoadImage = GetProcAddress(g_commonControls, "ImageList_LoadImage");
        g_imageListDestroy = GetProcAddress(g_commonControls, "ImageList_Destroy");
        g_drawShadowText = GetProcAddress(g_commonControls, "DrawShadowText");
    }
    result = (g_imageListDrawIndirect != NULL && g_drawShadowText != NULL) ? UXT_S_OK : UxtMakeError32(UXT_E_FAIL);
    if (g_utilitiesLockReady)
        LeaveCriticalSection(&g_utilitiesLock);
    return result;
}

/* XP #37, 0x5AD9C63F: a DC (E_HANDLE), a readable rectangle (E_POINTER), an
   image list (E_HANDLE), Common Controls 6.0 (above), then the handle. */
HRESULT WINAPI ExUxtDrawThemeIcon(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, const UXT_RECT *pRect,
                                  HIMAGELIST himl, int iImageIndex)
{
    HRESULT commonControlsState;
    (void)iPartId; (void)iStateId; (void)iImageIndex;
    if (hdc == NULL)
        return UxtMakeError32(UXT_E_HANDLE);
    if (IsBadReadPtr(pRect, sizeof(UXT_RECT)))
        return UxtMakeError32(UXT_E_POINTER);
    if (himl == NULL)
        return UxtMakeError32(UXT_E_HANDLE);
    commonControlsState = UxtEnsureCommonControlsLoaded();
    if (commonControlsState < 0)
        return commonControlsState;
    return UxtOpenThemeHandle(hTheme);
}

/* XP #50, 0x5AD73E8A: the handle first. */
HRESULT WINAPI ExUxtGetThemeBackgroundContentRect(HTHEME hTheme, HDC hdc, int iPartId, int iStateId,
                                                  const UXT_RECT *pBoundingRect, UXT_RECT *pContentRect)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)pBoundingRect; (void)pContentRect;
    return UxtOpenThemeHandle(hTheme);
}

/* XP #51, 0x5AD8B1AD: the rectangles (E_POINTER), then the handle. */
HRESULT WINAPI ExUxtGetThemeBackgroundExtent(HTHEME hTheme, HDC hdc, int iPartId, int iStateId,
                                             const UXT_RECT *pContentRect, UXT_RECT *pExtentRect)
{
    (void)hdc; (void)iPartId; (void)iStateId;
    if (IsBadReadPtr(pContentRect, sizeof(UXT_RECT)) || IsBadWritePtr(pExtentRect, sizeof(UXT_RECT)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #52, 0x5AD77DD3: the rectangle and the region pointer (E_POINTER); an
   empty rectangle has no region (NULL, S_FALSE) whatever the handle. */
HRESULT WINAPI ExUxtGetThemeBackgroundRegion(HTHEME hTheme, HDC hdc, int iPartId, int iStateId,
                                             const UXT_RECT *pRect, HRGN *pRegion)
{
    (void)hdc; (void)iPartId; (void)iStateId;
    if (IsBadReadPtr(pRect, sizeof(UXT_RECT)) || IsBadWritePtr(pRegion, sizeof(HRGN)))
        return UxtMakeError32(UXT_E_POINTER);
    if (IsRectEmpty(pRect)) {
        *pRegion = NULL;
        return UXT_S_FALSE;
    }
    return UxtOpenThemeHandle(hTheme);
}

/* XP #70, 0x5AD741A9: the handle first. */
HRESULT WINAPI ExUxtGetThemePartSize(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, const UXT_RECT *prc,
                                     int eSize, UXT_SIZE *psz)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)prc; (void)eSize; (void)psz;
    return UxtOpenThemeHandle(hTheme);
}

/* XP #83, 0x5AD72E63: a DC, readable text, the bounding rectangle where
   given and a writable extent (E_POINTER), then the handle. */
HRESULT WINAPI ExUxtGetThemeTextExtent(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, LPCWSTR pszText,
                                       int cchCharCount, DWORD dwTextFlags, const UXT_RECT *pBoundingRect,
                                       UXT_RECT *pExtentRect)
{
    (void)iPartId; (void)iStateId; (void)dwTextFlags;
    if (hdc == NULL)
        return UxtMakeError32(UXT_E_HANDLE);
    if (UxtBadText(pszText, cchCharCount) ||
        (pBoundingRect != NULL && IsBadReadPtr(pBoundingRect, sizeof(UXT_RECT))) ||
        IsBadWritePtr(pExtentRect, sizeof(UXT_RECT)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #84, 0x5AD8B293: a DC, a writable TEXTMETRICW (60 bytes), the handle. */
HRESULT WINAPI ExUxtGetThemeTextMetrics(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, void *ptm)
{
    (void)iPartId; (void)iStateId;
    if (hdc == NULL)
        return UxtMakeError32(UXT_E_HANDLE);
    if (IsBadWritePtr(ptm, 0x3C))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #86, 0x5AD7B999: the handle first. */
HRESULT WINAPI ExUxtHitTestThemeBackground(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, DWORD dwOptions,
                                           const UXT_RECT *pRect, HRGN hrgn, UXT_POINT ptTest, WORD *pwHitTestCode)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)dwOptions; (void)pRect; (void)hrgn; (void)ptTest;
    (void)pwHitTestCode;
    return UxtOpenThemeHandle(hTheme);
}

/* XP #91, 0x5AD7A35A and #89, 0x5AD8AEF2: FALSE, with the handle's HRESULT
   as the last error. */
BOOL WINAPI ExUxtIsThemePartDefined(HTHEME hTheme, int iPartId, int iStateId)
{
    (void)iPartId; (void)iStateId;
    SetLastError((DWORD)UxtOpenThemeHandle(hTheme));
    return FALSE;
}

BOOL WINAPI ExUxtIsThemeBackgroundPartiallyTransparent(HTHEME hTheme, int iPartId, int iStateId)
{
    (void)iPartId; (void)iStateId;
    SetLastError((DWORD)UxtOpenThemeHandle(hTheme));
    return FALSE;
}

/*===========================================================================
  Theme properties with a theme handle: the output pointer first
  (E_POINTER), then the handle.
===========================================================================*/

/* GetThemeColor, GetThemeEnumValue and GetThemeInt are one function in XP
   (#54 / #56 / #59, 0x5AD7459D): a writable 4-byte output. */
HRESULT WINAPI ExUxtGetThemeColor(HTHEME hTheme, int iPartId, int iStateId, int iPropId, int *piVal)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(piVal, sizeof(int)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #69, 0x5AD8CA91. */
HRESULT WINAPI ExUxtGetThemeMetric(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, int iPropId, int *piVal)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(piVal, sizeof(int)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #53, 0x5AD7BEA5. */
HRESULT WINAPI ExUxtGetThemeBool(HTHEME hTheme, int iPartId, int iStateId, int iPropId, BOOL *pfVal)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pfVal, sizeof(BOOL)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #71, 0x5AD9BF85: a POINT. */
HRESULT WINAPI ExUxtGetThemePosition(HTHEME hTheme, int iPartId, int iStateId, int iPropId, UXT_POINT *pPoint)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pPoint, sizeof(UXT_POINT)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #58, 0x5AD7BE06: a LOGFONTW. */
HRESULT WINAPI ExUxtGetThemeFont(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, int iPropId,
                                 UXT_LOGFONTW *pFont)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pFont, sizeof(UXT_LOGFONTW)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #74, 0x5AD7BF0A: a RECT. */
HRESULT WINAPI ExUxtGetThemeRect(HTHEME hTheme, int iPartId, int iStateId, int iPropId, UXT_RECT *pRect)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pRect, sizeof(UXT_RECT)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #68, 0x5AD7B0D2: writable MARGINS, the rectangle readable where given. */
HRESULT WINAPI ExUxtGetThemeMargins(HTHEME hTheme, HDC hdc, int iPartId, int iStateId, int iPropId,
                                    const UXT_RECT *prc, void *pMargins)
{
    (void)hdc; (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pMargins, 16))
        return UxtMakeError32(UXT_E_POINTER);
    if (prc != NULL && IsBadReadPtr(prc, sizeof(UXT_RECT)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #67, 0x5AD9BFF1: an INTLIST (44 bytes). */
HRESULT WINAPI ExUxtGetThemeIntList(HTHEME hTheme, int iPartId, int iStateId, int iPropId, void *pIntList)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pIntList, 0x2C))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* XP #72, 0x5AD9BF19: a PROPERTYORIGIN. */
HRESULT WINAPI ExUxtGetThemePropertyOrigin(HTHEME hTheme, int iPartId, int iStateId, int iPropId, int *pOrigin)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pOrigin, sizeof(int)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/* GetThemeFilename and GetThemeString are one function in XP (#57 / #75,
   0x5AD9C05D): cchMaxBuffChars writable characters. */
HRESULT WINAPI ExUxtGetThemeFilename(HTHEME hTheme, int iPartId, int iStateId, int iPropId,
                                     LPWSTR pszThemeFileName, int cchMaxBuffChars)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (IsBadWritePtr(pszThemeFileName, UxtCharBytes(cchMaxBuffChars)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtOpenThemeHandle(hTheme);
}

/*===========================================================================
  The Classic* functions (XP's ordinal-only #43..#46): the system's own
  metrics, past uxtheme's hooks. Without a visual style no hooks are
  installed, and XP's code takes its other path: ENTER_CLASSICSYSMETCALL
  (0x5AD89A63) asks IsAppThemed whether to take its metrics lock -- which
  leaves the thread's last error at 0 -- then user32's own function runs, and
  LEAVE_CLASSICSYSMETCALL releases no lock.
===========================================================================*/
static void UxtEnterClassicSystemMetricsCall(void)
{
    (void)ExUxtIsAppThemed();          /* FALSE: no lock to take; the last error is now 0 */
}

int WINAPI ExUxtClassicGetSystemMetrics(int index)                                 /* #43, 0x5AD74732 */
{
    UxtEnterClassicSystemMetricsCall();
    return GetSystemMetrics(index);
}

BOOL WINAPI ExUxtClassicSystemParametersInfoA(UINT action, UINT uiParam, PVOID pvParam, UINT winIni)  /* #44 */
{
    UxtEnterClassicSystemMetricsCall();
    return SystemParametersInfoA(action, uiParam, pvParam, winIni);
}

BOOL WINAPI ExUxtClassicSystemParametersInfoW(UINT action, UINT uiParam, PVOID pvParam, UINT winIni)  /* #45 */
{
    UxtEnterClassicSystemMetricsCall();
    return SystemParametersInfoW(action, uiParam, pvParam, winIni);
}

BOOL WINAPI ExUxtClassicAdjustWindowRectEx(UXT_RECT *rect, DWORD style, BOOL menu, DWORD exStyle)     /* #46 */
{
    UxtEnterClassicSystemMetricsCall();
    return AdjustWindowRectEx(rect, style, menu, exStyle);
}

/*===========================================================================
  System metrics through the theme API. With a NULL theme they are the
  system's classic ones; a non-NULL handle is checked first and, invalid,
  ends the call with its HRESULT as the last error (or the result).
===========================================================================*/

/* XP #77, 0x5AD8CB82. */
COLORREF WINAPI ExUxtGetThemeSysColor(HTHEME hTheme, int iColorId)
{
    if (hTheme != NULL) {
        SetLastError((DWORD)UxtOpenThemeHandle(hTheme));
        return 0;
    }
    SetLastError(0);
    return GetSysColor(iColorId);
}

/* XP #78, 0x5AD9D04D: as GetThemeSysColor, without clearing the last error. */
HBRUSH WINAPI ExUxtGetThemeSysColorBrush(HTHEME hTheme, int iColorId)
{
    if (hTheme != NULL) {
        SetLastError((DWORD)UxtOpenThemeHandle(hTheme));
        return NULL;
    }
    return GetSysColorBrush(iColorId);
}

/* XP #81, 0x5AD9D2AE: ClassicGetSystemMetrics with a NULL theme. */
int WINAPI ExUxtGetThemeSysSize(HTHEME hTheme, int iSizeId)
{
    SetLastError(0);
    if (hTheme != NULL) {
        SetLastError((DWORD)UxtOpenThemeHandle(hTheme));
        return 0;
    }
    return ExUxtClassicGetSystemMetrics(iSizeId);
}

/* XP #76, 0x5AD9D167: with a NULL theme only TMT_FLATMENUS has a value --
   ClassicSystemParametersInfoW(SPI_GETFLATMENU), Windows XP's flat-menu
   setting. Windows 2000's user32 does not know that request
   (ERROR_INVALID_PARAMETER); its menus are the ones XP draws with the setting
   off, so the answer is XP's for "off": FALSE after a successful query, last
   error 0. Any other failure is left as user32 reported it, as on XP. */
BOOL WINAPI ExUxtGetThemeSysBool(HTHEME hTheme, int iBoolId)
{
    BOOL flatMenus = FALSE;
    if (hTheme != NULL) {
        SetLastError((DWORD)UxtOpenThemeHandle(hTheme));
        return FALSE;
    }
    SetLastError(0);
    if (iBoolId != UXT_TMT_FLATMENUS)
        return FALSE;
    if (ExUxtClassicSystemParametersInfoW(UXT_SPI_GETFLATMENU, 0, &flatMenus, 0))
        return flatMenus;
    if (GetLastError() == UXT_ERROR_INVALID_PARAMETER)
        SetLastError(0);
    return FALSE;
}

/* XP #79, 0x5AD9C979: a non-NULL theme is checked first; then a writable
   LOGFONTW (E_POINTER), a font id from TMT_CAPTIONFONT to TMT_ICONTITLEFONT
   (E_INVALIDARG); the icon-title font from SPI_GETICONTITLELOGFONT, the
   others from SPI_GETNONCLIENTMETRICS (a zeroed 500-byte NONCLIENTMETRICSW);
   a failed query is its last error's HRESULT. */
HRESULT WINAPI ExUxtGetThemeSysFont(HTHEME hTheme, int iFontId, UXT_LOGFONTW *plf)
{
    UXT_NONCLIENTMETRICSW metrics;
    const UXT_LOGFONTW *font;
    BYTE *metricsBytes = (BYTE *)&metrics;
    ULONG i;

    if (hTheme != NULL)
        return UxtMakeError32(UxtOpenThemeHandle(hTheme));
    if (IsBadWritePtr(plf, sizeof(UXT_LOGFONTW)))
        return UxtMakeError32(UXT_E_POINTER);
    if (iFontId < UXT_TMT_FIRSTFONT || iFontId > UXT_TMT_LASTFONT)
        return UxtMakeError32(UXT_E_INVALIDARG);
    if (iFontId == UXT_TMT_LASTFONT)
        return ExUxtClassicSystemParametersInfoW(UXT_SPI_GETICONTITLELOGFONT, sizeof(UXT_LOGFONTW), plf, 0)
               ? UXT_S_OK : UxtMakeErrorLast();
    for (i = 0; i < sizeof(metrics); i++)
        metricsBytes[i] = 0;
    metrics.cbSize = sizeof(metrics);
    if (!ExUxtClassicSystemParametersInfoW(UXT_SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0))
        return UxtMakeErrorLast();
    switch (iFontId) {
    case 801: font = &metrics.lfCaptionFont;   break;   /* TMT_CAPTIONFONT      */
    case 802: font = &metrics.lfSmCaptionFont; break;   /* TMT_SMALLCAPTIONFONT */
    case 803: font = &metrics.lfMenuFont;      break;   /* TMT_MENUFONT         */
    case 804: font = &metrics.lfStatusFont;    break;   /* TMT_STATUSFONT       */
    default:  font = &metrics.lfMessageFont;   break;   /* TMT_MSGBOXFONT (805) */
    }
    *plf = *font;
    return UXT_S_OK;
}

/* XP #80, 0x5AD9CB9D and #82, 0x5AD9CAFD: these read the theme's own values,
   so even a NULL theme is a handle to check -- E_HANDLE. */
HRESULT WINAPI ExUxtGetThemeSysInt(HTHEME hTheme, int iIntId, int *piValue)
{
    (void)iIntId; (void)piValue;
    return UxtOpenThemeHandle(hTheme);
}

HRESULT WINAPI ExUxtGetThemeSysString(HTHEME hTheme, int iStringId, LPWSTR pszStringBuff, int cchMaxStringChars)
{
    (void)iStringId; (void)pszStringBuff; (void)cchMaxStringChars;
    return UxtOpenThemeHandle(hTheme);
}

/*===========================================================================
  The current theme.
===========================================================================*/

/* GetCurrentThemeName (XP #42, 0x5AD7B76A): writable buffers (the colour and
   size ones only where given; E_POINTER), then CAppInfo::OpenWindowThemeFile
   for no window, which finds no theme file:
   HRESULT_FROM_WIN32(ERROR_NOT_FOUND), the buffers untouched. */
HRESULT WINAPI ExUxtGetCurrentThemeName(LPWSTR pszThemeFileName, int cchMaxNameChars, LPWSTR pszColorBuff,
                                        int cchMaxColorChars, LPWSTR pszSizeBuff, int cchMaxSizeChars)
{
    if (IsBadWritePtr(pszThemeFileName, UxtCharBytes(cchMaxNameChars)) ||
        (pszColorBuff != NULL && IsBadWritePtr(pszColorBuff, UxtCharBytes(cchMaxColorChars))))
        return UxtMakeError32(UXT_E_POINTER);
    if (pszSizeBuff != NULL && IsBadWritePtr(pszSizeBuff, UxtCharBytes(cchMaxSizeChars)))
        return UxtMakeError32(UXT_E_POINTER);
    return UxtMakeError32(UXT_E_NOT_FOUND);
}

/*===========================================================================
  The user's theme settings, as XP keeps them: values under
  HKCU\Software\Microsoft\Windows\CurrentVersion\ThemeManager in the hive of
  the user the thread runs as (CCurrentUser: RegOpenCurrentUser), numbers
  written in decimal as REG_SZ, strings as REG_SZ or, with a '%', as
  REG_EXPAND_SZ.
===========================================================================*/
static const WCHAR kThemeManagerKey[] = {
    'S','o','f','t','w','a','r','e','\\','M','i','c','r','o','s','o','f','t','\\','W','i','n','d','o','w','s',
    '\\','C','u','r','r','e','n','t','V','e','r','s','i','o','n','\\','T','h','e','m','e','M','a','n','a','g',
    'e','r', 0 };
static const WCHAR kPoliciesSystemKey[] = {
    'S','o','f','t','w','a','r','e','\\','M','i','c','r','o','s','o','f','t','\\','W','i','n','d','o','w','s',
    '\\','C','u','r','r','e','n','t','V','e','r','s','i','o','n','\\','P','o','l','i','c','i','e','s','\\',
    'S','y','s','t','e','m', 0 };
static const WCHAR kAppearanceKey[] = {
    'C','o','n','t','r','o','l',' ','P','a','n','e','l','\\','A','p','p','e','a','r','a','n','c','e', 0 };
static const WCHAR kRemoteSubKey[] = { '\\','R','e','m','o','t','e','\\', 0 };
static const WCHAR kThemeActive[] = { 'T','h','e','m','e','A','c','t','i','v','e', 0 };
static const WCHAR kDllName[] = { 'D','l','l','N','a','m','e', 0 };
static const WCHAR kColorName[] = { 'C','o','l','o','r','N','a','m','e', 0 };
static const WCHAR kSizeName[] = { 'S','i','z','e','N','a','m','e', 0 };
static const WCHAR kLoadedBefore[] = { 'L','o','a','d','e','d','B','e','f','o','r','e', 0 };
static const WCHAR kLastUserLangId[] = { 'L','a','s','t','U','s','e','r','L','a','n','g','I','D', 0 };
static const WCHAR kSetVisualStyle[] = { 'S','e','t','V','i','s','u','a','l','S','t','y','l','e', 0 };
static const WCHAR kCurrentScheme[] = { 'C','u','r','r','e','n','t', 0 };
static const WCHAR kNewCurrentScheme[] = { 'N','e','w','C','u','r','r','e','n','t', 0 };
static const WCHAR kEmptyString[] = { 0 };
static const WCHAR kOneSpace[] = { ' ', 0 };

/* StringCchCopyW as XP's SafeStringCchCopyW (0x5AD7B6A3) calls it: no
   destination is E_INVALIDARG, no room S_OK with nothing written, no source
   an empty string; a source that does not fit is cut, terminated and
   reported as STRSAFE_E_INSUFFICIENT_BUFFER. */
static HRESULT UxtStringCopy(LPWSTR destination, ULONG capacity, LPCWSTR source)
{
    ULONG i;
    if (destination == NULL)
        return UxtMakeError32(UXT_E_INVALIDARG);
    if (capacity == 0)
        return UXT_S_OK;
    if (source == NULL) {
        destination[0] = 0;
        return UXT_S_OK;
    }
    if (capacity > 0x7FFFFFFFu)
        return UXT_E_INVALIDARG;
    for (i = 0; i + 1 < capacity && source[i] != 0; i++)
        destination[i] = source[i];
    destination[i] = 0;
    return source[i] != 0 ? UXT_E_INSUFFICIENT_BUFFER : UXT_S_OK;
}

/* string2number (XP 0x5AD7C3AF): an optional sign, "0x"/"0X" for
   hexadecimal, then digits up to the first character that is not one. */
static int UxtStringToNumber(LPCWSTR text)
{
    int base = 10, value = 0, sign = 1;
    if (*text == '-') { sign = -1; text++; }
    else if (*text == '+') { text++; }
    if (*text == '0') {
        text++;
        if (*text == 'X' || *text == 'x') { base = 16; text++; }
    }
    for (;; text++) {
        WCHAR c = *text;
        if (c >= '0' && c <= '9')                    value = base * value + (c - '0');
        else if (c >= 'A' && c <= 'F' && base != 10) value = base * value + (c - 'A' + 10);
        else if (c >= 'a' && c <= 'f' && base != 10) value = base * value + (c - 'a' + 10);
        else break;
    }
    return sign * value;
}

/* A string read from the registry is expanded when it is REG_EXPAND_SZ or
   holds a '%' (XP's GetCurrentUserString / RegistryStrRead): expanded from
   a copy into the caller's buffer; a result longer than the buffer is
   HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER). */
static HRESULT UxtExpandInPlace(LPWSTR text, ULONG capacity, DWORD valueType)
{
    BOOL hasPercent = FALSE;
    LPWSTR copy;
    int i, length;
    DWORD expandedChars;
    HRESULT result = UXT_S_OK;
    for (i = 0; text[i] != 0; i++)
        if (text[i] == '%') hasPercent = TRUE;
    if (valueType != UXT_REG_EXPAND_SZ && !hasPercent)
        return UXT_S_OK;
    length = lstrlenW(text);
    copy = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, ((SIZE_T)length + 1) * sizeof(WCHAR));
    if (copy == NULL)
        return UXT_S_OK;                    /* XP: nothing expanded, no error */
    for (i = 0; i <= length; i++)
        copy[i] = text[i];
    expandedChars = ExpandEnvironmentStringsW(copy, text, capacity);
    if (expandedChars > capacity)
        result = UxtMakeError32(UXT_ERROR_INSUFFICIENT_BUFFER);
    HeapFree(GetProcessHeap(), 0, copy);
    return result;
}

/* A string value as RegQueryValueExW left it in a buffer of 'capacity'
   characters, made a terminated string: a value stored without its
   terminator ends where its data ends (XP's code would read on past it). */
static void UxtTerminateRegistryString(LPWSTR buffer, ULONG capacity, DWORD bytesRead)
{
    ULONG characters = bytesRead / sizeof(WCHAR);
    if (capacity == 0)
        return;
    if (characters >= capacity)
        characters = capacity - 1;
    if (characters == 0 || buffer[characters - 1] != 0)
        buffer[characters] = 0;
}

/* CCurrentUser (XP 0x5AD8BBF3): the user's hive, NULL when it cannot be
   opened (every registry call on a NULL key then fails, as on XP). */
static HKEY UxtOpenUserHive(DWORD access)
{
    HKEY hive = NULL;
    if (RegOpenCurrentUser(access, &hive) != 0)
        hive = NULL;
    return hive;
}

static void UxtCloseKey(HKEY key)
{
    if (key != NULL)
        RegCloseKey(key);
}

/* GetCurrentUserString (XP 0x5AD7C909): a string value of a key in the
   user's hive, or 'defaultText' when there is none; expanded as above. */
static HRESULT UxtGetCurrentUserString(LPCWSTR keyName, LPCWSTR valueName, LPCWSTR defaultText, LPWSTR buffer,
                                       ULONG capacity)
{
    HKEY hive, key = NULL;
    DWORD valueType = 0, bytes = capacity * sizeof(WCHAR);
    HRESULT result = UXT_S_OK;
    BOOL haveText;

    if (buffer == NULL)
        return UxtMakeError32(UXT_E_INVALIDARG);
    hive = UxtOpenUserHive(UXT_KEY_READ_WRITE);
    if (RegOpenKeyExW(hive, keyName, 0, UXT_KEY_QUERY_VALUE, &key) == 0 &&
        RegQueryValueExW(key, valueName, NULL, &valueType, (BYTE *)buffer, &bytes) == 0) {
        UxtTerminateRegistryString(buffer, capacity, bytes);
        haveText = TRUE;
    } else {
        result = UxtStringCopy(buffer, capacity, defaultText);
        haveText = result >= 0;
    }
    if (haveText)
        result = UxtExpandInPlace(buffer, capacity, valueType);
    UxtCloseKey(key);
    UxtCloseKey(hive);
    return result;
}

static HRESULT UxtGetCurrentUserThemeString(LPCWSTR valueName, LPCWSTR defaultText, LPWSTR buffer, ULONG capacity)
{
    return UxtGetCurrentUserString(kThemeManagerKey, valueName, defaultText, buffer, capacity);
}

/* GetCurrentUserThemeInt (XP 0x5AD8BC30): a number written as text, or
   'defaultValue'. */
static int UxtGetCurrentUserThemeInt(LPCWSTR valueName, int defaultValue)
{
    HKEY hive = UxtOpenUserHive(UXT_KEY_READ_WRITE), key = NULL;
    WCHAR numberText[UXT_REGISTRY_NUMBER_BYTES / sizeof(WCHAR) + 1];
    DWORD valueType = 0, bytes = UXT_REGISTRY_NUMBER_BYTES;
    int value = defaultValue;
    if (RegOpenKeyExW(hive, kThemeManagerKey, 0, UXT_KEY_QUERY_VALUE, &key) == 0 &&
        RegQueryValueExW(key, valueName, NULL, &valueType, (BYTE *)numberText, &bytes) == 0) {
        UxtTerminateRegistryString(numberText, sizeof(numberText) / sizeof(WCHAR), bytes);
        value = UxtStringToNumber(numberText);
    }
    UxtCloseKey(key);
    UxtCloseKey(hive);
    return value;
}

/* SetCurrentUserThemeInt (XP 0x5AD8A2F4): the number in decimal, REG_SZ. */
static void UxtSetCurrentUserThemeInt(LPCWSTR valueName, int value)
{
    HKEY hive = UxtOpenUserHive(UXT_KEY_READ_WRITE), key = NULL;
    WCHAR numberText[12], digitsReversed[11];
    ULONG magnitude = value < 0 ? (ULONG)0 - (ULONG)value : (ULONG)value;
    int length = 0, digitCount = 0;
    do {
        digitsReversed[digitCount++] = (WCHAR)('0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude != 0);
    if (value < 0)
        numberText[length++] = '-';
    while (digitCount > 0)
        numberText[length++] = digitsReversed[--digitCount];
    numberText[length] = 0;
    if (RegCreateKeyExW(hive, kThemeManagerKey, 0, NULL, 0, UXT_KEY_SET_VALUE, NULL, &key, NULL) == 0)
        RegSetValueExW(key, valueName, 0, UXT_REG_SZ, (const BYTE *)numberText,
                       (DWORD)(length + 1) * sizeof(WCHAR));
    UxtCloseKey(key);
    UxtCloseKey(hive);
}

/* SetCurrentUserString (XP 0x5AD8A173): REG_EXPAND_SZ when the text holds a
   '%', else REG_SZ; no text is the empty string. */
static void UxtSetCurrentUserThemeString(LPCWSTR valueName, LPCWSTR text)
{
    HKEY hive = UxtOpenUserHive(UXT_KEY_READ_WRITE), key = NULL;
    DWORD valueType = UXT_REG_SZ;
    int i;
    if (text == NULL)
        text = kEmptyString;
    for (i = 0; text[i] != 0; i++)
        if (text[i] == '%') valueType = UXT_REG_EXPAND_SZ;
    if (RegCreateKeyExW(hive, kThemeManagerKey, 0, NULL, 0, UXT_KEY_SET_VALUE, NULL, &key, NULL) == 0)
        RegSetValueExW(key, valueName, 0, valueType, (const BYTE *)text,
                       (DWORD)(lstrlenW(text) + 1) * sizeof(WCHAR));
    UxtCloseKey(key);
    UxtCloseKey(hive);
}

/* DeleteCurrentUserThemeValue (XP 0x5AD9D668). */
static void UxtDeleteCurrentUserThemeValue(LPCWSTR valueName)
{
    HKEY hive = UxtOpenUserHive(UXT_KEY_SET_AND_CREATE), key = NULL;
    if (RegCreateKeyExW(hive, kThemeManagerKey, 0, NULL, 0, UXT_KEY_SET_VALUE, NULL, &key, NULL) == 0)
        RegDeleteValueW(key, valueName);
    UxtCloseKey(key);
    UxtCloseKey(hive);
}

/* CThemeServices::UpdateThemeRegistry (XP 0x5AD8A21C), the forms this DLL
   reaches -- XP's always answers S_OK:
     * onlyActiveFlag (EnableTheming): "off" writes ThemeActive "0"; "on"
       writes "1" only when a visual style is named (DllName);
     * otherwise (the visual-style policy): "off" writes ThemeActive "0" and
       forgets the style (DllName, ColorName, SizeName, LoadedBefore,
       LastUserLangID); "on" writes ThemeActive "1" and, when the style's full
       path differs from DllName, names it and forgets the rest.
   XP's sixth argument -- record everything about a style just loaded, used
   by ApplyTheme when the Themes service loads one -- has no caller here. */
static void UxtUpdateThemeRegistry(BOOL themeOn, LPCWSTR themeFile, BOOL onlyActiveFlag)
{
    WCHAR fullPath[UXT_MAX_PATH], currentStyle[UXT_MAX_PATH];
    if (!themeOn) {
        UxtSetCurrentUserThemeInt(kThemeActive, 0);
        if (onlyActiveFlag)
            return;
        UxtDeleteCurrentUserThemeValue(kDllName);
        UxtDeleteCurrentUserThemeValue(kColorName);
        UxtDeleteCurrentUserThemeValue(kSizeName);
        UxtDeleteCurrentUserThemeValue(kLoadedBefore);
        UxtDeleteCurrentUserThemeValue(kLastUserLangId);
        return;
    }
    if (onlyActiveFlag) {
        UxtGetCurrentUserThemeString(kDllName, kEmptyString, currentStyle, UXT_MAX_PATH);
        if (currentStyle[0] != 0)
            UxtSetCurrentUserThemeInt(kThemeActive, 1);
        return;
    }
    if (GetFullPathNameW(themeFile, UXT_MAX_PATH, fullPath, NULL) == 0)
        UxtStringCopy(fullPath, UXT_MAX_PATH, themeFile);
    UxtSetCurrentUserThemeInt(kThemeActive, 1);
    UxtGetCurrentUserThemeString(kDllName, kEmptyString, currentStyle, UXT_MAX_PATH);
    if (lstrcmpiW(currentStyle, fullPath) != 0) {
        UxtSetCurrentUserThemeString(kDllName, fullPath);
        UxtDeleteCurrentUserThemeValue(kLoadedBefore);
        UxtDeleteCurrentUserThemeValue(kLastUserLangId);
        UxtDeleteCurrentUserThemeValue(kColorName);
        UxtDeleteCurrentUserThemeValue(kSizeName);
    }
}

/* IsRemoteThemeDisabled (XP 0x5AD7C7CA): in a Terminal Services session, a
   ThemeManager\Remote\<session id> key turns theme handling off. */
static BOOL UxtIsRemoteThemeDisabled(void)
{
    HKEY hive = UxtOpenUserHive(UXT_KEY_READ_WRITE), key = NULL;
    BOOL disabled = FALSE;
    if (GetSystemMetrics(UXT_SM_REMOTESESSION) != 0) {
        WCHAR keyPath[UXT_MAX_PATH], digitsReversed[11];
        ULONG sessionId = UxtCurrentSessionId(), length = 0;
        int digitCount = 0, i;
        for (i = 0; kThemeManagerKey[i] != 0; i++) keyPath[length++] = kThemeManagerKey[i];
        for (i = 0; kRemoteSubKey[i] != 0; i++) keyPath[length++] = kRemoteSubKey[i];
        do {
            digitsReversed[digitCount++] = (WCHAR)('0' + sessionId % 10);
            sessionId /= 10;
        } while (sessionId != 0);
        while (digitCount > 0)
            keyPath[length++] = digitsReversed[--digitCount];
        keyPath[length] = 0;
        if (RegOpenKeyExW(hive, keyPath, 0, UXT_KEY_QUERY_VALUE, &key) == 0) {
            RegCloseKey(key);
            disabled = TRUE;
        }
    }
    UxtCloseKey(hive);
    return disabled;
}

/* CThemeServices::ThemeEnforcedByPolicy (XP 0x5AD7C6C1): the policy value
   HKCU\...\Policies\System "SetVisualStyle" -- empty forces the classic
   style, a path forces that visual style. Enforced is TRUE for an empty
   value while a style is active, and for a path to an existing file; with
   'applyToSettings' the user's settings are brought in line (XP's
   RegistryStrRead, 0x5AD8C169, reads the value). */
static BOOL UxtThemeEnforcedByPolicy(BOOL themeActive, BOOL applyToSettings)
{
    HKEY hive = UxtOpenUserHive(UXT_KEY_READ_WRITE), key = NULL;
    WCHAR policyStyle[UXT_THEMENAME_CHARS];
    DWORD valueType = 0, bytes = sizeof(policyStyle);
    BOOL enforced = FALSE;

    if (RegOpenKeyExW(hive, kPoliciesSystemKey, 0, UXT_KEY_QUERY_VALUE, &key) == 0) {
        UxtStringCopy(policyStyle, UXT_THEMENAME_CHARS, kOneSpace);
        if (RegQueryValueExW(key, kSetVisualStyle, NULL, &valueType, (BYTE *)policyStyle, &bytes) == 0) {
            UxtTerminateRegistryString(policyStyle, UXT_THEMENAME_CHARS, bytes);
            if (UxtExpandInPlace(policyStyle, UXT_THEMENAME_CHARS, valueType) >= 0) {
                if (policyStyle[0] == 0) {
                    if (themeActive) {
                        if (applyToSettings)
                            UxtUpdateThemeRegistry(FALSE, NULL, FALSE);
                        enforced = TRUE;
                    }
                } else if (GetFileAttributesW(policyStyle) != UXT_INVALID_FILE_ATTRIBUTES) {   /* FileExists */
                    if (applyToSettings)
                        UxtUpdateThemeRegistry(TRUE, policyStyle, FALSE);
                    enforced = TRUE;
                }
            }
        }
        RegCloseKey(key);
    }
    UxtCloseKey(hive);
    return enforced;
}

/* CThemeServices::ThemeSettingsModified (XP 0x5AD7C820): the classic
   appearance scheme was changed since the style was chosen ("NewCurrent"
   present and different from "Current"). */
static BOOL UxtThemeSettingsModified(void)
{
    WCHAR currentScheme[UXT_MAX_PATH], newScheme[UXT_MAX_PATH];
    UxtGetCurrentUserString(kAppearanceKey, kCurrentScheme, kOneSpace, currentScheme, UXT_MAX_PATH);
    UxtGetCurrentUserString(kAppearanceKey, kNewCurrentScheme, kOneSpace, newScheme, UXT_MAX_PATH);
    return lstrcmpW(newScheme, kOneSpace) != 0 && lstrcmpW(currentScheme, newScheme) != 0;
}

/* CThemeServices::InitUserTheme(FALSE) (XP 0x5AD7C325) as it runs with no
   Themes service: the visual-style policy is applied to the user's
   settings, and whether a style is chosen is worked out; loading that style
   (LoadCurrentTheme) and applying "no style" (ApplyTheme) both need the
   Themes service -- CThemeServices::ConnectedToService finds no
   \ThemeApiPort -- and fail without touching anything. Under the policy XP
   would also schedule its visual-style installer for the next logon
   (ApplyDefaultMetrics: a RunOnce entry for themeui.dll /InstallVS);
   Windows 2000 has no themeui.dll and ExWrapper loads no visual style, so
   nothing is scheduled. XP's InitUserTheme always answers S_OK. */
static HRESULT UxtInitUserTheme(void)
{
    int themeActive = 0;
    if (!UxtIsRemoteThemeDisabled()) {
        BOOL enforced;
        themeActive = UxtGetCurrentUserThemeInt(kThemeActive, 0);
        enforced = UxtThemeEnforcedByPolicy(themeActive != 0, TRUE);
        if (enforced)
            themeActive = UxtGetCurrentUserThemeInt(kThemeActive, 0);
        if (themeActive != 0 && UxtThemeSettingsModified())
            themeActive = 0;
    }
    (void)themeActive;   /* a chosen style would be loaded here: that needs the Themes service */
    return UXT_S_OK;
}

/* EnableTheming (XP #41, 0x5AD9D01E) = CThemeServices::AdjustTheme
   (0x5AD9B769): the user's choice is recorded (UpdateThemeRegistry, only the
   ThemeActive flag), then InitUserTheme. S_OK. */
HRESULT WINAPI ExUxtEnableTheming(BOOL fEnable)
{
    UxtUpdateThemeRegistry(fEnable != FALSE, NULL, TRUE);
    return UxtInitUserTheme();
}

/*===========================================================================
  GetThemeDocumentationProperty (XP #55, 0x5AD9D3AF): a documentation
  property ("DisplayName", "Author", ...) of a visual-style file named by
  path -- which needs no visual style to be in use.

    1. readable theme name (261 characters) and property name (260), a
       writable value buffer -- else E_POINTER;
    2. LoadThemeLibrary (XP 0x5AD7C493): the file as a data file, with a
       PACKTHEM_VERSION resource #1 of two bytes holding 3 -- else
       HRESULT_FROM_WIN32(ERROR_BAD_FORMAT); a file that does not load: its
       last error;
    3. the property's index among the documentation properties
       (CThemeParser::GetPropertyNum, XP 0x5AD9E3B6: ids 601..608, names
       compared ASCII-case-insensitively) and its string, resource
       5000 + index (LoadStringW cuts a long one to the buffer);
    4. without one: the file's "themes_ini" text (type TEXTFILE) is scanned
       by XP's theme parser in documentation mode (ParseThemeBuffer with
       flags 0x101) for the [documentation] section, and the property's
       value is copied (StringCchCopy). A property not found:
       HRESULT_FROM_WIN32(ERROR_NOT_FOUND); text that is not a theme
       description: XP's parse error, 0x80070648.
   The library is freed in every case (FreeLibrary(NULL) included, as XP).
===========================================================================*/

/* The documentation properties, TMT_DISPLAYNAME (601) .. TMT_DESCRIPTION
   (608), in id order. */
static const char *const kDocumentationPropertyNames[] = {
    "DisplayName", "ToolTip", "Company", "Author", "Copyright", "URL", "Version", "Description" };
#define UXT_DOC_PROPERTY_COUNT  (sizeof(kDocumentationPropertyNames) / sizeof(kDocumentationPropertyNames[0]))
#define UXT_DOC_STRING_BASE     5000u

/* AsciiStrCmpI (XP 0x5AD76A30): only A-Z are folded. */
static int UxtAsciiCompareNoCase(LPCWSTR wide, const char *ascii)
{
    WCHAR left, right;
    do {
        left = *wide++;
        right = (WCHAR)(BYTE)*ascii++;
        if (left >= 'A' && left <= 'Z') left = (WCHAR)(left + ('a' - 'A'));
        if (right >= 'A' && right <= 'Z') right = (WCHAR)(right + ('a' - 'A'));
    } while (left != 0 && left == right);
    return (int)left - (int)right;
}

static HRESULT UxtDocumentationPropertyIndex(LPCWSTR propertyName, int *index)
{
    ULONG i;
    for (i = 0; i < UXT_DOC_PROPERTY_COUNT; i++)
        if (UxtAsciiCompareNoCase(propertyName, kDocumentationPropertyNames[i]) == 0) {
            *index = (int)i;
            return UXT_S_OK;
        }
    return UxtMakeError32(UXT_E_NOT_FOUND);
}

/* GetPtrToResource (XP 0x5AD7C428). */
static HRESULT UxtResourceData(HMODULE module, LPCWSTR type, LPCWSTR name, const void **data, DWORD *size)
{
    HANDLE resourceInfo = FindResourceW(module, name, type), resourceHandle;
    DWORD resourceSize;
    const void *resourcePointer;
    if (resourceInfo == NULL)
        return UxtMakeErrorLast();
    resourceSize = SizeofResource(module, resourceInfo);
    if (resourceSize == 0 || (resourceHandle = LoadResource(module, resourceInfo)) == NULL ||
        (resourcePointer = LockResource(resourceHandle)) == NULL)
        return UxtMakeErrorLast();
    *data = resourcePointer;
    if (size != NULL)
        *size = resourceSize;
    return UXT_S_OK;
}

static HRESULT UxtLoadThemeLibrary(LPCWSTR path, HMODULE *library)
{
    static const WCHAR kVersionType[] = { 'P','A','C','K','T','H','E','M','_','V','E','R','S','I','O','N', 0 };
    HMODULE module = LoadLibraryExW(path, NULL, UXT_LOAD_LIBRARY_AS_DATAFILE);
    const void *versionData;
    DWORD versionSize = 0;
    if (module == NULL)
        return UxtMakeErrorLast();
    if (UxtResourceData(module, kVersionType, (LPCWSTR)(ULONG_PTR)1, &versionData, &versionSize) >= 0 &&
        versionSize == 2 && *(const USHORT *)versionData == 3) {
        *library = module;
        return UXT_S_OK;
    }
    FreeLibrary(module);
    return UxtMakeError32(UXT_E_BAD_FORMAT);
}

/* AllocateTextResource (XP 0x5AD8417B): a TEXTFILE resource as a terminated
   string, a leading byte-order mark dropped. */
static HRESULT UxtTextResource(HMODULE module, LPCWSTR name, LPWSTR *text)
{
    static const WCHAR kTextFileType[] = { 'T','E','X','T','F','I','L','E', 0 };
    const WCHAR *resourceText;
    DWORD resourceBytes = 0, characters, i;
    LPWSTR copy;
    HRESULT result = UxtResourceData(module, kTextFileType, name, (const void **)&resourceText, &resourceBytes);
    if (result < 0)
        return result;
    characters = (resourceBytes + 1) / 2;
    if (characters != 0 && resourceText[0] == 0xFEFF) {
        characters--;
        resourceText++;
    }
    copy = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, ((SIZE_T)characters + 1) * sizeof(WCHAR));
    if (copy == NULL)
        return UxtMakeError32(UXT_E_OUTOFMEMORY);
    for (i = 0; i < characters; i++)
        copy[i] = resourceText[i];
    copy[characters] = 0;
    *text = copy;
    return UXT_S_OK;
}

/*---------------------------------------------------------------------------
  XP's theme-file scanner (CScanner) over a text held in memory
  (AttachMultiLineBuffer): the text is read a line at a time into a line
  buffer; white space is what GetStringTypeW calls C1_SPACE; ';' starts a
  comment running to the end of the line; names are alphanumeric characters,
  '_' and '-'. ("lineFresh": a line has been read and nothing on it consumed
  yet -- then SkipSpaces moves on to the next line by itself.)

  The line's length: XP's line buffer holds 256 characters (CScanner +0x008),
  but its ReadNextLine copies a line without a bound. A longer line runs on
  into the file-name field that follows (+0x208, used only in parse-error
  reports) and is used whole, up to 517 characters; one more would overwrite
  the scanner's own position in the text (+0x414). So the buffer here holds
  517 characters -- every line XP reads intact is read the same -- and a
  longer line is cut instead of corrupting anything.
---------------------------------------------------------------------------*/
#define UXT_SCANNER_LINE_CHARS ((0x414 - 0x008) / 2)    /* 518: 517 characters and the NUL */

typedef struct {
    LPCWSTR position;                          /* CScanner +0x000: where scanning is    */
    WCHAR   line[UXT_SCANNER_LINE_CHARS];      /* CScanner +0x008: the current line      */
    LPCWSTR nextLine;                          /* CScanner +0x414: the rest of the text  */
    BOOL    endOfFile;                         /* CScanner +0x420                        */
    BOOL    lineFresh;                         /* CScanner +0x424                        */
} UXT_SCANNER;

static void UxtScannerAttach(UXT_SCANNER *scanner, LPCWSTR text)      /* ResetAll + AttachMultiLineBuffer */
{
    scanner->line[0] = 0;
    scanner->position = scanner->line;
    scanner->nextLine = text;
    scanner->endOfFile = FALSE;
    scanner->lineFresh = TRUE;
}

static BOOL UxtIsSpace(WCHAR c)                                       /* IsSpace, XP 0x5AD7E45B */
{
    WORD characterType = 0;
    GetStringTypeW(UXT_CT_CTYPE1, &c, 1, &characterType);
    return (characterType & UXT_C1_SPACE) != 0;
}

static BOOL UxtIsNameChar(WCHAR c)                                    /* IsNameChar, XP 0x5AD7E4FD */
{
    return IsCharAlphaNumericW(c) || c == '_' || c == '-';
}

static BOOL UxtReadNextLine(UXT_SCANNER *scanner)                     /* XP 0x5AD7E924 */
{
    ULONG length = 0;
    if (scanner->nextLine == NULL || *scanner->nextLine == 0) {
        scanner->endOfFile = TRUE;
        return FALSE;
    }
    while (*scanner->nextLine != 0 && *scanner->nextLine != '\r' && *scanner->nextLine != '\n') {
        if (length + 1 < UXT_SCANNER_LINE_CHARS)
            scanner->line[length++] = *scanner->nextLine;
        scanner->nextLine++;
    }
    scanner->line[length] = 0;
    if (*scanner->nextLine == '\r') scanner->nextLine++;
    if (*scanner->nextLine == '\n') scanner->nextLine++;
    scanner->position = scanner->line;
    scanner->lineFresh = TRUE;
    return TRUE;
}

/* SkipSpaces (XP 0x5AD7E557): white space, comments and -- while the line is
   fresh -- empty lines; TRUE when something is left on the line. */
static BOOL UxtSkipSpaces(UXT_SCANNER *scanner)
{
    for (;;) {
        while (UxtIsSpace(*scanner->position))
            scanner->position++;
        if (*scanner->position != 0 && *scanner->position != ';')
            break;
        if (!scanner->lineFresh || scanner->endOfFile) {
            if (*scanner->position == ';')
                scanner->position += lstrlenW(scanner->position);
            return FALSE;
        }
        UxtReadNextLine(scanner);
    }
    scanner->lineFresh = FALSE;
    return *scanner->position != 0;
}

static BOOL UxtGetChar(UXT_SCANNER *scanner, WCHAR wanted)            /* GetChar, XP 0x5AD7E59A */
{
    UxtSkipSpaces(scanner);
    if (*scanner->position != wanted)
        return FALSE;
    scanner->position++;
    return TRUE;
}

/* GetId (XP 0x5AD7E5C8): a name of at most capacity-1 characters, which must
   end where the name characters end. */
static BOOL UxtGetId(UXT_SCANNER *scanner, LPWSTR id, ULONG capacity)
{
    LPWSTR out = id;
    if (capacity == 0)
        return FALSE;
    UxtSkipSpaces(scanner);
    while (UxtIsNameChar(*scanner->position) && --capacity != 0)
        *out++ = *scanner->position++;
    *out = 0;
    return out != id && !UxtIsNameChar(*scanner->position);
}

static void UxtForceNextLine(UXT_SCANNER *scanner)                    /* XP 0x5AD7E90E */
{
    UxtReadNextLine(scanner);
    UxtSkipSpaces(scanner);
}

/* CThemeParser::ParseDocSection (XP 0x5AD86563) in query mode: lines
   "name = value" up to the next section; each value is the rest of its line
   (ParseStringValue), copied when its name is the property asked for
   (lstrcmpiW; a later line of the same name copies again). A line that is
   not "name =" ends the section with XP's parse error -- the end of the text
   included, where XP's GetId finds no name. The caller does not use this
   answer (see UxtParseDocumentation). */
static HRESULT UxtParseDocSection(UXT_SCANNER *scanner, LPCWSTR property, LPWSTR value, ULONG capacity)
{
    WCHAR name[UXT_MAX_PATH];
    for (;;) {
        HRESULT copied = UXT_S_OK;
        UxtForceNextLine(scanner);
        if (UxtGetChar(scanner, '['))
            return UXT_S_OK;                       /* the next section starts */
        if (!UxtGetId(scanner, name, 0x104))
            return UXT_E_PARSE_ERROR;              /* XP: SourceError 0x9E */
        if (!UxtGetChar(scanner, '='))
            return UXT_E_PARSE_ERROR;              /* XP: SourceError 0x9F */
        UxtSkipSpaces(scanner);
        if (lstrcmpiW(property, name) == 0)
            copied = UxtStringCopy(value, capacity, scanner->position);
        if (copied < 0)
            return copied;
        scanner->position += lstrlenW(scanner->position);
    }
}

/* The colour-scheme, size, file and substitution sections a theme
   description may have before [documentation] (XP's ParseColorSchemeSection,
   ParseSizeSection, ParseFileSection, ParseSubstSection): the header
   ".name]" closing its line is checked as XP checks it; the section's lines
   up to the next section or the end are passed over. XP parses those lines
   with its full property parser, whose values describe a visual style --
   that parser is not part of this DLL, so a malformed value there, a parse
   error on XP, is passed over here. */
static HRESULT UxtPassOverStyleSection(UXT_SCANNER *scanner)
{
    WCHAR sectionName[UXT_THEMENAME_CHARS];
    if (!UxtGetChar(scanner, '.') || !UxtGetId(scanner, sectionName, UXT_THEMENAME_CHARS) ||
        !UxtGetChar(scanner, ']') || UxtSkipSpaces(scanner))
        return UXT_E_PARSE_ERROR;                  /* XP: SourceError 0xA5 / 0xA2 / 0x97 / 0x98 */
    UxtForceNextLine(scanner);
    while (!scanner->endOfFile && !UxtGetChar(scanner, '['))
        UxtForceNextLine(scanner);
    return UXT_S_OK;
}

/* CThemeParser::ParseThemeBuffer + ParseThemeScanner (XP 0x5AD7E344 /
   0x5AD7E127) with flags 0x101 (documentation query): the text must start
   with a section (or be empty); [documentation] ends the parse -- in query
   mode XP keeps S_OK whatever ParseDocSection answered -- a style section is
   passed over, any other section (a class section) is XP's parse error
   0xA8. A value left empty is HRESULT_FROM_WIN32(ERROR_NOT_FOUND). */
static HRESULT UxtParseDocumentation(LPCWSTR text, LPCWSTR property, LPWSTR value, ULONG capacity)
{
    static const char *const kStyleSections[] = { "ColorScheme", "Size", "File", "Subst" };
    UXT_SCANNER *scanner;
    HRESULT result = UXT_S_OK;
    HANDLE heap = GetProcessHeap();

    if (value != NULL)
        value[0] = 0;
    scanner = (UXT_SCANNER *)HeapAlloc(heap, 0, sizeof(*scanner));
    if (scanner == NULL)
        return UxtMakeError32(UXT_E_OUTOFMEMORY);
    UxtScannerAttach(scanner, text);

    if (!UxtGetChar(scanner, '[') && !scanner->endOfFile) {
        result = UXT_E_PARSE_ERROR;                /* XP: SourceError 0x95, "expected a section" */
    } else {
        while (!scanner->endOfFile) {
            WCHAR sectionName[UXT_MAX_PATH];
            ULONG i;
            BOOL styleSection = FALSE;
            UxtGetId(scanner, sectionName, 0x104);
            if (UxtAsciiCompareNoCase(sectionName, "documentation") == 0) {
                (void)UxtParseDocSection(scanner, property, value, capacity);
                result = UXT_S_OK;
                break;
            }
            for (i = 0; i < sizeof(kStyleSections) / sizeof(kStyleSections[0]); i++)
                if (UxtAsciiCompareNoCase(sectionName, kStyleSections[i]) == 0)
                    styleSection = TRUE;
            if (!styleSection) {
                result = UXT_E_PARSE_ERROR;        /* XP: SourceError 0xA8 */
                break;
            }
            result = UxtPassOverStyleSection(scanner);
            if (result < 0)
                break;
        }
    }
    HeapFree(heap, 0, scanner);
    if (result >= 0 && (value == NULL || value[0] == 0))
        result = UxtMakeError32(UXT_E_NOT_FOUND);
    return result;
}

HRESULT WINAPI ExUxtGetThemeDocumentationProperty(LPCWSTR pszThemeName, LPCWSTR pszPropertyName,
                                                  LPWSTR pszValueBuff, int cchMaxValChars)
{
    static const WCHAR kThemesIni[] = { 't','h','e','m','e','s','_','i','n','i', 0 };
    HMODULE themeLibrary = NULL;
    HRESULT result;
    int propertyIndex = 0;

    if (IsBadStringPtrW(pszThemeName, UXT_THEMENAME_CHARS) || IsBadStringPtrW(pszPropertyName, UXT_PROPNAME_CHARS) ||
        IsBadWritePtr(pszValueBuff, UxtCharBytes(cchMaxValChars)))
        return UxtMakeError32(UXT_E_POINTER);
    result = UxtLoadThemeLibrary(pszThemeName, &themeLibrary);
    if (result >= 0) {
        result = UxtDocumentationPropertyIndex(pszPropertyName, &propertyIndex);
        if (result < 0 ||
            LoadStringW(themeLibrary, UXT_DOC_STRING_BASE + (UINT)propertyIndex, pszValueBuff, cchMaxValChars) == 0) {
            LPWSTR themesIniText = NULL;
            result = UxtTextResource(themeLibrary, kThemesIni, &themesIniText);
            if (result >= 0) {
                result = UxtParseDocumentation(themesIniText, pszPropertyName, pszValueBuff, (ULONG)cchMaxValChars);
                HeapFree(GetProcessHeap(), 0, themesIniText);
            }
        }
    }
    FreeLibrary(themeLibrary);
    return result;
}

/*===========================================================================
  DllEntry: XP's ThemeLibStartUp / UtilsStartUp initialise the utilities
  lock on process attach (EnsureUxCtrlLoaded uses it); it is deleted on
  detach. The Common Controls library stays loaded, as on XP.
===========================================================================*/
#define UXT_DLL_PROCESS_DETACH 0
#define UXT_DLL_PROCESS_ATTACH 1

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reserved;
    if (reason == UXT_DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_utilitiesLock);
        g_utilitiesLockReady = TRUE;
    } else if (reason == UXT_DLL_PROCESS_DETACH && g_utilitiesLockReady) {
        g_utilitiesLockReady = FALSE;
        DeleteCriticalSection(&g_utilitiesLock);
    }
    return TRUE;
}
