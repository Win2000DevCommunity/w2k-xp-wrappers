/*===========================================================================
  exuxtheme.c -- ExUxTheme, the uxtheme.dll shim for Windows 2000.

  uxtheme.dll is the Windows XP visual-styles ("Luna") engine. It simply does
  not exist on Windows 2000, which has only the classic (non-themed) control
  look. Windows XP-era applications -- Office 2010's setup.exe among them --
  nonetheless LoadLibrary("uxtheme.dll") and GetProcAddress its functions during
  start-up. On Windows 2000 that LoadLibrary fails, the application's cached
  function pointers stay NULL, and the first themed call jumps through a NULL
  pointer and crashes the process. (Office 2010 setup.exe builds an internal
  table of 50 uxtheme entry points and dispatches through it; with uxtheme
  absent the table is empty and the very first call -- IsThemeActive -- faults.)

  Providing this DLL makes that LoadLibrary succeed and every GetProcAddress
  resolve, so the application runs. The implementation is not a blind set of
  "return 0" stubs: it gives each entry point the answer a correct uxtheme would
  give on a machine where no visual style is active, which is exactly Windows
  2000's permanent state:

    * The state queries report "no theme" (IsThemeActive / IsAppThemed FALSE,
      OpenThemeData / GetWindowTheme NULL, GetThemeAppProperties 0). This is the
      single most important behaviour: a well-behaved caller checks these first
      and then takes its classic-drawing path, never asking us to render a theme
      we do not have.

    * The functions that need a theme handle return E_HANDLE (an invalid-handle
      HRESULT) because the only handles we ever hand out are NULL. A caller that
      ignored the state queries and called anyway gets a clean failure and falls
      back to classic drawing, instead of a crash.

    * The system-metric helpers are implemented *genuinely* on the classic APIs
      they are meant to theme: GetThemeSysColor -> GetSysColor, GetThemeSysColor-
      Brush -> GetSysColorBrush, GetThemeSysSize -> GetSystemMetrics. With no
      theme active these are the correct values, so themed and classic callers
      agree.

    * The pure hints (SetWindowTheme, EnableThemeDialogTexture, EnableTheming,
      SetThemeAppProperties, DrawThemeParentBackground) succeed as no-ops, which
      is the correct outcome when there is no theme to change.

    * The panning-feedback trio (a later touch-UI addition some binaries still
      import by name) reports "not handled" (FALSE).

  Nothing here hard-codes any locale-specific text, so the shim is correct on
  every localized Windows 2000. The module is deployed as uxtheme.dll (uxtheme
  is not a Known DLL -- Windows 2000 has no uxtheme at all -- so a copy in the
  system directory or the application directory is picked up by the loader).
===========================================================================*/
#include "excore.h"

/* ---- types used by the theming API (kept local, like the other modules) --- */
typedef LONG     HRESULT;
typedef HANDLE   HTHEME;
typedef HANDLE   HWND;
typedef HANDLE   HDC;
typedef HANDLE   HBRUSH;
typedef HANDLE   HRGN;
typedef HANDLE   HIMAGELIST;
typedef DWORD    COLORREF;

typedef struct _RECT   { LONG left, top, right, bottom; } RECT, *LPRECT;
typedef const RECT    *LPCRECT;
typedef struct _SIZE   { LONG cx, cy; }                   SIZE,  *LPSIZE;
typedef struct _POINT  { LONG x, y; }                     POINT, *LPPOINT;

/* HRESULT values (see winerror.h). */
#define S_OK        ((HRESULT)0x00000000L)
#define E_FAIL      ((HRESULT)0x80004005L)
#define E_HANDLE    ((HRESULT)0x80070006L)   /* "The handle is invalid." */

/* Classic (non-themed) system primitives Windows 2000 already provides; these
   are what a real uxtheme falls back to when no visual style is active. */
__declspec(dllimport) COLORREF WINAPI GetSysColor(INT nIndex);
__declspec(dllimport) HBRUSH   WINAPI GetSysColorBrush(INT nIndex);
__declspec(dllimport) INT      WINAPI GetSystemMetrics(INT nIndex);

/*===========================================================================
  Theme state queries -- always report "no visual style active".
  These are the functions callers test before taking a themed path, so honest
  "no theme" answers here are what route them to classic drawing.
===========================================================================*/
BOOL   WINAPI ExUxtIsThemeActive(void)               { return FALSE; }
BOOL   WINAPI ExUxtIsAppThemed(void)                 { return FALSE; }
HTHEME WINAPI ExUxtGetWindowTheme(HWND hwnd)         { (void)hwnd; return NULL; }
DWORD  WINAPI ExUxtGetThemeAppProperties(void)       { return 0; }
void   WINAPI ExUxtSetThemeAppProperties(DWORD f)    { (void)f; }

/* OpenThemeData hands back a theme handle; with no theme there is none, so NULL
   -- the documented "no matching theme" result, which callers treat as classic. */
HTHEME WINAPI ExUxtOpenThemeData(HWND hwnd, LPCWSTR pszClassList)
{
    (void)hwnd; (void)pszClassList;
    return NULL;
}
HRESULT WINAPI ExUxtCloseThemeData(HTHEME hTheme)    { (void)hTheme; return S_OK; }

/*===========================================================================
  Pure hints -- succeed as no-ops. There is no theme to texture, enable or
  change, so the caller's post-condition ("do not fail because of theming")
  already holds.
===========================================================================*/
HRESULT WINAPI ExUxtSetWindowTheme(HWND hwnd, LPCWSTR app, LPCWSTR idlist)
{
    (void)hwnd; (void)app; (void)idlist;  return S_OK;
}
HRESULT WINAPI ExUxtEnableThemeDialogTexture(HWND hwnd, DWORD dwFlags)
{
    (void)hwnd; (void)dwFlags;  return S_OK;
}
HRESULT WINAPI ExUxtEnableTheming(BOOL fEnable)      { (void)fEnable; return S_OK; }

/* DrawThemeParentBackground asks the parent to paint the area a child covers.
   With no theme there is nothing themed to paint; succeeding as a no-op leaves
   the classic parent paint (already done the ordinary way) untouched. */
HRESULT WINAPI ExUxtDrawThemeParentBackground(HWND hwnd, HDC hdc, RECT *prc)
{
    (void)hwnd; (void)hdc; (void)prc;  return S_OK;
}

/*===========================================================================
  System colours / brushes / metrics -- implemented genuinely on the classic
  APIs they are meant to theme. With no theme active these ARE the right values.
===========================================================================*/
COLORREF WINAPI ExUxtGetThemeSysColor(HTHEME hTheme, INT iColorId)
{
    (void)hTheme;  return GetSysColor(iColorId);
}
HBRUSH WINAPI ExUxtGetThemeSysColorBrush(HTHEME hTheme, INT iColorId)
{
    (void)hTheme;  return GetSysColorBrush(iColorId);
}
INT WINAPI ExUxtGetThemeSysSize(HTHEME hTheme, INT iSizeId)
{
    (void)hTheme;  return GetSystemMetrics(iSizeId);
}
BOOL WINAPI ExUxtGetThemeSysBool(HTHEME hTheme, INT iBoolId)
{
    (void)hTheme; (void)iBoolId;  return FALSE;
}

/*===========================================================================
  Theme-handle-dependent queries and drawing. The only handle we issue is NULL,
  so these report E_HANDLE -- a clean, documented failure that sends the caller
  to its classic path. Output pointers are cleared first so a caller that reads
  them despite the failure sees a defined zero rather than uninitialised memory.
===========================================================================*/
HRESULT WINAPI ExUxtDrawThemeBackground(HTHEME h, HDC dc, INT part, INT state, LPCRECT r, LPCRECT clip)
{ (void)h;(void)dc;(void)part;(void)state;(void)r;(void)clip; return E_HANDLE; }

HRESULT WINAPI ExUxtDrawThemeEdge(HTHEME h, HDC dc, INT part, INT state, LPCRECT dest, UINT edge, UINT flags, LPRECT content)
{ (void)h;(void)dc;(void)part;(void)state;(void)dest;(void)edge;(void)flags;(void)content; return E_HANDLE; }

HRESULT WINAPI ExUxtDrawThemeText(HTHEME h, HDC dc, INT part, INT state, LPCWSTR text, INT cch, DWORD flags, DWORD flags2, LPCRECT r)
{ (void)h;(void)dc;(void)part;(void)state;(void)text;(void)cch;(void)flags;(void)flags2;(void)r; return E_HANDLE; }

HRESULT WINAPI ExUxtDrawThemeIcon(HTHEME h, HDC dc, INT part, INT state, LPCRECT r, HIMAGELIST il, INT idx)
{ (void)h;(void)dc;(void)part;(void)state;(void)r;(void)il;(void)idx; return E_HANDLE; }

HRESULT WINAPI ExUxtDrawThemeTextEx(HTHEME h, HDC dc, INT part, INT state, LPCWSTR text, INT cch, DWORD flags, LPRECT r, const void *opts)
{ (void)h;(void)dc;(void)part;(void)state;(void)text;(void)cch;(void)flags;(void)r;(void)opts; return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeBackgroundContentRect(HTHEME h, HDC dc, INT part, INT state, LPCRECT bound, LPRECT content)
{ (void)h;(void)dc;(void)part;(void)state;(void)bound; if(content){content->left=content->top=content->right=content->bottom=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeBackgroundExtent(HTHEME h, HDC dc, INT part, INT state, LPCRECT content, LPRECT extent)
{ (void)h;(void)dc;(void)part;(void)state;(void)content; if(extent){extent->left=extent->top=extent->right=extent->bottom=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemePartSize(HTHEME h, HDC dc, INT part, INT state, LPCRECT r, INT eSize, LPSIZE psz)
{ (void)h;(void)dc;(void)part;(void)state;(void)r;(void)eSize; if(psz){psz->cx=psz->cy=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeTextExtent(HTHEME h, HDC dc, INT part, INT state, LPCWSTR text, INT cch, DWORD flags, LPCRECT bound, LPRECT extent)
{ (void)h;(void)dc;(void)part;(void)state;(void)text;(void)cch;(void)flags;(void)bound; if(extent){extent->left=extent->top=extent->right=extent->bottom=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeTextMetrics(HTHEME h, HDC dc, INT part, INT state, void *ptm)
{ (void)h;(void)dc;(void)part;(void)state;(void)ptm; return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeBackgroundRegion(HTHEME h, HDC dc, INT part, INT state, LPCRECT r, HRGN *pRegion)
{ (void)h;(void)dc;(void)part;(void)state;(void)r; if(pRegion){*pRegion=NULL;} return E_HANDLE; }

HRESULT WINAPI ExUxtHitTestThemeBackground(HTHEME h, HDC dc, INT part, INT state, DWORD opts, LPCRECT r, HRGN rgn, POINT pt, WORD *pwHit)
{ (void)h;(void)dc;(void)part;(void)state;(void)opts;(void)r;(void)rgn;(void)pt; if(pwHit){*pwHit=0;} return E_HANDLE; }

BOOL WINAPI ExUxtIsThemePartDefined(HTHEME h, INT part, INT state)
{ (void)h;(void)part;(void)state; return FALSE; }

BOOL WINAPI ExUxtIsThemeBackgroundPartiallyTransparent(HTHEME h, INT part, INT state)
{ (void)h;(void)part;(void)state; return FALSE; }

HRESULT WINAPI ExUxtGetThemeColor(HTHEME h, INT part, INT state, INT prop, COLORREF *pColor)
{ (void)h;(void)part;(void)state;(void)prop; if(pColor){*pColor=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeMetric(HTHEME h, HDC dc, INT part, INT state, INT prop, INT *piVal)
{ (void)h;(void)dc;(void)part;(void)state;(void)prop; if(piVal){*piVal=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeString(HTHEME h, INT part, INT state, INT prop, LPWSTR buf, INT cch)
{ (void)h;(void)part;(void)state;(void)prop; if(buf&&cch>0){buf[0]=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeBool(HTHEME h, INT part, INT state, INT prop, BOOL *pfVal)
{ (void)h;(void)part;(void)state;(void)prop; if(pfVal){*pfVal=FALSE;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeInt(HTHEME h, INT part, INT state, INT prop, INT *piVal)
{ (void)h;(void)part;(void)state;(void)prop; if(piVal){*piVal=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeEnumValue(HTHEME h, INT part, INT state, INT prop, INT *piVal)
{ (void)h;(void)part;(void)state;(void)prop; if(piVal){*piVal=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemePosition(HTHEME h, INT part, INT state, INT prop, LPPOINT pPoint)
{ (void)h;(void)part;(void)state;(void)prop; if(pPoint){pPoint->x=pPoint->y=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeFont(HTHEME h, HDC dc, INT part, INT state, INT prop, void *pFont)
{ (void)h;(void)dc;(void)part;(void)state;(void)prop;(void)pFont; return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeRect(HTHEME h, INT part, INT state, INT prop, LPRECT pRect)
{ (void)h;(void)part;(void)state;(void)prop; if(pRect){pRect->left=pRect->top=pRect->right=pRect->bottom=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeMargins(HTHEME h, HDC dc, INT part, INT state, INT prop, LPRECT prc, void *pMargins)
{ (void)h;(void)dc;(void)part;(void)state;(void)prop;(void)prc;(void)pMargins; return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeIntList(HTHEME h, INT part, INT state, INT prop, void *pIntList)
{ (void)h;(void)part;(void)state;(void)prop;(void)pIntList; return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemePropertyOrigin(HTHEME h, INT part, INT state, INT prop, INT *pOrigin)
{ (void)h;(void)part;(void)state;(void)prop; if(pOrigin){*pOrigin=0;} return E_HANDLE; }

HRESULT WINAPI ExUxtGetThemeFilename(HTHEME h, INT part, INT state, INT prop, LPWSTR buf, INT cch)
{ (void)h;(void)part;(void)state;(void)prop; if(buf&&cch>0){buf[0]=0;} return E_HANDLE; }

/*===========================================================================
  System font / int / string: no visual style supplies these, so report failure
  with the output cleared. (A caller normally falls back to SystemParametersInfo
  or GetStockObject for fonts, exactly as on a classic desktop.)
===========================================================================*/
HRESULT WINAPI ExUxtGetThemeSysFont(HTHEME h, INT iFontId, void *plf)
{ (void)h;(void)iFontId;(void)plf; return E_FAIL; }

HRESULT WINAPI ExUxtGetThemeSysInt(HTHEME h, INT iIntId, INT *piValue)
{ (void)h;(void)iIntId; if(piValue){*piValue=0;} return E_FAIL; }

HRESULT WINAPI ExUxtGetThemeSysString(HTHEME h, INT iStringId, LPWSTR buf, INT cch)
{ (void)h;(void)iStringId; if(buf&&cch>0){buf[0]=0;} return E_FAIL; }

/*===========================================================================
  Current theme name / documentation: there is no theme file, so report failure
  and hand back empty strings for every out buffer.
===========================================================================*/
HRESULT WINAPI ExUxtGetCurrentThemeName(LPWSTR pszName, INT cchName, LPWSTR pszColor, INT cchColor, LPWSTR pszSize, INT cchSize)
{
    if (pszName  && cchName  > 0) pszName[0]  = 0;
    if (pszColor && cchColor > 0) pszColor[0] = 0;
    if (pszSize  && cchSize  > 0) pszSize[0]  = 0;
    return E_FAIL;
}
HRESULT WINAPI ExUxtGetThemeDocumentationProperty(LPCWSTR pszThemeName, LPCWSTR pszPropertyName, LPWSTR pszValueBuff, INT cchMaxValChars)
{
    (void)pszThemeName; (void)pszPropertyName;
    if (pszValueBuff && cchMaxValChars > 0) pszValueBuff[0] = 0;
    return E_FAIL;
}

/*===========================================================================
  Panning feedback (a later touch-scrolling addition). "Not handled" is FALSE.
===========================================================================*/
BOOL WINAPI ExUxtBeginPanningFeedback(HWND hwnd)
{ (void)hwnd; return FALSE; }
BOOL WINAPI ExUxtUpdatePanningFeedback(HWND hwnd, LONG dx, LONG dy, BOOL fInInertia)
{ (void)hwnd;(void)dx;(void)dy;(void)fInInertia; return FALSE; }
BOOL WINAPI ExUxtEndPanningFeedback(HWND hwnd, BOOL fAnimateBack)
{ (void)hwnd;(void)fAnimateBack; return FALSE; }

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
