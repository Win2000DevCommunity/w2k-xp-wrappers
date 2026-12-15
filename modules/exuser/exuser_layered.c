/*===========================================================================
  exuser_layered.c -- GetLayeredWindowAttributes (Windows XP), and
                      SetLayeredWindowAttributes, which records what the
                      getter reports.

  Layered windows came with Windows 2000: SetLayeredWindowAttributes gives a
  WS_EX_LAYERED window a colour key and/or a constant opacity, and win32k
  keeps them with the window's sprite. Windows XP added the getter
  (NtUserGetLayeredWindowAttributes -> _GetLayeredWindowAttributes): for a
  window without WS_EX_LAYERED it fails with ERROR_INVALID_PARAMETER; for a
  layered window whose attributes were set with SetLayeredWindowAttributes it
  returns them -- the colour key, the constant alpha and the LWA_COLORKEY /
  LWA_ALPHA flags, each through its pointer when the pointer is not NULL; for
  a layered window drawn with UpdateLayeredWindow, or one never given
  attributes, it returns FALSE without an error of its own. An invalid window
  handle fails with ERROR_INVALID_WINDOW_HANDLE.

  Windows 2000's win32k has the values but no way to ask for them, so the
  augmented user32.dll sends SetLayeredWindowAttributes here: the attributes
  go to Windows 2000's own routine (kept in user32 at an ordinal-only alias)
  and, when it accepts them, are also recorded as two properties of the
  window, which any process can read back -- as any process can ask Windows
  XP's win32k. The record goes with the window when it is destroyed.

  (Windows XP also forgets the attributes when WS_EX_LAYERED is taken away;
  a window that is made layered again and asked before its attributes are
  set again reports the earlier ones here.)

  Chromium Embedded (libcef.dll, Steam's web views) delay-loads
  GetLayeredWindowAttributes.
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"

typedef HANDLE HWND;
typedef DWORD  COLORREF;

__declspec(dllimport) BOOL    WINAPI IsWindow(HWND window);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND window, INT index);
__declspec(dllimport) BOOL    WINAPI SetPropW(HWND window, LPCWSTR name, HANDLE data);
__declspec(dllimport) HANDLE  WINAPI GetPropW(HWND window, LPCWSTR name);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);

#define GWL_EXSTYLE_                  (-20)
#define WS_EX_LAYERED_                0x00080000
#define LWA_VALID_FLAGS_              0x00000003      /* LWA_COLORKEY | LWA_ALPHA */
#define ERROR_INVALID_WINDOW_HANDLE_  1400

/* The window properties holding the record: the colour key, and the alpha
   with the flags (bit 31 set, so that a record is never 0, which GetPropW
   returns for "no property"). */
static const WCHAR g_colorKeyProperty[] =
    { 'E','x','U','s','e','r','.','L','a','y','e','r','e','d','K','e','y', 0 };
static const WCHAR g_alphaProperty[] =
    { 'E','x','U','s','e','r','.','L','a','y','e','r','e','d','A','l','p','h','a', 0 };
#define RECORD_PRESENT  0x80000000UL

/*---------------------------------------------------------------------------
  Windows 2000's own SetLayeredWindowAttributes: the augmented user32.dll
  keeps it at its ordinal-only alias (exuser_native.h).
---------------------------------------------------------------------------*/
typedef BOOL (WINAPI *PFN_SetLayeredWindowAttributes)(HWND window, COLORREF colorKey, BYTE alpha, DWORD flags);

static PFN_SetLayeredWindowAttributes NativeSetLayeredWindowAttributes(void)
{
    return (PFN_SetLayeredWindowAttributes)ExUserNativeRoutine(ExNativeSetLayeredWindowAttributes);
}

/*===========================================================================
  SetLayeredWindowAttributes: Windows 2000's routine decides; what it
  accepts is recorded for GetLayeredWindowAttributes.
===========================================================================*/
BOOL WINAPI ExUserSetLayeredWindowAttributes(HWND hwnd, COLORREF crKey, BYTE bAlpha, DWORD dwFlags)
{
    PFN_SetLayeredWindowAttributes native = NativeSetLayeredWindowAttributes();
    if (native == NULL) {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    if (!native(hwnd, crKey, bAlpha, dwFlags)) return FALSE;
    SetPropW(hwnd, g_colorKeyProperty, (HANDLE)(ULONG_PTR)crKey);
    SetPropW(hwnd, g_alphaProperty,
             (HANDLE)(ULONG_PTR)(RECORD_PRESENT | ((dwFlags & LWA_VALID_FLAGS_) << 8) | bAlpha));
    return TRUE;
}

/*===========================================================================
  GetLayeredWindowAttributes (NtUserGetLayeredWindowAttributes).
===========================================================================*/
__declspec(dllimport) DWORD WINAPI GetLastError(void);

BOOL WINAPI ExUserGetLayeredWindowAttributes(HWND hwnd, COLORREF *pcrKey, BYTE *pbAlpha, DWORD *pdwFlags)
{
    ULONG_PTR record;
    COLORREF colorKey;
    DWORD callerError;

    if (!IsWindow(hwnd)) { SetLastError(ERROR_INVALID_WINDOW_HANDLE_); return FALSE; }
    if (!(GetWindowLongW(hwnd, GWL_EXSTYLE_) & WS_EX_LAYERED_)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Windows XP sets no error of its own past this point; reading a
       property that is not there would (ERROR_FILE_NOT_FOUND) */
    callerError = GetLastError();
    record = (ULONG_PTR)GetPropW(hwnd, g_alphaProperty);
    colorKey = (COLORREF)(ULONG_PTR)GetPropW(hwnd, g_colorKeyProperty);
    SetLastError(callerError);
    if (!(record & RECORD_PRESENT)) return FALSE;     /* not set with SetLayeredWindowAttributes */
    if (pcrKey != NULL) *pcrKey = colorKey;
    if (pbAlpha != NULL) *pbAlpha = (BYTE)(record & 0xFF);
    if (pdwFlags != NULL) *pdwFlags = (DWORD)((record >> 8) & LWA_VALID_FLAGS_);
    return TRUE;
}
