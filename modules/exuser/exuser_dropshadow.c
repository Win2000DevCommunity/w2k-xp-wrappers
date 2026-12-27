/*===========================================================================
  exuser_dropshadow.c -- Windows XP's window class style CS_DROPSHADOW
                         (0x00020000) on Windows 2000: the class style itself
                         and the drop shadow Windows XP draws for it.

  WHAT WINDOWS XP DOES (user32.dll and win32k.sys 5.1.2600.5512, reverse
  engineered with their symbols):
    * user32's RegisterClass / RegisterClassEx (RegisterClassExWOWW) accept
      the class styles outside 0xF7FC0114; Windows 2000's accept the styles
      outside 0xF7FE0114. The one difference is CS_DROPSHADOW. A style outside
      the set fails the registration with ERROR_INVALID_PARAMETER for a
      program written for Windows 3.1 or later (older programs have the bits
      removed instead) -- on both systems. win32k keeps the style in the class
      (GetClassLong(GCL_STYLE), GetClassInfo(Ex)) and SetClassLong(GCL_STYLE)
      stores any value.
    * win32k draws the shadow (xxxSendChangedMsgs, for every window a
      SetWindowPos changes, just before WM_WINDOWPOSCHANGED -- if the window's
      class has CS_DROPSHADOW and the program has no GACF2 "no shadow"
      compatibility flag):
        - SWP_SHOWWINDOW: xxxAddShadow -- when the display can blend (not a
          palette display: gbDisableAlpha) and the user's preferences have both
          the UI effects and the drop shadow on (SPI_GETUIEFFECTS,
          SPI_GETDROPSHADOW; "Show shadows under menus" in Performance
          Options), a window of the system class "SysShadow" is created:
          WS_POPUP, extended styles WS_EX_LAYERED | WS_EX_TOOLWINDOW |
          WS_EX_TRANSPARENT (and WS_EX_TOPMOST when the window is topmost), no
          owner. Its picture (ApplyShadow / GenerateWindowShadow) is a 32-bit
          premultiplied-alpha bitmap of the window's size plus 5 pixels each
          way, black and transparent except for a 5-pixel soft shadow along
          the right and bottom edges (the left and bottom ones for a
          right-to-left window, WS_EX_LAYOUTRTL), and it is set with
          UpdateLayeredWindow(ULW_ALPHA) at the window's position (5 pixels to
          the left for a right-to-left window). It is then shown just below the
          window in the Z order (SWP_NOACTIVATE).
        - SWP_HIDEWINDOW: the shadow window is destroyed (xxxRemoveShadow).
        - otherwise, for a window that has a shadow: a new size or
          SWP_FRAMECHANGED draws the picture again (UpdateShadowShape), a move
          alone moves it (MoveShadow); a Z-order change puts the shadow just
          below the window again, with the window's topmost state
          (xxxUpdateShadowZorder).
      xxxFreeWindow destroys the shadow of a window being destroyed.
    * The picture. A rectangular window (no window region, GetWindowRgn ERROR)
      at least 10 x 10 pixels has its shadow written from five tables of alpha
      values -- the top corner, the side, the bottom corner, the bottom edge,
      the far bottom corner (DrawRoundedRectangularShadow). A window with a
      region, or a smaller one, has the shadow drawn with GDI: the window's
      shape moved by 5 pixels, framed five times inward with the gray levels
      0xFC, 0xF1, 0xD4, 0xAB, 0x8E (outermost first), the window's own shape
      painted black, then every gray pixel turned into black with the alpha
      0xFF minus its level (DrawWindowShadow, DrawRegionalShadow).

  WHAT WINDOWS 2000 DOES: user32 refuses the class style -- Google Chrome 49
  registers the class of its menus with it and stopped on its CHECK that the
  class was registered (the browser crashed when its main menu opened) -- and
  win32k has no shadow. Windows 2000's SystemParametersInfo already keeps
  SPI_GETDROPSHADOW / SPI_SETDROPSHADOW (bit 18 of the user preferences mask,
  saved in HKCU\Control Panel\Desktop\UserPreferencesMask); it is off in a
  Windows 2000 profile, so the shadow is off until the user turns it on --
  Windows 2000 keeps its own look, and Windows XP's when asked for.

  WHAT EXWRAPPER DOES. The augmented user32.dll repoints RegisterClass(Ex)W/A,
  UnregisterClassW/A, GetClassInfo(Ex)W/A, GetClassLongW/A and SetClassLongW/A
  here (the originals stay at ordinal-only aliases, exuser_native.h):
    * The class style. A class registered with CS_DROPSHADOW -- under Windows
      XP's rule above -- is registered through Windows 2000's routine without
      the bit and recorded (its atom and module) in this process; the record
      follows SetClassLong(GCL_STYLE) and UnregisterClass, and GetClassLong
      (GCL_STYLE) and GetClassInfo(Ex) report the bit from it. win32k is never
      handed the bit Windows 2000 does not define.
    * The shadow, in this process, with Windows 2000's own layered windows
      (which it has: UpdateLayeredWindow, per-pixel alpha): an in-context
      WinEvent hook of the process (EVENT_OBJECT_SHOW, installed with the first
      such class) sees a window of such a class shown and, under Windows XP's
      conditions, creates its "SysShadow" window and picture exactly as Windows
      XP does; a WH_CALLWNDPROC hook of the window's thread, there while that
      thread has shadows, sees each WM_WINDOWPOSCHANGED before the window does
      -- the point at which Windows XP's win32k acts -- and hides, moves, draws
      again or reorders the shadow by the same rules, from the same SWP_ flags.

  WHERE IT DIFFERS FROM WINDOWS XP:
    * The record lives in the registering process: another process asking
      GetClassLong(GCL_STYLE) of such a window does not see CS_DROPSHADOW.
    * Windows 2000's own windows keep Windows 2000's look: its menus and its
      Common Controls register their classes without the style, as on Windows
      2000.
    * A shadow is added when the window is shown by a thread of its own (a
      window shown by another thread gets none), for a top-level window (Windows
      XP creates one for a child window too, which cannot be placed and stays
      hidden), and it is removed when the window hides even if its class lost
      the style in the meantime (Windows XP then leaves it on the screen until
      the window is destroyed). A right-to-left window's shadow keeps its 5
      pixels to the left when the window moves (Windows XP's MoveShadow drops
      them).
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"
#include "exuser_versionedclass.h"

typedef HANDLE HWND;
typedef HANDLE HDC;
typedef HANDLE HBITMAP;
typedef HANDLE HRGN;
typedef HANDLE HBRUSH;
typedef HANDLE HGDIOBJ;
typedef HANDLE HHOOK;
typedef HANDLE HWINEVENTHOOK;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HMENU;
typedef WORD   ATOM;
typedef LONG   LRESULT;
typedef UINT   WPARAM;
typedef DWORD  COLORREF;

typedef struct _EXUSER_POINT { LONG x, y; } EXUSER_POINT;
typedef struct _EXUSER_SIZE  { LONG cx, cy; } EXUSER_SIZE;
typedef struct _EXUSER_RECT  { LONG left, top, right, bottom; } EXUSER_RECT;

typedef LRESULT (CALLBACK *EXUSER_WNDPROC)(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
typedef LRESULT (CALLBACK *EXUSER_HOOKPROC)(int code, WPARAM wParam, LPARAM lParam);
typedef VOID    (CALLBACK *EXUSER_WINEVENTPROC)(HWINEVENTHOOK hook, DWORD event, HWND window, LONG objectId,
                                                LONG childId, DWORD eventThread, DWORD eventTime);

/* WNDCLASSW / WNDCLASSA and WNDCLASSEXW / WNDCLASSEXA (winuser.h): the wide
   and ANSI forms differ only in the encoding of the two strings, which are
   passed through untouched. */
typedef struct _EXUSER_WNDCLASS {
    UINT           style;
    EXUSER_WNDPROC lpfnWndProc;
    int            cbClsExtra;
    int            cbWndExtra;
    HINSTANCE      hInstance;
    HICON          hIcon;
    HCURSOR        hCursor;
    HBRUSH         hbrBackground;
    LPCVOID        lpszMenuName;
    LPCVOID        lpszClassName;
} EXUSER_WNDCLASS;

typedef struct _EXUSER_WNDCLASSEX {
    UINT           cbSize;
    UINT           style;
    EXUSER_WNDPROC lpfnWndProc;
    int            cbClsExtra;
    int            cbWndExtra;
    HINSTANCE      hInstance;
    HICON          hIcon;
    HCURSOR        hCursor;
    HBRUSH         hbrBackground;
    LPCVOID        lpszMenuName;
    LPCVOID        lpszClassName;
    HICON          hIconSm;
} EXUSER_WNDCLASSEX;

/* WINDOWPOS and CWPSTRUCT (winuser.h). */
typedef struct _EXUSER_WINDOWPOS {
    HWND hwnd;
    HWND hwndInsertAfter;
    int  x, y, cx, cy;
    UINT flags;
} EXUSER_WINDOWPOS;

typedef struct _EXUSER_CWPSTRUCT {
    LPARAM lParam;
    WPARAM wParam;
    UINT   message;
    HWND   hwnd;
} EXUSER_CWPSTRUCT;

/* BITMAPINFOHEADER (wingdi.h), the whole BITMAPINFO of a 32-bit BI_RGB DIB. */
typedef struct _EXUSER_BITMAPINFOHEADER {
    DWORD biSize;
    LONG  biWidth;
    LONG  biHeight;
    WORD  biPlanes;
    WORD  biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    LONG  biXPelsPerMeter;
    LONG  biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
} EXUSER_BITMAPINFOHEADER;

/* BLENDFUNCTION (wingdi.h). */
typedef struct _EXUSER_BLENDFUNCTION {
    BYTE BlendOp;
    BYTE BlendFlags;
    BYTE SourceConstantAlpha;
    BYTE AlphaFormat;
} EXUSER_BLENDFUNCTION;

/* RTL_CRITICAL_SECTION, 24 bytes on i386. */
typedef struct _EXUSER_CRITICAL_SECTION {
    PVOID  DebugInfo;
    LONG   LockCount;
    LONG   RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
} EXUSER_CRITICAL_SECTION;

/* user32 */
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND window, int index);
__declspec(dllimport) BOOL    WINAPI GetWindowRect(HWND window, EXUSER_RECT *rect);
__declspec(dllimport) int     WINAPI GetWindowRgn(HWND window, HRGN region);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND window, LPDWORD processId);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND window);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HWND window);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND window);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) BOOL    WINAPI SetWindowPos(HWND window, HWND insertAfter, int x, int y, int width, int height,
                                                  UINT flags);
__declspec(dllimport) BOOL    WINAPI UpdateLayeredWindow(HWND window, HDC destination, EXUSER_POINT *destinationPosition,
                                                         EXUSER_SIZE *size, HDC source, EXUSER_POINT *sourcePosition,
                                                         COLORREF colorKey, EXUSER_BLENDFUNCTION *blend, DWORD flags);
__declspec(dllimport) int     WINAPI FillRect(HDC dc, const EXUSER_RECT *rect, HBRUSH brush);
__declspec(dllimport) HDC     WINAPI GetDC(HWND window);
__declspec(dllimport) int     WINAPI ReleaseDC(HWND window, HDC dc);
__declspec(dllimport) BOOL    WINAPI SystemParametersInfoW(UINT action, UINT parameter, PVOID value, UINT update);
__declspec(dllimport) DWORD   WINAPI GetAppCompatFlags2(WORD version);
/* user32's names lead to these (exuser_keyhook.c), so they are called here. */
HHOOK WINAPI ExUserSetWindowsHookExW(int hookType, EXUSER_HOOKPROC procedure, HINSTANCE module, DWORD threadId);
BOOL  WINAPI ExUserUnhookWindowsHookEx(HHOOK hook);
__declspec(dllimport) LRESULT WINAPI CallNextHookEx(HHOOK hook, int code, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) HWINEVENTHOOK WINAPI SetWinEventHook(DWORD eventMin, DWORD eventMax, HMODULE module,
                                                           EXUSER_WINEVENTPROC procedure, DWORD processId,
                                                           DWORD threadId, DWORD flags);
__declspec(dllimport) BOOL    WINAPI UnhookWinEvent(HWINEVENTHOOK hook);

/* gdi32 */
__declspec(dllimport) HDC     WINAPI CreateCompatibleDC(HDC dc);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HDC dc);
__declspec(dllimport) HBITMAP WINAPI CreateDIBSection(HDC dc, const EXUSER_BITMAPINFOHEADER *bitmapInfo, UINT usage,
                                                      PVOID *bits, HANDLE section, DWORD offset);
__declspec(dllimport) HGDIOBJ WINAPI SelectObject(HDC dc, HGDIOBJ object);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HGDIOBJ object);
__declspec(dllimport) HGDIOBJ WINAPI GetStockObject(int index);
__declspec(dllimport) HBRUSH  WINAPI CreateSolidBrush(COLORREF color);
__declspec(dllimport) HRGN    WINAPI CreateRectRgn(int left, int top, int right, int bottom);
__declspec(dllimport) BOOL    WINAPI SetRectRgn(HRGN region, int left, int top, int right, int bottom);
__declspec(dllimport) int     WINAPI CombineRgn(HRGN destination, HRGN source1, HRGN source2, int mode);
__declspec(dllimport) int     WINAPI OffsetRgn(HRGN region, int x, int y);
__declspec(dllimport) BOOL    WINAPI FrameRgn(HDC dc, HRGN region, HBRUSH brush, int width, int height);
__declspec(dllimport) BOOL    WINAPI FillRgn(HDC dc, HRGN region, HBRUSH brush);
__declspec(dllimport) BOOL    WINAPI MirrorRgn(HWND window, HRGN region);
__declspec(dllimport) BOOL    WINAPI GdiFlush(void);
__declspec(dllimport) int     WINAPI GetDeviceCaps(HDC dc, int index);

/* kernel32 */
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) LPVOID  WINAPI HeapReAlloc(HANDLE heap, DWORD flags, LPVOID block, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID block);
__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL    WINAPI TlsFree(DWORD slot);
__declspec(dllimport) LPVOID  WINAPI TlsGetValue(DWORD slot);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD slot, LPVOID value);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(EXUSER_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI DeleteCriticalSection(EXUSER_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(EXUSER_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(EXUSER_CRITICAL_SECTION *section);

extern HINSTANCE g_exUserInstance;      /* exuser.c: this module, set at process attach */

/*---------------------------------------------------------------------------
  Constants (winuser.h, wingdi.h, and Windows XP's user32 / win32k).
---------------------------------------------------------------------------*/
#define CS_DROPSHADOW_                     0x00020000UL
#define CS_GLOBALCLASS_                    0x00004000UL
#define GCL_STYLE_                         (-26)
#define GCL_HMODULE_                       (-16)
#define GCW_ATOM_                          (-32)
#define GWL_STYLE_                         (-16)
#define GWL_EXSTYLE_                       (-20)
#define WS_POPUP_                          0x80000000UL
#define WS_CHILD_                          0x40000000UL
#define WS_EX_TOPMOST_                     0x00000008UL
#define WS_EX_TRANSPARENT_                 0x00000020UL
#define WS_EX_TOOLWINDOW_                  0x00000080UL
#define WS_EX_LAYERED_                     0x00080000UL
#define WS_EX_LAYOUTRTL_                   0x00400000UL
#define SWP_NOSIZE_                        0x0001
#define SWP_NOMOVE_                        0x0002
#define SWP_NOZORDER_                      0x0004
#define SWP_NOACTIVATE_                    0x0010
#define SWP_FRAMECHANGED_                  0x0020
#define SWP_SHOWWINDOW_                    0x0040
#define SWP_HIDEWINDOW_                    0x0080
#define HWND_TOPMOST_                      ((HWND)(LONG_PTR)-1)
#define HWND_NOTOPMOST_                    ((HWND)(LONG_PTR)-2)
#define WM_CLOSE_                          0x0010
#define WM_WINDOWPOSCHANGED_               0x0047
#define WM_NCDESTROY_                      0x0082
#define WH_CALLWNDPROC_                    4
#define HC_ACTION_                         0
#define EVENT_OBJECT_SHOW_                 0x8002
#define WINEVENT_INCONTEXT_                0x0004
#define OBJID_WINDOW_                      0
#define CHILDID_SELF_                      0
#define SPI_GETDROPSHADOW_                 0x1024
#define SPI_GETUIEFFECTS_                  0x103E
#define RASTERCAPS_                        38
#define RC_PALETTE_                        0x0100
#define NUMCOLORS_                         24
#define BLACK_BRUSH_                       4
#define WHITE_BRUSH_                       0
#define RGN_COPY_                          5
#define RGN_DIFF_                          4
#define REGION_ERROR_                      0
#define DIB_RGB_COLORS_                    0
#define BI_RGB_                            0
#define AC_SRC_OVER_                       0x00
#define AC_SRC_ALPHA_                      0x01
#define ULW_ALPHA_                         0x00000002
#define HEAP_ZERO_MEMORY_                  0x00000008
#define TLS_OUT_OF_INDEXES_                0xFFFFFFFFUL
#define ERROR_PROC_NOT_FOUND_              127UL
#define ERROR_CLASS_ALREADY_EXISTS_        1410UL
#define ERROR_CLASS_DOES_NOT_EXIST_        1411UL

/* The version Windows XP's xxxSendChangedMsgs asks the compatibility flags
   for (GetAppCompatFlags2ForPti(pti, 0x9900): every program) and the flag
   that keeps a program's windows without shadows. */
#define COMPATIBILITY_FLAGS_ALL_VERSIONS   0x9900
#define GACF2_NOSHADOW_                    0x00400000UL

/* How far the shadow reaches: Windows XP's bitmap is the window plus 5
   pixels each way, and the shadow is 5 pixels wide. */
#define SHADOW_DEPTH                       5

/* A bitmap narrower or lower than this (the window under 10 pixels) has its
   shadow drawn as for a window with a region (GenerateWindowShadow). */
#define SMALL_SHADOW_LIMIT                 15

/* The size the tables below start with, and grow by doubling. */
#define INITIAL_TABLE_CAPACITY             8

/* The name of Windows XP's shadow window class (win32k's "SysShadow"). */
static const WCHAR kShadowClassName[] = { 'S','y','s','S','h','a','d','o','w', 0 };

/*---------------------------------------------------------------------------
  Windows XP's shadow picture (win32k.sys 5.1.2600.5512, .data): alpha
  values of premultiplied black pixels, as seen on the screen with the window
  at the top left -- row by row, top to bottom, each row left to right -- for
  a left-to-right window. A right-to-left window gets each row mirrored.
---------------------------------------------------------------------------*/
/* _grgShadow: the gray levels DrawWindowShadow frames with, outermost frame
   (1 pixel wide) first; a gray g becomes alpha 0xFF - g. */
static const BYTE kShadowGrays[SHADOW_DEPTH] = { 0xFC, 0xF1, 0xD4, 0xAB, 0x8E };

/* _TopRightLTR: rows 5..9 of the bitmap, the last 5 columns. */
static const BYTE kTopCorner[SHADOW_DEPTH][SHADOW_DEPTH] = {
    { 0x0D, 0x09, 0x05, 0x02, 0x01 },
    { 0x26, 0x1C, 0x0E, 0x05, 0x01 },
    { 0x4B, 0x38, 0x1C, 0x0A, 0x02 },
    { 0x64, 0x4B, 0x26, 0x0D, 0x02 },
    { 0x6F, 0x53, 0x2A, 0x0E, 0x03 },
};

/* _RightLTR: every row from 10 to the window's last, the last 5 columns. */
static const BYTE kSide[SHADOW_DEPTH] = { 0x71, 0x54, 0x2B, 0x0E, 0x03 };

/* _BottomRightLTR: the last 5 rows, the last 5 columns. */
static const BYTE kBottomCorner[SHADOW_DEPTH][SHADOW_DEPTH] = {
    { 0x64, 0x4B, 0x26, 0x0D, 0x02 },
    { 0x4B, 0x38, 0x1C, 0x0A, 0x02 },
    { 0x26, 0x1C, 0x0E, 0x05, 0x01 },
    { 0x0D, 0x09, 0x05, 0x02, 0x01 },
    { 0x02, 0x02, 0x01, 0x01, 0x00 },
};

/* _Bottom: the last 5 rows, from column 10 to the window's last; one value
   per row. */
static const BYTE kBottom[SHADOW_DEPTH] = { 0x71, 0x54, 0x2B, 0x0E, 0x03 };

/* _BottomLeftLTR: the last 5 rows, columns 5..9. */
static const BYTE kFarBottomCorner[SHADOW_DEPTH][SHADOW_DEPTH] = {
    { 0x0D, 0x26, 0x4B, 0x64, 0x6F },
    { 0x09, 0x1C, 0x38, 0x4B, 0x53 },
    { 0x05, 0x0E, 0x1C, 0x26, 0x2A },
    { 0x02, 0x05, 0x0A, 0x0D, 0x0E },
    { 0x01, 0x01, 0x02, 0x02, 0x03 },
};

/*---------------------------------------------------------------------------
  Windows 2000's own routines (the aliases of the augmented user32).
---------------------------------------------------------------------------*/
typedef ATOM  (WINAPI *PFN_RegisterClass)(const EXUSER_WNDCLASS *windowClass);
typedef ATOM  (WINAPI *PFN_RegisterClassEx)(const EXUSER_WNDCLASSEX *windowClass);
typedef BOOL  (WINAPI *PFN_UnregisterClass)(LPCVOID className, HINSTANCE instance);
typedef ATOM  (WINAPI *PFN_GetClassInfo)(HINSTANCE instance, LPCVOID className, EXUSER_WNDCLASS *windowClass);
typedef ATOM  (WINAPI *PFN_GetClassInfoEx)(HINSTANCE instance, LPCVOID className, EXUSER_WNDCLASSEX *windowClass);
typedef DWORD (WINAPI *PFN_GetClassLong)(HWND window, int index);
typedef WORD  (WINAPI *PFN_GetClassWord)(HWND window, int index);
typedef DWORD (WINAPI *PFN_SetClassLong)(HWND window, int index, LONG value);
typedef HWND  (WINAPI *PFN_CreateWindowExW)(DWORD exStyle, LPCWSTR className, LPCWSTR windowName, DWORD style,
                                            int x, int y, int width, int height, HWND parent, HMENU menu,
                                            HINSTANCE instance, LPVOID parameter);

#define NATIVE(type, routine) ((type)ExUserNativeRoutine(routine))

/* A class name passed as an atom (MAKEINTATOM): the high word is zero. */
#define NAME_IS_ATOM(name) (((ULONG_PTR)(name) >> 16) == 0)

/*===========================================================================
  The classes of this process registered with CS_DROPSHADOW.

  Windows XP keeps the bit in the class; here each such class is recorded by
  its atom and the module it was registered for (a local class is found by
  both, a CS_GLOBALCLASS one by its atom from any module -- the way user32
  finds classes). The table is shared by the threads of the process; its
  count is read without the lock as the fast path that keeps the class
  functions free of any work in the many processes that have no such class.
===========================================================================*/
typedef struct _DROP_SHADOW_CLASS {
    ATOM      atom;             /* the class atom RegisterClass returned */
    HINSTANCE module;           /* the module it is registered for */
    BOOL      global;           /* CS_GLOBALCLASS: found from any module */
} DROP_SHADOW_CLASS;

static EXUSER_CRITICAL_SECTION g_classLock;
static BOOL                    g_classLockReady;
static DROP_SHADOW_CLASS      *g_dropShadowClasses;
static LONG volatile           g_dropShadowClassCount;
static LONG                    g_dropShadowClassCapacity;

/* The module a class registered for `instance` belongs to: user32 registers
   a class asked for with no module for the program's own (GetModuleHandle(NULL)). */
static HINSTANCE ClassModule(HINSTANCE instance)
{
    return instance != NULL ? instance : (HINSTANCE)GetModuleHandleW(NULL);
}

static BOOL RecordDropShadowClass(ATOM atom, HINSTANCE module, BOOL global)
{
    LONG index;
    BOOL recorded = FALSE;
    if (!g_classLockReady || atom == 0) return FALSE;
    EnterCriticalSection(&g_classLock);
    for (index = 0; index < g_dropShadowClassCount; index++) {
        if (g_dropShadowClasses[index].atom == atom && g_dropShadowClasses[index].module == module) {
            g_dropShadowClasses[index].global = global;
            recorded = TRUE;
            break;
        }
    }
    if (!recorded) {
        if (g_dropShadowClassCount == g_dropShadowClassCapacity) {
            LONG capacity = g_dropShadowClassCapacity != 0 ? 2 * g_dropShadowClassCapacity : INITIAL_TABLE_CAPACITY;
            DROP_SHADOW_CLASS *grown = g_dropShadowClasses == NULL
                ? (DROP_SHADOW_CLASS *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, capacity * sizeof(*grown))
                : (DROP_SHADOW_CLASS *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, g_dropShadowClasses,
                                                   capacity * sizeof(*grown));
            if (grown != NULL) {
                g_dropShadowClasses = grown;
                g_dropShadowClassCapacity = capacity;
            }
        }
        if (g_dropShadowClassCount < g_dropShadowClassCapacity) {
            g_dropShadowClasses[g_dropShadowClassCount].atom = atom;
            g_dropShadowClasses[g_dropShadowClassCount].module = module;
            g_dropShadowClasses[g_dropShadowClassCount].global = global;
            g_dropShadowClassCount++;
            recorded = TRUE;
        }
    }
    LeaveCriticalSection(&g_classLock);
    return recorded;
}

/* The class of `module` with this atom has no CS_DROPSHADOW (any more). */
static void ForgetDropShadowClass(ATOM atom, HINSTANCE module)
{
    LONG index;
    if (!g_classLockReady || g_dropShadowClassCount == 0 || atom == 0) return;
    EnterCriticalSection(&g_classLock);
    for (index = 0; index < g_dropShadowClassCount; index++) {
        if (g_dropShadowClasses[index].atom == atom && g_dropShadowClasses[index].module == module) {
            g_dropShadowClasses[index] = g_dropShadowClasses[g_dropShadowClassCount - 1];
            g_dropShadowClassCount--;
            break;
        }
    }
    LeaveCriticalSection(&g_classLock);
}

/* Does the class with this atom, as found from `module`, have CS_DROPSHADOW? */
static BOOL IsDropShadowClass(ATOM atom, HINSTANCE module)
{
    LONG index;
    BOOL found = FALSE;
    if (!g_classLockReady || g_dropShadowClassCount == 0 || atom == 0) return FALSE;
    EnterCriticalSection(&g_classLock);
    for (index = 0; index < g_dropShadowClassCount && !found; index++) {
        found = g_dropShadowClasses[index].atom == atom &&
                (g_dropShadowClasses[index].module == module || g_dropShadowClasses[index].global);
    }
    LeaveCriticalSection(&g_classLock);
    return found;
}

/* The atom Windows 2000 keeps for `window`'s class -- for a class registered
   under a version-specific name, that name's: the atom the records above are
   made with. (user32's GetClassWord leads to ExUser's, which answers Windows
   XP's plain-name atom.) */
static ATOM NativeClassAtom(HWND window)
{
    PFN_GetClassWord getClassWord = NATIVE(PFN_GetClassWord, ExNativeGetClassWord);
    return (getClassWord != NULL) ? getClassWord(window, GCW_ATOM_) : 0;
}

/* Windows XP: pwnd->pcls->style & CS_DROPSHADOW. The class of a window is its
   atom and module (GetClassWord(GCW_ATOM), GetClassLong(GCL_HMODULE)). Leaves
   the thread's last error as it was. */
static BOOL WindowClassHasDropShadow(HWND window)
{
    PFN_GetClassLong getClassLong;
    DWORD callerError;
    ATOM atom;
    HINSTANCE module;
    if (g_dropShadowClassCount == 0 || window == NULL) return FALSE;
    getClassLong = NATIVE(PFN_GetClassLong, ExNativeGetClassLongW);
    if (getClassLong == NULL) return FALSE;
    callerError = GetLastError();
    atom = NativeClassAtom(window);
    module = (HINSTANCE)(ULONG_PTR)getClassLong(window, GCL_HMODULE_);
    SetLastError(callerError);
    return IsDropShadowClass(atom, module);
}

/*===========================================================================
  The in-context hook that sees windows shown (EVENT_OBJECT_SHOW), for the
  whole process. A WinEvent hook belongs to the thread that installed it and
  ends with it, so the thread is remembered: when it ends the hook is put up
  again by the next thread that registers such a class, changes a class to
  have the style, or creates a window (EnsureShowEventHook, below).
===========================================================================*/
static HWINEVENTHOOK volatile g_showEventHook;
static DWORD volatile         g_showEventHookThread;

static VOID CALLBACK ShowEventProcedure(HWINEVENTHOOK hook, DWORD event, HWND window, LONG objectId,
                                        LONG childId, DWORD eventThread, DWORD eventTime);

static void EnsureShowEventHook(void)
{
    DWORD callerError;
    HWINEVENTHOOK hook;
    if (g_showEventHook != NULL || g_dropShadowClassCount == 0 || !g_classLockReady) return;
    callerError = GetLastError();
    EnterCriticalSection(&g_classLock);
    if (g_showEventHook == NULL) {
        hook = SetWinEventHook(EVENT_OBJECT_SHOW_, EVENT_OBJECT_SHOW_, (HMODULE)g_exUserInstance,
                               ShowEventProcedure, GetCurrentProcessId(), 0, WINEVENT_INCONTEXT_);
        if (hook != NULL) {
            g_showEventHookThread = GetCurrentThreadId();
            g_showEventHook = hook;
        }
    }
    LeaveCriticalSection(&g_classLock);
    SetLastError(callerError);
}

/*===========================================================================
  The class functions.
===========================================================================*/

/* Windows XP's RegisterClass(Ex): the style through Windows XP's set, which is
   Windows 2000's with CS_DROPSHADOW -- so a style with the bit is registered
   through Windows 2000's routine without it (which then applies the rest of
   the rule, the same in both) and the class recorded; a class registered
   without it drops any record its atom had (a class of that name unregistered
   by a route that never came here). */
static void AfterRegistration(ATOM atom, UINT style, HINSTANCE instance)
{
    if (atom == 0) return;
    if (style & CS_DROPSHADOW_) {
        DWORD callerError = GetLastError();
        RecordDropShadowClass(atom, ClassModule(instance), (style & CS_GLOBALCLASS_) != 0);
        SetLastError(callerError);
        EnsureShowEventHook();
    } else {
        ForgetDropShadowClass(atom, ClassModule(instance));
    }
}

/* The class name a registration, an unregistration or a query goes on
   with is the one Windows XP's user32 maps it to through the caller's
   activation context: the version-specific name of a class the context
   names, the caller's own otherwise (exuser_versionedclass.c). A class
   registered or found under a version-specific name is answered with the
   atom of its plain name, as Windows XP's win32k answers. */
static ATOM RegisterClassThrough(EX_NATIVE_USER32_ROUTINE routine, BOOL isAnsi, const EXUSER_WNDCLASS *windowClass)
{
    PFN_RegisterClass registerClass = NATIVE(PFN_RegisterClass, routine);
    EXUSER_CLASS_NAME_MAPPING className;
    EXUSER_WNDCLASS registration;
    ATOM atom;
    if (registerClass == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (windowClass == NULL) return registerClass(windowClass);
    if (!ExUserMapClassName(windowClass->lpszClassName, isAnsi, &className)) return 0;
    registration = *windowClass;
    registration.lpszClassName = className.name;
    registration.style &= ~CS_DROPSHADOW_;
    atom = registerClass(&registration);
    if (atom != 0 && ((windowClass->style & CS_DROPSHADOW_) || g_dropShadowClassCount != 0))
        AfterRegistration(atom, windowClass->style, windowClass->hInstance);
    if (atom != 0 && className.isVersioned) {
        ExUserRememberVersionedClass(&className, windowClass->hInstance);
        atom = ExUserUnversionedAtom(&className, atom);
    }
    return atom;
}

static ATOM RegisterClassExThrough(EX_NATIVE_USER32_ROUTINE routine, BOOL isAnsi,
                                   const EXUSER_WNDCLASSEX *windowClass)
{
    PFN_RegisterClassEx registerClassEx = NATIVE(PFN_RegisterClassEx, routine);
    EXUSER_CLASS_NAME_MAPPING className;
    EXUSER_WNDCLASSEX registration;
    ATOM atom;
    if (registerClassEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    /* a structure of another size is refused by Windows 2000's routine, as by
       Windows XP's, before the style or the name is looked at */
    if (windowClass == NULL || windowClass->cbSize != sizeof(EXUSER_WNDCLASSEX)) return registerClassEx(windowClass);
    if (!ExUserMapClassName(windowClass->lpszClassName, isAnsi, &className)) return 0;
    registration = *windowClass;
    registration.lpszClassName = className.name;
    registration.style &= ~CS_DROPSHADOW_;
    atom = registerClassEx(&registration);
    if (atom != 0 && ((windowClass->style & CS_DROPSHADOW_) || g_dropShadowClassCount != 0))
        AfterRegistration(atom, windowClass->style, windowClass->hInstance);
    if (atom != 0 && className.isVersioned) {
        ExUserRememberVersionedClass(&className, windowClass->hInstance);
        atom = ExUserUnversionedAtom(&className, atom);
    }
    return atom;
}

ATOM WINAPI ExUserRegisterClassW(const EXUSER_WNDCLASS *windowClass)
{
    return RegisterClassThrough(ExNativeRegisterClassW, FALSE, windowClass);
}

ATOM WINAPI ExUserRegisterClassA(const EXUSER_WNDCLASS *windowClass)
{
    return RegisterClassThrough(ExNativeRegisterClassA, TRUE, windowClass);
}

ATOM WINAPI ExUserRegisterClassExW(const EXUSER_WNDCLASSEX *windowClass)
{
    return RegisterClassExThrough(ExNativeRegisterClassExW, FALSE, windowClass);
}

ATOM WINAPI ExUserRegisterClassExA(const EXUSER_WNDCLASSEX *windowClass)
{
    return RegisterClassExThrough(ExNativeRegisterClassExA, TRUE, windowClass);
}

/* UnregisterClass of the class `className` names (as given to Windows 2000):
   the class's atom is taken before it goes (from the name, or from Windows
   2000's GetClassInfoEx, which returns it), and its drop-shadow record goes
   with it. */
static BOOL UnregisterNamedClass(EX_NATIVE_USER32_ROUTINE unregisterRoutine,
                                 EX_NATIVE_USER32_ROUTINE classInfoRoutine,
                                 LPCVOID className, HINSTANCE instance)
{
    PFN_UnregisterClass unregisterClass = NATIVE(PFN_UnregisterClass, unregisterRoutine);
    PFN_GetClassInfoEx getClassInfoEx;
    EXUSER_WNDCLASSEX information;
    ATOM atom = 0;
    BOOL unregistered;
    if (unregisterClass == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return FALSE; }
    if (g_dropShadowClassCount == 0) return unregisterClass(className, instance);
    if (NAME_IS_ATOM(className)) {
        atom = (ATOM)(ULONG_PTR)className;
    } else {
        getClassInfoEx = NATIVE(PFN_GetClassInfoEx, classInfoRoutine);
        if (getClassInfoEx != NULL) {
            DWORD callerError = GetLastError();
            information.cbSize = sizeof(information);
            atom = getClassInfoEx(instance, className, &information);
            SetLastError(callerError);
        }
    }
    unregistered = unregisterClass(className, instance);
    if (unregistered) ForgetDropShadowClass(atom, ClassModule(instance));
    return unregistered;
}

/* UnregisterClass: the mapped name -- and first, for a module that holds a
   registration of its own under the version-specific name of a class it now
   unregisters with no context naming it, that registration. Windows XP's
   loader runs a module's DllMain under the module's own activation context,
   so the module's UnregisterClass there names its own class; Windows 2000's
   runs it under none, and the plain name would reach another module's class
   instead: win32k looks a global class up by its name alone (the module is
   compared only for a local class), so Common Controls 6.0 unregistering
   "Button" or "SysListView32" while it is unloaded would take user32's or
   Windows 2000's comctl32's class away from the process. */
static BOOL UnregisterClassThrough(EX_NATIVE_USER32_ROUTINE unregisterRoutine,
                                   EX_NATIVE_USER32_ROUTINE classInfoRoutine, BOOL isAnsi,
                                   LPCVOID className, HINSTANCE instance)
{
    EXUSER_CLASS_NAME_MAPPING mapped, remembered;
    BOOL unregistered;
    if (!ExUserMapClassName(className, isAnsi, &mapped)) return FALSE;
    if (!mapped.isVersioned && ExUserFindRememberedVersionedClass(&mapped, instance, isAnsi, &remembered)) {
        unregistered = UnregisterNamedClass(unregisterRoutine, classInfoRoutine, remembered.name, instance);
        if (unregistered) {
            ExUserForgetVersionedClass(&remembered, instance);
            return TRUE;
        }
        /* the module's own class is still in use (it has windows): that is
           the answer, as Windows XP gives it; a class already gone is
           forgotten and the name goes on as the caller gave it */
        if (GetLastError() != ERROR_CLASS_DOES_NOT_EXIST_) return FALSE;
        ExUserForgetVersionedClass(&remembered, instance);
    }
    unregistered = UnregisterNamedClass(unregisterRoutine, classInfoRoutine, mapped.name, instance);
    if (unregistered && mapped.isVersioned) ExUserForgetVersionedClass(&mapped, instance);
    return unregistered;
}

BOOL WINAPI ExUserUnregisterClassW(LPCWSTR className, HINSTANCE instance)
{
    return UnregisterClassThrough(ExNativeUnregisterClassW, ExNativeGetClassInfoExW, FALSE, className, instance);
}

BOOL WINAPI ExUserUnregisterClassA(LPCSTR className, HINSTANCE instance)
{
    return UnregisterClassThrough(ExNativeUnregisterClassA, ExNativeGetClassInfoExA, TRUE, className, instance);
}

/* GetClassInfo(Ex): the class Windows 2000's routine found (its atom is the
   return value) gets the bit when recorded -- for the module asked for, or
   the one Windows 2000 reports the class belongs to. A class found under its
   version-specific name is reported as Windows XP reports it: the caller's
   own lpszClassName, and its plain name's atom. */
static BOOL ClassInfoHasDropShadow(ATOM atom, HINSTANCE askedInstance, HINSTANCE reportedInstance)
{
    return IsDropShadowClass(atom, ClassModule(askedInstance)) ||
           (reportedInstance != NULL && IsDropShadowClass(atom, reportedInstance));
}

static ATOM GetClassInfoThrough(EX_NATIVE_USER32_ROUTINE routine, BOOL isAnsi, HINSTANCE instance,
                                LPCVOID className, EXUSER_WNDCLASS *information)
{
    PFN_GetClassInfo getClassInfo = NATIVE(PFN_GetClassInfo, routine);
    EXUSER_CLASS_NAME_MAPPING mapped;
    ATOM atom;
    if (getClassInfo == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (!ExUserMapClassName(className, isAnsi, &mapped)) return 0;
    atom = getClassInfo(instance, mapped.name, information);
    if (atom != 0 && g_dropShadowClassCount != 0 && information != NULL &&
        ClassInfoHasDropShadow(atom, instance, information->hInstance))
        information->style |= CS_DROPSHADOW_;
    if (atom != 0 && mapped.isVersioned) {
        if (information != NULL) information->lpszClassName = className;
        atom = ExUserUnversionedAtom(&mapped, atom);
    }
    return atom;
}

static ATOM GetClassInfoExThrough(EX_NATIVE_USER32_ROUTINE routine, BOOL isAnsi, HINSTANCE instance,
                                  LPCVOID className, EXUSER_WNDCLASSEX *information)
{
    PFN_GetClassInfoEx getClassInfoEx = NATIVE(PFN_GetClassInfoEx, routine);
    EXUSER_CLASS_NAME_MAPPING mapped;
    ATOM atom;
    if (getClassInfoEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (!ExUserMapClassName(className, isAnsi, &mapped)) return 0;
    atom = getClassInfoEx(instance, mapped.name, information);
    if (atom != 0 && g_dropShadowClassCount != 0 && information != NULL &&
        ClassInfoHasDropShadow(atom, instance, information->hInstance))
        information->style |= CS_DROPSHADOW_;
    if (atom != 0 && mapped.isVersioned) {
        if (information != NULL) information->lpszClassName = className;
        atom = ExUserUnversionedAtom(&mapped, atom);
    }
    return atom;
}

BOOL WINAPI ExUserGetClassInfoW(HINSTANCE instance, LPCWSTR className, EXUSER_WNDCLASS *information)
{
    return GetClassInfoThrough(ExNativeGetClassInfoW, FALSE, instance, className, information);
}

BOOL WINAPI ExUserGetClassInfoA(HINSTANCE instance, LPCSTR className, EXUSER_WNDCLASS *information)
{
    return GetClassInfoThrough(ExNativeGetClassInfoA, TRUE, instance, className, information);
}

BOOL WINAPI ExUserGetClassInfoExW(HINSTANCE instance, LPCWSTR className, EXUSER_WNDCLASSEX *information)
{
    return GetClassInfoExThrough(ExNativeGetClassInfoExW, FALSE, instance, className, information);
}

BOOL WINAPI ExUserGetClassInfoExA(HINSTANCE instance, LPCSTR className, EXUSER_WNDCLASSEX *information)
{
    return GetClassInfoExThrough(ExNativeGetClassInfoExA, TRUE, instance, className, information);
}

/* GetClassLong(GCL_STYLE) reports the bit of a recorded class. A failure
   (0 with an error) is told apart from a class style of 0 by the error
   Windows 2000's routine sets; the caller's last error is kept otherwise. */
static DWORD GetClassLongThrough(EX_NATIVE_USER32_ROUTINE routine, HWND window, int index)
{
    PFN_GetClassLong getClassLong = NATIVE(PFN_GetClassLong, routine);
    DWORD callerError, value, error;
    if (getClassLong == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    /* GCW_ATOM: Windows XP gives the plain name's atom of a class registered
       under a version-specific name (exuser_versionedclass.c) */
    if (index == GCW_ATOM_) {
        value = getClassLong(window, index);
        return (value != 0) ? ExUserWindowClassUnversionedAtom(window, (WORD)value) : value;
    }
    if (index != GCL_STYLE_ || g_dropShadowClassCount == 0) return getClassLong(window, index);
    callerError = GetLastError();
    SetLastError(0);
    value = getClassLong(window, index);
    error = GetLastError();
    if (value == 0 && error != 0) return 0;          /* failed: Windows 2000's error stays */
    SetLastError(callerError);
    if (WindowClassHasDropShadow(window)) value |= CS_DROPSHADOW_;
    return value;
}

DWORD WINAPI ExUserGetClassLongW(HWND window, int index)
{
    return GetClassLongThrough(ExNativeGetClassLongW, window, index);
}

DWORD WINAPI ExUserGetClassLongA(HWND window, int index)
{
    return GetClassLongThrough(ExNativeGetClassLongA, window, index);
}

/* SetClassLong(GCL_STYLE): Windows XP stores the value as given and returns
   the previous one. Windows 2000's routine gets the value without the bit; the
   record of the class follows the bit; the previous value reports the bit the
   class had. */
static DWORD SetClassLongThrough(EX_NATIVE_USER32_ROUTINE routine, HWND window, int index, LONG value)
{
    PFN_SetClassLong setClassLong = NATIVE(PFN_SetClassLong, routine);
    PFN_GetClassLong getClassLong = NATIVE(PFN_GetClassLong, ExNativeGetClassLongW);
    DWORD callerError, previous, error;
    BOOL hadDropShadow;
    ATOM atom;
    HINSTANCE module;
    if (setClassLong == NULL || getClassLong == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (index != GCL_STYLE_ || (g_dropShadowClassCount == 0 && !((DWORD)value & CS_DROPSHADOW_)))
        return setClassLong(window, index, value);
    callerError = GetLastError();
    hadDropShadow = WindowClassHasDropShadow(window);
    SetLastError(0);
    previous = setClassLong(window, index, (LONG)((DWORD)value & ~CS_DROPSHADOW_));
    error = GetLastError();
    if (previous == 0 && error != 0) return 0;       /* failed: Windows 2000's error stays */
    atom = NativeClassAtom(window);
    module = (HINSTANCE)(ULONG_PTR)getClassLong(window, GCL_HMODULE_);
    if ((DWORD)value & CS_DROPSHADOW_) {
        RecordDropShadowClass(atom, module, ((DWORD)value & CS_GLOBALCLASS_) != 0);
        SetLastError(callerError);
        EnsureShowEventHook();
    } else {
        ForgetDropShadowClass(atom, module);
    }
    SetLastError(callerError);
    return previous | (hadDropShadow ? CS_DROPSHADOW_ : 0);
}

DWORD WINAPI ExUserSetClassLongW(HWND window, int index, LONG value)
{
    return SetClassLongThrough(ExNativeSetClassLongW, window, index, value);
}

DWORD WINAPI ExUserSetClassLongA(HWND window, int index, LONG value)
{
    return SetClassLongThrough(ExNativeSetClassLongA, window, index, value);
}

/*===========================================================================
  The shadows of a thread.

  A shadow window is created by the thread that owns the window casting it,
  and only that thread ever handles it (the hooks below run on it), so the
  shadows are kept per thread, in a thread-local SHADOW_THREAD_STATE: Windows
  XP's SHADOW list (window, shadow window) for the windows of this thread, and
  the WH_CALLWNDPROC hook that is there while the list is not empty.
===========================================================================*/
typedef struct _SHADOW_RECORD {
    HWND owner;                 /* the window casting the shadow (SHADOW.pwnd) */
    HWND shadow;                /* its "SysShadow" window (SHADOW.pwndShadow) */
} SHADOW_RECORD;

typedef struct _SHADOW_THREAD_STATE {
    HHOOK          callWndProcHook;
    UINT           count;
    UINT           capacity;
    SHADOW_RECORD *records;
} SHADOW_THREAD_STATE;

static DWORD g_shadowStateSlot = TLS_OUT_OF_INDEXES_;
static ATOM volatile g_shadowClassAtom;

static SHADOW_THREAD_STATE *ShadowThreadState(BOOL create)
{
    SHADOW_THREAD_STATE *state;
    if (g_shadowStateSlot == TLS_OUT_OF_INDEXES_) return NULL;
    state = (SHADOW_THREAD_STATE *)TlsGetValue(g_shadowStateSlot);
    if (state == NULL && create) {
        state = (SHADOW_THREAD_STATE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*state));
        if (state != NULL && !TlsSetValue(g_shadowStateSlot, state)) {
            HeapFree(GetProcessHeap(), 0, state);
            state = NULL;
        }
    }
    return state;
}

/* Windows XP's FindShadow: the index of the window's record, or -1. */
static int FindShadow(const SHADOW_THREAD_STATE *state, HWND owner)
{
    UINT index;
    if (state == NULL) return -1;
    for (index = 0; index < state->count; index++)
        if (state->records[index].owner == owner) return (int)index;
    return -1;
}

static BOOL AppendShadow(SHADOW_THREAD_STATE *state, HWND owner, HWND shadow)
{
    if (state->count == state->capacity) {
        UINT capacity = state->capacity != 0 ? 2 * state->capacity : INITIAL_TABLE_CAPACITY;
        SHADOW_RECORD *grown = state->records == NULL
            ? (SHADOW_RECORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, capacity * sizeof(*grown))
            : (SHADOW_RECORD *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, state->records,
                                           capacity * sizeof(*grown));
        if (grown == NULL) return FALSE;
        state->records = grown;
        state->capacity = capacity;
    }
    state->records[state->count].owner = owner;
    state->records[state->count].shadow = shadow;
    state->count++;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The conditions of Windows XP's xxxAddShadow.
---------------------------------------------------------------------------*/

/* gbDisableAlpha (EnforceColorDependentSettings): a palette display -- 256
   colours or fewer -- cannot blend, and gets no shadow. */
static BOOL DisplayCannotBlend(void)
{
    HDC screen = GetDC(NULL);
    BOOL cannot;
    if (screen == NULL) return TRUE;
    cannot = (GetDeviceCaps(screen, RASTERCAPS_) & RC_PALETTE_) != 0 || GetDeviceCaps(screen, NUMCOLORS_) != -1;
    ReleaseDC(NULL, screen);
    return cannot;
}

/* (gpdwCPUserPreferencesMask & 0x80040000) == 0x80040000: the UI effects and
   the drop shadow both on -- the user's preferences, which Windows 2000's
   SystemParametersInfo keeps. */
static BOOL DropShadowPreferenceOn(void)
{
    BOOL uiEffects = FALSE, dropShadow = FALSE;
    if (!SystemParametersInfoW(SPI_GETUIEFFECTS_, 0, &uiEffects, 0) || !uiEffects) return FALSE;
    if (!SystemParametersInfoW(SPI_GETDROPSHADOW_, 0, &dropShadow, 0) || !dropShadow) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The shadow window's class: Windows XP's system class "SysShadow" (window
  procedure: the default one), registered here once per process for this
  module.
---------------------------------------------------------------------------*/
static ATOM ShadowWindowClass(void)
{
    PFN_RegisterClassEx registerClassEx;
    PFN_GetClassInfoEx getClassInfoEx;
    EXUSER_WNDCLASSEX windowClass;
    ATOM atom;
    if (g_shadowClassAtom != 0) return g_shadowClassAtom;
    registerClassEx = NATIVE(PFN_RegisterClassEx, ExNativeRegisterClassExW);
    getClassInfoEx = NATIVE(PFN_GetClassInfoEx, ExNativeGetClassInfoExW);
    if (registerClassEx == NULL || getClassInfoEx == NULL) return 0;
    windowClass.cbSize = sizeof(windowClass);
    windowClass.style = 0;
    windowClass.lpfnWndProc = DefWindowProcW;
    windowClass.cbClsExtra = 0;
    windowClass.cbWndExtra = 0;
    windowClass.hInstance = g_exUserInstance;
    windowClass.hIcon = NULL;
    windowClass.hCursor = NULL;
    windowClass.hbrBackground = NULL;
    windowClass.lpszMenuName = NULL;
    windowClass.lpszClassName = kShadowClassName;
    windowClass.hIconSm = NULL;
    atom = registerClassEx(&windowClass);
    if (atom == 0 && GetLastError() == ERROR_CLASS_ALREADY_EXISTS_)       /* another thread was first */
        atom = getClassInfoEx(g_exUserInstance, kShadowClassName, &windowClass);
    g_shadowClassAtom = atom;
    return atom;
}

/*---------------------------------------------------------------------------
  The picture (Windows XP's GenerateWindowShadow and what it calls).

  The bitmap is a bottom-up 32-bit DIB, as Windows XP's: row 0 in memory is
  the bottom row on the screen. Pixels are premultiplied ARGB; a shadow pixel
  is black with an alpha, i.e. alpha << 24.
---------------------------------------------------------------------------*/

/* The pixel at column x, row y (top-down, screen orientation). */
static DWORD *ShadowPixel(DWORD *bits, int width, int height, int x, int y)
{
    return bits + (height - 1 - y) * width + x;
}

/* Windows XP's tables are for a left-to-right window; a right-to-left one has
   every row mirrored. */
static int ShadowColumn(int x, int width, BOOL rightToLeft)
{
    return rightToLeft ? width - 1 - x : x;
}

/* DrawRoundedRectangularShadow: a rectangular window's shadow from the
   tables (DrawTopLogicallyRightCorner, DrawLogicallyRightSide,
   DrawBottomLogicallyRightCorner, DrawBottomSide,
   DrawBottomLogicallyLeftCorner), in a bitmap at least 15 x 15. */
static void DrawRoundedRectangularShadow(DWORD *bits, int width, int height, BOOL rightToLeft)
{
    int row, column, x, y;
    for (row = 0; row < SHADOW_DEPTH; row++) {
        for (column = 0; column < SHADOW_DEPTH; column++) {
            /* the top corner: rows 5..9, the last 5 columns */
            *ShadowPixel(bits, width, height, ShadowColumn(width - SHADOW_DEPTH + column, width, rightToLeft),
                         SHADOW_DEPTH + row) = (DWORD)kTopCorner[row][column] << 24;
            /* the bottom corner: the last 5 rows, the last 5 columns */
            *ShadowPixel(bits, width, height, ShadowColumn(width - SHADOW_DEPTH + column, width, rightToLeft),
                         height - SHADOW_DEPTH + row) = (DWORD)kBottomCorner[row][column] << 24;
            /* the far bottom corner: the last 5 rows, columns 5..9 */
            *ShadowPixel(bits, width, height, ShadowColumn(SHADOW_DEPTH + column, width, rightToLeft),
                         height - SHADOW_DEPTH + row) = (DWORD)kFarBottomCorner[row][column] << 24;
        }
    }
    /* the side: rows 10 .. height-6, the last 5 columns */
    for (y = 2 * SHADOW_DEPTH; y <= height - SHADOW_DEPTH - 1; y++)
        for (column = 0; column < SHADOW_DEPTH; column++)
            *ShadowPixel(bits, width, height, ShadowColumn(width - SHADOW_DEPTH + column, width, rightToLeft), y) =
                (DWORD)kSide[column] << 24;
    /* the bottom edge: the last 5 rows, columns 10 .. width-6 */
    for (row = 0; row < SHADOW_DEPTH; row++)
        for (x = 2 * SHADOW_DEPTH; x <= width - SHADOW_DEPTH - 1; x++)
            *ShadowPixel(bits, width, height, ShadowColumn(x, width, rightToLeft), height - SHADOW_DEPTH + row) =
                (DWORD)kBottom[row] << 24;
}

/* DrawRegionalShadow: every pixel of one of the five gray levels becomes
   black with the alpha 0xFF minus the level. */
static void DrawRegionalShadow(DWORD *bits, int width, int height)
{
    DWORD *pixel = bits, *end = bits + width * height;
    int level;
    for (; pixel < end; pixel++) {
        for (level = 0; level < SHADOW_DEPTH; level++) {
            DWORD gray = kShadowGrays[level];
            if (*pixel == (gray | (gray << 8) | (gray << 16))) {
                *pixel = (0xFFUL - gray) << 24;
                break;
            }
        }
    }
}

/* DrawWindowShadow: the window's shape and the shadow's (the shape moved down
   and away by 5 pixels), drawn into the bitmap -- five frames of gray inside
   the shadow's shape with the window's shape painted black over them, or, for
   a rectangle of 10 pixels or more, just the strip the tables fill (in white,
   all of it overwritten). *rectangular tells which. */
static BOOL DrawWindowShadow(HWND owner, HDC dc, int windowWidth, int windowHeight, BOOL rightToLeft,
                             BOOL small, BOOL *rectangular)
{
    HRGN windowShape = CreateRectRgn(0, 0, 0, 0);
    HRGN shadowShape = CreateRectRgn(0, 0, 0, 0);
    BOOL drawn = FALSE;
    int frame;
    if (windowShape != NULL && shadowShape != NULL) {
        if (GetWindowRgn(owner, windowShape) == REGION_ERROR_) {
            /* no window region (user32 reports none for the region Windows
               itself gives a maximized window, which Windows XP also treats
               as a rectangle) */
            SetRectRgn(windowShape, 0, 0, windowWidth, windowHeight);
            *rectangular = TRUE;
        } else {
            /* user32 hands a right-to-left window's region over mirrored
               (GetWindowRgn calls gdi32's MirrorRgn); Windows XP draws the
               shape on the screen, so it is mirrored back */
            if (rightToLeft) MirrorRgn(owner, windowShape);
            *rectangular = FALSE;
        }
        CombineRgn(shadowShape, windowShape, NULL, RGN_COPY_);
        if (rightToLeft) {
            OffsetRgn(windowShape, SHADOW_DEPTH, 0);
            OffsetRgn(shadowShape, 0, SHADOW_DEPTH);
        } else {
            OffsetRgn(shadowShape, SHADOW_DEPTH, SHADOW_DEPTH);
        }
        drawn = TRUE;
        if (!*rectangular || small) {
            for (frame = SHADOW_DEPTH; frame >= 1 && drawn; frame--) {
                DWORD gray = kShadowGrays[frame - 1];
                HBRUSH brush = CreateSolidBrush(gray | (gray << 8) | (gray << 16));
                if (brush == NULL) {
                    drawn = FALSE;
                } else {
                    FrameRgn(dc, shadowShape, brush, frame, frame);
                    DeleteObject(brush);
                }
            }
            if (drawn) FillRgn(dc, windowShape, (HBRUSH)GetStockObject(BLACK_BRUSH_));
        } else {
            CombineRgn(shadowShape, shadowShape, windowShape, RGN_DIFF_);
            FillRgn(dc, shadowShape, (HBRUSH)GetStockObject(WHITE_BRUSH_));
        }
    }
    if (windowShape != NULL) DeleteObject(windowShape);
    if (shadowShape != NULL) DeleteObject(shadowShape);
    return drawn;
}

/* GenerateWindowShadow: the bitmap of the shadow of `owner`, at `windowRect`,
   selected into `dc`; NULL for an empty window or when GDI fails. */
static HBITMAP GenerateWindowShadow(HWND owner, HDC dc, const EXUSER_RECT *windowRect, BOOL rightToLeft,
                                    HGDIOBJ *previousBitmap)
{
    int windowWidth = windowRect->right - windowRect->left;
    int windowHeight = windowRect->bottom - windowRect->top;
    int width = windowWidth + SHADOW_DEPTH, height = windowHeight + SHADOW_DEPTH;
    EXUSER_BITMAPINFOHEADER header;
    EXUSER_RECT whole;
    HBITMAP bitmap;
    PVOID bits = NULL;
    BOOL small, rectangular = TRUE;
    if (windowWidth <= 0 || windowHeight <= 0) return NULL;            /* IsRectEmpty */
    header.biSize = sizeof(header);
    header.biWidth = width;
    header.biHeight = height;                                           /* bottom-up */
    header.biPlanes = 1;
    header.biBitCount = 32;
    header.biCompression = BI_RGB_;
    header.biSizeImage = 0;
    header.biXPelsPerMeter = 0;
    header.biYPelsPerMeter = 0;
    header.biClrUsed = 0;
    header.biClrImportant = 0;
    bitmap = CreateDIBSection(dc, &header, DIB_RGB_COLORS_, &bits, NULL, 0);
    if (bitmap == NULL || bits == NULL) {
        if (bitmap != NULL) DeleteObject(bitmap);
        return NULL;
    }
    *previousBitmap = SelectObject(dc, bitmap);
    whole.left = 0;
    whole.top = 0;
    whole.right = width;
    whole.bottom = height;
    FillRect(dc, &whole, (HBRUSH)GetStockObject(BLACK_BRUSH_));        /* transparent: 0x00000000 */
    small = width < SMALL_SHADOW_LIMIT || height < SMALL_SHADOW_LIMIT;
    if (!DrawWindowShadow(owner, dc, windowWidth, windowHeight, rightToLeft, small, &rectangular)) {
        SelectObject(dc, *previousBitmap);
        DeleteObject(bitmap);
        return NULL;
    }
    GdiFlush();                         /* GDI's batched drawing reaches the bits before they are read */
    if (rectangular && !small)
        DrawRoundedRectangularShadow((DWORD *)bits, width, height, rightToLeft);
    else
        DrawRegionalShadow((DWORD *)bits, width, height);
    return bitmap;
}

/* ApplyShadow: the picture given to the shadow window, at the window's place
   (5 pixels to its left for a right-to-left window), its size plus 5. */
static BOOL ApplyShadow(HWND owner, HWND shadow)
{
    EXUSER_RECT windowRect;
    EXUSER_POINT position, source;
    EXUSER_SIZE size;
    EXUSER_BLENDFUNCTION blend;
    HDC dc;
    HBITMAP bitmap;
    HGDIOBJ previousBitmap = NULL;
    BOOL rightToLeft, applied;
    if (!GetWindowRect(owner, &windowRect)) return FALSE;
    rightToLeft = ((DWORD)GetWindowLongW(owner, GWL_EXSTYLE_) & WS_EX_LAYOUTRTL_) != 0;
    dc = CreateCompatibleDC(NULL);
    if (dc == NULL) return FALSE;
    bitmap = GenerateWindowShadow(owner, dc, &windowRect, rightToLeft, &previousBitmap);
    if (bitmap == NULL) {
        DeleteDC(dc);
        return FALSE;
    }
    position.x = windowRect.left - (rightToLeft ? SHADOW_DEPTH : 0);
    position.y = windowRect.top;
    size.cx = windowRect.right - windowRect.left + SHADOW_DEPTH;
    size.cy = windowRect.bottom - windowRect.top + SHADOW_DEPTH;
    source.x = 0;
    source.y = 0;
    blend.BlendOp = AC_SRC_OVER_;
    blend.BlendFlags = 0;
    blend.SourceConstantAlpha = 0xFF;
    blend.AlphaFormat = AC_SRC_ALPHA_;
    applied = UpdateLayeredWindow(shadow, NULL, &position, &size, dc, &source, 0, &blend, ULW_ALPHA_);
    SelectObject(dc, previousBitmap);
    DeleteDC(dc);
    DeleteObject(bitmap);
    return applied;
}

/*---------------------------------------------------------------------------
  Adding, removing, moving and reordering (Windows XP's xxxAddShadow,
  xxxRemoveShadow, MoveShadow, UpdateShadowShape, xxxUpdateShadowZorder).
---------------------------------------------------------------------------*/
static LRESULT CALLBACK ShadowCallWndProc(int code, WPARAM wParam, LPARAM lParam);

static void DestroyShadowWindow(HWND shadow)
{
    /* only the thread that created a window can destroy it; another thread
       (one ending, below) asks it to close */
    if (GetWindowThreadProcessId(shadow, NULL) == GetCurrentThreadId())
        DestroyWindow(shadow);
    else if (IsWindow(shadow))
        PostMessageW(shadow, WM_CLOSE_, 0, 0);
}

/* The thread has no shadows left: its WH_CALLWNDPROC hook goes. */
static void ReleaseThreadHookIfIdle(SHADOW_THREAD_STATE *state)
{
    if (state->count == 0 && state->callWndProcHook != NULL) {
        ExUserUnhookWindowsHookEx(state->callWndProcHook);
        state->callWndProcHook = NULL;
    }
}

static void RemoveShadow(HWND owner)
{
    SHADOW_THREAD_STATE *state = ShadowThreadState(FALSE);
    int index = FindShadow(state, owner);
    HWND shadow;
    if (index < 0) return;
    shadow = state->records[index].shadow;
    state->records[index] = state->records[state->count - 1];
    state->count--;
    DestroyShadowWindow(shadow);
    ReleaseThreadHookIfIdle(state);
}

static void AddShadow(HWND owner)
{
    PFN_CreateWindowExW createWindowEx = NATIVE(PFN_CreateWindowExW, ExNativeCreateWindowExW);
    SHADOW_THREAD_STATE *state;
    DWORD ownerExStyle;
    ATOM shadowClass;
    HWND shadow;
    if (createWindowEx == NULL) return;
    /* the window is shown by a thread of its own, and is a top-level window
       (see "WHERE IT DIFFERS" above) */
    if (GetWindowThreadProcessId(owner, NULL) != GetCurrentThreadId()) return;
    if ((DWORD)GetWindowLongW(owner, GWL_STYLE_) & WS_CHILD_) return;
    /* xxxAddShadow's conditions */
    if (DisplayCannotBlend() || !DropShadowPreferenceOn()) return;
    state = ShadowThreadState(TRUE);
    if (state == NULL || FindShadow(state, owner) >= 0) return;        /* none to keep it, or there already */
    shadowClass = ShadowWindowClass();
    if (shadowClass == 0) return;
    /* the shadow window is watched from the window's WH_CALLWNDPROC hook */
    if (state->callWndProcHook == NULL) {
        state->callWndProcHook = ExUserSetWindowsHookExW(WH_CALLWNDPROC_, ShadowCallWndProc, g_exUserInstance,
                                                   GetCurrentThreadId());
        if (state->callWndProcHook == NULL) return;
    }
    ownerExStyle = (DWORD)GetWindowLongW(owner, GWL_EXSTYLE_);
    shadow = createWindowEx(WS_EX_LAYERED_ | WS_EX_TOOLWINDOW_ | WS_EX_TRANSPARENT_ | (ownerExStyle & WS_EX_TOPMOST_),
                            (LPCWSTR)(ULONG_PTR)shadowClass, NULL, WS_POPUP_, 0, 0, 0, 0, NULL, NULL,
                            g_exUserInstance, NULL);
    if (shadow == NULL || !ApplyShadow(owner, shadow) || !AppendShadow(state, owner, shadow)) {
        if (shadow != NULL) DestroyWindow(shadow);
        ReleaseThreadHookIfIdle(state);
        return;
    }
    /* just below the window, shown, not activated */
    SetWindowPos(shadow, owner, 0, 0, 0, 0, SWP_NOSIZE_ | SWP_NOMOVE_ | SWP_NOACTIVATE_ | SWP_SHOWWINDOW_);
}

static void MoveShadow(HWND owner, HWND shadow)
{
    EXUSER_RECT windowRect;
    EXUSER_POINT position;
    if (!GetWindowRect(owner, &windowRect)) return;
    position.x = windowRect.left -
                 (((DWORD)GetWindowLongW(owner, GWL_EXSTYLE_) & WS_EX_LAYOUTRTL_) ? SHADOW_DEPTH : 0);
    position.y = windowRect.top;
    if (!UpdateLayeredWindow(shadow, NULL, &position, NULL, NULL, NULL, 0, NULL, 0))
        SetWindowPos(shadow, NULL, position.x, position.y, 0, 0, SWP_NOSIZE_ | SWP_NOZORDER_ | SWP_NOACTIVATE_);
}

/* xxxUpdateShadowZorder: the shadow takes the window's topmost state and goes
   just below it. */
static void UpdateShadowZorder(HWND owner, HWND shadow)
{
    BOOL ownerTopmost = ((DWORD)GetWindowLongW(owner, GWL_EXSTYLE_) & WS_EX_TOPMOST_) != 0;
    BOOL shadowTopmost = ((DWORD)GetWindowLongW(shadow, GWL_EXSTYLE_) & WS_EX_TOPMOST_) != 0;
    if (ownerTopmost != shadowTopmost)
        SetWindowPos(shadow, ownerTopmost ? HWND_TOPMOST_ : HWND_NOTOPMOST_, 0, 0, 0, 0,
                     SWP_NOSIZE_ | SWP_NOMOVE_ | SWP_NOACTIVATE_);
    SetWindowPos(shadow, owner, 0, 0, 0, 0, SWP_NOSIZE_ | SWP_NOMOVE_ | SWP_NOACTIVATE_);
}

/* xxxSendChangedMsgs, for a window with a shadow, from the WINDOWPOS of its
   WM_WINDOWPOSCHANGED. */
static void ShadowOwnerPositionChanged(HWND owner, const EXUSER_WINDOWPOS *position)
{
    SHADOW_THREAD_STATE *state = ShadowThreadState(FALSE);
    int index = FindShadow(state, owner);
    UINT flags;
    HWND shadow;
    if (index < 0 || position == NULL) return;
    shadow = state->records[index].shadow;
    flags = position->flags;
    if (flags & SWP_HIDEWINDOW_) {
        RemoveShadow(owner);
    } else if (!(flags & SWP_SHOWWINDOW_)) {
        if (!(flags & SWP_NOSIZE_) || (flags & SWP_FRAMECHANGED_))
            ApplyShadow(owner, shadow);                                /* UpdateShadowShape */
        else if (!(flags & SWP_NOMOVE_))
            MoveShadow(owner, shadow);
        if (!(flags & SWP_NOZORDER_))
            UpdateShadowZorder(owner, shadow);
    }
}

/*---------------------------------------------------------------------------
  The hooks.
---------------------------------------------------------------------------*/

/* WH_CALLWNDPROC of a thread with shadows: each message sent to one of its
   windows, before the window procedure. */
static LRESULT CALLBACK ShadowCallWndProc(int code, WPARAM wParam, LPARAM lParam)
{
    SHADOW_THREAD_STATE *state = ShadowThreadState(FALSE);
    HHOOK hook = state != NULL ? state->callWndProcHook : NULL;
    if (code == HC_ACTION_ && state != NULL && state->count != 0 && lParam != 0) {
        const EXUSER_CWPSTRUCT *call = (const EXUSER_CWPSTRUCT *)lParam;
        if (call->message == WM_WINDOWPOSCHANGED_ || call->message == WM_NCDESTROY_) {
            DWORD callerError = GetLastError();
            if (call->message == WM_WINDOWPOSCHANGED_)
                ShadowOwnerPositionChanged(call->hwnd, (const EXUSER_WINDOWPOS *)call->lParam);
            else
                RemoveShadow(call->hwnd);                              /* xxxFreeWindow */
            SetLastError(callerError);
        }
    }
    return CallNextHookEx(hook, code, wParam, lParam);
}

/* EVENT_OBJECT_SHOW, in context: a window of this process was shown
   (SWP_SHOWWINDOW). xxxSendChangedMsgs adds the shadow of a window whose class
   has CS_DROPSHADOW, unless the program's compatibility flags say no. */
static VOID CALLBACK ShowEventProcedure(HWINEVENTHOOK hook, DWORD event, HWND window, LONG objectId,
                                        LONG childId, DWORD eventThread, DWORD eventTime)
{
    DWORD callerError;
    (void)hook; (void)eventThread; (void)eventTime;
    if (event != EVENT_OBJECT_SHOW_ || objectId != OBJID_WINDOW_ || childId != CHILDID_SELF_ || window == NULL)
        return;
    if (g_dropShadowClassCount == 0) return;
    callerError = GetLastError();
    if (WindowClassHasDropShadow(window) && IsWindowVisible(window) &&
        !(GetAppCompatFlags2(COMPATIBILITY_FLAGS_ALL_VERSIONS) & GACF2_NOSHADOW_))
        AddShadow(window);
    SetLastError(callerError);
}

/*===========================================================================
  Before ExUser's CreateWindowEx creates a window (exuser_composited.c): the
  show hook must be up -- a window created visible is shown inside the call.
===========================================================================*/
void ExUserDropShadowBeforeCreateWindow(void)
{
    if (g_dropShadowClassCount != 0 && g_showEventHook == NULL) EnsureShowEventHook();
}

/*===========================================================================
  Process and thread lifetime (exuser.c's DllEntry).
===========================================================================*/
void ExUserDropShadowProcessAttach(void)
{
    InitializeCriticalSection(&g_classLock);
    g_classLockReady = TRUE;
    g_shadowStateSlot = TlsAlloc();
}

/* A thread ends. Its windows -- those casting shadows and the shadow windows
   alike -- are destroyed by win32k with the thread, right after this, so
   only the records are let go, with the thread's hook; and, if this thread
   installed it, the show hook goes too (win32k would end it with the thread),
   to be put up again by the next thread that needs it. Nothing here sends a
   message: it runs under the loader lock. */
void ExUserDropShadowThreadDetach(void)
{
    SHADOW_THREAD_STATE *state = ShadowThreadState(FALSE);
    if (state != NULL) {
        state->count = 0;
        ReleaseThreadHookIfIdle(state);
        if (state->records != NULL) HeapFree(GetProcessHeap(), 0, state->records);
        HeapFree(GetProcessHeap(), 0, state);
        TlsSetValue(g_shadowStateSlot, NULL);
    }
    if (g_classLockReady && g_showEventHook != NULL && g_showEventHookThread == GetCurrentThreadId()) {
        EnterCriticalSection(&g_classLock);
        if (g_showEventHookThread == GetCurrentThreadId()) {
            UnhookWinEvent(g_showEventHook);
            g_showEventHook = NULL;
            g_showEventHookThread = 0;
        }
        LeaveCriticalSection(&g_classLock);
    }
}

/* Unloaded by FreeLibrary (never while a hook holds the module: user32 keeps
   a hook's module loaded): the calling thread's state, the slot and the lock
   are given back. */
void ExUserDropShadowProcessDetach(void)
{
    ExUserDropShadowThreadDetach();
    if (g_shadowStateSlot != TLS_OUT_OF_INDEXES_) {
        TlsFree(g_shadowStateSlot);
        g_shadowStateSlot = TLS_OUT_OF_INDEXES_;
    }
    if (g_classLockReady) {
        g_classLockReady = FALSE;
        if (g_dropShadowClasses != NULL) HeapFree(GetProcessHeap(), 0, g_dropShadowClasses);
        g_dropShadowClasses = NULL;
        g_dropShadowClassCount = 0;
        g_dropShadowClassCapacity = 0;
        DeleteCriticalSection(&g_classLock);
    }
}
