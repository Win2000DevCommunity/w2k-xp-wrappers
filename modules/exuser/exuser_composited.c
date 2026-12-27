/*===========================================================================
  exuser_composited.c -- Windows XP's extended window style WS_EX_COMPOSITED
                         (0x02000000) on Windows 2000.

  WHAT WINDOWS XP DOES (user32.dll and win32k.sys 5.1.2600.5512, reverse
  engineered with their symbols):
    * user32's CreateWindowEx accepts the extended styles 0x0A5F77FF; Windows
      2000's accepts 0x085F77FF. The one difference is WS_EX_COMPOSITED. For a
      program written for Windows 4.0 or later an extended style outside the
      set makes CreateWindowEx return NULL without setting an error (older
      programs have the bit ignored) -- on both systems.
    * win32k's xxxCreateWindowEx, after the creation hook (HCBT_CREATEWND) and
      before WM_NCCREATE: when the window's parent or one of its ancestors is
      composited already (GetStyleWindow), the style is dropped silently -- a
      composited window paints its whole subtree, so it is never nested;
      otherwise the window is redirected (SetRedirectedWindow with
      REDIRECT_COMPOSITED), which fails for a class sharing one device context
      among windows (CS_CLASSDC or CS_PARENTDC) and then fails the creation
      (CreateWindowEx returns NULL, no error set), and the style bit is set.
    * GetWindowLong(GWL_EXSTYLE) reports the bit (user32 masks the stored
      style with 0x0A5F77FF; Windows 2000's with 0x085F77FF), and so does
      GetWindowInfo's dwExStyle.
    * SetWindowLong(GWL_EXSTYLE) (xxxSetWindowStyle) takes the style through
      the same set (0x777FF instead for a program with the compatibility flag
      GACF2_NO50EXSTYLEBITS, which drops the bit); turning the bit on fails
      the whole call (it returns 0 and changes nothing) when an ancestor is
      composited or the window cannot be redirected, and otherwise turns it
      off on every composited descendant (xxxTurnOffCompositing); turning it
      off ends the redirection.
    * SetParent: a window moved under a composited window has the style
      turned off, on itself and on its descendants.
    * Painting: a composited window's drawing, and its descendants', goes into
      the redirection bitmap; at the end of a paint pass (xxxCompositedPaint,
      from xxxInternalDoPaint and UpdateWindow) WM_PAINT is sent through the
      subtree from the bottom of the Z order up (xxxCompositedTraverse) and
      the changed rectangle is copied to the screen.

  WHAT WINDOWS 2000 DOES: user32 refuses the bit in CreateWindowEx (Google
  Chrome 49 creates its translucent pop-ups -- bubbles, menus, the status
  bubble -- with it, and stopped on its CHECK that the window was created),
  win32k's xxxSetWindowStyle drops it, and GetWindowLong never reports it.

  WHAT EXWRAPPER DOES. The augmented user32.dll repoints CreateWindowExW/A,
  GetWindowLongW/A, SetWindowLongW/A, GetWindowInfo and SetParent here (the
  originals stay at ordinal-only aliases, exuser_native.h). The style is
  recorded as a property of the window, named by a global atom, which win32k
  keeps with the window and frees with it, and which every process reads --
  as every process reads the style from Windows XP's win32k:
    * CreateWindowEx accepts the style under Windows XP's rule above and
      creates the window through Windows 2000's routine without it; a
      creation hook of the calling thread (WH_CBT, for the duration of the
      call) applies Windows XP's creation rules to the window at the point
      Windows XP applies them -- after the program's own creation hooks, before
      WM_NCCREATE: style dropped under a composited ancestor, the creation
      refused for a CS_CLASSDC / CS_PARENTDC class, the record made otherwise;
    * GetWindowLong(GWL_EXSTYLE) and GetWindowInfo add the bit from the
      record; SetWindowLong(GWL_EXSTYLE) and SetParent follow Windows XP's
      rules above, everything else of the call being Windows 2000's own.

  WHERE IT DIFFERS FROM WINDOWS XP:
    * Painting. Windows 2000's win32k has the redirection bitmaps (for layered
      windows) but no composited paint pass, so a composited window and its
      descendants paint as every Windows 2000 window does: directly, in the
      order win32k dispatches WM_PAINT. What a program sees of the style --
      the creation, its rules, the style it reads back -- is Windows XP's;
      double-buffered painting is not added here. (Google Chrome uses the
      bit to mark its translucent windows and turns them into layered windows
      before it paints them, which Windows 2000 has.)
    * WM_STYLECHANGING / WM_STYLECHANGED, which Windows 2000's win32k sends
      inside SetWindowLong, and the CREATESTRUCT of WM_NCCREATE / WM_CREATE
      carry Windows 2000's view of the style, without the bit.
    * Windows created by user32 itself -- a dialog from a template whose
      extended style has the bit, an MDI child -- go through Windows 2000's
      own creation code, which refuses the bit as before.
    * The record of another process's window cannot be changed from here
      (win32k refuses a property change across processes): SetWindowLong
      applies the rest of the style to such a window, without the bit.
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"
#include "exuser_versionedclass.h"

typedef HANDLE HWND;
typedef HANDLE HMENU;
typedef HANDLE HHOOK;
typedef WORD   ATOM;
typedef LONG   LRESULT;
typedef UINT   WPARAM;
typedef LONG   LPARAM;

typedef struct _EXUSER_RECT { LONG left, top, right, bottom; } EXUSER_RECT;

/* WINDOWINFO (winuser.h); only dwExStyle is touched here. */
typedef struct _EXUSER_WINDOWINFO {
    DWORD       cbSize;
    EXUSER_RECT rcWindow;
    EXUSER_RECT rcClient;
    DWORD       dwStyle;
    DWORD       dwExStyle;
    DWORD       dwWindowStatus;
    UINT        cxWindowBorders;
    UINT        cyWindowBorders;
    ATOM        atomWindowType;
    WORD        wCreatorVersion;
} EXUSER_WINDOWINFO;

/* The start of CREATESTRUCTW / CREATESTRUCTA up to the fields read here
   (identical in both), and CBT_CREATEWND (winuser.h). */
typedef struct _EXUSER_CREATESTRUCT {
    LPVOID    lpCreateParams;
    HINSTANCE hInstance;
    HMENU     hMenu;
    HWND      hwndParent;
    int       cy, cx, y, x;
    LONG      style;
} EXUSER_CREATESTRUCT;

typedef struct _EXUSER_CBT_CREATEWND {
    EXUSER_CREATESTRUCT *lpcs;
    HWND                 hwndInsertAfter;
} EXUSER_CBT_CREATEWND;

typedef LRESULT (CALLBACK *EXUSER_HOOKPROC)(int code, WPARAM wParam, LPARAM lParam);
typedef BOOL    (CALLBACK *EXUSER_WNDENUMPROC)(HWND window, LPARAM context);

__declspec(dllimport) HANDLE WINAPI GetPropW(HWND window, LPCWSTR name);
__declspec(dllimport) BOOL   WINAPI SetPropW(HWND window, LPCWSTR name, HANDLE data);
__declspec(dllimport) HANDLE WINAPI RemovePropW(HWND window, LPCWSTR name);
__declspec(dllimport) HWND   WINAPI GetAncestor(HWND window, UINT flags);
__declspec(dllimport) HWND   WINAPI GetDesktopWindow(void);
__declspec(dllimport) DWORD  WINAPI GetClassLongW(HWND window, int index);
__declspec(dllimport) DWORD  WINAPI GetAppCompatFlags2(WORD version);
/* user32's names lead to these (exuser_keyhook.c), so they are called here. */
HHOOK WINAPI ExUserSetWindowsHookExW(int hookType, EXUSER_HOOKPROC procedure, HINSTANCE module, DWORD threadId);
BOOL  WINAPI ExUserUnhookWindowsHookEx(HHOOK hook);
__declspec(dllimport) LRESULT WINAPI CallNextHookEx(HHOOK hook, int code, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) BOOL   WINAPI EnumChildWindows(HWND parent, EXUSER_WNDENUMPROC procedure, LPARAM context);
__declspec(dllimport) ATOM   WINAPI GlobalAddAtomW(LPCWSTR name);
__declspec(dllimport) DWORD  WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL   WINAPI TlsFree(DWORD slot);
__declspec(dllimport) LPVOID WINAPI TlsGetValue(DWORD slot);
__declspec(dllimport) BOOL   WINAPI TlsSetValue(DWORD slot, LPVOID value);
__declspec(dllimport) DWORD  WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);

/*---------------------------------------------------------------------------
  Constants (winuser.h, and Windows XP's win32k for the style sets).
---------------------------------------------------------------------------*/
#define GWL_EXSTYLE_                       (-20)
#define GCL_STYLE_                         (-26)
#define GA_PARENT_                         1
#define WH_CBT_                            5
#define HCBT_CREATEWND_                    3
#define WS_CHILD_                          0x40000000UL
#define WS_EX_TOOLWINDOW_                  0x00000080UL
#define WS_EX_COMPOSITED_                  0x02000000UL
#define CS_CLASSDC_                        0x00000040UL
#define CS_PARENTDC_                       0x00000080UL
#define TLS_OUT_OF_INDEXES_                0xFFFFFFFFUL
#define ERROR_PROC_NOT_FOUND_              127UL

/* Bit 11 of an extended style is an old spelling of WS_EX_TOOLWINDOW, which
   user32's CreateWindowEx (Windows 2000's and Windows XP's) converts before it
   checks the style. */
#define WS_EX_OLD_TOOLWINDOW_SPELLING      0x00000800UL

/* The extended styles Windows XP's user32 CreateWindowEx and win32k
   xxxSetWindowStyle accept (Windows 2000's: 0x085F77FF, the same set
   without WS_EX_COMPOSITED). */
#define WINDOWS_XP_VALID_EXTENDED_STYLES   0x0A5F77FFUL

/* The version and flag of user32's compatibility flags under which Windows
   XP's xxxSetWindowStyle keeps to the Windows NT 4.0 extended styles
   (GACF2_NO50EXSTYLEBITS, asked for with version 0x0400): the bit is dropped. */
#define COMPATIBILITY_FLAGS_VERSION_4_0    0x0400
#define GACF2_NO50EXSTYLEBITS_             0x00000004UL

/* A window's parent chain is short; the bound only guards the walk. */
#define MAXIMUM_PARENT_CHAIN               1024

/*---------------------------------------------------------------------------
  Windows 2000's own routines (the aliases of the augmented user32).
---------------------------------------------------------------------------*/
typedef HWND (WINAPI *PFN_CreateWindowExW)(DWORD exStyle, LPCWSTR className, LPCWSTR windowName, DWORD style,
                                           int x, int y, int width, int height, HWND parent, HMENU menu,
                                           HINSTANCE instance, LPVOID parameter);
typedef HWND (WINAPI *PFN_CreateWindowExA)(DWORD exStyle, LPCSTR className, LPCSTR windowName, DWORD style,
                                           int x, int y, int width, int height, HWND parent, HMENU menu,
                                           HINSTANCE instance, LPVOID parameter);
typedef LONG (WINAPI *PFN_GetWindowLong)(HWND window, int index);
typedef LONG (WINAPI *PFN_SetWindowLong)(HWND window, int index, LONG value);
typedef BOOL (WINAPI *PFN_GetWindowInfo)(HWND window, EXUSER_WINDOWINFO *information);
typedef HWND (WINAPI *PFN_SetParent)(HWND child, HWND newParent);

#define NATIVE(type, routine) ((type)ExUserNativeRoutine(routine))

/* exuser_dropshadow.c: Windows XP's drop shadow watches the windows shown in
   this process; a window created visible is shown inside CreateWindowEx, so
   the watch is made sure of first. */
void ExUserDropShadowBeforeCreateWindow(void);

/*===========================================================================
  The record of a composited window.

  A property of the window named by the global atom of kCompositedRecordName:
  win32k keeps it with the window (any process reads it; only the window's
  own process can set or remove it) and frees it with the window. Reading a
  property by atom is done by user32 in the calling process, from the window
  structures every process maps, so asking for the style stays cheap.
===========================================================================*/
static const WCHAR kCompositedRecordName[] = {
    'E','x','W','r','a','p','p','e','r','.','W','S','_','E','X','_',
    'C','O','M','P','O','S','I','T','E','D', 0 };

static ATOM volatile g_compositedRecordAtom;
static BOOL volatile g_compositedRecordAtomAsked;

/* The record's atom, added to the global atom table once per process
   (threads racing here add the same atom). 0 where there is none to be had --
   a full table, or a process without a window station (csrss.exe, whose
   winsrv.dll imports these user32 functions too): such a process has no
   composited window, and is not asked again on every GetWindowLong. */
static ATOM CompositedRecordAtom(void)
{
    if (!g_compositedRecordAtomAsked) {
        g_compositedRecordAtom = GlobalAddAtomW(kCompositedRecordName);
        g_compositedRecordAtomAsked = TRUE;
    }
    return g_compositedRecordAtom;
}

/* Is the window recorded as composited? Leaves the thread's last error as it
   was: the callers return what Windows 2000's routine said. */
static BOOL IsRecordedComposited(HWND window)
{
    DWORD callerError;
    ATOM atom;
    BOOL recorded;
    if (window == NULL) return FALSE;
    callerError = GetLastError();
    atom = CompositedRecordAtom();
    recorded = atom != 0 && GetPropW(window, (LPCWSTR)(ULONG_PTR)atom) != NULL;
    SetLastError(callerError);
    return recorded;
}

static BOOL RecordComposited(HWND window)
{
    ATOM atom = CompositedRecordAtom();
    return atom != 0 && SetPropW(window, (LPCWSTR)(ULONG_PTR)atom, (HANDLE)1);
}

static void ForgetComposited(HWND window)
{
    DWORD callerError = GetLastError();
    ATOM atom = CompositedRecordAtom();
    if (atom != 0) RemovePropW(window, (LPCWSTR)(ULONG_PTR)atom);
    SetLastError(callerError);
}

/* Windows XP's GetStyleWindow(window, WS_EX_COMPOSITED) != NULL: the window
   or one of its ancestors -- parents, not owners -- is composited. The chain
   ends at the desktop window (a top-level window's parent), which never is. */
static BOOL WindowOrAncestorIsComposited(HWND window)
{
    HWND desktop = GetDesktopWindow();
    int steps;
    for (steps = 0; window != NULL && window != desktop && steps < MAXIMUM_PARENT_CHAIN; steps++) {
        if (IsRecordedComposited(window)) return TRUE;
        window = GetAncestor(window, GA_PARENT_);
    }
    return FALSE;
}

/* Windows XP's SetRedirectedWindow refuses a window whose class shares one
   device context among windows. */
static BOOL ClassSharesDeviceContext(HWND window)
{
    DWORD callerError = GetLastError();
    DWORD classStyle = GetClassLongW(window, GCL_STYLE_);
    SetLastError(callerError);
    return (classStyle & (CS_CLASSDC_ | CS_PARENTDC_)) != 0;
}

/*===========================================================================
  Turning the style off -- on a window whose parent chain became composited,
  and on the descendants of a window that became composited (Windows XP's
  xxxTurnOffCompositing, which sets each one's extended style again without
  the bit, so that each gets WM_STYLECHANGING / WM_STYLECHANGED).
===========================================================================*/
static void TurnOffComposited(HWND window)
{
    PFN_GetWindowLong getWindowLong = NATIVE(PFN_GetWindowLong, ExNativeGetWindowLongW);
    PFN_SetWindowLong setWindowLong = NATIVE(PFN_SetWindowLong, ExNativeSetWindowLongW);
    DWORD callerError = GetLastError();
    if (getWindowLong != NULL && setWindowLong != NULL && IsRecordedComposited(window)) {
        ForgetComposited(window);
        setWindowLong(window, GWL_EXSTYLE_, getWindowLong(window, GWL_EXSTYLE_));
    }
    SetLastError(callerError);
}

static BOOL CALLBACK TurnOffCompositedInDescendant(HWND descendant, LPARAM unused)
{
    (void)unused;
    TurnOffComposited(descendant);
    return TRUE;                               /* go on with the next one */
}

/* Every descendant: EnumChildWindows walks the whole subtree. */
static void TurnOffCompositedInDescendants(HWND window)
{
    DWORD callerError = GetLastError();
    EnumChildWindows(window, TurnOffCompositedInDescendant, 0);
    SetLastError(callerError);
}

/*===========================================================================
  Creation.

  Windows 2000's CreateWindowEx creates the window without the bit; Windows
  XP's creation rules are applied by a WH_CBT hook of the calling thread at
  HCBT_CREATEWND -- the window exists, its class and parent are set, the
  program's own creation hooks run next, then WM_NCCREATE: the moment
  Windows XP applies them.

  The creations in progress on a thread are kept in its CREATION_STATE
  (thread-local, on the heap): one entry per CreateWindowEx call asking for
  the style, innermost last. The hook is installed for the outermost one and
  removed with it. Each HCBT_CREATEWND goes to the innermost entry still
  waiting for its window: a window that another window creates while it
  handles its creation messages is created -- and hooked -- after it.

  An entry also records where its CreateWindowEx call lives on the stack. A
  call that ended without closing its entry (an exception thrown by a window
  procedure and caught beyond CreateWindowEx) leaves an entry deeper on the
  stack than the code running now; such entries are dropped the next time
  the state is used, so that no later window is taken for theirs.
===========================================================================*/
#define MAXIMUM_NESTED_CREATIONS 16

typedef struct _OPEN_CREATION {
    ULONG_PTR stackFrame;                      /* an address in the frame of the CreateWindowEx call */
    HWND      window;                          /* set at its HCBT_CREATEWND */
    BOOL      refused;                         /* the hook refused the window (Windows XP's rules) */
} OPEN_CREATION;

typedef struct _CREATION_STATE {
    HHOOK         hook;                        /* the thread's WH_CBT hook while a creation is open */
    DWORD         openCount;
    OPEN_CREATION open[MAXIMUM_NESTED_CREATIONS];
} CREATION_STATE;

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID block);
#define HEAP_ZERO_MEMORY_ 0x00000008UL

static DWORD g_creationStateSlot = TLS_OUT_OF_INDEXES_;

/* Drop the entries whose calls are gone: any entry deeper on the stack than
   `stackPosition`, an address in the frame of the code running now (the
   stack grows downwards; the calls still in progress are all above it). */
static void DropAbandonedCreations(CREATION_STATE *state, ULONG_PTR stackPosition)
{
    while (state->openCount > 0 && state->open[state->openCount - 1].stackFrame < stackPosition)
        state->openCount--;
}

/* The hook: Windows XP's creation rules for the window of the innermost
   creation still waiting for its window. */
static LRESULT CALLBACK CompositedCreationHook(int code, WPARAM wParam, LPARAM lParam)
{
    CREATION_STATE *state = (CREATION_STATE *)TlsGetValue(g_creationStateSlot);
    EXUSER_CBT_CREATEWND *creation = (EXUSER_CBT_CREATEWND *)lParam;
    HWND window = (HWND)wParam;
    OPEN_CREATION *ours = NULL;
    HWND parent;
    LRESULT verdict;

    if (code == HCBT_CREATEWND_ && state != NULL) {
        DropAbandonedCreations(state, (ULONG_PTR)&ours);
        if (state->openCount > 0 && state->open[state->openCount - 1].window == NULL) {
            ours = &state->open[state->openCount - 1];
            ours->window = window;                               /* this window is that call's */
        }
    }
    /* the program's own creation hooks first, as in Windows XP */
    verdict = CallNextHookEx(state != NULL ? state->hook : NULL, code, wParam, lParam);
    if (ours == NULL || verdict != 0) return verdict;

    /* no composited window above it: a composited window is never nested */
    parent = (creation != NULL && creation->lpcs != NULL && (creation->lpcs->style & WS_CHILD_))
             ? creation->lpcs->hwndParent : NULL;
    if (WindowOrAncestorIsComposited(parent)) return 0;          /* the style is dropped */
    /* Windows XP's redirection cannot be set up (a class sharing one device
       context), or the record cannot be made: the creation fails, before
       WM_NCCREATE (the caller's last error is left as it was, as in XP) */
    if (ClassSharesDeviceContext(window) || !RecordComposited(window)) {
        ours->refused = TRUE;
        return 1;
    }
    return 0;
}

/* Open a creation for the CreateWindowEx call whose frame holds
   `callFrame`, installing the thread's hook for the outermost one. Returns
   the entry's index, or -1 when no hook can be had (the rules are then
   applied afterwards). */
static int BeginCompositedCreation(ULONG_PTR callFrame)
{
    CREATION_STATE *state;
    DWORD callerError = GetLastError();
    int index = -1;

    if (g_creationStateSlot == TLS_OUT_OF_INDEXES_) return -1;
    state = (CREATION_STATE *)TlsGetValue(g_creationStateSlot);
    if (state == NULL) {
        state = (CREATION_STATE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*state));
        if (state == NULL || !TlsSetValue(g_creationStateSlot, state)) {
            if (state != NULL) HeapFree(GetProcessHeap(), 0, state);
            SetLastError(callerError);
            return -1;
        }
    }
    DropAbandonedCreations(state, callFrame);
    if (state->openCount == 0 && state->hook != NULL) {         /* left by an abandoned call */
        ExUserUnhookWindowsHookEx(state->hook);
        state->hook = NULL;
    }
    if (state->openCount < MAXIMUM_NESTED_CREATIONS) {
        if (state->hook == NULL)
            state->hook = ExUserSetWindowsHookExW(WH_CBT_, CompositedCreationHook, NULL, GetCurrentThreadId());
        if (state->hook != NULL) {
            index = (int)state->openCount++;
            state->open[index].stackFrame = callFrame;
            state->open[index].window = NULL;
            state->open[index].refused = FALSE;
        }
    }
    SetLastError(callerError);
    return index;
}

/* Close the creation (and any abandoned one opened inside it); the hook
   goes with the outermost. TRUE when the hook refused the window. */
static BOOL EndCompositedCreation(int index)
{
    DWORD callerError = GetLastError();
    CREATION_STATE *state = (CREATION_STATE *)TlsGetValue(g_creationStateSlot);
    BOOL refused = FALSE;
    if (state != NULL && index >= 0) {
        if (state->openCount > (DWORD)index) {
            refused = state->open[index].refused;
            state->openCount = (DWORD)index;
        }
        if (state->openCount == 0 && state->hook != NULL) {
            ExUserUnhookWindowsHookEx(state->hook);
            state->hook = NULL;
        }
    }
    SetLastError(callerError);
    return refused;
}

/* Without a hook (none could be installed), the rules are applied when
   Windows 2000's routine has returned: the record, under the same rules,
   except that a CS_CLASSDC / CS_PARENTDC window stays without the style. */
static void ApplyCreationRulesAfterwards(HWND window, DWORD style, HWND parent)
{
    if (window == NULL) return;
    if (WindowOrAncestorIsComposited((style & WS_CHILD_) ? parent : NULL)) return;
    if (ClassSharesDeviceContext(window)) return;
    RecordComposited(window);
}

/* Windows XP's user32 test of the requested extended style: does the
   request ask for WS_EX_COMPOSITED, with nothing outside Windows XP's set?
   (Anything else goes to Windows 2000's routine as it is, which answers as
   Windows XP's: the same refusal, the same leniency to an old program.) */
static BOOL AsksForCompositedOnly(DWORD exStyle)
{
    if (exStyle & WS_EX_OLD_TOOLWINDOW_SPELLING)
        exStyle = (exStyle & ~WS_EX_OLD_TOOLWINDOW_SPELLING) | WS_EX_TOOLWINDOW_;
    return (exStyle & WS_EX_COMPOSITED_) != 0 && (exStyle & ~WINDOWS_XP_VALID_EXTENDED_STYLES) == 0;
}

HWND WINAPI ExUserCreateWindowExW(DWORD dwExStyle, LPCWSTR lpClassName, LPCWSTR lpWindowName, DWORD dwStyle,
                                  int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu,
                                  HINSTANCE hInstance, LPVOID lpParam)
{
    PFN_CreateWindowExW native = NATIVE(PFN_CreateWindowExW, ExNativeCreateWindowExW);
    EXUSER_PFN_CREATE_WINDOW_EX create = (EXUSER_PFN_CREATE_WINDOW_EX)native;
    int creation;
    DWORD callerError;
    HWND window;

    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    ExUserDropShadowBeforeCreateWindow();
    /* the class name as Windows XP's VerNtUserCreateWindowEx maps it through
       the caller's activation context (exuser_versionedclass.c) */
    if (!AsksForCompositedOnly(dwExStyle))
        return ExUserCreateVersionedWindow(create, FALSE, dwExStyle, lpClassName, lpWindowName, dwStyle, X, Y,
                                           nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
    creation = BeginCompositedCreation((ULONG_PTR)&creation);
    callerError = GetLastError();
    window = ExUserCreateVersionedWindow(create, FALSE, dwExStyle & ~WS_EX_COMPOSITED_, lpClassName, lpWindowName,
                                         dwStyle, X, Y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
    if (creation < 0) ApplyCreationRulesAfterwards(window, dwStyle, hWndParent);
    else if (EndCompositedCreation(creation) && window == NULL) SetLastError(callerError);
    return window;
}

HWND WINAPI ExUserCreateWindowExA(DWORD dwExStyle, LPCSTR lpClassName, LPCSTR lpWindowName, DWORD dwStyle,
                                  int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu,
                                  HINSTANCE hInstance, LPVOID lpParam)
{
    PFN_CreateWindowExA native = NATIVE(PFN_CreateWindowExA, ExNativeCreateWindowExA);
    EXUSER_PFN_CREATE_WINDOW_EX create = (EXUSER_PFN_CREATE_WINDOW_EX)native;
    int creation;
    DWORD callerError;
    HWND window;

    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    ExUserDropShadowBeforeCreateWindow();
    /* the class name as Windows XP's VerNtUserCreateWindowEx maps it through
       the caller's activation context (exuser_versionedclass.c) */
    if (!AsksForCompositedOnly(dwExStyle))
        return ExUserCreateVersionedWindow(create, TRUE, dwExStyle, lpClassName, lpWindowName, dwStyle, X, Y,
                                           nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
    creation = BeginCompositedCreation((ULONG_PTR)&creation);
    callerError = GetLastError();
    window = ExUserCreateVersionedWindow(create, TRUE, dwExStyle & ~WS_EX_COMPOSITED_, lpClassName, lpWindowName,
                                         dwStyle, X, Y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
    if (creation < 0) ApplyCreationRulesAfterwards(window, dwStyle, hWndParent);
    else if (EndCompositedCreation(creation) && window == NULL) SetLastError(callerError);
    return window;
}

/*===========================================================================
  Reading the style: GetWindowLong(GWL_EXSTYLE) and GetWindowInfo.
===========================================================================*/
static LONG WithCompositedBit(HWND window, LONG exStyle)
{
    return IsRecordedComposited(window) ? (LONG)((DWORD)exStyle | WS_EX_COMPOSITED_) : exStyle;
}

LONG WINAPI ExUserGetWindowLongW(HWND hWnd, int nIndex)
{
    PFN_GetWindowLong native = NATIVE(PFN_GetWindowLong, ExNativeGetWindowLongW);
    LONG value;
    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    value = native(hWnd, nIndex);
    return nIndex == GWL_EXSTYLE_ ? WithCompositedBit(hWnd, value) : value;
}

LONG WINAPI ExUserGetWindowLongA(HWND hWnd, int nIndex)
{
    PFN_GetWindowLong native = NATIVE(PFN_GetWindowLong, ExNativeGetWindowLongA);
    LONG value;
    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    value = native(hWnd, nIndex);
    return nIndex == GWL_EXSTYLE_ ? WithCompositedBit(hWnd, value) : value;
}

BOOL WINAPI ExUserGetWindowInfo(HWND hwnd, EXUSER_WINDOWINFO *pwi)
{
    PFN_GetWindowInfo native = NATIVE(PFN_GetWindowInfo, ExNativeGetWindowInfo);
    BOOL filled;
    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return FALSE; }
    filled = native(hwnd, pwi);
    if (filled && IsRecordedComposited(hwnd)) pwi->dwExStyle |= WS_EX_COMPOSITED_;
    return filled;
}

/*===========================================================================
  Setting the style: SetWindowLong(GWL_EXSTYLE), Windows XP's
  xxxSetWindowStyle for the bit, Windows 2000's routine for the rest (and
  for the messages).
===========================================================================*/
static LONG SetExtendedStyle(PFN_SetWindowLong native, HWND window, LONG requested)
{
    BOOL wasComposited = IsRecordedComposited(window);
    BOOL wantComposited = ((DWORD)requested & WS_EX_COMPOSITED_) != 0;
    BOOL turnedOn = FALSE, turnedOff = FALSE;
    DWORD callerError, routineError;
    LONG previous;

    /* a program kept to the Windows NT 4.0 extended styles never gets it */
    if (wantComposited && (GetAppCompatFlags2(COMPATIBILITY_FLAGS_VERSION_4_0) & GACF2_NO50EXSTYLEBITS_))
        wantComposited = FALSE;

    if (wantComposited && !wasComposited) {
        /* Windows XP refuses the whole change -- it returns 0, nothing set --
           under a composited ancestor or for a window it cannot redirect */
        if (WindowOrAncestorIsComposited(GetAncestor(window, GA_PARENT_)) || ClassSharesDeviceContext(window))
            return 0;
        if (RecordComposited(window)) {
            turnedOn = TRUE;
            TurnOffCompositedInDescendants(window);
        }
        /* else: another process's window -- the rest of the style still applies */
    } else if (!wantComposited && wasComposited) {
        ForgetComposited(window);
        turnedOff = TRUE;
    }

    /* Windows 2000's routine: the rest of the style, WM_STYLECHANGING and
       WM_STYLECHANGED. Success leaves the caller's last error as it was. */
    callerError = GetLastError();
    SetLastError(0);
    previous = native(window, GWL_EXSTYLE_, (LONG)((DWORD)requested & ~WS_EX_COMPOSITED_));
    routineError = GetLastError();
    if (previous == 0 && routineError != 0) {
        /* refused (no such window, ...): the record goes back as it was */
        if (turnedOn) ForgetComposited(window);
        if (turnedOff) RecordComposited(window);
        SetLastError(routineError);
        return 0;
    }
    SetLastError(callerError);
    return wasComposited ? (LONG)((DWORD)previous | WS_EX_COMPOSITED_) : previous;
}

LONG WINAPI ExUserSetWindowLongW(HWND hWnd, int nIndex, LONG dwNewLong)
{
    PFN_SetWindowLong native = NATIVE(PFN_SetWindowLong, ExNativeSetWindowLongW);
    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (nIndex != GWL_EXSTYLE_) return native(hWnd, nIndex, dwNewLong);
    return SetExtendedStyle(native, hWnd, dwNewLong);
}

LONG WINAPI ExUserSetWindowLongA(HWND hWnd, int nIndex, LONG dwNewLong)
{
    PFN_SetWindowLong native = NATIVE(PFN_SetWindowLong, ExNativeSetWindowLongA);
    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return 0; }
    if (nIndex != GWL_EXSTYLE_) return native(hWnd, nIndex, dwNewLong);
    return SetExtendedStyle(native, hWnd, dwNewLong);
}

/*===========================================================================
  SetParent: a window moved under a composited window loses the style, and
  so do its descendants (Windows XP's xxxSetParent).
===========================================================================*/
HWND WINAPI ExUserSetParent(HWND hWndChild, HWND hWndNewParent)
{
    PFN_SetParent native = NATIVE(PFN_SetParent, ExNativeSetParent);
    HWND previousParent;
    if (native == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    previousParent = native(hWndChild, hWndNewParent);
    if (previousParent != NULL && WindowOrAncestorIsComposited(GetAncestor(hWndChild, GA_PARENT_))) {
        TurnOffComposited(hWndChild);
        TurnOffCompositedInDescendants(hWndChild);
    }
    return previousParent;
}

/*===========================================================================
  Process attach / detach (exuser.c's DllEntry): the thread-local slot of the
  creations in progress.
===========================================================================*/
void ExUserCompositedProcessAttach(void)
{
    g_creationStateSlot = TlsAlloc();
}

/* A thread is ending: its creation state goes with it (a hook left by an
   abandoned creation too; win32k would remove it with the thread anyway). */
void ExUserCompositedThreadDetach(void)
{
    CREATION_STATE *state;
    if (g_creationStateSlot == TLS_OUT_OF_INDEXES_) return;
    state = (CREATION_STATE *)TlsGetValue(g_creationStateSlot);
    if (state == NULL) return;
    if (state->hook != NULL) ExUserUnhookWindowsHookEx(state->hook);
    TlsSetValue(g_creationStateSlot, NULL);
    HeapFree(GetProcessHeap(), 0, state);
}

void ExUserCompositedProcessDetach(void)
{
    ExUserCompositedThreadDetach();
    if (g_creationStateSlot != TLS_OUT_OF_INDEXES_) TlsFree(g_creationStateSlot);
    g_creationStateSlot = TLS_OUT_OF_INDEXES_;
}
