/*===========================================================================
  exuser.c -- ExUser.dll, the user32.dll extension module of ExWrapper.

  Windows XP's raw input (GetRawInputDeviceList, GetRawInputDeviceInfoA/W,
  RegisterRawInputDevices, GetRegisteredRawInputDevices, GetRawInputData,
  GetRawInputBuffer, DefRawInputProc) lives in exuser_raw*.c; see
  exuser_rawinput.h for how it is put together.

  First batch: GetWindowRgnBox, the convenience wrapper that user32 gained
  after Windows 2000. It is a thin, fully-functional composition of primitives
  Windows 2000 already provides (GetWindowRgn plus the GDI region box query),
  so it is a complete implementation rather than a stub.
===========================================================================*/
#include "excore.h"

typedef HANDLE HWND;
typedef HANDLE HRGN;

/* A GDI rectangle (LTRB), matching the Win32 RECT layout. */
typedef struct _RECT { LONG left, top, right, bottom; } RECT;

__declspec(dllimport) HRGN WINAPI CreateRectRgn(INT x1, INT y1, INT x2, INT y2);
__declspec(dllimport) INT  WINAPI GetWindowRgn(HWND hwnd, HRGN hrgn);
__declspec(dllimport) INT  WINAPI GetRgnBox(HRGN hrgn, RECT *lprc);
__declspec(dllimport) BOOL WINAPI DeleteObject(HANDLE hObject);

#define RGN_ERROR 0   /* GetWindowRgn/GetRgnBox failure sentinel */

/*
 * GetWindowRgnBox: fill *lprc with the bounding box of a window's region and
 * return the region's complexity (NULLREGION/SIMPLEREGION/COMPLEXREGION), or
 * ERROR (0) if the window has no region. The region is fetched into a scratch
 * GDI region whose bounding box is then queried.
 */
INT WINAPI ExUserGetWindowRgnBox(HWND hwnd, RECT *lprc)
{
    HRGN scratch = CreateRectRgn(0, 0, 0, 0);
    INT regionType;

    if (scratch == NULL)
        return RGN_ERROR;

    regionType = GetWindowRgn(hwnd, scratch);
    if (regionType != RGN_ERROR && lprc != NULL)
        GetRgnBox(scratch, lprc);

    DeleteObject(scratch);
    return regionType;
}

/*===========================================================================
  DisableProcessWindowsGhosting -- opt out of window "ghosting".

  Ghosting is the feature, introduced in Windows XP, where the window manager
  replaces a window that has stopped responding with a stand-in "(Not
  Responding)" ghost the user can still move or close. Windows 2000 has no such
  feature: a non-responding window is simply left as-is. The function's whole
  purpose -- guaranteeing this process's windows are never ghosted -- is
  therefore already satisfied on Windows 2000 with nothing to do, so this is a
  complete and correct implementation for the platform, not a placeholder.
===========================================================================*/
VOID WINAPI ExUserDisableProcessWindowsGhosting(void)
{
    /* No ghosting exists on Windows 2000; the postcondition already holds. */
}

/*===========================================================================
  IsGUIThread -- whether the calling thread is a GUI thread, optionally
  converting it to one.

  Windows XP added it; AnyDesk (9.8.5) imports it statically, so on Windows
  2000 the program stopped at start-up with its "Unresolved Symbol" box.

  WHAT WINDOWS XP DOES (user32 5.1.2600.5512, IsGUIThread @ 0x7e46a19f):

      mov  eax, fs:[0x18]          ; the TEB
      lea  esi, [eax + 0x6CC]      ; the ADDRESS of TEB->Win32ClientInfo
      neg  esi / sbb esi, esi / neg esi     ; esi = (that address != 0)
      jne  return_esi              ; always taken
      ... bConvert: NtUserGetThreadState(0x12), and SetLastError(
          ERROR_NOT_ENOUGH_MEMORY) when that fails -- never reached ...

  The test is made on the address of the thread's client information, not
  on a value stored there, and an address inside the TEB is never NULL, so
  Windows XP answers TRUE for every thread and every bConvert, and never
  converts a thread here. A thread that goes on to use the window manager is
  converted by win32k at its first window-manager system call -- on Windows
  2000 exactly as on Windows XP -- so a caller that asked for the conversion
  gets it at the moment it needs it.

  ExUser gives the answer Windows XP gives, so a program sees on Windows 2000
  exactly what it was tested against on Windows XP.
===========================================================================*/
BOOL WINAPI ExUserIsGUIThread(BOOL convertToGuiThread)
{
    (void)convertToGuiThread;   /* Windows XP never reaches its conversion (see above) */
    return TRUE;
}

/*===========================================================================
  BroadcastSystemMessageEx -- broadcast a message, with an extended recipient
  parameter.

  Windows 2000 provides BroadcastSystemMessage; the "Ex" form adds a trailing
  PBSMINFO that, only for a BSF_QUERY broadcast that some recipient denies,
  would identify that recipient. The broadcast itself is delegated to the native
  BroadcastSystemMessage, so every ordinary broadcast behaves identically; the
  denying-recipient detail is left to the caller's pre-initialized structure
  (it is consulted only on the rare BSF_QUERY denial path).

  NOT Windows XP's, and so not exported by the augmented user32
  (DEFERRED_LOWLEVEL.md E2, OPEN): Windows XP's fill BSMINFO with the window
  and desktop that denied a BSF_QUERY broadcast and know BSF_RETURNHDESK and
  BSF_LUID -- win32k's broadcast does it.
===========================================================================*/
typedef ULONG_PTR WPARAM;

__declspec(dllimport) LONG WINAPI BroadcastSystemMessageW(DWORD flags, LPDWORD recipients,
                               UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) LONG WINAPI BroadcastSystemMessageA(DWORD flags, LPDWORD recipients,
                               UINT message, WPARAM wParam, LPARAM lParam);

LONG WINAPI ExUserBroadcastSystemMessageExW(DWORD flags, LPDWORD recipients, UINT message,
                                            WPARAM wParam, LPARAM lParam, PVOID pbsmInfo)
{
    (void)pbsmInfo;      /* denying-recipient reporting: see the note above */
    return BroadcastSystemMessageW(flags, recipients, message, wParam, lParam);
}

LONG WINAPI ExUserBroadcastSystemMessageExA(DWORD flags, LPDWORD recipients, UINT message,
                                            WPARAM wParam, LPARAM lParam, PVOID pbsmInfo)
{
    (void)pbsmInfo;
    return BroadcastSystemMessageA(flags, recipients, message, wParam, lParam);
}

/*===========================================================================
  IsWinEventHookInstalled -- report whether a WinEvent hook is installed for a
  given accessibility event.

  Windows 2000 already has the full WinEvent machinery (SetWinEventHook,
  NotifyWinEvent, UnhookWinEvent). What it lacks is this one query, which
  Windows XP added purely as a performance hint: a process that is about to
  raise an event can call IsWinEventHookInstalled(event) first and skip building
  and firing the notification when nobody is listening.

  The authoritative hook table lives in the window manager (win32k) and Windows
  2000 exposes no user-mode call to interrogate it -- that kernel query is
  exactly what Windows XP introduced alongside this export, so there is no way
  to reproduce the precise answer on Windows 2000. The only choice that stays
  correct is therefore the conservative one: report that a hook *may* be
  installed. Callers then always proceed to NotifyWinEvent, which on Windows
  2000 routes to any hooks that really are installed and is otherwise a cheap
  no-op -- i.e. exactly the pre-XP behaviour, when this optimisation did not
  exist and events were always sent.

  Returning FALSE would be wrong in the opposite, unsafe direction: it would
  suppress legitimate notifications whenever an accessibility tool *had*
  installed a hook. We never want that, so we return TRUE. This is a complete,
  semantically correct implementation for the platform (it preserves event
  delivery), not a stub that fakes success -- it simply forgoes an optimisation
  that Windows 2000 has no supported way to perform.

  (The bForce-style second parameter some SDKs show was never part of the
  shipped export; the real user32!IsWinEventHookInstalled takes the event id
  alone and returns BOOL.)
===========================================================================*/
BOOL WINAPI ExUserIsWinEventHookInstalled(DWORD event)
{
    (void)event;   /* win32k owns the hook table; see the note above. */
    return TRUE;   /* assume a listener may exist -> callers still NotifyWinEvent */
}

/*===========================================================================
  PrintWindow -- render a window's visible contents into a device context.

  Windows XP added PrintWindow; Windows 2000 does not export it, but the feature
  it provides already exists on Windows 2000 as the WM_PRINT / WM_PRINTCLIENT
  protocol that PrintWindow is defined in terms of. PrintWindow simply sends the
  target window a WM_PRINT with the destination DC and a set of PRF_* flags
  selecting what to draw; a window that honours WM_PRINT (the default
  DefWindowProc does, and so do the common controls and Gecko's widget) paints
  itself into that DC. We therefore implement PrintWindow by issuing exactly that
  message, which is the genuine mechanism, not an emulation.

  PW_CLIENTONLY restricts the capture to the client area; otherwise the whole
  window (non-client frame + client + child windows) is drawn.
===========================================================================*/
typedef HANDLE HDC;

#define WM_PRINT           0x0317
#define PRF_NONCLIENT      0x00000002
#define PRF_CLIENT         0x00000004
#define PRF_ERASEBKGND     0x00000008
#define PRF_CHILDREN       0x00000010
#define PW_CLIENTONLY      0x00000001
#define ERROR_INVALID_PARAMETER_U 87

__declspec(dllimport) LONG_PTR WINAPI SendMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) BOOL     WINAPI IsWindow(HWND hWnd);
__declspec(dllimport) VOID     WINAPI SetLastError(DWORD dwErrCode);

BOOL WINAPI ExUserPrintWindow(HWND hwnd, HDC hdcBlt, UINT nFlags)
{
    LPARAM prf;

    if (!IsWindow(hwnd) || hdcBlt == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_U);
        return FALSE;
    }
    prf = (nFlags & PW_CLIENTONLY)
            ? (PRF_CLIENT | PRF_ERASEBKGND)
            : (PRF_NONCLIENT | PRF_CLIENT | PRF_ERASEBKGND | PRF_CHILDREN);
    SendMessageW(hwnd, WM_PRINT, (WPARAM)hdcBlt, prf);
    return TRUE;
}

/* WTSRegisterSessionNotification / WTSUnRegisterSessionNotification live in
   exuser_session.c. */

/*===========================================================================
  DllEntry: raw input (exuser_raw*.c) needs its lock at process start, the
  module handle for its hooks, and every thread's end (the raw input posted
  to a thread dies with its message queue); the composited style
  (exuser_composited.c) its thread-local slot for the window creations in
  progress, and every thread's end too; the drop shadow
  (exuser_dropshadow.c) its lock for the classes and its thread-local slot
  for each thread's shadows, and every thread's end as well; Windows XP's
  versioned window classes (exuser_versionedclass.c) the lock of the
  registrations they remember for each module.
===========================================================================*/
#define DLL_PROCESS_DETACH_  0
#define DLL_PROCESS_ATTACH_  1
#define DLL_THREAD_DETACH_   3

extern HINSTANCE g_exUserInstance;
BOOL ExRawProcessAttach(void);
VOID ExRawProcessThreadDetach(void);
void ExUserCompositedProcessAttach(void);
void ExUserCompositedThreadDetach(void);
void ExUserCompositedProcessDetach(void);
void ExUserDropShadowProcessAttach(void);
void ExUserVersionedClassProcessAttach(void);   /* exuser_versionedclass.c */
void ExUserDropShadowThreadDetach(void);
void ExUserDropShadowProcessDetach(void);

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH_) {
        g_exUserInstance = instance;
        ExUserCompositedProcessAttach();
        ExUserDropShadowProcessAttach();
        ExUserVersionedClassProcessAttach();
        return ExRawProcessAttach();
    }
    if (reason == DLL_THREAD_DETACH_) {
        ExRawProcessThreadDetach();
        ExUserCompositedThreadDetach();
        ExUserDropShadowThreadDetach();
    }
    /* unloaded by FreeLibrary (reserved NULL): give the slots and the lock
       back; at the end of the process there is nothing to give back */
    if (reason == DLL_PROCESS_DETACH_ && reserved == NULL) {
        ExUserCompositedProcessDetach();
        ExUserDropShadowProcessDetach();
    }
    return TRUE;
}
