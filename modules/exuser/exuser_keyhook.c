/*===========================================================================
  exuser_keyhook.c -- a program's own low-level keyboard hooks while it reads
                      the keyboard as raw input: SetWindowsHookExW/A,
                      UnhookWindowsHookEx and UnhookWindowsHook.

  WHAT WINDOWS XP DOES (win32k 5.1.2600.5512, xxxKeyEvent, 0xBF847EBB)
  -------------------------------------------------------------------
  Before a key goes anywhere, win32k calls the WH_KEYBOARD_LL hooks, the one
  installed last first; a hook that keeps the key ends its journey. With raw
  input came an exception: when the first hook of the chain belongs to the
  process in the foreground and this process registered the raw keyboard, the
  chain is not called at all. The process gets the key as WM_INPUT anyway, and
  its own hook cannot keep it from doing so.

  Games are written against that. One that keeps every key in its hook, so that
  neither the Windows key nor a layout switch disturbs it, and plays by raw
  input works on Windows XP; with the hook called as Windows 2000 calls it, the
  game would hear no key any more. There is no such rule for the mouse.

  HERE
  ----
  user32's names lead to this file (tools/augment_sysrepl_office.py,
  USER32_REDIRECTS). A low-level keyboard hook of the program is installed with
  one of the procedures below in the place of its own; that one passes a key on
  to the program's procedure, or past it while Windows XP's exception holds.
  Everything else goes straight to Windows 2000's functions (ExUserNativeRoutine).

  ExUser's own hook, from which it makes the raw input (exuser_rawthread.c), is
  in the same chain. While the exception holds it does not call the hooks behind
  it either, so other programs' hooks are left out as on Windows XP. What cannot
  be seen from here is another program's hook that was installed after this
  program's: Windows XP would then call the whole chain. Windows 2000 calls that
  hook first in any case, and it can keep the key; only this program's own hook
  is not called.

  A program has room for OWN_HOOKS hooks here at a time, far more than programs
  install; one more would be installed as it is, and be called as on Windows
  2000.
===========================================================================*/
#include "exuser_rawinput.h"
#include "exuser_native.h"

#define WH_KEYBOARD_LL_          13
#define HC_ACTION_               0
#define ERROR_PROC_NOT_FOUND_    127UL
#define OWN_HOOKS                16

typedef HHOOK (WINAPI *SET_WINDOWS_HOOK_EX)(INT kind, EXRAW_HOOKPROC procedure, HINSTANCE module, DWORD threadId);
typedef BOOL  (WINAPI *UNHOOK_WINDOWS_HOOK_EX)(HHOOK hook);
typedef BOOL  (WINAPI *UNHOOK_WINDOWS_HOOK)(INT kind, EXRAW_HOOKPROC procedure);

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG value, LONG comparand);
__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) DWORD WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD characters);

/* A low-level keyboard hook of the program. */
typedef struct {
    LONG volatile           taken;
    EXRAW_HOOKPROC volatile procedure;   /* the program's own; NULL: the hook is gone          */
    HHOOK volatile          hook;        /* Windows 2000's handle, which the program has, too  */
} OWN_KEYBOARD_HOOK;

static OWN_KEYBOARD_HOOK g_ownHooks[OWN_HOOKS];
static LONG volatile     g_ownHookCount;

/* Windows XP's exception, as far as the process and its registration go. */
static BOOL RawKeyboardInForeground(void)
{
    HWND foreground;
    DWORD processId = 0, flags;
    ExRawLock();
    flags = ExRawLegacyFlags();
    ExRawUnlock();
    if (!(flags & EXRAW_LEGACY_KEYBOARD)) return FALSE;
    foreground = GetForegroundWindow();
    if (foreground == NULL) return FALSE;
    GetWindowThreadProcessId(foreground, &processId);
    return processId == GetCurrentProcessId();
}

/* For ExUser's own hook: is the rest of the chain left out? */
BOOL ExRawKeyboardChainIsSkipped(void)
{
    return g_ownHookCount != 0 && RawKeyboardInForeground();
}

/* The procedures installed in the place of the program's. A hook procedure is
   not told which hook it is called for, so each has one of its own. */
static LRESULT CallOwnHook(UINT index, INT code, WPARAM wParam, LPARAM lParam)
{
    EXRAW_HOOKPROC procedure = g_ownHooks[index].procedure;
    if (procedure == NULL || (code == HC_ACTION_ && RawKeyboardInForeground()))
        return CallNextHookEx(NULL, code, wParam, lParam);
    return procedure(code, wParam, lParam);
}

#define OWN_HOOK_PROCEDURE(index) \
    static LRESULT CALLBACK OwnHook##index(INT code, WPARAM wParam, LPARAM lParam) \
    { return CallOwnHook(index, code, wParam, lParam); }
OWN_HOOK_PROCEDURE(0)  OWN_HOOK_PROCEDURE(1)  OWN_HOOK_PROCEDURE(2)  OWN_HOOK_PROCEDURE(3)
OWN_HOOK_PROCEDURE(4)  OWN_HOOK_PROCEDURE(5)  OWN_HOOK_PROCEDURE(6)  OWN_HOOK_PROCEDURE(7)
OWN_HOOK_PROCEDURE(8)  OWN_HOOK_PROCEDURE(9)  OWN_HOOK_PROCEDURE(10) OWN_HOOK_PROCEDURE(11)
OWN_HOOK_PROCEDURE(12) OWN_HOOK_PROCEDURE(13) OWN_HOOK_PROCEDURE(14) OWN_HOOK_PROCEDURE(15)
static const EXRAW_HOOKPROC kOwnHookProcedures[OWN_HOOKS] = {
    OwnHook0, OwnHook1, OwnHook2,  OwnHook3,  OwnHook4,  OwnHook5,  OwnHook6,  OwnHook7,
    OwnHook8, OwnHook9, OwnHook10, OwnHook11, OwnHook12, OwnHook13, OwnHook14, OwnHook15,
};

static OWN_KEYBOARD_HOOK *TakeOwnHook(EXRAW_HOOKPROC procedure)
{
    UINT index;
    for (index = 0; index < OWN_HOOKS; index++) {
        if (InterlockedCompareExchange(&g_ownHooks[index].taken, 1, 0) != 0) continue;
        g_ownHooks[index].procedure = procedure;
        InterlockedIncrement(&g_ownHookCount);
        return &g_ownHooks[index];
    }
    return NULL;
}

static VOID GiveBackOwnHook(OWN_KEYBOARD_HOOK *own)
{
    own->hook = NULL;
    own->procedure = NULL;               /* a call under way has read it already */
    InterlockedDecrement(&g_ownHookCount);
    InterlockedExchange(&own->taken, 0);
}

static OWN_KEYBOARD_HOOK *FindOwnHook(HHOOK hook)
{
    UINT index;
    for (index = 0; index < OWN_HOOKS && hook != NULL; index++)
        if (g_ownHooks[index].hook == hook) return &g_ownHooks[index];
    return NULL;
}

static HHOOK InstallHook(EX_NATIVE_USER32_ROUTINE which, INT kind, EXRAW_HOOKPROC procedure, HINSTANCE module, DWORD threadId)
{
    SET_WINDOWS_HOOK_EX setWindowsHookEx = (SET_WINDOWS_HOOK_EX)ExUserNativeRoutine(which);
    OWN_KEYBOARD_HOOK *own = NULL;
    WCHAR path[2];
    HHOOK hook;

    if (setWindowsHookEx == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    /* What Windows 2000 refuses -- no procedure, no module or one that is none, a
       low-level hook for one thread -- it is left to refuse. */
    if (kind == WH_KEYBOARD_LL_ && procedure != NULL && module != NULL && threadId == 0 &&
        GetModuleFileNameW((HMODULE)module, path, 2) != 0)
        own = TakeOwnHook(procedure);
    if (own == NULL) return setWindowsHookEx(kind, procedure, module, threadId);
    hook = setWindowsHookEx(kind, kOwnHookProcedures[own - g_ownHooks], g_exUserInstance, 0);
    if (hook == NULL) {
        DWORD error = GetLastError();
        GiveBackOwnHook(own);
        SetLastError(error);
        return NULL;
    }
    own->hook = hook;
    return hook;
}

/* ExUser's own hook, from which the raw input is made: never left out. */
HHOOK ExRawInstallKeyboardHook(EXRAW_HOOKPROC procedure)
{
    SET_WINDOWS_HOOK_EX setWindowsHookEx = (SET_WINDOWS_HOOK_EX)ExUserNativeRoutine(ExNativeSetWindowsHookExW);
    return setWindowsHookEx != NULL ? setWindowsHookEx(WH_KEYBOARD_LL_, procedure, g_exUserInstance, 0) : NULL;
}

HHOOK WINAPI ExUserSetWindowsHookExW(INT kind, EXRAW_HOOKPROC procedure, HINSTANCE module, DWORD threadId)
{
    return InstallHook(ExNativeSetWindowsHookExW, kind, procedure, module, threadId);
}

HHOOK WINAPI ExUserSetWindowsHookExA(INT kind, EXRAW_HOOKPROC procedure, HINSTANCE module, DWORD threadId)
{
    return InstallHook(ExNativeSetWindowsHookExA, kind, procedure, module, threadId);
}

BOOL WINAPI ExUserUnhookWindowsHookEx(HHOOK hook)
{
    UNHOOK_WINDOWS_HOOK_EX unhook = (UNHOOK_WINDOWS_HOOK_EX)ExUserNativeRoutine(ExNativeUnhookWindowsHookEx);
    OWN_KEYBOARD_HOOK *own = FindOwnHook(hook);
    if (unhook == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return FALSE; }
    if (!unhook(hook)) return FALSE;
    if (own != NULL) GiveBackOwnHook(own);
    return TRUE;
}

/* The old form names the procedure instead of the hook. */
BOOL WINAPI ExUserUnhookWindowsHook(INT kind, EXRAW_HOOKPROC procedure)
{
    UNHOOK_WINDOWS_HOOK unhook = (UNHOOK_WINDOWS_HOOK)ExUserNativeRoutine(ExNativeUnhookWindowsHook);
    UINT index;
    if (unhook == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return FALSE; }
    for (index = 0; index < OWN_HOOKS && kind == WH_KEYBOARD_LL_ && procedure != NULL; index++) {
        if (g_ownHooks[index].procedure != procedure || !unhook(kind, kOwnHookProcedures[index])) continue;
        GiveBackOwnHook(&g_ownHooks[index]);
        return TRUE;
    }
    return unhook(kind, procedure);
}
