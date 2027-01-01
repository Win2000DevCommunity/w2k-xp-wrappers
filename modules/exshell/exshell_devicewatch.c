/*===========================================================================
  exshell_devicewatch.c -- My Computer is shown anew when a portable device has
                           come or gone.

  WHAT WINDOWS XP DOES (shell32 6.0.2900.5512, CMountPoint::_EventProc 7cb271b0,
  found by stopping it there while a media player was plugged in)
  ------------------------------------------------------------------------------
  The INF of a driver whose devices the shell shows names their device interface in
  the registry, under Explorer\AutoplayHandlers\DeviceClasses. Windows XP's service
  "Shell Hardware Detection" watches these interfaces, and the shell hears of it: five
  seconds after one has come or gone -- its driver needs a moment -- it tells every
  window that My Computer's contents have changed. So a media player appears in an open
  window when it is plugged in, and goes when it is taken away.

  Windows 2000 has no such service, and its windows showed a player that was gone, or
  not the one that had come.

  HOW IT IS DONE HERE
  -------------------
  In the shell's own process, the one that has the desktop, and only when My Computer
  has delegate folders (exshell_delegatefolders.c), one thread with a window nobody sees
  asks Plug and Play for the same notices, waits the same five seconds and says the same
  (SHCNE_UPDATEDIR for My Computer). A class that an INF names later, while Windows runs,
  is watched from then on: the thread hears of changes below the registry key, too.
===========================================================================*/
#include "exshell_internal.h"
#include "exshell_native.h"

typedef HANDLE    HWND, HDEVNOTIFY;
typedef LONG_PTR  LRESULT;
typedef ULONG_PTR WPARAM, UINT_PTR;

typedef struct _WATCH_MESSAGE { HWND window; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; LONG x, y; } WATCH_MESSAGE;
typedef struct _WATCH_WINDOW_CLASS {            /* WNDCLASSW */
    UINT style;
    LRESULT (WINAPI *procedure)(HWND, UINT, WPARAM, LPARAM);
    int classBytes, windowBytes;
    HANDLE instance, icon, cursor, background;
    LPCWSTR menuName, className;
} WATCH_WINDOW_CLASS;
typedef struct _DEVICE_INTERFACE_NOTICE {       /* DEV_BROADCAST_DEVICEINTERFACE_W */
    DWORD   Size;
    DWORD   DeviceType;
    DWORD   Reserved;
    EX_GUID InterfaceClass;
    WCHAR   Name[1];
} DEVICE_INTERFACE_NOTICE;

__declspec(dllimport) HWND       WINAPI GetShellWindow(void);
__declspec(dllimport) DWORD      WINAPI GetWindowThreadProcessId(HWND window, DWORD *process);
__declspec(dllimport) DWORD      WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE     WINAPI CreateThread(PVOID security, SIZE_T stackBytes, DWORD (WINAPI *start)(PVOID), PVOID context,
                                                     DWORD flags, DWORD *threadId);
__declspec(dllimport) BOOL       WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE     WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) WORD       WINAPI RegisterClassW(const WATCH_WINDOW_CLASS *windowClass);
__declspec(dllimport) HWND       WINAPI CreateWindowExW(DWORD extendedStyle, LPCWSTR className, LPCWSTR title, DWORD style, int x, int y,
                                                        int width, int height, HWND parent, HANDLE menu, HANDLE instance, PVOID parameter);
__declspec(dllimport) LRESULT    WINAPI DefWindowProcW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) BOOL       WINAPI PeekMessageW(WATCH_MESSAGE *message, HWND window, UINT first, UINT last, UINT remove);
__declspec(dllimport) LRESULT    WINAPI DispatchMessageW(const WATCH_MESSAGE *message);
__declspec(dllimport) DWORD      WINAPI MsgWaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL all, DWORD milliseconds, DWORD wakeMask);
__declspec(dllimport) UINT_PTR   WINAPI SetTimer(HWND window, UINT_PTR timer, UINT milliseconds, PVOID procedure);
__declspec(dllimport) BOOL       WINAPI KillTimer(HWND window, UINT_PTR timer);
__declspec(dllimport) HDEVNOTIFY WINAPI RegisterDeviceNotificationW(HANDLE recipient, PVOID filter, DWORD flags);
__declspec(dllimport) LONG       WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *opened);
__declspec(dllimport) LONG       WINAPI RegEnumKeyW(HANDLE key, DWORD index, LPWSTR name, DWORD nameCharacters);
__declspec(dllimport) LONG       WINAPI RegNotifyChangeKeyValue(HANDLE key, BOOL watchSubtree, DWORD filter, HANDLE event, BOOL asynchronous);
__declspec(dllimport) LONG       WINAPI RegCloseKey(HANDLE key);
__declspec(dllimport) HRESULT    WINAPI CLSIDFromString(LPCWSTR text, EX_GUID *classId);

#define HKEY_LOCAL_MACHINE_            ((HANDLE)(ULONG_PTR)0x80000002u)
#define KEY_READ_                      0x20019u
#define REG_NOTIFY_CHANGE_NAME_        0x1u
#define HWND_MESSAGE_                  ((HWND)(LONG_PTR)-3)
#define WM_TIMER_                      0x0113u
#define WM_DEVICECHANGE_               0x0219u
#define DBT_DEVICEARRIVAL_             0x8000u
#define DBT_DEVICEREMOVECOMPLETE_      0x8004u
#define DBT_DEVTYP_DEVICEINTERFACE_    5u
#define DEVICE_NOTIFY_WINDOW_HANDLE_   0u
#define PM_REMOVE_                     1u
#define QS_ALLINPUT_                   0x00FFu
#define INFINITE_                      0xFFFFFFFFu
#define CSIDL_DRIVES_                  0x0011
#define SHCNE_UPDATEDIR_               0x00001000
#define SHCNF_IDLIST_                  0u

/* Windows XP's pause between a device and the notice. */
#define PAUSE_MS                       5000u
#define PAUSE_TIMER                    1u

#define EXPLORER_KEY       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
#define DEVICE_CLASSES_KEY L"AutoplayHandlers\\DeviceClasses"
#define CLASSES_AT_MOST    64

/* The interfaces that are watched; only the watching thread uses them. */
static EX_GUID g_watched[CLASSES_AT_MOST];
static ULONG   g_watchedCount;

/* Everybody is told that My Computer has other contents. */
static void TellOfMyComputer(void)
{
    HRESULT (WINAPI *getFolder)(HWND, int, LPITEMIDLIST *);
    VOID (WINAPI *notify)(LONG event, UINT flags, const void *first, const void *second);
    LPITEMIDLIST myComputer = NULL;

    *(FARPROC *)&getFolder = ExShellShell32ByName("SHGetSpecialFolderLocation");
    *(FARPROC *)&notify = ExShellShell32ByName("SHChangeNotify");
    if (getFolder == NULL || notify == NULL || EX_FAILED(getFolder(NULL, CSIDL_DRIVES_, &myComputer))) return;
    notify(SHCNE_UPDATEDIR_, SHCNF_IDLIST_, myComputer, NULL);
    ExShellILFree(myComputer);
}

static LRESULT WINAPI WatchProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_DEVICECHANGE_) {
        /* several notices within the pause are one change: the timer starts anew */
        if (wParam == DBT_DEVICEARRIVAL_ || wParam == DBT_DEVICEREMOVECOMPLETE_) SetTimer(window, PAUSE_TIMER, PAUSE_MS, NULL);
        return TRUE;
    }
    if (message == WM_TIMER_ && wParam == PAUSE_TIMER) {
        KillTimer(window, PAUSE_TIMER);
        TellOfMyComputer();
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

/* Ask for the notices of every class that is named in the registry and not yet
   watched; TRUE when there was one. */
static BOOL WatchNamedClasses(HWND window, HANDLE explorerKey)
{
    DEVICE_INTERFACE_NOTICE filter;
    HANDLE key = NULL;
    WCHAR name[64];
    EX_GUID interfaceClass;
    DWORD index;
    ULONG i;
    BOOL isNew, isAny = FALSE;

    if (RegOpenKeyExW(explorerKey, DEVICE_CLASSES_KEY, 0, KEY_READ_, &key) != 0) return FALSE;
    for (index = 0; RegEnumKeyW(key, index, name, 64) == 0; index++) {
        if (CLSIDFromString(name, &interfaceClass) != EX_S_OK) continue;
        for (i = 0, isNew = g_watchedCount < CLASSES_AT_MOST; isNew && i < g_watchedCount; i++)
            if (ExShellGuidEqual(&g_watched[i], &interfaceClass)) isNew = FALSE;
        if (!isNew) continue;
        filter.Size = sizeof(filter);
        filter.DeviceType = DBT_DEVTYP_DEVICEINTERFACE_;
        filter.Reserved = 0;
        filter.InterfaceClass = interfaceClass;
        filter.Name[0] = 0;
        /* the registration lasts as long as the shell */
        if (RegisterDeviceNotificationW(window, &filter, DEVICE_NOTIFY_WINDOW_HANDLE_) == NULL) continue;
        g_watched[g_watchedCount++] = interfaceClass;
        isAny = TRUE;
    }
    RegCloseKey(key);
    return isAny;
}

static DWORD WINAPI WatchDevices(PVOID unused)
{
    static const WCHAR kClassName[] = L"ExShellDeviceWatch";
    WATCH_WINDOW_CLASS windowClass;
    WATCH_MESSAGE message;
    HANDLE explorerKey = NULL, hasChanged;
    HWND window;
    ULONG i;

    (void)unused;
    for (i = 0; i < sizeof(windowClass); i++) ((BYTE *)&windowClass)[i] = 0;
    windowClass.procedure = WatchProcedure;
    windowClass.instance = (HANDLE)g_exShellInstance;
    windowClass.className = kClassName;
    RegisterClassW(&windowClass);
    window = CreateWindowExW(0, kClassName, NULL, 0, 0, 0, 0, 0, HWND_MESSAGE_, NULL, (HANDLE)g_exShellInstance, NULL);
    hasChanged = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (window == NULL || hasChanged == NULL || RegOpenKeyExW(HKEY_LOCAL_MACHINE_, EXPLORER_KEY, 0, KEY_READ_, &explorerKey) != 0) return 0;

    /* The notice of the registry is asked for before the classes are read: none is missed. */
    RegNotifyChangeKeyValue(explorerKey, TRUE, REG_NOTIFY_CHANGE_NAME_, hasChanged, TRUE);
    WatchNamedClasses(window, explorerKey);
    for (;;) {
        if (MsgWaitForMultipleObjects(1, &hasChanged, FALSE, INFINITE_, QS_ALLINPUT_) == 0) {
            RegNotifyChangeKeyValue(explorerKey, TRUE, REG_NOTIFY_CHANGE_NAME_, hasChanged, TRUE);
            /* the INF that named a new class has a device, which may have been there before this was known */
            if (WatchNamedClasses(window, explorerKey)) SetTimer(window, PAUSE_TIMER, PAUSE_MS, NULL);
        }
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) DispatchMessageW(&message);
    }
}

void ExShellWatchDevices(void)
{
    static LONG volatile isWatching;
    HWND shell;
    HANDLE thread;
    DWORD process = 0;

    if (isWatching) return;
    shell = GetShellWindow();
    if (shell == NULL || GetWindowThreadProcessId(shell, &process) == 0 || process != GetCurrentProcessId()) return;
    if (InterlockedExchange(&isWatching, 1) != 0) return;
    ExCorePinModuleForProcessLifetime((HMODULE)g_exShellInstance);
    thread = CreateThread(NULL, 0, WatchDevices, NULL, 0, NULL);
    if (thread != NULL) CloseHandle(thread);
    else isWatching = 0;
}
