/*===========================================================================
  exuser_rawthread.c -- the raw input thread: where the input comes from and
                        which window of which process receives it.

  Windows XP's win32k produces raw input inside its raw input thread, from
  the class drivers' own records: a RAWMOUSE from each MOUSE_INPUT_DATA, a
  RAWKEYBOARD from each KEYBOARD_INPUT_DATA, a RAWHID from each HID input
  report. Windows 2000's win32k reads the same records but offers user mode
  only the low-level keyboard and mouse hooks, called by the raw input thread
  for every event before the event is turned into legacy messages. ExUser
  therefore runs, in each process that registers for raw input, one thread
  that:

    * holds a WH_KEYBOARD_LL hook while the process wants the keyboard, and a
      WH_MOUSE_LL hook while it wants the mouse, and turns each event back
      into the record Windows XP would have made of it;
    * reads every HID collection the process's registrations cover, as
      win32k's HID support does;
    * applies Windows XP's delivery rules (PostRawKeyboardInput,
      PostRawMouseInput, ProcessHidInput): a process in the foreground that
      asked for the device receives RIM_INPUT at its target window -- or, with
      no target, at the foreground thread's focus window, else its active
      window; a process that is not in the foreground receives RIM_INPUTSINK
      at its target window if it registered with RIDEV_INPUTSINK;
    * carries out what RIDEV_NOLEGACY, RIDEV_CAPTUREMOUSE and RIDEV_NOHOTKEYS
      change in the processing of legacy input, as far as a low-level hook
      and the message hook (exuser_rawdata.c) can.

  Rebuilding the records
  ----------------------
  Keyboard: a low-level hook gets the virtual key, the scan code, the
  injected, extended, Alt-down and break flags, the time and the extra
  information -- every field of RAWKEYBOARD. The virtual key is reported as
  Windows XP reports it (the left/right Shift, Ctrl and Alt keys as VK_SHIFT,
  VK_CONTROL and VK_MENU), the message is the hook's own (win32k computes
  both from the same key state), and the E0 flag is the hardware prefix: the
  keyboard layouts mark Right Shift and Num Lock (scan codes 0x36 and 0x45)
  "extended" without one. The Pause key, which the keyboard sends as
  E1 1D 45, gives Windows XP two records (E1 1D with VK_PAUSE, then 45 with no
  virtual key); it gives two here as well.

  Mouse: the RAWMOUSE of a real mouse is made from the mouse class driver's
  record itself, as on Windows XP -- the counts it sent, whatever the pointer
  speed, positions as positions, the mouse it came from, a movement and a
  button of one packet as one record (exuser_rawpointer.c, ExNtos.sys). The
  hook says when: win32k is processing the event now, and it reaches this
  desktop.

  What has no such record is rebuilt from the hook's data: an injected event
  (SendInput), which carries no device, as on Windows XP; the one movement a
  mouse may send before the driver sees it; and every event on a machine
  whose driver is not running yet. A button or wheel event becomes the
  RAWMOUSE of its MOUSE_INPUT_DATA directly (with the physical button when the
  buttons are swapped, as the hardware reports it). A movement reaches the
  hook as the point the cursor is about to take, before the clip rectangle and
  the screen edges are applied: the movement in screen pixels is that point
  less the cursor's position before the event, and Windows 2000's pointer
  acceleration -- each axis doubled past the first threshold, doubled again
  past the second at acceleration level 2, then scaled by the speed setting --
  is undone to recover the counts (exact at the middle speed, in whole pixels
  at others).
===========================================================================*/
#include "exuser_rawinput.h"

#define WH_MOUSE_LL_             14
#define THREAD_PRIORITY_TIME_CRITICAL_ 15
#define HC_ACTION_               0
#define LLKHF_EXTENDED_          0x01
#define LLKHF_INJECTED_          0x10
#define LLKHF_UP_                0x80
#define LLMHF_INJECTED_          0x01

#define WM_APP_                  0x8000
#define EXRAW_MSG_APPLY          (WM_APP_ + 0x5249)   /* thread message: re-read the registrations */
#define QS_ALLINPUT_             0x00FF
#define MWMO_ALERTABLE_          0x0002
#define PM_NOREMOVE_             0x0000
#define PM_REMOVE_               0x0001
#define INFINITE_                0xFFFFFFFF
#define WAIT_OBJECT_0_           0
#define GENERIC_READ_            0x80000000
#define FILE_SHARE_READ_         0x00000001
#define FILE_SHARE_WRITE_        0x00000002
#define OPEN_EXISTING_           3
#define FILE_FLAG_OVERLAPPED_    0x40000000

#define VK_SHIFT_                0x10
#define VK_CONTROL_              0x11
#define VK_MENU_                 0x12
#define VK_PAUSE_                0x13
#define VK_LWIN_                 0x5B
#define VK_RWIN_                 0x5C
#define VK_LSHIFT_               0xA0
#define VK_RMENU_                0xA5
#define VK_BROWSER_BACK_         0xA6     /* the first of the application keys ...  */
#define VK_LAUNCH_APP2_          0xB7     /* ... and the last (RIDEV_APPKEYS)      */
#define VK_NONE_                 0xFF

#define SPI_GETMOUSE_            0x0003
#define SPI_GETMOUSESPEED_       0x0070
#define SM_SWAPBUTTON_           23

static HANDLE g_inputThread;
static DWORD  g_inputThreadId;
static HHOOK  g_keyboardHook, g_mouseHook;
static HWND   g_notificationWindow;      /* receives WM_DEVICECHANGE */

/*---------------------------------------------------------------------------
  Who receives an event.
---------------------------------------------------------------------------*/
typedef struct {
    HWND  window;          /* the foreground window */
    DWORD threadId;        /* its thread */
    BOOL  ours;            /* this process is in the foreground */
} EXRAW_FOREGROUND;

static VOID ReadForeground(EXRAW_FOREGROUND *foreground)
{
    DWORD processId = 0;
    foreground->window = GetForegroundWindow();
    foreground->threadId = foreground->window != NULL ? GetWindowThreadProcessId(foreground->window, &processId) : 0;
    foreground->ours = foreground->window != NULL && processId == GetCurrentProcessId();
}

/* With no target window, Windows XP's WM_INPUT goes to the foreground
   queue's focus window, or its active window when nothing has the focus. */
static HWND FocusOrActiveWindow(DWORD threadId)
{
    EXRAW_GUITHREADINFO info;
    ExRawZero(&info, sizeof(info));
    info.cbSize = sizeof(info);
    if (!GetGUIThreadInfo(threadId, &info)) return NULL;
    return info.hwndFocus != NULL ? info.hwndFocus : info.hwndActive;
}

/* The delivery rule shared by the keyboard, the mouse and HID devices:
   RIM_INPUT to the foreground process that asked, RIM_INPUTSINK to a sink
   that is not in the foreground. */
static VOID Deliver(const EXRAW_FOREGROUND *foreground, BOOL requested, BOOL sink, HWND target, DWORD type,
                    HANDLE device, const VOID *data, DWORD dataSize)
{
    if (foreground->ours) {
        if (!requested) return;
        if (target == NULL) target = FocusOrActiveWindow(foreground->threadId);
        if (target != NULL) ExRawPostInput(target, RIM_INPUT, type, device, data, dataSize);
    } else if (sink && target != NULL && IsWindow(target)) {
        ExRawPostInput(target, RIM_INPUTSINK, type, device, data, dataSize);
    }
}

/* Legacy keyboard and mouse input: what the registrations say about the
   device, then Deliver. */
static VOID DeliverLegacy(const EXRAW_FOREGROUND *foreground, DWORD type, HANDLE device, const VOID *data,
                          DWORD dataSize)
{
    DWORD flags;
    HWND target;
    ExRawLock();
    flags = ExRawLegacyFlags();
    target = ExRawLegacyTarget(type);
    ExRawUnlock();
    if (type == RIM_TYPEKEYBOARD)
        Deliver(foreground, (flags & EXRAW_LEGACY_KEYBOARD) != 0, (flags & EXRAW_LEGACY_KEYBOARD_SINK) != 0,
                target, type, device, data, dataSize);
    else
        Deliver(foreground, (flags & EXRAW_LEGACY_MOUSE) != 0, (flags & EXRAW_LEGACY_MOUSE_SINK) != 0,
                target, type, device, data, dataSize);
}

static HANDLE PrimaryDevice(DWORD type)
{
    HANDLE device;
    ExRawLock();
    device = ExRawPrimaryDevice(type);
    ExRawUnlock();
    return device;
}

/*---------------------------------------------------------------------------
  Hot keys, as Windows 2000's xxxDoHotKeyStuff sees them.

  Windows XP posts no raw input for a key press that fires a hot key -- the
  press is consumed -- unless the foreground process registered the keyboard
  with RIDEV_NOHOTKEYS, in which case the hot key does not fire at all and
  the key is delivered. The table of hot keys lives in win32k; whether a
  combination is in it is what RegisterHotKey answers (it refuses a
  combination someone holds with ERROR_HOTKEY_ALREADY_REGISTERED), so the
  question is asked that way, the probe being withdrawn at once. win32k's
  FindHotKey counts a combination as held when a window owns it -- every
  hot key the shell and applications register for their windows, and the
  Windows key's own -- or when the asking thread does; a window-less hot key
  another thread registered is not counted, so it is not seen here. The
  modifiers are tracked here as win32k tracks them (gfsModifiers).
---------------------------------------------------------------------------*/
#define MOD_ALT_                 0x0001
#define MOD_CONTROL_             0x0002
#define MOD_SHIFT_               0x0004
#define MOD_WIN_                 0x0008
#define HOTKEY_PROBE_ID          0xBFF0     /* an application hot key id (0..0xBFFF) */
#define ERROR_HOTKEY_ALREADY_REGISTERED_ 1409

static UINT g_hotKeyModifiers;              /* the modifiers win32k believes are down */
static BYTE g_keysHeldBack[256 / 8];        /* key-downs RIDEV_NOHOTKEYS kept from win32k */

static UINT ModifierOfKey(UINT virtualKey)  /* virtualKey: VK_SHIFT/VK_CONTROL/VK_MENU form */
{
    switch (virtualKey) {
    case VK_SHIFT_:   return MOD_SHIFT_;
    case VK_CONTROL_: return MOD_CONTROL_;
    case VK_MENU_:    return MOD_ALT_;
    case VK_LWIN_:
    case VK_RWIN_:    return MOD_WIN_;
    default:          return 0;
    }
}

static BOOL IsRegisteredHotKey(UINT modifiers, UINT virtualKey)
{
    if (RegisterHotKey(NULL, HOTKEY_PROBE_ID, modifiers, virtualKey)) {
        UnregisterHotKey(NULL, HOTKEY_PROBE_ID);
        return FALSE;
    }
    return GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED_;
}

static BOOL KeyHeldBack(UINT key)    { return (g_keysHeldBack[key >> 3] & (1 << (key & 7))) != 0; }
static VOID SetKeyHeldBack(UINT key, BOOL held)
{
    if (held) g_keysHeldBack[key >> 3] |= (BYTE)(1 << (key & 7));
    else      g_keysHeldBack[key >> 3] &= (BYTE)~(1 << (key & 7));
}

/* The modifiers at the moment the hook is installed. */
__declspec(dllimport) SHORT WINAPI GetAsyncKeyState(INT virtualKey);
static VOID ResetHotKeyTracking(void)
{
    g_hotKeyModifiers = 0;
    if (GetAsyncKeyState(VK_SHIFT_) < 0)   g_hotKeyModifiers |= MOD_SHIFT_;
    if (GetAsyncKeyState(VK_CONTROL_) < 0) g_hotKeyModifiers |= MOD_CONTROL_;
    if (GetAsyncKeyState(VK_MENU_) < 0)    g_hotKeyModifiers |= MOD_ALT_;
    if (GetAsyncKeyState(VK_LWIN_) < 0 || GetAsyncKeyState(VK_RWIN_) < 0) g_hotKeyModifiers |= MOD_WIN_;
    ExRawZero(g_keysHeldBack, sizeof(g_keysHeldBack));
}

/*---------------------------------------------------------------------------
  The keyboard hook.
---------------------------------------------------------------------------*/
static VOID PostKeyboardRecord(const EXRAW_FOREGROUND *foreground, HANDLE device, USHORT makeCode, USHORT flags,
                               USHORT virtualKey, UINT message, ULONG extraInformation)
{
    RAWKEYBOARD record;
    record.MakeCode = makeCode;
    record.Flags = flags;
    record.Reserved = 0;
    record.VKey = virtualKey;
    record.Message = message;
    record.ExtraInformation = extraInformation;
    DeliverLegacy(foreground, RIM_TYPEKEYBOARD, device, &record, sizeof(record));
}

/* One keyboard event. Returns TRUE when the event must be kept from the
   rest of the system (RIDEV_NOHOTKEYS holding back a hot key). */
static BOOL OnKeyboardEvent(UINT message, const EXRAW_KBDLLHOOKSTRUCT *key)
{
    EXRAW_FOREGROUND foreground;
    UINT hookKey = key->vkCode & 0xFF, virtualKey, modifier;
    BOOL up = (key->flags & LLKHF_UP_) != 0, injected = (key->flags & LLKHF_INJECTED_) != 0;
    BOOL extended = (key->flags & LLKHF_EXTENDED_) != 0, hotKey = FALSE, holdBack = FALSE;
    DWORD legacyFlags;
    USHORT rawFlags;
    HANDLE device;

    /* VK_LSHIFT..VK_RMENU -> VK_SHIFT, VK_CONTROL, VK_MENU */
    virtualKey = (hookKey >= VK_LSHIFT_ && hookKey <= VK_RMENU_) ? (hookKey - VK_LSHIFT_) / 2 + VK_SHIFT_ : hookKey;
    ReadForeground(&foreground);
    ExRawLock();
    legacyFlags = ExRawLegacyFlags();
    ExRawUnlock();

    /* hot keys (xxxDoHotKeyStuff) */
    modifier = ModifierOfKey(virtualKey);
    if (up) {
        if (KeyHeldBack(hookKey)) { SetKeyHeldBack(hookKey, FALSE); holdBack = TRUE; }
        else g_hotKeyModifiers &= ~modifier;
    } else {
        UINT modifiers = g_hotKeyModifiers | modifier;
        BOOL noHotKeys = foreground.ours && (legacyFlags & EXRAW_LEGACY_NOHOTKEYS);
        if (modifier == 0 ? IsRegisteredHotKey(modifiers, virtualKey)
                          : (noHotKeys && IsRegisteredHotKey(modifiers, 0))) {
            /* a key that fires a hot key, or (with RIDEV_NOHOTKEYS) a
               modifier that alone fires one, such as the Windows key */
            if (noHotKeys) holdBack = TRUE;
            else if (modifier == 0) hotKey = TRUE;
        }
        if (holdBack) SetKeyHeldBack(hookKey, TRUE);
        else g_hotKeyModifiers = modifiers;
    }
    if (hotKey) return FALSE;             /* consumed by the hot key: no raw input */

    device = injected ? NULL : PrimaryDevice(RIM_TYPEKEYBOARD);
    rawFlags = up ? RI_KEY_BREAK : 0;
    if (!injected && hookKey == VK_PAUSE_ && key->scanCode == 0x45 && !extended) {
        /* the Pause key: E1 1D 45 */
        PostKeyboardRecord(&foreground, device, 0x1D, (USHORT)(rawFlags | RI_KEY_E1), VK_PAUSE_, message,
                           (ULONG)key->dwExtraInfo);
        PostKeyboardRecord(&foreground, device, 0x45, rawFlags, VK_NONE_, message, (ULONG)key->dwExtraInfo);
    } else {
        BOOL prefixE0 = extended &&
                        (injected || !((key->scanCode == 0x36 && hookKey == 0xA1 /* VK_RSHIFT */) ||
                                       (key->scanCode == 0x45 && hookKey != VK_NONE_)));
        if (prefixE0) rawFlags |= RI_KEY_E0;
        PostKeyboardRecord(&foreground, device, (USHORT)key->scanCode, rawFlags, (USHORT)virtualKey, message,
                           (ULONG)key->dwExtraInfo);
    }

    /* RIDEV_NOLEGACY: no legacy message for the foreground process, except,
       with RIDEV_APPKEYS, the application keys. (xxxKeyEvent lets Alt and
       Tab on to its Alt+Tab handling, so task switching still works, but
       posts no message for them either; Windows 2000's own Alt+Tab handling
       is untouched here, the messages being held back only as they are
       retrieved.) */
    if (foreground.ours && !holdBack && (legacyFlags & EXRAW_LEGACY_KEYBOARD) &&
        (legacyFlags & EXRAW_LEGACY_KEYBOARD_NOLEGACY) &&
        !((legacyFlags & EXRAW_LEGACY_APPKEYS) && virtualKey >= VK_BROWSER_BACK_ && virtualKey <= VK_LAUNCH_APP2_)) {
        ExRawEnsureMessageHook(foreground.threadId);
        ExRawRecordSuppressedKey(message, virtualKey, (key->scanCode & 0xFF) | (extended ? 0x100 : 0), key->time);
    }
    return holdBack;
}

static LRESULT CALLBACK KeyboardHookProcedure(INT code, WPARAM wParam, LPARAM lParam)
{
    /* a hook further down the chain that kept the key also keeps it from
       raw input, as on Windows XP where the hooks run first -- unless Windows
       XP would call none of them (exuser_keyhook.c) */
    LRESULT result = code == HC_ACTION_ && ExRawKeyboardChainIsSkipped() ? 0 : CallNextHookEx(NULL, code, wParam, lParam);
    if (code == HC_ACTION_ && result == 0 && OnKeyboardEvent((UINT)wParam, (const EXRAW_KBDLLHOOKSTRUCT *)lParam))
        return 1;
    return result;
}

/*---------------------------------------------------------------------------
  The mouse hook.
---------------------------------------------------------------------------*/
typedef struct { INT threshold1, threshold2, acceleration, speed; } EXRAW_MOUSE_SETTINGS;

static BOOL        g_cursorModelValid;
static EXRAW_POINT g_cursorModel;          /* where win32k's cursor is after the last movement seen */
static EXRAW_POINT g_cursorBeforeModel;    /* where it was before that movement */

static VOID ReadMouseSettings(EXRAW_MOUSE_SETTINGS *settings)
{
    INT values[3] = { 6, 10, 1 };          /* Windows 2000's defaults */
    settings->speed = 10;
    SystemParametersInfoW(SPI_GETMOUSE_, 0, values, 0);
    SystemParametersInfoW(SPI_GETMOUSESPEED_, 0, &settings->speed, 0);
    settings->threshold1 = values[0];
    settings->threshold2 = values[1];
    settings->acceleration = values[2];
}

/* CalculateMouseSensitivity: the speed setting (1..20) as a factor of 256. */
static LONG SpeedFactor(INT speed)
{
    if (speed <= 2) return speed * 8;
    if (speed <= 10) return (speed - 2) * 32;
    return (speed - 6) * 64;
}

/* The counts a mouse reported on one axis, from the pixels the cursor was
   asked to move: Windows 2000's acceleration, inverted. */
static LONG UnaccelerateAxis(LONG pixels, const EXRAW_MOUSE_SETTINGS *settings)
{
    LONG magnitude = pixels < 0 ? -pixels : pixels;
    if (magnitude == 0) return 0;
    if (settings->speed != 10) {
        LONG factor = SpeedFactor(settings->speed);
        if (factor > 0) magnitude = (magnitude * 256 + factor / 2) / factor;
    }
    if (settings->acceleration != 0) {
        if (settings->acceleration == 2 && magnitude > 4 * settings->threshold2) magnitude /= 4;
        else if (magnitude > 2 * settings->threshold1) magnitude /= 2;
    }
    return pixels < 0 ? -magnitude : magnitude;
}

static LONG Clamp(LONG value, LONG low, LONG high) { return value < low ? low : (value > high ? high : value); }

/* The cursor position a movement starts from: GetCursorPos, unless that
   still shows the position before the previous movement (win32k updates it
   after the hooks have run) -- then the position the previous movement led
   to. */
static EXRAW_POINT MovementBase(void)
{
    EXRAW_POINT now;
    GetCursorPos(&now);
    if (g_cursorModelValid &&
        ((now.x == g_cursorModel.x && now.y == g_cursorModel.y) ||
         (now.x == g_cursorBeforeModel.x && now.y == g_cursorBeforeModel.y)))
        return g_cursorModel;
    return now;
}

/* After a movement: where BoundCursor puts the cursor -- inside the clip
   rectangle (the screen when the cursor is not clipped). */
static VOID AdvanceCursorModel(EXRAW_POINT base, EXRAW_POINT requested)
{
    EXRAW_RECT clip;
    if (!GetClipCursor(&clip)) { clip.left = clip.top = -0x8000; clip.right = clip.bottom = 0x8000; }
    g_cursorBeforeModel = base;
    g_cursorModel.x = Clamp(requested.x, clip.left, clip.right - 1);
    g_cursorModel.y = Clamp(requested.y, clip.top, clip.bottom - 1);
    g_cursorModelValid = TRUE;
}

/* A button or wheel message -> RAWMOUSE.usButtonFlags (0 for a movement). */
static USHORT ButtonFlagsOf(UINT message, DWORD mouseData)
{
    BOOL swapped = GetSystemMetrics(SM_SWAPBUTTON_) != 0;
    switch (message) {
    case 0x0201: case 0x0203: return swapped ? RI_MOUSE_RIGHT_BUTTON_DOWN : RI_MOUSE_LEFT_BUTTON_DOWN;
    case 0x0202:              return swapped ? RI_MOUSE_RIGHT_BUTTON_UP : RI_MOUSE_LEFT_BUTTON_UP;
    case 0x0204: case 0x0206: return swapped ? RI_MOUSE_LEFT_BUTTON_DOWN : RI_MOUSE_RIGHT_BUTTON_DOWN;
    case 0x0205:              return swapped ? RI_MOUSE_LEFT_BUTTON_UP : RI_MOUSE_RIGHT_BUTTON_UP;
    case 0x0207: case 0x0209: return RI_MOUSE_MIDDLE_BUTTON_DOWN;
    case 0x0208:              return RI_MOUSE_MIDDLE_BUTTON_UP;
    case 0x020A:              return RI_MOUSE_WHEEL;
    case 0x020B: case 0x020D: return (mouseData >> 16) == 2 ? RI_MOUSE_BUTTON_5_DOWN : RI_MOUSE_BUTTON_4_DOWN;
    case 0x020C:              return (mouseData >> 16) == 2 ? RI_MOUSE_BUTTON_5_UP : RI_MOUSE_BUTTON_4_UP;
    default:                  return 0;
    }
}

/* The single-click form of a low-level hook's button message. */
static UINT ButtonDownOrUp(UINT message)
{
    switch (message) {
    case 0x0203: return 0x0201;      /* WM_LBUTTONDBLCLK */
    case 0x0206: return 0x0204;      /* WM_RBUTTONDBLCLK */
    case 0x0209: return 0x0207;      /* WM_MBUTTONDBLCLK */
    case 0x020D: return 0x020B;      /* WM_XBUTTONDBLCLK */
    default:     return message;
    }
}

/* RIDEV_NOLEGACY for the mouse: the threads that may receive the legacy
   message get the message hook (the window under the cursor, the window
   with the capture, the foreground thread), and buttons and the wheel are
   recorded as messages Windows XP would not have generated. */
static VOID EnsureHookOnWindowThread(HWND window)
{
    DWORD processId = 0, threadId;
    if (window == NULL) return;
    threadId = GetWindowThreadProcessId(window, &processId);
    if (threadId != 0 && processId == GetCurrentProcessId()) ExRawEnsureMessageHook(threadId);
}

__declspec(dllimport) HWND WINAPI WindowFromPoint(EXRAW_POINT point);

static VOID PrepareMouseNoLegacy(const EXRAW_FOREGROUND *foreground, EXRAW_POINT point)
{
    EXRAW_GUITHREADINFO info;
    EnsureHookOnWindowThread(WindowFromPoint(point));
    if (foreground->window != NULL) {
        EnsureHookOnWindowThread(foreground->window);
        ExRawZero(&info, sizeof(info));
        info.cbSize = sizeof(info);
        if (GetGUIThreadInfo(foreground->threadId, &info)) EnsureHookOnWindowThread(info.hwndCapture);
    }
}

/* A record of a real mouse, to whoever Windows XP would give it. */
static VOID DeliverMouseRecord(PVOID foreground, HANDLE device, const RAWMOUSE *mouse)
{
    DeliverLegacy((const EXRAW_FOREGROUND *)foreground, RIM_TYPEMOUSE, device, mouse, sizeof(*mouse));
}

/* The raw input of one event: the records of the mice that are due at it or,
   where there is none to be had, the record rebuilt from the event itself.
   buttonFlag: the button or the wheel (RI_MOUSE_...), 0 for a movement;
   movementBase: where the cursor was before a movement. */
static VOID DeliverMouseEvent(EXRAW_FOREGROUND *foreground, const EXRAW_MSLLHOOKSTRUCT *event, USHORT buttonFlag,
                              const EXRAW_POINT *movementBase)
{
    HANDLE device = NULL;                    /* an injected event has none */
    RAWMOUSE record;

    if (!(event->flags & LLMHF_INJECTED_) &&
        ExRawPointerDeliver(event->time, buttonFlag, DeliverMouseRecord, foreground, &device)) return;
    ExRawZero(&record, sizeof(record));
    record.usFlags = MOUSE_MOVE_RELATIVE;
    record.ulExtraInformation = (ULONG)event->dwExtraInfo;
    if (buttonFlag != 0) {
        record.usButtonFlags = buttonFlag;
        if (buttonFlag == RI_MOUSE_WHEEL) record.usButtonData = (USHORT)(event->mouseData >> 16);
    } else {
        EXRAW_MOUSE_SETTINGS settings;
        ReadMouseSettings(&settings);
        record.lLastX = UnaccelerateAxis(event->pt.x - movementBase->x, &settings);
        record.lLastY = UnaccelerateAxis(event->pt.y - movementBase->y, &settings);
    }
    DeliverMouseRecord(foreground, device, &record);
}

static LRESULT CALLBACK MouseHookProcedure(INT code, WPARAM wParam, LPARAM lParam)
{
    const EXRAW_MSLLHOOKSTRUCT *event = (const EXRAW_MSLLHOOKSTRUCT *)lParam;
    EXRAW_FOREGROUND foreground;
    EXRAW_POINT base;
    DWORD legacyFlags;
    LRESULT result;
    UINT message = (UINT)wParam;

    if (code != HC_ACTION_) return CallNextHookEx(NULL, code, wParam, lParam);
    ReadForeground(&foreground);
    ExRawLock();
    legacyFlags = ExRawLegacyFlags();
    ExRawUnlock();

    if (message != WM_MOUSEMOVE_) {
        /* a button or the wheel: Windows XP posts its raw input before the
           low-level hooks see it */
        USHORT buttonFlag = ButtonFlagsOf(message, event->mouseData);
        if (buttonFlag != 0) DeliverMouseEvent(&foreground, event, buttonFlag, NULL);
        if (legacyFlags & EXRAW_LEGACY_MOUSE_NOLEGACY) {
            /* a button's message is held back from whichever window of this
               process receives it; the wheel's goes to the foreground */
            if (message != 0x020A || foreground.ours) {
                PrepareMouseNoLegacy(&foreground, event->pt);
                ExRawRecordSuppressedMouse(ButtonDownOrUp(message), event->time);
            }
        }
        result = CallNextHookEx(NULL, code, wParam, lParam);
        /* the event's point is where win32k's cursor is now */
        g_cursorModel = g_cursorBeforeModel = event->pt;
        g_cursorModelValid = TRUE;
        /* RIDEV_CAPTUREMOUSE: the click neither activates another window nor
           reaches one as a message */
        if (result == 0 && foreground.ours && (legacyFlags & EXRAW_LEGACY_CAPTUREMOUSE) && message != 0x020A)
            return 1;
        return result;
    }

    /* a movement: its raw input follows the hooks. A hook that keeps the
       movement keeps the cursor where it is, not the raw input: Windows XP
       posts it from its mouse queue then (ProcessQueuedMouseEvents) */
    result = CallNextHookEx(NULL, code, wParam, lParam);
    base = MovementBase();
    DeliverMouseEvent(&foreground, event, 0, &base);
    if (result == 0) {
        AdvanceCursorModel(base, event->pt);
        if ((legacyFlags & EXRAW_LEGACY_MOUSE_NOLEGACY) && foreground.ours) {
            /* xxxMoveEventAbsolute leaves out zzzSetFMouseMoved: no
               mouse-move message reports this movement */
            PrepareMouseNoLegacy(&foreground, g_cursorModel);
            ExRawRecordSuppressedMouse(WM_MOUSEMOVE_, event->time);
        }
    }
    return result;
}

/*---------------------------------------------------------------------------
  HID devices: one overlapped reader per collection the registrations
  cover, completed on this thread (ReadFileEx + an alertable wait).
---------------------------------------------------------------------------*/
struct _EXRAW_HID_READER {
    EXRAW_OVERLAPPED overlapped;      /* first: the completion routine gets its address */
    HANDLE           file;
    EXRAW_DEVICE    *device;
    BOOL             stopping;
    DWORD            reportLength;
    BYTE             report[1];       /* reportLength bytes */
};

static VOID CALLBACK HidReadCompleted(DWORD error, DWORD bytes, EXRAW_OVERLAPPED *overlapped);

static BOOL IssueHidRead(EXRAW_HID_READER *reader)
{
    ExRawZero(&reader->overlapped, sizeof(reader->overlapped));
    return ReadFileEx(reader->file, reader->report, reader->reportLength, &reader->overlapped, HidReadCompleted);
}

/* ProcessHidInput / PostHidInput: a report to the foreground process that
   asked for the collection's usage, or to a sink. Windows XP passes on only
   whole reports. */
static VOID DeliverHidReport(EXRAW_DEVICE *device, const BYTE *report, DWORD bytes)
{
    EXRAW_FOREGROUND foreground;
    const EXRAW_REQUEST *request;
    BOOL requested, sink;
    HWND target;
    DWORD reportSize = device->inputReportLength;
    RAWHID *record;

    if (reportSize == 0 || bytes < reportSize || bytes % reportSize != 0) return;
    ExRawLock();
    request = ExRawFindRequest(device->usagePage, device->usage);
    requested = request != NULL;
    sink = request != NULL && (request->flags & EXRAW_REQUEST_SINK);
    target = request != NULL ? request->target : NULL;
    ExRawUnlock();
    if (!requested) return;

    record = (RAWHID *)ExRawAllocate(8 + bytes);
    if (record == NULL) return;
    record->dwSizeHid = reportSize;
    record->dwCount = bytes / reportSize;
    ExRawCopy(record->bRawData, report, bytes);
    ReadForeground(&foreground);
    Deliver(&foreground, requested, sink, target, RIM_TYPEHID, device->handle, record, 8 + bytes);
    ExRawFree(record);
}

static VOID ReleaseHidReader(EXRAW_HID_READER *reader)
{
    ExRawLock();
    if (reader->device->reader == reader) reader->device->reader = NULL;
    ExRawUnlock();
    CloseHandle(reader->file);
    ExRawFree(reader);
}

static VOID CALLBACK HidReadCompleted(DWORD error, DWORD bytes, EXRAW_OVERLAPPED *overlapped)
{
    EXRAW_HID_READER *reader = (EXRAW_HID_READER *)overlapped;
    if (!reader->stopping && error == ERROR_SUCCESS) DeliverHidReport(reader->device, reader->report, bytes);
    /* a cancelled read (the process no longer wants the device) or a device
       that has gone ends the reader */
    if (reader->stopping || error != ERROR_SUCCESS || !IssueHidRead(reader)) ReleaseHidReader(reader);
}

static VOID StartHidReader(EXRAW_DEVICE *device)
{
    EXRAW_HID_READER *reader;
    HANDLE file = CreateFileW(device->interfacePath, GENERIC_READ_, FILE_SHARE_READ_ | FILE_SHARE_WRITE_, NULL,
                              OPEN_EXISTING_, FILE_FLAG_OVERLAPPED_, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    reader = (EXRAW_HID_READER *)ExRawAllocate(sizeof(EXRAW_HID_READER) + device->inputReportLength);
    if (reader == NULL) { CloseHandle(file); return; }
    reader->file = file;
    reader->device = device;
    reader->reportLength = device->inputReportLength;
    ExRawLock();
    device->reader = reader;
    ExRawUnlock();
    if (!IssueHidRead(reader)) ReleaseHidReader(reader);
}

static VOID StopHidReader(EXRAW_HID_READER *reader)
{
    reader->stopping = TRUE;
    CancelIo(reader->file);              /* the aborted read's completion frees the reader */
}

/* HidDeviceStartStop: a reader for every present HID collection a
   registration covers, none for the others. */
static VOID UpdateHidReaders(void)
{
    UINT index, count;
    ExRawRefreshDevices();
    ExRawLock();
    count = ExRawDeviceCount();
    ExRawUnlock();
    for (index = 0; index < count; index++) {
        EXRAW_DEVICE *device;
        BOOL wanted;
        EXRAW_HID_READER *reader;
        ExRawLock();
        device = ExRawDeviceAt(index);
        wanted = device != NULL && device->type == RIM_TYPEHID && device->present && device->inputReportLength != 0 &&
                 ExRawFindRequest(device->usagePage, device->usage) != NULL;
        reader = device != NULL ? device->reader : NULL;
        ExRawUnlock();
        if (device == NULL || device->type != RIM_TYPEHID) continue;
        if (wanted && reader == NULL) StartHidReader(device);
        else if (!wanted && reader != NULL && !reader->stopping) StopHidReader(reader);
    }
}

/*---------------------------------------------------------------------------
  Applying the registrations on the input thread.
---------------------------------------------------------------------------*/
static VOID ApplyOnInputThread(void)
{
    DWORD flags;
    BOOL wantKeyboard, wantMouse;

    ExRawLock();
    flags = ExRawLegacyFlags();
    ExRawUnlock();
    wantKeyboard = (flags & (EXRAW_LEGACY_KEYBOARD | EXRAW_LEGACY_KEYBOARD_SINK)) != 0;
    wantMouse = (flags & (EXRAW_LEGACY_MOUSE | EXRAW_LEGACY_MOUSE_SINK)) != 0;

    if (wantKeyboard && g_keyboardHook == NULL) {
        ResetHotKeyTracking();
        g_keyboardHook = ExRawInstallKeyboardHook(KeyboardHookProcedure);
    } else if (!wantKeyboard && g_keyboardHook != NULL) {
        ExUserUnhookWindowsHookEx(g_keyboardHook);
        g_keyboardHook = NULL;
    }
    if (wantMouse && g_mouseHook == NULL) {
        g_cursorModelValid = FALSE;
        ExRawPointerListen(TRUE);
        g_mouseHook = ExUserSetWindowsHookExW(WH_MOUSE_LL_, MouseHookProcedure, g_exUserInstance, 0);
    } else if (!wantMouse && g_mouseHook != NULL) {
        ExUserUnhookWindowsHookEx(g_mouseHook);
        g_mouseHook = NULL;
        ExRawPointerListen(FALSE);
    }
    UpdateHidReaders();
}

/*---------------------------------------------------------------------------
  Device arrival and removal: Windows XP's list follows the Plug and Play
  manager's notifications; so do the device table and the HID readers here,
  through a message-only window registered for the three interface classes.
---------------------------------------------------------------------------*/
typedef LRESULT (CALLBACK *EXRAW_WNDPROC)(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
typedef struct { UINT cbSize, style; EXRAW_WNDPROC lpfnWndProc; INT cbClsExtra, cbWndExtra; HINSTANCE hInstance;
                 HANDLE hIcon, hCursor, hbrBackground; LPCWSTR lpszMenuName, lpszClassName; HANDLE hIconSm; } EXRAW_WNDCLASSEXW;
typedef struct { DWORD dbcc_size, dbcc_devicetype, dbcc_reserved; EXRAW_GUID dbcc_classguid; WCHAR dbcc_name[2]; }
    EXRAW_DEV_BROADCAST_DEVICEINTERFACE;

__declspec(dllimport) WORD   WINAPI RegisterClassExW(const EXRAW_WNDCLASSEXW *windowClass);
__declspec(dllimport) HWND   WINAPI CreateWindowExW(DWORD exStyle, LPCWSTR className, LPCWSTR windowName, DWORD style,
                                                    INT x, INT y, INT width, INT height, HWND parent, HANDLE menu,
                                                    HINSTANCE instance, PVOID parameter);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) HANDLE WINAPI RegisterDeviceNotificationW(HANDLE recipient, PVOID filter, DWORD flags);

#define WM_DEVICECHANGE_            0x0219
#define DBT_DEVICEARRIVAL_          0x8000
#define DBT_DEVICEREMOVECOMPLETE_   0x8004
#define DBT_DEVTYP_DEVICEINTERFACE_ 0x00000005
#define HWND_MESSAGE_               ((HWND)(LONG_PTR)-3)

static LRESULT CALLBACK NotificationWindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_DEVICECHANGE_ && (wParam == DBT_DEVICEARRIVAL_ || wParam == DBT_DEVICEREMOVECOMPLETE_)) {
        UpdateHidReaders();          /* refreshes the device table first */
        if (g_mouseHook != NULL) ExRawPointerListen(TRUE);       /* a new mouse, too */
        return 1;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static VOID CreateNotificationWindow(void)
{
    static const WCHAR className[] = { 'E','x','U','s','e','r','R','a','w','I','n','p','u','t', 0 };
    static const EXRAW_GUID mouse =    { 0x378DE44C, 0x56EF, 0x11D1, { 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD } };
    static const EXRAW_GUID keyboard = { 0x884B96C3, 0x56EF, 0x11D1, { 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD } };
    static const EXRAW_GUID hid =      { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
    const EXRAW_GUID *classes[3];
    EXRAW_WNDCLASSEXW windowClass;
    UINT index;

    classes[0] = &mouse; classes[1] = &keyboard; classes[2] = &hid;
    ExRawZero(&windowClass, sizeof(windowClass));
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = NotificationWindowProcedure;
    windowClass.hInstance = g_exUserInstance;
    windowClass.lpszClassName = className;
    RegisterClassExW(&windowClass);
    g_notificationWindow = CreateWindowExW(0, className, NULL, 0, 0, 0, 0, 0, HWND_MESSAGE_, NULL,
                                           g_exUserInstance, NULL);
    if (g_notificationWindow == NULL) return;
    for (index = 0; index < 3; index++) {
        EXRAW_DEV_BROADCAST_DEVICEINTERFACE filter;
        ExRawZero(&filter, sizeof(filter));
        filter.dbcc_size = sizeof(filter);
        filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE_;
        filter.dbcc_classguid = *classes[index];
        RegisterDeviceNotificationW(g_notificationWindow, &filter, 0 /* DEVICE_NOTIFY_WINDOW_HANDLE */);
    }
}

/*---------------------------------------------------------------------------
  The thread.
---------------------------------------------------------------------------*/
static DWORD WINAPI InputThreadProcedure(PVOID startedEvent)
{
    EXRAW_MSG message;
    /* This thread does, for its process, the work of win32k's raw input
       thread, which runs at a real-time priority. Windows 2000's raw input
       thread calls a low-level hook and waits only so long for the answer
       (LowLevelHooksTimeout): a hook thread that a busy process or system has
       not scheduled by then is skipped -- the event's raw record is lost, and
       RIDEV_NOLEGACY cannot hold back its legacy message. At the highest
       priority a thread of an ordinary process can have, the hook runs as
       soon as it is called; the thread does nothing else between events (it
       waits in MsgWaitForMultipleObjectsEx), so it takes no time from the
       process's other threads. */
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL_);
    ExUserPeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE_);       /* this thread's message queue */
    ExRawRefreshDevices();          /* the devices hardware events are attributed to */
    CreateNotificationWindow();
    if (startedEvent != NULL) SetEvent((HANDLE)startedEvent);
    for (;;) {
        /* low-level hook calls arrive as sent messages; HID reads complete
           as APCs during the alertable wait */
        ExUserMsgWaitForMultipleObjectsEx(0, NULL, INFINITE_, QS_ALLINPUT_, MWMO_ALERTABLE_);
        while (ExUserPeekMessageW(&message, NULL, 0, 0, PM_REMOVE_)) {
            if (message.hwnd == NULL && message.message == EXRAW_MSG_APPLY) {
                ApplyOnInputThread();
                if (message.lParam != 0) SetEvent((HANDLE)message.lParam);
            } else {
                DispatchMessageW(&message);
            }
        }
    }
}

/* TRUE when this thread holds the loader lock (inside a DllMain): the input
   thread cannot start running then, so nothing must wait for it. */
static BOOL InsideLoaderLock(void)
{
    BYTE *peb;
    EXRAW_CRITICAL_SECTION *loaderLock;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    loaderLock = *(EXRAW_CRITICAL_SECTION **)(peb + 0xA0);      /* PEB->LoaderLock */
    return loaderLock != NULL && (DWORD)(ULONG_PTR)loaderLock->OwningThread == GetCurrentThreadId();
}

/* After a registration batch: start the input thread when the process first
   registers anything, and have it bring its hooks and readers in line with
   the registrations before the caller goes on (Windows XP's registration
   takes effect at once). Inside a DllMain the thread cannot run until the
   loader lock is released, so there the work is only queued. */
BOOL ExRawApplyRegistrations(void)
{
    BOOL waitable = !InsideLoaderLock(), anyRequest;
    HANDLE waits[2], applied = NULL;

    ExRawLock();
    anyRequest = ExRawRequestCount() != 0;
    ExRawUnlock();
    if (g_inputThread == NULL) {
        HANDLE started = NULL;
        if (!anyRequest) return TRUE;
        if (waitable && (started = CreateEventW(NULL, TRUE, FALSE, NULL)) == NULL) return FALSE;
        g_inputThread = CreateThread(NULL, 0, InputThreadProcedure, started, 0, &g_inputThreadId);
        if (g_inputThread == NULL) {
            if (started != NULL) CloseHandle(started);
            return FALSE;
        }
        if (started != NULL) {
            waits[0] = started;
            waits[1] = g_inputThread;
            WaitForMultipleObjects(2, waits, FALSE, INFINITE_);
            CloseHandle(started);
        }
    }
    if (waitable && (applied = CreateEventW(NULL, TRUE, FALSE, NULL)) == NULL) return FALSE;
    if (!PostThreadMessageW(g_inputThreadId, EXRAW_MSG_APPLY, 0, (LPARAM)applied)) {
        if (applied != NULL) CloseHandle(applied);
        return FALSE;
    }
    if (applied != NULL) {
        waits[0] = applied;
        waits[1] = g_inputThread;
        WaitForMultipleObjects(2, waits, FALSE, INFINITE_);
        CloseHandle(applied);
    }
    return TRUE;
}
