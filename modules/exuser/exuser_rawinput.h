/*===========================================================================
  exuser_rawinput.h -- private declarations shared by the files that make up
                       ExUser's raw input (Windows XP's WM_INPUT family).

  Windows XP added raw input to the window manager: a process registers the
  HID usages it wants (RegisterRawInputDevices), and win32k then posts it a
  WM_INPUT for every report of a matching keyboard, mouse or other HID device,
  whose lParam is an HRAWINPUT the receiver reads with GetRawInputData or, in
  bulk, with GetRawInputBuffer. Windows 2000's win32k has none of this, so
  ExUser builds the same machinery in user mode, inside every process that
  uses it, from what Windows 2000 does provide:

    exuser_rawdevices.c   the device list and the device information: the
                          keyboard, mouse and HID device interfaces the Plug
                          and Play manager reports, queried with the class
                          drivers' own requests (GetRawInputDeviceList,
                          GetRawInputDeviceInfoA/W);
    exuser_rawregister.c  the process's registrations, with Windows XP's
                          validation and bookkeeping (RegisterRawInputDevices,
                          GetRegisteredRawInputDevices);
    exuser_rawdata.c      the HRAWINPUT objects and their lifetime, the
                          per-thread queue of pending input, and the
                          message hook that frees an HRAWINPUT when the next
                          message is retrieved, as win32k does
                          (GetRawInputData, GetRawInputBuffer,
                          DefRawInputProc);
    exuser_rawthread.c    the input thread: Windows 2000's low-level keyboard
                          and mouse hooks turned into RAWKEYBOARD/RAWMOUSE
                          records, readers for registered HID devices, and
                          Windows XP's rules for which window of which
                          process receives each WM_INPUT.

  The layouts and the rules follow Windows XP SP3's win32k.sys and user32.dll
  (5.1.2600.5512), read with their public symbols; DEFERRED_LOWLEVEL.md has
  the parts that only a kernel component could reproduce exactly.

  Every function named ExRaw* is internal to ExUser. Unless a comment says
  otherwise, the ones that touch shared state expect the caller to hold the
  raw input lock (ExRawLock/ExRawUnlock).
===========================================================================*/
#ifndef EXUSER_RAWINPUT_H
#define EXUSER_RAWINPUT_H

#include "excore.h"

/*---------------------------------------------------------------------------
  Win32 types this module needs that excore.h does not declare.
---------------------------------------------------------------------------*/
typedef HANDLE    HWND;
typedef HANDLE    HHOOK;
typedef ULONG_PTR WPARAM;
typedef LONG_PTR  LRESULT;

typedef struct { LONG x, y; } EXRAW_POINT;
typedef struct { LONG left, top, right, bottom; } EXRAW_RECT;

typedef struct {
    HWND        hwnd;
    UINT        message;
    WPARAM      wParam;
    LPARAM      lParam;
    DWORD       time;
    EXRAW_POINT pt;
} EXRAW_MSG;

/* GUITHREADINFO (Windows 2000 has GetGUIThreadInfo). */
typedef struct {
    DWORD      cbSize;
    DWORD      flags;
    HWND       hwndActive, hwndFocus, hwndCapture, hwndMenuOwner, hwndMoveSize, hwndCaret;
    EXRAW_RECT rcCaret;
} EXRAW_GUITHREADINFO;

/* KBDLLHOOKSTRUCT and MSLLHOOKSTRUCT: what a low-level hook receives. */
typedef struct { DWORD vkCode, scanCode, flags, time; ULONG_PTR dwExtraInfo; } EXRAW_KBDLLHOOKSTRUCT;
typedef struct { EXRAW_POINT pt; DWORD mouseData, flags, time; ULONG_PTR dwExtraInfo; } EXRAW_MSLLHOOKSTRUCT;

typedef struct {
    ULONG_PTR Internal, InternalHigh;
    DWORD     Offset, OffsetHigh;
    HANDLE    hEvent;
} EXRAW_OVERLAPPED;

typedef struct { DWORD Data1; USHORT Data2, Data3; BYTE Data4[8]; } EXRAW_GUID;

/* RTL_CRITICAL_SECTION, 24 bytes on i386. */
typedef struct {
    PVOID  DebugInfo;
    LONG   LockCount, RecursionCount;
    HANDLE OwningThread, LockSemaphore;
    ULONG  SpinCount;
} EXRAW_CRITICAL_SECTION;

typedef LRESULT (CALLBACK *EXRAW_HOOKPROC)(INT code, WPARAM wParam, LPARAM lParam);
typedef VOID    (CALLBACK *EXRAW_COMPLETION_ROUTINE)(DWORD error, DWORD bytes, EXRAW_OVERLAPPED *overlapped);
typedef DWORD   (WINAPI   *EXRAW_THREAD_ROUTINE)(PVOID parameter);

/*---------------------------------------------------------------------------
  The Win32 functions the raw input files call.
---------------------------------------------------------------------------*/
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(EXRAW_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(EXRAW_CRITICAL_SECTION *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(EXRAW_CRITICAL_SECTION *section);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI HeapReAlloc(HANDLE heap, DWORD flags, PVOID memory, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) BOOL    WINAPI SetThreadPriority(HANDLE thread, INT priority);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stackSize, EXRAW_THREAD_ROUTINE routine,
                                                  PVOID parameter, DWORD flags, PDWORD threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll,
                                                            DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID security,
                                                 DWORD disposition, DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE device, DWORD code, PVOID input, DWORD inputSize,
                                                     PVOID output, DWORD outputSize, PDWORD returned,
                                                     EXRAW_OVERLAPPED *overlapped);
__declspec(dllimport) BOOL    WINAPI ReadFileEx(HANDLE file, PVOID buffer, DWORD bytes, EXRAW_OVERLAPPED *overlapped,
                                                EXRAW_COMPLETION_ROUTINE completion);
__declspec(dllimport) BOOL    WINAPI CancelIo(HANDLE file);

__declspec(dllimport) LRESULT WINAPI CallNextHookEx(HHOOK hook, INT code, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND window, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) BOOL    WINAPI PostThreadMessageW(DWORD threadId, UINT message, WPARAM wParam, LPARAM lParam);
__declspec(dllimport) LRESULT WINAPI DispatchMessageW(const EXRAW_MSG *message);
__declspec(dllimport) HWND    WINAPI GetForegroundWindow(void);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND window, PDWORD processId);
__declspec(dllimport) BOOL    WINAPI GetGUIThreadInfo(DWORD threadId, EXRAW_GUITHREADINFO *info);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND window);
__declspec(dllimport) BOOL    WINAPI GetCursorPos(EXRAW_POINT *point);
__declspec(dllimport) BOOL    WINAPI GetClipCursor(EXRAW_RECT *rectangle);
__declspec(dllimport) BOOL    WINAPI SystemParametersInfoW(UINT action, UINT uiParam, PVOID pvParam, UINT winIni);
__declspec(dllimport) INT     WINAPI GetSystemMetrics(INT index);
__declspec(dllimport) BOOL    WINAPI RegisterHotKey(HWND window, INT id, UINT modifiers, UINT virtualKey);
__declspec(dllimport) BOOL    WINAPI UnregisterHotKey(HWND window, INT id);

/*---------------------------------------------------------------------------
  The raw input API's own structures and values (winuser.h, Windows XP).
---------------------------------------------------------------------------*/
typedef HANDLE HRAWINPUT;

typedef struct { HANDLE hDevice; DWORD dwType; } RAWINPUTDEVICELIST;                          /*  8 bytes */
typedef struct { USHORT usUsagePage, usUsage; DWORD dwFlags; HWND hwndTarget; } RAWINPUTDEVICE;  /* 12 bytes */
typedef struct { DWORD dwType, dwSize; HANDLE hDevice; WPARAM wParam; } RAWINPUTHEADER;          /* 16 bytes */

typedef struct {
    USHORT usFlags;
    USHORT padding;                  /* the union below starts at offset 4 */
    USHORT usButtonFlags;
    USHORT usButtonData;
    ULONG  ulRawButtons;
    LONG   lLastX, lLastY;
    ULONG  ulExtraInformation;
} RAWMOUSE;                                                                                     /* 24 bytes */

typedef struct {
    USHORT MakeCode, Flags, Reserved, VKey;
    UINT   Message;
    ULONG  ExtraInformation;
} RAWKEYBOARD;                                                                                  /* 16 bytes */

typedef struct { DWORD dwSizeHid, dwCount; BYTE bRawData[1]; } RAWHID;                          /* 8 + data */

typedef struct {
    RAWINPUTHEADER header;
    union { RAWMOUSE mouse; RAWKEYBOARD keyboard; RAWHID hid; } data;
} RAWINPUT;

/* RID_DEVICE_INFO: cbSize, dwType and a 24-byte union (Windows XP: 32 bytes). */
typedef struct { DWORD cbSize, dwType; DWORD values[6]; } EXRAW_DEVICE_INFO;

#define RIM_TYPEMOUSE          0
#define RIM_TYPEKEYBOARD       1
#define RIM_TYPEHID            2
#define RIM_INPUT              0       /* wParam: the process is in the foreground */
#define RIM_INPUTSINK          1       /* wParam: the input went to another process */

#define RIDI_PREPARSEDDATA     0x20000005
#define RIDI_DEVICENAME        0x20000007
#define RIDI_DEVICEINFO        0x2000000B
#define RID_INPUT              0x10000003
#define RID_HEADER             0x10000005

#define RIDEV_REMOVE           0x00000001
#define RIDEV_EXCLUDE          0x00000010
#define RIDEV_PAGEONLY         0x00000020
#define RIDEV_NOLEGACY         0x00000030
#define RIDEV_MODEMASK         0x000000F0  /* the four modes above (0 = include one usage) */
#define RIDEV_INPUTSINK        0x00000100
#define RIDEV_CAPTUREMOUSE     0x00000200  /* mouse */
#define RIDEV_NOHOTKEYS        0x00000200  /* keyboard */
#define RIDEV_APPKEYS          0x00000400
#define RIDEV_XP_VALID_FLAGS   0x00000731  /* every flag Windows XP accepts (the rest: 1004) */

#define RI_MOUSE_LEFT_BUTTON_DOWN    0x0001
#define RI_MOUSE_LEFT_BUTTON_UP      0x0002
#define RI_MOUSE_RIGHT_BUTTON_DOWN   0x0004
#define RI_MOUSE_RIGHT_BUTTON_UP     0x0008
#define RI_MOUSE_MIDDLE_BUTTON_DOWN  0x0010
#define RI_MOUSE_MIDDLE_BUTTON_UP    0x0020
#define RI_MOUSE_BUTTON_4_DOWN       0x0040
#define RI_MOUSE_BUTTON_4_UP         0x0080
#define RI_MOUSE_BUTTON_5_DOWN       0x0100
#define RI_MOUSE_BUTTON_5_UP         0x0200
#define RI_MOUSE_WHEEL               0x0400
#define MOUSE_MOVE_RELATIVE          0x0000

#define RI_KEY_BREAK                 0x0001
#define RI_KEY_E0                    0x0002
#define RI_KEY_E1                    0x0004

#define WM_NULL_                     0x0000
#define WM_INPUT_                    0x00FF
#define WM_KEYDOWN_                  0x0100
#define WM_KEYUP_                    0x0101
#define WM_SYSKEYDOWN_               0x0104
#define WM_SYSKEYUP_                 0x0105
#define WM_MOUSEMOVE_                0x0200
#define WM_NCMOUSEMOVE_              0x00A0

#define ERROR_INVALID_FLAGS_         1004
#define ERROR_NOACCESS_              998
#define ERROR_NOT_ENOUGH_MEMORY_     8

/* The HID usage page of generic desktop controls and its legacy usages. */
#define HID_PAGE_GENERIC_DESKTOP     0x0001
#define HID_USAGE_POINTER            0x0001
#define HID_USAGE_MOUSE              0x0002
#define HID_USAGE_KEYBOARD           0x0006
#define HID_USAGE_SYSTEM_CONTROL     0x0080

/*---------------------------------------------------------------------------
  Devices (exuser_rawdevices.c).

  One record per keyboard, mouse or HID top-level collection the system has
  reported, kept for the life of the process so that a handle, once given
  out, always names the same device (Windows XP's handles are the same kind
  of long-lived window-manager objects). A device that has left the system
  stays in the table, marked not present, and is no longer listed.
---------------------------------------------------------------------------*/
typedef struct _EXRAW_HID_READER EXRAW_HID_READER;

typedef struct {
    HANDLE   handle;                 /* the value GetRawInputDeviceList returns */
    DWORD    type;                   /* RIM_TYPEMOUSE / RIM_TYPEKEYBOARD / RIM_TYPEHID */
    BOOL     present;                /* reported by the last enumeration */
    ULONG    listOrder;              /* where the device stands in Windows XP's list */
    WCHAR   *interfacePath;          /* "\\?\..." -- what CreateFileW opens */
    USHORT   nameOffset;             /* a device without an interface: where its own name begins in there */
    USHORT   nameCharacters;         /* length of the name RIDI_DEVICENAME gives, without the terminator */
    DWORD    info[6];                /* the RID_DEVICE_INFO union for this device */
    /* HID collections only */
    USHORT   usagePage, usage;       /* the top-level collection's usage */
    USHORT   inputReportLength;      /* HIDP_CAPS.InputReportByteLength */
    BYTE    *preparsedData;          /* IOCTL_HID_GET_COLLECTION_DESCRIPTOR's answer */
    ULONG    preparsedSize;
    EXRAW_HID_READER *reader;        /* the open reader while the process wants the device */
} EXRAW_DEVICE;

BOOL          ExRawDevicesAttach(void);                  /* process start-up */
BOOL          ExRawRefreshDevices(void);                 /* takes the lock itself */
BOOL          ExRawDeviceHasName(const EXRAW_DEVICE *device, const WCHAR *kernelName);   /* RIDI_DEVICENAME's */
EXRAW_DEVICE *ExRawDeviceFromHandle(HANDLE handle);
EXRAW_DEVICE *ExRawDeviceAt(UINT index);
UINT          ExRawDeviceCount(void);
HANDLE        ExRawPrimaryDevice(DWORD type);

/*---------------------------------------------------------------------------
  Registrations (exuser_rawregister.c).

  Windows XP keeps, per process, three lists of the usages the process
  registered -- included usages, whole usage pages, excluded usages -- plus
  a word of flags summarising what the process wants from the legacy
  keyboard and mouse. The same state lives here, for this process.
---------------------------------------------------------------------------*/
#define EXRAW_REQUEST_INCLUDE   1    /* mode 0 or RIDEV_NOLEGACY */
#define EXRAW_REQUEST_PAGEONLY  2    /* RIDEV_PAGEONLY */
#define EXRAW_REQUEST_EXCLUDE   3    /* RIDEV_EXCLUDE */

#define EXRAW_REQUEST_SINK      0x0001   /* registered with RIDEV_INPUTSINK */

typedef struct {
    UCHAR  kind;                     /* EXRAW_REQUEST_INCLUDE / _PAGEONLY / _EXCLUDE; 0 = free */
    UCHAR  reserved;
    USHORT usagePage, usage;
    USHORT flags;                    /* EXRAW_REQUEST_SINK */
    HWND   target;                   /* none for exclusions */
} EXRAW_REQUEST;

/* The legacy device flags (Windows XP keeps the same bits in the process's
   HID request table at +0x34). */
#define EXRAW_LEGACY_MOUSE              0x0001   /* the process wants the mouse */
#define EXRAW_LEGACY_MOUSE_NOLEGACY     0x0002
#define EXRAW_LEGACY_MOUSE_SINK         0x0004
#define EXRAW_LEGACY_KEYBOARD           0x0008   /* the process wants the keyboard */
#define EXRAW_LEGACY_KEYBOARD_NOLEGACY  0x0010
#define EXRAW_LEGACY_KEYBOARD_SINK      0x0020
#define EXRAW_LEGACY_CAPTUREMOUSE       0x0040
#define EXRAW_LEGACY_NOHOTKEYS          0x0080
#define EXRAW_LEGACY_APPKEYS            0x0100

DWORD                ExRawLegacyFlags(void);
UINT                 ExRawRequestCount(void);
HWND                 ExRawLegacyTarget(DWORD type);            /* RIM_TYPEMOUSE or RIM_TYPEKEYBOARD */
const EXRAW_REQUEST *ExRawFindRequest(USHORT usagePage, USHORT usage);

/*---------------------------------------------------------------------------
  HRAWINPUT objects and delivery bookkeeping (exuser_rawdata.c).
---------------------------------------------------------------------------*/
/* The largest record kept inline: a header plus a RAWMOUSE (40 bytes). */
#define EXRAW_INLINE_RECORD_SIZE  (sizeof(RAWINPUTHEADER) + sizeof(RAWMOUSE))

BOOL  ExRawPostInput(HWND window, WPARAM inputCode, DWORD type, HANDLE device,
                     const VOID *data, DWORD dataSize);          /* takes the lock itself */
VOID  ExRawEnsureMessageHook(DWORD threadId);                   /* input thread only; takes the lock */
VOID  ExRawRecordSuppressedKey(UINT message, WPARAM virtualKey, DWORD scanAndExtended, DWORD time);
VOID  ExRawRecordSuppressedMouse(UINT message, DWORD time);
VOID  ExRawThreadDetach(DWORD threadId);                         /* takes the lock itself */

/* What waits for the calling thread; both take the lock themselves. */
BOOL  ExRawInputWaits(void);                /* a WM_INPUT is in its queue */
DWORD ExRawQueueStatus(WORD statusBit);     /* GetQueueStatus's answer for raw input */

/*---------------------------------------------------------------------------
  The message queue functions with Windows XP's QS_RAWINPUT
  (exuser_rawqueue.c). user32's names lead to these, so ExUser itself calls
  them here instead of importing them.
---------------------------------------------------------------------------*/
DWORD WINAPI ExUserGetQueueStatus(UINT flags);
BOOL  WINAPI ExUserPeekMessageW(EXRAW_MSG *message, HWND window, UINT first, UINT last, UINT remove);
BOOL  WINAPI ExUserPeekMessageA(EXRAW_MSG *message, HWND window, UINT first, UINT last, UINT remove);
DWORD WINAPI ExUserMsgWaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitAll, DWORD milliseconds,
                                             DWORD wakeMask);
DWORD WINAPI ExUserMsgWaitForMultipleObjectsEx(DWORD count, const HANDLE *handles, DWORD milliseconds, DWORD wakeMask,
                                               DWORD flags);

/*---------------------------------------------------------------------------
  Hooks (exuser_keyhook.c). user32's names lead to the first two, so ExUser
  itself calls them here instead of importing them.
---------------------------------------------------------------------------*/
HHOOK WINAPI ExUserSetWindowsHookExW(INT kind, EXRAW_HOOKPROC procedure, HINSTANCE module, DWORD threadId);
BOOL  WINAPI ExUserUnhookWindowsHookEx(HHOOK hook);
HHOOK ExRawInstallKeyboardHook(EXRAW_HOOKPROC procedure);        /* ExUser's own low-level hook */
BOOL  ExRawKeyboardChainIsSkipped(void);                         /* Windows XP calls no keyboard hook for this process */

/*---------------------------------------------------------------------------
  The mice's own records (exuser_rawpointer.c); the input thread only.
---------------------------------------------------------------------------*/
typedef VOID (*EXRAW_POINTER_DELIVERY)(PVOID context, HANDLE device, const RAWMOUSE *mouse);

VOID  ExRawPointerListen(BOOL wanted);
BOOL  ExRawPointerDeliver(DWORD eventTime, USHORT buttonFlag, EXRAW_POINTER_DELIVERY deliver, PVOID context,
                          HANDLE *device);

/*---------------------------------------------------------------------------
  The input thread (exuser_rawthread.c).
---------------------------------------------------------------------------*/
BOOL  ExRawApplyRegistrations(void);    /* no lock held: starts/updates the input thread */

/*---------------------------------------------------------------------------
  Shared helpers (exuser_rawdata.c).
---------------------------------------------------------------------------*/
extern HINSTANCE g_exUserInstance;      /* ExUser.dll, for the hooks */

VOID  ExRawLock(void);
VOID  ExRawUnlock(void);
PVOID ExRawAllocate(SIZE_T bytes);       /* zero-filled */
PVOID ExRawReallocate(PVOID memory, SIZE_T bytes);
VOID  ExRawFree(PVOID memory);
VOID  ExRawCopy(VOID *destination, const VOID *source, SIZE_T bytes);
VOID  ExRawZero(VOID *destination, SIZE_T bytes);
BOOL  ExRawProcessAttach(void);
VOID  ExRawProcessThreadDetach(void);

#endif /* EXUSER_RAWINPUT_H */
