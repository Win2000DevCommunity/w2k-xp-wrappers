/*===========================================================================
  exuser_rawpointer.c -- what the mice themselves reported, for raw mouse
                         input: ExUser's side of include/expointer.h.

  What Windows XP puts into a RAWMOUSE -- the counts the mouse sent, a position
  instead of a movement for a tablet, the buttons of the same packet, which
  mouse it was -- is in the record of the mouse class driver, which ExNtos.sys
  copies as win32k reads it (modules/exntos/exntos_pointer.c). The input thread
  (exuser_rawthread.c) asks for the records that are due whenever its low-level
  mouse hook is called; who receives them is decided there.

  Which records are due at an event
  ---------------------------------
  Windows 2000's win32k takes a packet up, notes the time, calls the low-level
  hooks for its movement and only then reads that mouse again; the packet's
  buttons follow from another thread, each as an event of its own with the same
  time (ProcessMouseInput, QueueMouseEvent, ProcessQueuedMouseEvents). The
  driver's record carries the time the packet arrived, from the same clock. So:

    * the records up to an event's time are due at that event, newer ones at a
      later one;
    * an event whose packet was delivered already adds nothing: the buttons of
      a packet that also moved, or the second movement of one read. What the
      records delivered lately have announced is remembered for that;
    * an event that no record explains is not from a mouse: the numeric keypad
      moving the pointer (MouseKeys). Windows XP makes no raw input of it.

  The exceptions are the one packet of a mouse the driver could not see (the
  driver tells which mice still have it before them) and mice the driver could
  not get at. Their events are rebuilt by the caller from the hook's own data,
  and so is everything on a machine whose driver does not answer: one that is
  still waiting for its restart after the installation.

  Everything here runs on the input thread; the device table has its lock.
===========================================================================*/
#include "exuser_rawinput.h"
#include "expointer.h"

typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } EXRAW_UNICODE_STRING;
typedef struct {
    ULONG Length; HANDLE RootDirectory; EXRAW_UNICODE_STRING *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor, SecurityQualityOfService;
} EXRAW_OBJECT_ATTRIBUTES;
typedef struct { LONG Status; ULONG_PTR Information; } EXRAW_IO_STATUS_BLOCK;

__declspec(dllimport) LONG WINAPI NtOpenFile(HANDLE *file, ULONG access, EXRAW_OBJECT_ATTRIBUTES *attributes,
                                             EXRAW_IO_STATUS_BLOCK *ioStatus, ULONG share, ULONG options);
__declspec(dllimport) LONG WINAPI NtDeviceIoControlFile(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                        EXRAW_IO_STATUS_BLOCK *ioStatus, ULONG code, PVOID input,
                                                        ULONG inputLength, PVOID output, ULONG outputLength);

#define FILE_READ_ATTRIBUTES_             0x00000080UL
#define SYNCHRONIZE_                      0x00100000UL
#define FILE_SHARE_READ_AND_WRITE_        0x00000003UL
#define FILE_SYNCHRONOUS_IO_NONALERT_     0x00000020UL

#define MOUSE_ATTRIBUTES_CHANGED_         0x0004   /* a packet win32k itself takes no input from */
#define NAME_CHARACTERS                   300      /* a device interface's symbolic link        */
#define NT_NAME_PREFIX_CHARACTERS         4        /* "\??\" there, "\\?\" in the device table  */
#define RECORDS_AT_ONCE                   32
#define BUTTON_FLAGS                      16       /* the bits of RAWMOUSE.usButtonFlags        */
/* The events of one read of a mouse carry times this close together (the same
   time, but for a second mouse whose packet waited for the first one's hooks). */
#define SAME_READ_MILLISECONDS            100
/* A record this much older than the event at hand belongs to an event the hook
   was not called for: the logon desktop was up. Windows XP would not have
   delivered it to this process. */
#define STALE_MILLISECONDS                500

typedef struct { UINT count; DWORD time; } EXRAW_ANNOUNCED;

static HANDLE          g_driver;                   /* \Device\ExNtos while this process listens  */
static ULONG           g_position;                 /* the first record not taken yet             */
static ULONG           g_miceUnwatched;            /* mice the driver could not get at           */
static ULONG           g_miceNotSeenYet;           /* a bit for each mouse with one unseen packet before it */
static BOOL            g_unseenCame;               /* the last such packet that came: ...        */
static USHORT          g_unseenMouse;              /* ... its mouse                              */
static DWORD           g_unseenTime;               /* ... and when                               */
static EXRAW_ANNOUNCED g_buttons[BUTTON_FLAGS];    /* of delivered records, their events still to come */
static EXRAW_ANNOUNCED g_movement;                 /* .count: 0 or 1; .time: the last one        */
static HANDLE          g_deviceOfMouse[EXPOINTER_MICE];    /* raw input's handle; NULL: not asked yet */

static BOOL Ask(ULONG code, PVOID input, ULONG inputLength, PVOID output, ULONG outputLength, ULONG *returned)
{
    EXRAW_IO_STATUS_BLOCK ioStatus = { 0, 0 };
    LONG status = NtDeviceIoControlFile(g_driver, NULL, NULL, NULL, &ioStatus, code, input, inputLength, output,
                                        outputLength);
    *returned = (ULONG)ioStatus.Information;
    return status >= 0;
}

static VOID StopListening(void)
{
    if (g_driver != NULL) CloseHandle(g_driver);
    g_driver = NULL;
}

/* The process wants the mouse, or no longer does. Called again while it wants
   it: a mouse came or left. */
VOID ExRawPointerListen(BOOL wanted)
{
    static const WCHAR deviceName[] = L"\\Device\\ExNtos";
    BOOL listening = g_driver != NULL;
    EXPOINTER_STATE state;
    ULONG returned;

    if (!wanted) { StopListening(); return; }
    if (!listening) {
        EXRAW_UNICODE_STRING name = { sizeof(deviceName) - sizeof(WCHAR), sizeof(deviceName), deviceName };
        EXRAW_OBJECT_ATTRIBUTES attributes = { sizeof(attributes), NULL, &name, 0, NULL, NULL };
        EXRAW_IO_STATUS_BLOCK ioStatus;
        if (NtOpenFile(&g_driver, FILE_READ_ATTRIBUTES_ | SYNCHRONIZE_, &attributes, &ioStatus,
                       FILE_SHARE_READ_AND_WRITE_, FILE_SYNCHRONOUS_IO_NONALERT_) < 0) {
            g_driver = NULL;
            return;
        }
    }
    if (!Ask(IOCTL_EXPOINTER_START, NULL, 0, &state, sizeof(state), &returned) || returned != sizeof(state)) {
        StopListening();                           /* an ExNtos.sys of an earlier version */
        return;
    }
    if (!listening) {
        g_position = state.Position;
        g_unseenCame = FALSE;
        g_movement.count = 0;
        ExRawZero(g_buttons, sizeof(g_buttons));
    }
    g_miceUnwatched = state.MiceUnwatched;
    g_miceNotSeenYet = state.MiceNotSeenYet;
    ExRawZero(g_deviceOfMouse, sizeof(g_deviceOfMouse));        /* a number may stand for another mouse now */
}

/*---------------------------------------------------------------------------
  The driver's mice and the device table.
---------------------------------------------------------------------------*/
/* Two device names, in any letter case, after their prefixes. */
static BOOL SameDevice(const WCHAR *driversName, const WCHAR *path)
{
    UINT index;
    for (index = 0; index < NT_NAME_PREFIX_CHARACTERS; index++) if (driversName[index] == 0 || path[index] == 0) return FALSE;
    for (;; index++) {
        WCHAR first = driversName[index], second = path[index];
        if (first >= 'A' && first <= 'Z') first = (WCHAR)(first + ('a' - 'A'));
        if (second >= 'A' && second <= 'Z') second = (WCHAR)(second + ('a' - 'A'));
        if (first != second) return FALSE;
        if (first == 0) return TRUE;
    }
}

static HANDLE FindMouse(const WCHAR *driversName)
{
    HANDLE found = NULL;
    UINT index;
    ExRawLock();
    for (index = 0; index < ExRawDeviceCount() && found == NULL; index++) {
        const EXRAW_DEVICE *device = ExRawDeviceAt(index);
        if (device != NULL && device->type == RIM_TYPEMOUSE && SameDevice(driversName, device->interfacePath))
            found = device->handle;
    }
    ExRawUnlock();
    return found;
}

static HANDLE PrimaryMouse(void)
{
    HANDLE primary;
    ExRawLock();
    primary = ExRawPrimaryDevice(RIM_TYPEMOUSE);
    ExRawUnlock();
    return primary;
}

/* The handle GetRawInputDeviceList gives for a mouse the driver numbers. */
static HANDLE DeviceOfMouse(ULONG number)
{
    if (number >= EXPOINTER_MICE) return PrimaryMouse();
    if (g_deviceOfMouse[number] == NULL) {
        WCHAR name[NAME_CHARACTERS];
        ULONG question = number, returned;
        if (Ask(IOCTL_EXPOINTER_NAME, &question, sizeof(question), name, sizeof(name), &returned) &&
            returned >= sizeof(WCHAR)) {
            name[NAME_CHARACTERS - 1] = 0;
            g_deviceOfMouse[number] = FindMouse(name);
            if (g_deviceOfMouse[number] == NULL) {       /* a mouse that has just come */
                ExRawRefreshDevices();
                g_deviceOfMouse[number] = FindMouse(name);
            }
        }
    }
    return g_deviceOfMouse[number] != NULL ? g_deviceOfMouse[number] : PrimaryMouse();
}

/*---------------------------------------------------------------------------
  Taking the records.
---------------------------------------------------------------------------*/
static BOOL InSameRead(DWORD time, DWORD eventTime) { return (LONG)(eventTime - time) <= SAME_READ_MILLISECONDS; }

/* A record that was delivered at the event of this time announces the events
   its packet makes: one for each button. */
static VOID Announce(const RAWMOUSE *mouse, DWORD eventTime)
{
    UINT bit;
    if (mouse->lLastX != 0 || mouse->lLastY != 0) {
        g_movement.count = 1;
        g_movement.time = eventTime;
    }
    for (bit = 0; bit < BUTTON_FLAGS; bit++) {
        if (!(mouse->usButtonFlags & (1 << bit))) continue;
        if (!InSameRead(g_buttons[bit].time, eventTime)) g_buttons[bit].count = 0;     /* events that never came */
        g_buttons[bit].count++;
        g_buttons[bit].time = eventTime;
    }
}

/* Is this event one that a delivered record has announced? buttonFlag: the
   event's button as RAWMOUSE.usButtonFlags has it, 0 for a movement. */
static BOOL WasAnnounced(USHORT buttonFlag, DWORD eventTime)
{
    EXRAW_ANNOUNCED *button = g_buttons;
    if (buttonFlag == 0) return g_movement.count != 0 && InSameRead(g_movement.time, eventTime);
    while (!(buttonFlag & 1)) { buttonFlag >>= 1; button++; }
    if (button->count == 0 || !InSameRead(button->time, eventTime)) return FALSE;
    button->count--;
    return TRUE;
}

/* PostRawMouseInput's RAWMOUSE is the class driver's record, field for field. */
static VOID TakeRecord(const EXPOINTER_RECORD *record, DWORD eventTime, EXRAW_POINTER_DELIVERY deliver, PVOID context)
{
    const EXPOINTER_INPUT *input = &record->Input;
    RAWMOUSE mouse;

    if (record->Kind != EXPOINTER_INPUT_SEEN) {         /* the packet the driver could not see */
        g_unseenCame = TRUE;
        g_unseenMouse = record->Mouse;
        g_unseenTime = record->Time;
        g_miceNotSeenYet &= ~(1UL << (record->Mouse & (EXPOINTER_MICE - 1)));
        return;
    }
    if (eventTime - record->Time > STALE_MILLISECONDS || (input->Flags & MOUSE_ATTRIBUTES_CHANGED_)) return;
    ExRawZero(&mouse, sizeof(mouse));
    mouse.usFlags = input->Flags;
    mouse.usButtonFlags = input->ButtonFlags;
    mouse.usButtonData = input->ButtonData;
    mouse.ulRawButtons = input->RawButtons;
    mouse.lLastX = input->LastX;
    mouse.lLastY = input->LastY;
    mouse.ulExtraInformation = input->ExtraInformation;
    deliver(context, DeviceOfMouse(record->Mouse), &mouse);
    Announce(&mouse, eventTime);
}

/* An event of a real mouse: every record due at it goes to `deliver`, in the
   order the mice sent them. TRUE: the event's raw input is complete with that.
   FALSE: the caller rebuilds this event's record from the hook's data; *device
   is the mouse it is from, as far as that can be told. */
BOOL ExRawPointerDeliver(DWORD eventTime, USHORT buttonFlag, EXRAW_POINTER_DELIVERY deliver, PVOID context, HANDLE *device)
{
    struct { EXPOINTER_ANSWER answer; EXPOINTER_RECORD more[RECORDS_AT_ONCE - 1]; } buffer;
    ULONG returned, index;

    *device = PrimaryMouse();
    if (g_driver == NULL) return FALSE;
    do {
        EXPOINTER_READ_REQUEST request = { g_position };
        if (!Ask(IOCTL_EXPOINTER_READ, &request, sizeof(request), &buffer, sizeof(buffer), &returned)) return FALSE;
        for (index = 0; index < buffer.answer.Count; index++) {
            const EXPOINTER_RECORD *record = &buffer.answer.Records[index];
            if ((LONG)(record->Time - eventTime) > 0) break;            /* a later event's */
            TakeRecord(record, eventTime, deliver, context);
        }
        g_position = buffer.answer.Position - buffer.answer.Count + index;
    } while (index == RECORDS_AT_ONCE);

    if (WasAnnounced(buttonFlag, eventTime)) return TRUE;
    if (g_unseenCame && InSameRead(g_unseenTime, eventTime)) {
        *device = DeviceOfMouse(g_unseenMouse);
        return FALSE;
    }
    if (g_miceNotSeenYet != 0) {
        for (index = 0; !(g_miceNotSeenYet & (1UL << index)); index++) { }
        *device = DeviceOfMouse(index);
        return FALSE;
    }
    return g_miceUnwatched == 0;
}
