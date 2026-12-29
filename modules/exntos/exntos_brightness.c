/*============================================================================
 * exntos_brightness.c -- the brightness of a notebook's panel: Windows XP's
 *                        device \\.\LCD and its three control codes.
 *
 * WHY
 * ---
 * Since Service Pack 1, Windows XP lets a program see and set how bright the
 * panel of a notebook is, for work on mains power and on battery power:
 *
 *     CreateFile("\\\\.\\LCD", ...), then DeviceIoControl with
 *     IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS   the levels the panel has,
 *                                              one byte for each
 *     IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS     a DISPLAY_BRIGHTNESS: which
 *                                              power the machine runs on, and
 *                                              the level for each of the two
 *     IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS       the same structure: sets one of
 *                                              the levels, or both
 *
 * Windows 2000 has neither the device nor the codes.
 *
 * WHAT WINDOWS XP DOES (videoprt.sys 5.1.2600.5512, read with its symbols)
 * ------------------------------------------------------------------------
 * The panel is a child of the display adapter: the video port asks the
 * adapter's ACPI methods which displays it has (_DOD), the miniport reports
 * them, and the one with the identifier 110h, ACPI's for a built-in flat
 * panel, is the panel. The firmware sets its brightness: the video port calls
 * the methods of the panel's ACPI device,
 *     _BCL    the list of its levels: the one the maker recommends for mains
 *             power, the one for battery power, then every level there is
 *     _BCM    sets the level it is given.
 * The level for each kind of power is kept in the registry (the key Backlight:
 * NewAPISupported, ACBacklightLevel, DCBacklightLevel). The first question for
 * the levels puts the maker's recommendations there. From then on Windows sets
 * the panel to the level that belongs to the power the machine runs on when
 *     the panel's device starts,
 *     it is turned on again (after the screen was off, or a sleep state),
 *     the kernel says that the power has changed (\Callback\PowerState).
 *
 * ON WINDOWS 2000
 * ---------------
 * Everything it takes is there: Windows 2000's video port asks _DOD and makes
 * the child devices too, its acpi.sys calls the methods of a device's ACPI
 * object for whoever sends the request to the device, and its kernel reports
 * every change of the power through the same callback object. Only the video
 * port does nothing with a panel's brightness. That part is this file.
 *
 *   The panel's coming and going. The Plug and Play and power requests of the
 *   display adapters and their children go to two routines of videoprt.sys,
 *   which VideoPortInitialize puts into the miniport's driver object. For
 *   every miniport loaded, the call of that routine leads through this file
 *   (InitializeDisplayMiniport), which puts its own two routines in their
 *   place, in memory. They hand every request on to Windows 2000's, and look
 *   at three kinds of a panel's: it starts, it goes, it is turned on.
 *
 *   The device. \\.\LCD is a device of ExNtos.sys's own. On Windows XP the
 *   name leads to the panel's device, or to the first monitor's on a machine
 *   without a panel; but the three codes are all that a program may send to a
 *   display's device there: any other is refused (ERROR_ACCESS_DENIED), here
 *   too.
 *
 * WHAT IS DIFFERENT
 * -----------------
 *   - Before a program has asked for the levels for the first time, Windows XP
 *     sets the panel to the maker's recommendation whenever the power changes.
 *     Here the panel is left to the firmware, as on Windows 2000, until a
 *     program has used one of the codes. A machine on which none ever does
 *     goes on exactly as it did.
 *   - Windows XP ends requests that failed -- no panel, a buffer too small --
 *     with a Win32 error number in the place of a status, which the kernel
 *     takes for a success with nothing returned. Here the program gets the
 *     error. Only the question for the levels on a machine without a panel
 *     succeeds, as on Windows XP, with no level: a program that looks at what
 *     came back sees that there is nothing to set.
 *   - Windows XP answers the other two codes only once the levels have been
 *     asked for since the start. Here they work at once.
 *
 * LOCKS
 * -----
 *   g_panel.Lock (a mutex)     everything in g_panel, and the methods of the
 *                              panel while they run: a panel that goes waits
 *                              for them. Taken at PASSIVE_LEVEL only.
 *============================================================================*/
#include "exntos.h"
#include "exntos_brightness.h"

__declspec(dllimport) PVOID    __stdcall IoGetAttachedDeviceReference(PVOID deviceObject);
__declspec(dllimport) NTSTATUS __stdcall IoCreateSymbolicLink(UNICODE_STRING *symbolicLinkName, UNICODE_STRING *deviceName);
__declspec(dllimport) NTSTATUS __stdcall IoDeleteSymbolicLink(UNICODE_STRING *symbolicLinkName);
ULONG __stdcall ExnVideoPortGetAssociatedDeviceID(PVOID deviceObject);          /* exntos_videoprt.c */

/*----------------------------------------------------------------------------
 * The codes and their structure (ntddvdeo.h).
 *--------------------------------------------------------------------------*/
#define IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS  0x00230494UL
#define IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS    0x00230498UL
#define IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS      0x0023049CUL

#define DISPLAYPOLICY_AC                1       /* the level for mains power          */
#define DISPLAYPOLICY_DC                2       /* the level for battery power        */
typedef struct _DISPLAY_BRIGHTNESS {
    UCHAR ucDisplayPolicy;                      /* asked: the one in force; set: which of the two are given */
    UCHAR ucACBrightness;
    UCHAR ucDCBrightness;
} DISPLAY_BRIGHTNESS;
typedef char AssertDisplayBrightnessSize[sizeof(DISPLAY_BRIGHTNESS) == 3 ? 1 : -1];

#define SUPPORTED_LEVELS_BYTES          0x100u  /* the buffer Windows XP wants for the levels */

/*----------------------------------------------------------------------------
 * The names.
 *--------------------------------------------------------------------------*/
static const WCHAR kPanelDeviceName[] = L"\\Device\\ExWrapperLcd";
static const WCHAR kPanelLinkName[]   = L"\\DosDevices\\LCD";
static const WCHAR kBacklightKey[]    = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Backlight";
static const WCHAR kLevelsAreUsed[]   = L"NewAPISupported";

/* ACPI's identifier of a built-in flat panel, the first of its kind. */
#define PANEL_IDENTIFIER                0x00000110UL

/*----------------------------------------------------------------------------
 * The Plug and Play and power requests looked at (wdm.h).
 *--------------------------------------------------------------------------*/
#define IRP_MN_START_DEVICE             0x00    /* of IRP_MJ_PNP                 */
#define IRP_MN_SURPRISE_REMOVAL         0x17
#define IRP_MN_SET_POWER                0x02    /* of IRP_MJ_POWER               */
#define STACK_POWER_TYPE                0x08    /* Parameters.Power.Type ...     */
#define STACK_POWER_STATE               0x0C    /* ... and State                 */
#define DEVICE_POWER_STATE_TYPE         1       /* POWER_STATE_TYPE              */
#define POWER_DEVICE_D0                 1       /* DEVICE_POWER_STATE: turned on */

/*----------------------------------------------------------------------------
 * A device's ACPI methods (acpiioct.h).
 *--------------------------------------------------------------------------*/
#define IOCTL_ACPI_EVAL_METHOD          0x0032C004UL
#define ACPI_METHOD(a, b, c, d)         ((ULONG)(a) | (ULONG)(b) << 8 | (ULONG)(c) << 16 | (ULONG)(d) << 24)
#define METHOD_LIST_LEVELS              ACPI_METHOD('_', 'B', 'C', 'L')
#define METHOD_SET_LEVEL                ACPI_METHOD('_', 'B', 'C', 'M')
#define ACPI_INPUT_SIGNATURE            0x42696541UL    /* 'AeiB': a method without arguments */
#define ACPI_INPUT_COMPLEX_SIGNATURE    0x43696541UL    /* 'AeiC': a method with arguments    */
#define ACPI_OUTPUT_SIGNATURE           0x426F6541UL    /* 'AeoB'                             */
#define ACPI_ARGUMENT_INTEGER           0
#define STATUS_ACPI_INVALID_DATA        ((NTSTATUS)0xC014000FL)

typedef struct _ACPI_EVAL_INPUT_BUFFER {
    ULONG Signature;
    ULONG MethodName;
} ACPI_EVAL_INPUT_BUFFER;

typedef struct _ACPI_METHOD_ARGUMENT {
    USHORT Type;
    USHORT DataLength;
    union { ULONG Argument; UCHAR Data[4]; } Value;     /* DataLength bytes, at least four */
} ACPI_METHOD_ARGUMENT;
#define ACPI_ARGUMENT_HEADER_BYTES      4u

typedef struct _ACPI_EVAL_ONE_INTEGER {                 /* ACPI_EVAL_INPUT_BUFFER_COMPLEX, one argument */
    ULONG                Signature;
    ULONG                MethodName;
    ULONG                ArgumentBytes;
    ULONG                ArgumentCount;
    ACPI_METHOD_ARGUMENT Argument;
} ACPI_EVAL_ONE_INTEGER;
typedef char AssertOneIntegerSize[sizeof(ACPI_EVAL_ONE_INTEGER) == 0x18 ? 1 : -1];

typedef struct _ACPI_EVAL_OUTPUT_BUFFER {
    ULONG                Signature;
    ULONG                Length;
    ULONG                Count;
    ACPI_METHOD_ARGUMENT Argument[1];
} ACPI_EVAL_OUTPUT_BUFFER;
#define ACPI_OUTPUT_HEADER_BYTES        12u

#define LEVEL_ANSWER_BYTES              0x50u           /* tried first; doubled while it is too small */
#define LEVEL_ANSWER_BYTES_LIMIT        0x1000u
#define RECOMMENDED_LEVELS              2u              /* what stands before the levels in _BCL's list */
#define BRIGHTNESS_POOL_TAG             0x6250784EUL    /* "NxPb"                                       */

/*----------------------------------------------------------------------------
 * The panel.
 *--------------------------------------------------------------------------*/
typedef enum _POWER_SOURCE { MAINS_POWER, BATTERY_POWER, POWER_SOURCES } POWER_SOURCE;

static const WCHAR *const kLevelValueNames[POWER_SOURCES] = { L"ACBacklightLevel", L"DCBacklightLevel" };

static struct {
    KMUTEX  Lock;
    PVOID   Device;                         /* the panel's physical device object, or NULL             */
    BOOLEAN IsRegistryRead;
    BOOLEAN AreLevelsUsed;                  /* a program has asked for levels, now or in an earlier run */
    BOOLEAN IsLevelKnown[POWER_SOURCES];
    UCHAR   Level[POWER_SOURCES];           /* the level for each kind of power                        */
} g_panel;

static PVOID         g_lcdDevice;                       /* \\.\LCD                                     */
static volatile LONG g_powerSource = MAINS_POWER;       /* a POWER_SOURCE, as the kernel reported it   */

static void LockPanel(void)   { KeWaitForSingleObject(&g_panel.Lock, EXECUTIVE_WAIT_REASON, KERNEL_MODE, FALSE, NULL); }
static void UnlockPanel(void) { KeReleaseMutex(&g_panel.Lock, FALSE); }

/*----------------------------------------------------------------------------
 * The panel's two methods. The request goes to the top of the panel's device
 * stack; acpi.sys has a device of its own there and answers it.
 *--------------------------------------------------------------------------*/
static NTSTATUS CallPanelMethod(const void *input, ULONG inputBytes, PVOID output, ULONG outputBytes, ULONG *returnedBytes)
{
    PVOID top = IoGetAttachedDeviceReference(g_panel.Device);
    NTSTATUS status = ExnSendDeviceControl(top, IOCTL_ACPI_EVAL_METHOD, input, inputBytes, output, outputBytes, returnedBytes);
    ObfDereferenceObject(top);
    return status;
}

static NTSTATUS SetPanelLevel(UCHAR level)
{
    ACPI_EVAL_ONE_INTEGER input;
    input.Signature = ACPI_INPUT_COMPLEX_SIGNATURE;
    input.MethodName = METHOD_SET_LEVEL;
    input.ArgumentBytes = sizeof(input.Argument);
    input.ArgumentCount = 1;
    input.Argument.Type = ACPI_ARGUMENT_INTEGER;
    input.Argument.DataLength = sizeof(ULONG);
    input.Argument.Value.Argument = level;
    return CallPanelMethod(&input, sizeof(input), NULL, 0, NULL);
}

/* The integers in a method's answer, one byte of each -- a level is a percent
   number --; FALSE when the answer is not a list of integers. */
static BOOLEAN ReadLevels(const ACPI_EVAL_OUTPUT_BUFFER *answer, ULONG answerBytes, UCHAR *levels, ULONG capacity, ULONG *count)
{
    const UCHAR *next = (const UCHAR *)answer->Argument, *end = (const UCHAR *)answer + answerBytes;
    ULONG index;
    if (answerBytes < ACPI_OUTPUT_HEADER_BYTES || answer->Signature != ACPI_OUTPUT_SIGNATURE) return FALSE;
    for (index = 0; index < answer->Count; index++) {
        const ACPI_METHOD_ARGUMENT *argument = (const ACPI_METHOD_ARGUMENT *)next;
        ULONG dataBytes;
        if (index == capacity) break;
        if ((ULONG)(end - next) < sizeof(*argument) || argument->Type != ACPI_ARGUMENT_INTEGER) return FALSE;
        levels[index] = (UCHAR)argument->Value.Argument;
        dataBytes = argument->DataLength < sizeof(ULONG) ? sizeof(ULONG) : argument->DataLength;
        if ((ULONG)(end - next) < ACPI_ARGUMENT_HEADER_BYTES + dataBytes) return FALSE;
        next += ACPI_ARGUMENT_HEADER_BYTES + dataBytes;
    }
    *count = index;
    return TRUE;
}

/* The maker's recommendation for each kind of power, and the panel's levels
   (SUPPORTED_LEVELS_BYTES of room). */
static NTSTATUS ListPanelLevels(UCHAR recommended[POWER_SOURCES], UCHAR *supported, ULONG *supportedCount)
{
    static const ACPI_EVAL_INPUT_BUFFER input = { ACPI_INPUT_SIGNATURE, METHOD_LIST_LEVELS };
    UCHAR levels[RECOMMENDED_LEVELS + SUPPORTED_LEVELS_BYTES];
    ACPI_EVAL_OUTPUT_BUFFER *answer;
    ULONG answerBytes, returnedBytes, count = 0;
    NTSTATUS status = STATUS_ACPI_INVALID_DATA;

    for (answerBytes = LEVEL_ANSWER_BYTES; answerBytes <= LEVEL_ANSWER_BYTES_LIMIT; answerBytes *= 2) {
        answer = (ACPI_EVAL_OUTPUT_BUFFER *)ExAllocatePoolWithTag(PAGED_POOL, answerBytes, BRIGHTNESS_POOL_TAG);
        if (answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        memset(answer, 0, answerBytes);
        status = CallPanelMethod(&input, sizeof(input), answer, answerBytes, &returnedBytes);
        if (NT_SUCCESS(status) && (!ReadLevels(answer, returnedBytes, levels, sizeof(levels), &count) || count < RECOMMENDED_LEVELS))
            status = STATUS_ACPI_INVALID_DATA;
        ExFreePool(answer);
        if (status != STATUS_BUFFER_OVERFLOW) break;
    }
    if (status == STATUS_BUFFER_OVERFLOW) status = STATUS_ACPI_INVALID_DATA;
    if (!NT_SUCCESS(status)) return status;
    recommended[MAINS_POWER] = levels[0];
    recommended[BATTERY_POWER] = levels[1];
    *supportedCount = count - RECOMMENDED_LEVELS;
    memcpy(supported, levels + RECOMMENDED_LEVELS, *supportedCount);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The levels in the registry, Windows XP's key and values.
 *--------------------------------------------------------------------------*/
static void ReadStoredLevels(void)
{
    ULONG areUsed = 0, level, source;
    HANDLE key;

    if (g_panel.IsRegistryRead) return;
    g_panel.IsRegistryRead = TRUE;
    if (!NT_SUCCESS(ExnOpenKey(&key, kBacklightKey, KEY_QUERY_VALUE_ACCESS))) return;
    if (ExnReadDword(key, kLevelsAreUsed, &areUsed)) g_panel.AreLevelsUsed = areUsed != 0;
    for (source = 0; source < POWER_SOURCES; source++) {
        if (!ExnReadDword(key, kLevelValueNames[source], &level)) continue;
        g_panel.Level[source] = (UCHAR)level;
        g_panel.IsLevelKnown[source] = TRUE;
    }
    ZwClose(key);
}

static void WriteDword(HANDLE key, const WCHAR *valueName, ULONG value)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, valueName);
    ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, &value, sizeof(value));
}

/* A level that cannot be kept is in force all the same, until the restart. */
static void StoreLevels(void)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    ULONG source;
    HANDLE key;

    RtlInitUnicodeString(&name, kBacklightKey);
    ExnInitializeAttributes(&attributes, &name, NULL);
    if (!NT_SUCCESS(ZwCreateKey(&key, KEY_SET_VALUE_ACCESS, &attributes, 0, NULL, 0, NULL))) return;
    WriteDword(key, kLevelsAreUsed, 1);
    for (source = 0; source < POWER_SOURCES; source++)
        if (g_panel.IsLevelKnown[source]) WriteDword(key, kLevelValueNames[source], g_panel.Level[source]);
    ZwClose(key);
}

/*----------------------------------------------------------------------------
 * The panel at the level that belongs to the machine's power.
 *--------------------------------------------------------------------------*/
static void ApplyLevel(void)
{
    LONG source = g_powerSource;
    if (g_panel.Device != NULL && g_panel.AreLevelsUsed && g_panel.IsLevelKnown[source]) SetPanelLevel(g_panel.Level[source]);
}

static void PanelStarted(PVOID deviceObject)
{
    LockPanel();
    g_panel.Device = deviceObject;
    ReadStoredLevels();
    ApplyLevel();
    UnlockPanel();
}

static void PanelTurnedOn(PVOID deviceObject)
{
    LockPanel();
    if (g_panel.Device == deviceObject) ApplyLevel();
    UnlockPanel();
}

static void PanelGone(PVOID deviceObject)
{
    LockPanel();
    if (g_panel.Device == deviceObject) g_panel.Device = NULL;
    UnlockPanel();
}

/* The kernel reports a change of the power at an IRQL that may be too high to
   wait for the panel: a worker thread does the rest. One work item is enough,
   whatever the number of changes: it looks at the power when it runs. */
static WORK_QUEUE_ITEM g_powerWorkItem;
static volatile LONG   g_isPowerWorkQueued;

static void __stdcall FollowPowerSource(PVOID parameter)
{
    (void)parameter;
    InterlockedExchange(&g_isPowerWorkQueued, FALSE);   /* a change from now on queues the item anew */
    LockPanel();
    ApplyLevel();
    UnlockPanel();
}

#define POWER_SOURCE_CHANGED            1UL             /* PO_CB_AC_STATUS; the other argument: on mains power */

static void __stdcall PowerStateReported(PVOID context, PVOID what, PVOID value)
{
    (void)context;
    if ((ULONG_PTR)what != POWER_SOURCE_CHANGED) return;
    InterlockedExchange(&g_powerSource, value != NULL ? MAINS_POWER : BATTERY_POWER);
    if (InterlockedExchange(&g_isPowerWorkQueued, TRUE) != FALSE) return;
    g_powerWorkItem.WorkerRoutine = FollowPowerSource;
    g_powerWorkItem.Parameter = NULL;
    g_powerWorkItem.List.Flink = NULL;
    ExQueueWorkItem(&g_powerWorkItem, DELAYED_WORK_QUEUE);
}

/* Once, with the first display miniport: before the kernel reports the power
   for the first time, which it does when win32k.sys is there. */
static void ListenForPowerSource(void)
{
    static volatile LONG isListening;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    PVOID callback;

    if (InterlockedExchange(&isListening, TRUE) != FALSE) return;
    RtlInitUnicodeString(&name, L"\\Callback\\PowerState");
    ExnInitializeAttributes(&attributes, &name, NULL);
    if (!NT_SUCCESS(ExCreateCallback(&callback, &attributes, FALSE, TRUE))) return;
    ExRegisterCallback(callback, PowerStateReported, NULL);     /* until the restart, like the routines below */
    ObfDereferenceObject(callback);
}

/*----------------------------------------------------------------------------
 * The three codes. Each answers with the bytes returned.
 *--------------------------------------------------------------------------*/
static NTSTATUS QuerySupportedLevels(UCHAR *levels, ULONG capacity, ULONG *returnedBytes)
{
    UCHAR recommended[POWER_SOURCES];
    NTSTATUS status;
    ULONG source;

    if (capacity < SUPPORTED_LEVELS_BYTES) return STATUS_BUFFER_TOO_SMALL;
    if (g_panel.Device == NULL) return STATUS_SUCCESS;          /* no panel: no level */
    status = ListPanelLevels(recommended, levels, returnedBytes);
    if (!NT_SUCCESS(status)) return status;
    if (!g_panel.AreLevelsUsed || !g_panel.IsLevelKnown[MAINS_POWER] || !g_panel.IsLevelKnown[BATTERY_POWER]) {
        for (source = 0; source < POWER_SOURCES; source++) {
            if (g_panel.IsLevelKnown[source]) continue;         /* a program has set this one already */
            g_panel.Level[source] = recommended[source];
            g_panel.IsLevelKnown[source] = TRUE;
        }
        g_panel.AreLevelsUsed = TRUE;
        StoreLevels();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS QueryLevels(DISPLAY_BRIGHTNESS *brightness, ULONG capacity, ULONG *returnedBytes)
{
    UCHAR recommended[POWER_SOURCES], supported[SUPPORTED_LEVELS_BYTES];
    BOOLEAN areAllKnown = g_panel.IsLevelKnown[MAINS_POWER] && g_panel.IsLevelKnown[BATTERY_POWER];
    ULONG supportedCount;

    if (capacity < sizeof(*brightness)) return STATUS_BUFFER_TOO_SMALL;
    if (g_panel.Device == NULL) return STATUS_INVALID_PARAMETER;
    if (!areAllKnown && !NT_SUCCESS(ListPanelLevels(recommended, supported, &supportedCount))) return STATUS_INVALID_PARAMETER;
    brightness->ucDisplayPolicy = g_powerSource == MAINS_POWER ? DISPLAYPOLICY_AC : DISPLAYPOLICY_DC;
    brightness->ucACBrightness = g_panel.IsLevelKnown[MAINS_POWER] ? g_panel.Level[MAINS_POWER] : recommended[MAINS_POWER];
    brightness->ucDCBrightness = g_panel.IsLevelKnown[BATTERY_POWER] ? g_panel.Level[BATTERY_POWER] : recommended[BATTERY_POWER];
    *returnedBytes = sizeof(*brightness);
    return STATUS_SUCCESS;
}

static NTSTATUS SetLevels(const DISPLAY_BRIGHTNESS *brightness, ULONG length)
{
    BOOLEAN isGiven[POWER_SOURCES];
    UCHAR level[POWER_SOURCES];
    LONG current = g_powerSource;
    ULONG source;

    if (length < sizeof(*brightness)) return STATUS_BUFFER_TOO_SMALL;
    if (g_panel.Device == NULL) return STATUS_INVALID_PARAMETER;
    isGiven[MAINS_POWER] = (brightness->ucDisplayPolicy & DISPLAYPOLICY_AC) != 0;
    isGiven[BATTERY_POWER] = (brightness->ucDisplayPolicy & DISPLAYPOLICY_DC) != 0;
    level[MAINS_POWER] = brightness->ucACBrightness;
    level[BATTERY_POWER] = brightness->ucDCBrightness;
    if (!isGiven[MAINS_POWER] && !isGiven[BATTERY_POWER]) return STATUS_SUCCESS;        /* nothing to do */
    if (isGiven[current] && !NT_SUCCESS(SetPanelLevel(level[current]))) return STATUS_INVALID_PARAMETER;
    for (source = 0; source < POWER_SOURCES; source++) {
        if (!isGiven[source]) continue;
        g_panel.Level[source] = level[source];
        g_panel.IsLevelKnown[source] = TRUE;
    }
    g_panel.AreLevelsUsed = TRUE;
    StoreLevels();
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * \\.\LCD.
 *--------------------------------------------------------------------------*/
BOOLEAN ExnIsPanelDevice(PVOID deviceObject) { return g_lcdDevice != NULL && deviceObject == g_lcdDevice; }

NTSTATUS ExnPanelDeviceRequest(PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    PVOID buffer = *(PVOID *)((UCHAR *)irp + IRP_SYSTEM_BUFFER);
    ULONG inputLength, outputLength, returnedBytes = 0;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    switch (stack[STACK_MAJOR_FUNCTION]) {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLEANUP:
    case IRP_MJ_CLOSE:
        status = STATUS_SUCCESS;
        break;
    case IRP_MJ_DEVICE_CONTROL:
        inputLength = *(const ULONG *)(stack + STACK_INPUT_BUFFER_LENGTH);
        outputLength = *(const ULONG *)(stack + STACK_OUTPUT_BUFFER_LENGTH);
        LockPanel();
        ReadStoredLevels();
        switch (*(const ULONG *)(stack + STACK_IO_CONTROL_CODE)) {
        case IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS:
            status = QuerySupportedLevels((UCHAR *)buffer, outputLength, &returnedBytes);
            break;
        case IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS:
            status = QueryLevels((DISPLAY_BRIGHTNESS *)buffer, outputLength, &returnedBytes);
            break;
        case IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS:
            status = SetLevels((const DISPLAY_BRIGHTNESS *)buffer, inputLength);
            break;
        default:
            status = STATUS_ACCESS_DENIED;
            break;
        }
        UnlockPanel();
        break;
    }
    *(NTSTATUS *)((UCHAR *)irp + IRP_IO_STATUS_STATUS) = status;
    *(ULONG *)((UCHAR *)irp + IRP_IO_STATUS_INFORMATION) = NT_SUCCESS(status) ? returnedBytes : 0;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

void ExnStartPanelDevice(PVOID driverObject)
{
    UNICODE_STRING deviceName, linkName;

    KeInitializeMutex(&g_panel.Lock, 0);
    RtlInitUnicodeString(&deviceName, kPanelDeviceName);
    RtlInitUnicodeString(&linkName, kPanelLinkName);
    if (!NT_SUCCESS(IoCreateDevice(driverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_lcdDevice))) {
        g_lcdDevice = NULL;
        return;
    }
    if (!NT_SUCCESS(IoCreateSymbolicLink(&linkName, &deviceName))) ExnStopPanelDevice();
}

void ExnStopPanelDevice(void)
{
    UNICODE_STRING linkName;
    if (g_lcdDevice == NULL) return;
    RtlInitUnicodeString(&linkName, kPanelLinkName);
    IoDeleteSymbolicLink(&linkName);
    IoDeleteDevice(g_lcdDevice);
    g_lcdDevice = NULL;
}

/*----------------------------------------------------------------------------
 * The Plug and Play and power requests of the display adapters' devices.
 *--------------------------------------------------------------------------*/
static DRIVER_DISPATCH volatile g_windowsPlugAndPlay;       /* videoprt.sys's routines, the same for */
static DRIVER_DISPATCH volatile g_windowsPower;             /* every miniport                        */

static BOOLEAN IsPanel(PVOID deviceObject) { return ExnVideoPortGetAssociatedDeviceID(deviceObject) == PANEL_IDENTIFIER; }

static NTSTATUS __stdcall DispatchPlugAndPlay(PVOID deviceObject, PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);
    UCHAR minorFunction = stack[STACK_MINOR_FUNCTION];
    NTSTATUS status;

    /* Before the request is handed on: afterwards the device may be gone. */
    if ((minorFunction == IRP_MN_REMOVE_DEVICE || minorFunction == IRP_MN_SURPRISE_REMOVAL) && IsPanel(deviceObject))
        PanelGone(deviceObject);
    status = g_windowsPlugAndPlay(deviceObject, irp);
    if (minorFunction == IRP_MN_START_DEVICE && NT_SUCCESS(status) && IsPanel(deviceObject)) PanelStarted(deviceObject);
    return status;
}

static NTSTATUS __stdcall DispatchPower(PVOID deviceObject, PVOID irp)
{
    const UCHAR *stack = *(const UCHAR **)((UCHAR *)irp + IRP_CURRENT_STACK_LOCATION);

    /* The level first, then the miniport is told, as on Windows XP: the panel
       lights up as bright as it is to be. */
    if (stack[STACK_MINOR_FUNCTION] == IRP_MN_SET_POWER && *(const ULONG *)(stack + STACK_POWER_TYPE) == DEVICE_POWER_STATE_TYPE &&
        *(const ULONG *)(stack + STACK_POWER_STATE) == POWER_DEVICE_D0 && KeGetCurrentIrql() == PASSIVE_IRQL && IsPanel(deviceObject))
        PanelTurnedOn(deviceObject);
    return g_windowsPower(deviceObject, irp);
}

/* videoprt.sys has just filled the driver object of a display miniport. */
void ExnWatchDisplayMiniport(PVOID driverObject)
{
    DRIVER_DISPATCH volatile *entries = (DRIVER_DISPATCH volatile *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION);
    DRIVER_DISPATCH plugAndPlay = entries[IRP_MJ_PNP], power = entries[IRP_MJ_POWER];

    if (!ExnVideoPortLayoutKnown()) return;
    if (g_windowsPlugAndPlay == NULL) {
        g_windowsPlugAndPlay = plugAndPlay;
        g_windowsPower = power;
    }
    if (plugAndPlay != g_windowsPlugAndPlay || power != g_windowsPower) return;     /* not videoprt.sys's, or here already */
    ListenForPowerSource();
    InterlockedExchange((LONG volatile *)&entries[IRP_MJ_PNP], (LONG)(ULONG_PTR)DispatchPlugAndPlay);
    InterlockedExchange((LONG volatile *)&entries[IRP_MJ_POWER], (LONG)(ULONG_PTR)DispatchPower);
}

/* VideoPortInitialize, as a miniport built for Windows 2000 calls it; one
   built for Windows XP calls exntos_dualview.c's. */
typedef ULONG (__stdcall *VIDEO_PORT_INITIALIZE)(PVOID driverObject, PVOID registryPath, PVOID hwInitializationData, PVOID hwContext);
static VIDEO_PORT_INITIALIZE g_windowsInitialize;

static ULONG __stdcall InitializeDisplayMiniport(PVOID driverObject, PVOID registryPath, PVOID hwInitializationData, PVOID hwContext)
{
    ULONG status = g_windowsInitialize(driverObject, registryPath, hwInitializationData, hwContext);
    if (status == 0) ExnWatchDisplayMiniport(driverObject);
    return status;
}

void ExnLearnDisplayMiniports(PVOID videoPortInitialize) { g_windowsInitialize = (VIDEO_PORT_INITIALIZE)videoPortInitialize; }

ULONG ExnBindDisplayMiniport(PVOID imageBase, ULONG imageSize)
{
    EXN_IMPORT_BINDING binding;
    if (g_windowsInitialize == NULL || !ExnVideoPortLayoutKnown()) return 0;
    binding.WindowsRoutine = (PVOID)g_windowsInitialize;
    binding.XpRoutine = (PVOID)InitializeDisplayMiniport;
    return ExnReplaceImports(imageBase, imageSize, &binding, 1);
}
