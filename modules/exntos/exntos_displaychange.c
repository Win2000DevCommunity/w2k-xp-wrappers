/*============================================================================
 * exntos_displaychange.c -- what Windows XP's win32k.sys adds to a change of
 *                           the desktop's displays for adapters with
 *                           DualView, in Windows 2000's win32k.sys.
 *
 * WHY
 * ---
 * The displays of an adapter with DualView (exntos_dualview.c) are one piece
 * of hardware: one graphics processor and one video memory, which the
 * miniport divides according to the displays in use. When a change of the
 * desktop adds one of them or takes one away, Windows XP's win32k.sys
 * therefore changes all of them together:
 *
 *   1. it tells the miniport, for each of them, whether it will be part of
 *      the desktop (CheckAndNotifyDualView: IOCTL_VIDEO_SWITCH_DUALVIEW);
 *   2. it reads their lists of modes again, which depend on the division
 *      (DrvBuildDevmodeList);
 *   3. it turns all of them off (DrvDisableMDEV);
 *   4. it sets up anew each that is to be shown, even when its mode stays
 *      the same (hCreateHDEV);
 *   5. and it turns the former ones on again when the change fails
 *      (DrvEnableMDEV).
 *
 * Windows 2000's win32k.sys changes one display after the other, as if each
 * were hardware of its own: one whose mode stays keeps running on memory
 * that is being given to the other, and one is set up while the other still
 * draws with the same processor.
 *
 * HOW
 * ---
 * Windows 2000's win32k.sys has steps 2 to 5 for a single display, and it
 * reads the registry where Windows XP's does more. Two of its imports are
 * bound to this file in memory when it is loaded (exntos_imports.c); neither
 * is called while anything is drawn.
 *
 *   RtlQueryRegistryValues
 *     - of GraphicsDrivers\TemporarySettingChanges: a change begins
 *       (DrvChangeDisplaySettings). The thread holds win32k.sys's lock of
 *       all such changes until it is over.
 *     - of Attach.PrimaryDevice and Attach.ToDesktop in a display's key: the
 *       change has come to that display (DrvCreateMDEV). The former desktop
 *       takes no more drawing. At an adapter's first display, steps 1 to 3
 *       are made (ExnDualViewDisplayAsked).
 *   ZwQueryValueKey
 *     - of CapabilityOverride in a display's key, right before the display
 *       is set up: a set of the driver's capabilities to leave unused, in
 *       its lowest bits. win32k.sys keeps the value with the display and
 *       sets the display up anew when it reads another one. The bits
 *       nothing looks at get the number of times the adapter has been
 *       divided anew: that is step 4.
 *
 * Steps 2, 3 and 5 are win32k.sys's own routines. They are found from the
 * place of the query on, by following win32k.sys's code
 * (LearnDisplayRoutines); all offsets come from that code too. In a
 * win32k.sys that is not recognized, steps 1 and 4 are still made.
 *
 * A DISPLAY THAT IS OFF
 * ---------------------
 * Windows 2000 paints a display that leaves the desktop black and turns it
 * off when the change is done. By then its hardware belongs to the other
 * display. So, from the moment step 3 has turned a display off, the two
 * calls of its display driver that would do this end here (SilenceDriver):
 * DrvBitBlt to its screen, and DrvAssertMode when it is off already. Once it
 * is turned on again, everything reaches the driver as before.
 *
 * A CHANGE THAT FAILS
 * -------------------
 * Step 5 is due when win32k.sys has given up and has left all its locks:
 * a kernel APC queued to the thread at the beginning is delivered exactly
 * then (the locks are critical regions, which hold it back). A display that
 * was turned off and is still open as often as before belongs to a desktop
 * that has stayed; it is turned on again, after the miniport has been told of
 * the former division. (Windows XP does not tell it, and leaves the former
 * displays in a state in which nothing can be drawn on them.) A program that
 * made the change gets DISP_CHANGE_RESTART on both systems.
 *
 * TERMINAL SERVICES
 * -----------------
 * Every session has a win32k.sys of its own, at the same address. The
 * console's is the first to be loaded and the only one that drives display
 * adapters; no other is bound (ExnBindWindowManager).
 *
 * LOCKS
 * -----
 * g_change and what it leads to are used under win32k.sys's lock of all
 * changes (ghsemShareDevLock). Everything here runs at PASSIVE_LEVEL.
 *============================================================================*/
#include "exntos.h"

#define DISPLAY_CHANGE_POOL_TAG         0x63447845UL    /* "ExDc" (shown reversed in pool dumps)     */

#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#endif

/*----------------------------------------------------------------------------
 * Windows 2000's win32k.sys (the names are those of Windows XP's symbols).
 *--------------------------------------------------------------------------*/
/* A PDEV is one display set up with its driver. These offsets are part of
   the instructions looked for below; the others are read from them. */
#define PDEV_NEXT                       0x10
#define PDEV_OPEN_COUNT                 0x18            /* desktops and device contexts by name      */
#define PDEV_FLAGS                      0x20
#define PDEV_IS_OFF                     0x00000400UL
#define SURFACE_SURFOBJ                 0x10            /* the display driver's part of a surface    */
#define SURFOBJ_DRIVER_INSTANCE         0x08            /* SURFOBJ.dhpdev (winddi.h)                 */
/* The display driver's functions, a table in the PDEV (winddi.h's INDEX_...). */
#define INDEX_DISABLE_PDEV              2               /* DrvDisablePDEV: the instance ends         */
#define INDEX_ASSERT_MODE               5               /* DrvAssertMode: on or off                  */
#define INDEX_BIT_BLT                   18              /* DrvBitBlt                                 */

typedef void  (__fastcall *GRE_SEMAPHORE_ROUTINE)(PVOID semaphore);
typedef LONG  (__stdcall *TURN_DISPLAY)(UCHAR *pdev);
typedef void  (__stdcall *BUILD_MODE_LIST)(PVOID graphicsDevice, LONG readAgain);
typedef void  (__stdcall *DRV_DISABLE_PDEV)(PVOID instance);
typedef LONG  (__stdcall *DRV_ASSERT_MODE)(PVOID instance, LONG turnOn);
typedef LONG  (__stdcall *DRV_BIT_BLT)(UCHAR *target, PVOID source, PVOID mask, PVOID clip, PVOID colorTranslation,
                                       PVOID targetRectangle, PVOID sourcePoint, PVOID maskPoint, PVOID brush,
                                       PVOID brushOrigin, ULONG rasterOperation);

static struct {
    EXN_CODE_IMAGE        Image;
    BOOLEAN               IsLookedAt;                   /* LearnDisplayRoutines has run              */
    BOOLEAN               IsKnown;                      /* ... and found everything                  */
    GRE_SEMAPHORE_ROUTINE AcquireSemaphore;             /* GreAcquireSemaphore                       */
    GRE_SEMAPHORE_ROUTINE ReleaseSemaphore;
    PVOID const          *ChangeLock;                   /* ghsemShareDevLock                         */
    PVOID const          *PdevListLock;                 /* ghsemDriverMgmt                           */
    UCHAR *const         *FirstPdev;                    /* gppdevList                                */
    TURN_DISPLAY          TurnOff;                      /* DrvDisableDisplay                         */
    TURN_DISPLAY          TurnOn;                       /* DrvEnableDisplay                          */
    BUILD_MODE_LIST       BuildModeList;                /* DrvBuildDevmodeList                       */
    ULONG                 GraphicsDevice;               /* offsets in a PDEV: win32k.sys's record of */
                                                        /* the display it is of                      */
    ULONG                 DriverInstance;               /* what DrvEnablePDEV returned               */
    ULONG                 DriverFunctions;
    ULONG                 Screen;                       /* the surface of the whole display          */
} g_win32k;

/*----------------------------------------------------------------------------
 * The change in progress.
 *--------------------------------------------------------------------------*/
#define TURNED_OFF_MAXIMUM              16

typedef struct _EXN_TURNED_OFF {
    UCHAR *Pdev;
    ULONG  OpenCount;                                   /* when it was turned off                    */
} EXN_TURNED_OFF;

typedef struct _EXN_DISPLAY_CHANGE {
    KAPC           OverApc;
    ULONG          TurnedOffCount;
    EXN_TURNED_OFF TurnedOff[TURNED_OFF_MAXIMUM];
} EXN_DISPLAY_CHANGE;

static EXN_DISPLAY_CHANGE *g_change;
static PVOID volatile g_changingThread;
static BOOLEAN g_isDesktopThere;                        /* a change has been made since win32k.sys was loaded */

BOOLEAN ExnIsChangingDisplays(void) { return g_changingThread == KeGetCurrentThread(); }

/*----------------------------------------------------------------------------
 * The PDEVs.
 *--------------------------------------------------------------------------*/
static __inline ULONG PdevField(const UCHAR *pdev, ULONG offset) { return *(const volatile ULONG *)(pdev + offset); }

/* A PDEV of the display that is open and on, with its open count; NULL: none. */
static UCHAR *FindRunningPdev(PVOID graphicsDevice, ULONG *openCount)
{
    UCHAR *pdev;
    g_win32k.AcquireSemaphore(*g_win32k.PdevListLock);
    for (pdev = *g_win32k.FirstPdev; pdev != NULL; pdev = *(UCHAR **)(pdev + PDEV_NEXT)) {
        *openCount = PdevField(pdev, PDEV_OPEN_COUNT);
        if (*(PVOID *)(pdev + g_win32k.GraphicsDevice) == graphicsDevice && *openCount != 0 &&
            (PdevField(pdev, PDEV_FLAGS) & PDEV_IS_OFF) == 0) break;
    }
    g_win32k.ReleaseSemaphore(*g_win32k.PdevListLock);
    return pdev;
}

/* Whether a PDEV turned off during a change is part of a desktop that is
   still there: a change that succeeds closes the former desktop's PDEVs, or
   exchanges what they stand for with the new ones, which are on. */
static BOOLEAN IsStillMissed(const EXN_TURNED_OFF *turnedOff)
{
    const UCHAR *pdev;
    BOOLEAN isMissed = FALSE;
    g_win32k.AcquireSemaphore(*g_win32k.PdevListLock);
    for (pdev = *g_win32k.FirstPdev; pdev != NULL && !isMissed; pdev = *(UCHAR *const *)(pdev + PDEV_NEXT))
        isMissed = pdev == turnedOff->Pdev && PdevField(pdev, PDEV_OPEN_COUNT) == turnedOff->OpenCount &&
                   (PdevField(pdev, PDEV_FLAGS) & PDEV_IS_OFF) != 0;
    g_win32k.ReleaseSemaphore(*g_win32k.PdevListLock);
    return isMissed;
}

/*============================================================================
 * The display driver of a display that is off (see A DISPLAY THAT IS OFF).
 *==========================================================================*/
/* One instance of a display driver whose calls lead through this file. */
typedef struct _EXN_SILENCED_DRIVER {
    LIST_ENTRY       Link;
    PVOID            Instance;
    UCHAR           *Screen;                            /* its screen's SURFOBJ                      */
    BOOLEAN          IsOff;
    DRV_DISABLE_PDEV DisablePdev;                       /* the driver's own functions                */
    DRV_ASSERT_MODE  AssertMode;
    DRV_BIT_BLT      BitBlt;
} EXN_SILENCED_DRIVER;

static LIST_ENTRY g_silencedDrivers = { &g_silencedDrivers, &g_silencedDrivers };
static KSPIN_LOCK g_silencedDriversLock;

/* The record of an instance stays until the instance ends, and win32k.sys
   ends it when no call for it is left. */
static EXN_SILENCED_DRIVER *FindSilencedDriver(PVOID instance)
{
    EXN_SILENCED_DRIVER *found = NULL;
    LIST_ENTRY *link;
    KIRQL oldIrql = KfAcquireSpinLock(&g_silencedDriversLock);
    for (link = g_silencedDrivers.Flink; link != &g_silencedDrivers && found == NULL; link = link->Flink) {
        EXN_SILENCED_DRIVER *driver = CONTAINING_RECORD(link, EXN_SILENCED_DRIVER, Link);
        if (driver->Instance == instance) found = driver;
    }
    KfReleaseSpinLock(&g_silencedDriversLock, oldIrql);
    return found;
}

static LONG __stdcall AssertMode(PVOID instance, LONG turnOn)
{
    EXN_SILENCED_DRIVER *driver = FindSilencedDriver(instance);
    LONG isDone;
    if (driver == NULL) return FALSE;                   /* cannot be */
    if (driver->IsOff && !turnOn) return TRUE;
    isDone = driver->AssertMode(instance, turnOn);
    if (isDone) driver->IsOff = !turnOn;
    return isDone;
}

/* A program's bitmaps are drawn by the driver of the display they were made
   for, whether that is on or not. */
static LONG __stdcall BitBlt(UCHAR *target, PVOID source, PVOID mask, PVOID clip, PVOID colorTranslation,
                             PVOID targetRectangle, PVOID sourcePoint, PVOID maskPoint, PVOID brush, PVOID brushOrigin,
                             ULONG rasterOperation)
{
    EXN_SILENCED_DRIVER *driver = FindSilencedDriver(*(PVOID *)(target + SURFOBJ_DRIVER_INSTANCE));
    if (driver == NULL && source != NULL)               /* from the screen to a bitmap of no display */
        driver = FindSilencedDriver(*(PVOID *)((UCHAR *)source + SURFOBJ_DRIVER_INSTANCE));
    if (driver == NULL) return FALSE;                   /* cannot be */
    if (driver->IsOff && target == driver->Screen) return TRUE;
    return driver->BitBlt(target, source, mask, clip, colorTranslation, targetRectangle, sourcePoint, maskPoint, brush,
                          brushOrigin, rasterOperation);
}

static void __stdcall DisablePdev(PVOID instance)
{
    EXN_SILENCED_DRIVER *driver = FindSilencedDriver(instance);
    DRV_DISABLE_PDEV disablePdev;
    KIRQL oldIrql;
    if (driver == NULL) return;
    disablePdev = driver->DisablePdev;
    oldIrql = KfAcquireSpinLock(&g_silencedDriversLock);
    RemoveEntryList(&driver->Link);
    KfReleaseSpinLock(&g_silencedDriversLock, oldIrql);
    ExFreePool(driver);
    disablePdev(instance);
}

/* The display has just been turned off. Without the record -- no memory --
   the two calls reach the driver, as they do for any display of Windows
   2000's. */
static void SilenceDriver(UCHAR *pdev)
{
    PVOID *functions = (PVOID *)(pdev + g_win32k.DriverFunctions);
    PVOID instance = *(PVOID *)(pdev + g_win32k.DriverInstance);
    UCHAR *surface = *(UCHAR **)(pdev + g_win32k.Screen);
    EXN_SILENCED_DRIVER *driver;
    KIRQL oldIrql;

    if (functions[INDEX_ASSERT_MODE] == (PVOID)AssertMode) return;      /* off for the second time: IsOff is set */
    driver = (EXN_SILENCED_DRIVER *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*driver), DISPLAY_CHANGE_POOL_TAG);
    if (driver == NULL) return;
    driver->Instance = instance;
    driver->Screen = surface == NULL ? NULL : surface + SURFACE_SURFOBJ;
    driver->IsOff = TRUE;
    driver->DisablePdev = (DRV_DISABLE_PDEV)functions[INDEX_DISABLE_PDEV];
    driver->AssertMode = (DRV_ASSERT_MODE)functions[INDEX_ASSERT_MODE];
    driver->BitBlt = (DRV_BIT_BLT)functions[INDEX_BIT_BLT];
    oldIrql = KfAcquireSpinLock(&g_silencedDriversLock);
    InsertTailList(&g_silencedDrivers, &driver->Link);
    KfReleaseSpinLock(&g_silencedDriversLock, oldIrql);
    functions[INDEX_DISABLE_PDEV] = (PVOID)DisablePdev;
    functions[INDEX_ASSERT_MODE] = (PVOID)AssertMode;
    if (driver->BitBlt != NULL) functions[INDEX_BIT_BLT] = (PVOID)BitBlt;
}

/*============================================================================
 * Steps 2, 3 and 5.
 *==========================================================================*/
void ExnReadDisplayModesAgain(PVOID graphicsDevice)
{
    if (g_win32k.IsKnown && graphicsDevice != NULL) g_win32k.BuildModeList(graphicsDevice, TRUE);
}

void ExnTurnDisplayOff(PVOID graphicsDevice)
{
    EXN_TURNED_OFF *turnedOff;
    if (!g_win32k.IsKnown || graphicsDevice == NULL || g_change == NULL) return;
    while (g_change->TurnedOffCount < TURNED_OFF_MAXIMUM) {
        turnedOff = &g_change->TurnedOff[g_change->TurnedOffCount];
        turnedOff->Pdev = FindRunningPdev(graphicsDevice, &turnedOff->OpenCount);
        if (turnedOff->Pdev == NULL || !g_win32k.TurnOff(turnedOff->Pdev)) break;
        SilenceDriver(turnedOff->Pdev);
        g_change->TurnedOffCount++;
    }
}

/* The change is over (win32k.sys's lock held): when it has failed, the
   former desktop is turned on again. */
static void FinishChange(EXN_DISPLAY_CHANGE *change)
{
    BOOLEAN hasFailed = FALSE;
    ULONG index;
    for (index = 0; index < change->TurnedOffCount && !hasFailed; index++)
        hasFailed = IsStillMissed(&change->TurnedOff[index]);
    if (hasFailed) {
        ExnDualViewChangeFailed();
        for (index = 0; index < change->TurnedOffCount; index++)
            if (IsStillMissed(&change->TurnedOff[index])) g_win32k.TurnOn(change->TurnedOff[index].Pdev);
    }
    g_change = NULL;
    g_changingThread = NULL;
}

static void __stdcall ChangeIsOver(PVOID context, PVOID unused1, PVOID unused2)
{
    EXN_DISPLAY_CHANGE *change = (EXN_DISPLAY_CHANGE *)context;
    (void)unused1;
    (void)unused2;
    if (g_win32k.IsKnown) g_win32k.AcquireSemaphore(*g_win32k.ChangeLock);
    if (g_change == change) FinishChange(change);       /* else the next change has done it */
    if (g_win32k.IsKnown) g_win32k.ReleaseSemaphore(*g_win32k.ChangeLock);
    ExFreePool(change);
}

static void __stdcall DeliverChangeIsOver(KAPC *apc, PVOID *normalRoutine, PVOID *normalContext, PVOID *systemArgument1,
                                          PVOID *systemArgument2)
{
    (void)apc;                                          /* ChangeIsOver follows, at PASSIVE_LEVEL */
    (void)normalRoutine;
    (void)normalContext;
    (void)systemArgument1;
    (void)systemArgument2;
}

/* The thread ends first. It holds no lock of win32k.sys then, so that its
   change is over; the next one finds that g_change is gone. */
static void __stdcall ForgetChange(KAPC *apc)
{
    EXN_DISPLAY_CHANGE *change = CONTAINING_RECORD(apc, EXN_DISPLAY_CHANGE, OverApc);
    if (InterlockedCompareExchange((volatile LONG *)&g_change, 0, (LONG)(ULONG_PTR)change) == (LONG)(ULONG_PTR)change)
        g_changingThread = NULL;
    ExFreePool(change);
}

/*============================================================================
 * The two registry reads.
 *==========================================================================*/
#define CHANGE_BEGINS_KEY               L"GraphicsDrivers\\TemporarySettingChanges"
#define DISPLAY_ASKED_VALUE             L"Attach.PrimaryDevice"
#define ATTACH_VALUE                    L"Attach.ToDesktop"
#define CAPABILITY_OVERRIDE_VALUE       L"CapabilityOverride"
/* CapabilityOverride: 1 all of GDI, 2 DirectDraw, 4 Direct3D, 8 OpenGL; and
   from here on the number of the adapter's divisions. */
#define CAPABILITY_BITS                 0x000000FFUL
#define DIVISION_NUMBER_SHIFT           8

static BOOLEAN IsText(const WCHAR *text, ULONG length, const WCHAR *expected)
{
    return ExnWideEqualCaseless(text, length, expected, ExnWideLength(expected));
}

/* The path of an open registry key, in paged pool. */
static WCHAR *PathOfKey(HANDLE key)
{
    OBJECT_NAME_INFORMATION *name;
    ULONG capacity = 0, returned;
    WCHAR *path = NULL;
    PVOID keyObject;

    if (!NT_SUCCESS(ObReferenceObjectByHandle(key, 0, NULL, KERNEL_MODE, &keyObject, NULL))) return NULL;
    ObQueryNameString(keyObject, NULL, 0, &capacity);
    capacity += sizeof(*name);
    name = (OBJECT_NAME_INFORMATION *)ExAllocatePoolWithTag(PAGED_POOL, capacity + sizeof(WCHAR), DISPLAY_CHANGE_POOL_TAG);
    if (name != NULL && NT_SUCCESS(ObQueryNameString(keyObject, name, capacity, &returned))) {
        ULONG bytes = name->Name.Length;
        path = (WCHAR *)name;
        memmove(path, name->Name.Buffer, bytes);
        path[bytes / sizeof(WCHAR)] = 0;
    } else if (name != NULL) {
        ExFreePool(name);
    }
    ObfDereferenceObject(keyObject);
    return path;
}

static void ChangeBegins(void)
{
    BOOLEAN isFirst = !g_isDesktopThere;
    EXN_DISPLAY_CHANGE *change;

    g_isDesktopThere = TRUE;
    if (!ExnDualViewHasAdapters()) return;
    if (g_change != NULL) FinishChange(g_change);       /* the former one's APC is still on its way */
    change = (EXN_DISPLAY_CHANGE *)ExAllocatePoolWithTag(NONPAGED_POOL, sizeof(*change), DISPLAY_CHANGE_POOL_TAG);
    if (change == NULL) return;                         /* the adapters stay divided as they are     */
    change->TurnedOffCount = 0;
    KeInitializeApc(&change->OverApc, KeGetCurrentThread(), ORIGINAL_APC_ENVIRONMENT, DeliverChangeIsOver,
                    (PVOID)ForgetChange, (PVOID)ChangeIsOver, KERNEL_MODE, change);
    g_change = change;
    g_changingThread = KeGetCurrentThread();
    if (!KeInsertQueueApc(&change->OverApc, NULL, NULL, 0)) {
        g_change = NULL;
        g_changingThread = NULL;
        ExFreePool(change);
        return;
    }
    ExnDualViewChangeBegins(isFirst);
}

static void LearnDisplayRoutines(const UCHAR *afterQuery);

/* win32k.sys has read a display's Attach values and goes by them next. */
static void DisplayIsAsked(HANDLE displayKey, const RTL_QUERY_REGISTRY_TABLE *queryTable, const UCHAR *afterQuery)
{
    ULONG *isAttached = NULL, unknown = 0;
    WCHAR *path;

    if (!ExnDualViewHasAdapters()) return;
    if (!g_win32k.IsLookedAt) LearnDisplayRoutines(afterQuery);
    for (; queryTable->Name != NULL; queryTable++)
        if (IsText(queryTable->Name, ExnWideLength(queryTable->Name), ATTACH_VALUE)) isAttached = (ULONG *)queryTable->EntryContext;
    path = PathOfKey(displayKey);
    if (path == NULL) return;
    ExnDualViewDisplayAsked(path, isAttached != NULL ? isAttached : &unknown);
    ExFreePool(path);
}

static NTSTATUS __stdcall QueryRegistryValues(ULONG relativeTo, const WCHAR *path, RTL_QUERY_REGISTRY_TABLE *queryTable,
                                              PVOID context, PVOID environment)
{
    const UCHAR *afterQuery = (const UCHAR *)__builtin_return_address(0);
    NTSTATUS status = RtlQueryRegistryValues(relativeTo, path, queryTable, context, environment);

    if (relativeTo == REGISTRY_CONTROL && path != NULL && IsText(path, ExnWideLength(path), CHANGE_BEGINS_KEY))
        ChangeBegins();
    else if (relativeTo == REGISTRY_HANDLE && queryTable->Name != NULL &&
             IsText(queryTable->Name, ExnWideLength(queryTable->Name), DISPLAY_ASKED_VALUE))
        DisplayIsAsked((HANDLE)path, queryTable, afterQuery);
    return status;
}

/* CapabilityOverride with the number of the adapter's divisions; win32k.sys
   takes a value that is not there for 0. */
static NTSTATUS NumberDivision(HANDLE displayKey, const UNICODE_STRING *valueName, KEY_VALUE_FULL_INFORMATION *value,
                               ULONG length, ULONG *resultLength, NTSTATUS status)
{
    WCHAR *path = PathOfKey(displayKey);
    ULONG divisions = path == NULL ? 0 : ExnDualViewDisplaySetUp(path), dataOffset, *data;

    if (path != NULL) ExFreePool(path);
    if (divisions == 0) return status;
    if (NT_SUCCESS(status) && value->DataLength >= sizeof(ULONG)) {
        data = (ULONG *)((UCHAR *)value + value->DataOffset);
        *data = (*data & CAPABILITY_BITS) | (divisions << DIVISION_NUMBER_SHIFT);
        return status;
    }
    dataOffset = ((ULONG)(ULONG_PTR)&((KEY_VALUE_FULL_INFORMATION *)0)->Name + valueName->Length + sizeof(ULONG) - 1) &
                 ~(ULONG)(sizeof(ULONG) - 1);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND || length < dataOffset + sizeof(ULONG)) return status;
    value->TitleIndex = 0;
    value->Type = REG_DWORD_TYPE;
    value->DataOffset = dataOffset;
    value->DataLength = sizeof(ULONG);
    value->NameLength = valueName->Length;
    memcpy(value->Name, valueName->Buffer, valueName->Length);
    *(ULONG *)((UCHAR *)value + dataOffset) = divisions << DIVISION_NUMBER_SHIFT;
    *resultLength = dataOffset + sizeof(ULONG);
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall QueryValueKey(HANDLE key, UNICODE_STRING *valueName, ULONG informationClass, PVOID information,
                                        ULONG length, ULONG *resultLength)
{
    NTSTATUS status = ZwQueryValueKey(key, valueName, informationClass, information, length, resultLength);
    if (informationClass == KEY_VALUE_FULL_INFORMATION_CLASS && ExnDualViewHasAdapters() &&
        IsText(valueName->Buffer, valueName->Length / sizeof(WCHAR), CAPABILITY_OVERRIDE_VALUE))
        return NumberDivision(key, valueName, (KEY_VALUE_FULL_INFORMATION *)information, length, resultLength, status);
    return status;
}

static BOOLEAN g_isConsoleLoaded;                       /* the console's win32k.sys                 */

/* win32k.sys was there before this driver: it is not bound before Windows
   starts again, and one that is loaded from now on is another session's. */
void ExnWindowManagerIsLoaded(void) { g_isConsoleLoaded = TRUE; }

/* win32k.sys has been loaded: its imports are bound, and none of its code
   has run. */
void ExnBindWindowManager(PVOID imageBase, ULONG imageSize)
{
    EXN_IMPORT_BINDING bindings[2];
    if (g_isConsoleLoaded) return;
    g_isConsoleLoaded = TRUE;
    g_win32k.Image.Base = (const UCHAR *)imageBase;
    g_win32k.Image.Size = imageSize;
    g_win32k.IsLookedAt = g_win32k.IsKnown = FALSE;
    g_isDesktopThere = FALSE;
    bindings[0].WindowsRoutine = (PVOID)RtlQueryRegistryValues;
    bindings[0].XpRoutine = (PVOID)QueryRegistryValues;
    bindings[1].WindowsRoutine = (PVOID)ZwQueryValueKey;
    bindings[1].XpRoutine = (PVOID)QueryValueKey;
    if (ExnReplaceImports(imageBase, imageSize, bindings, sizeof(bindings) / sizeof(bindings[0])) != 0)
        ExnKeepLoadedUntilRestart();
}

/*============================================================================
 * The running win32k.sys's display routines, from its own code. The
 * addresses are given for the reader, for win32k.sys 5.0.2195.7034 and, after
 * the stroke, for Service Pack 4's own 5.0.2195.6708.
 *==========================================================================*/
#define ANY  EXN_ANY_BYTE
#define ANY4 EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE
/* hCreateHDEV (A00C71CE/A00B4300) sets a display up: is the display one at
   all; the list of PDEVs, under its lock; the display of each; that lock
   given up for the lock of all changes; whether the PDEV is on, for one that
   has to go; the next one; one that is used again. */
static const USHORT kIsDisplay[] = { 0x83,0x7D,0x08,0xFC };                             /* cmp [ebp+8], -4           */
static const USHORT kFirstPdev[] = { 0x8B,0x0D,ANY4, 0xE8,ANY4, 0x8B,0x35,ANY4, 0x3B,0xF3 };
#define FIRST_PDEV_LIST_LOCK            2
#define FIRST_PDEV_ACQUIRE              6
#define FIRST_PDEV_LIST                 13
static const USHORT kDisplayOfPdev[] = { 0x8B,0x86,ANY4, 0x3B,0xC3 };                   /* mov eax, [esi+B70h]       */
#define DISPLAY_OF_PDEV_OFFSET          2
static const USHORT kChangeLocks[] = { 0xFF,0x46,0x14, 0x8B,0x0D,ANY4, 0xE8,ANY4, 0x8B,0x0D,ANY4, 0xE8,ANY4 };
#define CHANGE_LOCKS_LIST_LOCK          5
#define CHANGE_LOCKS_RELEASE            9
#define CHANGE_LOCKS_CHANGE_LOCK        16
static const USHORT kIsPdevOff[] = { 0xF6,0x40,0x21,0x04 };                             /* test [eax+21h], 4         */
static const USHORT kNextPdev[] = { 0x8B,0x76,0x10, 0x3B,0xF3 };                        /* mov esi, [esi+10h]        */
static const USHORT kUseAgain[] = { 0xFF,0x47,0x18, 0xFF,0x47,0x14 };                   /* inc [edi+18h]             */
/* DrvDisableDisplay (A00C6F3A/A010DDA1), DrvEnableDisplay (A00C6D93/A010DBFA):
   the surface of the screen; the driver's DrvAssertMode, with its instance. */
static const USHORT kScreenOf[] = { 0x8B,0x80,ANY4, 0x3B,0xC6 };                        /* mov eax, [eax+548h]       */
#define SCREEN_OF_OFFSET                2
static const USHORT kModeOff[] = { 0x56, 0xFF,0xB0,ANY4, 0xFF,0x90,ANY4, 0x8B,0xF8, 0x3B,0xFE };
static const USHORT kModeOn[] = { 0x56, 0xFF,0xB0,ANY4, 0xFF,0x90,ANY4, 0x85,0xC0 };
#define MODE_INSTANCE                   3
#define MODE_FUNCTION                   9
/* DrvBuildDevmodeList (A00C485A/A00A63E2): its beginning; whether it is asked
   to read again; the old list freed; the drivers' names. */
static const USHORT kModeListBegin[] = { 0x8B,0x5D,0x08, 0x56, 0x57, 0x33,0xFF, 0xBE,ANY4, 0x39,0x3D,ANY4 };
static const USHORT kReadAgain[] = { 0x39,0x7D,0x0C };                                  /* cmp [ebp+0Ch], edi        */
static const USHORT kFreeList[] = { 0x8B,0x43,ANY, 0x89,0x7B,ANY, 0x3B,0xC7, 0x89,0x7B,ANY };
static const USHORT kDriverNames[] = { 0x53, 0x89,0x7B,ANY, 0xE8,ANY4 };
#undef ANY
#undef ANY4
#define ROUTINE_BEGIN_BYTES             0x20
#define PDEV_LARGEST_OFFSET             0x4000

/* A routine's code with some sequences in it, or NULL. */
typedef struct _EXN_SEQUENCE_OF_CODE {
    const USHORT *Bytes;
    ULONG         Length;
} EXN_SEQUENCE_OF_CODE;
#define SEQUENCES(list)                 (list), sizeof(list) / sizeof((list)[0])

static EXN_CODE_PATH *FollowWith(const EXN_CODE_IMAGE *image, const UCHAR *routine, const EXN_SEQUENCE_OF_CODE *sequences,
                                 ULONG count)
{
    EXN_CODE_PATH *path = ExnFollowCode(image, routine);
    ULONG index;
    for (index = 0; path != NULL && index < count; index++) {
        if (ExnFindInPath(path, sequences[index].Bytes, sequences[index].Length) != NULL) continue;
        ExFreePool(path);
        path = NULL;
    }
    return path;
}

static EXN_CODE_PATH *FollowTurnOff(const EXN_CODE_IMAGE *image, const UCHAR *routine)
{
    static const EXN_SEQUENCE_OF_CODE kSequences[] = { { EXN_SEQUENCE(kScreenOf) }, { EXN_SEQUENCE(kModeOff) } };
    return FollowWith(image, routine, SEQUENCES(kSequences));
}
static EXN_CODE_PATH *FollowTurnOn(const EXN_CODE_IMAGE *image, const UCHAR *routine)
{
    static const EXN_SEQUENCE_OF_CODE kSequences[] = { { EXN_SEQUENCE(kModeOn) } };
    return FollowWith(image, routine, SEQUENCES(kSequences));
}
static EXN_CODE_PATH *FollowSetUp(const EXN_CODE_IMAGE *image, const UCHAR *routine)
{
    static const EXN_SEQUENCE_OF_CODE kSequences[] = {
        { EXN_SEQUENCE(kFirstPdev) }, { EXN_SEQUENCE(kDisplayOfPdev) }, { EXN_SEQUENCE(kChangeLocks) },
        { EXN_SEQUENCE(kIsPdevOff) }, { EXN_SEQUENCE(kNextPdev) }, { EXN_SEQUENCE(kUseAgain) }
    };
    if (!ExnHasSequence(image, routine, ROUTINE_BEGIN_BYTES, EXN_SEQUENCE(kIsDisplay))) return NULL;
    return FollowWith(image, routine, SEQUENCES(kSequences));
}
static EXN_CODE_PATH *FollowBuildModeList(const EXN_CODE_IMAGE *image, const UCHAR *routine)
{
    static const EXN_SEQUENCE_OF_CODE kSequences[] = {
        { EXN_SEQUENCE(kReadAgain) }, { EXN_SEQUENCE(kFreeList) }, { EXN_SEQUENCE(kDriverNames) }
    };
    if (!ExnHasSequence(image, routine, ROUTINE_BEGIN_BYTES, EXN_SEQUENCE(kModeListBegin))) return NULL;
    return FollowWith(image, routine, SEQUENCES(kSequences));
}

/* The same as tests of a called routine. */
static BOOLEAN IsRecognized(EXN_CODE_PATH *path)
{
    if (path != NULL) ExFreePool(path);
    return path != NULL;
}
static BOOLEAN IsTurnOff(const EXN_CODE_IMAGE *image, const UCHAR *routine) { return IsRecognized(FollowTurnOff(image, routine)); }
static BOOLEAN IsTurnOn(const EXN_CODE_IMAGE *image, const UCHAR *routine) { return IsRecognized(FollowTurnOn(image, routine)); }
static BOOLEAN IsSetUp(const EXN_CODE_IMAGE *image, const UCHAR *routine) { return IsRecognized(FollowSetUp(image, routine)); }
static BOOLEAN IsBuildModeList(const EXN_CODE_IMAGE *image, const UCHAR *routine)
{
    return IsRecognized(FollowBuildModeList(image, routine));
}
/* DrvProbeAndCaptureDevmode (A00C4D79/A00B3A37) finds the mode a display is
   to have. */
static BOOLEAN IsFindMode(const EXN_CODE_IMAGE *image, const UCHAR *routine)
{
    EXN_CODE_PATH *path = ExnFollowCode(image, routine);
    BOOLEAN isFindMode = path != NULL && ExnFindCalledInPath(path, IsBuildModeList) != NULL;
    if (path != NULL) ExFreePool(path);
    return isFindMode;
}

/* A number, an address in win32k.sys or a called routine in a sequence that
   is in the path, `offset` bytes into it. */
static ULONG NumberIn(const EXN_CODE_PATH *path, const USHORT *sequence, ULONG sequenceLength, ULONG offset)
{
    return *(const ULONG *)(ExnFindInPath(path, sequence, sequenceLength) + offset);
}
static PVOID AddressIn(const EXN_CODE_PATH *path, const USHORT *sequence, ULONG sequenceLength, ULONG offset)
{
    return ExnAddressInSequence(&g_win32k.Image, ExnFindInPath(path, sequence, sequenceLength), sequenceLength, sequence,
                                sequenceLength, offset);
}
static PVOID RoutineIn(const EXN_CODE_PATH *path, const USHORT *sequence, ULONG sequenceLength, ULONG offset)
{
    return (PVOID)ExnCallTarget(&g_win32k.Image, ExnFindInPath(path, sequence, sequenceLength) + offset);
}

/* From the routines' code; TRUE when both routines call the same function of
   the same instance, and both locks are what they are taken for. */
static BOOLEAN ReadDisplayRoutines(const EXN_CODE_PATH *setUp, const EXN_CODE_PATH *turnOff, const EXN_CODE_PATH *turnOn)
{
    ULONG assertMode = NumberIn(turnOff, EXN_SEQUENCE(kModeOff), MODE_FUNCTION);

    g_win32k.AcquireSemaphore = (GRE_SEMAPHORE_ROUTINE)RoutineIn(setUp, EXN_SEQUENCE(kFirstPdev), FIRST_PDEV_ACQUIRE);
    g_win32k.ReleaseSemaphore = (GRE_SEMAPHORE_ROUTINE)RoutineIn(setUp, EXN_SEQUENCE(kChangeLocks), CHANGE_LOCKS_RELEASE);
    g_win32k.PdevListLock = (PVOID const *)AddressIn(setUp, EXN_SEQUENCE(kFirstPdev), FIRST_PDEV_LIST_LOCK);
    g_win32k.FirstPdev = (UCHAR *const *)AddressIn(setUp, EXN_SEQUENCE(kFirstPdev), FIRST_PDEV_LIST);
    g_win32k.ChangeLock = (PVOID const *)AddressIn(setUp, EXN_SEQUENCE(kChangeLocks), CHANGE_LOCKS_CHANGE_LOCK);
    g_win32k.GraphicsDevice = NumberIn(setUp, EXN_SEQUENCE(kDisplayOfPdev), DISPLAY_OF_PDEV_OFFSET);
    g_win32k.Screen = NumberIn(turnOff, EXN_SEQUENCE(kScreenOf), SCREEN_OF_OFFSET);
    g_win32k.DriverInstance = NumberIn(turnOff, EXN_SEQUENCE(kModeOff), MODE_INSTANCE);
    g_win32k.DriverFunctions = assertMode - INDEX_ASSERT_MODE * sizeof(PVOID);
    return g_win32k.AcquireSemaphore != NULL && g_win32k.ReleaseSemaphore != NULL && g_win32k.PdevListLock != NULL &&
           g_win32k.FirstPdev != NULL && g_win32k.ChangeLock != NULL && g_win32k.ChangeLock != g_win32k.PdevListLock &&
           (PVOID)g_win32k.PdevListLock == AddressIn(setUp, EXN_SEQUENCE(kChangeLocks), CHANGE_LOCKS_LIST_LOCK) &&
           NumberIn(turnOn, EXN_SEQUENCE(kModeOn), MODE_INSTANCE) == g_win32k.DriverInstance &&
           NumberIn(turnOn, EXN_SEQUENCE(kModeOn), MODE_FUNCTION) == assertMode &&
           assertMode > INDEX_ASSERT_MODE * sizeof(PVOID) && assertMode < PDEV_LARGEST_OFFSET &&
           g_win32k.GraphicsDevice < PDEV_LARGEST_OFFSET && g_win32k.Screen < PDEV_LARGEST_OFFSET &&
           g_win32k.DriverInstance < PDEV_LARGEST_OFFSET;
}

/* `afterQuery` is in DrvCreateMDEV: from there on it finds the display's mode
   and sets the display up. */
static void LearnDisplayRoutines(const UCHAR *afterQuery)
{
    const EXN_CODE_IMAGE *image = &g_win32k.Image;
    EXN_CODE_PATH *create = ExnFollowCode(image, afterQuery), *findMode = NULL, *setUp = NULL, *turnOff = NULL, *turnOn = NULL;
    const UCHAR *setUpRoutine, *findModeRoutine;

    if (create == NULL) return;                         /* no memory now: at the next display */
    g_win32k.IsLookedAt = TRUE;
    setUpRoutine = ExnFindCalledInPath(create, IsSetUp);
    findModeRoutine = ExnFindCalledInPath(create, IsFindMode);
    if (setUpRoutine != NULL) setUp = FollowSetUp(image, setUpRoutine);
    if (findModeRoutine != NULL) findMode = ExnFollowCode(image, findModeRoutine);
    if (setUp != NULL && findMode != NULL) {
        g_win32k.TurnOff = (TURN_DISPLAY)ExnFindCalledInPath(setUp, IsTurnOff);
        g_win32k.TurnOn = (TURN_DISPLAY)ExnFindCalledInPath(setUp, IsTurnOn);
        g_win32k.BuildModeList = (BUILD_MODE_LIST)ExnFindCalledInPath(findMode, IsBuildModeList);
        if (g_win32k.TurnOff != NULL) turnOff = FollowTurnOff(image, (const UCHAR *)g_win32k.TurnOff);
        if (g_win32k.TurnOn != NULL) turnOn = FollowTurnOn(image, (const UCHAR *)g_win32k.TurnOn);
        g_win32k.IsKnown = g_win32k.BuildModeList != NULL && turnOff != NULL && turnOn != NULL &&
                           ReadDisplayRoutines(setUp, turnOff, turnOn);
    }
    if (turnOn != NULL) ExFreePool(turnOn);
    if (turnOff != NULL) ExFreePool(turnOff);
    if (findMode != NULL) ExFreePool(findMode);
    if (setUp != NULL) ExFreePool(setUp);
    ExFreePool(create);
}
