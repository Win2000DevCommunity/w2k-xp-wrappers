/*===========================================================================
  exuser_rawregister.c -- the process's raw input registrations:
                          RegisterRawInputDevices,
                          GetRegisteredRawInputDevices.

  Windows XP's win32k keeps, per process, a table of the HID usages the
  process asked for, in three lists:

    inclusions    one usage of a page ("mode 0", or RIDEV_NOLEGACY for the
                  keyboard and the mouse), with an optional target window
                  and RIDEV_INPUTSINK;
    page-only     every usage of a page (RIDEV_PAGEONLY, usage 0), with an
                  optional target window and RIDEV_INPUTSINK;
    exclusions    one usage left out of a page-only request (RIDEV_EXCLUDE,
                  never a target window).

  A usage appears at most once across the lists; registering it again moves
  its entry to the list the new mode names. Beside the lists the table holds
  a word of "legacy" flags that summarise what the process wants from the
  keyboard (generic desktop usage 6) and the mouse (usage 2): whether it
  wants their input at all, as a sink, with RIDEV_NOLEGACY, RIDEV_NOHOTKEYS,
  RIDEV_APPKEYS or RIDEV_CAPTUREMOUSE, and the target windows. Delivery
  (exuser_rawthread.c) reads only these flags for the keyboard and the
  mouse, and the lists (ExRawFindRequest) for HID devices.

  Every rule below -- the validity check, the moving of entries between the
  lists, which flags a later registration keeps or clears, the order of the
  registered list -- is Windows XP SP3's (win32k's
  _RegisterRawInputDevices, HidRequestValidityCheck, SetProcDeviceRequest,
  InsertProcRequest, RemoveProcRequest, DerefIncludeRequest,
  SetLegacyDeviceFlags, AdjustLegacyDeviceFlags,
  _GetRegisteredRawInputDevices).
===========================================================================*/
#include "exuser_rawinput.h"

static EXRAW_REQUEST *g_requests;          /* the entries; kind 0 = unused slot */
static UINT           g_requestCapacity;
static DWORD          g_legacyFlags;       /* EXRAW_LEGACY_* */
static HWND           g_mouseTarget, g_keyboardTarget;

/*---------------------------------------------------------------------------
  Usage classification (IsKeyboardDevice, IsMouseDevice, IsLegacyDevice).
---------------------------------------------------------------------------*/
static BOOL IsKeyboardUsage(USHORT page, USHORT usage)
{
    return page == HID_PAGE_GENERIC_DESKTOP && usage == HID_USAGE_KEYBOARD;
}

static BOOL IsMouseUsage(USHORT page, USHORT usage)
{
    return page == HID_PAGE_GENERIC_DESKTOP && usage == HID_USAGE_MOUSE;
}

static BOOL IsLegacyUsage(USHORT page, USHORT usage)
{
    return IsKeyboardUsage(page, usage) || IsMouseUsage(page, usage);
}

/*---------------------------------------------------------------------------
  Lookups.
---------------------------------------------------------------------------*/
static EXRAW_REQUEST *FindEntry(UCHAR kind, USHORT page, USHORT usage, BOOL anyUsage)
{
    UINT index;
    for (index = 0; index < g_requestCapacity; index++) {
        EXRAW_REQUEST *request = &g_requests[index];
        if (request->kind == kind && request->usagePage == page && (anyUsage || request->usage == usage))
            return request;
    }
    return NULL;
}

/* SearchProcessHidRequest: the entry a registration of (page, usage)
   replaces -- an inclusion, a page-only entry (when the usage is 0) or an
   exclusion -- with its kind; NULL when there is none. */
static EXRAW_REQUEST *SearchRequest(USHORT page, USHORT usage)
{
    EXRAW_REQUEST *request = FindEntry(EXRAW_REQUEST_INCLUDE, page, usage, FALSE);
    if (request == NULL && usage == 0) request = FindEntry(EXRAW_REQUEST_PAGEONLY, page, 0, TRUE);
    if (request == NULL) request = FindEntry(EXRAW_REQUEST_EXCLUDE, page, usage, FALSE);
    return request;
}

/* InProcessDeviceTypeRequestTable: the entry through which the process
   receives (page, usage) -- its inclusion, else its page's page-only entry
   unless the usage is excluded -- or NULL. Raw input lock held. */
const EXRAW_REQUEST *ExRawFindRequest(USHORT usagePage, USHORT usage)
{
    EXRAW_REQUEST *request = FindEntry(EXRAW_REQUEST_INCLUDE, usagePage, usage, FALSE);
    if (request != NULL) return request;
    request = FindEntry(EXRAW_REQUEST_PAGEONLY, usagePage, 0, TRUE);
    if (request != NULL && FindEntry(EXRAW_REQUEST_EXCLUDE, usagePage, usage, FALSE) == NULL) return request;
    return NULL;
}

DWORD ExRawLegacyFlags(void) { return g_legacyFlags; }

/* How many usages the process has registered. Raw input lock held. */
UINT ExRawRequestCount(void)
{
    UINT count = 0, index;
    for (index = 0; index < g_requestCapacity; index++)
        if (g_requests[index].kind != 0) count++;
    return count;
}

HWND ExRawLegacyTarget(DWORD type)
{
    return type == RIM_TYPEKEYBOARD ? g_keyboardTarget : g_mouseTarget;
}

static EXRAW_REQUEST *AllocateEntry(void)
{
    UINT index;
    for (index = 0; index < g_requestCapacity; index++)
        if (g_requests[index].kind == 0) return &g_requests[index];
    {
        UINT capacity = g_requestCapacity == 0 ? 8 : g_requestCapacity * 2;
        EXRAW_REQUEST *grown = (EXRAW_REQUEST *)(g_requests == NULL
                                   ? ExRawAllocate(capacity * sizeof(EXRAW_REQUEST))
                                   : ExRawReallocate(g_requests, capacity * sizeof(EXRAW_REQUEST)));
        if (grown == NULL) return NULL;
        ExRawZero(grown + g_requestCapacity, (capacity - g_requestCapacity) * sizeof(EXRAW_REQUEST));
        g_requests = grown;
        index = g_requestCapacity;
        g_requestCapacity = capacity;
        return &g_requests[index];
    }
}

/*---------------------------------------------------------------------------
  HidRequestValidityCheck: one RAWINPUTDEVICE, before anything is changed.
  On failure the error is set and FALSE returned.
---------------------------------------------------------------------------*/
static BOOL WindowOfThisProcess(HWND window)
{
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    return processId == GetCurrentProcessId();
}

static BOOL FailRequest(DWORD error)
{
    SetLastError(error);
    return FALSE;
}

static BOOL ValidateRequest(const RAWINPUTDEVICE *device)
{
    DWORD flags = device->dwFlags, mode = flags & RIDEV_MODEMASK;
    BOOL validWindow = device->hwndTarget != NULL && IsWindow(device->hwndTarget);

    /* Flags Windows XP does not know (among them Windows Vista's
       RIDEV_EXINPUTSINK and RIDEV_DEVNOTIFY). (Windows XP also refuses
       RIDEV_INPUTSINK to a process its UI sandbox confines; Windows 2000
       has no such sandbox.) */
    if (flags & ~(DWORD)RIDEV_XP_VALID_FLAGS) return FailRequest(ERROR_INVALID_FLAGS_);
    if (device->usUsagePage == 0) return FailRequest(ERROR_INVALID_PARAMETER);

    /* RIDEV_CAPTUREMOUSE (mouse: only with RIDEV_NOLEGACY and a window of
       this process) / RIDEV_NOHOTKEYS (keyboard) */
    if (flags & RIDEV_CAPTUREMOUSE) {
        if (IsMouseUsage(device->usUsagePage, device->usUsage)) {
            if (mode != RIDEV_NOLEGACY || !validWindow || !WindowOfThisProcess(device->hwndTarget))
                return FailRequest(ERROR_INVALID_FLAGS_);
        } else if (!IsKeyboardUsage(device->usUsagePage, device->usUsage)) {
            return FailRequest(ERROR_INVALID_FLAGS_);
        }
    }
    /* RIDEV_APPKEYS: the keyboard, with RIDEV_NOLEGACY */
    if ((flags & RIDEV_APPKEYS) &&
        !(IsKeyboardUsage(device->usUsagePage, device->usUsage) && mode == RIDEV_NOLEGACY))
        return FailRequest(ERROR_INVALID_FLAGS_);
    /* RIDEV_REMOVE: not with an exclusion or RIDEV_NOLEGACY, and no window */
    if (flags & RIDEV_REMOVE) {
        if (mode == RIDEV_EXCLUDE || mode == RIDEV_NOLEGACY) return FailRequest(ERROR_INVALID_FLAGS_);
        if (device->hwndTarget != NULL) return FailRequest(ERROR_INVALID_PARAMETER);
    }
    switch (mode) {
    case 0:                                   /* one usage */
        if (device->usUsage == 0) return FailRequest(ERROR_INVALID_PARAMETER);
        break;
    case RIDEV_EXCLUDE:                       /* one usage, no window, no sink */
        if ((flags & RIDEV_INPUTSINK) || device->usUsage == 0 || device->hwndTarget != NULL)
            return FailRequest(ERROR_INVALID_PARAMETER);
        return TRUE;
    case RIDEV_PAGEONLY:                      /* the whole page: usage 0 */
        if (device->usUsage != 0) return FailRequest(ERROR_INVALID_PARAMETER);
        break;
    default:                                  /* RIDEV_NOLEGACY: the keyboard or the mouse */
        if (!IsLegacyUsage(device->usUsagePage, device->usUsage)) return FailRequest(ERROR_INVALID_PARAMETER);
        break;
    }
    /* a target window must exist and belong to this process */
    if (device->hwndTarget != NULL && (!validWindow || !WindowOfThisProcess(device->hwndTarget)))
        return FailRequest(ERROR_INVALID_PARAMETER);
    /* a sink needs a target window to receive the input */
    if ((flags & RIDEV_INPUTSINK) && device->hwndTarget == NULL) return FailRequest(ERROR_INVALID_PARAMETER);
    return TRUE;
}

/*---------------------------------------------------------------------------
  The legacy flags.
---------------------------------------------------------------------------*/
/* SetLegacyDeviceFlags: an inclusion of the keyboard or the mouse sets
   RIDEV_NOLEGACY's, RIDEV_NOHOTKEYS's, RIDEV_APPKEYS's and
   RIDEV_CAPTUREMOUSE's flags to what this registration says. */
static VOID SetLegacyDeviceFlags(const RAWINPUTDEVICE *device)
{
    DWORD mode = device->dwFlags & RIDEV_MODEMASK;
    if (mode != 0 && mode != RIDEV_NOLEGACY) return;
    if (IsKeyboardUsage(device->usUsagePage, device->usUsage)) {
        g_legacyFlags &= ~(EXRAW_LEGACY_KEYBOARD_NOLEGACY | EXRAW_LEGACY_NOHOTKEYS | EXRAW_LEGACY_APPKEYS);
        if (mode == RIDEV_NOLEGACY) g_legacyFlags |= EXRAW_LEGACY_KEYBOARD_NOLEGACY;
        if (device->dwFlags & RIDEV_NOHOTKEYS) g_legacyFlags |= EXRAW_LEGACY_NOHOTKEYS;
        if (device->dwFlags & RIDEV_APPKEYS) g_legacyFlags |= EXRAW_LEGACY_APPKEYS;
    } else if (IsMouseUsage(device->usUsagePage, device->usUsage)) {
        g_legacyFlags &= ~(EXRAW_LEGACY_MOUSE_NOLEGACY | EXRAW_LEGACY_CAPTUREMOUSE);
        if (mode == RIDEV_NOLEGACY) g_legacyFlags |= EXRAW_LEGACY_MOUSE_NOLEGACY;
        if (device->dwFlags & RIDEV_CAPTUREMOUSE) g_legacyFlags |= EXRAW_LEGACY_CAPTUREMOUSE;
    }
}

/* DerefIncludeRequest / DerefPageOnlyRequest: an entry leaving its list
   (removed, or re-registered) gives up RIDEV_CAPTUREMOUSE, RIDEV_NOHOTKEYS
   and RIDEV_APPKEYS when it is the mouse's or the keyboard's inclusion, and
   its sink mark. */
static VOID ReleaseEntry(EXRAW_REQUEST *request)
{
    if (request->kind == EXRAW_REQUEST_INCLUDE) {
        if (IsMouseUsage(request->usagePage, request->usage)) g_legacyFlags &= ~EXRAW_LEGACY_CAPTUREMOUSE;
        if (IsKeyboardUsage(request->usagePage, request->usage))
            g_legacyFlags &= ~(EXRAW_LEGACY_NOHOTKEYS | EXRAW_LEGACY_APPKEYS);
    }
    request->flags &= ~EXRAW_REQUEST_SINK;
}

/* AdjustLegacyDeviceFlags: after every batch, whether the process wants the
   keyboard and the mouse at all -- through an inclusion or a page-only
   request for page 1 -- as a sink, and where their input goes. A device
   nothing asks for any more loses all its flags. */
static VOID AdjustLegacyDeviceFlags(void)
{
    const EXRAW_REQUEST *keyboard = ExRawFindRequest(HID_PAGE_GENERIC_DESKTOP, HID_USAGE_KEYBOARD);
    const EXRAW_REQUEST *mouse = ExRawFindRequest(HID_PAGE_GENERIC_DESKTOP, HID_USAGE_MOUSE);

    if (keyboard == NULL) {
        g_legacyFlags &= ~(EXRAW_LEGACY_KEYBOARD | EXRAW_LEGACY_KEYBOARD_NOLEGACY | EXRAW_LEGACY_NOHOTKEYS |
                           EXRAW_LEGACY_APPKEYS | EXRAW_LEGACY_KEYBOARD_SINK);
        g_keyboardTarget = NULL;
    } else {
        g_legacyFlags |= EXRAW_LEGACY_KEYBOARD;
        if (keyboard->flags & EXRAW_REQUEST_SINK) g_legacyFlags |= EXRAW_LEGACY_KEYBOARD_SINK;
        else g_legacyFlags &= ~EXRAW_LEGACY_KEYBOARD_SINK;
        g_keyboardTarget = keyboard->target;
    }
    if (mouse == NULL) {
        g_legacyFlags &= ~(EXRAW_LEGACY_MOUSE | EXRAW_LEGACY_MOUSE_NOLEGACY | EXRAW_LEGACY_CAPTUREMOUSE |
                           EXRAW_LEGACY_MOUSE_SINK);
        g_mouseTarget = NULL;
    } else {
        g_legacyFlags |= EXRAW_LEGACY_MOUSE;
        if (mouse->flags & EXRAW_REQUEST_SINK) g_legacyFlags |= EXRAW_LEGACY_MOUSE_SINK;
        else g_legacyFlags &= ~EXRAW_LEGACY_MOUSE_SINK;
        g_mouseTarget = mouse->target;
    }
}

/*---------------------------------------------------------------------------
  SetProcDeviceRequest: one registration that is not a removal.
---------------------------------------------------------------------------*/
static BOOL SetProcDeviceRequest(const RAWINPUTDEVICE *device, EXRAW_REQUEST *existing)
{
    DWORD mode = device->dwFlags & RIDEV_MODEMASK;
    EXRAW_REQUEST *request = existing;

    if (device->hwndTarget != NULL && !IsWindow(device->hwndTarget)) {
        SetLastError(1400 /* ERROR_INVALID_WINDOW_HANDLE, as ValidateHwnd sets */);
        return FALSE;
    }
    if (request == NULL) {
        request = AllocateEntry();
        if (request == NULL) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }
        request->flags = 0;
    } else {
        ReleaseEntry(request);                  /* RemoveProcRequest */
    }
    /* InsertProcRequest: into the list the mode names; inclusions and
       page-only entries take the target window, exclusions have none */
    request->usagePage = device->usUsagePage;
    request->usage = device->usUsage;
    request->kind = mode == RIDEV_PAGEONLY ? EXRAW_REQUEST_PAGEONLY
                  : mode == RIDEV_EXCLUDE  ? EXRAW_REQUEST_EXCLUDE : EXRAW_REQUEST_INCLUDE;
    request->target = request->kind == EXRAW_REQUEST_EXCLUDE ? NULL : device->hwndTarget;
    if (device->dwFlags & RIDEV_INPUTSINK) request->flags |= EXRAW_REQUEST_SINK;
    if (IsLegacyUsage(device->usUsagePage, device->usUsage)) SetLegacyDeviceFlags(device);
    return TRUE;
}

/*===========================================================================
  RegisterRawInputDevices (NtUserRegisterRawInputDevices,
  _RegisterRawInputDevices)

  No array, no entries or an entry size other than sizeof(RAWINPUTDEVICE):
  ERROR_INVALID_PARAMETER. Every entry is checked before any is applied, so
  one bad entry changes nothing. Then each entry in turn is added (or moved
  to its new mode) or, with RIDEV_REMOVE, removed -- removing a usage that
  was never registered is not an error -- and the legacy flags are brought
  up to date. The input thread then starts, or changes the hooks and device
  readers it runs, before this function returns: input arriving after a
  successful registration is delivered.
===========================================================================*/
BOOL WINAPI ExUserRegisterRawInputDevices(const RAWINPUTDEVICE *pRawInputDevices, UINT uiNumDevices, UINT cbSize)
{
    BOOL succeeded = TRUE;
    UINT index;

    if (pRawInputDevices == NULL || uiNumDevices == 0 || cbSize != sizeof(RAWINPUTDEVICE)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    for (index = 0; index < uiNumDevices; index++)
        if (!ValidateRequest(&pRawInputDevices[index])) return FALSE;

    ExRawLock();
    for (index = 0; index < uiNumDevices && succeeded; index++) {
        const RAWINPUTDEVICE *device = &pRawInputDevices[index];
        EXRAW_REQUEST *existing = SearchRequest(device->usUsagePage, device->usUsage);
        if (!(device->dwFlags & RIDEV_REMOVE)) {
            succeeded = SetProcDeviceRequest(device, existing);
        } else if (existing != NULL) {
            ReleaseEntry(existing);              /* FreeHidProcessRequest */
            existing->kind = 0;
            existing->target = NULL;
        }
    }
    AdjustLegacyDeviceFlags();
    ExRawUnlock();

    ExRawApplyRegistrations();
    return succeeded;
}

/*===========================================================================
  GetRegisteredRawInputDevices (NtUserGetRegisteredRawInputDevices,
  _GetRegisteredRawInputDevices)

  The process's registrations as RAWINPUTDEVICEs, sorted by usage page and
  usage. An inclusion reports RIDEV_INPUTSINK, RIDEV_NOLEGACY for the
  keyboard and the mouse when the process has it, RIDEV_NOHOTKEYS and
  RIDEV_APPKEYS for the keyboard and RIDEV_CAPTUREMOUSE for the mouse, and
  its window; a page-only entry RIDEV_PAGEONLY, RIDEV_INPUTSINK and its
  window; an exclusion RIDEV_EXCLUDE alone.

  cbSize other than sizeof(RAWINPUTDEVICE): ERROR_INVALID_PARAMETER. No
  buffer: the count through puiNumDevices, result 0. A buffer with a count
  of 0: ERROR_INVALID_PARAMETER; too small: the count and
  ERROR_INSUFFICIENT_BUFFER. Otherwise the entries are written and their
  count returned.
===========================================================================*/
static DWORD ReportedFlags(const EXRAW_REQUEST *request)
{
    DWORD flags = (request->flags & EXRAW_REQUEST_SINK) ? RIDEV_INPUTSINK : 0;
    if (request->kind == EXRAW_REQUEST_PAGEONLY) return flags | RIDEV_PAGEONLY;
    if (request->kind == EXRAW_REQUEST_EXCLUDE) return RIDEV_EXCLUDE;
    if ((IsKeyboardUsage(request->usagePage, request->usage) && (g_legacyFlags & EXRAW_LEGACY_KEYBOARD_NOLEGACY)) ||
        (IsMouseUsage(request->usagePage, request->usage) && (g_legacyFlags & EXRAW_LEGACY_MOUSE_NOLEGACY)))
        flags |= RIDEV_NOLEGACY;
    if (IsKeyboardUsage(request->usagePage, request->usage)) {
        if (g_legacyFlags & EXRAW_LEGACY_NOHOTKEYS) flags |= RIDEV_NOHOTKEYS;
        if (g_legacyFlags & EXRAW_LEGACY_APPKEYS) flags |= RIDEV_APPKEYS;
    }
    if (IsMouseUsage(request->usagePage, request->usage) && (g_legacyFlags & EXRAW_LEGACY_CAPTUREMOUSE))
        flags |= RIDEV_CAPTUREMOUSE;
    return flags;
}

/* IsRawInputDeviceLarger: by usage page, then usage. */
static BOOL Larger(const RAWINPUTDEVICE *first, const RAWINPUTDEVICE *second)
{
    if (first->usUsagePage != second->usUsagePage) return first->usUsagePage > second->usUsagePage;
    return first->usUsage > second->usUsage;
}

UINT WINAPI ExUserGetRegisteredRawInputDevices(RAWINPUTDEVICE *pRawInputDevices, PUINT puiNumDevices, UINT cbSize)
{
    static const UCHAR listOrder[3] = { EXRAW_REQUEST_INCLUDE, EXRAW_REQUEST_PAGEONLY, EXRAW_REQUEST_EXCLUDE };
    UINT count = 0, written = 0, index, list;

    if (cbSize != sizeof(RAWINPUTDEVICE)) { SetLastError(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    if (puiNumDevices == NULL) { SetLastError(ERROR_NOACCESS_); return (UINT)-1; }

    ExRawLock();
    for (index = 0; index < g_requestCapacity; index++)
        if (g_requests[index].kind != 0) count++;
    if (pRawInputDevices == NULL) {
        *puiNumDevices = count;
        ExRawUnlock();
        return 0;
    }
    if (*puiNumDevices == 0) { ExRawUnlock(); SetLastError(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    if (*puiNumDevices < count) {
        *puiNumDevices = count;
        ExRawUnlock();
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return (UINT)-1;
    }
    for (list = 0; list < 3; list++) {
        for (index = 0; index < g_requestCapacity; index++) {
            const EXRAW_REQUEST *request = &g_requests[index];
            if (request->kind != listOrder[list]) continue;
            pRawInputDevices[written].usUsagePage = request->usagePage;
            pRawInputDevices[written].usUsage = request->usage;
            pRawInputDevices[written].dwFlags = ReportedFlags(request);
            pRawInputDevices[written].hwndTarget = request->target;
            written++;
        }
    }
    ExRawUnlock();

    /* SortRegisteredDevices: a Shell sort, gap halving */
    {
        UINT gap, i, j;
        for (gap = written / 2; gap > 0; gap /= 2)
            for (i = gap; i < written; i++)
                for (j = i; j >= gap && Larger(&pRawInputDevices[j - gap], &pRawInputDevices[j]); j -= gap) {
                    RAWINPUTDEVICE swap = pRawInputDevices[j];
                    pRawInputDevices[j] = pRawInputDevices[j - gap];
                    pRawInputDevices[j - gap] = swap;
                }
    }
    return written;
}
