/*===========================================================================
  exuser_rawdevices.c -- the raw input device list and device information:
                         GetRawInputDeviceList, GetRawInputDeviceInfoW,
                         GetRawInputDeviceInfoA.

  Where Windows XP's list comes from
  ----------------------------------
  Windows XP's win32k asks the Plug and Play manager, at start-up, to be told
  about every mouse, keyboard and HID device interface (in that order, each
  request including the interfaces that already exist), and keeps one record
  per interface it is told about, newest first. The Plug and Play manager
  reports a class's existing interfaces in the order of their keys under
  HKLM\SYSTEM\CurrentControlSet\Control\DeviceClasses\{class}, so the list
  reads: HID collections in reverse key order, then keyboards in reverse key
  order, then mice in reverse key order -- and every device that arrives
  later goes in front of them all.

  User mode reaches the same Plug and Play manager list with
  CM_Get_Device_Interface_ListW (setupapi.dll on Windows 2000), which returns
  each interface's symbolic link exactly as the kernel stores it (the
  "SymbolicLink" value: "\\?\" + the device instance path with '\' as '#' +
  "#{class guid}", in the instance path's own letter case). Windows XP's
  RIDI_DEVICENAME is the kernel's spelling of the same link, "\??\...". This
  file enumerates the three classes the same way and keeps the same order:
  every device it has not seen before is placed in front of the ones it has.

  Two kinds of mice and keyboards have no interface. Before it asks the Plug and
  Play manager for a class, win32k (OpenMultiplePortDevice) opens the devices the
  class driver makes for drivers from before Plug and Play,
  \Device\PointerClassLegacy0 to 9 and \Device\KeyboardClassLegacy0 to 9; and with
  ConnectMultiplePorts in the class driver's Parameters key it opens
  \Device\PointerClass0 or \Device\KeyboardClass0, where the class driver brings
  all devices together, and nothing else. Windows XP lists them under these
  names. They are there from the start of Windows and never leave, so this file
  looks for them once.

  What Windows XP reports about each device
  -----------------------------------------
  * a mouse: the MOUSE_ATTRIBUTES its class driver returns for
    IOCTL_MOUSE_QUERY_ATTRIBUTES -- identifier, number of buttons, sample
    rate;
  * a keyboard: the KEYBOARD_ATTRIBUTES for IOCTL_KEYBOARD_QUERY_ATTRIBUTES --
    mode, function keys, indicators, total keys -- with the type and subtype
    taken from the keyboard's WMI "MSKeyboard_ExtendedID" block when its port
    driver provides one, else from the attributes' KEYBOARD_ID;
  * a HID top-level collection: vendor, product and version from
    IOCTL_HID_GET_COLLECTION_INFORMATION, and the usage page and usage from
    the collection's preparsed data (IOCTL_HID_GET_COLLECTION_DESCRIPTOR,
    read with hid.dll's HidP_GetCaps). The legacy pointing devices and
    keyboards that a HID collection can also be -- generic desktop usages
    pointer (1), mouse (2), keyboard (6) and system control (0x80) -- are
    left out of the HID list, as Windows XP leaves them out: the mice and
    keyboards among them are listed through their mouse and keyboard
    interfaces.

  Each device is opened only to be asked these questions, with no access
  rights (the class drivers answer such handles), exactly the requests
  win32k sends.

  Handles
  -------
  A device keeps the handle it was first given for the life of the process,
  as Windows XP's device objects do while the device is present. Device
  handles are EXRAW_DEVICE_HANDLE_BASE + the record's index; HRAWINPUT
  values (exuser_rawdata.c) never have bit 15 set, so neither kind of handle
  is ever mistaken for the other.
===========================================================================*/
#include "exuser_rawinput.h"

/*---------------------------------------------------------------------------
  The interface classes and the requests win32k sends.
---------------------------------------------------------------------------*/
static const EXRAW_GUID g_mouseInterfaceClass =      /* GUID_DEVINTERFACE_MOUSE */
    { 0x378DE44C, 0x56EF, 0x11D1, { 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD } };
static const EXRAW_GUID g_keyboardInterfaceClass =   /* GUID_DEVINTERFACE_KEYBOARD */
    { 0x884B96C3, 0x56EF, 0x11D1, { 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD } };
static const EXRAW_GUID g_hidInterfaceClass =        /* GUID_DEVINTERFACE_HID */
    { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
/* The WMI block "MSKeyboard_ExtendedID" ({ULONG Type; ULONG Subtype;}) that
   Windows XP's win32k (GetKbdExId) asks a keyboard for. */
static const EXRAW_GUID g_keyboardExtendedIdBlock =
    { 0x6AC4E23D, 0xA950, 0x4518, { 0x8B, 0x2B, 0xAA, 0x4D, 0xCD, 0x5F, 0xE1, 0x4A } };

#define IOCTL_MOUSE_QUERY_ATTRIBUTES          0x000F0000   /* FILE_DEVICE_MOUSE, function 0 */
#define IOCTL_KEYBOARD_QUERY_ATTRIBUTES       0x000B0000   /* FILE_DEVICE_KEYBOARD, function 0 */
#define IOCTL_HID_GET_COLLECTION_INFORMATION  0x000B01A8   /* HID_BUFFER_CTL_CODE(106) */
#define IOCTL_HID_GET_COLLECTION_DESCRIPTOR   0x000B0193   /* HID_CTL_CODE(100) */

#define FILE_SHARE_READ_      0x00000001
#define FILE_SHARE_WRITE_     0x00000002
#define OPEN_EXISTING_        3

typedef struct {                 /* MOUSE_ATTRIBUTES (ntddmou.h), 12 bytes */
    USHORT MouseIdentifier, NumberOfButtons, SampleRate;
    ULONG  InputDataQueueLength;
} EXRAW_MOUSE_ATTRIBUTES;

typedef struct {                 /* KEYBOARD_ATTRIBUTES (ntddkbd.h), 28 bytes */
    UCHAR  Type, Subtype;        /* KEYBOARD_ID */
    USHORT KeyboardMode, NumberOfFunctionKeys, NumberOfIndicators, NumberOfKeysTotal;
    ULONG  InputDataQueueLength;
    USHORT KeyRepeatMinimum[3], KeyRepeatMaximum[3];
} EXRAW_KEYBOARD_ATTRIBUTES;

typedef struct {                 /* HID_COLLECTION_INFORMATION (hidclass.h), 12 bytes */
    ULONG   DescriptorSize;
    BOOLEAN Polled;
    UCHAR   Reserved1;
    USHORT  VendorID, ProductID, VersionNumber;
} EXRAW_HID_COLLECTION_INFORMATION;

typedef struct {                 /* HIDP_CAPS (hidpi.h), 64 bytes */
    USHORT Usage, UsagePage;
    USHORT InputReportByteLength, OutputReportByteLength, FeatureReportByteLength;
    USHORT Reserved[17];
    USHORT Counts[10];
} EXRAW_HIDP_CAPS;
#define HIDP_STATUS_SUCCESS   0x00110000

/* setupapi.dll (Configuration Manager), hid.dll and advapi32.dll's WMI
   client: loaded on first use, so a process that never asks for raw input
   devices never loads them. */
typedef DWORD (WINAPI *PFN_CM_Get_Device_Interface_List_SizeW)(PULONG length, const EXRAW_GUID *interfaceClass,
                                                               PVOID deviceId, ULONG flags);
typedef DWORD (WINAPI *PFN_CM_Get_Device_Interface_ListW)(const EXRAW_GUID *interfaceClass, PVOID deviceId,
                                                          PWSTR buffer, ULONG length, ULONG flags);
typedef LONG  (WINAPI *PFN_HidP_GetCaps)(PVOID preparsedData, EXRAW_HIDP_CAPS *capabilities);
typedef ULONG (WINAPI *PFN_WmiOpenBlock)(const EXRAW_GUID *block, ULONG access, HANDLE *wmiHandle);
typedef ULONG (WINAPI *PFN_WmiCloseBlock)(HANDLE wmiHandle);
typedef ULONG (WINAPI *PFN_WmiFileHandleToInstanceNameW)(HANDLE wmiHandle, HANDLE file, PULONG characters,
                                                         PWSTR names);
typedef ULONG (WINAPI *PFN_WmiQuerySingleInstanceW)(HANDLE wmiHandle, LPCWSTR instance, PULONG size, PVOID buffer);

#define CR_SUCCESS_                         0x00000000
#define CR_BUFFER_SMALL_                    0x0000001A
#define CM_GET_DEVICE_INTERFACE_LIST_PRESENT_ 0x00000000
#define WMIGUID_QUERY_                      0x00000001

static PFN_CM_Get_Device_Interface_List_SizeW g_cmListSize;
static PFN_CM_Get_Device_Interface_ListW      g_cmList;
static PFN_HidP_GetCaps                       g_hidGetCaps;
static BOOL                                   g_librariesResolved;

/*---------------------------------------------------------------------------
  The device table.
---------------------------------------------------------------------------*/
#define EXRAW_DEVICE_HANDLE_BASE   0x00018000UL     /* handle = base + index */
#define EXRAW_MAX_DEVICES          0x4000

/* A HID collection Windows XP does not list (a legacy usage, or one whose
   description could not be read): remembered so that it is not opened and
   asked again at every enumeration, never listed. */
#define EXRAW_TYPE_UNLISTED        0xFFFFFFFFUL

static EXRAW_DEVICE **g_devices;          /* the records, indexed by handle - base */
static UINT           g_deviceCount;
static UINT           g_deviceCapacity;
static ULONG          g_arrivalCounter;   /* listOrder of the newest device */

/* Serialises whole refreshes (they query devices without the raw input
   lock held). */
static EXRAW_CRITICAL_SECTION g_refreshLock;
static BOOL                   g_refreshLockReady;

/*---------------------------------------------------------------------------
  Small string helpers.
---------------------------------------------------------------------------*/
static UINT WideLength(const WCHAR *text)
{
    UINT length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* Interface paths are compared without regard to letter case, as the
   Plug and Play manager compares them. */
static WCHAR UpcaseAscii(WCHAR character)
{
    return (character >= 'a' && character <= 'z') ? (WCHAR)(character - ('a' - 'A')) : character;
}

static BOOL SameInterfacePath(const WCHAR *first, const WCHAR *second)
{
    while (*first != 0 && UpcaseAscii(*first) == UpcaseAscii(*second)) { first++; second++; }
    return *first == 0 && *second == 0;
}

static WCHAR *DuplicateWide(const WCHAR *text)
{
    UINT length = WideLength(text);
    WCHAR *copy = (WCHAR *)ExRawAllocate((length + 1) * sizeof(WCHAR));
    if (copy != NULL) ExRawCopy(copy, text, (length + 1) * sizeof(WCHAR));
    return copy;
}

/*---------------------------------------------------------------------------
  Loading the helper libraries. The names carry no path: the loader finds
  these system DLLs in the system directory, whatever it is called and
  wherever Windows was installed.
---------------------------------------------------------------------------*/
static VOID ResolveLibraries(void)
{
    static const WCHAR setupApiName[] = { 's','e','t','u','p','a','p','i','.','d','l','l', 0 };
    static const WCHAR hidName[] = { 'h','i','d','.','d','l','l', 0 };
    HMODULE module;

    if (g_librariesResolved) return;
    module = LoadLibraryW(setupApiName);
    if (module != NULL) {
        g_cmListSize = (PFN_CM_Get_Device_Interface_List_SizeW)GetProcAddress(module,
                                                                              "CM_Get_Device_Interface_List_SizeW");
        g_cmList = (PFN_CM_Get_Device_Interface_ListW)GetProcAddress(module, "CM_Get_Device_Interface_ListW");
    }
    module = LoadLibraryW(hidName);
    if (module != NULL)
        g_hidGetCaps = (PFN_HidP_GetCaps)GetProcAddress(module, "HidP_GetCaps");
    g_librariesResolved = TRUE;
}

/* The present interfaces of one class, as a heap block of NUL-separated
   paths ending with an empty string; NULL when there are none. */
static WCHAR *ReadInterfaceList(const EXRAW_GUID *interfaceClass)
{
    WCHAR *list;
    ULONG length;
    DWORD result;
    int attempt;

    if (g_cmListSize == NULL || g_cmList == NULL) return NULL;
    for (attempt = 0; attempt < 4; attempt++) {
        length = 0;
        if (g_cmListSize(&length, interfaceClass, NULL, CM_GET_DEVICE_INTERFACE_LIST_PRESENT_) != CR_SUCCESS_ ||
            length <= 1)
            return NULL;
        list = (WCHAR *)ExRawAllocate(length * sizeof(WCHAR));
        if (list == NULL) return NULL;
        result = g_cmList(interfaceClass, NULL, list, length, CM_GET_DEVICE_INTERFACE_LIST_PRESENT_);
        if (result == CR_SUCCESS_) return list;
        ExRawFree(list);
        if (result != CR_BUFFER_SMALL_) return NULL;     /* a device arrived in between: ask again */
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  Asking a device what Windows XP's win32k asks it.
---------------------------------------------------------------------------*/
static HANDLE OpenForQuery(const WCHAR *interfacePath)
{
    /* No access rights: enough for the class drivers' query requests, and
       never in the way of the window manager's own use of the device. */
    return CreateFileW(interfacePath, 0, FILE_SHARE_READ_ | FILE_SHARE_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
}

/* Is this what the kernel calls the device? In any letter case. */
BOOL ExRawDeviceHasName(const EXRAW_DEVICE *device, const WCHAR *kernelName)
{
    const WCHAR *path = device->interfacePath + device->nameOffset;
    if (device->nameOffset == 0) {               /* "\??\..." there, "\\?\..." here */
        UINT index;
        for (index = 0; index < 4; index++) if (path[index] == 0 || kernelName[index] == 0) return FALSE;
        if (kernelName[1] != '?') return FALSE;
        path += 4;
        kernelName += 4;
    }
    return SameInterfacePath(path, kernelName);
}

static VOID QueryMouse(EXRAW_DEVICE *device)
{
    EXRAW_MOUSE_ATTRIBUTES attributes;
    DWORD returned = 0;
    HANDLE file = OpenForQuery(device->interfacePath);
    if (file == INVALID_HANDLE_VALUE) return;
    ExRawZero(&attributes, sizeof(attributes));
    if (DeviceIoControl(file, IOCTL_MOUSE_QUERY_ATTRIBUTES, NULL, 0, &attributes, sizeof(attributes), &returned,
                        NULL)) {
        device->info[0] = attributes.MouseIdentifier;     /* RID_DEVICE_INFO_MOUSE.dwId */
        device->info[1] = attributes.NumberOfButtons;     /* .dwNumberOfButtons */
        device->info[2] = attributes.SampleRate;          /* .dwSampleRate */
    }
    CloseHandle(file);
}

/* GetKbdExId: the keyboard's WMI "MSKeyboard_ExtendedID" block, when its
   port driver registers one. TRUE with the type and subtype on success. */
static BOOL QueryKeyboardExtendedId(HANDLE keyboard, DWORD *type, DWORD *subtype)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    PFN_WmiOpenBlock openBlock;
    PFN_WmiCloseBlock closeBlock;
    PFN_WmiFileHandleToInstanceNameW instanceOf;
    PFN_WmiQuerySingleInstanceW querySingle;
    HMODULE advapi = GetModuleHandleW(advapiName);
    HANDLE block = NULL;
    WCHAR *instanceName = NULL;
    BYTE *answer = NULL;
    ULONG characters = 0, size = 0;
    BOOL found = FALSE;

    if (advapi == NULL) return FALSE;
    openBlock = (PFN_WmiOpenBlock)GetProcAddress(advapi, "WmiOpenBlock");
    closeBlock = (PFN_WmiCloseBlock)GetProcAddress(advapi, "WmiCloseBlock");
    instanceOf = (PFN_WmiFileHandleToInstanceNameW)GetProcAddress(advapi, "WmiFileHandleToInstanceNameW");
    querySingle = (PFN_WmiQuerySingleInstanceW)GetProcAddress(advapi, "WmiQuerySingleInstanceW");
    if (openBlock == NULL || closeBlock == NULL || instanceOf == NULL || querySingle == NULL) return FALSE;
    if (openBlock(&g_keyboardExtendedIdBlock, WMIGUID_QUERY_, &block) != ERROR_SUCCESS) return FALSE;

    /* the WMI instance name of the device the handle is open on */
    instanceOf(block, keyboard, &characters, NULL);
    if (characters != 0 && (instanceName = (WCHAR *)ExRawAllocate((characters + 1) * sizeof(WCHAR))) != NULL &&
        instanceOf(block, keyboard, &characters, instanceName) == ERROR_SUCCESS) {
        /* WNODE_SINGLE_INSTANCE: the data block's offset is at +0x38 */
        querySingle(block, instanceName, &size, NULL);
        if (size >= 0x40 && (answer = (BYTE *)ExRawAllocate(size)) != NULL &&
            querySingle(block, instanceName, &size, answer) == ERROR_SUCCESS) {
            ULONG dataOffset = *(ULONG *)(answer + 0x38);
            if (dataOffset + 8 <= size) {
                *type = *(DWORD *)(answer + dataOffset);
                *subtype = *(DWORD *)(answer + dataOffset + 4);
                found = TRUE;
            }
        }
    }
    if (answer != NULL) ExRawFree(answer);
    if (instanceName != NULL) ExRawFree(instanceName);
    closeBlock(block);
    return found;
}

static VOID QueryKeyboard(EXRAW_DEVICE *device)
{
    EXRAW_KEYBOARD_ATTRIBUTES attributes;
    DWORD returned = 0, type, subtype;
    HANDLE file = OpenForQuery(device->interfacePath);
    if (file == INVALID_HANDLE_VALUE) return;
    ExRawZero(&attributes, sizeof(attributes));
    if (DeviceIoControl(file, IOCTL_KEYBOARD_QUERY_ATTRIBUTES, NULL, 0, &attributes, sizeof(attributes), &returned,
                        NULL)) {
        type = attributes.Type;
        subtype = attributes.Subtype;
        QueryKeyboardExtendedId(file, &type, &subtype);   /* overrides the KEYBOARD_ID when present */
        device->info[0] = type;                           /* RID_DEVICE_INFO_KEYBOARD.dwType */
        device->info[1] = subtype;                        /* .dwSubType */
        device->info[2] = attributes.KeyboardMode;        /* .dwKeyboardMode */
        device->info[3] = attributes.NumberOfFunctionKeys;
        device->info[4] = attributes.NumberOfIndicators;
        device->info[5] = attributes.NumberOfKeysTotal;
    }
    CloseHandle(file);
}

/* A HID collection: its identity and capabilities, and whether Windows XP
   lists it. FALSE leaves the record unlisted. */
static BOOL QueryHidCollection(EXRAW_DEVICE *device)
{
    EXRAW_HID_COLLECTION_INFORMATION information;
    EXRAW_HIDP_CAPS capabilities;
    DWORD returned = 0;
    BOOL listed = FALSE;
    HANDLE file;

    if (g_hidGetCaps == NULL) return FALSE;
    file = OpenForQuery(device->interfacePath);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ExRawZero(&information, sizeof(information));
    if (DeviceIoControl(file, IOCTL_HID_GET_COLLECTION_INFORMATION, NULL, 0, &information, sizeof(information),
                        &returned, NULL) && information.DescriptorSize != 0 &&
        (device->preparsedData = (BYTE *)ExRawAllocate(information.DescriptorSize)) != NULL &&
        DeviceIoControl(file, IOCTL_HID_GET_COLLECTION_DESCRIPTOR, NULL, 0, device->preparsedData,
                        information.DescriptorSize, &returned, NULL)) {
        device->preparsedSize = information.DescriptorSize;
        ExRawZero(&capabilities, sizeof(capabilities));
        if (g_hidGetCaps(device->preparsedData, &capabilities) == HIDP_STATUS_SUCCESS) {
            device->usagePage = capabilities.UsagePage;
            device->usage = capabilities.Usage;
            device->inputReportLength = capabilities.InputReportByteLength;
            /* xxxHidCreateDeviceInfo: generic desktop pointer, mouse,
               keyboard and system control collections are not HID devices
               to raw input. */
            listed = capabilities.UsagePage != HID_PAGE_GENERIC_DESKTOP || capabilities.Usage == 0 ||
                     (capabilities.Usage > HID_USAGE_MOUSE && capabilities.Usage != HID_USAGE_KEYBOARD &&
                      capabilities.Usage != HID_USAGE_SYSTEM_CONTROL);
            device->info[0] = information.VendorID;                 /* RID_DEVICE_INFO_HID.dwVendorId */
            device->info[1] = information.ProductID;                /* .dwProductId */
            device->info[2] = information.VersionNumber;            /* .dwVersionNumber */
            device->info[3] = capabilities.UsagePage | ((DWORD)capabilities.Usage << 16);  /* .usUsagePage, .usUsage */
        }
    }
    CloseHandle(file);
    if (!listed && device->preparsedData != NULL) {
        ExRawFree(device->preparsedData);
        device->preparsedData = NULL;
        device->preparsedSize = 0;
    }
    return listed;
}

/*---------------------------------------------------------------------------
  Refreshing the table.
---------------------------------------------------------------------------*/
static EXRAW_DEVICE *FindByPath(const WCHAR *interfacePath)
{
    UINT index;
    for (index = 0; index < g_deviceCount; index++)
        if (SameInterfacePath(g_devices[index]->interfacePath, interfacePath)) return g_devices[index];
    return NULL;
}

static BOOL AppendDevice(EXRAW_DEVICE *device)
{
    if (g_deviceCount == g_deviceCapacity) {
        UINT capacity = g_deviceCapacity == 0 ? 16 : g_deviceCapacity * 2;
        EXRAW_DEVICE **grown;
        if (capacity > EXRAW_MAX_DEVICES) return FALSE;
        grown = (EXRAW_DEVICE **)(g_devices == NULL ? ExRawAllocate(capacity * sizeof(EXRAW_DEVICE *))
                                                    : ExRawReallocate(g_devices, capacity * sizeof(EXRAW_DEVICE *)));
        if (grown == NULL) return FALSE;
        g_devices = grown;
        g_deviceCapacity = capacity;
    }
    device->handle = (HANDLE)(ULONG_PTR)(EXRAW_DEVICE_HANDLE_BASE + g_deviceCount);
    g_devices[g_deviceCount++] = device;
    return TRUE;
}

/* A device that is there: marked present when it is in the table, else asked
   what Windows XP asks (outside the raw input lock) and added, newest first.
   nameOffset: 0 for an interface's path. FALSE when there is no memory. */
static BOOL ListDevice(const WCHAR *path, USHORT nameOffset, DWORD type)
{
    EXRAW_DEVICE *known, *device;
    BOOL listed = TRUE, added;

    ExRawLock();
    known = FindByPath(path);
    if (known != NULL) known->present = TRUE;
    ExRawUnlock();
    if (known != NULL) return TRUE;

    device = (EXRAW_DEVICE *)ExRawAllocate(sizeof(EXRAW_DEVICE));
    if (device == NULL) return FALSE;
    device->interfacePath = DuplicateWide(path);
    if (device->interfacePath == NULL) { ExRawFree(device); return FALSE; }
    device->nameOffset = nameOffset;
    device->nameCharacters = (USHORT)(WideLength(path) - nameOffset);
    device->type = type;
    if (type == RIM_TYPEMOUSE) QueryMouse(device);
    else if (type == RIM_TYPEKEYBOARD) QueryKeyboard(device);
    else listed = QueryHidCollection(device);
    if (!listed) device->type = EXRAW_TYPE_UNLISTED;
    device->present = TRUE;

    ExRawLock();
    device->listOrder = ++g_arrivalCounter;      /* in front of every earlier device */
    added = AppendDevice(device);
    ExRawUnlock();
    if (!added) {
        ExRawFree(device->interfacePath);
        if (device->preparsedData != NULL) ExRawFree(device->preparsedData);
        ExRawFree(device);
    }
    return added;
}

static VOID RefreshInterfaces(const EXRAW_GUID *interfaceClass, DWORD type)
{
    WCHAR *list = ReadInterfaceList(interfaceClass), *path;
    if (list == NULL) return;
    for (path = list; *path != 0; path += WideLength(path) + 1) if (!ListDevice(path, 0, type)) break;
    ExRawFree(list);
}

/*---------------------------------------------------------------------------
  The mice and keyboards without an interface (see the top). CreateFileW
  reaches a device by its own name through the object manager's root.
---------------------------------------------------------------------------*/
#define OBJECT_ROOT_CHARACTERS   14                       /* "\\?\GLOBALROOT" */
#define LEGACY_DEVICES           10

typedef struct {
    DWORD        type;
    const WCHAR *allTogether;                             /* with ConnectMultiplePorts */
    const WCHAR *legacy;                                  /* ... and without: the last digit counts up */
    const WCHAR *parameters;                              /* the class driver's key under HKEY_LOCAL_MACHINE */
} EXRAW_NAMED_DEVICES;

static const EXRAW_NAMED_DEVICES g_namedMice = {
    RIM_TYPEMOUSE, L"\\\\?\\GLOBALROOT\\Device\\PointerClass0", L"\\\\?\\GLOBALROOT\\Device\\PointerClassLegacy0",
    L"SYSTEM\\CurrentControlSet\\Services\\Mouclass\\Parameters" };
static const EXRAW_NAMED_DEVICES g_namedKeyboards = {
    RIM_TYPEKEYBOARD, L"\\\\?\\GLOBALROOT\\Device\\KeyboardClass0", L"\\\\?\\GLOBALROOT\\Device\\KeyboardClassLegacy0",
    L"SYSTEM\\CurrentControlSet\\Services\\Kbdclass\\Parameters" };
static BOOL g_namedDevicesListed;

typedef LONG (WINAPI *PFN_RegOpenKeyExW)(HANDLE key, LPCWSTR subkey, DWORD options, DWORD access, HANDLE *result);
typedef LONG (WINAPI *PFN_RegQueryValueExW)(HANDLE key, LPCWSTR value, PDWORD reserved, PDWORD type, PVOID data, PDWORD size);
typedef LONG (WINAPI *PFN_RegCloseKey)(HANDLE key);
#define HKEY_LOCAL_MACHINE_      ((HANDLE)(ULONG_PTR)(LONG)0x80000002)
#define KEY_QUERY_VALUE_         0x0001
#define REG_DWORD_               4

static BOOL ClassConnectsMultiplePorts(const WCHAR *parameters)
{
    static const WCHAR advapiName[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    static const WCHAR valueName[] = L"ConnectMultiplePorts";
    HMODULE advapi = LoadLibraryW(advapiName);
    PFN_RegOpenKeyExW openKey = (PFN_RegOpenKeyExW)GetProcAddress(advapi, "RegOpenKeyExW");
    PFN_RegQueryValueExW queryValue = (PFN_RegQueryValueExW)GetProcAddress(advapi, "RegQueryValueExW");
    PFN_RegCloseKey closeKey = (PFN_RegCloseKey)GetProcAddress(advapi, "RegCloseKey");
    DWORD value = 0, type = 0, size = sizeof(value);
    HANDLE key;
    if (openKey == NULL || queryValue == NULL || closeKey == NULL) return FALSE;
    if (openKey(HKEY_LOCAL_MACHINE_, parameters, 0, KEY_QUERY_VALUE_, &key) != ERROR_SUCCESS) return FALSE;
    if (queryValue(key, valueName, NULL, &type, &value, &size) != ERROR_SUCCESS || type != REG_DWORD_) value = 0;
    closeKey(key);
    return value != 0;
}

static VOID ListNamedDevice(const WCHAR *path, DWORD type)
{
    HANDLE file = OpenForQuery(path);
    if (file == INVALID_HANDLE_VALUE) return;
    CloseHandle(file);
    ListDevice(path, OBJECT_ROOT_CHARACTERS, type);
}

static VOID ListNamedDevices(const EXRAW_NAMED_DEVICES *devices)
{
    WCHAR path[48];
    UINT last = WideLength(devices->legacy) - 1, number;
    if (ClassConnectsMultiplePorts(devices->parameters)) {
        ListNamedDevice(devices->allTogether, devices->type);
        return;
    }
    ExRawCopy(path, devices->legacy, (last + 2) * sizeof(WCHAR));
    for (number = 0; number < LEGACY_DEVICES; number++) {
        path[last] = (WCHAR)('0' + number);
        ListNamedDevice(path, devices->type);
    }
}

BOOL ExRawRefreshDevices(void)
{
    UINT index;

    if (!g_refreshLockReady) return FALSE;
    EnterCriticalSection(&g_refreshLock);
    ResolveLibraries();
    ExRawLock();
    for (index = 0; index < g_deviceCount; index++) g_devices[index]->present = g_devices[index]->nameOffset != 0;
    ExRawUnlock();
    /* xxxRegisterForDeviceClassNotifications' order: mice, keyboards, HID, the
       devices without an interface first in their class */
    if (!g_namedDevicesListed) ListNamedDevices(&g_namedMice);
    RefreshInterfaces(&g_mouseInterfaceClass, RIM_TYPEMOUSE);
    if (!g_namedDevicesListed) ListNamedDevices(&g_namedKeyboards);
    RefreshInterfaces(&g_keyboardInterfaceClass, RIM_TYPEKEYBOARD);
    RefreshInterfaces(&g_hidInterfaceClass, RIM_TYPEHID);
    g_namedDevicesListed = TRUE;
    LeaveCriticalSection(&g_refreshLock);
    return TRUE;
}

/*---------------------------------------------------------------------------
  Lookups for the other raw input files (raw input lock held).
---------------------------------------------------------------------------*/
EXRAW_DEVICE *ExRawDeviceFromHandle(HANDLE handle)
{
    ULONG_PTR value = (ULONG_PTR)handle;
    if (value < EXRAW_DEVICE_HANDLE_BASE || value - EXRAW_DEVICE_HANDLE_BASE >= g_deviceCount) return NULL;
    if (g_devices[value - EXRAW_DEVICE_HANDLE_BASE]->type == EXRAW_TYPE_UNLISTED) return NULL;
    return g_devices[value - EXRAW_DEVICE_HANDLE_BASE];
}

EXRAW_DEVICE *ExRawDeviceAt(UINT index) { return index < g_deviceCount ? g_devices[index] : NULL; }
UINT          ExRawDeviceCount(void) { return g_deviceCount; }

/* The device a hardware event of this type is attributed to: Windows 2000
   tells a low-level hook that the keyboard or the mouse produced an event,
   not which one, so the newest present device of the type -- the first one
   Windows XP's list shows -- stands for them all (with one keyboard and one
   mouse, as most machines have, that is exactly the device). */
HANDLE ExRawPrimaryDevice(DWORD type)
{
    EXRAW_DEVICE *best = NULL;
    UINT index;
    for (index = 0; index < g_deviceCount; index++) {
        EXRAW_DEVICE *device = g_devices[index];
        if (device->type == type && device->present && (best == NULL || device->listOrder > best->listOrder))
            best = device;
    }
    return best != NULL ? best->handle : NULL;
}

/* The listed devices in Windows XP's order (newest first), into `out`
   (room for `capacity`); returns how many there are in all. */
static UINT CollectListedDevices(EXRAW_DEVICE **out, UINT capacity)
{
    UINT count = 0, index;
    for (index = 0; index < g_deviceCount; index++) {
        EXRAW_DEVICE *device = g_devices[index];
        UINT position;
        if (!device->present || device->type == EXRAW_TYPE_UNLISTED) continue;
        if (out != NULL && count < capacity) {
            /* insertion by descending arrival */
            position = count;
            while (position > 0 && out[position - 1]->listOrder < device->listOrder) {
                out[position] = out[position - 1];
                position--;
            }
            out[position] = device;
        }
        count++;
    }
    return count;
}

/*===========================================================================
  GetRawInputDeviceList (NtUserGetRawInputDeviceList)

  cbSize must be sizeof(RAWINPUTDEVICELIST); with no list the count is
  returned through puiNumDevices and the result is 0; a list too small gets
  the count and ERROR_INSUFFICIENT_BUFFER; otherwise the handles and types
  are written and the count returned (puiNumDevices is left as it was).
===========================================================================*/
UINT WINAPI ExUserGetRawInputDeviceList(RAWINPUTDEVICELIST *pRawInputDeviceList, PUINT puiNumDevices, UINT cbSize)
{
    EXRAW_DEVICE **ordered;
    UINT count, index;

    if (cbSize != sizeof(RAWINPUTDEVICELIST)) { SetLastError(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    if (puiNumDevices == NULL) { SetLastError(ERROR_NOACCESS_); return (UINT)-1; }
    ExRawRefreshDevices();

    ExRawLock();
    count = CollectListedDevices(NULL, 0);
    if (pRawInputDeviceList == NULL) {
        *puiNumDevices = count;
        ExRawUnlock();
        return 0;
    }
    if (*puiNumDevices < count) {
        *puiNumDevices = count;
        ExRawUnlock();
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return (UINT)-1;
    }
    ordered = (EXRAW_DEVICE **)ExRawAllocate((count + 1) * sizeof(EXRAW_DEVICE *));
    if (ordered == NULL) {
        ExRawUnlock();
        SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
        return (UINT)-1;
    }
    CollectListedDevices(ordered, count);
    for (index = 0; index < count; index++) {
        pRawInputDeviceList[index].hDevice = ordered[index]->handle;
        pRawInputDeviceList[index].dwType = ordered[index]->type;
    }
    ExRawUnlock();
    ExRawFree(ordered);
    return count;
}

/*===========================================================================
  GetRawInputDeviceInfoW (NtUserGetRawInputDeviceInfo)

    RIDI_PREPARSEDDATA  the HID collection's preparsed data (bytes; none
                        for a keyboard or a mouse);
    RIDI_DEVICENAME     "\??\..." and its terminator (characters);
    RIDI_DEVICEINFO     a RID_DEVICE_INFO, whose cbSize the caller must have
                        set to sizeof(RID_DEVICE_INFO) (bytes).

  An unknown handle: ERROR_INVALID_HANDLE; another command:
  ERROR_INVALID_PARAMETER. With no buffer the size is returned through
  pcbSize and the result is 0; a buffer too small gets the size and
  ERROR_INSUFFICIENT_BUFFER (checked before RIDI_DEVICEINFO's cbSize);
  otherwise the data is copied and its size returned.
===========================================================================*/
UINT WINAPI ExUserGetRawInputDeviceInfoW(HANDLE hDevice, UINT uiCommand, PVOID pData, PUINT pcbSize)
{
    EXRAW_DEVICE *device;
    UINT size, result;

    ExRawLock();
    device = ExRawDeviceFromHandle(hDevice);
    if (device == NULL) { ExRawUnlock(); SetLastError(ERROR_INVALID_HANDLE); return (UINT)-1; }
    switch (uiCommand) {
    case RIDI_PREPARSEDDATA: size = device->type == RIM_TYPEHID ? device->preparsedSize : 0; break;
    case RIDI_DEVICENAME:    size = device->nameCharacters + 1; break;
    case RIDI_DEVICEINFO:    size = sizeof(EXRAW_DEVICE_INFO); break;
    default:
        ExRawUnlock();
        SetLastError(ERROR_INVALID_PARAMETER);
        return (UINT)-1;
    }
    if (pcbSize == NULL) { ExRawUnlock(); SetLastError(ERROR_NOACCESS_); return (UINT)-1; }
    if (pData == NULL) { *pcbSize = size; ExRawUnlock(); return 0; }
    if (*pcbSize < size) {
        *pcbSize = size;
        ExRawUnlock();
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return (UINT)-1;
    }
    result = size;
    if (uiCommand == RIDI_DEVICEINFO) {
        EXRAW_DEVICE_INFO *info = (EXRAW_DEVICE_INFO *)pData;
        if (info->cbSize != sizeof(EXRAW_DEVICE_INFO)) {
            ExRawUnlock();
            SetLastError(ERROR_INVALID_PARAMETER);
            return (UINT)-1;
        }
        info->dwType = device->type;
        ExRawCopy(info->values, device->info, sizeof(info->values));
    } else if (uiCommand == RIDI_DEVICENAME) {
        WCHAR *name = (WCHAR *)pData;
        ExRawCopy(name, device->interfacePath + device->nameOffset, device->nameCharacters * sizeof(WCHAR));
        name[device->nameCharacters] = 0;
        if (device->nameOffset == 0 && device->nameCharacters >= 2)
            name[1] = '?';                                   /* "\\?\..." -> the kernel's "\??\..." */
    } else if (size != 0) {
        ExRawCopy(pData, device->preparsedData, size);
    }
    ExRawUnlock();
    return result;
}

/*===========================================================================
  GetRawInputDeviceInfoA -- Windows XP's user32 wrapper, step for step.

  Only RIDI_DEVICENAME differs from the wide function. The wide name is read
  into a 260-character buffer on the stack, with the caller's byte count
  passed as the character count; it is then converted into the caller's
  buffer with the system code page and the converted length returned. A size
  query, and a buffer too small, report twice the character count (room for
  a double-byte name). (Windows XP passes the caller's count through
  unchanged even beyond the stack buffer's 260 characters; here it is
  limited to the buffer -- device names are far shorter.)
===========================================================================*/
__declspec(dllimport) INT WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, INT wideLength,
                                                     LPSTR narrow, INT narrowLength, LPCSTR defaultChar,
                                                     PBOOL usedDefault);

UINT WINAPI ExUserGetRawInputDeviceInfoA(HANDLE hDevice, UINT uiCommand, PVOID pData, PUINT pcbSize)
{
    WCHAR wideName[MAX_PATH];
    LPSTR callerBuffer = (LPSTR)pData;
    UINT callerSize = 0, wideCount, result;

    if (uiCommand != RIDI_DEVICENAME)
        return ExUserGetRawInputDeviceInfoW(hDevice, uiCommand, pData, pcbSize);

    if (pData == NULL) {
        result = ExUserGetRawInputDeviceInfoW(hDevice, uiCommand, NULL, pcbSize);
        if (result == 0) { *pcbSize <<= 1; return 0; }
        return 0;   /* XP: the failure goes to WCSToMBEx with nothing to convert, which answers 0 */
    }

    callerSize = *pcbSize;
    wideCount = callerSize < MAX_PATH ? callerSize : MAX_PATH;
    result = ExUserGetRawInputDeviceInfoW(hDevice, uiCommand, wideName, &wideCount);
    if (result == (UINT)-1) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return (UINT)-1;
        *pcbSize = wideCount << 1;
        return (UINT)-1;
    }
    if (result == 0 || callerSize == 0) return 0;
    /* WCSToMBEx -> RtlUnicodeToMultiByteN: as much as fits, its length */
    {
        INT converted = WideCharToMultiByte(CP_ACP, 0, wideName, (INT)result, callerBuffer, (INT)callerSize,
                                            NULL, NULL);
        if (converted == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            /* the name does not fit: convert the part that does, as
               RtlUnicodeToMultiByteN does */
            UINT characters = result;
            while (characters > 0 && converted == 0) {
                characters--;
                converted = WideCharToMultiByte(CP_ACP, 0, wideName, (INT)characters, callerBuffer,
                                                (INT)callerSize, NULL, NULL);
            }
        }
        return (UINT)converted;
    }
}

/*---------------------------------------------------------------------------
  Process start-up.
---------------------------------------------------------------------------*/
BOOL ExRawDevicesAttach(void)
{
    InitializeCriticalSection(&g_refreshLock);
    g_refreshLockReady = TRUE;
    return TRUE;
}
