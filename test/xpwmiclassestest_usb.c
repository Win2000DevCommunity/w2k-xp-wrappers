/*===========================================================================
  xpwmiclassestest_usb.c -- the part "/usb" of XPWMIC.EXE: the firmware revision
                            of USB devices (root\wmi, MSDeviceUI_FirmwareRevision).

  Every USB device that works has to be there, with the revision that is in its
  hardware identifier, and nothing else. Then a device goes and comes back
  (IOCTL_USB_HUB_CYCLE_PORT) many times, while WMI is asked for the revisions
  without a pause: each time its instance has to be there again. On a machine
  without a USB device only the class is looked at.
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) LONG WINAPI RegEnumKeyExW(HKEY, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, PVOID);

#define USB_DEVICES             L"SYSTEM\\CurrentControlSet\\Enum\\USB"
#define NAME_CHARACTERS         200
#define DEVICES_AT_MOST         32u
#define COMES_WITHIN_MS         60000u
#define CYCLES                  12u

static WBEM_SERVICES *g_wmi;                    /* root\wmi */

/*---------------------------------------------------------------------------
  The devices that work now, as Plug and Play keeps them.
---------------------------------------------------------------------------*/
typedef struct { WCHAR Instance[TEXT_CHARACTERS], Revision[8]; } USB_DEVICE;
static USB_DEVICE g_devices[DEVICES_AT_MOST];
static DWORD      g_deviceCount;

static BOOL ReadText(HKEY key, LPCWSTR subKey, LPCWSTR name, WCHAR *text, DWORD characters)
{
    HKEY opened;
    DWORD bytes = (characters - 1) * sizeof(WCHAR);
    BOOL isRead;
    if (RegOpenKeyExW(key, subKey, 0, KEY_READ_, &opened) != 0) return FALSE;
    isRead = RegQueryValueExW(opened, name, NULL, NULL, (BYTE *)text, &bytes) == 0;
    RegCloseKey(opened);
    text[isRead ? bytes / sizeof(WCHAR) : 0] = 0;
    return isRead;
}

/* One device's instance key. A driver has it when "Control" says which one. */
static void AddDevice(HKEY key, LPCWSTR instance)
{
    static WCHAR hardwareId[TEXT_CHARACTERS], service[TEXT_CHARACTERS];
    USB_DEVICE *device = &g_devices[g_deviceCount];
    DWORD at, digit;
    if (g_deviceCount == DEVICES_AT_MOST || !ReadText(key, L"Control", L"ActiveService", service, TEXT_CHARACTERS) ||
        !ReadText(key, NULL, L"HardwareID", hardwareId, TEXT_CHARACTERS) || Contains(hardwareId, L"&MI_")) return;
    for (at = 0; hardwareId[at] != 0 && !(hardwareId[at] == '&' && (hardwareId[at + 1] | 0x20) == 'r' && hardwareId[at + 4] == '_'); at++) { }
    if (hardwareId[at] == 0) return;                                    /* a root hub: it is no device on a port */
    SetText(device->Instance, L"USB\\");
    Append(device->Instance, instance);
    for (digit = 0; digit < 4; digit++) device->Revision[digit < 2 ? digit : digit + 1] = hardwareId[at + 5 + digit];
    device->Revision[2] = '.';
    device->Revision[5] = 0;
    g_deviceCount++;
}

static void FindDevices(void)
{
    WCHAR kind[NAME_CHARACTERS], name[NAME_CHARACTERS], path[TEXT_CHARACTERS];
    DWORD kindIndex, index, characters;
    HKEY devices, ofKind, device;
    g_deviceCount = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, USB_DEVICES, 0, KEY_READ_, &devices) != 0) return;
    for (kindIndex = 0; characters = NAME_CHARACTERS, RegEnumKeyExW(devices, kindIndex, kind, &characters, NULL, NULL, NULL, NULL) == 0; kindIndex++) {
        if (RegOpenKeyExW(devices, kind, 0, KEY_READ_, &ofKind) != 0) continue;
        for (index = 0; characters = NAME_CHARACTERS, RegEnumKeyExW(ofKind, index, name, &characters, NULL, NULL, NULL, NULL) == 0; index++) {
            if (RegOpenKeyExW(ofKind, name, 0, KEY_READ_, &device) != 0) continue;
            SetText(path, kind);
            Append(path, L"\\");
            Append(path, name);
            AddDevice(device, path);
            RegCloseKey(device);
        }
        RegCloseKey(ofKind);
    }
    RegCloseKey(devices);
}

/*---------------------------------------------------------------------------
  What the class says about them.
---------------------------------------------------------------------------*/
/* How many instances there are: a class whose block nobody has is an error for WMI. */
static DWORD CountInstances(void)
{
    static FOUND found;
    DWORD count;
    Find(g_wmi, L"SELECT * FROM MSDeviceUI_FirmwareRevision", &found);
    count = found.Count;
    Forget(&found);
    return count;
}

static void CheckRevisions(void)
{
    static FOUND found;
    DWORD device, index;
    FindDevices();
    Info("USB devices", g_deviceCount);
    Find(g_wmi, L"SELECT * FROM MSDeviceUI_FirmwareRevision", &found);
    Same("an instance for each", found.Count, g_deviceCount);
    for (device = 0; device < g_deviceCount; device++) {
        WCHAR name[TEXT_CHARACTERS];
        BSTR revision = NULL;
        SetText(name, g_devices[device].Instance);
        Append(name, L"_0");                    /* WMI numbers the instances of a device */
        for (index = 0; index < found.Count && revision == NULL; index++) {
            BSTR itsName = TextOf(found.Object[index], L"InstanceName");
            if (itsName != NULL && lstrcmpiW(itsName, name) == 0) {
                revision = TextOf(found.Object[index], L"FirmwareRevision");
                Same("it is active", NumberIn(found.Object[index], L"Active") != 0, TRUE);
            }
            SysFreeString(itsName);
        }
        InfoText("device", g_devices[device].Instance);
        if (Check(revision != NULL, "it is there", device)) SameText("its firmware's revision", revision, g_devices[device].Revision);
        SysFreeString(revision);
    }
    Forget(&found);
}

/*---------------------------------------------------------------------------
  A device goes and comes back.
---------------------------------------------------------------------------*/
#define USB_GET_ROOT_HUB_NAME               0x00220408UL        /* asked of a controller */
#define USB_GET_NODE_INFORMATION            0x00220408UL        /* asked of a hub        */
#define USB_GET_NODE_CONNECTION_INFORMATION 0x0022040CUL
#define USB_HUB_CYCLE_PORT                  0x00220444UL
#define NODE_INFORMATION_BYTES              0x4Cu
#define PORT_COUNT_AT                       6u                  /* HubDescriptor.bNumberOfPorts */
#pragma pack(push, 1)
typedef struct { DWORD Port; BYTE Descriptor[18], Configuration, Speed, IsHub; WORD Address; DWORD OpenPipes, Status; BYTE Pipes[30 * 11]; } CONNECTION;
typedef struct { DWORD Length; WCHAR Name[NAME_CHARACTERS]; } HUB_NAME;
#pragma pack(pop)

static BOOL Ask(HANDLE device, DWORD code, PVOID buffer, DWORD bytes)
{
    DWORD returned;
    return DeviceIoControl(device, code, buffer, bytes, buffer, bytes, &returned, NULL);
}

static HANDLE OpenDevice(LPCWSTR name) { return CreateFileW(name, GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL); }

/* A controller's own hub with a device on one of its ports that is no hub, or INVALID_HANDLE_VALUE_. */
static HANDLE FindHub(DWORD *port)
{
    static WCHAR name[TEXT_CHARACTERS];
    DWORD controller;
    for (controller = 0; controller < 8; controller++) {
        BYTE information[NODE_INFORMATION_BYTES];
        CONNECTION connection;
        HUB_NAME root;
        HANDLE device, hub;
        SetText(name, L"\\\\.\\HCD");
        AppendNumber(name, controller);
        device = OpenDevice(name);
        if (device == INVALID_HANDLE_VALUE_) continue;
        memset(&root, 0, sizeof(root));
        SetText(name, L"\\\\.\\");
        if (Ask(device, USB_GET_ROOT_HUB_NAME, &root, sizeof(root))) Append(name, root.Name);
        CloseHandle(device);
        hub = OpenDevice(name);
        if (hub == INVALID_HANDLE_VALUE_) continue;
        memset(information, 0, sizeof(information));
        Ask(hub, USB_GET_NODE_INFORMATION, information, sizeof(information));
        for (*port = 1; *port <= information[PORT_COUNT_AT]; (*port)++) {
            memset(&connection, 0, sizeof(connection));
            connection.Port = *port;
            if (Ask(hub, USB_GET_NODE_CONNECTION_INFORMATION, &connection, sizeof(connection)) && connection.Address != 0 && !connection.IsHub) return hub;
        }
        CloseHandle(hub);
    }
    return INVALID_HANDLE_VALUE_;
}

static void CheckComingAndGoing(void)
{
    DWORD cycle[2], round, before = CountInstances(), port = 0, asked = 0, gone = 0, late = 0;
    HANDLE hub = FindHub(&port);
    if (hub == INVALID_HANDLE_VALUE_) { Info("no device that could go", 0); return; }
    for (round = 0; round < CYCLES; round++) {
        DWORD begin = GetTickCount(), count;
        cycle[0] = port;
        cycle[1] = 0;
        if (!Ask(hub, USB_HUB_CYCLE_PORT, cycle, sizeof(cycle))) { Same("the device goes and comes back", GetLastError(), 0); break; }
        /* Asked all the time while it goes and its driver starts again; Windows XP gives it back so soon that
           one may not see it gone. */
        do {
            count = CountInstances();
            asked++;
            if (count == before - 1) gone++;
            else if (count != before) Same("only that one goes", count, before - 1);
        } while (GetTickCount() - begin < 4000 || (count != before && GetTickCount() - begin < COMES_WITHIN_MS));
        if (count != before) late++;
    }
    Same("times it went and came back", round, CYCLES);
    Same("times it did not come back", late, 0);
    Info("times asked meanwhile", asked);
    Info("... and it was gone", gone);
    CloseHandle(hub);
}

void CheckUsbDevices(void)
{
    WBEM_OBJECT *classObject;
    g_part = "usb";
    if (!Same("root\\wmi", (DWORD)Connect(L"root\\wmi", &g_wmi), 0)) return;
    classObject = GetOne(g_wmi, L"MSDeviceUI_FirmwareRevision");
    if (Check(classObject != NULL, "the class of firmware revisions", 0)) CheckMembers(classObject, L"Active InstanceName FirmwareRevision");
    Release(classObject);
    CheckRevisions();
    CheckComingAndGoing();
    CheckRevisions();
    Release(g_wmi);
}
