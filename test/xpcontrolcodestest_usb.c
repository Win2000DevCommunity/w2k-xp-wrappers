/*===========================================================================
  xpcontrolcodestest_usb.c -- /usb of XPCODES.EXE: the control codes of USB hubs
                              Windows XP added.

  From every USB controller (\\.\HCD0 ...) down its tree of hubs: what a hub can
  do, the attributes of its ports, the information about the device on each port
  in the form that tells its speed, against the older code; every wrong port and
  size of buffer. Then the first device that is not a hub goes and comes back
  (IOCTL_USB_HUB_CYCLE_PORT).
===========================================================================*/
#include "xpcontrolcodestest.h"

#define USB_GET_ROOT_HUB_NAME                   0x00220408UL    /* asked of a controller */
#define USB_GET_NODE_INFORMATION                0x00220408UL    /* asked of a hub        */
#define USB_GET_NODE_CONNECTION_INFORMATION     0x0022040CUL
#define USB_GET_NODE_CONNECTION_NAME            0x00220414UL
#define USB_GET_HUB_CAPABILITIES                0x0022043CUL
#define USB_GET_NODE_CONNECTION_ATTRIBUTES      0x00220440UL
#define USB_HUB_CYCLE_PORT                      0x00220444UL
#define USB_GET_NODE_CONNECTION_INFORMATION_EX  0x00220448UL
#define NAME_CHARACTERS                         200
#define NO_DEVICE                               0u              /* ConnectionStatus      */
#define DEVICE_CONNECTED                        1u

#pragma pack(push, 1)
typedef struct {
    DWORD Port; BYTE Descriptor[18], Configuration, Speed, IsHub; WORD Address; DWORD OpenPipes, Status; BYTE Pipes[30 * 11];
} CONNECTION;
#pragma pack(pop)
#define CONNECTION_BYTES                        0x23u
typedef struct { DWORD Length; WCHAR Name[NAME_CHARACTERS]; } HUB_NAME;
typedef struct { DWORD Port, Length; WCHAR Name[NAME_CHARACTERS]; } CONNECTION_NAME;

static WCHAR g_deviceHub[NAME_CHARACTERS + 4];                  /* where a device was found that is no hub */
static DWORD g_devicePort;

static HANDLE OpenHub(const WCHAR *name)
{
    return CreateFileW(name, GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
}

static DWORD AskConnection(HANDLE hub, DWORD code, DWORD port, CONNECTION *connection, DWORD length, DWORD *returned)
{
    memset(connection, 0, sizeof(*connection));
    connection->Port = port;
    return Ask(hub, code, connection, length, connection, length, returned);
}

static void TestCapabilities(HANDLE hub)
{
    BYTE room[12];
    DWORD length, returned;
    for (length = 0; length <= sizeof(room); length += 1 + (length > 4) * 3) {
        memset(room, 0xCC, sizeof(room));
        if (Ask(hub, USB_GET_HUB_CAPABILITIES, NULL, 0, room, length, &returned) != 0 || returned != (length < 4 ? length : 4)) {
            Check(FALSE, "capabilities", length);
            return;
        }
    }
    Check(TRUE, "capabilities", 0);
    Data("capabilities", room, sizeof(room));
}

static void TestPort(HANDLE hub, DWORD port)
{
    static CONNECTION older, newer;
    DWORD attributes[4], olderReturned = 0, newerReturned = 0, error;
    error = AskConnection(hub, USB_GET_NODE_CONNECTION_INFORMATION, port, &older, sizeof(older), &olderReturned);
    Same("connection", error, 0);
    error = AskConnection(hub, USB_GET_NODE_CONNECTION_INFORMATION_EX, port, &newer, sizeof(newer), &newerReturned);
    Same("connection-ex", error, 0);
    Same("connection-ex-bytes", newerReturned, olderReturned);
    Data("connection-ex", &newer, newerReturned < 0x40 ? newerReturned : 0x40);
    if (older.Address != 0) Check((older.Speed != 0) == (newer.Speed == 0), "connection-ex-speed", newer.Speed);
    newer.Speed = older.Speed;
    Check(SameBytes(&older, &newer, sizeof(older)), "connection-ex-is-the-same-otherwise", 0);
    Same("connection-ex-without-the-pipes", AskConnection(hub, USB_GET_NODE_CONNECTION_INFORMATION_EX, port, &newer, CONNECTION_BYTES,
                                                          &newerReturned), 0);
    Same("connection-ex-without-the-pipes-bytes", newerReturned, CONNECTION_BYTES);
    Same("connection-ex-pipes", newer.OpenPipes, older.OpenPipes);
    Same("connection-ex-too-small", AskConnection(hub, USB_GET_NODE_CONNECTION_INFORMATION_EX, port, &newer, CONNECTION_BYTES - 1,
                                                  &newerReturned), ERROR_INSUFFICIENT_BUFFER_);
    attributes[0] = port;
    attributes[1] = attributes[2] = attributes[3] = 0xCCCCCCCCUL;
    Same("attributes", Ask(hub, USB_GET_NODE_CONNECTION_ATTRIBUTES, attributes, sizeof(attributes), attributes, sizeof(attributes),
                           &newerReturned), 0);
    Same("attributes-bytes", newerReturned, 12);
    Check(attributes[0] == port && attributes[1] == older.Status, "attributes-status", attributes[1]);
    Info("attributes", attributes[2]);
    attributes[0] = port;
    Same("attributes-too-small", Ask(hub, USB_GET_NODE_CONNECTION_ATTRIBUTES, attributes, 11, attributes, 11, &newerReturned),
         ERROR_INSUFFICIENT_BUFFER_);
}

static void TestNoSuchPort(HANDLE hub, DWORD port)
{
    CONNECTION connection;
    DWORD attributes[3], returned, cycle[2];
    Same("no-such-port", AskConnection(hub, USB_GET_NODE_CONNECTION_INFORMATION_EX, port, &connection, sizeof(connection), &returned),
         ERROR_INVALID_PARAMETER_);
    attributes[0] = port;
    Same("no-such-port-attributes", Ask(hub, USB_GET_NODE_CONNECTION_ATTRIBUTES, attributes, 12, attributes, 12, &returned),
         ERROR_INVALID_PARAMETER_);
    cycle[0] = port;
    cycle[1] = 0;
    Same("no-such-port-cycled", Ask(hub, USB_HUB_CYCLE_PORT, cycle, 8, cycle, 8, &returned), 0);
}

static void TestHub(const WCHAR *name, DWORD depth)
{
    BYTE information[0x4C];
    CONNECTION_NAME below;
    CONNECTION connection;
    HANDLE hub = OpenHub(name);
    DWORD ports, port, returned, cycle[2];
    if (!Check(hub != INVALID_HANDLE_VALUE_, "hub", GetLastError())) return;
    memset(information, 0, sizeof(information));
    Same("node-information", Ask(hub, USB_GET_NODE_INFORMATION, information, sizeof(information), information, sizeof(information), &returned), 0);
    ports = information[6];                                     /* HubDescriptor.bNumberOfPorts */
    Info("ports", ports);
    TestCapabilities(hub);
    TestNoSuchPort(hub, 0);
    TestNoSuchPort(hub, ports + 1);
    cycle[0] = 1;
    Same("cycle-too-small", Ask(hub, USB_HUB_CYCLE_PORT, cycle, 3, cycle, 8, &returned), ERROR_INSUFFICIENT_BUFFER_);
    for (port = 1; port <= ports; port++) {
        Info("port", port);
        TestPort(hub, port);
        if (AskConnection(hub, USB_GET_NODE_CONNECTION_INFORMATION, port, &connection, sizeof(connection), &returned) != 0) continue;
        if (connection.Status == NO_DEVICE) {
            cycle[0] = port;
            Same("empty-port-cycled", Ask(hub, USB_HUB_CYCLE_PORT, cycle, 8, cycle, 8, &returned), ERROR_GEN_FAILURE_);
        } else if (connection.IsHub && depth < 5) {
            WCHAR deeper[NAME_CHARACTERS + 8] = L"\\\\.\\";
            memset(&below, 0, sizeof(below));
            below.Port = port;
            if (Ask(hub, USB_GET_NODE_CONNECTION_NAME, &below, sizeof(below), &below, sizeof(below), &returned) == 0) {
                Append(deeper, below.Name);
                TestHub(deeper, depth + 1);
            }
        } else if (!connection.IsHub && connection.Address != 0 && g_devicePort == 0) {
            g_deviceHub[0] = 0;
            Append(g_deviceHub, name);
            g_devicePort = port;
        }
    }
    CloseHandle(hub);
}

/* Whether the port's device is there and works, or is not there; waits. */
static BOOL DeviceComes(HANDLE hub, BOOL isWanted, DWORD tenths, CONNECTION *connection)
{
    DWORD returned;
    for (; tenths != 0; tenths--) {
        BOOL isThere = AskConnection(hub, USB_GET_NODE_CONNECTION_INFORMATION, g_devicePort, connection, sizeof(*connection), &returned) == 0 &&
                       connection->Status == DEVICE_CONNECTED && connection->Address != 0;
        if (isThere == isWanted) return TRUE;
        Sleep(isWanted ? 100 : 5);
    }
    return FALSE;
}

static void TestCycling(void)
{
    HANDLE hub;
    CONNECTION before, after;
    DWORD cycle[2], returned, round;
    if (g_devicePort == 0) { Info("no-device-to-cycle", 0); return; }
    hub = OpenHub(g_deviceHub);
    if (!Check(hub != INVALID_HANDLE_VALUE_, "hub-again", GetLastError())) return;
    for (round = 0; round < 3; round++) {
        if (!Check(DeviceComes(hub, TRUE, 300, &before), "device-is-there", before.Status)) break;
        cycle[0] = g_devicePort;
        cycle[1] = 0xCCCCCCCCUL;
        if (!Same("cycle", Ask(hub, USB_HUB_CYCLE_PORT, cycle, 8, cycle, 8, &returned), 0)) break;
        Same("cycle-bytes", returned, 0);
        Check(DeviceComes(hub, FALSE, 600, &after), "device-has-gone", after.Status);
        if (!Check(DeviceComes(hub, TRUE, 300, &after), "device-is-back", after.Status)) break;
        Check(SameBytes(before.Descriptor, after.Descriptor, sizeof(before.Descriptor)), "device-is-the-same", after.Address);
        Sleep(2000);                                            /* its driver starts            */
    }
    CloseHandle(hub);
}

void TestUsb(void)
{
    DWORD controller, returned, found = 0;
    for (controller = 0; controller < 8; controller++) {
        WCHAR name[40] = L"\\\\.\\HCD", hubName[NAME_CHARACTERS + 8] = L"\\\\.\\";
        HUB_NAME root;
        HANDLE device;
        AppendNumber(name, controller);
        device = CreateFileW(name, GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        if (device == INVALID_HANDLE_VALUE_) continue;
        found++;
        g_prefix = "usb ";
        memset(&root, 0, sizeof(root));
        if (Same("root-hub-name", Ask(device, USB_GET_ROOT_HUB_NAME, NULL, 0, &root, sizeof(root), &returned), 0)) {
            Append(hubName, root.Name);
            TestHub(hubName, 0);
        }
        CloseHandle(device);
    }
    if (found == 0) Info("no-usb-controller", 0);
    TestCycling();
}
