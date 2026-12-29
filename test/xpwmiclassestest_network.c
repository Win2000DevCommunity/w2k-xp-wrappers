/*===========================================================================
  xpwmiclassestest_network.c -- the part "/network" of XPWMIC.EXE: what Windows
                                XP's WMI says about a network adapter and
                                Windows 2000's does not (modules/exntos/
                                exntos_ndiswmi.c) -- its wireless network, the
                                medium it is on, its VLAN.

  The adapter is the test's own, XPWLANT.SYS (xpwirelesstest_driver.c), which
  has to stand beside this program: a driver without a radio that knows what it
  answers (xpwirelesstest.h). The part makes the device, asks every class for it,
  sets what may be set, has an ordinary user try the same, disables and enables it
  over and over, and removes it again. No protocol is bound to it and nothing of
  the machine's network changes.

  WHAT IS DIFFERENT ON WINDOWS XP
  Six of its classes have a GUID that its ndis.sys does not register (a digit is
  another one), among them MSNdis_80211_AuthenticationMode and _Statistics: they
  answer nothing there. The table below says which.
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwirelesstest.h"

/*---------------------------------------------------------------------------
  The device.
---------------------------------------------------------------------------*/
typedef struct { DWORD Size; EXWMI_GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } DEVICE;         /* SP_DEVINFO_DATA */
typedef struct { DWORD Size, Function, StateChange, Scope, HardwareProfile; } STATE_CHANGE;             /* SP_PROPCHANGE_PARAMS */
#define DEVICE_FUNCTIONS(entry) \
    entry(HANDLE, SetupDiCreateDeviceInfoList, (const EXWMI_GUID *, HANDLE)) \
    entry(BOOL, SetupDiCreateDeviceInfoW, (HANDLE, LPCWSTR, const EXWMI_GUID *, LPCWSTR, HANDLE, DWORD, DEVICE *)) \
    entry(BOOL, SetupDiSetDeviceRegistryPropertyW, (HANDLE, DEVICE *, DWORD, const BYTE *, DWORD)) \
    entry(BOOL, SetupDiRegisterDeviceInfo, (HANDLE, DEVICE *, DWORD, PVOID, PVOID, DEVICE *)) \
    entry(HANDLE, SetupDiCreateDevRegKeyW, (HANDLE, DEVICE *, DWORD, DWORD, DWORD, HANDLE, LPCWSTR)) \
    entry(BOOL, SetupDiSetClassInstallParamsW, (HANDLE, DEVICE *, PVOID, DWORD)) \
    entry(BOOL, SetupDiChangeState, (HANDLE, DEVICE *)) \
    entry(BOOL, SetupDiRemoveDevice, (HANDLE, DEVICE *)) \
    entry(BOOL, SetupDiDestroyDeviceInfoList, (HANDLE)) \
    entry(DWORD, CM_Setup_DevNode, (DWORD, DWORD)) \
    entry(DWORD, CM_Get_DevNode_Status, (DWORD *, DWORD *, DWORD, DWORD))
#define DECLARE_FUNCTION(result, name, parameters) static result (WINAPI *name) parameters;
DEVICE_FUNCTIONS(DECLARE_FUNCTION)

__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);

#define SERVICE_ALL_ACCESS_             0x000F01FFUL
#define SERVICE_DELETE_                 0x00010000UL
#define FILE_ATTRIBUTE_NORMAL_          0x80UL
#define DICD_GENERATE_ID_               1u
#define SPDRP_HARDWAREID_               1u
#define SPDRP_SERVICE_                  4u
#define SPDRP_CONFIGFLAGS_              10u
#define DICS_FLAG_GLOBAL_               1u
#define DIREG_DRV_                      2u
#define DIF_PROPERTYCHANGE_             0x12u
#define DICS_ENABLE_                    1u
#define DICS_DISABLE_                   2u
#define CLASS_INSTALL_HEADER_BYTES      8u
#define CM_SETUP_DEVNODE_READY_         0u
#define DN_STARTED_                     8u
#define STEP_MS                         250u
#define START_LIMIT_MS                  20000u

static const EXWMI_GUID kNetworkClass = { 0x4D36E972, 0xE325, 0x11CE, { 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18 } };
#define ADAPTER_ID      L"{7E2B5C1A-90D4-4E0B-8F37-5A6C41D2B9E3}"       /* the name of its device */

static HANDLE g_devices = INVALID_HANDLE_VALUE_;
static DEVICE g_adapter;
static WCHAR  g_driverPath[TEXT_CHARACTERS];

static BOOL FindDeviceFunctions(void)
{
#define FIND_FUNCTION(result, name, parameters) name = (result (WINAPI *) parameters)Function(L"setupapi.dll", #name);
#define IS_FUNCTION_THERE(result, name, parameters) && name != NULL
    DEVICE_FUNCTIONS(FIND_FUNCTION)
    return TRUE DEVICE_FUNCTIONS(IS_FUNCTION_THERE);
}

static BOOL IsStarted(DWORD *problem)
{
    DWORD status = 0;
    *problem = 0;
    return CM_Get_DevNode_Status(&status, problem, g_adapter.DevInst, 0) == 0 && (status & DN_STARTED_) != 0;
}

static BOOL AwaitState(BOOL started, DWORD *problem)
{
    DWORD waited;
    for (waited = 0; waited < START_LIMIT_MS; waited += STEP_MS) {
        if (IsStarted(problem) == started) return TRUE;
        Sleep(STEP_MS);
    }
    return FALSE;
}

/* A list of one text (REG_MULTI_SZ). */
static void SetList(HKEY key, LPCWSTR name, LPCWSTR text)
{
    WCHAR list[TEXT_CHARACTERS];
    memset(list, 0, sizeof(list));
    SetText(list, text);
    RegSetValueExW(key, name, 0, REG_MULTI_SZ_, (const BYTE *)list, (Length(text) + 2) * sizeof(WCHAR));
}

/* What Windows' own network setup writes for an adapter, as far as ndis.sys reads it. */
static BOOL DescribeAdapter(void)
{
    static const DWORD isVirtual = 1;
    HKEY key = SetupDiCreateDevRegKeyW(g_devices, &g_adapter, DICS_FLAG_GLOBAL_, 0, DIREG_DRV_, NULL, NULL), linkage;
    if (key == INVALID_HANDLE_VALUE_) return FALSE;
    RegSetValueExW(key, L"NetCfgInstanceId", 0, REG_SZ_, (const BYTE *)ADAPTER_ID, sizeof(ADAPTER_ID));
    RegSetValueExW(key, L"DriverDesc", 0, REG_SZ_, (const BYTE *)WLAN_ADAPTER_NAME, sizeof(WLAN_ADAPTER_NAME));
    RegSetValueExW(key, L"Characteristics", 0, REG_DWORD_, (const BYTE *)&isVirtual, sizeof(isVirtual));
    if (RegCreateKeyExW(key, L"Linkage", 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &linkage, NULL) == 0) {
        SetList(linkage, L"Export", L"\\Device\\" ADAPTER_ID);
        SetList(linkage, L"RootDevice", ADAPTER_ID);
        SetList(linkage, L"UpperBind", L"");
        RegCloseKey(linkage);
    }
    RegCloseKey(key);
    return TRUE;
}

static BOOL MakeAdapter(void)
{
    static const WCHAR hardwareId[] = WLAN_HARDWARE_ID L"\0", service[] = WLAN_SERVICE_NAME;
    static WCHAR source[TEXT_CHARACTERS];
    static const DWORD configured = 0;
    HANDLE manager, made;
    DWORD length = GetModuleFileNameW(NULL, source, TEXT_CHARACTERS), problem;

    while (length > 0 && source[length - 1] != '\\') length--;
    source[length] = 0;
    Append(source, WLAN_DRIVER_FILE);
    GetSystemDirectoryW(g_driverPath, TEXT_CHARACTERS);
    Append(g_driverPath, L"\\drivers\\" WLAN_DRIVER_FILE);
    SetFileAttributesW(g_driverPath, FILE_ATTRIBUTE_NORMAL_);
    if (!Check(CopyFileW(source, g_driverPath, FALSE), "the driver's file", GetLastError())) return FALSE;
    SetFileAttributesW(g_driverPath, FILE_ATTRIBUTE_NORMAL_);           /* read-only when it came from a CD */
    manager = OpenSCManagerW(NULL, NULL, SERVICE_ALL_ACCESS_ & 0xF003F);
    made = CreateServiceW(manager, WLAN_SERVICE_NAME, WLAN_SERVICE_NAME, SERVICE_ALL_ACCESS_, 1 /* a driver */, 3 /* on demand */, 1,
                          L"System32\\drivers\\" WLAN_DRIVER_FILE, NULL, NULL, NULL, NULL, NULL);
    if (made == NULL) made = OpenServiceW(manager, WLAN_SERVICE_NAME, SERVICE_ALL_ACCESS_);
    Check(made != NULL, "its service", GetLastError());
    CloseServiceHandle(made);
    CloseServiceHandle(manager);

    g_devices = SetupDiCreateDeviceInfoList(&kNetworkClass, NULL);
    g_adapter.Size = sizeof(g_adapter);
    if (!Check(SetupDiCreateDeviceInfoW(g_devices, WLAN_DEVICE_NAME, &kNetworkClass, WLAN_ADAPTER_NAME, NULL, DICD_GENERATE_ID_, &g_adapter) &&
                   SetupDiSetDeviceRegistryPropertyW(g_devices, &g_adapter, SPDRP_HARDWAREID_, (const BYTE *)hardwareId, sizeof(hardwareId)) &&
                   SetupDiRegisterDeviceInfo(g_devices, &g_adapter, 0, NULL, NULL, NULL), "the device", GetLastError())) return FALSE;
    if (!Check(DescribeAdapter() &&
                   SetupDiSetDeviceRegistryPropertyW(g_devices, &g_adapter, SPDRP_SERVICE_, (const BYTE *)service, sizeof(service)) &&
                   SetupDiSetDeviceRegistryPropertyW(g_devices, &g_adapter, SPDRP_CONFIGFLAGS_, (const BYTE *)&configured, sizeof(configured)),
               "its description", GetLastError())) return FALSE;
    CM_Setup_DevNode(g_adapter.DevInst, CM_SETUP_DEVNODE_READY_);
    return Check(AwaitState(TRUE, &problem), "the adapter starts", problem);
}

static BOOL SwitchAdapter(BOOL on)
{
    STATE_CHANGE change = { CLASS_INSTALL_HEADER_BYTES, DIF_PROPERTYCHANGE_, on ? DICS_ENABLE_ : DICS_DISABLE_, DICS_FLAG_GLOBAL_, 0 };
    DWORD problem;
    return SetupDiSetClassInstallParamsW(g_devices, &g_adapter, &change, sizeof(change)) &&
           SetupDiChangeState(g_devices, &g_adapter) && AwaitState(on, &problem);
}

static void RemoveAdapter(void)
{
    HANDLE manager = OpenSCManagerW(NULL, NULL, SERVICE_ALL_ACCESS_ & 0xF003F), service = OpenServiceW(manager, WLAN_SERVICE_NAME, SERVICE_DELETE_);
    if (g_devices != INVALID_HANDLE_VALUE_) {
        Check(SetupDiRemoveDevice(g_devices, &g_adapter), "the device is removed", GetLastError());
        SetupDiDestroyDeviceInfoList(g_devices);
        g_devices = INVALID_HANDLE_VALUE_;
    }
    DeleteService(service);
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    DeleteFileW(g_driverPath);
}

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
static WBEM_SERVICES *g_network;                /* root\wmi */

/* Classes that are one number: its property, and the value it has. */
static const struct { LPCWSTR Name, Property; LONG Value; BOOL MissingOnWindowsXp; } kNumbers[] = {
    { L"MSNdis_PhysicalMediumType",              L"NdisPhysicalMediumType",          WLAN_PHYSICAL_MEDIUM, FALSE },
    { L"MSNdis_VlanIdentifier",                  L"NdisVlanId",                      WLAN_VLAN, FALSE },
    { L"MSNdis_80211_TransmitPowerLevel",        L"Ndis80211TransmitPowerLevel",     WLAN_POWER, FALSE },
    { L"MSNdis_80211_ReceivedSignalStrength",    L"Ndis80211ReceivedSignalStrength", WLAN_SIGNAL, FALSE },
    { L"MSNdis_80211_ReceivedSignalStrengthEventTrigger", L"Ndis80211ReceivedSignalStrengthTrigger", WLAN_TRIGGER, FALSE },
    { L"MSNdis_80211_FragmentationThreshold",    L"Ndis80211FragmentationThreshold", WLAN_FRAGMENTATION, FALSE },
    { L"MSNdis_80211_RTSThreshold",              L"Ndis80211RTSThreshold",           WLAN_RTS, FALSE },
    { L"MSNdis_80211_NumberOfAntennas",          L"Ndis80211NumberOfAntennas",       WLAN_ANTENNAS, FALSE },
    { L"MSNdis_80211_ReceiveAntennaSelected",    L"Ndis80211ReceiveAntennaSelected", WLAN_RECEIVE_ANTENNA, FALSE },
    { L"MSNdis_80211_TransmitAntennaSelected",   L"Ndis80211TransmitAntennaSelected", WLAN_TRANSMIT_ANTENNA, FALSE },
    { L"MSNdis_80211_PowerMode",                 L"Ndis80211PowerMode",              WLAN_POWER_MODE, FALSE },
    { L"MSNdis_80211_PrivacyFilter",             L"Ndis80211PrivacyFilter",          WLAN_PRIVACY_FILTER, FALSE },
    { L"MSNdis_80211_WEPStatus",                 L"Ndis80211WEPStatus",              WLAN_WEP_STATUS, FALSE },
    { L"MSNdis_80211_AuthenticationMode",        L"Ndis80211AuthenticationMode",     WLAN_AUTHENTICATION, TRUE },
};
#define NUMBERS (sizeof(kNumbers) / sizeof(kNumbers[0]))

/* The adapter's instance of a class, or NULL. */
static WBEM_OBJECT *InstanceOf(LPCWSTR className)
{
    WCHAR query[TEXT_CHARACTERS];
    SetText(query, L"SELECT * FROM ");
    Append(query, className);
    Append(query, L" WHERE InstanceName='" WLAN_ADAPTER_NAME L"'");
    return FindOne(g_network, query);
}

static void CheckBytes(const char *check, WBEM_OBJECT *object, LPCWSTR property, const void *expected, DWORD count)
{
    BYTE bytes[64];
    DWORD held = object != NULL ? BytesIn(object, property, bytes, sizeof(bytes)) : 0, index;
    if (!Check(held >= count, check, held)) return;
    for (index = 0; index < count && bytes[index] == ((const BYTE *)expected)[index]; index++) { }
    Check(index == count, check, index);
}

/* A number in an object that a property holds. */
static DWORD NumberInHeld(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR heldProperty)
{
    WBEM_OBJECT *held = HeldObject(object, property, 0);
    DWORD number = held != NULL ? NumberIn(held, heldProperty) : 0xFFFFFFFFUL;
    Release(held);
    return number;
}

static const BYTE kAccessPoint[6] = WLAN_ACCESS_POINT, kRates[8] = WLAN_RATES;

static void CheckNumbers(void)
{
    DWORD index;
    for (index = 0; index < NUMBERS; index++) {
        WBEM_OBJECT *instance = InstanceOf(kNumbers[index].Name);
        if (kNumbers[index].MissingOnWindowsXp && IS_WINDOWS_XP()) {
            CheckNamed(instance == NULL, "is not registered by Windows XP:", kNumbers[index].Name, 0);
        } else if (CheckNamed(instance != NULL, "answers:", kNumbers[index].Name, 0)) {
            DWORD value = NumberIn(instance, kNumbers[index].Property);
            CheckNamed(value == (DWORD)kNumbers[index].Value, "has the driver's value:", kNumbers[index].Name, value);
        }
        Release(instance);
    }
}

/* The classes that are more than a number. */
static void CheckStructures(void)
{
    static const WCHAR *const counters[WLAN_COUNTERS] = {
        L"TransmittedFragmentCount", L"MulticastTransmittedFrameCount", L"FailedCount", L"RetryCount", L"MultipleRetryCount",
        L"RTSSuccessCount", L"RTSFailureCount", L"ACKFailureCount", L"FrameDuplicateCount", L"ReceivedFragmentCount",
        L"MulticastReceivedFrameCount", L"FCSErrorCount" };
    WBEM_OBJECT *object, *held, *part;
    DWORD index;

    object = InstanceOf(L"MSNdis_80211_BaseServiceSetIdentifier");
    CheckBytes("the access point", object, L"Ndis80211MacAddress", kAccessPoint, 6);
    Release(object);

    object = InstanceOf(L"MSNdis_80211_ServiceSetIdentifier");
    if (Check(object != NULL, "the network's name is there", 0)) {
        BYTE name[64];
        DWORD bytes = BytesIn(object, L"Ndis80211SsId", name, sizeof(name));
        /* four bytes with the length, then the name */
        Check(bytes >= 4 + WLAN_NETWORK_NAME_BYTES && name[0] == WLAN_NETWORK_NAME_BYTES, "its length", bytes != 0 ? name[0] : 0);
        for (index = 0; index < WLAN_NETWORK_NAME_BYTES && name[4 + index] == (BYTE)WLAN_NETWORK_NAME[index]; index++) { }
        Same("the network's name", index, WLAN_NETWORK_NAME_BYTES);
    }
    Release(object);

    object = InstanceOf(L"MSNdis_80211_NetworkTypesSupported");
    Same("kinds of networks", object != NULL ? NumberIn(object, L"NumberOfItems") : 0, 2);
    for (index = 0; index < 2; index++) {
        held = HeldObject(object, L"Ndis80211NetworkTypes", index);
        Same("a kind of network", held != NULL ? NumberIn(held, L"Ndis80211NetworkType") : 0xFFFFFFFFUL, index);
        Release(held);
    }
    Release(object);

    object = InstanceOf(L"MSNdis_80211_NetworkTypeInUse");
    Same("the network's kind", NumberInHeld(object, L"Ndis80211NetworkTypeInUse", L"Ndis80211NetworkType"), WLAN_NETWORK_TYPE);
    Release(object);
    object = InstanceOf(L"MSNdis_80211_InfrastructureMode");
    Same("by an access point", NumberInHeld(object, L"Ndis80211InfrastructureMode", L"Ndis80211NetworkInfrastructure"), WLAN_INFRASTRUCTURE);
    Release(object);

    object = InstanceOf(L"MSNdis_80211_DataRates");
    CheckBytes("the rates", object, L"Ndis80211DataRate", kRates, 8);
    Release(object);
    object = InstanceOf(L"MSNdis_80211_DesiredDataRates");
    if (IS_WINDOWS_XP()) Check(object == NULL, "the rates to use are not registered by Windows XP", 0);
    else CheckBytes("the rates to use", object, L"Ndis80211DesiredRate", kRates, 8);
    Release(object);

    object = InstanceOf(L"MSNdis_80211_Configuration");
    held = HeldObject(object, L"Ndis80211Config", 0);
    if (Check(held != NULL, "the radio's settings are there", 0)) {
        Same("the time between two beacons", NumberIn(held, L"BeaconPeriod"), WLAN_BEACON_PERIOD);
        Same("the window", NumberIn(held, L"ATIMWindow"), WLAN_ATIM_WINDOW);
        Same("the channel", NumberIn(held, L"DSConfig"), WLAN_CHANNEL_KHZ);
        Same("the part for hopping", NumberInHeld(held, L"FHConfig", L"FHLength"), 16);
    }
    Release(held);
    Release(object);

    object = InstanceOf(L"MSNdis_80211_Statistics");
    if (IS_WINDOWS_XP()) {
        Check(object == NULL, "the counters are not registered by Windows XP", 0);
    } else if (Check(object != NULL, "the counters are there", 0)) {
        for (index = 0; index < WLAN_COUNTERS; index++) {
            BSTR text = TextOf(object, counters[index]);        /* WMI has numbers of 64 bits as text */
            CheckNamed(text != NULL && NumberOf(text) == WLAN_FIRST_COUNTER + index, "the counter", counters[index], text != NULL ? NumberOf(text) : 0);
            SysFreeString(text);
        }
    }
    Release(object);

    object = InstanceOf(L"MSNdis_80211_BSSIList");
    if (Check(object != NULL, "the networks in reach are there", 0)) {
        Same("how many", NumberIn(object, L"NumberOfItems"), WLAN_NETWORKS);
        for (index = 0; index < WLAN_NETWORKS; index++) {
            BYTE address[6], name[32];
            held = HeldObject(object, L"Ndis80211BSSIList", index);
            if (!Check(held != NULL, "a network", index)) continue;
            memcpy(address, kAccessPoint, sizeof(address));
            address[5] = (BYTE)(address[5] + index);
            CheckBytes("its access point", held, L"Ndis80211MacAddress", address, 6);
            Same("the length of its name", NumberIn(held, L"Ndis80211SsIdLength"), WLAN_NETWORK_NAME_BYTES + 1);
            memcpy(name, WLAN_NETWORK_NAME, WLAN_NETWORK_NAME_BYTES);
            name[WLAN_NETWORK_NAME_BYTES] = (BYTE)('1' + index);
            CheckBytes("its name", held, L"Ndis80211SsId", name, WLAN_NETWORK_NAME_BYTES + 1);
            Same("with a key", NumberIn(held, L"Ndis80211Privacy"), index & 1);
            Same("its signal", NumberIn(held, L"Ndis80211Rssi"), (DWORD)(WLAN_SIGNAL - 3 * (LONG)index));
            part = HeldObject(held, L"Ndis80211Configuration", 0);
            Same("its channel", part != NULL ? NumberIn(part, L"DSConfig") : 0, WLAN_CHANNEL_KHZ + 5000 * index);
            Release(part);
            CheckBytes("its rates", held, L"Ndis80211SupportedRate", kRates, 8);
            Release(held);
        }
    }
    Release(object);
}

/* What may be set: the VLAN, and a command. */
static void CheckSetting(void)
{
    WBEM_OBJECT *object = InstanceOf(L"MSNdis_VlanIdentifier");
    AllowPrivilege(L"SeLoadDriverPrivilege");           /* Windows XP asks for it */
    if (object == NULL) return;
    PutNumber(object, L"NdisVlanId", WLAN_VLAN + 1);
    Same("another VLAN", (DWORD)g_network->Methods->PutInstance(g_network, object, 0, NULL, NULL), 0);
    Release(object);
    object = InstanceOf(L"MSNdis_VlanIdentifier");
    Same("the VLAN is another", object != NULL ? NumberIn(object, L"NdisVlanId") : 0, WLAN_VLAN + 1);
    if (object != NULL) {
        PutNumber(object, L"NdisVlanId", WLAN_VLAN);
        Same("the VLAN again", (DWORD)g_network->Methods->PutInstance(g_network, object, 0, NULL, NULL), 0);
    }
    Release(object);
    /* and one that is only read through WMI */
    object = InstanceOf(L"MSNdis_80211_TransmitPowerLevel");
    if (object != NULL) {
        PutNumber(object, L"Ndis80211TransmitPowerLevel", 1);
        Check((LONG)g_network->Methods->PutInstance(g_network, object, 0, NULL, NULL) < 0, "the power cannot be set", 0);
    }
    Release(object);
}

/* An ordinary user, started by CheckNetwork: may look (or not, as the system has it),
   but may not change anything. */
void CheckNetworkAsUser(void)
{
    WBEM_OBJECT *object;
    g_part = "network, as a user";
    if (!Same("root\\wmi", (DWORD)Connect(L"root\\wmi", &g_network), 0)) return;
    object = InstanceOf(L"MSNdis_80211_ServiceSetIdentifier");
    Info("the network's name is seen", object != NULL);
    Release(object);
    object = InstanceOf(L"MSNdis_VlanIdentifier");
    Info("the VLAN is seen", object != NULL);
    if (object != NULL) {
        PutNumber(object, L"NdisVlanId", WLAN_VLAN + 2);
        Check((LONG)g_network->Methods->PutInstance(g_network, object, 0, NULL, NULL) < 0, "the VLAN cannot be set", 0);
    }
    Release(object);
    Release(g_network);
    g_network = NULL;
}

/* Comes and goes while it is asked. */
#define ROUNDS                  12u
static void CheckComingAndGoing(void)
{
    DWORD round, switched = 0, seen = 0;
    for (round = 0; round < ROUNDS; round++) {
        WBEM_OBJECT *object;
        if (!SwitchAdapter(FALSE)) break;
        Release(InstanceOf(L"MSNdis_80211_BSSIList"));
        if (!SwitchAdapter(TRUE)) break;
        switched++;
        Release(InstanceOf(L"MSNdis_80211_BSSIList"));  /* perhaps too early */
        Sleep(1500);
        object = InstanceOf(L"MSNdis_80211_BSSIList");
        if (object != NULL && NumberIn(object, L"NumberOfItems") == WLAN_NETWORKS) seen++;
        Release(object);
    }
    Same("switched off and on", switched, ROUNDS);
    Same("and there each time", seen, ROUNDS);
}

void CheckNetwork(void)
{
    DWORD exitCode = 0xFFFFFFFFu;
    WBEM_OBJECT *object;
    g_part = "network";
    if (!Same("root\\wmi", (DWORD)Connect(L"root\\wmi", &g_network), 0)) return;
    if (Check(FindDeviceFunctions(), "Windows' functions for devices", 0) && MakeAdapter()) {
        Sleep(3000);                                    /* the WMI service learns of it */
        CheckNumbers();
        CheckStructures();
        CheckSetting();
        if (RunAsNewUser(L"/asnetworkuser", &exitCode)) Same("failures as an ordinary user", exitCode, 0);
        object = InstanceOf(L"MSNdis_VlanIdentifier");
        Same("the VLAN is what it was", object != NULL ? NumberIn(object, L"NdisVlanId") : 0, WLAN_VLAN);
        Release(object);
        Check(SwitchAdapter(FALSE), "the adapter is switched off", GetLastError());
        Sleep(1000);
        object = InstanceOf(L"MSNdis_80211_ReceivedSignalStrength");
        Check(object == NULL, "WMI does not have it any more", 0);
        Release(object);
        Check(SwitchAdapter(TRUE), "the adapter is switched on", GetLastError());
        Sleep(3000);
        CheckNumbers();
        CheckComingAndGoing();
    }
    RemoveAdapter();
    Release(g_network);
    g_network = NULL;
}
