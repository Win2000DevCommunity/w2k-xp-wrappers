/*===========================================================================
  xpwmiclassestest_methods.c -- XPWMIC.EXE /methods: what the classes can do and
                                what can be changed through them. Everything is
                                put back as it was.
===========================================================================*/
#include "xpwmiclassestest.h"

__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) DWORD  WINAPI GetPriorityClass(HANDLE);
__declspec(dllimport) BOOL   WINAPI GetComputerNameW(LPWSTR, DWORD *);
#define PROCESS_QUERY_INFORMATION_  0x0400u
#define SYNCHRONIZE_                0x00100000u
#define BELOW_NORMAL_PRIORITY       0x4000u
#define JOINED_WORKGROUP            2u              /* NETSETUP_JOIN_STATUS: NetSetupWorkgroupName */
#define SESSION_MANAGER_KEY         L"SYSTEM\\CurrentControlSet\\Control\\Session Manager"

static HRESULT PutInstance(WBEM_OBJECT *object, LONG flags)
{
    return object != NULL ? g_cimv2->Methods->PutInstance(g_cimv2, object, flags, NULL, NULL) : E_POINTER_;
}

static HRESULT DeleteInstance(LPCWSTR path)
{
    BSTR text = SysAllocString(path);
    HRESULT result = g_cimv2->Methods->DeleteInstance(g_cimv2, text, 0, NULL, NULL);
    SysFreeString(text);
    return result;
}

/* A property that holds a list of one text. */
static void PutListOfOne(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR text)
{
    WMI_ARRAY *(WINAPI *createVector)(WORD, LONG, ULONG) =
        (WMI_ARRAY *(WINAPI *)(WORD, LONG, ULONG))Function(L"oleaut32.dll", "SafeArrayCreateVector");
    WMI_VALUE value;
    value.Kind = VT_ARRAY_ | VT_BSTR_;
    value.Array = createVector(VT_BSTR_, 0, 1);
    ((BSTR *)value.Array->Data)[0] = SysAllocString(text);
    object->Methods->Put(object, property, 0, &value, 0);
    VariantClear(&value);
}

/*---------------------------------------------------------------------------
  A process: started, slowed down, its owner, ended.
---------------------------------------------------------------------------*/
static void CheckProcessMethods(void)
{
    static WCHAR program[TEXT_CHARACTERS], line[TEXT_CHARACTERS], path[TEXT_CHARACTERS];
    WBEM_OBJECT *input, *output = NULL;
    DWORD result, processId, exitCode = 0;
    HANDLE process;
    BSTR sid;

    g_part = "process methods";
    GetModuleFileNameW(NULL, program, TEXT_CHARACTERS);
    SetText(line, L"\"");
    Append(line, program);
    Append(line, L"\" /wait 60000");
    input = MethodInput(L"Win32_Process", L"Create");
    PutText(input, L"CommandLine", line);
    result = Call(L"Win32_Process", L"Create", input, &output);
    Release(input);
    processId = NumberIn(output, L"ProcessId");
    Release(output);
    if (!Same("Create", result, 0)) return;
    process = OpenProcess(PROCESS_QUERY_INFORMATION_ | SYNCHRONIZE_, FALSE, processId);
    Check(process != NULL, "it runs", processId);
    SetText(path, L"Win32_Process.Handle=\"");
    AppendNumber(path, processId);
    Append(path, L"\"");
    output = NULL;
    Same("GetOwnerSid", Call(path, L"GetOwnerSid", NULL, &output), 0);
    sid = TextOf(output, L"Sid");
    Check(Contains(sid, L"S-1-5-21-"), "the owner", 0);
    SysFreeString(sid);
    Release(output);
    input = MethodInput(L"Win32_Process", L"SetPriority");
    PutNumber(input, L"Priority", BELOW_NORMAL_PRIORITY);
    Same("SetPriority", Call(path, L"SetPriority", input, NULL), 0);
    Release(input);
    Same("its priority", GetPriorityClass(process), BELOW_NORMAL_PRIORITY);
    input = MethodInput(L"Win32_Process", L"Terminate");
    PutNumber(input, L"Reason", 42);
    Same("Terminate", Call(path, L"Terminate", input, NULL), 0);
    Release(input);
    Same("it ends", WaitForSingleObject(process, 10000), WAIT_OBJECT_0_);
    GetExitCodeProcess(process, &exitCode);
    Same("with the reason given", exitCode, 42);
    CloseHandle(process);
}

/*---------------------------------------------------------------------------
  Accounts get other names.
---------------------------------------------------------------------------*/
typedef struct { LPWSTR Name, Password; DWORD PasswordAge, Privilege; LPWSTR HomeFolder, Comment; DWORD Flags; LPWSTR Script; } NEW_USER;
typedef struct { LPWSTR Name; } NEW_GROUP;
#define FIRST_NAME  L"xpwmicone"
#define SECOND_NAME L"xpwmictwo"

static DWORD Rename(LPCWSTR className, LPCWSTR oldName, LPCWSTR newName)
{
    static WCHAR path[TEXT_CHARACTERS], computer[64];
    WBEM_OBJECT *input = MethodInput(className, L"Rename");
    DWORD characters = 64, result;
    GetComputerNameW(computer, &characters);
    SetText(path, className);
    Append(path, L".Domain=\"");
    Append(path, computer);
    Append(path, L"\",Name=\"");
    Append(path, oldName);
    Append(path, L"\"");
    PutText(input, L"Name", newName);
    result = Call(path, L"Rename", input, NULL);
    Release(input);
    return result;
}

static void CheckAccountMethods(void)
{
    typedef DWORD (WINAPI *ADD)(LPCWSTR, DWORD, BYTE *, DWORD *);
    typedef DWORD (WINAPI *DELETE)(LPCWSTR, LPCWSTR);
    ADD userAdd = (ADD)Function(L"netapi32.dll", "NetUserAdd"), groupAdd = (ADD)Function(L"netapi32.dll", "NetLocalGroupAdd");
    DELETE userDelete = (DELETE)Function(L"netapi32.dll", "NetUserDel"), groupDelete = (DELETE)Function(L"netapi32.dll", "NetLocalGroupDel");
    NEW_USER user = { FIRST_NAME, L"Xpwmic-2026!", 0, 1, NULL, NULL, 0x10203, NULL };           /* switched off, too */
    NEW_GROUP group = { FIRST_NAME };

    g_part = "accounts";
    userDelete(NULL, FIRST_NAME);
    userDelete(NULL, SECOND_NAME);
    groupDelete(NULL, FIRST_NAME);
    groupDelete(NULL, SECOND_NAME);
    if (Same("a user is made", userAdd(NULL, 1, (BYTE *)&user, NULL), 0)) {
        Same("Rename", Rename(L"Win32_UserAccount", FIRST_NAME, SECOND_NAME), 0);
        Same("under the new name", userDelete(NULL, SECOND_NAME), 0);
        userDelete(NULL, FIRST_NAME);
    }
    if (Same("a group is made", groupAdd(NULL, 0, (BYTE *)&group, NULL), 0)) {
        Same("Rename", Rename(L"Win32_Group", FIRST_NAME, SECOND_NAME), 0);
        Same("under the new name", groupDelete(NULL, SECOND_NAME), 0);
        groupDelete(NULL, FIRST_NAME);
    }
}

/*---------------------------------------------------------------------------
  The check of disks at the start of Windows: how long it waits, what it leaves
  out. The registry's values are kept and put back as they were.
---------------------------------------------------------------------------*/
typedef struct { LPCWSTR Name; BYTE Data[4096]; DWORD Bytes, Type; BOOL WasThere; } KEPT_VALUE;

static void Keep(KEPT_VALUE *kept, HKEY key, LPCWSTR name)
{
    kept->Name = name;
    kept->Bytes = sizeof(kept->Data);
    kept->WasThere = RegQueryValueExW(key, name, NULL, &kept->Type, kept->Data, &kept->Bytes) == 0;
}

static void PutBack(KEPT_VALUE *kept, HKEY key)
{
    if (kept->WasThere) RegSetValueExW(key, kept->Name, 0, kept->Type, kept->Data, kept->Bytes);
    else RegDeleteValueW(key, kept->Name);
}

static void CheckAutochkMethods(void)
{
    static KEPT_VALUE delay, commands, changed;
    static WCHAR folder[TEXT_CHARACTERS];
    WCHAR drive[3] = L"C:";
    WBEM_OBJECT *setting, *input;
    DWORD number = 0, bytes = sizeof(number), type, before;
    HKEY key;

    g_part = "check of the disks";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, SESSION_MANAGER_KEY, 0, KEY_ALL_ACCESS_, &key) != 0) return;
    Keep(&delay, key, L"AutoChkTimeOut");
    Keep(&commands, key, L"BootExecute");
    setting = FindOne(g_cimv2, L"SELECT * FROM Win32_AutochkSetting");
    before = NumberIn(setting, L"UserInputDelay");
    PutNumber(setting, L"UserInputDelay", before + 3);
    Same("another wait", (DWORD)PutInstance(setting, 0), 0);
    Release(setting);
    RegQueryValueExW(key, L"AutoChkTimeOut", NULL, &type, (BYTE *)&number, &bytes);
    Same("Windows has it", number, before + 3);
    PutBack(&delay, key);

    GetWindowsDirectoryW(folder, TEXT_CHARACTERS);
    drive[0] = folder[0];
    input = MethodInput(L"Win32_LogicalDisk", L"ExcludeFromAutochk");
    PutListOfOne(input, L"LogicalDisk", drive);
    Same("ExcludeFromAutochk", Call(L"Win32_LogicalDisk", L"ExcludeFromAutochk", input, NULL), 0);
    Release(input);
    Keep(&changed, key, L"BootExecute");
    InfoText("the command now", (LPCWSTR)changed.Data);
    Check(Contains((LPCWSTR)changed.Data, L"/k:") && Contains((LPCWSTR)changed.Data, L"autocheck autochk"), "leaves the drive out", 0);
    input = MethodInput(L"Win32_LogicalDisk", L"ScheduleAutoChk");
    PutListOfOne(input, L"LogicalDisk", drive);
    number = Call(L"Win32_LogicalDisk", L"ScheduleAutoChk", input, NULL);
    Same("ScheduleAutoChk", number, 0);
    Release(input);
    Keep(&changed, key, L"BootExecute");
    InfoText("the command now", (LPCWSTR)changed.Data);
    Check(!Contains((LPCWSTR)changed.Data, L"/k:"), "has the drive again", 0);
    PutBack(&commands, key);
    RegCloseKey(key);
}

/*---------------------------------------------------------------------------
  A route to a network set aside for examples, 203.0.113.0/24.
---------------------------------------------------------------------------*/
static BOOL IsRouteThere(DWORD destination)
{
    static DWORD table[4096];
    DWORD (WINAPI *forwardTable)(PVOID, DWORD *, BOOL) = (DWORD (WINAPI *)(PVOID, DWORD *, BOOL))Function(L"iphlpapi.dll", "GetIpForwardTable");
    DWORD bytes = sizeof(table), index;
    if (forwardTable(table, &bytes, FALSE) != 0) return FALSE;
    for (index = 0; index < table[0]; index++) if (table[1 + index * 14] == destination) return TRUE;
    return FALSE;
}

static void CheckRouteMethods(void)
{
    static WCHAR path[TEXT_CHARACTERS];
    WBEM_OBJECT *gateway = FindOne(g_cimv2, L"SELECT * FROM Win32_IP4RouteTable WHERE Destination='0.0.0.0'"), *route;
    BSTR nextHop = TextOf(gateway, L"NextHop");
    DWORD interfaceIndex = NumberIn(gateway, L"InterfaceIndex");
    const DWORD destination = 0x007100CB;                               /* 203.0.113.0, as the network writes it */

    g_part = "route methods";
    Release(gateway);
    if (nextHop == NULL) { Info("no gateway", 0); return; }
    route = NewInstance(L"Win32_IP4RouteTable");
    PutText(route, L"Destination", L"203.0.113.0");
    PutText(route, L"Mask", L"255.255.255.0");
    PutText(route, L"NextHop", nextHop);
    PutNumber(route, L"InterfaceIndex", interfaceIndex);
    PutNumber(route, L"Metric1", 5);
    PutNumber(route, L"Protocol", 3);
    PutNumber(route, L"Type", 4);
    Same("a new route", (DWORD)PutInstance(route, 0), 0);
    Release(route);
    Check(IsRouteThere(destination), "Windows has it", 0);
    SetText(path, L"Win32_IP4RouteTable.Destination=\"203.0.113.0\",InterfaceIndex=");
    AppendNumber(path, interfaceIndex);
    Append(path, L",Mask=\"255.255.255.0\",NextHop=\"");
    Append(path, nextHop);
    Append(path, L"\"");
    Same("is deleted", (DWORD)DeleteInstance(path), 0);
    Check(!IsRouteThere(destination), "and gone", 0);
    SysFreeString(nextHop);
}

/*---------------------------------------------------------------------------
  Printing: a driver of Windows' own, a port on the network, a printer there.
---------------------------------------------------------------------------*/
#define TEST_DRIVER     L"Generic / Text Only"
#define TEST_PORT       L"XPWMICPort"
#define TEST_PRINTER    L"XPWMIC Printer"
#define NEW_PRINTER     L"XPWMIC Other"

static BOOL HasDriver(void)
{
    static FOUND found;
    DWORD index;
    BOOL has = FALSE;
    Find(g_cimv2, L"SELECT * FROM Win32_PrinterDriver", &found);
    for (index = 0; index < found.Count; index++) {
        BSTR name = TextOf(found.Object[index], L"Name");
        if (Contains(name, TEST_DRIVER)) has = TRUE;
        SysFreeString(name);
    }
    Forget(&found);
    return has;
}

static void CheckPrinterMethods(void)
{
    WBEM_OBJECT *object, *input, *output = NULL;
    BOOL hadDriver;
    DWORD result;
    BSTR text;

    g_part = "printer methods";
    hadDriver = HasDriver();
    object = NewInstance(L"Win32_PrinterDriver");
    PutText(object, L"Name", TEST_DRIVER);
    PutText(object, L"SupportedPlatform", L"Windows NT x86");
    PutNumber(object, L"Version", 3);
    input = MethodInput(L"Win32_PrinterDriver", L"AddPrinterDriver");
    PutObject(input, L"DriverInfo", object);
    result = Call(L"Win32_PrinterDriver", L"AddPrinterDriver", input, NULL);
    Release(input);
    Release(object);
    Same("AddPrinterDriver", result, 0);
    if (!Check(HasDriver(), "the driver is there", hadDriver)) return;

    object = NewInstance(L"Win32_TCPIPPrinterPort");
    PutText(object, L"Name", TEST_PORT);
    PutNumber(object, L"Protocol", 1);
    PutText(object, L"HostAddress", L"192.0.2.1");
    PutNumber(object, L"PortNumber", 9100);
    PutTruth(object, L"SNMPEnabled", FALSE);
    Same("a port on the network", (DWORD)PutInstance(object, 2 /* WBEM_FLAG_CREATE_ONLY */), 0);
    Release(object);
    object = GetOne(g_cimv2, L"Win32_TCPIPPrinterPort.Name=\"" TEST_PORT L"\"");
    text = TextOf(object, L"HostAddress");
    SameText("where it leads", text, L"192.0.2.1");
    SysFreeString(text);
    Same("its number", NumberIn(object, L"PortNumber"), 9100);
    Release(object);

    object = NewInstance(L"Win32_Printer");
    PutText(object, L"DeviceID", TEST_PRINTER);
    PutText(object, L"DriverName", TEST_DRIVER);
    PutText(object, L"PortName", TEST_PORT);
    Same("a printer", (DWORD)PutInstance(object, 2), 0);
    Release(object);
    object = GetOne(g_cimv2, L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"");
    if (Check(object != NULL, "is there", 0)) {
        text = TextOf(object, L"PortName");
        SameText("its port", text, TEST_PORT);
        SysFreeString(text);
        Check(NumberIn(object, L"Local") != 0, "is a local one", 0);
        Release(object);
        Same("its driver is known", (DWORD)(FindOne(g_cimv2, L"SELECT * FROM Win32_DriverForDevice") != NULL), 1);
        Same("Pause", Call(L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"", L"Pause", NULL, NULL), 0);
        object = GetOne(g_cimv2, L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"");
        Check((NumberIn(object, L"PrinterState") & 1) != 0, "it waits", NumberIn(object, L"PrinterState"));
        Release(object);
        Same("PrintTestPage", Call(L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"", L"PrintTestPage", NULL, NULL), 0);
        object = FindOne(g_cimv2, L"SELECT * FROM Win32_PrintJob");
        text = TextOf(object, L"__RELPATH");
        if (Check(object != NULL, "a job waits", 0)) {
            Same("the job's Pause", Call(text, L"Pause", NULL, NULL), 0);
            Same("the job's Resume", Call(text, L"Resume", NULL, NULL), 0);
        }
        SysFreeString(text);
        Release(object);
        Same("CancelAllJobs", Call(L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"", L"CancelAllJobs", NULL, NULL), 0);
        Same("Resume", Call(L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"", L"Resume", NULL, NULL), 0);
        Same("SetDefaultPrinter", Call(L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"", L"SetDefaultPrinter", NULL, NULL), 0);
        input = MethodInput(L"Win32_Printer", L"RenamePrinter");
        PutText(input, L"NewPrinterName", NEW_PRINTER);
        Same("RenamePrinter", Call(L"Win32_Printer.DeviceID=\"" TEST_PRINTER L"\"", L"RenamePrinter", input, &output), 0);
        Release(input);
        Release(output);
        Same("the printer is deleted", (DWORD)DeleteInstance(L"Win32_Printer.DeviceID=\"" NEW_PRINTER L"\""), 0);
    }
    Sleep(1000);                                        /* the spooler lets the port go */
    Same("and the port", (DWORD)DeleteInstance(L"Win32_TCPIPPrinterPort.Name=\"" TEST_PORT L"\""), 0);
    if (!hadDriver) {
        BOOL (WINAPI *deleteDriver)(LPWSTR, LPWSTR, LPWSTR, DWORD, DWORD) =
            (BOOL (WINAPI *)(LPWSTR, LPWSTR, LPWSTR, DWORD, DWORD))Function(L"winspool.drv", "DeletePrinterDriverExW");
        Check(deleteDriver(NULL, NULL, TEST_DRIVER, 4 /* DPD_DELETE_ALL_FILES */, 0), "and the driver", GetLastError());
    }
}

/*---------------------------------------------------------------------------
  A network connection's name can be read and not be put, as on Windows XP.
---------------------------------------------------------------------------*/
static void CheckConnectionMethods(void)
{
    WBEM_OBJECT *adapter = FindOne(g_cimv2, L"SELECT * FROM Win32_NetworkAdapter WHERE NetConnectionStatus=2");
    BSTR name = TextOf(adapter, L"NetConnectionID");
    g_part = "connection";
    if (name == NULL) {
        Info("none", 0);
    } else {
        PutText(adapter, L"NetConnectionID", L"XPWMIC Connection");
        Same("another name", (DWORD)PutInstance(adapter, 0), (DWORD)WBEM_E_PROVIDER_NOT_CAPABLE_);
    }
    SysFreeString(name);
    Release(adapter);
}

/*---------------------------------------------------------------------------
  The computer: its clock set to the time it has, its workgroup to the one it is
  in, a name that cannot be.
---------------------------------------------------------------------------*/
static void CheckComputerMethods(void)
{
    static WCHAR path[TEXT_CHARACTERS];
    DWORD (WINAPI *joinInformation)(LPCWSTR, LPWSTR *, DWORD *) =
        (DWORD (WINAPI *)(LPCWSTR, LPWSTR *, DWORD *))Function(L"netapi32.dll", "NetGetJoinInformation");
    DWORD (WINAPI *freeBuffer)(PVOID) = (DWORD (WINAPI *)(PVOID))Function(L"netapi32.dll", "NetApiBufferFree");
    WBEM_OBJECT *system, *input;
    BSTR text;
    LPWSTR group = NULL;
    DWORD before, elapsed, joined = 0;

    g_part = "computer methods";
    system = FindOne(g_cimv2, L"SELECT * FROM Win32_OperatingSystem");
    text = TextOf(system, L"__RELPATH");
    SetText(path, text != NULL ? text : L"");
    SysFreeString(text);
    text = TextOf(system, L"LocalDateTime");
    Release(system);
    input = MethodInput(L"Win32_OperatingSystem", L"SetDateTime");
    PutText(input, L"LocalDateTime", text);
    before = GetTickCount();
    Same("SetDateTime", Call(path, L"SetDateTime", input, NULL), 0);
    elapsed = GetTickCount() - before;
    Check(elapsed < 10000, "milliseconds", elapsed);
    Release(input);
    SysFreeString(text);

    system = FindOne(g_cimv2, L"SELECT * FROM Win32_ComputerSystem");
    text = TextOf(system, L"__RELPATH");
    SetText(path, text != NULL ? text : L"");
    SysFreeString(text);
    if (joinInformation(NULL, &group, &joined) == 0 && joined == JOINED_WORKGROUP) {
        input = MethodInput(L"Win32_ComputerSystem", L"JoinDomainOrWorkgroup");
        PutText(input, L"Name", group);
        PutNumber(input, L"FJoinOptions", 0);
        Same("the same workgroup", Call(path, L"JoinDomainOrWorkgroup", input, NULL), 0);
        Release(input);
        input = MethodInput(L"Win32_ComputerSystem", L"Rename");
        PutText(input, L"Name", L"no?such*name");
        Same("a name that cannot be", Call(path, L"Rename", input, NULL), 87);          /* ERROR_INVALID_PARAMETER */
        Release(input);
    }
    if (group != NULL) freeBuffer(group);
    Release(system);
}

void CheckMethods(void)
{
    CheckProcessMethods();
    CheckAccountMethods();
    CheckAutochkMethods();
    CheckRouteMethods();
    CheckPrinterMethods();
    CheckConnectionMethods();
    CheckComputerMethods();
}
