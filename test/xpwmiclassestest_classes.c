/*===========================================================================
  xpwmiclassestest_classes.c -- XPWMIC.EXE /classes and /values: every class of
                                the payload is there and answers, and what it
                                says is what Windows itself says.
===========================================================================*/
#include "xpwmiclassestest.h"

/*---------------------------------------------------------------------------
  /classes
---------------------------------------------------------------------------*/
#define NOT_ASKED 0xFFFFFFFFu                   /* an abstract class, or one of an event */
typedef struct {
    LPCWSTR Name;
    DWORD   AtLeast;                            /* so many instances on every machine this test runs on     */
    LPCWSTR Added;                              /* what Windows XP added to a class Windows 2000 has as well */
} CLASS_CASE;

static const CLASS_CASE kClasses[] = {
    /* cimwin32.dll: classes Windows 2000 has, with less */
    { L"CIM_Printer", NOT_ASKED, L"AvailableJobSheets CharSetsSupported CurrentCapabilities CurrentCharSet CurrentLanguage "
      L"CurrentMimeType CurrentNaturalLanguage CurrentPaperType DefaultCapabilities DefaultCopies DefaultLanguage DefaultMimeType "
      L"DefaultNumberUp DefaultPaperType ErrorInformation MarkingTechnology MaxCopies MaxNumberUp MaxSizeSupported "
      L"MimeTypesSupported NaturalLanguagesSupported PaperTypesAvailable" },
    { L"CIM_ServiceAccessPoint", NOT_ASKED, L"Type" },
    { L"Win32_Account", NOT_ASKED, L"LocalAccount" },
    { L"Win32_BIOS", 1, L"BIOSVersion" },
    { L"Win32_CDROMDrive", 0, L"MfrAssignedRevisionLevel" },
    { L"Win32_ComputerSystem", 1, L"EnableDaylightSavingsTime JoinDomainOrWorkgroup() NumberOfLogicalProcessors PartOfDomain "
      L"Rename() UnjoinDomainOrWorkgroup() Workgroup" },
    { L"Win32_DiskDrive", 1, L"Signature" },
    { L"Win32_Group", 1, L"Rename()" },
    { L"Win32_LogicalDisk", 1, L"Chkdsk() ExcludeFromAutochk() QuotasDisabled QuotasIncomplete QuotasRebuilding ScheduleAutoChk() "
      L"SupportsDiskQuotas VolumeDirty" },
    { L"Win32_NetworkAdapter", 1, L"AdapterTypeId NetConnectionID NetConnectionStatus" },
    { L"Win32_OperatingSystem", 1, L"DataExecutionPrevention_32BitApplications DataExecutionPrevention_Available "
      L"DataExecutionPrevention_Drivers DataExecutionPrevention_SupportPolicy EncryptionLevel LargeSystemCache ProductType "
      L"SetDateTime() SuiteMask SystemDrive" },
    { L"Win32_OSRecoveryConfiguration", 1, L"DebugInfoType ExpandedDebugFilePath ExpandedMiniDumpDirectory MiniDumpDirectory" },
    { L"Win32_PageFileUsage", 1, L"TempPageFile" },
    { L"Win32_PortableBattery", 0, L"DeviceID" },
    { L"Win32_Printer", 0, L"AddPrinterConnection() CancelAllJobs() Comment Default Direct DoCompleteFirst EnableBIDI "
      L"EnableDevQueryPrint ExtendedDetectedErrorState ExtendedPrinterStatus Hidden KeepPrintedJobs Local Network Parameters "
      L"Pause() PrintTestPage() Priority Published Queued RawOnly RenamePrinter() Resume() SetDefaultPrinter() Shared WorkOffline" },
    { L"Win32_PrintJob", 0, L"Pause() Resume()" },
    { L"Win32_Process", 10, L"AttachDebugger() CommandLine KernelModeTime SetPriority() UserModeTime" },
    { L"Win32_Processor", 1, L"NumberOfCores NumberOfLogicalProcessors" },
    { L"Win32_Share", 0, L"GetAccessMask()" },
    { L"Win32_Thread", 50, L"KernelModeTime UserModeTime" },
    { L"Win32_UserAccount", 1, L"Rename()" },
    /* ... and those it does not have */
    { L"CIM_USBDevice", NOT_ASKED, L"USBVersion GetDescriptor()" },
    { L"CIM_USBHub", NOT_ASKED, L"NumberOfPorts" },
    { L"CIM_USBControllerHasHub", NOT_ASKED, L"Antecedent Dependent" },
    { L"Win32_AutochkSetting", 1, L"UserInputDelay" },
    { L"Win32_OperatingSystemAutochkSetting", 1, NULL },
    { L"Win32_MappedLogicalDisk", 0, L"ProviderName SessionID" },
    { L"Win32_LogonSessionMappedDisk", 0, NULL },
    { L"Win32_DeviceChangeEvent", NOT_ASKED, L"EventType" },
    { L"Win32_VolumeChangeEvent", NOT_ASKED, L"DriveName" },
    { L"Win32_SystemConfigurationChangeEvent", NOT_ASKED, NULL },
    { L"Win32_PrinterDriver", 0, L"AddPrinterDriver() DriverPath" },
    { L"Win32_DriverForDevice", 0, NULL },
    { L"Win32_TCPIPPrinterPort", 0, L"HostAddress PortNumber" },
    { L"Win32_Session", NOT_ASKED, L"StartTime" },
    { L"Win32_LogonSession", 1, L"LogonId LogonType AuthenticationPackage" },
    { L"Win32_SubSession", NOT_ASKED, NULL },
    { L"Win32_LoggedOnUser", 1, NULL },
    { L"Win32_SessionResource", NOT_ASKED, NULL },
    { L"Win32_SessionProcess", 5, NULL },
    /* wmipcima.dll */
    { L"Win32_USBHub", 0, NULL },
    { L"Win32_ControllerHasHub", 0, NULL },
    { L"Win32_PhysicalMedia", 1, L"SerialNumber" },
    { L"Win32_DiskDrivePhysicalMedia", 1, NULL },
    { L"Win32_NTDomain", 1, L"DomainName" },
    { L"Win32_UserInDomain", 0, NULL },
    { L"Win32_GroupInDomain", 0, NULL },
    { L"Win32_ComputerShutdownEvent", NOT_ASKED, L"MachineName Type" },
    /* the smaller ones */
    { L"Win32_DiskQuota", 0, L"DiskSpaceUsed Limit WarningLimit" },
    { L"Win32_QuotaSetting", 0, L"DefaultLimit State" },
    { L"Win32_VolumeQuotaSetting", 0, NULL },
    { L"Win32_IP4RouteTable", 1, L"Destination NextHop" },
    { L"Win32_IP4PersistedRouteTable", 0, NULL },
    { L"Win32_ActiveRoute", 0, NULL },
    { L"Win32_IP4RouteTableEvent", NOT_ASKED, NULL },
    { L"Win32_NamedJobObject", 0, L"BasicUIRestrictions" },
    { L"Win32_NamedJobObjectProcess", 0, NULL },
    { L"Win32_NamedJobObjectActgInfo", 0, L"ActiveProcesses" },
    { L"Win32_NamedJobObjectStatistics", 0, NULL },
    { L"Win32_NamedJobObjectLimit", 0, NULL },
    { L"Win32_NamedJobObjectLimitSetting", 0, L"ActiveProcessLimit" },
    { L"Win32_NamedJobObjectSecLimit", 0, NULL },
    { L"Win32_NamedJobObjectSecLimitSetting", 0, NULL },
    { L"Win32_ServerSession", 0, L"ComputerName" },
    { L"Win32_ServerConnection", 0, L"ShareName" },
    { L"Win32_SessionConnection", 0, NULL },
    { L"Win32_ConnectionShare", 0, NULL },
    { L"Win32_LocalTime", 1, L"Hour WeekInMonth Quarter" },
    { L"Win32_UTCTime", 1, NULL },
    { L"Win32_ProcessStartTrace", NOT_ASKED, L"ProcessName ParentProcessID" },
    { L"Win32_ThreadStartTrace", NOT_ASKED, NULL },
    { L"Win32_ModuleLoadTrace", NOT_ASKED, L"FileName" },
    { L"LogFileEventConsumer", 0, L"Filename Text" },
    { L"CommandLineEventConsumer", 0, L"CommandLineTemplate" },
    { L"NTEventLogEventConsumer", 0, L"InsertionStringTemplates" },
    /* what Windows 2000 has the programs for */
    { L"ActiveScriptEventConsumer", 0, L"ScriptingEngine ScriptText KillTimeout" },
    { L"SMTPEventConsumer", 0, L"SMTPServer ToLine Message HeaderFields" },
    { L"ScriptingStandardConsumerSetting", 1, L"MaximumScripts Timeout" },
    /* CmdEvTgProv.dll and msinfo.dll */
    { L"CmdTriggerConsumer", 0, L"TriggerName Action CreateETrigger() DeleteETrigger() QueryETrigger()" },
    { L"Win32_PnPSignedDriver", 10, L"DeviceName InfName DriverVersion DriverDate IsSigned Signer" },
    { L"Win32_PnPSignedDriverCIMDataFile", 0, L"Antecedent Dependent" },
    /* what WMI tells about itself */
    { L"MSFT_WmiSelfEvent", NOT_ASKED, NULL },
    { L"MSFT_WmiEssEvent", NOT_ASKED, NULL },
    { L"MSFT_WmiRegisterNotificationSink", NOT_ASKED, L"Namespace QueryLanguage Query Sink" },
    { L"MSFT_WmiCancelNotificationSink", NOT_ASKED, L"Namespace QueryLanguage Query Sink" },
    { L"MSFT_WmiProviderEvent", NOT_ASKED, L"Namespace ProviderName" },
    { L"MSFT_WmiConsumerProviderEvent", NOT_ASKED, L"Machine" },
    { L"MSFT_WmiConsumerProviderLoaded", NOT_ASKED, L"Namespace ProviderName Machine" },
    { L"MSFT_WmiConsumerProviderUnloaded", NOT_ASKED, L"Namespace ProviderName Machine" },
    { L"MSFT_WmiConsumerProviderSinkLoaded", NOT_ASKED, L"Consumer" },
    { L"MSFT_WmiConsumerProviderSinkUnloaded", NOT_ASKED, L"Consumer" },
    { L"MSFT_WmiThreadPoolEvent", NOT_ASKED, L"ThreadId" },
    { L"MSFT_WmiThreadPoolThreadCreated", NOT_ASKED, L"ThreadId" },
    { L"MSFT_WmiThreadPoolThreadDeleted", NOT_ASKED, L"ThreadId" },
    { L"MSFT_WmiFilterEvent", NOT_ASKED, L"Namespace Name QueryLanguage Query" },
    { L"MSFT_WmiFilterActivated", NOT_ASKED, L"Name" },
    { L"MSFT_WmiFilterDeactivated", NOT_ASKED, L"Name" },
    { L"MSFT_WmiCoreEvent", NOT_ASKED, NULL },
    { L"MSFT_WmiCoreLogonEvent", NOT_ASKED, L"UserSid Namespace" },
    { L"MSFT_WmiCoreLogoffEvent", NOT_ASKED, L"UserSid Namespace" },
    { L"MSFT_WmiCoreTaskFailure", NOT_ASKED, L"TaskID UserSid Namespace Request HRESULT Comment" },
    { L"MSFT_WmiCoreObject", NOT_ASKED, NULL },
    { L"MSFT_WmiCoreUser", 0, L"UserSid TimeOfLastRequest" },
    { L"MSFT_WmiCoreStatus", 0, L"Users Connections Tasks TasksExecuted DeliveryBacklogBytes TotalApiCallsMade InternalObjectCount InternalSinkCount" },
    { L"MSFT_NCProvEvent", NOT_ASKED, L"Namespace ProviderName Result" },
    { L"MSFT_NCProvNewQuery", NOT_ASKED, L"QueryLanguage Query ID" },
    { L"MSFT_NCProvCancelQuery", NOT_ASKED, L"ID" },
    { L"MSFT_NCProvAccessCheck", NOT_ASKED, L"QueryLanguage Query Sid" },
    { L"MSFT_NCProvClientConnected", NOT_ASKED, L"Inproc" },
    { L"MSFT_WMI_GenericNonCOMEvent", NOT_ASKED, L"PropertyNames PropertyValues ProviderName ProcessId" },
};
#define CLASS_COUNT (sizeof(kClasses) / sizeof(kClasses[0]))

/* The names in `added`, each a property or, with "()", a method. */
void CheckMembers(WBEM_OBJECT *classObject, LPCWSTR added)
{
    WCHAR name[64];
    while (*added != 0) {
        DWORD length = 0;
        BOOL isMethod;
        while (*added == ' ') added++;
        while (*added != 0 && *added != ' ' && length < 63) name[length++] = *added++;
        name[length] = 0;
        isMethod = length > 2 && name[length - 1] == ')';
        if (isMethod) name[length - 2] = 0;
        CheckNamed(isMethod ? HasMethod(classObject, name) : HasProperty(classObject, name), isMethod ? "has the method" : "has the property", name, 0);
    }
}

void CheckClasses(void)
{
    static FOUND found;
    static WCHAR query[TEXT_CHARACTERS];
    DWORD index;
    g_part = "classes";
    for (index = 0; index < CLASS_COUNT; index++) {
        const CLASS_CASE *class = &kClasses[index];
        WBEM_OBJECT *classObject;
        /* Windows XP has the event consumers in a namespace of their own. */
        if (IS_WINDOWS_XP() && Contains(class->Name, L"EventConsumer")) continue;
        classObject = GetOne(g_cimv2, class->Name);
        if (!CheckNamed(classObject != NULL, "is there:", class->Name, 0)) continue;
        if (class->Added != NULL) CheckMembers(classObject, class->Added);
        Release(classObject);
        if (class->AtLeast == NOT_ASKED) continue;
        SetText(query, L"SELECT * FROM ");
        Append(query, class->Name);
        Find(g_cimv2, query, &found);
        CheckNamed(found.Result == S_OK_, "answers:", class->Name, (DWORD)found.Result);
        CheckNamed(found.Count >= class->AtLeast, "instances:", class->Name, found.Count);
        CheckNamed(found.Milliseconds < 60000, "milliseconds:", class->Name, found.Milliseconds);
        Forget(&found);
    }
}

/*---------------------------------------------------------------------------
  /values: this process, one started for the purpose, and the logon.
---------------------------------------------------------------------------*/
__declspec(dllimport) BOOL WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL WINAPI GetTokenInformation(HANDLE, DWORD, PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI GetUserNameW(LPWSTR, DWORD *);
__declspec(dllimport) BOOL WINAPI ProcessIdToSessionId(DWORD, DWORD *);

#define TOKEN_QUERY_                0x0008u
#define TOKEN_STATISTICS_CLASS      10u
typedef struct { DWORD TokenId[2], LogonId[2]; DWORD Rest[10]; } STATISTICS;

static WBEM_OBJECT *FindProcess(DWORD processId)
{
    static WCHAR query[TEXT_CHARACTERS];
    SetText(query, L"SELECT * FROM Win32_Process WHERE Handle='");
    AppendNumber(query, processId);
    Append(query, L"'");
    return FindOne(g_cimv2, query);
}

static void CheckProcesses(void)
{
    static WCHAR arguments[TEXT_CHARACTERS], expected[TEXT_CHARACTERS], program[TEXT_CHARACTERS];
    WBEM_OBJECT *process = FindProcess(GetCurrentProcessId());
    BSTR commandLine, path;
    DWORD sessionId = 0, childId = 0, index;
    HANDLE child;

    g_part = "process";
    if (Check(process != NULL, "this one is found", GetCurrentProcessId())) {
        commandLine = TextOf(process, L"CommandLine");
        SameText("its command line", commandLine, GetCommandLineW());
        SysFreeString(commandLine);
        GetModuleFileNameW(NULL, program, TEXT_CHARACTERS);
        path = TextOf(process, L"ExecutablePath");
        SameText("its program", path, program);
        SysFreeString(path);
        ProcessIdToSessionId(GetCurrentProcessId(), &sessionId);
        Same("its session", NumberIn(process, L"SessionId"), sessionId);
        Check(NumberIn(process, L"ThreadCount") > 0, "its threads", NumberIn(process, L"ThreadCount"));
        Check(HasValue(process, L"UserModeTime") && HasValue(process, L"KernelModeTime"), "its times", 0);
        Release(process);
    }
    /* Greek, Cyrillic, Japanese: a command line is not limited to one code page. */
    SetText(arguments, L"/wait 60000 \x03B1\x0416\x65E5\x672C ");
    for (index = 0; index < 60; index++) Append(arguments, L"0123456789");
    child = StartSelf(arguments, &childId);
    if (!Check(child != NULL, "another one is started", childId)) return;
    Sleep(500);
    process = FindProcess(childId);
    commandLine = TextOf(process, L"CommandLine");
    SetText(expected, L"\"");
    Append(expected, program);
    Append(expected, L"\" ");
    Append(expected, arguments);
    SameText("a long command line in many alphabets", commandLine, expected);
    SysFreeString(commandLine);
    Same("whose child it is", NumberIn(process, L"ParentProcessId"), GetCurrentProcessId());
    Release(process);
    TerminateProcess(child, 0);
    CloseHandle(child);
}

static void CheckLogon(void)
{
    static FOUND found;
    static WCHAR logonPath[TEXT_CHARACTERS], userPath[TEXT_CHARACTERS], processPath[TEXT_CHARACTERS], query[TEXT_CHARACTERS], user[TEXT_CHARACTERS];
    DWORD characters = TEXT_CHARACTERS, returned, index, users = 0, processes = 0;
    STATISTICS statistics;
    WBEM_OBJECT *session;
    HANDLE token;
    BSTR text;

    g_part = "logon";
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token);
    GetTokenInformation(token, TOKEN_STATISTICS_CLASS, &statistics, sizeof(statistics), &returned);
    CloseHandle(token);
    GetUserNameW(user, &characters);
    SetText(userPath, L"Name=\"");
    Append(userPath, user);
    Append(userPath, L"\"");
    SetText(logonPath, L"LogonId=\"");
    AppendNumber(logonPath, statistics.LogonId[0]);
    Append(logonPath, L"\"");
    SetText(processPath, L"Handle=\"");
    AppendNumber(processPath, GetCurrentProcessId());
    Append(processPath, L"\"");
    SetText(query, L"SELECT * FROM Win32_LogonSession WHERE LogonId='");
    AppendNumber(query, statistics.LogonId[0]);
    Append(query, L"'");

    session = FindOne(g_cimv2, query);
    if (Check(session != NULL, "this one's session", statistics.LogonId[0])) {
        Check(NumberIn(session, L"LogonType") != 0, "its kind", NumberIn(session, L"LogonType"));
        text = TextOf(session, L"AuthenticationPackage");
        Check(text != NULL && *text != 0, "who checked the password", 0);
        InfoText("the package", text);
        SysFreeString(text);
        Release(session);
    }
    Find(g_cimv2, L"SELECT * FROM Win32_LoggedOnUser", &found);
    for (index = 0; index < found.Count; index++) {
        BSTR account = TextOf(found.Object[index], L"Antecedent"), logon = TextOf(found.Object[index], L"Dependent");
        if (Contains(logon, logonPath) && Contains(account, userPath)) users++;
        SysFreeString(logon);
        SysFreeString(account);
    }
    Forget(&found);
    Same("the user logged on with it", users, 1);
    Find(g_cimv2, L"SELECT * FROM Win32_SessionProcess", &found);
    for (index = 0; index < found.Count; index++) {
        BSTR logon = TextOf(found.Object[index], L"Antecedent"), process = TextOf(found.Object[index], L"Dependent");
        if (Contains(logon, logonPath) && Contains(process, processPath)) processes++;
        SysFreeString(process);
        SysFreeString(logon);
    }
    Forget(&found);
    Same("this process belongs to it", processes, 1);
}

/*---------------------------------------------------------------------------
  Disks.
---------------------------------------------------------------------------*/
__declspec(dllimport) BOOL WINAPI GetVolumeInformationW(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);
__declspec(dllimport) BOOL WINAPI GetDiskFreeSpaceExW(LPCWSTR, ULONGLONG *, ULONGLONG *, ULONGLONG *);
#define DISK_GET_DRIVE_LAYOUT       0x0007400CUL
#define SMART_RCV_DRIVE_DATA_       0x0007C088UL
#define FSCTL_IS_VOLUME_DIRTY_      0x00090078UL
#define FILE_VOLUME_QUOTAS_         0x00000020UL

/* The serial number an ATA disk says it has (IDENTIFY DEVICE, words 10 to 19:
   two characters each, the second one first). */
static BOOL AtaSerialNumber(HANDLE disk, WCHAR *serialNumber)
{
#pragma pack(push, 1)
    struct { DWORD BufferSize; BYTE Registers[8]; BYTE Drive; BYTE Reserved[3]; DWORD Reserved2[4]; BYTE Buffer[1]; } request;
    struct { DWORD BufferSize; BYTE Error, IdeError, Reserved[2]; DWORD Reserved2[2]; BYTE Identify[512]; } answer;
#pragma pack(pop)
    DWORD returned, index;
    memset(&request, 0, sizeof(request));
    memset(&answer, 0, sizeof(answer));
    request.BufferSize = 512;
    request.Registers[1] = 1;                           /* one sector      */
    request.Registers[2] = 1;
    request.Registers[5] = 0xA0;                        /* the first drive */
    request.Registers[6] = 0xEC;                        /* IDENTIFY DEVICE */
    if (!DeviceIoControl(disk, SMART_RCV_DRIVE_DATA_, &request, sizeof(request) - 1, &answer, sizeof(answer), &returned, NULL)) return FALSE;
    for (index = 0; index < 20; index++) serialNumber[index] = answer.Identify[20 + (index ^ 1)];
    serialNumber[20] = 0;
    return TRUE;
}

static void CheckDisks(void)
{
    static BYTE layout[8192];
    static WCHAR path[TEXT_CHARACTERS], query[TEXT_CHARACTERS];
    WCHAR drive[4] = L"C:\\", serialNumber[24];
    WBEM_OBJECT *object;
    ULONGLONG available, total, unused;
    DWORD returned, flags = 0, isDirty = 0;
    HANDLE disk;
    BSTR text;

    g_part = "disk";
    disk = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ_ | GENERIC_WRITE_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (Check(disk != INVALID_HANDLE_VALUE_, "the first one is opened", 0)) {
        if (DeviceIoControl(disk, DISK_GET_DRIVE_LAYOUT, NULL, 0, layout, sizeof(layout), &returned, NULL)) {
            object = FindOne(g_cimv2, L"SELECT * FROM Win32_DiskDrive WHERE Index=0");
            Same("its signature", NumberIn(object, L"Signature"), ((DWORD *)layout)[1]);
            Release(object);
        }
        if (AtaSerialNumber(disk, serialNumber)) {
            object = FindOne(g_cimv2, L"SELECT * FROM Win32_PhysicalMedia WHERE Tag='\\\\\\\\.\\\\PHYSICALDRIVE0'");
            text = TextOf(object, L"SerialNumber");
            SameText("its serial number", text, serialNumber);
            SysFreeString(text);
            Release(object);
        } else {
            Info("it tells no serial number", GetLastError());
        }
        CloseHandle(disk);
    }

    g_part = "volume";
    GetWindowsDirectoryW(path, TEXT_CHARACTERS);
    drive[0] = path[0];
    SetText(query, L"SELECT * FROM Win32_LogicalDisk WHERE DeviceID='");
    drive[2] = 0;
    Append(query, drive);
    Append(query, L"'");
    drive[2] = '\\';
    object = FindOne(g_cimv2, query);
    if (Check(object != NULL, "Windows' own", drive[0])) {
        WCHAR device[8] = L"\\\\.\\X:";
        GetVolumeInformationW(drive, NULL, 0, NULL, NULL, &flags, NULL, 0);
        Same("can have quotas", NumberIn(object, L"SupportsDiskQuotas") != 0, (flags & FILE_VOLUME_QUOTAS_) != 0);
        device[4] = drive[0];
        disk = CreateFileW(device, GENERIC_READ_, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
        if (disk != INVALID_HANDLE_VALUE_) {
            if (DeviceIoControl(disk, FSCTL_IS_VOLUME_DIRTY_, NULL, 0, &isDirty, sizeof(isDirty), &returned, NULL))
                Same("has to be checked", NumberIn(object, L"VolumeDirty") != 0, (isDirty & 1) != 0);
            else
                Info("nobody says whether it has to be checked", GetLastError());
            CloseHandle(disk);
        }
        if (GetDiskFreeSpaceExW(drive, &available, &total, &unused)) {
            text = TextOf(object, L"Size");
            Same("its size", NumberOf(text), (DWORD)total);
            SysFreeString(text);
        }
        Release(object);
    }
}

/*---------------------------------------------------------------------------
  The network, the time, the system.
---------------------------------------------------------------------------*/
__declspec(dllimport) VOID WINAPI GetSystemTime(CLOCK *);
typedef struct { DWORD Size, Major, Minor, Build, Platform; WCHAR ServicePack[128]; } VERSION_INFORMATION;
__declspec(dllimport) BOOL WINAPI GetVersionExW(VERSION_INFORMATION *);
typedef struct { WORD Architecture, Reserved; DWORD PageSize; PVOID Lowest, Highest; ULONG_PTR Mask; DWORD Processors, Type, Granularity; WORD Level, Revision; } MACHINE;
__declspec(dllimport) VOID WINAPI GetSystemInfo(MACHINE *);
__declspec(dllimport) DWORD WINAPI ExpandEnvironmentStringsW(LPCWSTR, LPWSTR, DWORD);

static BOOL ReadRegistryText(LPCWSTR keyName, LPCWSTR name, WCHAR *text)
{
    DWORD bytes = (TEXT_CHARACTERS - 1) * sizeof(WCHAR), type;
    HKEY key;
    BOOL read;
    text[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_READ_, &key) != 0) return FALSE;
    read = RegQueryValueExW(key, name, NULL, &type, (BYTE *)text, &bytes) == 0;
    if (read) text[bytes / sizeof(WCHAR)] = 0;
    RegCloseKey(key);
    return read;
}

static DWORD ReadRegistryNumber(LPCWSTR keyName, LPCWSTR name, DWORD whenMissing)
{
    DWORD number = 0, bytes = sizeof(number), type;
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_READ_, &key) != 0) return whenMissing;
    if (RegQueryValueExW(key, name, NULL, &type, (BYTE *)&number, &bytes) != 0) number = whenMissing;
    RegCloseKey(key);
    return number;
}

/* Every network connection has the name the user sees. */
/* Windows XP's word for a chip with one or more processors is a package. */
static DWORD CountProcessorChips(void)
{
    typedef struct { ULONG_PTR Processors; DWORD Relationship, Reserved; BYTE About[16]; } RELATION;    /* SYSTEM_LOGICAL_PROCESSOR_INFORMATION */
    typedef BOOL (WINAPI *PROCESSOR_INFORMATION)(RELATION *relations, DWORD *bytes);
    static RELATION relations[256];
    PROCESSOR_INFORMATION ask = (PROCESSOR_INFORMATION)Function(L"kernel32.dll", "GetLogicalProcessorInformation");
    DWORD bytes = sizeof(relations), index, chips = 0;
    if (ask == NULL || !ask(relations, &bytes)) return 0;
    for (index = 0; index < bytes / sizeof(relations[0]); index++) if (relations[index].Relationship == 3) chips++;
    return chips;
}

static void CheckConnections(void)
{
    static FOUND found;
    static WCHAR keyName[TEXT_CHARACTERS], query[TEXT_CHARACTERS], expected[TEXT_CHARACTERS];
    DWORD index, connected = 0;
    g_part = "network";
    Find(g_cimv2, L"SELECT * FROM Win32_NetworkAdapter", &found);
    for (index = 0; index < found.Count; index++) {
        WBEM_OBJECT *settings;
        BSTR name = TextOf(found.Object[index], L"NetConnectionID"), identifier;
        if (name == NULL || *name == 0) { SysFreeString(name); continue; }
        SetText(query, L"SELECT * FROM Win32_NetworkAdapterConfiguration WHERE Index=");
        AppendNumber(query, NumberIn(found.Object[index], L"Index"));
        settings = FindOne(g_cimv2, query);
        identifier = TextOf(settings, L"SettingID");
        SetText(keyName, L"SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\");
        Append(keyName, identifier != NULL ? identifier : L"");
        Append(keyName, L"\\Connection");
        ReadRegistryText(keyName, L"Name", expected);
        SameText("a connection's name", name, expected);
        if (NumberIn(found.Object[index], L"NetConnectionStatus") == 2) connected++;
        SysFreeString(identifier);
        SysFreeString(name);
        Release(settings);
    }
    Forget(&found);
    Info("connections with a cable in", connected);
}

static DWORD SecondsOfDay(DWORD hour, DWORD minute, DWORD second) { return hour * 3600 + minute * 60 + second; }

static void CheckClock(const char *which, LPCWSTR query, void (WINAPI *ask)(CLOCK *))
{
    WBEM_OBJECT *time;
    CLOCK before, after;
    DWORD said;
    g_part = which;
    ask(&before);
    time = FindOne(g_cimv2, query);
    ask(&after);
    if (!Check(time != NULL, "is told", 0)) return;
    said = SecondsOfDay(NumberIn(time, L"Hour"), NumberIn(time, L"Minute"), NumberIn(time, L"Second"));
    if (before.Day == after.Day) {
        Check(said >= SecondsOfDay(before.Hour, before.Minute, before.Second) &&
              said <= SecondsOfDay(after.Hour, after.Minute, after.Second), "the time", said);
        Same("the day", NumberIn(time, L"Day"), before.Day);
        Same("the month", NumberIn(time, L"Month"), before.Month);
        Same("the year", NumberIn(time, L"Year"), before.Year);
        Same("the day of the week", NumberIn(time, L"DayOfWeek"), before.DayOfWeek);
        Same("the quarter", NumberIn(time, L"Quarter"), (before.Month - 1u) / 3 + 1);
    }
    Release(time);
}

static void CheckSystem(void)
{
    static WCHAR text[TEXT_CHARACTERS], expanded[TEXT_CHARACTERS];
    VERSION_INFORMATION version;
    MACHINE machine;
    WBEM_OBJECT *object;
    DWORD status = 0;
    LPWSTR name = NULL;
    DWORD (WINAPI *joinInformation)(LPCWSTR, LPWSTR *, DWORD *) =
        (DWORD (WINAPI *)(LPCWSTR, LPWSTR *, DWORD *))Function(L"netapi32.dll", "NetGetJoinInformation");
    DWORD (WINAPI *freeBuffer)(PVOID) = (DWORD (WINAPI *)(PVOID))Function(L"netapi32.dll", "NetApiBufferFree");
    BSTR value;

    g_part = "system";
    version.Size = sizeof(version);
    GetVersionExW(&version);
    object = FindOne(g_cimv2, L"SELECT * FROM Win32_OperatingSystem");
    SetText(text, L"");
    AppendNumber(text, version.Major); Append(text, L"."); AppendNumber(text, version.Minor); Append(text, L"."); AppendNumber(text, version.Build);
    value = TextOf(object, L"Version");
    SameText("its version", value, text);
    SysFreeString(value);
    value = TextOf(object, L"CSDVersion");
    SameText("its service pack", value, version.ServicePack);
    SysFreeString(value);
    ReadRegistryText(L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", L"ProductType", text);
    Same("its kind", NumberIn(object, L"ProductType"), Contains(text, L"WinNT") ? 1 : Contains(text, L"LanmanNT") ? 2 : 3);
    GetWindowsDirectoryW(text, TEXT_CHARACTERS);
    value = TextOf(object, L"WindowsDirectory");
    SameText("its folder", value, text);
    SysFreeString(value);
    text[2] = 0;
    value = TextOf(object, L"SystemDrive");
    SameText("its drive", value, text);
    SysFreeString(value);
    Same("its system cache", NumberIn(object, L"LargeSystemCache"),
         ReadRegistryNumber(L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management", L"LargeSystemCache", 0));
    Info("its encryption", NumberIn(object, L"EncryptionLevel"));
    Release(object);

    object = FindOne(g_cimv2, L"SELECT * FROM Win32_OSRecoveryConfiguration");
    Same("what a crash writes", NumberIn(object, L"DebugInfoType"),
         ReadRegistryNumber(L"SYSTEM\\CurrentControlSet\\Control\\CrashControl", L"CrashDumpEnabled", 0));
    if (ReadRegistryText(L"SYSTEM\\CurrentControlSet\\Control\\CrashControl", L"DumpFile", text)) {
        ExpandEnvironmentStringsW(text, expanded, TEXT_CHARACTERS);
        value = TextOf(object, L"ExpandedDebugFilePath");
        SameText("where to", value, expanded);
        SysFreeString(value);
    }
    Release(object);

    object = FindOne(g_cimv2, L"SELECT * FROM Win32_AutochkSetting");
    Same("the wait before a disk is checked", NumberIn(object, L"UserInputDelay"),
         ReadRegistryNumber(L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", L"AutoChkTimeOut", 10));
    Release(object);

    g_part = "computer";
    object = FindOne(g_cimv2, L"SELECT * FROM Win32_ComputerSystem");
    GetSystemInfo(&machine);
    Same("its processors", NumberIn(object, L"NumberOfLogicalProcessors"), machine.Processors);
    Same("the chips they are on", NumberIn(object, L"NumberOfProcessors"), CountProcessorChips());
    if (joinInformation != NULL && joinInformation(NULL, &name, &status) == 0) {
        Same("is in a domain", NumberIn(object, L"PartOfDomain") != 0, status == 3);
        value = TextOf(object, L"Domain");                  /* Windows XP leaves "Workgroup" empty */
        SameText("its workgroup or domain", value, name);
        SysFreeString(value);
        freeBuffer(name);
    }
    Release(object);
}

/*---------------------------------------------------------------------------
  Echo requests.
---------------------------------------------------------------------------*/
static void CheckEcho(void)
{
    WBEM_OBJECT *echo;
    BSTR address;
    g_part = "echo";
    echo = FindOne(g_cimv2, L"SELECT * FROM Win32_PingStatus WHERE Address='127.0.0.1'");
    if (Check(echo != NULL, "this machine", 0)) {
        Check(HasValue(echo, L"StatusCode"), "has a result", 0);
        Same("answers", NumberIn(echo, L"StatusCode"), 0);
        address = TextOf(echo, L"ProtocolAddress");
        SameText("from", address, L"127.0.0.1");
        SysFreeString(address);
        Check(NumberIn(echo, L"ResponseTime") < 1000, "after milliseconds", NumberIn(echo, L"ResponseTime"));
        Release(echo);
    }
    echo = FindOne(g_cimv2, L"SELECT * FROM Win32_PingStatus WHERE Address='127.0.0.1' AND BufferSize=1000");
    Same("1000 bytes are sent", NumberIn(echo, L"BufferSize"), 1000);
    Same("and come back", NumberIn(echo, L"ReplySize"), 1000);
    Release(echo);
    /* 192.0.2.0/24 is set aside for examples: nobody answers there. */
    echo = FindOne(g_cimv2, L"SELECT * FROM Win32_PingStatus WHERE Address='192.0.2.1' AND Timeout=500");
    Check(echo != NULL && NumberIn(echo, L"StatusCode") >= 11000, "nobody", NumberIn(echo, L"StatusCode"));
    Release(echo);
    echo = FindOne(g_cimv2, L"SELECT * FROM Win32_PingStatus WHERE Address='300.1.1.1'");
    Check(echo != NULL && NumberIn(echo, L"PrimaryAddressResolutionStatus") != 0, "no address", NumberIn(echo, L"PrimaryAddressResolutionStatus"));
    Release(echo);
}

/*---------------------------------------------------------------------------
  The routes: as many as the IP helper names.
---------------------------------------------------------------------------*/
static void CheckRoutes(void)
{
    static FOUND found;
    static DWORD table[4096];
    DWORD (WINAPI *forwardTable)(PVOID, DWORD *, BOOL) = (DWORD (WINAPI *)(PVOID, DWORD *, BOOL))Function(L"iphlpapi.dll", "GetIpForwardTable");
    DWORD bytes = sizeof(table);
    g_part = "routes";
    if (forwardTable == NULL || forwardTable(table, &bytes, FALSE) != 0) { Info("not told", 0); return; }
    Find(g_cimv2, L"SELECT * FROM Win32_IP4RouteTable", &found);
    Same("how many", found.Count, table[0]);
    Forget(&found);
}

/*---------------------------------------------------------------------------
  A job object of this program's own, with a process in it.
---------------------------------------------------------------------------*/
typedef struct { LONGLONG ProcessTime, JobTime; DWORD Flags; SIZE_T Minimum, Maximum; DWORD ActiveProcesses; ULONG_PTR Affinity; DWORD Priority, Scheduling; } JOB_LIMITS;
__declspec(dllimport) HANDLE WINAPI CreateJobObjectW(PVOID, LPCWSTR);
__declspec(dllimport) BOOL   WINAPI SetInformationJobObject(HANDLE, DWORD, PVOID, DWORD);
__declspec(dllimport) BOOL   WINAPI AssignProcessToJobObject(HANDLE, HANDLE);
#define JOB_BASIC_LIMITS            2u
#define JOB_UI_RESTRICTIONS         4u
#define JOB_LIMIT_ACTIVE_PROCESSES  0x8u
#define JOB_UI_NO_DESKTOP           0x40u

/* WMI's keys do not tell capitals from small letters, the names of objects do:
   the provider writes a capital letter as "\" and the small one. */
#define JOB_NAME                    L"xpwmictestJob"
#define JOB_KEY                     L"xpwmictest\\\\job"          /* as it is written in a query */

static void CheckJobs(void)
{
    static FOUND found;
    HANDLE job = CreateJobObjectW(NULL, JOB_NAME), child;
    DWORD restrictions = JOB_UI_NO_DESKTOP, childId = 0, index, members = 0;
    static WCHAR childPath[TEXT_CHARACTERS];
    WBEM_OBJECT *object;
    JOB_LIMITS limits;

    g_part = "job";
    if (!Check(job != NULL, "is made", 0)) return;
    memset(&limits, 0, sizeof(limits));
    limits.Flags = JOB_LIMIT_ACTIVE_PROCESSES;
    limits.ActiveProcesses = 5;
    Check(SetInformationJobObject(job, JOB_BASIC_LIMITS, &limits, sizeof(limits)), "gets a limit", 5);
    Check(SetInformationJobObject(job, JOB_UI_RESTRICTIONS, &restrictions, sizeof(restrictions)), "and a restriction", restrictions);
    child = StartSelf(L"/wait 60000", &childId);
    Check(child != NULL && AssignProcessToJobObject(job, child), "and a process", childId);
    SetText(childPath, L"Handle=\"");
    AppendNumber(childPath, childId);
    Append(childPath, L"\"");

    object = FindOne(g_cimv2, L"SELECT * FROM Win32_NamedJobObject WHERE CollectionID='" JOB_KEY L"'");
    if (Check(object != NULL, "is found", 0)) Same("its restriction", NumberIn(object, L"BasicUIRestrictions"), restrictions);
    Release(object);
    object = FindOne(g_cimv2, L"SELECT * FROM Win32_NamedJobObjectLimitSetting WHERE SettingID='" JOB_KEY L"'");
    Same("its limit", NumberIn(object, L"ActiveProcessLimit"), 5);
    Release(object);
    object = FindOne(g_cimv2, L"SELECT * FROM Win32_NamedJobObjectActgInfo WHERE Name='" JOB_KEY L"'");
    Same("its processes", NumberIn(object, L"ActiveProcesses"), 1);
    Release(object);
    Find(g_cimv2, L"SELECT * FROM Win32_NamedJobObjectProcess", &found);
    for (index = 0; index < found.Count; index++) {
        BSTR member = TextOf(found.Object[index], L"Member");
        if (Contains(member, childPath)) members++;
        SysFreeString(member);
    }
    Forget(&found);
    Same("the one it holds", members, 1);
    if (child != NULL) {
        TerminateProcess(child, 0);
        CloseHandle(child);
    }
    CloseHandle(job);
}

/*---------------------------------------------------------------------------
  A drive connected to a share of this machine's own: the drive, the session
  and the connection the server service knows.
---------------------------------------------------------------------------*/
typedef struct { DWORD Scope, Type, DisplayType, Usage; LPWSTR LocalName, RemoteName, Comment, Provider; } NET_RESOURCE;
__declspec(dllimport) DWORD WINAPI GetLogicalDrives(VOID);
#define TEST_SHARE                  L"XPWMICTEST"
#define RESOURCE_IS_DISK            1u
#define READ_AND_EXECUTE            0x001200A9u

/* How many of the answers have a text in a property. */
static DWORD CountWith(LPCWSTR query, LPCWSTR property, LPCWSTR part)
{
    static FOUND found;
    DWORD index, count = 0;
    Find(g_cimv2, query, &found);
    for (index = 0; index < found.Count; index++) {
        BSTR text = TextOf(found.Object[index], property);
        if (Contains(text, part)) count++;
        SysFreeString(text);
    }
    Forget(&found);
    return count;
}

/* An access list of one entry -- everybody may read, S-1-1-0, FILE_GENERIC_READ and
   FILE_GENERIC_EXECUTE -- for the test's share, as scripts do it. */
static DWORD LetEverybodyRead(void)
{
    static const BYTE everybody[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    WBEM_OBJECT *trustee = NewInstance(L"Win32_Trustee"), *entry = NewInstance(L"Win32_ACE"),
                *descriptor = NewInstance(L"Win32_SecurityDescriptor"), *input = MethodInput(L"Win32_Share", L"SetShareInfo");
    DWORD result;
    PutBytes(trustee, L"SID", everybody, sizeof(everybody));
    PutNumber(entry, L"AccessMask", READ_AND_EXECUTE);
    PutNumber(entry, L"AceFlags", 0);
    PutNumber(entry, L"AceType", 0);                        /* allowed */
    PutObject(entry, L"Trustee", trustee);
    PutNumber(descriptor, L"ControlFlags", 4);              /* SE_DACL_PRESENT */
    PutListOfOneObject(descriptor, L"DACL", entry);
    PutObject(input, L"Access", descriptor);
    result = Call(L"Win32_Share.Name=\"" TEST_SHARE L"\"", L"SetShareInfo", input, NULL);
    Release(input);
    Release(descriptor);
    Release(entry);
    Release(trustee);
    return result;
}

static void CheckConnectedDrive(void)
{
    static WCHAR drive[4] = L"X:", remote[] = L"\\\\127.0.0.1\\" TEST_SHARE, folder[TEXT_CHARACTERS], query[TEXT_CHARACTERS];
    DWORD (WINAPI *addConnection)(NET_RESOURCE *, LPCWSTR, LPCWSTR, DWORD) =
        (DWORD (WINAPI *)(NET_RESOURCE *, LPCWSTR, LPCWSTR, DWORD))Function(L"mpr.dll", "WNetAddConnection2W");
    DWORD (WINAPI *cancelConnection)(LPCWSTR, DWORD, BOOL) =
        (DWORD (WINAPI *)(LPCWSTR, DWORD, BOOL))Function(L"mpr.dll", "WNetCancelConnection2W");
    NET_RESOURCE resource;
    WBEM_OBJECT *input, *object;
    DWORD error;
    BSTR text;

    g_part = "connected drive";
    for (drive[0] = 'Z'; drive[0] > 'E' && (GetLogicalDrives() & (1u << (drive[0] - 'A'))) != 0; drive[0]--) { }
    GetWindowsDirectoryW(folder, TEXT_CHARACTERS);
    input = MethodInput(L"Win32_Share", L"Create");
    PutText(input, L"Path", folder);
    PutText(input, L"Name", TEST_SHARE);
    PutNumber(input, L"Type", 0);
    error = Call(L"Win32_Share", L"Create", input, NULL);
    Release(input);
    if (!Check(error == 0 || error == 22, "a share is made", error)) return;

    object = GetOne(g_cimv2, L"Win32_Share.Name=\"" TEST_SHARE L"\"");
    Check(object != NULL, "WMI has it", 0);
    Release(object);
    Same("everybody may read it now", LetEverybodyRead(), 0);
    Same("what the caller may do with it", Call(L"Win32_Share.Name=\"" TEST_SHARE L"\"", L"GetAccessMask", NULL, NULL), READ_AND_EXECUTE);

    memset(&resource, 0, sizeof(resource));
    resource.Type = RESOURCE_IS_DISK;
    resource.LocalName = drive;
    resource.RemoteName = remote;
    error = addConnection != NULL ? addConnection(&resource, NULL, NULL, 0) : 1;
    if (Same("it is connected", error, 0)) {
        SetText(query, L"SELECT * FROM Win32_MappedLogicalDisk WHERE DeviceID='");
        Append(query, drive);
        Append(query, L"'");
        object = FindOne(g_cimv2, query);
        text = TextOf(object, L"ProviderName");
        SameText("where the drive leads", text, remote);
        SysFreeString(text);
        Release(object);
        Same("whose drive it is", CountWith(L"SELECT * FROM Win32_LogonSessionMappedDisk", L"Dependent", drive), 1);
        Check(CountWith(L"SELECT * FROM Win32_ServerConnection", L"ShareName", TEST_SHARE) >= 1, "the server's connection", 0);
        Check(CountWith(L"SELECT * FROM Win32_ConnectionShare", L"Antecedent", TEST_SHARE) >= 1, "and its share", 0);
        Check(CountWith(L"SELECT * FROM Win32_ServerSession", L"ComputerName", L"") >= 1, "the session with the server", 0);
        Check(CountWith(L"SELECT * FROM Win32_SessionConnection", L"Dependent", TEST_SHARE) >= 1, "and the session of the connection", 0);
        cancelConnection(drive, 0, TRUE);
    }
    Same("the share is removed", Call(L"Win32_Share.Name=\"" TEST_SHARE L"\"", L"Delete", NULL, NULL), 0);
}

/*---------------------------------------------------------------------------
  Printer drivers: those the spooler names.
---------------------------------------------------------------------------*/
static void CheckPrinterDrivers(void)
{
    static FOUND found;
    static BYTE drivers[65536];
    BOOL (WINAPI *enumDrivers)(LPWSTR, LPWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *) =
        (BOOL (WINAPI *)(LPWSTR, LPWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *))Function(L"winspool.drv", "EnumPrinterDriversW");
    DWORD needed = 0, returned = 0;
    g_part = "printers";
    if (enumDrivers == NULL || !enumDrivers(NULL, NULL, 1, drivers, sizeof(drivers), &needed, &returned)) { Info("not told", GetLastError()); return; }
    Find(g_cimv2, L"SELECT * FROM Win32_PrinterDriver", &found);
    Same("how many drivers", found.Count, returned);
    Forget(&found);
}

void CheckValues(void)
{
    CheckProcesses();
    CheckLogon();
    CheckDisks();
    CheckConnections();
    CheckClock("local time", L"SELECT * FROM Win32_LocalTime", GetLocalTime);
    CheckClock("universal time", L"SELECT * FROM Win32_UTCTime", GetSystemTime);
    CheckSystem();
    CheckEcho();
    CheckRoutes();
    CheckJobs();
    CheckConnectedDrive();
    CheckPrinterDrivers();
}
