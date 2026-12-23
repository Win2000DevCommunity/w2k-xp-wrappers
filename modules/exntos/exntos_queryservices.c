/*============================================================================
 * exntos_queryservices.c -- Windows XP's information classes for every caller
 *                           of the kernel's NtQuerySystemInformation and
 *                           NtQueryInformationProcess, drivers included.
 *
 * WHY
 * ---
 * ExNtos.sys already answers the classes Windows XP's kernel has and Windows
 * 2000's lacks -- SystemNumaProcessorMap (55), SystemExtendedProcessInformation
 * (57), SystemNumaAvailableMemory (60), SystemExtendedHandleInformation (64),
 * ProcessImageFileName (27) -- for programs: the augmented ntdll reroutes its
 * NtQuerySystemInformation and NtQueryInformationProcess to the device
 * \Device\ExNtos (exntos_procinfo.c). A driver does not go through ntdll: it
 * calls the kernel's ZwQuerySystemInformation / ZwQueryInformationProcess,
 * which enter the service through the kernel's own service table, where
 * Windows 2000's routines answer STATUS_INVALID_INFO_CLASS. Kaspersky
 * Anti-Virus 2019's drivers built for Windows XP ask exactly these: klflt.sys
 * learns the processes that already run when it starts from class 57, and
 * klif reads process image names with class 27. Without them klif knows none
 * of the processes started before it and refuses them as clients of its
 * communication port -- STATUS_SYSTEM_IMAGE_BAD_SIGNATURE (0xC00002D1, traced
 * with gdb in klif's connection handler: the process "not found"), so
 * Kaspersky's installer, whose custom-action process predates klif's start,
 * cannot connect to the driver it just installed and rolls back (1603).
 *
 * WHAT WINDOWS XP DOES
 * --------------------
 * One NtQuerySystemInformation and one NtQueryInformationProcess for every
 * caller: the previous mode decides only whether the buffers are probed (a
 * Zw call from a driver is KernelMode). The answers are exntos_procinfo.c's,
 * exntos_numa.c's and exntos_handleinfo.c's (each Windows XP SP3's, see
 * there).
 *
 * ON WINDOWS 2000
 * ---------------
 * The two services' entries of the kernel's service table are pointed at the
 * routines below in DriverEntry, before the kernel loads its first driver --
 * their numbers read from the kernel's own exported Zw stubs and checked
 * against the table (exntos_services.c, ExnKernelServiceNumberOf: the
 * entries must be the exported NtQuerySystemInformation and
 * NtQueryInformationProcess), each a single aligned 32-bit store with the
 * processor's write protection lifted for it. The routines answer the
 * classes above with the caller's mode as the kernel's own service has it
 * (ExGetPreviousMode) and pass every other class -- and every query
 * ExNtos.sys hands back as not served here -- to Windows 2000's routine with
 * the caller's arguments unchanged. Class 5 stays with Windows 2000's routine
 * for these callers: exntos_procinfo.c builds class 57 (and the programs'
 * class 5) from Windows 2000's own class 5, taken with
 * ZwQuerySystemInformation, so it must reach Windows 2000's answer; programs
 * keep getting Windows XP's class 5 through ntdll's routine. A user-mode
 * program that enters the services without ntdll's exports gets the same
 * answers as one that calls them. Once in service, the entries stay until
 * the restart, and ExNtos.sys with them; the ExNtos service value
 * XpQueryServices says whether both are in service (1) or not (0).
 *============================================================================*/
#include "exntos.h"

#define EXNTOS_SERVICE_KEY_PATH             L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtos"
#define QUERY_SYSTEM_INFORMATION_ARGUMENT_BYTES   16   /* class, buffer, length, ReturnLength */
#define QUERY_INFORMATION_PROCESS_ARGUMENT_BYTES  20   /* handle, class, buffer, length, ReturnLength */

/* The classes answered here (the others go to Windows 2000's routines). */
#define SYSTEM_NUMA_PROCESSOR_MAP_INFORMATION       55
#define SYSTEM_EXTENDED_PROCESS_INFORMATION         57
#define SYSTEM_NUMA_AVAILABLE_MEMORY_INFORMATION    60
#define SYSTEM_EXTENDED_HANDLE_INFORMATION          64
#define PROCESS_IMAGE_FILE_NAME_INFORMATION         27

typedef NTSTATUS (__stdcall *EXN_QUERY_SYSTEM_INFORMATION)(ULONG informationClass, PVOID information,
                                                           ULONG informationLength, ULONG *returnLength);
typedef NTSTATUS (__stdcall *EXN_QUERY_INFORMATION_PROCESS)(HANDLE processHandle, ULONG informationClass,
                                                            PVOID information, ULONG informationLength,
                                                            ULONG *returnLength);
static EXN_QUERY_SYSTEM_INFORMATION  g_windowsQuerySystemInformation;   /* Windows 2000's routines */
static EXN_QUERY_INFORMATION_PROCESS g_windowsQueryInformationProcess;

/* The caller, as the kernel's service sees it: its previous mode; no handle
   to \Device\ExNtos was opened for it. */
static void DescribeCaller(EXNTOS_CALLER *caller)
{
    caller->RequestorMode = ExGetPreviousMode();
    caller->ProcessId = EXNTOS_CALLER_WITHOUT_DEVICE_HANDLE;
    caller->DeviceFileObject = NULL;
}

/*----------------------------------------------------------------------------
 * The service entries.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnQuerySystemInformationXp(ULONG informationClass, PVOID information, ULONG informationLength,
                                               ULONG *returnLength)
{
    if (informationClass == SYSTEM_EXTENDED_PROCESS_INFORMATION ||
        informationClass == SYSTEM_EXTENDED_HANDLE_INFORMATION ||
        informationClass == SYSTEM_NUMA_PROCESSOR_MAP_INFORMATION ||
        informationClass == SYSTEM_NUMA_AVAILABLE_MEMORY_INFORMATION) {
        EXNTOS_QUERY_REQUEST request;
        EXNTOS_CALLER caller;
        NTSTATUS status;
        request.SystemInformationClass = informationClass;
        request.SystemInformation = information;
        request.SystemInformationLength = informationLength;
        request.ReturnLength = returnLength;
        DescribeCaller(&caller);
        status = ExnAnswerSystemInformation(&request, &caller);
        if (status != STATUS_INVALID_INFO_CLASS) return status;     /* answered here */
    }
    return g_windowsQuerySystemInformation(informationClass, information, informationLength, returnLength);
}

NTSTATUS __stdcall ExnQueryInformationProcessXp(HANDLE processHandle, ULONG informationClass, PVOID information,
                                                ULONG informationLength, ULONG *returnLength)
{
    if (informationClass == PROCESS_IMAGE_FILE_NAME_INFORMATION) {
        EXNTOS_PROCESS_QUERY_REQUEST request;
        EXNTOS_CALLER caller;
        NTSTATUS status;
        request.ProcessHandle = processHandle;
        request.ProcessInformationClass = informationClass;
        request.ProcessInformation = information;
        request.ProcessInformationLength = informationLength;
        request.ReturnLength = returnLength;
        DescribeCaller(&caller);
        status = ExnAnswerProcessInformation(&request, &caller);
        if (status != STATUS_INVALID_INFO_CLASS) return status;
    }
    return g_windowsQueryInformationProcess(processHandle, informationClass, information, informationLength,
                                            returnLength);
}

/*----------------------------------------------------------------------------
 * DriverEntry, once.
 *--------------------------------------------------------------------------*/
static void RecordInService(ULONG inService)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING keyName, valueName;
    HANDLE key;
    RtlInitUnicodeString(&keyName, EXNTOS_SERVICE_KEY_PATH);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE_ACCESS, &attributes))) return;
    RtlInitUnicodeString(&valueName, L"XpQueryServices");
    ZwSetValueKey(key, &valueName, 0, REG_DWORD_TYPE, &inService, sizeof(inService));
    ZwClose(key);
}

void ExnStartXpQueryServices(void)
{
    ULONG systemNumber, processNumber, serviceCount = 0;
    const UCHAR *argumentBytes = NULL;
    PVOID *serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);

    systemNumber = ExnKernelServiceNumberOf(L"ZwQuerySystemInformation", L"NtQuerySystemInformation",
                                            QUERY_SYSTEM_INFORMATION_ARGUMENT_BYTES);
    processNumber = ExnKernelServiceNumberOf(L"ZwQueryInformationProcess", L"NtQueryInformationProcess",
                                             QUERY_INFORMATION_PROCESS_ARGUMENT_BYTES);
    if (serviceTable == NULL || systemNumber == EXN_SERVICE_NUMBER_UNKNOWN ||
        processNumber == EXN_SERVICE_NUMBER_UNKNOWN) {
        RecordInService(0);
        return;
    }
    /* Windows 2000's routines first: the entries call through them. */
    g_windowsQuerySystemInformation = (EXN_QUERY_SYSTEM_INFORMATION)serviceTable[systemNumber];
    g_windowsQueryInformationProcess = (EXN_QUERY_INFORMATION_PROCESS)serviceTable[processNumber];
    ExnKeepLoadedUntilRestart();            /* the service dispatcher calls into ExNtos.sys from now on */
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[systemNumber],
                                   (ULONG)(ULONG_PTR)ExnQuerySystemInformationXp);
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[processNumber],
                                   (ULONG)(ULONG_PTR)ExnQueryInformationProcessXp);
    RecordInService(1);
}
