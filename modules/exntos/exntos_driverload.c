/*============================================================================
 * exntos_driverload.c -- Windows XP's rules for a Plug and Play driver built
 *                        for Windows XP that the service control manager
 *                        starts and stops: started at run time before any
 *                        device of the Plug and Play manager uses it, it
 *                        stays loaded; asked to stop (NtUnloadDriver), it is
 *                        refused.
 *
 * WHY
 * ---
 * A driver that sets an AddDevice routine is a Plug and Play driver. The
 * service control manager starts it with NtLoadDriver; after its DriverEntry
 * succeeded, the two kernels decide differently whether it stays (both read
 * with REA's Ghidra, Windows XP's with its symbols):
 *
 *   Windows XP SP3 (IopLoadDriver 004CC599 -> IopPnpDriverStarted 00433EE1):
 *     a driver that made no device object, has no enabled device instance
 *     and registered no reinitialization routine is refused with
 *     STATUS_PLUGPLAY_NO_DEVICE; every other one stays. Its devices, should
 *     any appear, are started by the Plug and Play manager later.
 *   Windows 2000 SP4 (IopLoadDriver 004C0FFB; Update Rollup 1's the same) the
 *     same test, then, once the Plug and Play manager is up (PnPInitialized),
 *     IopStartDriverDevices (004C2198): the devices whose device node names
 *     the driver (IopGetDriverDeviceList) are started -- and when there are
 *     none, the load fails with STATUS_PLUGPLAY_NO_DEVICE, the driver's
 *     unload routine is called and the image unloaded. The service control
 *     manager reports ERROR_SERVICE_DISABLED (1058).
 *
 * Kaspersky Anti-Virus 2019's file system filter klif (mklif.sys, built for
 * Windows XP) sets AddDevice and makes its control device in DriverEntry;
 * its installer starts it at once, before any volume uses it as a filter:
 * Windows XP keeps it, Windows 2000 unloaded it again (traced with gdb on
 * Windows 2000 RU1: DriverEntry STATUS_SUCCESS with its device object, then
 * NtLoadDriver STATUS_PLUGPLAY_NO_DEVICE) -- and the unload of a filter that
 * believed itself running left the system unusable.
 *
 * HOW
 * ---
 * IopLoadDriver's call of IopStartDriverDevices is found in the running
 * kernel by its code -- the same bytes in every Windows 2000 kernel seen:
 *     push [ebp-4] / call IopDeleteLegacyKey / cmp byte [PnPInitialized], bl /
 *     je +0Ah / push [ebp-4] / call IopStartDriverDevices / mov esi, eax
 * -- the routine checked to be the one meant (it tests the same
 * PnPInitialized first, then the driver's AddDevice routine), and only one
 * such call in the kernel's code. The call is pointed at
 * ExnStartDriverDevicesXp, which lets Windows 2000's routine start the
 * driver's devices as before, and answers STATUS_SUCCESS instead of
 * STATUS_PLUGPLAY_NO_DEVICE for a driver built for Windows XP (its image's
 * subsystem version 5.1 or later, exntos_imports.c's test) -- Windows
 * XP's outcome. Drivers built for Windows 2000 keep Windows 2000's rule.
 * Nothing is changed when the code is not found as expected; the service
 * key's value XpDriverLoadRule says which (1 in service, 0 not).
 *
 * The call's operand is in pageable code (the kernel's PAGE section): it is
 * touched before the store, which is done with the processor's write
 * protection lifted for that store alone (ExnStoreIntoReadOnlyKernelWord);
 * the page stays modified for the life of the system (the kernel's pageable
 * code is backed by the paging file). DriverEntry does it, before the kernel
 * loads any other driver -- or, when the installer starts ExNtos.sys, while
 * Windows 2000's IopLoadDriver is still calling ExNtos.sys's own DriverEntry:
 * the operand is read again when that IopLoadDriver reaches the call. Once in
 * service it stays until the restart, and ExNtos.sys with it.
 *
 * STOPPING SUCH A DRIVER
 * ----------------------
 * The service control manager stops a driver with NtUnloadDriver. Windows
 * XP's (NtUnloadDriver -> IopUnloadDriver 00459F08) refuses a driver that is
 * not a legacy driver -- IopIsLegacyDriver 004CE2C6: no AddDevice routine and
 * DRVO_LEGACY_DRIVER -- with STATUS_INVALID_DEVICE_REQUEST, unless the Plug
 * and Play manager itself unloads it: a Plug and Play driver goes when its
 * last device goes, or at the restart. Windows 2000's NtUnloadDriver
 * (00492C52) has no such test and calls the driver's unload routine. A driver
 * built for Windows XP that A25 keeps loaded was never stopped that way on
 * Windows XP -- Kaspersky's klif, for one: its uninstaller asks for the stop
 * (DelService with SPSVCINST_STOPSERVICE), expects the refusal and leaves
 * the driver for the restart.
 *
 * The kernel's service table entry of NtUnloadDriver (its number read from
 * the kernel's own ZwUnloadDriver stub, exntos_services.c, and checked
 * against the table's 4 bytes of arguments) is pointed at
 * ExnNtUnloadDriverXp in DriverEntry, before the kernel loads another
 * driver. For a caller with the
 * load-driver privilege it finds the driver of the named service as Windows
 * 2000's NtUnloadDriver finds it (the service key's ObjectName, or
 * \Driver\ or \FileSystem\ by its Type followed by the key's name) and
 * answers Windows XP's STATUS_INVALID_DEVICE_REQUEST for a driver built for
 * Windows XP that is not a legacy driver; everything else -- a caller
 * without the privilege, a driver built for Windows 2000, a legacy driver --
 * goes to Windows 2000's own NtUnloadDriver with the caller's arguments. The
 * ExNtos service value XpDriverUnloadRule says whether the rule is in
 * service (1) or not (0).
 *
 * The Plug and Play manager comes the same way: when the last device of a
 * driver has gone, or its AddDevice failed for the only one, Windows 2000's
 * IopUnloadAttachedDriver calls ZwUnloadDriver (Windows XP's calls
 * IopUnloadDriver and says that it is the Plug and Play manager). Its call is
 * known by where it comes from -- the kernel's own image -- and goes to
 * Windows 2000's NtUnloadDriver: the driver leaves memory, as on Windows XP.
 * The kernel's only other call of ZwUnloadDriver is in NtUnloadDriver itself,
 * for a user-mode caller's request, which has passed the rule by then.
 *============================================================================*/
#include "exntos.h"

#define EXNTOS_SERVICE_KEY_PATH         L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtos"
#define DRIVER_LOAD_POOL_TAG            0x6C447845UL    /* "ExDl" */
#define STATUS_PLUGPLAY_NO_DEVICE_VALUE ((NTSTATUS)0xC000025EL)

/* DRIVER_OBJECT (x86) and its extension. */
#define DRIVER_OBJECT_FLAGS             0x08
#define DRIVER_OBJECT_DRIVER_START      0x0C
#define DRIVER_OBJECT_DRIVER_SIZE       0x10
#define DRIVER_OBJECT_DRIVER_SECTION    0x14
#define DRIVER_OBJECT_DRIVER_EXTENSION  0x18
#define DRIVER_OBJECT_DRIVER_UNLOAD     0x34
#define DRIVER_EXTENSION_ADD_DEVICE     0x04
#define DRVO_LEGACY_DRIVER_FLAG         0x00000002UL

/* NtUnloadDriver: its arguments' bytes in the service table, Windows XP's
   refusal, the privilege it asks of a user-mode caller, and the registry
   values that name a service's driver (Windows 2000's
   IopGetDriverNameFromKeyNode). */
#define NT_UNLOAD_DRIVER_ARGUMENT_BYTES 4
#define TRAP_FRAME_HARDWARE_ESP         0x74    /* KTRAP_FRAME.HardwareEsp: the word above the flags */
#define STATUS_INVALID_DEVICE_REQUEST_VALUE ((NTSTATUS)0xC0000010L)
#define SE_LOAD_DRIVER_PRIVILEGE_VALUE  10
#define KERNEL_MODE_VALUE               0
#define KEY_READ_ACCESS                 0x00020019UL
#define KEY_BASIC_INFORMATION_CLASS     0
#define REG_EXPAND_SZ_TYPE              2UL
#define SERVICE_FILE_SYSTEM_DRIVER_TYPE 0x00000002UL
#define SERVICE_RECOGNIZER_DRIVER_TYPE  0x00000008UL
#define DRIVER_NAME_CHARACTERS          256
#define SERVICE_PATH_CHARACTERS         512
#define KEY_QUERY_BYTES                 (16 + DRIVER_NAME_CHARACTERS * 2)

__declspec(dllimport) extern PVOID IoDriverObjectType;
__declspec(dllimport) NTSTATUS __stdcall ObReferenceObjectByName(UNICODE_STRING *objectName, ULONG attributes,
                                                                PVOID accessState, ULONG desiredAccess,
                                                                PVOID objectType, CHAR accessMode,
                                                                PVOID parseContext, PVOID *object);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryKey(HANDLE key, ULONG informationClass, PVOID information,
                                                   ULONG length, ULONG *resultLength);
__declspec(dllimport) void     __stdcall ProbeForRead(const void *address, ULONG length, ULONG alignment);

/* The PE layout read in the kernel's image in memory (winnt.h). */
#define DOS_HEADER_LFANEW               0x3C
#define NT_FILE_HEADER                  0x04
#define FILE_NUMBER_OF_SECTIONS         0x02
#define FILE_SIZE_OF_OPTIONAL_HEADER    0x10
#define NT_OPTIONAL_HEADER              0x18
#define SECTION_HEADER_BYTES            40
#define SECTION_VIRTUAL_SIZE            0x08
#define SECTION_VIRTUAL_ADDRESS         0x0C
#define SECTION_CHARACTERISTICS         0x24
#define IMAGE_SCN_MEM_DISCARDABLE_FLAG  0x02000000UL    /* INIT: freed once the kernel has started */
#define IMAGE_SCN_MEM_EXECUTE_FLAG      0x20000000UL
#define IMAGE_HEADERS_PAGE_BYTES        0x1000          /* the headers' page, which stays mapped */

/* IopLoadDriver's call, byte by byte (Windows 2000 SP4 0049A094, Update
   Rollup 1 804AD43B); WILDCARD marks the operands. */
#define WILDCARD                        0x100
#define CALL_SITE_PATTERN_BYTES         26
#define CALL_SITE_DELETE_LEGACY_REL32   4               /* call IopDeleteLegacyKey's operand */
#define CALL_SITE_PNP_INITIALIZED_ABS32 10              /* cmp byte [PnPInitialized], bl's operand */
#define CALL_SITE_START_DEVICES_CALL    19              /* call IopStartDriverDevices */
#define CALL_SITE_START_DEVICES_REL32   20
static const USHORT kCallSitePattern[CALL_SITE_PATTERN_BYTES] = {
    0xFF, 0x75, 0xFC,                                       /* push dword ptr [ebp-4]      */
    0xE8, WILDCARD, WILDCARD, WILDCARD, WILDCARD,           /* call IopDeleteLegacyKey     */
    0x38, 0x1D, WILDCARD, WILDCARD, WILDCARD, WILDCARD,     /* cmp byte ptr [PnPInitialized], bl */
    0x74, 0x0A,                                             /* je +0Ah                     */
    0xFF, 0x75, 0xFC,                                       /* push dword ptr [ebp-4]      */
    0xE8, WILDCARD, WILDCARD, WILDCARD, WILDCARD,           /* call IopStartDriverDevices  */
    0x8B, 0xF0,                                             /* mov esi, eax                */
};

/* IopStartDriverDevices begins by testing the PnPInitialized byte the call
   site tests and the driver's AddDevice routine (Windows 2000 SP4 004C2198,
   Update Rollup 1 804BC5DE alike):
       push ebp / mov ebp, esp / cmp byte ptr [PnPInitialized], 0 /
       push esi / push edi / je ... / mov eax, [ebp+8] /
       mov ecx, [eax+18h] (DriverExtension) / cmp dword ptr [ecx+4], 0 (AddDevice)
   WILDCARD marks the operands. */
#define START_DEVICES_PROLOGUE_BYTES    24
#define START_DEVICES_PNP_ABS32         5
static const USHORT kStartDevicesPrologue[START_DEVICES_PROLOGUE_BYTES] = {
    0x55, 0x8B, 0xEC,                                       /* push ebp; mov ebp, esp       */
    0x80, 0x3D, WILDCARD, WILDCARD, WILDCARD, WILDCARD, 0x00,   /* cmp byte ptr [PnPInitialized], 0 */
    0x56, 0x57,                                             /* push esi; push edi           */
    0x74, WILDCARD,                                         /* je ...                       */
    0x8B, 0x45, 0x08,                                       /* mov eax, [ebp+8]             */
    0x8B, 0x48, 0x18,                                       /* mov ecx, [eax+18h]           */
    0x83, 0x79, 0x04, 0x00,                                 /* cmp dword ptr [ecx+4], 0     */
};

typedef NTSTATUS (__stdcall *EXN_START_DRIVER_DEVICES)(PVOID driverObject);
static EXN_START_DRIVER_DEVICES g_windowsStartDriverDevices;        /* Windows 2000's IopStartDriverDevices */


/*----------------------------------------------------------------------------
 * The kernel's IopStartDriverDevices, as IopLoadDriver now calls it.
 *--------------------------------------------------------------------------*/
NTSTATUS __stdcall ExnStartDriverDevicesXp(PVOID driverObject)
{
    NTSTATUS status = g_windowsStartDriverDevices(driverObject);
    if (status == STATUS_PLUGPLAY_NO_DEVICE_VALUE &&
        ExnImageBuiltForWindowsXp(*(const UCHAR **)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_START),
                                  *(ULONG *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_SIZE)))
        status = STATUS_SUCCESS;            /* Windows XP keeps the driver; its devices come later */
    return status;
}

/*----------------------------------------------------------------------------
 * Stopping: NtUnloadDriver as the kernel's service table now reaches it.
 *--------------------------------------------------------------------------*/
typedef NTSTATUS (__stdcall *EXN_NT_UNLOAD_DRIVER)(UNICODE_STRING *driverServiceName);
static EXN_NT_UNLOAD_DRIVER g_windowsNtUnloadDriver;       /* Windows 2000's NtUnloadDriver */
static volatile LONG        g_unloadRuleInstalled;
static ULONG                g_kernelBase, g_kernelSize;    /* the kernel's image */

/* Windows XP's IopIsLegacyDriver: no AddDevice routine and DRVO_LEGACY_DRIVER
   (set by IopLoadDriver for an image without the WDM flag). */
static BOOLEAN IsLegacyDriver(const UCHAR *driverObject)
{
    const UCHAR *extension = *(const UCHAR *const *)(driverObject + DRIVER_OBJECT_DRIVER_EXTENSION);
    if (*(PVOID const *)(extension + DRIVER_EXTENSION_ADD_DEVICE) != NULL) return FALSE;
    return (*(const ULONG *)(driverObject + DRIVER_OBJECT_FLAGS) & DRVO_LEGACY_DRIVER_FLAG) != 0;
}

static void InitializeKernelAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

static BOOLEAN AppendCharacters(WCHAR *buffer, ULONG capacity, ULONG *used, const WCHAR *text, ULONG length)
{
    ULONG index;
    if (*used + length > capacity) return FALSE;
    for (index = 0; index < length; index++) buffer[*used + index] = text[index];
    *used += length;
    return TRUE;
}

/* The driver object of the service whose key `serviceKeyPath` names, found
   as Windows 2000's NtUnloadDriver finds it (IopGetDriverNameFromKeyNode):
   the key's ObjectName value, or "\Driver\" -- "\FileSystem\" for a file
   system or recognizer driver (Type 2 or 8) -- followed by the key's name.
   Referenced; NULL when there is none. `work` holds KEY_QUERY_BYTES. */
static PVOID ReferenceDriverOfService(UNICODE_STRING *serviceKeyPath, UCHAR *work, WCHAR *driverName)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING valueName, objectName;
    HANDLE key;
    ULONG resultLength = 0, used = 0;
    PVOID driverObject = NULL;
    BOOLEAN named = FALSE;

    InitializeKernelAttributes(&attributes, serviceKeyPath);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_READ_ACCESS, &attributes))) return NULL;
    /* KEY_VALUE_PARTIAL_INFORMATION: Type at +4, DataLength at +8, Data at +12. */
    RtlInitUnicodeString(&valueName, L"ObjectName");
    if (NT_SUCCESS(ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_CLASS, work, KEY_QUERY_BYTES,
                                   &resultLength)) &&
        (*(ULONG *)(work + 4) == REG_SZ_TYPE || *(ULONG *)(work + 4) == REG_EXPAND_SZ_TYPE)) {
        ULONG characters = *(ULONG *)(work + 8) / sizeof(WCHAR);
        const WCHAR *text = (const WCHAR *)(work + 12);
        while (characters > 0 && text[characters - 1] == 0) characters--;
        named = characters != 0 && AppendCharacters(driverName, DRIVER_NAME_CHARACTERS, &used, text, characters);
    } else {
        ULONG type = 0;
        RtlInitUnicodeString(&valueName, L"Type");
        if (NT_SUCCESS(ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_CLASS, work, KEY_QUERY_BYTES,
                                       &resultLength)) &&
            *(ULONG *)(work + 4) == REG_DWORD_TYPE && *(ULONG *)(work + 8) == sizeof(ULONG)) {
            /* KEY_BASIC_INFORMATION: NameLength at +0x0C, Name at +0x10. */
            const WCHAR *prefix;
            type = *(ULONG *)(work + 12);
            prefix = (type == SERVICE_FILE_SYSTEM_DRIVER_TYPE || type == SERVICE_RECOGNIZER_DRIVER_TYPE)
                   ? L"\\FileSystem\\" : L"\\Driver\\";
            if (NT_SUCCESS(ZwQueryKey(key, KEY_BASIC_INFORMATION_CLASS, work, KEY_QUERY_BYTES, &resultLength))) {
                ULONG prefixLength = 0;
                while (prefix[prefixLength] != 0) prefixLength++;
                named = AppendCharacters(driverName, DRIVER_NAME_CHARACTERS, &used, prefix, prefixLength) &&
                        AppendCharacters(driverName, DRIVER_NAME_CHARACTERS, &used, (const WCHAR *)(work + 0x10),
                                         *(ULONG *)(work + 0x0C) / sizeof(WCHAR));
            }
        }
    }
    ZwClose(key);
    if (!named) return NULL;
    objectName.Buffer = driverName;
    objectName.Length = (USHORT)(used * sizeof(WCHAR));
    objectName.MaximumLength = (USHORT)(DRIVER_NAME_CHARACTERS * sizeof(WCHAR));
    if (!NT_SUCCESS(ObReferenceObjectByName(&objectName, OBJ_CASE_INSENSITIVE, NULL, 0, IoDriverObjectType,
                                            KERNEL_MODE_VALUE, NULL, &driverObject)))
        return NULL;
    return driverObject;
}

/* Whether Windows XP refuses to stop the driver of the service named by
   `driverServiceName` (the caller's string, read as the caller's mode
   allows): a driver built for Windows XP that is not a legacy driver. */
static BOOLEAN XpRefusesUnload(UNICODE_STRING *driverServiceName, CHAR previousMode)
{
    UNICODE_STRING captured;
    UCHAR *work;
    WCHAR *path, *driverName;
    PVOID driverObject;
    BOOLEAN refused = FALSE, copied = FALSE;

    work = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, KEY_QUERY_BYTES + (SERVICE_PATH_CHARACTERS +
                                          DRIVER_NAME_CHARACTERS) * sizeof(WCHAR), DRIVER_LOAD_POOL_TAG);
    if (work == NULL) return FALSE;
    path = (WCHAR *)(work + KEY_QUERY_BYTES);
    driverName = path + SERVICE_PATH_CHARACTERS;
    /* The caller's UNICODE_STRING and its characters, probed for a user-mode
       caller as Windows 2000's NtUnloadDriver probes them; a bad one is left
       to Windows 2000's routine, which answers for it. */
    __try {
        if (previousMode != KERNEL_MODE_VALUE) ProbeForRead(driverServiceName, sizeof(*driverServiceName), 1);
        captured = *driverServiceName;
        if (captured.Length != 0 && captured.Length <= SERVICE_PATH_CHARACTERS * sizeof(WCHAR) &&
            (captured.Length & 1) == 0) {
            if (previousMode != KERNEL_MODE_VALUE) ProbeForRead(captured.Buffer, captured.Length, sizeof(WCHAR));
            memcpy(path, captured.Buffer, captured.Length);
            copied = TRUE;
        }
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        copied = FALSE;
    }
    if (copied) {
        captured.Buffer = path;
        captured.MaximumLength = captured.Length;
        driverObject = ReferenceDriverOfService(&captured, work, driverName);
        if (driverObject != NULL) {
            const UCHAR *driver = (const UCHAR *)driverObject;
            /* Windows 2000 itself refuses a driver without an unload routine
               or a loaded image, with the same status: left to it. */
            refused = *(PVOID const *)(driver + DRIVER_OBJECT_DRIVER_UNLOAD) != NULL &&
                      *(PVOID const *)(driver + DRIVER_OBJECT_DRIVER_SECTION) != NULL &&
                      ExnImageBuiltForWindowsXp(*(const UCHAR *const *)(driver + DRIVER_OBJECT_DRIVER_START),
                                                *(const ULONG *)(driver + DRIVER_OBJECT_DRIVER_SIZE)) &&
                      !IsLegacyDriver(driver);
            ObfDereferenceObject(driverObject);
        }
    }
    ExFreePool(work);
    return refused;
}

/* Whether the kernel itself asks -- the Plug and Play manager, which has seen
   the driver's last device go. A system call made in kernel mode pushes no
   stack pointer, so that the word above the flags in its trap frame is the
   top of its caller's stack: the return address into the routine that called
   ZwUnloadDriver. */
static BOOLEAN IsPlugAndPlayManagersCall(CHAR previousMode)
{
    const UCHAR *trapFrame;
    if (previousMode != KERNEL_MODE_VALUE) return FALSE;
    trapFrame = (const UCHAR *)ExnCurrentTrapFrame();
    if (trapFrame == NULL) return TRUE;     /* not to be told: Windows 2000's own answer */
    return *(const ULONG *)(trapFrame + TRAP_FRAME_HARDWARE_ESP) - g_kernelBase < g_kernelSize;
}

NTSTATUS __stdcall ExnNtUnloadDriverXp(UNICODE_STRING *driverServiceName)
{
    CHAR previousMode = ExGetPreviousMode();
    EXN_PRIVILEGE_LUID loadDriverPrivilege;

    loadDriverPrivilege.LowPart = SE_LOAD_DRIVER_PRIVILEGE_VALUE;
    loadDriverPrivilege.HighPart = 0;
    /* Windows XP checks the caller's privilege first; without it Windows
       2000's routine gives the same answer (STATUS_PRIVILEGE_NOT_HELD). */
    if (!IsPlugAndPlayManagersCall(previousMode) &&
        (previousMode == KERNEL_MODE_VALUE || SeSinglePrivilegeCheck(loadDriverPrivilege, previousMode)) &&
        XpRefusesUnload(driverServiceName, previousMode))
        return STATUS_INVALID_DEVICE_REQUEST_VALUE;
    return g_windowsNtUnloadDriver(driverServiceName);
}

/* ExNtos's service key: a rule's value (1 in service, 0 not). */
static void RecordRuleValue(const WCHAR *valueName, ULONG inService);

/* DriverEntry (exntos.c): NtUnloadDriver's entry of the kernel's service
   table pointed at ExnNtUnloadDriverXp, once. */
void ExnStartXpDriverUnloadRule(void)
{
    ULONG number, serviceCount = 0;
    const UCHAR *argumentBytes = NULL;
    EXN_SYSTEM_MODULES *list;
    PVOID *serviceTable;

    if (g_unloadRuleInstalled) return;
    list = ExnTakeSystemModules(DRIVER_LOAD_POOL_TAG);
    if (list != NULL && list->NumberOfModules > 0) {
        g_kernelBase = (ULONG)(ULONG_PTR)list->Modules[0].ImageBase;
        g_kernelSize = list->Modules[0].ImageSize;
    }
    if (list != NULL) ExFreePool(list);
    number = ExnKernelServiceNumberOf(L"ZwUnloadDriver", NULL, NT_UNLOAD_DRIVER_ARGUMENT_BYTES);
    serviceTable = ExnKernelServiceTable(&serviceCount, &argumentBytes);
    if (serviceTable == NULL || number == EXN_SERVICE_NUMBER_UNKNOWN || g_kernelSize == 0) {
        RecordRuleValue(L"XpDriverUnloadRule", 0);
        return;
    }
    if (InterlockedExchange(&g_unloadRuleInstalled, TRUE)) return;
    g_windowsNtUnloadDriver = (EXN_NT_UNLOAD_DRIVER)serviceTable[number];
    ExnKeepLoadedUntilRestart();            /* the service dispatcher calls into ExNtos.sys from now on */
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)&serviceTable[number],
                                   (ULONG)(ULONG_PTR)ExnNtUnloadDriverXp);
    RecordRuleValue(L"XpDriverUnloadRule", 1);
}

/*----------------------------------------------------------------------------
 * Finding the call.
 *--------------------------------------------------------------------------*/
static BOOLEAN MatchesCallSite(const UCHAR *code)
{
    ULONG index;
    for (index = 0; index < CALL_SITE_PATTERN_BYTES; index++)
        if (kCallSitePattern[index] != WILDCARD && code[index] != (UCHAR)kCallSitePattern[index]) return FALSE;
    return TRUE;
}

/* Whether `rva` .. `rva + bytes` lies in a section of the kernel's image that
   is executable and stays (not INIT). */
static BOOLEAN InResidentCode(const UCHAR *base, ULONG sections, ULONG sectionCount, ULONG rva, ULONG bytes)
{
    ULONG index;
    for (index = 0; index < sectionCount; index++) {
        const UCHAR *section = base + sections + index * SECTION_HEADER_BYTES;
        ULONG start = *(const ULONG *)(section + SECTION_VIRTUAL_ADDRESS);
        ULONG size = *(const ULONG *)(section + SECTION_VIRTUAL_SIZE);
        ULONG characteristics = *(const ULONG *)(section + SECTION_CHARACTERISTICS);
        if ((characteristics & IMAGE_SCN_MEM_EXECUTE_FLAG) == 0 ||
            (characteristics & IMAGE_SCN_MEM_DISCARDABLE_FLAG) != 0) continue;
        if (rva >= start && bytes <= size && rva - start <= size - bytes) return TRUE;
    }
    return FALSE;
}

/* The routine a call site's rel32 at `operand` reaches, as an RVA of the
   image at `base` (32-bit arithmetic, as the processor computes it). */
static ULONG CallTargetRva(const UCHAR *base, const UCHAR *operand)
{
    ULONG next = (ULONG)(ULONG_PTR)(operand + 4);
    return next + *(const ULONG *)operand - (ULONG)(ULONG_PTR)base;
}

/* Whether the routine at `routine` is IopStartDriverDevices: its prologue
   tests the PnPInitialized byte the call site tests, then the driver's
   AddDevice routine. */
static BOOLEAN IsStartDriverDevices(const UCHAR *routine, ULONG pnpInitialized)
{
    ULONG index;
    for (index = 0; index < START_DEVICES_PROLOGUE_BYTES; index++)
        if (kStartDevicesPrologue[index] != WILDCARD && routine[index] != (UCHAR)kStartDevicesPrologue[index])
            return FALSE;
    return *(const ULONG *)(routine + START_DEVICES_PNP_ABS32) == pnpInitialized;
}

/* IopLoadDriver's call of IopStartDriverDevices in the kernel at `base`
   (`imageSize` bytes): its address, or NULL unless exactly one call matches
   in every respect. */
static UCHAR *FindStartDriverDevicesCall(UCHAR *base, ULONG imageSize)
{
    ULONG ntHeaders, sections, sectionCount, index, offset, found = 0;
    UCHAR *site = NULL;

    if (imageSize < 0x400) return NULL;
    ntHeaders = *(const ULONG *)(base + DOS_HEADER_LFANEW);
    if (ntHeaders > imageSize - 0x200) return NULL;
    sectionCount = *(const USHORT *)(base + ntHeaders + NT_FILE_HEADER + FILE_NUMBER_OF_SECTIONS);
    sections = ntHeaders + NT_OPTIONAL_HEADER +
               *(const USHORT *)(base + ntHeaders + NT_FILE_HEADER + FILE_SIZE_OF_OPTIONAL_HEADER);
    if (sections + sectionCount * SECTION_HEADER_BYTES > IMAGE_HEADERS_PAGE_BYTES) return NULL;   /* headers in the first page */

    for (index = 0; index < sectionCount; index++) {
        const UCHAR *section = base + sections + index * SECTION_HEADER_BYTES;
        ULONG start = *(const ULONG *)(section + SECTION_VIRTUAL_ADDRESS);
        ULONG size = *(const ULONG *)(section + SECTION_VIRTUAL_SIZE);
        ULONG characteristics = *(const ULONG *)(section + SECTION_CHARACTERISTICS);
        if ((characteristics & IMAGE_SCN_MEM_EXECUTE_FLAG) == 0 ||
            (characteristics & IMAGE_SCN_MEM_DISCARDABLE_FLAG) != 0) continue;
        if (start >= imageSize || size > imageSize - start || size < CALL_SITE_PATTERN_BYTES) continue;
        for (offset = 0; offset <= size - CALL_SITE_PATTERN_BYTES; offset++) {
            UCHAR *candidate = base + start + offset;
            ULONG deleteLegacyRva, startDevicesRva, pnpInitialized;
            if (candidate[0] != 0xFF || !MatchesCallSite(candidate)) continue;
            deleteLegacyRva = CallTargetRva(base, candidate + CALL_SITE_DELETE_LEGACY_REL32);
            startDevicesRva = CallTargetRva(base, candidate + CALL_SITE_START_DEVICES_REL32);
            pnpInitialized = *(const ULONG *)(candidate + CALL_SITE_PNP_INITIALIZED_ABS32);
            if (!InResidentCode(base, sections, sectionCount, deleteLegacyRva, 1) ||
                !InResidentCode(base, sections, sectionCount, startDevicesRva, START_DEVICES_PROLOGUE_BYTES) ||
                pnpInitialized - (ULONG)(ULONG_PTR)base >= imageSize ||
                !IsStartDriverDevices(base + startDevicesRva, pnpInitialized))
                continue;
            site = candidate;
            found++;
        }
    }
    return found == 1 ? site : NULL;
}

/* ExNtos's service key, value `valueName` (XpDriverLoadRule,
   XpDriverUnloadRule): 1 when the rule is in service, 0 when Windows 2000's
   stays. */
static void RecordRuleValue(const WCHAR *valueName, ULONG inService)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING keyName, name;
    HANDLE key;
    RtlInitUnicodeString(&keyName, EXNTOS_SERVICE_KEY_PATH);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &keyName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE_ACCESS, &attributes))) return;
    RtlInitUnicodeString(&name, valueName);
    ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, &inService, sizeof(inService));
    ZwClose(key);
}

/*----------------------------------------------------------------------------
 * DriverEntry, once.
 *--------------------------------------------------------------------------*/
void ExnStartXpDriverLoadRule(void)
{
    EXN_SYSTEM_MODULES *list = ExnTakeSystemModules(DRIVER_LOAD_POOL_TAG);
    UCHAR *site = NULL;
    ULONG newOperand;

    if (list != NULL && list->NumberOfModules > 0)
        site = FindStartDriverDevicesCall((UCHAR *)list->Modules[0].ImageBase, list->Modules[0].ImageSize);
    if (list != NULL) ExFreePool(list);
    if (site == NULL) {
        RecordRuleValue(L"XpDriverLoadRule", 0);
        return;
    }
    g_windowsStartDriverDevices = (EXN_START_DRIVER_DEVICES)(ULONG_PTR)
        ((ULONG)(ULONG_PTR)(site + CALL_SITE_START_DEVICES_REL32 + 4) +
         *(const ULONG *)(site + CALL_SITE_START_DEVICES_REL32));
    newOperand = (ULONG)(ULONG_PTR)ExnStartDriverDevicesXp -
                 (ULONG)(ULONG_PTR)(site + CALL_SITE_START_DEVICES_REL32 + 4);
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)(site + CALL_SITE_START_DEVICES_REL32), newOperand);
    ExnKeepLoadedUntilRestart();            /* the kernel calls into ExNtos.sys from now on */
    RecordRuleValue(L"XpDriverLoadRule", 1);
}
