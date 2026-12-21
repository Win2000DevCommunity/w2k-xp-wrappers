/*============================================================================
 * exntos_debugfilter.c -- Windows XP's debug-print filter, kept in kernel
 *                         mode for Windows 2000 (the state behind ntdll's
 *                         DbgPrintEx and the Nt/Zw/DbgQueryDebugFilterState
 *                         and ...SetDebugFilterState services).
 *
 * WHAT WINDOWS XP'S KERNEL HAS
 * ----------------------------
 * A mask for each of 95 components -- KdComponentTable[0..94] pointing at
 * Kd_SYSTEM_Mask .. Kd_ENDOFTABLE_Mask, KdComponentTableSize = 95 -- and
 * Kd_WIN2000_Mask, which every component shares (ntoskrnl 5.1.2600.5512,
 * read with its symbols). At boot (CmGetSystemControlValues, its
 * CmControlVector) the values of
 *     HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Print Filter
 * are copied into them by name -- WIN2000, then SYSTEM .. PRINTSPOOLER for
 * components 0 .. 93 (ENDOFTABLE has none) -- each value's data, at most four
 * bytes, over the variable; Kd_WIN2000_Mask starts at 1, the others at 0.
 *
 *   NtQueryDebugFilterState(ComponentId, Level) (00420E4D): the component's
 *     mask (ComponentId -1: Kd_WIN2000_Mask; another id beyond the table:
 *     STATUS_INVALID_PARAMETER_1); the level's bit is 1 << Level for 0..31,
 *     the Level itself above; TRUE when the bit is in Kd_WIN2000_Mask or in
 *     the component's mask, FALSE otherwise.
 *   NtSetDebugFilterState(ComponentId, Level, State) (00585DEC): first
 *     SeSinglePrivilegeCheck(SeDebugPrivilege, the caller's mode) -- without
 *     it STATUS_ACCESS_DENIED -- then the same mask and bit, set (State != 0)
 *     or cleared; STATUS_SUCCESS.
 *
 * HERE
 * ----
 * The same table and the same two operations, the masks loaded from the same
 * values when the driver starts (at system start, before any program can
 * print). ntdll's routines -- ExNtdll, modules/exntdll/exntdll_dbgprint.c --
 * reach them through the driver's device \Device\ExNtos:
 *     IOCTL_EXNTOS_QUERY_DEBUG_FILTER_STATE  in: ComponentId, Level
 *                                            out: the answer (TRUE / FALSE),
 *                                            or the request's status
 *                                            STATUS_INVALID_PARAMETER_1;
 *     IOCTL_EXNTOS_SET_DEBUG_FILTER_STATE    in: ComponentId, Level, State
 *                                            the status is the answer.
 * The privilege check is made in the caller's own context with the request's
 * mode (the I/O manager calls the dispatch routine in the calling thread),
 * as the service makes it. Like Windows XP's, the masks are plain variables:
 * a change is one read-modify-write of one aligned DWORD.
 *============================================================================*/
#include "exntos.h"

__declspec(dllimport) NTSTATUS __stdcall ZwOpenKey(HANDLE *key, ULONG desiredAccess, OBJECT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS __stdcall ZwQueryValueKey(HANDLE key, UNICODE_STRING *valueName, ULONG informationClass,
                                                         PVOID information, ULONG length, ULONG *resultLength);
/* A privilege's LUID, passed by value as SeSinglePrivilegeCheck takes it. */
typedef struct _EXN_PRIVILEGE_LUID { ULONG LowPart; LONG HighPart; } EXN_PRIVILEGE_LUID;
__declspec(dllimport) BOOLEAN  __stdcall SeSinglePrivilegeCheck(EXN_PRIVILEGE_LUID privilegeValue, CHAR previousMode);

#define DEBUG_FILTER_COMPONENT_COUNT      95           /* XP's KdComponentTableSize */
#define DEBUG_FILTER_DEFAULT_COMPONENT    0xFFFFFFFFUL /* DPFLTR_DEFAULT_ID         */
#define DEBUG_FILTER_HIGHEST_SHIFTED      31
#define DEBUG_FILTER_WIN2000_DEFAULT      1UL          /* Kd_WIN2000_Mask at boot   */
#define SE_DEBUG_PRIVILEGE_VALUE          20
#define KEY_QUERY_VALUE_ACCESS            0x0001UL
#define KEY_VALUE_PARTIAL_INFORMATION_CLASS 2
#define OBJ_CASE_INSENSITIVE_ATTRIBUTE    0x00000040UL
#define OBJ_KERNEL_HANDLE_ATTRIBUTE       0x00000200UL
#define STATUS_INVALID_PARAMETER_1_       ((NTSTATUS)0xC00000EFL)
#define STATUS_ACCESS_DENIED_             ((NTSTATUS)0xC0000022L)

/* The masks: Kd_WIN2000_Mask and KdComponentTable's 95 (by component id). */
static ULONG g_win2000Mask = DEBUG_FILTER_WIN2000_DEFAULT;
static ULONG g_componentMasks[DEBUG_FILTER_COMPONENT_COUNT];

/* The registry values, in Windows XP's CmControlVector order: WIN2000, then
   the components' names by id (0 .. 93; 94, ENDOFTABLE, has no value). */
static const WCHAR *const kValueNames[] = {
    L"WIN2000", L"SYSTEM", L"SMSS", L"SETUP", L"NTFS", L"FSTUB", L"CRASHDUMP", L"CDAUDIO", L"CDROM",
    L"CLASSPNP", L"DISK", L"REDBOOK", L"STORPROP", L"SCSIPORT", L"SCSIMINIPORT", L"CONFIG", L"I8042PRT",
    L"SERMOUSE", L"LSERMOUS", L"KBDHID", L"MOUHID", L"KBDCLASS", L"MOUCLASS", L"TWOTRACK", L"WMILIB",
    L"ACPI", L"AMLI", L"HALIA64", L"VIDEO", L"SVCHOST", L"VIDEOPRT", L"TCPIP", L"DMSYNTH", L"NTOSPNP",
    L"FASTFAT", L"SAMSS", L"PNPMGR", L"NETAPI", L"SCSERVER", L"SCCLIENT", L"SERIAL", L"SERENUM", L"UHCD",
    L"BOOTOK", L"BOOTVRFY", L"RPCPROXY", L"AUTOCHK", L"DCOMSS", L"UNIMODEM", L"SIS", L"FLTMGR", L"WMICORE",
    L"BURNENG", L"IMAPI", L"SXS", L"FUSION", L"IDLETASK", L"SOFTPCI", L"TAPE", L"MCHGR", L"IDEP", L"PCIIDE",
    L"FLOPPY", L"FDC", L"TERMSRV", L"W32TIME", L"PREFETCHER", L"RSFILTER", L"FCPORT", L"PCI", L"DMIO",
    L"DMCONFIG", L"DMADMIN", L"WSOCKTRANSPORT", L"VSS", L"PNPMEM", L"PROCESSOR", L"DMSERVER", L"SR",
    L"INFINIBAND", L"IHVDRIVER", L"IHVVIDEO", L"IHVAUDIO", L"IHVNETWORK", L"IHVSTREAMING", L"IHVBUS",
    L"HPS", L"RTLTHREADPOOL", L"LDR", L"TCPIP6", L"ISAPNP", L"SHPC", L"STORPORT", L"STORMINIPORT",
    L"PRINTSPOOLER"
};
#define VALUE_NAME_COUNT (sizeof(kValueNames) / sizeof(kValueNames[0]))

/* Load the masks from the registry, as Windows XP's boot does. */
void ExnLoadDebugFilter(void)
{
    static const WCHAR keyName[] =
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Debug Print Filter";
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    ULONG index;

    RtlInitUnicodeString(&name, keyName);
    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = &name;
    attributes.Attributes = OBJ_CASE_INSENSITIVE_ATTRIBUTE | OBJ_KERNEL_HANDLE_ATTRIBUTE;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_VALUE_ACCESS, &attributes))) return;
    for (index = 0; index < VALUE_NAME_COUNT; index++) {
        ULONG information[8];               /* KEY_VALUE_PARTIAL_INFORMATION: index, type, length, data */
        ULONG resultLength = 0, dataLength, mask = 0;
        UNICODE_STRING valueName;
        RtlInitUnicodeString(&valueName, kValueNames[index]);
        if (!NT_SUCCESS(ZwQueryValueKey(key, &valueName, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information,
                                        sizeof(information), &resultLength)))
            continue;
        dataLength = information[2];
        memcpy(&mask, &information[3], dataLength < sizeof(mask) ? dataLength : sizeof(mask));
        if (index == 0) g_win2000Mask = mask;
        else            g_componentMasks[index - 1] = mask;
    }
    ZwClose(key);
}

/* The mask a component id names, or NULL (Windows XP's choice). */
static ULONG *MaskOfComponent(ULONG componentId)
{
    if (componentId < DEBUG_FILTER_COMPONENT_COUNT) return &g_componentMasks[componentId];
    if (componentId == DEBUG_FILTER_DEFAULT_COMPONENT) return &g_win2000Mask;
    return NULL;
}

static ULONG LevelBit(ULONG level)
{
    return level > DEBUG_FILTER_HIGHEST_SHIFTED ? level : (1UL << level);
}

/* NtQueryDebugFilterState: STATUS_INVALID_PARAMETER_1, or *answer TRUE/FALSE. */
NTSTATUS ExnQueryDebugFilterState(ULONG componentId, ULONG level, ULONG *answer)
{
    ULONG *mask = MaskOfComponent(componentId);
    if (mask == NULL) return STATUS_INVALID_PARAMETER_1_;
    *answer = ((g_win2000Mask & LevelBit(level)) != 0 || (*mask & LevelBit(level)) != 0) ? TRUE : FALSE;
    return STATUS_SUCCESS;
}

/* NtSetDebugFilterState, for a caller of the given mode. */
NTSTATUS ExnSetDebugFilterState(ULONG componentId, ULONG level, ULONG state, CHAR requestorMode)
{
    EXN_PRIVILEGE_LUID debugPrivilege;
    ULONG *mask, bit;
    debugPrivilege.LowPart = SE_DEBUG_PRIVILEGE_VALUE;
    debugPrivilege.HighPart = 0;
    if (!SeSinglePrivilegeCheck(debugPrivilege, requestorMode)) return STATUS_ACCESS_DENIED_;
    mask = MaskOfComponent(componentId);
    if (mask == NULL) return STATUS_INVALID_PARAMETER_1_;
    bit = LevelBit(level);
    *mask = (*mask & ~bit) | ((state & 0xFF) != 0 ? bit : 0);    /* State is a BOOLEAN */
    return STATUS_SUCCESS;
}
