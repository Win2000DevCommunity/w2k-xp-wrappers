/*============================================================================
 * exntos_driverload.c -- Windows XP's rule for a Plug and Play driver built
 *                        for Windows XP that is started at run time before
 *                        any device of the Plug and Play manager uses it: it
 *                        stays loaded.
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
 * subsystem version 5.1 or later, exntos_wmiprovider.c's test) -- Windows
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
 *============================================================================*/
#include "exntos.h"

#define EXNTOS_SERVICE_KEY_PATH         L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtos"
#define DRIVER_LOAD_POOL_TAG            0x6C447845UL    /* "ExDl" */
#define STATUS_PLUGPLAY_NO_DEVICE_VALUE ((NTSTATUS)0xC000025EL)

/* DRIVER_OBJECT (x86). */
#define DRIVER_OBJECT_DRIVER_START      0x0C
#define DRIVER_OBJECT_DRIVER_SIZE       0x10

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

/* ExNtos's service key, value XpDriverLoadRule: 1 when the rule is in
   service, 0 when Windows 2000's stays. */
static void RecordRuleInService(ULONG inService)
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
    RtlInitUnicodeString(&valueName, L"XpDriverLoadRule");
    ZwSetValueKey(key, &valueName, 0, REG_DWORD_TYPE, &inService, sizeof(inService));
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
        RecordRuleInService(0);
        return;
    }
    g_windowsStartDriverDevices = (EXN_START_DRIVER_DEVICES)(ULONG_PTR)
        ((ULONG)(ULONG_PTR)(site + CALL_SITE_START_DEVICES_REL32 + 4) +
         *(const ULONG *)(site + CALL_SITE_START_DEVICES_REL32));
    newOperand = (ULONG)(ULONG_PTR)ExnStartDriverDevicesXp -
                 (ULONG)(ULONG_PTR)(site + CALL_SITE_START_DEVICES_REL32 + 4);
    ExnStoreIntoReadOnlyKernelWord((volatile ULONG *)(site + CALL_SITE_START_DEVICES_REL32), newOperand);
    ExnKeepLoadedUntilRestart();            /* the kernel calls into ExNtos.sys from now on */
    RecordRuleInService(1);
}
