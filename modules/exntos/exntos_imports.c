/*============================================================================
 * exntos_imports.c -- binding the drivers built for Windows XP: the import
 *                     address table entries that must lead to Windows XP's
 *                     routine instead of Windows 2000's.
 *
 * WHY
 * ---
 * A name Windows 2000 does not export is published (exntos_exports.c), and
 * the kernel's loader binds a driver to it. A few of Windows XP's additions
 * need more: a routine both kernels export under one name, whose contract or
 * whose work Windows XP changed. Windows 2000's own drivers must keep
 * Windows 2000's routine -- so the choice is made driver by driver, in the
 * driver's own import address table, in memory, right after the loader has
 * filled it and before the driver's DriverEntry runs. Nothing is changed on
 * disk, and no other driver is touched.
 *
 * WHICH DRIVERS
 * -------------
 * Those built for Windows XP: the subsystem version in the image's header is
 * 5.1 or later (Windows 2000's drivers say 5.0). What each part replaces:
 *   exntos_wmiprovider.c  IoWMIRegistrationControl, always
 *   exntos_startio.c      IoStartPacket, IoStartNextPacket,
 *                         IoStartNextPacketByKey and IoDeleteDevice, in a
 *                         driver that imports IoSetStartIoAttributes
 *   exntos_hidclass.c     HidRegisterMinidriver, in a HID minidriver that
 *                         imports HidNotifyPresence
 *   exntos_xpversion.c    RtlVerifyVersionInfo, which Windows 2000's kernel
 *                         does not have: a driver that imports it exists for
 *                         Windows XP only, and is answered as on Windows XP
 *   exntos_dualview.c     VideoPortInitialize and the two registry routines,
 *                         in a display miniport that imports a name only
 *                         Windows XP's videoprt.sys has -- not by the header:
 *                         a vendor's one driver for both systems may say 5.0,
 *                         and VirtualBox's, which runs on Windows 2000 as it
 *                         is and must go on so, says 6.0
 * Each part tells one of its drivers by an import only that driver has
 * (ExnImageImports) and names the replacements (ExnReplaceImports).
 *
 * Some of Windows 2000's own drivers are bound the same way: atapi.sys, by its
 * name, whose search for IDE drives waits seconds longer than Windows XP's
 * (exntos_idesearch.c); usbd.sys and usbhub.sys, for transfers that are longer
 * than a limit Windows XP no longer has (exntos_usbtransfer.c); and every display miniport that is not bound by
 * exntos_dualview.c, by its import of VideoPortInitialize -- the routine does
 * what it always did, and then the requests about the adapter's displays are
 * looked at on their way, for a notebook's panel (exntos_brightness.c).
 *
 * WHEN
 * ----
 * From the load-image notification for every driver the kernel loads
 * (exntos_exports.c, KernelImageLoaded: the image is mapped, its imports are
 * resolved, DriverEntry has not run), and once at the start for the drivers
 * loaded before ExNtos.sys -- the boot drivers ahead of it in the OS loader's
 * list; or, when Setup starts ExNtos.sys on a running machine, every driver
 * Windows has started. The discardable sections of those are gone, so only
 * memory the kernel keeps mapped is read (ExnImageRangeIsResident).
 *============================================================================*/
#include "exntos.h"
#include "exntos_brightness.h"

/* The PE layout this file reads in an image in memory (winnt.h). */
#define IMAGE_DOS_SIGNATURE_VALUE       0x5A4D          /* "MZ"   */
#define IMAGE_NT_SIGNATURE_VALUE        0x00004550UL    /* "PE\0\0" */
#define IMAGE_OPTIONAL_MAGIC_PE32       0x010B
#define DOS_HEADER_LFANEW               0x3C
#define NT_OPTIONAL_HEADER              0x18
#define OPTIONAL_MAGIC                  0x00
#define OPTIONAL_MAJOR_SUBSYSTEM        0x30
#define OPTIONAL_MINOR_SUBSYSTEM        0x32
#define OPTIONAL_NUMBER_OF_RVA_AND_SIZES 0x5C
#define OPTIONAL_DATA_DIRECTORY         0x60
#define DATA_DIRECTORY_BYTES            8
#define DIRECTORY_IMPORT                1
#define DIRECTORY_IAT                   12              /* the import address table */
#define IMPORT_DESCRIPTOR_BYTES         20
#define IMPORT_DESCRIPTOR_NAME          0x0C
#define IMPORT_DESCRIPTOR_FIRST_THUNK   0x10
/* The NT headers of every driver image lie in its first page, which stays
   mapped for the image's life. */
#define IMAGE_HEADERS_PAGE_BYTES        0x1000
#define IMAGE_SMALLEST_BYTES            0x200

#define IMPORTS_POOL_TAG                0x69507845UL    /* "ExPi" (shown reversed in pool dumps) */

static volatile LONG g_driversBound;                    /* a driver calls into ExNtos.sys       */

/*----------------------------------------------------------------------------
 * The image's headers.
 *--------------------------------------------------------------------------*/
/* The offset of the image's NT headers, or 0 when it is not a 32-bit image
   with the header fields this file reads. */
static ULONG NtHeadersOf(const UCHAR *base, ULONG imageSize)
{
    ULONG offset;
    if (base == NULL || imageSize < IMAGE_SMALLEST_BYTES || *(const USHORT *)base != IMAGE_DOS_SIGNATURE_VALUE)
        return 0;
    offset = *(const ULONG *)(base + DOS_HEADER_LFANEW);
    if (offset > imageSize - NT_OPTIONAL_HEADER - OPTIONAL_DATA_DIRECTORY - DATA_DIRECTORY_BYTES * (DIRECTORY_IMPORT + 1))
        return 0;
    if (*(const ULONG *)(base + offset) != IMAGE_NT_SIGNATURE_VALUE ||
        *(const USHORT *)(base + offset + NT_OPTIONAL_HEADER + OPTIONAL_MAGIC) != IMAGE_OPTIONAL_MAGIC_PE32)
        return 0;
    return offset;
}

BOOLEAN ExnImageBuiltForWindowsXp(const UCHAR *imageBase, ULONG imageSize)
{
    ULONG ntHeaders = NtHeadersOf(imageBase, imageSize);
    USHORT major, minor;
    if (ntHeaders == 0) return FALSE;
    major = *(const USHORT *)(imageBase + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_MAJOR_SUBSYSTEM);
    minor = *(const USHORT *)(imageBase + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_MINOR_SUBSYSTEM);
    return major > 5 || (major == 5 && minor >= 1);
}

/* One entry of the image's data directory; FALSE when the image has none of
   that index or it is empty. */
static BOOLEAN DataDirectoryOf(const UCHAR *base, ULONG ntHeaders, ULONG index, ULONG *rva, ULONG *size)
{
    ULONG entry = ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_DATA_DIRECTORY + DATA_DIRECTORY_BYTES * index;
    if (index >= *(const ULONG *)(base + ntHeaders + NT_OPTIONAL_HEADER + OPTIONAL_NUMBER_OF_RVA_AND_SIZES) ||
        entry + DATA_DIRECTORY_BYTES > IMAGE_HEADERS_PAGE_BYTES) return FALSE;
    *rva = *(const ULONG *)(base + entry);
    *size = *(const ULONG *)(base + entry + sizeof(ULONG));
    return *rva != 0 && *size != 0;
}

/*----------------------------------------------------------------------------
 * Every entry of the import address table.
 *--------------------------------------------------------------------------*/
/* What one walk does with an entry (`slot`); TRUE ends the walk. */
typedef BOOLEAN (*EXN_IMPORT_VISITOR)(volatile ULONG *slot, PVOID context);

/* The import address table itself is the place to look: every call the
   driver makes through it reads it, so it never lies in a discardable
   section, and the IAT data directory gives its extent -- the entries of
   every imported module, one after another. Only an image without that
   directory is walked by its import descriptors, each read only where it is
   resident. */
static void VisitImports(const UCHAR *base, ULONG imageSize, EXN_IMPORT_VISITOR visit, PVOID context)
{
    ULONG ntHeaders = NtHeadersOf(base, imageSize), tableRva, tableSize, entry, descriptor;

    if (ntHeaders == 0) return;
    if (DataDirectoryOf(base, ntHeaders, DIRECTORY_IAT, &tableRva, &tableSize) && tableSize >= sizeof(ULONG)) {
        if (!ExnImageRangeIsResident(base, imageSize, tableRva, tableSize)) return;
        for (entry = 0; entry + sizeof(ULONG) <= tableSize; entry += sizeof(ULONG))
            if (visit((volatile ULONG *)(base + tableRva + entry), context)) return;
        return;
    }
    if (!DataDirectoryOf(base, ntHeaders, DIRECTORY_IMPORT, &tableRva, &tableSize)) return;
    for (descriptor = tableRva; ExnImageRangeIsResident(base, imageSize, descriptor, IMPORT_DESCRIPTOR_BYTES);
         descriptor += IMPORT_DESCRIPTOR_BYTES) {
        ULONG name = *(const ULONG *)(base + descriptor + IMPORT_DESCRIPTOR_NAME);
        ULONG thunk = *(const ULONG *)(base + descriptor + IMPORT_DESCRIPTOR_FIRST_THUNK);
        if (name == 0 && thunk == 0) return;                /* the table's end */
        if (thunk == 0) continue;
        for (; ExnImageRangeIsResident(base, imageSize, thunk, sizeof(ULONG)); thunk += sizeof(ULONG)) {
            volatile ULONG *slot = (volatile ULONG *)(base + thunk);
            if (*slot == 0) break;                          /* this descriptor's end */
            if (visit(slot, context)) return;
        }
    }
}

typedef struct _EXN_IMPORT_SEARCH {
    ULONG   Address;
    BOOLEAN Found;
} EXN_IMPORT_SEARCH;

static BOOLEAN FindImport(volatile ULONG *slot, PVOID context)
{
    EXN_IMPORT_SEARCH *search = (EXN_IMPORT_SEARCH *)context;
    search->Found = *slot == search->Address;
    return search->Found;
}

BOOLEAN ExnImageImports(PVOID imageBase, ULONG imageSize, PVOID routine)
{
    EXN_IMPORT_SEARCH search;
    search.Address = (ULONG)(ULONG_PTR)routine;
    search.Found = FALSE;
    if (routine != NULL) VisitImports((const UCHAR *)imageBase, imageSize, FindImport, &search);
    return search.Found;
}

typedef struct _EXN_IMPORT_REPLACEMENT {
    const EXN_IMPORT_BINDING *Bindings;
    ULONG                     Count;
    ULONG                     Replaced;
} EXN_IMPORT_REPLACEMENT;

static BOOLEAN ReplaceImport(volatile ULONG *slot, PVOID context)
{
    EXN_IMPORT_REPLACEMENT *replacement = (EXN_IMPORT_REPLACEMENT *)context;
    ULONG index;
    for (index = 0; index < replacement->Count; index++) {
        const EXN_IMPORT_BINDING *binding = &replacement->Bindings[index];
        if (binding->WindowsRoutine == NULL || *slot != (ULONG)(ULONG_PTR)binding->WindowsRoutine) continue;
        ExnStoreIntoReadOnlyKernelWord(slot, (ULONG)(ULONG_PTR)binding->XpRoutine);
        replacement->Replaced++;
        break;
    }
    return FALSE;                                           /* every entry is looked at */
}

ULONG ExnReplaceImports(PVOID imageBase, ULONG imageSize, const EXN_IMPORT_BINDING *bindings, ULONG count)
{
    EXN_IMPORT_REPLACEMENT replacement;
    replacement.Bindings = bindings;
    replacement.Count = count;
    replacement.Replaced = 0;
    VisitImports((const UCHAR *)imageBase, imageSize, ReplaceImport, &replacement);
    return replacement.Replaced;
}

/*----------------------------------------------------------------------------
 * The drivers.
 *--------------------------------------------------------------------------*/
void ExnBindXpDriverImage(PVOID imageBase, ULONG imageSize)
{
    ULONG replaced = ExnBindXpVideoMiniport(imageBase, imageSize);
    replaced += ExnBindDisplayMiniport(imageBase, imageSize);   /* second: it finds the import unless the first has replaced it */
    if (ExnImageBuiltForWindowsXp((const UCHAR *)imageBase, imageSize)) {
        replaced += ExnBindXpWmiProvider(imageBase, imageSize);
        replaced += ExnBindXpStartIo(imageBase, imageSize);
        replaced += ExnBindXpHidMinidriver(imageBase, imageSize);
        replaced += ExnBindXpVersionCheck(imageBase, imageSize);
    }
    if (replaced != 0 && InterlockedExchange(&g_driversBound, 1) == 0)
        ExnKeepLoadedUntilRestart();                        /* drivers now call into ExNtos.sys */
}

void ExnBindLoadedXpDrivers(void)
{
    EXN_SYSTEM_MODULES *list = ExnTakeSystemModules(IMPORTS_POOL_TAG);
    ULONG index;
    if (list == NULL) return;
    for (index = 0; index < list->NumberOfModules; index++) {
        const EXN_SYSTEM_MODULE *module = &list->Modules[index];
        ExnBindXpDriverImage(module->ImageBase, module->ImageSize);
        if (ExnIsModuleNamed(module, EXN_KEYBOARD_DRIVER)) ExnBindKeyboardDriver(module->ImageBase, module->ImageSize);
        if (ExnIsModuleNamed(module, EXN_USB_DRIVER)) ExnBindUsbDriver(module->ImageBase, module->ImageSize);
        if (ExnIsModuleNamed(module, EXN_USB_HUB_DRIVER)) {
            ExnBindUsbHubDriver(module->ImageBase, module->ImageSize);
            ExnBindUsbDeviceReset(module->ImageBase, module->ImageSize);
        }
        if (!ExnIsModuleNamed(module, EXN_IDE_CHANNEL_DRIVER)) continue;
        ExnBindIdeChannelDriver(module->ImageBase, module->ImageSize);
        ExnBindAtaPassThrough(module->ImageBase, module->ImageSize);
    }
    ExFreePool(list);
}
