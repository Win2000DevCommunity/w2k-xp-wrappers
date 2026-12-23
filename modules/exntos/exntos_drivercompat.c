/*============================================================================
 * exntos_drivercompat.c -- the settings a vendor's driver built for Windows XP
 *                          offers for running on Windows 2000, written where
 *                          the driver reads them, before its DriverEntry runs.
 *
 * WHY
 * ---
 * Some drivers built for Windows XP decide for themselves how they behave on
 * Windows 2000, with switches of their own in their service's Parameters key,
 * and their installers -- which see Windows XP through the compatibility
 * layer, or never asked -- write the values meant for Windows XP. The one
 * known case is Kaspersky Anti-Virus 2019's file system filter, klif
 * (mklif.sys 15.1, built for Windows XP; read with REA's Ghidra, traced with
 * gdb on Windows 2000 Update Rollup 1):
 *
 *   SkipOsVersionChecks  klif's DriverEntry turns the kernel's version into
 *                        flags of its own and returns STATUS_DRIVER_BLOCKED
 *                        (0xC000036C) for Windows 2000 unless this value is
 *                        nonzero. Kaspersky's installer does not write it.
 *   SysPatch             nonzero (Kaspersky's installer writes 1 on every
 *                        system), klif intercepts system services through
 *                        klhk.sys (NtCreateSection, NtSetInformationToken,
 *                        the LPC port services, ...). It refuses that on
 *                        Windows 2000: its start's step 37 fails with
 *                        STATUS_UNSUCCESSFUL. klif then takes its failure
 *                        path, which returns STATUS_SUCCESS with the driver
 *                        inactive and frees its work-queue control handle
 *                        (klflt.sys's WqDestroyControlHandle) without
 *                        forgetting it; what klif still has queued against
 *                        the handle makes klflt's worker thread release a
 *                        run-down reference inside freed nonpaged pool
 *                        (caught with a gdb watchpoint: klflt.sys+0x10217
 *                        subtracting 2 from the first word of a free
 *                        32-byte block). The pool's lookaside lists are
 *                        corrupted: the system hangs in
 *                        ExpInterlockedPopEntrySList or stops with 0x1E /
 *                        0xC5 in ExFreePoolWithTag soon after.
 *
 * With SkipOsVersionChecks = 1 and SysPatch = 0 -- Kaspersky's own
 * configuration without system service interception, the one klif's code
 * accepts on Windows 2000 -- klif's start completes (all 43 steps), its
 * minifilter attaches to every volume, and the pool stays intact. What that
 * configuration does without are klif's system service interceptions (part
 * of Kaspersky's self-defense and activity monitoring), which klif itself
 * never runs on Windows 2000. See DEFERRED_LOWLEVEL.md A26.
 *
 * HOW
 * ---
 * The kernel's load-image notification (exntos_exports.c, KernelImageLoaded)
 * reaches ExnApplyDriverSettings after an image is mapped and its imports
 * bound, before the I/O manager creates its driver object and calls its
 * DriverEntry. An entry of kDriverSettings applies to an image when
 *   - the image is built for Windows XP or later (subsystem version 5.1 or
 *     later, exntos_wmiprovider.c's test),
 *   - its version resource's CompanyName contains the entry's company and
 *     its InternalName is the entry's (case ignored) -- the identity the
 *     vendor gives its driver, whatever the file is called, and
 *   - the image itself contains the value's name (UTF-16): only a driver
 *     that reads the switch is given it.
 * The values are written as REG_DWORD into the Parameters key of every driver
 * service whose ImagePath names the image's file (the key the kernel passes
 * to DriverEntry); a value already holding the entry's data is left as it is.
 * The values in force are recorded in ExNtos's service key (DriverSettings,
 * a REG_MULTI_SZ with one "service\value=data" string per value; a later load
 * replaces the strings of the same service and value, other drivers' stay).
 *
 * The notification runs at PASSIVE_LEVEL in the loading thread; Windows 2000
 * serializes the loads of kernel-mode images, so entries are applied one
 * image at a time. A driver the OS loader starts (boot start) is loaded
 * before ExNtos.sys and is not reached; klif is a system-start driver.
 *============================================================================*/
#include "exntos.h"

#define DRIVER_SETTINGS_POOL_TAG        0x73447845UL    /* "ExDs" */
#define SERVICES_KEY_PATH               L"\\Registry\\Machine\\System\\CurrentControlSet\\Services"
#define EXNTOS_SERVICE_KEY_PATH         L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtos"
#define DRIVER_SETTINGS_RECORD_VALUE    L"DriverSettings"
#define PARAMETERS_SUBKEY_NAME          L"Parameters"
#define IMAGE_PATH_VALUE                L"ImagePath"
#define SERVICE_TYPE_VALUE              L"Type"

/* Registry constants Windows 2000's DDK defines (ntddk.h / wdm.h). */
#define KEY_BASIC_INFORMATION_CLASS     0
#define KEY_ENUMERATE_RIGHTS            0x0009UL        /* KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS  */
#define KEY_QUERY_AND_CREATE_RIGHTS     0x0005UL        /* KEY_QUERY_VALUE | KEY_CREATE_SUB_KEY      */
#define KEY_QUERY_AND_SET_RIGHTS        0x0003UL        /* KEY_QUERY_VALUE | KEY_SET_VALUE           */
#define REG_OPTION_NON_VOLATILE_VALUE   0UL
#define REG_EXPAND_SZ_TYPE              2UL
#define STATUS_NO_MORE_ENTRIES_VALUE    ((NTSTATUS)0x8000001AL)
#define SERVICE_DRIVER_TYPE_MASK        0x3UL           /* SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER */

/* Sizes of the work buffers. */
#define SERVICE_NAME_CHARACTERS         128
#define FILE_NAME_CHARACTERS            64
#define VERSION_STRING_CHARACTERS       128
#define KEY_INFORMATION_BYTES           0x200
#define RECORD_CHARACTERS               1024
/* A value read whole: KEY_VALUE_PARTIAL_INFORMATION's 12 bytes and the data
   (an ImagePath, or the record itself). */
#define VALUE_INFORMATION_BYTES         (16 + RECORD_CHARACTERS * 2)

/* The PE layout read in the image in memory (winnt.h). */
#define IMAGE_DOS_SIGNATURE_WORD        0x5A4D          /* "MZ" */
#define IMAGE_NT_SIGNATURE_DWORD        0x00004550UL    /* "PE\0\0" */
#define DOS_HEADER_LFANEW               0x3C
#define NT_FILE_HEADER                  0x04
#define FILE_NUMBER_OF_SECTIONS         0x02
#define FILE_SIZE_OF_OPTIONAL_HEADER    0x10
#define NT_OPTIONAL_HEADER              0x18
#define OPTIONAL_DATA_DIRECTORY         0x60            /* PE32 */
#define DIRECTORY_RESOURCE              2
#define SECTION_HEADER_BYTES            40
#define SECTION_VIRTUAL_SIZE            0x08
#define SECTION_VIRTUAL_ADDRESS         0x0C
#define SECTION_SIZE_OF_RAW_DATA        0x10
#define SECTION_CHARACTERISTICS         0x24
#define IMAGE_SCN_CNT_INITIALIZED_DATA  0x00000040UL

/* The resource directory (IMAGE_RESOURCE_DIRECTORY, its entries and the data
   entry) and the version resource's type. */
#define RESOURCE_DIRECTORY_BYTES        16
#define RESOURCE_NAMED_ENTRY_COUNT      12
#define RESOURCE_ID_ENTRY_COUNT         14
#define RESOURCE_ENTRY_BYTES            8
#define RESOURCE_SUBDIRECTORY_FLAG      0x80000000UL
#define RESOURCE_NAME_IS_STRING_FLAG    0x80000000UL
#define RESOURCE_DATA_ENTRY_BYTES       16
#define RT_VERSION_ID                   16
/* A String of the version resource's StringFileInfo: wLength, wValueLength,
   wType (1: text), the key, NUL; padding to a 32-bit boundary; the value. */
#define VERSION_STRING_HEADER_BYTES     6
#define VERSION_TEXT_TYPE               1

__declspec(dllimport) WCHAR __stdcall RtlUpcaseUnicodeChar(WCHAR character);

/*----------------------------------------------------------------------------
 * The settings.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_DRIVER_SETTING {
    const WCHAR *Company;           /* contained in the version resource's CompanyName */
    const WCHAR *InternalName;      /* the version resource's InternalName              */
    const WCHAR *ValueName;         /* a REG_DWORD of the service's Parameters key      */
    ULONG        Data;
} EXN_DRIVER_SETTING;

static const EXN_DRIVER_SETTING kDriverSettings[] = {
    /* Kaspersky Anti-Virus's klif (above): its own start on Windows 2000, and
       its own configuration without system service interception. */
    { L"Kaspersky Lab", L"klif", L"SkipOsVersionChecks", 1 },
    { L"Kaspersky Lab", L"klif", L"SysPatch",            0 },
    /* ExWrapper's own probe driver (test/xpdrvsettingstest_driver.c): the
       same path, proven before DriverEntry; its image names the first two
       values and not the third, which must therefore stay unwritten. */
    { L"Win2000DevCommunity", L"XpDrvSettingsProbe", L"ProbeSwitchOn",     1 },
    { L"Win2000DevCommunity", L"XpDrvSettingsProbe", L"ProbeSwitchOff",    0 },
    { L"Win2000DevCommunity", L"XpDrvSettingsProbe", L"ProbeSwitchAbsent", 1 },
};
#define DRIVER_SETTING_COUNT (sizeof(kDriverSettings) / sizeof(kDriverSettings[0]))

/*----------------------------------------------------------------------------
 * Text helpers (UTF-16, upper case compared as the kernel's tables have it).
 *--------------------------------------------------------------------------*/
static ULONG WideLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* Whether `count` bytes at both addresses are the same. */
static BOOLEAN BytesEqual(const void *first, const void *second, ULONG count)
{
    const UCHAR *left = (const UCHAR *)first, *right = (const UCHAR *)second;
    while (count-- != 0)
        if (*left++ != *right++) return FALSE;
    return TRUE;
}

static BOOLEAN WideEqualCaseless(const WCHAR *first, ULONG firstLength, const WCHAR *second, ULONG secondLength)
{
    ULONG index;
    if (firstLength != secondLength) return FALSE;
    for (index = 0; index < firstLength; index++)
        if (RtlUpcaseUnicodeChar(first[index]) != RtlUpcaseUnicodeChar(second[index])) return FALSE;
    return TRUE;
}

static BOOLEAN WideContainsCaseless(const WCHAR *text, ULONG textLength, const WCHAR *part)
{
    ULONG partLength = WideLength(part), start;
    if (partLength == 0 || partLength > textLength) return FALSE;
    for (start = 0; start + partLength <= textLength; start++)
        if (WideEqualCaseless(text + start, partLength, part, partLength)) return TRUE;
    return FALSE;
}

/* The last component of a path ("\SystemRoot\System32\Drivers\klif.sys" ->
   "klif.sys"): its start and length. */
static const WCHAR *FileNameOfPath(const WCHAR *path, ULONG pathLength, ULONG *fileLength)
{
    ULONG start = pathLength;
    while (start > 0 && path[start - 1] != '\\' && path[start - 1] != '/') start--;
    *fileLength = pathLength - start;
    return path + start;
}

static BOOLEAN AppendText(WCHAR *buffer, ULONG capacity, ULONG *used, const WCHAR *text, ULONG length)
{
    ULONG index;
    if (*used + length + 1 > capacity) return FALSE;
    for (index = 0; index < length; index++) buffer[*used + index] = text[index];
    *used += length;
    buffer[*used] = 0;
    return TRUE;
}

static BOOLEAN AppendDecimal(WCHAR *buffer, ULONG capacity, ULONG *used, ULONG number)
{
    WCHAR digits[10];
    ULONG count = 0;
    do {
        digits[count++] = (WCHAR)('0' + number % 10);
        number /= 10;
    } while (number != 0);
    while (count != 0) {
        WCHAR digit = digits[--count];
        if (!AppendText(buffer, capacity, used, &digit, 1)) return FALSE;
    }
    return TRUE;
}

/*----------------------------------------------------------------------------
 * The image in memory: its section data, its version resource.
 *--------------------------------------------------------------------------*/
typedef struct _EXN_IMAGE_VIEW {
    const UCHAR *Base;
    ULONG        Size;
    ULONG        NtHeaders;         /* offset of the NT headers */
} EXN_IMAGE_VIEW;

static BOOLEAN OpenImageView(PVOID imageBase, ULONG imageSize, EXN_IMAGE_VIEW *view)
{
    const UCHAR *base = (const UCHAR *)imageBase;
    ULONG offset;
    if (base == NULL || imageSize < 0x200 || *(const USHORT *)base != IMAGE_DOS_SIGNATURE_WORD) return FALSE;
    offset = *(const ULONG *)(base + DOS_HEADER_LFANEW);
    if (offset > imageSize - NT_OPTIONAL_HEADER - OPTIONAL_DATA_DIRECTORY - 8 * (DIRECTORY_RESOURCE + 1)) return FALSE;
    if (*(const ULONG *)(base + offset) != IMAGE_NT_SIGNATURE_DWORD) return FALSE;
    view->Base = base;
    view->Size = imageSize;
    view->NtHeaders = offset;
    return TRUE;
}

/* TRUE when `rva`..`rva + length` lies inside the image. */
static BOOLEAN InsideImage(const EXN_IMAGE_VIEW *view, ULONG rva, ULONG length)
{
    return rva < view->Size && length <= view->Size - rva;
}

/* Whether the image's initialized data holds `text` as UTF-16 (2-byte
   aligned, as the compilers place wide strings). */
static BOOLEAN ImageContainsWideText(const EXN_IMAGE_VIEW *view, const WCHAR *text)
{
    const UCHAR *file = view->Base + view->NtHeaders + NT_FILE_HEADER;
    ULONG sections = *(const USHORT *)(file + FILE_NUMBER_OF_SECTIONS);
    ULONG table = view->NtHeaders + NT_OPTIONAL_HEADER + *(const USHORT *)(file + FILE_SIZE_OF_OPTIONAL_HEADER);
    ULONG textBytes = WideLength(text) * sizeof(WCHAR), index;

    if (textBytes == 0 || !InsideImage(view, table, sections * SECTION_HEADER_BYTES)) return FALSE;
    for (index = 0; index < sections; index++) {
        const UCHAR *section = view->Base + table + index * SECTION_HEADER_BYTES;
        ULONG start = *(const ULONG *)(section + SECTION_VIRTUAL_ADDRESS);
        ULONG length = *(const ULONG *)(section + SECTION_VIRTUAL_SIZE);
        ULONG rawLength = *(const ULONG *)(section + SECTION_SIZE_OF_RAW_DATA), position;
        if ((*(const ULONG *)(section + SECTION_CHARACTERISTICS) & IMAGE_SCN_CNT_INITIALIZED_DATA) == 0) continue;
        if (rawLength < length) length = rawLength;             /* the rest is zero-filled */
        if (!InsideImage(view, start, length) || length < textBytes) continue;
        for (position = start & ~1UL; position + textBytes <= start + length; position += sizeof(WCHAR)) {
            if (BytesEqual(view->Base + position, text, textBytes)) return TRUE;
        }
    }
    return FALSE;
}

/* The version resource (type RT_VERSION, its first name, its first language):
   its data and size. */
static BOOLEAN FindVersionResource(const EXN_IMAGE_VIEW *view, const UCHAR **data, ULONG *dataLength)
{
    const UCHAR *directory = view->Base + view->NtHeaders + NT_OPTIONAL_HEADER + OPTIONAL_DATA_DIRECTORY +
                             8 * DIRECTORY_RESOURCE;
    ULONG rootRva = *(const ULONG *)directory, rootSize = *(const ULONG *)(directory + 4);
    ULONG level, at = 0, entries, index, entryOffset;
    const UCHAR *root;

    if (rootRva == 0 || !InsideImage(view, rootRva, rootSize) || rootSize < RESOURCE_DIRECTORY_BYTES) return FALSE;
    root = view->Base + rootRva;
    for (level = 0; level < 3; level++) {
        ULONG chosen = 0;
        BOOLEAN found = FALSE;
        if (at > rootSize - RESOURCE_DIRECTORY_BYTES) return FALSE;
        entries = (ULONG)*(const USHORT *)(root + at + RESOURCE_NAMED_ENTRY_COUNT) +
                  *(const USHORT *)(root + at + RESOURCE_ID_ENTRY_COUNT);
        if (entries == 0 || entries > (rootSize - at - RESOURCE_DIRECTORY_BYTES) / RESOURCE_ENTRY_BYTES) return FALSE;
        for (index = 0; index < entries; index++) {
            entryOffset = at + RESOURCE_DIRECTORY_BYTES + index * RESOURCE_ENTRY_BYTES;
            /* Level 0 picks the type RT_VERSION; the levels below take their
               first entry (the resource's name, then its language). */
            if (level == 0) {
                ULONG name = *(const ULONG *)(root + entryOffset);
                if ((name & RESOURCE_NAME_IS_STRING_FLAG) != 0 || name != RT_VERSION_ID) continue;
            }
            chosen = *(const ULONG *)(root + entryOffset + 4);
            found = TRUE;
            break;
        }
        if (!found) return FALSE;
        if (level < 2) {
            if ((chosen & RESOURCE_SUBDIRECTORY_FLAG) == 0) return FALSE;
            at = chosen & ~RESOURCE_SUBDIRECTORY_FLAG;
        } else {
            ULONG dataRva, size;
            if ((chosen & RESOURCE_SUBDIRECTORY_FLAG) != 0 || chosen > rootSize - RESOURCE_DATA_ENTRY_BYTES) return FALSE;
            dataRva = *(const ULONG *)(root + chosen);
            size = *(const ULONG *)(root + chosen + 4);
            if (!InsideImage(view, dataRva, size)) return FALSE;
            *data = view->Base + dataRva;
            *dataLength = size;
            return TRUE;
        }
    }
    return FALSE;
}

/* A String of the version resource by its key: the value's text and length
   (without its NUL). */
static BOOLEAN VersionString(const UCHAR *data, ULONG dataLength, const WCHAR *key,
                             const WCHAR **value, ULONG *valueLength)
{
    ULONG keyBytes = (WideLength(key) + 1) * sizeof(WCHAR), position;
    for (position = VERSION_STRING_HEADER_BYTES; position + keyBytes <= dataLength; position += sizeof(WCHAR)) {
        ULONG valueStart, end;
        if (!BytesEqual(data + position, key, keyBytes)) continue;
        if (*(const USHORT *)(data + position - 2) != VERSION_TEXT_TYPE) continue;       /* wType */
        /* The value follows the key's NUL, aligned to 32 bits (in memory: the
           resource data itself is 32-bit aligned). */
        valueStart = (position + keyBytes + 3) & ~3UL;
        for (end = valueStart; end + sizeof(WCHAR) <= dataLength && *(const WCHAR *)(data + end) != 0;
             end += sizeof(WCHAR)) {
        }
        if (end + sizeof(WCHAR) > dataLength) return FALSE;
        *value = (const WCHAR *)(data + valueStart);
        *valueLength = (end - valueStart) / sizeof(WCHAR);
        return TRUE;
    }
    return FALSE;
}

/*----------------------------------------------------------------------------
 * The registry: the services that load the image, their Parameters values.
 *--------------------------------------------------------------------------*/
static void InitializeAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name, HANDLE root)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = root;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

/* A value read into `information` (KEY_VALUE_PARTIAL_INFORMATION: Type at +4,
   DataLength at +8, Data at +12); FALSE when absent or too large. */
static BOOLEAN QueryValue(HANDLE key, const WCHAR *valueName, UCHAR *information, ULONG capacity)
{
    UNICODE_STRING name;
    ULONG resultLength = 0;
    RtlInitUnicodeString(&name, valueName);
    return NT_SUCCESS(ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information, capacity,
                                      &resultLength));
}

/* Whether the driver service `serviceName` (its key open) loads a file named
   `fileName`: its ImagePath's last component, or "<service>.sys" -- the
   kernel's own default -- when it has none. */
static BOOLEAN ServiceLoadsFile(HANDLE serviceKey, const WCHAR *serviceName, const WCHAR *fileName, ULONG fileLength,
                                UCHAR *information)
{
    ULONG type, length;
    if (!QueryValue(serviceKey, SERVICE_TYPE_VALUE, information, VALUE_INFORMATION_BYTES) ||
        *(ULONG *)(information + 4) != REG_DWORD_TYPE || *(ULONG *)(information + 8) != sizeof(ULONG) ||
        (*(ULONG *)(information + 12) & SERVICE_DRIVER_TYPE_MASK) == 0)
        return FALSE;
    if (QueryValue(serviceKey, IMAGE_PATH_VALUE, information, VALUE_INFORMATION_BYTES - sizeof(WCHAR))) {
        const WCHAR *path = (const WCHAR *)(information + 12), *name;
        ULONG nameLength;
        type = *(ULONG *)(information + 4);
        length = *(ULONG *)(information + 8) / sizeof(WCHAR);
        if (type != REG_SZ_TYPE && type != REG_EXPAND_SZ_TYPE) return FALSE;
        while (length > 0 && path[length - 1] == 0) length--;
        name = FileNameOfPath(path, length, &nameLength);
        return WideEqualCaseless(name, nameLength, fileName, fileLength);
    } else {
        ULONG serviceLength = WideLength(serviceName);
        return fileLength == serviceLength + 4 && WideEqualCaseless(fileName, serviceLength, serviceName, serviceLength) &&
               WideEqualCaseless(fileName + serviceLength, 4, L".sys", 4);
    }
}

/* The entry's REG_DWORD in the service's Parameters key (created when
   missing), unless it already holds the data. TRUE when in force. */
static BOOLEAN ApplySetting(HANDLE serviceKey, const EXN_DRIVER_SETTING *setting, UCHAR *information)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE parametersKey;
    ULONG disposition = 0, data = setting->Data;
    BOOLEAN inForce;

    RtlInitUnicodeString(&name, PARAMETERS_SUBKEY_NAME);
    InitializeAttributes(&attributes, &name, serviceKey);
    if (!NT_SUCCESS(ZwCreateKey(&parametersKey, KEY_QUERY_AND_SET_RIGHTS, &attributes, 0, NULL,
                                REG_OPTION_NON_VOLATILE_VALUE, &disposition)))
        return FALSE;
    inForce = QueryValue(parametersKey, setting->ValueName, information, VALUE_INFORMATION_BYTES) &&
              *(ULONG *)(information + 4) == REG_DWORD_TYPE && *(ULONG *)(information + 8) == sizeof(ULONG) &&
              *(ULONG *)(information + 12) == data;
    if (!inForce) {
        RtlInitUnicodeString(&name, setting->ValueName);
        inForce = NT_SUCCESS(ZwSetValueKey(parametersKey, &name, 0, REG_DWORD_TYPE, &data, sizeof(data)));
    }
    ZwClose(parametersKey);
    return inForce;
}

/* The "service\value" part of a record string (up to its '='). */
static ULONG SettingKeyLength(const WCHAR *entry)
{
    ULONG length = 0;
    while (entry[length] != 0 && entry[length] != '=') length++;
    return length;
}

/* Whether the REG_MULTI_SZ `strings` (`characters` long, its final NUL
   excluded) has a string for the same "service\value" as `entry`. */
static BOOLEAN RecordHasSetting(const WCHAR *strings, ULONG characters, const WCHAR *entry)
{
    ULONG keyLength = SettingKeyLength(entry), at = 0;
    while (at < characters && strings[at] != 0) {
        ULONG length = WideLength(strings + at);
        if (SettingKeyLength(strings + at) == keyLength && WideEqualCaseless(strings + at, keyLength, entry, keyLength))
            return TRUE;
        at += length + 1;
    }
    return FALSE;
}

/* ExNtos's DriverSettings: the "service\value=data" strings in force, one
   per value, as a REG_MULTI_SZ. The strings `record` brings (`characters`
   long, each ending with a NUL) replace those of the same service and value;
   the others -- other drivers' -- stay. `merged` has room for
   RECORD_CHARACTERS characters. */
static void RecordSettings(const WCHAR *record, ULONG characters, WCHAR *merged, UCHAR *information)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    ULONG used = 0, at;

    RtlInitUnicodeString(&name, EXNTOS_SERVICE_KEY_PATH);
    InitializeAttributes(&attributes, &name, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_AND_SET_RIGHTS, &attributes))) return;
    merged[0] = 0;
    if (QueryValue(key, DRIVER_SETTINGS_RECORD_VALUE, information, VALUE_INFORMATION_BYTES) &&
        *(ULONG *)(information + 4) == REG_MULTI_SZ_TYPE) {
        const WCHAR *earlier = (const WCHAR *)(information + 12);
        ULONG earlierCharacters = *(ULONG *)(information + 8) / sizeof(WCHAR);
        for (at = 0; at < earlierCharacters && earlier[at] != 0;) {
            ULONG length = 0;
            while (at + length < earlierCharacters && earlier[at + length] != 0) length++;
            if (!RecordHasSetting(record, characters, earlier + at) && used + length + 2 <= RECORD_CHARACTERS) {
                memcpy(merged + used, earlier + at, length * sizeof(WCHAR));
                used += length;
                merged[used++] = 0;
            }
            at += length + 1;
        }
    }
    if (used + characters + 1 <= RECORD_CHARACTERS) {
        memcpy(merged + used, record, characters * sizeof(WCHAR));
        used += characters;
    }
    merged[used] = 0;                               /* the list's final NUL */
    RtlInitUnicodeString(&name, DRIVER_SETTINGS_RECORD_VALUE);
    ZwSetValueKey(key, &name, 0, REG_MULTI_SZ_TYPE, merged, (used + 1) * sizeof(WCHAR));
    ZwClose(key);
}

/*----------------------------------------------------------------------------
 * The entry point (exntos_exports.c's load-image notification).
 *--------------------------------------------------------------------------*/
void ExnApplyDriverSettings(const UNICODE_STRING *fullImageName, PVOID imageBase, ULONG imageSize)
{
    EXN_IMAGE_VIEW view;
    const UCHAR *version;
    const WCHAR *company, *internalName, *fileName;
    ULONG versionLength, companyLength, internalLength, fileLength, index, serviceIndex, applicable = 0;
    ULONG recordCharacters = 0;
    BOOLEAN wanted[DRIVER_SETTING_COUNT];
    UCHAR *keyInformation, *valueInformation;
    WCHAR *record, *merged;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE servicesKey;

    if (KeGetCurrentIrql() != PASSIVE_IRQL || fullImageName == NULL || fullImageName->Buffer == NULL) return;
    if (!ExnImageBuiltForWindowsXp((const UCHAR *)imageBase, imageSize) ||
        !OpenImageView(imageBase, imageSize, &view) ||
        !FindVersionResource(&view, &version, &versionLength) ||
        !VersionString(version, versionLength, L"CompanyName", &company, &companyLength) ||
        !VersionString(version, versionLength, L"InternalName", &internalName, &internalLength))
        return;

    /* The entries for this driver whose switch the image reads. */
    for (index = 0; index < DRIVER_SETTING_COUNT; index++) {
        const EXN_DRIVER_SETTING *setting = &kDriverSettings[index];
        wanted[index] = WideContainsCaseless(company, companyLength, setting->Company) &&
                        WideEqualCaseless(internalName, internalLength, setting->InternalName,
                                          WideLength(setting->InternalName)) &&
                        ImageContainsWideText(&view, setting->ValueName);
        if (wanted[index]) applicable++;
    }
    if (applicable == 0) return;

    fileName = FileNameOfPath(fullImageName->Buffer, fullImageName->Length / sizeof(WCHAR), &fileLength);
    if (fileLength == 0 || fileLength >= FILE_NAME_CHARACTERS) return;
    keyInformation = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, KEY_INFORMATION_BYTES + VALUE_INFORMATION_BYTES +
                                                    2 * RECORD_CHARACTERS * sizeof(WCHAR), DRIVER_SETTINGS_POOL_TAG);
    if (keyInformation == NULL) return;
    valueInformation = keyInformation + KEY_INFORMATION_BYTES;
    record = (WCHAR *)(valueInformation + VALUE_INFORMATION_BYTES);
    merged = record + RECORD_CHARACTERS;
    record[0] = 0;

    RtlInitUnicodeString(&name, SERVICES_KEY_PATH);
    InitializeAttributes(&attributes, &name, NULL);
    if (NT_SUCCESS(ZwOpenKey(&servicesKey, KEY_ENUMERATE_RIGHTS, &attributes))) {
        for (serviceIndex = 0;; serviceIndex++) {
            /* KEY_BASIC_INFORMATION: LastWriteTime, TitleIndex, NameLength (+0x0C), Name (+0x10). */
            WCHAR serviceName[SERVICE_NAME_CHARACTERS];
            UNICODE_STRING subkeyName;
            HANDLE serviceKey;
            ULONG resultLength = 0, nameLength;
            NTSTATUS status = ZwEnumerateKey(servicesKey, serviceIndex, KEY_BASIC_INFORMATION_CLASS, keyInformation,
                                             KEY_INFORMATION_BYTES, &resultLength);
            if (status == STATUS_NO_MORE_ENTRIES_VALUE) break;
            if (!NT_SUCCESS(status)) continue;
            nameLength = *(ULONG *)(keyInformation + 0x0C) / sizeof(WCHAR);
            if (nameLength == 0 || nameLength >= SERVICE_NAME_CHARACTERS) continue;
            memcpy(serviceName, keyInformation + 0x10, nameLength * sizeof(WCHAR));
            serviceName[nameLength] = 0;

            RtlInitUnicodeString(&subkeyName, serviceName);
            InitializeAttributes(&attributes, &subkeyName, servicesKey);
            if (!NT_SUCCESS(ZwOpenKey(&serviceKey, KEY_QUERY_AND_CREATE_RIGHTS, &attributes))) continue;
            if (ServiceLoadsFile(serviceKey, serviceName, fileName, fileLength, valueInformation)) {
                for (index = 0; index < DRIVER_SETTING_COUNT; index++) {
                    const EXN_DRIVER_SETTING *setting = &kDriverSettings[index];
                    ULONG before = recordCharacters;
                    if (!wanted[index] || !ApplySetting(serviceKey, setting, valueInformation)) continue;
                    /* "service\value=data", NUL-terminated within the record. */
                    if (!AppendText(record, RECORD_CHARACTERS, &recordCharacters, serviceName, nameLength) ||
                        !AppendText(record, RECORD_CHARACTERS, &recordCharacters, L"\\", 1) ||
                        !AppendText(record, RECORD_CHARACTERS, &recordCharacters, setting->ValueName,
                                    WideLength(setting->ValueName)) ||
                        !AppendText(record, RECORD_CHARACTERS, &recordCharacters, L"=", 1) ||
                        !AppendDecimal(record, RECORD_CHARACTERS, &recordCharacters, setting->Data) ||
                        recordCharacters + 2 > RECORD_CHARACTERS) {
                        recordCharacters = before;              /* the record is full: keep what fits */
                        record[recordCharacters] = 0;
                        continue;
                    }
                    recordCharacters++;                         /* past this string's NUL */
                    record[recordCharacters] = 0;
                }
            }
            ZwClose(serviceKey);
        }
        ZwClose(servicesKey);
    }
    if (recordCharacters != 0) RecordSettings(record, recordCharacters, merged, valueInformation);
    ExFreePool(keyInformation);
}
