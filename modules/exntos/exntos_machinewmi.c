/*============================================================================
 * exntos_machinewmi.c -- what the firmware says about the machine, in WMI: who
 *                        made it and what it is called, its number, its log of
 *                        errors, the kind of machine ACPI takes it for.
 *
 * WHY
 * ---
 * Windows 2000's WMI has the tables of the firmware (SMBIOS) as one block of
 * raw bytes, MSSmBios_RawSMBiosTables. Windows XP also tells what is in them,
 * in the namespace root\wmi:
 *
 *   MS_SystemInformation      the makers, names and versions of the firmware,
 *                             of the machine and of its main board
 *   MSSmBios_SysidUUIDList    the machine's number (UUID)
 *   MSSmBios_Sysid1394List    the numbers of its IEEE 1394 ports
 *   MSSmBios_SMBiosEventlog   the log the firmware keeps of errors
 *   MSAcpiInfo                the kind of machine (a desktop, a notebook, a
 *                             server), which old devices it has, what its power
 *                             management can do
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512 and mssmbios.sys, read with
 * their symbols)
 * ------------------------------------------------------------------------
 * The kernel is itself a provider for WMI and answers all but the first:
 *   - The numbers: the area of the firmware is searched for a table of its own,
 *     "_SYSID_" (17 bytes with the sum 0 on a paragraph's beginning): it points
 *     to entries "_UUID_" and "_1394_", each with a sum of 0, too. A machine
 *     without it -- every one of the last twenty years -- has its UUID in the
 *     SMBIOS structure "System Information" (type 1), and that one is the list.
 *   - The log: the SMBIOS structure "System Event Log" (type 15) and, when the
 *     log lies in memory (access method 3), the log itself.
 *   - ACPI: three values under HKLM\HARDWARE\DESCRIPTION\System, which the
 *     kernel's registry code enters when Windows starts, from the "Fixed ACPI
 *     Description Table" (only from its second version on: the first has no
 *     such fields). Setup's port enumerator (msports.dll) reads them, too.
 * mssmbios.sys answers MS_SystemInformation: nine strings of the types 0, 1 and
 * 2, without the blanks at their ends; from several structures of a type the
 * last that has the string.
 * On Windows XP SP3 itself nobody gets to see the first and the last: the table
 * of mssmbios.sys says that it has 0 instances, and the kernel forgets to say how
 * long its answer about ACPI is. Both classes are there and end with an error.
 *
 * ON WINDOWS 2000
 * ---------------
 * The kernel (5.0.2195.6717) is a provider as well, for the raw tables only. So
 * ExNtos.sys has a device of its own for the five blocks. It asks the kernel's
 * provider for the tables with the same request the WMI service would send, each
 * time somebody asks -- a log changes while Windows runs. ACPI's table is in the
 * registry, where Windows 2000's acpi.sys puts a copy when it starts
 * (HKLM\HARDWARE\ACPI\FADT\<maker>\<table>\<version>): from it the three values
 * are entered, as on Windows XP.
 *
 * On purpose this is not as on Windows XP: the two classes above have their data; a
 * string the firmware does not have is an empty one (mssmbios.sys leaves the length
 * of the string behind it in its place, and WMI could not read the block); the part
 * of a log that cannot be read is zero (the kernel leaves there what was in its
 * memory).
 *
 * The classes are in modules/exwmiprv/xpdrivers.mof.
 *============================================================================*/
#include "exntos_wmilib.h"

__declspec(dllimport) PVOID    __stdcall MmMapIoSpace(ULONGLONG physicalAddress, ULONG bytes, int cacheType);
__declspec(dllimport) void     __stdcall MmUnmapIoSpace(PVOID address, ULONG bytes);
__declspec(dllimport) NTSTATUS __stdcall IoGetDeviceObjectPointer(UNICODE_STRING *objectName, ULONG desiredAccess,
                                                                  PVOID *fileObject, PVOID *deviceObject);
__declspec(dllimport) NTSTATUS __stdcall IoWMIRegistrationControl(PVOID deviceObject, ULONG action);
__declspec(dllimport) NTSTATUS __stdcall RtlMultiByteToUnicodeN(WCHAR *text, ULONG textBytes, ULONG *writtenBytes,
                                                                const char *ansiText, ULONG ansiBytes);

#define MACHINE_WMI_TAG                 0x774D784EUL    /* "NxMw"                       */
#define MM_CACHED                       1       /* MEMORY_CACHING_TYPE          */
#define IRP_MJ_SYSTEM_CONTROL           0x17
#define DEVICE_OBJECT_FLAGS             0x1C
#define DO_DEVICE_INITIALIZING          0x00000080UL
#define FILE_READ_ATTRIBUTES            0x00000080UL
#define KEY_READ_ACCESS                 0x00020019UL
#define KEY_WRITE_ACCESS                0x00020006UL
#define KEY_BASIC_INFORMATION_CLASS     0
#define REG_BINARY_TYPE                 3

/*----------------------------------------------------------------------------
 * The firmware's tables.
 *--------------------------------------------------------------------------*/
static const EXN_GUID kRawTablesBlock =                 /* MSSmBios_RawSMBiosTables */
    { 0x8F680850, 0xA584, 0x11D1, { 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };
static PVOID g_kernelProvider;                          /* the kernel's device for WMI, and the file */
static PVOID g_kernelProviderFile;                      /* object that keeps it                      */

/* WNODE_ALL_DATA with one instance, and what the block has in front of the tables. */
#define ANSWER_DATA_OFFSET              0x3C
#define ANSWER_DATA_BYTES               0x40
#define ANSWER_SMALLEST_BYTES           0x44
#define TABLES_LENGTH                   0x04    /* after the calling method and three version numbers */
#define TABLES_START                    0x08
#define ANSWER_BYTES_AT_FIRST           0x1000UL
#define ANSWER_BYTES_LIMIT              0x40000UL       /* SMBIOS 2.x: 64 KB at most     */

typedef struct _FIRMWARE_TABLES {
    UCHAR       *Answer;                                /* from the pool, with ... */
    const UCHAR *First, *End;                           /* ... the tables in it    */
} FIRMWARE_TABLES;

/* A structure of the tables: its fixed part, then its strings, each with a zero byte,
   then another zero byte (two when there is no string). */
#define STRUCTURE_TYPE                  0
#define STRUCTURE_FIXED_BYTES           1
#define STRUCTURE_HEADER_BYTES          4
enum { FIRMWARE_INFORMATION = 0, SYSTEM_INFORMATION = 1, BOARD_INFORMATION = 2, SYSTEM_EVENT_LOG = 15 };
typedef struct _FIRMWARE_STRUCTURE {
    const UCHAR *Fields;
    ULONG        FixedBytes;
    const UCHAR *Strings, *StringsEnd;                  /* its last byte: a zero */
} FIRMWARE_STRUCTURE;

static NTSTATUS TakeTables(FIRMWARE_TABLES *tables)
{
    ULONG bytes = ANSWER_BYTES_AT_FIRST, needed, dataOffset, dataBytes;
    NTSTATUS status;
    for (;;) {
        tables->Answer = (UCHAR *)ExAllocatePoolWithTag(NONPAGED_POOL, bytes, MACHINE_WMI_TAG);
        if (tables->Answer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        status = ExnQueryWmiBlock(g_kernelProvider, &kRawTablesBlock, tables->Answer, bytes, &needed);
        if (status != STATUS_BUFFER_TOO_SMALL || needed <= bytes || needed > ANSWER_BYTES_LIMIT) break;
        ExFreePool(tables->Answer);
        bytes = needed;
    }
    if (NT_SUCCESS(status)) {
        dataOffset = *(const ULONG *)(tables->Answer + ANSWER_DATA_OFFSET);
        dataBytes = *(const ULONG *)(tables->Answer + ANSWER_DATA_BYTES);
        if (dataOffset >= ANSWER_SMALLEST_BYTES && dataOffset < bytes && dataBytes <= bytes - dataOffset && dataBytes > TABLES_START &&
            *(const ULONG *)(tables->Answer + dataOffset + TABLES_LENGTH) <= dataBytes - TABLES_START) {
            tables->First = tables->Answer + dataOffset + TABLES_START;
            tables->End = tables->First + *(const ULONG *)(tables->Answer + dataOffset + TABLES_LENGTH);
            return STATUS_SUCCESS;
        }
        status = STATUS_UNSUCCESSFUL;
    }
    ExFreePool(tables->Answer);
    return status;
}

/* The next structure of a type from `*place` on, which moves behind it. */
static BOOLEAN NextStructure(const FIRMWARE_TABLES *tables, const UCHAR **place, UCHAR type, FIRMWARE_STRUCTURE *structure)
{
    while (tables->End - *place > STRUCTURE_HEADER_BYTES) {
        const UCHAR *fields = *place, *byte;
        ULONG fixedBytes = fields[STRUCTURE_FIXED_BYTES];
        if (fixedBytes < STRUCTURE_HEADER_BYTES || fixedBytes + 2 > (ULONG)(tables->End - fields)) return FALSE;
        for (byte = fields + fixedBytes; byte[0] != 0 || byte[1] != 0; byte++) if (byte + 2 == tables->End) return FALSE;
        *place = byte + 2;
        if (fields[STRUCTURE_TYPE] != type) continue;
        structure->Fields = fields;
        structure->FixedBytes = fixedBytes;
        structure->Strings = fields + fixedBytes;
        structure->StringsEnd = byte;
        return TRUE;
    }
    return FALSE;
}

/* The string whose number stands in a field of the fixed part, without the blanks at its
   end; FALSE when the structure has no such field, no string for it or an empty one. */
static BOOLEAN StringOf(const FIRMWARE_STRUCTURE *structure, ULONG field, const char **text, ULONG *length)
{
    const UCHAR *string = structure->Strings, *end;
    ULONG number = field < structure->FixedBytes ? structure->Fields[field] : 0;
    if (number == 0) return FALSE;
    for (;;) {
        for (end = string; end < structure->StringsEnd && *end != 0; end++) { }
        if (--number == 0) break;
        if (end >= structure->StringsEnd) return FALSE;
        string = end + 1;
    }
    while (end > string && end[-1] == ' ') end--;
    *text = (const char *)string;
    *length = (ULONG)(end - string);
    return end > string;
}

/*----------------------------------------------------------------------------
 * MS_SystemInformation.
 *--------------------------------------------------------------------------*/
static const struct { UCHAR Structure, Field; } kSystemStrings[] = {
    { FIRMWARE_INFORMATION, 0x04 }, { FIRMWARE_INFORMATION, 0x05 }, { FIRMWARE_INFORMATION, 0x08 },    /* maker, version, date */
    { SYSTEM_INFORMATION, 0x04 }, { SYSTEM_INFORMATION, 0x05 }, { SYSTEM_INFORMATION, 0x06 },          /* maker, name, version */
    { BOARD_INFORMATION, 0x04 }, { BOARD_INFORMATION, 0x05 }, { BOARD_INFORMATION, 0x06 },
};
#define SYSTEM_STRING_COUNT             (sizeof(kSystemStrings) / sizeof(kSystemStrings[0]))
#define SYSTEM_STRING_LIMIT             255u            /* characters; SMBIOS up to 2.6 allows 64 */

static NTSTATUS PutSystemInformation(WMI_DATA *data)
{
    WCHAR wideText[SYSTEM_STRING_LIMIT];
    FIRMWARE_TABLES tables;
    ULONG index;
    NTSTATUS status = TakeTables(&tables);
    if (!NT_SUCCESS(status)) return status;
    for (index = 0; index < SYSTEM_STRING_COUNT; index++) {
        const UCHAR *place = tables.First;
        FIRMWARE_STRUCTURE structure;
        const char *text = NULL;
        ULONG length = 0, wideBytes = 0;
        while (NextStructure(&tables, &place, kSystemStrings[index].Structure, &structure)) {
            const char *found;
            ULONG foundLength;
            if (!StringOf(&structure, kSystemStrings[index].Field, &found, &foundLength)) continue;
            text = found;
            length = foundLength;
        }
        if (length != 0 && !NT_SUCCESS(RtlMultiByteToUnicodeN(wideText, sizeof(wideText), &wideBytes, text, length))) wideBytes = 0;
        ExnPutWmiText(data, wideText, wideBytes / sizeof(WCHAR));
    }
    ExFreePool(tables.Answer);
    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
 * The machine's numbers.
 *--------------------------------------------------------------------------*/
#define FIRMWARE_AREA                   0x000E0000UL    /* where "_SYSID_" may lie         */
#define FIRMWARE_AREA_BYTES             0x00020000UL
#define PARAGRAPH_BYTES                 16u
/* The table "_SYSID_"; its fields lie on odd places. */
#define SYSID_TABLE_BYTES               0x11u
#define SYSID_ENTRIES_ADDRESS           0x0A
#define SYSID_ENTRY_COUNT               0x0E
/* An entry: its kind, a byte that makes its sum 0, its length, the number. */
#define SYSID_KIND_BYTES                6u
#define SYSID_ENTRY_LENGTH              7
#define SYSID_ENTRY_HEADER_BYTES        9u
#define UUID_BYTES                      16u
#define PORT_NUMBER_BYTES               8u
#define SYSID_LONGEST_ENTRY             (SYSID_ENTRY_HEADER_BYTES + UUID_BYTES)
#define SYSTEM_UUID                     0x08            /* in the structure "System Information" */

static const char kUuidEntry[] = "_UUID_", kPortEntry[] = "_1394_";

static BOOLEAN SumIsZero(const UCHAR *bytes, ULONG count)
{
    UCHAR sum = 0;
    while (count-- != 0) sum = (UCHAR)(sum + *bytes++);
    return sum == 0;
}

static BOOLEAN HasText(const UCHAR *bytes, const char *text)
{
    while (*text != 0) if (*bytes++ != (UCHAR)*text++) return FALSE;
    return TRUE;
}

static ULONG WordAt(const UCHAR *bytes) { return bytes[0] | (ULONG)bytes[1] << 8; }

/* The place and the number of the entries of the table "_SYSID_"; FALSE: this machine
   has none. */
static BOOLEAN FindSysIdEntries(ULONG *entriesAddress, ULONG *entryCount)
{
    UCHAR *area = (UCHAR *)MmMapIoSpace(FIRMWARE_AREA, FIRMWARE_AREA_BYTES, MM_CACHED);
    BOOLEAN isFound = FALSE;
    ULONG offset;
    if (area == NULL) return FALSE;
    for (offset = 0; offset <= FIRMWARE_AREA_BYTES - 2 * PARAGRAPH_BYTES && !isFound; offset += PARAGRAPH_BYTES) {
        const UCHAR *table = area + offset;
        if (!HasText(table, "_SYSID_") || !SumIsZero(table, SYSID_TABLE_BYTES)) continue;
        *entriesAddress = WordAt(table + SYSID_ENTRIES_ADDRESS) | WordAt(table + SYSID_ENTRIES_ADDRESS + 2) << 16;
        *entryCount = WordAt(table + SYSID_ENTRY_COUNT);
        isFound = TRUE;
    }
    MmUnmapIoSpace(area, FIRMWARE_AREA_BYTES);
    return isFound;
}

/* The numbers of one kind among the entries; one that is not as it should be makes the
   whole table worthless, as on Windows XP. */
static NTSTATUS PutSysIdEntries(WMI_DATA *data, ULONG entriesAddress, ULONG entryCount, const char *kind, ULONG *count)
{
    ULONG bytes = entryCount * SYSID_LONGEST_ENTRY, offset = 0;
    NTSTATUS status = STATUS_SUCCESS;
    UCHAR *entries;
    *count = 0;
    if (entryCount == 0) return STATUS_SUCCESS;
    entries = (UCHAR *)MmMapIoSpace(entriesAddress, bytes, MM_CACHED);
    if (entries == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    for (; entryCount != 0 && NT_SUCCESS(status); entryCount--) {
        const UCHAR *entry = entries + offset;
        ULONG length = bytes - offset > SYSID_ENTRY_HEADER_BYTES ? WordAt(entry + SYSID_ENTRY_LENGTH) : 0;
        BOOLEAN isUuid = length == SYSID_ENTRY_HEADER_BYTES + UUID_BYTES && HasText(entry, kUuidEntry);
        BOOLEAN isPort = length == SYSID_ENTRY_HEADER_BYTES + PORT_NUMBER_BYTES && HasText(entry, kPortEntry);
        if ((!isUuid && !isPort) || length > bytes - offset || !SumIsZero(entry, length)) status = STATUS_UNSUCCESSFUL;
        else if (HasText(entry, kind)) {
            ExnPutWmiBytes(data, entry + SYSID_ENTRY_HEADER_BYTES, length - SYSID_ENTRY_HEADER_BYTES);
            ++*count;
        }
        offset += length;
    }
    MmUnmapIoSpace(entries, bytes);
    return status;
}

/* A list: how many numbers there are, then the numbers. */
static NTSTATUS PutNumbers(WMI_DATA *data, const char *kind)
{
    ULONG entriesAddress, entryCount, count = 0;
    NTSTATUS status;
    ExnPutWmiNumber(data, 0);
    if (FindSysIdEntries(&entriesAddress, &entryCount)) status = PutSysIdEntries(data, entriesAddress, entryCount, kind, &count);
    else {
        FIRMWARE_TABLES tables;
        status = TakeTables(&tables);
        if (NT_SUCCESS(status)) {
            const UCHAR *place = tables.First;
            FIRMWARE_STRUCTURE structure;
            if (!NextStructure(&tables, &place, SYSTEM_INFORMATION, &structure)) status = STATUS_UNSUCCESSFUL;
            else if (kind == kUuidEntry && structure.FixedBytes >= SYSTEM_UUID + UUID_BYTES) {
                ExnPutWmiBytes(data, structure.Fields + SYSTEM_UUID, UUID_BYTES);
                count = 1;
            }
            ExFreePool(tables.Answer);
        }
    }
    if (data->Buffer != NULL && data->Available >= sizeof(count)) *(ULONG *)data->Buffer = count;
    return status;
}

static NTSTATUS PutUuids(WMI_DATA *data) { return PutNumbers(data, kUuidEntry); }
static NTSTATUS PutPortNumbers(WMI_DATA *data) { return PutNumbers(data, kPortEntry); }

/*----------------------------------------------------------------------------
 * The firmware's log.
 *--------------------------------------------------------------------------*/
/* The structure "System Event Log". */
#define LOG_FIRST_FIELD                 0x04            /* the block takes the fields from here on */
#define LOG_AREA_BYTES                  0x04
#define LOG_ACCESS_METHOD               0x0A
#define LOG_ACCESS_ADDRESS              0x10
#define LOG_VERSION_20_BYTES            0x14u           /* SMBIOS 2.0: the fields up to here       */
#define LOG_DESCRIPTOR_COUNT            0x15            /* 2.1: the kinds of entries, described    */
#define LOG_DESCRIPTOR_BYTES            0x16
#define LOG_DESCRIPTORS                 0x17u
#define LOG_IS_IN_MEMORY                3               /* access method: a physical address       */

static NTSTATUS PutEventLog(WMI_DATA *data)
{
    FIRMWARE_TABLES tables;
    FIRMWARE_STRUCTURE log;
    const UCHAR *place;
    NTSTATUS status = TakeTables(&tables);
    if (!NT_SUCCESS(status)) return status;
    place = tables.First;
    if (!NextStructure(&tables, &place, SYSTEM_EVENT_LOG, &log) || log.FixedBytes < LOG_VERSION_20_BYTES) status = STATUS_UNSUCCESSFUL;
    else {
        BOOLEAN hasDescriptors = log.FixedBytes >= LOG_DESCRIPTORS;
        ULONG descriptorBytes = hasDescriptors ? log.Fields[LOG_DESCRIPTOR_COUNT] * log.Fields[LOG_DESCRIPTOR_BYTES] : 0;
        ULONG areaBytes = WordAt(log.Fields + LOG_AREA_BYTES);
        if (hasDescriptors && log.FixedBytes != LOG_DESCRIPTORS + descriptorBytes) status = STATUS_UNSUCCESSFUL;
        else {
            UCHAR *area = NULL;
            ExnPutWmiBytes(data, &descriptorBytes, sizeof(USHORT));
            ExnPutWmiBytes(data, &hasDescriptors, sizeof(hasDescriptors));
            ExnPutWmiBytes(data, NULL, 1);
            if (hasDescriptors) ExnPutWmiBytes(data, log.Fields + LOG_FIRST_FIELD, log.FixedBytes - LOG_FIRST_FIELD);
            else {
                ExnPutWmiBytes(data, log.Fields + LOG_FIRST_FIELD, LOG_VERSION_20_BYTES - LOG_FIRST_FIELD);
                ExnPutWmiBytes(data, NULL, LOG_DESCRIPTORS - LOG_VERSION_20_BYTES);
            }
            if (log.Fields[LOG_ACCESS_METHOD] == LOG_IS_IN_MEMORY && areaBytes != 0)
                area = (UCHAR *)MmMapIoSpace(WordAt(log.Fields + LOG_ACCESS_ADDRESS) | WordAt(log.Fields + LOG_ACCESS_ADDRESS + 2) << 16,
                                             areaBytes, MM_CACHED);
            ExnPutWmiBytes(data, area, areaBytes);
            if (area != NULL) MmUnmapIoSpace(area, areaBytes);
        }
    }
    ExFreePool(tables.Answer);
    return status;
}

/*----------------------------------------------------------------------------
 * What ACPI says the machine is.
 *--------------------------------------------------------------------------*/
static const WCHAR kMachineKey[] = L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System";
static const WCHAR kFixedTableKey[] = L"\\Registry\\Machine\\HARDWARE\\ACPI\\FADT";
static const WCHAR *const kMachineValues[] = { L"BootArchitecture", L"PreferredProfile", L"Capabilities" };
#define MACHINE_VALUE_COUNT             (sizeof(kMachineValues) / sizeof(kMachineValues[0]))

/* The "Fixed ACPI Description Table". */
#define FIXED_TABLE_VERSION             0x08
#define FIXED_TABLE_PROFILE             0x2D
#define FIXED_TABLE_ARCHITECTURE        0x6D
#define FIXED_TABLE_CAPABILITIES        0x70
#define FIXED_TABLE_NEEDED_BYTES        0x74u
#define FIXED_TABLE_FIRST_WITH_PROFILE  2
#define FIXED_TABLE_KEY_DEPTH           3               /* maker, table, version */
#define REGISTRY_BUFFER_BYTES           0x400u

/* KEY_BASIC_INFORMATION and KEY_VALUE_PARTIAL_INFORMATION. */
typedef struct { LONGLONG LastWriteTime; ULONG TitleIndex, NameLength; WCHAR Name[1]; } KEY_BASICS;
typedef struct { ULONG TitleIndex, Type, DataLength; UCHAR Data[1]; } VALUE_CONTENT;

/* The key's first subkey in place of the key. */
static BOOLEAN DescendIntoFirstSubkey(HANDLE *key, UCHAR *buffer)
{
    const KEY_BASICS *basics = (const KEY_BASICS *)buffer;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    HANDLE subkey;
    ULONG length;
    if (!NT_SUCCESS(ZwEnumerateKey(*key, 0, KEY_BASIC_INFORMATION_CLASS, buffer, REGISTRY_BUFFER_BYTES, &length))) return FALSE;
    name.Buffer = (WCHAR *)basics->Name;
    name.Length = name.MaximumLength = (USHORT)basics->NameLength;
    ExnInitializeAttributes(&attributes, &name, *key);
    if (!NT_SUCCESS(ZwOpenKey(&subkey, KEY_READ_ACCESS, &attributes))) return FALSE;
    ZwClose(*key);
    *key = subkey;
    return TRUE;
}

/* The three values from acpi.sys's copy of the table; FALSE: no ACPI, or an old one. */
static BOOLEAN ReadFixedTable(ULONG values[MACHINE_VALUE_COUNT])
{
    UCHAR *buffer = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, REGISTRY_BUFFER_BYTES, MACHINE_WMI_TAG);
    const VALUE_CONTENT *content = (const VALUE_CONTENT *)buffer;
    const UCHAR *table = content->Data;
    BOOLEAN hasValues = FALSE;
    UNICODE_STRING name;
    ULONG depth = 0, length;
    HANDLE key;
    if (buffer == NULL) return FALSE;
    if (NT_SUCCESS(ExnOpenKey(&key, kFixedTableKey, KEY_READ_ACCESS))) {
        while (depth < FIXED_TABLE_KEY_DEPTH && DescendIntoFirstSubkey(&key, buffer)) depth++;
        RtlInitUnicodeString(&name, L"00000000");
        if (depth == FIXED_TABLE_KEY_DEPTH &&
            NT_SUCCESS(ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, buffer, REGISTRY_BUFFER_BYTES, &length)) &&
            content->Type == REG_BINARY_TYPE && content->DataLength >= FIXED_TABLE_NEEDED_BYTES &&
            table[FIXED_TABLE_VERSION] >= FIXED_TABLE_FIRST_WITH_PROFILE) {
            values[0] = WordAt(table + FIXED_TABLE_ARCHITECTURE);
            values[1] = table[FIXED_TABLE_PROFILE];
            values[2] = WordAt(table + FIXED_TABLE_CAPABILITIES) | WordAt(table + FIXED_TABLE_CAPABILITIES + 2) << 16;
            hasValues = TRUE;
        }
        ZwClose(key);
    }
    ExFreePool(buffer);
    return hasValues;
}

/* Windows XP's kernel enters them when Windows starts; the key is made anew each time. */
static void EnterMachineValues(void)
{
    ULONG values[MACHINE_VALUE_COUNT], index;
    UNICODE_STRING name;
    HANDLE key;
    if (!ReadFixedTable(values) || !NT_SUCCESS(ExnOpenKey(&key, kMachineKey, KEY_WRITE_ACCESS))) return;
    for (index = 0; index < MACHINE_VALUE_COUNT; index++) {
        RtlInitUnicodeString(&name, kMachineValues[index]);
        ZwSetValueKey(key, &name, 0, REG_DWORD_TYPE, &values[index], sizeof(values[index]));
    }
    ZwClose(key);
}

static NTSTATUS PutAcpiInformation(WMI_DATA *data)
{
    NTSTATUS status;
    ULONG index, value;
    HANDLE key;
    status = ExnOpenKey(&key, kMachineKey, KEY_READ_ACCESS);
    if (!NT_SUCCESS(status)) return status;
    for (index = 0; index < MACHINE_VALUE_COUNT && NT_SUCCESS(status); index++) {
        if (ExnReadDword(key, kMachineValues[index], &value)) ExnPutWmiNumber(data, value);
        else status = STATUS_WMI_GUID_NOT_FOUND;                    /* as Windows XP answers without the values */
    }
    ZwClose(key);
    return status;
}

/*----------------------------------------------------------------------------
 * The device that has the blocks.
 *--------------------------------------------------------------------------*/
static const EXN_GUID kSystemInformationBlock = { 0x98A2B9D7, 0x94DD, 0x496A, { 0x84, 0x7E, 0x67, 0xA5, 0x55, 0x7A, 0x59, 0xF2 } };
static const EXN_GUID kUuidListBlock          = { 0x8F680853, 0xA584, 0x11D1, { 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };
static const EXN_GUID kPortListBlock          = { 0x8F680855, 0xA584, 0x11D1, { 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };
static const EXN_GUID kEventLogBlock          = { 0x8F680851, 0xA584, 0x11D1, { 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };
static const EXN_GUID kAcpiInformationBlock   = { 0x5DAF38AE, 0xF6F8, 0x4D90, { 0x81, 0x99, 0xEB, 0xDE, 0x68, 0x00, 0xEC, 0x3B } };

static const WMILIB_BLOCK kMachineBlocks[] = {
    { &kSystemInformationBlock, 1, 0 }, { &kUuidListBlock, 1, 0 }, { &kPortListBlock, 1, 0 }, { &kEventLogBlock, 1, 0 },
    { &kAcpiInformationBlock, 1, 0 },
};
static NTSTATUS (*const kPutBlock[])(WMI_DATA *data) = {
    PutSystemInformation, PutUuids, PutPortNumbers, PutEventLog, PutAcpiInformation,
};
#define MACHINE_BLOCK_COUNT             (sizeof(kMachineBlocks) / sizeof(kMachineBlocks[0]))
typedef char AssertEachBlockHasARoutine[sizeof(kPutBlock) / sizeof(kPutBlock[0]) == MACHINE_BLOCK_COUNT ? 1 : -1];

static const WCHAR kInstanceName[] = L"SMBiosData";     /* Windows XP's, and Windows 2000's for the raw tables */
static const WCHAR kServiceKey[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\ExNtos";
static UNICODE_STRING g_serviceKey;
static PVOID g_machineDevice;
static DRIVER_DISPATCH g_otherDevicesSystemControl;     /* for this driver's other devices */

static NTSTATUS __stdcall QueryMachineRegistration(PVOID device, ULONG *flags, UNICODE_STRING *instanceName,
                                                   UNICODE_STRING **registryPath, UNICODE_STRING *mofResourceName,
                                                   PVOID *physicalDevice)
{
    (void)device; (void)mofResourceName; (void)physicalDevice;
    instanceName->Buffer = (WCHAR *)ExAllocatePoolWithTag(PAGED_POOL, sizeof(kInstanceName), MACHINE_WMI_TAG);
    if (instanceName->Buffer == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memcpy(instanceName->Buffer, kInstanceName, sizeof(kInstanceName));
    instanceName->Length = (USHORT)(sizeof(kInstanceName) - sizeof(WCHAR));
    instanceName->MaximumLength = (USHORT)sizeof(kInstanceName);
    *flags = 0;
    *registryPath = &g_serviceKey;
    return STATUS_SUCCESS;
}

static NTSTATUS __stdcall QueryMachineBlock(PVOID device, PVOID irp, ULONG block, ULONG firstInstance, ULONG instanceCount,
                                            ULONG *instanceLengths, ULONG available, UCHAR *buffer)
{
    WMI_DATA data = { buffer, available, 0 };
    if (block >= MACHINE_BLOCK_COUNT) return ExnCompleteWmiRequest(device, irp, STATUS_WMI_GUID_NOT_FOUND, 0);
    if (firstInstance != 0 || instanceCount != 1) return ExnCompleteWmiRequest(device, irp, STATUS_WMI_INSTANCE_NOT_FOUND, 0);
    return ExnCompleteWmiData(device, irp, kPutBlock[block](&data), &data, instanceLengths);
}

static const WMILIB_CONTEXT kMachineContext = {
    MACHINE_BLOCK_COUNT, kMachineBlocks, QueryMachineRegistration, QueryMachineBlock, NULL, NULL, NULL, NULL
};

static NTSTATUS __stdcall DispatchSystemControl(PVOID deviceObject, PVOID irp)
{
    if (deviceObject == g_machineDevice) return ExnAnswerWmiRequest(&kMachineContext, deviceObject, irp);
    return g_otherDevicesSystemControl(deviceObject, irp);
}

void ExnStartMachineWmi(PVOID driverObject)
{
    DRIVER_DISPATCH *systemControl =
        (DRIVER_DISPATCH *)((UCHAR *)driverObject + DRIVER_OBJECT_MAJOR_FUNCTION) + IRP_MJ_SYSTEM_CONTROL;
    UNICODE_STRING name;
    PVOID device;
    EnterMachineValues();
    if (g_machineDevice != NULL || !ExnFindWmiLibrary()) return;
    RtlInitUnicodeString(&name, L"\\Device\\WMIDataDevice");
    if (!NT_SUCCESS(IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &g_kernelProviderFile, &g_kernelProvider))) return;
    if (!NT_SUCCESS(IoCreateDevice(driverObject, 0, NULL, FILE_DEVICE_UNKNOWN, 0, FALSE, &device))) {
        ObfDereferenceObject(g_kernelProviderFile);
        return;
    }
    RtlInitUnicodeString(&g_serviceKey, kServiceKey);
    g_otherDevicesSystemControl = *systemControl;
    g_machineDevice = device;
    *systemControl = DispatchSystemControl;
    *(ULONG *)((UCHAR *)device + DEVICE_OBJECT_FLAGS) &= ~DO_DEVICE_INITIALIZING;   /* the I/O manager does it only in DriverEntry */
    IoWMIRegistrationControl(device, WMIREG_ACTION_REGISTER);
}

void ExnStopMachineWmi(void)
{
    if (g_machineDevice == NULL) return;
    IoWMIRegistrationControl(g_machineDevice, WMIREG_ACTION_DEREGISTER);       /* returns when no request is left */
    IoDeleteDevice(g_machineDevice);
    ObfDereferenceObject(g_kernelProviderFile);
    g_machineDevice = NULL;
}
