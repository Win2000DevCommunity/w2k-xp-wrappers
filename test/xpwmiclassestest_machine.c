/*===========================================================================
  xpwmiclassestest_machine.c -- "/machine": the classes of root\wmi for what the
                                firmware says about the machine, and those about
                                its keyboards.

  Windows XP's kernel and mssmbios.sys answer them there, ExNtos.sys here
  (modules/exntos/exntos_machinewmi.c, exntos_keyboardwmi.c). What they should say
  is read here a second time, another way: from the firmware's raw tables, which
  both systems have as a class (MSSmBios_RawSMBiosTables), from the physical
  memory (\Device\PhysicalMemory, which administrators may read), from the copy of
  ACPI's table in the registry, from user32.dll. A machine whose firmware lacks
  something must have no instance of the class.
===========================================================================*/
#include "xpwmiclassestest.h"

#define TABLES_CAPACITY         0x10000u
#define FIRMWARE_AREA           0x000E0000UL            /* where "_SYSID_" may lie */
#define FIRMWARE_AREA_BYTES     0x00020000UL
#define LOG_CAPACITY            0x1000u

static WBEM_SERVICES *g_machine;                        /* root\wmi */

/*---------------------------------------------------------------------------
  The firmware's tables, read here.
---------------------------------------------------------------------------*/
static BYTE  g_tables[TABLES_CAPACITY];
static DWORD g_tableBytes;

/* The structure of a type after `previous` (NULL: the first), or NULL. A structure
   has its type, the length of its fixed part, ..., then its strings; two zero bytes
   are its end. */
static const BYTE *NextOfType(BYTE type, const BYTE *previous)
{
    const BYTE *place = g_tables, *end = g_tables + g_tableBytes;
    BOOL isBehind = previous == NULL;
    while (place + 4 < end) {
        const BYTE *structure = place;
        for (place += structure[1]; place + 1 < end && (place[0] != 0 || place[1] != 0); place++) { }
        place += 2;
        if (structure[0] == type && isBehind) return structure;
        if (structure == previous) isBehind = TRUE;
    }
    return NULL;
}

/* What a string field of a type says: Windows XP takes the last structure that has it. */
static void StringOfType(BYTE type, DWORD field, WCHAR *text)
{
    const BYTE *structure = NULL, *string;
    text[0] = 0;
    while ((structure = NextOfType(type, structure)) != NULL) {
        DWORD number = field < structure[1] ? structure[field] : 0, length;
        if (number == 0) continue;
        for (string = structure + structure[1]; --number != 0; string++) while (*string != 0) string++;
        for (length = 0; string[length] != 0 && length < TEXT_CHARACTERS - 1; length++) text[length] = string[length];
        while (length != 0 && text[length - 1] == ' ') length--;
        text[length] = 0;
    }
}

/* A piece of the physical memory. */
typedef struct { WORD Length, MaximumLength; LPCWSTR Buffer; } NT_STRING;
typedef struct { DWORD Length; HANDLE Root; const NT_STRING *Name; DWORD Attributes; PVOID Security, QualityOfService; } NT_ATTRIBUTES;
typedef LONG (WINAPI *OPEN_SECTION)(HANDLE *, DWORD, const NT_ATTRIBUTES *);
typedef LONG (WINAPI *MAP_SECTION)(HANDLE, HANDLE, PVOID *, SIZE_T, SIZE_T, LONGLONG *, SIZE_T *, DWORD, DWORD, DWORD);
typedef LONG (WINAPI *UNMAP_SECTION)(HANDLE, PVOID);
#define SECTION_MAP_READ_       4u
#define PAGE_READONLY_          2u
#define VIEW_UNMAP_             2u
#define GRANULARITY             0x10000u

static BOOL ReadPhysical(DWORD address, BYTE *bytes, DWORD count)
{
    static const WCHAR name[] = L"\\Device\\PhysicalMemory";
    NT_STRING string = { sizeof(name) - sizeof(WCHAR), sizeof(name), name };
    NT_ATTRIBUTES attributes = { sizeof(attributes), NULL, &string, 0x40, NULL, NULL };
    OPEN_SECTION openSection = (OPEN_SECTION)Function(L"ntdll.dll", "NtOpenSection");
    MAP_SECTION mapSection = (MAP_SECTION)Function(L"ntdll.dll", "NtMapViewOfSection");
    UNMAP_SECTION unmapSection = (UNMAP_SECTION)Function(L"ntdll.dll", "NtUnmapViewOfSection");
    LONGLONG offset = address & ~(GRANULARITY - 1);
    SIZE_T viewBytes = count + (address & (GRANULARITY - 1));
    PVOID view = NULL;
    HANDLE section;
    BOOL isRead = FALSE;
    if (openSection(&section, SECTION_MAP_READ_, &attributes) < 0) return FALSE;
    if (mapSection(section, GetCurrentProcess(), &view, 0, viewBytes, &offset, &viewBytes, VIEW_UNMAP_, 0, PAGE_READONLY_) >= 0) {
        memcpy(bytes, (BYTE *)view + (address & (GRANULARITY - 1)), count);
        unmapSection(GetCurrentProcess(), view);
        isRead = TRUE;
    }
    CloseHandle(section);
    return isRead;
}

static DWORD WordAt(const BYTE *bytes) { return bytes[0] | (DWORD)bytes[1] << 8; }
static DWORD NumberAt(const BYTE *bytes) { return WordAt(bytes) | WordAt(bytes + 2) << 16; }

static BOOL AreSame(const BYTE *one, const BYTE *other, DWORD count)
{
    while (count-- != 0) if (*one++ != *other++) return FALSE;
    return TRUE;
}

/* Windows XP SP3 has two of the classes without ever an instance: its mssmbios.sys says that
   there are 0 of MS_SystemInformation, and its kernel leaves the length out of the answer for
   MSAcpiInfo. */
static BOOL IsWithoutData(const WBEM_OBJECT *object, LPCWSTR className)
{
    if (!IS_WINDOWS_XP() || object != NULL) return FALSE;
    InfoText("no data on Windows XP itself", className);
    return TRUE;
}

static WBEM_OBJECT *OneOf(LPCWSTR className)
{
    WCHAR query[TEXT_CHARACTERS];
    SetText(query, L"SELECT * FROM ");
    Append(query, className);
    return FindOne(g_machine, query);
}

/*---------------------------------------------------------------------------
  MS_SystemInformation.
---------------------------------------------------------------------------*/
static const struct { LPCWSTR Property; BYTE Type, Field; } kStrings[] = {
    { L"BIOSVendor", 0, 0x04 },            { L"BIOSVersion", 0, 0x05 },       { L"BIOSReleaseDate", 0, 0x08 },
    { L"SystemManufacturer", 1, 0x04 },    { L"SystemProductName", 1, 0x05 }, { L"SystemVersion", 1, 0x06 },
    { L"BaseBoardManufacturer", 2, 0x04 }, { L"BaseBoardProduct", 2, 0x05 },  { L"BaseBoardVersion", 2, 0x06 },
};
#define STRINGS (sizeof(kStrings) / sizeof(kStrings[0]))

static void CheckSystemInformation(void)
{
    static WCHAR expected[TEXT_CHARACTERS];
    WBEM_OBJECT *system = OneOf(L"MS_SystemInformation");
    DWORD index;
    if (IsWithoutData(system, L"MS_SystemInformation")) return;
    if (g_tableBytes == 0) Check(system == NULL, "no names without tables", 0);
    else if (Check(system != NULL, "the machine's names are there", 0)) {
        for (index = 0; index < STRINGS; index++) {
            BSTR text = TextOf(system, kStrings[index].Property);
            StringOfType(kStrings[index].Type, kStrings[index].Field, expected);
            CheckNamed(lstrcmpW(text != NULL ? text : L"", expected) == 0, "is the firmware's:", kStrings[index].Property, Length(expected));
            InfoText("it says", text != NULL ? text : L"(nothing)");
            SysFreeString(text);
        }
    }
    Release(system);
}

/*---------------------------------------------------------------------------
  The numbers.
---------------------------------------------------------------------------*/
/* The numbers of one kind in the table "_SYSID_": how many, and the first. FALSE: the
   machine has no such table. */
static BOOL NumbersInFirmware(const char *kind, DWORD numberBytes, DWORD *count, BYTE *first)
{
    static BYTE area[FIRMWARE_AREA_BYTES], entries[TABLES_CAPACITY];
    DWORD offset, entry, sum, index, place;
    *count = 0;
    if (!Check(ReadPhysical(FIRMWARE_AREA, area, sizeof(area)), "the firmware's memory can be read", GetLastError())) return FALSE;
    for (offset = 0; offset < sizeof(area) - 32; offset += 16) {
        if (!AreSame(area + offset, (const BYTE *)"_SYSID_", 7)) continue;
        for (sum = 0, index = 0; index < 17; index++) sum += area[offset + index];
        if ((BYTE)sum == 0) break;
    }
    if (offset >= sizeof(area) - 32) return FALSE;
    entry = WordAt(area + offset + 14);
    if (!ReadPhysical(NumberAt(area + offset + 10), entries, entry * 25)) return FALSE;
    for (place = 0; entry-- != 0; place += WordAt(entries + place + 7)) {
        if (!AreSame(entries + place, (const BYTE *)kind, 6)) continue;
        if ((*count)++ == 0) memcpy(first, entries + place + 9, numberBytes);
    }
    return TRUE;
}

static void CheckList(LPCWSTR className, const char *kind, LPCWSTR property, DWORD numberBytes)
{
    BYTE expected[16], held[16];
    DWORD count = 0;
    WBEM_OBJECT *list = OneOf(className), *number;
    if (!NumbersInFirmware(kind, numberBytes, &count, expected)) {
        const BYTE *system = NextOfType(1, NULL);
        if (system != NULL && numberBytes == 16 && system[1] >= 24) {       /* the machine's UUID in the SMBIOS tables */
            count = 1;
            memcpy(expected, system + 8, 16);
        }
        if (system == NULL) {
            Check(list == NULL, "no numbers without a source", 0);
            Release(list);
            return;
        }
    }
    if (CheckNamed(list != NULL, "is there:", className, 0)) {
        Same("it has as many as the firmware", NumberIn(list, L"Count"), count);
        number = HeldObject(list, L"List", 0);
        if (count != 0 && Check(number != NULL, "with the number", 0)) {
            Same("of the right length", BytesIn(number, property, held, sizeof(held)), numberBytes);
            Check(AreSame(held, expected, numberBytes), "which is the firmware's", NumberAt(held));
        }
        Release(number);
    }
    Release(list);
}

/*---------------------------------------------------------------------------
  The firmware's log.
---------------------------------------------------------------------------*/
static void CheckEventLog(void)
{
    static BYTE area[LOG_CAPACITY], held[LOG_CAPACITY], descriptors[256];
    static const struct { LPCWSTR Property; BYTE Field, Bytes; } fields[] = {
        { L"LogAreaLength", 0x04, 2 }, { L"LogHeaderStart", 0x06, 2 }, { L"LogDataStart", 0x08, 2 }, { L"AccessMethod", 0x0A, 1 },
        { L"LogStatus", 0x0B, 1 }, { L"LogChangeToken", 0x0C, 4 }, { L"AccessMethodAddress", 0x10, 4 },
        { L"LogHeaderFormat", 0x14, 1 }, { L"NumberLogTypeDesc", 0x15, 1 }, { L"LengthEachLogTypeDesc", 0x16, 1 },
    };
    const BYTE *structure = NextOfType(15, NULL);
    WBEM_OBJECT *log = OneOf(L"MSSmBios_SMBiosEventlog");
    if (structure == NULL) Check(log == NULL, "no log without one in the firmware", 0);
    else if (Check(log != NULL, "the firmware's log is there", 0)) {
        DWORD index, bytes = WordAt(structure + 4), descriptorBytes = structure[1] > 0x17 ? structure[1] - 0x17u : 0;
        for (index = 0; index < sizeof(fields) / sizeof(fields[0]); index++) {
            const BYTE *field = structure + fields[index].Field;
            DWORD expected = fields[index].Bytes == 4 ? NumberAt(field) : fields[index].Bytes == 2 ? WordAt(field) : field[0];
            if (fields[index].Field >= structure[1]) expected = 0;
            CheckNamed(NumberIn(log, fields[index].Property) == expected, "is the firmware's:", fields[index].Property, expected);
        }
        Same("the descriptions' length", NumberIn(log, L"LogTypeDescLength"), descriptorBytes);
        if (descriptorBytes != 0) {
            Same("as many bytes", BytesIn(log, L"ListLogTypeDesc", descriptors, sizeof(descriptors)), descriptorBytes);
            Check(AreSame(descriptors, structure + 0x17, descriptorBytes), "which are the firmware's", descriptorBytes);
        }
        Same("the log's length", BytesIn(log, L"LogArea", held, sizeof(held)), bytes);
        if (structure[0x0A] == 3 && bytes <= sizeof(area) && ReadPhysical(NumberAt(structure + 0x10), area, bytes))
            Check(AreSame(held, area, bytes), "the log is what lies in memory", bytes);
    }
    Release(log);
}

/*---------------------------------------------------------------------------
  ACPI.
---------------------------------------------------------------------------*/
__declspec(dllimport) LONG WINAPI RegEnumKeyExW(HKEY, DWORD, LPWSTR, DWORD *, PVOID, LPWSTR, PVOID, PVOID);

/* ACPI's table with the fixed features, from the copy the system's ACPI driver leaves. */
static DWORD ReadFixedTable(BYTE *table, DWORD capacity)
{
    WCHAR name[256];
    DWORD depth, characters, bytes = 0;
    HKEY key, subkey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"HARDWARE\\ACPI\\FADT", 0, KEY_READ_, &key) != 0) return 0;
    for (depth = 0; depth < 3; depth++) {
        characters = 256;
        if (RegEnumKeyExW(key, 0, name, &characters, NULL, NULL, NULL, NULL) != 0 ||
            RegOpenKeyExW(key, name, 0, KEY_READ_, &subkey) != 0) break;
        RegCloseKey(key);
        key = subkey;
    }
    if (depth == 3) {
        bytes = capacity;
        if (RegQueryValueExW(key, L"00000000", NULL, NULL, table, &bytes) != 0) bytes = 0;
    }
    RegCloseKey(key);
    return bytes;
}

static void CheckAcpi(void)
{
    static const LPCWSTR names[] = { L"BootArchitecture", L"PreferredProfile", L"Capabilities" };
    BYTE table[0x400];
    DWORD bytes = ReadFixedTable(table, sizeof(table)), expected[3], index, value, valueBytes;
    WBEM_OBJECT *acpi = OneOf(L"MSAcpiInfo");
    HKEY key = NULL;
    Info("the version of ACPI's table", bytes > 8 ? table[8] : 0);
    if (bytes < 0x74 || table[8] < 2) Check(acpi == NULL, "nothing from an ACPI table of version 1", bytes);
    else if (IsWithoutData(acpi, L"MSAcpiInfo") || Check(acpi != NULL, "ACPI's description is there", 0)) {
        expected[0] = WordAt(table + 0x6D);
        expected[1] = table[0x2D];
        expected[2] = NumberAt(table + 0x70);
        RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"HARDWARE\\DESCRIPTION\\System", 0, KEY_READ_, &key);
        for (index = 0; index < 3; index++) {
            if (acpi != NULL) CheckNamed(NumberIn(acpi, names[index]) == expected[index], "is the table's:", names[index], expected[index]);
            valueBytes = sizeof(value);
            value = ~expected[index];
            RegQueryValueExW(key, names[index], NULL, NULL, (BYTE *)&value, &valueBytes);
            CheckNamed(value == expected[index], "is in the registry:", names[index], value);
        }
        RegCloseKey(key);
    }
    Release(acpi);
}

/*---------------------------------------------------------------------------
  Keyboards.
---------------------------------------------------------------------------*/
typedef INT (WINAPI *KEYBOARD_TYPE)(INT part);

static void CheckKeyboards(void)
{
    static FOUND identities, ports;
    KEYBOARD_TYPE keyboardType = (KEYBOARD_TYPE)Function(L"user32.dll", "GetKeyboardType");
    DWORD index, port, matching = 0;
    Find(g_machine, L"SELECT * FROM MSKeyboard_ExtendedID", &identities);
    Find(g_machine, L"SELECT * FROM MSKeyboard_PortInformation", &ports);
    Check(identities.Count != 0, "a keyboard is there", identities.Count);
    for (index = 0; index < identities.Count; index++) {
        BSTR name = TextOf(identities.Object[index], L"InstanceName");
        for (port = 0; port < ports.Count; port++) {
            BSTR portName = TextOf(ports.Object[port], L"InstanceName");
            if (name != NULL && portName != NULL && lstrcmpiW(name, portName) == 0) matching++;
            SysFreeString(portName);
        }
        SysFreeString(name);
    }
    Same("with a port each", matching, identities.Count);
    if (identities.Count == 1) {
        Same("its type is user32's", NumberIn(identities.Object[0], L"Type"), (DWORD)keyboardType(0));
        Same("its subtype too", NumberIn(identities.Object[0], L"Subtype"), (DWORD)keyboardType(1));
    }
    Forget(&ports);
    Forget(&identities);
}

/*---------------------------------------------------------------------------
  The part.
---------------------------------------------------------------------------*/
void CheckMachine(void)
{
    WBEM_OBJECT *raw;
    g_part = "machine";
    if (!Same("root\\wmi", (DWORD)Connect(L"root\\wmi", &g_machine), 0)) return;
    raw = OneOf(L"MSSmBios_RawSMBiosTables");
    g_tableBytes = raw != NULL ? BytesIn(raw, L"SMBiosData", g_tables, sizeof(g_tables)) : 0;
    Release(raw);
    if (!Check(g_tableBytes <= sizeof(g_tables), "the firmware's tables", g_tableBytes)) g_tableBytes = 0;
    CheckSystemInformation();
    CheckList(L"MSSmBios_SysidUUIDList", "_UUID_", L"Uuid", 16);
    CheckList(L"MSSmBios_Sysid1394List", "_1394_", L"x1394", 8);
    CheckEventLog();
    CheckAcpi();
    CheckKeyboards();
    Release(g_machine);
    g_machine = NULL;
}

/* For /stress: 0 when every question was answered. What a machine's firmware does not
   have is no error. */
DWORD AskMachineOnce(WBEM_SERVICES *drivers, FOUND *found)
{
    static const LPCWSTR queries[] = {
        L"SELECT * FROM MS_SystemInformation", L"SELECT * FROM MSSmBios_SysidUUIDList", L"SELECT * FROM MSSmBios_SMBiosEventlog",
        L"SELECT * FROM MSAcpiInfo", L"SELECT * FROM MSKeyboard_ExtendedID",
    };
    enum { KEYBOARDS = 4 };                                         /* there is always one */
    DWORD index, wrong = 0;
    for (index = 0; index < sizeof(queries) / sizeof(queries[0]); index++) {
        Find(drivers, queries[index], found);
        if (found->Result == WBEM_E_INVALID_CLASS_ || (index == KEYBOARDS && found->Count == 0)) {
            InfoText("a wrong answer to", queries[index]);
            Info("with the result", (DWORD)found->Result);
            wrong++;
        }
        Forget(found);
    }
    return wrong;
}
