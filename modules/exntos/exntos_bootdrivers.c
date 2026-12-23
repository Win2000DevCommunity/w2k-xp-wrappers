/*============================================================================
 * exntos_bootdrivers.c -- boot-start drivers built for Windows XP, started
 *                         once Windows XP's kernel names are there.
 *
 * WHY
 * ---
 * The boot-start drivers are loaded by the OS loader (NTLDR), before the
 * kernel runs, and their imports are bound by it against the kernel's and
 * the HAL's files on disk. A boot-start driver built for Windows XP that
 * imports a name only Windows XP's kernel exports -- Kaspersky Anti-Virus's
 * kl1 and cm_km import RtlGetVersion, its volume filter klbackupdisk the AVL
 * tables -- is left out: Windows 2000 starts without it (the service
 * control manager's event 7026 names it). ExNtos.sys publishes Windows XP's
 * names in memory (exntos_exports.c), which only drivers the kernel loads
 * itself can bind to.
 *
 * WHAT IS DONE
 * ------------
 * From ExNtos.sys's reinitialization routine (exntos.c) -- at boot once the
 * kernel's system-start drivers are in, the first time the kernel calls a
 * boot driver back with the boot volume there (an image can only be loaded
 * from it); when ExNtos.sys is started later, right after its DriverEntry --
 * every service that
 *   * is boot-start (Start 0) and a kernel or file system driver (Type 1, 2),
 *   * is not loaded,
 *   * has an image that imports at least one name ExNtos.sys published in
 *     the kernel's or the HAL's table (so it was left out for want of it),
 *     and nothing by ordinal from either, and
 *   * every one of whose imports from the kernel and the HAL is exported now
 *     (MmGetSystemRoutineAddress, which reads the same tables the loader
 *     binds against)
 * is started through ZwLoadDriver, as the service control manager starts a
 * driver -- in the order of ServiceGroupOrder, as the kernel starts its boot
 * drivers group by group, drivers of no listed group last.
 *
 * A boot driver may ask, with IoRegisterBootDriverReinitialization, to be
 * called again once all boot drivers have started (Kaspersky's kl1 does).
 * The kernel runs that list once, at the end of its boot drivers
 * (IopInitializeBootDrivers: each packet taken off the list, the driver's
 * reinitialization count raised, DRVO_BOOTREINIT_REGISTERED cleared, the
 * routine called with the count, the packet freed, until the list is empty)
 * and never again, so the routines these drivers register would never run.
 * Once all of them are started, their packets are taken off the kernel's
 * list and run exactly so -- "after all boot drivers", as on Windows XP --
 * packets of any other driver are put back as they were. The list and its
 * lock are the ones Windows 2000's own IoRegisterBootDriverReinitialization
 * uses, read from its code (`push <lock>` ... `mov ecx, <list>` / `call
 * ExfInterlockedInsertTailList`, the packet's flag `or [ecx+8], 20h`
 * checked), the same on every Windows 2000 kernel.
 * (Windows XP calls a boot driver's boot-driver reinitialization routines
 * before its driver reinitialization routines; a driver started here gets
 * the latter from the kernel right after its DriverEntry -- none of the
 * drivers this serves registers both.)
 *
 * The services started are listed in ExNtos's service key, value
 * "StartedBootDrivers" (REG_MULTI_SZ), for whoever wonders where they came
 * from.
 *
 * The image path is the service's ImagePath as the loader takes it: an NT
 * path ("\SystemRoot\...", "\??\C:\...") as it is, a relative one under
 * \SystemRoot, none as \SystemRoot\System32\drivers\<service>.sys -- the
 * Windows folder's name and drive never written in.
 *============================================================================*/
#include "exntos.h"

#define SERVICES_KEY_PATH       L"\\Registry\\Machine\\System\\CurrentControlSet\\Services"
#define GROUP_ORDER_KEY_PATH    L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ServiceGroupOrder"
#define EXNTOS_SERVICE_KEY_PATH L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ExNtos"
#define SYSTEM_ROOT_PREFIX      L"\\SystemRoot\\"
#define DEFAULT_DRIVER_FOLDER   L"\\SystemRoot\\System32\\drivers\\"

#define SERVICE_BOOT_START_VALUE        0
#define SERVICE_KERNEL_DRIVER_TYPE      1
#define SERVICE_FILE_SYSTEM_DRIVER_TYPE 2
#define KEY_BASIC_INFORMATION_CLASS     0
#define KEY_ENUMERATE_RIGHTS            0x0009UL        /* KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS */
#define REG_EXPAND_SZ_TYPE              2
#define STATUS_NO_MORE_ENTRIES_VALUE    ((NTSTATUS)0x8000001AL)
#define BOOT_DRIVERS_POOL_TAG           0x64427845UL    /* "ExBd" */

#define NAME_CHARACTERS                 128             /* a service's name         */
#define PATH_CHARACTERS                 300             /* an image's NT path       */
#define CANDIDATES_MAXIMUM              32              /* XP boot drivers at once  */
#define GROUP_UNLISTED                  0xFFFFFFFFUL
#define IMPORT_NAME_BYTES               64

/* IMAGE_IMPORT_DESCRIPTOR (winnt.h). */
typedef struct _EXN_IMPORT_DESCRIPTOR {
    ULONG OriginalFirstThunk;
    ULONG TimeDateStamp;
    ULONG ForwarderChain;
    ULONG Name;
    ULONG FirstThunk;
} EXN_IMPORT_DESCRIPTOR;
#define IMAGE_ORDINAL_FLAG_32           0x80000000UL

__declspec(dllimport) PVOID __stdcall MmGetSystemRoutineAddress(UNICODE_STRING *systemRoutineName);

/* One service that qualifies. */
typedef struct _EXN_BOOT_CANDIDATE {
    WCHAR Name[NAME_CHARACTERS];
    ULONG GroupPosition;                    /* in ServiceGroupOrder\List, or GROUP_UNLISTED */
} EXN_BOOT_CANDIDATE;

/*----------------------------------------------------------------------------
 * Small helpers.
 *--------------------------------------------------------------------------*/
static ULONG WideLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

static WCHAR UpcaseAscii(WCHAR character)
{
    return (character >= 'a' && character <= 'z') ? (WCHAR)(character - 'a' + 'A') : character;
}

static BOOLEAN SameWideNoCase(const WCHAR *left, ULONG leftLength, const WCHAR *right, ULONG rightLength)
{
    ULONG index;
    if (leftLength != rightLength) return FALSE;
    for (index = 0; index < leftLength; index++)
        if (UpcaseAscii(left[index]) != UpcaseAscii(right[index])) return FALSE;
    return TRUE;
}

static BOOLEAN AppendWide(WCHAR *buffer, ULONG capacity, const WCHAR *text, ULONG length)
{
    ULONG used = WideLength(buffer), index;
    if (used + length + 1 > capacity) return FALSE;
    for (index = 0; index < length; index++) buffer[used + index] = text[index];
    buffer[used + length] = 0;
    return TRUE;
}

static void InitializeAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name, HANDLE root)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = root;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

/* A value of a key, read whole (NULL when absent); the caller frees it. The
   KEY_VALUE_PARTIAL_INFORMATION's Type at +4, DataLength at +8, Data at +12. */
static UCHAR *QueryValue(HANDLE key, const WCHAR *valueName, ULONG *type, ULONG *dataLength)
{
    UNICODE_STRING name;
    ULONG needed = 0;
    UCHAR *information;
    RtlInitUnicodeString(&name, valueName);
    ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, NULL, 0, &needed);
    if (needed == 0 || needed > 0x10000) return NULL;
    information = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, needed + sizeof(WCHAR), BOOT_DRIVERS_POOL_TAG);
    if (information == NULL) return NULL;
    if (!NT_SUCCESS(ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information, needed, &needed))) {
        ExFreePool(information);
        return NULL;
    }
    *type = *(ULONG *)(information + 4);
    *dataLength = *(ULONG *)(information + 8);
    *(WCHAR *)(information + 12 + *dataLength - (*dataLength & 1)) = 0;    /* strings end */
    return information;
}

/*----------------------------------------------------------------------------
 * The image's path, and whether it is loaded.
 *--------------------------------------------------------------------------*/
static BOOLEAN ImagePathOf(HANDLE serviceKey, const WCHAR *serviceName, WCHAR *path)
{
    ULONG type = 0, length = 0;
    UCHAR *value = QueryValue(serviceKey, L"ImagePath", &type, &length);
    path[0] = 0;
    if (value != NULL && (type == REG_SZ_TYPE || type == REG_EXPAND_SZ_TYPE) && length >= 2 * sizeof(WCHAR)) {
        const WCHAR *text = (const WCHAR *)(value + 12);
        BOOLEAN appended = (text[0] == '\\' || AppendWide(path, PATH_CHARACTERS, SYSTEM_ROOT_PREFIX,
                                                          WideLength(SYSTEM_ROOT_PREFIX))) &&
                           AppendWide(path, PATH_CHARACTERS, text, WideLength(text));
        ExFreePool(value);
        return appended;
    }
    if (value != NULL) ExFreePool(value);
    return AppendWide(path, PATH_CHARACTERS, DEFAULT_DRIVER_FOLDER, WideLength(DEFAULT_DRIVER_FOLDER)) &&
           AppendWide(path, PATH_CHARACTERS, serviceName, WideLength(serviceName)) &&
           AppendWide(path, PATH_CHARACTERS, L".sys", 4);
}

/* The loaded modules (ZwQuerySystemInformation 11): their file names. */
typedef struct _EXN_LOADED_MODULE {
    HANDLE  Section;
    PVOID   MappedBase;
    PVOID   ImageBase;
    ULONG   ImageSize;
    ULONG   Flags;
    USHORT  LoadOrderIndex;
    USHORT  InitOrderIndex;
    USHORT  LoadCount;
    USHORT  OffsetToFileName;
    UCHAR   FullPathName[256];
} EXN_LOADED_MODULE;

static ULONG *TakeLoadedModules(void)
{
    ULONG bytes = 0x4000, needed = 0;
    for (;;) {
        ULONG *list = (ULONG *)ExAllocatePoolWithTag(PAGED_POOL, bytes, BOOT_DRIVERS_POOL_TAG);
        NTSTATUS status;
        if (list == NULL) return NULL;
        status = ZwQuerySystemInformation(11 /* SystemModuleInformation */, list, bytes, &needed);
        if (NT_SUCCESS(status)) return list;
        ExFreePool(list);
        if (status != STATUS_INFO_LENGTH_MISMATCH || bytes >= 0x100000) return NULL;
        bytes = needed > bytes ? needed + 0x400 : bytes * 2;
    }
}

/* Whether a module of the image's file name is loaded (ASCII case ignored;
   the list keeps names in the system's ANSI code page). */
static BOOLEAN IsImageLoaded(const ULONG *modules, const WCHAR *path)
{
    const WCHAR *fileName = path;
    const WCHAR *cursor;
    ULONG count = modules[0], index, fileLength;
    const EXN_LOADED_MODULE *module = (const EXN_LOADED_MODULE *)(modules + 1);
    for (cursor = path; *cursor != 0; cursor++) if (*cursor == '\\') fileName = cursor + 1;
    fileLength = WideLength(fileName);
    for (index = 0; index < count; index++, module++) {
        const UCHAR *name;
        ULONG length = 0, position;
        if (module->OffsetToFileName >= sizeof(module->FullPathName)) continue;
        name = module->FullPathName + module->OffsetToFileName;
        while (module->OffsetToFileName + length < sizeof(module->FullPathName) && name[length] != 0) length++;
        if (length != fileLength) continue;
        for (position = 0; position < length; position++)
            if (UpcaseAscii((WCHAR)name[position]) != UpcaseAscii(fileName[position])) break;
        if (position == length) return TRUE;
    }
    return FALSE;
}

/*----------------------------------------------------------------------------
 * The image's imports from the kernel and the HAL.
 *--------------------------------------------------------------------------*/
static BOOLEAN IsKernelOrHalName(const char *dllName)
{
    static const char *const kModules[] = { "ntoskrnl.exe", "hal.dll" };
    ULONG which;
    for (which = 0; which < 2; which++) {
        const char *wanted = kModules[which];
        ULONG index = 0;
        for (;;) {
            char left = dllName[index], right = wanted[index];
            if (left >= 'A' && left <= 'Z') left = (char)(left - 'A' + 'a');
            if (left != right) break;
            if (left == 0) return TRUE;
            index++;
        }
    }
    return FALSE;
}

/* A name read at an RVA, up to IMPORT_NAME_BYTES - 1 characters (shorter
   reads near a section's end). */
static BOOLEAN ReadImportName(EXN_FILE_IMAGE *image, ULONG rva, char *name)
{
    ULONG length = IMPORT_NAME_BYTES - 1;
    while (length >= 4 && ExnFileImageOffsetOf(image, rva, length) == 0) length /= 2;
    if (length < 4 || !ExnReadFileImageBytes(image, rva, name, length)) return FALSE;
    name[length] = 0;
    return TRUE;
}

static BOOLEAN IsExportedNow(const char *name)
{
    WCHAR wideName[IMPORT_NAME_BYTES];
    UNICODE_STRING routineName;
    ULONG index;
    for (index = 0; name[index] != 0 && index + 1 < IMPORT_NAME_BYTES; index++) wideName[index] = (UCHAR)name[index];
    wideName[index] = 0;
    RtlInitUnicodeString(&routineName, wideName);
    return MmGetSystemRoutineAddress(&routineName) != NULL;
}

/* Whether the image was built for Windows XP's kernel and can be bound now
   (see the top of the file). */
#define THUNK_BATCH 32
static BOOLEAN NeedsAndFindsXpNames(const WCHAR *path)
{
    EXN_FILE_IMAGE image;
    ULONG importRva, importSize, descriptorIndex;
    BOOLEAN needsPublished = FALSE, allExported = TRUE;

    if (!NT_SUCCESS(ExnOpenFileImage(path, &image))) return FALSE;
    if (!ExnFileImageDirectory(&image, IMAGE_DIRECTORY_ENTRY_IMPORT_INDEX, &importRva, &importSize)) {
        ExnCloseFileImage(&image);
        return FALSE;
    }
    for (descriptorIndex = 0; allExported; descriptorIndex++) {
        EXN_IMPORT_DESCRIPTOR descriptor;
        char dllName[IMPORT_NAME_BYTES];
        ULONG thunkRva, thunkIndex;
        if (!ExnReadFileImageBytes(&image, importRva + descriptorIndex * sizeof(descriptor), &descriptor,
                                   sizeof(descriptor)) || descriptor.Name == 0)
            break;
        if (!ReadImportName(&image, descriptor.Name, dllName)) { allExported = FALSE; break; }
        if (!IsKernelOrHalName(dllName)) continue;              /* other modules load on their own */
        thunkRva = descriptor.OriginalFirstThunk != 0 ? descriptor.OriginalFirstThunk : descriptor.FirstThunk;
        for (thunkIndex = 0; allExported; thunkIndex++) {
            ULONG thunk;
            char importName[IMPORT_NAME_BYTES];
            if (!ExnReadFileImageBytes(&image, thunkRva + thunkIndex * sizeof(ULONG), &thunk, sizeof(thunk))) {
                allExported = FALSE;
                break;
            }
            if (thunk == 0) break;
            if (thunk & IMAGE_ORDINAL_FLAG_32) { allExported = FALSE; break; }   /* cannot be judged */
            if (!ReadImportName(&image, thunk + 2 /* skip the hint */, importName)) { allExported = FALSE; break; }
            if (ExnIsPublishedKernelExport(importName)) needsPublished = TRUE;
            if (!IsExportedNow(importName)) allExported = FALSE;
        }
    }
    ExnCloseFileImage(&image);
    return needsPublished && allExported;
}

/*----------------------------------------------------------------------------
 * The group order.
 *--------------------------------------------------------------------------*/
static ULONG GroupPositionOf(const UCHAR *groupList, ULONG listBytes, const WCHAR *group, ULONG groupLength)
{
    const WCHAR *entry = (const WCHAR *)groupList;
    const WCHAR *end = (const WCHAR *)(groupList + listBytes);
    ULONG position = 0;
    if (groupList == NULL || groupLength == 0) return GROUP_UNLISTED;
    while (entry < end && *entry != 0) {
        ULONG length = 0;
        while (entry + length < end && entry[length] != 0) length++;
        if (SameWideNoCase(entry, length, group, groupLength)) return position;
        entry += length + 1;
        position++;
    }
    return GROUP_UNLISTED;
}

/*----------------------------------------------------------------------------
 * The boot-driver reinitialization routines of the drivers started here
 * (see the top of the file).
 *--------------------------------------------------------------------------*/

/* REINIT_PACKET (Windows 2000 and XP, x86): what
   IoRegisterBootDriverReinitialization queues -- 0x14 bytes. */
typedef struct _EXN_REINIT_PACKET {
    LIST_ENTRY                  ListEntry;
    PVOID                       DriverObject;
    DRIVER_REINITIALIZE_ROUTINE Routine;
    PVOID                       Context;
} EXN_REINIT_PACKET;

/* Windows 2000's IoRegisterBootDriverReinitialization (5.0.2195.6717 and
   5.0.2195.7045, read with REA's Ghidra):
       push 'iRoI' / push 14h / push 0 / call ExAllocatePoolWithTag
       test eax, eax / je done
       mov ecx, [esp+4]                    8B 4C 24 04   the driver object
       push <the list's lock>              68 imm32
       mov edx, eax
       or dword ptr [ecx+8], 20h           83 49 08 20   DRVO_BOOTREINIT_REGISTERED
       mov [eax+8], ecx / ... the routine, the context ...
       mov ecx, <the list>                 B9 imm32
       call ExfInterlockedInsertTailList   E8 rel32
       ret 0Ch                                                              */
#define REGISTER_SCAN_BYTES     0x48
static BOOLEAN CodeMatches(const UCHAR *code, const UCHAR *expected, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++)
        if (code[index] != expected[index]) return FALSE;
    return TRUE;
}

static BOOLEAN FindBootReinitializationList(const ULONG *modules, LIST_ENTRY **list, KSPIN_LOCK **lock)
{
    static const UCHAR kDriverObjectThenLock[] = { 0x8B, 0x4C, 0x24, 0x04, 0x68 };
    static const UCHAR kSetRegisteredFlag[] = { 0x83, 0x49, 0x08, DRVO_BOOTREINIT_REGISTERED };
    const UCHAR *code = (const UCHAR *)IoRegisterBootDriverReinitialization;
    const UCHAR *insertTail = (const UCHAR *)ExfInterlockedInsertTailList;
    const EXN_LOADED_MODULE *kernel = (const EXN_LOADED_MODULE *)(modules + 1);   /* the first module */
    ULONG_PTR kernelStart = (ULONG_PTR)kernel->ImageBase, kernelEnd = kernelStart + kernel->ImageSize;
    KSPIN_LOCK *foundLock = NULL;
    BOOLEAN flagSet = FALSE;
    ULONG offset;

    if (modules[0] == 0) return FALSE;
    for (offset = 0; offset + 10 <= REGISTER_SCAN_BYTES; offset++) {
        if (CodeMatches(code + offset, kDriverObjectThenLock, sizeof(kDriverObjectThenLock)))
            foundLock = *(KSPIN_LOCK *const *)(code + offset + sizeof(kDriverObjectThenLock));
        if (CodeMatches(code + offset, kSetRegisteredFlag, sizeof(kSetRegisteredFlag))) flagSet = TRUE;
        if (code[offset] == 0xB9 && code[offset + 5] == 0xE8 && foundLock != NULL && flagSet &&
            code + offset + 10 + *(const LONG *)(code + offset + 6) == insertTail) {
            LIST_ENTRY *foundList = *(LIST_ENTRY *const *)(code + offset + 1);
            /* Both are the kernel's own variables. */
            if ((ULONG_PTR)foundList < kernelStart || (ULONG_PTR)foundList >= kernelEnd ||
                (ULONG_PTR)foundLock < kernelStart || (ULONG_PTR)foundLock >= kernelEnd)
                return FALSE;
            *list = foundList;
            *lock = foundLock;
            return TRUE;
        }
    }
    return FALSE;
}

/* Whether a driver object is that of one of the services started here: the
   last part of its name ("\Driver\kl1", "\FileSystem\<name>") against
   the started services' names (a REG_MULTI_SZ-style list). */
static BOOLEAN IsDriverOfStartedService(const UCHAR *driverObject, const WCHAR *startedNames)
{
    const UNICODE_STRING *driverName = (const UNICODE_STRING *)(driverObject + DRIVER_OBJECT_DRIVER_NAME);
    ULONG characters = driverName->Length / sizeof(WCHAR), start = characters;
    const WCHAR *name;
    if (driverName->Buffer == NULL) return FALSE;
    while (start > 0 && driverName->Buffer[start - 1] != '\\') start--;
    for (name = startedNames; *name != 0; name += WideLength(name) + 1)
        if (SameWideNoCase(driverName->Buffer + start, characters - start, name, WideLength(name))) return TRUE;
    return FALSE;
}

/* Every packet of the started drivers taken off the kernel's list and run
   as the kernel runs it at the end of its boot drivers; others put back. */
static void RunBootDriverReinitialization(const ULONG *modules, const WCHAR *startedNames)
{
    LIST_ENTRY *list, *entry, others;
    KSPIN_LOCK *lock;

    if (startedNames[0] == 0 || !FindBootReinitializationList(modules, &list, &lock)) return;
    others.Flink = others.Blink = &others;
    while ((entry = ExfInterlockedRemoveHeadList(list, lock)) != NULL) {
        EXN_REINIT_PACKET *packet = (EXN_REINIT_PACKET *)entry;
        UCHAR *driverObject = (UCHAR *)packet->DriverObject;
        ULONG *count;
        if (!IsDriverOfStartedService(driverObject, startedNames)) {
            entry->Flink = &others;                     /* kept aside, in order */
            entry->Blink = others.Blink;
            others.Blink->Flink = entry;
            others.Blink = entry;
            continue;
        }
        count = (ULONG *)(*(UCHAR **)(driverObject + DRIVER_OBJECT_DRIVER_EXTENSION) + DRIVER_EXTENSION_COUNT);
        (*count)++;
        *(ULONG *)(driverObject + DRIVER_OBJECT_FLAGS) &= ~(ULONG)DRVO_BOOTREINIT_REGISTERED;
        packet->Routine(driverObject, packet->Context, *count);
        ExFreePool(packet);
    }
    while (others.Flink != &others) {
        entry = others.Flink;
        others.Flink = entry->Flink;
        entry->Flink->Blink = &others;
        ExfInterlockedInsertTailList(list, entry, lock);
    }
}

/*----------------------------------------------------------------------------
 * The start.
 *--------------------------------------------------------------------------*/
static void RecordStartedDrivers(const WCHAR *names, ULONG characters)
{
    UNICODE_STRING keyName, valueName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    RtlInitUnicodeString(&keyName, EXNTOS_SERVICE_KEY_PATH);
    RtlInitUnicodeString(&valueName, L"StartedBootDrivers");
    InitializeAttributes(&attributes, &keyName, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE_ACCESS, &attributes))) return;
    if (characters == 0) ZwDeleteValueKey(key, &valueName);
    else ZwSetValueKey(key, &valueName, 0, REG_MULTI_SZ_TYPE, (PVOID)names, (characters + 1) * sizeof(WCHAR));
    ZwClose(key);
}

static void LoadCandidates(const ULONG *modules, EXN_BOOT_CANDIDATE *candidates, ULONG count)
{
    static WCHAR started[CANDIDATES_MAXIMUM * (NAME_CHARACTERS + 1) + 1];
    ULONG startedCharacters = 0, pass, index;
    /* ServiceGroupOrder's order (an insertion sort: a handful at most). */
    for (pass = 1; pass < count; pass++) {
        EXN_BOOT_CANDIDATE moving = candidates[pass];
        index = pass;
        while (index > 0 && candidates[index - 1].GroupPosition > moving.GroupPosition) {
            candidates[index] = candidates[index - 1];
            index--;
        }
        candidates[index] = moving;
    }
    for (index = 0; index < count; index++) {
        static WCHAR keyPath[PATH_CHARACTERS];
        UNICODE_STRING serviceKey;
        ULONG nameLength = WideLength(candidates[index].Name), position;
        keyPath[0] = 0;
        if (!AppendWide(keyPath, PATH_CHARACTERS, SERVICES_KEY_PATH L"\\", WideLength(SERVICES_KEY_PATH L"\\")) ||
            !AppendWide(keyPath, PATH_CHARACTERS, candidates[index].Name, nameLength))
            continue;
        RtlInitUnicodeString(&serviceKey, keyPath);
        if (!NT_SUCCESS(ZwLoadDriver(&serviceKey))) continue;
        for (position = 0; position < nameLength; position++) started[startedCharacters++] = candidates[index].Name[position];
        started[startedCharacters++] = 0;
    }
    started[startedCharacters] = 0;
    RunBootDriverReinitialization(modules, started);
    RecordStartedDrivers(started, startedCharacters);
}

void ExnStartXpBootDrivers(void)
{
    static EXN_BOOT_CANDIDATE candidates[CANDIDATES_MAXIMUM];
    static WCHAR imagePath[PATH_CHARACTERS];
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    HANDLE servicesKey, groupKey;
    UCHAR *groupList = NULL, *keyInformation;
    ULONG groupType = 0, groupBytes = 0, candidateCount = 0, serviceIndex;
    ULONG *modules;

    if (ExnKernelExportsPublished() == 0) return;               /* nothing a boot driver could have missed */
    modules = TakeLoadedModules();
    if (modules == NULL) return;
    keyInformation = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, 0x400, BOOT_DRIVERS_POOL_TAG);
    if (keyInformation == NULL) { ExFreePool(modules); return; }

    RtlInitUnicodeString(&name, GROUP_ORDER_KEY_PATH);
    InitializeAttributes(&attributes, &name, NULL);
    if (NT_SUCCESS(ZwOpenKey(&groupKey, KEY_QUERY_VALUE_ACCESS, &attributes))) {
        groupList = QueryValue(groupKey, L"List", &groupType, &groupBytes);
        ZwClose(groupKey);
        if (groupList != NULL && groupType != REG_MULTI_SZ_TYPE) { ExFreePool(groupList); groupList = NULL; }
    }

    RtlInitUnicodeString(&name, SERVICES_KEY_PATH);
    InitializeAttributes(&attributes, &name, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&servicesKey, KEY_ENUMERATE_RIGHTS, &attributes))) {
        if (groupList != NULL) ExFreePool(groupList);
        ExFreePool(keyInformation);
        ExFreePool(modules);
        return;
    }
    for (serviceIndex = 0; candidateCount < CANDIDATES_MAXIMUM; serviceIndex++) {
        /* KEY_BASIC_INFORMATION: LastWriteTime, TitleIndex, NameLength (+0x0C), Name (+0x10). */
        ULONG resultLength = 0, nameLength, type = 0, length = 0, startType, serviceType;
        WCHAR serviceName[NAME_CHARACTERS];
        UNICODE_STRING subkeyName;
        HANDLE serviceKey;
        UCHAR *value;
        NTSTATUS status = ZwEnumerateKey(servicesKey, serviceIndex, KEY_BASIC_INFORMATION_CLASS, keyInformation, 0x400,
                                         &resultLength);
        if (status == STATUS_NO_MORE_ENTRIES_VALUE) break;
        if (!NT_SUCCESS(status)) continue;
        nameLength = *(ULONG *)(keyInformation + 0x0C) / sizeof(WCHAR);
        if (nameLength == 0 || nameLength >= NAME_CHARACTERS) continue;
        memcpy(serviceName, keyInformation + 0x10, nameLength * sizeof(WCHAR));
        serviceName[nameLength] = 0;

        RtlInitUnicodeString(&subkeyName, serviceName);
        InitializeAttributes(&attributes, &subkeyName, servicesKey);
        if (!NT_SUCCESS(ZwOpenKey(&serviceKey, KEY_QUERY_VALUE_ACCESS, &attributes))) continue;
        value = QueryValue(serviceKey, L"Start", &type, &length);
        startType = (value != NULL && type == REG_DWORD_TYPE && length == 4) ? *(ULONG *)(value + 12) : 0xFFFFFFFFUL;
        if (value != NULL) ExFreePool(value);
        value = QueryValue(serviceKey, L"Type", &type, &length);
        serviceType = (value != NULL && type == REG_DWORD_TYPE && length == 4) ? *(ULONG *)(value + 12) : 0;
        if (value != NULL) ExFreePool(value);

        if (startType == SERVICE_BOOT_START_VALUE &&
            (serviceType == SERVICE_KERNEL_DRIVER_TYPE || serviceType == SERVICE_FILE_SYSTEM_DRIVER_TYPE) &&
            ImagePathOf(serviceKey, serviceName, imagePath) && !IsImageLoaded(modules, imagePath) &&
            NeedsAndFindsXpNames(imagePath)) {
            ULONG groupPosition = GROUP_UNLISTED;
            value = QueryValue(serviceKey, L"Group", &type, &length);
            if (value != NULL && type == REG_SZ_TYPE)
                groupPosition = GroupPositionOf(groupList, groupBytes, (const WCHAR *)(value + 12),
                                                WideLength((const WCHAR *)(value + 12)));
            if (value != NULL) ExFreePool(value);
            memcpy(candidates[candidateCount].Name, serviceName, (nameLength + 1) * sizeof(WCHAR));
            candidates[candidateCount].GroupPosition = groupPosition;
            candidateCount++;
        }
        ZwClose(serviceKey);
    }
    ZwClose(servicesKey);
    if (groupList != NULL) ExFreePool(groupList);
    ExFreePool(keyInformation);
    LoadCandidates(modules, candidates, candidateCount);
    ExFreePool(modules);
}
