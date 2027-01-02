/*============================================================================
 * exkernel_appcompatcache.c -- Windows XP's cache of the programs that need no
 *                              compatibility layer: BaseCheckAppcompatCache
 *                              and the functions around it.
 *
 * WHAT WINDOWS XP DOES (kernel32 5.1.2600.5512, read with its symbols)
 * -------------------------------------------------------------------
 * Before a program runs, Windows XP looks for it in the database of programs
 * with known problems (apphelp.dll). That takes time, so the programs found to
 * need nothing are remembered: the 96 that ran last, by path, size and time of
 * the last change. CreateProcess asks the cache first; imm32.dll asks it, too.
 *
 *   BaseCheckAppcompatCache(path, file, environment, &reason)
 *       TRUE: the program is known. `path` is the file's NT path ("\??\C:\..."),
 *       `file` its handle or INVALID_HANDLE_VALUE (then size and time do not
 *       count). FALSE, and why:
 *         0x01  it is not in the cache;
 *         0x02  the cache is not asked for such a program:
 *         0x04    the environment has __COMPAT_LAYER, the user's wish for one;
 *         0x08    it lies on a CD or a removable disk, where files change;
 *         0x10    it lies in a folder for temporary files;
 *         0x20  there is no cache, or it was busy for a tenth of a second.
 *       A program that has changed, or that the user has given a layer in its
 *       properties (HKCU\...\AppCompatFlags\Layers), leaves the cache here.
 *   BaseUpdateAppcompatCache(path, file, isGone)
 *       puts a program in as the newest, or takes it out.
 *   BaseFlushAppcompatCache       empties it, in the registry, too.
 *   BaseDumpAppcompatCache        prints it for a debugger.
 *   BaseInitAppcompatCache        opens it for the calling program, which has
 *                                 it to itself when it returns.
 *   BaseCleanupAppcompatCache     closes it.
 *   BaseInitAppcompatCacheSupport, BaseCleanupAppcompatCacheSupport(isToBeSaved)
 *       for the one program that owns it (winlogon.exe): it makes the shared
 *       memory and fills it from the registry, and saves it there when Windows
 *       is shut down.
 *
 * The cache is one piece of shared memory with a mutex; its layout (below) is
 * also that of the registry value it is saved in,
 *   HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatibility,
 *   AppCompatCache.
 *
 * ON WINDOWS 2000
 * ---------------
 * The same, with the same names and the same layout. ExWrapper's service owns
 * it (modules/exsvchost). Programs get into it where they are started: with
 * every process it makes, kernel32 comes through ExKernel
 * (exsxs_loader.c), which notes the program here -- unless a compatibility
 * setting was made for it, in Windows 2000's way or in ExWrapper's.
 *============================================================================*/
#include "excore.h"
#include "exkernel_appcompatcache.h"

#define ENTRY_COUNT                     96
#define ENTRY_PATH_CHARACTERS           264
#define LONGEST_PATH_BYTES              0x20A           /* with its NUL                          */
#define CACHE_SIGNATURE                 0xDEADBEEFu
#define NO_ENTRY                        (-1)

typedef struct CACHE_HEADER {
    ULONG Signature;
    ULONG EntryCount;                                   /* ENTRY_COUNT                           */
    ULONG UsedCount;
    ULONG Unused;
    LONG  Order[ENTRY_COUNT];                           /* the entries' numbers, the newest first */
} CACHE_HEADER;

typedef struct CACHE_ENTRY {
    WCHAR    Path[ENTRY_PATH_CHARACTERS];
    LONGLONG LastWriteTime;
    LONGLONG FileSize;
    LONGLONG LastUse;
} CACHE_ENTRY;

typedef struct CACHE {
    CACHE_HEADER Header;
    CACHE_ENTRY  Entries[ENTRY_COUNT];
} CACHE;
typedef char AssertEntrySize[sizeof(CACHE_ENTRY) == 0x228 ? 1 : -1];
typedef char AssertCacheSize[sizeof(CACHE) == 0xD090 ? 1 : -1];

#define WAIT_MILLISECONDS               100
#define WAIT_TIMEOUT_                   0x102u
#define WAIT_FAILED_                    0xFFFFFFFFu
#define MUTEX_USE                       0x00120001u     /* SYNCHRONIZE, READ_CONTROL, MUTANT_QUERY_STATE */
#define FILE_MAP_WRITE_                 0x0002u
#define PAGE_READWRITE_                 0x04u
#define EVERYBODYS_ACCESS               0x0013FFFFu

#define STATUS_BUFFER_TOO_SMALL_        ((NTSTATUS)0xC0000023)
#define STATUS_OBJECT_NAME_NOT_FOUND_   ((NTSTATUS)0xC0000034)
#define OBJ_CASE_INSENSITIVE_           0x00000040u
#define KEY_READ_                       0x00020019u
#define KEY_QUERY_VALUE_                0x00000001u
#define KEY_WRITE_ALL_                  0x0002000Fu
#define REG_BINARY_                     3u
#define VALUE_PARTIAL_INFORMATION       2
#define FILE_BASIC_INFORMATION_         4
#define FILE_STANDARD_INFORMATION_      5
#define FS_DEVICE_INFORMATION           4
#define FILE_READ_ATTRIBUTES_           0x00000080u
#define SYNCHRONIZE_                    0x00100000u
#define FILE_SHARE_ALL                  0x00000007u
#define FILE_OPEN_OPTIONS               0x00000060u     /* synchronous, not a directory          */

#define DEVICE_CD_ROM                   0x02u           /* ntddk.h's FILE_DEVICE_CD_ROM ...      */
#define DEVICE_CD_ROM_FILE_SYSTEM       0x03u
#define DEVICE_IS_REMOVABLE             0x01u           /* FILE_REMOVABLE_MEDIA                  */

typedef struct NT_STRING { USHORT Length, MaximumLength; PWSTR Buffer; } NT_STRING;
typedef struct NT_ATTRIBUTES {
    ULONG Length; HANDLE RootDirectory; NT_STRING *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, QualityOfService;
} NT_ATTRIBUTES;
typedef struct NT_IO_STATUS { NTSTATUS Status; ULONG_PTR Information; } NT_IO_STATUS;
typedef struct NT_BASIC_INFORMATION { LONGLONG CreationTime, LastAccessTime, LastWriteTime, ChangeTime; ULONG Attributes; }
    NT_BASIC_INFORMATION;
typedef struct NT_STANDARD_INFORMATION { LONGLONG AllocationSize, EndOfFile; ULONG Links; BOOLEAN DeletePending, Directory; }
    NT_STANDARD_INFORMATION;
typedef struct NT_DEVICE_INFORMATION { ULONG DeviceType, Characteristics; } NT_DEVICE_INFORMATION;
typedef struct NT_PARTIAL_VALUE { ULONG TitleIndex, Type, DataLength; UCHAR Data[1]; } NT_PARTIAL_VALUE;
#define PARTIAL_VALUE_HEADER            12u

__declspec(dllimport) NTSTATUS WINAPI NtOpenFile(HANDLE *file, ULONG access, NT_ATTRIBUTES *attributes, NT_IO_STATUS *ioStatus,
                                                 ULONG share, ULONG options);
__declspec(dllimport) NTSTATUS WINAPI NtQueryInformationFile(HANDLE file, NT_IO_STATUS *ioStatus, PVOID information, ULONG length,
                                                             ULONG informationClass);
__declspec(dllimport) NTSTATUS WINAPI NtQueryVolumeInformationFile(HANDLE file, NT_IO_STATUS *ioStatus, PVOID information,
                                                                   ULONG length, ULONG informationClass);
__declspec(dllimport) NTSTATUS WINAPI NtOpenKey(HANDLE *key, ULONG access, NT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS WINAPI NtCreateKey(HANDLE *key, ULONG access, NT_ATTRIBUTES *attributes, ULONG titleIndex,
                                                  NT_STRING *className, ULONG options, ULONG *disposition);
__declspec(dllimport) NTSTATUS WINAPI NtQueryValueKey(HANDLE key, NT_STRING *name, ULONG informationClass, PVOID information,
                                                      ULONG length, ULONG *resultLength);
__declspec(dllimport) NTSTATUS WINAPI NtSetValueKey(HANDLE key, NT_STRING *name, ULONG titleIndex, ULONG type, const void *data,
                                                    ULONG length);
__declspec(dllimport) NTSTATUS WINAPI NtClose(HANDLE handle);
__declspec(dllimport) VOID     WINAPI RtlInitUnicodeString(NT_STRING *string, PCWSTR text);
__declspec(dllimport) VOID     WINAPI RtlFreeUnicodeString(NT_STRING *string);
__declspec(dllimport) WCHAR    WINAPI RtlUpcaseUnicodeChar(WCHAR character);
__declspec(dllimport) BOOLEAN  WINAPI RtlDosPathNameToNtPathName_U(PCWSTR dosPath, NT_STRING *ntPath, PWSTR *filePart,
                                                                   PVOID relativeName);
__declspec(dllimport) NTSTATUS WINAPI RtlQueryEnvironmentVariable_U(PVOID environment, NT_STRING *name, NT_STRING *value);
__declspec(dllimport) NTSTATUS WINAPI RtlFormatCurrentUserKeyPath(NT_STRING *path);
__declspec(dllimport) ULONG    __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) HANDLE WINAPI OpenMutexW(DWORD access, BOOL inherit, PCWSTR name);
__declspec(dllimport) HANDLE WINAPI CreateMutexW(PVOID security, BOOL isOwned, PCWSTR name);
__declspec(dllimport) BOOL   WINAPI ReleaseMutex(HANDLE mutex);
__declspec(dllimport) DWORD  WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) HANDLE WINAPI OpenFileMappingW(DWORD access, BOOL inherit, PCWSTR name);
__declspec(dllimport) HANDLE WINAPI CreateFileMappingW(HANDLE file, PVOID security, DWORD protection, DWORD sizeHigh, DWORD sizeLow,
                                                       PCWSTR name);
__declspec(dllimport) PVOID  WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD offsetHigh, DWORD offsetLow, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI UnmapViewOfFile(const void *view);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) UINT   WINAPI GetWindowsDirectoryW(PWSTR buffer, UINT characters);
__declspec(dllimport) DWORD  WINAPI GetEnvironmentVariableW(PCWSTR name, PWSTR value, DWORD characters);
__declspec(dllimport) DWORD  WINAPI GetTempPathW(DWORD characters, PWSTR buffer);
__declspec(dllimport) VOID   WINAPI GetSystemTimeAsFileTime(LONGLONG *time);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD error);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

/* Windows XP's names for them, in the session's own name space. */
static const WCHAR kMutexName[]        = L"ShimCacheMutex";
static const WCHAR kSharedMemoryName[] = L"ShimSharedMemory";
static const WCHAR kCacheKey[]   = L"\\Registry\\MACHINE\\System\\CurrentControlSet\\Control\\Session Manager\\AppCompatibility";
static const WCHAR kCacheValue[] = L"AppCompatCache";

/* This program's view of the cache: opened once. The mutex is opened and closed under the lock,
   everything else belongs to who has the mutex. */
static LONG volatile g_mutexLock;
static HANDLE g_mutex;
static HANDLE g_mapping;
static CACHE *g_cache;
static NT_STRING g_windowsTemporaryFolder;              /* "\??\C:\WINNT\TEMP" ...               */
static NT_STRING g_driveTemporaryFolder;                /* "\??\C:\TEMP"                         */

static void Attributes(NT_ATTRIBUTES *attributes, NT_STRING *name)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = NULL;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE_;
    attributes->SecurityDescriptor = NULL;
    attributes->QualityOfService = NULL;
}

/*----------------------------------------------------------------------------
 * The cache's own memory. Another program may have written anything into it:
 * it is checked each time it is locked, and no text is read past its entry.
 *--------------------------------------------------------------------------*/

/* As Windows XP's BasepShimCacheCheckIntegrity: the used places hold each a different entry,
   and no other place does. */
static BOOL IsCacheWhole(const CACHE *cache)
{
    ULONG isSeen[(ENTRY_COUNT + 31) / 32] = { 0 };
    ULONG count = cache->Header.EntryCount, used = cache->Header.UsedCount, place, seen = 0;

    if (cache->Header.Signature != CACHE_SIGNATURE || count == 0 || count > ENTRY_COUNT || used > count) return FALSE;
    for (place = 0; place < count; place++) {
        LONG entry = cache->Header.Order[place];
        if (entry < 0) {
            if (place < used) return FALSE;
            continue;
        }
        if ((ULONG)entry >= count || (isSeen[entry / 32] & (1u << (entry % 32))) != 0) return FALSE;
        isSeen[entry / 32] |= 1u << (entry % 32);
        seen++;
    }
    return seen == used;
}

static void CopyCache(CACHE *destination, const CACHE *source)
{
    ULONG index;
    for (index = 0; index < sizeof(*source) / sizeof(ULONG); index++)
        ((ULONG *)destination)[index] = ((const ULONG *)source)[index];
}

static void EmptyCache(CACHE *cache)
{
    ULONG place, index;
    for (index = 0; index < sizeof(*cache) / sizeof(ULONG); index++) ((ULONG *)cache)[index] = 0;
    cache->Header.Signature = CACHE_SIGNATURE;
    cache->Header.EntryCount = ENTRY_COUNT;
    for (place = 0; place < ENTRY_COUNT; place++) cache->Header.Order[place] = NO_ENTRY;
}

static CACHE_ENTRY *EntryAtPlace(CACHE *cache, ULONG place)
{
    return &cache->Entries[cache->Header.Order[place]];
}

static BOOL IsPathOfEntry(const CACHE_ENTRY *entry, PCWSTR path)
{
    ULONG index;
    if (entry->Path[0] == 0) return FALSE;
    for (index = 0; index < ENTRY_PATH_CHARACTERS; index++) {
        if (path[index] != entry->Path[index] && RtlUpcaseUnicodeChar(path[index]) != RtlUpcaseUnicodeChar(entry->Path[index]))
            return FALSE;
        if (path[index] == 0) return TRUE;
    }
    return FALSE;
}

/* The place of a program among the used ones, or -1. */
static LONG FindPlace(CACHE *cache, PCWSTR path)
{
    ULONG place;
    for (place = 0; place < cache->Header.UsedCount; place++)
        if (cache->Header.Order[place] >= 0 && IsPathOfEntry(EntryAtPlace(cache, place), path)) return (LONG)place;
    return NO_ENTRY;
}

/* The program at a place becomes the newest. */
static void MoveToFront(CACHE *cache, ULONG place)
{
    LONG entry = cache->Header.Order[place];
    for (; place != 0; place--) cache->Header.Order[place] = cache->Header.Order[place - 1];
    cache->Header.Order[0] = entry;
    GetSystemTimeAsFileTime(&cache->Entries[entry].LastUse);
}

/* The program at a place goes: its entry is empty and the last one to be used. */
static void RemovePlace(CACHE *cache, ULONG place)
{
    LONG entry = cache->Header.Order[place];
    ULONG last = cache->Header.UsedCount - 1;
    for (; place < last; place++) cache->Header.Order[place] = cache->Header.Order[place + 1];
    cache->Header.Order[last] = entry;
    cache->Entries[entry].Path[0] = 0;
    cache->Entries[entry].LastWriteTime = cache->Entries[entry].FileSize = cache->Entries[entry].LastUse = 0;
}

/* A new program takes a free entry, or the oldest program's. */
static void AddProgram(CACHE *cache, PCWSTR path, LONGLONG size, LONGLONG lastWriteTime)
{
    CACHE_ENTRY *entry;
    ULONG length = 0, place, index;

    while (path[length] != 0) length++;
    if ((length + 1) * sizeof(WCHAR) > LONGEST_PATH_BYTES) return;
    if (cache->Header.UsedCount < cache->Header.EntryCount) {
        place = cache->Header.UsedCount++;
        cache->Header.Order[place] = (LONG)place;
    } else {
        place = cache->Header.EntryCount - 1;
    }
    entry = EntryAtPlace(cache, place);
    MoveToFront(cache, place);
    for (index = 0; index <= length; index++) entry->Path[index] = path[index];
    entry->FileSize = size;
    entry->LastWriteTime = lastWriteTime;
}

/*----------------------------------------------------------------------------
 * The cache of the running system.
 *--------------------------------------------------------------------------*/

/* "\??\C:\WINNT\TEMP" from "C:\WINNT". */
static void NameTemporaryFolder(PWSTR folder, ULONG length, NT_STRING *name)
{
    static const WCHAR kTemporary[] = L"\\TEMP";
    ULONG index, from = length != 0 && folder[length - 1] == '\\' ? 1 : 0;
    for (index = from; index < sizeof(kTemporary) / sizeof(WCHAR); index++) folder[length + index - from] = kTemporary[index];
    if (!RtlDosPathNameToNtPathName_U(folder, name, NULL, NULL)) name->Buffer = NULL;
}

static void NameTemporaryFolders(void)
{
    WCHAR folder[MAX_PATH + 8];
    DWORD length = GetWindowsDirectoryW(folder, MAX_PATH);
    if (length != 0 && length < MAX_PATH) NameTemporaryFolder(folder, length, &g_windowsTemporaryFolder);
    length = GetEnvironmentVariableW(L"SystemDrive", folder, MAX_PATH);
    if (length != 0 && length < MAX_PATH) NameTemporaryFolder(folder, length, &g_driveTemporaryFolder);
}

/* Windows XP's BaseInitAppcompatCache: TRUE, and the cache belongs to this thread until its mutex
   is released. */
BOOL WINAPI ExKernelBaseInitAppcompatCache(void)
{
    DWORD waited;

    ExSpinLockAcquire(&g_mutexLock);
    if (g_mutex == NULL) {
        g_mutex = OpenMutexW(MUTEX_USE, FALSE, kMutexName);
        if (g_mutex != NULL) NameTemporaryFolders();
    }
    ExSpinLockRelease(&g_mutexLock);

    if (g_mutex == NULL) return FALSE;
    waited = WaitForSingleObject(g_mutex, WAIT_MILLISECONDS);
    if (waited == WAIT_TIMEOUT_ || waited == WAIT_FAILED_) return FALSE;
    if (g_mapping == NULL) g_mapping = OpenFileMappingW(FILE_MAP_WRITE_, FALSE, kSharedMemoryName);
    if (g_mapping != NULL && g_cache == NULL) g_cache = (CACHE *)MapViewOfFile(g_mapping, FILE_MAP_WRITE_, 0, 0, 0);
    if (g_cache != NULL) return TRUE;
    ReleaseMutex(g_mutex);
    return FALSE;
}

static CACHE *LockCache(void)
{
    if (!ExKernelBaseInitAppcompatCache()) return NULL;
    if (!IsCacheWhole(g_cache)) EmptyCache(g_cache);
    return g_cache;
}

static void UnlockCache(void)
{
    if (g_mutex != NULL) ReleaseMutex(g_mutex);
}

/*----------------------------------------------------------------------------
 * A program's file.
 *--------------------------------------------------------------------------*/

static BOOL QueryFile(HANDLE file, LONGLONG *size, LONGLONG *lastWriteTime)
{
    NT_BASIC_INFORMATION basic;
    NT_STANDARD_INFORMATION standard;
    NT_IO_STATUS ioStatus;
    if (NtQueryInformationFile(file, &ioStatus, &basic, sizeof(basic), FILE_BASIC_INFORMATION_) < 0 ||
        NtQueryInformationFile(file, &ioStatus, &standard, sizeof(standard), FILE_STANDARD_INFORMATION_) < 0)
        return FALSE;
    *lastWriteTime = basic.LastWriteTime;
    *size = standard.EndOfFile;
    return TRUE;
}

/* A CD, or a disk that can be taken out. */
static BOOL IsOnRemovableMedium(HANDLE file)
{
    NT_DEVICE_INFORMATION device;
    NT_IO_STATUS ioStatus;
    if (NtQueryVolumeInformationFile(file, &ioStatus, &device, sizeof(device), FS_DEVICE_INFORMATION) < 0) return TRUE;
    return (device.Characteristics & DEVICE_IS_REMOVABLE) != 0 || device.DeviceType == DEVICE_CD_ROM ||
           device.DeviceType == DEVICE_CD_ROM_FILE_SYSTEM;
}

static BOOL IsInFolder(PCWSTR path, const NT_STRING *folder)
{
    ULONG length = folder->Length / sizeof(WCHAR), index;
    if (folder->Buffer == NULL || length == 0) return FALSE;
    for (index = 0; index < length; index++)
        if (path[index] == 0 || RtlUpcaseUnicodeChar(path[index]) != RtlUpcaseUnicodeChar(folder->Buffer[index])) return FALSE;
    return TRUE;
}

static BOOL IsInTemporaryFolder(PCWSTR path)
{
    WCHAR folder[MAX_PATH];
    NT_STRING userFolder = { 0, 0, NULL };
    DWORD length;
    BOOL isInside;

    if (IsInFolder(path, &g_windowsTemporaryFolder) || IsInFolder(path, &g_driveTemporaryFolder)) return TRUE;
    length = GetTempPathW(MAX_PATH, folder);
    if (length == 0 || length >= MAX_PATH || !RtlDosPathNameToNtPathName_U(folder, &userFolder, NULL, NULL)) return FALSE;
    isInside = IsInFolder(path, &userFolder);
    RtlFreeUnicodeString(&userFolder);
    return isInside;
}

static BOOL IsLayerInEnvironment(PVOID environment)
{
    NT_STRING name, value = { 0, 0, NULL };
    RtlInitUnicodeString(&name, L"__COMPAT_LAYER");
    return RtlQueryEnvironmentVariable_U(environment, &name, &value) == STATUS_BUFFER_TOO_SMALL_;
}

/* Why the cache is not asked for a program; 0: it is. */
static DWORD ReasonToPass(PCWSTR path, HANDLE file, PVOID environment, BOOL isEnvironmentAsked)
{
    DWORD reason = 0;
    if (file != INVALID_HANDLE_VALUE && IsOnRemovableMedium(file)) reason = APPCOMPAT_CACHE_REMOVABLE_MEDIUM;
    else if (IsInTemporaryFolder(path)) reason = APPCOMPAT_CACHE_TEMPORARY_FOLDER;
    if (isEnvironmentAsked && IsLayerInEnvironment(environment)) reason |= APPCOMPAT_CACHE_LAYER_WANTED;
    return reason;
}

/* Windows XP's BasepCheckCacheExcludeList: the user has chosen a layer for this program in its
   properties. What cannot be read counts as chosen, as on Windows XP. */
static BOOL HasUserChosenLayer(PCWSTR ntPath)
{
    static const WCHAR kLayersKey[] = L"\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";
    WCHAR keyPath[MAX_PATH + sizeof(kLayersKey) / sizeof(WCHAR)];
    UCHAR value[PARTIAL_VALUE_HEADER + 4];
    NT_STRING userKey, name;
    NT_ATTRIBUTES attributes;
    HANDLE key;
    ULONG length, index, resultLength;
    NTSTATUS status;

    if (RtlFormatCurrentUserKeyPath(&userKey) < 0) return TRUE;
    length = userKey.Length / sizeof(WCHAR);
    if (length >= MAX_PATH) { RtlFreeUnicodeString(&userKey); return TRUE; }
    for (index = 0; index < length; index++) keyPath[index] = userKey.Buffer[index];
    for (index = 0; index < sizeof(kLayersKey) / sizeof(WCHAR); index++) keyPath[length + index] = kLayersKey[index];
    RtlFreeUnicodeString(&userKey);

    RtlInitUnicodeString(&name, keyPath);
    Attributes(&attributes, &name);
    status = NtOpenKey(&key, KEY_READ_, &attributes);
    if (status < 0) return status != STATUS_OBJECT_NAME_NOT_FOUND_;
    /* The values are named by the programs' paths as the user knows them: "C:\...". */
    if (ntPath[0] == '\\' && ntPath[1] == '?' && ntPath[2] == '?' && ntPath[3] == '\\') ntPath += 4;
    RtlInitUnicodeString(&name, ntPath);
    status = NtQueryValueKey(key, &name, VALUE_PARTIAL_INFORMATION, value, sizeof(value), &resultLength);
    NtClose(key);
    return status != STATUS_OBJECT_NAME_NOT_FOUND_;
}

/* ExWrapper shows some programs a newer Windows; they are listed by their file's name
   (modules/excompat). Such a program does need something. */
static BOOL HasExWrapperEntry(PCWSTR programPath)
{
    static const WCHAR kEntriesKey[] = L"\\Registry\\Machine\\SOFTWARE\\ExWrapper\\AppCompat";
    UCHAR value[PARTIAL_VALUE_HEADER + 4];
    PCWSTR fileName = programPath;
    NT_STRING name;
    NT_ATTRIBUTES attributes;
    ULONG resultLength;
    HANDLE key;
    NTSTATUS status;

    for (; *programPath != 0; programPath++)
        if (*programPath == '\\') fileName = programPath + 1;
    RtlInitUnicodeString(&name, kEntriesKey);
    Attributes(&attributes, &name);
    if (NtOpenKey(&key, KEY_QUERY_VALUE_, &attributes) < 0) return FALSE;
    RtlInitUnicodeString(&name, fileName);
    status = NtQueryValueKey(key, &name, VALUE_PARTIAL_INFORMATION, value, sizeof(value), &resultLength);
    NtClose(key);
    return status != STATUS_OBJECT_NAME_NOT_FOUND_;
}

/*----------------------------------------------------------------------------
 * Asking and telling.
 *--------------------------------------------------------------------------*/

/* As Windows XP's BasepShimCacheLookup. */
static BOOL IsProgramKnown(CACHE *cache, PCWSTR path, HANDLE file)
{
    LONG place = FindPlace(cache, path);
    LONGLONG size, lastWriteTime;

    if (place < 0) return FALSE;
    if (file != INVALID_HANDLE_VALUE) {
        const CACHE_ENTRY *entry = EntryAtPlace(cache, (ULONG)place);
        if (!QueryFile(file, &size, &lastWriteTime)) return FALSE;
        if (entry->FileSize != size || entry->LastWriteTime != lastWriteTime) {
            RemovePlace(cache, (ULONG)place);
            return FALSE;
        }
    }
    if (HasUserChosenLayer(path)) {
        RemovePlace(cache, (ULONG)place);
        return FALSE;
    }
    MoveToFront(cache, (ULONG)place);
    return TRUE;
}

BOOL WINAPI ExKernelBaseCheckAppcompatCache(PCWSTR path, HANDLE file, PVOID environment, DWORD *reason)
{
    DWORD whyNot = ReasonToPass(path, file, environment, TRUE);
    BOOL isKnown = FALSE;

    if (whyNot != 0) {
        whyNot |= APPCOMPAT_CACHE_PASSED_BY;
    } else {
        CACHE *cache = LockCache();
        if (cache == NULL) {
            whyNot = APPCOMPAT_CACHE_NOT_THERE;
        } else {
            isKnown = IsProgramKnown(cache, path, file);
            if (!isKnown) whyNot = APPCOMPAT_CACHE_NOT_FOUND;
            UnlockCache();
        }
    }
    if (reason != NULL) *reason = whyNot;
    return isKnown;
}

BOOL WINAPI ExKernelBaseUpdateAppcompatCache(PCWSTR path, HANDLE file, BOOL isGone)
{
    CACHE *cache = LockCache();
    LONGLONG size = 0, lastWriteTime = 0;
    BOOL isDone = FALSE;
    LONG place;

    if (cache == NULL) return FALSE;
    if (isGone) {
        place = FindPlace(cache, path);
        if (place >= 0) { RemovePlace(cache, (ULONG)place); isDone = TRUE; }
    } else if (ReasonToPass(path, file, NULL, FALSE) == 0 &&
               (file == INVALID_HANDLE_VALUE || QueryFile(file, &size, &lastWriteTime))) {
        place = FindPlace(cache, path);
        if (place >= 0 && EntryAtPlace(cache, (ULONG)place)->FileSize == size &&
            EntryAtPlace(cache, (ULONG)place)->LastWriteTime == lastWriteTime) {
            MoveToFront(cache, (ULONG)place);
        } else {
            if (place >= 0) RemovePlace(cache, (ULONG)place);
            AddProgram(cache, path, size, lastWriteTime);
        }
        isDone = TRUE;
    }
    UnlockCache();
    return isDone;
}

/* A program is being started (exsxs_loader.c, for CreateProcess): what Windows XP's CreateProcess
   and its apphelp.dll do with the cache. */
void ExKernelNoteStartedProgram(PCWSTR programPath, PVOID environment)
{
    NT_STRING ntPath = { 0, 0, NULL };
    NT_ATTRIBUTES attributes;
    NT_IO_STATUS ioStatus;
    HANDLE file;
    DWORD reason;

    if (programPath[0] == '\\' && programPath[1] == '?' && programPath[2] == '?' && programPath[3] == '\\') programPath += 4;
    if (!RtlDosPathNameToNtPathName_U(programPath, &ntPath, NULL, NULL)) return;
    Attributes(&attributes, &ntPath);
    if (NtOpenFile(&file, FILE_READ_ATTRIBUTES_ | SYNCHRONIZE_, &attributes, &ioStatus, FILE_SHARE_ALL, FILE_OPEN_OPTIONS) >= 0) {
        if (!ExKernelBaseCheckAppcompatCache(ntPath.Buffer, file, environment, &reason) && reason == APPCOMPAT_CACHE_NOT_FOUND &&
            !HasUserChosenLayer(ntPath.Buffer) && !HasExWrapperEntry(programPath))
            ExKernelBaseUpdateAppcompatCache(ntPath.Buffer, file, FALSE);
        NtClose(file);
    }
    RtlFreeUnicodeString(&ntPath);
}

/*----------------------------------------------------------------------------
 * The registry, and the program that owns the cache.
 *--------------------------------------------------------------------------*/

static void ReadSavedCache(CACHE *cache)
{
    NT_ATTRIBUTES attributes;
    NT_STRING keyName, valueName;
    NT_PARTIAL_VALUE *value;
    ULONG resultLength;
    HANDLE key;

    RtlInitUnicodeString(&keyName, kCacheKey);
    RtlInitUnicodeString(&valueName, kCacheValue);
    Attributes(&attributes, &keyName);
    if (NtOpenKey(&key, KEY_QUERY_VALUE_, &attributes) < 0) return;
    value = (NT_PARTIAL_VALUE *)HeapAlloc(GetProcessHeap(), 0, PARTIAL_VALUE_HEADER + sizeof(*cache));
    if (value != NULL) {
        if (NtQueryValueKey(key, &valueName, VALUE_PARTIAL_INFORMATION, value, PARTIAL_VALUE_HEADER + sizeof(*cache),
                            &resultLength) >= 0 &&
            value->Type == REG_BINARY_ && value->DataLength == sizeof(*cache) && IsCacheWhole((const CACHE *)value->Data))
            CopyCache(cache, (const CACHE *)value->Data);
        HeapFree(GetProcessHeap(), 0, value);
    }
    NtClose(key);
}

static void SaveCache(const CACHE *cache)
{
    NT_ATTRIBUTES attributes;
    NT_STRING keyName, valueName;
    ULONG disposition;
    HANDLE key;

    RtlInitUnicodeString(&keyName, kCacheKey);
    RtlInitUnicodeString(&valueName, kCacheValue);
    Attributes(&attributes, &keyName);
    if (NtCreateKey(&key, KEY_WRITE_ALL_, &attributes, 0, NULL, 0, &disposition) < 0) return;
    NtSetValueKey(key, &valueName, 0, REG_BINARY_, cache, sizeof(*cache));
    NtClose(key);
}

BOOL WINAPI ExKernelBaseFlushAppcompatCache(void)
{
    CACHE *cache = LockCache();
    if (cache == NULL) return FALSE;
    EmptyCache(cache);
    SaveCache(cache);
    UnlockCache();
    return TRUE;
}

VOID WINAPI ExKernelBaseDumpAppcompatCache(void)
{
    static const char kLine[] = "---------------------------------------------\n";
    CACHE *cache = LockCache();
    ULONG place;

    if (cache == NULL) { DbgPrint("Can't get ShimCacheLock\n"); return; }
    DbgPrint("%s", kLine);
    DbgPrint("Total Entries = 0x%x\n", cache->Header.UsedCount);
    if (cache->Header.UsedCount != 0) DbgPrint("(LRU)   (Exe Name) (FileSize)\n");
    for (place = 0; place < cache->Header.UsedCount; place++) {
        const CACHE_ENTRY *entry = EntryAtPlace(cache, place);
        DbgPrint(" %2d.  \"%.*ls\" %ld\n", place + 1, ENTRY_PATH_CHARACTERS, entry->Path, (LONG)entry->FileSize);
    }
    DbgPrint("%s", kLine);
    UnlockCache();
}

VOID WINAPI ExKernelBaseCleanupAppcompatCache(void)
{
    if (LockCache() == NULL) return;
    UnmapViewOfFile(g_cache);
    g_cache = NULL;
    CloseHandle(g_mapping);
    g_mapping = NULL;
    RtlFreeUnicodeString(&g_windowsTemporaryFolder);
    RtlFreeUnicodeString(&g_driveTemporaryFolder);
    g_windowsTemporaryFolder.Length = g_driveTemporaryFolder.Length = 0;
    UnlockCache();
    ExSpinLockAcquire(&g_mutexLock);
    CloseHandle(g_mutex);
    g_mutex = NULL;
    ExSpinLockRelease(&g_mutexLock);
}

/* The mutex and the memory are everybody's: every program that starts another asks the cache. */
BOOL WINAPI ExKernelBaseInitAppcompatCacheSupport(void)
{
    /* A self-relative security descriptor whose list allows Everyone (S-1-1-0) the access. */
    static const struct {
        UCHAR  Revision, Unused; USHORT Control; ULONG Owner, Group, SystemList, AccessList;
        UCHAR  ListRevision, Unused2; USHORT ListSize, EntryCount, Unused3;
        UCHAR  EntryType, EntryFlags; USHORT EntrySize; ULONG Access;
        UCHAR  SidRevision, SubAuthorityCount, Authority[6]; ULONG SubAuthority;
    } kEverybodysDescriptor = { 1, 0, 0x8004, 0, 0, 0, 20, 2, 0, 28, 1, 0, 0, 0, 20, EVERYBODYS_ACCESS, 1, 1, { 0, 0, 0, 0, 0, 1 }, 0 };
    struct { DWORD Length; const void *Descriptor; BOOL Inherit; } security;
    BOOL isNew, isReady = FALSE;
    DWORD waited;

    security.Length = sizeof(security);
    security.Descriptor = &kEverybodysDescriptor;
    security.Inherit = FALSE;
    ExSpinLockAcquire(&g_mutexLock);
    if (g_mutex == NULL) {
        g_mutex = CreateMutexW(&security, FALSE, kMutexName);
        if (g_mutex != NULL) NameTemporaryFolders();
    }
    ExSpinLockRelease(&g_mutexLock);
    if (g_mutex == NULL) return FALSE;
    waited = WaitForSingleObject(g_mutex, WAIT_MILLISECONDS);
    if (waited == WAIT_TIMEOUT_ || waited == WAIT_FAILED_) return FALSE;

    if (g_mapping == NULL) {
        SetLastError(0);
        g_mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, &security, PAGE_READWRITE_, 0, sizeof(CACHE), kSharedMemoryName);
        isNew = GetLastError() == 0;
        if (g_mapping != NULL) g_cache = (CACHE *)MapViewOfFile(g_mapping, FILE_MAP_WRITE_, 0, 0, 0);
        /* The memory of an owner that has ended lives on in the programs that use it. */
        if (g_cache != NULL && isNew) {
            EmptyCache(g_cache);
            ReadSavedCache(g_cache);
        }
    }
    isReady = g_cache != NULL;
    ReleaseMutex(g_mutex);
    return isReady;
}

BOOL WINAPI ExKernelBaseCleanupAppcompatCacheSupport(BOOL isToBeSaved)
{
    CACHE *cache = LockCache();
    if (cache == NULL) return FALSE;
    if (isToBeSaved) SaveCache(cache);
    UnlockCache();
    return TRUE;
}
