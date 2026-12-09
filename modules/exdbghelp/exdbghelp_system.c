/*===========================================================================
  exdbghelp_system.c -- everything ExDbghelp asks of Windows: the live
                        process a dump is taken of, the files of its
                        modules, the dump file, and memory.

  Windows XP's dbghelp.dll reaches the system through a provider object and
  picks one per Windows version; on Windows 2000 (build 2195 up to 2468) it
  is a provider of its own (vtable 0x59a63ed0) that lists threads with a
  Toolhelp snapshot and modules with psapi, and uses ntdll for the TEB, the
  PEB and handles. This file is that provider, method by method; each
  returns an HRESULT exactly when and as XP's does (a Win32 failure becomes
  HRESULT_FROM_WIN32(GetLastError()), or E_FAIL when no error was set; an
  NTSTATUS failure becomes status | FACILITY_NT_BIT). The optional system
  routines are looked up at run time, as XP's provider does, so a missing
  psapi.dll fails a dump with E_NOTIMPL instead of failing to load.

  The output provider XP uses for a file handle writes at absolute offsets
  (SetFilePointer from the file's start, then WriteFile); its allocator is
  the process heap with HEAP_ZERO_MEMORY. Both are here as well.
===========================================================================*/
#include "exdbghelp_private.h"

/*---------------------------------------------------------------------------
  Windows declarations (kernel32 imports, structures, constants).
---------------------------------------------------------------------------*/
#define EXDBG_IMPORT __declspec(dllimport)

typedef struct _EXDBG_OSVERSIONINFOEXA {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    CHAR  szCSDVersion[128];
    WORD  wServicePackMajor, wServicePackMinor, wSuiteMask;
    BYTE  wProductType, wReserved;
} EXDBG_OSVERSIONINFOEXA;

typedef struct _EXDBG_OSVERSIONINFOW {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
} EXDBG_OSVERSIONINFOW;

typedef struct _EXDBG_THREADENTRY32 {
    DWORD dwSize, cntUsage, th32ThreadID, th32OwnerProcessID;
    LONG  tpBasePri, tpDeltaPri;
    DWORD dwFlags;
} EXDBG_THREADENTRY32;

typedef struct _EXDBG_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} EXDBG_UNICODE_STRING;

typedef struct _EXDBG_OBJECT_ATTRIBUTES {
    ULONG  Length;
    HANDLE RootDirectory;
    EXDBG_UNICODE_STRING *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} EXDBG_OBJECT_ATTRIBUTES;

typedef struct _EXDBG_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} EXDBG_CLIENT_ID;

typedef struct _EXDBG_THREAD_BASIC_INFORMATION {
    LONG   ExitStatus;
    PVOID  TebBaseAddress;
    EXDBG_CLIENT_ID ClientId;
    ULONG  AffinityMask;
    LONG   Priority;
    LONG   BasePriority;
} EXDBG_THREAD_BASIC_INFORMATION;

typedef struct _EXDBG_OBJECT_BASIC_INFORMATION {
    ULONG Attributes, GrantedAccess, HandleCount, PointerCount;
    ULONG PagedPoolUsage, NonPagedPoolUsage, Reserved[3];
    ULONG NameInformationLength, TypeInformationLength, SecurityDescriptorLength;
    LARGE_INTEGER CreateTime;
} EXDBG_OBJECT_BASIC_INFORMATION;

/* The x86 CONTEXT, as far as this file reads it. */
#define EXDBG_CONTEXT_ALL              0x0001003FUL  /* FULL | FLOATING_POINT | DEBUG_REGISTERS
                                                        | EXTENDED_REGISTERS */
#define EXDBG_CONTEXT_EIP_OFFSET       0xB8
#define EXDBG_CONTEXT_ESP_OFFSET       0xC4

EXDBG_IMPORT DWORD   WINAPI GetLastError(void);
EXDBG_IMPORT HANDLE  WINAPI GetCurrentProcess(void);
EXDBG_IMPORT DWORD   WINAPI GetCurrentThreadId(void);
EXDBG_IMPORT HMODULE WINAPI LoadLibraryA(LPCSTR name);
EXDBG_IMPORT FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
EXDBG_IMPORT BOOL    WINAPI FreeLibrary(HMODULE module);
EXDBG_IMPORT BOOL    WINAPI GetVersionExA(EXDBG_OSVERSIONINFOEXA *info);
EXDBG_IMPORT BOOL    WINAPI GetVersionExW(EXDBG_OSVERSIONINFOW *info);
EXDBG_IMPORT VOID    WINAPI GetSystemInfo(SYSTEM_INFO *info);
EXDBG_IMPORT VOID    WINAPI GetSystemTimeAsFileTime(FILETIME *time);
EXDBG_IMPORT HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share, PVOID security,
                                        DWORD disposition, DWORD flags, HANDLE templateFile);
EXDBG_IMPORT DWORD   WINAPI GetFileSize(HANDLE file, LPDWORD high);
EXDBG_IMPORT HANDLE  WINAPI CreateFileMappingA(HANDLE file, PVOID security, DWORD protect,
                                               DWORD maximumHigh, DWORD maximumLow, LPCSTR name);
EXDBG_IMPORT LPVOID  WINAPI MapViewOfFile(HANDLE mapping, DWORD access, DWORD offsetHigh,
                                          DWORD offsetLow, SIZE_T bytes);
EXDBG_IMPORT BOOL    WINAPI UnmapViewOfFile(LPCVOID view);
EXDBG_IMPORT BOOL    WINAPI CloseHandle(HANDLE handle);
EXDBG_IMPORT BOOL    WINAPI ReadProcessMemory(HANDLE process, LPCVOID address, LPVOID buffer,
                                              SIZE_T bytes, SIZE_T *bytesRead);
EXDBG_IMPORT SIZE_T  WINAPI VirtualQueryEx(HANDLE process, LPCVOID address,
                                           MEMORY_BASIC_INFORMATION *info, SIZE_T length);
EXDBG_IMPORT BOOL    WINAPI GetThreadContext(HANDLE thread, PVOID context);
EXDBG_IMPORT DWORD   WINAPI SuspendThread(HANDLE thread);
EXDBG_IMPORT DWORD   WINAPI ResumeThread(HANDLE thread);
EXDBG_IMPORT BOOL    WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess,
                                            HANDLE *target, DWORD access, BOOL inherit, DWORD options);
EXDBG_IMPORT DWORD   WINAPI SetFilePointer(HANDLE file, LONG distance, LONG *distanceHigh, DWORD method);
EXDBG_IMPORT BOOL    WINAPI WriteFile(HANDLE file, LPCVOID data, DWORD bytes, LPDWORD written, PVOID overlapped);
EXDBG_IMPORT HANDLE  WINAPI GetProcessHeap(void);
EXDBG_IMPORT LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
EXDBG_IMPORT BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID block);
EXDBG_IMPORT DWORD   WINAPI GetFileVersionInfoSizeW(LPCWSTR file, LPDWORD handle);
EXDBG_IMPORT BOOL    WINAPI GetFileVersionInfoW(LPCWSTR file, DWORD handle, DWORD bytes, LPVOID data);
EXDBG_IMPORT BOOL    WINAPI VerQueryValueA(LPCVOID block, LPCSTR subBlock, LPVOID *buffer, UINT *length);

#define EXDBG_GENERIC_READ             0x80000000UL
#define EXDBG_FILE_SHARE_READ_WRITE    0x00000003UL
#define EXDBG_OPEN_EXISTING            3
#define EXDBG_INVALID_HANDLE_VALUE     ((HANDLE)(LONG_PTR)-1)
#define EXDBG_INVALID_FILE_SIZE        0xFFFFFFFFUL
#define EXDBG_PAGE_READONLY            0x02
#define EXDBG_FILE_MAP_READ            0x04
#define EXDBG_HEAP_ZERO_MEMORY         0x00000008UL
#define EXDBG_FILE_BEGIN               0
#define EXDBG_FILE_CURRENT             1
#define EXDBG_DUPLICATE_SAME_ACCESS    0x00000002UL
#define EXDBG_TH32CS_SNAPTHREAD        0x00000004UL
#define EXDBG_OBJ_INHERIT              0x00000002UL
#define EXDBG_ThreadBasicInformation   0
#define EXDBG_ProcessBasicInformation  0
#define EXDBG_ProcessHandleCount       20
#define EXDBG_ObjectBasicInformation   0
#define EXDBG_ObjectNameInformation    1
#define EXDBG_ObjectTypeInformation    2

typedef BOOL    (WINAPI *PFN_EnumProcessModules)(HANDLE, HMODULE *, DWORD, LPDWORD);
typedef DWORD   (WINAPI *PFN_GetModuleFileNameExW)(HANDLE, HMODULE, LPWSTR, DWORD);
typedef HANDLE  (WINAPI *PFN_OpenThread)(DWORD, BOOL, DWORD);
typedef HANDLE  (WINAPI *PFN_CreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL    (WINAPI *PFN_Thread32First)(HANDLE, EXDBG_THREADENTRY32 *);
typedef BOOL    (WINAPI *PFN_Thread32Next)(HANDLE, EXDBG_THREADENTRY32 *);
typedef DWORD   (WINAPI *PFN_GetLongPathNameW)(LPCWSTR, LPWSTR, DWORD);
typedef BOOL    (WINAPI *PFN_GetProcessTimes)(HANDLE, FILETIME *, FILETIME *, FILETIME *, FILETIME *);
typedef NTSTATUS (WINAPI *PFN_NtOpenThread)(HANDLE *, DWORD, EXDBG_OBJECT_ATTRIBUTES *, EXDBG_CLIENT_ID *);
typedef NTSTATUS (WINAPI *PFN_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryInformationProcess2)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);

/* The provider's state. */
struct _EXDBG_SYSTEM {
    DWORD    PlatformId;
    DWORD    BuildNumber;
    HMODULE  Psapi;
    PFN_EnumProcessModules        EnumProcessModules;
    PFN_GetModuleFileNameExW      GetModuleFileNameExW;
    HMODULE  Kernel32;
    PFN_OpenThread                OpenThread;
    PFN_CreateToolhelp32Snapshot  CreateToolhelp32Snapshot;
    PFN_Thread32First             Thread32First;
    PFN_Thread32Next              Thread32Next;
    PFN_GetLongPathNameW          GetLongPathNameW;
    PFN_GetProcessTimes           GetProcessTimes;
    HMODULE  Ntdll;
    PFN_NtOpenThread              NtOpenThread;
    PFN_NtQueryInformationProcess2 NtQueryInformationProcess;
    PFN_NtQueryInformationThread  NtQueryInformationThread;
    PFN_NtQueryObject             NtQueryObject;
    /* One process enumeration. */
    HANDLE   ProcessHandle;
    DWORD    ProcessId;
    HANDLE   Snapshot;
    DWORD    ThreadsEnumerated;
    DWORD    ModulesEnumerated;
    HMODULE *ModuleHandles;
    DWORD    ModuleCount;
    /* One handle enumeration. */
    HANDLE   HandleProcess;
    DWORD    NextHandleValue;
};

#define EXDBG_MODULE_HANDLE_BYTES      0x4000

/*---------------------------------------------------------------------------
  Status, memory, the output file.
---------------------------------------------------------------------------*/
HRESULT ExDbgLastErrorHr(void)
{
    DWORD error = GetLastError();
    if (error == 0) return EXDBG_E_FAIL;
    if ((LONG)error <= 0) return (HRESULT)error;
    return (HRESULT)((error & 0xFFFF) | 0x80070000UL);
}

static HRESULT NtStatusHr(NTSTATUS status)
{
    return (HRESULT)((DWORD)status | EXDBG_FACILITY_NT_BIT);
}

static ULONG64 SignExtend(DWORD value) { return (ULONG64)(long long)(LONG)value; }

void *ExDbgSystemAllocate(DWORD bytes)
{
    return HeapAlloc(GetProcessHeap(), EXDBG_HEAP_ZERO_MEMORY, bytes);
}

void ExDbgSystemFree(void *block)
{
    if (block != NULL) HeapFree(GetProcessHeap(), 0, block);
}

static HRESULT SeekFile(HANDLE file, DWORD method, DWORD offset, DWORD *position)
{
    LONG high = 0;
    DWORD low = SetFilePointer(file, (LONG)offset, &high, method);
    if (low == 0xFFFFFFFFUL && GetLastError() != 0) return ExDbgLastErrorHr();
    if (position != NULL) *position = low;
    return EXDBG_S_OK;
}

HRESULT ExDbgOutputSeek(HANDLE file, DWORD offset) { return SeekFile(file, EXDBG_FILE_BEGIN, offset, NULL); }
HRESULT ExDbgOutputTell(HANDLE file, DWORD *offset) { return SeekFile(file, EXDBG_FILE_CURRENT, 0, offset); }

HRESULT ExDbgOutputWrite(HANDLE file, const void *data, DWORD bytes)
{
    DWORD written = 0;
    if (!WriteFile(file, data, bytes, &written, NULL)) return ExDbgLastErrorHr();
    return written != bytes ? EXDBG_E_WRITE_FAULT : EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  Creation (XP: FUN_59a8e921 picks the provider, FUN_59a8f688 and
  FUN_59a8d713 initialise it -- never failing: what is missing makes the
  method that needs it return E_NOTIMPL).
---------------------------------------------------------------------------*/
HRESULT ExDbgSystemCreate(EXDBG_SYSTEM **created)
{
    EXDBG_OSVERSIONINFOEXA version;
    EXDBG_SYSTEM *system;
    BYTE *clear = (BYTE *)&version;
    DWORD index;

    *created = NULL;
    for (index = 0; index < sizeof(version); index++) clear[index] = 0;
    version.dwOSVersionInfoSize = 0x94;                    /* OSVERSIONINFOA */
    if (!GetVersionExA(&version)) return ExDbgLastErrorHr();
    system = (EXDBG_SYSTEM *)ExDbgSystemAllocate(sizeof(EXDBG_SYSTEM));
    if (system == NULL) return EXDBG_E_OUTOFMEMORY;
    system->PlatformId = version.dwPlatformId;
    system->BuildNumber = version.dwBuildNumber;

    system->Psapi = LoadLibraryA("psapi.dll");
    if (system->Psapi != NULL) {
        system->EnumProcessModules = (PFN_EnumProcessModules)GetProcAddress(system->Psapi, "EnumProcessModules");
        system->GetModuleFileNameExW = (PFN_GetModuleFileNameExW)GetProcAddress(system->Psapi, "GetModuleFileNameExW");
    }
    system->Kernel32 = LoadLibraryA("kernel32.dll");
    if (system->Kernel32 != NULL) {
        system->OpenThread = (PFN_OpenThread)GetProcAddress(system->Kernel32, "OpenThread");
        system->Thread32First = (PFN_Thread32First)GetProcAddress(system->Kernel32, "Thread32First");
        system->Thread32Next = (PFN_Thread32Next)GetProcAddress(system->Kernel32, "Thread32Next");
        system->CreateToolhelp32Snapshot =
            (PFN_CreateToolhelp32Snapshot)GetProcAddress(system->Kernel32, "CreateToolhelp32Snapshot");
        system->GetLongPathNameW = (PFN_GetLongPathNameW)GetProcAddress(system->Kernel32, "GetLongPathNameW");
        system->GetProcessTimes = (PFN_GetProcessTimes)GetProcAddress(system->Kernel32, "GetProcessTimes");
    }
    system->Ntdll = LoadLibraryA("ntdll.dll");
    if (system->Ntdll != NULL) {
        system->NtOpenThread = (PFN_NtOpenThread)GetProcAddress(system->Ntdll, "NtOpenThread");
        system->NtQueryInformationProcess =
            (PFN_NtQueryInformationProcess2)GetProcAddress(system->Ntdll, "NtQueryInformationProcess");
        system->NtQueryInformationThread =
            (PFN_NtQueryInformationThread)GetProcAddress(system->Ntdll, "NtQueryInformationThread");
        system->NtQueryObject = (PFN_NtQueryObject)GetProcAddress(system->Ntdll, "NtQueryObject");
    }
    system->Snapshot = EXDBG_INVALID_HANDLE_VALUE;
    *created = system;
    return EXDBG_S_OK;
}

void ExDbgSystemDestroy(EXDBG_SYSTEM *system)
{
    if (system == NULL) return;
    if (system->Ntdll != NULL) FreeLibrary(system->Ntdll);
    if (system->Psapi != NULL) FreeLibrary(system->Psapi);
    if (system->Kernel32 != NULL) FreeLibrary(system->Kernel32);
    ExDbgSystemFree(system->ModuleHandles);
    ExDbgSystemFree(system);
}

/*---------------------------------------------------------------------------
  The machine and Windows.
---------------------------------------------------------------------------*/
#define EXDBG_SECONDS_1601_TO_1970   11644473600ULL

HRESULT ExDbgSystemGetTimeDateStamp(EXDBG_SYSTEM *system, DWORD *timeDateStamp)
{
    FILETIME now;
    ULONG64 ticks;
    (void)system;
    GetSystemTimeAsFileTime(&now);
    ticks = ((ULONG64)now.dwHighDateTime << 32) | now.dwLowDateTime;
    *timeDateStamp = (DWORD)(ExDbgDivide64(ticks, 10000000UL) - EXDBG_SECONDS_1601_TO_1970);
    return EXDBG_S_OK;
}

/* XP: FUN_59a8d81c / FUN_59a8bd98 -- the machine type of the processor. */
HRESULT ExDbgSystemGetCpuType(EXDBG_SYSTEM *system, DWORD *cpuType)
{
    SYSTEM_INFO info;
    (void)system;
    GetSystemInfo(&info);
    switch (info.wProcessorArchitecture) {
    case 0: *cpuType = 0x014C; break;         /* PROCESSOR_ARCHITECTURE_INTEL -> IMAGE_FILE_MACHINE_I386 */
    case 2: *cpuType = 0x0184; break;         /* ALPHA */
    case 5: *cpuType = 0x01C0; break;         /* ARM */
    case 6: *cpuType = 0x0200; break;         /* IA64 */
    case 7: *cpuType = 0x0284; break;         /* ALPHA64 */
    case 9: *cpuType = 0x8664; break;         /* AMD64 */
    default: *cpuType = 0; return EXDBG_E_INVALIDARG;
    }
    return EXDBG_S_OK;
}

/* CPUID (XP: FUN_59a8d859 under an exception handler; every processor
   Windows 2000 runs on has the instruction). */
static void Cpuid(DWORD leaf, DWORD *eax, DWORD *ebx, DWORD *ecx, DWORD *edx)
{
    DWORD a, b, c, d;
    __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(leaf), "c"(0));
    if (eax) *eax = a;
    if (ebx) *ebx = b;
    if (ecx) *ecx = c;
    if (edx) *edx = d;
}

/* XP: FUN_59a8d94b and the C runtime's GetCpuInformation: the vendor string
   (EBX, EDX, ECX of leaf 0), leaf 1's version (EAX) and features (EDX), and
   AMD's extended features (EDX of 0x80000001) on AuthenticAMD. */
void ExDbgSystemGetCpuInfo(EXDBG_SYSTEM *system, WORD *architecture, WORD *level,
                           WORD *revision, BYTE *processors, DWORD cpu[6])
{
    SYSTEM_INFO info;
    DWORD index;
    (void)system;
    GetSystemInfo(&info);
    *architecture = info.wProcessorArchitecture;
    *level = info.wProcessorLevel;
    *revision = info.wProcessorRevision;
    *processors = (BYTE)info.dwNumberOfProcessors;
    for (index = 0; index < 6; index++) cpu[index] = 0;
    Cpuid(0, NULL, &cpu[0], &cpu[2], &cpu[1]);
    Cpuid(1, &cpu[3], NULL, NULL, &cpu[4]);
    if (cpu[0] == 0x68747541UL && cpu[1] == 0x69746E65UL && cpu[2] == 0x444D4163UL)
        Cpuid(0x80000001UL, NULL, NULL, NULL, &cpu[5]);
}

/* XP: FUN_59a8da38 -- OSVERSIONINFOEXA, else the plain structure (no product
   type or suite mask then). */
HRESULT ExDbgSystemGetOsInfo(EXDBG_SYSTEM *system, DWORD *platformId, DWORD *majorVersion,
                             DWORD *minorVersion, DWORD *buildNumber, WORD *productType,
                             WORD *suiteMask)
{
    EXDBG_OSVERSIONINFOEXA version;
    BYTE *clear = (BYTE *)&version;
    DWORD index;
    (void)system;
    for (index = 0; index < sizeof(version); index++) clear[index] = 0;
    version.dwOSVersionInfoSize = sizeof(version);
    if (!GetVersionExA(&version)) {
        for (index = 0; index < sizeof(version); index++) clear[index] = 0;
        version.dwOSVersionInfoSize = 0x94;
        if (!GetVersionExA(&version)) return ExDbgLastErrorHr();
    }
    *platformId = version.dwPlatformId;
    *majorVersion = version.dwMajorVersion;
    *minorVersion = version.dwMinorVersion;
    *buildNumber = version.dwBuildNumber;
    *productType = version.wProductType;
    *suiteMask = version.wSuiteMask;
    return EXDBG_S_OK;
}

/* XP: FUN_59a8db41. */
HRESULT ExDbgSystemGetCsdString(EXDBG_SYSTEM *system, WCHAR *buffer, int chars)
{
    EXDBG_OSVERSIONINFOW version;
    (void)system;
    version.dwOSVersionInfoSize = sizeof(version);
    if (!GetVersionExW(&version)) return ExDbgLastErrorHr();
    ExDbgCopyWide(buffer, version.szCSDVersion, chars);
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  Module files and images.
---------------------------------------------------------------------------*/

/* XP: FUN_59a8dbf8 -- the module's file mapped read-only; the path it
   reports is the long path name. A failure anywhere fails the whole call. */
HRESULT ExDbgSystemOpenMapping(EXDBG_SYSTEM *system, const WCHAR *path, DWORD *fileSize,
                               WCHAR *fullPath, int fullPathChars, const BYTE **view)
{
    HANDLE file, mapping;
    LPVOID mapped;
    HRESULT result;

    *view = NULL;
    file = CreateFileW(path, EXDBG_GENERIC_READ, EXDBG_FILE_SHARE_READ_WRITE, NULL,
                       EXDBG_OPEN_EXISTING, 0, NULL);
    if (file == NULL || file == EXDBG_INVALID_HANDLE_VALUE) return ExDbgLastErrorHr();
    if (fullPath != NULL && fullPathChars > 0) {
        DWORD length = 0;
        if (system->GetLongPathNameW != NULL)
            length = system->GetLongPathNameW(path, fullPath, (DWORD)fullPathChars);
        if (length == 0 || length >= (DWORD)fullPathChars) ExDbgCopyWide(fullPath, path, fullPathChars);
    }
    *fileSize = GetFileSize(file, NULL);
    if (*fileSize == EXDBG_INVALID_FILE_SIZE) {
        CloseHandle(file);
        return ExDbgLastErrorHr();
    }
    mapping = CreateFileMappingA(file, NULL, EXDBG_PAGE_READONLY, 0, 0, NULL);
    if (mapping == NULL) {
        result = ExDbgLastErrorHr();
        CloseHandle(file);
        return result;
    }
    mapped = MapViewOfFile(mapping, EXDBG_FILE_MAP_READ, 0, 0, 0);
    result = mapped != NULL ? EXDBG_S_OK : ExDbgLastErrorHr();
    CloseHandle(mapping);
    CloseHandle(file);
    *view = (const BYTE *)mapped;
    return result;
}

void ExDbgSystemCloseMapping(EXDBG_SYSTEM *system, const BYTE *view)
{
    (void)system;
    UnmapViewOfFile(view);
}

/* XP: FUN_59a8de3a -- the first 0x200 bytes of the image in memory. */
HRESULT ExDbgSystemGetImageHeaderInfo(EXDBG_SYSTEM *system, HANDLE process, ULONG64 base,
                                      DWORD *sizeOfImage, DWORD *checkSum, DWORD *timeDateStamp)
{
    BYTE headers[0x200];
    SIZE_T bytesRead = 0;
    (void)system;
    if (!ReadProcessMemory(process, (LPCVOID)(ULONG_PTR)base, headers, sizeof(headers), &bytesRead))
        return ExDbgLastErrorHr();
    if (bytesRead < sizeof(headers)) return EXDBG_E_READ_FAULT;
    if (!ExDbgParseNtHeaders(headers, sizeof(headers), sizeOfImage, checkSum, timeDateStamp, NULL, NULL))
        return EXDBG_E_BAD_IMAGE;
    return EXDBG_S_OK;
}

/* XP: FUN_59a8df10 -- the fixed part of the file's version resource. */
HRESULT ExDbgSystemGetImageVersionInfo(EXDBG_SYSTEM *system, const WCHAR *path,
                                       EXDBG_FIXED_FILE_INFO *versionInfo)
{
    DWORD handle = 0, bytes;
    BYTE *data;
    LPVOID fixed = NULL;
    UINT length = 0;
    HRESULT result;
    (void)system;
    bytes = GetFileVersionInfoSizeW(path, &handle);
    if (bytes == 0) return ExDbgLastErrorHr();
    data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, bytes);
    if (data == NULL) return EXDBG_E_OUTOFMEMORY;
    if (GetFileVersionInfoW(path, 0, bytes, data) &&
        VerQueryValueA(data, "\\", &fixed, &length) && length == sizeof(EXDBG_FIXED_FILE_INFO)) {
        *versionInfo = *(const EXDBG_FIXED_FILE_INFO *)fixed;
        result = EXDBG_S_OK;
    } else {
        result = ExDbgLastErrorHr();
    }
    HeapFree(GetProcessHeap(), 0, data);
    return result;
}

/*---------------------------------------------------------------------------
  Threads.
---------------------------------------------------------------------------*/

/* XP: FUN_59a8f752 -- kernel32's OpenThread, else NtOpenThread. */
HRESULT ExDbgSystemOpenThread(EXDBG_SYSTEM *system, DWORD access, BOOL inherit,
                              DWORD threadId, HANDLE *thread)
{
    if (system->OpenThread != NULL) {
        *thread = system->OpenThread(access, inherit, threadId);
        if (*thread != NULL) return EXDBG_S_OK;
    }
    if (system->NtOpenThread != NULL) {
        EXDBG_OBJECT_ATTRIBUTES attributes;
        EXDBG_CLIENT_ID client;
        NTSTATUS status;
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = NULL;
        attributes.ObjectName = NULL;
        attributes.Attributes = inherit ? EXDBG_OBJ_INHERIT : 0;
        attributes.SecurityDescriptor = NULL;
        attributes.SecurityQualityOfService = NULL;
        client.UniqueProcess = NULL;
        client.UniqueThread = (HANDLE)(ULONG_PTR)threadId;
        status = system->NtOpenThread(thread, access, &attributes, &client);
        return status >= 0 ? EXDBG_S_OK : NtStatusHr(status);
    }
    return EXDBG_E_NOTIMPL;
}

void ExDbgSystemCloseThread(EXDBG_SYSTEM *system, HANDLE thread) { (void)system; CloseHandle(thread); }
DWORD ExDbgSystemGetCurrentThreadId(EXDBG_SYSTEM *system) { (void)system; return GetCurrentThreadId(); }
DWORD ExDbgSystemSuspendThread(EXDBG_SYSTEM *system, HANDLE thread) { (void)system; return SuspendThread(thread); }
void ExDbgSystemResumeThread(EXDBG_SYSTEM *system, HANDLE thread) { (void)system; ResumeThread(thread); }

/* XP: FUN_59a8e165 -- the full context; the instruction and stack pointers
   sign-extended. */
HRESULT ExDbgSystemGetThreadContext(EXDBG_SYSTEM *system, HANDLE thread, BYTE *context,
                                    DWORD contextSize, ULONG64 *instructionPointer,
                                    ULONG64 *stackPointer)
{
    DWORD full[EXDBG_X86_CONTEXT_SIZE / 4];
    DWORD index;
    (void)system;
    if (contextSize > EXDBG_X86_CONTEXT_SIZE) return EXDBG_E_INVALIDARG;
    full[0] = EXDBG_CONTEXT_ALL;
    if (!GetThreadContext(thread, full)) return ExDbgLastErrorHr();
    for (index = 0; index < contextSize; index++) context[index] = ((const BYTE *)full)[index];
    *instructionPointer = SignExtend(full[EXDBG_CONTEXT_EIP_OFFSET / 4]);
    *stackPointer = SignExtend(full[EXDBG_CONTEXT_ESP_OFFSET / 4]);
    return EXDBG_S_OK;
}

/* XP: FUN_59a8f527 = FUN_59a8f7da (the TEB through ntdll; a TEB is a page)
   + FUN_59a8e892 (the stack bounds from the TEB's NT_TIB). */
HRESULT ExDbgSystemGetThreadInfo(EXDBG_SYSTEM *system, HANDLE process, HANDLE thread,
                                 ULONG64 *teb, DWORD *tebSize, ULONG64 *stackBase,
                                 ULONG64 *stackLimit)
{
    EXDBG_THREAD_BASIC_INFORMATION basic;
    DWORD tib[7];                     /* NT_TIB: ExceptionList, StackBase, StackLimit, ... */
    NTSTATUS status;
    HRESULT result;
    if (system->NtQueryInformationThread == NULL) return EXDBG_E_NOTIMPL;
    status = system->NtQueryInformationThread(thread, EXDBG_ThreadBasicInformation, &basic,
                                              sizeof(basic), NULL);
    if (status < 0) {
        *teb = 0;
        *tebSize = 0;
        return NtStatusHr(status);
    }
    *teb = SignExtend((DWORD)(ULONG_PTR)basic.TebBaseAddress);
    *tebSize = 0x1000;
    result = ExDbgSystemReadMemory(system, process, *teb, tib, sizeof(tib));
    if (result != EXDBG_S_OK) return result;
    *stackBase = SignExtend(tib[1]);
    *stackLimit = SignExtend(tib[2]);
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  The process.
---------------------------------------------------------------------------*/

/* XP: FUN_59a8f836 -- the PEB through ntdll (0x210 bytes of it). */
HRESULT ExDbgSystemGetPeb(EXDBG_SYSTEM *system, HANDLE process, ULONG64 *peb, DWORD *pebSize)
{
    PROCESS_BASIC_INFORMATION basic;
    NTSTATUS status;
    if (system->NtQueryInformationProcess == NULL) return EXDBG_E_NOTIMPL;
    status = system->NtQueryInformationProcess(process, EXDBG_ProcessBasicInformation, &basic,
                                               sizeof(basic), NULL);
    if (status < 0) {
        *peb = 0;
        *pebSize = 0;
        return NtStatusHr(status);
    }
    *peb = SignExtend((DWORD)(ULONG_PTR)basic.PebBaseAddress);
    *pebSize = 0x210;
    return EXDBG_S_OK;
}

/* XP: FUN_59a8e232 (GetProcessTimes' third and fourth arguments, kernel and
   user time, in that order). */
HRESULT ExDbgSystemGetProcessTimes(EXDBG_SYSTEM *system, HANDLE process, ULONG64 *createTime,
                                   ULONG64 *kernelTime, ULONG64 *userTime)
{
    FILETIME create, exitTime, kernel, user;
    if (system->GetProcessTimes == NULL) return EXDBG_E_NOTIMPL;
    if (!system->GetProcessTimes(process, &create, &exitTime, &kernel, &user)) return ExDbgLastErrorHr();
    *createTime = ((ULONG64)create.dwHighDateTime << 32) | create.dwLowDateTime;
    *kernelTime = ((ULONG64)kernel.dwHighDateTime << 32) | kernel.dwLowDateTime;
    *userTime = ((ULONG64)user.dwHighDateTime << 32) | user.dwLowDateTime;
    return EXDBG_S_OK;
}

/* XP: FUN_59a8e295 -- page by page; an error only when nothing was read. */
HRESULT ExDbgSystemReadMemoryPartial(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address,
                                     void *buffer, DWORD bytes, DWORD *bytesRead)
{
    DWORD at = (DWORD)address, done = 0;
    BYTE *into = (BYTE *)buffer;
    HRESULT result = EXDBG_S_OK;
    (void)system;
    while (bytes != 0) {
        DWORD chunk = 0x1000 - (at & 0xFFF);
        SIZE_T got = 0;
        if (bytes < chunk) chunk = bytes;
        if (!ReadProcessMemory(process, (LPCVOID)(ULONG_PTR)at, into, chunk, &got)) {
            if (done == 0) result = ExDbgLastErrorHr();
            break;
        }
        done += (DWORD)got;
        at += (DWORD)got;
        into += got;
        bytes -= (DWORD)got;
    }
    *bytesRead = done;
    return result;
}

/* XP: FUN_59a8e331 -- all or nothing. */
HRESULT ExDbgSystemReadMemory(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address,
                              void *buffer, DWORD bytes)
{
    DWORD done = 0;
    HRESULT result = ExDbgSystemReadMemoryPartial(system, process, address, buffer, bytes, &done);
    if (result == EXDBG_S_OK && done != bytes) result = EXDBG_E_READ_FAULT;
    return result;
}

/* XP: FUN_59a8e36a. */
HRESULT ExDbgSystemQueryVirtual(EXDBG_SYSTEM *system, HANDLE process, ULONG64 address,
                                ULONG64 *base, ULONG64 *size, DWORD *protect, DWORD *state,
                                DWORD *type)
{
    MEMORY_BASIC_INFORMATION info;
    (void)system;
    if (VirtualQueryEx(process, (LPCVOID)(ULONG_PTR)(DWORD)address, &info, sizeof(info)) == 0)
        return ExDbgLastErrorHr();
    *base = SignExtend((DWORD)(ULONG_PTR)info.BaseAddress);
    *size = info.RegionSize;
    *protect = info.Protect;
    *state = info.State;
    *type = info.Type;
    return EXDBG_S_OK;
}

/*---------------------------------------------------------------------------
  Enumerating threads and modules (XP's Windows 2000 provider: FUN_59a8fef1,
  FUN_59a8ec21, FUN_59a8ffd3, FUN_59a9005d).
---------------------------------------------------------------------------*/
static void CloseProcessEnum(EXDBG_SYSTEM *system)
{
    if (system->Snapshot != EXDBG_INVALID_HANDLE_VALUE) CloseHandle(system->Snapshot);
    system->Snapshot = EXDBG_INVALID_HANDLE_VALUE;
}

HRESULT ExDbgSystemStartProcessEnum(EXDBG_SYSTEM *system, HANDLE process, DWORD processId)
{
    DWORD needed = 0;
    if (system->EnumProcessModules == NULL || system->GetModuleFileNameExW == NULL)
        return EXDBG_E_NOTIMPL;
    if (system->CreateToolhelp32Snapshot == NULL) return EXDBG_E_NOTIMPL;
    /* Windows 2000's Toolhelp lists the threads of every process; they are
       filtered by owner as they are read. */
    system->Snapshot = system->CreateToolhelp32Snapshot(EXDBG_TH32CS_SNAPTHREAD, processId);
    if (system->Snapshot == EXDBG_INVALID_HANDLE_VALUE) return ExDbgLastErrorHr();
    system->ThreadsEnumerated = 0;
    system->ModulesEnumerated = 0;
    system->ProcessHandle = process;
    system->ProcessId = processId;

    system->ModuleHandles = (HMODULE *)HeapAlloc(GetProcessHeap(), 0, EXDBG_MODULE_HANDLE_BYTES);
    if (system->ModuleHandles == NULL) {
        CloseProcessEnum(system);
        return EXDBG_E_OUTOFMEMORY;
    }
    if (!system->EnumProcessModules(process, system->ModuleHandles, EXDBG_MODULE_HANDLE_BYTES, &needed)) {
        HRESULT result = ExDbgLastErrorHr();
        CloseProcessEnum(system);
        ExDbgSystemFree(system->ModuleHandles);
        system->ModuleHandles = NULL;
        return result;
    }
    /* (XP takes needed / 4 even beyond its 4096-entry buffer; a process
       with more modules than that does not exist on Windows 2000.) */
    system->ModuleCount = needed / sizeof(HMODULE);
    if (system->ModuleCount > EXDBG_MODULE_HANDLE_BYTES / sizeof(HMODULE))
        system->ModuleCount = EXDBG_MODULE_HANDLE_BYTES / sizeof(HMODULE);
    return EXDBG_S_OK;
}

static HRESULT NextThreadOfProcess(EXDBG_SYSTEM *system, EXDBG_THREADENTRY32 *entry, BOOL first)
{
    for (;;) {
        BOOL found;
        entry->dwSize = sizeof(*entry);
        found = first ? system->Thread32First(system->Snapshot, entry)
                      : system->Thread32Next(system->Snapshot, entry);
        if (!found) return ExDbgLastErrorHr();
        if (entry->th32OwnerProcessID == system->ProcessId) return EXDBG_S_OK;
        first = FALSE;
    }
}

/* EXDBG_S_FALSE when there are no more -- for whatever reason the list ends. */
HRESULT ExDbgSystemEnumThreads(EXDBG_SYSTEM *system, DWORD *threadId)
{
    EXDBG_THREADENTRY32 entry;
    if (system->Thread32First == NULL || system->Thread32Next == NULL) return EXDBG_S_FALSE;
    if (NextThreadOfProcess(system, &entry, system->ThreadsEnumerated == 0) != EXDBG_S_OK)
        return EXDBG_S_FALSE;
    *threadId = entry.th32ThreadID;
    system->ThreadsEnumerated++;
    return EXDBG_S_OK;
}

/* "\??\C:\..." -> "C:\...", "\??\UNC\server\..." -> "\\server\..." (XP:
   FUN_59a8fdf7: psapi can return the NT form of a path). */
static void StripNtPrefix(WCHAR *path)
{
    DWORD length, index;
    if (path[0] != '\\' || path[1] != '?' || path[2] != '?' || path[3] != '\\') return;
    length = ExDbgWideLength(path);
    if (path[4] == 'U' && path[5] == 'N' && path[6] == 'C' && path[7] == '\\') {
        for (index = 0; index <= length - 7; index++) path[1 + index] = path[7 + index];
    } else {
        for (index = 0; index <= length - 4; index++) path[index] = path[4 + index];
    }
}

HRESULT ExDbgSystemEnumModules(EXDBG_SYSTEM *system, ULONG64 *base, WCHAR *path, int chars)
{
    HMODULE module;
    if (system->ModulesEnumerated >= system->ModuleCount) return EXDBG_S_FALSE;
    module = system->ModuleHandles[system->ModulesEnumerated];
    *base = SignExtend((DWORD)(ULONG_PTR)module);
    if (system->GetModuleFileNameExW(system->ProcessHandle, module, path, (DWORD)chars) == 0)
        return ExDbgLastErrorHr();
    StripNtPrefix(path);
    system->ModulesEnumerated++;
    return EXDBG_S_OK;
}

void ExDbgSystemFinishProcessEnum(EXDBG_SYSTEM *system)
{
    ExDbgSystemFree(system->ModuleHandles);
    system->ModuleHandles = NULL;
    CloseProcessEnum(system);
}

/*---------------------------------------------------------------------------
  Handles (XP: FUN_59a8fa95, FUN_59a8fae6): every handle value of the
  target from 4 up, duplicated into this process and described through
  ntdll; a file's name is not asked for (querying it can block).
---------------------------------------------------------------------------*/
#define EXDBG_LAST_HANDLE_VALUE   0x00FFFFFFUL
#define EXDBG_OBJECT_INFO_BYTES   0x400

HRESULT ExDbgSystemStartHandleEnum(EXDBG_SYSTEM *system, HANDLE process, DWORD processId,
                                   DWORD *handleCount)
{
    NTSTATUS status;
    (void)processId;
    if (system->NtQueryInformationProcess == NULL || system->NtQueryObject == NULL) return EXDBG_E_NOTIMPL;
    status = system->NtQueryInformationProcess(process, EXDBG_ProcessHandleCount, handleCount, 4, NULL);
    if (status < 0) return NtStatusHr(status);
    system->HandleProcess = process;
    system->NextHandleValue = 4;
    return EXDBG_S_OK;
}

/* A UNICODE_STRING into a buffer of so many characters, truncated, always
   terminated. */
static void CopyCountedString(const EXDBG_UNICODE_STRING *source, WCHAR *target, int chars)
{
    DWORD bytes = source->Length, limit = (DWORD)chars * 2 - 2, index;
    if (bytes > limit) bytes = limit;
    for (index = 0; index < bytes / 2; index++) target[index] = source->Buffer[index];
    target[bytes / 2] = 0;
}

HRESULT ExDbgSystemEnumHandles(EXDBG_SYSTEM *system, ULONG64 *handle, DWORD *attributes,
                               DWORD *grantedAccess, DWORD *handleCount, DWORD *pointerCount,
                               WCHAR *typeName, int typeNameChars, WCHAR *objectName,
                               int objectNameChars)
{
    static const WCHAR fileTypeName[] = { 'F', 'i', 'l', 'e', 0 };
    DWORD information[EXDBG_OBJECT_INFO_BYTES / 4];
    const EXDBG_UNICODE_STRING *text = (const EXDBG_UNICODE_STRING *)information;

    for (; system->NextHandleValue <= EXDBG_LAST_HANDLE_VALUE; system->NextHandleValue += 4) {
        HANDLE duplicate = NULL;
        EXDBG_OBJECT_BASIC_INFORMATION basic;
        if (!DuplicateHandle(system->HandleProcess, (HANDLE)(ULONG_PTR)system->NextHandleValue,
                             GetCurrentProcess(), &duplicate, 0, FALSE, EXDBG_DUPLICATE_SAME_ACCESS))
            continue;
        if (system->NtQueryObject(duplicate, EXDBG_ObjectBasicInformation, &basic, sizeof(basic), NULL) < 0 ||
            system->NtQueryObject(duplicate, EXDBG_ObjectTypeInformation, information,
                                  EXDBG_OBJECT_INFO_BYTES, NULL) < 0) {
            CloseHandle(duplicate);
            continue;
        }
        CopyCountedString(text, typeName, typeNameChars);
        if (ExDbgCompareWide(typeName, fileTypeName) == 0 ||
            system->NtQueryObject(duplicate, EXDBG_ObjectNameInformation, information,
                                  EXDBG_OBJECT_INFO_BYTES, NULL) < 0 ||
            text->Buffer == NULL)
            objectName[0] = 0;
        else
            CopyCountedString(text, objectName, objectNameChars);
        *handle = system->NextHandleValue;
        *attributes = basic.Attributes;
        *grantedAccess = basic.GrantedAccess;
        *handleCount = basic.HandleCount;
        *pointerCount = basic.PointerCount;
        CloseHandle(duplicate);
        system->NextHandleValue += 4;
        return EXDBG_S_OK;
    }
    return EXDBG_S_FALSE;
}

void ExDbgSystemFinishHandleEnum(EXDBG_SYSTEM *system) { (void)system; }

/*---------------------------------------------------------------------------
  What the PEB and a TEB point at (MiniDumpWithProcessThreadData).
---------------------------------------------------------------------------*/

/* A counted string of the process parameters: its characters. */
static void AddStringMemory(EXDBG_DUMP *dump, EXDBG_PROCESS *process, DWORD type, const BYTE *at)
{
    WORD length = (WORD)(at[0] | (at[1] << 8));
    DWORD buffer = at[4] | (at[5] << 8) | (at[6] << 16) | ((DWORD)at[7] << 24);
    if (length != 0 && buffer != 0) ExDbgAddMemoryBlock(dump, process, type, SignExtend(buffer), length);
}

static DWORD DwordAt(const BYTE *at) { return at[0] | (at[1] << 8) | (at[2] << 16) | ((DWORD)at[3] << 24); }

/* XP: FUN_59a8fc5c -- the process parameters (0x290 bytes of
   RTL_USER_PROCESS_PARAMETERS), the strings they hold, the environment
   (8 KB). */
HRESULT ExDbgSystemAddPebMemory(EXDBG_SYSTEM *system, EXDBG_DUMP *dump, EXDBG_PROCESS *process, DWORD type)
{
    static const DWORD stringsBefore[] = { 0x24, 0x30, 0x38, 0x40 };   /* CurrentDirectory, DllPath,
                                                                        ImagePathName, CommandLine */
    static const DWORD stringsAfter[] = { 0x70, 0x78, 0x80, 0x88 };    /* WindowTitle, DesktopInfo,
                                                                        ShellInfo, RuntimeData */
    BYTE peb[0x210], parameters[0x290];
    DWORD size = process->PebSize > sizeof(peb) ? sizeof(peb) : process->PebSize, address, index;
    HRESULT result = ExDbgSystemReadMemory(system, process->ProcessHandle, process->Peb, peb, size);
    if (result != EXDBG_S_OK) return result;
    address = DwordAt(peb + 0x10);                                     /* ProcessParameters */
    if (address != 0 &&
        ExDbgSystemReadMemory(system, process->ProcessHandle, SignExtend(address), parameters,
                              sizeof(parameters)) == EXDBG_S_OK) {
        ExDbgAddMemoryBlock(dump, process, type, SignExtend(address), sizeof(parameters));
        for (index = 0; index < 4; index++) AddStringMemory(dump, process, type, parameters + stringsBefore[index]);
        ExDbgAddMemoryBlock(dump, process, type, SignExtend(DwordAt(parameters + 0x48)), 0x2000);
        for (index = 0; index < 4; index++) AddStringMemory(dump, process, type, parameters + stringsAfter[index]);
    }
    return EXDBG_S_OK;
}

/* XP: FUN_59a8fd7e -- on Windows 2000 and later, the TLS expansion slots
   (TEB+0xF94). */
#define EXDBG_TEB_READ_BYTES           0xFB8
#define EXDBG_TEB_TLS_EXPANSION_SLOTS  0xF94
HRESULT ExDbgSystemAddTebMemory(EXDBG_SYSTEM *system, EXDBG_DUMP *dump, EXDBG_PROCESS *process,
                                EXDBG_THREAD *thread, DWORD type)
{
    DWORD size = thread->TebSize > EXDBG_TEB_READ_BYTES ? EXDBG_TEB_READ_BYTES : thread->TebSize, slots;
    BYTE *teb = (BYTE *)ExDbgSystemAllocate(EXDBG_TEB_READ_BYTES);   /* (XP: on its stack) */
    HRESULT result;
    if (teb == NULL) return EXDBG_E_OUTOFMEMORY;
    result = ExDbgSystemReadMemory(system, process->ProcessHandle, thread->Teb, teb, size);
    if (result == EXDBG_S_OK) {
        slots = DwordAt(teb + EXDBG_TEB_TLS_EXPANSION_SLOTS);
        if (system->BuildNumber > 2194 && slots != 0)
            ExDbgAddMemoryBlock(dump, process, type, SignExtend(slots), 0x1000);
    }
    ExDbgSystemFree(teb);
    return result;
}
