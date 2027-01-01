/*===========================================================================
  exc_systemfiles.c -- ExCompat: the version of Windows' own files, as the
                       Windows a presented process is shown has them.

  WHY THIS IS NEEDED
  ------------------
  ExCompat (and ExSpoof, which writes the same PEB fields when it launches a
  program) presents a listed program with a newer Windows -- Windows XP SP3 for
  the installers ExWrapper's users run. GetVersion, GetVersionEx, RtlGetVersion
  and VerifyVersionInfo all answer from the PEB, so for most programs the PEB
  is the whole presentation.

  Some identify Windows a second way, by the version of one of its files. Two
  files are asked for:

  kernel32.dll, which Microsoft's own documentation names for the purpose
  ("call the GetFileVersionInfo function on one of the system DLLs, such as
  Kernel32.dll"). The packages IExpress makes (wextract.exe, in which Microsoft
  delivered its components for years) can carry a list of files with the
  versions they must have; Windows Media Player 10 for Windows XP has the one
  entry "#S\KERNEL32.DLL, 5.1.2600.0 to 5.1.9999.9999" and no other condition,
  and says "This version of Windows Media Player can be installed only on a
  computer running Windows XP (32-bit)" whatever GetVersionEx answers.

  ntoskrnl.exe, which Microsoft's package installer, update.exe, reads -- it
  installs hotfixes and the components the .NET Framework 3.0 and 3.5 setups
  carry --, by an INF condition such as

      [Condition.Requirement]
      GreatOrEqualOp=CheckFilever, System32.files, ntoskrnl.exe, >=, 5.1.0.0

  update.exe 6.2.29.0 (its MyGetFileVersionInfo) maps the file itself --
  CreateFileA, CreateFileMappingA, MapViewOfFileEx -- and takes the version
  resource with FindResourceA on the view (its base with the low bit set, the
  data-file convention) and LoadResource, then VerQueryValueA(block, "\") and
  VS_FIXEDFILEINFO.dwFileVersionMS/LS; only when FindResourceA fails does it
  ask version.dll's GetFileVersionInfoA, which on Windows 2000 does the same
  through LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE), FindResourceW and
  LoadResource.

  The XML Paper Specification Shared Components Pack that .NET Framework 3.0
  installs (XPSEPSC-x86-en-US.exe) decides its payload this way. Its update.inf
  has a W2K.Condition: on a kernel image older than 5.1 it installs only the
  XPS shell handlers (XpsSvcs.dll, XPSSHHDR.dll) and leaves out the Print
  Ticket services (prntvpt.dll) and the print filter pipeline
  (PrintFilterPipelineSvc.exe, FilterPipelinePrintProc.dll). .NET Framework
  3.0's own setup detects the pack by prntvpt.dll's version (6.0.5824.16384)
  and, finding none after the pack "succeeded", refuses to install the
  Framework itself ("DepCheck_Result: 1", "bAttemptInstall: 0", 1603). With
  ExWrapper the left-out components run on Windows 2000 as they do on Windows
  XP: every function the pack's images import is there (prntvpt.dll's
  IsValidDevmodeW is ExSpool's), and nothing in them asks for more than
  Windows NT 5.0 (prntvpt.dll's one version check wants an NT platform of
  major version 5 or later). What stops them is only the installer's reading
  of the file's version -- the same question GetVersionEx answers, asked
  another way.

  WHAT EXCOMPAT DOES
  ------------------
  In a presented process -- one whose PEB reports a newer Windows than the
  running system, whoever wrote it (ExCompat from its store, ExSpoof at
  launch, or a presented parent through ExCompat's CreateProcess hook) -- the
  version resources of these two files report the presented Windows' ones:
  VS_FIXEDFILEINFO's file and product version become the version the files had
  when the presented service pack shipped (Windows XP SP3: 5.1.2600.5512, the
  same for both, as in every release). It is done where every reader of a
  version resource passes, kernel32's LoadResource:

    * When ExCompat arms the presentation it maps each of the files as data,
      notes the name the memory manager gives the mapped file
      (NtQueryVirtualMemory, MemoryMappedFilenameInformation: the NT path,
      \Device\HarddiskVolumeN\...\ntoskrnl.exe), and keeps two copies of its
      version resource: the genuine one, and the presented one -- the same
      bytes with the four version numbers of VS_FIXEDFILEINFO changed.
    * LoadResource then runs Windows 2000's own function first. Its answer is
      replaced by the presented copy only for a resource that is, byte for
      byte, the version resource of one of the files, read from a mapping of
      that very file (the region's mapped-file name is the file's). The size is
      compared first and the bytes next, so for every other resource
      LoadResource costs one SizeofResource more; only a resource identical to
      one of theirs asks the memory manager whose mapping it lies in.
    * Everything else is untouched: a copy of the file elsewhere (another
      file), every other file's resources, the StringFileInfo text, the files
      on disk and the kernel that runs. The redirect is a five-byte jump in
      this process's copy-on-write page of kernel32, armed only when
      LoadResource starts with the verified Windows 2000 SP4 prologue.

  Programs that are not presented -- everything on the machine except the
  installers saved in ExCompat's store or launched through ExSpoof -- read the
  genuine versions of Windows 2000's files, exactly as before.
===========================================================================*/
#include "excore.h"
#include "exc_systemfiles.h"

/*---------------------------------------------------------------------------
  kernel32 imports (ExCompat depends on kernel32 alone; ntdll's one routine is
  resolved at run time from the already loaded ntdll).
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procName);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT size);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR fileName, DWORD desiredAccess, DWORD shareMode,
                                                 PVOID securityAttributes, DWORD creationDisposition,
                                                 DWORD flagsAndAttributes, HANDLE templateFile);
__declspec(dllimport) HANDLE  WINAPI CreateFileMappingW(HANDLE file, PVOID securityAttributes, DWORD protect,
                                                        DWORD maximumSizeHigh, DWORD maximumSizeLow,
                                                        LPCWSTR name);
__declspec(dllimport) PVOID   WINAPI MapViewOfFile(HANDLE mapping, DWORD desiredAccess, DWORD offsetHigh,
                                                   DWORD offsetLow, SIZE_T bytesToMap);
__declspec(dllimport) BOOL    WINAPI UnmapViewOfFile(LPCVOID baseAddress);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI FindResourceW(HMODULE module, LPCWSTR name, LPCWSTR type);
__declspec(dllimport) HANDLE  WINAPI LoadResource(HMODULE module, HANDLE resourceInformation);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HMODULE module, HANDLE resourceInformation);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD newProtect,
                                                    DWORD *oldProtect);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE process, LPCVOID base, SIZE_T size);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD errorCode);

#define EXK_GENERIC_READ              0x80000000UL
#define EXK_FILE_SHARE_ALL            0x00000007UL  /* read | write | delete    */
#define EXK_OPEN_EXISTING             3UL
#define EXK_PAGE_READONLY             0x00000002UL
#define EXK_FILE_MAP_READ             0x00000004UL
#define EXK_PAGE_EXECUTE_READWRITE    0x00000040UL
#define EXK_RT_VERSION                ((LPCWSTR)(ULONG_PTR)16)
#define EXK_VS_VERSION_INFO           ((LPCWSTR)(ULONG_PTR)1)

/* ntdll!NtQueryVirtualMemory and the one information class used here:
   the name of the file a region of the address space is a view of, as a
   UNICODE_STRING followed by its characters (the NT path). */
typedef struct _EXK_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} EXK_UNICODE_STRING;

typedef NTSTATUS (WINAPI *EXK_PFN_NtQueryVirtualMemory)(HANDLE process, PVOID baseAddress,
                                                        ULONG informationClass, PVOID information,
                                                        SIZE_T length, SIZE_T *returnLength);
#define EXK_MemoryMappedFilenameInformation  2
#define EXK_CURRENT_PROCESS                  ((HANDLE)(LONG_PTR)-1)

/* Room for a mapped-file name: the UNICODE_STRING and MAX_PATH characters
   twice over (an NT device path is longer than the Win32 one). */
#define EXK_MAPPED_NAME_CHARACTERS    (2 * MAX_PATH)
typedef struct _EXK_MAPPED_NAME {
    EXK_UNICODE_STRING name;
    WCHAR              characters[EXK_MAPPED_NAME_CHARACTERS];
} EXK_MAPPED_NAME;

/*---------------------------------------------------------------------------
  The files as each presented Windows shipped them with its service pack: the
  fourth number of their file version (the first three are the PEB's major,
  minor and build). From the kernel images of the released builds -- a service
  pack has both files new, with one version --; the build label of each is
  noted for reference.
---------------------------------------------------------------------------*/
typedef struct _EXK_WINDOWS_RELEASE {
    USHORT major;
    USHORT minor;
    USHORT build;
    USHORT servicePack;
    USHORT revision;
} EXK_WINDOWS_RELEASE;

static const EXK_WINDOWS_RELEASE kWindowsReleases[] = {
    { 5, 1, 2600, 0,     0 },   /* Windows XP              xpclient.010817-1148      */
    { 5, 1, 2600, 1,  1106 },   /* Windows XP SP1          xpsp1.020828-1920         */
    { 5, 1, 2600, 2,  2180 },   /* Windows XP SP2          xpsp_sp2_rtm.040803-2158  */
    { 5, 1, 2600, 3,  5512 },   /* Windows XP SP3          xpsp.080413-2111          */
    { 5, 2, 3790, 0,     0 },   /* Windows Server 2003     srv03_rtm.030324-2048     */
    { 5, 2, 3790, 1,  1830 },   /* Windows Server 2003 SP1 srv03_sp1_rtm.050324-1447 */
    { 5, 2, 3790, 2,  3959 },   /* Windows Server 2003 SP2 srv03_sp2_rtm.070216-1710 */
    { 6, 0, 6000, 0, 16386 },   /* Windows Vista           vista_rtm.061101-2205     */
    { 6, 0, 6001, 1, 18000 },   /* Windows Vista SP1       longhorn_rtm.080118-1840  */
    { 6, 0, 6002, 2, 18005 },   /* Windows Vista SP2       lh_sp2rtm.090410-1830     */
    { 6, 1, 7600, 0, 16385 },   /* Windows 7               win7_rtm.090713-1255      */
    { 6, 1, 7601, 1, 17514 },   /* Windows 7 SP1           win7sp1_rtm.101119-1850   */
};
#define EXK_WINDOWS_RELEASE_COUNT (sizeof(kWindowsReleases) / sizeof(kWindowsReleases[0]))

USHORT ExcSystemFileRevision(const EXC_PRESENTED_WINDOWS *presented)
{
    ULONG i;
    for (i = 0; i < EXK_WINDOWS_RELEASE_COUNT; i++) {
        const EXK_WINDOWS_RELEASE *release = &kWindowsReleases[i];
        if (release->major == presented->major && release->minor == presented->minor &&
            release->build == presented->build && release->servicePack == presented->servicePack)
            return release->revision;
    }
    return 0;    /* a version no released Windows had: build.0                  */
}

/*---------------------------------------------------------------------------
  The presentation's state, set once by ExcPresentSystemFileVersions before the
  redirect is armed and only read afterwards.
---------------------------------------------------------------------------*/

/* The version resources of both files are under a kilobyte on every Windows
   2000 build; a larger one is not presented. */
#define EXK_RESOURCE_CAPACITY         4096

/* The files, in the system directory. */
static const char *const kSystemFileNames[] = { "ntoskrnl.exe", "kernel32.dll" };
#define EXK_SYSTEM_FILE_COUNT         (sizeof(kSystemFileNames) / sizeof(kSystemFileNames[0]))

typedef struct _EXK_SYSTEM_FILE {
    DWORD           ResourceSize;                       /* of both copies; 0: not presented  */
    EXK_MAPPED_NAME MappedName;                         /* the file's NT path                */
    BYTE            Genuine[EXK_RESOURCE_CAPACITY];     /* as in the file                    */
    BYTE            Presented[EXK_RESOURCE_CAPACITY];   /* what LoadResource gives           */
} EXK_SYSTEM_FILE;

static EXK_SYSTEM_FILE g_systemFiles[EXK_SYSTEM_FILE_COUNT];   /* in kSystemFileNames' order */
static EXK_PFN_NtQueryVirtualMemory g_ntQueryVirtualMemory;

typedef HANDLE (WINAPI *EXK_PFN_LoadResource)(HMODULE module, HANDLE resourceInformation);
static EXK_PFN_LoadResource g_realLoadResource;                    /* -> trampoline       */

/* The trampoline: the five stolen prologue bytes, then a jump back into
   LoadResource after them. Run as code for the life of the process (ExCompat
   is never unloaded). */
static BYTE g_loadResourceTrampoline[16];

/*---------------------------------------------------------------------------
  The version block.
---------------------------------------------------------------------------*/

/* VS_FIXEDFILEINFO (verrsrc.h), 52 bytes. */
typedef struct _EXK_VS_FIXEDFILEINFO {
    DWORD dwSignature;            /* 0xFEEF04BD                                */
    DWORD dwStrucVersion;
    DWORD dwFileVersionMS;        /* major << 16 | minor                       */
    DWORD dwFileVersionLS;        /* build << 16 | revision                    */
    DWORD dwProductVersionMS;
    DWORD dwProductVersionLS;
    DWORD dwFileFlagsMask;
    DWORD dwFileFlags;
    DWORD dwFileOS;
    DWORD dwFileType;
    DWORD dwFileSubtype;
    DWORD dwFileDateMS;
    DWORD dwFileDateLS;
} EXK_VS_FIXEDFILEINFO;

#define EXK_VS_FFI_SIGNATURE      0xFEEF04BDUL

/* Where the root of a 32-bit version resource keeps its VS_FIXEDFILEINFO:
       WORD  wLength;          the whole VS_VERSIONINFO
       WORD  wValueLength;     the VS_FIXEDFILEINFO's size
       WORD  wType;            0: a binary value
       WCHAR szKey[16];        L"VS_VERSION_INFO" and its terminator
       (padding to a DWORD boundary)
       VS_FIXEDFILEINFO Value; at offset 6 + 32 = 38, padded to 40 */
#define EXK_ROOT_KEY_OFFSET       6
#define EXK_ROOT_KEY_CHARACTERS   16
#define EXK_ROOT_VALUE_OFFSET     40

/* Write the presented version into the VS_FIXEDFILEINFO of the version
   resource at data (length bytes). Returns FALSE, writing nothing, unless the
   root is exactly a 32-bit VS_VERSIONINFO whose fixed file information lies
   wholly inside the resource. */
static BOOL ExkPresentFixedFileInfo(BYTE *data, DWORD length, DWORD versionHigh, DWORD versionLow)
{
    static const char kRootKey[EXK_ROOT_KEY_CHARACTERS] = "VS_VERSION_INFO";
    const DWORD           valueEnd = EXK_ROOT_VALUE_OFFSET + sizeof(EXK_VS_FIXEDFILEINFO);
    const WCHAR          *key = (const WCHAR *)(data + EXK_ROOT_KEY_OFFSET);
    EXK_VS_FIXEDFILEINFO *fixed;
    WORD                  blockLength, valueLength;
    ULONG                 i;

    if (length < valueEnd) return FALSE;
    blockLength = *(const WORD *)(data + 0);
    valueLength = *(const WORD *)(data + 2);
    if (blockLength < valueEnd || blockLength > length || valueLength < sizeof(EXK_VS_FIXEDFILEINFO))
        return FALSE;
    for (i = 0; i < EXK_ROOT_KEY_CHARACTERS; i++) {      /* terminator included */
        if (key[i] != (WCHAR)(unsigned char)kRootKey[i]) return FALSE;
    }
    fixed = (EXK_VS_FIXEDFILEINFO *)(data + EXK_ROOT_VALUE_OFFSET);
    if (fixed->dwSignature != EXK_VS_FFI_SIGNATURE) return FALSE;

    fixed->dwFileVersionMS    = versionHigh;
    fixed->dwFileVersionLS    = versionLow;
    fixed->dwProductVersionMS = versionHigh;
    fixed->dwProductVersionLS = versionLow;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Telling whether a resource is the version resource of one of the files.
---------------------------------------------------------------------------*/

/* The NT path of the file the region at address is a view of, or FALSE (not
   a view of a file, or a name longer than the room for it). */
static BOOL ExkMappedFileName(PVOID address, EXK_MAPPED_NAME *mappedName)
{
    SIZE_T   returned = 0;
    NTSTATUS status = g_ntQueryVirtualMemory(EXK_CURRENT_PROCESS, address,
                                             EXK_MemoryMappedFilenameInformation,
                                             mappedName, sizeof(*mappedName), &returned);
    return status >= 0 && mappedName->name.Buffer != NULL && mappedName->name.Length != 0;
}

/* Case-insensitive comparison of two counted NT paths (ASCII letters folded:
   every name of a file's views comes from the same memory manager,
   so the folding only guards against a directory written in another case). */
static BOOL ExkSameName(const EXK_UNICODE_STRING *a, const EXK_UNICODE_STRING *b)
{
    ULONG i, count;
    if (a->Length != b->Length) return FALSE;
    count = a->Length / sizeof(WCHAR);
    for (i = 0; i < count; i++) {
        WCHAR x = a->Buffer[i], y = b->Buffer[i];
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + ('a' - 'A'));
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + ('a' - 'A'));
        if (x != y) return FALSE;
    }
    return TRUE;
}

/* TRUE when the size bytes at data are, byte for byte, the file's genuine
   version resource. */
static BOOL ExkIsItsResource(const EXK_SYSTEM_FILE *file, const BYTE *data, DWORD size)
{
    DWORD i;
    if (size == 0 || size != file->ResourceSize) return FALSE;
    for (i = 0; i < size; i++) {
        if (data[i] != file->Genuine[i]) return FALSE;
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  The redirect target of kernel32!LoadResource in a presented process: Windows
  2000's own function, then -- for the version resource of one of the files,
  read from a view of that file itself -- the presented copy. The last error
  the real function left is what the caller sees.
---------------------------------------------------------------------------*/
static HANDLE WINAPI ExkLoadResource(HMODULE module, HANDLE resourceInformation)
{
    HANDLE data = g_realLoadResource(module, resourceInformation), answer = data;
    DWORD  lastError, size;
    ULONG  i;

    if (data == NULL || module == NULL || resourceInformation == NULL) return data;

    lastError = GetLastError();
    size = SizeofResource(module, resourceInformation);
    for (i = 0; i < EXK_SYSTEM_FILE_COUNT && answer == data; i++) {
        /* The same bytes: is the region a view of the file itself, not of a
           copy of it elsewhere? The resource data lies inside the view, so
           its address names the view's file. */
        EXK_MAPPED_NAME viewName;
        if (ExkIsItsResource(&g_systemFiles[i], (const BYTE *)data, size) &&
            ExkMappedFileName((PVOID)data, &viewName) &&
            ExkSameName(&viewName.name, &g_systemFiles[i].MappedName.name))
            answer = (HANDLE)g_systemFiles[i].Presented;
    }
    SetLastError(lastError);
    return answer;
}

/*---------------------------------------------------------------------------
  Arming the presentation.
---------------------------------------------------------------------------*/

/* The verified start of Windows 2000 SP4's kernel32!LoadResource (SP4 and
   Update Rollup 1, 5.0.2195.7006: an SEH frame set up by hand) -- three whole
   instructions, five bytes, position independent:
       push ebp ; mov ebp,esp ; push -1          (55 8b ec 6a ff)
   followed by 'push offset <scope table>' (68 imm32), checked but not taken. */
static const BYTE kLoadResourcePrologue[] = { 0x55, 0x8B, 0xEC, 0x6A, 0xFF };
#define EXK_PROLOGUE_LENGTH   5
#define EXK_OPCODE_PUSH_IMM32 0x68
#define EXK_OPCODE_JMP_REL32  0xE9

/* TRUE when address lies inside the image mapped at moduleBase. */
static BOOL ExkAddressInsideImage(const BYTE *address, const BYTE *moduleBase)
{
    DWORD peHeader    = *(const DWORD *)(moduleBase + 0x3C);
    DWORD sizeOfImage = *(const DWORD *)(moduleBase + peHeader + 0x18 + 0x38);
    return address >= moduleBase && address < moduleBase + sizeOfImage;
}

/* Write a five-byte 'jmp rel32' at 'at' that lands on 'destination'. */
static void ExkWriteJump(BYTE *at, const void *destination)
{
    LONG relative = (LONG)((const BYTE *)destination - (at + 5));
    at[0] = EXK_OPCODE_JMP_REL32;
    at[1] = (BYTE)(relative & 0xFF);
    at[2] = (BYTE)((relative >> 8) & 0xFF);
    at[3] = (BYTE)((relative >> 16) & 0xFF);
    at[4] = (BYTE)((relative >> 24) & 0xFF);
}

/* Read one of the files once, as update.exe reads it: the NT name of its
   mapped file, and its version resource into both copies (the presented one
   with the presented version). Uses Windows 2000's own LoadResource -- the
   redirect is not armed yet. FALSE, and the file is not presented, when it
   cannot be read or its version resource is not as it should be. */
static BOOL ExkCaptureSystemFile(const char *name, EXK_SYSTEM_FILE *systemFile, DWORD versionHigh,
                                 DWORD versionLow)
{
    WCHAR   path[MAX_PATH];
    UINT    length;
    HANDLE  file, mapping, resource, data = NULL;
    PVOID   view;
    HMODULE dataModule;
    DWORD   size = 0, i;

    /* The system directory is asked for, never assumed: WINNT or Windows, on
       whichever drive. */
    length = GetSystemDirectoryW(path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH - 1) return FALSE;
    path[length++] = '\\';
    for (i = 0; name[i] != 0; i++) {
        if (length + 1 >= MAX_PATH) return FALSE;
        path[length++] = (WCHAR)(unsigned char)name[i];
    }
    path[length] = 0;

    file = CreateFileW(path, EXK_GENERIC_READ, EXK_FILE_SHARE_ALL, NULL, EXK_OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    mapping = CreateFileMappingW(file, NULL, EXK_PAGE_READONLY, 0, 0, NULL);
    view = (mapping != NULL) ? MapViewOfFile(mapping, EXK_FILE_MAP_READ, 0, 0, 0) : NULL;
    if (view != NULL) {
        /* A view of the file as data: its base with the low bit set is the
           data-file module handle FindResource and LoadResource accept. */
        dataModule = (HMODULE)((ULONG_PTR)view | 1);
        resource = FindResourceW(dataModule, EXK_VS_VERSION_INFO, EXK_RT_VERSION);
        if (resource != NULL) data = LoadResource(dataModule, resource);
        if (data != NULL) size = SizeofResource(dataModule, resource);
        if (data != NULL && size > 0 && size <= EXK_RESOURCE_CAPACITY &&
            ExkMappedFileName(view, &systemFile->MappedName)) {
            for (i = 0; i < size; i++) {
                systemFile->Genuine[i]   = ((const BYTE *)data)[i];
                systemFile->Presented[i] = ((const BYTE *)data)[i];
            }
            if (ExkPresentFixedFileInfo(systemFile->Presented, size, versionHigh, versionLow))
                systemFile->ResourceSize = size;
        }
        UnmapViewOfFile(view);
    }
    if (mapping != NULL) CloseHandle(mapping);
    CloseHandle(file);
    /* MappedName's counted string points at its own characters
       (NtQueryVirtualMemory writes the name right after the UNICODE_STRING),
       so it stays valid after the view is gone. */
    return systemFile->ResourceSize != 0;
}

BOOL ExcPresentSystemFileVersions(const EXC_PRESENTED_WINDOWS *presented)
{
    static const WCHAR kNtdll[]    = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HMODULE ntdll    = GetModuleHandleW(kNtdll);
    HMODULE kernel32 = GetModuleHandleW(kKernel32);
    DWORD   versionHigh, versionLow, oldProtect = 0;
    BYTE   *target;
    ULONG   i, captured = 0;

    if (ntdll == NULL || kernel32 == NULL) return FALSE;
    g_ntQueryVirtualMemory =
        (EXK_PFN_NtQueryVirtualMemory)GetProcAddress(ntdll, "NtQueryVirtualMemory");
    if (g_ntQueryVirtualMemory == NULL) return FALSE;

    /* The version the presented Windows' files have, and the files. */
    versionHigh = ((presented->major & 0xFFFF) << 16) | (presented->minor & 0xFFFF);
    versionLow  = ((DWORD)presented->build << 16) | ExcSystemFileRevision(presented);
    for (i = 0; i < EXK_SYSTEM_FILE_COUNT; i++)
        captured += ExkCaptureSystemFile(kSystemFileNames[i], &g_systemFiles[i], versionHigh, versionLow);
    if (captured == 0) return FALSE;

    /* kernel32!LoadResource, verified before anything is written. */
    target = (BYTE *)GetProcAddress(kernel32, "LoadResource");
    if (target == NULL || !ExkAddressInsideImage(target, (const BYTE *)kernel32)) return FALSE;
    if (target[0] == EXK_OPCODE_JMP_REL32) return FALSE;     /* someone else's   */
    for (i = 0; i < EXK_PROLOGUE_LENGTH; i++) {
        if (target[i] != kLoadResourcePrologue[i]) return FALSE;
    }
    if (target[EXK_PROLOGUE_LENGTH] != EXK_OPCODE_PUSH_IMM32) return FALSE;

    /* Trampoline: the stolen instructions, then back to the function body. */
    for (i = 0; i < EXK_PROLOGUE_LENGTH; i++) g_loadResourceTrampoline[i] = target[i];
    ExkWriteJump(g_loadResourceTrampoline + EXK_PROLOGUE_LENGTH, target + EXK_PROLOGUE_LENGTH);
    if (!VirtualProtect(g_loadResourceTrampoline, sizeof(g_loadResourceTrampoline),
                        EXK_PAGE_EXECUTE_READWRITE, &oldProtect))
        return FALSE;
    FlushInstructionCache(GetCurrentProcess(), g_loadResourceTrampoline,
                          sizeof(g_loadResourceTrampoline));
    g_realLoadResource = (EXK_PFN_LoadResource)(void *)g_loadResourceTrampoline;

    /* The redirect, in this process's copy-on-write page of kernel32. */
    if (!VirtualProtect(target, EXK_PROLOGUE_LENGTH, EXK_PAGE_EXECUTE_READWRITE, &oldProtect)) {
        g_realLoadResource = NULL;
        return FALSE;
    }
    ExkWriteJump(target, (const void *)&ExkLoadResource);
    VirtualProtect(target, EXK_PROLOGUE_LENGTH, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), target, EXK_PROLOGUE_LENGTH);
    return TRUE;
}
