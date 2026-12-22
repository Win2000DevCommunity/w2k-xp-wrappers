/*===========================================================================
  exc_kernelimage.c -- ExCompat: the version of the kernel image, as the
                       Windows a presented process is shown reports it.

  WHY THIS IS NEEDED
  ------------------
  ExCompat (and ExSpoof, which writes the same PEB fields when it launches a
  program) presents a listed program with a newer Windows -- Windows XP SP3 for
  the installers ExWrapper's users run. GetVersion, GetVersionEx, RtlGetVersion
  and VerifyVersionInfo all answer from the PEB, so for most programs the PEB
  is the whole presentation.

  Microsoft's package installer, update.exe -- which installs hotfixes and the
  components the .NET Framework 3.0 and 3.5 setups carry -- identifies Windows
  a second way: an INF condition such as

      [Condition.Requirement]
      GreatOrEqualOp=CheckFilever, System32.files, ntoskrnl.exe, >=, 5.1.0.0

  reads the version resource of the kernel image, the system directory's
  ntoskrnl.exe (update.exe's MyGetFileVersion: GetFileVersionInfoA, then
  VerQueryValue(block, "\") and VS_FIXEDFILEINFO.dwFileVersionMS/LS).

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
  of the kernel image's version -- the same question GetVersionEx answers,
  asked another way.

  WHAT EXCOMPAT DOES
  ------------------
  In a presented process -- one whose PEB reports a newer Windows than the
  running system, whoever wrote it (ExCompat from its store, ExSpoof at
  launch, or a presented parent through ExCompat's CreateProcess hook) -- the
  kernel image's version resource reports the presented Windows' kernel image:
  VS_FIXEDFILEINFO's file and product version become the version that
  Windows' kernel image had when the presented service pack shipped (Windows
  XP SP3: 5.1.2600.5512). Nothing else changes:

    * Only GetFileVersionInfoW and GetFileVersionInfoA (version.dll) answer it.
      Windows 2000's GetFileVersionInfoA converts the name and calls
      GetFileVersionInfoW directly, so one redirect, on GetFileVersionInfoW,
      serves both; GetFileVersionInfoSize is unaffected (the block keeps its
      size).
    * Only for the file that IS the system directory's ntoskrnl.exe: a name
      whose last component is "ntoskrnl.exe" (any case) is opened and its
      volume serial number and file index compared with the kernel image's,
      so a full path, a short (8.3) path or a bare name (resolved as
      LoadLibraryEx resolves it, through the search path) all qualify, and a
      copy of the file elsewhere does not.
    * Only the four version numbers of the block's VS_FIXEDFILEINFO. The
      StringFileInfo text, the file on disk and the kernel that runs are
      untouched.
    * Only in this process: the redirect is a five-byte jump written into this
      process's copy-on-write page of version.dll, and is armed only when
      GetFileVersionInfoW starts with the verified Windows 2000 prologue.

  Programs that are not presented -- everything on the machine except the
  installers saved in ExCompat's store or launched through ExSpoof -- read the
  genuine Windows 2000 kernel image version, exactly as before.
===========================================================================*/
#include "excore.h"
#include "exc_kernelimage.h"

/*---------------------------------------------------------------------------
  kernel32 imports (ExCompat depends on kernel32 alone; version.dll is loaded
  at run time, by full path, only in a presented process).
---------------------------------------------------------------------------*/
typedef struct _EXK_BY_HANDLE_FILE_INFORMATION {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    dwVolumeSerialNumber;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
    DWORD    nNumberOfLinks;
    DWORD    nFileIndexHigh;
    DWORD    nFileIndexLow;
} EXK_BY_HANDLE_FILE_INFORMATION;

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR fileName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procName);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT size);
__declspec(dllimport) DWORD   WINAPI SearchPathW(LPCWSTR path, LPCWSTR fileName, LPCWSTR extension,
                                                 DWORD bufferLength, LPWSTR buffer, LPWSTR *filePart);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR fileName, DWORD desiredAccess, DWORD shareMode,
                                                 PVOID securityAttributes, DWORD creationDisposition,
                                                 DWORD flagsAndAttributes, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI GetFileInformationByHandle(HANDLE file,
                                                 EXK_BY_HANDLE_FILE_INFORMATION *information);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T size, DWORD newProtect,
                                                    DWORD *oldProtect);
__declspec(dllimport) BOOL    WINAPI FlushInstructionCache(HANDLE process, LPCVOID base, SIZE_T size);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI SetLastError(DWORD errorCode);

#define EXK_FILE_READ_ATTRIBUTES      0x00000080
#define EXK_FILE_SHARE_ALL            0x00000007  /* read | write | delete      */
#define EXK_OPEN_EXISTING             3
#define EXK_PAGE_EXECUTE_READWRITE    0x00000040

/*---------------------------------------------------------------------------
  The kernel image file each presented Windows shipped with its service pack:
  the fourth number of its file version (the first three are the PEB's major,
  minor and build). From the kernel images of the released builds; the build
  label of each is noted for reference.
---------------------------------------------------------------------------*/
typedef struct _EXK_KERNEL_RELEASE {
    USHORT major;
    USHORT minor;
    USHORT build;
    USHORT servicePack;
    USHORT revision;
} EXK_KERNEL_RELEASE;

static const EXK_KERNEL_RELEASE kKernelReleases[] = {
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
#define EXK_KERNEL_RELEASE_COUNT (sizeof(kKernelReleases) / sizeof(kKernelReleases[0]))

USHORT ExcKernelImageRevision(const EXC_PRESENTED_WINDOWS *presented)
{
    ULONG i;
    for (i = 0; i < EXK_KERNEL_RELEASE_COUNT; i++) {
        const EXK_KERNEL_RELEASE *release = &kKernelReleases[i];
        if (release->major == presented->major && release->minor == presented->minor &&
            release->build == presented->build && release->servicePack == presented->servicePack)
            return release->revision;
    }
    return 0;    /* a version no released kernel image carried: build.0          */
}

/*---------------------------------------------------------------------------
  The presentation's state, set once by ExcPresentKernelImageVersion before the
  redirect is armed and only read afterwards.
---------------------------------------------------------------------------*/

/* Which file the kernel image is: its volume and its file index on it. */
typedef struct _EXK_FILE_IDENTITY {
    DWORD volumeSerialNumber;
    DWORD fileIndexHigh;
    DWORD fileIndexLow;
} EXK_FILE_IDENTITY;

static EXK_FILE_IDENTITY g_kernelImageIdentity;
static DWORD             g_presentedVersionHigh;   /* (major << 16) | minor     */
static DWORD             g_presentedVersionLow;    /* (build << 16) | revision  */

typedef BOOL (WINAPI *EXK_PFN_GetFileVersionInfoW)(LPCWSTR fileName, DWORD handle,
                                                   DWORD length, LPVOID data);
static EXK_PFN_GetFileVersionInfoW g_realGetFileVersionInfoW;   /* -> trampoline */

/* The trampoline: the five stolen prologue bytes, then a jump back into
   GetFileVersionInfoW after them. Run as code for the life of the process
   (ExCompat is never unloaded). */
static BYTE g_getFileVersionInfoTrampoline[16];

/*---------------------------------------------------------------------------
  Telling whether a file name names the kernel image.
---------------------------------------------------------------------------*/

/* TRUE when the last component of fileName (after the last '\', '/' or ':')
   is "ntoskrnl.exe" in any case. ASCII comparison: the name is ASCII on every
   localized Windows, so no locale enters into it. The cheap first test, made
   before any file is opened. */
static BOOL ExkLastComponentIsKernelName(LPCWSTR fileName)
{
    static const char kKernelName[] = "ntoskrnl.exe";
    LPCWSTR component = fileName;
    LPCWSTR scan;
    ULONG   i;

    for (scan = fileName; *scan != 0; scan++) {
        if (*scan == '\\' || *scan == '/' || *scan == ':') component = scan + 1;
    }
    for (i = 0; kKernelName[i] != 0; i++) {
        WCHAR c = component[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
        if (c != (WCHAR)(unsigned char)kKernelName[i]) return FALSE;
    }
    return component[i] == 0;
}

/* TRUE when fileName contains a path separator or a drive (so it is opened
   as written); FALSE for a bare file name (which LoadLibraryEx, and so
   GetFileVersionInfo, looks for along the search path). */
static BOOL ExkNameHasPath(LPCWSTR fileName)
{
    for (; *fileName != 0; fileName++) {
        if (*fileName == '\\' || *fileName == '/' || *fileName == ':') return TRUE;
    }
    return FALSE;
}

/* Read the volume serial number and file index of the file at path. Opens it
   for attributes only, sharing everything, so no other user of the file is
   disturbed. */
static BOOL ExkReadFileIdentity(LPCWSTR path, EXK_FILE_IDENTITY *identity)
{
    EXK_BY_HANDLE_FILE_INFORMATION information;
    HANDLE file;
    BOOL   ok;

    file = CreateFileW(path, EXK_FILE_READ_ATTRIBUTES, EXK_FILE_SHARE_ALL, NULL,
                       EXK_OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = GetFileInformationByHandle(file, &information);
    CloseHandle(file);
    if (!ok) return FALSE;
    identity->volumeSerialNumber = information.dwVolumeSerialNumber;
    identity->fileIndexHigh      = information.nFileIndexHigh;
    identity->fileIndexLow       = information.nFileIndexLow;
    return TRUE;
}

/* TRUE when the file GetFileVersionInfo just read for fileName is the kernel
   image itself (same volume, same file index). A bare name is first resolved
   along the search path, as LoadLibraryEx resolved it. */
static BOOL ExkFileIsKernelImage(LPCWSTR fileName)
{
    WCHAR             resolved[MAX_PATH];
    LPWSTR            filePart = NULL;
    LPCWSTR           path = fileName;
    EXK_FILE_IDENTITY identity;
    DWORD             length;

    if (!ExkNameHasPath(fileName)) {
        length = SearchPathW(NULL, fileName, NULL, MAX_PATH, resolved, &filePart);
        if (length == 0 || length >= MAX_PATH) return FALSE;
        path = resolved;
    }
    if (!ExkReadFileIdentity(path, &identity)) return FALSE;
    return identity.volumeSerialNumber == g_kernelImageIdentity.volumeSerialNumber &&
           identity.fileIndexHigh      == g_kernelImageIdentity.fileIndexHigh &&
           identity.fileIndexLow       == g_kernelImageIdentity.fileIndexLow;
}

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

/* Write the presented version into the VS_FIXEDFILEINFO of the version block
   GetFileVersionInfoW stored in data (length bytes). The block is touched
   only when its root is exactly a 32-bit VS_VERSIONINFO whose fixed file
   information lies wholly inside both the block and the caller's buffer. */
static void ExkPresentFixedFileInfo(BYTE *data, DWORD length)
{
    static const char kRootKey[EXK_ROOT_KEY_CHARACTERS] = "VS_VERSION_INFO";
    const DWORD           valueEnd = EXK_ROOT_VALUE_OFFSET + sizeof(EXK_VS_FIXEDFILEINFO);
    const WCHAR          *key = (const WCHAR *)(data + EXK_ROOT_KEY_OFFSET);
    EXK_VS_FIXEDFILEINFO *fixed;
    WORD                  blockLength, valueLength;
    ULONG                 i;

    if (length < valueEnd) return;
    blockLength = *(const WORD *)(data + 0);
    valueLength = *(const WORD *)(data + 2);
    if (blockLength < valueEnd || valueLength < sizeof(EXK_VS_FIXEDFILEINFO)) return;
    for (i = 0; i < EXK_ROOT_KEY_CHARACTERS; i++) {      /* terminator included */
        if (key[i] != (WCHAR)(unsigned char)kRootKey[i]) return;
    }
    fixed = (EXK_VS_FIXEDFILEINFO *)(data + EXK_ROOT_VALUE_OFFSET);
    if (fixed->dwSignature != EXK_VS_FFI_SIGNATURE) return;

    fixed->dwFileVersionMS    = g_presentedVersionHigh;
    fixed->dwFileVersionLS    = g_presentedVersionLow;
    fixed->dwProductVersionMS = g_presentedVersionHigh;
    fixed->dwProductVersionLS = g_presentedVersionLow;
}

/*---------------------------------------------------------------------------
  The redirect target of version.dll!GetFileVersionInfoW in a presented
  process: Windows 2000's own function, then -- for the kernel image only --
  the presented version in the block it returned. The last error the real
  function left is what the caller sees, whatever the identity check did.
---------------------------------------------------------------------------*/
static BOOL WINAPI ExkGetFileVersionInfoW(LPCWSTR fileName, DWORD handle, DWORD length, LPVOID data)
{
    BOOL result = g_realGetFileVersionInfoW(fileName, handle, length, data);

    /* A successful call read fileName and wrote the block into data[0..length). */
    if (result && fileName != NULL && data != NULL && ExkLastComponentIsKernelName(fileName)) {
        DWORD lastError = GetLastError();
        if (ExkFileIsKernelImage(fileName))
            ExkPresentFixedFileInfo((BYTE *)data, length);
        SetLastError(lastError);
    }
    return result;
}

/*---------------------------------------------------------------------------
  Arming the presentation.
---------------------------------------------------------------------------*/

/* The verified start of Windows 2000 SP4's version.dll!GetFileVersionInfoW
   (5.0.2195.6623: an SEH frame set up by hand) -- three whole instructions,
   five bytes, position independent:
       push ebp ; mov ebp,esp ; push -1          (55 8b ec 6a ff)
   followed by 'push offset <scope table>' (68 imm32), checked but not taken. */
static const BYTE kGetFileVersionInfoWPrologue[] = { 0x55, 0x8B, 0xEC, 0x6A, 0xFF };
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

/* Append the ASCII string source to the wide string destination (capacity
   in characters, terminator included). FALSE when it does not fit. */
static BOOL ExkAppend(WCHAR *destination, ULONG capacity, const char *source)
{
    ULONG used = 0, i;
    while (used < capacity && destination[used] != 0) used++;
    for (i = 0; source[i] != 0; i++) {
        if (used + i + 1 >= capacity) return FALSE;
        destination[used + i] = (WCHAR)(unsigned char)source[i];
    }
    destination[used + i] = 0;
    return TRUE;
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

BOOL ExcPresentKernelImageVersion(const EXC_PRESENTED_WINDOWS *presented)
{
    WCHAR   systemDirectory[MAX_PATH];
    WCHAR   path[MAX_PATH];
    UINT    length;
    HMODULE versionModule;
    BYTE   *target;
    DWORD   oldProtect = 0;
    ULONG   i;

    /* The presented Windows' kernel image version. */
    g_presentedVersionHigh = ((presented->major & 0xFFFF) << 16) | (presented->minor & 0xFFFF);
    g_presentedVersionLow  = ((DWORD)presented->build << 16) | ExcKernelImageRevision(presented);

    /* The kernel image: the system directory's ntoskrnl.exe (the directory is
       asked for, never assumed: WINNT or Windows, on whichever drive). */
    length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return FALSE;
    for (i = 0; i <= length; i++) path[i] = systemDirectory[i];      /* with its NUL */
    if (!ExkAppend(path, MAX_PATH, "\\ntoskrnl.exe")) return FALSE;
    if (!ExkReadFileIdentity(path, &g_kernelImageIdentity)) return FALSE;

    /* version.dll, by full path from the same directory (a KnownDLL on
       Windows 2000, so this maps the very module the program's own import of
       VERSION.dll uses). The reference is kept for the life of the process,
       so the redirected code can never be unloaded under a caller. */
    for (i = 0; i <= length; i++) path[i] = systemDirectory[i];
    if (!ExkAppend(path, MAX_PATH, "\\version.dll")) return FALSE;
    versionModule = LoadLibraryW(path);
    if (versionModule == NULL) return FALSE;

    target = (BYTE *)GetProcAddress(versionModule, "GetFileVersionInfoW");
    if (target == NULL || !ExkAddressInsideImage(target, (const BYTE *)versionModule))
        return FALSE;
    if (target[0] == EXK_OPCODE_JMP_REL32) return FALSE;     /* someone else's   */
    for (i = 0; i < EXK_PROLOGUE_LENGTH; i++) {
        if (target[i] != kGetFileVersionInfoWPrologue[i]) return FALSE;
    }
    if (target[EXK_PROLOGUE_LENGTH] != EXK_OPCODE_PUSH_IMM32) return FALSE;

    /* Trampoline: the stolen instructions, then back to the function body. */
    for (i = 0; i < EXK_PROLOGUE_LENGTH; i++) g_getFileVersionInfoTrampoline[i] = target[i];
    ExkWriteJump(g_getFileVersionInfoTrampoline + EXK_PROLOGUE_LENGTH, target + EXK_PROLOGUE_LENGTH);
    if (!VirtualProtect(g_getFileVersionInfoTrampoline, sizeof(g_getFileVersionInfoTrampoline),
                        EXK_PAGE_EXECUTE_READWRITE, &oldProtect))
        return FALSE;
    FlushInstructionCache(GetCurrentProcess(), g_getFileVersionInfoTrampoline,
                          sizeof(g_getFileVersionInfoTrampoline));
    g_realGetFileVersionInfoW = (EXK_PFN_GetFileVersionInfoW)(void *)g_getFileVersionInfoTrampoline;

    /* The redirect, in this process's copy-on-write page of version.dll. */
    if (!VirtualProtect(target, EXK_PROLOGUE_LENGTH, EXK_PAGE_EXECUTE_READWRITE, &oldProtect)) {
        g_realGetFileVersionInfoW = NULL;
        return FALSE;
    }
    ExkWriteJump(target, (const void *)&ExkGetFileVersionInfoW);
    VirtualProtect(target, EXK_PROLOGUE_LENGTH, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), target, EXK_PROLOGUE_LENGTH);
    return TRUE;
}
