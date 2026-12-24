/*===========================================================================
  imagebasetest.c -- IMGBASE.EXE: every DLL a Windows program loads sits at
                     the address it is linked for, as on Windows XP.

  A DLL that cannot be mapped at its own address is relocated, and every page
  the loader fixes up becomes a private copy in that process. Two ExWrapper
  layouts used to cause that on Windows 2000:
    * ExWrapper's modules once sat at 0x10000000 to 0x30000000, where large
      application DLLs are linked (Chromium's chrome.dll at 0x1A000000, 221 MB
      of it copied into every Supermium process); they now have one block at
      0x5C000000 (build/build.sh, tools/check_module_slots.py);
    * an augmented system DLL is longer than Windows' own, and gdi32's image
      reached ntdll's base on Windows 2000 SP4 + Rollup 1, so gdi32 was
      relocated in every Windows program; the installer now moves a staged
      DLL that collides to the nearest free place (exwrapsetup.c, Section
      10d, step 1b; exaugment.c, ExAugmentChooseBase / ExAugmentRebase).
  On Windows XP SP3 no system DLL is relocated either.

  One relocation is Windows 2000's own layout, not ExWrapper's: a Windows XP
  assembly from the side-by-side store (the user's XP media) linked for an
  address a Windows 2000 system DLL occupies -- Common Controls 6.0, linked
  for 0x773D0000, inside Windows 2000's activeds.dll (0x773B0000-0x773DF000),
  which Internet Explorer 6's components load through their own manifests as
  they do on Windows XP. Microsoft's files are never rebased, so such a module
  is reported as INFO, with the module that holds its address, and is not
  counted:
    "IMGBASE: INFO <module> at 0x........, linked for 0x........ -- ..."

  What it does: loads each system DLL the installer augments, by name only
  (LoadLibraryW searches the system directory -- no path is written here), and
  looks up a few Windows XP functions through them, which on Windows 2000
  loads the ExWrapper modules they forward to. Then, for every module in the
  process (the loader's own list, PEB->Ldr), the address it was loaded at is
  compared with the ImageBase its file on disk declares:
    "IMGBASE: PASS <module> at 0x........"
    "IMGBASE: FAIL <module> at 0x........, linked for 0x........ (relocated)"
  "IMGBASE: RESULT pass=<n> fail=<m>" ends the output (exit code: failures).
  Console and COM1, hand-formatted (no C runtime).
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);

#define GENERIC_READ_          0x80000000UL
#define FILE_SHARE_READ_WRITE_ 0x00000003UL
#define OPEN_EXISTING_         3UL
#define HEADER_BYTES           4096UL     /* the PE headers fit the first page */

/* The loader's module list (x86; the same on Windows 2000 and XP). */
#define TEB_PEB_OFFSET               0x30
#define PEB_LDR_OFFSET               0x0C
#define LDR_IN_LOAD_ORDER_LIST       0x0C
#define LDR_ENTRY_DLL_BASE           0x18
#define LDR_ENTRY_SIZE_OF_IMAGE      0x20
#define LDR_ENTRY_FULL_DLL_NAME      0x24  /* UNICODE_STRING */
#define LDR_ENTRY_BASE_DLL_NAME      0x2C  /* UNICODE_STRING */
#define MAXIMUM_MODULES_LISTED       512

typedef struct _LIST_LINK {
    struct _LIST_LINK *Flink;
    struct _LIST_LINK *Blink;
} LIST_LINK;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} COUNTED_STRING;

/* The system DLLs the installer augments (build/sysdlls.recipe), less
   msv1_0.dll, an LSA authentication package that only lsass loads. */
static const char *const kSystemDlls[] = {
    "activeds.dll", "advapi32.dll", "comctl32.dll", "crypt32.dll", "dbghelp.dll",
    "dnsapi.dll", "gdi32.dll", "hid.dll", "imm32.dll", "iphlpapi.dll", "kernel32.dll",
    "msafd.dll", "msvcrt.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll", "psapi.dll",
    "rpcrt4.dll", "shell32.dll", "shlwapi.dll", "urlmon.dll", "user32.dll",
    "winspool.drv", "ws2_32.dll", "wtsapi32.dll"
};

/* Windows XP functions whose lookup loads, on Windows 2000, the ExWrapper
   module each forwards to (on Windows XP they are the system's own). */
static const struct { const char *dll; const char *function; } kXpFunctions[] = {
    { "kernel32.dll", "RtlCaptureStackBackTrace" },     /* -> ExNtdll  */
    { "advapi32.dll", "ConvertStringSidToSidW" },       /* -> ExAdvapi */
    { "kernel32.dll", "GetNativeSystemInfo" },          /* -> ExKernel */
    { "user32.dll",   "GetLayeredWindowAttributes" },   /* -> ExUser   */
    { "ws2_32.dll",   "getaddrinfo" },                  /* -> ExWsock  */
    { "shlwapi.dll",  "SHRegGetValueW" },               /* -> ExShlwap */
};

/*---------------------------------------------------------------------------
  Output: console + COM1.
---------------------------------------------------------------------------*/
static char  g_line[400];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void FlushLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(serialPort, 0x40000000 /* GENERIC_WRITE */, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_line, g_lineLength, &written, NULL);
        CloseHandle(port);
    }
    g_lineLength = 0;
}

static void Put(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void PutCounted(const COUNTED_STRING *text)
{
    USHORT i;
    for (i = 0; text->Buffer != NULL && i < text->Length / 2 && g_lineLength < sizeof(g_line) - 3; i++) {
        WCHAR c = text->Buffer[i];
        g_line[g_lineLength++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
    }
}

static void PutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    int shift;
    Put("0x");
    for (shift = 28; shift >= 0; shift -= 4) {
        char one[2];
        one[0] = digits[(value >> shift) & 15];
        one[1] = 0;
        Put(one);
    }
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void EndLine(void) { Put("\r\n"); FlushLine(); }

/*---------------------------------------------------------------------------
  The ImageBase a module's file declares; FALSE when the file cannot be read.
---------------------------------------------------------------------------*/
static BOOL ReadLinkedBase(const COUNTED_STRING *path, DWORD *linkedBase)
{
    static WCHAR name[520];
    static BYTE header[HEADER_BYTES];
    HANDLE file;
    DWORD read = 0, peOffset;
    USHORT i;

    if (path->Buffer == NULL || path->Length / 2 >= sizeof(name) / sizeof(name[0])) return FALSE;
    for (i = 0; i < path->Length / 2; i++) name[i] = path->Buffer[i];
    name[i] = 0;
    file = CreateFileW(name, GENERIC_READ_, FILE_SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    if (!ReadFile(file, header, sizeof(header), &read, NULL)) read = 0;
    CloseHandle(file);
    if (read < 0x40 || header[0] != 'M' || header[1] != 'Z') return FALSE;
    peOffset = *(DWORD *)(header + 0x3C);
    if (peOffset > read - 0x40 || header[peOffset] != 'P' || header[peOffset + 1] != 'E') return FALSE;
    if (*(USHORT *)(header + peOffset + 24) != 0x10B) return FALSE;      /* PE32 optional header */
    *linkedBase = *(DWORD *)(header + peOffset + 24 + 28);              /* ImageBase */
    return TRUE;
}

static void LoadSystemDlls(void)
{
    unsigned int i, k;
    for (i = 0; i < sizeof(kSystemDlls) / sizeof(kSystemDlls[0]); i++) {
        WCHAR name[32];
        for (k = 0; kSystemDlls[i][k] && k + 1 < 32; k++) name[k] = (WCHAR)kSystemDlls[i][k];
        name[k] = 0;
        if (LoadLibraryW(name) == NULL) {
            Put("IMGBASE: note ");
            Put(kSystemDlls[i]);
            Put(" is not on this machine");
            EndLine();
        }
    }
    for (i = 0; i < sizeof(kXpFunctions) / sizeof(kXpFunctions[0]); i++) {
        WCHAR name[32];
        for (k = 0; kXpFunctions[i].dll[k] && k + 1 < 32; k++) name[k] = (WCHAR)kXpFunctions[i].dll[k];
        name[k] = 0;
        GetProcAddress(LoadLibraryW(name), kXpFunctions[i].function);
    }
}

/* ASCII letters without case; any other character must be equal. */
static WCHAR FoldCase(WCHAR c)
{
    return (c >= 'a' && c <= 'z') ? (WCHAR)(c - ('a' - 'A')) : c;
}

/* TRUE when the module's path begins with the folder `folder` (a path
   without its final backslash) followed by a backslash. */
static BOOL PathIsInFolder(const COUNTED_STRING *path, const WCHAR *folder)
{
    USHORT i, characters = (USHORT)(path->Length / 2);
    for (i = 0; folder[i] != 0; i++)
        if (i >= characters || FoldCase(path->Buffer[i]) != FoldCase(folder[i])) return FALSE;
    return i < characters && path->Buffer[i] == '\\';
}

/* The side-by-side store (<Windows>\WinSxS) and the system directory, found
   from Windows itself (no path written in). */
static WCHAR g_sideBySideFolder[MAX_PATH + 8];
static WCHAR g_systemFolder[MAX_PATH];

static void FindWindowsFolders(void)
{
    static const WCHAR sideBySideName[] = { '\\','W','i','n','S','x','S', 0 };
    UINT length = GetWindowsDirectoryW(g_sideBySideFolder, MAX_PATH), k;
    if (length == 0 || length >= MAX_PATH) {
        g_sideBySideFolder[0] = 0;
    } else {
        for (k = 0; sideBySideName[k] != 0; k++) g_sideBySideFolder[length + k] = sideBySideName[k];
        g_sideBySideFolder[length + k] = 0;
    }
    if (GetSystemDirectoryW(g_systemFolder, MAX_PATH) == 0) g_systemFolder[0] = 0;
}

/* The loaded module whose image covers `address`, other than `self`; NULL
   when none does. */
static BYTE *ModuleHolding(DWORD address, BYTE *self)
{
    BYTE *peb, *loaderData;
    LIST_LINK *head, *link;
    unsigned int listed = 0;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    loaderData = *(BYTE **)(peb + PEB_LDR_OFFSET);
    head = (LIST_LINK *)(loaderData + LDR_IN_LOAD_ORDER_LIST);
    for (link = head->Flink; link != head && listed < MAXIMUM_MODULES_LISTED; link = link->Flink, listed++) {
        BYTE *entry = (BYTE *)link;
        DWORD base = *(DWORD *)(entry + LDR_ENTRY_DLL_BASE), size = *(DWORD *)(entry + LDR_ENTRY_SIZE_OF_IMAGE);
        if (entry != self && address >= base && address - base < size) return entry;
    }
    return NULL;
}

static void CheckEveryModule(void)
{
    BYTE *peb, *loaderData;
    LIST_LINK *head, *link;
    unsigned int listed = 0;

    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    loaderData = *(BYTE **)(peb + PEB_LDR_OFFSET);
    head = (LIST_LINK *)(loaderData + LDR_IN_LOAD_ORDER_LIST);
    for (link = head->Flink; link != head && listed < MAXIMUM_MODULES_LISTED; link = link->Flink, listed++) {
        BYTE *entry = (BYTE *)link;                               /* InLoadOrderLinks is first */
        DWORD loadedAt = *(DWORD *)(entry + LDR_ENTRY_DLL_BASE), linkedBase = 0;
        const COUNTED_STRING *fullName = (const COUNTED_STRING *)(entry + LDR_ENTRY_FULL_DLL_NAME);
        const COUNTED_STRING *baseName = (const COUNTED_STRING *)(entry + LDR_ENTRY_BASE_DLL_NAME);
        if (!ReadLinkedBase(fullName, &linkedBase)) {
            g_failed++;
            Put("IMGBASE: FAIL ");
            PutCounted(baseName);
            Put(": its file cannot be read");
            EndLine();
            continue;
        }
        if (linkedBase == loadedAt) {
            g_passed++;
            Put("IMGBASE: PASS ");
            PutCounted(baseName);
            Put(" at ");
            PutHex(loadedAt);
        } else if (g_sideBySideFolder[0] != 0 && g_systemFolder[0] != 0 && PathIsInFolder(fullName, g_sideBySideFolder) &&
                   ModuleHolding(linkedBase, entry) != NULL &&
                   PathIsInFolder((const COUNTED_STRING *)(ModuleHolding(linkedBase, entry) + LDR_ENTRY_FULL_DLL_NAME),
                                  g_systemFolder)) {
            /* Windows XP's assembly over a Windows 2000 system DLL's range */
            Put("IMGBASE: INFO ");
            PutCounted(baseName);
            Put(" at ");
            PutHex(loadedAt);
            Put(", linked for ");
            PutHex(linkedBase);
            Put(" -- Windows XP's assembly from the side-by-side store; Windows 2000's ");
            PutCounted((const COUNTED_STRING *)(ModuleHolding(linkedBase, entry) + LDR_ENTRY_BASE_DLL_NAME));
            Put(" holds that address");
        } else {
            g_failed++;
            Put("IMGBASE: FAIL ");
            PutCounted(baseName);
            Put(" at ");
            PutHex(loadedAt);
            Put(", linked for ");
            PutHex(linkedBase);
            Put(" (relocated)");
        }
        EndLine();
    }
}

void __stdcall start(void)
{
    FindWindowsFolders();
    LoadSystemDlls();
    CheckEveryModule();
    Put("IMGBASE: RESULT pass=");
    PutDecimal((DWORD)g_passed);
    Put(" fail=");
    PutDecimal((DWORD)g_failed);
    EndLine();
    ExitProcess((UINT)g_failed);
}
