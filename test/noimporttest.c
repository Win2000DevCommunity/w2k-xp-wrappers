/*===========================================================================
  noimporttest.c -- NOIMPORT.EXE: a Windows program whose image imports
                    nothing still starts with kernel32 loaded, as on
                    Windows XP.

  Windows XP's loader loads kernel32.dll itself for every image of the
  Windows GUI or console subsystem (ntdll's LdrpInitializeProcess), before it
  walks the image's imports. Windows 2000's loader loads kernel32 only when
  the image's imports reach it -- and the first thread of every Windows
  process starts at kernel32!BaseProcessStartThunk (CreateProcess takes the
  address from the parent's kernel32), so an image without imports died at
  its first instruction: an access violation executing an address where
  nothing is mapped. AnyDesk's packer stub is such an image. ExWrapper's
  augmented ntdll reroutes LdrInitializeThunk to a routine that loads
  kernel32 on the first thread of such a process (tools/sysdll_routines.py,
  InitializeThunk).

  This program is that case: its image has no import directory at all (it is
  linked with no import library). It finds kernel32 the only way such a
  program can -- in the loader's module list, PEB->Ldr -- resolves
  GetProcAddress from kernel32's export table by hand, and then checks that
  kernel32 is a working, initialised kernel32:
    image-imports-nothing   this image's import directory is empty (else the
                            test would prove nothing)
    kernel32-in-module-list kernel32.dll is in PEB->Ldr's load-order list
    kernel32-exports        GetProcAddress, GetModuleHandleW and the rest
                            resolve
    module-handle           GetModuleHandleW(L"kernel32.dll") is that module
    process-initialised     kernel32's process start-up ran: the command
                            line, the process id (= the TEB's), the version
    console-output          the standard output handle works (WriteFile)
  Without the routine on Windows 2000 the process never reaches this code:
  the acceptance batch then sees the exit code 0xC0000005.

  Output: "NOIMPORT: PASS|FAIL <check> [detail]", then "NOIMPORT: RESULT
  pass=<n> fail=<m>"; console and COM1; exit code: failures.
===========================================================================*/

typedef unsigned char  BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned long  DWORD;
typedef int            BOOL;
typedef void          *HANDLE;
typedef void          *HMODULE;
typedef void          *FARPROC;
typedef unsigned long  ULONG_PTR;

#define WINAPI __stdcall
#define NULL_POINTER ((void *)0)
#define INVALID_HANDLE ((HANDLE)(ULONG_PTR)-1)

/* x86 TEB / PEB / loader fields (the same on Windows 2000 and XP). */
#define TEB_CLIENT_ID_PROCESS       0x20
#define TEB_PEB                     0x30
#define PEB_IMAGE_BASE_ADDRESS      0x08
#define PEB_LDR                     0x0C
#define LDR_IN_LOAD_ORDER_LIST      0x0C
#define LDR_ENTRY_DLL_BASE          0x18
#define LDR_ENTRY_BASE_DLL_NAME     0x2C   /* UNICODE_STRING */
#define MAXIMUM_MODULES_WALKED      256

/* PE fields. */
#define DOS_HEADER_PE_OFFSET        0x3C
#define NT_HEADERS_OPTIONAL_HEADER  0x18
#define OPTIONAL_HEADER_DIRECTORIES 0x60
#define DIRECTORY_EXPORT            0
#define DIRECTORY_IMPORT            1

typedef struct _LIST_LINK { struct _LIST_LINK *Flink, *Blink; } LIST_LINK;
typedef struct { WORD Length, MaximumLength; WCHAR *Buffer; } COUNTED_STRING;

typedef FARPROC (WINAPI *PFN_GetProcAddress)(HMODULE, const char *);
typedef HMODULE (WINAPI *PFN_GetModuleHandleW)(const WCHAR *);
typedef HANDLE  (WINAPI *PFN_GetStdHandle)(DWORD);
typedef BOOL    (WINAPI *PFN_WriteFile)(HANDLE, const void *, DWORD, DWORD *, void *);
typedef HANDLE  (WINAPI *PFN_CreateFileW)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
typedef BOOL    (WINAPI *PFN_CloseHandle)(HANDLE);
typedef void    (WINAPI *PFN_ExitProcess)(unsigned int);
typedef WCHAR * (WINAPI *PFN_GetCommandLineW)(void);
typedef DWORD   (WINAPI *PFN_GetCurrentProcessId)(void);
typedef DWORD   (WINAPI *PFN_GetVersion)(void);

static PFN_GetProcAddress      g_getProcAddress;
static PFN_GetModuleHandleW    g_getModuleHandleW;
static PFN_GetStdHandle        g_getStdHandle;
static PFN_WriteFile           g_writeFile;
static PFN_CreateFileW         g_createFileW;
static PFN_CloseHandle         g_closeHandle;
static PFN_ExitProcess         g_exitProcess;
static PFN_GetCommandLineW     g_getCommandLineW;
static PFN_GetCurrentProcessId g_getCurrentProcessId;
static PFN_GetVersion          g_getVersion;

static int  g_passed, g_failed;
static char g_line[300];
static DWORD g_lineLength;

static BYTE *CurrentTeb(void)
{
    BYTE *teb;
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(teb));
    return teb;
}

static DWORD Read32(const BYTE *at) { return *(const DWORD *)at; }

/* ASCII-only, case-insensitive comparison of a counted UTF-16 name with a
   literal (module names are compared the way the loader's list holds them). */
static BOOL NameEquals(const COUNTED_STRING *name, const char *literal)
{
    WORD i, count = (WORD)(name->Length / 2);
    for (i = 0; i < count; i++) {
        WCHAR a = name->Buffer[i];
        char b = literal[i];
        if (b == 0) return 0;
        if (a >= 'A' && a <= 'Z') a = (WCHAR)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != (WCHAR)(BYTE)b) return 0;
    }
    return literal[count] == 0;
}

/* The base of a module in the loader's load-order list, or NULL. */
static BYTE *FindLoadedModule(const char *name)
{
    BYTE *peb = (BYTE *)Read32(CurrentTeb() + TEB_PEB);
    BYTE *loaderData = (BYTE *)Read32(peb + PEB_LDR);
    LIST_LINK *head, *link;
    unsigned int walked = 0;
    if (loaderData == NULL_POINTER) return NULL_POINTER;
    head = (LIST_LINK *)(loaderData + LDR_IN_LOAD_ORDER_LIST);
    for (link = head->Flink; link != head && walked < MAXIMUM_MODULES_WALKED; link = link->Flink, walked++) {
        BYTE *entry = (BYTE *)link;
        if (NameEquals((const COUNTED_STRING *)(entry + LDR_ENTRY_BASE_DLL_NAME), name))
            return (BYTE *)Read32(entry + LDR_ENTRY_DLL_BASE);
    }
    return NULL_POINTER;
}

/* An image's data directory (RVA and size). */
static void ImageDirectory(const BYTE *image, unsigned int index, DWORD *rva, DWORD *size)
{
    const BYTE *ntHeaders = image + Read32(image + DOS_HEADER_PE_OFFSET);
    const BYTE *directory = ntHeaders + NT_HEADERS_OPTIONAL_HEADER + OPTIONAL_HEADER_DIRECTORIES + 8 * index;
    *rva = Read32(directory);
    *size = Read32(directory + 4);
}

/* A named export's address, read from the export directory by hand (only
   for GetProcAddress itself; forwarders are not followed). */
static FARPROC FindExport(const BYTE *module, const char *wanted)
{
    DWORD directoryRva, directorySize, i;
    const BYTE *directory;
    ImageDirectory(module, DIRECTORY_EXPORT, &directoryRva, &directorySize);
    if (directoryRva == 0) return NULL_POINTER;
    directory = module + directoryRva;
    for (i = 0; i < Read32(directory + 24); i++) {                     /* NumberOfNames */
        const char *name = (const char *)module + Read32(module + Read32(directory + 32) + 4 * i);
        unsigned int k = 0;
        while (name[k] && name[k] == wanted[k]) k++;
        if (name[k] == 0 && wanted[k] == 0) {
            WORD ordinalIndex = *(const WORD *)(module + Read32(directory + 36) + 2 * i);
            DWORD functionRva = Read32(module + Read32(directory + 28) + 4 * ordinalIndex);
            if (functionRva >= directoryRva && functionRva < directoryRva + directorySize)
                return NULL_POINTER;                                    /* a forwarder */
            return (FARPROC)(module + functionRva);
        }
    }
    return NULL_POINTER;
}

/*---------------------------------------------------------------------------
  Output: console + COM1 (once kernel32 is reached).
---------------------------------------------------------------------------*/
static void Put(const char *text)
{
    while (*text && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void PutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 15];
    text[10] = 0;
    Put(text);
}

static void PutDecimal(DWORD value)
{
    char digits[12]; int k = 11;
    digits[k] = 0;
    do { digits[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Put(digits + k);
}

static void EndLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    DWORD written;
    HANDLE port;
    Put("\r\n");
    if (g_writeFile != NULL_POINTER && g_getStdHandle != NULL_POINTER)
        g_writeFile(g_getStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), g_line, g_lineLength, &written, NULL_POINTER);
    if (g_createFileW != NULL_POINTER) {
        port = g_createFileW(serialPort, 0x40000000 /* GENERIC_WRITE */, 0, NULL_POINTER, 3 /* OPEN_EXISTING */,
                             0, NULL_POINTER);
        if (port != INVALID_HANDLE) {
            g_writeFile(port, g_line, g_lineLength, &written, NULL_POINTER);
            g_closeHandle(port);
        }
    }
    g_lineLength = 0;
}

static void Report(BOOL ok, const char *check, const char *detail, DWORD value)
{
    if (ok) g_passed++; else g_failed++;
    Put(ok ? "NOIMPORT: PASS " : "NOIMPORT: FAIL ");
    Put(check);
    if (detail != NULL_POINTER) { Put(" "); Put(detail); PutHex(value); }
    EndLine();
}

void __stdcall start(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    BYTE *self, *kernel32;
    DWORD importRva, importSize;
    WCHAR *commandLine;

    self = (BYTE *)Read32((BYTE *)Read32(CurrentTeb() + TEB_PEB) + PEB_IMAGE_BASE_ADDRESS);
    ImageDirectory(self, DIRECTORY_IMPORT, &importRva, &importSize);

    kernel32 = FindLoadedModule("kernel32.dll");
    if (kernel32 == NULL_POINTER) {
        /* Nothing to print with and nothing to exit with: fault on purpose,
           as the process would have without the loader's kernel32. */
        *(volatile DWORD *)0 = 0x4E4F4B33;
    }
    g_getProcAddress = (PFN_GetProcAddress)FindExport(kernel32, "GetProcAddress");
    if (g_getProcAddress != NULL_POINTER) {
        g_getModuleHandleW = (PFN_GetModuleHandleW)g_getProcAddress(kernel32, "GetModuleHandleW");
        g_getStdHandle = (PFN_GetStdHandle)g_getProcAddress(kernel32, "GetStdHandle");
        g_writeFile = (PFN_WriteFile)g_getProcAddress(kernel32, "WriteFile");
        g_createFileW = (PFN_CreateFileW)g_getProcAddress(kernel32, "CreateFileW");
        g_closeHandle = (PFN_CloseHandle)g_getProcAddress(kernel32, "CloseHandle");
        g_exitProcess = (PFN_ExitProcess)g_getProcAddress(kernel32, "ExitProcess");
        g_getCommandLineW = (PFN_GetCommandLineW)g_getProcAddress(kernel32, "GetCommandLineW");
        g_getCurrentProcessId = (PFN_GetCurrentProcessId)g_getProcAddress(kernel32, "GetCurrentProcessId");
        g_getVersion = (PFN_GetVersion)g_getProcAddress(kernel32, "GetVersion");
    }
    if (g_writeFile == NULL_POINTER || g_createFileW == NULL_POINTER || g_closeHandle == NULL_POINTER ||
        g_exitProcess == NULL_POINTER || g_getModuleHandleW == NULL_POINTER || g_getStdHandle == NULL_POINTER ||
        g_getCommandLineW == NULL_POINTER || g_getCurrentProcessId == NULL_POINTER || g_getVersion == NULL_POINTER) {
        *(volatile DWORD *)0 = 0x4E4F4550;                     /* kernel32 without its exports: fault */
    }

    Report(importRva == 0 && importSize == 0, "image-imports-nothing", "import directory size ", importSize);
    Report(kernel32 != NULL_POINTER, "kernel32-in-module-list", "at ", (DWORD)(ULONG_PTR)kernel32);
    Report(1, "kernel32-exports", "GetProcAddress at ", (DWORD)(ULONG_PTR)g_getProcAddress);
    Report(g_getModuleHandleW(kernel32Name) == (HMODULE)kernel32, "module-handle", "GetModuleHandleW: ",
           (DWORD)(ULONG_PTR)g_getModuleHandleW(kernel32Name));
    commandLine = g_getCommandLineW();
    Report(commandLine != NULL_POINTER && commandLine[0] != 0 &&
           g_getCurrentProcessId() == Read32(CurrentTeb() + TEB_CLIENT_ID_PROCESS) &&
           (g_getVersion() & 0xFF) >= 5,
           "process-initialised", "version ", g_getVersion());
    {
        DWORD written = 0;
        static const char probe[] = "NOIMPORT: (standard output works)\r\n";
        BOOL ok = g_writeFile(g_getStdHandle((DWORD)-11), probe, sizeof(probe) - 1, &written, NULL_POINTER);
        Report(ok && written == sizeof(probe) - 1, "console-output", "bytes ", written);
    }

    Put("NOIMPORT: RESULT pass=");
    PutDecimal((DWORD)g_passed);
    Put(" fail=");
    PutDecimal((DWORD)g_failed);
    EndLine();
    g_exitProcess((unsigned int)g_failed);
}
