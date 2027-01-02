/*===========================================================================
  exsxs_hostdriver.c -- host-side command driver for ExKernel's Side-by-Side
                        layer (manifest parser, assembly resolver, activation-
                        context generation, PE reader, process default context
                        and loader integration) together with the ExNtdll
                        activation-context engine and ExCore.

  Host-test only; never part of a Windows build. test/host/exsxs_hosttest.py
  builds a Windows directory tree (WinSxS store, publisher policies,
  applications, PE files it generates) under a temporary root, runs this
  program and checks every answer. Compiled 32-bit (the i386 data model of the
  target) under AddressSanitizer + UndefinedBehaviorSanitizer.

  The loader integration's internals are static, so this driver includes
  exsxs_loader.c directly to reach them; every other source is linked as is.

  The in-process integration is exercised end to end: the driver builds a small
  PE image in memory standing in for kernel32.dll -- its import table names
  ntdll.dll!RtlCreateProcessParameters, ntdll.dll!LdrLoadDll and
  ntdll.dll!LdrShutdownProcess (plus a decoy import of the same name from
  another DLL and a by-ordinal import) -- and registers it as the loaded
  kernel32. ExKernelSxsInitializeProcess then interposes on that import table
  exactly as it does on Windows, and the LOADLIB, CREATEPROC and SHUTDOWN
  commands call through the import slots, as kernel32's LoadLibrary,
  CreateProcess and ExitProcess do, into recording stand-ins for the ntdll
  routines. The process-shutdown semantics (exkernel_shutdown.c, also included
  directly) are exercised the same way on a synthetic mlang.dll in Windows
  2000's design (kernel32 HeapCreate + HeapDestroy imports) or XP's (no
  HeapCreate), whose HeapDestroy slot the HEAPDESTROY command calls through.

  Commands: one per line, fields separated by TAB; "-" means absent/NULL.
  Replies are one line: "OK ...", "NONE", "FAIL" or "ERR <code>".
    ROOT <host dir>                 the directory standing in for the drives
    WINDIR <windows directory>      e.g. C:\WINNT or D:\Windows
    IMAGEPATH <exe path>            the running executable (PEB image path)
    PARSE <manifest path>
    RESOLVE <name> <version> <token> <arch> <language> <probe dir>
    BUILD <manifest path> <directory> <strict 0|1>
    APPCTX <executable path>
    IMAGE <pe path>
    PLAN <image path> <search path> <dll|exe>
    COMPOSE <assembly dirs ;-list> <base path> <dll directory>
    CREATE <source> <resource id> <assembly dir> <flags hex>   CreateActCtxW
    ACTIVATE <source>               CreateActCtxW + ActivateActCtx
    DEACTIVATE                      DeactivateActCtx of the last ACTIVATE
    REDIRECT <dll name>             redirection through the active frame, the
                                    process default and the system default
    SYSDEFAULT                      the system default context's entries
    FINDDLL <dll name>              FindActCtxSectionStringW, DLL redirection
    SETDLLDIR <directory>           SetDllDirectoryW
    LOADPREP <dll name> <dll path> <characteristics>  the LdrLoadDll decisions
    CHILDPREP <exe path> <dll path> the CreateProcess decision (child DllPath)
    INIT                            ExKernelSxsInitializeProcess
    LOADLIB <dll name> <dll path> <characteristics>   through kernel32's slot
    CREATEPROC <exe path> <dll path>                  through kernel32's slot
    MLANG <w2k|xp|->                a fresh synthetic mlang.dll is now loaded
                                    (Windows 2000's or XP's design), or none
    HEAPDESTROY                     mlang.dll's HeapDestroy, through its slot
    INSTALLER <both|alone|->        msi.dll is now loaded, with ExMsi.dll to be
                                    found or without, or is not loaded any more
    PARTS                           how often ExMsi's part of msi.dll has been
                                    started, whether for msi.dll, and whether the
                                    loader lock was held then; who holds it now
    CLIENT <none|identification|anonymous>   whom the thread acts for from now
                                    on: at "identification" it can open
                                    nothing, at "anonymous" not even its token
    WHO                             whom it acts for now, and how many handles
                                    of its token are open
    SHUTDOWN                        LdrShutdownProcess, through kernel32's slot
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../modules/exkernel/exsxs_loader.c"
#include "../../modules/exkernel/exkernel_shutdown.c"

/* A part's DLL is opened with the identity the thread has (CLIENT). */
static HMODULE WINAPI LoadPartAsThread(LPCWSTR name);
#define LoadLibraryW LoadPartAsThread
#include "../../modules/exkernel/exkernel_moduleparts.c"
#undef LoadLibraryW
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);

/* host shim extension points (win32_hostshim.c, win32_fileshim.c) */
typedef struct { const char *name; void *address; } HOST_EXPORT;
void HostRegisterModule(const char *baseName, const HOST_EXPORT *exports);
void HostRegisterImage(const char *baseName, void *imageBase, SIZE_T imageSize);
void HostSetProcessImagePath(const char *path);
void HostSetWindowsRoot(const char *root);
void HostSetWindowsDirectory(const char *windowsDirectory);

/* the ExNtdll engine (exntdll_sxs.c), linked in */
NTSTATUS WINAPI ExNtdllRtlCreateActivationContext(ULONG, PVOID, ULONG, EXSXS_PFN_NOTIFY, PVOID, PVOID *);
void     WINAPI ExNtdllRtlAddRefActivationContext(PVOID);
void     WINAPI ExNtdllRtlReleaseActivationContext(PVOID);
NTSTATUS WINAPI ExNtdllRtlZombifyActivationContext(PVOID);
NTSTATUS WINAPI ExNtdllRtlActivateActivationContext(ULONG, PVOID, ULONG_PTR *);
void     WINAPI ExNtdllRtlDeactivateActivationContext(ULONG, ULONG_PTR);
NTSTATUS WINAPI ExNtdllRtlGetActiveActivationContext(PVOID *);
NTSTATUS WINAPI ExNtdllRtlQueryInformationActivationContext(ULONG, PVOID, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
NTSTATUS WINAPI ExNtdllRtlFindActivationContextSectionString(ULONG, const void *, ULONG,
                                                             const EXSXS_UNICODE_STRING *, PVOID);
NTSTATUS WINAPI ExNtdllRtlFindActivationContextSectionGuid(ULONG, const void *, ULONG, const void *, PVOID);
NTSTATUS WINAPI ExNtdllSetProcessDefaultActivationContext(PVOID);
PVOID    WINAPI ExNtdllGetProcessDefaultActivationContext(void);
NTSTATUS WINAPI ExNtdllSetSystemDefaultActivationContext(PVOID);
PVOID    WINAPI ExNtdllGetSystemDefaultActivationContext(void);

/* ExKernel entry points under test (exsxs.c, exkernel_dlldir.c); the ACTCTXW
   block is passed in the SDK layout below. */
HANDLE WINAPI ExKernelCreateActCtxW(void *actCtx);
BOOL   WINAPI ExKernelActivateActCtx(HANDLE context, ULONG_PTR *cookie);
BOOL   WINAPI ExKernelDeactivateActCtx(DWORD flags, ULONG_PTR cookie);
VOID   WINAPI ExKernelReleaseActCtx(HANDLE context);
BOOL   WINAPI ExKernelFindActCtxSectionStringW(DWORD flags, const void *extensionGuid, ULONG sectionId,
                                               LPCWSTR stringToFind, PVOID returnedData);
BOOL   WINAPI ExKernelSetDllDirectoryW(LPCWSTR path);

/* ExNtdll's report of loader shutdown (ExNtdllNoteLoaderShutdown): counted. */
static int g_loaderShutdownNotes;
static VOID WINAPI RecordNoteLoaderShutdown(void) { g_loaderShutdownNotes++; }

static const HOST_EXPORT kExNtdllExports[] = {
    { "RtlCreateActivationContext",            (void *)ExNtdllRtlCreateActivationContext },
    { "RtlAddRefActivationContext",            (void *)ExNtdllRtlAddRefActivationContext },
    { "RtlReleaseActivationContext",           (void *)ExNtdllRtlReleaseActivationContext },
    { "RtlZombifyActivationContext",           (void *)ExNtdllRtlZombifyActivationContext },
    { "RtlActivateActivationContext",          (void *)ExNtdllRtlActivateActivationContext },
    { "RtlDeactivateActivationContext",        (void *)ExNtdllRtlDeactivateActivationContext },
    { "RtlGetActiveActivationContext",         (void *)ExNtdllRtlGetActiveActivationContext },
    { "RtlQueryInformationActivationContext",  (void *)ExNtdllRtlQueryInformationActivationContext },
    { "RtlFindActivationContextSectionString", (void *)ExNtdllRtlFindActivationContextSectionString },
    { "RtlFindActivationContextSectionGuid",   (void *)ExNtdllRtlFindActivationContextSectionGuid },
    { "ExNtdllSetProcessDefaultActivationContext", (void *)ExNtdllSetProcessDefaultActivationContext },
    { "ExNtdllGetProcessDefaultActivationContext", (void *)ExNtdllGetProcessDefaultActivationContext },
    { "ExNtdllSetSystemDefaultActivationContext",  (void *)ExNtdllSetSystemDefaultActivationContext },
    { "ExNtdllGetSystemDefaultActivationContext",  (void *)ExNtdllGetSystemDefaultActivationContext },
    { "ExNtdllNoteLoaderShutdown",                 (void *)RecordNoteLoaderShutdown },
    { NULL, NULL }
};

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
static WCHAR *Widen(const char *text)
{
    size_t length = strlen(text), i;
    WCHAR *wide = (WCHAR *)calloc(length + 1, sizeof(WCHAR));
    for (i = 0; i < length; i++) wide[i] = (WCHAR)(unsigned char)text[i];
    return wide;
}

static const char *Arg(char **fields, int index) { return strcmp(fields[index], "-") == 0 ? NULL : fields[index]; }
static WCHAR *WidenArg(char **fields, int index) { return Arg(fields, index) ? Widen(fields[index]) : NULL; }

/* Print a wide string as one-line ASCII (control and non-ASCII characters --
   which corrupted inputs produce -- become '?', so a reply never spans lines). */
static void PrintWide(const WCHAR *text)
{
    if (text == NULL) { fputs("-", stdout); return; }
    for (; *text != 0; text++) putchar(*text >= 0x20 && *text < 0x7F ? (char)*text : '?');
}

static void PrintIdentity(const EXSXS_IDENTITY *identity)
{
    PrintWide(identity->name); putchar('|'); PrintWide(identity->version); putchar('|');
    PrintWide(identity->type); putchar('|'); PrintWide(identity->processorArchitecture); putchar('|');
    PrintWide(identity->publicKeyToken); putchar('|'); PrintWide(identity->language);
}

static void PrintVersion(const EXSXS_VERSION *version)
{
    printf("%u.%u.%u.%u", version->major, version->minor, version->build, version->revision);
}

static void PrintEntries(const EXSXS_ENTRY *entry)
{
    int first = 1;
    for (; entry != NULL; entry = entry->next) {
        if (!first) putchar(';');
        first = 0;
        printf("%lu:", (unsigned long)entry->sectionId);
        PrintWide(entry->key);
        putchar('=');
        PrintWide(entry->value);
    }
}

static void InitString(EXSXS_UNICODE_STRING *string, WCHAR *text)
{
    size_t length = 0;
    while (text != NULL && text[length] != 0) length++;
    string->Length = (USHORT)(length * sizeof(WCHAR));
    string->MaximumLength = (USHORT)(string->Length + sizeof(WCHAR));
    string->Buffer = text;
}

/* ACTCTXW (SDK layout) */
typedef struct {
    ULONG cbSize; DWORD dwFlags; LPCWSTR lpSource; USHORT wProcessorArchitecture; USHORT wLangId;
    LPCWSTR lpAssemblyDirectory; LPCWSTR lpResourceName; LPCWSTR lpApplicationName; HMODULE hModule;
} HOST_ACTCTXW;

/* ACTCTX_SECTION_KEYED_DATA as the Visual C++ 9 runtime passes it (cbSize 0x40:
   the Windows Server 2003 SDK layout, a superset of XP's). */
typedef struct {
    ULONG  cbSize, ulDataFormatVersion;
    PVOID  lpData;
    ULONG  ulLength;
    PVOID  lpSectionGlobalData;
    ULONG  ulSectionGlobalDataLength;
    PVOID  lpSectionBase;
    ULONG  ulSectionTotalLength;
    HANDLE hActCtx;
    ULONG  ulAssemblyRosterIndex;
    ULONG  trailing[6];
} HOST_KEYED_DATA;

static ULONG_PTR g_lastCookie;
static HANDLE    g_lastActivated;

/*---------------------------------------------------------------------------
  The synthetic in-memory kernel32.dll and the recording ntdll stand-ins.
---------------------------------------------------------------------------*/
#define HOST_IMAGE_SIZE 4096u
static BYTE g_kernel32Image[HOST_IMAGE_SIZE] __attribute__((aligned(16)));

/* RVAs inside the synthetic image */
#define K32_IMPORT_DESCRIPTORS  0x200u     /* decoy, ntdll, terminator (3 x 20 bytes) */
#define K32_NAME_DECOY_DLL      0x280u
#define K32_NAME_NTDLL          0x290u
#define K32_DECOY_NAME_TABLE    0x2C0u
#define K32_DECOY_SLOTS         0x2D0u
#define K32_NTDLL_NAME_TABLE    0x300u
#define K32_NTDLL_SLOTS         0x340u     /* [0] RtlCreateProcessParameters [1] ordinal [2] LdrLoadDll
                                              [3] LdrShutdownProcess */
#define K32_BYNAME_CREATE       0x400u
#define K32_BYNAME_LOADDLL      0x430u
#define K32_BYNAME_SHUTDOWN     0x460u

static int   g_genuineLoadCalls, g_genuineCreateCalls;
static WCHAR g_seenSearchPath[8192], g_seenName[1024], g_seenChildPath[8192];
static ULONG g_seenCharacteristics;
static DWORD g_seenLastError;

static void CopyCounted(WCHAR *target, size_t capacity, const WCHAR *source, size_t characters)
{
    size_t i;
    if (source == NULL) { target[0] = '-'; target[1] = 0; return; }
    for (i = 0; i < characters && i + 1 < capacity; i++) target[i] = source[i];
    target[i] = 0;
}

/* The cache of the programs that need no compatibility layer (exkernel_appcompatcache.c): what it
   is told of a program that starts. */
static int   g_notedPrograms;
static WCHAR g_notedProgram[1024];
void ExKernelNoteStartedProgram(PCWSTR programPath, PVOID environment)
{
    size_t characters = 0;
    (void)environment;
    while (programPath[characters] != 0) characters++;
    CopyCounted(g_notedProgram, 1024, programPath, characters);
    g_notedPrograms++;
}

static NTSTATUS WINAPI GenuineLdrLoadDll(PWSTR dllPath, PULONG dllCharacteristics,
                                         EXSXS_UNICODE_STRING *dllName, PVOID *dllHandle)
{
    size_t length = 0;
    g_genuineLoadCalls++;
    g_seenLastError = GetLastError();                  /* the caller's value must arrive intact */
    while (dllPath != NULL && dllPath[length] != 0) length++;
    CopyCounted(g_seenSearchPath, 8192, dllPath, length);
    CopyCounted(g_seenName, 1024, dllName->Buffer, dllName->Length / sizeof(WCHAR));
    g_seenCharacteristics = dllCharacteristics != NULL ? *dllCharacteristics : 0xFFFFFFFFu;
    *dllHandle = (PVOID)(ULONG_PTR)0x10000000u;
    SetLastError(1234u);                               /* the loader's own last error stands */
    return 0;
}

static NTSTATUS WINAPI GenuineRtlCreateProcessParameters(
    PVOID *processParameters, EXSXS_UNICODE_STRING *imagePathName, EXSXS_UNICODE_STRING *dllPath,
    EXSXS_UNICODE_STRING *currentDirectory, EXSXS_UNICODE_STRING *commandLine, PVOID environment,
    EXSXS_UNICODE_STRING *windowTitle, EXSXS_UNICODE_STRING *desktopInfo,
    EXSXS_UNICODE_STRING *shellInfo, EXSXS_UNICODE_STRING *runtimeData)
{
    (void)imagePathName; (void)currentDirectory; (void)commandLine; (void)environment;
    (void)windowTitle; (void)desktopInfo; (void)shellInfo; (void)runtimeData;
    g_genuineCreateCalls++;
    if (dllPath != NULL) CopyCounted(g_seenChildPath, 8192, dllPath->Buffer, dllPath->Length / sizeof(WCHAR));
    else CopyCounted(g_seenChildPath, 8192, NULL, 0);
    *processParameters = (PVOID)(ULONG_PTR)0x20000000u;
    return 0;
}

static NTSTATUS WINAPI DecoyLdrLoadDll(PWSTR a, PULONG b, EXSXS_UNICODE_STRING *c, PVOID *d)
{ (void)a; (void)b; (void)c; (void)d; return (NTSTATUS)0xC0000135; }

/* LdrShutdownProcess: counts its calls and records whether ExNtdll had already
   been told -- XP marks shutdown in progress before the first detach. */
static int g_genuineShutdownCalls, g_notesBeforeGenuineShutdown;
static NTSTATUS WINAPI GenuineLdrShutdownProcess(void)
{
    g_genuineShutdownCalls++;
    g_notesBeforeGenuineShutdown = g_loaderShutdownNotes;
    return 0;
}

static void Put32(ULONG rva, ULONG value) { memcpy(g_kernel32Image + rva, &value, 4); }

static void BuildSyntheticKernel32(void)
{
    BYTE *image = g_kernel32Image;
    memset(image, 0, HOST_IMAGE_SIZE);
    image[0] = 'M'; image[1] = 'Z';
    Put32(0x3C, 0x80);                                   /* e_lfanew */
    memcpy(image + 0x80, "PE\0\0", 4);
    Put32(0x80 + 24 + 104, K32_IMPORT_DESCRIPTORS);      /* data directory 1: imports */

    /* descriptor 0: a decoy DLL that also imports a "LdrLoadDll" */
    Put32(K32_IMPORT_DESCRIPTORS + 0,  K32_DECOY_NAME_TABLE);
    Put32(K32_IMPORT_DESCRIPTORS + 12, K32_NAME_DECOY_DLL);
    Put32(K32_IMPORT_DESCRIPTORS + 16, K32_DECOY_SLOTS);
    /* descriptor 1: ntdll.dll (in another case than the redirector is asked for) */
    Put32(K32_IMPORT_DESCRIPTORS + 20 + 0,  K32_NTDLL_NAME_TABLE);
    Put32(K32_IMPORT_DESCRIPTORS + 20 + 12, K32_NAME_NTDLL);
    Put32(K32_IMPORT_DESCRIPTORS + 20 + 16, K32_NTDLL_SLOTS);
    /* descriptor 2: the zero terminator */
    strcpy((char *)image + K32_NAME_DECOY_DLL, "notntdll.dll");
    strcpy((char *)image + K32_NAME_NTDLL, "NTDLL.dll");

    Put32(K32_DECOY_NAME_TABLE, K32_BYNAME_LOADDLL);
    Put32(K32_DECOY_SLOTS, (ULONG)(ULONG_PTR)DecoyLdrLoadDll);

    Put32(K32_NTDLL_NAME_TABLE + 0, K32_BYNAME_CREATE);
    Put32(K32_NTDLL_NAME_TABLE + 4, 0x80000010u);       /* an import by ordinal (16) */
    Put32(K32_NTDLL_NAME_TABLE + 8, K32_BYNAME_LOADDLL);
    Put32(K32_NTDLL_NAME_TABLE + 12, K32_BYNAME_SHUTDOWN);
    Put32(K32_NTDLL_SLOTS + 0, (ULONG)(ULONG_PTR)GenuineRtlCreateProcessParameters);
    Put32(K32_NTDLL_SLOTS + 4, 0xDEAD0010u);
    Put32(K32_NTDLL_SLOTS + 8, (ULONG)(ULONG_PTR)GenuineLdrLoadDll);
    Put32(K32_NTDLL_SLOTS + 12, (ULONG)(ULONG_PTR)GenuineLdrShutdownProcess);
    strcpy((char *)image + K32_BYNAME_CREATE + 2, "RtlCreateProcessParameters");
    strcpy((char *)image + K32_BYNAME_LOADDLL + 2, "LdrLoadDll");
    strcpy((char *)image + K32_BYNAME_SHUTDOWN + 2, "LdrShutdownProcess");
}

/*---------------------------------------------------------------------------
  The synthetic mlang.dll: one KERNEL32.DLL import descriptor, in Windows
  2000's design (HeapDestroy, HeapFree, HeapCreate, HeapAlloc -- the MLang 5.0
  private heap) or XP's (HeapDestroy alone, as MLang 6.0 imports it). Its
  HeapDestroy slot holds a recording stand-in for kernel32!HeapDestroy.
---------------------------------------------------------------------------*/
static BYTE g_mlangImage[HOST_IMAGE_SIZE] __attribute__((aligned(16)));

#define MLANG_IMPORT_DESCRIPTORS 0x200u    /* KERNEL32.DLL, terminator */
#define MLANG_NAME_KERNEL32      0x280u
#define MLANG_NAME_TABLE         0x300u
#define MLANG_SLOTS              0x340u    /* [0] HeapDestroy [1..3] the others */
#define MLANG_BYNAME             0x400u    /* 0x20 bytes per IMAGE_IMPORT_BY_NAME */

static int g_genuineHeapDestroyCalls;
static BOOL WINAPI GenuineHeapDestroy(HANDLE heap) { (void)heap; g_genuineHeapDestroyCalls++; return TRUE; }
static void WINAPI OtherHeapRoutine(void) { }

static void PutMlang32(ULONG rva, ULONG value) { memcpy(g_mlangImage + rva, &value, 4); }

static void BuildSyntheticMlang(int privateHeapDesign)
{
    static const char *const kImports[] = { "HeapDestroy", "HeapFree", "HeapCreate", "HeapAlloc" };
    unsigned int count = privateHeapDesign ? 4u : 1u, i;
    memset(g_mlangImage, 0, HOST_IMAGE_SIZE);
    g_mlangImage[0] = 'M'; g_mlangImage[1] = 'Z';
    PutMlang32(0x3C, 0x80);                                   /* e_lfanew */
    memcpy(g_mlangImage + 0x80, "PE\0\0", 4);
    PutMlang32(0x80 + 24 + 56, HOST_IMAGE_SIZE);             /* SizeOfImage */
    PutMlang32(0x80 + 24 + 104, MLANG_IMPORT_DESCRIPTORS);   /* data directory 1: imports */
    PutMlang32(MLANG_IMPORT_DESCRIPTORS + 0,  MLANG_NAME_TABLE);
    PutMlang32(MLANG_IMPORT_DESCRIPTORS + 4,  0xFFFFFFFFu);  /* bound, as the real file is */
    PutMlang32(MLANG_IMPORT_DESCRIPTORS + 12, MLANG_NAME_KERNEL32);
    PutMlang32(MLANG_IMPORT_DESCRIPTORS + 16, MLANG_SLOTS);
    strcpy((char *)g_mlangImage + MLANG_NAME_KERNEL32, "KERNEL32.DLL");
    for (i = 0; i < count; i++) {
        PutMlang32(MLANG_NAME_TABLE + 4 * i, MLANG_BYNAME + 0x20 * i);
        strcpy((char *)g_mlangImage + MLANG_BYNAME + 0x20 * i + 2, kImports[i]);
        PutMlang32(MLANG_SLOTS + 4 * i, (ULONG)(ULONG_PTR)(i == 0 ? (void *)GenuineHeapDestroy
                                                                    : (void *)OtherHeapRoutine));
    }
}

static PVOID Slot(ULONG rva) { PVOID value; memcpy(&value, g_kernel32Image + rva, sizeof(value)); return value; }

/*---------------------------------------------------------------------------
  Commands.
---------------------------------------------------------------------------*/
static void CommandParse(char **f)
{
    WCHAR *path = Widen(f[1]);
    EXSXS_MANIFEST *manifest = ExSxsParseManifestFile(path);
    const EXSXS_DEPENDENCY *dependency;
    const EXSXS_BINDING_REDIRECT *redirect;
    free(path);
    if (manifest == NULL) { puts("FAIL"); return; }
    fputs("OK id=", stdout); PrintIdentity(&manifest->identity);
    fputs(" deps=[", stdout);
    for (dependency = manifest->dependencies; dependency != NULL; dependency = dependency->next) {
        PrintIdentity(&dependency->identity);
        printf("|%s", dependency->optional ? "optional" : "required");
        if (dependency->next != NULL) putchar(';');
    }
    fputs("] redirects=[", stdout);
    for (redirect = manifest->redirects; redirect != NULL; redirect = redirect->next) {
        PrintWide(redirect->assemblyName); putchar('|');
        PrintVersion(&redirect->oldLowest); putchar('-'); PrintVersion(&redirect->oldHighest);
        putchar('>'); PrintVersion(&redirect->newVersion);
        if (redirect->next != NULL) putchar(';');
    }
    fputs("] entries=[", stdout); PrintEntries(manifest->entries); puts("]");
    ExSxsFreeManifest(manifest);
}

static void CommandResolve(char **f)
{
    EXSXS_IDENTITY identity;
    WCHAR *probe = WidenArg(f, 6);
    const EXSXS_RESOLVED_ASSEMBLY *assembly;
    memset(&identity, 0, sizeof(identity));
    identity.name = Widen(f[1]);
    identity.version = WidenArg(f, 2);
    identity.publicKeyToken = WidenArg(f, 3);
    identity.processorArchitecture = WidenArg(f, 4);
    identity.language = WidenArg(f, 5);
    assembly = ExSxsResolveAssembly(&identity, probe);
    if (assembly == NULL) puts("NONE");
    else {
        fputs("OK ", stdout); PrintWide(assembly->directory);
        fputs(" version=", stdout); PrintWide(assembly->manifest->identity.version);
        fputs(" files=[", stdout); PrintEntries(assembly->manifest->entries); puts("]");
    }
    free(identity.name); free(identity.version); free(identity.publicKeyToken);
    free(identity.processorArchitecture); free(identity.language); free(probe);
}

static void CommandBuild(char **f)
{
    WCHAR *path = Widen(f[1]), *directory = WidenArg(f, 2);
    EXSXS_MANIFEST *manifest = ExSxsParseManifestFile(path);
    EXSXS_ACTCTX_DATA *data;
    if (manifest == NULL) { puts("FAIL"); free(path); free(directory); return; }
    data = ExSxsBuildContextData(manifest, directory, atoi(f[3]) != 0);
    if (data == NULL) puts("FAIL");
    else { fputs("OK ", stdout); PrintEntries(data->entries); putchar('\n'); ExSxsFreeContextData(data); }
    ExSxsFreeManifest(manifest);
    free(path); free(directory);
}

static void CommandApplicationContext(char **f)
{
    WCHAR *path = Widen(f[1]);
    HANDLE context = ExSxsCreateApplicationContext(path);
    if (context == NULL) puts("NONE");
    else {
        fputs("OK ", stdout); PrintEntries(((EXSXS_ACTCTX *)context)->data->entries); putchar('\n');
        ExSxsEngine()->release((PVOID)context);
    }
    free(path);
}

static BOOL PrintImport(void *context, const char *name)
{
    int *count = (int *)context;
    if ((*count)++) putchar(';');
    for (; *name != 0; name++)                         /* corrupted images: keep the reply ASCII */
        putchar(*name >= 0x20 && *name < 0x7F && *name != ';' ? *name : '?');
    return TRUE;
}

static void CommandImage(char **f)
{
    WCHAR *path = Widen(f[1]);
    EXSXS_IMAGE_FILE image;
    const BYTE *bytes;
    ULONG size1 = 0, size2 = 0, size3 = 0;
    int count = 0;
    if (!ExSxsOpenImageFile(path, &image)) { puts("ERR open"); free(path); return; }
    fputs("OK imports=[", stdout);
    ExSxsImageEnumerateImports(&image, PrintImport, &count);
    if (!ExSxsImageFindManifest(&image, 1, &bytes, &size1)) size1 = 0;
    if (!ExSxsImageFindManifest(&image, 2, &bytes, &size2)) size2 = 0;
    if (!ExSxsImageFindManifest(&image, 3, &bytes, &size3)) size3 = 0;
    printf("] manifest1=%lu manifest2=%lu manifest3=%lu\n",
           (unsigned long)size1, (unsigned long)size2, (unsigned long)size3);
    ExSxsCloseImageFile(&image);
    free(path);
}

static void CommandPlan(char **f)
{
    WCHAR *image = Widen(f[1]), *searchPath = Widen(f[2]);
    int exeMode = strcmp(f[3], "exe") == 0;
    EXSXS_PLAN *plan = ExSxsCreatePlan(searchPath, FALSE);
    HANDLE applicationContext = exeMode ? ExSxsCreateApplicationContext(image) : NULL;
    PVOID systemDefault = ExSxsAcquireSystemDefaultContext();
    /* as for a new process: its application context is its process default */
    plan->processDefault = (const EXSXS_ACTCTX *)applicationContext;
    plan->systemDefault  = (const EXSXS_ACTCTX *)systemDefault;
    ExSxsPlanImage(plan, image, (const EXSXS_ACTCTX *)applicationContext, !exeMode, 0);
    fputs("OK ", stdout);
    PrintWide(plan->directories.text);
    printf(" images=%lu\n", (unsigned long)plan->imagesOpened);
    ExSxsDestroyPlan(plan);
    if (applicationContext != NULL) ExSxsEngine()->release((PVOID)applicationContext);
    if (systemDefault != NULL) ExSxsEngine()->release(systemDefault);
    free(image); free(searchPath);
}

static void CommandCompose(char **f)
{
    EXSXS_PATH_LIST list;
    WCHAR *base = WidenArg(f, 2), *dllDirectory = WidenArg(f, 3), *result;
    memset(&list, 0, sizeof(list));
    if (Arg(f, 1)) {
        char *copy = strdup(f[1]), *directory;
        for (directory = strtok(copy, ";"); directory != NULL; directory = strtok(NULL, ";")) {
            WCHAR *wide = Widen(directory);
            ExSxsPathListAdd(&list, wide);
            free(wide);
        }
        free(copy);
    }
    result = ExSxsComposeSearchPath(&list, base, dllDirectory);
    fputs("OK ", stdout); PrintWide(result); putchar('\n');
    ExSxsFree(result); ExSxsFree(list.text); free(base); free(dllDirectory);
}

static void CommandCreate(char **f)
{
    HOST_ACTCTXW actCtx;
    WCHAR *source = WidenArg(f, 1), *directory = WidenArg(f, 3);
    HANDLE context;
    memset(&actCtx, 0, sizeof(actCtx));
    actCtx.cbSize = sizeof(actCtx);
    actCtx.dwFlags = (DWORD)strtoul(f[4], NULL, 16);
    actCtx.lpSource = source;
    actCtx.lpAssemblyDirectory = directory;
    actCtx.lpResourceName = Arg(f, 2) ? (LPCWSTR)(ULONG_PTR)strtoul(f[2], NULL, 10) : NULL;
    context = ExKernelCreateActCtxW(&actCtx);
    if (context == (HANDLE)(LONG_PTR)-1) printf("ERR %lu\n", (unsigned long)GetLastError());
    else {
        fputs("OK ", stdout); PrintEntries(((EXSXS_ACTCTX *)context)->data->entries); putchar('\n');
        ExKernelReleaseActCtx(context);
    }
    free(source); free(directory);
}

static void CommandActivate(char **f)
{
    HOST_ACTCTXW actCtx;
    WCHAR *source = Widen(f[1]);
    memset(&actCtx, 0, sizeof(actCtx));
    actCtx.cbSize = sizeof(actCtx);
    actCtx.lpSource = source;
    g_lastActivated = ExKernelCreateActCtxW(&actCtx);
    free(source);
    if (g_lastActivated == (HANDLE)(LONG_PTR)-1) { printf("ERR %lu\n", (unsigned long)GetLastError()); return; }
    if (!ExKernelActivateActCtx(g_lastActivated, &g_lastCookie)) { puts("ERR activate"); return; }
    puts("OK");
}

static void CommandDeactivate(void)
{
    ExKernelDeactivateActCtx(0, g_lastCookie);
    ExKernelReleaseActCtx(g_lastActivated);
    puts("OK");
}

static void CommandRedirect(char **f)
{
    WCHAR *name = Widen(f[1]);
    EXSXS_LOAD_CONTEXTS contexts;
    const WCHAR *path;
    ExSxsAcquireLoadContexts(ExSxsEngine(), &contexts);
    path = ExSxsRedirectDllThroughContexts((const EXSXS_ACTCTX *)contexts.frame,
                                           (const EXSXS_ACTCTX *)contexts.processDefault,
                                           (const EXSXS_ACTCTX *)contexts.systemDefault, name);
    if (path == NULL) puts("NONE"); else { fputs("OK ", stdout); PrintWide(path); putchar('\n'); }
    ExSxsReleaseLoadContexts(ExSxsEngine(), &contexts);
    free(name);
}

static void CommandSystemDefault(void)
{
    PVOID context = ExSxsAcquireSystemDefaultContext();
    if (context == NULL) { puts("NONE"); return; }
    fputs("OK ", stdout); PrintEntries(((EXSXS_ACTCTX *)context)->data->entries); putchar('\n');
    ExSxsEngine()->release(context);
}

static void CommandFindDll(char **f)
{
    WCHAR *name = Widen(f[1]);
    HOST_KEYED_DATA data;
    memset(&data, 0, sizeof(data));
    data.cbSize = sizeof(data);
    if (!ExKernelFindActCtxSectionStringW(0, NULL, EXSXS_SECTION_DLL_REDIRECTION, name, &data))
        printf("ERR %lu\n", (unsigned long)GetLastError());
    else { fputs("OK ", stdout); PrintWide(((const EXSXS_ENTRY *)data.lpData)->value); putchar('\n'); }
    free(name);
}

static void CommandLoadPrepare(char **f)
{
    WCHAR *name = Widen(f[1]), *dllPath = WidenArg(f, 2);
    WCHAR *effective = NULL, *redirected = NULL;
    ULONG characteristics = (ULONG)strtoul(f[3], NULL, 16);
    EXSXS_UNICODE_STRING nameString;
    InitString(&nameString, name);
    ExSxsPrepareLoad(dllPath, &characteristics, &nameString, &effective, &redirected);
    fputs("OK path=", stdout); PrintWide(effective);
    fputs(" name=", stdout); PrintWide(redirected); putchar('\n');
    ExSxsFree(effective); ExSxsFree(redirected); free(name); free(dllPath);
}

static void CommandChildPrepare(char **f)
{
    WCHAR *image = Widen(f[1]), *dllPath = Widen(f[2]), *child;
    EXSXS_UNICODE_STRING imageString, pathString;
    InitString(&imageString, image);
    InitString(&pathString, dllPath);
    /* no new process to name redirected Known DLLs for (that needs ExNtos.sys) */
    child = ExSxsPrepareChildSearchPath(&imageString, &pathString, NULL);
    fputs("OK ", stdout); PrintWide(child); putchar('\n');
    ExSxsFree(child); free(image); free(dllPath);
}

static const char *SlotState(ULONG rva, PVOID hook, PVOID genuine)
{
    PVOID value = Slot(rva);
    return value == hook ? "hooked" : value == genuine ? "genuine" : "other";
}

static void CommandInit(void)
{
    BOOL initialized = ExKernelSxsInitializeProcess();
    printf("OK init=%d createprocess=%s loaddll=%s shutdown=%s decoy=%s ordinal=%s\n", initialized,
           SlotState(K32_NTDLL_SLOTS + 0, (PVOID)ExSxsRtlCreateProcessParameters,
                     (PVOID)GenuineRtlCreateProcessParameters),
           SlotState(K32_NTDLL_SLOTS + 8, (PVOID)ExSxsLdrLoadDll, (PVOID)GenuineLdrLoadDll),
           SlotState(K32_NTDLL_SLOTS + 12, (PVOID)ExKernelLdrShutdownProcess, (PVOID)GenuineLdrShutdownProcess),
           Slot(K32_DECOY_SLOTS) == (PVOID)DecoyLdrLoadDll ? "intact" : "changed",
           Slot(K32_NTDLL_SLOTS + 4) == (PVOID)(ULONG_PTR)0xDEAD0010u ? "intact" : "changed");
}

static void CommandLoadLibrary(char **f)
{
    EXSXS_PFN_LdrLoadDll loadDll = (EXSXS_PFN_LdrLoadDll)Slot(K32_NTDLL_SLOTS + 8);
    WCHAR *name = Widen(f[1]), *dllPath = WidenArg(f, 2);
    ULONG characteristics = (ULONG)strtoul(f[3], NULL, 16);
    EXSXS_UNICODE_STRING nameString;
    PVOID handle = NULL;
    NTSTATUS status;
    int callsBefore = g_genuineLoadCalls;
    InitString(&nameString, name);
    SetLastError(4321u);                               /* what the caller had set */
    status = loadDll(dllPath, &characteristics, &nameString, &handle);
    printf("OK status=%lx calls=%d path=", (unsigned long)status, g_genuineLoadCalls - callsBefore);
    PrintWide(g_seenSearchPath);
    fputs(" name=", stdout); PrintWide(g_seenName);
    printf(" characteristics=%lx lasterror_in=%lu lasterror_out=%lu\n", (unsigned long)g_seenCharacteristics,
           (unsigned long)g_seenLastError, (unsigned long)GetLastError());
    free(name); free(dllPath);
}

static void CommandCreateProcess(char **f)
{
    EXSXS_PFN_RtlCreateProcessParameters create =
        (EXSXS_PFN_RtlCreateProcessParameters)Slot(K32_NTDLL_SLOTS + 0);
    WCHAR *image = Widen(f[1]), *dllPath = Widen(f[2]);
    EXSXS_UNICODE_STRING imageString, pathString;
    PVOID parameters = NULL;
    NTSTATUS status;
    int callsBefore = g_genuineCreateCalls, notedBefore = g_notedPrograms;
    InitString(&imageString, image);
    InitString(&pathString, dllPath);
    status = create(&parameters, &imageString, &pathString, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    printf("OK status=%lx calls=%d dllpath=", (unsigned long)status, g_genuineCreateCalls - callsBefore);
    PrintWide(g_seenChildPath);
    printf(" noted=%d:", g_notedPrograms - notedBefore);
    PrintWide(g_notedProgram); putchar('\n');
    free(image); free(dllPath);
}

static void CommandMlang(char **f)
{
    if (strcmp(f[1], "-") == 0) {
        HostRegisterModule("mlang.dll", NULL);              /* unloaded */
    } else {
        BuildSyntheticMlang(strcmp(f[1], "w2k") == 0);
        HostRegisterImage("mlang.dll", g_mlangImage, HOST_IMAGE_SIZE);
    }
    puts("OK");
}

static void CommandHeapDestroy(void)
{
    EXKERNEL_PFN_HeapDestroy destroy;
    PVOID target;
    int callsBefore = g_genuineHeapDestroyCalls;
    BOOL result;
    memcpy(&target, g_mlangImage + MLANG_SLOTS, sizeof(target));
    destroy = (EXKERNEL_PFN_HeapDestroy)target;
    SetLastError(4321u);
    result = destroy((HANDLE)(ULONG_PTR)0x00350000u);
    printf("OK slot=%s result=%d genuine_calls=%d lasterror=%lu\n",
           target == (PVOID)ExKernelMlangHeapDestroy ? "hooked" : target == (PVOID)GenuineHeapDestroy ? "genuine" : "other",
           result, g_genuineHeapDestroyCalls - callsBefore, (unsigned long)GetLastError());
}

/* The thread's identity: its own process's (NULL), or a client's. */
#define STATUS_NO_TOKEN_              ((NTSTATUS)0xC000007CL)
#define STATUS_CANT_OPEN_ANONYMOUS_   ((NTSTATUS)0xC00000A6L)
#define CLIENT_TO_IDENTIFY            ((HANDLE)(ULONG_PTR)0x00000120u)
#define CLIENT_ANONYMOUS              ((HANDLE)(ULONG_PTR)0x00000124u)
static HANDLE g_client;
static int    g_openTokens;

NTSTATUS WINAPI NtOpenThreadToken(HANDLE thread, ULONG access, BYTE openAsSelf, HANDLE *token)
{
    if (thread != EX_THIS_THREAD || !openAsSelf || (access & EX_TOKEN_IMPERSONATE) == 0) return (NTSTATUS)0xC000000DL;
    if (g_client == NULL) return STATUS_NO_TOKEN_;
    if (g_client == CLIENT_ANONYMOUS) return STATUS_CANT_OPEN_ANONYMOUS_;
    g_openTokens++;
    *token = g_client;
    return 0;
}

NTSTATUS WINAPI NtSetInformationThread(HANDLE thread, ULONG informationClass, PVOID information, ULONG bytes)
{
    if (thread != EX_THIS_THREAD || informationClass != EX_THREAD_IMPERSONATION_TOKEN || bytes != sizeof(HANDLE)) return (NTSTATUS)0xC000000DL;
    memcpy(&g_client, information, sizeof(g_client));
    return 0;
}

NTSTATUS WINAPI NtClose(HANDLE handle)
{
    if (handle != CLIENT_TO_IDENTIFY) return (NTSTATUS)0xC0000008L;
    g_openTokens--;
    return 0;
}

static HMODULE WINAPI LoadPartAsThread(LPCWSTR name)
{
    if (g_client == NULL) return LoadLibraryW(name);
    SetLastError(1346u /* ERROR_BAD_IMPERSONATION_LEVEL */);
    return NULL;
}

static void CommandClient(char **f)
{
    g_client = strcmp(f[1], "identification") == 0 ? CLIENT_TO_IDENTIFY : strcmp(f[1], "anonymous") == 0 ? CLIENT_ANONYMOUS : NULL;
    puts("OK");
}

static void CommandWho(void)
{
    printf("OK client=%s tokens=%d\n", g_client == NULL ? "none" : g_client == CLIENT_TO_IDENTIFY ? "identification" : "anonymous", g_openTokens);
}

/* The loader lock: how often this thread has it. */
#define LOCK_COOKIE 0x00120034u
static int g_loaderLockHeld;
NTSTATUS WINAPI LdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie)
{
    if (flags != 0 || disposition != NULL || cookie == NULL) return (NTSTATUS)0xC00000EFL;
    g_loaderLockHeld++;
    *cookie = LOCK_COOKIE;
    return 0;
}
NTSTATUS WINAPI LdrUnlockLoaderLock(ULONG flags, ULONG cookie)
{
    if (flags != 0 || cookie != LOCK_COOKIE || g_loaderLockHeld == 0) return (NTSTATUS)0xC00000F0L;
    g_loaderLockHeld--;
    return 0;
}

/* ExMsi's part of Windows Installer's engine (ExMsiEngineStartup): counted. It
   leaves another last error behind, as a part may. */
static int     g_partStarts, g_partStartsUnderLock;
static HMODULE g_partStartedFor;
static void WINAPI RecordPartStart(HMODULE windowsModule)
{
    g_partStarts++;
    if (g_loaderLockHeld > 0) g_partStartsUnderLock++;
    g_partStartedFor = windowsModule;
    SetLastError(99u);
}

static void CommandInstaller(char **f)
{
    static const HOST_EXPORT kMsiExports[]   = { { "MsiInstallProductW", (void *)CommandInstaller }, { NULL, NULL } };
    static const HOST_EXPORT kExMsiExports[] = { { "ExMsiEngineStartup", (void *)RecordPartStart }, { NULL, NULL } };
    HostRegisterModule("ExMsi.dll", strcmp(f[1], "both") == 0 ? kExMsiExports : NULL);
    HostRegisterModule("msi.dll", strcmp(f[1], "-") == 0 ? NULL : kMsiExports);
    puts("OK");
}

static void CommandParts(void)
{
    printf("OK starts=%d for=%s under_lock=%d held=%d\n", g_partStarts, g_partStarts == 0 ? "-" :
           g_partStartedFor == GetModuleHandleW(L"msi.dll") ? "msi.dll" : "other", g_partStartsUnderLock, g_loaderLockHeld);
}

static void CommandShutdown(void)
{
    EXKERNEL_PFN_LdrShutdownProcess shutdown = (EXKERNEL_PFN_LdrShutdownProcess)Slot(K32_NTDLL_SLOTS + 12);
    int callsBefore = g_genuineShutdownCalls, notesBefore = g_loaderShutdownNotes;
    NTSTATUS status = shutdown();
    printf("OK status=%lx genuine_calls=%d notes=%d noted_before_detach=%d\n", (unsigned long)status,
           g_genuineShutdownCalls - callsBefore, g_loaderShutdownNotes - notesBefore,
           g_notesBeforeGenuineShutdown - notesBefore);
}

int main(void)
{
    static char line[65536];
    setvbuf(stdout, NULL, _IOLBF, 0);
    HostRegisterModule("ExNtdll.dll", kExNtdllExports);
    BuildSyntheticKernel32();
    HostRegisterImage("kernel32.dll", g_kernel32Image, HOST_IMAGE_SIZE);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *fields[12];
        int count = 0;
        char *cursor = line;
        line[strcspn(line, "\r\n")] = 0;
        while (count < 12) {
            fields[count++] = cursor;
            cursor = strchr(cursor, '\t');
            if (cursor == NULL) break;
            *cursor++ = 0;
        }
        if      (!strcmp(fields[0], "ROOT")       && count == 2) { HostSetWindowsRoot(fields[1]); puts("OK"); }
        else if (!strcmp(fields[0], "WINDIR")     && count == 2) { HostSetWindowsDirectory(fields[1]); puts("OK"); }
        else if (!strcmp(fields[0], "IMAGEPATH")  && count == 2) { HostSetProcessImagePath(fields[1]); puts("OK"); }
        else if (!strcmp(fields[0], "PARSE")      && count == 2) CommandParse(fields);
        else if (!strcmp(fields[0], "RESOLVE")    && count == 7) CommandResolve(fields);
        else if (!strcmp(fields[0], "BUILD")      && count == 4) CommandBuild(fields);
        else if (!strcmp(fields[0], "APPCTX")     && count == 2) CommandApplicationContext(fields);
        else if (!strcmp(fields[0], "IMAGE")      && count == 2) CommandImage(fields);
        else if (!strcmp(fields[0], "PLAN")       && count == 4) CommandPlan(fields);
        else if (!strcmp(fields[0], "COMPOSE")    && count == 4) CommandCompose(fields);
        else if (!strcmp(fields[0], "CREATE")     && count == 5) CommandCreate(fields);
        else if (!strcmp(fields[0], "ACTIVATE")   && count == 2) CommandActivate(fields);
        else if (!strcmp(fields[0], "DEACTIVATE"))               CommandDeactivate();
        else if (!strcmp(fields[0], "REDIRECT")   && count == 2) CommandRedirect(fields);
        else if (!strcmp(fields[0], "SYSDEFAULT"))               CommandSystemDefault();
        else if (!strcmp(fields[0], "FINDDLL")    && count == 2) CommandFindDll(fields);
        else if (!strcmp(fields[0], "SETDLLDIR")  && count == 2) {
            WCHAR *directory = WidenArg(fields, 1);
            puts(ExKernelSetDllDirectoryW(directory) ? "OK" : "FAIL");
            free(directory);
        }
        else if (!strcmp(fields[0], "LOADPREP")   && count == 4) CommandLoadPrepare(fields);
        else if (!strcmp(fields[0], "CHILDPREP")  && count == 3) CommandChildPrepare(fields);
        else if (!strcmp(fields[0], "INIT"))                     CommandInit();
        else if (!strcmp(fields[0], "LOADLIB")    && count == 4) CommandLoadLibrary(fields);
        else if (!strcmp(fields[0], "CREATEPROC") && count == 3) CommandCreateProcess(fields);
        else if (!strcmp(fields[0], "MLANG")      && count == 2) CommandMlang(fields);
        else if (!strcmp(fields[0], "HEAPDESTROY"))              CommandHeapDestroy();
        else if (!strcmp(fields[0], "INSTALLER")  && count == 2) CommandInstaller(fields);
        else if (!strcmp(fields[0], "PARTS"))                    CommandParts();
        else if (!strcmp(fields[0], "CLIENT")     && count == 2) CommandClient(fields);
        else if (!strcmp(fields[0], "WHO"))                      CommandWho();
        else if (!strcmp(fields[0], "SHUTDOWN"))                 CommandShutdown();
        else puts("ERR badcommand");
    }
    return 0;
}
