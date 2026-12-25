/*============================================================================
 * exntdll_sxsmodule.c -- every module's own activation context, the way
 * Windows XP's loader keeps it, and the two context queries that read it:
 * RtlQueryInformationActivationContext with ..._ACTIVATION_CONTEXT_IS_HMODULE
 * and ..._ACTIVATION_CONTEXT_IS_ADDRESS (kernel32's QueryActCtxW with
 * QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE / QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS).
 *
 * WHY
 * ---
 * An "isolation aware" DLL -- every Office 2010 DLL, built with the Windows
 * SDK's ISOLATION_AWARE_ENABLED wrappers (winbase.inl) -- finds the activation
 * context it must activate around LoadLibrary, CreateWindowEx and the common
 * controls by asking for the context of the module that holds its own code:
 *     QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS | QUERY_ACTCTX_FLAG_NO_ADDREF,
 *                  &a_variable_of_its_own, NULL, ActivationContextBasicInformation, ...)
 * and only when that answers NULL does it build one itself, from its manifest
 * resource 3. mso.dll carries its manifest as resource 2 (Visual C++ 2008's
 * runtime and Common Controls 6.0) and no resource 3: when the query found no
 * context for it, mso ran without one, called the common controls of the
 * system directory, and never loaded Common Controls 6.0 -- while EXCEL.EXE
 * (resource 3 naming Common Controls 6.0) created its scroll bars and combo
 * boxes under its own context, as "6.0.2600.5512!ComboBox" (Windows XP's
 * versioned classes, exuser_versionedclass.c), which no loaded DLL had
 * registered: "Not enough memory to run Microsoft Excel", Excel and Publisher
 * no longer started for automation (acceptance #116; found with a hardware
 * breakpoint on MessageBoxW in the lab -- EXCEL.EXE's CreateWindowExW of
 * "COMBOBOX" had returned NULL).
 *
 * WHAT WINDOWS XP DOES (ntdll.dll and kernel32.dll 5.1.2600.5512, reverse
 * engineered; lab only)
 * -------------------------------------------------------------------------
 *  * kernel32's DllMain registers its manifest prober with the loader:
 *    LdrSetDllManifestProber(BasepProbeForDllManifest).
 *  * LdrpWalkImportDescriptor, for every module the loader maps (the
 *    executable too when the process has no default context), calls the
 *    prober with the module's base and full path and stores its answer in the
 *    module's loader entry (LDR_DATA_TABLE_ENTRY.EntryPointActivationContext).
 *    BasepProbeForDllManifest looks for RT_MANIFEST resource 2
 *    (ISOLATIONAWARE_MANIFEST_RESOURCE_ID, any language) and, when there is
 *    one, makes the context with CreateActCtxW: ACTCTX_FLAG_RESOURCE_NAME_VALID
 *    | ACTCTX_FLAG_HMODULE_VALID, lpSource = the full path, lpResourceName = 2,
 *    hModule = the base. A module without such a manifest gets the context
 *    active on the loading thread at that moment (RtlGetActiveActivationContext:
 *    the top frame's, NULL when no frame is active). The loader activates the
 *    stored context while it resolves the module's imports and around its
 *    DllMain calls.
 *  * RtlQueryInformationActivationContext with flag 2 (IS_HMODULE) checks the
 *    handle is a loaded module's base (LdrpCheckForLoadedDllHandle), with
 *    flag 4 (IS_ADDRESS) finds the module holding the address
 *    (RtlPcToFileHeader); either answers that module's stored context --
 *    referenced for the caller unless 0x80000000 (NO_ADDREF) is given -- or
 *    STATUS_DLL_NOT_FOUND (0xC0000135) when no module matches.
 *
 * ON WINDOWS 2000 / WHAT EXNTDLL DOES
 * -----------------------------------
 * Windows 2000's loader entry has no EntryPointActivationContext and its
 * loader calls no prober, so ExNtdll keeps the stored contexts itself, keyed
 * by module base (with the image's size and link time stamp, so that a
 * different module mapped later at the same base is never given a context
 * that was not its own):
 *  * LdrSetDllManifestProber is XP's export; ExKernel registers its prober
 *    (exsxs.c, Windows XP's BasepProbeForDllManifest) as XP's kernel32 does.
 *  * ExNtdllSxsNoteModuleLoaded is called by ExKernel's LdrLoadDll layer
 *    (exsxs_loader.c) on the loading thread, just after LoadLibrary returned a
 *    module: when that call mapped it (its load count is 1), a module without
 *    a resource-2 manifest is given the frame active at that moment, as XP's
 *    loader gives it; one with such a manifest keeps no frame (its own context
 *    is made by the prober).
 *  * The prober runs when the module's context is first asked for, not while
 *    the module is being mapped: the context is built from the same resource,
 *    with the same flags, so the answer is XP's; only the moment it is built
 *    differs, and no load pays for a context nobody asks for.
 *  * The executable: XP probes it only when the process has no default
 *    context (exsxs.c builds that default from the executable's manifest --
 *    the external "<exe>.manifest", else resource 1); otherwise its stored
 *    context is the one active at process start, none. The same here.
 *
 * WHERE IT DIFFERS FROM WINDOWS XP
 *  * A DLL mapped as a dependency of a module LoadLibrary loads (rather than
 *    as the module itself) is not reported to ExNtdll, so when it has no
 *    resource-2 manifest it answers no context of its own, where XP gives it
 *    the context of the module that imports it. Its isolation-aware code then
 *    looks for its resource 3, as it does whenever the answer is NULL.
 *  * A failure to build the context from resource 2 (an assembly the
 *    manifest names is not installed) leaves the module without a context of
 *    its own; XP's loader refuses to load such a DLL. Windows 2000 programs
 *    never failed to load for it, and ExWrapper's loader layer does not
 *    either (exsxs_loader.c).
 *  * The stored context is not activated around DllMain or while the
 *    module's imports are resolved (ExKernel's loader layer gives the imports
 *    their assemblies through the search path instead).
 *============================================================================*/
#include "excore.h"
#include "exsxs.h"

__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) PVOID WINAPI HeapReAlloc(PVOID heap, DWORD flags, PVOID memory, SIZE_T bytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);

/* The engine's own routines (exntdll_sxs.c). */
void     WINAPI ExNtdllRtlAddRefActivationContext(PVOID handle);
void     WINAPI ExNtdllRtlReleaseActivationContext(PVOID handle);
NTSTATUS WINAPI ExNtdllRtlGetActiveActivationContext(PVOID *handle);
PVOID    WINAPI ExNtdllGetProcessDefaultActivationContext(void);

/*---------------------------------------------------------------------------
  Constants: TEB / PEB / loader layouts (x86; the same on Windows 2000 and
  XP), the PE header fields read, and status codes.
---------------------------------------------------------------------------*/
#define PEB_IMAGE_BASE_ADDRESS_OFFSET      0x08          /* PVOID ImageBaseAddress          */
#define PEB_LDR_OFFSET                     0x0C          /* PEB_LDR_DATA *                  */
#define PEB_LOADER_LOCK_OFFSET             0xA0          /* RTL_CRITICAL_SECTION *          */
#define LDR_DATA_IN_LOAD_ORDER_LIST        0x0C          /* LIST_ENTRY InLoadOrderModuleList */
#define LDR_ENTRY_DLL_BASE                 0x18
#define LDR_ENTRY_SIZE_OF_IMAGE            0x20
#define LDR_ENTRY_FULL_DLL_NAME            0x24          /* UNICODE_STRING                  */
#define LDR_ENTRY_LOAD_COUNT               0x38          /* USHORT; 0xFFFF for static imports */
#define LOAD_COUNT_JUST_MAPPED             1             /* mapped by the LoadLibrary that returned */
#define MAXIMUM_MODULES_WALKED             4096          /* far more than a process loads   */

#define IMAGE_DOS_SIGNATURE_MZ             0x5A4D
#define IMAGE_NT_SIGNATURE_PE              0x00004550
#define DOS_HEADER_NEW_HEADER_OFFSET       0x3C          /* e_lfanew                         */
#define NT_HEADERS_TIME_DATE_STAMP_OFFSET  0x08          /* FileHeader.TimeDateStamp         */

#define FULL_PATH_CHARS                    1024          /* a module's full path, NUL included */

typedef struct EXNT_SXS_LIST_ENTRY {
    struct EXNT_SXS_LIST_ENTRY *Flink;
    struct EXNT_SXS_LIST_ENTRY *Blink;
} EXNT_SXS_LIST_ENTRY;

typedef struct EXNT_SXS_COUNTED_STRING {
    USHORT  Length;                                   /* bytes, no terminator */
    USHORT  MaximumLength;
    WCHAR  *Buffer;
} EXNT_SXS_COUNTED_STRING;

/* XP's PLDR_MANIFEST_PROBER_ROUTINE: kernel32's BasepProbeForDllManifest. */
typedef NTSTATUS (WINAPI *EXNT_PFN_MANIFEST_PROBER)(PVOID dllBase, const WCHAR *fullDllPath,
                                                    PVOID *activationContext);

typedef VOID (WINAPI *EXNT_PFN_RtlCriticalSection)(PVOID section);

/*---------------------------------------------------------------------------
  The stored contexts: one record per module that has one (or that was asked
  for and has none -- a record with no context remembers that the prober
  found nothing, so a module is probed once).
---------------------------------------------------------------------------*/
typedef struct EXNT_MODULE_CONTEXT_RECORD {
    ULONG_PTR dllBase;
    ULONG     sizeOfImage;          /* with the time stamp: the module's identity at this base */
    ULONG     timeDateStamp;
    BOOL      probed;               /* the prober (resource 2) has answered for this module    */
    PVOID     context;              /* referenced; NULL = no context of its own                */
} EXNT_MODULE_CONTEXT_RECORD;

/* The registry's lock: a spin lock taken only around the record array (no
   call that can block or reenter runs while it is held). */
static LONG volatile                     g_recordLock;
static EXNT_MODULE_CONTEXT_RECORD       *g_records;
static ULONG                             g_recordCount;
static ULONG                             g_recordCapacity;
static EXNT_PFN_MANIFEST_PROBER volatile g_manifestProber;

static void AcquireRecordLock(void)
{
    while (InterlockedCompareExchange(&g_recordLock, 1, 0) != 0) {
        /* yield the processor: Sleep(0) through ntdll's NtYieldExecution */
        static NTSTATUS (WINAPI *yieldExecution)(void);
        if (yieldExecution == NULL)
            yieldExecution = (NTSTATUS (WINAPI *)(void))ExCoreGetNtRoutine("NtYieldExecution");
        if (yieldExecution != NULL) yieldExecution();
    }
}

static void ReleaseRecordLock(void)
{
    InterlockedCompareExchange(&g_recordLock, 0, 1);
}

/*---------------------------------------------------------------------------
  The loaded modules.
---------------------------------------------------------------------------*/
/* The process environment block (TEB offset 0x30). */
static const BYTE *ProcessBlock(void)
{
    const BYTE *peb;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}

/* A module's identity at its base: its PE header's link time stamp. */
static ULONG ImageTimeDateStamp(ULONG_PTR dllBase)
{
    const BYTE *image = (const BYTE *)dllBase;
    LONG newHeaderOffset;
    if (*(const USHORT *)image != IMAGE_DOS_SIGNATURE_MZ) return 0;
    newHeaderOffset = *(const LONG *)(image + DOS_HEADER_NEW_HEADER_OFFSET);
    if (newHeaderOffset <= 0 || newHeaderOffset > 0x10000) return 0;
    if (*(const ULONG *)(image + newHeaderOffset) != IMAGE_NT_SIGNATURE_PE) return 0;
    return *(const ULONG *)(image + newHeaderOffset + NT_HEADERS_TIME_DATE_STAMP_OFFSET);
}

/* Find the loaded module that holds `address` (isAddress) or whose base is
   `address` (a module handle), as XP's RtlPcToFileHeader and
   LdrpCheckForLoadedDllHandle do, under the loader lock. The module's base,
   size, load count and full path (NUL-terminated, at most FULL_PATH_CHARS)
   are copied out. FALSE when no loaded module matches. */
static BOOL FindLoadedModule(ULONG_PTR address, BOOL isAddress, ULONG_PTR *dllBase,
                             ULONG *sizeOfImage, USHORT *loadCount, WCHAR *fullPath)
{
    const BYTE *peb = ProcessBlock();
    PVOID loaderLock = *(PVOID const *)(peb + PEB_LOADER_LOCK_OFFSET);
    const BYTE *loaderData = *(const BYTE *const *)(peb + PEB_LDR_OFFSET);
    EXNT_PFN_RtlCriticalSection enter = (EXNT_PFN_RtlCriticalSection)ExCoreGetNtRoutine("RtlEnterCriticalSection");
    EXNT_PFN_RtlCriticalSection leave = (EXNT_PFN_RtlCriticalSection)ExCoreGetNtRoutine("RtlLeaveCriticalSection");
    EXNT_SXS_LIST_ENTRY *listHead, *entry;
    ULONG walked = 0;
    BOOL found = FALSE;

    if (loaderData == NULL || loaderLock == NULL || enter == NULL || leave == NULL) return FALSE;
    enter(loaderLock);
    listHead = (EXNT_SXS_LIST_ENTRY *)(loaderData + LDR_DATA_IN_LOAD_ORDER_LIST);
    for (entry = listHead->Flink; entry != listHead && walked < MAXIMUM_MODULES_WALKED;
         entry = entry->Flink, walked++) {
        const BYTE *module = (const BYTE *)entry;               /* InLoadOrderLinks is the first member */
        ULONG_PTR base = *(ULONG_PTR const *)(module + LDR_ENTRY_DLL_BASE);
        ULONG size = *(ULONG const *)(module + LDR_ENTRY_SIZE_OF_IMAGE);
        BOOL matches = isAddress ? (address >= base && address - base < size) : (address == base);
        if (matches) {
            const EXNT_SXS_COUNTED_STRING *name = (const EXNT_SXS_COUNTED_STRING *)(module + LDR_ENTRY_FULL_DLL_NAME);
            ULONG chars = name->Length / sizeof(WCHAR), i;
            if (chars >= FULL_PATH_CHARS) chars = FULL_PATH_CHARS - 1;
            for (i = 0; i < chars; i++) fullPath[i] = name->Buffer[i];
            fullPath[chars] = 0;
            *dllBase = base;
            *sizeOfImage = size;
            *loadCount = *(USHORT const *)(module + LDR_ENTRY_LOAD_COUNT);
            found = TRUE;
            break;
        }
    }
    leave(loaderLock);
    return found;
}

/*---------------------------------------------------------------------------
  The record array. Every function below is called with the record lock held.
---------------------------------------------------------------------------*/
static EXNT_MODULE_CONTEXT_RECORD *FindRecord(ULONG_PTR dllBase)
{
    ULONG i;
    for (i = 0; i < g_recordCount; i++)
        if (g_records[i].dllBase == dllBase) return &g_records[i];
    return NULL;
}

static EXNT_MODULE_CONTEXT_RECORD *AddRecord(ULONG_PTR dllBase)
{
    if (g_recordCount == g_recordCapacity) {
        ULONG capacity = g_recordCapacity ? g_recordCapacity * 2 : 64;
        EXNT_MODULE_CONTEXT_RECORD *grown = (g_records == NULL)
            ? (EXNT_MODULE_CONTEXT_RECORD *)HeapAlloc(GetProcessHeap(), 0, capacity * sizeof(*grown))
            : (EXNT_MODULE_CONTEXT_RECORD *)HeapReAlloc(GetProcessHeap(), 0, g_records, capacity * sizeof(*grown));
        if (grown == NULL) return NULL;
        g_records = grown;
        g_recordCapacity = capacity;
    }
    g_records[g_recordCount].dllBase = dllBase;
    g_records[g_recordCount].sizeOfImage = 0;
    g_records[g_recordCount].timeDateStamp = 0;
    g_records[g_recordCount].probed = FALSE;
    g_records[g_recordCount].context = NULL;
    return &g_records[g_recordCount++];
}

/*---------------------------------------------------------------------------
  The prober (ExKernel's BasepProbeForDllManifest).
---------------------------------------------------------------------------*/

/* LdrSetDllManifestProber (Windows XP's ntdll export): kernel32 -- here
   ExKernel -- gives the loader the routine that builds a DLL's context from
   its resource-2 manifest. */
VOID WINAPI ExNtdllLdrSetDllManifestProber(PVOID proberRoutine)
{
    g_manifestProber = (EXNT_PFN_MANIFEST_PROBER)proberRoutine;
}

/* The module's own context from its resource-2 manifest, as the prober
   builds it; NULL when it has none (or none could be built). Called without
   any lock held: the prober reads resources and assembly manifests. */
static PVOID ProbeModuleManifest(ULONG_PTR dllBase, const WCHAR *fullPath)
{
    EXNT_PFN_MANIFEST_PROBER prober = g_manifestProber;
    PVOID context = NULL;
    if (prober == NULL) return NULL;
    if (prober((PVOID)dllBase, fullPath, &context) < 0) return NULL;
    return context;
}

/* Does the module carry a resource-2 manifest (RT_MANIFEST, id
   ISOLATIONAWARE_MANIFEST_RESOURCE_ID, any language)? The same resource
   lookup XP's prober makes before it builds anything. */
#define RESOURCE_TYPE_MANIFEST              24
#define RESOURCE_ID_ISOLATION_AWARE         2
#define RESOURCE_LEVEL_TYPE_AND_NAME        2
typedef NTSTATUS (WINAPI *EXNT_PFN_LdrFindResourceDirectory_U)(PVOID dllHandle, const ULONG_PTR *resourcePath,
                                                               ULONG level, PVOID *resourceDirectory);
static BOOL ModuleHasIsolationManifest(ULONG_PTR dllBase)
{
    static EXNT_PFN_LdrFindResourceDirectory_U findResourceDirectory;
    const ULONG_PTR resourcePath[3] = { RESOURCE_TYPE_MANIFEST, RESOURCE_ID_ISOLATION_AWARE, 0 };
    PVOID directory = NULL;
    if (findResourceDirectory == NULL)
        findResourceDirectory = (EXNT_PFN_LdrFindResourceDirectory_U)ExCoreGetNtRoutine("LdrFindResourceDirectory_U");
    if (findResourceDirectory == NULL) return FALSE;
    return findResourceDirectory((PVOID)dllBase, resourcePath, RESOURCE_LEVEL_TYPE_AND_NAME, &directory) >= 0;
}

/*---------------------------------------------------------------------------
  ExNtdllSxsNoteModuleLoaded -- ExKernel's LdrLoadDll layer reports each
  module a successful LoadLibrary returns, on the loading thread, before
  LoadLibrary returns to its caller. A module that call mapped -- its load
  count is 1: a module loaded before has a higher count, a static import
  0xFFFF -- is given what XP's loader gives the module it maps: with a
  resource-2 manifest, that manifest's context (built by the prober when
  first asked for); otherwise the context active now, the frame its loader
  would have read (none when no frame is active). A module already loaded
  keeps what it has.
---------------------------------------------------------------------------*/
VOID WINAPI ExNtdllSxsNoteModuleLoaded(PVOID dllHandle)
{
    WCHAR *fullPath;
    ULONG_PTR dllBase;
    ULONG sizeOfImage;
    USHORT loadCount;
    BOOL ownManifest;
    PVOID activeContext = NULL, previous = NULL;
    EXNT_MODULE_CONTEXT_RECORD *record;

    if (dllHandle == NULL) return;
    fullPath = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, FULL_PATH_CHARS * sizeof(WCHAR));
    if (fullPath == NULL) return;
    if (!FindLoadedModule((ULONG_PTR)dllHandle, FALSE, &dllBase, &sizeOfImage, &loadCount, fullPath)) {
        HeapFree(GetProcessHeap(), 0, fullPath);
        return;
    }
    HeapFree(GetProcessHeap(), 0, fullPath);
    if (loadCount != LOAD_COUNT_JUST_MAPPED) return;
    ownManifest = ModuleHasIsolationManifest(dllBase);
    if (!ownManifest && ExNtdllRtlGetActiveActivationContext(&activeContext) < 0)
        activeContext = NULL;

    AcquireRecordLock();
    record = FindRecord(dllBase);
    if (record == NULL) record = AddRecord(dllBase);
    if (record != NULL) {
        previous = record->context;                  /* a module loaded before at this base */
        record->sizeOfImage = sizeOfImage;
        record->timeDateStamp = ImageTimeDateStamp(dllBase);
        record->probed = !ownManifest;               /* own manifest: the prober answers on first ask */
        record->context = activeContext;
        activeContext = NULL;                        /* the record holds the reference */
    }
    ReleaseRecordLock();
    if (previous != NULL)      ExNtdllRtlReleaseActivationContext(previous);
    if (activeContext != NULL) ExNtdllRtlReleaseActivationContext(activeContext);   /* no memory for a record */
}

/*---------------------------------------------------------------------------
  ExSxsModuleContextForQuery -- RtlQueryInformationActivationContext's
  IS_HMODULE / IS_ADDRESS forms (exntdll_sxs.c): the stored context of the
  module, referenced for the caller (NULL when it has none). Returns
  STATUS_DLL_NOT_FOUND when no loaded module matches, as XP does.
---------------------------------------------------------------------------*/
NTSTATUS ExSxsModuleContextForQuery(ULONG flags, PVOID handleOrAddress, PVOID *moduleContext)
{
    WCHAR *fullPath;
    ULONG_PTR dllBase;
    ULONG sizeOfImage, timeDateStamp;
    USHORT loadCount;
    PVOID context = NULL, probedContext, discarded = NULL;
    EXNT_MODULE_CONTEXT_RECORD *record;
    BOOL isExecutable, needProbe = TRUE;

    *moduleContext = NULL;
    fullPath = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, FULL_PATH_CHARS * sizeof(WCHAR));
    if (fullPath == NULL) return EXSXS_STATUS_NO_MEMORY;
    if (!FindLoadedModule((ULONG_PTR)handleOrAddress, (flags & EXSXS_RTL_QUERY_FLAG_IS_ADDRESS) != 0,
                          &dllBase, &sizeOfImage, &loadCount, fullPath)) {
        HeapFree(GetProcessHeap(), 0, fullPath);
        return EXSXS_STATUS_DLL_NOT_FOUND;
    }
    timeDateStamp = ImageTimeDateStamp(dllBase);

    /* 1. A record for this module (the same image at this base). */
    AcquireRecordLock();
    record = FindRecord(dllBase);
    if (record != NULL && (record->sizeOfImage != sizeOfImage || record->timeDateStamp != timeDateStamp)) {
        discarded = record->context;                 /* another module was here before */
        record->context = NULL;
        record->probed = FALSE;
        record->sizeOfImage = sizeOfImage;
        record->timeDateStamp = timeDateStamp;
    }
    if (record != NULL && record->probed) {
        context = record->context;
        if (context != NULL) ExNtdllRtlAddRefActivationContext(context);
        needProbe = FALSE;
    }
    ReleaseRecordLock();
    if (discarded != NULL) ExNtdllRtlReleaseActivationContext(discarded);
    if (!needProbe) {
        HeapFree(GetProcessHeap(), 0, fullPath);
        *moduleContext = context;
        return EXSXS_STATUS_SUCCESS;
    }

    /* 2. First question about this module: XP's loader answer. The executable
          is probed only when the process has no default context; otherwise
          its stored context is none (the frame active at process start). */
    isExecutable = (dllBase == *(ULONG_PTR const *)(ProcessBlock() + PEB_IMAGE_BASE_ADDRESS_OFFSET));
    probedContext = NULL;
    if (isExecutable) {
        PVOID processDefault = ExNtdllGetProcessDefaultActivationContext();
        if (processDefault != NULL) ExNtdllRtlReleaseActivationContext(processDefault);
        else probedContext = ProbeModuleManifest(dllBase, fullPath);
    } else {
        probedContext = ProbeModuleManifest(dllBase, fullPath);
    }
    HeapFree(GetProcessHeap(), 0, fullPath);

    /* 3. Record it -- unless another thread recorded this module meanwhile,
          whose answer then stands (both built the same context). */
    AcquireRecordLock();
    record = FindRecord(dllBase);
    if (record == NULL) record = AddRecord(dllBase);
    if (record != NULL && !record->probed) {
        record->sizeOfImage = sizeOfImage;
        record->timeDateStamp = timeDateStamp;
        record->probed = TRUE;
        record->context = probedContext;
        probedContext = NULL;                        /* the record holds the reference */
    }
    if (record != NULL) {
        context = record->context;
        if (context != NULL) ExNtdllRtlAddRefActivationContext(context);
    } else {
        context = probedContext;                     /* no memory for a record: answer once */
        probedContext = NULL;
    }
    ReleaseRecordLock();
    if (probedContext != NULL) ExNtdllRtlReleaseActivationContext(probedContext);
    *moduleContext = context;
    return EXSXS_STATUS_SUCCESS;
}
