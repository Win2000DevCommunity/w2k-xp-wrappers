/*===========================================================================
  exsxs_loader.c -- Side-by-Side for the Windows 2000 image loader.

  On Windows XP, activation contexts change which file a DLL name means:
    * CreateProcess builds the new process's default activation context from
      the application manifest (an external "<exe>.manifest", else resource 1),
      and the loader resolves the executable's static imports through it -- this
      is how EXCEL.EXE's import of MSVCR90.dll lands in
      WinSxS\x86_Microsoft.VC90.CRT_..._9.0.30729.4148_x-ww_d495ac4e;
    * the loader activates a DLL's own manifest (resource 2) while it resolves
      that DLL's imports;
    * LoadLibrary of a bare name consults the active context first (the
      thread's, else the process default);
    * every lookup that misses there ends in the system default context, built
      from the Microsoft.Windows.SystemCompatible assembly -- how any XP
      program loads GDI+ (gdiplus.dll) out of WinSxS without a manifest
      naming it.
  Windows 2000's loader knows nothing of this, so an XP program whose runtime
  lives in WinSxS -- every Office 2010 application, and Office's own WMI
  provider -- fails with "MSVCR90.dll was not found".

  This file adds the missing layer at the same two points XP does it, without
  changing any file on disk:

  1. Process creation (XP: kernel32!CreateProcess). kernel32's CreateProcess
     hands the new process its initial DLL search path through
     ntdll!RtlCreateProcessParameters. ExWrapper interposes on that one call (in
     kernel32's import table, in memory): it builds the child's application
     context, walks the child's static import graph through it, and prepends the
     directories of the side-by-side assemblies that graph resolves to. The
     child's own loader then finds MSVCR90.dll in its WinSxS directory when it
     resolves EXCEL.EXE's imports -- before any code of the child runs.

  2. LoadLibrary (XP: ntdll!LdrLoadDll). kernel32's LoadLibrary family reaches
     the loader through ntdll!LdrLoadDll; ExWrapper interposes on that call (in
     kernel32's import table, in memory) and, exactly as XP's loader would:
       * redirects a bare DLL name through the active activation context;
       * reads the DLL's own manifest (resource 2) and walks its import graph,
         each DLL with its own manifest or else its importer's context, and
         prepends the assembly directories the graph needs to the search path;
       * composes the SetDllDirectory directory into the search order (the XP SP1
         side effect of SetDllDirectory, kept by exkernel_dlldir.c).

  3. Known DLLs (XP: ntdll's LdrpMapDll looks in \KnownDlls only for a name
     no activation context redirected). Windows 2000's loader maps a Known DLL
     from its section whatever the search path says -- and comctl32.dll is one
     (shell32.dll and comdlg32.dll import it), so a program whose manifest asks
     for Common Controls 6.0 got 5.81. In the same CreateProcess call ExWrapper
     names to ExNtos.sys the Known DLLs the new process's activation contexts
     redirect out of the system directory, with the handle of the new process
     NtCreateProcess just gave kernel32 (also interposed, in kernel32's import
     table, in memory); \KnownDlls then answers "no such section" for exactly
     those names to exactly that process, and its loader finds the assembly's
     file through the search path above (modules/exntos/exntos_knowndlls.c).

  The process default activation context (XP: built by CreateProcess from the
  executable's manifest) is built by exsxs.c on first need in each process --
  at the latest when ExKernelSxsInitializeProcess runs -- so the loader, the
  FindActCtxSectionString lookups and QueryActCtxW all see it, as on XP.

  Windows 2000 adaptations, stated plainly:
    * The W2K loader resolves an import by name through a search path, so a
      context's redirections become search directories: the directory of each
      assembly the graph uses, placed ahead of the caller's path. Assembly
      directories contain only the assembly's own files, so nothing else can be
      shadowed by them.
    * A process image can hold one module per base name (W2K's loader matches
      imports by base name), so two different versions of one assembly cannot
      both be loaded in one process. Publisher policy normally binds every
      request to the same serviced version anyway.
    * An assembly that is not installed never fails a load here (XP refuses the
      whole process with "the application configuration is incorrect"): the
      search simply proceeds without it, and the loader reports a DLL that is
      genuinely missing in its usual way.
  The interposition is reentrancy-safe (a per-thread flag: the layer's own file
  and registry work never re-enters it), preserves the caller's last-error value,
  and passes every call through unchanged when there is nothing to do.

  The same per-process start also brings Windows XP's process-shutdown
  semantics (exkernel_shutdown.c: kernel32's call to ntdll!LdrShutdownProcess),
  and every successful LoadLibrary is followed by the corrections that file
  makes to Windows 2000 system DLLs as they load (exkernel_loader.h).
===========================================================================*/
#include "exsxs_private.h"
#include "exkernel_loader.h"
#include "exkernel_appcompatcache.h"
#include "exknowndlls.h"

__declspec(dllimport) DWORD WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL  WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) DWORD WINAPI SearchPathW(LPCWSTR path, LPCWSTR fileName, LPCWSTR extension,
                                               DWORD bufferLength, LPWSTR buffer, LPWSTR *filePart);
__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                              LONG comparand);
/* Windows XP's, in ExNtdll. */
__declspec(dllimport) NTSTATUS WINAPI LdrLockLoaderLock(ULONG flags, ULONG *disposition, ULONG *cookie);
__declspec(dllimport) NTSTATUS WINAPI LdrUnlockLoaderLock(ULONG flags, ULONG cookie);

/* The SetDllDirectory directory (exkernel_dlldir.c). */
DWORD ExKernelCopyDllDirectory(WCHAR *buffer, DWORD capacity);

#define EXSXS_TLS_OUT_OF_INDEXES          0xFFFFFFFFu
/* LdrLoadDll's DllCharacteristics for LOAD_LIBRARY / DONT_RESOLVE_DLL_REFERENCES:
   the image is mapped without its imports being resolved. */
#define EXSXS_IMAGE_FILE_EXECUTABLE_IMAGE 0x0002u
/* A DLL's manifest for its static imports (ISOLATIONAWARE_MANIFEST_RESOURCE_ID). */
#define EXSXS_ISOLATIONAWARE_MANIFEST_ID  2u

/* Bounds on one import-graph walk: deep and wide enough for Office's largest
   executables, small enough that a pathological graph cannot stall a load. */
#define EXSXS_MAX_PLAN_DEPTH   12
#define EXSXS_MAX_PLAN_IMAGES  160
#define EXSXS_MAX_VISITED      512
#define EXSXS_MAX_SEARCH_PATH  32000      /* a UNICODE_STRING holds < 32768 chars */

static const WCHAR kDllExtension[] = { '.','d','l','l', 0 };

typedef NTSTATUS (WINAPI *EXSXS_PFN_LdrLoadDll)(PWSTR dllPath, PULONG dllCharacteristics,
                                                EXSXS_UNICODE_STRING *dllName, PVOID *dllHandle);
typedef NTSTATUS (WINAPI *EXSXS_PFN_NtCreateProcess)(HANDLE *processHandle, DWORD desiredAccess,
                                                     PVOID objectAttributes, HANDLE parentProcess,
                                                     BOOLEAN inheritObjectTable, HANDLE sectionHandle,
                                                     HANDLE debugPort, HANDLE exceptionPort);
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlCreateProcessParameters)(
    PVOID *processParameters, EXSXS_UNICODE_STRING *imagePathName, EXSXS_UNICODE_STRING *dllPath,
    EXSXS_UNICODE_STRING *currentDirectory, EXSXS_UNICODE_STRING *commandLine, PVOID environment,
    EXSXS_UNICODE_STRING *windowTitle, EXSXS_UNICODE_STRING *desktopInfo,
    EXSXS_UNICODE_STRING *shellInfo, EXSXS_UNICODE_STRING *runtimeData);

static EXSXS_PFN_LdrLoadDll                 g_realLdrLoadDll;
static EXSXS_PFN_RtlCreateProcessParameters g_realRtlCreateProcessParameters;
static EXSXS_PFN_NtCreateProcess            g_realNtCreateProcess;
static DWORD                                g_reentrancySlot = EXSXS_TLS_OUT_OF_INDEXES;
/* The process this thread's CreateProcess is creating: its handle, from
   NtCreateProcess until RtlCreateProcessParameters (both inside one
   CreateProcess call, in that order) takes it. */
static DWORD                                g_newProcessSlot = EXSXS_TLS_OUT_OF_INDEXES;
static LONG volatile                        g_processInitialized;

/*===========================================================================
  A ';'-separated list of distinct directories.
===========================================================================*/
typedef struct EXSXS_PATH_LIST {
    WCHAR  *text;
    SIZE_T  length;       /* characters, excluding the terminator */
    SIZE_T  capacity;     /* characters, including the terminator */
} EXSXS_PATH_LIST;

static BOOL ExSxsPathListContains(const EXSXS_PATH_LIST *list, const WCHAR *directory)
{
    SIZE_T directoryLength = ExSxsWcsLen(directory), start = 0, i;
    if (list->text == NULL) return FALSE;
    for (i = 0; i <= list->length; i++) {
        if (list->text[i] == ';' || list->text[i] == 0) {
            if (i - start == directoryLength &&
                ExSxsWcsNICmp(list->text + start, directory, directoryLength) == 0)
                return TRUE;
            start = i + 1;
        }
    }
    return FALSE;
}

static BOOL ExSxsPathListAdd(EXSXS_PATH_LIST *list, const WCHAR *directory)
{
    SIZE_T directoryLength = ExSxsWcsLen(directory), needed;
    if (directoryLength == 0 || ExSxsPathListContains(list, directory)) return TRUE;
    needed = list->length + (list->length != 0 ? 1 : 0) + directoryLength + 1;
    if (needed > list->capacity) {
        SIZE_T capacity = (needed < 256) ? 256 : needed * 2;
        WCHAR *grown = (WCHAR *)ExSxsAlloc(capacity * sizeof(WCHAR));
        if (grown == NULL) return FALSE;
        if (list->text != NULL) ExSxsWcsCopy(grown, capacity, list->text);
        ExSxsFree(list->text);
        list->text = grown;
        list->capacity = capacity;
    }
    if (list->length != 0) list->text[list->length++] = ';';
    ExSxsWcsCopy(list->text + list->length, list->capacity - list->length, directory);
    list->length += directoryLength;
    return TRUE;
}

/*===========================================================================
  The import-graph walk ("plan"): which assembly directories must precede the
  search path so that every DLL the graph imports through an activation context
  is found where XP's loader would find it.
===========================================================================*/
typedef struct EXSXS_PLAN {
    EXSXS_PATH_LIST directories;            /* the result                          */
    const WCHAR    *searchPath;             /* how unredirected names are found    */
    /* The two implicit contexts every lookup ends in, after the context the
       image's imports are resolved with: the process default of the process the
       graph will load into (this process's, or a new child's application
       context) and the system default (the same for every process, since it
       comes from the one store). Either may be NULL. */
    const EXSXS_ACTCTX *processDefault;
    const EXSXS_ACTCTX *systemDefault;
    WCHAR           systemDirectory[EXSXS_PATH_CHARS];
    SIZE_T          systemDirectoryLength;
    BOOL            skipLoadedModules;      /* in-process: loaded modules are done */
    WCHAR         **visited;                /* DLL names already considered        */
    ULONG           visitedCount;
    ULONG           imagesOpened;
} EXSXS_PLAN;

/* What one image's import walk needs to know. */
typedef struct EXSXS_PLAN_VISIT {
    EXSXS_PLAN         *plan;
    const EXSXS_ACTCTX *context;            /* resolves this image's imports */
    ULONG               depth;
} EXSXS_PLAN_VISIT;

static EXSXS_PLAN *ExSxsCreatePlan(const WCHAR *searchPath, BOOL skipLoadedModules)
{
    EXSXS_PLAN *plan = (EXSXS_PLAN *)ExSxsAlloc(sizeof(EXSXS_PLAN));
    UINT length;
    if (plan == NULL) return NULL;
    plan->visited = (WCHAR **)ExSxsAlloc(EXSXS_MAX_VISITED * sizeof(WCHAR *));
    if (plan->visited == NULL) { ExSxsFree(plan); return NULL; }
    plan->searchPath = searchPath;
    plan->skipLoadedModules = skipLoadedModules;
    length = GetSystemDirectoryW(plan->systemDirectory, EXSXS_PATH_CHARS);
    plan->systemDirectoryLength = (length != 0 && length < EXSXS_PATH_CHARS) ? length : 0;
    return plan;
}

static void ExSxsDestroyPlan(EXSXS_PLAN *plan)
{
    ULONG i;
    if (plan == NULL) return;
    for (i = 0; i < plan->visitedCount; i++) ExSxsFree(plan->visited[i]);
    ExSxsFree(plan->visited);
    ExSxsFree(plan->directories.text);
    ExSxsFree(plan);
}

/* Record a DLL name; FALSE when it was seen before (or the set is full). */
static BOOL ExSxsPlanFirstVisit(EXSXS_PLAN *plan, const WCHAR *dllName)
{
    ULONG i;
    for (i = 0; i < plan->visitedCount; i++)
        if (ExSxsWcsICmp(plan->visited[i], dllName) == 0) return FALSE;
    if (plan->visitedCount >= EXSXS_MAX_VISITED) return FALSE;
    plan->visited[plan->visitedCount] = ExSxsWcsDup(dllName);
    if (plan->visited[plan->visitedCount] == NULL) return FALSE;
    plan->visitedCount++;
    return TRUE;
}

/* Is `path` a file directly inside the Windows system directory? Windows
   2000's own DLLs live there: they carry no side-by-side manifests and import
   only one another, so their part of the graph needs nothing and is not walked. */
static BOOL ExSxsInSystemDirectory(const EXSXS_PLAN *plan, const WCHAR *path)
{
    SIZE_T length = plan->systemDirectoryLength, i;
    if (length == 0 || ExSxsWcsNICmp(path, plan->systemDirectory, length) != 0) return FALSE;
    if (path[length] != '\\') return FALSE;
    for (i = length + 1; path[i] != 0; i++)
        if (path[i] == '\\' || path[i] == '/') return FALSE;
    return TRUE;
}

/* A DLL's own activation context: its manifest in resource 2, its files in its
   directory, its dependency closure resolved (absent assemblies skipped). */
static HANDLE ExSxsCreateModuleContext(const EXSXS_IMAGE_FILE *image, const WCHAR *path)
{
    WCHAR *directory;
    const BYTE *bytes;
    ULONG size;
    EXSXS_MANIFEST *manifest = NULL;
    EXSXS_ACTCTX_DATA *data = NULL;
    if (!ExSxsImageFindManifest(image, EXSXS_ISOLATIONAWARE_MANIFEST_ID, &bytes, &size)) return NULL;
    directory = (WCHAR *)ExSxsAlloc(EXSXS_PATH_CHARS * sizeof(WCHAR));
    if (directory == NULL) return NULL;
    if (ExSxsDirectoryOf(path, directory, EXSXS_PATH_CHARS) &&
        (manifest = ExSxsParseManifestBytes(bytes, size)) != NULL) {
        data = ExSxsBuildContextData(manifest, directory, FALSE);
        ExSxsFreeManifest(manifest);
    }
    ExSxsFree(directory);
    return ExSxsCreateContextFromData(data);
}

static void ExSxsPlanImage(EXSXS_PLAN *plan, const WCHAR *imagePath, const EXSXS_ACTCTX *inheritedContext,
                           BOOL useOwnManifest, ULONG depth);

/* Working storage of one import visit; on the heap because the walk recurses
   (the layer runs inside LoadLibrary, on threads whose stacks may be small). */
typedef struct EXSXS_VISIT_SCRATCH {
    WCHAR dllName[260];
    WCHAR located[EXSXS_PATH_CHARS];
    WCHAR directory[EXSXS_PATH_CHARS];
} EXSXS_VISIT_SCRATCH;

static void ExSxsPlanOneImport(EXSXS_PLAN_VISIT *visit, EXSXS_VISIT_SCRATCH *scratch)
{
    EXSXS_PLAN *plan = visit->plan;
    const WCHAR *redirected;

    if (!ExSxsPlanFirstVisit(plan, scratch->dllName)) return;
    if (plan->skipLoadedModules && GetModuleHandleW(scratch->dllName) != NULL) return;

    redirected = ExSxsRedirectDllThroughContexts(visit->context, plan->processDefault, plan->systemDefault,
                                                 scratch->dllName);
    if (redirected != NULL) {
        /* An assembly file: its directory joins the search path, and its own
           imports are walked with its own manifest. */
        if (ExSxsDirectoryOf(redirected, scratch->directory, EXSXS_PATH_CHARS))
            ExSxsPathListAdd(&plan->directories, scratch->directory);
        ExSxsPlanImage(plan, redirected, visit->context, TRUE, visit->depth + 1);
        return;
    }
    if (plan->searchPath == NULL ||
        SearchPathW(plan->searchPath, scratch->dllName, kDllExtension, EXSXS_PATH_CHARS,
                    scratch->located, NULL) == 0)
        return;                               /* not found: the loader reports it */
    if (ExSxsInSystemDirectory(plan, scratch->located)) return;
    ExSxsPlanImage(plan, scratch->located, visit->context, TRUE, visit->depth + 1);
}

static BOOL ExSxsPlanVisitImport(void *visitorContext, const char *dllNameAscii)
{
    EXSXS_VISIT_SCRATCH *scratch = (EXSXS_VISIT_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_VISIT_SCRATCH));
    SIZE_T i;
    if (scratch == NULL) return FALSE;        /* out of memory: stop the walk */
    for (i = 0; dllNameAscii[i] != 0 && i < 259; i++)
        scratch->dllName[i] = (WCHAR)(unsigned char)dllNameAscii[i];
    scratch->dllName[i] = 0;
    ExSxsPlanOneImport((EXSXS_PLAN_VISIT *)visitorContext, scratch);
    ExSxsFree(scratch);
    return TRUE;
}

/* Walk `imagePath`'s static imports. A DLL resolves them with its own manifest
   when it has one (useOwnManifest), else with its importer's context -- the
   order in which XP's loader activates contexts while it snaps imports. */
static void ExSxsPlanImage(EXSXS_PLAN *plan, const WCHAR *imagePath, const EXSXS_ACTCTX *inheritedContext,
                           BOOL useOwnManifest, ULONG depth)
{
    EXSXS_IMAGE_FILE image;
    EXSXS_PLAN_VISIT visit;
    HANDLE ownContext = NULL;

    if (depth > EXSXS_MAX_PLAN_DEPTH || plan->imagesOpened >= EXSXS_MAX_PLAN_IMAGES) return;
    if (!ExSxsOpenImageFile(imagePath, &image)) return;
    plan->imagesOpened++;
    if (useOwnManifest) ownContext = ExSxsCreateModuleContext(&image, imagePath);
    visit.plan    = plan;
    visit.context = (ownContext != NULL) ? (const EXSXS_ACTCTX *)ownContext : inheritedContext;
    visit.depth   = depth;
    ExSxsImageEnumerateImports(&image, ExSxsPlanVisitImport, &visit);
    ExSxsCloseImageFile(&image);
    if (ownContext != NULL) ExSxsEngine()->release((PVOID)ownContext);
}

/*===========================================================================
  Search-path composition.
===========================================================================*/

/* "<assembly directories>;<base path>", with the SetDllDirectory directory
   composed into the base path as XP does: after the first entry (the
   application directory, or the DLL's own directory for an altered search),
   and with the current directory (".") removed. NULL when nothing changes. */
static WCHAR *ExSxsComposeSearchPath(const EXSXS_PATH_LIST *assemblyDirectories, const WCHAR *basePath,
                                     const WCHAR *dllDirectory)
{
    static const WCHAR kSemicolon[] = { ';', 0 };
    BOOL haveAssemblies = (assemblyDirectories != NULL && assemblyDirectories->length != 0);
    BOOL haveDllDirectory = (dllDirectory != NULL && dllDirectory[0] != 0);
    SIZE_T capacity;
    WCHAR *result;

    if (basePath == NULL || (!haveAssemblies && !haveDllDirectory)) return NULL;
    capacity = (haveAssemblies ? assemblyDirectories->length : 0) + ExSxsWcsLen(basePath) +
               ExSxsWcsLen(dllDirectory) + 4;
    if (capacity > EXSXS_MAX_SEARCH_PATH) return NULL;
    result = (WCHAR *)ExSxsAlloc(capacity * sizeof(WCHAR));
    if (result == NULL) return NULL;

    if (haveAssemblies) {
        ExSxsWcsCopy(result, capacity, assemblyDirectories->text);
        ExSxsWcsAppend(result, capacity, kSemicolon);
    }
    if (!haveDllDirectory) {
        ExSxsWcsAppend(result, capacity, basePath);
    } else {
        const WCHAR *element = basePath;
        BOOL first = TRUE;
        while (*element != 0) {
            const WCHAR *elementEnd = element;
            SIZE_T elementLength, used;
            while (*elementEnd != 0 && *elementEnd != ';') elementEnd++;
            elementLength = (SIZE_T)(elementEnd - element);
            if (!(elementLength == 1 && element[0] == '.')) {      /* drop the current directory */
                used = ExSxsWcsLen(result);
                if (used != 0 && result[used - 1] != ';') { ExSxsWcsAppend(result, capacity, kSemicolon); used++; }
                if (used + elementLength < capacity) {
                    SIZE_T i;
                    for (i = 0; i < elementLength; i++) result[used + i] = element[i];
                    result[used + elementLength] = 0;
                }
            }
            if (first) {                                           /* the DLL directory follows */
                ExSxsWcsAppend(result, capacity, kSemicolon);
                ExSxsWcsAppend(result, capacity, dllDirectory);
                first = FALSE;
            }
            element = (*elementEnd == ';') ? elementEnd + 1 : elementEnd;
        }
    }
    return result;
}

/*===========================================================================
  The contexts a load in this process resolves through, as XP's loader sees
  them: the thread's active frame (NULL when it has none), the process default
  and the system default -- each returned with a reference the caller releases
  (ExSxsReleaseLoadContexts), any of them possibly NULL.
===========================================================================*/
typedef struct EXSXS_LOAD_CONTEXTS {
    PVOID frame;
    PVOID processDefault;
    PVOID systemDefault;
} EXSXS_LOAD_CONTEXTS;

static void ExSxsAcquireLoadContexts(const EXSXS_ENGINE *engine, EXSXS_LOAD_CONTEXTS *contexts)
{
    contexts->frame = NULL;
    if (engine->getActive(&contexts->frame) < 0) contexts->frame = NULL;
    ExSxsEnsureProcessDefaultContext();
    contexts->processDefault = (engine->getProcessDefault != NULL) ? engine->getProcessDefault() : NULL;
    contexts->systemDefault = ExSxsAcquireSystemDefaultContext();
}

static void ExSxsReleaseLoadContexts(const EXSXS_ENGINE *engine, EXSXS_LOAD_CONTEXTS *contexts)
{
    if (contexts->frame != NULL)          engine->release(contexts->frame);
    if (contexts->processDefault != NULL) engine->release(contexts->processDefault);
    if (contexts->systemDefault != NULL)  engine->release(contexts->systemDefault);
}

/*===========================================================================
  LoadLibrary: kernel32 -> ntdll!LdrLoadDll.
===========================================================================*/
typedef struct EXSXS_LOAD_SCRATCH {
    WCHAR name[EXSXS_PATH_CHARS];
    WCHAR lookupName[EXSXS_PATH_CHARS];
    WCHAR located[EXSXS_PATH_CHARS];
    WCHAR dllDirectory[EXSXS_PATH_CHARS];
} EXSXS_LOAD_SCRATCH;

static void ExSxsPrepareLoadWith(EXSXS_LOAD_SCRATCH *scratch, PWSTR dllPath, PULONG dllCharacteristics,
                                 const EXSXS_UNICODE_STRING *dllName,
                                 WCHAR **effectiveSearchPath, WCHAR **redirectedPath)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    WCHAR *name = scratch->name, *located = scratch->located, *dllDirectory = scratch->dllDirectory;
    const WCHAR *target = name;
    EXSXS_LOAD_CONTEXTS contexts = { NULL, NULL, NULL };
    PVOID activeContext;
    EXSXS_PLAN *plan = NULL;
    BOOL bareName = TRUE, hasExtension = FALSE;
    SIZE_T length = dllName->Length / sizeof(WCHAR), i;

    for (i = 0; i < length; i++) {
        name[i] = dllName->Buffer[i];
        if (name[i] == '\\' || name[i] == '/' || name[i] == ':') { bareName = FALSE; hasExtension = FALSE; }
        else if (name[i] == '.') hasExtension = TRUE;
    }
    name[length] = 0;
    if (engine != NULL) ExSxsAcquireLoadContexts(engine, &contexts);
    /* The context the loaded DLL's imports inherit: the thread's, else the
       process default. */
    activeContext = (contexts.frame != NULL) ? contexts.frame : contexts.processDefault;

    /* 1. A bare name is redirected through the activation contexts first (XP's
          loader applies them before it searches): the active frame, the
          process default, the system default. */
    if (bareName && (activeContext != NULL || contexts.systemDefault != NULL)) {
        WCHAR *lookupName = scratch->lookupName;
        const WCHAR *redirected;
        ExSxsWcsCopy(lookupName, EXSXS_PATH_CHARS, name);
        if (!hasExtension) ExSxsWcsAppend(lookupName, EXSXS_PATH_CHARS, kDllExtension);
        redirected = ExSxsRedirectDllThroughContexts((const EXSXS_ACTCTX *)contexts.frame,
                                                     (const EXSXS_ACTCTX *)contexts.processDefault,
                                                     (const EXSXS_ACTCTX *)contexts.systemDefault,
                                                     lookupName);
        if (redirected != NULL && (*redirectedPath = ExSxsWcsDup(redirected)) != NULL)
            target = *redirectedPath;
    }

    /* 2. A module already loaded only gains a reference, and a DLL mapped with
          DONT_RESOLVE_DLL_REFERENCES has no imports resolved: neither needs the
          import graph. Otherwise locate the file the loader will map and walk
          its graph. */
    if (dllPath != NULL && GetModuleHandleW(target) == NULL &&
        !(dllCharacteristics != NULL && (*dllCharacteristics & EXSXS_IMAGE_FILE_EXECUTABLE_IMAGE))) {
        BOOL found;
        if (target != name || !bareName)
            found = GetFileAttributesW(target) != EXSXS_INVALID_FILE_ATTRIBUTES &&
                    ExSxsWcsCopy(located, EXSXS_PATH_CHARS, target);
        else
            found = SearchPathW(dllPath, target, kDllExtension, EXSXS_PATH_CHARS, located, NULL) != 0;
        if (found && (plan = ExSxsCreatePlan(dllPath, TRUE)) != NULL) {
            plan->processDefault = (const EXSXS_ACTCTX *)contexts.processDefault;
            plan->systemDefault  = (const EXSXS_ACTCTX *)contexts.systemDefault;
            ExSxsPlanImage(plan, located, (const EXSXS_ACTCTX *)activeContext, TRUE, 0);
        }
    }

    /* 3. The search path: assembly directories first, then the caller's path
          with the SetDllDirectory directory composed in. */
    ExKernelCopyDllDirectory(dllDirectory, EXSXS_PATH_CHARS);
    *effectiveSearchPath = ExSxsComposeSearchPath(plan != NULL ? &plan->directories : NULL,
                                                  dllPath, dllDirectory);
    ExSxsDestroyPlan(plan);
    if (engine != NULL) ExSxsReleaseLoadContexts(engine, &contexts);
}

static void ExSxsPrepareLoad(PWSTR dllPath, PULONG dllCharacteristics, const EXSXS_UNICODE_STRING *dllName,
                             WCHAR **effectiveSearchPath, WCHAR **redirectedPath)
{
    EXSXS_LOAD_SCRATCH *scratch = (EXSXS_LOAD_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_LOAD_SCRATCH));
    if (scratch == NULL) return;              /* no memory: load exactly as Windows 2000 would */
    ExSxsPrepareLoadWith(scratch, dllPath, dllCharacteristics, dllName, effectiveSearchPath, redirectedPath);
    ExSxsFree(scratch);
}

/* What ExWrapper does in some of Windows 2000's DLLs once the program has them: the
   corrections of exkernel_shutdown.c and the parts of exkernel_moduleparts.c. Both
   look into the DLLs and change their import tables. The loader lock is held
   meanwhile, as Windows XP's loader holds it for all that it does with a module:
   another thread that lets go of one of them has to wait until this one is through
   with it. (Nothing in here waits for another thread.) */
static void ExSxsServeLoadedModules(void)
{
    DWORD savedError = GetLastError();
    ULONG cookie;

    if (LdrLockLoaderLock(0, NULL, &cookie) >= 0) {
        ExKernelApplyModuleFixups();
        ExKernelStartModuleParts();
        LdrUnlockLoaderLock(0, cookie);
    }
    SetLastError(savedError);
}

static NTSTATUS WINAPI ExSxsLdrLoadDll(PWSTR dllPath, PULONG dllCharacteristics,
                                       EXSXS_UNICODE_STRING *dllName, PVOID *dllHandle)
{
    WCHAR *effectiveSearchPath = NULL, *redirectedPath = NULL;
    EXSXS_UNICODE_STRING redirectedName;
    NTSTATUS status;

    if (g_reentrancySlot != EXSXS_TLS_OUT_OF_INDEXES && dllName != NULL && dllName->Buffer != NULL &&
        dllName->Length != 0 && dllName->Length < (EXSXS_PATH_CHARS - 8) * sizeof(WCHAR)) {
        DWORD savedError = GetLastError();
        if (TlsGetValue(g_reentrancySlot) == NULL) {       /* not the layer's own work */
            TlsSetValue(g_reentrancySlot, (PVOID)1);
            ExSxsPrepareLoad(dllPath, dllCharacteristics, dllName, &effectiveSearchPath, &redirectedPath);
            TlsSetValue(g_reentrancySlot, NULL);
        }
        SetLastError(savedError);
    }
    if (redirectedPath != NULL) {
        redirectedName.Length        = (USHORT)(ExSxsWcsLen(redirectedPath) * sizeof(WCHAR));
        redirectedName.MaximumLength = (USHORT)(redirectedName.Length + sizeof(WCHAR));
        redirectedName.Buffer        = redirectedPath;
    }
    status = g_realLdrLoadDll(effectiveSearchPath != NULL ? effectiveSearchPath : dllPath,
                              dllCharacteristics,
                              redirectedPath != NULL ? &redirectedName : dllName, dllHandle);
    ExSxsFree(effectiveSearchPath);
    ExSxsFree(redirectedPath);
    if (status >= 0 && (dllCharacteristics == NULL ||
                        (*dllCharacteristics & EXSXS_IMAGE_FILE_EXECUTABLE_IMAGE) == 0)) {
        /* The module's own activation context, as XP's loader stores it in
           the module's loader entry when it maps it: ExNtdll keeps it for a
           module this call mapped (exntdll_sxsmodule.c). Then what is due for
           Windows 2000's own DLLs: the load may have brought in some with its
           imports. The last error is left as the loader set it. */
        const EXSXS_ENGINE *engine = ExSxsEngine();
        if (engine != NULL && engine->noteModuleLoaded != NULL && dllHandle != NULL) {
            DWORD savedError = GetLastError();
            engine->noteModuleLoaded(*dllHandle);
            SetLastError(savedError);
        }
        ExSxsServeLoadedModules();
    }
    return status;
}

/*===========================================================================
  Known DLLs the new process's activation contexts redirect (see point 3 of
  the header and modules/exntos/exntos_knowndlls.c).
===========================================================================*/
typedef struct EXSXS_NT_OBJECT_ATTRIBUTES {
    ULONG                 length;
    HANDLE                rootDirectory;
    EXSXS_UNICODE_STRING *objectName;
    ULONG                 attributes;
    PVOID                 securityDescriptor;
    PVOID                 securityQualityOfService;
} EXSXS_NT_OBJECT_ATTRIBUTES;
typedef struct EXSXS_NT_IO_STATUS_BLOCK { NTSTATUS status; ULONG_PTR information; } EXSXS_NT_IO_STATUS_BLOCK;
typedef NTSTATUS (WINAPI *EXSXS_PFN_NtOpenSection)(HANDLE *sectionHandle, DWORD desiredAccess,
                                                   EXSXS_NT_OBJECT_ATTRIBUTES *objectAttributes);
typedef NTSTATUS (WINAPI *EXSXS_PFN_NtOpenFile)(HANDLE *fileHandle, DWORD desiredAccess,
                                                EXSXS_NT_OBJECT_ATTRIBUTES *objectAttributes,
                                                EXSXS_NT_IO_STATUS_BLOCK *ioStatus, ULONG shareAccess,
                                                ULONG openOptions);
typedef NTSTATUS (WINAPI *EXSXS_PFN_NtDeviceIoControlFile)(HANDLE fileHandle, HANDLE event, PVOID apcRoutine,
                                                           PVOID apcContext, EXSXS_NT_IO_STATUS_BLOCK *ioStatus,
                                                           ULONG ioControlCode, PVOID inputBuffer,
                                                           ULONG inputBufferLength, PVOID outputBuffer,
                                                           ULONG outputBufferLength);
typedef NTSTATUS (WINAPI *EXSXS_PFN_NtClose)(HANDLE handle);

#define EXSXS_OBJ_CASE_INSENSITIVE          0x00000040u
#define EXSXS_SECTION_QUERY                 0x0001u
#define EXSXS_SYNCHRONIZE                   0x00100000u
#define EXSXS_FILE_SHARE_READ_WRITE         0x00000003u
#define EXSXS_FILE_SYNCHRONOUS_IO_NONALERT  0x00000020u
/* "\KnownDlls\" + a base name + its NUL. */
#define EXSXS_KNOWN_DLL_OBJECT_NAME_CHARS   (11 + EXNTOS_KNOWN_DLL_NAME_CHARS)

/* Is `dllName` a Known DLL on this machine -- has smss.exe made a section
   \KnownDlls\<dllName>? The section is opened by its full object name, not
   relative to the \KnownDlls directory: the rule in ExNtos.sys answers only
   opens relative to that directory (the loader's), so a creating process that
   has redirections of its own still learns the machine's answer. */
static BOOL ExSxsIsKnownDll(const WCHAR *dllName)
{
    static const WCHAR kKnownDllsPrefix[] = { '\\','K','n','o','w','n','D','l','l','s','\\', 0 };
    EXSXS_PFN_NtOpenSection openSection = (EXSXS_PFN_NtOpenSection)ExCoreGetNtRoutine("NtOpenSection");
    EXSXS_PFN_NtClose closeHandle = (EXSXS_PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    WCHAR objectName[EXSXS_KNOWN_DLL_OBJECT_NAME_CHARS];
    EXSXS_UNICODE_STRING objectNameString;
    EXSXS_NT_OBJECT_ATTRIBUTES attributes;
    HANDLE section = NULL;
    SIZE_T nameLength = ExSxsWcsLen(dllName), i;

    if (openSection == NULL || closeHandle == NULL || nameLength == 0 ||
        nameLength >= EXNTOS_KNOWN_DLL_NAME_CHARS)
        return FALSE;
    for (i = 0; i < nameLength; i++)
        if (dllName[i] == '\\' || dllName[i] == '/') return FALSE;      /* a base name only */
    ExSxsWcsCopy(objectName, EXSXS_KNOWN_DLL_OBJECT_NAME_CHARS, kKnownDllsPrefix);
    ExSxsWcsAppend(objectName, EXSXS_KNOWN_DLL_OBJECT_NAME_CHARS, dllName);
    objectNameString.Length        = (USHORT)(ExSxsWcsLen(objectName) * sizeof(WCHAR));
    objectNameString.MaximumLength = (USHORT)(objectNameString.Length + sizeof(WCHAR));
    objectNameString.Buffer        = objectName;
    attributes.length                   = sizeof(attributes);
    attributes.rootDirectory            = NULL;
    attributes.objectName               = &objectNameString;
    attributes.attributes               = EXSXS_OBJ_CASE_INSENSITIVE;
    attributes.securityDescriptor       = NULL;
    attributes.securityQualityOfService = NULL;
    if (openSection(&section, EXSXS_SECTION_QUERY, &attributes) < 0) return FALSE;
    closeHandle(section);
    return TRUE;
}

/* Is `path` a file directly in the Windows system directory (where every
   Known DLL's file lives)? */
static BOOL ExSxsPathInSystemDirectory(const WCHAR *path)
{
    WCHAR systemDirectory[EXSXS_PATH_CHARS];
    UINT length = GetSystemDirectoryW(systemDirectory, EXSXS_PATH_CHARS);
    SIZE_T i;
    if (length == 0 || length >= EXSXS_PATH_CHARS) return FALSE;
    if (ExSxsWcsNICmp(path, systemDirectory, length) != 0 || path[length] != '\\') return FALSE;
    for (i = length + 1; path[i] != 0; i++)
        if (path[i] == '\\' || path[i] == '/') return FALSE;
    return TRUE;
}

/* Does the request already decide `dllName` (a context earlier in XP's lookup
   order redirected it, wherever to)? */
static BOOL ExSxsNameDecided(WCHAR decided[][EXNTOS_KNOWN_DLL_NAME_CHARS], ULONG decidedCount,
                             const WCHAR *dllName)
{
    ULONG i;
    for (i = 0; i < decidedCount; i++)
        if (ExSxsWcsICmp(decided[i], dllName) == 0) return TRUE;
    return FALSE;
}

/* The DLL redirections of one context, in XP's lookup order after those of
   the contexts before it: a Known DLL it sends out of the system directory
   joins the request and its file's directory the new process's search path
   (the loader must find the file there once \KnownDlls does not answer), and
   every name it redirects is decided. */
static void ExSxsCollectKnownDllRedirections(const EXSXS_ACTCTX *context,
                                             EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST *request,
                                             WCHAR decided[][EXNTOS_KNOWN_DLL_NAME_CHARS],
                                             ULONG *decidedCount, ULONG decidedCapacity,
                                             EXSXS_PATH_LIST *searchDirectories)
{
    WCHAR directory[EXSXS_PATH_CHARS];
    const EXSXS_ENTRY *entry;
    if (context == NULL || context->data == NULL) return;
    for (entry = context->data->entries; entry != NULL; entry = entry->next) {
        SIZE_T nameLength;
        if (entry->sectionId != EXSXS_SECTION_DLL_REDIRECTION || entry->key == NULL || entry->value == NULL)
            continue;
        nameLength = ExSxsWcsLen(entry->key);
        if (nameLength == 0 || nameLength >= EXNTOS_KNOWN_DLL_NAME_CHARS) continue;
        if (ExSxsNameDecided(decided, *decidedCount, entry->key)) continue;
        if (*decidedCount < decidedCapacity)
            ExSxsWcsCopy(decided[(*decidedCount)++], EXNTOS_KNOWN_DLL_NAME_CHARS, entry->key);
        if (request->NameCount >= EXNTOS_REDIRECTED_KNOWN_DLLS_MAX) continue;
        if (ExSxsPathInSystemDirectory(entry->value)) continue;     /* the Known DLL's own file */
        if (!ExSxsIsKnownDll(entry->key)) continue;
        if (!ExSxsDirectoryOf(entry->value, directory, EXSXS_PATH_CHARS) ||
            !ExSxsPathListAdd(searchDirectories, directory))
            continue;                                   /* no way to the file: leave the section in place */
        ExSxsWcsCopy((WCHAR *)request->Names[request->NameCount++], EXNTOS_KNOWN_DLL_NAME_CHARS, entry->key);
    }
}

/* Hand ExNtos.sys the Known DLLs `newProcess`'s contexts redirect -- its
   application context first, then the system default, as XP's loader asks
   them -- and add their files' directories to `searchDirectories`. Nothing is
   sent for a process whose contexts redirect none. Without ExNtos.sys, or when
   it refuses, the process keeps Windows 2000's order (the directories then
   change nothing: \KnownDlls answers before the search path is read). */
#define EXSXS_DECIDED_NAMES_MAX 64
static void ExSxsNameRedirectedKnownDlls(HANDLE newProcess, const EXSXS_ACTCTX *applicationContext,
                                         const EXSXS_ACTCTX *systemDefault, EXSXS_PATH_LIST *searchDirectories)
{
    static const WCHAR kDeviceName[] = { '\\','D','e','v','i','c','e','\\','E','x','N','t','o','s', 0 };
    typedef struct EXSXS_KNOWN_DLL_SCRATCH {
        EXNTOS_KNOWN_DLL_REDIRECTION_REQUEST request;
        WCHAR decided[EXSXS_DECIDED_NAMES_MAX][EXNTOS_KNOWN_DLL_NAME_CHARS];
    } EXSXS_KNOWN_DLL_SCRATCH;
    EXSXS_PFN_NtOpenFile openFile = (EXSXS_PFN_NtOpenFile)ExCoreGetNtRoutine("NtOpenFile");
    EXSXS_PFN_NtDeviceIoControlFile deviceIoControl =
        (EXSXS_PFN_NtDeviceIoControlFile)ExCoreGetNtRoutine("NtDeviceIoControlFile");
    EXSXS_PFN_NtClose closeHandle = (EXSXS_PFN_NtClose)ExCoreGetNtRoutine("NtClose");
    EXSXS_KNOWN_DLL_SCRATCH *scratch;
    EXSXS_UNICODE_STRING deviceNameString;
    EXSXS_NT_OBJECT_ATTRIBUTES attributes;
    EXSXS_NT_IO_STATUS_BLOCK ioStatus;
    HANDLE device = NULL;
    ULONG decidedCount = 0;

    if (newProcess == NULL || openFile == NULL || deviceIoControl == NULL || closeHandle == NULL) return;
    if (applicationContext == NULL && systemDefault == NULL) return;
    scratch = (EXSXS_KNOWN_DLL_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_KNOWN_DLL_SCRATCH));    /* zero-filled */
    if (scratch == NULL) return;
    ExSxsCollectKnownDllRedirections(applicationContext, &scratch->request, scratch->decided, &decidedCount,
                                     EXSXS_DECIDED_NAMES_MAX, searchDirectories);
    if (systemDefault != applicationContext)
        ExSxsCollectKnownDllRedirections(systemDefault, &scratch->request, scratch->decided, &decidedCount,
                                         EXSXS_DECIDED_NAMES_MAX, searchDirectories);
    if (scratch->request.NameCount != 0) {
        scratch->request.ProcessHandle = newProcess;
        deviceNameString.Length        = (USHORT)(sizeof(kDeviceName) - sizeof(WCHAR));
        deviceNameString.MaximumLength = (USHORT)sizeof(kDeviceName);
        deviceNameString.Buffer        = (PWSTR)kDeviceName;
        attributes.length                   = sizeof(attributes);
        attributes.rootDirectory            = NULL;
        attributes.objectName               = &deviceNameString;
        attributes.attributes               = EXSXS_OBJ_CASE_INSENSITIVE;
        attributes.securityDescriptor       = NULL;
        attributes.securityQualityOfService = NULL;
        if (openFile(&device, EXSXS_SYNCHRONIZE, &attributes, &ioStatus, EXSXS_FILE_SHARE_READ_WRITE,
                     EXSXS_FILE_SYNCHRONOUS_IO_NONALERT) >= 0) {
            deviceIoControl(device, NULL, NULL, NULL, &ioStatus, IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS,
                            &scratch->request, sizeof(scratch->request), NULL, 0);
            closeHandle(device);
        }
    }
    ExSxsFree(scratch);
}

/*===========================================================================
  CreateProcess: kernel32 -> ntdll!NtCreateProcess, then
  ntdll!RtlCreateProcessParameters.
===========================================================================*/

/* The new process's handle, kept for this thread's RtlCreateProcessParameters
   call that follows in the same CreateProcess (kernel32's CreateProcess makes
   the process, then its parameters, then its first thread). */
static NTSTATUS WINAPI ExSxsNtCreateProcess(HANDLE *processHandle, DWORD desiredAccess, PVOID objectAttributes,
                                            HANDLE parentProcess, BOOLEAN inheritObjectTable,
                                            HANDLE sectionHandle, HANDLE debugPort, HANDLE exceptionPort)
{
    NTSTATUS status = g_realNtCreateProcess(processHandle, desiredAccess, objectAttributes, parentProcess,
                                            inheritObjectTable, sectionHandle, debugPort, exceptionPort);
    if (g_newProcessSlot != EXSXS_TLS_OUT_OF_INDEXES) {
        DWORD savedError = GetLastError();
        TlsSetValue(g_newProcessSlot, (status >= 0 && processHandle != NULL) ? (PVOID)*processHandle : NULL);
        SetLastError(savedError);
    }
    return status;
}

static WCHAR *ExSxsPrepareChildSearchPath(const EXSXS_UNICODE_STRING *imagePathName,
                                          const EXSXS_UNICODE_STRING *dllPath, HANDLE newProcess)
{
    WCHAR *imagePath, *parentPath, *childPath = NULL;
    const WCHAR *image;
    HANDLE applicationContext;
    PVOID systemDefault;
    EXSXS_PLAN *plan;
    SIZE_T length;

    if (dllPath == NULL || dllPath->Buffer == NULL || dllPath->Length == 0) return NULL;
    length = imagePathName->Length / sizeof(WCHAR);
    if (length == 0 || length >= EXSXS_PATH_CHARS) return NULL;
    imagePath = ExSxsWcsDupN(imagePathName->Buffer, length);
    if (imagePath == NULL) return NULL;
    image = imagePath;
    if (length > 4 && imagePath[0] == '\\' && imagePath[1] == '?' && imagePath[2] == '?' &&
        imagePath[3] == '\\')
        image = imagePath + 4;                       /* an NT path: "\??\C:\..." */

    /* The child's process default is its application context; its system
       default is this process's, since both come from the one store. With
       neither, nothing changes. */
    applicationContext = ExSxsCreateApplicationContext(image);
    systemDefault = ExSxsAcquireSystemDefaultContext();
    if (applicationContext == NULL && systemDefault == NULL) {
        ExSxsFree(imagePath);
        return NULL;
    }


    parentPath = ExSxsWcsDupN(dllPath->Buffer, dllPath->Length / sizeof(WCHAR));
    plan = (parentPath != NULL) ? ExSxsCreatePlan(parentPath, FALSE) : NULL;
    if (plan != NULL) {
        plan->processDefault = (const EXSXS_ACTCTX *)applicationContext;
        plan->systemDefault  = (const EXSXS_ACTCTX *)systemDefault;
        /* The executable resolves its imports with the application context (its
           resource 2, if any, is not used for that -- only DLLs' are). */
        ExSxsPlanImage(plan, image, (const EXSXS_ACTCTX *)applicationContext, FALSE, 0);
        /* The Known DLLs those contexts redirect: named to ExNtos.sys for the
           new process's loader, their directories in its search path. */
        ExSxsNameRedirectedKnownDlls(newProcess, (const EXSXS_ACTCTX *)applicationContext,
                                     (const EXSXS_ACTCTX *)systemDefault, &plan->directories);
        childPath = ExSxsComposeSearchPath(&plan->directories, parentPath, NULL);
        ExSxsDestroyPlan(plan);
    }
    ExSxsFree(parentPath);
    ExSxsFree(imagePath);
    if (applicationContext != NULL) ExSxsEngine()->release((PVOID)applicationContext);
    if (systemDefault != NULL) ExSxsEngine()->release(systemDefault);
    return childPath;
}

/* The new program goes into the cache of the programs that need no compatibility layer
   (exkernel_appcompatcache.c), as Windows XP's CreateProcess sees to. */
static void ExSxsNoteStartedProgram(const EXSXS_UNICODE_STRING *imagePathName, PVOID environment)
{
    WCHAR *imagePath = ExSxsWcsDupN(imagePathName->Buffer, imagePathName->Length / sizeof(WCHAR));
    if (imagePath == NULL) return;
    ExKernelNoteStartedProgram(imagePath, environment);
    ExSxsFree(imagePath);
}

static NTSTATUS WINAPI ExSxsRtlCreateProcessParameters(
    PVOID *processParameters, EXSXS_UNICODE_STRING *imagePathName, EXSXS_UNICODE_STRING *dllPath,
    EXSXS_UNICODE_STRING *currentDirectory, EXSXS_UNICODE_STRING *commandLine, PVOID environment,
    EXSXS_UNICODE_STRING *windowTitle, EXSXS_UNICODE_STRING *desktopInfo,
    EXSXS_UNICODE_STRING *shellInfo, EXSXS_UNICODE_STRING *runtimeData)
{
    WCHAR *childSearchPath = NULL;
    EXSXS_UNICODE_STRING childSearchPathString;
    HANDLE newProcess = NULL;
    NTSTATUS status;

    if (g_newProcessSlot != EXSXS_TLS_OUT_OF_INDEXES) {
        DWORD savedError = GetLastError();
        newProcess = (HANDLE)TlsGetValue(g_newProcessSlot);     /* taken once: this call's process */
        TlsSetValue(g_newProcessSlot, NULL);
        SetLastError(savedError);
    }
    if (g_reentrancySlot != EXSXS_TLS_OUT_OF_INDEXES && imagePathName != NULL &&
        imagePathName->Buffer != NULL && imagePathName->Length != 0) {
        DWORD savedError = GetLastError();
        if (TlsGetValue(g_reentrancySlot) == NULL) {
            TlsSetValue(g_reentrancySlot, (PVOID)1);
            childSearchPath = ExSxsPrepareChildSearchPath(imagePathName, dllPath, newProcess);
            ExSxsNoteStartedProgram(imagePathName, environment);
            TlsSetValue(g_reentrancySlot, NULL);
        }
        SetLastError(savedError);
    }
    if (childSearchPath != NULL) {
        childSearchPathString.Length        = (USHORT)(ExSxsWcsLen(childSearchPath) * sizeof(WCHAR));
        childSearchPathString.MaximumLength = (USHORT)(childSearchPathString.Length + sizeof(WCHAR));
        childSearchPathString.Buffer        = childSearchPath;
    }
    status = g_realRtlCreateProcessParameters(processParameters, imagePathName,
                                              childSearchPath != NULL ? &childSearchPathString : dllPath,
                                              currentDirectory, commandLine, environment, windowTitle,
                                              desktopInfo, shellInfo, runtimeData);
    ExSxsFree(childSearchPath);
    return status;
}

/*===========================================================================
  Per-process initialization.
===========================================================================*/

/*
 * ExKernelSxsInitializeProcess -- bring Side-by-Side to the calling process:
 * create the process default activation context from the executable's manifest
 * and interpose on kernel32's process-creation and LoadLibrary calls into the
 * ntdll loader; then start Windows XP's process-shutdown semantics
 * (exkernel_shutdown.c), which also live at that boundary. Idempotent and
 * failure-tolerant: when any piece is unavailable the process simply keeps
 * Windows 2000's own behaviour. Called by the ExCompat resident as each process
 * starts (exported by name for that purpose).
 */
BOOL WINAPI ExKernelSxsInitializeProcess(void)
{
    static const WCHAR kKernel32[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HMODULE kernel32;
    DWORD slot;

    if (InterlockedCompareExchange(&g_processInitialized, 1, 0) != 0) return TRUE;

    /* The engine is resolved (and ExNtdll loaded) before any interposition, so
       the layer never loads a module through itself. */
    if (ExSxsEngine() == NULL) return FALSE;
    slot = TlsAlloc();
    if (slot == EXSXS_TLS_OUT_OF_INDEXES) return FALSE;
    g_reentrancySlot = slot;
    g_newProcessSlot = TlsAlloc();          /* without it, new processes keep Windows 2000's Known DLLs */

    /* The process default activation context (XP builds it in CreateProcess).
       Its assemblies' window classes -- Common Controls 6.0's Button, Edit,
       SysListView32, ... -- are registered and created under their
       version-specific names, as on Windows XP (ExUser,
       modules/exuser/exuser_versionedclass.c). */
    ExSxsEnsureProcessDefaultContext();

    kernel32 = GetModuleHandleW(kKernel32);
    if (kernel32 == NULL) return FALSE;
    if (g_newProcessSlot != EXSXS_TLS_OUT_OF_INDEXES)
        ExCoreRedirectImport(kernel32, "ntdll.dll", "NtCreateProcess", (PVOID)ExSxsNtCreateProcess,
                             (PVOID *)&g_realNtCreateProcess);
    ExCoreRedirectImport(kernel32, "ntdll.dll", "RtlCreateProcessParameters", (PVOID)ExSxsRtlCreateProcessParameters,
                         (PVOID *)&g_realRtlCreateProcessParameters);
    ExCoreRedirectImport(kernel32, "ntdll.dll", "LdrLoadDll", (PVOID)ExSxsLdrLoadDll, (PVOID *)&g_realLdrLoadDll);

    /* Process termination: XP's "shutdown in progress" and the corrections to
       Windows 2000 system DLLs that depend on it (exkernel_shutdown.c). */
    ExKernelInitializeShutdownSemantics(kernel32);

    ExSxsServeLoadedModules();              /* the DLLs the program was linked with */
    return TRUE;
}
