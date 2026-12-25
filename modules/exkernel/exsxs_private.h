/*============================================================================
 * exsxs_private.h -- internal contract between the ExKernel Side-by-Side files.
 *
 * ExKernel implements the kernel32 half of Windows XP's Side-by-Side (SxS)
 * subsystem; the ntdll half (the activation-context engine) lives in ExNtdll
 * (exntdll_sxs.c) and is shared through include/exsxs.h. The kernel32 half is
 * split across four files, each owning one job:
 *
 *   exsxs.c         the kernel32 Act* API and the manifest parser: an XML
 *                   manifest becomes an EXSXS_MANIFEST (identity, dependencies,
 *                   files, window/COM classes, binding redirects), and a manifest
 *                   plus its resolved dependency closure becomes the activation-
 *                   context data the ExNtdll engine wraps.
 *   exsxs_store.c   assembly resolution, as XP's sxs.dll does it: publisher
 *                   policy (binding redirects in WinSxS\Policies), the shared
 *                   assembly store (WinSxS + WinSxS\Manifests) and private
 *                   assemblies beside the application.
 *   exsxs_image.c   a read-only PE file reader (the file mapped as plain data,
 *                   never as an image): manifest resources and import names,
 *                   bounds-checked so a malformed file cannot fault the reader.
 *   exsxs_loader.c  the loader integration that makes Windows 2000's image
 *                   loader honour activation contexts -- the layer XP builds
 *                   into kernel32!CreateProcess and the ntdll loader.
 *
 * This header is private to ExKernel: nothing outside the module includes it.
 *==========================================================================*/
#ifndef EXSXS_PRIVATE_H
#define EXSXS_PRIVATE_H

#include "excore.h"
#include "exsxs.h"

/*---------------------------------------------------------------------------
  Windows 2000 primitives the SxS files use (all exported by original W2K).
---------------------------------------------------------------------------*/
__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share,
                                                 PVOID security, DWORD disposition,
                                                 DWORD flags, HANDLE templateFile);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE file, PVOID buffer, DWORD bytes,
                                              PDWORD bytesRead, PVOID overlapped);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE file, PDWORD high);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR name);
__declspec(dllimport) UINT    WINAPI GetSystemWindowsDirectoryW(LPWSTR buffer, UINT size);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT size);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR name, DWORD size);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) INT     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR source,
                                                         INT sourceLength, LPWSTR target,
                                                         INT targetLength);

#define EXSXS_INVALID_HANDLE_VALUE      ((HANDLE)(LONG_PTR)-1)
#define EXSXS_INVALID_FILE_ATTRIBUTES   0xFFFFFFFFu
#define EXSXS_FILE_ATTRIBUTE_DIRECTORY  0x00000010u
#define EXSXS_GENERIC_READ              0x80000000u
#define EXSXS_FILE_SHARE_READ_DELETE    0x00000005u   /* FILE_SHARE_READ | FILE_SHARE_DELETE */
#define EXSXS_OPEN_EXISTING             3u
#define EXSXS_CP_UTF8                   65001u

/* Win32 error codes the SxS layer reports (winerror.h). */
#define EXSXS_ERROR_FILE_NOT_FOUND          2u
#define EXSXS_ERROR_NOT_ENOUGH_MEMORY       8u
#define EXSXS_ERROR_INVALID_PARAMETER       87u
#define EXSXS_ERROR_INSUFFICIENT_BUFFER     122u
#define EXSXS_ERROR_RESOURCE_DATA_NOT_FOUND 1812u
#define EXSXS_ERROR_SXS_CANT_GEN_ACTCTX     14001u     /* malformed manifest / unresolvable dependency */

/* Longest path the SxS layer handles (MAX_PATH-style buffers are too short for
   the WinSxS store names under a deep Windows directory). */
#define EXSXS_PATH_CHARS 520

/*===========================================================================
  Allocation and string helpers (exsxs.c). Freestanding: there is no C runtime.
  Every allocation comes from the process heap, so ExNtdll (which frees the
  activation-context data it adopts) and ExKernel agree on ownership.
===========================================================================*/
void  *ExSxsAlloc(SIZE_T bytes);                       /* zero-filled           */
void   ExSxsFree(void *memory);                        /* NULL is ignored       */
SIZE_T ExSxsWcsLen(const WCHAR *text);
WCHAR *ExSxsWcsDup(const WCHAR *text);                 /* NULL -> NULL          */
WCHAR *ExSxsWcsDupN(const WCHAR *text, SIZE_T count);
int    ExSxsWcsICmp(const WCHAR *first, const WCHAR *second);     /* ASCII fold  */
int    ExSxsWcsNICmp(const WCHAR *first, const WCHAR *second, SIZE_T count);
BOOL   ExSxsWcsAppend(WCHAR *buffer, SIZE_T capacity, const WCHAR *text);
BOOL   ExSxsWcsAppendAscii(WCHAR *buffer, SIZE_T capacity, const char *text);
BOOL   ExSxsWcsCopy(WCHAR *buffer, SIZE_T capacity, const WCHAR *text);
const WCHAR *ExSxsFileNamePart(const WCHAR *path);     /* after the last \ or / */
BOOL   ExSxsDirectoryOf(const WCHAR *path, WCHAR *directory, SIZE_T capacity);

/*===========================================================================
  The parsed manifest model (exsxs.c builds it, exsxs_store.c consumes it).
===========================================================================*/

/* An <assemblyIdentity>: every attribute XP uses to name an assembly. Absent
   attributes are NULL. */
typedef struct EXSXS_IDENTITY {
    WCHAR *name;
    WCHAR *version;                  /* "major.minor.build.revision"            */
    WCHAR *type;                     /* "win32", "win32-policy", ...            */
    WCHAR *processorArchitecture;    /* "x86", "*", "msil", ...                 */
    WCHAR *publicKeyToken;           /* present => shared (WinSxS) assembly     */
    WCHAR *language;                 /* "*", "neutral", "en-us", ...            */
} EXSXS_IDENTITY;

/* A four-part assembly version. */
typedef struct EXSXS_VERSION {
    USHORT major, minor, build, revision;
} EXSXS_VERSION;

/* A <dependency><dependentAssembly><assemblyIdentity .../> entry. */
typedef struct EXSXS_DEPENDENCY {
    struct EXSXS_DEPENDENCY *next;
    EXSXS_IDENTITY           identity;
    BOOL                     optional;   /* <dependency optional="yes">         */
} EXSXS_DEPENDENCY;

/* A publisher-policy <bindingRedirect oldVersion="a-b" newVersion="c"/>. */
typedef struct EXSXS_BINDING_REDIRECT {
    struct EXSXS_BINDING_REDIRECT *next;
    WCHAR        *assemblyName;          /* the dependentAssembly it applies to */
    EXSXS_VERSION oldLowest, oldHighest, newVersion;
} EXSXS_BINDING_REDIRECT;

/* One manifest document, parsed. The entries list holds the manifest's own
   <file> (DLL-redirection key = file name, value NULL until resolved against a
   directory), <windowClass> and <comClass> declarations. */
typedef struct EXSXS_MANIFEST {
    EXSXS_IDENTITY          identity;
    EXSXS_DEPENDENCY       *dependencies;
    EXSXS_BINDING_REDIRECT *redirects;
    EXSXS_ENTRY            *entries;
} EXSXS_MANIFEST;

/* Parse manifest bytes (UTF-8 with or without BOM, or UTF-16LE with BOM) into a
   new EXSXS_MANIFEST; NULL if the document is not a usable manifest. */
EXSXS_MANIFEST *ExSxsParseManifestBytes(const BYTE *bytes, SIZE_T size);
EXSXS_MANIFEST *ExSxsParseManifestFile(const WCHAR *path);
void            ExSxsFreeManifest(EXSXS_MANIFEST *manifest);

/* Version helpers. */
BOOL ExSxsParseVersion(const WCHAR *text, EXSXS_VERSION *version);
int  ExSxsCompareVersions(const EXSXS_VERSION *first, const EXSXS_VERSION *second);
void ExSxsFormatVersion(const EXSXS_VERSION *version, WCHAR *buffer, SIZE_T capacity);

/*===========================================================================
  Assembly resolution (exsxs_store.c).
===========================================================================*/

/* One resolved assembly: where its files live and which files it carries. The
   resolver caches these per process, so a resolved assembly is immutable and
   shared; callers never free it. */
typedef struct EXSXS_RESOLVED_FILE {
    struct EXSXS_RESOLVED_FILE *next;
    WCHAR                      *fileName;   /* "msvcr90.dll"                    */
} EXSXS_RESOLVED_FILE;

typedef struct EXSXS_RESOLVED_ASSEMBLY {
    struct EXSXS_RESOLVED_ASSEMBLY *next;            /* resolver cache chain    */
    WCHAR                          *cacheKey;        /* identity after policy   */
    WCHAR                          *directory;       /* holds the files         */
    EXSXS_MANIFEST                 *manifest;        /* the assembly's manifest */
} EXSXS_RESOLVED_ASSEMBLY;

/* Resolve a dependency as XP's sxs.dll does: apply publisher policy, then look
   for the assembly in the shared store (it has a public key token) or beside
   the application in `privateProbeDirectory` (it has none). Returns NULL when
   the assembly is not installed. */
const EXSXS_RESOLVED_ASSEMBLY *ExSxsResolveAssembly(const EXSXS_IDENTITY *identity,
                                                    const WCHAR *privateProbeDirectory);

/* TRUE for the operating-system assemblies XP ships in WinSxS itself
   (Microsoft.Windows.*). Windows 2000 provides those components as its own
   system DLLs, so an absent one is satisfied by the system rather than failing
   the activation context. */
BOOL ExSxsIsPlatformAssembly(const EXSXS_IDENTITY *identity);

/*===========================================================================
  Activation-context generation (exsxs.c).
===========================================================================*/

/* Build the activation-context data for `manifest`, whose own files live in
   `manifestDirectory`: the manifest's entries (DLL redirections resolved to full
   paths) plus those of its whole dependency closure. With `failOnMissing` an
   absent non-optional, non-platform dependency fails the build (the XP
   CreateActCtx contract, ERROR_SXS_CANT_GEN_ACTCTX); without it the dependency
   is skipped (the loader integration, which must never fail a load XP-style on
   a system that lacks an assembly the program may not even need). */
EXSXS_ACTCTX_DATA *ExSxsBuildContextData(const EXSXS_MANIFEST *manifest,
                                         const WCHAR *manifestDirectory,
                                         BOOL failOnMissing);
void               ExSxsFreeContextData(EXSXS_ACTCTX_DATA *data);

/* Wrap built data in an engine object (the engine adopts `data`). NULL on failure. */
HANDLE ExSxsCreateContextFromData(EXSXS_ACTCTX_DATA *data);

/* The ExNtdll engine, resolved once. NULL if ExNtdll is unavailable. */
typedef struct EXSXS_ENGINE {
    EXSXS_PFN_RtlCreateActivationContext            create;
    EXSXS_PFN_RtlAddRefActivationContext            addRef;
    EXSXS_PFN_RtlReleaseActivationContext           release;
    EXSXS_PFN_RtlZombifyActivationContext           zombify;
    EXSXS_PFN_RtlActivateActivationContext          activate;
    EXSXS_PFN_RtlDeactivateActivationContext        deactivate;
    EXSXS_PFN_RtlGetActiveActivationContext         getActive;
    EXSXS_PFN_RtlQueryInformationActivationContext  query;
    EXSXS_PFN_RtlFindActivationContextSectionString findString;
    EXSXS_PFN_RtlFindActivationContextSectionGuid   findGuid;
    EXSXS_PFN_SetProcessDefaultActivationContext    setProcessDefault;
    EXSXS_PFN_GetProcessDefaultActivationContext    getProcessDefault;
    EXSXS_PFN_SetSystemDefaultActivationContext     setSystemDefault;
    EXSXS_PFN_GetSystemDefaultActivationContext     getSystemDefault;
    EXSXS_PFN_NoteModuleLoaded                      noteModuleLoaded;   /* optional */
} EXSXS_ENGINE;
const EXSXS_ENGINE *ExSxsEngine(void);

/* The loader's DLL manifest prober (Windows XP's kernel32!BasepProbeForDllManifest,
   exsxs.c): the activation context of a module's RT_MANIFEST resource 2. ExSxsEngine
   gives it to ExNtdll (LdrSetDllManifestProber) when it resolves the engine. */
NTSTATUS WINAPI ExSxsProbeForDllManifest(PVOID dllBase, const WCHAR *fullDllPath, PVOID *activationContext);

/* Build the process default activation context from the application manifest
   the first time it is needed in this process (Windows XP builds it in
   CreateProcess; see exsxs.c). Idempotent, thread-safe, never takes the loader
   lock; a process without an application manifest simply keeps no default. */
void ExSxsEnsureProcessDefaultContext(void);

/* Build the system default activation context the first time it is needed
   (Windows XP builds it from the Microsoft.Windows.SystemCompatible assembly
   for every process; see exsxs.c). Idempotent and thread-safe, like the
   process default; a store without that assembly leaves no system default.
   ExSxsSystemDefaultSettled tells whether that build has happened; Acquire
   returns the context (built first if need be) with a reference the caller
   releases through the engine, or NULL. */
void  ExSxsEnsureSystemDefaultContext(void);
BOOL  ExSxsSystemDefaultSettled(void);
PVOID ExSxsAcquireSystemDefaultContext(void);

/* Look a DLL name up in a context's DLL-redirection section; returns the full
   path of the redirected file, or NULL. The string belongs to the context. */
const WCHAR *ExSxsContextRedirectDll(const EXSXS_ACTCTX *context, const WCHAR *dllName);

/* Look a DLL name up the way Windows XP does: in the active context (the
   thread's frame, or the context the loader activated for an image's imports),
   then in the process default, then in the system default -- each one that is
   present (NULL contexts are skipped) and not already searched (XP SP3 ntdll,
   RtlFindActivationContextSectionString, walks the same three). Returns the
   redirected file's full path, which belongs to the context it came from, or
   NULL. */
const WCHAR *ExSxsRedirectDllThroughContexts(const EXSXS_ACTCTX *activeContext,
                                             const EXSXS_ACTCTX *processDefault,
                                             const EXSXS_ACTCTX *systemDefault,
                                             const WCHAR *dllName);

/* Is `path` one of Internet Explorer 6's shell modules in the system directory
   (browseui.dll, shdocvw.dll), which keep Windows 2000's common controls --
   their manifest's context is not created (exsxs_shellmodules.c)? */
BOOL ExSxsIsWindows2000ShellModule(const WCHAR *path);

/* The application manifest of an executable, chosen as Windows XP chooses it:
   an external "<image>.manifest" file beside the executable first, else the
   executable's RT_MANIFEST resource 1. Returns the activation context (built
   without failing on absent assemblies), or NULL when the image has neither. */
HANDLE ExSxsCreateApplicationContext(const WCHAR *imagePath);

/*===========================================================================
  Read-only PE file access (exsxs_image.c).
===========================================================================*/
typedef struct EXSXS_IMAGE_FILE {
    HANDLE      file;
    HANDLE      mapping;
    const BYTE *view;            /* the whole file, mapped read-only as data */
    ULONG       size;
    const BYTE *ntHeaders;       /* validated "PE\0\0" signature            */
    const BYTE *sections;        /* section table                           */
    ULONG       sectionCount;
    ULONG       optionalHeaderMagic;
    ULONG       optionalHeaderSize;  /* bytes, validated against the file size */
} EXSXS_IMAGE_FILE;

BOOL ExSxsOpenImageFile(const WCHAR *path, EXSXS_IMAGE_FILE *image);
void ExSxsCloseImageFile(EXSXS_IMAGE_FILE *image);
/* The RT_MANIFEST resource with the given integer id (first language). */
BOOL ExSxsImageFindManifest(const EXSXS_IMAGE_FILE *image, ULONG resourceId,
                            const BYTE **bytes, ULONG *size);
/* Call `visit` for each statically imported DLL name (ASCII, as stored). */
typedef BOOL (*EXSXS_IMPORT_VISITOR)(void *visitorContext, const char *dllName);
void ExSxsImageEnumerateImports(const EXSXS_IMAGE_FILE *image, EXSXS_IMPORT_VISITOR visit,
                                void *visitorContext);

#endif /* EXSXS_PRIVATE_H */
