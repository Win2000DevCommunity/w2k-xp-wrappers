/*===========================================================================
  exsxs.c -- kernel32 Side-by-Side (SxS) for ExWrapper: the Act* API, the
             manifest parser and activation-context generation.

  Windows XP introduced "activation contexts": an application or DLL carries a
  manifest (an XML document) naming the assemblies it depends on -- the Visual
  C++ runtimes, Common Controls 6, GDI+ ... -- and the files, window classes and
  COM classes it provides. An activation context is a manifest compiled together
  with its whole dependency closure: each dependency is located through
  publisher policy and the WinSxS assembly store, and every file of every
  assembly in the closure becomes a DLL-redirection entry mapping the file name
  to its full path. Windows 2000 has none of this.

  As on Windows XP, the work is split in layers:
    * ntdll owns the activation-context engine (the object, the per-thread
      activation stack, the process default, section lookups): ExNtdll,
      exntdll_sxs.c, published as the Rtl*ActivationContext family;
    * kernel32 parses manifests, resolves assemblies (XP: sxs.dll) and exposes
      the Act* API as thin wrappers over the engine: this file, exsxs_store.c
      (assembly resolution) and exsxs_image.c (manifest resources in PE files);
    * the image loader and CreateProcess consult the contexts when they resolve
      DLL names: exsxs_loader.c.

  This file:
    * the shared helpers of the four ExKernel SxS files (exsxs_private.h);
    * the manifest parser: XML -> EXSXS_MANIFEST (identity, dependencies, files,
      window classes, COM classes, publisher-policy binding redirects);
    * activation-context generation: a manifest plus its resolved dependency
      closure -> EXSXS_ACTCTX_DATA, wrapped by the ExNtdll engine;
    * CreateActCtxW/A with XP's full source rules (manifest file, PE file and
      resource id, module resource, assembly directory, process default) and the
      remaining kernel32 Act* entry points, delegated to the engine.

  It is compiled into ExKernel.dll; the kernel32 activation-context entry points
  are published from exkernel.def.
===========================================================================*/
#include "exsxs_private.h"

__declspec(dllimport) HANDLE  WINAPI FindResourceW(HMODULE module, LPCWSTR name, LPCWSTR type);
__declspec(dllimport) HANDLE  WINAPI LoadResource(HMODULE module, HANDLE resource);
__declspec(dllimport) PVOID   WINAPI LockResource(HANDLE resourceData);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HMODULE module, HANDLE resource);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                                LONG comparand);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);

/*---------------------------------------------------------------------------
  ACTCTX flags and resource identifiers (SDK values).
---------------------------------------------------------------------------*/
#define EXSXS_ACTCTX_FLAG_PROCESSOR_ARCHITECTURE_VALID  0x001
#define EXSXS_ACTCTX_FLAG_LANGID_VALID                  0x002
#define EXSXS_ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID      0x004
#define EXSXS_ACTCTX_FLAG_RESOURCE_NAME_VALID           0x008
#define EXSXS_ACTCTX_FLAG_SET_PROCESS_DEFAULT           0x010
#define EXSXS_ACTCTX_FLAG_APPLICATION_NAME_VALID        0x020
#define EXSXS_ACTCTX_FLAG_HMODULE_VALID                 0x080
#define EXSXS_ACTCTX_FLAG_ALL                           0x0BF

#define EXSXS_RT_MANIFEST                    24     /* MAKEINTRESOURCE(24)            */
#define EXSXS_CREATEPROCESS_MANIFEST_ID      1      /* an executable's own manifest   */
#define EXSXS_ISOLATIONAWARE_MANIFEST_RESOURCE_ID 2 /* a DLL's manifest for its own use */

/* IS_INTRESOURCE: a resource "name" below 0x10000 is an integer id. */
#define EXSXS_IS_INT_RESOURCE(name)          (((ULONG_PTR)(name) >> 16) == 0)

/*===========================================================================
  Shared helpers (declared in exsxs_private.h). Freestanding: no C runtime.
===========================================================================*/
#define EXSXS_HEAP_ZERO_MEMORY 0x00000008u

void *ExSxsAlloc(SIZE_T bytes)
{
    return HeapAlloc(GetProcessHeap(), EXSXS_HEAP_ZERO_MEMORY, bytes ? bytes : 1);
}

void ExSxsFree(void *memory)
{
    if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory);
}

SIZE_T ExSxsWcsLen(const WCHAR *text)
{
    SIZE_T length = 0;
    if (text != NULL) while (text[length] != 0) length++;
    return length;
}

WCHAR *ExSxsWcsDupN(const WCHAR *text, SIZE_T count)
{
    WCHAR *copy = (WCHAR *)ExSxsAlloc((count + 1) * sizeof(WCHAR));
    SIZE_T i;
    if (copy == NULL) return NULL;
    for (i = 0; i < count; i++) copy[i] = text[i];
    copy[count] = 0;
    return copy;
}

WCHAR *ExSxsWcsDup(const WCHAR *text)
{
    return text != NULL ? ExSxsWcsDupN(text, ExSxsWcsLen(text)) : NULL;
}

/* SxS names compare ordinal case-insensitively over ASCII (XP folds with the
   invariant upcase table; assembly names, versions and file names are ASCII). */
static WCHAR ExSxsLowerAscii(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c;
}

int ExSxsWcsICmp(const WCHAR *first, const WCHAR *second)
{
    for (;;) {
        WCHAR a = ExSxsLowerAscii(*first++), b = ExSxsLowerAscii(*second++);
        if (a != b) return (a < b) ? -1 : 1;
        if (a == 0) return 0;
    }
}

int ExSxsWcsNICmp(const WCHAR *first, const WCHAR *second, SIZE_T count)
{
    SIZE_T i;
    for (i = 0; i < count; i++) {
        WCHAR a = ExSxsLowerAscii(first[i]), b = ExSxsLowerAscii(second[i]);
        if (a != b) return (a < b) ? -1 : 1;
        if (a == 0) return 0;
    }
    return 0;
}

BOOL ExSxsWcsCopy(WCHAR *buffer, SIZE_T capacity, const WCHAR *text)
{
    SIZE_T length = ExSxsWcsLen(text), i;
    if (capacity == 0) return FALSE;
    if (length >= capacity) { buffer[0] = 0; return FALSE; }
    for (i = 0; i < length; i++) buffer[i] = text[i];
    buffer[length] = 0;
    return TRUE;
}

BOOL ExSxsWcsAppend(WCHAR *buffer, SIZE_T capacity, const WCHAR *text)
{
    SIZE_T used = ExSxsWcsLen(buffer), length = ExSxsWcsLen(text), i;
    if (used + length >= capacity) return FALSE;
    for (i = 0; i < length; i++) buffer[used + i] = text[i];
    buffer[used + length] = 0;
    return TRUE;
}

BOOL ExSxsWcsAppendAscii(WCHAR *buffer, SIZE_T capacity, const char *text)
{
    SIZE_T used = ExSxsWcsLen(buffer), i;
    for (i = 0; text[i] != 0; i++) {
        if (used + i + 1 >= capacity) { buffer[used] = 0; return FALSE; }
        buffer[used + i] = (WCHAR)(unsigned char)text[i];
    }
    buffer[used + i] = 0;
    return TRUE;
}

const WCHAR *ExSxsFileNamePart(const WCHAR *path)
{
    const WCHAR *name = path;
    if (path == NULL) return NULL;
    for (; *path != 0; path++)
        if (*path == '\\' || *path == '/') name = path + 1;
    return name;
}

BOOL ExSxsDirectoryOf(const WCHAR *path, WCHAR *directory, SIZE_T capacity)
{
    const WCHAR *name = ExSxsFileNamePart(path);
    SIZE_T length, i;
    if (path == NULL || name == path) return FALSE;     /* no directory part */
    length = (SIZE_T)(name - path) - 1;                 /* drop the separator */
    if (length == 0 || length >= capacity) return FALSE;
    for (i = 0; i < length; i++) directory[i] = path[i];
    directory[length] = 0;
    return TRUE;
}

static int ExSxsIsSpace(WCHAR c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/*===========================================================================
  The ntdll activation-context engine (ExNtdll, exntdll_sxs.c), resolved once.
  The kernel32 Act* entry points are thin wrappers over it, so kernel32 and
  ntdll share one engine -- the XP architecture.

  Threads may race the first resolution; each resolves into its own copy and
  the table is published by the final interlocked store of `state`, so a reader
  that sees state 1 always sees every pointer. (Two racing resolutions write
  identical values, so neither can corrupt the other.)
===========================================================================*/
static EXSXS_ENGINE g_engine;
static LONG volatile g_engineState;                 /* 0 unresolved, 1 ready, -1 unavailable */

const EXSXS_ENGINE *ExSxsEngine(void)
{
    if (g_engineState == 0) {
        static const WCHAR kExNtdll[] = { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
        EXSXS_ENGINE resolved;
        HMODULE engineModule = GetModuleHandleW(kExNtdll);
        if (engineModule == NULL) engineModule = LoadLibraryW(kExNtdll);
        if (engineModule == NULL) {
            InterlockedExchange(&g_engineState, -1);
            return NULL;
        }
        resolved.create     = (EXSXS_PFN_RtlCreateActivationContext)           GetProcAddress(engineModule, "RtlCreateActivationContext");
        resolved.addRef     = (EXSXS_PFN_RtlAddRefActivationContext)           GetProcAddress(engineModule, "RtlAddRefActivationContext");
        resolved.release    = (EXSXS_PFN_RtlReleaseActivationContext)          GetProcAddress(engineModule, "RtlReleaseActivationContext");
        resolved.zombify    = (EXSXS_PFN_RtlZombifyActivationContext)          GetProcAddress(engineModule, "RtlZombifyActivationContext");
        resolved.activate   = (EXSXS_PFN_RtlActivateActivationContext)         GetProcAddress(engineModule, "RtlActivateActivationContext");
        resolved.deactivate = (EXSXS_PFN_RtlDeactivateActivationContext)       GetProcAddress(engineModule, "RtlDeactivateActivationContext");
        resolved.getActive  = (EXSXS_PFN_RtlGetActiveActivationContext)        GetProcAddress(engineModule, "RtlGetActiveActivationContext");
        resolved.query      = (EXSXS_PFN_RtlQueryInformationActivationContext) GetProcAddress(engineModule, "RtlQueryInformationActivationContext");
        resolved.findString = (EXSXS_PFN_RtlFindActivationContextSectionString)GetProcAddress(engineModule, "RtlFindActivationContextSectionString");
        resolved.findGuid   = (EXSXS_PFN_RtlFindActivationContextSectionGuid)  GetProcAddress(engineModule, "RtlFindActivationContextSectionGuid");
        resolved.setProcessDefault = (EXSXS_PFN_SetProcessDefaultActivationContext)
            GetProcAddress(engineModule, "ExNtdllSetProcessDefaultActivationContext");
        resolved.getProcessDefault = (EXSXS_PFN_GetProcessDefaultActivationContext)
            GetProcAddress(engineModule, "ExNtdllGetProcessDefaultActivationContext");
        resolved.setSystemDefault = (EXSXS_PFN_SetSystemDefaultActivationContext)
            GetProcAddress(engineModule, "ExNtdllSetSystemDefaultActivationContext");
        resolved.getSystemDefault = (EXSXS_PFN_GetSystemDefaultActivationContext)
            GetProcAddress(engineModule, "ExNtdllGetSystemDefaultActivationContext");
        resolved.noteModuleLoaded = (EXSXS_PFN_NoteModuleLoaded)
            GetProcAddress(engineModule, "ExNtdllSxsNoteModuleLoaded");
        if (resolved.create == NULL || resolved.addRef == NULL || resolved.release == NULL ||
            resolved.zombify == NULL || resolved.activate == NULL || resolved.deactivate == NULL ||
            resolved.getActive == NULL || resolved.query == NULL || resolved.findString == NULL ||
            resolved.findGuid == NULL) {
            InterlockedExchange(&g_engineState, -1);
            return NULL;
        }
        {
            /* The loader's manifest prober, given to ntdll as XP's kernel32
               gives it in its DllMain (LdrSetDllManifestProber): a module's
               own context, asked for by QueryActCtxW's IS_HMODULE and
               IS_ADDRESS forms, is the context of its resource-2 manifest. */
            EXSXS_PFN_LdrSetDllManifestProber setProber = (EXSXS_PFN_LdrSetDllManifestProber)
                GetProcAddress(engineModule, "LdrSetDllManifestProber");
            if (setProber != NULL) setProber(ExSxsProbeForDllManifest);
        }
        g_engine = resolved;
        InterlockedExchange(&g_engineState, 1);
    }
    return (g_engineState == 1) ? &g_engine : NULL;
}

/* Map an NTSTATUS from the engine to a Win32 BOOL + last-error, as the kernel32
   Act* functions report their result. */
static BOOL ExSxsStatusToBool(NTSTATUS status)
{
    if (status >= 0) return TRUE;
    ExCoreSetLastErrorFromNtStatus(status);
    return FALSE;
}

/*===========================================================================
  Assembly versions: "major.minor.build.revision", each part 0..65535.
===========================================================================*/
BOOL ExSxsParseVersion(const WCHAR *text, EXSXS_VERSION *version)
{
    USHORT parts[4] = { 0, 0, 0, 0 };
    ULONG  partIndex = 0, value = 0;
    BOOL   sawDigit = FALSE;
    if (text == NULL || version == NULL) return FALSE;
    for (;; text++) {
        if (*text >= '0' && *text <= '9') {
            value = value * 10 + (ULONG)(*text - '0');
            if (value > 0xFFFF) return FALSE;
            sawDigit = TRUE;
        } else if (*text == '.' || *text == 0 || ExSxsIsSpace(*text)) {
            if (!sawDigit || partIndex >= 4) return FALSE;
            parts[partIndex++] = (USHORT)value;
            value = 0; sawDigit = FALSE;
            if (*text != '.') break;
        } else {
            return FALSE;
        }
    }
    if (partIndex != 4) return FALSE;      /* XP requires all four parts */
    version->major = parts[0]; version->minor = parts[1];
    version->build = parts[2]; version->revision = parts[3];
    return TRUE;
}

int ExSxsCompareVersions(const EXSXS_VERSION *first, const EXSXS_VERSION *second)
{
    if (first->major    != second->major)    return first->major    < second->major    ? -1 : 1;
    if (first->minor    != second->minor)    return first->minor    < second->minor    ? -1 : 1;
    if (first->build    != second->build)    return first->build    < second->build    ? -1 : 1;
    if (first->revision != second->revision) return first->revision < second->revision ? -1 : 1;
    return 0;
}

static void ExSxsAppendDecimal(WCHAR *buffer, SIZE_T capacity, ULONG value)
{
    WCHAR digits[8];
    int   count = 0;
    do { digits[count++] = (WCHAR)('0' + value % 10); value /= 10; } while (value != 0 && count < 7);
    while (count > 0) {
        WCHAR one[2];
        one[0] = digits[--count]; one[1] = 0;
        ExSxsWcsAppend(buffer, capacity, one);
    }
}

void ExSxsFormatVersion(const EXSXS_VERSION *version, WCHAR *buffer, SIZE_T capacity)
{
    static const WCHAR kDot[] = { '.', 0 };
    if (capacity == 0) return;
    buffer[0] = 0;
    ExSxsAppendDecimal(buffer, capacity, version->major);    ExSxsWcsAppend(buffer, capacity, kDot);
    ExSxsAppendDecimal(buffer, capacity, version->minor);    ExSxsWcsAppend(buffer, capacity, kDot);
    ExSxsAppendDecimal(buffer, capacity, version->build);    ExSxsWcsAppend(buffer, capacity, kDot);
    ExSxsAppendDecimal(buffer, capacity, version->revision);
}

/*===========================================================================
  Manifest XML parsing.

  SxS manifests are small, well-formed XML documents. This is a focused,
  forward-only parser -- not a general XML engine -- for exactly the constructs
  XP's manifest compiler acts on:

      <assemblyIdentity .../>             the manifest's own identity (the first
                                          one outside any dependentAssembly)
      <dependency [optional="yes"]>
        <dependentAssembly>
          <assemblyIdentity .../>         a dependency
          <bindingRedirect oldVersion="a-b" newVersion="c"/>   (policy manifests)
        </dependentAssembly>
      </dependency>
      <file name="...">                   a DLL-redirection entry per file
        <comClass clsid="..."/>           a COM-server (CLSID) entry served by
                                          that file
        <windowClass>name</windowClass>   a window-class entry registered by
                                          that file
      </file>

  It tolerates the XML prolog, comments, arbitrary whitespace, ' and " quoting,
  self-closing or paired tags, and namespace prefixes on element names
  ("asmv1:assembly"); anything else is skipped, so richer manifests (trustInfo,
  compatibility, windowsSettings ...) still parse.
===========================================================================*/

/* Parser cursor over the wide manifest text. */
typedef struct EXSXS_XML {
    const WCHAR *position;
    const WCHAR *end;
} EXSXS_XML;

static int ExSxsStartsWith(const EXSXS_XML *xml, const char *literal)
{
    const WCHAR *at = xml->position;
    while (*literal) {
        if (at >= xml->end || *at != (WCHAR)(unsigned char)*literal) return 0;
        at++; literal++;
    }
    return 1;
}

/* Does the element name [name, name+length) -- with any "prefix:" removed --
   equal the ASCII literal? Element names are case-sensitive in XML. */
static int ExSxsElementIs(const WCHAR *name, SIZE_T length, const char *literal)
{
    SIZE_T i, colon;
    for (colon = 0; colon < length; colon++)
        if (name[colon] == ':') { name += colon + 1; length -= colon + 1; break; }
    for (i = 0; i < length; i++)
        if (literal[i] == 0 || name[i] != (WCHAR)(unsigned char)literal[i]) return 0;
    return literal[length] == 0;
}

/* Is the attribute name [name, name+length) a namespace declaration
   ("xmlns" or "xmlns:prefix")? Those are never manifest data. */
static int ExSxsIsNamespaceDeclaration(const WCHAR *name, SIZE_T length)
{
    static const char kXmlns[] = "xmlns";
    SIZE_T i;
    if (length < 5) return 0;
    for (i = 0; i < 5; i++)
        if (name[i] != (WCHAR)(unsigned char)kXmlns[i]) return 0;
    return length == 5 || name[5] == ':';
}

/* Find attribute `attributeName` in the start-tag attribute region
   [attributes, end) and return a fresh copy of its value, or NULL. Attributes
   are walked one by one (name, '=', quoted value), so text inside another
   attribute's value can never be mistaken for an attribute. A namespace prefix
   on the attribute name ("asmv2:name") is ignored, like on element names. */
static WCHAR *ExSxsReadAttribute(const WCHAR *attributes, const WCHAR *end, const char *attributeName)
{
    const WCHAR *at = attributes;
    while (at < end) {
        const WCHAR *nameStart, *nameEnd, *valueStart;
        WCHAR quote;
        while (at < end && (ExSxsIsSpace(*at) || *at == '/')) at++;
        nameStart = at;
        while (at < end && *at != '=' && !ExSxsIsSpace(*at) && *at != '/') at++;
        nameEnd = at;
        while (at < end && ExSxsIsSpace(*at)) at++;
        if (at >= end || *at != '=') {
            if (at == nameStart) at++;             /* stray character: make progress */
            continue;
        }
        at++;                                       /* past '=' */
        while (at < end && ExSxsIsSpace(*at)) at++;
        if (at >= end || (*at != '"' && *at != '\'')) return NULL;   /* malformed tag */
        quote = *at++;
        valueStart = at;
        while (at < end && *at != quote) at++;
        if (at >= end) return NULL;
        if (!ExSxsIsNamespaceDeclaration(nameStart, (SIZE_T)(nameEnd - nameStart)) &&
            ExSxsElementIs(nameStart, (SIZE_T)(nameEnd - nameStart), attributeName))
            return ExSxsWcsDupN(valueStart, (SIZE_T)(at - valueStart));
        at++;                                       /* past the closing quote */
    }
    return NULL;
}

static BOOL ExSxsReadIdentity(EXSXS_IDENTITY *identity, const WCHAR *attributes, const WCHAR *end)
{
    identity->name                  = ExSxsReadAttribute(attributes, end, "name");
    identity->version               = ExSxsReadAttribute(attributes, end, "version");
    identity->type                  = ExSxsReadAttribute(attributes, end, "type");
    identity->processorArchitecture = ExSxsReadAttribute(attributes, end, "processorArchitecture");
    identity->publicKeyToken        = ExSxsReadAttribute(attributes, end, "publicKeyToken");
    identity->language              = ExSxsReadAttribute(attributes, end, "language");
    return identity->name != NULL;
}

static void ExSxsFreeIdentity(EXSXS_IDENTITY *identity)
{
    ExSxsFree(identity->name);
    ExSxsFree(identity->version);
    ExSxsFree(identity->type);
    ExSxsFree(identity->processorArchitecture);
    ExSxsFree(identity->publicKeyToken);
    ExSxsFree(identity->language);
}

/* Append an entry to a list; takes ownership of key/value (freed on failure). */
static BOOL ExSxsAppendEntry(EXSXS_ENTRY **list, ULONG sectionId, WCHAR *key, WCHAR *value)
{
    EXSXS_ENTRY *entry = (EXSXS_ENTRY *)ExSxsAlloc(sizeof(EXSXS_ENTRY));
    if (entry == NULL) { ExSxsFree(key); ExSxsFree(value); return FALSE; }
    entry->sectionId = sectionId;
    entry->key       = key;
    entry->value     = value;
    while (*list != NULL) list = &(*list)->next;     /* keep document order */
    *list = entry;
    return TRUE;
}

static void ExSxsFreeEntries(EXSXS_ENTRY *entry)
{
    while (entry != NULL) {
        EXSXS_ENTRY *next = entry->next;
        ExSxsFree(entry->key);
        ExSxsFree(entry->value);
        ExSxsFree(entry->sectionData);
        ExSxsFree(entry);
        entry = next;
    }
}

/* Windows XP's section-3 record for a window class `className` that the
   assembly of version `assemblyVersion` registers through `dllPath`
   (EXSXS_WINDOW_CLASS_REDIRECTION, in exsxs.h): the version-specific name
   "<version>!<class>" and the DLL, in one allocation. An assembly without a
   version (a manifest that names none) keeps the plain name, as a context
   holding no versioned name would map to: itself. */
static BOOL ExSxsBuildWindowClassRecord(EXSXS_ENTRY *entry, const WCHAR *assemblyVersion,
                                        const WCHAR *dllPath)
{
    static const WCHAR kVersionSeparator[] = { '!', 0 };
    SIZE_T versionChars = (assemblyVersion != NULL) ? ExSxsWcsLen(assemblyVersion) : 0;
    SIZE_T nameChars = versionChars + (versionChars ? 1 : 0) + ExSxsWcsLen(entry->key);
    SIZE_T dllChars = (dllPath != NULL) ? ExSxsWcsLen(dllPath) : 0;
    SIZE_T bytes = sizeof(EXSXS_WINDOW_CLASS_REDIRECTION) + (nameChars + 1 + dllChars + 1) * sizeof(WCHAR);
    EXSXS_WINDOW_CLASS_REDIRECTION *record;
    WCHAR *versionedName, *dllName;

    record = (EXSXS_WINDOW_CLASS_REDIRECTION *)ExSxsAlloc(bytes);
    if (record == NULL) return FALSE;
    versionedName = (WCHAR *)(record + 1);
    dllName = versionedName + nameChars + 1;
    versionedName[0] = 0;
    if (versionChars) {
        ExSxsWcsCopy(versionedName, nameChars + 1, assemblyVersion);
        ExSxsWcsAppend(versionedName, nameChars + 1, kVersionSeparator);
    }
    ExSxsWcsAppend(versionedName, nameChars + 1, entry->key);
    if (dllPath != NULL) ExSxsWcsCopy(dllName, dllChars + 1, dllPath);
    else dllName[0] = 0;

    record->Size = sizeof(EXSXS_WINDOW_CLASS_REDIRECTION);
    record->Flags = 0;
    record->VersionSpecificClassNameLength = (ULONG)(nameChars * sizeof(WCHAR));
    record->VersionSpecificClassNameOffset = (ULONG)((BYTE *)versionedName - (BYTE *)record);
    record->DllNameLength = (ULONG)(dllChars * sizeof(WCHAR));
    record->DllNameOffset = (ULONG)((BYTE *)dllName - (BYTE *)record);
    entry->sectionData = record;
    entry->sectionDataLength = (ULONG)bytes;
    return TRUE;
}

/* oldVersion is "a.b.c.d-e.f.g.h" or a single "a.b.c.d". */
static BOOL ExSxsParseVersionRange(const WCHAR *text, EXSXS_VERSION *lowest, EXSXS_VERSION *highest)
{
    WCHAR first[64];
    SIZE_T i = 0;
    while (text[i] != 0 && text[i] != '-' && i < 63) { first[i] = text[i]; i++; }
    first[i] = 0;
    if (!ExSxsParseVersion(first, lowest)) return FALSE;
    if (text[i] == '-') return ExSxsParseVersion(text + i + 1, highest);
    *highest = *lowest;
    return TRUE;
}

void ExSxsFreeManifest(EXSXS_MANIFEST *manifest)
{
    EXSXS_DEPENDENCY *dependency;
    EXSXS_BINDING_REDIRECT *redirect;
    if (manifest == NULL) return;
    ExSxsFreeIdentity(&manifest->identity);
    dependency = manifest->dependencies;
    while (dependency != NULL) {
        EXSXS_DEPENDENCY *next = dependency->next;
        ExSxsFreeIdentity(&dependency->identity);
        ExSxsFree(dependency);
        dependency = next;
    }
    redirect = manifest->redirects;
    while (redirect != NULL) {
        EXSXS_BINDING_REDIRECT *next = redirect->next;
        ExSxsFree(redirect->assemblyName);
        ExSxsFree(redirect);
        redirect = next;
    }
    ExSxsFreeEntries(manifest->entries);
    ExSxsFree(manifest);
}

/* Parse a whole wide manifest. Returns NULL on a malformed document (no
   <assembly> root) or on allocation failure. */
static EXSXS_MANIFEST *ExSxsParseManifestText(const WCHAR *text, SIZE_T length)
{
    EXSXS_MANIFEST *manifest = (EXSXS_MANIFEST *)ExSxsAlloc(sizeof(EXSXS_MANIFEST));
    EXSXS_XML xml;
    BOOL sawAssembly = FALSE, ok = TRUE;
    BOOL inDependency = FALSE, dependencyOptional = FALSE;
    BOOL inDependentAssembly = FALSE;
    EXSXS_DEPENDENCY **dependencyTail;
    EXSXS_BINDING_REDIRECT **redirectTail;
    WCHAR *currentDependencyName = NULL;      /* borrowed from the dependency list */
    WCHAR *currentFileName = NULL;            /* borrowed: the enclosing <file>'s name */

    if (manifest == NULL) return NULL;
    dependencyTail = &manifest->dependencies;
    redirectTail   = &manifest->redirects;
    xml.position = text;
    xml.end      = text + length;

    while (ok && xml.position < xml.end) {
        if (*xml.position != '<') { xml.position++; continue; }

        if (ExSxsStartsWith(&xml, "<!--")) {                    /* comment */
            xml.position += 4;
            while (xml.position + 2 < xml.end &&
                   !(xml.position[0] == '-' && xml.position[1] == '-' && xml.position[2] == '>'))
                xml.position++;
            xml.position = (xml.position + 3 <= xml.end) ? xml.position + 3 : xml.end;
            continue;
        }
        if (ExSxsStartsWith(&xml, "<?") || ExSxsStartsWith(&xml, "<!")) {   /* prolog, DOCTYPE */
            while (xml.position < xml.end && *xml.position != '>') xml.position++;
            if (xml.position < xml.end) xml.position++;
            continue;
        }
        if (ExSxsStartsWith(&xml, "</")) {                      /* end tag */
            const WCHAR *nameStart = xml.position + 2, *nameEnd;
            while (xml.position < xml.end && *xml.position != '>') xml.position++;
            nameEnd = xml.position;
            while (nameEnd > nameStart && ExSxsIsSpace(nameEnd[-1])) nameEnd--;
            if (ExSxsElementIs(nameStart, (SIZE_T)(nameEnd - nameStart), "dependentAssembly")) {
                inDependentAssembly = FALSE;
                currentDependencyName = NULL;
            } else if (ExSxsElementIs(nameStart, (SIZE_T)(nameEnd - nameStart), "dependency")) {
                inDependency = FALSE;
                dependencyOptional = FALSE;
            } else if (ExSxsElementIs(nameStart, (SIZE_T)(nameEnd - nameStart), "file")) {
                currentFileName = NULL;
            }
            if (xml.position < xml.end) xml.position++;
            continue;
        }

        {   /* a start tag: <name attributes...> or <name attributes.../> */
            const WCHAR *nameStart, *nameEnd, *attributes, *tagEnd;
            BOOL selfClosing;
            SIZE_T nameLength;
            xml.position++;
            nameStart = xml.position;
            while (xml.position < xml.end && !ExSxsIsSpace(*xml.position) &&
                   *xml.position != '>' && *xml.position != '/') xml.position++;
            nameEnd = xml.position;
            attributes = xml.position;
            while (xml.position < xml.end && *xml.position != '>') {
                if (*xml.position == '"' || *xml.position == '\'') {      /* skip quoted values */
                    WCHAR quote = *xml.position++;
                    while (xml.position < xml.end && *xml.position != quote) xml.position++;
                }
                if (xml.position < xml.end) xml.position++;
            }
            tagEnd = xml.position;
            selfClosing = (tagEnd > attributes && tagEnd[-1] == '/');
            if (xml.position < xml.end) xml.position++;          /* past '>' */
            nameLength = (SIZE_T)(nameEnd - nameStart);

            if (ExSxsElementIs(nameStart, nameLength, "assembly")) {
                sawAssembly = TRUE;
            } else if (ExSxsElementIs(nameStart, nameLength, "dependency")) {
                WCHAR *optional = ExSxsReadAttribute(attributes, tagEnd, "optional");
                static const WCHAR kYes[] = { 'y','e','s', 0 };
                inDependency = !selfClosing;
                dependencyOptional = (optional != NULL && ExSxsWcsICmp(optional, kYes) == 0);
                ExSxsFree(optional);
            } else if (ExSxsElementIs(nameStart, nameLength, "dependentAssembly")) {
                inDependentAssembly = !selfClosing;
                currentDependencyName = NULL;
            } else if (ExSxsElementIs(nameStart, nameLength, "assemblyIdentity")) {
                if (inDependentAssembly) {
                    if (currentDependencyName == NULL) {        /* first identity only */
                        EXSXS_DEPENDENCY *dependency = (EXSXS_DEPENDENCY *)ExSxsAlloc(sizeof(EXSXS_DEPENDENCY));
                        if (dependency == NULL) { ok = FALSE; break; }
                        if (ExSxsReadIdentity(&dependency->identity, attributes, tagEnd)) {
                            dependency->optional = inDependency && dependencyOptional;
                            *dependencyTail = dependency;
                            dependencyTail = &dependency->next;
                            currentDependencyName = dependency->identity.name;
                        } else {
                            ExSxsFreeIdentity(&dependency->identity);
                            ExSxsFree(dependency);
                        }
                    }
                } else if (manifest->identity.name == NULL) {
                    ExSxsFreeIdentity(&manifest->identity);
                    ExSxsReadIdentity(&manifest->identity, attributes, tagEnd);
                }
            } else if (ExSxsElementIs(nameStart, nameLength, "bindingRedirect")) {
                WCHAR *oldVersion = ExSxsReadAttribute(attributes, tagEnd, "oldVersion");
                WCHAR *newVersion = ExSxsReadAttribute(attributes, tagEnd, "newVersion");
                if (inDependentAssembly && currentDependencyName != NULL &&
                    oldVersion != NULL && newVersion != NULL) {
                    EXSXS_BINDING_REDIRECT *redirect =
                        (EXSXS_BINDING_REDIRECT *)ExSxsAlloc(sizeof(EXSXS_BINDING_REDIRECT));
                    if (redirect == NULL) ok = FALSE;
                    else if (ExSxsParseVersionRange(oldVersion, &redirect->oldLowest, &redirect->oldHighest) &&
                             ExSxsParseVersion(newVersion, &redirect->newVersion) &&
                             (redirect->assemblyName = ExSxsWcsDup(currentDependencyName)) != NULL) {
                        *redirectTail = redirect;
                        redirectTail = &redirect->next;
                    } else {
                        ExSxsFree(redirect);
                    }
                }
                ExSxsFree(oldVersion);
                ExSxsFree(newVersion);
            } else if (ExSxsElementIs(nameStart, nameLength, "file")) {
                WCHAR *fileName = ExSxsReadAttribute(attributes, tagEnd, "name");
                currentFileName = NULL;
                if (fileName != NULL) {
                    if (!ExSxsAppendEntry(&manifest->entries, EXSXS_SECTION_DLL_REDIRECTION, fileName, NULL))
                        ok = FALSE;
                    else if (!selfClosing)
                        currentFileName = fileName;               /* owned by the entry list now */
                }
            } else if (ExSxsElementIs(nameStart, nameLength, "comClass")) {
                /* value: the file that serves the class (made a full path when the
                   context is built), as XP's COM-server redirection records it */
                WCHAR *clsid = ExSxsReadAttribute(attributes, tagEnd, "clsid");
                if (clsid != NULL) {
                    WCHAR *server = ExSxsWcsDup(currentFileName);
                    if ((currentFileName != NULL && server == NULL) ||
                        !ExSxsAppendEntry(&manifest->entries, EXSXS_SECTION_COM_SERVER_REDIRECTION, clsid, server))
                        ok = FALSE;
                }
            } else if (ExSxsElementIs(nameStart, nameLength, "windowClass") && !selfClosing) {
                /* the window class name is the element's text content; the value is
                   the file that registers it */
                const WCHAR *contentStart = xml.position, *contentEnd;
                while (xml.position < xml.end && *xml.position != '<') xml.position++;
                contentEnd = xml.position;
                while (contentStart < contentEnd && ExSxsIsSpace(*contentStart)) contentStart++;
                while (contentEnd > contentStart && ExSxsIsSpace(contentEnd[-1])) contentEnd--;
                if (contentEnd > contentStart) {
                    WCHAR *className = ExSxsWcsDupN(contentStart, (SIZE_T)(contentEnd - contentStart));
                    WCHAR *module = ExSxsWcsDup(currentFileName);
                    if (className == NULL || (currentFileName != NULL && module == NULL)) {
                        ExSxsFree(className); ExSxsFree(module);
                        ok = FALSE;
                    } else if (!ExSxsAppendEntry(&manifest->entries, EXSXS_SECTION_WINDOW_CLASS_REDIRECTION,
                                                 className, module)) {
                        ok = FALSE;
                    }
                }
            }
        }
    }

    if (!ok || !sawAssembly) {
        ExSxsFreeManifest(manifest);
        return NULL;
    }
    return manifest;
}

/* Manifest bytes in any encoding XP accepts: UTF-16LE with a byte-order mark,
   or UTF-8 (with or without its BOM; plain ASCII is UTF-8). */
EXSXS_MANIFEST *ExSxsParseManifestBytes(const BYTE *bytes, SIZE_T size)
{
    EXSXS_MANIFEST *manifest;
    WCHAR *wide;
    INT    wideLength;

    if (bytes == NULL || size == 0 || size > 0x00400000u) return NULL;   /* 4 MB sanity cap */
    if (size >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) {             /* UTF-16LE */
        SIZE_T count = (size - 2) / sizeof(WCHAR), i;
        wide = (WCHAR *)ExSxsAlloc((count + 1) * sizeof(WCHAR));
        if (wide == NULL) return NULL;
        for (i = 0; i < count; i++)
            wide[i] = (WCHAR)(bytes[2 + 2 * i] | (bytes[3 + 2 * i] << 8));
        manifest = ExSxsParseManifestText(wide, count);
        ExSxsFree(wide);
        return manifest;
    }
    if (size >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
        bytes += 3; size -= 3;
    }
    if (size == 0) return NULL;
    wideLength = MultiByteToWideChar(EXSXS_CP_UTF8, 0, (LPCSTR)bytes, (INT)size, NULL, 0);
    if (wideLength <= 0) return NULL;
    wide = (WCHAR *)ExSxsAlloc(((SIZE_T)wideLength + 1) * sizeof(WCHAR));
    if (wide == NULL) return NULL;
    MultiByteToWideChar(EXSXS_CP_UTF8, 0, (LPCSTR)bytes, (INT)size, wide, wideLength);
    manifest = ExSxsParseManifestText(wide, (SIZE_T)wideLength);
    ExSxsFree(wide);
    return manifest;
}

EXSXS_MANIFEST *ExSxsParseManifestFile(const WCHAR *path)
{
    HANDLE file;
    DWORD  size, bytesRead = 0;
    BYTE  *buffer;
    EXSXS_MANIFEST *manifest = NULL;

    file = CreateFileW(path, EXSXS_GENERIC_READ, EXSXS_FILE_SHARE_READ_DELETE, NULL,
                       EXSXS_OPEN_EXISTING, 0, NULL);
    if (file == EXSXS_INVALID_HANDLE_VALUE) return NULL;
    size = GetFileSize(file, NULL);
    if (size != 0xFFFFFFFFu && size != 0 && size <= 0x00400000u) {
        buffer = (BYTE *)ExSxsAlloc(size);
        if (buffer != NULL) {
            if (ReadFile(file, buffer, size, &bytesRead, NULL) && bytesRead == size)
                manifest = ExSxsParseManifestBytes(buffer, size);
            ExSxsFree(buffer);
        }
    }
    CloseHandle(file);
    return manifest;
}

/*===========================================================================
  Activation-context generation.

  XP compiles a manifest and the manifests of its whole dependency closure into
  one ACTIVATION_CONTEXT_DATA. ExWrapper builds the equivalent entry list: the
  manifest's own entries (its files resolved against the manifest's directory)
  followed by the entries of every assembly the closure resolves to (their files
  resolved against the assembly's directory). The first entry for a key wins, so
  an application's own files take precedence over its dependencies', as on XP.
===========================================================================*/
#define EXSXS_MAX_CLOSURE  64        /* distinct assemblies in one context */
#define EXSXS_MAX_DEPTH    8         /* dependency nesting                 */

typedef struct EXSXS_BUILD_STATE {
    EXSXS_ACTCTX_DATA             *data;
    const WCHAR                   *applicationDirectory;  /* private-assembly probing */
    BOOL                           failOnMissing;
    BOOL                           failed;
    const EXSXS_RESOLVED_ASSEMBLY *visited[EXSXS_MAX_CLOSURE];
    ULONG                          visitedCount;
} EXSXS_BUILD_STATE;

static BOOL ExSxsDataHasKey(const EXSXS_ACTCTX_DATA *data, ULONG sectionId, const WCHAR *key)
{
    const EXSXS_ENTRY *entry;
    for (entry = data->entries; entry != NULL; entry = entry->next)
        if (entry->sectionId == sectionId && ExSxsWcsICmp(entry->key, key) == 0) return TRUE;
    return FALSE;
}

/* "<directory>\<fileName>" in a fresh allocation. */
static WCHAR *ExSxsJoinPath(const WCHAR *directory, const WCHAR *fileName)
{
    static const WCHAR kSeparator[] = { '\\', 0 };
    SIZE_T capacity = ExSxsWcsLen(directory) + ExSxsWcsLen(fileName) + 2;
    WCHAR *path = (WCHAR *)ExSxsAlloc(capacity * sizeof(WCHAR));
    if (path == NULL) return NULL;
    ExSxsWcsCopy(path, capacity, directory);
    ExSxsWcsAppend(path, capacity, kSeparator);
    ExSxsWcsAppend(path, capacity, fileName);
    return path;
}

/* Copy one manifest's entries into the context data, with every file made a
   full path in `directory`: a DLL-redirection entry's own file, and the file
   that serves a COM class or registers a window class. */
static BOOL ExSxsAddManifestEntries(EXSXS_BUILD_STATE *state, const EXSXS_MANIFEST *manifest,
                                    const WCHAR *directory)
{
    const EXSXS_ENTRY *entry;
    for (entry = manifest->entries; entry != NULL; entry = entry->next) {
        WCHAR *key, *value = NULL;
        if (ExSxsDataHasKey(state->data, entry->sectionId, entry->key)) continue;
        key = ExSxsWcsDup(entry->key);
        if (key == NULL) return FALSE;
        if (entry->sectionId == EXSXS_SECTION_DLL_REDIRECTION && directory != NULL)
            value = ExSxsJoinPath(directory, entry->key);
        else if (entry->value != NULL && directory != NULL)
            value = ExSxsJoinPath(directory, entry->value);
        else if (entry->value != NULL)
            value = ExSxsWcsDup(entry->value);
        if ((value == NULL && (entry->value != NULL ||
                               (entry->sectionId == EXSXS_SECTION_DLL_REDIRECTION && directory != NULL)))) {
            ExSxsFree(key);
            return FALSE;                                    /* out of memory */
        }
        if (!ExSxsAppendEntry(&state->data->entries, entry->sectionId, key, value)) return FALSE;
        if (entry->sectionId == EXSXS_SECTION_WINDOW_CLASS_REDIRECTION) {
            /* the entry just appended is the list's last */
            EXSXS_ENTRY *added = state->data->entries;
            while (added->next != NULL) added = added->next;
            if (!ExSxsBuildWindowClassRecord(added, manifest->identity.version, value)) return FALSE;
        }
    }
    return TRUE;
}

static void ExSxsAddDependencyClosure(EXSXS_BUILD_STATE *state, const EXSXS_MANIFEST *manifest,
                                      ULONG depth)
{
    const EXSXS_DEPENDENCY *dependency;
    for (dependency = manifest->dependencies; dependency != NULL && !state->failed;
         dependency = dependency->next) {
        const EXSXS_RESOLVED_ASSEMBLY *assembly;
        ULONG i;
        BOOL seen = FALSE;
        assembly = ExSxsResolveAssembly(&dependency->identity, state->applicationDirectory);
        if (assembly == NULL) {
            /* Not installed. An optional dependency, or an operating-system
               assembly that Windows 2000 provides as its own system DLL, is
               satisfied without redirection; anything else fails a context
               built under the strict CreateActCtx contract. */
            if (!dependency->optional && !ExSxsIsPlatformAssembly(&dependency->identity) &&
                state->failOnMissing)
                state->failed = TRUE;
            continue;
        }
        for (i = 0; i < state->visitedCount; i++)
            if (state->visited[i] == assembly) { seen = TRUE; break; }
        if (seen || state->visitedCount >= EXSXS_MAX_CLOSURE) continue;
        state->visited[state->visitedCount++] = assembly;
        if (!ExSxsAddManifestEntries(state, assembly->manifest, assembly->directory)) {
            state->failed = TRUE;
            return;
        }
        if (depth + 1 < EXSXS_MAX_DEPTH)
            ExSxsAddDependencyClosure(state, assembly->manifest, depth + 1);
    }
}

void ExSxsFreeContextData(EXSXS_ACTCTX_DATA *data)
{
    if (data == NULL) return;
    ExSxsFreeEntries(data->entries);
    ExSxsFree(data->assemblyName);
    ExSxsFree(data);
}

EXSXS_ACTCTX_DATA *ExSxsBuildContextData(const EXSXS_MANIFEST *manifest,
                                         const WCHAR *manifestDirectory, BOOL failOnMissing)
{
    EXSXS_BUILD_STATE *state;
    EXSXS_ACTCTX_DATA *data;

    if (manifest == NULL) return NULL;
    state = (EXSXS_BUILD_STATE *)ExSxsAlloc(sizeof(EXSXS_BUILD_STATE));   /* ~280 bytes: heap */
    data  = (EXSXS_ACTCTX_DATA *)ExSxsAlloc(sizeof(EXSXS_ACTCTX_DATA));
    if (state == NULL || data == NULL) { ExSxsFree(state); ExSxsFree(data); return NULL; }
    data->assemblyName = ExSxsWcsDup(manifest->identity.name);
    state->data = data;
    state->applicationDirectory = manifestDirectory;
    state->failOnMissing = failOnMissing;

    if (!ExSxsAddManifestEntries(state, manifest, manifestDirectory))
        state->failed = TRUE;
    else
        ExSxsAddDependencyClosure(state, manifest, 0);

    if (state->failed) {
        ExSxsFreeContextData(data);
        data = NULL;
    }
    ExSxsFree(state);
    return data;
}

HANDLE ExSxsCreateContextFromData(EXSXS_ACTCTX_DATA *data)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    PVOID handle = NULL;
    NTSTATUS status;
    if (data == NULL) return NULL;
    if (engine == NULL) { ExSxsFreeContextData(data); return NULL; }
    status = engine->create(0, data, 0, NULL, NULL, &handle);    /* adopts data on success */
    if (status < 0 || handle == NULL) {
        ExSxsFreeContextData(data);
        return NULL;
    }
    return (HANDLE)handle;
}

const WCHAR *ExSxsContextRedirectDll(const EXSXS_ACTCTX *context, const WCHAR *dllName)
{
    const EXSXS_ENTRY *entry;
    if (context == NULL || context->data == NULL || dllName == NULL) return NULL;
    for (entry = context->data->entries; entry != NULL; entry = entry->next)
        if (entry->sectionId == EXSXS_SECTION_DLL_REDIRECTION && entry->value != NULL &&
            ExSxsWcsICmp(entry->key, dllName) == 0)
            return entry->value;
    return NULL;
}

const WCHAR *ExSxsRedirectDllThroughContexts(const EXSXS_ACTCTX *activeContext,
                                             const EXSXS_ACTCTX *processDefault,
                                             const EXSXS_ACTCTX *systemDefault,
                                             const WCHAR *dllName)
{
    const WCHAR *redirected = ExSxsContextRedirectDll(activeContext, dllName);
    if (redirected == NULL && processDefault != activeContext)
        redirected = ExSxsContextRedirectDll(processDefault, dllName);
    if (redirected == NULL && systemDefault != activeContext && systemDefault != processDefault)
        redirected = ExSxsContextRedirectDll(systemDefault, dllName);
    return redirected;
}

/* A manifest in the RT_MANIFEST resource `resourceId` of the PE file `path`. */
static EXSXS_MANIFEST *ExSxsParseManifestFromImageFile(const WCHAR *path, ULONG resourceId)
{
    EXSXS_IMAGE_FILE image;
    const BYTE *bytes;
    ULONG size;
    EXSXS_MANIFEST *manifest = NULL;
    if (!ExSxsOpenImageFile(path, &image)) return NULL;
    if (ExSxsImageFindManifest(&image, resourceId, &bytes, &size))
        manifest = ExSxsParseManifestBytes(bytes, size);
    ExSxsCloseImageFile(&image);
    return manifest;
}

typedef struct EXSXS_APPLICATION_SCRATCH {
    WCHAR manifestPath[EXSXS_PATH_CHARS];
    WCHAR directory[EXSXS_PATH_CHARS];
} EXSXS_APPLICATION_SCRATCH;

HANDLE ExSxsCreateApplicationContext(const WCHAR *imagePath)
{
    static const WCHAR kManifestSuffix[] = { '.','m','a','n','i','f','e','s','t', 0 };
    EXSXS_APPLICATION_SCRATCH *scratch;
    EXSXS_MANIFEST *manifest = NULL;
    EXSXS_ACTCTX_DATA *data = NULL;

    if (imagePath == NULL) return NULL;
    scratch = (EXSXS_APPLICATION_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_APPLICATION_SCRATCH));
    if (scratch == NULL) return NULL;
    if (ExSxsDirectoryOf(imagePath, scratch->directory, EXSXS_PATH_CHARS)) {
        /* Windows XP: an external manifest beside the executable takes precedence
           over the embedded one. */
        if (ExSxsWcsCopy(scratch->manifestPath, EXSXS_PATH_CHARS, imagePath) &&
            ExSxsWcsAppend(scratch->manifestPath, EXSXS_PATH_CHARS, kManifestSuffix) &&
            GetFileAttributesW(scratch->manifestPath) != EXSXS_INVALID_FILE_ATTRIBUTES)
            manifest = ExSxsParseManifestFile(scratch->manifestPath);
        if (manifest == NULL)
            manifest = ExSxsParseManifestFromImageFile(imagePath, EXSXS_CREATEPROCESS_MANIFEST_ID);
        if (manifest != NULL) {
            data = ExSxsBuildContextData(manifest, scratch->directory, FALSE);
            ExSxsFreeManifest(manifest);
        }
    }
    ExSxsFree(scratch);
    return ExSxsCreateContextFromData(data);
}

/*===========================================================================
  The process default activation context.

  Windows XP builds it in CreateProcess, from the application manifest (an
  external "<image>.manifest" beside the executable, else the executable's
  resource 1), and every lookup made while a thread has no context of its own
  resolves through it -- from the very first ones a process makes: DLL
  initialization routines run before the executable's entry point, and the
  Visual C++ 8/9 runtimes check in their DllMain that they were loaded through
  this context (FindActCtxSectionString of their own file name), refusing to
  initialize otherwise ("R6034").

  Windows 2000's CreateProcess cannot build it, so ExKernel builds the very same
  context on first need in each process: the first time anything consults the
  process default (the Find* lookups, QueryActCtx, CreateActCtx with
  ACTCTX_FLAG_SET_PROCESS_DEFAULT, the loader integration, or
  ExKernelSxsInitializeProcess) -- whichever comes first. Every observer
  therefore sees exactly the default an XP process would have had from its
  first instruction, and an application that has a manifest still gets
  ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET from CreateActCtx(SET_PROCESS_DEFAULT),
  as on XP.

  Lookups arrive from DllMain, with the loader lock held, so nothing here may
  need that lock: the image path is read from the process parameters
  (ExCoreGetProcessImagePath) rather than through GetModuleFileNameW, and the
  engine is resolved (it may load ExNtdll) before the build begins. A thread
  that arrives while another builds waits for it; the building thread itself is
  never made to wait on its own build.
===========================================================================*/
#define EXSXS_DEFAULT_NOT_BUILT  0
#define EXSXS_DEFAULT_BUILDING   1
#define EXSXS_DEFAULT_SETTLED    2

static LONG volatile  g_processDefaultState;     /* EXSXS_DEFAULT_*                  */
static DWORD volatile g_processDefaultBuilder;   /* thread id while BUILDING         */

void ExSxsEnsureProcessDefaultContext(void)
{
    const EXSXS_ENGINE *engine;
    DWORD imageLength = 0;
    LPCWSTR image;

    if (g_processDefaultState == EXSXS_DEFAULT_SETTLED) return;
    engine = ExSxsEngine();
    if (engine == NULL || engine->setProcessDefault == NULL) return;

    if (InterlockedCompareExchange(&g_processDefaultState, EXSXS_DEFAULT_BUILDING,
                                   EXSXS_DEFAULT_NOT_BUILT) != EXSXS_DEFAULT_NOT_BUILT) {
        /* Built already, or being built: wait unless this thread is the builder. */
        ULONG rounds = 0;
        while (g_processDefaultState == EXSXS_DEFAULT_BUILDING &&
               g_processDefaultBuilder != GetCurrentThreadId() && ExSpinWait(&rounds)) { }
        return;
    }
    g_processDefaultBuilder = GetCurrentThreadId();

    image = ExCoreGetProcessImagePath(&imageLength);
    if (image != NULL && imageLength != 0 && imageLength < EXSXS_PATH_CHARS) {
        WCHAR *imagePath = ExSxsWcsDupN(image, imageLength);
        if (imagePath != NULL) {
            HANDLE context = ExSxsCreateApplicationContext(imagePath);
            if (context != NULL) {
                engine->setProcessDefault((PVOID)context);    /* the engine keeps its own reference */
                engine->release((PVOID)context);
            }
            ExSxsFree(imagePath);
        }
    }
    g_processDefaultBuilder = 0;
    InterlockedExchange(&g_processDefaultState, EXSXS_DEFAULT_SETTLED);
}

/*===========================================================================
  The system default activation context.

  Windows XP gives every process a second implicit context, which the Windows
  subsystem builds (basesrv.dll, BaseSrvSxsDoSystemDefaultActivationContext)
  from one assembly identity -- in XP SP3:
      Microsoft.Windows.SystemCompatible, version="5.1.2600.2000", type="win32",
      publicKeyToken="6595b64144ccf1df", processorArchitecture="x86"
  -- resolved in the store like any other identity. That assembly is a manifest
  alone: it depends on GDI+ (Microsoft.Windows.GdiPlus 1.0.0.0, which publisher
  policy binds to the serviced 1.0.2600.5512) and, optionally, on the RTC
  networking assemblies. Every lookup that misses in the active context and the
  process default ends in it (XP SP3 ntdll, RtlFindActivationContextSectionString),
  which is how a program without a manifest -- or with one that never mentions
  GDI+, like Office 2010's GROOVE.EXE -- loads gdiplus.dll out of WinSxS on XP.

  ExKernel builds the same context from the same identity the first time a
  lookup reaches it -- a lookup that the active context or the process default
  satisfies never does, so a process that never needs it never pays for it --
  and hands it to the engine, which keeps it for the life of the process. A
  store without the SystemCompatible manifest has no system default, exactly as
  XP would have none without it. The same rules as the process default apply:
  no loader lock is needed, a thread arriving during the build waits for it, and
  the building thread itself never waits on its own build.
===========================================================================*/
static LONG volatile  g_systemDefaultState;      /* EXSXS_DEFAULT_*                  */
static DWORD volatile g_systemDefaultBuilder;    /* thread id while BUILDING         */

BOOL ExSxsSystemDefaultSettled(void)
{
    return g_systemDefaultState == EXSXS_DEFAULT_SETTLED;
}

void ExSxsEnsureSystemDefaultContext(void)
{
    /* The identity XP SP3's basesrv.dll asks the store for. */
    static const WCHAR kSystemCompatibleName[]    = { 'M','i','c','r','o','s','o','f','t','.','W','i','n','d','o','w','s','.',
                                                      'S','y','s','t','e','m','C','o','m','p','a','t','i','b','l','e', 0 };
    static const WCHAR kSystemCompatibleVersion[] = { '5','.','1','.','2','6','0','0','.','2','0','0','0', 0 };
    static const WCHAR kWin32[]                   = { 'w','i','n','3','2', 0 };
    static const WCHAR kX86[]                     = { 'x','8','6', 0 };
    static const WCHAR kMicrosoftWindowsToken[]   = { '6','5','9','5','b','6','4','1','4','4','c','c','f','1','d','f', 0 };
    const EXSXS_ENGINE *engine;
    const EXSXS_RESOLVED_ASSEMBLY *assembly;
    EXSXS_IDENTITY identity;

    if (g_systemDefaultState == EXSXS_DEFAULT_SETTLED) return;
    engine = ExSxsEngine();
    if (engine == NULL || engine->setSystemDefault == NULL) return;

    if (InterlockedCompareExchange(&g_systemDefaultState, EXSXS_DEFAULT_BUILDING,
                                   EXSXS_DEFAULT_NOT_BUILT) != EXSXS_DEFAULT_NOT_BUILT) {
        ULONG rounds = 0;
        while (g_systemDefaultState == EXSXS_DEFAULT_BUILDING &&
               g_systemDefaultBuilder != GetCurrentThreadId() && ExSpinWait(&rounds)) { }
        return;
    }
    g_systemDefaultBuilder = GetCurrentThreadId();

    identity.name                  = (WCHAR *)kSystemCompatibleName;
    identity.version               = (WCHAR *)kSystemCompatibleVersion;
    identity.type                  = (WCHAR *)kWin32;
    identity.processorArchitecture = (WCHAR *)kX86;
    identity.publicKeyToken        = (WCHAR *)kMicrosoftWindowsToken;
    identity.language              = NULL;                     /* neutral */
    assembly = ExSxsResolveAssembly(&identity, NULL);
    if (assembly != NULL) {
        /* Its dependencies are resolved leniently, as the loader's are: an
           assembly that is not installed is left out rather than failing every
           lookup of the process. */
        HANDLE context = ExSxsCreateContextFromData(
            ExSxsBuildContextData(assembly->manifest, assembly->directory, FALSE));
        if (context != NULL) {
            engine->setSystemDefault((PVOID)context);        /* the engine keeps its own reference */
            engine->release((PVOID)context);
        }
    }
    g_systemDefaultBuilder = 0;
    InterlockedExchange(&g_systemDefaultState, EXSXS_DEFAULT_SETTLED);
}

PVOID ExSxsAcquireSystemDefaultContext(void)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (engine == NULL || engine->getSystemDefault == NULL) return NULL;
    ExSxsEnsureSystemDefaultContext();
    return engine->getSystemDefault();
}

/*===========================================================================
  The ACTCTXW parameter block (as the Windows SDK defines it).
===========================================================================*/
typedef struct {
    ULONG   cbSize;
    DWORD   dwFlags;
    LPCWSTR lpSource;
    USHORT  wProcessorArchitecture;
    USHORT  wLangId;
    LPCWSTR lpAssemblyDirectory;
    LPCWSTR lpResourceName;
    LPCWSTR lpApplicationName;
    HMODULE hModule;
} EXSXS_ACTCTXW;

/* The manifest of a loaded module's RT_MANIFEST resource. */
static EXSXS_MANIFEST *ExSxsParseManifestFromModule(HMODULE module, LPCWSTR resourceName)
{
    HANDLE resource, resourceData;
    DWORD  size;
    PVOID  bytes;
    resource = FindResourceW(module, resourceName, (LPCWSTR)(ULONG_PTR)EXSXS_RT_MANIFEST);
    if (resource == NULL) return NULL;
    size = SizeofResource(module, resource);
    resourceData = LoadResource(module, resource);
    bytes = (resourceData != NULL) ? LockResource(resourceData) : NULL;
    if (bytes == NULL || size == 0) return NULL;
    return ExSxsParseManifestBytes((const BYTE *)bytes, size);
}

/* Is `path` a PE file (as opposed to an XML manifest)? */
static BOOL ExSxsFileIsImage(const WCHAR *path)
{
    HANDLE file;
    BYTE   signature[2] = { 0, 0 };
    DWORD  bytesRead = 0;
    file = CreateFileW(path, EXSXS_GENERIC_READ, EXSXS_FILE_SHARE_READ_DELETE, NULL,
                       EXSXS_OPEN_EXISTING, 0, NULL);
    if (file == EXSXS_INVALID_HANDLE_VALUE) return FALSE;
    ReadFile(file, signature, 2, &bytesRead, NULL);
    CloseHandle(file);
    return bytesRead == 2 && signature[0] == 'M' && signature[1] == 'Z';
}

/*===========================================================================
  CreateActCtxW -- create an activation context from an ACTCTXW (Windows XP).

  Source rules, as on XP:
    * ACTCTX_FLAG_HMODULE_VALID: the manifest is a resource of that loaded
      module -- lpResourceName with ACTCTX_FLAG_RESOURCE_NAME_VALID, else id 1;
    * otherwise lpSource names the manifest: an XML file, or a PE file whose
      resource (lpResourceName, else id 1) holds it.
  The manifest's own files live in lpAssemblyDirectory with
  ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID, else in the source's directory. The
  context is the manifest plus its resolved dependency closure; a non-optional
  dependency that is not installed fails with ERROR_SXS_CANT_GEN_ACTCTX.
  ACTCTX_FLAG_SET_PROCESS_DEFAULT makes it the process default (once per
  process; then ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET).
  The manifest of Internet Explorer 6's shell modules (browseui.dll,
  shdocvw.dll in the system directory) gives no context: they keep the
  common controls of the Windows 2000 shell they run in, as on Windows 2000
  (ERROR_PROC_NOT_FOUND, exsxs_shellmodules.c).
  Returns a context handle, or INVALID_HANDLE_VALUE with the last error set.
===========================================================================*/
#define EXSXS_ERROR_PROC_NOT_FOUND 127u
typedef struct EXSXS_CREATE_SCRATCH {
    WCHAR directory[EXSXS_PATH_CHARS];
    WCHAR modulePath[EXSXS_PATH_CHARS];
} EXSXS_CREATE_SCRATCH;

static HANDLE ExSxsCreateActCtxWith(EXSXS_CREATE_SCRATCH *scratch, EXSXS_ACTCTXW *pActCtx)
{
    const EXSXS_ENGINE *engine;
    EXSXS_MANIFEST *manifest = NULL;
    EXSXS_ACTCTX_DATA *data;
    WCHAR *directory = scratch->directory;
    BOOL haveDirectory = FALSE;
    LPCWSTR resourceName;
    HANDLE context;

    if (pActCtx == NULL || pActCtx->cbSize < sizeof(EXSXS_ACTCTXW) ||
        (pActCtx->dwFlags & ~EXSXS_ACTCTX_FLAG_ALL) != 0) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }
    engine = ExSxsEngine();
    if (engine == NULL) { SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX); return EXSXS_INVALID_HANDLE_VALUE; }

    resourceName = (pActCtx->dwFlags & EXSXS_ACTCTX_FLAG_RESOURCE_NAME_VALID)
                   ? pActCtx->lpResourceName
                   : (LPCWSTR)(ULONG_PTR)EXSXS_CREATEPROCESS_MANIFEST_ID;

    if (pActCtx->dwFlags & EXSXS_ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID) {
        if (pActCtx->lpAssemblyDirectory == NULL ||
            !ExSxsWcsCopy(directory, EXSXS_PATH_CHARS, pActCtx->lpAssemblyDirectory)) {
            SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
            return EXSXS_INVALID_HANDLE_VALUE;
        }
        haveDirectory = TRUE;
    }

    if (pActCtx->dwFlags & EXSXS_ACTCTX_FLAG_HMODULE_VALID) {
        DWORD length = GetModuleFileNameW(pActCtx->hModule, scratch->modulePath, EXSXS_PATH_CHARS);
        if (length != 0 && length < EXSXS_PATH_CHARS && ExSxsIsWindows2000ShellModule(scratch->modulePath)) {
            SetLastError(EXSXS_ERROR_PROC_NOT_FOUND);
            return EXSXS_INVALID_HANDLE_VALUE;
        }
        manifest = ExSxsParseManifestFromModule(pActCtx->hModule, resourceName);
        if (manifest == NULL) { SetLastError(EXSXS_ERROR_RESOURCE_DATA_NOT_FOUND); return EXSXS_INVALID_HANDLE_VALUE; }
        if (!haveDirectory)
            haveDirectory = (length != 0 && length < EXSXS_PATH_CHARS &&
                             ExSxsDirectoryOf(scratch->modulePath, directory, EXSXS_PATH_CHARS));
    } else if (pActCtx->lpSource != NULL) {
        if (GetFileAttributesW(pActCtx->lpSource) == EXSXS_INVALID_FILE_ATTRIBUTES) {
            SetLastError(EXSXS_ERROR_FILE_NOT_FOUND);
            return EXSXS_INVALID_HANDLE_VALUE;
        }
        if (ExSxsIsWindows2000ShellModule(pActCtx->lpSource)) {
            SetLastError(EXSXS_ERROR_PROC_NOT_FOUND);
            return EXSXS_INVALID_HANDLE_VALUE;
        }
        if (ExSxsFileIsImage(pActCtx->lpSource)) {
            if (!EXSXS_IS_INT_RESOURCE(resourceName)) {
                /* Named (string) manifest resources are not used by SxS clients;
                   only integer ids are looked up in an unloaded PE file. */
                SetLastError(EXSXS_ERROR_RESOURCE_DATA_NOT_FOUND);
                return EXSXS_INVALID_HANDLE_VALUE;
            }
            manifest = ExSxsParseManifestFromImageFile(pActCtx->lpSource,
                                                       (ULONG)(ULONG_PTR)resourceName);
            if (manifest == NULL) { SetLastError(EXSXS_ERROR_RESOURCE_DATA_NOT_FOUND); return EXSXS_INVALID_HANDLE_VALUE; }
        } else {
            manifest = ExSxsParseManifestFile(pActCtx->lpSource);
            if (manifest == NULL) { SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX); return EXSXS_INVALID_HANDLE_VALUE; }
        }
        if (!haveDirectory)
            haveDirectory = ExSxsDirectoryOf(pActCtx->lpSource, directory, EXSXS_PATH_CHARS);
    } else {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }

    data = ExSxsBuildContextData(manifest, haveDirectory ? directory : NULL, TRUE);
    ExSxsFreeManifest(manifest);
    if (data == NULL) { SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX); return EXSXS_INVALID_HANDLE_VALUE; }
    context = ExSxsCreateContextFromData(data);
    if (context == NULL) { SetLastError(EXSXS_ERROR_NOT_ENOUGH_MEMORY); return EXSXS_INVALID_HANDLE_VALUE; }

    if (pActCtx->dwFlags & EXSXS_ACTCTX_FLAG_SET_PROCESS_DEFAULT) {
        NTSTATUS status;
        ExSxsEnsureProcessDefaultContext();     /* an application manifest's default comes first */
        status = (engine->setProcessDefault != NULL)
                 ? engine->setProcessDefault((PVOID)context)
                 : EXSXS_STATUS_INVALID_PARAMETER;
        if (status < 0) {
            engine->release((PVOID)context);
            ExCoreSetLastErrorFromNtStatus(status);
            return EXSXS_INVALID_HANDLE_VALUE;
        }
    }
    return context;
}

HANDLE WINAPI ExKernelCreateActCtxW(EXSXS_ACTCTXW *pActCtx)
{
    EXSXS_CREATE_SCRATCH *scratch = (EXSXS_CREATE_SCRATCH *)ExSxsAlloc(sizeof(EXSXS_CREATE_SCRATCH));
    HANDLE context;
    if (scratch == NULL) { SetLastError(EXSXS_ERROR_NOT_ENOUGH_MEMORY); return EXSXS_INVALID_HANDLE_VALUE; }
    context = ExSxsCreateActCtxWith(scratch, pActCtx);
    ExSxsFree(scratch);
    return context;
}

/*===========================================================================
  ExSxsProbeForDllManifest -- the loader's DLL manifest prober: Windows XP's
  kernel32!BasepProbeForDllManifest (5.1.2600.5512), which XP's kernel32 gives
  ntdll in its DllMain (LdrSetDllManifestProber) and XP's loader calls for each
  module it maps. ExNtdll calls it the first time a module's own context is
  asked for (QueryActCtxW's IS_HMODULE / IS_ADDRESS forms,
  modules/exntdll/exntdll_sxsmodule.c).

  As on XP: a module with an RT_MANIFEST resource 2
  (ISOLATIONAWARE_MANIFEST_RESOURCE_ID, any language -- looked up as XP does,
  with ntdll's LdrFindResourceDirectory_U) gets the context CreateActCtxW makes
  from it with ACTCTX_FLAG_RESOURCE_NAME_VALID | ACTCTX_FLAG_HMODULE_VALID,
  lpSource = the module's full path, lpResourceName = 2, hModule = its base.
  Returns STATUS_SUCCESS with *activationContext set; the resource lookup's
  failure when there is no such manifest; STATUS_SXS_CANT_GEN_ACTCTX when the
  context cannot be built (*activationContext is NULL then). The caller's last
  error is kept: the loader's probe is not the caller's API call.
===========================================================================*/
#define EXSXS_RESOURCE_LEVEL_TYPE_AND_NAME  2u
typedef NTSTATUS (WINAPI *EXSXS_PFN_LdrFindResourceDirectory_U)(PVOID dllHandle, const ULONG_PTR *resourcePath,
                                                                ULONG level, PVOID *resourceDirectory);
NTSTATUS WINAPI ExSxsProbeForDllManifest(PVOID dllBase, const WCHAR *fullDllPath, PVOID *activationContext)
{
    static EXSXS_PFN_LdrFindResourceDirectory_U findResourceDirectory;
    const ULONG_PTR manifestPath[3] = { EXSXS_RT_MANIFEST, EXSXS_ISOLATIONAWARE_MANIFEST_RESOURCE_ID, 0 };
    EXSXS_ACTCTXW request;
    PVOID directory = NULL;
    HANDLE context;
    NTSTATUS status;
    DWORD savedError;

    if (activationContext == NULL) return EXSXS_STATUS_INVALID_PARAMETER;
    *activationContext = NULL;
    if (findResourceDirectory == NULL)
        findResourceDirectory = (EXSXS_PFN_LdrFindResourceDirectory_U)ExCoreGetNtRoutine("LdrFindResourceDirectory_U");
    if (findResourceDirectory == NULL) return EXSXS_STATUS_NOT_FOUND;
    status = findResourceDirectory(dllBase, manifestPath, EXSXS_RESOURCE_LEVEL_TYPE_AND_NAME, &directory);
    if (status < 0) return status;                     /* no resource-2 manifest */

    {
        BYTE *requestBytes = (BYTE *)&request;
        SIZE_T i;
        for (i = 0; i < sizeof(request); i++) requestBytes[i] = 0;
    }
    request.cbSize         = sizeof(request);
    request.dwFlags        = EXSXS_ACTCTX_FLAG_RESOURCE_NAME_VALID | EXSXS_ACTCTX_FLAG_HMODULE_VALID;
    request.lpSource       = fullDllPath;
    request.lpResourceName = (LPCWSTR)(ULONG_PTR)EXSXS_ISOLATIONAWARE_MANIFEST_RESOURCE_ID;
    request.hModule        = (HMODULE)dllBase;
    savedError = GetLastError();
    context = ExKernelCreateActCtxW(&request);
    SetLastError(savedError);
    if (context == EXSXS_INVALID_HANDLE_VALUE) return EXSXS_STATUS_SXS_CANT_GEN_ACTCTX;
    *activationContext = context;
    return EXSXS_STATUS_SUCCESS;
}

/*===========================================================================
  CreateActCtxA -- ANSI wrapper: widens the strings through the system code page
  and calls the wide form. Resource ids pass through unchanged.
===========================================================================*/
HANDLE WINAPI ExKernelCreateActCtxA(void *pActCtxA)
{
    typedef struct {
        ULONG   cbSize;
        DWORD   dwFlags;
        LPCSTR  lpSource;
        USHORT  wProcessorArchitecture;
        USHORT  wLangId;
        LPCSTR  lpAssemblyDirectory;
        LPCSTR  lpResourceName;        /* may be MAKEINTRESOURCE */
        LPCSTR  lpApplicationName;
        HMODULE hModule;
    } EXSXS_ACTCTXA;
    typedef struct {
        WCHAR source[EXSXS_PATH_CHARS];
        WCHAR directory[EXSXS_PATH_CHARS];
        WCHAR resource[260];
    } EXSXS_WIDE_STRINGS;
    EXSXS_ACTCTXA *ansi = (EXSXS_ACTCTXA *)pActCtxA;
    EXSXS_ACTCTXW  wide;
    EXSXS_WIDE_STRINGS *strings;
    HANDLE context = EXSXS_INVALID_HANDLE_VALUE;

    if (ansi == NULL || ansi->cbSize < sizeof(EXSXS_ACTCTXA)) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }
    strings = (EXSXS_WIDE_STRINGS *)ExSxsAlloc(sizeof(EXSXS_WIDE_STRINGS));
    if (strings == NULL) { SetLastError(EXSXS_ERROR_NOT_ENOUGH_MEMORY); return EXSXS_INVALID_HANDLE_VALUE; }
    wide.cbSize                 = sizeof(EXSXS_ACTCTXW);
    wide.dwFlags                = ansi->dwFlags;
    wide.wProcessorArchitecture = ansi->wProcessorArchitecture;
    wide.wLangId                = ansi->wLangId;
    wide.hModule                = ansi->hModule;
    wide.lpApplicationName      = NULL;
    wide.lpSource               = NULL;
    wide.lpAssemblyDirectory    = NULL;
    wide.lpResourceName         = (LPCWSTR)ansi->lpResourceName;

    if (ansi->lpSource != NULL) {
        if (ExCoreAnsiToWide(ansi->lpSource, -1, strings->source, EXSXS_PATH_CHARS) <= 0) goto invalid;
        wide.lpSource = strings->source;
    }
    if ((ansi->dwFlags & EXSXS_ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID) && ansi->lpAssemblyDirectory != NULL) {
        if (ExCoreAnsiToWide(ansi->lpAssemblyDirectory, -1, strings->directory, EXSXS_PATH_CHARS) <= 0)
            goto invalid;
        wide.lpAssemblyDirectory = strings->directory;
    }
    if ((ansi->dwFlags & EXSXS_ACTCTX_FLAG_RESOURCE_NAME_VALID) &&
        !EXSXS_IS_INT_RESOURCE(ansi->lpResourceName)) {
        if (ExCoreAnsiToWide(ansi->lpResourceName, -1, strings->resource, 260) <= 0) goto invalid;
        wide.lpResourceName = strings->resource;
    }
    context = ExKernelCreateActCtxW(&wide);
    ExSxsFree(strings);
    return context;

invalid:
    ExSxsFree(strings);
    SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
    return EXSXS_INVALID_HANDLE_VALUE;
}

/*===========================================================================
  Lifetime wrappers. INVALID_HANDLE_VALUE and NULL denote the process-default /
  empty context, which the engine represents as "no object" and ignores.
===========================================================================*/
VOID WINAPI ExKernelAddRefActCtx(HANDLE hActCtx)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (engine != NULL && hActCtx != EXSXS_INVALID_HANDLE_VALUE)
        engine->addRef((PVOID)hActCtx);
}

VOID WINAPI ExKernelReleaseActCtx(HANDLE hActCtx)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (engine != NULL && hActCtx != EXSXS_INVALID_HANDLE_VALUE)
        engine->release((PVOID)hActCtx);
}

/*===========================================================================
  ZombifyActCtx -- mark a context so it can no longer be activated, while any
  existing activations keep working (Windows XP).
===========================================================================*/
BOOL WINAPI ExKernelZombifyActCtx(HANDLE hActCtx)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    return ExSxsStatusToBool(engine->zombify((PVOID)hActCtx));
}

/*===========================================================================
  ActivateActCtx -- push a context onto this thread's activation stack and
  return a cookie identifying the activation (Windows XP). NULL activates the
  process default.
===========================================================================*/
BOOL WINAPI ExKernelActivateActCtx(HANDLE hActCtx, ULONG_PTR *lpCookie)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (hActCtx == EXSXS_INVALID_HANDLE_VALUE) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    return ExSxsStatusToBool(engine->activate(0, (PVOID)hActCtx, lpCookie));
}

/*===========================================================================
  DeactivateActCtx -- pop this thread's activation stack down to and including
  the frame identified by ulCookie (Windows XP). dwFlags bit 0 is the
  force-early-deactivation flag; higher bits are invalid.
===========================================================================*/
BOOL WINAPI ExKernelDeactivateActCtx(DWORD dwFlags, ULONG_PTR ulCookie)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if ((dwFlags & 0xFFFFFFFEu) != 0) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    engine->deactivate(dwFlags, ulCookie);
    return TRUE;
}

/*===========================================================================
  GetCurrentActCtx -- return this thread's active context, reference-counted
  (Windows XP). An empty stack or a frame that activated the default yields NULL.
===========================================================================*/
BOOL WINAPI ExKernelGetCurrentActCtx(HANDLE *lphActCtx)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (lphActCtx == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    return ExSxsStatusToBool(engine->getActive((PVOID *)lphActCtx));
}

/*===========================================================================
  QueryActCtxW -- return information about an activation context (Windows XP,
  kernel32 5.1.2600.5512). The kernel32 flags become ntdll's, as XP maps them:
    QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX (4) -> 1, _ACTCTX_IS_HMODULE (8) -> 2,
    _ACTCTX_IS_ADDRESS (0x10) -> 4 (the older values 1, 2, 3 name the same
    three), QUERY_ACTCTX_FLAG_NO_ADDREF (0x80000000) passes through;
  any other bit, or two forms at once, fails with ERROR_INVALID_PARAMETER, as
  do the argument checks XP makes before it calls ntdll: information class 0
  or above 4, a class above 2 (assembly / file information) without its
  index, a NULL buffer with a nonzero size or with nowhere to report the size
  needed. *pcbWritten is zeroed first.
===========================================================================*/
#define EXSXS_INFO_CLASS_HIGHEST_WITHOUT_INDEX  2u    /* basic and detailed information */
#define EXSXS_INFO_CLASS_HIGHEST                4u    /* assembly and file information  */
#define EXSXS_STATUS_INVALID_PARAMETER_3        ((NTSTATUS)0xC00000F1)
#define EXSXS_STATUS_INVALID_PARAMETER_4        ((NTSTATUS)0xC00000F2)
#define EXSXS_STATUS_INVALID_PARAMETER_5        ((NTSTATUS)0xC00000F3)
BOOL WINAPI ExKernelQueryActCtxW(DWORD dwFlags, HANDLE hActCtx, PVOID pvSubInstance,
                                 ULONG ulInfoClass, PVOID pvBuffer, SIZE_T cbBuffer,
                                 SIZE_T *pcbWritten)
{
    const EXSXS_ENGINE *engine;
    ULONG rtlFlags;

    if (pcbWritten != NULL) *pcbWritten = 0;
    switch (dwFlags & EXSXS_QUERY_FLAG_LEGACY_FORM_MASK) {
    case 1: dwFlags |= EXSXS_QUERY_FLAG_USE_ACTIVE_ACTCTX; break;
    case 2: dwFlags |= EXSXS_QUERY_FLAG_ACTCTX_IS_HMODULE; break;
    case 3: dwFlags |= EXSXS_QUERY_FLAG_ACTCTX_IS_ADDRESS; break;
    default: break;
    }
    if ((dwFlags & ~(EXSXS_QUERY_FLAG_NO_ADDREF | EXSXS_QUERY_FLAG_FORM_MASK |
                     EXSXS_QUERY_FLAG_LEGACY_FORM_MASK)) != 0)
        return ExSxsStatusToBool(EXSXS_STATUS_INVALID_PARAMETER_1);
    if (ulInfoClass == 0 || ulInfoClass > EXSXS_INFO_CLASS_HIGHEST)
        return ExSxsStatusToBool(EXSXS_STATUS_INVALID_PARAMETER_2);
    if (ulInfoClass > EXSXS_INFO_CLASS_HIGHEST_WITHOUT_INDEX && pvSubInstance == NULL)
        return ExSxsStatusToBool(EXSXS_STATUS_INVALID_PARAMETER_3);
    if (pvBuffer == NULL && cbBuffer != 0)
        return ExSxsStatusToBool(EXSXS_STATUS_INVALID_PARAMETER_4);
    if (pvBuffer == NULL && pcbWritten == NULL)
        return ExSxsStatusToBool(EXSXS_STATUS_INVALID_PARAMETER_5);
    switch (dwFlags & EXSXS_QUERY_FLAG_FORM_MASK) {
    case 0:                                   rtlFlags = 0; break;
    case EXSXS_QUERY_FLAG_USE_ACTIVE_ACTCTX:  rtlFlags = EXSXS_RTL_QUERY_FLAG_USE_ACTIVE; break;
    case EXSXS_QUERY_FLAG_ACTCTX_IS_HMODULE:  rtlFlags = EXSXS_RTL_QUERY_FLAG_IS_HMODULE; break;
    case EXSXS_QUERY_FLAG_ACTCTX_IS_ADDRESS:  rtlFlags = EXSXS_RTL_QUERY_FLAG_IS_ADDRESS; break;
    default: return ExSxsStatusToBool(EXSXS_STATUS_INVALID_PARAMETER_1);
    }
    if (dwFlags & EXSXS_QUERY_FLAG_NO_ADDREF) rtlFlags |= EXSXS_RTL_QUERY_FLAG_NO_ADDREF;

    engine = ExSxsEngine();
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    ExSxsEnsureProcessDefaultContext();
    return ExSxsStatusToBool(engine->query(rtlFlags, (PVOID)hActCtx, pvSubInstance,
                                           ulInfoClass, pvBuffer, cbBuffer, pcbWritten));
}

/*===========================================================================
  FindActCtxSectionString / FindActCtxSectionGuid -- look a key up in a section
  of the active activation context (Windows XP). The kernel32 forms take a wide
  or ANSI string / a binary GUID and pass through to the ntdll finder, which
  walks the active context, the process default and the system default.

  The system default is built on the first lookup that misses without it: when
  it was not settled before the lookup began, a miss builds it and the lookup is
  made once more, so the answer is always the one the full XP walk gives.
===========================================================================*/
BOOL WINAPI ExKernelFindActCtxSectionStringW(DWORD dwFlags, const void *lpExtGuid,
                                             ULONG ulSectionId, LPCWSTR lpStringToFind,
                                             PVOID returnedData)
{
    const EXSXS_ENGINE   *engine = ExSxsEngine();
    EXSXS_UNICODE_STRING  key;
    SIZE_T                length;
    BOOL                  systemDefaultSettled;
    NTSTATUS              status;

    if (lpStringToFind == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    ExSxsEnsureProcessDefaultContext();

    length = ExSxsWcsLen(lpStringToFind);
    key.Length        = (USHORT)(length * sizeof(WCHAR));
    key.MaximumLength = (USHORT)((length + 1) * sizeof(WCHAR));
    key.Buffer        = (WCHAR *)lpStringToFind;
    systemDefaultSettled = ExSxsSystemDefaultSettled();
    status = engine->findString(dwFlags, lpExtGuid, ulSectionId, &key, returnedData);
    if (status == EXSXS_STATUS_SXS_KEY_NOT_FOUND && !systemDefaultSettled) {
        ExSxsEnsureSystemDefaultContext();
        status = engine->findString(dwFlags, lpExtGuid, ulSectionId, &key, returnedData);
    }
    return ExSxsStatusToBool(status);
}

BOOL WINAPI ExKernelFindActCtxSectionStringA(DWORD dwFlags, const void *lpExtGuid,
                                             ULONG ulSectionId, LPCSTR lpStringToFind,
                                             PVOID returnedData)
{
    WCHAR wide[EXSXS_PATH_CHARS];
    if (lpStringToFind == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ExCoreAnsiToWide(lpStringToFind, -1, wide, EXSXS_PATH_CHARS) <= 0) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return ExKernelFindActCtxSectionStringW(dwFlags, lpExtGuid, ulSectionId, wide, returnedData);
}

BOOL WINAPI ExKernelFindActCtxSectionGuid(DWORD dwFlags, const void *lpExtGuid,
                                          ULONG ulSectionId, const void *lpGuidToFind,
                                          PVOID returnedData)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    BOOL systemDefaultSettled;
    NTSTATUS status;
    if (lpGuidToFind == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    ExSxsEnsureProcessDefaultContext();
    systemDefaultSettled = ExSxsSystemDefaultSettled();
    status = engine->findGuid(dwFlags, lpExtGuid, ulSectionId, lpGuidToFind, returnedData);
    if (status == EXSXS_STATUS_SXS_KEY_NOT_FOUND && !systemDefaultSettled) {
        ExSxsEnsureSystemDefaultContext();
        status = engine->findGuid(dwFlags, lpExtGuid, ulSectionId, lpGuidToFind, returnedData);
    }
    return ExSxsStatusToBool(status);
}
