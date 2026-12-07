/*===========================================================================
  exsxs.c -- kernel32 Side-by-Side (SxS) activation-context entry points for
             ExWrapper (the Act* family).

  Windows XP introduced "activation contexts": an application supplies a
  manifest (an XML document) describing the assemblies, redirected DLLs, COM
  classes and window classes it depends on, creates an activation context from
  it with CreateActCtx, pushes it onto a per-thread stack with ActivateActCtx,
  and the system then resolves those names against the active context. Windows
  2000 has none of this.

  As on Windows XP, the engine lives one layer down, in ntdll: the
  Rtl*ActivationContext family (ExWrapper: exntdll_sxs.c) owns the context
  object, the per-thread activation stack and the section lookups. This file is
  the kernel32 layer: it compiles a manifest into activation-context data and
  then delegates every lifetime, activation, query and find operation to that
  single ntdll engine -- so the kernel32 Act* API and the ntdll Rtl* API share
  one object model and one activation stack, exactly as they do on XP.

  Scope note for future developers: this implements the activation-context API
  surface and its data model faithfully (create / activate / deactivate / query
  / find-section). What it deliberately does NOT do is reach into the Windows
  2000 image loader and COM runtime so that LoadLibrary and CoCreateInstance
  transparently honour the active context -- that loader/COM integration is a
  separate, deeper layer. Everything here is a real implementation of its own
  layer; there are no stubs.

  This file is compiled into ExKernel.dll alongside exkernel.c. The kernel32
  activation-context entry points are published from exkernel.def.
===========================================================================*/
#include "excore.h"
#include "exsxs.h"

/*---------------------------------------------------------------------------
  Windows 2000 primitives this layer builds on (all present on original W2K).
---------------------------------------------------------------------------*/
__declspec(dllimport) PVOID   WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(PVOID heap, DWORD flags, PVOID mem);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD err);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR name, DWORD access, DWORD share,
                                                 PVOID sa, DWORD disp, DWORD flags, HANDLE tmpl);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE h, PVOID buf, DWORD n, PDWORD read, PVOID ov);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE h, PDWORD hi);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE h);
__declspec(dllimport) HANDLE  WINAPI FindResourceW(HMODULE mod, LPCWSTR name, LPCWSTR type);
__declspec(dllimport) HANDLE  WINAPI LoadResource(HMODULE mod, HANDLE res);
__declspec(dllimport) PVOID   WINAPI LockResource(HANDLE resData);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HMODULE mod, HANDLE res);
__declspec(dllimport) INT     WINAPI MultiByteToWideChar(UINT cp, DWORD flags, LPCSTR mb,
                                                          INT mbc, LPWSTR wc, INT wcc);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE mod, LPCSTR name);

/*---------------------------------------------------------------------------
  Constants: ACTCTX flags, resource type and error codes (SDK values).
---------------------------------------------------------------------------*/
#define EXSXS_ACTCTX_FLAG_PROCESSOR_ARCHITECTURE_VALID  0x001
#define EXSXS_ACTCTX_FLAG_LANGID_VALID                  0x002
#define EXSXS_ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID      0x004
#define EXSXS_ACTCTX_FLAG_RESOURCE_NAME_VALID           0x008
#define EXSXS_ACTCTX_FLAG_SET_PROCESS_DEFAULT           0x010
#define EXSXS_ACTCTX_FLAG_APPLICATION_NAME_VALID        0x020
#define EXSXS_ACTCTX_FLAG_HMODULE_VALID                 0x080
#define EXSXS_ACTCTX_FLAG_ALL                           0x0BF

#define EXSXS_RT_MANIFEST                24     /* MAKEINTRESOURCE(24) */

#define EXSXS_ERROR_INVALID_PARAMETER    87
#define EXSXS_ERROR_NOT_ENOUGH_MEMORY    8
#define EXSXS_ERROR_RESOURCE_DATA_NOT_FOUND 1812
#define EXSXS_ERROR_SXS_CANT_GEN_ACTCTX  14001  /* malformed manifest */
#define EXSXS_ERROR_INSUFFICIENT_BUFFER  122

#define EXSXS_INVALID_HANDLE_VALUE       ((HANDLE)(LONG_PTR)-1)
#define EXSXS_CP_UTF8                    65001

/*===========================================================================
  Small freestanding string helpers (no CRT).
===========================================================================*/
static SIZE_T ExSxsWcsLen(const WCHAR *s)
{
    SIZE_T n = 0;
    if (s) while (s[n]) n++;
    return n;
}
static void *ExSxsAlloc(SIZE_T bytes)
{
    return HeapAlloc(GetProcessHeap(), 0, bytes ? bytes : 1);
}
static void ExSxsFree(void *p)
{
    if (p) HeapFree(GetProcessHeap(), 0, p);
}
/* Duplicate 'count' wide chars into a fresh NUL-terminated buffer. */
static WCHAR *ExSxsWcsDupN(const WCHAR *s, SIZE_T count)
{
    WCHAR *out = (WCHAR *)ExSxsAlloc((count + 1) * sizeof(WCHAR));
    SIZE_T i;
    if (out == NULL) return NULL;
    for (i = 0; i < count; i++) out[i] = s[i];
    out[count] = 0;
    return out;
}
static int ExSxsIsSpace(WCHAR c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/*===========================================================================
  Delegation to the ntdll activation-context engine (ExNtdll, exntdll_sxs.c).

  The Rtl*ActivationContext routines are resolved once from ExNtdll.dll. The
  kernel32 Act* entry points below are thin wrappers over them, so kernel32 and
  ntdll share one engine -- the XP architecture.
===========================================================================*/
typedef struct {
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
    int                                             state;   /* 0 unknown, 1 ok, -1 failed */
} EXSXS_ENGINE;

static EXSXS_ENGINE g_engine;

static const EXSXS_ENGINE *ExSxsEngine(void)
{
    if (g_engine.state == 0) {
        static const WCHAR exNtdll[] =
            { 'E','x','N','t','d','l','l','.','d','l','l', 0 };
        HMODULE m = GetModuleHandleW(exNtdll);
        if (m == NULL) m = LoadLibraryW(exNtdll);
        if (m != NULL) {
            g_engine.create     = (EXSXS_PFN_RtlCreateActivationContext)           GetProcAddress(m, "RtlCreateActivationContext");
            g_engine.addRef     = (EXSXS_PFN_RtlAddRefActivationContext)           GetProcAddress(m, "RtlAddRefActivationContext");
            g_engine.release    = (EXSXS_PFN_RtlReleaseActivationContext)          GetProcAddress(m, "RtlReleaseActivationContext");
            g_engine.zombify    = (EXSXS_PFN_RtlZombifyActivationContext)          GetProcAddress(m, "RtlZombifyActivationContext");
            g_engine.activate   = (EXSXS_PFN_RtlActivateActivationContext)         GetProcAddress(m, "RtlActivateActivationContext");
            g_engine.deactivate = (EXSXS_PFN_RtlDeactivateActivationContext)       GetProcAddress(m, "RtlDeactivateActivationContext");
            g_engine.getActive  = (EXSXS_PFN_RtlGetActiveActivationContext)        GetProcAddress(m, "RtlGetActiveActivationContext");
            g_engine.query      = (EXSXS_PFN_RtlQueryInformationActivationContext) GetProcAddress(m, "RtlQueryInformationActivationContext");
            g_engine.findString = (EXSXS_PFN_RtlFindActivationContextSectionString)GetProcAddress(m, "RtlFindActivationContextSectionString");
            g_engine.findGuid   = (EXSXS_PFN_RtlFindActivationContextSectionGuid)  GetProcAddress(m, "RtlFindActivationContextSectionGuid");
            g_engine.state = (g_engine.create && g_engine.activate) ? 1 : -1;
        } else {
            g_engine.state = -1;
        }
    }
    return (g_engine.state == 1) ? &g_engine : NULL;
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
  Manifest XML parsing.

  SxS manifests are small, well-formed XML documents. This is a focused,
  forward-only parser -- not a general XML engine -- that recognises exactly the
  constructs an activation context is built from:

      <assemblyIdentity name="..." .../>   -> the context's assembly name
      <file name="..." ...>...</file>      -> a DLL-redirection entry per file
      <windowClass ...>name</windowClass>  -> a window-class entry
      <comClass clsid="..." ...>           -> a COM-server (CLSID) entry

  It tolerates the XML prolog (<?xml ...?>), comments (<!-- ... -->), arbitrary
  whitespace, both ' and " attribute quoting, and self-closing or paired tags.
  Anything it does not recognise is skipped, so richer manifests still parse for
  the parts this runtime models. The parser fills an EXSXS_ACTCTX_DATA (the
  compiled-manifest content); RtlCreateActivationContext then wraps it.
===========================================================================*/

/* Forward declaration: name comparison helper, defined after the parser. */
static int ExSxsNameEq(const WCHAR *name, const char *lit, SIZE_T nlen);

/* Parser cursor over a NUL-terminated wide manifest. */
typedef struct {
    const WCHAR *p;        /* current position */
    const WCHAR *end;      /* one past the last char */
} EXSXS_XML;

/* True if the text at the cursor begins with the given ASCII literal. */
static int ExSxsStartsWith(EXSXS_XML *x, const char *lit)
{
    const WCHAR *q = x->p;
    while (*lit) {
        if (q >= x->end || *q != (WCHAR)(unsigned char)*lit) return 0;
        q++; lit++;
    }
    return 1;
}

/* Append a new entry to the content. Takes ownership of 'key'/'value' (which
   are freed on failure). Returns FALSE only on allocation failure. */
static BOOL ExSxsAddEntry(EXSXS_ACTCTX_DATA *data, ULONG sectionId, WCHAR *key, WCHAR *value)
{
    EXSXS_ENTRY *e = (EXSXS_ENTRY *)ExSxsAlloc(sizeof(EXSXS_ENTRY));
    if (e == NULL) { ExSxsFree(key); ExSxsFree(value); return FALSE; }
    e->next      = data->entries;
    e->sectionId = sectionId;
    e->key       = key;
    e->value     = value;
    data->entries = e;
    return TRUE;
}

/* Read the value of attribute 'attrName' from within the current start-tag that
   begins at 'tagStart' (just past the element name) and ends at 'tagEnd'. Does
   not advance the main cursor. Returns a freshly allocated copy, or NULL. */
static WCHAR *ExSxsReadAttr(const WCHAR *tagStart, const WCHAR *tagEnd, const char *attrName)
{
    const WCHAR *p = tagStart;
    SIZE_T nameLen = 0;
    while (attrName[nameLen]) nameLen++;

    while (p < tagEnd) {
        /* find an identifier start */
        if (!ExSxsIsSpace(*p)) { p++; continue; }
        while (p < tagEnd && ExSxsIsSpace(*p)) p++;
        /* compare attribute name */
        {
            SIZE_T i = 0;
            const WCHAR *q = p;
            while (i < nameLen && q < tagEnd &&
                   *q == (WCHAR)(unsigned char)attrName[i]) { q++; i++; }
            if (i == nameLen) {
                /* must be followed by optional space then '=' */
                const WCHAR *r = q;
                while (r < tagEnd && ExSxsIsSpace(*r)) r++;
                if (r < tagEnd && *r == '=') {
                    WCHAR quote;
                    const WCHAR *valStart;
                    r++;
                    while (r < tagEnd && ExSxsIsSpace(*r)) r++;
                    if (r >= tagEnd || (*r != '"' && *r != '\'')) return NULL;
                    quote = *r++;
                    valStart = r;
                    while (r < tagEnd && *r != quote) r++;
                    return ExSxsWcsDupN(valStart, (SIZE_T)(r - valStart));
                }
            }
            p = q;    /* advance past this identifier */
        }
    }
    return NULL;
}

/* Parse the whole manifest into 'data'. Returns TRUE on a usable parse (a valid
   <assembly> root was seen); FALSE on a malformed document. */
static BOOL ExSxsParseManifest(EXSXS_ACTCTX_DATA *data, const WCHAR *text, SIZE_T len)
{
    EXSXS_XML x;
    int sawAssembly = 0;
    x.p = text;
    x.end = text + len;

    while (x.p < x.end) {
        if (*x.p != '<') { x.p++; continue; }

        /* Prolog <?xml ... ?> */
        if (ExSxsStartsWith(&x, "<?")) {
            while (x.p < x.end && *x.p != '>') x.p++;
            if (x.p < x.end) x.p++;
            continue;
        }
        /* Comment <!-- ... --> (and other <! ... >) */
        if (ExSxsStartsWith(&x, "<!--")) {
            x.p += 4;
            while (x.p + 2 < x.end &&
                   !(x.p[0] == '-' && x.p[1] == '-' && x.p[2] == '>')) x.p++;
            x.p = (x.p + 3 <= x.end) ? x.p + 3 : x.end;
            continue;
        }
        if (ExSxsStartsWith(&x, "<!")) {
            while (x.p < x.end && *x.p != '>') x.p++;
            if (x.p < x.end) x.p++;
            continue;
        }
        /* End tag </...> */
        if (ExSxsStartsWith(&x, "</")) {
            while (x.p < x.end && *x.p != '>') x.p++;
            if (x.p < x.end) x.p++;
            continue;
        }

        /* A start tag. Capture the element name and the attribute region. */
        {
            const WCHAR *nameStart, *nameEnd, *tagEnd;
            x.p++;                                  /* past '<' */
            nameStart = x.p;
            while (x.p < x.end && !ExSxsIsSpace(*x.p) &&
                   *x.p != '>' && *x.p != '/') x.p++;
            nameEnd = x.p;
            /* attribute region runs to the closing '>' */
            {
                const WCHAR *attrStart = x.p;
                while (x.p < x.end && *x.p != '>') x.p++;
                tagEnd = x.p;                       /* at '>' or end */
                if (x.p < x.end) x.p++;             /* step past '>' */

                /* Dispatch on element name. */
                {
                    SIZE_T nlen = (SIZE_T)(nameEnd - nameStart);
                    #define EXSXS_NAME_IS(lit) \
                        (nlen == (sizeof(lit) - 1) && ExSxsNameEq(nameStart, lit, nlen))
                    if (EXSXS_NAME_IS("assembly")) {
                        sawAssembly = 1;
                    } else if (EXSXS_NAME_IS("assemblyIdentity")) {
                        if (data->assemblyName == NULL)
                            data->assemblyName = ExSxsReadAttr(attrStart, tagEnd, "name");
                    } else if (EXSXS_NAME_IS("file")) {
                        WCHAR *fn = ExSxsReadAttr(attrStart, tagEnd, "name");
                        if (fn) {
                            if (!ExSxsAddEntry(data, EXSXS_SECTION_DLL_REDIRECTION, fn, NULL))
                                return FALSE;
                        }
                    } else if (EXSXS_NAME_IS("windowClass")) {
                        /* window class name is the element's text content */
                        const WCHAR *cs = x.p, *ce;
                        while (x.p < x.end && *x.p != '<') x.p++;
                        ce = x.p;
                        /* trim surrounding whitespace */
                        while (cs < ce && ExSxsIsSpace(*cs)) cs++;
                        while (ce > cs && ExSxsIsSpace(ce[-1])) ce--;
                        if (ce > cs) {
                            WCHAR *wc = ExSxsWcsDupN(cs, (SIZE_T)(ce - cs));
                            if (wc && !ExSxsAddEntry(data,
                                    EXSXS_SECTION_WINDOW_CLASS_REDIRECTION, wc, NULL))
                                return FALSE;
                        }
                    } else if (EXSXS_NAME_IS("comClass")) {
                        WCHAR *clsid = ExSxsReadAttr(attrStart, tagEnd, "clsid");
                        if (clsid) {
                            if (!ExSxsAddEntry(data, EXSXS_SECTION_COM_SERVER_REDIRECTION,
                                               clsid, NULL))
                                return FALSE;
                        }
                    }
                    #undef EXSXS_NAME_IS
                }
            }
        }
    }
    return sawAssembly;
}

/* Case-sensitive compare of an element name (not NUL-terminated) with an ASCII
   literal of exactly 'nlen' chars. */
static int ExSxsNameEq(const WCHAR *name, const char *lit, SIZE_T nlen)
{
    SIZE_T i;
    for (i = 0; i < nlen; i++)
        if (name[i] != (WCHAR)(unsigned char)lit[i]) return 0;
    return 1;
}

/*===========================================================================
  Context creation: manifest -> content -> object (via the ntdll engine).
===========================================================================*/

/* Free a partially-built content block (used only on the parse-failure path,
   before the object has adopted it). */
static void ExSxsFreeData(EXSXS_ACTCTX_DATA *data)
{
    EXSXS_ENTRY *e;
    if (data == NULL) return;
    e = data->entries;
    while (e) {
        EXSXS_ENTRY *next = e->next;
        ExSxsFree(e->key);
        ExSxsFree(e->value);
        ExSxsFree(e);
        e = next;
    }
    ExSxsFree(data->assemblyName);
    ExSxsFree(data);
}

/* Build a context handle from an in-memory manifest (wide text). Returns the
   handle, or NULL (with last error set) on failure. */
static HANDLE ExSxsCreateFromWideManifest(const WCHAR *text, SIZE_T len)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    EXSXS_ACTCTX_DATA  *data;
    PVOID               handle = NULL;
    NTSTATUS            status;

    if (engine == NULL) { SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX); return NULL; }

    data = (EXSXS_ACTCTX_DATA *)ExSxsAlloc(sizeof(EXSXS_ACTCTX_DATA));
    if (data == NULL) { SetLastError(EXSXS_ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    data->assemblyName = NULL;
    data->entries      = NULL;

    if (!ExSxsParseManifest(data, text, len)) {
        ExSxsFreeData(data);
        SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX);
        return NULL;
    }

    /* The engine adopts 'data' on success; on failure we still own it. */
    status = engine->create(0, data, 0, NULL, NULL, &handle);
    if (status < 0 || handle == NULL) {
        ExSxsFreeData(data);
        ExCoreSetLastErrorFromNtStatus(status < 0 ? status : (NTSTATUS)0xC0000017);
        return NULL;
    }
    return (HANDLE)handle;
}

/* Convert raw manifest bytes (UTF-8 / ASCII, optionally with a BOM) to wide and
   build a context. Frees nothing of the caller's. */
static HANDLE ExSxsCreateFromBytes(const BYTE *bytes, DWORD size)
{
    const BYTE *data = bytes;
    DWORD       count = size;
    WCHAR      *wide;
    INT         wlen;
    HANDLE      ctx;

    /* Skip a UTF-8 BOM if present. */
    if (count >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
        data += 3; count -= 3;
    }
    if (count == 0) { SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX); return NULL; }

    wlen = MultiByteToWideChar(EXSXS_CP_UTF8, 0, (LPCSTR)data, (INT)count, NULL, 0);
    if (wlen <= 0) { SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX); return NULL; }
    wide = (WCHAR *)ExSxsAlloc(((SIZE_T)wlen + 1) * sizeof(WCHAR));
    if (wide == NULL) { SetLastError(EXSXS_ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    MultiByteToWideChar(EXSXS_CP_UTF8, 0, (LPCSTR)data, (INT)count, wide, wlen);
    wide[wlen] = 0;

    ctx = ExSxsCreateFromWideManifest(wide, (SIZE_T)wlen);
    ExSxsFree(wide);
    return ctx;
}

/* Load a manifest from a module resource into a context. */
static HANDLE ExSxsCreateFromResource(HMODULE mod, LPCWSTR resName)
{
    HANDLE res, resData;
    DWORD  size;
    PVOID  bytes;
    res = FindResourceW(mod, resName, (LPCWSTR)(ULONG_PTR)EXSXS_RT_MANIFEST);
    if (res == NULL) { SetLastError(EXSXS_ERROR_RESOURCE_DATA_NOT_FOUND); return NULL; }
    size    = SizeofResource(mod, res);
    resData = LoadResource(mod, res);
    bytes   = resData ? LockResource(resData) : NULL;
    if (bytes == NULL || size == 0) {
        SetLastError(EXSXS_ERROR_RESOURCE_DATA_NOT_FOUND);
        return NULL;
    }
    return ExSxsCreateFromBytes((const BYTE *)bytes, size);
}

/* Load a manifest from a file into a context. */
static HANDLE ExSxsCreateFromFile(LPCWSTR path)
{
    HANDLE h;
    DWORD  size, got = 0;
    BYTE  *buf;
    HANDLE ctx;

    h = CreateFileW(path, 0x80000000 /*GENERIC_READ*/, 1 /*FILE_SHARE_READ*/,
                    NULL, 3 /*OPEN_EXISTING*/, 0x80 /*FILE_ATTRIBUTE_NORMAL*/, NULL);
    if (h == EXSXS_INVALID_HANDLE_VALUE) return NULL;   /* last error already set */
    size = GetFileSize(h, NULL);
    if (size == 0xFFFFFFFFu || size == 0) {
        CloseHandle(h);
        SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX);
        return NULL;
    }
    buf = (BYTE *)ExSxsAlloc(size);
    if (buf == NULL) { CloseHandle(h); SetLastError(EXSXS_ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!ReadFile(h, buf, size, &got, NULL) || got != size) {
        CloseHandle(h); ExSxsFree(buf);
        SetLastError(EXSXS_ERROR_SXS_CANT_GEN_ACTCTX);
        return NULL;
    }
    CloseHandle(h);
    ctx = ExSxsCreateFromBytes(buf, size);
    ExSxsFree(buf);
    return ctx;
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

/*===========================================================================
  CreateActCtxW -- create an activation context from an ACTCTXW (Windows XP).
  Returns a context handle, or INVALID_HANDLE_VALUE (with last error set).
===========================================================================*/
HANDLE WINAPI ExKernelCreateActCtxW(EXSXS_ACTCTXW *pActCtx)
{
    HANDLE ctx;

    if (pActCtx == NULL || pActCtx->cbSize < sizeof(EXSXS_ACTCTXW) ||
        (pActCtx->dwFlags & ~EXSXS_ACTCTX_FLAG_ALL) != 0) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }

    if ((pActCtx->dwFlags & EXSXS_ACTCTX_FLAG_HMODULE_VALID) &&
        (pActCtx->dwFlags & EXSXS_ACTCTX_FLAG_RESOURCE_NAME_VALID)) {
        ctx = ExSxsCreateFromResource(pActCtx->hModule, pActCtx->lpResourceName);
    } else if (pActCtx->lpSource != NULL) {
        ctx = ExSxsCreateFromFile(pActCtx->lpSource);
    } else {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }

    return ctx ? ctx : EXSXS_INVALID_HANDLE_VALUE;
}

/*===========================================================================
  CreateActCtxA -- ANSI wrapper. Widens the source string through the system
  code page and calls the Wide form.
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
    EXSXS_ACTCTXA *a = (EXSXS_ACTCTXA *)pActCtxA;
    EXSXS_ACTCTXW  w;
    WCHAR sourceW[520];
    HANDLE ctx;

    if (a == NULL || a->cbSize < sizeof(EXSXS_ACTCTXA)) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }

    w.cbSize  = sizeof(EXSXS_ACTCTXW);
    w.dwFlags = a->dwFlags;
    w.wProcessorArchitecture = a->wProcessorArchitecture;
    w.wLangId = a->wLangId;
    w.lpAssemblyDirectory = NULL;
    w.lpApplicationName   = NULL;
    w.hModule = a->hModule;
    w.lpSource = NULL;
    w.lpResourceName = (LPCWSTR)a->lpResourceName;   /* resource ids pass through */

    if ((a->dwFlags & EXSXS_ACTCTX_FLAG_HMODULE_VALID) &&
        (a->dwFlags & EXSXS_ACTCTX_FLAG_RESOURCE_NAME_VALID)) {
        ctx = ExSxsCreateFromResource(a->hModule, (LPCWSTR)a->lpResourceName);
        return ctx ? ctx : EXSXS_INVALID_HANDLE_VALUE;
    }
    if (a->lpSource == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }
    if (ExCoreAnsiToWide(a->lpSource, -1, sourceW,
                         (INT)(sizeof(sourceW) / sizeof(sourceW[0]))) <= 0) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return EXSXS_INVALID_HANDLE_VALUE;
    }
    w.lpSource = sourceW;
    return ExKernelCreateActCtxW(&w);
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
  return a cookie identifying the activation (Windows XP).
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
  (Windows XP). An empty stack or an empty top frame yields NULL.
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
  QueryActCtxW -- return information about an activation context (Windows XP).
===========================================================================*/
BOOL WINAPI ExKernelQueryActCtxW(DWORD dwFlags, HANDLE hActCtx, PVOID pvSubInstance,
                                 ULONG ulInfoClass, PVOID pvBuffer, SIZE_T cbBuffer,
                                 SIZE_T *pcbWritten)
{
    const EXSXS_ENGINE *engine = ExSxsEngine();
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    return ExSxsStatusToBool(engine->query(dwFlags, (PVOID)hActCtx, pvSubInstance,
                                           ulInfoClass, pvBuffer, cbBuffer, pcbWritten));
}

/*===========================================================================
  FindActCtxSectionString / FindActCtxSectionGuid -- look a key up in a section
  of the active activation context (Windows XP). The kernel32 forms take a wide
  or ANSI string / a binary GUID and pass through to the ntdll finder.
===========================================================================*/
BOOL WINAPI ExKernelFindActCtxSectionStringW(DWORD dwFlags, const void *lpExtGuid,
                                             ULONG ulSectionId, LPCWSTR lpStringToFind,
                                             PVOID returnedData)
{
    const EXSXS_ENGINE   *engine = ExSxsEngine();
    EXSXS_UNICODE_STRING  key;
    SIZE_T                len;

    if (lpStringToFind == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }

    len = ExSxsWcsLen(lpStringToFind);
    key.Length        = (USHORT)(len * sizeof(WCHAR));
    key.MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    key.Buffer        = (WCHAR *)lpStringToFind;
    return ExSxsStatusToBool(engine->findString(dwFlags, lpExtGuid, ulSectionId,
                                                &key, returnedData));
}

BOOL WINAPI ExKernelFindActCtxSectionStringA(DWORD dwFlags, const void *lpExtGuid,
                                             ULONG ulSectionId, LPCSTR lpStringToFind,
                                             PVOID returnedData)
{
    WCHAR wide[520];
    if (lpStringToFind == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ExCoreAnsiToWide(lpStringToFind, -1, wide,
                         (INT)(sizeof(wide) / sizeof(wide[0]))) <= 0) {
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
    if (lpGuidToFind == NULL) {
        SetLastError(EXSXS_ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (engine == NULL) { SetLastError(EXSXS_ERROR_INVALID_PARAMETER); return FALSE; }
    return ExSxsStatusToBool(engine->findGuid(dwFlags, lpExtGuid, ulSectionId,
                                              lpGuidToFind, returnedData));
}
