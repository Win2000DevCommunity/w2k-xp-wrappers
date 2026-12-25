/*============================================================================
 * exntdll_sxs.c -- the ntdll Side-by-Side activation-context engine for
 *                  Windows 2000 (the Rtl*ActivationContext family).
 *
 * Windows XP's ntdll owns the activation-context subsystem and publishes it as
 * the Rtl*ActivationContext routines; kernel32's CreateActCtx / ActivateActCtx /
 * ... are thin wrappers over them. Windows 2000's ntdll has none of it. This
 * module is the genuine engine for Windows 2000, at the same (ntdll) layer XP
 * puts it, so that:
 *   - direct Rtl*ActivationContext callers work, and
 *   - ExKernel's kernel32 Act* entry points (exsxs.c) are, as on XP, thin
 *     wrappers that delegate here -- giving one activation-context object model
 *     and one per-thread activation stack shared by both layers.
 *
 * The object and frame layouts match XP's (see exsxs.h), confirmed by RE of
 * ntdll's RtlCreateActivationContext / Add-Ref / Release / Zombify / Activate /
 * Deactivate / GetActive / IsActive. The per-thread activation stack is held in
 * a lazily-allocated TLS slot rather than a fixed TEB field, because the Windows
 * 2000 TEB has no activation-stack pointer at XP's offset; the behaviour is
 * identical and the W2K TEB is left untouched.
 *
 * The compiled manifest is modelled as a parsed entry list (ExWrapper's
 * activation-context data) rather than XP's byte-exact binary blob; the query
 * and find-section routines read that model and return the documented results.
 *============================================================================*/
#include "excore.h"
#include "exsxs.h"

/*---------------------------------------------------------------------------
  Primitives this engine builds on. They resolve to the real Windows 2000
  kernel32.dll (always present), which this user-mode DLL may import; the
  process heap and TLS are the natural homes for the object store and the
  per-thread activation stack.
---------------------------------------------------------------------------*/
__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID heap, DWORD flags, PVOID mem);
__declspec(dllimport) DWORD WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL  WINAPI TlsFree(DWORD index);
__declspec(dllimport) PVOID WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL  WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(LONG *dst, LONG ex, LONG cmp);
__declspec(dllimport) LONG  WINAPI InterlockedIncrement(LONG *addend);
__declspec(dllimport) LONG  WINAPI InterlockedDecrement(LONG *addend);
__declspec(dllimport) DWORD WINAPI GetCurrentThreadId(void);

#define EXSXS_TLS_INVALID   0xFFFFFFFFu

/*===========================================================================
  Small freestanding helpers (no CRT).
===========================================================================*/
static void *ExSxsAlloc(SIZE_T bytes)
{
    return HeapAlloc(GetProcessHeap(), 0, bytes ? bytes : 1);
}
static void ExSxsFree(void *p)
{
    if (p) HeapFree(GetProcessHeap(), 0, p);
}
static SIZE_T ExSxsWcsLen(const WCHAR *s)
{
    SIZE_T n = 0;
    if (s) while (s[n]) n++;
    return n;
}
/* ASCII-fold a single UTF-16 unit (SxS keys compare ordinal-case-insensitively). */
static WCHAR ExSxsLower(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c;
}
static int ExSxsWcsICmp(const WCHAR *a, const WCHAR *b)
{
    for (;;) {
        WCHAR ca = ExSxsLower(*a++), cb = ExSxsLower(*b++);
        if (ca != cb) return (ca < cb) ? -1 : 1;
        if (ca == 0)  return 0;
    }
}

/*===========================================================================
  Handle validation.

  A valid context handle is a non-NULL heap pointer that is not one of the
  reserved pseudo-handle values near -1 (the test ((h-1)|7)==0xFFFFFFFF, taken
  verbatim from XP's ntdll, rejects INVALID_HANDLE_VALUE and its neighbours
  without dereferencing them) and that carries this engine's magic tag.
===========================================================================*/
static int ExSxsIsRealContext(PVOID handle)
{
    ULONG_PTR v = (ULONG_PTR)handle;
    if (v == 0)
        return 0;
    if ((((v - 1u) | 7u) & 0xFFFFFFFFu) == 0xFFFFFFFFu)
        return 0;
    return ((EXSXS_ACTCTX *)handle)->magic == EXSXS_MAGIC;
}

/*===========================================================================
  Object lifetime: destroy, AddRef, Release, Create, Zombify.
===========================================================================*/

/* Free a context object and everything it owns. */
static void ExSxsDestroyContext(EXSXS_ACTCTX *ctx)
{
    if (ctx->data != NULL) {
        EXSXS_ENTRY *e = ctx->data->entries;
        while (e != NULL) {
            EXSXS_ENTRY *next = e->next;
            ExSxsFree(e->key);
            ExSxsFree(e->value);
            ExSxsFree(e->sectionData);
            ExSxsFree(e);
            e = next;
        }
        ExSxsFree(ctx->data->assemblyName);
        ExSxsFree(ctx->data);
    }
    ctx->magic = 0;                       /* poison so a stale handle is rejected */
    ExSxsFree(ctx);
}

/* Invoke the context's notification routine, if any, for the given reason. */
static void ExSxsNotify(EXSXS_ACTCTX *ctx, ULONG reason)
{
    if (ctx->notifyRoutine != NULL) {
        BOOL disable = FALSE;
        ctx->notifyRoutine(reason, ctx, ctx->data, ctx->notifyContext, NULL, &disable);
    }
}

void WINAPI ExNtdllRtlAddRefActivationContext(PVOID handle)
{
    if (ExSxsIsRealContext(handle)) {
        EXSXS_ACTCTX *ctx = (EXSXS_ACTCTX *)handle;
        if (ctx->refCount != -1)          /* -1 marks a permanent context */
            InterlockedIncrement(&ctx->refCount);
    }
}

void WINAPI ExNtdllRtlReleaseActivationContext(PVOID handle)
{
    if (ExSxsIsRealContext(handle)) {
        EXSXS_ACTCTX *ctx = (EXSXS_ACTCTX *)handle;
        if (ctx->refCount == -1)
            return;                       /* permanent context: never freed */
        if (InterlockedDecrement(&ctx->refCount) == 0) {
            ExSxsNotify(ctx, EXSXS_NOTIFY_DESTROY);
            ExSxsDestroyContext(ctx);
        }
    }
}

/*
 * RtlCreateActivationContext -- wrap compiled activation-context data in a new,
 * reference-counted object. In ExWrapper the data is an EXSXS_ACTCTX_DATA (the
 * parsed manifest, produced by ExKernel's manifest compiler); the object adopts
 * it. Flags and ExtraBytes are accepted for signature compatibility; the empty
 * data pointer is rejected exactly as XP rejects an empty ACTIVATION_CONTEXT_DATA.
 */
NTSTATUS WINAPI ExNtdllRtlCreateActivationContext(ULONG Flags, PVOID Data, ULONG ExtraBytes,
                                                  EXSXS_PFN_NOTIFY NotificationRoutine,
                                                  PVOID NotificationContext, PVOID *Handle)
{
    EXSXS_ACTCTX *ctx;
    (void)Flags; (void)ExtraBytes;

    if (Handle == NULL || Data == NULL)
        return EXSXS_STATUS_INVALID_PARAMETER;
    *Handle = NULL;

    ctx = (EXSXS_ACTCTX *)ExSxsAlloc(sizeof(EXSXS_ACTCTX));
    if (ctx == NULL)
        return EXSXS_STATUS_NO_MEMORY;

    ctx->refCount      = 1;
    ctx->flags         = 0;
    ctx->data          = (EXSXS_ACTCTX_DATA *)Data;   /* ownership adopted */
    ctx->notifyRoutine = NotificationRoutine;
    ctx->notifyContext = NotificationContext;
    ctx->magic         = EXSXS_MAGIC;

    *Handle = ctx;
    return EXSXS_STATUS_SUCCESS;
}

/*
 * RtlZombifyActivationContext -- mark a context so it can no longer be activated
 * while existing activations keep working. Fires the ZOMBIFY notification once.
 */
NTSTATUS WINAPI ExNtdllRtlZombifyActivationContext(PVOID handle)
{
    EXSXS_ACTCTX *ctx;
    if (!ExSxsIsRealContext(handle))
        return EXSXS_STATUS_INVALID_PARAMETER;
    ctx = (EXSXS_ACTCTX *)handle;
    if ((ctx->flags & EXSXS_ACTCTX_FLAG_ZOMBIE) == 0) {
        ExSxsNotify(ctx, EXSXS_NOTIFY_ZOMBIFY);
        ctx->flags |= EXSXS_ACTCTX_FLAG_ZOMBIE;
    }
    return EXSXS_STATUS_SUCCESS;
}

/*===========================================================================
  Per-thread activation stack (lazily-allocated TLS slot).
===========================================================================*/
static LONG g_sxsStackTlsPlus1;           /* TLS index + 1; 0 = unallocated */
static LONG g_sxsCookieSeq;               /* process-wide cookie sequence   */

static DWORD ExSxsStackSlot(void)
{
    LONG current = g_sxsStackTlsPlus1;
    if (current == 0) {
        DWORD index = TlsAlloc();
        if (index == EXSXS_TLS_INVALID)
            return EXSXS_TLS_INVALID;
        if (InterlockedCompareExchange(&g_sxsStackTlsPlus1, (LONG)(index + 1), 0) != 0)
            TlsFree(index);               /* lost the race; use the winner's slot */
        current = g_sxsStackTlsPlus1;
    }
    return (DWORD)(current - 1);
}

static EXSXS_FRAME *ExSxsStackTop(void)
{
    DWORD slot = ExSxsStackSlot();
    return (slot == EXSXS_TLS_INVALID) ? NULL : (EXSXS_FRAME *)TlsGetValue(slot);
}

static void ExSxsStackSetTop(EXSXS_FRAME *top)
{
    DWORD slot = ExSxsStackSlot();
    if (slot != EXSXS_TLS_INVALID)
        TlsSetValue(slot, top);
}

/* A fresh, thread-tagged cookie (top nibble 0x1, thread id folded in). */
static ULONG_PTR ExSxsMakeCookie(void)
{
    ULONG seq = (ULONG)InterlockedIncrement(&g_sxsCookieSeq);
    return (ULONG_PTR)(0x10000000u | ((GetCurrentThreadId() & 0xFFFu) << 16) | (seq & 0xFFFFu));
}

/*
 * RtlActivateActivationContext -- push a context onto this thread's activation
 * stack and hand back a cookie. A NULL handle activates the empty context; a
 * zombified context cannot be activated.
 */
NTSTATUS WINAPI ExNtdllRtlActivateActivationContext(ULONG Flags, PVOID handle, ULONG_PTR *Cookie)
{
    EXSXS_ACTCTX *ctx = NULL;
    EXSXS_FRAME  *frame;
    (void)Flags;

    if (Cookie == NULL)
        return EXSXS_STATUS_INVALID_PARAMETER;
    *Cookie = 0;

    if (ExSxsIsRealContext(handle)) {
        ctx = (EXSXS_ACTCTX *)handle;
        if (ctx->flags & EXSXS_ACTCTX_FLAG_ZOMBIE)
            return EXSXS_STATUS_INVALID_PARAMETER;
    }
    /* handle == NULL leaves ctx NULL: the empty (default) context. */

    frame = (EXSXS_FRAME *)ExSxsAlloc(sizeof(EXSXS_FRAME));
    if (frame == NULL)
        return EXSXS_STATUS_NO_MEMORY;

    frame->previous = ExSxsStackTop();
    frame->context  = ctx;
    frame->flags    = 0;
    frame->cookie   = ExSxsMakeCookie();
    if (ctx != NULL)
        ExNtdllRtlAddRefActivationContext(ctx);   /* the frame holds a reference */
    ExSxsStackSetTop(frame);

    *Cookie = frame->cookie;
    return EXSXS_STATUS_SUCCESS;
}

/*
 * RtlDeactivateActivationContext -- pop this thread's stack down to and
 * including the frame carrying Cookie, releasing each popped frame's context.
 */
void WINAPI ExNtdllRtlDeactivateActivationContext(ULONG Flags, ULONG_PTR Cookie)
{
    EXSXS_FRAME *frame, *top;
    (void)Flags;

    for (frame = ExSxsStackTop(); frame != NULL; frame = frame->previous)
        if (frame->cookie == Cookie)
            break;
    if (frame == NULL)
        return;                           /* unknown cookie: nothing to do */

    top = ExSxsStackTop();
    while (top != NULL) {
        EXSXS_FRAME *prev    = top->previous;
        int          matched = (top == frame);
        if (top->context != NULL)
            ExNtdllRtlReleaseActivationContext(top->context);
        ExSxsFree(top);
        top = prev;
        if (matched)
            break;
    }
    ExSxsStackSetTop(top);
}

/*
 * RtlGetActiveActivationContext -- return this thread's active context,
 * reference-counted. An empty stack or empty top frame yields NULL.
 */
NTSTATUS WINAPI ExNtdllRtlGetActiveActivationContext(PVOID *Handle)
{
    EXSXS_FRAME *top;
    if (Handle == NULL)
        return EXSXS_STATUS_INVALID_PARAMETER;
    top = ExSxsStackTop();
    if (top != NULL && top->context != NULL) {
        ExNtdllRtlAddRefActivationContext(top->context);
        *Handle = top->context;
    } else {
        *Handle = NULL;
    }
    return EXSXS_STATUS_SUCCESS;
}

/*
 * RtlIsActivationContextActive -- is the given context activated anywhere on
 * this thread's stack? Returns TRUE/FALSE, matching XP's BOOLEAN return.
 */
UCHAR WINAPI ExNtdllRtlIsActivationContextActive(PVOID handle)
{
    EXSXS_FRAME *frame = ExSxsStackTop();
    while (frame != NULL) {
        if ((PVOID)frame->context == handle)
            return 1;
        frame = frame->previous;
    }
    return 0;
}

/*===========================================================================
  The process default activation context.

  Windows XP builds it in CreateProcess from the application manifest and keeps
  it in the PEB (ActivationContextData); whenever a thread has no context of its
  own active -- an empty activation stack, or a frame that activated NULL --
  lookups and the loader use the process default. The Windows 2000 PEB has no
  field for it, so the engine keeps it here. It is set once (by ExKernel's
  CreateActCtx with ACTCTX_FLAG_SET_PROCESS_DEFAULT, or by its loader integration
  from the executable's manifest at process start) and lives for the process.
===========================================================================*/
static EXSXS_ACTCTX *volatile g_processDefaultContext;

/*
 * ExNtdllSetProcessDefaultActivationContext -- install `handle` as the process
 * default context (a reference is taken). As on XP, a process has at most one:
 * a second attempt fails with STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET.
 */
NTSTATUS WINAPI ExNtdllSetProcessDefaultActivationContext(PVOID handle)
{
    if (!ExSxsIsRealContext(handle))
        return EXSXS_STATUS_INVALID_PARAMETER;
    ExNtdllRtlAddRefActivationContext(handle);
    if (InterlockedCompareExchange((LONG *)&g_processDefaultContext, (LONG)(ULONG_PTR)handle, 0) != 0) {
        ExNtdllRtlReleaseActivationContext(handle);
        return EXSXS_STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET;
    }
    return EXSXS_STATUS_SUCCESS;
}

/*
 * ExNtdllGetProcessDefaultActivationContext -- the process default context with
 * a reference added for the caller (release it with RtlReleaseActivationContext),
 * or NULL when the process has none.
 */
PVOID WINAPI ExNtdllGetProcessDefaultActivationContext(void)
{
    EXSXS_ACTCTX *context = g_processDefaultContext;
    if (context != NULL)
        ExNtdllRtlAddRefActivationContext(context);
    return context;
}

/*===========================================================================
  The system default activation context.

  Windows XP keeps a second implicit context for every process in the PEB
  (SystemDefaultActivationContextData), built by the Windows subsystem from the
  Microsoft.Windows.SystemCompatible assembly -- the context through which a
  process loads GDI+ out of WinSxS without naming it in any manifest. Section
  lookups end in it after the active context and the process default (see
  ExSxsFindSection). ExKernel builds it (exsxs.c) and installs it here once; it
  lives for the process.
===========================================================================*/
static EXSXS_ACTCTX *volatile g_systemDefaultContext;

/*
 * ExNtdllSetSystemDefaultActivationContext -- install `handle` as the system
 * default context (a reference is taken). A process has at most one; a second
 * attempt fails with STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET, as for the
 * process default.
 */
NTSTATUS WINAPI ExNtdllSetSystemDefaultActivationContext(PVOID handle)
{
    if (!ExSxsIsRealContext(handle))
        return EXSXS_STATUS_INVALID_PARAMETER;
    ExNtdllRtlAddRefActivationContext(handle);
    if (InterlockedCompareExchange((LONG *)&g_systemDefaultContext, (LONG)(ULONG_PTR)handle, 0) != 0) {
        ExNtdllRtlReleaseActivationContext(handle);
        return EXSXS_STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET;
    }
    return EXSXS_STATUS_SUCCESS;
}

/*
 * ExNtdllGetSystemDefaultActivationContext -- the system default context with a
 * reference added for the caller, or NULL when the process has none (yet).
 */
PVOID WINAPI ExNtdllGetSystemDefaultActivationContext(void)
{
    EXSXS_ACTCTX *context = g_systemDefaultContext;
    if (context != NULL)
        ExNtdllRtlAddRefActivationContext(context);
    return context;
}

/*===========================================================================
  Content queries: QueryInformation and FindSection.
===========================================================================*/

/* The context a query names when no module form is used: with USE_ACTIVE
   the top frame's context (an empty stack, or a frame that activated NULL,
   means the process default, as on XP); otherwise the context handle given,
   a NULL handle meaning the process default. */
static EXSXS_ACTCTX *ExSxsResolveQueryContext(ULONG flags, PVOID handle)
{
    if (flags & EXSXS_RTL_QUERY_FLAG_USE_ACTIVE) {
        EXSXS_FRAME *top = ExSxsStackTop();
        if (top != NULL && top->context != NULL)
            return top->context;
        return g_processDefaultContext;
    }
    if (handle == NULL)
        return g_processDefaultContext;
    return ExSxsIsRealContext(handle) ? (EXSXS_ACTCTX *)handle : NULL;
}

/* A module's own context for the IS_HMODULE / IS_ADDRESS forms
   (exntdll_sxsmodule.c): referenced, or NULL. */
NTSTATUS ExSxsModuleContextForQuery(ULONG flags, PVOID handleOrAddress, PVOID *moduleContext);

/*
 * RtlQueryInformationActivationContext -- report information about a context,
 * with Windows XP's flags (ntdll's values; kernel32's QueryActCtxW maps its
 * own QUERY_ACTCTX_FLAG_* to them):
 *   0                the context `handle` names (NULL: the process default);
 *   USE_ACTIVE  (1)  the thread's active context (`handle` must be NULL);
 *   IS_HMODULE  (2)  the context the loader keeps for the module whose base
 *                    `handle` is;
 *   IS_ADDRESS  (4)  the context the loader keeps for the module holding the
 *                    address `handle`;
 *   NO_ADDREF   (0x80000000) with any of them: the context returned is not
 *                    referenced for the caller (otherwise it is, as on XP,
 *                    and the caller releases it).
 * Any other flag bit, or two forms at once, is STATUS_INVALID_PARAMETER_1;
 * a form that needs a handle given none, or USE_ACTIVE given one,
 * STATUS_INVALID_PARAMETER_2; a module form that names no loaded module,
 * STATUS_DLL_NOT_FOUND (XP ntdll 5.1.2600.5512, RtlQueryInformationActivation-
 * Context). The ActivationContextBasicInformation class is implemented in
 * full; the detailed classes report STATUS_INVALID_PARAMETER rather than
 * inventing data.
 */
NTSTATUS WINAPI ExNtdllRtlQueryInformationActivationContext(
    ULONG Flags, PVOID handle, PVOID SubInstanceIndex, ULONG InfoClass,
    PVOID Buffer, SIZE_T BufferSize, SIZE_T *ReturnLength)
{
    ULONG form = Flags & EXSXS_RTL_QUERY_FORM_MASK;
    EXSXS_ACTCTX *ctx;
    PVOID moduleContext = NULL;
    BOOL referenced = FALSE;                  /* moduleContext came referenced */
    NTSTATUS status;
    (void)SubInstanceIndex;

    if (ReturnLength != NULL)
        *ReturnLength = 0;
    if ((Flags & ~(EXSXS_RTL_QUERY_FORM_MASK | EXSXS_RTL_QUERY_FLAG_NO_ADDREF)) != 0 ||
        (form != 0 && form != EXSXS_RTL_QUERY_FLAG_USE_ACTIVE &&
         form != EXSXS_RTL_QUERY_FLAG_IS_HMODULE && form != EXSXS_RTL_QUERY_FLAG_IS_ADDRESS))
        return EXSXS_STATUS_INVALID_PARAMETER_1;
    if ((form == EXSXS_RTL_QUERY_FLAG_USE_ACTIVE && handle != NULL) ||
        ((form == EXSXS_RTL_QUERY_FLAG_IS_HMODULE || form == EXSXS_RTL_QUERY_FLAG_IS_ADDRESS) && handle == NULL))
        return EXSXS_STATUS_INVALID_PARAMETER_2;
    if (InfoClass != EXSXS_ActivationContextBasicInformation)
        return EXSXS_STATUS_INVALID_PARAMETER;

    if (form == EXSXS_RTL_QUERY_FLAG_IS_HMODULE || form == EXSXS_RTL_QUERY_FLAG_IS_ADDRESS) {
        status = ExSxsModuleContextForQuery(form, handle, &moduleContext);
        if (status < 0)
            return status;
        ctx = (EXSXS_ACTCTX *)moduleContext;  /* NULL: the module has no context of its own */
        referenced = TRUE;
    } else {
        ctx = ExSxsResolveQueryContext(Flags, handle);
    }

    if (ReturnLength != NULL)
        *ReturnLength = sizeof(EXSXS_ACTCTX_BASIC_INFORMATION);
    if (Buffer == NULL || BufferSize < sizeof(EXSXS_ACTCTX_BASIC_INFORMATION)) {
        if (referenced && moduleContext != NULL)
            ExNtdllRtlReleaseActivationContext(moduleContext);
        return EXSXS_STATUS_BUFFER_TOO_SMALL;
    }
    {
        EXSXS_ACTCTX_BASIC_INFORMATION *bi = (EXSXS_ACTCTX_BASIC_INFORMATION *)Buffer;
        bi->hActCtx = (HANDLE)ctx;            /* NULL for the empty context */
        bi->dwFlags = (ctx != NULL) ? ctx->flags : 0;
    }
    /* The caller's reference (XP's basic-information query takes one unless
       NO_ADDREF): a module's context arrived with one already. */
    if (Flags & EXSXS_RTL_QUERY_FLAG_NO_ADDREF) {
        if (referenced && moduleContext != NULL)
            ExNtdllRtlReleaseActivationContext(moduleContext);
    } else if (!referenced && ctx != NULL) {
        ExNtdllRtlAddRefActivationContext(ctx);
    }
    return EXSXS_STATUS_SUCCESS;
}

/*
 * Scan one context's entries for a key in a section and fill the caller's
 * ACTCTX_SECTION_KEYED_DATA on a hit.
 */
static int ExSxsFindInContext(EXSXS_ACTCTX *ctx, ULONG flags, ULONG sectionId, const WCHAR *key,
                              EXSXS_SECTION_KEYED_DATA *data)
{
    EXSXS_ENTRY *e;
    if (ctx == NULL || ctx->data == NULL)
        return 0;
    for (e = ctx->data->entries; e != NULL; e = e->next) {
        if (e->sectionId == sectionId && ExSxsWcsICmp(e->key, key) == 0) {
            data->ulDataFormatVersion       = 1;
            data->lpSectionGlobalData       = NULL;
            data->ulSectionGlobalDataLength = 0;
            data->ulSectionTotalLength      = 0;
            if (e->sectionData != NULL) {
                /* Windows XP's record for this section (a window class:
                   EXSXS_WINDOW_CLASS_REDIRECTION, read by user32); its
                   section-relative offsets count from the record */
                data->lpData        = e->sectionData;
                data->ulLength      = e->sectionDataLength;
                data->lpSectionBase = e->sectionData;
            } else {
                data->lpData        = e;
                data->ulLength      = (ULONG)((ExSxsWcsLen(e->key) + 1) * sizeof(WCHAR));
                data->lpSectionBase = ctx->data->entries;
            }
            data->ulAssemblyRosterIndex     = 1;
            if (flags & EXSXS_FIND_RETURN_HACTCTX) {
                data->hActCtx = (HANDLE)ctx;
                ExNtdllRtlAddRefActivationContext(ctx);
            }
            return 1;
        }
    }
    return 0;
}

/*
 * Look a key up in a section, shared by the string and GUID finders. Windows
 * XP SP3's ntdll walks up to three contexts in order (the section-search state
 * machine behind RtlFindActivationContextSectionString, reverse-engineered):
 *   1. the active frame's context, when the thread has activated one that has
 *      data;
 *   2. the process default (PEB->ActivationContextData);
 *   3. the system default (PEB->SystemDefaultActivationContextData);
 * the first context holding the key answers. A context met twice (a frame
 * that activated the process default itself) is searched once.
 *
 * Model note: XP keeps the two defaults as bare data and reports a hit in one
 * of them with hActCtx = NULL; this engine keeps them as ordinary context
 * objects and returns that object (with a reference, as for any hit), which
 * every activation-context routine accepts wherever XP accepts NULL.
 */
static NTSTATUS ExSxsFindSection(ULONG flags, ULONG sectionId, const WCHAR *key,
                                 EXSXS_SECTION_KEYED_DATA *data)
{
    EXSXS_FRAME  *top = ExSxsStackTop();
    EXSXS_ACTCTX *frameContext = (top != NULL) ? top->context : NULL;
    EXSXS_ACTCTX *processDefault = g_processDefaultContext;
    EXSXS_ACTCTX *systemDefault = g_systemDefaultContext;

    if (data == NULL || data->cbSize < sizeof(EXSXS_SECTION_KEYED_DATA))
        return EXSXS_STATUS_INVALID_PARAMETER;

    if (ExSxsFindInContext(frameContext, flags, sectionId, key, data))
        return EXSXS_STATUS_SUCCESS;
    if (processDefault != frameContext &&
        ExSxsFindInContext(processDefault, flags, sectionId, key, data))
        return EXSXS_STATUS_SUCCESS;
    if (systemDefault != frameContext && systemDefault != processDefault &&
        ExSxsFindInContext(systemDefault, flags, sectionId, key, data))
        return EXSXS_STATUS_SUCCESS;
    return EXSXS_STATUS_SXS_KEY_NOT_FOUND;
}

/*
 * RtlFindActivationContextSectionString -- look a string key up in a section of
 * the active context. StringToFind is a counted UNICODE_STRING, as ntdll
 * receives it; a NUL-terminated copy is made for the ordinal-fold comparison.
 */
NTSTATUS WINAPI ExNtdllRtlFindActivationContextSectionString(
    ULONG Flags, const void *ExtensionGuid, ULONG SectionId,
    const EXSXS_UNICODE_STRING *StringToFind, PVOID ReturnedData)
{
    WCHAR   stackKey[260];
    WCHAR  *key = stackKey;
    SIZE_T  chars;
    NTSTATUS status;
    (void)ExtensionGuid;

    if (StringToFind == NULL || StringToFind->Buffer == NULL)
        return EXSXS_STATUS_INVALID_PARAMETER;

    chars = (SIZE_T)(StringToFind->Length / sizeof(WCHAR));
    if (chars >= (sizeof(stackKey) / sizeof(stackKey[0]))) {
        key = (WCHAR *)ExSxsAlloc((chars + 1) * sizeof(WCHAR));
        if (key == NULL)
            return EXSXS_STATUS_NO_MEMORY;
    }
    {
        SIZE_T i;
        for (i = 0; i < chars; i++) key[i] = StringToFind->Buffer[i];
        key[chars] = 0;
    }

    status = ExSxsFindSection(Flags, SectionId, key,
                              (EXSXS_SECTION_KEYED_DATA *)ReturnedData);
    if (key != stackKey)
        ExSxsFree(key);
    return status;
}

/* Format a 16-byte GUID as {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} (lower hex). */
static void ExSxsGuidToString(const unsigned char *g, WCHAR *out)
{
    static const WCHAR hex[] =
        { '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f' };
    ULONG data1 = (ULONG)g[0] | ((ULONG)g[1] << 8) | ((ULONG)g[2] << 16) | ((ULONG)g[3] << 24);
    unsigned data2 = (unsigned)g[4] | ((unsigned)g[5] << 8);
    unsigned data3 = (unsigned)g[6] | ((unsigned)g[7] << 8);
    int i = 0, b;
    out[i++] = '{';
    for (b = 28; b >= 0; b -= 4) out[i++] = hex[(data1 >> b) & 0xf];
    out[i++] = '-';
    for (b = 12; b >= 0; b -= 4) out[i++] = hex[(data2 >> b) & 0xf];
    out[i++] = '-';
    for (b = 12; b >= 0; b -= 4) out[i++] = hex[(data3 >> b) & 0xf];
    out[i++] = '-';
    out[i++] = hex[(g[8] >> 4) & 0xf]; out[i++] = hex[g[8] & 0xf];
    out[i++] = hex[(g[9] >> 4) & 0xf]; out[i++] = hex[g[9] & 0xf];
    out[i++] = '-';
    for (b = 10; b < 16; b++) {
        out[i++] = hex[(g[b] >> 4) & 0xf];
        out[i++] = hex[g[b] & 0xf];
    }
    out[i++] = '}';
    out[i]   = 0;
}

/*
 * RtlFindActivationContextSectionGuid -- look a GUID up in a section of the
 * active context (chiefly registration-free COM CLSID lookup). The binary GUID
 * is formatted into the canonical braced string the manifest stores, then found
 * with the same section scan as the string finder.
 */
NTSTATUS WINAPI ExNtdllRtlFindActivationContextSectionGuid(
    ULONG Flags, const void *ExtensionGuid, ULONG SectionId,
    const void *GuidToFind, PVOID ReturnedData)
{
    WCHAR guidStr[40];
    (void)ExtensionGuid;

    if (GuidToFind == NULL)
        return EXSXS_STATUS_INVALID_PARAMETER;
    ExSxsGuidToString((const unsigned char *)GuidToFind, guidStr);
    return ExSxsFindSection(Flags, SectionId, guidStr,
                            (EXSXS_SECTION_KEYED_DATA *)ReturnedData);
}
