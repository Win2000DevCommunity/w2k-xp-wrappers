/*===========================================================================
  exmsvcrt_locale.c -- ExMsvcrt.dll, the C-runtime locale/state cluster.

  Thirteen functions the later Microsoft C runtime exports but the Windows 2000
  msvcrt.dll does not. They fall into four groups:

    * Seven locale/state ACCESSORS (__pctype_func, __iob_func,
      ___mb_cur_max_func, ___lc_codepage_func, ___lc_handle_func,
      ___setlc_active_func, ___unguarded_readlc_active_add_func). Windows 2000's
      msvcrt.dll still ships the underlying *data* exports (_pctype, _iob,
      __mb_cur_max, __lc_codepage, __lc_handle, __setlc_active,
      __unguarded_readlc_active) -- the accessor functions are simply the newer,
      function-wrapped way to reach them. So each accessor returns exactly what
      the native one returns, reading it straight out of the running process's
      own msvcrt.dll. That means a program that mixes these accessors with direct
      use of the CRT sees one consistent locale state, which is the whole point.

      Whether each accessor yields a VALUE or an ADDRESS was confirmed by
      disassembling Windows XP's msvcrt.dll (every operand matched the data
      export it names):
        __pctype_func                       -> mov eax,[_pctype]          (value: the ctype table pointer)
        __iob_func                          -> mov eax, &_iob             (address of the FILE array)
        ___mb_cur_max_func                  -> mov eax,[__mb_cur_max]     (value: int)
        ___lc_codepage_func                 -> ... [locinfo+4]            (value: the locale code page)
        ___lc_handle_func                   -> ... locinfo+0xC            (address of the LC_* handle array)
        ___setlc_active_func                -> mov eax,[__setlc_active]   (value: int)
        ___unguarded_readlc_active_add_func -> mov eax, &__unguarded...   (address: int*)
      On Windows 2000 there is no per-thread locale, so the current locale IS the
      global one; reading the global __lc_codepage / __lc_handle data exports is
      therefore the correct current value, matching native behaviour.

    * _wcserror / __wcserror -- the wide strerror family (W2K has the narrow
      strerror/_strerror and the _sys_errlist table, but not the wide forms).
      The message text comes from the running msvcrt's own strerror, widened
      through the system ANSI code page, into a per-thread buffer -- so the
      result is locale-correct and thread-safe exactly like the native function.

    * _wtof -- wide atof, forwarded to Windows 2000's own wcstod.

    * __crtCompareStringW / __crtGetStringTypeW / __crtLCMapStringW -- the CRT's
      internal NLS wrappers. On an NT system (which Windows 2000 is) the wide
      Win32 NLS call always exists, so they forward straight to it; the ANSI
      fallback that the real CRT keeps for Windows 9x is reproduced for fidelity
      but is never taken here (it triggers only on ERROR_CALL_NOT_IMPLEMENTED,
      which the NT NLS functions never return).

  Everything is locale-correct (all ANSI<->Unicode goes through CP_ACP via
  ExCore) and builds for the i586 instruction set, like the rest of ExWrapper.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Imports. Every one of these exists on the original Windows 2000 release.
---------------------------------------------------------------------------*/
typedef DWORD  LCID;
typedef WORD  *LPWORD;

__declspec(dllimport) HANDLE  WINAPI GetModuleHandleA(LPCSTR moduleName);
__declspec(dllimport) HANDLE  WINAPI LoadLibraryA(LPCSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, LPCSTR procName);

__declspec(dllimport) DWORD WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL  WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) BOOL  WINAPI TlsFree(DWORD index);

__declspec(dllimport) PVOID WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID WINAPI HeapAlloc(PVOID heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL  WINAPI HeapFree(PVOID heap, DWORD flags, PVOID mem);

__declspec(dllimport) DWORD WINAPI GetLastError(void);

/* Wide NLS (present on every NT, hence on Windows 2000). */
__declspec(dllimport) INT  WINAPI CompareStringW(LCID, DWORD, LPCWSTR, INT, LPCWSTR, INT);
__declspec(dllimport) BOOL WINAPI GetStringTypeW(DWORD, LPCWSTR, INT, LPWORD);
__declspec(dllimport) INT  WINAPI LCMapStringW(LCID, DWORD, LPCWSTR, INT, LPWSTR, INT);
/* ANSI NLS -- only for the Windows 9x fallback paths below (never taken on NT).
   Note the historical quirk: GetStringTypeA takes a leading LCID that
   GetStringTypeW does not. */
__declspec(dllimport) INT  WINAPI CompareStringA(LCID, DWORD, LPCSTR, INT, LPCSTR, INT);
__declspec(dllimport) BOOL WINAPI GetStringTypeA(LCID, DWORD, LPCSTR, INT, LPWORD);
__declspec(dllimport) INT  WINAPI LCMapStringA(LCID, DWORD, LPCSTR, INT, LPSTR, INT);

/* ERROR_CALL_NOT_IMPLEMENTED comes from excore.h. */
#define LOCALE_USER_DEFAULT         0x0400
#define TLS_OUT_OF_INDEXES          0xFFFFFFFF

/*===========================================================================
  Resolving Windows 2000's own msvcrt.dll.

  The accessors and the strerror/wtof forwards read state from, and call into,
  the msvcrt.dll the process is already running on -- never a private copy --
  so the shim and the application share one CRT state. The handle is cached; the
  double-check is benign because every thread computes the same value.
===========================================================================*/
static HANDLE MsvcrtModule(void)
{
    static HANDLE cached = NULL;
    HANDLE local = cached;
    if (local == NULL) {
        local = GetModuleHandleA("msvcrt.dll");
        if (local == NULL)
            local = LoadLibraryA("msvcrt.dll");   /* a system DLL: always loadable */
        cached = local;
    }
    return local;
}

/* Address of a named export (data or code) in the running msvcrt.dll. */
static PVOID MsvcrtExport(LPCSTR name)
{
    HANDLE module = MsvcrtModule();
    return module ? (PVOID)GetProcAddress(module, name) : NULL;
}

/*===========================================================================
  The seven locale/state accessors.

  Each returns W2K msvcrt's own data export, as the disassembly of the XP
  accessor dictates: a plain data pointer returns the export's ADDRESS, while a
  "return the value" accessor DEREFERENCES the export. The data-export addresses
  are resolved once into the table below.
===========================================================================*/
static struct {
    int    resolved;
    PVOID  pctype;              /* &_pctype   : _pctype is itself a pointer      */
    PVOID  iob;                 /* &_iob[0]   : the FILE array base              */
    PVOID  mb_cur_max;          /* &__mb_cur_max                                 */
    PVOID  lc_codepage;         /* &__lc_codepage                                */
    PVOID  lc_handle;           /* &__lc_handle[0] : the LC_* handle array base  */
    PVOID  setlc_active;        /* &__setlc_active                               */
    PVOID  unguarded;           /* &__unguarded_readlc_active                    */
} g_state;

static void ResolveState(void)
{
    if (g_state.resolved)
        return;
    g_state.pctype       = MsvcrtExport("_pctype");
    g_state.iob          = MsvcrtExport("_iob");
    g_state.mb_cur_max   = MsvcrtExport("__mb_cur_max");
    g_state.lc_codepage  = MsvcrtExport("__lc_codepage");
    g_state.lc_handle    = MsvcrtExport("__lc_handle");
    g_state.setlc_active = MsvcrtExport("__setlc_active");
    g_state.unguarded    = MsvcrtExport("__unguarded_readlc_active");
    g_state.resolved     = 1;
}

/* __pctype_func: returns the current ctype table pointer. _pctype is itself a
   "unsigned short *" variable, so we dereference it to return the pointer value,
   exactly as `mov eax,[_pctype]` does on XP. */
const unsigned short * __cdecl ExMsvcrt_pctype_func(void)
{
    ResolveState();
    return g_state.pctype ? *(const unsigned short **)g_state.pctype : (const unsigned short *)0;
}

/* __iob_func: returns the base of the _iob[] FILE array -- the export's own
   address (`mov eax, &_iob`). Typed as void* here; callers cast to FILE*. */
void * __cdecl ExMsvcrt_iob_func(void)
{
    ResolveState();
    return g_state.iob;
}

/* ___mb_cur_max_func: the current multibyte maximum, by value. MB_CUR_MAX is at
   least 1, which is also the safe default if msvcrt could not be read. */
int __cdecl ExMsvcrt_mb_cur_max_func(void)
{
    ResolveState();
    return g_state.mb_cur_max ? *(int *)g_state.mb_cur_max : 1;
}

/* ___lc_codepage_func: the current locale's code page, by value. */
unsigned int __cdecl ExMsvcrt_lc_codepage_func(void)
{
    ResolveState();
    return g_state.lc_codepage ? *(unsigned int *)g_state.lc_codepage : 0u;
}

/* ___lc_handle_func: the ADDRESS of the LC_* locale-handle array (one entry per
   locale category). XP returns locinfo+0xC; on W2K the global __lc_handle array
   is that same per-category table. */
unsigned long * __cdecl ExMsvcrt_lc_handle_func(void)
{
    ResolveState();
    return (unsigned long *)g_state.lc_handle;
}

/* ___setlc_active_func: the "setlocale active" recursion counter, by value. */
int __cdecl ExMsvcrt_setlc_active_func(void)
{
    ResolveState();
    return g_state.setlc_active ? *(int *)g_state.setlc_active : 0;
}

/* ___unguarded_readlc_active_add_func: the ADDRESS of the
   __unguarded_readlc_active counter (the name's "_add" = "address of"). */
int * __cdecl ExMsvcrt_unguarded_readlc_active_add_func(void)
{
    ResolveState();
    return (int *)g_state.unguarded;
}

/*===========================================================================
  _wtof -- wide atof. Forwarded to Windows 2000's own wcstod (full locale-aware
  parse), stopping at the first unconvertible character just like atof/_wtof.
===========================================================================*/
typedef double (__cdecl *PFN_wcstod)(const WCHAR *, WCHAR **);

double __cdecl ExMsvcrt_wtof(const WCHAR *string)
{
    static PFN_wcstod wcstod_fn = (PFN_wcstod)0;
    if (wcstod_fn == (PFN_wcstod)0)
        wcstod_fn = (PFN_wcstod)MsvcrtExport("wcstod");
    return wcstod_fn ? wcstod_fn(string, (WCHAR **)0) : 0.0;
}

/*===========================================================================
  _wcserror / __wcserror -- the wide strerror family.

  Both return a pointer to a per-thread buffer (so two threads formatting an
  error at once never clobber one another, matching the CRT). The buffer is
  allocated on first use for each thread and released when the thread or the
  process detaches (see the lifecycle hooks at the bottom, driven from DllEntry).
  The message text itself is produced by the running msvcrt's own strerror and
  widened through CP_ACP, so it is correct on every localized Windows 2000.
===========================================================================*/
typedef char * (__cdecl *PFN_strerror)(int);
typedef int  * (__cdecl *PFN_errno)(void);

#define WCSERROR_UNITS  256          /* generous; CRT messages are far shorter */

static DWORD g_errTls = TLS_OUT_OF_INDEXES;

/* The calling thread's wide error buffer, allocated on demand. */
static WCHAR *ThreadErrorBuffer(void)
{
    WCHAR *buffer;
    if (g_errTls == TLS_OUT_OF_INDEXES)
        return (WCHAR *)0;
    buffer = (WCHAR *)TlsGetValue(g_errTls);
    if (buffer == (WCHAR *)0) {
        buffer = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, WCSERROR_UNITS * sizeof(WCHAR));
        if (buffer != (WCHAR *)0)
            TlsSetValue(g_errTls, buffer);
    }
    return buffer;
}

/* Narrow error text for an errno value, from the running msvcrt's strerror. */
static const char *NarrowErrorText(int errnum)
{
    static PFN_strerror strerror_fn = (PFN_strerror)0;
    if (strerror_fn == (PFN_strerror)0)
        strerror_fn = (PFN_strerror)MsvcrtExport("strerror");
    return strerror_fn ? (const char *)strerror_fn(errnum) : (const char *)0;
}

/* _wcserror(errnum): the wide error message for errnum, with no prefix. */
WCHAR * __cdecl ExMsvcrt_wcserror(int errnum)
{
    WCHAR      *buffer = ThreadErrorBuffer();
    const char *narrow;
    if (buffer == (WCHAR *)0)
        return (WCHAR *)0;
    narrow = NarrowErrorText(errnum);
    if (narrow != (const char *)0)
        ExCoreAnsiToWide(narrow, -1, buffer, WCSERROR_UNITS);   /* NUL-terminates */
    else
        buffer[0] = 0;
    return buffer;
}

/* __wcserror(prefix): "prefix: <message for errno>\n" (or just "<message>\n"
   when prefix is NULL), matching the narrow _strerror. */
WCHAR * __cdecl ExMsvcrt_wcserror_prefixed(const WCHAR *prefix)
{
    static PFN_errno errno_fn = (PFN_errno)0;
    WCHAR      *buffer = ThreadErrorBuffer();
    const char *narrow;
    INT         i = 0;
    int         errnum;

    if (buffer == (WCHAR *)0)
        return (WCHAR *)0;

    if (errno_fn == (PFN_errno)0)
        errno_fn = (PFN_errno)MsvcrtExport("_errno");
    errnum = errno_fn ? *errno_fn() : 0;

    /* Optional "prefix: " -- bounded so the message and the trailing "\n" always
       fit (reserve 4 units: ": " is written here, "\n" and NUL are appended). */
    if (prefix != (const WCHAR *)0) {
        while (prefix[i] != 0 && i < WCSERROR_UNITS - 4)
            buffer[i] = prefix[i], i++;
        buffer[i++] = ':';
        buffer[i++] = ' ';
    }

    /* Widen the errno message after the prefix. ExCoreAnsiToWide returns the
       unit count including its NUL terminator; back up over that NUL so we can
       append the newline. */
    narrow = NarrowErrorText(errnum);
    if (narrow != (const char *)0) {
        INT written = ExCoreAnsiToWide(narrow, -1, buffer + i, WCSERROR_UNITS - i - 2);
        if (written > 0)
            i += written - 1;
    }

    buffer[i++] = '\n';
    buffer[i]   = 0;
    return buffer;
}

/*===========================================================================
  __crtCompareStringW / __crtGetStringTypeW / __crtLCMapStringW.

  The CRT's internal NLS wrappers. On Windows 2000 (an NT system) the wide Win32
  NLS call always succeeds, so each forwards straight to it. The Windows 9x path
  -- convert to the system ANSI code page and call the "A" function -- is kept
  for fidelity to the real CRT, and is entered only if the wide call reports
  ERROR_CALL_NOT_IMPLEMENTED, which never happens on NT.
===========================================================================*/

/* Convert a (possibly -1 terminated) wide run to a heap ANSI buffer over CP_ACP.
   Returns the buffer (caller frees) and writes the ANSI length to *outLen; the
   buffer is NUL-terminated when 'count' is -1. Only reached on the 9x path. */
static char *WideRunToAnsi(const WCHAR *src, int count, int *outLen)
{
    int   need = ExCoreWideToAnsi(src, count, (LPSTR)0, 0);
    char *buffer;
    if (need <= 0) { *outLen = 0; return (char *)0; }
    buffer = (char *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)need);
    if (buffer == (char *)0) { *outLen = 0; return (char *)0; }
    *outLen = ExCoreWideToAnsi(src, count, buffer, need);
    return buffer;
}

int __cdecl ExMsvcrt_crtCompareStringW(LCID locale, DWORD flags,
                                       const WCHAR *string1, int count1,
                                       const WCHAR *string2, int count2)
{
    int result = CompareStringW(locale, flags, string1, count1, string2, count2);
    if (result != 0 || GetLastError() != ERROR_CALL_NOT_IMPLEMENTED)
        return result;                               /* the NT path (always) */

    /* Windows 9x fallback: compare the CP_ACP ANSI projections. */
    {
        int   len1 = 0, len2 = 0;
        char *ansi1 = WideRunToAnsi(string1, count1, &len1);
        char *ansi2 = WideRunToAnsi(string2, count2, &len2);
        if (ansi1 != (char *)0 && ansi2 != (char *)0)
            result = CompareStringA(locale, flags, ansi1, (count1 < 0) ? -1 : len1,
                                                  ansi2, (count2 < 0) ? -1 : len2);
        if (ansi1) HeapFree(GetProcessHeap(), 0, ansi1);
        if (ansi2) HeapFree(GetProcessHeap(), 0, ansi2);
        return result;
    }
}

BOOL __cdecl ExMsvcrt_crtGetStringTypeW(DWORD infoType, const WCHAR *source,
                                        int count, LPWORD charType)
{
    BOOL ok = GetStringTypeW(infoType, source, count, charType);
    if (ok || GetLastError() != ERROR_CALL_NOT_IMPLEMENTED)
        return ok;                                   /* the NT path (always) */

    /* Windows 9x fallback: classify the CP_ACP ANSI projection. (GetStringTypeA
       takes a leading LCID that the W form omits; the user default suffices for
       this never-on-NT path.) */
    {
        int   len = 0;
        char *ansi = WideRunToAnsi(source, count, &len);
        if (ansi != (char *)0) {
            ok = GetStringTypeA(LOCALE_USER_DEFAULT, infoType, ansi,
                                (count < 0) ? -1 : len, charType);
            HeapFree(GetProcessHeap(), 0, ansi);
        }
        return ok;
    }
}

int __cdecl ExMsvcrt_crtLCMapStringW(LCID locale, DWORD mapFlags,
                                     const WCHAR *source, int count,
                                     WCHAR *dest, int destCount)
{
    int result = LCMapStringW(locale, mapFlags, source, count, dest, destCount);
    if (result != 0 || GetLastError() != ERROR_CALL_NOT_IMPLEMENTED)
        return result;                               /* the NT path (always) */

    /* Windows 9x fallback: map the CP_ACP ANSI projection, then widen the
       result back (unless the caller asked for the raw sort key, LCMAP_SORTKEY,
       which is already byte data). */
    {
        int   len = 0, mapped;
        char *ansiSrc = WideRunToAnsi(source, count, &len);
        char *ansiDst;
        if (ansiSrc == (char *)0)
            return 0;
        /* First ask the A function for the required size, then map. */
        mapped = LCMapStringA(locale, mapFlags, ansiSrc, (count < 0) ? -1 : len, (LPSTR)0, 0);
        ansiDst = (mapped > 0) ? (char *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)mapped) : (char *)0;
        if (ansiDst != (char *)0) {
            mapped = LCMapStringA(locale, mapFlags, ansiSrc, (count < 0) ? -1 : len, ansiDst, mapped);
            if (destCount == 0)
                result = ExCoreAnsiToWide(ansiDst, (count < 0) ? -1 : mapped, (LPWSTR)0, 0);
            else
                result = ExCoreAnsiToWide(ansiDst, (count < 0) ? -1 : mapped, dest, destCount);
            HeapFree(GetProcessHeap(), 0, ansiDst);
        }
        HeapFree(GetProcessHeap(), 0, ansiSrc);
        return result;
    }
}

/*===========================================================================
  Per-thread buffer lifecycle, driven from ExMsvcrt's DllEntry.

    ProcessAttach  allocate the TLS slot once for the module.
    ThreadDetach   free the exiting thread's error buffer (if any).
    ProcessDetach  free the current thread's buffer and release the slot.

  Threads that never call _wcserror/__wcserror allocate nothing.
===========================================================================*/
void ExMsvcrtLocaleProcessAttach(void)
{
    g_errTls = TlsAlloc();
}

void ExMsvcrtLocaleThreadDetach(void)
{
    if (g_errTls != TLS_OUT_OF_INDEXES) {
        WCHAR *buffer = (WCHAR *)TlsGetValue(g_errTls);
        if (buffer != (WCHAR *)0) {
            HeapFree(GetProcessHeap(), 0, buffer);
            TlsSetValue(g_errTls, (PVOID)0);
        }
    }
}

void ExMsvcrtLocaleProcessDetach(void)
{
    ExMsvcrtLocaleThreadDetach();
    if (g_errTls != TLS_OUT_OF_INDEXES) {
        TlsFree(g_errTls);
        g_errTls = TLS_OUT_OF_INDEXES;
    }
}
