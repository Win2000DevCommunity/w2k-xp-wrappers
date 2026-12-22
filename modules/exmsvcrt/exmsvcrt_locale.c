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

    * _wtof -- wide atof, Windows XP's own: the locale's white space, wcstombs
      and Windows 2000's atof.

    * __crtCompareStringW / __crtGetStringTypeW / __crtLCMapStringW -- the CRT's
      NLS wrappers, Windows XP's own code: the counts cut at the first NUL and
      the empty-string answers before the wide Win32 call, and Windows XP's
      narrow (Windows 9x) path in its code page, never taken on Windows 2000.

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
__declspec(dllimport) LONG  WINAPI InterlockedCompareExchange(volatile LONG *destination, LONG exchange,
                                                             LONG comparand);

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
  _wtof -- wide atof.
===========================================================================*/
/* Windows XP's _wtof (msvcrt 0x77C1CD9B): skip the white space the C
   runtime's locale knows (iswctype _SPACE), convert the rest to the locale's
   multibyte text with wcstombs and read the number with atof -- so the
   result, a number's end and the decimal point are the narrow atof's. XP
   converts into a stack buffer; a heap buffer gives the same text without
   putting a long string on the stack. A string wcstombs cannot convert (it
   answers (size_t)-1) reads as an empty one, 0.0 (XP then reads a buffer it
   never filled). */
typedef int    (__cdecl *PFN_iswctype)(unsigned short, unsigned short);
typedef SIZE_T (__cdecl *PFN_wcstombs)(char *, const WCHAR *, SIZE_T);
typedef double (__cdecl *PFN_atof)(const char *);
typedef void * (__cdecl *PFN_malloc)(SIZE_T);
typedef void   (__cdecl *PFN_free)(void *);
#define WTOF_SPACE 0x8                       /* ctype.h: _SPACE */

double __cdecl ExMsvcrt_wtof(const WCHAR *string)
{
    static PFN_iswctype iswctype_fn = (PFN_iswctype)0;
    static PFN_wcstombs wcstombs_fn = (PFN_wcstombs)0;
    static PFN_atof     atof_fn     = (PFN_atof)0;
    static PFN_malloc   malloc_fn   = (PFN_malloc)0;
    static PFN_free     free_fn     = (PFN_free)0;
    SIZE_T length;
    char  *narrow;
    double value;

    if (atof_fn == (PFN_atof)0) {
        iswctype_fn = (PFN_iswctype)MsvcrtExport("iswctype");
        wcstombs_fn = (PFN_wcstombs)MsvcrtExport("wcstombs");
        malloc_fn   = (PFN_malloc)MsvcrtExport("malloc");
        free_fn     = (PFN_free)MsvcrtExport("free");
        atof_fn     = (PFN_atof)MsvcrtExport("atof");
    }
    if (iswctype_fn == (PFN_iswctype)0 || wcstombs_fn == (PFN_wcstombs)0 || atof_fn == (PFN_atof)0 ||
        malloc_fn == (PFN_malloc)0 || free_fn == (PFN_free)0)
        return 0.0;

    while (iswctype_fn(*string, WTOF_SPACE))
        string++;
    length = wcstombs_fn((char *)0, string, 0);
    if (length == (SIZE_T)-1)
        return atof_fn("");
    narrow = (char *)malloc_fn(length + 1);
    if (narrow == (char *)0)
        return 0.0;
    wcstombs_fn(narrow, string, length + 1);
    narrow[length] = 0;
    value = atof_fn(narrow);
    free_fn(narrow);
    return value;
}

/*===========================================================================
  _wcserror / __wcserror -- the wide strerror family, Windows XP's
  (msvcrt 0x77C3647B / 0x77C35390).

  Both return a per-thread buffer (two threads formatting an error at once
  never clobber one another). XP keeps it in the C runtime's per-thread data;
  here a TLS slot holds it, allocated on first use and released when the
  thread or the process detaches (see the lifecycle hooks at the bottom,
  driven from DllEntry). The text is the C runtime's own message table,
  _sys_errlist (strerror gives the same entry: an errno outside 0.._sys_nerr-1
  is _sys_nerr's, "Unknown error"), converted with the C runtime's mbstowcs as
  XP converts it. _wcserror gives its fixed fallback buffer when the per-thread
  one cannot be allocated (XP: a static one), __wcserror NULL (XP too); the
  prefix and ": " come only for a prefix that is not empty. XP sizes its
  buffer for 68 characters but lets mbstowcs write up to 134 (a long prefix
  could overrun it); the copies here stop at the buffer's end.
===========================================================================*/
typedef char * (__cdecl *PFN_strerror)(int);
typedef int  * (__cdecl *PFN_errno)(void);
typedef SIZE_T (__cdecl *PFN_mbstowcs)(WCHAR *, const char *, SIZE_T);

#define WCSERROR_UNITS  68           /* XP's buffer: 0x88 bytes */

/* The C runtime's mbstowcs, as XP converts the message with it. Returns the
   number of characters written before the terminator; the destination always
   ends with a NUL (a failed conversion leaves it empty). */
static SIZE_T WidenErrorText(WCHAR *destination, const char *text, SIZE_T capacity)
{
    static PFN_mbstowcs mbstowcs_fn = (PFN_mbstowcs)0;
    SIZE_T written;
    if (capacity == 0)
        return 0;
    if (mbstowcs_fn == (PFN_mbstowcs)0)
        mbstowcs_fn = (PFN_mbstowcs)MsvcrtExport("mbstowcs");
    destination[0] = 0;
    if (mbstowcs_fn == (PFN_mbstowcs)0 || text == (const char *)0)
        return 0;
    written = mbstowcs_fn(destination, text, capacity - 1);
    if (written == (SIZE_T)-1)
        written = 0;
    destination[written] = 0;
    return written;
}

/* The TLS slot of the per-thread buffers: allocated by the first thread that
   needs one (ExMsvcrt is loaded into nearly every process -- the C runtime's
   __setusermatherr comes here -- and most never ask for an error text), so a
   process that never calls _wcserror holds no slot. */
static volatile LONG g_errTls = (LONG)TLS_OUT_OF_INDEXES;

/* The slot, allocated once; TLS_OUT_OF_INDEXES when none can be had. */
static DWORD ErrorBufferSlot(void)
{
    DWORD slot = (DWORD)g_errTls;
    if (slot == TLS_OUT_OF_INDEXES) {
        slot = TlsAlloc();
        if (slot != TLS_OUT_OF_INDEXES &&
            InterlockedCompareExchange(&g_errTls, (LONG)slot, (LONG)TLS_OUT_OF_INDEXES) != (LONG)TLS_OUT_OF_INDEXES) {
            TlsFree(slot);                       /* another thread allocated it first */
        }
        slot = (DWORD)g_errTls;
    }
    return slot;
}

/* The calling thread's wide error buffer, allocated on demand. */
static WCHAR *ThreadErrorBuffer(void)
{
    WCHAR *buffer;
    DWORD slot = ErrorBufferSlot();
    if (slot == TLS_OUT_OF_INDEXES)
        return (WCHAR *)0;
    buffer = (WCHAR *)TlsGetValue(slot);
    if (buffer == (WCHAR *)0) {
        buffer = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, WCSERROR_UNITS * sizeof(WCHAR));
        if (buffer != (WCHAR *)0)
            TlsSetValue(slot, buffer);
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
    static WCHAR fallbackBuffer[WCSERROR_UNITS];     /* XP: a static buffer too */
    WCHAR *buffer = ThreadErrorBuffer();
    if (buffer == (WCHAR *)0)
        buffer = fallbackBuffer;
    WidenErrorText(buffer, NarrowErrorText(errnum), WCSERROR_UNITS);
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

    /* "prefix: " only for a prefix that is not empty (XP) -- bounded so the
       message, the "\n" and the NUL still fit (4 units kept back). */
    if (prefix != (const WCHAR *)0 && prefix[0] != 0) {
        while (prefix[i] != 0 && i < WCSERROR_UNITS - 4)
            buffer[i] = prefix[i], i++;
        buffer[i++] = ':';
        buffer[i++] = ' ';
    }

    /* The errno message after the prefix, then the newline. */
    narrow = NarrowErrorText(errnum);
    i += (INT)WidenErrorText(buffer + i, narrow, (SIZE_T)(WCSERROR_UNITS - i - 1));
    buffer[i++] = '\n';
    buffer[i]   = 0;
    return buffer;
}

/*===========================================================================
  __crtCompareStringW / __crtGetStringTypeW / __crtLCMapStringW -- Windows
  XP's own (msvcrt 77C34157, 77C344E3, 77C34AE6; the C runtime's aw_cmp.c,
  aw_str.c, a_map.c).

  Each tries the wide NLS call once (on an empty string) and remembers the
  answer: "wide" when it works, "narrow" when it fails with
  ERROR_CALL_NOT_IMPLEMENTED (Windows 9x), "unknown" otherwise (which also
  takes the narrow path). On Windows 2000 the wide call always works, so the
  narrow paths are never taken here; they are Windows XP's all the same.

  * __crtCompareStringW: a positive count is cut at the string's first NUL
    (wcsncnt -- CompareString would compare past it); when either count is
    then 0 the answer is the counts' comparison, CSTR_EQUAL (2) /
    CSTR_LESS_THAN (1) / CSTR_GREATER_THAN (3), without calling Windows.
  * __crtLCMapStringW: a positive source count is cut at the first NUL.
  * __crtGetStringTypeW: straight to GetStringTypeW.

  The narrow paths convert in the code page Windows XP picks: the caller's
  (the C runtime's current one when 0), replaced by the locale's default ANSI
  code page (__ansicp) when that differs and is known; the locale is the
  caller's, else the C runtime's LC_CTYPE one. Windows XP takes the buffers
  from the stack (falling back to the heap); here they come from the C
  runtime's heap.
===========================================================================*/
typedef int (__cdecl *PFN_atol)(const char *);
typedef void *(__cdecl *PFN_crt_malloc)(SIZE_T);
typedef void *(__cdecl *PFN_crt_calloc)(SIZE_T, SIZE_T);
typedef void (__cdecl *PFN_crt_free)(void *);
typedef char *(__cdecl *PFN_strncpy)(char *, const char *, SIZE_T);

/* Windows XP keeps one flag per function: not yet tested (0), wide (1) or
   narrow (2); a test that neither works nor reports "not implemented" leaves
   it untested, and untested takes the narrow path too. */
#define CRT_NOT_YET_TESTED          0
#define CRT_USE_WIDE                1
#define CRT_USE_NARROW              2
#define CRT_LC_CTYPE                2           /* locale.h */
#define CRT_LOCALE_IDEFAULTANSICODEPAGE 0x1004
#define CRT_LCMAP_SORTKEY           0x00000400
#define CRT_MB_PRECOMPOSED          0x00000001
#define CRT_CT_CTYPE1               0x00000001
#define CRT_CSTR_LESS_THAN          1
#define CRT_CSTR_EQUAL              2
#define CRT_CSTR_GREATER_THAN       3

static LONG g_compareStringUse = CRT_NOT_YET_TESTED;     /* 77C61874 */
static LONG g_lcMapStringUse   = CRT_NOT_YET_TESTED;     /* 77C61884 */
static LONG g_getStringTypeUse = CRT_NOT_YET_TESTED;     /* 77C6187C */

__declspec(dllimport) INT  WINAPI GetLocaleInfoA(LCID, DWORD, LPSTR, INT);
__declspec(dllimport) INT  WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, INT, LPWSTR, INT);
__declspec(dllimport) INT  WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, INT, LPSTR, INT, LPCSTR, PBOOL);

/* The C runtime's current locale for LC_CTYPE, and its code page. */
static LCID CrtCurrentCtypeLocale(void)
{
    ResolveState();
    return g_state.lc_handle ? ((const LCID *)g_state.lc_handle)[CRT_LC_CTYPE] : 0;
}

static int CrtCurrentCodePage(void)
{
    ResolveState();
    return g_state.lc_codepage ? *(const int *)g_state.lc_codepage : 0;
}

/* __ansicp (77C38FD1): the locale's default ANSI code page, or -1. */
static int CrtLocaleAnsiCodePage(LCID locale)
{
    char text[7];
    PFN_atol toLong = (PFN_atol)MsvcrtExport("atol");
    text[6] = 0;
    if (!GetLocaleInfoA(locale, CRT_LOCALE_IDEFAULTANSICODEPAGE, text, 6)) return -1;
    return toLong != NULL ? toLong(text) : -1;
}

/* The narrow paths' locale and code page, as Windows XP picks them. */
static void CrtNarrowPathLocaleAndCodePage(LCID *locale, int *codePage)
{
    int ansiCodePage;
    if (*locale == 0)   *locale = CrtCurrentCtypeLocale();
    if (*codePage == 0) *codePage = CrtCurrentCodePage();
    ansiCodePage = CrtLocaleAnsiCodePage(*locale);
    if (*codePage != ansiCodePage && ansiCodePage != -1) *codePage = ansiCodePage;
}

/* The C runtime's heap. */
static void *CrtMalloc(SIZE_T bytes)
{
    PFN_crt_malloc allocate = (PFN_crt_malloc)MsvcrtExport("malloc");
    return allocate != NULL ? allocate(bytes) : NULL;
}

static void CrtFree(void *block)
{
    PFN_crt_free release = (PFN_crt_free)MsvcrtExport("free");
    if (release != NULL && block != NULL) release(block);
}

/* wcsncnt (77C34130): the characters before the first NUL within 'count'. */
static int CrtWideCountToNul(const WCHAR *string, int count)
{
    int length = 0;
    while (length < count && string[length] != 0) length++;
    return length;
}

/* Test the wide call once, as Windows XP does, and remember the answer. */
static void CrtRememberWideSupport(LONG *use, BOOL wideCallWorked)
{
    if (*use != CRT_NOT_YET_TESTED) return;
    if (wideCallWorked)                                   *use = CRT_USE_WIDE;
    else if (GetLastError() == ERROR_CALL_NOT_IMPLEMENTED) *use = CRT_USE_NARROW;
}

int __cdecl ExMsvcrt_crtCompareStringW(LCID locale, DWORD flags,
                                       const WCHAR *string1, int count1,
                                       const WCHAR *string2, int count2, int codePage)
{
    static const WCHAR kEmpty[2] = { 0, 0 };
    if (g_compareStringUse == CRT_NOT_YET_TESTED)
        CrtRememberWideSupport(&g_compareStringUse, CompareStringW(0, 0, kEmpty, 1, kEmpty, 1) != 0);

    if (count1 > 0) count1 = CrtWideCountToNul(string1, count1);
    if (count2 > 0) count2 = CrtWideCountToNul(string2, count2);
    if (count1 == 0 || count2 == 0)
        return count1 == count2 ? CRT_CSTR_EQUAL : (count1 - count2 < 0 ? CRT_CSTR_LESS_THAN : CRT_CSTR_GREATER_THAN);

    if (g_compareStringUse == CRT_USE_WIDE)
        return CompareStringW(locale, flags, string1, count1, string2, count2);

    /* the narrow path */
    {
        int result = 0, size1, size2;
        char *narrow1, *narrow2;
        CrtNarrowPathLocaleAndCodePage(&locale, &codePage);
        size1 = WideCharToMultiByte((UINT)codePage, 0, string1, count1, NULL, 0, NULL, NULL);
        if (size1 == 0) return 0;
        narrow1 = (char *)CrtMalloc((SIZE_T)size1);
        if (narrow1 == NULL) return 0;
        if (WideCharToMultiByte((UINT)codePage, 0, string1, count1, narrow1, size1, NULL, NULL) != 0) {
            size2 = WideCharToMultiByte((UINT)codePage, 0, string2, count2, NULL, 0, NULL, NULL);
            if (size2 != 0) {
                narrow2 = (char *)CrtMalloc((SIZE_T)size2);
                if (narrow2 != NULL) {
                    if (WideCharToMultiByte((UINT)codePage, 0, string2, count2, narrow2, size2, NULL, NULL) != 0)
                        result = CompareStringA(locale, flags, narrow1, size1, narrow2, size2);
                    CrtFree(narrow2);
                }
            }
        }
        CrtFree(narrow1);
        return result;
    }
}

BOOL __cdecl ExMsvcrt_crtGetStringTypeW(DWORD infoType, const WCHAR *source, int count,
                                        LPWORD charType, int codePage, LCID locale)
{
    static const WCHAR kEmpty[2] = { 0, 0 };
    if (g_getStringTypeUse == CRT_NOT_YET_TESTED) {
        WORD probeType;
        CrtRememberWideSupport(&g_getStringTypeUse, GetStringTypeW(CRT_CT_CTYPE1, kEmpty, 1, &probeType));
    }
    if (g_getStringTypeUse == CRT_USE_WIDE)
        return GetStringTypeW(infoType, source, count, charType);

    /* the narrow path: the types of the narrow text, two guard words after
       the expected count to see that GetStringTypeA wrote exactly 'count' */
    {
        BOOL result = FALSE;
        int narrowSize;
        char *narrow;
        WORD *types;
        PFN_crt_calloc allocateZeroed = (PFN_crt_calloc)MsvcrtExport("calloc");
        CrtNarrowPathLocaleAndCodePage(&locale, &codePage);
        narrowSize = WideCharToMultiByte((UINT)codePage, 0, source, count, NULL, 0, NULL, NULL);
        if (narrowSize == 0) return FALSE;
        narrow = allocateZeroed != NULL ? (char *)allocateZeroed(1, (SIZE_T)narrowSize) : NULL;
        if (narrow == NULL) return FALSE;
        if (WideCharToMultiByte((UINT)codePage, 0, source, count, narrow, narrowSize, NULL, NULL) != 0) {
            /* two words in front: Windows XP writes types[count - 1] and
               types[count] as guards, which for a count of -1 lie before
               its buffer */
            WORD *block = (WORD *)CrtMalloc((SIZE_T)narrowSize * 2 + 2 + 2 * sizeof(WORD));
            if (block != NULL) {
                types = block + 2;
                if (locale == 0) locale = CrtCurrentCtypeLocale();
                types[count] = 0xFFFF;
                types[count - 1] = 0xFFFF;
                result = GetStringTypeA(locale, infoType, narrow, narrowSize, types);
                if (types[count - 1] == 0xFFFF || types[count] != 0xFFFF)
                    result = FALSE;
                else
                    __builtin_memmove(charType, types, (SIZE_T)count * sizeof(WORD));
                CrtFree(block);
            }
        }
        CrtFree(narrow);
        return result;
    }
}

int __cdecl ExMsvcrt_crtLCMapStringW(LCID locale, DWORD mapFlags, const WCHAR *source, int count,
                                     WCHAR *destination, int destinationCount, int codePage)
{
    static const WCHAR kEmpty[2] = { 0, 0 };
    if (g_lcMapStringUse == CRT_NOT_YET_TESTED)
        CrtRememberWideSupport(&g_lcMapStringUse, LCMapStringW(0, 0x100 /* LCMAP_LOWERCASE */, kEmpty, 1, NULL, 0) != 0);

    if (count > 0) count = CrtWideCountToNul(source, count);
    if (g_lcMapStringUse == CRT_USE_WIDE)
        return LCMapStringW(locale, mapFlags, source, count, destination, destinationCount);

    /* the narrow path */
    {
        int result = 0, inputSize, outputSize;
        char *input, *output;
        CrtNarrowPathLocaleAndCodePage(&locale, &codePage);
        inputSize = WideCharToMultiByte((UINT)codePage, 0, source, count, NULL, 0, NULL, NULL);
        if (inputSize == 0) return 0;
        input = (char *)CrtMalloc((SIZE_T)inputSize);
        if (input == NULL) return 0;
        if (WideCharToMultiByte((UINT)codePage, 0, source, count, input, inputSize, NULL, NULL) != 0 &&
            (outputSize = LCMapStringA(locale, mapFlags, input, inputSize, NULL, 0)) != 0 &&
            (output = (char *)CrtMalloc((SIZE_T)outputSize)) != NULL) {
            if (LCMapStringA(locale, mapFlags, input, inputSize, output, outputSize) != 0) {
                if (mapFlags & CRT_LCMAP_SORTKEY) {
                    /* a sort key is bytes: copied as they are */
                    result = outputSize;
                    if (destinationCount != 0) {
                        PFN_strncpy copy = (PFN_strncpy)MsvcrtExport("strncpy");
                        if (copy != NULL)
                            copy((char *)destination, output,
                                 (SIZE_T)(destinationCount < outputSize ? destinationCount : outputSize));
                    }
                } else if (destinationCount == 0) {
                    result = MultiByteToWideChar((UINT)codePage, CRT_MB_PRECOMPOSED, output, outputSize, NULL, 0);
                } else {
                    result = MultiByteToWideChar((UINT)codePage, CRT_MB_PRECOMPOSED, output, outputSize,
                                                 destination, destinationCount);
                }
            }
            CrtFree(output);
        }
        CrtFree(input);
        return result;
    }
}

/*===========================================================================
  Per-thread buffer lifecycle, driven from ExMsvcrt's DllEntry.

    ProcessAttach  nothing: the TLS slot is allocated by the first thread
                   that needs a buffer (ErrorBufferSlot).
    ThreadDetach   free the exiting thread's error buffer (if any).
    ProcessDetach  free the current thread's buffer and release the slot.

  Threads that never call _wcserror/__wcserror allocate nothing.
===========================================================================*/
void ExMsvcrtLocaleProcessAttach(void)
{
}

void ExMsvcrtLocaleThreadDetach(void)
{
    DWORD slot = (DWORD)g_errTls;
    if (slot != TLS_OUT_OF_INDEXES) {
        WCHAR *buffer = (WCHAR *)TlsGetValue(slot);
        if (buffer != (WCHAR *)0) {
            HeapFree(GetProcessHeap(), 0, buffer);
            TlsSetValue(slot, (PVOID)0);
        }
    }
}

void ExMsvcrtLocaleProcessDetach(void)
{
    ExMsvcrtLocaleThreadDetach();
    if ((DWORD)g_errTls != TLS_OUT_OF_INDEXES) {
        TlsFree((DWORD)g_errTls);
        g_errTls = (LONG)TLS_OUT_OF_INDEXES;
    }
}
