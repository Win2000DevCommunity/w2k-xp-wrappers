/*===========================================================================
  exoleaut.c -- ExOleaut.dll, the oleaut32.dll extension module of
                ExWrapper: module entry, SetOaNoCache and the BSTR
                allocation routines it governs.

  WHAT EXOLEAUT ADDS TO WINDOWS 2000'S OLE AUTOMATION
  ---------------------------------------------------
    * The 64-bit integer VARIANT types VT_I8 / VT_UI8 of Windows XP: the 55
      conversion entry points (exoleaut_int64.c) and their handling in the
      Variant and SafeArray functions (exoleaut_variant.c,
      exoleaut_safearray.c). See exoleaut_private.h for how programs reach
      them through the augmented oleaut32.
    * SetOaNoCache (oleaut32 ordinal 327), below.

  SETOANOCACHE AND ORDINAL 327
  ----------------------------
  oleaut32 keeps the blocks of freed BSTRs in a per-thread cache and hands
  them out again. Windows XP added SetOaNoCache(), which switches that cache
  off for the process: from then on SysFreeString gives the memory straight
  back to the COM task allocator and SysAllocString* take it straight from
  there. Programs call it to keep freed strings from piling up (Firefox and
  its descendants such as Mypal do so at start-up: ipc/mscom's process
  runtime calls ::SetOaNoCache()), and import it BY ORDINAL: 327, which is
  an empty slot in Windows 2000's oleaut32, so the Windows 2000 loader
  refuses to start such a program ("The ordinal 327 could not be located").

  Earlier ExWrapper releases filled ordinal 327 with VarDateFromUdateEx. That
  was a mistake: VarDateFromUdateEx is ordinal 319 on Windows 2000 and XP
  alike (Windows 2000 exports it already), and ordinal 327 is SetOaNoCache
  on Windows XP SP3 (oleaut32 5.1.2600.5512, 0x7718e742). Binding a
  parameterless call to a routine that takes four parameters and pops
  sixteen bytes on return corrupts the caller's stack. Ordinal 327 now
  leads to SetOaNoCache, with Windows XP's meaning.

  How the switch works here, as on XP: SetOaNoCache sets a process-wide flag
  (XP 0x771a1014). The augmented oleaut32 sends SysAllocString,
  SysAllocStringLen, SysAllocStringByteLen, SysReAllocString,
  SysReAllocStringLen and SysFreeString here; while the flag is clear they
  go to the genuine Windows 2000 routines untouched, and once it is set they
  allocate from and free to the COM task allocator directly, sized and laid
  out exactly as XP lays out a BSTR (a 32-bit byte count, the characters, a
  terminating NUL, the block rounded to 16 bytes). Windows 2000's cache
  takes its blocks from the same task allocator, so a string allocated on
  either side may be freed on the other. Strings oleaut32 allocates for
  itself (inside its conversion routines, for instance) still pass through
  its cache, which Windows 2000 cannot switch off; that only changes when
  memory is returned, never what a program sees.
===========================================================================*/
#include "exoleaut_private.h"

/* The compiler references _fltused from any module that handles floating
   point (the 64-bit integer conversions to and from float, double, DATE and
   CY); this DLL has no C run-time to provide it, so the marker is defined
   here. Only its existence matters. */
int _fltused = 0x9875;

__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value);

/* The COM task allocator (IMalloc), through the slots this file calls. */
typedef struct _EX_MALLOC EX_MALLOC;
typedef struct _EX_MALLOC_VTBL {
    HRESULT (WINAPI *QueryInterface)(EX_MALLOC *self, const EX_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EX_MALLOC *self);
    ULONG   (WINAPI *Release)(EX_MALLOC *self);
    void   *(WINAPI *Alloc)(EX_MALLOC *self, SIZE_T bytes);
    void   *(WINAPI *Realloc)(EX_MALLOC *self, void *block, SIZE_T bytes);
    void    (WINAPI *Free)(EX_MALLOC *self, void *block);
    SIZE_T  (WINAPI *GetSize)(EX_MALLOC *self, void *block);
    int     (WINAPI *DidAlloc)(EX_MALLOC *self, void *block);
    void    (WINAPI *HeapMinimize)(EX_MALLOC *self);
} EX_MALLOC_VTBL;
struct _EX_MALLOC { const EX_MALLOC_VTBL *vtbl; };

#define MEMCTX_TASK 1
__declspec(dllimport) HRESULT WINAPI CoGetMalloc(DWORD memoryContext, EX_MALLOC **allocator);

/* Set by SetOaNoCache; never cleared (XP has no way to clear it either). */
static LONG volatile g_bstrCacheDisabled;

/* The size of the block XP allocates for a BSTR of `bytes` bytes: the
   32-bit length prefix, the bytes, a two-byte terminator, rounded up to a
   multiple of 16 -- (bytes + 0x15) & ~0xF. */
static SIZE_T BstrBlockSize(ULONG bytes) { return (SIZE_T)((bytes + 0x15) & ~0xFUL); }

static ULONG WideLength(const WCHAR *text)
{
    const WCHAR *end = text;
    while (*end != 0) end++;
    return (ULONG)(end - text);
}

/* A block from the task allocator, or NULL. */
static void *AllocateFromTaskAllocator(SIZE_T bytes)
{
    EX_MALLOC *allocator;
    void *block;
    if (EX_FAILED(CoGetMalloc(MEMCTX_TASK, &allocator))) return NULL;
    block = allocator->vtbl->Alloc(allocator, bytes);
    allocator->vtbl->Release(allocator);
    return block;
}

/*===========================================================================
  SetOaNoCache (oleaut32 ordinal 327; XP 0x7718e742)
===========================================================================*/
void WINAPI ExOleautSetOaNoCache(void)
{
    InterlockedExchange(&g_bstrCacheDisabled, 1);
}

/*===========================================================================
  The BSTR routines. While the cache is on: Windows 2000's own. Once
  SetOaNoCache has been called: Windows XP's, with the cache bypassed.
===========================================================================*/

/* XP 0x77124b39 */
BSTR WINAPI ExOleautSysAllocStringLen(LPCOLESTR text, UINT characters)
{
    ULONG *block;
    ULONG bytes;
    WCHAR *string;

    if (!g_bstrCacheDisabled) return EX_CALL_NATIVE(SysAllocStringLen, (text, characters), NULL);
    if (characters >= 0x80000000UL) return NULL;
    bytes = characters * 2;
    block = (ULONG *)AllocateFromTaskAllocator(BstrBlockSize(bytes));
    if (block == NULL) return NULL;
    block[0] = bytes;
    string = (WCHAR *)(block + 1);
    if (text != NULL) ExCopyBytes(string, text, bytes);
    string[characters] = 0;
    return string;
}

/* XP 0x77124ba2 */
BSTR WINAPI ExOleautSysAllocString(LPCOLESTR text)
{
    if (!g_bstrCacheDisabled) return EX_CALL_NATIVE(SysAllocString, (text), NULL);
    if (text == NULL) return NULL;
    return ExOleautSysAllocStringLen(text, WideLength(text));
}

/* XP 0x77124c35: a byte string, with a NUL byte after it and a NUL
   character at the next even offset. */
BSTR WINAPI ExOleautSysAllocStringByteLen(LPCSTR bytes, UINT byteCount)
{
    ULONG *block;
    BYTE *data;

    if (!g_bstrCacheDisabled) return EX_CALL_NATIVE(SysAllocStringByteLen, (bytes, byteCount), NULL);
    if (byteCount >= 0xFFFFFFFBUL) return NULL;
    block = (ULONG *)AllocateFromTaskAllocator(BstrBlockSize(byteCount));
    if (block == NULL) return NULL;
    block[0] = byteCount;
    data = (BYTE *)(block + 1);
    if (bytes != NULL) ExCopyBytes(data, bytes, byteCount);
    data[byteCount] = 0;
    *(WCHAR *)(data + ((byteCount + 1) & ~1UL)) = 0;
    return (BSTR)data;
}

/* XP 0x77124880 */
void WINAPI ExOleautSysFreeString(BSTR string)
{
    EX_MALLOC *allocator;

    if (!g_bstrCacheDisabled) {
        PFN_SysFreeString native = EX_NATIVE_ROUTINE(SysFreeString);
        if (native != NULL) native(string);
        return;
    }
    if (string == NULL) return;
    if (EX_FAILED(CoGetMalloc(MEMCTX_TASK, &allocator))) return;
    allocator->vtbl->Free(allocator, (ULONG *)string - 1);
    allocator->vtbl->Release(allocator);
}

/* XP 0x7712a3ec: an existing string's block is resized in place by the
   task allocator (keeping its contents when the new text IS the old
   string); a missing one is allocated. */
INT WINAPI ExOleautSysReAllocStringLen(BSTR *string, LPCOLESTR text, UINT characters)
{
    EX_MALLOC *allocator;
    ULONG *block;
    ULONG bytes;
    WCHAR *result;

    if (!g_bstrCacheDisabled) return EX_CALL_NATIVE(SysReAllocStringLen, (string, text, characters), FALSE);
    if (characters > 0x7FFFFFFFUL) return FALSE;
    bytes = characters * 2;
    if (EX_FAILED(CoGetMalloc(MEMCTX_TASK, &allocator))) return FALSE;
    if (*string != NULL) {
        if (text == *string) text = NULL;
        block = (ULONG *)allocator->vtbl->Realloc(allocator, (ULONG *)*string - 1, BstrBlockSize(bytes));
    } else {
        block = (ULONG *)allocator->vtbl->Alloc(allocator, BstrBlockSize(bytes));
    }
    allocator->vtbl->Release(allocator);
    if (block == NULL) return FALSE;
    block[0] = bytes;
    result = (WCHAR *)(block + 1);
    if (text != NULL) ExCopyBytes(result, text, bytes);
    result[characters] = 0;
    *string = result;
    return TRUE;
}

/* XP 0x7713de4f: no new text frees the string. */
INT WINAPI ExOleautSysReAllocString(BSTR *string, LPCOLESTR text)
{
    if (!g_bstrCacheDisabled) return EX_CALL_NATIVE(SysReAllocString, (string, text), FALSE);
    if (text == NULL) {
        ExOleautSysFreeString(*string);
        *string = NULL;
        return TRUE;
    }
    return ExOleautSysReAllocStringLen(string, text, WideLength(text));
}

/*===========================================================================
  DllEntry -- at process attach, resolve the genuine oleaut32 routines once
  (exoleaut_native.c explains why then).
===========================================================================*/
#define DLL_PROCESS_ATTACH 1

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) ExOleautNativeInitialize((HMODULE)instance);
    return TRUE;
}
