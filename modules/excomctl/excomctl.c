/*===========================================================================
  excomctl.c -- ExComctl.dll, the comctl32.dll extension module of ExWrapper.

  Implements the Dynamic Pointer Array (DPA) and Dynamic Structure Array (DSA)
  container APIs that comctl32 exposed by ordinal/name after Windows 2000.
  These are self-contained, general-purpose growable collections; the
  implementations here are complete and allocate through the Win32 local heap
  that Windows 2000 has always provided.

  A DPA stores an array of pointers. A DSA stores an array of fixed-size items
  by value (copying them in and out). Both grow automatically in chunks of a
  caller-chosen size.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Local-heap allocation primitives (present on every Windows 2000).
---------------------------------------------------------------------------*/
#define LMEM_FIXED    0x0000
#define LMEM_ZEROINIT 0x0040
__declspec(dllimport) PVOID WINAPI LocalAlloc(UINT uFlags, SIZE_T uBytes);
__declspec(dllimport) PVOID WINAPI LocalReAlloc(PVOID hMem, SIZE_T uBytes, UINT uFlags);
__declspec(dllimport) PVOID WINAPI LocalFree(PVOID hMem);

/* Comparison and enumeration callbacks, matching the comctl32 prototypes. */
typedef INT (CALLBACK *PFNDPACOMPARE)(PVOID p1, PVOID p2, LPARAM lParam);
typedef INT (CALLBACK *PFNDPAENUM)(PVOID p, PVOID pData);
typedef INT (CALLBACK *PFNDSAENUM)(PVOID p, PVOID pData);

/*===========================================================================
  Dynamic Pointer Array (DPA)
===========================================================================*/
typedef struct _DPA {
    INT    count;        /* number of pointers currently stored      */
    PVOID *pointers;     /* the pointer array (may be NULL when empty) */
    INT    capacity;     /* allocated slots                           */
    INT    grow;         /* growth granularity                        */
} DPA, *HDPA;

/* Ensure the array can hold at least 'needed' pointers; grow if necessary. */
static BOOL DpaEnsureCapacity(HDPA dpa, INT needed)
{
    INT newCapacity;
    PVOID *resized;

    if (needed <= dpa->capacity)
        return TRUE;

    newCapacity = dpa->capacity + (dpa->grow > 0 ? dpa->grow : 1);
    if (newCapacity < needed)
        newCapacity = needed;

    if (dpa->pointers == NULL)
        resized = (PVOID *)LocalAlloc(LMEM_FIXED, (SIZE_T)newCapacity * sizeof(PVOID));
    else
        resized = (PVOID *)LocalReAlloc(dpa->pointers,
                                        (SIZE_T)newCapacity * sizeof(PVOID), 0x0002 /*LMEM_MOVEABLE*/);
    if (resized == NULL)
        return FALSE;

    dpa->pointers = resized;
    dpa->capacity = newCapacity;
    return TRUE;
}

HDPA WINAPI ExComctlDPA_Create(INT cItemGrow)
{
    HDPA dpa = (HDPA)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(DPA));
    if (dpa != NULL)
        dpa->grow = (cItemGrow > 0) ? cItemGrow : 1;
    return dpa;
}

BOOL WINAPI ExComctlDPA_Destroy(HDPA hdpa)
{
    if (hdpa == NULL)
        return FALSE;
    if (hdpa->pointers != NULL)
        LocalFree(hdpa->pointers);
    LocalFree(hdpa);
    return TRUE;
}

PVOID WINAPI ExComctlDPA_GetPtr(HDPA hdpa, INT index)
{
    if (hdpa == NULL || index < 0 || index >= hdpa->count)
        return NULL;
    return hdpa->pointers[index];
}

INT WINAPI ExComctlDPA_InsertPtr(HDPA hdpa, INT index, PVOID p)
{
    INT i;
    if (hdpa == NULL)
        return -1;
    if (index < 0 || index > hdpa->count)     /* clamp to append */
        index = hdpa->count;
    if (!DpaEnsureCapacity(hdpa, hdpa->count + 1))
        return -1;
    for (i = hdpa->count; i > index; i--)     /* shift up to open a slot */
        hdpa->pointers[i] = hdpa->pointers[i - 1];
    hdpa->pointers[index] = p;
    hdpa->count++;
    return index;
}

BOOL WINAPI ExComctlDPA_SetPtr(HDPA hdpa, INT index, PVOID p)
{
    if (hdpa == NULL || index < 0)
        return FALSE;
    /* Setting at or beyond the end extends the array, zero-filling any gap. */
    if (!DpaEnsureCapacity(hdpa, index + 1))
        return FALSE;
    while (hdpa->count <= index)
        hdpa->pointers[hdpa->count++] = NULL;
    hdpa->pointers[index] = p;
    return TRUE;
}

PVOID WINAPI ExComctlDPA_DeletePtr(HDPA hdpa, INT index)
{
    PVOID removed;
    INT i;
    if (hdpa == NULL || index < 0 || index >= hdpa->count)
        return NULL;
    removed = hdpa->pointers[index];
    for (i = index; i < hdpa->count - 1; i++)  /* shift down over the hole */
        hdpa->pointers[i] = hdpa->pointers[i + 1];
    hdpa->count--;
    return removed;
}

BOOL WINAPI ExComctlDPA_DeleteAllPtrs(HDPA hdpa)
{
    if (hdpa == NULL)
        return FALSE;
    hdpa->count = 0;
    return TRUE;
}

/* Insertion sort using the caller's comparison; stable and allocation-free,
   which suits the small arrays these containers typically hold. */
BOOL WINAPI ExComctlDPA_Sort(HDPA hdpa, PFNDPACOMPARE compare, LPARAM lParam)
{
    INT i, j;
    if (hdpa == NULL || compare == NULL)
        return FALSE;
    for (i = 1; i < hdpa->count; i++) {
        PVOID key = hdpa->pointers[i];
        j = i - 1;
        while (j >= 0 && compare(hdpa->pointers[j], key, lParam) > 0) {
            hdpa->pointers[j + 1] = hdpa->pointers[j];
            j--;
        }
        hdpa->pointers[j + 1] = key;
    }
    return TRUE;
}

/* Find an element equal to pFind. DPAS_SORTED (0x0001) selects a binary search
   over an already-sorted array; otherwise a linear scan is used. Returns the
   index or -1. */
#define DPAS_SORTED 0x0001
INT WINAPI ExComctlDPA_Search(HDPA hdpa, PVOID pFind, INT iStart,
                              PFNDPACOMPARE compare, LPARAM lParam, UINT options)
{
    INT i;
    if (hdpa == NULL || compare == NULL)
        return -1;

    if (options & DPAS_SORTED) {
        INT low = (iStart > 0) ? iStart : 0;
        INT high = hdpa->count - 1;
        while (low <= high) {
            INT mid = low + (high - low) / 2;
            INT cmp = compare(hdpa->pointers[mid], pFind, lParam);
            if (cmp == 0) return mid;
            if (cmp < 0) low = mid + 1;
            else         high = mid - 1;
        }
        return -1;
    }

    for (i = (iStart > 0) ? iStart : 0; i < hdpa->count; i++)
        if (compare(hdpa->pointers[i], pFind, lParam) == 0)
            return i;
    return -1;
}

INT WINAPI ExComctlDPA_EnumCallback(HDPA hdpa, PFNDPAENUM callback, PVOID pData)
{
    INT i;
    if (hdpa == NULL || callback == NULL)
        return 0;
    for (i = 0; i < hdpa->count; i++)
        if (callback(hdpa->pointers[i], pData) == 0)
            break;                               /* callback asked to stop */
    return 0;
}

VOID WINAPI ExComctlDPA_DestroyCallback(HDPA hdpa, PFNDPAENUM callback, PVOID pData)
{
    if (hdpa == NULL)
        return;
    if (callback != NULL)
        ExComctlDPA_EnumCallback(hdpa, callback, pData);
    ExComctlDPA_Destroy(hdpa);
}

/*===========================================================================
  Dynamic Structure Array (DSA) -- stores fixed-size items by value.
===========================================================================*/
typedef struct _DSA {
    INT   count;
    INT   itemSize;      /* bytes per item */
    BYTE *items;         /* contiguous item storage */
    INT   capacity;      /* allocated item slots */
    INT   grow;
} DSA, *HDSA;

static BOOL DsaEnsureCapacity(HDSA dsa, INT needed)
{
    INT newCapacity;
    BYTE *resized;
    if (needed <= dsa->capacity)
        return TRUE;
    newCapacity = dsa->capacity + (dsa->grow > 0 ? dsa->grow : 1);
    if (newCapacity < needed)
        newCapacity = needed;
    if (dsa->items == NULL)
        resized = (BYTE *)LocalAlloc(LMEM_FIXED, (SIZE_T)newCapacity * dsa->itemSize);
    else
        resized = (BYTE *)LocalReAlloc(dsa->items,
                                       (SIZE_T)newCapacity * dsa->itemSize, 0x0002);
    if (resized == NULL)
        return FALSE;
    dsa->items = resized;
    dsa->capacity = newCapacity;
    return TRUE;
}

HDSA WINAPI ExComctlDSA_Create(INT cbItem, INT cItemGrow)
{
    HDSA dsa;
    if (cbItem <= 0)
        return NULL;
    dsa = (HDSA)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(DSA));
    if (dsa != NULL) {
        dsa->itemSize = cbItem;
        dsa->grow = (cItemGrow > 0) ? cItemGrow : 1;
    }
    return dsa;
}

BOOL WINAPI ExComctlDSA_Destroy(HDSA hdsa)
{
    if (hdsa == NULL)
        return FALSE;
    if (hdsa->items != NULL)
        LocalFree(hdsa->items);
    LocalFree(hdsa);
    return TRUE;
}

PVOID WINAPI ExComctlDSA_GetItemPtr(HDSA hdsa, INT index)
{
    if (hdsa == NULL || index < 0 || index >= hdsa->count)
        return NULL;
    return hdsa->items + (SIZE_T)index * hdsa->itemSize;
}

INT WINAPI ExComctlDSA_InsertItem(HDSA hdsa, INT index, PVOID pItem)
{
    INT i;
    BYTE *src, *dst;
    if (hdsa == NULL || pItem == NULL)
        return -1;
    if (index < 0 || index > hdsa->count)
        index = hdsa->count;
    if (!DsaEnsureCapacity(hdsa, hdsa->count + 1))
        return -1;
    /* Shift items above the insertion point up by one slot. */
    for (i = hdsa->count; i > index; i--) {
        dst = hdsa->items + (SIZE_T)i * hdsa->itemSize;
        src = hdsa->items + (SIZE_T)(i - 1) * hdsa->itemSize;
        { INT b; for (b = 0; b < hdsa->itemSize; b++) dst[b] = src[b]; }
    }
    dst = hdsa->items + (SIZE_T)index * hdsa->itemSize;
    { INT b; const BYTE *s = (const BYTE *)pItem; for (b = 0; b < hdsa->itemSize; b++) dst[b] = s[b]; }
    hdsa->count++;
    return index;
}

BOOL WINAPI ExComctlDSA_DeleteAllItems(HDSA hdsa)
{
    if (hdsa == NULL)
        return FALSE;
    hdsa->count = 0;
    return TRUE;
}

VOID WINAPI ExComctlDSA_DestroyCallback(HDSA hdsa, PFNDSAENUM callback, PVOID pData)
{
    if (hdsa == NULL)
        return;
    if (callback != NULL) {
        INT i;
        for (i = 0; i < hdsa->count; i++)
            if (callback(hdsa->items + (SIZE_T)i * hdsa->itemSize, pData) == 0)
                break;
    }
    ExComctlDSA_Destroy(hdsa);
}

/*===========================================================================
  Str_SetPtrW -- set a heap-allocated wide string pointer, freeing the old one.

  *ppszCurrent is updated to a fresh copy of pszNew (or NULL to clear it).
  Returns TRUE on success.
===========================================================================*/
BOOL WINAPI ExComctlStr_SetPtrW(LPWSTR *ppszCurrent, LPCWSTR pszNew)
{
    if (ppszCurrent == NULL)
        return FALSE;

    if (pszNew == NULL) {
        if (*ppszCurrent != NULL) { LocalFree(*ppszCurrent); *ppszCurrent = NULL; }
        return TRUE;
    } else {
        INT length = 0;
        LPWSTR copy;
        while (pszNew[length] != 0) length++;
        copy = (LPWSTR)LocalAlloc(LMEM_FIXED, (SIZE_T)(length + 1) * sizeof(WCHAR));
        if (copy == NULL)
            return FALSE;
        { INT i; for (i = 0; i <= length; i++) copy[i] = pszNew[i]; }
        if (*ppszCurrent != NULL)
            LocalFree(*ppszCurrent);
        *ppszCurrent = copy;
        return TRUE;
    }
}

/*===========================================================================
  Window subclassing: SetWindowSubclass / GetWindowSubclass /
  RemoveWindowSubclass / DefSubclassProc.

  comctl32 v5.8 introduced a reference-counted subclassing scheme that lets
  several independent components subclass one window without clobbering each
  other's window procedure. Windows 2000's comctl32 predates it.

  The implementation is the classic one and uses only primitives Windows 2000
  provides: each subclassed window keeps a header (stored as a window property)
  holding the original window procedure and an ordered list of
  {procedure, id, refData} entries. A single master procedure is installed with
  SetWindowLongW; when a message arrives it walks the list in order, each
  subclass calling DefSubclassProc to pass control to the next entry and finally
  to the original procedure. On WM_NCDESTROY the header is torn down and the
  original procedure restored.
===========================================================================*/
typedef ULONG_PTR UINT_PTR;
typedef ULONG_PTR DWORD_PTR;
typedef LONG_PTR  LRESULT;
typedef UINT_PTR  WPARAM;
typedef HANDLE    HWND;
typedef LRESULT (CALLBACK *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (CALLBACK *SUBCLASSPROC)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);

__declspec(dllimport) LONG    WINAPI SetWindowLongW(HWND, INT, LONG);
__declspec(dllimport) LRESULT WINAPI CallWindowProcW(WNDPROC, HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) LRESULT WINAPI DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) HANDLE  WINAPI GetPropW(HWND, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetPropW(HWND, LPCWSTR, HANDLE);
__declspec(dllimport) HANDLE  WINAPI RemovePropW(HWND, LPCWSTR);

#define GWL_WNDPROC   (-4)
#define WM_NCDESTROY  0x0082
#define SUBCLASS_MAX  32

typedef struct { SUBCLASSPROC proc; UINT_PTR id; DWORD_PTR ref; } SUBCLASS_ENTRY;
typedef struct {
    WNDPROC        originalProc;              /* the window's proc before subclassing */
    INT            count;                     /* number of installed subclasses        */
    INT            cursor;                    /* next entry DefSubclassProc will call   */
    SUBCLASS_ENTRY entries[SUBCLASS_MAX];
} SUBCLASS_HEADER;

/* Property name (built element-by-element so it needs no wide literal). */
static const WCHAR kSubclassProp[] = {'E','x','W','r','a','p','S','u','b','c','l','s',0};

/* Call the entry at the header's cursor, advancing it; at the end of the list
   fall through to the original window procedure. */
static LRESULT DispatchSubclass(HWND hwnd, SUBCLASS_HEADER *hdr, UINT msg, WPARAM wp, LPARAM lp)
{
    if (hdr->cursor < hdr->count) {
        SUBCLASS_ENTRY entry = hdr->entries[hdr->cursor];
        hdr->cursor++;
        return entry.proc(hwnd, msg, wp, lp, entry.id, entry.ref);
    }
    if (hdr->originalProc != NULL)
        return CallWindowProcW(hdr->originalProc, hwnd, msg, wp, lp);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* The single procedure installed on every subclassed window. */
static LRESULT CALLBACK MasterSubclassProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    SUBCLASS_HEADER *hdr = (SUBCLASS_HEADER *)GetPropW(hwnd, kSubclassProp);
    INT savedCursor;
    LRESULT result;
    WNDPROC original;

    if (hdr == NULL)
        return DefWindowProcW(hwnd, msg, wp, lp);

    savedCursor = hdr->cursor;        /* support re-entrant messages */
    hdr->cursor = 0;
    result = DispatchSubclass(hwnd, hdr, msg, wp, lp);
    hdr->cursor = savedCursor;

    if (msg == WM_NCDESTROY) {        /* window going away: tear the chain down */
        original = hdr->originalProc;
        RemovePropW(hwnd, kSubclassProp);
        LocalFree(hdr);
        if (original != NULL)
            SetWindowLongW(hwnd, GWL_WNDPROC, (LONG)(LONG_PTR)original);
    }
    return result;
}

BOOL WINAPI ExComctlSetWindowSubclass(HWND hwnd, SUBCLASSPROC proc, UINT_PTR id, DWORD_PTR ref)
{
    SUBCLASS_HEADER *hdr;
    INT i;

    if (hwnd == NULL || proc == NULL)
        return FALSE;

    hdr = (SUBCLASS_HEADER *)GetPropW(hwnd, kSubclassProp);
    if (hdr == NULL) {
        hdr = (SUBCLASS_HEADER *)LocalAlloc(LMEM_ZEROINIT, sizeof(SUBCLASS_HEADER));
        if (hdr == NULL)
            return FALSE;
        hdr->originalProc = (WNDPROC)(LONG_PTR)SetWindowLongW(hwnd, GWL_WNDPROC,
                                                              (LONG)(LONG_PTR)MasterSubclassProc);
        if (!SetPropW(hwnd, kSubclassProp, (HANDLE)hdr)) {
            SetWindowLongW(hwnd, GWL_WNDPROC, (LONG)(LONG_PTR)hdr->originalProc);
            LocalFree(hdr);
            return FALSE;
        }
    }

    /* If this (proc,id) pair is already installed, just refresh its refData. */
    for (i = 0; i < hdr->count; i++)
        if (hdr->entries[i].proc == proc && hdr->entries[i].id == id) {
            hdr->entries[i].ref = ref;
            return TRUE;
        }

    if (hdr->count >= SUBCLASS_MAX)
        return FALSE;
    hdr->entries[hdr->count].proc = proc;
    hdr->entries[hdr->count].id   = id;
    hdr->entries[hdr->count].ref  = ref;
    hdr->count++;
    return TRUE;
}

BOOL WINAPI ExComctlGetWindowSubclass(HWND hwnd, SUBCLASSPROC proc, UINT_PTR id, DWORD_PTR *pRef)
{
    SUBCLASS_HEADER *hdr;
    INT i;
    if (hwnd == NULL || proc == NULL)
        return FALSE;
    hdr = (SUBCLASS_HEADER *)GetPropW(hwnd, kSubclassProp);
    if (hdr == NULL)
        return FALSE;
    for (i = 0; i < hdr->count; i++)
        if (hdr->entries[i].proc == proc && hdr->entries[i].id == id) {
            if (pRef != NULL) *pRef = hdr->entries[i].ref;
            return TRUE;
        }
    return FALSE;
}

BOOL WINAPI ExComctlRemoveWindowSubclass(HWND hwnd, SUBCLASSPROC proc, UINT_PTR id)
{
    SUBCLASS_HEADER *hdr;
    INT i, j;
    if (hwnd == NULL || proc == NULL)
        return FALSE;
    hdr = (SUBCLASS_HEADER *)GetPropW(hwnd, kSubclassProp);
    if (hdr == NULL)
        return TRUE;                   /* nothing installed: already removed */

    for (i = 0; i < hdr->count; i++) {
        if (hdr->entries[i].proc == proc && hdr->entries[i].id == id) {
            for (j = i; j < hdr->count - 1; j++)
                hdr->entries[j] = hdr->entries[j + 1];
            hdr->count--;
            if (hdr->cursor > i) hdr->cursor--;   /* keep an in-flight walk aligned */
            break;
        }
    }

    if (hdr->count == 0) {             /* last one gone: restore + tear down */
        WNDPROC original = hdr->originalProc;
        RemovePropW(hwnd, kSubclassProp);
        LocalFree(hdr);
        if (original != NULL)
            SetWindowLongW(hwnd, GWL_WNDPROC, (LONG)(LONG_PTR)original);
    }
    return TRUE;
}

LRESULT WINAPI ExComctlDefSubclassProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    SUBCLASS_HEADER *hdr = (SUBCLASS_HEADER *)GetPropW(hwnd, kSubclassProp);
    if (hdr == NULL)
        return DefWindowProcW(hwnd, msg, wp, lp);
    return DispatchSubclass(hwnd, hdr, msg, wp, lp);
}

/*===========================================================================
  Most-Recently-Used (MRU) string lists: CreateMRUListW / AddMRUStringW /
  EnumMRUListW / FreeMRUList.

  An MRU list persists a bounded, ordered set of strings under a registry key.
  The on-disk layout is the documented comctl32 one, so a list written here is
  read correctly by the native control and vice versa: each item is a REG_SZ
  value named by a single letter ("a", "b", …), and a REG_SZ value "MRUList"
  holds the letters in most-recent-first order. Adding an existing string
  promotes it to the front; adding a new one past the capacity evicts the
  least-recently-used slot.
===========================================================================*/
typedef HANDLE HKEY;
typedef INT (CALLBACK *MRUCMPPROCW)(LPCWSTR, LPCWSTR);

typedef struct _MRUINFOW {
    DWORD       cbSize;
    UINT        uMax;
    DWORD       fFlags;
    HKEY        hKey;
    LPCWSTR     lpszSubKey;
    MRUCMPPROCW lpfnCompare;
} MRUINFOW;

__declspec(dllimport) LONG WINAPI RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD,
                               PVOID, HKEY *, PDWORD);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HKEY, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY);
__declspec(dllimport) INT  WINAPI lstrcmpiW(LPCWSTR, LPCWSTR);

#define REG_SZ_TYPE         1
#define KEY_READ_WRITE      0x2001F
#define MRU_MAX_SLOTS       26        /* one per letter a..z */

/* The persisted order-list value name, built without a wide literal. */
static const WCHAR kMRUListValue[] = {'M','R','U','L','i','s','t',0};

/* Runtime handle returned to callers. */
typedef struct _MRULIST {
    HKEY        regKey;
    UINT        maxItems;
    DWORD       flags;
    MRUCMPPROCW compare;
    WCHAR       order[MRU_MAX_SLOTS + 2];   /* order letters + terminator */
    INT         slotCount;
} MRULIST;

/* Read the string stored under a one-letter value; return its length in
   characters, or -1 if absent. */
static INT MruReadSlot(MRULIST *m, WCHAR letter, WCHAR *buffer, INT bufChars)
{
    WCHAR name[2];
    DWORD type = 0, size = (DWORD)(bufChars * (INT)sizeof(WCHAR));
    INT length;
    name[0] = letter; name[1] = 0;
    if (RegQueryValueExW(m->regKey, name, NULL, &type, (BYTE *)buffer, &size) != 0 || type != REG_SZ_TYPE)
        return -1;
    length = (INT)(size / sizeof(WCHAR));
    if (length > 0 && buffer[length - 1] == 0) length--;   /* drop counted NUL */
    return length;
}

/* Write a string under a one-letter value. */
static void MruWriteSlot(MRULIST *m, WCHAR letter, LPCWSTR text)
{
    WCHAR name[2];
    INT length = 0;
    name[0] = letter; name[1] = 0;
    while (text[length]) length++;
    RegSetValueExW(m->regKey, name, 0, REG_SZ_TYPE,
                   (const BYTE *)text, (DWORD)((length + 1) * (INT)sizeof(WCHAR)));
}

/* Persist the current order string to the "MRUList" value. */
static void MruWriteOrder(MRULIST *m)
{
    RegSetValueExW(m->regKey, kMRUListValue, 0, REG_SZ_TYPE,
                   (const BYTE *)m->order, (DWORD)((m->slotCount + 1) * (INT)sizeof(WCHAR)));
}

/* Lowest letter a..z not currently present in the order list. */
static WCHAR MruUnusedLetter(MRULIST *m)
{
    WCHAR c;
    INT i;
    for (c = L'a'; c <= L'z'; c++) {
        BOOL used = FALSE;
        for (i = 0; i < m->slotCount; i++) if (m->order[i] == c) { used = TRUE; break; }
        if (!used) return c;
    }
    return L'a';
}

PVOID WINAPI ExComctlCreateMRUListW(const MRUINFOW *info)
{
    HKEY key;
    DWORD disposition;
    MRULIST *m;
    WCHAR orderBuffer[MRU_MAX_SLOTS + 2];
    DWORD type = 0, size = (DWORD)sizeof(orderBuffer);

    if (info == NULL || info->hKey == NULL || info->lpszSubKey == NULL)
        return NULL;
    if (RegCreateKeyExW(info->hKey, info->lpszSubKey, 0, NULL, 0,
                        KEY_READ_WRITE, NULL, &key, &disposition) != 0)
        return NULL;

    m = (MRULIST *)LocalAlloc(LMEM_ZEROINIT, sizeof(MRULIST));
    if (m == NULL) { RegCloseKey(key); return NULL; }

    m->regKey   = key;
    m->maxItems = (info->uMax == 0 || info->uMax > MRU_MAX_SLOTS) ? MRU_MAX_SLOTS : info->uMax;
    m->flags    = info->fFlags;
    m->compare  = info->lpfnCompare;

    /* Resume any existing order. */
    if (RegQueryValueExW(key, kMRUListValue, NULL, &type, (BYTE *)orderBuffer, &size) == 0 &&
        type == REG_SZ_TYPE) {
        INT i = 0;
        while (orderBuffer[i] && i < MRU_MAX_SLOTS) { m->order[i] = orderBuffer[i]; i++; }
        m->order[i] = 0;
        m->slotCount = i;
    }
    return m;
}

INT WINAPI ExComctlAddMRUStringW(PVOID hList, LPCWSTR text)
{
    MRULIST *m = (MRULIST *)hList;
    WCHAR existing[260];
    WCHAR letter = 0;
    INT i, matchPos = -1;

    if (m == NULL || text == NULL)
        return -1;

    /* Already present? Find its slot. */
    for (i = 0; i < m->slotCount; i++) {
        if (MruReadSlot(m, m->order[i], existing, 260) >= 0) {
            BOOL equal = m->compare ? (m->compare(existing, text) == 0)
                                    : (lstrcmpiW(existing, text) == 0);
            if (equal) { matchPos = i; letter = m->order[i]; break; }
        }
    }

    if (matchPos >= 0) {
        /* Promote the matching letter to the front. */
        for (i = matchPos; i > 0; i--) m->order[i] = m->order[i - 1];
        m->order[0] = letter;
    } else if (m->slotCount < (INT)m->maxItems) {
        /* Fresh slot. */
        letter = MruUnusedLetter(m);
        MruWriteSlot(m, letter, text);
        for (i = m->slotCount; i > 0; i--) m->order[i] = m->order[i - 1];
        m->order[0] = letter;
        m->slotCount++;
        m->order[m->slotCount] = 0;
    } else {
        /* At capacity: overwrite the least-recently-used (last) slot. */
        letter = m->order[m->slotCount - 1];
        MruWriteSlot(m, letter, text);
        for (i = m->slotCount - 1; i > 0; i--) m->order[i] = m->order[i - 1];
        m->order[0] = letter;
    }

    MruWriteOrder(m);
    return (INT)(letter - L'a');
}

INT WINAPI ExComctlEnumMRUListW(PVOID hList, INT item, PVOID buffer, UINT bufChars)
{
    MRULIST *m = (MRULIST *)hList;
    WCHAR value[260];
    INT length, i, copy;
    WCHAR *out = (WCHAR *)buffer;

    if (m == NULL || item < 0 || item >= m->slotCount)
        return -1;
    length = MruReadSlot(m, m->order[item], value, 260);
    if (length < 0)
        return -1;
    if (buffer == NULL)
        return length;                       /* report required length */

    copy = (length < (INT)bufChars - 1) ? length : (INT)bufChars - 1;
    if (copy < 0) copy = 0;
    for (i = 0; i < copy; i++) out[i] = value[i];
    if (bufChars > 0) out[copy] = 0;
    return length;
}

VOID WINAPI ExComctlFreeMRUList(PVOID hList)
{
    MRULIST *m = (MRULIST *)hList;
    if (m == NULL) return;
    RegCloseKey(m->regKey);
    LocalFree(m);
}

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
