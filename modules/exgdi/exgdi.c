/*===========================================================================
  exgdi.c -- ExGdi.dll, the gdi32.dll extension module of ExWrapper.

  First batch: the bitmap-bits size calculator and the bitmap/brush attribute
  accessors that gdi32 gained after Windows 2000.

    * GdiGetBitmapBitsSize    -- byte size of a DIB's pixel data.
    * Get/Set/ClearBitmapAttributes and the matching Brush functions -- a small
      per-handle attribute word, stored in a side table because Windows 2000's
      GDI objects have no field for it. The round-trip contract (what you set is
      what you get) is preserved exactly.

  DdEntry1 .. DdEntry56, Windows XP's DirectDraw / Direct3D kernel entry points
  that XP's d3d8thk.dll (and through it Direct3D 9) imports, are in
  exgdi_ddentry.c. GdiDrawStream, which XP's visual-style engine draws with, is
  not provided: ExUxTheme never loads a visual style.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);

/*===========================================================================
  GdiGetBitmapBitsSize -- number of bytes occupied by a DIB's pixel data.

  If the header already records an image size (as compressed formats do), that
  is authoritative. Otherwise the size is rows * stride, where each row is
  padded up to a 4-byte boundary -- the standard DIB layout.
===========================================================================*/
typedef struct _BITMAPINFOHEADER {
    DWORD biSize;
    LONG  biWidth;
    LONG  biHeight;
    WORD  biPlanes;
    WORD  biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    LONG  biXPelsPerMeter;
    LONG  biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
} BITMAPINFOHEADER;

#define BI_RGB 0

DWORD WINAPI ExGdiGdiGetBitmapBitsSize(BITMAPINFOHEADER *pbmi)
{
    LONG  width, height;
    DWORD bitsPerPixel, strideBytes;

    if (pbmi == NULL)
        return 0;

    /* A pre-recorded image size wins (required for compressed DIBs). */
    if (pbmi->biSizeImage != 0 && pbmi->biCompression != BI_RGB)
        return pbmi->biSizeImage;

    width  = pbmi->biWidth;
    height = (pbmi->biHeight < 0) ? -pbmi->biHeight : pbmi->biHeight; /* top-down */
    bitsPerPixel = (DWORD)pbmi->biBitCount * (pbmi->biPlanes ? pbmi->biPlanes : 1);

    /* Each scan line is padded to a multiple of 4 bytes. */
    strideBytes = (((DWORD)width * bitsPerPixel + 31) / 32) * 4;
    return strideBytes * (DWORD)height;
}

/*===========================================================================
  Bitmap / brush attribute side table.

  A fixed set of slots maps a GDI handle to its attribute word. Access is
  serialised with a tiny spinlock. A handle not present reads as 0, matching a
  fresh GDI object.
===========================================================================*/
#define EXGDI_ATTR_SLOTS 256

typedef struct {
    HANDLE handle;      /* NULL slot is free */
    DWORD  attributes;
} AttributeSlot;

static AttributeSlot g_bitmapAttrs[EXGDI_ATTR_SLOTS];
static AttributeSlot g_brushAttrs[EXGDI_ATTR_SLOTS];
static LONG volatile g_attrLock = 0;

static void AttrLock(void)   { while (InterlockedExchange(&g_attrLock, 1) != 0) { } }
static void AttrUnlock(void) { InterlockedExchange(&g_attrLock, 0); }

/* Find the slot holding 'handle', or the first free slot if 'allocate'. */
static AttributeSlot *FindSlot(AttributeSlot *table, HANDLE handle, BOOL allocate)
{
    int i, freeIndex = -1;
    for (i = 0; i < EXGDI_ATTR_SLOTS; i++) {
        if (table[i].handle == handle)
            return &table[i];
        if (freeIndex < 0 && table[i].handle == NULL)
            freeIndex = i;
    }
    if (allocate && freeIndex >= 0) {
        table[freeIndex].handle = handle;
        table[freeIndex].attributes = 0;
        return &table[freeIndex];
    }
    return NULL;
}

/* The three operations are identical for bitmaps and brushes, so one helper
   serves both via the table pointer. 'op' selects get(0)/set(1)/clear(2). */
static DWORD AttributeOperation(AttributeSlot *table, HANDLE handle, DWORD flags, int op)
{
    AttributeSlot *slot;
    DWORD previous = 0;

    if (handle == NULL)
        return 0;

    AttrLock();
    slot = FindSlot(table, handle, (op != 0) /* allocate on set/clear */);
    if (slot != NULL) {
        previous = slot->attributes;
        if (op == 1) slot->attributes |= flags;        /* set   */
        else if (op == 2) slot->attributes &= ~flags;  /* clear */
    }
    AttrUnlock();
    return previous;
}

DWORD WINAPI ExGdiGetBitmapAttributes(HANDLE hbm)            { return AttributeOperation(g_bitmapAttrs, hbm, 0, 0); }
DWORD WINAPI ExGdiSetBitmapAttributes(HANDLE hbm, DWORD f)   { return AttributeOperation(g_bitmapAttrs, hbm, f, 1); }
DWORD WINAPI ExGdiClearBitmapAttributes(HANDLE hbm, DWORD f) { return AttributeOperation(g_bitmapAttrs, hbm, f, 2); }
DWORD WINAPI ExGdiGetBrushAttributes(HANDLE hbr)            { return AttributeOperation(g_brushAttrs, hbr, 0, 0); }
DWORD WINAPI ExGdiSetBrushAttributes(HANDLE hbr, DWORD f)   { return AttributeOperation(g_brushAttrs, hbr, f, 1); }
DWORD WINAPI ExGdiClearBrushAttributes(HANDLE hbr, DWORD f) { return AttributeOperation(g_brushAttrs, hbr, f, 2); }

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
