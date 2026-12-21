/*===========================================================================
  exgdi.c -- ExGdi.dll, the gdi32.dll extension module of ExWrapper.

  First batch: the bitmap-bits size calculator and the bitmap/brush attribute
  accessors that gdi32 gained after Windows 2000.

    * GdiGetBitmapBitsSize    -- byte size of a DIB's pixel data (Windows XP
      SP3's code; the augmented gdi32 exports it).
    * Get/Set/ClearBitmapAttributes and the matching Brush functions -- a small
      per-handle attribute word in a side table. NOT Windows XP's, and so not
      exported by the augmented gdi32: XP's SetBitmapAttributes(hbm,
      SC_BITMAP_STOCK) makes the object a stock object in win32k and returns
      the new handle (DEFERRED_LOWLEVEL.md E2, OPEN).

  DdEntry1 .. DdEntry56, Windows XP's DirectDraw / Direct3D kernel entry points
  that XP's d3d8thk.dll (and through it Direct3D 9) imports, are in
  exgdi_ddentry.c. GdiDrawStream, which XP's visual-style engine draws with, is
  not provided: ExUxTheme never loads a visual style.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);

/*===========================================================================
  GdiGetBitmapBitsSize -- the number of bytes a DIB's pixel data occupies.

  Windows XP SP3's own code (gdi32 5.1.2600.5512, 77F3D0C9), the arithmetic as
  XP's compiler emitted it (signed 32-bit products, a signed division by 8):

    * a BITMAPCOREHEADER (biSize == 12): one scan line is
      bcBitCount * bcPlanes * bcWidth bits rounded up to 32, in bytes, times
      bcHeight;
    * a BITMAPINFOHEADER (any other size) whose compression is not BI_RGB,
      BI_BITFIELDS or 10 (an internal GDI format XP treats as uncompressed):
      biSizeImage, whatever it holds -- the size of compressed bits is only
      known to the header;
    * otherwise: biBitCount * biPlanes * biWidth bits per line rounded up to
      32, in bytes, times |biHeight| (a top-down DIB has a negative height).

  Nothing is validated: a NULL pointer faults as it does on XP, a zero plane
  count gives 0. The header is read, never written.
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

/* the OS/2-style header of a "core" DIB (wingdi.h) */
typedef struct _BITMAPCOREHEADER {
    DWORD bcSize;
    WORD  bcWidth;
    WORD  bcHeight;
    WORD  bcPlanes;
    WORD  bcBitCount;
} BITMAPCOREHEADER;

#define BITMAPCOREHEADER_SIZE       12      /* sizeof(BITMAPCOREHEADER)            */
#define BI_RGB                      0
#define BI_BITFIELDS                3
#define BI_UNCOMPRESSED_INTERNAL    10      /* the third value XP computes for     */

/* The size of the bits of `rows` scan lines of `bitsPerLine` bits each, as
   XP's 32-bit registers compute it: the line rounded up to a DWORD boundary,
   divided by 8 with a SIGNED division (cdq / idiv), times the rows -- every
   product wrapping at 32 bits (unsigned arithmetic here, so C keeps the
   wrap-around XP's imul has). */
static DWORD DibBitsSize(ULONG bitsPerLine, ULONG rows)
{
    LONG roundedBits = (LONG)((bitsPerLine + 31u) & ~31u);
    LONG lineBytes = roundedBits / 8;                    /* truncates toward zero, as idiv */
    return (DWORD)((ULONG)lineBytes * rows);
}

DWORD WINAPI ExGdiGdiGetBitmapBitsSize(BITMAPINFOHEADER *pbmi)
{
    if (pbmi->biSize == BITMAPCOREHEADER_SIZE) {
        const BITMAPCOREHEADER *core = (const BITMAPCOREHEADER *)pbmi;
        ULONG bitsPerLine = (ULONG)core->bcBitCount * core->bcPlanes * core->bcWidth;
        return DibBitsSize(bitsPerLine, core->bcHeight);
    }
    if (pbmi->biCompression != BI_RGB && pbmi->biCompression != BI_BITFIELDS &&
        pbmi->biCompression != BI_UNCOMPRESSED_INTERNAL)
        return pbmi->biSizeImage;
    {
        /* |biHeight| with XP's neg: 0x80000000 stays 0x80000000 */
        ULONG rows = (pbmi->biHeight < 0) ? 0u - (ULONG)pbmi->biHeight : (ULONG)pbmi->biHeight;
        ULONG bitsPerLine = (ULONG)pbmi->biBitCount * pbmi->biPlanes * (ULONG)pbmi->biWidth;
        return DibBitsSize(bitsPerLine, rows);
    }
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

static void AttrLock(void)   { ExSpinLockAcquire(&g_attrLock); }   /* excore.h: never starves the holder */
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
