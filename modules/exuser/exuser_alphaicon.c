/*===========================================================================
  exuser_alphaicon.c -- CreateIconIndirect with Windows XP's 32-bpp alpha
                        icons and cursors: a colour bitmap whose pixels
                        carry an alpha channel is drawn through the mask
                        that channel implies.

  WHAT WINDOWS XP DOES (user32 / win32k 5.1.2600.5512, read with their
  symbols)
  ------------------------------------------------------------------------
  user32's CreateIconIndirect copies the colour bitmap with CopyBmp; a
  colour bitmap of one plane and 32 bits per pixel is copied as such (its
  private copy flag 0x800), so its fourth byte survives. win32k's
  ProcessAlphaBitmap then reads the pixels as a 32-bpp DIB and, when any
  pixel's alpha byte is not zero, keeps a premultiplied copy of them (the
  cursor's hbmUserAlpha): DrawIconEx blends the icon through it, and the
  pointer is set with SPS_ALPHA and drawn as an alpha-blended sprite when
  the display driver declines it (vSetPointer, bSpUpdateAlpha). The AND mask
  the caller gave is used only for DI_MASK. A 32-bpp bitmap whose alpha
  bytes are all zero is an ordinary colour icon, drawn through its mask.

  WHAT WINDOWS 2000 DOES
  ----------------------
  CreateIconIndirect copies the colour bitmap to the screen's format, which
  drops the alpha byte, and USER draws the icon and the pointer through the
  caller's AND mask -- (screen AND mask) XOR colour. A program written for
  Windows XP gives an alpha icon an empty mask (its shape is in the alpha
  channel), so every transparent pixel, 0x00000000, comes out black: Adobe
  Photoshop CS4 builds its tool cursors this way (a black outline in an
  opaque 0xFF000000 ring, a soft white halo at alpha 0x0F..0x5F, transparent
  around them, the mask all zero) and they showed as black squares.

  HERE
  ----
  The augmented user32.dll sends CreateIconIndirect to this file and keeps
  Windows 2000's routine at an ordinal-only alias (exuser_native.h). The
  colour bitmap is tested as Windows XP tests it -- one plane, 32 bits per
  pixel, any non-zero alpha byte. Windows 2000's pointer and DrawIconEx
  cannot blend per pixel (its display driver interface has no SPS_ALPHA and
  its cursors keep no alpha copy), so the icon is made from a mask computed
  from the alpha channel and a colour bitmap matching it: a pixel at least
  half opaque (alpha 0x80 and above) is drawn in its own colour, every other
  pixel leaves the screen as it was. The shapes are Windows XP's; edges XP
  blends softly are hard here (Photoshop's halo, at most 0x5F, is left out
  and its outline is drawn exactly). GetIconInfo on such an icon returns the
  two bitmaps it was made with -- the computed mask and the colour without
  its alpha -- where Windows XP returns the caller's.

  The same test applies to a 32-bpp device-dependent colour bitmap (a
  CreateCompatibleBitmap of a 32-bpp screen): Windows XP's CopyBmp keeps
  its fourth byte too, so a bitmap whose fourth bytes are all zero -- what
  GDI's drawing leaves there -- is an ordinary icon on both systems.

  Everything else -- no colour bitmap, no AND mask (which both systems
  refuse), another depth, no alpha byte set, a bitmap GetDIBits cannot read
  (one selected into a device context), an allocation failing -- goes to
  Windows 2000's routine unchanged, so a program is never worse off than
  without this file.
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"

typedef HANDLE HBITMAP;
typedef HANDLE HICON;
typedef HANDLE HDC;
typedef HANDLE HGDIOBJ;

typedef struct _EX_ICONINFO {
    BOOL    fIcon;
    DWORD   xHotspot;
    DWORD   yHotspot;
    HBITMAP hbmMask;
    HBITMAP hbmColor;
} EX_ICONINFO;

typedef struct _EX_BITMAP {
    LONG  bmType;
    LONG  bmWidth;
    LONG  bmHeight;
    LONG  bmWidthBytes;
    WORD  bmPlanes;
    WORD  bmBitsPixel;
    PVOID bmBits;
} EX_BITMAP;

typedef struct _EX_BITMAPINFOHEADER {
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
} EX_BITMAPINFOHEADER;

/* A BITMAPINFO for a 32-bpp BI_RGB DIB needs no colour table, but GetDIBits
   may write one DWORD of masks after the header for some formats: room for
   it is kept. */
typedef struct _EX_BITMAPINFO32 {
    EX_BITMAPINFOHEADER header;
    DWORD               spare[4];
} EX_BITMAPINFO32;

__declspec(dllimport) int     WINAPI GetObjectW(HGDIOBJ object, int bufferSize, PVOID buffer);
__declspec(dllimport) int     WINAPI GetDIBits(HDC dc, HBITMAP bitmap, UINT firstScan, UINT scanCount,
                                               PVOID bits, PVOID bitmapInfo, UINT usage);
__declspec(dllimport) HBITMAP WINAPI CreateBitmap(int width, int height, UINT planes, UINT bitsPerPixel,
                                                  const VOID *bits);
__declspec(dllimport) HBITMAP WINAPI CreateDIBSection(HDC dc, const VOID *bitmapInfo, UINT usage, VOID **bits,
                                                      HANDLE section, DWORD offset);
__declspec(dllimport) BOOL    WINAPI GdiFlush(void);
__declspec(dllimport) HDC     WINAPI CreateCompatibleDC(HDC dc);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HDC dc);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HGDIOBJ object);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);

#define BI_RGB_                0
#define DIB_RGB_COLORS_        0
#define HEAP_ZERO_MEMORY_      0x00000008

/* The opacity from which a pixel is drawn in its own colour. */
#define ALPHA_OPAQUE_THRESHOLD 0x80

/* Icons and cursors are small; a colour bitmap beyond this many pixels on a
   side is passed to Windows 2000's routine as it is rather than copied. */
#define ALPHA_ICON_MAXIMUM_SIDE 4096

/*---------------------------------------------------------------------------
  Windows 2000's own CreateIconIndirect, kept at its alias.
---------------------------------------------------------------------------*/
typedef HICON (WINAPI *PFN_CreateIconIndirect)(EX_ICONINFO *iconInfo);

static PFN_CreateIconIndirect NativeCreateIconIndirect(void)
{
    return (PFN_CreateIconIndirect)ExUserNativeRoutine(ExNativeCreateIconIndirect);
}

/*---------------------------------------------------------------------------
  The pixels of a colour bitmap as a top-down 32-bpp DIB (0xAARRGGBB per
  pixel), read as win32k's ProcessAlphaBitmap reads them. NULL, with nothing
  to free, when the bitmap is not one plane of 32 bits per pixel or cannot be
  read; *width and *height receive its size.
---------------------------------------------------------------------------*/
static DWORD *ReadArgbPixels(HBITMAP colorBitmap, LONG *width, LONG *height)
{
    EX_BITMAP bitmap;
    EX_BITMAPINFO32 info;
    DWORD *pixels;
    HDC memoryDc;
    int linesRead;
    SIZE_T byteCount;
    ULONG i;

    for (i = 0; i < sizeof(bitmap); i++) ((BYTE *)&bitmap)[i] = 0;
    if (GetObjectW(colorBitmap, sizeof(bitmap), &bitmap) < (int)sizeof(bitmap)) return NULL;
    if (bitmap.bmPlanes != 1 || bitmap.bmBitsPixel != 32) return NULL;
    if (bitmap.bmWidth <= 0 || bitmap.bmHeight <= 0 ||
        bitmap.bmWidth > ALPHA_ICON_MAXIMUM_SIDE || bitmap.bmHeight > ALPHA_ICON_MAXIMUM_SIDE)
        return NULL;

    byteCount = (SIZE_T)bitmap.bmWidth * (SIZE_T)bitmap.bmHeight * sizeof(DWORD);
    pixels = (DWORD *)HeapAlloc(GetProcessHeap(), 0, byteCount);
    if (pixels == NULL) return NULL;

    for (i = 0; i < sizeof(info); i++) ((BYTE *)&info)[i] = 0;
    info.header.biSize = sizeof(EX_BITMAPINFOHEADER);
    info.header.biWidth = bitmap.bmWidth;
    info.header.biHeight = -bitmap.bmHeight;            /* top-down rows */
    info.header.biPlanes = 1;
    info.header.biBitCount = 32;
    info.header.biCompression = BI_RGB_;

    memoryDc = CreateCompatibleDC(NULL);
    linesRead = memoryDc != NULL
              ? GetDIBits(memoryDc, colorBitmap, 0, (UINT)bitmap.bmHeight, pixels, &info, DIB_RGB_COLORS_)
              : 0;
    if (memoryDc != NULL) DeleteDC(memoryDc);
    if (linesRead != bitmap.bmHeight) {
        HeapFree(GetProcessHeap(), 0, pixels);
        return NULL;
    }
    *width = bitmap.bmWidth;
    *height = bitmap.bmHeight;
    return pixels;
}

/* Windows XP's test: any pixel whose alpha byte is not zero. */
static BOOL HasAlphaChannel(const DWORD *pixels, ULONG pixelCount)
{
    ULONG i;
    for (i = 0; i < pixelCount; i++)
        if ((pixels[i] >> 24) != 0) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  A 32-bpp top-down DIB section holding these pixels (0x00RRGGBB): the
  colour bitmap handed to Windows 2000's routine. A DIB section carries its
  format with it, as the 32-bpp bitmaps programs pass do; a 32-bpp bitmap
  made with CreateBitmap has no format of its own, and Windows 2000's
  routine drew every colour of one black (ALPHAICO.EXE, alpha-draw: the
  opaque white came out black). NULL when it cannot be made.
---------------------------------------------------------------------------*/
static HBITMAP CreateColorDibSection(const DWORD *pixels, LONG width, LONG height)
{
    EX_BITMAPINFO32 info;
    DWORD *bits = NULL;
    HBITMAP bitmap;
    SIZE_T i, count = (SIZE_T)width * (SIZE_T)height;

    for (i = 0; i < sizeof(info); i++) ((BYTE *)&info)[i] = 0;
    info.header.biSize = sizeof(EX_BITMAPINFOHEADER);
    info.header.biWidth = width;
    info.header.biHeight = -height;                      /* top-down rows, as the pixels are */
    info.header.biPlanes = 1;
    info.header.biBitCount = 32;
    info.header.biCompression = BI_RGB_;
    bitmap = CreateDIBSection(NULL, &info, DIB_RGB_COLORS_, (VOID **)&bits, NULL, 0);
    if (bitmap == NULL) return NULL;
    if (bits == NULL) {
        DeleteObject(bitmap);
        return NULL;
    }
    for (i = 0; i < count; i++) bits[i] = pixels[i];
    GdiFlush();                                          /* the pixels are in place before GDI reads them */
    return bitmap;
}

/*---------------------------------------------------------------------------
  The mask and colour bitmaps Windows 2000 draws the alpha icon with. Each
  pixel at least half opaque keeps its colour (alpha byte cleared) and a 0
  in the mask; every other pixel gets colour 0 and a 1 in the mask, which
  leaves the screen under it unchanged. CreateBitmap takes the mask's
  top-down rows, each padded to a 16-bit boundary, the leftmost pixel in the
  highest bit. FALSE, with nothing created, when a bitmap cannot be made.
---------------------------------------------------------------------------*/
static BOOL MakeThresholdBitmaps(DWORD *pixels, LONG width, LONG height,
                                 HBITMAP *maskBitmap, HBITMAP *colorBitmap)
{
    SIZE_T maskStride = (((SIZE_T)width + 15) / 16) * 2;
    BYTE *maskBits;
    LONG x, y;

    maskBits = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, maskStride * (SIZE_T)height);
    if (maskBits == NULL) return FALSE;

    for (y = 0; y < height; y++) {
        DWORD *row = pixels + (SIZE_T)y * (SIZE_T)width;
        BYTE *maskRow = maskBits + (SIZE_T)y * maskStride;
        for (x = 0; x < width; x++) {
            if ((row[x] >> 24) >= ALPHA_OPAQUE_THRESHOLD) {
                row[x] &= 0x00FFFFFFUL;                      /* opaque: its own colour */
            } else {
                row[x] = 0;                                  /* transparent: AND 1, XOR 0 */
                maskRow[x >> 3] |= (BYTE)(0x80u >> (x & 7));
            }
        }
    }

    *maskBitmap = CreateBitmap(width, height, 1, 1, maskBits);
    *colorBitmap = *maskBitmap != NULL ? CreateColorDibSection(pixels, width, height) : NULL;
    HeapFree(GetProcessHeap(), 0, maskBits);
    if (*colorBitmap == NULL) {
        if (*maskBitmap != NULL) DeleteObject(*maskBitmap);
        *maskBitmap = NULL;
        return FALSE;
    }
    return TRUE;
}

/*===========================================================================
  CreateIconIndirect
===========================================================================*/
HICON WINAPI ExUserCreateIconIndirect(EX_ICONINFO *piconinfo)
{
    PFN_CreateIconIndirect native = NativeCreateIconIndirect();
    EX_ICONINFO thresholdInfo;
    HBITMAP maskBitmap = NULL, colorBitmap = NULL;
    DWORD *pixels;
    LONG width = 0, height = 0;
    HICON icon;

    if (native == NULL) {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return NULL;
    }
    /* Windows 2000's routine validates the structure and the bitmaps and
       sets the errors; only a readable alpha icon is prepared here. An icon
       without an AND mask is refused by Windows XP too (its routine reads
       the mask's size first), so it is left to Windows 2000's routine to
       refuse rather than given the computed mask. */
    if (piconinfo == NULL || piconinfo->hbmColor == NULL || piconinfo->hbmMask == NULL)
        return native(piconinfo);

    pixels = ReadArgbPixels(piconinfo->hbmColor, &width, &height);
    if (pixels == NULL) return native(piconinfo);
    if (!HasAlphaChannel(pixels, (ULONG)width * (ULONG)height) ||
        !MakeThresholdBitmaps(pixels, width, height, &maskBitmap, &colorBitmap)) {
        HeapFree(GetProcessHeap(), 0, pixels);
        return native(piconinfo);
    }
    HeapFree(GetProcessHeap(), 0, pixels);

    thresholdInfo = *piconinfo;
    thresholdInfo.hbmMask = maskBitmap;
    thresholdInfo.hbmColor = colorBitmap;
    /* The routine copies both bitmaps into the icon, so the caller's stay its
       own and these are deleted at once, as Windows XP's routine leaves the
       caller's bitmaps alone. */
    icon = native(&thresholdInfo);
    DeleteObject(maskBitmap);
    DeleteObject(colorBitmap);
    return icon;
}
