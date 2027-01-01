/*===========================================================================
  excomctl_listdraw.c -- what a list of Windows 2000's common controls is asked
                         for by Windows XP's, and 5.81 has no code for
                         (excomctl_imagelists.h).

  DRAWING
  -------
  5.81 draws an image of a list at its size: as it is, blended with a colour,
  or through a raster operation. Windows XP's library can draw it scaled, too
  (ILD_SCALE, ILD_DPISCALE), and in a state: grey, partly transparent, with a
  glow or a shadow (ILS_...). That library is in the program -- it is the one
  that asks -- so it gets the image as a list of its own, with this one image,
  and its own code draws it.

  TWO LISTS
  ---------
  ImageList_Merge and ImageList_SetDragCursorImage take a second list, which can
  be one of Windows XP's library. Then the one image in question is copied to
  the library that does the work: Windows XP's for a merge, since its lists can
  hold all that 5.81's hold; 5.81 for the pointer over a picture it is dragging.
===========================================================================*/
#include "excomctl_imagelists.h"

__declspec(dllimport) BOOL    WINAPI BitBlt(HDC target, int x, int y, int width, int height, HDC source, int sourceX,
                                            int sourceY, DWORD rasterOperation);
__declspec(dllimport) HDC     WINAPI CreateCompatibleDC(HDC context);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HDC context);
__declspec(dllimport) HBITMAP WINAPI CreateCompatibleBitmap(HDC context, int width, int height);
__declspec(dllimport) HBITMAP WINAPI CreateBitmap(int width, int height, UINT planes, UINT bitsPerPixel, const void *bits);
__declspec(dllimport) HBRUSH  WINAPI CreateSolidBrush(COLORREF colour);
__declspec(dllimport) HGDIOBJ WINAPI SelectObject(HDC context, HGDIOBJ object);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HGDIOBJ object);
__declspec(dllimport) int     WINAPI GetDeviceCaps(HDC context, int index);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);

#define BITSPIXEL_                       12
#define PLANES_                          14
#define LOGPIXELSX_                      88
#define ORDINARY_DPI                     96
#define ROP_COPY                         0x00CC0020u
#define ROP_BLACK_WHERE_TRANSPARENT      0x00220326u        /* target AND NOT mask                       */
#define ROP_BRUSH_WHERE_TRANSPARENT      0x00E20746u        /* the brush where the mask is white (DSPDxax) */

/* The functions of Windows XP's interfaces used here, by their places in the
   interface. `object` is the interface. */
#define METHOD(type, object, place)      ((type)(*(const void *const *const *)(object))[place])
#define PLACE_QUERY_INTERFACE            0
#define PLACE_RELEASE                    2
#define PLACE_LIST_DRAW                  8                  /* IImageList     */
#define PLACE_LIST_GET_IMAGE_RECT        15
#define PLACE_PRIVATE_GET_BITMAPS        6                  /* IImageListPriv */
typedef HRESULT (WINAPI *PFN_QueryInterface)(PVOID object, const EXCOMCTL_GUID *interfaceId, void **result);
typedef ULONG   (WINAPI *PFN_Release)(PVOID object);
typedef HRESULT (WINAPI *PFN_ListDraw)(PVOID list, EXCOMCTL_DRAW_PARAMETERS *parameters);
typedef HRESULT (WINAPI *PFN_ListGetImageRect)(PVOID list, int image, EXCOMCTL_RECT *place);
typedef HRESULT (WINAPI *PFN_PrivateGetBitmaps)(PVOID list, HBITMAP *image, HDC *imageContext, HBITMAP *mask, HDC *maskContext);

static const EXCOMCTL_GUID kInterfacePrivate =
    { 0xE94CC23B, 0x0916, 0x4BA6, { 0x93, 0xF4, 0xAA, 0x52, 0xB5, 0x35, 0x5E, 0xE8 } };        /* IImageListPriv */

static HRESULT Query(PVOID object, const EXCOMCTL_GUID *interfaceId, void **result)
{
    return object != NULL ? METHOD(PFN_QueryInterface, object, PLACE_QUERY_INTERFACE)(object, interfaceId, result) : E_INVALIDARG_;
}

static void LetGo(PVOID object)
{
    METHOD(PFN_Release, object, PLACE_RELEASE)(object);
}

/*---------------------------------------------------------------------------
  One image as a list of its own, in either library.
---------------------------------------------------------------------------*/
typedef struct LIBRARY_CALLS {
    HIMAGELIST (WINAPI *Create)(int width, int height, UINT flags, int images, int growBy);
    int        (WINAPI *Add)(HIMAGELIST list, HBITMAP image, HBITMAP mask);
    BOOL       (WINAPI *Destroy)(HIMAGELIST list);
} LIBRARY_CALLS;

static BOOL FindWindowsXpsCalls(LIBRARY_CALLS *calls)
{
    *(FARPROC *)&calls->Create = ExComctlWindowsXpsFunction("ImageList_Create");
    *(FARPROC *)&calls->Add = ExComctlWindowsXpsFunction("ImageList_Add");
    *(FARPROC *)&calls->Destroy = ExComctlWindowsXpsFunction("ImageList_Destroy");
    return calls->Create != NULL && calls->Add != NULL && calls->Destroy != NULL;
}

/* `images` and `masks` hold the bitmaps of a list (masks NULL: it has none),
   and `place` says where the image is. NULL when there is no memory. */
static HIMAGELIST CopyOfImage(const LIBRARY_CALLS *library, HDC images, HDC masks, const EXCOMCTL_RECT *place)
{
    int width = (int)(place->Right - place->Left), height = (int)(place->Bottom - place->Top);
    HDC context = CreateCompatibleDC(images);
    HBITMAP image = CreateCompatibleBitmap(images, width, height);
    HBITMAP mask = masks != NULL ? CreateBitmap(width, height, 1, 1, NULL) : NULL;
    HIMAGELIST copy = NULL;
    HGDIOBJ before;

    if (context != NULL && image != NULL && (mask != NULL || masks == NULL)) {
        before = SelectObject(context, image);
        BitBlt(context, 0, 0, width, height, images, (int)place->Left, (int)place->Top, ROP_COPY);
        if (mask != NULL) {
            SelectObject(context, mask);
            BitBlt(context, 0, 0, width, height, masks, (int)place->Left, (int)place->Top, ROP_COPY);
        }
        SelectObject(context, before);
        copy = library->Create(width, height, ILC_COLOR24_ | (mask != NULL ? ILC_MASK_ : 0), 1, 0);
        if (copy != NULL && library->Add(copy, image, mask) < 0) {
            library->Destroy(copy);
            copy = NULL;
        }
    }
    if (mask != NULL) DeleteObject(mask);
    if (image != NULL) DeleteObject(image);
    if (context != NULL) DeleteDC(context);
    return copy;
}

static void PlaceOfImage(const EXCOMCTL_LIST *list, int image, EXCOMCTL_RECT *place)
{
    place->Left = image % list->ImagesPerRow * list->Width;
    place->Top = image / list->ImagesPerRow * list->Height;
    place->Right = place->Left + list->Width;
    place->Bottom = place->Top + list->Height;
}

static BOOL IsImage(const EXCOMCTL_LIST *list, int image)
{
    return image >= 0 && image < list->ImageCount;
}

/* An image of a list of 5.81's, for Windows XP's library. */
static HIMAGELIST CopyForWindowsXps(const LIBRARY_CALLS *windowsXps, const EXCOMCTL_LIST *list, int image)
{
    EXCOMCTL_RECT place;
    if (!IsImage(list, image)) return NULL;
    PlaceOfImage(list, image, &place);
    return CopyOfImage(windowsXps, list->ImageDc, list->MaskDc, &place);
}

/*---------------------------------------------------------------------------
  Drawing.
---------------------------------------------------------------------------*/
static void CopyParameters(EXCOMCTL_DRAW_PARAMETERS *to, const EXCOMCTL_DRAW_PARAMETERS *from)
{
    BYTE *target = (BYTE *)to;
    ULONG at;
    for (at = 0; at < sizeof(*to); at++) target[at] = at < from->Size ? ((const BYTE *)from)[at] : 0;
}

static HRESULT DrawImageWithWindowsXps(const EXCOMCTL_LIST *list, int image, const EXCOMCTL_DRAW_PARAMETERS *asked)
{
    BOOL (WINAPI *drawIndirect)(EXCOMCTL_DRAW_PARAMETERS *parameters);
    EXCOMCTL_DRAW_PARAMETERS parameters;
    LIBRARY_CALLS windowsXps;
    HIMAGELIST single;
    BOOL isDrawn = FALSE;

    *(FARPROC *)&drawIndirect = ExComctlWindowsXpsFunction("ImageList_DrawIndirect");
    if (drawIndirect == NULL || !FindWindowsXpsCalls(&windowsXps)) return E_FAIL_;
    single = CopyForWindowsXps(&windowsXps, list, image);
    if (single == NULL) return E_OUTOFMEMORY_;
    CopyParameters(&parameters, asked);
    parameters.List = single;
    parameters.Image = 0;
    isDrawn = drawIndirect(&parameters);
    windowsXps.Destroy(single);
    return isDrawn ? S_OK_ : E_FAIL_;
}

/* The image, and the overlay image over it: two lists for the other library, so
   two times. */
static HRESULT DrawWithWindowsXps(const EXCOMCTL_LIST *list, EXCOMCTL_DRAW_PARAMETERS *parameters)
{
    int overlay = (int)((parameters->Style & ILD_OVERLAYMASK_) >> 8);
    HRESULT result;

    parameters->Size = DRAW_PARAMETERS_SIZE_6;
    parameters->Style &= ~ILD_OVERLAYMASK_;
    if (parameters->Background == CLR_DEFAULT_) parameters->Background = list->Background;
    result = DrawImageWithWindowsXps(list, parameters->Image, parameters);
    if (result >= 0 && overlay != 0 && IsImage(list, list->OverlayImage[overlay - 1])) {
        parameters->Style = (parameters->Style & (ILD_MASK_ | ILD_SCALE_ | ILD_DPISCALE_)) | ILD_TRANSPARENT_;
        result = DrawImageWithWindowsXps(list, list->OverlayImage[overlay - 1], parameters);
    }
    return result;
}

/* Is the image drawn at another size than its own? */
static BOOL IsScaled(const EXCOMCTL_LIST *list, const EXCOMCTL_DRAW_PARAMETERS *parameters)
{
    if ((parameters->Style & ILD_DPISCALE_) && GetDeviceCaps(parameters->Target, LOGPIXELSX_) != ORDINARY_DPI) return TRUE;
    return (parameters->Style & ILD_SCALE_) &&
           ((parameters->Width != 0 && parameters->Width != list->Width) ||
            (parameters->Height != 0 && parameters->Height != list->Height));
}

HRESULT ExComctlDraw(EXCOMCTL_LIST *list, const EXCOMCTL_DRAW_PARAMETERS *asked)
{
    EXCOMCTL_DRAW_PARAMETERS parameters;

    if (asked == NULL) return E_POINTER_;
    if (asked->Size != DRAW_PARAMETERS_SIZE_5 && asked->Size != DRAW_PARAMETERS_SIZE_6) return E_INVALIDARG_;
    if (!IsImage(list, asked->Image)) return E_INVALIDARG_;
    CopyParameters(&parameters, asked);
    if ((parameters.State & ILS_ALL_) != 0 || IsScaled(list, &parameters)) return DrawWithWindowsXps(list, &parameters);

    parameters.Size = DRAW_PARAMETERS_SIZE_5;
    parameters.List = list;
    parameters.Style &= ILD_KNOWN_TO_5_;
    return g_windows2000s.DrawIndirect(&parameters) ? S_OK_ : E_FAIL_;
}

/*---------------------------------------------------------------------------
  Two images in one: a new list, of the library that made it.
---------------------------------------------------------------------------*/
HRESULT ExComctlMerge(EXCOMCTL_LIST *list, int image, PVOID otherList, int otherImage, int x, int y,
                      const EXCOMCTL_GUID *interfaceId, void **merged)
{
    HIMAGELIST (WINAPI *windowsXpsMerge)(HIMAGELIST first, int firstImage, HIMAGELIST second, int secondImage, int x, int y);
    LIBRARY_CALLS windowsXps;
    HIMAGELIST single, made = NULL;
    PVOID other;
    HRESULT result;

    if (merged == NULL) return E_POINTER_;
    *merged = NULL;
    result = Query(otherList, &kInterfaceImageList, &other);
    if (result < 0) return result;
    if (ExComctlIsWindows2000sList(other)) {
        made = g_windows2000s.Merge(list, image, other, otherImage, x, y);
    } else {
        *(FARPROC *)&windowsXpsMerge = ExComctlWindowsXpsFunction("ImageList_Merge");
        if (windowsXpsMerge != NULL && FindWindowsXpsCalls(&windowsXps)) {
            single = CopyForWindowsXps(&windowsXps, list, image);
            if (single != NULL) {
                made = windowsXpsMerge(single, 0, other, otherImage, x, y);
                windowsXps.Destroy(single);
            }
        }
    }
    LetGo(other);
    if (made == NULL) return E_FAIL_;
    result = Query(made, interfaceId, merged);      /* an image list of either library is its interface */
    LetGo(made);
    return result;
}

/*---------------------------------------------------------------------------
  The pointer over a picture 5.81 drags. It keeps the list it gets until the
  drag ends, so a copy made for it stays until then, or until the next one.
---------------------------------------------------------------------------*/
static LONG volatile g_dragCursorCopy;                      /* HIMAGELIST of 5.81's, or 0 */

static void KeepDragCursor(HIMAGELIST copy)
{
    HIMAGELIST before = (HIMAGELIST)(ULONG_PTR)InterlockedExchange(&g_dragCursorCopy, (LONG)(ULONG_PTR)copy);
    if (before != NULL) g_windows2000s.Destroy(before);
}

void ExComctlForgetDragCursor(void)
{
    KeepDragCursor(NULL);
}

/* A copy, in 5.81, of an image in a list of Windows XP's library. */
static HIMAGELIST CopyForWindows2000s(PVOID list, int image)
{
    LIBRARY_CALLS windows2000s;
    EXCOMCTL_RECT place;
    HDC images = NULL, masks = NULL;
    HIMAGELIST copy = NULL;
    PVOID interior;

    windows2000s.Create = g_windows2000s.Create;
    windows2000s.Add = g_windows2000s.Add;
    windows2000s.Destroy = g_windows2000s.Destroy;
    if (METHOD(PFN_ListGetImageRect, list, PLACE_LIST_GET_IMAGE_RECT)(list, image, &place) < 0) return NULL;
    if (Query(list, &kInterfacePrivate, &interior) < 0) return NULL;
    if (METHOD(PFN_PrivateGetBitmaps, interior, PLACE_PRIVATE_GET_BITMAPS)(interior, NULL, &images, NULL, &masks) >= 0 && images != NULL)
        copy = CopyOfImage(&windows2000s, images, masks, &place);
    LetGo(interior);
    return copy;
}

HRESULT ExComctlSetDragCursor(PVOID otherList, int image, int hotspotX, int hotspotY)
{
    HIMAGELIST copy = NULL;
    BOOL isSet = FALSE;
    PVOID other;
    HRESULT result = Query(otherList, &kInterfaceImageList, &other);

    if (result < 0) return result;
    if (ExComctlIsWindows2000sList(other)) {
        isSet = g_windows2000s.SetDragCursorImage(other, image, hotspotX, hotspotY);
    } else {
        copy = CopyForWindows2000s(other, image);
        if (copy != NULL) isSet = g_windows2000s.SetDragCursorImage(copy, 0, hotspotX, hotspotY);
    }
    KeepDragCursor(copy);
    LetGo(other);
    return isSet ? S_OK_ : E_FAIL_;
}

/*---------------------------------------------------------------------------
  An image of another list, drawn half transparent ("dithered") into an image
  of this one: the picture of something being dragged (Windows XP's
  CImageList::CopyDitherImage).
---------------------------------------------------------------------------*/

/* Where the image is transparent, its bitmap has the background colour, as
   5.81 keeps it: black without one. */
static void RestoreBackground(const EXCOMCTL_LIST *list, const EXCOMCTL_RECT *place)
{
    HBRUSH brush;
    HGDIOBJ before;

    if (list->MaskDc == NULL) return;
    if (list->Background == CLR_NONE_) {
        BitBlt(list->ImageDc, (int)place->Left, (int)place->Top, list->Width, list->Height,
               list->MaskDc, (int)place->Left, (int)place->Top, ROP_BLACK_WHERE_TRANSPARENT);
        return;
    }
    brush = CreateSolidBrush(list->Background);
    if (brush == NULL) return;
    before = SelectObject(list->ImageDc, brush);
    BitBlt(list->ImageDc, (int)place->Left, (int)place->Top, list->Width, list->Height,
           list->MaskDc, (int)place->Left, (int)place->Top, ROP_BRUSH_WHERE_TRANSPARENT);
    SelectObject(list->ImageDc, before);
    DeleteObject(brush);
}

HRESULT ExComctlCopyDithered(EXCOMCTL_LIST *list, int image, int x, int y, PVOID sourceList, int sourceImage, UINT style)
{
    EXCOMCTL_DRAW_PARAMETERS parameters;
    EXCOMCTL_RECT place;
    PVOID source;
    HRESULT result = Query(sourceList, &kInterfaceImageList, &source);

    if (result < 0) return result;
    if (!IsImage(list, image)) {
        LetGo(source);
        return E_INVALIDARG_;
    }
    PlaceOfImage(list, image, &place);
    parameters.Size = DRAW_PARAMETERS_SIZE_6;
    parameters.List = source;
    parameters.Image = sourceImage;
    parameters.Target = list->ImageDc;
    parameters.X = x + (int)place.Left;
    parameters.Y = y + (int)place.Top;
    parameters.Width = parameters.Height = 0;
    parameters.ImageX = parameters.ImageY = 0;
    parameters.Background = CLR_DEFAULT_;
    parameters.Foreground = CLR_NONE_;
    parameters.Style = (style & ILD_OVERLAYMASK_) | ILD_IMAGE_;
    parameters.RasterOperation = parameters.State = parameters.Frame = 0;
    parameters.Effect = 0;
    result = METHOD(PFN_ListDraw, source, PLACE_LIST_DRAW)(source, &parameters);

    if (result >= 0 && list->MaskDc != NULL) {
        BOOL hasFewColours = GetDeviceCaps(list->ImageDc, BITSPIXEL_) * GetDeviceCaps(list->ImageDc, PLANES_) <= 8;
        parameters.Target = list->MaskDc;
        parameters.Width = parameters.Height = 0;
        parameters.Background = CLR_NONE_;
        parameters.Style = (style & ILD_OVERLAYMASK_) | ILD_MASK_ | (hasFewColours ? ILD_BLEND50_ : 0);
        result = METHOD(PFN_ListDraw, source, PLACE_LIST_DRAW)(source, &parameters);
    }
    RestoreBackground(list, &place);
    LetGo(source);
    return result;
}
