/*===========================================================================
  excomctl_listobject.c -- the interfaces of Windows XP's image lists, for a
                           list of Windows 2000's common controls.

  IImageList (commoncontrols.h; its functions lie where the list's first field
  says, excomctl_imagelists.h) and the three Common Controls 6.0 and 5.82 ask
  each other's lists for:

      IImageListPriv             flags, colour table, the bitmaps themselves, the
                                 list for mirrored windows, dithered copies
      IPersistStream             ImageList_Write
      IImageListPersistStream    ImageList_WriteEx

  Every function here is the 5.81 function of the same name, with Windows XP's
  way of answering. The order of the functions and their answers are those of
  comctl32.dll 6.0.2900.5512 (CImageList).
===========================================================================*/
#include "excomctl_imagelists.h"

__declspec(dllimport) UINT WINAPI SetDIBColorTable(HDC context, UINT first, UINT count, const DWORD *colours);

#define S_FALSE_          ((HRESULT)0x00000001L)
#define ILC_MIRROR_       0x00002000u
#define ILC_TOLD          0x0000A9FFu                   /* the flags GetFlags answers, ILC_MIRROR apart */

typedef struct EXCOMCTL_ULARGE { DWORD Low, High; } EXCOMCTL_ULARGE;

static const EXCOMCTL_GUID kInterfaceUnknown =       { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const EXCOMCTL_GUID        kInterfaceImageList =     { 0x46EB5926, 0x582E, 0x4017, { 0x9F, 0xDF, 0xE8, 0x99, 0x8D, 0xAA, 0x09, 0x50 } };
static const EXCOMCTL_GUID kInterfacePrivate =       { 0xE94CC23B, 0x0916, 0x4BA6, { 0x93, 0xF4, 0xAA, 0x52, 0xB5, 0x35, 0x5E, 0xE8 } };
static const EXCOMCTL_GUID kInterfacePersist =       { 0x0000010C, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const EXCOMCTL_GUID kInterfaceStream =        { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const EXCOMCTL_GUID kInterfaceStreamEx =      { 0x4D4BE85C, 0x9BF6, 0x4218, { 0x99, 0x9A, 0x8E, 0xA4, 0x89, 0xF0, 0x8E, 0xF7 } };
static const EXCOMCTL_GUID kClassImageList =         { 0x7C476BA2, 0x02B1, 0x48F4, { 0x80, 0x48, 0xB2, 0x46, 0x19, 0xDD, 0xC0, 0x58 } };

static BOOL IsSameGuid(const EXCOMCTL_GUID *first, const EXCOMCTL_GUID *second)
{
    const DWORD *a = (const DWORD *)first, *b = (const DWORD *)second;
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

static HRESULT AsResult(BOOL succeeded)
{
    return succeeded ? S_OK_ : E_FAIL_;
}

static BOOL IsImage(const EXCOMCTL_LIST *list, int image)
{
    return image >= 0 && image < list->ImageCount;
}

/*---------------------------------------------------------------------------
  IUnknown
---------------------------------------------------------------------------*/
HRESULT WINAPI ExComctlQueryInterface(EXCOMCTL_LIST *list, const EXCOMCTL_GUID *interfaceId, void **result)
{
    EXCOMCTL_LIST_FRONT *front = FrontOf(list);

    if (result == NULL) return E_POINTER_;
    *result = NULL;
    if (IsSameGuid(interfaceId, &kInterfaceImageList) || IsSameGuid(interfaceId, &kInterfaceUnknown)) *result = list;
    else if (IsSameGuid(interfaceId, &kInterfacePrivate)) *result = &front->PrivateFunctions;
    else if (IsSameGuid(interfaceId, &kInterfaceStream) || IsSameGuid(interfaceId, &kInterfacePersist)) *result = &front->StreamFunctions;
    else if (IsSameGuid(interfaceId, &kInterfaceStreamEx)) *result = &front->StreamExFunctions;
    else return E_NOINTERFACE_;
    ExComctlAddReference(list);
    return S_OK_;
}

static ULONG WINAPI AddReference(EXCOMCTL_LIST *list)  { return ExComctlAddReference(list); }
static ULONG WINAPI Release(EXCOMCTL_LIST *list)       { return ExComctlRelease(list); }

/*---------------------------------------------------------------------------
  IImageList
---------------------------------------------------------------------------*/
static HRESULT WINAPI Add(EXCOMCTL_LIST *list, HBITMAP image, HBITMAP mask, int *added)
{
    int first = g_windows2000s.Add(list, image, mask);
    if (added != NULL) *added = first;
    return AsResult(first >= 0);
}

static HRESULT WINAPI ReplaceIcon(EXCOMCTL_LIST *list, int image, HICON icon, int *replaced)
{
    int place = g_windows2000s.ReplaceIcon(list, image, icon);
    if (replaced != NULL) *replaced = place;
    return AsResult(place >= 0);
}

static HRESULT WINAPI SetOverlayImage(EXCOMCTL_LIST *list, int image, int overlay)
{
    return AsResult(g_windows2000s.SetOverlayImage(list, image, overlay));
}

static HRESULT WINAPI Replace(EXCOMCTL_LIST *list, int image, HBITMAP bitmap, HBITMAP mask)
{
    return AsResult(g_windows2000s.Replace(list, image, bitmap, mask));
}

static HRESULT WINAPI AddMasked(EXCOMCTL_LIST *list, HBITMAP image, COLORREF maskColour, int *added)
{
    int first = g_windows2000s.AddMasked(list, image, maskColour);
    if (added != NULL) *added = first;
    return AsResult(first >= 0);
}

static HRESULT WINAPI Draw(EXCOMCTL_LIST *list, const EXCOMCTL_DRAW_PARAMETERS *parameters)
{
    return ExComctlDraw(list, parameters);
}

static HRESULT WINAPI Remove(EXCOMCTL_LIST *list, int image)
{
    return AsResult(g_windows2000s.Remove(list, image));
}

static HRESULT WINAPI GetIcon(EXCOMCTL_LIST *list, int image, UINT style, HICON *icon)
{
    if (icon == NULL) return E_POINTER_;
    *icon = g_windows2000s.GetIcon(list, image, style & ILD_KNOWN_TO_5_);
    return *icon != NULL ? S_OK_ : IsImage(list, image) ? E_FAIL_ : E_INVALIDARG_;
}

static HRESULT WINAPI GetImageInfo(EXCOMCTL_LIST *list, int image, EXCOMCTL_IMAGE_INFO *info)
{
    return info != NULL && g_windows2000s.GetImageInfo(list, image, info) ? S_OK_ : E_POINTER_;
}

static HRESULT WINAPI Copy(EXCOMCTL_LIST *list, int targetImage, PVOID source, int sourceImage, UINT flags)
{
    if (source != list) return E_INVALIDARG_;               /* within a list only, in both systems */
    return AsResult(g_windows2000s.Copy(list, targetImage, list, sourceImage, flags));
}

static HRESULT WINAPI Merge(EXCOMCTL_LIST *list, int image, PVOID otherList, int otherImage, int x, int y,
                            const EXCOMCTL_GUID *interfaceId, void **merged)
{
    return ExComctlMerge(list, image, otherList, otherImage, x, y, interfaceId, merged);
}

static HRESULT WINAPI Clone(EXCOMCTL_LIST *list, const EXCOMCTL_GUID *interfaceId, void **clone)
{
    EXCOMCTL_LIST *duplicate;
    HRESULT result;

    if (clone == NULL) return E_POINTER_;
    *clone = NULL;
    duplicate = (EXCOMCTL_LIST *)g_windows2000s.Duplicate(list);
    if (duplicate == NULL) return E_OUTOFMEMORY_;
    result = ExComctlQueryInterface(duplicate, interfaceId, clone);
    ExComctlRelease(duplicate);                             /* the one it was made with */
    return result;
}

static HRESULT WINAPI GetImageRect(EXCOMCTL_LIST *list, int image, EXCOMCTL_RECT *place)
{
    if (place == NULL || !IsImage(list, image)) return E_FAIL_;
    place->Left = image % list->ImagesPerRow * list->Width;
    place->Top = image / list->ImagesPerRow * list->Height;
    place->Right = place->Left + list->Width;
    place->Bottom = place->Top + list->Height;
    return S_OK_;
}

static HRESULT WINAPI GetIconSize(EXCOMCTL_LIST *list, int *width, int *height)
{
    if (width == NULL || height == NULL) return E_INVALIDARG_;
    *width = list->Width;
    *height = list->Height;
    return S_OK_;
}

static HRESULT WINAPI SetIconSize(EXCOMCTL_LIST *list, int width, int height)
{
    if (width == list->Width && height == list->Height) return S_FALSE_;
    return AsResult(g_windows2000s.SetIconSize(list, width, height));
}

static HRESULT WINAPI GetImageCount(EXCOMCTL_LIST *list, int *count)
{
    if (count == NULL) return E_POINTER_;
    *count = list->ImageCount;
    return S_OK_;
}

static HRESULT WINAPI SetImageCount(EXCOMCTL_LIST *list, UINT count)
{
    return AsResult(g_windows2000s.SetImageCount(list, count));
}

static HRESULT WINAPI SetBkColor(EXCOMCTL_LIST *list, COLORREF colour, COLORREF *before)
{
    COLORREF previous = g_windows2000s.SetBkColor(list, colour);
    if (before != NULL) *before = previous;
    return S_OK_;
}

static HRESULT WINAPI GetBkColor(EXCOMCTL_LIST *list, COLORREF *colour)
{
    if (colour == NULL) return E_POINTER_;
    *colour = list->Background;
    return S_OK_;
}

/* Dragging: Common Controls 6.0 leaves it to the list it began with, so it is
   5.81 that shows the picture from the beginning to the end. */
static HRESULT WINAPI BeginDrag(EXCOMCTL_LIST *list, int image, int hotspotX, int hotspotY)
{
    return AsResult(g_windows2000s.BeginDrag(list, image, hotspotX, hotspotY));
}

static HRESULT WINAPI EndDrag(EXCOMCTL_LIST *list)
{
    (void)list;
    g_windows2000s.EndDrag();
    ExComctlForgetDragCursor();
    return S_OK_;
}

static HRESULT WINAPI DragEnter(EXCOMCTL_LIST *list, HWND window, int x, int y)
{
    (void)list;
    return AsResult(g_windows2000s.DragEnter(window, x, y));
}

static HRESULT WINAPI DragLeave(EXCOMCTL_LIST *list, HWND window)
{
    (void)list;
    return AsResult(g_windows2000s.DragLeave(window));
}

static HRESULT WINAPI DragMove(EXCOMCTL_LIST *list, int x, int y)
{
    (void)list;
    return AsResult(g_windows2000s.DragMove(x, y));
}

static HRESULT WINAPI SetDragCursorImage(EXCOMCTL_LIST *list, PVOID cursorList, int image, int hotspotX, int hotspotY)
{
    (void)list;
    return ExComctlSetDragCursor(cursorList, image, hotspotX, hotspotY);
}

static HRESULT WINAPI DragShowNolock(EXCOMCTL_LIST *list, BOOL show)
{
    (void)list;
    return AsResult(g_windows2000s.DragShowNolock(show));
}

static HRESULT WINAPI GetDragImage(EXCOMCTL_LIST *list, EXCOMCTL_POINT *place, EXCOMCTL_POINT *hotspot,
                                   const EXCOMCTL_GUID *interfaceId, void **dragImage)
{
    EXCOMCTL_LIST *dragged = (EXCOMCTL_LIST *)g_windows2000s.GetDragImage(place, hotspot);
    (void)list;
    if (dragImage == NULL) return E_POINTER_;
    *dragImage = NULL;
    return dragged != NULL ? ExComctlQueryInterface(dragged, interfaceId, dragImage) : E_UNEXPECTED_;
}

/* No image of 5.81's is partly transparent (ILIF_ALPHA). */
static HRESULT WINAPI GetItemFlags(EXCOMCTL_LIST *list, int image, DWORD *flags)
{
    if (flags == NULL) return E_POINTER_;
    if (!IsImage(list, image)) return E_INVALIDARG_;
    *flags = 0;
    return S_OK_;
}

static HRESULT WINAPI GetOverlayImage(EXCOMCTL_LIST *list, int overlay, int *image)
{
    if (image == NULL) return E_POINTER_;
    if (overlay < 1 || overlay > OVERLAY_IMAGES) return E_INVALIDARG_;
    *image = list->OverlayImage[overlay - 1];
    return S_OK_;
}

const void *const kImageListFunctions[IMAGE_LIST_FUNCTIONS] = {
    ExComctlQueryInterface, AddReference, Release,
    Add, ReplaceIcon, SetOverlayImage, Replace, AddMasked, Draw, Remove, GetIcon, GetImageInfo, Copy, Merge, Clone,
    GetImageRect, GetIconSize, SetIconSize, GetImageCount, SetImageCount, SetBkColor, GetBkColor,
    BeginDrag, EndDrag, DragEnter, DragLeave, DragMove, SetDragCursorImage, DragShowNolock, GetDragImage,
    GetItemFlags, GetOverlayImage
};

/*---------------------------------------------------------------------------
  IImageList of a list that has ended, for who still has the interface: nothing
  but AddRef and Release. One function for each number of arguments.
---------------------------------------------------------------------------*/
static HRESULT WINAPI Ended0(PVOID list)                                                          { (void)list; return E_FAIL_; }
static HRESULT WINAPI Ended1(PVOID list, DWORD a)                                                 { (void)list; (void)a; return E_FAIL_; }
static HRESULT WINAPI Ended2(PVOID list, DWORD a, DWORD b)                                        { (void)list; (void)a; (void)b; return E_FAIL_; }
static HRESULT WINAPI Ended3(PVOID list, DWORD a, DWORD b, DWORD c)                               { (void)list; (void)a; (void)b; (void)c; return E_FAIL_; }
static HRESULT WINAPI Ended4(PVOID list, DWORD a, DWORD b, DWORD c, DWORD d)                      { (void)list; (void)a; (void)b; (void)c; (void)d; return E_FAIL_; }
static HRESULT WINAPI Ended7(PVOID list, DWORD a, DWORD b, DWORD c, DWORD d, DWORD e, DWORD f, DWORD g)
{
    (void)list; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
    return E_FAIL_;
}

const void *const kEndedListFunctions[IMAGE_LIST_FUNCTIONS] = {
    Ended2, AddReference, Release,
    Ended3 /* Add */, Ended3 /* ReplaceIcon */, Ended2 /* SetOverlayImage */, Ended3 /* Replace */, Ended3 /* AddMasked */,
    Ended1 /* Draw */, Ended1 /* Remove */, Ended3 /* GetIcon */, Ended2 /* GetImageInfo */, Ended4 /* Copy */, Ended7 /* Merge */,
    Ended2 /* Clone */, Ended2 /* GetImageRect */, Ended2 /* GetIconSize */, Ended2 /* SetIconSize */, Ended1 /* GetImageCount */,
    Ended1 /* SetImageCount */, Ended2 /* SetBkColor */, Ended1 /* GetBkColor */, Ended3 /* BeginDrag */, Ended0 /* EndDrag */,
    Ended3 /* DragEnter */, Ended1 /* DragLeave */, Ended2 /* DragMove */, Ended4 /* SetDragCursorImage */,
    Ended1 /* DragShowNolock */, Ended4 /* GetDragImage */, Ended2 /* GetItemFlags */, Ended2 /* GetOverlayImage */
};

/*---------------------------------------------------------------------------
  IImageListPriv: the interface is the address of the front's field.
---------------------------------------------------------------------------*/
#define LIST_OF(field, interface) \
    ListBehind((EXCOMCTL_LIST_FRONT *)((BYTE *)(interface) - __builtin_offsetof(EXCOMCTL_LIST_FRONT, field)))

static HRESULT WINAPI PrivateQueryInterface(const void **me, const EXCOMCTL_GUID *interfaceId, void **result)
{
    return ExComctlQueryInterface(LIST_OF(PrivateFunctions, me), interfaceId, result);
}

static ULONG WINAPI PrivateAddReference(const void **me) { return ExComctlAddReference(LIST_OF(PrivateFunctions, me)); }
static ULONG WINAPI PrivateRelease(const void **me)      { return ExComctlRelease(LIST_OF(PrivateFunctions, me)); }

static HRESULT WINAPI SetFlags(const void **me, UINT flags)
{
    return g_windows2000s.SetFlags(LIST_OF(PrivateFunctions, me), flags) ? S_OK_ : E_INVALIDARG_;
}

static HRESULT WINAPI GetFlags(const void **me, UINT *flags)
{
    const EXCOMCTL_LIST *list = LIST_OF(PrivateFunctions, me);
    if (flags == NULL) return E_POINTER_;
    *flags = (list->Flags & ILC_TOLD) | (list->Mirror != NULL ? ILC_MIRROR_ : 0);
    return S_OK_;
}

static HRESULT WINAPI SetColorTable(const void **me, int first, int count, const DWORD *colours, int *set)
{
    EXCOMCTL_LIST *list = LIST_OF(PrivateFunctions, me);
    if (set == NULL) return E_POINTER_;
    if (list->ImageDc == NULL) return E_FAIL_;
    *set = (int)SetDIBColorTable(list->ImageDc, (UINT)first, (UINT)count, colours);
    return S_OK_;
}

/* ("GetPrivateGoo" in Windows XP.) */
static HRESULT WINAPI GetBitmaps(const void **me, HBITMAP *image, HDC *imageContext, HBITMAP *mask, HDC *maskContext)
{
    const EXCOMCTL_LIST *list = LIST_OF(PrivateFunctions, me);
    if (image != NULL) *image = list->ImageBitmap;
    if (imageContext != NULL) *imageContext = list->ImageDc;
    if (mask != NULL) *mask = list->MaskBitmap;
    if (maskContext != NULL) *maskContext = list->MaskDc;
    return S_OK_;
}

static HRESULT WINAPI GetMirror(const void **me, const EXCOMCTL_GUID *interfaceId, void **mirror)
{
    EXCOMCTL_LIST *list = LIST_OF(PrivateFunctions, me);
    return list->Mirror != NULL ? ExComctlQueryInterface(list->Mirror, interfaceId, mirror) : E_NOINTERFACE_;
}

static HRESULT WINAPI CopyDitherImage(const void **me, WORD image, int x, int y, PVOID sourceList, int sourceImage, UINT style)
{
    return ExComctlCopyDithered(LIST_OF(PrivateFunctions, me), image, x, y, sourceList, sourceImage, style);
}

const void *const kPrivateFunctions[] = {
    PrivateQueryInterface, PrivateAddReference, PrivateRelease,
    SetFlags, GetFlags, SetColorTable, GetBitmaps, GetMirror, CopyDitherImage
};

/*---------------------------------------------------------------------------
  IPersistStream and IImageListPersistStream. A stream 5.81 writes is the one
  Windows XP calls "down-level" (ILP_DOWNLEVEL); both versions read it.
---------------------------------------------------------------------------*/
static HRESULT WriteList(EXCOMCTL_LIST *list, PVOID stream)
{
    return stream != NULL ? AsResult(g_windows2000s.Write(list, stream)) : E_INVALIDARG_;
}

/* What the stream holds becomes the contents of this list: 5.81 makes a new one
   of it, and the two change their fields. */
static HRESULT ReadList(EXCOMCTL_LIST *list, PVOID stream)
{
    EXCOMCTL_LIST *read = stream != NULL ? (EXCOMCTL_LIST *)g_windows2000s.Read(stream) : NULL;
    BYTE *mine = (BYTE *)list, *new = (BYTE *)read, before;
    ULONG at;

    if (read == NULL) return stream != NULL ? E_FAIL_ : E_INVALIDARG_;
    for (at = 0; at < sizeof(*list); at++) {
        before = mine[at];
        mine[at] = new[at];
        new[at] = before;
    }
    g_windows2000s.Destroy(read);
    return S_OK_;
}

static HRESULT WINAPI StreamQueryInterface(const void **me, const EXCOMCTL_GUID *interfaceId, void **result)
{
    return ExComctlQueryInterface(LIST_OF(StreamFunctions, me), interfaceId, result);
}

static ULONG WINAPI StreamAddReference(const void **me) { return ExComctlAddReference(LIST_OF(StreamFunctions, me)); }
static ULONG WINAPI StreamRelease(const void **me)      { return ExComctlRelease(LIST_OF(StreamFunctions, me)); }

static HRESULT WINAPI GetClassID(const void **me, EXCOMCTL_GUID *classId)
{
    (void)me;
    if (classId == NULL) return E_POINTER_;
    *classId = kClassImageList;
    return S_OK_;
}

static HRESULT WINAPI IsDirty(const void **me)                        { (void)me; return E_NOTIMPL_; }      /* Windows XP's answers */
static HRESULT WINAPI GetSizeMax(const void **me, EXCOMCTL_ULARGE *bytes) { (void)me; (void)bytes; return E_NOTIMPL_; }

static HRESULT WINAPI Load(const void **me, PVOID stream)
{
    return ReadList(LIST_OF(StreamFunctions, me), stream);
}

static HRESULT WINAPI Save(const void **me, PVOID stream, BOOL clearDirty)
{
    (void)clearDirty;
    return WriteList(LIST_OF(StreamFunctions, me), stream);
}

const void *const kStreamFunctions[] = {
    StreamQueryInterface, StreamAddReference, StreamRelease, GetClassID, IsDirty, Load, Save, GetSizeMax
};

static HRESULT WINAPI StreamExQueryInterface(const void **me, const EXCOMCTL_GUID *interfaceId, void **result)
{
    return ExComctlQueryInterface(LIST_OF(StreamExFunctions, me), interfaceId, result);
}

static ULONG WINAPI StreamExAddReference(const void **me) { return ExComctlAddReference(LIST_OF(StreamExFunctions, me)); }
static ULONG WINAPI StreamExRelease(const void **me)      { return ExComctlRelease(LIST_OF(StreamExFunctions, me)); }

static HRESULT WINAPI LoadEx(const void **me, DWORD flags, PVOID stream)
{
    (void)flags;
    return ReadList(LIST_OF(StreamExFunctions, me), stream);
}

static HRESULT WINAPI SaveEx(const void **me, DWORD flags, PVOID stream)
{
    (void)flags;
    return WriteList(LIST_OF(StreamExFunctions, me), stream);
}

const void *const kStreamExFunctions[] = {
    StreamExQueryInterface, StreamExAddReference, StreamExRelease, LoadEx, SaveEx
};
