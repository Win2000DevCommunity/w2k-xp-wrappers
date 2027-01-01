/*===========================================================================
  excomctl_imagelists.h -- the image lists of Windows 2000's common controls
                           are image lists for Windows XP's, too
                           (internal to ExComctl).

  WHY
  ---
  Windows XP has two libraries of common controls: comctl32.dll 5.82 in the
  system directory, and Common Controls 6.0 side by side with it, for who asks
  for it in a manifest. Both can be in one program, and then an image list of
  one is good for the other. An HIMAGELIST is an object there: it points at the
  object's IImageList interface (commoncontrols.h), with the mark 'HIML' in
  front of it, and every ImageList_ function of both libraries looks at the mark
  and has the object do the work.

  Windows 2000's comctl32.dll 5.81 keeps an image list in a structure that only
  its own functions and controls can use. ExWrapper brings Common Controls 6.0
  to Windows 2000 (DEFERRED_LOWLEVEL.md A30), and the two meet in every program
  whose plug-ins or whose own manifests ask for 6.0 while Windows 2000's shell,
  which uses 5.81, is in it: the shell's icons, the pictures of Explorer's
  toolbars, those of a folder's list are 5.81's. To 6.0 they were no image
  lists: nothing was drawn, the number of pictures was 0, a picture could not be
  added. A plug-in that waits for its picture can wait for ever: the toolbar
  "Folder Sync" of Office 2010 added its picture to Explorer's again and again,
  and kept the processor busy as long as a folder window was open (B58).

  WHAT IS DONE
  ------------
  The structures of 5.81 get the shape Windows XP's objects have, where they
  are. Both shapes fit into one:

      Windows XP's image list                 Windows 2000's, with its front
                                          -32   EXCOMCTL_LIST_FRONT: the count of
       -8   its class's functions               references, the other interfaces
       -4   'HIML'                         -4   'HIML'
        0   address of IImageList's         0   'HIML'
            functions                           4, 8, ...: the list's own fields
        4   ...

  The one field both need for themselves is the first. It holds the mark 'HIML'
  for 5.81, which is the number 0x4C4D4948 -- and that is an address, too, an
  ordinary one in the middle of a program's memory. So IImageList's functions
  are put there, and whoever takes the field for their address finds them.

  Every list of 5.81's gets its front when 5.81 makes it; the functions are put
  in their place, and the marks in front of the lists, as soon as both libraries
  are in the program. Before that, and in the programs that never have both,
  nothing but the 32 bytes in front of a list is different. No library is
  changed: 5.81 gets the memory for its lists from here (two of its imports, in
  memory), and uses them as always.

  The other direction -- a list of 6.0's given to a control of 5.81's -- stays as
  it is: 5.81 knows the structure and nothing else.

      excomctl.c               start: finds the libraries, brings them together
      excomctl_listfront.c     the front of a list: memory, references, marks
      excomctl_listobject.c    IImageList and the other interfaces, over 5.81's functions
      excomctl_listdraw.c      what 5.81 has no code for: drawing scaled or with a
                               state, mixing with a list of 6.0's
===========================================================================*/
#ifndef EXCOMCTL_IMAGELISTS_H
#define EXCOMCTL_IMAGELISTS_H

#include "excore.h"

typedef LONG HRESULT;
typedef DWORD COLORREF;
typedef HANDLE HWND, HDC, HBITMAP, HBRUSH, HICON, HIMAGELIST, HLOCAL, HGDIOBJ;

#define S_OK_             ((HRESULT)0x00000000L)
#define E_NOTIMPL_        ((HRESULT)0x80004001L)
#define E_NOINTERFACE_    ((HRESULT)0x80004002L)
#define E_POINTER_        ((HRESULT)0x80004003L)
#define E_FAIL_           ((HRESULT)0x80004005L)
#define E_UNEXPECTED_     ((HRESULT)0x8000FFFFL)
#define E_OUTOFMEMORY_    ((HRESULT)0x8007000EL)
#define E_INVALIDARG_     ((HRESULT)0x80070057L)

/* The mark of an image list, in both systems: the letters "HIML". */
#define IMAGE_LIST_MARK   0x4C4D4948u

/*---------------------------------------------------------------------------
  A list of Windows 2000's comctl32.dll. All its builds have this structure:
  5.81.3502.6601 (Service Pack 4, Update Rollup 1), 5.81.4916.400 (Internet
  Explorer 6 SP1).
---------------------------------------------------------------------------*/
#define OVERLAY_IMAGES    15

typedef struct EXCOMCTL_LIST {
    DWORD      Mark;                           /* 000  IMAGE_LIST_MARK; 0 when the list has ended  */
    int        ImageCount;                     /* 004                                              */
    int        ImagesAllocated;                /* 008                                              */
    int        GrowBy;                         /* 00C                                              */
    int        Width, Height;                  /* 010  of an image                                 */
    int        ImagesPerRow;                   /* 018  of the bitmaps                              */
    UINT       Flags;                          /* 01C  ILC_                                        */
    COLORREF   BlendColour;                    /* 020  of the last blended drawing                 */
    COLORREF   Background;                     /* 024  CLR_NONE: transparent                       */
    HBRUSH     BackgroundBrush;                /* 028                                              */
    BOOL       BackgroundIsExact;              /* 02C  the bitmap can have this very colour        */
    HBITMAP    ImageBitmap, MaskBitmap;        /* 030                                              */
    HDC        ImageDc, MaskDc;                /* 038  hold the bitmaps; MaskDc NULL: no mask      */
    int        OverlayImage[OVERLAY_IMAGES];   /* 040  the image of overlay 1, 2, ...; -1: none    */
    DWORD      OverlayPlaces[76];              /* 07C  the part of each that is not empty          */
    struct EXCOMCTL_LIST *Mirror;              /* 1AC  the list for mirrored windows, or NULL      */
    DWORD      Others[274];                    /* 1B0                                              */
} EXCOMCTL_LIST;                               /* 5F8                                              */

/*---------------------------------------------------------------------------
  What is in front of it.
---------------------------------------------------------------------------*/
typedef struct EXCOMCTL_LIST_FRONT {
    struct EXCOMCTL_LIST_FRONT *Next, *Previous;    /* all lists of the program                       */
    const void *PrivateFunctions;                   /* the address of each of these three fields is   */
    const void *StreamFunctions;                    /* the interface: IImageListPriv, IPersistStream, */
    const void *StreamExFunctions;                  /* IImageListPersistStream                        */
    LONG        References;                         /* Windows XP's: a new list has one, its owner's  */
    DWORD       Unused;                             /* Windows XP's object has its class here         */
    DWORD       Mark;                               /* IMAGE_LIST_MARK, or LIST_FRONT_WAITS           */
} EXCOMCTL_LIST_FRONT;                              /* 32 bytes: a list stays aligned as memory is    */

/* A front before both libraries are in the program. (Neither mark can stand in
   front of any other memory of the heap: the last of these four bytes is the
   number of a heap segment there, less than 64.) */
#define LIST_FRONT_WAITS  0x6C6D6968u               /* "himl" */

static __inline EXCOMCTL_LIST_FRONT *FrontOf(EXCOMCTL_LIST *list)
{
    return (EXCOMCTL_LIST_FRONT *)list - 1;
}

static __inline EXCOMCTL_LIST *ListBehind(EXCOMCTL_LIST_FRONT *front)
{
    return (EXCOMCTL_LIST *)(front + 1);
}

/* excomctl_listfront.c */
void ExComctlPrepareFronts(void);                          /* once, before the others                          */
void ExComctlGiveListsFronts(HMODULE windows2000s);        /* the lists this library makes from now on         */
BOOL ExComctlMarkLists(void);                              /* Windows XP's library may use them: TRUE when so  */
BOOL ExComctlIsWindows2000sList(const void *list);         /* ... that Windows XP's library sees as an object  */
ULONG ExComctlAddReference(EXCOMCTL_LIST *list);
ULONG ExComctlRelease(EXCOMCTL_LIST *list);                /* the last one ends the list                       */

/* excomctl_listobject.c */
#define IMAGE_LIST_FUNCTIONS  32
extern const void *const kImageListFunctions[IMAGE_LIST_FUNCTIONS];        /* IImageList                 */
extern const void *const kEndedListFunctions[IMAGE_LIST_FUNCTIONS];        /* of a list that has ended   */
extern const void *const kPrivateFunctions[], *const kStreamFunctions[], *const kStreamExFunctions[];

typedef struct EXCOMCTL_GUID { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } EXCOMCTL_GUID;
extern const EXCOMCTL_GUID kInterfaceImageList;
HRESULT WINAPI ExComctlQueryInterface(EXCOMCTL_LIST *list, const EXCOMCTL_GUID *interfaceId, void **result);

/* IMAGELISTDRAWPARAMS of Windows XP; 5.81 knows the fields before State. */
typedef struct EXCOMCTL_DRAW_PARAMETERS {
    DWORD      Size;
    HIMAGELIST List;
    int        Image;
    HDC        Target;
    int        X, Y, Width, Height;            /* in the target; 0: the image's own size            */
    int        ImageX, ImageY;                 /* the first point of the image                      */
    COLORREF   Background, Foreground;
    UINT       Style;                          /* ILD_                                              */
    DWORD      RasterOperation;
    DWORD      State;                          /* ILS_                                              */
    DWORD      Frame;                          /* how much of it                                    */
    COLORREF   Effect;
} EXCOMCTL_DRAW_PARAMETERS;
#define DRAW_PARAMETERS_SIZE_5  0x38u          /* without the last three                            */
#define DRAW_PARAMETERS_SIZE_6  0x44u

#define ILD_TRANSPARENT_        0x00000001u
#define ILD_BLEND50_            0x00000004u
#define ILD_MASK_               0x00000010u
#define ILD_IMAGE_              0x00000020u
#define ILD_OVERLAYMASK_        0x00000F00u
#define ILD_SCALE_              0x00002000u
#define ILD_DPISCALE_           0x00004000u
#define ILD_KNOWN_TO_5_         0x00000FFFu
#define ILS_ALL_                0x0000000Fu    /* glow, shadow, grey, partly transparent            */
#define ILC_MASK_               0x00000001u
#define ILC_COLOR24_            0x00000018u
#define CLR_NONE_               0xFFFFFFFFu
#define CLR_DEFAULT_            0xFF000000u

typedef struct EXCOMCTL_RECT { LONG Left, Top, Right, Bottom; } EXCOMCTL_RECT;
typedef struct EXCOMCTL_POINT { LONG X, Y; } EXCOMCTL_POINT;
typedef struct EXCOMCTL_IMAGE_INFO {
    HBITMAP ImageBitmap, MaskBitmap;
    int     Unused1, Unused2;
    EXCOMCTL_RECT Image;
} EXCOMCTL_IMAGE_INFO;

/* The functions of Windows 2000's comctl32.dll (excomctl.c). */
typedef struct EXCOMCTL_FUNCTIONS {
    int        (WINAPI *Add)(HIMAGELIST list, HBITMAP image, HBITMAP mask);
    int        (WINAPI *ReplaceIcon)(HIMAGELIST list, int image, HICON icon);
    BOOL       (WINAPI *SetOverlayImage)(HIMAGELIST list, int image, int overlay);
    BOOL       (WINAPI *Replace)(HIMAGELIST list, int image, HBITMAP bitmap, HBITMAP mask);
    int        (WINAPI *AddMasked)(HIMAGELIST list, HBITMAP image, COLORREF maskColour);
    BOOL       (WINAPI *DrawIndirect)(EXCOMCTL_DRAW_PARAMETERS *parameters);
    BOOL       (WINAPI *Remove)(HIMAGELIST list, int image);
    HICON      (WINAPI *GetIcon)(HIMAGELIST list, int image, UINT style);
    BOOL       (WINAPI *GetImageInfo)(HIMAGELIST list, int image, EXCOMCTL_IMAGE_INFO *info);
    BOOL       (WINAPI *Copy)(HIMAGELIST target, int targetImage, HIMAGELIST source, int sourceImage, UINT flags);
    HIMAGELIST (WINAPI *Merge)(HIMAGELIST first, int firstImage, HIMAGELIST second, int secondImage, int x, int y);
    HIMAGELIST (WINAPI *Duplicate)(HIMAGELIST list);
    BOOL       (WINAPI *SetIconSize)(HIMAGELIST list, int width, int height);
    BOOL       (WINAPI *SetImageCount)(HIMAGELIST list, UINT count);
    COLORREF   (WINAPI *SetBkColor)(HIMAGELIST list, COLORREF colour);
    BOOL       (WINAPI *BeginDrag)(HIMAGELIST list, int image, int hotspotX, int hotspotY);
    void       (WINAPI *EndDrag)(void);
    BOOL       (WINAPI *DragEnter)(HWND window, int x, int y);
    BOOL       (WINAPI *DragLeave)(HWND window);
    BOOL       (WINAPI *DragMove)(int x, int y);
    BOOL       (WINAPI *SetDragCursorImage)(HIMAGELIST list, int image, int hotspotX, int hotspotY);
    BOOL       (WINAPI *DragShowNolock)(BOOL show);
    HIMAGELIST (WINAPI *GetDragImage)(EXCOMCTL_POINT *place, EXCOMCTL_POINT *hotspot);
    UINT       (WINAPI *GetFlags)(HIMAGELIST list);
    BOOL       (WINAPI *SetFlags)(HIMAGELIST list, UINT flags);
    HIMAGELIST (WINAPI *Read)(PVOID stream);
    BOOL       (WINAPI *Write)(HIMAGELIST list, PVOID stream);
    HIMAGELIST (WINAPI *Create)(int width, int height, UINT flags, int images, int growBy);
    BOOL       (WINAPI *Destroy)(HIMAGELIST list);
} EXCOMCTL_FUNCTIONS;
extern EXCOMCTL_FUNCTIONS g_windows2000s;

/* One of Windows XP's comctl32.dll (excomctl.c); NULL when it is not in the
   program. It is asked for each time: a program can let go of that library. */
FARPROC ExComctlWindowsXpsFunction(LPCSTR name);

/* excomctl_listdraw.c */
HRESULT ExComctlDraw(EXCOMCTL_LIST *list, const EXCOMCTL_DRAW_PARAMETERS *asked);
HRESULT ExComctlMerge(EXCOMCTL_LIST *list, int image, PVOID otherList, int otherImage, int x, int y,
                      const EXCOMCTL_GUID *interfaceId, void **merged);
HRESULT ExComctlSetDragCursor(PVOID otherList, int image, int hotspotX, int hotspotY);
void    ExComctlForgetDragCursor(void);
HRESULT ExComctlCopyDithered(EXCOMCTL_LIST *list, int image, int x, int y, PVOID sourceList, int sourceImage, UINT style);

#endif /* EXCOMCTL_IMAGELISTS_H */
