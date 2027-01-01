/*===========================================================================
  imageliststest.c -- IMGLTEST.EXE: one program, both libraries of common
                      controls, and image lists that go from one to the other
                      (ExComctl's excomctl_list*.c).

  WHAT IS TESTED
  --------------
  The program starts with Windows' own comctl32.dll (5.82 on Windows XP, 5.81 on
  Windows 2000) and loads Common Controls 6.0 beside it, through the activation
  context of its resource 123 -- what a plug-in with a manifest does in Windows
  Explorer. Then a list made by Windows' own library is given to everything in
  6.0 that takes one:

    libraries     both are loaded, and they are two
    count         number of images, size, flags, background colour, read by 6.0
    change        images and icons added, replaced, moved, removed, the number
                  set, the background set, by 6.0 -- read by both
    places        ImageList_GetImageInfo, ImageList_GetImageRect
    drawing       every style both know gives the same picture in both, overlay
                  images included; an icon made of an image by 6.0
    scaled        ILD_SCALE: the picture at another size, by 6.0
    states        ILS_SATURATE: grey; ILS_ALPHA: partly transparent
    copies        ImageList_Duplicate by 6.0: a list both can use
    merged        ImageList_Merge of one list of each, both ways round
    interface     HIMAGELIST_QueryInterface: the interface is the handle;
                  IImageList's own functions; its references
    streams       written by 6.0, read by both
    dragging      an image of it dragged by 6.0, with a pointer of 6.0's over it
    controls      6.0's list view, tree view, toolbar, tab, header, combo box
                  with images and rebar take the list, give the very same handle
                  back, and show its images
    shell         the shell's icons (SHGetFileInfo) for 6.0
    end           a list ended by 6.0; one ended by its own library while
                  somebody has its interface
    threads       lists made, used by 6.0 and ended by several threads

  Windows XP SP3 gives the same answers, with one exception: its 6.0 does not
  draw the lists of its 5.82 (that one takes IMAGELISTDRAWPARAMS only in the size
  it had before 6.0), which nobody misses there, as Windows XP's shell makes its
  lists with 6.0. Windows 2000's shell makes them with 5.81, so here they have to
  be drawn. What depends on it is judged on Windows 2000, and shown (INFO) on
  Windows XP.

  The other direction -- a list of 6.0's for Windows' own library -- is shown,
  not judged: Windows XP's 5.82 takes it, Windows 2000's 5.81 does not.

  A machine without Common Controls 6.0 in its side-by-side store: one line of
  INFO. Exit code: the number of failed checks.
===========================================================================*/
#include "excore.h"

#define REPORT_PREFIX "IMGLTEST: "

/*---------------------------------------------------------------------------
  Declarations (no SDK headers in this build).
---------------------------------------------------------------------------*/
typedef HANDLE HWND, HDC, HBITMAP, HICON, HIMAGELIST, HGDIOBJ, HBRUSH;
typedef LONG   HRESULT;
typedef LONG   LRESULT;
typedef UINT   WPARAM;
typedef DWORD  COLORREF;
typedef struct { LONG left, top, right, bottom; } RECT_;
typedef struct { LONG x, y; } POINT_;
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID_;
typedef struct { HBITMAP Image, Mask; int Unused1, Unused2; RECT_ Place; } IMAGEINFO_;
typedef struct {
    DWORD Size; HIMAGELIST List; int Image; HDC Target; int X, Y, Width, Height, ImageX, ImageY;
    COLORREF Background, Foreground; UINT Style; DWORD RasterOperation, State, Frame; COLORREF Effect;
} DRAWPARAMS_;
typedef struct { DWORD Size, Major, Minor, Build, Platform; } DLLVERSION_;
typedef struct { BOOL IsIcon; DWORD HotspotX, HotspotY; HBITMAP Mask, Colour; } ICONINFO_;
typedef struct {
    ULONG cbSize; DWORD dwFlags; LPCWSTR lpSource; USHORT wProcessorArchitecture; USHORT wLangId;
    LPCWSTR lpAssemblyDirectory; LPCWSTR lpResourceName; LPCWSTR lpApplicationName; HMODULE hModule;
} ACTCTX_;

__declspec(dllimport) BOOL    WINAPI InitCommonControlsEx(const DWORD *);
__declspec(dllimport) HWND    WINAPI CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, LPVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(HWND);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateActCtxW(const ACTCTX_ *);
__declspec(dllimport) BOOL    WINAPI ActivateActCtx(HANDLE, ULONG_PTR *);
__declspec(dllimport) BOOL    WINAPI DeactivateActCtx(DWORD, ULONG_PTR);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) HDC     WINAPI CreateCompatibleDC(HDC);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HDC);
__declspec(dllimport) HBITMAP WINAPI CreateBitmap(int, int, UINT, UINT, const void *);
__declspec(dllimport) HBITMAP WINAPI CreateDIBSection(HDC, const void *, UINT, void **, HANDLE, DWORD);
__declspec(dllimport) HGDIOBJ WINAPI SelectObject(HDC, HGDIOBJ);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HGDIOBJ);
__declspec(dllimport) BOOL    WINAPI GdiFlush(void);

/* user32's and others' functions no import library of the project has. */
static LRESULT (WINAPI *sendMessage)(HWND, UINT, WPARAM, LPARAM);
static HICON   (WINAPI *createIcon)(ICONINFO_ *);
static BOOL    (WINAPI *destroyIcon)(HICON);
static BOOL    (WINAPI *getIconInfo)(HICON, ICONINFO_ *);
static BOOL    (WINAPI *drawIcon)(HDC, int, int, HICON, int, int, UINT, HBRUSH, UINT);
static HRESULT (WINAPI *createStream)(HANDLE, BOOL, PVOID *);
static DWORD   (WINAPI *getFileInfo)(LPCWSTR, DWORD, PVOID, UINT, UINT);

#define WS_CHILD_               0x40000000UL
#define WS_VISIBLE_             0x10000000UL
#define WS_POPUP_               0x80000000UL
#define ACTCTX_RESOURCE_NAME    0x00000008UL
#define ACTCTX_MODULE           0x00000080UL
#define MANIFEST_RESOURCE       123                         /* imageliststest.rc */
#define ILC_MASK_               0x0001u
#define ILC_COLOR24_            0x0018u
#define ILD_TRANSPARENT_        0x0001u
#define ILD_BLEND25_            0x0002u
#define ILD_BLEND50_            0x0004u
#define ILD_MASK_               0x0010u
#define ILD_IMAGE_              0x0020u
#define ILD_SCALE_              0x2000u
#define ILS_SATURATE_           0x0004u
#define ILS_ALPHA_              0x0008u
#define CLR_NONE_               0xFFFFFFFFu
#define CLR_DEFAULT_            0xFF000000u
#define RGB_(r, g, b)           ((COLORREF)((r) | ((g) << 8) | ((b) << 16)))
#define IMAGE_SIZE              16
#define CANVAS_SIZE             48
#define CANVAS_COLOUR           0x00C0B0A0u                 /* a DIB's order: blue lowest */

/* The functions of a library. */
typedef struct {
    HIMAGELIST (WINAPI *Create)(int, int, UINT, int, int);
    BOOL       (WINAPI *Destroy)(HIMAGELIST);
    int        (WINAPI *GetImageCount)(HIMAGELIST);
    BOOL       (WINAPI *SetImageCount)(HIMAGELIST, UINT);
    int        (WINAPI *Add)(HIMAGELIST, HBITMAP, HBITMAP);
    int        (WINAPI *ReplaceIcon)(HIMAGELIST, int, HICON);
    COLORREF   (WINAPI *SetBkColor)(HIMAGELIST, COLORREF);
    COLORREF   (WINAPI *GetBkColor)(HIMAGELIST);
    BOOL       (WINAPI *SetOverlayImage)(HIMAGELIST, int, int);
    BOOL       (WINAPI *Draw)(HIMAGELIST, int, HDC, int, int, UINT);
    BOOL       (WINAPI *DrawEx)(HIMAGELIST, int, HDC, int, int, int, int, COLORREF, COLORREF, UINT);
    BOOL       (WINAPI *DrawIndirect)(DRAWPARAMS_ *);
    BOOL       (WINAPI *Replace)(HIMAGELIST, int, HBITMAP, HBITMAP);
    int        (WINAPI *AddMasked)(HIMAGELIST, HBITMAP, COLORREF);
    BOOL       (WINAPI *Remove)(HIMAGELIST, int);
    HICON      (WINAPI *GetIcon)(HIMAGELIST, int, UINT);
    BOOL       (WINAPI *Copy)(HIMAGELIST, int, HIMAGELIST, int, UINT);
    HIMAGELIST (WINAPI *Merge)(HIMAGELIST, int, HIMAGELIST, int, int, int);
    HIMAGELIST (WINAPI *Duplicate)(HIMAGELIST);
    BOOL       (WINAPI *GetImageRect)(HIMAGELIST, int, RECT_ *);
    BOOL       (WINAPI *GetImageInfo)(HIMAGELIST, int, IMAGEINFO_ *);
    BOOL       (WINAPI *GetIconSize)(HIMAGELIST, int *, int *);
    BOOL       (WINAPI *SetIconSize)(HIMAGELIST, int, int);
    UINT       (WINAPI *GetFlags)(HIMAGELIST);
    BOOL       (WINAPI *BeginDrag)(HIMAGELIST, int, int, int);
    void       (WINAPI *EndDrag)(void);
    BOOL       (WINAPI *DragEnter)(HWND, int, int);
    BOOL       (WINAPI *DragMove)(int, int);
    BOOL       (WINAPI *DragLeave)(HWND);
    BOOL       (WINAPI *DragShowNolock)(BOOL);
    BOOL       (WINAPI *SetDragCursorImage)(HIMAGELIST, int, int, int);
    HIMAGELIST (WINAPI *GetDragImage)(POINT_ *, POINT_ *);
    BOOL       (WINAPI *Write)(HIMAGELIST, PVOID);
    HIMAGELIST (WINAPI *Read)(PVOID);
    HRESULT    (WINAPI *GetVersion)(DLLVERSION_ *);
    BOOL       (WINAPI *InitEx)(const DWORD *);
    HRESULT    (WINAPI *QueryInterface)(HIMAGELIST, const GUID_ *, PVOID *);        /* 6.0's alone */
} LIBRARY;
static const char *const kFunctionNames[] = {
    "ImageList_Create", "ImageList_Destroy", "ImageList_GetImageCount", "ImageList_SetImageCount", "ImageList_Add",
    "ImageList_ReplaceIcon", "ImageList_SetBkColor", "ImageList_GetBkColor", "ImageList_SetOverlayImage", "ImageList_Draw",
    "ImageList_DrawEx", "ImageList_DrawIndirect", "ImageList_Replace", "ImageList_AddMasked", "ImageList_Remove",
    "ImageList_GetIcon", "ImageList_Copy", "ImageList_Merge", "ImageList_Duplicate", "ImageList_GetImageRect",
    "ImageList_GetImageInfo", "ImageList_GetIconSize", "ImageList_SetIconSize", "ImageList_GetFlags", "ImageList_BeginDrag",
    "ImageList_EndDrag", "ImageList_DragEnter", "ImageList_DragMove", "ImageList_DragLeave", "ImageList_DragShowNolock",
    "ImageList_SetDragCursorImage", "ImageList_GetDragImage", "ImageList_Write", "ImageList_Read", "DllGetVersion",
    "InitCommonControlsEx", "HIMAGELIST_QueryInterface"
};
typedef char EveryFunctionHasItsName[sizeof(LIBRARY) / sizeof(FARPROC) == sizeof(kFunctionNames) / sizeof(kFunctionNames[0]) ? 1 : -1];
static LIBRARY g_windows, g_six;                            /* Windows' own library, and 6.0 */
static HMODULE g_windowsModule, g_sixModule;
static HANDLE  g_context;                                   /* names 6.0 */
static BOOL    g_isWindows2000;                             /* there 6.0 draws the lists of Windows' own library */

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25; attempt++) {
        port = CreateFileW(L"COM1", 0x40000000UL, 0, NULL, 3, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitNumber(const char *label, LONG value)
{
    char text[13];
    int position = 12;
    DWORD magnitude = value < 0 ? 0u - (DWORD)value : (DWORD)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Emit(" "); Emit(label); Emit("="); Emit(text + position);
}

static void EmitHex(const char *label, DWORD value)
{
    static const char digits[] = "0123456789abcdef";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (i = 0; i < 8; i++) text[9 - i] = digits[(value >> (4 * i)) & 0xF];
    Emit(" "); Emit(label); Emit("="); Emit(text);
}

/* A check: a line for it when it fails, with the two numbers that say why; the
   ones that pass are counted. */
static BOOL Check(BOOL isRight, const char *name, const char *detail, LONG got, LONG wanted)
{
    if (isRight) { g_passed++; return TRUE; }
    g_failed++;
    Emit(REPORT_PREFIX "FAIL "); Emit(name); Emit(" "); Emit(detail);
    EmitNumber("got", got); EmitNumber("wanted", wanted); Emit("\r\n");
    return FALSE;
}

static BOOL Same(const char *name, const char *detail, LONG got, LONG wanted)
{
    return Check(got == wanted, name, detail, got, wanted);
}

/* ... a check for Windows 2000 alone. */
static BOOL SameHere(const char *name, const char *detail, LONG got, LONG wanted)
{
    return g_isWindows2000 ? Same(name, detail, got, wanted) : TRUE;
}

static void Part(const char *name, int failedBefore)
{
    Emit(REPORT_PREFIX); Emit(g_failed == failedBefore ? "PASS " : "FAIL "); Emit(name); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Pictures.
---------------------------------------------------------------------------*/
typedef struct { HDC Context; HBITMAP Bitmap; HGDIOBJ Before; DWORD *Pixels; int Size; } CANVAS;

static BOOL MakeCanvas(CANVAS *canvas, int size)
{
    DWORD header[10];
    int i;
    for (i = 0; i < 10; i++) header[i] = 0;
    header[0] = 40; header[1] = (DWORD)size; header[2] = (DWORD)-size; header[3] = 1 | (32u << 16);
    canvas->Size = size;
    canvas->Context = CreateCompatibleDC(NULL);
    canvas->Bitmap = CreateDIBSection(canvas->Context, header, 0, (void **)&canvas->Pixels, NULL, 0);
    if (canvas->Bitmap == NULL) return FALSE;
    canvas->Before = SelectObject(canvas->Context, canvas->Bitmap);
    return TRUE;
}

static void ClearCanvas(CANVAS *canvas)
{
    int i;
    GdiFlush();
    for (i = 0; i < canvas->Size * canvas->Size; i++) canvas->Pixels[i] = CANVAS_COLOUR;
}

static void EndCanvas(CANVAS *canvas)
{
    SelectObject(canvas->Context, canvas->Before);
    DeleteObject(canvas->Bitmap);
    DeleteDC(canvas->Context);
}

static COLORREF Pixel(const CANVAS *canvas, int x, int y)
{
    DWORD value;
    GdiFlush();
    value = canvas->Pixels[y * canvas->Size + x] & 0xFFFFFF;
    return RGB_((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF);
}

static int Differences(const CANVAS *first, const CANVAS *second)
{
    int i, different = 0;
    GdiFlush();
    for (i = 0; i < first->Size * first->Size; i++) different += (first->Pixels[i] ^ second->Pixels[i]) << 8 != 0;
    return different;
}

/* An image of 16 x 16 points: `colour`, with a black frame of one point, and
   transparent in its first `transparent` columns. */
static HBITMAP MakeImage(COLORREF colour, int transparent, HBITMAP *mask)
{
    static BYTE maskBits[IMAGE_SIZE * 2];
    CANVAS canvas;
    int x, y;
    DWORD dib = ((colour & 0xFF) << 16) | (colour & 0xFF00) | ((colour >> 16) & 0xFF);

    if (!MakeCanvas(&canvas, IMAGE_SIZE)) return NULL;
    for (y = 0; y < IMAGE_SIZE; y++)
        for (x = 0; x < IMAGE_SIZE; x++)
            canvas.Pixels[y * IMAGE_SIZE + x] =
                x < transparent || x == IMAGE_SIZE - 1 || y == 0 || y == IMAGE_SIZE - 1 ? 0 : dib;
    for (y = 0; y < IMAGE_SIZE; y++) {
        WORD row = 0;
        for (x = 0; x < transparent; x++) row = (WORD)(row | 0x8000u >> x);
        maskBits[y * 2] = (BYTE)(row >> 8);
        maskBits[y * 2 + 1] = (BYTE)row;
    }
    SelectObject(canvas.Context, canvas.Before);
    DeleteDC(canvas.Context);
    *mask = CreateBitmap(IMAGE_SIZE, IMAGE_SIZE, 1, 1, maskBits);
    return canvas.Bitmap;
}

/* A picture of an image of `list`, drawn by `library` into the middle of the canvas. */
static void DrawWith(const LIBRARY *library, CANVAS *canvas, HIMAGELIST list, int image, UINT style, COLORREF background,
                     COLORREF foreground)
{
    ClearCanvas(canvas);
    library->DrawEx(list, image, canvas->Context, 16, 16, 0, 0, background, foreground, style);
}

/* ... by 6.0, or by Windows' own library where 6.0 does not draw this list. */
static void DrawWithEither(CANVAS *canvas, HIMAGELIST list, int image)
{
    ClearCanvas(canvas);
    if (!g_six.Draw(list, image, canvas->Context, 16, 16, ILD_TRANSPARENT_))
        g_windows.Draw(list, image, canvas->Context, 16, 16, ILD_TRANSPARENT_);
}

static HIMAGELIST MakeList(const LIBRARY *library)
{
    static const COLORREF colours[3] = { RGB_(200, 30, 40), RGB_(20, 180, 60), RGB_(30, 60, 220) };
    HIMAGELIST list = library->Create(IMAGE_SIZE, IMAGE_SIZE, ILC_COLOR24_ | ILC_MASK_, 3, 2);
    HBITMAP image, mask;
    int i;
    for (i = 0; i < 3; i++) {
        image = MakeImage(colours[i], 4 + i, &mask);
        library->Add(list, image, mask);
        DeleteObject(image);
        DeleteObject(mask);
    }
    return list;
}

static HICON MakeIcon(COLORREF colour, int transparent)
{
    ICONINFO_ info;
    HICON icon;
    info.IsIcon = TRUE;
    info.HotspotX = info.HotspotY = 0;
    info.Colour = MakeImage(colour, transparent, &info.Mask);
    icon = createIcon(&info);
    DeleteObject(info.Colour);
    DeleteObject(info.Mask);
    return icon;
}

/*---------------------------------------------------------------------------
  The libraries.
---------------------------------------------------------------------------*/
static BOOL FindFunctions(LIBRARY *library, HMODULE module, BOOL isSix)
{
    FARPROC *functions = (FARPROC *)library;
    ULONG i;
    for (i = 0; i < sizeof(kFunctionNames) / sizeof(kFunctionNames[0]); i++) {
        functions[i] = GetProcAddress(module, kFunctionNames[i]);
        if (functions[i] == NULL && (isSix || i + 1 < sizeof(kFunctionNames) / sizeof(kFunctionNames[0]))) return FALSE;
    }
    return TRUE;
}

static DWORD MajorVersion(const LIBRARY *library)
{
    DLLVERSION_ version;
    version.Size = sizeof(version);
    version.Major = 0;
    library->GetVersion(&version);
    return version.Major;
}

static BOOL LoadSix(void)
{
    static WCHAR path[260];
    ACTCTX_ request;
    BYTE *bytes = (BYTE *)&request;
    ULONG_PTR cookie;
    DWORD i;
    for (i = 0; i < sizeof(request); i++) bytes[i] = 0;
    GetModuleFileNameW(NULL, path, 260);
    request.cbSize = sizeof(request);
    request.dwFlags = ACTCTX_MODULE | ACTCTX_RESOURCE_NAME;
    request.lpSource = path;
    request.hModule = GetModuleHandleW(NULL);
    request.lpResourceName = (LPCWSTR)(ULONG_PTR)MANIFEST_RESOURCE;
    g_context = CreateActCtxW(&request);
    if (g_context == INVALID_HANDLE_VALUE || !ActivateActCtx(g_context, &cookie)) return FALSE;
    g_sixModule = LoadLibraryW(L"comctl32.dll");
    DeactivateActCtx(0, cookie);
    return g_sixModule != NULL && g_sixModule != g_windowsModule;
}

/*---------------------------------------------------------------------------
  The parts. `list` is made by Windows' own library in each of them.
---------------------------------------------------------------------------*/
static void TestCount(void)
{
    int failed = g_failed, width = 0, height = 0;
    HIMAGELIST list = MakeList(&g_windows);
    Same("count", "images", g_six.GetImageCount(list), 3);
    Same("count", "size-answer", g_six.GetIconSize(list, &width, &height), TRUE);
    Same("count", "width", width, IMAGE_SIZE);
    Same("count", "height", height, IMAGE_SIZE);
    Same("count", "flags", (LONG)g_six.GetFlags(list), (LONG)g_windows.GetFlags(list));
    Same("count", "background", (LONG)g_six.GetBkColor(list), (LONG)CLR_NONE_);
    g_windows.SetBkColor(list, RGB_(1, 2, 3));
    Same("count", "background-set", (LONG)g_six.GetBkColor(list), (LONG)RGB_(1, 2, 3));
    Same("count", "no-list", g_six.GetImageCount((HIMAGELIST)&g_six), 0);
    g_windows.Destroy(list);
    Part("count", failed);
}

static void TestChange(CANVAS *first, CANVAS *second)
{
    int failed = g_failed;
    HIMAGELIST list = MakeList(&g_windows), reference = MakeList(&g_windows);
    HICON icon = MakeIcon(RGB_(250, 200, 10), 6);
    HBITMAP image, mask;
    int i;

    Same("change", "icon-added", g_six.ReplaceIcon(list, -1, icon), g_windows.ReplaceIcon(reference, -1, icon));
    Same("change", "icon-replaced", g_six.ReplaceIcon(list, 1, icon), g_windows.ReplaceIcon(reference, 1, icon));
    Same("change", "icon-nowhere", g_six.ReplaceIcon(list, 77, icon), -1);
    destroyIcon(icon);
    image = MakeImage(RGB_(90, 90, 200), 3, &mask);
    Same("change", "image-added", g_six.Add(list, image, mask), g_windows.Add(reference, image, mask));
    Same("change", "image-replaced", g_six.Replace(list, 0, image, mask), g_windows.Replace(reference, 0, image, mask));
    DeleteObject(image);
    DeleteObject(mask);
    image = MakeImage(RGB_(10, 250, 250), 0, &mask);
    Same("change", "masked-added", g_six.AddMasked(list, image, 0), 5);
    DeleteObject(image);
    image = MakeImage(RGB_(10, 250, 250), 0, &mask);                 /* (AddMasked changes the bitmap it gets) */
    g_windows.AddMasked(reference, image, 0);
    DeleteObject(image);
    DeleteObject(mask);
    Same("change", "count", g_windows.GetImageCount(list), 6);
    Same("change", "moved", g_six.Copy(list, 2, list, 4, 1), g_windows.Copy(reference, 2, reference, 4, 1));
    Same("change", "copied", g_six.Copy(list, 1, list, 5, 0), g_windows.Copy(reference, 1, reference, 5, 0));
    for (i = 0; i < 6; i++) {
        DrawWith(&g_windows, first, list, i, ILD_TRANSPARENT_, CLR_NONE_, CLR_NONE_);
        DrawWith(&g_windows, second, reference, i, ILD_TRANSPARENT_, CLR_NONE_, CLR_NONE_);
        Same("change", "picture", Differences(first, second), 0);
    }
    Same("change", "removed", g_six.Remove(list, 0), TRUE);
    Same("change", "count-removed", g_windows.GetImageCount(list), 5);
    Same("change", "remove-nothing", g_six.Remove(list, 40), FALSE);
    Same("change", "number-set", g_six.SetImageCount(list, 9), TRUE);
    Same("change", "count-set", g_windows.GetImageCount(list), 9);
    Same("change", "background-before", (LONG)g_six.SetBkColor(list, RGB_(9, 8, 7)), (LONG)CLR_NONE_);
    Same("change", "background-now", (LONG)g_windows.GetBkColor(list), (LONG)RGB_(9, 8, 7));
    Same("change", "size-set", g_six.SetIconSize(list, 24, 20), TRUE);
    Same("change", "size-again", g_six.SetIconSize(list, 24, 20), FALSE);
    Same("change", "count-sized", g_windows.GetImageCount(list), 0);
    Same("change", "all-removed", g_six.Remove(reference, -1), TRUE);
    Same("change", "count-none", g_windows.GetImageCount(reference), 0);
    g_windows.Destroy(list);
    g_windows.Destroy(reference);
    Part("change", failed);
}

static void TestPlaces(void)
{
    int failed = g_failed, i;
    HIMAGELIST list = MakeList(&g_windows);
    g_windows.SetImageCount(list, 7);
    for (i = -1; i < 8; i++) {
        IMAGEINFO_ one, other;
        RECT_ place;
        BOOL isImage = i >= 0 && i < 7;
        Same("places", "info", g_six.GetImageInfo(list, i, &one), isImage);
        Same("places", "rectangle", g_six.GetImageRect(list, i, &place), isImage);
        if (!isImage) continue;
        g_windows.GetImageInfo(list, i, &other);
        Same("places", "bitmap", (LONG)(ULONG_PTR)one.Image, (LONG)(ULONG_PTR)other.Image);
        Same("places", "mask", (LONG)(ULONG_PTR)one.Mask, (LONG)(ULONG_PTR)other.Mask);
        Same("places", "left", one.Place.left, other.Place.left);
        Same("places", "bottom", one.Place.bottom, other.Place.bottom);
        Same("places", "rectangle-right", place.right, other.Place.right);
        Same("places", "rectangle-top", place.top, other.Place.top);
    }
    g_windows.Destroy(list);
    Part("places", failed);
}

static void TestDrawing(CANVAS *first, CANVAS *second)
{
    static const UINT styles[] = { 0, ILD_TRANSPARENT_, ILD_MASK_, ILD_IMAGE_, ILD_BLEND25_, ILD_BLEND50_,
                                   ILD_BLEND50_ | ILD_TRANSPARENT_, 0x0100, 0x0100 | ILD_TRANSPARENT_, 0x0200 | ILD_BLEND50_ };
    static const COLORREF colours[] = { CLR_NONE_, CLR_DEFAULT_, RGB_(70, 120, 30) };
    int failed = g_failed;
    ULONG style, background, foreground;
    HIMAGELIST list = MakeList(&g_windows);
    HICON icon, other;

    Same("drawing", "overlay", g_six.SetOverlayImage(list, 2, 1), TRUE);
    Same("drawing", "overlay-two", g_six.SetOverlayImage(list, 0, 2), TRUE);
    for (style = 0; style < sizeof(styles) / sizeof(styles[0]); style++)
        for (background = 0; background < 3; background++)
            for (foreground = 0; foreground < 3; foreground++) {
                DrawWith(&g_windows, first, list, 1, styles[style], colours[background], colours[foreground]);
                DrawWith(&g_six, second, list, 1, styles[style], colours[background], colours[foreground]);
                if (!SameHere("drawing", "differences", Differences(first, second), 0)) {
                    Emit(REPORT_PREFIX "INFO drawn with"); EmitHex("style", styles[style]); EmitHex("background", colours[background]);
                    EmitHex("foreground", colours[foreground]); EmitHex("windows", Pixel(first, 17, 24)); EmitHex("six", Pixel(second, 17, 24));
                    EmitHex("windows-middle", Pixel(first, 24, 24)); EmitHex("six-middle", Pixel(second, 24, 24)); Emit("\r\n");
                }
            }
    ClearCanvas(second);
    SameHere("drawing", "answer", g_six.Draw(list, 1, second->Context, 16, 16, 0), TRUE);
    SameHere("drawing", "colour", (LONG)Pixel(second, 24, 24), (LONG)RGB_(20, 180, 60));
    Same("drawing", "no-such-image", g_six.Draw(list, 3, second->Context, 16, 16, 0), FALSE);

    icon = g_six.GetIcon(list, 1, 0);
    other = g_windows.GetIcon(list, 1, 0);
    Check(icon != NULL, "drawing", "icon", 0, 1);
    ClearCanvas(first);
    ClearCanvas(second);
    drawIcon(first->Context, 16, 16, other, 0, 0, 0, NULL, 3);
    drawIcon(second->Context, 16, 16, icon, 0, 0, 0, NULL, 3);
    Same("drawing", "icon-differences", Differences(first, second), 0);
    Same("drawing", "icon-colour", (LONG)Pixel(second, 24, 24), (LONG)Pixel(first, 24, 24));
    Same("drawing", "no-such-icon", (LONG)(ULONG_PTR)g_six.GetIcon(list, 9, 0), 0);
    destroyIcon(icon);
    destroyIcon(other);
    g_windows.Destroy(list);
    Part("drawing", failed);
}

static BOOL DrawState(HIMAGELIST list, int image, CANVAS *canvas, int size, UINT style, DWORD state, DWORD frame)
{
    DRAWPARAMS_ parameters;
    BYTE *bytes = (BYTE *)&parameters;
    ULONG i;
    for (i = 0; i < sizeof(parameters); i++) bytes[i] = 0;
    parameters.Size = sizeof(parameters);
    parameters.List = list;
    parameters.Image = image;
    parameters.Target = canvas->Context;
    parameters.X = parameters.Y = 8;
    parameters.Width = parameters.Height = size;
    parameters.Background = CLR_NONE_;
    parameters.Foreground = CLR_NONE_;
    parameters.Style = style;
    parameters.State = state;
    parameters.Frame = frame;
    ClearCanvas(canvas);
    return g_six.DrawIndirect(&parameters);
}

static void TestScaledAndStates(CANVAS *canvas)
{
    int failed = g_failed;
    HIMAGELIST list = MakeList(&g_windows);
    COLORREF colour, ground = RGB_(0xC0, 0xB0, 0xA0);

    SameHere("scaled", "answer", DrawState(list, 2, canvas, 32, ILD_TRANSPARENT_ | ILD_SCALE_, 0, 0), TRUE);
    SameHere("scaled", "middle", (LONG)Pixel(canvas, 8 + 20, 8 + 16), (LONG)RGB_(30, 60, 220));
    SameHere("scaled", "far-corner", (LONG)Pixel(canvas, 8 + 31, 8 + 31), 0);
    Same("scaled", "transparent", (LONG)Pixel(canvas, 8 + 4, 8 + 16), (LONG)ground);
    Same("scaled", "outside", (LONG)Pixel(canvas, 8 + 32, 8 + 16), (LONG)ground);
    SameHere("scaled", "own-size", DrawState(list, 2, canvas, 16, ILD_TRANSPARENT_ | ILD_SCALE_, 0, 0), TRUE);
    Same("scaled", "own-size-outside", (LONG)Pixel(canvas, 8 + 16, 8 + 8), (LONG)ground);
    SameHere("scaled", "own-size-middle", (LONG)Pixel(canvas, 8 + 10, 8 + 8), (LONG)RGB_(30, 60, 220));
    Part("scaled", failed);

    failed = g_failed;
    SameHere("states", "grey-answer", DrawState(list, 2, canvas, 0, ILD_TRANSPARENT_, ILS_SATURATE_, 0), TRUE);
    colour = Pixel(canvas, 8 + 10, 8 + 8);
    Emit(REPORT_PREFIX "INFO"); EmitHex("grey-of-blue", colour);
    SameHere("states", "half-answer", DrawState(list, 2, canvas, 0, ILD_TRANSPARENT_, ILS_ALPHA_, 128), TRUE);
    colour = Pixel(canvas, 8 + 10, 8 + 8);
    EmitHex("half-of-blue", colour); Emit("\r\n");
    g_windows.Destroy(list);
    Part("states", failed);
}

static void TestCopies(CANVAS *first, CANVAS *second)
{
    int failed = g_failed, i;
    HIMAGELIST list = MakeList(&g_windows), copy = g_six.Duplicate(list), six, merged, reference;

    Check(copy != NULL && copy != list, "copies", "duplicate", (LONG)(ULONG_PTR)copy, 1);
    Same("copies", "count", g_six.GetImageCount(copy), 3);
    for (i = 0; i < 3; i++) {
        DrawWithEither(first, list, i);
        DrawWithEither(second, copy, i);
        Same("copies", "differences", Differences(first, second), 0);
    }
    Same("copies", "picture", (LONG)Pixel(second, 24, 24), (LONG)RGB_(30, 60, 220));
    Same("copies", "ended", g_six.Destroy(copy), TRUE);
    Part("copies", failed);

    failed = g_failed;
    six = MakeList(&g_six);
    reference = g_windows.Merge(list, 0, list, 2, 5, 3);
    Same("merged", "reference-count", g_windows.GetImageCount(reference), 1);
    DrawWith(&g_windows, first, reference, 0, ILD_TRANSPARENT_, CLR_NONE_, CLR_NONE_);
    merged = g_six.Merge(list, 0, list, 2, 5, 3);
    DrawWithEither(second, merged, 0);
    Same("merged", "both-windows", Differences(first, second), 0);
    Same("merged", "both-ended", g_six.Destroy(merged), TRUE);
    merged = g_six.Merge(list, 0, six, 2, 5, 3);
    DrawWithEither(second, merged, 0);
    Same("merged", "windows-and-six", Differences(first, second), 0);
    Same("merged", "windows-and-six-ended", g_six.Destroy(merged), TRUE);
    merged = g_six.Merge(six, 0, list, 2, 5, 3);
    DrawWithEither(second, merged, 0);
    SameHere("merged", "six-and-windows", Differences(first, second), 0);
    Same("merged", "six-and-windows-ended", g_six.Destroy(merged), TRUE);
    g_windows.Destroy(reference);
    g_six.Destroy(six);
    g_windows.Destroy(list);
    Part("merged", failed);
}

/* An interface is the address of its functions' table. */
#define METHOD(type, object, place) ((type)(*(const PVOID *const *)(object))[place])
typedef HRESULT (WINAPI *QUERY_INTERFACE)(PVOID, const GUID_ *, PVOID *);
typedef ULONG   (WINAPI *REFERENCE)(PVOID);
typedef HRESULT (WINAPI *ONE_NUMBER)(PVOID, int *);
typedef HRESULT (WINAPI *TWO_NUMBERS)(PVOID, int *, int *);
typedef HRESULT (WINAPI *NUMBER_OF_NUMBER)(PVOID, int, int *);
typedef HRESULT (WINAPI *CLONE)(PVOID, const GUID_ *, PVOID *);
static const GUID_ kImageList = { 0x46EB5926, 0x582E, 0x4017, { 0x9F, 0xDF, 0xE8, 0x99, 0x8D, 0xAA, 0x09, 0x50 } };
static const GUID_ kUnknown =   { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID_ kStream =    { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID_ kNobody =    { 0x12345678, 0x1234, 0x1234, { 1, 2, 3, 4, 5, 6, 7, 8 } };

static void TestInterface(void)
{
    int failed = g_failed, number = -7, width = 0, height = 0;
    HIMAGELIST list = MakeList(&g_windows);
    PVOID interface = NULL, other = NULL, unknown = NULL;

    Same("interface", "answer", g_six.QueryInterface(list, &kImageList, &interface), 0);
    Check(interface == list, "interface", "is-the-handle", (LONG)(ULONG_PTR)interface, (LONG)(ULONG_PTR)list);
    if (interface != NULL) {
        Same("interface", "count", METHOD(ONE_NUMBER, interface, 18)(interface, &number), 0);
        Same("interface", "count-number", number, 3);
        Same("interface", "size", METHOD(TWO_NUMBERS, interface, 16)(interface, &width, &height), 0);
        Same("interface", "size-width", width, IMAGE_SIZE);
        g_windows.SetOverlayImage(list, 2, 3);
        SameHere("interface", "overlay", METHOD(NUMBER_OF_NUMBER, interface, 31)(interface, 3, &number), 0);
        SameHere("interface", "overlay-image", number, 2);
        Same("interface", "no-overlay", METHOD(NUMBER_OF_NUMBER, interface, 31)(interface, 0, &number) < 0, TRUE);
        SameHere("interface", "item-flags", METHOD(NUMBER_OF_NUMBER, interface, 30)(interface, 1, &number), 0);
        SameHere("interface", "item-flags-number", number & 1, 0);
        Same("interface", "unknown", METHOD(QUERY_INTERFACE, interface, 0)(interface, &kUnknown, &unknown), 0);
        Same("interface", "stream", METHOD(QUERY_INTERFACE, interface, 0)(interface, &kStream, &other), 0);
        if (other != NULL) {
            PVOID back = NULL;
            Same("interface", "back", METHOD(QUERY_INTERFACE, other, 0)(other, &kUnknown, &back), 0);
            Check(back == unknown, "interface", "one-object", (LONG)(ULONG_PTR)back, (LONG)(ULONG_PTR)unknown);
            if (back != NULL) METHOD(REFERENCE, back, 2)(back);
            METHOD(REFERENCE, other, 2)(other);
        }
        if (unknown != NULL) METHOD(REFERENCE, unknown, 2)(unknown);
        other = list;
        Same("interface", "nobody", (LONG)METHOD(QUERY_INTERFACE, interface, 0)(interface, &kNobody, &other), (LONG)0x80004002L);
        SameHere("interface", "nobody-result", (LONG)(ULONG_PTR)other, 0);
        Same("interface", "clone", METHOD(CLONE, interface, 14)(interface, &kImageList, &other), 0);
        if (other != NULL) {
            Same("interface", "clone-count", g_six.GetImageCount(other), 3);
            Same("interface", "clone-ends", (LONG)METHOD(REFERENCE, other, 2)(other), 0);
        }
        Same("interface", "references", (LONG)METHOD(REFERENCE, interface, 2)(interface), 1);
    }
    Same("interface", "count-after", g_windows.GetImageCount(list), 3);
    g_windows.Destroy(list);
    Part("interface", failed);
}

static void TestStreams(CANVAS *first, CANVAS *second)
{
    typedef HRESULT (WINAPI *SEEK)(PVOID stream, LONG low, LONG high, DWORD from, PVOID place);
    int failed = g_failed, i;
    HIMAGELIST list = MakeList(&g_windows), read;
    const LIBRARY *reader;
    PVOID stream = NULL;

    if (createStream == NULL || createStream(NULL, TRUE, &stream) < 0) return;
    Same("streams", "written", g_six.Write(list, stream), TRUE);
    for (i = 0; i < 2; i++) {
        reader = i == 0 ? &g_six : &g_windows;
        METHOD(SEEK, stream, 5)(stream, 0, 0, 0, NULL);
        read = reader->Read(stream);
        Check(read != NULL, "streams", "read", i, 1);
        Same("streams", "count", reader->GetImageCount(read), 3);
        DrawWith(&g_windows, first, list, 2, ILD_TRANSPARENT_, CLR_NONE_, CLR_NONE_);
        DrawWith(reader, second, read, 2, ILD_TRANSPARENT_, CLR_NONE_, CLR_NONE_);
        Same("streams", "differences", Differences(first, second), 0);
        reader->Destroy(read);
    }
    METHOD(REFERENCE, stream, 2)(stream);
    g_windows.Destroy(list);
    Part("streams", failed);
}

static void TestDragging(HWND window)
{
    int failed = g_failed;
    HIMAGELIST list = MakeList(&g_windows), six = MakeList(&g_six), image;
    POINT_ place, hotspot;

    Same("dragging", "begun", g_six.BeginDrag(list, 1, 3, 4), TRUE);
    image = g_six.GetDragImage(&place, &hotspot);
    Check(image != NULL, "dragging", "image", 0, 1);
    Same("dragging", "image-count", g_six.GetImageCount(image), 1);
    Same("dragging", "hotspot", hotspot.x * 100 + hotspot.y, 304);
    Same("dragging", "entered", g_six.DragEnter(window, 10, 10), TRUE);
    Same("dragging", "moved", g_six.DragMove(30, 20), TRUE);
    g_six.GetDragImage(&place, &hotspot);
    SameHere("dragging", "place", place.x * 100 + place.y, 3020);
    Same("dragging", "pointer-of-windows", g_six.SetDragCursorImage(list, 0, 1, 1), TRUE);
    Same("dragging", "pointer-of-six", g_six.SetDragCursorImage(six, 2, 1, 1), TRUE);
    Same("dragging", "moved-again", g_six.DragMove(40, 25), TRUE);
    Same("dragging", "left", g_six.DragLeave(window), TRUE);
    g_six.EndDrag();
    Same("dragging", "no-image", (LONG)(ULONG_PTR)g_six.GetDragImage(&place, &hotspot), 0);
    Same("dragging", "of-six", g_six.BeginDrag(six, 1, 3, 4), TRUE);
    Same("dragging", "of-six-pointer-of-windows", g_six.SetDragCursorImage(list, 0, 1, 1), TRUE);
    g_six.EndDrag();
    Same("dragging", "list-count", g_windows.GetImageCount(list), 3);
    g_windows.Destroy(list);
    g_six.Destroy(six);
    Part("dragging", failed);
}

/*---------------------------------------------------------------------------
  The controls.
---------------------------------------------------------------------------*/
static HWND MakeControl(HWND parent, LPCWSTR className, DWORD style, BOOL isSix)
{
    ULONG_PTR cookie = 0;
    HWND control;
    BOOL isActive = isSix && ActivateActCtx(g_context, &cookie);
    control = CreateWindowExW(0, className, NULL, WS_CHILD_ | WS_VISIBLE_ | style, 0, 0, 120, 60, parent, NULL,
                              GetModuleHandleW(NULL), NULL);
    if (isActive) DeactivateActCtx(0, cookie);
    return control;
}

/* A list given with one message and asked for with another. */
static void GiveAndAsk(const char *name, HWND control, UINT set, UINT get, WPARAM which, BOOL whichWithSet, HIMAGELIST list)
{
    Check(control != NULL, name, "window", 0, 1);
    sendMessage(control, set, whichWithSet ? which : 0, (LPARAM)(ULONG_PTR)list);
    Check((HIMAGELIST)(ULONG_PTR)sendMessage(control, get, which, 0) == list, name, "same-handle",
          sendMessage(control, get, which, 0), (LONG)(ULONG_PTR)list);
}

/* How many points of a control's picture have the colour of the list's second image. */
static int PointsOfImage(HWND control, CANVAS *canvas)
{
    int x, y, points = 0;
    ClearCanvas(canvas);
    sendMessage(control, 0x0317 /* WM_PRINT */, (WPARAM)(ULONG_PTR)canvas->Context, 0x0004 | 0x0008 /* PRF_CLIENT, PRF_ERASEBKGND */);
    for (y = 0; y < canvas->Size; y++)
        for (x = 0; x < canvas->Size; x++) points += Pixel(canvas, x, y) == RGB_(20, 180, 60);
    return points;
}

typedef struct { UINT Mask; int Item, SubItem; UINT State, StateMask; LPWSTR Text; int TextMax, Image; LPARAM Parameter; int Indent; } LVITEM_;
typedef struct { UINT Mask; HANDLE Item; UINT State, StateMask; LPWSTR Text; int TextMax, Image, Selected, Children; LPARAM Parameter; } TVITEM_;
typedef struct { HANDLE Parent, After; TVITEM_ Item; } TVINSERT_;
typedef struct { int Image, Command; BYTE State, Style, Reserved[2]; DWORD Data; INT Text; } TBBUTTON_;
typedef struct { UINT Mask; int Width; LPWSTR Text; HBITMAP Bitmap; int TextMax, Format; LPARAM Parameter; int Image, Order; } HDITEM_;
typedef struct { UINT Mask; DWORD State, StateMask; LPWSTR Text; int TextMax, Image; LPARAM Parameter; } TCITEM_;
typedef struct { UINT Mask; int Item; LPWSTR Text; int TextMax, Image, Selected, Overlay, Indent; LPARAM Parameter; } CBEITEM_;
typedef struct { UINT Size, Mask; HIMAGELIST List; } REBARINFO_;

static void TestControls(HWND window, CANVAS *canvas)
{
    static LVITEM_ item; static TVINSERT_ branch; static TBBUTTON_ button; static HDITEM_ column; static TCITEM_ tab; static CBEITEM_ entry;
    static WCHAR text[] = L"x";
    int failed = g_failed;
    HIMAGELIST list = MakeList(&g_windows);
    HWND control;
    REBARINFO_ bar;

    control = MakeControl(window, L"SysListView32", 0x0003 | 0x0040 /* LVS_LIST, LVS_SHAREIMAGELISTS */, TRUE);
    GiveAndAsk("controls listview", control, 0x1003, 0x1002, 1 /* LVSIL_SMALL */, TRUE, list);
    item.Mask = 3; item.Text = text; item.Image = 1;
    sendMessage(control, 0x104D, 0, (LPARAM)(ULONG_PTR)&item);
    SameHere("controls listview", "image", PointsOfImage(control, canvas) > 60, TRUE);
    DestroyWindow(control);

    control = MakeControl(window, L"SysTreeView32", 0, TRUE);
    GiveAndAsk("controls treeview", control, 0x1109, 0x1108, 0, TRUE, list);
    branch.Item.Mask = 0x23; branch.After = (HANDLE)(LONG_PTR)-0xFFFE; branch.Item.Text = text; branch.Item.Image = branch.Item.Selected = 1;
    sendMessage(control, 0x1132, 0, (LPARAM)(ULONG_PTR)&branch);
    SameHere("controls treeview", "image", PointsOfImage(control, canvas) > 60, TRUE);
    DestroyWindow(control);

    control = MakeControl(window, L"ToolbarWindow32", 0x0800 /* TBSTYLE_FLAT */, TRUE);
    sendMessage(control, 0x041E, sizeof(TBBUTTON_), 0);
    GiveAndAsk("controls toolbar", control, 0x0430, 0x0431, 0, TRUE, list);
    GiveAndAsk("controls toolbar-hot", control, 0x0434, 0x0435, 0, TRUE, list);
    GiveAndAsk("controls toolbar-disabled", control, 0x0436, 0x0437, 0, TRUE, list);
    button.Image = 1; button.Command = 5; button.State = 4;
    sendMessage(control, 0x0444, 1, (LPARAM)(ULONG_PTR)&button);
    SameHere("controls toolbar", "image", PointsOfImage(control, canvas) > 60, TRUE);
    DestroyWindow(control);

    control = MakeControl(window, L"SysHeader32", 0, TRUE);
    GiveAndAsk("controls header", control, 0x1208, 0x1209, 0, TRUE, list);
    column.Mask = 0x0001 | 0x0002 | 0x0004 | 0x0020; column.Width = 60; column.Text = text; column.Format = 0x4000 | 0x0800; column.Image = 1;
    sendMessage(control, 0x120A, 0, (LPARAM)(ULONG_PTR)&column);
    SameHere("controls header", "image", PointsOfImage(control, canvas) > 40, TRUE);
    DestroyWindow(control);

    control = MakeControl(window, L"SysTabControl32", 0, TRUE);
    GiveAndAsk("controls tab", control, 0x1303, 0x1302, 0, TRUE, list);
    tab.Mask = 3; tab.Text = text; tab.Image = 1;
    sendMessage(control, 0x133E, 0, (LPARAM)(ULONG_PTR)&tab);
    SameHere("controls tab", "image", PointsOfImage(control, canvas) > 60, TRUE);
    DestroyWindow(control);

    control = MakeControl(window, L"ComboBoxEx32", 0x0003 /* CBS_DROPDOWNLIST */, TRUE);
    GiveAndAsk("controls comboboxex", control, 0x0402, 0x0403, 0, TRUE, list);
    entry.Mask = 7; entry.Item = 0; entry.Text = text; entry.Image = entry.Selected = 1;
    sendMessage(control, 0x040B, 0, (LPARAM)(ULONG_PTR)&entry);
    DestroyWindow(control);

    control = MakeControl(window, L"ReBarWindow32", 0, TRUE);
    bar.Size = sizeof(bar); bar.Mask = 1; bar.List = list;
    Same("controls rebar", "given", (LONG)sendMessage(control, 0x0404, 0, (LPARAM)(ULONG_PTR)&bar), TRUE);
    bar.List = NULL;
    sendMessage(control, 0x0403, 0, (LPARAM)(ULONG_PTR)&bar);
    Check(bar.List == list, "controls rebar", "same-handle", (LONG)(ULONG_PTR)bar.List, (LONG)(ULONG_PTR)list);
    DestroyWindow(control);

    Same("controls", "list-count", g_windows.GetImageCount(list), 3);
    /* a list view without LVS_SHAREIMAGELISTS ends its list */
    control = MakeControl(window, L"SysListView32", 0x0003, TRUE);
    sendMessage(control, 0x1003, 1, (LPARAM)(ULONG_PTR)list);
    DestroyWindow(control);
    Part("controls", failed);
}

static void TestShell(CANVAS *first, CANVAS *second)
{
    static DWORD info[175];
    int failed = g_failed, width = 0, height = 0, count;
    HIMAGELIST list;

    if (getFileInfo == NULL) return;
    list = (HIMAGELIST)(ULONG_PTR)getFileInfo(L".", 0x10, info, 692, 0x4011);       /* the folder's small icon: its list, its index */
    Check(list != NULL, "shell", "list", 0, 1);
    count = g_six.GetImageCount(list);
    Check(count > 0 && (int)info[1] < count, "shell", "count", count, (LONG)info[1]);
    Same("shell", "size", g_six.GetIconSize(list, &width, &height) && width > 8 && width == height, TRUE);
    ClearCanvas(first);
    ClearCanvas(second);
    Same("shell", "drawn", g_six.Draw(list, (int)info[1], first->Context, 8, 8, ILD_TRANSPARENT_), TRUE);
    Check(Differences(first, second) > 40, "shell", "picture", Differences(first, second), 40);
    Part("shell", failed);
}

static void TestEnd(void)
{
    int failed = g_failed, number = 0;
    HIMAGELIST list = MakeList(&g_windows);
    PVOID interface = NULL;

    Same("end", "by-six", g_six.Destroy(list), TRUE);
    list = MakeList(&g_windows);
    g_six.QueryInterface(list, &kImageList, &interface);
    Same("end", "by-windows", g_windows.Destroy(list), TRUE);
    if (interface != NULL) {
        HRESULT answer = METHOD(ONE_NUMBER, interface, 18)(interface, &number);
        Emit(REPORT_PREFIX "INFO the interface of an ended list answers"); EmitHex("result", (DWORD)answer); Emit("\r\n");
        Same("end", "last-reference", (LONG)METHOD(REFERENCE, interface, 2)(interface), 0);
    }
    Same("end", "nothing", g_six.Destroy(NULL), FALSE);
    Part("end", failed);
}

/*---------------------------------------------------------------------------
  Threads.
---------------------------------------------------------------------------*/
#define THREADS         6
#define ROUNDS          300
static LONG volatile g_wrong;

static DWORD WINAPI ThreadOfLists(PVOID parameter)
{
    CANVAS canvas;
    int i;
    if (!MakeCanvas(&canvas, CANVAS_SIZE)) { InterlockedIncrement(&g_wrong); return 0; }
    for (i = 0; i < ROUNDS; i++) {
        HIMAGELIST list = MakeList(&g_windows), copy = g_six.Duplicate(list);
        if (g_six.GetImageCount(list) != 3 || g_six.GetImageCount(copy) != 3) InterlockedIncrement(&g_wrong);
        DrawWith(&g_six, &canvas, copy, 1, ILD_TRANSPARENT_, CLR_NONE_, CLR_NONE_);
        if (g_isWindows2000 && Pixel(&canvas, 24, 24) != RGB_(20, 180, 60)) InterlockedIncrement(&g_wrong);
        if (!((i + (int)(ULONG_PTR)parameter) & 1 ? g_six.Destroy(list) : g_windows.Destroy(list))) InterlockedIncrement(&g_wrong);
        if (!g_six.Destroy(copy)) InterlockedIncrement(&g_wrong);
    }
    EndCanvas(&canvas);
    return 0;
}

static void TestThreads(void)
{
    HANDLE threads[THREADS];
    int failed = g_failed, i;
    for (i = 0; i < THREADS; i++) threads[i] = CreateThread(NULL, 0, ThreadOfLists, (PVOID)(ULONG_PTR)i, 0, NULL);
    for (i = 0; i < THREADS; i++) {
        Same("threads", "ended", (LONG)WaitForSingleObject(threads[i], 600000), 0);
        CloseHandle(threads[i]);
    }
    Same("threads", "wrong", g_wrong, 0);
    Part("threads", failed);
}

/* The other direction. */
static void ShowOtherDirection(HWND window, CANVAS *canvas)
{
    HIMAGELIST six = MakeList(&g_six);
    HWND control = MakeControl(window, L"ToolbarWindow32", 0x0800, FALSE);
    static TBBUTTON_ button;
    sendMessage(control, 0x041E, sizeof(TBBUTTON_), 0);
    sendMessage(control, 0x0430, 0, (LPARAM)(ULONG_PTR)six);
    button.Image = 1; button.Command = 5; button.State = 4;
    sendMessage(control, 0x0444, 1, (LPARAM)(ULONG_PTR)&button);
    Emit(REPORT_PREFIX "INFO a list of 6.0's for Windows' own library:");
    EmitNumber("count", g_windows.GetImageCount(six));
    EmitNumber("points-in-a-toolbar", PointsOfImage(control, canvas));
    Emit("\r\n");
    DestroyWindow(control);
    g_six.Destroy(six);
}

void start(void)
{
    static const DWORD classes[2] = { sizeof(classes), 0x000007FF };
    HMODULE user = LoadLibraryW(L"user32.dll"), shell, ole;
    CANVAS first, second;
    ULONG_PTR cookie;
    HWND window;

    *(FARPROC *)&sendMessage = GetProcAddress(user, "SendMessageW");
    *(FARPROC *)&createIcon = GetProcAddress(user, "CreateIconIndirect");
    *(FARPROC *)&destroyIcon = GetProcAddress(user, "DestroyIcon");
    *(FARPROC *)&getIconInfo = GetProcAddress(user, "GetIconInfo");
    *(FARPROC *)&drawIcon = GetProcAddress(user, "DrawIconEx");
    InitCommonControlsEx(classes);
    g_isWindows2000 = (GetVersion() & 0xFFFF) == 5;                 /* 5.0 */
    g_windowsModule = GetModuleHandleW(L"comctl32.dll");

    if (!LoadSix()) {
        Emit(REPORT_PREFIX "INFO no Common Controls 6.0 on this machine:"); EmitNumber("error", (LONG)GetLastError()); Emit("\r\n");
        ExitProcess(0);
    }
    Same("libraries", "windows-functions", FindFunctions(&g_windows, g_windowsModule, FALSE), TRUE);
    if (!Same("libraries", "six-functions", FindFunctions(&g_six, g_sixModule, TRUE), TRUE)) ExitProcess(1);
    Same("libraries", "windows-version", (LONG)MajorVersion(&g_windows), 5);
    Same("libraries", "six-version", (LONG)MajorVersion(&g_six), 6);
    Part("libraries", 0);
    if (!g_isWindows2000) Emit(REPORT_PREFIX "INFO not Windows 2000: what 6.0 draws of these lists is not judged\r\n");
    if (ActivateActCtx(g_context, &cookie)) {                       /* 6.0 registers its classes under it */
        g_six.InitEx(classes);
        DeactivateActCtx(0, cookie);
    }

    shell = LoadLibraryW(L"shell32.dll");
    *(FARPROC *)&getFileInfo = GetProcAddress(shell, "SHGetFileInfoW");
    ole = LoadLibraryW(L"ole32.dll");
    *(FARPROC *)&createStream = GetProcAddress(ole, "CreateStreamOnHGlobal");
    window = CreateWindowExW(0, L"#32770", L"image lists", WS_POPUP_ | WS_VISIBLE_, 40, 40, 200, 160, NULL, NULL, NULL, NULL);

    if (MakeCanvas(&first, CANVAS_SIZE) && MakeCanvas(&second, CANVAS_SIZE)) {
        TestCount();
        TestChange(&first, &second);
        TestPlaces();
        TestDrawing(&first, &second);
        TestScaledAndStates(&first);
        TestCopies(&first, &second);
        TestInterface();
        TestStreams(&first, &second);
        TestDragging(window);
        TestControls(window, &first);
        TestShell(&first, &second);
        TestEnd();
        TestThreads();
        ShowOtherDirection(window, &first);
        EndCanvas(&first);
        EndCanvas(&second);
    } else Check(FALSE, "canvas", "made", 0, 1);

    Emit(REPORT_PREFIX "RESULT"); EmitNumber("pass", g_passed); EmitNumber("fail", g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
