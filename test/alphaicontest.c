/*===========================================================================
  alphaicontest.c -- ALPHAICO.EXE: on-target test of Windows XP's 32-bpp
                     alpha icons and cursors made with CreateIconIndirect, on
                     Windows 2000 + ExWrapper (the augmented user32.dll ->
                     ExUser, modules/exuser/exuser_alphaicon.c) and on Windows
                     XP SP3 (its own user32 and win32k).

  Adobe Photoshop CS4 builds its tool cursors from a 32-bpp colour bitmap
  whose shape is in the alpha channel and an AND mask that is all zero;
  Windows 2000 drew every transparent pixel of them black, so its tool
  cursors were black squares. One "ALPHAICON: PASS|FAIL <check> ..." line per
  check (console and COM1), "ALPHAICON: INFO ..." lines that only record,
  and "ALPHAICON: RESULT pass=<n> fail=<m>" at the end (the exit code is the
  number of failures).

  Every icon is drawn with DrawIconEx (DI_NORMAL) into a 32-bpp DIB section
  filled with one background colour, and the pixels are read back; a colour
  may differ by PIXEL_TOLERANCE per channel (the icon's bitmaps are kept in
  the screen's format, which may have fewer bits per channel).

    exports (Windows 2000 + ExWrapper)
                       user32's CreateIconIndirect leads to ExUser.dll, its
                       alias #1125 to user32's own code;
    alpha-create       a cursor from a 32-bpp colour bitmap with an alpha
                       channel (straight, not premultiplied) and an empty AND
                       mask: a handle;
    alpha-draw         drawn: every pixel whose alpha is 0 leaves the
                       background, every pixel whose alpha is 0xFF shows its
                       own colour -- the same on both systems;
    alpha-threshold (Windows 2000 + ExWrapper)
                       the pixels Windows XP blends are drawn by the mask the
                       alpha channel implies: alpha 0x40 (the halo) and 0x7F
                       leave the background, 0x80 shows the pixel's colour;
                       on Windows XP an INFO line records its blend instead;
    alpha-mask (Windows 2000 + ExWrapper)
                       GetIconInfo's AND mask is 1 exactly where alpha is
                       below 0x80 (Windows XP returns the caller's mask);
    alpha-icon         the same bitmaps as an icon (fIcon TRUE): drawn as
                       alpha-draw;
    alpha-setcursor    SetCursor takes the alpha cursor: GetCursor returns it;
    alpha-nomask       the alpha colour bitmap with no AND mask (hbmMask
                       NULL): refused, no handle, on both systems -- the
                       alpha channel does not stand in for a missing mask;
    plain32           a 32-bpp colour bitmap whose alpha bytes are all zero,
                       with a real AND mask: drawn through that mask,
                       (background AND mask) XOR colour, on both systems;
    plain24            a 24-bpp colour bitmap with the same mask: the same;
    monochrome         no colour bitmap, a double-height mask (AND half, XOR
                       half): drawn as the two halves say;
    shell-icon-*       icon 299 of shell32.dll, a portable media player, which
                       Windows 2000's file has not (exuser_shellicons.c): found
                       by the file's whole name and by its name alone, by both
                       forms of the function, in both sizes; a number that
                       Windows XP has not either, and the same number in
                       another file, are not found.
===========================================================================*/
#include "excore.h"

typedef HANDLE HDC;
typedef HANDLE HBITMAP;
typedef HANDLE HGDIOBJ;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HBRUSH;

typedef struct _TEST_ICONINFO {
    BOOL    fIcon;
    DWORD   xHotspot;
    DWORD   yHotspot;
    HBITMAP hbmMask;
    HBITMAP hbmColor;
} TEST_ICONINFO;

typedef struct _TEST_BITMAPINFOHEADER {
    DWORD biSize;
    LONG  biWidth, biHeight;
    WORD  biPlanes, biBitCount;
    DWORD biCompression, biSizeImage;
    LONG  biXPelsPerMeter, biYPelsPerMeter;
    DWORD biClrUsed, biClrImportant;
} TEST_BITMAPINFOHEADER;

/* A BITMAPINFO with room for a two-entry colour table (a 1-bpp DIB). */
typedef struct _TEST_BITMAPINFO {
    TEST_BITMAPINFOHEADER header;
    DWORD                 colors[2];
} TEST_BITMAPINFO;

__declspec(dllimport) HICON   WINAPI CreateIconIndirect(TEST_ICONINFO *);
__declspec(dllimport) BOOL    WINAPI GetIconInfo(HICON, TEST_ICONINFO *);
__declspec(dllimport) BOOL    WINAPI DestroyIcon(HICON);
__declspec(dllimport) BOOL    WINAPI DestroyCursor(HCURSOR);
__declspec(dllimport) BOOL    WINAPI DrawIconEx(HDC, int, int, HICON, int, int, UINT, HBRUSH, UINT);
__declspec(dllimport) HCURSOR WINAPI SetCursor(HCURSOR);
__declspec(dllimport) HCURSOR WINAPI GetCursor(void);
__declspec(dllimport) HDC     WINAPI CreateCompatibleDC(HDC);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HDC);
__declspec(dllimport) HGDIOBJ WINAPI SelectObject(HDC, HGDIOBJ);
__declspec(dllimport) BOOL    WINAPI DeleteObject(HGDIOBJ);
__declspec(dllimport) HBITMAP WINAPI CreateDIBSection(HDC, const VOID *, UINT, VOID **, HANDLE, DWORD);
__declspec(dllimport) HBITMAP WINAPI CreateBitmap(int, int, UINT, UINT, const VOID *);
__declspec(dllimport) int     WINAPI GetDIBits(HDC, HBITMAP, UINT, UINT, VOID *, VOID *, UINT);
__declspec(dllimport) BOOL    WINAPI GdiFlush(void);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);

#define BI_RGB_            0
#define DIB_RGB_COLORS_    0
#define DI_NORMAL_         3

/* The size of every test icon, and the per-channel tolerance of a colour. */
#define ICON_SIDE          16
#define PIXEL_TOLERANCE    8

/* The background every icon is drawn over: a colour no icon pixel has. */
#define BACKGROUND         0x00336699UL

/* user32's first ordinal-only alias (exuser_native.h) and CreateIconIndirect's place. */
#define USER32_FIRST_ALIAS_ORDINAL      1100
#define CREATEICONINDIRECT_ALIAS_INDEX  25

/* The running system's own version, from the shared user data the kernel
   fills (no compatibility entry changes it): Windows 2000 is 5.0. */
#define SHARED_USER_DATA_NT_MAJOR  ((volatile ULONG *)0x7FFE026CUL)
#define SHARED_USER_DATA_NT_MINOR  ((volatile ULONG *)0x7FFE0270UL)

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held.
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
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
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(LONG value)
{
    char text[13];
    int position = 12;
    DWORD magnitude = value < 0 ? (DWORD)-value : (DWORD)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Emit(text + position);
}

static void EmitNamed(const char *name, LONG value)     { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "ALPHAICON: PASS " : "ALPHAICON: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void ZeroBytes(void *memory, DWORD size)
{
    BYTE *bytes = (BYTE *)memory;
    while (size-- != 0) *bytes++ = 0;
}

/*---------------------------------------------------------------------------
  Bitmaps.
---------------------------------------------------------------------------*/

/* A top-down DIB section of ICON_SIDE x height pixels at bitsPerPixel (24 or
   32); *bits receives its pixels. */
static HBITMAP CreateTopDownDib(LONG height, WORD bitsPerPixel, void **bits)
{
    TEST_BITMAPINFO info;
    ZeroBytes(&info, sizeof(info));
    info.header.biSize = sizeof(TEST_BITMAPINFOHEADER);
    info.header.biWidth = ICON_SIDE;
    info.header.biHeight = -height;
    info.header.biPlanes = 1;
    info.header.biBitCount = bitsPerPixel;
    info.header.biCompression = BI_RGB_;
    *bits = NULL;
    return CreateDIBSection(NULL, &info, DIB_RGB_COLORS_, bits, NULL, 0);
}

/* A 1-bpp bitmap of ICON_SIDE x height whose row y is rowBits(y) (16 pixels,
   the leftmost in the highest bit). */
static HBITMAP CreateMask(LONG height, WORD (*rowBits)(LONG y))
{
    BYTE rows[ICON_SIDE * 2 * 2];               /* up to a double-height mask, 2 bytes a row */
    LONG y;
    for (y = 0; y < height; y++) {
        WORD bits = rowBits(y);
        rows[y * 2] = (BYTE)(bits >> 8);
        rows[y * 2 + 1] = (BYTE)bits;
    }
    return CreateBitmap(ICON_SIDE, height, 1, 1, rows);
}

static WORD AllZeroRow(LONG y)        { (void)y; return 0x0000; }
static WORD TopHalfSetRow(LONG y)     { return y < ICON_SIDE / 2 ? 0xFFFF : 0x0000; }
static WORD LeftHalfSetRow(LONG y)    { return y < ICON_SIDE ? 0xFF00 : 0x0000; }   /* AND: left half; XOR: none */

/* One mask bit (0 or 1) of a 1-bpp bitmap, read through GetDIBits as a
   top-down DIB whose rows are DWORD-aligned. FALSE when it cannot be read. */
static BOOL ReadMaskBits(HBITMAP mask, BYTE bits[ICON_SIDE][ICON_SIDE])
{
    TEST_BITMAPINFO info;
    DWORD rows[ICON_SIDE];                       /* 16 pixels: one DWORD a row */
    HDC dc = CreateCompatibleDC(NULL);
    int lines;
    LONG x, y;

    ZeroBytes(&info, sizeof(info));
    info.header.biSize = sizeof(TEST_BITMAPINFOHEADER);
    info.header.biWidth = ICON_SIDE;
    info.header.biHeight = -ICON_SIDE;
    info.header.biPlanes = 1;
    info.header.biBitCount = 1;
    info.header.biCompression = BI_RGB_;
    info.colors[0] = 0x00000000UL;
    info.colors[1] = 0x00FFFFFFUL;
    lines = dc != NULL ? GetDIBits(dc, mask, 0, ICON_SIDE, rows, &info, DIB_RGB_COLORS_) : 0;
    if (dc != NULL) DeleteDC(dc);
    if (lines != ICON_SIDE) return FALSE;
    for (y = 0; y < ICON_SIDE; y++) {
        const BYTE *row = (const BYTE *)&rows[y];
        for (x = 0; x < ICON_SIDE; x++) bits[y][x] = (BYTE)((row[x >> 3] >> (7 - (x & 7))) & 1);
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  The alpha cursor's pattern, 16 x 16, 0xAARRGGBB with straight alpha --
  Photoshop CS4's brush cursor in miniature: transparent around, a one-pixel
  halo of white at alpha 0x40, an opaque black ring, an opaque white centre,
  and two pixels on the threshold (alpha 0x7F and 0x80, black) in the
  transparent border.
---------------------------------------------------------------------------*/
#define HALO_ALPHA        0x40
#define BELOW_THRESHOLD_X 7
#define AT_THRESHOLD_X    8
#define THRESHOLD_ROW     0

static DWORD AlphaPatternPixel(LONG x, LONG y)
{
    if (y == THRESHOLD_ROW && x == BELOW_THRESHOLD_X) return 0x7F000000UL;
    if (y == THRESHOLD_ROW && x == AT_THRESHOLD_X)    return 0x80000000UL;
    if (x < 2 || x > 13 || y < 2 || y > 13)           return 0x00000000UL;   /* transparent */
    if (x == 2 || x == 13 || y == 2 || y == 13)       return ((DWORD)HALO_ALPHA << 24) | 0x00FFFFFFUL;
    if (x >= 6 && x <= 9 && y >= 6 && y <= 9)         return 0xFFFFFFFFUL;   /* opaque white */
    return 0xFF000000UL;                                                      /* opaque black */
}

/* The 32-bpp colour bitmap of the alpha pattern. */
static HBITMAP CreateAlphaColorBitmap(void)
{
    DWORD *pixels;
    HBITMAP bitmap = CreateTopDownDib(ICON_SIDE, 32, (void **)&pixels);
    LONG x, y;
    if (bitmap == NULL || pixels == NULL) return NULL;
    for (y = 0; y < ICON_SIDE; y++)
        for (x = 0; x < ICON_SIDE; x++) pixels[y * ICON_SIDE + x] = AlphaPatternPixel(x, y);
    GdiFlush();
    return bitmap;
}

/* The plain pattern, alpha bytes all zero: red on the left, green on the right. */
static DWORD PlainPatternPixel(LONG x, LONG y)
{
    (void)y;
    return x < ICON_SIDE / 2 ? 0x00FF0000UL : 0x0000FF00UL;
}

static HBITMAP CreatePlainColorBitmap(WORD bitsPerPixel)
{
    BYTE *bits;
    HBITMAP bitmap = CreateTopDownDib(ICON_SIDE, bitsPerPixel, (void **)&bits);
    LONG x, y, stride = bitsPerPixel == 32 ? ICON_SIDE * 4 : ((ICON_SIDE * 3 + 3) & ~3);
    if (bitmap == NULL || bits == NULL) return NULL;
    for (y = 0; y < ICON_SIDE; y++) {
        for (x = 0; x < ICON_SIDE; x++) {
            DWORD pixel = PlainPatternPixel(x, y);
            BYTE *at = bits + y * stride + x * (bitsPerPixel / 8);
            at[0] = (BYTE)pixel; at[1] = (BYTE)(pixel >> 8); at[2] = (BYTE)(pixel >> 16);
            if (bitsPerPixel == 32) at[3] = 0;
        }
    }
    GdiFlush();
    return bitmap;
}

/*---------------------------------------------------------------------------
  Drawing: the icon into a 32-bpp DIB section filled with BACKGROUND; the
  pixels come back without their fourth byte.
---------------------------------------------------------------------------*/
static BOOL DrawOverBackground(HICON icon, DWORD drawn[ICON_SIDE][ICON_SIDE])
{
    DWORD *pixels;
    HBITMAP target = CreateTopDownDib(ICON_SIDE, 32, (void **)&pixels);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ previous;
    BOOL ok;
    LONG x, y;

    if (target == NULL || pixels == NULL || dc == NULL) {
        if (dc != NULL) DeleteDC(dc);
        if (target != NULL) DeleteObject(target);
        return FALSE;
    }
    for (y = 0; y < ICON_SIDE * ICON_SIDE; y++) pixels[y] = BACKGROUND;
    previous = SelectObject(dc, target);
    ok = DrawIconEx(dc, 0, 0, icon, ICON_SIDE, ICON_SIDE, 0, NULL, DI_NORMAL_);
    GdiFlush();
    for (y = 0; y < ICON_SIDE; y++)
        for (x = 0; x < ICON_SIDE; x++) drawn[y][x] = pixels[y * ICON_SIDE + x] & 0x00FFFFFFUL;
    SelectObject(dc, previous);
    DeleteDC(dc);
    DeleteObject(target);
    return ok;
}

static LONG ChannelDistance(DWORD a, DWORD b, int shift)
{
    LONG difference = (LONG)((a >> shift) & 0xFF) - (LONG)((b >> shift) & 0xFF);
    return difference < 0 ? -difference : difference;
}

static BOOL SameColor(DWORD a, DWORD b)
{
    return ChannelDistance(a, b, 0) <= PIXEL_TOLERANCE && ChannelDistance(a, b, 8) <= PIXEL_TOLERANCE &&
           ChannelDistance(a, b, 16) <= PIXEL_TOLERANCE;
}

/* Compares every pixel the expectation names (expected returns FALSE for a
   pixel it does not judge); records the first difference. */
typedef BOOL (*EXPECTED_PIXEL)(LONG x, LONG y, DWORD *color);

static BOOL MatchDrawing(DWORD drawn[ICON_SIDE][ICON_SIDE], EXPECTED_PIXEL expected,
                         LONG *badX, LONG *badY, DWORD *badExpected)
{
    LONG x, y;
    for (y = 0; y < ICON_SIDE; y++) {
        for (x = 0; x < ICON_SIDE; x++) {
            DWORD color;
            if (!expected(x, y, &color)) continue;
            if (!SameColor(drawn[y][x], color)) {
                *badX = x; *badY = y; *badExpected = color;
                return FALSE;
            }
        }
    }
    return TRUE;
}

static void EmitMismatch(BOOL matched, DWORD drawn[ICON_SIDE][ICON_SIDE], LONG x, LONG y, DWORD expected)
{
    if (matched) return;
    Emit(" first difference at"); EmitNamed("x", x); EmitNamed("y", y);
    EmitNamedHex("drawn", drawn[y][x]); EmitNamedHex("expected", expected);
}

/* alpha-draw: alpha 0 leaves the background, alpha 0xFF shows the colour. */
static BOOL ExpectAlphaOpaqueAndClear(LONG x, LONG y, DWORD *color)
{
    DWORD pixel = AlphaPatternPixel(x, y);
    if ((pixel >> 24) == 0x00) { *color = BACKGROUND; return TRUE; }
    if ((pixel >> 24) == 0xFF) { *color = pixel & 0x00FFFFFFUL; return TRUE; }
    return FALSE;
}

/* alpha-threshold: below 0x80 the background, from 0x80 the colour. */
static BOOL ExpectAlphaThreshold(LONG x, LONG y, DWORD *color)
{
    DWORD pixel = AlphaPatternPixel(x, y);
    DWORD alpha = pixel >> 24;
    if (alpha == 0x00 || alpha == 0xFF) return FALSE;            /* alpha-draw judges those */
    *color = alpha >= 0x80 ? (pixel & 0x00FFFFFFUL) : BACKGROUND;
    return TRUE;
}

/* plain32 / plain24: (background AND mask) XOR colour, the mask set in the top half. */
static BOOL ExpectPlainThroughMask(LONG x, LONG y, DWORD *color)
{
    DWORD pixel = PlainPatternPixel(x, y);
    *color = y < ICON_SIDE / 2 ? (BACKGROUND ^ pixel) : pixel;
    return TRUE;
}

/* monochrome: AND set on the left (the background), clear on the right with
   XOR clear (black). */
static BOOL ExpectMonochrome(LONG x, LONG y, DWORD *color)
{
    (void)y;
    *color = x < ICON_SIDE / 2 ? BACKGROUND : 0x00000000UL;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static HMODULE ModuleOf(const void *address)
{
    MEMORY_BASIC_INFORMATION region;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) != sizeof(region)) return NULL;
    return (HMODULE)region.AllocationBase;
}

static void CheckExports(void)
{
    static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
    static const WCHAR exuserName[] = { 'E','x','U','s','e','r','.','d','l','l', 0 };
    HMODULE user32 = GetModuleHandleW(user32Name);
    HMODULE exuser = GetModuleHandleW(exuserName);
    FARPROC named = user32 != NULL ? GetProcAddress(user32, "CreateIconIndirect") : NULL;
    FARPROC alias = user32 != NULL
                  ? GetProcAddress(user32, (LPCSTR)(ULONG_PTR)(USER32_FIRST_ALIAS_ORDINAL + CREATEICONINDIRECT_ALIAS_INDEX))
                  : NULL;
    BOOL namedToExUser = exuser != NULL && ModuleOf((const void *)named) == exuser;
    BOOL aliasNative = alias != NULL && ModuleOf((const void *)alias) == user32;

    Verdict(namedToExUser && aliasNative, "exports");
    Emit(namedToExUser ? " CreateIconIndirect leads to ExUser.dll" : " CreateIconIndirect does not lead to ExUser.dll");
    Emit(aliasNative ? ", Windows 2000's own at user32 #1125" : ", user32 #1125 is not user32's own code");
    Emit("\r\n");
}

static void CheckAlphaCursor(BOOL windows2000)
{
    TEST_ICONINFO info, back;
    HBITMAP color = CreateAlphaColorBitmap();
    HBITMAP mask = CreateMask(ICON_SIDE, AllZeroRow);
    DWORD drawn[ICON_SIDE][ICON_SIDE];
    HICON cursor, icon;
    LONG badX = 0, badY = 0, x, y;
    DWORD badExpected = 0;
    BOOL matched, drawnOk;

    ZeroBytes(&info, sizeof(info));
    info.fIcon = FALSE;
    info.xHotspot = 8;
    info.yHotspot = 8;
    info.hbmMask = mask;
    info.hbmColor = color;
    cursor = (color != NULL && mask != NULL) ? CreateIconIndirect(&info) : NULL;
    Verdict(cursor != NULL, "alpha-create");
    Emit(color == NULL || mask == NULL ? " the test bitmaps could not be made" : "");
    EmitNamedHex("cursor", (DWORD)(ULONG_PTR)cursor);
    Emit("\r\n");
    if (cursor == NULL) {
        if (color != NULL) DeleteObject(color);
        if (mask != NULL) DeleteObject(mask);
        return;
    }

    /* The caller's bitmaps stay its own: the routine copied them. */
    drawnOk = DrawOverBackground(cursor, drawn);
    matched = drawnOk && MatchDrawing(drawn, ExpectAlphaOpaqueAndClear, &badX, &badY, &badExpected);
    Verdict(matched, "alpha-draw");
    if (!drawnOk) Emit(" DrawIconEx failed");
    else EmitMismatch(matched, drawn, badX, badY, badExpected);
    Emit("\r\n");

    if (windows2000) {
        matched = drawnOk && MatchDrawing(drawn, ExpectAlphaThreshold, &badX, &badY, &badExpected);
        Verdict(matched, "alpha-threshold");
        Emit(" (alpha 0x40 and 0x7F: the background, 0x80: the colour)");
        if (drawnOk) EmitMismatch(matched, drawn, badX, badY, badExpected);
        Emit("\r\n");
    } else {
        Emit("ALPHAICON: INFO Windows XP blends:");
        EmitNamedHex("halo", drawn[2][5]);
        EmitNamedHex("alpha7F", drawn[THRESHOLD_ROW][BELOW_THRESHOLD_X]);
        EmitNamedHex("alpha80", drawn[THRESHOLD_ROW][AT_THRESHOLD_X]);
        Emit("\r\n");
    }

    if (windows2000) {
        BYTE maskBits[ICON_SIDE][ICON_SIDE];
        BOOL infoOk, maskOk = FALSE, maskMatches = TRUE;
        LONG wrongX = -1, wrongY = -1;
        ZeroBytes(&back, sizeof(back));
        infoOk = GetIconInfo(cursor, &back);
        if (infoOk && back.hbmMask != NULL) maskOk = ReadMaskBits(back.hbmMask, maskBits);
        for (y = 0; maskOk && y < ICON_SIDE; y++) {
            for (x = 0; x < ICON_SIDE; x++) {
                BYTE expectedBit = (BYTE)((AlphaPatternPixel(x, y) >> 24) < 0x80 ? 1 : 0);
                if (maskBits[y][x] != expectedBit && maskMatches) { maskMatches = FALSE; wrongX = x; wrongY = y; }
            }
        }
        Verdict(infoOk && maskOk && maskMatches, "alpha-mask");
        if (!infoOk) Emit(" GetIconInfo failed");
        else if (!maskOk) Emit(" the mask could not be read");
        else if (!maskMatches) { Emit(" first wrong bit at"); EmitNamed("x", wrongX); EmitNamed("y", wrongY); }
        else Emit(" 1 exactly where alpha < 0x80");
        Emit("\r\n");
        if (infoOk) {
            if (back.hbmMask != NULL) DeleteObject(back.hbmMask);
            if (back.hbmColor != NULL) DeleteObject(back.hbmColor);
        }
    }

    {
        HCURSOR before = SetCursor(cursor);
        HCURSOR now = GetCursor();
        Verdict(now == cursor, "alpha-setcursor");
        EmitNamedHex("current", (DWORD)(ULONG_PTR)now);
        Emit("\r\n");
        SetCursor(before);
    }
    DestroyCursor(cursor);

    info.fIcon = TRUE;
    icon = CreateIconIndirect(&info);
    drawnOk = icon != NULL && DrawOverBackground(icon, drawn);
    matched = drawnOk && MatchDrawing(drawn, ExpectAlphaOpaqueAndClear, &badX, &badY, &badExpected);
    Verdict(matched, "alpha-icon");
    if (icon == NULL) Emit(" no icon");
    else if (!drawnOk) Emit(" DrawIconEx failed");
    else EmitMismatch(matched, drawn, badX, badY, badExpected);
    Emit("\r\n");
    if (icon != NULL) DestroyIcon(icon);

    /* No AND mask: Windows XP's routine reads the mask's size before
       anything else and fails without one; so does Windows 2000's. */
    info.hbmMask = NULL;
    icon = CreateIconIndirect(&info);
    Verdict(icon == NULL, "alpha-nomask");
    EmitNamedHex("handle", (DWORD)(ULONG_PTR)icon);
    Emit(" (want none: an icon needs its AND mask)");
    Emit("\r\n");
    if (icon != NULL) DestroyIcon(icon);

    DeleteObject(color);
    DeleteObject(mask);
}

static void CheckPlain(WORD bitsPerPixel, const char *check)
{
    TEST_ICONINFO info;
    HBITMAP color = CreatePlainColorBitmap(bitsPerPixel);
    HBITMAP mask = CreateMask(ICON_SIDE, TopHalfSetRow);
    DWORD drawn[ICON_SIDE][ICON_SIDE];
    LONG badX = 0, badY = 0;
    DWORD badExpected = 0;
    HICON icon;
    BOOL drawnOk, matched;

    ZeroBytes(&info, sizeof(info));
    info.fIcon = TRUE;
    info.hbmMask = mask;
    info.hbmColor = color;
    icon = (color != NULL && mask != NULL) ? CreateIconIndirect(&info) : NULL;
    drawnOk = icon != NULL && DrawOverBackground(icon, drawn);
    matched = drawnOk && MatchDrawing(drawn, ExpectPlainThroughMask, &badX, &badY, &badExpected);
    Verdict(matched, check);
    if (icon == NULL) Emit(" no icon");
    else if (!drawnOk) Emit(" DrawIconEx failed");
    else EmitMismatch(matched, drawn, badX, badY, badExpected);
    Emit("\r\n");
    if (icon != NULL) DestroyIcon(icon);
    if (color != NULL) DeleteObject(color);
    if (mask != NULL) DeleteObject(mask);
}

static void CheckMonochrome(void)
{
    TEST_ICONINFO info;
    HBITMAP mask = CreateMask(ICON_SIDE * 2, LeftHalfSetRow);
    DWORD drawn[ICON_SIDE][ICON_SIDE];
    LONG badX = 0, badY = 0;
    DWORD badExpected = 0;
    HICON icon;
    BOOL drawnOk, matched;

    ZeroBytes(&info, sizeof(info));
    info.fIcon = TRUE;
    info.hbmMask = mask;
    info.hbmColor = NULL;
    icon = mask != NULL ? CreateIconIndirect(&info) : NULL;
    drawnOk = icon != NULL && DrawOverBackground(icon, drawn);
    matched = drawnOk && MatchDrawing(drawn, ExpectMonochrome, &badX, &badY, &badExpected);
    Verdict(matched, "monochrome");
    if (icon == NULL) Emit(" no icon");
    else if (!drawnOk) Emit(" DrawIconEx failed");
    else EmitMismatch(matched, drawn, badX, badY, badExpected);
    Emit("\r\n");
    if (icon != NULL) DestroyIcon(icon);
    if (mask != NULL) DeleteObject(mask);
}

/* One question for an icon of a file by its number, large and small: shell32's
   ExtractIconExW, or ExtractIconExA for a name of plain letters. */
static void CheckFileIcon(const char *check, const VOID *file, BOOL isWide, int number, BOOL isThere)
{
    UINT (WINAPI *extractIcons)(const VOID *, int, HICON *, HICON *, UINT);
    HICON large = NULL, small = NULL;
    UINT found = 0;

    *(FARPROC *)&extractIcons = GetProcAddress(LoadLibraryW(L"shell32.dll"), isWide ? "ExtractIconExW" : "ExtractIconExA");
    if (extractIcons != NULL) found = extractIcons(file, number, &large, &small, 1);
    Verdict(extractIcons != NULL && (large != NULL && small != NULL) == isThere && (large != NULL) == (small != NULL), check);
    EmitNamed("found", found);
    Emit(large != NULL ? " large" : "");
    Emit(small != NULL ? " small" : "");
    Emit("\r\n");
    if (large != NULL) DestroyIcon(large);
    if (small != NULL) DestroyIcon(small);
}

static void CheckShellIcons(void)
{
    static const WCHAR kShell32[] = L"\\shell32.dll";
    WCHAR file[300];
    UINT length = GetSystemDirectoryW(file, 280), i;

    for (i = 0; i < sizeof(kShell32) / sizeof(kShell32[0]); i++) file[length + i] = kShell32[i];
    CheckFileIcon("shell-icon-known", file, TRUE, -4, TRUE);    /* a folder: both systems have it */
    CheckFileIcon("shell-icon-player", file, TRUE, -299, TRUE);
    CheckFileIcon("shell-icon-player-by-name", L"shell32.dll", TRUE, -299, TRUE);
    CheckFileIcon("shell-icon-player-ansi", "shell32.dll", FALSE, -299, TRUE);
    CheckFileIcon("shell-icon-nobody-has", file, TRUE, -31999, FALSE);
    CheckFileIcon("shell-icon-other-file", L"user32.dll", TRUE, -299, FALSE);
}

void start(void)
{
    BOOL windows2000 = *SHARED_USER_DATA_NT_MAJOR == 5 && *SHARED_USER_DATA_NT_MINOR == 0;

    Emit("ALPHAICON: START");
    Emit(windows2000 ? " Windows 2000" : " Windows XP or later");
    Emit("\r\n");

    if (windows2000) CheckExports();
    CheckAlphaCursor(windows2000);
    CheckPlain(32, "plain32");
    CheckPlain(24, "plain24");
    CheckMonochrome();
    CheckShellIcons();

    Emit("ALPHAICON: RESULT");
    EmitNamed("pass", g_passed);
    EmitNamed("fail", g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
