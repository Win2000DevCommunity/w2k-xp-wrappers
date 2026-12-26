/*===========================================================================
  xpdualviewtest_display.c -- XPDVD.DLL: the display driver of the DualView
                      test's adapter (XPDVP.SYS, test/xpdualviewtest_driver.c).

  Windows' own framebuf.dll, a display driver for any linear frame buffer,
  leaves all drawing to win32k.sys. The display drivers of real adapters do
  not: win32k.sys calls their DrvBitBlt and DrvCopyBits, for programs and for
  its own purposes, such as painting a display black that leaves the desktop.
  This one stands for them. It lets win32k.sys draw into the frame buffer as
  well, but it is asked first, and so it knows

    - when it is to draw on a display that is off. By then, the hardware of an
      adapter with DualView belongs to the other display: it must not happen;
    - how often it was asked at all, so that a test without any such call is
      not taken for a good one.

  Both go to the miniport (IOCTL_TEST_...), whose report the test program
  reads (test/xpdualviewtest.c).
===========================================================================*/
#include "exntos.h"
#include "../test/xpdualviewtest.h"

/*---------------------------------------------------------------------------
  winddi.h, wingdi.h and ntddvdeo.h, x86.
---------------------------------------------------------------------------*/
typedef struct _RECTANGLE_SIZE { LONG Width, Height; } RECTANGLE_SIZE;

typedef struct _DEVMODEW {
    WCHAR  DeviceName[32];
    USHORT SpecVersion, DriverVersion, Size, DriverExtra;
    ULONG  Fields;
    UCHAR  PrinterSettings[0x5C - 0x4C];
    USHORT Color, Duplex, YResolution, TTOption, Collate;
    WCHAR  FormName[32];
    USHORT LogPixels;
    ULONG  BitsPerPel, PelsWidth, PelsHeight, DisplayFlags, DisplayFrequency;
    ULONG  IcmAndMediaSettings[8];
} DEVMODEW;
_Static_assert(sizeof(DEVMODEW) == 0xDC && __builtin_offsetof(DEVMODEW, BitsPerPel) == 0xA8, "DEVMODEW");
#define DM_SPECVERSION                  0x0401
#define DM_DISPLAY_FIELDS               0x007C0000UL    /* bits, width, height, flags, frequency */

typedef struct _DEVICE_FONT { UCHAR LogFont[0x5C]; } DEVICE_FONT;
typedef struct _DEVINFO {
    ULONG       GraphicsCaps;
    DEVICE_FONT DefaultFont, VariableFont, FixedFont;
    ULONG       Fonts;
    ULONG       DitherFormat;
    USHORT      DitherWidth, DitherHeight;
    PVOID       DefaultPalette;
    ULONG       GraphicsCaps2;
} DEVINFO;
_Static_assert(sizeof(DEVINFO) == 0x12C, "DEVINFO");
#define GCAPS_OPAQUERECT                0x00000100UL
#define GCAPS_MONO_DITHER               0x00000400UL
typedef struct _LOG_FONT {
    LONG  Height, Width, Escapement, Orientation, Weight;
    UCHAR Italic, Underline, StrikeOut, CharSet, OutPrecision, ClipPrecision, Quality, PitchAndFamily;
    WCHAR FaceName[32];
} LOG_FONT;
_Static_assert(sizeof(LOG_FONT) == sizeof(DEVICE_FONT), "LOGFONTW");

typedef struct _GDIINFO {
    ULONG Version, Technology, HorizontalSize, VerticalSize, HorizontalResolution, VerticalResolution;
    ULONG BitsPerPixel, Planes, Colors, RasterCaps, LogPixelsX, LogPixelsY, TextCaps, DacRed, DacGreen, DacBlue;
    ULONG AspectX, AspectY, AspectXY;
    LONG  XStyleStep, YStyleStep, StyleStepDenominator;
    LONG  PhysicalOffsetX, PhysicalOffsetY, PhysicalWidth, PhysicalHeight;
    ULONG PaletteRegisters;                         /* 0x68                                        */
    LONG  ColorInformation[30];                     /* COLORINFO, in ten thousandths               */
    ULONG DevicePelsDpi, PrimaryOrder, HalftonePatternSize, HalftoneFormat, HalftoneFlags, RefreshRate;
    ULONG BltAlignment, PanningWidth, PanningHeight, PanningAlignmentX, PanningAlignmentY;
    ULONG HalftoneCustom[5], ShadeBlend, PixelCharacteristics, PixelGamma;
} GDIINFO;
_Static_assert(sizeof(GDIINFO) == 0x130 && __builtin_offsetof(GDIINFO, DevicePelsDpi) == 0xE4, "GDIINFO");
#define GDI_DRIVER_VERSION              0x5000
#define DT_RASDISPLAY                   1
#define TC_RA_ABLE                      0x2000UL
#define PRIMARY_ORDER_CBA               5
#define HT_PATSIZE_4x4_M                3
#define HT_FORMAT_16BPP                 5
#define HT_FORMAT_32BPP                 7
#define HT_FLAG_ADDITIVE_PRIMS          0x04

typedef struct _SURFOBJ {
    PVOID          Dhsurf, Surface, Instance, DisplayHandle;
    RECTANGLE_SIZE Size;
    ULONG          Bytes;
    PVOID          Bits, FirstLine;
    LONG           Stride;
    ULONG          Unique, Format;
    USHORT         Type, Flags;
} SURFOBJ;
#define BMF_16BPP                       4
#define BMF_32BPP                       6
#define BMF_TOPDOWN                     1
#define PAL_BITFIELDS                   2
#define HOOK_BITBLT                     0x0001UL
#define HOOK_COPYBITS                   0x0400UL
#define FL_ZERO_MEMORY                  1UL

typedef struct _VIDEO_NUM_MODES { ULONG NumModes; ULONG ModeInformationLength; } VIDEO_NUM_MODES;
typedef struct _VIDEO_MODE_INFORMATION {
    ULONG Length, ModeIndex, VisScreenWidth, VisScreenHeight, ScreenStride, NumberOfPlanes, BitsPerPlane, Frequency;
    ULONG XMillimeter, YMillimeter, NumberRedBits, NumberGreenBits, NumberBlueBits, RedMask, GreenMask, BlueMask;
    ULONG AttributeFlags, VideoMemoryBitmapWidth, VideoMemoryBitmapHeight, DriverSpecificAttributeFlags;
} VIDEO_MODE_INFORMATION;
typedef struct _VIDEO_MEMORY_INFORMATION {
    PVOID VideoRamBase;
    ULONG VideoRamLength;
    PVOID FrameBufferBase;
    ULONG FrameBufferLength;
} VIDEO_MEMORY_INFORMATION;
#define IOCTL_VIDEO_QUERY_AVAIL_MODES       0x00230400UL
#define IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES   0x00230404UL
#define IOCTL_VIDEO_SET_CURRENT_MODE        0x0023040CUL
#define IOCTL_VIDEO_RESET_DEVICE            0x00230410UL
#define IOCTL_VIDEO_MAP_VIDEO_MEMORY        0x00230458UL
#define IOCTL_VIDEO_UNMAP_VIDEO_MEMORY      0x0023045CUL

__declspec(dllimport) PVOID __stdcall EngAllocMem(ULONG flags, ULONG bytes, ULONG tag);
__declspec(dllimport) void  __stdcall EngFreeMem(PVOID memory);
__declspec(dllimport) ULONG __stdcall EngDeviceIoControl(HANDLE device, ULONG ioControlCode, PVOID input, ULONG inputBytes,
                                                         PVOID output, ULONG outputBytes, ULONG *returnedBytes);
__declspec(dllimport) PVOID __stdcall EngCreatePalette(ULONG mode, ULONG colors, ULONG *colorTable, ULONG red, ULONG green,
                                                       ULONG blue);
__declspec(dllimport) LONG  __stdcall EngDeletePalette(PVOID palette);
__declspec(dllimport) PVOID __stdcall EngCreateBitmap(RECTANGLE_SIZE size, LONG stride, ULONG format, ULONG flags, PVOID bits);
__declspec(dllimport) LONG  __stdcall EngDeleteSurface(PVOID surface);
__declspec(dllimport) LONG  __stdcall EngAssociateSurface(PVOID surface, PVOID displayHandle, ULONG hooks);
__declspec(dllimport) LONG  __stdcall EngBitBlt(SURFOBJ *target, SURFOBJ *source, SURFOBJ *mask, PVOID clip,
                                                PVOID colorTranslation, PVOID targetRectangle, PVOID sourcePoint,
                                                PVOID maskPoint, PVOID brush, PVOID brushOrigin, ULONG rasterOperation);
__declspec(dllimport) LONG  __stdcall EngCopyBits(SURFOBJ *target, SURFOBJ *source, PVOID clip, PVOID colorTranslation,
                                                  PVOID targetRectangle, PVOID sourcePoint);

/* win32k.sys is all a display driver imports from. */
void *memset(void *memory, int value, size_t bytes)
{
    volatile UCHAR *position = (volatile UCHAR *)memory;
    while (bytes-- != 0) *position++ = (UCHAR)value;
    return memory;
}

/*---------------------------------------------------------------------------
  One display.
---------------------------------------------------------------------------*/
#define DRIVER_POOL_TAG                 0x44564458UL    /* "XDVD" */
typedef struct _DISPLAY {
    HANDLE                 Miniport;
    PVOID                  DisplayHandle;               /* win32k.sys's                             */
    VIDEO_MODE_INFORMATION Mode;
    PVOID                  Palette;
    PVOID                  Screen;
    PVOID                  FrameBuffer;
    BOOLEAN                IsOn;
    ULONG                  DrawingCalls;
} DISPLAY;

static BOOLEAN AskMiniport(HANDLE miniport, ULONG ioControlCode, PVOID input, ULONG inputBytes, PVOID output,
                           ULONG outputBytes)
{
    ULONG returned = 0;
    return EngDeviceIoControl(miniport, ioControlCode, input, inputBytes, output, outputBytes, &returned) == 0;
}

/* The miniport's modes, to be freed with EngFreeMem; NULL: none. */
static VIDEO_MODE_INFORMATION *ReadModes(HANDLE miniport, ULONG *count)
{
    VIDEO_MODE_INFORMATION *modes;
    VIDEO_NUM_MODES number;
    if (!AskMiniport(miniport, IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES, NULL, 0, &number, sizeof(number)) ||
        number.NumModes == 0 || number.ModeInformationLength != sizeof(*modes)) return NULL;
    modes = (VIDEO_MODE_INFORMATION *)EngAllocMem(FL_ZERO_MEMORY, number.NumModes * sizeof(*modes), DRIVER_POOL_TAG);
    if (modes == NULL) return NULL;
    if (!AskMiniport(miniport, IOCTL_VIDEO_QUERY_AVAIL_MODES, NULL, 0, modes, number.NumModes * sizeof(*modes))) {
        EngFreeMem(modes);
        return NULL;
    }
    *count = number.NumModes;
    return modes;
}

static BOOLEAN SetMode(DISPLAY *display)
{
    display->IsOn = AskMiniport(display->Miniport, IOCTL_VIDEO_SET_CURRENT_MODE, &display->Mode.ModeIndex, sizeof(ULONG),
                                NULL, 0);
    return display->IsOn;
}

/*---------------------------------------------------------------------------
  The driver's functions (winddi.h).
---------------------------------------------------------------------------*/
static void DescribeFont(DEVICE_FONT *font, const WCHAR *faceName, LONG height)
{
    LOG_FONT *description = (LOG_FONT *)font;
    ULONG index;
    description->Height = height;
    description->Weight = 400;
    description->ClipPrecision = 2;                     /* CLIP_STROKE_PRECIS */
    for (index = 0; faceName[index] != 0; index++) description->FaceName[index] = faceName[index];
}

static void DescribeDevice(const VIDEO_MODE_INFORMATION *mode, const DEVMODEW *wanted, GDIINFO *device)
{
    /* The sRGB primaries and white, a gamma of 2.2. */
    static const LONG kColors[] = { 6400, 3300, 0, 3000, 6000, 0, 1500, 600, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                    3127, 3290, 0, 22000, 22000, 22000, 0, 0, 0, 0, 0, 0 };
    ULONG index;
    device->Version = GDI_DRIVER_VERSION;
    device->Technology = DT_RASDISPLAY;
    device->HorizontalSize = mode->XMillimeter;
    device->VerticalSize = mode->YMillimeter;
    device->HorizontalResolution = device->PanningWidth = mode->VisScreenWidth;
    device->VerticalResolution = device->PanningHeight = mode->VisScreenHeight;
    device->BitsPerPixel = mode->BitsPerPlane;
    device->Planes = mode->NumberOfPlanes;
    device->Colors = ~0UL;                              /* as many as there are */
    device->LogPixelsX = device->LogPixelsY = wanted->LogPixels != 0 ? wanted->LogPixels : 96;
    device->TextCaps = TC_RA_ABLE;
    device->DacRed = mode->NumberRedBits;
    device->DacGreen = mode->NumberGreenBits;
    device->DacBlue = mode->NumberBlueBits;
    device->AspectX = device->AspectY = 36;
    device->AspectXY = 51;
    device->XStyleStep = device->YStyleStep = 1;
    device->StyleStepDenominator = 3;
    device->PhysicalWidth = (LONG)mode->VisScreenWidth;
    device->PhysicalHeight = (LONG)mode->VisScreenHeight;
    for (index = 0; index < sizeof(kColors) / sizeof(kColors[0]); index++) device->ColorInformation[index] = kColors[index];
    device->PrimaryOrder = PRIMARY_ORDER_CBA;
    device->HalftonePatternSize = HT_PATSIZE_4x4_M;
    device->HalftoneFormat = mode->BitsPerPlane == 32 ? HT_FORMAT_32BPP : HT_FORMAT_16BPP;
    device->HalftoneFlags = HT_FLAG_ADDITIVE_PRIMS;
    device->RefreshRate = mode->Frequency;
}

static PVOID __stdcall EnablePdev(const DEVMODEW *wanted, WCHAR *logicalAddress, ULONG patterns, PVOID *patternSurfaces,
                                  ULONG deviceBytes, GDIINFO *device, ULONG informationBytes, DEVINFO *information,
                                  PVOID displayHandle, WCHAR *deviceName, HANDLE miniport)
{
    VIDEO_MODE_INFORMATION *modes;
    DISPLAY *display;
    ULONG count, index;

    (void)logicalAddress;
    (void)patterns;
    (void)patternSurfaces;
    (void)displayHandle;
    (void)deviceName;
    if (deviceBytes < sizeof(*device) || informationBytes < sizeof(*information)) return NULL;
    modes = ReadModes(miniport, &count);
    if (modes == NULL) return NULL;
    for (index = 0; index < count; index++)
        if (modes[index].VisScreenWidth == wanted->PelsWidth && modes[index].VisScreenHeight == wanted->PelsHeight &&
            modes[index].BitsPerPlane == wanted->BitsPerPel) break;
    display = index == count ? NULL : (DISPLAY *)EngAllocMem(FL_ZERO_MEMORY, sizeof(*display), DRIVER_POOL_TAG);
    if (display != NULL) {
        display->Miniport = miniport;
        display->Mode = modes[index];
        display->Palette = EngCreatePalette(PAL_BITFIELDS, 0, NULL, modes[index].RedMask, modes[index].GreenMask,
                                            modes[index].BlueMask);
        if (display->Palette == NULL) {
            EngFreeMem(display);
            display = NULL;
        }
    }
    EngFreeMem(modes);
    if (display == NULL) return NULL;

    memset(device, 0, sizeof(*device));
    DescribeDevice(&display->Mode, wanted, device);
    memset(information, 0, sizeof(*information));
    information->GraphicsCaps = GCAPS_OPAQUERECT | GCAPS_MONO_DITHER;
    DescribeFont(&information->DefaultFont, L"System", 16);
    DescribeFont(&information->VariableFont, L"MS Sans Serif", 12);
    DescribeFont(&information->FixedFont, L"Courier", 12);
    information->DitherFormat = display->Mode.BitsPerPlane == 32 ? BMF_32BPP : BMF_16BPP;
    information->DefaultPalette = display->Palette;
    return display;
}

static void __stdcall CompletePdev(DISPLAY *display, PVOID displayHandle) { display->DisplayHandle = displayHandle; }

static void __stdcall DisablePdev(DISPLAY *display)
{
    AskMiniport(display->Miniport, IOCTL_TEST_DRAWING_CALLS, &display->DrawingCalls, sizeof(ULONG), NULL, 0);
    EngDeletePalette(display->Palette);
    EngFreeMem(display);
}

static void __stdcall DisableSurface(DISPLAY *display)
{
    if (display->Screen != NULL) EngDeleteSurface(display->Screen);
    if (display->FrameBuffer != NULL)
        AskMiniport(display->Miniport, IOCTL_VIDEO_UNMAP_VIDEO_MEMORY, &display->FrameBuffer, sizeof(PVOID), NULL, 0);
    display->Screen = display->FrameBuffer = NULL;
}

static PVOID __stdcall EnableSurface(DISPLAY *display)
{
    VIDEO_MEMORY_INFORMATION memory;
    RECTANGLE_SIZE size;
    PVOID anyAddress = NULL;

    if (!SetMode(display) || !AskMiniport(display->Miniport, IOCTL_VIDEO_MAP_VIDEO_MEMORY, &anyAddress, sizeof(anyAddress),
                                          &memory, sizeof(memory))) return NULL;
    display->FrameBuffer = memory.FrameBufferBase;
    size.Width = (LONG)display->Mode.VisScreenWidth;
    size.Height = (LONG)display->Mode.VisScreenHeight;
    display->Screen = EngCreateBitmap(size, (LONG)display->Mode.ScreenStride,
                                      display->Mode.BitsPerPlane == 32 ? BMF_32BPP : BMF_16BPP, BMF_TOPDOWN,
                                      display->FrameBuffer);
    if (display->Screen == NULL ||
        !EngAssociateSurface(display->Screen, display->DisplayHandle, HOOK_BITBLT | HOOK_COPYBITS)) {
        DisableSurface(display);
        return NULL;
    }
    return display->Screen;
}

static LONG __stdcall AssertMode(DISPLAY *display, LONG turnOn)
{
    if (turnOn) return SetMode(display);
    display->IsOn = FALSE;
    return AskMiniport(display->Miniport, IOCTL_VIDEO_RESET_DEVICE, NULL, 0, NULL, 0);
}

static ULONG __stdcall GetModes(HANDLE miniport, ULONG bytes, DEVMODEW *devmodes)
{
    static const WCHAR kName[] = L"XPDVD";
    ULONG count, index, character;
    VIDEO_MODE_INFORMATION *modes = ReadModes(miniport, &count);

    if (modes == NULL) return 0;
    if (devmodes != NULL) {
        if (count > bytes / sizeof(*devmodes)) count = bytes / sizeof(*devmodes);
        for (index = 0; index < count; index++) {
            DEVMODEW *devmode = &devmodes[index];
            memset(devmode, 0, sizeof(*devmode));
            for (character = 0; character < sizeof(kName) / sizeof(kName[0]); character++)
                devmode->DeviceName[character] = kName[character];
            devmode->SpecVersion = devmode->DriverVersion = DM_SPECVERSION;
            devmode->Size = sizeof(*devmode);
            devmode->Fields = DM_DISPLAY_FIELDS;
            devmode->BitsPerPel = modes[index].NumberOfPlanes * modes[index].BitsPerPlane;
            devmode->PelsWidth = modes[index].VisScreenWidth;
            devmode->PelsHeight = modes[index].VisScreenHeight;
            devmode->DisplayFrequency = modes[index].Frequency;
        }
    }
    EngFreeMem(modes);
    return count * sizeof(*devmodes);
}

/* Drawing: counted, and told when it is for a screen that is off. */
static void Draws(const SURFOBJ *target, const SURFOBJ *source)
{
    DISPLAY *display = (DISPLAY *)(target->Instance != NULL ? target->Instance : source != NULL ? source->Instance : NULL);
    if (display == NULL) return;
    display->DrawingCalls++;
    if (!display->IsOn && target->Surface == display->Screen)
        AskMiniport(display->Miniport, IOCTL_TEST_DRAWN_WHILE_OFF, NULL, 0, NULL, 0);
}
static LONG __stdcall BitBlt(SURFOBJ *target, SURFOBJ *source, SURFOBJ *mask, PVOID clip, PVOID colorTranslation,
                             PVOID targetRectangle, PVOID sourcePoint, PVOID maskPoint, PVOID brush, PVOID brushOrigin,
                             ULONG rasterOperation)
{
    Draws(target, source);
    return EngBitBlt(target, source, mask, clip, colorTranslation, targetRectangle, sourcePoint, maskPoint, brush,
                     brushOrigin, rasterOperation);
}
static LONG __stdcall CopyBits(SURFOBJ *target, SURFOBJ *source, PVOID clip, PVOID colorTranslation, PVOID targetRectangle,
                               PVOID sourcePoint)
{
    Draws(target, source);
    return EngCopyBits(target, source, clip, colorTranslation, targetRectangle, sourcePoint);
}

/*---------------------------------------------------------------------------
  The entry point.
---------------------------------------------------------------------------*/
typedef struct _DRIVER_FUNCTION { ULONG Index; PVOID Function; } DRIVER_FUNCTION;
typedef struct _DRIVER_DATA { ULONG Version; ULONG FunctionCount; const DRIVER_FUNCTION *Functions; } DRIVER_DATA;
#define DDI_DRIVER_VERSION_NT5          0x00030000UL    /* Windows 2000's; Windows XP accepts it */

LONG __stdcall DrvEnableDriver(ULONG engineVersion, ULONG bytes, DRIVER_DATA *driver)
{
    static const DRIVER_FUNCTION kFunctions[] = {
        { 0, (PVOID)EnablePdev },       { 1, (PVOID)CompletePdev },     { 2, (PVOID)DisablePdev },
        { 3, (PVOID)EnableSurface },    { 4, (PVOID)DisableSurface },   { 5, (PVOID)AssertMode },
        { 18, (PVOID)BitBlt },          { 19, (PVOID)CopyBits },        { 41, (PVOID)GetModes },
    };
    if (engineVersion < DDI_DRIVER_VERSION_NT5 || bytes < sizeof(*driver)) return FALSE;
    driver->Version = DDI_DRIVER_VERSION_NT5;
    driver->FunctionCount = sizeof(kFunctions) / sizeof(kFunctions[0]);
    driver->Functions = kFunctions;
    return TRUE;
}
