/*===========================================================================
  d3d9test.c -- on-target test of Direct3D 9 and 8 on their kernel road:
                Windows XP SP3's own, and Windows XP's d3d9.dll / d3d8.dll /
                d3d8thk.dll on Windows 2000 with ExWrapper.

  On Windows XP, d3d9.dll and d3d8.dll reach the display driver through
  d3d8thk.dll's OsThunk* functions, which pass straight to gdi32's DdEntry1..56
  -- each a system call into win32k.sys. ExWrapper ships Windows XP's three
  DLLs and provides DdEntry1..56 in the augmented gdi32.dll (ExGdi, entering
  Windows 2000 gdi32's own system call of the same kernel service). This
  program walks that road on the installed system and checks each answer
  against the system's own view of the display, so the same verdicts hold on
  Windows XP SP3 and on Windows 2000 + ExWrapper:

    exports  gdi32 exports DdEntry1..56 (the line names the file that
             answers DdEntry15: gdi32.dll on Windows XP, ExGdi.dll through the
             augmented gdi32 on Windows 2000); d3d8thk.dll loads and exports
             the OsThunk functions used below;
    kernel   the DirectDraw object of the display, made by the kernel through
             gdi32!DdEntry15 (NtGdiDdCreateDirectDrawObject): there exactly
             when the system's own DirectDraw (ddraw.dll, which on Windows 2000
             takes gdi32's own road, not ExGdi's) can create one -- the kernel
             makes the object for a driver without DirectDraw hardware too,
             which ddraw then emulates; queried through DdEntry41
             (NtGdiDdQueryDirectDrawObject): the kernel describes the display
             in GDI's bits per pixel, and with DirectDraw hardware also in
             GDI's width and height (a driver without it gives the kernel no
             display size); deleted through DdEntry20, once (a second delete
             fails: the kernel knows the handle is gone); the same object made
             and deleted through d3d8thk.dll's OsThunk functions;
    d3d9     Direct3DCreate9(D3D_SDK_VERSION) answers; it counts the display
             adapters on the desktop; the primary adapter's description and
             PCI vendor / device are the display device's
             (EnumDisplayDevices); its display mode is GDI's current mode, and
             that mode is in its mode list; the hardware device (HAL) is
             there exactly when the driver reported Direct3D to the kernel
             query above (D3DERR_NOTAVAILABLE otherwise);
    d3d8     the same through Direct3DCreate8(D3D_SDK_VERSION 220).

  Nothing here assumes a display driver: the expectations come from the
  machine itself (GDI's mode, the display device, ddraw's object and hardware
  caps, the kernel's Direct3D data). On the test VMs (a Cirrus Logic 5446)
  every step above is taken: Windows XP's driver has DirectDraw hardware,
  Windows 2000's has none, neither has Direct3D.

  Results go to the console and to COM1, one "D3D9: PASS|FAIL <check>" line
  each, then "D3D9: RESULT pass=<n> fail=<m>". The exit code is the number of
  failures.
===========================================================================*/
#include "excore.h"

typedef LONG   HRESULT;
typedef HANDLE HDC;
typedef HANDLE HMONITOR_;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, PVOID, SIZE_T);

__declspec(dllimport) HDC     WINAPI CreateDCW(LPCWSTR, LPCWSTR, LPCWSTR, const void *);
__declspec(dllimport) BOOL    WINAPI DeleteDC(HDC);

/*---------------------------------------------------------------------------
  The display as GDI and user32 see it.
---------------------------------------------------------------------------*/
typedef struct {
    WCHAR dmDeviceName[32];
    WORD  dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    DWORD dmFields;
    BYTE  dmPrinterOrDisplayFields[16];      /* the printer / display union */
    short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    WCHAR dmFormName[32];
    WORD  dmLogPixels;
    DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2;
    DWORD dmPanningWidth, dmPanningHeight;
} TEST_DEVMODEW;
typedef char TestDevModeIsWindows2000Size[sizeof(TEST_DEVMODEW) == 220 ? 1 : -1];

typedef struct {
    DWORD cb;
    WCHAR DeviceName[32];
    WCHAR DeviceString[128];
    DWORD StateFlags;
    WCHAR DeviceID[128];
    WCHAR DeviceKey[128];
} TEST_DISPLAY_DEVICEW;

#define ENUM_CURRENT_SETTINGS_               ((DWORD)-1)
#define DISPLAY_DEVICE_ATTACHED_TO_DESKTOP_  0x00000001UL
#define DISPLAY_DEVICE_PRIMARY_DEVICE_       0x00000004UL
#define DISPLAY_DEVICE_MIRRORING_DRIVER_     0x00000008UL

__declspec(dllimport) BOOL WINAPI EnumDisplaySettingsW(LPCWSTR, DWORD, TEST_DEVMODEW *);
__declspec(dllimport) BOOL WINAPI EnumDisplayDevicesW(LPCWSTR, DWORD, TEST_DISPLAY_DEVICEW *, DWORD);

/*---------------------------------------------------------------------------
  The kernel road: gdi32's DdEntryN and d3d8thk's OsThunk functions.
  DD_HALINFO's first fields (ddrawint.h): dwSize, then VIDEOMEMORYINFO
  { fpPrimary, dwFlags, dwDisplayWidth, dwDisplayHeight, lDisplayPitch,
  DDPIXELFORMAT ddpfDisplay { dwSize, dwFlags, dwFourCC, dwRGBBitCount, ...}}.
---------------------------------------------------------------------------*/
typedef HANDLE (WINAPI *CREATE_DIRECTDRAW_OBJECT)(HDC displayDc);
typedef BOOL   (WINAPI *DELETE_DIRECTDRAW_OBJECT)(HANDLE directDrawObject);
typedef BOOL   (WINAPI *QUERY_DIRECTDRAW_OBJECT)(HANDLE directDrawObject, PVOID halInfo, DWORD *callbackFlags,
                                                 PVOID d3dCallbacks, PVOID d3dDriverData, PVOID d3dBufferCallbacks,
                                                 PVOID d3dTextureFormats, DWORD *numberOfHeaps,
                                                 PVOID videoMemoryList, DWORD *numberOfFourCCs, DWORD *fourCCs);

#define HALINFO_DISPLAY_WIDTH     12      /* DD_HALINFO.vmiData.dwDisplayWidth            */
#define HALINFO_DISPLAY_HEIGHT    16      /* DD_HALINFO.vmiData.dwDisplayHeight           */
#define HALINFO_DISPLAY_PITCH     20      /* DD_HALINFO.vmiData.lDisplayPitch             */
#define HALINFO_DISPLAY_BITCOUNT  36      /* DD_HALINFO.vmiData.ddpfDisplay.dwRGBBitCount */
#define KERNEL_REPLY_BYTES        2048    /* room for every structure the kernel fills   */

/*---------------------------------------------------------------------------
  The system's own DirectDraw (ddraw.dll): IDirectDraw::GetCaps, the oracle
  for "the driver has DirectDraw hardware".
---------------------------------------------------------------------------*/
typedef struct TEST_IDirectDraw TEST_IDirectDraw;
typedef struct {
    PVOID   QueryInterface;
    ULONG   (WINAPI *AddRef)(TEST_IDirectDraw *);
    ULONG   (WINAPI *Release)(TEST_IDirectDraw *);
    PVOID   Compact, CreateClipper, CreatePalette, CreateSurface, DuplicateSurface, EnumDisplayModes,
            EnumSurfaces, FlipToGDISurface;
    HRESULT (WINAPI *GetCaps)(TEST_IDirectDraw *, PVOID driverCaps, PVOID emulationCaps);
} TEST_IDirectDrawVtbl;
struct TEST_IDirectDraw { const TEST_IDirectDrawVtbl *lpVtbl; };
typedef HRESULT (WINAPI *DIRECTDRAW_CREATE)(PVOID guid, TEST_IDirectDraw **directDraw, PVOID outer);

#define DDCAPS_DX7_BYTES          380
#define DDCAPS_NOHARDWARE_        0x02000000UL

/*---------------------------------------------------------------------------
  Direct3D 9 and 8 (d3d9.h / d3d8.h), the methods used here at their places.
  The identifier structures get room beyond Microsoft's size (their 8-byte
  alignment pads them).
---------------------------------------------------------------------------*/
typedef struct {
    UINT  Width, Height, RefreshRate;
    DWORD Format;
} TEST_D3DDISPLAYMODE;

typedef struct {
    char  Driver[512];
    char  Description[512];
    char  DeviceName[32];
    DWORD DriverVersionLow, DriverVersionHigh;
    DWORD VendorId, DeviceId, SubSysId, Revision;
    BYTE  DeviceIdentifier[16];
    DWORD WHQLLevel;
    BYTE  roomForPadding[64];
} TEST_D3DADAPTER_IDENTIFIER9;

typedef struct {
    char  Driver[512];
    char  Description[512];
    DWORD DriverVersionLow, DriverVersionHigh;
    DWORD VendorId, DeviceId, SubSysId, Revision;
    BYTE  DeviceIdentifier[16];
    DWORD WHQLLevel;
    BYTE  roomForPadding[64];
} TEST_D3DADAPTER_IDENTIFIER8;

typedef struct TEST_IDirect3D9 TEST_IDirect3D9;
typedef struct {
    PVOID   QueryInterface;
    ULONG   (WINAPI *AddRef)(TEST_IDirect3D9 *);
    ULONG   (WINAPI *Release)(TEST_IDirect3D9 *);
    PVOID   RegisterSoftwareDevice;
    UINT    (WINAPI *GetAdapterCount)(TEST_IDirect3D9 *);
    HRESULT (WINAPI *GetAdapterIdentifier)(TEST_IDirect3D9 *, UINT adapter, DWORD flags,
                                           TEST_D3DADAPTER_IDENTIFIER9 *identifier);
    UINT    (WINAPI *GetAdapterModeCount)(TEST_IDirect3D9 *, UINT adapter, DWORD format);
    HRESULT (WINAPI *EnumAdapterModes)(TEST_IDirect3D9 *, UINT adapter, DWORD format, UINT mode,
                                       TEST_D3DDISPLAYMODE *displayMode);
    HRESULT (WINAPI *GetAdapterDisplayMode)(TEST_IDirect3D9 *, UINT adapter, TEST_D3DDISPLAYMODE *displayMode);
    PVOID   CheckDeviceType, CheckDeviceFormat, CheckDeviceMultiSampleType, CheckDepthStencilMatch,
            CheckDeviceFormatConversion;
    HRESULT (WINAPI *GetDeviceCaps)(TEST_IDirect3D9 *, UINT adapter, DWORD deviceType, PVOID caps);
} TEST_IDirect3D9Vtbl;
struct TEST_IDirect3D9 { const TEST_IDirect3D9Vtbl *lpVtbl; };
typedef TEST_IDirect3D9 *(WINAPI *DIRECT3D_CREATE9)(UINT sdkVersion);

typedef struct TEST_IDirect3D8 TEST_IDirect3D8;
typedef struct {
    PVOID   QueryInterface;
    ULONG   (WINAPI *AddRef)(TEST_IDirect3D8 *);
    ULONG   (WINAPI *Release)(TEST_IDirect3D8 *);
    PVOID   RegisterSoftwareDevice;
    UINT    (WINAPI *GetAdapterCount)(TEST_IDirect3D8 *);
    HRESULT (WINAPI *GetAdapterIdentifier)(TEST_IDirect3D8 *, UINT adapter, DWORD flags,
                                           TEST_D3DADAPTER_IDENTIFIER8 *identifier);
    UINT    (WINAPI *GetAdapterModeCount)(TEST_IDirect3D8 *, UINT adapter);
    HRESULT (WINAPI *EnumAdapterModes)(TEST_IDirect3D8 *, UINT adapter, UINT mode, TEST_D3DDISPLAYMODE *displayMode);
    HRESULT (WINAPI *GetAdapterDisplayMode)(TEST_IDirect3D8 *, UINT adapter, TEST_D3DDISPLAYMODE *displayMode);
    PVOID   CheckDeviceType, CheckDeviceFormat, CheckDeviceMultiSampleType, CheckDepthStencilMatch;
    HRESULT (WINAPI *GetDeviceCaps)(TEST_IDirect3D8 *, UINT adapter, DWORD deviceType, PVOID caps);
} TEST_IDirect3D8Vtbl;
struct TEST_IDirect3D8 { const TEST_IDirect3D8Vtbl *lpVtbl; };
typedef TEST_IDirect3D8 *(WINAPI *DIRECT3D_CREATE8)(UINT sdkVersion);

#define D3D9_SDK_VERSION          32       /* DirectX 9.0c */
#define D3D8_SDK_VERSION          220
#define D3DDEVTYPE_HAL_           1
#define D3D_OK_                   0L
#define D3DERR_NOTAVAILABLE_      ((HRESULT)0x8876086AL)
#define D3DFMT_R8G8B8_            20
#define D3DFMT_A8R8G8B8_          21
#define D3DFMT_X8R8G8B8_          22
#define D3DFMT_R5G6B5_            23
#define D3DFMT_X1R5G5B5_          24
#define D3DFMT_A1R5G5B5_          25
#define D3DFMT_P8_                41
#define D3D_CAPS_BYTES            4096

#define GENERIC_WRITE_            0x40000000UL
#define OPEN_EXISTING_            3UL

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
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

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

/* A UTF-16 string, printable ASCII kept and the rest shown as '?'. */
static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

/* An ANSI string from Direct3D, at most `limit` characters, the same way. */
static void EmitNarrow(const char *text, DWORD limit)
{
    char unit[2] = { 0, 0 };
    DWORD i;
    for (i = 0; i < limit && text[i] != 0; i++) {
        unit[0] = (text[i] >= 0x20 && text[i] < 0x7F) ? text[i] : '?';
        Emit(unit);
    }
}

/* One verdict line: "D3D9: PASS|FAIL <check>" -- the caller may add detail
   before ending the line with EndLine(). */
static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "D3D9: PASS " : "D3D9: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void EndLine(void)
{
    Emit("\r\n");
}

static void ZeroMemoryBytes(void *memory, DWORD bytes)
{
    BYTE *cursor = (BYTE *)memory;
    while (bytes-- != 0) *cursor++ = 0;
}

static void CopyMemoryBytes(void *target, const void *source, DWORD bytes)
{
    BYTE *to = (BYTE *)target;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
}

static DWORD ReadDword(const BYTE *bytes, DWORD offset)
{
    return (DWORD)bytes[offset] | ((DWORD)bytes[offset + 1] << 8) |
           ((DWORD)bytes[offset + 2] << 16) | ((DWORD)bytes[offset + 3] << 24);
}

/* The module that holds `address`, by its file name (for the record). */
static void EmitModuleOf(const void *address)
{
    struct { PVOID BaseAddress, AllocationBase; DWORD AllocationProtect; SIZE_T RegionSize;
             DWORD State, Protect, Type; } region;
    WCHAR path[260];
    const WCHAR *name;
    DWORD length;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) == 0) { Emit("?"); return; }
    length = GetModuleFileNameW((HMODULE)region.AllocationBase, path, 260);
    if (length == 0) { Emit("?"); return; }
    for (name = path + length; name > path && name[-1] != '\\'; name--) { }
    EmitWide(name);
}

/*---------------------------------------------------------------------------
  The machine's own view of the display.
---------------------------------------------------------------------------*/
static TEST_DEVMODEW         g_currentMode;              /* GDI's current mode (EnumDisplaySettings) */
static TEST_DISPLAY_DEVICEW  g_primaryDisplay;            /* the primary display adapter            */
static DWORD                 g_desktopAdapterCount;       /* adapters on the desktop, mirrors left out */
static BOOL                  g_ddrawMadeObject;           /* ddraw.dll's DirectDrawCreate succeeded  */
static BOOL                  g_ddrawHasHardware;          /* ddraw.dll's driver caps show hardware   */
static BOOL                  g_driverHasDirect3D;         /* the kernel query reported Direct3D       */
static BOOL                  g_kernelQueried;             /* that query took place                    */

static void ReadDisplayFacts(void)
{
    TEST_DISPLAY_DEVICEW device;
    DWORD index;
    ZeroMemoryBytes(&g_currentMode, sizeof(g_currentMode));
    g_currentMode.dmSize = (WORD)sizeof(g_currentMode);
    EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS_, &g_currentMode);
    for (index = 0; ; index++) {
        ZeroMemoryBytes(&device, sizeof(device));
        device.cb = sizeof(device);
        if (!EnumDisplayDevicesW(NULL, index, &device, 0)) break;
        if ((device.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER_) != 0) continue;
        if ((device.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP_) != 0) g_desktopAdapterCount++;
        if ((device.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE_) != 0)
            CopyMemoryBytes(&g_primaryDisplay, &device, sizeof(device));
    }
    Emit("D3D9: INFO display "); EmitDecimal(g_currentMode.dmPelsWidth); Emit("x");
    EmitDecimal(g_currentMode.dmPelsHeight); Emit("x"); EmitDecimal(g_currentMode.dmBitsPerPel);
    Emit(" adapters="); EmitDecimal(g_desktopAdapterCount); Emit(" \""); EmitWide(g_primaryDisplay.DeviceString);
    Emit("\" "); EmitWide(g_primaryDisplay.DeviceID); EndLine();
}

/* The four hex digits after `tag` ("VEN_", "DEV_") in a PnP ID; 0 if absent. */
static DWORD PnpIdField(const WCHAR *pnpId, const char *tag)
{
    DWORD position, value = 0, digit, tagLength = 0;
    while (tag[tagLength] != 0) tagLength++;
    for (position = 0; pnpId[position] != 0; position++) {
        DWORD i;
        for (i = 0; i < tagLength; i++) {
            WCHAR c = pnpId[position + i];
            if (c >= 'a' && c <= 'z') c = (WCHAR)(c - 'a' + 'A');
            if (c != (WCHAR)tag[i]) break;
        }
        if (i != tagLength) continue;
        for (digit = 0; digit < 4; digit++) {
            WCHAR c = pnpId[position + tagLength + digit];
            DWORD nibble;
            if (c >= '0' && c <= '9') nibble = (DWORD)(c - '0');
            else if (c >= 'A' && c <= 'F') nibble = (DWORD)(c - 'A' + 10);
            else if (c >= 'a' && c <= 'f') nibble = (DWORD)(c - 'a' + 10);
            else return 0;
            value = (value << 4) | nibble;
        }
        return value;
    }
    return 0;
}

/* Bits per pixel of a Direct3D display format (0 for one that is not a
   display format). */
static DWORD BitsOfFormat(DWORD format)
{
    switch (format) {
    case D3DFMT_A8R8G8B8_: case D3DFMT_X8R8G8B8_: return 32;
    case D3DFMT_R8G8B8_: return 24;
    case D3DFMT_R5G6B5_: case D3DFMT_X1R5G5B5_: case D3DFMT_A1R5G5B5_: return 16;
    case D3DFMT_P8_: return 8;
    default: return 0;
    }
}

/* TRUE when Direct3D's description of the adapter is the display device's. */
static BOOL SameDescription(const char *direct3DText, const WCHAR *deviceString)
{
    DWORD i;
    for (i = 0; i < 128; i++) {
        if ((WCHAR)(BYTE)direct3DText[i] != deviceString[i]) return FALSE;
        if (deviceString[i] == 0) return TRUE;
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  exports
---------------------------------------------------------------------------*/
static HMODULE g_gdi32, g_d3d8thk;

static void CheckExports(void)
{
    static const WCHAR gdi32Name[] = { 'g','d','i','3','2','.','d','l','l', 0 };
    static const WCHAR d3d8thkName[] = { 'd','3','d','8','t','h','k','.','d','l','l', 0 };
    static const char *const thunkNames[] = {
        "OsThunkDdCreateDirectDrawObject", "OsThunkDdQueryDirectDrawObject", "OsThunkDdDeleteDirectDrawObject",
    };
    char name[16];
    DWORD number, found = 0, missingFirst = 0, i;

    g_gdi32 = GetModuleHandleW(gdi32Name);
    for (number = 1; number <= 56; number++) {
        DWORD length = 0, digits = number;
        char reversed[4];
        int count = 0;
        const char *prefix = "DdEntry";
        while (prefix[length] != 0) { name[length] = prefix[length]; length++; }
        do { reversed[count++] = (char)('0' + digits % 10); digits /= 10; } while (digits != 0);
        while (count > 0) name[length++] = reversed[--count];
        name[length] = 0;
        if (g_gdi32 != NULL && GetProcAddress(g_gdi32, name) != NULL) found++;
        else if (missingFirst == 0) missingFirst = number;
    }
    Verdict(found == 56, "exports-gdi32-DdEntry1-56");
    Emit(" found="); EmitDecimal(found);
    if (missingFirst != 0) { Emit(" first-missing=DdEntry"); EmitDecimal(missingFirst); }
    Emit(" DdEntry15-in="); EmitModuleOf(g_gdi32 ? (const void *)GetProcAddress(g_gdi32, "DdEntry15") : NULL);
    EndLine();

    g_d3d8thk = LoadLibraryW(d3d8thkName);
    found = 0;
    for (i = 0; i < sizeof(thunkNames) / sizeof(thunkNames[0]); i++)
        if (g_d3d8thk != NULL && GetProcAddress(g_d3d8thk, thunkNames[i]) != NULL) found++;
    Verdict(g_d3d8thk != NULL && found == sizeof(thunkNames) / sizeof(thunkNames[0]), "exports-d3d8thk");
    Emit(" loaded="); EmitDecimal(g_d3d8thk != NULL); Emit(" thunks="); EmitDecimal(found);
    EndLine();
}

/*---------------------------------------------------------------------------
  kernel
---------------------------------------------------------------------------*/
static void ReadDirectDrawHardwareOracle(void)
{
    static const WCHAR ddrawName[] = { 'd','d','r','a','w','.','d','l','l', 0 };
    static BYTE driverCaps[DDCAPS_DX7_BYTES], emulationCaps[DDCAPS_DX7_BYTES];
    HMODULE ddraw = LoadLibraryW(ddrawName);
    DIRECTDRAW_CREATE directDrawCreate = ddraw ? (DIRECTDRAW_CREATE)GetProcAddress(ddraw, "DirectDrawCreate") : NULL;
    TEST_IDirectDraw *directDraw = NULL;
    HRESULT created = -1, caps = -1;

    if (directDrawCreate != NULL) created = directDrawCreate(NULL, &directDraw, NULL);
    g_ddrawMadeObject = created == 0 && directDraw != NULL;
    if (g_ddrawMadeObject) {
        ZeroMemoryBytes(driverCaps, sizeof(driverCaps));
        ZeroMemoryBytes(emulationCaps, sizeof(emulationCaps));
        driverCaps[0] = emulationCaps[0] = (BYTE)DDCAPS_DX7_BYTES;            /* dwSize, little-endian */
        driverCaps[1] = emulationCaps[1] = (BYTE)(DDCAPS_DX7_BYTES >> 8);
        caps = directDraw->lpVtbl->GetCaps(directDraw, driverCaps, emulationCaps);
        g_ddrawHasHardware = caps == 0 && (ReadDword(driverCaps, 4) & DDCAPS_NOHARDWARE_) == 0;
        directDraw->lpVtbl->Release(directDraw);
    }
    Emit("D3D9: INFO ddraw DirectDrawCreate="); EmitHex((DWORD)created); Emit(" GetCaps="); EmitHex((DWORD)caps);
    Emit(" driver-caps="); EmitHex(ReadDword(driverCaps, 4)); Emit(" hardware="); EmitDecimal(g_ddrawHasHardware);
    EndLine();
}

static void CheckKernelRoad(void)
{
    static const WCHAR displayName[] = { 'D','I','S','P','L','A','Y', 0 };
    static BYTE halInfo[KERNEL_REPLY_BYTES], d3dCallbacks[KERNEL_REPLY_BYTES], d3dDriverData[KERNEL_REPLY_BYTES],
                d3dBufferCallbacks[KERNEL_REPLY_BYTES];
    static DWORD callbackFlags[16];
    CREATE_DIRECTDRAW_OBJECT createObject = NULL, thunkCreateObject = NULL;
    DELETE_DIRECTDRAW_OBJECT deleteObject = NULL, thunkDeleteObject = NULL;
    QUERY_DIRECTDRAW_OBJECT queryObject = NULL;
    HANDLE directDrawObject;
    HDC displayDc;
    BOOL queried = FALSE, deleted, deletedAgain;
    DWORD numberOfHeaps = 0, numberOfFourCCs = 0;

    ReadDirectDrawHardwareOracle();
    if (g_gdi32 != NULL) {
        createObject = (CREATE_DIRECTDRAW_OBJECT)GetProcAddress(g_gdi32, "DdEntry15");
        queryObject = (QUERY_DIRECTDRAW_OBJECT)GetProcAddress(g_gdi32, "DdEntry41");
        deleteObject = (DELETE_DIRECTDRAW_OBJECT)GetProcAddress(g_gdi32, "DdEntry20");
    }
    if (g_d3d8thk != NULL) {
        thunkCreateObject = (CREATE_DIRECTDRAW_OBJECT)GetProcAddress(g_d3d8thk, "OsThunkDdCreateDirectDrawObject");
        thunkDeleteObject = (DELETE_DIRECTDRAW_OBJECT)GetProcAddress(g_d3d8thk, "OsThunkDdDeleteDirectDrawObject");
    }
    displayDc = CreateDCW(displayName, NULL, NULL, NULL);
    if (createObject == NULL || queryObject == NULL || deleteObject == NULL || displayDc == NULL) {
        Verdict(FALSE, "kernel"); Emit(" gdi32's DdEntry15/41/20 or the display DC unavailable"); EndLine();
        if (displayDc != NULL) DeleteDC(displayDc);
        return;
    }

    /* Made by the kernel exactly when the system's own ddraw.dll can make one. */
    directDrawObject = createObject(displayDc);
    Verdict((directDrawObject != NULL) == g_ddrawMadeObject, "kernel-create-DdEntry15");
    Emit(" object="); EmitHex((DWORD)(ULONG_PTR)directDrawObject); Emit(" ddraw-object=");
    EmitDecimal(g_ddrawMadeObject); Emit(" ddraw-hardware="); EmitDecimal(g_ddrawHasHardware); EndLine();

    if (directDrawObject != NULL) {
        /* The driver's own view of the display, through the kernel. */
        ZeroMemoryBytes(halInfo, sizeof(halInfo));
        ZeroMemoryBytes(d3dCallbacks, sizeof(d3dCallbacks));
        ZeroMemoryBytes(d3dDriverData, sizeof(d3dDriverData));
        ZeroMemoryBytes(d3dBufferCallbacks, sizeof(d3dBufferCallbacks));
        ZeroMemoryBytes(callbackFlags, sizeof(callbackFlags));
        queried = queryObject(directDrawObject, halInfo, callbackFlags, d3dCallbacks, d3dDriverData,
                              d3dBufferCallbacks, NULL, &numberOfHeaps, NULL, &numberOfFourCCs, NULL);
        /* GDI's bits per pixel always; with DirectDraw hardware, the driver's
           display size and pitch too. */
        Verdict(queried &&
                ReadDword(halInfo, HALINFO_DISPLAY_BITCOUNT) == g_currentMode.dmBitsPerPel &&
                (!g_ddrawHasHardware ||
                 (ReadDword(halInfo, HALINFO_DISPLAY_WIDTH) == g_currentMode.dmPelsWidth &&
                  ReadDword(halInfo, HALINFO_DISPLAY_HEIGHT) == g_currentMode.dmPelsHeight &&
                  (LONG)ReadDword(halInfo, HALINFO_DISPLAY_PITCH) >=
                      (LONG)(g_currentMode.dmPelsWidth * g_currentMode.dmBitsPerPel / 8))),
                "kernel-query-DdEntry41");
        Emit(" queried="); EmitDecimal(queried); Emit(" driver-mode=");
        EmitDecimal(ReadDword(halInfo, HALINFO_DISPLAY_WIDTH)); Emit("x");
        EmitDecimal(ReadDword(halInfo, HALINFO_DISPLAY_HEIGHT)); Emit("x");
        EmitDecimal(ReadDword(halInfo, HALINFO_DISPLAY_BITCOUNT)); Emit(" pitch=");
        EmitDecimal(ReadDword(halInfo, HALINFO_DISPLAY_PITCH)); Emit(" heaps="); EmitDecimal(numberOfHeaps);
        Emit(" fourccs="); EmitDecimal(numberOfFourCCs); Emit(" d3d-data="); EmitHex(ReadDword(d3dDriverData, 0));
        EndLine();
        g_kernelQueried = queried;
        g_driverHasDirect3D = queried && ReadDword(d3dDriverData, 0) != 0;     /* D3DNTHAL_GLOBALDRIVERDATA.dwSize */

        /* Deleted once; the kernel then knows the handle no more. */
        deleted = deleteObject(directDrawObject);
        deletedAgain = deleteObject(directDrawObject);
        Verdict(deleted && !deletedAgain, "kernel-delete-DdEntry20");
        Emit(" first="); EmitDecimal(deleted); Emit(" again="); EmitDecimal(deletedAgain); EndLine();
    }

    /* The same road as Direct3D takes it: d3d8thk's OsThunk functions. */
    if (thunkCreateObject != NULL && thunkDeleteObject != NULL) {
        HANDLE thunkObject = thunkCreateObject(displayDc);
        BOOL thunkDeleted = thunkObject != NULL ? thunkDeleteObject(thunkObject) : FALSE;
        Verdict((thunkObject != NULL) == g_ddrawMadeObject && (thunkObject == NULL || thunkDeleted),
                "kernel-d3d8thk-OsThunk");
        Emit(" object="); EmitHex((DWORD)(ULONG_PTR)thunkObject); Emit(" deleted="); EmitDecimal(thunkDeleted);
        EndLine();
    } else {
        Verdict(FALSE, "kernel-d3d8thk-OsThunk"); Emit(" d3d8thk.dll's thunks unavailable"); EndLine();
    }
    DeleteDC(displayDc);
}

/*---------------------------------------------------------------------------
  d3d9 / d3d8
---------------------------------------------------------------------------*/
static void EmitDisplayMode(const TEST_D3DDISPLAYMODE *mode)
{
    EmitDecimal(mode->Width); Emit("x"); EmitDecimal(mode->Height); Emit(" format="); EmitDecimal(mode->Format);
    Emit(" refresh="); EmitDecimal(mode->RefreshRate);
}

static BOOL ModeIsGdis(const TEST_D3DDISPLAYMODE *mode)
{
    return mode->Width == g_currentMode.dmPelsWidth && mode->Height == g_currentMode.dmPelsHeight &&
           BitsOfFormat(mode->Format) == g_currentMode.dmBitsPerPel;
}

/* HAL there exactly when the driver reported Direct3D to the kernel query. */
static void CheckHardwareDevice(const char *check, HRESULT result)
{
    BOOL expected = g_driverHasDirect3D ? result == D3D_OK_ : result == D3DERR_NOTAVAILABLE_;
    Verdict(g_kernelQueried ? expected : (result == D3D_OK_ || result == D3DERR_NOTAVAILABLE_), check);
    Emit(" hr="); EmitHex((DWORD)result); Emit(" driver-direct3d="); EmitDecimal(g_driverHasDirect3D);
    EndLine();
}

static void CheckDirect3D9(void)
{
    static const WCHAR d3d9Name[] = { 'd','3','d','9','.','d','l','l', 0 };
    static TEST_D3DADAPTER_IDENTIFIER9 identifier;
    static BYTE caps[D3D_CAPS_BYTES];
    HMODULE d3d9 = LoadLibraryW(d3d9Name);
    DIRECT3D_CREATE9 direct3DCreate9 = d3d9 ? (DIRECT3D_CREATE9)GetProcAddress(d3d9, "Direct3DCreate9") : NULL;
    TEST_IDirect3D9 *direct3D = direct3DCreate9 ? direct3DCreate9(D3D9_SDK_VERSION) : NULL;
    TEST_D3DDISPLAYMODE mode, listed;
    UINT adapters, modeCount, index;
    HRESULT result;
    BOOL listsCurrent = FALSE;

    Verdict(direct3D != NULL, "d3d9-create"); Emit(" module="); EmitModuleOf((const void *)direct3DCreate9);
    EndLine();
    if (direct3D == NULL) return;

    adapters = direct3D->lpVtbl->GetAdapterCount(direct3D);
    Verdict(adapters == g_desktopAdapterCount, "d3d9-adapters"); Emit(" count="); EmitDecimal(adapters); EndLine();

    ZeroMemoryBytes(&identifier, sizeof(identifier));
    result = direct3D->lpVtbl->GetAdapterIdentifier(direct3D, 0, 0, &identifier);
    Verdict(result == D3D_OK_ && SameDescription(identifier.Description, g_primaryDisplay.DeviceString) &&
            identifier.VendorId == PnpIdField(g_primaryDisplay.DeviceID, "VEN_") &&
            identifier.DeviceId == PnpIdField(g_primaryDisplay.DeviceID, "DEV_") && identifier.Driver[0] != 0,
            "d3d9-identifier");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" vendor="); EmitHex(identifier.VendorId); Emit(" device=");
    EmitHex(identifier.DeviceId); Emit(" driver="); EmitNarrow(identifier.Driver, 40); Emit(" \"");
    EmitNarrow(identifier.Description, 60); Emit("\""); EndLine();

    ZeroMemoryBytes(&mode, sizeof(mode));
    result = direct3D->lpVtbl->GetAdapterDisplayMode(direct3D, 0, &mode);
    Verdict(result == D3D_OK_ && ModeIsGdis(&mode), "d3d9-display-mode");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" "); EmitDisplayMode(&mode); EndLine();

    /* Direct3D 9 lists modes of its display formats only (X1R5G5B5, R5G6B5,
       X8R8G8B8); for another, its list is empty, as on Windows XP. */
    modeCount = direct3D->lpVtbl->GetAdapterModeCount(direct3D, 0, mode.Format);
    for (index = 0; index < modeCount; index++) {
        ZeroMemoryBytes(&listed, sizeof(listed));
        if (direct3D->lpVtbl->EnumAdapterModes(direct3D, 0, mode.Format, index, &listed) == D3D_OK_ &&
            listed.Width == mode.Width && listed.Height == mode.Height && listed.Format == mode.Format)
            listsCurrent = TRUE;
    }
    if (mode.Format == D3DFMT_X1R5G5B5_ || mode.Format == D3DFMT_R5G6B5_ || mode.Format == D3DFMT_X8R8G8B8_)
        Verdict(listsCurrent, "d3d9-mode-list");
    else
        Verdict(modeCount == 0, "d3d9-mode-list");
    Emit(" modes="); EmitDecimal(modeCount); Emit(" lists-current="); EmitDecimal(listsCurrent); EndLine();

    ZeroMemoryBytes(caps, sizeof(caps));
    CheckHardwareDevice("d3d9-hal", direct3D->lpVtbl->GetDeviceCaps(direct3D, 0, D3DDEVTYPE_HAL_, caps));

    Verdict(direct3D->lpVtbl->Release(direct3D) == 0, "d3d9-release"); EndLine();
}

static void CheckDirect3D8(void)
{
    static const WCHAR d3d8Name[] = { 'd','3','d','8','.','d','l','l', 0 };
    static TEST_D3DADAPTER_IDENTIFIER8 identifier;
    static BYTE caps[D3D_CAPS_BYTES];
    HMODULE d3d8 = LoadLibraryW(d3d8Name);
    DIRECT3D_CREATE8 direct3DCreate8 = d3d8 ? (DIRECT3D_CREATE8)GetProcAddress(d3d8, "Direct3DCreate8") : NULL;
    TEST_IDirect3D8 *direct3D = direct3DCreate8 ? direct3DCreate8(D3D8_SDK_VERSION) : NULL;
    TEST_D3DDISPLAYMODE mode, listed;
    UINT adapters, modeCount, index;
    HRESULT result;
    BOOL listsCurrent = FALSE;

    Verdict(direct3D != NULL, "d3d8-create"); Emit(" module="); EmitModuleOf((const void *)direct3DCreate8);
    EndLine();
    if (direct3D == NULL) return;

    adapters = direct3D->lpVtbl->GetAdapterCount(direct3D);
    Verdict(adapters == g_desktopAdapterCount, "d3d8-adapters"); Emit(" count="); EmitDecimal(adapters); EndLine();

    ZeroMemoryBytes(&identifier, sizeof(identifier));
    result = direct3D->lpVtbl->GetAdapterIdentifier(direct3D, 0, 0, &identifier);
    Verdict(result == D3D_OK_ && SameDescription(identifier.Description, g_primaryDisplay.DeviceString) &&
            identifier.VendorId == PnpIdField(g_primaryDisplay.DeviceID, "VEN_") &&
            identifier.DeviceId == PnpIdField(g_primaryDisplay.DeviceID, "DEV_") && identifier.Driver[0] != 0,
            "d3d8-identifier");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" vendor="); EmitHex(identifier.VendorId); Emit(" device=");
    EmitHex(identifier.DeviceId); Emit(" driver="); EmitNarrow(identifier.Driver, 40); EndLine();

    ZeroMemoryBytes(&mode, sizeof(mode));
    result = direct3D->lpVtbl->GetAdapterDisplayMode(direct3D, 0, &mode);
    Verdict(result == D3D_OK_ && ModeIsGdis(&mode), "d3d8-display-mode");
    Emit(" hr="); EmitHex((DWORD)result); Emit(" "); EmitDisplayMode(&mode); EndLine();

    /* Direct3D 8 lists every mode of every format in one list. */
    modeCount = direct3D->lpVtbl->GetAdapterModeCount(direct3D, 0);
    for (index = 0; index < modeCount; index++) {
        ZeroMemoryBytes(&listed, sizeof(listed));
        if (direct3D->lpVtbl->EnumAdapterModes(direct3D, 0, index, &listed) == D3D_OK_ &&
            listed.Width == mode.Width && listed.Height == mode.Height && listed.Format == mode.Format)
            listsCurrent = TRUE;
    }
    Verdict(listsCurrent, "d3d8-mode-list");
    Emit(" modes="); EmitDecimal(modeCount); Emit(" lists-current="); EmitDecimal(listsCurrent); EndLine();

    ZeroMemoryBytes(caps, sizeof(caps));
    CheckHardwareDevice("d3d8-hal", direct3D->lpVtbl->GetDeviceCaps(direct3D, 0, D3DDEVTYPE_HAL_, caps));

    Verdict(direct3D->lpVtbl->Release(direct3D) == 0, "d3d8-release"); EndLine();
}

void start(void)
{
    Emit("D3D9: START\r\n");
    ReadDisplayFacts();
    CheckExports();
    CheckKernelRoad();
    CheckDirect3D9();
    CheckDirect3D8();
    Emit("D3D9: RESULT pass="); EmitDecimal((DWORD)g_passed); Emit(" fail="); EmitDecimal((DWORD)g_failed); EndLine();
    ExitProcess((UINT)g_failed);
}
