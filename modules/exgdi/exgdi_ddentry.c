/*===========================================================================
  exgdi_ddentry.c -- DdEntry1 .. DdEntry56: Windows XP's DirectDraw and
  Direct3D kernel entry points, on Windows 2000's own kernel services.

  WHAT THEY ARE. Windows XP's gdi32.dll exports DdEntry0 .. DdEntry56. Each is
  nothing but a system-call stub into win32k.sys for one DirectDraw or
  Direct3D kernel service:
        mov  eax, <service number>
        mov  edx, 7FFE0300h          ; SharedUserData->SystemCall
        call dword ptr [edx]
        ret  <argument bytes>
  Windows XP's d3d8thk.dll ("Direct3D kernel thunks") imports DdEntry1..56
  and exports them again as OsThunkDd* / OsThunkD3d*, which Windows XP's
  d3d9.dll and d3d8.dll call: that is the whole road from Direct3D 9 to the
  display driver (Direct3DCreate9 -> OsThunkDdCreateDirectDrawObject ->
  gdi32!DdEntry15 -> win32k!NtGdiDdCreateDirectDrawObject -> the driver).

  WINDOWS 2000 HAS THE SAME KERNEL SERVICES. Its win32k.sys implements all 56
  with the same arguments -- DirectX 7's kernel interface, on which
  Microsoft's own DirectX 8.1 and 9.0c releases for Windows 2000 ran (their
  d3d8thk.dll made the system calls itself). Windows 2000's gdi32.dll even
  holds a system-call stub for every one of them -- its DirectDraw HAL
  callbacks use them -- but exports none:
        mov  eax, <service number>
        lea  edx, [esp+4]            ; the caller's arguments
        int  2Eh
        ret  <argument bytes>
  Only the service NUMBERS differ: Windows XP inserted two services before
  this block, so each Windows 2000 number is XP's minus 2. The table below
  was derived name by name from Windows 2000 SP4's gdi32.dll and its symbol
  files (each stub's own name, e.g. _NtGdiDdBlt@12) and Windows XP SP3's
  gdi32.dll and win32k symbols (each DdEntryN's service); Update Rollup 1's
  win32k.sys (5.0.2195.7034) has SP4's service and argument tables, entry for
  entry.

  WHAT THIS MODULE DOES. DdEntryN enters Windows 2000 gdi32's own stub for the
  same service, exactly as XP's DdEntryN enters XP's kernel: a jump, with
  the stack left as the caller built it, so the stub hands the caller's
  arguments to the kernel and returns straight to the caller with the
  kernel's answer. Nothing is converted, emulated or answered here -- the
  display driver, through Windows 2000's win32k, does the work.

  THE CHECK. Service numbers belong to a Windows build. Before the first
  DdEntry call is passed on, the gdi32.dll loaded in the process is checked
  against the table:
    1. every one of the 56 services has a system-call stub in gdi32's code
       with the table's number AND the table's argument bytes (its "ret n");
    2. fifteen gdi32 exports reach, as the first system-call stub they call,
       the service the table expects -- twelve of Windows 2000's own
       DirectDraw entry points (GdiEntry1..15, e.g. GdiEntry11 =
       DdAttachSurface -> NtGdiDdAttachSurface 0x1033) pin the numbering
       inside the block, and CreateRoundRectRgn / GdiConvertEnhMetaFile
       (0x1028 / 0x1029) and DeleteColorSpace (0x1073) pin both sides of it,
       so a service added or removed anywhere around the 56 shows.
  If anything differs -- a build of Windows 2000 whose numbering this table
  does not describe -- no DdEntry reaches the kernel: each returns 0, the
  kernel's own "failed" answer (no DirectDraw object, DDHAL_DRIVER_NOTHANDLED,
  FALSE, NULL), so Direct3D finds no DirectDraw driver, as on a display
  driver without one, instead of calling an unknown service. The reason is
  written to the debugger once (OutputDebugString).

  DdEntry0, NtGdiDxgGenericThunk, is a Windows XP kernel service with no
  Windows 2000 counterpart; d3d8thk.dll does not import it and it is not
  exported.

  Nothing here depends on the system's language or on where Windows is
  installed: the only names used are gdi32's export names.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procedureName);
__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange,
                                                            LONG comparand);
__declspec(dllimport) LONG WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) void WINAPI OutputDebugStringA(LPCSTR text);

/*---------------------------------------------------------------------------
  The 56 kernel services, in DdEntry order (DdEntry1 is element 0).
---------------------------------------------------------------------------*/
typedef struct _EXGDI_DD_SERVICE {
    WORD        windows2000Number;   /* the win32k service number on Windows 2000 SP4 / Rollup 1 */
    BYTE        argumentBytes;       /* the bytes of arguments it takes: its stub's "ret n"     */
    const char *serviceName;         /* the kernel service (for the record and the debugger)     */
} EXGDI_DD_SERVICE;

#define EXGDI_DD_ENTRY_COUNT     56u
#define EXGDI_DD_FIRST_SERVICE   0x102Bu      /* NtGdiD3dContextCreate                    */
#define EXGDI_DD_LAST_SERVICE    0x1062u      /* NtGdiDdWaitForVerticalBlank              */

static const EXGDI_DD_SERVICE kDdEntryServices[EXGDI_DD_ENTRY_COUNT] = {
    /* DdEntry1  */ { 0x102B, 16, "NtGdiD3dContextCreate" },
    /* DdEntry2  */ { 0x102C,  4, "NtGdiD3dContextDestroy" },
    /* DdEntry3  */ { 0x102D,  4, "NtGdiD3dContextDestroyAll" },
    /* DdEntry4  */ { 0x102E,  4, "NtGdiD3dValidateTextureStageState" },
    /* DdEntry5  */ { 0x102F, 28, "NtGdiD3dDrawPrimitives2" },
    /* DdEntry6  */ { 0x1030,  4, "NtGdiDdGetDriverState" },
    /* DdEntry7  */ { 0x1031, 12, "NtGdiDdAddAttachedSurface" },
    /* DdEntry8  */ { 0x1032, 12, "NtGdiDdAlphaBlt" },
    /* DdEntry9  */ { 0x1033,  8, "NtGdiDdAttachSurface" },
    /* DdEntry10 */ { 0x1034,  8, "NtGdiDdBeginMoCompFrame" },
    /* DdEntry11 */ { 0x1035, 12, "NtGdiDdBlt" },
    /* DdEntry12 */ { 0x1036,  8, "NtGdiDdCanCreateSurface" },
    /* DdEntry13 */ { 0x1037,  8, "NtGdiDdCanCreateD3DBuffer" },
    /* DdEntry14 */ { 0x1038,  8, "NtGdiDdColorControl" },
    /* DdEntry15 */ { 0x1039,  4, "NtGdiDdCreateDirectDrawObject" },
    /* DdEntry16 */ { 0x103A, 32, "NtGdiDdCreateSurface" },
    /* DdEntry17 */ { 0x103B, 32, "NtGdiDdCreateD3DBuffer" },     /* Windows 2000's win32k serves
                                                                     0x103A and 0x103B with one
                                                                     routine: the two bodies were
                                                                     identical and the linker
                                                                     folded them */
    /* DdEntry18 */ { 0x103C,  8, "NtGdiDdCreateMoComp" },
    /* DdEntry19 */ { 0x103D, 24, "NtGdiDdCreateSurfaceObject" },
    /* DdEntry20 */ { 0x103E,  4, "NtGdiDdDeleteDirectDrawObject" },
    /* DdEntry21 */ { 0x103F,  4, "NtGdiDdDeleteSurfaceObject" },
    /* DdEntry22 */ { 0x1040,  8, "NtGdiDdDestroyMoComp" },
    /* DdEntry23 */ { 0x1041,  8, "NtGdiDdDestroySurface" },
    /* DdEntry24 */ { 0x1042,  4, "NtGdiDdDestroyD3DBuffer" },
    /* DdEntry25 */ { 0x1043,  8, "NtGdiDdEndMoCompFrame" },
    /* DdEntry26 */ { 0x1044, 20, "NtGdiDdFlip" },
    /* DdEntry27 */ { 0x1045,  8, "NtGdiDdFlipToGDISurface" },
    /* DdEntry28 */ { 0x1046,  8, "NtGdiDdGetAvailDriverMemory" },
    /* DdEntry29 */ { 0x1047,  8, "NtGdiDdGetBltStatus" },
    /* DdEntry30 */ { 0x1048,  8, "NtGdiDdGetDC" },
    /* DdEntry31 */ { 0x1049,  8, "NtGdiDdGetDriverInfo" },
    /* DdEntry32 */ { 0x104A, 12, "NtGdiDdGetDxHandle" },
    /* DdEntry33 */ { 0x104B,  8, "NtGdiDdGetFlipStatus" },
    /* DdEntry34 */ { 0x104C,  8, "NtGdiDdGetInternalMoCompInfo" },
    /* DdEntry35 */ { 0x104D,  8, "NtGdiDdGetMoCompBuffInfo" },
    /* DdEntry36 */ { 0x104E,  8, "NtGdiDdGetMoCompGuids" },
    /* DdEntry37 */ { 0x104F,  8, "NtGdiDdGetMoCompFormats" },
    /* DdEntry38 */ { 0x1050,  8, "NtGdiDdGetScanLine" },
    /* DdEntry39 */ { 0x1051, 12, "NtGdiDdLock" },
    /* DdEntry40 */ { 0x1052,  8, "NtGdiDdLockD3D" },
    /* DdEntry41 */ { 0x1053, 44, "NtGdiDdQueryDirectDrawObject" },
    /* DdEntry42 */ { 0x1054,  8, "NtGdiDdQueryMoCompStatus" },
    /* DdEntry43 */ { 0x1055,  8, "NtGdiDdReenableDirectDrawObject" },
    /* DdEntry44 */ { 0x1056,  4, "NtGdiDdReleaseDC" },
    /* DdEntry45 */ { 0x1057,  8, "NtGdiDdRenderMoComp" },
    /* DdEntry46 */ { 0x1058,  8, "NtGdiDdResetVisrgn" },
    /* DdEntry47 */ { 0x1059,  8, "NtGdiDdSetColorKey" },
    /* DdEntry48 */ { 0x105A,  8, "NtGdiDdSetExclusiveMode" },
    /* DdEntry49 */ { 0x105B, 12, "NtGdiDdSetGammaRamp" },
    /* DdEntry50 */ { 0x105C, 12, "NtGdiDdCreateSurfaceEx" },
    /* DdEntry51 */ { 0x105D, 12, "NtGdiDdSetOverlayPosition" },
    /* DdEntry52 */ { 0x105E,  8, "NtGdiDdUnattachSurface" },
    /* DdEntry53 */ { 0x105F,  8, "NtGdiDdUnlock" },
    /* DdEntry54 */ { 0x1060,  8, "NtGdiDdUnlockD3D" },
    /* DdEntry55 */ { 0x1061, 12, "NtGdiDdUpdateOverlay" },
    /* DdEntry56 */ { 0x1062,  8, "NtGdiDdWaitForVerticalBlank" },
};

/*---------------------------------------------------------------------------
  The gdi32 exports whose first system call fixes the numbering (check 2).
  The services are Windows 2000's; each GdiEntryN is the DirectDraw entry
  point Windows 2000's ddraw.dll imports by that name.
---------------------------------------------------------------------------*/
typedef struct _EXGDI_STUB_ANCHOR {
    const char *exportName;          /* a gdi32 export                                    */
    WORD        windows2000Number;   /* the service of the first stub it calls            */
    BYTE        argumentBytes;       /* that stub's "ret n"                               */
} EXGDI_STUB_ANCHOR;

static const EXGDI_STUB_ANCHOR kStubAnchors[] = {
    { "CreateRoundRectRgn",    0x1028, 24 },   /* NtGdiCreateRoundRectRgn: before the block    */
    { "GdiConvertEnhMetaFile", 0x1029, 24 },   /* NtGdiCreateServerMetaFile: before the block  */
    { "GdiEntry11",            0x1033,  8 },   /* DdAttachSurface: NtGdiDdAttachSurface         */
    { "GdiEntry1",             0x1039,  4 },   /* DdCreateDirectDrawObject                      */
    { "GdiEntry3",             0x103E,  4 },   /* DdDeleteDirectDrawObject                      */
    { "GdiEntry5",             0x103F,  4 },   /* DdDeleteSurfaceObject                         */
    { "GdiEntry7",             0x1048,  8 },   /* DdGetDC                                       */
    { "GdiEntry14",            0x104A, 12 },   /* DdGetDxHandle                                 */
    { "GdiEntry2",             0x1053, 44 },   /* DdQueryDirectDrawObject                       */
    { "GdiEntry10",            0x1055,  8 },   /* DdReenableDirectDrawObject                    */
    { "GdiEntry8",             0x1056,  4 },   /* DdReleaseDC                                   */
    { "GdiEntry6",             0x1058,  8 },   /* DdResetVisrgn                                 */
    { "GdiEntry15",            0x105B, 12 },   /* DdSetGammaRamp                                */
    { "GdiEntry12",            0x105E,  8 },   /* DdUnattachSurface                             */
    { "DeleteColorSpace",      0x1073,  4 },   /* NtGdiDeleteColorSpace: after the block        */
};
#define EXGDI_STUB_ANCHOR_COUNT (sizeof(kStubAnchors) / sizeof(kStubAnchors[0]))

/* How far into an anchor export its first system call is looked for. */
#define EXGDI_ANCHOR_SCAN_BYTES 128u

/*---------------------------------------------------------------------------
  Windows 2000's system-call stub, byte for byte:
      B8 nn nn nn nn     mov  eax, <service number>
      8D 54 24 04        lea  edx, [esp+4]
      CD 2E              int  2Eh
      C2 nn nn           ret  <argument bytes>
---------------------------------------------------------------------------*/
#define EXGDI_STUB_BYTES 14u

static DWORD ReadLittleEndian32(const BYTE *bytes)
{
    return (DWORD)bytes[0] | ((DWORD)bytes[1] << 8) | ((DWORD)bytes[2] << 16) | ((DWORD)bytes[3] << 24);
}

/* TRUE when `code` is a Windows 2000 system-call stub; its service number
   and argument bytes are returned. */
static BOOL IsWindows2000SystemCallStub(const BYTE *code, DWORD *serviceNumber, DWORD *argumentBytes)
{
    if (code[0] != 0xB8 ||
        code[5] != 0x8D || code[6] != 0x54 || code[7] != 0x24 || code[8] != 0x04 ||
        code[9] != 0xCD || code[10] != 0x2E || code[11] != 0xC2)
        return FALSE;
    *serviceNumber = ReadLittleEndian32(code + 1);
    *argumentBytes = (DWORD)code[12] | ((DWORD)code[13] << 8);
    return TRUE;
}

/*---------------------------------------------------------------------------
  gdi32's code, from its PE headers in memory: the executable sections.
---------------------------------------------------------------------------*/
#define EXGDI_MAX_CODE_RANGES     8u
#define EXGDI_SCN_CNT_CODE        0x00000020u
#define EXGDI_SCN_MEM_EXECUTE     0x20000000u
#define EXGDI_PE_SIGNATURE        0x00004550u     /* "PE\0\0" */
#define EXGDI_DOS_SIGNATURE       0x5A4Du         /* "MZ"     */

typedef struct _EXGDI_CODE_RANGE {
    const BYTE *start;
    DWORD       size;
} EXGDI_CODE_RANGE;

typedef struct _EXGDI_CODE_MAP {
    EXGDI_CODE_RANGE range[EXGDI_MAX_CODE_RANGES];
    DWORD            rangeCount;
} EXGDI_CODE_MAP;

static BOOL ReadCodeRanges(const BYTE *moduleBase, EXGDI_CODE_MAP *codeMap)
{
    const BYTE *ntHeaders, *sectionHeader;
    DWORD sectionCount, optionalHeaderSize, index;

    codeMap->rangeCount = 0;
    if ((moduleBase[0] | (moduleBase[1] << 8)) != EXGDI_DOS_SIGNATURE)
        return FALSE;
    ntHeaders = moduleBase + ReadLittleEndian32(moduleBase + 0x3C);      /* e_lfanew */
    if (ReadLittleEndian32(ntHeaders) != EXGDI_PE_SIGNATURE)
        return FALSE;
    sectionCount = (DWORD)ntHeaders[6] | ((DWORD)ntHeaders[7] << 8);            /* NumberOfSections     */
    optionalHeaderSize = (DWORD)ntHeaders[20] | ((DWORD)ntHeaders[21] << 8);    /* SizeOfOptionalHeader */
    sectionHeader = ntHeaders + 4 + 20 + optionalHeaderSize;                    /* IMAGE_SECTION_HEADER */
    for (index = 0; index < sectionCount; index++, sectionHeader += 40) {
        DWORD virtualSize = ReadLittleEndian32(sectionHeader + 8);
        DWORD virtualAddress = ReadLittleEndian32(sectionHeader + 12);
        DWORD characteristics = ReadLittleEndian32(sectionHeader + 36);
        if ((characteristics & (EXGDI_SCN_CNT_CODE | EXGDI_SCN_MEM_EXECUTE)) == 0 || virtualSize == 0)
            continue;
        if (codeMap->rangeCount == EXGDI_MAX_CODE_RANGES)
            return FALSE;
        codeMap->range[codeMap->rangeCount].start = moduleBase + virtualAddress;
        codeMap->range[codeMap->rangeCount].size = virtualSize;
        codeMap->rangeCount++;
    }
    return codeMap->rangeCount != 0;
}

/* How many bytes of code follow `address` in its code range (0 when the
   address is not in gdi32's code). */
static DWORD CodeBytesFrom(const EXGDI_CODE_MAP *codeMap, const BYTE *address)
{
    DWORD index;
    for (index = 0; index < codeMap->rangeCount; index++) {
        const BYTE *start = codeMap->range[index].start;
        if (address >= start && (DWORD)(address - start) < codeMap->range[index].size)
            return codeMap->range[index].size - (DWORD)(address - start);
    }
    return 0;
}

/* TRUE when [address, address + length) lies inside one code range. */
static BOOL IsInsideCode(const EXGDI_CODE_MAP *codeMap, const BYTE *address, DWORD length)
{
    return length != 0 && CodeBytesFrom(codeMap, address) >= length;
}

/*---------------------------------------------------------------------------
  Check 2: the first system-call stub an anchor export reaches (by a near
  call or jump, E8 / E9 rel32, in its first bytes) is the expected one.
---------------------------------------------------------------------------*/
static BOOL AnchorReachesExpectedService(HMODULE gdi32, const EXGDI_CODE_MAP *codeMap,
                                         const EXGDI_STUB_ANCHOR *anchor)
{
    const BYTE *function = (const BYTE *)GetProcAddress(gdi32, anchor->exportName);
    DWORD scanBytes, offset;

    if (function == NULL)
        return FALSE;
    scanBytes = CodeBytesFrom(codeMap, function);          /* never read past gdi32's code */
    if (scanBytes > EXGDI_ANCHOR_SCAN_BYTES)
        scanBytes = EXGDI_ANCHOR_SCAN_BYTES;
    for (offset = 0; offset + 5 <= scanBytes; offset++) {
        const BYTE *target;
        DWORD serviceNumber, argumentBytes;
        if (function[offset] != 0xE8 && function[offset] != 0xE9)
            continue;
        target = function + offset + 5 + (LONG)ReadLittleEndian32(function + offset + 1);
        if (!IsInsideCode(codeMap, target, EXGDI_STUB_BYTES) ||
            !IsWindows2000SystemCallStub(target, &serviceNumber, &argumentBytes))
            continue;
        return serviceNumber == anchor->windows2000Number && argumentBytes == anchor->argumentBytes;
    }
    return FALSE;                                   /* no system call where one must be */
}

/*---------------------------------------------------------------------------
  Where each DdEntry goes: Windows 2000 gdi32's stub of its service once the
  check passed, otherwise the "failed" answer of its argument size. The naked
  entries below read this table; an entry still NULL has not been published.
  Each entry is written once, with its final value, by the one thread that
  publishes the table (an aligned 32-bit store: a reader sees NULL or that
  value, never a part of it).
---------------------------------------------------------------------------*/
__attribute__((used)) void *g_ddEntryTargets[EXGDI_DD_ENTRY_COUNT];

#define EXGDI_TABLE_NOT_PUBLISHED 0
#define EXGDI_TABLE_PUBLISHING    1             /* claimed by the thread writing it */
#define EXGDI_TABLE_PUBLISHED     2
static LONG volatile g_ddEntryTableState = EXGDI_TABLE_NOT_PUBLISHED;

/* Why the check refused gdi32, for the debugger line: two texts, joined. */
typedef struct _EXGDI_CHECK_FAILURE {
    const char *what;
    const char *name;
} EXGDI_CHECK_FAILURE;

/* The kernel's "failed" answer for a call that must not reach the kernel:
   0 in EAX and the caller's arguments popped, as the stub would. One per
   argument size the 56 services use. */
__attribute__((naked)) static void DdEntryUnavailable4(void)  { __asm__ __volatile__("xorl %eax, %eax\n\tret $4"); }
__attribute__((naked)) static void DdEntryUnavailable8(void)  { __asm__ __volatile__("xorl %eax, %eax\n\tret $8"); }
__attribute__((naked)) static void DdEntryUnavailable12(void) { __asm__ __volatile__("xorl %eax, %eax\n\tret $12"); }
__attribute__((naked)) static void DdEntryUnavailable16(void) { __asm__ __volatile__("xorl %eax, %eax\n\tret $16"); }
__attribute__((naked)) static void DdEntryUnavailable20(void) { __asm__ __volatile__("xorl %eax, %eax\n\tret $20"); }
__attribute__((naked)) static void DdEntryUnavailable24(void) { __asm__ __volatile__("xorl %eax, %eax\n\tret $24"); }
__attribute__((naked)) static void DdEntryUnavailable28(void) { __asm__ __volatile__("xorl %eax, %eax\n\tret $28"); }
__attribute__((naked)) static void DdEntryUnavailable32(void) { __asm__ __volatile__("xorl %eax, %eax\n\tret $32"); }
__attribute__((naked)) static void DdEntryUnavailable44(void) { __asm__ __volatile__("xorl %eax, %eax\n\tret $44"); }

static void *UnavailableAnswerFor(DWORD argumentBytes)
{
    switch (argumentBytes) {
    case 4:  return (void *)DdEntryUnavailable4;
    case 8:  return (void *)DdEntryUnavailable8;
    case 12: return (void *)DdEntryUnavailable12;
    case 16: return (void *)DdEntryUnavailable16;
    case 20: return (void *)DdEntryUnavailable20;
    case 24: return (void *)DdEntryUnavailable24;
    case 28: return (void *)DdEntryUnavailable28;
    case 32: return (void *)DdEntryUnavailable32;
    default: return (void *)DdEntryUnavailable44;  /* 44, NtGdiDdQueryDirectDrawObject: the only other size */
    }
}

/* The debugger line naming why the DdEntry functions are not passed on. */
static void ReportCheckFailure(const char *what, const char *name)
{
    char line[160];
    const char *prefix = "ExGdi: DdEntry1..56 stay unavailable -- ";
    DWORD length = 0;
    const char *part;
    for (part = prefix; *part && length < sizeof(line) - 3; part++) line[length++] = *part;
    for (part = what; *part && length < sizeof(line) - 3; part++) line[length++] = *part;
    for (part = name; *part && length < sizeof(line) - 3; part++) line[length++] = *part;
    line[length++] = '\r';
    line[length++] = '\n';
    line[length] = 0;
    OutputDebugStringA(line);
}

/* Checks 1 and 2, then fills `targets`: TRUE when the stubs are used;
   FALSE, with the reason in *failure, when every entry gets the "failed"
   answer. Reads gdi32's code and nothing else: every thread that runs it in
   a process finds the same targets. */
static BOOL ResolveTargets(void *targets[EXGDI_DD_ENTRY_COUNT], EXGDI_CHECK_FAILURE *failure)
{
    static const WCHAR kGdi32[] = { 'g','d','i','3','2','.','d','l','l', 0 };
    const BYTE *stubOfService[EXGDI_DD_LAST_SERVICE - EXGDI_DD_FIRST_SERVICE + 1];
    EXGDI_CODE_MAP codeMap;
    HMODULE gdi32 = GetModuleHandleW(kGdi32);
    DWORD index, range;

    for (index = 0; index < EXGDI_DD_ENTRY_COUNT; index++)
        targets[index] = UnavailableAnswerFor(kDdEntryServices[index].argumentBytes);
    if (gdi32 == NULL || !ReadCodeRanges((const BYTE *)gdi32, &codeMap)) {
        failure->what = "gdi32.dll's code cannot be read";
        failure->name = "";
        return FALSE;
    }

    /* Check 1: every stub of the block, with its argument bytes. */
    for (index = 0; index < EXGDI_DD_LAST_SERVICE - EXGDI_DD_FIRST_SERVICE + 1; index++)
        stubOfService[index] = NULL;
    for (range = 0; range < codeMap.rangeCount; range++) {
        const BYTE *code = codeMap.range[range].start;
        DWORD size = codeMap.range[range].size, offset;
        for (offset = 0; offset + EXGDI_STUB_BYTES <= size; offset++) {
            DWORD serviceNumber, argumentBytes;
            if (code[offset] != 0xB8 || !IsWindows2000SystemCallStub(code + offset, &serviceNumber, &argumentBytes))
                continue;
            if (serviceNumber >= EXGDI_DD_FIRST_SERVICE && serviceNumber <= EXGDI_DD_LAST_SERVICE &&
                stubOfService[serviceNumber - EXGDI_DD_FIRST_SERVICE] == NULL)
                stubOfService[serviceNumber - EXGDI_DD_FIRST_SERVICE] = code + offset;
        }
    }
    for (index = 0; index < EXGDI_DD_ENTRY_COUNT; index++) {
        const EXGDI_DD_SERVICE *service = &kDdEntryServices[index];
        const BYTE *stub = stubOfService[service->windows2000Number - EXGDI_DD_FIRST_SERVICE];
        DWORD serviceNumber, argumentBytes;
        if (stub == NULL || !IsWindows2000SystemCallStub(stub, &serviceNumber, &argumentBytes) ||
            argumentBytes != service->argumentBytes) {
            failure->what = "gdi32.dll has no system call of the expected size for ";
            failure->name = service->serviceName;
            return FALSE;
        }
    }

    /* Check 2: the numbering, pinned inside and on both sides of the block. */
    for (index = 0; index < EXGDI_STUB_ANCHOR_COUNT; index++)
        if (!AnchorReachesExpectedService(gdi32, &codeMap, &kStubAnchors[index])) {
            failure->what = "gdi32.dll numbers its system calls differently, at ";
            failure->name = kStubAnchors[index].exportName;
            return FALSE;
        }

    for (index = 0; index < EXGDI_DD_ENTRY_COUNT; index++)
        targets[index] = (void *)stubOfService[kDdEntryServices[index].windows2000Number - EXGDI_DD_FIRST_SERVICE];
    return TRUE;
}

/* Called by a DdEntry whose target is not published yet (the first calls in
   the process): returns where DdEntry<entryNumber> goes.

   The check reads only gdi32's code, so every thread that runs it finds the
   same targets. A thread that finds the table unpublished therefore runs the
   check itself and uses its own answer; the first one to claim the table
   publishes that answer (and, when the check failed, writes the reason to the
   debugger -- once per process). No thread ever waits for another: a waiting
   thread of higher priority could keep a preempted publisher of lower
   priority from running on a single processor. */
__attribute__((used)) void *__cdecl ExGdiDdEntryTarget(DWORD entryNumber)
{
    void               *targets[EXGDI_DD_ENTRY_COUNT];
    EXGDI_CHECK_FAILURE failure;
    BOOL                stubsUsed;
    DWORD               index;

    if (g_ddEntryTableState == EXGDI_TABLE_PUBLISHED) {
        /* published since this thread read its entry; the table was complete
           before the state said so (InterlockedExchange is a full barrier) */
        __asm__ __volatile__("" : : : "memory");
        return g_ddEntryTargets[entryNumber - 1];
    }

    failure.what = failure.name = "";
    stubsUsed = ResolveTargets(targets, &failure);
    if (InterlockedCompareExchange(&g_ddEntryTableState, EXGDI_TABLE_PUBLISHING,
                                   EXGDI_TABLE_NOT_PUBLISHED) == EXGDI_TABLE_NOT_PUBLISHED) {
        if (!stubsUsed) ReportCheckFailure(failure.what, failure.name);
        for (index = 0; index < EXGDI_DD_ENTRY_COUNT; index++)
            g_ddEntryTargets[index] = targets[index];
        InterlockedExchange(&g_ddEntryTableState, EXGDI_TABLE_PUBLISHED);
    }
    return targets[entryNumber - 1];
}

/*---------------------------------------------------------------------------
  DdEntry1 .. DdEntry56. Each leaves the stack exactly as its caller built it
  -- return address on top, the arguments above it -- and jumps to its
  target, which returns to the caller itself (the stub's "ret n"). EAX, ECX
  and EDX may change, as across any stdcall function; the first call of the
  process goes through ExGdiDdEntryTarget, which preserves EBX, ESI, EDI and
  EBP like any C function.
---------------------------------------------------------------------------*/
#define EXGDI_DD_ENTRY(entryNumber)                                                   \
    __attribute__((naked)) void ExGdiDdEntry##entryNumber(void)                       \
    {                                                                                 \
        __asm__ __volatile__(                                                         \
            "movl _g_ddEntryTargets + 4 * (" #entryNumber " - 1), %eax\n\t"           \
            "testl %eax, %eax\n\t"                                                    \
            "jz 1f\n\t"                                                               \
            "jmp *%eax\n"                                                             \
            "1:\n\t"                                                                  \
            "pushl $" #entryNumber "\n\t"                                             \
            "call _ExGdiDdEntryTarget\n\t"                                            \
            "addl $4, %esp\n\t"                                                       \
            "jmp *%eax");                                                             \
    }

EXGDI_DD_ENTRY(1)  EXGDI_DD_ENTRY(2)  EXGDI_DD_ENTRY(3)  EXGDI_DD_ENTRY(4)
EXGDI_DD_ENTRY(5)  EXGDI_DD_ENTRY(6)  EXGDI_DD_ENTRY(7)  EXGDI_DD_ENTRY(8)
EXGDI_DD_ENTRY(9)  EXGDI_DD_ENTRY(10) EXGDI_DD_ENTRY(11) EXGDI_DD_ENTRY(12)
EXGDI_DD_ENTRY(13) EXGDI_DD_ENTRY(14) EXGDI_DD_ENTRY(15) EXGDI_DD_ENTRY(16)
EXGDI_DD_ENTRY(17) EXGDI_DD_ENTRY(18) EXGDI_DD_ENTRY(19) EXGDI_DD_ENTRY(20)
EXGDI_DD_ENTRY(21) EXGDI_DD_ENTRY(22) EXGDI_DD_ENTRY(23) EXGDI_DD_ENTRY(24)
EXGDI_DD_ENTRY(25) EXGDI_DD_ENTRY(26) EXGDI_DD_ENTRY(27) EXGDI_DD_ENTRY(28)
EXGDI_DD_ENTRY(29) EXGDI_DD_ENTRY(30) EXGDI_DD_ENTRY(31) EXGDI_DD_ENTRY(32)
EXGDI_DD_ENTRY(33) EXGDI_DD_ENTRY(34) EXGDI_DD_ENTRY(35) EXGDI_DD_ENTRY(36)
EXGDI_DD_ENTRY(37) EXGDI_DD_ENTRY(38) EXGDI_DD_ENTRY(39) EXGDI_DD_ENTRY(40)
EXGDI_DD_ENTRY(41) EXGDI_DD_ENTRY(42) EXGDI_DD_ENTRY(43) EXGDI_DD_ENTRY(44)
EXGDI_DD_ENTRY(45) EXGDI_DD_ENTRY(46) EXGDI_DD_ENTRY(47) EXGDI_DD_ENTRY(48)
EXGDI_DD_ENTRY(49) EXGDI_DD_ENTRY(50) EXGDI_DD_ENTRY(51) EXGDI_DD_ENTRY(52)
EXGDI_DD_ENTRY(53) EXGDI_DD_ENTRY(54) EXGDI_DD_ENTRY(55) EXGDI_DD_ENTRY(56)
