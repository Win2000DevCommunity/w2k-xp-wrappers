/*===========================================================================
  exsetup_infview.c -- setupapi reads a driver's INF with the models section that is
                       meant for this Windows.

  WHAT HAPPENS
  ------------
  exsetup_infmodels.h tells why Windows 2000 finds no driver in most INFs written
  since Windows XP, and how Windows XP chooses the section. Here the choice reaches
  setupapi: every INF, as text and compiled (.PNF), comes to it through one call of
  MapViewOfFile. ExSetup takes that one import of setupapi's in this process's memory
  (ExCoreRedirectImport), and a view in which a manufacturer's line has to name
  another section becomes a private one (FILE_MAP_COPY), with that name put in. The
  file is not touched, and who checks its signature reads the file.

  A compiled INF may come from before ExWrapper was installed, or from a program
  without ExSetup: it is put right each time it is read, like the text.

  WHO GETS EXSETUP
  ----------------
  Only the search for drivers reads [Manufacturer], and it lies behind a few of
  setupapi's functions: SetupDiBuildDriverInfoList, which makes every list of
  drivers, and the four that come to one by themselves (SetupDiCallClassInstaller's
  default handlers, SetupDiSelectDevice, SetupDiSelectOEMDrv and the wizard's page to
  choose a device). The augmented setupapi leads these five to ExSetup, which is
  loaded with them and passes each call on to Windows 2000's own function. Programs
  that install no driver go without it.
===========================================================================*/
#include "exsetup_private.h"
#include "exsetup_infmodels.h"

#define EXS_FILE_MAP_COPY                   0x0001u
#define EXS_FILE_MAP_READ                   0x0004u
#define EXS_CP_ACP                          0u
#define EXS_LEAD_BYTE_RANGES                6u
#define EXS_BYTE_ORDER_MARK                 0xFEFFu

typedef struct _EXS_CODE_PAGE_INFORMATION {         /* CPINFO (winnls.h) */
    UINT MaxCharSize;
    BYTE DefaultChar[2];
    BYTE LeadByte[2 * EXS_LEAD_BYTE_RANGES];        /* first and last of each range, then zeros */
} EXS_CODE_PAGE_INFORMATION;

__declspec(dllimport) PVOID WINAPI MapViewOfFile(HANDLE section, DWORD access, DWORD offsetHigh, DWORD offsetLow,
                                                 SIZE_T byteCount);
__declspec(dllimport) BOOL  WINAPI UnmapViewOfFile(const VOID *view);
__declspec(dllimport) BOOL  WINAPI GetCPInfo(UINT codePage, EXS_CODE_PAGE_INFORMATION *information);
__declspec(dllimport) BOOL  WINAPI IsTextUnicode(const VOID *text, int byteCount, int *tests);

/*---------------------------------------------------------------------------
  The systems drivers are looked for: this Windows 2000 first, then Windows XP.
---------------------------------------------------------------------------*/
/* KUSER_SHARED_DATA: what the kernel says of the running system, the same in a process
   that is shown another version. */
#define EXS_SHARED_PRODUCT_TYPE     (*(const volatile ULONG *)0x7FFE0264u)
#define EXS_SHARED_MAJOR_VERSION    (*(const volatile ULONG *)0x7FFE026Cu)
#define EXS_SHARED_MINOR_VERSION    (*(const volatile ULONG *)0x7FFE0270u)
#define EXS_SHARED_SUITE_MASK       (*(const volatile ULONG *)0x7FFE02D0u)

/* Windows XP Professional, the only kind of Windows XP drivers are written for: a server
   of this version never was. */
#define EXS_VER_NT_WORKSTATION      1u
#define EXS_VER_SUITE_SINGLEUSERTS  0x0100u

static void DescribeSystems(EXS_DRIVER_SYSTEM *systems)
{
    systems[0].MajorVersion = EXS_SHARED_MAJOR_VERSION;
    systems[0].MinorVersion = EXS_SHARED_MINOR_VERSION;
    systems[0].ProductType = EXS_SHARED_PRODUCT_TYPE;
    systems[0].SuiteMask = EXS_SHARED_SUITE_MASK;
    systems[1].MajorVersion = 5;
    systems[1].MinorVersion = 1;
    systems[1].ProductType = EXS_VER_NT_WORKSTATION;
    systems[1].SuiteMask = EXS_VER_SUITE_SINGLEUSERTS;
}

/*---------------------------------------------------------------------------
  What a view holds.
---------------------------------------------------------------------------*/
/* The first bytes of two-byte characters in the system's ANSI code page (Japanese, Chinese
   and Korean Windows), a flag for each byte; NULL: it has none. */
static BYTE        g_leadByteFlags[256];
static const BYTE *g_leadBytes;

static void LearnLeadBytes(void)
{
    EXS_CODE_PAGE_INFORMATION codePage;
    ULONG range, byte;

    if (!GetCPInfo(EXS_CP_ACP, &codePage) || codePage.MaxCharSize < 2) return;
    for (range = 0; range < EXS_LEAD_BYTE_RANGES && codePage.LeadByte[2 * range] != 0; range++)
        for (byte = codePage.LeadByte[2 * range]; byte <= codePage.LeadByte[2 * range + 1]; byte++)
            g_leadByteFlags[byte] = 1;
    g_leadBytes = g_leadByteFlags;
}

/* setupapi maps programs and cabinets too, to look at them: an ANSI text has no NUL among
   its first characters. */
#define EXS_CHARACTERS_LOOKED_AT    256u
static BOOL LooksLikeAnsiText(const BYTE *bytes, DWORD byteCount)
{
    DWORD i;
    for (i = 0; i < byteCount && i < EXS_CHARACTERS_LOOKED_AT; i++) if (bytes[i] == 0) return FALSE;
    return TRUE;
}

/* One look at a view, for ExCoreGuardedCall: a file on a disc or in the network can fail
   while it is read. */
typedef struct _EXS_VIEW {
    BYTE *Bytes;
    DWORD ByteCount;
    BOOL  Apply;                    /* put the names in; else only see whether that is needed */
    BOOL  IsNeeded;
} EXS_VIEW;

static void __cdecl ChooseModels(void *argument)
{
    EXS_VIEW          *view = (EXS_VIEW *)argument;
    EXS_DRIVER_SYSTEM  described[2];
    EXS_DRIVER_SYSTEMS systems;
    EXS_TEXT_ENCODING  encoding;
    DWORD              markBytes = 0;

    DescribeSystems(described);
    systems.Systems = described;
    systems.Count = sizeof(described) / sizeof(described[0]);
    if (ExsIsCompiledInf(view->Bytes, view->ByteCount)) {
        view->IsNeeded = ExsChooseModelsInCompiledInf(view->Bytes, view->ByteCount, &systems, view->Apply);
        return;
    }
    /* A text is Unicode by its byte order mark or its looks, as setupapi decides it. */
    if (view->ByteCount >= sizeof(WCHAR) && *(const WCHAR *)view->Bytes == EXS_BYTE_ORDER_MARK) markBytes = sizeof(WCHAR);
    encoding.IsUnicode = markBytes != 0 || IsTextUnicode(view->Bytes, (int)view->ByteCount, NULL);
    encoding.LeadBytes = g_leadBytes;
    if (!encoding.IsUnicode && !LooksLikeAnsiText(view->Bytes, view->ByteCount)) return;
    view->IsNeeded = ExsChooseModelsInText(view->Bytes + markBytes, view->ByteCount - markBytes, &encoding, &systems, view->Apply);
}

static BOOL AreOtherModelsNeeded(PVOID bytes, SIZE_T byteCount, BOOL apply)
{
    EXS_VIEW view;

    view.Bytes = (BYTE *)bytes;
    view.ByteCount = (DWORD)byteCount;
    view.Apply = apply;
    view.IsNeeded = FALSE;
    return ExCoreGuardedCall(ChooseModels, &view) == 0 && view.IsNeeded;
}

/*---------------------------------------------------------------------------
  setupapi's import.
---------------------------------------------------------------------------*/
typedef PVOID (WINAPI *EXS_MAP_VIEW_OF_FILE)(HANDLE section, DWORD access, DWORD offsetHigh, DWORD offsetLow, SIZE_T byteCount);
static EXS_MAP_VIEW_OF_FILE g_mapViewOfFile = MapViewOfFile;    /* what setupapi's import led to */

/* setupapi gives the size of the file, and asks for all of it. */
static PVOID WINAPI MapInfView(HANDLE section, DWORD access, DWORD offsetHigh, DWORD offsetLow, SIZE_T byteCount)
{
    PVOID view = g_mapViewOfFile(section, access, offsetHigh, offsetLow, byteCount), copy;

    if (view == NULL || access != EXS_FILE_MAP_READ || offsetHigh != 0 || offsetLow != 0 || byteCount == 0 ||
        !AreOtherModelsNeeded(view, byteCount, FALSE)) return view;
    copy = g_mapViewOfFile(section, EXS_FILE_MAP_COPY, 0, 0, byteCount);
    if (copy == NULL) return view;
    if (!AreOtherModelsNeeded(copy, byteCount, TRUE)) {
        UnmapViewOfFile(copy);
        return view;
    }
    UnmapViewOfFile(view);
    return copy;
}

/* At ExSetup's start; the loader has setupapi's imports in place by then, since ExSetup
   imports setupapi itself. */
VOID ExSetupReadInfsForThisWindows(void)
{
    LearnLeadBytes();
    ExCoreRedirectImport(GetModuleHandleW(L"setupapi.dll"), "KERNEL32.dll", "MapViewOfFile", (PVOID)MapInfView,
                         (PVOID *)&g_mapViewOfFile);
}

/*---------------------------------------------------------------------------
  The functions ExSetup is loaded for.
---------------------------------------------------------------------------*/
/* Windows 2000's function behind one of them; the last error is set when there is none. */
static FARPROC OriginalOf(FARPROC volatile *cache, ULONG aliasOrdinal, PCSTR name, FARPROC ownEntry)
{
    FARPROC original = ExSetupOriginalRoutine(cache, aliasOrdinal, name, ownEntry);
    if (original == NULL) SetLastError(EXS_ERROR_PROC_NOT_FOUND);
    return original;
}

BOOL WINAPI ExSetupSetupDiBuildDriverInfoList(HANDLE deviceInfoSet, PVOID deviceInfoData, DWORD driverType)
{
    static FARPROC volatile original;
    BOOL (WINAPI *build)(HANDLE, PVOID, DWORD) = (BOOL (WINAPI *)(HANDLE, PVOID, DWORD))OriginalOf(
        &original, EXSETUP_ORIGINAL_BUILD_DRIVER_INFO_LIST, "SetupDiBuildDriverInfoList",
        (FARPROC)ExSetupSetupDiBuildDriverInfoList);
    return build != NULL && build(deviceInfoSet, deviceInfoData, driverType);
}

BOOL WINAPI ExSetupSetupDiCallClassInstaller(DWORD installFunction, HANDLE deviceInfoSet, PVOID deviceInfoData)
{
    static FARPROC volatile original;
    BOOL (WINAPI *call)(DWORD, HANDLE, PVOID) = (BOOL (WINAPI *)(DWORD, HANDLE, PVOID))OriginalOf(
        &original, EXSETUP_ORIGINAL_CALL_CLASS_INSTALLER, "SetupDiCallClassInstaller",
        (FARPROC)ExSetupSetupDiCallClassInstaller);
    return call != NULL && call(installFunction, deviceInfoSet, deviceInfoData);
}

BOOL WINAPI ExSetupSetupDiSelectDevice(HANDLE deviceInfoSet, PVOID deviceInfoData)
{
    static FARPROC volatile original;
    BOOL (WINAPI *select)(HANDLE, PVOID) = (BOOL (WINAPI *)(HANDLE, PVOID))OriginalOf(
        &original, EXSETUP_ORIGINAL_SELECT_DEVICE, "SetupDiSelectDevice", (FARPROC)ExSetupSetupDiSelectDevice);
    return select != NULL && select(deviceInfoSet, deviceInfoData);
}

BOOL WINAPI ExSetupSetupDiSelectOEMDrv(HANDLE parentWindow, HANDLE deviceInfoSet, PVOID deviceInfoData)
{
    static FARPROC volatile original;
    BOOL (WINAPI *select)(HANDLE, HANDLE, PVOID) = (BOOL (WINAPI *)(HANDLE, HANDLE, PVOID))OriginalOf(
        &original, EXSETUP_ORIGINAL_SELECT_OEM_DRIVER, "SetupDiSelectOEMDrv", (FARPROC)ExSetupSetupDiSelectOEMDrv);
    return select != NULL && select(parentWindow, deviceInfoSet, deviceInfoData);
}

HANDLE WINAPI ExSetupSetupDiGetWizardPage(HANDLE deviceInfoSet, PVOID deviceInfoData, PVOID wizardData, DWORD pageType,
                                          DWORD flags)
{
    static FARPROC volatile original;
    HANDLE (WINAPI *getPage)(HANDLE, PVOID, PVOID, DWORD, DWORD) = (HANDLE (WINAPI *)(HANDLE, PVOID, PVOID, DWORD, DWORD))OriginalOf(
        &original, EXSETUP_ORIGINAL_GET_WIZARD_PAGE, "SetupDiGetWizardPage", (FARPROC)ExSetupSetupDiGetWizardPage);
    return getPage != NULL ? getPage(deviceInfoSet, deviceInfoData, wizardData, pageType, flags) : NULL;
}
