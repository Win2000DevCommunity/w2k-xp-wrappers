/*===========================================================================
  xphidpresencetest.c -- XPHIDT.EXE: on-target test of Windows XP's
                         HidNotifyPresence, DllInitialize and DllUnload of
                         hidclass.sys on Windows 2000
                         (modules/exntos/exntos_hidclass.c), and, for the
                         reference answers, on Windows XP SP3.

  WHY
  ---
  A HID minidriver built for Windows XP may say that its device is absent and
  present again while the device stays plugged in (a cordless receiver). Its
  collections -- what programs open -- then leave the system and come back as
  if the device had been unplugged, with handles possibly still open to the
  old ones. Windows 2000's hidclass.sys never had more than one set of
  collections; ExNtos.sys gives it Windows XP's behaviour, and this program
  checks that both systems answer alike.

  WHAT
  ----
  XPHIDP.SYS (test/xphidpresencetest_driver.c, built for Windows XP, next to
  this program) is copied into the system's drivers folder and becomes the
  service "XpHidPresence" of a root-enumerated device of class HIDClass, a
  virtual HID device with two collections. The checks, in this order:

    basic        the two collections appear, with the identity, the report
                 lengths and the input, output and feature reports of the
                 driver;
    absence      HidNotifyPresence(FALSE): both collections' interfaces go,
                 their device objects are deleted; a second FALSE changes
                 nothing; TRUE brings them back under the same names, working;
    handles      a read that waits when the device goes is completed with
                 Windows XP's error, every request on the stale handle fails
                 with Windows XP's error; the collections come back, start and
                 work while the stale handles are still open; several
                 generations of handles, closed out of order; the device
                 objects go with the last handle;
    unloading    the device disabled: the minidriver leaves memory, and with
                 it hidclass.sys when no other HID device uses it (as on
                 Windows XP); enabled: both are back and work;
    variants     a device with one collection; an AddDevice that fails
                 (problem code 31, Windows XP's); a polled device, whose
                 reads are answered at once and after a while;
    start absent a device whose minidriver reports it absent before it starts;
    toggling     the presence changed many times without waiting: the last
                 word counts;
    late close   stale handles closed when the device is back;
    removal      the device disabled while absent with stale handles open,
                 which are closed before it is enabled again, or after;
    stress       (XPHIDT.EXE <seconds>) threads that open, read, write, set
                 features, cancel and close while another changes the
                 presence at random, for each kind of device; afterwards the
                 device works, no device object and no pool is left over.

  Windows XP's hidclass.sys has flaws the test must live with. When the last
  handle to a collection that went is closed while the device is present
  again, it keeps the collection's device object for ever (at REMOVE_DEVICE
  it asks whether the device is present, not whether this is still its
  collection); so it does with one device object when such a handle outlives
  the device itself, and with a new set of collections each time Plug and
  Play asks for the children of a device that is absent. The driver then
  never leaves memory either. ExNtos.sys deletes the device objects in every
  case; the last groups, from "start absent" on, where this happens on
  Windows XP, count device objects only on Windows 2000.

  Usage: XPHIDT.EXE [group] [seconds], see kGroups below. At the end the
  device, the service and the file are removed. One "XPHIDT:
  PASS|FAIL|INFO <check> <value>" line per check (console and COM1) and
  "XPHIDT: RESULT pass=<n> fail=<m>"; the exit code is the number of failures.
===========================================================================*/
#include "excore.h"
#include "xphidpresencetest.h"

/*---------------------------------------------------------------------------
  Windows' declarations.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, LPVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI GetOverlappedResult(HANDLE, PVOID, PDWORD, BOOL);
__declspec(dllimport) BOOL    WINAPI CancelIo(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) BOOL    WINAPI CopyFileW(LPCWSTR, LPCWSTR, BOOL);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetFileAttributesW(LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, DWORD, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateServiceW(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
                                                    LPCWSTR, PDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteService(HANDLE);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *,
                                                     PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

#define STD_OUTPUT_HANDLE_              ((DWORD)-11)
#define GENERIC_READ_                   0x80000000UL
#define GENERIC_WRITE_                  0x40000000UL
#define FILE_SHARE_ALL_                 3UL
#define OPEN_EXISTING_                  3UL
#define FILE_FLAG_OVERLAPPED_           0x40000000UL
#define FILE_ATTRIBUTE_NORMAL_          0x00000080UL
#define WAIT_OBJECT_0_                  0UL
#define SC_MANAGER_ALL_ACCESS_          0x000F003FUL
#define SERVICE_ALL_ACCESS_             0x000F01FFUL
#define SERVICE_KERNEL_DRIVER_          0x00000001UL
#define SERVICE_DEMAND_START_           0x00000003UL
#define SERVICE_ERROR_NORMAL_           0x00000001UL
#define ERROR_SERVICE_EXISTS_           1073UL
#define ERROR_IO_PENDING_               997UL
#define ERROR_OPERATION_ABORTED_        995UL
#define ERROR_DEVICE_NOT_CONNECTED_     1167UL
#define HKEY_LOCAL_MACHINE_             ((HANDLE)(ULONG_PTR)0x80000002UL)
#define KEY_ALL_ACCESS_                 0x000F003FUL
#define REG_DWORD_                      4UL
#define MOVEFILE_DELAY_UNTIL_REBOOT_    0x00000004UL

typedef struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE Event; } TEST_OVERLAPPED;

/* setupapi.h, cfgmgr32.h */
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
typedef struct { DWORD Size; TEST_GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } TEST_DEVINFO_DATA;
typedef struct { DWORD Size; TEST_GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } TEST_INTERFACE_DATA;
typedef struct { DWORD Size; WCHAR DevicePath[1]; } TEST_INTERFACE_DETAIL;
typedef struct { DWORD Size, InstallFunction; DWORD StateChange, Scope, HardwareProfile; } TEST_PROPERTY_CHANGE;
__declspec(dllimport) HANDLE  WINAPI SetupDiCreateDeviceInfoList(const TEST_GUID *, HANDLE);
__declspec(dllimport) BOOL    WINAPI SetupDiCreateDeviceInfoW(HANDLE, LPCWSTR, const TEST_GUID *, LPCWSTR, HANDLE, DWORD,
                                                              TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, const BYTE *,
                                                                       DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, PDWORD,
                                                                       BYTE *, DWORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiCallClassInstaller(DWORD, HANDLE, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetClassInstallParamsW(HANDLE, TEST_DEVINFO_DATA *, PVOID, DWORD);
__declspec(dllimport) HANDLE  WINAPI SetupDiGetClassDevsW(const TEST_GUID *, LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInfo(HANDLE, DWORD, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInterfaces(HANDLE, TEST_DEVINFO_DATA *, const TEST_GUID *, DWORD,
                                                                 TEST_INTERFACE_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceInterfaceDetailW(HANDLE, TEST_INTERFACE_DATA *, PVOID, DWORD,
                                                                      PDWORD, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiDestroyDeviceInfoList(HANDLE);
__declspec(dllimport) DWORD   WINAPI CM_Get_DevNode_Status(PDWORD, PDWORD, DWORD, DWORD);
__declspec(dllimport) DWORD   WINAPI CM_Setup_DevNode(DWORD, DWORD);

#define DICD_GENERATE_ID_               0x00000001UL
#define DIGCF_PRESENT_                  0x00000002UL
#define DIGCF_ALLCLASSES_               0x00000004UL
#define DIGCF_DEVICEINTERFACE_          0x00000010UL
#define SPDRP_HARDWAREID_               0x00000001UL
#define SPDRP_SERVICE_                  0x00000004UL
#define SPDRP_CONFIGFLAGS_              0x0000000AUL
#define DIF_REMOVE_                     0x00000005UL
#define DIF_PROPERTYCHANGE_             0x00000012UL
#define DIF_REGISTERDEVICE_             0x00000019UL
#define DICS_ENABLE_                    1UL
#define DICS_DISABLE_                   2UL
#define DICS_FLAG_GLOBAL_               1UL
#define CLASS_INSTALL_HEADER_BYTES      8UL
#define DN_STARTED_                     0x00000008UL
#define CM_SETUP_DEVNODE_READY_         0UL
#define CM_PROB_FAILED_ADD_             31UL
#define CM_PROB_DISABLED_               22UL

/* hidsdi.h, hidpi.h, hidclass.h */
typedef struct { DWORD Size; WORD VendorID, ProductID, VersionNumber; } TEST_HID_ATTRIBUTES;
typedef struct { WORD Usage, UsagePage, InputReportBytes, OutputReportBytes, FeatureReportBytes, Rest[27]; } TEST_HID_CAPS;
typedef BOOLEAN (WINAPI *HID_GET_ATTRIBUTES)(HANDLE, TEST_HID_ATTRIBUTES *);
typedef BOOLEAN (WINAPI *HID_GET_PREPARSED_DATA)(HANDLE, PVOID *);
typedef BOOLEAN (WINAPI *HID_FREE_PREPARSED_DATA)(PVOID);
typedef BOOLEAN (WINAPI *HID_REPORT_TRANSFER)(HANDLE, PVOID, DWORD);
typedef LONG    (WINAPI *HID_GET_CAPS)(PVOID, TEST_HID_CAPS *);
#define HIDP_STATUS_SUCCESS_            0x00110000L
#define IOCTL_HID_GET_POLL_FREQUENCY_   0x000B0198UL
#define IOCTL_HID_FLUSH_QUEUE_          0x000B019AUL
#define IOCTL_GET_SYS_BUTTON_CAPS_      0x00294140UL
static HID_GET_ATTRIBUTES      HidGetAttributes;
static HID_GET_PREPARSED_DATA  HidGetPreparsedData;
static HID_FREE_PREPARSED_DATA HidFreePreparsedData;
static HID_REPORT_TRANSFER     HidSetFeature, HidGetFeature, HidGetProductString;
static HID_GET_CAPS            HidGetCaps;

/* ntdll */
typedef NTSTATUS (WINAPI *NT_QUERY_SYSTEM_INFORMATION)(DWORD, PVOID, DWORD, PDWORD);
static NT_QUERY_SYSTEM_INFORMATION QuerySystemInformation;
#define SYSTEM_MODULE_INFORMATION       11
#define SYSTEM_POOL_TAG_INFORMATION     22
typedef struct { DWORD Section; PVOID MappedBase, ImageBase; DWORD ImageSize, Flags; WORD LoadOrder, InitOrder, LoadCount,
                 NameOffset; char Path[256]; } TEST_SYSTEM_MODULE;
typedef struct { DWORD Tag, PagedAllocations, PagedFrees, PagedBytes, NonpagedAllocations, NonpagedFrees,
                 NonpagedBytes; } TEST_POOL_TAG;

static const TEST_GUID kHidClass = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
static const TEST_GUID kHidInterface = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

#define SERVICE_NAME            L"XpHidPresence"
#define DRIVER_FILE             L"XPHIDP.SYS"
#define DRIVER_IMAGE            L"System32\\drivers\\XPHIDP.SYS"
#define CONTROL_DEVICE          L"\\\\.\\XpHidPresence"
#define PARAMETERS_KEY          L"SYSTEM\\CurrentControlSet\\Services\\XpHidPresence\\Parameters"
#define DEVICE_NAME             L"XpHidPresence"            /* ROOT\XPHIDPRESENCE\0000, and its collections:
                                                               HID\XPHIDPRESENCE&COL01\...               */
#define HARDWARE_ID             L"ROOT\\XpHidPresence"
#define COLLECTION_PATH_PART    L"xphidpresence"
#define SETTLE_TIMEOUT_MS       30000
#define INSTALL_TIMEOUT_MS      180000      /* the first time the system installs the collections */
#define SETTLE_STEP_MS          50
#define READ_TIMEOUT_MS         5000

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static const char *g_section = "";          /* put in front of the check's name */

static void WriteSerialLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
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
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Line(const char *verdict, const char *check, DWORD value)
{
    Emit("XPHIDT: ");
    Emit(verdict);
    Emit(" ");
    Emit(g_section);
    Emit(check);
    Emit(" ");
    EmitDecimal(value);
    Emit("\n");
}
static void Info(const char *check, DWORD value) { Line("INFO", check, value); }

static BOOL Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Line(passed ? "PASS" : "FAIL", check, value);
    return passed;
}
static BOOL Equal(const char *check, DWORD value, DWORD expected)
{
    if (value != expected) Info("(expected:)", expected);
    return Verdict(value == expected, check, value);
}
/* A check whose condition is evaluated before the value that is printed with
   it (a call's arguments come in the compiler's order). */
#define Check(condition, check, value) ({ BOOL passed_ = (condition); Verdict(passed_, check, (value)); })

/*---------------------------------------------------------------------------
  Small helpers (no run-time library).
---------------------------------------------------------------------------*/
void *memset(void *destination, int value, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    while (bytes-- != 0) *to++ = (BYTE)value;
    return destination;
}
void *memcpy(void *destination, const void *source, SIZE_T bytes)
{
    BYTE *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (bytes-- != 0) *to++ = *from++;
    return destination;
}
static BOOL SameBytes(const void *first, const void *second, DWORD bytes)
{
    const BYTE *a = (const BYTE *)first, *b = (const BYTE *)second;
    while (bytes-- != 0) if (*a++ != *b++) return FALSE;
    return TRUE;
}
static DWORD WideLength(const WCHAR *text) { DWORD length = 0; while (text[length] != 0) length++; return length; }
static WCHAR LowerCase(WCHAR c) { return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; }

/* The place of `part` (lower case) in `text`, any case; -1 when it is not there. */
static int FindText(const WCHAR *text, const WCHAR *part)
{
    DWORD at, index;
    for (at = 0; text[at] != 0; at++) {
        for (index = 0; part[index] != 0 && LowerCase(text[at + index]) == part[index]; index++) {}
        if (part[index] == 0) return (int)at;
    }
    return -1;
}

static void AppendWide(WCHAR *buffer, DWORD capacity, const WCHAR *text)
{
    DWORD used = WideLength(buffer), index = 0;
    while (text[index] != 0 && used + 1 < capacity) buffer[used++] = text[index++];
    buffer[used] = 0;
}

/* "<this program's folder>\<file>" */
static void SourcePath(WCHAR *path, DWORD capacity, const WCHAR *file)
{
    DWORD length = GetModuleFileNameW(NULL, path, capacity), slash = 0, index;
    for (index = 0; index < length; index++) if (path[index] == '\\') slash = index + 1;
    path[slash] = 0;
    AppendWide(path, capacity, file);
}

/* "<system directory>\drivers\<file>" */
static void TargetPath(WCHAR *path, DWORD capacity, const WCHAR *file)
{
    path[0] = 0;
    GetSystemDirectoryW(path, capacity);
    AppendWide(path, capacity, L"\\drivers\\");
    AppendWide(path, capacity, file);
}

/* A pseudo-random number for the stress threads, each with its own seed. */
static DWORD Random(DWORD *seed, DWORD below)
{
    *seed = *seed * 1103515245UL + 12345UL;
    return ((*seed >> 16) & 0x7FFF) % below;
}

/*---------------------------------------------------------------------------
  The driver's control device.
---------------------------------------------------------------------------*/
static BOOL Control(DWORD code, PVOID input, DWORD inputBytes, PVOID output, DWORD outputBytes)
{
    HANDLE device = CreateFileW(CONTROL_DEVICE, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0,
                                NULL);
    DWORD returned = 0, error;
    BOOL done;
    if (device == INVALID_HANDLE_VALUE) return FALSE;
    done = DeviceIoControl(device, code, input, inputBytes, output, outputBytes, &returned, NULL);
    error = GetLastError();
    CloseHandle(device);
    SetLastError(error);
    return done && returned == outputBytes;
}

static BOOL SetPresence(DWORD isPresent)            /* HidNotifyPresence's status: STATUS_SUCCESS */
{
    LONG status = -1;
    return Control(IOCTL_TEST_SET_PRESENCE, &isPresent, sizeof(isPresent), &status, sizeof(status)) && status == 0;
}
static BOOL QueryState(TEST_DEVICE_STATE *state)
{
    memset(state, 0, sizeof(*state));
    return Control(IOCTL_TEST_QUERY, NULL, 0, state, sizeof(*state));
}
static DWORD DeviceObjects(void)
{
    TEST_DEVICE_STATE state;
    return QueryState(&state) ? state.DeviceObjects : 0;
}
static BOOL SendReport(BYTE collection, BYTE value)
{
    BYTE report[TEST_REPORT_BYTES];
    memset(report, value, sizeof(report));
    report[0] = collection;
    return Control(IOCTL_TEST_SEND_REPORT, report, sizeof(report), NULL, 0);
}
static BOOL SendAlways(DWORD everyMilliseconds)
{
    return Control(IOCTL_TEST_SEND_ALWAYS, &everyMilliseconds, sizeof(everyMilliseconds), NULL, 0);
}

/* Until the driver has so many device objects, or so many held reads. */
static BOOL WaitForDeviceObjects(DWORD expected, DWORD *last)
{
    DWORD waited;
    for (waited = 0; waited < SETTLE_TIMEOUT_MS; waited += SETTLE_STEP_MS) {
        *last = DeviceObjects();
        if (*last == expected) return TRUE;
        Sleep(SETTLE_STEP_MS);
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  The collections as programs see them.
---------------------------------------------------------------------------*/
#define PATH_CHARACTERS 300
typedef struct { DWORD Count; WCHAR Path[2][PATH_CHARACTERS]; } COLLECTIONS;

/* The device's present collections, each in its place: Path[0] of collection
   1 (or of the only one), Path[1] of collection 2. */
static DWORD FindCollections(COLLECTIONS *found)
{
    BYTE buffer[8 + PATH_CHARACTERS * 2];
    TEST_INTERFACE_DETAIL *detail = (TEST_INTERFACE_DETAIL *)buffer;
    TEST_INTERFACE_DATA interfaceData;
    HANDLE set;
    DWORD index;

    memset(found, 0, sizeof(*found));
    set = SetupDiGetClassDevsW(&kHidInterface, NULL, NULL, DIGCF_PRESENT_ | DIGCF_DEVICEINTERFACE_);
    if (set == INVALID_HANDLE_VALUE) return 0;
    for (index = 0; ; index++) {
        int place;
        interfaceData.Size = sizeof(interfaceData);
        if (!SetupDiEnumDeviceInterfaces(set, NULL, &kHidInterface, index, &interfaceData)) break;
        detail->Size = 6;                                               /* sizeof with 32-bit packing */
        if (!SetupDiGetDeviceInterfaceDetailW(set, &interfaceData, detail, sizeof(buffer), NULL, NULL)) continue;
        if (FindText(detail->DevicePath, COLLECTION_PATH_PART) < 0) continue;
        place = FindText(detail->DevicePath, L"&col02") >= 0 ? 1 : 0;
        found->Path[place][0] = 0;
        AppendWide(found->Path[place], PATH_CHARACTERS, detail->DevicePath);
        found->Count++;
    }
    SetupDiDestroyDeviceInfoList(set);
    return found->Count;
}

static BOOL WaitForCollections(DWORD expected, DWORD timeout, COLLECTIONS *found)
{
    DWORD begun = GetTickCount();
    do {
        if (FindCollections(found) == expected) return TRUE;
        Sleep(SETTLE_STEP_MS);
    } while (GetTickCount() - begun < timeout);
    return FALSE;
}

static HANDLE OpenCollection(const WCHAR *path)
{
    return CreateFileW(path, GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, FILE_FLAG_OVERLAPPED_,
                       NULL);
}

/* An open handle's reads. */
typedef struct { HANDLE Handle; HANDLE Event; TEST_OVERLAPPED Overlapped; BYTE Report[TEST_REPORT_BYTES]; BOOL Pending;
                 DWORD Error; } READER;

static BOOL OpenReader(READER *reader, const WCHAR *path)
{
    memset(reader, 0, sizeof(*reader));
    reader->Handle = OpenCollection(path);
    if (reader->Handle == INVALID_HANDLE_VALUE) { reader->Error = GetLastError(); return FALSE; }
    reader->Event = CreateEventW(NULL, TRUE, FALSE, NULL);
    return TRUE;
}
static void BeginRead(READER *reader)
{
    memset(&reader->Overlapped, 0, sizeof(reader->Overlapped));
    memset(reader->Report, 0, sizeof(reader->Report));
    reader->Overlapped.Event = reader->Event;
    ResetEvent(reader->Event);
    reader->Error = 0;
    reader->Pending = TRUE;
    if (!ReadFile(reader->Handle, reader->Report, sizeof(reader->Report), NULL, &reader->Overlapped)) {
        reader->Error = GetLastError();
        if (reader->Error == ERROR_IO_PENDING_) reader->Error = 0; else reader->Pending = FALSE;
    }
}
/* The read's end: the bytes read (Error 0), or 0 with Error set; a read still
   waiting after `timeout` stays pending and answers 0. */
static DWORD EndRead(READER *reader, DWORD timeout)
{
    DWORD bytes = 0;
    if (!reader->Pending) return 0;
    if (WaitForSingleObject(reader->Event, timeout) != WAIT_OBJECT_0_) return 0;
    reader->Pending = FALSE;
    if (!GetOverlappedResult(reader->Handle, &reader->Overlapped, &bytes, TRUE)) { reader->Error = GetLastError(); return 0; }
    return bytes;
}
static void CloseReader(READER *reader)
{
    DWORD bytes;
    if (reader->Handle == NULL || reader->Handle == INVALID_HANDLE_VALUE) return;
    if (reader->Pending) {
        CancelIo(reader->Handle);
        GetOverlappedResult(reader->Handle, &reader->Overlapped, &bytes, TRUE);
        reader->Pending = FALSE;
    }
    CloseHandle(reader->Handle);
    CloseHandle(reader->Event);
    reader->Handle = NULL;
}

static BOOL WriteReport(HANDLE collection, const BYTE *report, DWORD *error)
{
    TEST_OVERLAPPED overlapped;
    DWORD bytes = 0;
    BOOL done;
    memset(&overlapped, 0, sizeof(overlapped));
    overlapped.Event = CreateEventW(NULL, TRUE, FALSE, NULL);
    done = WriteFile(collection, report, TEST_REPORT_BYTES, NULL, &overlapped);
    *error = done ? 0 : GetLastError();
    if (!done && *error == ERROR_IO_PENDING_) *error = 0;
    if (*error == 0 && !GetOverlappedResult(collection, &overlapped, &bytes, TRUE)) *error = GetLastError();
    CloseHandle(overlapped.Event);
    return *error == 0 && bytes == TEST_REPORT_BYTES;
}

static DWORD ControlError(HANDLE collection, DWORD code)
{
    TEST_OVERLAPPED overlapped;
    BYTE answer[64];
    DWORD bytes = 0, error = 0;
    memset(&overlapped, 0, sizeof(overlapped));
    overlapped.Event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!DeviceIoControl(collection, code, NULL, 0, answer, sizeof(DWORD), &bytes, &overlapped)) error = GetLastError();
    if (error == ERROR_IO_PENDING_)
        error = GetOverlappedResult(collection, &overlapped, &bytes, TRUE) ? 0 : GetLastError();
    CloseHandle(overlapped.Event);
    return error;
}

/* The collection works: a report the driver sends reaches a new handle to it. */
static BOOL CollectionReads(const WCHAR *path, BYTE number, DWORD *error)
{
    READER reader;
    BOOL works = FALSE;
    DWORD attempt;
    if (!OpenReader(&reader, path)) { *error = reader.Error; return FALSE; }
    for (attempt = 0; attempt < 5 && !works; attempt++) {
        if (!reader.Pending) BeginRead(&reader);
        if (reader.Error != 0) break;
        if (!SendReport(number, (BYTE)(0x40 + number))) { reader.Error = GetLastError(); Sleep(SETTLE_STEP_MS); continue; }
        works = EndRead(&reader, READ_TIMEOUT_MS) == TEST_REPORT_BYTES && reader.Report[0] == number &&
                reader.Report[TEST_REPORT_BYTES - 1] == (BYTE)(0x40 + number);
    }
    *error = reader.Error;
    CloseReader(&reader);
    return works;
}

/*---------------------------------------------------------------------------
  The device: installed, disabled, enabled, removed.
---------------------------------------------------------------------------*/
static HANDLE            g_deviceSet = INVALID_HANDLE_VALUE;
static TEST_DEVINFO_DATA g_deviceInfo;

static BOOL ChangeState(DWORD stateChange)
{
    TEST_PROPERTY_CHANGE parameters;
    parameters.Size = CLASS_INSTALL_HEADER_BYTES;
    parameters.InstallFunction = DIF_PROPERTYCHANGE_;
    parameters.StateChange = stateChange;
    parameters.Scope = DICS_FLAG_GLOBAL_;
    parameters.HardwareProfile = 0;
    return SetupDiSetClassInstallParamsW(g_deviceSet, &g_deviceInfo, &parameters, sizeof(parameters)) &&
           SetupDiCallClassInstaller(DIF_PROPERTYCHANGE_, g_deviceSet, &g_deviceInfo);
}

static DWORD DeviceProblem(BOOL *isStarted)
{
    DWORD status = 0, problem = 0;
    if (CM_Get_DevNode_Status(&status, &problem, g_deviceInfo.DevInst, 0) != 0) status = problem = 0;
    *isStarted = (status & DN_STARTED_) != 0;
    return problem;
}

static BOOL WaitForStart(BOOL started, DWORD *problem)
{
    DWORD waited;
    BOOL isStarted = FALSE;
    for (waited = 0; waited < SETTLE_TIMEOUT_MS; waited += SETTLE_STEP_MS) {
        *problem = DeviceProblem(&isStarted);
        if (isStarted == started) return TRUE;
        Sleep(SETTLE_STEP_MS);
    }
    return FALSE;
}

static void SetParameter(const WCHAR *name, DWORD value)
{
    HANDLE key;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, PARAMETERS_KEY, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) != 0) return;
    RegSetValueExW(key, name, 0, REG_DWORD_, (const BYTE *)&value, sizeof(value));
    RegCloseKey(key);
}

/* A device of the driver, made and started. */
static BOOL CreateDevice(void)
{
    static const WCHAR hardwareIds[] = HARDWARE_ID L"\0";       /* a REG_MULTI_SZ */
    DWORD configFlags = 0;
    g_deviceSet = SetupDiCreateDeviceInfoList(&kHidClass, NULL);
    g_deviceInfo.Size = sizeof(g_deviceInfo);
    if (!Check(SetupDiCreateDeviceInfoW(g_deviceSet, DEVICE_NAME, &kHidClass, L"ExWrapper virtual HID device", NULL,
                                          DICD_GENERATE_ID_, &g_deviceInfo) &&
                 SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_deviceInfo, SPDRP_HARDWAREID_,
                                                   (const BYTE *)hardwareIds, sizeof(hardwareIds)) &&
                 SetupDiCallClassInstaller(DIF_REGISTERDEVICE_, g_deviceSet, &g_deviceInfo),
                 "create-device", GetLastError())) return FALSE;
    return Check(SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_deviceInfo, SPDRP_SERVICE_,
                                                     (const BYTE *)SERVICE_NAME, sizeof(SERVICE_NAME)) &&
                   SetupDiSetDeviceRegistryPropertyW(g_deviceSet, &g_deviceInfo, SPDRP_CONFIGFLAGS_,
                                                     (const BYTE *)&configFlags, sizeof(configFlags)) &&
                   CM_Setup_DevNode(g_deviceInfo.DevInst, CM_SETUP_DEVNODE_READY_) == 0,
                   "start-device", GetLastError());
}

static BOOL InstallDevice(void)
{
    static WCHAR source[PATH_CHARACTERS], target[PATH_CHARACTERS];
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service;

    SourcePath(source, PATH_CHARACTERS, DRIVER_FILE);
    TargetPath(target, PATH_CHARACTERS, DRIVER_FILE);
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);     /* one left by an interrupted run */
    if (!Check(CopyFileW(source, target, FALSE), "copy-driver", GetLastError())) return FALSE;
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL_);     /* read-only when it came from a CD */
    service = CreateServiceW(manager, SERVICE_NAME, SERVICE_NAME, SERVICE_ALL_ACCESS_, SERVICE_KERNEL_DRIVER_,
                             SERVICE_DEMAND_START_, SERVICE_ERROR_NORMAL_, DRIVER_IMAGE, NULL, NULL, NULL, NULL, NULL);
    if (service == NULL && GetLastError() == ERROR_SERVICE_EXISTS_)
        service = OpenServiceW(manager, SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (!Check(service != NULL, "create-service", GetLastError())) return FALSE;
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    SetParameter(TEST_VALUE_COLLECTIONS, 2);
    SetParameter(TEST_VALUE_POLLED, 0);
    SetParameter(TEST_VALUE_POLL_DELAY, 0);
    SetParameter(TEST_VALUE_START_ABSENT, 0);
    SetParameter(TEST_VALUE_FAIL_ADD, 0);
    return CreateDevice();
}


/* The device nodes of the system that belong to the test, present or not
   (the device's own of an interrupted run, its collections): removed. */
static DWORD RemoveDeviceNodes(void)
{
    WCHAR hardwareIds[400];
    TEST_DEVINFO_DATA node;
    DWORD index, removed = 0;
    HANDLE set = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES_);
    if (set == INVALID_HANDLE_VALUE) return 0;
    for (index = 0; ; index++) {
        node.Size = sizeof(node);
        if (!SetupDiEnumDeviceInfo(set, index, &node)) break;
        memset(hardwareIds, 0, sizeof(hardwareIds));
        if (!SetupDiGetDeviceRegistryPropertyW(set, &node, SPDRP_HARDWAREID_, NULL, (BYTE *)hardwareIds,
                                               sizeof(hardwareIds) - sizeof(WCHAR), NULL)) continue;
        if (FindText(hardwareIds, COLLECTION_PATH_PART) < 0) continue;
        if (SetupDiCallClassInstaller(DIF_REMOVE_, set, &node)) removed++;
    }
    SetupDiDestroyDeviceInfoList(set);
    return removed;
}

static void UninstallDevice(void)
{
    static WCHAR target[PATH_CHARACTERS];
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS_), service;
    if (g_deviceSet != INVALID_HANDLE_VALUE)
        Check(SetupDiCallClassInstaller(DIF_REMOVE_, g_deviceSet, &g_deviceInfo), "remove-device", GetLastError());
    Info("nodes-removed", RemoveDeviceNodes());
    service = OpenServiceW(manager, SERVICE_NAME, SERVICE_ALL_ACCESS_);
    if (service != NULL) { DeleteService(service); CloseServiceHandle(service); }
    CloseServiceHandle(manager);
    TargetPath(target, PATH_CHARACTERS, DRIVER_FILE);
    if (!DeleteFileW(target)) MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT_);
}

/*---------------------------------------------------------------------------
  The system's loaded drivers and pool.
---------------------------------------------------------------------------*/
static BYTE g_systemInformation[0x40000];

static BOOL ModuleIsLoaded(const char *lowerCaseName)
{
    const TEST_SYSTEM_MODULE *module = (const TEST_SYSTEM_MODULE *)(g_systemInformation + sizeof(DWORD));
    DWORD index, count, length = 0;
    if (QuerySystemInformation(SYSTEM_MODULE_INFORMATION, g_systemInformation, sizeof(g_systemInformation), &length) < 0)
        return FALSE;
    count = *(const DWORD *)g_systemInformation;
    for (index = 0; index < count; index++) {
        const char *name = module[index].Path + module[index].NameOffset;
        DWORD at = 0;
        while (lowerCaseName[at] != 0 && (char)LowerCase((WCHAR)(BYTE)name[at]) == lowerCaseName[at]) at++;
        if (lowerCaseName[at] == 0 && name[at] == 0) return TRUE;
    }
    return FALSE;
}
static BOOL WaitForModule(const char *lowerCaseName, BOOL loaded)
{
    DWORD waited;
    for (waited = 0; waited < SETTLE_TIMEOUT_MS; waited += SETTLE_STEP_MS) {
        if (ModuleIsLoaded(lowerCaseName) == loaded) return TRUE;
        Sleep(SETTLE_STEP_MS);
    }
    return FALSE;
}

/* The blocks of a tag now allocated, both pools; 0xFFFFFFFF when the system
   does not count (pool tagging is off). */
static DWORD PoolBlocks(const char *tag)
{
    const TEST_POOL_TAG *entry = (const TEST_POOL_TAG *)(g_systemInformation + sizeof(DWORD));
    DWORD index, count, length = 0, wanted;
    if (QuerySystemInformation(SYSTEM_POOL_TAG_INFORMATION, g_systemInformation, sizeof(g_systemInformation), &length) < 0)
        return 0xFFFFFFFF;
    memcpy(&wanted, tag, sizeof(wanted));
    count = *(const DWORD *)g_systemInformation;
    for (index = 0; index < count; index++)
        if (entry[index].Tag == wanted)
            return entry[index].PagedAllocations - entry[index].PagedFrees + entry[index].NonpagedAllocations -
                   entry[index].NonpagedFrees;
    return 0;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static DWORD g_baseObjects;         /* the driver's device objects with both collections there */
static BOOL  g_isWindowsXp;         /* hidclass.sys itself exports HidNotifyPresence           */
/* KUSER_SHARED_DATA.NtMinorVersion: 5.0 or 5.1, whatever a program is told. */
#define SYSTEM_MINOR_VERSION    ((const volatile ULONG *)(ULONG_PTR)0x7FFE0270UL)

/* No device object is left over (see the head of this file for Windows XP). */
static void CheckNothingLeft(const char *check, DWORD expected)
{
    DWORD objects = 0;
    BOOL isRight = WaitForDeviceObjects(g_isWindowsXp ? DeviceObjects() : expected, &objects);
    if (g_isWindowsXp) Info(check, objects); else Check(isRight, check, objects);
}

static void CheckIdentity(const COLLECTIONS *collections)
{
    DWORD number;
    for (number = 1; number <= collections->Count; number++) {
        HANDLE collection = OpenCollection(collections->Path[number - 1]);
        TEST_HID_ATTRIBUTES attributes;
        TEST_HID_CAPS caps;
        PVOID preparsed = NULL;
        BYTE report[TEST_REPORT_BYTES], back[TEST_REPORT_BYTES];
        TEST_DEVICE_STATE state;
        DWORD error = 0;
        if (!Check(collection != INVALID_HANDLE_VALUE, "open", GetLastError())) continue;
        memset(&attributes, 0, sizeof(attributes));
        attributes.Size = sizeof(attributes);
        Check(HidGetAttributes(collection, &attributes) && attributes.VendorID == TEST_VENDOR_ID &&
                attributes.ProductID == TEST_PRODUCT_ID && attributes.VersionNumber == TEST_VERSION_NUMBER,
                "attributes", attributes.VendorID);
        memset(&caps, 0, sizeof(caps));
        Check(HidGetPreparsedData(collection, &preparsed) && HidGetCaps(preparsed, &caps) == HIDP_STATUS_SUCCESS_ &&
                caps.UsagePage == TEST_USAGE_PAGE && caps.Usage == number && caps.InputReportBytes == TEST_REPORT_BYTES &&
                caps.OutputReportBytes == TEST_REPORT_BYTES && caps.FeatureReportBytes == TEST_REPORT_BYTES,
                "capabilities", caps.Usage);
        if (preparsed != NULL) HidFreePreparsedData(preparsed);

        memset(report, (int)(0x10 + number), sizeof(report));
        report[0] = (BYTE)number;
        Check(WriteReport(collection, report, &error) && QueryState(&state) &&
                SameBytes(state.LastWrite, report, sizeof(report)), "output-report", error);
        report[TEST_REPORT_BYTES - 1] = 0x77;
        memset(back, 0, sizeof(back));
        back[0] = (BYTE)number;
        Check(HidSetFeature(collection, report, sizeof(report)) && HidGetFeature(collection, back, sizeof(back)) &&
                SameBytes(back, report, sizeof(report)), "feature-report", GetLastError());
        CloseHandle(collection);
        Check(CollectionReads(collections->Path[number - 1], (BYTE)number, &error), "input-report", error);
    }
}

/* Everything one may ask of a collection's handle after the device has gone:
   Windows XP's hidclass.sys answers STATUS_DEVICE_NOT_CONNECTED throughout. */
static void CheckStaleHandle(HANDLE collection)
{
    READER reader;
    BYTE report[TEST_REPORT_BYTES];
    TEST_HID_ATTRIBUTES attributes;
    PVOID preparsed = NULL;
    DWORD error = 0;

    memset(&reader, 0, sizeof(reader));
    reader.Handle = collection;
    reader.Event = CreateEventW(NULL, TRUE, FALSE, NULL);
    BeginRead(&reader);
    EndRead(&reader, READ_TIMEOUT_MS);
    Equal("stale-read", reader.Pending ? 0 : reader.Error, ERROR_DEVICE_NOT_CONNECTED_);
    if (reader.Pending) CancelIo(collection);
    CloseHandle(reader.Event);

    memset(report, 0, sizeof(report));
    report[0] = 1;
    WriteReport(collection, report, &error);
    Equal("stale-write", error, ERROR_DEVICE_NOT_CONNECTED_);
    SetLastError(0);
    Equal("stale-set-feature", HidSetFeature(collection, report, sizeof(report)) ? 0 : GetLastError(),
          ERROR_DEVICE_NOT_CONNECTED_);
    SetLastError(0);
    Equal("stale-get-feature", HidGetFeature(collection, report, sizeof(report)) ? 0 : GetLastError(),
          ERROR_DEVICE_NOT_CONNECTED_);
    attributes.Size = sizeof(attributes);
    SetLastError(0);
    Equal("stale-attributes", HidGetAttributes(collection, &attributes) ? 0 : GetLastError(),
          ERROR_DEVICE_NOT_CONNECTED_);
    SetLastError(0);
    Equal("stale-preparsed-data", HidGetPreparsedData(collection, &preparsed) ? 0 : GetLastError(),
          ERROR_DEVICE_NOT_CONNECTED_);
    Equal("stale-poll-frequency", ControlError(collection, IOCTL_HID_GET_POLL_FREQUENCY_), ERROR_DEVICE_NOT_CONNECTED_);
    Equal("stale-flush-queue", ControlError(collection, IOCTL_HID_FLUSH_QUEUE_), ERROR_DEVICE_NOT_CONNECTED_);
    Equal("stale-button-caps", ControlError(collection, IOCTL_GET_SYS_BUTTON_CAPS_), ERROR_DEVICE_NOT_CONNECTED_);
}

/* What there is to know when the collections do not appear: the driver's
   state, and each collection's device node (status and problem). */
static void ExplainMissingCollections(void)
{
    WCHAR hardwareIds[400];
    TEST_DEVICE_STATE state;
    TEST_DEVINFO_DATA node;
    DWORD index, status, problem;
    HANDLE set = SetupDiGetClassDevsW(NULL, L"HID", NULL, DIGCF_ALLCLASSES_);
    QueryState(&state);
    Info("(device objects:)", state.DeviceObjects);
    Info("(starts:)", state.StartsReceived);
    Info("(reads received:)", state.ReadsReceived);
    if (set == INVALID_HANDLE_VALUE) return;
    for (index = 0; ; index++) {
        node.Size = sizeof(node);
        if (!SetupDiEnumDeviceInfo(set, index, &node)) break;
        memset(hardwareIds, 0, sizeof(hardwareIds));
        SetupDiGetDeviceRegistryPropertyW(set, &node, SPDRP_HARDWAREID_, NULL, (BYTE *)hardwareIds,
                                          sizeof(hardwareIds) - sizeof(WCHAR), NULL);
        if (FindText(hardwareIds, COLLECTION_PATH_PART) < 0) continue;
        status = problem = 0;
        Info("(collection's node answers:)", CM_Get_DevNode_Status(&status, &problem, node.DevInst, 0));
        Info("(status:)", status);
        Info("(problem:)", problem);
    }
    SetupDiDestroyDeviceInfoList(set);
}

/* Present, and every collection works. After many changes the system may still
   be taking an earlier set away: what counts is that it gets there. */
static BOOL BringBack(const char *check, COLLECTIONS *found, DWORD expectedCollections)
{
    DWORD begun = GetTickCount(), error = 0, number;
    BOOL works = FALSE;
    SetPresence(TRUE);
    while (!works && GetTickCount() - begun < SETTLE_TIMEOUT_MS) {
        works = WaitForCollections(expectedCollections, SETTLE_TIMEOUT_MS, found);
        for (number = 1; works && number <= expectedCollections; number++)
            works = CollectionReads(found->Path[number - 1], (BYTE)number, &error);
        if (!works) Sleep(SETTLE_STEP_MS);
    }
    if (!works) {
        Info("(last error:)", error);
        ExplainMissingCollections();
    }
    return Check(works, check, GetTickCount() - begun);
}

static void CheckAbsence(COLLECTIONS *collections)
{
    COLLECTIONS none, again;
    TEST_DEVICE_STATE state;
    DWORD objects = 0, error = 0;
    DWORD begun = GetTickCount();

    Check(SetPresence(FALSE), "notify-absent", GetLastError());
    Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &none), "collections-gone", GetTickCount() - begun);
    Check(WaitForDeviceObjects(g_baseObjects - 2, &objects), "device-objects-deleted", objects);
    Check(OpenCollection(collections->Path[0]) == INVALID_HANDLE_VALUE, "open-gone", GetLastError());
    QueryState(&state);
    Info("reads-held-while-absent", state.ReadsHeld);
    Check(SetPresence(FALSE), "notify-absent-again", GetLastError());
    Sleep(1000);
    Equal("still-gone", FindCollections(&none), 0);

    BringBack("collections-back", &again, 2);
    Check(FindText(again.Path[0], L"") == 0 && WideLength(again.Path[0]) == WideLength(collections->Path[0]) &&
            SameBytes(again.Path, collections->Path, sizeof(again.Path)), "same-names", again.Count);
    Check(WaitForDeviceObjects(g_baseObjects, &objects), "device-objects-back", objects);
    Check(SetPresence(TRUE), "notify-present-again", GetLastError());
    Sleep(500);
    Check(CollectionReads(collections->Path[1], 2, &error), "works-undisturbed", error);
}

#define GENERATIONS 4
/* Every read waiting on a stale handle ended with Windows XP's error; the
   handles are closed out of order. */
static void CloseGenerations(READER stale[GENERATIONS][2])
{
    static const BYTE closingOrder[GENERATIONS] = { 2, 0, 3, 1 };
    DWORD generation, index, wrongErrors = 0;
    for (generation = 0; generation < GENERATIONS; generation++)
        for (index = 0; index < 2; index++) {
            READER *reader = &stale[closingOrder[generation]][index];
            EndRead(reader, READ_TIMEOUT_MS);
            if (reader->Error != ERROR_DEVICE_NOT_CONNECTED_) wrongErrors++;
            CloseReader(reader);
        }
    Equal("generations-wrong-read-errors", wrongErrors, 0);
}

static void CheckOpenHandles(const COLLECTIONS *collections)
{
    static READER stale[GENERATIONS][2];
    COLLECTIONS found;
    TEST_DEVICE_STATE state;
    DWORD generation, index, objects = 0, bytes;

    /* One generation, looked at closely. */
    if (!Check(OpenReader(&stale[0][0], collections->Path[0]) && OpenReader(&stale[0][1], collections->Path[1]),
                 "open-both", GetLastError())) return;
    BeginRead(&stale[0][0]);
    Sleep(300);
    Check(stale[0][0].Pending && SetPresence(FALSE), "read-waits", stale[0][0].Error);
    bytes = EndRead(&stale[0][0], SETTLE_TIMEOUT_MS);
    Check(!stale[0][0].Pending && bytes == 0, "waiting-read-ends", bytes);
    Equal("waiting-read-error", stale[0][0].Error, ERROR_DEVICE_NOT_CONNECTED_);
    Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &found), "collections-gone", found.Count);
    CheckStaleHandle(stale[0][0].Handle);
    CheckStaleHandle(stale[0][1].Handle);
    Sleep(500);
    Equal("device-objects-kept-by-handles", DeviceObjects(), g_baseObjects);
    BringBack("back-beside-stale-handles", &found, 2);
    QueryState(&state);
    Info("reads-held-when-back", state.ReadsHeld);
    BeginRead(&stale[0][0]);
    EndRead(&stale[0][0], READ_TIMEOUT_MS);
    Equal("stale-read-after-return", stale[0][0].Error, ERROR_DEVICE_NOT_CONNECTED_);
    Equal("device-objects-of-both", DeviceObjects(), g_baseObjects + 2);
    SetPresence(FALSE);
    WaitForCollections(0, SETTLE_TIMEOUT_MS, &found);
    CloseReader(&stale[0][0]);
    CloseReader(&stale[0][1]);
    Check(WaitForDeviceObjects(g_baseObjects - 2, &objects), "device-objects-after-close", objects);
    BringBack("back", &found, 2);

    /* Several, closed out of order. */
    for (generation = 0; generation < GENERATIONS; generation++) {
        for (index = 0; index < 2; index++) {
            if (!OpenReader(&stale[generation][index], found.Path[index]))
                Check(FALSE, "open-generation", stale[generation][index].Error);
            else BeginRead(&stale[generation][index]);
        }
        SetPresence(FALSE);
        if (!WaitForCollections(0, SETTLE_TIMEOUT_MS, &found)) Check(FALSE, "generation-gone", generation);
        SetPresence(TRUE);
        if (!WaitForCollections(2, SETTLE_TIMEOUT_MS, &found)) Check(FALSE, "generation-back", generation);
    }
    Check(WaitForDeviceObjects(g_baseObjects + 2 * GENERATIONS, &objects), "generations-kept", objects);
    SetPresence(FALSE);
    WaitForCollections(0, SETTLE_TIMEOUT_MS, &found);
    CloseGenerations(stale);
    Check(WaitForDeviceObjects(g_baseObjects - 2, &objects), "generations-gone", objects);
    BringBack("works-after-generations", &found, 2);
}

/* The same handles, closed when the device is back. */
static void CheckLateClose(void)
{
    static READER stale[GENERATIONS][2];
    COLLECTIONS found;
    DWORD generation, index;
    WaitForCollections(2, SETTLE_TIMEOUT_MS, &found);
    for (generation = 0; generation < GENERATIONS; generation++) {
        for (index = 0; index < 2; index++)
            if (OpenReader(&stale[generation][index], found.Path[index])) BeginRead(&stale[generation][index]);
        SetPresence(FALSE);
        WaitForCollections(0, SETTLE_TIMEOUT_MS, &found);
        SetPresence(TRUE);
        WaitForCollections(2, SETTLE_TIMEOUT_MS, &found);
    }
    CloseGenerations(stale);
    CheckNothingLeft("device-objects", g_baseObjects);
    BringBack("works", &found, 2);
}

static void CheckToggling(void)
{
    COLLECTIONS found;
    DWORD round;
    WaitForCollections(2, SETTLE_TIMEOUT_MS, &found);
    for (round = 0; round < 51; round++) SetPresence(round & 1);            /* ends absent */
    Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &found), "last-word-absent", found.Count);
    CheckNothingLeft("device-objects-absent", g_baseObjects - 2);
    Sleep(1000);
    Equal("stays-absent", FindCollections(&found), 0);
    for (round = 0; round < 51; round++) SetPresence(!(round & 1));         /* ends present */
    BringBack("last-word-present", &found, 2);
    CheckNothingLeft("device-objects-present", g_baseObjects);
    for (round = 0; round < 40; round++) {
        SetPresence(round & 1);
        Sleep(round * 7);
    }
    BringBack("works-after-slower-toggling", &found, 2);
    CheckNothingLeft("device-objects-after", g_baseObjects);
}

/* Disabled while absent, with handles still open to what went; they are
   closed before the device is enabled again, or after. */
static void CheckRemoval(BOOL closeLate)
{
    COLLECTIONS found;
    READER stale[2];
    DWORD problem = 0, index;
    memset(stale, 0, sizeof(stale));
    WaitForCollections(2, SETTLE_TIMEOUT_MS, &found);
    for (index = 0; index < 2; index++) if (OpenReader(&stale[index], found.Path[index])) BeginRead(&stale[index]);
    SetPresence(FALSE);
    WaitForCollections(0, SETTLE_TIMEOUT_MS, &found);
    Check(ChangeState(DICS_DISABLE_) && WaitForStart(FALSE, &problem), "disable-while-absent", problem);
    if (closeLate)
        Check(ChangeState(DICS_ENABLE_) && WaitForStart(TRUE, &problem) &&
              WaitForCollections(2, SETTLE_TIMEOUT_MS, &found), "enable-with-stale-handles", problem);
    for (index = 0; index < 2; index++) {
        EndRead(&stale[index], READ_TIMEOUT_MS);
        Equal("stale-read-error", stale[index].Error, ERROR_DEVICE_NOT_CONNECTED_);
        BeginRead(&stale[index]);
        EndRead(&stale[index], READ_TIMEOUT_MS);
        Equal("stale-read-after-removal", stale[index].Error, ERROR_DEVICE_NOT_CONNECTED_);
        CloseReader(&stale[index]);
    }
    if (!closeLate) {
        /* The Plug and Play manager has looked for a driver out of use when
           the device went, and does not look again for the last handle. */
        Info("minidriver-still-loaded", (DWORD)ModuleIsLoaded("xphidp.sys"));
        Check(ChangeState(DICS_ENABLE_) && WaitForStart(TRUE, &problem) &&
              WaitForCollections(2, SETTLE_TIMEOUT_MS, &found), "enable", problem);
    }
    CheckNothingLeft("device-objects", g_baseObjects);
    BringBack("works", &found, 2);
}

/* Disabled, both drivers leave memory (hidclass.sys only when the system has
   no other HID device); enabled, both are back. */
static void CheckUnloading(void)
{
    COLLECTIONS found;
    DWORD problem = 0, round, rounds = 5, unloads = 0;
    BOOL othersUseHidclass, ok = TRUE;

    othersUseHidclass = ModuleIsLoaded("hidusb.sys");
    Info("other-hid-devices", (DWORD)othersUseHidclass);
    for (round = 0; round < rounds && ok; round++) {
        ok = ChangeState(DICS_DISABLE_) && WaitForStart(FALSE, &problem) && WaitForModule("xphidp.sys", FALSE);
        if (!ok) { Check(FALSE, "minidriver-unloaded", round); break; }
        if (!othersUseHidclass && WaitForModule("hidclass.sys", FALSE)) unloads++;
        ok = ChangeState(DICS_ENABLE_) && WaitForStart(TRUE, &problem) &&
             WaitForCollections(2, SETTLE_TIMEOUT_MS, &found);
        if (!ok) Check(FALSE, "loaded-again", problem);
    }
    if (ok) Check(TRUE, "minidriver-unloaded-and-back", rounds);
    if (!othersUseHidclass) Equal("hidclass-unloaded-and-back", unloads, rounds);
    BringBack("works", &found, 2);
}

/* The device started again, with other parameters. */
static BOOL g_isUsualDevice = TRUE;
static BOOL IsUsualDevice(void) { return g_isUsualDevice; }
static BOOL Restart(DWORD collections, DWORD isPolled, DWORD pollDelay, DWORD startAbsent, DWORD failAdd)
{
    DWORD problem = 0;
    BOOL restarted;
    g_isUsualDevice = collections == 2 && !isPolled && !startAbsent && !failAdd;
    SetParameter(TEST_VALUE_COLLECTIONS, collections);
    SetParameter(TEST_VALUE_POLLED, isPolled);
    SetParameter(TEST_VALUE_POLL_DELAY, pollDelay);
    SetParameter(TEST_VALUE_START_ABSENT, startAbsent);
    SetParameter(TEST_VALUE_FAIL_ADD, failAdd);
    restarted = ChangeState(DICS_DISABLE_) && WaitForStart(FALSE, &problem);
    if (!restarted) Info("(not stopped, problem:)", problem);
    if (restarted && !WaitForModule("xphidp.sys", FALSE)) {
        Info("(the driver stays loaded, device objects:)", DeviceObjects());
        restarted = FALSE;
    }
    ChangeState(DICS_ENABLE_);
    if (failAdd) return restarted;
    if (!WaitForStart(TRUE, &problem)) {
        Info("(not started, problem:)", problem);
        restarted = FALSE;
    }
    return restarted;
}

/* A polled device's collection: its reads bring reports by themselves. */
static BOOL PolledCollectionReads(const WCHAR *path, BYTE number, DWORD *error)
{
    READER reader;
    DWORD attempt, seen = 0;
    if (!OpenReader(&reader, path)) { *error = reader.Error; return FALSE; }
    for (attempt = 0; attempt < 20 && seen < 3; attempt++) {
        if (!reader.Pending) BeginRead(&reader);
        if (EndRead(&reader, READ_TIMEOUT_MS) == TEST_REPORT_BYTES && reader.Report[0] == number) seen++;
        if (reader.Error != 0) break;
    }
    *error = reader.Error;
    CloseReader(&reader);
    return seen == 3;
}

static BOOL PolledDeviceReads(const COLLECTIONS *found, DWORD *error)
{
    DWORD number;
    for (number = 1; number <= found->Count; number++)
        if (!PolledCollectionReads(found->Path[number - 1], (BYTE)number, error)) return FALSE;
    return found->Count != 0;
}

/* Absent from the start: HidNotifyPresence(FALSE) from the minidriver's
   AddDevice. */
static void CheckStartAbsent(void)
{
    COLLECTIONS found;
    if (!Check(Restart(2, 0, 0, 1, 0), "start", GetLastError())) return;
    Sleep(2000);
    Equal("no-collections", FindCollections(&found), 0);
    CheckNothingLeft("device-objects", g_baseObjects - 2);
    BringBack("appear", &found, 2);
    SetPresence(FALSE);
    Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &found), "go", found.Count);
    CheckNothingLeft("device-objects-gone", g_baseObjects - 2);
    BringBack("come-back", &found, 2);
    CheckNothingLeft("device-objects-back", g_baseObjects);
}

static void CheckVariants(void)
{
    COLLECTIONS found;
    BOOL isStarted;
    DWORD objects = 0, error = 0, problem, waited, polledCollections = g_isWindowsXp ? 1 : 2, baseObjects;

    g_section = "one-collection/";
    if (Check(Restart(1, 0, 0, 0, 0), "start", GetLastError())) {
        WaitForCollections(1, INSTALL_TIMEOUT_MS, &found);
        SetPresence(FALSE);
        Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &found) && WaitForDeviceObjects(g_baseObjects - 2, &objects),
                "goes", objects);
        BringBack("comes-back", &found, 1);
    }

    g_section = "add-device-fails/";
    Check(Restart(2, 0, 0, 0, 1), "restart", GetLastError());
    for (waited = 0; waited < SETTLE_TIMEOUT_MS; waited += SETTLE_STEP_MS) {
        problem = DeviceProblem(&isStarted);
        if (problem != 0 && problem != CM_PROB_DISABLED_) break;
        Sleep(SETTLE_STEP_MS);
    }
    Equal("problem", problem, CM_PROB_FAILED_ADD_);
    /* Windows XP's Plug and Play manager unloads the driver then; Windows
       2000's does when the next device that uses it goes. */
    if (g_isWindowsXp) Check(WaitForModule("xphidp.sys", FALSE), "minidriver-unloaded", problem);
    SetParameter(TEST_VALUE_FAIL_ADD, 0);
    /* The Plug and Play manager of neither system tries such a device again
       when it is disabled and enabled: a new one takes its place. */
    Check(SetupDiCallClassInstaller(DIF_REMOVE_, g_deviceSet, &g_deviceInfo) && CreateDevice() &&
          WaitForStart(TRUE, &problem), "new-device-starts", problem);
    BringBack("works-then", &found, 2);

    /* Windows XP's hidclass.sys starts the timers of all collections of a
       polled device whenever one of them starts, running ones included, and
       hangs on the damaged timer list: one collection there. */
    baseObjects = g_baseObjects - 2 + polledCollections;
    g_section = "polled-at-once/";
    if (Check(Restart(polledCollections, 1, 0, 0, 0), "start", GetLastError())) {
        Check(WaitForCollections(polledCollections, SETTLE_TIMEOUT_MS, &found) && PolledDeviceReads(&found, &error),
                "reads", error);
        SetPresence(FALSE);
        Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &found) && WaitForDeviceObjects(g_baseObjects - 2, &objects),
                "goes", objects);
        SetPresence(TRUE);
        Check(WaitForCollections(polledCollections, SETTLE_TIMEOUT_MS, &found) && PolledDeviceReads(&found, &error),
                "reads-again", error);
    }

    g_section = "polled-slowly/";
    if (Check(Restart(polledCollections, 1, 60, 0, 0), "start", GetLastError())) {
        READER stale;
        Check(WaitForCollections(polledCollections, SETTLE_TIMEOUT_MS, &found) && PolledDeviceReads(&found, &error),
                "reads", error);
        OpenReader(&stale, found.Path[0]);
        BeginRead(&stale);
        SetPresence(FALSE);
        Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &found), "goes", found.Count);
        EndRead(&stale, READ_TIMEOUT_MS);
        Info("waiting-read-error", stale.Error);
        BeginRead(&stale);
        EndRead(&stale, READ_TIMEOUT_MS);
        Equal("stale-read", stale.Error, ERROR_DEVICE_NOT_CONNECTED_);
        SetPresence(TRUE);
        Check(WaitForCollections(polledCollections, SETTLE_TIMEOUT_MS, &found) && PolledDeviceReads(&found, &error),
                "reads-again", error);
        SetPresence(FALSE);
        WaitForCollections(0, SETTLE_TIMEOUT_MS, &found);
        CloseReader(&stale);
        CheckNothingLeft("device-objects-gone", g_baseObjects - 2);
        SetPresence(TRUE);
        Check(WaitForCollections(polledCollections, SETTLE_TIMEOUT_MS, &found) && PolledDeviceReads(&found, &error),
                "reads-once-more", error);
        CheckNothingLeft("device-objects", baseObjects);
    }
    g_section = "";
}

/*---------------------------------------------------------------------------
  The stress run.
---------------------------------------------------------------------------*/
#define STRESS_CLIENTS          6
static volatile LONG g_stressStop, g_opens, g_reads, g_failedRequests, g_requests, g_presenceChanges, g_wrongReports;
static COLLECTIONS   g_stressCollections;
static BOOL          g_stressIsPolled;

/* A program that uses the device whether it is there or not. */
static DWORD WINAPI StressClient(PVOID parameter)
{
    DWORD seed = (DWORD)(ULONG_PTR)parameter * 7919UL + GetTickCount();
    while (!g_stressStop) {
        DWORD number = 1 + Random(&seed, 2), rounds = 1 + Random(&seed, 40);
        BYTE report[TEST_REPORT_BYTES];
        TEST_HID_ATTRIBUTES attributes;
        PVOID preparsed;
        READER reader;
        DWORD error;
        if (!OpenReader(&reader, g_stressCollections.Path[number - 1])) {
            Sleep(Random(&seed, 20));
            continue;
        }
        InterlockedIncrement(&g_opens);
        while (rounds-- != 0 && !g_stressStop) {
            BOOL ok = TRUE;
            InterlockedIncrement(&g_requests);
            switch (Random(&seed, 8)) {
            case 0: case 1: case 2:
                if (!reader.Pending) BeginRead(&reader);
                if (EndRead(&reader, Random(&seed, 60)) != 0) {
                    InterlockedIncrement(&g_reads);
                    if (reader.Report[0] != number) InterlockedIncrement(&g_wrongReports);
                }
                ok = reader.Error == 0;
                break;
            case 3:
                memset(report, (int)rounds, sizeof(report));
                report[0] = (BYTE)number;
                ok = WriteReport(reader.Handle, report, &error);
                break;
            case 4:
                memset(report, (int)rounds, sizeof(report));
                report[0] = (BYTE)number;
                ok = HidSetFeature(reader.Handle, report, sizeof(report)) && HidGetFeature(reader.Handle, report, sizeof(report));
                break;
            case 5:
                attributes.Size = sizeof(attributes);
                ok = HidGetAttributes(reader.Handle, &attributes);
                break;
            case 6:
                preparsed = NULL;
                ok = HidGetPreparsedData(reader.Handle, &preparsed);
                if (ok) HidFreePreparsedData(preparsed);
                break;
            default:
                if (reader.Pending) {                       /* given up by the thread that began it */
                    CancelIo(reader.Handle);
                    EndRead(&reader, READ_TIMEOUT_MS);
                    reader.Error = 0;
                } else {
                    ControlError(reader.Handle, IOCTL_HID_FLUSH_QUEUE_);
                }
                break;
            }
            if (!ok) {
                InterlockedIncrement(&g_failedRequests);
                if (Random(&seed, 3) != 0) break;           /* most programs give up, some go on asking */
            }
        }
        if (Random(&seed, 4) == 0) Sleep(Random(&seed, 100));   /* a handle kept for a while */
        CloseReader(&reader);
    }
    return 0;
}

static DWORD WINAPI StressPresence(PVOID parameter)
{
    DWORD seed = (DWORD)(ULONG_PTR)parameter * 104729UL + GetTickCount(), isPresent = TRUE;
    while (!g_stressStop) {
        isPresent = !isPresent;
        SetPresence(isPresent);
        InterlockedIncrement(&g_presenceChanges);
        switch (Random(&seed, 4)) {
        case 0:  break;                                     /* at once again */
        case 1:  Sleep(Random(&seed, 15)); break;
        case 2:  Sleep(Random(&seed, 120)); break;
        default: Sleep(isPresent ? Random(&seed, 900) : Random(&seed, 250)); break;
        }
    }
    return 0;
}

static void Stress(DWORD seconds, BOOL isPolled)
{
    static HANDLE threads[STRESS_CLIENTS + 1];
    COLLECTIONS found;
    DWORD index, objects = 0, error = 0, classBlocks, presenceBlocks, begun, problem = 0;
    BOOL works;

    if (!Check(WaitForCollections(2, SETTLE_TIMEOUT_MS, &g_stressCollections), "collections", 0)) return;
    /* On Windows 2000 a device's first collections are hidclass.sys's own,
       with a name each of them keeps in pool; those that come back have none.
       The pool is counted with the kind there will be at the end. */
    SetPresence(FALSE);
    if (!Check(WaitForCollections(0, SETTLE_TIMEOUT_MS, &found), "gone-once", found.Count)) return;
    SetPresence(TRUE);
    if (!Check(WaitForCollections(2, SETTLE_TIMEOUT_MS, &g_stressCollections), "back-once", 0)) return;
    WaitForDeviceObjects(g_baseObjects, &objects);
    Sleep(1000);
    classBlocks = PoolBlocks("HidC");
    presenceBlocks = PoolBlocks("ExHp");
    g_stressStop = g_opens = g_reads = g_failedRequests = g_requests = g_presenceChanges = g_wrongReports = 0;
    g_stressIsPolled = isPolled;
    if (!isPolled) SendAlways(10);
    for (index = 0; index < STRESS_CLIENTS + 1; index++)
        threads[index] = CreateThread(NULL, 0, index < STRESS_CLIENTS ? StressClient : StressPresence,
                                      (PVOID)(ULONG_PTR)(index + 1), 0, NULL);
    begun = GetTickCount();
    while (GetTickCount() - begun < seconds * 1000) Sleep(500);
    g_stressStop = 1;
    works = TRUE;
    for (index = 0; index < STRESS_CLIENTS + 1; index++) {
        if (WaitForSingleObject(threads[index], SETTLE_TIMEOUT_MS) != WAIT_OBJECT_0_) works = FALSE;
        CloseHandle(threads[index]);
    }
    if (!isPolled) SendAlways(0);
    Check(works, "threads-ended", seconds);
    Info("presence-changes", (DWORD)g_presenceChanges);
    Info("opens", (DWORD)g_opens);
    Info("requests", (DWORD)g_requests);
    Info("reports-read", (DWORD)g_reads);
    Info("requests-failed", (DWORD)g_failedRequests);
    Equal("wrong-reports", (DWORD)g_wrongReports, 0);

    SetPresence(TRUE);
    Check(WaitForCollections(2, SETTLE_TIMEOUT_MS, &found), "present", found.Count);
    CheckNothingLeft("device-objects", g_baseObjects);
    if (isPolled)
        Check(PolledDeviceReads(&found, &error), "works", error);
    else
        BringBack("works", &found, 2);
    Sleep(1000);
    if (classBlocks != 0xFFFFFFFF) {
        Equal("pool-of-hidclass", PoolBlocks("HidC"), classBlocks);
        Equal("pool-of-exntos", PoolBlocks("ExHp"), presenceBlocks);
    }
    /* And the device can still go and come as a whole. */
    Check(ChangeState(DICS_DISABLE_) && WaitForStart(FALSE, &problem) &&
            (g_isWindowsXp || WaitForModule("xphidp.sys", FALSE)) && ChangeState(DICS_ENABLE_) && WaitForStart(TRUE, &problem) &&
            WaitForCollections(2, SETTLE_TIMEOUT_MS, &found), "restart", problem);
}

/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
static BOOL LoadHidFunctions(void)
{
    HMODULE hid = LoadLibraryW(L"hid.dll");
    QuerySystemInformation = (NT_QUERY_SYSTEM_INFORMATION)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                                         "NtQuerySystemInformation");
    if (hid == NULL) return FALSE;
    HidGetAttributes = (HID_GET_ATTRIBUTES)GetProcAddress(hid, "HidD_GetAttributes");
    HidGetPreparsedData = (HID_GET_PREPARSED_DATA)GetProcAddress(hid, "HidD_GetPreparsedData");
    HidFreePreparsedData = (HID_FREE_PREPARSED_DATA)GetProcAddress(hid, "HidD_FreePreparsedData");
    HidSetFeature = (HID_REPORT_TRANSFER)GetProcAddress(hid, "HidD_SetFeature");
    HidGetFeature = (HID_REPORT_TRANSFER)GetProcAddress(hid, "HidD_GetFeature");
    HidGetProductString = (HID_REPORT_TRANSFER)GetProcAddress(hid, "HidD_GetProductString");
    HidGetCaps = (HID_GET_CAPS)GetProcAddress(hid, "HidP_GetCaps");
    return HidGetAttributes != NULL && HidGetPreparsedData != NULL && HidFreePreparsedData != NULL &&
           HidSetFeature != NULL && HidGetFeature != NULL && HidGetProductString != NULL && HidGetCaps != NULL &&
           QuerySystemInformation != NULL;
}

/* The number at the end of the command line: the stress run's seconds. */
static DWORD StressSeconds(void)
{
    const WCHAR *text = GetCommandLineW();
    DWORD length = WideLength(text), start, value = 0;
    while (length != 0 && text[length - 1] == ' ') length--;
    for (start = length; start != 0 && text[start - 1] >= '0' && text[start - 1] <= '9'; start--) {}
    if (start == length || start == 0 || text[start - 1] != ' ') return 0;
    for (; start < length; start++) value = value * 10 + (text[start] - '0');
    return value;
}

static void CheckRemovals(void)
{
    CheckRemoval(FALSE);
    g_section = "removal-late-close/";
    CheckRemoval(TRUE);
}

static void CheckUnderStress(void)
{
    DWORD seconds = StressSeconds();
    if (seconds != 0) Stress(seconds, FALSE);
}

static void CheckPolledUnderStress(void)
{
    DWORD seconds = StressSeconds();
    if (seconds == 0) return;
    g_section = "stress-polled-at-once/";
    if (Check(Restart(2, 1, 0, 0, 0), "start", GetLastError())) Stress(seconds / 2, TRUE);
    g_section = "stress-polled-slowly/";
    if (Check(Restart(2, 1, 25, 0, 0), "start", GetLastError())) Stress(seconds / 2, TRUE);
}

/* The groups after the first three. XPHIDT.EXE <name> runs one of them alone;
   without a name all run -- on Windows XP those before the first that makes
   its driver stay loaded (see the head of this file): the others are run by
   name there, one per start of the system. */
typedef struct {
    const WCHAR *Name;
    const char  *Section;
    void       (*Run)(void);
    BOOL         NeedsUsualDevice;      /* two collections, not polled, present, AddDevice succeeds */
    BOOL         LeavesXpDriverLoaded;
} TEST_GROUP;
static const TEST_GROUP kGroups[] = {
    { L"unloading",    "unloading/",    CheckUnloading,   TRUE,  FALSE },
    { L"variants",     "",              CheckVariants,    FALSE, FALSE },
    { L"start-absent", "start-absent/", CheckStartAbsent, FALSE, TRUE  },
    { L"toggling",     "toggling/",     CheckToggling,    TRUE,  TRUE  },
    { L"late-close",   "late-close/",   CheckLateClose,   TRUE,  TRUE  },
    { L"removal",      "removal/",      CheckRemovals,    TRUE,  TRUE  },
    { L"stress",       "stress/",       CheckUnderStress, TRUE,  TRUE  },
    { L"polled-stress", "",             CheckPolledUnderStress, FALSE, TRUE },
};
/* Whether the command line has the word `name`. */
static BOOL IsNamed(const WCHAR *name)
{
    const WCHAR *commandLine = GetCommandLineW();
    DWORD length = WideLength(name);
    int at;
    for (at = FindText(commandLine, name); at > 0; ) {
        if (commandLine[at - 1] == ' ' && (commandLine[at + length] == ' ' || commandLine[at + length] == 0)) return TRUE;
        commandLine += at + 1;
        at = FindText(commandLine, name);
    }
    return FALSE;
}
static BOOL GroupIsWanted(const TEST_GROUP *group)
{
    DWORD index;
    for (index = 0; index < sizeof(kGroups) / sizeof(kGroups[0]); index++)
        if (IsNamed(kGroups[index].Name)) return IsNamed(group->Name);
    return !g_isWindowsXp || !group->LeavesXpDriverLoaded;
}

static void RunChecks(void)
{
    COLLECTIONS collections;
    TEST_DEVICE_STATE state;
    DWORD begun = GetTickCount(), problem = 0, index;

    g_section = "install/";
    RemoveDeviceNodes();
    if (!InstallDevice()) return;
    if (!Check(WaitForStart(TRUE, &problem), "device-starts", problem)) return;
    if (!Check(WaitForCollections(2, INSTALL_TIMEOUT_MS, &collections), "collections-appear", GetTickCount() - begun)) {
        ExplainMissingCollections();
        return;
    }
    /* The system may start a collection anew once it has installed it. */
    do { Sleep(3000); QueryState(&state); g_baseObjects = state.DeviceObjects; Sleep(1000); }
    while (DeviceObjects() != g_baseObjects || !WaitForCollections(2, INSTALL_TIMEOUT_MS, &collections));
    Info("device-objects", g_baseObjects);
    Info("reads-held", state.ReadsHeld);
    g_isWindowsXp = *SYSTEM_MINOR_VERSION != 0;
    Info("system-is-windows-xp", (DWORD)g_isWindowsXp);

    g_section = "basic/";
    CheckIdentity(&collections);
    g_section = "absence/";
    CheckAbsence(&collections);
    g_section = "handles/";
    CheckOpenHandles(&collections);
    for (index = 0; index < sizeof(kGroups) / sizeof(kGroups[0]); index++) {
        const TEST_GROUP *group = &kGroups[index];
        if (!GroupIsWanted(group)) continue;
        g_section = group->Section;
        if (group->NeedsUsualDevice && !IsUsualDevice() && !Check(Restart(2, 0, 0, 0, 0), "start", GetLastError()))
            continue;
        group->Run();
    }
}

void __stdcall start(void)
{
    if (!LoadHidFunctions()) {
        Check(FALSE, "hid.dll", GetLastError());
    } else {
        RunChecks();
        g_section = "uninstall/";
        UninstallDevice();
        g_section = "";
    }
    Emit("XPHIDT: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
