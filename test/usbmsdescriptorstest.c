/*===========================================================================
  usbmsdescriptorstest.c -- MSDESC.EXE: on-target test of Microsoft's descriptors
                    of USB devices on Windows 2000 (modules/exntos/
                    exntos_usbmsdescriptors.c) and, for the reference answers, on
                    Windows XP.

  WHY
  ---
  A USB device can say of itself what Windows shall take it for, a player that
  it speaks MTP, for one. Windows XP makes an identifier of it, by which it finds the
  driver, and writes the device's settings into the registry; Windows 2000 does not ask
  until ExNtos.sys does.

  WHAT
  ----
  The devices are programs (harness/usb_test_devices.py), plugged into the test machine
  after this one has said that it is ready:

    1209:0001  a name and a second name, and four settings;
    1209:0002  refuses the question, as most devices do;
    1209:0003  answers nothing after the question until it is reset;
    1209:0004  two interfaces, each a function with its settings, the first with a name;
    1209:0005  two interfaces and one function that has them both;
    1209:0006  its descriptors are wrong: a name with small letters, settings that end
               too early;
    1209:0007  never answers the question.

  Checked for each: the compatible identifiers, all of them in their order; the settings
  in its registry key; what the registry says of the model; that the device still
  answers; and that Windows finds a driver by the device's own identifiers, in an INF
  that has nothing but these (MSDESCN.INF, next to this program).

  Windows installs the devices by their numbers (MSDESC.INF; neither INF has a driver
  file): a driver that is found by another identifier and has no signature is not
  installed without the wizard.

  Usage: MSDESC.EXE [/nodriver]   without the installation: for Windows XP, where a driver
                                  without a signature has to be allowed by hand.
  At the end the devices are removed; they come back with the next "scan for new hardware".
  One "MSDESC: PASS|FAIL|INFO <check> <value>" line per check (console and COM1), "MSDESC:
  READY" when the devices may be plugged in, and "MSDESC: RESULT pass=<n> fail=<m>"; the
  exit code is the number of failures.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  Windows' declarations.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, PVOID, HANDLE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HANDLE, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

#define STD_OUTPUT_HANDLE_              ((DWORD)-11)
#define GENERIC_READ_WRITE_             0xC0000000UL
#define GENERIC_WRITE_                  0x40000000UL
#define FILE_SHARE_ALL_                 3UL
#define OPEN_EXISTING_                  3UL
#define HKEY_CURRENT_USER_              ((HANDLE)0x80000001UL)
#define HKEY_LOCAL_MACHINE_             ((HANDLE)0x80000002UL)
#define KEY_READ_                       0x00020019UL
#define KEY_ALL_ACCESS_                 0x000F003FUL
#define REG_SZ_                         1UL
#define REG_BINARY_                     3UL
#define REG_DWORD_                      4UL
#define REG_MULTI_SZ_                   7UL
#define ERROR_FILE_NOT_FOUND_           2L

/* KUSER_SHARED_DATA.NtMinorVersion: 5.0 or 5.1, whatever a program is told. */
#define SYSTEM_MINOR_VERSION            (*(const volatile ULONG *)(ULONG_PTR)0x7FFE0270UL)

/* setupapi.h, cfgmgr32.h */
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
typedef struct { DWORD Size; TEST_GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } TEST_DEVINFO_DATA;
typedef struct { DWORD Size; TEST_GUID InterfaceClass; DWORD Flags; ULONG_PTR Reserved; } TEST_DEVICE_INTERFACE_DATA;
__declspec(dllimport) HANDLE  WINAPI SetupDiGetClassDevsW(const TEST_GUID *, LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInfo(HANDLE, DWORD, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceRegistryPropertyW(HANDLE, TEST_DEVINFO_DATA *, DWORD, PDWORD, BYTE *, DWORD,
                                                                       PDWORD);
__declspec(dllimport) HANDLE  WINAPI SetupDiOpenDevRegKey(HANDLE, TEST_DEVINFO_DATA *, DWORD, DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiCallClassInstaller(DWORD, HANDLE, TEST_DEVINFO_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiDestroyDeviceInfoList(HANDLE);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDeviceInterfaces(HANDLE, TEST_DEVINFO_DATA *, const TEST_GUID *, DWORD,
                                                                 TEST_DEVICE_INTERFACE_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceInterfaceDetailW(HANDLE, TEST_DEVICE_INTERFACE_DATA *, PVOID, DWORD, PDWORD,
                                                                      TEST_DEVINFO_DATA *);
#pragma pack(push, 1)
typedef struct {
    DWORD Size, Flags, FlagsEx;
    HANDLE Parent; PVOID MessageHandler, MessageContext; HANDLE FileQueue; ULONG_PTR Reserved; DWORD Reserved2;
    WCHAR DriverPath[260];
} TEST_INSTALL_PARAMS;
typedef struct {
    DWORD Size, DriverType; ULONG_PTR Reserved;
    WCHAR Description[256], Manufacturer[256], Provider[256];
    DWORD Date[2], Version[2];
} TEST_DRIVER_DATA;
#pragma pack(pop)
__declspec(dllimport) BOOL    WINAPI SetupDiGetDeviceInstallParamsW(HANDLE, TEST_DEVINFO_DATA *, TEST_INSTALL_PARAMS *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetDeviceInstallParamsW(HANDLE, TEST_DEVINFO_DATA *, TEST_INSTALL_PARAMS *);
__declspec(dllimport) BOOL    WINAPI SetupDiBuildDriverInfoList(HANDLE, TEST_DEVINFO_DATA *, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiEnumDriverInfoW(HANDLE, TEST_DEVINFO_DATA *, DWORD, DWORD, TEST_DRIVER_DATA *);
__declspec(dllimport) BOOL    WINAPI SetupCopyOEMInfW(LPCWSTR, LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, PDWORD, LPWSTR *);
__declspec(dllimport) DWORD   WINAPI CM_Get_Device_IDW(DWORD, LPWSTR, ULONG, ULONG);

#define DIGCF_PRESENT_                  0x00000002UL
#define DIGCF_ALLCLASSES_               0x00000004UL
#define DIGCF_DEVICEINTERFACE_          0x00000010UL
#define SPDRP_DEVICEDESC_               0x00000000UL
#define SPDIT_COMPATDRIVER_             2UL
#define DI_ENUMSINGLEINF_               0x00010000UL
#define SPDRP_COMPATIBLEIDS_            0x00000002UL
#define DIF_REMOVE_                     0x00000005UL
#define DICS_FLAG_GLOBAL_               1UL
#define DIREG_DEV_                      1UL
#define SPOST_NONE_                     0UL
#define CR_SUCCESS_                     0UL

#define TEXT_CHARACTERS                 500
#define PATH_CHARACTERS                 300
#define ARRIVAL_LIMIT_MS                180000      /* two devices wait five seconds each, and Windows installs nine */
#define ARRIVAL_STEP_MS                 500

/*---------------------------------------------------------------------------
  The devices, and what has to be there.
---------------------------------------------------------------------------*/
typedef struct {
    const char  *Name;                  /* in the report                                            */
    const WCHAR *Instance;              /* how the instance identifier begins                       */
    const WCHAR *ProductText;           /* the device's string 2; NULL for an interface             */
    DWORD        Product;
    const WCHAR *Compatible;            /* the compatible identifiers, a REG_MULTI_SZ               */
    BOOL         HasSettings;
    BYTE         Known[2];              /* what the registry says of the model                      */
    const WCHAR *Driver;                /* what MSDESCN.INF has for it, or NULL                     */
    BOOL         IsThere;
    BOOL         WasAsked;              /* ... for its string, at the hub it is plugged into        */
} EXPECTED_DEVICE;

#define MAKER                           L"USB\\VID_1209&"
#define CLASS_OF_FIRST_INTERFACE        L"USB\\Class_FF&SubClass_10&Prot_20\0USB\\Class_FF&SubClass_10\0USB\\Class_FF\0"
#define CLASS_OF_SECOND_INTERFACE       L"USB\\Class_FF&SubClass_11&Prot_21\0USB\\Class_FF&SubClass_11\0USB\\Class_FF\0"
#define NO_CLASS                        L"USB\\Class_00&SubClass_00&Prot_00\0USB\\Class_00&SubClass_00\0USB\\Class_00\0"
#define COMPOSITE                       L"USB\\DevClass_00&SubClass_00&Prot_00\0USB\\DevClass_00&SubClass_00\0" \
                                        L"USB\\DevClass_00\0USB\\COMPOSITE\0"
#define VENDOR_CODE                     0x5A

static EXPECTED_DEVICE g_devices[] = {
    { "named",       MAKER L"PID_0001\\", L"named", 1, L"USB\\MS_COMP_EXWNAMED&MS_SUBCOMP_SECOND_2\0USB\\MS_COMP_EXWNAMED\0"
                     CLASS_OF_FIRST_INTERFACE, TRUE, { 1, VENDOR_CODE }, L"Found by two names" },
    { "refused",     MAKER L"PID_0002\\", L"refused", 2, CLASS_OF_FIRST_INTERFACE, FALSE, { 0, 0 } },
    { "confused",    MAKER L"PID_0003\\", L"confused", 3, CLASS_OF_FIRST_INTERFACE, FALSE, { 0, 0 } },
    { "two",         MAKER L"PID_0004\\", L"two functions", 4, COMPOSITE, TRUE, { 1, VENDOR_CODE } },
    { "two-first",   MAKER L"PID_0004&MI_00\\", NULL, 4, L"USB\\MS_COMP_EXWFIRST\0" CLASS_OF_FIRST_INTERFACE, TRUE,
                     { 1, VENDOR_CODE }, L"The first function, found by its name" },
    { "two-second",  MAKER L"PID_0004&MI_01\\", NULL, 4, CLASS_OF_SECOND_INTERFACE, TRUE, { 1, VENDOR_CODE } },
    { "one",         MAKER L"PID_0005\\", L"one function", 5, L"USB\\MS_COMP_EXWWHOLE\0" NO_CLASS, FALSE, { 1, VENDOR_CODE },
                     L"Two interfaces, found by one name" },
    { "wrong",       MAKER L"PID_0006\\", L"a wrong name", 6, CLASS_OF_FIRST_INTERFACE, FALSE, { 1, VENDOR_CODE } },
    { "silent",      MAKER L"PID_0007\\", L"silent", 7, CLASS_OF_FIRST_INTERFACE, FALSE, { 0, 0 } },
};
#define DEVICE_COUNT                    (sizeof(g_devices) / sizeof(g_devices[0]))

/* The settings (PROPERTIES in harness/usb_test_devices.py). */
static const WCHAR kLabel[] = L"A device of ExWrapper's";
static const WCHAR kIcons[] = L"first.ico\0second.ico\0";
static const BYTE  kOdd[] = { 1, 2, 3 };
static const DWORD kNumber = 0x12345678;
static const struct { const char *Check; const WCHAR *Name; DWORD Type; const void *Data; DWORD Bytes; } kSettings[] = {
    { "label",  L"Label",  REG_SZ_,       kLabel,   sizeof(kLabel) },
    { "icons",  L"Icons",  REG_MULTI_SZ_, kIcons,   sizeof(kIcons) },
    { "odd",    L"Odd",    REG_BINARY_,   kOdd,     sizeof(kOdd) },
    { "number", L"Number", REG_DWORD_,    &kNumber, sizeof(kNumber) },
};
#define SETTING_COUNT                   (sizeof(kSettings) / sizeof(kSettings[0]))

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static const char *g_deviceName = "";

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

static BOOL Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "MSDESC: PASS " : "MSDESC: FAIL ");
    if (g_deviceName[0] != 0) { Emit(g_deviceName); Emit(" "); }
    Emit(check);
    Emit(" ");
    EmitDecimal(value);
    Emit("\r\n");
    return passed;
}
/* A check whose condition is evaluated before the value that is printed with
   it (a call's arguments come in the compiler's order). */
#define Check(condition, check, value) ({ BOOL passed_ = (condition); Verdict(passed_, check, (value)); })

/* A list of texts as one line, for a check that has failed. */
static void ShowList(const char *what, const WCHAR *list)
{
    char letter[2] = { 0, 0 };
    Emit("MSDESC: INFO "); Emit(g_deviceName); Emit(" "); Emit(what);
    for (; *list != 0; list++) {
        Emit(" \"");
        for (; *list != 0; list++) { letter[0] = *list < 0x80 ? (char)*list : '?'; Emit(letter); }
        Emit("\"");
    }
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Small helpers (no run-time library).
---------------------------------------------------------------------------*/
static WCHAR SmallLetter(WCHAR letter) { return letter >= 'A' && letter <= 'Z' ? (WCHAR)(letter + 32) : letter; }
/* ASCII case ignored: Windows 2000 writes "Vid_1209", Windows XP "VID_1209". */
static BOOL Begins(const WCHAR *text, const WCHAR *beginning)
{
    while (*beginning != 0) if (SmallLetter(*text++) != SmallLetter(*beginning++)) return FALSE;
    return TRUE;
}
static DWORD Length(const WCHAR *text) { DWORD length = 0; while (text[length] != 0) length++; return length; }
static BOOL SameText(const WCHAR *first, const WCHAR *second) { return Length(first) == Length(second) && Begins(first, second); }
static BOOL SameList(const WCHAR *first, const WCHAR *second)
{
    for (; *first != 0 && *second != 0; first += Length(first) + 1, second += Length(second) + 1)
        if (!SameText(first, second)) return FALSE;
    return *first == *second;
}
static BOOL SameBytes(const void *first, const void *second, DWORD count)
{
    while (count-- != 0) if (((const BYTE *)first)[count] != ((const BYTE *)second)[count]) return FALSE;
    return TRUE;
}
static void AppendText(WCHAR *path, const WCHAR *text)
{
    DWORD at = Length(path);
    while (at < PATH_CHARACTERS - 1 && *text != 0) path[at++] = *text++;
    path[at] = 0;
}
static BOOL HasSwitch(const WCHAR *name)
{
    const WCHAR *at;
    for (at = GetCommandLineW(); *at != 0; at++) if (Begins(at, name)) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  Before the devices come: the driver's INF, and Windows does not ask about its
  missing signature.
---------------------------------------------------------------------------*/
static const struct { HANDLE Root; const WCHAR *Key; } kSigningPolicies[] = {
    { HKEY_LOCAL_MACHINE_, L"SOFTWARE\\Microsoft\\Driver Signing" },
    { HKEY_CURRENT_USER_,  L"Software\\Microsoft\\Driver Signing" },
};
#define POLICY_COUNT                    (sizeof(kSigningPolicies) / sizeof(kSigningPolicies[0]))
static struct { BYTE Data[8]; DWORD Type, Bytes; BOOL WasThere; } g_formerPolicies[POLICY_COUNT];

static void AllowUnsignedDrivers(BOOL isAllowed)
{
    static const BYTE ignore = 0;
    HANDLE key;
    DWORD index;
    for (index = 0; index < POLICY_COUNT; index++) {
        if (RegCreateKeyExW(kSigningPolicies[index].Root, kSigningPolicies[index].Key, 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) != 0) continue;
        if (isAllowed) {
            g_formerPolicies[index].Bytes = sizeof(g_formerPolicies[index].Data);
            g_formerPolicies[index].WasThere = RegQueryValueExW(key, L"Policy", NULL, &g_formerPolicies[index].Type,
                                                                g_formerPolicies[index].Data, &g_formerPolicies[index].Bytes) == 0;
            RegSetValueExW(key, L"Policy", 0, REG_BINARY_, &ignore, sizeof(ignore));
        } else if (g_formerPolicies[index].WasThere) {
            RegSetValueExW(key, L"Policy", 0, g_formerPolicies[index].Type, g_formerPolicies[index].Data, g_formerPolicies[index].Bytes);
        } else RegDeleteValueW(key, L"Policy");
        RegCloseKey(key);
    }
}

/* A file next to this program. */
static void OwnFile(WCHAR *path, const WCHAR *name)
{
    DWORD length = GetModuleFileNameW(NULL, path, PATH_CHARACTERS - 20);
    while (length > 0 && path[length - 1] != '\\') length--;
    path[length] = 0;
    AppendText(path, name);
}

static WCHAR g_installedInf[PATH_CHARACTERS];           /* as Windows has named it, in its INF folder */
static void CopyInf(void)
{
    static WCHAR source[PATH_CHARACTERS];
    OwnFile(source, L"MSDESC.INF");
    Check(SetupCopyOEMInfW(source, NULL, SPOST_NONE_, 0, g_installedInf, PATH_CHARACTERS, NULL, NULL), "copy-inf", GetLastError());
}
static void DeleteInf(void)
{
    DWORD length = Length(g_installedInf);
    if (length < 4) return;
    DeleteFileW(g_installedInf);
    g_installedInf[length - 3] = 'P'; g_installedInf[length - 2] = 'N'; g_installedInf[length - 1] = 'F';
    DeleteFileW(g_installedInf);
}

/* What the registry says of a model: HKLM\SYSTEM\CurrentControlSet\Control\usbflags\120900010100. */
static void ModelKey(DWORD product, WCHAR *path)
{
    static const WCHAR kBegin[] = L"SYSTEM\\CurrentControlSet\\Control\\usbflags\\1209000";
    WCHAR digit[2] = { (WCHAR)('0' + product), 0 };
    path[0] = 0;
    AppendText(path, kBegin);
    AppendText(path, digit);
    AppendText(path, L"0100");
}
static void ForgetModels(void)
{
    static WCHAR path[PATH_CHARACTERS];
    DWORD product;
    for (product = 1; product <= 7; product++) {
        ModelKey(product, path);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, path);
    }
}

/*---------------------------------------------------------------------------
  The devices that are there.
---------------------------------------------------------------------------*/
typedef void (*DEVICE_VISITOR)(HANDLE set, TEST_DEVINFO_DATA *device, EXPECTED_DEVICE *expected);

static void VisitDevices(DEVICE_VISITOR visit)
{
    static WCHAR instance[PATH_CHARACTERS];
    HANDLE set = SetupDiGetClassDevsW(NULL, L"USB", NULL, DIGCF_PRESENT_ | DIGCF_ALLCLASSES_);
    TEST_DEVINFO_DATA device;
    DWORD index, which;
    if (set == INVALID_HANDLE_VALUE) return;
    for (index = 0; device.Size = sizeof(device), SetupDiEnumDeviceInfo(set, index, &device); index++) {
        if (CM_Get_Device_IDW(device.DevInst, instance, PATH_CHARACTERS, 0) != CR_SUCCESS_) continue;
        for (which = 0; which < DEVICE_COUNT; which++)
            if (Begins(instance, g_devices[which].Instance)) visit(set, &device, &g_devices[which]);
    }
    SetupDiDestroyDeviceInfoList(set);
}

static BOOL GetProperty(HANDLE set, TEST_DEVINFO_DATA *device, DWORD property, WCHAR *text)
{
    DWORD bytes = 0;
    text[0] = text[1] = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(set, device, property, NULL, (BYTE *)text, (TEXT_CHARACTERS - 2) * sizeof(WCHAR), &bytes)) return FALSE;
    text[bytes / sizeof(WCHAR)] = text[bytes / sizeof(WCHAR) + 1] = 0;
    return TRUE;
}

static BOOL g_withDriver;
static void NoteDevice(HANDLE set, TEST_DEVINFO_DATA *device, EXPECTED_DEVICE *expected)
{
    static WCHAR text[TEXT_CHARACTERS];
    /* With a driver: until Windows has installed it. */
    expected->IsThere = GetProperty(set, device, SPDRP_DEVICEDESC_, text) || !g_withDriver;
}
static BOOL AllAreThere(void)
{
    DWORD index, there = 0;
    for (index = 0; index < DEVICE_COUNT; index++) g_devices[index].IsThere = FALSE;
    VisitDevices(NoteDevice);
    for (index = 0; index < DEVICE_COUNT; index++) there += g_devices[index].IsThere;
    return there == DEVICE_COUNT;
}

/* Windows XP's own hub driver writes the first setting as often as the device has settings, and
   the others never (the header of exntos_usbmsdescriptors.c). */
static BOOL IsWrittenHere(DWORD setting)
{
    return setting == 0 || SYSTEM_MINOR_VERSION == 0;
}

static void CheckSettings(HANDLE key, BOOL hasSettings)
{
    static BYTE data[200];
    DWORD index, type, bytes, number = 0;
    for (index = 0; index < SETTING_COUNT; index++) {
        LONG error;
        bytes = sizeof(data);
        error = RegQueryValueExW(key, kSettings[index].Name, NULL, &type, data, &bytes);
        if (!hasSettings) number += error == 0;
        else if (!IsWrittenHere(index)) Check(error == ERROR_FILE_NOT_FOUND_, kSettings[index].Check, (DWORD)error);
        else Check(error == 0 && type == kSettings[index].Type && bytes == kSettings[index].Bytes &&
                   SameBytes(data, kSettings[index].Data, bytes), kSettings[index].Check, (DWORD)error);
    }
    if (!hasSettings) Check(number == 0, "no-settings", number);
    bytes = sizeof(number);
    Check(RegQueryValueExW(key, L"ExtPropDescSemaphore", NULL, &type, (BYTE *)&number, &bytes) == 0 && type == REG_DWORD_ && number == 1,
          "settings-were-asked-for", number);
}

/* What Windows finds for the device in MSDESCN.INF alone. */
static void CheckDriverSearch(HANDLE set, TEST_DEVINFO_DATA *device, const WCHAR *expectedDriver)
{
    static TEST_INSTALL_PARAMS parameters;
    static TEST_DRIVER_DATA driver;
    BOOL isFound;
    parameters.Size = sizeof(parameters);
    if (!Check(SetupDiGetDeviceInstallParamsW(set, device, &parameters), "driver-search-begins", GetLastError())) return;
    parameters.Flags |= DI_ENUMSINGLEINF_;
    OwnFile(parameters.DriverPath, L"MSDESCN.INF");
    driver.Size = sizeof(driver);
    driver.Description[0] = driver.Description[1] = 0;
    if (!Check(SetupDiSetDeviceInstallParamsW(set, device, &parameters) && SetupDiBuildDriverInfoList(set, device, SPDIT_COMPATDRIVER_),
               "driver-search", GetLastError())) return;
    isFound = SetupDiEnumDriverInfoW(set, device, SPDIT_COMPATDRIVER_, 0, &driver);
    if (!Check(expectedDriver != NULL ? isFound && SameText(driver.Description, expectedDriver) : !isFound, "driver-found-by-name", isFound))
        ShowList("driver", driver.Description);
}

static void CheckDevice(HANDLE set, TEST_DEVINFO_DATA *device, EXPECTED_DEVICE *expected)
{
    static WCHAR text[TEXT_CHARACTERS], path[PATH_CHARACTERS];
    BYTE known[8];
    DWORD type, bytes = sizeof(known);
    HANDLE key;

    g_deviceName = expected->Name;
    GetProperty(set, device, SPDRP_COMPATIBLEIDS_, text);
    if (!Check(SameList(text, expected->Compatible), "compatible-identifiers", 0)) {
        ShowList("are", text);
        ShowList("should be", expected->Compatible);
    }
    key = SetupDiOpenDevRegKey(set, device, DICS_FLAG_GLOBAL_, 0, DIREG_DEV_, KEY_READ_);
    if (Check(key != INVALID_HANDLE_VALUE, "its-key", GetLastError())) {
        CheckSettings(key, expected->HasSettings);
        RegCloseKey(key);
    }
    ModelKey(expected->Product, path);
    if (Check(RegOpenKeyExW(HKEY_LOCAL_MACHINE_, path, 0, KEY_READ_, &key) == 0, "the-model-is-known", expected->Product)) {
        Check(RegQueryValueExW(key, L"osvc", NULL, &type, known, &bytes) == 0 && type == REG_BINARY_ && bytes == 2 &&
              SameBytes(known, expected->Known, 2), "the-model's-answer", known[0]);
        RegCloseKey(key);
    }
    CheckDriverSearch(set, device, expected->Driver);
    g_deviceName = "";
}

static void RemoveDevice(HANDLE set, TEST_DEVINFO_DATA *device, EXPECTED_DEVICE *expected)
{
    (void)expected;
    SetupDiCallClassInstaller(DIF_REMOVE_, set, device);
}

/*---------------------------------------------------------------------------
  Whether each device still answers: its string 2, asked for through the hub it is
  plugged into. The hubs are found by the device interface that every hub's driver
  registers, a root hub's, too: with USB 1.1 and 2.0 controllers in one machine both
  drivers of Windows 2000 want the name HCD0 for theirs.
---------------------------------------------------------------------------*/
#define USB_GET_NODE_INFORMATION                0x00220408UL
#define USB_GET_NODE_CONNECTION_INFORMATION     0x0022040CUL
#define USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION 0x00220410UL
#define NODE_INFORMATION_PORTS                  6               /* HubDescriptor.bNumberOfPorts */
#define INTERFACE_DETAIL_SIZE                   6UL             /* sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) */
#pragma pack(push, 1)
typedef struct { DWORD Port; BYTE Descriptor[18], Rest[17 + 30 * 11]; } CONNECTION;
typedef struct { DWORD Port; BYTE Type, Request; WORD Value, Index, Length; BYTE Data[255]; } DESCRIPTOR_REQUEST;
#pragma pack(pop)
/* GUID_CLASS_USBHUB (usbiodef.h) */
static const TEST_GUID kUsbHubInterface = { 0xF18A0E88, 0xC30C, 0x11D0, { 0x88, 0x15, 0x00, 0xA0, 0xC9, 0x06, 0xBE, 0xD8 } };

static void CheckPort(HANDLE hub, DWORD port)
{
    static CONNECTION connection;
    static DESCRIPTOR_REQUEST request;
    DWORD returned = 0, index, letter;
    WORD maker, product;
    connection.Port = port;
    if (!DeviceIoControl(hub, USB_GET_NODE_CONNECTION_INFORMATION, &connection, sizeof(connection), &connection, sizeof(connection), &returned, NULL)) return;
    maker = (WORD)(connection.Descriptor[8] | connection.Descriptor[9] << 8);
    product = (WORD)(connection.Descriptor[10] | connection.Descriptor[11] << 8);
    for (index = 0; index < DEVICE_COUNT; index++) {
        const WCHAR *text = g_devices[index].ProductText;
        if (maker != 0x1209 || product != g_devices[index].Product || text == NULL) continue;
        request.Port = port;
        request.Type = 0x80; request.Request = 6; request.Value = 0x0302; request.Index = 0x0409; request.Length = sizeof(request.Data);
        g_deviceName = g_devices[index].Name;
        g_devices[index].WasAsked = TRUE;
        if (Check(DeviceIoControl(hub, USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, &request, sizeof(request), &request, sizeof(request), &returned, NULL),
                  "answers", GetLastError())) {
            for (letter = 0; text[letter] != 0 && request.Data[2 + 2 * letter] == text[letter] && request.Data[3 + 2 * letter] == 0; letter++) { }
            Check(text[letter] == 0 && request.Data[0] == 2 + 2 * letter, "answers-with-its-name", request.Data[0]);
        }
        g_deviceName = "";
    }
}

static void CheckAnswers(void)
{
    static struct { DWORD Size; WCHAR Path[PATH_CHARACTERS]; } detail;
    static BYTE node[80];
    TEST_DEVICE_INTERFACE_DATA hubInterface;
    DWORD number, returned, port;
    HANDLE hubs = SetupDiGetClassDevsW(&kUsbHubInterface, NULL, NULL, DIGCF_PRESENT_ | DIGCF_DEVICEINTERFACE_);

    if (!Check(hubs != INVALID_HANDLE_VALUE, "hubs", GetLastError())) return;
    hubInterface.Size = sizeof(hubInterface);
    for (number = 0; SetupDiEnumDeviceInterfaces(hubs, NULL, &kUsbHubInterface, number, &hubInterface); number++) {
        HANDLE hub;
        detail.Size = INTERFACE_DETAIL_SIZE;
        if (!SetupDiGetDeviceInterfaceDetailW(hubs, &hubInterface, &detail, sizeof(detail), NULL, NULL)) continue;
        hub = CreateFileW(detail.Path, GENERIC_READ_WRITE_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
        if (hub == INVALID_HANDLE_VALUE) continue;
        if (DeviceIoControl(hub, USB_GET_NODE_INFORMATION, node, sizeof(node), node, sizeof(node), &returned, NULL))
            for (port = 1; port <= node[NODE_INFORMATION_PORTS]; port++) CheckPort(hub, port);
        CloseHandle(hub);
    }
    SetupDiDestroyDeviceInfoList(hubs);
    for (number = 0; number < DEVICE_COUNT; number++) {
        if (g_devices[number].ProductText == NULL) continue;        /* a function of a composite device */
        g_deviceName = g_devices[number].Name;
        Check(g_devices[number].WasAsked, "found-at-a-hub", g_devices[number].Product);
    }
    g_deviceName = "";
}

/*---------------------------------------------------------------------------*/
void __stdcall start(void)
{
    DWORD began, index;

    g_withDriver = !HasSwitch(L"/nodriver");
    VisitDevices(RemoveDevice);                         /* left by an interrupted run */
    ForgetModels();
    if (g_withDriver) { AllowUnsignedDrivers(TRUE); CopyInf(); }
    Emit("MSDESC: READY\r\n");
    for (began = GetTickCount(); !AllAreThere() && GetTickCount() - began < ARRIVAL_LIMIT_MS; ) Sleep(ARRIVAL_STEP_MS);
    Emit("MSDESC: INFO seconds until they were there "); EmitDecimal((GetTickCount() - began) / 1000); Emit("\r\n");
    for (index = 0; index < DEVICE_COUNT; index++) {
        g_deviceName = g_devices[index].Name;
        Check(g_devices[index].IsThere, "is-there", 0);
    }
    g_deviceName = "";
    VisitDevices(CheckDevice);
    CheckAnswers();
    VisitDevices(RemoveDevice);
    if (g_withDriver) { DeleteInf(); AllowUnsignedDrivers(FALSE); }
    Emit("MSDESC: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
