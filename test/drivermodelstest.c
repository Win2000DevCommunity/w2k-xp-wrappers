/*===========================================================================
  drivermodelstest.c -- DRVMODEL.EXE: on-target test of what the search for drivers
               finds in an INF whose devices are in a section of its own for the
               system (TargetOSVersion), and of SetupDiGetActualSectionToInstallEx.

  Most INFs written since Windows XP name such sections:

      [Manufacturer]
      %Maker% = Models, NTx86.5.1, NTamd64

  Windows XP reads [Models.NTx86.5.1]; Windows 2000 reads [Models], finds none, and says
  that there is no driver for the device. ExWrapper gives Windows 2000's setupapi Windows
  XP's section (modules/exsetup/exsetup_infmodels.c, exsetup_infview.c).

  WHAT IS TESTED
  --------------
    models-*    INFs made here, for a device of their own. For each, the program makes a
                device information set with the device in it -- in memory, nothing is
                installed --, has setupapi build the list of drivers from that INF
                alone, and compares the names of the drivers found. Each name says
                which section it is from. The INFs come as ANSI and as Unicode text.
    folder-*    the same with one INF put into the INF folder under a name of its own,
                found among all others: once from its text, and once from the compiled
                form (.PNF) that setupapi makes of it. Both files are deleted again.
    section-*   SetupDiGetActualSectionToInstallExW / A: the forms of an install
                section, for the running system and for others, buffers too small, and
                mistakes.

  The expected answers are Windows XP's: the program passes on Windows XP SP3, too. Where
  an INF has a section for Windows 2000, Windows 2000 with ExWrapper takes that one.

  Output: "DRVMODEL: PASS|FAIL <check> ..." on the console and COM1, at the end
  "DRVMODEL: RESULT pass=<n> fail=<m>". Exit code: the number of failures.
===========================================================================*/
#include "excore.h"

typedef HANDLE HDEVINFO_;
typedef struct TEST_GUID { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;

/* setupapi.h, packed as it is for 32-bit programs. */
#pragma pack(push, 1)
typedef struct TEST_DEVICE { DWORD size; TEST_GUID classGuid; DWORD instance; ULONG_PTR reserved; } TEST_DEVICE;
typedef struct TEST_INSTALL_PARAMETERS {                 /* SP_DEVINSTALL_PARAMS_W */
    DWORD size, flags, flagsEx; HANDLE parentWindow; PVOID messageHandler, messageContext, fileQueue;
    ULONG_PTR classInstallReserved; DWORD reserved; WCHAR driverPath[260];
} TEST_INSTALL_PARAMETERS;
typedef struct TEST_DRIVER {                             /* SP_DRVINFO_DATA_V1_W   */
    DWORD size, driverType; ULONG_PTR reserved; WCHAR description[256], manufacturer[256], provider[256];
} TEST_DRIVER;
#pragma pack(pop)
typedef struct TEST_PLATFORM {                           /* SP_ALTPLATFORM_INFO_V2 */
    DWORD size, platform, majorVersion, minorVersion; WORD processor, flags; DWORD firstMajorVersion, firstMinorVersion;
} TEST_PLATFORM;

#define REPORT_PREFIX                       "DRVMODEL: "
#define LINE_CAPACITY                       480
#define TEXT_CAPACITY                       4096
#define PATH_CAPACITY                       300

#define GENERIC_WRITE_                      0x40000000UL
#define CREATE_ALWAYS_                      2UL
#define OPEN_EXISTING_                      3UL
#define INVALID_FILE_ATTRIBUTES_            0xFFFFFFFFUL
#define DICD_GENERATE_ID_                   1
#define SPDRP_HARDWAREID_                   1
#define SPDIT_COMPATDRIVER_                 2
#define DI_ENUMSINGLEINF_                   0x00010000UL
#define INF_STYLE_WIN4_                     2
#define ERROR_INSUFFICIENT_BUFFER_          122
#define ERROR_INVALID_PARAMETER_            87
#define ERROR_SECTION_NAME_TOO_LONG_        0xE0000002UL

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

__declspec(dllimport) HDEVINFO_ WINAPI SetupDiCreateDeviceInfoList(const TEST_GUID *, HANDLE);
__declspec(dllimport) BOOL    WINAPI SetupDiCreateDeviceInfoW(HDEVINFO_, LPCWSTR, const TEST_GUID *, LPCWSTR, HANDLE, DWORD, TEST_DEVICE *);
__declspec(dllimport) BOOL    WINAPI SetupDiSetDeviceRegistryPropertyW(HDEVINFO_, TEST_DEVICE *, DWORD, const BYTE *, DWORD);
__declspec(dllimport) BOOL    WINAPI SetupDiDestroyDeviceInfoList(HDEVINFO_);
__declspec(dllimport) HANDLE  WINAPI SetupOpenInfFileW(LPCWSTR, LPCWSTR, DWORD, UINT *);
__declspec(dllimport) VOID    WINAPI SetupCloseInfFile(HANDLE);

/* Looked up, so that the program says what is missing instead of not starting. */
static BOOL (WINAPI *g_buildDriverInfoList)(HDEVINFO_, TEST_DEVICE *, DWORD);
static BOOL (WINAPI *g_enumDriverInfo)(HDEVINFO_, TEST_DEVICE *, DWORD, DWORD, TEST_DRIVER *);
static BOOL (WINAPI *g_getInstallParameters)(HDEVINFO_, TEST_DEVICE *, TEST_INSTALL_PARAMETERS *);
static BOOL (WINAPI *g_setInstallParameters)(HDEVINFO_, TEST_DEVICE *, TEST_INSTALL_PARAMETERS *);
static BOOL (WINAPI *g_getActualSectionW)(HANDLE, LPCWSTR, const TEST_PLATFORM *, LPWSTR, DWORD, DWORD *, LPWSTR *, PVOID);
static BOOL (WINAPI *g_getActualSectionA)(HANDLE, LPCSTR, const TEST_PLATFORM *, LPSTR, DWORD, DWORD *, LPSTR *, PVOID);

/* KUSER_SHARED_DATA.NtMinorVersion: 0 on Windows 2000, 1 on Windows XP, whatever a program is told. */
#define IS_WINDOWS_2000                     (*(const volatile ULONG *)0x7FFE0270 == 0)

/* A class of its own, which no INF of Windows has. */
static const TEST_GUID kTestClass = { 0x2F6B3C51, 0x7D1E, 0x4A0B, { 0x9C, 0x55, 0x1E, 0x0A, 0x6B, 0x77, 0x20, 0x01 } };
#define TEST_CLASS_TEXT                     "{2F6B3C51-7D1E-4A0B-9C55-1E0A6B772001}"
#define TEST_HARDWARE_ID                    "ExWrapper\\ModelsTest"

static int   g_passed, g_failed;
static char  g_serialLine[LINE_CAPACITY + 2];
static ULONG g_serialLineLength;

/*---------------------------------------------------------------------------
  Output: the console and COM1, without the C runtime.
---------------------------------------------------------------------------*/
static void WriteSerialLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Print(const char *text)
{
    DWORD length = 0, written, index;
    while (text[length]) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (index = 0; index < length; index++) {
        g_serialLine[g_serialLineLength++] = text[index];
        if (text[index] == '\n' || g_serialLineLength == LINE_CAPACITY) WriteSerialLine();
    }
}

static void PrintNumber(ULONG value)
{
    char digits[12];
    int place = 11;
    digits[place] = 0;
    do { digits[--place] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Print(digits + place);
}

static BOOL AreEqual(const char *first, const char *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static BOOL Check(const char *check, const char *name, const char *got, const char *wanted)
{
    BOOL passed = AreEqual(got, wanted);
    if (passed) g_passed++; else g_failed++;
    Print(REPORT_PREFIX); Print(passed ? "PASS " : "FAIL "); Print(check); Print(" "); Print(name);
    Print(" \""); Print(got); Print("\"");
    if (!passed) { Print(" instead of \""); Print(wanted); Print("\""); }
    Print("\r\n");
    return passed;
}

/*---------------------------------------------------------------------------
  Texts and files.
---------------------------------------------------------------------------*/
static char *AppendText(char *to, const char *text)
{
    while (*text) *to++ = *text++;
    *to = 0;
    return to;
}

static WCHAR *AppendWide(WCHAR *to, const char *text)
{
    while (*text) *to++ = (WCHAR)(BYTE)*text++;
    *to = 0;
    return to;
}

/* Of names made of ASCII characters only. */
static char *AppendNarrowed(char *to, const WCHAR *text)
{
    while (*text) *to++ = (char)*text++;
    *to = 0;
    return to;
}

static WCHAR *EndOf(WCHAR *text) { while (*text) text++; return text; }

static BOOL WriteTextFile(const WCHAR *path, const char *text, BOOL asUnicode)
{
    static WCHAR wide[TEXT_CAPACITY + 1];
    HANDLE file = CreateFileW(path, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
    DWORD length = 0, written;
    BOOL isWritten;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    while (text[length]) length++;
    if (asUnicode) { wide[0] = 0xFEFF; AppendWide(wide + 1, text); }
    isWritten = asUnicode ? WriteFile(file, wide, (length + 1) * sizeof(WCHAR), &written, NULL) : WriteFile(file, text, length, &written, NULL);
    CloseHandle(file);
    return isWritten;
}

/*---------------------------------------------------------------------------
  The drivers an INF has for the test's device.
---------------------------------------------------------------------------*/
/* The names of the drivers found, each followed by ';', in the order they are listed. */
static void FindDrivers(const WCHAR *infPath, char *found)
{
    static TEST_INSTALL_PARAMETERS parameters;
    static TEST_DRIVER driver;
    static WCHAR hardwareIds[sizeof(TEST_HARDWARE_ID) + 1];
    HDEVINFO_ set = SetupDiCreateDeviceInfoList(&kTestClass, NULL);
    TEST_DEVICE device;
    ULONG index;

    *found = 0;
    device.size = sizeof(device);
    parameters.size = sizeof(parameters);
    *(AppendWide(hardwareIds, TEST_HARDWARE_ID) + 1) = 0;               /* a list with one entry */
    if (set == INVALID_HANDLE_VALUE) { AppendText(found, "no set"); return; }
    if (!SetupDiCreateDeviceInfoW(set, L"ExWrapperModelsTest", &kTestClass, NULL, NULL, DICD_GENERATE_ID_, &device)) AppendText(found, "no device");
    else if (!SetupDiSetDeviceRegistryPropertyW(set, &device, SPDRP_HARDWAREID_, (const BYTE *)hardwareIds, sizeof(hardwareIds))) AppendText(found, "no hardware ID");
    else if (!g_getInstallParameters(set, &device, &parameters)) AppendText(found, "no parameters");
    else {
        if (infPath != NULL) { parameters.flags |= DI_ENUMSINGLEINF_; EndOf(parameters.driverPath)[0] = 0; }
        for (index = 0; infPath != NULL && (parameters.driverPath[index] = infPath[index]) != 0; index++) { }
        if (!g_setInstallParameters(set, &device, &parameters)) AppendText(found, "parameters refused");
        else if (!g_buildDriverInfoList(set, &device, SPDIT_COMPATDRIVER_)) AppendText(found, "no list");
        else for (index = 0; ; index++) {
            driver.size = sizeof(driver);
            if (!g_enumDriverInfo(set, &device, SPDIT_COMPATDRIVER_, index, &driver)) break;
            found = AppendText(AppendNarrowed(found, driver.description), ";");
        }
    }
    SetupDiDestroyDeviceInfoList(set);
}

/* An INF with these lines in [Manufacturer] and, for each section named, one device whose
   driver has the section's name. Sections are separated by blanks; one ending with '!' has no
   device. */
static void ComposeInf(char *text, const char *manufacturers, const char *sections)
{
    text = AppendText(text, "; a test of ExWrapper's, for no real device\r\n[Version]\r\nSignature=\"$Windows NT$\"\r\n"
                            "Class=ExWrapperTest\r\nClassGUID=" TEST_CLASS_TEXT "\r\nProvider=%Maker%\r\n"
                            "DriverVer=01/01/2007,1.0.0.0\r\n\r\n[Manufacturer]\r\n");
    text = AppendText(AppendText(text, manufacturers), "\r\n");
    while (*sections) {
        const char *name = sections;
        ULONG length = 0, index;
        while (name[length] != 0 && name[length] != ' ' && name[length] != '!') length++;
        text = AppendText(text, "\r\n[");
        for (index = 0; index < length; index++) *text++ = name[index];
        text = AppendText(text, "]\r\n");
        sections += length;
        if (*sections == '!') {
            sections++;
        } else {
            *text++ = '"';
            for (index = 0; index < length; index++) *text++ = name[index];
            text = AppendText(text, "\"=Install, " TEST_HARDWARE_ID "\r\n");
        }
        while (*sections == ' ') sections++;
    }
    AppendText(text, "\r\n[Install]\r\n\r\n[Strings]\r\nMaker=\"ExWrapper Test\"\r\nName=\"Models\"\r\n");
}

/* What Windows XP finds; what Windows 2000 finds where that is something else. */
static const struct { const char *Name, *Manufacturers, *Sections, *WindowsXp, *Windows2000; } kInfs[] = {
    { "undecorated",        "%Maker%=Models",                       "Models",                                    "Models;", NULL },
    { "processor",          "%Maker%=Models,NTx86",                 "Models.NTx86",                              "Models.NTx86;", NULL },
    { "windows-nt",         "%Maker%=Models,NT",                    "Models.NT",                                 "Models.NT;", NULL },
    { "version",            "%Maker%=Models,NTx86.5.1",             "Models.NTx86.5.1",                          "Models.NTx86.5.1;", NULL },
    { "version-first",      "%Maker%=Models,NTx86.5.1,NTamd64",     "Models.NTx86.5.1 Models.NTamd64",           "Models.NTx86.5.1;", NULL },
    { "processor-last",     "%Maker%=Models,NTamd64,NTx86",         "Models.NTx86 Models.NTamd64",               "Models.NTx86;", NULL },
    { "hexadecimal",        "%Maker%=Models,NTx86.5.1.0x00000001",  "Models.NTx86.5.1.0x00000001",               "Models.NTx86.5.1.0x00000001;", NULL },
    { "empty-for-2000",     "%Maker%=Models,NTx86.5.1",             "Models! Models.NTx86.5.1",                  "Models.NTx86.5.1;", NULL },
    { "for-both",           "%Maker%=Models,NTx86.5.1",             "Models Models.NTx86.5.1",                   "Models.NTx86.5.1;", "Models;" },
    { "general-and-newer",  "%Maker%=Models,NTx86,NTx86.5.1",       "Models.NTx86 Models.NTx86.5.1",             "Models.NTx86.5.1;", "Models.NTx86;" },
    { "newer-only",         "%Maker%=Models,NTx86,NTx86.5.1",       "Models.NTx86! Models.NTx86.5.1",            "Models.NTx86.5.1;", NULL },
    { "exacter",            "%Maker%=Models,NTx86.5.1,NT.5.1",      "Models.NTx86.5.1 Models.NT.5.1",            "Models.NTx86.5.1;", NULL },
    { "for-vista",          "%Maker%=Models,NTx86.6.0",             "Models.NTx86.6.0",                          "", NULL },
    { "for-a-server",       "%Maker%=Models,NTx86.5.1.3",           "Models.NTx86.5.1.3",                        "", NULL },
    { "other-processor",    "%Maker%=Models,NTamd64",               "Models.NTamd64",                            "", NULL },
    { "quoted",             "%Maker%=\"Models\",\"NTx86\"",         "Models.NTx86",                              "Models.NTx86;", NULL },
    { "a-string",           "%Maker%=%Name%,NTx86",                 "Models.NTx86",                              "Models.NTx86;", NULL },
    { "goes-on",            "%Maker%=Models, \\ ; more\r\n  NTamd64, \\\r\n\tNTx86", "Models.NTx86",             "Models.NTx86;", NULL },
    { "two-makers",         "%Maker%=First,NTx86\r\n\"Another\"=Second,NTx86.5.1", "First.NTx86 Second.NTx86.5.1", "First.NTx86;Second.NTx86.5.1;", NULL },
};

/* The names in `list`, whatever their order: setupapi lists drivers of the same rank by chance
   of its own. */
static BOOL HaveSameNames(const char *list, const char *wanted)
{
    const char *name = wanted;
    ULONG listLength = 0, wantedLength = 0;
    while (list[listLength]) listLength++;
    while (wanted[wantedLength]) wantedLength++;
    while (*name && listLength == wantedLength) {
        ULONG length = 0, at, index;
        while (name[length] != ';') length++;
        for (at = 0; at + length < listLength; at++) {
            if (at != 0 && list[at - 1] != ';') continue;
            for (index = 0; index <= length && list[at + index] == name[index]; index++) { }
            if (index > length) break;
        }
        if (at + length >= listLength) return FALSE;
        name += length + 1;
    }
    return listLength == wantedLength;
}

static void TestInfs(void)
{
    static char text[TEXT_CAPACITY], found[1024];
    static WCHAR path[PATH_CAPACITY];
    ULONG index;
    int asUnicode;

    GetTempPathW(PATH_CAPACITY - 20, path);
    AppendWide(EndOf(path), "exwmodel.inf");
    for (index = 0; index < sizeof(kInfs) / sizeof(kInfs[0]); index++) {
        const char *wanted = IS_WINDOWS_2000 && kInfs[index].Windows2000 != NULL ? kInfs[index].Windows2000 : kInfs[index].WindowsXp;
        ComposeInf(text, kInfs[index].Manufacturers, kInfs[index].Sections);
        for (asUnicode = 0; asUnicode < 2; asUnicode++) {
            if (!WriteTextFile(path, text, asUnicode)) { Check("models", kInfs[index].Name, "no file", ""); continue; }
            FindDrivers(path, found);
            Check(asUnicode ? "models-unicode" : "models-ansi", kInfs[index].Name, HaveSameNames(found, wanted) ? wanted : found, wanted);
        }
    }
    DeleteFileW(path);
}

static void TestInfFolder(void)
{
    static char text[TEXT_CAPACITY], found[1024];
    static WCHAR path[PATH_CAPACITY], compiled[PATH_CAPACITY];

    GetWindowsDirectoryW(path, PATH_CAPACITY - 30);
    AppendWide(EndOf(path), "\\inf\\exwmodel.inf");
    GetWindowsDirectoryW(compiled, PATH_CAPACITY - 30);
    AppendWide(EndOf(compiled), "\\inf\\exwmodel.pnf");
    DeleteFileW(compiled);
    ComposeInf(text, "%Maker%=Models,NTx86.5.1", "Models.NTx86.5.1");
    if (!WriteTextFile(path, text, FALSE)) { Check("folder", "file", "no file", ""); return; }
    FindDrivers(NULL, found);
    Check("folder-text", "version", found, "Models.NTx86.5.1;");
    Check("folder-compiled", "is-made", GetFileAttributesW(compiled) != INVALID_FILE_ATTRIBUTES_ ? "yes" : "no", "yes");
    FindDrivers(NULL, found);
    Check("folder-compiled", "version", found, "Models.NTx86.5.1;");
    DeleteFileW(compiled);
    DeleteFileW(path);
}

/*---------------------------------------------------------------------------
  The forms of an install section.
---------------------------------------------------------------------------*/
static const char kSectionsInf[] =
    "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
    "[Both.NTx86]\r\na=b\r\n[Both.NT]\r\na=b\r\n[Both]\r\na=b\r\n"
    "[OnlyNT.NT]\r\na=b\r\n[OnlyNT]\r\na=b\r\n"
    "[Plain]\r\na=b\r\n"
    "[Empty.NTx86]\r\n[Empty]\r\na=b\r\n"
    "[Other.NTamd64]\r\na=b\r\n[Other.NTIA64]\r\na=b\r\n[Other.Win]\r\na=b\r\n[Other.NT]\r\na=b\r\n";

/* The platform asked for: NULL stands for the running system. */
static const TEST_PLATFORM kAmd64      = { sizeof(TEST_PLATFORM), 2, 5, 2, 9, 0, 5, 1 };
static const TEST_PLATFORM kItanium    = { sizeof(TEST_PLATFORM), 2, 5, 1, 6, 0, 5, 1 };
static const TEST_PLATFORM kOldSize    = { 20, 2, 5, 0, 0, 0, 0, 0 };
static const TEST_PLATFORM kWindows98  = { sizeof(TEST_PLATFORM), 1, 4, 10, 0, 0, 0, 0 };
static const TEST_PLATFORM kNoSize     = { 0, 2, 5, 1, 0, 0, 0, 0 };
static const TEST_PLATFORM kNoProcessor = { sizeof(TEST_PLATFORM), 2, 5, 1, 1, 0, 0, 0 };

static const struct { const char *Name, *Section; const TEST_PLATFORM *Platform; const char *Wanted; ULONG Error; } kSections[] = {
    { "processor",          "Both",     NULL,          "Both.NTx86|.NTx86",    0 },
    { "windows-nt",         "OnlyNT",   NULL,          "OnlyNT.NT|.NT",        0 },
    { "as-it-is",           "Plain",    NULL,          "Plain|",               0 },
    { "without-lines",      "Empty",    NULL,          "Empty.NTx86|.NTx86",   0 },
    { "not-there",          "Nothing",  NULL,          "Nothing|",             0 },
    { "other-case",         "both",     NULL,          "both.NTx86|.NTx86",    0 },
    { "amd64",              "Other",    &kAmd64,       "Other.NTAMD64|.NTAMD64", 0 },
    { "itanium",            "Other",    &kItanium,     "Other.NTIA64|.NTIA64", 0 },
    { "amd64-has-none",     "Both",     &kAmd64,       "Both.NT|.NT",          0 },
    { "old-size",           "Both",     &kOldSize,     "Both.NTx86|.NTx86",    0 },
    { "windows-98",         "Other",    &kWindows98,   "Other.Win|.Win",       0 },
    { "windows-98-none",    "Both",     &kWindows98,   "Both|",                0 },
    { "wrong-size",         "Both",     &kNoSize,      "",                     ERROR_INVALID_PARAMETER_ },
    { "unknown-processor",  "Both",     &kNoProcessor, "",                     ERROR_INVALID_PARAMETER_ },
};

static char *AppendError(char *to, ULONG error)
{
    char digits[12];
    int place = 11;
    digits[place] = 0;
    do { digits[--place] = (char)('0' + error % 10); error /= 10; } while (error != 0);
    return AppendText(AppendText(to, "error "), digits + place);
}

static void TestSections(void)
{
    static WCHAR path[PATH_CAPACITY], wideName[300], wide[300];
    static char narrow[300], got[700], wanted[700], longName[300];
    WCHAR *wideExtension;
    char *extension;
    DWORD needed;
    HANDLE inf;
    ULONG index;
    BOOL isFound;

    GetTempPathW(PATH_CAPACITY - 20, path);
    AppendWide(EndOf(path), "exwsect.inf");
    inf = WriteTextFile(path, kSectionsInf, FALSE) ? SetupOpenInfFileW(path, NULL, INF_STYLE_WIN4_, NULL) : INVALID_HANDLE_VALUE;
    if (inf == INVALID_HANDLE_VALUE) { Check("section", "inf", "not opened", ""); return; }
    for (index = 0; index < sizeof(kSections) / sizeof(kSections[0]); index++) {
        if (kSections[index].Error != 0) AppendError(wanted, kSections[index].Error); else AppendText(wanted, kSections[index].Wanted);

        AppendWide(wideName, kSections[index].Section);
        wide[0] = 0; wideExtension = NULL; needed = 0;
        isFound = g_getActualSectionW(inf, wideName, kSections[index].Platform, wide, 300, &needed, &wideExtension, NULL);
        if (!isFound) AppendError(got, GetLastError());
        else if (needed != (DWORD)(EndOf(wide) - wide) + 1) AppendText(got, "another size");
        else AppendNarrowed(AppendText(AppendNarrowed(got, wide), "|"), wideExtension != NULL ? wideExtension : L"");
        Check("section-unicode", kSections[index].Name, got, wanted);

        narrow[0] = 0; extension = NULL;
        isFound = g_getActualSectionA(inf, kSections[index].Section, kSections[index].Platform, narrow, 300, &needed, &extension, NULL);
        if (!isFound) AppendError(got, GetLastError());
        else AppendText(AppendText(AppendText(got, narrow), "|"), extension != NULL ? extension : "");
        Check("section-ansi", kSections[index].Name, got, wanted);
    }

    /* A buffer too small: the size it needs. None at all: that is how one asks for it. */
    needed = 0;
    isFound = g_getActualSectionW(inf, L"Both", NULL, wide, 10, &needed, NULL, NULL);
    Check("section-unicode", "small-buffer", !isFound && GetLastError() == ERROR_INSUFFICIENT_BUFFER_ && needed == 11 ? "refused" : "taken", "refused");
    isFound = g_getActualSectionW(inf, L"Both", NULL, wide, 11, &needed, NULL, NULL);
    Check("section-unicode", "just-enough", isFound && needed == 11 ? "taken" : "refused", "taken");
    needed = 0;
    isFound = g_getActualSectionW(inf, L"Both", NULL, NULL, 0, &needed, NULL, NULL);
    Check("section-unicode", "size-only", isFound && needed == 11 ? "taken" : "refused", "taken");
    needed = 0;
    isFound = g_getActualSectionA(inf, "Both", NULL, narrow, 10, &needed, NULL, NULL);
    Check("section-ansi", "small-buffer", !isFound && GetLastError() == ERROR_INSUFFICIENT_BUFFER_ && needed == 11 ? "refused" : "taken", "refused");
    isFound = g_getActualSectionW(inf, L"Both", NULL, wide, 300, &needed, NULL, &needed);
    Check("section-unicode", "reserved", !isFound && GetLastError() == ERROR_INVALID_PARAMETER_ ? "refused" : "taken", "refused");

    /* Names that leave no room for an addition, and one that is too long. */
    for (index = 0; index < 255; index++) { longName[index] = 'x'; wideName[index] = L'x'; }
    wideName[255] = 0;
    isFound = g_getActualSectionW(inf, wideName, NULL, wide, 300, &needed, &wideExtension, NULL);
    Check("section-unicode", "too-long", !isFound && GetLastError() == ERROR_SECTION_NAME_TOO_LONG_ ? "refused" : "taken", "refused");
    wideName[254] = 0;
    isFound = g_getActualSectionW(inf, wideName, NULL, wide, 300, &needed, &wideExtension, NULL);
    Check("section-unicode", "longest", isFound && needed == 255 && wideExtension == NULL ? "as it is" : "something else", "as it is");

    SetupCloseInfFile(inf);
    DeleteFileW(path);
}

void start(void)
{
    HMODULE library = LoadLibraryA("setupapi.dll");

    Print(REPORT_PREFIX "start\r\n");
    *(FARPROC *)&g_buildDriverInfoList = GetProcAddress(library, "SetupDiBuildDriverInfoList");
    *(FARPROC *)&g_enumDriverInfo = GetProcAddress(library, "SetupDiEnumDriverInfoW");
    *(FARPROC *)&g_getInstallParameters = GetProcAddress(library, "SetupDiGetDeviceInstallParamsW");
    *(FARPROC *)&g_setInstallParameters = GetProcAddress(library, "SetupDiSetDeviceInstallParamsW");
    *(FARPROC *)&g_getActualSectionW = GetProcAddress(library, "SetupDiGetActualSectionToInstallExW");
    *(FARPROC *)&g_getActualSectionA = GetProcAddress(library, "SetupDiGetActualSectionToInstallExA");
    if (g_buildDriverInfoList != NULL && g_enumDriverInfo != NULL && g_getInstallParameters != NULL && g_setInstallParameters != NULL) {
        TestInfs();
        TestInfFolder();
    } else {
        Check("models", "functions", "missing", "there");
    }
    if (g_getActualSectionW != NULL && g_getActualSectionA != NULL) TestSections();
    else Check("section", "functions", "missing", "there");
    Print(REPORT_PREFIX "RESULT pass="); PrintNumber((ULONG)g_passed); Print(" fail="); PrintNumber((ULONG)g_failed); Print("\r\n");
    ExitProcess((UINT)g_failed);
}
