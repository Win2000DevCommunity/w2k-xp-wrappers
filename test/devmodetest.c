/*===========================================================================
  devmodetest.c -- on-target test of Windows XP's IsValidDevmodeW /
                   IsValidDevmodeA (winspool.drv -> ExSpool on Windows 2000 +
                   ExWrapper, modules/exspool/exspool_devmode.c).

  Windows XP's winspool.drv checks a printer DEVMODE against the size of the
  buffer it came in -- the check Office 2010 makes before it hands a
  document's DEVMODE to a printer driver; Windows 2000's winspool.drv has no
  such function. The checks, each giving Windows XP's own answer (the program
  gives the same verdicts on Windows XP, where the functions are winspool's
  own), for the Unicode and the ANSI form:

    * exports: winspool.drv exports both names (the module that implements
      them is printed);
    * valid: a complete DEVMODE -- TRUE, the last error left alone;
    * field-past-size / unaligned-extra / short-buffer / short-header / null:
      the refusals -- FALSE with ERROR_INVALID_DATA;
    * names: a device and a form name without a NUL get one in their last
      character, and the call succeeds;
    * read-only: the same DEVMODE on a read-only page -- XP's exception
      handler makes the access violation the answer (FALSE,
      STATUS_ACCESS_VIOLATION); with NULs in place nothing is written and the
      call succeeds;
    * name-across-page: the device name starts on a page that cannot be read
      -- a NUL found (from the end) before the scan gets there succeeds, none
      gives the access violation.

  Results go to the console and to COM1, one "DEVMODE: PASS|FAIL <check>"
  line each with details, then "DEVMODE: RESULT pass=<n> fail=<m>". The exit
  code is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) PVOID   WINAPI VirtualAlloc(PVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID, SIZE_T, DWORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI VirtualFree(PVOID, SIZE_T, DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);

#define GENERIC_WRITE                   0x40000000UL
#define OPEN_EXISTING                   3UL
#define MEM_COMMIT_                     0x1000UL
#define MEM_RESERVE_                    0x2000UL
#define MEM_RELEASE_                    0x8000UL
#define PAGE_NOACCESS_                  0x01UL
#define PAGE_READONLY_                  0x02UL
#define PAGE_READWRITE_                 0x04UL
#define TEST_PAGE_SIZE                  0x1000UL

#define ERROR_INVALID_DATA_             13UL
#define STATUS_ACCESS_VIOLATION_        0xC0000005UL
#define UNTOUCHED_LAST_ERROR            0x1234ABCDUL      /* set before each call */

/* DEVMODE layouts (wingdi.h): where the members this test sets live. */
typedef struct {
    DWORD  characterSize;      /* 2 Unicode, 1 ANSI                       */
    DWORD  fullSize;           /* sizeof(DEVMODE): 220 / 156              */
    DWORD  headerSize;         /* up to and including dmFields: 76 / 44   */
    DWORD  sizeAt, extraAt, fieldsAt, formNameAt;
    const char *name;
} DEVMODE_LAYOUT;

static const DEVMODE_LAYOUT kLayoutW = { 2, 0xDC, 0x4C, 0x44, 0x46, 0x48, 0x66, "W" };
static const DEVMODE_LAYOUT kLayoutA = { 1, 0x9C, 0x2C, 0x24, 0x26, 0x28, 0x46, "A" };

#define DM_ORIENTATION_                 0x00000001UL
#define DM_PAPERSIZE_                   0x00000002UL
#define DM_COPIES_                      0x00000100UL
#define DM_FORMNAME_                    0x00010000UL
#define DM_PANNINGHEIGHT_               0x10000000UL

typedef BOOL (WINAPI *PFN_IsValidDevmode)(PVOID, SIZE_T);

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
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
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

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15]; value >>= 4; }
    Emit(text);
}

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

/* The base name of the module holding `address`. */
static void EmitModuleOf(const void *address)
{
    static WCHAR path[260];
    MEMORY_BASIC_INFORMATION region;
    const WCHAR *name;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) != sizeof(region) ||
        GetModuleFileNameW((HMODULE)region.AllocationBase, path, 260) == 0) {
        Emit("(none)");
        return;
    }
    for (name = path; *name != 0; name++) {}
    while (name > path && name[-1] != '\\') name--;
    EmitWide(name);
}

/* One verdict line: "DEVMODE: PASS|FAIL <check>-<form> result=.. error=..". */
static void Report(BOOL passed, const char *check, const DEVMODE_LAYOUT *layout, BOOL result, DWORD error)
{
    Emit(passed ? "DEVMODE: PASS " : "DEVMODE: FAIL ");
    Emit(check); Emit("-"); Emit(layout->name);
    Emit(" result="); Emit(result ? "TRUE" : "FALSE");
    Emit(" error="); EmitHex(error);
    Emit("\r\n");
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Building DEVMODEs.
---------------------------------------------------------------------------*/
static void Fill(BYTE *bytes, DWORD count, BYTE value)
{
    DWORD i;
    for (i = 0; i < count; i++) bytes[i] = value;
}

static void PutWord(BYTE *at, WORD value)  { at[0] = (BYTE)value; at[1] = (BYTE)(value >> 8); }
static void PutDword(BYTE *at, DWORD value)
{
    at[0] = (BYTE)value; at[1] = (BYTE)(value >> 8); at[2] = (BYTE)(value >> 16); at[3] = (BYTE)(value >> 24);
}

/* A name of 32 non-NUL characters, or one that ends after `length` of them. */
static void PutName(BYTE *at, const DEVMODE_LAYOUT *layout, int length)
{
    int index;
    for (index = 0; index < 32; index++) {
        BYTE *character = at + index * layout->characterSize;
        character[0] = (BYTE)('A' + index % 26);
        if (layout->characterSize == 2) character[1] = 0;
        if (length >= 0 && index >= length) {
            character[0] = 0;
            if (layout->characterSize == 2) character[1] = 0;
        }
    }
}

static BOOL NameEndsInNul(const BYTE *at, const DEVMODE_LAYOUT *layout)
{
    const BYTE *last = at + 31 * layout->characterSize;
    return last[0] == 0 && (layout->characterSize == 1 || last[1] == 0);
}

/* A DEVMODE at `at` (a buffer of at least fullSize + extra bytes): the whole
   public part, the given fields, names of `nameLength` characters (-1: no NUL). */
static void BuildDevmode(BYTE *at, const DEVMODE_LAYOUT *layout, WORD publicSize, WORD extra, DWORD fields,
                         int nameLength)
{
    Fill(at, layout->fullSize + extra, 0x11);
    PutName(at, layout, nameLength);
    PutName(at + layout->formNameAt, layout, nameLength);
    PutWord(at + layout->sizeAt, publicSize);
    PutWord(at + layout->extraAt, extra);
    PutDword(at + layout->fieldsAt, fields);
}

static BOOL Call(PFN_IsValidDevmode function, PVOID devmode, SIZE_T size, DWORD *error)
{
    BOOL result;
    SetLastError(UNTOUCHED_LAST_ERROR);
    result = function(devmode, size);
    *error = GetLastError();
    return result;
}

/*---------------------------------------------------------------------------
  The checks, for one form.
---------------------------------------------------------------------------*/
static void CheckForm(PFN_IsValidDevmode function, const DEVMODE_LAYOUT *layout)
{
    static BYTE buffer[1024];
    BYTE *pages, *devmode;
    DWORD error, oldProtection;
    BOOL result;
    WORD full = (WORD)layout->fullSize;

    /* valid: a complete DEVMODE with some printer fields and the form name. */
    BuildDevmode(buffer, layout, full, 0, DM_ORIENTATION_ | DM_PAPERSIZE_ | DM_COPIES_ | DM_FORMNAME_, 8);
    result = Call(function, buffer, full, &error);
    Report(result && error == UNTOUCHED_LAST_ERROR, "valid", layout, result, error);

    /* driver data after an aligned public part, the size argument covering it */
    BuildDevmode(buffer, layout, full, 16, DM_ORIENTATION_, 8);
    result = Call(function, buffer, full + 16, &error);
    Report(result && error == UNTOUCHED_LAST_ERROR, "driver-extra", layout, result, error);

    /* field-past-size: DM_PANNINGHEIGHT claimed by a DEVMODE that ends before it */
    BuildDevmode(buffer, layout, (WORD)(full - 4), 0, DM_PANNINGHEIGHT_, 8);
    result = Call(function, buffer, full, &error);
    Report(!result && error == ERROR_INVALID_DATA_, "field-past-size", layout, result, error);

    /* unaligned-extra: driver data after a public part that is not a multiple of 4 */
    BuildDevmode(buffer, layout, (WORD)(full - 2), 8, 0, 8);
    result = Call(function, buffer, full + 8, &error);
    Report(!result && error == ERROR_INVALID_DATA_, "unaligned-extra", layout, result, error);

    /* short-buffer: the size argument one byte short of dmSize + dmDriverExtra */
    BuildDevmode(buffer, layout, full, 4, 0, 8);
    result = Call(function, buffer, full + 3, &error);
    Report(!result && error == ERROR_INVALID_DATA_, "short-buffer", layout, result, error);

    /* short-header: a dmSize that ends before dmFields */
    BuildDevmode(buffer, layout, (WORD)(layout->headerSize - 1), 0, 0, 8);
    result = Call(function, buffer, full, &error);
    Report(!result && error == ERROR_INVALID_DATA_, "short-header", layout, result, error);

    /* null */
    result = Call(function, NULL, full, &error);
    Report(!result && error == ERROR_INVALID_DATA_, "null", layout, result, error);

    /* names: no NUL in either name -> one in the last character of each */
    BuildDevmode(buffer, layout, full, 0, DM_FORMNAME_, -1);
    result = Call(function, buffer, full, &error);
    Report(result && error == UNTOUCHED_LAST_ERROR && NameEndsInNul(buffer, layout) &&
           NameEndsInNul(buffer + layout->formNameAt, layout), "names", layout, result, error);

    /* names-no-formname: without DM_FORMNAME the form name is left as it is */
    BuildDevmode(buffer, layout, full, 0, 0, -1);
    result = Call(function, buffer, full, &error);
    Report(result && NameEndsInNul(buffer, layout) && !NameEndsInNul(buffer + layout->formNameAt, layout),
           "names-no-formname", layout, result, error);

    /* Two pages: [page 0][page 1], for the read-only and the unreadable cases. */
    pages = (BYTE *)VirtualAlloc(NULL, 2 * TEST_PAGE_SIZE, MEM_COMMIT_ | MEM_RESERVE_, PAGE_READWRITE_);
    if (pages == NULL) {
        Report(FALSE, "memory", layout, FALSE, GetLastError());
        return;
    }

    /* read-only: the names need a NUL, which cannot be written */
    devmode = pages;
    BuildDevmode(devmode, layout, full, 0, DM_FORMNAME_, -1);
    VirtualProtect(pages, 2 * TEST_PAGE_SIZE, PAGE_READONLY_, &oldProtection);
    result = Call(function, devmode, full, &error);
    Report(!result && error == STATUS_ACCESS_VIOLATION_, "read-only", layout, result, error);
    VirtualProtect(pages, 2 * TEST_PAGE_SIZE, PAGE_READWRITE_, &oldProtection);

    /* read-only-terminated: NULs in place -- nothing to write, success */
    BuildDevmode(devmode, layout, full, 0, DM_FORMNAME_, 8);
    VirtualProtect(pages, 2 * TEST_PAGE_SIZE, PAGE_READONLY_, &oldProtection);
    result = Call(function, devmode, full, &error);
    Report(result && error == UNTOUCHED_LAST_ERROR, "read-only-terminated", layout, result, error);
    VirtualProtect(pages, 2 * TEST_PAGE_SIZE, PAGE_READWRITE_, &oldProtection);

    /* name-across-page: the DEVMODE starts 10 characters before page 1, page 0
       cannot be read. The scan runs from the last character back: a NUL among
       the last 22 is found first; without one it reaches page 0. */
    devmode = pages + TEST_PAGE_SIZE - 10 * layout->characterSize;
    BuildDevmode(devmode, layout, full, 0, 0, 25);                 /* NUL from character 25 on */
    VirtualProtect(pages, TEST_PAGE_SIZE, PAGE_NOACCESS_, &oldProtection);
    result = Call(function, devmode, full, &error);
    Report(result && error == UNTOUCHED_LAST_ERROR, "name-across-page-nul", layout, result, error);
    VirtualProtect(pages, TEST_PAGE_SIZE, PAGE_READWRITE_, &oldProtection);

    BuildDevmode(devmode, layout, full, 0, 0, -1);                 /* no NUL at all */
    VirtualProtect(pages, TEST_PAGE_SIZE, PAGE_NOACCESS_, &oldProtection);
    result = Call(function, devmode, full, &error);
    Report(!result && error == STATUS_ACCESS_VIOLATION_, "name-across-page-none", layout, result, error);
    VirtualProtect(pages, TEST_PAGE_SIZE, PAGE_READWRITE_, &oldProtection);

    VirtualFree(pages, 0, MEM_RELEASE_);
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
void __stdcall start(void)
{
    static const WCHAR winspoolName[] = { 'w','i','n','s','p','o','o','l','.','d','r','v', 0 };
    HMODULE winspool = LoadLibraryW(winspoolName);
    PFN_IsValidDevmode unicodeForm = NULL, ansiForm = NULL;

    Emit("DEVMODE: START\r\n");
    if (winspool != NULL) {
        unicodeForm = (PFN_IsValidDevmode)GetProcAddress(winspool, "IsValidDevmodeW");
        ansiForm = (PFN_IsValidDevmode)GetProcAddress(winspool, "IsValidDevmodeA");
    }
    Emit(unicodeForm != NULL && ansiForm != NULL ? "DEVMODE: PASS exports" : "DEVMODE: FAIL exports");
    Emit(" IsValidDevmodeW in "); EmitModuleOf((const void *)unicodeForm);
    Emit(", IsValidDevmodeA in "); EmitModuleOf((const void *)ansiForm);
    Emit("\r\n");
    if (unicodeForm != NULL && ansiForm != NULL) {
        g_passed++;
        CheckForm(unicodeForm, &kLayoutW);
        CheckForm(ansiForm, &kLayoutA);
    } else {
        g_failed++;
    }
    Emit("DEVMODE: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
