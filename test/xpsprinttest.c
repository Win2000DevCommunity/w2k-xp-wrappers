/*===========================================================================
  xpsprinttest.c -- XPSPRINT.EXE: on-target end-to-end test of the
                    "Microsoft XPS Document Writer" printer that the .NET
                    Framework 3.0 XML Paper Specification pack installs.

  A page printed from a GDI program to the XPS Document Writer becomes an
  XPS document (a ZIP package of fixed pages). With the output file named in
  the DOCINFO (StartDoc's lpszOutput) the document goes straight to that
  file, without the driver's "Save the file as" dialog. On Windows 2000 the
  printer exists only when the pack's printfilterpipelinesvc.exe /RegServer
  could install it: Windows XP SP2's AddPrinterDriverEx flag
  APD_COPY_FROM_DIRECTORY (ExSpool) and Windows XP's "Windows x64" print
  environment (ExWrapperSetup's Section 10k) -- DEFERRED_LOWLEVEL.md B27.

    printer      CreateDC of "Microsoft XPS Document Writer" succeeds;
    print        StartDoc (output %TEMP%\EXSXPST.XPS), StartPage, a line of
                 text, EndPage, EndDoc succeed;
    document     the file appears (the spooler writes it; up to two minutes),
                 begins with a ZIP local header ("PK\3\4") and names the XPS
                 package's parts ("[Content_Types].xml" and a
                 FixedDocumentSequence) in its directory.

  One "XPSPRINT: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "XPSPRINT: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, PVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI GetFileSize(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTempPathW(DWORD, LPWSTR);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT, SIZE_T);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);

/* gdi32 */
typedef struct {
    int     cbSize;
    LPCWSTR lpszDocName;
    LPCWSTR lpszOutput;
    LPCWSTR lpszDatatype;
    DWORD   fwType;
} DOCINFOW_;
__declspec(dllimport) HANDLE WINAPI CreateDCW(LPCWSTR driver, LPCWSTR device, LPCWSTR port, PVOID devmode);
__declspec(dllimport) BOOL   WINAPI DeleteDC(HANDLE dc);
__declspec(dllimport) int    WINAPI StartDocW(HANDLE dc, const DOCINFOW_ *info);
__declspec(dllimport) int    WINAPI EndDoc(HANDLE dc);
__declspec(dllimport) int    WINAPI StartPage(HANDLE dc);
__declspec(dllimport) int    WINAPI EndPage(HANDLE dc);
__declspec(dllimport) BOOL   WINAPI TextOutW(HANDLE dc, int x, int y, LPCWSTR text, int length);

/* user32: linked so that AppInit_DLLs loads ExWrapper's resident module into
   this program, as into any program with a window. */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define FILE_SHARE_ALL_             0x00000007UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define LMEM_ZEROINIT_              0x0040

#define WAIT_STEP_MS                2000
#define WAIT_STEPS                  60          /* two minutes for the spooler */
#define DOCUMENT_READ_LIMIT         (4UL * 1024 * 1024)

static const WCHAR kPrinterName[] = L"Microsoft XPS Document Writer";
static const WCHAR kOutputName[]  = L"EXSXPST.XPS";

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = L"COM1";
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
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

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Report(const char *check, BOOL passed, const char *label, DWORD value)
{
    Emit(passed ? "XPSPRINT: PASS " : "XPSPRINT: FAIL ");
    Emit(check); Emit(" "); Emit(label); EmitUnsigned(value); Emit("\n");
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  The document.
---------------------------------------------------------------------------*/

/* Whether the bytes contain the ASCII text. */
static BOOL ContainsText(const BYTE *bytes, DWORD length, const char *text)
{
    DWORD textLength = 0, i, k;
    while (text[textLength] != 0) textLength++;
    for (i = 0; i + textLength <= length; i++) {
        for (k = 0; k < textLength && bytes[i + k] == (BYTE)text[k]; k++) { }
        if (k == textLength) return TRUE;
    }
    return FALSE;
}

/* Wait for the spooler to write the document; its size, 0 when it never came. */
static DWORD WaitForDocument(LPCWSTR path)
{
    int step;
    for (step = 0; step < WAIT_STEPS; step++) {
        HANDLE file = CreateFileW(path, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
        if (file != INVALID_HANDLE_VALUE_) {
            DWORD size = GetFileSize(file, NULL);
            CloseHandle(file);
            if (size != 0 && size != 0xFFFFFFFFUL) {
                Sleep(WAIT_STEP_MS);          /* let the spooler finish writing */
                return size;
            }
        }
        Sleep(WAIT_STEP_MS);
    }
    return 0;
}

void start(void)
{
    static WCHAR output[MAX_PATH];
    DOCINFOW_ info;
    HANDLE dc, file;
    DWORD length, size, read = 0;
    BYTE *bytes;
    BOOL ok;

    GetSystemMetrics(0);
    length = GetTempPathW(MAX_PATH - 16, output);
    if (length == 0 || length > MAX_PATH - 16) { Report("temp-folder", FALSE, "length=", length); goto finish; }
    {
        DWORD i = 0;
        if (output[length - 1] != '\\') output[length++] = '\\';
        for (i = 0; kOutputName[i] != 0; i++) output[length + i] = kOutputName[i];
        output[length + i] = 0;
    }
    DeleteFileW(output);

    /* printer */
    dc = CreateDCW(L"WINSPOOL", kPrinterName, NULL, NULL);
    Report("printer", dc != NULL, "error=", dc != NULL ? 0 : GetLastError());
    if (dc == NULL) goto finish;

    /* print */
    info.cbSize = sizeof(info);
    info.lpszDocName = L"ExWrapper XPS Document Writer test";
    info.lpszOutput = output;
    info.lpszDatatype = NULL;
    info.fwType = 0;
    ok = StartDocW(dc, &info) > 0;
    Report("print-startdoc", ok, "error=", ok ? 0 : GetLastError());
    if (ok) {
        static const WCHAR line[] = L"Windows 2000 prints an XPS document.";
        BOOL page = StartPage(dc) > 0;
        BOOL text = page && TextOutW(dc, 300, 300, line, (int)(sizeof(line) / sizeof(line[0]) - 1));
        BOOL pageEnd = page && EndPage(dc) > 0;
        BOOL docEnd = EndDoc(dc) > 0;
        Report("print-page", page && text && pageEnd, "error=", (page && text && pageEnd) ? 0 : GetLastError());
        Report("print-enddoc", docEnd, "error=", docEnd ? 0 : GetLastError());
    }
    DeleteDC(dc);

    /* document */
    size = WaitForDocument(output);
    Report("document-written", size != 0, "bytes=", size);
    if (size == 0) goto finish;
    if (size > DOCUMENT_READ_LIMIT) size = DOCUMENT_READ_LIMIT;
    bytes = (BYTE *)LocalAlloc(LMEM_ZEROINIT_, size);
    file = CreateFileW(output, GENERIC_READ_, FILE_SHARE_ALL_, NULL, OPEN_EXISTING_, 0, NULL);
    if (bytes != NULL && file != INVALID_HANDLE_VALUE_) ReadFile(file, bytes, size, &read, NULL);
    if (file != INVALID_HANDLE_VALUE_) CloseHandle(file);
    if (bytes != NULL) {
        BOOL zip = read >= 4 && bytes[0] == 'P' && bytes[1] == 'K' && bytes[2] == 3 && bytes[3] == 4;
        Report("document-zip", zip, "read=", read);
        Report("document-content-types", ContainsText(bytes, read, "[Content_Types].xml"), "found=",
               ContainsText(bytes, read, "[Content_Types].xml"));
        Report("document-fixed-sequence", ContainsText(bytes, read, "FixedDocumentSequence"), "found=",
               ContainsText(bytes, read, "FixedDocumentSequence"));
        LocalFree(bytes);
    }

finish:
    Emit("XPSPRINT: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
