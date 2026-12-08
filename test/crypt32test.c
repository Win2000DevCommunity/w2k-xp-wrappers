/*===========================================================================
  crypt32test.c -- on-target test of Windows XP's crypt32 behaviour on
                   Windows 2000 + ExWrapper (modules/excrypt/).

  The augmented crypt32 forwards CryptProtectData to ExCrypt, which gives it
  Windows XP's contract -- the description is optional (XP stores an empty
  one; Windows 2000 refuses a NULL one with ERROR_INVALID_PARAMETER) -- and
  hands the work to the genuine Windows 2000 routine, kept at crypt32
  ordinal 1100. Office 2010's SharePoint Workspace protects its new account's
  secrets with a NULL description.

  It also reaches the binary <-> text conversions XP added to crypt32
  (CryptBinaryToStringA/W, CryptStringToBinaryA/W), which Office 2010's
  MSO.DLL imports; the augmented crypt32 forwards them to ExCrypt.

  This program checks, on the installed system:
    * routing: crypt32's CryptProtectData leads to ExCrypt, the genuine
      Windows 2000 routine is still there at the alias, and on its own it
      still refuses a NULL description -- the reason for the redirect;
    * XP's contract through crypt32 by name, as a program sees it: data
      protected with no description comes back intact from
      CryptUnprotectData with an empty description; a given description
      travels with the data; optional entropy must match; the machine-wide
      form (CRYPTPROTECT_LOCAL_MACHINE) works; a missing output blob, input
      blob or input buffer is refused with ERROR_INVALID_PARAMETER, as on XP;
    * the four conversions are crypt32's names leading to ExCrypt, and give
      Windows XP's own results (Base64 with and without CR, a PEM block, hex
      dumps, the Unicode forms, a byte order mark, the "any" formats, the
      size queries and errors) -- the expected texts below are what XP's
      crypt32 produces for the same input (test/host/excrypt_strings_hosttest.py
      compares the two exhaustively on the build host).

  Nothing here depends on the language edition or on any path: the data is
  in memory, and the DPAPI keys are the logged-on user's (and the machine's).

  Results go to the console and to COM1, one "CRYPT32: PASS|FAIL <check>"
  line each, then "CRYPT32: RESULT pass=<n> fail=<m>". The exit code is the
  number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);

#define GENERIC_WRITE                0x40000000UL
#define OPEN_EXISTING                3UL

/* dpapi.h */
#define CRYPTPROTECT_UI_FORBIDDEN    0x1UL
#define CRYPTPROTECT_LOCAL_MACHINE   0x4UL

/* crypt32 ordinal of the genuine Windows 2000 routine (tools/augment_sysrepl_office.py). */
#define NATIVE_CRYPTPROTECTDATA_ORDINAL  1100

typedef struct _DATA_BLOB {
    DWORD cbData;
    BYTE *pbData;
} DATA_BLOB;

typedef BOOL (WINAPI *PFN_CryptProtectData)(DATA_BLOB *dataIn, LPCWSTR description, DATA_BLOB *entropy,
                                            PVOID reserved, PVOID promptStruct, DWORD flags,
                                            DATA_BLOB *dataOut);
typedef BOOL (WINAPI *PFN_CryptUnprotectData)(DATA_BLOB *dataIn, LPWSTR *description, DATA_BLOB *entropy,
                                              PVOID reserved, PVOID promptStruct, DWORD flags,
                                              DATA_BLOB *dataOut);
typedef BOOL (WINAPI *PFN_CryptBinaryToStringA)(const BYTE *binary, DWORD binarySize, DWORD flags, LPSTR string,
                                                DWORD *stringLength);
typedef BOOL (WINAPI *PFN_CryptBinaryToStringW)(const BYTE *binary, DWORD binarySize, DWORD flags, LPWSTR string,
                                                DWORD *stringLength);
typedef BOOL (WINAPI *PFN_CryptStringToBinaryA)(LPCSTR string, DWORD stringLength, DWORD flags, BYTE *binary,
                                                DWORD *binarySize, DWORD *skip, DWORD *formatUsed);
typedef BOOL (WINAPI *PFN_CryptStringToBinaryW)(LPCWSTR string, DWORD stringLength, DWORD flags, BYTE *binary,
                                                DWORD *binarySize, DWORD *skip, DWORD *formatUsed);

/* wincrypt.h */
#define CRYPT_STRING_BASE64HEADER    0x00000000UL
#define CRYPT_STRING_BASE64          0x00000001UL
#define CRYPT_STRING_HEX             0x00000004UL
#define CRYPT_STRING_ANY             0x00000007UL
#define CRYPT_STRING_HEX_ANY         0x00000008UL
#define CRYPT_STRING_HEXASCIIADDR    0x0000000BUL
#define CRYPT_STRING_NOCR            0x80000000UL
#define ERROR_INVALID_DATA           13UL
#define ERROR_MORE_DATA              234UL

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

static void Report(BOOL passed, const char *check, DWORD lastError)
{
    Emit(passed ? "CRYPT32: PASS " : "CRYPT32: FAIL ");
    Emit(check);
    if (!passed) { Emit(" lasterror="); EmitDecimal(lastError); }
    Emit("\r\n");
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static BOOL SameBytes(const BYTE *first, const BYTE *second, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++) if (first[i] != second[i]) return FALSE;
    return TRUE;
}

static BOOL SameText(const WCHAR *first, const WCHAR *second)
{
    DWORD i = 0;
    if (first == NULL || second == NULL) return FALSE;
    while (first[i] != 0 && first[i] == second[i]) i++;
    return first[i] == second[i];
}

/* The test data: a short secret, as SharePoint Workspace protects one. */
static BYTE g_secret[] = { 'E','x','W','r','a','p','p','e','r',' ','D','P','A','P','I',' ',
                           's','e','c','r','e','t', 0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF };
static BYTE g_entropy[]      = { 0x45, 0x78, 0x57, 0x72, 0x61, 0x70, 0x01, 0x02 };
static BYTE g_otherEntropy[] = { 0x45, 0x78, 0x57, 0x72, 0x61, 0x70, 0x01, 0x03 };
static const WCHAR g_description[] = { 'E','x','W','r','a','p','p','e','r',' ','t','e','s','t',' ',
                                       'd','e','s','c','r','i','p','t','i','o','n', 0 };
static const WCHAR g_emptyText[] = { 0 };

/* Unprotect `blob` and check that it gives back the secret, with
   `expectedDescription`. Frees what CryptUnprotectData allocated. */
static BOOL RoundTrip(PFN_CryptUnprotectData unprotect, DATA_BLOB *blob, DATA_BLOB *entropy, DWORD flags,
                      const WCHAR *expectedDescription, DWORD *error)
{
    DATA_BLOB plain = { 0, NULL };
    LPWSTR description = NULL;
    BOOL ok;

    SetLastError(0);
    ok = unprotect(blob, &description, entropy, NULL, NULL, flags, &plain);
    *error = GetLastError();
    ok = ok && plain.cbData == sizeof(g_secret) && plain.pbData != NULL &&
         SameBytes(plain.pbData, g_secret, sizeof(g_secret)) && SameText(description, expectedDescription);
    if (plain.pbData != NULL) LocalFree(plain.pbData);
    if (description != NULL) LocalFree(description);
    return ok;
}

/*---------------------------------------------------------------------------
  Routing: crypt32 -> ExCrypt, the genuine routine at its alias.
---------------------------------------------------------------------------*/
static void CheckRouting(HMODULE crypt32, PFN_CryptProtectData *protect)
{
    static const WCHAR exCryptName[] = { 'E','x','C','r','y','p','t','.','d','l','l', 0 };
    HMODULE exCrypt;
    PFN_CryptProtectData genuine;
    DATA_BLOB input, output = { 0, NULL };
    BOOL protectedData;
    DWORD error;

    *protect = (PFN_CryptProtectData)GetProcAddress(crypt32, "CryptProtectData");
    exCrypt = GetModuleHandleW(exCryptName);         /* loaded by the forwarder lookup above */
    Report(*protect != NULL && exCrypt != NULL &&
           (FARPROC)*protect == GetProcAddress(exCrypt, "CryptProtectData"),
           "crypt32-CryptProtectData-is-ExCrypt's", GetLastError());

    genuine = (PFN_CryptProtectData)GetProcAddress(crypt32, (LPCSTR)(ULONG_PTR)NATIVE_CRYPTPROTECTDATA_ORDINAL);
    Report(genuine != NULL && genuine != *protect, "genuine-routine-kept-at-ordinal-1100", GetLastError());

    /* The genuine Windows 2000 routine on its own still refuses a NULL
       description: the redirect, not a change to DPAPI, is what makes it
       work. */
    if (genuine != NULL) {
        input.cbData = sizeof(g_secret);
        input.pbData = g_secret;
        SetLastError(0);
        protectedData = genuine(&input, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
        error = GetLastError();
        Report(!protectedData && error == ERROR_INVALID_PARAMETER, "genuine-w2k-refuses-null-description", error);
        if (output.pbData != NULL) LocalFree(output.pbData);
    }
}

/*---------------------------------------------------------------------------
  Windows XP's contract through crypt32 by name.
---------------------------------------------------------------------------*/
static void CheckXpContract(PFN_CryptProtectData protect, PFN_CryptUnprotectData unprotect)
{
    DATA_BLOB input, output, entropy, otherEntropy, noBytes;
    BOOL protectedData;
    DWORD error;

    input.cbData = sizeof(g_secret);
    input.pbData = g_secret;
    entropy.cbData = sizeof(g_entropy);
    entropy.pbData = g_entropy;
    otherEntropy.cbData = sizeof(g_otherEntropy);
    otherEntropy.pbData = g_otherEntropy;

    /* No description: protected, and back with an empty description. */
    output.cbData = 0; output.pbData = NULL;
    SetLastError(0);
    protectedData = protect(&input, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
    error = GetLastError();
    Report(protectedData && output.cbData != 0 && output.pbData != NULL, "null-description-protects", error);
    if (protectedData) {
        Report(RoundTrip(unprotect, &output, NULL, CRYPTPROTECT_UI_FORBIDDEN, g_emptyText, &error),
               "null-description-round-trip-empty-description", error);
        LocalFree(output.pbData);
    }

    /* A description travels with the data. */
    output.cbData = 0; output.pbData = NULL;
    SetLastError(0);
    protectedData = protect(&input, g_description, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
    error = GetLastError();
    Report(protectedData && RoundTrip(unprotect, &output, NULL, CRYPTPROTECT_UI_FORBIDDEN, g_description, &error),
           "description-round-trip", error);
    if (output.pbData != NULL) LocalFree(output.pbData);

    /* An empty description is stored like XP's default. */
    output.cbData = 0; output.pbData = NULL;
    SetLastError(0);
    protectedData = protect(&input, g_emptyText, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
    error = GetLastError();
    Report(protectedData && RoundTrip(unprotect, &output, NULL, CRYPTPROTECT_UI_FORBIDDEN, g_emptyText, &error),
           "empty-description-round-trip", error);
    if (output.pbData != NULL) LocalFree(output.pbData);

    /* Optional entropy, no description: the same entropy opens it, another one does not. */
    output.cbData = 0; output.pbData = NULL;
    SetLastError(0);
    protectedData = protect(&input, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
    error = GetLastError();
    Report(protectedData && RoundTrip(unprotect, &output, &entropy, CRYPTPROTECT_UI_FORBIDDEN, g_emptyText, &error),
           "entropy-round-trip", error);
    if (protectedData) {
        Report(!RoundTrip(unprotect, &output, &otherEntropy, CRYPTPROTECT_UI_FORBIDDEN, g_emptyText, &error),
               "other-entropy-refused", error);
        LocalFree(output.pbData);
    }

    /* The machine-wide form, no description. */
    output.cbData = 0; output.pbData = NULL;
    SetLastError(0);
    protectedData = protect(&input, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
                            &output);
    error = GetLastError();
    Report(protectedData && RoundTrip(unprotect, &output, NULL, CRYPTPROTECT_UI_FORBIDDEN, g_emptyText, &error),
           "local-machine-round-trip", error);
    if (output.pbData != NULL) LocalFree(output.pbData);

    /* XP's parameter checks, with no description: each refused with
       ERROR_INVALID_PARAMETER. */
    SetLastError(0);
    protectedData = protect(&input, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, NULL);
    error = GetLastError();
    Report(!protectedData && error == ERROR_INVALID_PARAMETER, "null-output-refused", error);

    output.cbData = 0; output.pbData = NULL;
    SetLastError(0);
    protectedData = protect(NULL, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
    error = GetLastError();
    Report(!protectedData && error == ERROR_INVALID_PARAMETER, "null-input-refused", error);

    noBytes.cbData = sizeof(g_secret);
    noBytes.pbData = NULL;
    output.cbData = 0; output.pbData = NULL;
    SetLastError(0);
    protectedData = protect(&noBytes, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
    error = GetLastError();
    Report(!protectedData && error == ERROR_INVALID_PARAMETER, "null-input-bytes-refused", error);
}

/*---------------------------------------------------------------------------
  The binary <-> text conversions Windows XP added (excrypt_strings.c). The
  expected texts are Windows XP SP3 crypt32's own output for these inputs.
---------------------------------------------------------------------------*/
static const BYTE g_hello[] = { 'H','e','l','l','o',',',' ','W','o','r','l','d','!' };
static const char g_helloBase64[] = "SGVsbG8sIFdvcmxkIQ==\r\n";
static const char g_helloBase64NoCr[] = "SGVsbG8sIFdvcmxkIQ==\n";
static const char g_helloPem[] = "-----BEGIN CERTIFICATE-----\r\nSGVsbG8sIFdvcmxkIQ==\r\n-----END CERTIFICATE-----\r\n";
static const char g_dump20[] =
    "0000\t40 41 42 43 44 45 46 47  48 49 4a 4b 4c 4d 4e 4f   @ABCDEFGHIJKLMNO\r\n"
    "0010\t50 51 52 53                                        PQRS\r\n";
static const char g_pemAfterJunk[] =
    "junk\r\n-----BEGIN CERTIFICATE-----\r\nSGVsbG8sIFdvcmxkIQ==\r\n-----END CERTIFICATE-----\r\n";
static const WCHAR g_helloBase64WideWithMark[] = { 0xFEFF, 'S','G','V','s','b','G','8','s','I','F','d','v',
                                                   'c','m','x','k','I','Q','=','=', 0 };

static DWORD TextLength(const char *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* `text` of `length` characters, then a NUL. */
static BOOL HoldsText(const char *buffer, const char *text, DWORD length)
{
    return SameBytes((const BYTE *)buffer, (const BYTE *)text, length) && buffer[length] == 0;
}

static BOOL HoldsWideText(const WCHAR *buffer, const char *text, DWORD length)
{
    DWORD i;
    for (i = 0; i < length; i++) if (buffer[i] != (WCHAR)(BYTE)text[i]) return FALSE;
    return buffer[length] == 0;
}

static void CheckStringConversions(HMODULE crypt32)
{
    static const WCHAR exCryptName[] = { 'E','x','C','r','y','p','t','.','d','l','l', 0 };
    static char  text[512];
    static WCHAR wideText[128];
    static BYTE  bytes[64];
    PFN_CryptBinaryToStringA binaryToStringA;
    PFN_CryptBinaryToStringW binaryToStringW;
    PFN_CryptStringToBinaryA stringToBinaryA;
    PFN_CryptStringToBinaryW stringToBinaryW;
    HMODULE exCrypt;
    BYTE dumpBytes[20];
    DWORD length, skip, format, error, i;
    BOOL ok;

    binaryToStringA = (PFN_CryptBinaryToStringA)GetProcAddress(crypt32, "CryptBinaryToStringA");
    binaryToStringW = (PFN_CryptBinaryToStringW)GetProcAddress(crypt32, "CryptBinaryToStringW");
    stringToBinaryA = (PFN_CryptStringToBinaryA)GetProcAddress(crypt32, "CryptStringToBinaryA");
    stringToBinaryW = (PFN_CryptStringToBinaryW)GetProcAddress(crypt32, "CryptStringToBinaryW");
    exCrypt = GetModuleHandleW(exCryptName);
    Report(binaryToStringA != NULL && binaryToStringW != NULL && stringToBinaryA != NULL &&
           stringToBinaryW != NULL && exCrypt != NULL &&
           (FARPROC)binaryToStringA == GetProcAddress(exCrypt, "CryptBinaryToStringA") &&
           (FARPROC)binaryToStringW == GetProcAddress(exCrypt, "CryptBinaryToStringW") &&
           (FARPROC)stringToBinaryA == GetProcAddress(exCrypt, "CryptStringToBinaryA") &&
           (FARPROC)stringToBinaryW == GetProcAddress(exCrypt, "CryptStringToBinaryW"),
           "crypt32-string-conversions-are-ExCrypt's", GetLastError());
    if (binaryToStringA == NULL || binaryToStringW == NULL || stringToBinaryA == NULL || stringToBinaryW == NULL)
        return;

    /* Base64: the size query counts the NUL, the result does not. */
    length = 0;
    ok = binaryToStringA(g_hello, sizeof(g_hello), CRYPT_STRING_BASE64, NULL, &length);
    Report(ok && length == TextLength(g_helloBase64) + 1, "base64-size-query", GetLastError());
    length = sizeof(text);
    ok = binaryToStringA(g_hello, sizeof(g_hello), CRYPT_STRING_BASE64, text, &length);
    Report(ok && length == TextLength(g_helloBase64) && HoldsText(text, g_helloBase64, length),
           "base64-encode", GetLastError());
    length = sizeof(text);
    ok = binaryToStringA(g_hello, sizeof(g_hello), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCR, text, &length);
    Report(ok && length == TextLength(g_helloBase64NoCr) && HoldsText(text, g_helloBase64NoCr, length),
           "base64-nocr-encode", GetLastError());
    length = sizeof(text);
    ok = binaryToStringA(g_hello, sizeof(g_hello), CRYPT_STRING_BASE64HEADER, text, &length);
    Report(ok && length == TextLength(g_helloPem) && HoldsText(text, g_helloPem, length),
           "pem-certificate-encode", GetLastError());
    for (i = 0; i < sizeof(dumpBytes); i++) dumpBytes[i] = (BYTE)(0x40 + i);
    length = sizeof(text);
    ok = binaryToStringA(dumpBytes, sizeof(dumpBytes), CRYPT_STRING_HEXASCIIADDR, text, &length);
    Report(ok && length == TextLength(g_dump20) && HoldsText(text, g_dump20, length),
           "hex-ascii-address-dump", GetLastError());
    length = sizeof(wideText) / sizeof(wideText[0]);
    ok = binaryToStringW(g_hello, sizeof(g_hello), CRYPT_STRING_BASE64, wideText, &length);
    Report(ok && length == TextLength(g_helloBase64) && HoldsWideText(wideText, g_helloBase64, length),
           "base64-encode-unicode", GetLastError());

    /* XP's refusals: no input at all, a buffer too small. */
    length = sizeof(text);
    SetLastError(0);
    ok = binaryToStringA(g_hello, 0, CRYPT_STRING_BASE64, text, &length);
    error = GetLastError();
    Report(!ok && error == ERROR_INVALID_PARAMETER, "empty-input-refused", error);
    length = 10;
    SetLastError(0);
    ok = binaryToStringA(g_hello, sizeof(g_hello), CRYPT_STRING_BASE64, text, &length);
    error = GetLastError();
    Report(!ok && error == ERROR_MORE_DATA, "small-buffer-refused", error);

    /* Text -> binary: a PEM block after other text, found by CRYPT_STRING_ANY. */
    length = sizeof(bytes);
    skip = 0xFFFFFFFF; format = 0xFFFFFFFF;
    ok = stringToBinaryA(g_pemAfterJunk, TextLength(g_pemAfterJunk), CRYPT_STRING_ANY, bytes, &length, &skip,
                         &format);
    Report(ok && length == sizeof(g_hello) && SameBytes(bytes, g_hello, sizeof(g_hello)) && skip == 6 &&
           format == CRYPT_STRING_BASE64HEADER, "pem-decode-any", GetLastError());
    length = sizeof(bytes);
    ok = stringToBinaryA(g_dump20, TextLength(g_dump20), CRYPT_STRING_HEX_ANY, bytes, &length, NULL, &format);
    Report(ok && length == sizeof(dumpBytes) && SameBytes(bytes, dumpBytes, sizeof(dumpBytes)) &&
           format == CRYPT_STRING_HEXASCIIADDR, "hex-dump-decode-hex-any", GetLastError());
    length = sizeof(bytes);
    ok = stringToBinaryW(g_helloBase64WideWithMark, 0, CRYPT_STRING_BASE64, bytes, &length, NULL, NULL);
    Report(ok && length == sizeof(g_hello) && SameBytes(bytes, g_hello, sizeof(g_hello)),
           "base64-decode-unicode-byte-order-mark", GetLastError());

    /* XP counts the NUL of a text given with length 0 -- which a hex text
       then fails on (its Base64 forms stop at it). */
    length = sizeof(bytes);
    SetLastError(0);
    ok = stringToBinaryA("48 65", 0, CRYPT_STRING_HEX, bytes, &length, NULL, NULL);
    error = GetLastError();
    Report(!ok && error == ERROR_INVALID_DATA, "hex-length-0-counts-the-nul-as-xp", error);
}

void start(void)
{
    static const WCHAR crypt32Name[] = { 'c','r','y','p','t','3','2','.','d','l','l', 0 };
    HMODULE crypt32;
    PFN_CryptProtectData protect = NULL;
    PFN_CryptUnprotectData unprotect;

    Emit("CRYPT32: START Windows XP crypt32 behaviour through crypt32\r\n");
    crypt32 = LoadLibraryW(crypt32Name);
    unprotect = crypt32 != NULL ? (PFN_CryptUnprotectData)GetProcAddress(crypt32, "CryptUnprotectData") : NULL;
    if (crypt32 == NULL || unprotect == NULL) {
        Report(FALSE, "load-crypt32", GetLastError());
    } else {
        CheckRouting(crypt32, &protect);
        if (protect != NULL) CheckXpContract(protect, unprotect);
        CheckStringConversions(crypt32);
    }

    Emit("CRYPT32: RESULT pass=");
    EmitDecimal((DWORD)g_passed);
    Emit(" fail=");
    EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
