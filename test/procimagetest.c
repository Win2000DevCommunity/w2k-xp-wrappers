/*===========================================================================
  procimagetest.c -- PIMAGE.EXE: on-target test of a process's image file
                     name as Windows XP gives it: NtQueryInformationProcess
                     (ProcessImageFileName, class 27) and psapi's
                     GetProcessImageFileNameW / GetProcessImageFileNameA
                     (DEFERRED_LOWLEVEL.md, A14).

  Windows XP (ntoskrnl 5.1.2600.5512: NtQueryInformationProcess case 27,
  SeLocateProcessImageName; psapi 5.1.2600.5512) answers with the name the
  file system gives the process's image file, in the kernel's form
  ("\Device\HarddiskVolume1\WINNT\explorer.exe"): class 27 returns a
  UNICODE_STRING followed by the characters, ReturnLength MaximumLength + 8;
  psapi copies the characters out. Windows 2000's kernel has no class 27
  and its psapi neither function.

  The checks (psapi's functions looked up at run time, so that the test
  loads where they are missing):
    class-27-own          this process: STATUS_SUCCESS, a name in the
                          kernel's form ending in this program's file name,
                          Buffer right after the UNICODE_STRING, a NUL after
                          the characters, ReturnLength MaximumLength + 8
    class-27-size-query   no buffer: STATUS_INFO_LENGTH_MISMATCH and the same
                          ReturnLength
    class-27-too-small    a buffer one byte short: STATUS_INFO_LENGTH_MISMATCH
    class-27-other        another process (the shell's) by its handle
    class-27-no-access    a handle without PROCESS_QUERY_INFORMATION:
                          STATUS_ACCESS_DENIED
    class-27-bad-handle   an invalid handle: STATUS_INVALID_HANDLE
    psapi-w               GetProcessImageFileNameW: the class 27 name, its
                          length returned
    psapi-w-too-small     a buffer too small: 0, ERROR_INSUFFICIENT_BUFFER
    psapi-w-exact         a buffer of the name's characters and one more:
                          the name, its NUL, its length returned
    psapi-w-no-nul-room   a buffer of exactly the name's characters: 0,
                          ERROR_INSUFFICIENT_BUFFER (XP asks the kernel with
                          that size, and class 27 needs room for the NUL)
    psapi-a               GetProcessImageFileNameA: the same name in ANSI;
                          in a single-byte code page, for a name of ASCII
                          characters, XP's count -- twice the characters
                          less one (XP converts the name's length in bytes
                          as its count of characters: the name, its NUL and
                          as many units again)
    psapi-a-under-twice   a buffer of the name's characters and one more,
                          less than twice the name: 0,
                          ERROR_INSUFFICIENT_BUFFER, as on XP
  "PIMAGE: INFO" lines carry the raw answers (both Windows versions'
  results are compared with them), then "PIMAGE: RESULT pass=<n> fail=<m>"
  (exit code: failures). Console and COM1.
===========================================================================*/
#include "excore.h"

typedef LONG  (WINAPI *PFN_QueryInformationProcess)(HANDLE process, ULONG informationClass, PVOID information,
                                                      ULONG length, ULONG *returnLength);
typedef DWORD (WINAPI *PFN_GetProcessImageFileNameW)(HANDLE process, LPWSTR name, DWORD size);
typedef DWORD (WINAPI *PFN_GetProcessImageFileNameA)(HANDLE process, LPSTR name, DWORD size);

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) UINT    WINAPI GetACP(void);
/* kernel32's GetCPInfo, looked up at run time (not in the build's import
   library). */
typedef BOOL (WINAPI *PFN_GetCPInfo)(UINT codePage, PVOID codePageInfo);
/* user32's, looked up at run time (the shell's window and its process). */
typedef PVOID (WINAPI *PFN_GetShellWindow)(void);                                    /* HWND */
typedef DWORD (WINAPI *PFN_GetWindowThreadProcessId)(PVOID window, DWORD *processId);

/* The UNICODE_STRING class 27 answers with (ntdef.h). */
typedef struct _NAME_STRING {
    USHORT Length;                      /* bytes, without the NUL */
    USHORT MaximumLength;
    WCHAR *Buffer;
} NAME_STRING;

#define PROCESS_IMAGE_FILE_NAME_CLASS     27
#define STATUS_SUCCESS_                   0x00000000UL
#define STATUS_INFO_LENGTH_MISMATCH_      0xC0000004UL
#define STATUS_INVALID_HANDLE_            0xC0000008UL
#define STATUS_ACCESS_DENIED_             0xC0000022UL
#define PROCESS_QUERY_INFORMATION_        0x00000400UL
#define SYNCHRONIZE_                      0x00100000UL
#define ERROR_INSUFFICIENT_BUFFER_        122UL
#define CODE_PAGE_INFO_BYTES              20      /* CPINFO: MaxCharSize, DefaultChar[2], LeadByte[12] */
#define ANSWER_BYTES                      2048
#define NAME_CHARACTERS                   1024
#define UNICODE_STRING_BYTES              8

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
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

static void EmitDecimal(DWORD value)
{
    char text[12]; int k = 11;
    text[k] = 0;
    do { text[--k] = (char)('0' + value % 10); value /= 10; } while (value);
    Emit(text + k);
}

static void EmitHex(DWORD value)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    char text[11];
    int k;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (k = 0; k < 8; k++) text[9 - k] = hexDigits[(value >> (4 * k)) & 0xF];
    Emit(text);
}

/* A counted UTF-16 name in quotes, \uXXXX for characters outside ASCII. */
static void EmitName(const WCHAR *name, DWORD characters)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    DWORD i;
    Emit("'");
    for (i = 0; i < characters; i++) {
        char text[7];
        if (name[i] >= 0x20 && name[i] < 0x7F) {
            text[0] = (char)name[i]; text[1] = 0;
        } else {
            text[0] = '\\'; text[1] = 'u';
            text[2] = hexDigits[(name[i] >> 12) & 0xF]; text[3] = hexDigits[(name[i] >> 8) & 0xF];
            text[4] = hexDigits[(name[i] >> 4) & 0xF];  text[5] = hexDigits[name[i] & 0xF];
            text[6] = 0;
        }
        Emit(text);
    }
    Emit("'");
}

static void Verdict(BOOL ok, const char *check)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "PIMAGE: PASS " : "PIMAGE: FAIL ");
    Emit(check);
}

static DWORD WideLength(const WCHAR *text) { DWORD n = 0; while (text[n] != 0) n++; return n; }

/* The characters after the last backslash. */
static const WCHAR *LastComponent(const WCHAR *path, DWORD characters, DWORD *componentCharacters)
{
    DWORD start = characters;
    while (start > 0 && path[start - 1] != '\\') start--;
    *componentCharacters = characters - start;
    return path + start;
}

static BOOL SameText(const WCHAR *a, DWORD aCharacters, const WCHAR *b, DWORD bCharacters, BOOL ignoreCase)
{
    DWORD i;
    if (aCharacters != bCharacters) return FALSE;
    for (i = 0; i < aCharacters; i++) {
        WCHAR x = a[i], y = b[i];
        if (ignoreCase && x >= 'a' && x <= 'z') x = (WCHAR)(x - 32);
        if (ignoreCase && y >= 'a' && y <= 'z') y = (WCHAR)(y - 32);
        if (x != y) return FALSE;
    }
    return TRUE;
}

/* A class 27 answer: a UNICODE_STRING whose characters follow it, ending in
   a NUL. Returns its characters (0 when it is not that). */
static DWORD AnswerName(const BYTE *answer, ULONG returned, const WCHAR **name)
{
    const NAME_STRING *string = (const NAME_STRING *)answer;
    *name = string->Buffer;
    if ((const BYTE *)string->Buffer != answer + UNICODE_STRING_BYTES || string->Length == 0 ||
        string->Length > string->MaximumLength || returned != (ULONG)string->MaximumLength + UNICODE_STRING_BYTES)
        return 0;
    if (string->Buffer[string->Length / sizeof(WCHAR)] != 0) return 0;
    return string->Length / sizeof(WCHAR);
}

static void EmitAnswer(const char *label, DWORD status, ULONG returned, const BYTE *answer)
{
    const NAME_STRING *string = (const NAME_STRING *)answer;
    Emit("PIMAGE: INFO "); Emit(label);
    Emit(" status="); EmitHex(status); Emit(" returned="); EmitDecimal(returned);
    if (status == STATUS_SUCCESS_) {
        Emit(" length="); EmitDecimal(string->Length); Emit(" maximum="); EmitDecimal(string->MaximumLength);
        Emit(" name="); EmitName(string->Buffer, string->Length / sizeof(WCHAR));
    }
    Emit("\r\n");
}

void __stdcall start(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    static const WCHAR psapiName[] = { 'p','s','a','p','i','.','d','l','l', 0 };
    static const WCHAR devicePrefix[] = { '\\','D','e','v','i','c','e','\\', 0 };
    HMODULE ntdll = GetModuleHandleW(ntdllName), psapi = LoadLibraryW(psapiName);
    PFN_QueryInformationProcess query =
        (PFN_QueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
    PFN_GetProcessImageFileNameW imageNameW =
        psapi != NULL ? (PFN_GetProcessImageFileNameW)GetProcAddress(psapi, "GetProcessImageFileNameW") : NULL;
    PFN_GetProcessImageFileNameA imageNameA =
        psapi != NULL ? (PFN_GetProcessImageFileNameA)GetProcAddress(psapi, "GetProcessImageFileNameA") : NULL;
    static BYTE answer[ANSWER_BYTES];
    static WCHAR ownPath[MAX_PATH], wideName[NAME_CHARACTERS];
    static char ansiName[NAME_CHARACTERS];
    const WCHAR *name = NULL, *ownFile, *nameFile;
    DWORD status, characters = 0, ownFileCharacters, nameFileCharacters, i;
    ULONG returned = 0, ownReturned = 0;
    HANDLE process;

    Emit("PIMAGE: START\r\n");
    if (query == NULL || GetModuleFileNameW(NULL, ownPath, MAX_PATH) == 0) {
        Verdict(FALSE, "setup");
        Emit("\r\n");
        ExitProcess(1);
    }
    ownFile = LastComponent(ownPath, WideLength(ownPath), &ownFileCharacters);

    /* class-27-own */
    status = (DWORD)query(GetCurrentProcess(), PROCESS_IMAGE_FILE_NAME_CLASS, answer, sizeof(answer), &returned);
    EmitAnswer("class-27-own", status, returned, answer);
    if (status == STATUS_SUCCESS_) characters = AnswerName(answer, returned, &name);
    nameFile = characters != 0 ? LastComponent(name, characters, &nameFileCharacters) : NULL;
    Verdict(status == STATUS_SUCCESS_ && characters > 8 && SameText(name, 8, devicePrefix, 8, TRUE) &&
            nameFile != NULL && SameText(nameFile, nameFileCharacters, ownFile, ownFileCharacters, TRUE),
            "class-27-own");
    Emit("\r\n");
    ownReturned = returned;

    /* class-27-size-query, class-27-too-small */
    returned = 0;
    status = (DWORD)query(GetCurrentProcess(), PROCESS_IMAGE_FILE_NAME_CLASS, NULL, 0, &returned);
    Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && returned == ownReturned && returned != 0, "class-27-size-query");
    Emit(" status="); EmitHex(status); Emit(" returned="); EmitDecimal(returned); Emit("\r\n");
    returned = 0;
    status = ownReturned > 1 ? (DWORD)query(GetCurrentProcess(), PROCESS_IMAGE_FILE_NAME_CLASS, answer,
                                            ownReturned - 1, &returned) : 0xFFFFFFFFUL;
    Verdict(status == STATUS_INFO_LENGTH_MISMATCH_ && returned == ownReturned, "class-27-too-small");
    Emit(" status="); EmitHex(status); Emit(" returned="); EmitDecimal(returned); Emit("\r\n");

    /* class-27-other: the shell's process */
    {
        static const WCHAR user32Name[] = { 'u','s','e','r','3','2','.','d','l','l', 0 };
        HMODULE user32 = LoadLibraryW(user32Name);
        PFN_GetShellWindow shellWindow =
            user32 != NULL ? (PFN_GetShellWindow)GetProcAddress(user32, "GetShellWindow") : NULL;
        PFN_GetWindowThreadProcessId windowProcess =
            user32 != NULL ? (PFN_GetWindowThreadProcessId)GetProcAddress(user32, "GetWindowThreadProcessId") : NULL;
        DWORD shellId = 0;
        PVOID shell = shellWindow != NULL ? shellWindow() : NULL;
        if (shell != NULL && windowProcess != NULL) windowProcess(shell, &shellId);
        process = shellId != 0 ? OpenProcess(PROCESS_QUERY_INFORMATION_, FALSE, shellId) : NULL;
        returned = 0;
        status = process != NULL ? (DWORD)query(process, PROCESS_IMAGE_FILE_NAME_CLASS, answer, sizeof(answer),
                                                &returned) : 0xFFFFFFFFUL;
        EmitAnswer("class-27-other", status, returned, answer);
        characters = status == STATUS_SUCCESS_ ? AnswerName(answer, returned, &name) : 0;
        Verdict(status == STATUS_SUCCESS_ && characters > 8 && SameText(name, 8, devicePrefix, 8, TRUE),
                "class-27-other");
        Emit("\r\n");
        if (process != NULL) CloseHandle(process);
    }

    /* class-27-no-access, class-27-bad-handle */
    process = OpenProcess(SYNCHRONIZE_, FALSE, GetCurrentProcessId());
    status = process != NULL ? (DWORD)query(process, PROCESS_IMAGE_FILE_NAME_CLASS, answer, sizeof(answer), &returned)
                             : 0xFFFFFFFFUL;
    Verdict(status == STATUS_ACCESS_DENIED_, "class-27-no-access");
    Emit(" status="); EmitHex(status); Emit("\r\n");
    if (process != NULL) CloseHandle(process);
    status = (DWORD)query((HANDLE)(ULONG_PTR)0x7FFC, PROCESS_IMAGE_FILE_NAME_CLASS, answer, sizeof(answer), &returned);
    Verdict(status == STATUS_INVALID_HANDLE_, "class-27-bad-handle");
    Emit(" status="); EmitHex(status); Emit("\r\n");

    /* psapi-w, psapi-w-too-small, psapi-a: against class 27's own answer */
    status = (DWORD)query(GetCurrentProcess(), PROCESS_IMAGE_FILE_NAME_CLASS, answer, sizeof(answer), &returned);
    characters = status == STATUS_SUCCESS_ ? AnswerName(answer, returned, &name) : 0;
    {
        DWORD got = 0, error = 0;
        for (i = 0; i < NAME_CHARACTERS; i++) wideName[i] = 0xA5A5;
        if (imageNameW != NULL) got = imageNameW(GetCurrentProcess(), wideName, NAME_CHARACTERS);
        Verdict(imageNameW != NULL && characters != 0 && got == characters &&
                SameText(wideName, got, name, characters, FALSE) && wideName[got] == 0, "psapi-w");
        Emit(" returned="); EmitDecimal(got); Emit(" name=");
        if (imageNameW != NULL) EmitName(wideName, got < NAME_CHARACTERS ? got : 0); else Emit("(no function)");
        Emit("\r\n");
        SetLastError(0);
        got = imageNameW != NULL ? imageNameW(GetCurrentProcess(), wideName, 4) : 0xFFFFFFFFUL;
        error = GetLastError();
        Verdict(got == 0 && error == ERROR_INSUFFICIENT_BUFFER_, "psapi-w-too-small");
        Emit(" returned="); EmitDecimal(got); Emit(" error="); EmitDecimal(error); Emit("\r\n");

        /* psapi-w-exact: room for the characters and the NUL. */
        for (i = 0; i < NAME_CHARACTERS; i++) wideName[i] = 0xA5A5;
        got = imageNameW != NULL && characters != 0 && characters + 1 < NAME_CHARACTERS
              ? imageNameW(GetCurrentProcess(), wideName, characters + 1) : 0xFFFFFFFFUL;
        Verdict(got == characters && SameText(wideName, characters, name, characters, FALSE) &&
                wideName[characters] == 0, "psapi-w-exact");
        Emit(" returned="); EmitDecimal(got); Emit("\r\n");

        /* psapi-w-no-nul-room: exactly the characters. */
        SetLastError(0);
        got = imageNameW != NULL && characters != 0 ? imageNameW(GetCurrentProcess(), wideName, characters)
                                                    : 0xFFFFFFFFUL;
        error = GetLastError();
        Verdict(got == 0 && error == ERROR_INSUFFICIENT_BUFFER_, "psapi-w-no-nul-room");
        Emit(" returned="); EmitDecimal(got); Emit(" error="); EmitDecimal(error); Emit("\r\n");
    }
    {
        DWORD got = 0, ansiCharacters = 0;
        BOOL same = FALSE;
        for (i = 0; i < NAME_CHARACTERS; i++) ansiName[i] = (char)0xA5;
        if (imageNameA != NULL) got = imageNameA(GetCurrentProcess(), ansiName, NAME_CHARACTERS);
        while (ansiCharacters < NAME_CHARACTERS && ansiName[ansiCharacters] != 0) ansiCharacters++;
        if (characters != 0 && ansiCharacters == characters) {
            same = TRUE;
            for (i = 0; i < characters; i++)
                if (name[i] < 0x80 && (BYTE)ansiName[i] != (BYTE)name[i]) same = FALSE;
        }
        {
            /* XP's count, where it does not depend on what its buffer held
               after the name: a single-byte code page (every UTF-16 unit one
               byte) and a name of ASCII characters. */
            static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
            PFN_GetCPInfo codePageInformation =
                (PFN_GetCPInfo)GetProcAddress(GetModuleHandleW(kernel32Name), "GetCPInfo");
            UINT codePageInfo[CODE_PAGE_INFO_BYTES / sizeof(UINT)];
            BOOL countKnown = characters != 0 && codePageInformation != NULL &&
                              codePageInformation(GetACP(), codePageInfo) &&
                              codePageInfo[0] == 1;                     /* MaxCharSize */
            for (i = 0; countKnown && i < characters; i++)
                if (name[i] >= 0x80) countKnown = FALSE;
            if (countKnown && got != 2 * characters - 1) same = FALSE;
            Verdict(imageNameA != NULL && same, "psapi-a");
            Emit(" returned="); EmitDecimal(got); Emit(" string-length="); EmitDecimal(ansiCharacters);
            Emit(countKnown ? " count-checked" : " count-not-checked");
            Emit("\r\n");
        }
        /* psapi-a-under-twice: the string would fit, XP's conversion does
           not. */
        {
            DWORD error;
            SetLastError(0);
            got = imageNameA != NULL && characters > 1 ? imageNameA(GetCurrentProcess(), ansiName, characters + 1)
                                                       : 0xFFFFFFFFUL;
            error = GetLastError();
            Verdict(got == 0 && error == ERROR_INSUFFICIENT_BUFFER_, "psapi-a-under-twice");
            Emit(" returned="); EmitDecimal(got); Emit(" error="); EmitDecimal(error); Emit("\r\n");
        }
    }

    Emit("PIMAGE: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
