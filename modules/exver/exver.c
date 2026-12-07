/*===========================================================================
 * exver.c -- EXVER.EXE: print the file version and byte size of one or more
 *            files, one line each, to standard output.
 *
 * PURPOSE
 *   A tiny verification aid used after the ExWrapper shims are installed, to
 *   confirm from a live Windows 2000 command prompt which build of each
 *   system DLL is actually on disk -- most importantly kernel32.dll and
 *   ntdll.dll, whose Update-Rollup-1 build is 5.0.2195.7006. The ExWrapper
 *   installer replaces these as protected/KnownDLLs through a boot-time swap,
 *   so a post-reboot check that the expected build landed is valuable.
 *
 *   Note that the version *number* alone cannot distinguish the stock
 *   Rollup 1 kernel32/ntdll from the ExWrapper-augmented ones: both report
 *   5.0.2195.7006 (the augmentation adds exports but preserves the version
 *   resource). A byte-for-byte compare (e.g. the shell's FC /B against the
 *   known-good augmented copy) is what proves the augmented image is in place.
 *   EXVER reports the version as a human-readable cross-check alongside that.
 *
 * USAGE
 *   EXVER <file> [<file> ...]
 *   e.g.  EXVER %SystemRoot%\system32\kernel32.dll %SystemRoot%\system32\ntdll.dll
 *
 * OUTPUT (one line per file)
 *   <major>.<minor>.<build>.<revision>  <size> bytes  <path>
 *   or, when a file carries no version resource:
 *   (no version)  <size> bytes  <path>
 *   or, when the file cannot be opened:
 *   (not found)  <path>
 *
 * DESIGN
 *   Freestanding and CRT-free (entry point "start"), pinned to OS version
 *   5.00 so it runs on Windows 2000, and importing only APIs that stock
 *   Windows 2000 already exports. All text handling is done in UTF-16 to stay
 *   correct on every localized Windows 2000 (paths may contain non-ASCII
 *   characters); only the numeric fields and fixed labels are ASCII. No
 *   filesystem path is hardcoded -- callers pass fully-expanded paths.
 *===========================================================================*/

#define WIN32_LEAN_AND_MEAN
typedef unsigned short WCHAR;
typedef unsigned long  DWORD;
typedef unsigned int   UINT;
typedef unsigned short WORD;
typedef int            BOOL;
typedef void          *HANDLE;
typedef const WCHAR   *LPCWSTR;
typedef WCHAR         *LPWSTR;

#define WINAPI __stdcall
#define NULL   ((void *)0)
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define STD_OUTPUT_HANDLE ((DWORD)-11)

/* GetFileAttributesEx info level + the WIN32_FILE_ATTRIBUTE_DATA we read. */
#define GetFileExInfoStandard 0

typedef struct _FILETIME { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef struct _WIN32_FILE_ATTRIBUTE_DATA {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
} WIN32_FILE_ATTRIBUTE_DATA;

/* The fixed, language-independent version block returned by VerQueryValue("\"). */
typedef struct _VS_FIXEDFILEINFO {
    DWORD dwSignature;            /* 0xFEEF04BD when valid                     */
    DWORD dwStrucVersion;
    DWORD dwFileVersionMS;        /* high word = major, low word = minor       */
    DWORD dwFileVersionLS;        /* high word = build, low word = revision    */
    DWORD dwProductVersionMS;
    DWORD dwProductVersionLS;
    DWORD dwFileFlagsMask;
    DWORD dwFileFlags;
    DWORD dwFileOS;
    DWORD dwFileType;
    DWORD dwFileSubtype;
    DWORD dwFileDateMS;
    DWORD dwFileDateLS;
} VS_FIXEDFILEINFO;

#define HIWORD(l) ((WORD)(((DWORD)(l) >> 16) & 0xFFFF))
#define LOWORD(l) ((WORD)((DWORD)(l) & 0xFFFF))

/* --- imports (resolved from stock Windows 2000 DLLs via the .def files) --- */
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) void   WINAPI ExitProcess(UINT);
__declspec(dllimport) BOOL   WINAPI GetFileAttributesExW(LPCWSTR, int, void *);

__declspec(dllimport) DWORD  WINAPI GetFileVersionInfoSizeW(LPCWSTR, DWORD *);
__declspec(dllimport) BOOL   WINAPI GetFileVersionInfoW(LPCWSTR, DWORD, DWORD, void *);
__declspec(dllimport) BOOL   WINAPI VerQueryValueW(const void *, LPCWSTR, void **, UINT *);

/*---------------------------------------------------------------------------
 * Small freestanding helpers (no CRT).
 *-------------------------------------------------------------------------*/

/* Append the ASCII bytes of `s` to byte buffer `out` at *pos. */
static void PutAscii(char *out, int *pos, const char *s)
{
    while (*s) out[(*pos)++] = *s++;
}

/* Append the decimal text of `v` to byte buffer `out` at *pos. */
static void PutUint(char *out, int *pos, DWORD v)
{
    char tmp[12];
    int  n = 0;
    if (v == 0) { out[(*pos)++] = '0'; return; }
    while (v) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) out[(*pos)++] = tmp[--n];
}

/* Append UTF-16 string `w` to byte buffer `out` at *pos as UTF-8. Keeps the
 * tool correct for non-ASCII paths on localized Windows 2000. */
static void PutUtf16AsUtf8(char *out, int *pos, const WCHAR *w)
{
    for (; *w; w++) {
        unsigned c = *w;
        if (c < 0x80) {
            out[(*pos)++] = (char)c;
        } else if (c < 0x800) {
            out[(*pos)++] = (char)(0xC0 | (c >> 6));
            out[(*pos)++] = (char)(0x80 | (c & 0x3F));
        } else {
            out[(*pos)++] = (char)(0xE0 | (c >> 12));
            out[(*pos)++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out[(*pos)++] = (char)(0x80 | (c & 0x3F));
        }
    }
}

/* Write a NUL-free byte buffer of `len` bytes to standard output. */
static void WriteOut(const char *buf, int len)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  written;
    WriteFile(h, buf, (DWORD)len, &written, NULL);
}

/*---------------------------------------------------------------------------
 * Command-line parsing. CRT-free, so GetCommandLineW is parsed by hand into a
 * sequence of arguments. Supports double-quoted arguments so paths containing
 * spaces (e.g. "%ProgramFiles%\...") are handled correctly.
 *
 * NextArg advances *p past the current argument, writing the de-quoted, NUL-
 * terminated argument text into `dst` (capacity dstMax WCHARs). Returns 1 if
 * an argument was produced, 0 at end of line.
 *-------------------------------------------------------------------------*/
static int NextArg(const WCHAR **p, WCHAR *dst, int dstMax)
{
    const WCHAR *s = *p;
    int  n = 0;
    int  inQuotes = 0;

    while (*s == ' ' || *s == '\t') s++;        /* skip leading whitespace */
    if (*s == 0) { *p = s; return 0; }

    while (*s) {
        if (*s == '"') { inQuotes = !inQuotes; s++; continue; }
        if (!inQuotes && (*s == ' ' || *s == '\t')) break;
        if (n < dstMax - 1) dst[n++] = *s;
        s++;
    }
    dst[n] = 0;
    *p = s;
    return 1;
}

/*---------------------------------------------------------------------------
 * Report one file: its version (if any) and byte size.
 *-------------------------------------------------------------------------*/
static void ReportFile(const WCHAR *path)
{
    /* Generous static buffers: version resources for system DLLs are a few KB,
     * and a single output line is well under 4 KB even with a long UTF-8 path. */
    static unsigned char verBuf[65536];
    char   line[8192];
    int    pos = 0;

    WIN32_FILE_ATTRIBUTE_DATA fad;
    BOOL   haveSize = GetFileAttributesExW(path, GetFileExInfoStandard, &fad);

    DWORD  dummyHandle = 0;
    DWORD  verSize = GetFileVersionInfoSizeW(path, &dummyHandle);
    int    haveVer = 0;
    DWORD  major = 0, minor = 0, build = 0, revision = 0;

    if (!haveSize) {
        PutAscii(line, &pos, "(not found)  ");
        PutUtf16AsUtf8(line, &pos, path);
        line[pos++] = '\r'; line[pos++] = '\n';
        WriteOut(line, pos);
        return;
    }

    if (verSize != 0 && verSize <= sizeof(verBuf) &&
        GetFileVersionInfoW(path, 0, verSize, verBuf)) {
        VS_FIXEDFILEINFO *ffi = NULL;
        UINT len = 0;
        /* L"\\" selects the root fixed-info block, independent of language. */
        static const WCHAR root[] = { '\\', 0 };
        if (VerQueryValueW(verBuf, root, (void **)&ffi, &len) &&
            ffi != NULL && ffi->dwSignature == 0xFEEF04BD) {
            major    = HIWORD(ffi->dwFileVersionMS);
            minor    = LOWORD(ffi->dwFileVersionMS);
            build    = HIWORD(ffi->dwFileVersionLS);
            revision = LOWORD(ffi->dwFileVersionLS);
            haveVer  = 1;
        }
    }

    if (haveVer) {
        PutUint(line, &pos, major);    line[pos++] = '.';
        PutUint(line, &pos, minor);    line[pos++] = '.';
        PutUint(line, &pos, build);    line[pos++] = '.';
        PutUint(line, &pos, revision);
    } else {
        PutAscii(line, &pos, "(no version)");
    }

    PutAscii(line, &pos, "  ");
    PutUint(line, &pos, fad.nFileSizeLow);
    PutAscii(line, &pos, " bytes  ");
    PutUtf16AsUtf8(line, &pos, path);
    line[pos++] = '\r'; line[pos++] = '\n';
    WriteOut(line, pos);
}

/*---------------------------------------------------------------------------
 * Entry point. Freestanding: no CRT startup, so we parse the command line
 * ourselves and call ExitProcess rather than returning.
 *-------------------------------------------------------------------------*/
void start(void)
{
    const WCHAR *cmd = (const WCHAR *)GetCommandLineW();
    WCHAR        arg[1024];
    int          count = 0;

    /* The first token is this program's own name; skip it. */
    NextArg(&cmd, arg, 1024);

    while (NextArg(&cmd, arg, 1024)) {
        ReportFile(arg);
        count++;
    }

    if (count == 0) {
        static const char usage[] =
            "EXVER - print file version and size\r\n"
            "Usage: EXVER <file> [<file> ...]\r\n";
        WriteOut(usage, sizeof(usage) - 1);
    }

    ExitProcess(0);
}
