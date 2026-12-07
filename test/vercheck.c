/*============================================================================
 * vercheck.c -- ExCompat mechanism test target.
 *
 * A minimal program that (a) imports user32, so the AppInit_DLLs resident
 * ExCompat.dll is loaded into it, and (b) reports what the OS-version APIs then
 * see, to C:\VERCHK.TXT. Run it with and without a saved compatibility entry to
 * confirm the per-application PEB spoof takes effect -- including through
 * VerifyVersionInfo, which Office 2010's setup relies on.
 *
 * Reported:
 *   GV   : the packed GetVersion() value, decoded to major.minor (build)
 *   GVEX : GetVersionExA major.minor.build, service-pack string, SP-major
 *   VVI  : VerifyVersionInfo( major>=5 AND minor>=1 )  -> PASS or FAIL
 *============================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE WINAPI CreateFileA(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD  WINAPI GetVersion(void);
__declspec(dllimport) BOOL   WINAPI GetVersionExA(void *);
__declspec(dllimport) BOOL   WINAPI VerifyVersionInfoW(void *, DWORD, ULONGLONG);
/* One user32 import so user32 (and thus AppInit_DLLs/ExCompat) is loaded. */
__declspec(dllimport) INT    WINAPI GetSystemMetrics(INT);

typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    CHAR  szCSDVersion[128];
    WORD  wServicePackMajor, wServicePackMinor, wSuiteMask;
    BYTE  wProductType, wReserved;
} OSVERSIONINFOEXA;

#define VER_MINORVERSION   0x0000001
#define VER_MAJORVERSION   0x0000002
#define VER_GREATER_EQUAL  3

#define GENERIC_WRITE 0x40000000u
#define CREATE_ALWAYS 2u

static char  g_buf[1024];
static ULONG g_len = 0;

static void Put(const char *s) { while (*s && g_len < sizeof(g_buf) - 1) g_buf[g_len++] = *s++; }
static void PutU(ULONG v)
{
    char d[12]; int i = (int)sizeof(d); d[--i] = 0;
    do { d[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    Put(&d[i]);
}

void start(void)
{
    OSVERSIONINFOEXA vi;
    DWORD gv, written = 0;
    ULONG i;
    HANDLE h;
    BOOL vvi;
    /* Condition mask: major (field 1) and minor (field 0) both GREATER_EQUAL.
       3 bits per field -> (3<<3) | (3<<0) = 0x1B. */
    ULONGLONG cond = ((ULONGLONG)VER_GREATER_EQUAL << 3) | ((ULONGLONG)VER_GREATER_EQUAL << 0);

    (void)GetSystemMetrics(0);   /* force user32 load (AppInit path) */

    gv = GetVersion();
    Put("GV   : "); PutU(gv & 0xFF); Put("."); PutU((gv >> 8) & 0xFF);
    Put(" (build "); PutU((gv & 0x80000000u) ? 0 : ((gv >> 16) & 0x7FFF)); Put(")\r\n");

    for (i = 0; i < sizeof(vi); i++) ((BYTE *)&vi)[i] = 0;
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (GetVersionExA(&vi)) {
        Put("GVEX : "); PutU(vi.dwMajorVersion); Put("."); PutU(vi.dwMinorVersion);
        Put("."); PutU(vi.dwBuildNumber);
        Put("  csd=\""); Put(vi.szCSDVersion); Put("\"  spMajor="); PutU(vi.wServicePackMajor);
        Put("\r\n");
    } else {
        Put("GVEX : (GetVersionExA failed)\r\n");
    }

    for (i = 0; i < sizeof(vi); i++) ((BYTE *)&vi)[i] = 0;
    vi.dwOSVersionInfoSize = sizeof(vi);
    vi.dwMajorVersion = 5;
    vi.dwMinorVersion = 1;
    vvi = VerifyVersionInfoW(&vi, VER_MAJORVERSION | VER_MINORVERSION, cond);
    Put("VVI  : (>=5.1) "); Put(vvi ? "PASS" : "FAIL"); Put("\r\n");

    h = CreateFileA("C:\\VERCHK.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, g_buf, g_len, &written, NULL); CloseHandle(h); }
    ExitProcess(0);
}
