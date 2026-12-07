/*===========================================================================
 * loadtest.c -- diagnostic probe for the Office-setup hang on Windows 2000.
 *
 * Imports user32 (GetSystemMetrics) so the AppInit_DLLs resident ExCompat.dll
 * is loaded and -- if this image has a saved compatibility entry -- the PEB
 * version is spoofed before this code runs. It then:
 *   1. reports GetVersion() (what the spoof made this process see), and
 *   2. attempts LoadLibraryA on the Office setup engine (OSETUP.DLL, a
 *      subsystem-5.1 / XP-era DLL), reporting the module handle or the
 *      GetLastError. A failure with error 193 (ERROR_BAD_EXE_FORMAT, 0xC1)
 *      means the ntdll DLL-load subsystem-version gate is NOT relaxed on this
 *      image; a clean load means the gate is fine and setup hangs elsewhere.
 *
 * The engine path (argv-free, to keep the freestanding binary tiny) is tried
 * on each plausible source drive letter so the probe does not depend on which
 * letter the CD took. Output goes to COM1 with an "LT:" prefix.
 *===========================================================================*/
typedef unsigned long  DWORD;
typedef void          *HANDLE;
typedef void          *HMODULE;
typedef const char    *LPCSTR;
typedef int            BOOL;
#define WINAPI __stdcall
#define NULL ((void*)0)

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) void    WINAPI ExitProcess(DWORD);
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);   /* pulls in user32 */

#define GENERIC_WRITE     0x40000000u
#define FILE_SHARE_RW     0x00000003u
#define OPEN_EXISTING     3

static HANDLE g_com;

static void wr(const char *s)
{
    DWORD n = 0, w;
    while (s[n]) n++;
    WriteFile(g_com, s, n, &w, NULL);
}

static void wrhex(DWORD v)
{
    char b[11];
    int i;
    b[0] = '0'; b[1] = 'x';
    for (i = 0; i < 8; i++) {
        int nib = (int)((v >> ((7 - i) * 4)) & 0xF);
        b[2 + i] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
    }
    b[10] = 0;
    wr(b);
}

void start(void)
{
    static const char *drives[] = { "D", "E", "F", "G", "H", NULL };
    char path[40];
    int d, k;

    (void)GetSystemMetrics(0);     /* ensure user32 (and ExCompat) are loaded */

    g_com = CreateFileA("COM1", GENERIC_WRITE, FILE_SHARE_RW, NULL, OPEN_EXISTING, 0, NULL);

    wr("LT: start\r\n");
    {
        DWORD v   = GetVersion();
        DWORD maj = v & 0xFF;
        DWORD min = (v >> 8) & 0xFF;
        wr("LT: this process sees OS "); wrhex(maj); wr("."); wrhex(min); wr("\r\n");
    }

    /* Build "<d>:\PROPLUS.WW\OSETUP.DLL" for each candidate drive and try it.
       gle 2 (file) / 3 (path) just means "not this drive"; any other error --
       notably 193 (ERROR_BAD_EXE_FORMAT) -- is the real answer. */
    for (d = 0; drives[d]; d++) {
        const char *suffix = ":\\PROPLUS.WW\\OSETUP.DLL";
        HMODULE h;
        path[0] = drives[d][0];
        for (k = 0; suffix[k]; k++) path[1 + k] = suffix[k];
        path[1 + k] = 0;

        wr("LT: try "); wr(path); wr(" -> ");
        h = LoadLibraryA(path);
        if (h) { wr("LOADED ok h="); wrhex((DWORD)(unsigned long)h); wr("\r\n"); break; }
        else {
            DWORD e = GetLastError();
            wr("FAILED gle="); wrhex(e); wr("\r\n");
            if (e != 2 && e != 3) break;   /* a real load error, not wrong drive */
        }
    }

    wr("LT: done\r\n");
    CloseHandle(g_com);
    ExitProcess(0);
}
