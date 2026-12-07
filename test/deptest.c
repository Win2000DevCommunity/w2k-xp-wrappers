/*===========================================================================
 * deptest.c -- isolate which osetup.dll dependency hangs at load time.
 *
 * osetup.dll (the Office setup engine) statically imports ~18 DLLs. A
 * LoadLibrary of osetup hangs on Windows 2000, so this probe loads each
 * dependency on its own, in osetup's import order, logging before and after
 * each. The dependency whose "loading X" has no matching "X ok" is the one
 * whose load (its DllMain or dependency chain) hangs. Output to COM1, "DT:".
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
__declspec(dllimport) void    WINAPI ExitProcess(DWORD);
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);   /* pulls in user32 -> ExCompat */

#define GENERIC_WRITE 0x40000000u
#define FILE_SHARE_RW 0x00000003u
#define OPEN_EXISTING 3

static HANDLE g_com;
static void wr(const char *s){ DWORD n=0,w; while(s[n])n++; WriteFile(g_com,s,n,&w,NULL); }
static void wrhex(DWORD v){ char b[11]; int i; b[0]='0';b[1]='x';
    for(i=0;i<8;i++){int t=(int)((v>>((7-i)*4))&0xF); b[2+i]=(char)(t<10?'0'+t:'a'+t-10);} b[10]=0; wr(b);}

void start(void)
{
    /* osetup.dll's imported DLLs, in header order; msi.dll is OUR deployed 3.1
       engine, the most-suspect non-stock dependency, tested among the rest. */
    static const char *deps[] = {
        "ole32.dll", "OLEAUT32.dll", "SHELL32.dll", "VERSION.dll", "SHLWAPI.dll",
        "WINTRUST.dll", "msi.dll", "Secur32.dll", "dbghelp.dll", "PSAPI.DLL",
        "GDI32.dll", "OLEACC.dll", "IMM32.dll", "hlink.dll", NULL
    };
    int i;

    (void)GetSystemMetrics(0);
    g_com = CreateFileA("COM1", GENERIC_WRITE, FILE_SHARE_RW, NULL, OPEN_EXISTING, 0, NULL);
    wr("DT: start\r\n");

    for (i = 0; deps[i]; i++) {
        HMODULE h;
        wr("DT: loading "); wr(deps[i]); wr(" ...\r\n");
        h = LoadLibraryA(deps[i]);
        if (h) { wr("DT:   "); wr(deps[i]); wr(" ok h="); wrhex((DWORD)(unsigned long)h); wr("\r\n"); }
        else   { wr("DT:   "); wr(deps[i]); wr(" FAILED gle="); wrhex(GetLastError()); wr("\r\n"); }
    }

    wr("DT: all deps processed; now the engine itself\r\n");
    {
        HMODULE h = LoadLibraryA("D:\\PROPLUS.WW\\OSETUP.DLL");
        if (h) { wr("DT: OSETUP ok h="); wrhex((DWORD)(unsigned long)h); wr("\r\n"); }
        else   { wr("DT: OSETUP FAILED gle="); wrhex(GetLastError()); wr("\r\n"); }
    }
    wr("DT: done\r\n");
    CloseHandle(g_com);
    ExitProcess(0);
}
