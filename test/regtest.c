/*===========================================================================
 * regtest.c -- test whether advapi32!RegisterTraceGuidsA blocks on Windows 2000.
 * osetup.dll's DllMain init (function at 0x101f43eb) calls RegisterTraceGuidsA
 * right after GetVersionExA/GetModuleHandleW; if that ETW registration blocks,
 * the whole osetup load wedges. Resolves it via GetProcAddress (no import lib),
 * calls it with a minimal one-GUID registration, and brackets it on COM1.
 *===========================================================================*/
typedef unsigned long  DWORD;
typedef unsigned long  ULONG;
typedef void          *HANDLE;
typedef void          *HMODULE;
typedef void          *PVOID;
typedef const char    *LPCSTR;
typedef unsigned short USHORT;
typedef unsigned char  UCHAR;
#define WINAPI  __stdcall
#define NULL ((void*)0)

typedef struct { ULONG d1; USHORT d2, d3; UCHAR d4[8]; } GUID_;
typedef struct { const GUID_ *Guid; HANDLE RegHandle; } TRACE_GUID_REG;

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) int     WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) void   *WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) void    WINAPI ExitProcess(DWORD);
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

#define GENERIC_WRITE 0x40000000u
#define FILE_SHARE_RW 0x3u
#define OPEN_EXISTING 3

static HANDLE com;
static void wr(const char *s){ DWORD n=0,w; while(s[n])n++; WriteFile(com,s,n,&w,NULL); }
static void wrhex(DWORD v){ char b[11]; int i; b[0]='0';b[1]='x';
    for(i=0;i<8;i++){int t=(int)((v>>((7-i)*4))&0xF); b[2+i]=(char)(t<10?'0'+t:'a'+t-10);} b[10]=0; wr(b);}

/* WMIDPREQUEST control callback: just succeed. */
static ULONG WINAPI ControlCb(DWORD RequestCode, PVOID Context, ULONG *Reserved, PVOID Buffer)
{ (void)RequestCode;(void)Context;(void)Reserved;(void)Buffer; return 0; }

typedef ULONG (WINAPI *PFN_Reg)(void *cb, PVOID ctx, const GUID_ *control, ULONG count,
                                TRACE_GUID_REG *reg, LPCSTR mofImage, LPCSTR mofRes, HANDLE *outH);

void start(void)
{
    static const GUID_ ctrl = { 0x11223344, 0x5566, 0x7788, {1,2,3,4,5,6,7,8} };
    static const GUID_ trc  = { 0xaabbccdd, 0xeeff, 0x1122, {8,7,6,5,4,3,2,1} };
    TRACE_GUID_REG reg; HANDLE regH = NULL; HMODULE adv; PFN_Reg fn; ULONG rc;

    (void)GetSystemMetrics(0);
    com = CreateFileA("COM1", GENERIC_WRITE, FILE_SHARE_RW, NULL, OPEN_EXISTING, 0, NULL);
    wr("RT: start, OS="); wrhex(GetVersion() & 0xffff); wr("\r\n");

    adv = LoadLibraryA("advapi32.dll");
    fn  = (PFN_Reg)GetProcAddress(adv, "RegisterTraceGuidsA");
    if (!fn) { wr("RT: RegisterTraceGuidsA not found\r\n"); ExitProcess(1); }

    reg.Guid = &trc; reg.RegHandle = NULL;
    wr("RT: calling RegisterTraceGuidsA ...\r\n");
    rc = fn((void*)ControlCb, NULL, &ctrl, 1, &reg, NULL, NULL, &regH);
    wr("RT: RETURNED rc="); wrhex(rc); wr(" handle="); wrhex((DWORD)(unsigned long)regH); wr("\r\n");
    wr("RT: done\r\n");
    ExitProcess(0);
}
