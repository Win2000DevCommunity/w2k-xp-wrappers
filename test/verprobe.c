/*===========================================================================
 * verprobe.c -- report what the OS-version APIs return on this image, and
 *               whether MSVCRT.DLL loads, so we can see why Office setup's
 *               MSVCRT init fails with "not compatible with Win32s".
 *
 * Logs to COM1 with a "VP:" prefix, like the other probes.
 *===========================================================================*/
typedef unsigned short WORD; typedef unsigned long DWORD; typedef int BOOL;
typedef void* HANDLE; typedef void* HMODULE; typedef const char* LPCSTR;
typedef char* LPSTR; typedef unsigned char BYTE; typedef DWORD* PDWORD; typedef void* LPVOID;
#define WINAPI __stdcall
#define NULL ((void*)0)
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)

typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    char  szCSDVersion[128];
    WORD  wServicePackMajor, wServicePackMinor, wSuiteMask;
    BYTE  wProductType, wReserved;
} OSVERSIONINFOEXA;

__declspec(dllimport) HANDLE WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE,const void*,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL   WINAPI GetVersionExA(void*);
__declspec(dllimport) DWORD  WINAPI GetVersion(void);
__declspec(dllimport) DWORD  WINAPI GetEnvironmentVariableA(LPCSTR,LPSTR,DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) void   WINAPI ExitProcess(DWORD);

static HANDLE com1; static char lb[256]; static int ln;
static void emit(const char*s,int n){DWORD w;if(com1!=INVALID_HANDLE_VALUE)WriteFile(com1,s,(DWORD)n,&w,NULL);}
static int sl(const char*s){int n=0;while(s[n])n++;return n;}
static void ap(const char*s){int n=sl(s),i=0;while(i<n&&ln<250)lb[ln++]=s[i++];}
static void aph(DWORD v){const char*h="0123456789abcdef";char b[11];int i;b[0]='0';b[1]='x';for(i=0;i<8;i++)b[2+i]=h[(v>>((7-i)*4))&0xF];b[10]=0;ap(b);}
static void apd(DWORD v){char t[12];int i=0;if(!v){ap("0");return;}while(v){t[i++]=(char)('0'+v%10);v/=10;}while(i)lb[ln++]=t[--i];}
static void nl(void){lb[ln++]='\r';lb[ln++]='\n';emit(lb,ln);ln=0;}

void __stdcall start(void)
{
    OSVERSIONINFOEXA vi; char env[64]; DWORD n; HMODULE h; int i;
    com1=CreateFileA("COM1",0x40000000,3,NULL,3,0,NULL);
    ap("VP:begin"); nl();

    /* 1) the real (augmented-kernel32) GetVersionExA */
    for(i=0;i<(int)sizeof(vi);i++) ((char*)&vi)[i]=0;
    vi.dwOSVersionInfoSize=sizeof(vi);
    if(GetVersionExA(&vi)){
        ap("VP:GetVersionExA platformId="); apd(vi.dwPlatformId);
        ap(" major="); apd(vi.dwMajorVersion);
        ap(" minor="); apd(vi.dwMinorVersion);
        ap(" build="); apd(vi.dwBuildNumber); nl();
    } else { ap("VP:GetVersionExA FAILED"); nl(); }

    /* 2) legacy GetVersion packed value */
    ap("VP:GetVersion="); aph(GetVersion()); nl();

    /* 3) the compat knob */
    n=GetEnvironmentVariableA("_COMPAT_VER_NNN",env,sizeof(env));
    ap("VP:_COMPAT_VER_NNN="); if(n&&n<sizeof(env)) ap(env); else ap("(unset)"); nl();

    /* 3b) is any ExWrapper module loaded in THIS (un-redirected) process? */
    ap("VP:ExKernel loaded="); aph((DWORD)GetModuleHandleA("ExKernel.dll"));
    ap(" ExCore="); aph((DWORD)GetModuleHandleA("ExCore.dll")); nl();

    /* 4) does the system MSVCRT.DLL load in this (ordinary) process? */
    h=LoadLibraryA("MSVCRT.DLL");
    ap("VP:LoadLibrary(MSVCRT.DLL)="); aph((DWORD)h);
    if(!h){ ap(" GetLastError="); apd(GetLastError()); }
    nl();

    ap("VP:done"); nl();
    CloseHandle(com1);
    ExitProcess(0);
}
