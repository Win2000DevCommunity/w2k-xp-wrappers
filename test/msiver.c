/*===========================================================================
  msiver.c -- print system32\msi.dll's file version to COM1 (prefix "MSIVER:").

  A tiny freestanding, CRT-free probe used to confirm, post-reboot, that the
  ExWrapper installer's direct-binary deploy actually put Windows Installer 4.5
  in place (msi.dll 4.5.x) rather than the in-box 2.0/3.1. No hardcoded path: the
  system directory comes from GetSystemDirectoryW, so it is correct on any W2K.
===========================================================================*/
typedef unsigned short WCHAR; typedef unsigned short WORD; typedef unsigned long DWORD;
typedef unsigned long ULONG; typedef unsigned int UINT; typedef int BOOL;
typedef void *HANDLE; typedef unsigned char BYTE;
#define WINAPI __stdcall
#define NULL ((void*)0)
#define GENERIC_WRITE 0x40000000u
#define OPEN_EXISTING 3u

__declspec(dllimport) UINT   WINAPI GetSystemDirectoryW(WCHAR*, UINT);
__declspec(dllimport) HANDLE WINAPI CreateFileW(const WCHAR*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) void   WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD  WINAPI GetFileVersionInfoSizeW(const WCHAR*, DWORD*);
__declspec(dllimport) BOOL   WINAPI GetFileVersionInfoW(const WCHAR*, DWORD, DWORD, void*);
__declspec(dllimport) BOOL   WINAPI VerQueryValueW(const void*, const WCHAR*, void**, UINT*);

typedef struct { DWORD sig, sv, fvMS, fvLS; } VSFIXED;  /* first fields only     */

static HANDLE g_com;
static void emit(const char *s){ DWORD n=0,w=0; while(s[n])n++; if(g_com)WriteFile(g_com,s,n,&w,NULL); }
static void emitU(unsigned v){ char b[12]; int n=0; char o[12]; int k=0;
    if(v==0){emit("0");return;} while(v){b[n++]=(char)('0'+v%10);v/=10;} while(n)o[k++]=b[--n]; o[k]=0; emit(o); }

void start(void)
{
    static WCHAR path[300]; static BYTE buf[16384];
    WCHAR msi[] = {'\\','m','s','i','.','d','l','l',0};
    WCHAR bs[]  = {'\\',0};
    DWORD handle=0, size; UINT i, flen=0; void *fx=NULL; VSFIXED *vi;

    g_com = CreateFileW((WCHAR[]){'C','O','M','1',0}, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    i = GetSystemDirectoryW(path, 280);
    { UINT j=0; while(msi[j]){ path[i++]=msi[j++]; } path[i]=0; }   /* append "\msi.dll" */

    size = GetFileVersionInfoSizeW(path, &handle);
    if (size==0 || size>sizeof(buf)) { emit("MSIVER: msi.dll version unreadable\r\n"); CloseHandle(g_com); ExitProcess(1); }
    if (!GetFileVersionInfoW(path, 0, size, buf) || !VerQueryValueW(buf, bs, &fx, &flen) || !fx) {
        emit("MSIVER: msi.dll version query failed\r\n"); CloseHandle(g_com); ExitProcess(2);
    }
    vi = (VSFIXED*)fx;
    emit("MSIVER: msi.dll = ");
    emitU((vi->fvMS>>16)&0xFFFF); emit(".");
    emitU(vi->fvMS&0xFFFF);       emit(".");
    emitU((vi->fvLS>>16)&0xFFFF); emit(".");
    emitU(vi->fvLS&0xFFFF);
    if (((vi->fvMS>>16)&0xFFFF) > 4 || ((((vi->fvMS>>16)&0xFFFF)==4) && ((vi->fvMS&0xFFFF)>=5)))
        emit("  => MSI 4.5+ ACTIVE\r\n");
    else
        emit("  => NOT 4.5 yet\r\n");
    CloseHandle(g_com);
    ExitProcess(0);
}
