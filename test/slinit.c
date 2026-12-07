/*===========================================================================
  slinit.c -- reproduce, in isolation, Office 2010's osppcext.dll!SLInitialize
  failing on Windows 2000 (the call behind setup's CAInitSPPTokenStore, which
  returns 0x80070057 and rolls the whole install back).

  osppcext.dll is obfuscated, so its failure cannot be read statically. This
  harness loads the OSPP client libraries exactly as the install's custom action
  does and calls SLInitialize() -- which takes no arguments (confirmed from the
  caller) -- then reports the HRESULT. A fast, debugger-free way to confirm the
  fault reproduces outside the installer before instrumenting the cause.

  Reports to COM1 and C:\SLINIT.TXT. Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL

typedef LONG (WINAPI *PFN_SLInitialize)(void);

#define OSPP_DIR "C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\"

static HANDLE g_log, g_com;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){
    DWORD w;
    if(g_log)WriteFile(g_log,s,slen(s),&w,0);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);
}
static char* puthex(char*p, DWORD v){
    int i; *p++='0'; *p++='x';
    for(i=28;i>=0;i-=4)*p++="0123456789abcdef"[(v>>i)&0xf];
    *p=0; return p;
}
static void emit_hex(const char* label, DWORD v){
    char line[80]; char* p=line; const char* c=label;
    while(*c)*p++=*c++;
    p=puthex(p,v); *p++='\r'; *p++='\n'; *p=0;
    emit(line);
}

void start(void)
{
    HMODULE c, e;
    PFN_SLInitialize slinit;
    LONG hr;

    g_com = CreateFileA("COM1", GENERIC_WRITE, 0, 0, 3 /*OPEN_EXISTING*/, 0, 0);
    g_log = CreateFileA("C:\\SLINIT.TXT", GENERIC_WRITE, FILE_SHARE_RW, 0,
                        CREATE_ALWAYS, 0, 0);
    emit("=== osppcext!SLInitialize isolation repro ===\r\n");

    /* Load the OSPP client first (osppcext delay-imports it), then osppcext. */
    c = LoadLibraryA(OSPP_DIR "OSPPC.DLL");
    emit_hex("osppc.dll     = ", (DWORD)(ULONG_PTR)c);
    if(!c) emit_hex("  LoadLibrary osppc gle=", GetLastError());

    e = LoadLibraryA(OSPP_DIR "OSPPCEXT.DLL");
    emit_hex("osppcext.dll  = ", (DWORD)(ULONG_PTR)e);
    if(!e){ emit_hex("  LoadLibrary osppcext gle=", GetLastError());
            if(g_log)CloseHandle(g_log); ExitProcess(1); }

    slinit = (PFN_SLInitialize)GetProcAddress(e, "SLInitialize");
    emit_hex("SLInitialize  = ", (DWORD)(ULONG_PTR)slinit);
    if(!slinit){ if(g_log)CloseHandle(g_log); ExitProcess(2); }

    hr = slinit();
    emit_hex("SLInitialize() returned HRESULT = ", (DWORD)hr);
    emit("=== done ===\r\n");

    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
