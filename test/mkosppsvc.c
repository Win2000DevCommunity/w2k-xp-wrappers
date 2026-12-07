/*===========================================================================
  mkosppsvc.c -- register the real osppsvc service pointing at the installed
  OSPPSVC.EXE, with the exact parameters Office 2010's MSI uses, so the
  client-side OSPP licensing path (osppc!SLOpen etc.) can be exercised in
  isolation -- without a full 15-minute install -- to reproduce and trace the
  "open token store" RPC failure seen in the real install's CAInstallSppPlugin.

  Creates (idempotently; opens the existing service if already present) a
  demand-start, own-process service named "osppsvc", image OSPPSVC.EXE,
  Dependencies="RpcSs", StartName="NT AUTHORITY\NetworkService". ExSvcAcctd,
  running alongside, rewrites the ObjectName to the ".\NetworkService" local form
  the Windows 2000 SCM can start. Does not delete or start the service; the
  orchestrating batch starts it. Reports to COM1 and C:\MKOSPP.TXT. No CRT.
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
#define OPEN_EXISTING 3UL
#define SC_MANAGER_ALL_ACCESS 0xF003FUL
#define SERVICE_ALL_ACCESS    0xF01FFUL
#define SERVICE_WIN32_OWN_PROCESS 0x10UL
#define SERVICE_DEMAND_START  0x3UL
#define SERVICE_ERROR_NORMAL  0x1UL

typedef HANDLE SC_HANDLE;
typedef SC_HANDLE (WINAPI *PFN_OpenSCManagerW)(const WCHAR*, const WCHAR*, DWORD);
typedef SC_HANDLE (WINAPI *PFN_CreateServiceW)(SC_HANDLE, const WCHAR*, const WCHAR*, DWORD, DWORD,
        DWORD, DWORD, const WCHAR*, const WCHAR*, DWORD*, const WCHAR*, const WCHAR*, const WCHAR*);
typedef SC_HANDLE (WINAPI *PFN_OpenServiceW)(SC_HANDLE, const WCHAR*, DWORD);
typedef BOOL (WINAPI *PFN_CloseServiceHandle)(SC_HANDLE);

static HANDLE g_log;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){DWORD w;HANDLE com;if(g_log)WriteFile(g_log,s,slen(s),&w,0);
    com=CreateFileA("COM1",GENERIC_WRITE,0,0,OPEN_EXISTING,0,0);
    if(com!=(HANDLE)(LONG_PTR)-1&&com){WriteFile(com,s,slen(s),&w,0);CloseHandle(com);}}
static void emitnum(DWORD v){char b[12];int i=10;b[11]=0;if(!v){emit("0");return;}while(v&&i>=0){b[i--]="0123456789"[v%10];v/=10;}emit(&b[i+1]);}

static const WCHAR kAccount[] = { 'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kSvcName[] = { 'o','s','p','p','s','v','c', 0 };
static const WCHAR kDisplay[] = { 'O','f','f','i','c','e',' ','S','o','f','t','w','a','r','e',' ',
    'P','r','o','t','e','c','t','i','o','n',' ','P','l','a','t','f','o','r','m', 0 };
static const WCHAR kImage[] = { 'C',':','\\','P','r','o','g','r','a','m',' ','F','i','l','e','s','\\',
    'C','o','m','m','o','n',' ','F','i','l','e','s','\\','M','i','c','r','o','s','o','f','t',' ',
    'S','h','a','r','e','d','\\','O','f','f','i','c','e','S','o','f','t','w','a','r','e',
    'P','r','o','t','e','c','t','i','o','n','P','l','a','t','f','o','r','m','\\',
    'O','S','P','P','S','V','C','.','E','X','E', 0 };
static const WCHAR kDeps[] = { 'R','p','c','S','s', 0, 0 };

void start(void)
{
    HMODULE advapi;
    PFN_OpenSCManagerW pOpenSCM; PFN_CreateServiceW pCreate; PFN_OpenServiceW pOpen; PFN_CloseServiceHandle pClose;
    SC_HANDLE scm, svc;

    g_log = CreateFileA("C:\\MKOSPP.TXT", GENERIC_WRITE, FILE_SHARE_RW, 0, CREATE_ALWAYS, 0, 0);
    emit("mkosppsvc: register real osppsvc (OSPPSVC.EXE, NetworkService)\r\n");

    advapi = LoadLibraryA("advapi32.dll");
    pOpenSCM=(PFN_OpenSCManagerW)GetProcAddress(advapi,"OpenSCManagerW");
    pCreate =(PFN_CreateServiceW)GetProcAddress(advapi,"CreateServiceW");
    pOpen   =(PFN_OpenServiceW)GetProcAddress(advapi,"OpenServiceW");
    pClose  =(PFN_CloseServiceHandle)GetProcAddress(advapi,"CloseServiceHandle");
    if(!pOpenSCM||!pCreate||!pOpen||!pClose){emit("  missing SCM APIs\r\n");ExitProcess(2);}

    scm = pOpenSCM(0,0,SC_MANAGER_ALL_ACCESS);
    if(!scm){emit("  OpenSCManager GLE=");emitnum(GetLastError());emit("\r\n");ExitProcess(3);}

    svc = pCreate(scm, kSvcName, kDisplay, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                  SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, kImage, 0, 0, kDeps, kAccount, 0);
    if(svc){ emit("  CreateService(osppsvc) OK\r\n"); pClose(svc); }
    else {
        DWORD gle = GetLastError();
        emit("  CreateService GLE="); emitnum(gle);
        if(gle==1073){ /* ERROR_SERVICE_EXISTS */ emit(" (already exists -- reusing)\r\n"); }
        else emit("\r\n");
    }
    pClose(scm);
    emit("mkosppsvc: done\r\n");
    ExitProcess(0);
}
