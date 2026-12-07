/*===========================================================================
  mksvc.c -- isolated reproduction of the Windows Installer ServiceInstall step
             that fails Office 2010 setup at error 1923 on Windows 2000.

  It issues exactly the CreateService call the Office MSI issues for osppsvc --
  ServiceType=16 (WIN32_OWN_PROCESS), StartType=3 (DEMAND_START), ErrorControl=1,
  Dependencies="RpcSs", StartName="NT AUTHORITY\NetworkService", no password --
  and reports whether it succeeds or the exact Win32 error it fails with. With
  the command-line switch "/reg" it first calls ExAdvapi!ExRegisterServiceAccounts
  (register the built-in service accounts and grant them SeServiceLogonRight),
  which is the preparation ExSvcAcctd performs during a real install; this proves
  whether that preparation is what the create needs. The test service is deleted
  again on success, so the run leaves nothing behind.

  Results go to COM1 and C:\MKSVC.TXT. Freestanding, no CRT; advapi32 service
  APIs are resolved at run time so the binary needs no import library beyond
  kernel32.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(VOID);

#define GENERIC_WRITE          0x40000000UL
#define CREATE_ALWAYS          2UL
#define OPEN_EXISTING          3UL
#define FILE_SHARE_RW          3UL

/* winsvc.h constants */
#define SC_MANAGER_ALL_ACCESS  0xF003FUL
#define SERVICE_ALL_ACCESS     0xF01FFUL
#define SERVICE_WIN32_OWN_PROCESS 0x10UL
#define SERVICE_DEMAND_START   0x3UL
#define SERVICE_ERROR_NORMAL   0x1UL

typedef HANDLE SC_HANDLE;
typedef SC_HANDLE (WINAPI *PFN_OpenSCManagerW)(const WCHAR*, const WCHAR*, DWORD);
typedef SC_HANDLE (WINAPI *PFN_CreateServiceW)(SC_HANDLE, const WCHAR*, const WCHAR*, DWORD, DWORD,
                                               DWORD, DWORD, const WCHAR*, const WCHAR*, DWORD*,
                                               const WCHAR*, const WCHAR*, const WCHAR*);
typedef BOOL (WINAPI *PFN_DeleteService)(SC_HANDLE);
typedef BOOL (WINAPI *PFN_CloseServiceHandle)(SC_HANDLE);
typedef BOOL (WINAPI *PFN_ExRegisterServiceAccounts)(void);

/* ---- tiny no-CRT output helpers ---------------------------------------- */
static HANDLE g_log;
static DWORD slen(const char *s){ DWORD n=0; while(s[n]) n++; return n; }
static void emit(const char *s){
    DWORD w; HANDLE com;
    if (g_log) WriteFile(g_log, s, slen(s), &w, NULL);
    com = CreateFileA("COM1", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (com != (HANDLE)(LONG_PTR)-1 && com != NULL){ WriteFile(com,s,slen(s),&w,NULL); CloseHandle(com); }
}
static void emitnum(DWORD v){
    char b[12]; int i=10; b[11]=0;
    if(!v){ emit("0"); return; }
    while(v && i>=0){ b[i--]="0123456789"[v%10]; v/=10; }
    emit(&b[i+1]);
}

/* "NT AUTHORITY\NetworkService", the exact account the Office MSI passes. */
static const WCHAR kAccount[] = {
    'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kSvcName[]  = { 'o','s','p','p','s','v','c','t','e','s','t', 0 };
static const WCHAR kDisplay[]  = { 'o','s','p','p','s','v','c',' ','t','e','s','t', 0 };
/* ImagePath -- any resident EXE; the create does not launch it. */
static const WCHAR kImage[]    = {
    'C',':','\\','W','I','N','N','T','\\','s','y','s','t','e','m','3','2','\\',
    's','v','c','h','o','s','t','.','e','x','e', 0 };
/* Dependencies: double-NUL-terminated multi-string "RpcSs\0\0". */
static const WCHAR kDeps[]     = { 'R','p','c','S','s', 0, 0 };

static int hasReg(void){
    const WCHAR *c = GetCommandLineW();
    while (*c){
        if ((c[0]=='/'||c[0]=='-') && (c[1]=='r'||c[1]=='R') && (c[2]=='e'||c[2]=='E') && (c[3]=='g'||c[3]=='G'))
            return 1;
        c++;
    }
    return 0;
}

void start(void)
{
    HMODULE advapi;
    PFN_OpenSCManagerW     pOpenSCM;
    PFN_CreateServiceW     pCreate;
    PFN_DeleteService      pDelete;
    PFN_CloseServiceHandle pClose;
    SC_HANDLE scm, svc;
    int doReg = hasReg();

    g_log = CreateFileA("C:\\MKSVC.TXT", GENERIC_WRITE, FILE_SHARE_RW, NULL, CREATE_ALWAYS, 0, NULL);
    if (g_log == (HANDLE)(LONG_PTR)-1) g_log = NULL;

    emit("mksvc: CreateService(osppsvctest, NT AUTHORITY\\NetworkService) test\r\n");
    emit(doReg ? "mode: /reg  (ExRegisterServiceAccounts first)\r\n"
               : "mode: plain (no account preparation)\r\n");

    if (doReg){
        static const WCHAR exaName[] = { 'E','x','A','d','v','a','p','i','.','d','l','l',0 };
        HMODULE exa = LoadLibraryW(exaName);
        if (exa){
            PFN_ExRegisterServiceAccounts reg =
                (PFN_ExRegisterServiceAccounts)GetProcAddress(exa, "ExRegisterServiceAccounts");
            if (reg){
                emit("  ExRegisterServiceAccounts: ");
                emit(reg() ? "ok\r\n" : "returned FALSE\r\n");
            } else emit("  ExRegisterServiceAccounts not found in ExAdvapi\r\n");
        } else emit("  ExAdvapi.dll not found\r\n");
    }

    advapi = LoadLibraryA("advapi32.dll");
    pOpenSCM = (PFN_OpenSCManagerW)GetProcAddress(advapi, "OpenSCManagerW");
    pCreate  = (PFN_CreateServiceW)GetProcAddress(advapi, "CreateServiceW");
    pDelete  = (PFN_DeleteService)GetProcAddress(advapi, "DeleteService");
    pClose   = (PFN_CloseServiceHandle)GetProcAddress(advapi, "CloseServiceHandle");
    if (!pOpenSCM || !pCreate || !pDelete || !pClose){ emit("  missing advapi32 service APIs\r\n"); ExitProcess(2); }

    scm = pOpenSCM(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm){ emit("  OpenSCManager failed GLE="); emitnum(GetLastError()); emit("\r\n"); ExitProcess(3); }

    /* The exact shape of the Office MSI ServiceInstall for osppsvc. */
    svc = pCreate(scm, kSvcName, kDisplay,
                  SERVICE_ALL_ACCESS,
                  SERVICE_WIN32_OWN_PROCESS,
                  SERVICE_DEMAND_START,
                  SERVICE_ERROR_NORMAL,
                  kImage, NULL, NULL,
                  kDeps, kAccount, NULL);
    if (svc){
        emit("  CreateService SUCCEEDED -- osppsvc would install.\r\n");
        pDelete(svc);
        pClose(svc);
    } else {
        emit("  CreateService FAILED GLE=");
        emitnum(GetLastError());
        emit("\r\n");
    }
    pClose(scm);
    emit("mksvc: done\r\n");
    ExitProcess(0);
}
