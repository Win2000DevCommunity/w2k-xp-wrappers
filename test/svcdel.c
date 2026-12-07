/*===========================================================================
  svcdel.c -- remove stale service registrations left behind by a previous,
              aborted Office 2010 install attempt, so a fresh install can
              re-create them cleanly.

  A rolled-back Office install can leave its service keys (osppsvc, ose) in
  HKLM\SYSTEM\CurrentControlSet\Services. On the next attempt the MSI's
  InstallServices action calls CreateService for the same names and the stock
  Windows 2000 SCM rejects them (ERROR_SERVICE_EXISTS / ERROR_DUPLICATE_SERVICE_
  NAME), which Windows Installer surfaces as the generic "Error 1923. Service
  could not be installed." This tool deletes those stale registrations through
  the real SCM (OpenService + DeleteService) -- it does not touch services.exe
  or the registry directly -- clearing the way for the install to register them
  again (osppsvc as NT AUTHORITY\NetworkService via the augmented advapi32).

  A service that does not exist is reported and skipped (not an error). Output
  goes to COM1 and C:\SVCDEL.TXT. Freestanding, no CRT; advapi32 is resolved
  dynamically so the tool loads on bare Windows 2000.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);

#define GENERIC_WRITE            0x40000000UL
#define CREATE_ALWAYS            2UL
#define OPEN_EXISTING            3UL
#define SC_MANAGER_ALL_ACCESS    0xF003FUL
#define DELETE_ACCESS            0x00010000UL   /* DELETE standard right */
#define ERROR_SERVICE_DOES_NOT_EXIST 1060UL

typedef HANDLE SC_HANDLE;
typedef SC_HANDLE (WINAPI *PFN_OpenSCManagerW)(const WCHAR*, const WCHAR*, DWORD);
typedef SC_HANDLE (WINAPI *PFN_OpenServiceW)(SC_HANDLE, const WCHAR*, DWORD);
typedef BOOL (WINAPI *PFN_DeleteService)(SC_HANDLE);
typedef BOOL (WINAPI *PFN_CloseServiceHandle)(SC_HANDLE);

static HANDLE g_file = INVALID_HANDLE_VALUE;
static HANDLE g_com  = INVALID_HANDLE_VALUE;
static DWORD  slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static char*  put(char*d,const char*s){while(*s)*d++=*s++;return d;}
static char*  puthex(char*d,DWORD v){static const char H[]="0123456789abcdef";int i;d=put(d,"0x");for(i=28;i>=0;i-=4)*d++=H[(v>>i)&0xF];return d;}
static void   emit(const char*s){DWORD w,n=slen(s);if(g_file!=INVALID_HANDLE_VALUE)WriteFile(g_file,s,n,&w,0);if(g_com!=INVALID_HANDLE_VALUE)WriteFile(g_com,s,n,&w,0);}

/* The stale Office service names to remove, as wide literals. */
static const WCHAR kOsppsvc[] = { 'o','s','p','p','s','v','c', 0 };
static const WCHAR kOse[]     = { 'o','s','e', 0 };

static PFN_OpenSCManagerW     pOpenSCM;
static PFN_OpenServiceW       pOpenSvc;
static PFN_DeleteService      pDelete;
static PFN_CloseServiceHandle pClose;

/* Delete one service by name through the SCM. Reports the outcome; a missing
   service is reported as "absent" and treated as success (nothing to clean). */
static void DeleteOne(SC_HANDLE scm, const WCHAR *name, const char *label)
{
    char line[160], *p;
    SC_HANDLE svc = pOpenSvc(scm, name, DELETE_ACCESS);
    if (!svc) {
        DWORD gle = GetLastError();
        if (gle == ERROR_SERVICE_DOES_NOT_EXIST) {
            p = put(line, "  "); p = put(p, label); p = put(p, ": absent (nothing to remove)\r\n");
        } else {
            p = put(line, "  "); p = put(p, label); p = put(p, ": OpenService FAILED GLE=");
            p = puthex(p, gle); p = put(p, "\r\n");
        }
        *p = 0; emit(line);
        return;
    }
    if (pDelete(svc)) {
        p = put(line, "  "); p = put(p, label); p = put(p, ": DeleteService OK (marked for removal)\r\n");
    } else {
        p = put(line, "  "); p = put(p, label); p = put(p, ": DeleteService FAILED GLE=");
        p = puthex(p, GetLastError()); p = put(p, "\r\n");
    }
    *p = 0; emit(line);
    if (pClose) pClose(svc);
}

void start(void)
{
    HMODULE adv;
    SC_HANDLE scm;

    g_file = CreateFileA("C:\\SVCDEL.TXT", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0);
    g_com  = CreateFileA("COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    emit("=== SVCDEL: remove stale Office service registrations ===\r\n");

    adv = LoadLibraryA("advapi32.dll");
    pOpenSCM = (PFN_OpenSCManagerW)     GetProcAddress(adv, "OpenSCManagerW");
    pOpenSvc = (PFN_OpenServiceW)       GetProcAddress(adv, "OpenServiceW");
    pDelete  = (PFN_DeleteService)      GetProcAddress(adv, "DeleteService");
    pClose   = (PFN_CloseServiceHandle) GetProcAddress(adv, "CloseServiceHandle");
    if (!pOpenSCM || !pOpenSvc || !pDelete) { emit("advapi32 entry points missing\r\n"); ExitProcess(3); }

    scm = pOpenSCM(0, 0, SC_MANAGER_ALL_ACCESS);
    if (!scm) { emit("OpenSCManager FAILED\r\n"); ExitProcess(2); }

    DeleteOne(scm, kOsppsvc, "osppsvc");
    DeleteOne(scm, kOse,     "ose");

    if (pClose) pClose(scm);
    emit("=== SVCDEL DONE ===\r\n");
    if (g_file != INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (g_com  != INVALID_HANDLE_VALUE) CloseHandle(g_com);
    ExitProcess(0);
}
