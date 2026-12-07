/*===========================================================================
  svcverify.c -- after the Office 2010 install, confirm that the osppsvc service
                 (Office Software Protection Platform) was registered against the
                 real NT AUTHORITY\NetworkService account -- i.e. that the stock
                 Windows 2000 SCM accepted the account during the actual install,
                 not just in the isolated probe.

  Queries the SCM for each named service's configuration and reports its
  StartName (the account the service runs as), start type and binary path.
  Reports to COM1 and C:\SVCVERIFY.TXT. Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);

#define GENERIC_WRITE          0x40000000UL
#define CREATE_ALWAYS          2UL
#define OPEN_EXISTING          3UL
#define SC_MANAGER_CONNECT     0x0001UL
#define SERVICE_QUERY_CONFIG   0x0001UL

typedef HANDLE SC_HANDLE;
typedef SC_HANDLE (WINAPI *PFN_OpenSCManagerW)(const WCHAR*, const WCHAR*, DWORD);
typedef SC_HANDLE (WINAPI *PFN_OpenServiceW)(SC_HANDLE, const WCHAR*, DWORD);
typedef BOOL (WINAPI *PFN_QueryServiceConfigW)(SC_HANDLE, void*, DWORD, DWORD*);
typedef BOOL (WINAPI *PFN_CloseServiceHandle)(SC_HANDLE);

/* QUERY_SERVICE_CONFIGW layout (winsvc.h), x86. */
typedef struct {
    DWORD  dwServiceType;
    DWORD  dwStartType;
    DWORD  dwErrorControl;
    WCHAR* lpBinaryPathName;
    WCHAR* lpLoadOrderGroup;
    DWORD  dwTagId;
    WCHAR* lpDependencies;
    WCHAR* lpServiceStartName;
    WCHAR* lpDisplayName;
} QUERY_SERVICE_CONFIGW;

static HANDLE g_file = INVALID_HANDLE_VALUE;
static HANDLE g_com  = INVALID_HANDLE_VALUE;
static DWORD  slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static char*  put(char*d,const char*s){while(*s)*d++=*s++;return d;}
static char*  puthex(char*d,DWORD v){static const char H[]="0123456789abcdef";int i;d=put(d,"0x");for(i=28;i>=0;i-=4)*d++=H[(v>>i)&0xF];return d;}
/* Append a wide (UCS-2) string as ASCII (service names/accounts are ASCII). */
static char*  putw(char*d,const WCHAR*s){ if(!s){return put(d,"(null)");} while(*s){ WCHAR c=*s++; *d++=(c>=32&&c<127)?(char)c:'?'; } return d; }
static void   emit(const char*s){DWORD w,n=slen(s);if(g_file!=INVALID_HANDLE_VALUE)WriteFile(g_file,s,n,&w,0);if(g_com!=INVALID_HANDLE_VALUE)WriteFile(g_com,s,n,&w,0);}

/* Service names to report, as wide literals. */
static const WCHAR kOsppsvc[] = { 'o','s','p','p','s','v','c', 0 };

static PFN_OpenSCManagerW      pOpen;
static PFN_OpenServiceW        pOpenSvc;
static PFN_QueryServiceConfigW pQuery;
static PFN_CloseServiceHandle  pClose;

static void ReportService(SC_HANDLE scm, const WCHAR *name, const char *label)
{
    char line[512], *p;
    SC_HANDLE svc = pOpenSvc(scm, name, SERVICE_QUERY_CONFIG);
    if (!svc) {
        p = put(line, label); p = put(p, ": OpenService FAILED GLE="); p = puthex(p, GetLastError());
        p = put(p, "  (service not installed?)\r\n"); *p=0; emit(line);
        return;
    }
    {
        static unsigned char buf[8192];
        DWORD need = 0;
        if (pQuery(svc, buf, sizeof(buf), &need)) {
            QUERY_SERVICE_CONFIGW *c = (QUERY_SERVICE_CONFIGW*)buf;
            p = put(line, label); p = put(p, ": StartName='"); p = putw(p, c->lpServiceStartName);
            p = put(p, "' StartType="); p = puthex(p, c->dwStartType);
            p = put(p, " Bin='"); p = putw(p, c->lpBinaryPathName); p = put(p, "'\r\n"); *p=0; emit(line);
        } else {
            p = put(line, label); p = put(p, ": QueryServiceConfig FAILED GLE="); p = puthex(p, GetLastError());
            p = put(p, "\r\n"); *p=0; emit(line);
        }
    }
    if (pClose) pClose(svc);
}

void start(void)
{
    HMODULE adv;
    SC_HANDLE scm;

    g_file = CreateFileA("C:\\SVCVERIFY.TXT", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0);
    g_com  = CreateFileA("COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    emit("=== SVCVERIFY: post-install service account check ===\r\n");

    adv = LoadLibraryA("advapi32.dll");
    pOpen    = (PFN_OpenSCManagerW)      GetProcAddress(adv, "OpenSCManagerW");
    pOpenSvc = (PFN_OpenServiceW)        GetProcAddress(adv, "OpenServiceW");
    pQuery   = (PFN_QueryServiceConfigW) GetProcAddress(adv, "QueryServiceConfigW");
    pClose   = (PFN_CloseServiceHandle)  GetProcAddress(adv, "CloseServiceHandle");
    if (!pOpen || !pOpenSvc || !pQuery) { emit("advapi32 entry points missing\r\n"); ExitProcess(3); }

    scm = pOpen(0, 0, SC_MANAGER_CONNECT);
    if (!scm) { emit("OpenSCManager FAILED\r\n"); ExitProcess(2); }

    ReportService(scm, kOsppsvc, "osppsvc");

    if (pClose) pClose(scm);
    emit("=== SVCVERIFY DONE ===\r\n");
    if (g_file != INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (g_com  != INVALID_HANDLE_VALUE) CloseHandle(g_com);
    ExitProcess(0);
}
