/*===========================================================================
  svcstart.c -- create the Office Software Protection Platform service exactly
                as the Office 2010 installer does (osppsvc, NT AUTHORITY\
                NetworkService, dependency RpcSs, pointing at the real
                OSPPSVC.EXE) and start it, reporting whether it reaches the
                RUNNING state on Windows 2000.

  This isolates the step the Office install's CAInitSPPTokenStore custom action
  performs (StartService on osppsvc) and that was failing because osppsvc.exe --
  a WPP-instrumented XP-era RPC service -- could not load on Windows 2000 for
  want of a handful of XP-only imports (EncodePointer/DecodePointer, TraceMessage,
  the XP rpcrt4 entry points, ...). With those now supplied by the augmented
  system DLLs + ExRpcrt4/ExDnsapi, this probe confirms the service binary loads
  and its dispatcher runs.

  Reports CreateService / StartService results and, by polling the service
  status, the final state and both exit-code fields to COM1 and C:\SVCSTART.TXT.
  Cleans up afterwards (stop + delete) so the image is left ready for a fresh
  install. Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);

#define GENERIC_WRITE             0x40000000UL
#define CREATE_ALWAYS             2UL
#define OPEN_EXISTING             3UL
#define SC_MANAGER_ALL_ACCESS     0xF003FUL
#define SERVICE_ALL_ACCESS        0xF01FFUL
#define SERVICE_WIN32_OWN_PROCESS 0x10UL
#define SERVICE_DEMAND_START      0x3UL
#define SERVICE_ERROR_NORMAL      0x1UL
#define ERROR_SERVICE_EXISTS      1073UL
#define DELETE_ACCESS             0x00010000UL

/* SERVICE_STATUS (winsvc.h) and its dwCurrentState values. */
typedef struct {
    DWORD dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint;
} SERVICE_STATUS;
#define SERVICE_STOPPED         1
#define SERVICE_START_PENDING   2
#define SERVICE_STOP_PENDING    3
#define SERVICE_RUNNING         4
#define SERVICE_CONTROL_STOP    1

typedef HANDLE SC_HANDLE;
typedef SC_HANDLE (WINAPI *PFN_OpenSCManagerW)(const WCHAR*, const WCHAR*, DWORD);
typedef SC_HANDLE (WINAPI *PFN_CreateServiceW)(SC_HANDLE,const WCHAR*,const WCHAR*,DWORD,DWORD,DWORD,DWORD,
                       const WCHAR*,const WCHAR*,DWORD*,const WCHAR*,const WCHAR*,const WCHAR*);
typedef SC_HANDLE (WINAPI *PFN_OpenServiceW)(SC_HANDLE,const WCHAR*,DWORD);
typedef BOOL (WINAPI *PFN_StartServiceW)(SC_HANDLE,DWORD,const WCHAR**);
typedef BOOL (WINAPI *PFN_QueryServiceStatus)(SC_HANDLE,SERVICE_STATUS*);
typedef BOOL (WINAPI *PFN_ControlService)(SC_HANDLE,DWORD,SERVICE_STATUS*);
typedef BOOL (WINAPI *PFN_DeleteService)(SC_HANDLE);
typedef BOOL (WINAPI *PFN_CloseServiceHandle)(SC_HANDLE);

static HANDLE g_file = INVALID_HANDLE_VALUE, g_com = INVALID_HANDLE_VALUE;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static char* put(char*d,const char*s){while(*s)*d++=*s++;return d;}
static char* putu(char*d,DWORD v){char t[11];int i=0;if(!v){*d++='0';return d;}while(v){t[i++]=(char)('0'+v%10);v/=10;}while(i)*d++=t[--i];return d;}
static char* puthex(char*d,DWORD v){static const char H[]="0123456789abcdef";int i;d=put(d,"0x");for(i=28;i>=0;i-=4)*d++=H[(v>>i)&0xF];return d;}
static void emit(const char*s){DWORD w,n=slen(s);if(g_file!=INVALID_HANDLE_VALUE)WriteFile(g_file,s,n,&w,0);if(g_com!=INVALID_HANDLE_VALUE)WriteFile(g_com,s,n,&w,0);}

static const WCHAR kName[]    = { 'o','s','p','p','s','v','c', 0 };
static const WCHAR kDisplay[] = { 'O','f','f','i','c','e',' ','S','o','f','t','w','a','r','e',' ',
    'P','r','o','t','e','c','t','i','o','n',' ','P','l','a','t','f','o','r','m', 0 };
static const WCHAR kAccount[] = { 'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kDepends[] = { 'R','p','c','S','s', 0, 0 };
static const WCHAR kBin[] = {
    'C',':','\\','P','r','o','g','r','a','m',' ','F','i','l','e','s','\\',
    'C','o','m','m','o','n',' ','F','i','l','e','s','\\','M','i','c','r','o','s','o','f','t',' ',
    'S','h','a','r','e','d','\\','O','f','f','i','c','e','S','o','f','t','w','a','r','e',
    'P','r','o','t','e','c','t','i','o','n','P','l','a','t','f','o','r','m','\\',
    'O','S','P','P','S','V','C','.','E','X','E', 0 };

/* --- Grant SeServiceLogonRight to the built-in service accounts ------------
   The augmented MSV1_0 mints the LocalService / NetworkService token, but W2K's
   LSA then enforces the Service-logon right: the account (or a group it is in)
   must hold SeServiceLogonRight, or the logon is rejected with 1069. XP grants
   this to both accounts at OS install; W2K never created them, so it must be
   granted. We grant it to S-1-5-19 and S-1-5-20 via LsaAddAccountRights. */
typedef PVOID LSA_HANDLE;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } LSA_UNICODE_STRING_T;
typedef struct { ULONG Length; PVOID a,b; ULONG Attributes; PVOID c,d; } LSA_OBJECT_ATTRIBUTES_T;
typedef struct { BYTE Rev, SubCount; BYTE Auth[6]; DWORD Sub[8]; } SID_T;
#define POLICY_CREATE_ACCOUNT_  0x00000010UL
#define POLICY_LOOKUP_NAMES_    0x00000800UL
typedef LONG (WINAPI *PFN_LsaOpenPolicy)(PVOID, LSA_OBJECT_ATTRIBUTES_T*, ULONG, LSA_HANDLE*);
typedef LONG (WINAPI *PFN_LsaAddAccountRights)(LSA_HANDLE, PVOID, LSA_UNICODE_STRING_T*, ULONG);
typedef LONG (WINAPI *PFN_LsaClose)(LSA_HANDLE);

static DWORD wlenD(const WCHAR*s){DWORD n=0;while(s[n])n++;return n;}

/* Build an S-1-5-<rid> SID in-place (NT authority, one sub-authority). */
static void MakeNtSid(SID_T *sid, DWORD rid)
{
    int i; sid->Rev=1; sid->SubCount=1;
    for(i=0;i<6;i++) sid->Auth[i]=0;
    sid->Auth[5]=5;            /* SECURITY_NT_AUTHORITY */
    sid->Sub[0]=rid;
}

static void GrantServiceLogonRights(HMODULE adv)
{
    static const WCHAR kRight[] = { 'S','e','S','e','r','v','i','c','e','L','o','g','o','n','R','i','g','h','t',0 };
    PFN_LsaOpenPolicy       pOpenPol = (PFN_LsaOpenPolicy)      GetProcAddress(adv,"LsaOpenPolicy");
    PFN_LsaAddAccountRights pAddRight = (PFN_LsaAddAccountRights)GetProcAddress(adv,"LsaAddAccountRights");
    PFN_LsaClose            pLsaClose = (PFN_LsaClose)          GetProcAddress(adv,"LsaClose");
    LSA_OBJECT_ATTRIBUTES_T oa; LSA_HANDLE pol=0; LONG st;
    LSA_UNICODE_STRING_T right; SID_T sid; DWORD rid;
    char line[160],*p;
    if(!pOpenPol||!pAddRight){ emit("  (LSA grant APIs missing)\r\n"); return; }
    for(p=(char*)&oa;p<(char*)&oa+sizeof(oa);p++) *p=0; oa.Length=sizeof(oa);
    st=pOpenPol(0,&oa,POLICY_CREATE_ACCOUNT_|POLICY_LOOKUP_NAMES_,&pol);
    if(st!=0||!pol){ p=put(line,"  LsaOpenPolicy NTSTATUS="); p=puthex(p,(DWORD)st); p=put(p,"\r\n");*p=0; emit(line); return; }
    right.Buffer=(WCHAR*)kRight; right.Length=(USHORT)(wlenD(kRight)*2); right.MaximumLength=(USHORT)(right.Length+2);
    for(rid=19;rid<=20;rid++){
        MakeNtSid(&sid,rid);
        st=pAddRight(pol,&sid,&right,1);
        p=put(line,"  grant SeServiceLogonRight to S-1-5-"); p=putu(p,rid);
        p=put(p," NTSTATUS="); p=puthex(p,(DWORD)st); p=put(p,"\r\n");*p=0; emit(line);
    }
    if(pLsaClose) pLsaClose(pol);
}

static const char* StateName(DWORD s)
{
    switch (s) {
    case SERVICE_STOPPED:       return "STOPPED";
    case SERVICE_START_PENDING: return "START_PENDING";
    case SERVICE_STOP_PENDING:  return "STOP_PENDING";
    case SERVICE_RUNNING:       return "RUNNING";
    default:                    return "?";
    }
}

/* LocalService test: same binary, the other built-in service account, no dep,
   so we show BOTH accounts start through the augmented MSV1_0 logon. */
static const WCHAR kNameLocal[]    = { 'E','x','L','s','T','e','s','t', 0 };
static const WCHAR kAccountLocal[] = { 'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'L','o','c','a','l','S','e','r','v','i','c','e', 0 };
static const WCHAR kRpcSs[]        = { 'R','p','c','S','s', 0 };

static PFN_OpenSCManagerW     pOpen;
static PFN_CreateServiceW     pCreate;
static PFN_OpenServiceW       pOpenSvc;
static PFN_StartServiceW      pStart;
static PFN_QueryServiceStatus pQuery;
static PFN_ControlService     pControl;
static PFN_DeleteService      pDelete;
static PFN_CloseServiceHandle pClose;

/* Create a service with the given name + account + optional dependency list,
   start it, and watch its state for ~40s. Cleans up (stop + delete) after. */
static void TryStart(SC_HANDLE scm, const WCHAR *name, const WCHAR *account,
                     const WCHAR *deps, const char *label)
{
    SERVICE_STATUS st; char line[256], *p; int i;
    SC_HANDLE svc;

    p = put(line, "--- "); p = put(p, label); p = put(p, " ---\r\n"); *p=0; emit(line);
    svc = pCreate(scm, name, kDisplay, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                  SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, kBin, 0, 0,
                  deps, account, 0 /* passwordless */);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS)
        svc = pOpenSvc(scm, name, SERVICE_ALL_ACCESS);
    if (!svc) {
        p = put(line, "  CreateService FAILED GLE="); p = puthex(p, GetLastError());
        p = put(p, "\r\n"); *p=0; emit(line); return;
    }
    emit("  CreateService OK\r\n");

    if (pStart(svc, 0, 0)) emit("  StartService issued\r\n");
    else { p = put(line, "  StartService FAILED GLE="); p = puthex(p, GetLastError()); p = put(p,"\r\n"); *p=0; emit(line); }

    for (i = 0; i < 20; i++) {
        if (!pQuery(svc, &st)) { emit("  QueryServiceStatus FAILED\r\n"); break; }
        p = put(line, "  ["); p = putu(p,(DWORD)(i*2)); p = put(p,"s] state=");
        p = put(p, StateName(st.dwCurrentState));
        p = put(p, " win32exit="); p = putu(p, st.dwWin32ExitCode);
        p = put(p, " svcexit="); p = putu(p, st.dwServiceSpecificExitCode);
        p = put(p, " checkpoint="); p = putu(p, st.dwCheckPoint);
        p = put(p, "\r\n"); *p=0; emit(line);
        if (st.dwCurrentState == SERVICE_RUNNING) { emit("  >>> REACHED RUNNING <<<\r\n"); break; }
        if (st.dwCurrentState == SERVICE_STOPPED && i > 0) { emit("  >>> STOPPED (did not stay up) <<<\r\n"); break; }
        Sleep(2000);
    }
    if (pControl) pControl(svc, SERVICE_CONTROL_STOP, &st);
    if (pDelete) pDelete(svc);
    if (pClose) pClose(svc);
}

void start(void)
{
    HMODULE adv;
    SC_HANDLE scm, rpc;
    SERVICE_STATUS st;
    char line[256], *p;

    g_file = CreateFileA("C:\\SVCSTART.TXT", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0);
    g_com  = CreateFileA("COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    emit("=== SVCSTART: start osppsvc (NetworkService) on W2K ===\r\n");

    adv = LoadLibraryA("advapi32.dll");
    pOpen    = (PFN_OpenSCManagerW)     GetProcAddress(adv,"OpenSCManagerW");
    pCreate  = (PFN_CreateServiceW)     GetProcAddress(adv,"CreateServiceW");
    pOpenSvc = (PFN_OpenServiceW)       GetProcAddress(adv,"OpenServiceW");
    pStart   = (PFN_StartServiceW)      GetProcAddress(adv,"StartServiceW");
    pQuery   = (PFN_QueryServiceStatus) GetProcAddress(adv,"QueryServiceStatus");
    pControl = (PFN_ControlService)     GetProcAddress(adv,"ControlService");
    pDelete  = (PFN_DeleteService)      GetProcAddress(adv,"DeleteService");
    pClose   = (PFN_CloseServiceHandle) GetProcAddress(adv,"CloseServiceHandle");
    if (!pOpen||!pCreate||!pStart||!pQuery) { emit("advapi32 entry points missing\r\n"); ExitProcess(3); }

    scm = pOpen(0,0,SC_MANAGER_ALL_ACCESS);
    if (!scm) { emit("OpenSCManager FAILED\r\n"); ExitProcess(2); }

    /* Grant SeServiceLogonRight to LocalService / NetworkService so W2K's LSA
       permits the service logon the augmented MSV1_0 now mints a token for. */
    emit("--- granting service-logon right ---\r\n");
    GrantServiceLogonRights(adv);

    /* First: is the RpcSs dependency actually running on this image? */
    rpc = pOpenSvc(scm, kRpcSs, SERVICE_ALL_ACCESS);
    if (rpc && pQuery(rpc, &st)) {
        p = put(line, "RpcSs state="); p = put(p, StateName(st.dwCurrentState));
        p = put(p, " type="); p = puthex(p, st.dwServiceType);
        p = put(p, "\r\n"); *p=0; emit(line);
    } else {
        p = put(line, "RpcSs OpenService/Query FAILED GLE="); p = puthex(p, GetLastError());
        p = put(p, "\r\n"); *p=0; emit(line);
    }
    if (rpc && pClose) pClose(rpc);

    /* Test A: osppsvc exactly as the Office installer creates it -- NetworkService
       with the RpcSs dependency. With the augmented MSV1_0 logon this should now
       pass the account logon and the service should reach RUNNING. */
    TryStart(scm, kName, kAccount, kDepends, "osppsvc: NetworkService + RpcSs dep (as installer)");
    /* Test B: the other built-in account, LocalService, to confirm it starts too
       (the user asked specifically whether LocalService works as well). */
    TryStart(scm, kNameLocal, kAccountLocal, 0, "LocalService service (no dep)");

    if (pClose) pClose(scm);
    emit("=== SVCSTART DONE ===\r\n");
    if (g_file!=INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (g_com!=INVALID_HANDLE_VALUE) CloseHandle(g_com);
    ExitProcess(0);
}
