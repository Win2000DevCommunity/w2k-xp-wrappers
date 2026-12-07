/*===========================================================================
  svcprobe.c -- end-to-end proof that a Win32 service can be logged on and run
                under the built-in NetworkService and LocalService accounts on
                Windows 2000 through the augmented MSV1_0 authentication package
                + the SeServiceLogonRight grant.

  Why a dedicated probe instead of just driving osppsvc.exe: osppsvc.exe is a
  4.6 MB XP-era WPP/RPC service whose own initialisation can fail for reasons
  unrelated to the logon (missing token-store state, RPC endpoints, ...). To
  prove the *account logon path* in isolation we use a trivial service of our
  own: it does nothing but report RUNNING and record, from inside the service
  process, the token identity the SCM actually gave it. If that identity reads
  S-1-5-20 (NetworkService) / S-1-5-19 (LocalService) and the service reaches
  RUNNING, the augmented logon works all the way to a live process -- and any
  separate osppsvc.exe failure is then clearly about osppsvc.exe, not accounts.

  Two roles in one binary, selected by the command line:
    * controller (no "/svc"): grants SeServiceLogonRight, then for each built-in
      account deletes any stale instance, creates the service pointing back at
      this same EXE with "/svc <TAG>", starts it, and polls to RUNNING.
    * service   ("/svc <TAG>"): the SCM-launched instance. Registers a control
      handler, records its own token user SID to C:\PROBE<TAG>.TXT, reports
      RUNNING, idles until STOP.

  Freestanding, no CRT. kernel32 via import; everything else by GetProcAddress.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE,LONG,LONG*,DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(VOID);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE,LPWSTR,DWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(VOID);

#define GENERIC_WRITE             0x40000000UL
#define CREATE_ALWAYS             2UL
#define OPEN_EXISTING             3UL
#define SC_MANAGER_ALL_ACCESS     0xF003FUL
#define SERVICE_ALL_ACCESS        0xF01FFUL
#define SERVICE_WIN32_OWN_PROCESS 0x10UL
#define SERVICE_DEMAND_START      0x3UL
#define SERVICE_ERROR_NORMAL      0x1UL
#define DELETE_ACCESS             0x00010000UL
#define ERROR_SERVICE_DOES_NOT_EXIST 1060UL
#define ERROR_SERVICE_MARKED_FOR_DELETE 1072UL
#define ERROR_SERVICE_EXISTS      1073UL
#define TOKEN_QUERY               0x0008UL
#define TokenUser                 1
#define SERVICE_ACCEPT_STOP       0x00000001UL
#define SERVICE_CONTROL_STOP      1UL
#define SERVICE_CONTROL_INTERROGATE 4UL

/* SERVICE_STATUS (winsvc.h) and its dwCurrentState values. */
typedef struct {
    DWORD dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint;
} SERVICE_STATUS;
#define SERVICE_STOPPED         1
#define SERVICE_START_PENDING   2
#define SERVICE_STOP_PENDING    3
#define SERVICE_RUNNING         4

typedef HANDLE SC_HANDLE;
typedef PVOID  SERVICE_STATUS_HANDLE;
typedef VOID (WINAPI *LPHANDLER_FUNCTION)(DWORD);
typedef VOID (WINAPI *LPSERVICE_MAIN_FUNCTIONW)(DWORD, WCHAR**);
typedef struct { WCHAR *lpServiceName; LPSERVICE_MAIN_FUNCTIONW lpServiceProc; } SERVICE_TABLE_ENTRYW;

typedef SC_HANDLE (WINAPI *PFN_OpenSCManagerW)(const WCHAR*, const WCHAR*, DWORD);
typedef SC_HANDLE (WINAPI *PFN_CreateServiceW)(SC_HANDLE,const WCHAR*,const WCHAR*,DWORD,DWORD,DWORD,DWORD,
                       const WCHAR*,const WCHAR*,DWORD*,const WCHAR*,const WCHAR*,const WCHAR*);
typedef SC_HANDLE (WINAPI *PFN_OpenServiceW)(SC_HANDLE,const WCHAR*,DWORD);
typedef BOOL (WINAPI *PFN_StartServiceW)(SC_HANDLE,DWORD,const WCHAR**);
typedef BOOL (WINAPI *PFN_QueryServiceStatus)(SC_HANDLE,SERVICE_STATUS*);
typedef BOOL (WINAPI *PFN_ControlService)(SC_HANDLE,DWORD,SERVICE_STATUS*);
typedef BOOL (WINAPI *PFN_DeleteService)(SC_HANDLE);
typedef BOOL (WINAPI *PFN_CloseServiceHandle)(SC_HANDLE);
typedef SERVICE_STATUS_HANDLE (WINAPI *PFN_RegisterServiceCtrlHandlerW)(const WCHAR*, LPHANDLER_FUNCTION);
typedef BOOL (WINAPI *PFN_SetServiceStatus)(SERVICE_STATUS_HANDLE, SERVICE_STATUS*);
typedef BOOL (WINAPI *PFN_StartServiceCtrlDispatcherW)(const SERVICE_TABLE_ENTRYW*);
typedef BOOL (WINAPI *PFN_OpenProcessToken)(HANDLE, DWORD, HANDLE*);
typedef BOOL (WINAPI *PFN_GetTokenInformation)(HANDLE, int, PVOID, DWORD, DWORD*);

/* QUERY_SERVICE_CONFIGW (winsvc.h): lets the controller read back the exact
   configuration the SCM stored for a freshly created service -- in particular
   whether the SCM recorded any dependencies (lpDependencies, a MULTI_SZ) and
   which account it will log the service on as (lpServiceStartName). This is the
   authoritative way to see whether an implicit dependency (e.g. Net Logon) was
   added that we never asked for. */
typedef struct {
    DWORD  dwServiceType, dwStartType, dwErrorControl;
    WCHAR *lpBinaryPathName;
    WCHAR *lpLoadOrderGroup;
    DWORD  dwTagId;
    WCHAR *lpDependencies;      /* MULTI_SZ: name\0name\0\0 */
    WCHAR *lpServiceStartName;
    WCHAR *lpDisplayName;
} QUERY_SERVICE_CONFIGW;
typedef BOOL (WINAPI *PFN_QueryServiceConfigW)(SC_HANDLE, QUERY_SERVICE_CONFIGW*, DWORD, DWORD*);
typedef BOOL (WINAPI *PFN_ChangeServiceConfigW)(SC_HANDLE, DWORD, DWORD, DWORD, const WCHAR*,
                       const WCHAR*, DWORD*, const WCHAR*, const WCHAR*, const WCHAR*, const WCHAR*);
#define SERVICE_NO_CHANGE   0xFFFFFFFFUL
#define SERVICE_DISABLED    0x4UL
#define SERVICE_CHANGE_CONFIG 0x0002UL
#define SERVICE_QUERY_CONFIG  0x0001UL

/* Registry flush, so a ChangeServiceConfig write reaches the on-disk SYSTEM hive
   immediately -- essential here because the host tears the VM down without a
   clean guest shutdown, which would otherwise lose a lazily-flushed hive write. */
typedef LONG (WINAPI *PFN_RegOpenKeyExW)(HANDLE, const WCHAR*, DWORD, DWORD, HANDLE*);
typedef LONG (WINAPI *PFN_RegFlushKey)(HANDLE);
typedef LONG (WINAPI *PFN_RegCloseKey)(HANDLE);
typedef LONG (WINAPI *PFN_RegSetValueExW)(HANDLE, const WCHAR*, DWORD, DWORD, const BYTE*, DWORD);
#define EX_HKLM ((HANDLE)(ULONG_PTR)0x80000002u)
#define EX_KEY_READ  0x20019UL
#define EX_KEY_WRITE 0x20006UL
#define EX_REG_SZ    1UL

/* ---- tiny freestanding output helpers (shared by both roles) ------------- */
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static char* put(char*d,const char*s){while(*s)*d++=*s++;return d;}
static char* putu(char*d,DWORD v){char t[11];int i=0;if(!v){*d++='0';return d;}while(v){t[i++]=(char)('0'+v%10);v/=10;}while(i)*d++=t[--i];return d;}
static char* puthex(char*d,DWORD v){static const char H[]="0123456789abcdef";int i;d=put(d,"0x");for(i=28;i>=0;i-=4)*d++=H[(v>>i)&0xF];return d;}
static DWORD wlen(const WCHAR*s){DWORD n=0;while(s[n])n++;return n;}

static HANDLE g_file = INVALID_HANDLE_VALUE, g_com = INVALID_HANDLE_VALUE;
static void emit(const char*s){DWORD w,n=slen(s);if(g_file!=INVALID_HANDLE_VALUE)WriteFile(g_file,s,n,&w,0);if(g_com!=INVALID_HANDLE_VALUE)WriteFile(g_com,s,n,&w,0);}

/* Emit a wide string as best-effort ASCII (diagnostics only). NULL -> "(null)". */
static void wemit(const WCHAR *w)
{
    char line[256]; char *p = line; ULONG i = 0;
    if (w == NULL) { emit("(null)"); return; }
    while (w[i] && i < 250) { p[i] = (w[i] < 0x80) ? (char)w[i] : '?'; i++; }
    p[i] = 0; emit(line);
}

/* Case-sensitive wide substring search (enough for our fixed "/svc" marker). */
static const WCHAR* wstrstr(const WCHAR *hay, const WCHAR *needle)
{
    DWORD i, j;
    for (i = 0; hay[i]; i++) {
        for (j = 0; needle[j]; j++) if (hay[i+j] != needle[j]) break;
        if (!needle[j]) return &hay[i];
    }
    return 0;
}

/* advapi32 entry points, resolved once in start(). */
static PFN_OpenSCManagerW     pOpen;
static PFN_CreateServiceW     pCreate;
static PFN_OpenServiceW       pOpenSvc;
static PFN_StartServiceW      pStart;
static PFN_QueryServiceStatus pQuery;
static PFN_ControlService     pControl;
static PFN_DeleteService      pDelete;
static PFN_CloseServiceHandle pCloseSvc;
static PFN_RegisterServiceCtrlHandlerW pRegHandler;
static PFN_SetServiceStatus            pSetStatus;
static PFN_StartServiceCtrlDispatcherW pDispatch;
static PFN_OpenProcessToken            pOpenTok;
static PFN_GetTokenInformation         pGetTokInfo;
static PFN_QueryServiceConfigW         pConfig;
static PFN_ChangeServiceConfigW        pChgCfg;
static PFN_RegOpenKeyExW               pRegOpen;
static PFN_RegFlushKey                 pRegFlush;
static PFN_RegCloseKey                 pRegClose;
static PFN_RegSetValueExW              pRegSet;

/* ExAdvapi's production ObjectName normalizer (scans the service database and
   rewrites account-service ObjectNames to the ".\" local form). Resolved from
   ExAdvapi.dll; when present, the probes exercise it instead of the test's own
   RewriteObjectName, so this run verifies the production rewrite. */
typedef ULONG (WINAPI *PFN_RewriteAccountSvcs)(void);
static PFN_RewriteAccountSvcs pRewriteAll;

/*===========================================================================
  SERVICE ROLE
===========================================================================*/
static SERVICE_STATUS_HANDLE g_ssh;
static SERVICE_STATUS        g_status;
static volatile LONG         g_stop;
static char                  g_probePath[32];  /* e.g. "C:\\PROBENET.TXT" */

static void ReportStatus(DWORD state, DWORD checkpoint)
{
    g_status.dwServiceType             = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState            = state;
    g_status.dwControlsAccepted        = (state == SERVICE_START_PENDING) ? 0 : SERVICE_ACCEPT_STOP;
    g_status.dwWin32ExitCode           = 0;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwCheckPoint              = checkpoint;
    g_status.dwWaitHint                = 3000;
    if (pSetStatus) pSetStatus(g_ssh, &g_status);
}

/* Format a binary SID as "S-1-<authority>-<sub>-<sub>..." into dst. */
static void SidToString(const BYTE *sid, char *dst)
{
    DWORD rev = sid[0], count = sid[1], authority = 0, i, sub;
    char *p = dst;
    /* IdentifierAuthority is 6 bytes, big-endian; the well-known authorities
       fit comfortably in 32 bits (NT authority == 5). */
    for (i = 2; i < 8; i++) authority = (authority << 8) | sid[i];
    p = put(p, "S-"); p = putu(p, rev); *p++ = '-'; p = putu(p, authority);
    for (i = 0; i < count; i++) {
        const BYTE *b = sid + 8 + 4*i;
        sub = (DWORD)b[0] | ((DWORD)b[1] << 8) | ((DWORD)b[2] << 16) | ((DWORD)b[3] << 24);
        *p++ = '-'; p = putu(p, sub);
    }
    *p = 0;
}

/* Record, from inside the service process, which identity the SCM gave us. */
static void RecordServiceIdentity(void)
{
    HANDLE tok = 0, f;
    BYTE   buf[256];
    DWORD  ret = 0, w;
    char   line[160], *p;

    f = CreateFileA(g_probePath, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0);
    if (f == INVALID_HANDLE_VALUE) return;

    p = put(line, "service process is RUNNING\r\n");
    WriteFile(f, line, (DWORD)(p - line), &w, 0);

    if (pOpenTok && pGetTokInfo &&
        pOpenTok(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok &&
        pGetTokInfo(tok, TokenUser, buf, sizeof(buf), &ret)) {
        /* TOKEN_USER begins with SID_AND_ATTRIBUTES whose first field is the
           PSID, which points into buf itself. */
        const BYTE *sid = *(const BYTE * const *)buf;
        p = put(line, "token user SID = ");
        SidToString(sid, p); p += slen(p);
        p = put(p, "\r\n"); WriteFile(f, line, (DWORD)(p - line), &w, 0);
    } else {
        p = put(line, "OpenProcessToken/GetTokenInformation FAILED GLE=");
        p = puthex(p, GetLastError()); p = put(p, "\r\n");
        WriteFile(f, line, (DWORD)(p - line), &w, 0);
    }
    if (tok) CloseHandle(tok);
    CloseHandle(f);
}

static void WINAPI ServiceHandler(DWORD control)
{
    if (control == SERVICE_CONTROL_STOP) {
        g_stop = 1;
        ReportStatus(SERVICE_STOP_PENDING, 1);
    } else if (control == SERVICE_CONTROL_INTERROGATE) {
        ReportStatus(g_status.dwCurrentState, 0);
    }
}

static void WINAPI ServiceMain(DWORD argc, WCHAR **argv)
{
    DWORD guard = 0;
    (void)argc; (void)argv;
    g_ssh = pRegHandler ? pRegHandler(L"ExProbe", ServiceHandler) : 0;
    ReportStatus(SERVICE_START_PENDING, 1);
    RecordServiceIdentity();
    ReportStatus(SERVICE_RUNNING, 0);
    /* Idle until the controller sends STOP (bounded so a lost STOP can't hang
       the process forever during an unattended run). */
    while (!g_stop && guard++ < 120) Sleep(500);
    ReportStatus(SERVICE_STOPPED, 0);
}

/* Record, the instant a service instance starts (before the control dispatcher
   runs), that this process launched under the given tag. Written to a per-boot
   append log so that -- even if the dispatcher never connects because the SCM is
   wedged -- we can still tell whether CreateProcessAsUser actually launched the
   service process. */
static void MarkLaunch(const WCHAR *tag)
{
    HANDLE f = CreateFileA("C:\\LAUNCH.TXT", GENERIC_WRITE, 1u|2u, 0, 4u /*OPEN_ALWAYS*/, 0x80u, 0);
    char line[48], *p; DWORD w; int i;
    if (f == INVALID_HANDLE_VALUE) return;
    p = put(line, "service process launched, tag=");
    for (i = 0; i < 4 && tag[i]; i++) *p++ = (char)tag[i];
    *p++ = '\r'; *p++ = '\n';
    SetFilePointer(f, 0, 0, 2u /*FILE_END*/);
    WriteFile(f, line, (DWORD)(p - line), &w, 0);
    CloseHandle(f);
}

static void RunService(const WCHAR *tag)
{
    SERVICE_TABLE_ENTRYW table[2];
    char *p;

    MarkLaunch(tag);
    /* Pick the identity-proof filename from the tag the controller baked into
       our binary path (SYS/NET/LOC + the ".\" variants NTD/LCD). */
    p = put(g_probePath, "C:\\PROBE");
    if      (tag && tag[0]=='S' && tag[1]=='Y' && tag[2]=='S') p = put(p, "SYS");
    else if (tag && tag[0]=='N' && tag[1]=='T' && tag[2]=='D') p = put(p, "NTD");
    else if (tag && tag[0]=='L' && tag[1]=='C' && tag[2]=='D') p = put(p, "LCD");
    else if (tag && tag[0]=='N' && tag[1]=='E' && tag[2]=='T') p = put(p, "NET");
    else                                                       p = put(p, "LOCAL");
    put(p, ".TXT");

    table[0].lpServiceName = L"ExProbe";
    table[0].lpServiceProc = ServiceMain;
    table[1].lpServiceName = 0;
    table[1].lpServiceProc = 0;
    if (pDispatch) pDispatch(table);
    ExitProcess(0);
}

/*===========================================================================
  CONTROLLER ROLE
===========================================================================*/
typedef PVOID LSA_HANDLE;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } LSA_UNICODE_STRING_T;
typedef struct { ULONG Length; PVOID a,b; ULONG Attributes; PVOID c,d; } LSA_OBJECT_ATTRIBUTES_T;
typedef struct { BYTE Rev, SubCount; BYTE Auth[6]; DWORD Sub[8]; } SID_T;
#define POLICY_CREATE_ACCOUNT_  0x00000010UL
#define POLICY_LOOKUP_NAMES_    0x00000800UL
typedef LONG (WINAPI *PFN_LsaOpenPolicy)(PVOID, LSA_OBJECT_ATTRIBUTES_T*, ULONG, LSA_HANDLE*);
typedef LONG (WINAPI *PFN_LsaAddAccountRights)(LSA_HANDLE, PVOID, LSA_UNICODE_STRING_T*, ULONG);
typedef LONG (WINAPI *PFN_LsaClose)(LSA_HANDLE);

static void MakeNtSid(SID_T *sid, DWORD rid)
{
    int i; sid->Rev=1; sid->SubCount=1;
    for(i=0;i<6;i++) sid->Auth[i]=0;
    sid->Auth[5]=5; sid->Sub[0]=rid;
}

static void GrantServiceLogonRights(HMODULE adv)
{
    static const WCHAR kRight[] = { 'S','e','S','e','r','v','i','c','e','L','o','g','o','n','R','i','g','h','t',0 };
    PFN_LsaOpenPolicy       pOpenPol = (PFN_LsaOpenPolicy)      GetProcAddress(adv,"LsaOpenPolicy");
    PFN_LsaAddAccountRights pAddRight = (PFN_LsaAddAccountRights)GetProcAddress(adv,"LsaAddAccountRights");
    PFN_LsaClose            pLsaClose = (PFN_LsaClose)          GetProcAddress(adv,"LsaClose");
    LSA_OBJECT_ATTRIBUTES_T oa; LSA_HANDLE pol=0; LONG st;
    LSA_UNICODE_STRING_T right; SID_T sid; DWORD rid; char line[160],*p;
    if(!pOpenPol||!pAddRight){ emit("  (LSA grant APIs missing)\r\n"); return; }
    for(p=(char*)&oa;p<(char*)&oa+sizeof(oa);p++) *p=0; oa.Length=sizeof(oa);
    st=pOpenPol(0,&oa,POLICY_CREATE_ACCOUNT_|POLICY_LOOKUP_NAMES_,&pol);
    if(st!=0||!pol){ p=put(line,"  LsaOpenPolicy NTSTATUS="); p=puthex(p,(DWORD)st); p=put(p,"\r\n");*p=0; emit(line); return; }
    right.Buffer=(WCHAR*)kRight; right.Length=(USHORT)(wlen(kRight)*2); right.MaximumLength=(USHORT)(right.Length+2);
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

/* Remove any stale instance of `name` and wait until it is truly gone, so a
   leftover (or marked-for-delete) service from an earlier run can't turn into
   a spurious 1073/1072 on create. */
static void DeleteIfPresent(SC_HANDLE scm, const WCHAR *name)
{
    SC_HANDLE svc; SERVICE_STATUS st; int i;
    svc = pOpenSvc(scm, name, SERVICE_ALL_ACCESS | DELETE_ACCESS);
    if (!svc) return;
    if (pControl) pControl(svc, SERVICE_CONTROL_STOP, &st);
    if (pDelete)  pDelete(svc);
    if (pCloseSvc) pCloseSvc(svc);
    for (i = 0; i < 20; i++) {
        svc = pOpenSvc(scm, name, SERVICE_ALL_ACCESS);
        if (!svc) { if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return; }
        else { pCloseSvc(svc); }
        Sleep(500);
    }
}

/* Dump the configuration the SCM actually stored for a service -- above all its
   dependency MULTI_SZ and the account it will run as -- so we can see whether
   the SCM recorded a dependency we never passed. */
static void DumpServiceConfig(SC_HANDLE svc)
{
    BYTE buf[2048]; DWORD need = 0; char line[128], *p;
    QUERY_SERVICE_CONFIGW *c = (QUERY_SERVICE_CONFIGW *)buf;
    if (!pConfig) { emit("    (QueryServiceConfigW unavailable)\r\n"); return; }
    if (!pConfig(svc, c, sizeof(buf), &need)) {
        p = put(line, "    QueryServiceConfig FAILED GLE="); p = puthex(p, GetLastError());
        p = put(p, "\r\n"); *p=0; emit(line); return;
    }
    p = put(line, "    cfg type="); p = puthex(p, c->dwServiceType);
    p = put(p, " start="); p = putu(p, c->dwStartType);
    p = put(p, "\r\n"); *p=0; emit(line);
    emit("    startName="); wemit(c->lpServiceStartName); emit("\r\n");
    emit("    loadGroup="); wemit(c->lpLoadOrderGroup); emit("\r\n");
    emit("    dependencies=[");
    if (c->lpDependencies == NULL || c->lpDependencies[0] == 0) emit("<none>");
    else { const WCHAR *d = c->lpDependencies; while (*d) { wemit(d); emit(","); while (*d) d++; d++; } }
    emit("]\r\n");
}

/* Print the current state of an existing named service (e.g. Netlogon), so we
   can tell whether starting our service dragged another one in and whether it
   was already failing independently. */
static void CheckSvcState(SC_HANDLE scm, const WCHAR *name, const char *label)
{
    SERVICE_STATUS st; SC_HANDLE svc; char line[160], *p;
    svc = pOpenSvc(scm, name, SERVICE_ALL_ACCESS);
    p = put(line, "  ["); p = put(p, label); p = put(p, "] ");
    if (!svc) { p = put(p, "OpenService GLE="); p = puthex(p, GetLastError()); }
    else if (!pQuery(svc, &st)) { p = put(p, "Query FAILED GLE="); p = puthex(p, GetLastError()); }
    else {
        p = put(p, StateName(st.dwCurrentState));
        p = put(p, " win32exit="); p = putu(p, st.dwWin32ExitCode);
        p = put(p, " svcexit="); p = putu(p, st.dwServiceSpecificExitCode);
    }
    p = put(p, "\r\n"); *p=0; emit(line);
    if (svc && pCloseSvc) pCloseSvc(svc);
}

static const WCHAR kNetlogon[]     = { 'N','e','t','l','o','g','o','n', 0 };

/* Restore the Netlogon service to Manual start. (An earlier experiment set it
   Disabled; Disabled turned out NOT to make the SCM skip the injected NetLogon
   dependency -- so we leave Netlogon intact and untouched, as a Windows 2000
   lover would want, and defeat the injection a different way: see the ".\"
   ObjectName rewrite below.) */
static void RestoreNetlogon(SC_HANDLE scm)
{
    SC_HANDLE svc; char line[96], *p;
    svc = pOpenSvc(scm, kNetlogon, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
    if (!svc) { p = put(line, "  Netlogon OpenService(change) GLE="); p = puthex(p, GetLastError()); p = put(p,"\r\n"); *p=0; emit(line); return; }
    if (pChgCfg && pChgCfg(svc, SERVICE_NO_CHANGE, 3u /*SERVICE_DEMAND_START*/, SERVICE_NO_CHANGE,
                           0, 0, 0, 0, 0, 0, 0))
        emit("  Netlogon restored to MANUAL\r\n");
    else { p = put(line, "  ChangeServiceConfig(Netlogon) FAILED GLE="); p = puthex(p, GetLastError()); p = put(p,"\r\n"); *p=0; emit(line); }
    if (pCloseSvc) pCloseSvc(svc);
    if (pRegOpen && pRegFlush) {
        HANDLE hk = 0;
        if (pRegOpen(EX_HKLM, L"SYSTEM", 0, EX_KEY_READ, &hk) == 0 && hk) {
            pRegFlush(hk); if (pRegClose) pRegClose(hk);
        }
    }
}

/* Raw-write a service's ObjectName value in the registry to `newObjName`. This
   bypasses the Service Control Manager's CreateService/ChangeServiceConfig
   account validation (which rejects ".\NetworkService" with 1057 because no such
   local SAM account exists) and simply stores the string. The SCM re-reads
   ObjectName straight from the registry when it starts the service and decides
   whether to inject the NetLogon dependency, so writing the ".\" local form here
   makes that decision skip NetLogon -- while the account logged on is still
   NetworkService / LocalService (the augmented MSV1_0 classifies the "." local
   domain the same as "NT AUTHORITY"). Returns nonzero on success. */
static int RewriteObjectName(const WCHAR *serviceName, const WCHAR *newObjName)
{
    static const WCHAR kPrefix[] = {
        'S','Y','S','T','E','M','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l',
        'S','e','t','\\','S','e','r','v','i','c','e','s','\\', 0 };
    WCHAR path[256], *w; const WCHAR *s; HANDLE hk = 0; LONG st; DWORD cb;
    char line[96], *p;
    if (!pRegOpen || !pRegSet) { emit("  (registry APIs missing)\r\n"); return 0; }
    w = path; s = kPrefix; while (*s) *w++ = *s++; s = serviceName; while (*s) *w++ = *s++; *w = 0;
    st = pRegOpen(EX_HKLM, path, 0, EX_KEY_WRITE, &hk);
    if (st != 0 || !hk) { p = put(line, "  RegOpen(service) FAILED st="); p = puthex(p,(DWORD)st); p = put(p,"\r\n"); *p=0; emit(line); return 0; }
    cb = 0; while (newObjName[cb]) cb++; cb = (cb + 1) * (DWORD)sizeof(WCHAR);
    { static const WCHAR kObjName[] = { 'O','b','j','e','c','t','N','a','m','e', 0 };
      st = pRegSet(hk, kObjName, 0, EX_REG_SZ, (const BYTE *)newObjName, cb); }
    if (pRegFlush) pRegFlush(hk);
    if (pRegClose) pRegClose(hk);
    if (st == 0) emit("  ObjectName rewritten to '.\\' local form\r\n");
    else { p = put(line, "  RegSetValueEx(ObjectName) FAILED st="); p = puthex(p,(DWORD)st); p = put(p,"\r\n"); *p=0; emit(line); }
    return st == 0;
}

/* Create `name` as `account` (NULL account = LocalSystem) with the given
   dependency MULTI_SZ (NULL = none), binary = this EXE + " /svc <tag>". If
   `rewriteObj` is non-NULL, raw-write the service's ObjectName to it after
   creation (the ".\" local-form trick). Then start it and watch to RUNNING. */
static void ProbeAccount(SC_HANDLE scmUnused, const WCHAR *name, const WCHAR *account,
                         const WCHAR *deps, const WCHAR *binPathWithTag,
                         const WCHAR *rewriteObj, const char *label)
{
    SERVICE_STATUS st; char line[256], *p; int i;
    SC_HANDLE svc, scm;

    (void)scmUnused;
    p = put(line, "--- "); p = put(p, label); p = put(p, " ---\r\n"); *p=0; emit(line);

    /* Open a FRESH SCM handle for this test. If a prior test's start broke the
       RPC binding, a fresh handle still works as long as the SCM process itself
       is alive -- so this both isolates tests and reveals whether the SCM is
       genuinely wedged (fresh OpenSCManager fails) or only a handle broke. */
    scm = pOpen(0, 0, SC_MANAGER_ALL_ACCESS);
    if (!scm) { p = put(line, "  OpenSCManager FAILED GLE="); p = puthex(p, GetLastError()); p = put(p,"\r\n"); *p=0; emit(line); return; }

    DeleteIfPresent(scm, name);

    svc = pCreate(scm, name, name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                  SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, binPathWithTag, 0, 0,
                  deps, account, 0 /* passwordless */);
    if (!svc) {
        p = put(line, "  CreateService FAILED GLE="); p = puthex(p, GetLastError());
        p = put(p, "\r\n"); *p=0; emit(line); if (pCloseSvc) pCloseSvc(scm); return;
    }
    emit("  CreateService OK\r\n");
    /* Convert the account ObjectName to ".\" form. Prefer ExAdvapi's production
       normalizer (scans the whole service database) so this run verifies it;
       fall back to the test's own per-service rewrite if ExAdvapi is absent. */
    if (rewriteObj) {
        if (pRewriteAll) { pRewriteAll(); emit("  ObjectName normalized by ExRewriteAccountServicesToDotForm\r\n"); }
        else             RewriteObjectName(name, rewriteObj);
    }
    DumpServiceConfig(svc);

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
    Sleep(1000);
    if (pDelete)  pDelete(svc);
    if (pCloseSvc) { pCloseSvc(svc); pCloseSvc(scm); }
}

static const WCHAR kNameNet[]      = { 'E','x','P','r','o','b','e','N','e','t', 0 };
static const WCHAR kNameLocal[]    = { 'E','x','P','r','o','b','e','L','o','c','a','l', 0 };
static const WCHAR kAccountNet[]   = { 'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kAccountLocal[] = { 'N','T',' ','A','U','T','H','O','R','I','T','Y','\\',
    'L','o','c','a','l','S','e','r','v','i','c','e', 0 };
static const WCHAR kNameSys[]      = { 'E','x','P','r','o','b','e','S','y','s', 0 };
/* The same two built-in accounts written in the ".\Account" local form, which
   makes the W2K SCM treat them as local (skipping the implicit Net Logon
   dependency it injects for any non-".\" account name). */
static const WCHAR kNameNetDot[]   = { 'E','x','P','r','o','b','e','N','e','t','D', 0 };
static const WCHAR kNameLocDot[]   = { 'E','x','P','r','o','b','e','L','o','c','D', 0 };
static const WCHAR kAccountNetDot[]= { '.','\\','N','e','t','w','o','r','k','S','e','r','v','i','c','e', 0 };
static const WCHAR kAccountLocDot[]= { '.','\\','L','o','c','a','l','S','e','r','v','i','c','e', 0 };

/* Append a wide string to a wide buffer, return new end. */
static WCHAR* wput(WCHAR *d, const WCHAR *s){ while(*s) *d++=*s++; return d; }

static void RunController(HMODULE adv)
{
    SC_HANDLE scm;
    /* static (not stack): keeps this one-shot controller's frame under a page so
       no __chkstk stack-probe is needed in this freestanding, no-CRT build. */
    static WCHAR self[520], binSys[560], binNet[560], binLocal[560], binNetDot[560], binLocDot[560];
    WCHAR *w;
    static const WCHAR kSvcSys[]   = { ' ','/','s','v','c',' ','S','Y','S', 0 };
    static const WCHAR kSvcNet[]   = { ' ','/','s','v','c',' ','N','E','T', 0 };
    static const WCHAR kSvcLocal[] = { ' ','/','s','v','c',' ','L','O','C', 0 };
    static const WCHAR kSvcNtd[]   = { ' ','/','s','v','c',' ','N','T','D', 0 };
    static const WCHAR kSvcLcd[]   = { ' ','/','s','v','c',' ','L','C','D', 0 };
    DWORD n;

    g_file = CreateFileA("C:\\SVCPROBE.TXT", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0x80, 0);
    g_com  = CreateFileA("COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    emit("=== SVCPROBE: NetworkService + LocalService via augmented MSV1_0 ===\r\n");

    n = GetModuleFileNameW(0, self, 512);
    if (!n || n >= 512) { emit("GetModuleFileNameW FAILED\r\n"); ExitProcess(3); }

    /* binPath = "<quoted self>" + " /svc <TAG>" (quotes let the SCM keep a path
       containing spaces as argv[0] and the tag as argv[1] on the command line). */
    w = binSys;    *w++ = '"'; w = wput(w, self); *w++ = '"'; w = wput(w, kSvcSys);   *w = 0;
    w = binNet;    *w++ = '"'; w = wput(w, self); *w++ = '"'; w = wput(w, kSvcNet);   *w = 0;
    w = binLocal;  *w++ = '"'; w = wput(w, self); *w++ = '"'; w = wput(w, kSvcLocal); *w = 0;
    w = binNetDot; *w++ = '"'; w = wput(w, self); *w++ = '"'; w = wput(w, kSvcNtd);   *w = 0;
    w = binLocDot; *w++ = '"'; w = wput(w, self); *w++ = '"'; w = wput(w, kSvcLcd);   *w = 0;

    scm = pOpen(0,0,SC_MANAGER_ALL_ACCESS);
    if (!scm) { emit("OpenSCManager FAILED\r\n"); ExitProcess(2); }

    /* The service-logon-right grant now lives inside ExRegisterServiceAccounts
       (its production home, invoked just below), so the controller no longer
       grants it itself -- this run verifies the productionized grant. */
    emit("--- service-logon right now granted by ExRegisterServiceAccounts ---\r\n");
    (void)GrantServiceLogonRights; (void)CheckSvcState;   /* retained diagnostics, not used this run */

    /* Create the XP ProfileList footprint (HKLM\...\ProfileList\S-1-5-19/20 plus
       the profile directories) for the built-in service accounts -- the piece
       Windows 2000 lacks. Without it, the SCM's post-logon profile resolution
       for a NetworkService/LocalService process has no profile to load. */
    {
        HMODULE exadv = LoadLibraryA("ExAdvapi.dll");
        typedef BOOL (WINAPI *PFN_RegAcct)(void);
        PFN_RegAcct reg = exadv ? (PFN_RegAcct)GetProcAddress(exadv, "ExRegisterServiceAccounts") : 0;
        if (reg) emit(reg() ? "  ExRegisterServiceAccounts OK\r\n" : "  ExRegisterServiceAccounts returned FALSE\r\n");
        else     emit("  ExRegisterServiceAccounts not found\r\n");
        pRewriteAll = exadv ? (PFN_RewriteAccountSvcs)GetProcAddress(exadv, "ExRewriteAccountServicesToDotForm") : 0;
        emit(pRewriteAll ? "  ExRewriteAccountServicesToDotForm resolved (production rewrite)\r\n"
                         : "  ExRewriteAccountServicesToDotForm not found (using manual rewrite)\r\n");
    }

    /* Leave NetLogon intact (restore it to Manual, undoing an earlier disable
       experiment). The injection is defeated instead by the ".\" ObjectName
       rewrite below -- which touches neither services.exe nor NetLogon. */
    RestoreNetlogon(scm);

    /* Control: a LocalSystem service proves the SCM + launch path works. */
    ProbeAccount(scm, kNameSys,   0,             0, binSys,   0,              "LocalSystem control (no account logon)");
    /* THE FIX, tested FIRST (before anything that could wedge the SCM): create in
       the 'NT AUTHORITY\' form (which CreateService accepts), then raw-rewrite
       ObjectName to the ".\" local form before start, so the SCM skips the
       NetLogon injection entirely (never starting the unstartable NetLogon) and
       the augmented MSV1_0 still mints the NetworkService / LocalService token.
       These should reach RUNNING with no SCM wedge. */
    ProbeAccount(scm, kNameNetDot, kAccountNet,   0, binNetDot, kAccountNetDot, "NetworkService via '.\\' ObjectName rewrite (FIX)");
    ProbeAccount(scm, kNameLocDot, kAccountLocal, 0, binLocDot, kAccountLocDot, "LocalService via '.\\' ObjectName rewrite (FIX)");
    /* The 'NT AUTHORITY\' baseline is deliberately NOT run here: with NetLogon at
       its normal Manual start, starting such a service makes the SCM try to start
       NetLogon as the injected dependency, and NetLogon's start wedges the SCM --
       which would block the tests above. (That wedge is itself why osppsvc failed
       with 1726.) */
    (void)kNameNet; (void)kNameLocal; (void)binNet; (void)binLocal; (void)kSvcNet; (void)kSvcLocal;

    if (pCloseSvc) pCloseSvc(scm);
    emit("=== SVCPROBE DONE (see C:\\PROBENET.TXT / C:\\PROBELOCAL.TXT for identities) ===\r\n");
    if (g_file!=INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (g_com!=INVALID_HANDLE_VALUE) CloseHandle(g_com);
    ExitProcess(0);
}

/*===========================================================================
  ENTRY -- role selection
===========================================================================*/
void start(void)
{
    HMODULE adv;
    const WCHAR *cmd = GetCommandLineW();
    const WCHAR *svc = wstrstr(cmd, L"/svc");

    adv = LoadLibraryA("advapi32.dll");
    pOpen       = (PFN_OpenSCManagerW)     GetProcAddress(adv,"OpenSCManagerW");
    pCreate     = (PFN_CreateServiceW)     GetProcAddress(adv,"CreateServiceW");
    pOpenSvc    = (PFN_OpenServiceW)       GetProcAddress(adv,"OpenServiceW");
    pStart      = (PFN_StartServiceW)      GetProcAddress(adv,"StartServiceW");
    pQuery      = (PFN_QueryServiceStatus) GetProcAddress(adv,"QueryServiceStatus");
    pControl    = (PFN_ControlService)     GetProcAddress(adv,"ControlService");
    pDelete     = (PFN_DeleteService)      GetProcAddress(adv,"DeleteService");
    pCloseSvc   = (PFN_CloseServiceHandle) GetProcAddress(adv,"CloseServiceHandle");
    pRegHandler = (PFN_RegisterServiceCtrlHandlerW) GetProcAddress(adv,"RegisterServiceCtrlHandlerW");
    pSetStatus  = (PFN_SetServiceStatus)            GetProcAddress(adv,"SetServiceStatus");
    pDispatch   = (PFN_StartServiceCtrlDispatcherW) GetProcAddress(adv,"StartServiceCtrlDispatcherW");
    pOpenTok    = (PFN_OpenProcessToken)            GetProcAddress(adv,"OpenProcessToken");
    pGetTokInfo = (PFN_GetTokenInformation)         GetProcAddress(adv,"GetTokenInformation");
    pConfig     = (PFN_QueryServiceConfigW)         GetProcAddress(adv,"QueryServiceConfigW");
    pChgCfg     = (PFN_ChangeServiceConfigW)        GetProcAddress(adv,"ChangeServiceConfigW");
    pRegOpen    = (PFN_RegOpenKeyExW)               GetProcAddress(adv,"RegOpenKeyExW");
    pRegFlush   = (PFN_RegFlushKey)                 GetProcAddress(adv,"RegFlushKey");
    pRegClose   = (PFN_RegCloseKey)                 GetProcAddress(adv,"RegCloseKey");
    pRegSet     = (PFN_RegSetValueExW)              GetProcAddress(adv,"RegSetValueExW");

    if (svc) {
        /* Service role: the tag follows "/svc " (skip "/svc" + one space). */
        const WCHAR *tag = svc + 4;
        while (*tag == ' ') tag++;
        RunService(tag);
    } else {
        RunController(adv);
    }
    ExitProcess(0);
}
