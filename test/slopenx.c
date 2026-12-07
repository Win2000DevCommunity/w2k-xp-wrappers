/*===========================================================================
  slopenx.c -- probe which client-side RPC authentication form lets osppc.dll!
  SLOpen's call to a live osppsvc succeed on Windows 2000.

  Baseline (slopentr.c / slopentr2.c): the XP client asks for authnLevel=
  PKT_PRIVACY, authnSvc=WINNT(NTLM); the call to osppsvc comes back
  ERROR_ACCESS_DENIED (0xC0000022) -- the same failure the real installer's
  CAInstallSppPlugin hits -- and it persists even with MUTUAL_AUTH stripped.
  The denial is at the RPC authentication layer (osppsvc logs no application
  error), so this harness varies ONLY the client's authentication request, to
  find the form W2K's local (ncalrpc) RPC accepts for this server:

     mode "asis"     call RpcBindingSetAuthInfoExW unchanged (baseline repro)
     mode "noauth"   do NOT set auth on the binding at all -- rely on W2K LRPC
                     delivering the caller's token to the server implicitly
     mode "connect"  downgrade authnLevel to CONNECT (authenticate once, no
                     per-packet privacy), drop MUTUAL_AUTH and the SPN
     mode "nomutual" keep PKT_PRIVACY, drop MUTUAL_AUTH and the SPN (= slopentr2)

  The mode is taken from the command line. osppsvc must already be running.
  Reports to COM1 and C:\SLOPENX.TXT (the orchestrating batch appends each run's
  file to its aggregate log before the next mode). Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL    WINAPI FlushFileBuffers(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(LPVOID,SIZE_T,DWORD,PDWORD);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(VOID);

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL
#define PAGE_READWRITE 0x04UL
#define RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH 0x1UL
#define RPC_C_AUTHN_LEVEL_CONNECT 3UL
#define OSPP_DIR "C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\"

/* Experiment mode, set from the command line in start(). */
#define MODE_ASIS     0
#define MODE_NOAUTH   1
#define MODE_CONNECT  2
#define MODE_NOMUTUAL 3
static int g_mode = MODE_ASIS;

static HANDLE g_log, g_com;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){DWORD w;if(g_log){WriteFile(g_log,s,slen(s),&w,0);FlushFileBuffers(g_log);}
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);}
static char* putdec(char*p,DWORD v){char t[12];int i=10;t[11]=0;if(!v){*p++='0';return p;}while(v&&i>=0){t[i--]="0123456789"[v%10];v/=10;}while(t[++i])*p++=t[i];return p;}
static char* puthex(char*p,DWORD v){int i;*p++='0';*p++='x';for(i=28;i>=0;i-=4)*p++="0123456789abcdef"[(v>>i)&0xf];return p;}
static char* putwstr(char* p,const WCHAR* w){int n=0;if(!w){const char*s="(null)";while(*s)*p++=*s++;return p;}while(w[n]&&n<80){WCHAR c=w[n++];*p++=(char)((c>=32&&c<127)?c:'?');}return p;}

typedef DWORD (WINAPI *T1)(DWORD);
typedef DWORD (WINAPI *T2)(DWORD,DWORD);
typedef DWORD (WINAPI *T3)(DWORD,DWORD,DWORD);
typedef DWORD (WINAPI *T6)(DWORD,DWORD,DWORD,DWORD,DWORD,DWORD);
typedef DWORD (WINAPI *T7)(DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD);

static PVOID r_Compose, r_FromString, r_SetAuthEx, r_MapStatus, r_OpenSCM;

static DWORD WINAPI w_Compose(DWORD uuid,DWORD protseq,DWORD netaddr,DWORD endpoint,DWORD opts,DWORD out){
    DWORD r=((T6)r_Compose)(uuid,protseq,netaddr,endpoint,opts,out);
    char line[200];char*p=line;const char*s="RpcStringBindingComposeW endpoint='";
    while(*s)*p++=*s++;p=putwstr(p,(const WCHAR*)(ULONG_PTR)endpoint);
    {const char*t="' => ";while(*t)*p++=*t++;}p=putdec(p,r);*p++='\r';*p++='\n';*p=0;emit(line);return r;}
static DWORD WINAPI w_FromString(DWORD sb,DWORD out){
    DWORD r=((T2)r_FromString)(sb,out);
    char line[64];char*p=line;const char*s="RpcBindingFromStringBindingW => ";while(*s)*p++=*s++;p=putdec(p,r);*p++='\r';*p++='\n';*p=0;emit(line);return r;}
static DWORD WINAPI w_SetAuthEx(DWORD h,DWORD spn,DWORD lvl,DWORD svc,DWORD id,DWORD azsvc,DWORD qos){
    DWORD r;
    if (g_mode == MODE_NOAUTH) {
        /* Leave the binding unauthenticated: report success WITHOUT calling the
           runtime, so osppc proceeds and its first call carries no explicit auth. */
        emit("  [noauth] skipped RpcBindingSetAuthInfoExW (binding left unauthenticated)\r\n");
        return 0;
    }
    if (qos && (g_mode == MODE_CONNECT || g_mode == MODE_NOMUTUAL)) {
        DWORD* q=(DWORD*)(ULONG_PTR)qos; q[1] &= ~RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH; spn=0;
    }
    if (g_mode == MODE_CONNECT) { lvl = RPC_C_AUTHN_LEVEL_CONNECT; emit("  [connect] authnLevel->CONNECT, mutual-auth cleared, spn nulled\r\n"); }
    else if (g_mode == MODE_NOMUTUAL) { emit("  [nomutual] mutual-auth cleared, spn nulled\r\n"); }
    r=((T7)r_SetAuthEx)(h,spn,lvl,svc,id,azsvc,qos);
    {char line[140];char*p=line;const char*s="RpcBindingSetAuthInfoExW authnLevel=";
     while(*s)*p++=*s++;p=putdec(p,lvl);{const char*t=" authnSvc=";while(*t)*p++=*t++;}p=putdec(p,svc);
     {const char*t=" => ";while(*t)*p++=*t++;}p=putdec(p,r);*p++='\r';*p++='\n';*p=0;emit(line);}
    return r;
}
static DWORD WINAPI w_MapStatus(DWORD status){
    DWORD r=((T1)r_MapStatus)(status);
    char line[96];char*p=line;const char*s="I_RpcMapWin32Status(";while(*s)*p++=*s++;p=putdec(p,status);
    {const char*t=") => ";while(*t)*p++=*t++;}p=puthex(p,r);*p++='\r';*p++='\n';*p=0;emit(line);return r;}
static DWORD WINAPI w_OpenSCM(DWORD m,DWORD d,DWORD a){
    DWORD r=((T3)r_OpenSCM)(m,d,a);
    char line[64];char*p=line;const char*s="OpenSCManagerW => ";while(*s)*p++=*s++;p=puthex(p,r);*p++='\r';*p++='\n';*p=0;emit(line);return r;}

struct hookent{const char*name;PVOID*real;PVOID wrap;};
static struct hookent g_hooks[]={
    {"RpcStringBindingComposeW",&r_Compose,(PVOID)w_Compose},
    {"RpcBindingFromStringBindingW",&r_FromString,(PVOID)w_FromString},
    {"RpcBindingSetAuthInfoExW",&r_SetAuthEx,(PVOID)w_SetAuthEx},
    {"I_RpcMapWin32Status",&r_MapStatus,(PVOID)w_MapStatus},
    {"OpenSCManagerW",&r_OpenSCM,(PVOID)w_OpenSCM},
};
#define NHOOKS (int)(sizeof(g_hooks)/sizeof(g_hooks[0]))
static int nameeq(const char*a,const char*b){while(*a&&*b){if(*a!=*b)return 0;a++;b++;}return *a==*b;}

static void hook_iat(BYTE* base){
    DWORD pe=*(DWORD*)(base+0x3c);BYTE*nt=base+pe;
    DWORD impRva=*(DWORD*)(nt+24+104);BYTE*imp=base+impRva;int patched=0;
    while(*(DWORD*)(imp+12)){
        DWORD oft=*(DWORD*)(imp+0),ft=*(DWORD*)(imp+16);
        DWORD*lut=(DWORD*)(base+(oft?oft:ft));DWORD*fts=(DWORD*)(base+ft);int k=0;
        for(;lut[k];k++){
            if(lut[k]&0x80000000)continue;
            const char*nm=(const char*)(base+lut[k]+2);int hh;
            for(hh=0;hh<NHOOKS;hh++) if(nameeq(nm,g_hooks[hh].name)){
                DWORD old;PVOID*slot=(PVOID*)&fts[k];*g_hooks[hh].real=*slot;
                if(VirtualProtect(slot,4,PAGE_READWRITE,&old)){*slot=g_hooks[hh].wrap;VirtualProtect(slot,4,old,&old);patched++;}
            }
        }
        imp+=20;
    }
    {char line[48];char*p=line;const char*s="hooked osppc IAT slots: ";while(*s)*p++=*s++;p=putdec(p,(DWORD)patched);*p++='\r';*p++='\n';*p=0;emit(line);}
}

/* Case-insensitive search for an ASCII keyword in the wide command line. */
static int cmdline_has(const WCHAR* cl, const char* kw){
    int i;
    for(i=0; cl[i]; i++){
        int k=0;
        while(kw[k]){
            WCHAR c=cl[i+k]; char a=(char)c, b=kw[k];
            if(a>='A'&&a<='Z')a+=32; if(b>='A'&&b<='Z')b+=32;
            if(c==0 || a!=b) break;
            k++;
        }
        if(!kw[k]) return 1;
    }
    return 0;
}

typedef LONG (WINAPI *PFN_SLInitialize)(void);
typedef LONG (WINAPI *PFN_SLOpen)(PVOID*);

void start(void)
{
    HMODULE oc, oe;
    PFN_SLInitialize slinit;
    PFN_SLOpen slopen;
    PVOID h=0; LONG r;
    const WCHAR* cl = GetCommandLineW();
    const char* modename = "asis";

    if      (cmdline_has(cl,"noauth"))   { g_mode=MODE_NOAUTH;   modename="noauth"; }
    else if (cmdline_has(cl,"connect"))  { g_mode=MODE_CONNECT;  modename="connect"; }
    else if (cmdline_has(cl,"nomutual")) { g_mode=MODE_NOMUTUAL; modename="nomutual"; }

    g_com=CreateFileA("COM1",GENERIC_WRITE,0,0,3,0,0);
    g_log=CreateFileA("C:\\SLOPENX.TXT",GENERIC_WRITE,FILE_SHARE_RW,0,CREATE_ALWAYS,0,0);
    emit("=== SLOpen auth probe, mode="); emit(modename); emit(" ===\r\n");

    oc=LoadLibraryA(OSPP_DIR "OSPPC.DLL");
    oe=LoadLibraryA(OSPP_DIR "OSPPCEXT.DLL");
    if(!oc||!oe){emit("osppc/osppcext load failed\r\n");if(g_log)CloseHandle(g_log);ExitProcess(1);}
    hook_iat((BYTE*)oc);

    slinit=(PFN_SLInitialize)GetProcAddress(oe,"SLInitialize");
    slopen=(PFN_SLOpen)GetProcAddress(oc,"SLOpen");
    if(slinit){r=slinit();{char l[48];char*p=l;const char*s="SLInitialize => ";while(*s)*p++=*s++;p=puthex(p,(DWORD)r);*p++='\r';*p++='\n';*p=0;emit(l);}}
    if(slopen){r=slopen(&h);{char l[48];char*p=l;const char*s="SLOpen => ";while(*s)*p++=*s++;p=puthex(p,(DWORD)r);*p++='\r';*p++='\n';*p=0;emit(l);}}
    emit("=== done ===\r\n");
    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
