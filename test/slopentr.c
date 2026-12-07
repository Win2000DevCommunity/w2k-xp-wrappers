/*===========================================================================
  slopentr.c -- trace why osppc.dll!SLOpen returns 0xC000000D on Windows 2000.

  SLOpen (the "open Token Store" step the installer's CAInstallSppPlugin fails
  on) is an RPC client to the running osppsvc service. osppc.dll is obfuscated,
  so the cause is found dynamically: this harness rewrites osppc's import address
  table so its RPC binding/auth calls run through logging wrappers, then performs
  the install's sequence -- osppcext!SLInitialize followed by osppc!SLOpen --
  recording each call's key arguments and result. I_RpcMapWin32Status is wrapped
  too: its input is the raw status that SLOpen ultimately surfaces as the NTSTATUS
  0xC000000D (STATUS_INVALID_PARAMETER), so it pins down the originating error.

  Requires osppsvc already created and started as NetworkService, and the
  NetworkService hive mounted (the orchestrating batch does both). Reports to
  COM1 and C:\SLOPENTR.TXT. Freestanding, no CRT.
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

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL
#define PAGE_READWRITE 0x04UL
#define OSPP_DIR "C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\"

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
    char line[200];char*p=line;const char*s="RpcStringBindingComposeW protseq='";
    while(*s)*p++=*s++;p=putwstr(p,(const WCHAR*)(ULONG_PTR)protseq);
    {const char*t="' endpoint='";while(*t)*p++=*t++;}p=putwstr(p,(const WCHAR*)(ULONG_PTR)endpoint);
    {const char*t="' => ";while(*t)*p++=*t++;}p=putdec(p,r);*p++='\r';*p++='\n';*p=0;emit(line);return r;}
static DWORD WINAPI w_FromString(DWORD sb,DWORD out){
    DWORD r=((T2)r_FromString)(sb,out);
    char line[64];char*p=line;const char*s="RpcBindingFromStringBindingW => ";while(*s)*p++=*s++;p=putdec(p,r);*p++='\r';*p++='\n';*p=0;emit(line);return r;}
static DWORD WINAPI w_SetAuthEx(DWORD h,DWORD spn,DWORD lvl,DWORD svc,DWORD id,DWORD azsvc,DWORD qos){
    /* Dump the RPC_SECURITY_QOS the caller passes: Version (DWORD @ +0) tells
       whether it is the XP-era V2/V3 that Windows 2000's RPC rejects. */
    {
        char line[200];char*p=line;const char*s="  QOS ptr=";
        while(*s)*p++=*s++;p=puthex(p,qos);
        if(qos){
            DWORD* q=(DWORD*)(ULONG_PTR)qos;
            {const char*t=" Version=";while(*t)*p++=*t++;}p=putdec(p,q[0]);
            {const char*t=" Caps=";while(*t)*p++=*t++;}p=puthex(p,q[1]);
            {const char*t=" IdTrack=";while(*t)*p++=*t++;}p=putdec(p,q[2]);
            {const char*t=" ImpType=";while(*t)*p++=*t++;}p=putdec(p,q[3]);
        }
        *p++='\r';*p++='\n';*p=0;emit(line);
    }
    DWORD r=((T7)r_SetAuthEx)(h,spn,lvl,svc,id,azsvc,qos);
    char line[140];char*p=line;const char*s="RpcBindingSetAuthInfoExW authnLevel=";
    while(*s)*p++=*s++;p=putdec(p,lvl);{const char*t=" authnSvc=";while(*t)*p++=*t++;}p=putdec(p,svc);
    {const char*t=" spn='";while(*t)*p++=*t++;}p=putwstr(p,(const WCHAR*)(ULONG_PTR)spn);
    {const char*t="' => ";while(*t)*p++=*t++;}p=putdec(p,r);*p++='\r';*p++='\n';*p=0;emit(line);return r;}
static DWORD WINAPI w_MapStatus(DWORD status){
    DWORD r=((T1)r_MapStatus)(status);
    char line[96];char*p=line;const char*s="I_RpcMapWin32Status(";while(*s)*p++=*s++;p=putdec(p,status);
    {const char*t=" / ";while(*t)*p++=*t++;}p=puthex(p,status);{const char*t=") => ";while(*t)*p++=*t++;}p=puthex(p,r);
    *p++='\r';*p++='\n';*p=0;emit(line);return r;}
static DWORD WINAPI w_OpenSCM(DWORD m,DWORD d,DWORD a){
    DWORD r=((T3)r_OpenSCM)(m,d,a);DWORD gle=GetLastError();
    char line[80];char*p=line;const char*s="OpenSCManagerW => ";while(*s)*p++=*s++;p=puthex(p,r);
    {const char*t=" gle=";while(*t)*p++=*t++;}p=putdec(p,gle);*p++='\r';*p++='\n';*p=0;emit(line);return r;}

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
            const char*nm=(const char*)(base+lut[k]+2);int h;
            for(h=0;h<NHOOKS;h++) if(nameeq(nm,g_hooks[h].name)){
                DWORD old;PVOID*slot=(PVOID*)&fts[k];*g_hooks[h].real=*slot;
                if(VirtualProtect(slot,4,PAGE_READWRITE,&old)){*slot=g_hooks[h].wrap;VirtualProtect(slot,4,old,&old);patched++;}
            }
        }
        imp+=20;
    }
    {char line[48];char*p=line;const char*s="hooked osppc IAT slots: ";while(*s)*p++=*s++;p=putdec(p,(DWORD)patched);*p++='\r';*p++='\n';*p=0;emit(line);}
}

typedef LONG (WINAPI *PFN_SLInitialize)(void);
typedef LONG (WINAPI *PFN_SLOpen)(PVOID*);

void start(void)
{
    HMODULE oc, oe;
    PFN_SLInitialize slinit;
    PFN_SLOpen slopen;
    PVOID h=0; LONG r;

    g_com=CreateFileA("COM1",GENERIC_WRITE,0,0,3,0,0);
    g_log=CreateFileA("C:\\SLOPENTR.TXT",GENERIC_WRITE,FILE_SHARE_RW,0,CREATE_ALWAYS,0,0);
    emit("=== SLOpen RPC trace (osppsvc running) ===\r\n");

    oc=LoadLibraryA(OSPP_DIR "OSPPC.DLL");
    oe=LoadLibraryA(OSPP_DIR "OSPPCEXT.DLL");
    if(!oc||!oe){emit("osppc/osppcext load failed\r\n");if(g_log)CloseHandle(g_log);ExitProcess(1);}
    hook_iat((BYTE*)oc);

    slinit=(PFN_SLInitialize)GetProcAddress(oe,"SLInitialize");
    slopen=(PFN_SLOpen)GetProcAddress(oc,"SLOpen");
    emit("-- SLInitialize --\r\n");
    if(slinit){r=slinit();{char l[48];char*p=l;const char*s="SLInitialize => ";while(*s)*p++=*s++;p=puthex(p,(DWORD)r);*p++='\r';*p++='\n';*p=0;emit(l);}}
    emit("-- SLOpen --\r\n");
    if(slopen){r=slopen(&h);{char l[48];char*p=l;const char*s="SLOpen => ";while(*s)*p++=*s++;p=puthex(p,(DWORD)r);*p++='\r';*p++='\n';*p=0;emit(l);}}
    emit("=== done ===\r\n");
    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
