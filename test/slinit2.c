/*===========================================================================
  slinit2.c -- trace which Win32 API makes osppcext.dll!SLInitialize return
  0x80070057 on Windows 2000.

  osppcext.dll is obfuscated, so the fault is found dynamically, not by reading
  its code. This harness loads osppcext exactly as the installer's custom action
  does, then rewrites osppcext's own import address table so that a curated set of
  suspect APIs (registry, security-descriptor and CSP calls, plus GetVersionExW)
  are routed through logging wrappers that call the genuine function and record
  its return value and GetLastError. Calling SLInitialize() then prints, in call
  order, every suspect it invokes and what each returned -- the one that returns
  87 (ERROR_INVALID_PARAMETER, i.e. the 0x80070057 the installer sees) is the
  incompatibility to shim.

  Reports to COM1 and C:\SLINIT2.TXT. Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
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
static void emit(const char*s){
    DWORD w;
    if(g_log)WriteFile(g_log,s,slen(s),&w,0);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);
}
static char* putdec(char*p, DWORD v){
    char t[12]; int i=10; t[11]=0;
    if(!v){*p++='0';return p;}
    while(v&&i>=0){t[i--]="0123456789"[v%10];v/=10;}
    while(t[++i])*p++=t[i];
    return p;
}
static char* puthex(char*p, DWORD v){
    int i; *p++='0'; *p++='x';
    for(i=28;i>=0;i-=4)*p++="0123456789abcdef"[(v>>i)&0xf];
    return p;
}
/* Log one wrapped call: "<name> => ret=<dec> (hex) gle=<dec>" and flag 87. */
static void logret(const char* name, DWORD ret, DWORD gle){
    char line[160]; char* p=line; const char* c=name;
    while(*c)*p++=*c++;
    { const char* s=" => ret="; while(*s)*p++=*s++; }
    p=putdec(p,ret); *p++=' '; *p++='('; p=puthex(p,ret); *p++=')';
    { const char* s=" gle="; while(*s)*p++=*s++; }
    p=putdec(p,gle);
    if(ret==87 || gle==87){ const char* s="   <<<< ERROR_INVALID_PARAMETER"; while(*s)*p++=*s++; }
    *p++='\r'; *p++='\n'; *p=0;
    emit(line);
}

/* Stdcall function-pointer shapes by argument count (all args are 4 bytes on
   x86, so DWORD carries pointers and handles alike); the exact count must match
   each API for correct stdcall stack cleanup. */
typedef DWORD (WINAPI *T1)(DWORD);
typedef DWORD (WINAPI *T3)(DWORD,DWORD,DWORD);
typedef DWORD (WINAPI *T4)(DWORD,DWORD,DWORD,DWORD);
typedef DWORD (WINAPI *T5)(DWORD,DWORD,DWORD,DWORD,DWORD);
typedef DWORD (WINAPI *T6)(DWORD,DWORD,DWORD,DWORD,DWORD,DWORD);
typedef DWORD (WINAPI *T7)(DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD);
typedef DWORD (WINAPI *T9)(DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD);

/* Saved genuine entry points, filled while patching osppcext's IAT. */
static PVOID r_RegCreateKeyExW, r_RegOpenKeyExW, r_RegCreateKeyW, r_RegOpenKeyW,
             r_RegSetValueExW, r_RegSetKeySecurity, r_SetNamedSecurityInfoW,
             r_ConvertStringSD, r_CryptAcquireContextW, r_CryptGenRandom,
             r_CoCreateInstance, r_GetVersionExW, r_CryptImportPublicKeyInfoEx;

#define WRAP_N(wname, rptr, Tn, ...) /* placeholder (not used) */

/* Append a (bounded) ASCII rendering of a wide string to *pp. */
static char* putwstr(char* p, const WCHAR* w){
    int n=0; if(!w){const char*s="(null)";while(*s)*p++=*s++;return p;}
    while(w[n] && n<120){ WCHAR c=w[n++]; *p++=(char)((c>=32&&c<127)?c:'?'); }
    return p;
}
static DWORD WINAPI w_RegCreateKeyExW(DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f,DWORD g,DWORD h,DWORD i){
    DWORD r=((T9)r_RegCreateKeyExW)(a,b,c,d,e,f,g,h,i); DWORD gle=GetLastError();
    /* Log the distinguishing arguments: subkey, dwOptions (e), samDesired (f). */
    { char line[220]; char* p=line; const char* s="RegCreateKeyExW hKey=";
      while(*s)*p++=*s++; p=puthex(p,a);
      { const char* t=" sub='"; while(*t)*p++=*t++; } p=putwstr(p,(const WCHAR*)(ULONG_PTR)b); *p++='\'';
      { const char* t=" opt="; while(*t)*p++=*t++; } p=puthex(p,e);
      { const char* t=" sam="; while(*t)*p++=*t++; } p=puthex(p,f);
      { const char* t=" => ret="; while(*t)*p++=*t++; } p=putdec(p,r);
      if(r==87){ const char* t="  <<<< ERROR_INVALID_PARAMETER"; while(*t)*p++=*t++; }
      *p++='\r';*p++='\n';*p=0; emit(line); }
    (void)gle; return r; }
static DWORD WINAPI w_RegOpenKeyExW(DWORD a,DWORD b,DWORD c,DWORD d,DWORD e){
    DWORD r=((T5)r_RegOpenKeyExW)(a,b,c,d,e); DWORD gle=GetLastError(); logret("RegOpenKeyExW",r,gle); return r; }
static DWORD WINAPI w_RegCreateKeyW(DWORD a,DWORD b,DWORD c){
    DWORD r=((T3)r_RegCreateKeyW)(a,b,c); DWORD gle=GetLastError(); logret("RegCreateKeyW",r,gle); return r; }
static DWORD WINAPI w_RegOpenKeyW(DWORD a,DWORD b,DWORD c){
    DWORD r=((T3)r_RegOpenKeyW)(a,b,c); DWORD gle=GetLastError(); logret("RegOpenKeyW",r,gle); return r; }
static DWORD WINAPI w_RegSetValueExW(DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f){
    DWORD r=((T6)r_RegSetValueExW)(a,b,c,d,e,f); DWORD gle=GetLastError(); logret("RegSetValueExW",r,gle); return r; }
static DWORD WINAPI w_RegSetKeySecurity(DWORD a,DWORD b,DWORD c){
    DWORD r=((T3)r_RegSetKeySecurity)(a,b,c); DWORD gle=GetLastError(); logret("RegSetKeySecurity",r,gle); return r; }
static DWORD WINAPI w_SetNamedSecurityInfoW(DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f,DWORD g){
    DWORD r=((T7)r_SetNamedSecurityInfoW)(a,b,c,d,e,f,g); DWORD gle=GetLastError(); logret("SetNamedSecurityInfoW",r,gle); return r; }
static DWORD WINAPI w_ConvertStringSD(DWORD a,DWORD b,DWORD c,DWORD d){
    DWORD r=((T4)r_ConvertStringSD)(a,b,c,d); DWORD gle=GetLastError(); logret("ConvertStringSD",r,gle); return r; }
static DWORD WINAPI w_CryptAcquireContextW(DWORD a,DWORD b,DWORD c,DWORD d,DWORD e){
    DWORD r=((T5)r_CryptAcquireContextW)(a,b,c,d,e); DWORD gle=GetLastError(); logret("CryptAcquireContextW",r,gle); return r; }
static DWORD WINAPI w_CryptGenRandom(DWORD a,DWORD b,DWORD c){
    DWORD r=((T3)r_CryptGenRandom)(a,b,c); DWORD gle=GetLastError(); logret("CryptGenRandom",r,gle); return r; }
static DWORD WINAPI w_CoCreateInstance(DWORD a,DWORD b,DWORD c,DWORD d,DWORD e){
    DWORD r=((T5)r_CoCreateInstance)(a,b,c,d,e); DWORD gle=GetLastError(); logret("CoCreateInstance",r,gle); return r; }
static DWORD WINAPI w_CryptImportPublicKeyInfoEx(DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f){
    DWORD r=((T6)r_CryptImportPublicKeyInfoEx)(a,b,c,d,e,f); DWORD gle=GetLastError(); logret("CryptImportPublicKeyInfoEx",r,gle); return r; }
static DWORD WINAPI w_GetVersionExW(DWORD a){
    DWORD r=((T1)r_GetVersionExW)(a); DWORD gle=GetLastError();
    /* OSVERSIONINFOW: +4 major, +8 minor, +16 platformId */
    DWORD maj=*(DWORD*)(ULONG_PTR)(a+4), min=*(DWORD*)(ULONG_PTR)(a+8), plat=*(DWORD*)(ULONG_PTR)(a+16);
    char line[120]; char* p=line; const char* s="GetVersionExW => ";
    while(*s)*p++=*s++; p=putdec(p,maj);*p++='.';p=putdec(p,min);
    { const char* t=" platform="; while(*t)*p++=*t++; } p=putdec(p,plat);
    *p++='\r';*p++='\n';*p=0; emit(line); (void)r;(void)gle; return r; }

/* name, &real-slot, wrapper */
struct hookent { const char* name; PVOID* real; PVOID wrap; };
static struct hookent g_hooks[] = {
    {"RegCreateKeyExW", &r_RegCreateKeyExW, (PVOID)w_RegCreateKeyExW},
    {"RegOpenKeyExW",   &r_RegOpenKeyExW,   (PVOID)w_RegOpenKeyExW},
    {"RegCreateKeyW",   &r_RegCreateKeyW,   (PVOID)w_RegCreateKeyW},
    {"RegOpenKeyW",     &r_RegOpenKeyW,     (PVOID)w_RegOpenKeyW},
    {"RegSetValueExW",  &r_RegSetValueExW,  (PVOID)w_RegSetValueExW},
    {"RegSetKeySecurity",&r_RegSetKeySecurity,(PVOID)w_RegSetKeySecurity},
    {"SetNamedSecurityInfoW",&r_SetNamedSecurityInfoW,(PVOID)w_SetNamedSecurityInfoW},
    {"ConvertStringSecurityDescriptorToSecurityDescriptorW",&r_ConvertStringSD,(PVOID)w_ConvertStringSD},
    {"CryptAcquireContextW",&r_CryptAcquireContextW,(PVOID)w_CryptAcquireContextW},
    {"CryptGenRandom",  &r_CryptGenRandom,  (PVOID)w_CryptGenRandom},
    {"CoCreateInstance",&r_CoCreateInstance,(PVOID)w_CoCreateInstance},
    {"CryptImportPublicKeyInfoEx",&r_CryptImportPublicKeyInfoEx,(PVOID)w_CryptImportPublicKeyInfoEx},
    {"GetVersionExW",   &r_GetVersionExW,   (PVOID)w_GetVersionExW},
};
#define NHOOKS (int)(sizeof(g_hooks)/sizeof(g_hooks[0]))

static int nameeq(const char*a,const char*b){while(*a&&*b){if(*a!=*b)return 0;a++;b++;}return *a==*b;}

/* Rewrite module `base`'s import address table so each suspect import points at
   our wrapper, saving the genuine target. Reads OriginalFirstThunk for names and
   patches the parallel FirstThunk slot. */
static void hook_iat(BYTE* base){
    DWORD pe=*(DWORD*)(base+0x3c); BYTE* nt=base+pe;
    DWORD impRva=*(DWORD*)(nt+24+104);        /* import dir RVA */
    BYTE* imp=base+impRva; int patched=0;
    while(*(DWORD*)(imp+12)){                 /* NameRVA != 0 */
        DWORD oft=*(DWORD*)(imp+0), ft=*(DWORD*)(imp+16);
        DWORD* lut=(DWORD*)(base+(oft?oft:ft));
        DWORD* fts=(DWORD*)(base+ft);
        int k=0;
        for(;lut[k];k++){
            if(lut[k]&0x80000000) continue;   /* by-ordinal: no name */
            const char* nm=(const char*)(base+lut[k]+2);
            int h; for(h=0;h<NHOOKS;h++){
                if(nameeq(nm,g_hooks[h].name)){
                    DWORD old; PVOID* slot=(PVOID*)&fts[k];
                    *g_hooks[h].real=*slot;    /* save genuine */
                    if(VirtualProtect(slot,4,PAGE_READWRITE,&old)){
                        *slot=g_hooks[h].wrap; /* redirect to wrapper */
                        VirtualProtect(slot,4,old,&old);
                        patched++;
                    }
                }
            }
        }
        imp+=20;
    }
    { char line[48]; char* p=line; const char* s="hooked IAT slots: ";
      while(*s)*p++=*s++; p=putdec(p,(DWORD)patched); *p++='\r';*p++='\n';*p=0; emit(line); }
}

typedef LONG (WINAPI *PFN_SLInitialize)(void);

void start(void)
{
    HMODULE c, e;
    PFN_SLInitialize slinit;
    LONG hr;

    g_com = CreateFileA("COM1", GENERIC_WRITE, 0, 0, 3, 0, 0);
    g_log = CreateFileA("C:\\SLINIT2.TXT", GENERIC_WRITE, FILE_SHARE_RW, 0, CREATE_ALWAYS, 0, 0);
    emit("=== SLInitialize API trace ===\r\n");

    c = LoadLibraryA(OSPP_DIR "OSPPC.DLL");
    e = LoadLibraryA(OSPP_DIR "OSPPCEXT.DLL");
    if(!e){ emit("osppcext load failed\r\n"); if(g_log)CloseHandle(g_log); ExitProcess(1); }
    (void)c;

    hook_iat((BYTE*)e);

    slinit = (PFN_SLInitialize)GetProcAddress(e, "SLInitialize");
    if(!slinit){ emit("no SLInitialize\r\n"); if(g_log)CloseHandle(g_log); ExitProcess(2); }

    emit("-- calling SLInitialize --\r\n");
    hr = slinit();
    { char line[64]; char* p=line; const char* s="SLInitialize returned ";
      while(*s)*p++=*s++; p=puthex(p,(DWORD)hr); *p++='\r';*p++='\n';*p=0; emit(line); }
    emit("=== done ===\r\n");

    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
