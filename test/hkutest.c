/*===========================================================================
  hkutest.c -- characterise why osppcext!SLInitialize's RegCreateKeyExW under
  HKEY_USERS\S-1-5-20 fails with 87 (ERROR_INVALID_PARAMETER) on Windows 2000.

  SLInitialize stores the NetworkService per-user OSPP policy by creating
      HKEY_USERS\S-1-5-20\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform\...
  On Windows XP the NetworkService hive (S-1-5-20) is mounted under HKEY_USERS at
  boot; on Windows 2000 it is not, and the account itself is XP-era. These probes
  determine what Windows 2000's HKEY_USERS actually permits, so the right fix can
  be chosen (create a plain key vs. load a hive):

    A  create the exact failing path                 (reproduce the 87)
    B  create a plain, non-SID key directly under HKU (does HKU accept new keys?)
    C  create a nested non-SID path under HKU
    D  create just "S-1-5-20" under HKU               (SID-named top-level key)
    E  open  HKU\S-1-5-20                             (does the hive already exist?)

  Reports each result to COM1 and C:\HKUTEST.TXT. Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL
#define HKEY_USERS ((DWORD)0x80000003UL)
#define KEY_ALL_ACCESS 0x000f003fUL

typedef LONG (WINAPI *PFN_RegCreateKeyExW)(DWORD,const WCHAR*,DWORD,WCHAR*,DWORD,DWORD,PVOID,PVOID*,PVOID);
typedef LONG (WINAPI *PFN_RegOpenKeyExW)(DWORD,const WCHAR*,DWORD,DWORD,PVOID*);
typedef LONG (WINAPI *PFN_RegCloseKey)(PVOID);

static HANDLE g_log, g_com;
static PFN_RegCreateKeyExW pRegCreate;
static PFN_RegOpenKeyExW   pRegOpen;
static PFN_RegCloseKey     pRegClose;

static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){DWORD w;if(g_log)WriteFile(g_log,s,slen(s),&w,0);if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);}
static char* putdec(char*p,DWORD v){char t[12];int i=10;t[11]=0;if(!v){*p++='0';return p;}while(v&&i>=0){t[i--]="0123456789"[v%10];v/=10;}while(t[++i])*p++=t[i];return p;}

static void report(const char* label, LONG r){
    char line[160]; char* p=line; const char* c=label;
    while(*c)*p++=*c++;
    { const char* s=" => "; while(*s)*p++=*s++; }
    p=putdec(p,(DWORD)r);
    if(r==0){ const char* s=" (OK)"; while(*s)*p++=*s++; }
    else if(r==87){ const char* s=" (ERROR_INVALID_PARAMETER)"; while(*s)*p++=*s++; }
    *p++='\r';*p++='\n';*p=0; emit(line);
}

static void tryCreate(const char* label, const WCHAR* sub){
    PVOID hk=0; LONG r=pRegCreate(HKEY_USERS, sub, 0, 0, 0, KEY_ALL_ACCESS, 0, &hk, 0);
    report(label, r);
    if(r==0 && hk) pRegClose(hk);
}

void start(void)
{
    HMODULE adv;
    PVOID hk;
    LONG r;

    g_com = CreateFileA("COM1", GENERIC_WRITE, 0, 0, 3, 0, 0);
    g_log = CreateFileA("C:\\HKUTEST.TXT", GENERIC_WRITE, FILE_SHARE_RW, 0, CREATE_ALWAYS, 0, 0);
    emit("=== HKEY_USERS probe on Windows 2000 ===\r\n");

    adv = LoadLibraryA("advapi32.dll");
    pRegCreate = (PFN_RegCreateKeyExW)GetProcAddress(adv, "RegCreateKeyExW");
    pRegOpen   = (PFN_RegOpenKeyExW)  GetProcAddress(adv, "RegOpenKeyExW");
    pRegClose  = (PFN_RegCloseKey)    GetProcAddress(adv, "RegCloseKey");
    if(!pRegCreate||!pRegOpen||!pRegClose){ emit("reg APIs missing\r\n"); if(g_log)CloseHandle(g_log); ExitProcess(1); }

    /* A: the exact failing path */
    tryCreate("A create S-1-5-20\\SOFTWARE\\...\\PayloadOverride\\",
        L"S-1-5-20\\SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Policies\\PayloadOverride\\");
    /* B: plain non-SID top-level key */
    tryCreate("B create ExWrapperProbe", L"ExWrapperProbe");
    /* C: nested non-SID path */
    tryCreate("C create ExWrapperProbe\\a\\b\\c", L"ExWrapperProbe\\a\\b\\c");
    /* D: SID-named top-level key alone */
    tryCreate("D create S-1-5-20", L"S-1-5-20");
    /* E: open existing HKU\S-1-5-20 */
    hk=0; r=pRegOpen(HKEY_USERS, L"S-1-5-20", 0, KEY_ALL_ACCESS, &hk);
    report("E open S-1-5-20", r);
    if(r==0 && hk) pRegClose(hk);
    /* post-D retry A: if D created S-1-5-20, does the deep create now work? */
    tryCreate("F retry A after D", L"S-1-5-20\\SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Policies\\PayloadOverride\\");

    emit("=== done ===\r\n");
    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
