/*===========================================================================
  svctok.c -- report the token identity of a running process by image name.

  After the Office 2010 install registers osppsvc as NT AUTHORITY\NetworkService
  (rewritten by ExSvcAcctd to the ".\NetworkService" local form) and the service
  is started, this confirms the running osppsvc.exe process is genuinely logged
  on as NetworkService (S-1-5-20) -- not LocalSystem and not a mapped stand-in.

  It snapshots the process list (ToolHelp32, present on Windows 2000), finds the
  named image, opens its token, reads the TokenUser SID and prints it in the
  S-R-I-S... string form. Results go to COM1 and C:\SVCTOK.TXT. Freestanding, no
  CRT; kernel32 ToolHelp via import, advapi32 token calls via GetProcAddress.

  Usage:  svctok.exe [image.exe]      (defaults to OSPPSVC.EXE)
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(VOID);
__declspec(dllimport) HANDLE  WINAPI CreateToolhelp32Snapshot(DWORD,DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenProcess(DWORD,BOOL,DWORD);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(VOID);

#define GENERIC_WRITE          0x40000000UL
#define CREATE_ALWAYS          2UL
#define OPEN_EXISTING          3UL
#define FILE_SHARE_RW          3UL
#define TH32CS_SNAPPROCESS     0x00000002UL
#define PROCESS_QUERY_INFORMATION 0x0400UL
#define TOKEN_QUERY            0x0008UL
#define TOKEN_ADJUST_PRIVILEGES 0x0020UL
#define SE_PRIVILEGE_ENABLED   0x00000002UL
#define TokenUser              1

/* LUID / TOKEN_PRIVILEGES (winnt.h), the one-privilege form this tool needs. */
typedef struct { DWORD LowPart; LONG HighPart; } EXTOK_LUID;
typedef struct { DWORD PrivilegeCount; EXTOK_LUID Luid; DWORD Attributes; } EXTOK_TOKEN_PRIVILEGES1;

/* PROCESSENTRY32 (tlhelp32.h), ANSI; szExeFile is MAX_PATH=260. */
typedef struct {
    DWORD dwSize, cntUsage, th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID, cntThreads, th32ParentProcessID;
    LONG  pcPriClassBase;
    DWORD dwFlags;
    char  szExeFile[260];
} PROCESSENTRY32A;

typedef BOOL (WINAPI *PFN_Process32First)(HANDLE, PROCESSENTRY32A*);
typedef BOOL (WINAPI *PFN_Process32Next)(HANDLE, PROCESSENTRY32A*);
typedef BOOL (WINAPI *PFN_OpenProcessToken)(HANDLE, DWORD, HANDLE*);
typedef BOOL (WINAPI *PFN_GetTokenInformation)(HANDLE, int, PVOID, DWORD, DWORD*);
typedef BOOL (WINAPI *PFN_LookupPrivilegeValueW)(const WCHAR*, const WCHAR*, EXTOK_LUID*);
typedef BOOL (WINAPI *PFN_AdjustTokenPrivileges)(HANDLE, BOOL, EXTOK_TOKEN_PRIVILEGES1*, DWORD, PVOID, PDWORD);

/* Enable SeDebugPrivilege on this process so OpenProcess can open a process
   running under a different account (osppsvc runs as NetworkService; without the
   debug privilege an administrator still gets ERROR_ACCESS_DENIED on it). Best
   effort: the caller proceeds regardless, so a failure here simply means the
   later OpenProcess reports the access error itself. */
static void ExTokEnableDebugPrivilege(HMODULE advapi)
{
    PFN_OpenProcessToken      pOpenTok = (PFN_OpenProcessToken)GetProcAddress(advapi, "OpenProcessToken");
    PFN_LookupPrivilegeValueW pLookup  = (PFN_LookupPrivilegeValueW)GetProcAddress(advapi, "LookupPrivilegeValueW");
    PFN_AdjustTokenPrivileges pAdjust  = (PFN_AdjustTokenPrivileges)GetProcAddress(advapi, "AdjustTokenPrivileges");
    static const WCHAR kSeDebug[] = { 'S','e','D','e','b','u','g','P','r','i','v','i','l','e','g','e', 0 };
    HANDLE selfTok;
    EXTOK_TOKEN_PRIVILEGES1 tp;

    if (!pOpenTok || !pLookup || !pAdjust)
        return;
    if (!pOpenTok(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &selfTok))
        return;
    tp.PrivilegeCount = 1;
    tp.Attributes     = SE_PRIVILEGE_ENABLED;
    if (pLookup(NULL, kSeDebug, &tp.Luid))
        pAdjust(selfTok, 0, &tp, (DWORD)sizeof(tp), NULL, NULL);
    CloseHandle(selfTok);
}

static HANDLE g_log, g_com;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){DWORD w;if(g_log)WriteFile(g_log,s,slen(s),&w,0);if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);}
static char* putnum(char*p, DWORD v){
    char t[12]; int i=10; t[11]=0;
    if(!v){*p++='0';return p;}
    while(v&&i>=0){t[i--]="0123456789"[v%10];v/=10;}
    while(t[++i]) *p++=t[i];
    return p;
}

/* case-insensitive ASCII compare of a PROCESSENTRY name to the target */
static int ieq(const char*a,const char*b){
    while(*a&&*b){
        char ca=*a,cb=*b;
        if(ca>='A'&&ca<='Z')ca+=32; if(cb>='A'&&cb<='Z')cb+=32;
        if(ca!=cb)return 0; a++;b++;
    }
    return *a==*b;
}

/* Format a binary SID as the canonical "S-R-I-S1-S2-..." string (as
   ConvertSidToStringSid does). Byte layout: Revision(1), SubAuthorityCount(1),
   IdentifierAuthority(6, BIG-endian), then SubAuthorityCount SubAuthorities
   (4 bytes each, little-endian).

   The identifier authority is a 48-bit big-endian value in sid[2..7]. For every
   SID that matters here (NT Authority = {0,0,0,0,0,5} -> 5, World = 1, etc.) the
   top two bytes (sid[2],sid[3]) are zero and the value lives in the low four
   bytes sid[4..7]; e.g. NetworkService puts the 5 in sid[7]. Windows renders the
   authority in decimal when it fits in 32 bits and in 0x-hex otherwise, so do the
   same: use the low 32 bits (sid[4..7], big-endian) for the common case and fall
   back to a full 12-digit hex form only if the high two bytes are set. (The old
   code built the value from sid[2..5] and dropped sid[6..7], which printed the
   NT authority as 0 -- hence the bogus "S-1-0-20".) */
static char* putHex12(char*p, const BYTE*auth6){
    ULONG i; *p++='0'; *p++='x';
    for(i=0;i<6;i++){ BYTE b=auth6[i]; *p++="0123456789abcdef"[(b>>4)&0xf]; *p++="0123456789abcdef"[b&0xf]; }
    return p;
}
static void formatSid(const BYTE*sid, char*buf){
    char*p=buf; BYTE rev=sid[0], cnt=sid[1]; ULONG i;
    *p++='S';*p++='-'; p=putnum(p,rev); *p++='-';
    if (sid[2]==0 && sid[3]==0) {
        /* authority fits in 32 bits: low four of the six big-endian bytes */
        ULONG auth = ((ULONG)sid[4]<<24)|((ULONG)sid[5]<<16)|((ULONG)sid[6]<<8)|sid[7];
        p=putnum(p,auth);
    } else {
        p=putHex12(p, sid+2);   /* rare: non-zero high bytes -> 0x hex form */
    }
    for(i=0;i<cnt;i++){
        ULONG sub = *(const ULONG*)(sid+8+i*4);
        *p++='-'; p=putnum(p,sub);
    }
    *p=0;
}

void start(void)
{
    HMODULE k32, advapi;
    PFN_Process32First  pFirst;
    PFN_Process32Next   pNext;
    PFN_OpenProcessToken pOpenTok;
    PFN_GetTokenInformation pGetTok;
    HANDLE snap, proc, tok;
    PROCESSENTRY32A pe;
    BYTE tubuf[256]; DWORD ret=0;
    char line[320], *p;
    DWORD found=0, targetPid=0;
    /* default target image */
    const char *target = "OSPPSVC.EXE";
    /* allow an override from the (wide) command line, matched loosely below */

    g_log = CreateFileA("C:\\SVCTOK.TXT", GENERIC_WRITE, FILE_SHARE_RW, NULL, CREATE_ALWAYS, 0, NULL);
    if (g_log==(HANDLE)(LONG_PTR)-1) g_log=NULL;
    g_com = CreateFileA("COM1", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    emit("svctok: locating process ");
    emit(target); emit("\r\n");

    k32 = LoadLibraryA("kernel32.dll");
    advapi = LoadLibraryA("advapi32.dll");
    pFirst = (PFN_Process32First)GetProcAddress(k32, "Process32First");
    pNext  = (PFN_Process32Next)GetProcAddress(k32, "Process32Next");
    pOpenTok = (PFN_OpenProcessToken)GetProcAddress(advapi, "OpenProcessToken");
    pGetTok  = (PFN_GetTokenInformation)GetProcAddress(advapi, "GetTokenInformation");
    if (!pFirst || !pNext || !pOpenTok || !pGetTok){ emit("  missing ToolHelp/token APIs\r\n"); ExitProcess(2); }

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap==(HANDLE)(LONG_PTR)-1){ emit("  snapshot FAILED GLE="); p=putnum(line,GetLastError()); *p=0; emit(line); emit("\r\n"); ExitProcess(3); }

    pe.dwSize = sizeof(pe);
    if (pFirst(snap, &pe)) {
        do {
            if (ieq(pe.szExeFile, target)) {
                found = 1; targetPid = pe.th32ProcessID;
            }
        } while (!found && pNext(snap, &pe));
    }
    CloseHandle(snap);

    if (!found){ emit("  process not running (osppsvc is demand-start; start it first)\r\n"); ExitProcess(1); }

    p = line; { const char*s="  PID="; while(*s)*p++=*s++; } p = putnum(p, targetPid); *p=0; emit(line); emit("\r\n");

    /* osppsvc runs as NetworkService; an administrator needs SeDebugPrivilege to
       open a process of another account. Enable it before OpenProcess. */
    ExTokEnableDebugPrivilege(advapi);

    proc = OpenProcess(PROCESS_QUERY_INFORMATION, 0, targetPid);
    if (!proc){ emit("  OpenProcess FAILED GLE="); p=putnum(line,GetLastError());*p=0;emit(line);emit("\r\n"); ExitProcess(4); }
    if (!pOpenTok(proc, TOKEN_QUERY, &tok)){ emit("  OpenProcessToken FAILED GLE="); p=putnum(line,GetLastError());*p=0;emit(line);emit("\r\n"); CloseHandle(proc); ExitProcess(5); }
    if (!pGetTok(tok, TokenUser, tubuf, sizeof(tubuf), &ret)){ emit("  GetTokenInformation FAILED GLE="); p=putnum(line,GetLastError());*p=0;emit(line);emit("\r\n"); ExitProcess(6); }

    /* TOKEN_USER { SID_AND_ATTRIBUTES User { PSID Sid; DWORD Attributes; } }
       Sid is a pointer into tubuf. */
    {
        const BYTE *sid = *(const BYTE* const*)tubuf;   /* User.Sid */
        char sidstr[128];
        formatSid(sid, sidstr);
        emit("  token user SID = "); emit(sidstr); emit("\r\n");
        /* S-1-5-20 = NetworkService */
        if (sid[1]>=1 && *(const ULONG*)(sid+8)==20 && sid[7]==5)
            emit("  => NetworkService (S-1-5-20) CONFIRMED\r\n");
        else if (sid[1]>=1 && *(const ULONG*)(sid+8)==18)
            emit("  => LocalSystem (S-1-5-18) -- NOT NetworkService\r\n");
        else
            emit("  => other identity (see SID above)\r\n");
    }
    emit("svctok: done\r\n");
    ExitProcess(0);
}
