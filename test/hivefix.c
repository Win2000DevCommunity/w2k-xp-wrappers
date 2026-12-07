/*===========================================================================
  hivefix.c -- validate that mounting a registry hive at HKEY_USERS\S-1-5-20
  lets osppcext!SLInitialize succeed on Windows 2000.

  SLInitialize creates the NetworkService per-user OSPP policy under
  HKEY_USERS\S-1-5-20; Windows 2000 rejects any create under HKEY_USERS unless
  that top-level key is a mounted hive (confirmed by hkutest), and the
  NetworkService hive is not mounted on Windows 2000 as it is on XP. This test
  reproduces the XP arrangement:

    1. enable SeBackupPrivilege + SeRestorePrivilege (held by Administrators)
    2. create a fresh, valid, empty hive file with RegSaveKey
    3. RegLoadKey it onto HKEY_USERS\S-1-5-20
    4. call osppcext!SLInitialize and report the HRESULT

  Success here (SLInitialize no longer 0x80070057) confirms the fix that
  ExSvcAcctd will perform for real: mount the NetworkService hive before setup's
  CAInitSPPTokenStore runs. Reports to COM1 and C:\HIVEFIX.TXT. No CRT.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(VOID);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(const WCHAR*);
__declspec(dllimport) BOOL    WINAPI FlushFileBuffers(HANDLE);
typedef BOOL (WINAPI *PFN_CopyFileW)(const WCHAR*,const WCHAR*,BOOL);

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL
#define HKEY_LOCAL_MACHINE ((DWORD)0x80000002UL)
#define HKEY_USERS         ((DWORD)0x80000003UL)
#define KEY_ALL_ACCESS 0x000f003fUL
#define TOKEN_ADJUST_PRIVILEGES 0x20UL
#define TOKEN_QUERY 0x8UL
#define SE_PRIVILEGE_ENABLED 0x2UL

typedef struct { DWORD lo; LONG hi; } LUID_;
typedef struct { DWORD cnt; LUID_ luid; DWORD attr; } TP_;

typedef LONG (WINAPI *PFN_RegCreateKeyExW)(DWORD,const WCHAR*,DWORD,WCHAR*,DWORD,DWORD,PVOID,PVOID*,PVOID);
typedef LONG (WINAPI *PFN_RegSaveKeyW)(PVOID,const WCHAR*,PVOID);
typedef LONG (WINAPI *PFN_RegLoadKeyW)(DWORD,const WCHAR*,const WCHAR*);
typedef LONG (WINAPI *PFN_RegCloseKey)(PVOID);
typedef BOOL (WINAPI *PFN_OpenProcessToken)(HANDLE,DWORD,HANDLE*);
typedef BOOL (WINAPI *PFN_LookupPrivilegeValueW)(const WCHAR*,const WCHAR*,LUID_*);
typedef BOOL (WINAPI *PFN_AdjustTokenPrivileges)(HANDLE,BOOL,TP_*,DWORD,PVOID,PVOID);
typedef LONG (WINAPI *PFN_SLInitialize)(void);

static HANDLE g_log, g_com;
static DWORD slen(const char*s){DWORD n=0;while(s[n])n++;return n;}
static void emit(const char*s){DWORD w;if(g_log){WriteFile(g_log,s,slen(s),&w,0);FlushFileBuffers(g_log);}if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)WriteFile(g_com,s,slen(s),&w,0);}
static char* putdec(char*p,DWORD v){char t[12];int i=10;t[11]=0;if(!v){*p++='0';return p;}while(v&&i>=0){t[i--]="0123456789"[v%10];v/=10;}while(t[++i])*p++=t[i];return p;}
static char* puthex(char*p,DWORD v){int i;*p++='0';*p++='x';for(i=28;i>=0;i-=4)*p++="0123456789abcdef"[(v>>i)&0xf];return p;}
static void rep(const char* label, DWORD v, int hex){
    char line[120]; char* p=line; const char* c=label; while(*c)*p++=*c++;
    { const char* s=" => "; while(*s)*p++=*s++; }
    p = hex ? puthex(p,v) : putdec(p,v);
    *p++='\r';*p++='\n';*p=0; emit(line);
}

static PFN_OpenProcessToken pOpenTok;
static PFN_LookupPrivilegeValueW pLookup;
static PFN_AdjustTokenPrivileges pAdjust;

static void enablePriv(const WCHAR* name){
    HANDLE tok=0; TP_ tp; LUID_ luid;
    if(!pOpenTok(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY, &tok)) { rep("  OpenProcessToken gle", GetLastError(),0); return; }
    if(!pLookup(0, name, &luid)) { rep("  LookupPrivilegeValue gle", GetLastError(),0); return; }
    tp.cnt=1; tp.luid=luid; tp.attr=SE_PRIVILEGE_ENABLED;
    pAdjust(tok, 0, &tp, 0, 0, 0);
    rep("  AdjustTokenPrivileges gle(0=ok)", GetLastError(),0);
}

void start(void)
{
    HMODULE adv, e;
    PFN_RegCreateKeyExW pCreate; PFN_RegSaveKeyW pSave; PFN_RegLoadKeyW pLoad; PFN_RegCloseKey pClose;
    PFN_SLInitialize slinit;
    PVOID tmp=0, hk=0; LONG r;
    static const WCHAR seBackup[]  = {'S','e','B','a','c','k','u','p','P','r','i','v','i','l','e','g','e',0};
    static const WCHAR seRestore[] = {'S','e','R','e','s','t','o','r','e','P','r','i','v','i','l','e','g','e',0};
    static const WCHAR hiveFile[]  = {'C',':','\\','N','S','H','I','V','E','.','D','A','T',0};
    /* Temp key must be under an existing hive (e.g. SOFTWARE): Windows 2000
       rejects creating a new key at the HKLM root itself, just as under HKU. */
    static const WCHAR tmpKey[]    = {'S','O','F','T','W','A','R','E','\\','E','x','N','s','H','i','v','e','T','m','p',0};
    static const WCHAR nsSid[]     = {'S','-','1','-','5','-','2','0',0};
    static const WCHAR payload[]   = {'S','-','1','-','5','-','2','0','\\','S','O','F','T','W','A','R','E','\\',
        'M','i','c','r','o','s','o','f','t','\\','O','f','f','i','c','e','S','o','f','t','w','a','r','e',
        'P','r','o','t','e','c','t','i','o','n','P','l','a','t','f','o','r','m','\\','P','o','l','i','c',
        'i','e','s','\\','P','a','y','l','o','a','d','O','v','e','r','r','i','d','e','\\',0};

    g_com = CreateFileA("COM1", GENERIC_WRITE, 0, 0, 3, 0, 0);
    g_log = CreateFileA("C:\\HIVEFIX.TXT", GENERIC_WRITE, FILE_SHARE_RW, 0, CREATE_ALWAYS, 0, 0);
    emit("=== hive-mount fix validation ===\r\n");

    adv = LoadLibraryA("advapi32.dll");
    pOpenTok=(PFN_OpenProcessToken)GetProcAddress(adv,"OpenProcessToken");
    pLookup =(PFN_LookupPrivilegeValueW)GetProcAddress(adv,"LookupPrivilegeValueW");
    pAdjust =(PFN_AdjustTokenPrivileges)GetProcAddress(adv,"AdjustTokenPrivileges");
    pCreate =(PFN_RegCreateKeyExW)GetProcAddress(adv,"RegCreateKeyExW");
    pSave   =(PFN_RegSaveKeyW)GetProcAddress(adv,"RegSaveKeyW");
    pLoad   =(PFN_RegLoadKeyW)GetProcAddress(adv,"RegLoadKeyW");
    pClose  =(PFN_RegCloseKey)GetProcAddress(adv,"RegCloseKey");

    emit("enable SeBackupPrivilege:\r\n");  enablePriv(seBackup);
    emit("enable SeRestorePrivilege:\r\n"); enablePriv(seRestore);

    /* Seed the hive from the Default User profile template (as a real new
       profile is), rather than an empty hive -- osppcext and its dependencies
       expect the standard per-user structure. */
    DeleteFileW(hiveFile);
    { PFN_CopyFileW pCopy = (PFN_CopyFileW)GetProcAddress(LoadLibraryA("kernel32.dll"),"CopyFileW");
      BOOL cp = pCopy ? pCopy(L"C:\\Documents and Settings\\Default User\\NTUSER.DAT", hiveFile, 0) : 0;
      rep("CopyFile DefaultUser->NSHIVE (1=ok)", (DWORD)cp, 0); }
    (void)pCreate; (void)pSave; (void)tmp; (void)tmpKey;

    /* mount at HKU\S-1-5-20 */
    r=pLoad(HKEY_USERS, nsSid, hiveFile);
    rep("RegLoadKey HKU\\S-1-5-20", (DWORD)r,0);

    (void)payload; (void)hk;   /* payload key is now left for SLInitialize to create */

    /* end-to-end: SLInitialize (hive mounted, nothing pre-created) */
    emit("loading osppc...\r\n");
    LoadLibraryA("C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL");
    emit("loading osppcext...\r\n");
    e = LoadLibraryA("C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPCEXT.DLL");
    rep("osppcext handle", (DWORD)(ULONG_PTR)e, 1);
    slinit = e ? (PFN_SLInitialize)GetProcAddress(e,"SLInitialize") : 0;
    emit("-- calling SLInitialize (hive mounted) --\r\n");
    if(slinit){ r=slinit(); rep("SLInitialize() HRESULT", (DWORD)r,1); }
    else emit("SLInitialize unavailable\r\n");

    /* Next OSPP step the install performs: open the token store (osppc!SLOpen),
       which CAInstallSppPlugin does and which fails 0xC000000D in the install. */
    {
        typedef LONG (WINAPI *PFN_SLOpen)(PVOID*);
        HMODULE oc = LoadLibraryA("C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL");
        PFN_SLOpen slopen = oc ? (PFN_SLOpen)GetProcAddress(oc,"SLOpen") : 0;
        PVOID h = 0;
        emit("-- calling SLOpen --\r\n");
        if(slopen){ LONG r2 = slopen(&h); rep("SLOpen() status", (DWORD)r2, 1); rep("  store handle", (DWORD)(ULONG_PTR)h, 1); }
        else emit("SLOpen unavailable\r\n");
    }

    emit("=== done ===\r\n");
    if(g_log)CloseHandle(g_log);
    if(g_com&&g_com!=(HANDLE)(LONG_PTR)-1)CloseHandle(g_com);
    ExitProcess(0);
}
