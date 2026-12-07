/*===========================================================================
  sppbase.c -- SPPBASE.EXE: one-shot, idempotent establishment of the Windows
  2000 service-account base that the Office Software Protection Platform (and any
  other NetworkService / LocalService service) needs, so that every subsequent
  test boots into a known-good state instead of re-running a fragile per-test
  bring-up sequence.

  WHY THIS EXISTS
  ---------------
  The project's account machinery already lives, fully implemented and tested, in
  ExAdvapi.dll. What was missing was a single, non-interactive command that runs
  the persistent parts of that machinery once and then EXITS (the existing
  ExSvcAcctd.exe performs the same registration but then blocks forever in the
  ObjectName watcher, which is wrong for an installer step). SPPBASE.EXE is that
  command: it performs only the operations whose effect PERSISTS in the registry /
  LSA policy, reports each result, and returns an exit code the installer batch
  can test.

  WHAT IT DOES (in order; each step is idempotent and language-neutral)
    1. ExRegisterServiceAccounts()        -- create the XP ProfileList footprint
       for S-1-5-19 (LocalService) and S-1-5-20 (NetworkService) and grant both
       the SeServiceLogonRight. Re-running it changes nothing.
    2. ExMountServiceAccountHives()        -- mount HKEY_USERS\S-1-5-19 and
       \S-1-5-20 from their on-disk hives, so per-service state that SPP keeps
       under HKU\S-1-5-20\Software\Microsoft\OfficeSoftwareProtectionPlatform is
       available to osppsvc when it runs as NetworkService.
    3. ExRewriteAccountServicesToDotForm() -- normalize any already-registered
       account service's ObjectName from "NT AUTHORITY\<acct>" to the ".\<acct>"
       local form the Windows 2000 SCM can start without the Net Logon
       dependency. (Returns the number of services rewritten.)

  All three are ExAdvapi exports, resolved at run time, so this program needs no
  import library beyond kernel32 and prints a clean diagnostic if ExAdvapi.dll is
  absent (deploy the ExWrapper shim first). No hardcoded system paths: every path
  the ExAdvapi functions use is derived from the running system (ProfileList,
  %SystemDrive%, the mounted hives), so this works on every localized W2K.

  Results go to COM1 and C:\SPPBASE.TXT. Exit code: 0 = all persistent steps OK;
  1 = ExAdvapi.dll missing; 2 = required export missing; 3 = a step failed.
  Freestanding, no CRT.
===========================================================================*/
#include "excore.h"

/* --- the handful of kernel32 primitives we need, imported directly ---------- */
__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE,LPCVOID,DWORD,PDWORD,LPVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE,LPCSTR);

#define GENERIC_WRITE 0x40000000UL
#define CREATE_ALWAYS 2UL
#define FILE_SHARE_RW 3UL
#define OPEN_EXISTING 3UL

/* The three persistent ExAdvapi entry points this installer step drives. */
typedef BOOL  (WINAPI *PFN_RegisterAccounts)(void);
typedef BOOL  (WINAPI *PFN_MountHives)(void);
typedef ULONG (WINAPI *PFN_RewriteNow)(void);

static HANDLE g_log, g_com;

static DWORD slen(const char* s){ DWORD n=0; while(s[n]) n++; return n; }
static void emit(const char* s){
    DWORD w;
    if (g_log) WriteFile(g_log, s, slen(s), &w, 0);
    if (g_com && g_com != (HANDLE)(LONG_PTR)-1) WriteFile(g_com, s, slen(s), &w, 0);
}
static char* putdec(char* p, DWORD v){
    char t[12]; int i=10; t[11]=0;
    if(!v){ *p++='0'; return p; }
    while(v && i>=0){ t[i--]="0123456789"[v%10]; v/=10; }
    while(t[++i]) *p++=t[i];
    return p;
}

void start(void)
{
    HMODULE exadvapi;
    PFN_RegisterAccounts registerAccounts;
    PFN_MountHives       mountHives;
    PFN_RewriteNow       rewriteNow;
    int failed = 0;
    char line[128], *p;

    g_log = CreateFileA("C:\\SPPBASE.TXT", GENERIC_WRITE, FILE_SHARE_RW, 0, CREATE_ALWAYS, 0, 0);
    if (g_log == (HANDLE)(LONG_PTR)-1) g_log = 0;
    g_com = CreateFileA("COM1", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);

    emit("=== SPPBASE: establish W2K service-account base (idempotent) ===\r\n");

    exadvapi = LoadLibraryW(L"ExAdvapi.dll");
    if (exadvapi == 0) {
        emit("  ERROR: ExAdvapi.dll not found -- deploy the ExWrapper shim first.\r\n");
        if (g_log) CloseHandle(g_log);
        ExitProcess(1);
    }

    registerAccounts = (PFN_RegisterAccounts)GetProcAddress(exadvapi, "ExRegisterServiceAccounts");
    mountHives       = (PFN_MountHives)      GetProcAddress(exadvapi, "ExMountServiceAccountHives");
    rewriteNow       = (PFN_RewriteNow)      GetProcAddress(exadvapi, "ExRewriteAccountServicesToDotForm");
    /* Only the account registration and the ObjectName rewrite are REQUIRED; the
       hive mount is an optional enhancement (per-service SPP state under HKU),
       and the accounts log on correctly without it (proven by svcprobe). So a
       build of ExAdvapi that does not export ExMountServiceAccountHives must not
       abort the whole base setup -- we skip just that step. */
    if (registerAccounts == 0 || rewriteNow == 0) {
        emit("  ERROR: ExAdvapi.dll is missing a REQUIRED service-account entry point.\r\n");
        if (g_log) CloseHandle(g_log);
        ExitProcess(2);
    }

    /* 1. ProfileList footprint + SeServiceLogonRight for S-1-5-19 / S-1-5-20. */
    if (registerAccounts())
        emit("  [1] ExRegisterServiceAccounts: OK (ProfileList + service-logon right)\r\n");
    else { emit("  [1] ExRegisterServiceAccounts: FAILED (run as Administrator)\r\n"); failed = 1; }

    /* 2. Mount HKU\S-1-5-19 and HKU\S-1-5-20 so per-service SPP state is visible.
          Optional: skipped (not an error) when this ExAdvapi build omits it. */
    if (mountHives == 0)
        emit("  [2] ExMountServiceAccountHives: not exported -- skipped (optional)\r\n");
    else if (mountHives())
        emit("  [2] ExMountServiceAccountHives: OK (HKU\\S-1-5-19 + S-1-5-20 mounted)\r\n");
    else { emit("  [2] ExMountServiceAccountHives: FAILED\r\n"); failed = 1; }

    /* 3. Normalize any account service's ObjectName to the ".\" local form. */
    {
        ULONG n = rewriteNow();
        p = line; { const char* s = "  [3] ExRewriteAccountServicesToDotForm: OK ("; while(*s)*p++=*s++; }
        p = putdec(p, n); { const char* s = " service(s) normalized)\r\n"; while(*s)*p++=*s++; } *p=0;
        emit(line);
    }

    emit(failed ? "=== SPPBASE: COMPLETED WITH ERRORS ===\r\n"
               : "=== SPPBASE: base established OK ===\r\n");
    if (g_log) CloseHandle(g_log);
    if (g_com && g_com != (HANDLE)(LONG_PTR)-1) CloseHandle(g_com);
    ExitProcess(failed ? 3 : 0);
}
