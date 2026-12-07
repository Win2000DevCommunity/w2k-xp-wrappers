/*============================================================================
 * exsvcacctd.c -- ExSvcAcctd.exe: prepare Windows 2000 for XP-style service
 *                 accounts and keep account-service ObjectNames in the form the
 *                 Service Control Manager can start.
 *
 * Run this (as Administrator) before installing software that registers a
 * service under NetworkService / LocalService -- for example Office 2010, whose
 * Software Protection Platform service (osppsvc) is registered as
 * "NT AUTHORITY\NetworkService". It performs two steps, both of which are
 * implemented and independently tested in ExAdvapi:
 *
 *   1. ExRegisterServiceAccounts() -- make LocalService (S-1-5-19) and
 *      NetworkService (S-1-5-20) present exactly as on Windows XP (the
 *      ProfileList footprint and profile directories) and grant them
 *      SeServiceLogonRight, so the SCM will start services under them.
 *
 *   2. ExWatchServiceAccountNames() -- watch the service database and rewrite
 *      any account-service ObjectName from the full "NT AUTHORITY\<account>"
 *      form (which makes the W2K SCM inject an implicit, unstartable Net Logon
 *      dependency) into the ".\<account>" local form the SCM starts directly.
 *      Because an installer registers its service and then starts it moments
 *      later, this keeps running and converts the ObjectName before the start.
 *
 * This defeats the SCM's Net Logon injection by registration alone -- it touches
 * neither services.exe nor the Net Logon service, and never maps the account to
 * LocalSystem. The actual token is minted by the augmented MSV1_0 package.
 *
 * All the logic lives in ExAdvapi, resolved at run time with GetProcAddress, so
 * this program is only a thin launcher: it needs no import library and prints a
 * clean diagnostic if ExAdvapi.dll is absent. It runs until closed.
 *============================================================================*/
#include "excore.h"   /* base Win32 types only; no ExCore runtime dependency */

typedef PVOID EXA_HMODULE;

__declspec(dllimport) EXA_HMODULE WINAPI LoadLibraryW(const WCHAR *name);
__declspec(dllimport) FARPROC     WINAPI GetProcAddress(EXA_HMODULE mod, const char *proc);
__declspec(dllimport) HANDLE      WINAPI GetStdHandle(DWORD which);
__declspec(dllimport) BOOL        WINAPI WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *wrote, void *ov);
__declspec(dllimport) VOID        WINAPI ExitProcess(UINT code);

#define EXA_STD_OUTPUT_HANDLE  ((DWORD)-11)

/* The two ExAdvapi entry points this launcher drives. */
typedef BOOL  (WINAPI *PFN_RegisterAccounts)(void);
typedef ULONG (WINAPI *PFN_RewriteNow)(void);
typedef VOID  (WINAPI *PFN_WatchNames)(void);

/* Minimal stdout print (no CRT): write a NUL-terminated ASCII string. */
static void Print(const char *s)
{
    HANDLE out = GetStdHandle(EXA_STD_OUTPUT_HANDLE);
    ULONG  n = 0, wrote = 0;
    while (s[n] != '\0') n++;
    if (out != NULL) WriteFile(out, s, n, &wrote, NULL);
}

void start(void)
{
    EXA_HMODULE exadvapi;
    PFN_RegisterAccounts registerAccounts;
    PFN_WatchNames       watchNames;

    Print("ExSvcAcctd: preparing Windows 2000 service accounts "
          "(LocalService / NetworkService)...\r\n");

    exadvapi = LoadLibraryW(L"ExAdvapi.dll");
    if (exadvapi == NULL) {
        Print("  ERROR: ExAdvapi.dll not found -- deploy the ExWrapper shim first.\r\n");
        ExitProcess(1);
    }

    registerAccounts = (PFN_RegisterAccounts)GetProcAddress(exadvapi, "ExRegisterServiceAccounts");
    watchNames       = (PFN_WatchNames)      GetProcAddress(exadvapi, "ExWatchServiceAccountNames");
    if (registerAccounts == NULL || watchNames == NULL) {
        Print("  ERROR: ExAdvapi.dll is missing the service-account entry points.\r\n");
        ExitProcess(2);
    }

    if (registerAccounts())
        Print("  accounts registered and granted the service-logon right.\r\n");
    else
        Print("  WARNING: account registration/grant incomplete "
              "(run as Administrator).\r\n");

    Print("  watching the service database; account-service ObjectNames will be\r\n"
          "  normalized to the '.\\' local form as they are installed.\r\n"
          "  Leave this running during setup; close the window when setup is done.\r\n");

    watchNames();          /* runs until the service database can no longer be watched */

    Print("ExSvcAcctd: the watcher stopped.\r\n");
    ExitProcess(0);
}
