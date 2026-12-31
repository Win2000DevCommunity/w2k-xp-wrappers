/*===========================================================================
  packageversionaction.c -- the DLL custom actions of the packages PKGVER.EXE
                            installs (test/packageversiontest.c).

  A DLL in a package runs in a custom action server ("msiexec.exe -Embedding"),
  a process Windows Installer's service starts for the installation. Each of
  these actions writes down the Windows version it sees there, like the
  program does as an EXE custom action:
      HKLM\SOFTWARE\ExWrapper Package Version Test\<package>
          <action> = "major.minor.build.servicepack"
  An immediate action and a deferred one run with the user's rights, the third
  as the system. The other three are immediate ones that also write down what
  the package was told, as <action>Told = VersionNT and <action>Seen: among the
  dialogs, when the product is removed, and when the installation goes on after
  a restart.
===========================================================================*/
#include "excore.h"
#include "packageversionreport.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);

typedef UINT (WINAPI *PFN_MsiGetPropertyW)(DWORD installation, LPCWSTR name, LPWSTR value, DWORD *characters);

static UINT ReportToldAndSeen(DWORD installation, LPCWSTR package, LPCWSTR toldName, LPCWSTR seenName)
{
    WCHAR text[REPORT_TEXT_CHARS];
    DWORD length = REPORT_TEXT_CHARS;
    PFN_MsiGetPropertyW getProperty = (PFN_MsiGetPropertyW)GetProcAddress(GetModuleHandleW(L"msi.dll"), "MsiGetPropertyW");

    if (getProperty == NULL || getProperty(installation, L"VersionNT", text, &length) != 0) text[0] = 0;
    ReportText(package, toldName, text);
    return ReportSeenVersion(package, seenName);
}

#define ACTIONS_OF(Package) \
    UINT WINAPI Package##DllImmediate(DWORD installation) { (void)installation; return ReportSeenVersion(L"" #Package, L"DllImmediate"); } \
    UINT WINAPI Package##DllDeferred(DWORD installation)  { (void)installation; return ReportSeenVersion(L"" #Package, L"DllDeferred"); } \
    UINT WINAPI Package##DllSystem(DWORD installation)    { (void)installation; return ReportSeenVersion(L"" #Package, L"DllSystem"); } \
    UINT WINAPI Package##Dialogs(DWORD installation)      { return ReportToldAndSeen(installation, L"" #Package, L"DialogsTold", L"DialogsSeen"); } \
    UINT WINAPI Package##Removal(DWORD installation)      { return ReportToldAndSeen(installation, L"" #Package, L"RemovalTold", L"RemovalSeen"); } \
    UINT WINAPI Package##AfterRestart(DWORD installation) { return ReportToldAndSeen(installation, L"" #Package, L"AfterRestartTold", L"AfterRestartSeen"); }

ACTIONS_OF(Xp)
ACTIONS_OF(Any)
ACTIONS_OF(New)
ACTIONS_OF(Restart)
ACTIONS_OF(Seven)

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
