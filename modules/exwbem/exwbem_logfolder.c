/*===========================================================================
  exwbem_logfolder.c -- the folder of WMI's logs, in the registry as Windows XP's WMI
                        leaves it there.

  WHY
  ---
  The value "Logging Directory" names it. The setup of both systems enters a text that may
  have variables in it (REG_EXPAND_SZ), without a backslash at its end:
  "%SystemRoot%\system32\WBEM\Logs". Windows XP's wmic.exe reads it before it does anything
  else. It takes plain text only (REG_SZ), and puts the name of its own log right behind it.
  On a Windows 2000 where nobody had ever changed one of WMI's settings it ended with
  "Unknown WMIC Exception.", whatever it was asked.

  WHAT WINDOWS XP DOES (wbemcomn.dll 5.1.2600.5512, read with its symbols)
  -------------------------------------------------------------------------
  __Trace::ReadLogDirectory runs whenever WMI's library is loaded, in the service first of
  all. A folder without a backslash at its end gets one and is written back, as plain text
  with the variables replaced. Where no folder is entered, or one that is too long, it is
  "WBEM\Logs\" in the system folder, and that is written.

  HOW IT IS DONE HERE
  -------------------
  The same, whenever the service makes its event system, which it does at its start. One
  difference: a folder that has its backslash and is not plain text becomes plain text, too.
  (Windows XP leaves it, and its wmic.exe does not work.) Windows 2000's library takes both:
  it adds the backslash itself where there is none. The uninstaller puts back what Windows
  2000's setup has entered (exwrapsetup.c, RestoreLogFolderSetting).
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR buffer, UINT size);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR text);

static const WCHAR kWmiSettings[] =         L"SOFTWARE\\Microsoft\\WBEM\\CIMOM";
static const WCHAR kLogFolderValue[] =      L"Logging Directory";
static const WCHAR kUsualFolder[] =         L"\\WBEM\\Logs\\";              /* in the system folder */

static BOOL HasBackslash(LPCWSTR folder) { return folder[lstrlenW(folder) - 1] == '\\'; }

static BOOL IsPlainText(HKEY key, LPCWSTR valueName)
{
    DWORD type = 0;
    return RegQueryValueExW(key, valueName, NULL, &type, NULL, NULL) == 0 && type == REG_SZ_;
}

/* `folder` gets the backslash it may lack; FALSE when that is too long for a path (MAX_PATH
   counts the NUL at its end). */
static BOOL AddBackslash(LPWSTR folder)
{
    INT length = lstrlenW(folder);
    BOOL isMissing = !HasBackslash(folder);
    if (length + isMissing >= MAX_PATH) return FALSE;
    if (isMissing) {
        folder[length] = '\\';
        folder[length + 1] = 0;
    }
    return TRUE;
}

/* The folder where none is entered, or one that is too long. */
static BOOL UsualFolder(LPWSTR folder)
{
    WCHAR systemFolder[MAX_PATH + 1];
    UINT length = GetSystemDirectoryW(systemFolder, MAX_PATH + 1);
    if (length == 0 || length > MAX_PATH) return FALSE;
    ExwbemJoin(folder, systemFolder, kUsualFolder, L"");
    return TRUE;
}

void ExwbemWriteLogFolder(void)
{
    WCHAR folder[MAX_PATH + 1];
    BOOL isEntered;
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kWmiSettings, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0) return;
    isEntered = ExwbemReadString(key, kLogFolderValue, folder);
    if (!isEntered || !HasBackslash(folder) || !IsPlainText(key, kLogFolderValue))
        if ((isEntered && AddBackslash(folder)) || UsualFolder(folder)) ExwbemWriteString(key, kLogFolderValue, folder);
    RegCloseKey(key);
}
