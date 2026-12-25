/*===========================================================================
  exsxs_shellmodules.c -- Internet Explorer 6's shell modules keep the common
                          controls of the Windows 2000 shell they live in.

  WHY
  ---
  Internet Explorer 6 SP1 for Windows 2000 installs browseui.dll and
  shdocvw.dll (6.0.2800.x) into the system directory: the folder windows,
  the taskbar's toolbars (Quick Launch, Address, Links), the Folders,
  Favorites and History panes and the address bar of Windows Explorer and of
  Internet Explorer. The very same files ship in Windows XP SP1, so each
  carries the manifest XP gives it -- resource 123, naming
  Microsoft.Windows.Common-Controls 6.0 -- and the isolation code of the
  shell (SHFusion: CreateActCtx from that resource at start-up, then every
  window, image list and comctl32 load made with that context active) uses
  it whenever CreateActCtxW is there. On Windows XP it is, and their partner
  -- XP's shell32.dll 6.0 -- uses Common Controls 6.0 too. On Windows 2000
  it never was (kernel32 had no CreateActCtxW; the isolation code saw the
  function missing and made every call without a context), and their partner
  is Windows 2000's shell32.dll 5.0, which knows only comctl32 5.81: the
  system image list, the file list, the folder tree items and the icons it
  hands to browseui are 5.81's.

  With ExWrapper's activation contexts (exsxs.c) the two modules took the
  Windows XP road on the Windows 2000 shell: 6.0's toolbars and combo boxes
  given shell32's 5.81 image lists (Quick Launch without its icons, the
  address bar without its icon), 5.81's controls given browseui's own 6.0
  image lists (folder windows whose Back / Search / Folders buttons showed
  text without icons, an animated logo drawn black), and -- with Windows
  XP's versioned window classes, which keep each version's controls apart
  -- every place where browseui shows shell32's data mixed. Common Controls
  6.0 cannot draw 5.81's image lists, nor 5.81 6.0's; no single class choice
  makes the pair consistent.

  WHAT IS DONE
  ------------
  CreateActCtx from the manifest of one of these two modules -- in the
  system directory, by its resource (ACTCTX_FLAG_HMODULE_VALID) or by its
  file -- answers as the system they were installed on answers their
  isolation code: no activation context (INVALID_HANDLE_VALUE,
  ERROR_PROC_NOT_FOUND -- what their GetProcAddress of CreateActCtxW gives on
  Windows 2000, and an answer the shell's isolation code, like the SDK's
  IsolationAware wrappers, takes for "no side-by-side here"). The two modules
  then run exactly as Internet Explorer 6 runs on Windows 2000: with Windows
  2000's comctl32.dll for everything, as shell32.dll does. Every other module
  keeps its activation contexts -- Windows XP's credui.dll in the same
  folder, any program's and any DLL's.
===========================================================================*/
#include "exsxs_private.h"

__declspec(dllimport) int WINAPI CompareStringW(DWORD locale, DWORD flags, LPCWSTR first, int firstLength,
                                                LPCWSTR second, int secondLength);

#define EXSXS_LOCALE_SYSTEM_DEFAULT  0x0800u
#define EXSXS_NORM_IGNORECASE        0x00000001u
#define EXSXS_CSTR_EQUAL             2

/* Internet Explorer 6's shell modules: the files that carry a Common
   Controls 6.0 manifest among those Internet Explorer 6 puts in Windows
   2000's system directory (read from a Windows 2000 SP4 + Rollup 1 +
   Internet Explorer 6 SP1 installation: browseui.dll and shdocvw.dll
   6.00.2800.1106 carry resource 123; iexplore.exe, mshtml.dll, shdoclc.dll
   and msieftp.dll carry none). */
static const WCHAR kBrowseUiName[] = { 'b','r','o','w','s','e','u','i','.','d','l','l', 0 };
static const WCHAR kShdocvwName[]  = { 's','h','d','o','c','v','w','.','d','l','l', 0 };
static const WCHAR *const kWindows2000ShellModules[] = { kBrowseUiName, kShdocvwName };

/* Is `path` the file of one of Internet Explorer 6's shell modules: one of
   the names above, directly in the system directory (whatever its name and
   drive on this installation)? The folder is compared as the system compares
   file names, case-insensitively in any language. */
BOOL ExSxsIsWindows2000ShellModule(const WCHAR *path)
{
    WCHAR systemDirectory[EXSXS_PATH_CHARS];
    UINT directoryLength;
    SIZE_T pathLength, index;
    const WCHAR *baseName;

    if (path == NULL) return FALSE;
    directoryLength = GetSystemDirectoryW(systemDirectory, EXSXS_PATH_CHARS);
    if (directoryLength == 0 || directoryLength >= EXSXS_PATH_CHARS) return FALSE;
    while (directoryLength > 0 && systemDirectory[directoryLength - 1] == '\\') directoryLength--;
    pathLength = ExSxsWcsLen(path);
    if (pathLength <= directoryLength + 1 || path[directoryLength] != '\\') return FALSE;
    if (CompareStringW(EXSXS_LOCALE_SYSTEM_DEFAULT, EXSXS_NORM_IGNORECASE, path, (int)directoryLength,
                       systemDirectory, (int)directoryLength) != EXSXS_CSTR_EQUAL)
        return FALSE;
    baseName = path + directoryLength + 1;
    for (index = 0; baseName[index] != 0; index++)
        if (baseName[index] == '\\' || baseName[index] == '/') return FALSE;    /* a file directly in it */
    for (index = 0; index < sizeof(kWindows2000ShellModules) / sizeof(kWindows2000ShellModules[0]); index++)
        if (ExSxsWcsICmp(baseName, kWindows2000ShellModules[index]) == 0) return TRUE;
    return FALSE;
}
