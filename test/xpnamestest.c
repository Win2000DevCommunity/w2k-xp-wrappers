/*===========================================================================
  xpnamestest.c -- on-target test of the names Windows XP gives to functions
                   that Windows 2000 exports by ordinal only (comctl32,
                   shell32 and shlwapi; tools/augment_sysrepl_office.py
                   ORDINAL_NAMES).

  Windows 2000's comctl32.dll (5.81) and Windows XP's system comctl32.dll
  (5.82) export the same 179 ordinals, but XP names 25 of them -- the window
  subclassing functions, the DPA/DSA dynamic arrays, the MRU lists and
  Str_SetPtrW -- and shell32 ordinal 100 is "SHRestricted" on XP. Programs
  written for XP look them up by name: Office 2010's MSO.DLL calls
  GetProcAddress(comctl32, "SetWindowSubclass") for every window it subclasses
  and got NULL on Windows 2000. ExWrapper's augmented comctl32/shell32 add the
  names, pointing at the functions' existing exports. shell32 gets 111 of
  them (the ILxxx ID-list functions, IsUserAnAdmin, SHAlloc/SHFree, the
  change notifications, ...: each checked to be the same function on both
  systems), shlwapi 11 (the cross-process shared memory, StrCmpC*,
  IsCharSpaceW, GetAcceptLanguages*), which earlier ExWrapper versions served
  from ExShlwap -- whose shared memory was not in Windows' format.

  The checks, each giving Windows XP's own answer (the program gives the same
  verdicts on Windows XP, where the names are the DLLs' own):

    * name-<function>: GetProcAddress by the name finds the function, at the
      very address GetProcAddress by the ordinal gives (the module holding it
      is printed: comctl32.dll / shell32.dll, never a wrapper);
    * subclass: SetWindowSubclass on a window of this thread, the subclass
      procedure called with its id and reference data, DefSubclassProc
      passing the message on, the reference data updated by a second
      SetWindowSubclass, GetWindowSubclass (ordinal 411, unnamed on both
      systems) reading it, RemoveWindowSubclass removing it once;
    * dpa / dsa: the dynamic pointer and structure arrays -- insert, get,
      set, sort, binary search, delete, enumerate, destroy with a callback;
    * str-setptr: Str_SetPtrW setting, replacing and freeing a string;
    * mru: an MRU string list in HKEY_CURRENT_USER\Software\ExWrapperTest --
      add, re-add (moves to the front), enumerate, the registry's MRUList
      order, free (the key is deleted before and after);
    * shrestricted: SHRestricted(REST_NORUN) by the name and by the ordinal;
    * shared-<direction>: a block allocated by one DLL's SHAllocShared is
      locked, read, unlocked and freed through the other's names (shlwapi ->
      shell32 and back): one format in both, Windows' own (the DWORD before
      the data, part of Windows' block header, is printed for comparison);
    * idlist: ILCreateFromPathW (the Windows folder), ILGetSize, ILClone,
      ILIsEqual, ILFindLastID, ILFree by their names;
    * shalloc: SHAlloc / SHFree by their names;
    * strcmpc: StrCmpCW / StrCmpICW and IsCharSpaceW by their names;
    * isuseranadmin: IsUserAnAdmin by its name agrees with
      CheckTokenMembership(BUILTIN\Administrators);
    * excomctl-<function> (Windows 2000 + ExWrapper only, where ExComctl.dll
      exists): ExComctl's exports are forwarders to comctl32's own functions
      -- each resolves to the address comctl32 gives for its ordinal (one
      implementation per process, see modules/excomctl/excomctl.c). Windows
      XP has no ExComctl, so its run has these lines fewer.

  Results go to the console and to COM1, one "XPNAMES: PASS|FAIL <check>"
  line each with details, then "XPNAMES: RESULT pass=<n> fail=<m>". The exit
  code is the number of failures. Everything is resolved at run time
  (LoadLibrary/GetProcAddress) -- the point of the test -- so the program
  imports kernel32 alone.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);

#define GENERIC_WRITE                   0x40000000UL
#define OPEN_EXISTING                   3UL

/* By-ordinal lookup: GetProcAddress takes the ordinal in the low word of the
   name pointer (MAKEINTRESOURCEA). */
#define ORDINAL_NAME(ordinal)           ((LPCSTR)(ULONG_PTR)(WORD)(ordinal))

/*---------------------------------------------------------------------------
  The Win32 types and constants used here (windef.h, winuser.h, commctrl.h).
---------------------------------------------------------------------------*/
typedef PVOID       HWND;
typedef PVOID       HKEY;
typedef PVOID       HMENU;
typedef PVOID       HICON;
typedef PVOID       HCURSOR;
typedef PVOID       HBRUSH;
typedef ULONG_PTR   WPARAM;
typedef LONG_PTR    LRESULT;
typedef ULONG_PTR   UINT_PTR;
typedef ULONG_PTR   DWORD_PTR;
typedef WORD        ATOM;

typedef LRESULT (CALLBACK *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef struct {
    UINT      style;
    WNDPROC_  lpfnWndProc;
    int       cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON     hIcon;
    HCURSOR   hCursor;
    HBRUSH    hbrBackground;
    LPCWSTR   lpszMenuName;
    LPCWSTR   lpszClassName;
} WNDCLASSW_;

#define WM_NCDESTROY_                   0x0082U
#define WM_APP_                         0x8000U
#define TEST_MESSAGE                    (WM_APP_ + 1)

/* What the window procedure answers TEST_MESSAGE with, and what the subclass
   procedure adds on top of DefSubclassProc's answer. */
#define WINDOW_ANSWER(wParam, lParam)   ((LRESULT)((wParam) + (lParam) * 10))
#define SUBCLASS_ADDS                   100

#define TEST_SUBCLASS_ID                7
#define TEST_REFERENCE_FIRST            0x1234
#define TEST_REFERENCE_SECOND           0x5678

/* commctrl.h: dynamic arrays and their options. */
#define DA_LAST_                        0x7FFFFFFF
#define DPAS_SORTED_                    0x0001U

/* The MRU list descriptor CreateMRUListW takes (comctl32's MRUINFO). */
typedef int (CALLBACK *MRUCMPPROC_)(LPCWSTR, LPCWSTR);
typedef struct {
    DWORD       cbSize;
    UINT        uMax;
    UINT        fFlags;              /* 0: a list of strings, written at once */
    HKEY        hKey;
    LPCWSTR     lpszSubKey;
    MRUCMPPROC_ lpfnCompare;         /* NULL: compare without case */
} MRUINFO_;
#define MRU_STRING_                     0x0000U

#define HKEY_CURRENT_USER_              ((HKEY)(ULONG_PTR)0x80000001UL)
#define KEY_QUERY_VALUE_                0x0001UL
#define REST_NORUN_                     0x00000001UL

/*---------------------------------------------------------------------------
  The functions under test and their helpers, all found at run time.
---------------------------------------------------------------------------*/
typedef LRESULT (CALLBACK *SUBCLASSPROC_)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
typedef int     (CALLBACK *PFNDACOMPARE_)(void *, void *, LPARAM);
typedef int     (CALLBACK *PFNDAENUM_)(void *, void *);

static BOOL    (WINAPI *g_SetWindowSubclass)(HWND, SUBCLASSPROC_, UINT_PTR, DWORD_PTR);
static BOOL    (WINAPI *g_GetWindowSubclass)(HWND, SUBCLASSPROC_, UINT_PTR, DWORD_PTR *);
static BOOL    (WINAPI *g_RemoveWindowSubclass)(HWND, SUBCLASSPROC_, UINT_PTR);
static LRESULT (WINAPI *g_DefSubclassProc)(HWND, UINT, WPARAM, LPARAM);
static PVOID   (WINAPI *g_DPA_Create)(int);
static BOOL    (WINAPI *g_DPA_Destroy)(PVOID);
static PVOID   (WINAPI *g_DPA_GetPtr)(PVOID, LONG_PTR);
static int     (WINAPI *g_DPA_InsertPtr)(PVOID, int, PVOID);
static BOOL    (WINAPI *g_DPA_SetPtr)(PVOID, int, PVOID);
static PVOID   (WINAPI *g_DPA_DeletePtr)(PVOID, int);
static BOOL    (WINAPI *g_DPA_DeleteAllPtrs)(PVOID);
static BOOL    (WINAPI *g_DPA_Sort)(PVOID, PFNDACOMPARE_, LPARAM);
static int     (WINAPI *g_DPA_Search)(PVOID, PVOID, int, PFNDACOMPARE_, LPARAM, UINT);
static VOID    (WINAPI *g_DPA_EnumCallback)(PVOID, PFNDAENUM_, PVOID);
static VOID    (WINAPI *g_DPA_DestroyCallback)(PVOID, PFNDAENUM_, PVOID);
static PVOID   (WINAPI *g_DSA_Create)(int, int);
static BOOL    (WINAPI *g_DSA_Destroy)(PVOID);
static PVOID   (WINAPI *g_DSA_GetItemPtr)(PVOID, int);
static int     (WINAPI *g_DSA_InsertItem)(PVOID, int, const void *);
static BOOL    (WINAPI *g_DSA_DeleteAllItems)(PVOID);
static VOID    (WINAPI *g_DSA_DestroyCallback)(PVOID, PFNDAENUM_, PVOID);
static BOOL    (WINAPI *g_Str_SetPtrW)(LPWSTR *, LPCWSTR);
static HANDLE  (WINAPI *g_CreateMRUListW)(const MRUINFO_ *);
static int     (WINAPI *g_AddMRUStringW)(HANDLE, LPCWSTR);
static int     (WINAPI *g_EnumMRUListW)(HANDLE, int, PVOID, UINT);
static VOID    (WINAPI *g_FreeMRUList)(HANDLE);
static DWORD   (WINAPI *g_SHRestricted)(DWORD);
/* shell32's ID-list helpers and allocator (ITEMIDLIST is opaque here). */
static PVOID   (WINAPI *g_ILCreateFromPathW)(LPCWSTR);
static UINT    (WINAPI *g_ILGetSize)(PVOID);
static PVOID   (WINAPI *g_ILClone)(PVOID);
static BOOL    (WINAPI *g_ILIsEqual)(PVOID, PVOID);
static PVOID   (WINAPI *g_ILFindLastID)(PVOID);
static VOID    (WINAPI *g_ILFree)(PVOID);
static PVOID   (WINAPI *g_SHAlloc)(SIZE_T);
static VOID    (WINAPI *g_SHFree)(PVOID);
static BOOL    (WINAPI *g_IsUserAnAdmin)(void);
/* The cross-process shared memory, once through each DLL's names. */
typedef HANDLE (WINAPI *PFN_SHALLOCSHARED_)(const void *, DWORD, DWORD);
typedef PVOID  (WINAPI *PFN_SHLOCKSHARED_)(HANDLE, DWORD);
typedef BOOL   (WINAPI *PFN_SHUNLOCKSHARED_)(PVOID);
typedef BOOL   (WINAPI *PFN_SHFREESHARED_)(HANDLE, DWORD);
static PFN_SHALLOCSHARED_  g_Shell32SHAllocShared, g_ShlwapiSHAllocShared;
static PFN_SHLOCKSHARED_   g_Shell32SHLockShared, g_ShlwapiSHLockShared;
static PFN_SHUNLOCKSHARED_ g_Shell32SHUnlockShared, g_ShlwapiSHUnlockShared;
static PFN_SHFREESHARED_   g_Shell32SHFreeShared, g_ShlwapiSHFreeShared;
/* shlwapi's string helpers. */
static int     (WINAPI *g_StrCmpCW)(LPCWSTR, LPCWSTR);
static int     (WINAPI *g_StrCmpICW)(LPCWSTR, LPCWSTR);
static BOOL    (WINAPI *g_IsCharSpaceW)(WCHAR);

static ATOM    (WINAPI *g_RegisterClassW)(const WNDCLASSW_ *);
static HWND    (WINAPI *g_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int,
                                           HWND, HMENU, HINSTANCE, PVOID);
static BOOL    (WINAPI *g_DestroyWindow)(HWND);
static LRESULT (WINAPI *g_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static LRESULT (WINAPI *g_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static LONG    (WINAPI *g_RegOpenKeyExW)(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
static LONG    (WINAPI *g_RegQueryValueExW)(HKEY, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
static LONG    (WINAPI *g_RegCloseKey)(HKEY);
static LONG    (WINAPI *g_RegDeleteKeyW)(HKEY, LPCWSTR);
static BOOL    (WINAPI *g_AllocateAndInitializeSid)(const BYTE *, BYTE, DWORD, DWORD, DWORD, DWORD,
                                                    DWORD, DWORD, DWORD, DWORD, PVOID *);
static BOOL    (WINAPI *g_CheckTokenMembership)(HANDLE, PVOID, BOOL *);
static PVOID   (WINAPI *g_FreeSid)(PVOID);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(LONG value)
{
    char text[13];
    int position = 12;
    DWORD magnitude = value < 0 ? (DWORD)(-value) : (DWORD)value;
    text[position] = 0;
    do { text[--position] = (char)('0' + magnitude % 10); magnitude /= 10; } while (magnitude != 0);
    if (value < 0) text[--position] = '-';
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15]; value >>= 4; }
    Emit(text);
}

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    if (text == NULL) { Emit("(null)"); return; }
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "XPNAMES: PASS " : "XPNAMES: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/* " name=<decimal>" */
static void EmitValue(const char *name, LONG value)
{
    Emit(" "); Emit(name); Emit("="); EmitDecimal(value);
}

/* The base name of the module holding `address`. */
static void EmitModuleOf(const void *address)
{
    static WCHAR path[260];
    MEMORY_BASIC_INFORMATION region;
    const WCHAR *name;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) != sizeof(region) ||
        GetModuleFileNameW((HMODULE)region.AllocationBase, path, 260) == 0) {
        Emit("(none)");
        return;
    }
    for (name = path; *name != 0; name++) {}
    while (name > path && name[-1] != '\\') name--;
    EmitWide(name);
}

static BOOL SameWide(const WCHAR *first, const WCHAR *second)
{
    if (first == NULL || second == NULL) return first == second;
    for (; *first != 0 && *first == *second; first++, second++) {}
    return *first == *second;
}

/*---------------------------------------------------------------------------
  name-<function>: the name and the ordinal give one address.
---------------------------------------------------------------------------*/
typedef struct {
    const char *name;
    WORD        ordinal;
    FARPROC    *slot;               /* where the test keeps the function */
} NAMED_ORDINAL;

static const WCHAR kComctl32[] = { 'c','o','m','c','t','l','3','2','.','d','l','l', 0 };
static const WCHAR kShell32[]  = { 's','h','e','l','l','3','2','.','d','l','l', 0 };
static const WCHAR kUser32[]   = { 'u','s','e','r','3','2','.','d','l','l', 0 };
static const WCHAR kAdvapi32[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
static const WCHAR kShlwapi[]  = { 's','h','l','w','a','p','i','.','d','l','l', 0 };

/* Windows XP's names, in ordinal order (ORDINAL_NAMES in
   tools/augment_sysrepl_office.py). */
static const NAMED_ORDINAL kComctl32Names[] = {
    { "FreeMRUList",          152, (FARPROC *)&g_FreeMRUList },
    { "Str_SetPtrW",          236, (FARPROC *)&g_Str_SetPtrW },
    { "DSA_Create",           320, (FARPROC *)&g_DSA_Create },
    { "DSA_Destroy",          321, (FARPROC *)&g_DSA_Destroy },
    { "DSA_GetItemPtr",       323, (FARPROC *)&g_DSA_GetItemPtr },
    { "DSA_InsertItem",       324, (FARPROC *)&g_DSA_InsertItem },
    { "DSA_DeleteAllItems",   327, (FARPROC *)&g_DSA_DeleteAllItems },
    { "DPA_Create",           328, (FARPROC *)&g_DPA_Create },
    { "DPA_Destroy",          329, (FARPROC *)&g_DPA_Destroy },
    { "DPA_GetPtr",           332, (FARPROC *)&g_DPA_GetPtr },
    { "DPA_InsertPtr",        334, (FARPROC *)&g_DPA_InsertPtr },
    { "DPA_SetPtr",           335, (FARPROC *)&g_DPA_SetPtr },
    { "DPA_DeletePtr",        336, (FARPROC *)&g_DPA_DeletePtr },
    { "DPA_DeleteAllPtrs",    337, (FARPROC *)&g_DPA_DeleteAllPtrs },
    { "DPA_Sort",             338, (FARPROC *)&g_DPA_Sort },
    { "DPA_Search",           339, (FARPROC *)&g_DPA_Search },
    { "DPA_EnumCallback",     385, (FARPROC *)&g_DPA_EnumCallback },
    { "DPA_DestroyCallback",  386, (FARPROC *)&g_DPA_DestroyCallback },
    { "DSA_DestroyCallback",  388, (FARPROC *)&g_DSA_DestroyCallback },
    { "CreateMRUListW",       400, (FARPROC *)&g_CreateMRUListW },
    { "AddMRUStringW",        401, (FARPROC *)&g_AddMRUStringW },
    { "EnumMRUListW",         403, (FARPROC *)&g_EnumMRUListW },
    { "SetWindowSubclass",    410, (FARPROC *)&g_SetWindowSubclass },
    { "RemoveWindowSubclass", 412, (FARPROC *)&g_RemoveWindowSubclass },
    { "DefSubclassProc",      413, (FARPROC *)&g_DefSubclassProc },
};
/* shell32: every name the augmented shell32 adds (tools/augment_sysrepl_
   office.py lists how each was checked to be the same function on both
   systems); the slot keeps the functions the behaviour checks below call. */
static const NAMED_ORDINAL kShell32Names[] = {
    { "SHChangeNotifyRegister",            2, NULL },
    { "SHDefExtractIconA",                 3, NULL },
    { "SHChangeNotifyDeregister",          4, NULL },
    { "SHDefExtractIconW",                 6, NULL },
    { "PifMgr_OpenProperties",             9, NULL },
    { "PifMgr_GetProperties",             10, NULL },
    { "PifMgr_SetProperties",             11, NULL },
    { "PifMgr_CloseProperties",           13, NULL },
    { "SHStartNetConnectionDialogW",      14, NULL },
    { "ILFindLastID",                     16, (FARPROC *)&g_ILFindLastID },
    { "ILRemoveLastID",                   17, NULL },
    { "ILClone",                          18, (FARPROC *)&g_ILClone },
    { "ILCloneFirst",                     19, NULL },
    { "ILIsEqual",                        21, (FARPROC *)&g_ILIsEqual },
    { "DAD_DragEnterEx2",                 22, NULL },
    { "ILIsParent",                       23, NULL },
    { "ILFindChild",                      24, NULL },
    { "ILCombine",                        25, NULL },
    { "ILLoadFromStream",                 26, NULL },
    { "ILSaveToStream",                   27, NULL },
    { "SHILCreateFromPath",               28, NULL },
    { "IsLFNDriveA",                      41, NULL },
    { "IsLFNDriveW",                      42, NULL },
    { "PathIsExe",                        43, NULL },
    { "PathMakeUniqueName",               47, NULL },
    { "PathQualify",                      49, NULL },
    { "PathResolve",                      51, NULL },
    { "RestartDialog",                    59, NULL },
    { "PickIconDlg",                      62, NULL },
    { "GetFileNameFromBrowse",            63, NULL },
    { "DriveType",                        64, NULL },
    { "IsNetDrive",                       66, NULL },
    { "Shell_MergeMenus",                 67, NULL },
    { "SHGetSetSettings",                 68, NULL },
    { "Shell_GetImageLists",              71, NULL },
    { "Shell_GetCachedImageIndex",        72, NULL },
    { "SHShellFolderView_Message",        73, NULL },
    { "SHCreateStdEnumFmtEtc",            74, NULL },
    { "PathYetAnotherMakeUniqueName",     75, NULL },
    { "SHMapPIDLToSystemImageListIndex",   77, NULL },
    { "SHOpenPropSheetW",                 80, NULL },
    { "OpenRegStream",                    85, NULL },
    { "SHDoDragDrop",                     88, NULL },
    { "SHCloneSpecialIDList",             89, NULL },
    { "SHFindFiles",                      90, NULL },
    { "PathGetShortPath",                 92, NULL },
    { "SHGetRealIDL",                     98, NULL },
    { "SHRestricted",                    100, (FARPROC *)&g_SHRestricted },
    { "SHCoCreateInstance",              102, NULL },
    { "SignalFileOpen",                  103, NULL },
    { "IsLFNDrive",                      119, NULL },
    { "SHFlushClipboard",                121, NULL },
    { "DAD_AutoScroll",                  129, NULL },
    { "DAD_DragEnterEx",                 131, NULL },
    { "DAD_DragLeave",                   132, NULL },
    { "DAD_DragMove",                    134, NULL },
    { "DAD_SetDragImage",                136, NULL },
    { "DAD_ShowDragImage",               137, NULL },
    { "SHCLSIDFromString",               147, NULL },
    { "SHFind_InitMenuPopup",            149, NULL },
    { "SHLoadOLE",                       151, NULL },
    { "ILGetSize",                       152, (FARPROC *)&g_ILGetSize },
    { "ILGetNext",                       153, NULL },
    { "ILAppendID",                      154, NULL },
    { "ILFree",                          155, (FARPROC *)&g_ILFree },
    { "ILCreateFromPath",                157, NULL },
    { "SHRunControlPanel",               161, NULL },
    { "SHSimpleIDListFromPath",          162, NULL },
    { "Win32DeleteFile",                 164, NULL },
    { "SHCreateDirectory",               165, NULL },
    { "CallCPLEntry16",                  166, NULL },
    { "SHAddFromPropSheetExtArray",      167, NULL },
    { "SHCreatePropSheetExtArray",       168, NULL },
    { "SHDestroyPropSheetExtArray",      169, NULL },
    { "SHReplaceFromPropSheetExtArray",  170, NULL },
    { "PathCleanupSpec",                 171, NULL },
    { "SHValidateUNC",                   173, NULL },
    { "SHCreateShellFolderViewEx",       174, NULL },
    { "SHSetInstanceExplorer",           176, NULL },
    { "SHObjectProperties",              178, NULL },
    { "ShellMessageBoxW",                182, NULL },
    { "ShellMessageBoxA",                183, NULL },
    { "ILCreateFromPathA",               189, NULL },
    { "ILCreateFromPathW",               190, (FARPROC *)&g_ILCreateFromPathW },
    { "SHUpdateImageA",                  191, NULL },
    { "SHUpdateImageW",                  192, NULL },
    { "SHHandleUpdateImage",             193, NULL },
    { "SHFree",                          195, (FARPROC *)&g_SHFree },
    { "SHAlloc",                         196, (FARPROC *)&g_SHAlloc },
    { "PathIsSlowW",                     239, NULL },
    { "PathIsSlowA",                     240, NULL },
    { "SHCreateShellFolderView",         256, NULL },
    { "SHAllocShared",                   520, (FARPROC *)&g_Shell32SHAllocShared },
    { "SHLockShared",                    521, (FARPROC *)&g_Shell32SHLockShared },
    { "SHUnlockShared",                  522, (FARPROC *)&g_Shell32SHUnlockShared },
    { "SHFreeShared",                    523, (FARPROC *)&g_Shell32SHFreeShared },
    { "RealDriveType",                   524, NULL },
    { "SHFlushSFCache",                  526, NULL },
    { "SHChangeNotification_Lock",       644, NULL },
    { "SHChangeNotification_Unlock",     645, NULL },
    { "WriteCabinetState",               652, NULL },
    { "PathProcessCommand",              653, NULL },
    { "ReadCabinetState",                654, NULL },
    { "IsUserAnAdmin",                   680, (FARPROC *)&g_IsUserAnAdmin },
    { "SHPropStgCreate",                 685, NULL },
    { "SHPropStgReadMultiple",           688, NULL },
    { "SHPropStgWriteMultiple",          689, NULL },
    { "CDefFolderMenu_Create",           700, NULL },
    { "CDefFolderMenu_Create2",          701, NULL },
    { "SHGetSetFolderCustomSettingsW",   709, NULL },
    { "SHMultiFileProperties",           716, NULL },
};
static const NAMED_ORDINAL kShlwapiNames[] = {
    { "SHAllocShared",          7, (FARPROC *)&g_ShlwapiSHAllocShared },
    { "SHLockShared",           8, (FARPROC *)&g_ShlwapiSHLockShared },
    { "SHUnlockShared",         9, (FARPROC *)&g_ShlwapiSHUnlockShared },
    { "SHFreeShared",          10, (FARPROC *)&g_ShlwapiSHFreeShared },
    { "GetAcceptLanguagesA",   14, NULL },
    { "GetAcceptLanguagesW",   15, NULL },
    { "IsCharSpaceW",          29, (FARPROC *)&g_IsCharSpaceW },
    { "StrCmpCA",             155, NULL },
    { "StrCmpCW",             156, (FARPROC *)&g_StrCmpCW },
    { "StrCmpICA",            157, NULL },
    { "StrCmpICW",            158, (FARPROC *)&g_StrCmpICW },
};

#define COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))

/* Check every name of a DLL; the function found by ordinal is kept (so the
   behaviour checks still run, and report, where a name is missing). */
static void CheckNames(HMODULE module, const char *dllName, const NAMED_ORDINAL *names, DWORD count)
{
    DWORD i;
    for (i = 0; i < count; i++) {
        FARPROC byName = module ? GetProcAddress(module, names[i].name) : NULL;
        FARPROC byOrdinal = module ? GetProcAddress(module, ORDINAL_NAME(names[i].ordinal)) : NULL;
        if (names[i].slot != NULL)
            *names[i].slot = byOrdinal;
        Verdict(byName != NULL && byName == byOrdinal, "name-");
        Emit(names[i].name);
        Emit(" "); Emit(dllName); Emit(" #"); EmitDecimal(names[i].ordinal);
        Emit(" by-name="); EmitHex((DWORD)(ULONG_PTR)byName);
        Emit(" by-ordinal="); EmitHex((DWORD)(ULONG_PTR)byOrdinal);
        Emit(" in="); EmitModuleOf((const void *)byOrdinal);
        Emit("\r\n");
    }
}

/*---------------------------------------------------------------------------
  subclass: a window of this thread, subclassed and unsubclassed.
---------------------------------------------------------------------------*/
static LONG      g_subclassCalls;
static UINT_PTR  g_seenId;
static DWORD_PTR g_seenReference;

static LRESULT CALLBACK TestWindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == TEST_MESSAGE) return WINDOW_ANSWER(wParam, lParam);
    return g_DefWindowProcW(window, message, wParam, lParam);
}

static LRESULT CALLBACK TestSubclassProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam,
                                         UINT_PTR id, DWORD_PTR reference)
{
    if (message == TEST_MESSAGE) {
        g_subclassCalls++;
        g_seenId = id;
        g_seenReference = reference;
        return g_DefSubclassProc(window, message, wParam, lParam) + SUBCLASS_ADDS;
    }
    return g_DefSubclassProc(window, message, wParam, lParam);
}

static void CheckSubclassing(void)
{
    static const WCHAR className[] = { 'X','P','N','a','m','e','s','T','e','s','t', 0 };
    static const WCHAR emptyTitle[] = { 0 };
    WNDCLASSW_ windowClass;
    HWND window;
    BOOL set, setAgain, got, removed, removedTwice, ok;
    DWORD_PTR reference = 0;
    LRESULT first, second, third;
    LONG callsFirst, callsAfterRemoval;
    UINT_PTR idFirst;
    DWORD_PTR referenceFirst, referenceSecond;

    if (!g_SetWindowSubclass || !g_RemoveWindowSubclass || !g_DefSubclassProc || !g_GetWindowSubclass ||
        !g_RegisterClassW || !g_CreateWindowExW || !g_SendMessageW || !g_DestroyWindow) {
        Verdict(FALSE, "subclass (functions missing)\r\n");
        return;
    }
    windowClass.style = 0;
    windowClass.lpfnWndProc = TestWindowProc;
    windowClass.cbClsExtra = windowClass.cbWndExtra = 0;
    windowClass.hInstance = (HINSTANCE)GetModuleHandleW(NULL);
    windowClass.hIcon = windowClass.hCursor = windowClass.hbrBackground = NULL;
    windowClass.lpszMenuName = NULL;
    windowClass.lpszClassName = className;
    g_RegisterClassW(&windowClass);
    window = g_CreateWindowExW(0, className, emptyTitle, 0, 0, 0, 16, 16, NULL, NULL,
                               windowClass.hInstance, NULL);
    if (window == NULL) {
        Verdict(FALSE, "subclass (no test window)\r\n");
        return;
    }

    set = g_SetWindowSubclass(window, TestSubclassProc, TEST_SUBCLASS_ID, TEST_REFERENCE_FIRST);
    g_subclassCalls = 0;
    first = g_SendMessageW(window, TEST_MESSAGE, 5, 6);
    callsFirst = g_subclassCalls;
    idFirst = g_seenId;
    referenceFirst = g_seenReference;
    got = g_GetWindowSubclass(window, TestSubclassProc, TEST_SUBCLASS_ID, &reference);

    setAgain = g_SetWindowSubclass(window, TestSubclassProc, TEST_SUBCLASS_ID, TEST_REFERENCE_SECOND);
    second = g_SendMessageW(window, TEST_MESSAGE, 5, 6);
    referenceSecond = g_seenReference;

    removed = g_RemoveWindowSubclass(window, TestSubclassProc, TEST_SUBCLASS_ID);
    g_subclassCalls = 0;
    third = g_SendMessageW(window, TEST_MESSAGE, 5, 6);
    callsAfterRemoval = g_subclassCalls;
    removedTwice = g_RemoveWindowSubclass(window, TestSubclassProc, TEST_SUBCLASS_ID);
    g_DestroyWindow(window);

    ok = set && callsFirst == 1 && idFirst == TEST_SUBCLASS_ID && referenceFirst == TEST_REFERENCE_FIRST &&
         first == WINDOW_ANSWER(5, 6) + SUBCLASS_ADDS && got && reference == TEST_REFERENCE_FIRST &&
         setAgain && second == WINDOW_ANSWER(5, 6) + SUBCLASS_ADDS &&
         referenceSecond == TEST_REFERENCE_SECOND && removed && third == WINDOW_ANSWER(5, 6) &&
         callsAfterRemoval == 0 && !removedTwice;
    Verdict(ok, "subclass");
    EmitValue("set", set); EmitValue("answer", (LONG)first); EmitValue("calls", callsFirst);
    EmitValue("id", (LONG)idFirst); Emit(" ref="); EmitHex((DWORD)referenceFirst);
    EmitValue("get", got); Emit(" got-ref="); EmitHex((DWORD)reference);
    EmitValue("set-again", setAgain); Emit(" ref2="); EmitHex((DWORD)referenceSecond);
    EmitValue("remove", removed); EmitValue("answer-after", (LONG)third);
    EmitValue("calls-after", callsAfterRemoval); EmitValue("remove-again", removedTwice);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  dpa / dsa: the dynamic arrays.
---------------------------------------------------------------------------*/
static int CALLBACK CompareAscending(void *first, void *second, LPARAM unused)
{
    (void)unused;
    return (LONG_PTR)first < (LONG_PTR)second ? -1 : (LONG_PTR)first > (LONG_PTR)second ? 1 : 0;
}

/* Enumeration callback: counts the items and adds them up (pData -> two LONGs). */
static int CALLBACK CountAndSum(void *item, void *data)
{
    LONG *totals = (LONG *)data;
    totals[0]++;
    totals[1] += (LONG)(LONG_PTR)item;
    return 1;                                          /* go on */
}

/* The same for DSA items, which arrive as pointers to the stored DWORDs. */
static int CALLBACK CountAndSumItems(void *item, void *data)
{
    LONG *totals = (LONG *)data;
    totals[0]++;
    totals[1] += (LONG)*(DWORD *)item;
    return 1;
}

static void CheckDpa(void)
{
    PVOID array, second;
    int index0, index1, index2, found, notFound;
    BOOL setOk, sorted, deletedAll, destroyed;
    LONG_PTR afterSet, sorted0, sorted1, sorted2, deleted, outOfRange;
    LONG totals[2] = { 0, 0 }, emptyTotals[2] = { 0, 0 }, destroyTotals[2] = { 0, 0 };
    BOOL ok;

    if (!g_DPA_Create || !g_DPA_Destroy || !g_DPA_GetPtr || !g_DPA_InsertPtr || !g_DPA_SetPtr ||
        !g_DPA_DeletePtr || !g_DPA_DeleteAllPtrs || !g_DPA_Sort || !g_DPA_Search || !g_DPA_EnumCallback ||
        !g_DPA_DestroyCallback) {
        Verdict(FALSE, "dpa (functions missing)\r\n");
        return;
    }
    array = g_DPA_Create(4);
    if (array == NULL) { Verdict(FALSE, "dpa (DPA_Create failed)\r\n"); return; }
    index0 = g_DPA_InsertPtr(array, DA_LAST_, (PVOID)30);
    index1 = g_DPA_InsertPtr(array, DA_LAST_, (PVOID)10);
    index2 = g_DPA_InsertPtr(array, DA_LAST_, (PVOID)20);
    setOk = g_DPA_SetPtr(array, 1, (PVOID)15);
    afterSet = (LONG_PTR)g_DPA_GetPtr(array, 1);
    sorted = g_DPA_Sort(array, CompareAscending, 0);
    sorted0 = (LONG_PTR)g_DPA_GetPtr(array, 0);
    sorted1 = (LONG_PTR)g_DPA_GetPtr(array, 1);
    sorted2 = (LONG_PTR)g_DPA_GetPtr(array, 2);
    found = g_DPA_Search(array, (PVOID)20, 0, CompareAscending, 0, DPAS_SORTED_);
    notFound = g_DPA_Search(array, (PVOID)25, 0, CompareAscending, 0, DPAS_SORTED_);
    deleted = (LONG_PTR)g_DPA_DeletePtr(array, 0);
    g_DPA_EnumCallback(array, CountAndSum, totals);
    outOfRange = (LONG_PTR)g_DPA_GetPtr(array, 5);
    deletedAll = g_DPA_DeleteAllPtrs(array);
    g_DPA_EnumCallback(array, CountAndSum, emptyTotals);
    destroyed = g_DPA_Destroy(array);

    second = g_DPA_Create(2);
    if (second != NULL) {
        g_DPA_InsertPtr(second, DA_LAST_, (PVOID)4);
        g_DPA_InsertPtr(second, DA_LAST_, (PVOID)5);
        g_DPA_DestroyCallback(second, CountAndSum, destroyTotals);
    }

    ok = index0 == 0 && index1 == 1 && index2 == 2 && setOk && afterSet == 15 && sorted &&
         sorted0 == 15 && sorted1 == 20 && sorted2 == 30 && found == 1 && notFound == -1 &&
         deleted == 15 && totals[0] == 2 && totals[1] == 50 && outOfRange == 0 && deletedAll &&
         emptyTotals[0] == 0 && destroyed && destroyTotals[0] == 2 && destroyTotals[1] == 9;
    Verdict(ok, "dpa");
    EmitValue("insert", index0); EmitValue("", index1); EmitValue("", index2);
    EmitValue("set", setOk); EmitValue("sorted", (LONG)sorted0); EmitValue("", (LONG)sorted1);
    EmitValue("", (LONG)sorted2); EmitValue("search", found); EmitValue("missing", notFound);
    EmitValue("deleted", (LONG)deleted); EmitValue("count", totals[0]); EmitValue("sum", totals[1]);
    EmitValue("beyond", (LONG)outOfRange); EmitValue("empty-count", emptyTotals[0]);
    EmitValue("destroy-callbacks", destroyTotals[0]);
    Emit("\r\n");
}

static void CheckDsa(void)
{
    PVOID array, second;
    DWORD value;
    int index0, index1, index2;
    DWORD item0 = 0, item1 = 0, item2 = 0;
    PVOID beyond, afterDelete;
    BOOL deletedAll, destroyed;
    LONG destroyTotals[2] = { 0, 0 };
    BOOL ok;

    if (!g_DSA_Create || !g_DSA_Destroy || !g_DSA_GetItemPtr || !g_DSA_InsertItem ||
        !g_DSA_DeleteAllItems || !g_DSA_DestroyCallback) {
        Verdict(FALSE, "dsa (functions missing)\r\n");
        return;
    }
    array = g_DSA_Create(sizeof(DWORD), 4);
    if (array == NULL) { Verdict(FALSE, "dsa (DSA_Create failed)\r\n"); return; }
    value = 111; index0 = g_DSA_InsertItem(array, DA_LAST_, &value);
    value = 222; index1 = g_DSA_InsertItem(array, DA_LAST_, &value);
    value = 333; index2 = g_DSA_InsertItem(array, 0, &value);           /* before the others */
    if (g_DSA_GetItemPtr(array, 0)) item0 = *(DWORD *)g_DSA_GetItemPtr(array, 0);
    if (g_DSA_GetItemPtr(array, 1)) item1 = *(DWORD *)g_DSA_GetItemPtr(array, 1);
    if (g_DSA_GetItemPtr(array, 2)) item2 = *(DWORD *)g_DSA_GetItemPtr(array, 2);
    beyond = g_DSA_GetItemPtr(array, 3);
    deletedAll = g_DSA_DeleteAllItems(array);
    afterDelete = g_DSA_GetItemPtr(array, 0);
    destroyed = g_DSA_Destroy(array);

    second = g_DSA_Create(sizeof(DWORD), 2);
    if (second != NULL) {
        value = 40; g_DSA_InsertItem(second, DA_LAST_, &value);
        value = 2;  g_DSA_InsertItem(second, DA_LAST_, &value);
        g_DSA_DestroyCallback(second, CountAndSumItems, destroyTotals);
    }

    ok = index0 == 0 && index1 == 1 && index2 == 0 && item0 == 333 && item1 == 111 && item2 == 222 &&
         beyond == NULL && deletedAll && afterDelete == NULL && destroyed &&
         destroyTotals[0] == 2 && destroyTotals[1] == 42;
    Verdict(ok, "dsa");
    EmitValue("insert", index0); EmitValue("", index1); EmitValue("", index2);
    EmitValue("items", (LONG)item0); EmitValue("", (LONG)item1); EmitValue("", (LONG)item2);
    Emit(" beyond="); EmitHex((DWORD)(ULONG_PTR)beyond);
    EmitValue("delete-all", deletedAll); EmitValue("destroy", destroyed);
    EmitValue("destroy-callbacks", destroyTotals[0]); EmitValue("sum", destroyTotals[1]);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  str-setptr: Str_SetPtrW.
---------------------------------------------------------------------------*/
static void CheckStrSetPtr(void)
{
    static const WCHAR first[] = { 'a','b','c', 0 };
    static const WCHAR second[] = { 'l','o','n','g','e','r',' ','t','e','x','t', 0 };
    LPWSTR text = NULL;
    BOOL setFirst, sameFirst, setSecond, sameSecond, cleared, ok;

    if (!g_Str_SetPtrW) { Verdict(FALSE, "str-setptr (function missing)\r\n"); return; }
    setFirst = g_Str_SetPtrW(&text, first);
    sameFirst = text != first && SameWide(text, first);
    setSecond = g_Str_SetPtrW(&text, second);
    sameSecond = text != second && SameWide(text, second);
    cleared = g_Str_SetPtrW(&text, NULL);
    ok = setFirst && sameFirst && setSecond && sameSecond && cleared && text == NULL;
    Verdict(ok, "str-setptr");
    EmitValue("set", setFirst); EmitValue("copy", sameFirst); EmitValue("replace", setSecond);
    EmitValue("copy2", sameSecond); EmitValue("free", cleared); EmitValue("null-after", text == NULL);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  mru: an MRU list of strings in the registry.
---------------------------------------------------------------------------*/
static const WCHAR kMruParent[] = { 'S','o','f','t','w','a','r','e','\\','E','x','W','r','a','p','p','e','r',
                                    'T','e','s','t', 0 };
static const WCHAR kMruKey[] = { 'S','o','f','t','w','a','r','e','\\','E','x','W','r','a','p','p','e','r',
                                 'T','e','s','t','\\','X','P','N','a','m','e','s','M','R','U', 0 };

static void DeleteMruKey(void)
{
    if (!g_RegDeleteKeyW) return;
    g_RegDeleteKeyW(HKEY_CURRENT_USER_, kMruKey);
    g_RegDeleteKeyW(HKEY_CURRENT_USER_, kMruParent);       /* only when empty: ours */
}

/* The MRUList value the list wrote: the order of its entries, most recent first. */
static void ReadMruOrder(WCHAR *order, DWORD capacity)
{
    static const WCHAR valueName[] = { 'M','R','U','L','i','s','t', 0 };
    HKEY key;
    DWORD type = 0, bytes = (capacity - 1) * sizeof(WCHAR);
    order[0] = 0;
    if (!g_RegOpenKeyExW || g_RegOpenKeyExW(HKEY_CURRENT_USER_, kMruKey, 0, KEY_QUERY_VALUE_, &key) != 0)
        return;
    if (g_RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)order, &bytes) == 0)
        order[bytes / sizeof(WCHAR)] = 0;
    else
        order[0] = 0;
    g_RegCloseKey(key);
}

static void CheckMru(void)
{
    static const WCHAR one[] = { 'o','n','e', 0 };
    static const WCHAR two[] = { 't','w','o', 0 };
    static const WCHAR expectedOrder[] = { 'a','b', 0 };
    MRUINFO_ info;
    HANDLE list;
    int addOne, addTwo, addOneAgain, count, length0, length1;
    WCHAR item0[32], item1[32], order[16];
    BOOL ok;

    if (!g_CreateMRUListW || !g_AddMRUStringW || !g_EnumMRUListW || !g_FreeMRUList) {
        Verdict(FALSE, "mru (functions missing)\r\n");
        return;
    }
    DeleteMruKey();
    info.cbSize = sizeof(info);
    info.uMax = 4;
    info.fFlags = MRU_STRING_;
    info.hKey = HKEY_CURRENT_USER_;
    info.lpszSubKey = kMruKey;
    info.lpfnCompare = NULL;
    list = g_CreateMRUListW(&info);
    if (list == NULL) { Verdict(FALSE, "mru (CreateMRUListW failed)\r\n"); DeleteMruKey(); return; }
    addOne = g_AddMRUStringW(list, one);
    addTwo = g_AddMRUStringW(list, two);
    addOneAgain = g_AddMRUStringW(list, one);                 /* back to the front */
    count = g_EnumMRUListW(list, -1, NULL, 0);
    item0[0] = item1[0] = 0;
    length0 = g_EnumMRUListW(list, 0, item0, sizeof(item0));
    length1 = g_EnumMRUListW(list, 1, item1, sizeof(item1));
    g_FreeMRUList(list);
    ReadMruOrder(order, 16);
    DeleteMruKey();

    ok = addOne >= 0 && addTwo >= 0 && addOneAgain == addOne && count == 2 &&
         SameWide(item0, one) && SameWide(item1, two) && SameWide(order, expectedOrder);
    Verdict(ok, "mru");
    EmitValue("add", addOne); EmitValue("", addTwo); EmitValue("again", addOneAgain);
    EmitValue("count", count); Emit(" first="); EmitWide(item0); EmitValue("length", length0);
    Emit(" second="); EmitWide(item1); EmitValue("length", length1);
    Emit(" MRUList="); EmitWide(order);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  shrestricted: SHRestricted(REST_NORUN) by the name and by the ordinal.
---------------------------------------------------------------------------*/
static void CheckShRestricted(HMODULE shell32)
{
    DWORD (WINAPI *byName)(DWORD);
    DWORD (WINAPI *byOrdinal)(DWORD);
    DWORD named, numbered;
    byName = shell32 ? (DWORD (WINAPI *)(DWORD))GetProcAddress(shell32, "SHRestricted") : NULL;
    byOrdinal = shell32 ? (DWORD (WINAPI *)(DWORD))GetProcAddress(shell32, ORDINAL_NAME(100)) : NULL;
    if (byName == NULL || byOrdinal == NULL) { Verdict(FALSE, "shrestricted (function missing)\r\n"); return; }
    named = byName(REST_NORUN_);
    numbered = byOrdinal(REST_NORUN_);
    Verdict(named == numbered, "shrestricted");
    EmitValue("REST_NORUN", (LONG)named); EmitValue("by-ordinal", (LONG)numbered);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  shared-<direction>: one DLL's SHAllocShared, the other's lock/unlock/free.

  Windows keeps a shared block as a page-file mapping that starts with a
  header of its own; SHLockShared maps it and returns the address after that
  header. Programs mix the two DLLs' names (Explorer sends blocks made by
  shell32, a program written for XP locks them through shlwapi), so both must
  use that one format. The DWORD just before the data -- the end of Windows'
  header -- is printed, so the two systems' runs can be compared.
---------------------------------------------------------------------------*/
static const char kSharedText[] = "ExWrapper shared block";

static void CheckSharedMemory(const char *direction,
                              PFN_SHALLOCSHARED_ allocate, PFN_SHLOCKSHARED_ lock,
                              PFN_SHUNLOCKSHARED_ unlock, PFN_SHFREESHARED_ release)
{
    DWORD processId = GetCurrentProcessId();
    DWORD size = sizeof(kSharedText), i, storedSize = 0;
    HANDLE block;
    const char *data;
    BOOL same = TRUE, unlocked, freed;

    if (allocate == NULL || lock == NULL || unlock == NULL || release == NULL) {
        Verdict(FALSE, "shared-"); Emit(direction); Emit(" (function missing)\r\n");
        return;
    }
    block = allocate(kSharedText, size, processId);
    data = block != NULL ? (const char *)lock(block, processId) : NULL;
    if (data != NULL) {
        for (i = 0; i < size; i++)
            if (data[i] != kSharedText[i]) same = FALSE;
        storedSize = ((const DWORD *)data)[-1];
    }
    unlocked = data != NULL ? unlock((PVOID)data) : FALSE;
    freed = block != NULL ? release(block, processId) : FALSE;
    Verdict(block != NULL && data != NULL && same && unlocked && freed, "shared-");
    Emit(direction);
    EmitValue("same-data", (LONG)same); EmitValue("dword-before-data", (LONG)storedSize);
    EmitValue("unlocked", (LONG)unlocked); EmitValue("freed", (LONG)freed);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  idlist: shell32's ID-list functions by their Windows XP names.
---------------------------------------------------------------------------*/
static void CheckIdLists(void)
{
    WCHAR windowsFolder[MAX_PATH];
    PVOID original = NULL, copy = NULL, last = NULL;
    UINT size = 0;
    BOOL equal = FALSE;
    if (g_ILCreateFromPathW == NULL || g_ILGetSize == NULL || g_ILClone == NULL ||
        g_ILIsEqual == NULL || g_ILFindLastID == NULL || g_ILFree == NULL ||
        GetWindowsDirectoryW(windowsFolder, MAX_PATH) == 0) {
        Verdict(FALSE, "idlist (function missing)\r\n");
        return;
    }
    original = g_ILCreateFromPathW(windowsFolder);
    if (original != NULL) {
        size = g_ILGetSize(original);
        copy = g_ILClone(original);
        equal = copy != NULL && g_ILIsEqual(original, copy);
        last = g_ILFindLastID(original);
    }
    /* A folder below a drive: at least the drive's and the folder's items
       plus the terminator; its last item is not the first. */
    Verdict(original != NULL && size > 2 && equal && last != NULL && last != original, "idlist");
    EmitValue("size", (LONG)size); EmitValue("clone-equal", (LONG)equal);
    EmitValue("last-item-offset", (LONG)((const BYTE *)last - (const BYTE *)original));
    Emit("\r\n");
    if (copy != NULL) g_ILFree(copy);
    if (original != NULL) g_ILFree(original);
}

/*---------------------------------------------------------------------------
  shalloc: the shell's task allocator by its names.
---------------------------------------------------------------------------*/
static void CheckShAlloc(void)
{
    BYTE *memory;
    if (g_SHAlloc == NULL || g_SHFree == NULL) { Verdict(FALSE, "shalloc (function missing)\r\n"); return; }
    memory = (BYTE *)g_SHAlloc(64);
    if (memory != NULL) { memory[0] = 0x5A; memory[63] = 0xA5; }
    Verdict(memory != NULL && memory[0] == 0x5A && memory[63] == 0xA5, "shalloc");
    Emit("\r\n");
    if (memory != NULL) g_SHFree(memory);
}

/*---------------------------------------------------------------------------
  strcmpc: shlwapi's code-point comparisons and IsCharSpaceW by their names.
---------------------------------------------------------------------------*/
static void CheckStrCmpC(void)
{
    static const WCHAR lowerAbc[] = { 'a','b','c', 0 };
    static const WCHAR lowerAbd[] = { 'a','b','d', 0 };
    static const WCHAR upperAbc[] = { 'A','B','C', 0 };
    int ordered, ignoringCase, exact;
    BOOL space, letter;
    if (g_StrCmpCW == NULL || g_StrCmpICW == NULL || g_IsCharSpaceW == NULL) {
        Verdict(FALSE, "strcmpc (function missing)\r\n");
        return;
    }
    ordered = g_StrCmpCW(lowerAbc, lowerAbd);
    ignoringCase = g_StrCmpICW(upperAbc, lowerAbc);
    exact = g_StrCmpCW(upperAbc, lowerAbc);
    space = g_IsCharSpaceW(' ');
    letter = g_IsCharSpaceW('a');
    Verdict(ordered < 0 && ignoringCase == 0 && exact < 0 && space && !letter, "strcmpc");
    EmitValue("abc-vs-abd", ordered < 0 ? -1 : ordered > 0 ? 1 : 0);
    EmitValue("ABC-vs-abc-ignoring-case", ignoringCase);
    EmitValue("ABC-vs-abc", exact < 0 ? -1 : exact > 0 ? 1 : 0);
    EmitValue("space", (LONG)space); EmitValue("letter", (LONG)letter);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  isuseranadmin: IsUserAnAdmin by its name, against the Administrators alias.
---------------------------------------------------------------------------*/
static void CheckIsUserAnAdmin(void)
{
    static const BYTE ntAuthority[6] = { 0, 0, 0, 0, 0, 5 };
    PVOID administrators = NULL;
    BOOL member = FALSE, checked = FALSE, answer;
    if (g_IsUserAnAdmin == NULL || g_AllocateAndInitializeSid == NULL ||
        g_CheckTokenMembership == NULL || g_FreeSid == NULL) {
        Verdict(FALSE, "isuseranadmin (function missing)\r\n");
        return;
    }
    /* S-1-5-32-544: SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS. */
    if (g_AllocateAndInitializeSid(ntAuthority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &administrators)) {
        checked = g_CheckTokenMembership(NULL, administrators, &member);
        g_FreeSid(administrators);
    }
    answer = g_IsUserAnAdmin();
    Verdict(checked && (answer != FALSE) == (member != FALSE), "isuseranadmin");
    EmitValue("IsUserAnAdmin", (LONG)answer); EmitValue("Administrators-member", (LONG)member);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  excomctl-<function>: ExComctl's forwarders land on comctl32's own code.
---------------------------------------------------------------------------*/
static void CheckExComctlForwarders(HMODULE comctl32)
{
    static const WCHAR exComctlName[] = { 'E','x','C','o','m','c','t','l','.','d','l','l', 0 };
    /* GetWindowSubclass (411) is forwarded too, unnamed in comctl32. */
    static const NAMED_ORDINAL getWindowSubclass = { "GetWindowSubclass", 411, NULL };
    HMODULE exComctl = LoadLibraryW(exComctlName);
    DWORD i;
    if (exComctl == NULL) {
        Emit("XPNAMES: INFO no ExComctl.dll here (Windows XP) -- its forwarder checks skipped\r\n");
        return;
    }
    for (i = 0; i <= COUNT_OF(kComctl32Names); i++) {
        const NAMED_ORDINAL *entry = i < COUNT_OF(kComctl32Names) ? &kComctl32Names[i] : &getWindowSubclass;
        FARPROC forwarded = GetProcAddress(exComctl, entry->name);
        FARPROC genuine = comctl32 ? GetProcAddress(comctl32, ORDINAL_NAME(entry->ordinal)) : NULL;
        Verdict(forwarded != NULL && forwarded == genuine, "excomctl-");
        Emit(entry->name);
        Emit(" -> "); EmitHex((DWORD)(ULONG_PTR)forwarded);
        Emit(" comctl32 #"); EmitDecimal(entry->ordinal); Emit(" = "); EmitHex((DWORD)(ULONG_PTR)genuine);
        Emit("\r\n");
    }
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
void __stdcall start(void)
{
    HMODULE comctl32 = LoadLibraryW(kComctl32);
    HMODULE shell32 = LoadLibraryW(kShell32);
    HMODULE user32 = LoadLibraryW(kUser32);
    HMODULE advapi32 = LoadLibraryW(kAdvapi32);
    HMODULE shlwapi = LoadLibraryW(kShlwapi);

    Emit("XPNAMES: START comctl32 at "); EmitHex((DWORD)(ULONG_PTR)comctl32);
    Emit(" shell32 at "); EmitHex((DWORD)(ULONG_PTR)shell32);
    Emit("\r\n");
    if (user32 != NULL) {
        *(FARPROC *)&g_RegisterClassW = GetProcAddress(user32, "RegisterClassW");
        *(FARPROC *)&g_CreateWindowExW = GetProcAddress(user32, "CreateWindowExW");
        *(FARPROC *)&g_DestroyWindow = GetProcAddress(user32, "DestroyWindow");
        *(FARPROC *)&g_SendMessageW = GetProcAddress(user32, "SendMessageW");
        *(FARPROC *)&g_DefWindowProcW = GetProcAddress(user32, "DefWindowProcW");
    }
    if (advapi32 != NULL) {
        *(FARPROC *)&g_RegOpenKeyExW = GetProcAddress(advapi32, "RegOpenKeyExW");
        *(FARPROC *)&g_RegQueryValueExW = GetProcAddress(advapi32, "RegQueryValueExW");
        *(FARPROC *)&g_RegCloseKey = GetProcAddress(advapi32, "RegCloseKey");
        *(FARPROC *)&g_RegDeleteKeyW = GetProcAddress(advapi32, "RegDeleteKeyW");
        *(FARPROC *)&g_AllocateAndInitializeSid = GetProcAddress(advapi32, "AllocateAndInitializeSid");
        *(FARPROC *)&g_CheckTokenMembership = GetProcAddress(advapi32, "CheckTokenMembership");
        *(FARPROC *)&g_FreeSid = GetProcAddress(advapi32, "FreeSid");
    }
    /* GetWindowSubclass (411) is unnamed on Windows XP too: by ordinal. */
    if (comctl32 != NULL)
        *(FARPROC *)&g_GetWindowSubclass = GetProcAddress(comctl32, ORDINAL_NAME(411));

    CheckNames(comctl32, "comctl32", kComctl32Names, COUNT_OF(kComctl32Names));
    CheckNames(shell32, "shell32", kShell32Names, COUNT_OF(kShell32Names));
    CheckNames(shlwapi, "shlwapi", kShlwapiNames, COUNT_OF(kShlwapiNames));
    CheckSubclassing();
    CheckDpa();
    CheckDsa();
    CheckStrSetPtr();
    CheckMru();
    CheckShRestricted(shell32);
    CheckSharedMemory("shlwapi-to-shell32", g_ShlwapiSHAllocShared, g_Shell32SHLockShared,
                      g_Shell32SHUnlockShared, g_Shell32SHFreeShared);
    CheckSharedMemory("shell32-to-shlwapi", g_Shell32SHAllocShared, g_ShlwapiSHLockShared,
                      g_ShlwapiSHUnlockShared, g_ShlwapiSHFreeShared);
    CheckIdLists();
    CheckShAlloc();
    CheckStrCmpC();
    CheckIsUserAnAdmin();
    CheckExComctlForwarders(comctl32);

    Emit("XPNAMES: RESULT pass="); EmitDecimal(g_passed);
    Emit(" fail="); EmitDecimal(g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
