/*===========================================================================
  sysparamtest.c -- SYSPARAM.EXE: on-target test of what Windows XP's user32
                    added that the Text Services Framework and WPF ask of it:

    1. SystemParametersInfo's six per-user DWORD parameters, actions
       0x2008..0x2013 (ClickLockTime, the font-smoothing type, contrast and
       orientation, the focus border width and height): the GET rules
       (uiParam 0, a place for the value), the SET rules (the value in
       pvParam, uiParam 0, the two checked values), GDI's own contrast behind
       a contrast of 0, the REG_DWORD SPIF_UPDATEINIFILE stores under
       HKEY_CURRENT_USER\Control Panel\Desktop and the WM_SETTINGCHANGE
       SPIF_SENDCHANGE broadcasts with it (wParam the action, lParam an empty
       section name). Every value is put back as it was, the registry too.
    2. IsWindowInDestroy: 0 for a window, 0x80 from the moment DestroyWindow
       starts on it (its WM_DESTROY and WM_NCDESTROY), 0 with
       ERROR_INVALID_WINDOW_HANDLE once it is gone or for no window.

  On Windows 2000 the answers come from ExUser through the augmented user32
  (modules/exuser/exuser_sysparams.c, exuser_windowstate.c); on Windows XP
  SP3 from its own user32 and win32k -- the expected answers are Windows
  XP's, measured there.

  One "SYSPARAM: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "SYSPARAM: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

typedef HANDLE HWND;
typedef HANDLE HKEY;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY, LPCWSTR);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define HKEY_CURRENT_USER_          ((HKEY)(ULONG_PTR)0x80000001)
#define KEY_QUERY_VALUE_            0x0001
#define KEY_SET_VALUE_              0x0002
#define REG_DWORD_                  4

#define ERROR_INVALID_PARAMETER_    87UL
#define ERROR_NOACCESS_             998UL
#define ERROR_INVALID_WINDOW_HANDLE_ 1400UL

#define SPIF_UPDATEINIFILE_         0x0001
#define SPIF_SENDCHANGE_            0x0002
#define WM_DESTROY_                 0x0002
#define WM_NCDESTROY_               0x0082
#define WM_SETTINGCHANGE_           0x001A
#define WFINDESTROY_                0x80

typedef struct { UINT style; PVOID proc; int classExtra, windowExtra; HANDLE instance, icon, cursor, brush;
                 LPCWSTR menuName, className; } TEST_WNDCLASSW;

typedef BOOL (WINAPI *PFN_SystemParametersInfoW)(UINT, UINT, PVOID, UINT);
typedef BOOL (WINAPI *PFN_IsWindowInDestroy)(HWND);
typedef WORD (WINAPI *PFN_RegisterClassW)(const TEST_WNDCLASSW *);
typedef HWND (WINAPI *PFN_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE,
                                           HANDLE, PVOID);
typedef BOOL (WINAPI *PFN_DestroyWindow)(HWND);
typedef LONG_PTR (WINAPI *PFN_DefWindowProcW)(HWND, UINT, ULONG_PTR, LONG_PTR);

static PFN_SystemParametersInfoW pSystemParametersInfoW;
static PFN_IsWindowInDestroy     pIsWindowInDestroy;
static PFN_RegisterClassW        pRegisterClassW;
static PFN_CreateWindowExW       pCreateWindowExW;
static PFN_DestroyWindow         pDestroyWindow;
static PFN_DefWindowProcW        pDefWindowProcW;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static const char *g_prefix = "SYSPARAM: ";

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = L"COM1";
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE_);
    while (text[length] != 0) length++;
    if (console != NULL && console != INVALID_HANDLE_VALUE_) WriteFile(console, text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Check(BOOL passed, const char *check, UINT action, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(g_prefix);
    Emit(passed ? "PASS " : "FAIL ");
    Emit(check);
    if (action != 0) { Emit(" ["); EmitHex(action); Emit("]"); }
    Emit(" ");
    EmitHex(value);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  The registry value behind a parameter (Control Panel\Desktop).
---------------------------------------------------------------------------*/
static BOOL ReadDesktopDword(const WCHAR *name, DWORD *value, DWORD *type)
{
    HKEY key;
    DWORD size = sizeof(*value);
    LONG status;
    *type = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, L"Control Panel\\Desktop", 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    status = RegQueryValueExW(key, name, NULL, type, (BYTE *)value, &size);
    RegCloseKey(key);
    return status == 0 && size == sizeof(*value);
}

/* Put the registry value back as it was found: the DWORD, or no value. */
static void RestoreDesktopDword(const WCHAR *name, BOOL existed, DWORD value)
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER_, L"Control Panel\\Desktop", 0, KEY_SET_VALUE_, &key) != 0) return;
    if (existed) RegSetValueExW(key, name, 0, REG_DWORD_, (const BYTE *)&value, sizeof(value));
    else         RegDeleteValueW(key, name);
    RegCloseKey(key);
}

/*---------------------------------------------------------------------------
  1. The six DWORD parameters.
---------------------------------------------------------------------------*/
typedef struct {
    UINT         GetAction;
    const WCHAR *ValueName;
    DWORD        AcceptedValue;     /* a SET Windows XP accepts           */
    DWORD        RefusedValue;      /* one it refuses, or 0: none refused  */
} PARAMETER_CASE;

static const PARAMETER_CASE kParameters[] = {
    { 0x2008, L"ClickLockTime",            0x7FFFFFFF, 0 },
    { 0x200A, L"FontSmoothingType",        3,          5 },
    { 0x200C, L"FontSmoothingGamma",       0xFFFFFFFF, 0 },
    { 0x200E, L"FocusBorderWidth",         5,          0 },
    { 0x2010, L"FocusBorderHeight",        0,          0 },
    { 0x2012, L"FontSmoothingOrientation", 0,          2 },
};
#define PARAMETER_COUNT (sizeof(kParameters) / sizeof(kParameters[0]))

static UINT  g_expectedSettingAction;
static DWORD g_settingChangeCount;
static BOOL  g_settingChangeSectionEmpty;

static LONG_PTR WINAPI SettingWindowProc(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam)
{
    if (message == WM_SETTINGCHANGE_ && wParam == g_expectedSettingAction) {
        g_settingChangeCount++;
        g_settingChangeSectionEmpty = lParam != 0 && *(const WCHAR *)lParam == 0;
    }
    return pDefWindowProcW(window, message, wParam, lParam);
}

static void TestParameter(const PARAMETER_CASE *test, HWND window)
{
    UINT getAction = test->GetAction, setAction = test->GetAction + 1;
    DWORD original = 0xDEADBEEF, now, registryValue = 0, registryType = 0, error;
    BOOL ok, registryExisted;

    /* GET rules */
    SetLastError(0);
    ok = pSystemParametersInfoW(getAction, 0, &original, 0);
    Check(ok, "get", getAction, original);
    now = 0xDEADBEEF; SetLastError(0);
    ok = pSystemParametersInfoW(getAction, 5, &now, 0); error = GetLastError();
    Check(!ok && error == ERROR_INVALID_PARAMETER_ && now == 0xDEADBEEF, "get-uiparam", getAction, error);
    SetLastError(0);
    ok = pSystemParametersInfoW(getAction, 0, NULL, 0); error = GetLastError();
    Check(!ok && error == ERROR_NOACCESS_, "get-null", getAction, error);
    now = 0xDEADBEEF;
    ok = pSystemParametersInfoW(getAction, 0, &now, 0x80);
    Check(ok && now == original, "get-flags-ignored", getAction, now);

    /* SET rules (the session's value only: no flags) */
    ok = pSystemParametersInfoW(setAction, 0, (PVOID)(ULONG_PTR)test->AcceptedValue, 0);
    now = 0xDEADBEEF; pSystemParametersInfoW(getAction, 0, &now, 0);
    Check(ok && now == test->AcceptedValue, "set", setAction, now);
    if (test->RefusedValue != 0) {
        SetLastError(0);
        ok = pSystemParametersInfoW(setAction, 0, (PVOID)(ULONG_PTR)test->RefusedValue, 0); error = GetLastError();
        now = 0xDEADBEEF; pSystemParametersInfoW(getAction, 0, &now, 0);
        Check(!ok && error == ERROR_INVALID_PARAMETER_ && now == test->AcceptedValue, "set-refused", setAction, error);
    }
    SetLastError(0);
    ok = pSystemParametersInfoW(setAction, 2, (PVOID)(ULONG_PTR)test->AcceptedValue, 0); error = GetLastError();
    Check(!ok && error == ERROR_INVALID_PARAMETER_, "set-uiparam", setAction, error);
    if (getAction == 0x200C) {
        /* a contrast of 0 shows GDI's own contrast, which the SET set to 0 too */
        ok = pSystemParametersInfoW(setAction, 0, (PVOID)0, 0);
        now = 0xDEADBEEF; pSystemParametersInfoW(getAction, 0, &now, 0);
        Check(ok && now == 0, "set-contrast-zero", setAction, now);
    }

    /* SPIF_UPDATEINIFILE | SPIF_SENDCHANGE: the REG_DWORD and the broadcast */
    registryExisted = ReadDesktopDword(test->ValueName, &registryValue, &registryType);
    g_expectedSettingAction = setAction;
    g_settingChangeCount = 0;
    g_settingChangeSectionEmpty = FALSE;
    ok = pSystemParametersInfoW(setAction, 0, (PVOID)(ULONG_PTR)1, SPIF_UPDATEINIFILE_ | SPIF_SENDCHANGE_);
    {
        DWORD stored = 0, type = 0;
        BOOL found = ReadDesktopDword(test->ValueName, &stored, &type);
        Check(ok && found && type == REG_DWORD_ && stored == 1, "set-persist", setAction, stored);
    }
    Check(g_settingChangeCount == 1 && g_settingChangeSectionEmpty, "settingchange", setAction, g_settingChangeCount);
    (void)window;

    /* put everything back */
    pSystemParametersInfoW(setAction, 0, (PVOID)(ULONG_PTR)original, 0);
    RestoreDesktopDword(test->ValueName, registryExisted, registryValue);
    now = 0xDEADBEEF; pSystemParametersInfoW(getAction, 0, &now, 0);
    Check(now == original, "restored", getAction, now);
}

/*---------------------------------------------------------------------------
  2. IsWindowInDestroy.
---------------------------------------------------------------------------*/
static BOOL  g_destroyTracking;
static DWORD g_inDestroyAtDestroy = 0xDEADBEEF, g_inDestroyAtNcDestroy = 0xDEADBEEF;

static LONG_PTR WINAPI DestroyWindowProc(HWND window, UINT message, ULONG_PTR wParam, LONG_PTR lParam)
{
    if (g_destroyTracking && message == WM_DESTROY_)   g_inDestroyAtDestroy = (DWORD)pIsWindowInDestroy(window);
    if (g_destroyTracking && message == WM_NCDESTROY_) g_inDestroyAtNcDestroy = (DWORD)pIsWindowInDestroy(window);
    return pDefWindowProcW(window, message, wParam, lParam);
}

static void TestIsWindowInDestroy(HANDLE instance)
{
    TEST_WNDCLASSW windowClass;
    HWND window;
    DWORD answer, error;
    BYTE *bytes = (BYTE *)&windowClass;
    unsigned i;
    for (i = 0; i < sizeof(windowClass); i++) bytes[i] = 0;
    windowClass.proc = (PVOID)DestroyWindowProc;
    windowClass.instance = instance;
    windowClass.className = L"ExSysParamDestroyTest";
    pRegisterClassW(&windowClass);
    window = pCreateWindowExW(0, L"ExSysParamDestroyTest", L"", 0x00CF0000, 0, 0, 50, 50, NULL, NULL, instance, NULL);
    Check(window != NULL, "destroy-window-created", 0, 0);
    if (window == NULL) return;
    answer = (DWORD)pIsWindowInDestroy(window);
    Check(answer == 0, "in-destroy-before", 0, answer);
    g_destroyTracking = TRUE;
    pDestroyWindow(window);
    g_destroyTracking = FALSE;
    Check(g_inDestroyAtDestroy == WFINDESTROY_, "in-destroy-wm-destroy", 0, g_inDestroyAtDestroy);
    Check(g_inDestroyAtNcDestroy == WFINDESTROY_, "in-destroy-wm-ncdestroy", 0, g_inDestroyAtNcDestroy);
    SetLastError(0);
    answer = (DWORD)pIsWindowInDestroy(window); error = GetLastError();
    Check(answer == 0 && error == ERROR_INVALID_WINDOW_HANDLE_, "in-destroy-after", 0, error);
    SetLastError(0);
    answer = (DWORD)pIsWindowInDestroy(NULL); error = GetLastError();
    Check(answer == 0 && error == ERROR_INVALID_WINDOW_HANDLE_, "in-destroy-null", 0, error);
}

/*---------------------------------------------------------------------------
  Entry point.
---------------------------------------------------------------------------*/
void start(void)
{
    static const WCHAR user32Name[] = L"user32.dll";
    HMODULE user32 = LoadLibraryW(user32Name);
    HANDLE instance = GetModuleHandleW(NULL);
    TEST_WNDCLASSW windowClass;
    HWND window = NULL;
    unsigned i;
    BYTE *bytes = (BYTE *)&windowClass;

    pSystemParametersInfoW = (PFN_SystemParametersInfoW)GetProcAddress(user32, "SystemParametersInfoW");
    pIsWindowInDestroy     = (PFN_IsWindowInDestroy)GetProcAddress(user32, "IsWindowInDestroy");
    pRegisterClassW        = (PFN_RegisterClassW)GetProcAddress(user32, "RegisterClassW");
    pCreateWindowExW       = (PFN_CreateWindowExW)GetProcAddress(user32, "CreateWindowExW");
    pDestroyWindow         = (PFN_DestroyWindow)GetProcAddress(user32, "DestroyWindow");
    pDefWindowProcW        = (PFN_DefWindowProcW)GetProcAddress(user32, "DefWindowProcW");

    if (pSystemParametersInfoW == NULL || pIsWindowInDestroy == NULL || pRegisterClassW == NULL ||
        pCreateWindowExW == NULL || pDestroyWindow == NULL || pDefWindowProcW == NULL) {
        Check(FALSE, "imports", 0, 0);
    } else {
        /* a top-level window of this thread receives the broadcasts */
        for (i = 0; i < sizeof(windowClass); i++) bytes[i] = 0;
        windowClass.proc = (PVOID)SettingWindowProc;
        windowClass.instance = instance;
        windowClass.className = L"ExSysParamSettingTest";
        pRegisterClassW(&windowClass);
        window = pCreateWindowExW(0, L"ExSysParamSettingTest", L"", 0x00CF0000, 0, 0, 50, 50, NULL, NULL,
                                  instance, NULL);
        for (i = 0; i < PARAMETER_COUNT; i++) TestParameter(&kParameters[i], window);
        if (window != NULL) pDestroyWindow(window);
        TestIsWindowInDestroy(instance);
    }

    Emit(g_prefix); Emit("RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
