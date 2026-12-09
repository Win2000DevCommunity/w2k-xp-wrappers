/*===========================================================================
 * officesmoke.c -- on-target start-up test of the installed Office 2010
 * applications on Windows 2000 + ExWrapper.
 *
 * WHAT IT ANSWERS
 *   "Does each Office application start and run on this machine?" -- started
 *   the way a user starts it: a plain CreateProcess from an ordinary user32
 *   process, which is what Explorer and the Start menu do. This tool relaxes,
 *   spoofs or injects nothing itself; whatever lets a program start has to come
 *   from the installed system (ExCompat's launch gate and Side-by-Side layer,
 *   the ExWrapper modules, the augmented system DLLs).
 *
 * USAGE
 *   officesmoke.exe <Office14 folder> [seconds per application]
 *   officesmoke.exe /load <DLL path>
 *
 *   The first form starts each Office application found in the folder in turn
 *   and reports, per application, one verdict:
 *     STARTED      idle in its message loop with a visible window of its own,
 *                  and still running a stability interval later
 *     EXITED       ended by itself before that (exit status decoded: missing
 *                  DLL, missing entry point, DLL initialisation failure, crash)
 *     NOT-STARTED  CreateProcess refused the image (Win32 error decoded)
 *     TIMEOUT      still running without reaching an idle visible window
 *   followed by the application's visible windows (class, title, and the text
 *   of any dialog). Message boxes raised meanwhile by OTHER processes are read
 *   and reported verbatim too -- above all the loader's hard-error boxes ("The
 *   procedure entry point ... could not be located in the dynamic link library
 *   ..."), which csrss displays on the failing program's behalf and which name
 *   the missing DLL or function in the system's own language -- and then
 *   dismissed so the run goes on, with their check boxes cleared first (Office's
 *   crash reporter would otherwise restart the program that crashed: see
 *   ClearCheckedBoxes). Each started application is closed again
 *   (WM_CLOSE to its windows, terminated only if it does not close in time).
 *
 *   The second form loads one DLL the way COM loads an in-process server
 *   (LoadLibraryEx with LOAD_WITH_ALTERED_SEARCH_PATH) and lists every module
 *   the load brought in with its full path -- e.g. which msvcr90.dll Office's
 *   WMI provider OSPPWMI.DLL resolved to through Side-by-Side. A load that fails
 *   on a missing DLL or entry point is reported with the loader's own message
 *   box text (read and answered while the load waits on it).
 *
 * OUTPUT
 *   Console and COM1, one "OSMOKE: " line per fact, UTF-8 (titles and message
 *   texts are reported in whatever language the system shows them). The exit
 *   code is the number of applications (or DLLs) that failed: 0 means all well.
 *
 * Freestanding (no C runtime), like the other on-target tests; links kernel32
 * and user32 -- and so, like every user32 program, receives ExCompat.
 *===========================================================================*/
#include "excore.h"

typedef PVOID HWND;
typedef ULONG_PTR WPARAM;
typedef BOOL (WINAPI *WNDENUMPROC)(HWND window, LPARAM context);

typedef struct {
    DWORD  cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD  dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD   wShowWindow, cbReserved2;
    BYTE  *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} OSM_STARTUPINFOW;

typedef struct {
    HANDLE hProcess, hThread;
    DWORD  dwProcessId, dwThreadId;
} OSM_PROCESS_INFORMATION;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID,
                                                    LPCWSTR, OSM_STARTUPINFOW *, OSM_PROCESS_INFORMATION *);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR, HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, PBOOL);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, DWORD (WINAPI *)(PVOID), PVOID, DWORD, PDWORD);

__declspec(dllimport) BOOL    WINAPI EnumWindows(WNDENUMPROC, LPARAM);
__declspec(dllimport) BOOL    WINAPI EnumChildWindows(HWND, WNDENUMPROC, LPARAM);
__declspec(dllimport) BOOL    WINAPI IsWindowVisible(HWND);
__declspec(dllimport) BOOL    WINAPI IsWindow(HWND);
__declspec(dllimport) int     WINAPI GetWindowTextW(HWND, LPWSTR, int);
__declspec(dllimport) int     WINAPI GetClassNameW(HWND, LPWSTR, int);
__declspec(dllimport) DWORD   WINAPI GetWindowThreadProcessId(HWND, PDWORD);
__declspec(dllimport) BOOL    WINAPI PostMessageW(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) LONG_PTR WINAPI SendMessageTimeoutW(HWND, UINT, WPARAM, LPARAM, UINT, UINT, ULONG_PTR *);
__declspec(dllimport) LONG    WINAPI GetWindowLongW(HWND, int);
__declspec(dllimport) int     WINAPI GetDlgCtrlID(HWND);
__declspec(dllimport) DWORD   WINAPI WaitForInputIdle(HANDLE, DWORD);

#define OSM_GENERIC_WRITE              0x40000000u
#define OSM_FILE_SHARE_READ_WRITE      0x00000003u
#define OSM_OPEN_EXISTING              3u
#define OSM_STD_OUTPUT_HANDLE          ((DWORD)-11)
#define OSM_INVALID_HANDLE             ((HANDLE)(LONG_PTR)-1)
#define OSM_INVALID_FILE_ATTRIBUTES    0xFFFFFFFFu
#define OSM_CP_UTF8                    65001u
#define OSM_WAIT_OBJECT_0              0u
#define OSM_WAIT_TIMEOUT               258u
#define OSM_STILL_ACTIVE               259u
#define OSM_LOAD_WITH_ALTERED_SEARCH_PATH 0x00000008u
#define OSM_WM_CLOSE                   0x0010u
#define OSM_WM_COMMAND                 0x0111u
#define OSM_IDOK                       1u
/* Check boxes in a foreign dialog (see ClearCheckedBoxes). */
#define OSM_GWL_STYLE                  (-16)
#define OSM_BS_TYPEMASK                0x0000000Fu
#define OSM_BS_CHECKBOX                0x00000002u
#define OSM_BS_AUTOCHECKBOX            0x00000003u
#define OSM_BS_3STATE                  0x00000005u
#define OSM_BS_AUTO3STATE              0x00000006u
#define OSM_BM_GETCHECK                0x00F0u
#define OSM_BM_SETCHECK                0x00F1u
#define OSM_BST_UNCHECKED              0u
#define OSM_BN_CLICKED                 0u
#define OSM_SMTO_ABORTIFHUNG           0x0002u
#define OSM_SEND_TIMEOUT_MS            5000u

/* Timing (milliseconds). Generous on purpose: an Office application's first
   start configures the user's settings through Windows Installer, and the test
   machines are emulated. */
#define OSM_DEFAULT_START_SECONDS      300u
#define OSM_STABILITY_MS               20000u   /* must keep running this long once idle   */
#define OSM_POLL_MS                    1000u
#define OSM_CLOSE_WAIT_MS              60000u
#define OSM_POPUP_DISMISS_WAIT_MS      2000u

#define OSM_MAX_WINDOWS                2048u    /* top-level windows tracked per snapshot  */
#define OSM_MAX_REPORTED_POPUPS        64u
#define OSM_TEXT_CHARS                 1024u
#define OSM_PATH_CHARS                 1024u

/*===========================================================================
  Output: every line goes, whole, to the console (or the file it is redirected
  to) and to COM1 (the test harness's serial log), as UTF-8.
===========================================================================*/
static HANDLE g_console = OSM_INVALID_HANDLE;
static HANDLE g_serialPort = OSM_INVALID_HANDLE;
static char   g_line[4096];
static ULONG  g_lineLength;

static void LineAppend(const char *text)
{
    while (*text != 0 && g_lineLength < sizeof(g_line) - 3) g_line[g_lineLength++] = *text++;
}

static void LineAppendWide(const WCHAR *text)
{
    static char encoded[3 * OSM_TEXT_CHARS + 4];   /* static: the tool is single-threaded */
    int   bytes, i;
    if (text == NULL) return;
    bytes = WideCharToMultiByte(OSM_CP_UTF8, 0, text, -1, encoded, (int)sizeof(encoded) - 1, NULL, NULL);
    if (bytes <= 0) return;
    encoded[bytes] = 0;
    for (i = 0; i < bytes; i++)                 /* keep one fact on one line */
        if (encoded[i] == '\r' || encoded[i] == '\n' || encoded[i] == '\t') encoded[i] = ' ';
    LineAppend(encoded);
}

static void LineAppendHex(DWORD value)
{
    char digits[11];
    int  i;
    digits[0] = '0'; digits[1] = 'x';
    for (i = 0; i < 8; i++) {
        DWORD nibble = (value >> ((7 - i) * 4)) & 0xF;
        digits[2 + i] = (char)(nibble < 10 ? '0' + nibble : 'a' + nibble - 10);
    }
    digits[10] = 0;
    LineAppend(digits);
}

static void LineAppendDecimal(DWORD value)
{
    char digits[12];
    int  position = 11;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    LineAppend(digits + position);
}

static void LineBegin(void)
{
    g_lineLength = 0;
    LineAppend("OSMOKE: ");
}

static void LineEnd(void)
{
    DWORD written;
    g_line[g_lineLength++] = '\r';
    g_line[g_lineLength++] = '\n';
    if (g_console != OSM_INVALID_HANDLE && g_console != NULL)
        WriteFile(g_console, g_line, g_lineLength, &written, NULL);
    if (g_serialPort != OSM_INVALID_HANDLE)
        WriteFile(g_serialPort, g_line, g_lineLength, &written, NULL);
    g_lineLength = 0;
}

static void Say(const char *text)
{
    LineBegin(); LineAppend(text); LineEnd();
}

/*===========================================================================
  Small string helpers (no C runtime).
===========================================================================*/
static ULONG WideLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

static WCHAR WideLower(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c;
}

static BOOL WideEqualNoCase(const WCHAR *left, const WCHAR *right)
{
    while (*left != 0 && WideLower(*left) == WideLower(*right)) { left++; right++; }
    return *left == 0 && *right == 0;
}

/* Join a folder and a file name into `out` (capacity in characters). */
static BOOL JoinPath(WCHAR *out, ULONG capacity, const WCHAR *folder, const WCHAR *fileName)
{
    ULONG folderLength = WideLength(folder), nameLength = WideLength(fileName), position = 0, i;
    BOOL  needSeparator = folderLength > 0 && folder[folderLength - 1] != '\\' && folder[folderLength - 1] != '/';
    if (folderLength + (needSeparator ? 1 : 0) + nameLength + 1 > capacity) return FALSE;
    for (i = 0; i < folderLength; i++) out[position++] = folder[i];
    if (needSeparator) out[position++] = '\\';
    for (i = 0; i < nameLength; i++) out[position++] = fileName[i];
    out[position] = 0;
    return TRUE;
}

/* Copy the next command-line argument (quotes removed) into `out`; advances
   *cursor. FALSE when there are no more arguments. */
static BOOL NextArgument(const WCHAR **cursor, WCHAR *out, ULONG capacity)
{
    const WCHAR *p = *cursor;
    ULONG length = 0;
    BOOL  quoted = FALSE;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == 0) { *cursor = p; return FALSE; }
    while (*p != 0 && (quoted || (*p != ' ' && *p != '\t'))) {
        if (*p == '"') quoted = !quoted;
        else if (length + 1 < capacity) out[length++] = *p;
        p++;
    }
    out[length] = 0;
    *cursor = p;
    return TRUE;
}

static DWORD ParseDecimal(const WCHAR *text, DWORD fallback)
{
    DWORD value = 0;
    if (*text == 0) return fallback;
    for (; *text != 0; text++) {
        if (*text < '0' || *text > '9') return fallback;
        value = value * 10 + (DWORD)(*text - '0');
    }
    return value == 0 ? fallback : value;
}

/*===========================================================================
  Meanings of the statuses and errors a failed start produces.
===========================================================================*/
static const char *DescribeExitStatus(DWORD status)
{
    switch (status) {
    case 0x00000000u: return "exited normally (status 0)";
    case 0xC0000135u: return "STATUS_DLL_NOT_FOUND: a DLL it imports was not found";
    case 0xC0000139u: return "STATUS_ENTRYPOINT_NOT_FOUND: a function it imports was not found";
    case 0xC0000142u: return "STATUS_DLL_INIT_FAILED: a DLL's initialisation failed";
    case 0xC000007Bu: return "STATUS_INVALID_IMAGE_FORMAT: an image could not be loaded";
    case 0xC0000005u: return "STATUS_ACCESS_VIOLATION: crashed";
    case 0xC00000FDu: return "STATUS_STACK_OVERFLOW: crashed";
    case 0xC0000409u: return "STATUS_STACK_BUFFER_OVERRUN: stack cookie check failed";
    case 0xC000001Du: return "STATUS_ILLEGAL_INSTRUCTION: crashed";
    case 0x80000003u: return "STATUS_BREAKPOINT: hit a breakpoint";
    case 0xC06D007Eu: return "delay-load: a DLL was not found";
    case 0xC06D007Fu: return "delay-load: a function was not found";
    case 0xC0000017u: return "STATUS_NO_MEMORY";
    case 0xE06D7363u: return "unhandled C++ exception";
    default:          return "exit status";
    }
}

static const char *DescribeCreateError(DWORD error)
{
    switch (error) {
    case 2:   return "ERROR_FILE_NOT_FOUND";
    case 3:   return "ERROR_PATH_NOT_FOUND";
    case 5:   return "ERROR_ACCESS_DENIED";
    case 193: return "ERROR_BAD_EXE_FORMAT: this process's launch gate refused the image's subsystem version";
    case 216: return "ERROR_EXE_MACHINE_TYPE_MISMATCH";
    case 14001: return "ERROR_SXS_CANT_GEN_ACTCTX";
    default:  return "Win32 error";
    }
}

/*===========================================================================
  Top-level window snapshots.
===========================================================================*/
typedef struct {
    HWND  handles[OSM_MAX_WINDOWS];
    ULONG count;
} OSM_WINDOW_SET;

static OSM_WINDOW_SET g_windowsBeforeLaunch;   /* every top-level window before the start */
static OSM_WINDOW_SET g_currentWindows;        /* the latest snapshot                     */
static HWND           g_reportedPopups[OSM_MAX_REPORTED_POPUPS];
static ULONG          g_reportedPopupCount;

static BOOL WINAPI CollectWindow(HWND window, LPARAM context)
{
    OSM_WINDOW_SET *set = (OSM_WINDOW_SET *)context;
    if (set->count < OSM_MAX_WINDOWS) set->handles[set->count++] = window;
    return TRUE;
}

static void SnapshotWindows(OSM_WINDOW_SET *set)
{
    set->count = 0;
    EnumWindows(CollectWindow, (LPARAM)set);
}

static BOOL WindowSetContains(const OSM_WINDOW_SET *set, HWND window)
{
    ULONG i;
    for (i = 0; i < set->count; i++) if (set->handles[i] == window) return TRUE;
    return FALSE;
}

static DWORD WindowProcessId(HWND window)
{
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    return processId;
}

/* The texts of a dialog's static controls (a message box's message), joined. */
typedef struct {
    WCHAR text[OSM_TEXT_CHARS];
    ULONG length;
} OSM_DIALOG_TEXT;

static BOOL WINAPI CollectStaticText(HWND child, LPARAM context)
{
    static const WCHAR kStatic[] = L"Static";
    static WCHAR text[OSM_TEXT_CHARS];
    OSM_DIALOG_TEXT *collected = (OSM_DIALOG_TEXT *)context;
    WCHAR className[64];
    int   length, i;
    if (GetClassNameW(child, className, 64) <= 0 || !WideEqualNoCase(className, kStatic)) return TRUE;
    length = GetWindowTextW(child, text, OSM_TEXT_CHARS);
    if (length <= 0) return TRUE;
    if (collected->length != 0 && collected->length + 3 < OSM_TEXT_CHARS) {
        collected->text[collected->length++] = ' ';
        collected->text[collected->length++] = '|';
        collected->text[collected->length++] = ' ';
    }
    for (i = 0; i < length && collected->length + 1 < OSM_TEXT_CHARS; i++)
        collected->text[collected->length++] = text[i];
    collected->text[collected->length] = 0;
    return TRUE;
}

/* When a dialog has no static text (Office's own alerts draw their message
   in controls of their own), name its child windows instead -- class and,
   where there is one, text -- so the report still tells what the dialog is. */
static BOOL WINAPI CollectChildDescription(HWND child, LPARAM context)
{
    static WCHAR text[OSM_TEXT_CHARS];
    OSM_DIALOG_TEXT *collected = (OSM_DIALOG_TEXT *)context;
    WCHAR className[64];
    int   length, i, classLength;
    if ((classLength = GetClassNameW(child, className, 64)) <= 0) return TRUE;
    length = GetWindowTextW(child, text, OSM_TEXT_CHARS);
    if (collected->length != 0 && collected->length + 3 < OSM_TEXT_CHARS) {
        collected->text[collected->length++] = ' ';
        collected->text[collected->length++] = '|';
        collected->text[collected->length++] = ' ';
    }
    for (i = 0; i < classLength && collected->length + 1 < OSM_TEXT_CHARS; i++)
        collected->text[collected->length++] = className[i];
    if (length > 0 && collected->length + 2 < OSM_TEXT_CHARS) {
        collected->text[collected->length++] = ':';
        for (i = 0; i < length && collected->length + 1 < OSM_TEXT_CHARS; i++)
            collected->text[collected->length++] = text[i];
    }
    collected->text[collected->length] = 0;
    return TRUE;
}

/* One line describing a window: its class, its title, and -- for a dialog --
   the text it shows. */
static void ReportWindow(const char *label, HWND window)
{
    static const WCHAR kDialogClass[] = L"#32770";
    static WCHAR title[OSM_TEXT_CHARS];
    static OSM_DIALOG_TEXT dialogText;
    WCHAR className[128];
    if (GetClassNameW(window, className, 128) <= 0) className[0] = 0;
    if (GetWindowTextW(window, title, OSM_TEXT_CHARS) <= 0) title[0] = 0;
    LineBegin();
    LineAppend(label);
    LineAppend(" class='"); LineAppendWide(className);
    LineAppend("' title='"); LineAppendWide(title); LineAppend("'");
    if (WideEqualNoCase(className, kDialogClass)) {
        dialogText.length = 0;
        dialogText.text[0] = 0;
        EnumChildWindows(window, CollectStaticText, (LPARAM)&dialogText);
        if (dialogText.length != 0) { LineAppend(" text='"); LineAppendWide(dialogText.text); LineAppend("'"); }
        else {
            EnumChildWindows(window, CollectChildDescription, (LPARAM)&dialogText);
            if (dialogText.length != 0) { LineAppend(" children='"); LineAppendWide(dialogText.text); LineAppend("'"); }
        }
    }
    LineEnd();
}

/* Clear every checked check box of a foreign dialog before it is answered, so
   that answering it starts nothing more.
   WHY: Office's crash reporter (DW20.EXE, dialog 133 of DWINTL20.DLL) shows
   "Recover my work and restart Microsoft PowerPoint" checked by default. Left
   checked, whichever button ends the dialog restarts the crashed application:
   a program that crashes at start (PowerPoint without DirectX 9.0c) then
   crashes again and again in the middle of the next applications' tests, and
   one of its error-report dialogs may still be open when the harness asks
   Windows to power off, which that dialog then holds up. A user who answers
   such a report clears the box the same way -- a click unchecks it and the
   dialog is told through BN_CLICKED -- which is what is done here:
   BM_SETCHECK, then WM_COMMAND(id, BN_CLICKED) to the dialog, both sent and
   bounded by a timeout so a hung dialog cannot stop the test. */
static BOOL WINAPI ClearOneCheckBox(HWND child, LPARAM context)
{
    static const WCHAR kButtonClass[] = L"Button";
    static WCHAR label[OSM_TEXT_CHARS];
    HWND      dialog = (HWND)context;
    WCHAR     className[64];
    DWORD     buttonType;
    ULONG_PTR checkState = 0, ignored;
    int       controlId;

    if (GetClassNameW(child, className, 64) <= 0 || !WideEqualNoCase(className, kButtonClass)) return TRUE;
    buttonType = (DWORD)GetWindowLongW(child, OSM_GWL_STYLE) & OSM_BS_TYPEMASK;
    if (buttonType != OSM_BS_CHECKBOX && buttonType != OSM_BS_AUTOCHECKBOX &&
        buttonType != OSM_BS_3STATE && buttonType != OSM_BS_AUTO3STATE) return TRUE;
    if (!SendMessageTimeoutW(child, OSM_BM_GETCHECK, 0, 0, OSM_SMTO_ABORTIFHUNG, OSM_SEND_TIMEOUT_MS, &checkState) ||
        checkState == OSM_BST_UNCHECKED)
        return TRUE;

    controlId = GetDlgCtrlID(child);
    SendMessageTimeoutW(child, OSM_BM_SETCHECK, OSM_BST_UNCHECKED, 0, OSM_SMTO_ABORTIFHUNG, OSM_SEND_TIMEOUT_MS, &ignored);
    /* WM_COMMAND's wParam: the notification code in the high word, the
       control's id in the low word; lParam: the control's window. */
    SendMessageTimeoutW(dialog, OSM_WM_COMMAND, ((WPARAM)OSM_BN_CLICKED << 16) | ((WPARAM)controlId & 0xFFFFu),
                        (LPARAM)child, OSM_SMTO_ABORTIFHUNG, OSM_SEND_TIMEOUT_MS, &ignored);

    if (GetWindowTextW(child, label, OSM_TEXT_CHARS) <= 0) label[0] = 0;
    LineBegin(); LineAppend("  cleared check box '"); LineAppendWide(label); LineAppend("'"); LineEnd();
    return TRUE;
}

static void ClearCheckedBoxes(HWND dialog)
{
    EnumChildWindows(dialog, ClearOneCheckBox, (LPARAM)dialog);
}

/* Report and dismiss every new visible dialog of another process (a hard-error
   box csrss shows for a failing program, a crash reporter, ...). Returns how
   many new ones were found. */
static ULONG HandleForeignPopups(DWORD applicationProcessId)
{
    static const WCHAR kDialogClass[] = L"#32770";
    DWORD self = GetCurrentProcessId();
    ULONG i, j, found = 0;
    for (i = 0; i < g_currentWindows.count; i++) {
        HWND  window = g_currentWindows.handles[i];
        WCHAR className[64];
        DWORD owner;
        BOOL  known = FALSE;
        if (WindowSetContains(&g_windowsBeforeLaunch, window) || !IsWindowVisible(window)) continue;
        owner = WindowProcessId(window);
        if (owner == applicationProcessId || owner == self) continue;
        if (GetClassNameW(window, className, 64) <= 0 || !WideEqualNoCase(className, kDialogClass)) continue;
        for (j = 0; j < g_reportedPopupCount; j++) if (g_reportedPopups[j] == window) known = TRUE;
        if (known) continue;
        if (g_reportedPopupCount < OSM_MAX_REPORTED_POPUPS) g_reportedPopups[g_reportedPopupCount++] = window;
        LineBegin(); LineAppend("  popup from process "); LineAppendDecimal(owner); LineEnd();
        ReportWindow("  popup", window);
        /* Nothing the dialog offers to do afterwards (restart the program,
           ...); then a message box closes on IDOK, anything else on WM_CLOSE. */
        ClearCheckedBoxes(window);
        PostMessageW(window, OSM_WM_COMMAND, OSM_IDOK, 0);
        Sleep(OSM_POPUP_DISMISS_WAIT_MS);
        if (IsWindow(window)) PostMessageW(window, OSM_WM_CLOSE, 0, 0);
        found++;
    }
    return found;
}

/* The visible top-level windows of a process, from the latest snapshot. */
static ULONG CountVisibleWindowsOf(DWORD processId)
{
    ULONG i, count = 0;
    for (i = 0; i < g_currentWindows.count; i++)
        if (WindowProcessId(g_currentWindows.handles[i]) == processId &&
            IsWindowVisible(g_currentWindows.handles[i]))
            count++;
    return count;
}

static void ReportWindowsOf(DWORD processId)
{
    ULONG i;
    for (i = 0; i < g_currentWindows.count; i++)
        if (WindowProcessId(g_currentWindows.handles[i]) == processId &&
            IsWindowVisible(g_currentWindows.handles[i]))
            ReportWindow("  window", g_currentWindows.handles[i]);
}

/* Ask every top-level window of the process to close; terminate it if it is
   still running after OSM_CLOSE_WAIT_MS. */
static void CloseApplication(OSM_PROCESS_INFORMATION *process)
{
    ULONG i;
    DWORD started;
    SnapshotWindows(&g_currentWindows);
    for (i = 0; i < g_currentWindows.count; i++)
        if (WindowProcessId(g_currentWindows.handles[i]) == process->dwProcessId &&
            IsWindowVisible(g_currentWindows.handles[i]))
            PostMessageW(g_currentWindows.handles[i], OSM_WM_CLOSE, 0, 0);
    started = GetTickCount();
    while (GetTickCount() - started < OSM_CLOSE_WAIT_MS) {
        if (WaitForSingleObject(process->hProcess, OSM_POLL_MS) == OSM_WAIT_OBJECT_0) {
            Say("  closed");
            return;
        }
        SnapshotWindows(&g_currentWindows);
        HandleForeignPopups(process->dwProcessId);
    }
    TerminateProcess(process->hProcess, 1);
    WaitForSingleObject(process->hProcess, 10000);
    Say("  terminated (did not close when asked)");
}

/*===========================================================================
  One application: start it, watch it, judge it, close it.
===========================================================================*/
typedef enum { OSM_NOT_INSTALLED, OSM_STARTED, OSM_FAILED } OSM_VERDICT;

static OSM_VERDICT TestApplication(const WCHAR *officeFolder, const WCHAR *imageName, const char *friendlyName,
                            DWORD startSeconds)
{
    static WCHAR imagePath[OSM_PATH_CHARS], commandLine[OSM_PATH_CHARS + 4];
    OSM_STARTUPINFOW startup;
    OSM_PROCESS_INFORMATION process;
    DWORD launched, idleSince = 0, exitStatus, elapsed;
    ULONG i, popups = 0;
    BOOL  idle = FALSE;
    BYTE *raw;

    if (!JoinPath(imagePath, OSM_PATH_CHARS, officeFolder, imageName) ||
        GetFileAttributesW(imagePath) == OSM_INVALID_FILE_ATTRIBUTES) {
        LineBegin(); LineAppend(friendlyName); LineAppend(" ("); LineAppendWide(imageName);
        LineAppend(") not installed -- skipped"); LineEnd();
        return OSM_NOT_INSTALLED;
    }

    /* The command line is the quoted image path, as Explorer passes it. */
    commandLine[0] = '"';
    for (i = 0; imagePath[i] != 0; i++) commandLine[i + 1] = imagePath[i];
    commandLine[i + 1] = '"';
    commandLine[i + 2] = 0;

    raw = (BYTE *)&startup;
    for (i = 0; i < sizeof(startup); i++) raw[i] = 0;
    startup.cb = sizeof(startup);

    LineBegin(); LineAppend(friendlyName); LineAppend(": starting "); LineAppendWide(imagePath); LineEnd();
    SnapshotWindows(&g_windowsBeforeLaunch);
    g_reportedPopupCount = 0;
    if (!CreateProcessW(imagePath, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) {
        DWORD error = GetLastError();
        LineBegin(); LineAppend(friendlyName); LineAppend(": NOT-STARTED -- ");
        LineAppend(DescribeCreateError(error)); LineAppend(" ("); LineAppendDecimal(error); LineAppend(")");
        LineEnd();
        return OSM_FAILED;
    }
    CloseHandle(process.hThread);
    launched = GetTickCount();

    for (;;) {
        elapsed = GetTickCount() - launched;
        if (WaitForSingleObject(process.hProcess, OSM_POLL_MS) == OSM_WAIT_OBJECT_0) {
            exitStatus = OSM_STILL_ACTIVE;
            GetExitCodeProcess(process.hProcess, &exitStatus);
            SnapshotWindows(&g_currentWindows);
            popups += HandleForeignPopups(process.dwProcessId);
            LineBegin(); LineAppend(friendlyName); LineAppend(": EXITED after ");
            LineAppendDecimal(elapsed / 1000); LineAppend(" s -- ");
            LineAppend(DescribeExitStatus(exitStatus)); LineAppend(" "); LineAppendHex(exitStatus);
            LineEnd();
            CloseHandle(process.hProcess);
            return OSM_FAILED;
        }
        SnapshotWindows(&g_currentWindows);
        popups += HandleForeignPopups(process.dwProcessId);

        if (!idle && CountVisibleWindowsOf(process.dwProcessId) != 0 &&
            WaitForInputIdle(process.hProcess, 0) == 0) {
            idle = TRUE;
            idleSince = GetTickCount();
            LineBegin(); LineAppend(friendlyName); LineAppend(": idle with a visible window after ");
            LineAppendDecimal(elapsed / 1000); LineAppend(" s"); LineEnd();
        }
        if (idle && GetTickCount() - idleSince >= OSM_STABILITY_MS) {
            LineBegin(); LineAppend(friendlyName); LineAppend(": STARTED in ");
            LineAppendDecimal((idleSince - launched) / 1000); LineAppend(" s");
            if (popups != 0) { LineAppend(" (after "); LineAppendDecimal(popups); LineAppend(" popup(s))"); }
            LineEnd();
            ReportWindowsOf(process.dwProcessId);
            CloseApplication(&process);
            CloseHandle(process.hProcess);
            return OSM_STARTED;
        }
        if (elapsed >= startSeconds * 1000u) {
            LineBegin(); LineAppend(friendlyName); LineAppend(": TIMEOUT after ");
            LineAppendDecimal(startSeconds); LineAppend(" s -- still running, ");
            LineAppend(idle ? "idle" : "never idle with a visible window"); LineEnd();
            ReportWindowsOf(process.dwProcessId);
            CloseApplication(&process);
            CloseHandle(process.hProcess);
            return OSM_FAILED;
        }
    }
}

/*===========================================================================
  /load: the modules a DLL load brings in, read from this process's loader
  list (PEB->Ldr->InLoadOrderModuleList).
===========================================================================*/
typedef struct {
    USHORT Length, MaximumLength;
    WCHAR *Buffer;
} OSM_UNICODE_STRING;

typedef struct OSM_LIST_ENTRY { struct OSM_LIST_ENTRY *Flink, *Blink; } OSM_LIST_ENTRY;

/* The leading part of LDR_DATA_TABLE_ENTRY (x86), as every NT lays it out. */
typedef struct {
    OSM_LIST_ENTRY     InLoadOrderLinks;
    OSM_LIST_ENTRY     InMemoryOrderLinks;
    OSM_LIST_ENTRY     InInitializationOrderLinks;
    PVOID              DllBase;
    PVOID              EntryPoint;
    ULONG              SizeOfImage;
    OSM_UNICODE_STRING FullDllName;
    OSM_UNICODE_STRING BaseDllName;
} OSM_LOADER_ENTRY;

#define OSM_MAX_MODULES 512u
static PVOID g_modulesBefore[OSM_MAX_MODULES];
static ULONG g_moduleCountBefore;

static OSM_LIST_ENTRY *LoaderModuleList(void)
{
    BYTE *peb, *loaderData;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    loaderData = *(BYTE **)(peb + 0x0C);              /* PEB->Ldr                         */
    return (OSM_LIST_ENTRY *)(loaderData + 0x0C);      /* PEB_LDR_DATA.InLoadOrderModuleList */
}

static void RememberLoadedModules(void)
{
    OSM_LIST_ENTRY *head = LoaderModuleList(), *link;
    g_moduleCountBefore = 0;
    for (link = head->Flink; link != head && g_moduleCountBefore < OSM_MAX_MODULES; link = link->Flink)
        g_modulesBefore[g_moduleCountBefore++] = ((OSM_LOADER_ENTRY *)link)->DllBase;
}

static void ReportNewModules(void)
{
    static WCHAR name[OSM_PATH_CHARS];
    OSM_LIST_ENTRY *head = LoaderModuleList(), *link;
    for (link = head->Flink; link != head; link = link->Flink) {
        OSM_LOADER_ENTRY *entry = (OSM_LOADER_ENTRY *)link;
        ULONG i, characters;
        BOOL  known = FALSE;
        for (i = 0; i < g_moduleCountBefore; i++) if (g_modulesBefore[i] == entry->DllBase) known = TRUE;
        if (known) continue;
        characters = entry->FullDllName.Length / sizeof(WCHAR);
        if (characters >= OSM_PATH_CHARS) characters = OSM_PATH_CHARS - 1;
        for (i = 0; i < characters; i++) name[i] = entry->FullDllName.Buffer[i];
        name[characters] = 0;
        LineBegin(); LineAppend("  module "); LineAppendHex((DWORD)(ULONG_PTR)entry->DllBase);
        LineAppend(" "); LineAppendWide(name); LineEnd();
    }
}

/* The load runs on a worker thread: when it fails on a missing DLL or entry
   point, the loader raises a hard error and waits until its message box is
   answered, so the main thread reads and answers that box (which names what is
   missing) while the worker waits. */
typedef struct {
    const WCHAR *path;
    HMODULE      module;
    DWORD        error;
} OSM_LOAD_REQUEST;

static DWORD WINAPI LoadOnWorkerThread(PVOID context)
{
    OSM_LOAD_REQUEST *request = (OSM_LOAD_REQUEST *)context;
    request->module = LoadLibraryExW(request->path, NULL, OSM_LOAD_WITH_ALTERED_SEARCH_PATH);
    request->error = request->module == NULL ? GetLastError() : 0;
    return 0;
}

static BOOL TestDllLoad(const WCHAR *dllPath)
{
    OSM_LOAD_REQUEST request;
    HANDLE worker;
    DWORD  workerId, started;
    HMODULE module;
    LineBegin(); LineAppend("load "); LineAppendWide(dllPath); LineEnd();
    RememberLoadedModules();
    request.path = dllPath;
    request.module = NULL;
    request.error = 0;
    SnapshotWindows(&g_windowsBeforeLaunch);
    g_reportedPopupCount = 0;
    worker = CreateThread(NULL, 0, LoadOnWorkerThread, &request, 0, &workerId);
    if (worker == NULL) {
        LoadOnWorkerThread(&request);                  /* no thread: load here */
    } else {
        started = GetTickCount();
        while (WaitForSingleObject(worker, OSM_POLL_MS) != OSM_WAIT_OBJECT_0) {
            SnapshotWindows(&g_currentWindows);
            HandleForeignPopups(0);
            if (GetTickCount() - started > OSM_DEFAULT_START_SECONDS * 1000u) {
                Say("load TIMEOUT -- the load did not return");
                return FALSE;
            }
        }
        CloseHandle(worker);
    }
    module = request.module;
    if (module == NULL) {
        LineBegin(); LineAppend("load FAILED -- Win32 error "); LineAppendDecimal(request.error); LineEnd();
        return FALSE;
    }
    LineBegin(); LineAppend("load OK at "); LineAppendHex((DWORD)(ULONG_PTR)module);
    LineAppend("; modules it brought in:"); LineEnd();
    ReportNewModules();
    return TRUE;
}

/*===========================================================================
  Entry point.
===========================================================================*/
static const struct {
    const WCHAR *image;
    const char  *name;
} kApplications[] = {
    { L"WINWORD.EXE",  "Word"                 },
    { L"EXCEL.EXE",    "Excel"                },
    { L"POWERPNT.EXE", "PowerPoint"           },
    { L"OUTLOOK.EXE",  "Outlook"              },
    { L"MSACCESS.EXE", "Access"               },
    { L"MSPUB.EXE",    "Publisher"            },
    { L"ONENOTE.EXE",  "OneNote"              },
    { L"INFOPATH.EXE", "InfoPath"             },
    { L"GROOVE.EXE",   "SharePoint Workspace" },
    { L"OIS.EXE",      "Picture Manager"      },
};

void start(void)
{
    static const WCHAR kSerialPort[] = L"COM1";
    static const WCHAR kLoadSwitch[] = L"/load";
    static WCHAR argument[OSM_PATH_CHARS], officeFolder[OSM_PATH_CHARS];
    const WCHAR *cursor = GetCommandLineW();
    DWORD startSeconds = OSM_DEFAULT_START_SECONDS;
    ULONG failures = 0, started = 0, tested = 0, i;

    g_console = GetStdHandle(OSM_STD_OUTPUT_HANDLE);
    g_serialPort = CreateFileW(kSerialPort, OSM_GENERIC_WRITE, OSM_FILE_SHARE_READ_WRITE, NULL,
                               OSM_OPEN_EXISTING, 0, NULL);

    NextArgument(&cursor, argument, OSM_PATH_CHARS);             /* the program itself */
    if (!NextArgument(&cursor, argument, OSM_PATH_CHARS)) {
        Say("usage: officesmoke <Office14 folder> [seconds per application] | /load <DLL path>");
        ExitProcess(2);
    }

    if (WideEqualNoCase(argument, kLoadSwitch)) {
        while (NextArgument(&cursor, argument, OSM_PATH_CHARS)) {
            if (!TestDllLoad(argument)) failures++;
        }
        LineBegin(); LineAppend("RESULT load-failures="); LineAppendDecimal(failures); LineEnd();
        ExitProcess(failures);
    }

    for (i = 0; argument[i] != 0 && i + 1 < OSM_PATH_CHARS; i++) officeFolder[i] = argument[i];
    officeFolder[i] = 0;
    if (NextArgument(&cursor, argument, OSM_PATH_CHARS)) startSeconds = ParseDecimal(argument, startSeconds);

    LineBegin(); LineAppend("START folder="); LineAppendWide(officeFolder);
    LineAppend(" seconds-per-application="); LineAppendDecimal(startSeconds); LineEnd();
    for (i = 0; i < sizeof(kApplications) / sizeof(kApplications[0]); i++) {
        switch (TestApplication(officeFolder, kApplications[i].image, kApplications[i].name, startSeconds)) {
        case OSM_STARTED:       tested++; started++;  break;
        case OSM_FAILED:        tested++; failures++; break;
        case OSM_NOT_INSTALLED: break;
        }
    }
    LineBegin(); LineAppend("RESULT tested="); LineAppendDecimal(tested);
    LineAppend(" started="); LineAppendDecimal(started);
    LineAppend(" failed="); LineAppendDecimal(failures); LineEnd();
    if (g_serialPort != OSM_INVALID_HANDLE) CloseHandle(g_serialPort);
    ExitProcess(failures);
}
