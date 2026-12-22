/*===========================================================================
  msiuitest.c -- MSIUI.EXE: on-target test of Windows Installer's external
                 user interface -- the messages an installation sends to the
                 program that runs it.

  WHY
  ---
  A program that installs packages with its own user interface (the .NET
  Framework 4 setup, and every other "chainer") hands Windows Installer a
  message handler (MsiSetExternalUIRecord / MsiSetExternalUI) and sets the
  installer's own interface to none. The installation itself runs in the
  Windows Installer service; every message it has for the user -- each
  action's start, progress, errors, and at the end the question "restart
  now?" -- travels back to the program's handler. The .NET Framework 4 setup
  answers that question "No" when it was started with /norestart; the
  installer then returns ERROR_SUCCESS_REBOOT_REQUIRED (3010) and the setup
  reports it. If the question never reaches the handler, the installer -- its
  own interface set to none -- restarts the machine itself (1641) in the
  middle of the setup.

  WHAT
  ----
  MSIUI1.MSI, MSIUI2.MSI and MSIUI3.MSI, next to this program (test/msiui:
  one registry value each; MSIUI2 also runs ScheduleReboot, so the installer
  asks for a restart; MSIUI3 also runs three EXE custom actions), installed
  and removed per machine with the installer's own interface set to none:
    install-1      MSIUI1 through a record handler: success, the product
                   installed, and the service's messages received -- the
                   start of WriteRegistryValues (an action of the service's
                   execution script) and the progress messages;
    remove-1       MSIUI1 removed through a string handler (MsiSetExternalUI):
                   success, the product gone, the start of
                   RemoveRegistryValues received;
    install-2      MSIUI2 through a record handler that answers "No" to a
                   Yes/No question: the restart question received (message
                   1702, 1703 or 1732) and the result
                   ERROR_SUCCESS_REBOOT_REQUIRED (3010). Run only when
                   install-1 received the service's messages: without them the
                   installer would restart the machine;
    remove-2       MSIUI2 removed: success, the product gone;
    install-3      MSIUI3 with its MARKERDIR property naming this program's
                   folder: success, the product installed, and each of its
                   three EXE custom actions run -- the system's cmd.exe
                   writing a marker file there: one immediate (MSIUI3I.TXT),
                   one deferred (MSIUI3D.TXT) and one deferred without
                   impersonation, as LocalSystem (MSIUI3S.TXT). Windows
                   Installer 4.5 starts each with a token from
                   SaferComputeTokenFromLevel (SAFER_TOKEN_MAKE_INERT); on
                   Windows 2000 without it every EXE custom action failed with
                   error 1721 -- the .NET Framework 3.0 Workflow Foundation's
                   PerformanceCounterInstaller.exe among them;
    remove-3       MSIUI3 removed: success, the product gone.

  On Windows 2000 the checks found Windows Installer 4.5 without the text of
  its own messages (its resources were not where msi.dll's MUI loader looks,
  system32\MUI\<language id>; ExWrapperSetup's Section 10b): msi.dll then
  takes a question's buttons away and the answer with them -- the restart
  question arrived as INSTALLMESSAGE_USER with no buttons, went unanswered,
  and the installer restarted the machine; the string handler's action texts
  were empty.

  Windows Installer's verbose log goes to MSIUI.LOG beside the program. One
  "MSIUI: PASS|FAIL|INFO <check> <value>" line per check (console and COM1) and "MSIUI: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures. Run as an administrator (a per-machine product).
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) BOOL    WINAPI DeleteFileW(LPCWSTR);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR);

/* user32: linked so that AppInit_DLLs loads ExWrapper's resident module into
   this program, as into any program with a window. */
__declspec(dllimport) int     WINAPI GetSystemMetrics(int);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES_    0xFFFFFFFFUL

/*---------------------------------------------------------------------------
  Windows Installer's interface (msi.h, msiquery.h), resolved at run time so
  that the program reports, rather than fails to load, on an installer
  without one of these functions.
---------------------------------------------------------------------------*/
typedef ULONG MSIHANDLE_;
typedef int (WINAPI *INSTALLUI_HANDLER_RECORD_)(PVOID context, UINT messageType, MSIHANDLE_ record);
typedef int (WINAPI *INSTALLUI_HANDLERW_)(PVOID context, UINT messageType, LPCWSTR message);

typedef int  (WINAPI *PFN_MsiSetInternalUI)(int level, PVOID window);
typedef UINT (WINAPI *PFN_MsiSetExternalUIRecord)(INSTALLUI_HANDLER_RECORD_ handler, DWORD filter, PVOID context,
                                                  INSTALLUI_HANDLER_RECORD_ *previous);
typedef INSTALLUI_HANDLERW_ (WINAPI *PFN_MsiSetExternalUIW)(INSTALLUI_HANDLERW_ handler, DWORD filter, PVOID context);
typedef UINT (WINAPI *PFN_MsiInstallProductW)(LPCWSTR package, LPCWSTR commandLine);
typedef UINT (WINAPI *PFN_MsiConfigureProductW)(LPCWSTR product, int installLevel, int installState);
typedef int  (WINAPI *PFN_MsiQueryProductStateW)(LPCWSTR product);
typedef int  (WINAPI *PFN_MsiRecordGetInteger)(MSIHANDLE_ record, UINT field);
typedef UINT (WINAPI *PFN_MsiRecordGetStringW)(MSIHANDLE_ record, UINT field, LPWSTR buffer, DWORD *length);
typedef UINT (WINAPI *PFN_MsiEnableLogW)(DWORD logMode, LPCWSTR logFile, DWORD attributes);

static struct {
    PFN_MsiSetInternalUI       SetInternalUI;
    PFN_MsiSetExternalUIRecord SetExternalUIRecord;
    PFN_MsiSetExternalUIW      SetExternalUIW;
    PFN_MsiInstallProductW     InstallProductW;
    PFN_MsiConfigureProductW   ConfigureProductW;
    PFN_MsiQueryProductStateW  QueryProductStateW;
    PFN_MsiRecordGetInteger    RecordGetInteger;
    PFN_MsiRecordGetStringW    RecordGetStringW;
    PFN_MsiEnableLogW          EnableLogW;
} g_msi;

#define INSTALLUILEVEL_NONE_          2
#define INSTALLLEVEL_DEFAULT_         0
#define INSTALLSTATE_ABSENT_          2
#define INSTALLSTATE_DEFAULT_         5
#define INSTALLSTATE_UNKNOWN_         (-1)
#define ERROR_SUCCESS_REBOOT_REQUIRED_ 3010
#define INSTALLLOGMODE_VERBOSE_ALL_   0x00003FFFUL  /* every kind of entry, verbose and extra debug included */
#define INSTALLLOGATTRIBUTES_APPEND_  0x00000001UL

/* Message types: the high byte of a message's type; the low bits of a
   question carry its message-box buttons. Every type from FATALEXIT (0) to
   SHOWDIALOG (14) is asked for (INSTALLLOGMODE_x = 1 << type). */
#define MESSAGE_TYPE(type)            ((type) >> 24)
#define MESSAGE_TYPE_COUNT            16
#define TYPE_FATALEXIT                0
#define TYPE_ERROR                    1
#define TYPE_WARNING                  2
#define TYPE_USER                     3
#define TYPE_INFO                     4
#define TYPE_ACTIONSTART              8
#define TYPE_PROGRESS                 10
#define TYPE_INITIALIZE               12
#define TYPE_TERMINATE                13
#define ALL_MESSAGE_TYPES_FILTER      0x00007FFFUL
#define MB_TYPEMASK_                  0x0000000FUL
#define MB_YESNO_                     0x00000004UL
#define IDOK_                         1
#define IDNO_                         7

/* The restart question: "The installer must restart your system ..." (1702,
   1703 with one user logged on, 1732 with more). */
#define MESSAGE_RESTART_PROMPT        1702
#define MESSAGE_RESTART_PROMPT_ONE    1703
#define MESSAGE_RESTART_PROMPT_USERS  1732

static const WCHAR kProduct1[] = L"{6E1F4B52-9C1A-4C55-A3C9-2B7E0D5A1101}";
static const WCHAR kProduct2[] = L"{6E1F4B52-9C1A-4C55-A3C9-2B7E0D5A1102}";
static const WCHAR kProduct3[] = L"{6E1F4B52-9C1A-4C55-A3C9-2B7E0D5A1103}";

/* MSIUI3.MSI's custom actions' marker files, in the folder MARKERDIR names. */
static const WCHAR *const kMarkerFiles[3] = { L"MSIUI3I.TXT", L"MSIUI3D.TXT", L"MSIUI3S.TXT" };
static const char  *const kMarkerChecks[3] = {
    "install-3-immediate-exe-action", "install-3-deferred-exe-action", "install-3-system-exe-action" };

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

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
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[9];
    int i;
    for (i = 7; i >= 0; i--) { text[i] = digits[value & 0xF]; value >>= 4; }
    text[8] = 0;
    Emit(text);
}

static void Report(const char *check, BOOL passed, const char *label, DWORD value)
{
    Emit(passed ? "MSIUI: PASS " : "MSIUI: FAIL ");
    Emit(check); Emit(" "); Emit(label); EmitUnsigned(value); Emit("\n");
    if (passed) g_passed++; else g_failed++;
}

static void Info(const char *check, const char *label, DWORD value)
{
    Emit("MSIUI: INFO "); Emit(check); Emit(" "); Emit(label); EmitUnsigned(value); Emit("\n");
}

/*---------------------------------------------------------------------------
  What a handler saw during one installation.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD perType[MESSAGE_TYPE_COUNT];
    BOOL  sawServiceAction;        /* the start of the action named below       */
    const WCHAR *serviceAction;    /* an action of the service's execution script */
    DWORD restartPrompt;           /* 1702/1703/1732 when the question came      */
    BOOL  answeredNo;
    DWORD errorNumber;             /* the last error or warning message's number */
} MESSAGES;

static MESSAGES g_messages;

static void ResetMessages(const WCHAR *serviceAction)
{
    DWORD i;
    for (i = 0; i < MESSAGE_TYPE_COUNT; i++) g_messages.perType[i] = 0;
    g_messages.sawServiceAction = FALSE;
    g_messages.serviceAction = serviceAction;
    g_messages.restartPrompt = 0;
    g_messages.answeredNo = FALSE;
    g_messages.errorNumber = 0;
}

static BOOL SameText(LPCWSTR first, LPCWSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* Whether text contains word (the string handler's action-start text is
   "Action <time>: <name>. <description>"). */
static BOOL Contains(LPCWSTR text, LPCWSTR word)
{
    for (; *text != 0; text++) {
        LPCWSTR a = text, b = word;
        while (*b != 0 && *a == *b) { a++; b++; }
        if (*b == 0) return TRUE;
    }
    return FALSE;
}

/* The record handler: counts each type, notes the start of the service's
   action, and answers "No" to a Yes/No question (the restart question). */
static int WINAPI RecordHandler(PVOID context, UINT messageType, MSIHANDLE_ record)
{
    DWORD type = MESSAGE_TYPE(messageType);
    (void)context;
    if (type < MESSAGE_TYPE_COUNT) g_messages.perType[type]++;
    if (type == TYPE_ACTIONSTART && record != 0) {
        WCHAR action[80];
        DWORD length = sizeof(action) / sizeof(action[0]);
        if (g_msi.RecordGetStringW(record, 1, action, &length) == 0 && SameText(action, g_messages.serviceAction))
            g_messages.sawServiceAction = TRUE;
    }
    if ((type == TYPE_FATALEXIT || type == TYPE_ERROR || type == TYPE_WARNING) && record != 0)
        g_messages.errorNumber = (DWORD)g_msi.RecordGetInteger(record, 1);
    if (type == TYPE_USER) {
        /* Reported at once: an installer that does not get the answer
           restarts the machine before the summary could be written. */
        int number = record != 0 ? g_msi.RecordGetInteger(record, 1) : 0;
        Emit("MSIUI: INFO user-message type=0x"); EmitHex(messageType);
        Emit(" number="); EmitUnsigned((DWORD)number);
        Emit((messageType & MB_TYPEMASK_) == MB_YESNO_ ? " answer=no\n" : " answer=none\n");
        if ((messageType & MB_TYPEMASK_) != MB_YESNO_) return 0;
        if (number == MESSAGE_RESTART_PROMPT || number == MESSAGE_RESTART_PROMPT_ONE ||
            number == MESSAGE_RESTART_PROMPT_USERS)
            g_messages.restartPrompt = (DWORD)number;
        g_messages.answeredNo = TRUE;
        return IDNO_;
    }
    return (type == TYPE_ACTIONSTART || type == TYPE_PROGRESS || type == TYPE_INFO) ? IDOK_ : 0;
}

/* The string handler (MsiSetExternalUI): the same counts; an action's start
   arrives as text naming the action. */
static int WINAPI StringHandler(PVOID context, UINT messageType, LPCWSTR message)
{
    DWORD type = MESSAGE_TYPE(messageType);
    (void)context;
    if (type < MESSAGE_TYPE_COUNT) g_messages.perType[type]++;
    if (type == TYPE_ACTIONSTART && message != NULL && Contains(message, g_messages.serviceAction))
        g_messages.sawServiceAction = TRUE;
    if (type == TYPE_USER && (messageType & MB_TYPEMASK_) == MB_YESNO_) {
        g_messages.answeredNo = TRUE;
        return IDNO_;
    }
    return (type == TYPE_ACTIONSTART || type == TYPE_PROGRESS || type == TYPE_INFO) ? IDOK_ : 0;
}

static void ReportMessages(const char *check)
{
    static const char *names[MESSAGE_TYPE_COUNT] = {
        "fatalexit=", "error=", "warning=", "user=", "info=", "filesinuse=", "resolvesource=",
        "outofdiskspace=", "actionstart=", "actiondata=", "progress=", "commondata=",
        "initialize=", "terminate=", "showdialog=", "performance=" };
    DWORD i;
    Emit("MSIUI: INFO "); Emit(check); Emit(" messages");
    for (i = 0; i < MESSAGE_TYPE_COUNT; i++) {
        if (g_messages.perType[i] == 0) continue;
        Emit(" "); Emit(names[i]); EmitUnsigned(g_messages.perType[i]);
    }
    if (g_messages.errorNumber != 0) { Emit(" error-number="); EmitUnsigned(g_messages.errorNumber); }
    Emit("\n");
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static WCHAR g_package[MAX_PATH];

/* The package beside this program: its own path with the file name replaced. */
static BOOL PackagePath(LPCWSTR fileName)
{
    DWORD length = GetModuleFileNameW(NULL, g_package, MAX_PATH), slash = 0, i, n = 0;
    if (length == 0 || length >= MAX_PATH) return FALSE;
    for (i = 0; i < length; i++) if (g_package[i] == '\\') slash = i + 1;
    while (fileName[n] != 0) n++;
    if (slash + n + 1 > MAX_PATH) return FALSE;
    for (i = 0; i <= n; i++) g_package[slash + i] = fileName[i];
    return TRUE;
}

static BOOL ResolveInstaller(void)
{
    HMODULE msi = LoadLibraryW(L"msi.dll");
    if (msi == NULL) return FALSE;
    g_msi.SetInternalUI       = (PFN_MsiSetInternalUI)GetProcAddress(msi, "MsiSetInternalUI");
    g_msi.SetExternalUIRecord = (PFN_MsiSetExternalUIRecord)GetProcAddress(msi, "MsiSetExternalUIRecord");
    g_msi.SetExternalUIW      = (PFN_MsiSetExternalUIW)GetProcAddress(msi, "MsiSetExternalUIW");
    g_msi.InstallProductW     = (PFN_MsiInstallProductW)GetProcAddress(msi, "MsiInstallProductW");
    g_msi.ConfigureProductW   = (PFN_MsiConfigureProductW)GetProcAddress(msi, "MsiConfigureProductW");
    g_msi.QueryProductStateW  = (PFN_MsiQueryProductStateW)GetProcAddress(msi, "MsiQueryProductStateW");
    g_msi.RecordGetInteger    = (PFN_MsiRecordGetInteger)GetProcAddress(msi, "MsiRecordGetInteger");
    g_msi.RecordGetStringW    = (PFN_MsiRecordGetStringW)GetProcAddress(msi, "MsiRecordGetStringW");
    g_msi.EnableLogW          = (PFN_MsiEnableLogW)GetProcAddress(msi, "MsiEnableLogW");
    return g_msi.SetInternalUI && g_msi.SetExternalUIRecord && g_msi.SetExternalUIW && g_msi.InstallProductW &&
           g_msi.ConfigureProductW && g_msi.QueryProductStateW && g_msi.RecordGetInteger && g_msi.RecordGetStringW &&
           g_msi.EnableLogW;
}

/* The MSIUI3 marker files: with `report`, one check per file that its custom
   action wrote it; then each is deleted (a stale marker from an earlier run
   is deleted first, before the installation). */
static void CheckAndDeleteMarkers(BOOL report)
{
    DWORD i;
    for (i = 0; i < 3; i++) {
        BOOL exists;
        if (!PackagePath(kMarkerFiles[i])) continue;
        exists = GetFileAttributesW(g_package) != INVALID_FILE_ATTRIBUTES_;
        if (report) Report(kMarkerChecks[i], exists, "ran=", exists);
        DeleteFileW(g_package);
    }
}

/* MARKERDIR="<this program's folder>": the command line MSIUI3 is installed
   with. The folder is written without its last backslash (the custom actions
   add one), so the root of a drive is "D:". */
static BOOL MarkerDirCommandLine(WCHAR *commandLine, DWORD capacity)
{
    static const WCHAR prefix[] = L"MARKERDIR=\"";
    DWORD length, slash = 0, i, out = 0;
    if (!PackagePath(L"X")) return FALSE;
    length = 0;
    while (g_package[length] != 0) length++;
    for (i = 0; i < length; i++) if (g_package[i] == '\\') slash = i;
    if ((sizeof(prefix) / sizeof(WCHAR)) + slash + 2 > capacity) return FALSE;
    for (i = 0; prefix[i] != 0; i++) commandLine[out++] = prefix[i];
    for (i = 0; i < slash; i++) commandLine[out++] = g_package[i];
    commandLine[out++] = '"';
    commandLine[out] = 0;
    return TRUE;
}

static void UseRecordHandler(void)
{
    g_msi.SetExternalUIW(NULL, 0, NULL);
    g_msi.SetExternalUIRecord(RecordHandler, ALL_MESSAGE_TYPES_FILTER, NULL, NULL);
}

static void UseStringHandler(void)
{
    g_msi.SetExternalUIRecord(NULL, 0, NULL, NULL);
    g_msi.SetExternalUIW(StringHandler, ALL_MESSAGE_TYPES_FILTER, NULL);
}

void start(void)
{
    UINT result;
    int state;
    BOOL channel;

    GetSystemMetrics(0);
    if (!ResolveInstaller()) {
        Report("installer-functions", FALSE, "found=", 0);
        goto finish;
    }
    g_msi.SetInternalUI(INSTALLUILEVEL_NONE_, NULL);
    /* Windows Installer's own verbose log, beside this program (MSIUI.LOG). */
    if (PackagePath(L"MSIUI.LOG")) g_msi.EnableLogW(INSTALLLOGMODE_VERBOSE_ALL_, g_package, INSTALLLOGATTRIBUTES_APPEND_);

    /* A product an interrupted earlier run left installed is removed first. */
    if (g_msi.QueryProductStateW(kProduct1) == INSTALLSTATE_DEFAULT_)
        Info("cleanup-1", "result=", g_msi.ConfigureProductW(kProduct1, INSTALLLEVEL_DEFAULT_, INSTALLSTATE_ABSENT_));
    if (g_msi.QueryProductStateW(kProduct2) == INSTALLSTATE_DEFAULT_)
        Info("cleanup-2", "result=", g_msi.ConfigureProductW(kProduct2, INSTALLLEVEL_DEFAULT_, INSTALLSTATE_ABSENT_));
    if (g_msi.QueryProductStateW(kProduct3) == INSTALLSTATE_DEFAULT_)
        Info("cleanup-3", "result=", g_msi.ConfigureProductW(kProduct3, INSTALLLEVEL_DEFAULT_, INSTALLSTATE_ABSENT_));

    /* install-1: the service's messages reach a record handler. */
    if (!PackagePath(L"MSIUI1.MSI")) { Report("install-1", FALSE, "package-path=", 0); goto finish; }
    UseRecordHandler();
    ResetMessages(L"WriteRegistryValues");
    result = g_msi.InstallProductW(g_package, L"");
    state = g_msi.QueryProductStateW(kProduct1);
    ReportMessages("install-1");
    Report("install-1-result", result == 0, "result=", result);
    Report("install-1-installed", state == INSTALLSTATE_DEFAULT_, "state=", (DWORD)state);
    Report("install-1-service-action-start", g_messages.sawServiceAction, "seen=", g_messages.sawServiceAction);
    Report("install-1-progress", g_messages.perType[TYPE_PROGRESS] != 0, "count=", g_messages.perType[TYPE_PROGRESS]);
    channel = g_messages.sawServiceAction;

    /* remove-1: the same through a string handler. */
    UseStringHandler();
    ResetMessages(L"RemoveRegistryValues");
    result = g_msi.ConfigureProductW(kProduct1, INSTALLLEVEL_DEFAULT_, INSTALLSTATE_ABSENT_);
    state = g_msi.QueryProductStateW(kProduct1);
    ReportMessages("remove-1");
    Report("remove-1-result", result == 0, "result=", result);
    Report("remove-1-removed", state == INSTALLSTATE_UNKNOWN_, "state=", (DWORD)state);
    Report("remove-1-service-action-start", g_messages.sawServiceAction, "seen=", g_messages.sawServiceAction);

    /* install-2: the restart question reaches the handler, which answers No.
       Run only when install-1 received the service's messages: without them
       the installer would restart the machine. */
    if (!channel) {
        Info("install-2", "skipped-no-service-messages=", 1);
    } else if (!PackagePath(L"MSIUI2.MSI")) {
        Report("install-2", FALSE, "package-path=", 0);
    } else {
        UseRecordHandler();
        ResetMessages(L"WriteRegistryValues");
        result = g_msi.InstallProductW(g_package, L"");
        state = g_msi.QueryProductStateW(kProduct2);
        ReportMessages("install-2");
        Report("install-2-restart-question", g_messages.restartPrompt != 0, "message=", g_messages.restartPrompt);
        Report("install-2-result", result == ERROR_SUCCESS_REBOOT_REQUIRED_, "result=", result);
        Report("install-2-installed", state == INSTALLSTATE_DEFAULT_, "state=", (DWORD)state);

        /* remove-2. */
        ResetMessages(L"RemoveRegistryValues");
        result = g_msi.ConfigureProductW(kProduct2, INSTALLLEVEL_DEFAULT_, INSTALLSTATE_ABSENT_);
        state = g_msi.QueryProductStateW(kProduct2);
        ReportMessages("remove-2");
        Report("remove-2-result", result == 0, "result=", result);
        Report("remove-2-removed", state == INSTALLSTATE_UNKNOWN_, "state=", (DWORD)state);
    }

    /* install-3: the three EXE custom actions run. */
    {
        WCHAR commandLine[MAX_PATH + 16];
        CheckAndDeleteMarkers(FALSE);
        if (!MarkerDirCommandLine(commandLine, sizeof(commandLine) / sizeof(commandLine[0])) ||
            !PackagePath(L"MSIUI3.MSI")) {
            Report("install-3", FALSE, "package-path=", 0);
            goto finish;
        }
        UseRecordHandler();
        ResetMessages(L"ExwDeferredExe");
        result = g_msi.InstallProductW(g_package, commandLine);
        state = g_msi.QueryProductStateW(kProduct3);
        ReportMessages("install-3");
        Report("install-3-result", result == 0, "result=", result);
        Report("install-3-installed", state == INSTALLSTATE_DEFAULT_, "state=", (DWORD)state);
        CheckAndDeleteMarkers(TRUE);
    }

    /* remove-3 (when install-3 left the product installed). */
    if (state == INSTALLSTATE_DEFAULT_) {
        ResetMessages(L"RemoveRegistryValues");
        result = g_msi.ConfigureProductW(kProduct3, INSTALLLEVEL_DEFAULT_, INSTALLSTATE_ABSENT_);
        state = g_msi.QueryProductStateW(kProduct3);
        ReportMessages("remove-3");
        Report("remove-3-result", result == 0, "result=", result);
        Report("remove-3-removed", state == INSTALLSTATE_UNKNOWN_, "state=", (DWORD)state);
    }

finish:
    Emit("MSIUI: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
