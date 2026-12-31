/*============================================================================
 * exsvchost_installer.c -- what ExWrapper's Setup leaves to the first start of
 *                          Windows after it: the registration of Windows
 *                          Installer 4.5 and of Windows XP's WMI classes.
 *
 * Both can be done only once the restart has made the augmented system DLLs
 * active:
 *
 *   Windows Installer   "msiexec /regserver" marks the service "MSIServer" for
 *                       deletion, registers the program's classes and creates
 *                       the service anew.
 *   WMI classes         "ExWmiPrv.exe /register" compiles the class files of
 *                       Windows XP's providers, which import functions of the
 *                       augmented DLLs (exwmiprv_register.c).
 *
 * WHY HERE
 * Setup left msiexec's command in RunOnce until 2026-12-27. Explorer runs those
 * commands and waits for each before it shows the desktop -- and the service
 * controller deletes a service at any time but creates one only when every
 * automatic service has been started, which on a network that is slow to answer
 * takes half a minute. So the user looked at an empty screen for that time, and
 * the machine was without Windows Installer: a reset in front of the empty
 * screen would have left it so.
 *
 * WHAT HAPPENS
 * Setup writes a value for each into its install record (HKLM\SOFTWARE\ExWrapper;
 * kRegistrations below). A thread of this service, which is there from the start,
 * whoever logs on, waits until the automatic services have been started, runs
 * the registrations one after the other -- now the service "MSIServer" is gone
 * for a moment only -- and takes a value away when its program has reported
 * success. While somebody installs something msiexec refuses; the thread tries
 * again after a while. If Windows is shut down in between, the next start does it
 * all again.
 *
 * WMI'S DATABASE, MADE ANEW
 * WMI makes its database again when it is damaged, or when somebody has deleted
 * it. It then compiles the files on its list "Autorecover MOFs", ours among them,
 * but not in the order the classes need: Windows 2000's descriptions of its drivers
 * come last and would take away what xpdrivers.mof has added to one of them. So the
 * thread looks at every start whether the database is still the file the classes were
 * registered in (its number on the volume, and the time it was made), and has them
 * registered again when it is another.
 *
 * SYSTEM DLLS THAT WINDOWS HAS REPLACED
 * After all that the thread looks whether system32 still has the system DLLs Setup
 * has put there (exsvchost_systemdlls.c).
 *============================================================================*/
#include "excore.h"

void ExsFollowSystemDlls(void);                  /* exsvchost_systemdlls.c */

typedef HANDLE HKEY, SC_HANDLE_;

typedef struct {                                 /* STARTUPINFOW */
    DWORD  size;
    LPWSTR reserved, desktop, title;
    DWORD  x, y, width, height, characterColumns, characterRows, fillAttribute, flags;
    WORD   showWindow, reservedBytes;
    BYTE  *reservedData;
    HANDLE standardInput, standardOutput, standardError;
} STARTUP_INFORMATION;
typedef struct { HANDLE process, thread; DWORD processId, threadId; } PROCESS_STARTED;            /* PROCESS_INFORMATION */
typedef struct { DWORD isLocked; LPWSTR owner; DWORD lockedForSeconds; } SERVICE_LOCK_STATUS;     /* QUERY_SERVICE_LOCK_STATUSW */

__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR directory, UINT characters);
__declspec(dllimport) BOOL    WINAPI CreateProcessW(LPCWSTR program, LPWSTR commandLine, PVOID processSecurity,
                                                    PVOID threadSecurity, BOOL inheritHandles, DWORD flags, PVOID environment,
                                                    LPCWSTR directory, STARTUP_INFORMATION *startup, PROCESS_STARTED *started);
__declspec(dllimport) BOOL    WINAPI GetExitCodeProcess(HANDLE process, DWORD *exitCode);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, DWORD (WINAPI *routine)(PVOID), PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD count, const HANDLE *objects, BOOL waitForAll, DWORD milliseconds);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
__declspec(dllimport) SC_HANDLE_ WINAPI OpenServiceW(SC_HANDLE_ manager, LPCWSTR name, DWORD access);
__declspec(dllimport) BOOL    WINAPI QueryServiceLockStatusW(SC_HANDLE_ manager, SERVICE_LOCK_STATUS *status, DWORD bytes, DWORD *needed);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(SC_HANDLE_ handle);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR name);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data, DWORD bytes);
__declspec(dllimport) DWORD   WINAPI ExpandEnvironmentStringsW(LPCWSTR text, LPWSTR expanded, DWORD characters);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR path, DWORD access, DWORD sharing, PVOID security, DWORD disposition,
                                                 DWORD flags, HANDLE templateFile);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x0001UL
#define KEY_SET_VALUE_                  0x0002UL
#define REG_SZ_                         1UL
#define REG_EXPAND_SZ_                  2UL
#define REG_BINARY_                     3UL
#define REG_DWORD_                      4UL
#define SC_MANAGER_CONNECT_             0x0001UL
#define SC_MANAGER_QUERY_LOCK_STATUS_   0x0010UL
#define SERVICE_QUERY_STATUS_           0x0004UL
#define CREATE_NO_WINDOW_               0x08000000UL
#define WAIT_OBJECT_0_                  0UL
#define WAIT_TIMEOUT_                   258UL

/* The install record, and what Setup leaves there to be done (exwrapsetup.c). */
static const WCHAR kInstallRecordKey[] = L"SOFTWARE\\ExWrapper";

typedef struct {
    LPCWSTR DueValue;                            /* in the install record: 1 while it has to be done      */
    LPCWSTR Program;                             /* below the system directory                            */
    LPCWSTR Option;
    DWORD   LimitMs;                             /* how long the program may take                         */
    LPCWSTR Service;                             /* has to be there afterwards; NULL: the program's word  */
} REGISTRATION;

static const REGISTRATION kRegistrations[] = {
    { L"RegisterWindowsInstaller", L"\\msiexec.exe",        L"/regserver", 120000, L"MSIServer" },
    { L"RegisterWmiClasses",       L"\\wbem\\ExWmiPrv.exe", L"/register",  600000, NULL },
};
#define REGISTRATION_COUNT              (sizeof(kRegistrations) / sizeof(kRegistrations[0]))
#define WMI_REGISTRATION                (&kRegistrations[1])

#define LOOK_INTERVAL_MS                500      /* are the automatic services started? */
#define ATTEMPT_INTERVAL_MS             30000
#define ATTEMPTS                        20       /* ten minutes; then the next start of Windows goes on */
#define STOP_WAIT_MS                    5000
#define SETTLING_MS                     60000    /* the logon comes first */

static HANDLE g_registrationThread;
static HANDLE g_stopEvent;                       /* the service's; owned by exsvchost.c */

/* TRUE when the service is to stop; else after `milliseconds`. */
static BOOL StopsWithin(DWORD milliseconds)
{
    return WaitForSingleObject(g_stopEvent, milliseconds) != WAIT_TIMEOUT_;
}

static BOOL IsDue(const REGISTRATION *registration)
{
    HKEY record;
    DWORD due = 0, type = 0, bytes = sizeof(due);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInstallRecordKey, 0, KEY_QUERY_VALUE_, &record) != 0) return FALSE;
    if (RegQueryValueExW(record, registration->DueValue, NULL, &type, (BYTE *)&due, &bytes) != 0 || type != REG_DWORD_) due = 0;
    RegCloseKey(record);
    return due != 0;
}

static BOOL IsAnythingDue(void)
{
    DWORD index;
    for (index = 0; index < REGISTRATION_COUNT; index++)
        if (IsDue(&kRegistrations[index])) return TRUE;
    return FALSE;
}

static void IsDone(const REGISTRATION *registration)
{
    HKEY record;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInstallRecordKey, 0, KEY_SET_VALUE_, &record) != 0) return;
    RegDeleteValueW(record, registration->DueValue);
    RegCloseKey(record);
}

/* `text` + `more` in a buffer of `characters`; FALSE when it does not fit. */
static BOOL AppendText(WCHAR *text, DWORD characters, LPCWSTR more)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    for (; *more != 0; more++) {
        if (length + 1 >= characters) return FALSE;
        text[length++] = *more;
    }
    text[length] = 0;
    return TRUE;
}

/*----------------------------------------------------------------------------
 * WMI's database.
 *--------------------------------------------------------------------------*/
#define FILE_SHARE_EVERYTHING_          0x00000007UL
#define OPEN_EXISTING_                  3UL

typedef struct {                                 /* BY_HANDLE_FILE_INFORMATION */
    DWORD    attributes;
    FILETIME created, accessed, written;
    DWORD    volume, sizeHigh, sizeLow, links, numberHigh, numberLow;
} FILE_INFORMATION_;
__declspec(dllimport) BOOL    WINAPI GetFileInformationByHandle(HANDLE file, FILE_INFORMATION_ *information);

/* What tells the file from one made later under the same name. */
typedef struct { DWORD volume, numberHigh, numberLow; FILETIME created; } DATABASE_IDENTITY;
static const WCHAR kIdentityValue[] = L"WmiDatabase";    /* in the install record */

static BOOL DatabaseIdentity(DATABASE_IDENTITY *identity)
{
    WCHAR folder[MAX_PATH], path[MAX_PATH + 16];
    DWORD type = 0, bytes = sizeof(folder) - sizeof(WCHAR), length;
    FILE_INFORMATION_ information;
    HANDLE file;
    HKEY key;
    BOOL known = FALSE;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\Microsoft\\WBEM\\CIMOM", 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    if (RegQueryValueExW(key, L"Repository Directory", NULL, &type, (BYTE *)folder, &bytes) != 0 ||
        (type != REG_SZ_ && type != REG_EXPAND_SZ_)) bytes = 0;
    RegCloseKey(key);
    folder[bytes / sizeof(WCHAR)] = 0;
    length = ExpandEnvironmentStringsW(folder, path, MAX_PATH);
    if (bytes == 0 || length == 0 || length > MAX_PATH || !AppendText(path, sizeof(path) / sizeof(path[0]), L"\\CIM.REP")) return FALSE;
    file = CreateFileW(path, 0, FILE_SHARE_EVERYTHING_, NULL, OPEN_EXISTING_, 0, NULL);    /* only to ask about it: WMI holds it */
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    if (GetFileInformationByHandle(file, &information)) {
        identity->volume = information.volume;
        identity->numberHigh = information.numberHigh;
        identity->numberLow = information.numberLow;
        identity->created = information.created;
        known = TRUE;
    }
    CloseHandle(file);
    return known;
}

/* Whether the classes were registered in another database than the one there is. */
static BOOL IsDatabaseAnother(void)
{
    DATABASE_IDENTITY now, then;
    DWORD type = 0, bytes = sizeof(then), index;
    HKEY record;
    LONG result;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInstallRecordKey, 0, KEY_QUERY_VALUE_, &record) != 0) return FALSE;
    result = RegQueryValueExW(record, kIdentityValue, NULL, &type, (BYTE *)&then, &bytes);
    RegCloseKey(record);
    if (result != 0 || type != REG_BINARY_ || bytes != sizeof(then) || !DatabaseIdentity(&now)) return FALSE;    /* never registered, or no database */
    for (index = 0; index < sizeof(now); index++)
        if (((const BYTE *)&now)[index] != ((const BYTE *)&then)[index]) return TRUE;
    return FALSE;
}

static void RememberDatabase(void)
{
    DATABASE_IDENTITY identity;
    HKEY record;
    if (!DatabaseIdentity(&identity) ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInstallRecordKey, 0, KEY_SET_VALUE_, &record) != 0) return;
    RegSetValueExW(record, kIdentityValue, 0, REG_BINARY_, (const BYTE *)&identity, sizeof(identity));
    RegCloseKey(record);
}

static void MakeDue(const REGISTRATION *registration)
{
    static const DWORD due = 1;
    HKEY record;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kInstallRecordKey, 0, KEY_SET_VALUE_, &record) != 0) return;
    RegSetValueExW(record, registration->DueValue, 0, REG_DWORD_, (const BYTE *)&due, sizeof(due));
    RegCloseKey(record);
}

/* The service controller keeps its database locked while it starts the automatic
   services; until then it creates no service. */
static BOOL AutomaticServicesAreStarted(SC_HANDLE_ manager)
{
    BYTE buffer[1024];                           /* the status and, behind it, the name of who holds the lock */
    SERVICE_LOCK_STATUS *status = (SERVICE_LOCK_STATUS *)buffer;
    DWORD needed;
    return QueryServiceLockStatusW(manager, status, sizeof(buffer), &needed) && !status->isLocked;
}

static BOOL ServiceExists(SC_HANDLE_ manager, LPCWSTR name)
{
    SC_HANDLE_ service = OpenServiceW(manager, name, SERVICE_QUERY_STATUS_);
    if (service == NULL) return FALSE;
    CloseServiceHandle(service);
    return TRUE;
}

/* Runs "<system directory>\<program>" <option>. TRUE when it has ended with
   success; a program that takes too long, or longer than this service, is left
   alone. */
#define COMMAND_CHARACTERS              (MAX_PATH + 64)
static BOOL RunRegistration(const REGISTRATION *registration)
{
    WCHAR program[COMMAND_CHARACTERS], commandLine[COMMAND_CHARACTERS];
    STARTUP_INFORMATION startup;
    PROCESS_STARTED started;
    HANDLE ends[2];
    DWORD length = GetSystemDirectoryW(program, MAX_PATH), index, exitCode = 1;

    if (length == 0 || length >= MAX_PATH || !AppendText(program, COMMAND_CHARACTERS, registration->Program)) return FALSE;
    commandLine[0] = 0;
    if (!AppendText(commandLine, COMMAND_CHARACTERS, L"\"") || !AppendText(commandLine, COMMAND_CHARACTERS, program) ||
        !AppendText(commandLine, COMMAND_CHARACTERS, L"\" ") ||
        !AppendText(commandLine, COMMAND_CHARACTERS, registration->Option)) return FALSE;

    for (index = 0; index < sizeof(startup); index++) ((BYTE *)&startup)[index] = 0;
    startup.size = sizeof(startup);
    if (!CreateProcessW(program, commandLine, NULL, NULL, FALSE, CREATE_NO_WINDOW_, NULL, NULL, &startup, &started)) return FALSE;
    ends[0] = started.process;
    ends[1] = g_stopEvent;
    if (WaitForMultipleObjects(2, ends, FALSE, registration->LimitMs) != WAIT_OBJECT_0_ ||
        !GetExitCodeProcess(started.process, &exitCode)) exitCode = 1;
    CloseHandle(started.thread);
    CloseHandle(started.process);
    return exitCode == 0;
}

static DWORD WINAPI RegistrationThread(PVOID parameter)
{
    SC_HANDLE_ manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_ | SC_MANAGER_QUERY_LOCK_STATUS_);
    BOOL stops = manager == NULL;
    DWORD attempt, index;
    (void)parameter;

    while (!stops && !AutomaticServicesAreStarted(manager)) stops = StopsWithin(LOOK_INTERVAL_MS);
    if (!stops && IsDatabaseAnother()) MakeDue(WMI_REGISTRATION);       /* WMI is one of these services */
    for (attempt = 0; !stops && attempt < ATTEMPTS; attempt++) {
        for (index = 0; index < REGISTRATION_COUNT && !StopsWithin(0); index++) {
            const REGISTRATION *registration = &kRegistrations[index];
            if (!IsDue(registration)) continue;
            if (!RunRegistration(registration) || (registration->Service != NULL && !ServiceExists(manager, registration->Service)))
                continue;
            if (registration == WMI_REGISTRATION) RememberDatabase();
            IsDone(registration);
        }
        if (!IsAnythingDue()) break;
        stops = StopsWithin(ATTEMPT_INTERVAL_MS);
    }
    if (!stops && !StopsWithin(SETTLING_MS)) ExsFollowSystemDlls();
    if (manager != NULL) CloseServiceHandle(manager);
    return 0;
}

/* Called while the service starts. In every start but the first after Setup the
   thread has nothing to register; it looks after the system DLLs, and ends. */
void ExsStartInstallerRegistration(HANDLE stopEvent)
{
    DWORD threadId;
    g_stopEvent = stopEvent;
    g_registrationThread = CreateThread(NULL, 0, RegistrationThread, NULL, 0, &threadId);
}

/* Called with the stop event set, before it is closed. */
void ExsStopInstallerRegistration(void)
{
    if (g_registrationThread == NULL) return;
    WaitForSingleObject(g_registrationThread, STOP_WAIT_MS);
    CloseHandle(g_registrationThread);
    g_registrationThread = NULL;
}
