/*===========================================================================
  controlcodemap.c -- CTLMAP.EXE: which control codes every device and file
                      system of a machine knows. Run on Windows XP and on
                      Windows 2000 (alone, or with ExWrapper) and compared
                      with tools/compare_control_codes.py, its report shows
                      what Windows XP's drivers answer that Windows 2000's do
                      not (DEFERRED_LOWLEVEL.md, "Windows XP's control
                      codes").

  HOW IT WORKS
  Every device object the object manager's namespace shows -- the root
  directory and everything below \Device -- is opened (for reading and
  writing where that is allowed, then for reading, then with no right at all)
  and asked every control code of the usual device types: NtDeviceIoControlFile
  with no input and no output. A driver that does not know a code says so with
  one status for all of them (STATUS_INVALID_DEVICE_REQUEST, most often); a
  code it knows is answered otherwise -- the buffer is too small, the length is
  wrong, the caller is not allowed to -- or done. The status most codes of a
  device type get is the device's "not known"; every code with another status
  is reported. The same is done with NtFsControlFile for the file systems: the
  system volume, a folder and a file on it, a CD, the named pipes, the
  mailslots, the network redirectors.

  With no input and no output nothing on the machine is written or changed --
  but for the few codes that need no parameters. Those that would stop the
  machine under the test (taking the system volume offline, the bus resets)
  are left out and reported as SKIPPED. It is still a test for a machine
  nobody works on: a driver with an error in its parameter checks can stop the
  system.

  THE CALLS
  A device is opened without FILE_SYNCHRONOUS_IO, so a code that waits for
  something (the next key, the next event) comes back as STATUS_PENDING; it is
  cancelled. A code that does not come back at all is left behind on its
  thread after CALL_PATIENCE and reported as HANGS; a new thread goes on with
  the next code.

  THE REPORT (%SystemRoot%\CTLMAP.TXT, ANSI, one line for each fact)
    DEVICE <name> TYPE <device type> CHARACTERISTICS <n> ACCESS <granted>
    KIND <ioctl | fsctl> DEVICETYPE <hex> UNKNOWN <status> CODES <n>
    CODE <hex> <status>
  Progress and the end ("CTLMAP: DONE") go to COM1 as well.

  CTLMAP.EXE [/skip DEVICE] [/only DEVICE] [/types HEX,HEX,...] [/out FILE]
===========================================================================*/
#include "excore.h"

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor,
                 SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS_ Status; PVOID Pointer; } u; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef struct { ULONG DeviceType, Characteristics; } FILE_FS_DEVICE_INFORMATION_;
typedef struct { UNICODE_STRING_ Name, TypeName; } OBJECT_DIRECTORY_INFORMATION_;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateFileA(LPCSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) UINT    WINAPI GetWindowsDirectoryW(LPWSTR, UINT);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) LPSTR   WINAPI GetCommandLineA(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) DWORD   WINAPI GetVersion(void);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE);
__declspec(dllimport) UINT    WINAPI SetErrorMode(UINT);
__declspec(dllimport) DWORD   WINAPI GetLogicalDrives(void);
__declspec(dllimport) UINT    WINAPI GetDriveTypeW(LPCWSTR);
typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, THREAD_ROUTINE, PVOID, DWORD, PDWORD);

/* The native services this program is about; none has a kernel32 equivalent
   that shows the driver's own status. */
typedef NTSTATUS_ (WINAPI *PFN_OPEN_DIRECTORY)(HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS_ (WINAPI *PFN_QUERY_DIRECTORY)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef NTSTATUS_ (WINAPI *PFN_OPEN_FILE)(HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *PFN_CONTROL)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *PFN_QUERY_VOLUME)(HANDLE, IO_STATUS_BLOCK_ *, PVOID, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *PFN_CANCEL)(HANDLE, IO_STATUS_BLOCK_ *);
typedef NTSTATUS_ (WINAPI *PFN_CLOSE)(HANDLE);
static PFN_OPEN_DIRECTORY  NtOpenDirectoryObject_;
static PFN_QUERY_DIRECTORY NtQueryDirectoryObject_;
static PFN_OPEN_FILE       NtOpenFile_;
static PFN_CONTROL         NtDeviceIoControlFile_, NtFsControlFile_;
static PFN_QUERY_VOLUME    NtQueryVolumeInformationFile_;
static PFN_CANCEL          NtCancelIoFile_;
static PFN_CLOSE           NtClose_;

#define GENERIC_READ_             0x80000000UL
#define GENERIC_WRITE_            0x40000000UL
#define SYNCHRONIZE_              0x00100000UL
#define FILE_READ_ATTRIBUTES_     0x00000080UL
#define DIRECTORY_QUERY_          0x00000001UL
#define OBJ_CASE_INSENSITIVE_     0x00000040UL
#define FILE_SHARE_ALL_           0x00000007UL
#define FileFsDeviceInformation_  4UL
#define CREATE_ALWAYS_            2UL
#define OPEN_EXISTING_            3UL
#define DRIVE_CDROM_              5u
#define INVALID_HANDLE_           ((HANDLE)(LONG_PTR)-1)
#define STATUS_PENDING_           ((NTSTATUS_)0x00000103L)
#define STATUS_HANGS_             ((NTSTATUS_)0x7FFFFFFFL)      /* the call did not come back        */
#define STATUS_SKIPPED_           ((NTSTATUS_)0x7FFFFFFEL)      /* a code this program does not ask  */
#define WAIT_OBJECT_0_            0u

/* A control code: DeviceType << 16 | RequiredAccess << 14 | Function << 2 | Method. */
#define FUNCTIONS_LOW             0x300u        /* Microsoft's functions begin at 0 ...               */
#define FUNCTIONS_HIGH_FIRST      0x800u        /* ... and those left to the vendors at 0x800         */
#define FUNCTIONS_HIGH            0x100u
#define FUNCTIONS_ASKED           (FUNCTIONS_LOW + FUNCTIONS_HIGH)
#define CODES_PER_TYPE            (FUNCTIONS_ASKED * 16u)
#define PENDING_PATIENCE          60u           /* milliseconds a pending code gets to complete       */
#define CALL_PATIENCE             8000u         /* milliseconds a call may take before it counts as hanging */

/* The device types whose codes are asked: every type of the DDK's list, and
   the few drivers use beyond it -- the volume manager's 'V' and 'S', the
   mounted devices' 'M', the mount manager's 'm'. */
static USHORT g_deviceTypes[128];
static ULONG  g_deviceTypeCount;

static HANDLE g_report = INVALID_HANDLE_, g_serialPort = INVALID_HANDLE_;

/*----------------------------------------------------------------------------
 * Text and the report.
 *--------------------------------------------------------------------------*/
static ULONG AppendText(char *line, ULONG at, const char *text) { while (*text) line[at++] = *text++; return at; }
static ULONG AppendHex(char *line, ULONG at, ULONG value, int digits)
{
    int digit;
    for (digit = digits - 1; digit >= 0; digit--) line[at++] = "0123456789ABCDEF"[(value >> (digit * 4)) & 15];
    return at;
}
static ULONG AppendDecimal(char *line, ULONG at, ULONG value)
{
    char digits[12]; int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value);
    while (count) line[at++] = digits[--count];
    return at;
}
/* An object name as ANSI text: a character outside of it as '?'. */
static ULONG AppendName(char *line, ULONG at, const WCHAR *name, ULONG limit)
{
    while (*name && at < limit) { line[at++] = (*name >= 0x20 && *name < 0x7F) ? (char)*name : '?'; name++; }
    return at;
}
static void ReportLine(char *line, ULONG length, BOOL alsoSerial)
{
    DWORD written;
    line[length++] = '\r'; line[length++] = '\n';
    if (g_report != INVALID_HANDLE_) WriteFile(g_report, line, length, &written, NULL);
    if (alsoSerial && g_serialPort != INVALID_HANDLE_) WriteFile(g_serialPort, line, length, &written, NULL);
}

/*----------------------------------------------------------------------------
 * One call, on a thread of its own so that a code which never comes back
 * does not end the test.
 *--------------------------------------------------------------------------*/
typedef struct {
    HANDLE         file;                        /* the device or file asked                                   */
    BOOL           fileSystemControl;           /* NtFsControlFile instead of NtDeviceIoControlFile           */
    ULONG          deviceType;
    ULONG          first, next, end;            /* the indexes of codes asked: g_statuses[first..end)         */
    HANDLE         completion;                  /* the event of the asynchronous calls                        */
    HANDLE         finished;
    volatile LONG  abandoned;                   /* the watching thread has given this one up                  */
} ASKER;
static NTSTATUS_ g_statuses[CODES_PER_TYPE];

static ULONG CodeOfIndex(ULONG deviceType, ULONG index)
{
    ULONG function = index >> 4;
    if (function >= FUNCTIONS_LOW) function = FUNCTIONS_HIGH_FIRST + (function - FUNCTIONS_LOW);
    return (deviceType << 16) | (((index >> 2) & 3) << 14) | (function << 2) | (index & 3);
}

/* Codes that need no parameters and would take the machine away from under
   the test. */
static BOOL IsLeftOut(ULONG code)
{
    switch (code) {
    case 0x0056C00C:                            /* IOCTL_VOLUME_OFFLINE: the system volume, gone               */
    case 0x002D5000:                            /* IOCTL_STORAGE_RESET_BUS                                     */
    case 0x002D5004:                            /* IOCTL_STORAGE_RESET_DEVICE                                  */
    case 0x002D1000:                            /* IOCTL_STORAGE_RESET_BUS, as it was before Windows 2000      */
    case 0x002D1004:
    case 0x00090020:                            /* FSCTL_DISMOUNT_VOLUME                                       */
        return TRUE;
    }
    return FALSE;
}

static NTSTATUS_ AskOneCode(ASKER *asker, ULONG code)
{
    IO_STATUS_BLOCK_ ioStatus;
    NTSTATUS_ status;
    ioStatus.u.Status = STATUS_PENDING_;
    ioStatus.Information = 0;
    ResetEvent(asker->completion);
    status = (asker->fileSystemControl ? NtFsControlFile_ : NtDeviceIoControlFile_)(asker->file, asker->completion, NULL, NULL,
                                                                                    &ioStatus, code, NULL, 0, NULL, 0);
    if (status == STATUS_PENDING_) {
        if (WaitForSingleObject(asker->completion, PENDING_PATIENCE) == WAIT_OBJECT_0_) return ioStatus.u.Status;
        { IO_STATUS_BLOCK_ cancelStatus; NtCancelIoFile_(asker->file, &cancelStatus); }
        WaitForSingleObject(asker->completion, 0xFFFFFFFFUL);        /* a driver that cannot cancel: a hang  */
        return STATUS_PENDING_;
    }
    return status;
}

static DWORD WINAPI AskCodes(PVOID parameter)
{
    ASKER *asker = (ASKER *)parameter;
    while (asker->next < asker->end && !asker->abandoned) {
        ULONG code = CodeOfIndex(asker->deviceType, asker->next);
        NTSTATUS_ status = IsLeftOut(code) ? STATUS_SKIPPED_ : AskOneCode(asker, code);
        if (asker->abandoned) return 0;
        g_statuses[asker->next] = status;
        asker->next++;
    }
    SetEvent(asker->finished);
    return 0;
}

/* Every code of a device type, a hanging one skipped. The askers left behind
   keep their structures: their threads may still use them. */
static ASKER g_askers[64];
static ULONG g_askerCount;

static BOOL AskDeviceType(HANDLE file, BOOL fileSystemControl, ULONG deviceType)
{
    ULONG next = 0;
    while (next < CODES_PER_TYPE) {
        ASKER *asker;
        HANDLE thread;
        ULONG lastSeen;
        DWORD lastProgress;
        if (g_askerCount == sizeof(g_askers) / sizeof(g_askers[0])) return FALSE;      /* too many hanging codes */
        asker = &g_askers[g_askerCount];
        asker->file = file;
        asker->fileSystemControl = fileSystemControl;
        asker->deviceType = deviceType;
        asker->first = asker->next = next;
        asker->end = CODES_PER_TYPE;
        asker->abandoned = 0;
        asker->completion = CreateEventW(NULL, FALSE, FALSE, NULL);
        asker->finished = CreateEventW(NULL, TRUE, FALSE, NULL);
        thread = CreateThread(NULL, 0, AskCodes, asker, 0, NULL);
        if (thread == NULL) return FALSE;
        lastSeen = asker->next;
        lastProgress = GetTickCount();
        while (WaitForSingleObject(asker->finished, 250) != WAIT_OBJECT_0_) {
            ULONG seen = asker->next;
            if (seen != lastSeen) { lastSeen = seen; lastProgress = GetTickCount(); }
            else if (GetTickCount() - lastProgress > CALL_PATIENCE) { asker->abandoned = 1; break; }
        }
        CloseHandle(thread);
        if (!asker->abandoned) {
            WaitForSingleObject(asker->finished, 0xFFFFFFFFUL);
            CloseHandle(asker->completion);
            CloseHandle(asker->finished);
            return TRUE;                                        /* this structure is free for the next type   */
        }
        g_statuses[lastSeen] = STATUS_HANGS_;
        next = lastSeen + 1;
        g_askerCount++;
    }
    return TRUE;
}

/*----------------------------------------------------------------------------
 * The report of a device type: the usual status, and the codes with another.
 *--------------------------------------------------------------------------*/
static void ReportDeviceType(const char *kind, ULONG deviceType)
{
    char line[160];
    NTSTATUS_ usual = g_statuses[0];
    ULONG index, best = 0, others = 0, length;

    /* The most frequent status: one pass for each distinct status -- there
       are only a handful. */
    for (index = 0; index < CODES_PER_TYPE; index++) {
        ULONG other, count = 0;
        BOOL seenBefore = FALSE;
        if (index > 0 && g_statuses[index] == g_statuses[index - 1]) continue;
        for (other = 0; other < index && !seenBefore; other++) seenBefore = g_statuses[other] == g_statuses[index];
        if (seenBefore) continue;
        for (other = index; other < CODES_PER_TYPE; other++) if (g_statuses[other] == g_statuses[index]) count++;
        if (count > best) { best = count; usual = g_statuses[index]; }
    }
    for (index = 0; index < CODES_PER_TYPE; index++) if (g_statuses[index] != usual) others++;
    if (others == 0) return;                                    /* no code of this type is known              */
    length = AppendText(line, 0, "KIND "); length = AppendText(line, length, kind);
    length = AppendText(line, length, " DEVICETYPE "); length = AppendHex(line, length, deviceType, 4);
    length = AppendText(line, length, " UNKNOWN "); length = AppendHex(line, length, (ULONG)usual, 8);
    length = AppendText(line, length, " CODES "); length = AppendDecimal(line, length, others);
    ReportLine(line, length, FALSE);
    for (index = 0; index < CODES_PER_TYPE; index++) {
        if (g_statuses[index] == usual) continue;
        length = AppendText(line, 0, "CODE "); length = AppendHex(line, length, CodeOfIndex(deviceType, index), 8);
        line[length++] = ' ';
        if (g_statuses[index] == STATUS_HANGS_) length = AppendText(line, length, "HANGS");
        else if (g_statuses[index] == STATUS_SKIPPED_) length = AppendText(line, length, "SKIPPED");
        else length = AppendHex(line, length, (ULONG)g_statuses[index], 8);
        ReportLine(line, length, FALSE);
    }
}

/*----------------------------------------------------------------------------
 * A device or a file: opened, described, asked.
 *--------------------------------------------------------------------------*/
static BOOL TextEqual(const WCHAR *left, const char *right)
{
    for (; *left && *right; left++, right++) {
        WCHAR a = *left, b = (WCHAR)(UCHAR)*right;
        if (a >= 'a' && a <= 'z') a -= 32;
        if (b >= 'a' && b <= 'z') b -= 32;
        if (a != b) return FALSE;
    }
    return *left == 0 && *right == 0;
}
#define NAMES_MAXIMUM 16
static char *g_skippedNames[NAMES_MAXIMUM], *g_onlyNames[NAMES_MAXIMUM];
static ULONG g_skippedCount, g_onlyCount;

static BOOL IsWanted(const WCHAR *name)
{
    ULONG index;
    for (index = 0; index < g_skippedCount; index++) if (TextEqual(name, g_skippedNames[index])) return FALSE;
    if (g_onlyCount == 0) return TRUE;
    for (index = 0; index < g_onlyCount; index++) if (TextEqual(name, g_onlyNames[index])) return TRUE;
    return FALSE;
}

static void MapObject(const WCHAR *name, BOOL fileSystemControl)
{
    static const ULONG accesses[] = { GENERIC_READ_ | GENERIC_WRITE_ | SYNCHRONIZE_, GENERIC_READ_ | SYNCHRONIZE_,
                                      FILE_READ_ATTRIBUTES_ | SYNCHRONIZE_ };
    char line[700];
    UNICODE_STRING_ objectName;
    OBJECT_ATTRIBUTES_ attributes;
    IO_STATUS_BLOCK_ ioStatus;
    FILE_FS_DEVICE_INFORMATION_ deviceInformation;
    HANDLE file = NULL;
    NTSTATUS_ status = 0;
    ULONG length = 0, attempt, index;

    if (!IsWanted(name)) return;
    while (name[length]) length++;
    objectName.Buffer = (WCHAR *)name;
    objectName.Length = (USHORT)(length * sizeof(WCHAR));
    objectName.MaximumLength = objectName.Length;
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &objectName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE_;
    attributes.SecurityDescriptor = attributes.SecurityQualityOfService = NULL;

    length = AppendText(line, 0, fileSystemControl ? "FILESYSTEM " : "DEVICE ");
    length = AppendName(line, length, name, 600);
    for (attempt = 0; attempt < 3; attempt++) {
        status = NtOpenFile_(&file, accesses[attempt], &attributes, &ioStatus, FILE_SHARE_ALL_, 0);
        if (status >= 0) break;
    }
    if (status < 0) {
        length = AppendText(line, length, " NOTOPENED "); length = AppendHex(line, length, (ULONG)status, 8);
        ReportLine(line, length, TRUE);
        return;
    }
    deviceInformation.DeviceType = deviceInformation.Characteristics = 0;
    status = NtQueryVolumeInformationFile_(file, &ioStatus, &deviceInformation, sizeof(deviceInformation), FileFsDeviceInformation_);
    length = AppendText(line, length, " TYPE "); length = AppendHex(line, length, deviceInformation.DeviceType, 4);
    length = AppendText(line, length, " CHARACTERISTICS "); length = AppendHex(line, length, deviceInformation.Characteristics, 8);
    length = AppendText(line, length, " ACCESS ");
    length = AppendText(line, length, attempt == 0 ? "readwrite" : attempt == 1 ? "read" : "none");
    ReportLine(line, length, TRUE);
    for (index = 0; index < g_deviceTypeCount; index++) {
        if (!AskDeviceType(file, fileSystemControl, g_deviceTypes[index])) {
            length = AppendText(line, 0, "TOO MANY HANGING CODES");
            ReportLine(line, length, TRUE);
            break;
        }
        ReportDeviceType(fileSystemControl ? "fsctl" : "ioctl", g_deviceTypes[index]);
    }
    NtClose_(file);
}

/*----------------------------------------------------------------------------
 * The object manager's namespace.
 *--------------------------------------------------------------------------*/
#define PATH_MAXIMUM 512
static BOOL NameIs(const UNICODE_STRING_ *name, const char *text)
{
    ULONG index, count = name->Length / sizeof(WCHAR);
    for (index = 0; index < count; index++) if (text[index] == 0 || name->Buffer[index] != (WCHAR)(UCHAR)text[index]) return FALSE;
    return text[count] == 0;
}

static void MapDirectory(const WCHAR *path, BOOL recurse, ULONG depth)
{
    static UCHAR entryBuffers[4][2048];
    UNICODE_STRING_ directoryName;
    OBJECT_ATTRIBUTES_ attributes;
    HANDLE directory;
    ULONG context = 0, returned, length = 0;
    BOOLEAN restart = TRUE;

    if (depth >= 4) return;
    while (path[length]) length++;
    directoryName.Buffer = (WCHAR *)path;
    directoryName.Length = directoryName.MaximumLength = (USHORT)(length * sizeof(WCHAR));
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &directoryName;
    attributes.Attributes = OBJ_CASE_INSENSITIVE_;
    attributes.SecurityDescriptor = attributes.SecurityQualityOfService = NULL;
    if (NtOpenDirectoryObject_(&directory, DIRECTORY_QUERY_, &attributes) < 0) return;
    while (NtQueryDirectoryObject_(directory, entryBuffers[depth], sizeof(entryBuffers[depth]), TRUE, restart, &context, &returned) >= 0) {
        OBJECT_DIRECTORY_INFORMATION_ *entry = (OBJECT_DIRECTORY_INFORMATION_ *)entryBuffers[depth];
        WCHAR child[PATH_MAXIMUM];
        ULONG at = 0, index, count = entry->Name.Length / sizeof(WCHAR);
        restart = FALSE;
        if (length + count + 2 > PATH_MAXIMUM) continue;
        for (index = 0; index < length; index++) child[at++] = path[index];
        if (at == 0 || child[at - 1] != '\\') child[at++] = '\\';
        for (index = 0; index < count; index++) child[at++] = entry->Name.Buffer[index];
        child[at] = 0;
        if (NameIs(&entry->TypeName, "Device")) MapObject(child, FALSE);
        else if (recurse && NameIs(&entry->TypeName, "Directory")) MapDirectory(child, TRUE, depth + 1);
    }
    NtClose_(directory);
}

/* The file systems: the system volume, its Windows folder, this program's
   own file, every CD, and the file systems without a disk. */
static void MapFileSystems(void)
{
    static const WCHAR prefix[] = { '\\', '?', '?', '\\', 0 };
    static const WCHAR namedPipes[] = { '\\','D','e','v','i','c','e','\\','N','a','m','e','d','P','i','p','e','\\', 0 };
    static const WCHAR mailslots[] = { '\\','D','e','v','i','c','e','\\','M','a','i','l','s','l','o','t','\\', 0 };
    static const WCHAR redirector[] = { '\\','D','e','v','i','c','e','\\','L','a','n','m','a','n','R','e','d','i','r','e','c','t','o','r', 0 };
    static const WCHAR webRedirector[] = { '\\','D','e','v','i','c','e','\\','W','e','b','D','a','v','R','e','d','i','r','e','c','t','o','r', 0 };
    static const WCHAR uncProvider[] = { '\\','D','e','v','i','c','e','\\','M','u','p', 0 };
    static const WCHAR distributedFileSystem[] = { '\\','D','f','s', 0 };
    static const WCHAR *const withoutDisk[] = { namedPipes, mailslots, redirector, webRedirector, uncProvider, distributedFileSystem };
    WCHAR path[PATH_MAXIMUM], windowsDirectory[260];
    DWORD drives = GetLogicalDrives();
    ULONG at, index, letter;

    for (at = 0; prefix[at]; at++) path[at] = prefix[at];
    if (GetWindowsDirectoryW(windowsDirectory, 260) == 0) return;
    path[at] = windowsDirectory[0]; path[at + 1] = ':'; path[at + 2] = 0;
    MapObject(path, TRUE);                                                              /* the volume         */
    for (index = 0; windowsDirectory[index]; index++) path[at + index] = windowsDirectory[index];
    path[at + index] = 0;
    MapObject(path, TRUE);                                                              /* a folder           */
    if (GetModuleFileNameW(NULL, path + at, PATH_MAXIMUM - at) != 0) MapObject(path, TRUE);   /* a file            */
    for (letter = 0; letter < 26; letter++) {
        WCHAR root[4];
        root[0] = (WCHAR)('A' + letter); root[1] = ':'; root[2] = '\\'; root[3] = 0;
        if ((drives & (1u << letter)) == 0 || GetDriveTypeW(root) != DRIVE_CDROM_) continue;
        path[at] = root[0]; path[at + 1] = ':'; path[at + 2] = 0;
        MapObject(path, TRUE);
    }
    for (index = 0; index < sizeof(withoutDisk) / sizeof(withoutDisk[0]); index++) MapObject(withoutDisk[index], TRUE);
}

/*----------------------------------------------------------------------------
 * The command line.
 *--------------------------------------------------------------------------*/
static char *NextWord(char **position)
{
    char *start, *at = *position;
    char quote = ' ';
    while (*at == ' ' || *at == '\t') at++;
    if (*at == 0) { *position = at; return NULL; }
    if (*at == '"') { quote = '"'; at++; }
    start = at;
    while (*at && *at != quote && !(quote == ' ' && *at == '\t')) at++;
    if (*at) *at++ = 0;
    *position = at;
    return start;
}
static BOOL WordIs(const char *word, const char *option)
{
    for (; *word && *option; word++, option++) if ((*word | 0x20) != (*option | 0x20)) return FALSE;
    return *word == 0 && *option == 0;
}
static void TakeDeviceTypes(const char *list)
{
    g_deviceTypeCount = 0;
    while (*list && g_deviceTypeCount < sizeof(g_deviceTypes) / sizeof(g_deviceTypes[0])) {
        ULONG value = 0;
        for (; *list && *list != ','; list++) {
            char digit = *list;
            value = value * 16 + (ULONG)(digit <= '9' ? digit - '0' : (digit | 0x20) - 'a' + 10);
        }
        if (*list == ',') list++;
        g_deviceTypes[g_deviceTypeCount++] = (USHORT)value;
    }
}

void __stdcall start(void)
{
    static const USHORT typesBeyondTheList[] = { 0x4D, 0x53, 0x56, 0x6D };
    static const WCHAR reportName[] = { '\\','C','T','L','M','A','P','.','T','X','T', 0 };
    static const WCHAR rootDirectory[] = { '\\', 0 }, deviceDirectory[] = { '\\','D','e','v','i','c','e', 0 };
    HMODULE nativeLibrary = GetModuleHandleA("ntdll.dll");
    WCHAR reportPath[300];
    char *position = GetCommandLineA(), *word, *reportFile = NULL;
    char line[120];
    ULONG index, length, at;
    DWORD started = GetTickCount();

    for (index = 1; index <= 0x3A; index++) g_deviceTypes[g_deviceTypeCount++] = (USHORT)index;
    for (index = 0; index < sizeof(typesBeyondTheList) / sizeof(typesBeyondTheList[0]); index++)
        g_deviceTypes[g_deviceTypeCount++] = typesBeyondTheList[index];
    NextWord(&position);                                                                /* the program's name */
    while ((word = NextWord(&position)) != NULL) {
        char *value = NextWord(&position);
        if (value == NULL) break;
        if (WordIs(word, "/skip") && g_skippedCount < NAMES_MAXIMUM) g_skippedNames[g_skippedCount++] = value;
        else if (WordIs(word, "/only") && g_onlyCount < NAMES_MAXIMUM) g_onlyNames[g_onlyCount++] = value;
        else if (WordIs(word, "/types")) TakeDeviceTypes(value);
        else if (WordIs(word, "/out")) reportFile = value;
    }

    NtOpenDirectoryObject_ = (PFN_OPEN_DIRECTORY)GetProcAddress(nativeLibrary, "NtOpenDirectoryObject");
    NtQueryDirectoryObject_ = (PFN_QUERY_DIRECTORY)GetProcAddress(nativeLibrary, "NtQueryDirectoryObject");
    NtOpenFile_ = (PFN_OPEN_FILE)GetProcAddress(nativeLibrary, "NtOpenFile");
    NtDeviceIoControlFile_ = (PFN_CONTROL)GetProcAddress(nativeLibrary, "NtDeviceIoControlFile");
    NtFsControlFile_ = (PFN_CONTROL)GetProcAddress(nativeLibrary, "NtFsControlFile");
    NtQueryVolumeInformationFile_ = (PFN_QUERY_VOLUME)GetProcAddress(nativeLibrary, "NtQueryVolumeInformationFile");
    NtCancelIoFile_ = (PFN_CANCEL)GetProcAddress(nativeLibrary, "NtCancelIoFile");
    NtClose_ = (PFN_CLOSE)GetProcAddress(nativeLibrary, "NtClose");
    SetErrorMode(0x8003);                                       /* no "insert a disk" message box             */

    g_serialPort = CreateFileA("\\\\.\\COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
    if (reportFile != NULL) {
        g_report = CreateFileA(reportFile, GENERIC_WRITE_, 1, NULL, CREATE_ALWAYS_, 0, NULL);
    } else if ((length = GetWindowsDirectoryW(reportPath, 260)) != 0) {
        for (at = 0; reportName[at]; at++) reportPath[length + at] = reportName[at];
        reportPath[length + at] = 0;
        g_report = CreateFileW(reportPath, GENERIC_WRITE_, 1, NULL, CREATE_ALWAYS_, 0, NULL);
    }
    length = AppendText(line, 0, "CTLMAP: SYSTEM ");
    length = AppendHex(line, length, GetVersion(), 8);
    ReportLine(line, length, TRUE);

    MapDirectory(rootDirectory, FALSE, 0);
    MapDirectory(deviceDirectory, TRUE, 0);
    MapFileSystems();

    length = AppendText(line, 0, "CTLMAP: DONE after ");
    length = AppendDecimal(line, length, (GetTickCount() - started) / 1000);
    length = AppendText(line, length, " s");
    ReportLine(line, length, TRUE);
    CloseHandle(g_report);
    ExitProcess(0);
}
