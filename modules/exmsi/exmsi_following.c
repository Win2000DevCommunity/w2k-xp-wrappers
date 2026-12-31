/*===========================================================================
  exmsi_following.c -- which Windows version the packages of an installation
                       are told: the one the program sees that asked for it.

  WHOM AN INSTALLATION IS DONE FOR
    (Windows Installer 4.5's msi.dll, read with Microsoft's symbols)
    A program's MsiInstallProduct, or "msiexec /i", ends in a call of the
    Windows Installer service: IMsiServer::DoInstall, a remote procedure call
    on the same machine. The service answers it by running the engine in a new
    thread (MsiUIMessageContext::RunInstall, MainEngineThread). The engine
    starts further threads: for custom actions, for the custom action servers,
    for an installation within the installation (NestedInstallThread).
      * The thread that answers the call knows who called: the RPC runtime has
        recorded the client's process (ExRpcrt4CallingProcess).
      * What that program sees is in its process environment block, where every
        version function reads it -- whoever wrote it there: ExCompat for a
        remembered program or a compatibility layer, ExSpoof for a program run
        once.
      * ExMsi stands in for CreateThread in msi.dll: a new thread works for
        whom the thread works that starts it. What is known about its work
        (EXM_WORK) stands at the bottom of its stack, and its thread local
        storage says where; so two installations never mix, and nothing is
        left when the thread ends.
    A program that asks for dialogs runs the engine in its own process first.
    If it was given another Windows, msi.dll there sees it by itself.

  A PRODUCT KEEPS ITS WINDOWS
    A product that was installed for Windows XP is later repaired, changed or
    removed by somebody else: Add/Remove Programs, Windows Explorer for a
    shortcut whose program is missing. Its package decides by the same
    conditions as at the installation, and must get the same answers: packages
    without an "Installed OR" in their launch condition could not even be
    removed again. So the version a package was told is remembered by its
    product code
        HKLM\SOFTWARE\ExWrapper\PackageVersions
            {product code} = "5.1.2600.3"
    and told again, in the service and in the program that shows the dialogs,
    when the program that asks sees the Windows that runs. A program that sees
    another Windows has the last word: whoever chose it for a setup means this
    installation -- but not the older version that the new one removes on the
    way: that is told what it was told before.

    A program that was started with "Run as newer NT" sees the oldest Windows
    that is enough for itself. A package it brings may need a newer one -- or
    take that one alone which it was made for: a package that refuses what the
    program sees is told what it takes, and a product that was installed for a
    newer Windows keeps that. That this was asked for is a word in the
    environment variable by which compatibility layers are inherited
    (include/exlayers.h); the service reads it in the program's memory, like the
    version.

    The note of a product that is no longer installed counts for nothing and
    is thrown away. One case looks like that and is not: a package can restart
    Windows in the middle (its ForceReboot action), before the product is
    known. Windows Installer has then left a command in the registry's RunOnce
    key that goes on with it, and by that the installation is recognized.

  WHEN NOBODY HAS CHOSEN
    A package for Windows XP that is opened in Windows Explorer, or installed by
    a program that sees Windows 2000, would refuse. It is asked beforehand
    (exmsi_analysis.c), and what it takes is noted like a program's choice. The
    package is the file the engine's thread has opened last when it asks.
===========================================================================*/
#include "exmsi_private.h"
#include "exlayers.h"

__declspec(dllimport) DWORD  WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID  WINAPI TlsGetValue(DWORD index);
__declspec(dllimport) BOOL   WINAPI TlsSetValue(DWORD index, PVOID value);
__declspec(dllimport) HANDLE WINAPI CreateThread(void *attributes, SIZE_T stackSize, void *startRoutine,
                                                 void *parameter, DWORD creationFlags, DWORD *threadId);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) HANDLE WINAPI OpenProcess(DWORD access, BOOL inherit, DWORD processId);
__declspec(dllimport) BOOL   WINAPI ReadProcessMemory(HANDLE process, const void *address, void *buffer,
                                                      SIZE_T bytes, SIZE_T *bytesRead);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE WINAPI GetCurrentThread(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) void   WINAPI SetLastError(DWORD error);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) LPWSTR WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD  WINAPI GetEnvironmentVariableW(LPCWSTR name, LPWSTR value, DWORD capacity);
__declspec(dllimport) BOOL   WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL   WINAPI SetThreadToken(HANDLE *thread, HANDLE token);
__declspec(dllimport) LONG   WINAPI RegOpenKeyExW(HANDLE key, LPCWSTR subKey, DWORD options, DWORD access, HANDLE *result);
__declspec(dllimport) LONG   WINAPI RegCreateKeyExW(HANDLE key, LPCWSTR subKey, DWORD reserved, LPWSTR className,
                                                    DWORD options, DWORD access, void *security, HANDLE *result,
                                                    DWORD *disposition);
__declspec(dllimport) LONG   WINAPI RegQueryValueExW(HANDLE key, LPCWSTR name, DWORD *reserved, DWORD *type,
                                                     BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG   WINAPI RegSetValueExW(HANDLE key, LPCWSTR name, DWORD reserved, DWORD type,
                                                   const BYTE *data, DWORD bytes);
__declspec(dllimport) LONG   WINAPI RegDeleteValueW(HANDLE key, LPCWSTR name);
__declspec(dllimport) LONG   WINAPI RegCloseKey(HANDLE key);

/* ExRpcrt4: the process whose local call this thread is answering, or 0. */
__declspec(dllimport) ULONG  WINAPI ExRpcrt4CallingProcess(void);

#define EXM_TLS_OUT_OF_INDEXES       0xFFFFFFFFu
#define EXM_PROCESS_VM_READ          0x0010u
#define EXM_PROCESS_QUERY_INFORMATION 0x0400u
#define EXM_TOKEN_IMPERSONATE        0x0004u
#define EXM_HKEY_LOCAL_MACHINE       ((HANDLE)(ULONG_PTR)0x80000002u)
#define EXM_KEY_QUERY_VALUE          0x0001u
#define EXM_KEY_SET_VALUE            0x0002u
#define EXM_REG_SZ                   1u

/* The process environment block (the same in Windows 2000 and Windows XP): its
   version, 16 bytes from OSMajorVersion to OSPlatformId, and the parameters
   the process was started with, its command line among them. */
#define EXM_PEB_PARAMETERS_OFFSET    0x010u
#define EXM_PEB_VERSION_OFFSET       0x0A4u
#define EXM_COMMAND_LINE_OFFSET      0x040u      /* in RTL_USER_PROCESS_PARAMETERS: a UNICODE_STRING */
#define EXM_ENVIRONMENT_OFFSET       0x048u      /* there, too: the address of the environment block */
#define EXM_ENVIRONMENT_BYTES        0x20000u    /* more of one is not looked at */
#define EXM_PAGE_BYTES               0x1000u
typedef struct _EXM_PEB_VERSION {
    ULONG  Major;
    ULONG  Minor;
    USHORT Build;
    USHORT ServicePack;              /* major number in the high byte */
    ULONG  PlatformId;
} EXM_PEB_VERSION;

/* The version of the Windows that runs, in the user shared data the kernel
   fills and no process can change. */
#define EXM_SHARED_NT_MAJOR_VERSION  (*(const volatile ULONG *)0x7FFE026Cu)
#define EXM_SHARED_NT_MINOR_VERSION  (*(const volatile ULONG *)0x7FFE0270u)

typedef struct _EXM_PROCESS_BASIC_INFORMATION {
    LONG      ExitStatus;
    BYTE     *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} EXM_PROCESS_BASIC_INFORMATION;

typedef int (WINAPI *PFN_MsiQueryProductStateW)(LPCWSTR productCode);
#define EXM_INSTALLSTATE_UNKNOWN     (-1)        /* the product is neither installed nor advertised */

/* What is known about the work of a thread that msi.dll has started. */
typedef struct _EXM_WORK {
    /* (EXM_NO_VERSION: the Windows that runs.) */
    EXM_VERSION AskerVersion;            /* the Windows seen by who asked for the work: a program, or a package
                                            for what is installed or removed within its installation */
    EXM_VERSION Version;                 /* the Windows the work's package is told; the asker's until that is known */
    BOOL        IsWithinInstallation;    /* a thread at work on an installation has started this one */
    BOOL        GoesOnAfterRestart;      /* Windows was restarted in the middle of it and has started it again */
    BOOL        TakesNewer;              /* the user has asked for "a newer NT" as the program and each of its
                                            packages needs it: any Windows a package takes may be told */

    /* Of the thread the engine runs in alone: */
    WCHAR       OpenedFile[MAX_PATH];    /* the compound file it has opened last */
    WCHAR       AskedAbout[EXM_PRODUCT_CODE_CAPACITY];    /* the product Version is for; empty: none yet */
    EXM_VERSION PackageAsksFor;          /* what the package said when it was asked, for its other product codes */
} EXM_WORK;

static DWORD                         g_workSlot = EXM_TLS_OUT_OF_INDEXES;      /* where a thread's EXM_WORK is */
static BOOL                          g_isService;
static PFN_NtQueryInformationProcess g_queryInformationProcess;
static PFN_MsiQueryProductStateW     g_queryProductState;

static const WCHAR kPackageVersionsKey[] = L"SOFTWARE\\ExWrapper\\PackageVersions";

BOOL ExmFollowingStart(HMODULE installerEngine, BOOL isService)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    g_isService = isService;
    /* A program can load msi.dll again, and find it somewhere else. */
    g_queryProductState = (PFN_MsiQueryProductStateW)GetProcAddress(installerEngine, "MsiQueryProductStateW");
    if (ntdll != NULL && g_queryInformationProcess == NULL)
        g_queryInformationProcess = (PFN_NtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (g_queryInformationProcess == NULL || g_queryProductState == NULL) return FALSE;
    if (g_workSlot == EXM_TLS_OUT_OF_INDEXES) g_workSlot = TlsAlloc();
    return g_workSlot != EXM_TLS_OUT_OF_INDEXES;
}

/*---------------------------------------------------------------------------
  A service's thread that impersonates its client, as the service again.
---------------------------------------------------------------------------*/

/* Returns the client's token for ExmBecomeClientAgain, or NULL when the thread
   was not impersonating (or keeps its token: then nothing changes). */
static HANDLE ExmBecomeSelf(void)
{
    HANDLE clientToken = NULL;
    if (!OpenThreadToken(GetCurrentThread(), EXM_TOKEN_IMPERSONATE, TRUE, &clientToken)) return NULL;
    if (!SetThreadToken(NULL, NULL)) {
        CloseHandle(clientToken);
        return NULL;
    }
    return clientToken;
}

static void ExmBecomeClientAgain(HANDLE clientToken)
{
    if (clientToken == NULL) return;
    SetThreadToken(NULL, clientToken);
    CloseHandle(clientToken);
}

/*---------------------------------------------------------------------------
  What a program sees.
---------------------------------------------------------------------------*/

static BOOL ExmIsRunningVersion(ULONG major, ULONG minor)
{
    return major == EXM_SHARED_NT_MAJOR_VERSION && minor == EXM_SHARED_NT_MINOR_VERSION;
}

static EXM_VERSION ExmPackPebVersion(const EXM_PEB_VERSION *seen)
{
    return ExmPackVersion(seen->Major, seen->Minor, seen->Build, seen->ServicePack >> 8);
}

/* The version msi.dll is told in this process. */
static EXM_VERSION ExmVersionToldHere(void)
{
    const BYTE *peb;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return ExmPackPebVersion((const EXM_PEB_VERSION *)(peb + EXM_PEB_VERSION_OFFSET));
}

static BOOL ExmReadProcess(HANDLE process, const void *address, void *buffer, SIZE_T bytes)
{
    SIZE_T bytesRead = 0;
    return ReadProcessMemory(process, address, buffer, bytes, &bytesRead) && bytesRead == bytes;
}

/* Whether a command line of `characters` characters is the one with which
   Windows Installer goes on after a restart (ForceReboot in msi.dll):
       msiexec.exe /@ "entry"      the whole command is an entry of the registry
                                   key ...\Installer\RunOnceEntries
       msiexec.exe /I ... AFTERREBOOT=1 ...
                                   that command itself, from older versions */
static BOOL ExmCommandGoesOnAfterRestart(const WCHAR *commandLine, ULONG characters)
{
    static const char *const kMarks[] = { " /@ ", " AFTERREBOOT=" };
    ULONG mark, i, k;

    for (mark = 0; mark < sizeof(kMarks) / sizeof(kMarks[0]); mark++) {
        for (i = 0; i < characters; i++) {
            for (k = 0; kMarks[mark][k] != 0 && i + k < characters && commandLine[i + k] == (WCHAR)kMarks[mark][k]; k++) { }
            if (kMarks[mark][k] == 0) return TRUE;
        }
    }
    return FALSE;
}

/* The same about another process. */
static BOOL ExmProcessGoesOnAfterRestart(HANDLE process, const BYTE *peb)
{
    struct { USHORT Bytes, Capacity; const WCHAR *Text; } commandLine;     /* UNICODE_STRING */
    const BYTE *parameters;
    WCHAR *text;
    BOOL   goesOn = FALSE;

    if (!ExmReadProcess(process, peb + EXM_PEB_PARAMETERS_OFFSET, &parameters, sizeof(parameters)) ||
        !ExmReadProcess(process, parameters + EXM_COMMAND_LINE_OFFSET, &commandLine, sizeof(commandLine)) ||
        commandLine.Bytes == 0)
        return FALSE;
    text = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, commandLine.Bytes);
    if (text == NULL) return FALSE;
    if (ExmReadProcess(process, commandLine.Text, text, commandLine.Bytes))
        goesOn = ExmCommandGoesOnAfterRestart(text, commandLine.Bytes / sizeof(WCHAR));
    HeapFree(GetProcessHeap(), 0, text);
    return goesOn;
}

/* Whether __COMPAT_LAYER in an environment block says "a newer NT". */
static BOOL ExmBlockTakesNewer(const WCHAR *block, ULONG characters)
{
    WCHAR value[EX_LAYER_STRING_CAPACITY];
    EX_LAYER_REQUEST request;

    if (!ExLayerFindInEnvironmentBlock(block, TRUE, characters, value, EX_LAYER_STRING_CAPACITY)) return FALSE;
    ExLayerReadString(value, &request);
    return request.newerNt;
}

/* The same about another process. Windows 2000 notes nowhere how long a
   process's environment is: it is read page by page as far as it goes. */
static BOOL ExmProcessTakesNewer(HANDLE process, const BYTE *peb)
{
    const BYTE *parameters, *environment;
    WCHAR *block;
    ULONG  bytes = 0, part;
    BOOL   takesNewer = FALSE;

    if (!ExmReadProcess(process, peb + EXM_PEB_PARAMETERS_OFFSET, &parameters, sizeof(parameters)) ||
        !ExmReadProcess(process, parameters + EXM_ENVIRONMENT_OFFSET, &environment, sizeof(environment)) ||
        environment == NULL)
        return FALSE;
    block = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, EXM_ENVIRONMENT_BYTES);
    if (block == NULL) return FALSE;
    while (bytes < EXM_ENVIRONMENT_BYTES) {
        part = EXM_PAGE_BYTES - (ULONG)((ULONG_PTR)(environment + bytes) & (EXM_PAGE_BYTES - 1));
        if (part > EXM_ENVIRONMENT_BYTES - bytes) part = EXM_ENVIRONMENT_BYTES - bytes;
        if (!ExmReadProcess(process, environment + bytes, (BYTE *)block + bytes, part)) break;
        bytes += part;
    }
    if (bytes != 0) takesNewer = ExmBlockTakesNewer(block, bytes / sizeof(WCHAR));
    HeapFree(GetProcessHeap(), 0, block);
    return takesNewer;
}

/* What the service does for a program: the version the program sees, when it
   is another than the one that runs. Nothing is known of a process that
   cannot be read. */
static void ExmDescribeWorkForProcess(DWORD processId, EXM_WORK *work)
{
    EXM_PROCESS_BASIC_INFORMATION information;
    EXM_PEB_VERSION seen;
    HANDLE process = OpenProcess(EXM_PROCESS_QUERY_INFORMATION | EXM_PROCESS_VM_READ, FALSE, processId);

    if (process == NULL) return;
    if (g_queryInformationProcess(process, 0 /* ProcessBasicInformation */, &information,
                                  sizeof(information), NULL) >= 0 &&
        information.PebBaseAddress != NULL) {
        if (ExmReadProcess(process, information.PebBaseAddress + EXM_PEB_VERSION_OFFSET, &seen, sizeof(seen)) &&
            !ExmIsRunningVersion(seen.Major, seen.Minor))
            work->AskerVersion = work->Version = ExmPackPebVersion(&seen);
        work->GoesOnAfterRestart = ExmProcessGoesOnAfterRestart(process, information.PebBaseAddress);
        work->TakesNewer         = ExmProcessTakesNewer(process, information.PebBaseAddress);
    }
    CloseHandle(process);
}

/*---------------------------------------------------------------------------
  Whom a thread works for.
---------------------------------------------------------------------------*/

/* NULL for a thread that msi.dll has not started. */
static EXM_WORK *ExmWorkOfThisThread(void)
{
    DWORD error = GetLastError();                          /* TlsGetValue clears it */
    EXM_WORK *work = (EXM_WORK *)TlsGetValue(g_workSlot);
    SetLastError(error);
    return work;
}

/* The work a thread has for others: what a thread or process it starts is to
   do. For a thread that msi.dll has not started, that of the program whose call
   it answers. */
static void ExmDescribeThisWork(EXM_WORK *work)
{
    static const WCHAR kLayerVariable[] = EX_LAYER_VARIABLE_INITIALIZER;
    const EXM_WORK *own = ExmWorkOfThisThread();
    EX_LAYER_REQUEST request;
    WCHAR  layers[EX_LAYER_STRING_CAPACITY];
    const WCHAR *commandLine;
    ULONG  characters = 0;
    HANDLE clientToken;
    DWORD  clientProcessId, length, error = GetLastError();

    work->AskerVersion = work->Version = EXM_NO_VERSION;
    work->IsWithinInstallation = FALSE;
    work->GoesOnAfterRestart = FALSE;
    work->TakesNewer = FALSE;
    work->OpenedFile[0] = 0;
    work->AskedAbout[0] = 0;
    work->PackageAsksFor = EXM_NO_VERSION;
    if (own != NULL) {
        work->AskerVersion = work->Version = own->Version;
        work->IsWithinInstallation = TRUE;
        work->GoesOnAfterRestart = own->GoesOnAfterRestart;
        work->TakesNewer = own->TakesNewer;
        return;
    }
    if (g_isService) {
        clientProcessId = ExRpcrt4CallingProcess();
        if (clientProcessId != 0) {
            clientToken = ExmBecomeSelf();
            ExmDescribeWorkForProcess(clientProcessId, work);
            ExmBecomeClientAgain(clientToken);
        }
    } else {
        /* A program works for itself: msi.dll sees what the program sees. */
        commandLine = GetCommandLineW();
        while (commandLine[characters] != 0) characters++;
        work->GoesOnAfterRestart = ExmCommandGoesOnAfterRestart(commandLine, characters);
        length = GetEnvironmentVariableW(kLayerVariable, layers, EX_LAYER_STRING_CAPACITY);
        if (length != 0 && length < EX_LAYER_STRING_CAPACITY) {
            ExLayerReadString(layers, &request);
            work->TakesNewer = request.newerNt;
        }
    }
    SetLastError(error);
}

EXM_VERSION ExmVersionOfThisWork(BOOL *takesNewer)
{
    EXM_WORK work;
    ExmDescribeThisWork(&work);
    *takesNewer = work.TakesNewer;
    return work.Version;
}

BOOL ExmIsAnsweringProgram(void)
{
    return g_isService && ExmWorkOfThisThread() == NULL;
}

/* What a thread of Windows Installer is started with. */
typedef DWORD (WINAPI *EXM_THREAD_ROUTINE)(void *parameter);
typedef struct _EXM_THREAD_START {
    EXM_THREAD_ROUTINE Routine;
    void              *Parameter;
    EXM_WORK           Work;
} EXM_THREAD_START;

static DWORD WINAPI ExmThreadStart(void *parameter)
{
    EXM_THREAD_START start = *(const EXM_THREAD_START *)parameter;
    DWORD exitCode;

    HeapFree(GetProcessHeap(), 0, parameter);
    TlsSetValue(g_workSlot, &start.Work);
    exitCode = start.Routine(start.Parameter);
    TlsSetValue(g_workSlot, NULL);
    return exitCode;
}

HANDLE WINAPI ExmCreateThread(void *attributes, SIZE_T stackSize, void *startRoutine, void *parameter,
                              DWORD creationFlags, DWORD *threadId)
{
    EXM_THREAD_START *start = (EXM_THREAD_START *)HeapAlloc(GetProcessHeap(), 0, sizeof(*start));
    HANDLE thread;
    DWORD  error;

    if (start == NULL)                                     /* the package is told what msi.dll tells it */
        return CreateThread(attributes, stackSize, startRoutine, parameter, creationFlags, threadId);
    start->Routine   = (EXM_THREAD_ROUTINE)startRoutine;
    start->Parameter = parameter;
    ExmDescribeThisWork(&start->Work);
    thread = CreateThread(attributes, stackSize, (void *)ExmThreadStart, start, creationFlags, threadId);
    if (thread == NULL) {
        error = GetLastError();
        HeapFree(GetProcessHeap(), 0, start);
        SetLastError(error);
    }
    return thread;
}

/*---------------------------------------------------------------------------
  A product keeps its Windows.
---------------------------------------------------------------------------*/

/* "5.1.2600.3", as an entry of ExCompat's writes a version. */
#define EXM_VERSION_TEXT_CAPACITY    24u
static ULONG ExmVersionText(EXM_VERSION version, WCHAR text[EXM_VERSION_TEXT_CAPACITY])
{
    ULONG numbers[4], field, length = 0;

    numbers[0] = ExmMajor(version);
    numbers[1] = ExmMinor(version);
    numbers[2] = ExmBuild(version);
    numbers[3] = ExmServicePack(version);
    for (field = 0; field < 4; field++) {
        WCHAR digits[10];
        ULONG count = 0, number = numbers[field];
        if (field != 0) text[length++] = '.';
        do { digits[count++] = (WCHAR)('0' + number % 10); number /= 10; } while (number != 0);
        while (count != 0) text[length++] = digits[--count];
    }
    text[length] = 0;
    return length;
}

/* The notes are the service's to write: the engine's thread impersonates the
   user it installs for, who may be anybody. (A program of a user who may not
   write there leaves the note to the service.) */
static void ExmRememberProduct(const WCHAR *productCode, EXM_VERSION version)
{
    WCHAR  text[EXM_VERSION_TEXT_CAPACITY];
    ULONG  length = ExmVersionText(version, text);
    HANDLE clientToken = ExmBecomeSelf(), key;

    if (RegCreateKeyExW(EXM_HKEY_LOCAL_MACHINE, kPackageVersionsKey, 0, NULL, 0, EXM_KEY_SET_VALUE,
                        NULL, &key, NULL) == 0) {
        RegSetValueExW(key, productCode, 0, EXM_REG_SZ, (const BYTE *)text, (length + 1) * sizeof(WCHAR));
        RegCloseKey(key);
    }
    ExmBecomeClientAgain(clientToken);
}

static void ExmForgetProduct(const WCHAR *productCode)
{
    HANDLE clientToken = ExmBecomeSelf(), key;

    if (RegOpenKeyExW(EXM_HKEY_LOCAL_MACHINE, kPackageVersionsKey, 0, EXM_KEY_SET_VALUE, &key) == 0) {
        RegDeleteValueW(key, productCode);
        RegCloseKey(key);
    }
    ExmBecomeClientAgain(clientToken);
}

/* The version a product's package was told, or EXM_NO_VERSION. */
static EXM_VERSION ExmRecallProduct(const WCHAR *productCode)
{
    WCHAR       text[EXM_VERSION_TEXT_CAPACITY + 1];
    DWORD       bytes = EXM_VERSION_TEXT_CAPACITY * sizeof(WCHAR), type = 0;
    EXC_VERSION version;
    HANDLE      key;
    BOOL        isNoted;

    if (RegOpenKeyExW(EXM_HKEY_LOCAL_MACHINE, kPackageVersionsKey, 0, EXM_KEY_QUERY_VALUE, &key) != 0)
        return EXM_NO_VERSION;
    isNoted = RegQueryValueExW(key, productCode, NULL, &type, (BYTE *)text, &bytes) == 0 && type == EXM_REG_SZ;
    RegCloseKey(key);
    if (!isNoted) return EXM_NO_VERSION;
    text[bytes / sizeof(WCHAR)] = 0;
    if (!ExcEntryVersion(text, &version)) return EXM_NO_VERSION;
    return ExmPackVersion(version.major, version.minor, version.build, version.servicePack);
}

void ExmNoteOpenedFile(const WCHAR *path)
{
    EXM_WORK *work = ExmWorkOfThisThread();
    ULONG length = 0;

    if (work == NULL || path == NULL) return;
    while (path[length] != 0 && length + 1 < MAX_PATH) {
        work->OpenedFile[length] = path[length];
        length++;
    }
    work->OpenedFile[path[length] == 0 ? length : 0] = 0;  /* one that does not fit is none */
}

/* Whether a product code is the one the thread's engine has asked about; if
   not, it is from now on. (An engine asks twice about its package.) */
static BOOL ExmIsAskedAgain(EXM_WORK *work, const WCHAR *productCode)
{
    ULONG i;
    BOOL  isSame;

    for (i = 0; productCode[i] != 0 && productCode[i] == work->AskedAbout[i]; i++) { }
    isSame = i != 0 && productCode[i] == work->AskedAbout[i];
    for (i = 0; productCode[i] != 0 && i + 1 < EXM_PRODUCT_CODE_CAPACITY; i++) work->AskedAbout[i] = productCode[i];
    work->AskedAbout[i] = 0;
    return isSame;
}

/* What a transform has to tell a package that is to see `version`
   (EXM_NO_VERSION: what the process sees). Nothing, when msi.dll says the same
   by itself: it makes the package's numbers from the version the process sees
   -- also those of Windows 10, which its own Windows Installer does not use. */
static EXM_VERSION ExmVersionToTell(EXM_VERSION version, EXM_VERSION toldHere)
{
    if (version == EXM_NO_VERSION) version = toldHere;
    if (version == toldHere && ExmVersionNT(version) == ExmMajor(version) * 100 + ExmMinor(version))
        return EXM_NO_VERSION;
    return version;
}

/* The version for a package of a program that was run as newer NT and sees
   `seen`: the one the product was installed for, when that is newer, and
   whichever the package takes that would refuse it. EXM_NO_VERSION: what the
   program sees. (Packed versions compare like the versions.) */
static EXM_VERSION ExmVersionInNewerRun(const EXM_WORK *work, const WCHAR *productCode, EXM_VERSION seen, BOOL isKnown)
{
    EXM_VERSION version = seen, taken, recalled = isKnown ? ExmRecallProduct(productCode) : EXM_NO_VERSION;

    if (recalled > version) version = recalled;
    if (work->OpenedFile[0] != 0) {
        taken = ExmVersionPackageAsksFor(work->OpenedFile, productCode, version, isKnown, TRUE);
        if (taken != EXM_NO_VERSION) version = taken;
    }
    return version == seen ? EXM_NO_VERSION : version;
}

EXM_VERSION ExmVersionForPackage(const WCHAR *productCode)
{
    EXM_VERSION version = EXM_NO_VERSION, toldHere = ExmVersionToldHere();
    EXM_WORK   *work = ExmWorkOfThisThread(), noThreadOfTheEngine;
    BOOL        isKnown;

    if (work == NULL) {                      /* a program that opens a package itself */
        ExmDescribeThisWork(&noThreadOfTheEngine);
        work = &noThreadOfTheEngine;
    }
    if (ExmIsAskedAgain(work, productCode)) return ExmVersionToTell(work->Version, toldHere);

    /* (Asked as the user: the product may be installed for this user alone.) */
    isKnown = g_queryProductState(productCode) != EXM_INSTALLSTATE_UNKNOWN;

    /* A program that was given another Windows and shows the dialogs of its
       package: msi.dll tells the package what the program sees. The service
       goes by the same rules, and notes it. */
    if (!g_isService && !ExmIsRunningVersion(ExmMajor(toldHere), ExmMinor(toldHere))) {
        if (work->TakesNewer) work->Version = ExmVersionInNewerRun(work, productCode, toldHere, isKnown);
        return ExmVersionToTell(work->Version, toldHere);
    }

    if (work->AskerVersion != EXM_NO_VERSION && !(work->IsWithinInstallation && isKnown)) {
        if (work->TakesNewer) version = ExmVersionInNewerRun(work, productCode, work->AskerVersion, isKnown);
        if (version == EXM_NO_VERSION) version = work->AskerVersion;
    } else {
        if (isKnown || work->GoesOnAfterRestart) version = ExmRecallProduct(productCode);
        if (version == EXM_NO_VERSION) {
            if (work->PackageAsksFor == EXM_NO_VERSION && work->OpenedFile[0] != 0)
                work->PackageAsksFor = ExmVersionPackageAsksFor(work->OpenedFile, productCode, toldHere, isKnown,
                                                                work->TakesNewer);
            version = work->PackageAsksFor;
        }
    }
    if (version != EXM_NO_VERSION) ExmRememberProduct(productCode, version);
    else if (!isKnown) ExmForgetProduct(productCode);

    work->Version = version;                 /* what this thread starts for the package follows */
    return ExmVersionToTell(version, toldHere);
}
