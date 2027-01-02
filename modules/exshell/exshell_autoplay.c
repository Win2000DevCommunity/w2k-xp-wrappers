/*===========================================================================
  exshell_autoplay.c -- a program that is running can refuse AutoPlay: Windows
                        XP's SHCreateQueryCancelAutoPlayMoniker, and Explorer's
                        question to the running objects.

  WHAT WINDOWS XP DOES (shell32 6.0.2900.5512, CMountPoint::_QueryRunningObject
  and _QueryRunningObjectThreadProc, read with their symbols)
  ------------------------------------------------------------------------
  Before something starts by itself from a disc that has come, the shell asks
      the window in front, with the registered message "QueryCancelAutoPlay"
        (wParam: the drive, 0 for A; lParam: what is on the disc): an answer other
        than 0 is a no. It has one second;
      the running objects: every class named as a value in
        HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\
        CancelAutoplay\CLSID, then the one of SHCreateQueryCancelAutoPlayMoniker.
        An object that is registered for it in COM's running object table gets
        IQueryCancelAutoPlay::AllowAutoPlay with the disc's root, what is on it,
        its label and its serial number; S_FALSE is a no. They have three seconds.
  So a CD writer or a setup program need not be in front.

  WHAT WINDOWS 2000 DOES
  ----------------------
  Its Explorer asks the window in front, too, when the disc has an AUTORUN.INF
  (CDesktopBrowser::_OnChangeNotify, AppAllowsAutoRun), but says nothing of the
  drive, and it asks nobody else. An audio CD or a film starts without a question.

  HOW IT IS DONE HERE
  -------------------
  In Explorer shell32's own call of SendMessageTimeoutW leads here: the message
  goes to the window in front with Windows XP's two parameters, and when nobody has
  said no there, the running objects are asked as on Windows XP. The drive is the
  one of GetDriveTypeW's last question on that thread, which is how shell32 comes to
  this point. (Redirected in Explorer's memory, ExCoreRedirectImport; shell32.dll
  stays as it is.) An audio CD and a film still start without a question.
  The object is in another program than Explorer: COM brings the question there by
  the interface's proxy class, which Internet Explorer 6 has (actxprxy.dll) -- and
  ExWrapper is not installed without that.
===========================================================================*/
#include "exshell_internal.h"
#include "exshell_native.h"

typedef HANDLE    HWND, HKEY;
typedef LONG_PTR  LRESULT;
typedef ULONG_PTR WPARAM;

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR name, DWORD characters);
__declspec(dllimport) int     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD slot);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD slot, PVOID value);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stackBytes, DWORD (WINAPI *start)(PVOID), PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE thread, DWORD *exitCode);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) BOOL    WINAPI GetVolumeInformationW(LPCWSTR root, LPWSTR label, DWORD labelCharacters, DWORD *serialNumber,
                                                           DWORD *componentLength, DWORD *flags, LPWSTR fileSystem,
                                                           DWORD fileSystemCharacters);
__declspec(dllimport) UINT    WINAPI RegisterWindowMessageW(LPCWSTR name);
__declspec(dllimport) DWORD   WINAPI MsgWaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitForAll, DWORD milliseconds,
                                                               DWORD wakeMask);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(PVOID message, HWND window, UINT first, UINT last, UINT remove);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegEnumValueW(HKEY key, DWORD index, LPWSTR name, DWORD *nameCharacters, DWORD *reserved,
                                                   DWORD *type, BYTE *data, DWORD *bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL isManualReset, BOOL isSet, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002u)
#define KEY_READ_                       0x20019u
#define ERROR_MORE_DATA_                234
#define LPTR_                           0x0040u
#define WAIT_OBJECT_0_                  0u
#define QS_SENDMESSAGE_                 0x0040u
#define PM_SENT_MESSAGES_ONLY           (QS_SENDMESSAGE_ << 16)         /* PM_NOREMOVE | PM_QS_SENDMESSAGE */
#define TLS_OUT_OF_INDEXES_             0xFFFFFFFFu
#define COINIT_MULTITHREADED_           0u
#define INFINITE_                       0xFFFFFFFFu
#define OBJECTS_HAVE_MILLISECONDS       3000u           /* Windows XP's limit                          */
#define ARCONTENT_AUTORUNINF            0x00000002u     /* shobjidl.h: the disc has an AUTORUN.INF ... */
#define ARCONTENT_UNKNOWNCONTENT        0x00000040u     /* ... and a file system with anything in it   */
#define REFUSED                         1u              /* the exit code of the asking thread          */

/* {331F1768-05A9-4DDD-B86E-DAE34DDC998A}, CLSID_QueryCancelAutoPlay */
static const EX_GUID kQueryCancelAutoPlayClass = { 0x331F1768, 0x05A9, 0x4DDD, { 0xB8, 0x6E, 0xDA, 0xE3, 0x4D, 0xDC, 0x99, 0x8A } };
/* {DDEFE873-6997-4E68-BE26-39B633ADBE12}, IID_IQueryCancelAutoPlay */
static const EX_GUID kQueryCancelAutoPlayInterface =
    { 0xDDEFE873, 0x6997, 0x4E68, { 0xBE, 0x26, 0x39, 0xB6, 0x33, 0xAD, 0xBE, 0x12 } };

/* IRunningObjectTable and IQueryCancelAutoPlay, as far as they are called. */
typedef struct _RUNNING_OBJECTS RUNNING_OBJECTS;
typedef struct _RUNNING_OBJECTS_METHODS {
    HRESULT (WINAPI *QueryInterface)(RUNNING_OBJECTS *This, EX_REFGUID interfaceId, void **object);
    ULONG   (WINAPI *AddRef)(RUNNING_OBJECTS *This);
    ULONG   (WINAPI *Release)(RUNNING_OBJECTS *This);
    HRESULT (WINAPI *Register)(RUNNING_OBJECTS *This, DWORD flags, EXSH_UNKNOWN *object, EXSH_UNKNOWN *moniker, DWORD *registration);
    HRESULT (WINAPI *Revoke)(RUNNING_OBJECTS *This, DWORD registration);
    HRESULT (WINAPI *IsRunning)(RUNNING_OBJECTS *This, EXSH_UNKNOWN *moniker);
    HRESULT (WINAPI *GetObject)(RUNNING_OBJECTS *This, EXSH_UNKNOWN *moniker, EXSH_UNKNOWN **object);
} RUNNING_OBJECTS_METHODS;
struct _RUNNING_OBJECTS { const RUNNING_OBJECTS_METHODS *lpVtbl; };

typedef struct _AUTOPLAY_JUDGE AUTOPLAY_JUDGE;
typedef struct _AUTOPLAY_JUDGE_METHODS {
    HRESULT (WINAPI *QueryInterface)(AUTOPLAY_JUDGE *This, EX_REFGUID interfaceId, void **object);
    ULONG   (WINAPI *AddRef)(AUTOPLAY_JUDGE *This);
    ULONG   (WINAPI *Release)(AUTOPLAY_JUDGE *This);
    HRESULT (WINAPI *AllowAutoPlay)(AUTOPLAY_JUDGE *This, LPCWSTR path, DWORD contentType, LPCWSTR label, DWORD serialNumber);
} AUTOPLAY_JUDGE_METHODS;
struct _AUTOPLAY_JUDGE { const AUTOPLAY_JUDGE_METHODS *lpVtbl; };

/* ole32.dll, which a program that never comes here need not load. */
typedef HRESULT (WINAPI *PFN_CreateClassMoniker)(EX_REFGUID classId, EXSH_UNKNOWN **moniker);
typedef HRESULT (WINAPI *PFN_GetRunningObjectTable)(DWORD reserved, RUNNING_OBJECTS **table);
typedef HRESULT (WINAPI *PFN_CoInitializeEx)(PVOID reserved, DWORD model);
typedef VOID    (WINAPI *PFN_CoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_CLSIDFromString)(LPCWSTR text, EX_GUID *classId);

static FARPROC Ole32(LPCSTR function)
{
    HMODULE ole32 = GetModuleHandleW(L"ole32.dll");
    if (ole32 == NULL) ole32 = LoadLibraryW(L"ole32.dll");
    return ole32 != NULL ? GetProcAddress(ole32, function) : NULL;
}

static HRESULT CreateMonikerForClass(EX_REFGUID classId, EXSH_UNKNOWN **moniker)
{
    PFN_CreateClassMoniker createClassMoniker = (PFN_CreateClassMoniker)Ole32("CreateClassMoniker");
    return createClassMoniker != NULL ? createClassMoniker(classId, moniker) : EX_E_FAIL;
}

/* SHCreateQueryCancelAutoPlayMoniker (shlobj.h): what a program registers its IQueryCancelAutoPlay
   object for in the running object table. */
HRESULT WINAPI ExShellSHCreateQueryCancelAutoPlayMoniker(EXSH_UNKNOWN **moniker)
{
    return CreateMonikerForClass(&kQueryCancelAutoPlayClass, moniker);
}

/*---------------------------------------------------------------------------
  The question to the running objects.
---------------------------------------------------------------------------*/
typedef struct _ARRIVED_DISC {
    WCHAR Root[4];                          /* "D:\"                                                    */
    DWORD ContentType;
    WCHAR Label[33];
    DWORD SerialNumber;
} ARRIVED_DISC;

/* Sleeps in the process's multithreaded apartment, so that it stays. */
static DWORD WINAPI ApartmentsKeeper(PVOID isThere)
{
    PFN_CoInitializeEx initialize = (PFN_CoInitializeEx)Ole32("CoInitializeEx");
    if (initialize != NULL) initialize(NULL, COINIT_MULTITHREADED_);
    SetEvent((HANDLE)isThere);
    Sleep(INFINITE_);
    return 0;
}

/* Windows 2000's COM leaves an event behind when a multithreaded apartment that has called another
   program ends before the process's other apartments do, and Explorer has one for its desktop: a
   handle for each disc. So once an object has been found, the apartment of the asking threads is
   kept. Called by a thread that is in it. */
static void KeepApartment(void)
{
    static LONG volatile isKept;
    HANDLE isThere, keeper;

    if (isKept || InterlockedExchange(&isKept, 1) != 0) return;
    isThere = CreateEventW(NULL, TRUE, FALSE, NULL);
    keeper = isThere != NULL ? CreateThread(NULL, 0, ApartmentsKeeper, isThere, 0, NULL) : NULL;
    if (keeper != NULL) {
        WaitForSingleObject(isThere, INFINITE_);
        CloseHandle(keeper);
    } else {
        InterlockedExchange(&isKept, 0);
    }
    if (isThere != NULL) CloseHandle(isThere);
}

/* The object that runs for a class, when there is one: TRUE, it refuses. */
static BOOL DoesObjectRefuse(RUNNING_OBJECTS *runningObjects, EX_REFGUID classId, const ARRIVED_DISC *disc)
{
    EXSH_UNKNOWN *moniker, *object;
    AUTOPLAY_JUDGE *judge;
    HRESULT answer = EX_S_OK;

    if (EX_FAILED(CreateMonikerForClass(classId, &moniker))) return FALSE;
    if (runningObjects->lpVtbl->GetObject(runningObjects, moniker, &object) == EX_S_OK) {
        KeepApartment();
        if (EX_SUCCEEDED(object->lpVtbl->QueryInterface(object, &kQueryCancelAutoPlayInterface, (void **)&judge))) {
            answer = judge->lpVtbl->AllowAutoPlay(judge, disc->Root, disc->ContentType, disc->Label, disc->SerialNumber);
            judge->lpVtbl->Release(judge);
        }
        object->lpVtbl->Release(object);
    }
    moniker->lpVtbl->Release(moniker);
    return answer == EX_S_FALSE;
}

/* Those of the classes in the registry. */
static BOOL DoesNamedObjectRefuse(RUNNING_OBJECTS *runningObjects, const ARRIVED_DISC *disc)
{
    PFN_CLSIDFromString classFromString = (PFN_CLSIDFromString)Ole32("CLSIDFromString");
    WCHAR text[40];                                     /* "{", a value's name, "}"                     */
    DWORD index, characters;
    LONG error;
    BOOL isRefused = FALSE;
    EX_GUID classId;
    HKEY classes;

    if (classFromString == NULL ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers\\CancelAutoplay\\CLSID",
                      0, KEY_READ_, &classes) != 0)
        return FALSE;
    for (index = 0; !isRefused; index++) {
        text[0] = '{';                                  /* the names are class numbers without the braces */
        characters = 38;
        error = RegEnumValueW(classes, index, text + 1, &characters, NULL, NULL, NULL, NULL);
        if (error == ERROR_MORE_DATA_) continue;        /* longer than a class number: not one */
        if (error != 0) break;
        text[1 + characters] = '}';
        text[2 + characters] = 0;
        if (EX_SUCCEEDED(classFromString(text, &classId))) isRefused = DoesObjectRefuse(runningObjects, &classId, disc);
    }
    RegCloseKey(classes);
    return isRefused;
}

/* A thread of its own: the objects' programs may take their time, and the shell's thread may be in
   an apartment. The disc's description is its to free. */
static DWORD WINAPI AskingThread(PVOID parameter)
{
    ARRIVED_DISC *disc = (ARRIVED_DISC *)parameter;
    PFN_CoInitializeEx initialize = (PFN_CoInitializeEx)Ole32("CoInitializeEx");
    PFN_CoUninitialize uninitialize = (PFN_CoUninitialize)Ole32("CoUninitialize");
    PFN_GetRunningObjectTable getTable = (PFN_GetRunningObjectTable)Ole32("GetRunningObjectTable");
    RUNNING_OBJECTS *runningObjects;
    BOOL isRefused = FALSE;

    if (initialize != NULL && uninitialize != NULL && getTable != NULL && EX_SUCCEEDED(initialize(NULL, COINIT_MULTITHREADED_))) {
        if (EX_SUCCEEDED(getTable(0, &runningObjects))) {
            isRefused = DoesNamedObjectRefuse(runningObjects, disc) || DoesObjectRefuse(runningObjects, &kQueryCancelAutoPlayClass, disc);
            runningObjects->lpVtbl->Release(runningObjects);
        }
        uninitialize();
    }
    LocalFree(disc);
    return isRefused ? REFUSED : 0;
}

/* Waits for the thread, no longer than the objects have: TRUE, it has ended. Explorer's desktop
   answers what other programs send it meanwhile, for an object's program may be waiting for that. */
static BOOL HasThreadEndedInTime(HANDLE thread)
{
    DWORD started = GetTickCount(), passed = 0;
    LONG_PTR message[8];                                /* room for a MSG */

    while (passed < OBJECTS_HAVE_MILLISECONDS) {
        DWORD woken = MsgWaitForMultipleObjects(1, &thread, FALSE, OBJECTS_HAVE_MILLISECONDS - passed, QS_SENDMESSAGE_);
        if (woken != WAIT_OBJECT_0_ + 1) return woken == WAIT_OBJECT_0_;
        PeekMessageW(message, NULL, 0, 0, PM_SENT_MESSAGES_ONLY);
        passed = GetTickCount() - started;
    }
    return WaitForSingleObject(thread, 0) == WAIT_OBJECT_0_;
}

static BOOL DoRunningObjectsRefuse(DWORD drive, DWORD contentType)
{
    ARRIVED_DISC *disc = (ARRIVED_DISC *)LocalAlloc(LPTR_, sizeof(*disc));
    DWORD answer = 0;
    HANDLE thread;

    if (disc == NULL) return FALSE;
    disc->Root[0] = (WCHAR)('A' + drive);
    disc->Root[1] = ':';
    disc->Root[2] = '\\';
    disc->ContentType = contentType;
    if (!GetVolumeInformationW(disc->Root, disc->Label, sizeof(disc->Label) / sizeof(WCHAR), &disc->SerialNumber, NULL, NULL, NULL, 0)) {
        disc->Label[0] = 0;
        disc->SerialNumber = 0;
    }
    thread = CreateThread(NULL, 0, AskingThread, disc, 0, NULL);
    if (thread == NULL) {
        LocalFree(disc);
        return FALSE;
    }
    if (!HasThreadEndedInTime(thread) || !GetExitCodeThread(thread, &answer)) answer = 0;
    CloseHandle(thread);
    return answer == REFUSED;
}

/*---------------------------------------------------------------------------
  Explorer.
---------------------------------------------------------------------------*/
typedef UINT    (WINAPI *PFN_GetDriveTypeW)(LPCWSTR root);
typedef LRESULT (WINAPI *PFN_SendMessageTimeoutW)(HWND window, UINT message, WPARAM wParam, LPARAM lParam, UINT flags, UINT milliseconds,
                                                  ULONG_PTR *result);

static PFN_GetDriveTypeW       g_getDriveType;
static PFN_SendMessageTimeoutW g_sendMessageTimeout;
static UINT  g_queryCancelAutoPlay;                     /* the message                                  */
static DWORD g_lastDriveSlot = TLS_OUT_OF_INDEXES_;     /* of each thread: 'A' and on, 0: none          */

/* What Windows XP says is on a disc that is about to start something: it has not looked at the files
   then. */
#define CONTENT_OF_DISC                 (ARCONTENT_AUTORUNINF | ARCONTENT_UNKNOWNCONTENT)

static UINT WINAPI ShellGetDriveTypeW(LPCWSTR root)
{
    DWORD lastError = GetLastError();
    WCHAR drive = 0;

    if (root != NULL && root[0] != 0 && root[1] == ':') {
        drive = (WCHAR)(root[0] & ~0x20);
        if (drive < 'A' || drive > 'Z') drive = 0;
    }
    TlsSetValue(g_lastDriveSlot, (PVOID)(ULONG_PTR)drive);
    SetLastError(lastError);
    return g_getDriveType(root);
}

static LRESULT WINAPI ShellSendMessageTimeoutW(HWND window, UINT message, WPARAM wParam, LPARAM lParam, UINT flags, UINT milliseconds,
                                               ULONG_PTR *result)
{
    DWORD drive;
    LRESULT isAnswered;

    if (message != g_queryCancelAutoPlay || g_queryCancelAutoPlay == 0 || wParam != 0 || lParam != 0 || result == NULL)
        return g_sendMessageTimeout(window, message, wParam, lParam, flags, milliseconds, result);
    drive = (DWORD)(ULONG_PTR)TlsGetValue(g_lastDriveSlot);
    if (drive == 0) return g_sendMessageTimeout(window, message, wParam, lParam, flags, milliseconds, result);
    drive -= 'A';
    isAnswered = g_sendMessageTimeout(window, message, drive, CONTENT_OF_DISC, flags, milliseconds, result);
    /* Windows 2000's shell takes only 1 for a no, Windows XP's anything but 0. */
    if (isAnswered != 0 && *result != 0) {
        *result = 1;
    } else if (DoRunningObjectsRefuse(drive, CONTENT_OF_DISC)) {
        *result = 1;
        isAnswered = 1;
    }
    return isAnswered;
}

static BOOL IsExplorer(void)
{
    WCHAR path[260];
    DWORD characters = GetModuleFileNameW(NULL, path, sizeof(path) / sizeof(WCHAR)), name = characters;

    if (characters == 0 || characters >= sizeof(path) / sizeof(WCHAR)) return FALSE;
    while (name != 0 && path[name - 1] != '\\') name--;
    return lstrcmpiW(path + name, L"explorer.exe") == 0;
}

/* Explorer asks for the desktop folder before it has a desktop: so this is in time. */
void ExShellServeAutoPlay(void)
{
    static LONG volatile isDone;
    HMODULE shell32;

    if (isDone || InterlockedExchange(&isDone, 1) != 0 || !IsExplorer()) return;
    shell32 = GetModuleHandleW(L"shell32.dll");
    g_queryCancelAutoPlay = RegisterWindowMessageW(L"QueryCancelAutoPlay");
    g_lastDriveSlot = TlsAlloc();
    if (shell32 == NULL || g_queryCancelAutoPlay == 0 || g_lastDriveSlot == TLS_OUT_OF_INDEXES_) return;
    ExCorePinModuleForProcessLifetime((HMODULE)g_exShellInstance);
    if (ExCoreRedirectImport(shell32, "kernel32.dll", "GetDriveTypeW", (PVOID)ShellGetDriveTypeW, (PVOID *)&g_getDriveType))
        ExCoreRedirectImport(shell32, "user32.dll", "SendMessageTimeoutW", (PVOID)ShellSendMessageTimeoutW, (PVOID *)&g_sendMessageTimeout);
}
