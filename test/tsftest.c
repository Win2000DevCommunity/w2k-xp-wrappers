/*===========================================================================
  tsftest.c -- TSFTEST.EXE: on-target test of Windows XP's Text Services
               Framework (msctf.dll) as WPF uses it, and of the ntdll
               routine it needs from Windows XP:

    1. ntdll's RtlUnhandledExceptionFilter, with no debugger present:
       EXCEPTION_CONTINUE_SEARCH (0) for an access violation,
       EXCEPTION_CONTINUE_EXECUTION (-1) for STATUS_POSSIBLE_DEADLOCK (the
       wait on a critical section restarts);
    2. msctf.dll loads, and TF_CreateThreadMgr gives a thread manager that
       activates (a client id), creates a document manager, has no focus
       document, and deactivates -- what WPF's TextServicesLoader and its
       text editor do on every WPF thread once a text service is registered;
    3. TF_CreateInputProcessorProfiles answers the thread's language;
    4. the thread manager's class is registered (CoCreateInstance of
       CLSID_TF_ThreadMgr reaches msctf.dll, never REGDB_E_CLASSNOTREG):
       msctf.dll's own registration ran, as Windows XP's setup runs it.

  Windows XP's thread manager refuses to be created (E_FAIL) on a machine
  where no text service would run for the user (msctf's
  CThreadInputMgr::VerifyCreateInstance -> NoTipsInstalled: a clean English
  Windows XP, whose keyboard services alone do not count) -- WPF then goes
  on without text services. So the creation must give either a thread
  manager or that refusal, and never anything else; the thread manager's
  own checks run when one is created (Office 2010's text service makes it
  so), and CoCreateInstance must reach msctf.dll with the same answer.

  On Windows 2000 msctf.dll is Windows XP's, from the user's Windows XP
  media (tools/xp_system_payload.py), its imports Windows 2000 lacks
  answered by ExNtdll and ExUser through the augmented ntdll and user32; on
  Windows XP SP3 everything is Windows XP's own.

  One "TSFTEST: PASS|FAIL|INFO <check> <value>" line per check (console and
  COM1) and "TSFTEST: RESULT pass=<n> fail=<m>" at the end; the exit code is
  the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, PVOID);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HANDLE);

#define STD_OUTPUT_HANDLE_          ((DWORD)-11)
#define GENERIC_WRITE_              0x40000000UL
#define OPEN_EXISTING_              3UL
#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)

#define STATUS_ACCESS_VIOLATION_    ((NTSTATUS)0xC0000005L)
#define STATUS_POSSIBLE_DEADLOCK_   ((NTSTATUS)0xC0000194L)
#define EXCEPTION_CONTINUE_SEARCH_    0
#define EXCEPTION_CONTINUE_EXECUTION_ (-1)
#define CLSCTX_INPROC_SERVER_       0x1
#define E_FAIL_                     ((LONG)0x80004005L)
#define S_FALSE_                    ((LONG)1L)
#define REGDB_E_CLASSNOTREG_        ((LONG)0x80040154L)
#define HKEY_LOCAL_MACHINE_         ((HANDLE)(ULONG_PTR)0x80000002)
#define KEY_READ_                   0x20019
typedef LONG HRESULT;               /* COM result (winerror.h) */
#define COINIT_APARTMENTTHREADED_   0x2

typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;

/* CLSID_TF_ThreadMgr {529A9E6B-6587-4F23-AB9E-9C7D683E3C50},
   IID_ITfThreadMgr {AA80E801-2021-11D2-93E0-0060B067B86E} (msctf.h). */
static const TEST_GUID kClsidThreadMgr = { 0x529A9E6B, 0x6587, 0x4F23, { 0xAB, 0x9E, 0x9C, 0x7D, 0x68, 0x3E, 0x3C, 0x50 } };
static const TEST_GUID kIidThreadMgr   = { 0xAA80E801, 0x2021, 0x11D2, { 0x93, 0xE0, 0x00, 0x60, 0xB0, 0x67, 0xB8, 0x6E } };

typedef struct { NTSTATUS Code; ULONG Flags; PVOID Record; PVOID Address; ULONG Parameters;
                 ULONG_PTR Information[15]; } TEST_EXCEPTION_RECORD;
typedef struct { TEST_EXCEPTION_RECORD *Record; PVOID Context; } TEST_EXCEPTION_POINTERS;
/* RTL_CRITICAL_SECTION, as the deadlock report reads it */
typedef struct { PVOID DebugInfo; LONG LockCount, RecursionCount; HANDLE OwningThread, LockSemaphore;
                 ULONG_PTR SpinCount; } TEST_CRITICAL_SECTION;

typedef LONG    (WINAPI *PFN_RtlUnhandledExceptionFilter)(TEST_EXCEPTION_POINTERS *);
typedef HRESULT (WINAPI *PFN_TF_CreateThreadMgr)(PVOID *threadManager);
typedef HRESULT (WINAPI *PFN_TF_CreateInputProcessorProfiles)(PVOID *profiles);
typedef HRESULT (WINAPI *PFN_CoInitializeEx)(PVOID, DWORD);
typedef VOID    (WINAPI *PFN_CoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const TEST_GUID *, PVOID, DWORD, const TEST_GUID *, PVOID *);

/* COM calls through a vtable slot (stdcall, 'this' first). */
typedef ULONG   (WINAPI *PFN_Release)(PVOID self);
typedef HRESULT (WINAPI *PFN_ThreadMgrActivate)(PVOID self, DWORD *clientId);
typedef HRESULT (WINAPI *PFN_ThreadMgrDeactivate)(PVOID self);
typedef HRESULT (WINAPI *PFN_ThreadMgrCreateDocumentMgr)(PVOID self, PVOID *documentManager);
typedef HRESULT (WINAPI *PFN_ThreadMgrGetFocus)(PVOID self, PVOID *documentManager);
typedef HRESULT (WINAPI *PFN_ProfilesGetCurrentLanguage)(PVOID self, WORD *language);
#define VTABLE_SLOT(object, index) ((*(void ***)(object))[index])
#define ITFTHREADMGR_ACTIVATE           3
#define ITFTHREADMGR_DEACTIVATE         4
#define ITFTHREADMGR_CREATEDOCUMENTMGR  5
#define ITFTHREADMGR_GETFOCUS           7
#define IUNKNOWN_RELEASE                2
#define ITFPROFILES_GETCURRENTLANGUAGE  13

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static const char *g_prefix = "TSFTEST: ";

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
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void Check(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(g_prefix);
    Emit(passed ? "PASS " : "FAIL ");
    Emit(check);
    Emit(" ");
    EmitHex(value);
    Emit("\n");
}

/*---------------------------------------------------------------------------
  1. RtlUnhandledExceptionFilter.
---------------------------------------------------------------------------*/
static void TestUnhandledExceptionFilter(void)
{
    static const WCHAR ntdllName[] = L"ntdll.dll";
    PFN_RtlUnhandledExceptionFilter filter =
        (PFN_RtlUnhandledExceptionFilter)GetProcAddress(GetModuleHandleW(ntdllName), "RtlUnhandledExceptionFilter");
    TEST_EXCEPTION_RECORD record;
    TEST_EXCEPTION_POINTERS pointers;
    TEST_CRITICAL_SECTION lock;
    BYTE *bytes;
    unsigned i;
    LONG answer;

    Check(filter != NULL, "rtl-filter-export", 0);
    if (filter == NULL) return;
    bytes = (BYTE *)&record;
    for (i = 0; i < sizeof(record); i++) bytes[i] = 0;
    bytes = (BYTE *)&lock;
    for (i = 0; i < sizeof(lock); i++) bytes[i] = 0;
    pointers.Record = &record;
    pointers.Context = NULL;

    record.Code = STATUS_ACCESS_VIOLATION_;
    record.Address = (PVOID)TestUnhandledExceptionFilter;
    record.Parameters = 2;
    record.Information[0] = 1;                       /* a write ...      */
    record.Information[1] = 0x10;                    /* ... to 0x10      */
    answer = filter(&pointers);
    Check(answer == EXCEPTION_CONTINUE_SEARCH_, "rtl-filter-access-violation", (DWORD)answer);

    record.Code = STATUS_POSSIBLE_DEADLOCK_;
    record.Parameters = 1;
    record.Information[0] = (ULONG_PTR)&lock;        /* an unowned critical section */
    answer = filter(&pointers);
    Check(answer == EXCEPTION_CONTINUE_EXECUTION_, "rtl-filter-possible-deadlock", (DWORD)answer);
}

/*---------------------------------------------------------------------------
  2-4. msctf.dll.
---------------------------------------------------------------------------*/
/* How many text services are registered (the subkeys of
   HKLM\SOFTWARE\Microsoft\CTF\TIP). */
static DWORD RegisteredTextServices(void)
{
    HANDLE key;
    DWORD subKeys = 0;
    WCHAR name[64];
    DWORD nameLength = 64;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\Microsoft\\CTF\\TIP", 0, KEY_READ_, &key) != 0) return 0;
    while (RegEnumKeyExW(key, subKeys, name, &nameLength, NULL, NULL, NULL, NULL) == 0) {
        subKeys++;
        nameLength = 64;
    }
    RegCloseKey(key);
    return subKeys;
}

static void TestTextServices(void)
{
    static const WCHAR msctfName[] = L"msctf.dll";
    static const WCHAR ole32Name[] = L"ole32.dll";
    HMODULE msctf = LoadLibraryW(msctfName);
    HMODULE ole32 = LoadLibraryW(ole32Name);
    PFN_TF_CreateThreadMgr createThreadMgr;
    PFN_TF_CreateInputProcessorProfiles createProfiles;
    PFN_CoInitializeEx coInitializeEx;
    PFN_CoUninitialize coUninitialize;
    PFN_CoCreateInstance coCreateInstance;
    PVOID threadManager = NULL, documentManager = NULL, focus = (PVOID)1, profiles = NULL, registered = NULL;
    DWORD clientId = 0, textServices;
    WORD language = 0;
    HRESULT result, expected;

    Check(msctf != NULL, "msctf-load", 0);
    if (msctf == NULL || ole32 == NULL) return;
    createThreadMgr = (PFN_TF_CreateThreadMgr)GetProcAddress(msctf, "TF_CreateThreadMgr");
    createProfiles  = (PFN_TF_CreateInputProcessorProfiles)GetProcAddress(msctf, "TF_CreateInputProcessorProfiles");
    coInitializeEx  = (PFN_CoInitializeEx)GetProcAddress(ole32, "CoInitializeEx");
    coUninitialize  = (PFN_CoUninitialize)GetProcAddress(ole32, "CoUninitialize");
    coCreateInstance = (PFN_CoCreateInstance)GetProcAddress(ole32, "CoCreateInstance");
    Check(createThreadMgr != NULL && createProfiles != NULL, "msctf-exports", 0);
    if (createThreadMgr == NULL || createProfiles == NULL || coInitializeEx == NULL || coCreateInstance == NULL)
        return;

    /* WPF's threads are single-threaded apartments */
    coInitializeEx(NULL, COINIT_APARTMENTTHREADED_);

    textServices = RegisteredTextServices();
    Emit(g_prefix); Emit("INFO text-services-registered "); EmitUnsigned(textServices); Emit("\n");

    result = createThreadMgr(&threadManager);
    expected = result;
    Check((result == 0 && threadManager != NULL) || result == E_FAIL_, "thread-manager-create", (DWORD)result);
    Emit(g_prefix);
    Emit(result == 0 ? "INFO thread-manager created (a text service runs for this user)\n"
                     : "INFO thread-manager refused by msctf (no text service runs for this user)\n");
    if (result == 0 && threadManager != NULL) {
        result = ((PFN_ThreadMgrActivate)VTABLE_SLOT(threadManager, ITFTHREADMGR_ACTIVATE))(threadManager, &clientId);
        Check(result == 0 && clientId != 0, "thread-manager-activate", (DWORD)result);
        result = ((PFN_ThreadMgrCreateDocumentMgr)VTABLE_SLOT(threadManager, ITFTHREADMGR_CREATEDOCUMENTMGR))(
                     threadManager, &documentManager);
        Check(result == 0 && documentManager != NULL, "document-manager-create", (DWORD)result);
        /* no document has the focus yet: S_FALSE and NULL (msctf's
           CThreadInputMgr::GetFocus) */
        result = ((PFN_ThreadMgrGetFocus)VTABLE_SLOT(threadManager, ITFTHREADMGR_GETFOCUS))(threadManager, &focus);
        Check(result == S_FALSE_ && focus == NULL, "thread-manager-no-focus", (DWORD)result);
        if (documentManager != NULL)
            ((PFN_Release)VTABLE_SLOT(documentManager, IUNKNOWN_RELEASE))(documentManager);
        result = ((PFN_ThreadMgrDeactivate)VTABLE_SLOT(threadManager, ITFTHREADMGR_DEACTIVATE))(threadManager);
        Check(result == 0, "thread-manager-deactivate", (DWORD)result);
        ((PFN_Release)VTABLE_SLOT(threadManager, IUNKNOWN_RELEASE))(threadManager);
    }

    result = createProfiles(&profiles);
    Check(result == 0 && profiles != NULL, "profiles-create", (DWORD)result);
    if (result == 0 && profiles != NULL) {
        result = ((PFN_ProfilesGetCurrentLanguage)VTABLE_SLOT(profiles, ITFPROFILES_GETCURRENTLANGUAGE))(profiles,
                                                                                                     &language);
        Check(result == 0 && language != 0, "profiles-current-language", language);
        ((PFN_Release)VTABLE_SLOT(profiles, IUNKNOWN_RELEASE))(profiles);
    }

    result = coCreateInstance(&kClsidThreadMgr, NULL, CLSCTX_INPROC_SERVER_, &kIidThreadMgr, &registered);
    Check(result != REGDB_E_CLASSNOTREG_ && result == expected, "thread-manager-class-registered", (DWORD)result);
    if (registered != NULL) ((PFN_Release)VTABLE_SLOT(registered, IUNKNOWN_RELEASE))(registered);

    if (coUninitialize != NULL) coUninitialize();
}

void start(void)
{
    TestUnhandledExceptionFilter();
    TestTextServices();
    Emit(g_prefix); Emit("RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
