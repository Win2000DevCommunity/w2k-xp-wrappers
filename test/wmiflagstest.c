/*===========================================================================
  wmiflagstest.c -- on-target test of WMI's locator (CLSID_WbemLocator) and
                    Windows XP's connection flags: Windows 2000 + ExWrapper
                    (ExWbem around Windows 2000's wbemprox.dll) and Windows
                    XP SP3 (its own wbemprox.dll).

  Steam's client connects to ROOT\CIMV2 with WBEM_FLAG_CONNECT_USE_MAX_WAIT
  to read the BIOS; Windows 2000's own locator refuses every connection flag
  (WBEM_E_INVALID_PARAMETER). The checks, one "WMIFLAG: PASS|FAIL <check>
  ..." line each (console and COM1), "WMIFLAG: INFO ..." lines that only
  record, "WMIFLAG: RESULT pass=<n> fail=<m>" at the end (the exit code is
  the number of failures):

    registration         the class's registered server, and the one kept
                         before it (INFO); the locator created as programs
                         create it (CoCreateInstance, in-process);
    connect-plain        ROOT\CIMV2 with no flag; with the proxy blanket
                         every WMI client sets (impersonation -- without it
                         the query is refused, WBEM_E_ACCESS_DENIED, on both
                         systems) Win32_BIOS answers;
    connect-max-wait     with WBEM_FLAG_CONNECT_USE_MAX_WAIT: the same;
    steam-bios           Steam's own sequence: the flag, CoSetProxyBlanket
                         (NTLM, call level, impersonation), ExecQuery with
                         forward-only and return-immediately, Next, and the
                         Manufacturer and SerialNumber properties;
    connect-arguments    no namespace, no result pointer:
                         WBEM_E_INVALID_PARAMETER;
    connect-other-flags  WBEM_FLAG_CONNECT_REPOSITORY_ONLY (0x40),
                         WBEM_FLAG_CONNECT_PROVIDERS (0x100) and each with
                         WBEM_FLAG_CONNECT_USE_MAX_WAIT: the answer of the
                         system's own wbemprox.dll -- loaded directly from
                         system32\wbem -- for the flags without
                         WBEM_FLAG_CONNECT_USE_MAX_WAIT (Windows XP's
                         service has those modes, Windows 2000's does not);
    factory              CoGetClassObject: aggregation refused
                         (CLASS_E_NOAGGREGATION), an interface the locator
                         does not have refused (E_NOINTERFACE), LockServer;
    interfaces           the locator answers IUnknown and IWbemLocator, and
                         nothing else (IMarshal: E_NOINTERFACE).

  With /timeout (a lab check, not part of the acceptance run): the threads of
  the process that runs the WMI service are suspended, a connection with
  WBEM_FLAG_CONNECT_USE_MAX_WAIT must return within a bounded time (Windows
  XP cancels it after 60 seconds), the threads are resumed and a plain
  connection must work again. Without the flag such a connection would wait
  for as long as the service is suspended.
===========================================================================*/
#include "excore.h"

typedef LONG HRESULT;
typedef WCHAR *BSTR;
typedef HANDLE HKEY;
typedef HANDLE SC_HANDLE;
typedef LONG *PLONG;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) UINT    WINAPI GetSystemDirectoryW(LPWSTR, UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE  WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL    WINAPI Thread32First(HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI Thread32Next(HANDLE, PVOID);
__declspec(dllimport) HANDLE  WINAPI OpenThread(DWORD, BOOL, DWORD);
__declspec(dllimport) DWORD   WINAPI SuspendThread(HANDLE);
__declspec(dllimport) DWORD   WINAPI ResumeThread(HANDLE);

__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID, DWORD);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const void *, PVOID, DWORD, const void *, void **);
__declspec(dllimport) HRESULT WINAPI CoGetClassObject(const void *, DWORD, PVOID, const void *, void **);
__declspec(dllimport) HRESULT WINAPI CoSetProxyBlanket(PVOID, DWORD, DWORD, LPWSTR, DWORD, DWORD, PVOID, DWORD);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR);
__declspec(dllimport) VOID    WINAPI SysFreeString(BSTR);
__declspec(dllimport) VOID    WINAPI VariantInit(PVOID);
__declspec(dllimport) HRESULT WINAPI VariantClear(PVOID);

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY, LPCWSTR, PDWORD, PDWORD, BYTE *, PDWORD);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
__declspec(dllimport) BOOL    WINAPI LookupPrivilegeValueW(LPCWSTR, LPCWSTR, PVOID);
__declspec(dllimport) BOOL    WINAPI AdjustTokenPrivileges(HANDLE, BOOL, PVOID, DWORD, PVOID, PDWORD);
__declspec(dllimport) SC_HANDLE WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) SC_HANDLE WINAPI OpenServiceW(SC_HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatusEx(SC_HANDLE, DWORD, BYTE *, DWORD, PDWORD);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(SC_HANDLE);

#define S_OK_                         ((HRESULT)0x00000000L)
#define E_NOINTERFACE_                ((HRESULT)0x80004002L)
#define CLASS_E_NOAGGREGATION_        ((HRESULT)0x80040110L)
#define WBEM_E_INVALID_PARAMETER_     ((HRESULT)0x80041008L)
#define WBEM_FLAG_CONNECT_REPOSITORY_ONLY_ 0x40L
#define WBEM_FLAG_CONNECT_USE_MAX_WAIT_    0x80L
#define WBEM_FLAG_CONNECT_PROVIDERS_       0x100L
#define WBEM_FLAG_FORWARD_ONLY_RETURN_IMMEDIATELY 0x30L
#define WBEM_INFINITE_                (-1L)
#define COINIT_MULTITHREADED_         0u
#define CLSCTX_INPROC_SERVER_         1u
#define RPC_C_AUTHN_WINNT_            10u
#define RPC_C_AUTHZ_NONE_             0u
#define RPC_C_AUTHN_LEVEL_CALL_       3u
#define RPC_C_IMP_LEVEL_IMPERSONATE_  3u
#define EOAC_NONE_                    0u
#define HKEY_LOCAL_MACHINE_           ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_              0x0001u

/*---------------------------------------------------------------------------
  Identifiers and the interfaces used, as their vtables are laid out.
---------------------------------------------------------------------------*/
typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } TEST_GUID;
static const TEST_GUID kIidUnknown      = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const TEST_GUID kIidClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const TEST_GUID kIidMarshal      = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const TEST_GUID kIidWbemLocator  = { 0xDC12A687, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const TEST_GUID kClsidWbemLocator = { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };

typedef struct TEST_UNKNOWN_ { const struct TEST_UNKNOWN_VTBL_ *lpVtbl; } TEST_UNKNOWN;
typedef struct TEST_UNKNOWN_VTBL_ {
    HRESULT (WINAPI *QueryInterface)(TEST_UNKNOWN *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_UNKNOWN *);
    ULONG   (WINAPI *Release)(TEST_UNKNOWN *);
} TEST_UNKNOWN_VTBL;

typedef struct TEST_FACTORY_ { const struct TEST_FACTORY_VTBL_ *lpVtbl; } TEST_FACTORY;
typedef struct TEST_FACTORY_VTBL_ {
    HRESULT (WINAPI *QueryInterface)(TEST_FACTORY *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_FACTORY *);
    ULONG   (WINAPI *Release)(TEST_FACTORY *);
    HRESULT (WINAPI *CreateInstance)(TEST_FACTORY *, PVOID, const TEST_GUID *, void **);
    HRESULT (WINAPI *LockServer)(TEST_FACTORY *, BOOL);
} TEST_FACTORY_VTBL;

typedef struct TEST_LOCATOR_ { const struct TEST_LOCATOR_VTBL_ *lpVtbl; } TEST_LOCATOR;
typedef struct TEST_LOCATOR_VTBL_ {
    HRESULT (WINAPI *QueryInterface)(TEST_LOCATOR *, const TEST_GUID *, void **);
    ULONG   (WINAPI *AddRef)(TEST_LOCATOR *);
    ULONG   (WINAPI *Release)(TEST_LOCATOR *);
    HRESULT (WINAPI *ConnectServer)(TEST_LOCATOR *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, PVOID, TEST_UNKNOWN **);
} TEST_LOCATOR_VTBL;

/* IWbemServices: ExecQuery is its 21st method (vtable index 20). */
typedef HRESULT (WINAPI *PFN_ExecQuery)(TEST_UNKNOWN *, BSTR language, BSTR query, LONG flags, PVOID context,
                                        TEST_UNKNOWN **enumerator);
#define IWBEMSERVICES_EXECQUERY_INDEX         20
/* IEnumWbemClassObject::Next (index 4), IWbemClassObject::Get (index 4). */
typedef HRESULT (WINAPI *PFN_Next)(TEST_UNKNOWN *, LONG timeout, ULONG count, TEST_UNKNOWN **objects,
                                   ULONG *returned);
typedef HRESULT (WINAPI *PFN_Get)(TEST_UNKNOWN *, LPCWSTR name, LONG flags, PVOID value, PLONG type,
                                  PLONG flavor);
#define IENUMWBEMCLASSOBJECT_NEXT_INDEX       4
#define IWBEMCLASSOBJECT_GET_INDEX            4

static void *VtableEntry(TEST_UNKNOWN *object, UINT index) { return ((void **)object->lpVtbl)[index]; }

typedef struct { USHORT vt; USHORT reserved[3]; ULONG_PTR value[2]; } TEST_VARIANT;   /* 16 bytes */

typedef HRESULT (WINAPI *PFN_DllGetClassObject)(const TEST_GUID *, const TEST_GUID *, void **);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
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
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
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

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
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

static void EmitNamed(const char *name, DWORD value)    { Emit(" "); Emit(name); Emit("="); EmitDecimal(value); }
static void EmitNamedHex(const char *name, DWORD value) { Emit(" "); Emit(name); Emit("="); EmitHex(value); }

/* The file name part of a path, as printable ASCII. */
static void EmitFileName(const WCHAR *path)
{
    const WCHAR *name = path;
    char safe[2];
    safe[1] = 0;
    for (; *path != 0; path++) if (*path == '\\') name = path + 1;
    for (; *name != 0; name++) {
        safe[0] = (*name >= 0x20 && *name < 0x7F) ? (char)*name : '?';
        Emit(safe);
    }
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "WMIFLAG: PASS " : "WMIFLAG: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
static const WCHAR kNamespace[] = { 'R','O','O','T','\\','C','I','M','V','2', 0 };
static const WCHAR kWql[]       = { 'W','Q','L', 0 };
static const WCHAR kBiosQuery[] = { 'S','E','L','E','C','T',' ','*',' ','F','R','O','M',' ',
                                    'W','i','n','3','2','_','B','I','O','S', 0 };
static const WCHAR kManufacturer[] = { 'M','a','n','u','f','a','c','t','u','r','e','r', 0 };
static const WCHAR kSerialNumber[] = { 'S','e','r','i','a','l','N','u','m','b','e','r', 0 };

/* The locator as programs create it: through COM, in-process. */
static HRESULT CreateRegisteredLocator(TEST_LOCATOR **locator)
{
    *locator = NULL;
    return CoCreateInstance(&kClsidWbemLocator, NULL, CLSCTX_INPROC_SERVER_, &kIidWbemLocator, (void **)locator);
}

/* The system's own wbemprox.dll, loaded from system32\wbem (on Windows 2000
   + ExWrapper the server ExWbem wraps; on Windows XP the registered one). */
static HRESULT CreateSystemLocator(TEST_LOCATOR **locator)
{
    static const WCHAR relative[] = { '\\','w','b','e','m','\\','w','b','e','m','p','r','o','x','.','d','l','l', 0 };
    WCHAR path[MAX_PATH + 1];
    UINT length = GetSystemDirectoryW(path, MAX_PATH + 1), i;
    HMODULE module;
    PFN_DllGetClassObject getClassObject;
    TEST_FACTORY *factory = NULL;
    HRESULT hr;
    *locator = NULL;
    if (length == 0 || length + 20 > MAX_PATH) return E_NOINTERFACE_;
    for (i = 0; relative[i] != 0; i++) path[length + i] = relative[i];
    path[length + i] = 0;
    module = LoadLibraryW(path);
    getClassObject = module ? (PFN_DllGetClassObject)GetProcAddress(module, "DllGetClassObject") : NULL;
    if (getClassObject == NULL) return E_NOINTERFACE_;
    hr = getClassObject(&kClsidWbemLocator, &kIidClassFactory, (void **)&factory);
    if (hr < 0) return hr;
    hr = factory->lpVtbl->CreateInstance(factory, NULL, &kIidWbemLocator, (void **)locator);
    factory->lpVtbl->Release(factory);
    return hr;
}

static HRESULT Connect(TEST_LOCATOR *locator, LONG flags, TEST_UNKNOWN **services)
{
    BSTR name = SysAllocString(kNamespace);
    HRESULT hr;
    *services = NULL;
    hr = locator->lpVtbl->ConnectServer(locator, name, NULL, NULL, NULL, flags, NULL, NULL, services);
    SysFreeString(name);
    return hr;
}

static void ReleaseObject(TEST_UNKNOWN *object) { if (object != NULL) object->lpVtbl->Release(object); }

/* Win32_BIOS through services: the query's result and the objects counted. */
static HRESULT CountBios(TEST_UNKNOWN *services, ULONG *count)
{
    BSTR language = SysAllocString(kWql), query = SysAllocString(kBiosQuery);
    TEST_UNKNOWN *enumerator = NULL, *object;
    ULONG returned;
    HRESULT hr;
    *count = 0;
    hr = ((PFN_ExecQuery)VtableEntry(services, IWBEMSERVICES_EXECQUERY_INDEX))(
        services, language, query, WBEM_FLAG_FORWARD_ONLY_RETURN_IMMEDIATELY, NULL, &enumerator);
    SysFreeString(language);
    SysFreeString(query);
    if (hr < 0) return hr;
    for (;;) {
        object = NULL;
        returned = 0;
        hr = ((PFN_Next)VtableEntry(enumerator, IENUMWBEMCLASSOBJECT_NEXT_INDEX))(enumerator, WBEM_INFINITE_, 1,
                                                                                  &object, &returned);
        if (hr < 0 || returned == 0) break;
        (*count)++;
        ReleaseObject(object);
    }
    ReleaseObject(enumerator);
    return hr < 0 ? hr : S_OK_;
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static const WCHAR kServerKey[] = {
    'S','O','F','T','W','A','R','E','\\','C','l','a','s','s','e','s','\\','C','L','S','I','D','\\',
    '{','4','5','9','0','F','8','1','1','-','1','D','3','A','-','1','1','D','0','-',
    '8','9','1','F','-','0','0','A','A','0','0','4','B','2','E','2','4','}','\\',
    'I','n','p','r','o','c','S','e','r','v','e','r','3','2', 0 };
static const WCHAR kPreviousServerValue[] = { 'E','x','W','r','a','p','p','e','r','P','r','e','v','i','o','u','s',
                                              'S','e','r','v','e','r', 0 };

static void EmitRegistryValue(HKEY key, const char *label, LPCWSTR valueName)
{
    WCHAR value[MAX_PATH + 1];
    DWORD type = 0, bytes = sizeof(value) - sizeof(WCHAR);
    Emit(" "); Emit(label); Emit("=");
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)value, &bytes) != 0) { Emit("(none)"); return; }
    value[bytes / sizeof(WCHAR)] = 0;
    EmitFileName(value);
}

static TEST_LOCATOR *CheckRegistration(void)
{
    TEST_LOCATOR *locator = NULL;
    HRESULT hr;
    HKEY key;
    Emit("WMIFLAG: INFO registration");
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kServerKey, 0, KEY_QUERY_VALUE_, &key) == 0) {
        EmitRegistryValue(key, "server", NULL);
        EmitRegistryValue(key, "previous", kPreviousServerValue);
        RegCloseKey(key);
    }
    Emit("\r\n");
    hr = CreateRegisteredLocator(&locator);
    Verdict(hr == S_OK_ && locator != NULL, "registration");
    EmitNamedHex("create", (DWORD)hr); Emit("\r\n");
    return locator;
}

/* The proxy blanket WMI clients set on the services pointer (Steam's values:
   NTLM, call-level authentication, impersonation). */
static HRESULT SetClientBlanket(TEST_UNKNOWN *services)
{
    return CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT_, RPC_C_AUTHZ_NONE_, NULL, RPC_C_AUTHN_LEVEL_CALL_,
                             RPC_C_IMP_LEVEL_IMPERSONATE_, NULL, EOAC_NONE_);
}

static void CheckConnection(TEST_LOCATOR *locator, LONG flags, const char *check)
{
    TEST_UNKNOWN *services = NULL;
    ULONG count = 0;
    HRESULT connected = Connect(locator, flags, &services), blanket = E_NOINTERFACE_, queried = E_NOINTERFACE_;
    if (connected == S_OK_) blanket = SetClientBlanket(services);
    if (blanket == S_OK_) queried = CountBios(services, &count);
    ReleaseObject(services);
    Verdict(connected == S_OK_ && blanket == S_OK_ && queried == S_OK_ && count >= 1, check);
    EmitNamedHex("flags", (DWORD)flags); EmitNamedHex("connect", (DWORD)connected);
    EmitNamedHex("blanket", (DWORD)blanket); EmitNamedHex("query", (DWORD)queried); EmitNamed("bios", count);
    Emit("\r\n");
}

/* Steam's client, as it reads the BIOS (steamclient.dll). */
static void CheckSteamSequence(TEST_LOCATOR *locator)
{
    TEST_UNKNOWN *services = NULL, *enumerator = NULL, *object = NULL;
    TEST_VARIANT manufacturer, serial;
    BSTR language = SysAllocString(kWql), query = SysAllocString(kBiosQuery);
    HRESULT connected, blanket = E_NOINTERFACE_, queried = E_NOINTERFACE_, next = E_NOINTERFACE_;
    HRESULT gotManufacturer = E_NOINTERFACE_, gotSerial = E_NOINTERFACE_;
    ULONG returned = 0;
    VariantInit(&manufacturer);
    VariantInit(&serial);
    connected = Connect(locator, WBEM_FLAG_CONNECT_USE_MAX_WAIT_, &services);
    if (connected == S_OK_) blanket = SetClientBlanket(services);
    if (blanket == S_OK_)
        queried = ((PFN_ExecQuery)VtableEntry(services, IWBEMSERVICES_EXECQUERY_INDEX))(
            services, language, query, WBEM_FLAG_FORWARD_ONLY_RETURN_IMMEDIATELY, NULL, &enumerator);
    if (queried == S_OK_)
        next = ((PFN_Next)VtableEntry(enumerator, IENUMWBEMCLASSOBJECT_NEXT_INDEX))(enumerator, WBEM_INFINITE_, 1,
                                                                                    &object, &returned);
    if (next == S_OK_ && returned == 1) {
        gotManufacturer = ((PFN_Get)VtableEntry(object, IWBEMCLASSOBJECT_GET_INDEX))(object, kManufacturer, 0,
                                                                                     &manufacturer, NULL, NULL);
        gotSerial = ((PFN_Get)VtableEntry(object, IWBEMCLASSOBJECT_GET_INDEX))(object, kSerialNumber, 0,
                                                                               &serial, NULL, NULL);
    }
    Verdict(connected == S_OK_ && blanket == S_OK_ && queried == S_OK_ && next == S_OK_ && returned == 1 &&
            gotManufacturer == S_OK_ && gotSerial == S_OK_, "steam-bios");
    EmitNamedHex("connect", (DWORD)connected); EmitNamedHex("blanket", (DWORD)blanket);
    EmitNamedHex("query", (DWORD)queried); EmitNamedHex("next", (DWORD)next);
    EmitNamedHex("manufacturer", (DWORD)gotManufacturer); EmitNamed("manufacturer-type", manufacturer.vt);
    EmitNamedHex("serial", (DWORD)gotSerial); EmitNamed("serial-type", serial.vt); Emit("\r\n");
    VariantClear(&manufacturer);
    VariantClear(&serial);
    ReleaseObject(object);
    ReleaseObject(enumerator);
    ReleaseObject(services);
    SysFreeString(language);
    SysFreeString(query);
}

static void CheckArguments(TEST_LOCATOR *locator)
{
    BSTR name = SysAllocString(kNamespace);
    TEST_UNKNOWN *services = NULL;
    HRESULT noName = locator->lpVtbl->ConnectServer(locator, NULL, NULL, NULL, NULL, 0, NULL, NULL, &services);
    HRESULT noResult = locator->lpVtbl->ConnectServer(locator, name, NULL, NULL, NULL, 0, NULL, NULL, NULL);
    HRESULT noNameMaxWait = locator->lpVtbl->ConnectServer(locator, NULL, NULL, NULL, NULL,
                                                           WBEM_FLAG_CONNECT_USE_MAX_WAIT_, NULL, NULL, &services);
    SysFreeString(name);
    Verdict(noName == WBEM_E_INVALID_PARAMETER_ && noResult == WBEM_E_INVALID_PARAMETER_ &&
            noNameMaxWait == WBEM_E_INVALID_PARAMETER_ && services == NULL, "connect-arguments");
    EmitNamedHex("no-namespace", (DWORD)noName); EmitNamedHex("no-result", (DWORD)noResult);
    EmitNamedHex("no-namespace-max-wait", (DWORD)noNameMaxWait); Emit("\r\n");
}

static void CheckOtherFlags(TEST_LOCATOR *registered)
{
    static const LONG flagSets[] = {
        WBEM_FLAG_CONNECT_REPOSITORY_ONLY_, WBEM_FLAG_CONNECT_PROVIDERS_,
        WBEM_FLAG_CONNECT_REPOSITORY_ONLY_ | WBEM_FLAG_CONNECT_USE_MAX_WAIT_,
        WBEM_FLAG_CONNECT_PROVIDERS_ | WBEM_FLAG_CONNECT_USE_MAX_WAIT_,
    };
    TEST_LOCATOR *system = NULL;
    HRESULT created = CreateSystemLocator(&system);
    UINT index, mismatches = 0;
    if (created != S_OK_) {
        Verdict(FALSE, "connect-other-flags"); EmitNamedHex("system-locator", (DWORD)created); Emit("\r\n");
        return;
    }
    for (index = 0; index < sizeof(flagSets) / sizeof(flagSets[0]); index++) {
        TEST_UNKNOWN *services = NULL, *systemServices = NULL;
        HRESULT answer = Connect(registered, flagSets[index], &services);
        HRESULT systemAnswer = Connect(system, flagSets[index] & ~WBEM_FLAG_CONNECT_USE_MAX_WAIT_, &systemServices);
        ReleaseObject(services);
        ReleaseObject(systemServices);
        if (answer != systemAnswer) mismatches++;
        Emit("WMIFLAG: INFO other-flags"); EmitNamedHex("flags", (DWORD)flagSets[index]);
        EmitNamedHex("connect", (DWORD)answer); EmitNamedHex("system-connect", (DWORD)systemAnswer); Emit("\r\n");
    }
    system->lpVtbl->Release(system);
    Verdict(mismatches == 0, "connect-other-flags"); EmitNamed("mismatches", mismatches); Emit("\r\n");
}

static void CheckFactory(void)
{
    TEST_FACTORY *factory = NULL;
    void *object = (void *)1;
    HRESULT got = CoGetClassObject(&kClsidWbemLocator, CLSCTX_INPROC_SERVER_, NULL, &kIidClassFactory,
                                   (void **)&factory);
    HRESULT aggregated = E_NOINTERFACE_, wrongInterface = S_OK_, locked = E_NOINTERFACE_, unlocked = E_NOINTERFACE_;
    void *wrongObject = (void *)1;
    if (got == S_OK_) {
        aggregated = factory->lpVtbl->CreateInstance(factory, factory, &kIidUnknown, &object);
        wrongInterface = factory->lpVtbl->CreateInstance(factory, NULL, &kIidClassFactory, &wrongObject);
        locked = factory->lpVtbl->LockServer(factory, TRUE);
        unlocked = factory->lpVtbl->LockServer(factory, FALSE);
        factory->lpVtbl->Release(factory);
    }
    Verdict(got == S_OK_ && aggregated == CLASS_E_NOAGGREGATION_ && object == NULL &&
            wrongInterface == E_NOINTERFACE_ && wrongObject == NULL && locked == S_OK_ && unlocked == S_OK_,
            "factory");
    EmitNamedHex("get", (DWORD)got); EmitNamedHex("aggregated", (DWORD)aggregated);
    EmitNamedHex("wrong-interface", (DWORD)wrongInterface); EmitNamedHex("lock", (DWORD)locked);
    EmitNamedHex("unlock", (DWORD)unlocked); Emit("\r\n");
}

static void CheckInterfaces(TEST_LOCATOR *locator)
{
    void *unknown = NULL, *same = NULL, *marshal = (void *)1;
    HRESULT asUnknown = locator->lpVtbl->QueryInterface(locator, &kIidUnknown, &unknown);
    HRESULT asLocator = locator->lpVtbl->QueryInterface(locator, &kIidWbemLocator, &same);
    HRESULT asMarshal = locator->lpVtbl->QueryInterface(locator, &kIidMarshal, &marshal);
    Verdict(asUnknown == S_OK_ && asLocator == S_OK_ && same == (void *)locator && unknown == (void *)locator &&
            asMarshal == E_NOINTERFACE_ && marshal == NULL, "interfaces");
    EmitNamedHex("unknown", (DWORD)asUnknown); EmitNamedHex("locator", (DWORD)asLocator);
    EmitNamedHex("marshal", (DWORD)asMarshal); Emit("\r\n");
    if (unknown != NULL) ((TEST_UNKNOWN *)unknown)->lpVtbl->Release((TEST_UNKNOWN *)unknown);
    if (same != NULL) ((TEST_UNKNOWN *)same)->lpVtbl->Release((TEST_UNKNOWN *)same);
}

/*---------------------------------------------------------------------------
  /timeout (lab only): the bounded wait, with the WMI service's process
  suspended. Its threads are found through the Service Control Manager and a
  Toolhelp snapshot, suspended, and resumed whatever happens.
---------------------------------------------------------------------------*/
typedef struct { DWORD dwSize, cntUsage, th32ThreadID, th32OwnerProcessID; LONG tpBasePri, tpDeltaPri;
                 DWORD dwFlags; } TEST_THREADENTRY32;
typedef struct { DWORD dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode,
                 dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint, dwProcessId, dwServiceFlags; }
    TEST_SERVICE_STATUS_PROCESS;
typedef struct { DWORD LowPart; LONG HighPart; DWORD Attributes; } TEST_LUID_AND_ATTRIBUTES;
typedef struct { DWORD PrivilegeCount; TEST_LUID_AND_ATTRIBUTES Privileges[1]; } TEST_TOKEN_PRIVILEGES;

#define TH32CS_SNAPTHREAD_          0x00000004u
#define THREAD_SUSPEND_RESUME_      0x0002u
#define SC_MANAGER_CONNECT_         0x0001u
#define SERVICE_QUERY_STATUS_       0x0004u
#define SC_STATUS_PROCESS_INFO_     0u
#define TOKEN_ADJUST_PRIVILEGES_    0x0020u
#define TOKEN_QUERY_                0x0008u
#define SE_PRIVILEGE_ENABLED_       0x00000002u
#define MAX_SUSPENDED_THREADS       256

static DWORD WmiServiceProcess(void)
{
    static const WCHAR serviceName[] = { 'W','i','n','M','g','m','t', 0 };
    TEST_SERVICE_STATUS_PROCESS status;
    DWORD needed = 0, processId = 0;
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_), service;
    if (manager == NULL) return 0;
    service = OpenServiceW(manager, serviceName, SERVICE_QUERY_STATUS_);
    if (service != NULL) {
        if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO_, (BYTE *)&status, sizeof(status), &needed))
            processId = status.dwProcessId;
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return processId;
}

static void EnableDebugPrivilege(void)
{
    static const WCHAR privilege[] = { 'S','e','D','e','b','u','g','P','r','i','v','i','l','e','g','e', 0 };
    TEST_TOKEN_PRIVILEGES privileges;
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES_ | TOKEN_QUERY_, &token)) return;
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED_;
    if (LookupPrivilegeValueW(NULL, privilege, &privileges.Privileges[0]))
        AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), NULL, NULL);
    CloseHandle(token);
}

static UINT SuspendProcessThreads(DWORD processId, HANDLE *threads)
{
    TEST_THREADENTRY32 entry;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD_, 0);
    UINT count = 0;
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32OwnerProcessID == processId && count < MAX_SUSPENDED_THREADS) {
                HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME_, FALSE, entry.th32ThreadID);
                if (thread != NULL) {
                    if (SuspendThread(thread) != (DWORD)-1) threads[count++] = thread;
                    else CloseHandle(thread);
                }
            }
            entry.dwSize = sizeof(entry);
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return count;
}

static void CheckBoundedWait(TEST_LOCATOR *locator)
{
    static HANDLE threads[MAX_SUSPENDED_THREADS];
    TEST_UNKNOWN *services = NULL;
    DWORD processId, started, elapsed;
    UINT count, index;
    HRESULT warmUp, bounded, after;

    warmUp = Connect(locator, 0, &services);                /* the service running */
    ReleaseObject(services);
    EnableDebugPrivilege();
    processId = WmiServiceProcess();
    count = processId != 0 ? SuspendProcessThreads(processId, threads) : 0;
    started = GetTickCount();
    bounded = Connect(locator, WBEM_FLAG_CONNECT_USE_MAX_WAIT_, &services);
    elapsed = GetTickCount() - started;
    ReleaseObject(services);
    for (index = 0; index < count; index++) {
        ResumeThread(threads[index]);
        CloseHandle(threads[index]);
    }
    after = Connect(locator, 0, &services);
    ReleaseObject(services);
    Verdict(warmUp == S_OK_ && count > 0 && bounded < 0 && elapsed < 130000 && after == S_OK_, "bounded-wait");
    EmitNamedHex("warm-up", (DWORD)warmUp); EmitNamed("service-process", processId);
    EmitNamed("threads-suspended", count); EmitNamedHex("connect", (DWORD)bounded);
    EmitNamed("milliseconds", elapsed); EmitNamedHex("after", (DWORD)after); Emit("\r\n");
}

static BOOL CommandLineHas(const char *option)
{
    const WCHAR *line = GetCommandLineW();
    for (; *line != 0; line++) {
        UINT i = 0;
        while (option[i] != 0 && line[i] == (WCHAR)option[i]) i++;
        if (option[i] == 0) return TRUE;
    }
    return FALSE;
}

void start(void)
{
    TEST_LOCATOR *locator;
    CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    locator = CheckRegistration();
    if (locator != NULL) {
        if (CommandLineHas("/timeout")) {
            CheckBoundedWait(locator);
        } else {
            CheckConnection(locator, 0, "connect-plain");
            CheckConnection(locator, WBEM_FLAG_CONNECT_USE_MAX_WAIT_, "connect-max-wait");
            CheckSteamSequence(locator);
            CheckArguments(locator);
            CheckOtherFlags(locator);
            CheckFactory();
            CheckInterfaces(locator);
        }
        locator->lpVtbl->Release(locator);
    }
    CoUninitialize();
    Emit("WMIFLAG: RESULT"); EmitNamed("pass", (DWORD)g_passed); EmitNamed("fail", (DWORD)g_failed); Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
