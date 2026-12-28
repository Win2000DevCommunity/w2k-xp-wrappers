/*===========================================================================
  exwmiprv_register.c -- the classes of Windows XP's providers put into WMI's
                         database, and taken out of it again.

      ExWmiPrv.exe /register      after ExWrapper's Setup, in the first start of
                                  Windows (ExSvcHost runs it): the class files
                                  are compiled
      ExWmiPrv.exe /unregister    ExWrapper's uninstaller, before it removes the
                                  files: Windows 2000's WMI as it was
  The program's exit code is 0, or the HRESULT of what failed.

  WHY NOT IN SETUP
  ----------------
  Windows XP's cimwin32.dll imports functions that Windows 2000's system DLLs have
  only from the restart on. Compiled in Setup, the classes that change --
  Win32_Process, Win32_OperatingSystem -- would answer nothing until then.

  /REGISTER
  ---------
  The files (tools/xp_wmi_payload.py prepares them) stand in the folder "xp" beside
  this program; Setup writes their names, in the order they build on each other,
  into the value "ClassFiles" of HKLM\SOFTWARE\ExWrapper\WmiProviders. Each is
  compiled by Windows 2000's own compiler with the option that also enters it in
  WMI's list "Autorecover MOFs": when WMI has to make its database anew, it
  compiles the files of that list, Windows 2000's first. Compiling twice changes
  nothing, so whatever stopped the program, it can simply run again.

  /UNREGISTER
  -----------
    * our files are taken off the list;
    * the registrations of our providers go: the instances of __Win32Provider
      whose class is one of ours, and what is registered for them (Windows 2000's
      compiler can delete classes, not instances);
    * remove.mof, which the same tool writes, deletes the classes Windows 2000
      does not have;
    * Windows 2000's own cimwin32.mof and cimwin32.mfl are compiled: the classes
      that had changed are Windows 2000's again;
    * the namespace root\subscription goes when /register made it and nobody has
      put a subscription there.
===========================================================================*/
#include "exwmiprv.h"

__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD characters);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data,
                                                      PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data,
                                                    DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegDeleteValueW(HKEY key, LPCWSTR name);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context,
                                                      const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CLSIDFromString(LPCWSTR text, EXWMI_GUID *classId);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);

#define CLSCTX_INPROC_SERVER_           0x1u
#define COMPILER_ADDS_TO_LIST           0x02        /* WBEM_FLAG_AUTORECOVER        */
#define COMPILER_DOES_NOT_ADD_TO_LIST   0x10        /* WBEM_FLAG_DONT_ADD_TO_LIST   */
#define WBEM_E_INVALID_NAMESPACE_       ((HRESULT)0x8004100EL)
#define WBEM_E_INVALID_OBJECT_          ((HRESULT)0x8004100FL)
#define WBEM_FLAG_FORWARD_ONLY_         0x20
#define WBEM_INFINITE_                  (-1)
#define KEY_QUERY_VALUE_                0x0001UL
#define KEY_SET_VALUE_                  0x0002UL
#define REG_DWORD_                      4u
#define REG_MULTI_SZ_                   7u
#define FILE_IS_MISSING                 0xFFFFFFFFUL
#define ERROR_FILE_NOT_FOUND_           2

#define PATH_CHARACTERS                 520
#define FOUND_AT_MOST                   64          /* instances of ours in one namespace */

static const EXWMI_GUID kClsidMofCompiler = EXWMI_CLSID_MOF_COMPILER;
static const EXWMI_GUID kIidMofCompiler =   EXWMI_IID_MOF_COMPILER;
static const EXWMI_GUID kClsidWbemLocator = EXWMI_CLSID_WBEM_LOCATOR;
static const EXWMI_GUID kIidWbemLocator =   EXWMI_IID_WBEM_LOCATOR;

static const WCHAR kWmiKey[] =              L"SOFTWARE\\Microsoft\\WBEM\\CIMOM";
static const WCHAR kAutorecoverList[] =     L"Autorecover MOFs";
static const WCHAR kClassFilesValue[] =     L"ClassFiles";
static const WCHAR kCreatedNamespaceValue[] = L"CreatedSubscriptionNamespace";
static const WCHAR kRemovalFile[] =         L"remove.mof";
static const WCHAR kRootNamespace[] =       L"root";
static const WCHAR kSubscriptions[] =       L"root\\subscription";
static const WCHAR kSubscriptionsPath[] =   L"__Namespace.Name=\"subscription\"";

/*---------------------------------------------------------------------------
  Texts and files.
---------------------------------------------------------------------------*/
static DWORD TextLength(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* `text` + `more` in a buffer of PATH_CHARACTERS; FALSE when it does not fit. */
static BOOL Append(WCHAR *text, LPCWSTR more)
{
    DWORD length = TextLength(text), added = TextLength(more), index;
    if (length + added >= PATH_CHARACTERS) return FALSE;
    for (index = 0; index <= added; index++) text[length + index] = more[index];
    return TRUE;
}

/* The folder this program stands in, WMI's own (system32\wbem), with "\" at its end. */
static BOOL WmiFolder(WCHAR *folder)
{
    DWORD length = GetModuleFileNameW(NULL, folder, PATH_CHARACTERS);
    if (length == 0 || length >= PATH_CHARACTERS) return FALSE;
    while (length > 0 && folder[length - 1] != '\\') length--;
    folder[length] = 0;
    return length != 0;
}

/* The folder of the class files, with "\" at its end. */
static BOOL ClassFolder(WCHAR *folder)
{
    return WmiFolder(folder) && Append(folder, L"xp\\");
}

/* A list value (REG_MULTI_SZ) in a block of the caller's to free, with two NULs
   at its end whatever stands in the registry; NULL when there is none. */
static WCHAR *ReadList(HKEY key, LPCWSTR name, DWORD *characters)
{
    DWORD type = 0, bytes = 0, length;
    WCHAR *list;
    if (RegQueryValueExW(key, name, NULL, &type, NULL, &bytes) != 0 || type != REG_MULTI_SZ_) return NULL;
    list = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, bytes + 2 * sizeof(WCHAR));
    if (list == NULL) return NULL;
    if (RegQueryValueExW(key, name, NULL, &type, (BYTE *)list, &bytes) != 0) {
        HeapFree(GetProcessHeap(), 0, list);
        return NULL;
    }
    length = bytes / sizeof(WCHAR);
    list[length] = 0;
    list[length + 1] = 0;
    *characters = length;
    return list;
}

/*---------------------------------------------------------------------------
  Compiling.
---------------------------------------------------------------------------*/
static HRESULT CompileClassFile(MOF_COMPILER *compiler, WCHAR *path, LONG options)
{
    MOF_COMPILER_STATUS status = { 0, S_OK_, 0, 0, 0, 0 };
    HRESULT result;
    if (GetFileAttributesW(path) == FILE_IS_MISSING) return HRESULT_OF_ERROR(ERROR_FILE_NOT_FOUND_);
    result = compiler->Methods->CompileFile(compiler, path, NULL, NULL, NULL, NULL, options, 0, 0, &status);
    if (result == S_OK_ || EXWMI_FAILED(result)) return result;
    return EXWMI_FAILED(status.Result) ? status.Result : WBEM_E_INVALID_OBJECT_;     /* the file's fault */
}

static HRESULT OpenCompiler(MOF_COMPILER **compiler)
{
    return CoCreateInstance(&kClsidMofCompiler, NULL, CLSCTX_INPROC_SERVER_, &kIidMofCompiler, (PVOID *)compiler);
}

/*---------------------------------------------------------------------------
  WMI's database.
---------------------------------------------------------------------------*/
static HRESULT Connect(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    WBEM_LOCATOR *locator;
    BSTR path;
    HRESULT result = CoCreateInstance(&kClsidWbemLocator, NULL, CLSCTX_INPROC_SERVER_, &kIidWbemLocator, (PVOID *)&locator);
    if (EXWMI_FAILED(result)) return result;
    path = SysAllocString(namespacePath);
    result = path != NULL ? locator->Methods->ConnectServer(locator, path, NULL, NULL, NULL, 0, NULL, NULL, services) : E_OUTOFMEMORY_;
    SysFreeString(path);
    locator->Methods->Release(locator);
    return result;
}

static HRESULT Query(WBEM_SERVICES *services, LPCWSTR text, WBEM_ENUMERATOR **found)
{
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(text);
    HRESULT result = language != NULL && query != NULL
        ? services->Methods->ExecQuery(services, language, query, WBEM_FLAG_FORWARD_ONLY_, NULL, (PVOID *)found) : E_OUTOFMEMORY_;
    SysFreeString(query);
    SysFreeString(language);
    return result;
}

static WBEM_OBJECT *NextFound(WBEM_ENUMERATOR *found)
{
    WBEM_OBJECT *object = NULL;
    ULONG returned = 0;
    return found->Methods->Next(found, WBEM_INFINITE_, 1, &object, &returned) == S_OK_ && returned == 1 ? object : NULL;
}

/* A text property, the caller's to free; NULL when it has none. */
static BSTR TextOf(WBEM_OBJECT *object, LPCWSTR property)
{
    WMI_VALUE value;
    value.Kind = VT_EMPTY_;
    if (EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return NULL;
    if (value.Kind == VT_BSTR_) return value.Text;
    VariantClear(&value);
    return NULL;
}

static HRESULT DeleteInstance(WBEM_SERVICES *services, LPCWSTR path)
{
    BSTR text = SysAllocString(path);
    HRESULT result = text != NULL ? services->Methods->DeleteInstance(services, text, 0, NULL, NULL) : E_OUTOFMEMORY_;
    SysFreeString(text);
    return result == WBEM_E_NOT_FOUND_ ? S_OK_ : result;
}

/* The paths of instances to delete: gathered first, for what is being listed
   must not change meanwhile. */
typedef struct { BSTR Path[FOUND_AT_MOST]; DWORD Count; } FOUND_PATHS;

static void ForgetPaths(FOUND_PATHS *paths)
{
    while (paths->Count > 0) SysFreeString(paths->Path[--paths->Count]);
}

/* Is a provider's class ("{...}") one this program serves? */
static BOOL IsOurProvider(LPCWSTR classText)
{
    WCHAR keyName[PATH_CHARACTERS];
    EXWMI_GUID classId;
    HKEY key;
    keyName[0] = 0;
    if (classText == NULL || EXWMI_FAILED(CLSIDFromString(classText, &classId))) return FALSE;
    if (!Append(keyName, g_providersKey) || !Append(keyName, L"\\") || !Append(keyName, classText)) return FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    RegCloseKey(key);
    return TRUE;
}

static HRESULT FindOurProviders(WBEM_SERVICES *services, FOUND_PATHS *ours)
{
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *provider;
    HRESULT result = Query(services, L"SELECT * FROM __Win32Provider", &found);
    if (EXWMI_FAILED(result)) return result;
    while (ours->Count < FOUND_AT_MOST && (provider = NextFound(found)) != NULL) {
        BSTR classText = TextOf(provider, L"CLSID"), path = TextOf(provider, L"__RELPATH");
        if (path != NULL && IsOurProvider(classText)) ours->Path[ours->Count++] = path;
        else SysFreeString(path);
        SysFreeString(classText);
        provider->Methods->Release(provider);
    }
    found->Methods->Release(found);
    return S_OK_;
}

/* A registration names its provider by a path that ends as the provider's own. */
static BOOL IsRegisteredForOne(LPCWSTR providerPath, const FOUND_PATHS *ours)
{
    DWORD index, length = providerPath != NULL ? TextLength(providerPath) : 0;
    for (index = 0; index < ours->Count; index++) {
        DWORD ownLength = TextLength(ours->Path[index]);
        if (length >= ownLength && lstrcmpiW(providerPath + length - ownLength, ours->Path[index]) == 0) return TRUE;
    }
    return FALSE;
}

static HRESULT FindRegistrations(WBEM_SERVICES *services, const FOUND_PATHS *ours, FOUND_PATHS *registrations)
{
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *registration;
    HRESULT result = Query(services, L"SELECT * FROM __ProviderRegistration", &found);
    if (EXWMI_FAILED(result)) return result;
    while (registrations->Count < FOUND_AT_MOST && (registration = NextFound(found)) != NULL) {
        BSTR provider = TextOf(registration, L"provider"), path = TextOf(registration, L"__RELPATH");
        if (path != NULL && IsRegisteredForOne(provider, ours)) registrations->Path[registrations->Count++] = path;
        else SysFreeString(path);
        SysFreeString(provider);
        registration->Methods->Release(registration);
    }
    found->Methods->Release(found);
    return S_OK_;
}

/* The providers of ours in a namespace, with everything registered for them. */
static HRESULT RemoveProviders(LPCWSTR namespacePath)
{
    static FOUND_PATHS ours, registrations;
    WBEM_SERVICES *services;
    DWORD index;
    HRESULT result = Connect(namespacePath, &services), deleted;
    if (result == WBEM_E_INVALID_NAMESPACE_) return S_OK_;
    if (EXWMI_FAILED(result)) return result;
    result = FindOurProviders(services, &ours);
    if (EXWMI_SUCCEEDED(result) && ours.Count != 0) result = FindRegistrations(services, &ours, &registrations);
    for (index = 0; index < registrations.Count; index++) {
        deleted = DeleteInstance(services, registrations.Path[index]);
        if (EXWMI_FAILED(deleted)) result = deleted;
    }
    for (index = 0; index < ours.Count; index++) {
        deleted = DeleteInstance(services, ours.Path[index]);
        if (EXWMI_FAILED(deleted)) result = deleted;
    }
    ForgetPaths(&registrations);
    ForgetPaths(&ours);
    services->Methods->Release(services);
    return result;
}

/* Whether a query in a namespace finds anything. */
static BOOL AnythingFound(LPCWSTR namespacePath, LPCWSTR query)
{
    WBEM_SERVICES *services;
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *first = NULL;
    if (EXWMI_FAILED(Connect(namespacePath, &services))) return FALSE;
    if (EXWMI_SUCCEEDED(Query(services, query, &found))) {
        first = NextFound(found);
        if (first != NULL) first->Methods->Release(first);
        found->Methods->Release(found);
    }
    services->Methods->Release(services);
    return first != NULL;
}

/*---------------------------------------------------------------------------
  The namespace of subscriptions, which Windows 2000 does not have.
---------------------------------------------------------------------------*/
static BOOL SubscriptionsExist(void)
{
    return AnythingFound(kRootNamespace, L"SELECT * FROM __Namespace WHERE Name=\"subscription\"");
}

static void RememberCreatedNamespace(void)
{
    static const DWORD created = 1;
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, g_providersKey, 0, KEY_SET_VALUE_, &key) != 0) return;
    RegSetValueExW(key, kCreatedNamespaceValue, 0, REG_DWORD_, (const BYTE *)&created, sizeof(created));
    RegCloseKey(key);
}

static BOOL WasNamespaceCreated(void)
{
    DWORD created = 0, type = 0, bytes = sizeof(created);
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, g_providersKey, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    if (RegQueryValueExW(key, kCreatedNamespaceValue, NULL, &type, (BYTE *)&created, &bytes) != 0 || type != REG_DWORD_) created = 0;
    RegCloseKey(key);
    return created != 0;
}

static HRESULT RemoveCreatedNamespace(void)
{
    WBEM_SERVICES *root;
    HRESULT result;
    if (!WasNamespaceCreated() || AnythingFound(kSubscriptions, L"SELECT * FROM __EventFilter") ||
        AnythingFound(kSubscriptions, L"SELECT * FROM __TimerInstruction")) return S_OK_;
    result = Connect(kRootNamespace, &root);
    if (EXWMI_FAILED(result)) return result;
    result = DeleteInstance(root, kSubscriptionsPath);
    root->Methods->Release(root);
    return result;
}

/*---------------------------------------------------------------------------
  WMI's list of the files it makes its database from.
---------------------------------------------------------------------------*/
static BOOL BeginsWith(LPCWSTR text, LPCWSTR beginning)
{
    WCHAR head[PATH_CHARACTERS];
    DWORD length = TextLength(beginning), index;
    for (index = 0; index < length; index++) {
        head[index] = text[index];
        if (text[index] == 0) return FALSE;
    }
    head[length] = 0;
    return lstrcmpiW(head, beginning) == 0;
}

static void TakeOurFilesOffTheList(void)
{
    WCHAR folder[PATH_CHARACTERS];
    WCHAR *list, *entry, *kept;
    DWORD characters = 0;
    HKEY key;
    if (!ClassFolder(folder)) return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, kWmiKey, 0, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &key) != 0) return;
    list = ReadList(key, kAutorecoverList, &characters);
    if (list != NULL) {
        kept = list;
        for (entry = list; *entry != 0; ) {
            DWORD length = TextLength(entry) + 1, index;
            if (!BeginsWith(entry, folder)) {
                for (index = 0; index < length; index++) kept[index] = entry[index];
                kept += length;
            }
            entry += length;
        }
        *kept++ = 0;
        RegSetValueExW(key, kAutorecoverList, 0, REG_MULTI_SZ_, (const BYTE *)list, (DWORD)(kept - list) * sizeof(WCHAR));
        HeapFree(GetProcessHeap(), 0, list);
    }
    RegCloseKey(key);
}

/*---------------------------------------------------------------------------
  The two commands.
---------------------------------------------------------------------------*/
HRESULT RegisterClasses(void)
{
    WCHAR path[PATH_CHARACTERS];
    MOF_COMPILER *compiler;
    WCHAR *files = NULL, *name;
    DWORD characters = 0;
    HRESULT result;
    HKEY key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, g_providersKey, 0, KEY_QUERY_VALUE_, &key) == 0) {
        files = ReadList(key, kClassFilesValue, &characters);
        RegCloseKey(key);
    }
    if (files == NULL) return HRESULT_OF_ERROR(ERROR_FILE_NOT_FOUND_);
    result = OpenCompiler(&compiler);
    if (EXWMI_SUCCEEDED(result)) {
        if (!SubscriptionsExist()) RememberCreatedNamespace();
        for (name = files; *name != 0 && EXWMI_SUCCEEDED(result); name += TextLength(name) + 1)
            result = ClassFolder(path) && Append(path, name) ? CompileClassFile(compiler, path, COMPILER_ADDS_TO_LIST) : E_POINTER_;
        compiler->Methods->Release(compiler);
    }
    HeapFree(GetProcessHeap(), 0, files);
    return result;
}

HRESULT UnregisterClasses(void)
{
    static const LPCWSTR namespaces[] = { L"root\\cimv2", kSubscriptions };
    static const LPCWSTR windowsFiles[] = { L"cimwin32.mof", L"cimwin32.mfl" };
    WCHAR path[PATH_CHARACTERS];
    MOF_COMPILER *compiler;
    HRESULT result = S_OK_, step;
    DWORD index;

    TakeOurFilesOffTheList();
    for (index = 0; index < sizeof(namespaces) / sizeof(namespaces[0]); index++) {
        step = RemoveProviders(namespaces[index]);
        if (EXWMI_FAILED(step)) result = step;
    }
    step = OpenCompiler(&compiler);
    if (EXWMI_FAILED(step)) return step;
    step = ClassFolder(path) && Append(path, kRemovalFile) ? CompileClassFile(compiler, path, COMPILER_DOES_NOT_ADD_TO_LIST) : E_POINTER_;
    /* (a namespace that was never made has nothing to delete) */
    if (EXWMI_FAILED(step) && step != WBEM_E_INVALID_NAMESPACE_) result = step;
    for (index = 0; index < sizeof(windowsFiles) / sizeof(windowsFiles[0]); index++) {
        if (!WmiFolder(path) || !Append(path, windowsFiles[index])) continue;
        step = CompileClassFile(compiler, path, COMPILER_DOES_NOT_ADD_TO_LIST);
        /* the texts of the classes (.mfl) are not there in every language */
        if (EXWMI_FAILED(step) && (index == 0 || step != HRESULT_OF_ERROR(ERROR_FILE_NOT_FOUND_))) result = step;
    }
    compiler->Methods->Release(compiler);
    step = RemoveCreatedNamespace();
    return EXWMI_FAILED(step) ? step : result;
}
