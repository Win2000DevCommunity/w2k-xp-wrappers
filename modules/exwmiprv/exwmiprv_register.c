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
  nothing, so whatever stopped the program, it can simply run again. A file that
  cannot be compiled does not keep the others from it.
    Before that, ExWrapper's own libraries in this folder register themselves as COM
  servers (kOwnLibraries). Setup has them do it at once where it can; when it replaces
  an earlier ExWrapper, they take their place only at the restart, with the modules they
  run on, and a new one may serve more classes than the one before. WMI's service, which
  runs by then, is started again when that is so for what it works with itself
  (exwmiprv_restart.c).
    Five files are ExWrapper's own: xpdrivers.mof, the classes of root\wmi for what
  ExNtos.sys has added to Windows 2000's drivers, xptrace.mof, those of the events in
  trace files, xpdecoupled.mof, where programs register providers of their own,
  xpservices.mof, the classes of root\cimv2 for the events of the service controller,
  and xpproviders.mof, those about the providers WMI has loaded.
  Windows 2000's descriptions of its drivers' data and events
  are a resource of wmicore.dll, which WMI's provider for drivers reads into its
  database when that has none of it yet. It must have done so before our files are
  compiled: a class that is in both would lose what ours adds, and the classes of
  the events stand on one of Windows 2000's.

  /UNREGISTER
  -----------
    * our files are taken off the list, and those wmic.exe has entered there;
    * the permanent subscription of Windows XP's updprov.dll goes;
    * the registrations of our providers go: the instances of __Win32Provider
      whose class is one of this program's or ExWbem.dll's, and what is registered for
      them (Windows 2000's compiler can delete classes, not instances);
    * remove.mof, which the same tool writes, deletes the classes Windows 2000
      does not have;
    * the consumers that run a script and send a message are served by programs of
      Windows 2000's own (scrcons.exe, smtpcons.dll: it has them registered with
      COM, but not in WMI) and do not need ExWrapper. When somebody uses one, both
      stay; when nobody does, they go the same way, with remove-consumers.mof;
    * Windows 2000's own cimwin32.mof and cimwin32.mfl are compiled: the classes
      that had changed are Windows 2000's again;
    * xpproviders-remove.mof deletes the classes about loaded providers,
      xpservices-remove.mof the classes of the service controller's events,
      xpdecoupled-remove.mof the class for programs' own providers;
    * xptrace-remove.mof and xpdrivers-remove.mof delete the drivers' classes, and
      WMI's note that it has read Windows 2000's descriptions of them goes: it reads
      them again;
    * the namespaces that were not there before /register go (kAddedNamespaces),
      root\subscription only when nobody has put anything there.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"

__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE module, LPWSTR path, DWORD characters);
__declspec(dllimport) DWORD   WINAPI GetFileAttributesW(LPCWSTR path);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR fileName, HANDLE file, DWORD flags);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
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

#define CLSCTX_INPROC_SERVER_           0x1u
#define LOAD_WITH_ALTERED_SEARCH_PATH_  0x00000008UL
#define COMPILER_ADDS_TO_LIST           0x02        /* WBEM_FLAG_AUTORECOVER        */
#define COMPILER_DOES_NOT_ADD_TO_LIST   0x10        /* WBEM_FLAG_DONT_ADD_TO_LIST   */
#define WBEM_E_INVALID_NAMESPACE_       ((HRESULT)0x8004100EL)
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

static const WCHAR kWmiKey[] =              L"SOFTWARE\\Microsoft\\WBEM\\CIMOM";
static const WCHAR kAutorecoverList[] =     L"Autorecover MOFs";
static const WCHAR kClassFilesValue[] =     L"ClassFiles";
static const WCHAR kDriverClassFile[] =     L"xpdrivers.mof";           /* the first of the files for root\wmi */
static const LPCWSTR kOwnRemovalFiles[] = {
    L"xpproviders-remove.mof", L"xpservices-remove.mof", L"xpdecoupled-remove.mof", L"xptrace-remove.mof", L"xpdrivers-remove.mof"
};
/* ExWrapper's libraries beside this program. */
static const LPCWSTR kOwnLibraries[] =      { L"ExWbem.dll", L"wmicookr.dll", L"wmiutils.dll" };
static const WCHAR kRemovalFile[] =         L"remove.mof";
static const WCHAR kConsumerRemovalFile[] = L"remove-consumers.mof";
static const WCHAR kRootNamespace[] =       L"root";
static const WCHAR kDriverNamespace[] =     L"root\\wmi";
static const WCHAR kCreatedNamespace[] =    L"CreatedNamespace_";       /* + its name: a value, 1 */

/* The namespaces our providers are registered in. */
static const LPCWSTR kProviderNamespaces[] = { L"root\\cimv2", L"root\\subscription", L"root\\wmi" };
#define PROVIDER_NAMESPACES (sizeof(kProviderNamespaces) / sizeof(kProviderNamespaces[0]))

/* The namespaces below "root" that Windows 2000 does not have, and what keeps one
   when ExWrapper goes: anything of somebody's found by one of the queries there. */
static const struct { LPCWSTR Name; LPCWSTR KeptBy[2]; } kAddedNamespaces[] = {
    { L"subscription",   { L"SELECT * FROM __EventFilter", L"SELECT * FROM __TimerInstruction" } },
    { L"SecurityCenter", { NULL, NULL } },
    { L"cli",            { NULL, NULL } },      /* wmic.exe makes it when it is started first */
};
#define ADDED_NAMESPACES (sizeof(kAddedNamespaces) / sizeof(kAddedNamespaces[0]))

/* The files wmic.exe compiles then, beside this program. */
static const LPCWSTR kWmicClassFiles[] = { L"cli.mof", L"cliegaliases.mof", L"cliegaliases.mfl" };
#define WMIC_CLASS_FILES (sizeof(kWmicClassFiles) / sizeof(kWmicClassFiles[0]))

/* Windows 2000's own consumers: the class COM knows each by, and the query that
   finds what somebody has set up. */
static const struct { LPCWSTR ClassText, UsedBy; } kWindowsConsumers[] = {
    { L"{266c72e7-62e8-11d1-ad89-00c04fd8fdff}", L"SELECT * FROM ActiveScriptEventConsumer" },
    { L"{C7A3A54B-0250-11d3-9CD1-00105A1F4801}", L"SELECT * FROM SMTPEventConsumer" },
};
#define WINDOWS_CONSUMERS (sizeof(kWindowsConsumers) / sizeof(kWindowsConsumers[0]))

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

/* Which providers go: those this program serves, or Windows 2000's own consumers. */
typedef BOOL (*PROVIDER_CHOICE)(LPCWSTR classText);

static BOOL IsWindowsConsumer(LPCWSTR classText)
{
    DWORD index;
    for (index = 0; index < WINDOWS_CONSUMERS && classText != NULL; index++)
        if (ExWmiSameName(classText, kWindowsConsumers[index].ClassText)) return TRUE;
    return FALSE;
}

BOOL IsOurProvider(LPCWSTR classText)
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

/* ... and the one that is not in this program but in the service itself (ExWbem.dll,
   exwbem_aboutproviders.c). */
static BOOL IsExWrappersProvider(LPCWSTR classText)
{
    return IsOurProvider(classText) || (classText != NULL && ExWmiSameName(classText, L"{7F598975-37E0-4A67-A992-116680F0CEDA}"));
}

static HRESULT FindProviders(WBEM_SERVICES *services, PROVIDER_CHOICE isChosen, FOUND_PATHS *ours)
{
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *provider;
    HRESULT result = ExWmiQuery(services, L"SELECT * FROM __Win32Provider", &found);
    if (EXWMI_FAILED(result)) return result;
    while (ours->Count < FOUND_AT_MOST && (provider = ExWmiNextFound(found)) != NULL) {
        BSTR classText = ExWmiText(provider, L"CLSID"), path = ExWmiText(provider, L"__RELPATH");
        if (path != NULL && isChosen(classText)) ours->Path[ours->Count++] = path;
        else SysFreeString(path);
        SysFreeString(classText);
        provider->Methods->Release(provider);
    }
    found->Methods->Release(found);
    return S_OK_;
}

/* An object names another one by a path that ends as that one's own (NULL: none). */
static BOOL Names(LPCWSTR reference, LPCWSTR path)
{
    DWORD length = reference != NULL ? TextLength(reference) : 0, ownLength = TextLength(path);
    return length >= ownLength && ExWmiSameName(reference + length - ownLength, path);
}

static BOOL IsRegisteredForOne(LPCWSTR providerPath, const FOUND_PATHS *ours)
{
    DWORD index;
    for (index = 0; index < ours->Count; index++)
        if (Names(providerPath, ours->Path[index])) return TRUE;
    return FALSE;
}

static HRESULT FindRegistrations(WBEM_SERVICES *services, const FOUND_PATHS *ours, FOUND_PATHS *registrations)
{
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *registration;
    HRESULT result = ExWmiQuery(services, L"SELECT * FROM __ProviderRegistration", &found);
    if (EXWMI_FAILED(result)) return result;
    while (registrations->Count < FOUND_AT_MOST && (registration = ExWmiNextFound(found)) != NULL) {
        BSTR provider = ExWmiText(registration, L"provider"), path = ExWmiText(registration, L"__RELPATH");
        if (path != NULL && IsRegisteredForOne(provider, ours)) registrations->Path[registrations->Count++] = path;
        else SysFreeString(path);
        SysFreeString(provider);
        registration->Methods->Release(registration);
    }
    found->Methods->Release(found);
    return S_OK_;
}

/* All of them, whatever happens to one: the last failure, or `result`. */
static HRESULT DeleteAndForget(WBEM_SERVICES *services, FOUND_PATHS *paths, HRESULT result)
{
    DWORD index;
    for (index = 0; index < paths->Count; index++) {
        HRESULT deleted = DeleteInstance(services, paths->Path[index]);
        if (EXWMI_FAILED(deleted)) result = deleted;
    }
    ForgetPaths(paths);
    return result;
}

/* The chosen providers in a namespace go, with everything registered for them. */
static HRESULT RemoveProviders(LPCWSTR namespacePath, PROVIDER_CHOICE isChosen)
{
    static FOUND_PATHS ours, registrations;
    WBEM_SERVICES *services;
    HRESULT result = ExWmiConnect(namespacePath, &services);
    if (result == WBEM_E_INVALID_NAMESPACE_) return S_OK_;
    if (EXWMI_FAILED(result)) return result;
    result = FindProviders(services, isChosen, &ours);
    if (EXWMI_SUCCEEDED(result) && ours.Count != 0) result = FindRegistrations(services, &ours, &registrations);
    result = DeleteAndForget(services, &registrations, result);
    result = DeleteAndForget(services, &ours, result);
    services->Methods->Release(services);
    return result;
}

/*---------------------------------------------------------------------------
  The one permanent subscription a class file of ours sets up: with it Windows XP's
  updprov.dll hears of the scenarios that come and go (updprov.mof). Its consumer goes
  with the class; the filter and what ties the two together have classes of WMI's.
---------------------------------------------------------------------------*/
static const WCHAR kSubscriptions[] =       L"root\\subscription";
static const WCHAR kScenarioFilter[] =      L"__EventFilter.Name=\"Microsoft WMI Updating Consumer Scenario Control\"";

static HRESULT RemoveScenarioSubscription(void)
{
    static FOUND_PATHS bindings;
    WBEM_SERVICES *services;
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *binding;
    HRESULT result = ExWmiConnect(kSubscriptions, &services), deleted;
    if (result == WBEM_E_INVALID_NAMESPACE_) return S_OK_;
    if (EXWMI_FAILED(result)) return result;
    result = ExWmiQuery(services, L"SELECT * FROM __FilterToConsumerBinding", &found);
    if (EXWMI_SUCCEEDED(result)) {
        while (bindings.Count < FOUND_AT_MOST && (binding = ExWmiNextFound(found)) != NULL) {
            BSTR filter = ExWmiText(binding, L"Filter"), path = ExWmiText(binding, L"__RELPATH");
            if (path != NULL && Names(filter, kScenarioFilter)) bindings.Path[bindings.Count++] = path;
            else SysFreeString(path);
            SysFreeString(filter);
            binding->Methods->Release(binding);
        }
        found->Methods->Release(found);
    }
    result = DeleteAndForget(services, &bindings, result);
    deleted = DeleteInstance(services, kScenarioFilter);
    services->Methods->Release(services);
    return EXWMI_FAILED(deleted) ? deleted : result;
}

/* Whether a query in a namespace finds anything. */
static BOOL AnythingFound(LPCWSTR namespacePath, LPCWSTR query)
{
    WBEM_SERVICES *services;
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *first = NULL;
    if (EXWMI_FAILED(ExWmiConnect(namespacePath, &services))) return FALSE;
    if (EXWMI_SUCCEEDED(ExWmiQuery(services, query, &found))) {
        first = ExWmiNextFound(found);
        if (first != NULL) first->Methods->Release(first);
        found->Methods->Release(found);
    }
    services->Methods->Release(services);
    return first != NULL;
}

/*---------------------------------------------------------------------------
  The namespaces Windows 2000 does not have (kAddedNamespaces).
---------------------------------------------------------------------------*/
/* Its path in "root" as an instance: __Namespace.Name="cli". */
static BOOL PathOfNamespace(DWORD index, WCHAR *path)
{
    path[0] = 0;
    return Append(path, L"__Namespace.Name=\"") && Append(path, kAddedNamespaces[index].Name) && Append(path, L"\"");
}

static BOOL NamespaceExists(DWORD index)
{
    WCHAR query[PATH_CHARACTERS];
    query[0] = 0;
    return Append(query, L"SELECT * FROM __Namespace WHERE Name=\"") && Append(query, kAddedNamespaces[index].Name) &&
           Append(query, L"\"") && AnythingFound(kRootNamespace, query);
}

/* The value that says a namespace was not there before ours. */
static BOOL CreatedNamespaceValue(DWORD index, WCHAR *valueName)
{
    valueName[0] = 0;
    return Append(valueName, kCreatedNamespace) && Append(valueName, kAddedNamespaces[index].Name);
}

/* Before the class files are compiled: what is not there yet will be ours. */
static void RememberMissingNamespaces(void)
{
    static const DWORD created = 1;
    WCHAR valueName[PATH_CHARACTERS];
    DWORD index;
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, g_providersKey, 0, KEY_SET_VALUE_, &key) != 0) return;
    for (index = 0; index < ADDED_NAMESPACES; index++)
        if (!NamespaceExists(index) && CreatedNamespaceValue(index, valueName))
            RegSetValueExW(key, valueName, 0, REG_DWORD_, (const BYTE *)&created, sizeof(created));
    RegCloseKey(key);
}

static BOOL WasNamespaceCreated(DWORD index)
{
    WCHAR valueName[PATH_CHARACTERS];
    DWORD created = 0, type = 0, bytes = sizeof(created);
    HKEY key;
    if (!CreatedNamespaceValue(index, valueName) ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE_, g_providersKey, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)&created, &bytes) != 0 || type != REG_DWORD_) created = 0;
    RegCloseKey(key);
    return created != 0;
}

static BOOL IsNamespaceUsed(DWORD index)
{
    WCHAR namespacePath[PATH_CHARACTERS];
    DWORD query;
    namespacePath[0] = 0;
    if (!Append(namespacePath, L"root\\") || !Append(namespacePath, kAddedNamespaces[index].Name)) return TRUE;
    for (query = 0; query < 2 && kAddedNamespaces[index].KeptBy[query] != NULL; query++)
        if (AnythingFound(namespacePath, kAddedNamespaces[index].KeptBy[query])) return TRUE;
    return FALSE;
}

static HRESULT RemoveCreatedNamespaces(void)
{
    WCHAR path[PATH_CHARACTERS];
    WBEM_SERVICES *root;
    HRESULT result = ExWmiConnect(kRootNamespace, &root), step;
    DWORD index;
    if (EXWMI_FAILED(result)) return result;
    for (index = 0; index < ADDED_NAMESPACES; index++) {
        if (!WasNamespaceCreated(index) || IsNamespaceUsed(index) || !PathOfNamespace(index, path)) continue;
        step = DeleteInstance(root, path);
        if (EXWMI_FAILED(step)) result = step;
    }
    root->Methods->Release(root);
    return result;
}

/* Whether somebody has set up one of Windows 2000's own consumers. */
static BOOL AreWindowsConsumersUsed(void)
{
    DWORD place, consumer;
    for (place = 0; place < PROVIDER_NAMESPACES; place++)
        for (consumer = 0; consumer < WINDOWS_CONSUMERS; consumer++)
            if (AnythingFound(kProviderNamespaces[place], kWindowsConsumers[consumer].UsedBy)) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  Windows 2000's own descriptions of its drivers' data.

  They are a resource of wmicore.dll. When WMI's provider for drivers starts, it
  compiles the resources its database has not seen yet, and keeps an instance of
  WMIBinaryMofResource for each ("<path>\wmicore.dll[<resource>]").
---------------------------------------------------------------------------*/
#define DRIVER_CLASSES_LIMIT_S          60

static BOOL Contains(LPCWSTR text, LPCWSTR part)
{
    DWORD length = TextLength(part), start, index;
    for (start = 0; text[start] != 0; start++) {
        for (index = 0; index < length; index++) {
            WCHAR character = text[start + index];
            if (character >= 'A' && character <= 'Z') character += 'a' - 'A';
            if (character != part[index]) break;
        }
        if (index == length) return TRUE;
    }
    return FALSE;
}

/* The instance for wmicore.dll: its path, the caller's to free, or NULL. */
static BSTR DriverDescriptionsRead(WBEM_SERVICES *services)
{
    WBEM_ENUMERATOR *found;
    WBEM_OBJECT *resource;
    BSTR path = NULL;
    if (EXWMI_FAILED(ExWmiQuery(services, L"SELECT * FROM WMIBinaryMofResource", &found))) return NULL;
    while (path == NULL && (resource = ExWmiNextFound(found)) != NULL) {
        BSTR name = ExWmiText(resource, L"Name");
        if (name != NULL && Contains(name, L"\\wmicore.dll[")) path = ExWmiText(resource, L"__RELPATH");
        SysFreeString(name);
        resource->Methods->Release(resource);
    }
    found->Methods->Release(found);
    return path;
}

/* Waits until the provider has read them. A question for a driver's data starts it. */
static void AwaitDriverClasses(void)
{
    WBEM_SERVICES *services;
    BSTR path = NULL;
    DWORD second;
    if (EXWMI_FAILED(ExWmiConnect(kDriverNamespace, &services))) return;
    for (second = 0; path == NULL && second < DRIVER_CLASSES_LIMIT_S; second++) {
        if (second != 0) Sleep(1000);
        path = DriverDescriptionsRead(services);
        if (path == NULL && second == 0) AnythingFound(kDriverNamespace, L"SELECT * FROM WDMClassesOfDriver");
    }
    SysFreeString(path);
    services->Methods->Release(services);
}

/* The provider reads them again at the next start of Windows. */
static HRESULT ForgetDriverDescriptions(void)
{
    WBEM_SERVICES *services;
    HRESULT result = ExWmiConnect(kDriverNamespace, &services);
    BSTR path;
    if (EXWMI_FAILED(result)) return result;
    path = DriverDescriptionsRead(services);
    result = path != NULL ? DeleteInstance(services, path) : S_OK_;
    SysFreeString(path);
    services->Methods->Release(services);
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
    return ExWmiSameName(head, beginning);
}

/* Is a file of the list one of ours: in the folder of the class files, or one
   that wmic.exe compiles? */
static BOOL IsOurClassFile(LPCWSTR listed, LPCWSTR classFolder)
{
    WCHAR path[PATH_CHARACTERS];
    DWORD index;
    if (BeginsWith(listed, classFolder)) return TRUE;
    for (index = 0; index < WMIC_CLASS_FILES; index++)
        if (WmiFolder(path) && Append(path, kWmicClassFiles[index]) && ExWmiSameName(listed, path)) return TRUE;
    return FALSE;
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
            if (!IsOurClassFile(entry, folder)) {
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
  The libraries, as regsvr32.exe registers one. COM is initialised.
---------------------------------------------------------------------------*/
typedef HRESULT (WINAPI *DLL_REGISTER_SERVER)(void);

static HRESULT RegisterLibrary(LPCWSTR name)
{
    WCHAR path[PATH_CHARACTERS];
    DLL_REGISTER_SERVER registerServer;
    HMODULE library;
    HRESULT result;

    if (!WmiFolder(path) || !Append(path, name)) return E_POINTER_;
    library = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH_);
    if (library == NULL) return HRESULT_OF_ERROR(GetLastError());
    registerServer = (DLL_REGISTER_SERVER)GetProcAddress(library, "DllRegisterServer");
    result = registerServer != NULL ? registerServer() : HRESULT_OF_ERROR(GetLastError());
    FreeLibrary(library);
    return result;
}

static HRESULT RegisterLibraries(void)
{
    HRESULT result = S_OK_, step;
    DWORD index;
    for (index = 0; index < sizeof(kOwnLibraries) / sizeof(kOwnLibraries[0]); index++) {
        step = RegisterLibrary(kOwnLibraries[index]);
        if (EXWMI_FAILED(step) && EXWMI_SUCCEEDED(result)) result = step;           /* the first failure is told */
    }
    return result;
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
    HRESULT result, step;
    SERVICE_LIBRARIES before;
    HKEY key;

    NoteServiceLibraries(&before);
    result = RegisterLibraries();
    RestartServiceWithOtherLibraries(&before);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, g_providersKey, 0, KEY_QUERY_VALUE_, &key) == 0) {
        files = ReadList(key, kClassFilesValue, &characters);
        RegCloseKey(key);
    }
    if (files == NULL) return HRESULT_OF_ERROR(ERROR_FILE_NOT_FOUND_);
    step = OpenCompiler(&compiler);
    if (EXWMI_FAILED(step)) {
        if (EXWMI_SUCCEEDED(result)) result = step;
    } else {
        RememberMissingNamespaces();
        for (name = files; *name != 0; name += TextLength(name) + 1) {
            if (ExWmiSameName(name, kDriverClassFile)) AwaitDriverClasses();
            step = ClassFolder(path) && Append(path, name) ? CompileClassFile(compiler, path, COMPILER_ADDS_TO_LIST) : E_POINTER_;
            if (EXWMI_FAILED(step) && EXWMI_SUCCEEDED(result)) result = step;       /* the first failure is told */
        }
        compiler->Methods->Release(compiler);
    }
    HeapFree(GetProcessHeap(), 0, files);
    return result;
}

/* One of the files that delete classes. Where a namespace was never made there is
   nothing to delete, and none of Windows XP's classes without its files. */
static HRESULT CompileRemovalFile(MOF_COMPILER *compiler, LPCWSTR name)
{
    WCHAR path[PATH_CHARACTERS];
    HRESULT result = ClassFolder(path) && Append(path, name) ? CompileClassFile(compiler, path, COMPILER_DOES_NOT_ADD_TO_LIST)
                                                             : E_POINTER_;
    return result == WBEM_E_INVALID_NAMESPACE_ || result == HRESULT_OF_ERROR(ERROR_FILE_NOT_FOUND_) ? S_OK_ : result;
}

/* Some providers and their classes, wherever ours are registered. */
static HRESULT RemoveFromDatabase(MOF_COMPILER *compiler, PROVIDER_CHOICE isChosen, LPCWSTR removalFile)
{
    HRESULT result = S_OK_, step;
    DWORD index;
    for (index = 0; index < PROVIDER_NAMESPACES; index++) {
        step = RemoveProviders(kProviderNamespaces[index], isChosen);
        if (EXWMI_FAILED(step)) result = step;
    }
    step = CompileRemovalFile(compiler, removalFile);
    return EXWMI_FAILED(step) ? step : result;
}

HRESULT UnregisterClasses(void)
{
    static const LPCWSTR windowsFiles[] = { L"cimwin32.mof", L"cimwin32.mfl" };
    WCHAR path[PATH_CHARACTERS];
    MOF_COMPILER *compiler;
    HRESULT result = S_OK_, step;
    BOOL hasXpClasses;
    DWORD index;

    TakeOurFilesOffTheList();
    step = OpenCompiler(&compiler);
    if (EXWMI_FAILED(step)) return step;
    if (!AreWindowsConsumersUsed()) result = RemoveFromDatabase(compiler, IsWindowsConsumer, kConsumerRemovalFile);
    step = RemoveScenarioSubscription();
    if (EXWMI_FAILED(step)) result = step;
    step = RemoveFromDatabase(compiler, IsExWrappersProvider, kRemovalFile);
    if (EXWMI_FAILED(step)) result = step;
    /* Without Windows XP's files Windows 2000's classes have not changed. */
    hasXpClasses = ClassFolder(path) && Append(path, kRemovalFile) && GetFileAttributesW(path) != FILE_IS_MISSING;
    for (index = 0; hasXpClasses && index < sizeof(windowsFiles) / sizeof(windowsFiles[0]); index++) {
        if (!WmiFolder(path) || !Append(path, windowsFiles[index])) continue;
        step = CompileClassFile(compiler, path, COMPILER_DOES_NOT_ADD_TO_LIST);
        /* the texts of the classes (.mfl) are not there in every language */
        if (EXWMI_FAILED(step) && (index == 0 || step != HRESULT_OF_ERROR(ERROR_FILE_NOT_FOUND_))) result = step;
    }
    for (index = 0; index < sizeof(kOwnRemovalFiles) / sizeof(kOwnRemovalFiles[0]); index++) {
        step = CompileRemovalFile(compiler, kOwnRemovalFiles[index]);
        if (EXWMI_FAILED(step)) result = step;
    }
    compiler->Methods->Release(compiler);
    step = ForgetDriverDescriptions();
    if (EXWMI_FAILED(step)) result = step;
    step = RemoveCreatedNamespaces();
    return EXWMI_FAILED(step) ? step : result;
}
