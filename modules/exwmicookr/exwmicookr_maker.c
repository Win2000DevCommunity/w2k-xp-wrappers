/*===========================================================================
  exwmicookr_maker.c -- the formatted performance classes in WMI's database, made
                        of the raw ones.

  WHAT WINDOWS XP DOES (wmiadap.exe 5.1.2600.5512, read with its symbols)
  ---------------------------------------------------------------------
  Which performance counters there are depends on what is installed, so their
  classes come with no file: a program that WMI starts, the synchronizer, asks
  every counter library what it has and writes the classes. Windows 2000 has it,
  too (WinMgmt.exe -RESYNCPERF, ten seconds after the service's start and when
  counters are installed or removed), but it writes one class for an object:
      Win32_PerfRawData_<service>_<object>
  Windows XP's writes a second one beside it (CClassElem, CDefaultClassBroker):
      Win32_PerfFormattedData_<service>_<object> : Win32_PerfFormattedData
        * with the raw class's name (AutoCook_RawClass) and HiPerfCooker_v1 for its
          provider;
        * with the raw class's properties, of the same types and without the
          bases ("<name>_Base"), each with qualifiers that say how it is worked
          out (exwmicookr_class.c).
  In the namespace of each language the computer has (root\cimv2\ms_409) stands
  the part of a class that is text: the names and explanations of the counters,
  from the same list the System Monitor takes them from
  (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib\009).

  HOW IT IS DONE HERE
  -------------------
  The raw classes have everything the formatted ones need: the counters' types and
  the numbers of their texts. So they are read instead of the libraries. All of
  Windows XP's 34 formatted classes come out of its raw ones as it has them.

  The time is that of Windows XP, too: ExWbem.dll, through which Windows 2000's
  synchronizer writes the raw classes, calls ExMakeFormattedClasses in the
  synchronizer's process when it has finished (exwbem_performance.c). Nothing runs
  when nothing has changed. A class that is there as it should be is left alone.
===========================================================================*/
#include "exwmicookr.h"

typedef HANDLE HKEY;
#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x0001u
#define REG_DWORD_                      4u
#define REG_MULTI_SZ_                   7u
#define CLSCTX_INPROC_SERVER_           1u
#define RPC_C_AUTHN_WINNT_              10u
#define RPC_C_AUTHZ_NONE_               0u
#define RPC_C_AUTHN_LEVEL_CONNECT_      2u
#define RPC_C_IMP_LEVEL_IMPERSONATE_    3u

__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoSetProxyBlanket(PVOID proxy, DWORD authentication, DWORD authorization, LPCWSTR principal,
                                                       DWORD authenticationLevel, DWORD impersonationLevel, PVOID identity,
                                                       DWORD capabilities);

/* The flavors of a qualifier: who inherits it, and that its text is another one in
   each language. */
#define OF_THE_CLASS                    0
#define OF_ITS_INSTANCES                1           /* WBEM_FLAVOR_FLAG_PROPAGATE_TO_INSTANCE */
#define LOCALIZED                       0x81        /* ... with WBEM_FLAVOR_AMENDED           */

#define WBEM_FLAG_SHALLOW_              0x01
#define WBEM_FLAG_FORWARD_ONLY_         0x20
#define WBEM_FLAG_LOCAL_ONLY_           0x10
#define WBEM_FLAG_IGNORE_OBJECT_SOURCE_ 0x02
#define WBEM_INFINITE_                  (-1)

#define ENGLISH_US                      0x0409u
#define PRIMARY_LANGUAGE(language)      ((language) & 0x3FFu)
#define PATH_CHARACTERS                 300
#define LANGUAGES_AT_MOST               16

static const EXWMI_GUID kClsidLocator = EXWMI_CLSID_WBEM_LOCATOR;
static const EXWMI_GUID kIidLocator =   EXWMI_IID_WBEM_LOCATOR;

static const WCHAR kNamespace[] =       L"root\\cimv2";
static const WCHAR kAncestor[] =        L"Win32_Perf";
static const WCHAR kRawBase[] =         L"Win32_PerfRawData";
static const WCHAR kFormattedBase[] =   L"Win32_PerfFormattedData";
static const WCHAR kProviderName[] =    L"HiPerfCooker_v1";
static const WCHAR kProviderPath[] =    L"__Win32Provider.Name=\"HiPerfCooker_v1\"";
static const WCHAR kProviderFullPath[] = L"\\\\.\\root\\cimv2:__Win32Provider.Name=\"HiPerfCooker_v1\"";
static const WCHAR kRegistrationPath[] =
    L"__InstanceProviderRegistration.Provider=\"\\\\\\\\.\\\\root\\\\cimv2:__Win32Provider.Name=\\\"HiPerfCooker_v1\\\"\"";
static const WCHAR kCookerClass[] =     L"{B0A2AB46-F612-4469-BEC4-7AB038BC476C}";      /* EXWMI_CLSID_PERFORMANCE_COOKER */

/*---------------------------------------------------------------------------
  Texts.
---------------------------------------------------------------------------*/
/* `text` + `more`, in a buffer of PATH_CHARACTERS; FALSE when it does not fit. */
static BOOL Append(WCHAR *text, LPCWSTR more)
{
    DWORD length = lstrlenW(text), added = lstrlenW(more), index;
    if (length + added >= PATH_CHARACTERS) return FALSE;
    for (index = 0; index <= added; index++) text[length + index] = more[index];
    return TRUE;
}

static BOOL BeginsWith(LPCWSTR text, LPCWSTR beginning)
{
    WCHAR head[PATH_CHARACTERS];
    DWORD length = lstrlenW(beginning), index;
    if (length >= PATH_CHARACTERS) return FALSE;
    for (index = 0; index < length; index++) if ((head[index] = text[index]) == 0) return FALSE;
    head[length] = 0;
    return lstrcmpiW(head, beginning) == 0;
}

/* The number a text begins with, written with these digits. */
static DWORD NumberOf(LPCWSTR text, DWORD base)
{
    DWORD number = 0, digit;
    for (;; text++) {
        if (*text >= '0' && *text <= '9') digit = *text - '0';
        else if (*text >= 'a' && *text <= 'f') digit = *text - 'a' + 10;
        else if (*text >= 'A' && *text <= 'F') digit = *text - 'A' + 10;
        else return number;
        if (digit >= base) return number;
        number = number * base + digit;
    }
}

/*---------------------------------------------------------------------------
  The names and explanations of the counters in one language.
---------------------------------------------------------------------------*/
/* A list of the registry: a number, its text, the next number ... */
typedef struct { WCHAR *List; LPCWSTR *Text; DWORD Count; } NUMBERED_TEXTS;
typedef struct { NUMBERED_TEXTS Names, Explanations; } COUNTER_TEXTS;

static void FreeTexts(NUMBERED_TEXTS *texts)
{
    Free((PVOID)texts->Text);
    Free(texts->List);
    Clear(texts, sizeof(*texts));
}

static void ReadTexts(HKEY key, LPCWSTR valueName, NUMBERED_TEXTS *texts)
{
    DWORD type = 0, bytes = 0, highest = 0, number, pass;
    LPCWSTR at;

    Clear(texts, sizeof(*texts));
    if (RegQueryValueExW(key, valueName, NULL, &type, NULL, &bytes) != 0 || type != REG_MULTI_SZ_) return;
    texts->List = (WCHAR *)Allocate(bytes + 2 * sizeof(WCHAR));             /* with two NULs at its end in any case */
    if (texts->List == NULL) return;
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)texts->List, &bytes) != 0) {
        FreeTexts(texts);
        return;
    }
    for (pass = 0; pass < 2; pass++) {                                      /* the highest number, then the places */
        for (at = texts->List; *at != 0;) {
            number = NumberOf(at, 10);
            at += lstrlenW(at) + 1;
            if (pass == 0) highest = number > highest ? number : highest;
            else if (number != 0) texts->Text[number] = at;
            if (*at == 0 && at[1] == 0) break;
            at += lstrlenW(at) + 1;
        }
        if (pass == 1) return;
        if (highest > bytes || (texts->Text = (LPCWSTR *)Allocate((highest + 1) * sizeof(*texts->Text))) == NULL) {
            FreeTexts(texts);                                               /* no list of numbers and texts */
            return;
        }
        texts->Count = highest + 1;
    }
}

static LPCWSTR TextFor(const NUMBERED_TEXTS *texts, DWORD number)
{
    return number < texts->Count ? texts->Text[number] : NULL;
}

/* The lists of a language; they are empty when the computer does not have it. */
static void LoadCounterTexts(DWORD language, COUNTER_TEXTS *texts)
{
    static const WCHAR digits[] = L"0123456789ABCDEF";
    WCHAR keyName[PATH_CHARACTERS], languageKey[4];
    HKEY key;

    Clear(texts, sizeof(*texts));
    language = PRIMARY_LANGUAGE(language);
    languageKey[0] = digits[(language >> 8) & 0xF];
    languageKey[1] = digits[(language >> 4) & 0xF];
    languageKey[2] = digits[language & 0xF];
    languageKey[3] = 0;
    keyName[0] = 0;
    if (!Append(keyName, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\") || !Append(keyName, languageKey)) return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_QUERY_VALUE_, &key) != 0) return;
    ReadTexts(key, L"Counter", &texts->Names);
    ReadTexts(key, L"Help", &texts->Explanations);
    RegCloseKey(key);
}

static void FreeCounterTexts(COUNTER_TEXTS *texts)
{
    FreeTexts(&texts->Names);
    FreeTexts(&texts->Explanations);
}

/*---------------------------------------------------------------------------
  Qualifiers and properties.
---------------------------------------------------------------------------*/
static HRESULT PutText(QUALIFIER_SET *qualifiers, LPCWSTR name, LPCWSTR text, LONG flavor)
{
    WMI_VALUE value;
    HRESULT result;
    value.Kind = VT_BSTR_;
    value.Text = SysAllocString(text);
    if (value.Text == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = qualifiers->Methods->Put(qualifiers, name, &value, flavor);
    SysFreeString(value.Text);
    return result;
}

static HRESULT PutNumber(QUALIFIER_SET *qualifiers, LPCWSTR name, DWORD number, LONG flavor)
{
    WMI_VALUE value;
    value.Kind = VT_I4_;
    value.Number = (LONG)number;
    return qualifiers->Methods->Put(qualifiers, name, &value, flavor);
}

static HRESULT PutTrue(QUALIFIER_SET *qualifiers, LPCWSTR name, LONG flavor)
{
    WMI_VALUE value;
    value.Kind = VT_BOOL_;
    value.Truth = -1;
    return qualifiers->Methods->Put(qualifiers, name, &value, flavor);
}

static BOOL ReadNumber(QUALIFIER_SET *qualifiers, LPCWSTR name, DWORD *number)
{
    WMI_VALUE value;
    BOOL isNumber;
    VariantInit(&value);
    if (EXWMI_FAILED(qualifiers->Methods->Get(qualifiers, name, 0, &value, NULL))) return FALSE;
    isNumber = value.Kind == VT_I4_;
    *number = (DWORD)value.Number;
    VariantClear(&value);
    return isNumber;
}

/* A text the caller frees with SysFreeString; NULL when there is none. */
static BSTR ReadText(QUALIFIER_SET *qualifiers, LPCWSTR name)
{
    WMI_VALUE value;
    VariantInit(&value);
    if (EXWMI_FAILED(qualifiers->Methods->Get(qualifiers, name, 0, &value, NULL))) return NULL;
    if (value.Kind == VT_BSTR_) return value.Text;
    VariantClear(&value);
    return NULL;
}

static BOOL HasQualifier(QUALIFIER_SET *qualifiers, LPCWSTR name)
{
    return EXWMI_SUCCEEDED(qualifiers->Methods->Get(qualifiers, name, 0, NULL, NULL));
}

/* A text property of a class or an instance, the caller's to free. */
static BSTR PropertyText(WBEM_OBJECT *object, LPCWSTR name)
{
    WMI_VALUE value;
    VariantInit(&value);
    if (EXWMI_FAILED(object->Methods->Get(object, name, 0, &value, NULL, NULL))) return NULL;
    if (value.Kind == VT_BSTR_) return value.Text;
    VariantClear(&value);
    return NULL;
}

static HRESULT PutPropertyText(WBEM_OBJECT *object, LPCWSTR name, LPCWSTR text)
{
    WMI_VALUE value;
    HRESULT result;
    value.Kind = VT_BSTR_;
    value.Text = SysAllocString(text);
    if (value.Text == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = object->Methods->Put(object, name, 0, &value, 0);
    SysFreeString(value.Text);
    return result;
}

static HRESULT PutPropertyTrue(WBEM_OBJECT *object, LPCWSTR name)
{
    WMI_VALUE value;
    value.Kind = VT_BOOL_;
    value.Truth = -1;
    return object->Methods->Put(object, name, 0, &value, 0);
}

/*---------------------------------------------------------------------------
  WMI's database.
---------------------------------------------------------------------------*/
/* The calls are made as the program's own user, and the service may act as him. */
static void SetBlanket(PVOID proxy)
{
    CoSetProxyBlanket(proxy, RPC_C_AUTHN_WINNT_, RPC_C_AUTHZ_NONE_, NULL, RPC_C_AUTHN_LEVEL_CONNECT_, RPC_C_IMP_LEVEL_IMPERSONATE_,
                      NULL, 0);
}

static HRESULT Connect(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    WBEM_LOCATOR *locator;
    BSTR path;
    HRESULT result = CoCreateInstance(&kClsidLocator, NULL, CLSCTX_INPROC_SERVER_, &kIidLocator, (PVOID *)&locator);
    *services = NULL;
    if (EXWMI_FAILED(result)) return result;
    path = SysAllocString(namespacePath);
    result = path == NULL ? WBEM_E_OUT_OF_MEMORY_ : locator->Methods->ConnectServer(locator, path, NULL, NULL, NULL, 0, NULL, NULL, services);
    SysFreeString(path);
    Release(locator);
    if (EXWMI_SUCCEEDED(result)) SetBlanket(*services);
    return result;
}

static HRESULT GetObjectAt(WBEM_SERVICES *services, LPCWSTR path, WBEM_OBJECT **object)
{
    BSTR text = SysAllocString(path);
    HRESULT result = text == NULL ? WBEM_E_OUT_OF_MEMORY_ : services->Methods->GetObject(services, text, 0, NULL, (PVOID *)object, NULL);
    SysFreeString(text);
    if (EXWMI_FAILED(result)) *object = NULL;
    return result;
}

static HRESULT DeleteClassNamed(WBEM_SERVICES *services, LPCWSTR name)
{
    BSTR text = SysAllocString(name);
    HRESULT result = text == NULL ? WBEM_E_OUT_OF_MEMORY_ : services->Methods->DeleteClass(services, text, 0, NULL, NULL);
    SysFreeString(text);
    return result == WBEM_E_NOT_FOUND_ ? S_OK_ : result;
}

static HRESULT DeleteInstanceAt(WBEM_SERVICES *services, LPCWSTR path)
{
    BSTR text = SysAllocString(path);
    HRESULT result = text == NULL ? WBEM_E_OUT_OF_MEMORY_ : services->Methods->DeleteInstance(services, text, 0, NULL, NULL);
    SysFreeString(text);
    return result == WBEM_E_NOT_FOUND_ ? S_OK_ : result;
}

/* Whether what stands at `path` is the same as `wanted`. */
static BOOL IsThere(WBEM_SERVICES *services, LPCWSTR path, WBEM_OBJECT *wanted, BOOL *isAnother)
{
    WBEM_OBJECT *present;
    BOOL isSame;
    *isAnother = FALSE;
    if (EXWMI_FAILED(GetObjectAt(services, path, &present))) return FALSE;
    isSame = wanted->Methods->CompareTo(wanted, WBEM_FLAG_IGNORE_OBJECT_SOURCE_, present) == S_OK_;
    *isAnother = !isSame;
    Release(present);
    return isSame;
}

/* A class goes into the database when it is not there as it is. */
static HRESULT StoreClass(WBEM_SERVICES *services, LPCWSTR name, WBEM_OBJECT *wanted)
{
    BOOL isAnother;
    if (IsThere(services, name, wanted, &isAnother)) return S_OK_;
    if (isAnother) DeleteClassNamed(services, name);
    return services->Methods->PutClass(services, wanted, 0, NULL, NULL);
}

static HRESULT StoreInstance(WBEM_SERVICES *services, LPCWSTR path, WBEM_OBJECT *wanted)
{
    BOOL isAnother;
    return IsThere(services, path, wanted, &isAnother) ? S_OK_ : services->Methods->PutInstance(services, wanted, 0, NULL, NULL);
}

/* The classes that derive directly from `base`: their number, and a list that the
   caller empties with FreeObjects. */
typedef struct { WBEM_OBJECT **Object; DWORD Count, Room; } OBJECT_LIST;

static void FreeObjects(OBJECT_LIST *list)
{
    while (list->Count > 0) Release(list->Object[--list->Count]);
    Free(list->Object);
    Clear(list, sizeof(*list));
}

static HRESULT AddObject(OBJECT_LIST *list, WBEM_OBJECT *object)
{
    if (list->Count == list->Room) {
        DWORD room = list->Room + 64, index;
        WBEM_OBJECT **more = (WBEM_OBJECT **)Allocate(room * sizeof(*more));
        if (more == NULL) return WBEM_E_OUT_OF_MEMORY_;
        for (index = 0; index < list->Count; index++) more[index] = list->Object[index];
        Free(list->Object);
        list->Object = more;
        list->Room = room;
    }
    list->Object[list->Count++] = object;
    return S_OK_;
}

static HRESULT ListObjects(WBEM_ENUMERATOR *enumerator, OBJECT_LIST *list)
{
    WBEM_OBJECT *object;
    ULONG returned;
    HRESULT result = S_OK_;
    SetBlanket(enumerator);
    while (EXWMI_SUCCEEDED(result)) {
        object = NULL;
        returned = 0;
        result = enumerator->Methods->Next(enumerator, WBEM_INFINITE_, 1, &object, &returned);
        if (result != S_OK_ || returned != 1) break;
        result = AddObject(list, object);
        if (EXWMI_FAILED(result)) Release(object);
    }
    return EXWMI_FAILED(result) ? result : S_OK_;
}

static HRESULT ListClasses(WBEM_SERVICES *services, LPCWSTR base, OBJECT_LIST *list)
{
    WBEM_ENUMERATOR *enumerator = NULL;
    BSTR text = SysAllocString(base);
    HRESULT result = text == NULL ? WBEM_E_OUT_OF_MEMORY_
        : services->Methods->CreateClassEnum(services, text, WBEM_FLAG_SHALLOW_ | WBEM_FLAG_FORWARD_ONLY_, NULL, (PVOID *)&enumerator);
    Clear(list, sizeof(*list));
    SysFreeString(text);
    if (EXWMI_SUCCEEDED(result)) result = ListObjects(enumerator, list);
    Release(enumerator);
    if (EXWMI_FAILED(result)) FreeObjects(list);
    return result;
}

/*---------------------------------------------------------------------------
  The namespaces: that of the classes, and one for each language.
---------------------------------------------------------------------------*/
typedef struct { WBEM_SERVICES *Services; DWORD Language; } LANGUAGE_NAMESPACE;
typedef struct {
    WBEM_SERVICES     *Services;
    LANGUAGE_NAMESPACE InLanguage[LANGUAGES_AT_MOST];
    DWORD              LanguageCount;
} NAMESPACES;

static void CloseNamespaces(NAMESPACES *namespaces)
{
    while (namespaces->LanguageCount > 0) Release(namespaces->InLanguage[--namespaces->LanguageCount].Services);
    Release(namespaces->Services);
    namespaces->Services = NULL;
}

/* Those languages count in which there are performance classes ("ms_40c", French):
   the synchronizer has made the raw ones in them. */
static HRESULT OpenNamespaces(NAMESPACES *namespaces)
{
    WCHAR path[PATH_CHARACTERS];
    OBJECT_LIST found;
    DWORD index;
    WBEM_ENUMERATOR *enumerator = NULL;
    BSTR className;
    HRESULT result;

    Clear(namespaces, sizeof(*namespaces));
    Clear(&found, sizeof(found));
    result = Connect(kNamespace, &namespaces->Services);
    if (EXWMI_FAILED(result)) return result;
    className = SysAllocString(L"__Namespace");
    if (className != NULL && EXWMI_SUCCEEDED(namespaces->Services->Methods->CreateInstanceEnum(namespaces->Services, className,
                                                                                              WBEM_FLAG_FORWARD_ONLY_, NULL, (PVOID *)&enumerator)))
        ListObjects(enumerator, &found);
    Release(enumerator);
    SysFreeString(className);
    for (index = 0; index < found.Count && namespaces->LanguageCount < LANGUAGES_AT_MOST; index++) {
        LANGUAGE_NAMESPACE *entry = &namespaces->InLanguage[namespaces->LanguageCount];
        BSTR name = PropertyText(found.Object[index], L"Name");
        WBEM_OBJECT *rawBase = NULL;
        path[0] = 0;
        if (name != NULL && BeginsWith(name, L"ms_") && Append(path, kNamespace) && Append(path, L"\\") && Append(path, name) &&
            EXWMI_SUCCEEDED(Connect(path, &entry->Services))) {
            entry->Language = NumberOf(name + 3, 16);
            if (EXWMI_SUCCEEDED(GetObjectAt(entry->Services, kRawBase, &rawBase))) namespaces->LanguageCount++;
            else Release(entry->Services);
            Release(rawBase);
        }
        SysFreeString(name);
    }
    FreeObjects(&found);
    return S_OK_;
}

/*---------------------------------------------------------------------------
  The class the formatted classes derive from, and their provider.
---------------------------------------------------------------------------*/
/* The base class in a namespace, stored when it is missing, and as the database
   has it: only from such an object can others be derived. */
static HRESULT GetFormattedBase(WBEM_SERVICES *services, BOOL isOfALanguage, WBEM_OBJECT **base)
{
    WBEM_OBJECT *ancestor = NULL, *made = NULL;
    QUALIFIER_SET *qualifiers = NULL;
    HRESULT result = GetObjectAt(services, kAncestor, &ancestor);
    *base = NULL;
    if (EXWMI_SUCCEEDED(result)) result = ancestor->Methods->SpawnDerivedClass(ancestor, 0, &made);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyText(made, L"__CLASS", kFormattedBase);
    if (EXWMI_SUCCEEDED(result)) result = made->Methods->GetQualifierSet(made, (PVOID *)&qualifiers);
    if (EXWMI_SUCCEEDED(result) && isOfALanguage) result = PutTrue(qualifiers, L"amendment", OF_THE_CLASS);
    if (EXWMI_SUCCEEDED(result) && !isOfALanguage) result = PutTrue(qualifiers, L"abstract", OF_THE_CLASS);
    if (EXWMI_SUCCEEDED(result) && !isOfALanguage) result = PutNumber(qualifiers, L"Locale", ENGLISH_US, OF_THE_CLASS);
    /* Its classes would go with it: it is not deleted when it is another one. */
    if (EXWMI_SUCCEEDED(result) && EXWMI_FAILED(GetObjectAt(services, kFormattedBase, base))) {
        result = services->Methods->PutClass(services, made, 0, NULL, NULL);
        if (EXWMI_SUCCEEDED(result)) result = GetObjectAt(services, kFormattedBase, base);
    }
    Release(qualifiers);
    Release(made);
    Release(ancestor);
    return result;
}

static HRESULT NewInstanceOf(WBEM_SERVICES *services, LPCWSTR className, WBEM_OBJECT **instance)
{
    WBEM_OBJECT *definition;
    HRESULT result = GetObjectAt(services, className, &definition);
    *instance = NULL;
    if (EXWMI_FAILED(result)) return result;
    result = definition->Methods->SpawnInstance(definition, 0, instance);
    Release(definition);
    return result;
}

static HRESULT StoreProvider(WBEM_SERVICES *services)
{
    WBEM_OBJECT *provider = NULL, *registration = NULL;
    HRESULT result = NewInstanceOf(services, L"__Win32Provider", &provider);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyText(provider, L"Name", kProviderName);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyText(provider, L"CLSID", kCookerClass);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyText(provider, L"ClientLoadableCLSID", kCookerClass);
    if (EXWMI_SUCCEEDED(result)) result = StoreInstance(services, kProviderPath, provider);
    if (EXWMI_SUCCEEDED(result)) result = NewInstanceOf(services, L"__InstanceProviderRegistration", &registration);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyText(registration, L"Provider", kProviderFullPath);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyTrue(registration, L"SupportsGet");
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyTrue(registration, L"SupportsEnumeration");
    if (EXWMI_SUCCEEDED(result)) result = StoreInstance(services, kRegistrationPath, registration);
    Release(registration);
    Release(provider);
    return result;
}

/*---------------------------------------------------------------------------
  A formatted class.
---------------------------------------------------------------------------*/
/* The name with "FormattedData" for "RawData"; NULL: it is no raw class's. */
static BSTR FormattedNameOf(LPCWSTR rawName)
{
    WCHAR name[PATH_CHARACTERS];
    if (!BeginsWith(rawName, kRawBase)) return NULL;
    name[0] = 0;
    return Append(name, kFormattedBase) && Append(name, rawName + lstrlenW(kRawBase)) ? SysAllocString(name) : NULL;
}

static HRESULT PutClassQualifiers(WBEM_OBJECT *made, QUALIFIER_SET *ofRaw, LPCWSTR rawName)
{
    QUALIFIER_SET *qualifiers = NULL;
    BSTR service = ReadText(ofRaw, L"registrykey");
    DWORD nameNumber, helpNumber;
    HRESULT result = made->Methods->GetQualifierSet(made, (PVOID *)&qualifiers);
    if (service == NULL || !ReadNumber(ofRaw, L"perfindex", &nameNumber) || !ReadNumber(ofRaw, L"helpindex", &helpNumber))
        result = WBEM_E_INVALID_CLASS_;
    if (EXWMI_SUCCEEDED(result)) result = PutTrue(qualifiers, L"dynamic", OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutText(qualifiers, L"provider", kProviderName, OF_THE_CLASS);
    if (EXWMI_SUCCEEDED(result)) result = PutNumber(qualifiers, L"locale", ENGLISH_US, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutText(qualifiers, L"registrykey", service, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutTrue(qualifiers, L"Cooked", OF_THE_CLASS);
    if (EXWMI_SUCCEEDED(result)) result = PutNumber(qualifiers, L"AutoCook", 1, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutTrue(qualifiers, L"genericperfctr", OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutTrue(qualifiers, L"hiperf", OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutText(qualifiers, L"AutoCook_RawClass", rawName, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutNumber(qualifiers, L"perfindex", nameNumber, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutNumber(qualifiers, L"helpindex", helpNumber, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result) && HasQualifier(ofRaw, L"singleton")) result = PutTrue(qualifiers, L"singleton", OF_THE_CLASS);
    SysFreeString(service);
    Release(qualifiers);
    return result;
}

/* Whether this is what divides another property, "<name>_Base". */
static BOOL IsBase(LPCWSTR name)
{
    DWORD length = lstrlenW(name);
    return length > 5 && lstrcmpiW(name + length - 5, L"_Base") == 0;
}

/* "<name>_Base" when the raw class has it, in `baseName`. */
static BOOL HasBase(WBEM_OBJECT *raw, LPCWSTR name, WCHAR *baseName)
{
    baseName[0] = 0;
    return Append(baseName, name) && Append(baseName, L"_Base") &&
           EXWMI_SUCCEEDED(raw->Methods->Get(raw, baseName, 0, NULL, NULL, NULL));
}

/* A property for a counter of the raw class. What is no counter gets none: S_FALSE. */
static HRESULT PutFormattedProperty(WBEM_OBJECT *made, WBEM_OBJECT *raw, LPCWSTR name, LONG type)
{
    WCHAR baseName[PATH_CHARACTERS];
    QUALIFIER_SET *ofRaw = NULL, *qualifiers = NULL;
    DWORD counterType, nameNumber, helpNumber;
    LPCWSTR cookingType, time, frequency;
    HRESULT result = raw->Methods->GetPropertyQualifierSet(raw, name, (PVOID *)&ofRaw);

    if (EXWMI_FAILED(result) || !ReadNumber(ofRaw, L"countertype", &counterType) || !ReadNumber(ofRaw, L"perfindex", &nameNumber) ||
        !ReadNumber(ofRaw, L"helpindex", &helpNumber) || (cookingType = NameOfCounterType(counterType)) == NULL || IsBase(name)) {
        Release(ofRaw);
        return S_FALSE_;
    }
    TimesOfCounterType(counterType, &time, &frequency);
    result = made->Methods->Put(made, name, 0, NULL, type);
    if (EXWMI_SUCCEEDED(result)) result = made->Methods->GetPropertyQualifierSet(made, name, (PVOID *)&qualifiers);
    if (EXWMI_SUCCEEDED(result)) result = PutText(qualifiers, L"CookingType", cookingType, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutText(qualifiers, L"Counter", name, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutText(qualifiers, L"PerfTimeStamp", time, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutText(qualifiers, L"PerfTimeFreq", frequency, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutNumber(qualifiers, L"perfindex", nameNumber, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutNumber(qualifiers, L"helpindex", helpNumber, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result) && HasBase(raw, name, baseName)) result = PutText(qualifiers, L"Base", baseName, OF_ITS_INSTANCES);
    Release(qualifiers);
    Release(ofRaw);
    return result;
}

/* A class with several instances tells them apart by their names. */
static HRESULT PutKey(WBEM_OBJECT *made)
{
    QUALIFIER_SET *qualifiers = NULL;
    HRESULT result = made->Methods->Put(made, L"Name", 0, NULL, CIM_STRING_);
    if (EXWMI_SUCCEEDED(result)) result = made->Methods->GetPropertyQualifierSet(made, L"Name", (PVOID *)&qualifiers);
    if (EXWMI_SUCCEEDED(result)) result = PutTrue(qualifiers, L"key", OF_THE_CLASS);
    Release(qualifiers);
    return result;
}

/* The formatted class of a raw one. */
static HRESULT MakeFormatted(WBEM_OBJECT *base, WBEM_OBJECT *raw, LPCWSTR rawName, LPCWSTR formattedName, WBEM_OBJECT **formatted)
{
    WBEM_OBJECT *made = NULL;
    QUALIFIER_SET *ofRaw = NULL;
    BSTR name;
    LONG type;
    HRESULT result = raw->Methods->GetQualifierSet(raw, (PVOID *)&ofRaw);

    *formatted = NULL;
    if (EXWMI_SUCCEEDED(result)) result = base->Methods->SpawnDerivedClass(base, 0, &made);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyText(made, L"__CLASS", formattedName);
    if (EXWMI_SUCCEEDED(result)) result = PutClassQualifiers(made, ofRaw, rawName);
    if (EXWMI_SUCCEEDED(result) && !HasQualifier(ofRaw, L"singleton")) result = PutKey(made);
    if (EXWMI_SUCCEEDED(result)) result = raw->Methods->BeginEnumeration(raw, WBEM_FLAG_LOCAL_ONLY_);
    while (EXWMI_SUCCEEDED(result) && raw->Methods->Next(raw, 0, &name, NULL, &type, NULL) == S_OK_) {
        result = PutFormattedProperty(made, raw, name, type);
        SysFreeString(name);
    }
    raw->Methods->EndEnumeration(raw);
    Release(ofRaw);
    if (EXWMI_FAILED(result)) Release(made);
    else *formatted = made;
    return EXWMI_FAILED(result) ? result : S_OK_;
}

/*---------------------------------------------------------------------------
  Its part in a language.
---------------------------------------------------------------------------*/
/* The name and the explanation of what has these numbers; in English where the
   language has no text. */
static HRESULT PutTextsFor(QUALIFIER_SET *qualifiers, QUALIFIER_SET *numbers, const COUNTER_TEXTS *texts, const COUNTER_TEXTS *english)
{
    DWORD number;
    LPCWSTR text;
    HRESULT result = S_OK_;
    if (ReadNumber(numbers, L"perfindex", &number)) {
        text = TextFor(&texts->Names, number);
        if (text == NULL) text = TextFor(&english->Names, number);
        if (text != NULL) result = PutText(qualifiers, L"DisplayName", text, LOCALIZED);
    }
    if (EXWMI_SUCCEEDED(result) && ReadNumber(numbers, L"helpindex", &number)) {
        text = TextFor(&texts->Explanations, number);
        if (text == NULL) text = TextFor(&english->Explanations, number);
        if (text != NULL) result = PutText(qualifiers, L"Description", text, LOCALIZED);
    }
    return result;
}

static HRESULT MakeLocalized(WBEM_OBJECT *base, DWORD language, WBEM_OBJECT *formatted, LPCWSTR formattedName, const COUNTER_TEXTS *texts,
                             const COUNTER_TEXTS *english, WBEM_OBJECT **localized)
{
    WBEM_OBJECT *made = NULL;
    QUALIFIER_SET *qualifiers = NULL, *numbers = NULL;
    BSTR name;
    LONG type;
    HRESULT result = formatted->Methods->GetQualifierSet(formatted, (PVOID *)&numbers);

    *localized = NULL;
    if (EXWMI_SUCCEEDED(result)) result = base->Methods->SpawnDerivedClass(base, 0, &made);
    if (EXWMI_SUCCEEDED(result)) result = PutPropertyText(made, L"__CLASS", formattedName);
    if (EXWMI_SUCCEEDED(result)) result = made->Methods->GetQualifierSet(made, (PVOID *)&qualifiers);
    if (EXWMI_SUCCEEDED(result)) result = PutTrue(qualifiers, L"Amendment", OF_THE_CLASS);
    if (EXWMI_SUCCEEDED(result)) result = PutNumber(qualifiers, L"locale", language, OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = PutTextsFor(qualifiers, numbers, texts, english);
    if (EXWMI_SUCCEEDED(result)) result = PutTrue(qualifiers, L"genericperfctr", OF_ITS_INSTANCES);
    if (EXWMI_SUCCEEDED(result)) result = formatted->Methods->BeginEnumeration(formatted, WBEM_FLAG_LOCAL_ONLY_);
    while (EXWMI_SUCCEEDED(result) && formatted->Methods->Next(formatted, 0, &name, NULL, &type, NULL) == S_OK_) {
        QUALIFIER_SET *ofProperty = NULL, *numbersOfProperty = NULL;
        result = made->Methods->Put(made, name, 0, NULL, type);
        if (EXWMI_SUCCEEDED(result)) result = made->Methods->GetPropertyQualifierSet(made, name, (PVOID *)&ofProperty);
        if (EXWMI_SUCCEEDED(result))
            result = formatted->Methods->GetPropertyQualifierSet(formatted, name, (PVOID *)&numbersOfProperty);
        if (EXWMI_SUCCEEDED(result)) result = PutTextsFor(ofProperty, numbersOfProperty, texts, english);
        Release(numbersOfProperty);
        Release(ofProperty);
        SysFreeString(name);
    }
    formatted->Methods->EndEnumeration(formatted);
    Release(qualifiers);
    Release(numbers);
    if (EXWMI_FAILED(result)) Release(made);
    else *localized = made;
    return EXWMI_FAILED(result) ? result : S_OK_;
}

/*---------------------------------------------------------------------------
  All of them.
---------------------------------------------------------------------------*/
/* The class in every language. */
static HRESULT StoreInLanguages(NAMESPACES *namespaces, OBJECT_LIST *formatted)
{
    COUNTER_TEXTS english, texts;
    DWORD index, language;
    HRESULT result = S_OK_, one;

    if (namespaces->LanguageCount == 0) return S_OK_;
    LoadCounterTexts(ENGLISH_US, &english);
    for (language = 0; language < namespaces->LanguageCount; language++) {
        LANGUAGE_NAMESPACE *entry = &namespaces->InLanguage[language];
        WBEM_OBJECT *base;
        one = GetFormattedBase(entry->Services, TRUE, &base);
        if (EXWMI_FAILED(one)) {
            result = one;
            continue;
        }
        LoadCounterTexts(entry->Language, &texts);
        for (index = 0; index < formatted->Count; index++) {
            WBEM_OBJECT *localized;
            BSTR name = PropertyText(formatted->Object[index], L"__CLASS");
            one = name == NULL ? WBEM_E_OUT_OF_MEMORY_
                               : MakeLocalized(base, entry->Language, formatted->Object[index], name, &texts, &english, &localized);
            if (EXWMI_SUCCEEDED(one)) {
                one = StoreClass(entry->Services, name, localized);
                Release(localized);
            }
            if (EXWMI_FAILED(one)) result = one;
            SysFreeString(name);
        }
        FreeCounterTexts(&texts);
        Release(base);
    }
    FreeCounterTexts(&english);
    return result;
}

/* A formatted class without its raw one: the counters have been removed. */
static HRESULT DeleteOrphans(NAMESPACES *namespaces, const OBJECT_LIST *formatted)
{
    OBJECT_LIST present;
    DWORD index, other, language;
    HRESULT result = ListClasses(namespaces->Services, kFormattedBase, &present), one;
    if (EXWMI_FAILED(result)) return result;
    for (index = 0; index < present.Count; index++) {
        QUALIFIER_SET *qualifiers = NULL;
        BSTR name = PropertyText(present.Object[index], L"__CLASS"), provider = NULL;
        BOOL isOurs, isWanted = FALSE;
        if (EXWMI_SUCCEEDED(present.Object[index]->Methods->GetQualifierSet(present.Object[index], (PVOID *)&qualifiers)))
            provider = ReadText(qualifiers, L"provider");
        isOurs = name != NULL && provider != NULL && lstrcmpiW(provider, kProviderName) == 0 && HasQualifier(qualifiers, L"genericperfctr");
        for (other = 0; isOurs && !isWanted && other < formatted->Count; other++) {
            BSTR wanted = PropertyText(formatted->Object[other], L"__CLASS");
            isWanted = wanted != NULL && lstrcmpiW(wanted, name) == 0;
            SysFreeString(wanted);
        }
        if (isOurs && !isWanted) {
            for (language = 0; language < namespaces->LanguageCount; language++)
                DeleteClassNamed(namespaces->InLanguage[language].Services, name);
            one = DeleteClassNamed(namespaces->Services, name);
            if (EXWMI_FAILED(one)) result = one;
        }
        SysFreeString(provider);
        SysFreeString(name);
        Release(qualifiers);
    }
    FreeObjects(&present);
    return result;
}

HRESULT WINAPI ExMakeFormattedClasses(void)
{
    NAMESPACES namespaces;
    OBJECT_LIST raw, formatted;
    WBEM_OBJECT *base = NULL;
    DWORD index;
    HRESULT result, one;

    Clear(&formatted, sizeof(formatted));
    Clear(&raw, sizeof(raw));
    result = OpenNamespaces(&namespaces);
    if (EXWMI_SUCCEEDED(result)) result = ListClasses(namespaces.Services, kRawBase, &raw);
    if (EXWMI_SUCCEEDED(result)) result = GetFormattedBase(namespaces.Services, FALSE, &base);
    if (EXWMI_SUCCEEDED(result)) result = StoreProvider(namespaces.Services);
    if (EXWMI_SUCCEEDED(result)) {
        for (index = 0; index < raw.Count; index++) {
            BSTR rawName = PropertyText(raw.Object[index], L"__CLASS"), name = rawName != NULL ? FormattedNameOf(rawName) : NULL;
            WBEM_OBJECT *made = NULL;
            QUALIFIER_SET *ofRaw = NULL;
            /* those the synchronizer has made; others have a provider of their own */
            if (name != NULL && EXWMI_SUCCEEDED(raw.Object[index]->Methods->GetQualifierSet(raw.Object[index], (PVOID *)&ofRaw)) &&
                HasQualifier(ofRaw, L"genericperfctr")) {
                one = MakeFormatted(base, raw.Object[index], rawName, name, &made);
                if (EXWMI_SUCCEEDED(one)) one = StoreClass(namespaces.Services, name, made);
                if (EXWMI_SUCCEEDED(one)) one = AddObject(&formatted, made);
                if (EXWMI_FAILED(one)) Release(made);
                if (EXWMI_FAILED(one)) result = one;            /* the others are made nevertheless */
            }
            Release(ofRaw);
            SysFreeString(name);
            SysFreeString(rawName);
        }
        one = StoreInLanguages(&namespaces, &formatted);
        if (EXWMI_FAILED(one)) result = one;
        /* what could not be made is no orphan */
        if (EXWMI_SUCCEEDED(result)) result = DeleteOrphans(&namespaces, &formatted);
    }
    FreeObjects(&formatted);
    FreeObjects(&raw);
    Release(base);
    CloseNamespaces(&namespaces);
    return result;
}

/* Setup has switched the counters of the logical disks on (Section 10q of
   modules/exsetupgui/exwrapsetup.c): Windows 2000's synchronizer made a class for
   them and never deletes one. */
static const WCHAR kLogicalDiskClass[] = L"Win32_PerfRawData_PerfDisk_LogicalDisk";

static BOOL HasSetupAddedLogicalDisks(void)
{
    DWORD added = 0, type = 0, bytes = sizeof(added);
    HKEY record;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\ExWrapper", 0, KEY_QUERY_VALUE_, &record) != 0) return FALSE;
    if (RegQueryValueExW(record, L"VolumeCounters", NULL, &type, (BYTE *)&added, &bytes) != 0 || type != REG_DWORD_) added = 0;
    RegCloseKey(record);
    return added != 0;
}

/* The database as it was: no formatted class in any namespace, no provider, no
   counters of logical disks. */
static HRESULT DeleteFormattedIn(WBEM_SERVICES *services)
{
    OBJECT_LIST present;
    DWORD index;
    HRESULT result = S_OK_, one;
    if (EXWMI_FAILED(ListClasses(services, kFormattedBase, &present))) return S_OK_;        /* there are none */
    for (index = 0; index < present.Count; index++) {
        BSTR name = PropertyText(present.Object[index], L"__CLASS");
        one = name != NULL ? DeleteClassNamed(services, name) : WBEM_E_OUT_OF_MEMORY_;
        if (EXWMI_FAILED(one)) result = one;
        SysFreeString(name);
    }
    FreeObjects(&present);
    one = DeleteClassNamed(services, kFormattedBase);
    return EXWMI_FAILED(one) ? one : result;
}

HRESULT RemoveFormattedClasses(void)
{
    NAMESPACES namespaces;
    DWORD language;
    BOOL logicalDisks = HasSetupAddedLogicalDisks();
    HRESULT result = OpenNamespaces(&namespaces), one;
    if (EXWMI_SUCCEEDED(result)) {
        for (language = 0; language < namespaces.LanguageCount; language++) {
            one = DeleteFormattedIn(namespaces.InLanguage[language].Services);
            if (EXWMI_FAILED(one)) result = one;
            if (logicalDisks) DeleteClassNamed(namespaces.InLanguage[language].Services, kLogicalDiskClass);
        }
        one = DeleteFormattedIn(namespaces.Services);
        if (EXWMI_FAILED(one)) result = one;
        if (logicalDisks) DeleteClassNamed(namespaces.Services, kLogicalDiskClass);
        one = DeleteInstanceAt(namespaces.Services, kRegistrationPath);
        if (EXWMI_FAILED(one)) result = one;
        one = DeleteInstanceAt(namespaces.Services, kProviderPath);
        if (EXWMI_FAILED(one)) result = one;
    }
    CloseNamespaces(&namespaces);
    return result;
}
