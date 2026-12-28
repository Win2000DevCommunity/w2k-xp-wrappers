/*===========================================================================
  exwbem_text.c -- Windows XP's WMI objects as text: CLSID_WbemObjectTextSrc.

  WHY
  ---
  On Windows XP a program can have any WMI object as an XML text
  (IWbemObjectTextSrc::GetText); a script says object.GetText_(2), and wmic.exe
  makes its tables, lists and HTML pages out of it. Windows 2000's WMI has the
  object's MOF text only.

  WHAT WINDOWS XP DOES (fastprox.dll 5.1.2600.5512, read with its symbols)
  ----------------------------------------------------------------------
  The class CWmiObjectTextSrc knows no format itself. A format is a number,
      1  the CIM's own document type for XML, version 2.0
      2  the same with WMI's additions
  and has a "text source" DLL, named in the registry:
      HKLM\SOFTWARE\Microsoft\WBEM\TextSource\<number>    TextSourceDLL
  which is loaded with the first request for it and stays as long as the object
  does. It exports
      OpenWbemTextSource, CloseWbemTextSource     when it comes and when it goes
      WbemObjectToText, TextToWbemObject          the two directions
  Windows XP has wmi2xml.dll for both formats. (It makes texts of objects; the
  other direction it answers with WBEM_E_METHOD_NOT_IMPLEMENTED.)
  A format nobody has entered is WBEM_E_NOT_FOUND, one whose DLL does not
  load or lacks a function WBEM_E_FAILED, and flags are not allowed.

  HOW IT IS DONE HERE
  -------------------
  The same class. Windows XP's wmi2xml.dll runs on Windows 2000 as it is; it comes
  with the package's Windows XP files and enters itself in the registry (Section
  10p of modules/exsetupgui/exwrapsetup.c). Without it a request is answered
  as on a Windows XP without text sources.

  wmi2xml.dll opens only where it finds one more class of Windows XP's fastprox.dll,
  the maker of WMI's objects for WMI's own parts (CLSID__WmiObjectFactory). It is
  here, too: an empty class object is what Windows 2000's fastprox.dll makes under
  CLSID_WbemUninitializedClassObject. (Windows XP's makes instances without a
  class besides; what can be done with one needs an interface that Windows 2000's
  objects do not have, _IWmiObject.)
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI DeleteCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR fileName, HANDLE file, DWORD flags);
__declspec(dllimport) BOOL    WINAPI FreeLibrary(HMODULE module);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);

#define CLSCTX_INPROC_SERVER_           0x1u
#define LOAD_WITH_ALTERED_SEARCH_PATH_  0x00000008UL
#define WBEM_E_FAILED_                  ((HRESULT)0x80041001L)

/* {8D1C559D-84F0-4BB3-A7D5-56A7435A9BA6}, Windows XP's, and the interface's. */
const EXWMI_GUID kClsidObjectText =       { 0x8D1C559D, 0x84F0, 0x4BB3, { 0xA7, 0xD5, 0x56, 0xA7, 0x43, 0x5A, 0x9B, 0xA6 } };
static const EXWMI_GUID kIidObjectText =  { 0xBFBF883A, 0xCAD7, 0x11D3, { 0xA1, 0x1B, 0x00, 0x10, 0x5A, 0x1F, 0x51, 0x5A } };

typedef struct _OBJECT_TEXT OBJECT_TEXT;                                /* IWbemObjectTextSrc */
typedef struct {
    EXWMI_UNKNOWN_METHODS(OBJECT_TEXT);
    HRESULT (WINAPI *GetText)(OBJECT_TEXT *self, LONG flags, WBEM_OBJECT *object, ULONG format, PVOID context, BSTR *text);
    HRESULT (WINAPI *CreateFromText)(OBJECT_TEXT *self, LONG flags, BSTR text, ULONG format, PVOID context, WBEM_OBJECT **object);
} OBJECT_TEXT_METHODS;
struct _OBJECT_TEXT { const OBJECT_TEXT_METHODS *Methods; };

/* What a text source DLL exports. */
typedef HRESULT (WINAPI *OPEN_OR_CLOSE)(LONG flags, ULONG format);
typedef HRESULT (WINAPI *OBJECT_TO_TEXT)(LONG flags, ULONG format, PVOID context, WBEM_OBJECT *object, BSTR *text);
typedef HRESULT (WINAPI *TEXT_TO_OBJECT)(LONG flags, ULONG format, PVOID context, BSTR text, WBEM_OBJECT **object);

typedef struct _TEXT_SOURCE {
    struct _TEXT_SOURCE *Next;
    ULONG                Format;
    HMODULE              Module;
    OPEN_OR_CLOSE        Open, Close;
    OBJECT_TO_TEXT       ObjectToText;
    TEXT_TO_OBJECT       TextToObject;
} TEXT_SOURCE;

typedef struct {
    OBJECT_TEXT   Interface;
    LONG volatile References;
    ULONG_PTR     Lock[8];                      /* CRITICAL_SECTION is 24 bytes */
    TEXT_SOURCE  *Sources;                      /* those asked for so far; they stay */
} OBJECT_TEXT_MAKER;

/*---------------------------------------------------------------------------
  The text sources.
---------------------------------------------------------------------------*/
/* The DLL entered for a format. */
static BOOL ReadSourcePath(ULONG format, LPWSTR path)
{
    static const WCHAR kSourcesKey[] = L"SOFTWARE\\Microsoft\\WBEM\\TextSource\\";
    WCHAR keyName[sizeof(kSourcesKey) / sizeof(WCHAR) + 10], digits[10];
    DWORD length = 0, count = 0;
    HKEY key;
    BOOL isThere;
    while (kSourcesKey[length] != 0) { keyName[length] = kSourcesKey[length]; length++; }
    do { digits[count++] = (WCHAR)('0' + format % 10); format /= 10; } while (format != 0);
    while (count > 0) keyName[length++] = digits[--count];
    keyName[length] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    isThere = ExwbemReadString(key, L"TextSourceDLL", path);
    RegCloseKey(key);
    return isThere;
}

static HRESULT LoadSource(ULONG format, TEXT_SOURCE **loaded)
{
    WCHAR path[MAX_PATH + 1];
    TEXT_SOURCE *source;
    HRESULT result = WBEM_E_FAILED_;

    *loaded = NULL;
    if (!ReadSourcePath(format, path)) return WBEM_E_NOT_FOUND_;
    source = (TEXT_SOURCE *)ExwbemAllocate(sizeof(*source));
    if (source == NULL) return WBEM_E_OUT_OF_MEMORY_;
    source->Next = NULL;
    source->Format = format;
    source->Module = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH_);
    if (source->Module != NULL) {
        source->Open = (OPEN_OR_CLOSE)GetProcAddress(source->Module, "OpenWbemTextSource");
        source->Close = (OPEN_OR_CLOSE)GetProcAddress(source->Module, "CloseWbemTextSource");
        source->ObjectToText = (OBJECT_TO_TEXT)GetProcAddress(source->Module, "WbemObjectToText");
        source->TextToObject = (TEXT_TO_OBJECT)GetProcAddress(source->Module, "TextToWbemObject");
        if (source->Open != NULL && source->Close != NULL && source->ObjectToText != NULL && source->TextToObject != NULL)
            result = source->Open(0, format);
        if (EXWMI_FAILED(result)) FreeLibrary(source->Module);
    }
    if (EXWMI_FAILED(result)) ExwbemFree(source);
    else *loaded = source;
    return result;
}

static HRESULT FindSource(OBJECT_TEXT_MAKER *maker, ULONG format, TEXT_SOURCE **found)
{
    HRESULT result = S_OK_;
    EnterCriticalSection(maker->Lock);
    for (*found = maker->Sources; *found != NULL && (*found)->Format != format;) *found = (*found)->Next;
    if (*found == NULL) {
        result = LoadSource(format, found);
        if (EXWMI_SUCCEEDED(result)) {
            (*found)->Next = maker->Sources;
            maker->Sources = *found;
        }
    }
    LeaveCriticalSection(maker->Lock);
    return result;
}

/*---------------------------------------------------------------------------
  The object.
---------------------------------------------------------------------------*/
static HRESULT WINAPI TextQueryInterface(OBJECT_TEXT *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectText)) return E_NOINTERFACE_;
    *object = self;
    self->Methods->AddRef(self);
    return S_OK_;
}

static ULONG WINAPI TextAddRef(OBJECT_TEXT *self) { return (ULONG)InterlockedIncrement(&((OBJECT_TEXT_MAKER *)self)->References); }

static ULONG WINAPI TextRelease(OBJECT_TEXT *self)
{
    OBJECT_TEXT_MAKER *maker = (OBJECT_TEXT_MAKER *)self;
    LONG remaining = InterlockedDecrement(&maker->References);
    TEXT_SOURCE *source, *next;
    if (remaining != 0) return (ULONG)remaining;
    for (source = maker->Sources; source != NULL; source = next) {
        next = source->Next;
        source->Close(0, source->Format);
        FreeLibrary(source->Module);
        ExwbemFree(source);
    }
    DeleteCriticalSection(maker->Lock);
    ExwbemFree(maker);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

static HRESULT WINAPI TextGetText(OBJECT_TEXT *self, LONG flags, WBEM_OBJECT *object, ULONG format, PVOID context, BSTR *text)
{
    TEXT_SOURCE *source;
    HRESULT result;
    if (flags != 0) return WBEM_E_INVALID_PARAMETER_;
    result = FindSource((OBJECT_TEXT_MAKER *)self, format, &source);
    return EXWMI_FAILED(result) ? result : source->ObjectToText(0, format, context, object, text);
}

static HRESULT WINAPI TextCreateFromText(OBJECT_TEXT *self, LONG flags, BSTR text, ULONG format, PVOID context, WBEM_OBJECT **object)
{
    TEXT_SOURCE *source;
    HRESULT result;
    if (flags != 0) return WBEM_E_INVALID_PARAMETER_;
    result = FindSource((OBJECT_TEXT_MAKER *)self, format, &source);
    return EXWMI_FAILED(result) ? result : source->TextToObject(0, format, context, text, object);
}

static const OBJECT_TEXT_METHODS kObjectTextMethods = {
    TextQueryInterface, TextAddRef, TextRelease, TextGetText, TextCreateFromText
};

HRESULT ExwbemMakeObjectText(const EXWMI_GUID *interfaceId, PVOID *object)
{
    OBJECT_TEXT_MAKER *maker = (OBJECT_TEXT_MAKER *)ExwbemAllocate(sizeof(*maker));
    HRESULT result;
    if (maker == NULL) return E_OUTOFMEMORY_;
    maker->Interface.Methods = &kObjectTextMethods;
    maker->References = 1;
    maker->Sources = NULL;
    InitializeCriticalSection(maker->Lock);
    InterlockedIncrement(&g_liveObjects);
    result = TextQueryInterface(&maker->Interface, interfaceId, object);
    TextRelease(&maker->Interface);             /* the creation reference */
    return result;
}

/*---------------------------------------------------------------------------
  The maker of WMI's objects.
---------------------------------------------------------------------------*/
/* {78103FB7-AED7-4066-8BCD-30BB27B02331} and its interface; the classes it is
   asked for; and Windows 2000's class for an empty class object. */
const EXWMI_GUID kClsidObjectFactory =    { 0x78103FB7, 0xAED7, 0x4066, { 0x8B, 0xCD, 0x30, 0xBB, 0x27, 0xB0, 0x23, 0x31 } };
static const EXWMI_GUID kIidObjectFactory = { 0x855A71D0, 0xE5CD, 0x46DE, { 0x97, 0x07, 0x17, 0xF2, 0xBD, 0x1E, 0xD6, 0x94 } };
static const EXWMI_GUID kClsidWmiClass =  { 0x0859CCC9, 0x209D, 0x4110, { 0x96, 0x13, 0xDA, 0xB6, 0xEA, 0xF9, 0x09, 0x3F } };
static const EXWMI_GUID kClsidEmptyClass = { 0x695B5458, 0xD6E9, 0x4A6A, { 0x88, 0x1F, 0xB6, 0x8F, 0x95, 0x33, 0x97, 0xD8 } };
static const EXWMI_GUID kClsidUninitializedClassObject =
                                          { 0x7A0227F6, 0x7108, 0x11D1, { 0xAD, 0x90, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };

typedef struct _OBJECT_FACTORY OBJECT_FACTORY;                          /* _IWmiObjectFactory */
typedef struct {
    EXWMI_UNKNOWN_METHODS(OBJECT_FACTORY);
    HRESULT (WINAPI *Create)(OBJECT_FACTORY *self, COM_UNKNOWN *outer, ULONG flags, const EXWMI_GUID *classId,
                             const EXWMI_GUID *interfaceId, PVOID *object);
} OBJECT_FACTORY_METHODS;
struct _OBJECT_FACTORY { const OBJECT_FACTORY_METHODS *Methods; };

/* It has no state: there is one for everybody. */
static HRESULT WINAPI ObjectFactoryQueryInterface(OBJECT_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidObjectFactory)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&g_liveObjects);
    return S_OK_;
}
static ULONG WINAPI ObjectFactoryAddRef(OBJECT_FACTORY *self) { (void)self; return (ULONG)InterlockedIncrement(&g_liveObjects); }
static ULONG WINAPI ObjectFactoryRelease(OBJECT_FACTORY *self) { (void)self; return (ULONG)InterlockedDecrement(&g_liveObjects); }

static HRESULT WINAPI ObjectFactoryCreate(OBJECT_FACTORY *self, COM_UNKNOWN *outer, ULONG flags, const EXWMI_GUID *classId,
                                          const EXWMI_GUID *interfaceId, PVOID *object)
{
    (void)self; (void)flags;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(classId, &kClsidWmiClass) && !ExWmiSameGuid(classId, &kClsidEmptyClass)) return CLASS_E_CLASSNOTAVAILABLE_;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    return CoCreateInstance(&kClsidUninitializedClassObject, NULL, CLSCTX_INPROC_SERVER_, interfaceId, object);
}

static const OBJECT_FACTORY_METHODS kObjectFactoryMethods = {
    ObjectFactoryQueryInterface, ObjectFactoryAddRef, ObjectFactoryRelease, ObjectFactoryCreate
};
static OBJECT_FACTORY g_objectFactory = { &kObjectFactoryMethods };

HRESULT ExwbemMakeObjectFactory(const EXWMI_GUID *interfaceId, PVOID *object)
{
    return ObjectFactoryQueryInterface(&g_objectFactory, interfaceId, object);
}

/*---------------------------------------------------------------------------
  Registration. Windows 2000 has neither class.
---------------------------------------------------------------------------*/
static const struct { LPCWSTR Key, ServerKey, Description; } kClasses[] = {
    { L"SOFTWARE\\Classes\\CLSID\\{8D1C559D-84F0-4BB3-A7D5-56A7435A9BA6}",
      L"SOFTWARE\\Classes\\CLSID\\{8D1C559D-84F0-4BB3-A7D5-56A7435A9BA6}\\InprocServer32",
      L"Windows XP's WMI objects as text (ExWrapper)" },
    { L"SOFTWARE\\Classes\\CLSID\\{78103FB7-AED7-4066-8BCD-30BB27B02331}",
      L"SOFTWARE\\Classes\\CLSID\\{78103FB7-AED7-4066-8BCD-30BB27B02331}\\InprocServer32",
      L"Windows XP's maker of WMI objects (ExWrapper)" },
};
#define CLASS_COUNT (sizeof(kClasses) / sizeof(kClasses[0]))

BOOL ExwbemRegisterObjectText(LPCWSTR modulePath)
{
    DWORD index;
    for (index = 0; index < CLASS_COUNT; index++)
        if (!ExwbemWriteStringIn(kClasses[index].Key, NULL, kClasses[index].Description) ||
            !ExwbemWriteStringIn(kClasses[index].ServerKey, NULL, modulePath) ||
            !ExwbemWriteStringIn(kClasses[index].ServerKey, L"ThreadingModel", L"Both")) return FALSE;
    return TRUE;
}

void ExwbemUnregisterObjectText(void)
{
    DWORD index;
    for (index = 0; index < CLASS_COUNT; index++) {
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kClasses[index].ServerKey);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE_, kClasses[index].Key);
    }
}
