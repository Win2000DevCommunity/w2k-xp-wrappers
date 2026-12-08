/*===========================================================================
  exwmiutils_path.c -- CLSID_WbemDefPath: Windows XP's WMI object path
  parser (IWbemPath, IWbemPathKeyList) for Windows 2000.

  An object path such as

      \\SERVER\root\cimv2:Win32_Service.Name="Spooler"

  is held as a server name and an ordered list of parts ("components"): the
  namespace parts (root, cimv2) followed by the scope parts, each a class
  name with its keys (Win32_Service with Name="Spooler"). The last scope is
  the class the path names. The key list of a scope part is the part itself:
  IWbemPath::GetKeyList and GetScope hand out the part object, which
  implements IWbemPathKeyList. A namespace part has no class name and one
  unnamed string key holding the namespace name.

  The path and its parts share one reference-counted critical section, so
  every method of either interface runs under the same lock, and a key list
  kept after its scope was removed from the path still has a lock to use.

  Behaviour, return codes and text forms follow Windows XP SP3 wmiutils.dll
  5.1.2600.5512 exactly, including its quirks, which XP-era programs were
  written against; each quirk is pointed out where it is kept. Where XP would
  crash on a NULL argument this implementation returns
  WBEM_E_INVALID_PARAMETER (or FALSE) instead.
===========================================================================*/
#include "exwmiutils_private.h"

/*---------------------------------------------------------------------------
  The interfaces (wmiutils.idl, vtable order).
---------------------------------------------------------------------------*/
typedef struct _WU_PATH      WU_PATH;
typedef struct _WU_COMPONENT WU_COMPONENT;

typedef struct _WU_KEY_LIST_VTBL {
    HRESULT (WINAPI *QueryInterface)(WU_COMPONENT *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(WU_COMPONENT *self);
    ULONG   (WINAPI *Release)(WU_COMPONENT *self);
    HRESULT (WINAPI *GetCount)(WU_COMPONENT *self, ULONG *count);
    HRESULT (WINAPI *SetKey)(WU_COMPONENT *self, LPCWSTR name, ULONG flags, ULONG cimType, const void *value);
    HRESULT (WINAPI *SetKey2)(WU_COMPONENT *self, LPCWSTR name, ULONG flags, ULONG cimType, WU_VARIANT *value);
    HRESULT (WINAPI *GetKey)(WU_COMPONENT *self, ULONG index, ULONG flags, ULONG *nameChars, LPWSTR name,
                             ULONG *valueBytes, void *value, ULONG *cimType);
    HRESULT (WINAPI *GetKey2)(WU_COMPONENT *self, ULONG index, ULONG flags, ULONG *nameChars, LPWSTR name,
                              WU_VARIANT *value, ULONG *cimType);
    HRESULT (WINAPI *RemoveKey)(WU_COMPONENT *self, LPCWSTR name, ULONG flags);
    HRESULT (WINAPI *RemoveAllKeys)(WU_COMPONENT *self, ULONG flags);
    HRESULT (WINAPI *MakeSingleton)(WU_COMPONENT *self, BYTE set);
    HRESULT (WINAPI *GetInfo)(WU_COMPONENT *self, ULONG requested, ULONGLONG *response);
    HRESULT (WINAPI *GetText)(WU_COMPONENT *self, LONG flags, ULONG *chars, LPWSTR text);
} WU_KEY_LIST_VTBL;

typedef struct _WU_PATH_VTBL {
    HRESULT (WINAPI *QueryInterface)(WU_PATH *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(WU_PATH *self);
    ULONG   (WINAPI *Release)(WU_PATH *self);
    HRESULT (WINAPI *SetText)(WU_PATH *self, ULONG mode, LPCWSTR path);
    HRESULT (WINAPI *GetText)(WU_PATH *self, LONG flags, ULONG *chars, LPWSTR text);
    HRESULT (WINAPI *GetInfo)(WU_PATH *self, ULONG requested, ULONGLONG *response);
    HRESULT (WINAPI *SetServer)(WU_PATH *self, LPCWSTR name);
    HRESULT (WINAPI *GetServer)(WU_PATH *self, ULONG *chars, LPWSTR name);
    HRESULT (WINAPI *GetNamespaceCount)(WU_PATH *self, ULONG *count);
    HRESULT (WINAPI *SetNamespaceAt)(WU_PATH *self, ULONG index, LPCWSTR name);
    HRESULT (WINAPI *GetNamespaceAt)(WU_PATH *self, ULONG index, ULONG *chars, LPWSTR name);
    HRESULT (WINAPI *RemoveNamespaceAt)(WU_PATH *self, ULONG index);
    HRESULT (WINAPI *RemoveAllNamespaces)(WU_PATH *self);
    HRESULT (WINAPI *GetScopeCount)(WU_PATH *self, ULONG *count);
    HRESULT (WINAPI *SetScope)(WU_PATH *self, ULONG index, LPWSTR className);
    HRESULT (WINAPI *SetScopeFromText)(WU_PATH *self, ULONG index, LPWSTR text);
    HRESULT (WINAPI *GetScope)(WU_PATH *self, ULONG index, ULONG *classChars, LPWSTR className,
                               WU_COMPONENT **keyList);
    HRESULT (WINAPI *GetScopeAsText)(WU_PATH *self, ULONG index, ULONG *chars, LPWSTR text);
    HRESULT (WINAPI *RemoveScope)(WU_PATH *self, ULONG index);
    HRESULT (WINAPI *RemoveAllScopes)(WU_PATH *self);
    HRESULT (WINAPI *SetClassName)(WU_PATH *self, LPCWSTR name);
    HRESULT (WINAPI *GetClassName)(WU_PATH *self, ULONG *chars, LPWSTR name);
    HRESULT (WINAPI *GetKeyList)(WU_PATH *self, WU_COMPONENT **keyList);
    HRESULT (WINAPI *CreateClassPart)(WU_PATH *self, LONG flags, LPCWSTR name);
    HRESULT (WINAPI *DeleteClassPart)(WU_PATH *self, LONG flags);
    BOOL    (WINAPI *IsRelative)(WU_PATH *self, LPWSTR machine, LPWSTR nameSpace);
    BOOL    (WINAPI *IsRelativeOrChild)(WU_PATH *self, LPWSTR machine, LPWSTR nameSpace, LONG flags);
    BOOL    (WINAPI *IsLocal)(WU_PATH *self, LPCWSTR machine);
    BOOL    (WINAPI *IsSameClassName)(WU_PATH *self, LPCWSTR className);
} WU_PATH_VTBL;

/* IWbemPath::SetText modes (WBEM_PATH_CREATE_FLAG). */
#define WBEMPATH_CREATE_ACCEPT_RELATIVE     0x1
#define WBEMPATH_CREATE_ACCEPT_ABSOLUTE     0x2
#define WBEMPATH_CREATE_ACCEPT_ALL          0x4
#define WBEMPATH_TREAT_SINGLE_IDENT_AS_NS   0x8

/* IWbemPath::GetText flags (tag_WBEM_GET_TEXT_FLAGS). */
#define WBEMPATH_GET_RELATIVE_ONLY             0x2
#define WBEMPATH_GET_SERVER_TOO                0x4
#define WBEMPATH_GET_SERVER_AND_NAMESPACE_ONLY 0x8
#define WBEMPATH_GET_NAMESPACE_ONLY            0x10
#define WBEMPATH_GET_ORIGINAL                  0x20

/* IWbemPathKeyList::GetText / GetKey flags. */
#define WBEMPATH_TEXT    0x1
#define WBEMPATH_QUOTEDTEXT 0x2

/* GetInfo bits (tag_WBEM_PATH_STATUS_FLAG). */
#define WBEMPATH_INFO_ANON_LOCAL_MACHINE    0x1
#define WBEMPATH_INFO_HAS_MACHINE_NAME      0x2
#define WBEMPATH_INFO_IS_CLASS_REF          0x4
#define WBEMPATH_INFO_IS_INST_REF           0x8
#define WBEMPATH_INFO_HAS_SUBSCOPES         0x10
#define WBEMPATH_INFO_IS_COMPOUND           0x20
#define WBEMPATH_INFO_HAS_V2_REF_PATHS      0x40
#define WBEMPATH_INFO_HAS_IMPLIED_KEY       0x80
#define WBEMPATH_INFO_CONTAINS_SINGLETON    0x100
#define WBEMPATH_INFO_V1_COMPLIANT          0x200
#define WBEMPATH_INFO_V2_COMPLIANT          0x400
#define WBEMPATH_INFO_CIM_COMPLIANT         0x800
#define WBEMPATH_INFO_IS_SINGLETON          0x1000
#define WBEMPATH_INFO_IS_PARENT             0x2000
#define WBEMPATH_INFO_SERVER_NAMESPACE_ONLY 0x4000
#define WBEMPATH_INFO_PATH_HAD_SERVER       0x20000

/*---------------------------------------------------------------------------
  Objects.
---------------------------------------------------------------------------*/
typedef struct _WU_KEY {
    WCHAR *name;              /* NULL for an unnamed ("implied") key        */
    ULONG  cimType;
    ULONG  valueBytes;
    BYTE  *value;             /* valueBytes bytes; strings include the NUL */
} WU_KEY;

struct _WU_COMPONENT {        /* a namespace or scope part; IWbemPathKeyList */
    const WU_KEY_LIST_VTBL *lpVtbl;
    BSTR                    className;    /* NULL for a namespace part   */
    WU_POINTER_ARRAY        keys;         /* WU_KEY*                     */
    BOOL                    isSingleton;  /* Class=@                     */
    LONG volatile           referenceCount;
    WU_SHARED_LOCK         *lock;         /* the owning path's lock      */
    WU_UNKNOWN             *freeThreadedMarshaler;
};

/* SetText's verdict on the text it was given (XP keeps it for GetInfo). */
#define WU_PATH_STATUS_BAD_TEXT 1
#define WU_PATH_STATUS_OK       3
#define WU_PATH_STATUS_NO_LOCK  4             /* creation failed: no object */

struct _WU_PATH {
    const WU_PATH_VTBL *lpVtbl;
    LONG volatile       referenceCount;
    WCHAR              *server;               /* NULL: no server          */
    BOOL                serverSetByDefault;   /* "." given to a relative path */
    WU_POINTER_ARRAY    components;           /* namespaces, then scopes  */
    ULONG               status;
    BOOL                isParentPath;         /* the path text was ".."   */
    WCHAR              *originalText;         /* as given to SetText      */
    WU_SHARED_LOCK     *lock;
    WU_UNKNOWN         *freeThreadedMarshaler;
};

static const WCHAR kDot[]          = { '.', 0 };
static const WCHAR kParentPath[]   = { '.', '.', 0 };
static const WCHAR kEqualsAt[]     = { '=', '@', 0 };
static const WCHAR kAt[]           = { '@', 0 };
static const WCHAR kTrue[]         = { 't','r','u','e', 0 };
static const WCHAR kFalse[]        = { 'f','a','l','s','e', 0 };
static const WCHAR kTrueKeyword[]  = { 'T','R','U','E', 0 };
static const WCHAR kFalseKeyword[] = { 'F','A','L','S','E', 0 };

static const WU_KEY_LIST_VTBL g_keyListVtbl;
static const WU_PATH_VTBL     g_pathVtbl;

/*===========================================================================
  Small helpers.
===========================================================================*/

/* A text being built; any allocation failure sticks (failed = TRUE). */
typedef struct _WU_TEXT {
    WCHAR *buffer;
    ULONG  length;
    ULONG  capacity;
    BOOL   failed;
} WU_TEXT;

static void TextInit(WU_TEXT *text)
{
    text->buffer = NULL;
    text->length = 0;
    text->capacity = 0;
    text->failed = FALSE;
}

static void TextAppendN(WU_TEXT *text, const WCHAR *source, ULONG count)
{
    ULONG i;
    if (text->failed) return;
    if (text->length + count + 1 > text->capacity) {
        ULONG newCapacity = (text->length + count + 1) * 2 + 32;
        WCHAR *buffer = (WCHAR *)WuAlloc(newCapacity * sizeof(WCHAR));
        if (buffer == NULL) { text->failed = TRUE; return; }
        for (i = 0; i < text->length; i++) buffer[i] = text->buffer[i];
        WuFree(text->buffer);
        text->buffer = buffer;
        text->capacity = newCapacity;
    }
    for (i = 0; i < count; i++) text->buffer[text->length + i] = source[i];
    text->length += count;
    text->buffer[text->length] = 0;
}

static void TextAppend(WU_TEXT *text, const WCHAR *source)  { TextAppendN(text, source, WuStrLen(source)); }
static void TextAppendChar(WU_TEXT *text, WCHAR character)  { TextAppendN(text, &character, 1); }

/* The finished text (an empty string when nothing was appended), or NULL
   after an allocation failure. The caller frees it with WuFree. */
static WCHAR *TextDetach(WU_TEXT *text)
{
    WCHAR *result;
    if (text->failed) { WuFree(text->buffer); return NULL; }
    if (text->buffer == NULL) return WuStrDupN(kDot, 0);
    result = text->buffer;
    text->buffer = NULL;
    return result;
}

/* The getters' common contract: *chars receives the size needed (characters
   plus terminator); a buffer that is too small is refused with
   WBEM_E_BUFFER_TOO_SMALL; no buffer is a size query. */
static HRESULT CopyTextOut(const WCHAR *value, ULONG *chars, LPWSTR buffer)
{
    ULONG needed = WuStrLen(value) + 1, available = *chars;
    *chars = needed;
    if (buffer != NULL) {
        if (available < needed) return WBEM_E_BUFFER_TOO_SMALL;
        WuStrCopy(buffer, value);
    }
    return WU_S_OK;
}

static BOOL IsEmptyString(const WCHAR *text) { return text == NULL || text[0] == 0; }

/*===========================================================================
  Keys.
===========================================================================*/

/* The number of bytes a key value of a CIM type occupies, or 0 for a type a
   key cannot have (real numbers, objects, arrays). Strings count their
   terminator. */
static ULONG KeyBytesForType(ULONG cimType, const void *value)
{
    switch (cimType) {
    case WU_CIM_SINT8: case WU_CIM_UINT8:                         return 1;
    case WU_CIM_SINT16: case WU_CIM_UINT16: case WU_CIM_CHAR16:   return 2;
    case WU_CIM_SINT32: case WU_CIM_UINT32: case WU_CIM_BOOLEAN:  return 4;
    case WU_CIM_SINT64: case WU_CIM_UINT64:                       return 8;
    case WU_CIM_STRING: case WU_CIM_DATETIME: case WU_CIM_REFERENCE:
        return (WuStrLen((const WCHAR *)value) + 1) * sizeof(WCHAR);
    default:
        return 0;
    }
}

static BOOL IsStringCimType(ULONG cimType)
{
    return cimType == WU_CIM_STRING || cimType == WU_CIM_DATETIME || cimType == WU_CIM_REFERENCE;
}

/* Replace a key's value. The type is only recorded when the value is taken. */
static HRESULT KeySetValue(WU_KEY *key, ULONG cimType, ULONG bytes, const void *value)
{
    ULONG i;
    WuFree(key->value);
    key->value = NULL;
    key->cimType = 0;
    key->valueBytes = 0;
    if (bytes == 0 || value == NULL || KeyBytesForType(cimType, value) == 0) return WBEM_E_INVALID_PARAMETER;
    key->value = (BYTE *)WuAlloc(bytes);
    if (key->value == NULL) return WBEM_E_OUT_OF_MEMORY;
    for (i = 0; i < bytes; i++) key->value[i] = ((const BYTE *)value)[i];
    key->valueBytes = bytes;
    key->cimType = cimType;
    return WU_S_OK;
}

/* A new key (the value is set as far as it is valid, as on XP). */
static WU_KEY *KeyCreate(const WCHAR *name, ULONG cimType, ULONG bytes, const void *value)
{
    WU_KEY *key = (WU_KEY *)WuAllocZero(sizeof(*key));
    if (key == NULL) return NULL;
    if (name != NULL) {
        key->name = WuStrDup(name);
        if (key->name == NULL) { WuFree(key); return NULL; }
    }
    KeySetValue(key, cimType, bytes, value);
    return key;
}

static void KeyDestroy(WU_KEY *key)
{
    if (key == NULL) return;
    WuFree(key->name);
    WuFree(key->value);
    WuFree(key);
}

/* A key value as text (IWbemPathKeyList::GetKey with WBEMPATH_TEXT, and the
   path texts): integers in decimal, booleans as true/false, strings and
   references with \ and " escaped by a backslash; strings (not references)
   are enclosed in double quotes when quoted is set. XP has no text form for
   CIM_DATETIME and CIM_CHAR16 keys and writes an empty string for them. */
static WCHAR *KeyValueToText(const WU_KEY *key, BOOL quoted)
{
    WCHAR digits[24];
    WU_TEXT text;
    const BYTE *value = key->value;
    TextInit(&text);
    switch (key->cimType) {
    case WU_CIM_SINT8:  WuFormatSigned64((signed char)value[0], digits); TextAppend(&text, digits); break;
    case WU_CIM_UINT8:  WuFormatUnsigned64(value[0], digits);            TextAppend(&text, digits); break;
    case WU_CIM_SINT16: WuFormatSigned64(*(const SHORT *)value, digits); TextAppend(&text, digits); break;
    case WU_CIM_UINT16: WuFormatUnsigned64(*(const USHORT *)value, digits); TextAppend(&text, digits); break;
    case WU_CIM_SINT32: WuFormatSigned64(*(const LONG *)value, digits);  TextAppend(&text, digits); break;
    case WU_CIM_UINT32: WuFormatUnsigned64(*(const ULONG *)value, digits); TextAppend(&text, digits); break;
    case WU_CIM_SINT64: WuFormatSigned64(*(const LONGLONG *)value, digits); TextAppend(&text, digits); break;
    case WU_CIM_UINT64: WuFormatUnsigned64(*(const ULONGLONG *)value, digits); TextAppend(&text, digits); break;
    case WU_CIM_BOOLEAN:
        TextAppend(&text, *(const LONG *)value != 0 ? kTrue : kFalse);
        break;
    case WU_CIM_STRING:
    case WU_CIM_REFERENCE: {
        const WCHAR *source = (const WCHAR *)value;
        BOOL withQuotes = quoted && key->cimType == WU_CIM_STRING;
        ULONG i;
        if (withQuotes) TextAppendChar(&text, '"');
        for (i = 0; source != NULL && i < key->valueBytes && source[i] != 0; i++) {
            if (source[i] == '\\' || source[i] == '"') TextAppendChar(&text, '\\');
            TextAppendChar(&text, source[i]);
        }
        if (withQuotes) TextAppendChar(&text, '"');
        break;
    }
    default:
        break;
    }
    return TextDetach(&text);
}

/*===========================================================================
  Path parts (the key list object).
===========================================================================*/

static WU_COMPONENT *ComponentCreate(WU_SHARED_LOCK *lock)
{
    WU_COMPONENT *component = (WU_COMPONENT *)WuAllocZero(sizeof(*component));
    if (component == NULL) return NULL;
    component->lpVtbl = &g_keyListVtbl;
    WuArrayInit(&component->keys);
    component->referenceCount = 1;
    component->lock = lock;
    if (lock != NULL) WuSharedLockAddRef(lock);
    CoCreateFreeThreadedMarshaler((WU_UNKNOWN *)component, &component->freeThreadedMarshaler);
    return component;
}

static void ComponentClearKeys(WU_COMPONENT *component)
{
    ULONG i;
    for (i = 0; i < component->keys.count; i++) KeyDestroy((WU_KEY *)component->keys.items[i]);
    WuArrayFree(&component->keys);
}

/* Destroys a part whatever its reference count (XP deletes namespace parts
   this way; scope parts are released). */
static void ComponentDestroy(WU_COMPONENT *component)
{
    if (component == NULL) return;
    if (component->lock != NULL) WuSharedLockRelease(component->lock);
    ComponentClearKeys(component);
    if (component->className != NULL) SysFreeString(component->className);
    if (component->freeThreadedMarshaler != NULL)
        component->freeThreadedMarshaler->lpVtbl->Release(component->freeThreadedMarshaler);
    WuFree(component);
}

static void ComponentLock(WU_COMPONENT *component)   { EnterCriticalSection(&component->lock->section); }
static void ComponentUnlock(WU_COMPONENT *component) { LeaveCriticalSection(&component->lock->section); }

/* A namespace part: no class name and one unnamed string key, the name. */
static BOOL ComponentIsNamespace(const WU_COMPONENT *component)
{
    const WU_KEY *key;
    if (!IsEmptyString(component->className) || component->keys.count != 1) return FALSE;
    key = (const WU_KEY *)component->keys.items[0];
    return IsEmptyString(key->name) && key->cimType == WU_CIM_STRING && key->value != NULL;
}

/* An instance reference: the part has keys or is a singleton. */
static BOOL ComponentIsInstance(const WU_COMPONENT *component)
{
    return component->isSingleton || component->keys.count != 0;
}

/* Give a new part the namespace name as its one unnamed string key. */
static HRESULT ComponentSetNamespaceName(WU_COMPONENT *component, const WCHAR *name)
{
    WU_KEY *key;
    if (name == NULL) return WBEM_E_INVALID_PARAMETER;
    key = KeyCreate(NULL, WU_CIM_STRING, (WuStrLen(name) + 1) * sizeof(WCHAR), name);
    if (key == NULL || key->value == NULL || !WuArrayAppend(&component->keys, key)) {
        KeyDestroy(key);
        return WBEM_E_OUT_OF_MEMORY;
    }
    return WU_S_OK;
}

/* A part as text: the class (when includeClass), "=@" for a singleton ("@"
   without the class), then the keys -- "." before the first one unless it is
   a lone unnamed key ("Class=value"), "," between them, "name=value". */
static WCHAR *ComponentToText(const WU_COMPONENT *component, BOOL quoteStrings, BOOL includeClass)
{
    WU_TEXT text;
    ULONG i;
    TextInit(&text);
    if (component->className != NULL && includeClass) TextAppend(&text, component->className);
    if (component->isSingleton) TextAppend(&text, includeClass ? kEqualsAt : kAt);
    for (i = 0; i < component->keys.count; i++) {
        const WU_KEY *key = (const WU_KEY *)component->keys.items[i];
        WCHAR *value;
        if (i == 0) {
            if ((!IsEmptyString(key->name) || component->keys.count > 1) && includeClass) TextAppendChar(&text, '.');
        } else {
            TextAppendChar(&text, ',');
        }
        if (key->name != NULL) TextAppend(&text, key->name);
        value = KeyValueToText(key, quoteStrings);
        if (value == NULL) { text.failed = TRUE; break; }
        if (text.length != 0) TextAppendChar(&text, '=');
        TextAppend(&text, value);
        WuFree(value);
    }
    return TextDetach(&text);
}

/*---------------------------------------------------------------------------
  IWbemPathKeyList.
---------------------------------------------------------------------------*/
static HRESULT WINAPI KeyListQueryInterface(WU_COMPONENT *self, WU_REFGUID iid, void **object)
{
    *object = NULL;
    if (WuGuidEqual(iid, &WU_IID_IUnknown) || WuGuidEqual(iid, &WU_IID_IWbemPathKeyList)) {
        *object = self;
        self->lpVtbl->AddRef(self);
        return WU_S_OK;
    }
    if (WuGuidEqual(iid, &WU_IID_IMarshal) && self->freeThreadedMarshaler != NULL)
        return self->freeThreadedMarshaler->lpVtbl->QueryInterface(self->freeThreadedMarshaler, iid, object);
    return WU_E_NOINTERFACE;
}

static ULONG WINAPI KeyListAddRef(WU_COMPONENT *self)
{
    return (ULONG)InterlockedIncrement(&self->referenceCount);
}

static ULONG WINAPI KeyListRelease(WU_COMPONENT *self)
{
    LONG remaining = InterlockedDecrement(&self->referenceCount);
    if (remaining == 0) ComponentDestroy(self);
    return (ULONG)remaining;
}

static HRESULT WINAPI KeyListGetCount(WU_COMPONENT *self, ULONG *count)
{
    HRESULT hr = WU_S_OK;
    ComponentLock(self);
    if (count == NULL) hr = WBEM_E_INVALID_PARAMETER;
    else *count = self->keys.count;
    ComponentUnlock(self);
    return hr;
}

/* Add or replace a key. An unnamed key stands alone: setting one removes all
   keys first, and a lone unnamed key is dropped when another key is set.
   XP clears the singleton mark before it even checks the arguments. */
static HRESULT WINAPI KeyListSetKey(WU_COMPONENT *self, LPCWSTR name, ULONG flags, ULONG cimType, const void *value)
{
    ULONG bytes, index;
    WU_KEY *key;
    ComponentLock(self);
    self->isSingleton = FALSE;
    bytes = value != NULL ? KeyBytesForType(cimType, value) : 0;
    if (flags != 0 || value == NULL || bytes == 0) {
        ComponentUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    if (self->keys.count == 1 && IsEmptyString(((WU_KEY *)self->keys.items[0])->name))
        ComponentClearKeys(self);
    index = 0;
    if (IsEmptyString(name)) {
        ComponentClearKeys(self);
    } else {
        for (index = 0; index < self->keys.count; index++) {
            key = (WU_KEY *)self->keys.items[index];
            if (key->name != NULL && WuStrCompareNoCase(key->name, name) == 0) break;
        }
    }
    if (index < self->keys.count) {
        KeySetValue((WU_KEY *)self->keys.items[index], cimType, bytes, value);
    } else {
        key = KeyCreate(name, cimType, bytes, value);
        if (key == NULL) { ComponentUnlock(self); return WBEM_E_OUT_OF_MEMORY; }
        if (!WuArrayAppend(&self->keys, key)) KeyDestroy(key);
    }
    ComponentUnlock(self);
    return WU_S_OK;
}

/* The CIM type a VARIANT type stands for when the caller passes CIM_ILLEGAL:
   the types whose numbers coincide, else 0 (unusable). */
static ULONG CimTypeOfVariantType(VARTYPE type)
{
    switch (type) {
    case WU_VT_I2: case WU_VT_I4: case WU_VT_R4: case WU_VT_R8:
    case WU_VT_BSTR: case WU_VT_BOOL: case WU_VT_UI1:
        return type;
    default:
        return 0;
    }
}

/* The 8-byte VARIANT value read as a string (what XP does for a string CIM
   type given a non-string VARIANT): accepted only if it ends within those
   8 bytes, where XP would read on past the VARIANT. */
static BOOL VariantValueIsShortString(const WU_VARIANT *value)
{
    const WCHAR *characters = (const WCHAR *)&value->value;
    unsigned int i;
    for (i = 0; i < sizeof(value->value) / sizeof(WCHAR); i++)
        if (characters[i] == 0) return TRUE;
    return FALSE;
}

/* SetKey with the value in a VARIANT. 64-bit integers travel as strings
   (VT_BSTR): XP reads the BSTR of the VARIANT for CIM_SINT64/CIM_UINT64 whatever
   its type; here another type is refused instead of dereferenced. */
static HRESULT WINAPI KeyListSetKey2(WU_COMPONENT *self, LPCWSTR name, ULONG flags, ULONG cimType, WU_VARIANT *value)
{
    HRESULT hr;
    ComponentLock(self);
    if (flags != 0 || value == NULL || name == NULL) {
        hr = WBEM_E_INVALID_PARAMETER;
    } else {
        if (cimType == WU_CIM_ILLEGAL) cimType = CimTypeOfVariantType(value->vt);
        if (cimType == 0) {
            hr = WBEM_E_INVALID_PARAMETER;
        } else if (cimType == WU_CIM_SINT64) {
            LONGLONG signedValue;
            if (value->vt != WU_VT_BSTR || value->value.bstrVal == NULL) {
                hr = WBEM_E_INVALID_PARAMETER;
            } else {
                signedValue = WuWideToInt64(value->value.bstrVal);
                hr = self->lpVtbl->SetKey(self, name, 0, cimType, &signedValue);
            }
        } else if (cimType == WU_CIM_UINT64) {
            ULONGLONG unsignedValue;
            if (value->vt != WU_VT_BSTR || value->value.bstrVal == NULL ||
                !WuScanAnsiUnsigned64(value->value.bstrVal, &unsignedValue))
                hr = WBEM_E_INVALID_PARAMETER;
            else
                hr = self->lpVtbl->SetKey(self, name, 0, cimType, &unsignedValue);
        } else if (value->vt != WU_VT_BSTR) {
            if ((IsStringCimType(cimType) && !VariantValueIsShortString(value)) ||
                KeyBytesForType(cimType, &value->value) == 0)
                hr = WBEM_E_INVALID_PARAMETER;
            else
                hr = self->lpVtbl->SetKey(self, name, 0, cimType, &value->value);
        } else {
            hr = self->lpVtbl->SetKey(self, name, 0, cimType, value->value.bstrVal);
        }
    }
    ComponentUnlock(self);
    return hr;
}

/* One key: its name, its value raw (flags 0) or as text (WBEMPATH_TEXT, or
   WBEMPATH_QUOTEDTEXT with strings quoted), its CIM type. A name buffer that
   is too small still lets the value through and makes the call return
   WBEM_E_BUFFER_TOO_SMALL; a value buffer that is too small returns at once,
   without the type. */
static HRESULT WINAPI KeyListGetKey(WU_COMPONENT *self, ULONG index, ULONG flags, ULONG *nameChars, LPWSTR name,
                                    ULONG *valueBytes, void *value, ULONG *cimType)
{
    const WU_KEY *key;
    BOOL nameTooSmall = FALSE;
    HRESULT hr;
    ComponentLock(self);
    if (index >= self->keys.count || (flags != 0 && flags != WBEMPATH_TEXT && flags != WBEMPATH_QUOTEDTEXT) ||
        (nameChars != NULL && *nameChars != 0 && name == NULL) ||
        (valueBytes != NULL && *valueBytes != 0 && value == NULL)) {
        ComponentUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    key = (const WU_KEY *)self->keys.items[index];
    if (nameChars != NULL) {
        if (key->name == NULL) {
            *nameChars = 1;
            if (name != NULL) name[0] = 0;
        } else {
            ULONG needed = WuStrLen(key->name) + 1;
            if (*nameChars < needed && name != NULL) nameTooSmall = TRUE;
            else if (name != NULL) WuStrCopy(name, key->name);
            *nameChars = needed;
        }
    }
    if (valueBytes != NULL) {
        const BYTE *data;
        WCHAR *formatted = NULL;
        ULONG bytes, i;
        if (flags == 0) {
            data = key->value;
            bytes = key->valueBytes;
        } else {
            formatted = KeyValueToText(key, flags == WBEMPATH_QUOTEDTEXT);
            if (formatted == NULL) { ComponentUnlock(self); return WBEM_E_FAILED; }
            data = (const BYTE *)formatted;
            bytes = (WuStrLen(formatted) + 1) * sizeof(WCHAR);
        }
        if (bytes > *valueBytes && value != NULL) {
            *valueBytes = bytes;
            WuFree(formatted);
            ComponentUnlock(self);
            return WBEM_E_BUFFER_TOO_SMALL;
        }
        *valueBytes = bytes;
        if (data != NULL && value != NULL)
            for (i = 0; i < bytes; i++) ((BYTE *)value)[i] = data[i];
        WuFree(formatted);
    }
    if (cimType != NULL) *cimType = key->cimType;
    hr = nameTooSmall ? WBEM_E_BUFFER_TOO_SMALL : WU_S_OK;
    ComponentUnlock(self);
    return hr;
}

/* GetKey with the value in a VARIANT, typed as XP types it: 16- and 32-bit
   integers as VT_I2/VT_I4 (a CIM_UINT16 becomes a VT_I4 of which only the low
   word is written), 8-bit as VT_UI1, booleans as VT_BOOL holding the stored
   value, strings, references and date-times as VT_BSTR, 64-bit integers as
   decimal VT_BSTR text. Other types leave the VARIANT empty. */
static HRESULT WINAPI KeyListGetKey2(WU_COMPONENT *self, ULONG index, ULONG flags, ULONG *nameChars, LPWSTR name,
                                     WU_VARIANT *value, ULONG *cimType)
{
    const WU_KEY *key;
    BYTE *buffer;
    ULONG bufferBytes;
    HRESULT hr;
    ComponentLock(self);
    if (index >= self->keys.count || value == NULL || cimType == NULL) {
        ComponentUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    key = (const WU_KEY *)self->keys.items[index];
    bufferBytes = IsStringCimType(key->cimType) ? key->valueBytes * 4 + 2 : 50;
    buffer = (BYTE *)WuAllocZero(bufferBytes);
    if (buffer == NULL) { ComponentUnlock(self); return WBEM_E_OUT_OF_MEMORY; }
    hr = self->lpVtbl->GetKey(self, index, flags, nameChars, name, &bufferBytes, buffer, cimType);
    if (WU_SUCCEEDED(hr)) {
        WCHAR digits[24];
        VariantClear(value);
        switch (*cimType) {
        case WU_CIM_UINT16:
            value->vt = WU_VT_I4;
            value->value.iVal = *(SHORT *)buffer;            /* the low word only, as XP */
            break;
        case WU_CIM_SINT16: case WU_CIM_CHAR16:
            value->vt = WU_VT_I2;
            value->value.iVal = *(SHORT *)buffer;
            break;
        case WU_CIM_SINT32: case WU_CIM_UINT32:
            value->vt = WU_VT_I4;
            value->value.lVal = *(LONG *)buffer;
            break;
        case WU_CIM_BOOLEAN:
            value->vt = WU_VT_BOOL;
            value->value.lVal = *(LONG *)buffer;             /* 1 stays 1 (XP copies 4 bytes) */
            break;
        case WU_CIM_SINT8: case WU_CIM_UINT8:
            value->vt = WU_VT_UI1;
            value->value.bVal = buffer[0];
            break;
        case WU_CIM_SINT64: case WU_CIM_UINT64:
            if (*cimType == WU_CIM_SINT64) WuFormatSigned64(*(LONGLONG *)buffer, digits);
            else                           WuFormatUnsigned64(*(ULONGLONG *)buffer, digits);
            value->vt = WU_VT_BSTR;
            value->value.bstrVal = SysAllocString(digits);
            if (value->value.bstrVal == NULL) hr = WBEM_E_OUT_OF_MEMORY;
            break;
        case WU_CIM_STRING: case WU_CIM_DATETIME: case WU_CIM_REFERENCE:
            value->vt = WU_VT_BSTR;
            value->value.bstrVal = SysAllocString((const WCHAR *)buffer);
            if (value->value.bstrVal == NULL) hr = WBEM_E_OUT_OF_MEMORY;
            break;
        default:
            break;
        }
    }
    WuFree(buffer);
    ComponentUnlock(self);
    return hr;
}

/* Remove a key by name; an empty name removes a lone unnamed key. */
static HRESULT WINAPI KeyListRemoveKey(WU_COMPONENT *self, LPCWSTR name, ULONG flags)
{
    HRESULT hr = WBEM_E_INVALID_PARAMETER;
    ULONG i;
    ComponentLock(self);
    if (flags == 0) {
        if (IsEmptyString(name)) {
            if (self->keys.count == 1 && IsEmptyString(((WU_KEY *)self->keys.items[0])->name)) {
                KeyDestroy((WU_KEY *)self->keys.items[0]);
                WuArrayRemoveAt(&self->keys, 0);
                hr = WU_S_OK;
            }
        } else {
            for (i = 0; i < self->keys.count; i++) {
                WU_KEY *key = (WU_KEY *)self->keys.items[i];
                if (key->name != NULL && WuStrCompareNoCase(key->name, name) == 0) {
                    KeyDestroy(key);
                    WuArrayRemoveAt(&self->keys, i);
                    hr = WU_S_OK;
                    break;
                }
            }
        }
    }
    ComponentUnlock(self);
    return hr;
}

static HRESULT WINAPI KeyListRemoveAllKeys(WU_COMPONENT *self, ULONG flags)
{
    HRESULT hr = WBEM_E_INVALID_PARAMETER;
    ComponentLock(self);
    if (flags == 0) {
        ComponentClearKeys(self);
        hr = WU_S_OK;
    }
    ComponentUnlock(self);
    return hr;
}

/* Class=@ : a singleton has no keys. */
static HRESULT WINAPI KeyListMakeSingleton(WU_COMPONENT *self, BYTE set)
{
    ComponentLock(self);
    if (set) {
        ComponentClearKeys(self);
        self->isSingleton = TRUE;
    } else {
        self->isSingleton = FALSE;
    }
    ComponentUnlock(self);
    return WU_S_OK;
}

static ULONGLONG ComponentInfo(const WU_COMPONENT *component)
{
    ULONGLONG info = 0;
    ULONG i;
    if (component->keys.count > 1) info = WBEMPATH_INFO_IS_COMPOUND;
    for (i = 0; i < component->keys.count; i++) {
        const WU_KEY *key = (const WU_KEY *)component->keys.items[i];
        if (IsEmptyString(key->name)) info |= WBEMPATH_INFO_HAS_IMPLIED_KEY;
        if (key->cimType == WU_CIM_REFERENCE) info |= WBEMPATH_INFO_HAS_V2_REF_PATHS;
    }
    if (component->isSingleton) info |= WBEMPATH_INFO_CONTAINS_SINGLETON;
    return info;
}

static HRESULT WINAPI KeyListGetInfo(WU_COMPONENT *self, ULONG requested, ULONGLONG *response)
{
    HRESULT hr = WBEM_E_INVALID_PARAMETER;
    ComponentLock(self);
    if (requested == 0 && response != NULL) {
        *response = ComponentInfo(self);
        hr = WU_S_OK;
    }
    ComponentUnlock(self);
    return hr;
}

/* The keys as text ("Name=value,..."), strings quoted with
   WBEMPATH_QUOTEDTEXT. */
static HRESULT WINAPI KeyListGetText(WU_COMPONENT *self, LONG flags, ULONG *chars, LPWSTR text)
{
    WCHAR *keysText;
    HRESULT hr;
    ComponentLock(self);
    if ((flags != 0 && flags != WBEMPATH_TEXT && flags != WBEMPATH_QUOTEDTEXT) || chars == NULL) {
        ComponentUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    keysText = ComponentToText(self, (flags & WBEMPATH_QUOTEDTEXT) != 0, FALSE);
    if (keysText == NULL) {
        hr = WBEM_E_OUT_OF_MEMORY;
    } else {
        hr = CopyTextOut(keysText, chars, text);
        WuFree(keysText);
    }
    ComponentUnlock(self);
    return hr;
}

static const WU_KEY_LIST_VTBL g_keyListVtbl = {
    KeyListQueryInterface, KeyListAddRef, KeyListRelease, KeyListGetCount, KeyListSetKey, KeyListSetKey2,
    KeyListGetKey, KeyListGetKey2, KeyListRemoveKey, KeyListRemoveAllKeys, KeyListMakeSingleton,
    KeyListGetInfo, KeyListGetText
};

/*===========================================================================
  The path object: internal helpers.
===========================================================================*/
static void PathLock(WU_PATH *path)   { EnterCriticalSection(&path->lock->section); }
static void PathUnlock(WU_PATH *path) { LeaveCriticalSection(&path->lock->section); }

static WU_COMPONENT *PathComponent(const WU_PATH *path, ULONG index)
{
    return (WU_COMPONENT *)path->components.items[index];
}

/* The namespaces are the leading run of namespace parts. */
static ULONG PathNamespaceCount(const WU_PATH *path)
{
    ULONG count = 0;
    while (count < path->components.count && ComponentIsNamespace(PathComponent(path, count))) count++;
    return count;
}

/* The last scope (the class the path names), or NULL without scopes. */
static WU_COMPONENT *PathLastScope(const WU_PATH *path)
{
    if (path->components.count == PathNamespaceCount(path)) return NULL;
    return PathComponent(path, path->components.count - 1);
}

static BOOL PathIsEmpty(const WU_PATH *path)
{
    return path->server == NULL && path->components.count == 0;
}

/* Forget everything (SetText on a path that holds something). */
static void PathReset(WU_PATH *path)
{
    ULONG i;
    WuFree(path->server);
    path->server = NULL;
    path->isParentPath = FALSE;
    WuFree(path->originalText);
    path->originalText = NULL;
    for (i = 0; i < path->components.count; i++) {
        WU_COMPONENT *component = PathComponent(path, i);
        component->lpVtbl->Release(component);
    }
    WuArrayFree(&path->components);
}

/* Set or clear the server. takeOwnership adopts the string instead of
   copying it; setByDefault records a "." given to a relative path, which
   GetText leaves out and GetInfo does not count as a server of the text. */
static HRESULT PathSetServer(WU_PATH *path, WCHAR *name, BOOL setByDefault, BOOL takeOwnership)
{
    path->serverSetByDefault = setByDefault;
    WuFree(path->server);
    path->server = NULL;
    if (name == NULL) return WU_S_OK;
    if (takeOwnership) {
        path->server = name;
    } else {
        path->server = WuStrDup(name);
        if (path->server == NULL) return WBEM_E_OUT_OF_MEMORY;
    }
    return WU_S_OK;
}

/* A namespace part appended after the existing namespaces (parser). */
static BOOL PathAddNamespace(WU_PATH *path, const WCHAR *name)
{
    WU_COMPONENT *component = ComponentCreate(path->lock);
    if (component == NULL) return FALSE;
    if (WU_FAILED(ComponentSetNamespaceName(component, name)) ||
        !WuArrayInsertAt(&path->components, PathNamespaceCount(path), component)) {
        ComponentDestroy(component);
        return FALSE;
    }
    return TRUE;
}

/* A scope part appended at the end (parser, CreateClassPart). */
static BOOL PathAddScope(WU_PATH *path, const WCHAR *className)
{
    WU_COMPONENT *component = ComponentCreate(path->lock);
    if (component == NULL) return FALSE;
    component->className = className != NULL ? SysAllocString(className) : NULL;
    if (component->className == NULL || !WuArrayAppend(&path->components, component)) {
        ComponentDestroy(component);
        return FALSE;
    }
    return TRUE;
}

/*===========================================================================
  The object path lexer: the token rules of XP's path grammar.
===========================================================================*/
typedef enum _WU_PATH_TOKEN {
    PATH_TOKEN_END        = 0,
    PATH_TOKEN_ERROR      = 1,
    PATH_TOKEN_IDENT      = 0x64,   /* [A-Za-z_ U+0080-U+FFFD][A-Za-z0-9_ U+0080-U+FFFD]* */
    PATH_TOKEN_STRING     = 0x65,   /* "..." with \\ and \" escapes, or '...' */
    PATH_TOKEN_INTEGER    = 0x66,   /* [1-9-][0-9]* or 0[0-9]*                */
    PATH_TOKEN_HEX        = 0x67,   /* 0x[0-9A-Fa-f]*                         */
    PATH_TOKEN_EQUALS     = 0x68,
    PATH_TOKEN_DOT        = 0x69,
    PATH_TOKEN_AT         = 0x6C,
    PATH_TOKEN_COMMA      = 0x6D,
    PATH_TOKEN_BACKSLASH  = 0x6E,   /* \ or /                                 */
    PATH_TOKEN_COLON      = 0x6F,
    PATH_TOKEN_REFERENCE  = 0x70    /* {...} with the braces, \\ and \} escapes */
} WU_PATH_TOKEN;

typedef struct _WU_PATH_LEXER {
    const WCHAR *cursor;
    BOOL         passedEnd;     /* the terminator was read                  */
    WU_TEXT      tokenText;
} WU_PATH_LEXER;

/* The next character; reading again after the terminator is an error the
   caller reports (passedEnd is then already set). */
static WCHAR PathLexRead(WU_PATH_LEXER *lexer)
{
    WCHAR character = *lexer->cursor++;
    if (character == 0) lexer->passedEnd = TRUE;
    return character;
}

static void PathLexUnread(WU_PATH_LEXER *lexer)
{
    lexer->cursor--;
    lexer->passedEnd = FALSE;
}

static BOOL IsIdentStart(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || (c >= 0x80 && c <= 0xFFFD);
}
static BOOL IsIdentPart(WCHAR c)  { return IsIdentStart(c) || (c >= '0' && c <= '9'); }
static BOOL IsDecimal(WCHAR c)    { return c >= '0' && c <= '9'; }
static BOOL IsHexDigit(WCHAR c)   { return IsDecimal(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

static WU_PATH_TOKEN PathLexNext(WU_PATH_LEXER *lexer)
{
    WCHAR c;
    lexer->tokenText.length = 0;
    if (lexer->tokenText.buffer != NULL) lexer->tokenText.buffer[0] = 0;
    lexer->passedEnd = FALSE;
    c = PathLexRead(lexer);
#define ACCEPT(ch) TextAppendChar(&lexer->tokenText, (ch))
#define READ_OR_FAIL(var) do { if (lexer->passedEnd) return PATH_TOKEN_ERROR; (var) = PathLexRead(lexer); } while (0)
    if (IsIdentStart(c)) {
        ACCEPT(c);
        for (;;) {
            READ_OR_FAIL(c);
            if (!IsIdentPart(c)) { PathLexUnread(lexer); return PATH_TOKEN_IDENT; }
            ACCEPT(c);
        }
    }
    switch (c) {
    case '.':  ACCEPT(c); return PATH_TOKEN_DOT;
    case '@':  ACCEPT(c); return PATH_TOKEN_AT;
    case '=':  ACCEPT(c); return PATH_TOKEN_EQUALS;
    case ':':  ACCEPT(c); return PATH_TOKEN_COLON;
    case '\\': case '/': ACCEPT(c); return PATH_TOKEN_BACKSLASH;
    case ',':  ACCEPT(c); return PATH_TOKEN_COMMA;
    case 0:    return PATH_TOKEN_END;
    case '0':
        ACCEPT(c);
        READ_OR_FAIL(c);
        if (c == 'x' || c == 'X') {
            ACCEPT(c);
            for (;;) {
                READ_OR_FAIL(c);
                if (!IsHexDigit(c)) { PathLexUnread(lexer); return PATH_TOKEN_HEX; }
                ACCEPT(c);
            }
        }
        PathLexUnread(lexer);
        /* fall through: "0" followed by decimal digits */
        for (;;) {
            READ_OR_FAIL(c);
            if (!IsDecimal(c)) { PathLexUnread(lexer); return PATH_TOKEN_INTEGER; }
            ACCEPT(c);
        }
    case '"':
        for (;;) {
            READ_OR_FAIL(c);
            if (c == '\\') {
                READ_OR_FAIL(c);
                ACCEPT(c);
                if (c != '\\' && c != '"') return PATH_TOKEN_ERROR;    /* only \\ and \" */
            } else if (c == '"') {
                return PATH_TOKEN_STRING;
            } else {
                ACCEPT(c);
            }
        }
    case '\'':
        for (;;) {
            READ_OR_FAIL(c);
            if (c == '\n' || c == '\r') { ACCEPT(c); return PATH_TOKEN_ERROR; }
            if (c == '\'') return PATH_TOKEN_STRING;
            ACCEPT(c);
        }
    case '{':
        ACCEPT(c);
        for (;;) {
            READ_OR_FAIL(c);
            if (c == '\\') {
                READ_OR_FAIL(c);
                ACCEPT(c);
                if (c != '\\' && c != '}') return PATH_TOKEN_ERROR;    /* only \\ and \} */
            } else {
                ACCEPT(c);
                if (c == '}') return PATH_TOKEN_REFERENCE;
            }
        }
    default:
        if ((c >= '1' && c <= '9') || c == '-') {
            ACCEPT(c);
            for (;;) {
                READ_OR_FAIL(c);
                if (!IsDecimal(c)) { PathLexUnread(lexer); return PATH_TOKEN_INTEGER; }
                ACCEPT(c);
            }
        }
        ACCEPT(c);                         /* white space and anything else */
        return PATH_TOKEN_ERROR;
    }
#undef ACCEPT
#undef READ_OR_FAIL
}

/*===========================================================================
  The object path grammar (recursive descent, XP's). The parser adds the
  parts to the path as it goes, so a path that turns out to be malformed
  keeps what was read before the error -- as on XP.

  Results: 0 parsed, 1 malformed, 2 unusable mode or text, 3 out of memory.
===========================================================================*/
#define PARSE_OK        0
#define PARSE_BAD       1
#define PARSE_UNUSABLE  2
#define PARSE_NO_MEMORY 3

typedef struct _WU_PATH_PARSER {
    WU_PATH       *path;
    ULONG          mode;
    WU_PATH_LEXER  lexer;
    WU_PATH_TOKEN  token;
    WCHAR         *firstIdent;    /* the leading identifier: namespace or class */
} WU_PATH_PARSER;

static const WCHAR *TokenText(const WU_PATH_PARSER *parser)
{
    static const WCHAR kEmpty[] = { 0 };
    return parser->lexer.tokenText.buffer != NULL ? parser->lexer.tokenText.buffer : kEmpty;
}

/* Advance; FALSE when the lexer reports an error token. */
static BOOL ParserNext(WU_PATH_PARSER *parser)
{
    parser->token = PathLexNext(&parser->lexer);
    return parser->token != PATH_TOKEN_ERROR;
}

/* Hand the key to the last scope; without one it is dropped (XP leaks it). */
static void ParserAddKeyToLastScope(WU_PATH_PARSER *parser, WU_KEY *key)
{
    WU_COMPONENT *scope = PathLastScope(parser->path);
    if (scope == NULL || !WuArrayAppend(&scope->keys, key)) KeyDestroy(key);
}

/* A key value token. TRUE means malformed. Integers take the smallest of
   CIM_SINT32 / CIM_UINT32 / CIM_SINT64 / CIM_UINT64 that holds them (a minus
   sign keeps them signed); hexadecimal is always CIM_UINT64; the identifiers
   TRUE and FALSE are booleans. */
static BOOL ParseKeyValue(WU_PATH_PARSER *parser, WU_KEY *key)
{
    const WCHAR *text = TokenText(parser);
    ULONGLONG number = 0;
    LONG boolean;
    switch (parser->token) {
    case PATH_TOKEN_STRING:
        KeySetValue(key, WU_CIM_STRING, (WuStrLen(text) + 1) * sizeof(WCHAR), text);
        break;
    case PATH_TOKEN_REFERENCE:
        KeySetValue(key, WU_CIM_REFERENCE, (WuStrLen(text) + 1) * sizeof(WCHAR), text);
        break;
    case PATH_TOKEN_INTEGER:
        if (text[0] == '-') {
            LONGLONG signedNumber = WuWideToInt64(text);
            if (signedNumber > 0x7FFFFFFFLL || signedNumber < -0x80000000LL) {
                KeySetValue(key, WU_CIM_SINT64, 8, &signedNumber);
            } else {
                LONG low = (LONG)signedNumber;
                KeySetValue(key, WU_CIM_SINT32, 4, &low);
            }
        } else {
            if (!WuScanUnsigned64(text, &number)) return TRUE;
            if ((number >> 32) != 0) {
                KeySetValue(key, WU_CIM_UINT64, 8, &number);
            } else {
                ULONG low = (ULONG)number;
                KeySetValue(key, low > 0x7FFFFFFFUL ? WU_CIM_UINT32 : WU_CIM_SINT32, 4, &low);
            }
        }
        break;
    case PATH_TOKEN_HEX:
        if (!WuScanHex64(text, &number)) return TRUE;
        KeySetValue(key, WU_CIM_UINT64, 8, &number);
        break;
    case PATH_TOKEN_IDENT:
        if (WuStrCompareNoCase(text, kTrueKeyword) == 0)       boolean = 1;
        else if (WuStrCompareNoCase(text, kFalseKeyword) == 0) boolean = 0;
        else return TRUE;
        KeySetValue(key, WU_CIM_BOOLEAN, 4, &boolean);
        break;
    default:
        return TRUE;
    }
    return !ParserNext(parser);
}

/* name = value */
static int ParseKeyPair(WU_PATH_PARSER *parser)
{
    WU_KEY *key;
    if (parser->token != PATH_TOKEN_IDENT) return PARSE_BAD;
    key = (WU_KEY *)WuAllocZero(sizeof(*key));
    if (key == NULL) return PARSE_NO_MEMORY;
    key->name = WuStrDup(TokenText(parser));
    if (key->name == NULL) { KeyDestroy(key); return PARSE_NO_MEMORY; }
    if (!ParserNext(parser) || parser->token != PATH_TOKEN_EQUALS || !ParserNext(parser) ||
        ParseKeyValue(parser, key)) {
        KeyDestroy(key);
        return PARSE_BAD;
    }
    ParserAddKeyToLastScope(parser, key);
    return PARSE_OK;
}

/* pair { , pair } */
static int ParseKeyList(WU_PATH_PARSER *parser)
{
    for (;;) {
        int result = ParseKeyPair(parser);
        if (result != PARSE_OK) return result;
        if (parser->token != PATH_TOKEN_COMMA) return PARSE_OK;
        if (!ParserNext(parser)) return PARSE_BAD;
    }
}

/* What follows a class name: "=@", "=value" (an unnamed key), ".keys", or
   nothing (a class reference). */
static int ParseClassSuffix(WU_PATH_PARSER *parser)
{
    if (parser->token == PATH_TOKEN_EQUALS) {
        WU_KEY *key;
        if (!ParserNext(parser)) return PARSE_BAD;
        if (parser->token == PATH_TOKEN_AT) {
            WU_COMPONENT *scope;
            ParserNext(parser);                        /* XP ignores this result */
            scope = PathLastScope(parser->path);
            if (scope != NULL) scope->lpVtbl->MakeSingleton(scope, TRUE);
            return PARSE_OK;
        }
        key = (WU_KEY *)WuAllocZero(sizeof(*key));
        if (key == NULL) return PARSE_NO_MEMORY;
        if (ParseKeyValue(parser, key)) { KeyDestroy(key); return PARSE_BAD; }
        ParserAddKeyToLastScope(parser, key);
        return PARSE_OK;
    }
    if (parser->token == PATH_TOKEN_DOT) {
        if (!ParserNext(parser)) return PARSE_BAD;
        return ParseKeyList(parser);
    }
    return PARSE_OK;
}

/* Class [suffix] */
static int ParseClassPart(WU_PATH_PARSER *parser)
{
    if (parser->token != PATH_TOKEN_IDENT) return PARSE_BAD;
    PathAddScope(parser->path, TokenText(parser));         /* XP ignores a failure */
    if (!ParserNext(parser)) return PARSE_BAD;
    return ParseClassSuffix(parser);
}

/* { : ClassPart } */
static int ParseMoreScopes(WU_PATH_PARSER *parser)
{
    for (;;) {
        if (parser->token != PATH_TOKEN_COLON) return PARSE_OK;
        if (!ParserNext(parser)) return PARSE_BAD;
        if (ParseClassPart(parser) != PARSE_OK) return PARSE_BAD;
    }
}

static int ParseNamespace(WU_PATH_PARSER *parser);

/* After a namespace: "\namespace", ":scopes", or the end. */
static int ParseAfterNamespace(WU_PATH_PARSER *parser)
{
    if (parser->token == PATH_TOKEN_BACKSLASH) {
        if (!ParserNext(parser)) return PARSE_BAD;
        return ParseNamespace(parser);
    }
    if (parser->token == PATH_TOKEN_COLON) {
        if (!ParserNext(parser)) return PARSE_BAD;
        if (ParseClassPart(parser) != PARSE_OK) return PARSE_BAD;
        return ParseMoreScopes(parser);
    }
    return PARSE_OK;
}

static int ParseNamespace(WU_PATH_PARSER *parser)
{
    if (parser->token != PATH_TOKEN_IDENT) return PARSE_BAD;
    PathAddNamespace(parser->path, TokenText(parser));     /* XP ignores a failure */
    if (!ParserNext(parser)) return PARSE_BAD;
    return ParseAfterNamespace(parser);
}

/* After a leading "\" (a relative path written "\root\cimv2:..."). */
static int ParseAfterLeadingBackslash(WU_PATH_PARSER *parser)
{
    if (parser->token == PATH_TOKEN_BACKSLASH) return PARSE_BAD;
    if (parser->token == PATH_TOKEN_IDENT) return ParseNamespace(parser);
    return parser->token != PATH_TOKEN_END ? PARSE_BAD : PARSE_OK;
}

/* The leading identifier turns out to be a namespace (followed by ":" or
   "\", or alone with WBEMPATH_TREAT_SINGLE_IDENT_AS_NS) or a class. */
static void ParserUseFirstIdentAs(WU_PATH_PARSER *parser, BOOL asNamespace)
{
    if (parser->firstIdent != NULL) {
        if (asNamespace) PathAddNamespace(parser->path, parser->firstIdent);
        else             PathAddScope(parser->path, parser->firstIdent);
    }
    WuFree(parser->firstIdent);
    parser->firstIdent = NULL;
}

static int ParseAfterFirstIdent(WU_PATH_PARSER *parser)
{
    if (parser->token == PATH_TOKEN_COLON) {
        int result;
        ParserUseFirstIdentAs(parser, TRUE);
        if (!ParserNext(parser)) return PARSE_BAD;
        result = ParseClassPart(parser);
        if (result != PARSE_OK) return result;
        if (parser->token == PATH_TOKEN_END) return PARSE_OK;
        return ParseMoreScopes(parser);
    }
    if (parser->token == PATH_TOKEN_BACKSLASH) {
        ParserUseFirstIdentAs(parser, TRUE);
        if (!ParserNext(parser)) return PARSE_BAD;
        return ParseNamespace(parser);
    }
    if (parser->token == PATH_TOKEN_END && (parser->mode & WBEMPATH_TREAT_SINGLE_IDENT_AS_NS)) {
        ParserUseFirstIdentAs(parser, TRUE);
        return PARSE_OK;
    }
    ParserUseFirstIdentAs(parser, FALSE);
    if (ParseClassSuffix(parser) != PARSE_OK) return PARSE_BAD;
    return ParseMoreScopes(parser);
}

static int ParsePathBody(WU_PATH_PARSER *parser)
{
    if (!ParserNext(parser)) return PARSE_BAD;
    switch (parser->token) {
    case PATH_TOKEN_BACKSLASH:
        if (!ParserNext(parser)) return PARSE_BAD;
        return ParseAfterLeadingBackslash(parser);
    case PATH_TOKEN_IDENT:
        parser->firstIdent = WuStrDup(TokenText(parser));
        if (parser->firstIdent == NULL) return PARSE_NO_MEMORY;
        if (!ParserNext(parser)) return PARSE_BAD;
        return ParseAfterFirstIdent(parser);
    case PATH_TOKEN_COLON:                               /* ":Class" -- no first identifier */
        if (!ParserNext(parser)) return PARSE_BAD;
        return ParseAfterFirstIdent(parser);
    default:
        return PARSE_BAD;
    }
}

/* Parse a whole path text into the (reset) path.
   - The mode, less WBEMPATH_TREAT_SINGLE_IDENT_AS_NS, must be exactly one of
     ACCEPT_RELATIVE, ACCEPT_ABSOLUTE or ACCEPT_ALL (XP refuses combinations).
   - The text may not be empty or begin or end with white space.
   - "\\server" or "//server" (a server in [...] may contain the separators)
     sets the server; a server alone is accepted with ACCEPT_ALL only.
   - A relative result (parts but no server) needs ACCEPT_RELATIVE or
     ACCEPT_ALL and gets the server "." marked as set by default. */
static int ParsePathText(WU_PATH *path, ULONG mode, const WCHAR *text)
{
    WU_PATH_PARSER parser;
    ULONG modeKind = mode & ~(ULONG)WBEMPATH_TREAT_SINGLE_IDENT_AS_NS;
    ULONG length;
    int result;

    if (modeKind != WBEMPATH_CREATE_ACCEPT_RELATIVE && modeKind != WBEMPATH_CREATE_ACCEPT_ABSOLUTE &&
        modeKind != WBEMPATH_CREATE_ACCEPT_ALL)
        return PARSE_UNUSABLE;
    if (IsEmptyString(text)) return PARSE_UNUSABLE;
    length = WuStrLen(text);
    if (WuIsSpace(text[length - 1]) || WuIsSpace(text[0])) return PARSE_UNUSABLE;

    if ((text[0] == '\\' && text[1] == '\\') || (text[0] == '/' && text[1] == '/')) {
        const WCHAR *serverStart = text + 2, *serverEnd;
        if (*serverStart == '[') {
            serverEnd = WuStrChr(serverStart, ']');
            if (serverEnd == NULL) return PARSE_BAD;
            serverEnd++;
        } else {
            const WCHAR *backslash = WuStrChr(serverStart, '\\'), *slash = WuStrChr(serverStart, '/');
            serverEnd = backslash;
            if (backslash == NULL || (slash != NULL && slash < backslash)) serverEnd = slash;
        }
        if (serverEnd == NULL) {
            if (mode & WBEMPATH_CREATE_ACCEPT_ALL) {
                path->lpVtbl->SetServer(path, serverStart);
                return PARSE_OK;
            }
            return PARSE_BAD;
        }
        if (serverEnd == serverStart) return PARSE_BAD;
        {
            WCHAR *server = WuStrDupN(serverStart, (ULONG)(serverEnd - serverStart));
            if (server == NULL) return PARSE_NO_MEMORY;
            PathSetServer(path, server, FALSE, TRUE);
        }
        text = serverEnd;
    }

    parser.path = path;
    parser.mode = mode;
    parser.lexer.cursor = text;
    parser.lexer.passedEnd = FALSE;
    TextInit(&parser.lexer.tokenText);
    parser.token = PATH_TOKEN_END;
    parser.firstIdent = NULL;

    result = ParsePathBody(&parser);
    if (result == PARSE_OK) {
        if (parser.token != PATH_TOKEN_END) {
            result = PARSE_BAD;
        } else if (path->components.count != 0 && path->server == NULL) {
            if ((mode & (WBEMPATH_CREATE_ACCEPT_RELATIVE | WBEMPATH_CREATE_ACCEPT_ALL)) == 0)
                result = PARSE_BAD;
            else
                PathSetServer(path, (WCHAR *)kDot, TRUE, FALSE);
        }
    }
    WuFree(parser.firstIdent);
    WuFree(parser.lexer.tokenText.buffer);
    return result;
}

/*===========================================================================
  IWbemPath.
===========================================================================*/
static void PathDestroy(WU_PATH *path)
{
    PathReset(path);
    if (path->lock != NULL) WuSharedLockRelease(path->lock);
    if (path->freeThreadedMarshaler != NULL)
        path->freeThreadedMarshaler->lpVtbl->Release(path->freeThreadedMarshaler);
    WuFree(path);
    WuObjectDestroyed();
}

static HRESULT WINAPI PathQueryInterface(WU_PATH *self, WU_REFGUID iid, void **object)
{
    *object = NULL;
    if (self->status == WU_PATH_STATUS_NO_LOCK) return WBEM_E_OUT_OF_MEMORY;
    if (WuGuidEqual(iid, &WU_IID_IUnknown) || WuGuidEqual(iid, &WU_IID_IWbemPath)) {
        *object = self;
        self->lpVtbl->AddRef(self);
        return WU_S_OK;
    }
    if (WuGuidEqual(iid, &WU_IID_IMarshal) && self->freeThreadedMarshaler != NULL)
        return self->freeThreadedMarshaler->lpVtbl->QueryInterface(self->freeThreadedMarshaler, iid, object);
    return WU_E_NOINTERFACE;
}

static ULONG WINAPI PathAddRef(WU_PATH *self)
{
    return (ULONG)InterlockedIncrement(&self->referenceCount);
}

static ULONG WINAPI PathRelease(WU_PATH *self)
{
    LONG remaining = InterlockedDecrement(&self->referenceCount);
    if (remaining == 0) PathDestroy(self);
    return (ULONG)remaining;
}

/* Parse a path text (see ParsePathText). A NULL text is refused without
   touching the path; otherwise what the path held is discarded first, and
   with ACCEPT_ALL an empty text simply leaves it empty. ".." is the parent
   path. A malformed text leaves what was parsed before the error and makes
   the path report itself not compliant. */
static HRESULT WINAPI PathSetText(WU_PATH *self, ULONG mode, LPCWSTR text)
{
    HRESULT hr;
    PathLock(self);
    if (text == NULL) { PathUnlock(self); return WBEM_E_INVALID_PARAMETER; }
    if (!PathIsEmpty(self)) PathReset(self);
    if ((mode & WBEMPATH_CREATE_ACCEPT_ALL) && text[0] == 0) { PathUnlock(self); return WU_S_OK; }
    /* A path that only held ".." counts as empty and was not reset, so its
       text is still here (XP leaks it; the parent mark stays, as on XP). */
    WuFree(self->originalText);
    self->originalText = WuStrDup(text);
    if (self->originalText == NULL) { PathUnlock(self); return WBEM_E_OUT_OF_MEMORY; }
    if (WuStrCompare(text, kParentPath) == 0) {
        self->isParentPath = TRUE;
        self->status = WU_PATH_STATUS_OK;
        PathUnlock(self);
        return WU_S_OK;
    }
    if (ParsePathText(self, mode, text) != PARSE_OK) {
        self->status = WU_PATH_STATUS_BAD_TEXT;
        hr = WBEM_E_INVALID_PARAMETER;
    } else {
        self->status = WU_PATH_STATUS_OK;
        hr = WU_S_OK;
    }
    PathUnlock(self);
    return hr;
}

/* The path as text, parts [first, end): "\\server\" when asked for and
   known (XP leaves out a server of 1020 characters or more), then the parts
   -- "\" between namespaces, ":" before each scope, keys quoted. */
static WCHAR *PathBuildText(WU_PATH *path, ULONG first, ULONG end, BOOL includeServer)
{
    WU_TEXT text;
    BOOL firstPart = TRUE;
    ULONG namespaceCount = PathNamespaceCount(path), index;
    TextInit(&text);
    if (includeServer && path->server != NULL && WuStrLen(path->server) < 1020) {
        TextAppendChar(&text, '\\');
        TextAppendChar(&text, '\\');
        TextAppend(&text, path->server);
        TextAppendChar(&text, '\\');
    }
    for (index = first; index < end; index++) {
        WCHAR *partText;
        WCHAR separator = index < namespaceCount ? '\\' : ':';
        if (index >= path->components.count || PathComponent(path, index) == NULL) { text.failed = TRUE; break; }
        /* A namespace is its bare name; only the key values of scopes are
           quoted (XP's FUN_75026d5f). */
        partText = ComponentToText(PathComponent(path, index), index >= namespaceCount, TRUE);
        if (partText == NULL) { text.failed = TRUE; break; }
        if (!firstPart) TextAppendChar(&text, separator);
        firstPart = FALSE;
        TextAppend(&text, partText);
        WuFree(partText);
    }
    return TextDetach(&text);
}

/* The path as text. Flags: 0 the path without the server; RELATIVE_ONLY
   the scopes; SERVER_TOO the full path; SERVER_AND_NAMESPACE_ONLY;
   NAMESPACE_ONLY; ORIGINAL the text given to SetText (else as flags 0).
   Exactly one flag; a server set by default for a relative path without
   namespaces is not written. */
static HRESULT WINAPI PathGetText(WU_PATH *self, LONG flags, ULONG *chars, LPWSTR text)
{
    ULONG first, end;
    BOOL includeServer;
    WCHAR *built;
    HRESULT hr;
    PathLock(self);
    if (chars == NULL || (*chars != 0 && text == NULL) ||
        (flags != 0 && flags != WBEMPATH_GET_RELATIVE_ONLY && flags != WBEMPATH_GET_SERVER_TOO &&
         flags != WBEMPATH_GET_SERVER_AND_NAMESPACE_ONLY && flags != WBEMPATH_GET_NAMESPACE_ONLY &&
         flags != WBEMPATH_GET_ORIGINAL)) {
        PathUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    if (flags == WBEMPATH_GET_ORIGINAL && self->originalText != NULL) {
        hr = CopyTextOut(self->originalText, chars, text);
        PathUnlock(self);
        return hr;
    }
    first = (flags & WBEMPATH_GET_RELATIVE_ONLY) ? PathNamespaceCount(self) : 0;
    end = (flags & (WBEMPATH_GET_SERVER_AND_NAMESPACE_ONLY | WBEMPATH_GET_NAMESPACE_ONLY))
              ? PathNamespaceCount(self) : self->components.count;
    includeServer = (flags & (WBEMPATH_GET_SERVER_TOO | WBEMPATH_GET_SERVER_AND_NAMESPACE_ONLY)) != 0;
    if (includeServer && PathNamespaceCount(self) == 0 && self->serverSetByDefault) includeServer = FALSE;
    built = PathBuildText(self, first, end, includeServer);
    if (built == NULL) {
        hr = WBEM_E_FAILED;
    } else {
        hr = CopyTextOut(built, chars, text);
        WuFree(built);
    }
    PathUnlock(self);
    return hr;
}

/* What the path is (WBEMPATH_INFO_*). XP also defines WMI_PATH and
   NATIVE_PATH bits for paths set through interfaces XP SP3 no longer has;
   they never apply. A path is V1/V2/CIM compliant when it was set from a
   well-formed text or built with the setters; V1 additionally requires no
   scopes and no reference keys. */
static HRESULT WINAPI PathGetInfo(WU_PATH *self, ULONG requested, ULONGLONG *response)
{
    ULONGLONG info = 0;
    ULONG namespaceCount, scopeCount, index;
    WU_COMPONENT *lastScope;
    BOOL compliant;
    PathLock(self);
    if (requested != 0 || response == NULL) { PathUnlock(self); return WBEM_E_INVALID_PARAMETER; }
    *response = 0;
    if (PathIsEmpty(self) && self->isParentPath) {
        *response = WBEMPATH_INFO_IS_PARENT;
        PathUnlock(self);
        return WU_S_OK;
    }
    if (self->server == NULL || WuStrCompareNoCase(self->server, kDot) == 0) info |= WBEMPATH_INFO_ANON_LOCAL_MACHINE;
    else                                                                      info |= WBEMPATH_INFO_HAS_MACHINE_NAME;
    if (self->server != NULL && !self->serverSetByDefault) info |= WBEMPATH_INFO_PATH_HAD_SERVER;
    namespaceCount = PathNamespaceCount(self);
    scopeCount = self->components.count - namespaceCount;
    if (scopeCount != 0) info |= WBEMPATH_INFO_HAS_SUBSCOPES;
    lastScope = PathLastScope(self);
    if (lastScope == NULL) {
        if (scopeCount == 0) info |= WBEMPATH_INFO_SERVER_NAMESPACE_ONLY;
    } else {
        info |= ComponentIsInstance(lastScope) ? WBEMPATH_INFO_IS_INST_REF : WBEMPATH_INFO_IS_CLASS_REF;
        if (lastScope->isSingleton) info |= WBEMPATH_INFO_IS_SINGLETON;
    }
    for (index = namespaceCount; index < self->components.count; index++) {
        ULONGLONG partInfo = 0;
        WU_COMPONENT *component = PathComponent(self, index);
        component->lpVtbl->GetInfo(component, 0, &partInfo);
        info |= partInfo;
    }
    compliant = !PathIsEmpty(self) && self->status == WU_PATH_STATUS_OK;
    if (compliant) {
        if (scopeCount == 0 && (info & WBEMPATH_INFO_HAS_V2_REF_PATHS) == 0) info |= WBEMPATH_INFO_V1_COMPLIANT;
        info |= WBEMPATH_INFO_V2_COMPLIANT | WBEMPATH_INFO_CIM_COMPLIANT;
    }
    *response = info;
    PathUnlock(self);
    return WU_S_OK;
}

static HRESULT WINAPI PathSetServerMethod(WU_PATH *self, LPCWSTR name)
{
    HRESULT hr;
    PathLock(self);
    hr = PathSetServer(self, (WCHAR *)name, FALSE, FALSE);
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathGetServer(WU_PATH *self, ULONG *chars, LPWSTR name)
{
    HRESULT hr;
    PathLock(self);
    if (chars == NULL || (*chars != 0 && name == NULL)) hr = WBEM_E_INVALID_PARAMETER;
    else if (self->server == NULL)                     hr = WBEM_E_NOT_AVAILABLE;
    else                                               hr = CopyTextOut(self->server, chars, name);
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathGetNamespaceCount(WU_PATH *self, ULONG *count)
{
    HRESULT hr = WU_S_OK;
    PathLock(self);
    if (count == NULL) hr = WBEM_E_INVALID_PARAMETER;
    else *count = PathNamespaceCount(self);
    PathUnlock(self);
    return hr;
}

/* Insert a namespace at index (0..count). */
static HRESULT WINAPI PathSetNamespaceAt(WU_PATH *self, ULONG index, LPCWSTR name)
{
    WU_COMPONENT *component;
    HRESULT hr;
    PathLock(self);
    if (name == NULL || PathNamespaceCount(self) < index) { PathUnlock(self); return WBEM_E_INVALID_PARAMETER; }
    component = ComponentCreate(self->lock);
    if (component == NULL) { PathUnlock(self); return WBEM_E_OUT_OF_MEMORY; }
    hr = ComponentSetNamespaceName(component, name);
    if (WU_SUCCEEDED(hr) && !WuArrayInsertAt(&self->components, index, component)) hr = WBEM_E_OUT_OF_MEMORY;
    if (WU_FAILED(hr)) ComponentDestroy(component);
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathGetNamespaceAt(WU_PATH *self, ULONG index, ULONG *chars, LPWSTR name)
{
    WCHAR *namespaceText;
    HRESULT hr;
    PathLock(self);
    if (index >= PathNamespaceCount(self) || chars == NULL || (*chars != 0 && name == NULL)) {
        PathUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    namespaceText = ComponentToText(PathComponent(self, index), FALSE, TRUE);
    if (namespaceText == NULL) {
        hr = WBEM_E_OUT_OF_MEMORY;
    } else {
        hr = CopyTextOut(namespaceText, chars, name);
        WuFree(namespaceText);
    }
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathRemoveNamespaceAt(WU_PATH *self, ULONG index)
{
    HRESULT hr = WBEM_E_INVALID_PARAMETER;
    ULONG count = 0;
    PathLock(self);
    self->lpVtbl->GetNamespaceCount(self, &count);
    if (index < count) {
        ComponentDestroy(PathComponent(self, index));        /* namespace parts are never handed out */
        WuArrayRemoveAt(&self->components, index);
        hr = WU_S_OK;
    }
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathRemoveAllNamespaces(WU_PATH *self)
{
    ULONG count;
    PathLock(self);
    for (count = PathNamespaceCount(self); count != 0; count--) {
        ComponentDestroy(PathComponent(self, 0));
        WuArrayRemoveAt(&self->components, 0);
    }
    PathUnlock(self);
    return WU_S_OK;
}

static HRESULT WINAPI PathGetScopeCount(WU_PATH *self, ULONG *count)
{
    HRESULT hr = WU_S_OK;
    PathLock(self);
    if (count == NULL) hr = WBEM_E_INVALID_PARAMETER;
    else *count = self->components.count - PathNamespaceCount(self);
    PathUnlock(self);
    return hr;
}

/* Insert a scope (a class without keys) at index (0..scope count). */
static HRESULT WINAPI PathSetScope(WU_PATH *self, ULONG index, LPWSTR className)
{
    WU_COMPONENT *component;
    ULONG position;
    PathLock(self);
    position = index + PathNamespaceCount(self);
    if (className == NULL || self->components.count < position) {
        PathUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    component = ComponentCreate(self->lock);
    if (component != NULL) {
        component->className = SysAllocString(className);
        if (component->className != NULL && WuArrayInsertAt(&self->components, position, component)) {
            PathUnlock(self);
            return WU_S_OK;
        }
        ComponentDestroy(component);
    }
    PathUnlock(self);
    return WBEM_E_OUT_OF_MEMORY;
}

/* Not implemented by Windows XP either. */
static HRESULT WINAPI PathSetScopeFromText(WU_PATH *self, ULONG index, LPWSTR text)
{
    (void)self; (void)index; (void)text;
    return WBEM_E_NOT_AVAILABLE;
}

static HRESULT WINAPI PathGetScope(WU_PATH *self, ULONG index, ULONG *classChars, LPWSTR className,
                                   WU_COMPONENT **keyList)
{
    WU_COMPONENT *component;
    ULONG position;
    HRESULT hr = WU_S_OK;
    PathLock(self);
    position = index + PathNamespaceCount(self);
    if (position >= self->components.count || (classChars != NULL && *classChars != 0 && className == NULL)) {
        PathUnlock(self);
        return WBEM_E_INVALID_PARAMETER;
    }
    component = PathComponent(self, position);
    if (classChars != NULL) {
        if (component->className == NULL) hr = WBEM_E_INVALID_PARAMETER;
        else hr = CopyTextOut(component->className, classChars, className);
    }
    if (WU_SUCCEEDED(hr) && keyList != NULL)
        hr = component->lpVtbl->QueryInterface(component, &WU_IID_IWbemPathKeyList, (void **)keyList);
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathGetScopeAsText(WU_PATH *self, ULONG index, ULONG *chars, LPWSTR text)
{
    WCHAR *scopeText;
    ULONG position;
    HRESULT hr;
    PathLock(self);
    position = index + PathNamespaceCount(self);
    if (position >= self->components.count || chars == NULL) { PathUnlock(self); return WBEM_E_INVALID_PARAMETER; }
    scopeText = ComponentToText(PathComponent(self, position), TRUE, TRUE);
    if (scopeText == NULL) {
        hr = WBEM_E_OUT_OF_MEMORY;
    } else {
        hr = CopyTextOut(scopeText, chars, text);
        WuFree(scopeText);
    }
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathRemoveScope(WU_PATH *self, ULONG index)
{
    ULONG position;
    HRESULT hr = WBEM_E_INVALID_PARAMETER;
    PathLock(self);
    position = index + PathNamespaceCount(self);
    if (position < self->components.count) {
        WU_COMPONENT *component = PathComponent(self, position);
        component->lpVtbl->Release(component);
        WuArrayRemoveAt(&self->components, position);
        hr = WU_S_OK;
    }
    PathUnlock(self);
    return hr;
}

/* Windows XP's RemoveAllScopes removes at the first scope position while it
   counts up to a count that shrinks with each removal, so it removes only
   the first half of the scopes (rounded up). That is kept: programs written
   for XP see the same path afterwards. */
static HRESULT WINAPI PathRemoveAllScopes(WU_PATH *self)
{
    ULONG position, removals;
    PathLock(self);
    position = PathNamespaceCount(self);
    for (removals = position; removals < self->components.count; removals++) {
        WU_COMPONENT *component = PathComponent(self, position);
        component->lpVtbl->Release(component);
        WuArrayRemoveAt(&self->components, position);
    }
    PathUnlock(self);
    return WU_S_OK;
}

/* Rename the last scope, or add one when the path has none. */
static HRESULT WINAPI PathSetClassName(WU_PATH *self, LPCWSTR name)
{
    WU_COMPONENT *lastScope;
    HRESULT hr;
    PathLock(self);
    if (name == NULL) { PathUnlock(self); return WBEM_E_INVALID_PARAMETER; }
    lastScope = PathLastScope(self);
    if (lastScope == NULL) {
        hr = self->lpVtbl->CreateClassPart(self, 0, name);
    } else {
        if (lastScope->className != NULL) SysFreeString(lastScope->className);
        lastScope->className = SysAllocString(name);
        hr = lastScope->className != NULL ? WU_S_OK : WBEM_E_OUT_OF_MEMORY;
    }
    PathUnlock(self);
    return hr;
}

static HRESULT WINAPI PathGetClassName(WU_PATH *self, ULONG *chars, LPWSTR name)
{
    WU_COMPONENT *lastScope;
    HRESULT hr;
    PathLock(self);
    if (chars == NULL || (*chars != 0 && name == NULL)) {
        hr = WBEM_E_INVALID_PARAMETER;
    } else {
        lastScope = PathLastScope(self);
        if (lastScope == NULL || lastScope->className == NULL) hr = WBEM_E_INVALID_OBJECT_PATH;
        else hr = CopyTextOut(lastScope->className, chars, name);
    }
    PathUnlock(self);
    return hr;
}

/* The key list of the last scope (the scope part itself). */
static HRESULT WINAPI PathGetKeyList(WU_PATH *self, WU_COMPONENT **keyList)
{
    WU_COMPONENT *lastScope;
    HRESULT hr;
    PathLock(self);
    lastScope = PathLastScope(self);
    if (keyList == NULL || lastScope == NULL) hr = WBEM_E_INVALID_PARAMETER;
    else hr = lastScope->lpVtbl->QueryInterface(lastScope, &WU_IID_IWbemPathKeyList, (void **)keyList);
    PathUnlock(self);
    return hr;
}

/* Append a scope (flags must be 0). */
static HRESULT WINAPI PathCreateClassPart(WU_PATH *self, LONG flags, LPCWSTR name)
{
    HRESULT hr;
    PathLock(self);
    if (flags != 0 || name == NULL) hr = WBEM_E_INVALID_PARAMETER;
    else hr = PathAddScope(self, name) ? WU_S_OK : WBEM_E_OUT_OF_MEMORY;
    PathUnlock(self);
    return hr;
}

/* Remove the last scope (flags must be 0). */
static HRESULT WINAPI PathDeleteClassPart(WU_PATH *self, LONG flags)
{
    WU_COMPONENT *lastScope;
    HRESULT hr;
    PathLock(self);
    lastScope = PathLastScope(self);
    if (flags != 0) {
        hr = WBEM_E_INVALID_PARAMETER;
    } else if (lastScope == NULL) {
        hr = WBEM_E_NOT_FOUND;
    } else {
        lastScope->lpVtbl->Release(lastScope);
        WuArrayRemoveAt(&self->components, self->components.count - 1);
        hr = WU_S_OK;
    }
    PathUnlock(self);
    return hr;
}

/* Is the path on the given machine and in the given namespace (or, with
   allowChild, in a namespace below it)? A path without namespaces is
   relative to every namespace. Namespace names compare case-insensitively,
   the given namespace's parts separated by "\". */
static BOOL PathIsRelativeTo(WU_PATH *path, LPWSTR machine, LPWSTR nameSpace, BOOL allowChild)
{
    BOOL result = FALSE;
    PathLock(path);
    if (path->lpVtbl->IsLocal(path, machine)) {
        ULONG namespaceCount = PathNamespaceCount(path), index;
        if (namespaceCount == 0) {
            result = TRUE;
        } else if (nameSpace != NULL) {
            WCHAR *copy = WuStrDup(nameSpace), *cursor, *end;
            BOOL mismatch = FALSE;
            if (copy != NULL) {
                cursor = copy;
                end = copy + WuStrLen(copy);
                for (index = 0; index < namespaceCount; index++) {
                    WCHAR *part = ComponentToText(PathComponent(path, index), FALSE, TRUE);
                    ULONG partLength;
                    if (part == NULL) { mismatch = TRUE; break; }
                    if (allowChild && end <= cursor) {         /* the given namespace is a parent */
                        WuFree(part);
                        WuFree(copy);
                        PathUnlock(path);
                        return TRUE;
                    }
                    partLength = WuStrLen(part);
                    if (WuStrLen(cursor) < partLength ||
                        (index == namespaceCount - 1 && cursor[partLength] != 0) ||
                        (index != namespaceCount - 1 && cursor[partLength] != '\\' && !allowChild)) {
                        mismatch = TRUE;
                        WuFree(part);
                        break;
                    }
                    cursor[partLength] = 0;
                    if (WuStrCompareNoCase(cursor, part) != 0) { mismatch = TRUE; WuFree(part); break; }
                    cursor += partLength + 1;
                    WuFree(part);
                }
                WuFree(copy);
                result = !mismatch;
            }
        }
    }
    PathUnlock(path);
    return result;
}

static BOOL WINAPI PathIsRelative(WU_PATH *self, LPWSTR machine, LPWSTR nameSpace)
{
    return PathIsRelativeTo(self, machine, nameSpace, FALSE);
}

/* Flags must be 0. */
static BOOL WINAPI PathIsRelativeOrChild(WU_PATH *self, LPWSTR machine, LPWSTR nameSpace, LONG flags)
{
    if (flags != 0) return FALSE;
    return PathIsRelativeTo(self, machine, nameSpace, TRUE);
}

/* No server, ".", or the given machine (case-insensitive). */
static BOOL WINAPI PathIsLocal(WU_PATH *self, LPCWSTR machine)
{
    BOOL local;
    PathLock(self);
    local = self->server == NULL || WuStrCompareNoCase(self->server, kDot) == 0 ||
            (machine != NULL && WuStrCompareNoCase(self->server, machine) == 0);
    PathUnlock(self);
    return local;
}

static BOOL WINAPI PathIsSameClassName(WU_PATH *self, LPCWSTR className)
{
    WU_COMPONENT *lastScope;
    BOOL same = FALSE;
    PathLock(self);
    lastScope = PathLastScope(self);
    if (lastScope != NULL && lastScope->className != NULL && className != NULL)
        same = WuStrCompareNoCase(lastScope->className, className) == 0;
    PathUnlock(self);
    return same;
}

static const WU_PATH_VTBL g_pathVtbl = {
    PathQueryInterface, PathAddRef, PathRelease, PathSetText, PathGetText, PathGetInfo, PathSetServerMethod,
    PathGetServer, PathGetNamespaceCount, PathSetNamespaceAt, PathGetNamespaceAt, PathRemoveNamespaceAt,
    PathRemoveAllNamespaces, PathGetScopeCount, PathSetScope, PathSetScopeFromText, PathGetScope,
    PathGetScopeAsText, PathRemoveScope, PathRemoveAllScopes, PathSetClassName, PathGetClassName,
    PathGetKeyList, PathCreateClassPart, PathDeleteClassPart, PathIsRelative, PathIsRelativeOrChild,
    PathIsLocal, PathIsSameClassName
};

/*===========================================================================
  Creation (the class factory's CreateInstance).
===========================================================================*/
HRESULT WuCreatePathObject(WU_REFGUID iid, void **object)
{
    WU_PATH *path = (WU_PATH *)WuAllocZero(sizeof(*path));
    HRESULT hr;
    *object = NULL;
    if (path == NULL) return WU_E_OUTOFMEMORY;
    path->lpVtbl = &g_pathVtbl;
    path->referenceCount = 1;
    WuArrayInit(&path->components);
    path->status = WU_PATH_STATUS_OK;
    path->lock = WuSharedLockCreate();
    if (path->lock == NULL) path->status = WU_PATH_STATUS_NO_LOCK;
    WuObjectCreated();
    CoCreateFreeThreadedMarshaler((WU_UNKNOWN *)path, &path->freeThreadedMarshaler);
    hr = path->lpVtbl->QueryInterface(path, iid, object);
    path->lpVtbl->Release(path);
    return hr;
}
