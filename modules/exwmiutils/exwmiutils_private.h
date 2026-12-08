/*===========================================================================
  exwmiutils_private.h -- declarations shared by the source files of
  wmiutils.dll, ExWrapper's implementation of Windows XP's "WMI utilities"
  in-process COM server for Windows 2000.

  Windows XP added %SystemRoot%\system32\wbem\wmiutils.dll with two classes
  Windows 2000 never had:

      CLSID_WbemDefPath   {cf4cc405-e2c5-4ddd-b3ce-5e7582d8c9fa}
          "WbemDefaultPathParser": the WMI object path parser (IWbemPath,
          IWbemPathKeyList) -- exwmiutils_path.c
      CLSID_WbemQuery     {eac8a024-21e2-4523-ad73-a71a0aa2f56a}
          "WbemQuery": the WQL query parser (IWbemQuery) -- exwmiutils_query.c

  WMI providers written for XP create them with CoCreateInstance; Office
  2010's licensing provider (OSPPWMI.DLL, behind OSPP.VBS) fails to initialise
  without them (WBEM_E_PROVIDER_LOAD_FAILURE). The third class XP's DLL serves,
  CLSID_WbemStatusCodeText, already exists on Windows 2000 (wbemcomn.dll) and
  is deliberately left to it.

  Everything here was reverse-engineered from Windows XP SP3 wmiutils.dll
  5.1.2600.5512 and is held to it by test/wmiutilstest.c, which runs the same
  script against XP's DLL and this one and compares the reports
  (test/wmiutils_xp_reference.txt is XP's report).

  Not a public header: the DLL's API is its four COM exports.
===========================================================================*/
#ifndef EXWMIUTILS_PRIVATE_H
#define EXWMIUTILS_PRIVATE_H

#include "excore.h"

/*---------------------------------------------------------------------------
  COM and OLE automation basics (the subset these classes use).
---------------------------------------------------------------------------*/
typedef LONG     HRESULT;
typedef WCHAR   *BSTR;
typedef USHORT   VARTYPE;
typedef short    VARIANT_BOOL;
typedef ULONG    LCID;

#define WU_S_OK                     ((HRESULT)0x00000000L)
#define WU_S_FALSE                  ((HRESULT)0x00000001L)
#define WU_E_NOTIMPL                ((HRESULT)0x80004001L)
#define WU_E_NOINTERFACE            ((HRESULT)0x80004002L)
#define WU_E_OUTOFMEMORY            ((HRESULT)0x8007000EL)
#define WU_CLASS_E_NOAGGREGATION    ((HRESULT)0x80040110L)
#define WU_CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111L)
#define WU_SUCCEEDED(hr)            ((HRESULT)(hr) >= 0)
#define WU_FAILED(hr)               ((HRESULT)(hr) < 0)

/* WMI status codes (wbemcli.h) these classes return. */
#define WBEM_E_FAILED               ((HRESULT)0x80041001L)
#define WBEM_E_NOT_FOUND            ((HRESULT)0x80041002L)
#define WBEM_E_OUT_OF_MEMORY        ((HRESULT)0x80041006L)
#define WBEM_E_INVALID_PARAMETER    ((HRESULT)0x80041008L)
#define WBEM_E_NOT_AVAILABLE        ((HRESULT)0x80041009L)
#define WBEM_E_INVALID_OPERATION    ((HRESULT)0x80041016L)
#define WBEM_E_INVALID_QUERY        ((HRESULT)0x80041017L)
#define WBEM_E_INVALID_SYNTAX       ((HRESULT)0x80041021L)
#define WBEM_E_INVALID_OBJECT_PATH  ((HRESULT)0x8004103AL)
#define WBEM_E_BUFFER_TOO_SMALL     ((HRESULT)0x8004103CL)

typedef struct _WU_GUID {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} WU_GUID;
typedef const WU_GUID *WU_REFGUID;

/* Byte-wise GUID equality (as XP's QueryInterface compares). */
BOOL WuGuidEqual(WU_REFGUID first, WU_REFGUID second);

extern const WU_GUID WU_IID_IUnknown;
extern const WU_GUID WU_IID_IClassFactory;
extern const WU_GUID WU_IID_IMarshal;
extern const WU_GUID WU_IID_IWbemPath;
extern const WU_GUID WU_IID_IWbemPathKeyList;
extern const WU_GUID WU_IID_IWbemQuery;
extern const WU_GUID WU_IID_IWbemQueryXp;          /* XP's second name for the query table */
extern const WU_GUID WU_CLSID_WbemDefPath;
extern const WU_GUID WU_CLSID_WbemQuery;

/* VARIANT (oaidl.h): 16 bytes, the members the key values use. */
typedef struct _WU_VARIANT {
    VARTYPE vt;
    WORD    reserved1;
    WORD    reserved2;
    WORD    reserved3;
    union {
        LONG         lVal;
        BYTE         bVal;
        SHORT        iVal;
        float        fltVal;
        double       dblVal;
        VARIANT_BOOL boolVal;
        BSTR         bstrVal;
        LONGLONG     llVal;
        ULONGLONG    ullVal;
    } value;
} WU_VARIANT;

#define WU_VT_EMPTY   0
#define WU_VT_NULL    1
#define WU_VT_I2      2
#define WU_VT_I4      3
#define WU_VT_R4      4
#define WU_VT_R8      5
#define WU_VT_BSTR    8
#define WU_VT_BOOL    11
#define WU_VT_UI1     17
#define WU_VT_UI4     19
#define WU_VT_I8      20
#define WU_VT_UI8     21
#define WU_VT_LPWSTR  31

/* CIM types (wbemcli.h CIMTYPE_ENUMERATION) a key value can have. */
#define WU_CIM_SINT16     2
#define WU_CIM_SINT32     3
#define WU_CIM_REAL32     4
#define WU_CIM_REAL64     5
#define WU_CIM_STRING     8
#define WU_CIM_BOOLEAN    11
#define WU_CIM_SINT8      16
#define WU_CIM_UINT8      17
#define WU_CIM_UINT16     18
#define WU_CIM_UINT32     19
#define WU_CIM_SINT64     20
#define WU_CIM_UINT64     21
#define WU_CIM_DATETIME   101
#define WU_CIM_REFERENCE  102
#define WU_CIM_CHAR16     103
#define WU_CIM_ILLEGAL    0xFFF

/* Any COM object, for QueryInterface / AddRef / Release only. */
typedef struct _WU_UNKNOWN WU_UNKNOWN;
typedef struct _WU_UNKNOWN_VTBL {
    HRESULT (WINAPI *QueryInterface)(WU_UNKNOWN *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(WU_UNKNOWN *self);
    ULONG   (WINAPI *Release)(WU_UNKNOWN *self);
} WU_UNKNOWN_VTBL;
struct _WU_UNKNOWN { const WU_UNKNOWN_VTBL *lpVtbl; };

/*---------------------------------------------------------------------------
  The Windows 2000 functions this DLL uses (imported by name).
---------------------------------------------------------------------------*/
typedef struct _WU_CRITICAL_SECTION {             /* RTL_CRITICAL_SECTION */
    PVOID  DebugInfo;
    LONG   LockCount;
    LONG   RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
} WU_CRITICAL_SECTION;

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) VOID   WINAPI InitializeCriticalSection(WU_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI DeleteCriticalSection(WU_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(WU_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(WU_CRITICAL_SECTION *section);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG   WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) int    WINAPI LCMapStringW(LCID locale, DWORD flags, LPCWSTR source, int sourceLength,
                                                 LPWSTR destination, int destinationLength);
__declspec(dllimport) BOOL   WINAPI GetStringTypeW(DWORD infoType, LPCWSTR source, int length, WORD *types);

__declspec(dllimport) BSTR    WINAPI SysAllocString(const WCHAR *text);
__declspec(dllimport) VOID    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) HRESULT WINAPI VariantClear(WU_VARIANT *value);
__declspec(dllimport) VOID    WINAPI VariantInit(WU_VARIANT *value);
__declspec(dllimport) HRESULT WINAPI VariantChangeTypeEx(WU_VARIANT *destination, WU_VARIANT *source,
                                                         LCID locale, USHORT flags, VARTYPE type);

__declspec(dllimport) HRESULT WINAPI CoCreateFreeThreadedMarshaler(WU_UNKNOWN *outer, WU_UNKNOWN **marshaler);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(WU_REFGUID clsid, WU_UNKNOWN *outer, DWORD context,
                                                      WU_REFGUID iid, void **object);

/*---------------------------------------------------------------------------
  Module lifetime: live objects and IClassFactory::LockServer locks, for
  DllCanUnloadNow (exwmiutils.c).
---------------------------------------------------------------------------*/
void WuObjectCreated(void);
void WuObjectDestroyed(void);

/*---------------------------------------------------------------------------
  Memory: one private allocator (the process heap) for everything the
  classes allocate and free themselves.
---------------------------------------------------------------------------*/
void *WuAlloc(SIZE_T bytes);                  /* uninitialised; NULL on failure */
void *WuAllocZero(SIZE_T bytes);              /* zero-filled; NULL on failure   */
void  WuFree(void *memory);                   /* NULL is ignored                */

/*---------------------------------------------------------------------------
  Wide strings.
---------------------------------------------------------------------------*/
ULONG  WuStrLen(const WCHAR *text);
WCHAR *WuStrDup(const WCHAR *text);                       /* NULL -> NULL       */
WCHAR *WuStrDupN(const WCHAR *text, ULONG characters);    /* + terminator       */
void   WuStrCopy(WCHAR *destination, const WCHAR *source);
int    WuStrCompare(const WCHAR *first, const WCHAR *second);   /* wcscmp      */
WCHAR *WuStrChr(const WCHAR *text, WCHAR character);            /* wcschr      */

/* XP wmiutils' own case-insensitive comparison: ASCII letters are folded to
   lower case directly, every other character with Windows' default casing
   table (XP: the invariant locale; Windows 2000, which has none: the system
   default locale, whose lower-case mapping is that same table) -- so the
   result is the same on every language edition of Windows. Returns the
   difference of the first folded characters that differ (0 = equal). Neither
   argument may be NULL (as on XP). */
int    WuStrCompareNoCase(const WCHAR *first, const WCHAR *second);

/* iswspace() of the C run-time in its default "C" locale: the six ASCII
   white-space characters, and above U+00FF what GetStringTypeW calls space. */
BOOL   WuIsSpace(WCHAR character);

/*---------------------------------------------------------------------------
  The C run-time conversions Windows XP's code calls, implemented with the
  exact semantics it relies on (wmiutils links msvcrt; this DLL is
  freestanding).
---------------------------------------------------------------------------*/
LONGLONG WuWideToInt64(const WCHAR *text);              /* _wtoi64                   */
BOOL     WuScanUnsigned64(const WCHAR *text, ULONGLONG *value);    /* swscanf %I64u  */
BOOL     WuScanHex64(const WCHAR *text, ULONGLONG *value);         /* swscanf %I64x  */
BOOL     WuScanAnsiUnsigned64(const WCHAR *text, ULONGLONG *value);/* wcstombs+sscanf*/
void     WuFormatSigned64(LONGLONG value, WCHAR *buffer);           /* _i64tow base 10 */
void     WuFormatUnsigned64(ULONGLONG value, WCHAR *buffer);        /* _ui64tow base 10*/

/*---------------------------------------------------------------------------
  A growable array of pointers (the CFlexArray XP's classes keep their parts
  in). InsertAt beyond the end pads with NULL entries, as XP's does.
---------------------------------------------------------------------------*/
typedef struct _WU_POINTER_ARRAY {
    ULONG  count;
    ULONG  capacity;
    void **items;
} WU_POINTER_ARRAY;

void WuArrayInit(WU_POINTER_ARRAY *array);
void WuArrayFree(WU_POINTER_ARRAY *array);                 /* the table only */
BOOL WuArrayInsertAt(WU_POINTER_ARRAY *array, ULONG index, void *item);
BOOL WuArrayAppend(WU_POINTER_ARRAY *array, void *item);
void WuArrayRemoveAt(WU_POINTER_ARRAY *array, ULONG index);

/*---------------------------------------------------------------------------
  A critical section with a reference count, shared by a path object and the
  key lists of its parts (so a key list handed out keeps the lock alive).
---------------------------------------------------------------------------*/
typedef struct _WU_SHARED_LOCK {
    LONG                referenceCount;
    WU_CRITICAL_SECTION section;
} WU_SHARED_LOCK;

WU_SHARED_LOCK *WuSharedLockCreate(void);                  /* reference 1 */
void            WuSharedLockAddRef(WU_SHARED_LOCK *lock);
void            WuSharedLockRelease(WU_SHARED_LOCK *lock);

/*---------------------------------------------------------------------------
  The two classes (exwmiutils_path.c, exwmiutils_query.c): create an object
  and return the interface asked for (the object is released on failure).
---------------------------------------------------------------------------*/
HRESULT WuCreatePathObject(WU_REFGUID iid, void **object);
HRESULT WuCreateQueryObject(WU_REFGUID iid, void **object);

/* Process attach / detach of the query class (its global locks and the
   registry of analyses handed out by IWbemQuery::GetAnalysis). */
void WuQueryProcessAttach(void);
void WuQueryProcessDetach(void);

#endif /* EXWMIUTILS_PRIVATE_H */
