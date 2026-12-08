/*===========================================================================
  exoleaut_private.h -- declarations shared by the source files of
  ExOleaut.dll, ExWrapper's oleaut32 extension module.

  What the module adds to Windows 2000's OLE Automation (oleaut32 2.40):

    * Windows XP's 64-bit integer VARIANTs, VT_I8 and VT_UI8
      (exoleaut_int64.c, exoleaut_variant.c, exoleaut_safearray.c).
      Windows 2000's oleaut32 has no 64-bit integer support at all: its
      VariantClear refuses VT_I8/VT_UI8 with DISP_E_BADVARTYPE, its
      SafeArrayCreate refuses them as element types, and the conversion
      functions do not exist. Windows XP's oleaut32 (5.1) supports them in
      the Variant functions and adds 56 conversion entry points. Office
      2010's SharePoint Workspace stops at start-up without them (it clears a
      VT_UI8 VARIANT and treats the refusal as fatal).
    * SetOaNoCache, oleaut32 ordinal 327, and the BSTR allocation routines
      it switches to the uncached path (exoleaut.c).
    * DispCallFunc with VT_I8 / VT_UI8 arguments and results
      (exoleaut_dispcall.c): Windows 2000's refuses them, XP's passes and
      returns them.

  HOW PROGRAMS REACH THE MODULE
  -----------------------------
  The augmented oleaut32 that ExWrapper installs (tools/augment_sysrepl_
  office.py) carries
    * forwarders for the new entry points, by name and at Windows XP's own
      ordinals (programs import oleaut32 by ordinal as often as by name);
    * REDIRECTS for the existing entry points whose Windows 2000 code refuses
      64-bit VARIANTs: those exports now lead here, and each original stays
      reachable at an ordinal-only alias (EX_OLEAUT_FIRST_ALIAS_ORDINAL + the
      position in EX_OLEAUT_NATIVE_ROUTINE below -- a contract with the
      tool's OLEAUT32_REDIRECTS: never reorder, append only, in both places).
  Every redirected entry point hands every request that involves no 64-bit
  integer to the genuine Windows 2000 routine, unchanged, so existing
  programs see exactly the behaviour they always had.

  Everything here was reverse-engineered (Ghidra) from Windows XP SP3
  oleaut32.dll 5.1.2600.5512 and is held to it by test/oleauti8test.c, which
  runs one case list on Windows XP and on Windows 2000 + ExWrapper and
  compares the reports.
===========================================================================*/
#ifndef EXOLEAUT_PRIVATE_H
#define EXOLEAUT_PRIVATE_H

#include "excore.h"

/*---------------------------------------------------------------------------
  OLE Automation basics (oaidl.h / oleauto.h / wtypes.h), declared here
  because the freestanding build has no Windows SDK. Sizes and layouts are
  the SDK's exactly.
---------------------------------------------------------------------------*/
typedef LONG           HRESULT;
typedef WCHAR         *BSTR;
typedef const WCHAR   *LPCOLESTR;
typedef USHORT         VARTYPE;
typedef short          VARIANT_BOOL;
typedef ULONG          LCID;
typedef double         DATE;
typedef LONG           DISPID;

#define S_OK                    ((HRESULT)0x00000000L)
#define S_FALSE                 ((HRESULT)0x00000001L)
#define E_OUTOFMEMORY           ((HRESULT)0x8007000EL)
#define E_INVALIDARG            ((HRESULT)0x80070057L)
#define E_UNEXPECTED            ((HRESULT)0x8000FFFFL)
#define E_FAIL                  ((HRESULT)0x80004005L)
#define DISP_E_TYPEMISMATCH     ((HRESULT)0x80020005L)
#define DISP_E_BADVARTYPE       ((HRESULT)0x80020008L)
#define DISP_E_OVERFLOW         ((HRESULT)0x8002000AL)
#define DISP_E_ARRAYISLOCKED    ((HRESULT)0x8002000DL)
#define DISP_E_BADINDEX         ((HRESULT)0x8002000BL)
#define DISP_E_BADCALLEE        ((HRESULT)0x80020010L)
#define E_POINTER               ((HRESULT)0x80004003L)
#define EX_SUCCEEDED(hr)        ((HRESULT)(hr) >= 0)
#define EX_FAILED(hr)           ((HRESULT)(hr) < 0)

/* VARENUM (wtypes.h): the base types and the modifier bits. */
#define VT_EMPTY      0
#define VT_NULL       1
#define VT_I2         2
#define VT_I4         3
#define VT_R4         4
#define VT_R8         5
#define VT_CY         6
#define VT_DATE       7
#define VT_BSTR       8
#define VT_DISPATCH   9
#define VT_ERROR      10
#define VT_BOOL       11
#define VT_VARIANT    12
#define VT_UNKNOWN    13
#define VT_DECIMAL    14
#define VT_I1         16
#define VT_UI1        17
#define VT_UI2        18
#define VT_UI4        19
#define VT_I8         20
#define VT_UI8        21
#define VT_INT        22
#define VT_UINT       23
#define VT_RECORD     36
#define VT_VECTOR     0x1000
#define VT_ARRAY      0x2000
#define VT_BYREF      0x4000
#define VT_RESERVED   0x8000
#define VT_TYPEMASK   0x0FFF

#define VARIANT_TRUE  ((VARIANT_BOOL)-1)
#define VARIANT_FALSE ((VARIANT_BOOL)0)

/* VariantChangeType(Ex) wFlags, and the dwFlags of the VarXxxFromStr /
   VarBstrFromXxx functions they map to. */
#define VARIANT_NOVALUEPROP      0x01
#define VARIANT_NOUSEROVERRIDE   0x04
#define VARIANT_USE_NLS          0x80
#define LOCALE_NOUSEROVERRIDE    0x80000000UL
#define LOCALE_USE_NLS           0x10000000UL
#define LOCALE_USER_DEFAULT      0x0400

/* CY: a 64-bit integer scaled by 10 000. */
typedef union _CY {
    struct { ULONG Lo; LONG Hi; } s;
    LONGLONG int64;
} CY;

/* DECIMAL: 96-bit magnitude, a sign and a power-of-ten scale. Its first two
   bytes (wReserved) overlap a VARIANT's vt. */
typedef struct _DECIMAL {
    USHORT wReserved;
    BYTE   scale;
    BYTE   sign;               /* 0 or DECIMAL_NEG */
    ULONG  Hi32;
    ULONG  Lo32;
    ULONG  Mid32;
} DECIMAL;
#define DECIMAL_NEG  ((BYTE)0x80)

typedef struct _SAFEARRAYBOUND {
    ULONG cElements;
    LONG  lLbound;
} SAFEARRAYBOUND;

typedef struct _SAFEARRAY {
    USHORT         cDims;
    USHORT         fFeatures;
    ULONG          cbElements;
    ULONG          cLocks;
    PVOID          pvData;
    SAFEARRAYBOUND rgsabound[1];
} SAFEARRAY;

/* SAFEARRAY fFeatures. With FADF_HAVEVARTYPE the element VARTYPE is the
   DWORD right before the descriptor (what SafeArrayGetVartype reads). */
#define FADF_AUTO         0x0001
#define FADF_STATIC       0x0002
#define FADF_EMBEDDED     0x0004
#define FADF_FIXEDSIZE    0x0010
#define FADF_RECORD       0x0020
#define FADF_HAVEIID      0x0040
#define FADF_HAVEVARTYPE  0x0080
#define FADF_BSTR         0x0100
#define FADF_UNKNOWN      0x0200
#define FADF_DISPATCH     0x0400
#define FADF_VARIANT      0x0800

typedef struct _VARIANT VARIANT;
typedef VARIANT VARIANTARG;

/* A GUID / IID. */
typedef struct _EX_GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } EX_GUID;

/* Any COM object (IUnknown), through the slots this module calls. */
typedef struct _EX_UNKNOWN EX_UNKNOWN;
typedef struct _EX_UNKNOWN_VTBL {
    HRESULT (WINAPI *QueryInterface)(EX_UNKNOWN *self, const EX_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EX_UNKNOWN *self);
    ULONG   (WINAPI *Release)(EX_UNKNOWN *self);
} EX_UNKNOWN_VTBL;
struct _EX_UNKNOWN { const EX_UNKNOWN_VTBL *vtbl; };

/* IDispatch (only Invoke is called: the default "value" property). */
typedef struct _DISPPARAMS {
    VARIANTARG *rgvarg;
    DISPID     *rgdispidNamedArgs;
    UINT        cArgs;
    UINT        cNamedArgs;
} DISPPARAMS;
typedef struct _EX_DISPATCH EX_DISPATCH;
typedef struct _EX_DISPATCH_VTBL {
    HRESULT (WINAPI *QueryInterface)(EX_DISPATCH *self, const EX_GUID *iid, void **object);
    ULONG   (WINAPI *AddRef)(EX_DISPATCH *self);
    ULONG   (WINAPI *Release)(EX_DISPATCH *self);
    HRESULT (WINAPI *GetTypeInfoCount)(EX_DISPATCH *self, UINT *count);
    HRESULT (WINAPI *GetTypeInfo)(EX_DISPATCH *self, UINT index, LCID lcid, void **typeInfo);
    HRESULT (WINAPI *GetIDsOfNames)(EX_DISPATCH *self, const EX_GUID *iid, LPCOLESTR *names, UINT count,
                                    LCID lcid, DISPID *dispids);
    HRESULT (WINAPI *Invoke)(EX_DISPATCH *self, DISPID member, const EX_GUID *iid, LCID lcid, WORD flags,
                             DISPPARAMS *parameters, VARIANT *result, void *exceptionInfo, UINT *argumentError);
} EX_DISPATCH_VTBL;
struct _EX_DISPATCH { const EX_DISPATCH_VTBL *vtbl; };
#define DISPID_VALUE           0
#define DISPATCH_PROPERTYGET   2

/* VARIANT: 16 bytes. vt, three reserved words, then an 8-byte payload. */
struct _VARIANT {
    VARTYPE vt;
    WORD    wReserved1;
    WORD    wReserved2;
    WORD    wReserved3;
    union {
        LONGLONG      llVal;
        ULONGLONG     ullVal;
        LONG          lVal;
        ULONG         ulVal;
        BYTE          bVal;
        CHAR          cVal;
        SHORT         iVal;
        USHORT        uiVal;
        float         fltVal;
        double        dblVal;
        VARIANT_BOOL  boolVal;
        CY            cyVal;
        DATE          date;
        BSTR          bstrVal;
        EX_DISPATCH  *pdispVal;
        SAFEARRAY    *parray;
        SAFEARRAY   **pparray;
        LONGLONG     *pllVal;
        ULONGLONG    *pullVal;
        VARIANT      *pvarVal;
        DECIMAL      *pdecVal;
        PVOID         byref;
        struct { PVOID pvRecord; EX_UNKNOWN *pRecInfo; } record;
    } u;
};

/* NUMPARSE (oleauto.h) and the flags VarParseNumFromStr reports. */
typedef struct _NUMPARSE {
    INT   cDig;
    ULONG dwInFlags;
    ULONG dwOutFlags;
    INT   cchUsed;
    INT   nBaseShift;
    INT   nPwr10;
} NUMPARSE;
#define NUMPRS_STD      0x1FFF
#define NUMPRS_NEG      0x10000
#define NUMPRS_INEXACT  0x20000

/*---------------------------------------------------------------------------
  The genuine Windows 2000 oleaut32 routines this module calls
  (exoleaut_native.c). The first group are the exports the augmented
  oleaut32 redirects here; their ORDER is the contract with
  tools/augment_sysrepl_office.py (OLEAUT32_REDIRECTS): the original of
  entry N stays at ordinal EX_OLEAUT_FIRST_ALIAS_ORDINAL + N. Never reorder;
  append only, in both places. The second group are exports that are not
  redirected and are reached by name.
---------------------------------------------------------------------------*/
#define EX_OLEAUT_FIRST_ALIAS_ORDINAL 1100

typedef enum _EX_OLEAUT_NATIVE_ROUTINE {
    /* redirected: reached through the ordinal-only aliases */
    ExNativeVariantClear = 0,
    ExNativeVariantCopy,
    ExNativeVariantCopyInd,
    ExNativeVariantChangeType,
    ExNativeVariantChangeTypeEx,
    ExNativeSafeArrayCreate,
    ExNativeSafeArrayCreateEx,
    ExNativeSafeArrayCreateVector,
    ExNativeSafeArrayCreateVectorEx,
    ExNativeSafeArrayDestroy,
    ExNativeSafeArrayDestroyData,
    ExNativeSafeArrayCopy,
    ExNativeSafeArrayCopyData,
    ExNativeSafeArrayPutElement,
    ExNativeSafeArrayGetElement,
    ExNativeSafeArrayRedim,
    ExNativeSysAllocString,
    ExNativeSysAllocStringLen,
    ExNativeSysAllocStringByteLen,
    ExNativeSysReAllocString,
    ExNativeSysReAllocStringLen,
    ExNativeSysFreeString,
    ExNativeDispCallFunc,                   /* alias 1122 */
    ExOleautRedirectedRoutineCount,
    /* not redirected: reached by name */
    ExNativeVarParseNumFromStr = ExOleautRedirectedRoutineCount,
    ExNativeVarR8FromCy,
    ExNativeVarCyFromR8,
    ExNativeSafeArrayLock,
    ExNativeSafeArrayUnlock,
    ExNativeSafeArrayPtrOfIndex,
    ExNativeSafeArrayAllocDescriptorEx,
    ExNativeSafeArrayAllocDescriptor,
    ExNativeSafeArrayAllocData,
    ExNativeSafeArrayGetVartype,
    ExNativeSysStringByteLen,
    ExOleautNativeRoutineCount
} EX_OLEAUT_NATIVE_ROUTINE;

/* The genuine routine, or NULL when it cannot be reached safely (an
   oleaut32 that forwards the name here but lacks the alias). */
void *ExOleautNativeRoutine(EX_OLEAUT_NATIVE_ROUTINE routine);

/* Resolve every genuine routine once, at process attach (DllEntry). */
void ExOleautNativeInitialize(HMODULE thisModule);

/* Call the genuine routine `name` with the parenthesized `arguments`;
   `failure` is what to return when it cannot be reached. */
#define EX_NATIVE_ROUTINE(name)  ((PFN_##name)ExOleautNativeRoutine(ExNative##name))
#define EX_CALL_NATIVE(name, arguments, failure) \
    (EX_NATIVE_ROUTINE(name) != NULL ? EX_NATIVE_ROUTINE(name) arguments : (failure))

typedef HRESULT (WINAPI *PFN_VariantClear)(VARIANTARG *variant);
typedef HRESULT (WINAPI *PFN_VariantCopy)(VARIANTARG *destination, const VARIANTARG *source);
typedef HRESULT (WINAPI *PFN_VariantCopyInd)(VARIANT *destination, const VARIANTARG *source);
typedef HRESULT (WINAPI *PFN_VariantChangeType)(VARIANTARG *destination, const VARIANTARG *source,
                                                USHORT flags, VARTYPE type);
typedef HRESULT (WINAPI *PFN_VariantChangeTypeEx)(VARIANTARG *destination, const VARIANTARG *source, LCID lcid,
                                                  USHORT flags, VARTYPE type);
typedef SAFEARRAY *(WINAPI *PFN_SafeArrayCreate)(VARTYPE type, UINT dimensions, SAFEARRAYBOUND *bounds);
typedef SAFEARRAY *(WINAPI *PFN_SafeArrayCreateEx)(VARTYPE type, UINT dimensions, SAFEARRAYBOUND *bounds,
                                                   PVOID extra);
typedef SAFEARRAY *(WINAPI *PFN_SafeArrayCreateVector)(VARTYPE type, LONG lowerBound, ULONG elements);
typedef SAFEARRAY *(WINAPI *PFN_SafeArrayCreateVectorEx)(VARTYPE type, LONG lowerBound, ULONG elements,
                                                         PVOID extra);
typedef HRESULT (WINAPI *PFN_SafeArrayDestroy)(SAFEARRAY *array);
typedef HRESULT (WINAPI *PFN_SafeArrayDestroyData)(SAFEARRAY *array);
typedef HRESULT (WINAPI *PFN_SafeArrayCopy)(SAFEARRAY *source, SAFEARRAY **copy);
typedef HRESULT (WINAPI *PFN_SafeArrayCopyData)(SAFEARRAY *source, SAFEARRAY *destination);
typedef HRESULT (WINAPI *PFN_SafeArrayPutElement)(SAFEARRAY *array, LONG *indices, void *value);
typedef HRESULT (WINAPI *PFN_SafeArrayGetElement)(SAFEARRAY *array, LONG *indices, void *value);
typedef HRESULT (WINAPI *PFN_SafeArrayRedim)(SAFEARRAY *array, SAFEARRAYBOUND *newBound);
typedef BSTR    (WINAPI *PFN_SysAllocString)(LPCOLESTR text);
typedef BSTR    (WINAPI *PFN_SysAllocStringLen)(LPCOLESTR text, UINT characters);
typedef BSTR    (WINAPI *PFN_SysAllocStringByteLen)(LPCSTR bytes, UINT byteCount);
typedef INT     (WINAPI *PFN_SysReAllocString)(BSTR *string, LPCOLESTR text);
typedef INT     (WINAPI *PFN_SysReAllocStringLen)(BSTR *string, LPCOLESTR text, UINT characters);
typedef void    (WINAPI *PFN_SysFreeString)(BSTR string);
/* oaidl.h CALLCONV: CC_CDECL = 1, CC_STDCALL = 4 are the ones DispCallFunc takes. */
typedef int CALLCONV;
typedef HRESULT (WINAPI *PFN_DispCallFunc)(void *instance, ULONG_PTR vtableOffset, CALLCONV callingConvention,
                                           VARTYPE resultType, UINT argumentCount, VARTYPE *argumentTypes,
                                           VARIANTARG **arguments, VARIANT *result);
typedef HRESULT (WINAPI *PFN_VarParseNumFromStr)(LPCOLESTR text, LCID lcid, ULONG flags, NUMPARSE *numbers,
                                                 BYTE *digits);
typedef HRESULT (WINAPI *PFN_VarR8FromCy)(CY value, double *result);
typedef HRESULT (WINAPI *PFN_VarCyFromR8)(double value, CY *result);
typedef HRESULT (WINAPI *PFN_SafeArrayLock)(SAFEARRAY *array);
typedef HRESULT (WINAPI *PFN_SafeArrayUnlock)(SAFEARRAY *array);
typedef HRESULT (WINAPI *PFN_SafeArrayPtrOfIndex)(SAFEARRAY *array, LONG *indices, void **element);
typedef HRESULT (WINAPI *PFN_SafeArrayAllocDescriptorEx)(VARTYPE type, UINT dimensions, SAFEARRAY **array);
typedef HRESULT (WINAPI *PFN_SafeArrayAllocDescriptor)(UINT dimensions, SAFEARRAY **array);
typedef HRESULT (WINAPI *PFN_SafeArrayAllocData)(SAFEARRAY *array);
typedef HRESULT (WINAPI *PFN_SafeArrayGetVartype)(SAFEARRAY *array, VARTYPE *type);
typedef UINT    (WINAPI *PFN_SysStringByteLen)(BSTR string);

/*---------------------------------------------------------------------------
  Shared helpers.
---------------------------------------------------------------------------*/

/* TRUE when a VARTYPE's base type (modifier bits ignored) is VT_I8/VT_UI8. */
static __inline BOOL ExIsInt64BaseType(VARTYPE type)
{
    VARTYPE base = (VARTYPE)(type & VT_TYPEMASK);
    return base == VT_I8 || base == VT_UI8;
}

/* Windows XP's VARTYPE check for a VARIANT's own type (oleaut32 0x7712499a):
   VT_ARRAY / VT_BYREF are ignored; the base must be VT_I2..VT_DECIMAL,
   VT_I1..VT_UI8, VT_INT, VT_UINT or VT_RECORD. Any other bit (VT_VECTOR,
   VT_RESERVED) makes the type illegal. */
HRESULT ExXpValidateVartype(VARTYPE type);

/* Size in bytes of an array's data (XP's computation): 0xFFFFFFFF when it
   does not fit in 32 bits. */
ULONG ExOleautArrayDataSize(const SAFEARRAY *array);

/* What Windows 2000's own VariantClear / VariantCopy cannot handle: a
   64-bit integer VARIANT (by value, by reference, or an array of them), or
   an array of VARIANTs holding one (exoleaut_variant.c). */
BOOL ExOleautVariantHoldsInt64(const VARIANT *variant);
BOOL ExOleautArrayHoldsInt64Variants(const SAFEARRAY *array);

/* The Variant functions as Windows XP implements them (exoleaut_variant.c),
   for use inside the module: arrays of VARIANTs with 64-bit elements are
   cleared and copied through these. */
HRESULT WINAPI ExOleautVariantClear(VARIANTARG *variant);
HRESULT WINAPI ExOleautVariantCopy(VARIANTARG *destination, const VARIANTARG *source);
HRESULT WINAPI ExOleautVariantChangeTypeEx(VARIANTARG *destination, const VARIANTARG *source, LCID lcid,
                                           USHORT flags, VARTYPE type);

/* The SafeArray functions as Windows XP implements them (exoleaut_safearray.c). */
HRESULT WINAPI ExOleautSafeArrayDestroy(SAFEARRAY *array);
HRESULT WINAPI ExOleautSafeArrayCopy(SAFEARRAY *source, SAFEARRAY **copy);

/* The 64-bit conversions the Variant functions dispatch to (exoleaut_int64.c). */
HRESULT WINAPI ExOleautVarI8FromR4(float value, LONGLONG *result);
HRESULT WINAPI ExOleautVarI8FromR8(double value, LONGLONG *result);
HRESULT WINAPI ExOleautVarI8FromCy(CY value, LONGLONG *result);
HRESULT WINAPI ExOleautVarI8FromStr(LPCOLESTR text, LCID lcid, ULONG flags, LONGLONG *result);
HRESULT WINAPI ExOleautVarI8FromDec(const DECIMAL *value, LONGLONG *result);
HRESULT WINAPI ExOleautVarUI8FromR4(float value, ULONGLONG *result);
HRESULT WINAPI ExOleautVarUI8FromR8(double value, ULONGLONG *result);
HRESULT WINAPI ExOleautVarUI8FromCy(CY value, ULONGLONG *result);
HRESULT WINAPI ExOleautVarUI8FromStr(LPCOLESTR text, LCID lcid, ULONG flags, ULONGLONG *result);
HRESULT WINAPI ExOleautVarUI8FromDec(const DECIMAL *value, ULONGLONG *result);
HRESULT WINAPI ExOleautVarI2FromI8(LONGLONG value, SHORT *result);
HRESULT WINAPI ExOleautVarI2FromUI8(ULONGLONG value, SHORT *result);
HRESULT WINAPI ExOleautVarI4FromI8(LONGLONG value, LONG *result);
HRESULT WINAPI ExOleautVarI4FromUI8(ULONGLONG value, LONG *result);
HRESULT WINAPI ExOleautVarR4FromI8(LONGLONG value, float *result);
HRESULT WINAPI ExOleautVarR4FromUI8(ULONGLONG value, float *result);
HRESULT WINAPI ExOleautVarR8FromI8(LONGLONG value, double *result);
HRESULT WINAPI ExOleautVarR8FromUI8(ULONGLONG value, double *result);
HRESULT WINAPI ExOleautVarDateFromI8(LONGLONG value, DATE *result);
HRESULT WINAPI ExOleautVarDateFromUI8(ULONGLONG value, DATE *result);
HRESULT WINAPI ExOleautVarCyFromI8(LONGLONG value, CY *result);
HRESULT WINAPI ExOleautVarCyFromUI8(ULONGLONG value, CY *result);
HRESULT WINAPI ExOleautVarBstrFromI8(LONGLONG value, LCID lcid, ULONG flags, BSTR *result);
HRESULT WINAPI ExOleautVarBstrFromUI8(ULONGLONG value, LCID lcid, ULONG flags, BSTR *result);
HRESULT WINAPI ExOleautVarDecFromI8(LONGLONG value, DECIMAL *result);
HRESULT WINAPI ExOleautVarDecFromUI8(ULONGLONG value, DECIMAL *result);
HRESULT WINAPI ExOleautVarI1FromI8(LONGLONG value, CHAR *result);
HRESULT WINAPI ExOleautVarI1FromUI8(ULONGLONG value, CHAR *result);
HRESULT WINAPI ExOleautVarUI1FromI8(LONGLONG value, BYTE *result);
HRESULT WINAPI ExOleautVarUI2FromI8(LONGLONG value, USHORT *result);
HRESULT WINAPI ExOleautVarUI4FromI8(LONGLONG value, ULONG *result);
HRESULT WINAPI ExOleautVarUI4FromUI8(ULONGLONG value, ULONG *result);
HRESULT WINAPI ExOleautVarUI8FromI1(CHAR value, ULONGLONG *result);
HRESULT WINAPI ExOleautVarUI8FromI2(SHORT value, ULONGLONG *result);

/* XP's VariantChangeTypeEx maps VARIANT_NOUSEROVERRIDE and VARIANT_USE_NLS
   onto the LOCALE_* flags of the string conversions (and nothing else). */
static __inline ULONG ExStringConversionFlags(USHORT variantFlags)
{
    return ((((ULONG)variantFlags & 0xFFFCUL) << 8 | ((ULONG)variantFlags & 0x80UL)) << 21);
}

/* Small freestanding memory helpers. */
static __inline void ExCopyBytes(void *to, const void *from, SIZE_T count)
{
    BYTE *target = (BYTE *)to;
    const BYTE *source = (const BYTE *)from;
    while (count-- != 0) *target++ = *source++;
}
static __inline void ExZeroBytes(void *to, SIZE_T count)
{
    BYTE *target = (BYTE *)to;
    while (count-- != 0) *target++ = 0;
}

#endif /* EXOLEAUT_PRIVATE_H */
