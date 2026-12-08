/*===========================================================================
  exoleaut_variant.c -- Windows XP's VARIANT functions for the 64-bit
                        integer types: VariantClear, VariantCopy,
                        VariantCopyInd, VariantChangeType and
                        VariantChangeTypeEx.

  WHAT WINDOWS 2000 GETS WRONG
  ----------------------------
  Windows 2000's oleaut32 checks every VARIANT type against a list that has
  no VT_I8 / VT_UI8 (oleaut32 2.40 0x779ddb30; Windows XP added both,
  0x7712499a). So on Windows 2000
    * VariantClear refuses a VT_I8/VT_UI8 VARIANT (DISP_E_BADVARTYPE) --
      a plain value, a reference to one, or a SAFEARRAY of them, which is
      then never freed;
    * VariantCopy and VariantCopyInd refuse them as source, and refuse to
      overwrite one (they clear the destination first);
    * VariantChangeType(Ex) has no conversion to or from them at all;
    * every routine that clears or copies the elements of a SAFEARRAY of
      VARIANTs fails on (or leaks) the 64-bit ones in it.
  Office 2010's SharePoint Workspace clears a VT_UI8 VARIANT at start-up and
  treats the refusal as fatal.

  HOW THIS MODULE FIXES IT
  ------------------------
  The augmented oleaut32 redirects these exports here (the originals stay
  reachable, see exoleaut_native.c). Each one first decides whether the
  request involves a 64-bit integer anywhere -- in the value itself, behind
  a reference, inside an array of VARIANTs, or in the destination it is
  about to overwrite. If not, the request goes to the genuine Windows 2000
  routine unchanged, so every existing program keeps exactly the behaviour
  it always had. If so, the request is carried out the way Windows XP's
  oleaut32 5.1.2600.5512 does it (reverse-engineered with Ghidra; the
  addresses below are XP's), using the genuine Windows 2000 routines for
  every part that does not involve a 64-bit value.
===========================================================================*/
#include "exoleaut_private.h"

/*===========================================================================
  Which VARIANTs Windows 2000 cannot handle.
===========================================================================*/

/* Windows XP's VARTYPE check (0x7712499a): VT_ARRAY / VT_BYREF are ignored;
   the base type must be VT_I2..VT_DECIMAL, VT_I1..VT_UINT or VT_RECORD. Any
   other bit (VT_VECTOR, VT_RESERVED) makes the type illegal. */
HRESULT ExXpValidateVartype(VARTYPE type)
{
    if ((type & (VT_ARRAY | VT_BYREF)) != 0) type = (VARTYPE)(type & ~(VT_ARRAY | VT_BYREF));
    if ((type >= VT_I2 && type <= VT_DECIMAL) || (type >= VT_I1 && type <= VT_UINT) || type == VT_RECORD)
        return S_OK;
    return DISP_E_BADVARTYPE;
}

/* Size in bytes of an array's data: cbElements times the element count of
   every dimension, 0xFFFFFFFF when the product does not fit in 32 bits --
   XP's computation (0x77124e29), which stops at the first overflowing
   step. */
ULONG ExOleautArrayDataSize(const SAFEARRAY *array)
{
    ULONGLONG size;
    USHORT dimension;
    if (array->cDims == 0) return 0;
    size = array->cbElements;
    for (dimension = 0; dimension < array->cDims; dimension++) {
        size *= array->rgsabound[dimension].cElements;
        if (size > 0xFFFFFFFFULL) return 0xFFFFFFFFUL;
    }
    return (ULONG)size;
}

/* TRUE for an array whose elements oleaut32 treats as VARIANTs (it checks
   the BSTR, UNKNOWN and DISPATCH features first, then VARIANT) and of which
   at least one holds a 64-bit integer. */
BOOL ExOleautArrayHoldsInt64Variants(const SAFEARRAY *array)
{
    const VARIANT *element;
    ULONG size, count;

    if (array == NULL || array->pvData == NULL || array->cbElements == 0) return FALSE;
    if ((array->fFeatures & (FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH)) != 0) return FALSE;
    if ((array->fFeatures & FADF_VARIANT) == 0) return FALSE;
    size = ExOleautArrayDataSize(array);
    if (size == 0xFFFFFFFFUL) return FALSE;
    for (count = size / array->cbElements, element = (const VARIANT *)array->pvData; count != 0; count--, element++)
        if (ExOleautVariantHoldsInt64(element)) return TRUE;
    return FALSE;
}

/* TRUE when a VARIANT is a 64-bit integer (by value, by reference, or an
   array of them), or an array of VARIANTs holding one: the VARIANTs that
   Windows 2000's VariantClear and VariantCopy cannot handle. */
BOOL ExOleautVariantHoldsInt64(const VARIANT *variant)
{
    if (ExIsInt64BaseType(variant->vt)) return TRUE;
    if (variant->vt == (VT_ARRAY | VT_VARIANT)) return ExOleautArrayHoldsInt64Variants(variant->u.parray);
    return FALSE;
}

/*===========================================================================
  VariantClear (XP 0x771248f0)
===========================================================================*/
HRESULT WINAPI ExOleautVariantClear(VARIANTARG *variant)
{
    VARTYPE type = variant->vt;
    HRESULT hr;

    if (!ExOleautVariantHoldsInt64(variant))
        return EX_CALL_NATIVE(VariantClear, (variant), E_UNEXPECTED);

    /* A 64-bit integer by value or by reference owns nothing; an array
       (not a reference to one) is destroyed. */
    hr = ExXpValidateVartype(type);
    if (EX_FAILED(hr)) return hr;
    if ((type & (VT_ARRAY | VT_BYREF)) == VT_ARRAY) {
        hr = ExOleautSafeArrayDestroy(variant->u.parray);
        if (EX_FAILED(hr)) return hr;
    }
    variant->vt = VT_EMPTY;
    return S_OK;
}

/*===========================================================================
  VariantCopy (XP 0x77124cfd)
===========================================================================*/
HRESULT WINAPI ExOleautVariantCopy(VARIANTARG *destination, const VARIANTARG *source)
{
    VARTYPE type = source->vt;
    BOOL sourceHoldsInt64 = ExOleautVariantHoldsInt64(source);
    HRESULT hr;

    if (!sourceHoldsInt64 && (destination == source || !ExOleautVariantHoldsInt64(destination)))
        return EX_CALL_NATIVE(VariantCopy, (destination, source), E_UNEXPECTED);

    /* XP's order: check the source, nothing to do in place, clear the
       destination, copy. */
    if (type > VT_BOOL) {
        hr = ExXpValidateVartype(type);
        if (EX_FAILED(hr)) return hr;
    }
    if (destination == source) return S_OK;
    hr = ExOleautVariantClear(destination);
    if (EX_FAILED(hr)) return hr;

    /* Only the destination needed XP's handling: it is VT_EMPTY now, and
       Windows 2000 copies the source exactly as XP would. */
    if (!sourceHoldsInt64) return EX_CALL_NATIVE(VariantCopy, (destination, source), E_UNEXPECTED);

    if ((type & (VT_ARRAY | VT_BYREF)) == VT_ARRAY) {
        hr = ExOleautSafeArrayCopy(source->u.parray, &destination->u.parray);
        if (EX_FAILED(hr)) return hr;
        destination->vt = type;
        return S_OK;
    }
    /* A 64-bit integer by value or by reference: the VARIANT as it is. */
    ExCopyBytes(destination, source, sizeof(VARIANT));
    return S_OK;
}

/*===========================================================================
  VariantCopyInd (XP 0x77124db0)
===========================================================================*/

/* TRUE when copying what a VT_BYREF VARIANT refers to involves a 64-bit
   integer: a referenced VT_I8/VT_UI8 (or array of them), a referenced
   VARIANT that holds one (directly or through one more reference), or a
   referenced array of VARIANTs holding one. A VARIANT referring to another
   VT_BYREF|VT_VARIANT is refused by both Windows versions alike. */
static BOOL ReferenceHoldsInt64(const VARIANT *reference)
{
    VARTYPE base = (VARTYPE)(reference->vt & ~VT_BYREF);
    if (ExIsInt64BaseType(reference->vt)) return TRUE;
    if (base == VT_VARIANT) {
        const VARIANT *inner = reference->u.pvarVal;
        if (inner->vt == (VT_BYREF | VT_VARIANT)) return FALSE;
        return (inner->vt & VT_BYREF) ? ReferenceHoldsInt64(inner) : ExOleautVariantHoldsInt64(inner);
    }
    if (base == (VT_ARRAY | VT_VARIANT)) return ExOleautArrayHoldsInt64Variants(*reference->u.pparray);
    return FALSE;
}

HRESULT WINAPI ExOleautVariantCopyInd(VARIANT *destination, const VARIANTARG *source)
{
    VARTYPE type = source->vt, base;
    BOOL sourceHoldsInt64, destinationHoldsInt64;
    HRESULT hr;

    if ((type & VT_BYREF) == 0) return ExOleautVariantCopy(destination, source);

    sourceHoldsInt64 = ReferenceHoldsInt64(source);
    destinationHoldsInt64 = destination != source && ExOleautVariantHoldsInt64(destination);
    if (!sourceHoldsInt64 && !destinationHoldsInt64)
        return EX_CALL_NATIVE(VariantCopyInd, (destination, source), E_UNEXPECTED);

    if (destination != source) {
        hr = ExOleautVariantClear(destination);
        if (EX_FAILED(hr)) return hr;
    }
    /* Only the destination needed XP's handling; it is VT_EMPTY now. */
    if (!sourceHoldsInt64) return EX_CALL_NATIVE(VariantCopyInd, (destination, source), E_UNEXPECTED);

    base = (VARTYPE)(type & ~VT_BYREF);
    if (base == VT_I8 || base == VT_UI8) {
        LONGLONG value = *source->u.pllVal;        /* read before the store: the two may be one VARIANT */
        destination->u.llVal = value;
        destination->vt = base;
        return S_OK;
    }
    if (base == VT_VARIANT) {
        const VARIANT *inner = source->u.pvarVal;
        if (inner->vt == (VT_BYREF | VT_VARIANT)) return E_INVALIDARG;
        hr = ExOleautVariantCopyInd(destination, inner);
        return EX_FAILED(hr) ? hr : S_OK;
    }
    if ((base & VT_ARRAY) == 0) return E_INVALIDARG;
    /* A referenced array: copied whole. */
    {
        SAFEARRAY *array = *source->u.pparray;
        hr = ExOleautSafeArrayCopy(array, &destination->u.parray);
        if (EX_FAILED(hr)) return hr;
        destination->vt = base;
        return S_OK;
    }
}

/*===========================================================================
  VariantChangeType / VariantChangeTypeEx (XP 0x77126bbb / 0x77126aa6)
===========================================================================*/

/* The value VariantChangeTypeEx is converting, once references are
   followed: its type, and a VARIANT laid out like one holding it (the
   original VARIANT, the one referred to, the value property fetched from an
   object, or a local copy of a referenced scalar). */
typedef struct _EX_SOURCE_VALUE {
    VARTYPE        type;
    const VARIANT *variant;
    VARIANT        referencedCopy;
} EX_SOURCE_VALUE;

/* XP's VT_DISPATCH row: the targets for which an object is converted
   through its value property (DISPID_VALUE). */
static BOOL ConvertsThroughValueProperty(VARTYPE type)
{
    return (type >= VT_I2 && type <= VT_BSTR) || type == VT_BOOL || type == VT_DECIMAL ||
           (type >= VT_I1 && type <= VT_UINT);
}

/* XP's 0x77171737: fetch an object's value property. A failure, or a value
   that is itself an object, is reported (the caller turns it into
   DISP_E_TYPEMISMATCH). */
static HRESULT FetchValueProperty(EX_DISPATCH *object, LCID lcid, VARIANT *value)
{
    static const EX_GUID NullIid = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    DISPPARAMS noArguments = { NULL, NULL, 0, 0 };
    HRESULT hr;

    value->vt = VT_EMPTY;
    if (object == NULL) return DISP_E_TYPEMISMATCH;
    hr = object->vtbl->Invoke(object, DISPID_VALUE, &NullIid, lcid, DISPATCH_PROPERTYGET, &noArguments, value,
                              NULL, NULL);
    if (EX_FAILED(hr)) return hr;
    if (value->vt != VT_DISPATCH) return hr;
    ExOleautVariantClear(value);
    return DISP_E_TYPEMISMATCH;
}

/* Bytes of a value of base type `type` stored by reference. */
static ULONG ReferencedValueSize(VARTYPE type)
{
    switch (type) {
    case VT_I1: case VT_UI1:                                  return 1;
    case VT_I2: case VT_BOOL: case VT_UI2:                    return 2;
    case VT_R8: case VT_CY: case VT_DATE: case VT_I8: case VT_UI8: return 8;
    default:                                                  return 4;   /* 32-bit values and pointers */
    }
}

/* Follow what XP's conversion loop follows before converting (the default
   case 0x77136bea and the VT_DISPATCH row): references -- to a scalar, a
   DECIMAL, an array or a VARIANT -- and objects (through their value
   property, into *fetched, which the caller clears). */
static HRESULT ResolveSource(const VARIANT *source, LCID lcid, USHORT flags, VARTYPE type, VARIANT *fetched,
                             EX_SOURCE_VALUE *value)
{
    const VARIANT *current = source;
    VARTYPE currentType = source->vt;
    HRESULT hr;

    for (;;) {
        if (currentType == VT_DISPATCH && ConvertsThroughValueProperty(type)) {
            if ((flags & VARIANT_NOVALUEPROP) != 0) return DISP_E_TYPEMISMATCH;
            if (FetchValueProperty(current->u.pdispVal, lcid, fetched) != S_OK) return DISP_E_TYPEMISMATCH;
            current = fetched;
            currentType = fetched->vt;
            continue;
        }
        if ((currentType & VT_BYREF) != 0 && currentType >= VT_VARIANT) {
            const void *referenced;
            VARTYPE base;
            hr = ExXpValidateVartype(currentType);
            if (EX_FAILED(hr)) return hr;
            referenced = current->u.byref;
            base = (VARTYPE)(currentType & ~VT_BYREF);
            if (referenced == NULL) return DISP_E_TYPEMISMATCH;
            if (base == VT_VARIANT) {
                current = (const VARIANT *)referenced;
                if (current->vt == (VT_BYREF | VT_VARIANT)) return E_INVALIDARG;
                currentType = current->vt;
                continue;
            }
            ExZeroBytes(&value->referencedCopy, sizeof(VARIANT));
            if (base == VT_DECIMAL) {
                ExCopyBytes(&value->referencedCopy, referenced, sizeof(DECIMAL));
            } else if ((base & VT_ARRAY) != 0) {
                value->referencedCopy.u.parray = *(SAFEARRAY *const *)referenced;
            } else {
                ExCopyBytes(&value->referencedCopy.u, referenced, ReferencedValueSize(base));
            }
            value->referencedCopy.vt = base;
            value->type = base;
            value->variant = &value->referencedCopy;
            /* A reference to an object is converted through its value
               property like the object itself. */
            if (base == VT_DISPATCH && ConvertsThroughValueProperty(type)) {
                current = &value->referencedCopy;
                currentType = base;
                continue;
            }
            return S_OK;
        }
        value->type = currentType;
        value->variant = current;
        return S_OK;
    }
}

/* Store a 64-bit integer, sign- or zero-extending from 32 bits. */
static HRESULT StoreSigned(LONGLONG value, VARIANT *result)    { result->u.llVal = value; return S_OK; }
static HRESULT StoreUnsigned(ULONGLONG value, VARIANT *result) { result->u.ullVal = value; return S_OK; }

/* XP's range check for a converted DATE (0x77171700). */
static HRESULT CheckDateRange(double date)
{
    if (!(date < 2958466.0) || !(date > -657435.0)) return DISP_E_OVERFLOW;
    return S_OK;
}

/* Convert a value to VT_I8 (XP's VT_I8 column of the conversion table). */
static HRESULT ConvertToI8(const VARIANT *value, VARTYPE sourceType, LCID lcid, ULONG stringFlags, VARIANT *result)
{
    switch (sourceType) {
    case VT_EMPTY:   return StoreSigned(0, result);
    case VT_I2:      return StoreSigned(value->u.iVal, result);
    case VT_I4:      return StoreSigned(value->u.lVal, result);
    case VT_R4:      return ExOleautVarI8FromR4(value->u.fltVal, &result->u.llVal);
    case VT_R8:      return ExOleautVarI8FromR8(value->u.dblVal, &result->u.llVal);
    case VT_CY:      return ExOleautVarI8FromCy(value->u.cyVal, &result->u.llVal);
    case VT_DATE:    return ExOleautVarI8FromR8(value->u.date, &result->u.llVal);
    case VT_BSTR:    return ExOleautVarI8FromStr(value->u.bstrVal, lcid, stringFlags, &result->u.llVal);
    case VT_BOOL:    return StoreSigned(value->u.boolVal, result);
    case VT_DECIMAL: return ExOleautVarI8FromDec((const DECIMAL *)value, &result->u.llVal);
    case VT_I1:      return StoreSigned(value->u.cVal, result);
    case VT_UI1:     return StoreSigned(value->u.bVal, result);
    case VT_UI2:     return StoreSigned(value->u.uiVal, result);
    case VT_UI4:
    case VT_UINT:    return StoreUnsigned(value->u.ulVal, result);
    case VT_I8:
    case VT_UI8:     return StoreSigned(value->u.llVal, result);   /* the 64 bits as they are */
    default:         return DISP_E_TYPEMISMATCH;                    /* no conversion (VT_INT included, as on XP) */
    }
}

/* Convert a value to VT_UI8 (XP's VT_UI8 column). */
static HRESULT ConvertToUI8(const VARIANT *value, VARTYPE sourceType, LCID lcid, ULONG stringFlags, VARIANT *result)
{
    switch (sourceType) {
    case VT_EMPTY:   return StoreUnsigned(0, result);
    case VT_I2:      return ExOleautVarUI8FromI2(value->u.iVal, &result->u.ullVal);
    case VT_I4:      if (value->u.lVal < 0) return DISP_E_OVERFLOW;
                     return StoreUnsigned((ULONG)value->u.lVal, result);
    case VT_R4:      return ExOleautVarUI8FromR4(value->u.fltVal, &result->u.ullVal);
    case VT_R8:      return ExOleautVarUI8FromR8(value->u.dblVal, &result->u.ullVal);
    case VT_CY:      return ExOleautVarUI8FromCy(value->u.cyVal, &result->u.ullVal);
    case VT_DATE:    return ExOleautVarUI8FromR8(value->u.date, &result->u.ullVal);
    case VT_BSTR:    return ExOleautVarUI8FromStr(value->u.bstrVal, lcid, stringFlags, &result->u.ullVal);
    case VT_BOOL:    return StoreSigned(value->u.boolVal, result);  /* VARIANT_TRUE -> all ones, as on XP */
    case VT_DECIMAL: return ExOleautVarUI8FromDec((const DECIMAL *)value, &result->u.ullVal);
    case VT_I1:      return ExOleautVarUI8FromI1(value->u.cVal, &result->u.ullVal);
    case VT_UI1:     return StoreUnsigned(value->u.bVal, result);
    case VT_UI2:     return StoreUnsigned(value->u.uiVal, result);
    case VT_UI4:
    case VT_UINT:    return StoreUnsigned(value->u.ulVal, result);
    case VT_I8:
    case VT_UI8:     return StoreSigned(value->u.llVal, result);    /* the 64 bits as they are */
    default:         return DISP_E_TYPEMISMATCH;
    }
}

/* Convert a VT_I8 value (XP's VT_I8 row). */
static HRESULT ConvertFromI8(LONGLONG value, VARTYPE type, LCID lcid, ULONG stringFlags, VARIANT *result)
{
    switch (type) {
    case VT_EMPTY:
    case VT_NULL:    return S_OK;
    case VT_I2:      return ExOleautVarI2FromI8(value, &result->u.iVal);
    case VT_I4:
    case VT_INT:     return ExOleautVarI4FromI8(value, &result->u.lVal);
    case VT_R4:      return ExOleautVarR4FromI8(value, &result->u.fltVal);
    case VT_R8:      return ExOleautVarR8FromI8(value, &result->u.dblVal);
    case VT_CY:      return ExOleautVarCyFromI8(value, &result->u.cyVal);
    case VT_DATE:    ExOleautVarR8FromI8(value, &result->u.date);
                     return CheckDateRange(result->u.date);
    case VT_BSTR:    return ExOleautVarBstrFromI8(value, lcid, stringFlags, &result->u.bstrVal);
    case VT_BOOL:    result->u.boolVal = value != 0 ? VARIANT_TRUE : VARIANT_FALSE; return S_OK;
    case VT_DECIMAL: return ExOleautVarDecFromI8(value, (DECIMAL *)result);
    case VT_I1:      return ExOleautVarI1FromI8(value, &result->u.cVal);
    case VT_UI1:     return ExOleautVarUI1FromI8(value, &result->u.bVal);
    case VT_UI2:     return ExOleautVarUI2FromI8(value, &result->u.uiVal);
    case VT_UI4:
    case VT_UINT:    return ExOleautVarUI4FromI8(value, &result->u.ulVal);
    case VT_I8:
    case VT_UI8:     return StoreSigned(value, result);             /* the 64 bits as they are */
    default:         return DISP_E_TYPEMISMATCH;
    }
}

/* Convert a VT_UI8 value (XP's VT_UI8 row; to UI1 and UI2 XP uses its I8
   routines, which test the same bits). */
static HRESULT ConvertFromUI8(ULONGLONG value, VARTYPE type, LCID lcid, ULONG stringFlags, VARIANT *result)
{
    switch (type) {
    case VT_EMPTY:
    case VT_NULL:    return S_OK;
    case VT_I2:      return ExOleautVarI2FromUI8(value, &result->u.iVal);
    case VT_I4:
    case VT_INT:     return ExOleautVarI4FromUI8(value, &result->u.lVal);
    case VT_R4:      return ExOleautVarR4FromUI8(value, &result->u.fltVal);
    case VT_R8:      return ExOleautVarR8FromUI8(value, &result->u.dblVal);
    case VT_CY:      return ExOleautVarCyFromUI8(value, &result->u.cyVal);
    case VT_DATE:    ExOleautVarR8FromUI8(value, &result->u.date);
                     return CheckDateRange(result->u.date);
    case VT_BSTR:    return ExOleautVarBstrFromUI8(value, lcid, stringFlags, &result->u.bstrVal);
    case VT_BOOL:    result->u.boolVal = value != 0 ? VARIANT_TRUE : VARIANT_FALSE; return S_OK;
    case VT_DECIMAL: return ExOleautVarDecFromUI8(value, (DECIMAL *)result);
    case VT_I1:      return ExOleautVarI1FromUI8(value, &result->u.cVal);
    case VT_UI1:     return ExOleautVarUI1FromI8((LONGLONG)value, &result->u.bVal);
    case VT_UI2:     return ExOleautVarUI2FromI8((LONGLONG)value, &result->u.uiVal);
    case VT_UI4:
    case VT_UINT:    return ExOleautVarUI4FromUI8(value, &result->u.ulVal);
    case VT_I8:
    case VT_UI8:     return StoreUnsigned(value, result);           /* the 64 bits as they are */
    default:         return DISP_E_TYPEMISMATCH;
    }
}

/* A conversion XP's table has no entry for (its default case 0x77136bea,
   after references are followed): an illegal source type is
   DISP_E_BADVARTYPE, everything else DISP_E_TYPEMISMATCH. */
static HRESULT NoConversion(VARTYPE sourceType)
{
    if (sourceType >= VT_VARIANT) {
        HRESULT hr = ExXpValidateVartype(sourceType);
        if (EX_FAILED(hr)) return hr;
    }
    return DISP_E_TYPEMISMATCH;
}

/* TRUE for a source/target type pair XP's table converts (rows and
   columns VT_I8 / VT_UI8; the table only covers plain types below 24). */
static BOOL IsTableType(VARTYPE type) { return type <= VT_UINT; }

/* The conversion itself, once the source is resolved, into `result`. */
static HRESULT ConvertResolvedValue(const EX_SOURCE_VALUE *value, LCID lcid, USHORT flags, VARTYPE type,
                                    VARIANT *result)
{
    ULONG stringFlags = ExStringConversionFlags(flags);

    /* No 64-bit integer in this conversion (the 64-bit part was the
       destination, or an object's value property): Windows 2000 converts it
       exactly as XP would. */
    if (!ExIsInt64BaseType(value->type) && !ExIsInt64BaseType(type))
        return EX_CALL_NATIVE(VariantChangeTypeEx, (result, value->variant, lcid, flags, type), E_UNEXPECTED);

    if (!IsTableType(value->type) || !IsTableType(type)) return NoConversion(value->type);
    if (value->type == VT_I8)  return ConvertFromI8(value->variant->u.llVal, type, lcid, stringFlags, result);
    if (value->type == VT_UI8) return ConvertFromUI8(value->variant->u.ullVal, type, lcid, stringFlags, result);
    if (type == VT_I8) {
        HRESULT hr = ConvertToI8(value->variant, value->type, lcid, stringFlags, result);
        return hr == DISP_E_TYPEMISMATCH ? NoConversion(value->type) : hr;
    }
    {
        HRESULT hr = ConvertToUI8(value->variant, value->type, lcid, stringFlags, result);
        return hr == DISP_E_TYPEMISMATCH ? NoConversion(value->type) : hr;
    }
}

/* TRUE when VariantChangeTypeEx must take XP's path: a 64-bit integer as
   target, as (resolved) source or as the destination's current value, or
   an object whose value property may turn out to be one. */
static BOOL ChangeTypeInvolvesInt64(const VARIANT *destination, const VARIANT *source, VARTYPE type)
{
    const VARIANT *current = source;
    if (ExIsInt64BaseType(type)) return TRUE;
    if (destination != source && ExOleautVariantHoldsInt64(destination)) return TRUE;
    for (;;) {
        VARTYPE currentType = current->vt;
        if (ExIsInt64BaseType(currentType)) return TRUE;
        if (currentType == VT_DISPATCH && ConvertsThroughValueProperty(type)) return TRUE;
        if (currentType == (VT_BYREF | VT_DISPATCH) && current->u.byref != NULL && ConvertsThroughValueProperty(type))
            return TRUE;
        if (currentType == (VT_BYREF | VT_VARIANT) && current->u.pvarVal != NULL &&
            current->u.pvarVal->vt != (VT_BYREF | VT_VARIANT)) {
            current = current->u.pvarVal;
            continue;
        }
        return FALSE;
    }
}

HRESULT WINAPI ExOleautVariantChangeTypeEx(VARIANTARG *destination, const VARIANTARG *source, LCID lcid,
                                           USHORT flags, VARTYPE type)
{
    EX_SOURCE_VALUE value;
    VARIANT result, fetched;
    HRESULT hr;

    if (destination == NULL || source == NULL) return E_INVALIDARG;
    if (!ChangeTypeInvolvesInt64(destination, source, type))
        return EX_CALL_NATIVE(VariantChangeTypeEx, (destination, source, lcid, flags, type), E_UNEXPECTED);

    /* 1. The requested type (XP 0x77126ac5 and 0x771256e3). */
    if (type > VT_BOOL) {
        hr = ExXpValidateVartype(type);
        if (EX_FAILED(hr)) return hr;
        if ((type & (VT_ARRAY | VT_BYREF)) != 0) {
            if (type == source->vt && (type & (VT_ARRAY | VT_BYREF)) == (VT_ARRAY | VT_BYREF))
                return ExOleautVariantCopy(destination, source);
            if (type != (VT_ARRAY | VT_UI1)) return DISP_E_TYPEMISMATCH;
        }
    }

    /* 2. Follow references and objects, then convert into a temporary. */
    ExZeroBytes(&result, sizeof(result));
    ExZeroBytes(&fetched, sizeof(fetched));
    hr = ResolveSource(source, lcid, flags, type, &fetched, &value);
    if (EX_SUCCEEDED(hr)) hr = ConvertResolvedValue(&value, lcid, flags, type, &result);
    if (EX_FAILED(hr)) {
        ExOleautVariantClear(&fetched);
        return hr;
    }

    /* 3. XP's store (0x77126b3c): the destination's old value is released
       only now, so a destination that is also the source still held it
       during the conversion. */
    result.vt = type;
    if (destination->vt >= VT_BSTR) {
        hr = ExOleautVariantClear(destination);
        if (EX_FAILED(hr)) {
            ExOleautVariantClear(&result);
            ExOleautVariantClear(&fetched);
            return hr;
        }
    }
    ExCopyBytes(destination, &result, sizeof(VARIANT));
    if (fetched.vt >= VT_BSTR) ExOleautVariantClear(&fetched);
    return S_OK;
}

HRESULT WINAPI ExOleautVariantChangeType(VARIANTARG *destination, const VARIANTARG *source, USHORT flags,
                                         VARTYPE type)
{
    /* XP and Windows 2000 alike: VariantChangeTypeEx for the user's locale. */
    return ExOleautVariantChangeTypeEx(destination, source, LOCALE_USER_DEFAULT, flags, type);
}
