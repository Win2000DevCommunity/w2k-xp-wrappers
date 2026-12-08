/*===========================================================================
  exoleaut_safearray.c -- Windows XP's SAFEARRAY functions for the 64-bit
                          integer types.

  Three things Windows XP's oleaut32 does with SAFEARRAYs that Windows
  2000's does not:

  1. Arrays OF 64-bit integers. XP's element-type table (0x771250d3) knows
     VT_I8 / VT_UI8 (8 bytes) and VT_INT_PTR / VT_UINT_PTR (4 bytes on
     x86); Windows 2000's SafeArrayCreate* refuse them (NULL). Here they are
     created exactly as XP creates them -- a descriptor recording the
     element type (FADF_HAVEVARTYPE), no other feature -- from the genuine
     Windows 2000 primitives (SafeArrayAllocDescriptorEx and
     SafeArrayAllocData, which accept any type). A vector (one block for
     descriptor and data, FADF_CREATEVECTOR) is made by Windows 2000's own
     SafeArrayCreateVector(Ex) for a type of the same size, then given the
     element type XP records. Every other routine already handles such
     arrays: no element of them needs releasing, copying them is a plain
     memory copy.

  2. Arrays of VARIANTs that HOLD 64-bit integers. Windows 2000 releases and
     copies the elements of an array of VARIANTs with its own VariantClear
     and VariantCopy, which refuse VT_I8/VT_UI8: copying such an array
     fails, putting or getting such an element fails, and destroying it
     leaks every array of 64-bit integers stored in it. For those arrays
     the routines below do what XP does, with XP's VariantClear and
     VariantCopy (exoleaut_variant.c) for the elements and the genuine
     Windows 2000 routines for everything else (locks, memory, bounds).

  3. The element type of EVERY vector. XP's SafeArrayCreateVector
     (0x771251e9) records the element type of each vector it makes
     (FADF_HAVEVARTYPE and the type, whatever the type); Windows 2000's
     records none, so SafeArrayGetVartype fails on its vectors
     (E_INVALIDARG) and SafeArrayCopy turns them into arrays that record no
     type either. (Windows 2000's SafeArrayCreateVectorEx already records
     the type as XP's does.) Here every vector from SafeArrayCreateVector
     records its type.

  Requests that involve none of these go to the genuine Windows 2000
  routines unchanged. Addresses below are XP SP3 oleaut32 5.1.2600.5512's.
===========================================================================*/
#include "exoleaut_private.h"

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

/* VARTYPEs that exist only as SAFEARRAY element types (wtypes.h). */
#define VT_INT_PTR   37
#define VT_UINT_PTR  38

/* XP SafeArrayCopy keeps these features of the source (0xCFE8): the element
   kind (BSTR / UNKNOWN / DISPATCH / VARIANT / RECORD / HAVEIID /
   HAVEVARTYPE) but not how the source's memory was obtained (AUTO, STATIC,
   EMBEDDED, FIXEDSIZE, CREATEVECTOR, ...). */
#define XP_COPIED_FEATURES  0xCFE8

/* The element type a descriptor records (FADF_HAVEVARTYPE): the DWORD just
   before the descriptor, read and written as a VARTYPE. */
#define RECORDED_VARTYPE(array)  (((DWORD *)(array))[-1])

/* An array whose elements oleaut32 releases and copies as VARIANTs: it
   checks BSTR, then UNKNOWN / DISPATCH, then VARIANT. */
static BOOL HasVariantElements(const SAFEARRAY *array)
{
    return (array->fFeatures & (FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH)) == 0 &&
           (array->fFeatures & FADF_VARIANT) != 0;
}

/* XP's ReleaseResources for an array of VARIANTs (0x77124f03): clear every
   element in order, whatever each clear returns. */
static void ClearVariantElements(VARIANT *elements, ULONG count)
{
    for (; count != 0; count--, elements++) ExOleautVariantClear(elements);
}

/*===========================================================================
  Creation (XP 0x7712aa55, 0x77169c6b, 0x771251e9, 0x77169b1f)
===========================================================================*/

/* The element types Windows 2000 refuses and XP accepts, with their size;
   the stand-in is a Windows 2000 type of the same size and no features,
   used to have Windows 2000 build a vector. */
static BOOL IsXpOnlyElementType(VARTYPE type, ULONG *elementSize, VARTYPE *standIn)
{
    switch (type) {
    case VT_I8:
    case VT_UI8:      *elementSize = 8; *standIn = VT_R8; return TRUE;
    case VT_INT_PTR:
    case VT_UINT_PTR: *elementSize = 4; *standIn = VT_I4; return TRUE;
    default:          return FALSE;
    }
}

/* XP's SafeArrayCreate for such a type: a descriptor recording the type,
   the bounds in reverse order (the caller's last dimension first), the
   data, all through Windows 2000's own allocation routines. */
static SAFEARRAY *CreateXpOnlyArray(VARTYPE type, ULONG elementSize, UINT dimensions, const SAFEARRAYBOUND *bounds)
{
    SAFEARRAY *array;
    UINT dimension;

    if (bounds == NULL || dimensions == 0 || dimensions > 0xFFFF) return NULL;
    if (EX_FAILED(EX_CALL_NATIVE(SafeArrayAllocDescriptorEx, (type, dimensions, &array), E_UNEXPECTED))) return NULL;
    array->cDims = (USHORT)dimensions;
    array->cbElements = elementSize;
    for (dimension = 0; dimension < dimensions; dimension++)
        array->rgsabound[dimension] = bounds[dimensions - 1 - dimension];
    if (EX_FAILED(EX_CALL_NATIVE(SafeArrayAllocData, (array), E_UNEXPECTED))) {
        EX_CALL_NATIVE(SafeArrayDestroy, (array), E_UNEXPECTED);
        return NULL;
    }
    return array;
}

/* XP's vector: one block, FADF_CREATEVECTOR | FADF_HAVEVARTYPE, the type
   recorded. Windows 2000 builds the block (for an XP-only type, for the
   same-size stand-in); like every descriptor, it starts 16 bytes into its
   memory block (Windows 2000 0x779db080: descriptor at +0x10, data at
   +0x28), so the DWORD just before it -- where the type is recorded -- is
   the vector's own memory, exactly where XP records it. */
static SAFEARRAY *RecordVectorType(SAFEARRAY *vector, VARTYPE type)
{
    if (vector != NULL) {
        vector->fFeatures |= FADF_HAVEVARTYPE;
        RECORDED_VARTYPE(vector) = type;
    }
    return vector;
}

SAFEARRAY *WINAPI ExOleautSafeArrayCreate(VARTYPE type, UINT dimensions, SAFEARRAYBOUND *bounds)
{
    ULONG elementSize;
    VARTYPE standIn;
    if (!IsXpOnlyElementType(type, &elementSize, &standIn))
        return EX_CALL_NATIVE(SafeArrayCreate, (type, dimensions, bounds), NULL);
    return CreateXpOnlyArray(type, elementSize, dimensions, bounds);
}

SAFEARRAY *WINAPI ExOleautSafeArrayCreateEx(VARTYPE type, UINT dimensions, SAFEARRAYBOUND *bounds, PVOID extra)
{
    ULONG elementSize;
    VARTYPE standIn;
    /* The extra argument only means something for VT_RECORD, VT_DISPATCH
       and VT_UNKNOWN, none of which is XP-only. */
    if (!IsXpOnlyElementType(type, &elementSize, &standIn))
        return EX_CALL_NATIVE(SafeArrayCreateEx, (type, dimensions, bounds, extra), NULL);
    return CreateXpOnlyArray(type, elementSize, dimensions, bounds);
}

/* XP 0x771251e9: every vector records its element type (point 3 of the
   file header), the XP-only types included. The types Windows 2000 refuses
   as vector elements (VT_RECORD, which needs SafeArrayCreateVectorEx, and
   the invalid ones) stay refused: Windows 2000 returns NULL for them, as XP
   does. */
SAFEARRAY *WINAPI ExOleautSafeArrayCreateVector(VARTYPE type, LONG lowerBound, ULONG elements)
{
    ULONG elementSize;
    VARTYPE standIn;
    if (!IsXpOnlyElementType(type, &elementSize, &standIn))
        return RecordVectorType(EX_CALL_NATIVE(SafeArrayCreateVector, (type, lowerBound, elements), NULL), type);
    return RecordVectorType(EX_CALL_NATIVE(SafeArrayCreateVector, (standIn, lowerBound, elements), NULL), type);
}

/* XP 0x77169b1f. Windows 2000's SafeArrayCreateVectorEx already does what
   XP's does for its own types (the record information for VT_RECORD, the
   interface for VT_DISPATCH / VT_UNKNOWN, the recorded type otherwise). */
SAFEARRAY *WINAPI ExOleautSafeArrayCreateVectorEx(VARTYPE type, LONG lowerBound, ULONG elements, PVOID extra)
{
    ULONG elementSize;
    VARTYPE standIn;
    if (!IsXpOnlyElementType(type, &elementSize, &standIn))
        return EX_CALL_NATIVE(SafeArrayCreateVectorEx, (type, lowerBound, elements, extra), NULL);
    return RecordVectorType(EX_CALL_NATIVE(SafeArrayCreateVectorEx, (standIn, lowerBound, elements, NULL), NULL),
                            type);
}

/*===========================================================================
  Destruction (XP 0x77124fa5 / 0x77124fbd, 0x771474c6 / 0x7712a89f)
===========================================================================*/

/* Release the elements the XP way before Windows 2000 frees the memory:
   it then finds only VT_EMPTY elements, and everything else it does --
   the record information, which memory to free or to zero -- is exactly
   what XP does. A locked array is refused before anything is touched. */
static HRESULT ReleaseElementsOfLockedCheckedArray(SAFEARRAY *array)
{
    if (array->cLocks != 0) return DISP_E_ARRAYISLOCKED;
    ClearVariantElements((VARIANT *)array->pvData, ExOleautArrayDataSize(array) / array->cbElements);
    return S_OK;
}

HRESULT WINAPI ExOleautSafeArrayDestroy(SAFEARRAY *array)
{
    HRESULT hr;
    if (!ExOleautArrayHoldsInt64Variants(array))
        return EX_CALL_NATIVE(SafeArrayDestroy, (array), E_UNEXPECTED);
    hr = ReleaseElementsOfLockedCheckedArray(array);
    if (EX_FAILED(hr)) return hr;
    return EX_CALL_NATIVE(SafeArrayDestroy, (array), E_UNEXPECTED);
}

HRESULT WINAPI ExOleautSafeArrayDestroyData(SAFEARRAY *array)
{
    HRESULT hr;
    if (!ExOleautArrayHoldsInt64Variants(array))
        return EX_CALL_NATIVE(SafeArrayDestroyData, (array), E_UNEXPECTED);
    hr = ReleaseElementsOfLockedCheckedArray(array);
    if (EX_FAILED(hr)) return hr;
    return EX_CALL_NATIVE(SafeArrayDestroyData, (array), E_UNEXPECTED);
}

/*===========================================================================
  Copying (XP 0x7712c4d6, 0x7712c59f)
===========================================================================*/

/* XP's SafeArrayCopyData for an array of VARIANTs: same element counts
   in every dimension, both arrays locked for the copy, XP's VariantCopy
   element by element (each clears what the target element held). */
static HRESULT CopyVariantElements(SAFEARRAY *source, SAFEARRAY *target)
{
    const VARIANT *from;
    VARIANT *to;
    ULONG count;
    USHORT dimension;
    HRESULT hr;

    if (source->cbElements == 0 || source->cDims != target->cDims) return E_INVALIDARG;
    for (dimension = 0; dimension < source->cDims; dimension++)
        if (source->rgsabound[dimension].cElements != target->rgsabound[dimension].cElements) return E_INVALIDARG;

    hr = EX_CALL_NATIVE(SafeArrayLock, (source), E_UNEXPECTED);
    if (EX_FAILED(hr)) return hr;
    hr = EX_CALL_NATIVE(SafeArrayLock, (target), E_UNEXPECTED);
    if (EX_FAILED(hr)) {
        EX_CALL_NATIVE(SafeArrayUnlock, (source), E_UNEXPECTED);
        return hr;
    }
    from = (const VARIANT *)source->pvData;
    to = (VARIANT *)target->pvData;
    for (count = ExOleautArrayDataSize(source) / source->cbElements; count != 0; count--, from++, to++) {
        hr = ExOleautVariantCopy(to, from);
        if (EX_FAILED(hr)) {
            EX_CALL_NATIVE(SafeArrayUnlock, (target), E_UNEXPECTED);
            EX_CALL_NATIVE(SafeArrayUnlock, (source), E_UNEXPECTED);
            return hr;
        }
    }
    hr = EX_CALL_NATIVE(SafeArrayUnlock, (target), E_UNEXPECTED);
    if (EX_FAILED(hr)) {
        EX_CALL_NATIVE(SafeArrayUnlock, (source), E_UNEXPECTED);
        return hr;
    }
    hr = EX_CALL_NATIVE(SafeArrayUnlock, (source), E_UNEXPECTED);
    return EX_FAILED(hr) ? hr : S_OK;
}

HRESULT WINAPI ExOleautSafeArrayCopyData(SAFEARRAY *source, SAFEARRAY *target)
{
    /* XP chooses the element handling from the SOURCE's features; the
       target's elements matter too, because each copy first clears the
       element it overwrites. */
    if (source == NULL || target == NULL || !HasVariantElements(source) ||
        (!ExOleautArrayHoldsInt64Variants(source) && !ExOleautArrayHoldsInt64Variants(target)))
        return EX_CALL_NATIVE(SafeArrayCopyData, (source, target), E_UNEXPECTED);
    return CopyVariantElements(source, target);
}

HRESULT WINAPI ExOleautSafeArrayCopy(SAFEARRAY *source, SAFEARRAY **copy)
{
    SAFEARRAY *target;
    USHORT features;
    HRESULT hr;

    if (!ExOleautArrayHoldsInt64Variants(source))
        return EX_CALL_NATIVE(SafeArrayCopy, (source, copy), E_UNEXPECTED);

    if (copy == NULL) return E_INVALIDARG;
    *copy = NULL;

    /* A descriptor of the same kind (XP 0x7712c4f4..0x7712c52d). */
    features = source->fFeatures;
    if ((features & (FADF_RECORD | FADF_HAVEIID | FADF_HAVEVARTYPE)) == 0) {
        hr = EX_CALL_NATIVE(SafeArrayAllocDescriptor, (source->cDims, &target), E_UNEXPECTED);
    } else if ((features & FADF_RECORD) != 0) {
        EX_UNKNOWN *recordInfo;
        hr = EX_CALL_NATIVE(SafeArrayAllocDescriptorEx, (VT_RECORD, source->cDims, &target), E_UNEXPECTED);
        if (EX_FAILED(hr)) return hr;
        recordInfo = (EX_UNKNOWN *)RECORDED_VARTYPE(source);
        RECORDED_VARTYPE(target) = (DWORD)recordInfo;
        if (recordInfo != NULL) recordInfo->vtbl->AddRef(recordInfo);
    } else if ((features & FADF_HAVEIID) != 0) {
        hr = EX_CALL_NATIVE(SafeArrayAllocDescriptorEx, (VT_UNKNOWN, source->cDims, &target), E_UNEXPECTED);
        if (EX_FAILED(hr)) return hr;
        ExCopyBytes((BYTE *)target - sizeof(EX_GUID), (const BYTE *)source - sizeof(EX_GUID), sizeof(EX_GUID));
    } else {
        hr = EX_CALL_NATIVE(SafeArrayAllocDescriptorEx, ((VARTYPE)RECORDED_VARTYPE(source), source->cDims, &target),
                            E_UNEXPECTED);
    }
    if (EX_FAILED(hr)) return hr;

    target->cLocks = 0;
    target->cDims = source->cDims;
    target->fFeatures = (USHORT)(features & XP_COPIED_FEATURES);
    target->cbElements = source->cbElements;
    ExCopyBytes(target->rgsabound, source->rgsabound, (SIZE_T)source->cDims * sizeof(SAFEARRAYBOUND));

    hr = EX_CALL_NATIVE(SafeArrayAllocData, (target), E_UNEXPECTED);
    if (EX_SUCCEEDED(hr)) hr = ExOleautSafeArrayCopyData(source, target);
    if (EX_SUCCEEDED(hr)) {
        *copy = target;
        return S_OK;
    }
    ExOleautSafeArrayDestroy(target);
    return hr;
}

/*===========================================================================
  One element (XP 0x7712ac39, 0x7712ab93)

  For an array of VARIANTs XP stores an element with its VariantCopy and
  hands one out with VariantCopy into a VARIANT it first marks VT_EMPTY;
  so does this, with XP's VariantCopy (which itself goes to Windows 2000's
  whenever no 64-bit integer is involved). Every other array goes to
  Windows 2000's routine.
===========================================================================*/
HRESULT WINAPI ExOleautSafeArrayPutElement(SAFEARRAY *array, LONG *indices, void *value)
{
    VARIANT *element;
    HRESULT hr;

    if (array == NULL || indices == NULL || !HasVariantElements(array))
        return EX_CALL_NATIVE(SafeArrayPutElement, (array, indices, value), E_UNEXPECTED);

    hr = EX_CALL_NATIVE(SafeArrayLock, (array), E_UNEXPECTED);
    if (EX_FAILED(hr)) return hr;
    hr = EX_CALL_NATIVE(SafeArrayPtrOfIndex, (array, indices, (void **)&element), E_UNEXPECTED);
    if (EX_SUCCEEDED(hr)) {
        hr = ExOleautVariantCopy(element, (const VARIANT *)value);
        if (EX_SUCCEEDED(hr)) hr = S_OK;
    }
    EX_CALL_NATIVE(SafeArrayUnlock, (array), E_UNEXPECTED);
    return hr;
}

HRESULT WINAPI ExOleautSafeArrayGetElement(SAFEARRAY *array, LONG *indices, void *value)
{
    VARIANT *element;
    HRESULT hr;

    if (array == NULL || value == NULL || indices == NULL || !HasVariantElements(array))
        return EX_CALL_NATIVE(SafeArrayGetElement, (array, indices, value), E_UNEXPECTED);

    /* XP (and Windows 2000) unlock on every way out, a failed lock
       included. */
    hr = EX_CALL_NATIVE(SafeArrayLock, (array), E_UNEXPECTED);
    if (EX_SUCCEEDED(hr)) hr = EX_CALL_NATIVE(SafeArrayPtrOfIndex, (array, indices, (void **)&element), E_UNEXPECTED);
    if (EX_SUCCEEDED(hr)) {
        ((VARIANT *)value)->vt = VT_EMPTY;
        hr = ExOleautVariantCopy((VARIANT *)value, element);
        if (EX_SUCCEEDED(hr)) hr = S_OK;
    }
    EX_CALL_NATIVE(SafeArrayUnlock, (array), E_UNEXPECTED);
    return hr;
}

/*===========================================================================
  Redimensioning (XP 0x7712ad47)

  Shrinking an array of VARIANTs releases the elements that fall off its
  end. When one of them holds a 64-bit integer, those elements are taken
  out (and the array's copies emptied) before Windows 2000 resizes it, and
  released the XP way -- in order -- once the resize has succeeded; if it
  fails they are put back, so the array is exactly as it was.
===========================================================================*/

/* Data size with the first bound replaced (XP computes it that way). */
static ULONG RedimmedDataSize(const SAFEARRAY *array, ULONG firstBoundElements)
{
    ULONGLONG size = array->cbElements;
    USHORT dimension;
    for (dimension = 0; dimension < array->cDims; dimension++) {
        size *= dimension == 0 ? firstBoundElements : array->rgsabound[dimension].cElements;
        if (size > 0xFFFFFFFFULL) return 0xFFFFFFFFUL;
    }
    return (ULONG)size;
}

HRESULT WINAPI ExOleautSafeArrayRedim(SAFEARRAY *array, SAFEARRAYBOUND *newBound)
{
    ULONG oldSize, newSize, removedCount, index;
    VARIANT *removed, *stash;
    BOOL anyInt64 = FALSE;
    HRESULT hr;

    /* Everything Windows 2000 refuses up front, and every request that does
       not drop VARIANTs holding a 64-bit integer, goes straight to it. */
    if (array == NULL || newBound == NULL || array->cDims == 0 || array->cLocks != 0 ||
        (array->fFeatures & FADF_FIXEDSIZE) != 0 || !HasVariantElements(array) || array->cbElements == 0)
        return EX_CALL_NATIVE(SafeArrayRedim, (array, newBound), E_UNEXPECTED);
    oldSize = ExOleautArrayDataSize(array);
    newSize = RedimmedDataSize(array, newBound->cElements);
    if (oldSize == 0xFFFFFFFFUL || newSize == 0xFFFFFFFFUL || newSize >= oldSize || array->pvData == NULL)
        return EX_CALL_NATIVE(SafeArrayRedim, (array, newBound), E_UNEXPECTED);

    removed = (VARIANT *)((BYTE *)array->pvData + newSize);
    removedCount = (oldSize - newSize) / array->cbElements;
    for (index = 0; index < removedCount && !anyInt64; index++)
        anyInt64 = ExOleautVariantHoldsInt64(&removed[index]);
    if (!anyInt64) return EX_CALL_NATIVE(SafeArrayRedim, (array, newBound), E_UNEXPECTED);

    stash = (VARIANT *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)removedCount * sizeof(VARIANT));
    if (stash == NULL) return E_OUTOFMEMORY;
    ExCopyBytes(stash, removed, (SIZE_T)removedCount * sizeof(VARIANT));
    ExZeroBytes(removed, (SIZE_T)removedCount * sizeof(VARIANT));

    hr = EX_CALL_NATIVE(SafeArrayRedim, (array, newBound), E_UNEXPECTED);
    if (EX_FAILED(hr)) {
        /* Not resized: the elements go back where they were. (On the one
           failure that resizes the bounds anyway -- no memory for the
           removed elements -- the data block is untouched too.) */
        ExCopyBytes(removed, stash, (SIZE_T)removedCount * sizeof(VARIANT));
    } else {
        ClearVariantElements(stash, removedCount);
    }
    HeapFree(GetProcessHeap(), 0, stash);
    return hr;
}
